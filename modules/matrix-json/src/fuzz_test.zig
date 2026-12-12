// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for matrix-json: `MATRIX_JSON_FUZZ=<runs>[,<first
//! seed>]` (testkit's driver; `_ONLY` selects a harness).
//!
//!   - `matrix-json-canonical`: a random value is spelled with random white
//!     space, escapes, number spellings and key order; its canonical form must
//!     equal the one a second writer (below, over a sorted tree) gives.
//!   - `matrix-json-damaged`: the same text with bytes damaged: an error or a
//!     document whose canonical form is a fixed point (the meaning of damaged
//!     text has no second opinion here; `ruma_test.zig` gives one).
//!   - `matrix-json-signed`: what is signed verifies; any covered change, another
//!     key, entity or signature bit does not.
//!   - `matrix-json-ids`: arbitrary text never traps, and the parts of an
//!     accepted identifier join to it again.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const canonical = @import("canonical.zig");
const signing = @import("signing.zig");
const ids = @import("ids.zig");

const driver = testkit.fuzz.driver;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;

// ── the model ────────────────────────────────────────────────────────────────

/// A JSON value with its meaning only: strings as scalars, members sorted.
const Node = union(enum) {
    null,
    bool: bool,
    integer: i64,
    string: []const u21,
    array: []const Node,
    object: []const Member,
};
const Member = struct { key: []const u21, value: Node };

const scalars = [_]u21{ 'a', 'b', 'c', 'Z', '0', ' ', '/', '"', '\\', 0, 8, 9, 10, 11, 12, 13, 0x1f, 0x7f, 0x80, 0xe9, 0x7ff, 0x800, 0xd7ff, 0xe000, 0xff61, 0xffff, 0x10000, 0x1f600, 0x10ffff };

fn drawText(src: anytype, a: Allocator) ![]const u21 {
    const out = try a.alloc(u21, src.index(5));
    for (out) |*c| c.* = scalars[src.index(scalars.len)];
    return out;
}

fn drawInteger(src: anytype) i64 {
    return switch (src.valueRangeAtMost(u8, 0, 4)) {
        0 => 0,
        1 => src.valueRangeAtMost(i64, -20, 20),
        2 => canonical.max_integer - src.valueRangeAtMost(i64, 0, 2),
        3 => -canonical.max_integer + src.valueRangeAtMost(i64, 0, 2),
        else => src.valueRangeAtMost(i64, -canonical.max_integer, canonical.max_integer),
    };
}

fn keyOrder(a: []const u21, b: []const u21) std.math.Order {
    return std.mem.order(u21, a, b);
}

fn drawNode(src: anytype, a: Allocator, depth: usize) Allocator.Error!Node {
    switch (src.valueRangeAtMost(u8, 0, if (depth == 0) 3 else 7)) {
        0 => return .null,
        1 => return .{ .bool = src.value(bool) },
        2 => return .{ .integer = drawInteger(src) },
        3 => return .{ .string = try drawText(src, a) },
        4, 5 => {
            const items = try a.alloc(Node, src.index(4));
            for (items) |*item| item.* = try drawNode(src, a, depth - 1);
            return .{ .array = items };
        },
        else => return .{ .object = try drawMembers(src, a, depth, 6) },
    }
}

/// Distinct keys, in code point order (insertion into place).
fn drawMembers(src: anytype, a: Allocator, depth: usize, max: usize) Allocator.Error![]const Member {
    var list: std.ArrayList(Member) = .empty;
    for (0..src.index(max)) |_| {
        const key = try drawText(src, a);
        const at = for (list.items, 0..) |m, i| {
            if (keyOrder(key, m.key) != .gt) break i;
        } else list.items.len;
        if (at < list.items.len and keyOrder(key, list.items[at].key) == .eq) continue;
        try list.insert(a, at, .{ .key = key, .value = try drawNode(src, a, depth - 1) });
    }
    return list.items;
}

const Out = std.ArrayList(u8);

fn modelText(a: Allocator, out: *Out, text: []const u21) !void {
    try out.append(a, '"');
    for (text) |c| switch (c) {
        '"' => try out.appendSlice(a, "\\\""),
        '\\' => try out.appendSlice(a, "\\\\"),
        8 => try out.appendSlice(a, "\\b"),
        9 => try out.appendSlice(a, "\\t"),
        10 => try out.appendSlice(a, "\\n"),
        12 => try out.appendSlice(a, "\\f"),
        13 => try out.appendSlice(a, "\\r"),
        else => if (c < 0x20) try out.print(a, "\\u{x:0>4}", .{c}) else try appendScalar(a, out, c),
    };
    try out.append(a, '"');
}

fn appendScalar(a: Allocator, out: *Out, c: u21) !void {
    var buf: [4]u8 = undefined;
    try out.appendSlice(a, buf[0 .. std.unicode.utf8Encode(c, &buf) catch unreachable]);
}

fn modelCanonical(a: Allocator, out: *Out, node: Node) Allocator.Error!void {
    switch (node) {
        .null => try out.appendSlice(a, "null"),
        .bool => |b| try out.print(a, "{}", .{b}),
        .integer => |n| try out.print(a, "{d}", .{n}),
        .string => |s| try modelText(a, out, s),
        .array => |items| {
            try out.append(a, '[');
            for (items, 0..) |item, i| {
                if (i != 0) try out.append(a, ',');
                try modelCanonical(a, out, item);
            }
            try out.append(a, ']');
        },
        .object => |members| {
            try out.append(a, '{');
            for (members, 0..) |m, i| {
                if (i != 0) try out.append(a, ',');
                try modelText(a, out, m.key);
                try out.append(a, ':');
                try modelCanonical(a, out, m.value);
            }
            try out.append(a, '}');
        },
    }
}

// ── spelling a value ─────────────────────────────────────────────────────────

fn space(src: anytype, a: Allocator, out: *Out) !void {
    if (src.index(4) == 0) try out.appendSlice(a, ([_][]const u8{ " ", "\n", "\t ", "\r\n" })[src.index(4)]);
}

fn spellText(src: anytype, a: Allocator, out: *Out, text: []const u21) !void {
    try out.append(a, '"');
    for (text) |c| {
        const must = c < 0x20 or c == '"' or c == '\\';
        if (!must and src.index(3) != 0) {
            try appendScalar(a, out, c);
        } else if (c >= 0x10000) {
            try out.print(a, "\\u{X:0>4}\\u{x:0>4}", .{ 0xd800 + ((c - 0x10000) >> 10), 0xdc00 + ((c - 0x10000) & 0x3ff) });
        } else if (src.value(bool)) {
            try out.print(a, "\\u{x:0>4}", .{c});
        } else switch (c) {
            '"', '\\', '/' => try out.print(a, "\\{c}", .{@as(u8, @intCast(c))}),
            8 => try out.appendSlice(a, "\\b"),
            9 => try out.appendSlice(a, "\\t"),
            10 => try out.appendSlice(a, "\\n"),
            12 => try out.appendSlice(a, "\\f"),
            13 => try out.appendSlice(a, "\\r"),
            else => try out.print(a, "\\u{X:0>4}", .{c}),
        }
    }
    try out.append(a, '"');
}

/// `n` moved `k` decimal places by an exponent, or with a zero fraction.
fn spellInteger(src: anytype, a: Allocator, out: *Out, n: i64) !void {
    switch (src.valueRangeAtMost(u8, 0, 3)) {
        0 => {
            const k = src.valueRangeAtMost(u8, 1, 20);
            try out.print(a, "{d}", .{n});
            if (n != 0) try out.appendNTimes(a, '0', k);
            try out.print(a, "e-{d}", .{k});
            driver.hit("exponent");
        },
        1 => {
            try out.print(a, "{s}{d}.0{s}", .{ if (n == 0) "-" else "", n, if (src.value(bool)) "E+0" else "" });
            driver.hit("fraction");
        },
        else => try out.print(a, "{d}", .{n}),
    }
}

fn spell(src: anytype, a: Allocator, out: *Out, node: Node) Allocator.Error!void {
    try space(src, a, out);
    switch (node) {
        .null => try out.appendSlice(a, "null"),
        .bool => |b| try out.print(a, "{}", .{b}),
        .integer => |n| try spellInteger(src, a, out, n),
        .string => |s| try spellText(src, a, out, s),
        .array => |items| {
            try out.append(a, '[');
            for (items, 0..) |item, i| {
                if (i != 0) try out.append(a, ',');
                try spell(src, a, out, item);
            }
            try space(src, a, out);
            try out.append(a, ']');
        },
        .object => |members| {
            // Any rotation, forwards or backwards: the order must not matter.
            const start = if (members.len == 0) 0 else src.index(members.len);
            const back = src.value(bool);
            try out.append(a, '{');
            for (0..members.len) |i| {
                const step = if (back) members.len - 1 - i else i;
                const m = members[(start + step) % members.len];
                if (i != 0) try out.append(a, ',');
                try space(src, a, out);
                try spellText(src, a, out, m.key);
                try space(src, a, out);
                try out.append(a, ':');
                try spell(src, a, out, m.value);
            }
            try space(src, a, out);
            try out.append(a, '}');
        },
    }
    try space(src, a, out);
}

// ── harnesses ────────────────────────────────────────────────────────────────

fn fuzzCanonical(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const node = try drawNode(src, a, 4);
    var text: Out = .empty;
    try spell(src, a, &text, node);
    var want: Out = .empty;
    try modelCanonical(a, &want, node);
    const got = try canonical.toOwnedSlice(gpa, try canonical.parse(a, text.items, .{}), .{});
    defer gpa.free(got);
    try testing.expectEqualStrings(want.items, got);
    if (node == .object and node.object.len > 1) driver.hit("sorted-object");
}

fn fuzzDamaged(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var text: Out = .empty;
    try spell(src, a, &text, try drawNode(src, a, 3));
    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
        const c = if (src.value(bool)) "{}[],:\"\\0123456789eE.-+u \x00\xff"[src.index(27)] else src.value(u8);
        const at = src.index(text.items.len + 1);
        switch (src.valueRangeAtMost(u8, 0, 2)) {
            0 => try text.insert(a, at, c),
            1 => if (at < text.items.len) {
                text.items[at] = c;
            },
            else => if (at < text.items.len) {
                _ = text.orderedRemove(at);
            },
        }
    }
    try checkText(a, text.items);
}

/// An error, or a document whose canonical form is a fixed point.
fn checkText(a: Allocator, text: []const u8) !void {
    const value = canonical.parse(a, text, .{}) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return driver.hit("refused"),
    };
    const first = canonical.toOwnedSlice(a, value, .{}) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return driver.hit("no-canonical-form"),
    };
    driver.hit("survived");
    const again = try canonical.toOwnedSlice(a, try canonical.parse(a, first, .{}), .{});
    try testing.expectEqualStrings(first, again);
}

const Signer = struct {
    pair: Ed25519.KeyPair,
    pub fn sign(s: *const Signer, message: []const u8, out: *[64]u8) void {
        out.* = (s.pair.sign(message, null) catch unreachable).toBytes();
    }
};

fn fuzzSigned(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var seed: [32]u8 = undefined;
    src.bytes(&seed);
    const signer: Signer = .{ .pair = Ed25519.KeyPair.generateDeterministic(seed) catch return };
    const key = signer.pair.public_key.toBytes();

    var text: Out = .empty;
    try spell(src, a, &text, .{ .object = try drawMembers(src, a, 3, 5) });
    var object = try canonical.parse(a, text.items, .{});
    if (src.value(bool)) try object.object.put(a, "unsigned", .{ .float = 0.5 });
    try signing.sign(a, &object, "@a:b", "ed25519:K", &signer);
    try signing.verify(gpa, object, "@a:b", "ed25519:K", &key);
    try testing.expectError(error.MissingSignature, signing.verify(gpa, object, "@a:c", "ed25519:K", &key));

    switch (src.valueRangeAtMost(u8, 0, 3)) {
        0 => { // uncovered members may change
            try object.object.put(a, "unsigned", .null);
            try object.object.getPtr("signatures").?.object.put(a, "x", .null);
            try signing.verify(gpa, object, "@a:b", "ed25519:K", &key);
            return driver.hit("uncovered");
        },
        1 => { // a key the generator cannot make: always a new covered member
            try object.object.put(a, "new member", .null);
            driver.hit("covered");
        },
        2 => {
            var sig = try signing.signatureBy(object, "@a:b", "ed25519:K");
            sig[src.index(64)] ^= @as(u8, 1) << src.valueRangeAtMost(u3, 0, 7);
            try signing.addSignature(a, &object, "@a:b", "ed25519:K", &sig);
            driver.hit("signature-bit");
        },
        else => {
            seed[0] ^= 1;
            const other = Ed25519.KeyPair.generateDeterministic(seed) catch return;
            try testing.expectError(error.InvalidSignature, signing.verify(gpa, object, "@a:b", "ed25519:K", &other.public_key.toBytes()));
            return driver.hit("other-key");
        },
    }
    try testing.expectError(error.InvalidSignature, signing.verify(gpa, object, "@a:b", "ed25519:K", &key));
}

fn fuzzIds(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    _ = gpa;
    var buf: [300]u8 = undefined;
    var len: usize = 0;
    const pieces = [_][]const u8{ "@", "!", "$", "#", "mxc://", ":", ":", "/", "[", "]", "[::1]", "a", "example.org", "8448", "65536", "0", ".", "-", "_", "é", "\x00", "\xff", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" };
    if (src.index(8) == 0) len = src.slice(&buf) else for (0..src.index(9)) |_| {
        const p = pieces[src.index(pieces.len)];
        if (len + p.len > buf.len) break;
        @memcpy(buf[len..][0..p.len], p);
        len += p.len;
    }
    try checkIds(buf[0..len]);
}

/// The parts of an accepted identifier join to it again.
fn checkIds(text: []const u8) !void {
    var join: [400]u8 = undefined;

    if (ids.ServerName.parse(text)) |s| {
        driver.hit("server");
        try testing.expect(std.mem.startsWith(u8, text, s.host));
        try testing.expectEqual(s.port == null, s.host.len == text.len);
    } else |_| {}
    if (ids.UserId.parse(text)) |id| {
        driver.hit("user");
        try testing.expectEqualStrings(text, try std.mem.print(&join, "@{s}:{s}", .{ id.localpart, id.server }));
        _ = id.isConforming();
    } else |_| {}
    if (ids.RoomAlias.parse(text)) |id| {
        driver.hit("alias");
        try testing.expectEqualStrings(text, try std.mem.print(&join, "#{s}:{s}", .{ id.localpart, id.server }));
    } else |_| {}
    if (ids.RoomId.parse(text)) |_| driver.hit("room") else |_| {}
    if (ids.EventId.parse(text)) |_| driver.hit("event") else |_| {}
    if (ids.MxcUri.parse(text)) |uri| {
        driver.hit("mxc");
        try testing.expectEqualStrings(text, try std.mem.print(&join, "{f}", .{uri}));
    } else |_| {}
    if (ids.KeyId.parse(text)) |id| {
        try testing.expectEqualStrings(text, try std.mem.print(&join, "{f}", .{id}));
    } else |_| {}
    if (ids.isNamespacedId(text)) try testing.expect(ids.isOpaqueId(text));
}

// ── entry points ─────────────────────────────────────────────────────────────

const harnesses = .{
    .{ fuzzCanonical, "matrix-json-canonical" },
    .{ fuzzDamaged, "matrix-json-damaged" },
    .{ fuzzSigned, "matrix-json-signed" },
    .{ fuzzIds, "matrix-json-ids" },
};

test "fuzz driver: MATRIX_JSON_FUZZ" {
    inline for (harnesses) |h| {
        // Two signatures and three verifications a run.
        try driver.run(h[0], .{ .prefix = "MATRIX_JSON_FUZZ", .name = h[1], .scale = if (h[0] == fuzzSigned) 10 else 1 });
    }
}

test "fuzz harnesses: the first seeds pass in the suite" {
    inline for (harnesses) |h| for (0..if (h[0] == fuzzSigned) 40 else 1000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        h[0](driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print(h[1] ++ " seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    };
}

const corpus = [_][]const u8{
    testkit.fuzz.seed("{\"b\":1e2,\"a\":[null,true,\"\\u65E5\"]}"),
    testkit.fuzz.seed("{\"a\":1,\"\\u0061\":2}"),
    testkit.fuzz.seed("[9007199254740991.0,-0]"),
    testkit.fuzz.seed("@john.doe:example.com:8448"),
    testkit.fuzz.seed("$a:[::1]:1"),
    testkit.fuzz.seed("mxc://example.org/SEsfnsuifSDFSSEF"),
};

test "fuzz: raw text as JSON and as identifiers" {
    const Run = struct {
        fn one(_: void, s: *testing.Smith) !void {
            var buf: [300]u8 = undefined;
            const text = buf[0..s.slice(&buf)];
            var arena: std.heap.ArenaAllocator = .init(testing.allocator);
            defer arena.deinit();
            try checkText(arena.allocator(), text);
            try checkIds(text);
        }
    };
    try testing.fuzz({}, Run.one, .{ .corpus = &corpus });
}
