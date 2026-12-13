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
//!   - `matrix-json-uri`: arbitrary text never traps as a `matrix:` URI or a
//!     `matrix.to` link, and an accepted one is written and read back as the
//!     same parts; a link built from awkward identifiers reads back as itself.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const canonical = @import("canonical.zig");
const signing = @import("signing.zig");
const ids = @import("ids.zig");
const uri = @import("uri.zig");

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
    if (ids.MxcUri.parse(text)) |mxc| {
        driver.hit("mxc");
        try testing.expectEqualStrings(text, try std.mem.print(&join, "{f}", .{mxc}));
    } else |_| {}
    if (ids.KeyId.parse(text)) |id| {
        try testing.expectEqualStrings(text, try std.mem.print(&join, "{f}", .{id}));
    } else |_| {}
    if (ids.isNamespacedId(text)) try testing.expect(ids.isOpaqueId(text));
}

// ── links ────────────────────────────────────────────────────────────────────

fn fuzzUri(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    if (src.value(bool)) {
        // Text near the grammar: pieces of both forms.
        const pieces = [_][]const u8{ "matrix:", "https://matrix.to/#/", "u/", "r/", "roomid/", "e/", "user/", "/", "@", "!", "#", "$", ":", "a", "b.org", "?", "&", "via=", "action=", "join", "chat", "%", "%2", "%4", "%40", "%2F", "%00", "%FF", "[::1]", "//", " ", "é", "\x00" };
        const valid = [_][]const u8{
            "matrix:r/somewhere:example.org",
            "matrix:roomid/r:a.org?via=elsewhere.ca&via=b.org:8448",
            "matrix:roomid/r:a.org/e/ev:b.org?via=x.org&action=join",
            "matrix://auth/u/alice:example.org/?action=chat#f",
            "matrix:user/a%C3%A9:b",
            "https://matrix.to/#/%23somewhere:example.org",
            "https://matrix.to/#/!r:a.org/$ev:b.org?via=x.org",
            "https://matrix.to/#/%21r%3Aa.org/%24ev/",
            "https://matrix.to/#/@alice:example.org",
        };
        var text: std.ArrayList(u8) = .empty;
        if (src.index(4) != 0) { // a valid link with a few edits, or pieces alone
            try text.appendSlice(a, valid[src.index(valid.len)]);
            for (0..src.index(3)) |_| {
                const at = src.index(text.items.len + 1);
                switch (src.index(3)) {
                    0 => try text.insertSlice(a, at, pieces[src.index(pieces.len)]),
                    1 => if (at < text.items.len) {
                        _ = text.orderedRemove(at);
                    },
                    else => if (at < text.items.len) {
                        text.items[at] = pieces[src.index(pieces.len)][0];
                    },
                }
            }
        } else for (0..src.index(12)) |_| try text.appendSlice(a, pieces[src.index(pieces.len)]);
        if (src.index(8) == 0) { // or raw bytes
            var buf: [64]u8 = undefined;
            const n = src.slice(&buf);
            try text.appendSlice(a, buf[0..n]);
        }
        try checkLinkText(a, text.items);
        return;
    }
    // A link of awkward identifiers.
    const awkward = [_][]const u8{ "a", "b", "Z", " ", "/", "%", "%41", "#", "?", "&", "=", "+", "\\", "\"", "<", ">", "`", "{", "}", "[", "]", "|", "~", "!", "$", "@", "\x01", "\x7f", "é", "日", "\u{1f600}" };
    const servers = [_][]const u8{ "a.org", "x-y.example:8448", "[::1]", "[1234:5678::abcd]:5678", "1.2.3.4", "a:00080" };
    var text: [3]std.ArrayList(u8) = .{ .empty, .empty, .empty };
    for (&text, "!$@") |*t, sigil| {
        try t.append(a, sigil);
        for (0..src.index(6)) |_| try t.appendSlice(a, awkward[src.index(awkward.len)]);
        try t.append(a, ':');
        try t.appendSlice(a, servers[src.index(servers.len)]);
    }
    const room: uri.Room = switch (src.index(2)) {
        0 => .{ .id = try ids.RoomId.parse(text[0].items) },
        else => blk: {
            text[0].items[0] = '#';
            break :blk .{ .alias = try ids.RoomAlias.parse(text[0].items) };
        },
    };
    const entity: uri.Entity = switch (src.index(4)) {
        0 => .{ .user = try ids.UserId.parse(text[2].items) },
        1 => switch (room) {
            .id => |id| .{ .room = id },
            .alias => |id| .{ .alias = id },
        },
        else => .{ .event = .{ .room = room, .event = try ids.EventId.parse(text[1].items) } },
    };
    const via = try a.alloc(ids.ServerName, src.index(3));
    for (via) |*v| v.* = try ids.ServerName.parse(servers[src.index(servers.len)]);
    var link: uri.Link = .{ .entity = entity, .via = via };
    var other: [8]u8 = undefined;
    link.action = switch (src.index(4)) {
        0 => .join,
        1 => .chat,
        2 => blk: {
            for (&other) |*c| c.* = awkward[src.index(awkward.len)][0];
            break :blk .{ .other = &other };
        },
        else => null,
    };
    var w: std.Io.Writer.Allocating = .init(a);
    try uri.writeUri(&w.writer, link);
    const back = try uri.parseUri(a, w.written());
    try testing.expectEqualStrings(try describeLink(a, link), try describeLink(a, back));
    driver.hit("built-uri");
    if (link.action == null) {
        var wt: std.Io.Writer.Allocating = .init(a);
        try uri.writeMatrixTo(&wt.writer, link);
        const back_to = try uri.parseMatrixTo(a, wt.written());
        try testing.expectEqualStrings(try describeLink(a, link), try describeLink(a, back_to));
        driver.hit("built-to");
    }
}

fn describeLink(a: Allocator, link: uri.Link) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    const w = &out.writer;
    switch (link.entity) {
        .user => |id| try w.print("u {s}", .{id.raw}),
        .room => |id| try w.print("r {s}", .{id.raw}),
        .alias => |id| try w.print("a {s}", .{id.raw}),
        .event => |ev| try w.print("e {s} {s}", .{ switch (ev.room) {
            .id => |id| id.raw,
            .alias => |id| id.raw,
        }, ev.event.raw }),
    }
    for (link.via) |s| try w.print(" via {s}", .{s.raw});
    if (link.action) |act| switch (act) {
        .other => |text| try w.print(" action {s}", .{text}),
        else => try w.print(" action {s}", .{@tagName(act)}),
    };
    return out.written();
}

/// Never traps; an accepted link is written and read back as the same parts, and a second
/// writing gives the same text.
fn checkLinkText(a: Allocator, text: []const u8) !void {
    if (uri.parseUri(a, text)) |link| {
        driver.hit("uri");
        var w: std.Io.Writer.Allocating = .init(a);
        try uri.writeUri(&w.writer, link);
        const back = try uri.parseUri(a, w.written());
        try testing.expectEqualStrings(try describeLink(a, link), try describeLink(a, back));
        var w2: std.Io.Writer.Allocating = .init(a);
        try uri.writeUri(&w2.writer, back);
        try testing.expectEqualStrings(w.written(), w2.written());
    } else |_| {}
    if (uri.parseMatrixTo(a, text)) |link| {
        driver.hit("to");
        var w: std.Io.Writer.Allocating = .init(a);
        try uri.writeMatrixTo(&w.writer, link);
        const back = try uri.parseMatrixTo(a, w.written());
        try testing.expectEqualStrings(try describeLink(a, link), try describeLink(a, back));
    } else |_| {}
}

// ── entry points ─────────────────────────────────────────────────────────────

const harnesses = .{
    .{ fuzzCanonical, "matrix-json-canonical" },
    .{ fuzzDamaged, "matrix-json-damaged" },
    .{ fuzzSigned, "matrix-json-signed" },
    .{ fuzzIds, "matrix-json-ids" },
    .{ fuzzUri, "matrix-json-uri" },
};

test "fuzz driver: MATRIX_JSON_FUZZ" {
    // Not `try driver.run(…)` in the loop: a harness `_ONLY` leaves out would end the test.
    var ran = false;
    inline for (harnesses) |h| {
        // Two signatures and three verifications a run.
        if (driver.run(h[0], .{ .prefix = "MATRIX_JSON_FUZZ", .name = h[1], .scale = if (h[0] == fuzzSigned) 10 else 1 })) {
            ran = true;
        } else |err| if (err != error.SkipZigTest) return err;
    }
    if (!ran) return error.SkipZigTest;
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
    testkit.fuzz.seed("matrix:roomid/r:a.org/e/ev?via=x.org&action=join"),
    testkit.fuzz.seed("https://matrix.to/#/%21r%3Aa.org/%24ev?via=x.org"),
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
            try checkLinkText(arena.allocator(), text);
        }
    };
    try testing.fuzz({}, Run.one, .{ .corpus = &corpus });
}
