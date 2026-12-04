// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for ldap (2026-12-02).
//!
//! - `ldap-filter`: RFC 4515 filters generated from a tree (and, or, not,
//!   equality, present, >=, <=, ~=, substrings; assertion values of any
//!   byte, escaped where the grammar says and at random elsewhere), then
//!   maybe damaged. Oracles: a generated filter is accepted, and its BER,
//!   read back by an independent decoder written here, is the tree it came
//!   from (values unescaped); `filterSize` equals the bytes written, or both
//!   refuse; whatever is accepted is well-formed BER, nested exactly.
//! - `ldap-replies`: a `Client` binds and searches over a generated reply
//!   stream (entries, references, unsolicited notices, messages for other
//!   ids, the SearchResultDone with or without a referral list), maybe damaged. Oracle: the genuine stream
//!   gives back exactly the entries, references and referral URLs generated; a damaged one
//!   ends in a result or an error, never a panic or a leak.
//!
//! Driver: `LDAP_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver).

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;
const ldap = @import("root.zig");
const ber = ldap.ber;

const Writer = std.Io.Writer;

fn Marker(comptime Label: type) type {
    return struct {
        var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

        fn mark(comptime l: Label) void {
            counts[@backingInt(l)] += 1;
            fuzz_driver.hit(@tagName(l));
        }

        fn reach(comptime harness: anytype, comptime name: []const u8, seeds: usize) !void {
            counts = @splat(0);
            for (0..seeds) |seed| {
                var prng = std.Random.DefaultPrng.init(seed);
                var rng: fuzz_driver.Rng = .{ .r = prng.random() };
                harness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                    std.debug.print(name ++ " seed {d}: {t}\n", .{ seed, err });
                    return err;
                };
            }
            for (counts, 0..) |n, i| if (n == 0) {
                std.debug.print("reach: " ++ name ++ " label {t} never hit in {d} seeds\n", .{ @as(Label, @fromBackingInt(@intCast(i))), seeds });
                return error.HarnessDoesNotReach;
            };
        }
    };
}

fn fail(comptime fmt: []const u8, args: anytype) error{FuzzOracle} {
    std.debug.print("ldap fuzz: " ++ fmt ++ "\n", args);
    return error.FuzzOracle;
}

/// `buf[0..n]` with 1-3 octets changed and maybe cut short.
fn damage(src: anytype, buf: []u8, n0: usize) usize {
    var n = n0;
    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
        if (n == 0) break;
        const at = src.index(n);
        buf[at] = switch (src.valueRangeAtMost(u8, 0, 3)) {
            0 => buf[at] +% 1,
            1 => buf[at] -% 1,
            else => src.value(u8),
        };
    }
    if (src.valueRangeAtMost(u8, 0, 4) == 0) n = src.index(n + 1);
    return n;
}

// ── ldap-filter ─────────────────────────────────────────────────────────────

const Node = struct {
    kind: Kind,
    attr: []const u8 = "",
    /// equality, >=, <=, ~=: the value; substrings: initial ("" = none).
    value: []const u8 = "",
    any: []const []const u8 = &.{},
    final: []const u8 = "",
    children: []const Node = &.{},

    const Kind = enum { @"and", @"or", not, equality, present, ge, le, approx, substrings };
};

fn genAttr(comptime S: type, src: *S, a: std.mem.Allocator) ![]const u8 {
    const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const rest = alpha ++ "0123456789-";
    const n = @as(usize, src.valueRangeAtMost(u8, 1, 8));
    const out = try a.alloc(u8, n);
    out[0] = alpha[src.index(alpha.len)];
    for (out[1..]) |*c| c.* = rest[src.index(rest.len)];
    return out;
}

fn genValue(comptime S: type, src: *S, a: std.mem.Allocator, min: u8) ![]const u8 {
    const n = @as(usize, src.valueRangeAtMost(u8, min, 6));
    const out = try a.alloc(u8, n);
    const special = "ab(*)\\x\x00 =";
    for (out) |*c| c.* = if (src.value(bool)) special[src.index(special.len)] else src.value(u8);
    return out;
}

fn genNode(comptime S: type, src: *S, a: std.mem.Allocator, depth: usize) !Node {
    const composite = depth < 4 and src.valueRangeAtMost(u8, 0, 2) == 0;
    if (composite) {
        const k = src.valueRangeAtMost(u8, 0, 2);
        if (k == 2) {
            const child = try a.alloc(Node, 1);
            child[0] = try genNode(S, src, a, depth + 1);
            return .{ .kind = .not, .children = child };
        }
        const kids = try a.alloc(Node, @as(usize, src.valueRangeAtMost(u8, 1, 3)));
        for (kids) |*c| c.* = try genNode(S, src, a, depth + 1);
        return .{ .kind = if (k == 0) .@"and" else .@"or", .children = kids };
    }
    const attr = try genAttr(S, src, a);
    switch (src.valueRangeAtMost(u8, 0, 5)) {
        0 => return .{ .kind = .present, .attr = attr },
        1 => return .{ .kind = .ge, .attr = attr, .value = try genValue(S, src, a, 0) },
        2 => return .{ .kind = .le, .attr = attr, .value = try genValue(S, src, a, 0) },
        3 => return .{ .kind = .approx, .attr = attr, .value = try genValue(S, src, a, 0) },
        4 => {
            // At least one non-empty piece, else it would be `present`.
            const initial = if (src.value(bool)) try genValue(S, src, a, 1) else "";
            const any = try a.alloc([]const u8, @as(usize, src.valueRangeAtMost(u8, 0, 2)));
            for (any) |*p| p.* = try genValue(S, src, a, 1);
            var final = if (src.value(bool)) try genValue(S, src, a, 1) else "";
            if (initial.len == 0 and any.len == 0 and final.len == 0) final = try genValue(S, src, a, 1);
            return .{ .kind = .substrings, .attr = attr, .value = initial, .any = any, .final = final };
        },
        else => return .{ .kind = .equality, .attr = attr, .value = try genValue(S, src, a, 0) },
    }
}

/// An assertion value as RFC 4515 text: `( ) * \ NUL` always escaped, any
/// other byte escaped at random (either case of hex).
fn renderValue(comptime S: type, src: *S, w: *Writer, v: []const u8) !void {
    if (src.valueRangeAtMost(u8, 0, 2) == 0) {
        // The library's own escaper (minimal escaping): the same oracle holds,
        // and its size function must agree with what it writes.
        const before = w.end;
        try ldap.escapeFilterValue(w, v);
        if (w.end - before != ldap.escapedFilterValueSize(v)) return fail("escapedFilterValueSize {d}, wrote {d}", .{ ldap.escapedFilterValueSize(v), w.end - before });
        return;
    }
    for (v) |c| {
        const must = c == '(' or c == ')' or c == '*' or c == '\\' or c == 0;
        if (must or src.valueRangeAtMost(u8, 0, 7) == 0) {
            if (src.value(bool)) try w.print("\\{x:0>2}", .{c}) else try w.print("\\{X:0>2}", .{c});
        } else try w.writeByte(c);
    }
}

fn render(comptime S: type, src: *S, w: *Writer, n: Node) !void {
    try w.writeByte('(');
    switch (n.kind) {
        .@"and", .@"or", .not => {
            try w.writeByte(switch (n.kind) {
                .@"and" => '&',
                .@"or" => '|',
                else => '!',
            });
            for (n.children) |c| try render(S, src, w, c);
        },
        .present => try w.print("{s}=*", .{n.attr}),
        .equality, .ge, .le, .approx => {
            try w.print("{s}{s}", .{ n.attr, switch (n.kind) {
                .ge => ">=",
                .le => "<=",
                .approx => "~=",
                else => "=",
            } });
            try renderValue(S, src, w, n.value);
        },
        .substrings => {
            try w.print("{s}=", .{n.attr});
            try renderValue(S, src, w, n.value);
            try w.writeByte('*');
            for (n.any) |p| {
                try renderValue(S, src, w, p);
                try w.writeByte('*');
            }
            try renderValue(S, src, w, n.final);
        },
    }
    try w.writeByte(')');
}

/// One TLV of `b` at `i.*` (definite length, at most 4 length octets) —
/// written here from X.690, independent of `ber.Reader`.
fn tlv(b: []const u8, i: *usize) error{Malformed}!struct { u8, []const u8 } {
    if (b.len - i.* < 2) return error.Malformed;
    const t = b[i.*];
    var len: usize = b[i.* + 1];
    var p = i.* + 2;
    if (len >= 0x80) {
        const k = len & 0x7f;
        if (k == 0 or k > 4 or b.len - p < k) return error.Malformed;
        len = 0;
        for (b[p .. p + k]) |x| len = len << 8 | x;
        p += k;
    }
    if (len > b.len - p) return error.Malformed;
    i.* = p + len;
    return .{ t, b[p .. p + len] };
}

/// The filter's BER read back into a `Node`; `Malformed` for anything that
/// is not exactly one well-formed Filter.
fn decodeFilter(a: std.mem.Allocator, b: []const u8, depth: usize) (error{Malformed} || std.mem.Allocator.Error)!Node {
    var i: usize = 0;
    const t, const c = try tlv(b, &i);
    if (i != b.len or depth > ldap.max_filter_depth) return error.Malformed;
    switch (t) {
        0xa0, 0xa1, 0xa2 => {
            var kids: std.ArrayList(Node) = .empty;
            var j: usize = 0;
            while (j < c.len) {
                const start = j;
                _ = try tlv(c, &j);
                try kids.append(a, try decodeFilter(a, c[start..j], depth + 1));
            }
            if (kids.items.len == 0 or (t == 0xa2 and kids.items.len != 1)) return error.Malformed;
            return .{ .kind = switch (t) {
                0xa0 => .@"and",
                0xa1 => .@"or",
                else => .not,
            }, .children = kids.items };
        },
        0x87 => return .{ .kind = .present, .attr = c },
        0xa3, 0xa5, 0xa6, 0xa8 => {
            var j: usize = 0;
            const t1, const attr = try tlv(c, &j);
            const t2, const val = try tlv(c, &j);
            if (t1 != 0x04 or t2 != 0x04 or j != c.len) return error.Malformed;
            return .{ .kind = switch (t) {
                0xa3 => .equality,
                0xa5 => .ge,
                0xa6 => .le,
                else => .approx,
            }, .attr = attr, .value = val };
        },
        0xa4 => {
            var j: usize = 0;
            const t1, const attr = try tlv(c, &j);
            const t2, const seq = try tlv(c, &j);
            if (t1 != 0x04 or t2 != 0x30 or j != c.len or seq.len == 0) return error.Malformed;
            var n: Node = .{ .kind = .substrings, .attr = attr };
            var any: std.ArrayList([]const u8) = .empty;
            var k: usize = 0;
            var last: u8 = 0x7f;
            var count: usize = 0;
            while (k < seq.len) : (count += 1) {
                const pt, const pv = try tlv(seq, &k);
                switch (pt) {
                    0x80 => if (count != 0) return error.Malformed else {
                        n.value = pv;
                    },
                    0x81 => if (last == 0x82) return error.Malformed else try any.append(a, pv),
                    0x82 => if (k != seq.len) return error.Malformed else {
                        n.final = pv;
                    },
                    else => return error.Malformed,
                }
                last = pt;
            }
            n.any = any.items;
            return n;
        },
        // Extensible match: not generated; a damaged text may make one.
        0xa9 => return .{ .kind = .present, .attr = "" },
        else => return error.Malformed,
    }
}

fn sameNode(a: Node, b: Node) bool {
    if (a.kind != b.kind or !std.mem.eql(u8, a.attr, b.attr) or !std.mem.eql(u8, a.value, b.value)) return false;
    if (!std.mem.eql(u8, a.final, b.final) or a.any.len != b.any.len or a.children.len != b.children.len) return false;
    for (a.any, b.any) |x, y| if (!std.mem.eql(u8, x, y)) return false;
    for (a.children, b.children) |x, y| if (!sameNode(x, y)) return false;
    return true;
}

const FilterLabel = enum { genuine, damaged_accepted, damaged_refused, composite, substrings };
const FilterMark = Marker(FilterLabel);

fn fuzzFilter(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const tree = try genNode(S, src, a, 1);
    var text: Writer.Allocating = .init(a);
    try render(S, src, &text.writer, tree);
    const t = text.written();
    var buf: [4096]u8 = undefined;
    if (t.len > buf.len) return;
    @memcpy(buf[0..t.len], t);
    const damaged = src.valueRangeAtMost(u8, 0, 2) == 0;
    const n = if (damaged) damage(src, &buf, t.len) else t.len;
    const input = buf[0..n];

    var out: Writer.Allocating = .init(a);
    const size = ldap.filterSize(input);
    ldap.writeFilter(&out.writer, input) catch |e| {
        if (e != error.InvalidFilter) return e;
        if (!damaged) return fail("generated filter refused: {s}", .{input});
        if (size) |_| return fail("filterSize accepts what writeFilter refuses: {s}", .{input}) else |_| {}
        if (out.written().len != 0) return fail("refused filter left {d} bytes written: {s}", .{ out.written().len, input });
        FilterMark.mark(.damaged_refused);
        return;
    };
    const want = size catch return fail("writeFilter accepts what filterSize refuses: {s}", .{input});
    if (want != out.written().len) return fail("filterSize {d}, written {d}: {s}", .{ want, out.written().len, input });
    const back = decodeFilter(a, out.written(), 1) catch return fail("malformed BER for {s}: {x}", .{ input, out.written() });
    if (damaged) {
        FilterMark.mark(.damaged_accepted);
        return;
    }
    FilterMark.mark(.genuine);
    switch (tree.kind) {
        .@"and", .@"or", .not => FilterMark.mark(.composite),
        .substrings => FilterMark.mark(.substrings),
        else => {},
    }
    if (!sameNode(tree, back)) return fail("{s} reads back as another filter: {x}", .{ input, out.written() });
}

// ── ldap-replies ────────────────────────────────────────────────────────────

/// `tag`, length, `content`, appended to `out`.
fn put(a: std.mem.Allocator, out: *std.ArrayList(u8), tag: u8, content: []const u8) !void {
    var w: Writer.Allocating = .init(a);
    try ber.writeHeader(&w.writer, tag, content.len);
    try out.appendSlice(a, w.written());
    try out.appendSlice(a, content);
}

fn message(a: std.mem.Allocator, out: *std.ArrayList(u8), id: i32, op: u8, body: []const u8) !void {
    var inner: std.ArrayList(u8) = .empty;
    var w: Writer.Allocating = .init(a);
    try ber.writeInt(&w.writer, 0x02, id);
    try inner.appendSlice(a, w.written());
    try put(a, &inner, op, body);
    try put(a, out, 0x30, inner.items);
}

fn result(a: std.mem.Allocator, code: u8, diag: []const u8) ![]const u8 {
    return resultReferral(a, code, diag, null);
}

/// An LDAPResult; `referral` (RFC 4511 §4.1.10) is written when not null,
/// even an empty list.
fn resultReferral(a: std.mem.Allocator, code: u8, diag: []const u8, referral: ?[]const []const u8) ![]const u8 {
    var b: std.ArrayList(u8) = .empty;
    try put(a, &b, 0x0a, &.{code});
    try put(a, &b, 0x04, "");
    try put(a, &b, 0x04, diag);
    if (referral) |uris| {
        var list: std.ArrayList(u8) = .empty;
        for (uris) |u| try put(a, &list, 0x04, u);
        try put(a, &b, 0xa3, list.items);
    }
    return b.items;
}

const GenEntry = struct { dn: []const u8, attrs: []const struct { []const u8, []const []const u8 } };

const RepliesLabel = enum { genuine, damaged_ok, damaged_error, references, unsolicited, done_referral, done_referral_empty };
const RepliesMark = Marker(RepliesLabel);

fn fuzzReplies(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var stream: std.ArrayList(u8) = .empty;
    try message(a, &stream, 1, 0x61, try result(a, 0, ""));
    var entries: std.ArrayList(GenEntry) = .empty;
    var refs: std.ArrayList([]const u8) = .empty;
    for (0..@as(usize, src.valueRangeAtMost(u8, 0, 5))) |_| switch (src.valueRangeAtMost(u8, 0, 5)) {
        0, 1, 2 => {
            const attrs = try a.alloc(struct { []const u8, []const []const u8 }, @as(usize, src.valueRangeAtMost(u8, 0, 3)));
            var body: std.ArrayList(u8) = .empty;
            const dn = try genValue(S, src, a, 0);
            try put(a, &body, 0x04, dn);
            var list: std.ArrayList(u8) = .empty;
            for (attrs) |*at| {
                const vals = try a.alloc([]const u8, @as(usize, src.valueRangeAtMost(u8, 0, 3)));
                for (vals) |*v| v.* = try genValue(S, src, a, 0);
                at.* = .{ try genAttr(S, src, a), vals };
                var set: std.ArrayList(u8) = .empty;
                for (vals) |v| try put(a, &set, 0x04, v);
                var pa: std.ArrayList(u8) = .empty;
                try put(a, &pa, 0x04, at[0]);
                try put(a, &pa, 0x31, set.items);
                try put(a, &list, 0x30, pa.items);
            }
            try put(a, &body, 0x30, list.items);
            try message(a, &stream, 2, 0x64, body.items);
            try entries.append(a, .{ .dn = dn, .attrs = attrs });
        },
        3 => {
            const uri = try genValue(S, src, a, 1);
            var body: std.ArrayList(u8) = .empty;
            try put(a, &body, 0x04, uri);
            try message(a, &stream, 2, 0x73, body.items);
            try refs.append(a, uri);
        },
        4 => {
            // Unsolicited, naming another OID: skipped by the client.
            var body: std.ArrayList(u8) = .empty;
            try body.appendSlice(a, try result(a, 0, ""));
            try put(a, &body, 0x8a, "1.2.3");
            try message(a, &stream, 0, 0x78, body.items);
            RepliesMark.mark(.unsolicited);
        },
        else => try message(a, &stream, 9, 0x65, try result(a, 0, "")), // another id's
    };
    // success, size limit exceeded, referral (with URLs, with an empty list, or without)
    const code: u8 = switch (src.valueRangeAtMost(u8, 0, 3)) {
        0 => 0,
        1 => 4,
        else => 10,
    };
    var done_refs: ?[]const []const u8 = null;
    if (src.valueRangeAtMost(u8, 0, 2) != 0) {
        const list = try a.alloc([]const u8, @as(usize, src.valueRangeAtMost(u8, 0, 3)));
        for (list) |*u| u.* = try genValue(S, src, a, 0);
        done_refs = list;
    }
    try message(a, &stream, 2, 0x65, try resultReferral(a, code, "d", done_refs));

    const damaged = src.valueRangeAtMost(u8, 0, 2) == 0;
    const bytes = try a.dupe(u8, stream.items);
    const n = if (damaged) damage(src, bytes, bytes.len) else bytes.len;
    var rd = std.Io.Reader.fixed(bytes[0..n]);
    var out: [512]u8 = undefined;
    var wr = std.Io.Writer.fixed(&out);
    var c = ldap.Client.init(&rd, &wr);
    // The client's own buffers come from `gpa`, so a leak shows.
    const outcome = run: {
        const b = c.bindSimple(gpa, "", "") catch |e| break :run e;
        if (!damaged and b.code != .success) return fail("bind: {t}", .{b.code});
        var res = c.search(gpa, .{ .base = "dc=x", .scope = .whole_subtree }) catch |e| break :run e;
        defer res.deinit();
        if (damaged) break :run {};
        if (res.entries.len != entries.items.len) return fail("{d} entries, sent {d}", .{ res.entries.len, entries.items.len });
        for (res.entries, entries.items) |got, want| {
            if (!std.mem.eql(u8, got.dn, want.dn)) return fail("dn {x}, sent {x}", .{ got.dn, want.dn });
            if (got.attributes.len != want.attrs.len) return fail("{d} attributes, sent {d}", .{ got.attributes.len, want.attrs.len });
            for (got.attributes, want.attrs) |ga, wa| {
                if (!std.mem.eql(u8, ga.type, wa[0]) or ga.values.len != wa[1].len) return fail("attribute {s} differs", .{wa[0]});
                for (ga.values, wa[1]) |x, y| if (!std.mem.eql(u8, x, y)) return fail("value {x}, sent {x}", .{ x, y });
            }
        }
        if (res.references.len != refs.items.len) return fail("{d} references, sent {d}", .{ res.references.len, refs.items.len });
        for (res.references, refs.items) |x, y| if (!std.mem.eql(u8, x, y)) return fail("reference {x}, sent {x}", .{ x, y });
        if (@backingInt(res.done.code) != code) return fail("done {t}, sent {d}", .{ res.done.code, code });
        if (refs.items.len != 0) RepliesMark.mark(.references);
        const want_refs: []const []const u8 = done_refs orelse &.{};
        if (res.done.referrals.len != want_refs.len) return fail("{d} referral URLs, sent {d}", .{ res.done.referrals.len, want_refs.len });
        for (res.done.referrals, want_refs) |x, y| if (!std.mem.eql(u8, x, y)) return fail("referral {x}, sent {x}", .{ x, y });
        if (want_refs.len != 0) RepliesMark.mark(.done_referral);
        if (done_refs != null and want_refs.len == 0) RepliesMark.mark(.done_referral_empty);
    };
    if (outcome) |_| {
        if (damaged) RepliesMark.mark(.damaged_ok) else RepliesMark.mark(.genuine);
    } else |e| {
        if (!damaged) return fail("genuine stream: {t}", .{e});
        RepliesMark.mark(.damaged_error);
    }
}

// ── driver ──────────────────────────────────────────────────────────────────

test "fuzz driver: LDAP_FUZZ (filter)" {
    try fuzz_driver.run(fuzzFilter, .{ .prefix = "LDAP_FUZZ", .name = "ldap-filter" });
}

test "fuzz driver: LDAP_FUZZ (replies)" {
    try fuzz_driver.run(fuzzReplies, .{ .prefix = "LDAP_FUZZ", .name = "ldap-replies" });
}

test "fuzz harness: filter, 600 seeds, reaches every outcome" {
    try FilterMark.reach(fuzzFilter, "ldap-filter", 600);
}

test "fuzz harness: replies, 600 seeds, reaches every outcome" {
    try RepliesMark.reach(fuzzReplies, "ldap-replies", 600);
}

fn smith(comptime harness: anytype) fn (void, *std.testing.Smith) anyerror!void {
    return struct {
        fn f(_: void, sm: *std.testing.Smith) anyerror!void {
            try harness(std.testing.Smith, sm, testing.allocator);
        }
    }.f;
}

test "fuzz: filter and replies never panic" {
    try testing.fuzz({}, smith(fuzzFilter), .{});
    try testing.fuzz({}, smith(fuzzReplies), .{});
}
