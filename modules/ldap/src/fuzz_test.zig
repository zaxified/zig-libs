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
//! - `ldap-ops` (2026-12-05): a `Client` runs a SASL bind step, the five write operations,
//!   an extended operation, WhoAmI, Password Modify and a paged search over a generated
//!   reply stream (response controls, serverSaslCreds, responseName/Value, the paging
//!   control and its cookie, result referrals), maybe damaged. Oracle: the genuine stream
//!   gives back exactly what was generated; a damaged one never panics or leaks.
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

// ── ldap-ops ────────────────────────────────────────────────────────────────

/// An LDAPMessage with the optional `controls [0]` after the operation.
fn messageCtl(a: std.mem.Allocator, out: *std.ArrayList(u8), id: i32, op: u8, body: []const u8, ctls: []const ldap.Control) !void {
    var inner: std.ArrayList(u8) = .empty;
    var w: Writer.Allocating = .init(a);
    try ber.writeInt(&w.writer, 0x02, id);
    try inner.appendSlice(a, w.written());
    try put(a, &inner, op, body);
    var cw: Writer.Allocating = .init(a);
    try ldap.controls.writeControls(&cw.writer, ctls);
    try inner.appendSlice(a, cw.written());
    try put(a, out, 0x30, inner.items);
}

const result_codes = [_]u8{ 0, 1, 2, 4, 5, 6, 10, 14, 16, 19, 32, 34, 49, 50, 53, 68 };

fn genControls(comptime S: type, src: *S, a: std.mem.Allocator) ![]const ldap.Control {
    const list = try a.alloc(ldap.Control, @as(usize, src.valueRangeAtMost(u8, 0, 2)));
    for (list) |*c| c.* = .{
        .oid = try genValue(S, src, a, 1),
        .critical = src.value(bool),
        .value = if (src.value(bool)) try genValue(S, src, a, 0) else null,
    };
    return list;
}

fn sameControls(x: []const ldap.Control, y: []const ldap.Control) bool {
    if (x.len != y.len) return false;
    for (x, y) |p, q| {
        if (!std.mem.eql(u8, p.oid, q.oid) or p.critical != q.critical) return false;
        if ((p.value == null) != (q.value == null)) return false;
        if (p.value) |v| if (!std.mem.eql(u8, v, q.value.?)) return false;
    }
    return true;
}

fn extendedMsg(a: std.mem.Allocator, out: *std.ArrayList(u8), id: i32, code: u8, name: ?[]const u8, value: ?[]const u8, ctls: []const ldap.Control) !void {
    var body: std.ArrayList(u8) = .empty;
    try body.appendSlice(a, try result(a, code, "e"));
    if (name) |s| try put(a, &body, 0x8a, s);
    if (value) |s| try put(a, &body, 0x8b, s);
    try messageCtl(a, out, id, 0x78, body.items, ctls);
}

const OpsLabel = enum { genuine, damaged_ok, damaged_error, sasl_creds, sasl_in_progress, ext_name, ext_controls, passwd_generated, paged_multi, paged_no_control, refused_code };
const OpsMark = Marker(OpsLabel);

/// A `Client` runs one SASL step, the five write operations, an arbitrary
/// extended operation, WhoAmI, Password Modify and a paged search over a
/// generated reply stream (controls, serverSaslCreds, responseName/Value,
/// the paging control with its cookie), maybe damaged. Oracle: the genuine
/// stream gives back exactly what was generated; a damaged one ends in a
/// result or an error, never a panic or a leak.
fn fuzzOps(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var stream: std.ArrayList(u8) = .empty;

    // 1: bind step
    const sasl_code: u8 = if (src.value(bool)) 14 else result_codes[src.index(result_codes.len)];
    const sasl_creds: ?[]const u8 = if (src.value(bool)) try genValue(S, src, a, 0) else null;
    {
        var body: std.ArrayList(u8) = .empty;
        try body.appendSlice(a, try result(a, sasl_code, "s"));
        if (sasl_creds) |s| try put(a, &body, 0x87, s);
        try message(a, &stream, 1, 0x61, body.items);
    }
    // 2..6: add, modify, delete, modifyDN, compare
    const op_tags = [_]u8{ 0x69, 0x67, 0x6b, 0x6d, 0x6f };
    var codes: [5]u8 = undefined;
    var dns: [5][]const u8 = undefined;
    for (&codes, &dns, op_tags, 0..) |*code, *dn, tag, i| {
        code.* = result_codes[src.index(result_codes.len)];
        dn.* = try genValue(S, src, a, 0);
        var refs: ?[]const []const u8 = null;
        if (src.valueRangeAtMost(u8, 0, 3) == 0) {
            const list = try a.alloc([]const u8, @as(usize, src.valueRangeAtMost(u8, 0, 2)));
            for (list) |*u| u.* = try genValue(S, src, a, 0);
            refs = list;
        }
        var body: std.ArrayList(u8) = .empty;
        try put(a, &body, 0x0a, &.{code.*});
        try put(a, &body, 0x04, dn.*);
        try put(a, &body, 0x04, "w");
        if (refs) |l| {
            var inner: std.ArrayList(u8) = .empty;
            for (l) |u| try put(a, &inner, 0x04, u);
            try put(a, &body, 0xa3, inner.items);
        }
        try messageCtl(a, &stream, @intCast(2 + i), tag, body.items, try genControls(S, src, a));
    }
    // 7: an extended operation, with name, value and controls
    const ext_code = result_codes[src.index(result_codes.len)];
    const ext_name: ?[]const u8 = if (src.value(bool)) try genValue(S, src, a, 1) else null;
    const ext_value: ?[]const u8 = if (src.value(bool)) try genValue(S, src, a, 0) else null;
    const ext_ctls = try genControls(S, src, a);
    try extendedMsg(a, &stream, 7, ext_code, ext_name, ext_value, ext_ctls);
    // 8: WhoAmI
    const who_code: u8 = if (src.valueRangeAtMost(u8, 0, 3) == 0) 50 else 0;
    const who_value: ?[]const u8 = if (src.value(bool)) try genValue(S, src, a, 0) else null;
    try extendedMsg(a, &stream, 8, who_code, null, who_value, &.{});
    // 9: Password Modify: no value, an empty sequence, or genPasswd
    const pw_kind = src.valueRangeAtMost(u8, 0, 2);
    const gen_pw = try genValue(S, src, a, 0);
    {
        var inner: std.ArrayList(u8) = .empty;
        if (pw_kind == 2) try put(a, &inner, 0x80, gen_pw);
        var value: std.ArrayList(u8) = .empty;
        try put(a, &value, 0x30, inner.items);
        try extendedMsg(a, &stream, 9, 0, null, if (pw_kind == 0) null else value.items, &.{});
    }
    // 10..: pages of a paged search
    const pages = 1 + @as(usize, src.valueRangeAtMost(u8, 0, 2));
    var total: usize = 0;
    var last_ctls: []const ldap.Control = &.{};
    var paged_missing = false;
    for (0..pages) |p| {
        for (0..@as(usize, src.valueRangeAtMost(u8, 0, 2))) |_| {
            var body: std.ArrayList(u8) = .empty;
            try put(a, &body, 0x04, try genValue(S, src, a, 0));
            try put(a, &body, 0x30, "");
            try message(a, &stream, @intCast(10 + p), 0x64, body.items);
            total += 1;
        }
        const last = p + 1 == pages;
        var ctls: std.ArrayList(ldap.Control) = .empty;
        try ctls.appendSlice(a, try genControls(S, src, a));
        for (ctls.items) |*c| if (std.mem.eql(u8, c.oid, ldap.controls.oid.paged_results)) {
            c.oid = "1.2.3";
        };
        if (last and src.valueRangeAtMost(u8, 0, 3) == 0) {
            paged_missing = true;
        } else {
            const cookie = if (last) "" else try genValue(S, src, a, 1);
            var wv: Writer.Allocating = .init(a);
            try ldap.controls.paged.writeValue(&wv.writer, src.valueRangeAtMost(u31, 0, 100000), cookie);
            try ctls.append(a, .{ .oid = ldap.controls.oid.paged_results, .value = wv.written() });
        }
        last_ctls = ctls.items;
        try messageCtl(a, &stream, @intCast(10 + p), 0x65, try result(a, 0, ""), ctls.items);
    }

    const damaged = src.valueRangeAtMost(u8, 0, 2) == 0;
    const bytes = try a.dupe(u8, stream.items);
    const n = if (damaged) damage(src, bytes, bytes.len) else bytes.len;
    var rd = std.Io.Reader.fixed(bytes[0..n]);
    var out: [1024]u8 = undefined;
    var wr = std.Io.Writer.fixed(&out);
    var c = ldap.Client.init(&rd, &wr);
    const outcome = run: {
        {
            var r = c.bindSasl(gpa, .{ .mechanism = "X", .credentials = "c" }) catch |e| break :run e;
            defer r.deinit(gpa);
            if (!damaged) {
                if (@backingInt(r.result.code) != sasl_code) return fail("sasl code {t}, sent {d}", .{ r.result.code, sasl_code });
                if ((r.server_creds == null) != (sasl_creds == null)) return fail("serverSaslCreds presence", .{});
                if (sasl_creds) |s| {
                    if (!std.mem.eql(u8, s, r.server_creds.?)) return fail("serverSaslCreds {x}, sent {x}", .{ r.server_creds.?, s });
                    OpsMark.mark(.sasl_creds);
                }
                if (sasl_code == 14) OpsMark.mark(.sasl_in_progress);
            }
        }
        for (0..5) |i| {
            const res = switch (i) {
                0 => c.add(gpa, .{ .dn = "a", .attributes = &.{} }),
                1 => c.modify(gpa, .{ .dn = "a", .changes = &.{} }),
                2 => c.delete(gpa, .{ .dn = "a" }),
                3 => c.modifyDn(gpa, .{ .dn = "a", .new_rdn = "b=c" }),
                else => c.compare(gpa, .{ .dn = "a", .attribute = "b", .value = "c" }),
            } catch |e| break :run e;
            if (!damaged) {
                if (@backingInt(res.code) != codes[i]) return fail("op {d}: code {t}, sent {d}", .{ i, res.code, codes[i] });
                const want = dns[i][0..@min(dns[i].len, 256)];
                if (!std.mem.eql(u8, res.matched_dn, want)) return fail("op {d}: matchedDN {x}, sent {x}", .{ i, res.matched_dn, want });
            }
        }
        {
            var r = c.extended(gpa, .{ .name = "1.2.3" }) catch |e| break :run e;
            defer r.deinit();
            if (!damaged) {
                if (@backingInt(r.result.code) != ext_code) return fail("ext code {t}, sent {d}", .{ r.result.code, ext_code });
                if ((r.name == null) != (ext_name == null) or (r.value == null) != (ext_value == null)) return fail("ext name/value presence", .{});
                if (ext_name) |s| {
                    if (!std.mem.eql(u8, s, r.name.?)) return fail("responseName {x}, sent {x}", .{ r.name.?, s });
                    OpsMark.mark(.ext_name);
                }
                if (ext_value) |s| if (!std.mem.eql(u8, s, r.value.?)) return fail("responseValue {x}, sent {x}", .{ r.value.?, s });
                if (!sameControls(r.controls, ext_ctls)) return fail("ext controls differ", .{});
                if (ext_ctls.len != 0) OpsMark.mark(.ext_controls);
            }
        }
        {
            var r = c.whoAmI(gpa) catch |e| break :run e;
            defer r.deinit();
            if (!damaged) {
                const want: []const u8 = if (who_code == 0) (who_value orelse "") else "";
                if (!std.mem.eql(u8, r.authz_id, want)) return fail("authzId {x}, sent {x}", .{ r.authz_id, want });
                if (who_code != 0) OpsMark.mark(.refused_code);
            }
        }
        {
            var r = c.passwordModify(gpa, .{ .user_identity = "u", .new_password = "p" }) catch |e| break :run e;
            defer r.deinit();
            if (!damaged) {
                if (pw_kind == 2) {
                    const g = r.generated_password orelse return fail("genPasswd lost", .{});
                    if (!std.mem.eql(u8, g, gen_pw)) return fail("genPasswd {x}, sent {x}", .{ g, gen_pw });
                    OpsMark.mark(.passwd_generated);
                } else if (r.generated_password != null) return fail("genPasswd invented", .{});
            }
        }
        {
            var r = c.searchPaged(gpa, .{ .base = "dc=x", .scope = .whole_subtree }, 5) catch |e| break :run e;
            defer r.deinit();
            if (!damaged) {
                if (r.entries.len != total) return fail("{d} entries, sent {d}", .{ r.entries.len, total });
                if (!sameControls(r.controls, last_ctls)) return fail("last page's controls differ", .{});
                if (pages > 1) OpsMark.mark(.paged_multi);
                if (paged_missing) OpsMark.mark(.paged_no_control);
            }
        }
    };
    if (outcome) |_| {
        if (damaged) OpsMark.mark(.damaged_ok) else OpsMark.mark(.genuine);
    } else |e| {
        if (!damaged) return fail("genuine stream: {t}", .{e});
        OpsMark.mark(.damaged_error);
    }
}

// ── driver ──────────────────────────────────────────────────────────────────

test "fuzz driver: LDAP_FUZZ (filter)" {
    try fuzz_driver.run(fuzzFilter, .{ .prefix = "LDAP_FUZZ", .name = "ldap-filter" });
}

test "fuzz driver: LDAP_FUZZ (replies)" {
    try fuzz_driver.run(fuzzReplies, .{ .prefix = "LDAP_FUZZ", .name = "ldap-replies" });
}

test "fuzz driver: LDAP_FUZZ (ops)" {
    try fuzz_driver.run(fuzzOps, .{ .prefix = "LDAP_FUZZ", .name = "ldap-ops" });
}

test "fuzz harness: ops, 600 seeds, reaches every outcome" {
    try OpsMark.reach(fuzzOps, "ldap-ops", 600);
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
    try testing.fuzz({}, smith(fuzzOps), .{});
}
