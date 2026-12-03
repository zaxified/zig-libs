// SPDX-License-Identifier: MIT

//! Types of the extensions that ship with the server (contrib) and have a
//! binary form: hstore, ltree, lquery, ltxtquery, cube, citext. Their OIDs
//! are given out when the extension is created, so they come through a
//! `Registry` (`load` by name, or `add` with `.{ .extension = … }`). Forms
//! observed on the pinned server (send functions called directly, binary
//! COPY into a table, input and output functions on chosen literals); none
//! of their code was read.
//!
//! hstore binary: the pair count (i32), then per pair the key's length
//! (i32) and bytes, the value's length (i32, negative: NULL) and bytes.
//! Both inputs keep the first of repeated keys and order the pairs by key
//! length, then by the key's bytes. Text `"a"=>NULL, "b"=>"1"` (`"` and `\`
//! escaped with `\`); text input also takes unquoted words and `NULL` in
//! any case.
//!
//! ltree, lquery, ltxtquery binary: a version byte (1) and the text. The
//! server checks their syntax (an ltree label's letters are the database
//! locale's); here the text passes through, as json's does.
//!
//! cube binary: a header (u32: bit 31 a point, the rest the dimension, at
//! most 100), then the coordinates as float8: one corner for a point, two
//! for a box. Text `(1, 2),(3, 4)`, `(1, 2)` for a point or a box whose
//! corners are equal; text input takes `x, y`, `(x, y)`, `(…),(…)` and
//! `[(…),(…)]`, and makes a point of equal corners.
//!
//! citext binary is its text (`Value.text`).

const std = @import("std");
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const scalar = @import("scalar.zig");
const Error = scalar.Error;

/// An extension type with a codec here, by its type name.
pub const Extension = enum {
    hstore,
    ltree,
    lquery,
    ltxtquery,
    cube,
    citext,

    /// The send function that marks the extension's own type (a type of
    /// the same name made by someone else has another).
    pub fn sendFunction(e: Extension) []const u8 {
        return switch (e) {
            .hstore => "hstore_send",
            .ltree => "ltree_send",
            .lquery => "lquery_send",
            .ltxtquery => "ltxtq_send",
            .cube => "cube_send",
            .citext => "citextsend",
        };
    }

    pub fn fromName(name: []const u8) ?Extension {
        return std.meta.stringToEnum(Extension, name);
    }
};

fn isSpace(c: u8) bool {
    return switch (c) {
        ' ', '\t', '\n', '\r', 0x0b, 0x0c => true,
        else => false,
    };
}

// ── hstore ─────────────────────────────────────────────────────────────────

pub const Pair = struct { key: []const u8, value: ?[]const u8 };

pub const Hstore = struct {
    /// By key length, then key bytes; each key once.
    pairs: []const Pair,
};

/// The most pairs the server's binary input takes.
pub const max_pairs = 26843545;

fn pairLess(_: void, x: Pair, y: Pair) bool {
    if (x.key.len != y.key.len) return x.key.len < y.key.len;
    return std.mem.order(u8, x.key, y.key) == .lt;
}

/// Sorts stably and keeps the first pair of each key.
fn normalisePairs(ps: []Pair) []Pair {
    std.mem.sort(Pair, ps, {}, pairLess);
    var n: usize = 0;
    for (ps) |p| {
        if (n > 0 and std.mem.eql(u8, ps[n - 1].key, p.key)) continue;
        ps[n] = p;
        n += 1;
    }
    return ps[0..n];
}

fn writeHstoreString(w: *Writer, s: []const u8) Writer.Error!void {
    try w.writeByte('"');
    var start: usize = 0;
    for (s, 0..) |c, i| if (c == '"' or c == '\\') {
        try w.writeAll(s[start..i]);
        try w.writeByte('\\');
        start = i;
    };
    try w.writeAll(s[start..]);
    try w.writeByte('"');
}

pub const hstore = struct {
    pub fn decodeBinary(gpa: Allocator, b: []const u8) (Error || Allocator.Error)!Hstore {
        if (b.len < 4) return error.InvalidBinary;
        const n = std.mem.readInt(i32, b[0..4], .big);
        // A pair takes at least 8 bytes (two lengths).
        if (n < 0 or n > max_pairs or @as(usize, @intCast(n)) > (b.len - 4) / 8) return error.InvalidBinary;
        const pairs = try gpa.alloc(Pair, @intCast(n));
        var i: usize = 4;
        for (pairs) |*p| {
            const key = try lengthPrefixed(b, &i) orelse return error.InvalidBinary;
            const val = try lengthPrefixed(b, &i);
            // NUL is not text: the server's encoding check refuses it.
            if (std.mem.indexOfScalar(u8, key, 0) != null) return error.InvalidBinary;
            if (val) |v| if (std.mem.indexOfScalar(u8, v, 0) != null) return error.InvalidBinary;
            p.* = .{ .key = key, .value = val };
        }
        if (i != b.len) return error.InvalidBinary;
        return .{ .pairs = normalisePairs(pairs) };
    }

    /// An i32 length (negative: null) and that many bytes.
    fn lengthPrefixed(b: []const u8, i: *usize) Error!?[]const u8 {
        if (b.len - i.* < 4) return error.InvalidBinary;
        const len = std.mem.readInt(i32, b[i.*..][0..4], .big);
        i.* += 4;
        if (len < 0) return null;
        if (b.len - i.* < @as(usize, @intCast(len))) return error.InvalidBinary;
        const s = b[i.*..][0..@intCast(len)];
        i.* += s.len;
        return s;
    }

    pub fn encodeBinary(w: *Writer, h: Hstore) Writer.Error!void {
        if (h.pairs.len > std.math.maxInt(i32)) @panic("pgtypes: an hstore with more than 2^31-1 pairs");
        try w.writeInt(i32, @intCast(h.pairs.len), .big);
        for (h.pairs) |p| {
            if (p.key.len > std.math.maxInt(i32)) @panic("pgtypes: an hstore key past 2^31-1 bytes");
            try w.writeInt(i32, @intCast(p.key.len), .big);
            try w.writeAll(p.key);
            if (p.value) |v| {
                if (v.len > std.math.maxInt(i32)) @panic("pgtypes: an hstore value past 2^31-1 bytes");
                try w.writeInt(i32, @intCast(v.len), .big);
                try w.writeAll(v);
            } else try w.writeInt(i32, -1, .big);
        }
    }

    /// Reads the server's text input form (the output form included).
    pub fn decodeText(gpa: Allocator, s: []const u8) (Error || Allocator.Error)!Hstore {
        if (std.mem.indexOfScalar(u8, s, 0) != null) return error.InvalidText;
        var bytes: std.ArrayList(u8) = .empty;
        defer bytes.deinit(gpa);
        const Raw = struct { k0: usize, k1: usize, v0: usize, v1: usize, null_value: bool };
        var raws: std.ArrayList(Raw) = .empty;
        defer raws.deinit(gpa);
        var i: usize = 0;
        while (true) {
            while (i < s.len and isSpace(s[i])) i += 1;
            if (i == s.len) break;
            // The key: quoted, or a word up to `=` or white space.
            const k0 = bytes.items.len;
            if (s[i] == '"') {
                i = try quoted(gpa, s, i, &bytes);
            } else {
                if (s[i] == '=') return error.InvalidText;
                try word(gpa, s, &i, &bytes, "=");
            }
            const k1 = bytes.items.len;
            while (i < s.len and isSpace(s[i])) i += 1;
            if (i + 1 >= s.len or s[i] != '=' or s[i + 1] != '>') return error.InvalidText;
            i += 2;
            while (i < s.len and isSpace(s[i])) i += 1;
            if (i == s.len) return error.InvalidText;
            const v0 = bytes.items.len;
            var null_value = false;
            if (s[i] == '"') {
                i = try quoted(gpa, s, i, &bytes);
            } else {
                try word(gpa, s, &i, &bytes, ",");
                // `NULL` in any case, escapes or not (`NU\LL` too, observed).
                null_value = std.ascii.eqlIgnoreCase(bytes.items[v0..], "null");
            }
            try raws.append(gpa, .{ .k0 = k0, .k1 = k1, .v0 = v0, .v1 = bytes.items.len, .null_value = null_value });
            while (i < s.len and isSpace(s[i])) i += 1;
            if (i == s.len) break;
            if (s[i] != ',') return error.InvalidText;
            i += 1;
        }
        const all = try gpa.dupe(u8, bytes.items);
        const pairs = try gpa.alloc(Pair, raws.items.len);
        for (pairs, raws.items) |*p, r| p.* = .{ .key = all[r.k0..r.k1], .value = if (r.null_value) null else all[r.v0..r.v1] };
        return .{ .pairs = normalisePairs(pairs) };
    }

    /// A `"…"` string at `s[i]` (`\` escapes any byte), appended to `out`;
    /// returns the index after it.
    fn quoted(gpa: Allocator, s: []const u8, start: usize, out: *std.ArrayList(u8)) (Error || Allocator.Error)!usize {
        var i = start + 1;
        while (true) {
            if (i == s.len) return error.InvalidText;
            const c = s[i];
            if (c == '\\') {
                if (i + 1 == s.len) return error.InvalidText;
                try out.append(gpa, s[i + 1]);
                i += 2;
            } else if (c == '"') {
                return i + 1;
            } else {
                try out.append(gpa, c);
                i += 1;
            }
        }
    }

    /// An unquoted word: its first byte whatever it is (`a=>,b` is the
    /// value `,b`, observed), then up to white space, the end or a byte of
    /// `stop` (`\` escapes any byte).
    fn word(gpa: Allocator, s: []const u8, i: *usize, out: *std.ArrayList(u8), stop: []const u8) (Error || Allocator.Error)!void {
        var first = true;
        while (i.* < s.len and !isSpace(s[i.*]) and (first or std.mem.indexOfScalar(u8, stop, s[i.*]) == null)) {
            first = false;
            if (s[i.*] == '\\') {
                if (i.* + 1 == s.len) return error.InvalidText;
                try out.append(gpa, s[i.* + 1]);
                i.* += 2;
            } else {
                try out.append(gpa, s[i.*]);
                i.* += 1;
            }
        }
    }

    pub fn formatText(w: *Writer, h: Hstore) Writer.Error!void {
        for (h.pairs, 0..) |p, k| {
            if (k > 0) try w.writeAll(", ");
            try writeHstoreString(w, p.key);
            try w.writeAll("=>");
            if (p.value) |v| try writeHstoreString(w, v) else try w.writeAll("NULL");
        }
    }
};

// ── ltree, lquery, ltxtquery ───────────────────────────────────────────────

/// The three ltree types: a version byte, then the text (passed through).
pub const ltree = struct {
    pub const version: u8 = 1;

    pub fn decodeBinary(b: []const u8) Error![]const u8 {
        if (b.len < 1 or b[0] != version) return error.InvalidBinary;
        return b[1..];
    }

    pub fn encodeBinary(w: *Writer, s: []const u8) Writer.Error!void {
        try w.writeByte(version);
        try w.writeAll(s);
    }
};

// ── cube ───────────────────────────────────────────────────────────────────

pub const Cube = struct {
    /// A point's coordinates, or a box's first corner then its second.
    coords: []const f64,
    point: bool,

    pub fn dim(c: Cube) usize {
        return if (c.point) c.coords.len else c.coords.len / 2;
    }

    /// A point, or a box whose corners are equal (printed as a point).
    fn isPointLike(c: Cube) bool {
        if (c.point) return true;
        const d = c.dim();
        for (c.coords[0..d], c.coords[d..]) |x, y| if (x != y) return false;
        return true;
    }
};

pub const max_cube_dim = 100;

pub const cube = struct {
    pub fn decodeBinary(gpa: Allocator, b: []const u8) (Error || Allocator.Error)!Cube {
        if (b.len < 4) return error.InvalidBinary;
        const h = std.mem.readInt(u32, b[0..4], .big);
        const d = h & 0x7fff_ffff;
        const point = h >> 31 == 1;
        if (d > max_cube_dim) return error.InvalidBinary;
        const n: usize = if (point) d else 2 * d;
        if (b.len != 4 + 8 * n) return error.InvalidBinary;
        const coords = try gpa.alloc(f64, n);
        for (coords, 0..) |*c, i| c.* = @bitCast(std.mem.readInt(u64, b[4 + 8 * i ..][0..8], .big));
        return .{ .coords = coords, .point = point };
    }

    pub fn encodeBinary(w: *Writer, c: Cube) Writer.Error!void {
        if (!c.point and c.coords.len % 2 != 0) @panic("pgtypes: a cube box with an odd number of coordinates");
        if (c.dim() > 0x7fff_ffff) @panic("pgtypes: a cube of more than 2^31-1 dimensions");
        try w.writeInt(u32, @as(u32, @intCast(c.dim())) | @as(u32, @intFromBool(c.point)) << 31, .big);
        for (c.coords) |x| try w.writeInt(u64, @bitCast(x), .big);
    }

    /// Reads the server's text input form (the output form included).
    pub fn decodeText(gpa: Allocator, s: []const u8) (Error || Allocator.Error)!Cube {
        var p: Parser = .{ .s = s };
        var first: std.ArrayList(f64) = .empty;
        defer first.deinit(gpa);
        var second: std.ArrayList(f64) = .empty;
        defer second.deinit(gpa);
        var box = false;
        p.skip();
        if (p.eat('[')) {
            try p.corner(gpa, &first);
            if (!p.eat(',')) return error.InvalidText;
            try p.corner(gpa, &second);
            if (!p.eat(']')) return error.InvalidText;
            box = true;
        } else if (p.peek() == '(') {
            try p.corner(gpa, &first);
            if (p.eat(',')) {
                try p.corner(gpa, &second);
                box = true;
            }
        } else {
            try p.list(gpa, &first);
            if (first.items.len == 0) return error.InvalidText;
        }
        p.skip();
        if (p.i != s.len) return error.InvalidText;
        if (first.items.len > max_cube_dim) return error.InvalidText;
        if (box and second.items.len != first.items.len) return error.InvalidText;
        const equal = box and for (first.items, second.items) |x, y| {
            if (x != y) break false;
        } else true;
        if (!box or equal) return .{ .coords = try gpa.dupe(f64, first.items), .point = true };
        const coords = try gpa.alloc(f64, 2 * first.items.len);
        @memcpy(coords[0..first.items.len], first.items);
        @memcpy(coords[first.items.len..], second.items);
        return .{ .coords = coords, .point = false };
    }

    const Parser = struct {
        s: []const u8,
        i: usize = 0,

        fn skip(p: *Parser) void {
            while (p.i < p.s.len and isSpace(p.s[p.i])) p.i += 1;
        }

        fn peek(p: *Parser) ?u8 {
            p.skip();
            return if (p.i < p.s.len) p.s[p.i] else null;
        }

        fn eat(p: *Parser, c: u8) bool {
            if (p.peek() != c) return false;
            p.i += 1;
            return true;
        }

        /// `( list )`, the list possibly empty.
        fn corner(p: *Parser, gpa: Allocator, out: *std.ArrayList(f64)) (Error || Allocator.Error)!void {
            if (!p.eat('(')) return error.InvalidText;
            if (p.eat(')')) return;
            try p.list(gpa, out);
            if (!p.eat(')')) return error.InvalidText;
        }

        /// Numbers separated by `,` (float8's text form each).
        fn list(p: *Parser, gpa: Allocator, out: *std.ArrayList(f64)) (Error || Allocator.Error)!void {
            while (true) {
                p.skip();
                const start = p.i;
                while (p.i < p.s.len and !isSpace(p.s[p.i]) and std.mem.indexOfScalar(u8, ",()[]", p.s[p.i]) == null) p.i += 1;
                if (p.i == start) return error.InvalidText;
                const x = try number(p.s[start..p.i]);
                try out.append(gpa, x);
                if (out.items.len > max_cube_dim) return error.InvalidText;
                // A `,` before `(` is the one between two corners.
                const save = p.i;
                if (!p.eat(',')) return;
                if (p.peek() == '(') {
                    p.i = save;
                    return;
                }
            }
        }
    };

    /// A coordinate as float8's text input reads it: `nan`, `inf`,
    /// `infinity` in any case and with a sign, an exponent `e` or `E`; out
    /// of range (overflow, or underflow to zero) refused.
    fn number(t: []const u8) Error!f64 {
        const neg = t.len > 0 and t[0] == '-';
        const body = if (t.len > 0 and (t[0] == '-' or t[0] == '+')) t[1..] else t;
        if (std.ascii.eqlIgnoreCase(body, "nan")) return std.math.nan(f64);
        if (std.ascii.eqlIgnoreCase(body, "inf") or std.ascii.eqlIgnoreCase(body, "infinity")) return if (neg) -std.math.inf(f64) else std.math.inf(f64);
        if (body.len == 0) return error.InvalidText;
        var nonzero = false;
        var mantissa = true;
        for (body) |c| switch (c) {
            '1'...'9' => nonzero = nonzero or mantissa,
            '0', '.', '-', '+' => {},
            'e', 'E' => mantissa = false,
            else => return error.InvalidText,
        };
        const v = std.fmt.parseFloat(f64, t) catch return error.InvalidText;
        if (std.math.isInf(v) or (v == 0 and nonzero)) return error.InvalidText;
        return v;
    }

    pub fn formatText(w: *Writer, c: Cube) Writer.Error!void {
        if (!c.point and c.coords.len % 2 != 0) @panic("pgtypes: a cube box with an odd number of coordinates");
        const d = c.dim();
        try corner(w, c.coords[0..d]);
        if (!c.isPointLike()) {
            try w.writeByte(',');
            try corner(w, c.coords[d..]);
        }
    }

    fn corner(w: *Writer, xs: []const f64) Writer.Error!void {
        try w.writeByte('(');
        for (xs, 0..) |x, i| {
            if (i > 0) try w.writeAll(", ");
            try scalar.float8.formatText(w, x);
        }
        try w.writeByte(')');
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn hText(a: Allocator, s: []const u8) ![]u8 {
    var aw: Writer.Allocating = .init(a);
    try hstore.formatText(&aw.writer, try hstore.decodeText(a, s));
    return aw.written();
}

fn cText(a: Allocator, s: []const u8) ![]u8 {
    var aw: Writer.Allocating = .init(a);
    try cube.formatText(&aw.writer, try cube.decodeText(a, s));
    return aw.written();
}

test "hstore: text input and output (observed)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = [_][2][]const u8{
        .{ "b=>1, aa=>2, a=>3", "\"a\"=>\"3\", \"b\"=>\"1\", \"aa\"=>\"2\"" },
        .{ "a=>1, a=>2", "\"a\"=>\"1\"" },
        .{ "a=>NULL", "\"a\"=>NULL" },
        .{ "a=>null", "\"a\"=>NULL" },
        .{ "a=>NuLl", "\"a\"=>NULL" },
        .{ "a=>\"NULL\"", "\"a\"=>\"NULL\"" },
        .{ "a=>NULLx", "\"a\"=>\"NULLx\"" },
        .{ "\"a b\"=>\"c\\\"d\\\\e\"", "\"a b\"=>\"c\\\"d\\\\e\"" },
        .{ "a => b", "\"a\"=>\"b\"" },
        .{ "a=>b,", "\"a\"=>\"b\"" },
        .{ ",a=>b", "\",a\"=>\"b\"" },
        .{ "a=>b,,c=>d", "\"a\"=>\"b\", \",c\"=>\"d\"" },
        .{ "", "" },
        .{ "  ", "" },
        .{ "a\\=b=>c", "\"a=b\"=>\"c\"" },
        .{ "a\"b=>c", "\"a\\\"b\"=>\"c\"" },
        .{ "\"a\\b\"=>c", "\"ab\"=>\"c\"" },
        .{ "a=>'b'", "\"a\"=>\"'b'\"" },
        .{ "a,b=>c", "\"a,b\"=>\"c\"" },
        .{ "a=>b,c=>d,", "\"a\"=>\"b\", \"c\"=>\"d\"" },
        .{ "a=>b=>c", "\"a\"=>\"b=>c\"" },
        .{ "a=>b ,c=>d", "\"a\"=>\"b\", \"c\"=>\"d\"" },
        .{ "a=>b, ,c=>d", "\"a\"=>\"b\", \",c\"=>\"d\"" },
        .{ "a =>b", "\"a\"=>\"b\"" },
        .{ "a\\ b=>c", "\"a b\"=>\"c\"" },
        .{ "a=>b\\,c", "\"a\"=>\"b,c\"" },
        .{ "\"\"=>\"\"", "\"\"=>\"\"" },
        .{ "NULL=>1", "\"NULL\"=>\"1\"" },
        .{ "a=>b\n,c=>d", "\"a\"=>\"b\", \"c\"=>\"d\"" },
        .{ "a>b=>c", "\"a>b\"=>\"c\"" },
        .{ "a=>b>c", "\"a\"=>\"b>c\"" },
        .{ "\xc3\xa9=>\xc3\xbc", "\"\xc3\xa9\"=>\"\xc3\xbc\"" },
        .{ "a=>,b=>c", "\"a\"=>\",b=>c\"" },
        .{ "a=>NU\\LL", "\"a\"=>NULL" },
        .{ "a=>\"b\",", "\"a\"=>\"b\"" },
        .{ "\"a\" => \"b\"", "\"a\"=>\"b\"" },
        .{ "a=>b,\"c\"=>d", "\"a\"=>\"b\", \"c\"=>\"d\"" },
    };
    for (cases) |c| try testing.expectEqualStrings(c[1], try hText(a, c[0]));
    for ([_][]const u8{ "a=>", "=>b", "\"a\"=>\"b\" \"c\"=>\"d\"", "a=b", "k=>\"\"\"", "a=>b c", "\"a\"x=>b", "a=>\"b\"x", "a= >b", "a=>\\", "a\x00=>b" }) |bad| {
        try testing.expectError(error.InvalidText, hstore.decodeText(a, bad));
    }
}

test "hstore: binary (the server's send and receive, observed)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // hstore_send of 'b=>1, a=>NULL, "x y"=>"q\"z", a=>2'.
    const bin = "\x00\x00\x00\x03" ++ "\x00\x00\x00\x01a\xff\xff\xff\xff" ++ "\x00\x00\x00\x01b\x00\x00\x00\x011" ++ "\x00\x00\x00\x03x y\x00\x00\x00\x03q\"z";
    const h = try hstore.decodeText(a, "b=>1, a=>NULL, \"x y\"=>\"q\\\"z\", a=>2");
    var aw: Writer.Allocating = .init(a);
    try hstore.encodeBinary(&aw.writer, h);
    try testing.expectEqualSlices(u8, bin, aw.written());
    // Receive sorts stably and keeps the first of a repeated key; any
    // negative value length is NULL.
    const r = try hstore.decodeBinary(a, "\x00\x00\x00\x03" ++ "\x00\x00\x00\x01b\x00\x00\x00\x011" ++ "\x00\x00\x00\x01a\xff\xff\xff\xfe" ++ "\x00\x00\x00\x01b\x00\x00\x00\x013");
    var tw: Writer.Allocating = .init(a);
    try hstore.formatText(&tw.writer, r);
    try testing.expectEqualStrings("\"a\"=>NULL, \"b\"=>\"1\"", tw.written());
    for ([_][]const u8{
        "\x00\x00\x00\x01\xff\xff\xff\xff\x00\x00\x00\x011", // a NULL key
        "\xff\xff\xff\xff",
        "\x00\x00\x00\x02\x00\x00\x00\x01a\x00\x00\x00\x011",
        "\x00\x00\x00\x01\x00\x00\x00\x01a\x00\x00\x00\x011\x00",
        "\x00\x00\x00\x01\x00\x00\x00\x03a\x00b\x00\x00\x00\x011", // NUL in a key
    }) |bad| try testing.expectError(error.InvalidBinary, hstore.decodeBinary(a, bad));
}

test "cube: text and binary (observed)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = [_][3][]const u8{
        .{ "(1,2),(1,2)", "(1, 2)", "\x80\x00\x00\x02\x3f\xf0\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00\x00\x00\x00\x00" },
        .{ "1,2", "(1, 2)", "\x80\x00\x00\x02\x3f\xf0\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00\x00\x00\x00\x00" },
        .{ "1", "(1)", "\x80\x00\x00\x01\x3f\xf0\x00\x00\x00\x00\x00\x00" },
        .{ "[(1,2),(3,4)]", "(1, 2),(3, 4)", "\x00\x00\x00\x02\x3f\xf0\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00\x00\x00\x00\x00\x40\x08\x00\x00\x00\x00\x00\x00\x40\x10\x00\x00\x00\x00\x00\x00" },
        .{ "( 1 , 2 ) , ( 3 , 4 )", "(1, 2),(3, 4)", "\x00\x00\x00\x02\x3f\xf0\x00\x00\x00\x00\x00\x00\x40\x00\x00\x00\x00\x00\x00\x00\x40\x08\x00\x00\x00\x00\x00\x00\x40\x10\x00\x00\x00\x00\x00\x00" },
        .{ "()", "()", "\x80\x00\x00\x00" },
        .{ "(1e3,-2.5E-3)", "(1000, -0.0025)", "\x80\x00\x00\x02\x40\x8f\x40\x00\x00\x00\x00\x00\xbf\x64\x7a\xe1\x47\xae\x14\x7b" },
        .{ "(nan)", "(NaN)", "\x80\x00\x00\x01\x7f\xf8\x00\x00\x00\x00\x00\x00" },
        .{ "(inf),(-infinity)", "(Infinity),(-Infinity)", "\x00\x00\x00\x01\x7f\xf0\x00\x00\x00\x00\x00\x00\xff\xf0\x00\x00\x00\x00\x00\x00" },
        .{ "(1e308),(1e-320)", "(1e+308),(1e-320)", "\x00\x00\x00\x01\x7f\xe1\xcc\xf3\x85\xeb\xc8\xa0\x00\x00\x00\x00\x00\x00\x07\xe8" },
        .{ "-0", "(-0)", "\x80\x00\x00\x01\x80\x00\x00\x00\x00\x00\x00\x00" },
        .{ "+1", "(1)", "\x80\x00\x00\x01\x3f\xf0\x00\x00\x00\x00\x00\x00" },
        .{ ".5", "(0.5)", "\x80\x00\x00\x01\x3f\xe0\x00\x00\x00\x00\x00\x00" },
        .{ "5.", "(5)", "\x80\x00\x00\x01\x40\x14\x00\x00\x00\x00\x00\x00" },
    };
    for (cases) |c| {
        try testing.expectEqualStrings(c[1], try cText(a, c[0]));
        var aw: Writer.Allocating = .init(a);
        try cube.encodeBinary(&aw.writer, try cube.decodeText(a, c[0]));
        try testing.expectEqualSlices(u8, c[2], aw.written());
        var tw: Writer.Allocating = .init(a);
        try cube.formatText(&tw.writer, try cube.decodeBinary(a, c[2]));
        try testing.expectEqualStrings(c[1], tw.written());
    }
    try testing.expectEqualStrings("(1, 2),(3, 4)", try cText(a, "(1,2) ,(3,4)"));
    try testing.expectEqualStrings("(Infinity, -Infinity, NaN)", try cText(a, "(INF, -Inf, NaN)"));
    for ([_][]const u8{ "(1e-400)", "(0x10)", "(1_0)", "(-)", "[(1,2)]", "1,2,(3,4)", "(1,(2))", "(1,2),(3)", "(1),(2,3)", "", "(1,2)x", "(1,2),(3,4),(5,6)", "((1))", "1e400", "(1,,2)", "(,)" }) |bad| {
        try testing.expectError(error.InvalidText, cube.decodeText(a, bad));
    }
    // Binary input: a box with equal corners stays a box (printed as a
    // point), reversed corners stay, 100 dimensions and not 101.
    var tw: Writer.Allocating = .init(a);
    try cube.formatText(&tw.writer, try cube.decodeBinary(a, "\x00\x00\x00\x01\x3f\xf0\x00\x00\x00\x00\x00\x00\x3f\xf0\x00\x00\x00\x00\x00\x00"));
    try testing.expectEqualStrings("(1)", tw.written());
    var hundred: [4 + 800]u8 = @splat(0);
    std.mem.writeInt(u32, hundred[0..4], 0x8000_0064, .big);
    try testing.expectEqual(@as(usize, 100), (try cube.decodeBinary(a, &hundred)).dim());
    std.mem.writeInt(u32, hundred[0..4], 0x8000_0065, .big);
    try testing.expectError(error.InvalidBinary, cube.decodeBinary(a, &hundred));
    try testing.expectError(error.InvalidBinary, cube.decodeBinary(a, "\x40\x00\x00\x02"));
    try testing.expectError(error.InvalidBinary, cube.decodeBinary(a, "\x00\x00\x00\x01\x00"));
}

test "ltree family: a version byte, then the text" {
    try testing.expectEqualStrings("a.b", try ltree.decodeBinary("\x01a.b"));
    try testing.expectEqualStrings("", try ltree.decodeBinary("\x01"));
    try testing.expectError(error.InvalidBinary, ltree.decodeBinary("\x02a"));
    try testing.expectError(error.InvalidBinary, ltree.decodeBinary(""));
    try testing.expectEqual(Extension.ltxtquery, Extension.fromName("ltxtquery").?);
    try testing.expectEqual(@as(?Extension, null), Extension.fromName("seg"));
}
