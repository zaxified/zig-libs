// SPDX-License-Identifier: MIT

//! tsvector and tsquery, the full text search types. Their forms were
//! observed on the pinned server (its send functions called directly, its
//! input and output functions on chosen literals); none of its code was
//! read.
//!
//! tsvector binary: the lexeme count (i32), then per lexeme its word
//! (NUL-terminated), the position count (u16) and the positions (u16 each:
//! the weight in the top two bits, A = 3 … D = 0, the position below).
//! Text: the lexemes separated by a space, each quoted (`'` doubled, `\`
//! doubled), then `:` and the positions, `,`-separated, each followed by its
//! weight letter unless D: `'a' 'b':1,3A 'it''s':2C`.
//!
//! Text input normalises a tsvector, and so does `decodeText`: lexemes in
//! byte order, each once (a repeated word's positions joined); positions
//! ascending, each once (the heavier weight kept), at most the first 256; a
//! position past 16383 is 16383, 0 is refused. The server's binary input
//! only sorts the lexemes (a repeated word stays), wants each lexeme's
//! positions strictly ascending and takes position 0; such a value's text is
//! not what text input makes of it. The copies of a repeated word keep their
//! input order here; the server's sort is not stable and leaves them in an
//! order of its own from about a dozen lexemes on (observed): reproducing it
//! would mean copying its sort. The server never sends such a value.
//!
//! tsquery binary: the item count (i32), then the items in prefix order,
//! an operator's right operand before its left one: an operand is 1, its
//! weights (u8: A 8, B 4, C 2, D 1), its prefix flag (u8) and its word
//! (NUL-terminated); an operator is 2 and its code (u8: 1 `!`, 2 `&`, 3 `|`,
//! 4 phrase, then the phrase's distance as u16). Text: operands quoted as in
//! a tsvector, then `:` with `*` for a prefix and the weight letters A to D;
//! operators ` & `, ` | `, ` <-> ` (distance 1), ` <N> `, `!`; a child is
//! parenthesised `( … )` when it binds looser than its parent, and a phrase
//! on the right of a phrase too (`&` and `|` lose their grouping in text).
//! Binary input takes a prefix flag other than 1 as set, an operand of
//! 2047 bytes (text input: 2046) and any run of `!`; text input takes at
//! most 32 operators pending at one parenthesis level, so the server's text
//! of a longer run of `!` does not read back.

const std = @import("std");
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const scalar = @import("scalar.zig");
const Error = scalar.Error;

pub const Weight = enum(u2) { d = 0, c = 1, b = 2, a = 3 };

pub const Position = struct {
    /// 1 to `max_position` (0 too after binary input).
    pos: u14,
    weight: Weight = .d,
};

pub const Lexeme = struct {
    word: []const u8,
    /// Ascending, each position once, at most `max_positions`.
    positions: []const Position = &.{},
};

pub const TsVector = struct {
    /// In byte order; each word once, except after binary input, which
    /// keeps a repeated word (in its order).
    lexemes: []const Lexeme,
};

/// The longest word of a tsvector, or operand of a tsquery in binary, in bytes.
pub const max_vector_word = 2047;
/// The longest operand of a tsquery in text input, in bytes.
pub const max_query_word = 2046;
pub const max_position = 16383;
pub const max_positions = 256;
/// The largest phrase distance (`<16384>`).
pub const max_distance = 16384;
/// Operators waiting for their operands at one parenthesis level of a
/// tsquery's text (the server's "tsquery is too complex" past it: in
/// practice 32 `!` in a row).
pub const max_pending = 32;

fn isSpace(c: u8) bool {
    return switch (c) {
        ' ', '\t', '\n', '\r', 0x0b, 0x0c => true,
        else => false,
    };
}

/// A word quoted the server's way: `'`, the word with `'` and `\` doubled, `'`.
fn writeQuoted(w: *Writer, word: []const u8) Writer.Error!void {
    try w.writeByte('\'');
    var start: usize = 0;
    for (word, 0..) |c, i| if (c == '\'' or c == '\\') {
        try w.writeAll(word[start .. i + 1]);
        try w.writeByte(c);
        start = i + 1;
    };
    try w.writeAll(word[start..]);
    try w.writeByte('\'');
}

/// A word may not hold NUL: both binary forms end it with one.
fn checkWord(word: []const u8) void {
    if (std.mem.indexOfScalar(u8, word, 0) != null) @panic("pgtypes: a tsvector/tsquery word holds a NUL byte");
}

fn checkCount(n: usize) void {
    if (n > std.math.maxInt(i32)) @panic("pgtypes: a tsvector/tsquery with more than 2^31-1 entries");
}

/// The NUL-terminated string at `b[i.*..]`.
fn cstring(b: []const u8, i: *usize) Error![]const u8 {
    const end = std.mem.indexOfScalarPos(u8, b, i.*, 0) orelse return error.InvalidBinary;
    const s = b[i.*..end];
    i.* = end + 1;
    return s;
}

fn lexLess(_: void, x: Lexeme, y: Lexeme) bool {
    return std.mem.order(u8, x.word, y.word) == .lt;
}

fn posLess(_: void, x: Position, y: Position) bool {
    return x.pos < y.pos;
}

/// Sorts and dedupes positions in place (the heavier weight kept), then
/// keeps the first `max_positions`.
fn normalisePositions(ps: []Position) []Position {
    std.sort.pdq(Position, ps, {}, posLess);
    var n: usize = 0;
    for (ps) |p| {
        if (n > 0 and ps[n - 1].pos == p.pos) {
            if (@backingInt(p.weight) > @backingInt(ps[n - 1].weight)) ps[n - 1].weight = p.weight;
            continue;
        }
        ps[n] = p;
        n += 1;
    }
    return ps[0..@min(n, max_positions)];
}

pub const tsvector = struct {
    pub fn decodeBinary(gpa: Allocator, b: []const u8) (Error || Allocator.Error)!TsVector {
        if (b.len < 4) return error.InvalidBinary;
        const n = std.mem.readInt(i32, b[0..4], .big);
        // A lexeme takes at least 3 bytes: NUL and the position count.
        if (n < 0 or @as(usize, @intCast(n)) > (b.len - 4) / 3) return error.InvalidBinary;
        const lexemes = try gpa.alloc(Lexeme, @intCast(n));
        var i: usize = 4;
        for (lexemes) |*lx| {
            const word = try cstring(b, &i);
            if (word.len == 0 or word.len > max_vector_word) return error.InvalidBinary;
            if (b.len - i < 2) return error.InvalidBinary;
            const np = std.mem.readInt(u16, b[i..][0..2], .big);
            i += 2;
            if (np > max_positions or b.len - i < 2 * @as(usize, np)) return error.InvalidBinary;
            const ps = try gpa.alloc(Position, np);
            for (ps, 0..) |*p, j| {
                const raw = std.mem.readInt(u16, b[i..][0..2], .big);
                i += 2;
                p.* = .{ .pos = @truncate(raw), .weight = @fromBackingInt(@intCast(raw >> 14)) };
                if (j > 0 and ps[j - 1].pos >= p.pos) return error.InvalidBinary;
            }
            lx.* = .{ .word = word, .positions = ps };
        }
        if (i != b.len) return error.InvalidBinary;
        // Stable: a repeated word keeps its input order (the server's own order
        // for small inputs; past them its unstable sort differs, see the header).
        std.mem.sort(Lexeme, lexemes, {}, lexLess);
        return .{ .lexemes = lexemes };
    }

    pub fn encodeBinary(w: *Writer, v: TsVector) Writer.Error!void {
        checkCount(v.lexemes.len);
        try w.writeInt(i32, @intCast(v.lexemes.len), .big);
        for (v.lexemes) |lx| {
            checkWord(lx.word);
            if (lx.positions.len > std.math.maxInt(u16)) @panic("pgtypes: a tsvector lexeme with more than 65535 positions");
            try w.writeAll(lx.word);
            try w.writeByte(0);
            try w.writeInt(u16, @intCast(lx.positions.len), .big);
            for (lx.positions) |p| try w.writeInt(u16, @as(u16, @backingInt(p.weight)) << 14 | p.pos, .big);
        }
    }

    /// Reads the server's text input form (the output form included).
    pub fn decodeText(gpa: Allocator, s: []const u8) (Error || Allocator.Error)!TsVector {
        // A server's text never holds NUL; a word with one has no binary form.
        if (std.mem.indexOfScalar(u8, s, 0) != null) return error.InvalidText;
        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(gpa);
        const Raw = struct { start: usize, end: usize, pos_start: usize, pos_end: usize };
        var raws: std.ArrayList(Raw) = .empty;
        defer raws.deinit(gpa);
        var positions: std.ArrayList(Position) = .empty;
        defer positions.deinit(gpa);
        var i: usize = 0;
        while (true) {
            while (i < s.len and isSpace(s[i])) i += 1;
            if (i == s.len) break;
            const start = words.items.len;
            var colon = false;
            if (s[i] == '\'') {
                i += 1;
                while (true) {
                    if (i == s.len) return error.InvalidText;
                    const c = s[i];
                    if (c == '\\') {
                        if (i + 1 == s.len) return error.InvalidText;
                        try words.append(gpa, s[i + 1]);
                        i += 2;
                    } else if (c == '\'') {
                        if (i + 1 < s.len and s[i + 1] == '\'') {
                            try words.append(gpa, '\'');
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        try words.append(gpa, c);
                        i += 1;
                    }
                }
                if (words.items.len == start) return error.InvalidText;
                colon = i < s.len and s[i] == ':';
            } else {
                while (i < s.len and !isSpace(s[i])) {
                    const c = s[i];
                    if (c == '\\') {
                        if (i + 1 == s.len) return error.InvalidText;
                        try words.append(gpa, s[i + 1]);
                        i += 2;
                    } else if (c == ':' and words.items.len > start) {
                        colon = true;
                        break;
                    } else {
                        try words.append(gpa, c);
                        i += 1;
                    }
                }
            }
            if (words.items.len - start > max_vector_word) return error.InvalidText;
            const pos_start = positions.items.len;
            if (colon) {
                i += 1;
                while (true) {
                    if (i == s.len or !std.ascii.isDigit(s[i])) return error.InvalidText;
                    // The number saturates at 2^63-1, then is taken as a C
                    // int (its low 32 bits): a positive one past 16383 is
                    // 16383, any other keeps its low 14 bits (2^31+1 is 1,
                    // 2^32-1 is 16383); a position of 0 is refused (observed).
                    var v: i64 = 0;
                    var sat = false;
                    while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) {
                        if (sat) continue;
                        const m = @mulWithOverflow(v, 10);
                        const a = @addWithOverflow(m[0], s[i] - '0');
                        if (m[1] != 0 or a[1] != 0) {
                            v = std.math.maxInt(i64);
                            sat = true;
                        } else v = a[0];
                    }
                    const p: i32 = @truncate(v);
                    const low: u14 = if (p > max_position) max_position else @truncate(@as(u32, @bitCast(p)));
                    if (low == 0) return error.InvalidText;
                    var pos: Position = .{ .pos = low };
                    if (i < s.len) if (weightOf(s[i])) |wt| {
                        pos.weight = wt;
                        i += 1;
                        // One digit after a weight letter is passed over.
                        if (i < s.len and std.ascii.isDigit(s[i])) i += 1;
                    };
                    try positions.append(gpa, pos);
                    if (i < s.len and s[i] == ',') {
                        i += 1;
                        continue;
                    }
                    if (i == s.len or isSpace(s[i])) break;
                    return error.InvalidText;
                }
            }
            try raws.append(gpa, .{ .start = start, .end = words.items.len, .pos_start = pos_start, .pos_end = positions.items.len });
        }
        const word_bytes = try gpa.dupe(u8, words.items);
        const lexemes = try gpa.alloc(Lexeme, raws.items.len);
        const all_pos = try gpa.dupe(Position, positions.items);
        for (lexemes, raws.items) |*lx, r| lx.* = .{ .word = word_bytes[r.start..r.end], .positions = all_pos[r.pos_start..r.pos_end] };
        std.sort.pdq(Lexeme, lexemes, {}, lexLess);
        // Join repeated words, each run's positions gathered after the first's.
        var n: usize = 0;
        var k: usize = 0;
        while (k < lexemes.len) {
            var e = k + 1;
            var count = lexemes[k].positions.len;
            while (e < lexemes.len and std.mem.eql(u8, lexemes[e].word, lexemes[k].word)) : (e += 1) count += lexemes[e].positions.len;
            const ps = try gpa.alloc(Position, count);
            var at: usize = 0;
            for (lexemes[k..e]) |lx| {
                @memcpy(ps[at..][0..lx.positions.len], lx.positions);
                at += lx.positions.len;
            }
            lexemes[n] = .{ .word = lexemes[k].word, .positions = normalisePositions(ps) };
            n += 1;
            k = e;
        }
        return .{ .lexemes = lexemes[0..n] };
    }

    pub fn formatText(w: *Writer, v: TsVector) Writer.Error!void {
        for (v.lexemes, 0..) |lx, k| {
            if (k > 0) try w.writeByte(' ');
            try writeQuoted(w, lx.word);
            for (lx.positions, 0..) |p, j| {
                try w.writeByte(if (j == 0) ':' else ',');
                try w.print("{d}", .{p.pos});
                switch (p.weight) {
                    .a => try w.writeByte('A'),
                    .b => try w.writeByte('B'),
                    .c => try w.writeByte('C'),
                    .d => {},
                }
            }
        }
    }
};

fn weightOf(c: u8) ?Weight {
    return switch (c) {
        'A', 'a' => .a,
        'B', 'b' => .b,
        'C', 'c' => .c,
        'D', 'd' => .d,
        else => null,
    };
}

pub const Operator = enum(u8) { not = 1, @"and" = 2, @"or" = 3, phrase = 4 };

pub const Operand = struct {
    word: []const u8,
    /// The weights it matches: A 8, B 4, C 2, D 1 (0: any).
    weights: u4 = 0,
    /// `:*`: matches words starting with `word`.
    prefix: bool = false,
};

pub const Item = union(enum) {
    operand: Operand,
    operator: struct {
        op: Operator,
        /// A phrase's distance (`<->` is 1); 0 for the others.
        distance: u16 = 0,
    },
};

pub const TsQuery = struct {
    /// In the wire's order: an operator, its right operand's items, then
    /// its left operand's. No items: the empty query.
    items: []const Item,
    /// Per item, as `link` sets them (decode does).
    links: []const Link,

    pub const Link = struct {
        /// The operator the item is an operand of (`items.len`: the root).
        parent: u32,
        /// A binary operator's left operand (its right one is the next item).
        left: u32 = 0,
    };
};

fn prio(it: Item) u8 {
    return switch (it) {
        .operand => 5,
        .operator => |o| switch (o.op) {
            .not => 4,
            .phrase => 3,
            .@"and" => 2,
            .@"or" => 1,
        },
    };
}

fn isBinary(it: Item) bool {
    return switch (it) {
        .operand => false,
        .operator => |o| o.op != .not,
    };
}

/// The links of `items` (in the wire's order), or null when they are not
/// one well-formed tree. `links` has `items.len` entries.
fn computeLinks(gpa: Allocator, items: []const Item, links: []TsQuery.Link) Allocator.Error!bool {
    if (items.len == 0) return true;
    if (items.len >= std.math.maxInt(u32)) return false;
    // From the end: an operand is a subtree; `!` takes the subtree on top,
    // a binary operator the two on top (its right operand above its left).
    var stack: std.ArrayList(u32) = .empty;
    defer stack.deinit(gpa);
    var i = items.len;
    while (i > 0) {
        i -= 1;
        const at: u32 = @intCast(i);
        links[i] = .{ .parent = @intCast(items.len) };
        switch (items[i]) {
            .operand => {},
            .operator => |o| if (o.op == .not) {
                const c = stack.pop() orelse return false;
                links[c].parent = at;
            } else {
                const r = stack.pop() orelse return false;
                const l = stack.pop() orelse return false;
                links[r].parent = at;
                links[l].parent = at;
                links[i].left = l;
            },
        }
        try stack.append(gpa, at);
    }
    return stack.items.len == 1;
}

/// A query from items in the wire's order, with its links; null when the
/// items are not one tree (an operator short of operands, operands left
/// over). The items are not copied.
pub fn link(gpa: Allocator, items: []const Item) Allocator.Error!?TsQuery {
    const links = try gpa.alloc(TsQuery.Link, items.len);
    if (!try computeLinks(gpa, items, links)) {
        gpa.free(links);
        return null;
    }
    return .{ .items = items, .links = links };
}

/// The links let `formatText` walk the tree without memory or recursion;
/// a query not made by decode or `link` is refused (checked, a panic)
/// unless every walk they allow ends: parents before their children, each
/// operand pointing back at its operator.
fn checkLinks(q: TsQuery) void {
    const n = q.items.len;
    if (q.links.len != n) @panic("pgtypes: a TsQuery whose links are not its items' (build it with tsquery.link)");
    if (n == 0) return;
    if (q.links[0].parent != n) @panic("pgtypes: a TsQuery whose links are not its items' (build it with tsquery.link)");
    for (q.items, q.links, 0..) |it, lk, i| {
        if (i > 0 and lk.parent >= i) @panic("pgtypes: a TsQuery whose links are not its items' (build it with tsquery.link)");
        switch (it) {
            .operand => {},
            .operator => |o| {
                const ok = i + 1 < n and q.links[i + 1].parent == i and
                    (o.op == .not or (lk.left > i + 1 and lk.left < n and q.links[lk.left].parent == i));
                if (!ok) @panic("pgtypes: a TsQuery whose links are not its items' (build it with tsquery.link)");
            },
        }
    }
}

fn needParens(parent: Item, child: Item, right: bool) bool {
    if (!isBinary(child)) return false;
    const pp = prio(parent);
    const cp = prio(child);
    return cp < pp or (right and cp == pp and parent.operator.op == .phrase);
}

pub const tsquery = struct {
    pub fn decodeBinary(gpa: Allocator, b: []const u8) (Error || Allocator.Error)!TsQuery {
        if (b.len < 4) return error.InvalidBinary;
        const n = std.mem.readInt(i32, b[0..4], .big);
        // An item takes at least 2 bytes (`!`).
        if (n < 0 or @as(usize, @intCast(n)) > (b.len - 4) / 2) return error.InvalidBinary;
        const items = try gpa.alloc(Item, @intCast(n));
        var i: usize = 4;
        for (items) |*it| {
            if (b.len - i < 2) return error.InvalidBinary;
            const kind = b[i];
            i += 1;
            switch (kind) {
                1 => {
                    if (b.len - i < 2) return error.InvalidBinary;
                    const weights = b[i];
                    const prefix = b[i + 1];
                    i += 2;
                    if (weights > 15) return error.InvalidBinary;
                    const word = try cstring(b, &i);
                    if (word.len == 0 or word.len > max_vector_word) return error.InvalidBinary;
                    it.* = .{ .operand = .{ .word = word, .weights = @intCast(weights), .prefix = prefix != 0 } };
                },
                2 => {
                    const op = std.enums.fromInt(Operator, b[i]) orelse return error.InvalidBinary;
                    i += 1;
                    var distance: u16 = 0;
                    if (op == .phrase) {
                        if (b.len - i < 2) return error.InvalidBinary;
                        distance = std.mem.readInt(u16, b[i..][0..2], .big);
                        i += 2;
                        if (distance > max_distance) return error.InvalidBinary;
                    }
                    it.* = .{ .operator = .{ .op = op, .distance = distance } };
                },
                else => return error.InvalidBinary,
            }
        }
        if (i != b.len) return error.InvalidBinary;
        return try link(gpa, items) orelse error.InvalidBinary;
    }

    pub fn encodeBinary(w: *Writer, q: TsQuery) Writer.Error!void {
        checkCount(q.items.len);
        try w.writeInt(i32, @intCast(q.items.len), .big);
        for (q.items) |it| switch (it) {
            .operand => |o| {
                checkWord(o.word);
                try w.writeAll(&.{ 1, o.weights, @intFromBool(o.prefix) });
                try w.writeAll(o.word);
                try w.writeByte(0);
            },
            .operator => |o| {
                try w.writeAll(&.{ 2, @backingInt(o.op) });
                if (o.op == .phrase) try w.writeInt(u16, o.distance, .big);
            },
        };
    }

    const Pending = struct { op: Operator, distance: u16 };

    /// Reads the server's text input form (the output form included).
    pub fn decodeText(gpa: Allocator, s: []const u8) (Error || Allocator.Error)!TsQuery {
        // A server's text never holds NUL; a word with one has no binary form.
        if (std.mem.indexOfScalar(u8, s, 0) != null) return error.InvalidText;
        var out: std.ArrayList(Item) = .empty;
        defer out.deinit(gpa);
        var words: std.ArrayList(u8) = .empty;
        defer words.deinit(gpa);
        // One operator stack per open parenthesis, `max_pending` deep each.
        var levels: std.ArrayList([max_pending]Pending) = .empty;
        defer levels.deinit(gpa);
        var depths: std.ArrayList(u8) = .empty;
        defer depths.deinit(gpa);
        try levels.append(gpa, undefined);
        try depths.append(gpa, 0);
        // Operand words are gathered in `words`; items hold offsets until the end.
        const Span = struct { start: usize, end: usize };
        var spans: std.ArrayList(Span) = .empty;
        defer spans.deinit(gpa);
        var want_operand = true;
        var i: usize = 0;
        while (true) {
            while (i < s.len and isSpace(s[i])) i += 1;
            if (i == s.len) break;
            const c = s[i];
            const top = levels.items.len - 1;
            if (want_operand) {
                switch (c) {
                    '!' => {
                        if (depths.items[top] == max_pending) return error.InvalidText;
                        levels.items[top][depths.items[top]] = .{ .op = .not, .distance = 0 };
                        depths.items[top] += 1;
                        i += 1;
                    },
                    '(' => {
                        try levels.append(gpa, undefined);
                        try depths.append(gpa, 0);
                        i += 1;
                    },
                    '&', '|', ')', '<', ':' => return error.InvalidText,
                    else => {
                        const start = words.items.len;
                        if (c == '\'') {
                            i += 1;
                            while (true) {
                                if (i == s.len) return error.InvalidText;
                                const d = s[i];
                                if (d == '\\') {
                                    if (i + 1 == s.len) return error.InvalidText;
                                    try words.append(gpa, s[i + 1]);
                                    i += 2;
                                } else if (d == '\'') {
                                    if (i + 1 < s.len and s[i + 1] == '\'') {
                                        try words.append(gpa, '\'');
                                        i += 2;
                                    } else {
                                        i += 1;
                                        break;
                                    }
                                } else {
                                    try words.append(gpa, d);
                                    i += 1;
                                }
                            }
                        } else {
                            while (i < s.len and !isSpace(s[i]) and std.mem.indexOfScalar(u8, "!&|()<:", s[i]) == null) {
                                if (s[i] == '\\') {
                                    if (i + 1 == s.len) return error.InvalidText;
                                    try words.append(gpa, s[i + 1]);
                                    i += 2;
                                } else {
                                    try words.append(gpa, s[i]);
                                    i += 1;
                                }
                            }
                        }
                        const len = words.items.len - start;
                        if (len == 0 or len > max_query_word) return error.InvalidText;
                        var operand: Operand = .{ .word = "" };
                        if (i < s.len and s[i] == ':') {
                            i += 1;
                            while (i < s.len) : (i += 1) {
                                if (s[i] == '*') {
                                    operand.prefix = true;
                                } else if (weightOf(s[i])) |wt| {
                                    operand.weights |= @as(u4, 1) << @backingInt(wt);
                                } else break;
                            }
                        }
                        try spans.append(gpa, .{ .start = start, .end = words.items.len });
                        try out.append(gpa, .{ .operand = operand });
                        want_operand = false;
                    },
                }
                continue;
            }
            const op: Pending = switch (c) {
                '&' => .{ .op = .@"and", .distance = 0 },
                '|' => .{ .op = .@"or", .distance = 0 },
                '<' => blk: {
                    if (i + 2 < s.len and s[i + 1] == '-' and s[i + 2] == '>') {
                        i += 2;
                        break :blk .{ .op = .phrase, .distance = 1 };
                    }
                    var j = i + 1;
                    var d: u32 = 0;
                    while (j < s.len and std.ascii.isDigit(s[j])) : (j += 1) d = @min(d * 10 + (s[j] - '0'), max_distance + 1);
                    if (j == i + 1 or j == s.len or s[j] != '>') return error.InvalidText;
                    if (d > max_distance) return error.InvalidText;
                    i = j;
                    break :blk .{ .op = .phrase, .distance = @intCast(d) };
                },
                ')' => {
                    if (top == 0) return error.InvalidText;
                    try popAll(gpa, &out, levels.items[top][0..depths.items[top]]);
                    _ = levels.pop();
                    _ = depths.pop();
                    i += 1;
                    continue;
                },
                else => return error.InvalidText,
            };
            i += 1;
            // Left-associative: what binds as tight or tighter is done.
            const p = prio(.{ .operator = .{ .op = op.op } });
            var d = depths.items[top];
            while (d > 0 and prio(.{ .operator = .{ .op = levels.items[top][d - 1].op } }) >= p) {
                d -= 1;
                const x = levels.items[top][d];
                try out.append(gpa, .{ .operator = .{ .op = x.op, .distance = x.distance } });
            }
            if (d == max_pending) return error.InvalidText;
            levels.items[top][d] = op;
            depths.items[top] = d + 1;
            want_operand = true;
        }
        if (levels.items.len != 1) return error.InvalidText;
        if (want_operand) {
            // Only blank text is the empty query; `!` or `a &` lack an operand.
            if (out.items.len != 0 or depths.items[0] != 0) return error.InvalidText;
            return .{ .items = &.{}, .links = &.{} };
        }
        try popAll(gpa, &out, levels.items[0][0..depths.items[0]]);
        // Postfix (left, right, operator) reversed is the wire's order.
        const word_bytes = try gpa.dupe(u8, words.items);
        const items = try gpa.alloc(Item, out.items.len);
        var w: usize = 0;
        for (out.items, 0..) |it, k| {
            items[out.items.len - 1 - k] = switch (it) {
                .operand => |o| blk: {
                    const sp = spans.items[w];
                    w += 1;
                    break :blk .{ .operand = .{ .word = word_bytes[sp.start..sp.end], .weights = o.weights, .prefix = o.prefix } };
                },
                else => it,
            };
        }
        return try link(gpa, items) orelse error.InvalidText;
    }

    fn popAll(gpa: Allocator, out: *std.ArrayList(Item), pending: []const Pending) Allocator.Error!void {
        var d = pending.len;
        while (d > 0) {
            d -= 1;
            try out.append(gpa, .{ .operator = .{ .op = pending[d].op, .distance = pending[d].distance } });
        }
    }

    pub fn formatText(w: *Writer, q: TsQuery) Writer.Error!void {
        checkLinks(q);
        const n: u32 = @intCast(q.items.len);
        if (n == 0) return;
        // Down to the leftmost operand, up to the operator, over to its
        // right operand: the links say where each step goes.
        var node: u32 = 0;
        var down = true;
        while (true) {
            if (down) {
                switch (q.items[node]) {
                    .operand => |o| {
                        try writeQuoted(w, o.word);
                        if (o.prefix or o.weights != 0) {
                            try w.writeByte(':');
                            if (o.prefix) try w.writeByte('*');
                            inline for (.{ .{ 8, 'A' }, .{ 4, 'B' }, .{ 2, 'C' }, .{ 1, 'D' } }) |wl| {
                                if (o.weights & wl[0] != 0) try w.writeByte(wl[1]);
                            }
                        }
                        down = false;
                    },
                    .operator => |o| if (o.op == .not) {
                        try w.writeByte('!');
                        if (needParens(q.items[node], q.items[node + 1], false)) try w.writeAll("( ");
                        node += 1;
                    } else {
                        const l = q.links[node].left;
                        if (needParens(q.items[node], q.items[l], false)) try w.writeAll("( ");
                        node = l;
                    },
                }
                continue;
            }
            const p = q.links[node].parent;
            if (p == n) return;
            const parent = q.items[p];
            switch (parent.operator.op) {
                .not => {
                    if (needParens(parent, q.items[node], false)) try w.writeAll(" )");
                    node = p;
                },
                else => |op| if (node == q.links[p].left) {
                    if (needParens(parent, q.items[node], false)) try w.writeAll(" )");
                    switch (op) {
                        .@"and" => try w.writeAll(" & "),
                        .@"or" => try w.writeAll(" | "),
                        .phrase => if (parent.operator.distance == 1) try w.writeAll(" <-> ") else try w.print(" <{d}> ", .{parent.operator.distance}),
                        .not => unreachable,
                    }
                    if (needParens(parent, q.items[p + 1], true)) try w.writeAll("( ");
                    node = p + 1;
                    down = true;
                } else {
                    if (needParens(parent, q.items[node], true)) try w.writeAll(" )");
                    node = p;
                },
            }
        }
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn rep(comptime c: u8, comptime n: usize) *const [n]u8 {
    const r = comptime blk: {
        const arr: [n]u8 = @splat(c);
        break :blk arr;
    };
    return &r;
}

fn repS(comptime s: []const u8, comptime n: usize) *const [s.len * n]u8 {
    const r = comptime blk: {
        var arr: [s.len * n]u8 = undefined;
        for (0..n) |k| @memcpy(arr[k * s.len ..][0..s.len], s);
        break :blk arr;
    };
    return &r;
}

fn vecText(a: Allocator, s: []const u8) ![]u8 {
    var aw: Writer.Allocating = .init(a);
    try tsvector.formatText(&aw.writer, try tsvector.decodeText(a, s));
    return aw.written();
}

fn queryText(a: Allocator, s: []const u8) ![]u8 {
    var aw: Writer.Allocating = .init(a);
    try tsquery.formatText(&aw.writer, try tsquery.decodeText(a, s));
    return aw.written();
}

test "tsvector: text input normalised as the server does (observed)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = [_][2][]const u8{
        .{ "'c' 'bb' 'a' 'ab' 'B'", "'B' 'a' 'ab' 'bb' 'c'" },
        .{ "'b':3A,1 'a' 'it''s':2C 'x\\\\y'", "'a' 'b':1,3A 'it''s':2C 'x\\\\y'" },
        .{ "a:16383,16384,20000", "'a':16383" },
        .{ "a:1,1A,1", "'a':1A" },
        .{ "a:5C,5", "'a':5C" },
        .{ "a:1A b:1 a:2", "'a':1A,2 'b':1" },
        .{ "a b a:1", "'a':1 'b'" },
        .{ " x\\'y 'p q' 'z\\\\w'  e\\ f ", "'e f' 'p q' 'x''y' 'z\\\\w'" },
        .{ "'a':1,2  'b' :3", "':3' 'a':1,2 'b'" },
        .{ "a:1a,2b,3c,4d", "'a':1A,2B,3C,4" },
        .{ "::1", "':':1" },
        .{ ":1", "':1'" },
        .{ "'a'b", "'a' 'b'" },
        .{ "a'b", "'a''b'" },
        .{ "a:1A2", "'a':1A" },
        .{ "a:12A3,4", "'a':4,12A" },
        .{ "a:1A2,3", "'a':1A,3" },
        .{ "a:01,002", "'a':1,2" },
        .{ "a:4294967297", "'a':1" },
        .{ "a:2147483647", "'a':16383" },
        .{ "a:99999999999", "'a':16383" },
        .{ "a\\:1", "'a:1'" },
        .{ "a&b c|d (e) <f> !g :h *i", "'!g' '(e)' '*i' ':h' '<f>' 'a&b' 'c|d'" },
        .{ "\n a \r", "'a'" },
        .{ "\x0b", "" },
        .{ "", "" },
        .{ "a\tb", "'a' 'b'" },
        .{ "'a\tb'", "'a\tb'" },
        .{ "'e\\'f'", "'e''f'" },
    };
    for (cases) |c| try testing.expectEqualStrings(c[1], try vecText(a, c[0]));
    for ([_][]const u8{
        "''",        "a:1A,", "a:",      "a\\",    "a:b",    "ab:c:1", "a:1x",  "a:1, 2", "'a':1'b'",
        "a:0",       "'a''",  "a:1AB",   "a:*",    "a:+1",   "a:1A2B", "a:1AA", "a:1Ab",  "a:2147483648",
        "a:1A23C,5", "a:1,b", "a:1A,,2", "a:1A:2", "a\x00b",
    }) |bad| {
        if (tsvector.decodeText(a, bad)) |v| {
            std.debug.print("accepted {s}: {any}\n", .{ bad, v });
            return error.TestUnexpectedResult;
        } else |e| try testing.expectEqual(error.InvalidText, e);
    }
    // 300 positions: the lowest 256 are kept, whatever the order.
    var aw: Writer.Allocating = .init(a);
    try aw.writer.writeAll("a:");
    var k: usize = 300;
    while (k > 0) : (k -= 1) try aw.writer.print("{d}{s}", .{ k, if (k > 1) "," else "" });
    const v = try tsvector.decodeText(a, aw.written());
    try testing.expectEqual(@as(usize, 256), v.lexemes[0].positions.len);
    try testing.expectEqual(@as(u14, 256), v.lexemes[0].positions[255].pos);
    // A word of 2047 bytes, not 2048.
    _ = try tsvector.decodeText(a, rep('x', 2047));
    try testing.expectError(error.InvalidText, tsvector.decodeText(a, rep('x', 2048)));
}

test "tsvector: binary (the server's send, observed)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bin = "\x00\x00\x00\x04" ++ "a\x00\x00\x00" ++ "b\x00\x00\x02\x00\x01\xc0\x03" ++ "it's\x00\x00\x01\x40\x02" ++ "x\\y\x00\x00\x00";
    const v = try tsvector.decodeBinary(a, bin);
    var aw: Writer.Allocating = .init(a);
    try tsvector.formatText(&aw.writer, v);
    try testing.expectEqualStrings("'a' 'b':1,3A 'it''s':2C 'x\\\\y'", aw.written());
    var bw: Writer.Allocating = .init(a);
    try tsvector.encodeBinary(&bw.writer, try tsvector.decodeText(a, aw.written()));
    try testing.expectEqualSlices(u8, bin, bw.written());
    try testing.expectEqual(@as(usize, 0), (try tsvector.decodeBinary(a, "\x00\x00\x00\x00")).lexemes.len);
    // Binary input sorts the lexemes stably and keeps a repeated word;
    // positions strictly ascending, 0 taken (all observed).
    const sorted = try tsvector.decodeBinary(a, "\x00\x00\x00\x04" ++ "b\x00\x00\x00" ++ "ab\x00\x00\x01\x40\x02" ++ "a\x00\x00\x00" ++ "ab\x00\x00\x01\x80\x00");
    var sw: Writer.Allocating = .init(a);
    try tsvector.formatText(&sw.writer, sorted);
    try testing.expectEqualStrings("'a' 'ab':2C 'ab':0B 'b'", sw.written());
    for ([_][]const u8{
        "\x00\x00\x00\x01a\x00\x00\x02\x00\x05\x00\x03", // positions out of order
        "\x00\x00\x00\x01a\x00\x00\x02\x00\x03\xc0\x03", // a position twice
        "\x00\x00\x00\x01\x00\x00\x00", // an empty word
        "\x00\x00\x00\x01a\x00\x00\x00\x00", // a byte past the end
        "\x00\x00\x00\x02a\x00\x00\x00", // a lexeme short
        "\xff\xff\xff\xff",
    }) |bad| try testing.expectError(error.InvalidBinary, tsvector.decodeBinary(a, bad));
    try testing.expectError(error.InvalidBinary, tsvector.decodeBinary(a, "\x00\x00\x00\x01a\x00\x00\x02\x00\x01"));
    try testing.expectError(error.InvalidBinary, tsvector.decodeBinary(a, "\x7f\xff\xff\xff"));
}

test "tsquery: text output and parenthesisation (observed)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = [_][2][]const u8{
        .{ "'a' & ( 'b' | !'c':*AB ) <-> 'd' <2> 'e'", "'a' & ( 'b' | !'c':*AB ) <-> 'd' <2> 'e'" },
        .{ "a | b & c", "'a' | 'b' & 'c'" },
        .{ "(a | b) & c", "( 'a' | 'b' ) & 'c'" },
        .{ "a <-> (b | c)", "'a' <-> ( 'b' | 'c' )" },
        .{ "!(a & b)", "!( 'a' & 'b' )" },
        .{ "!!a", "!!'a'" },
        .{ "a & b & c", "'a' & 'b' & 'c'" },
        .{ "a & (b & c)", "'a' & 'b' & 'c'" },
        .{ "a | (b | c)", "'a' | 'b' | 'c'" },
        .{ "a <-> b <-> c", "'a' <-> 'b' <-> 'c'" },
        .{ "a <-> (b <-> c)", "'a' <-> ( 'b' <-> 'c' )" },
        .{ "a <-> (b & c)", "'a' <-> ( 'b' & 'c' )" },
        .{ "!(a <-> b)", "!( 'a' <-> 'b' )" },
        .{ "!a <-> b", "!'a' <-> 'b'" },
        .{ "a:*", "'a':*" },
        .{ "a:A*B", "'a':*AB" },
        .{ "a:abcd", "'a':ABCD" },
        .{ "a:D", "'a':D" },
        .{ "'it''s' & x\\y", "'it''s' & 'xy'" },
        .{ "a <0> b", "'a' <0> 'b'" },
        .{ "a <16384> b", "'a' <16384> 'b'" },
        .{ "(a)", "'a'" },
        .{ "((a & b))", "'a' & 'b'" },
        .{ " a&b|c ", "'a' & 'b' | 'c'" },
        .{ "a&!b", "'a' & !'b'" },
        .{ "!(a | b) <-> !c", "!( 'a' | 'b' ) <-> !'c'" },
        .{ "a <-> !b", "'a' <-> !'b'" },
        .{ "!(!a)", "!!'a'" },
        .{ "(a <2> b) <-> c", "'a' <2> 'b' <-> 'c'" },
        .{ "a <-> (b <2> c)", "'a' <-> ( 'b' <2> 'c' )" },
        .{ "x\\y\\\\z", "'xy\\\\z'" },
        .{ "'x y'", "'x y'" },
        .{ "a<->b", "'a' <-> 'b'" },
        .{ "a<1>b", "'a' <-> 'b'" },
        .{ "'a\\\\b' & 'c''d' & e\\'f", "'a\\\\b' & 'c''d' & 'e''f'" },
        .{ "!a", "!'a'" },
        .{ "!!a & b", "!!'a' & 'b'" },
        .{ "(a & b) <-> (c | d)", "( 'a' & 'b' ) <-> ( 'c' | 'd' )" },
        .{ "a | b <-> c", "'a' | 'b' <-> 'c'" },
        .{ "a''b", "'a''''b'" },
        .{ "a*b", "'a*b'" },
        .{ "a>b", "'a>b'" },
        .{ "a:", "'a'" },
        .{ "a:*A*", "'a':*A" },
        .{ "a:**", "'a':*" },
        .{ "a:AA", "'a':A" },
        .{ "a<2>b", "'a' <2> 'b'" },
        .{ "a:*a", "'a':*A" },
        .{ "a\\ b", "'a b'" },
        .{ "'a':*", "'a':*" },
        .{ "a <02> b", "'a' <2> 'b'" },
        .{ "a:ab*", "'a':*AB" },
        .{ "a|b&c<->d", "'a' | 'b' & 'c' <-> 'd'" },
        .{ "!a|!b", "!'a' | !'b'" },
        .{ "  ", "" },
        .{ "", "" },
        .{ "a & " ++ rep('!', 31) ++ "b", "'a' & " ++ rep('!', 31) ++ "'b'" },
        .{ repS("!(", 40) ++ "a" ++ rep(')', 40), rep('!', 40) ++ "'a'" },
    };
    for (cases) |c| try testing.expectEqualStrings(c[1], try queryText(a, c[0]));
    for ([_][]const u8{
        "''",       "a & ''",   "a <16385> b", "a <-1> b",          "a b",                         "a:1",                                   "a:E",          "a<b",   "a < 2 > b",
        "a <- > b", "a & !",    "()",          "a & (b",            "a)",                          "!",                                     "a\\",          "'a'b",  "a <+2> b",
        "a <2 > b", "a < 2> b", "a!b",         "a(b",               "a)b",                         "a:*1",                                  "a:'",          "a ! b", "!a b",
        "'a' 'b'",  "a & & b",  "'a\x00'",     rep('!', 33) ++ "a", "a & " ++ rep('!', 32) ++ "b", "a | b & c <-> " ++ rep('!', 32) ++ "b", rep('x', 2047),
    }) |bad| {
        if (tsquery.decodeText(a, bad)) |q| {
            std.debug.print("accepted {s}: {any}\n", .{ bad, q.items });
            return error.TestUnexpectedResult;
        } else |e| try testing.expectEqual(error.InvalidText, e);
    }
    _ = try tsquery.decodeText(a, rep('x', 2046));
    _ = try tsquery.decodeText(a, rep('!', 32) ++ "a");
}

test "tsquery: binary (the server's send, observed) and deep trees" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = [_][2][]const u8{
        .{ "'a' & ( 'b' | !'c':*AB ) <-> 'd' <2> 'e'", "\x00\x00\x00\x0a\x02\x02\x02\x04\x00\x02\x01\x00\x00e\x00\x02\x04\x00\x01\x01\x00\x00d\x00\x02\x03\x02\x01\x01\x0c\x01c\x00\x01\x00\x00b\x00\x01\x00\x00a\x00" },
        .{ "'a' | 'b' & 'c'", "\x00\x00\x00\x05\x02\x03\x02\x02\x01\x00\x00c\x00\x01\x00\x00b\x00\x01\x00\x00a\x00" },
        .{ "a & (b & c)", "\x00\x00\x00\x05\x02\x02\x02\x02\x01\x00\x00c\x00\x01\x00\x00b\x00\x01\x00\x00a\x00" },
        .{ "a & b & c", "\x00\x00\x00\x05\x02\x02\x01\x00\x00c\x00\x02\x02\x01\x00\x00b\x00\x01\x00\x00a\x00" },
        .{ "!a", "\x00\x00\x00\x02\x02\x01\x01\x00\x00a\x00" },
        .{ "a <0> b", "\x00\x00\x00\x03\x02\x04\x00\x00\x01\x00\x00b\x00\x01\x00\x00a\x00" },
        .{ "", "\x00\x00\x00\x00" },
    };
    for (cases) |c| {
        var aw: Writer.Allocating = .init(a);
        try tsquery.encodeBinary(&aw.writer, try tsquery.decodeText(a, c[0]));
        try testing.expectEqualSlices(u8, c[1], aw.written());
        var tw: Writer.Allocating = .init(a);
        try tsquery.formatText(&tw.writer, try tsquery.decodeBinary(a, c[1]));
        try testing.expectEqualStrings(try queryText(a, c[0]), tw.written());
    }
    // Not one tree: an operator short of operands, an operand left over.
    try testing.expectError(error.InvalidBinary, tsquery.decodeBinary(a, "\x00\x00\x00\x02\x02\x02\x01\x00\x00a\x00"));
    try testing.expectError(error.InvalidBinary, tsquery.decodeBinary(a, "\x00\x00\x00\x02\x01\x00\x00a\x00\x01\x00\x00b\x00"));
    try testing.expectError(error.InvalidBinary, tsquery.decodeBinary(a, "\x00\x00\x00\x01\x01\x10\x00a\x00"));
    try testing.expectError(error.InvalidBinary, tsquery.decodeBinary(a, "\x00\x00\x00\x01\x01\x00\x00\x00"));
    try testing.expectError(error.InvalidBinary, tsquery.decodeBinary(a, "\x00\x00\x00\x03\x02\x04\x40\x01\x01\x00\x00b\x00\x01\x00\x00a\x00"));
    try testing.expectError(error.InvalidBinary, tsquery.decodeBinary(a, "\x00\x00\x00\x03\x02\x05\x01\x00\x00b\x00\x01\x00\x00a\x00"));
    // A prefix flag other than 1 is set; 2047 bytes in binary, 2046 in text.
    try testing.expect((try tsquery.decodeBinary(a, "\x00\x00\x00\x01\x01\x00\x02a\x00")).items[0].operand.prefix);
    _ = try tsquery.decodeBinary(a, "\x00\x00\x00\x01\x01\x00\x00" ++ rep('x', 2047) ++ "\x00");
    try testing.expectError(error.InvalidBinary, tsquery.decodeBinary(a, "\x00\x00\x00\x01\x01\x00\x00" ++ rep('x', 2048) ++ "\x00"));
    // A right-nested chain 20000 deep is formatted without recursion.
    var deep: Writer.Allocating = .init(a);
    for (0..20000) |_| try deep.writer.writeAll("a <-> (");
    try deep.writer.writeAll("a");
    for (0..20000) |_| try deep.writer.writeByte(')');
    const q = try tsquery.decodeText(a, deep.written());
    var out: Writer.Allocating = .init(a);
    try tsquery.formatText(&out.writer, q);
    // Per level `'a' <-> `, the parentheses around every right operand but the last `'a'`.
    try testing.expectEqual(@as(usize, 20000 * 8 + 19999 * 4 + 3), out.written().len);
}
