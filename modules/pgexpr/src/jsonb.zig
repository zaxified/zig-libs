// SPDX-License-Identifier: MIT

//! `jsonb` and `json` values as PostgreSQL 17 has them. Ported from the server's
//! sources (PostgreSQL Licence; Portions Copyright (c) 1996-2024, PostgreSQL Global
//! Development Group, Portions Copyright (c) 1994, The Regents of the University of
//! California), function by function:
//!   - `src/common/jsonapi.c`: the lexer (`json_lex`, `json_lex_string`,
//!     `json_lex_number`) and the recursive descent parser; a string is de-escaped
//!     (`strval` set) for `jsonb` and for the accessors of `json`, only checked for
//!     `json_in`;
//!   - `jsonb_util.c`: an object keeps its keys sorted by length, then bytes, the last
//!     of equal keys (`uniqueifyJsonbObject`, `lengthCompareJsonbPair`); the order
//!     (`compareJsonbContainers`) and containment (`JsonbDeepContains`);
//!   - `jsonb.c` and `json.c`: the text (`JsonbToCStringWorker`, `escape_json`),
//!     `jsonb_typeof`, `json_typeof`;
//!   - `jsonb_op.c`: `?`, `?|`, `?&`;
//!   - `jsonfuncs.c`: `->`, `->>` (`jsonb_object_field`, `jsonb_array_element`),
//!     `#>`, `#>>` (`jsonb_get_element`) and `get_worker` of `json`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const BigDecimal = @import("decimal").BigDecimal;

/// Arrays and objects nested deeper than this are `Unsupported` (the server's limit
/// is its stack, `max_stack_depth`, then 54001).
pub const max_depth = 1000;

pub const Error = error{
    /// 22P02, and 22P05 for a `\u0000` escape where the string is de-escaped.
    InvalidText,
    /// 22003: a number past `numeric`.
    OutOfRange,
    /// Nested past `max_depth`, a number past what the module computes.
    Unsupported,
    OutOfMemory,
};

/// A `jsonb` value. The tags stand in the order of the server's `jbvType`, which
/// orders values of different kinds.
pub const Json = union(enum) {
    null,
    string: []const u8,
    number: BigDecimal,
    bool: bool,
    array: []const Json,
    /// Keys unique, sorted by length, then bytes.
    object: []const Pair,

    fn rank(j: Json) u8 {
        return switch (j) {
            .null => 0,
            .string => 1,
            .number => 2,
            .bool => 3,
            .array => 0x10,
            .object => 0x11,
        };
    }

    pub fn isScalar(j: Json) bool {
        return j != .array and j != .object;
    }
};

pub const Pair = struct { key: []const u8, value: Json };

/// What `IS JSON` asks of the kind of the value.
pub const Kind = enum { value, array, object, scalar };

// ---- the parser ------------------------------------------------------------

const Mode = struct {
    /// Strings de-escaped and their escapes checked as the server does when it
    /// wants the text (`lex->strval` set): `jsonb`, the accessors of `json`,
    /// `IS JSON WITH UNIQUE KEYS`.
    escapes: bool,
    /// A `Json` is built (numbers read by `numeric_in`).
    build: bool,
    /// Note a key that stands twice in one object.
    unique: bool = false,
};

const Parser = struct {
    a: Allocator,
    s: []const u8,
    i: usize = 0,
    mode: Mode,
    depth: usize = 0,
    repeated: bool = false,
    /// `inputNumeric` of `eval.zig`: `numeric_in`.
    number: *const fn (Allocator, []const u8) NumberError!BigDecimal,

    fn ws(p: *Parser) void {
        while (p.i < p.s.len and (p.s[p.i] == ' ' or p.s[p.i] == '\t' or p.s[p.i] == '\n' or p.s[p.i] == '\r')) p.i += 1;
    }

    fn value(p: *Parser) Error!Json {
        p.ws();
        if (p.i >= p.s.len) return error.InvalidText;
        switch (p.s[p.i]) {
            '{' => return p.object(),
            '[' => return p.array(),
            '"' => return .{ .string = try p.string() },
            '-', '0'...'9' => return p.num(),
            else => {
                // true, false, null; the server reads the whole alphanumeric run
                const start = p.i;
                while (p.i < p.s.len and alnum(p.s[p.i])) p.i += 1;
                const w = p.s[start..p.i];
                if (std.mem.eql(u8, w, "true")) return .{ .bool = true };
                if (std.mem.eql(u8, w, "false")) return .{ .bool = false };
                if (std.mem.eql(u8, w, "null")) return .null;
                return error.InvalidText;
            },
        }
    }

    fn enter(p: *Parser) Error!void {
        p.depth += 1;
        if (p.depth > max_depth) return error.Unsupported;
        p.i += 1;
        p.ws();
    }

    fn array(p: *Parser) Error!Json {
        try p.enter();
        var items: std.ArrayList(Json) = .empty;
        if (p.i < p.s.len and p.s[p.i] == ']') {
            p.i += 1;
        } else while (true) {
            const v = try p.value();
            if (p.mode.build) try items.append(p.a, v);
            p.ws();
            if (p.i >= p.s.len) return error.InvalidText;
            const c = p.s[p.i];
            p.i += 1;
            if (c == ']') break;
            if (c != ',') return error.InvalidText;
        }
        p.depth -= 1;
        return .{ .array = items.items };
    }

    fn object(p: *Parser) Error!Json {
        try p.enter();
        var pairs: std.ArrayList(Pair) = .empty;
        if (p.i < p.s.len and p.s[p.i] == '}') {
            p.i += 1;
        } else while (true) {
            p.ws();
            if (p.i >= p.s.len or p.s[p.i] != '"') return error.InvalidText;
            const key = try p.string();
            p.ws();
            if (p.i >= p.s.len or p.s[p.i] != ':') return error.InvalidText;
            p.i += 1;
            const v = try p.value();
            if (p.mode.build or p.mode.unique) try pairs.append(p.a, .{ .key = key, .value = v });
            p.ws();
            if (p.i >= p.s.len) return error.InvalidText;
            const c = p.s[p.i];
            p.i += 1;
            if (c == '}') break;
            if (c != ',') return error.InvalidText;
        }
        p.depth -= 1;
        if (!p.mode.build and !p.mode.unique) return .{ .object = &.{} };
        // sorted by length, then bytes; of equal keys the last one stays (a stable sort
        // keeps them in the text's order)
        std.sort.block(Pair, pairs.items, {}, struct {
            fn less(_: void, x: Pair, y: Pair) bool {
                return keyOrder(x.key, y.key) == .lt;
            }
        }.less);
        var n: usize = 0;
        for (pairs.items, 0..) |pair, k| {
            if (k + 1 < pairs.items.len and std.mem.eql(u8, pair.key, pairs.items[k + 1].key)) {
                p.repeated = true;
                continue;
            }
            pairs.items[n] = pair;
            n += 1;
        }
        return .{ .object = pairs.items[0..n] };
    }

    /// `json_lex_number`, then `numeric_in` of the token when a value is built.
    fn num(p: *Parser) Error!Json {
        const start = p.i;
        if (p.s[p.i] == '-') p.i += 1;
        if (p.i < p.s.len and p.s[p.i] == '0') {
            p.i += 1;
        } else if (p.i < p.s.len and p.s[p.i] >= '1' and p.s[p.i] <= '9') {
            while (p.i < p.s.len and std.ascii.isDigit(p.s[p.i])) p.i += 1;
        } else return error.InvalidText;
        if (p.i < p.s.len and p.s[p.i] == '.') {
            p.i += 1;
            if (p.i >= p.s.len or !std.ascii.isDigit(p.s[p.i])) return error.InvalidText;
            while (p.i < p.s.len and std.ascii.isDigit(p.s[p.i])) p.i += 1;
        }
        if (p.i < p.s.len and (p.s[p.i] == 'e' or p.s[p.i] == 'E')) {
            p.i += 1;
            if (p.i < p.s.len and (p.s[p.i] == '+' or p.s[p.i] == '-')) p.i += 1;
            if (p.i >= p.s.len or !std.ascii.isDigit(p.s[p.i])) return error.InvalidText;
            while (p.i < p.s.len and std.ascii.isDigit(p.s[p.i])) p.i += 1;
        }
        // trailing letters or digits belong to the token, which is then no number
        if (p.i < p.s.len and alnum(p.s[p.i])) return error.InvalidText;
        if (!p.mode.build) return .null;
        return .{
            .number = p.number(p.a, p.s[start..p.i]) catch |e| {
                if (e == error.OutOfMemory) return error.OutOfMemory;
                // the server reads the next token before `numeric_in` sees this one
                // (`parse_scalar`): a token that is none is the error it reports
                try p.nextToken();
                return switch (e) {
                    error.InvalidText => error.InvalidText,
                    error.OutOfRange => error.OutOfRange,
                    else => error.Unsupported,
                };
            },
        };
    }

    /// `InvalidText` when what follows is no token; whether one may stand here is
    /// not asked. The parser is of no use afterwards.
    fn nextToken(p: *Parser) Error!void {
        p.ws();
        if (p.i >= p.s.len) return;
        switch (p.s[p.i]) {
            '{', '}', '[', ']', ',', ':' => {},
            else => {
                p.mode.build = false;
                _ = try p.value();
            },
        }
    }

    /// `json_lex_string`, `pos` at the opening quote.
    fn string(p: *Parser) Error![]const u8 {
        p.i += 1;
        var out: std.ArrayList(u8) = .empty;
        var high: ?u32 = null;
        const start = p.i;
        while (true) {
            if (p.i >= p.s.len) return error.InvalidText;
            const c = p.s[p.i];
            p.i += 1;
            if (c == '"') break;
            if (c == '\\') {
                if (p.i >= p.s.len) return error.InvalidText;
                const e = p.s[p.i];
                p.i += 1;
                if (e == 'u') {
                    var ch: u32 = 0;
                    for (0..4) |_| {
                        if (p.i >= p.s.len) return error.InvalidText;
                        ch = ch * 16 + (std.fmt.charToDigit(p.s[p.i], 16) catch return error.InvalidText);
                        p.i += 1;
                    }
                    if (!p.mode.escapes) continue;
                    if (ch >= 0xD800 and ch <= 0xDBFF) {
                        if (high != null) return error.InvalidText;
                        high = ch;
                        continue;
                    } else if (ch >= 0xDC00 and ch <= 0xDFFF) {
                        const h = high orelse return error.InvalidText;
                        ch = ((h & 0x3FF) << 10) + 0x10000 + (ch & 0x3FF);
                        high = null;
                    }
                    if (high != null) return error.InvalidText;
                    // the server's text type has no zero byte (22P05)
                    if (ch == 0) return error.InvalidText;
                    var buf: [4]u8 = undefined;
                    const n = std.unicode.utf8Encode(@intCast(ch), &buf) catch unreachable;
                    try out.appendSlice(p.a, buf[0..n]);
                    continue;
                }
                if (p.mode.escapes and high != null) return error.InvalidText;
                const byte: u8 = switch (e) {
                    '"', '\\', '/' => e,
                    'b' => 0x08,
                    'f' => 0x0C,
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    else => return error.InvalidText,
                };
                if (p.mode.escapes) try out.append(p.a, byte);
                continue;
            }
            if (high != null) return error.InvalidText;
            // RFC 4627: these must be escaped
            if (c < 0x20) return error.InvalidText;
            if (p.mode.escapes) try out.append(p.a, c);
        }
        if (high != null) return error.InvalidText;
        return if (p.mode.escapes) out.items else p.s[start .. p.i - 1];
    }
};

/// `JSON_ALPHANUMERIC_CHAR`.
fn alnum(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_' or c >= 0x80;
}

pub const NumberError = error{ InvalidText, OutOfRange, Unsupported, OutOfMemory, DivisionByZero, InvalidPattern, NegativeLength };

fn parseWith(a: Allocator, s: []const u8, mode: Mode, number: *const fn (Allocator, []const u8) NumberError!BigDecimal) Error!struct { json: Json, repeated: bool } {
    var p: Parser = .{ .a = a, .s = s, .mode = mode, .number = number };
    const v = try p.value();
    p.ws();
    if (p.i != s.len) return error.InvalidText;
    return .{ .json = v, .repeated = p.repeated };
}

fn noNumber(_: Allocator, _: []const u8) NumberError!BigDecimal {
    unreachable;
}

/// `jsonb_in`: the text of a `jsonb`; `number` is `numeric_in`.
pub fn parse(a: Allocator, s: []const u8, number: *const fn (Allocator, []const u8) NumberError!BigDecimal) Error!*const Json {
    const r = try parseWith(a, s, .{ .escapes = true, .build = true }, number);
    const out = try a.create(Json);
    out.* = r.json;
    return out;
}

/// `json_in`: the text is kept as it is, its strings only checked.
pub fn validate(a: Allocator, s: []const u8) Error!void {
    var arena: std.heap.ArenaAllocator = .init(a);
    defer arena.deinit();
    _ = try parseWith(arena.allocator(), s, .{ .escapes = false, .build = false }, noNumber);
}

/// `text IS JSON [kind] [WITH UNIQUE KEYS]` (`json_validate`, then the first token):
/// an error of the text is false; with unique keys the strings are de-escaped.
pub fn isJson(a: Allocator, s: []const u8, kind: Kind, unique: bool) Error!bool {
    var arena: std.heap.ArenaAllocator = .init(a);
    defer arena.deinit();
    const r = parseWith(arena.allocator(), s, .{ .escapes = unique, .build = false, .unique = unique }, noNumber) catch |e| return switch (e) {
        error.InvalidText => false,
        else => e,
    };
    if (unique and r.repeated) return false;
    return kindOf(r.json, kind);
}

/// `IS JSON` of a `jsonb`: valid, and its keys unique, by construction.
pub fn isJsonb(j: *const Json, kind: Kind) bool {
    return kindOf(j.*, kind);
}

fn kindOf(j: Json, kind: Kind) bool {
    return switch (kind) {
        .value => true,
        .array => j == .array,
        .object => j == .object,
        .scalar => j.isScalar(),
    };
}

// ---- text --------------------------------------------------------------------

/// The server's text of a `jsonb`: `{"a": 1, "b": [1, 2]}`.
pub fn print(a: Allocator, j: *const Json) Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try write(a, &out, j.*);
    return out.items;
}

fn write(a: Allocator, out: *std.ArrayList(u8), j: Json) Error!void {
    switch (j) {
        .null => try out.appendSlice(a, "null"),
        .bool => |b| try out.appendSlice(a, if (b) "true" else "false"),
        .string => |s| try writeString(a, out, s),
        .number => |d| try out.appendSlice(a, try numberText(a, d)),
        .array => |items| {
            try out.append(a, '[');
            for (items, 0..) |x, k| {
                if (k > 0) try out.appendSlice(a, ", ");
                try write(a, out, x);
            }
            try out.append(a, ']');
        },
        .object => |pairs| {
            try out.append(a, '{');
            for (pairs, 0..) |x, k| {
                if (k > 0) try out.appendSlice(a, ", ");
                try writeString(a, out, x.key);
                try out.appendSlice(a, ": ");
                try write(a, out, x.value);
            }
            try out.append(a, '}');
        },
    }
}

/// A number of a constant keeps the allocator of `compile`'s arena, gone once it
/// returns: its copies must come from `a`.
fn home(a: Allocator, d: BigDecimal) BigDecimal {
    var x = d;
    x.coeff.allocator = a;
    return x;
}

/// `numeric_out`.
fn numberText(a: Allocator, d: BigDecimal) Error![]const u8 {
    return home(a, d).toStringFixed(a, -d.exponent, .half_up) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.OutOfRange,
    };
}

/// `escape_json`: the six short escapes, `\u00xx` for the other bytes below a blank.
fn writeString(a: Allocator, out: *std.ArrayList(u8), s: []const u8) Error!void {
    try out.append(a, '"');
    for (s) |c| switch (c) {
        0x08 => try out.appendSlice(a, "\\b"),
        0x0C => try out.appendSlice(a, "\\f"),
        '\n' => try out.appendSlice(a, "\\n"),
        '\r' => try out.appendSlice(a, "\\r"),
        '\t' => try out.appendSlice(a, "\\t"),
        '"' => try out.appendSlice(a, "\\\""),
        '\\' => try out.appendSlice(a, "\\\\"),
        else => if (c < ' ') {
            var buf: [6]u8 = undefined;
            try out.appendSlice(a, std.mem.print(&buf, "\\u{x:0>4}", .{c}) catch unreachable);
        } else try out.append(a, c),
    };
    try out.append(a, '"');
}

/// `JsonbValueAsText`: what `->>` and `#>>` give; null for JSON's null.
pub fn asText(a: Allocator, j: *const Json) Error!?[]const u8 {
    return switch (j.*) {
        .null => null,
        .bool => |b| if (b) "true" else "false",
        .string => |s| s,
        .number => |d| try numberText(a, d),
        .array, .object => try print(a, j),
    };
}

/// `jsonb_typeof`.
pub fn typeName(j: *const Json) []const u8 {
    return switch (j.*) {
        .null => "null",
        .string => "string",
        .number => "number",
        .bool => "boolean",
        .array => "array",
        .object => "object",
    };
}

/// `json_typeof`: the first token of a valid text.
pub fn jsonTypeName(s: []const u8) []const u8 {
    for (s) |c| switch (c) {
        ' ', '\t', '\n', '\r' => continue,
        '{' => return "object",
        '[' => return "array",
        '"' => return "string",
        't', 'f' => return "boolean",
        'n' => return "null",
        else => return "number",
    };
    unreachable;
}

// ---- order, containment, existence ------------------------------------------------

/// Keys as an object keeps them: by length, then bytes (`lengthCompareJsonbString`).
fn keyOrder(x: []const u8, y: []const u8) std.math.Order {
    if (x.len != y.len) return std.math.order(x.len, y.len);
    return std.mem.order(u8, x, y);
}

/// `compareJsonbContainers`; `collation` where the first difference is two
/// different strings, which the database's collation orders (`varstr_cmp`).
pub const Order = enum { lt, eq, gt, collation };

fn ord(o: std.math.Order) Order {
    return switch (o) {
        .lt => .lt,
        .eq => .eq,
        .gt => .gt,
    };
}

pub fn order(a: Allocator, x: *const Json, y: *const Json) Error!Order {
    // a scalar at the top is a "raw scalar" array of one element: below an array
    // unless that array is empty (the element counts are compared after the flags)
    const xs = x.isScalar();
    const ys = y.isScalar();
    if (xs and y.* == .array) return if (y.array.len == 0) .gt else .lt;
    if (ys and x.* == .array) return if (x.array.len == 0) .lt else .gt;
    // a raw scalar is an array to an object
    if (xs and y.* == .object) return .lt;
    if (ys and x.* == .object) return .gt;
    return compare(a, x.*, y.*);
}

fn compare(a: Allocator, x: Json, y: Json) Error!Order {
    if (x.rank() != y.rank()) return ord(std.math.order(x.rank(), y.rank()));
    switch (x) {
        .null => return .eq,
        .string => |s| return if (std.mem.eql(u8, s, y.string)) .eq else .collation,
        .number => |d| return ord(BigDecimal.order(a, home(a, d), home(a, y.number)) catch return error.OutOfMemory),
        .bool => |b| return ord(std.math.order(@intFromBool(b), @intFromBool(y.bool))),
        .array => |items| {
            if (items.len != y.array.len) return ord(std.math.order(items.len, y.array.len));
            for (items, y.array) |p, q| {
                const o = try compare(a, p, q);
                if (o != .eq) return o;
            }
            return .eq;
        },
        .object => |pairs| {
            if (pairs.len != y.object.len) return ord(std.math.order(pairs.len, y.object.len));
            for (pairs, y.object) |p, q| {
                if (!std.mem.eql(u8, p.key, q.key)) return .collation;
                const o = try compare(a, p.value, q.value);
                if (o != .eq) return o;
            }
            return .eq;
        },
    }
}

/// `equalsJsonbScalarValue`, of two scalars of one kind.
fn scalarEqual(a: Allocator, x: Json, y: Json) Error!bool {
    if (x.rank() != y.rank()) return false;
    return switch (x) {
        .null => true,
        .string => |s| std.mem.eql(u8, s, y.string),
        .number => |d| (BigDecimal.order(a, home(a, d), home(a, y.number)) catch return error.OutOfMemory) == .eq,
        .bool => |b| b == y.bool,
        .array, .object => unreachable,
    };
}

/// `jsonb_contains`: `val @> tmpl`.
pub fn contains(a: Allocator, val: *const Json, tmpl: *const Json) Error!bool {
    if ((val.* == .object) != (tmpl.* == .object)) return false;
    if (val.* == .object) return deepContains(a, val.*, tmpl.*);
    // both are arrays to the iterator, a scalar a "raw scalar" one; a raw scalar
    // contains only another raw scalar
    if (val.isScalar() and !tmpl.isScalar()) return false;
    const vs: []const Json = if (val.isScalar()) val[0..1] else val.array;
    const ts: []const Json = if (tmpl.isScalar()) tmpl[0..1] else tmpl.array;
    return arrayContains(a, vs, ts);
}

/// `JsonbDeepContains` of two containers.
fn deepContains(a: Allocator, val: Json, tmpl: Json) Error!bool {
    if (std.meta.activeTag(val) != std.meta.activeTag(tmpl)) return false;
    if (val == .array) return arrayContains(a, val.array, tmpl.array);
    if (val.object.len < tmpl.object.len) return false;
    for (tmpl.object) |pair| {
        const lhs = fieldIn(val.object, pair.key) orelse return false;
        const v = pair.value;
        if (lhs.isScalar() != v.isScalar()) return false;
        if (v.isScalar()) {
            if (!try scalarEqual(a, lhs.*, v)) return false;
        } else if (!try deepContains(a, lhs.*, v)) return false;
    }
    return true;
}

fn arrayContains(a: Allocator, val: []const Json, tmpl: []const Json) Error!bool {
    for (tmpl) |e| {
        if (e.isScalar()) {
            for (val) |x| {
                if (x.isScalar() and try scalarEqual(a, x, e)) break;
            } else return false;
            continue;
        }
        // a container is contained by some container of the left side
        var any_container = false;
        for (val) |x| {
            if (x.isScalar()) continue;
            any_container = true;
            if (try deepContains(a, x, e)) break;
        } else return false;
        if (!any_container) return false;
    }
    return true;
}

fn fieldIn(pairs: []const Pair, key: []const u8) ?*const Json {
    for (pairs) |*p| if (std.mem.eql(u8, p.key, key)) return &p.value;
    return null;
}

/// `jsonb_exists`: a key of an object, or a string element of an array (or the
/// scalar itself), at the top only.
pub fn exists(j: *const Json, key: []const u8) bool {
    return switch (j.*) {
        .object => |pairs| fieldIn(pairs, key) != null,
        .array => |items| for (items) |x| {
            if (x == .string and std.mem.eql(u8, x.string, key)) break true;
        } else false,
        .string => |s| std.mem.eql(u8, s, key),
        else => false,
    };
}

// ---- access ------------------------------------------------------------------

/// `jsonb_object_field`: `j -> key`.
pub fn field(j: *const Json, key: []const u8) ?*const Json {
    return if (j.* == .object) fieldIn(j.object, key) else null;
}

/// `jsonb_array_element`: `j -> index`, negative from the end. A scalar at the top
/// is the one element of its "raw scalar" array.
pub fn element(j: *const Json, index: i64) ?*const Json {
    if (j.* == .object) return null;
    const items: []const Json = if (j.* == .array) j.array else j[0..1];
    const at = position(items.len, index) orelse return null;
    return &items[at];
}

fn position(len: usize, index: i64) ?usize {
    if (index >= 0) return if (index < len) @intCast(index) else null;
    if (-index > len) return null;
    return @intCast(@as(i64, @intCast(len)) + index);
}

/// `strtoint` of a path element as `jsonb_get_element` and `get_path_all` take
/// it: blanks before it, a sign, decimal digits to the end, within `integer`.
fn pathIndex(s: []const u8) ?i32 {
    var i: usize = 0;
    while (i < s.len and std.mem.findScalar(u8, " \t\n\x0b\x0c\r", s[i]) != null) i += 1;
    const rest = s[i..];
    var digits = rest;
    if (digits.len > 0 and (digits[0] == '+' or digits[0] == '-')) digits = digits[1..];
    if (digits.len == 0) return null;
    for (digits) |c| if (!std.ascii.isDigit(c)) return null;
    return std.fmt.parseInt(i32, rest, 10) catch null;
}

/// `jsonb_get_element`: `j #> path`. Null for a null element of the path, a
/// path that leads nowhere, and below a scalar.
pub fn path(j: *const Json, steps: []const ?[]const u8) ?*const Json {
    for (steps) |s| if (s == null) return null;
    // a scalar at the top is the answer only to an empty path
    if (j.isScalar()) return if (steps.len == 0) j else null;
    var cur = j;
    for (steps) |step| {
        const s = step.?;
        cur = switch (cur.*) {
            .object => |pairs| fieldIn(pairs, s) orelse return null,
            .array => |items| blk: {
                const index = pathIndex(s) orelse return null;
                if (index == std.math.minInt(i32)) return null;
                break :blk &items[position(items.len, index) orelse return null];
            },
            else => return null,
        };
    }
    return cur;
}

/// One step of an accessor of `json`: a key (`-> text`), an index (`-> int`), or
/// a path element, a key to an object and an index to an array.
pub const Step = union(enum) { key: []const u8, index: i64, any: []const u8 };

/// `get_worker` of `json`: the text of the value `steps` lead to, as it stands in
/// `s`; of equal keys every match is followed, the last that reaches the end wins.
/// With `as_text` a string is de-escaped and `null` is SQL's NULL. The whole text is
/// read with its strings de-escaped first, as the server parses it: an escape it
/// cannot de-escape is its error here too.
pub fn jsonGet(a: Allocator, s: []const u8, steps: []const Step, as_text: bool) Error!?[]const u8 {
    _ = try parseWith(a, s, .{ .escapes = true, .build = false }, noNumber);
    var w: Walker = .{ .a = a, .s = s };
    var start: usize = 0;
    w.ws(&start);
    var found: ?[2]usize = null;
    if (steps.len == 0) {
        // the whole value; a scalar keeps the blanks before it (the server's own quirk)
        const end = try w.skip(start);
        found = .{ if (s[start] == '{' or s[start] == '[') start else 0, end };
    } else try w.walk(start, steps, &found);
    const span = found orelse return null;
    const text = s[span[0]..span[1]];
    if (!as_text) return text;
    const trimmed = std.mem.trimStart(u8, text, " \t\n\r");
    if (std.mem.eql(u8, trimmed, "null")) return null;
    if (trimmed.len > 0 and trimmed[0] == '"') {
        var p: Parser = .{ .a = a, .s = trimmed, .mode = .{ .escapes = true, .build = false }, .number = noNumber };
        return try p.string();
    }
    return text;
}

/// A walk over a text the parser has read without an error.
const Walker = struct {
    a: Allocator,
    s: []const u8,

    fn ws(w: *const Walker, i: *usize) void {
        while (i.* < w.s.len and (w.s[i.*] == ' ' or w.s[i.*] == '\t' or w.s[i.*] == '\n' or w.s[i.*] == '\r')) i.* += 1;
    }

    /// The end of the value at `i`.
    fn skip(w: *const Walker, start: usize) Error!usize {
        var i = start;
        switch (w.s[i]) {
            '"' => {
                i += 1;
                while (w.s[i] != '"') i += if (w.s[i] == '\\') 2 else 1;
                return i + 1;
            },
            '{', '[' => {
                // strings may hold brackets: count only those outside of them
                var depth: usize = 0;
                while (true) {
                    switch (w.s[i]) {
                        '"' => {
                            i = try w.skip(i);
                            continue;
                        },
                        '{', '[' => depth += 1,
                        '}', ']' => {
                            depth -= 1;
                            if (depth == 0) return i + 1;
                        },
                        else => {},
                    }
                    i += 1;
                }
            },
            else => {
                while (i < w.s.len and (alnum(w.s[i]) or w.s[i] == '-' or w.s[i] == '+' or w.s[i] == '.')) i += 1;
                return i;
            },
        }
    }

    fn walk(w: *const Walker, start: usize, steps: []const Step, found: *?[2]usize) Error!void {
        const c = w.s[start];
        if (c != '{' and c != '[') return;
        var i = start + 1;
        w.ws(&i);
        if (c == '{') {
            const key: []const u8 = switch (steps[0]) {
                .key, .any => |k| k,
                .index => return,
            };
            if (w.s[i] == '}') return;
            while (true) {
                var p: Parser = .{ .a = w.a, .s = w.s, .i = i, .mode = .{ .escapes = true, .build = false }, .number = noNumber };
                const name = try p.string();
                i = p.i;
                w.ws(&i);
                i += 1; // the colon
                w.ws(&i);
                const end = try w.skip(i);
                if (std.mem.eql(u8, name, key)) {
                    if (steps.len == 1) found.* = .{ i, end } else try w.walk(i, steps[1..], found);
                }
                i = end;
                w.ws(&i);
                if (w.s[i] == '}') return;
                i += 1;
                w.ws(&i);
            }
        }
        const index: i64 = switch (steps[0]) {
            .index => |n| n,
            .any => |t| pathIndex(t) orelse return,
            .key => return,
        };
        if (index == std.math.minInt(i32)) return;
        if (w.s[i] == ']') return;
        var count: usize = 0;
        if (index < 0) {
            var k = i;
            while (true) {
                count += 1;
                k = try w.skip(k);
                w.ws(&k);
                if (w.s[k] == ']') break;
                k += 1;
                w.ws(&k);
            }
        }
        const want = position(if (index < 0) count else std.math.maxInt(usize), index) orelse return;
        var n: usize = 0;
        while (true) {
            const end = try w.skip(i);
            if (n == want) {
                if (steps.len == 1) found.* = .{ i, end } else try w.walk(i, steps[1..], found);
                return;
            }
            n += 1;
            i = end;
            w.ws(&i);
            if (w.s[i] == ']') return;
            i += 1;
            w.ws(&i);
        }
    }
};

// ---- text[] literals -------------------------------------------------------------

/// The elements of a one-dimensional `text[]` literal (`array_in`): `{a,"b c",NULL}`;
/// null for `NULL`. Malformed is `InvalidText` (22P02); several dimensions, bounds and
/// escapes outside quotes are `Unsupported`.
pub fn textArray(a: Allocator, s: []const u8) Error![]const ?[]const u8 {
    const space = " \t\n\r\x0b\x0c";
    var i: usize = 0;
    const skip = struct {
        fn f(t: []const u8, k: *usize) void {
            while (k.* < t.len and std.mem.findScalar(u8, space, t[k.*]) != null) k.* += 1;
        }
    }.f;
    skip(s, &i);
    if (i < s.len and s[i] == '[') return error.Unsupported;
    if (i >= s.len or s[i] != '{') return error.InvalidText;
    i += 1;
    var items: std.ArrayList(?[]const u8) = .empty;
    skip(s, &i);
    if (i < s.len and s[i] == '}') {
        i += 1;
    } else while (true) {
        skip(s, &i);
        if (i >= s.len) return error.InvalidText;
        if (s[i] == '{') return error.Unsupported;
        if (s[i] == '"') {
            i += 1;
            var out: std.ArrayList(u8) = .empty;
            while (true) {
                if (i >= s.len) return error.InvalidText;
                var c = s[i];
                i += 1;
                if (c == '"') break;
                if (c == '\\') {
                    if (i >= s.len) return error.InvalidText;
                    c = s[i];
                    i += 1;
                }
                try out.append(a, c);
            }
            try items.append(a, out.items);
        } else {
            const start = i;
            while (i < s.len and s[i] != ',' and s[i] != '}') : (i += 1) {
                if (s[i] == '"' or s[i] == '{') return error.InvalidText;
                if (s[i] == '\\') return error.Unsupported;
            }
            const raw = std.mem.trimEnd(u8, s[start..i], space);
            if (raw.len == 0) return error.InvalidText;
            try items.append(a, if (std.ascii.eqlIgnoreCase(raw, "null")) null else raw);
        }
        skip(s, &i);
        if (i >= s.len) return error.InvalidText;
        const c = s[i];
        i += 1;
        if (c == '}') break;
        if (c != ',') return error.InvalidText;
    }
    skip(s, &i);
    if (i != s.len) return error.InvalidText;
    return items.items;
}
