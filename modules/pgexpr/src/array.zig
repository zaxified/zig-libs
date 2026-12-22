// SPDX-License-Identifier: MIT

//! Array values as PostgreSQL 17 has them. Ported from the server's sources
//! (PostgreSQL Licence; Portions Copyright (c) 1996-2024, PostgreSQL Global
//! Development Group, Portions Copyright (c) 1994, The Regents of the University of
//! California), `src/backend/utils/adt/arrayfuncs.c`, function by function: the literal
//! (`array_in`: `ReadArrayDimensions`, `ReadArrayStr`, `ReadArrayToken`), the text
//! (`array_out`), `array_get_element` and `array_dims`. What compares elements
//! (`array_eq`, `array_cmp`, `array_contain_compare`, `array_position`) stands in
//! `eval.zig`, beside the comparison of the scalar types.

const std = @import("std");
const Allocator = std.mem.Allocator;
const ast = @import("ast.zig");
const eval = @import("eval.zig");
const datetime = @import("datetime.zig");
const Type = ast.Type;
const Value = ast.Value;

/// `MAXDIM`.
pub const max_dims = 6;

/// An array: its elements in storage order (the last subscript varies fastest),
/// `.null` for a NULL one. An empty array has no dimensions, whatever was written.
pub const Array = struct {
    /// The type of the elements, never an array itself.
    elem: Type,
    dims: []const u32 = &.{},
    /// The lower bound of each dimension; 1 unless the text says otherwise.
    lower: []const i32 = &.{},
    items: []const Value = &.{},

    /// `array_upper` of dimension `d` (from 0).
    pub fn upper(x: *const Array, d: usize) i64 {
        return @as(i64, x.lower[d]) + x.dims[d] - 1;
    }

    /// `array_get_element`: null when the number of subscripts is not the number of
    /// dimensions, or one lies outside its bounds.
    pub fn get(x: *const Array, subscripts: []const Value) ?Value {
        if (x.dims.len != subscripts.len) return null;
        var at: usize = 0;
        for (subscripts, x.dims, x.lower) |s, n, lo| {
            const i = s.int - lo;
            if (i < 0 or i >= n) return null;
            at = at * n + @as(usize, @intCast(i));
        }
        return x.items[at];
    }
};

/// The one-dimensional array of `items`, the empty one for none.
pub fn fromItems(a: Allocator, elem: Type, items: []const Value) Allocator.Error!*const Array {
    const out = try a.create(Array);
    out.* = if (items.len == 0) .{ .elem = elem } else .{
        .elem = elem,
        .dims = try a.dupe(u32, &.{@intCast(items.len)}),
        .lower = &.{1},
        .items = items,
    };
    return out;
}

// ---- the literal -------------------------------------------------------------

pub const Error = eval.Error || error{NeedsZone};

/// `scanner_isspace`.
fn isSpace(c: u8) bool {
    return std.mem.findScalar(u8, " \t\n\r\x0b\x0c", c) != null;
}

const Reader = struct {
    a: Allocator,
    s: []const u8,
    i: usize = 0,
    /// The text of the element read last.
    elem: std.ArrayList(u8) = .empty,

    /// The byte at the place read next, 0 at the end (a text has no zero byte).
    fn at(r: *const Reader) u8 {
        return if (r.i < r.s.len) r.s[r.i] else 0;
    }

    fn skipSpace(r: *Reader) void {
        while (r.i < r.s.len and isSpace(r.s[r.i])) r.i += 1;
    }

    /// `ReadArrayDimensions`: the `[n]` and `[m:n]` items before the braces.
    fn dimensions(r: *Reader, dims: *[max_dims]?u32, lower: *[max_dims]i32) Error!usize {
        var n: usize = 0;
        while (true) {
            // blanks between the items, not within them
            r.skipSpace();
            if (r.at() != '[') return n;
            r.i += 1;
            // more dimensions than the server has (54000)
            if (n == max_dims) return error.Unsupported;
            var lo: i32 = 1;
            var hi = try r.bound();
            if (r.at() == ':') {
                r.i += 1;
                lo = hi;
                hi = try r.bound();
            }
            if (r.at() != ']') return error.InvalidText;
            r.i += 1;
            // the server's 2202E, then its 54000: a bound or a size past `integer`
            if (hi < lo or hi == std.math.maxInt(i32)) return error.Unsupported;
            const size = @as(i64, hi) - lo + 1;
            if (size > std.math.maxInt(i32)) return error.Unsupported;
            dims[n] = @intCast(size);
            lower[n] = lo;
            n += 1;
        }
    }

    /// `ReadDimensionInt`: a sign and digits, at least one digit.
    fn bound(r: *Reader) Error!i32 {
        const start = r.i;
        if (r.at() == '-' or r.at() == '+') r.i += 1;
        const digits = r.i;
        while (std.ascii.isDigit(r.at())) r.i += 1;
        if (r.i == digits) return error.InvalidText;
        // past `integer`: 54000
        return std.fmt.parseInt(i32, r.s[start..r.i], 10) catch error.Unsupported;
    }

    const Token = enum { open, close, comma, elem, null };

    /// `ReadArrayToken`.
    fn token(r: *Reader) Error!Token {
        r.elem.clearRetainingCapacity();
        r.skipSpace();
        if (r.i >= r.s.len) return error.InvalidText;
        switch (r.s[r.i]) {
            '{', '}', ',', '"' => |c| {
                r.i += 1;
                switch (c) {
                    '{' => return .open,
                    '}' => return .close,
                    ',' => return .comma,
                    else => {},
                }
                while (true) {
                    const x = try r.char();
                    if (x.c == '"' and !x.escaped) break;
                    try r.elem.append(r.a, x.c);
                }
                // nothing but blanks before what ends the element
                r.skipSpace();
                return switch (r.at()) {
                    ',', '}', '{' => .elem,
                    else => error.InvalidText,
                };
            },
            else => {},
        }
        // unquoted: to a comma or a brace, the blanks at its end left out
        var end: usize = 0;
        var escapes = false;
        while (true) {
            if (r.at() == ',' or r.at() == '}') break;
            const x = try r.char();
            if (!x.escaped and (x.c == '{' or x.c == '"')) return error.InvalidText;
            escapes = escapes or x.escaped;
            try r.elem.append(r.a, x.c);
            if (x.escaped or !isSpace(x.c)) end = r.elem.items.len;
        }
        r.elem.shrinkRetainingCapacity(end);
        return if (!escapes and std.ascii.eqlIgnoreCase(r.elem.items, "null")) .null else .elem;
    }

    /// One character of an element; after a backslash the next one as it is.
    fn char(r: *Reader) Error!struct { c: u8, escaped: bool } {
        const escaped = r.at() == '\\';
        if (escaped) r.i += 1;
        if (r.i >= r.s.len) return error.InvalidText;
        r.i += 1;
        return .{ .c = r.s[r.i - 1], .escaped = escaped };
    }
};

/// `array_in`: the literal `s` as an array of `elem`; `zone` is the session's, for
/// an element `timestamptz` written without an offset. A malformed literal is
/// `InvalidText` (22P02), dimensions the server refuses (54000, 2202E) `Unsupported`.
pub fn parse(a: Allocator, s: []const u8, elem: Type, zone: ?*const datetime.Zone) Error!*const Array {
    var r: Reader = .{ .a = a, .s = s };
    // the length of each dimension, null until its first sub-array has ended
    var dims: [max_dims]?u32 = @splat(null);
    var lower: [max_dims]i32 = @splat(1);
    var ndim = try r.dimensions(&dims, &lower);
    // the number of dimensions is known from the first element on
    var frozen = ndim > 0;
    if (frozen) {
        if (r.at() != '=') return error.InvalidText;
        r.i += 1;
        r.skipSpace();
    }
    if (r.at() != '{') return error.InvalidText;

    var items: std.ArrayList(Value) = .empty;
    var counts: [max_dims]u32 = undefined;
    var level: usize = 0;
    var after_item = false;
    while (true) {
        switch (try r.token()) {
            .open => {
                if (after_item) return error.InvalidText;
                if (level == max_dims) return error.Unsupported;
                counts[level] = 0;
                level += 1;
                if (level > ndim) {
                    if (frozen) return error.InvalidText;
                    ndim = level;
                }
            },
            .close => {
                // a brace ends an empty array, or follows an element
                if (counts[level - 1] > 0 and !after_item) return error.InvalidText;
                level -= 1;
                // sub-arrays of one level are of one length
                if (dims[level]) |n| {
                    if (counts[level] != n) return error.InvalidText;
                } else dims[level] = counts[level];
                if (level == 0) break;
                counts[level - 1] += 1;
                after_item = true;
            },
            .comma => {
                if (!after_item) return error.InvalidText;
                after_item = false;
            },
            .elem, .null => |t| {
                if (after_item) return error.InvalidText;
                try items.append(a, if (t == .null) .null else try eval.inputDt(a, try a.dupe(u8, r.elem.items), elem, zone));
                frozen = true;
                if (level != ndim) return error.InvalidText;
                counts[level - 1] += 1;
                after_item = true;
            },
        }
    }
    r.skipSpace();
    if (r.i != s.len) return error.InvalidText;

    const out = try a.create(Array);
    out.* = .{ .elem = elem };
    if (items.items.len == 0) return out;
    const sizes = try a.alloc(u32, ndim);
    for (sizes, dims[0..ndim]) |*n, d| n.* = d.?;
    out.* = .{ .elem = elem, .dims = sizes, .lower = try a.dupe(i32, lower[0..ndim]), .items = items.items };
    return out;
}

// ---- text --------------------------------------------------------------------

/// `array_out`: `{1,2,NULL}`, the dimensions first when a lower bound is not 1.
pub fn print(a: Allocator, x: *const Array, zone: ?*const datetime.Zone) eval.Error![]const u8 {
    if (x.items.len == 0) return "{}";
    var out: std.ArrayList(u8) = .empty;
    for (x.lower) |lo| if (lo != 1) {
        try out.appendSlice(a, try dimsText(a, x));
        try out.append(a, '=');
        break;
    };
    var at: usize = 0;
    try writeLevel(a, &out, x, x.dims, &at, zone);
    return out.items;
}

/// `array_dims`: `[1:3][1:2]`.
pub fn dimsText(a: Allocator, x: *const Array) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (x.lower, 0..) |lo, d| try out.appendSlice(a, try a.print("[{d}:{d}]", .{ lo, x.upper(d) }));
    return out.items;
}

fn writeLevel(a: Allocator, out: *std.ArrayList(u8), x: *const Array, dims: []const u32, at: *usize, zone: ?*const datetime.Zone) eval.Error!void {
    try out.append(a, '{');
    for (0..dims[0]) |k| {
        if (k > 0) try out.append(a, ',');
        if (dims.len > 1) {
            try writeLevel(a, out, x, dims[1..], at, zone);
            continue;
        }
        const v = x.items[at.*];
        at.* += 1;
        const s = try eval.print(a, v, zone) orelse {
            try out.appendSlice(a, "NULL");
            continue;
        };
        const quoted = s.len == 0 or std.ascii.eqlIgnoreCase(s, "null") or for (s) |c| {
            if (isSpace(c) or std.mem.findScalar(u8, "\"\\{},", c) != null) break true;
        } else false;
        if (quoted) try out.append(a, '"');
        for (s) |c| {
            if (c == '"' or c == '\\') try out.append(a, '\\');
            try out.append(a, c);
        }
        if (quoted) try out.append(a, '"');
    }
    try out.append(a, '}');
}
