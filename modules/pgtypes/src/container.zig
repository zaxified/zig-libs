// SPDX-License-Identifier: MIT

//! Arrays, ranges and multiranges of the built-in types: the element or
//! subtype comes from the catalog (`gen/types.zig`).
//!
//! Array binary: ndim (i32, 0..6), a has-null flag (i32, 0 or 1), the
//! element type OID (u32, must be the array's element type), per dimension
//! its length and lower bound (i32 each), then each element as a length
//! (i32, -1 for NULL) and its bytes. An array with no element is sent with
//! ndim 0. Text: `{…}` nested per dimension, `[lb:ub]…=` before it when a
//! lower bound is not 1, elements separated by the type's delimiter (`;` for
//! box, `,` otherwise), `NULL` for a null, an element quoted when it is
//! empty, reads as NULL, or holds a quote, backslash, brace, the delimiter or
//! white space (`\` escapes `"` and `\` inside quotes).
//!
//! Range binary: a flags byte (0x01 empty, 0x02 lower inclusive, 0x04 upper
//! inclusive, 0x08 lower infinite, 0x10 upper infinite), then each finite
//! bound as a length (i32) and the subtype's bytes. The server makes the
//! range canonical: int4range, int8range and daterange become `[a,b)`
//! (an exclusive lower bound and an inclusive upper bound move by one; a
//! date's infinity stays, with its flag), and
//! a range whose bounds are equal and not both inclusive is empty; a lower
//! bound above the upper one is refused. Text: `empty`, or `[`/`(`, the
//! lower bound (nothing when infinite), `,`, the upper bound, `]`/`)`; a
//! bound quoted when empty or holding a quote, backslash, comma, bracket,
//! parenthesis or white space (`"` and `\` doubled inside quotes).
//!
//! Multirange binary: a count (i32), then each range as a length (i32) and
//! its binary form. The server drops empty ranges, sorts them and merges the
//! ones that overlap or touch. Text: `{` ranges joined by `,` `}`.

const std = @import("std");
const time = @import("time.zig");
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const scalar = @import("scalar.zig");
const numeric = @import("numeric.zig");
const value = @import("value.zig");
const catalog = @import("gen/types.zig");
const oid = catalog.oid;
const Value = value.Value;
const DecodeError = value.DecodeError;
const Registry = @import("registry.zig").Registry;

/// The server's array dimension limit (MAXDIM).
pub const max_dims = 6;

pub const Dim = struct { len: u32, lower: i32 };

pub const Array = struct {
    /// The element type OID.
    elem: u32,
    /// Empty for an array with no element.
    dims: []const Dim,
    /// Row-major; null is SQL NULL.
    items: []const ?Value,
    /// The element type's delimiter in text, when the registry the array
    /// was decoded with gave it (a user-defined element type); null: the
    /// built-in type's, else `,`.
    delim: ?u8 = null,
};

pub const Range = struct {
    /// The range type OID.
    type: u32,
    /// The subtype OID.
    sub: u32,
    empty: bool,
    /// Null: unbounded (infinite).
    lower: ?*const Value,
    upper: ?*const Value,
    lower_inc: bool,
    upper_inc: bool,
};

pub const Multirange = struct {
    /// The range type OID.
    range: u32,
    ranges: []const Range,
};

// ── arrays ───────────────────────────────────────────────────────────────────

/// Decodes an array of element type `elem` in binary (`reg`: user-defined
/// element types).
pub fn decodeArrayBinary(gpa: Allocator, reg: ?*const Registry, elem: u32, b: []const u8) DecodeError!Array {
    var r: Reader = .{ .b = b };
    const ndim = try r.int(i32);
    const flags = try r.int(i32);
    const elem_oid = try r.int(u32);
    if (ndim < 0 or ndim > max_dims) return error.InvalidBinary;
    if (flags != 0 and flags != 1) return error.InvalidBinary;
    if (elem_oid != elem and checksOid(elem)) return error.InvalidBinary;
    var dims_buf: [max_dims]Dim = undefined;
    var total: u64 = 1;
    for (0..@intCast(ndim)) |i| {
        const len = try r.int(i32);
        const lower = try r.int(i32);
        if (len < 0) return error.InvalidBinary;
        // The upper bound (lower + len - 1) must stay below the i32 maximum.
        if (@as(i64, lower) + len > std.math.maxInt(i32)) return error.InvalidBinary;
        dims_buf[i] = .{ .len = @intCast(len), .lower = lower };
        total *= @intCast(len);
        if (total > max_items) return error.InvalidBinary;
    }
    if (ndim == 0) total = 0;
    // Each element takes at least its length word: no allocation past what
    // the bytes can hold.
    if (total > (b.len - r.i) / 4) return error.InvalidBinary;
    const items = try gpa.alloc(?Value, @intCast(total));
    for (items) |*it| {
        const len = try r.int(i32);
        if (len == -1) {
            it.* = null;
            continue;
        }
        if (len < 0) return error.InvalidBinary;
        const bytes = try r.take(@intCast(len));
        it.* = value.decodeIn(gpa, reg, elem, .binary, bytes) catch |e| return switch (e) {
            error.InvalidText => error.InvalidBinary,
            else => e,
        };
    }
    if (!r.done()) return error.InvalidBinary;
    const dims: []const Dim = if (total == 0) &.{} else try gpa.dupe(Dim, dims_buf[0..@intCast(ndim)]);
    return .{ .elem = elem, .dims = dims, .items = items, .delim = userDelim(reg, elem) };
}

/// The server holds the element type an array names (and the type a record
/// field names) to the expected one only when that has an OID below 10000,
/// the hand-assigned ones every database shares; any OID passes for a type
/// above (observed: pg_class 83 checked; pg_am's row type 10015, an
/// information_schema domain 13348, user enums, domains, composites and
/// ranges not).
fn checksOid(expected: u32) bool {
    return expected < 10000;
}

/// The server's limit on the number of array elements (MaxArraySize).
const max_items: u64 = (1 << 30) / 8;

/// What decode guarantees of an array's shape, checked on a hand-built one:
/// at most `max_dims` dimensions, each length an i32, the items filling
/// them exactly (none for no dimension).
fn checkShape(a: Array) void {
    if (a.dims.len > max_dims) @panic("pgtypes: an array of more than 6 dimensions");
    var total: u64 = if (a.dims.len == 0) 0 else 1;
    for (a.dims) |d| {
        _ = scalar.wireLen(d.len, "an array dimension");
        total = std.math.mul(u64, total, d.len) catch @panic("pgtypes: an array whose items do not fill its dimensions");
    }
    if (total != a.items.len) @panic("pgtypes: an array whose items do not fill its dimensions");
}

pub fn encodeArrayBinary(w: *Writer, a: Array) Writer.Error!void {
    checkShape(a);
    var has_null = false;
    for (a.items) |it| if (it == null) {
        has_null = true;
    };
    try writeInt(w, i32, @intCast(a.dims.len));
    try writeInt(w, i32, @intFromBool(has_null));
    try writeInt(w, u32, a.elem);
    for (a.dims) |d| {
        try writeInt(w, i32, @intCast(d.len));
        try writeInt(w, i32, d.lower);
    }
    for (a.items) |it| {
        if (it) |v| {
            try writeInt(w, i32, scalar.wireLen(binaryLen(v), "an array element"));
            try value.encodeBinary(w, v);
        } else try writeInt(w, i32, -1);
    }
}

/// The length of `value.encodeBinary(v)`, in time linear in `v`'s size:
/// a container's length from its parts' (encoding each part to count it
/// would double the work per nesting level).
pub fn binaryLen(v: Value) usize {
    switch (v) {
        .array => |a| {
            var n: usize = 12 + 8 * a.dims.len;
            for (a.items) |it| n += 4 + if (it) |x| binaryLen(x) else 0;
            return n;
        },
        .range => |rg| {
            var n: usize = 1;
            if (!rg.empty) for ([_]?*const Value{ rg.lower, rg.upper }) |b| if (b) |x| {
                n += 4 + binaryLen(x.*);
            };
            return n;
        },
        .multirange => |m| {
            var n: usize = 4;
            for (m.ranges) |rg| n += 4 + binaryLen(.{ .range = rg });
            return n;
        },
        .record => |rec| {
            var n: usize = 4;
            for (rec.fields) |f| n += 8 + if (f.value) |x| binaryLen(x) else 0;
            return n;
        },
        // The fixed-length forms, without encoding the value to count it
        // (bench 2026-12-03: an int4[16] parameter encoded each element
        // twice).
        .bool => return 1,
        .int2 => return 2,
        .int4, .oid, .float4, .date => return 4,
        .int8, .oid8, .float8, .timestamp, .timestamptz, .time => return 8,
        .timetz => return 12,
        .uuid, .interval => return 16,
        .text, .bytea => |x| return x.len,
        else => {
            var cw: Writer.Discarding = .init(&.{});
            value.encodeBinary(&cw.writer, v) catch unreachable;
            return @intCast(cw.count);
        },
    }
}

test "binaryLen: the fixed lengths are the encoded lengths" {
    const vs = [_]Value{
        .{ .bool = true },                              .{ .int2 = -2 },           .{ .int4 = 7 },                                            .{ .oid = 26 },
        .{ .float4 = 1.5 },                             .{ .date = -3 },           .{ .int8 = -9 },                                           .{ .oid8 = 1 << 40 },
        .{ .float8 = 2.25 },                            .{ .timestamp = 5 },       .{ .timestamptz = 6 },                                     .{ .time = 7 },
        .{ .timetz = .{ .micros = 8, .zone = -3600 } }, .{ .uuid = @splat(0xab) }, .{ .interval = .{ .months = 1, .days = 2, .micros = 3 } },
        .{ .text = "héllo" },
        .{ .bytea = "\x00\x01" },
    };
    for (vs) |v| {
        var buf: [64]u8 = undefined;
        var w: Writer = .fixed(&buf);
        try value.encodeBinary(&w, v);
        try std.testing.expectEqual(w.buffered().len, binaryLen(v));
    }
}

fn delimiterOf(reg: ?*const Registry, elem: u32) u8 {
    return userDelim(reg, elem) orelse if (value.lookup(elem)) |t| t.delim else ',';
}

/// A user-defined type's delimiter (its pg_type.typdelim: `;` for a domain
/// over box, observed).
fn userDelim(reg: ?*const Registry, elem: u32) ?u8 {
    const u = (reg orelse return null).get(elem) orelse return null;
    return u.delim;
}

pub fn formatArrayText(w: *Writer, a: Array) Writer.Error!void {
    checkShape(a);
    if (a.dims.len == 0) return w.writeAll("{}");
    const delim = a.delim orelse delimiterOf(null, a.elem);
    var decorate = false;
    for (a.dims) |d| if (d.lower != 1) {
        decorate = true;
    };
    if (decorate) {
        for (a.dims) |d| try w.print("[{d}:{d}]", .{ d.lower, @as(i64, d.lower) + d.len - 1 });
        try w.writeByte('=');
    }
    var idx: usize = 0;
    try formatLevel(w, a, 0, &idx, delim);
}

fn formatLevel(w: *Writer, a: Array, level: usize, idx: *usize, delim: u8) Writer.Error!void {
    try w.writeByte('{');
    for (0..a.dims[level].len) |i| {
        if (i > 0) try w.writeByte(delim);
        if (level + 1 < a.dims.len) {
            try formatLevel(w, a, level + 1, idx, delim);
            continue;
        }
        const it = a.items[idx.*];
        idx.* += 1;
        if (it) |v| try writeArrayElem(w, v, delim) else try w.writeAll("NULL");
    }
    try w.writeByte('}');
}

fn writeArrayElem(w: *Writer, v: Value, delim: u8) Writer.Error!void {
    const special = [_]u8{ '"', '\\', '{', '}', delim };
    var scan: Quoter = .{ .special = &special };
    try scan.run(v);
    const quote = scan.len == 0 or (scan.len == 4 and std.ascii.eqlIgnoreCase(&scan.head, "NULL")) or scan.quote;
    if (!quote) return value.formatText(w, v);
    var esc: Quoter = .{ .out = w, .escape = .backslash };
    try w.writeByte('"');
    try esc.run(v);
    try w.writeByte('"');
}

/// Formats a value into nothing, noting its length, its first four bytes
/// and whether it holds a byte that needs quoting; or into `out` with `"`
/// and `\` escaped. Element and bound texts need no allocation this way.
/// The scan stops at the first byte that needs quoting: a nested container
/// starts with one (`(`, `{`, `[`, `"`), so formatting is not repeated per
/// nesting level.
const Quoter = struct {
    out: ?*Writer = null,
    special: []const u8 = "",
    escape: enum { backslash, double } = .backslash,
    len: usize = 0,
    head: [4]u8 = undefined,
    quote: bool = false,
    buf: [64]u8 = undefined,
    w: Writer = undefined,

    fn run(q: *Quoter, v: Value) Writer.Error!void {
        // A scan sees every write as it happens (no buffer) so it can stop.
        q.w = .{ .vtable = &.{ .drain = drain }, .buffer = if (q.out == null) &.{} else &q.buf };
        value.formatText(&q.w, v) catch |e| if (!q.stopped()) return e;
        q.w.flush() catch |e| if (!q.stopped()) return e;
    }

    fn stopped(q: *const Quoter) bool {
        return q.out == null and q.quote;
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const q: *Quoter = @alignCast(@fieldParentPtr("w", w));
        if (q.stopped()) return error.WriteFailed;
        try q.feed(w.buffer[0..w.end]);
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try q.feed(d);
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| try q.feed(last);
        if (q.stopped()) return error.WriteFailed;
        return n + last.len * splat;
    }

    fn feed(q: *Quoter, bytes: []const u8) Writer.Error!void {
        for (bytes) |c| {
            if (q.len < 4) q.head[q.len] = c;
            q.len += 1;
            if (isSpace(c) or std.mem.indexOfScalar(u8, q.special, c) != null) q.quote = true;
            if (q.out) |o| {
                if (c == '"' or c == '\\') try o.writeByte(if (q.escape == .double) c else '\\');
                try o.writeByte(c);
            }
        }
    }
};

fn isSpace(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\n' or c == '\r' or c == 0x0b or c == 0x0c;
}

/// Decodes the server's text output of an array of element type `elem`.
pub fn decodeArrayText(gpa: Allocator, reg: ?*const Registry, elem: u32, s: []const u8) DecodeError!Array {
    const delim = delimiterOf(reg, elem);
    var p: TextParser = .{ .s = s, .gpa = gpa, .reg = reg, .elem = elem, .delim = delim };
    var dims_buf: [max_dims]Dim = undefined;
    var ndim: usize = 0;
    var explicit = false;
    if (s.len > 0 and s[0] == '[') {
        explicit = true;
        while (p.peek() == '[') {
            if (ndim == max_dims) return error.InvalidText;
            p.i += 1;
            // Both bounds are i32 (the upper one below the maximum), so
            // `hi - lo + 1` cannot overflow.
            const lo: i64 = std.math.cast(i32, try p.int()) orelse return error.InvalidText;
            try p.eat(':');
            const hi: i64 = std.math.cast(i32, try p.int()) orelse return error.InvalidText;
            try p.eat(']');
            if (hi < lo - 1 or hi >= std.math.maxInt(i32)) return error.InvalidText;
            dims_buf[ndim] = .{ .lower = @intCast(lo), .len = @intCast(hi - lo + 1) };
            ndim += 1;
        }
        try p.eat('=');
    }
    var items: std.ArrayList(?Value) = .empty;
    var shape: [max_dims]?u32 = @splat(null);
    var depth: usize = 0;
    try p.level(&items, &shape, 0, &depth);
    if (p.i != s.len) return error.InvalidText;
    if (items.items.len == 0) {
        if (explicit or depth != 1) return error.InvalidText;
        return .{ .elem = elem, .dims = &.{}, .items = &.{}, .delim = userDelim(reg, elem) };
    }
    if (explicit) {
        if (ndim != depth) return error.InvalidText;
        for (0..ndim) |i| if (shape[i].? != dims_buf[i].len) return error.InvalidText;
    } else {
        ndim = depth;
        for (0..ndim) |i| dims_buf[i] = .{ .len = shape[i].?, .lower = 1 };
    }
    return .{ .elem = elem, .dims = try gpa.dupe(Dim, dims_buf[0..ndim]), .items = try items.toOwnedSlice(gpa), .delim = userDelim(reg, elem) };
}

const TextParser = struct {
    s: []const u8,
    i: usize = 0,
    gpa: Allocator,
    reg: ?*const Registry,
    elem: u32,
    delim: u8,

    fn peek(p: *const TextParser) ?u8 {
        return if (p.i < p.s.len) p.s[p.i] else null;
    }

    fn eat(p: *TextParser, c: u8) DecodeError!void {
        if (p.peek() != c) return error.InvalidText;
        p.i += 1;
    }

    fn int(p: *TextParser) DecodeError!i64 {
        const start = p.i;
        if (p.peek() == '-') p.i += 1;
        while (p.peek()) |c| {
            if (c < '0' or c > '9') break;
            p.i += 1;
        }
        return std.fmt.parseInt(i64, p.s[start..p.i], 10) catch error.InvalidText;
    }

    /// One `{…}` at nesting `lvl`; records each level's length (all
    /// sub-arrays of a level must agree) and the deepest level reached.
    fn level(p: *TextParser, items: *std.ArrayList(?Value), shape: *[max_dims]?u32, lvl: usize, depth: *usize) DecodeError!void {
        if (lvl >= max_dims) return error.InvalidText;
        try p.eat('{');
        depth.* = @max(depth.*, lvl + 1);
        var n: u32 = 0;
        if (p.peek() == '}') {
            p.i += 1;
            if (lvl != 0) return error.InvalidText;
            return;
        }
        const nested = p.peek() == '{';
        while (true) {
            if (nested) {
                try p.level(items, shape, lvl + 1, depth);
            } else {
                try items.append(p.gpa, try p.element());
            }
            n += 1;
            const c = p.peek() orelse return error.InvalidText;
            p.i += 1;
            if (c == '}') break;
            if (c != p.delim) return error.InvalidText;
        }
        if (!nested and depth.* != lvl + 1) return error.InvalidText;
        if (shape[lvl]) |want| {
            if (want != n) return error.InvalidText;
        } else shape[lvl] = n;
    }

    fn element(p: *TextParser) DecodeError!?Value {
        if (p.peek() == '"') {
            p.i += 1;
            var buf: std.ArrayList(u8) = .empty;
            while (true) {
                const c = p.peek() orelse return error.InvalidText;
                p.i += 1;
                if (c == '"') break;
                if (c == '\\') {
                    const e = p.peek() orelse return error.InvalidText;
                    p.i += 1;
                    try buf.append(p.gpa, e);
                } else try buf.append(p.gpa, c);
            }
            return try value.decodeIn(p.gpa, p.reg, p.elem, .text, try buf.toOwnedSlice(p.gpa));
        }
        const start = p.i;
        while (p.peek()) |c| {
            if (c == p.delim or c == '}' or c == '{' or c == '"' or c == '\\' or isSpace(c)) break;
            p.i += 1;
        }
        const raw = p.s[start..p.i];
        if (raw.len == 0) return error.InvalidText;
        if (std.ascii.eqlIgnoreCase(raw, "NULL")) return null;
        return try value.decodeIn(p.gpa, p.reg, p.elem, .text, raw);
    }
};

// ── ranges ───────────────────────────────────────────────────────────────────

const f_empty: u8 = 0x01;
const f_lb_inc: u8 = 0x02;
const f_ub_inc: u8 = 0x04;
const f_lb_inf: u8 = 0x08;
const f_ub_inf: u8 = 0x10;

/// What decoding a range type needs: its subtype, and whether the server
/// makes it discrete (`[a,b)`).
pub const RangeInfo = struct { type: u32, sub: u32, discrete: bool };

/// A built-in range type, or a user-defined one in `reg` that has no
/// canonical function (one that has runs code this module cannot); null
/// otherwise.
pub fn rangeInfo(reg: ?*const Registry, range_oid: u32) ?RangeInfo {
    if (value.lookup(range_oid)) |t| {
        if (t.kind != 'r') return null;
        const discrete = range_oid == oid.int4range or range_oid == oid.int8range or range_oid == oid.daterange;
        return .{ .type = range_oid, .sub = t.sub, .discrete = discrete };
    }
    const u = (reg orelse return null).get(range_oid) orelse return null;
    return switch (u.kind) {
        .range => |x| if (x.canonical) null else .{ .type = range_oid, .sub = x.sub, .discrete = false },
        else => null,
    };
}

/// Decodes a range in binary, made canonical as the server makes it.
pub fn decodeRangeBinary(gpa: Allocator, reg: ?*const Registry, range_oid: u32, b: []const u8) DecodeError!Range {
    const info = rangeInfo(reg, range_oid) orelse return error.UnsupportedType;
    var r: Reader = .{ .b = b };
    const flags = try r.byte();
    var rg: Range = .{ .type = range_oid, .sub = info.sub, .empty = false, .lower = null, .upper = null, .lower_inc = flags & f_lb_inc != 0, .upper_inc = flags & f_ub_inc != 0 };
    if (flags & (f_empty | f_lb_inf) == 0) rg.lower = try boundBinary(gpa, reg, info.sub, &r);
    if (flags & (f_empty | f_ub_inf) == 0) rg.upper = try boundBinary(gpa, reg, info.sub, &r);
    if (!r.done()) return error.InvalidBinary;
    if (flags & f_empty != 0) return emptyRange(info);
    return canonical(gpa, rg, info) catch |e| switch (e) {
        error.InvalidText => error.InvalidBinary,
        else => e,
    };
}

fn emptyRange(info: RangeInfo) Range {
    return .{ .type = info.type, .sub = info.sub, .empty = true, .lower = null, .upper = null, .lower_inc = false, .upper_inc = false };
}

fn boundBinary(gpa: Allocator, reg: ?*const Registry, sub: u32, r: *Reader) DecodeError!*const Value {
    const len = try r.int(i32);
    if (len < 0) return error.InvalidBinary;
    const bytes = try r.take(@intCast(len));
    const v = try gpa.create(Value);
    v.* = value.decodeIn(gpa, reg, sub, .binary, bytes) catch |e| return switch (e) {
        error.InvalidText => error.InvalidBinary,
        else => e,
    };
    return v;
}

/// The server's canonical form: an infinite bound is exclusive; a discrete
/// range is `[a,b)`; equal bounds not both inclusive make it empty; a lower
/// bound above the upper one is refused.
fn canonical(gpa: Allocator, in: Range, info: RangeInfo) DecodeError!Range {
    var rg = in;
    if (rg.lower == null) rg.lower_inc = false;
    if (rg.upper == null) rg.upper_inc = false;
    if (rg.lower != null and rg.upper != null) switch (try compare(rg.lower.?.*, rg.upper.?.*)) {
        .gt => return error.InvalidText,
        .eq => if (!(rg.lower_inc and rg.upper_inc)) return emptyRange(info),
        .lt => {},
    };
    if (info.discrete) {
        {
            // A date's infinities stay as they are, flags included.
            if (rg.lower) |l| if (!rg.lower_inc and !isInfinite(l.*)) {
                rg.lower = try step(gpa, l.*);
                rg.lower_inc = true;
            };
            if (rg.upper) |u| if (rg.upper_inc and !isInfinite(u.*)) {
                rg.upper = try step(gpa, u.*);
                rg.upper_inc = false;
            };
        }
    }
    if (rg.lower != null and rg.upper != null) {
        if (try compare(rg.lower.?.*, rg.upper.?.*) == .eq and !(rg.lower_inc and rg.upper_inc)) return emptyRange(info);
    }
    return rg;
}

fn isInfinite(v: Value) bool {
    return v == .date and (v.date == std.math.maxInt(i32) or v.date == std.math.minInt(i32));
}

/// The next value of a discrete subtype.
fn step(gpa: Allocator, v: Value) DecodeError!*const Value {
    const out = try gpa.create(Value);
    out.* = switch (v) {
        .int4 => |x| .{ .int4 = std.math.add(i32, x, 1) catch return error.InvalidText },
        .int8 => |x| .{ .int8 = std.math.add(i64, x, 1) catch return error.InvalidText },
        // The next day must still be a date (observed: the server refuses
        // `(5874897-12-31,)`, whose canonical lower bound is past the end;
        // found by the fuzz harness).
        .date => |x| blk: {
            const d = std.math.add(i32, x, 1) catch return error.InvalidText;
            var be: [4]u8 = undefined;
            std.mem.writeInt(i32, &be, d, .big);
            _ = time.date.decodeBinary(&be) catch return error.InvalidText;
            break :blk .{ .date = d };
        },
        else => return error.UnsupportedType,
    };
    return out;
}

/// The subtypes a range can have here: the built-in ones' and the scalar
/// types with a plain order (a domain over one counts as it).
pub fn orderable(t: u32) bool {
    return switch (t) {
        oid.int2, oid.int4, oid.int8, oid.float4, oid.float8, oid.numeric, oid.date, oid.time, oid.timestamp, oid.timestamptz => true,
        else => false,
    };
}

/// The server's order of the `orderable` types (floats: NaN above
/// everything and equal to itself, -0 equal to 0).
fn compare(a: Value, b: Value) DecodeError!std.math.Order {
    return switch (a) {
        .int2 => |x| std.math.order(x, b.int2),
        .float4 => |x| floatOrder(x, b.float4),
        .float8 => |x| floatOrder(x, b.float8),
        .time => |x| std.math.order(x, b.time),
        .int4 => |x| std.math.order(x, b.int4),
        .int8 => |x| std.math.order(x, b.int8),
        .date => |x| std.math.order(x, b.date),
        .timestamp => |x| std.math.order(x, b.timestamp),
        .timestamptz => |x| std.math.order(x, b.timestamptz),
        .numeric => |x| numeric.compare(x, b.numeric),
        else => error.UnsupportedType,
    };
}

fn floatOrder(x: anytype, y: @TypeOf(x)) std.math.Order {
    const xn = std.math.isNan(x);
    const yn = std.math.isNan(y);
    if (xn or yn) return std.math.order(@intFromBool(xn), @intFromBool(yn));
    return std.math.order(x, y);
}

pub fn encodeRangeBinary(w: *Writer, rg: Range) Writer.Error!void {
    if (rg.empty) return w.writeByte(f_empty);
    var flags: u8 = 0;
    if (rg.lower_inc) flags |= f_lb_inc;
    if (rg.upper_inc) flags |= f_ub_inc;
    if (rg.lower == null) flags |= f_lb_inf;
    if (rg.upper == null) flags |= f_ub_inf;
    try w.writeByte(flags);
    for ([_]?*const Value{ rg.lower, rg.upper }) |bound| if (bound) |v| {
        try writeInt(w, i32, scalar.wireLen(binaryLen(v.*), "a range bound"));
        try value.encodeBinary(w, v.*);
    };
}

pub fn formatRangeText(w: *Writer, rg: Range) Writer.Error!void {
    if (rg.empty) return w.writeAll("empty");
    try w.writeByte(if (rg.lower_inc) '[' else '(');
    if (rg.lower) |v| try writeBound(w, v.*);
    try w.writeByte(',');
    if (rg.upper) |v| try writeBound(w, v.*);
    try w.writeByte(if (rg.upper_inc) ']' else ')');
}

fn writeBound(w: *Writer, v: Value) Writer.Error!void {
    var scan: Quoter = .{ .special = "\"\\,()[]" };
    try scan.run(v);
    if (scan.len != 0 and !scan.quote) return value.formatText(w, v);
    var esc: Quoter = .{ .out = w, .escape = .double };
    try w.writeByte('"');
    try esc.run(v);
    try w.writeByte('"');
}

/// Decodes the server's text output of a range.
pub fn decodeRangeText(gpa: Allocator, reg: ?*const Registry, range_oid: u32, s: []const u8) DecodeError!Range {
    const info = rangeInfo(reg, range_oid) orelse return error.UnsupportedType;
    if (std.mem.eql(u8, s, "empty")) return emptyRange(info);
    var p: RangeParser = .{ .s = s, .gpa = gpa, .reg = reg, .info = info };
    const rg = try p.range();
    if (p.i != s.len) return error.InvalidText;
    return rg;
}

const RangeParser = struct {
    s: []const u8,
    i: usize = 0,
    gpa: Allocator,
    reg: ?*const Registry,
    info: RangeInfo,

    fn range(p: *RangeParser) DecodeError!Range {
        if (p.i >= p.s.len) return error.InvalidText;
        const lo_inc = switch (p.s[p.i]) {
            '[' => true,
            '(' => false,
            else => return error.InvalidText,
        };
        p.i += 1;
        const lower = try p.bound();
        if (p.i >= p.s.len or p.s[p.i] != ',') return error.InvalidText;
        p.i += 1;
        const upper = try p.bound();
        if (p.i >= p.s.len) return error.InvalidText;
        const up_inc = switch (p.s[p.i]) {
            ']' => true,
            ')' => false,
            else => return error.InvalidText,
        };
        p.i += 1;
        const rg: Range = .{ .type = p.info.type, .sub = p.info.sub, .empty = false, .lower = lower, .upper = upper, .lower_inc = lo_inc, .upper_inc = up_inc };
        // The server's output is already canonical: reading it changes nothing.
        const c = try canonical(p.gpa, rg, p.info);
        if (c.empty or c.lower_inc != rg.lower_inc or c.upper_inc != rg.upper_inc) return error.InvalidText;
        return rg;
    }

    /// A bound up to `,` or the closing bracket; null when empty (infinite).
    fn bound(p: *RangeParser) DecodeError!?*const Value {
        const text = if (p.i < p.s.len and p.s[p.i] == '"')
            try readQuoted(p.gpa, p.s, &p.i)
        else blk: {
            const start = p.i;
            while (p.i < p.s.len) : (p.i += 1) {
                const c = p.s[p.i];
                if (c == ',' or c == ']' or c == ')' or c == '"' or c == '\\' or c == '(' or c == '[' or isSpace(c)) break;
            }
            if (p.i == start) return null;
            break :blk p.s[start..p.i];
        };
        const v = try p.gpa.create(Value);
        v.* = try value.decodeIn(p.gpa, p.reg, p.info.sub, .text, text);
        return v;
    }
};

/// A `"…"` field of a range or record (at `i.*`): `""` is a quote, `\x` is x.
fn readQuoted(gpa: Allocator, s: []const u8, i: *usize) DecodeError![]const u8 {
    std.debug.assert(s[i.*] == '"');
    i.* += 1;
    var buf: std.ArrayList(u8) = .empty;
    while (true) {
        if (i.* >= s.len) return error.InvalidText;
        const c = s[i.*];
        i.* += 1;
        if (c == '\\') {
            if (i.* >= s.len) return error.InvalidText;
            try buf.append(gpa, s[i.*]);
            i.* += 1;
        } else if (c == '"') {
            if (i.* < s.len and s[i.*] == '"') {
                try buf.append(gpa, '"');
                i.* += 1;
            } else break;
        } else try buf.append(gpa, c);
    }
    return buf.toOwnedSlice(gpa);
}

// ── multiranges ──────────────────────────────────────────────────────────────

/// Decodes a multirange of range type `range_oid` in binary.
pub fn decodeMultirangeBinary(gpa: Allocator, reg: ?*const Registry, range_oid: u32, b: []const u8) DecodeError!Multirange {
    _ = rangeInfo(reg, range_oid) orelse return error.UnsupportedType;
    var r: Reader = .{ .b = b };
    const n = try r.int(i32);
    if (n < 0) return error.InvalidBinary;
    var list: std.ArrayList(Range) = .empty;
    for (0..@intCast(n)) |_| {
        const len = try r.int(i32);
        if (len < 0) return error.InvalidBinary;
        try list.append(gpa, try decodeRangeBinary(gpa, reg, range_oid, try r.take(@intCast(len))));
    }
    if (!r.done()) return error.InvalidBinary;
    return .{ .range = range_oid, .ranges = try normalise(gpa, list.items) };
}

/// Drops empty ranges, sorts by lower bound, merges overlapping or touching
/// ones.
fn normalise(gpa: Allocator, in: []Range) DecodeError![]const Range {
    var list: std.ArrayList(Range) = .empty;
    for (in) |rg| if (!rg.empty) try list.append(gpa, rg);
    const items = list.items;
    // By the lower bound (an infinite one first). The bounds of one
    // multirange share a subtype `compare` orders, so it does not fail;
    // should it, the first error is kept and returned.
    var ctx: SortCtx = .{};
    std.sort.pdq(Range, items, &ctx, SortCtx.less);
    if (ctx.err) |e| return e;
    var out: std.ArrayList(Range) = .empty;
    for (items) |rg| {
        if (out.items.len > 0) {
            const last = &out.items[out.items.len - 1];
            if (try touches(last.*, rg)) {
                if (try upperLess(last.*, rg)) {
                    last.upper = rg.upper;
                    last.upper_inc = rg.upper_inc;
                }
                continue;
            }
        }
        try out.append(gpa, rg);
    }
    return out.toOwnedSlice(gpa);
}

const SortCtx = struct {
    err: ?DecodeError = null,

    fn less(ctx: *SortCtx, a: Range, b: Range) bool {
        return lowerLess(a, b) catch |e| {
            if (ctx.err == null) ctx.err = e;
            return false;
        };
    }
};

/// a's lower bound sorts before b's (an infinite one first; at equal
/// values an inclusive one first).
fn lowerLess(a: Range, b: Range) DecodeError!bool {
    if (a.lower == null) return b.lower != null;
    if (b.lower == null) return false;
    return switch (try compare(a.lower.?.*, b.lower.?.*)) {
        .lt => true,
        .gt => false,
        .eq => a.lower_inc and !b.lower_inc,
    };
}

/// a's upper bound is below b's (an infinite one is last; at equal values
/// an exclusive one first).
fn upperLess(a: Range, b: Range) DecodeError!bool {
    if (a.upper == null) return false;
    if (b.upper == null) return true;
    return switch (try compare(a.upper.?.*, b.upper.?.*)) {
        .lt => true,
        .gt => false,
        .eq => !a.upper_inc and b.upper_inc,
    };
}

/// `b` (sorted after `a`) overlaps `a` or starts where `a` ends with one
/// of the two bounds inclusive.
fn touches(a: Range, b: Range) DecodeError!bool {
    if (a.upper == null or b.lower == null) return true;
    return switch (try compare(a.upper.?.*, b.lower.?.*)) {
        .gt => true,
        .lt => false,
        .eq => a.upper_inc or b.lower_inc,
    };
}

pub fn encodeMultirangeBinary(w: *Writer, m: Multirange) Writer.Error!void {
    try writeInt(w, i32, scalar.wireLen(m.ranges.len, "a multirange's range count"));
    for (m.ranges) |rg| {
        try writeInt(w, i32, scalar.wireLen(binaryLen(.{ .range = rg }), "a multirange member"));
        try encodeRangeBinary(w, rg);
    }
}

pub fn formatMultirangeText(w: *Writer, m: Multirange) Writer.Error!void {
    try w.writeByte('{');
    for (m.ranges, 0..) |rg, i| {
        if (i > 0) try w.writeByte(',');
        try formatRangeText(w, rg);
    }
    try w.writeByte('}');
}

pub fn decodeMultirangeText(gpa: Allocator, reg: ?*const Registry, range_oid: u32, s: []const u8) DecodeError!Multirange {
    const info = rangeInfo(reg, range_oid) orelse return error.UnsupportedType;
    if (s.len < 2 or s[0] != '{' or s[s.len - 1] != '}') return error.InvalidText;
    var list: std.ArrayList(Range) = .empty;
    var p: RangeParser = .{ .s = s[0 .. s.len - 1], .i = 1, .gpa = gpa, .reg = reg, .info = info };
    if (p.i < p.s.len) while (true) {
        try list.append(gpa, try p.range());
        if (p.i == p.s.len) break;
        if (p.s[p.i] != ',') return error.InvalidText;
        p.i += 1;
    };
    // The server's output is normalised: no range empty (`range` refuses
    // one), each starting after the previous one ends without touching it.
    // Checked in one pass; no sort.
    const rs = list.items;
    for (1..@max(rs.len, 1)) |i| {
        if (!try lowerLess(rs[i - 1], rs[i]) or try touches(rs[i - 1], rs[i])) return error.InvalidText;
    }
    return .{ .range = range_oid, .ranges = try list.toOwnedSlice(gpa) };
}

// ── records ──────────────────────────────────────────────────────────────────

pub const Record = struct {
    /// The composite type, or `oid.record` for an anonymous row.
    type: u32,
    fields: []const Field,
};

pub const Field = struct {
    /// The field's type OID as the binary form names it.
    type: u32,
    /// Null is SQL NULL.
    value: ?Value,
};

/// Decodes a record in binary: a field count (i32), then per field its type
/// OID, a length (i32, -1 for NULL) and its bytes. `attrs`: the composite
/// type's field types: the count must match, and each OID where the field's
/// type is built-in (null: an anonymous record, any field type with a
/// codec).
pub fn decodeRecordBinary(gpa: Allocator, reg: ?*const Registry, type_oid: u32, attrs: ?[]const u32, b: []const u8) DecodeError!Record {
    var r: Reader = .{ .b = b };
    const n = try r.int(i32);
    if (n < 0) return error.InvalidBinary;
    if (attrs) |a| if (a.len != n) return error.InvalidBinary;
    // Each field takes at least 8 bytes: no allocation past what the bytes hold.
    if (@as(usize, @intCast(n)) > (b.len - r.i) / 8) return error.InvalidBinary;
    const fields = try gpa.alloc(Field, @intCast(n));
    for (fields, 0..) |*f, i| {
        const named = try r.int(u32);
        // A composite's field is its attribute's type, whatever OID passed.
        const t = if (attrs) |a| a[i] else named;
        if (t != named and checksOid(t)) return error.InvalidBinary;
        const len = try r.int(i32);
        f.* = .{ .type = t, .value = null };
        if (len == -1) continue;
        if (len < 0) return error.InvalidBinary;
        f.value = value.decodeIn(gpa, reg, t, .binary, try r.take(@intCast(len))) catch |e| return switch (e) {
            error.InvalidText => error.InvalidBinary,
            else => e,
        };
    }
    if (!r.done()) return error.InvalidBinary;
    return .{ .type = type_oid, .fields = fields };
}

pub fn encodeRecordBinary(w: *Writer, rec: Record) Writer.Error!void {
    try writeInt(w, i32, scalar.wireLen(rec.fields.len, "a record's field count"));
    for (rec.fields) |f| {
        try writeInt(w, u32, f.type);
        if (f.value) |v| {
            try writeInt(w, i32, scalar.wireLen(binaryLen(v), "a record field"));
            try value.encodeBinary(w, v);
        } else try writeInt(w, i32, -1);
    }
}

/// `(` the fields joined by `,` `)`: nothing for NULL, a field quoted when
/// empty or holding `"`, `\`, `,`, a parenthesis or white space (`"` and `\`
/// doubled).
pub fn formatRecordText(w: *Writer, rec: Record) Writer.Error!void {
    try w.writeByte('(');
    for (rec.fields, 0..) |f, i| {
        if (i > 0) try w.writeByte(',');
        const v = f.value orelse continue;
        var scan: Quoter = .{ .special = "\"\\,()" };
        try scan.run(v);
        if (scan.len != 0 and !scan.quote) {
            try value.formatText(w, v);
            continue;
        }
        var esc: Quoter = .{ .out = w, .escape = .double };
        try w.writeByte('"');
        try esc.run(v);
        try w.writeByte('"');
    }
    try w.writeByte(')');
}

/// Decodes the server's text output of a composite type with field types
/// `attrs`.
pub fn decodeRecordText(gpa: Allocator, reg: ?*const Registry, type_oid: u32, attrs: []const u32, s: []const u8) DecodeError!Record {
    if (s.len < 2 or s[0] != '(' or s[s.len - 1] != ')') return error.InvalidText;
    const fields = try gpa.alloc(Field, attrs.len);
    const body = s[0 .. s.len - 1];
    var i: usize = 1;
    for (fields, attrs, 0..) |*f, t, k| {
        if (k > 0) {
            if (i >= body.len or body[i] != ',') return error.InvalidText;
            i += 1;
        }
        f.* = .{ .type = t, .value = null };
        const text = if (i < body.len and body[i] == '"') try readQuoted(gpa, body, &i) else blk: {
            const start = i;
            while (i < body.len and body[i] != ',') : (i += 1) {
                const c = body[i];
                if (c == '"' or c == '\\' or c == '(' or c == ')' or isSpace(c)) return error.InvalidText;
            }
            if (i == start) continue; // NULL
            break :blk body[start..i];
        };
        f.value = try value.decodeIn(gpa, reg, t, .text, text);
    }
    if (i != body.len) return error.InvalidText;
    return .{ .type = type_oid, .fields = fields };
}

// ── helpers ──────────────────────────────────────────────────────────────────

const Reader = struct {
    b: []const u8,
    i: usize = 0,

    fn take(r: *Reader, n: usize) error{InvalidBinary}![]const u8 {
        if (r.b.len - r.i < n) return error.InvalidBinary;
        defer r.i += n;
        return r.b[r.i..][0..n];
    }

    fn int(r: *Reader, comptime T: type) error{InvalidBinary}!T {
        return std.mem.readInt(T, (try r.take(@sizeOf(T)))[0..@sizeOf(T)], .big);
    }

    fn byte(r: *Reader) error{InvalidBinary}!u8 {
        return (try r.take(1))[0];
    }

    fn done(r: *const Reader) bool {
        return r.i == r.b.len;
    }
};

fn writeInt(w: *Writer, comptime T: type, v: T) Writer.Error!void {
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &buf, v, .big);
    try w.writeAll(&buf);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn textOfArray(a: Array) ![]u8 {
    var aw: Writer.Allocating = .init(testing.allocator);
    errdefer aw.deinit();
    try formatArrayText(&aw.writer, a);
    return aw.toOwnedSlice();
}

test "arrays: the server's binary and text forms (observed with array_send)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "[0:2]={1,2,3}", "\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x17\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x02\x00\x00\x00\x04\x00\x00\x00\x03" },
        .{ "{}", "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x17" },
        .{ "{NULL,1}", "\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x17\x00\x00\x00\x02\x00\x00\x00\x01\xff\xff\xff\xff\x00\x00\x00\x04\x00\x00\x00\x01" },
    };
    for (cases) |c| {
        const arr = try decodeArrayBinary(a, null, oid.int4, c[1]);
        const t = try textOfArray(arr);
        defer testing.allocator.free(t);
        try testing.expectEqualStrings(c[0], t);
        const back = try decodeArrayText(a, null, oid.int4, c[0]);
        var aw: Writer.Allocating = .init(a);
        try encodeArrayBinary(&aw.writer, back);
        try testing.expectEqualSlices(u8, c[1], aw.written());
    }
    const txt = try decodeArrayText(a, null, oid.text, "{\"a b\",\"\",\"NULL\",\"x\\\"y\",\"{\",\",\",NULL}");
    try testing.expectEqual(@as(usize, 7), txt.items.len);
    try testing.expectEqualStrings("x\"y", txt.items[3].?.text);
    try testing.expect(txt.items[6] == null);
    const t = try textOfArray(txt);
    defer testing.allocator.free(t);
    try testing.expectEqualStrings("{\"a b\",\"\",\"NULL\",\"x\\\"y\",\"{\",\",\",NULL}", t);
    // box arrays use `;`.
    const bx = try decodeArrayText(a, null, oid.box, "{(2,3),(0,0);(1,1),(0,0)}");
    try testing.expectEqual(@as(usize, 2), bx.items.len);
}

test "arrays: refusals" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // Element type other than the array's.
    try testing.expectError(error.InvalidBinary, decodeArrayBinary(a, null, oid.int8, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x17"));
    // Flags 2, 7 dimensions.
    try testing.expectError(error.InvalidBinary, decodeArrayBinary(a, null, oid.int4, "\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x17"));
    try testing.expectError(error.InvalidBinary, decodeArrayBinary(a, null, oid.int4, "\x00\x00\x00\x07\x00\x00\x00\x00\x00\x00\x00\x17"));
    for ([_][]const u8{ "{{1},{2,3}}", "{1,{2}}", "{{}}", "[1:2]={1}", "{1,}", "{1 }", "" }) |s|
        try testing.expectError(error.InvalidText, decodeArrayText(a, null, oid.int4, s));
}

test "ranges: canonical discrete forms, empty, infinite bounds (observed with range_send)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // [1,10] arrives as [1,11).
    var aw: Writer.Allocating = .init(a);
    const one: Value = .{ .int4 = 1 };
    const ten: Value = .{ .int4 = 10 };
    const info = rangeInfo(null, oid.int4range).?;
    const rg = try canonical(a, .{ .type = oid.int4range, .sub = oid.int4, .empty = false, .lower = &one, .upper = &ten, .lower_inc = true, .upper_inc = true }, info);
    try encodeRangeBinary(&aw.writer, rg);
    try testing.expectEqualSlices(u8, "\x02\x00\x00\x00\x04\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x0b", aw.written());
    const from_bin = try decodeRangeBinary(a, null, oid.int4range, "\x00\x00\x00\x00\x04\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x05"); // (1,5)
    var tw: Writer.Allocating = .init(a);
    try formatRangeText(&tw.writer, from_bin);
    try testing.expectEqualStrings("[2,5)", tw.written());
    try testing.expect((try decodeRangeBinary(a, null, oid.int4range, "\x00\x00\x00\x00\x04\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00\x03")).empty);
    try testing.expectError(error.InvalidBinary, decodeRangeBinary(a, null, oid.int4range, "\x00\x00\x00\x00\x04\x00\x00\x00\x05\x00\x00\x00\x04\x00\x00\x00\x03"));
    const inf = try decodeRangeText(a, null, oid.int4range, "(,6)");
    try testing.expect(inf.lower == null and inf.upper.?.int4 == 6);
    const ts = try decodeRangeText(a, null, oid.tsrange, "[\"2000-01-01 00:00:00\",\"2000-01-02 00:00:00\")");
    tw.clearRetainingCapacity();
    try formatRangeText(&tw.writer, ts);
    try testing.expectEqualStrings("[\"2000-01-01 00:00:00\",\"2000-01-02 00:00:00\")", tw.written());
    try testing.expectError(error.InvalidText, decodeRangeText(a, null, oid.int4range, "[1,11]")); // not canonical
    // (5874897-12-31,): the next day is past the last date, refused as the
    // server does; (5874897-12-30,) becomes [5874897-12-31,).
    try testing.expectError(error.InvalidBinary, decodeRangeBinary(a, null, oid.daterange, "\x10\x00\x00\x00\x04\x7f\xda\x97\x0c"));
    const last = try decodeRangeBinary(a, null, oid.daterange, "\x10\x00\x00\x00\x04\x7f\xda\x97\x0b");
    try testing.expect(last.lower_inc and last.lower.?.date == 0x7fda970c);
}

test "multiranges: merged and sorted as the server sends them" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // {[7,8], [1,3), [3,5)} -> {[1,5),[7,9)}
    var b: Writer.Allocating = .init(a);
    try writeInt(&b.writer, i32, 3);
    for ([_][3]i32{ .{ 7, 8, 1 }, .{ 1, 3, 0 }, .{ 3, 5, 0 } }) |x| {
        try writeInt(&b.writer, i32, 17);
        try b.writer.writeByte(if (x[2] == 1) f_lb_inc | f_ub_inc else f_lb_inc);
        try writeInt(&b.writer, i32, 4);
        try writeInt(&b.writer, i32, x[0]);
        try writeInt(&b.writer, i32, 4);
        try writeInt(&b.writer, i32, x[1]);
    }
    const m = try decodeMultirangeBinary(a, null, oid.int4range, b.written());
    var tw: Writer.Allocating = .init(a);
    try formatMultirangeText(&tw.writer, m);
    try testing.expectEqualStrings("{[1,5),[7,9)}", tw.written());
    const t = try decodeMultirangeText(a, null, oid.int4range, "{[1,5),[7,9)}");
    try testing.expectEqual(@as(usize, 2), t.ranges.len);
    try testing.expectError(error.InvalidText, decodeMultirangeText(a, null, oid.int4range, "{[1,3),[3,5)}"));
    try testing.expectEqual(@as(usize, 0), (try decodeMultirangeText(a, null, oid.int4range, "{}")).ranges.len);
}

test "arrays: text bounds past i32 are refused, not overflowed" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "[-9223372036854775808:1]={1}", "[1:-9223372036854775808]={1}", "[-2147483649:1]={1}", "[2147483647:2147483647]={1}" }) |s|
        try testing.expectError(error.InvalidText, decodeArrayText(a, null, oid.int4, s));
    const lo = try decodeArrayText(a, null, oid.int4, "[-2147483648:-2147483648]={1}");
    try testing.expectEqual(@as(i32, std.math.minInt(i32)), lo.dims[0].lower);
}

test "multiranges: many ranges sort in n log n; unsorted text is refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // 20000 disjoint int4 ranges in descending order (insertion sort: 2e8 steps).
    const n = 20_000;
    var aw: Writer.Allocating = .init(a);
    try writeInt(&aw.writer, i32, n);
    var i: i32 = n;
    while (i > 0) : (i -= 1) {
        try writeInt(&aw.writer, i32, 17);
        try aw.writer.writeByte(f_lb_inc);
        try writeInt(&aw.writer, i32, 4);
        try writeInt(&aw.writer, i32, 3 * i);
        try writeInt(&aw.writer, i32, 4);
        try writeInt(&aw.writer, i32, 3 * i + 1);
    }
    const m = try decodeMultirangeBinary(a, null, oid.int4range, aw.written());
    try testing.expectEqual(@as(usize, n), m.ranges.len);
    try testing.expectEqual(@as(i32, 3), m.ranges[0].lower.?.int4);
    try testing.expectError(error.InvalidText, decodeMultirangeText(a, null, oid.int4range, "{[5,7),[1,3)}"));
    try testing.expectError(error.InvalidText, decodeMultirangeText(a, null, oid.int4range, "{(,3),[2,5)}"));
    try testing.expectError(error.InvalidText, decodeMultirangeText(a, null, oid.int4range, "{[1,),[7,9)}"));
}
