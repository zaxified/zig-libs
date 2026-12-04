// SPDX-License-Identifier: MIT

//! L2: a row into a Zig struct, Zig values into parameters, over `pg`.
//!
//! **Rows.** `scan(T, …)` fills a struct by column name: each field takes
//! the column of its name, decoded by the column's type OID and format
//! (`Registry` for user-defined types) and converted to the field's type by
//! `as`. A field with a default value may have no column; a column with no
//! field is skipped. Everything the result points to is copied into the
//! allocator given (an arena per row or per result), so it outlives the row.
//!
//! **Conversions (`as`)**, strict where the value would change, as
//! rust-postgres and pgx are: an integer column into any Zig integer that
//! holds the value; float4 into f32 or f64, float8 into f64; text-like
//! columns (text, varchar, name, an enum, json, xml, jsonb) and bytea into
//! `[]const u8`; uuid, macaddr, macaddr8 into `[16]u8`, `[6]u8`, `[8]u8`;
//! `"char"` into u8; pg_lsn into u64; int2vector into `[]const i16`,
//! oidvector into `[]const u32`; an enum label into a Zig enum by tag
//! name; an array (one dimension) into a slice; a composite into a struct (by
//! attribute name when the registry knows it, else by position; a struct field
//! with a default value takes it for an attribute or position the record
//! lacks); numeric into `decimal.Decimal` (refused past its 12 fractional
//! digits that are not zero) or `decimal.BigDecimal`; date, timestamp,
//! timestamptz into `datefmt.DateParts` (UTC; infinity refused); any of the
//! module's own value types (`Numeric`, `Inet`, `Interval`, `Range`, …) and
//! `Value` itself; `?T` takes NULL, any other type refuses it. money and the
//! time types map only into `Value` and the module's own types.
//!
//! **Parameters.** `bind` encodes a tuple for an ad-hoc query, the type OID
//! of each from its Zig type; `bindFor`/`bindForIn` encode it for a prepared
//! statement's parameter types (`Statement.paramTypes`), converting each
//! value to its parameter's type (a domain parameter as its base type, under
//! the domain's OID) and refusing what would change it. Strings and enum tags
//! go as text (with OID 0 in `bind`: the server infers the type, as libpq
//! leaves it; in `bindFor` a string for a bytea parameter goes as raw binary),
//! the rest in binary when the module has a codec for the type sent, else as
//! text.
//!
//! **Result formats.** `resultFormats` asks for binary for each column with
//! a codec here, text for the rest: the opt-in `pg` leaves to the caller
//! (its default stays text). `resultFormatsFor(T, …)` does the same for the
//! columns `scan(T, …)` fills, with a caller codec's own choice.
//!
//! **Caller codecs.** A struct, union or enum type of the caller's carries
//! its own wire form by declaring (the shape of rust-postgres's `FromSql` /
//! `ToSql`, as comptime declarations; there is no run-time codec table):
//!
//!   - `pub fn pgDecode(gpa: Allocator, type_oid: u32, format: Format, bytes: []const u8) ScanError!Self`:
//!     a column, array element or composite attribute of the type is handed
//!     over as it came (`type_oid` with a domain resolved through the
//!     registry), bypassing `Value` and so for any type, a codec here or not.
//!     An element or attribute already decoded (an array of a type with a
//!     codec) comes back re-encoded in the hook's format; one that came as
//!     text of a type with no codec, as that text. Refusing a type or format
//!     is the hook's (`error.TypeMismatch`);
//!   - `pub fn pgEncode(self: Self, w: *std.Io.Writer, type_oid: u32, format: Format) EncodeError!void`:
//!     writes the value as a parameter of `type_oid` (the statement's
//!     parameter type, a domain resolved; in `bind` the type's `pg_oid`, else
//!     0, which the server infers) in `format`;
//!   - `pub const pg_oid: u32`: the type OID `bind` sends it as (a built-in
//!     type; a user type's OID is the server's);
//!   - `pub const pg_binary = true`: the hook reads and writes binary. A
//!     parameter goes binary then (unless its OID is 0), and
//!     `resultFormatsFor` asks for binary. Otherwise text both ways. Inside an
//!     array parameter it is always text, and the whole array goes as text.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const pg = @import("pg");
const decimal = @import("decimal");
const datefmt = @import("datefmt");
const value = @import("value.zig");
const scalar = @import("scalar.zig");
const container = @import("container.zig");
const numeric = @import("numeric.zig");
const time = @import("time.zig");
const catalog = @import("gen/types.zig");
const oid = catalog.oid;
const Registry = @import("registry.zig").Registry;
const Value = value.Value;
const Format = value.Format;

pub const ScanError = value.DecodeError || error{
    /// A struct field with no column of its name (and no default value).
    MissingColumn,
    /// The value's type does not convert to the Zig type.
    TypeMismatch,
    /// NULL for a type that is not optional.
    UnexpectedNull,
    /// The value does not fit the Zig type: an integer's range, a float8
    /// into f32 (or a float4 into f16) that is not exact, Decimal's 12
    /// fractional digits, an infinity as calendar parts.
    OutOfRange,
};

/// Decodes `row` into `T` (a struct) by column name; `columns` is
/// `Rows.columns()` (or `Statement.columns()` with the formats asked for).
pub inline fn scan(comptime T: type, gpa: Allocator, reg: ?*const Registry, columns: []const pg.query.Field, row: pg.conn.Row) ScanError!T {
    return scanValues(T, gpa, reg, columns, row.values);
}

/// `scan` over a row's values.
///
/// Inline, so the struct is filled where the caller keeps it: returned from
/// a call, it was copied in words over fields just stored in parts (an i32
/// beside a bool), a stalled store forward that was a fifth of `scan`'s
/// time over integer columns (bench 2026-12-03).
pub inline fn scanValues(comptime T: type, gpa: Allocator, reg: ?*const Registry, columns: []const pg.query.Field, values: []const ?[]const u8) ScanError!T {
    var out: T = undefined;
    try scanInto(T, &out, gpa, reg, columns, values);
    return out;
}

fn scanInto(comptime T: type, out: *T, gpa: Allocator, reg: ?*const Registry, columns: []const pg.query.Field, values: []const ?[]const u8) ScanError!void {
    const info = @typeInfo(T).@"struct";
    // While every field so far found its column at its own position, columns
    // 0..j-1 carry the names of fields 0..j-1, none of them field j's (field
    // names are distinct), so a match at column j is the first one: checked
    // first, it spares the search in the usual case, a SELECT in the struct's
    // order (bench 2026-12-03).
    var in_order = true;
    inline for (info.field_names, info.field_types, info.field_attrs, 0..) |name, F, attrs, j| {
        const i = if (in_order and j < columns.len and nameIs(columns[j].name, name)) j else for (columns, 0..) |c, k| {
            if (nameIs(c.name, name)) break k;
        } else null;
        in_order = in_order and i == j;
        if (i) |k| {
            const col = columns[k];
            const v = if (k < values.len) values[k] else null;
            try columnInto(F, &@field(out, name), gpa, reg, col.type_oid, col.format, v);
        } else if (attrs.default_value_ptr) |ptr| {
            @field(out, name) = @as(*const F, @ptrCast(@alignCast(ptr))).*;
        } else return error.MissingColumn;
    }
}

/// `std.mem.eql(u8, s, name)` with `name` comptime-known: the length first,
/// then the bytes unrolled for a short name (a call to `eql` per column and
/// field was a third of `scan`'s time over integer columns, bench 2026-12-03).
inline fn nameIs(s: []const u8, comptime name: []const u8) bool {
    if (s.len != name.len) return false;
    if (name.len > 32) return std.mem.eql(u8, s, name);
    inline for (name, 0..) |ch, k| if (s[k] != ch) return false;
    return true;
}

/// One column's bytes (null: NULL) as `F`. Nothing in the result points
/// into the row: the bytes are copied first when `F` can hold a pointer
/// (a slice, a `Numeric`, a `Value`, …); a pointer-free `F` (an integer, a
/// float, `[16]u8`, `DateParts`, `Interval`, …) cannot point anywhere, so it
/// is decoded from the row's bytes directly (the copy was a third of
/// `scan`'s time over integer columns, bench 2026-12-03).
pub fn column(comptime F: type, gpa: Allocator, reg: ?*const Registry, type_oid: u32, format: Format, bytes: ?[]const u8) ScanError!F {
    var out: F = undefined;
    try columnInto(F, &out, gpa, reg, type_oid, format, bytes);
    return out;
}

/// `column` into `out`: `scan` writes each field in place. Returned as
/// `ScanError!i32`, an integer field was stored in two parts and read back
/// whole, a stalled store forward that was a sixth of `scan`'s time over
/// integer columns (bench 2026-12-03).
/// `inline`: the plain-scalar path is a few instructions, and as a call it
/// cost `scan` of four int/float/bool columns 30 % once a second caller
/// (`column`) of the same field types kept LLVM from inlining it (bench
/// 2026-12-03: 0.82× → 1.08× pgx).
inline fn columnInto(comptime F: type, out: *F, gpa: Allocator, reg: ?*const Registry, type_oid: u32, format: Format, bytes: ?[]const u8) ScanError!void {
    if (F == datefmt.DateParts) {
        // A date or timestamp holds no pointer: decoded from the row's bytes.
        return partsInto(out, try value.decodeIn(gpa, reg, type_oid, format, bytes orelse return error.UnexpectedNull));
    } else if (F == ?datefmt.DateParts) {
        const b = bytes orelse {
            out.* = null;
            return;
        };
        out.* = datefmt.DateParts{};
        return partsInto(&out.*.?, try value.decodeIn(gpa, reg, type_oid, format, b));
    }
    const C = if (@typeInfo(F) == .optional) @typeInfo(F).optional.child else F;
    if (comptime isPlainScalar(C)) if (bytes) |b| {
        const dst: *C = if (C == F) out else blk: {
            out.* = @as(C, undefined);
            break :blk &out.*.?;
        };
        if (try plainInto(C, dst, reg, type_oid, format, b)) return;
    };
    if (comptime isPlainSlice(C)) if (bytes) |b| if (format == .binary) {
        if (try plainSlice(@typeInfo(C).pointer.child, gpa, reg, type_oid, b)) |items| {
            out.* = items;
            return;
        }
    };
    out.* = try columnValue(F, gpa, reg, type_oid, format, bytes);
}

/// The array type whose elements a slice of `T` is sent as by default.
fn naturalArray(comptime T: type) ?struct { array: u32, elem: u32, size: usize } {
    return switch (T) {
        bool => .{ .array = oid._bool, .elem = oid.bool, .size = 1 },
        i16 => .{ .array = oid._int2, .elem = oid.int2, .size = 2 },
        i32 => .{ .array = oid._int4, .elem = oid.int4, .size = 4 },
        i64 => .{ .array = oid._int8, .elem = oid.int8, .size = 8 },
        f32 => .{ .array = oid._float4, .elem = oid.float4, .size = 4 },
        f64 => .{ .array = oid._float8, .elem = oid.float8, .size = 8 },
        else => null,
    };
}

/// A slice of bool, i16/32/64 or f32/64 as a binary array of its natural
/// element type, written straight to `w`: the bytes `toValue` +
/// `encodeBinary` give (one dimension, lower bound 1; no dimension when
/// empty), without an item `Value` per element (bench 2026-12-03: an
/// int4[16] parameter was two thirds of an eight-parameter bind). False for
/// any other parameter type, nothing written: the general path converts.
fn plainArrayTo(w: *Writer, reg: ?*const Registry, x: anytype, t: u32) Writer.Error!bool {
    const T = @typeInfo(@TypeOf(x)).pointer.child;
    const maybe = comptime naturalArray(T);
    if (maybe == null) return false;
    const nat = comptime maybe.?;
    if (t != nat.array) return false;
    if (reg) |r| if (r.get(t) != null or r.get(nat.elem) != null) return false;
    if (x.len > max_array_items) return false;
    // Assembled in a stack block and written a block at a time (a write
    // per element was most of the cost).
    var block: [256]u8 = undefined;
    std.mem.writeInt(i32, block[0..4], @intFromBool(x.len != 0), .big);
    std.mem.writeInt(i32, block[4..8], 0, .big);
    std.mem.writeInt(u32, block[8..12], nat.elem, .big);
    var at: usize = 12;
    if (x.len != 0) {
        std.mem.writeInt(i32, block[12..16], @intCast(x.len), .big);
        std.mem.writeInt(i32, block[16..20], 1, .big);
        at = 20;
    }
    for (x) |e| {
        if (at + 4 + nat.size > block.len) {
            try w.writeAll(block[0..at]);
            at = 0;
        }
        fillItem(T, nat.size, block[at..][0 .. 4 + nat.size], e);
        at += 4 + nat.size;
    }
    try w.writeAll(block[0..at]);
    return true;
}

/// The type a bool, i16/32/64, f32/64 or 16-byte array is sent as by
/// default, and its binary length.
fn naturalScalar(comptime T: type) ?struct { oid: u32, size: usize } {
    return switch (T) {
        bool => .{ .oid = oid.bool, .size = 1 },
        i16 => .{ .oid = oid.int2, .size = 2 },
        i32 => .{ .oid = oid.int4, .size = 4 },
        i64 => .{ .oid = oid.int8, .size = 8 },
        f32 => .{ .oid = oid.float4, .size = 4 },
        f64 => .{ .oid = oid.float8, .size = 8 },
        [16]u8 => .{ .oid = oid.uuid, .size = 16 },
        else => null,
    };
}

/// `x` as a parameter of its own natural type, straight to `w`: the bytes
/// `toValue` + `encodeBinary` give, without building a `Value` (bench
/// 2026-12-03). False for any other parameter type (a conversion, a type
/// the registry redefines), nothing written.
fn plainScalarTo(w: *Writer, reg: ?*const Registry, x: anytype, t: u32) Writer.Error!bool {
    const T = @TypeOf(x);
    const nat = comptime naturalScalar(T).?;
    if (t != nat.oid) return false;
    if (reg) |r| if (r.get(t) != null) return false;
    var b: [nat.size]u8 = undefined;
    switch (T) {
        bool => b[0] = @intFromBool(x),
        f32 => std.mem.writeInt(u32, &b, @bitCast(x), .big),
        f64 => std.mem.writeInt(u64, &b, @bitCast(x), .big),
        [16]u8 => b = x,
        else => std.mem.writeInt(T, &b, x, .big),
    }
    try w.writeAll(&b);
    return true;
}

/// One element: its length word and its big-endian bytes.
fn fillItem(comptime T: type, comptime size: usize, out: *[4 + size]u8, e: T) void {
    std.mem.writeInt(i32, out[0..4], size, .big);
    const dst = out[4..];
    switch (T) {
        bool => dst[0] = @intFromBool(e),
        f32 => std.mem.writeInt(u32, dst, @bitCast(e), .big),
        f64 => std.mem.writeInt(u64, dst, @bitCast(e), .big),
        else => std.mem.writeInt(T, dst, e, .big),
    }
}

/// `container`'s cap on an array's items, past which it refuses one.
const max_array_items = (1 << 30) / 8;

/// A slice of integers, floats or bools (not bytes, which are a string).
fn isPlainSlice(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .pointer => |p| p.size == .slice and p.child != u8 and isPlainScalar(p.child),
        else => false,
    };
}

/// A one-dimensional binary array of int2/4/8, float4/8 or bool straight
/// into a slice, each element through `plainInto` (bench 2026-12-03: the
/// general path builds a `Value` per element, 4.2× slower than
/// rust-postgres' `Vec<i32>`). Null for anything else — more dimensions, a
/// NULL element, an element of an unexpected length or out of the field's
/// range, a type the registry redefines, a malformed array: the general
/// path then decides, with its own errors.
fn plainSlice(comptime T: type, gpa: Allocator, reg: ?*const Registry, type_oid: u32, b: []const u8) Allocator.Error!?[]T {
    if (reg) |r| if (r.get(type_oid) != null) return null;
    const elem = arrayElem(null, type_oid) orelse return null;
    const size: usize = switch (elem) {
        oid.bool => 1,
        oid.int2 => 2,
        oid.int4, oid.float4 => 4,
        oid.int8, oid.float8 => 8,
        else => return null,
    };
    if (reg) |r| if (r.get(elem) != null) return null;
    if (b.len < 12) return null;
    const ndim = std.mem.readInt(i32, b[0..4], .big);
    const flags = std.mem.readInt(i32, b[4..8], .big);
    if (std.mem.readInt(u32, b[8..12], .big) != elem or (flags != 0 and flags != 1)) return null;
    var at: usize = 12;
    const n: usize = switch (ndim) {
        0 => 0,
        1 => blk: {
            if (b.len < 20) return null;
            const len = std.mem.readInt(i32, b[12..16], .big);
            const lower = std.mem.readInt(i32, b[16..20], .big);
            if (len < 0 or len > max_array_items or @as(i64, lower) + len > std.math.maxInt(i32)) return null;
            at = 20;
            break :blk @intCast(len);
        },
        else => return null,
    };
    if (b.len - at != n * (4 + size)) return null;
    const items = try gpa.alloc(T, n);
    // The element type chosen once, outside the loop: `plainInto` is inline
    // and decides by it.
    switch (elem) {
        inline oid.bool, oid.int2, oid.int4, oid.int8, oid.float4, oid.float8 => |e| {
            const esize = comptime switch (e) {
                oid.bool => 1,
                oid.int2 => 2,
                oid.int4, oid.float4 => 4,
                else => 8,
            };
            for (items) |*o| {
                if (std.mem.readInt(i32, b[at..][0..4], .big) != esize) return freeNull(gpa, items);
                const ok = plainInto(T, o, null, e, .binary, b[at + 4 ..][0..esize]) catch return freeNull(gpa, items);
                if (!ok) return freeNull(gpa, items);
                at += 4 + esize;
            }
        },
        else => unreachable, // `size` above admits only these
    }
    return items;
}

fn freeNull(gpa: Allocator, items: anytype) ?@TypeOf(items) {
    gpa.free(items);
    return null;
}

fn columnValue(comptime F: type, gpa: Allocator, reg: ?*const Registry, type_oid: u32, format: Format, bytes: ?[]const u8) ScanError!F {
    const C = if (@typeInfo(F) == .optional) @typeInfo(F).optional.child else F;
    if (comptime hasDecode(C)) {
        const b = bytes orelse return if (C == F) error.UnexpectedNull else null;
        const own = try gpa.dupe(u8, b);
        return try C.pgDecode(gpa, baseOf(reg, type_oid) catch return error.TypeMismatch, format, own);
    }
    const b = bytes orelse return as(F, gpa, reg, null);
    const own = if (comptime holdsPointer(F)) try gpa.dupe(u8, b) else b;
    return asOf(F, gpa, reg, type_oid, try value.decodeIn(gpa, reg, type_oid, format, own));
}

fn isPlainScalar(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .bool, .int, .float => true,
        else => false,
    };
}

/// The natural binary pairs straight into the field: int2/4/8 into an
/// integer, float4/8 into a float, bool into bool, as the general path
/// converts them (the same range checks and errors) but without building a
/// `Value` and switching on it again (bench 2026-12-03). False for any other
/// pair, format, or a type the registry redefines: the general path decides.
inline fn plainInto(comptime C: type, out: *C, reg: ?*const Registry, type_oid: u32, format: Format, b: []const u8) ScanError!bool {
    if (format != .binary) return false;
    if (reg) |r| if (r.get(type_oid) != null) return false;
    switch (@typeInfo(C)) {
        .int => {
            const i: i64 = switch (type_oid) {
                oid.int2 => try scalar.int2.decodeBinary(b),
                oid.int4 => try scalar.int4.decodeBinary(b),
                oid.int8 => try scalar.int8.decodeBinary(b),
                else => return false,
            };
            out.* = std.math.cast(C, i) orelse return error.OutOfRange;
        },
        .float => |fi| switch (type_oid) {
            oid.float4 => {
                const f = try scalar.float4.decodeBinary(b);
                out.* = if (fi.bits >= 32) @floatCast(f) else floatExact(C, f) orelse return error.OutOfRange;
            },
            oid.float8 => {
                const f = try scalar.float8.decodeBinary(b);
                out.* = if (fi.bits >= 64) @floatCast(f) else floatExact(C, f) orelse return error.OutOfRange;
            },
            else => return false,
        },
        .bool => {
            if (type_oid != oid.bool) return false;
            out.* = try scalar.bool_.decodeBinary(b);
        },
        else => return false,
    }
    return true;
}

/// Whether a value of `T` can point anywhere: a pointer, or a struct, union,
/// array, vector or optional with one inside. Opaque and other types without
/// a layout here count as pointers (copy, the safe side).
fn holdsPointer(comptime T: type) bool {
    return switch (@typeInfo(T)) {
        .bool, .int, .float, .@"enum", .void => false,
        .array => |a| holdsPointer(a.child),
        .vector => |v| holdsPointer(v.child),
        .optional => |o| holdsPointer(o.child),
        .@"struct" => |info| inline for (info.field_types) |FT| {
            if (holdsPointer(FT)) break true;
        } else false,
        .@"union" => |info| inline for (info.field_types) |FT| {
            if (holdsPointer(FT)) break true;
        } else false,
        else => true,
    };
}

/// Converts a decoded value (null: NULL) to `F` (the rules in the file's
/// header). Slices of the result are the value's own: decode into `gpa`.
pub fn as(comptime F: type, gpa: Allocator, reg: ?*const Registry, v: ?Value) ScanError!F {
    return asOf(F, gpa, reg, 0, v);
}

/// `as` of a value of type `t` (0: as the value itself says), the type a
/// caller codec is told.
fn asOf(comptime F: type, gpa: Allocator, reg: ?*const Registry, t: u32, v: ?Value) ScanError!F {
    // Comptime-known conditions: only the branch taken is analysed.
    if (@typeInfo(F) == .optional) {
        const x = v orelse return null;
        return try asOf(@typeInfo(F).optional.child, gpa, reg, t, x);
    } else {
        return asValue(F, gpa, reg, t, v orelse return error.UnexpectedNull);
    }
}

fn asValue(comptime F: type, gpa: Allocator, reg: ?*const Registry, t: u32, x: Value) ScanError!F {
    if (comptime hasDecode(F)) {
        return decodeHook(F, gpa, reg, t, x);
    } else if (F == Value) {
        return x;
    } else if (F == decimal.Decimal) {
        return toDecimal(gpa, x);
    } else if (F == decimal.BigDecimal) {
        return toBigDecimal(gpa, x);
    } else if (F == datefmt.DateParts) {
        return toParts(x);
    } else if (comptime payloadTag(F)) |tag| {
        if (x != @field(std.meta.Tag(Value), tag)) return error.TypeMismatch;
        return @field(x, tag);
    } else switch (@typeInfo(F)) {
        // The scalar arms branch to each return: `return if (ok) v else
        // error.E` and `cast(…) orelse error.E` pick between two error unions
        // in memory and load the pick, a stalled store forward per field
        // (bench 2026-12-03: half of a bool column's time).
        .bool => {
            if (x != .bool) return error.TypeMismatch;
            return x.bool;
        },
        .int => {
            if (x == .char) {
                if (F != u8) return error.TypeMismatch;
                return x.char;
            }
            if (x == .pg_lsn) {
                if (F != u64) return error.TypeMismatch;
                return x.pg_lsn;
            }
            const i = intOf(x) orelse return error.TypeMismatch;
            if (std.math.cast(F, i)) |r| return r;
            return error.OutOfRange;
        },
        .float => |fi| switch (x) {
            .float4 => |f| {
                if (fi.bits >= 32) return @floatCast(f);
                if (floatExact(F, f)) |r| return r;
                return error.OutOfRange;
            },
            .float8 => |f| {
                if (fi.bits >= 64) return @floatCast(f);
                if (floatExact(F, f)) |r| return r;
                return error.OutOfRange;
            },
            else => return error.TypeMismatch,
        },
        .@"enum" => {
            if (x != .text) return error.TypeMismatch;
            return std.meta.stringToEnum(F, x.text) orelse error.TypeMismatch;
        },
        .array => |arr| {
            if (arr.child == u8 and arr.len == 16 and x == .uuid) return x.uuid;
            if (arr.child == u8 and arr.len == 6 and x == .macaddr) return x.macaddr;
            if (arr.child == u8 and arr.len == 8 and x == .macaddr8) return x.macaddr8;
            return error.TypeMismatch;
        },
        .pointer => |p| {
            if (p.size != .slice) @compileError("pgtypes.as: no conversion to " ++ @typeName(F));
            if (p.child == u8) return switch (x) {
                .text, .bytea, .jsonb, .jsonpath, .ltree, .lquery, .ltxtquery => |s| s,
                else => error.TypeMismatch,
            };
            if (comptime p.child == i16) if (x == .int2vector) return gpa.dupe(i16, x.int2vector);
            if (comptime p.child == u32) if (x == .oidvector) return gpa.dupe(u32, x.oidvector);
            if (x != .array) return error.TypeMismatch;
            if (x.array.dims.len > 1) return error.TypeMismatch;
            const items = try gpa.alloc(p.child, x.array.items.len);
            for (items, x.array.items) |*o, it| o.* = try asOf(p.child, gpa, reg, x.array.elem, it);
            return items;
        },
        .@"struct" => |info| {
            if (x != .record) return error.TypeMismatch;
            const rec = x.record;
            const attrs: ?[]const Registry.Attribute = if (reg) |r| if (r.get(rec.type)) |u| switch (u.kind) {
                .composite => |a| a,
                else => null,
            } else null else null;
            // Positionally (no attribute names) the record must not have more
            // fields than the struct: they would be dropped silently.
            if (attrs == null and rec.fields.len > info.field_names.len) return error.TypeMismatch;
            var out: F = undefined;
            inline for (info.field_names, info.field_types, info.field_attrs, 0..) |name, T, fattrs, pos| {
                const k: ?usize = if (attrs) |a| for (a, 0..) |at, j| {
                    if (std.mem.eql(u8, at.name, name)) break j;
                } else null else if (pos < rec.fields.len) pos else null;
                if (k) |kk| {
                    if (kk >= rec.fields.len) return error.MissingColumn;
                    @field(out, name) = try asOf(T, gpa, reg, rec.fields[kk].type, rec.fields[kk].value);
                } else if (fattrs.default_value_ptr) |ptr| {
                    @field(out, name) = @as(*const T, @ptrCast(@alignCast(ptr))).*;
                } else return error.MissingColumn;
            }
            return out;
        },
        else => @compileError("pgtypes.as: no conversion to " ++ @typeName(F)),
    }
}

/// A caller type with a `pgDecode` hook (the file's header).
fn hasDecode(comptime F: type) bool {
    return switch (@typeInfo(F)) {
        .@"struct", .@"union", .@"enum", .@"opaque" => @hasDecl(F, "pgDecode"),
        else => false,
    };
}

/// A caller type with a `pgEncode` hook.
fn hasEncode(comptime X: type) bool {
    return switch (@typeInfo(X)) {
        .@"struct", .@"union", .@"enum", .@"opaque" => @hasDecl(X, "pgEncode"),
        else => false,
    };
}

/// The format a caller codec reads and writes: binary when it says so.
fn hookFormat(comptime X: type) Format {
    if (@hasDecl(X, "pg_binary")) {
        if (@TypeOf(X.pg_binary) != bool) @compileError(@typeName(X) ++ ".pg_binary must be a bool");
        if (X.pg_binary) return .binary;
    }
    return .text;
}

/// The OID `bind` sends a caller type as.
fn hookOid(comptime X: type) u32 {
    return if (@hasDecl(X, "pg_oid")) X.pg_oid else 0;
}

/// A decoded value handed to a caller codec: a passed-through text as it
/// is, anything else re-encoded in the hook's format.
fn decodeHook(comptime F: type, gpa: Allocator, reg: ?*const Registry, t: u32, x: Value) ScanError!F {
    const ty = baseOf(reg, if (t != 0) t else valueOid(x)) catch return error.TypeMismatch;
    if (x == .text) return F.pgDecode(gpa, ty, .text, x.text);
    const f = hookFormat(F);
    var aw: Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    (switch (f) {
        .binary => value.encodeBinary(&aw.writer, x),
        .text => value.formatText(&aw.writer, x),
    }) catch return error.OutOfMemory;
    return F.pgDecode(gpa, ty, f, try aw.toOwnedSlice());
}

/// The `Value` tag whose payload is `F`, for the module's own struct
/// types (`Numeric`, `Inet`, `Range`, …; each is the payload of one tag).
fn payloadTag(comptime F: type) ?[:0]const u8 {
    switch (@typeInfo(F)) {
        .@"struct", .@"union" => {},
        else => return null,
    }
    const u = @typeInfo(Value).@"union";
    for (u.field_names, u.field_types) |n, P| if (P == F) return n;
    return null;
}

fn intOf(x: Value) ?i128 {
    return switch (x) {
        .int2 => |n| n,
        .int4 => |n| n,
        .int8 => |n| n,
        .oid => |n| n,
        .oid8 => |n| n,
        else => null,
    };
}

/// `x` as a Decimal: the text has no trailing zero digits (a numeric's
/// display scale can be 16383), then at most 12 fractional digits.
fn toDecimal(gpa: Allocator, x: Value) ScanError!decimal.Decimal {
    if (x != .numeric) return error.TypeMismatch;
    if (x.numeric.isSpecial()) return error.OutOfRange;
    var aw: Writer.Allocating = .init(gpa);
    defer aw.deinit();
    numeric.numeric.formatText(&aw.writer, x.numeric) catch return error.OutOfMemory;
    var s = aw.written();
    if (std.mem.indexOfScalar(u8, s, '.')) |dot| {
        var end = s.len;
        while (s[end - 1] == '0') end -= 1;
        if (s[end - 1] == '.') end -= 1;
        s = s[0..end];
        // One more fractional digit than Decimal keeps would be rounded away.
        if (end > dot and end - dot - 1 > decimal.Decimal.scale) return error.OutOfRange;
    }
    return decimal.Decimal.parse(s) catch error.OutOfRange;
}

/// `f` as an `F` narrower than its own type, when the value survives
/// (NaN and the infinities do); null otherwise.
fn floatExact(comptime F: type, f: anytype) ?F {
    const d: f64 = f;
    const g: F = @floatCast(d);
    if (std.math.isNan(d) or std.math.isInf(d)) return g;
    return if (@as(f64, g) == d) g else null;
}

/// The integer `x` as an `F` when exactly representable: its significant
/// bits (up to the lowest set bit) fit the mantissa.
fn intToFloatExact(comptime F: type, x: anytype) ?F {
    const X = @TypeOf(x);
    // A magnitude past u128 is refused (OutOfRange), as it was for signed ones.
    const mag: u128 = std.math.cast(u128, if (X != comptime_int and @typeInfo(X).int.signedness == .unsigned) x else @abs(x)) orelse return null;
    if (mag == 0) return 0;
    const sig: u32 = 128 - @as(u32, @clz(mag)) - @as(u32, @ctz(mag));
    if (sig > std.math.floatMantissaBits(F) + 1) return null;
    // Converted from the u128 magnitude, never from `X`: LLVM has no
    // int-to-float library call wider than 128 bits on aarch64, so
    // `@floatFromInt` of an i256 aborts the build there ("unsupported library
    // call operation", full CI 2026-12-04). Both conversions are exact here.
    const f: F = @floatFromInt(mag);
    const signed = X == comptime_int or @typeInfo(X).int.signedness == .signed;
    return if (signed and x < 0) -f else f;
}

fn toBigDecimal(gpa: Allocator, x: Value) ScanError!decimal.BigDecimal {
    if (x != .numeric) return error.TypeMismatch;
    if (x.numeric.isSpecial()) return error.OutOfRange;
    var aw: Writer.Allocating = .init(gpa);
    defer aw.deinit();
    numeric.numeric.formatText(&aw.writer, x.numeric) catch return error.OutOfMemory;
    return decimal.BigDecimal.parse(gpa, aw.written()) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.OutOfRange,
    };
}

fn toParts(x: Value) ScanError!datefmt.DateParts {
    var p: datefmt.DateParts = .{};
    try partsInto(&p, x);
    return p;
}

/// `toParts` into `out`, field by field: built in a frame and returned in
/// an error union, the parts were stored in 4-byte fields and copied out in
/// wider words, a stalled store forward that was half of a timestamp
/// column's time (bench 2026-12-03).
fn partsInto(out: *datefmt.DateParts, x: Value) ScanError!void {
    const p = switch (x) {
        .date => |d| time.dateToParts(d),
        .timestamp, .timestamptz => |ts| time.timestampToParts(ts),
        else => return error.TypeMismatch,
    } orelse return error.OutOfRange;
    out.year = p.year;
    out.month = p.month;
    out.day = p.day;
    out.hour = p.hour;
    out.minute = p.minute;
    out.second = p.second;
    out.nanosecond = p.nanosecond;
    out.off_min = if (x == .timestamptz) 0 else null;
}

// ── parameters ──────────────────────────────────────────────────────────────

pub const BindError = Allocator.Error || error{
    /// The value does not convert to the parameter's type.
    TypeMismatch,
    /// The value does not fit the parameter's type.
    OutOfRange,
    /// More or fewer values than the statement has parameters.
    WrongCount,
};

/// What a caller's `pgEncode` returns: a `BindError`, or the writer's
/// failure (only memory, as `bind` gives it a growing buffer).
pub const EncodeError = BindError || Writer.Error;

/// Encoded parameters; `args()` is a `pg.conn.Args` over them.
pub const Bound = struct {
    values: []?[]const u8,
    /// Empty from `bindFor`: the statement fixed them.
    types: []u32,
    formats: []Format,

    pub fn args(b: *const Bound) pg.conn.Args {
        return .{ .values = b.values, .types = b.types, .formats = b.formats };
    }

    pub fn deinit(b: *Bound, gpa: Allocator) void {
        for (b.values) |v| if (v) |s| gpa.free(s);
        gpa.free(b.values);
        gpa.free(b.types);
        gpa.free(b.formats);
    }
};

/// Encodes a tuple of Zig values for an ad-hoc query: integers as int2,
/// int4 or int8 by their width (u64 and wider as numeric), floats as
/// float4/float8, bool, `[16]u8` as uuid, `decimal.Decimal`/`BigDecimal` as
/// numeric, `datefmt.DateParts` as timestamptz when it carries an offset
/// (else timestamp), slices as arrays (of `[16]u8` as uuid[], of
/// `DateParts` as timestamp[]), `Value` and the module's value types by their
/// own type; strings and enum tags as text with OID 0; null as NULL. A string
/// is never bytea here (the server infers the type from the text): send a
/// bytea as `Value{ .bytea = bytes }`, or use `bindFor` with the statement's
/// bytea parameter. A value goes binary only when this module has a codec for
/// the type it is sent under, else as text.
pub fn bind(gpa: Allocator, tuple: anytype) BindError!Bound {
    return bindImpl(gpa, null, null, tuple);
}

/// Encodes a tuple for a prepared statement's parameter types
/// (`Statement.paramTypes()`; `args()` is for `Statement.query`): each value
/// is converted to its parameter's type (an integer into int2/int4/int8,
/// oid, numeric or a float; a float into float4/float8; a Decimal into
/// numeric; a DateParts into date, timestamp or timestamptz; a slice into the
/// parameter's array type; strings and enum tags as text of that type, a
/// string for a bytea parameter as raw binary; a `Value{ .text }` as text).
/// A conversion that would change the value is refused (`OutOfRange`: an
/// integer that does not fit or a float that is not exact, nanoseconds that
/// are not whole microseconds, a time of day for a date); a `Value`, bool or
/// payload struct of another type than the parameter's is a `TypeMismatch`.
/// `bindFor` knows the built-in types only: `bindForIn` also takes a
/// registry, for domain, enum and array parameters of user-defined types.
pub fn bindFor(gpa: Allocator, param_types: []const u32, tuple: anytype) BindError!Bound {
    return bindImpl(gpa, null, param_types, tuple);
}

/// `bindFor` with the user-defined types of `reg`: a parameter whose type is
/// a domain is converted to its base type (domain chains followed, at most
/// 32 steps) and sent under the domain's own OID, the form the server names
/// in `ParameterDescription`; an enum parameter takes strings, enum tags and
/// `.text`; a user array takes slices whose elements convert to its element
/// type.
pub fn bindForIn(gpa: Allocator, reg: ?*const Registry, param_types: []const u32, tuple: anytype) BindError!Bound {
    return bindImpl(gpa, reg, param_types, tuple);
}

fn bindImpl(gpa: Allocator, reg: ?*const Registry, param_types: ?[]const u32, tuple: anytype) BindError!Bound {
    const T = @TypeOf(tuple);
    const names = @typeInfo(T).@"struct".field_names;
    if (param_types) |pt| if (pt.len != names.len) return error.WrongCount;
    // One allocation at a time, each freed if a later one fails.
    const values = try gpa.alloc(?[]const u8, names.len);
    errdefer gpa.free(values);
    const types = try gpa.alloc(u32, if (param_types == null) names.len else 0);
    errdefer gpa.free(types);
    const formats = try gpa.alloc(Format, names.len);
    var b: Bound = .{ .values = values, .types = types, .formats = formats };
    @memset(b.values, null);
    errdefer {
        for (b.values) |v| if (v) |s| gpa.free(s);
        gpa.free(formats);
    }
    inline for (names, 0..) |name, i| {
        const want: ?u32 = if (param_types) |pt| pt[i] else null;
        const p = try param(gpa, reg, @field(tuple, name), want);
        b.values[i] = p.bytes;
        if (param_types == null) b.types[i] = p.type;
        b.formats[i] = p.format;
    }
    return b;
}

/// One value encoded as `bindFor`/`bindForIn` encode each parameter: its
/// type, its format and its bytes (null: NULL).
pub const Param = struct { type: u32, format: Format, bytes: ?[]const u8 };

/// One value converted to `type_oid` and encoded, as `bindForIn` encodes a
/// parameter of that type (the bytes from `gpa`). Binary when this module
/// has a codec for it; a string for a type other than bytea stays text.
pub fn encodeAs(gpa: Allocator, reg: ?*const Registry, x: anytype, type_oid: u32) BindError!Param {
    return param(gpa, reg, x, type_oid);
}

/// The base type of a domain (`t` itself for any other type).
fn baseOf(reg: ?*const Registry, t: u32) BindError!u32 {
    const r = reg orelse return t;
    var cur = t;
    for (0..33) |_| {
        const u = r.get(cur) orelse return cur;
        switch (u.kind) {
            .domain => |base| cur = base,
            else => return cur,
        }
    }
    return error.TypeMismatch;
}

/// One value as a parameter of type `want` (null: chosen from the Zig type).
fn param(gpa: Allocator, reg: ?*const Registry, x: anytype, want: ?u32) BindError!Param {
    const X = @TypeOf(x);
    if (comptime isString(X)) {
        // A bytea parameter takes the bytes as they are, in binary.
        if (want) |t| if ((try baseOf(reg, t)) == oid.bytea) return .{ .type = t, .format = .binary, .bytes = try gpa.dupe(u8, x) };
        return .{ .type = want orelse 0, .format = .text, .bytes = try gpa.dupe(u8, x) };
    }
    switch (@typeInfo(X)) {
        .optional => return if (x) |y| param(gpa, reg, y, want) else .{ .type = want orelse 0, .format = .binary, .bytes = null },
        .null => return .{ .type = want orelse 0, .format = .binary, .bytes = null },
        else => {},
    }
    if (comptime hasEncode(X)) {
        const t = want orelse hookOid(X);
        // Binary under OID 0 would be read as whatever type the server infers.
        const f: Format = if (t == 0) .text else hookFormat(X);
        var aw: Writer.Allocating = .init(gpa);
        errdefer aw.deinit();
        try encodeHook(x, &aw.writer, try baseOf(reg, t), f);
        return .{ .type = t, .format = f, .bytes = try aw.toOwnedSlice() };
    }
    // The rest is written into a stack buffer first and copied out in one
    // allocation of its exact length; only a value too long for it goes
    // through a growing buffer (bench 2026-12-03: the growing buffer's
    // reallocations and final shrink were most of a parameter's cost).
    // `valueTo` is pure, so the second write repeats the first.
    var stack: [256]u8 = undefined;
    var fw: Writer = .fixed(&stack);
    if (valueTo(&fw, gpa, reg, x, want)) |h| {
        return .{ .type = h.type, .format = h.format, .bytes = try gpa.dupe(u8, fw.buffered()) };
    } else |e| switch (e) {
        error.WriteFailed => {},
        else => |b| return b,
    }
    var aw: Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    const h = valueTo(&aw.writer, gpa, reg, x, want) catch |e| return switch (e) {
        error.WriteFailed => error.OutOfMemory,
        else => |b| b,
    };
    return .{ .type = h.type, .format = h.format, .bytes = try aw.toOwnedSlice() };
}

/// What `encodeTo` wrote: the parameter's type and format, or a NULL
/// (nothing written).
pub const Encoded = struct { type: u32, format: Format, is_null: bool = false };

/// One value as `bindFor` would send it as a parameter of `type_oid`,
/// appended to `w` (its bytes only, no length word): the shape of
/// rust-postgres' `ToSql::to_sql` and pgx's `Map.Encode` into a buffer the
/// caller keeps, so many values cost no allocation each (`encodeAs` gives
/// each its own). `gpa` holds only the conversion's scratch (a numeric's
/// digits, the items of an array of a type with no direct path), freed
/// before it returns. A string for a non-bytea parameter is written as text
/// (`format` says so). A caller codec writes to `w` itself.
pub fn encodeTo(w: *Writer, gpa: Allocator, reg: ?*const Registry, x: anytype, type_oid: u32) EncodeError!Encoded {
    const X = @TypeOf(x);
    if (comptime isString(X)) {
        const f: Format = if ((try baseOf(reg, type_oid)) == oid.bytea) .binary else .text;
        try w.writeAll(x);
        return .{ .type = type_oid, .format = f };
    }
    switch (@typeInfo(X)) {
        .optional => return if (x) |y| encodeTo(w, gpa, reg, y, type_oid) else .{ .type = type_oid, .format = .binary, .is_null = true },
        .null => return .{ .type = type_oid, .format = .binary, .is_null = true },
        else => {},
    }
    if (comptime hasEncode(X)) {
        const f: Format = if (type_oid == 0) .text else hookFormat(X);
        try x.pgEncode(w, try baseOf(reg, type_oid), f);
        return .{ .type = type_oid, .format = f };
    }
    return valueTo(w, gpa, reg, x, type_oid);
}

/// An enum's label, a plain slice's direct array, or the general path
/// (`toValue`, then its binary or text form) written to `w`.
fn valueTo(w: *Writer, gpa: Allocator, reg: ?*const Registry, x: anytype, want: ?u32) EncodeError!Encoded {
    const X = @TypeOf(x);
    switch (@typeInfo(X)) {
        .@"enum", .enum_literal => {
            try w.writeAll(@tagName(x));
            return .{ .type = want orelse 0, .format = .text };
        },
        else => {},
    }
    if (comptime isPlainSlice(X)) if (want) |t| if (try plainArrayTo(w, reg, x, t)) return .{ .type = t, .format = .binary };
    if (comptime naturalScalar(X) != null) if (want) |t| if (try plainScalarTo(w, reg, x, t)) return .{ .type = t, .format = .binary };
    // The intermediate value (digits, array items) is scratch.
    var scratch: std.heap.ArenaAllocator = .init(gpa);
    defer scratch.deinit();
    const v = try toValue(scratch.allocator(), reg, x, want);
    // Text, with OID 0 when nothing names the type (an array of a user's
    // type, a user's multirange) or the value is a `.text` (a label, json, a
    // passed-through text, whose type `.text` does not say): the server
    // infers the type and reads the text; binary under OID 0 would be read
    // as whatever type it infers. A type this module has no codec for goes
    // as its text form too, under its own OID.
    const t = want orelse valueOid(v);
    // A caller codec's items are text: the array is too.
    if (t == 0 or v == .text or (comptime hasHookItem(X)) or !value.supportsIn(reg, t)) {
        try value.formatText(w, v);
        return .{ .type = if (want) |wt| wt else if (t == 0 or v == .text) 0 else t, .format = .text };
    }
    try value.encodeBinary(w, v);
    return .{ .type = t, .format = .binary };
}

fn encodeHook(x: anytype, w: *Writer, t: u32, f: Format) BindError!void {
    x.pgEncode(w, t, f) catch |e| return switch (e) {
        // The only writer here is a growing buffer.
        error.WriteFailed => error.OutOfMemory,
        else => |b| b,
    };
}

/// A slice (of slices…) whose items have a `pgEncode` hook.
fn hasHookItem(comptime X: type) bool {
    return switch (@typeInfo(X)) {
        .pointer => |p| p.size == .slice and (hasEncode(p.child) or hasHookItem(p.child)),
        .optional => |o| hasEncode(o.child) or hasHookItem(o.child),
        else => false,
    };
}

fn isString(comptime X: type) bool {
    return switch (@typeInfo(X)) {
        .pointer => |p| switch (p.size) {
            .slice => p.child == u8,
            .one => switch (@typeInfo(p.child)) {
                .array => |a| a.child == u8,
                else => false,
            },
            else => false,
        },
        else => false,
    };
}

/// The type OID a value is sent as when nothing else decides.
fn valueOid(v: Value) u32 {
    return switch (v) {
        .bool => oid.bool,
        .int2 => oid.int2,
        .int4 => oid.int4,
        .int8 => oid.int8,
        .oid => oid.oid,
        .oid8 => oid.oid8,
        .float4 => oid.float4,
        .float8 => oid.float8,
        .text => oid.text,
        .char => oid.char,
        .bytea => oid.bytea,
        .uuid => oid.uuid,
        .numeric => oid.numeric,
        .money => oid.money,
        .bits => oid.varbit,
        .jsonb => oid.jsonb,
        .jsonpath => oid.jsonpath,
        .pg_lsn => oid.pg_lsn,
        .tid => oid.tid,
        .inet => |i| if (i.is_cidr) oid.cidr else oid.inet,
        .macaddr => oid.macaddr,
        .macaddr8 => oid.macaddr8,
        .point => oid.point,
        .line => oid.line,
        .lseg => oid.lseg,
        .box => oid.box,
        .path => oid.path,
        .polygon => oid.polygon,
        .circle => oid.circle,
        .date => oid.date,
        .time => oid.time,
        .timetz => oid.timetz,
        .timestamp => oid.timestamp,
        .timestamptz => oid.timestamptz,
        .interval => oid.interval,
        .array => |a| if (value.lookup(a.elem)) |t| t.array else 0,
        .range => |r| r.type,
        .multirange => |m| for (catalog.types) |t| {
            if (t.kind == 'm' and t.sub == m.range) break t.oid;
        } else 0,
        .record => |r| r.type,
        .int2vector => oid.int2vector,
        .oidvector => oid.oidvector,
        .snapshot => oid.pg_snapshot,
        .tsvector => oid.tsvector,
        .tsquery => oid.tsquery,
        // An extension's OID is the server's to give: only a registry knows it.
        .hstore, .cube, .ltree, .lquery, .ltxtquery => 0,
    };
}

/// The element type of the array type `t` (a user array, a built-in one;
/// not int2vector and oidvector, which have their own form).
fn arrayElem(reg: ?*const Registry, t: u32) ?u32 {
    if (reg) |r| if (r.get(t)) |u| return switch (u.kind) {
        .array => |e| e,
        else => null,
    };
    const ty = value.lookup(t) orelse return null;
    if (t == oid.int2vector or t == oid.oidvector) return null;
    if (t == oid._record or (ty.category == 'A' and ty.elem != 0)) return ty.elem;
    return null;
}

/// The range type of the multirange type `t`.
fn multirangeRange(reg: ?*const Registry, t: u32) ?u32 {
    if (reg) |r| if (r.get(t)) |u| return switch (u.kind) {
        .multirange => |rng| rng,
        else => null,
    };
    const ty = value.lookup(t) orelse return null;
    return if (ty.kind == 'm') ty.sub else null;
}

/// A text-like parameter or array element type: a string is its value.
fn isTextLike(reg: ?*const Registry, t: u32) bool {
    if (t == oid.text or t == oid.varchar or t == oid.bpchar or t == oid.name) return true;
    if (reg) |r| if (r.get(t)) |u| return switch (u.kind) {
        .enumeration => true,
        .extension => |e| e == .citext or e == .ltree or e == .lquery or e == .ltxtquery,
        else => false,
    };
    return false;
}

/// A `Value` is sent as type `t` (a domain already resolved) only when it
/// is a value of that type: no conversion changes a `Value`.
fn compatible(reg: ?*const Registry, v: Value, t: u32) bool {
    return switch (v) {
        .text => true,
        .oid => t == oid.oid or t == oid.xid or t == oid.cid or value.isReg(t),
        .oid8 => t == oid.oid8 or t == oid.xid8,
        .snapshot => t == oid.pg_snapshot or t == oid.txid_snapshot,
        .bits => t == oid.bit or t == oid.varbit,
        .inet => |i| t == (if (i.is_cidr) oid.cidr else oid.inet),
        .array => |a| if (arrayElem(reg, t)) |e| e == a.elem else false,
        .range => |r| r.type == t,
        .multirange => |m| if (multirangeRange(reg, t)) |r| r == m.range else false,
        .record => |r| r.type == t,
        .hstore => extensionOf(reg, t) == .hstore,
        .cube => extensionOf(reg, t) == .cube,
        .ltree => extensionOf(reg, t) == .ltree,
        .lquery => extensionOf(reg, t) == .lquery,
        .ltxtquery => extensionOf(reg, t) == .ltxtquery,
        else => valueOid(v) == t,
    };
}

/// The extension type `t` is in `reg`, if it is one.
fn extensionOf(reg: ?*const Registry, t: u32) ?@import("extension.zig").Extension {
    const u = (reg orelse return null).get(t) orelse return null;
    return switch (u.kind) {
        .extension => |e| e,
        else => null,
    };
}

/// A Zig value as a `Value` of type `want` (null: the Zig type decides).
fn toValue(gpa: Allocator, reg: ?*const Registry, x: anytype, want: ?u32) BindError!Value {
    const X = @TypeOf(x);
    // A domain parameter converts as its base type.
    const w: ?u32 = if (want) |t| try baseOf(reg, t) else null;
    if (comptime hasEncode(X)) {
        // An array item: its text, which the array's text form carries.
        var aw: Writer.Allocating = .init(gpa);
        errdefer aw.deinit();
        try encodeHook(x, &aw.writer, w orelse hookOid(X), .text);
        return .{ .text = try aw.toOwnedSlice() };
    } else if (X == Value) {
        if (w) |t| if (!compatible(reg, x, t)) return error.TypeMismatch;
        return x;
    } else if (comptime isString(X)) {
        // A string inside an array: an element of a text-like type, whose
        // binary form is its bytes, or of bytea.
        const t = w orelse oid.text;
        if (t == oid.bytea) return .{ .bytea = x };
        if (!isTextLike(reg, t)) return error.TypeMismatch;
        // The ltree types' binary form has a version byte before the text.
        if (extensionOf(reg, t)) |e| switch (e) {
            .ltree => return .{ .ltree = x },
            .lquery => return .{ .lquery = x },
            .ltxtquery => return .{ .ltxtquery = x },
            else => {},
        };
        return .{ .text = x };
    } else if (X == decimal.Decimal) {
        var buf: [decimal.Decimal.str_buf_len]u8 = undefined;
        return numericFor(gpa, x.toString(&buf), w);
    } else if (X == decimal.BigDecimal) {
        const s = x.toStringAlloc(gpa) catch |e| return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.OutOfRange,
        };
        defer gpa.free(s);
        return numericFor(gpa, s, w);
    } else if (X == datefmt.DateParts) {
        const t = w orelse if (x.off_min != null) oid.timestamptz else oid.timestamp;
        // The wire has microseconds: finer would be cut.
        if (x.nanosecond % 1000 != 0) return error.OutOfRange;
        return switch (t) {
            oid.date => blk: {
                if (x.hour != 0 or x.minute != 0 or x.second != 0 or x.nanosecond != 0 or x.off_min != null) return error.OutOfRange;
                break :blk .{ .date = time.partsToDate(x) orelse return error.OutOfRange };
            },
            oid.timestamp => blk: {
                if (x.off_min != null) return error.TypeMismatch;
                break :blk .{ .timestamp = time.partsToTimestamp(x) orelse return error.OutOfRange };
            },
            oid.timestamptz => .{ .timestamptz = time.partsToTimestamp(x) orelse return error.OutOfRange },
            else => error.TypeMismatch,
        };
    } else if (comptime payloadTag(X)) |tag| {
        const v = @unionInit(Value, tag, x);
        if (w) |t| if (!compatible(reg, v, t)) return error.TypeMismatch;
        return v;
    } else switch (@typeInfo(X)) {
        .bool => {
            if (w) |t| if (t != oid.bool) return error.TypeMismatch;
            return .{ .bool = x };
        },
        .@"enum", .enum_literal => {
            if (!isTextLike(reg, w orelse oid.text)) return error.TypeMismatch;
            return .{ .text = @tagName(x) };
        },
        .int, .comptime_int => {
            const t = w orelse intOid(X, x);
            return switch (t) {
                oid.int2 => .{ .int2 = std.math.cast(i16, x) orelse return error.OutOfRange },
                oid.int4 => .{ .int4 = std.math.cast(i32, x) orelse return error.OutOfRange },
                oid.int8 => .{ .int8 = std.math.cast(i64, x) orelse return error.OutOfRange },
                oid.oid => .{ .oid = std.math.cast(u32, x) orelse return error.OutOfRange },
                oid.float4 => .{ .float4 = intToFloatExact(f32, x) orelse return error.OutOfRange },
                oid.float8 => .{ .float8 = intToFloatExact(f64, x) orelse return error.OutOfRange },
                oid.numeric => if (X == comptime_int)
                    numericFor(gpa, std.fmt.comptimePrint("{d}", .{x}), oid.numeric)
                else blk: {
                    // A sign and ceil(bits * log10 2) digits: any width (u256 too).
                    var buf: [2 + @as(usize, @typeInfo(X).int.bits) * 302 / 1000 + 1]u8 = undefined;
                    break :blk numericFor(gpa, std.fmt.bufPrint(&buf, "{d}", .{x}) catch unreachable, oid.numeric);
                },
                else => error.TypeMismatch,
            };
        },
        .float, .comptime_float => {
            const t = w orelse if (X == f32) oid.float4 else oid.float8;
            return switch (t) {
                oid.float4 => .{ .float4 = floatExact(f32, x) orelse return error.OutOfRange },
                oid.float8 => .{ .float8 = @floatCast(x) },
                else => error.TypeMismatch,
            };
        },
        .array => |a| {
            if (a.child == u8 and a.len == 16 and (w == null or w == oid.uuid)) return .{ .uuid = x };
            return error.TypeMismatch;
        },
        .pointer => |p| {
            if (p.size != .slice) @compileError("pgtypes.bind: no parameter form for " ++ @typeName(X));
            const elem: u32 = if (w) |t| (arrayElem(reg, t) orelse return error.TypeMismatch) else elemOid(p.child);
            if (elem == 0) return error.TypeMismatch;
            const items = try gpa.alloc(?Value, x.len);
            for (items, x) |*o, it| o.* = if (@typeInfo(p.child) == .optional)
                (if (it) |y| try toValue(gpa, reg, y, elem) else null)
            else
                try toValue(gpa, reg, it, elem);
            const dims: []const container.Dim = if (x.len == 0) &.{} else try gpa.dupe(container.Dim, &.{.{ .len = @intCast(x.len), .lower = 1 }});
            return .{ .array = .{ .elem = elem, .dims = dims, .items = items } };
        },
        else => @compileError("pgtypes.bind: no parameter form for " ++ @typeName(X)),
    }
}

fn numericFor(gpa: Allocator, s: []const u8, want: ?u32) BindError!Value {
    if (want) |t| if (t != oid.numeric) return error.TypeMismatch;
    return .{ .numeric = numeric.numeric.decodeText(gpa, s) catch |e| return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.OutOfRange,
    } };
}

fn intOid(comptime X: type, x: X) u32 {
    if (X == comptime_int) return if (std.math.cast(i64, x) != null) oid.int8 else oid.numeric;
    const info = @typeInfo(X).int;
    const bits = if (info.signedness == .signed) info.bits else info.bits + 1;
    return if (bits <= 16) oid.int2 else if (bits <= 32) oid.int4 else if (bits <= 64) oid.int8 else oid.numeric;
}

/// The element OID of an array of `E` sent with no statement to decide.
fn elemOid(comptime E: type) u32 {
    const T = if (@typeInfo(E) == .optional) @typeInfo(E).optional.child else E;
    if (comptime isString(T)) return oid.text;
    if (comptime hasEncode(T)) return hookOid(T);
    return switch (@typeInfo(T)) {
        .bool => oid.bool,
        .int => intOid(T, 0),
        .float => if (T == f32) oid.float4 else oid.float8,
        .array => |a| if (a.child == u8 and a.len == 16) oid.uuid else 0,
        else => if (T == decimal.Decimal or T == decimal.BigDecimal) oid.numeric else if (T == datefmt.DateParts) oid.timestamp else 0,
    };
}

// ── result formats ──────────────────────────────────────────────────────────

/// Per column, binary when this module (with `reg`) decodes the column's
/// type, text otherwise: `Args.result_formats` for a query whose columns are
/// known (`Statement.columns()`).
pub fn resultFormats(gpa: Allocator, reg: ?*const Registry, columns: []const pg.query.Field) Allocator.Error![]Format {
    const out = try gpa.alloc(Format, columns.len);
    for (out, columns) |*f, c| f.* = genericFormat(reg, c.type_oid);
    return out;
}

fn genericFormat(reg: ?*const Registry, t: u32) Format {
    // anyarray: its element type may lack a codec, known only from the data.
    return if (value.supportsIn(reg, t) and t != oid.anyarray and t != oid.anycompatiblearray) .binary else .text;
}

/// `resultFormats` for the columns `scan(T, …)` fills: a column whose field
/// has a caller codec (`?` around it or not) in that codec's format, the
/// rest as `resultFormats` would.
pub fn resultFormatsFor(comptime T: type, gpa: Allocator, reg: ?*const Registry, columns: []const pg.query.Field) Allocator.Error![]Format {
    const out = try gpa.alloc(Format, columns.len);
    for (out, columns) |*f, c| {
        f.* = genericFormat(reg, c.type_oid);
        const info = @typeInfo(T).@"struct";
        inline for (info.field_names, info.field_types) |name, F| {
            const C = if (@typeInfo(F) == .optional) @typeInfo(F).optional.child else F;
            if (comptime hasDecode(C)) {
                if (std.mem.eql(u8, c.name, name)) f.* = hookFormat(C);
            }
        }
    }
    return out;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn field(name: []const u8, t: u32, format: Format) pg.query.Field {
    return .{ .name = name, .table_oid = 0, .column = 0, .type_oid = t, .type_size = -1, .type_modifier = -1, .format = format };
}

test "column: a pointer-free target decodes in place, a slice target copies" {
    try testing.expect(!holdsPointer(i32));
    try testing.expect(!holdsPointer(?[16]u8));
    try testing.expect(!holdsPointer(datefmt.DateParts));
    try testing.expect(!holdsPointer(@import("time.zig").Interval));
    try testing.expect(holdsPointer([]const u8));
    try testing.expect(holdsPointer(Value));
    try testing.expect(holdsPointer(numeric.Numeric));
    try testing.expect(holdsPointer(struct { a: i32, b: ?[]const i32 }));

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var row = "abc".*;
    const s = try column([]const u8, a, null, oid.text, .binary, &row);
    var int = [4]u8{ 0, 0, 1, 0 };
    const n = try column(i32, a, null, oid.int4, .binary, &int);
    row[0] = 'x';
    int[3] = 1;
    try testing.expectEqualStrings("abc", s);
    try testing.expectEqual(@as(i32, 256), n);
}

test "column: the direct scalar pairs agree with the general path" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const Case = struct { t: u32, b: []const u8 };
    const cases = [_]Case{
        .{ .t = oid.int2, .b = &.{ 0x80, 0x00 } },
        .{ .t = oid.int4, .b = &.{ 0xff, 0xff, 0xff, 0xff } },
        .{ .t = oid.int8, .b = &.{ 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } },
        .{ .t = oid.int8, .b = &.{ 0, 0, 0, 0, 0, 1, 0, 0 } },
        .{ .t = oid.int4, .b = &.{ 0, 0, 1 } }, // short: InvalidBinary
        .{ .t = oid.float4, .b = &.{ 0x3f, 0xc0, 0, 0 } },
        .{ .t = oid.float4, .b = &.{ 0x3d, 0xcc, 0xcc, 0xcd } }, // 0.1: not exact in f16
        .{ .t = oid.float8, .b = &.{ 0x3f, 0xb9, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a } }, // 0.1: not exact in f32
        .{ .t = oid.float8, .b = &.{ 0x7f, 0xf0, 0, 0, 0, 0, 0, 0 } },
        .{ .t = oid.bool, .b = &.{1} },
        .{ .t = oid.bool, .b = &.{ 1, 0 } },
        .{ .t = oid.oid, .b = &.{ 0, 0, 0, 7 } }, // not a direct pair
    };
    inline for (.{ i16, i32, u32, i64, u64, f16, f32, f64, bool, ?i32, ?f64, ?f16 }) |F| {
        for (cases) |c| {
            const direct = column(F, a, null, c.t, .binary, c.b);
            const general = if (value.decode(a, c.t, .binary, c.b)) |v| as(F, a, null, v) else |e| @as(ScanError!F, e);
            if (general) |g| {
                try testing.expectEqual(g, try direct);
            } else |e| try testing.expectError(e, direct);
        }
    }

    // A registry entry under a built-in OID decides, as on the general path:
    // here int4's OID names a domain over int8.
    var reg: Registry = .init(testing.allocator);
    defer reg.deinit();
    try reg.add(.{ .oid = oid.int4, .name = "odd", .kind = .{ .domain = oid.int8 } });
    try testing.expectEqual(@as(i64, 256), try column(i64, a, &reg, oid.int4, .binary, &.{ 0, 0, 0, 0, 0, 0, 1, 0 }));
}

test "scan: the first column of a name wins, in order or not; prefixes; calendar parts" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const one = "\x00\x00\x00\x01";
    const two = "\x00\x00\x00\x02";
    const three = "\x00\x00\x00\x03";
    const four = "\x00\x00\x00\x04";

    // A field ahead without a column: column 1's `x` must not win over column 0's.
    const dup = [_]pg.query.Field{ field("x", oid.int4, .binary), field("x", oid.int4, .binary) };
    const r = try scanValues(struct { a: i32 = 7, x: i32 }, a, null, &dup, &.{ one, two });
    try testing.expectEqual(@as(i32, 7), r.a);
    try testing.expectEqual(@as(i32, 1), r.x);

    // Prefixes and names of one length; more fields than columns, in order.
    const pc = [_]pg.query.Field{ field("idx", oid.int4, .binary), field("ac", oid.int4, .binary), field("id", oid.int4, .binary), field("ab", oid.int4, .binary) };
    const p = try scanValues(struct { id: i32, ab: i32 }, a, null, &pc, &.{ one, two, three, four });
    try testing.expectEqual(@as(i32, 3), p.id);
    try testing.expectEqual(@as(i32, 4), p.ab);
    const q = try scanValues(struct { idx: i32, ac: i32, id: i32, ab: i32, more: i32 = 5 }, a, null, &pc, &.{ one, two, three, four });
    try testing.expectEqual(@as(i32, 2), q.ac);
    try testing.expectEqual(@as(i32, 5), q.more);

    // Calendar parts: a date and a timestamp carry no offset, a timestamptz
    // UTC's; NULL into an optional; infinity refused.
    var ts: [8]u8 = undefined;
    std.mem.writeInt(i64, &ts, 3_601_500_000, .big);
    const cc = [_]pg.query.Field{
        field("d", oid.date, .binary),        field("tz", oid.timestamptz, .binary), field("t", oid.timestamp, .binary),
        field("n", oid.timestamptz, .binary), field("m", oid.date, .binary),
    };
    const D = datefmt.DateParts;
    const c = try scanValues(struct { d: D, tz: D, t: D, n: ?D, m: ?D }, a, null, &cc, &.{ one, &ts, &ts, null, two });
    try testing.expectEqual(D{ .year = 2000, .month = 1, .day = 2 }, c.d);
    try testing.expectEqual(D{ .year = 2000, .month = 1, .day = 1, .hour = 1, .second = 1, .nanosecond = 500_000_000, .off_min = 0 }, c.tz);
    try testing.expectEqual(D{ .year = 2000, .month = 1, .day = 1, .hour = 1, .second = 1, .nanosecond = 500_000_000 }, c.t);
    try testing.expectEqual(@as(?D, null), c.n);
    try testing.expectEqual(@as(?D, .{ .year = 2000, .month = 1, .day = 3 }), c.m);
    try testing.expectError(error.OutOfRange, scanValues(struct { d: D }, a, null, cc[0..1], &.{"\x7f\xff\xff\xff"}));
    try testing.expectError(error.UnexpectedNull, scanValues(struct { d: D }, a, null, cc[0..1], &.{null}));
    try testing.expectError(error.TypeMismatch, scanValues(struct { d: D }, a, null, &.{field("d", oid.int4, .binary)}, &.{one}));
}

test "scan: a row into a struct by column name, with NULL, defaults, extra columns" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const Mood = enum { sad, ok, happy };
    const Row = struct {
        id: i64,
        name: []const u8,
        score: ?f64,
        tags: []const ?[]const u8,
        mood: Mood,
        missing: u8 = 9,
    };
    const cols = [_]pg.query.Field{
        field("name", oid.text, .text),
        field("extra", oid.int4, .text),
        field("id", oid.int4, .binary),
        field("score", oid.float8, .text),
        field("tags", oid._text, .text),
        field("mood", oid.text, .text),
    };
    const vals = [_]?[]const u8{ "ann", "1", "\x00\x00\x00\x07", null, "{a,NULL,\"b c\"}", "happy" };
    const r = try scanValues(Row, a, null, &cols, &vals);
    try testing.expectEqual(@as(i64, 7), r.id);
    try testing.expectEqualStrings("ann", r.name);
    try testing.expectEqual(@as(?f64, null), r.score);
    try testing.expectEqual(@as(usize, 3), r.tags.len);
    try testing.expectEqualStrings("b c", r.tags[2].?);
    try testing.expect(r.tags[1] == null);
    try testing.expectEqual(Mood.happy, r.mood);
    try testing.expectEqual(@as(u8, 9), r.missing);
    // The copy: nothing points into the row's bytes.
    try testing.expect(r.name.ptr != vals[0].?.ptr);

    const Strict = struct { id: i16, nope: i32 };
    try testing.expectError(error.MissingColumn, scanValues(Strict, a, null, &cols, &vals));
    try testing.expectError(error.UnexpectedNull, scanValues(struct { score: f64 }, a, null, &cols, &vals));
    try testing.expectError(error.TypeMismatch, scanValues(struct { name: i32 }, a, null, &cols, &vals));
}

test "as: integer ranges, floats, numeric to Decimal, calendar parts" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqual(@as(u8, 200), try as(u8, a, null, .{ .int4 = 200 }));
    try testing.expectError(error.OutOfRange, as(u8, a, null, .{ .int4 = 300 }));
    try testing.expectError(error.OutOfRange, as(i16, a, null, .{ .int8 = -40000 }));
    try testing.expectEqual(@as(f64, 1.5), try as(f64, a, null, .{ .float4 = 1.5 }));
    try testing.expectEqual(@as(f32, 1.5), try as(f32, a, null, .{ .float8 = 1.5 }));
    try testing.expectError(error.OutOfRange, as(f32, a, null, .{ .float8 = 0.1 }));
    const n = try value.decode(a, oid.numeric, .text, "12.340000000000");
    try testing.expectEqual(try decimal.Decimal.parse("12.34"), try as(decimal.Decimal, a, null, n));
    const fine = try value.decode(a, oid.numeric, .text, "0.0000000000001");
    try testing.expectError(error.OutOfRange, as(decimal.Decimal, a, null, fine));
    var big = try as(decimal.BigDecimal, a, null, fine);
    defer big.deinit();
    try testing.expectError(error.OutOfRange, as(decimal.Decimal, a, null, try value.decode(a, oid.numeric, .text, "NaN")));
    const ts = try value.decode(a, oid.timestamptz, .text, "2024-02-29 12:34:56.789+00");
    const p = try as(datefmt.DateParts, a, null, ts);
    try testing.expectEqual(@as(i32, 2024), p.year);
    try testing.expectEqual(@as(u32, 789_000_000), p.nanosecond);
    try testing.expectEqual(@as(?i32, 0), p.off_min);
    try testing.expectError(error.OutOfRange, as(datefmt.DateParts, a, null, .{ .timestamp = time.ts_infinity }));
    const inet = try value.decode(a, oid.inet, .text, "10.0.0.1/8");
    try testing.expectEqual(@as(u8, 8), (try as(@import("network.zig").Inet, a, null, inet)).bits);
    try testing.expectError(error.TypeMismatch, as(@import("network.zig").Inet, a, null, .{ .int4 = 1 }));
}

test "as: a composite into a struct by attribute name" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reg: Registry = .init(testing.allocator);
    defer reg.deinit();
    try reg.add(.{ .oid = 70003, .name = "pair", .kind = .{ .composite = &.{ .{ .name = "a", .type = oid.int4 }, .{ .name = "b", .type = oid.text } } } });
    const v = try reg.decode(a, 70003, .text, "(5,\"x y\")");
    const P = struct { b: []const u8, a: i32 };
    const p = try as(P, a, &reg, v);
    try testing.expectEqual(@as(i32, 5), p.a);
    try testing.expectEqualStrings("x y", p.b);
    // No registry entry: by position.
    const Q = struct { first: i32, second: []const u8 };
    try testing.expectEqual(@as(i32, 5), (try as(Q, a, null, v)).first);
}

test "bind and bindFor: OIDs and encodings" {
    const gpa = testing.allocator;
    const Mood = enum { sad, ok };
    var b = try bind(gpa, .{ @as(i32, 7), "x", @as(?i64, null), true, 1.5, Mood.ok, @as([]const i16, &.{ 1, 2 }), @as(u32, 5), @as([]const []const u8, &.{ "a", "b c" }) });
    defer b.deinit(gpa);
    try testing.expectEqualSlices(u32, &.{ oid.int4, 0, 0, oid.bool, oid.float8, 0, oid._int2, oid.int8, oid._text }, b.types);
    try testing.expectEqualSlices(Format, &.{ .binary, .text, .binary, .binary, .binary, .text, .binary, .binary, .binary }, b.formats);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const tags = try value.decode(arena.allocator(), oid._text, .binary, b.values[8].?);
    try testing.expectEqualStrings("b c", tags.array.items[1].?.text);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x07", b.values[0].?);
    try testing.expect(b.values[2] == null);
    try testing.expectEqualStrings("ok", b.values[5].?);
    // A Value with no type to name (an array of a user's enum, found by the
    // fuzz harness: it went binary under OID 0) or a `.text` goes as text, OID 0.
    const items = [_]?Value{ .{ .text = "a b" }, null };
    var u = try bind(gpa, .{ Value{ .array = .{ .elem = 70001, .dims = &.{.{ .len = 2, .lower = 1 }}, .items = &items } }, Value{ .text = "{\"a\": 1}" } });
    defer u.deinit(gpa);
    try testing.expectEqualSlices(u32, &.{ 0, 0 }, u.types);
    try testing.expectEqualSlices(Format, &.{ .text, .text }, u.formats);
    try testing.expectEqualStrings("{\"a b\",NULL}", u.values[0].?);
    try testing.expectEqualStrings("{\"a\": 1}", u.values[1].?);
    // For a statement's types: the int becomes int2, the float numeric is refused.
    var s = try bindFor(gpa, &.{ oid.int2, oid.numeric, oid.date }, .{ 7, try decimal.Decimal.parse("1.50"), datefmt.DateParts{ .year = 2000, .month = 1, .day = 2 } });
    defer s.deinit(gpa);
    try testing.expectEqualSlices(u8, "\x00\x07", s.values[0].?);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x01", s.values[2].?);
    try testing.expectError(error.OutOfRange, bindFor(gpa, &.{oid.int2}, .{70000}));
    try testing.expectError(error.TypeMismatch, bindFor(gpa, &.{oid.numeric}, .{1.5}));
    try testing.expectError(error.WrongCount, bindFor(gpa, &.{ oid.int4, oid.int4 }, .{1}));
}

fn decodeTo(a: Allocator, t: u32, f: Format, b: []const u8) !Value {
    return value.decode(a, t, f, b);
}

test "a slice parameter of plain scalars: the direct bytes are the general path's" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = .{
        @as([]const bool, &.{ true, false, true }),
        @as([]const i16, &.{ std.math.minInt(i16), -1, 0, std.math.maxInt(i16) }),
        @as([]const i32, &.{}),
        @as([]const i32, &.{ std.math.minInt(i32), 7, std.math.maxInt(i32) }),
        @as([]const i64, &.{ std.math.minInt(i64), 1 << 40 }),
        @as([]const f32, &.{ -0.0, std.math.inf(f32), 1.5 }),
        @as([]const f64, &.{ std.math.nan(f64), -std.math.inf(f64), -0.0, 1e300 }),
    };
    inline for (cases) |x| {
        const nat = naturalArray(@typeInfo(@TypeOf(x)).pointer.child).?;
        const p = try encodeAs(a, null, x, nat.array);
        var w: Writer.Allocating = .init(a);
        try value.encodeBinary(&w.writer, try toValue(a, null, x, nat.array));
        try testing.expectEqualSlices(u8, w.written(), p.bytes.?);
        try testing.expectEqual(nat.array, p.type);
        // And back through the direct decode path.
        const back = try column(@TypeOf(x), a, null, nat.array, .binary, p.bytes.?);
        try testing.expectEqualSlices(u8, std.mem.sliceAsBytes(x), std.mem.sliceAsBytes(back));
        // Another array type, or one the registry redefines: the general path.
        var discard: Writer.Discarding = .init(&.{});
        try testing.expect(!try plainArrayTo(&discard.writer, null, x, oid._text));
        try testing.expectEqual(@as(u64, 0), discard.count);
    }
}

test "encodeTo: the bytes, type and format encodeAs gives, appended" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const E = enum { red, green };
    const Hook = struct {
        n: u8,
        pub const pg_oid = oid.int4;
        pub fn pgEncode(h: @This(), w: *Writer, _: u32, _: Format) EncodeError!void {
            try w.print("{d}", .{h.n});
        }
    };
    // A codec of its own in binary: with no type OID it still goes as text.
    const HookBin = struct {
        n: u8,
        pub const pg_oid = oid.int4;
        pub const pg_binary = true;
        pub fn pgEncode(h: @This(), w: *Writer, _: u32, f: Format) EncodeError!void {
            if (f == .binary) try w.writeInt(i32, h.n, .big) else try w.print("{d}", .{h.n});
        }
    };
    const big: [300]i64 = @splat(-5);
    var out: Writer.Allocating = .init(a);
    var total: usize = 0;
    const cases = .{
        .{ @as(i32, -7), oid.int4 },                                                               .{ @as(i32, 7), oid.int8 },
        .{ @as(f64, 2.5), oid.float8 },
        .{ "héllo", oid.text },
        .{ "\x00\x01", oid.bytea },                                                                .{ @as(?i64, null), oid.int8 },
        .{ datefmt.DateParts{ .year = 2026, .month = 12, .day = 3, .hour = 1 }, oid.timestamptz }, .{ datefmt.DateParts{ .year = 1999, .month = 1, .day = 2 }, oid.date },
        .{ try numeric.numeric.decodeText(a, "-12345.678"), oid.numeric },                         .{ @as([16]u8, @splat(0x5a)), oid.uuid },
        .{ E.green, oid.text },                                                                    .{ @as([]const i32, &.{ 1, -2, 3 }), oid._int4 },
        .{ @as([]const i32, &.{ 1, 2 }), oid._int8 },                                              .{ @as([]const i64, &big), oid._int8 },
        .{ Hook{ .n = 42 }, oid.int4 },                                                            .{ Hook{ .n = 1 }, 0 },
        .{ HookBin{ .n = 2 }, oid.int4 },                                                          .{ HookBin{ .n = 3 }, 0 },
    };
    inline for (cases) |c| {
        const want = try encodeAs(a, null, c[0], c[1]);
        const got = try encodeTo(&out.writer, a, null, c[0], c[1]);
        try testing.expectEqual(want.type, got.type);
        try testing.expectEqual(want.bytes == null, got.is_null);
        if (want.bytes) |b| {
            try testing.expectEqual(want.format, got.format);
            try testing.expectEqualSlices(u8, b, out.written()[total..]);
            total += b.len;
        }
        try testing.expectEqual(total, out.written().len);
    }
}

test "a scalar parameter of its natural type: the direct bytes are the general path's" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = .{
        true,                           false,          @as(i16, std.math.minInt(i16)), @as(i32, -7),
        @as(i64, std.math.maxInt(i64)), @as(f32, -0.0), @as(f64, std.math.nan(f64)),    @as([16]u8, @splat(0xc3)),
    };
    inline for (cases) |x| {
        const nat = naturalScalar(@TypeOf(x)).?;
        var direct: Writer.Allocating = .init(a);
        try testing.expect(try plainScalarTo(&direct.writer, null, x, nat.oid));
        var general: Writer.Allocating = .init(a);
        try value.encodeBinary(&general.writer, try toValue(a, null, x, nat.oid));
        try testing.expectEqualSlices(u8, general.written(), direct.written());
        // Another type: nothing written, the general path converts.
        var none: Writer.Discarding = .init(&.{});
        try testing.expect(!try plainScalarTo(&none.writer, null, x, oid.text));
        try testing.expectEqual(@as(u64, 0), none.count);
    }
}

test "the direct array decode leaves the unusual to the general path" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // int4[] with a NULL, two dimensions, lower bound 0, a wrong element OID,
    // a short element, trailing bytes: the same outcome as the general path.
    const two: Value = .{ .array = .{ .elem = oid.int4, .dims = &.{ .{ .len = 1, .lower = 1 }, .{ .len = 2, .lower = 1 } }, .items = &.{ .{ .int4 = 1 }, .{ .int4 = 2 } } } };
    const with_null: Value = .{ .array = .{ .elem = oid.int4, .dims = &.{.{ .len = 2, .lower = 1 }}, .items = &.{ .{ .int4 = 1 }, null } } };
    const lower0: Value = .{ .array = .{ .elem = oid.int4, .dims = &.{.{ .len = 2, .lower = 0 }}, .items = &.{ .{ .int4 = 1 }, .{ .int4 = 2 } } } };
    for ([_]Value{ two, with_null, lower0 }) |v| {
        var w: Writer.Allocating = .init(a);
        try value.encodeBinary(&w.writer, v);
        const direct = column([]const i32, a, null, oid._int4, .binary, w.written());
        const general = asOf([]const i32, a, null, oid._int4, value.decodeIn(a, null, oid._int4, .binary, w.written()) catch |e| return testing.expectError(e, direct));
        if (general) |g| try testing.expectEqualSlices(i32, g, try direct) else |e| try testing.expectError(e, direct);
    }
    var w: Writer.Allocating = .init(a);
    try value.encodeBinary(&w.writer, lower0);
    const ok = w.written();
    var bad = try a.dupe(u8, ok);
    bad[11] = 21; // int2 as the element type
    try testing.expectError(error.InvalidBinary, column([]const i32, a, null, oid._int4, .binary, bad));
    try testing.expectError(error.InvalidBinary, column([]const i32, a, null, oid._int4, .binary, try std.mem.concat(a, u8, &.{ ok, "x" })));
    // An element out of an i16 field's range: OutOfRange, as the general path.
    try testing.expectError(error.OutOfRange, column([]const i16, a, null, oid._int4, .binary, (try encodeAs(a, null, @as([]const i32, &.{70000}), oid._int4)).bytes.?));
}

/// `column(T, …)` over binary `bytes` ends as the general path ends: the
/// same items or the same error.
fn expectGeneralOutcome(comptime T: type, a: Allocator, reg: ?*const Registry, t: u32, bytes: []const u8) !void {
    const direct = column(T, a, reg, t, .binary, bytes);
    const v = value.decodeIn(a, reg, t, .binary, bytes) catch |e| return testing.expectError(e, direct);
    const general = asOf(T, a, reg, t, v);
    if (general) |g| {
        try testing.expectEqualSlices(std.meta.Elem(T), g, try direct);
    } else |e| try testing.expectError(e, direct);
}

test "the direct array decode: malformed headers and items end as the general path ends" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ok = (try encodeAs(a, null, @as([]const i32, &.{ 4, 7 }), oid._int4)).bytes.?;
    // Item values equal to an item's length word: a stride that skipped the
    // length words would still read 4s.
    try expectGeneralOutcome([]const i32, a, null, oid._int4, ok);
    const short_hdr = ok[0..4];
    const one_dim_short = ok[0..16];
    var flags2 = try a.dupe(u8, ok);
    flags2[7] = 2;
    var neg_len = try a.dupe(u8, ok);
    @memcpy(neg_len[12..16], "\xff\xff\xff\xff");
    var high_lower = try a.dupe(u8, ok);
    @memcpy(high_lower[16..20], "\x7f\xff\xff\xff");
    // The total is right but the first item says 5 bytes, the second 3.
    var item_len = try a.dupe(u8, ok);
    item_len[23] = 5;
    item_len[31] = 3;
    for ([_][]const u8{ short_hdr, one_dim_short, flags2, neg_len, high_lower, item_len }) |b| {
        try expectGeneralOutcome([]const i32, a, null, oid._int4, b);
        try testing.expect(std.meta.isError(column([]const i32, a, null, oid._int4, .binary, b)));
    }
    // An element type the target cannot take (int4 into bool): refused as
    // the general path refuses it.
    try expectGeneralOutcome([]const bool, a, null, oid._int4, ok);
}

test "the direct array paths step aside for a registry type under a built-in OID" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ints = (try encodeAs(a, null, @as([]const i32, &.{ 1, 2 }), oid._int4)).bytes.?;
    const one = (try encodeAs(a, null, @as(i32, 1), oid.int4)).bytes.?;
    // The element type shadowed, then the array type itself.
    for ([_]u32{ oid.int4, oid._int4 }) |shadowed| {
        var reg: Registry = .init(testing.allocator);
        defer reg.deinit();
        try reg.add(.{ .oid = shadowed, .name = "shadow", .kind = .{ .composite = &.{.{ .name = "m", .type = oid.text }} } });
        try expectGeneralOutcome([]const i32, a, &reg, oid._int4, ints);
        try testing.expect(std.meta.isError(column([]const i32, a, &reg, oid._int4, .binary, ints)));
        // Encoding: the array type's own entry decides (a composite is not an
        // array: refused); a Zig integer under a shadowed element or scalar OID
        // goes by the Zig type, on either path.
        if (shadowed == oid._int4) {
            try testing.expectError(error.TypeMismatch, encodeAs(a, &reg, @as([]const i32, &.{ 1, 2 }), oid._int4));
        } else {
            try testing.expectEqualSlices(u8, ints, (try encodeAs(a, &reg, @as([]const i32, &.{ 1, 2 }), oid._int4)).bytes.?);
            try testing.expectEqualSlices(u8, one, (try encodeAs(a, &reg, @as(i32, 1), oid.int4)).bytes.?);
        }
    }
}

test "bindFor: H1 a string for a bytea parameter goes as raw binary" {
    const gpa = testing.allocator;
    var b = try bindFor(gpa, &.{ oid.bytea, oid._bytea, oid.text }, .{ "a\x00\\b", @as([]const []const u8, &.{"x\x01"}), "t" });
    defer b.deinit(gpa);
    try testing.expectEqual(Format.binary, b.formats[0]);
    try testing.expectEqualSlices(u8, "a\x00\\b", b.values[0].?);
    try testing.expectEqual(Format.binary, b.formats[1]);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const arr = try decodeTo(arena.allocator(), oid._bytea, .binary, b.values[1].?);
    try testing.expectEqualSlices(u8, "x\x01", arr.array.items[0].?.bytea);
    try testing.expectEqual(Format.text, b.formats[2]);
    // bind: a string stays text, OID 0.
    var u = try bind(gpa, .{"abc"});
    defer u.deinit(gpa);
    try testing.expectEqual(@as(u32, 0), u.types[0]);
    try testing.expectEqual(Format.text, u.formats[0]);
}

test "bindFor: H2 refuses a Value of another type" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectError(error.TypeMismatch, bindFor(gpa, &.{oid.int4}, .{Value{ .int8 = 1 }}));
    try testing.expectError(error.TypeMismatch, bindFor(gpa, &.{oid.int4}, .{true}));
    try testing.expectError(error.TypeMismatch, bindFor(gpa, &.{oid.int4}, .{time.Interval{ .micros = 1, .days = 0, .months = 0 }}));
    const ip = try decodeTo(a, oid.inet, .text, "10.0.0.1/8");
    const cidr = try decodeTo(a, oid.cidr, .text, "10.0.0.0/8");
    try testing.expectError(error.TypeMismatch, bindFor(gpa, &.{oid.text}, .{ip.inet}));
    try testing.expectError(error.TypeMismatch, bindFor(gpa, &.{oid.inet}, .{cidr}));
    try testing.expectError(error.TypeMismatch, bindFor(gpa, &.{oid.int8}, .{Value{ .oid = 5 }}));
    var ok = try bindFor(gpa, &.{ oid.inet, oid.cidr, oid.regclass, oid.oid, oid.bool, oid.interval }, .{ ip, cidr, Value{ .oid = 5 }, Value{ .oid = 5 }, true, time.Interval{ .micros = 1, .days = 0, .months = 0 } });
    defer ok.deinit(gpa);
    for (ok.formats) |f| try testing.expectEqual(Format.binary, f);
    // An array whose element type is not the parameter's.
    const items = [_]?Value{.{ .int4 = 1 }};
    const arr = Value{ .array = .{ .elem = oid.int4, .dims = &.{.{ .len = 1, .lower = 1 }}, .items = &items } };
    var good = try bindFor(gpa, &.{oid._int4}, .{arr});
    defer good.deinit(gpa);
    try testing.expectEqual(Format.binary, good.formats[0]);
    try testing.expectError(error.TypeMismatch, bindFor(gpa, &.{oid._int8}, .{arr}));
    try testing.expectError(error.TypeMismatch, bindFor(gpa, &.{oid.int4}, .{arr}));
}

test "bindFor: H3 a Value .text goes as text under the parameter's type" {
    const gpa = testing.allocator;
    var b = try bindFor(gpa, &.{ oid.int4, oid.jsonb }, .{ Value{ .text = "12" }, Value{ .text = "{\"a\": 1}" } });
    defer b.deinit(gpa);
    try testing.expectEqualSlices(Format, &.{ .text, .text }, b.formats);
    try testing.expectEqualStrings("12", b.values[0].?);
    try testing.expectEqual(@as(usize, 0), b.types.len);
}

test "bindFor: H4 refuses a float or integer that would change" {
    const gpa = testing.allocator;
    try testing.expectError(error.OutOfRange, bindFor(gpa, &.{oid.float4}, .{@as(f64, 0.1)}));
    try testing.expectError(error.OutOfRange, bindFor(gpa, &.{oid.float4}, .{@as(f64, 1e300)}));
    try testing.expectError(error.OutOfRange, bindFor(gpa, &.{oid.float4}, .{@as(i32, 16777217)}));
    try testing.expectError(error.OutOfRange, bindFor(gpa, &.{oid.float8}, .{@as(i64, (1 << 53) + 1)}));
    var b = try bindFor(gpa, &.{ oid.float4, oid.float4, oid.float4, oid.float4, oid.float8, oid.float8 }, .{ @as(f64, 0.5), std.math.nan(f64), -std.math.inf(f64), @as(i32, 16777216), @as(i64, 1 << 53), @as(u64, std.math.maxInt(u64) - 2047) });
    defer b.deinit(gpa);
    try testing.expectEqualSlices(u8, "\x3f\x00\x00\x00", b.values[0].?);
    // As: float8 into f32/f16 and float4 into f16 only when exact.
    try testing.expectEqual(@as(f32, 0.5), try as(f32, gpa, null, .{ .float8 = 0.5 }));
    try testing.expectError(error.OutOfRange, as(f32, gpa, null, .{ .float8 = 0.1 }));
    try testing.expect(std.math.isNan(try as(f32, gpa, null, .{ .float8 = std.math.nan(f64) })));
    try testing.expectEqual(@as(f16, 0.5), try as(f16, gpa, null, .{ .float4 = 0.5 }));
    try testing.expectError(error.OutOfRange, as(f16, gpa, null, .{ .float4 = 0.1 }));
    try testing.expectEqual(@as(f64, 0.1), try as(f64, gpa, null, .{ .float8 = 0.1 }));
}

test "bindFor: H5 DateParts nanoseconds, date fields, offset" {
    const gpa = testing.allocator;
    const base: datefmt.DateParts = .{ .year = 2000, .month = 1, .day = 2 };
    var fine = base;
    fine.nanosecond = 1_000;
    var cut = base;
    cut.nanosecond = 1_500;
    var timed = base;
    timed.hour = 1;
    var off = base;
    off.off_min = 60;
    try testing.expectError(error.OutOfRange, bindFor(gpa, &.{oid.timestamp}, .{cut}));
    try testing.expectError(error.OutOfRange, bind(gpa, .{cut}));
    try testing.expectError(error.OutOfRange, bindFor(gpa, &.{oid.date}, .{timed}));
    try testing.expectError(error.OutOfRange, bindFor(gpa, &.{oid.date}, .{off}));
    try testing.expectError(error.OutOfRange, bindFor(gpa, &.{oid.date}, .{fine}));
    try testing.expectError(error.TypeMismatch, bindFor(gpa, &.{oid.timestamp}, .{off}));
    var b = try bindFor(gpa, &.{ oid.timestamp, oid.timestamptz, oid.date }, .{ fine, off, base });
    defer b.deinit(gpa);
    try testing.expectEqual(@as(usize, 3), b.values.len);
}

test "bindForIn: M1 domain, enum and array parameters of user types" {
    const gpa = testing.allocator;
    var reg: Registry = .init(gpa);
    defer reg.deinit();
    try reg.add(.{ .oid = 70010, .name = "posint2", .kind = .{ .domain = oid.int4 } });
    try reg.add(.{ .oid = 70011, .name = "posint3", .kind = .{ .domain = 70010 } });
    try reg.add(.{ .oid = 70012, .name = "blob", .kind = .{ .domain = oid.bytea } });
    try reg.add(.{ .oid = 70013, .name = "mood", .kind = .{ .enumeration = &.{ "sad", "ok" } } });
    try reg.add(.{ .oid = 70014, .name = "_mood", .kind = .{ .array = 70013 } });
    try reg.add(.{ .oid = 70015, .name = "loop", .kind = .{ .domain = 70015 } });
    const Mood = enum { sad, ok };
    var b = try bindForIn(gpa, &reg, &.{ 70010, 70011, 70012, 70013, 70013, 70014, 70014 }, .{ @as(i64, 7), 8, "ab", "ok", Mood.sad, @as([]const []const u8, &.{ "sad", "ok" }), @as([]const Mood, &.{.ok}) });
    defer b.deinit(gpa);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x07", b.values[0].?);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x08", b.values[1].?);
    try testing.expectEqualSlices(Format, &.{ .binary, .binary, .binary, .text, .text, .binary, .binary }, b.formats);
    try testing.expectEqualStrings("ab", b.values[2].?);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const arr = try reg.decode(arena.allocator(), 70014, .binary, b.values[5].?);
    try testing.expectEqualStrings("ok", arr.array.items[1].?.text);
    try testing.expectError(error.OutOfRange, bindForIn(gpa, &reg, &.{70010}, .{@as(i64, 1) << 40}));
    try testing.expectError(error.TypeMismatch, bindForIn(gpa, &reg, &.{70010}, .{Value{ .int8 = 1 }}));
    try testing.expectError(error.TypeMismatch, bindForIn(gpa, &reg, &.{70015}, .{1}));
    // Without the registry the user's array has no element type.
    try testing.expectError(error.TypeMismatch, bindFor(gpa, &.{70014}, .{@as([]const []const u8, &.{"ok"})}));
}

test "as: M5 a record into a struct, positional and by name, with defaults" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reg: Registry = .init(testing.allocator);
    defer reg.deinit();
    try reg.add(.{ .oid = 70003, .name = "pair", .kind = .{ .composite = &.{ .{ .name = "a", .type = oid.int4 }, .{ .name = "b", .type = oid.text } } } });
    const v = try reg.decode(a, 70003, .text, "(5,x)");
    try testing.expectError(error.TypeMismatch, as(struct { i32 }, a, null, v));
    try testing.expectError(error.TypeMismatch, as(struct { first: i32 }, a, null, v));
    try testing.expectError(error.MissingColumn, as(struct { first: i32, second: []const u8, third: u8 }, a, null, v));
    const p = try as(struct { first: i32, second: []const u8, third: u8 = 4 }, a, null, v);
    try testing.expectEqual(@as(u8, 4), p.third);
    // By name: a missing attribute takes the default, else MissingColumn; extra attributes are skipped.
    const q = try as(struct { a: i32, c: u8 = 3 }, a, &reg, v);
    try testing.expectEqual(@as(u8, 3), q.c);
    try testing.expectEqual(@as(i32, 5), q.a);
    try testing.expectError(error.MissingColumn, as(struct { a: i32, c: u8 }, a, &reg, v));
}

test "as: M6 char, pg_lsn, macaddr, vectors" {
    const a = testing.allocator;
    try testing.expectEqual(@as(u8, 'x'), try as(u8, a, null, .{ .char = 'x' }));
    try testing.expectError(error.TypeMismatch, as(i32, a, null, .{ .char = 'x' }));
    try testing.expectEqual(@as(u64, 0x1_0000_0001), try as(u64, a, null, .{ .pg_lsn = 0x1_0000_0001 }));
    try testing.expectError(error.TypeMismatch, as(u32, a, null, .{ .pg_lsn = 1 }));
    try testing.expectEqual([6]u8{ 1, 2, 3, 4, 5, 6 }, try as([6]u8, a, null, .{ .macaddr = .{ 1, 2, 3, 4, 5, 6 } }));
    try testing.expectEqual([8]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, try as([8]u8, a, null, .{ .macaddr8 = .{ 1, 2, 3, 4, 5, 6, 7, 8 } }));
    const iv = [_]i16{ 1, -2 };
    const ov = [_]u32{ 7, 9 };
    const x = try as([]const i16, a, null, .{ .int2vector = &iv });
    defer a.free(x);
    try testing.expectEqualSlices(i16, &iv, x);
    const y = try as([]const u32, a, null, .{ .oidvector = &ov });
    defer a.free(y);
    try testing.expectEqualSlices(u32, &ov, y);
}

test "bind: M7 a slice of [16]u8 is uuid[]" {
    const gpa = testing.allocator;
    const ids = [_][16]u8{ @splat(1), @splat(2) };
    var b = try bind(gpa, .{@as([]const [16]u8, &ids)});
    defer b.deinit(gpa);
    try testing.expectEqual(oid._uuid, b.types[0]);
    var s = try bindFor(gpa, &.{oid._uuid}, .{@as([]const [16]u8, &ids)});
    defer s.deinit(gpa);
    try testing.expectEqualSlices(u8, b.values[0].?, s.values[0].?);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const arr = try decodeTo(arena.allocator(), oid._uuid, .binary, b.values[0].?);
    try testing.expectEqual(ids[1], arr.array.items[1].?.uuid);
}

test "as: L5 numeric with a large display scale into Decimal" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var text: [400]u8 = @splat('0');
    text[0] = '0';
    text[1] = '.';
    text[2] = '5';
    const n = try decodeTo(a, oid.numeric, .text, &text);
    try testing.expectEqual(try decimal.Decimal.parse("0.5"), try as(decimal.Decimal, a, null, n));
    text[399] = '1';
    const fine = try decodeTo(a, oid.numeric, .text, &text);
    try testing.expectError(error.OutOfRange, as(decimal.Decimal, a, null, fine));
    try testing.expectEqual(try decimal.Decimal.parse("7"), try as(decimal.Decimal, a, null, try decodeTo(a, oid.numeric, .text, "7.000")));
}

test "bindFor: L7 a value goes binary only for a type with a codec" {
    const gpa = testing.allocator;
    const items = [_]?Value{ .{ .text = "a b" }, null };
    const arr = Value{ .array = .{ .elem = oid.aclitem, .dims = &.{.{ .len = 2, .lower = 1 }}, .items = &items } };
    var b = try bindFor(gpa, &.{oid._aclitem}, .{arr});
    defer b.deinit(gpa);
    try testing.expectEqual(Format.text, b.formats[0]);
    try testing.expectEqualStrings("{\"a b\",NULL}", b.values[0].?);
    var u = try bind(gpa, .{arr});
    defer u.deinit(gpa);
    try testing.expectEqual(Format.text, u.formats[0]);
    try testing.expectEqual(oid._aclitem, u.types[0]);
}

test "resultFormats: binary where a codec exists" {
    const cols = [_]pg.query.Field{ field("a", oid.int4, .text), field("b", oid.aclitem, .text), field("c", oid._numeric, .text) };
    const f = try resultFormats(testing.allocator, null, &cols);
    defer testing.allocator.free(f);
    try testing.expectEqualSlices(Format, &.{ .binary, .text, .binary }, f);
}

/// A caller codec in binary, over the built-in point (its own struct, not
/// the module's `geometric.Point`).
const HookPt = struct {
    x: f64,
    y: f64,
    pub const pg_oid = oid.point;
    pub const pg_binary = true;

    pub fn pgDecode(_: Allocator, type_oid: u32, format: Format, bytes: []const u8) ScanError!HookPt {
        if (type_oid != oid.point) return error.TypeMismatch;
        if (format == .text) {
            var it = std.mem.tokenizeAny(u8, bytes, "(,)");
            const x = std.fmt.parseFloat(f64, it.next() orelse return error.InvalidText) catch return error.InvalidText;
            const y = std.fmt.parseFloat(f64, it.next() orelse return error.InvalidText) catch return error.InvalidText;
            return .{ .x = x, .y = y };
        }
        if (bytes.len != 16) return error.InvalidBinary;
        return .{ .x = @bitCast(std.mem.readInt(u64, bytes[0..8], .big)), .y = @bitCast(std.mem.readInt(u64, bytes[8..16], .big)) };
    }

    pub fn pgEncode(self: HookPt, w: *Writer, type_oid: u32, format: Format) EncodeError!void {
        if (type_oid != oid.point and type_oid != 0) return error.TypeMismatch;
        switch (format) {
            .text => try w.print("({d},{d})", .{ self.x, self.y }),
            .binary => {
                try w.writeInt(u64, @bitCast(self.x), .big);
                try w.writeInt(u64, @bitCast(self.y), .big);
            },
        }
    }
};

/// A caller codec in text, for a type with no codec here (aclitem).
const HookAcl = struct {
    text: []const u8,

    pub fn pgDecode(gpa: Allocator, type_oid: u32, format: Format, bytes: []const u8) ScanError!HookAcl {
        if (type_oid != oid.aclitem or format != .text) return error.TypeMismatch;
        return .{ .text = try gpa.dupe(u8, bytes) };
    }

    pub fn pgEncode(self: HookAcl, w: *Writer, type_oid: u32, format: Format) EncodeError!void {
        if (type_oid != oid.aclitem and type_oid != 0) return error.TypeMismatch;
        std.debug.assert(format == .text);
        try w.writeAll(self.text);
    }
};

test "scan: caller codecs for a column, NULL, array items and a domain" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reg: Registry = .init(testing.allocator);
    defer reg.deinit();
    try reg.add(.{ .oid = 70020, .name = "spot", .kind = .{ .domain = oid.point } });
    const Row = struct { p: HookPt, q: ?HookPt, ps: []const HookPt, acl: HookAcl, acls: []const ?HookAcl, d: HookPt, t: []const HookPt };
    const cols = [_]pg.query.Field{
        field("p", oid.point, .binary),
        field("q", oid.point, .binary),
        field("ps", oid._point, .binary),
        field("acl", oid.aclitem, .text),
        field("acls", oid._aclitem, .text),
        field("d", 70020, .binary),
        field("t", oid._point, .text),
    };
    var pt: [16]u8 = undefined;
    std.mem.writeInt(u64, pt[0..8], @bitCast(@as(f64, 1.5)), .big);
    std.mem.writeInt(u64, pt[8..16], @bitCast(@as(f64, -2)), .big);
    // _point in binary: 1 dimension, no NULL, element point, 2 items.
    var arr: Writer.Allocating = .init(a);
    try value.encodeBinary(&arr.writer, .{ .array = .{ .elem = oid.point, .dims = &.{.{ .len = 2, .lower = 1 }}, .items = &.{ .{ .point = .{ .x = 3, .y = 4 } }, .{ .point = .{ .x = 5, .y = 6 } } } } });
    const vals = [_]?[]const u8{ &pt, null, arr.written(), "a=r/b", "{a=r/b,NULL}", &pt, "{\"(7,8)\"}" };
    const r = try scanValues(Row, a, &reg, &cols, &vals);
    try testing.expectEqual(HookPt{ .x = 1.5, .y = -2 }, r.p);
    try testing.expectEqual(@as(?HookPt, null), r.q);
    try testing.expectEqualSlices(HookPt, &.{ .{ .x = 3, .y = 4 }, .{ .x = 5, .y = 6 } }, r.ps);
    try testing.expectEqualStrings("a=r/b", r.acl.text);
    try testing.expectEqualStrings("a=r/b", r.acls[0].?.text);
    try testing.expect(r.acls[1] == null);
    // A domain over point: the hook is told the base type.
    try testing.expectEqual(HookPt{ .x = 1.5, .y = -2 }, r.d);
    try testing.expectEqualSlices(HookPt, &.{.{ .x = 7, .y = 8 }}, r.t);
    // NULL into a hook type that is not optional; the hook's own refusal.
    try testing.expectError(error.UnexpectedNull, column(HookPt, a, null, oid.point, .binary, null));
    try testing.expectError(error.TypeMismatch, column(HookPt, a, null, oid.int4, .binary, "\x00\x00\x00\x01"));
    try testing.expectError(error.TypeMismatch, column(HookAcl, a, null, oid.aclitem, .binary, "x"));

    const f = try resultFormatsFor(Row, a, &reg, &cols);
    try testing.expectEqualSlices(Format, &.{ .binary, .binary, .binary, .text, .text, .binary, .binary }, f);
    const g = try resultFormatsFor(struct { p: HookAcl, q: i32 }, a, &reg, &.{ field("p", oid.point, .text), field("q", oid.int4, .text), field("x", oid.aclitem, .text) });
    try testing.expectEqualSlices(Format, &.{ .text, .binary, .text }, g);
}

test "bind and bindFor: caller codecs as parameters" {
    const gpa = testing.allocator;
    const p: HookPt = .{ .x = 1.5, .y = -2 };
    const acl: HookAcl = .{ .text = "a=r/b" };
    var b = try bind(gpa, .{ p, acl, @as([]const HookPt, &.{ p, .{ .x = 0, .y = 1 } }), @as(?HookPt, null) });
    defer b.deinit(gpa);
    try testing.expectEqualSlices(u32, &.{ oid.point, 0, oid._point, 0 }, b.types);
    try testing.expectEqualSlices(Format, &.{ .binary, .text, .text, .binary }, b.formats);
    try testing.expectEqual(@as(usize, 16), b.values[0].?.len);
    try testing.expectEqualStrings("a=r/b", b.values[1].?);
    // The items' text, quoted as array elements.
    try testing.expectEqualStrings("{\"(1.5,-2)\",\"(0,1)\"}", b.values[2].?);
    try testing.expect(b.values[3] == null);

    var reg: Registry = .init(gpa);
    defer reg.deinit();
    try reg.add(.{ .oid = 70020, .name = "spot", .kind = .{ .domain = oid.point } });
    var f = try bindForIn(gpa, &reg, &.{ 70020, oid.aclitem, oid._aclitem }, .{ p, acl, @as([]const HookAcl, &.{acl}) });
    defer f.deinit(gpa);
    try testing.expectEqualSlices(Format, &.{ .binary, .text, .text }, f.formats);
    try testing.expectEqualSlices(u8, b.values[0].?, f.values[0].?);
    try testing.expectEqualStrings("{a=r/b}", f.values[2].?);
    // The hook refuses a parameter type it does not write.
    try testing.expectError(error.TypeMismatch, bindFor(gpa, &.{oid.int4}, .{p}));
    try testing.expectError(error.TypeMismatch, bindFor(gpa, &.{oid._int4}, .{@as([]const HookPt, &.{p})}));
}
