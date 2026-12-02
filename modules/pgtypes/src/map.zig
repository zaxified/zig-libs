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
//! `[]const u8`; uuid into `[16]u8`; an enum label into a Zig enum by tag
//! name; an array (one dimension) into a slice; a composite into a struct (by
//! attribute name when the registry knows it, else by position); numeric
//! into `decimal.Decimal` (refused past its 12 fractional digits) or
//! `decimal.BigDecimal`; date, timestamp, timestamptz into
//! `datefmt.DateParts` (UTC; infinity refused); any of the module's own
//! value types (`Numeric`, `Inet`, `Interval`, `Range`, …) and `Value`
//! itself; `?T` takes NULL, any other type refuses it.
//!
//! **Parameters.** `bind` encodes a tuple for an ad-hoc query, the type OID
//! of each from its Zig type; `bindFor` encodes it for a prepared
//! statement's parameter types (`Statement.paramTypes`), converting each
//! value to its parameter's type. Strings and enum tags go as text (with
//! OID 0 in `bind`: the server infers the type, as libpq leaves it), the
//! rest in binary.
//!
//! **Result formats.** `resultFormats` asks for binary for each column with
//! a codec here, text for the rest: the opt-in `pg` leaves to the caller
//! (its default stays text).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const pg = @import("pg");
const decimal = @import("decimal");
const datefmt = @import("datefmt");
const value = @import("value.zig");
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
    /// The value does not fit the Zig type: an integer's range, a float4
    /// from float8, Decimal's 12 fractional digits, an infinity as
    /// calendar parts.
    OutOfRange,
};

/// Decodes `row` into `T` (a struct) by column name; `columns` is
/// `Rows.columns()` (or `Statement.columns()` with the formats asked for).
pub fn scan(comptime T: type, gpa: Allocator, reg: ?*const Registry, columns: []const pg.query.Field, row: pg.conn.Row) ScanError!T {
    return scanValues(T, gpa, reg, columns, row.values);
}

/// `scan` over a row's values.
pub fn scanValues(comptime T: type, gpa: Allocator, reg: ?*const Registry, columns: []const pg.query.Field, values: []const ?[]const u8) ScanError!T {
    const info = @typeInfo(T).@"struct";
    var out: T = undefined;
    inline for (info.field_names, info.field_types, info.field_attrs) |name, F, attrs| {
        const i = for (columns, 0..) |c, k| {
            if (std.mem.eql(u8, c.name, name)) break k;
        } else null;
        if (i) |k| {
            const col = columns[k];
            const v = if (k < values.len) values[k] else null;
            @field(out, name) = try column(F, gpa, reg, col.type_oid, col.format, v);
        } else if (attrs.default_value_ptr) |ptr| {
            @field(out, name) = @as(*const F, @ptrCast(@alignCast(ptr))).*;
        } else return error.MissingColumn;
    }
    return out;
}

/// One column's bytes (null: NULL) as `F`. The bytes are copied first, so
/// nothing in the result points into the row.
pub fn column(comptime F: type, gpa: Allocator, reg: ?*const Registry, type_oid: u32, format: Format, bytes: ?[]const u8) ScanError!F {
    const b = bytes orelse return as(F, gpa, reg, null);
    const own = try gpa.dupe(u8, b);
    return as(F, gpa, reg, try value.decodeIn(gpa, reg, type_oid, format, own));
}

/// Converts a decoded value (null: NULL) to `F` (the rules in the file's
/// header). Slices of the result are the value's own: decode into `gpa`.
pub fn as(comptime F: type, gpa: Allocator, reg: ?*const Registry, v: ?Value) ScanError!F {
    // Comptime-known conditions: only the branch taken is analysed.
    if (@typeInfo(F) == .optional) {
        const x = v orelse return null;
        return try as(@typeInfo(F).optional.child, gpa, reg, x);
    } else {
        return asValue(F, gpa, reg, v orelse return error.UnexpectedNull);
    }
}

fn asValue(comptime F: type, gpa: Allocator, reg: ?*const Registry, x: Value) ScanError!F {
    if (F == Value) {
        return x;
    } else if (F == decimal.Decimal) {
        return toDecimal(x);
    } else if (F == decimal.BigDecimal) {
        return toBigDecimal(gpa, x);
    } else if (F == datefmt.DateParts) {
        return toParts(x);
    } else if (comptime payloadTag(F)) |tag| {
        return if (x == @field(std.meta.Tag(Value), tag)) @field(x, tag) else error.TypeMismatch;
    } else switch (@typeInfo(F)) {
        .bool => return if (x == .bool) x.bool else error.TypeMismatch,
        .int => return std.math.cast(F, intOf(x) orelse return error.TypeMismatch) orelse error.OutOfRange,
        .float => return switch (x) {
            .float4 => |f| f,
            .float8 => |f| if (F == f32) error.TypeMismatch else @floatCast(f),
            else => error.TypeMismatch,
        },
        .@"enum" => {
            if (x != .text) return error.TypeMismatch;
            return std.meta.stringToEnum(F, x.text) orelse error.TypeMismatch;
        },
        .array => |arr| {
            if (arr.child == u8 and arr.len == 16 and x == .uuid) return x.uuid;
            return error.TypeMismatch;
        },
        .pointer => |p| {
            if (p.size != .slice) @compileError("pgtypes.as: no conversion to " ++ @typeName(F));
            if (p.child == u8) return switch (x) {
                .text, .bytea, .jsonb, .jsonpath => |s| s,
                else => error.TypeMismatch,
            };
            if (x != .array) return error.TypeMismatch;
            if (x.array.dims.len > 1) return error.TypeMismatch;
            const items = try gpa.alloc(p.child, x.array.items.len);
            for (items, x.array.items) |*o, it| o.* = try as(p.child, gpa, reg, it);
            return items;
        },
        .@"struct" => |info| {
            if (x != .record) return error.TypeMismatch;
            const rec = x.record;
            const attrs: ?[]const Registry.Attribute = if (reg) |r| if (r.get(rec.type)) |u| switch (u.kind) {
                .composite => |a| a,
                else => null,
            } else null else null;
            var out: F = undefined;
            inline for (info.field_names, info.field_types, 0..) |name, T, pos| {
                const k: usize = if (attrs) |a| for (a, 0..) |at, j| {
                    if (std.mem.eql(u8, at.name, name)) break j;
                } else return error.MissingColumn else pos;
                if (k >= rec.fields.len) return error.MissingColumn;
                @field(out, name) = try as(T, gpa, reg, rec.fields[k].value);
            }
            return out;
        },
        else => @compileError("pgtypes.as: no conversion to " ++ @typeName(F)),
    }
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

fn numericText(buf: []u8, x: Value) ScanError![]const u8 {
    if (x != .numeric) return error.TypeMismatch;
    if (x.numeric.isSpecial()) return error.OutOfRange;
    var w: Writer = .fixed(buf);
    numeric.numeric.formatText(&w, x.numeric) catch return error.OutOfRange;
    return w.buffered();
}

fn toDecimal(x: Value) ScanError!decimal.Decimal {
    var buf: [256]u8 = undefined;
    const s = try numericText(&buf, x);
    // Decimal keeps 12 fractional digits: one more that is not zero would
    // be rounded away.
    if (std.mem.indexOfScalar(u8, s, '.')) |dot| {
        const frac = s[dot + 1 ..];
        if (frac.len > decimal.Decimal.scale and std.mem.indexOfNone(u8, frac[decimal.Decimal.scale..], "0") != null) return error.OutOfRange;
    }
    return decimal.Decimal.parse(s) catch error.OutOfRange;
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
    return switch (x) {
        .date => |d| time.dateToParts(d) orelse error.OutOfRange,
        .timestamp => |ts| time.timestampToParts(ts) orelse error.OutOfRange,
        .timestamptz => |ts| blk: {
            var p = time.timestampToParts(ts) orelse return error.OutOfRange;
            p.off_min = 0;
            break :blk p;
        },
        else => error.TypeMismatch,
    };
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
/// int4 or int8 by their width, floats as float4/float8, bool, `[16]u8` as
/// uuid, `decimal.Decimal`/`BigDecimal` as numeric, `datefmt.DateParts` as
/// timestamptz when it carries an offset (else timestamp), slices as arrays,
/// `Value` and the module's value types by their own type; strings and enum
/// tags as text with OID 0; null as NULL.
pub fn bind(gpa: Allocator, tuple: anytype) BindError!Bound {
    return bindImpl(gpa, null, tuple);
}

/// Encodes a tuple for a prepared statement's parameter types
/// (`Statement.paramTypes()`; `args()` is for `Statement.query`): each value
/// is converted to its parameter's type (an integer into int2/int4/int8,
/// oid, numeric or a float; a float into float4/float8 or numeric; a
/// DateParts into date, timestamp or timestamptz; a slice into the
/// parameter's array type; strings and enum tags as text of that type).
pub fn bindFor(gpa: Allocator, param_types: []const u32, tuple: anytype) BindError!Bound {
    return bindImpl(gpa, param_types, tuple);
}

fn bindImpl(gpa: Allocator, param_types: ?[]const u32, tuple: anytype) BindError!Bound {
    const T = @TypeOf(tuple);
    const names = @typeInfo(T).@"struct".field_names;
    if (param_types) |pt| if (pt.len != names.len) return error.WrongCount;
    var b: Bound = .{
        .values = try gpa.alloc(?[]const u8, names.len),
        .types = try gpa.alloc(u32, if (param_types == null) names.len else 0),
        .formats = try gpa.alloc(Format, names.len),
    };
    @memset(b.values, null);
    errdefer b.deinit(gpa);
    inline for (names, 0..) |name, i| {
        const want: ?u32 = if (param_types) |pt| pt[i] else null;
        const p = try param(gpa, @field(tuple, name), want);
        b.values[i] = p.bytes;
        if (param_types == null) b.types[i] = p.type;
        b.formats[i] = p.format;
    }
    return b;
}

const Param = struct { type: u32, format: Format, bytes: ?[]const u8 };

/// One value as a parameter of type `want` (null: chosen from the Zig type).
fn param(gpa: Allocator, x: anytype, want: ?u32) BindError!Param {
    const X = @TypeOf(x);
    if (comptime isString(X)) return .{ .type = want orelse 0, .format = .text, .bytes = try gpa.dupe(u8, x) };
    switch (@typeInfo(X)) {
        .optional => return if (x) |y| param(gpa, y, want) else .{ .type = want orelse 0, .format = .binary, .bytes = null },
        .null => return .{ .type = want orelse 0, .format = .binary, .bytes = null },
        .@"enum", .enum_literal => return .{ .type = want orelse 0, .format = .text, .bytes = try gpa.dupe(u8, @tagName(x)) },
        else => {},
    }
    // The intermediate value (digits, array items) is scratch.
    var scratch: std.heap.ArenaAllocator = .init(gpa);
    defer scratch.deinit();
    const v = try toValue(scratch.allocator(), x, want);
    var aw: Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    // With no type to name (an array of a user's type, a user's multirange)
    // or a `.text` (a label, json, a passed-through text, whose type `.text`
    // does not say), the text with OID 0, as a Zig string: the server infers
    // the type and reads the text. Binary under OID 0 would be read as
    // whatever type the server infers.
    const t = want orelse valueOid(v);
    if (t == 0 or (want == null and v == .text)) {
        value.formatText(&aw.writer, v) catch return error.OutOfMemory;
        return .{ .type = 0, .format = .text, .bytes = try aw.toOwnedSlice() };
    }
    value.encodeBinary(&aw.writer, v) catch return error.OutOfMemory;
    return .{ .type = t, .format = .binary, .bytes = try aw.toOwnedSlice() };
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
    };
}

/// A Zig value as a `Value` of type `want` (null: the Zig type decides).
fn toValue(gpa: Allocator, x: anytype, want: ?u32) BindError!Value {
    const X = @TypeOf(x);
    if (X == Value) {
        return x;
    } else if (comptime isString(X)) {
        // A string inside an array: an element of a text-like type, whose
        // binary form is its bytes.
        const t = want orelse oid.text;
        if (t != oid.text and t != oid.varchar and t != oid.bpchar and t != oid.name) return error.TypeMismatch;
        return .{ .text = x };
    } else if (X == decimal.Decimal) {
        var buf: [decimal.Decimal.str_buf_len]u8 = undefined;
        return numericFor(gpa, x.toString(&buf), want);
    } else if (X == decimal.BigDecimal) {
        const s = x.toStringAlloc(gpa) catch |e| return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.OutOfRange,
        };
        defer gpa.free(s);
        return numericFor(gpa, s, want);
    } else if (X == datefmt.DateParts) {
        const t = want orelse if (x.off_min != null) oid.timestamptz else oid.timestamp;
        return switch (t) {
            oid.date => .{ .date = time.partsToDate(x) orelse return error.OutOfRange },
            oid.timestamp => .{ .timestamp = time.partsToTimestamp(x) orelse return error.OutOfRange },
            oid.timestamptz => .{ .timestamptz = time.partsToTimestamp(x) orelse return error.OutOfRange },
            else => error.TypeMismatch,
        };
    } else if (comptime payloadTag(X)) |tag| {
        return @unionInit(Value, tag, x);
    } else switch (@typeInfo(X)) {
        .bool => return .{ .bool = x },
        .int, .comptime_int => {
            const t = want orelse intOid(X, x);
            return switch (t) {
                oid.int2 => .{ .int2 = std.math.cast(i16, x) orelse return error.OutOfRange },
                oid.int4 => .{ .int4 = std.math.cast(i32, x) orelse return error.OutOfRange },
                oid.int8 => .{ .int8 = std.math.cast(i64, x) orelse return error.OutOfRange },
                oid.oid => .{ .oid = std.math.cast(u32, x) orelse return error.OutOfRange },
                oid.float4 => .{ .float4 = @floatFromInt(x) },
                oid.float8 => .{ .float8 = @floatFromInt(x) },
                oid.numeric => blk: {
                    var buf: [48]u8 = undefined;
                    break :blk numericFor(gpa, std.fmt.bufPrint(&buf, "{d}", .{x}) catch unreachable, oid.numeric);
                },
                else => error.TypeMismatch,
            };
        },
        .float, .comptime_float => {
            const t = want orelse if (X == f32) oid.float4 else oid.float8;
            return switch (t) {
                oid.float4 => .{ .float4 = @floatCast(x) },
                oid.float8 => .{ .float8 = x },
                else => error.TypeMismatch,
            };
        },
        .array => |a| {
            if (a.child == u8 and a.len == 16 and (want == null or want == oid.uuid)) return .{ .uuid = x };
            return error.TypeMismatch;
        },
        .pointer => |p| {
            if (p.size != .slice) @compileError("pgtypes.bind: no parameter form for " ++ @typeName(X));
            const elem: u32 = if (want) |t| (if (value.lookup(t)) |ty| ty.elem else return error.TypeMismatch) else elemOid(p.child);
            if (elem == 0) return error.TypeMismatch;
            const items = try gpa.alloc(?Value, x.len);
            for (items, x) |*o, it| o.* = if (@typeInfo(p.child) == .optional)
                (if (it) |y| try toValue(gpa, y, elem) else null)
            else
                try toValue(gpa, it, elem);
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
    return switch (@typeInfo(T)) {
        .bool => oid.bool,
        .int => intOid(T, 0),
        .float => if (T == f32) oid.float4 else oid.float8,
        else => if (T == decimal.Decimal or T == decimal.BigDecimal) oid.numeric else if (T == datefmt.DateParts) oid.timestamp else 0,
    };
}

// ── result formats ──────────────────────────────────────────────────────────

/// Per column, binary when this module (with `reg`) decodes the column's
/// type, text otherwise: `Args.result_formats` for a query whose columns are
/// known (`Statement.columns()`).
pub fn resultFormats(gpa: Allocator, reg: ?*const Registry, columns: []const pg.query.Field) Allocator.Error![]Format {
    const out = try gpa.alloc(Format, columns.len);
    // anyarray: its element type may lack a codec, known only from the data.
    for (out, columns) |*f, c| f.* = if (value.supportsIn(reg, c.type_oid) and c.type_oid != oid.anyarray and c.type_oid != oid.anycompatiblearray) .binary else .text;
    return out;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn field(name: []const u8, t: u32, format: Format) pg.query.Field {
    return .{ .name = name, .table_oid = 0, .column = 0, .type_oid = t, .type_size = -1, .type_modifier = -1, .format = format };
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
    try testing.expectError(error.TypeMismatch, as(f32, a, null, .{ .float8 = 1.5 }));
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

test "resultFormats: binary where a codec exists" {
    const cols = [_]pg.query.Field{ field("a", oid.int4, .text), field("b", oid.tsvector, .text), field("c", oid._numeric, .text) };
    const f = try resultFormats(testing.allocator, null, &cols);
    defer testing.allocator.free(f);
    try testing.expectEqualSlices(Format, &.{ .binary, .text, .binary }, f);
}
