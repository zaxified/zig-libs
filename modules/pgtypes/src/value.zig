// SPDX-License-Identifier: MIT

//! The dynamic layer: a `Value` of any type this module has a codec for,
//! chosen by the column's type OID at run time.

const std = @import("std");
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const scalar = @import("scalar.zig");
const numeric = @import("numeric.zig");
const network = @import("network.zig");
const geometric = @import("geometric.zig");
const time = @import("time.zig");
const container = @import("container.zig");
const system = @import("system.zig");
const textsearch = @import("textsearch.zig");
const extension = @import("extension.zig");
const Registry = @import("registry.zig").Registry;
const catalog = @import("gen/types.zig");
const oid = catalog.oid;

pub const Format = @import("pg").wire.Format;

/// A decoded value. Slices borrow the decoded bytes, except where the form
/// needs rewriting (bytea, bit and numeric text, path and polygon points):
/// those come from the allocator given to `decode`. An arena per row or per result is the intended use.
pub const Value = union(enum) {
    bool: bool,
    int2: i16,
    int4: i32,
    int8: i64,
    /// oid, xid, cid, and the reg* types in binary (their text is a name,
    /// decoded as `.text`).
    oid: u32,
    /// oid8, xid8.
    oid8: u64,
    float4: f32,
    float8: f64,
    /// text, varchar, bpchar, name, refcursor, unknown, cstring, void (empty);
    /// a reg* type in text; an enum label; and in text format, any type
    /// without a codec here (its text, as the server wrote it).
    text: []const u8,
    /// `"char"`.
    char: u8,
    bytea: []const u8,
    uuid: [16]u8,
    numeric: numeric.Numeric,
    /// money: the locale's smallest unit (binary only, `textIsServers`).
    money: i64,
    /// bit, varbit.
    bits: scalar.Bits,
    /// json and xml are `.text` (their binary form is their text); jsonb
    /// and jsonpath have a version byte in binary.
    jsonb: []const u8,
    jsonpath: []const u8,
    pg_lsn: u64,
    tid: scalar.Tid,
    /// inet, cidr.
    inet: network.Inet,
    macaddr: [6]u8,
    macaddr8: [8]u8,
    point: geometric.Point,
    line: geometric.Line,
    lseg: geometric.Lseg,
    box: geometric.Box,
    path: geometric.Path,
    polygon: geometric.Polygon,
    circle: geometric.Circle,
    /// Days since 2000-01-01; `time.date_infinity` / `date_neg_infinity`.
    date: i32,
    /// Microseconds since midnight.
    time: i64,
    timetz: time.TimeTz,
    /// Microseconds since 2000-01-01 00:00:00; `time.ts_infinity` / `ts_neg_infinity`.
    timestamp: i64,
    /// As `timestamp`, in UTC.
    timestamptz: i64,
    interval: time.Interval,
    /// An array of any supported element type (not int2vector, oidvector).
    array: container.Array,
    /// int4range, int8range, numrange, daterange, tsrange, tstzrange.
    range: container.Range,
    /// The multiranges of those.
    multirange: container.Multirange,
    /// A composite type's value or an anonymous row.
    record: container.Record,
    int2vector: []const i16,
    oidvector: []const u32,
    /// pg_snapshot, txid_snapshot.
    snapshot: system.Snapshot,
    tsvector: textsearch.TsVector,
    tsquery: textsearch.TsQuery,
    /// The extension types (through a `Registry`): hstore, cube, and the
    /// ltree types' text (citext is `.text`).
    hstore: extension.Hstore,
    cube: extension.Cube,
    ltree: []const u8,
    lquery: []const u8,
    ltxtquery: []const u8,
};

pub const DecodeError = scalar.Error || Allocator.Error || error{
    /// No codec for this type OID in binary (text reads as `.text`).
    UnsupportedType,
    /// Containers nested deeper than `max_depth` (a row inside a row …).
    NestingTooDeep,
};

/// The deepest nesting `decode` follows: a value inside an array, range or
/// record (and a domain's base type) is one level down. The server's own
/// limit is its stack; its catalog does not let a composite contain itself,
/// so only an anonymous row or anyarray nests without bound.
pub const max_depth = 32;

/// The nesting of the `decodeIn` in progress on this thread.
threadlocal var depth: u8 = 0;

/// The reg* types: an OID in binary, an object's name in text (the number
/// when no object has it, `-` for 0), so a binary value cannot be formatted
/// as the server's text without the catalog.
pub fn isReg(t: u32) bool {
    return switch (t) {
        oid.regproc, oid.regprocedure, oid.regoper, oid.regoperator, oid.regclass, oid.regtype, oid.regconfig, oid.regdictionary, oid.regnamespace, oid.regrole, oid.regcollation, oid.regdatabase => true,
        else => false,
    };
}

/// False for the types whose text output is not a function of the value
/// alone: the reg* types (a name from the catalog) and money (the locale).
/// `formatText` of such a value is a stable rendering, not the server's.
pub fn textIsServers(t: u32) bool {
    return textIsServersIn(null, t);
}

pub fn textIsServersIn(reg: ?*const Registry, t: u32) bool {
    if (isReg(t) or t == oid.money) return false;
    if (reg) |r| if (r.get(t)) |u| return u.computed.text_servers;
    const ty = lookup(t) orelse return true;
    if (isArray(ty)) return textIsServersIn(reg, ty.elem);
    return true;
}

/// An array type with the generic array form (int2vector and oidvector
/// have their own text form; `_record` is an array of anonymous rows).
fn isArray(ty: *const catalog.Type) bool {
    if (ty.oid == oid._record) return true;
    return ty.category == 'A' and ty.elem != 0 and ty.oid != oid.int2vector and ty.oid != oid.oidvector;
}

/// anyarray and anycompatiblearray (pg_stats' value lists): an array whose
/// element type only the binary form names.
fn isAnyArray(t: u32) bool {
    return t == oid.anyarray or t == oid.anycompatiblearray;
}

/// The subtypes of the built-in ranges, which this module orders.
fn isRangeSub(t: u32) bool {
    return switch (t) {
        oid.int4, oid.int8, oid.numeric, oid.date, oid.timestamp, oid.timestamptz => true,
        else => false,
    };
}

/// `decode` has a codec for this type in binary (the format
/// `resultFormats` asks for). In text, every type reads: a type without a
/// codec as `.text`.
pub fn supports(t: u32) bool {
    return supportsIn(null, t);
}

pub fn supportsIn(reg: ?*const Registry, t: u32) bool {
    if (isReg(t) or scalarSupported(t) or isAnyArray(t)) return true;
    if (reg) |r| if (r.get(t)) |u| return u.computed.supported;
    const ty = lookup(t) orelse return false;
    if (isArray(ty)) return supportsIn(reg, ty.elem);
    return switch (ty.kind) {
        'r' => isRangeSub(ty.sub),
        'm' => if (lookup(ty.sub)) |r| isRangeSub(r.sub) else false,
        else => false,
    };
}

/// A range subtype this module orders (a domain counts as its base type).
fn orderableIn(reg: ?*const Registry, t: u32) bool {
    if (reg) |r| if (r.get(t)) |u| return u.computed.orderable;
    return container.orderable(t);
}

/// One step of the registry's fixpoint: `u`'s flags from the current flags
/// of the types it is built from. Monotone in them (each flag is a
/// conjunction), so iterating from all-false reaches the least fixpoint,
/// where a type built from itself (a cycle only a hand-made registry or a
/// broken catalog has) is false.
pub fn userFlags(reg: *const Registry, u: *const Registry.UserType) Registry.Computed {
    return switch (u.kind) {
        .enumeration, .extension => .{ .supported = true, .text_servers = true },
        .domain => |b| .{ .supported = supportsIn(reg, b), .text_servers = textIsServersIn(reg, b), .orderable = orderableIn(reg, b) },
        .array, .multirange => |x| .{ .supported = supportsIn(reg, x), .text_servers = textIsServersIn(reg, x) },
        .range => |x| .{ .supported = container.rangeInfo(reg, u.oid) != null and orderableIn(reg, x.sub), .text_servers = textIsServersIn(reg, x.sub) },
        .composite => |attrs| blk: {
            var f: Registry.Computed = .{ .supported = true, .text_servers = true };
            for (attrs) |at| {
                f.supported = f.supported and supportsIn(reg, at.type);
                f.text_servers = f.text_servers and textIsServersIn(reg, at.type);
            }
            break :blk f;
        },
    };
}

fn scalarSupported(t: u32) bool {
    return switch (t) {
        oid.bool, oid.int2, oid.int4, oid.int8, oid.oid, oid.xid, oid.cid, oid.oid8, oid.xid8, oid.float4, oid.float8, oid.text, oid.varchar, oid.bpchar, oid.refcursor, oid.unknown, oid.cstring, oid.void, oid.record, oid.int2vector, oid.oidvector, oid.pg_snapshot, oid.txid_snapshot, oid.name, oid.char, oid.bytea, oid.uuid, oid.numeric, oid.money, oid.bit, oid.varbit, oid.json, oid.xml, oid.jsonb, oid.jsonpath, oid.pg_lsn, oid.tid, oid.inet, oid.cidr, oid.macaddr, oid.macaddr8, oid.point, oid.line, oid.lseg, oid.box, oid.path, oid.polygon, oid.circle, oid.tsvector, oid.tsquery, oid.date, oid.time, oid.timetz, oid.timestamp, oid.timestamptz, oid.interval => true,
        else => false,
    };
}

fn decodeContainer(gpa: Allocator, reg: ?*const Registry, t: u32, bin: bool, bytes: []const u8) DecodeError!Value {
    if (isAnyArray(t)) {
        // Binary names the element type; text does not: its elements pass through.
        if (!bin) return .{ .array = try container.decodeArrayText(gpa, reg, oid.unknown, bytes) };
        if (bytes.len < 12) return error.InvalidBinary;
        const elem = std.mem.readInt(u32, bytes[8..12], .big);
        if (!supportsIn(reg, elem)) return error.UnsupportedType;
        return .{ .array = try container.decodeArrayBinary(gpa, reg, elem, bytes) };
    }
    if (!supportsIn(reg, t)) {
        if (bin) return error.UnsupportedType;
        // Text without a codec: an array's elements pass through one by
        // one, anything else whole.
        if (lookup(t)) |ty| if (isArray(ty)) return .{ .array = try container.decodeArrayText(gpa, reg, ty.elem, bytes) };
        return .{ .text = bytes };
    }
    const ty = lookup(t).?;
    if (isArray(ty)) return .{ .array = if (bin) try container.decodeArrayBinary(gpa, reg, ty.elem, bytes) else try container.decodeArrayText(gpa, reg, ty.elem, bytes) };
    return switch (ty.kind) {
        'r' => .{ .range = if (bin) try container.decodeRangeBinary(gpa, reg, t, bytes) else try container.decodeRangeText(gpa, reg, t, bytes) },
        'm' => .{ .multirange = if (bin) try container.decodeMultirangeBinary(gpa, reg, ty.sub, bytes) else try container.decodeMultirangeText(gpa, reg, ty.sub, bytes) },
        else => unreachable,
    };
}

fn decodeUser(gpa: Allocator, reg: *const Registry, u: *const Registry.UserType, bin: bool, bytes: []const u8) DecodeError!Value {
    if (!supportsIn(reg, u.oid)) {
        if (bin) return error.UnsupportedType;
        // Text: a composite's or an array's parts pass through where they
        // have no codec; a range this module cannot order passes whole.
        switch (u.kind) {
            .range, .multirange => return .{ .text = bytes },
            else => {},
        }
    }
    const fmt: Format = if (bin) .binary else .text;
    return switch (u.kind) {
        .enumeration => |labels| for (labels) |l| {
            if (std.mem.eql(u8, l, bytes)) break .{ .text = bytes };
        } else if (bin) error.InvalidBinary else error.InvalidText,
        .domain => |base| decodeIn(gpa, reg, base, fmt, bytes),
        .extension => |e| switch (e) {
            .hstore => .{ .hstore = if (bin) try extension.hstore.decodeBinary(gpa, bytes) else try extension.hstore.decodeText(gpa, bytes) },
            .cube => .{ .cube = if (bin) try extension.cube.decodeBinary(gpa, bytes) else try extension.cube.decodeText(gpa, bytes) },
            .ltree => .{ .ltree = if (bin) try extension.ltree.decodeBinary(bytes) else bytes },
            .lquery => .{ .lquery = if (bin) try extension.ltree.decodeBinary(bytes) else bytes },
            .ltxtquery => .{ .ltxtquery = if (bin) try extension.ltree.decodeBinary(bytes) else bytes },
            .citext => .{ .text = bytes },
        },
        .array => |elem| .{ .array = if (bin) try container.decodeArrayBinary(gpa, reg, elem, bytes) else try container.decodeArrayText(gpa, reg, elem, bytes) },
        .range => .{ .range = if (bin) try container.decodeRangeBinary(gpa, reg, u.oid, bytes) else try container.decodeRangeText(gpa, reg, u.oid, bytes) },
        .multirange => |rng| .{ .multirange = if (bin) try container.decodeMultirangeBinary(gpa, reg, rng, bytes) else try container.decodeMultirangeText(gpa, reg, rng, bytes) },
        .composite => |attrs| blk: {
            var types: std.ArrayList(u32) = .empty;
            defer types.deinit(gpa);
            for (attrs) |at| try types.append(gpa, at.type);
            break :blk .{ .record = if (bin) try container.decodeRecordBinary(gpa, reg, u.oid, types.items, bytes) else try container.decodeRecordText(gpa, reg, u.oid, types.items, bytes) };
        },
    };
}

/// Decodes one non-NULL value of built-in type `type_oid` in `format`
/// (user-defined types: `Registry.decode`).
pub fn decode(gpa: Allocator, type_oid: u32, format: Format, bytes: []const u8) DecodeError!Value {
    return decodeIn(gpa, null, type_oid, format, bytes);
}

pub fn decodeIn(gpa: Allocator, reg: ?*const Registry, type_oid: u32, format: Format, bytes: []const u8) DecodeError!Value {
    if (depth >= max_depth) return error.NestingTooDeep;
    depth += 1;
    defer depth -= 1;
    const bin = format == .binary;
    if (reg) |r| if (r.get(type_oid)) |u| return decodeUser(gpa, r, u, bin, bytes);
    if (isReg(type_oid)) return if (bin) .{ .oid = try scalar.oid.decodeBinary(bytes) } else .{ .text = bytes };
    return switch (type_oid) {
        oid.bool => .{ .bool = if (bin) try scalar.bool_.decodeBinary(bytes) else try scalar.bool_.decodeText(bytes) },
        oid.int2 => .{ .int2 = if (bin) try scalar.int2.decodeBinary(bytes) else try scalar.int2.decodeText(bytes) },
        oid.int4 => .{ .int4 = if (bin) try scalar.int4.decodeBinary(bytes) else try scalar.int4.decodeText(bytes) },
        oid.int8 => .{ .int8 = if (bin) try scalar.int8.decodeBinary(bytes) else try scalar.int8.decodeText(bytes) },
        oid.oid, oid.xid, oid.cid => .{ .oid = if (bin) try scalar.oid.decodeBinary(bytes) else try scalar.oid.decodeText(bytes) },
        oid.oid8, oid.xid8 => .{ .oid8 = if (bin) try scalar.oid8.decodeBinary(bytes) else try scalar.oid8.decodeText(bytes) },
        oid.float4 => .{ .float4 = if (bin) try scalar.float4.decodeBinary(bytes) else try scalar.float4.decodeText(bytes) },
        oid.float8 => .{ .float8 = if (bin) try scalar.float8.decodeBinary(bytes) else try scalar.float8.decodeText(bytes) },
        oid.text, oid.varchar, oid.bpchar, oid.refcursor, oid.unknown, oid.cstring, oid.void => .{ .text = bytes },
        // An anonymous row names its field types in binary only.
        oid.record => if (bin) .{ .record = try container.decodeRecordBinary(gpa, reg, oid.record, null, bytes) } else .{ .text = bytes },
        oid.int2vector => .{ .int2vector = if (bin) try system.int2vector.decodeBinary(gpa, bytes) else try system.int2vector.decodeText(gpa, bytes) },
        oid.oidvector => .{ .oidvector = if (bin) try system.oidvector.decodeBinary(gpa, bytes) else try system.oidvector.decodeText(gpa, bytes) },
        oid.pg_snapshot, oid.txid_snapshot => .{ .snapshot = if (bin) try system.snapshot.decodeBinary(gpa, bytes) else try system.snapshot.decodeText(gpa, bytes) },
        oid.name => .{ .text = if (bin) try scalar.name.decodeBinary(bytes) else try scalar.name.decodeText(bytes) },
        oid.char => .{ .char = if (bin) try scalar.char.decodeBinary(bytes) else try scalar.char.decodeText(bytes) },
        oid.bytea => .{ .bytea = if (bin) try scalar.bytea.decodeBinary(bytes) else try scalar.bytea.decodeText(gpa, bytes) },
        oid.uuid => .{ .uuid = if (bin) try scalar.uuid.decodeBinary(bytes) else try scalar.uuid.decodeText(bytes) },
        oid.numeric => .{ .numeric = if (bin) try numeric.numeric.decodeBinary(gpa, bytes) else try numeric.numeric.decodeText(gpa, bytes) },
        // money's text is the locale's: passed through.
        oid.money => if (bin) .{ .money = try numeric.money.decodeBinary(bytes) } else .{ .text = bytes },
        oid.bit, oid.varbit => .{ .bits = if (bin) try scalar.bits.decodeBinary(bytes) else try scalar.bits.decodeText(gpa, bytes) },
        oid.json, oid.xml => .{ .text = bytes },
        oid.jsonb => .{ .jsonb = if (bin) try scalar.versioned_text.decodeBinary(bytes) else bytes },
        oid.jsonpath => .{ .jsonpath = if (bin) try scalar.versioned_text.decodeBinary(bytes) else bytes },
        oid.pg_lsn => .{ .pg_lsn = if (bin) try scalar.pg_lsn.decodeBinary(bytes) else try scalar.pg_lsn.decodeText(bytes) },
        oid.tid => .{ .tid = if (bin) try scalar.tid.decodeBinary(bytes) else try scalar.tid.decodeText(bytes) },
        oid.inet => .{ .inet = if (bin) try network.inet.decodeBinary(bytes) else try network.inet.decodeText(bytes) },
        oid.cidr => .{ .inet = if (bin) try network.cidr.decodeBinary(bytes) else try network.cidr.decodeText(bytes) },
        oid.macaddr => .{ .macaddr = if (bin) try network.macaddr.decodeBinary(bytes) else try network.macaddr.decodeText(bytes) },
        oid.macaddr8 => .{ .macaddr8 = if (bin) try network.macaddr8.decodeBinary(bytes) else try network.macaddr8.decodeText(bytes) },
        oid.point => .{ .point = if (bin) try geometric.point.decodeBinary(bytes) else try geometric.point.decodeText(bytes) },
        oid.line => .{ .line = if (bin) try geometric.line.decodeBinary(bytes) else try geometric.line.decodeText(bytes) },
        oid.lseg => .{ .lseg = if (bin) try geometric.lseg.decodeBinary(bytes) else try geometric.lseg.decodeText(bytes) },
        oid.box => .{ .box = if (bin) try geometric.box.decodeBinary(bytes) else try geometric.box.decodeText(bytes) },
        oid.path => .{ .path = if (bin) try geometric.path.decodeBinary(gpa, bytes) else try geometric.path.decodeText(gpa, bytes) },
        oid.polygon => .{ .polygon = if (bin) try geometric.polygon.decodeBinary(gpa, bytes) else try geometric.polygon.decodeText(gpa, bytes) },
        oid.circle => .{ .circle = if (bin) try geometric.circle.decodeBinary(bytes) else try geometric.circle.decodeText(bytes) },
        oid.tsvector => .{ .tsvector = if (bin) try textsearch.tsvector.decodeBinary(gpa, bytes) else try textsearch.tsvector.decodeText(gpa, bytes) },
        oid.tsquery => .{ .tsquery = if (bin) try textsearch.tsquery.decodeBinary(gpa, bytes) else try textsearch.tsquery.decodeText(gpa, bytes) },
        oid.date => .{ .date = if (bin) try time.date.decodeBinary(bytes) else try time.date.decodeText(bytes) },
        oid.time => .{ .time = if (bin) try time.time.decodeBinary(bytes) else try time.time.decodeText(bytes) },
        oid.timetz => .{ .timetz = if (bin) try time.timetz.decodeBinary(bytes) else try time.timetz.decodeText(bytes) },
        oid.timestamp => .{ .timestamp = if (bin) try time.timestamp.decodeBinary(bytes) else try time.timestamp.decodeText(bytes) },
        oid.timestamptz => .{ .timestamptz = if (bin) try time.timestamptz.decodeBinary(bytes) else try time.timestamptz.decodeText(bytes) },
        oid.interval => .{ .interval = if (bin) try time.interval.decodeBinary(bytes) else try time.interval.decodeText(bytes) },
        else => decodeContainer(gpa, reg, type_oid, bin, bytes),
    };
}

/// The binary form the server sends for `v`.
pub fn encodeBinary(w: *Writer, v: Value) Writer.Error!void {
    switch (v) {
        .bool => |x| try scalar.bool_.encodeBinary(w, x),
        .int2 => |x| try scalar.int2.encodeBinary(w, x),
        .int4 => |x| try scalar.int4.encodeBinary(w, x),
        .int8 => |x| try scalar.int8.encodeBinary(w, x),
        .oid => |x| try scalar.oid.encodeBinary(w, x),
        .oid8 => |x| try scalar.oid8.encodeBinary(w, x),
        .float4 => |x| try scalar.float4.encodeBinary(w, x),
        .float8 => |x| try scalar.float8.encodeBinary(w, x),
        .text, .bytea => |x| try w.writeAll(x),
        .char => |x| try scalar.char.encodeBinary(w, x),
        .uuid => |x| try scalar.uuid.encodeBinary(w, x),
        .numeric => |x| try numeric.numeric.encodeBinary(w, x),
        .money => |x| try numeric.money.encodeBinary(w, x),
        .bits => |x| try scalar.bits.encodeBinary(w, x),
        .jsonb, .jsonpath => |x| try scalar.versioned_text.encodeBinary(w, x),
        .pg_lsn => |x| try scalar.pg_lsn.encodeBinary(w, x),
        .tid => |x| try scalar.tid.encodeBinary(w, x),
        .inet => |x| try network.encodeBinary(w, x),
        .macaddr => |x| try network.macaddr.encodeBinary(w, x),
        .macaddr8 => |x| try network.macaddr8.encodeBinary(w, x),
        .point => |x| try geometric.point.encodeBinary(w, x),
        .line => |x| try geometric.line.encodeBinary(w, x),
        .lseg => |x| try geometric.lseg.encodeBinary(w, x),
        .box => |x| try geometric.box.encodeBinary(w, x),
        .path => |x| try geometric.path.encodeBinary(w, x),
        .polygon => |x| try geometric.polygon.encodeBinary(w, x),
        .circle => |x| try geometric.circle.encodeBinary(w, x),
        .date => |x| try time.date.encodeBinary(w, x),
        .time => |x| try time.time.encodeBinary(w, x),
        .timetz => |x| try time.timetz.encodeBinary(w, x),
        .timestamp => |x| try time.timestamp.encodeBinary(w, x),
        .timestamptz => |x| try time.timestamptz.encodeBinary(w, x),
        .interval => |x| try time.interval.encodeBinary(w, x),
        .array => |x| try container.encodeArrayBinary(w, x),
        .range => |x| try container.encodeRangeBinary(w, x),
        .multirange => |x| try container.encodeMultirangeBinary(w, x),
        .record => |x| try container.encodeRecordBinary(w, x),
        .int2vector => |x| try system.int2vector.encodeBinary(w, x),
        .oidvector => |x| try system.oidvector.encodeBinary(w, x),
        .snapshot => |x| try system.snapshot.encodeBinary(w, x),
        .tsvector => |x| try textsearch.tsvector.encodeBinary(w, x),
        .tsquery => |x| try textsearch.tsquery.encodeBinary(w, x),
        .hstore => |x| try extension.hstore.encodeBinary(w, x),
        .cube => |x| try extension.cube.encodeBinary(w, x),
        .ltree, .lquery, .ltxtquery => |x| try extension.ltree.encodeBinary(w, x),
    }
}

/// The server's text output for `v`.
pub fn formatText(w: *Writer, v: Value) Writer.Error!void {
    switch (v) {
        .bool => |x| try scalar.bool_.formatText(w, x),
        .int2 => |x| try scalar.int2.formatText(w, x),
        .int4 => |x| try scalar.int4.formatText(w, x),
        .int8 => |x| try scalar.int8.formatText(w, x),
        .oid => |x| try scalar.oid.formatText(w, x),
        .oid8 => |x| try scalar.oid8.formatText(w, x),
        .float4 => |x| try scalar.float4.formatText(w, x),
        .float8 => |x| try scalar.float8.formatText(w, x),
        .text => |x| try w.writeAll(x),
        .char => |x| try scalar.char.formatText(w, x),
        .bytea => |x| try scalar.bytea.formatText(w, x),
        .uuid => |x| try scalar.uuid.formatText(w, x),
        .numeric => |x| try numeric.numeric.formatText(w, x),
        .money => |x| try numeric.money.formatText(w, x),
        .bits => |x| try scalar.bits.formatText(w, x),
        .jsonb, .jsonpath => |x| try w.writeAll(x),
        .pg_lsn => |x| try scalar.pg_lsn.formatText(w, x),
        .tid => |x| try scalar.tid.formatText(w, x),
        .inet => |x| try network.formatText(w, x),
        .macaddr => |x| try network.macaddr.formatText(w, x),
        .macaddr8 => |x| try network.macaddr8.formatText(w, x),
        .point => |x| try geometric.point.formatText(w, x),
        .line => |x| try geometric.line.formatText(w, x),
        .lseg => |x| try geometric.lseg.formatText(w, x),
        .box => |x| try geometric.box.formatText(w, x),
        .path => |x| try geometric.path.formatText(w, x),
        .polygon => |x| try geometric.polygon.formatText(w, x),
        .circle => |x| try geometric.circle.formatText(w, x),
        .date => |x| try time.date.formatText(w, x),
        .time => |x| try time.time.formatText(w, x),
        .timetz => |x| try time.timetz.formatText(w, x),
        .timestamp => |x| try time.timestamp.formatText(w, x),
        .timestamptz => |x| try time.timestamptz.formatText(w, x),
        .interval => |x| try time.interval.formatText(w, x),
        .array => |x| try container.formatArrayText(w, x),
        .range => |x| try container.formatRangeText(w, x),
        .multirange => |x| try container.formatMultirangeText(w, x),
        .record => |x| try container.formatRecordText(w, x),
        .int2vector => |x| try system.int2vector.formatText(w, x),
        .oidvector => |x| try system.oidvector.formatText(w, x),
        .snapshot => |x| try system.snapshot.formatText(w, x),
        .tsvector => |x| try textsearch.tsvector.formatText(w, x),
        .tsquery => |x| try textsearch.tsquery.formatText(w, x),
        .hstore => |x| try extension.hstore.formatText(w, x),
        .cube => |x| try extension.cube.formatText(w, x),
        .ltree, .lquery, .ltxtquery => |x| try w.writeAll(x),
    }
}

/// The catalog entry of a built-in type, or null.
pub fn lookup(type_oid: u32) ?*const catalog.Type {
    var lo: usize = 0;
    var hi: usize = catalog.types.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const t = &catalog.types[mid];
        if (t.oid == type_oid) return t;
        if (t.oid < type_oid) lo = mid + 1 else hi = mid;
    }
    return null;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "lookup: the catalog is sorted by OID and complete for the pinned server" {
    for (catalog.types[1..], 0..) |t, i| try testing.expect(catalog.types[i].oid < t.oid);
    try testing.expectEqualStrings("int4", lookup(23).?.name);
    try testing.expectEqual(@as(u32, 1007), lookup(oid.int4).?.array);
    try testing.expectEqual(@as(?*const catalog.Type, null), lookup(16384));
    try testing.expectEqual(oid.int4, lookup(oid.int4range).?.sub);
}

test "decode: reg* types are an OID in binary, a name in text" {
    const a = testing.allocator;
    try testing.expectEqual(@as(u32, 1259), (try decode(a, oid.regclass, .binary, &.{ 0, 0, 4, 0xeb })).oid);
    try testing.expectEqualStrings("pg_class", (try decode(a, oid.regclass, .text, "pg_class")).text);
    try testing.expectError(error.UnsupportedType, decode(a, oid.aclitem, .binary, ""));
}

test "supports: agrees with decode over the whole catalog" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    for (catalog.types) |t| {
        const r = decode(arena.allocator(), t.oid, .binary, "");
        const unsupported = if (r) |_| false else |e| e == error.UnsupportedType;
        try testing.expectEqual(!supports(t.oid), unsupported);
    }
    try testing.expect(supports(oid._int4) and supports(oid.int4range) and supports(oid.nummultirange) and supports(oid._tstzrange));
    try testing.expect(supports(oid.int2vector) and supports(oid.pg_snapshot) and supports(oid.anyarray));
    try testing.expect(supports(oid.tsvector) and supports(oid._tsquery) and !supports(oid.aclitem) and !supports(oid._aclitem) and supports(oid.money));
}

test "decode: text reads for every catalog type; binary only where supported" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    for (catalog.types) |t| {
        // Not UnsupportedType: the text passes through when there is no codec.
        if (decode(arena.allocator(), t.oid, .text, "x")) |_| {} else |e| try testing.expect(e != error.UnsupportedType);
    }
    try testing.expectEqualStrings("=r/10", (try decode(arena.allocator(), oid.aclitem, .text, "=r/10")).text);
    const tv = try decode(arena.allocator(), oid._aclitem, .text, "{=r/10,=w/10}");
    try testing.expectEqualStrings("=w/10", tv.array.items[1].?.text);
    try testing.expectError(error.UnsupportedType, decode(arena.allocator(), oid.aclitem, .binary, "\x00\x00\x00\x00"));
    try testing.expectEqualStrings("(1,x)", (try decode(arena.allocator(), 99999, .text, "(1,x)")).text);
}

/// An anonymous row (binary) holding one anonymous row, `levels` deep.
fn nestedRecord(gpa: Allocator, levels: usize) ![]u8 {
    var cur: []u8 = try gpa.dupe(u8, "\x00\x00\x00\x00");
    for (0..levels) |_| {
        const next = try gpa.alloc(u8, 12 + cur.len);
        std.mem.writeInt(i32, next[0..4], 1, .big);
        std.mem.writeInt(u32, next[4..8], oid.record, .big);
        std.mem.writeInt(i32, next[8..12], @intCast(cur.len), .big);
        @memcpy(next[12..], cur);
        cur = next;
    }
    return cur;
}

test "decode: nesting deeper than max_depth is refused, not followed" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // The outermost row is level 1; the empty innermost one level `levels + 1`.
    const ok = try decode(a, oid.record, .binary, try nestedRecord(a, max_depth - 1));
    // Encoding and formatting a deep value is linear in its size (a
    // container's length from its parts, not by encoding them twice).
    var aw: Writer.Allocating = .init(a);
    try encodeBinary(&aw.writer, ok);
    try testing.expectEqualSlices(u8, try nestedRecord(a, max_depth - 1), aw.written());
    try testing.expectEqual(aw.written().len, container.binaryLen(ok));
    // A row's text doubles the quotes of the row inside it, per level (the
    // server's form): 2^depth bytes, so the text is formatted shallower.
    var tw: Writer.Allocating = .init(a);
    try formatText(&tw.writer, try decode(a, oid.record, .binary, try nestedRecord(a, 12)));
    try testing.expect(tw.written().len > 1 << 12);
    try testing.expectError(error.NestingTooDeep, decode(a, oid.record, .binary, try nestedRecord(a, max_depth)));
    try testing.expectError(error.NestingTooDeep, decode(a, oid.record, .binary, try nestedRecord(a, 1_000)));
    // The counter is back at zero after an error.
    try testing.expectEqual(@as(u8, 0), depth);
    _ = try decode(a, oid.record, .binary, try nestedRecord(a, max_depth - 1));
}
