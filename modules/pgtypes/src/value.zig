// SPDX-License-Identifier: MIT

//! The dynamic layer: a `Value` of any type this module has a codec for,
//! chosen by the column's type OID at run time.

const std = @import("std");
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const scalar = @import("scalar.zig");
const catalog = @import("gen/types.zig");
const oid = catalog.oid;

pub const Format = @import("pg").wire.Format;

/// A decoded value. Slices borrow the decoded bytes, except where the text
/// form needs rewriting (bytea text): those come from the allocator given
/// to `decode`. An arena per row or per result is the intended use.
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
    /// text, varchar, bpchar, name, refcursor; a reg* type in text.
    text: []const u8,
    /// `"char"`.
    char: u8,
    bytea: []const u8,
    uuid: [16]u8,
};

pub const DecodeError = scalar.Error || Allocator.Error || error{
    /// No codec for this type OID (yet), or none in this format.
    UnsupportedType,
};

/// The reg* types: an OID in binary, an object's name in text (the number
/// when no object has it, `-` for 0), so a binary value cannot be formatted
/// as the server's text without the catalog.
pub fn isReg(t: u32) bool {
    return switch (t) {
        oid.regproc, oid.regprocedure, oid.regoper, oid.regoperator, oid.regclass, oid.regtype, oid.regconfig, oid.regdictionary, oid.regnamespace, oid.regrole, oid.regcollation, oid.regdatabase => true,
        else => false,
    };
}

/// Decodes one non-NULL value of type `type_oid` in `format`.
pub fn decode(gpa: Allocator, type_oid: u32, format: Format, bytes: []const u8) DecodeError!Value {
    const bin = format == .binary;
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
        oid.text, oid.varchar, oid.bpchar, oid.refcursor => .{ .text = bytes },
        oid.name => .{ .text = if (bin) try scalar.name.decodeBinary(bytes) else try scalar.name.decodeText(bytes) },
        oid.char => .{ .char = if (bin) try scalar.char.decodeBinary(bytes) else try scalar.char.decodeText(bytes) },
        oid.bytea => .{ .bytea = if (bin) try scalar.bytea.decodeBinary(bytes) else try scalar.bytea.decodeText(gpa, bytes) },
        oid.uuid => .{ .uuid = if (bin) try scalar.uuid.decodeBinary(bytes) else try scalar.uuid.decodeText(bytes) },
        else => error.UnsupportedType,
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
    try testing.expectError(error.UnsupportedType, decode(a, oid.tsvector, .binary, ""));
}
