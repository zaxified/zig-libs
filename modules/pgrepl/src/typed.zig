// SPDX-License-Identifier: MIT

//! Column values as typed values, through `pgtypes`. A tuple's values come
//! as the server sent them (`pgoutput.Value`); the column's type is in the
//! Relation message that came before (`RelationCache.Entry.columns`). This
//! puts the two together, as pglogrepl's examples do with pgtype.
//!
//!     const e = rels.get(ins.relation).?;
//!     var it = ins.new.values();
//!     var i: usize = 0;
//!     while (it.next()) |v| : (i += 1) {
//!         const id = try pgrepl.typed.scan(?i64, arena, null, e.columns[i].type_oid, v);
//!         …
//!     }

const std = @import("std");
const Allocator = std.mem.Allocator;
const pgtypes = @import("pgtypes");
const pgoutput = @import("pgoutput.zig");

/// A decoded column value.
pub const Decoded = union(enum) {
    null,
    /// A TOASTed value the change did not touch: not sent (the old value
    /// stands).
    unchanged_toast,
    value: pgtypes.Value,
};

/// Decodes `v`, a value of a column of type `type_oid`, with `pgtypes`
/// (user-defined types through `reg`; without one, their text form comes as
/// `.text` and their binary form is `UnsupportedType`). Slices borrow `v`'s
/// bytes or come from `gpa`: an arena per change is the intended use.
pub fn decode(gpa: Allocator, reg: ?*const pgtypes.Registry, type_oid: u32, v: pgoutput.Value) pgtypes.DecodeError!Decoded {
    return switch (v) {
        .null => .null,
        .unchanged_toast => .unchanged_toast,
        .text => |t| .{ .value = try decodeIn(gpa, reg, type_oid, .text, t) },
        .binary => |b| .{ .value = try decodeIn(gpa, reg, type_oid, .binary, b) },
    };
}

fn decodeIn(gpa: Allocator, reg: ?*const pgtypes.Registry, type_oid: u32, format: pgtypes.Format, bytes: []const u8) pgtypes.DecodeError!pgtypes.Value {
    return if (reg) |r| r.decode(gpa, type_oid, format, bytes) else pgtypes.decode(gpa, type_oid, format, bytes);
}

pub const ScanError = pgtypes.map.ScanError || error{
    /// The value was not sent (an unchanged TOAST value): keep the old one.
    UnchangedToast,
};

/// `decode`, then `pgtypes.as`: `F` optional takes NULL.
pub fn scan(comptime F: type, gpa: Allocator, reg: ?*const pgtypes.Registry, type_oid: u32, v: pgoutput.Value) ScanError!F {
    return switch (try decode(gpa, reg, type_oid, v)) {
        .null => pgtypes.as(F, gpa, reg, null),
        .unchanged_toast => error.UnchangedToast,
        .value => |x| pgtypes.as(F, gpa, reg, x),
    };
}

const testing = std.testing;
const oid = pgtypes.oid;

test "decode: text and binary forms by the column's type; NULL and unchanged TOAST as such" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqual(@as(i32, -7), (try decode(a, null, oid.int4, .{ .text = "-7" })).value.int4);
    try testing.expectEqual(@as(i64, 0x0102030405060708), (try decode(a, null, oid.int8, .{ .binary = "\x01\x02\x03\x04\x05\x06\x07\x08" })).value.int8);
    try testing.expect((try decode(a, null, oid.bool, .{ .text = "t" })).value.bool);
    try testing.expectEqualStrings("héllo", (try decode(a, null, oid.text, .{ .text = "héllo" })).value.text);
    try testing.expectEqual(Decoded.null, try decode(a, null, oid.int4, .null));
    try testing.expectEqual(Decoded.unchanged_toast, try decode(a, null, oid.text, .unchanged_toast));
    // The type's own checks: a value it would not have sent is refused.
    try testing.expect(std.meta.isError(decode(a, null, oid.int4, .{ .text = "x" })));
    try testing.expect(std.meta.isError(decode(a, null, oid.int4, .{ .binary = "\x00\x01" })));
}

test "scan: into Zig types; NULL into an optional only; unchanged TOAST is its own error" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqual(@as(i64, 42), try scan(i64, a, null, oid.int4, .{ .text = "42" }));
    try testing.expectEqual(@as(?i64, null), try scan(?i64, a, null, oid.int4, .null));
    try testing.expect(std.meta.isError(scan(i64, a, null, oid.int4, .null)));
    try testing.expectError(error.UnchangedToast, scan(?[]const u8, a, null, oid.text, .unchanged_toast));
    try testing.expectEqualStrings("abc", try scan([]const u8, a, null, oid.varchar, .{ .text = "abc" }));
    try testing.expectEqual(@as(f64, 1.5), try scan(f64, a, null, oid.float8, .{ .text = "1.5" }));
}

test "decode: a registry's types through it, built-in ones without it" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reg = pgtypes.Registry.init(testing.allocator);
    defer reg.deinit();
    const posint: u32 = 90001;
    try reg.add(.{ .oid = posint, .name = "posint", .kind = .{ .domain = oid.int4 } });
    try testing.expectEqual(@as(i32, 5), (try decode(a, &reg, posint, .{ .text = "5" })).value.int4);
    try testing.expectEqualStrings("5", (try decode(a, null, posint, .{ .text = "5" })).value.text);
    try testing.expectEqual(@as(i64, 5), try scan(i64, a, &reg, posint, .{ .text = "5" }));
}
