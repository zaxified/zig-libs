// SPDX-License-Identifier: MIT

//! Small helpers over `std.json.Value`: reading members of untrusted objects
//! and building objects from struct literals.

const std = @import("std");
const matrix_json = @import("matrix-json");

const Allocator = std.mem.Allocator;
pub const Value = std.json.Value;

/// Member `name` of `v` if `v` is an object that has it.
pub fn get(v: Value, name: []const u8) ?Value {
    return if (v == .object) v.object.get(name) else null;
}

pub fn string(v: Value, name: []const u8) ?[]const u8 {
    const m = get(v, name) orelse return null;
    return if (m == .string) m.string else null;
}

pub fn object(v: Value, name: []const u8) ?Value {
    const m = get(v, name) orelse return null;
    return if (m == .object) m else null;
}

pub fn integer(v: Value, name: []const u8) ?i64 {
    const m = get(v, name) orelse return null;
    return if (m == .integer) m.integer else null;
}

/// True if the array member `name` contains the string `item`.
pub fn lists(v: Value, name: []const u8, item: []const u8) bool {
    const m = get(v, name) orelse return false;
    if (m != .array) return false;
    for (m.array.items) |e| if (e == .string and std.mem.eql(u8, e.string, item)) return true;
    return false;
}

/// A 32-byte public key in base64, padded or not.
pub fn key(v: Value, name: []const u8) ?[32]u8 {
    return matrix_json.signing.decodeBase64(32, string(v, name) orelse return null);
}

/// An object with the fields of `fields`, in their order; a null field is left
/// out. Strings are not copied.
pub fn build(arena: Allocator, fields: anytype) Allocator.Error!Value {
    var map: std.json.ObjectMap = .empty;
    const names = @typeInfo(@TypeOf(fields)).@"struct".field_names;
    try map.ensureTotalCapacity(arena, names.len);
    inline for (names) |name| {
        if (try toValue(arena, @field(fields, name))) |v| map.putAssumeCapacity(name, v);
    }
    return .{ .object = map };
}

fn toValue(arena: Allocator, x: anytype) Allocator.Error!?Value {
    const T = @TypeOf(x);
    if (T == Value) return x;
    return switch (@typeInfo(T)) {
        .optional => if (x) |y| try toValue(arena, y) else null,
        .bool => .{ .bool = x },
        .int, .comptime_int => .{ .integer = @intCast(x) },
        .@"struct" => try build(arena, x),
        else => .{ .string = x },
    };
}

/// `bytes` as unpadded base64, allocated. For public values.
pub fn base64(arena: Allocator, comptime n: usize, bytes: *const [n]u8) Allocator.Error![]u8 {
    return arena.dupe(u8, &matrix_json.signing.encodeBase64(n, bytes));
}

pub fn base64Slice(arena: Allocator, bytes: []const u8) Allocator.Error![]const u8 {
    const encoder = std.base64.standard_no_pad.Encoder;
    return encoder.encode(try arena.alloc(u8, encoder.calcSize(bytes.len)), bytes);
}

pub fn strings(arena: Allocator, list: []const []const u8) Allocator.Error!Value {
    var out: std.json.Array = try .initCapacity(arena, list.len);
    for (list) |s| out.appendAssumeCapacity(.{ .string = s });
    return .{ .array = out };
}

pub fn emptyObject() Value {
    return .{ .object = .empty };
}

/// Put `value` under `outer[a][b]`, making `outer[a]` when it is missing.
pub fn putNested(arena: Allocator, outer: *std.json.ObjectMap, a: []const u8, b: []const u8, value: Value) Allocator.Error!void {
    const entry = try outer.getOrPut(arena, a);
    if (!entry.found_existing) entry.value_ptr.* = emptyObject();
    try entry.value_ptr.object.put(arena, b, value);
}

/// A copy of `v` that shares nothing with it.
pub fn clone(arena: Allocator, v: Value) Allocator.Error!Value {
    return switch (v) {
        .null, .bool, .integer, .float => v,
        .number_string => |s| .{ .number_string = try arena.dupe(u8, s) },
        .string => |s| .{ .string = try arena.dupe(u8, s) },
        .array => |a| blk: {
            var out: std.json.Array = try .initCapacity(arena, a.items.len);
            for (a.items) |e| out.appendAssumeCapacity(try clone(arena, e));
            break :blk .{ .array = out };
        },
        .object => |o| blk: {
            var out: std.json.ObjectMap = .empty;
            try out.ensureTotalCapacity(arena, o.count());
            for (o.keys(), o.values()) |k, e| out.putAssumeCapacity(try arena.dupe(u8, k), try clone(arena, e));
            break :blk .{ .object = out };
        },
    };
}

/// Plain JSON text of `v` (not canonical: numbers as they are).
pub fn text(arena: Allocator, v: Value) Allocator.Error![]u8 {
    return std.json.Stringify.valueAlloc(arena, v, .{});
}
