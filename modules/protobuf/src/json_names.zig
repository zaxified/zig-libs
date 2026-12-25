// SPDX-License-Identifier: MIT

//! What the JSON mapping derives from a message or enum type at compile time:
//! which form it has, the names of its fields and values, the checks on them.
//! Used by `json_encode.zig` and `json_decode.zig`; not part of the API.

const std = @import("std");
const schema = @import("schema.zig");
const wkt = @import("wkt.zig");
const text = @import("json_text.zig");

/// The messages whose JSON form is not an object of their fields.
pub const Form = enum { fields, any, timestamp, duration, field_mask, @"struct", value, list_value, wrapper };

pub fn formOf(comptime T: type) Form {
    return switch (T) {
        wkt.Any => .any,
        wkt.Timestamp => .timestamp,
        wkt.Duration => .duration,
        wkt.FieldMask => .field_mask,
        wkt.Struct => .@"struct",
        wkt.Value => .value,
        wkt.ListValue => .list_value,
        wkt.DoubleValue,
        wkt.FloatValue,
        wkt.Int64Value,
        wkt.UInt64Value,
        wkt.Int32Value,
        wkt.UInt32Value,
        wkt.BoolValue,
        wkt.StringValue,
        wkt.BytesValue,
        => .wrapper,
        else => .fields,
    };
}

/// The two types for which JSON `null` is a value and not "leave it unset".
pub fn nullIsValue(comptime E: type) bool {
    return E == wkt.Value or E == wkt.NullValue;
}

/// The names of the fields of `T`. Built, and checked, only for a message that
/// is really used with JSON.
pub fn Names(comptime T: type) type {
    return struct {
        /// JSON names, parallel to `schema.infos(T)`.
        pub const list: [schema.infos(T).len][]const u8 = blk: {
            @setEvalBranchQuota(4_000_000);
            const infos = schema.infos(T);
            var out: [infos.len][]const u8 = undefined;
            for (infos, &out) |info, *name| {
                name.* = info.json_name orelse text.lowerCamel(info.name);
                const where = "protobuf: " ++ @typeName(T) ++ "." ++ info.name;
                if (name.len == 0) @compileError(where ++ ": the JSON name is empty; set `json_name`");
                if (std.mem.findScalar(u8, name.*, 0) != null) @compileError(where ++ ": NUL in `json_name`");
                if (!std.unicode.utf8ValidateSlice(name.*)) @compileError(where ++ ": `json_name` is not UTF-8");
                if (name.*[0] == '[' and name.*[name.len - 1] == ']')
                    @compileError(where ++ ": `json_name` in brackets is the form of an extension");
            }
            for (out, 0..) |a, i| for (out[i + 1 ..], i + 1..) |b, j| {
                if (std.mem.eql(u8, a, b)) @compileError("protobuf: " ++ @typeName(T) ++ ": ." ++ infos[i].name ++
                    " and ." ++ infos[j].name ++ " have the same JSON name \"" ++ a ++ "\"; set `json_name` on one");
            };
            break :blk out;
        };

        /// JSON name or name of the `.proto` file to the index in `infos`. A
        /// JSON name wins over another field's `.proto` name.
        pub const map: std.StaticStringMap(u16) = blk: {
            @setEvalBranchQuota(8_000_000);
            const infos = schema.infos(T);
            var entries: [2 * infos.len]struct { []const u8, u16 } = undefined;
            var n: usize = 0;
            for (list, 0..) |name, i| {
                entries[n] = .{ name, i };
                n += 1;
            }
            next: for (infos, 0..) |info, i| {
                for (list) |name| if (std.mem.eql(u8, name, info.name)) continue :next;
                entries[n] = .{ info.name, i };
                n += 1;
            }
            const used = entries[0..n].*;
            break :blk .initComptime(used);
        };
    };
}

/// The names of the values of enum `E`: `pb_enum_names` when it declares them,
/// the Zig tags otherwise.
pub fn EnumNames(comptime E: type) type {
    return struct {
        const tags = @typeInfo(E).@"enum".field_names;
        const has_names = @hasDecl(E, "pb_enum_names");
        const Named = if (has_names) @TypeOf(E.pb_enum_names) else struct {};

        fn isList(comptime name: anytype) bool {
            return @typeInfo(@TypeOf(name)) == .@"struct";
        }

        fn aliases(comptime tag: []const u8) []const []const u8 {
            comptime {
                if (!has_names or !@hasField(Named, tag)) return &.{tag};
                const name = @field(E.pb_enum_names, tag);
                if (!isList(name)) return &.{name};
                if (name.len == 0) @compileError("protobuf: " ++ @typeName(E) ++ ".pb_enum_names: ." ++ tag ++ " has no name");
                var out: [name.len][]const u8 = undefined;
                for (0..name.len) |i| out[i] = name[i];
                const frozen = out;
                return &frozen;
            }
        }

        /// The names to write, parallel to the enum's tags.
        pub const written: [tags.len][]const u8 = blk: {
            @setEvalBranchQuota(1_000_000);
            var out: [tags.len][]const u8 = undefined;
            for (tags, &out) |tag, *name| name.* = aliases(tag)[0];
            break :blk out;
        };

        pub const map: std.StaticStringMap(E) = blk: {
            @setEvalBranchQuota(8_000_000);
            for (@typeInfo(Named).@"struct".field_names) |tag| if (!@hasField(E, tag))
                @compileError("protobuf: " ++ @typeName(E) ++ ".pb_enum_names: ." ++ tag ++ " is not a tag of the enum");
            var n: usize = 0;
            for (tags) |tag| n += aliases(tag).len;
            var entries: [n]struct { []const u8, E } = undefined;
            var i: usize = 0;
            for (tags) |tag| for (aliases(tag)) |name| {
                for (entries[0..i]) |other| if (std.mem.eql(u8, other[0], name))
                    @compileError("protobuf: " ++ @typeName(E) ++ " has two values named \"" ++ name ++ "\"");
                entries[i] = .{ name, @field(E, tag) };
                i += 1;
            };
            const frozen = entries;
            break :blk .initComptime(frozen);
        };
    };
}

/// The field of map entry `E` with number `number`: 1 the key, 2 the value.
pub fn entryField(comptime E: type, comptime number: u32) schema.Info {
    comptime {
        for (schema.infos(E)) |info| if (info.number == number) return info;
        unreachable;
    }
}
