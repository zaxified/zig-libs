// SPDX-License-Identifier: MIT

//! The canonical proto3 JSON mapping (ProtoJSON) of the messages this module
//! describes with `pb_fields`: `encode`/`encodeAlloc` write it, `decode` reads
//! it. The JSON is specialised from the same field table as the wire codec, so
//! a message needs nothing more than its `pb_fields`; two optional declarations
//! say what a Zig name cannot:
//!
//! ```zig
//! const Color = enum(i32) {
//!     unspecified = 0,
//!     red = 1,
//!     _,
//!     /// The names of the `.proto` file. A list: the first is written, all are
//!     /// read (`allow_alias`). A tag that is not listed is its own name.
//!     pub const pb_enum_names = .{
//!         .unspecified = "COLOR_UNSPECIFIED",
//!         .red = .{ "COLOR_RED", "COLOR_CRIMSON" },
//!     };
//! };
//!
//! const Car = struct {
//!     color: Color = .unspecified,
//!     top_speed: i32 = 0, // "topSpeed" in JSON; "top_speed" is read too
//!     id: i64 = 0,
//!     pub const pb_fields = .{
//!         .color = Field{ .number = 1, .kind = .@"enum" },
//!         .top_speed = Field{ .number = 2, .kind = .int32 },
//!         .id = Field{ .number = 3, .kind = .int64, .json_name = "ID" },
//!     };
//! };
//!
//! const text = try json.encodeAlloc(gpa, Car{ .color = .red, .id = 7 }, .{});
//! // {"color":"COLOR_RED","ID":"7"}
//! ```
//!
//! The types of `wkt` have the special forms the specification gives them,
//! recognised by identity. `Any` needs the types it may hold in `any_types`.
//! SPEC.md § "JSON mapping" has the rules, the limits and every point where
//! this differs from the reference.

const std = @import("std");
const schema = @import("schema.zig");
const wkt = @import("wkt.zig");
const names = @import("json_names.zig");
const encode_mod = @import("json_encode.zig");
const decode_mod = @import("json_decode.zig");

pub const EncodeOptions = encode_mod.Options;
pub const EncodeError = encode_mod.Error;
pub const encode = encode_mod.encode;
pub const encodeAlloc = encode_mod.encodeAlloc;

pub const DecodeOptions = decode_mod.Options;
pub const DecodeError = decode_mod.Error;
pub const Diagnostics = decode_mod.Diagnostics;
pub const decode = decode_mod.decode;

/// One type a `google.protobuf.Any` may hold in JSON: the message's full name
/// and how to read and write it. Build the list for `any_types` with `of`; an
/// `Any` of a type that is not in the list is `UnresolvedAny`.
///
/// ```zig
/// const types = [_]json.AnyType{ .of("acme.Order", Order) } ++ json.wkt_any_types;
/// ```
pub const AnyType = struct {
    /// What follows the last `/` of the type URL.
    full_name: []const u8,
    /// Set by `of`.
    writeFn: *const fn (out: *encode_mod.Out, any: *const wkt.Any, depth: u8) encode_mod.WriteError!void,
    /// Set by `of`.
    readFn: *const fn (in: *decode_mod.In, depth: u8) decode_mod.Error![]const u8,

    pub fn of(comptime full_name: []const u8, comptime T: type) AnyType {
        if (comptime !schema.isMessage(T)) @compileError("protobuf: " ++ @typeName(T) ++ " is not a message (no `pub const pb_fields`)");
        return .{ .full_name = full_name, .writeFn = encode_mod.anyWriter(T), .readFn = decode_mod.anyReader(T) };
    }

    pub fn find(list: []const AnyType, full_name: []const u8) ?*const AnyType {
        for (list) |*t| if (std.mem.eql(u8, t.full_name, full_name)) return t;
        return null;
    }
};

/// The well-known types, for `any_types`.
pub const wkt_any_types = [_]AnyType{
    .of("google.protobuf.Any", wkt.Any),
    .of("google.protobuf.Timestamp", wkt.Timestamp),
    .of("google.protobuf.Duration", wkt.Duration),
    .of("google.protobuf.FieldMask", wkt.FieldMask),
    .of("google.protobuf.Empty", wkt.Empty),
    .of("google.protobuf.Struct", wkt.Struct),
    .of("google.protobuf.Value", wkt.Value),
    .of("google.protobuf.ListValue", wkt.ListValue),
    .of("google.protobuf.DoubleValue", wkt.DoubleValue),
    .of("google.protobuf.FloatValue", wkt.FloatValue),
    .of("google.protobuf.Int64Value", wkt.Int64Value),
    .of("google.protobuf.UInt64Value", wkt.UInt64Value),
    .of("google.protobuf.Int32Value", wkt.Int32Value),
    .of("google.protobuf.UInt32Value", wkt.UInt32Value),
    .of("google.protobuf.BoolValue", wkt.BoolValue),
    .of("google.protobuf.StringValue", wkt.StringValue),
    .of("google.protobuf.BytesValue", wkt.BytesValue),
};

/// The JSON name of the field `field` of message `T` (a oneof member by its own
/// name): for building a path or a query against the JSON form.
pub fn fieldName(comptime T: type, comptime field: []const u8) []const u8 {
    return comptime for (schema.infos(T), names.Names(T).list) |info, json_name| {
        if (std.mem.eql(u8, info.name, field)) break json_name;
    } else @compileError("protobuf: " ++ @typeName(T) ++ " has no field " ++ field);
}
