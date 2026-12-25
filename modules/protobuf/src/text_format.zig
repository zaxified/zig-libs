// SPDX-License-Identifier: MIT

//! The Protocol Buffers **text format** ("textproto") of the messages this
//! module describes with `pb_fields`: `encode`/`encodeAlloc` write it, `decode`
//! reads it. The same field table as the wire codec and `json`, so a message
//! needs nothing more.
//!
//! ```zig
//! const text = @import("protobuf").text;
//!
//! var parsed = try text.decode(Config, gpa,
//!     \\# the listener
//!     \\name: "edge"
//!     \\listen { port: 8080 }
//!     \\tags: ["a", "b"]
//! , .{});
//! defer parsed.deinit();
//!
//! const out = try text.encodeAlloc(gpa, parsed.value, .{});
//! ```
//!
//! Fields are named as in the `.proto` file, which is how the Zig fields are
//! named; `json_name` plays no part. Enum values go by `pb_enum_names` or the
//! Zig tag. The well-known types are ordinary messages here, except `Any`,
//! whose expanded form `[type.googleapis.com/pkg.Type] { … }` needs the type in
//! `any_types`. A message may declare the names its `.proto` file reserves,
//! `pub const pb_reserved_names = .{"old_field"};`: the reader skips them.
//!
//! The output is stable: no random spaces (protobuf-go adds them on purpose),
//! fields by number as the C++ printer writes them, map entries and repeated
//! values in slice order. SPEC.md § "Text format" has the rules, the limits and
//! where this differs from the references.

const std = @import("std");
const schema = @import("schema.zig");
const wkt = @import("wkt.zig");
const encode_mod = @import("text_encode.zig");
const decode_mod = @import("text_decode.zig");

pub const EncodeOptions = encode_mod.Options;
pub const EncodeError = encode_mod.Error;
pub const encode = encode_mod.encode;
pub const encodeAlloc = encode_mod.encodeAlloc;

pub const DecodeOptions = decode_mod.Options;
pub const DecodeError = decode_mod.Error;
pub const Diagnostics = decode_mod.Diagnostics;
pub const decode = decode_mod.decode;

/// One type a `google.protobuf.Any` may hold in its expanded form: the
/// message's full name and how to read and write it. Build the list for
/// `any_types` with `of`.
///
/// ```zig
/// const types = [_]text.AnyType{ .of("acme.Order", Order) } ++ text.wkt_any_types;
/// ```
pub const AnyType = struct {
    /// What follows the last `/` of the type URL.
    full_name: []const u8,
    /// Set by `of`.
    writeFn: *const fn (out: *encode_mod.Out, any: *const wkt.Any, depth: u8, braced: bool) encode_mod.WriteError!bool,
    /// Set by `of`.
    readFn: *const fn (in: *decode_mod.In, close: u8, depth: u8) decode_mod.Error![]const u8,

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
