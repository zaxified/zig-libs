// SPDX-License-Identifier: MIT

//! Tests of the JSON mapping: every field kind and well-known type both ways,
//! the options, what is refused and with which error, the bounds.

const std = @import("std");
const protobuf = @import("root.zig");
const json = protobuf.json;
const wkt = protobuf.wkt;
const Field = protobuf.Field;

const gpa = std.testing.allocator;

pub const Color = enum(i32) {
    unspecified = 0,
    red = 1,
    dark_blue = -5,
    _,
    pub const pb_enum_names = .{
        .unspecified = "COLOR_UNSPECIFIED",
        .red = .{ "COLOR_RED", "COLOR_CRIMSON" },
    };
};

/// Exhaustive, and with no names of its own.
pub const Side = enum(i32) { left = 0, right = 1 };

pub const Scalars = struct {
    f_int32: i32 = 0,
    f_int64: i64 = 0,
    f_uint32: u32 = 0,
    f_uint64: u64 = 0,
    f_sint32: i32 = 0,
    f_sint64: i64 = 0,
    f_fixed32: u32 = 0,
    f_fixed64: u64 = 0,
    f_sfixed32: i32 = 0,
    f_sfixed64: i64 = 0,
    f_float: f32 = 0,
    f_double: f64 = 0,
    f_bool: bool = false,
    f_string: []const u8 = "",
    f_bytes: []const u8 = "",
    f_enum: Color = .unspecified,
    f_side: Side = .left,

    pub const pb_fields = .{
        .f_int32 = Field{ .number = 1, .kind = .int32 },
        .f_int64 = Field{ .number = 2, .kind = .int64 },
        .f_uint32 = Field{ .number = 3, .kind = .uint32 },
        .f_uint64 = Field{ .number = 4, .kind = .uint64 },
        .f_sint32 = Field{ .number = 5, .kind = .sint32 },
        .f_sint64 = Field{ .number = 6, .kind = .sint64 },
        .f_fixed32 = Field{ .number = 7, .kind = .fixed32 },
        .f_fixed64 = Field{ .number = 8, .kind = .fixed64 },
        .f_sfixed32 = Field{ .number = 9, .kind = .sfixed32 },
        .f_sfixed64 = Field{ .number = 10, .kind = .sfixed64 },
        .f_float = Field{ .number = 11, .kind = .float },
        .f_double = Field{ .number = 12, .kind = .double },
        .f_bool = Field{ .number = 13, .kind = .bool },
        .f_string = Field{ .number = 14, .kind = .string },
        .f_bytes = Field{ .number = 15, .kind = .bytes },
        .f_enum = Field{ .number = 16, .kind = .@"enum" },
        .f_side = Field{ .number = 17, .kind = .@"enum" },
    };
};

pub const Choice = union(enum) {
    number_member: i32,
    text_member: []const u8,
    color_member: Color,
    null_member: wkt.NullValue,
    leaf_member: Leaf,
    pub const pb_fields = .{
        .number_member = Field{ .number = 20, .kind = .int32 },
        .text_member = Field{ .number = 21, .kind = .string, .json_name = "txt" },
        .color_member = Field{ .number = 22, .kind = .@"enum" },
        .null_member = Field{ .number = 23, .kind = .@"enum" },
        .leaf_member = Field{ .number = 24, .kind = .message },
    };
};

pub const Leaf = struct {
    n: i32 = 0,
    pub const pb_fields = .{ .n = Field{ .number = 1, .kind = .int32 } };
};

pub const Tree = struct {
    name: []const u8 = "",
    maybe: ?i32 = null,
    maybe_text: ?[]const u8 = null,
    left: ?*const Tree = null,
    leaf: ?Leaf = null,
    choice: ?Choice = null,
    numbers: []const i64 = &.{},
    words: []const []const u8 = &.{},
    colors: []const Color = &.{},
    leaves: []const Leaf = &.{},
    by_name: []const protobuf.MapEntry(.string, []const u8, .message, Leaf) = &.{},
    by_id: []const protobuf.MapEntry(.int32, i32, .@"enum", Color) = &.{},
    by_big: []const protobuf.MapEntry(.uint64, u64, .double, f64) = &.{},
    by_flag: []const protobuf.MapEntry(.bool, bool, .string, []const u8) = &.{},

    pub const pb_fields = .{
        .name = Field{ .number = 1, .kind = .string },
        .maybe = Field{ .number = 2, .kind = .int32 },
        .maybe_text = Field{ .number = 3, .kind = .string },
        .left = Field{ .number = 4, .kind = .message },
        .leaf = Field{ .number = 5, .kind = .message },
        .choice = protobuf.oneof,
        .numbers = Field{ .number = 6, .kind = .int64 },
        .words = Field{ .number = 7, .kind = .string },
        .colors = Field{ .number = 8, .kind = .@"enum" },
        .leaves = Field{ .number = 9, .kind = .message },
        .by_name = Field{ .number = 10, .kind = .message },
        .by_id = Field{ .number = 11, .kind = .message },
        .by_big = Field{ .number = 12, .kind = .message },
        .by_flag = Field{ .number = 13, .kind = .message },
    };
};

pub const Known = struct {
    at: ?wkt.Timestamp = null,
    span: ?wkt.Duration = null,
    mask: ?wkt.FieldMask = null,
    empty: ?wkt.Empty = null,
    object: ?wkt.Struct = null,
    value: ?wkt.Value = null,
    items: ?wkt.ListValue = null,
    any: ?wkt.Any = null,
    f64_box: ?wkt.DoubleValue = null,
    f32_box: ?wkt.FloatValue = null,
    i64_box: ?wkt.Int64Value = null,
    u64_box: ?wkt.UInt64Value = null,
    i32_box: ?wkt.Int32Value = null,
    u32_box: ?wkt.UInt32Value = null,
    bool_box: ?wkt.BoolValue = null,
    string_box: ?wkt.StringValue = null,
    bytes_box: ?wkt.BytesValue = null,
    nothing: wkt.NullValue = .null_value,
    maybe_nothing: ?wkt.NullValue = null,
    values: []const wkt.Value = &.{},
    times: []const wkt.Timestamp = &.{},

    pub const pb_fields = .{
        .at = Field{ .number = 1, .kind = .message },
        .span = Field{ .number = 2, .kind = .message },
        .mask = Field{ .number = 3, .kind = .message },
        .empty = Field{ .number = 4, .kind = .message },
        .object = Field{ .number = 5, .kind = .message },
        .value = Field{ .number = 6, .kind = .message },
        .items = Field{ .number = 7, .kind = .message },
        .any = Field{ .number = 8, .kind = .message },
        .f64_box = Field{ .number = 9, .kind = .message },
        .f32_box = Field{ .number = 10, .kind = .message },
        .i64_box = Field{ .number = 11, .kind = .message },
        .u64_box = Field{ .number = 12, .kind = .message },
        .i32_box = Field{ .number = 13, .kind = .message },
        .u32_box = Field{ .number = 14, .kind = .message },
        .bool_box = Field{ .number = 15, .kind = .message },
        .string_box = Field{ .number = 16, .kind = .message },
        .bytes_box = Field{ .number = 17, .kind = .message },
        .nothing = Field{ .number = 18, .kind = .@"enum" },
        .maybe_nothing = Field{ .number = 19, .kind = .@"enum" },
        .values = Field{ .number = 20, .kind = .message },
        .times = Field{ .number = 21, .kind = .message },
    };
};

pub const any_types = [_]json.AnyType{ .of("t.Leaf", Leaf), .of("t.Tree", Tree) } ++ json.wkt_any_types;

// ── helpers ─────────────────────────────────────────────────────────────────

fn expectWrites(v: anytype, options: json.EncodeOptions, want: []const u8) !void {
    var o = options;
    o.any_types = &any_types;
    const got = try json.encodeAlloc(gpa, v, o);
    defer gpa.free(got);
    try std.testing.expectEqualStrings(want, got);
}

/// `text` reads as `want`; compared as wire bytes, which keep every bit.
fn expectReadsWith(want: anytype, text: []const u8, options: json.DecodeOptions) !void {
    var o = options;
    o.any_types = &any_types;
    var diag: json.Diagnostics = .{};
    o.diagnostics = &diag;
    const T = @TypeOf(want);
    var got = json.decode(T, gpa, text, o) catch |err| {
        std.debug.print("{t} at {d} in '{s}' ({s})\n", .{ err, diag.offset, diag.field, text });
        return err;
    };
    defer got.deinit();
    const want_wire = try protobuf.encodeAlloc(gpa, want, .{ .max_depth = 255 });
    defer gpa.free(want_wire);
    const got_wire = try protobuf.encodeAlloc(gpa, got.value, .{ .max_depth = 255 });
    defer gpa.free(got_wire);
    std.testing.expectEqualSlices(u8, want_wire, got_wire) catch |err| {
        std.debug.print("text: {s}\n", .{text});
        return err;
    };
}

fn expectReads(want: anytype, text: []const u8) !void {
    try expectReadsWith(want, text, .{});
}

fn both(v: anytype, text: []const u8) !void {
    try expectWrites(v, .{}, text);
    try expectReads(v, text);
}

fn refusedWith(comptime T: type, want: json.DecodeError, text: []const u8, options: json.DecodeOptions) !void {
    var o = options;
    o.any_types = &any_types;
    if (json.decode(T, gpa, text, o)) |ok| {
        var d = ok;
        d.deinit();
        std.debug.print("accepted: {s}\n", .{text});
        return error.TestUnexpectedResult;
    } else |err| if (err != want) {
        std.debug.print("{t}, not {t}: {s}\n", .{ err, want, text });
        return error.TestUnexpectedError;
    }
}

fn refused(comptime T: type, want: json.DecodeError, text: []const u8) !void {
    try refusedWith(T, want, text, .{});
}

/// `{"<field>":<value>}` is refused.
fn refusedField(comptime T: type, field: []const u8, want: json.DecodeError, values: []const []const u8) !void {
    for (values) |v| {
        const text = try gpa.print("{{\"{s}\":{s}}}", .{ field, v });
        defer gpa.free(text);
        try refused(T, want, text);
    }
}

fn expectReadsField(comptime T: type, comptime field: []const u8, want: @FieldType(T, field), values: []const []const u8) !void {
    for (values) |v| {
        const text = try gpa.print("{{\"{s}\":{s}}}", .{ json.fieldName(T, field), v });
        defer gpa.free(text);
        var m: T = .{};
        @field(m, field) = want;
        try expectReads(m, text);
    }
}

// ── field kinds ─────────────────────────────────────────────────────────────

test "json: every scalar kind both ways" {
    try both(Scalars{}, "{}");
    try both(Scalars{
        .f_int32 = -2147483648,
        .f_int64 = std.math.minInt(i64),
        .f_uint32 = 4294967295,
        .f_uint64 = std.math.maxInt(u64),
        .f_sint32 = 2147483647,
        .f_sint64 = std.math.maxInt(i64),
        .f_fixed32 = 7,
        .f_fixed64 = 9007199254740993,
        .f_sfixed32 = -7,
        .f_sfixed64 = -9007199254740993,
        .f_float = 1.5,
        .f_double = -0.1,
        .f_bool = true,
        .f_string = "a\"\\/\n\x01\x7f\u{e9}\u{1f600}",
        .f_bytes = "\x00\xff\xfe\xfb",
        .f_enum = .red,
        .f_side = .right,
    },
        \\{"fInt32":-2147483648,"fInt64":"-9223372036854775808","fUint32":4294967295,"fUint64":"18446744073709551615",
    ++
        \\"fSint32":2147483647,"fSint64":"9223372036854775807","fFixed32":7,"fFixed64":"9007199254740993",
    ++
        \\"fSfixed32":-7,"fSfixed64":"-9007199254740993","fFloat":1.5,"fDouble":-0.1,"fBool":true,
    ++ "\"fString\":\"a\\\"\\\\/\\n\\u0001\x7f\u{e9}\u{1f600}\"," ++
        \\"fBytes":"AP/++w==","fEnum":"COLOR_RED","fSide":"right"}
    );
}

test "json: a parser takes integers in every spelling JSON has for them" {
    try expectReadsField(Scalars, "f_int32", 100000, &.{ "100000", "1e5", "1E+5", "100000.0", "1.0e5", "0.1e6", "10000000e-2", "\"100000\"", "\"1e5\"", " 100000 ", "1.00000e00005" });
    try expectReadsField(Scalars, "f_uint32", 0, &.{ "0", "-0", "0.0", "0e999999999999999999999", "-0.000e-99999999999999999999", "\"0\"", "\"-0\"" });
    // Past 2^53: exact, whether quoted or not.
    try expectReadsField(Scalars, "f_int64", 9007199254740993, &.{ "9007199254740993", "\"9007199254740993\"", "9007199254740993.000", "900719925474099.3e1" });
    try expectReadsField(Scalars, "f_uint64", std.math.maxInt(u64), &.{ "18446744073709551615", "1844674407370955161.5e1", "1844674407370955161500000e-5" });
    try expectReadsField(Scalars, "f_int64", std.math.minInt(i64), &.{ "-9223372036854775808", "\"-9223372036854775808\"" });
}

test "json: integers that do not fit, are not whole or not numbers" {
    try refusedField(Scalars, "fInt32", error.OutOfRange, &.{ "2147483648", "-2147483649", "1e10", "1e999999999999999999999", "\"2147483648\"" });
    try refusedField(Scalars, "fUint32", error.OutOfRange, &.{ "-1", "4294967296" });
    try refusedField(Scalars, "fInt64", error.OutOfRange, &.{ "9223372036854775808", "-9223372036854775809", "\"9223372036854775808\"" });
    try refusedField(Scalars, "fUint64", error.OutOfRange, &.{ "18446744073709551616", "100000000000000000000", "-1", "1e20" });
    try refusedField(Scalars, "fInt32", error.InvalidValue, &.{ "0.5", "1.5", "1e-1", "\"0.5\"", "\"\"", "\" 1\"", "\"1 \"", "\"+1\"", "\"01\"", "\"0x1\"", "\"1.\"", "\".1\"", "\"1e\"", "\"abc\"", "\"-\"", "\"NaN\"", "1e-999999999999999999999" });
    try refusedField(Scalars, "fInt32", error.WrongType, &.{ "true", "[]", "{}", "[1]" });
    try refusedField(Scalars, "fInt32", error.InvalidJson, &.{ "+1", "01", "1.", ".1", "1e", "-", "0x1", "NaN" });
}

test "json: floats" {
    const inf = std.math.inf(f64);
    try both(Scalars{ .f_double = inf, .f_float = -std.math.inf(f32) }, "{\"fFloat\":\"-Infinity\",\"fDouble\":\"Infinity\"}");
    try expectWrites(Scalars{ .f_double = -std.math.nan(f64) }, .{}, "{\"fDouble\":\"NaN\"}");
    var nan = try json.decode(Scalars, gpa, "{\"fDouble\":\"NaN\",\"fFloat\":\"NaN\"}", .{});
    defer nan.deinit();
    try std.testing.expect(std.math.isNan(nan.value.f_double) and std.math.isNan(nan.value.f_float));
    for ([_]struct { f64, []const u8 }{
        .{ -0.0, "-0" },
        .{ 1, "1" },
        .{ 1e20, "100000000000000000000" },
        .{ 1e21, "1e+21" },
        .{ 1.25e21, "1.25e+21" },
        .{ 0.000001, "0.000001" },
        .{ 0.00000099, "9.9e-7" },
        .{ -1.5e-10, "-1.5e-10" },
        .{ std.math.floatMax(f64), "1.7976931348623157e+308" },
        .{ std.math.floatTrueMin(f64), "5e-324" },
        .{ 0.30000000000000004, "0.30000000000000004" },
    }) |case| {
        const text = try gpa.print("{{\"fDouble\":{s}}}", .{case[1]});
        defer gpa.free(text);
        try both(Scalars{ .f_double = case[0] }, text);
    }
    // A float is as short as a float can be, not the double it equals.
    try both(Scalars{ .f_float = 0.1 }, "{\"fFloat\":0.1}");
    try both(Scalars{ .f_float = std.math.floatMax(f32) }, "{\"fFloat\":3.4028235e+38}");
    try expectReadsField(Scalars, "f_double", 1.5, &.{ "1.5", "\"1.5\"", "15e-1", "\"15e-1\"" });
    try expectReadsField(Scalars, "f_double", 0, &.{ "1e-999", "0", "\"0\"" });
    try refusedField(Scalars, "fDouble", error.OutOfRange, &.{ "1e309", "-1.7976931348623159e308", "\"1e309\"" });
    try refusedField(Scalars, "fFloat", error.OutOfRange, &.{ "3.502823e+38", "-3.502823e+38", "1e39" });
    try refusedField(Scalars, "fDouble", error.InvalidValue, &.{ "\"nan\"", "\"inf\"", "\"+Infinity\"", "\"infinity\"", "\"\"", "\" 1\"", "\"1_0\"", "\"0x1p3\"" });
    try refusedField(Scalars, "fDouble", error.WrongType, &.{ "true", "[]" });
    try refusedField(Scalars, "fDouble", error.InvalidJson, &.{ "NaN", "Infinity", "-Infinity" });
}

test "json: bool, string and bytes" {
    try refusedField(Scalars, "fBool", error.WrongType, &.{ "\"true\"", "1", "0" });
    try refusedField(Scalars, "fString", error.WrongType, &.{ "1", "true", "[]", "{}" });
    try expectReadsField(Scalars, "f_string", "\u{1f601}/", &.{ "\"\\ud83d\\ude01\\/\"", "\"\\uD83D\\uDE01/\"" });
    try refusedField(Scalars, "fString", error.InvalidJson, &.{ "\"\\ud83d\"", "\"\\ude01\\ud83d\"", "\"\\ud83dx\"", "\"\xff\"", "\"\xc0\x80\"", "\"\xed\xa0\x80\"", "\"a\nb\"", "\"\\x\"", "'a'", "\"a" });

    try expectReadsField(Scalars, "f_bytes", "\xfb\xff", &.{ "\"+/8=\"", "\"-_8=\"", "\"+/8\"", "\"-_8\"", "\"-_9\"" });
    try expectReadsField(Scalars, "f_bytes", "\xfb", &.{ "\"-_\"", "\"+w==\"", "\"+w\"" });
    try expectReadsField(Scalars, "f_bytes", "", &.{"\"\""});
    try refusedField(Scalars, "fBytes", error.InvalidValue, &.{ "\"A\"", "\"AAAAA\"", "\"AA=\"", "\"AAA==\"", "\"A===\"", "\"====\"", "\"=\"", "\"AA==AA==\"", "\"AA AA\"", "\"AAAA\\n\"", "\"-/8=\"", "\"+_8=\"", "\"A\\u0000AA\"" });
    try refusedField(Scalars, "fBytes", error.WrongType, &.{ "1", "[1,2]" });
}

test "json: enums by name, alias and number" {
    try both(Scalars{ .f_enum = .dark_blue }, "{\"fEnum\":\"dark_blue\"}"); // no name of its own
    try both(Scalars{ .f_enum = @fromBackingInt(@intCast(77)) }, "{\"fEnum\":77}");
    try expectWrites(Scalars{ .f_enum = .red, .f_side = .right }, .{ .use_enum_numbers = true }, "{\"fEnum\":1,\"fSide\":1}");
    try expectReadsField(Scalars, "f_enum", .red, &.{ "\"COLOR_RED\"", "\"COLOR_CRIMSON\"", "1", "1.0" });
    try refusedField(Scalars, "fEnum", error.InvalidEnumValue, &.{ "\"color_red\"", "\"red\"", "\"\"", "\"1\"" });
    try refusedField(Scalars, "fSide", error.InvalidEnumValue, &.{ "2", "-1", "\"up\"" });
    try refusedField(Scalars, "fEnum", error.OutOfRange, &.{"2147483648"});
    try refusedField(Scalars, "fEnum", error.InvalidValue, &.{"0.5"});
    try refusedField(Scalars, "fEnum", error.WrongType, &.{ "true", "[]" });
    // An unknown name is an unknown thing: ignored on request, everywhere.
    try expectReadsWith(Scalars{ .f_int32 = 1 }, "{\"fEnum\":\"NEW\",\"fInt32\":1}", .{ .ignore_unknown = true });
    try expectReadsWith(Tree{
        .colors = &.{ .red, .unspecified },
        .by_id = &.{.{ .key = 2, .value = .red }},
    }, "{\"colors\":[\"COLOR_RED\",\"NEW\",0],\"byId\":{\"1\":\"NEW\",\"2\":1},\"colorMember\":\"NEW\"}", .{ .ignore_unknown = true });
}

test "json: null leaves a field unset" {
    inline for (comptime protobuf.infos(Scalars)) |info| {
        try expectReads(Scalars{}, "{\"" ++ comptime json.fieldName(Scalars, info.name) ++ "\":null}");
    }
    try expectReads(Tree{}, "{\"maybe\":null,\"left\":null,\"leaf\":null,\"numbers\":null,\"byName\":null,\"txt\":null,\"leafMember\":null}");
    // A null member is not a second member of the oneof.
    try expectReads(Tree{ .choice = .{ .number_member = 1 } }, "{\"txt\":null,\"numberMember\":1,\"leafMember\":null}");
    try refused(Tree, error.WrongType, "null");
    try refusedField(Tree, "numbers", error.WrongType, &.{ "[null]", "[1,null]" });
    try refusedField(Tree, "words", error.WrongType, &.{"[null]"});
    try refusedField(Tree, "colors", error.WrongType, &.{"[null]"});
    try refusedField(Tree, "leaves", error.WrongType, &.{"[null]"});
    try refusedField(Tree, "byName", error.WrongType, &.{"{\"a\":null}"});
    try refusedField(Tree, "byId", error.WrongType, &.{"{\"1\":null}"});
}

test "json: presence, lists, maps, oneof, recursion" {
    const leaf: Tree = .{ .name = "l" };
    try both(Tree{
        .name = "root",
        .maybe = 0,
        .maybe_text = "",
        .left = &leaf,
        .leaf = .{},
        .choice = .{ .text_member = "" },
        .numbers = &.{ 1, -2 },
        .words = &.{ "", "b" },
        .colors = &.{ .red, .unspecified, @fromBackingInt(@intCast(9)) },
        .leaves = &.{ .{}, .{ .n = 3 } },
        .by_name = &.{ .{ .key = "z", .value = .{ .n = 1 } }, .{ .key = "", .value = .{} }, .{ .key = "a\"", .value = .{} } },
        .by_id = &.{ .{ .key = -1, .value = .red }, .{ .key = 0, .value = .unspecified } },
        .by_big = &.{.{ .key = std.math.maxInt(u64), .value = 0.5 }},
        .by_flag = &.{ .{ .key = true, .value = "t" }, .{ .key = false, .value = "f" } },
    },
        \\{"name":"root","maybe":0,"maybeText":"","left":{"name":"l"},"leaf":{},"txt":"","numbers":["1","-2"],
    ++
        \\"words":["","b"],"colors":["COLOR_RED","COLOR_UNSPECIFIED",9],"leaves":[{},{"n":3}],
    ++
        \\"byName":{"z":{"n":1},"":{},"a\"":{}},"byId":{"-1":"COLOR_RED","0":"COLOR_UNSPECIFIED"},
    ++
        \\"byBig":{"18446744073709551615":0.5},"byFlag":{"true":"t","false":"f"}}
    );
    // A oneof member set to its default is still set; the null of a NullValue too.
    try both(Tree{ .choice = .{ .number_member = 0 } }, "{\"numberMember\":0}");
    try both(Tree{ .choice = .{ .color_member = .unspecified } }, "{\"colorMember\":\"COLOR_UNSPECIFIED\"}");
    try both(Tree{ .choice = .{ .null_member = .null_value } }, "{\"nullMember\":null}");
    try both(Tree{ .choice = .{ .leaf_member = .{} } }, "{\"leafMember\":{}}");
    try refused(Tree, error.OneofConflict, "{\"numberMember\":1,\"txt\":\"\"}");
    try refused(Tree, error.OneofConflict, "{\"nullMember\":null,\"txt\":\"\"}");

    try refusedField(Tree, "numbers", error.WrongType, &.{ "1", "{}", "\"1\"", "[[1]]" });
    try refusedField(Tree, "byName", error.WrongType, &.{ "[]", "{\"a\":1}" });
    try refusedField(Tree, "leaf", error.WrongType, &.{ "[]", "1", "\"\"" });
    try refusedField(Tree, "byId", error.InvalidValue, &.{ "{\"\":0}", "{\"a\":0}", "{\"01\":0}", "{\"-0\":0}", "{\"+1\":0}", "{\"1.0\":0}", "{\"1e1\":0}", "{\" 1\":0}", "{\"-\":0}" });
    try refusedField(Tree, "byId", error.OutOfRange, &.{ "{\"2147483648\":0}", "{\"99999999999999999999999\":0}" });
    try refusedField(Tree, "byBig", error.OutOfRange, &.{ "{\"18446744073709551616\":0}", "{\"-1\":0}" });
    try refusedField(Tree, "byFlag", error.InvalidValue, &.{ "{\"True\":\"\"}", "{\"1\":\"\"}", "{\"\":\"\"}" });
}

test "json: names, unknown fields, duplicates" {
    // Both names are read; the escape is part of the spelling, not of the name.
    try expectReads(Scalars{ .f_int32 = 5 }, "{\"f_int32\":5}");
    try expectReads(Scalars{ .f_int32 = 5 }, "{\"\\u0066Int32\":5}");
    try expectReads(Tree{ .choice = .{ .text_member = "x" } }, "{\"text_member\":\"x\"}");
    try refused(Tree, error.UnknownField, "{\"textMember\":\"x\"}"); // `json_name` replaces it
    try refused(Scalars, error.UnknownField, "{\"FINT32\":5}");
    try refused(Scalars, error.UnknownField, "{\"\":5}");
    try refused(wkt.Empty, error.UnknownField, "{\"a\":5}");
    try expectReadsWith(Scalars{ .f_int32 = 5 }, "{\"x\":{\"a\":[1,{\"b\":\"\\u0000\\ud83d\\ude01\"}],\"a\":2},\"fInt32\":5,\"y\":null,\"x\":\"\"}", .{ .ignore_unknown = true });
    try refused(Scalars, error.DuplicateField, "{\"fInt32\":5,\"fInt32\":5}");
    try refused(Scalars, error.DuplicateField, "{\"fInt32\":5,\"f_int32\":5}");
    try refused(Scalars, error.DuplicateField, "{\"fInt32\":null,\"fInt32\":5}");
    try refused(Tree, error.DuplicateField, "{\"numbers\":[1],\"numbers\":[2]}");
    try refused(Tree, error.DuplicateKey, "{\"byName\":{\"a\":{},\"b\":{},\"a\":{}}}");
    try refused(Tree, error.DuplicateKey, "{\"byName\":{\"a\":{},\"\\u0061\":{}}}");
    try refused(Tree, error.DuplicateKey, "{\"byId\":{\"3\":0,\"2\":0,\"3\":0}}");

    // A JSON name wins over the `.proto` name of another field.
    const Swapped = struct {
        first: i32 = 0,
        second: i32 = 0,
        pub const pb_fields = .{
            .first = Field{ .number = 1, .kind = .int32, .json_name = "second" },
            .second = Field{ .number = 2, .kind = .int32, .json_name = "th\"ird" },
        };
    };
    try both(Swapped{ .first = 1, .second = 2 }, "{\"second\":1,\"th\\\"ird\":2}");
    try expectReads(Swapped{ .first = 1 }, "{\"first\":1}");
    try expectWrites(Swapped{ .first = 1, .second = 2 }, .{ .use_proto_names = true }, "{\"first\":1,\"second\":2}");
}

test "json: lowerCamelCase as protoc makes it" {
    const Odd = struct {
        foo_bar: i32 = 0,
        _leading: i32 = 0,
        double__score: i32 = 0,
        trailing_: i32 = 0,
        a_1b: i32 = 0,
        already_Upper: i32 = 0,
        FIELD_NAME: i32 = 0,
        pub const pb_fields = .{
            .foo_bar = Field{ .number = 1, .kind = .int32 },
            ._leading = Field{ .number = 2, .kind = .int32 },
            .double__score = Field{ .number = 3, .kind = .int32 },
            .trailing_ = Field{ .number = 4, .kind = .int32 },
            .a_1b = Field{ .number = 5, .kind = .int32 },
            .already_Upper = Field{ .number = 6, .kind = .int32 },
            .FIELD_NAME = Field{ .number = 7, .kind = .int32 },
        };
    };
    try both(Odd{ .foo_bar = 1, ._leading = 2, .double__score = 3, .trailing_ = 4, .a_1b = 5, .already_Upper = 6, .FIELD_NAME = 7 }, "{\"fooBar\":1,\"Leading\":2,\"doubleScore\":3,\"trailing\":4,\"a1b\":5,\"alreadyUpper\":6,\"FIELDNAME\":7}");
}

// ── documents ───────────────────────────────────────────────────────────────

test "json: one document and nothing else" {
    for ([_][]const u8{ "", " ", "{", "}", "{}}", "{} {}", "{},", "{\"n\":1,}", "{,}", "{\"n\"}", "{\"n\":}", "{n:1}", "{\"n\":1 \"n\":2}", "{\"n\" 1}", "{}x", "\xef\xbb\xbf{}", "{/**/}", "{\"n\":1", "{\"n\":1e}" }) |text| {
        try refused(Leaf, error.InvalidJson, text);
    }
    for ([_][]const u8{ "[]", "1", "\"\"", "true", "[{}]" }) |text| try refused(Leaf, error.WrongType, text);
    try expectReads(Leaf{ .n = 1 }, " \t\r\n{ \"n\" : 1 } \n");
    try refusedField(Scalars, "fBool", error.InvalidJson, &.{ "tru", "truee", "nul", "falsy" });
    try refused(Tree, error.InvalidJson, "{\"numbers\":[1,]}");
    try refused(Tree, error.InvalidJson, "{\"numbers\":[1}");
    try refusedWith(Leaf, error.InvalidJson, "{\"x\":[1,}", .{ .ignore_unknown = true });
    try refusedWith(Leaf, error.InvalidJson, "{\"x\":", .{ .ignore_unknown = true });
}

test "json: a string over four megabytes is a string" {
    const big = try gpa.alloc(u8, 5 << 20);
    defer gpa.free(big);
    @memset(big, 'x');
    const text = try json.encodeAlloc(gpa, Scalars{ .f_string = big }, .{});
    defer gpa.free(text);
    try expectReads(Scalars{ .f_string = big }, text);
}

test "json: diagnostics name the place" {
    var d: json.Diagnostics = .{};
    try std.testing.expectError(error.WrongType, json.decode(Tree, gpa, "{\"name\":\"a\",\"leaves\":[{\"n\":1},{\"n\":true}]}", .{ .diagnostics = &d }));
    try std.testing.expectEqualStrings("n", d.field);
    try std.testing.expectEqual(@as(usize, 35), d.offset);
    try std.testing.expectError(error.UnknownField, json.decode(Leaf, gpa, "{\"m\":1}", .{ .diagnostics = &d }));
    try std.testing.expectEqual(@as(usize, 1), d.offset);
    try std.testing.expectError(error.InvalidJson, json.decode(Leaf, gpa, "{} x", .{ .diagnostics = &d }));
    try std.testing.expectEqualStrings("", d.field);
}

test "json: output options" {
    try expectWrites(Leaf{}, .{ .unset = .default_values }, "{\"n\":0}");
    try expectWrites(Scalars{}, .{ .unset = .default_values },
        \\{"fInt32":0,"fInt64":"0","fUint32":0,"fUint64":"0","fSint32":0,"fSint64":"0","fFixed32":0,"fFixed64":"0",
    ++
        \\"fSfixed32":0,"fSfixed64":"0","fFloat":0,"fDouble":0,"fBool":false,"fString":"","fBytes":"","fEnum":"COLOR_UNSPECIFIED","fSide":"left"}
    );
    const lists =
        \\"numbers":[],"words":[],"colors":[],"leaves":[],"byName":{},"byId":{},"byBig":{},"byFlag":{}}
    ;
    try expectWrites(Tree{}, .{ .unset = .default_values }, "{\"name\":\"\"," ++ lists);
    try expectWrites(Tree{}, .{ .unset = .unpopulated }, "{\"name\":\"\",\"left\":null,\"leaf\":null," ++ lists);
    try expectReads(Tree{}, "{\"name\":\"\",\"left\":null,\"leaf\":null," ++ lists);
    try expectWrites(Tree{ .maybe_text = "", .choice = .{ .text_member = "" } }, .{ .use_proto_names = true }, "{\"maybe_text\":\"\",\"text_member\":\"\"}");
    try expectWrites(Tree{ .name = "a", .leaf = .{}, .words = &.{ "x", "y" }, .by_id = &.{.{ .key = 1, .value = .red }}, .leaves = &.{.{ .n = 1 }} }, .{ .indent = "  " },
        \\{
        \\  "name": "a",
        \\  "leaf": {},
        \\  "words": [
        \\    "x",
        \\    "y"
        \\  ],
        \\  "leaves": [
        \\    {
        \\      "n": 1
        \\    }
        \\  ],
        \\  "byId": {
        \\    "1": "COLOR_RED"
        \\  }
        \\}
    );
}

test "json: what cannot be written" {
    const E = json.EncodeError;
    const Case = struct { E, Known };
    for ([_]Case{
        .{ error.OutOfRange, .{ .at = .{ .seconds = wkt.Timestamp.max_seconds + 1 } } },
        .{ error.OutOfRange, .{ .at = .{ .seconds = wkt.Timestamp.min_seconds - 1 } } },
        .{ error.OutOfRange, .{ .at = .{ .nanos = -1 } } },
        .{ error.OutOfRange, .{ .at = .{ .nanos = 1_000_000_000 } } },
        .{ error.OutOfRange, .{ .span = .{ .seconds = 315_576_000_001 } } },
        .{ error.OutOfRange, .{ .span = .{ .seconds = 1, .nanos = -1 } } },
        .{ error.InvalidFieldMask, .{ .mask = .{ .paths = &.{"fooBar"} } } },
        .{ error.InvalidFieldMask, .{ .mask = .{ .paths = &.{"foo_3_bar"} } } },
        .{ error.InvalidFieldMask, .{ .mask = .{ .paths = &.{"foo__bar"} } } },
        .{ error.InvalidFieldMask, .{ .mask = .{ .paths = &.{"foo_"} } } },
        .{ error.InvalidFieldMask, .{ .mask = .{ .paths = &.{""} } } },
        .{ error.InvalidFieldMask, .{ .mask = .{ .paths = &.{"a,b"} } } },
        .{ error.InvalidFieldMask, .{ .mask = .{ .paths = &.{"a..b"} } } },
        .{ error.UnsetValue, .{ .value = .{} } },
        .{ error.NonFiniteValue, .{ .value = .{ .kind = .{ .number_value = std.math.nan(f64) } } } },
        .{ error.NonFiniteValue, .{ .value = .{ .kind = .{ .number_value = std.math.inf(f64) } } } },
        .{ error.InvalidUtf8, .{ .string_box = .{ .value = "\xff" } } },
        .{ error.InvalidUtf8, .{ .value = .{ .kind = .{ .string_value = "\xed\xa0\x80" } } } },
        .{ error.InvalidAny, .{ .any = .{ .value = "\x08\x01" } } },
        .{ error.InvalidAny, .{ .any = .{ .type_url = "t.Leaf" } } },
        .{ error.InvalidAny, .{ .any = .{ .type_url = "x/t.Leaf", .value = "\x08" } } },
        .{ error.InvalidUtf8, .{ .any = .{ .type_url = "\xff/t.Leaf" } } },
        .{ error.UnresolvedAny, .{ .any = .{ .type_url = "x/t.Nobody" } } },
        .{ error.DuplicateKey, .{ .object = .{ .fields = &.{ .{ .key = "a", .value = .{ .kind = .{ .bool_value = true } } }, .{ .key = "a", .value = .{ .kind = .{ .bool_value = true } } } } } } },
    }) |case| {
        const got = json.encodeAlloc(gpa, case[1], .{ .any_types = &any_types });
        if (got) |text| gpa.free(text) else |_| {}
        try std.testing.expectError(case[0], got);
    }
    // Not neighbours, and not in order.
    const V = protobuf.MapEntry(.int32, i32, .@"enum", Color);
    try std.testing.expectError(error.DuplicateKey, json.encodeAlloc(gpa, Tree{ .by_id = &[_]V{ .{ .key = 3 }, .{ .key = 1 }, .{ .key = 2 }, .{ .key = 3 } } }, .{}));

    // The writer keeps the beginning that was already out: a cut document.
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try std.testing.expectError(error.UnsetValue, json.encode(&w, gpa, Known{ .span = .{ .seconds = 1 }, .value = .{} }, .{}));
    try std.testing.expectEqualStrings("{\"span\":\"1s\",\"value\":", w.buffered());
    var small: std.Io.Writer = .fixed(buf[0..5]);
    try std.testing.expectError(error.WriteFailed, json.encode(&small, gpa, Leaf{ .n = 1 }, .{}));
}

// ── well-known types ────────────────────────────────────────────────────────

test "json: Timestamp" {
    const T = wkt.Timestamp;
    for ([_]struct { T, []const u8 }{
        .{ .{}, "\"1970-01-01T00:00:00Z\"" },
        .{ .{ .seconds = T.min_seconds }, "\"0001-01-01T00:00:00Z\"" },
        .{ .{ .seconds = T.max_seconds, .nanos = 999_999_999 }, "\"9999-12-31T23:59:59.999999999Z\"" },
        .{ .{ .seconds = -1, .nanos = 500_000_000 }, "\"1969-12-31T23:59:59.500Z\"" },
        .{ .{ .seconds = 951_782_400, .nanos = 10_000 }, "\"2000-02-29T00:00:00.000010Z\"" },
        .{ .{ .seconds = 1_709_164_800, .nanos = 1 }, "\"2024-02-29T00:00:00.000000001Z\"" },
        .{ .{ .seconds = -2_203_891_200 }, "\"1900-03-01T00:00:00Z\"" },
    }) |case| try both(case[0], case[1]);
    // Every day of four centuries and a bit, both ways.
    var day: i64 = -141_714; // 1582-01-01
    while (day < 11_000) : (day += 1) {
        const t: T = .{ .seconds = day * 86_400 + 3661 };
        var buf: [40]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try json.encode(&w, gpa, t, .{});
        var back = try json.decode(T, gpa, w.buffered(), .{});
        defer back.deinit();
        try std.testing.expectEqual(t.seconds, back.value.seconds);
    }
    try expectReads(T{ .seconds = 0 }, "\"1970-01-01T02:30:00+02:30\"");
    try expectReads(T{ .seconds = 0 }, "\"1969-12-31T16:00:00-08:00\"");
    try expectReads(T{ .seconds = 0, .nanos = 100_000_000 }, "\"1970-01-01T00:00:00.1+00:00\"");
    for ([_][]const u8{
        "",                           "1970-01-01",                    "1970-01-01T00:00:00",       "1970-01-01t00:00:00Z",      "1970-01-01T00:00:00z",
        "1970-01-01 00:00:00Z",       "1970-1-01T00:00:00Z",           "70-01-01T00:00:00Z",        "1970-13-01T00:00:00Z",      "1970-00-01T00:00:00Z",
        "1970-02-29T00:00:00Z",       "1900-02-29T00:00:00Z",          "1970-04-31T00:00:00Z",      "1970-01-00T00:00:00Z",      "1970-01-01T24:00:00Z",
        "1970-01-01T00:60:00Z",       "1970-01-01T00:00:60Z",          "1970-01-01T00:00:00.Z",     "1970-01-01T00:00:00,5Z",    "1970-01-01T00:00:00.1234567890Z",
        "1970-01-01T00:00:00+0000",   "1970-01-01T00:00:00+00",        "1970-01-01T00:00:00+24:00", "1970-01-01T00:00:00+00:60", "1970-01-01T00:00:00Zx",
        " 1970-01-01T00:00:00Z",      "+1970-01-01T00:00:00Z",         "12345-01-01T00:00:00Z",     "1970-01-01T0:00:00Z",       "1970-01-01T00:00Z",
        "1970-01-01T00:00:00.5+1:00", "1970-01-01T00:00:00.000000001",
    }) |text| {
        const quoted = try gpa.print("\"{s}\"", .{text});
        defer gpa.free(quoted);
        try refused(T, error.InvalidValue, quoted);
    }
    try refused(T, error.OutOfRange, "\"0000-01-01T00:00:00Z\"");
    try refused(T, error.OutOfRange, "\"0001-01-01T00:00:00+00:01\"");
    try refused(T, error.OutOfRange, "\"9999-12-31T23:59:59-00:01\"");
    try refused(T, error.WrongType, "0");
    try refused(T, error.WrongType, "{\"seconds\":0}");
}

test "json: Duration" {
    const D = wkt.Duration;
    for ([_]struct { D, []const u8 }{
        .{ .{}, "\"0s\"" },
        .{ .{ .seconds = 1, .nanos = 500_000_000 }, "\"1.500s\"" },
        .{ .{ .seconds = -1, .nanos = -10_000 }, "\"-1.000010s\"" },
        .{ .{ .nanos = -1 }, "\"-0.000000001s\"" },
        .{ .{ .seconds = D.max_seconds, .nanos = 999_999_999 }, "\"315576000000.999999999s\"" },
        .{ .{ .seconds = -D.max_seconds, .nanos = -999_999_999 }, "\"-315576000000.999999999s\"" },
    }) |case| try both(case[0], case[1]);
    try expectReads(D{ .nanos = 500_000_000 }, "\".5s\"");
    try expectReads(D{ .seconds = 1 }, "\"1.s\"");
    try expectReads(D{ .seconds = 1 }, "\"+1s\"");
    try expectReads(D{}, "\"-0s\"");
    for ([_][]const u8{ "", "s", "1", "-s", ".s", "-.s", "1S", "1 s", " 1s", "1s ", "01s", "00s", "--1s", "1.0000000001s", "1.5.5s", "1e3s", "1ms", "1.-5s", "0x1s" }) |text| {
        const quoted = try gpa.print("\"{s}\"", .{text});
        defer gpa.free(quoted);
        try refused(D, error.InvalidValue, quoted);
    }
    try refused(D, error.OutOfRange, "\"315576000001s\"");
    try refused(D, error.OutOfRange, "\"-315576000001s\"");
    try refused(D, error.OutOfRange, "\"99999999999999999999999999999999s\"");
    try refused(D, error.WrongType, "1");
}

test "json: FieldMask" {
    const M = wkt.FieldMask;
    try both(M{}, "\"\"");
    try both(M{ .paths = &.{ "foo", "foo_bar.baz_q", "a1" } }, "\"foo,fooBar.bazQ,a1\"");
    try both(M{ .paths = &.{"_foo"} }, "\"Foo\"");
    try expectReads(M{ .paths = &.{ "a", "b" } }, "\" a,b\\n\"");
    try refusedField(Known, "mask", error.InvalidValue, &.{ "\"foo_bar\"", "\",\"", "\"a,\"", "\"a,,b\"", "\"a, b\"", "\"1a\"", "\".a\"", "\"a.\"", "\"a..b\"", "\"a b\"", "\"\u{e9}\"" });
    try refusedField(Known, "mask", error.WrongType, &.{ "[]", "{\"paths\":[]}" });
}

test "json: wrappers are their scalar" {
    try both(Known{
        .f64_box = .{},
        .f32_box = .{ .value = 0.5 },
        .i64_box = .{ .value = -1 },
        .u64_box = .{ .value = 1 },
        .i32_box = .{ .value = -2 },
        .u32_box = .{ .value = 2 },
        .bool_box = .{},
        .string_box = .{ .value = "s" },
        .bytes_box = .{ .value = "\x00" },
    },
        \\{"f64Box":0,"f32Box":0.5,"i64Box":"-1","u64Box":"1","i32Box":-2,"u32Box":2,"boolBox":false,"stringBox":"s","bytesBox":"AA=="}
    );
    try expectReads(Known{}, "{\"f64Box\":null,\"boolBox\":null,\"stringBox\":null}");
    try both(wkt.Int64Value{ .value = 5 }, "\"5\"");
    try refused(wkt.Int32Value, error.WrongType, "null");
    try refusedField(Known, "i32Box", error.WrongType, &.{ "{\"value\":1}", "true" });
}

test "json: Struct, Value, ListValue and NullValue" {
    const V = wkt.Value;
    const text =
        \\{"object":{"a":null,"b":[1,"x",true,[],{}],"":{"c":-0.5}},"value":"1","items":[null,false],"values":[null,2]}
    ;
    const inner = [_]wkt.Struct.FieldsEntry{.{ .key = "c", .value = .{ .kind = .{ .number_value = -0.5 } } }};
    const list = [_]V{
        .{ .kind = .{ .number_value = 1 } },
        .{ .kind = .{ .string_value = "x" } },
        .{ .kind = .{ .bool_value = true } },
        .{ .kind = .{ .list_value = .{} } },
        .{ .kind = .{ .struct_value = .{} } },
    };
    try both(Known{
        .object = .{ .fields = &.{
            .{ .key = "a", .value = .{ .kind = .{ .null_value = .null_value } } },
            .{ .key = "b", .value = .{ .kind = .{ .list_value = .{ .values = &list } } } },
            .{ .key = "", .value = .{ .kind = .{ .struct_value = .{ .fields = &inner } } } },
        } },
        .value = .{ .kind = .{ .string_value = "1" } },
        .items = .{ .values = &.{ .{ .kind = .{ .null_value = .null_value } }, .{ .kind = .{ .bool_value = false } } } },
        .values = &.{ .{ .kind = .{ .null_value = .null_value } }, .{ .kind = .{ .number_value = 2 } } },
    }, text);
    // null is a value for Value and NullValue, "unset" for Struct and ListValue.
    try both(Known{ .value = .{ .kind = .{ .null_value = .null_value } } }, "{\"value\":null}");
    try expectReads(Known{}, "{\"object\":null,\"items\":null,\"values\":null,\"nothing\":null}");
    try both(Known{ .maybe_nothing = .null_value }, "{\"maybeNothing\":null}");
    try expectReads(Known{ .maybe_nothing = .null_value }, "{\"maybeNothing\":\"NULL_VALUE\"}");
    try expectReads(Known{ .maybe_nothing = .null_value }, "{\"maybeNothing\":0}");
    try both(V{ .kind = .{ .null_value = .null_value } }, "null");
    // A number `NullValue` does not name has no other form in JSON.
    try expectWrites(Known{ .maybe_nothing = @fromBackingInt(@intCast(4)) }, .{}, "{\"maybeNothing\":null}");
    try refusedField(Known, "object", error.WrongType, &.{ "[]", "1" });
    try refusedField(Known, "items", error.WrongType, &.{ "{}", "1" });
    try refusedField(Known, "object", error.DuplicateKey, &.{"{\"a\":1,\"a\":1}"});
    try refusedField(Known, "value", error.OutOfRange, &.{"1e999"});
}

test "json: Any" {
    const url = "type.googleapis.com/";
    const leaf = wkt.Any{ .type_url = url ++ "t.Leaf", .value = "\x08\x05" };
    try both(leaf, "{\"@type\":\"" ++ url ++ "t.Leaf\",\"n\":5}");
    try both(wkt.Any{}, "{}");
    try both(wkt.Any{ .type_url = url ++ "google.protobuf.Empty" }, "{\"@type\":\"" ++ url ++ "google.protobuf.Empty\"}");
    try expectReads(wkt.Any{ .type_url = "x/google.protobuf.Empty" }, "{\"value\":{},\"@type\":\"x/google.protobuf.Empty\"}");
    try refused(wkt.Any, error.UnknownField, "{\"@type\":\"x/google.protobuf.Empty\",\"value\":{\"a\":1}}");
    try refused(wkt.Any, error.UnknownField, "{\"@type\":\"x/google.protobuf.Empty\",\"a\":1}");
    try refused(wkt.Any, error.WrongType, "{\"@type\":\"x/google.protobuf.Empty\",\"value\":null}");
    try both(wkt.Any{ .type_url = url ++ "google.protobuf.Duration", .value = "\x08\x01" }, "{\"@type\":\"" ++ url ++ "google.protobuf.Duration\",\"value\":\"1s\"}");
    try both(wkt.Any{ .type_url = url ++ "google.protobuf.Int32Value", .value = "\x08\x01" }, "{\"@type\":\"" ++ url ++ "google.protobuf.Int32Value\",\"value\":1}");
    try both(wkt.Any{ .type_url = url ++ "google.protobuf.Value", .value = "\x08\x00" }, "{\"@type\":\"" ++ url ++ "google.protobuf.Value\",\"value\":null}");
    // An Any in an Any.
    const packed_leaf = try protobuf.encodeAlloc(gpa, leaf, .{});
    defer gpa.free(packed_leaf);
    try both(wkt.Any{ .type_url = "x/google.protobuf.Any", .value = packed_leaf }, "{\"@type\":\"x/google.protobuf.Any\",\"value\":{\"@type\":\"" ++ url ++ "t.Leaf\",\"n\":5}}");
    // The type may come last, and be spelled with escapes.
    try expectReads(leaf, "{\"n\":5,\"@type\":\"type.googleapis.com\\/t.Leaf\"}");
    try expectReads(leaf, "{\"n\":5,\"\\u0040type\":\"" ++ url ++ "t.Leaf\"}");
    try expectReads(wkt.Any{ .type_url = "a/google.protobuf.Duration", .value = "\x08\x01" }, "{\"value\":\"1s\",\"@type\":\"a/google.protobuf.Duration\"}");
    try expectWrites(leaf, .{ .indent = "\t" }, "{\n\t\"@type\": \"" ++ url ++ "t.Leaf\",\n\t\"n\": 5\n}");

    try refused(wkt.Any, error.UnresolvedAny, "{\"@type\":\"x/t.Nobody\"}");
    try std.testing.expectError(error.UnresolvedAny, json.decode(wkt.Any, gpa, "{\"@type\":\"x/t.Leaf\"}", .{}));
    try std.testing.expectError(error.UnresolvedAny, json.encodeAlloc(gpa, leaf, .{}));
    for ([_][]const u8{ "{\"n\":5}", "{\"@type\":\"\"}", "{\"@type\":\"t.Leaf\"}", "{\"@type\":1}", "{\"@type\":null}", "{\"@type\":\"x/google.protobuf.Duration\"}" }) |text|
        try refused(wkt.Any, error.InvalidAny, text);
    try refused(wkt.Any, error.DuplicateField, "{\"@type\":\"x/t.Leaf\",\"n\":1,\"@type\":\"x/t.Leaf\"}");
    try refused(wkt.Any, error.DuplicateField, "{\"value\":\"1s\",\"@type\":\"x/google.protobuf.Duration\",\"value\":\"1s\"}");
    try refused(wkt.Any, error.DuplicateField, "{\"@type\":\"x/google.protobuf.Duration\",\"value\":\"1s\",\"@type\":\"\"}");
    try refused(wkt.Any, error.UnknownField, "{\"@type\":\"x/t.Leaf\",\"m\":1}");
    try refused(wkt.Any, error.UnknownField, "{\"@type\":\"x/google.protobuf.Duration\",\"value\":\"1s\",\"m\":1}");
    try refused(wkt.Any, error.WrongType, "\"\"");
    try refused(wkt.Any, error.InvalidJson, "{\"n\":[}");
    try refused(Leaf, error.UnknownField, "{\"@type\":\"x/t.Leaf\"}");
    try expectReadsWith(wkt.Any{}, "{\"n\":[5]}", .{ .ignore_unknown = true });
    try expectReadsWith(wkt.Any{ .type_url = "x/google.protobuf.Duration", .value = "\x08\x01" }, "{\"m\":{},\"value\":\"1s\",\"@type\":\"x/google.protobuf.Duration\"}", .{ .ignore_unknown = true });
}

// ── bounds ──────────────────────────────────────────────────────────────────

fn nested(open: []const u8, inside: []const u8, close: []const u8, n: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    for (0..n) |_| try out.appendSlice(gpa, open);
    try out.appendSlice(gpa, inside);
    for (0..n) |_| try out.appendSlice(gpa, close);
    return out.toOwnedSlice(gpa);
}

test "json: depth is counted the same way in every shape, reading and writing" {
    const Shape = struct {
        type: type,
        open: []const u8,
        inside: []const u8,
        close: []const u8,
        /// Levels `inside` adds.
        extra: usize,
    };
    inline for ([_]Shape{
        .{ .type = Tree, .open = "{\"left\":", .inside = "{}", .close = "}", .extra = 1 },
        .{ .type = wkt.Struct, .open = "{\"a\":", .inside = "0", .close = "}", .extra = 0 },
        .{ .type = wkt.ListValue, .open = "[", .inside = "", .close = "]", .extra = 0 },
        .{ .type = wkt.Any, .open = "{\"@type\":\"x/google.protobuf.Any\",\"value\":", .inside = "{}", .close = "}", .extra = 1 },
    }) |shape| {
        for ([_]u8{ 1, 2, 7, 64, 80 }) |max| {
            if (shape.extra == max) continue;
            const ok = try nested(shape.open, shape.inside, shape.close, max - shape.extra);
            defer gpa.free(ok);
            var got = try json.decode(shape.type, gpa, ok, .{ .max_depth = max, .any_types = &any_types });
            defer got.deinit();
            const back = try json.encodeAlloc(gpa, got.value, .{ .max_depth = max, .any_types = &any_types });
            defer gpa.free(back);
            try std.testing.expectEqualStrings(ok, back);
            try std.testing.expectError(error.DepthExceeded, json.encodeAlloc(gpa, got.value, .{ .max_depth = max - 1, .any_types = &any_types }));
            try refusedWith(shape.type, error.DepthExceeded, ok, .{ .max_depth = max - 1 });
        }
    }
    // A skipped value too, whatever is in it.
    const skipped = try nested("[", "", "]", 9);
    defer gpa.free(skipped);
    const text = try gpa.print("{{\"x\":{s}}}", .{skipped});
    defer gpa.free(text);
    try expectReadsWith(Leaf{}, text, .{ .ignore_unknown = true, .max_depth = 10 });
    try refusedWith(Leaf, error.DepthExceeded, text, .{ .ignore_unknown = true, .max_depth = 9 });
    const deep = try nested("[", "", "", 100_000);
    defer gpa.free(deep);
    try refused(wkt.Value, error.DepthExceeded, deep);
}

const Chain = struct {
    kids: []const Chain = &.{},
    pub const pb_fields = .{ .kids = Field{ .number = 1, .kind = .message } };
};

test "json: AnyType.of in a function body" {
    const types = [_]json.AnyType{.of("t.Leaf", Leaf)} ++ json.wkt_any_types;
    var got = try json.decode(wkt.Any, gpa, "{\"@type\":\"x/t.Leaf\",\"n\":1}", .{ .any_types = &types });
    defer got.deinit();
    try std.testing.expectEqualStrings("\x08\x01", got.value.value);
}

test "json: the place of @type in an Any does not change what depth is taken" {
    const types = [_]json.AnyType{.of("t.Chain", Chain)};
    const options: json.DecodeOptions = .{ .any_types = &types };
    const limit: json.DecodeOptions = .{};
    // The Any is one level, each `kids` element one more: an array and an object.
    for ([_]usize{ 1, 40, limit.max_depth - 1, limit.max_depth, 200 }) |levels| {
        const kids = try nested("[{\"kids\":", "[]", "}]", levels - 1);
        defer gpa.free(kids);
        for ([_]bool{ true, false }) |first| {
            const text = if (first)
                try gpa.print("{{\"@type\":\"x/t.Chain\",\"kids\":{s}}}", .{kids})
            else
                try gpa.print("{{\"kids\":{s},\"@type\":\"x/t.Chain\"}}", .{kids});
            defer gpa.free(text);
            if (levels <= limit.max_depth) {
                var got = try json.decode(wkt.Any, gpa, text, options);
                got.deinit();
            } else try std.testing.expectError(error.DepthExceeded, json.decode(wkt.Any, gpa, text, options));
        }
    }
    // What is only looked over before `@type` is bounded as well.
    const deep = try nested("[", "", "]", 100_000);
    defer gpa.free(deep);
    const text = try gpa.print("{{\"kids\":{s},\"@type\":\"x/t.Chain\"}}", .{deep});
    defer gpa.free(text);
    try std.testing.expectError(error.DepthExceeded, json.decode(wkt.Any, gpa, text, options));
}

test "json: the memory cap holds for lists, strings and Any" {
    const big = try nested("0,", "0", "", 20_000);
    defer gpa.free(big);
    const text = try gpa.print("{{\"numbers\":[{s}]}}", .{big});
    defer gpa.free(text);
    try refusedWith(Tree, error.OutOfMemory, text, .{ .max_arena_bytes = 100_000 });
    var fine = try json.decode(Tree, gpa, text, .{ .max_arena_bytes = 1 << 20 });
    fine.deinit();
    const long = comptime &@as([4096]u8, @splat('x'));
    try refusedWith(Scalars, error.OutOfMemory, "{\"fString\":\"" ++ long ++ "\"}", .{ .max_arena_bytes = long.len });
    // Not copied, not charged.
    try expectReadsWith(Scalars{ .f_string = long[0..] }, "{\"fString\":\"" ++ long ++ "\"}", .{ .max_arena_bytes = long.len, .copy_strings = false });

    const any = try gpa.print("{{\"@type\":\"x/t.Tree\",\"numbers\":[{s}]}}", .{big});
    defer gpa.free(any);
    try refusedWith(wkt.Any, error.OutOfMemory, any, .{ .max_arena_bytes = 100_000 });
    const payload = try protobuf.encodeAlloc(gpa, Tree{ .numbers = fine_numbers[0..] }, .{});
    defer gpa.free(payload);
    try std.testing.expectError(error.OutOfMemory, json.encodeAlloc(gpa, wkt.Any{ .type_url = "x/t.Tree", .value = payload }, .{ .any_types = &any_types, .max_arena_bytes = 1000 }));
}
const fine_numbers: [1000]i64 = @splat(1);

test "json: strings alias the input only when asked, and only without escapes" {
    var text = "{\"words\":[\"plain\",\"esc\\u0061pe\"]}".*;
    inline for (.{ true, false }) |copy| {
        var got = try json.decode(Tree, gpa, &text, .{ .copy_strings = copy });
        defer got.deinit();
        const plain = @intFromPtr(got.value.words[0].ptr);
        const inside = plain >= @intFromPtr(&text) and plain < @intFromPtr(&text) + text.len;
        try std.testing.expectEqual(!copy, inside);
        try std.testing.expectEqualStrings("escape", got.value.words[1]);
    }
}

const busy =
    \\{"name":"a\u0062","left":{"words":["x","\ty"]},"leaf":{"n":1},"txt":"q","numbers":["1",2],"leaves":[{},{"n":1}],
++
    \\"byName":{"b":{},"a":{}},"byFlag":{"true":"x","false":""}}
;
const busy_any = "{\"any\":{\"left\":{\"name\":\"\\u0041\"},\"byName\":{\"b\":{},\"a\":{}},\"@type\":\"x\\/t.Tree\"},\"mask\":\"a,bC\",\"object\":{\"b\":[1,{}],\"a\":\"\\n\"},\"bytesBox\":\"AAAA\"}";

fn readAndWrite(a: std.mem.Allocator, comptime T: type, text: []const u8) !void {
    var got = try json.decode(T, a, text, .{ .any_types = &any_types });
    defer got.deinit();
    const back = try json.encodeAlloc(a, got.value, .{ .any_types = &any_types });
    a.free(back);
}

test "json: no allocation failure leaks or panics" {
    const run = struct {
        fn tree(a: std.mem.Allocator) !void {
            try readAndWrite(a, Tree, busy);
        }
        fn known(a: std.mem.Allocator) !void {
            try readAndWrite(a, Known, busy_any);
        }
    };
    try std.testing.checkAllAllocationFailures(gpa, run.tree, .{});
    try std.testing.checkAllAllocationFailures(gpa, run.known, .{});
}

test "json: every prefix and every changed byte of a document is an answer, not a crash" {
    for ([_][]const u8{ busy, busy_any }) |text| {
        for (0..text.len) |n| {
            if (json.decode(Known, gpa, text[0..n], .{ .any_types = &any_types })) |_| return error.TestUnexpectedResult else |_| {}
            if (json.decode(Tree, gpa, text[0..n], .{ .ignore_unknown = true })) |_| return error.TestUnexpectedResult else |_| {}
        }
        const copy = try gpa.dupe(u8, text);
        defer gpa.free(copy);
        for (copy, text) |*c, old| {
            for ([_]u8{ 0, '"', '{', '}', '[', ']', ',', ':', '\\', '9', 0xff }) |new| {
                c.* = new;
                readAndWrite(gpa, Known, copy) catch {};
                readAndWrite(gpa, Tree, copy) catch {};
            }
            c.* = old;
        }
    }
}

test "json: fieldName" {
    try std.testing.expectEqualStrings("fInt32", json.fieldName(Scalars, "f_int32"));
    try std.testing.expectEqualStrings("txt", json.fieldName(Tree, "text_member"));
}

test "json: the README example" {
    const Paint = enum(i32) {
        unspecified = 0,
        red = 1,
        _,
        pub const pb_enum_names = .{ .unspecified = "COLOR_UNSPECIFIED", .red = "COLOR_RED" };
    };
    const Car = struct {
        color: Paint = .unspecified,
        top_speed: i32 = 0,
        id: i64 = 0,
        built: ?wkt.Timestamp = null,
        pub const pb_fields = .{
            .color = Field{ .number = 1, .kind = .@"enum" },
            .top_speed = Field{ .number = 2, .kind = .int32 },
            .id = Field{ .number = 3, .kind = .int64, .json_name = "ID" },
            .built = Field{ .number = 4, .kind = .message },
        };
    };
    try both(Car{ .color = .red, .id = 7, .built = .{ .seconds = 0 } }, "{\"color\":\"COLOR_RED\",\"ID\":\"7\",\"built\":\"1970-01-01T00:00:00Z\"}");
    try expectReads(Car{ .top_speed = 5 }, "{\"top_speed\":5}");
    try std.testing.expectEqualStrings("topSpeed", json.fieldName(Car, "top_speed"));
}
