// SPDX-License-Identifier: MIT
//! The text format: exact output, what is read, what is refused.

const std = @import("std");
const pb = @import("root.zig");
const text = pb.text;
const wkt = pb.wkt;
const jt = @import("json_test.zig");
const Field = pb.Field;

const gpa = std.testing.allocator;
const expectError = std.testing.expectError;
const expectEqual = std.testing.expectEqual;
const expectStr = std.testing.expectEqualStrings;

const any_types = [_]text.AnyType{ .of("t.Leaf", jt.Leaf), .of("t.Tree", jt.Tree) } ++ text.wkt_any_types;

/// `input` read as `T` and written back on one line.
fn expectLine(comptime T: type, input: []const u8, expected: []const u8) !void {
    var d = try text.decode(T, gpa, input, .{ .any_types = &any_types });
    defer d.deinit();
    const out = try text.encodeAlloc(gpa, d.value, .{ .indent = "", .any_types = &any_types });
    defer gpa.free(out);
    try expectStr(expected, out);
}

fn expectRefused(comptime T: type, err: anyerror, inputs: []const []const u8) !void {
    for (inputs) |input| {
        if (text.decode(T, gpa, input, .{ .any_types = &any_types })) |d| {
            var ok = d;
            ok.deinit();
            std.debug.print("accepted: {s}\n", .{input});
            return error.TestExpectedError;
        } else |got| {
            if (got != err) std.debug.print("input: {s}\n", .{input});
            try expectEqual(err, @as(anyerror, got));
        }
    }
}

test "text: output, many lines and one line" {
    const v: jt.Tree = .{
        .name = "a",
        .maybe = 0,
        .leaf = .{},
        .choice = .{ .leaf_member = .{ .n = 3 } },
        .numbers = &.{ 1, -2 },
        .colors = &.{ .dark_blue, .red },
        .by_id = &.{.{ .key = 0, .value = .unspecified }},
    };
    const many = try text.encodeAlloc(gpa, v, .{});
    defer gpa.free(many);
    try expectStr(
        \\name: "a"
        \\maybe: 0
        \\leaf {
        \\}
        \\numbers: 1
        \\numbers: -2
        \\colors: dark_blue
        \\colors: COLOR_RED
        \\by_id {
        \\  key: 0
        \\  value: COLOR_UNSPECIFIED
        \\}
        \\leaf_member {
        \\  n: 3
        \\}
        \\
    , many);
    const one = try text.encodeAlloc(gpa, v, .{ .indent = "", .use_enum_numbers = true });
    defer gpa.free(one);
    try expectStr("name: \"a\" maybe: 0 leaf { } numbers: 1 numbers: -2 colors: -5 colors: 1 " ++
        "by_id { key: 0 value: 0 } leaf_member { n: 3 }", one);
    const none = try text.encodeAlloc(gpa, jt.Tree{}, .{});
    defer gpa.free(none);
    try expectStr("", none);
}

test "text: numbers in every spelling" {
    const S = jt.Scalars;
    try expectLine(S, "f_int32: -0x80000000 f_int64: -01000000000000000000000 f_uint32: 037777777777 " ++
        "f_uint64: 0XFFFFFFFFFFFFFFFF f_sint32: - 5 f_sint64: -# why\n 7", "f_int32: -2147483648 f_int64: -9223372036854775808 " ++
        "f_uint32: 4294967295 f_uint64: 18446744073709551615 f_sint32: -5 f_sint64: -7");
    try expectLine(S, "f_float: .5 f_double: -1.", "f_float: 0.5 f_double: -1");
    try expectLine(S, "f_float: 10f f_double: 1.5e3F", "f_float: 10 f_double: 1500");
    try expectLine(S, "f_float: -InFiNiTy f_double: nAn", "f_float: -inf f_double: nan");
    try expectLine(S, "f_float: 1e50 f_double: -1e18446744073709551616", "f_float: inf f_double: -inf");
    try expectLine(S, "f_float: -1e-50 f_double: -1e-18446744073709551616", "f_float: -0 f_double: -0");
    try expectLine(S, "f_float: 3.4028235e+38 f_double: 18446744073709551616", "f_float: 3.4028235e+38 f_double: 18446744073709552000");
    try expectLine(S, "f_double: 1e22", "f_double: 1e+22");
    try expectLine(S, "f_int32: 0 f_float: 0", "");
    for ([_][]const u8{ "True", "t", "1", "0x1", "01" }) |yes| {
        var buf: [32]u8 = undefined;
        try expectLine(S, try std.mem.print(&buf, "f_bool: {s}", .{yes}), "f_bool: true");
    }
    for ([_][]const u8{ "false", "False", "f", "0", "00" }) |no| {
        var buf: [32]u8 = undefined;
        try expectLine(S, try std.mem.print(&buf, "f_bool: {s}", .{no}), "");
    }
    try expectRefused(S, error.OutOfRange, &.{
        "f_int32: 2147483648",            "f_int32: -2147483649",
        "f_int32: 0x80000000",            "f_uint32: 4294967296",
        "f_uint64: 18446744073709551616", "f_int64: -9223372036854775809",
        "f_bool: 2",
    });
    try expectRefused(S, error.InvalidValue, &.{
        "f_uint32: -0",    "f_int32: 1.0",   "f_int32: 1e3",    "f_int32: 1f",
        "f_float: 0x1",    "f_double: -012", "f_double: -nan",  "f_double: one",
        "f_double: \"1\"", "f_bool: TRUE",   "f_bool: -1",      "f_int32: a",
        "f_string: 1",     "f_bytes: abc",   "f_enum: \"red\"",
    });
    try expectRefused(S, error.InvalidSyntax, &.{
        "f_int32: 09",  "f_int32: 0x",     "f_int32: 1a",  "f_int32: 1-2",
        "f_float: .",   "f_float: 1e",     "f_float: 1e+", "f_float: 012f",
        "f_int32: +1",  "f_int32: -\"a\"", "f_int32:",     "f_int32 1",
        "f_int32: { }", "f_int32: [1]",
    });
    // A second number is read as a field number.
    try expectRefused(S, error.UnknownField, &.{"f_int32: 1 2"});
}

test "text: strings and their escapes" {
    var d = try text.decode(jt.Scalars, gpa,
        \\f_bytes: 'a\a\b\f\n\r\t\v\?\\\'\"' "\0\12\1234\x4\x41F\u00e9\U0001F600" # joined
        \\  'z'
    , .{});
    defer d.deinit();
    try std.testing.expectEqualSlices(u8, "a\x07\x08\x0c\n\r\t\x0b?\\'\"\x00\nS4\x04AF\u{e9}\u{1f600}z", d.value.f_bytes);
    // Written: bytes in ASCII, strings in UTF-8 unless `ascii`.
    const v: jt.Scalars = .{ .f_string = "\"'\\\n\r\t\x01\x7f\u{e9}", .f_bytes = "\x00\xff\u{e9}" };
    const out = try text.encodeAlloc(gpa, v, .{ .indent = "" });
    defer gpa.free(out);
    try expectStr("f_string: \"\\\"\\'\\\\\\n\\r\\t\\001\\177\u{e9}\" f_bytes: \"\\000\\377\\303\\251\"", out);
    const ascii = try text.encodeAlloc(gpa, jt.Scalars{ .f_string = "\u{e9}" }, .{ .indent = "", .ascii = true });
    defer gpa.free(ascii);
    try expectStr("f_string: \"\\303\\251\"", ascii);
    try expectRefused(jt.Scalars, error.InvalidSyntax, &.{
        "f_string: \"a",           "f_string: 'a\nb'",    "f_string: 'a\x00'",
        "f_string: '\\'",          "f_string: '\\z'",     "f_string: '\\x'",
        "f_string: '\\400'",       "f_string: '\\u12'",   "f_string: '\\U00110000'",
        "f_string: '\\ud800'",     "f_string: '\\udc00'", "f_string: '\\ud801\\udc37'",
        "f_string: '\\U0000d801'", "f_string: \"a\" \"b",
    });
    try expectRefused(jt.Scalars, error.InvalidUtf8, &.{
        "f_string: '\\300'", "f_string: '\\xc0'", "f_string: '\xff'", "f_bytes: '\xff'",
    });
    try expectError(error.InvalidUtf8, text.encodeAlloc(gpa, jt.Scalars{ .f_string = "\xff" }, .{}));
}

test "text: separators, lists, messages in both brackets" {
    const T = jt.Tree;
    try expectLine(T, "name: 'a', maybe: 1; leaf: < n: 2; >", "name: \"a\" maybe: 1 leaf { n: 2 }");
    try expectLine(T, "leaf{n:2,}numbers:[1,2]numbers:3 numbers:[]", "leaf { n: 2 } numbers: 1 numbers: 2 numbers: 3");
    try expectLine(T, "leaves: [{n: 1}, <n: 2>] leaves {} leaves [] leaves: {n: 3}", "leaves { n: 1 } leaves { n: 2 } leaves { } leaves { n: 3 }");
    try expectLine(T, "words: ['a' 'b', \"c\"]", "words: \"ab\" words: \"c\"");
    try expectLine(T, "left { left { name: \"x\" } }", "left { left { name: \"x\" } }");
    try expectLine(T, "\x0b\x0c# nothing\n", "");
    // A map: the last value of a key wins, in the place of the first.
    try expectLine(T, "by_name { key: 'b' value { n: 1 } } by_name { key: 'a' } by_name: [{ value: { n: 2 } key: 'b' }]", "by_name { key: \"b\" value { n: 2 } } by_name { key: \"a\" value { } }");
    try expectRefused(T, error.InvalidSyntax, &.{
        "maybe: 1,,",     "maybe: 1;;",     ", maybe: 1",     "leaf { n: 1,, }",
        "numbers: [1,]",  "numbers: [1;2]", "numbers: [1 2]", "numbers: [,1]",
        "numbers [1]",    "numbers []",     "leaf { n: 1",    "leaf { n: 1 >",
        "leaf < n: 1 }",  "}",              "name: 'a' }",    "leaves: [{}{}]",
        "leaf: 5",        "name",           "name:",          "@",
        "leaf: [{n: 1}]", "leaves: [1]",    "1a: 1",          "leaf {{}}",
    });
    try expectRefused(T, error.DuplicateField, &.{ "number_member: 1 number_member: 1", "maybe: 1 maybe: 1", "leaf {} leaf {}", "by_name { key: 'a' key: 'a' }" });
    try expectRefused(T, error.OneofConflict, &.{"number_member: 1 text_member: 'a'"});
    try expectRefused(T, error.UnknownField, &.{ "nope: 1", "17: 1", "[a.b]: 1", "by_name { nope: 1 }", "Name: 'a'" });
    try expectRefused(jt.Scalars, error.InvalidEnumValue, &.{ "f_enum: red", "f_side: up", "f_side: 7", "f_enum: COLOR_red" });
    try expectLine(jt.Scalars, "f_enum: COLOR_CRIMSON", "f_enum: COLOR_RED");
    try expectLine(jt.Scalars, "f_enum: 77", "f_enum: 77");
    try expectLine(jt.Scalars, "f_enum: -0x5 f_side: 1", "f_enum: dark_blue f_side: right");
}

test "text: ignore_unknown skips what is well formed, reserved names always" {
    const T = struct {
        a: i32 = 0,
        e: jt.Color = .unspecified,
        es: []const jt.Color = &.{},
        pub const pb_reserved_names = .{"old"};
        pub const pb_fields = .{
            .a = Field{ .number = 1, .kind = .int32 },
            .e = Field{ .number = 2, .kind = .@"enum" },
            .es = Field{ .number = 3, .kind = .@"enum" },
        };
    };
    try expectLine(T, "old: 1 old: -inf old: 'x' 'y' old { b { c: [1, 2] } } old < > old: [ {}, 3 ] old [ {} ] a: 1", "a: 1");
    try expectRefused(T, error.UnknownField, &.{"older: 1"});
    try expectRefused(T, error.InvalidSyntax, &.{ "old 1", "old [1]", "old: [1,]", "old {", "old: }", "old: 1x", "old { a 1 }" });
    var d = try text.decode(T, gpa, "x: 1 y { z: E [q.r] { } } 99: 'a' [p/q.R] {} e: NOPE es: [COLOR_RED, NOPE, dark_blue] a: 4", .{ .ignore_unknown = true });
    defer d.deinit();
    try expectEqual(@as(i32, 4), d.value.a);
    try expectEqual(jt.Color.unspecified, d.value.e);
    try std.testing.expectEqualSlices(jt.Color, &.{ .red, .dark_blue }, d.value.es);
}

test "text: Any, expanded and as two fields" {
    const K = jt.Known;
    try expectLine(K, "any { [x/t.Leaf] { n: 5 } }", "any { [x/t.Leaf] { n: 5 } }");
    try expectLine(K, "any: < [ type.google # c\n apis.com/\tt . Leaf ]: < n: 5 >, >", "any { [type.googleapis.com/t.Leaf] { n: 5 } }");
    try expectLine(K, "any { [a/%2F/~!$&()*+,;=/t.Leaf] {} }", "any { [a/%2F/~!$&()*+,;=/t.Leaf] { } }");
    try expectLine(K, "any { type_url: 'x/t.Leaf' value: '\\010\\005' }", "any { [x/t.Leaf] { n: 5 } }");
    // As the whole document, too.
    try expectLine(wkt.Any, "[x/t.Leaf] { n: 5 }", "[x/t.Leaf] { n: 5 }");
    try expectLine(wkt.Any, "type_url: 'x/t.Other'", "type_url: \"x/t.Other\"");
    // Not expandable: an unknown type, a payload that is not one, no `/`, a
    // URL that cannot stand in brackets.
    try expectLine(K, "any { type_url: 'x/t.Other' value: '\\010\\005' }", "any { type_url: \"x/t.Other\" value: \"\\010\\005\" }");
    try expectLine(K, "any { type_url: 'x/t.Leaf' value: '\\010' }", "any { type_url: \"x/t.Leaf\" value: \"\\010\" }");
    try expectLine(K, "any { type_url: 't.Leaf' value: '\\010\\005' }", "any { type_url: \"t.Leaf\" value: \"\\010\\005\" }");
    try expectLine(K, "any { type_url: 'a b/t.Leaf' }", "any { type_url: \"a b/t.Leaf\" }");
    try expectRefused(K, error.UnresolvedAny, &.{"any { [x/t.Other] {} }"});
    try expectRefused(K, error.InvalidAny, &.{
        "any { type_url: 'x/t.Leaf' [x/t.Leaf] {} }", "any { [x/t.Leaf] {} value: '' }",
        "any { [x/t.Leaf] {} [x/t.Leaf] {} }",
    });
    try expectRefused(K, error.InvalidSyntax, &.{
        "any { [x/%ZZ/t.Leaf] {} }", "any { [/x/t.Leaf] {} }",    "any { [x/t..Leaf] {} }",
        "any { [x/] {} }",           "any { [x/t.Leaf] 1 }",      "any { [x/t.Leaf {} }",
        "any { [x?/t.Leaf] {} }",    "any { [x/t.Leaf] { n: 1 }",
    });
    // An extension name (no `/`) is not an Any expansion.
    try expectRefused(K, error.UnknownField, &.{"any { [t.Leaf] {} }"});
}

test "text: the well-known types are ordinary messages" {
    try expectLine(jt.Known, "at { seconds: 1 nanos: 2 } object { fields { key: 'k' value { list_value { values { null_value: NULL_VALUE } } } } }", "at { seconds: 1 nanos: 2 } object { fields { key: \"k\" value { list_value { values { null_value: NULL_VALUE } } } } }");
}

test "text: unknown fields are written by number, as C++ does, and only on request" {
    const New = struct {
        a: i32 = 0,
        b: u32 = 0,
        c: u64 = 0,
        s: []const u8 = "",
        m: ?jt.Leaf = null,
        pub const pb_fields = .{
            .a = Field{ .number = 1001, .kind = .int32 },
            .b = Field{ .number = 1002, .kind = .fixed32 },
            .c = Field{ .number = 1003, .kind = .fixed64 },
            .s = Field{ .number = 1004, .kind = .string },
            .m = Field{ .number = 1005, .kind = .message },
        };
    };
    const Old = struct {
        unknown: pb.Unknown = .empty,
        pub const pb_fields = .{};
    };
    const bytes = try pb.encodeAlloc(gpa, New{ .a = 5, .b = 6, .c = 7, .s = "hi\xc3", .m = .{ .n = 1 } }, .{});
    defer gpa.free(bytes);
    var old = try pb.decode(Old, gpa, bytes, .{});
    defer old.deinit();
    const quiet = try text.encodeAlloc(gpa, old.value, .{});
    defer gpa.free(quiet);
    try expectStr("", quiet);
    const out = try text.encodeAlloc(gpa, old.value, .{ .print_unknown_fields = true, .indent = "" });
    defer gpa.free(out);
    try expectStr("1001: 5 1002: 0x00000006 1003: 0x0000000000000007 1004: \"hi\\303\" 1005 { 1: 1 }", out);
    try expectError(error.UnknownField, text.decode(Old, gpa, out, .{}));
    // A number of a field the schema has is not skipped either.
    try expectError(error.UnknownField, text.decode(New, gpa, out, .{ .ignore_unknown = true }));
    var skipped = try text.decode(Old, gpa, out, .{ .ignore_unknown = true });
    skipped.deinit();
    // Below `max_depth` a payload stays a string; a sink of junk is refused.
    const flat = try text.encodeAlloc(gpa, old.value, .{ .print_unknown_fields = true, .indent = "", .max_depth = 0 });
    defer gpa.free(flat);
    try std.testing.expect(std.mem.endsWith(u8, flat, "1005: \"\\010\\001\""));
    try expectError(error.InvalidUnknown, text.encodeAlloc(gpa, Old{ .unknown = .{ .raw = "\x0b" } }, .{ .print_unknown_fields = true }));
}

test "text: nesting is bounded in what is read, skipped and written" {
    const T = jt.Tree;
    var deep: std.ArrayList(u8) = .empty;
    defer deep.deinit(gpa);
    for (0..100_000) |_| try deep.appendSlice(gpa, "left{");
    try expectError(error.DepthExceeded, text.decode(T, gpa, deep.items, .{}));
    deep.clearRetainingCapacity();
    for (0..100_000) |_| try deep.appendSlice(gpa, "nope{");
    try expectError(error.DepthExceeded, text.decode(T, gpa, deep.items, .{ .ignore_unknown = true }));
    for ([_][]const u8{ "left { left { } }", "x { y { } }" }) |input| {
        var d = try text.decode(T, gpa, input, .{ .max_depth = 2, .ignore_unknown = true });
        d.deinit();
        try expectError(error.DepthExceeded, text.decode(T, gpa, input, .{ .max_depth = 1, .ignore_unknown = true }));
    }
    const v: T = .{ .left = &.{ .left = &.{} } };
    const out = try text.encodeAlloc(gpa, v, .{ .max_depth = 2 });
    gpa.free(out);
    try expectError(error.DepthExceeded, text.encodeAlloc(gpa, v, .{ .max_depth = 1 }));
    // An expanded Any is two levels.
    var a = try text.decode(jt.Known, gpa, "any { [x/t.Leaf] {} }", .{ .any_types = &any_types, .max_depth = 2 });
    defer a.deinit();
    try expectError(error.DepthExceeded, text.decode(jt.Known, gpa, "any { [x/t.Leaf] {} }", .{ .any_types = &any_types, .max_depth = 1 }));
    const two = try text.encodeAlloc(gpa, a.value, .{ .any_types = &any_types, .max_depth = 2 });
    gpa.free(two);
    try expectError(error.DepthExceeded, text.encodeAlloc(gpa, a.value, .{ .any_types = &any_types, .max_depth = 1 }));
}

test "text: memory is capped, a repeated field and a string alike" {
    var long: std.ArrayList(u8) = .empty;
    defer long.deinit(gpa);
    try long.appendSlice(gpa, "numbers: [0");
    for (0..10_000) |_| try long.appendSlice(gpa, ",0");
    try long.appendSlice(gpa, "]");
    var d = try text.decode(jt.Tree, gpa, long.items, .{});
    try expectEqual(10_001, d.value.numbers.len);
    d.deinit();
    try expectError(error.OutOfMemory, text.decode(jt.Tree, gpa, long.items, .{ .max_arena_bytes = 40_000 }));
    try expectError(error.OutOfMemory, text.decode(jt.Tree, gpa, "name: 'abcdefgh'", .{ .max_arena_bytes = 7 }));
}

test "text: copy_strings off borrows what needs no joining" {
    const input = "name: 'abc' words: 'x' 'y'";
    var d = try text.decode(jt.Tree, gpa, input, .{ .copy_strings = false });
    defer d.deinit();
    try std.testing.expect(d.value.name.ptr == input.ptr + 7);
    try expectStr("xy", d.value.words[0]);
}

test "text: diagnostics say where" {
    var at: text.Diagnostics = .{};
    try expectError(error.OutOfRange, text.decode(jt.Tree, gpa, "name: 'a'\nleaf {\n  n: 3000000000\n}", .{ .diagnostics = &at }));
    try expectEqual(3, at.line);
    try expectEqual(6, at.column);
    try expectStr("n", at.field);
    try expectError(error.InvalidSyntax, text.decode(jt.Tree, gpa, "name: 'a' 'b\\q'", .{ .diagnostics = &at }));
    try expectEqual(13, at.column);
}

test "text: duplicate map keys are not written" {
    const v: jt.Tree = .{ .by_id = &.{ .{ .key = 1 }, .{ .key = 1 } } };
    try expectError(error.DuplicateKey, text.encodeAlloc(gpa, v, .{}));
}

test "text: every allocation failure is reported and leaks nothing" {
    const input = "name: 'a' 'b' numbers: [1,2] by_name { key: 'k' value { n: 1 } } by_name { key: 'k' } left {}";
    try std.testing.checkAllAllocationFailures(gpa, struct {
        fn run(a: std.mem.Allocator) !void {
            var d = try text.decode(jt.Tree, a, input, .{});
            defer d.deinit();
            var k = try text.decode(jt.Known, a, "any { [x/t.Tree] { numbers: 1 name: 'z' } }", .{ .any_types = &any_types });
            defer k.deinit();
            const out = try text.encodeAlloc(a, k.value, .{ .any_types = &any_types });
            a.free(out);
        }
    }.run, .{});
}

test "text: the README example" {
    const Config = struct {
        name: []const u8 = "",
        listen: ?struct {
            port: u32 = 0,
            pub const pb_fields = .{ .port = Field{ .number = 1, .kind = .uint32 } };
        } = null,
        tags: []const []const u8 = &.{},
        pub const pb_fields = .{
            .name = Field{ .number = 1, .kind = .string },
            .listen = Field{ .number = 2, .kind = .message },
            .tags = Field{ .number = 3, .kind = .string },
        };
    };
    var parsed = try text.decode(Config, gpa,
        \\# the listener
        \\name: "edge"
        \\listen { port: 8080 }
        \\tags: ["a", "b"]
    , .{});
    defer parsed.deinit();
    const out = try text.encodeAlloc(gpa, parsed.value, .{});
    defer gpa.free(out);
    try expectStr("name: \"edge\"\nlisten {\n  port: 8080\n}\ntags: \"a\"\ntags: \"b\"\n", out);
}

test "text: AnyType.of in a function body" {
    const types = [_]text.AnyType{.of("t.Leaf", jt.Leaf)} ++ text.wkt_any_types;
    var got = try text.decode(wkt.Any, gpa, "[x/t.Leaf] { n: 1 }", .{ .any_types = &types });
    defer got.deinit();
    try std.testing.expectEqualStrings("\x08\x01", got.value.value);
}
