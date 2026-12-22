// SPDX-License-Identifier: MIT

//! `jsonb` and `json`: the canonical text, the order, every operator and function,
//! and the refusals. Expected values are PostgreSQL 17.12's; the tables of
//! `cases` were run against it as they stand (`.{ src, want }` over the row `row0`).

const std = @import("std");
const testing = std.testing;
const root = @import("root.zig");
const jsonb = @import("jsonb.zig");
const eval = @import("eval.zig");

const cols = [_]root.Column{
    .{ .name = "j", .type = .jsonb },
    .{ .name = "s", .type = .json },
    .{ .name = "t", .type = .text },
    .{ .name = "n", .type = .int4 },
};

const Row = [cols.len]?[]const u8;

/// The row the tables run over.
const row0: Row = .{
    "{\"a\": 1, \"b\": [1, 2, \"x\"], \"c\": {\"d\": null}}",
    "{\"a\":1, \"a\":2, \"b\" : [1,  2]}",
    "x",
    "1",
};

fn run(src: []const u8, row: Row) !?[]const u8 {
    var d: root.Diagnostic = .{};
    var e = root.compile(testing.allocator, src, &cols, &d) catch |err| {
        std.debug.print("{s}: {t} ({s})\n", .{ src, err, d.reason });
        return err;
    };
    defer e.deinit(testing.allocator);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const got = try e.text(arena.allocator(), .{ .values = &row });
    return if (got) |s| try testing.allocator.dupe(u8, s) else null;
}

fn expectOver(want: ?[]const u8, src: []const u8, row: Row) !void {
    const got = try run(src, row);
    defer if (got) |s| testing.allocator.free(s);
    errdefer std.debug.print("{s}: {?s}\n", .{ src, got });
    if (want) |w| try testing.expectEqualStrings(w, got orelse "NULL") else try testing.expectEqual(@as(?[]const u8, null), got);
}

fn expectAll(cases: []const struct { []const u8, ?[]const u8 }) !void {
    for (cases) |c| try expectOver(c[1], c[0], row0);
}

/// An error while computing, or one of a literal read while compiling.
fn expectErrors(cases: []const struct { []const u8, anyerror }) !void {
    for (cases) |c| {
        errdefer std.debug.print("{s}\n", .{c[0]});
        const got = run(c[0], row0);
        if (got) |s| {
            if (s) |x| testing.allocator.free(x);
        } else |_| {}
        try testing.expectError(c[1], got);
    }
}

fn with(j: ?[]const u8, s: ?[]const u8, t: ?[]const u8) Row {
    return .{ j, s, t, "1" };
}

test "canonical text: keys deduplicated last-wins, sorted by length then bytes; the server's spacing" {
    try expectAll(&.{
        .{ "'{\"b\": 1, \"a\": 2, \"aa\": 3, \"a\": 4}'::jsonb", "{\"a\": 4, \"b\": 1, \"aa\": 3}" },
        .{ "'[1,2,{\"x\":[]},{}]'::jsonb", "[1, 2, {\"x\": []}, {}]" },
        .{ "'{\"b\":{\"z\":1,\"y\":{\"y\":2,\"y\":3}}}'::jsonb", "{\"b\": {\"y\": {\"y\": 3}, \"z\": 1}}" },
        .{ "'{}'::jsonb", "{}" },
        .{ "'[]'::jsonb", "[]" },
        .{ "' \t\n\rtrue \n'::jsonb", "true" },
        .{ "'null'::jsonb", "null" },
        .{ "j::text", "{\"a\": 1, \"b\": [1, 2, \"x\"], \"c\": {\"d\": null}}" },
        .{ "s::jsonb", "{\"a\": 2, \"b\": [1, 2]}" },
        .{ "s::jsonb::text", "{\"a\": 2, \"b\": [1, 2]}" },
        .{ "'{\"a\":1, \"a\":2}'::jsonb::json", "{\"a\": 2}" },
        .{ "'[1,2]'::text::jsonb", "[1, 2]" },
    });
}

test "canonical text: numbers keep their numeric text" {
    try expectAll(&.{
        .{ "'1.0E+2'::jsonb", "100" },
        .{ "'1.50e0'::jsonb", "1.50" },
        .{ "'-0.0'::jsonb", "0.0" },
        .{ "'-0'::jsonb", "0" },
        .{ "'1e-3'::jsonb", "0.001" },
        .{ "'2E2'::jsonb", "200" },
        .{ "'-12345678901234567890.50'::jsonb", "-12345678901234567890.50" },
        .{ "'[0.10, 1e1, 10e-1]'::jsonb", "[0.10, 10, 1.0]" },
    });
}

test "canonical text: strings de-escaped, escaped again as escape_json does" {
    try expectAll(&.{
        .{ "'\"\\u0041\\n\\u00e9\\/\"'::jsonb", "\"A\\n\u{e9}/\"" },
        .{ "'\"\\u0001\\u001f\\u007f\\b\\f\\r\\t\\\"\\\\\"'::jsonb", "\"\\u0001\\u001f\u{7f}\\b\\f\\r\\t\\\"\\\\\"" },
        .{ "'\"\\ud83d\\ude00\"'::jsonb", "\"\u{1F600}\"" },
        .{ "'\"\\uD83D\\uDE00\"'::jsonb", "\"\u{1F600}\"" },
        .{ "'\"\u{e9}\"'::jsonb", "\"\u{e9}\"" },
        .{ "'{\"\\u0061\":1, \"a\":2}'::jsonb", "{\"a\": 2}" },
    });
}

test "json is kept as written; a jsonb cast prints it again" {
    try expectAll(&.{
        .{ "'{\"a\":1,  \"a\":2}'::json", "{\"a\":1,  \"a\":2}" },
        .{ "s", "{\"a\":1, \"a\":2, \"b\" : [1,  2]}" },
        .{ "s::text", "{\"a\":1, \"a\":2, \"b\" : [1,  2]}" },
        .{ "' [1] '::json", " [1] " },
        // json_in checks the escapes, it does not de-escape them
        .{ "'\"\\u0000\"'::json", "\"\\u0000\"" },
        .{ "'\"\\ud800\"'::json", "\"\\ud800\"" },
        .{ "'[1, 2]'::jsonb::json::jsonb", "[1, 2]" },
    });
}

test "input errors are 22P02 (22P05 for \\u0000), as the server's" {
    // a literal is read while compiling
    for ([_][]const u8{
        "'{'",         "'01'",         "'1.'",          "'.5'",          "'tru'",                "'TRUE'",        "'[1,]'",
        "'{\"a\" 1}'", "'{\"a\":1,}'", "''",            "'1 2'",         "'\"\\x\"'",            "'nul'",         "'1e'",
        "'-'",         "'+1'",         "'\"\\u0000\"'", "'\"\\ud800\"'", "'\"\\uD800\\u0041\"'", "'\"\\ude00\"'", "'1x'",
        "'[1]]'",      "'{1:2}'",      "'\"\\u12\"'",
    }) |lit| {
        var buf: [64]u8 = undefined;
        const src = try std.mem.print(&buf, "{s}::jsonb", .{lit});
        try testing.expectError(error.InvalidLiteral, root.compile(testing.allocator, src, &cols, null));
    }
    for ([_][]const u8{ "'{'", "'[1,]'", "'\"\\x\"'", "'\"\\u12\"'" }) |lit| {
        var buf: [64]u8 = undefined;
        const src = try std.mem.print(&buf, "{s}::json", .{lit});
        try testing.expectError(error.InvalidLiteral, root.compile(testing.allocator, src, &cols, null));
    }
    // a value of a row while computing: a control character in a string, a lone surrogate, a zero
    for ([_][]const u8{ "\"a\tb\"", "\"\\ud800\"", "\"\\u0000\"", "[1,", "\"\x01\"" }) |v| {
        try testing.expectError(error.InvalidText, run("t::jsonb", with(null, null, v)));
        try testing.expectError(error.InvalidText, run("jsonb_typeof(j)", with(v, null, null)));
    }
    try testing.expectError(error.InvalidText, run("s::text", with(null, "{\"a\" 1}", null)));
    try testing.expectError(error.InvalidText, run("t::json", with(null, null, "\"a\nb\"")));
    try expectOver("\"\\ud800\"", "t::json", with(null, null, "\"\\ud800\""));
}

test "what stands between the tokens, and what ends a number, is checked: 22P02" {
    for ([_][]const u8{ "[1;2]", "{\"a\":1;\"b\":2}", "{xa\":1}", "{\"a\"x1}", "[1.]", "[1e]", "[1e+]", "[1_]", "[1\u{e9}]", "[true_]" }) |v| {
        errdefer std.debug.print("{s}\n", .{v});
        try testing.expectError(error.InvalidText, run("t::jsonb", with(null, null, v)));
        try testing.expectError(error.InvalidText, run("t::json", with(null, null, v)));
        try expectOver("f", "t IS JSON", with(null, null, v));
    }
}

test "a token that is none is reported before a number past numeric, as the server reads ahead" {
    for ([_][]const u8{ "[1e99999999999x]", "[1e99999999999_]", "[1e99999999999\u{e9}]", "[1e99999999999 x]", "[1e99999999999 ;1]", "[1e99999999999 \"\\x\"]", "[1e99999999999 1.]", "1e99999999999\u{b}", "[1e99999999999true]", "[1e99999999999 true_]", "[1e99999999999 true\u{e9}]" }) |v| {
        errdefer std.debug.print("{s}\n", .{v});
        try testing.expectError(error.InvalidText, run("t::jsonb", with(null, null, v)));
    }
    // a token that may not stand there is found after the number is read
    for ([_][]const u8{ "[1e99999999999 1]", "[1e99999999999 \"a\"]", "[1e99999999999, \"\\u0000\"]", "[1e99999999999 {]", "1e99999999999 ", "[1e99999999999", "[1e99999999999 1e2000]", "[1e99999999999 true]" }) |v| {
        errdefer std.debug.print("{s}\n", .{v});
        try testing.expectError(error.OutOfRange, run("t::jsonb", with(null, null, v)));
    }
}

test "surrogates: the ends of their ranges, and nothing between a pair" {
    try expectOver("\"\u{10000}\"", "t::jsonb", with(null, null, "\"\\ud800\\udc00\""));
    try expectOver("\"\u{10ffff}\"", "t::jsonb", with(null, null, "\"\\udbff\\udfff\""));
    for ([_][]const u8{ "\"\\ud800\\ud83d\\ude00\"", "\"\\ud83d\\u0041\\ude00\"", "\"\\ud83dA\\ude00\"", "\"\\ud83d\\n\\ude00\"", "\"\\udbff\"", "\"\\udbffx\"" }) |v| {
        errdefer std.debug.print("{s}\n", .{v});
        try testing.expectError(error.InvalidText, run("t::jsonb", with(null, null, v)));
        // `json_in` asks only for four digits
        try expectOver(v, "t::json", with(null, null, v));
    }
    // the last control character, and the first byte that is none of them
    try testing.expectError(error.InvalidText, run("t::json", with(null, null, "\"\x1f\"")));
    try testing.expectError(error.InvalidText, run("t::jsonb", with(null, null, "\"\x1f\"")));
    try expectOver("\" \"", "t::jsonb", with(null, null, "\" \""));
}

test "accessors of json: the blanks around the whole value, an escaped quote on the way, a NULL step" {
    try expectAll(&.{
        .{ "' {\"a\":1} '::json #> '{}'", "{\"a\":1}" },
        .{ "' [1] '::json #> '{}'", "[1]" },
        .{ "' [1] '::json #>> '{}'", "[1]" },
        .{ "'{\"a\":\"x\\\"}\", \"b\":2}'::json -> 'b'", "2" },
        .{ "'{\"a\":\"x\\\\\", \"b\":2}'::json -> 'b'", "2" },
        .{ "'{\"a\":1}'::json #> '{a,NULL}'", null },
        .{ "'{\"a\":1}'::json #>> '{NULL}'", null },
        // containers of two kinds contain each other never
        .{ "'{\"b\":[1]}'::jsonb @> '{\"b\":{}}'", "f" },
        .{ "'{\"b\":{}}'::jsonb @> '{\"b\":[]}'", "f" },
        .{ "'[[1]]'::jsonb @> '[{}]'", "f" },
        .{ "'[{}]'::jsonb @> '[[]]'", "f" },
    });
    const one: jsonb.Json = .{ .bool = true };
    const list: jsonb.Json = .{ .array = &.{one} };
    try testing.expectEqual(@as(?*const jsonb.Json, null), jsonb.path(&list, &.{ "0", null }));
    try testing.expectError(error.TypeMismatch, root.compile(testing.allocator, "j ?| ARRAY[1]", &cols, null));
    try testing.expectError(error.TypeMismatch, root.compile(testing.allocator, "j #> ARRAY[1]", &cols, null));
}

test "a number past numeric is 22003; past what the module computes, refused" {
    try testing.expectError(error.OutOfRange, run("t::jsonb", with(null, null, "1e99999999999")));
    try testing.expectError(error.Unsupported, run("t::jsonb", with(null, null, "1e1000000")));
    try expectOver("[1000000000000000000000000000000000000000]", "t::jsonb", with(null, null, "[1e39]"));
}

test "nesting deeper than max_depth is refused; max_depth itself is read" {
    const a = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(a);
    defer arena.deinit();
    const deep = try a.alloc(u8, 2 * (jsonb.max_depth + 1));
    defer a.free(deep);
    @memset(deep[0 .. jsonb.max_depth + 1], '[');
    @memset(deep[jsonb.max_depth + 1 ..], ']');
    try testing.expectError(error.Unsupported, jsonb.parse(arena.allocator(), deep, eval.jsonNumber));
    try testing.expectError(error.Unsupported, jsonb.validate(a, deep));
    try testing.expectError(error.Unsupported, jsonb.isJson(a, deep, .value, false));
    const ok = deep[1 .. deep.len - 1];
    const j = try jsonb.parse(arena.allocator(), ok, eval.jsonNumber);
    try testing.expectEqual(ok.len, (try jsonb.print(arena.allocator(), j)).len);
    try jsonb.validate(a, ok);
    // an object nests as deep as an array
    var obj: std.ArrayList(u8) = .empty;
    defer obj.deinit(a);
    for (0..jsonb.max_depth + 1) |_| try obj.appendSlice(a, "{\"a\":");
    try obj.append(a, '1');
    for (0..jsonb.max_depth + 1) |_| try obj.append(a, '}');
    try testing.expectError(error.Unsupported, jsonb.parse(arena.allocator(), obj.items, eval.jsonNumber));
    // the accessors of json read the whole text too
    try testing.expectError(error.Unsupported, jsonb.jsonGet(a, deep, &.{.{ .key = "a" }}, false));
}

test "-> and ->> of jsonb: by key, by index, from the end" {
    try expectAll(&.{
        .{ "j -> 'a'", "1" },
        .{ "j -> 'b'", "[1, 2, \"x\"]" },
        .{ "j -> 'zz'", null },
        .{ "j -> 'b' -> -1", "\"x\"" },
        .{ "j -> 'b' ->> -1", "x" },
        .{ "j -> 'b' -> 3", null },
        .{ "j -> 'b' -> -3", "1" },
        .{ "j -> 'b' -> -4", null },
        .{ "j -> 'b' -> n", "2" },
        .{ "j -> 'b' -> 1::int2", "2" },
        .{ "j ->> 'c'", "{\"d\": null}" },
        .{ "j -> 'c' ->> 'd'", null },
        .{ "j -> 'c' -> 'd'", "null" },
        .{ "j ->> 'a'", "1" },
        .{ "j -> 0", null },
        .{ "j -> 'b' -> 'a'", null },
        .{ "'5'::jsonb -> 0", "5" },
        .{ "'5'::jsonb -> -1", "5" },
        .{ "'5'::jsonb -> 1", null },
        .{ "'\"a\"'::jsonb ->> 0", "a" },
        .{ "'\"a\"'::jsonb -> 'a'", null },
        .{ "'{\"a\":\"\\u00e9\\n\"}'::jsonb ->> 'a'", "\u{e9}\n" },
        .{ "'[true]'::jsonb ->> 0", "true" },
        .{ "j -> NULL", null },
        .{ "j -> t", null },
        .{ "j -> 'a' IS NULL", "f" },
    });
    try expectOver(null, "j -> 'a'", with(null, null, null));
}

test "#> and #>> of jsonb: a path of keys and indexes" {
    try expectAll(&.{
        .{ "j #> '{b,1}'", "2" },
        .{ "j #>> '{b,2}'", "x" },
        .{ "j #> '{}'", "{\"a\": 1, \"b\": [1, 2, \"x\"], \"c\": {\"d\": null}}" },
        .{ "j #>> '{}'", "{\"a\": 1, \"b\": [1, 2, \"x\"], \"c\": {\"d\": null}}" },
        .{ "'\"x\"'::jsonb #>> '{}'", "x" },
        .{ "'\"x\"'::jsonb #> '{}'", "\"x\"" },
        .{ "'null'::jsonb #>> '{}'", null },
        .{ "'null'::jsonb #> '{}'", "null" },
        .{ "j #> '{c,d}'", "null" },
        .{ "j #>> '{c,d}'", null },
        .{ "j #> '{b,-1}'", "\"x\"" },
        .{ "j #> '{b,x}'", null },
        .{ "j #> '{b,1x}'", null },
        .{ "j #> '{b,\" 1\"}'", "2" },
        .{ "j #> '{b,+1}'", "2" },
        .{ "j #> '{a,NULL}'", null },
        .{ "j #> '{\"NULL\"}'", null },
        .{ "j #> ARRAY['b','0']", "1" },
        .{ "j #> ARRAY['b', t]", null },
        .{ "j #> ARRAY['c', 'd', 'e']", null },
        .{ "'[1,2]'::jsonb #> '{-2147483648}'", null },
        .{ "'[1,2]'::jsonb #> '{-2}'", "1" },
        .{ "'[1,2]'::jsonb #> '{99999999999}'", null },
        .{ "'5'::jsonb #> '{0}'", null },
        .{ "j #> '{ b , 0 }'", "1" },
        .{ "j #> '{\"b\",\"0\"}'::text[]", "1" },
        .{ "j #> NULL", null },
    });
}

test "-> ->> #> #>> of json: the text as written, the last of equal keys" {
    try expectAll(&.{
        .{ "s -> 'a'", "2" },
        .{ "s -> 'b'", "[1,  2]" },
        .{ "s -> 'b' -> 1", "2" },
        .{ "s -> 'b' -> -1", "2" },
        .{ "s ->> 'b'", "[1,  2]" },
        .{ "s -> 'zz'", null },
        .{ "s #> '{b,0}'", "1" },
        .{ "s #>> '{b,0}'", "1" },
        .{ "s #> '{}'", "{\"a\":1, \"a\":2, \"b\" : [1,  2]}" },
        .{ "'{\"a\" : {\"x\": \"\\u0041\"} }'::json -> 'a'", "{\"x\": \"\\u0041\"}" },
        .{ "'{\"a\" : {\"x\": \"\\u0041\"} }'::json -> 'a' ->> 'x'", "A" },
        .{ "'[1, \"x\\u00e9\"]'::json ->> -1", "x\u{e9}" },
        .{ "'[1, \"x\\u00e9\"]'::json -> -1", "\"x\\u00e9\"" },
        .{ "'\"\\u0041\"'::json -> 0", null },
        .{ "'\"\\u0041\"'::json #>> '{}'", "A" },
        .{ "' 12.0 '::json #> '{}'", " 12.0" },
        .{ "' 12.0 '::json #>> '{}'", " 12.0" },
        .{ "' null '::json #>> '{}'", null },
        .{ "'{\"a\":1}'::json ->> 'b'", null },
        .{ "'{\"a\":null}'::json ->> 'a'", null },
        .{ "'{\"a\":null}'::json -> 'a'", "null" },
        .{ "'{\"a\":{\"b\":1}, \"a\":{\"c\":2}}'::json #> '{a,b}'", "1" },
        .{ "'{\"a\":{\"b\":1}, \"a\":{\"c\":2}}'::json #> '{a,c}'", "2" },
        .{ "'{\"a\":{\"b\":1}, \"a\":5}'::json #> '{a,b}'", "1" },
        .{ "'[[1,2],[3]]'::json #> '{1,0}'", "3" },
        .{ "'[[1,2],[3]]'::json #>> '{0}'", "[1,2]" },
        .{ "s -> NULL", null },
    });
    // the whole text is read, its strings de-escaped: an error anywhere counts
    try testing.expectError(error.InvalidText, run("s -> 'a'", with(null, "{\"a\":1, \"b\":\"\\u0000\"}", null)));
    try testing.expectError(error.InvalidText, run("s ->> 0", with(null, "[1, \"\\ud800\"]", null)));
    try expectOver("1", "s -> 'a'", with(null, "{\"a\":1}", null));
}

test "?, ?| and ?&: a key of an object, a string of an array" {
    try expectAll(&.{
        .{ "j ? 'a'", "t" },
        .{ "j ? 'd'", "f" },
        .{ "j ? 'x'", "f" },
        .{ "j -> 'b' ? 'x'", "t" },
        .{ "'[\"a\", 1]'::jsonb ? 'a'", "t" },
        .{ "'[\"a\", 1]'::jsonb ? '1'", "f" },
        .{ "'\"a\"'::jsonb ? 'a'", "t" },
        .{ "'1'::jsonb ? '1'", "f" },
        .{ "'{\"a\":1}' ? 'a'", "t" },
        .{ "j ? t", "f" },
        .{ "j ? NULL", null },
        .{ "j ?| '{b,zz}'", "t" },
        .{ "j ?| '{zz}'", "f" },
        .{ "j ?| '{}'", "f" },
        .{ "j ?& '{}'", "t" },
        .{ "j ?& '{a,b,c}'", "t" },
        .{ "j ?& '{a,zz}'", "f" },
        .{ "j ?& ARRAY['a', NULL]", "t" },
        .{ "j ?| ARRAY[NULL, 'a']", "t" },
        .{ "j ?| ARRAY[t]", "f" },
        .{ "j ?& '{\"a\", \"b\"}'::text[]", "t" },
        .{ "j ?| NULL", null },
    });
}

test "@> and <@: containment as JsonbDeepContains has it" {
    try expectAll(&.{
        .{ "j @> '{\"a\":1}'", "t" },
        .{ "j @> '{\"a\":1.0}'", "t" },
        .{ "j @> '{\"b\":[2]}'", "t" },
        .{ "j @> '{\"b\":[2,2,1]}'", "t" },
        .{ "j @> '{\"b\":[3]}'", "f" },
        .{ "j @> '{\"c\":{}}'", "t" },
        .{ "j @> '{\"c\":{\"d\":null}}'", "t" },
        .{ "j @> '{\"c\":{\"d\":1}}'", "f" },
        .{ "j @> '{}'", "t" },
        .{ "j @> '[]'", "f" },
        .{ "j @> '{\"b\":\"x\"}'", "f" },
        .{ "'[1,2,[3]]'::jsonb @> '[3]'", "f" },
        .{ "'[1,2,[3]]'::jsonb @> '[[3]]'", "t" },
        .{ "'[1,2,[3]]'::jsonb @> '[[]]'", "t" },
        .{ "'[1,2]'::jsonb @> '1'", "t" },
        .{ "'[1,2]'::jsonb @> '3'", "f" },
        .{ "'1'::jsonb @> '[1]'", "f" },
        .{ "'1'::jsonb @> '1.00'", "t" },
        .{ "'\"a\"'::jsonb @> '\"a\"'", "t" },
        .{ "'[]'::jsonb @> '{}'", "f" },
        .{ "'[{\"a\":1,\"b\":2}]'::jsonb @> '[{\"a\":1}]'", "t" },
        .{ "'[{\"a\":1}]'::jsonb @> '[{\"a\":1,\"b\":2}]'", "f" },
        .{ "'{\"a\":1}' <@ j", "t" },
        .{ "j <@ '{\"a\":1}'", "f" },
        .{ "j <@ j", "t" },
        .{ "j @> NULL", null },
        .{ "s::jsonb @> '{\"a\":2}'", "t" },
    });
}

test "jsonb_typeof and json_typeof" {
    try expectAll(&.{
        .{ "jsonb_typeof(j)", "object" },
        .{ "jsonb_typeof(j -> 'b')", "array" },
        .{ "jsonb_typeof(j -> 'b' -> 2)", "string" },
        .{ "jsonb_typeof(j -> 'a')", "number" },
        .{ "jsonb_typeof('false')", "boolean" },
        .{ "jsonb_typeof(j #> '{c,d}')", "null" },
        .{ "jsonb_typeof(j -> 'zz')", null },
        .{ "jsonb_typeof(NULL)", null },
        .{ "json_typeof(s)", "object" },
        .{ "json_typeof(' [ ] ')", "array" },
        .{ "json_typeof(' -1e5 ')", "number" },
        .{ "json_typeof('\"\\ud800\"')", "string" },
        .{ "json_typeof(s -> 'b' -> 0)", "number" },
        .{ "json_typeof('null')", "null" },
        .{ "json_typeof('true')", "boolean" },
        .{ "json_typeof(j::json)", "object" },
    });
}

test "IS JSON: kinds, unique keys, negation" {
    try expectAll(&.{
        .{ "'{\"a\":1}' IS JSON", "t" },
        .{ "'abc' IS JSON", "f" },
        .{ "'' IS JSON", "f" },
        .{ "'[1]' IS JSON OBJECT", "f" },
        .{ "'[1]' IS JSON ARRAY", "t" },
        .{ "'1' IS JSON SCALAR", "t" },
        .{ "'1' IS JSON VALUE", "t" },
        .{ "'{}' IS JSON SCALAR", "f" },
        .{ "'{\"a\":1,\"a\":2}' IS JSON WITH UNIQUE KEYS", "f" },
        .{ "'{\"a\":1,\"a\":2}' IS JSON WITHOUT UNIQUE KEYS", "t" },
        .{ "'{\"a\":1,\"a\":2}' IS JSON OBJECT WITH UNIQUE", "f" },
        .{ "'{\"a\":1,\"\\u0061\":2}' IS JSON WITH UNIQUE KEYS", "f" },
        .{ "'[{\"a\":1,\"a\":2}]' IS JSON WITH UNIQUE KEYS", "f" },
        .{ "'[{\"a\":1},{\"a\":2}]' IS JSON WITH UNIQUE KEYS", "t" },
        .{ "'\"\\ud800\"' IS JSON", "t" },
        .{ "'\"\\ud800\"' IS JSON WITH UNIQUE KEYS", "f" },
        .{ "t IS JSON", "f" },
        .{ "t IS NOT JSON", "t" },
        .{ "t IS NOT JSON ARRAY", "t" },
        .{ "NULL::text IS JSON", null },
        .{ "j IS JSON OBJECT WITH UNIQUE KEYS", "t" },
        .{ "j IS JSON SCALAR", "f" },
        .{ "j -> 'a' IS JSON SCALAR", "t" },
        .{ "s IS JSON WITH UNIQUE KEYS", "f" },
        .{ "s IS JSON OBJECT", "t" },
        .{ "s IS NOT JSON WITH UNIQUE KEYS", "t" },
        .{ "NOT t IS JSON", "t" },
    });
}

test "equality and order of jsonb: the server's rank of kinds, counts before members" {
    try expectAll(&.{
        .{ "'{\"a\":1, \"b\":2}'::jsonb = '{\"b\":2,\"a\":1}'", "t" },
        .{ "'1.0'::jsonb = '1'", "t" },
        .{ "'\"a\"'::jsonb = '\"b\"'", "f" },
        .{ "'\"a\"'::jsonb <> '\"a\"'", "f" },
        .{ "'[1,2]'::jsonb < '[1,3]'", "t" },
        .{ "'[1,2,3]'::jsonb > '[9]'", "t" },
        .{ "'{}'::jsonb > '[1,2]'", "t" },
        .{ "'{\"a\":1}'::jsonb < '{\"a\":2}'", "t" },
        .{ "'{\"a\":1}'::jsonb < '{\"a\":1, \"b\":0}'", "t" },
        .{ "'true'::jsonb > '1'", "t" },
        .{ "'1'::jsonb > '\"a\"'", "t" },
        .{ "'\"a\"'::jsonb > 'null'", "t" },
        .{ "'false'::jsonb < 'true'", "t" },
        .{ "'[null]'::jsonb < '[false]'", "t" },
        // a raw scalar is below an array, except an empty one
        .{ "'true'::jsonb > '[]'", "t" },
        .{ "'true'::jsonb < '[0]'", "t" },
        .{ "'null'::jsonb < '[]'", "f" },
        .{ "'1'::jsonb < '{}'", "t" },
        .{ "'[]'::jsonb < '{}'", "t" },
        .{ "'[]'::jsonb >= '[]'", "t" },
        .{ "j = j", "t" },
        .{ "j <= s::jsonb", "f" },
        .{ "j IS DISTINCT FROM NULL", "t" },
        .{ "'1'::jsonb IS DISTINCT FROM '1.00'", "f" },
        .{ "'1'::jsonb IN ('2', '1.0')", "t" },
        .{ "'1'::jsonb = ANY (ARRAY['2'::jsonb, '1'])", "t" },
        .{ "greatest('1'::jsonb, '2', 'true')", "true" },
        .{ "least('1'::jsonb, '[]', '{}')", "[]" },
        .{ "nullif('1'::jsonb, '1.0')", null },
        .{ "nullif(j, '{}')", "{\"a\": 1, \"b\": [1, 2, \"x\"], \"c\": {\"d\": null}}" },
        .{ "coalesce(NULL, j -> 'a')", "1" },
        .{ "CASE WHEN j ? 'a' THEN j -> 'b' ELSE '[]' END", "[1, 2, \"x\"]" },
        .{ "j = NULL", null },
    });
}

test "the order of strings is the collation's: refused, equality is not" {
    try expectErrors(&.{
        .{ "'\"a\"'::jsonb < '\"b\"'", error.Unsupported },
        .{ "'{\"a\":1}'::jsonb < '{\"b\":1}'", error.Unsupported },
        .{ "'{\"aa\":1}'::jsonb > '{\"b\":1}'", error.Unsupported },
        .{ "'[\"x\"]'::jsonb >= '[\"y\"]'", error.Unsupported },
        .{ "greatest('\"a\"'::jsonb, '\"b\"')", error.Unsupported },
    });
    // decided before a string is compared, or by equal strings
    try expectAll(&.{
        .{ "'[\"x\", 1]'::jsonb < '[\"x\", 2]'", "t" },
        .{ "'[1, \"x\"]'::jsonb < '[2, \"y\"]'", "t" },
        .{ "'\"a\"'::jsonb <= '\"a\"'", "t" },
        .{ "'{\"a\":1}'::jsonb = '{\"b\":1}'", "f" },
    });
    // the order itself, below the comparison
    const a = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(a);
    defer arena.deinit();
    const x = try jsonb.parse(arena.allocator(), "[1, \"a\"]", eval.jsonNumber);
    const y = try jsonb.parse(arena.allocator(), "[1, \"b\"]", eval.jsonNumber);
    try testing.expectEqual(jsonb.Order.collation, try jsonb.order(arena.allocator(), x, y));
    try testing.expectEqual(jsonb.Order.eq, try jsonb.order(arena.allocator(), x, x));
}

test "|| of jsonb, its casts to scalars and comparison of json are refused or the server's errors" {
    try expectAll(&.{
        .{ "j::text || 'x'", "{\"a\": 1, \"b\": [1, 2, \"x\"], \"c\": {\"d\": null}}x" },
        .{ "s || 'x'", "{\"a\":1, \"a\":2, \"b\" : [1,  2]}x" },
        .{ "j || t", "{\"a\": 1, \"b\": [1, 2, \"x\"], \"c\": {\"d\": null}}x" },
    });
    for ([_]struct { []const u8, anyerror }{
        .{ "j || '{\"x\":1}'", error.Unsupported },
        .{ "j || j", error.Unsupported },
        .{ "j || 'abc'", error.Unsupported },
        .{ "j::int4", error.Unsupported },
        .{ "j::numeric", error.Unsupported },
        .{ "j::bool", error.Unsupported },
        .{ "'1'::jsonb::int4", error.Unsupported },
        .{ "n::jsonb", error.TypeMismatch },
        .{ "s = s", error.TypeMismatch },
        .{ "s IN ('1')", error.TypeMismatch },
        .{ "'{\"a\":1}' -> 'a'", error.TypeMismatch },
        .{ "'{\"a\":1}' @> '{\"a\":1}'", error.TypeMismatch },
        .{ "j -> 1::int8", error.TypeMismatch },
        .{ "t -> 'a'", error.TypeMismatch },
        .{ "n -> 'a'", error.TypeMismatch },
        .{ "j #> t", error.TypeMismatch },
        .{ "t ? 'a'", error.TypeMismatch },
        .{ "j @> t", error.TypeMismatch },
        .{ "j ?| 'a'", error.InvalidLiteral },
        .{ "j #> '{a'", error.InvalidLiteral },
        .{ "j #> '{{a}}'", error.Unsupported },
        .{ "j #> '[1:1]={a}'", error.Unsupported },
        .{ "j ?| '{a\\b}'", error.Unsupported },
        .{ "jsonb_typeof(t)", error.TypeMismatch },
        .{ "json_typeof(j)", error.TypeMismatch },
        .{ "jsonb_typeof(s)", error.TypeMismatch },
        .{ "n IS JSON", error.TypeMismatch },
        .{ "'{' :: jsonb IS JSON", error.InvalidLiteral },
        .{ "json_typeof('{')", error.InvalidLiteral },
        .{ "j IS JSON UNIQUE", error.Syntax },
        .{ "j IS JSON WITH KEYS", error.Syntax },
    }) |c| {
        errdefer std.debug.print("{s}\n", .{c[0]});
        try testing.expectError(c[1], root.compile(testing.allocator, c[0], &cols, null));
    }
}

test "a jsonb column: a NULL, an invalid text, its type" {
    try expectOver(null, "j", with(null, null, null));
    try expectOver(null, "j ? 'a'", with(null, null, null));
    try expectOver("t", "j IS NULL", with(null, null, null));
    try expectOver("[1, {\"a\": 2}]", "j", with("[1,{\"a\":2}]", null, null));
    try testing.expectError(error.InvalidText, run("j", with("{", null, null)));
    var e = try root.compile(testing.allocator, "j -> 'a'", &cols, null);
    defer e.deinit(testing.allocator);
    try testing.expectEqual(root.Type.jsonb, e.type);
    var f = try root.compile(testing.allocator, "s ->> 'a'", &cols, null);
    defer f.deinit(testing.allocator);
    try testing.expectEqual(root.Type.text, f.type);
    var g = try root.compile(testing.allocator, "s #> '{a}'", &cols, null);
    defer g.deinit(testing.allocator);
    try testing.expectEqual(root.Type.json, g.type);
}

test "the text array of a path: quoted and unquoted elements, NULL, blanks" {
    const a = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(a);
    defer arena.deinit();
    const got = try jsonb.textArray(arena.allocator(), "{ a , \"b c\", NULL, \"NULL\", \"x\\\"y\", \"\" }");
    try testing.expectEqual(@as(usize, 6), got.len);
    try testing.expectEqualStrings("a", got[0].?);
    try testing.expectEqualStrings("b c", got[1].?);
    try testing.expectEqual(@as(?[]const u8, null), got[2]);
    try testing.expectEqualStrings("NULL", got[3].?);
    try testing.expectEqualStrings("x\"y", got[4].?);
    try testing.expectEqualStrings("", got[5].?);
    try testing.expectEqual(@as(usize, 0), (try jsonb.textArray(arena.allocator(), " {} ")).len);
    for ([_][]const u8{ "", "{", "a", "{a,}", "{,a}", "{a}x", "{\"a}", "{a b}x" }) |s| {
        errdefer std.debug.print("{s}\n", .{s});
        try testing.expectError(error.InvalidText, jsonb.textArray(arena.allocator(), s));
    }
}
