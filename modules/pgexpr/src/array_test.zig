// SPDX-License-Identifier: MIT

//! Arrays: what the module refuses and the server answers, the errors by name, and the
//! values the vectors (`testdata/vectors.tsv`) do not hold. Expected values are
//! PostgreSQL 17.12's.

const std = @import("std");
const testing = std.testing;
const root = @import("root.zig");
const array = @import("array.zig");
const tz = @import("tz");

const cols = [_]root.Column{
    .{ .name = "i", .type = .int4 },
    .{ .name = "l", .type = .int8 },
    .{ .name = "t", .type = .text },
    .{ .name = "ia", .type = .int4_array },
    .{ .name = "la", .type = .int8_array },
    .{ .name = "ta", .type = .text_array },
    .{ .name = "va", .type = .varchar_array },
    .{ .name = "za", .type = .timestamptz_array },
    .{ .name = "jb", .type = .jsonb },
    .{ .name = "u", .type = .other },
};
const Row = [cols.len]?[]const u8;
const row0: Row = .{ "2", "3", "b", "{1,2,3}", "{4,5}", "{a,b}", "{b,c}", "{\"2026-01-01 10:00:00+00\"}", "{\"b\": [1, 2]}", "{x}" };

fn run(src: []const u8, row: Row, zone: ?*const tz.Zone) !?[]const u8 {
    var e = try root.compile(testing.allocator, src, &cols, null);
    defer e.deinit(testing.allocator);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const got = try e.text(arena.allocator(), .{ .values = &row, .time_zone = zone });
    return if (got) |s| try testing.allocator.dupe(u8, s) else null;
}

fn expect(want: ?[]const u8, src: []const u8) !void {
    errdefer std.debug.print("{s}\n", .{src});
    const got = try run(src, row0, null);
    defer if (got) |s| testing.allocator.free(s);
    if (want) |w| try testing.expectEqualStrings(w, got orelse "NULL") else try testing.expectEqual(@as(?[]const u8, null), got);
}

fn expectFail(want: anyerror, src: []const u8) !void {
    errdefer std.debug.print("{s}\n", .{src});
    const got = run(src, row0, null) catch |e| return testing.expectEqual(want, e);
    if (got) |s| {
        std.debug.print("answered {s}\n", .{s});
        testing.allocator.free(s);
    }
    return error.Answered;
}

test "what the server answers and the module refuses, never answers differently" {
    for ([_][]const u8{
        // joining and changing arrays
        "ia || 4",                                 "4 || ia",                                "ia || ia",                                        "ia || '{4}'",
        "ta || 'x'",                               "array_append(ia, 4)",                    "array_cat(ia, ia)",                               "array_remove(ia, 1)",
        "array_replace(ia, 1, 2)",                 "array_positions(ia, 1)",                 "trim_array(ia, 1)",                               "array_fill(1, ARRAY[2])",
        "string_to_array(t, ',')",                 "array_prepend(1, ia)",
        // slices, arrays of arrays, a subquery
                          "ia[1:2]",                                         "ia[:2]",
        "ia[2:]",                                  "ia[:]",                                  "ARRAY[[1,2],[3,4]]",                              "ARRAY[ia]",
        "ARRAY[ARRAY[1]]",                         "ARRAY[ia]::int[]",                       "ARRAY[ia]::text[]",                               "ARRAY(SELECT 1)",
        "i = ANY (SELECT 1)",
        // element types the module has no arrays of
                             "'{1}'::float8[]",                        "'{1}'::double precision[]",                       "ARRAY[1]::float8[]",
        "'{1}'::json[]",                           "ARRAY['1'::json]",                       "'{a}'::uuid[]",                                   "ARRAY[u]",
        // two types the server may bring together
        "coalesce(ia, la)",                        "CASE WHEN i = 1 THEN ia ELSE la END",    "coalesce(ta, va)",
        // `t` may be a character varying: beside text[] the server refuses it then
                                       "ta = ARRAY[t]",
        "ta @> ARRAY[t]",                          "va && ARRAY[t]",                         "ARRAY[t] = ARRAY[t]",                             "nullif(ta, ARRAY[t])",
        "ta = ARRAY[coalesce(t, 'a')]",            "ta = ARRAY[CASE WHEN i = 1 THEN t END]", "ta = ARRAY[CASE WHEN i = 1 THEN 'a' ELSE t END]", "ta = ARRAY[va[1]]",
        "ta = ARRAY[nullif(t, 'a')]",              "ta = ARRAY['a'::varchar]",               "ta = CASE WHEN i = 1 THEN ARRAY[t] END",          "ta = ARRAY[(ARRAY[t])[1]]",
        // the order of texts
        "ta < ta",                                 "t < ANY (ta)",                           "t > ALL ('{a}')",                                 "greatest(ta, '{a}')",
        "ta BETWEEN '{a}' AND '{b}'",
        // a column only tested for null
                     "u[1]",                                   "cardinality(u)",                                  "u @> '{x}'",
        "i = ANY (u)",                             "array_to_string(u, ',')",                "jb #> u",                                         "array_position(u, 'x')",
        "u = ANY ('{x}')",                         "jb[1]",                                  "concat(VARIADIC ta)",
        // casts of a jsonb to a scalar, an infinite time, a number past what the module computes
                                    "ARRAY[jb]::int[]",
        "ARRAY['1'::jsonb]::bool[]",               "za = '{infinity}'",                      "'{1e1000000}'::numeric[]",                        "'{1}'::int ARRAY[1][1]",
        // the server's 54000
        "ia[1][1][1][1][1][1][1]",                 "ia[u]",                                  "ia = u",                                          "u = ia",
        "i = ANY (WITH x AS (SELECT 1) SELECT 1)", "ta = ARRAY[i::varchar]",                 "i = ANY (ARRAY[ia])::text",
    }) |src| {
        errdefer std.debug.print("{s}\n", .{src});
        try testing.expectError(error.Unsupported, root.compile(testing.allocator, src, &cols, null));
    }
    // LIKE ANY is the operator ~~ with ANY
    for ([_][]const u8{ "t LIKE ANY (ta)", "t ~~ ANY (ta)" }) |src|
        try testing.expectError(error.Syntax, root.compile(testing.allocator, src, &cols, null));
}

test "a text known not to be a character varying goes beside text[]" {
    try expect("t", "ta @> ARRAY[lower(t)]");
    try expect("t", "ta @> ARRAY[t]::text[]");
    try expect("t", "ta @> ARRAY[t::text]");
    try expect("t", "ta @> (CASE WHEN i = 2 THEN ARRAY[t] END)::text[]");
    try expect("t", "ta @> ARRAY['a' || t, 'a'] = false");
    try expect("t", "ta @> ARRAY[ta[2]]");
    try expect("t", "va @> ARRAY[t]::varchar[]");
    try expect("t", "va::text[] && ta");
}

test "types that do not go together" {
    for ([_][]const u8{
        "ia = la",                     "ta = va",             "ia = 1",                 "ia @> 1",                 "ia && t",            "jb && jb",              "'{1}' && '{1}'",
        "i[1]",                        "t[1]",                "('{1}')[1]",             "ia[t]",                   "ia[true]",           "ia::int",               "i::int[]",
        "ia::date[]",                  "i = ANY (i)",         "i = ANY (ta)",           "ia = ANY ('{1}')",        "coalesce(ia, 1)",    "cardinality(i)",        "cardinality('{1}')",
        "cardinality(ia, 1)",          "array_length(ia)",    "array_length(ia, l)",    "array_position(ia, ia)",  "array_position(ia)", "array_position(ta, 1)", "array_position(ia, 1, l)",
        "array_to_string('{1}', ',')", "array_to_string(ia)", "array_to_string(ia, 1)", "jb #> ia",                "jb ?| ia",           "ARRAY[]",               "(ARRAY[])",
        "ARRAY[1, true]",              "va = ARRAY['x']",     "nullif(ta, va)",         "ia + 1",                  "-ia",                "NOT ia",                "ia LIKE '1'",
        "ARRAY[1, true]::text[] = ia", "ia = ARRAY[t]",       "ARRAY[t] = ia",          "i = ANY (ARRAY[])::text", "jb::int[]",          "ARRAY[jb]::int",        "i::json",
        "'1'::json::int",              "i::time",             "time '10:00'::date",
    }) |src| {
        errdefer std.debug.print("{s}\n", .{src});
        try testing.expectError(error.TypeMismatch, root.compile(testing.allocator, src, &cols, null));
    }
    for ([_][]const u8{ "ARRAY[1,'a']", "(ARRAY[1,'a'])", "i = ANY (ARRAY[1,'a'])::text", "'{1'::int[]", "ia = '{x}'", "i = ANY ('{x}')", "ia['x']", "ARRAY['x']::int[]", "'[0:2147483646]={1}'::int[]", "'[1:1]x{1}'::int[]", "'1,2'::int[]", "''::int[]", "'{{}{}}'::int[]", "array_position('{x}', 1)" }) |src| {
        errdefer std.debug.print("{s}\n", .{src});
        try testing.expectError(error.InvalidLiteral, root.compile(testing.allocator, src, &cols, null));
    }
    for ([_][]const u8{ "ia[]", "ia[1", "ia[1)", "a : b", "'{1}'::int ARRAY[]", "'{1}'::int[1.5]", "'{1}'::int[x]", "'{1}'::int[\"3\"]", "'{1}'::int['3']", "timestamp without time zone 20260101", "timestamp with time zone[] '{1}'" }) |src| {
        errdefer std.debug.print("{s}\n", .{src});
        const e = root.compile(testing.allocator, src, &cols, null);
        if (std.mem.eql(u8, src, "a : b")) try testing.expectError(error.UnknownColumn, e) else try testing.expectError(error.Syntax, e);
    }
}

test "a refusal by its reason" {
    for ([_]struct { []const u8, []const u8 }{
        .{ "ta = va", "text[] beside character varying[]" },
        .{ "i @> '1'", "an operator of jsonb or of arrays" },
        .{ "ARRAY[ia]", "an array of arrays" },
        .{ "ARRAY[ia, i]", "an array of arrays" },
    }) |c| {
        errdefer std.debug.print("{s}\n", .{c[0]});
        var d: root.Diagnostic = .{};
        if (root.compile(testing.allocator, c[0], &cols, &d)) |ok| {
            var e = ok;
            e.deinit(testing.allocator);
            return error.Answered;
        } else |_| try testing.expectEqualStrings(c[1], d.reason);
    }
}

test "equality and order of arrays, a NULL and the dimensions counted" {
    try expect("t", "ARRAY[]::int[] = '{}'");
    try expect(null, "array_ndims(ARRAY[]::int[])");
    try expect("f", "'{1}'::int[] = '{NULL}'");
    try expect("f", "'{NULL}'::int[] = '{1}'");
    try expect("t", "'{{1}}'::int[] < '{1,1}'");
    // strings of a jsonb are equal by their bytes, their order is the collation's
    try expect("f", "ARRAY['\"a\"'::jsonb] = ARRAY['\"b\"'::jsonb]");
    // a list of arrays is compared one by one, and none after the first that decides
    try expect("t", "ia IN ('{1,2,3}', ('{1' || '')::int[])");
    try expectFail(error.InvalidText, "ia IN ('{4}', ('{1' || '')::int[])");
    try expect("1", "('{{{{{{1}}}}}}'::int[])[1][1][1][1][1][1]");
}

test "a cast behind an array is one of the array, not of what it was written with" {
    try expect("{2}", "ARRAY[1.5]::int[]::text[]");
    try expect("{1,2}", "ARRAY[1,2]::text");
    try expect("t", "ta @> ARRAY[CASE WHEN i = 2 THEN 'a' ELSE lower('b') END]");
    try expect("t", "ARRAY[t] = '{b}'");
}

test "ANY and ALL widen as the operator does: a date past every timestamp is no error" {
    try expect("f", "timestamp '2026-01-01' = ANY ('{5874897-01-01}'::date[])");
    try expect("t", "timestamp '2026-01-01' < ANY ('{5874897-01-01}'::date[])");
    try expect("t", "timestamp '2026-01-01' < ALL ('{5874897-01-01,2026-01-02}'::date[])");
    try expect("f", "timestamp '2026-01-01' > ALL ('{5874897-01-01}'::date[])");
    try expect("f", "timestamp '2026-01-01' = ANY (ARRAY[date '5874897-01-01'])");
    try expect("t", "timestamp '2026-01-01' < ALL (ARRAY[date '5874897-01-01', date '2026-01-02'])");
    // brought together by the list or by a cast, it is one (22008)
    try expectFail(error.OutOfRange, "timestamp '2026-01-01' IN (date '5874897-01-01', date '2026-01-02')");
    try expectFail(error.OutOfRange, "timestamp '2026-01-01' = ANY (ARRAY[date '5874897-01-01', timestamp '2026-01-01'])");
    try expectFail(error.OutOfRange, "('{294277-01-01}'::date[])::timestamp[]");
    const berlin = tz.full.find("Europe/Berlin").?;
    const got = (try run("timestamptz '2026-01-01 00:00+00' < ALL ('{5874897-01-01,2026-01-02}'::date[])", row0, berlin)).?;
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("t", got);
    try expect("t", "t <> ANY ('{b,c}')");
}

test "an item of IN that reads a column inside an array waits for its turn" {
    try expect("t", "true IN (true, false, 1 = ANY (ARRAY[1 / (i - 2)]))");
    try expect("t", "true IN (true, false, 1 / (i - 2) = ANY ('{1}'))");
    try expectFail(error.DivisionByZero, "false IN (true, true, 1 = ANY (ARRAY[1 / (i - 2)]))");
    try expectFail(error.DivisionByZero, "false IN (true, true, 1 / (i - 2) = ANY ('{1}'))");
}

test "the depth of an array counts for what is around it" {
    var buf: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try w.writeAll("t = ANY (ARRAY[t");
    for (0..root.max_depth - 2) |_| try w.writeAll("||t");
    try w.writeAll("])");
    var e = try root.compile(testing.allocator, w.buffered()["t = ANY (".len .. w.end - 1], &cols, null);
    e.deinit(testing.allocator);
    try testing.expectError(error.TooDeep, root.compile(testing.allocator, w.buffered(), &cols, null));
    // one level less fits: no cast stands where the types agree
    for ([_][2][]const u8{ .{ "t = ANY (ARRAY[t", "])" }, .{ "array_position(ARRAY[t", "], t)" } }) |c| {
        w.end = 0;
        try w.writeAll(c[0]);
        for (0..root.max_depth - 3) |_| try w.writeAll("||t");
        try w.writeAll(c[1]);
        var fits = try root.compile(testing.allocator, w.buffered(), &cols, null);
        fits.deinit(testing.allocator);
    }
}

test "a sign before a cast is not the literal's" {
    try expect("-2147483649", "-2147483648::bigint - 1");
    try expect("-9223372036854775809", "-9223372036854775808::numeric - 1");
    try expect("-9223372.036854775808", "-9223372036854775808::numeric / 1000000000000");
    try testing.expectError(error.TypeMismatch, root.compile(testing.allocator, "ia @> ARRAY[-2147483648::bigint]", &cols, null));
    try expect("f", "la @> ARRAY[-2147483648::bigint]");
    // parentheses alone leave it one
    try expectFail(error.OutOfRange, "-(2147483648) - 1");
}

test "errors while computing, by name" {
    try expectFail(error.InvalidText, "('{1' || '')::int[]");
    try expectFail(error.InvalidText, "('{x}' || '')::int[]");
    try expectFail(error.OutOfRange, "('{40000}' || '')::int2[]");
    // out of place before out of range
    try expectFail(error.InvalidText, "('{{1}99999}' || '')::int2[]");
    try expectFail(error.OutOfRange, "'{40000}'::int[]::int2[]");
    try expectFail(error.OutOfRange, "ia[9000000000]");
    // the server's 0A000, 22004, 2202E and 54000
    try expectFail(error.Unsupported, "array_position('{{1}}'::int[], 1)");
    try expectFail(error.Unsupported, "array_position(ia, 1, NULL)");
    try expectFail(error.Unsupported, "array_position(ia, NULL, NULL) IS NULL AND array_position('{NULL}'::int[], NULL, NULL) IS NULL");
    try expectFail(error.Unsupported, "('[2:0]={1}' || '')::int[]");
    try expectFail(error.Unsupported, "('{{{{{{{1}}}}}}}' || '')::int[]");
    try expect(null, "array_position(ia, NULL, NULL)");
}

test "a timestamptz in an array: read and written in the session's zone" {
    const prague = tz.full.find("Europe/Prague").?;
    const got = (try run("'{2026-03-29 12:00,NULL}'::timestamptz[]", row0, prague)).?;
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("{\"2026-03-29 12:00:00+02\",NULL}", got);
    // without one, only what needs none
    try expectFail(error.Unsupported, "'{2026-03-29 12:00}'::timestamptz[]");
    try expectFail(error.Unsupported, "za::text");
    try expect("1", "cardinality(za)");
    try expect("t", "za @> '{2026-01-01 11:00+01}'");
    // a literal that is wrong anywhere is wrong before any row
    try testing.expectError(error.InvalidLiteral, root.compile(testing.allocator, "za = '{2026-13-01 10:00+01}'", &cols, null));
}

test "IS NULL of an array column does not read the array" {
    var row = row0;
    row[3] = "{broken";
    const a = (try run("ia IS NULL", row, null)).?;
    defer testing.allocator.free(a);
    try testing.expectEqualStrings("f", a);
    const b = (try run("ia IS NOT NULL", row, null)).?;
    defer testing.allocator.free(b);
    try testing.expectEqualStrings("t", b);
    try testing.expectError(error.InvalidText, run("cardinality(ia)", row, null));
    // of any other column, what is no value is an error (the server has no such row)
    row[0] = "x";
    try testing.expectError(error.InvalidText, run("i IS NULL", row, null));
    // a row shorter than its columns
    var e = try root.compile(testing.allocator, "ia IS NULL", &cols, null);
    defer e.deinit(testing.allocator);
    try testing.expectError(error.Unsupported, e.text(testing.allocator, .{ .values = row[0..3] }));
}

test "the type of an expression, and its value" {
    for ([_]struct { []const u8, root.Type }{
        .{ "ARRAY[1,2]", .int4_array },               .{ "ARRAY[i,l]", .int8_array },          .{ "ARRAY[1,2.5]", .numeric_array },    .{ "ARRAY['a']", .text_array },
        .{ "ARRAY['a']::varchar[]", .varchar_array }, .{ "ia[1]", .int4 },                     .{ "ta[1]", .text },                    .{ "va[1]", .text },
        .{ "ia::text[]", .text_array },               .{ "ia::varchar(1)[]", .varchar_array }, .{ "coalesce(ia, '{}')", .int4_array }, .{ "ia @> ia", .bool },
        .{ "array_dims(ia)", .text },                 .{ "array_position(ia, 1)", .int4 },     .{ "ARRAY[]::date[]", .date_array },    .{ "nullif(va, '{}')", .varchar_array },
    }) |c| {
        errdefer std.debug.print("{s}\n", .{c[0]});
        var e = try root.compile(testing.allocator, c[0], &cols, null);
        defer e.deinit(testing.allocator);
        try testing.expectEqual(c[1], e.type);
    }
    var e = try root.compile(testing.allocator, "'[0:1][2:2]={{1},{NULL}}'::int[]", &cols, null);
    defer e.deinit(testing.allocator);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const x = (try e.value(arena.allocator(), .{ .values = &row0 })).array;
    try testing.expectEqual(root.Type.int4, x.elem);
    try testing.expectEqualSlices(u32, &.{ 2, 1 }, x.dims);
    try testing.expectEqualSlices(i32, &.{ 0, 2 }, x.lower);
    try testing.expectEqual(@as(i64, 1), x.upper(0));
    try testing.expectEqual(@as(i64, 1), x.items[0].int);
    try testing.expect(x.items[1] == .null);
    try testing.expectEqual(@as(i64, 1), x.get(&.{ .{ .int = 0 }, .{ .int = 2 } }).?.int);
    try testing.expect(x.get(&.{ .{ .int = 0 }, .{ .int = 1 } }) == null);
    try testing.expect(x.get(&.{ .{ .int = 2 }, .{ .int = 2 } }) == null);
    try testing.expect(x.get(&.{.{ .int = 0 }}) == null);
}

test "a numeric constant array survives more than one computation" {
    var e = try root.compile(testing.allocator, "('{1.50,2.25}'::numeric[])[i] * 2", &cols, null);
    defer e.deinit(testing.allocator);
    for (0..3) |_| {
        var arena: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        try testing.expectEqualStrings("4.50", (try e.text(arena.allocator(), .{ .values = &row0 })).?);
    }
}

test "an array takes what it took back when memory runs out" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn f(gpa: std.mem.Allocator) !void {
            var e = try root.compile(gpa, "array_to_string(ARRAY[i, 7]::text[], ',') = '2,7' AND ia @> '{1}' AND l = ANY (ia) AND ('{1.5}'::numeric[])[1] > 1", &cols, null);
            defer e.deinit(gpa);
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            _ = try e.value(arena.allocator(), .{ .values = &row0 });
        }
    }.f, .{});
}
