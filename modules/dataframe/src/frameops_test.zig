// SPDX-License-Identifier: MIT
//! `frameops.zig` on hand-built tables: frame arithmetic, `compare`, `dot`,
//! `interpolate`, `groupByDynamic`, `upsample`. Expected cells from pandas' and polars'
//! documented behaviour (not run here).

const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const st = @import("structure_test.zig");
const Value = df.Value;
const mk = st.mk;
const expectCol = st.expectCol;

fn i(x: i64) Value {
    return .{ .int = x };
}
fn fl(x: f64) Value {
    return .{ .float = x };
}
fn t(x: []const u8) Value {
    return .{ .text = x };
}
fn ts(s: []const u8) Value {
    return .{ .int = df.parseIsoTimestamp(s).? };
}

test "arith between frames and with a scalar" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try mk(a, &.{ .{ .name = "a", .type = .int }, .{ .name = "b", .type = .float } }, &.{ &.{ i(1), fl(1.5) }, &.{ i(2), .null } });
    const g = try mk(a, &.{ .{ .name = "a", .type = .int }, .{ .name = "c", .type = .int } }, &.{ &.{ i(10), i(1) }, &.{ i(20), .null }, &.{ i(30), .null } });
    const s = try df.arith(a, f, g, .add, .{});
    try testing.expectEqual(@as(usize, 3), s.columns.len);
    try testing.expectEqual(df.ColumnType.int, s.columns[0].type);
    try expectCol(s, "a", &.{ i(11), i(22), .null });
    try expectCol(s, "b", &.{ .null, .null, .null });
    try expectCol(s, "c", &.{ .null, .null, .null });
    const z = try df.arith(a, f, g, .add, .{ .fill_value = i(0) });
    try expectCol(z, "a", &.{ i(11), i(22), i(30) });
    try expectCol(z, "b", &.{ fl(1.5), .null, .null });
    try expectCol(z, "c", &.{ i(1), .null, .null });
    const d = try df.arith(a, f, g, .div, .{});
    try testing.expectEqual(df.ColumnType.float, d.columns[0].type);
    try expectCol(d, "a", &.{ fl(0.1), fl(0.1), .null });
    try testing.expectError(error.BadArgument, df.arith(a, f, g, .eq, .{}));

    const h = try mk(a, &.{ .{ .name = "a", .type = .int }, .{ .name = "t", .type = .text } }, &.{ &.{ i(1), t("x") }, &.{ i(2), t("y") } });
    const m = try df.arithScalar(a, h, .mul, i(2), .{});
    try expectCol(m, "a", &.{ i(2), i(4) });
    try expectCol(m, "t", &.{ t("x"), t("y") });
    try expectCol(try df.arithScalar(a, h, .sub, i(10), .{ .reverse = true }), "a", &.{ i(9), i(8) });
}

test "compare and dot" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols: []const df.Column = &.{ .{ .name = "a", .type = .int }, .{ .name = "b", .type = .text } };
    const f = try mk(a, cols, &.{ &.{ i(1), t("x") }, &.{ i(2), t("y") }, &.{ i(3), t("z") } });
    const g = try mk(a, cols, &.{ &.{ i(1), t("x") }, &.{ i(5), t("y") }, &.{ i(3), t("w") } });
    const c = try df.compare(a, f, g);
    try testing.expectEqual(@as(usize, 5), c.columns.len);
    try expectCol(c, "row", &.{ i(1), i(2) });
    try expectCol(c, "a_self", &.{ i(2), .null });
    try expectCol(c, "a_other", &.{ i(5), .null });
    try expectCol(c, "b_self", &.{ .null, t("z") });
    try expectCol(c, "b_other", &.{ .null, t("w") });
    try testing.expectEqual(@as(usize, 0), (try df.compare(a, f, f)).len);
    try testing.expectError(error.SchemaMismatch, df.compare(a, f, try df.reverse(a, try df.take(a, f, &.{0}))));

    const p = try mk(a, &.{ .{ .name = "p", .type = .int }, .{ .name = "q", .type = .int } }, &.{ &.{ i(1), i(2) }, &.{ i(3), i(4) } });
    const q = try mk(a, &.{.{ .name = "r", .type = .int }}, &.{ &.{i(5)}, &.{i(6)} });
    try expectCol(try df.dot(a, p, q), "r", &.{ fl(17), fl(39) });
    try testing.expectError(error.SchemaMismatch, df.dot(a, p, try df.take(a, q, &.{0})));
}

test "interpolate: linear and nearest, by position or by a column" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try mk(a, &.{.{ .name = "y", .type = .int }}, &.{ &.{i(1)}, &.{.null}, &.{i(3)}, &.{.null} });
    try expectCol(try df.interpolate(a, f, .{ .col = "y" }), "y", &.{ fl(1), fl(2), fl(3), .null });
    const n = try mk(a, &.{.{ .name = "y", .type = .int }}, &.{ &.{i(1)}, &.{.null}, &.{.null}, &.{i(4)} });
    try expectCol(try df.interpolate(a, n, .{ .col = "y", .method = .nearest, .out = "z" }), "z", &.{ fl(1), fl(1), fl(4), fl(4) });
    const b = try mk(a, &.{ .{ .name = "x", .type = .float }, .{ .name = "y", .type = .float } }, &.{ &.{ fl(0), fl(0) }, &.{ fl(1), .null }, &.{ fl(10), fl(10) }, &.{ .null, .null } });
    try expectCol(try df.interpolate(a, b, .{ .col = "y", .by = "x" }), "y", &.{ fl(0), fl(1), fl(10), .null });
    const tm = try mk(a, &.{ .{ .name = "t", .type = .timestamp }, .{ .name = "y", .type = .float } }, &.{
        &.{ ts("2024-01-01T00:00:00Z"), fl(0) },
        &.{ ts("2024-01-01T06:00:00Z"), .null },
        &.{ ts("2024-01-02T00:00:00Z"), fl(4) },
    });
    try expectCol(try df.interpolate(a, tm, .{ .col = "y", .by = "t" }), "y", &.{ fl(0), fl(1), fl(4) });
}

test "groupByDynamic and upsample" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try mk(a, &.{ .{ .name = "t", .type = .timestamp }, .{ .name = "k", .type = .text }, .{ .name = "v", .type = .int } }, &.{
        &.{ ts("2024-01-01T00:10:00Z"), t("a"), i(1) },
        &.{ ts("2024-01-01T00:50:00Z"), t("b"), i(2) },
        &.{ ts("2024-01-01T01:05:00Z"), t("a"), i(3) },
        &.{ ts("2024-01-01T02:30:00Z"), t("a"), i(4) },
        &.{ .null, t("a"), i(100) },
    });
    const g = try df.groupByDynamic(a, f, .{ .index = "t", .every = "1h", .aggs = &.{.{ .src = "v", .out = "s", .func = .sum }} });
    try expectCol(g, "t", &.{ ts("2024-01-01T00:00:00Z"), ts("2024-01-01T01:00:00Z"), ts("2024-01-01T02:00:00Z") });
    try expectCol(g, "s", &.{ i(3), i(3), i(4) }); // sum of an Int64 is Int64 (polars; W11)
    const gb = try df.groupByDynamic(a, f, .{ .index = "t", .every = "2h", .by = &.{"k"}, .aggs = &.{.{ .src = "v", .out = "n", .func = .count }} });
    try expectCol(gb, "k", &.{ t("a"), t("a"), t("b") });
    try expectCol(gb, "t", &.{ ts("2024-01-01T00:00:00Z"), ts("2024-01-01T02:00:00Z"), ts("2024-01-01T00:00:00Z") });
    try testing.expectError(error.BadArgument, df.groupByDynamic(a, f, .{ .index = "t", .every = "1mo1d", .aggs = &.{} }));

    const d = try mk(a, &.{ .{ .name = "day", .type = .date }, .{ .name = "v", .type = .int } }, &.{ &.{ t("2024-01-03"), i(3) }, &.{ t("2024-01-01"), i(1) }, &.{ t("2024-01-02T12:00"), i(9) } });
    const u = try df.upsample(a, d, .{ .time = "day", .every = "1d" });
    try expectCol(u, "day", &.{ t("2024-01-01"), t("2024-01-02"), t("2024-01-03") });
    try expectCol(u, "v", &.{ i(1), .null, i(3) });
    const m = try df.upsample(a, try mk(a, &.{.{ .name = "t", .type = .timestamp }}, &.{ &.{ts("2024-01-31T00:00:00Z")}, &.{ts("2024-03-31T00:00:00Z")} }), .{ .time = "t", .every = "1mo" });
    try expectCol(m, "t", &.{ ts("2024-01-31T00:00:00Z"), ts("2024-02-29T00:00:00Z"), ts("2024-03-31T00:00:00Z") });
    try testing.expectError(error.BadArgument, df.upsample(a, d, .{ .time = "day", .every = "-1d" }));
}

test "arith: a result column of int and decimal cells reads each int before retagging it (finding MA, D5)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const scale = df.decimal_scale;
    // x holds a decimal and an int cell: the sums are decimal 2.5 and int 3, so the
    // column is decimal and the int result is scaled, not reinterpreted.
    const f = try mk(a, &.{.{ .name = "x", .type = .decimal }}, &.{
        &.{.{ .decimal = 15 * @divExact(scale, 10) }},
        &.{.{ .int = 2 }},
    });
    const g = try mk(a, &.{.{ .name = "x", .type = .int }}, &.{
        &.{.{ .int = 1 }},
        &.{.{ .int = 1 }},
    });
    const r = try df.arith(a, f, g, .add, .{});
    try testing.expectEqual(df.ColumnType.decimal, r.columns[0].type);
    try expectCol(r, "x", &.{ .{ .decimal = 25 * @divExact(scale, 10) }, .{ .decimal = 3 * scale } });
}

test "frame arithmetic overflow: the type never depends on the cells; null, wrap (pandas, polars columns) or widen" {
    // pandas 3.1.0 and polars 2.1.0 (probed 2026-11-29): Int8 127 + 127 is Int8 -2, UInt8 1 - 2
    // is UInt8 255, Int64 max + 1 wraps to min. Before this, a column whose every cell overflowed
    // was declared Float64 (the cells decided).
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try mk(a, &.{
        .{ .name = "b", .type = .int8 },
        .{ .name = "u", .type = .uint8 },
        .{ .name = "q", .type = .int },
    }, &.{&.{ i(127), i(1), i(std.math.maxInt(i64)) }});
    const g = try mk(a, &.{
        .{ .name = "b", .type = .int8 },
        .{ .name = "u", .type = .uint8 },
        .{ .name = "q", .type = .int },
    }, &.{&.{ i(127), i(2), i(1) }});

    const n = try df.arith(a, f, g, .add, .{});
    try testing.expectEqual(df.ColumnType.int8, n.columnType("b").?);
    try testing.expectEqual(Value.null, n.cell(0, "b").?);
    try testing.expectEqual(df.ColumnType.int, n.columnType("q").?);
    try testing.expectEqual(Value.null, n.cell(0, "q").?);
    const ns = try df.arith(a, f, g, .sub, .{});
    try testing.expectEqual(df.ColumnType.uint8, ns.columnType("u").?);
    try testing.expectEqual(Value.null, ns.cell(0, "u").?);

    const w = try df.arith(a, f, g, .add, .{ .overflow = .wrap });
    try testing.expectEqual(df.ColumnType.int8, w.columnType("b").?);
    try testing.expectEqual(@as(i64, -2), w.cell(0, "b").?.int);
    try testing.expectEqual(@as(i64, std.math.minInt(i64)), w.cell(0, "q").?.int);
    const ws = try df.arith(a, f, g, .sub, .{ .overflow = .wrap });
    try testing.expectEqual(@as(i64, 255), ws.cell(0, "u").?.int);

    const x = try df.arith(a, f, g, .add, .{ .overflow = .widen });
    try testing.expectEqual(df.ColumnType.int16, x.columnType("b").?);
    try testing.expectEqual(@as(i64, 254), x.cell(0, "b").?.int);
    try testing.expectEqual(df.ColumnType.int, x.columnType("q").?); // no wider type than Int64
    try testing.expectEqual(Value.null, x.cell(0, "q").?);
    const xs = try df.arith(a, f, g, .sub, .{ .overflow = .widen });
    try testing.expectEqual(df.ColumnType.int16, xs.columnType("u").?); // an unsigned difference is signed
    try testing.expectEqual(@as(i64, -1), xs.cell(0, "u").?.int);
    const xm = try df.arith(a, f, g, .mul, .{ .overflow = .widen });
    try testing.expectEqual(df.ColumnType.int16, xm.columnType("b").?);
    try testing.expectEqual(@as(i64, 16129), xm.cell(0, "b").?.int);
    try testing.expectEqual(df.ColumnType.uint16, xm.columnType("u").?);

    // With a scalar: polars' Int64 literal widens the column, so 127 + 1 is 128 (no overflow);
    // an Int64 column overflows: null, or wrapped.
    const s = try df.arithScalar(a, f, .add, i(1), .{});
    try testing.expectEqual(df.ColumnType.int, s.columnType("b").?);
    try testing.expectEqual(@as(i64, 128), s.cell(0, "b").?.int);
    try testing.expectEqual(Value.null, s.cell(0, "q").?);
    const sw = try df.arithScalar(a, f, .add, i(1), .{ .overflow = .wrap });
    try testing.expectEqual(@as(i64, std.math.minInt(i64)), sw.cell(0, "q").?.int);
}
