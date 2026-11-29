// SPDX-License-Identifier: MIT
//! The independent review of the NaN/null campaign (RV1): one test per finding, the answers derived by hand from the
//! rule (SPEC § Reference roles: polars' semantics by default, pandas behind `nan_is_missing` or an explicit option).

const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const fm = @import("frame.zig");
const vb = @import("verbs.zig");
const lfn = @import("listfn.zig");
const st = @import("structure_test.zig");
const Value = df.Value;
const Frame = df.Frame;
const nan = std.math.nan(f64);
const inf = std.math.inf(f64);

fn fl(x: f64) Value {
    return .{ .float = x };
}

fn one(a: std.mem.Allocator, ty: df.ColumnType, cells: []const Value) !Frame {
    const cols = try a.dupe(df.Column, &.{.{ .name = "x", .type = ty }});
    const data = try a.dupe(df.ColumnData, &.{try fm.columnFromCells(a, cells)});
    return .{ .columns = cols, .data = data, .len = cells.len };
}

// 1 ───────────────────────────────────────────────────────────────────────────

test "fx1-1: fill_null(mean) of an instant column over float storage holding a NaN or an inf has nothing to fill with (no panic)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_]df.ColumnType{ .timestamp, .duration, .time }) |ty| {
        const f = try one(a, ty, &.{ fl(1.0e6), fl(nan), .null });
        const g = try df.fillNull(a, f, .{ .strategy = .mean });
        try testing.expect(g.cell(2, "x").? == .null);
        const h = try one(a, ty, &.{ fl(1.0e6), fl(inf), .null });
        try testing.expect((try df.fillNull(a, h, .{ .strategy = .mean })).cell(2, "x").? == .null);
    }
}

// 2 ───────────────────────────────────────────────────────────────────────────

test "fx1-2: expanding min/max over an all-NaN prefix is NaN, then the numbers (as the rolling window)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try one(a, .float, &.{ fl(nan), fl(nan), fl(3), fl(1) });
    const mn = try df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .expanding = .{ .func = .min } } });
    try st.expectCol(mn, "o", &.{ fl(nan), fl(nan), fl(3), fl(1) });
    const mx = try df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .expanding = .{ .func = .max } } });
    try st.expectCol(mx, "o", &.{ fl(nan), fl(nan), fl(3), fl(3) });
}

// 4 ───────────────────────────────────────────────────────────────────────────

test "fx1-4: a null join key matches nothing by default (polars); nulls_equal = true, or nan_is_missing, makes null match null (pandas)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const l = try st.mk(a, &.{ .{ .name = "k", .type = .int }, .{ .name = "l", .type = .int } }, &.{
        &.{ .{ .int = 1 }, .{ .int = 10 } },
        &.{ .null, .{ .int = 20 } },
    });
    const r = try st.mk(a, &.{ .{ .name = "k", .type = .int }, .{ .name = "r", .type = .int } }, &.{
        &.{ .null, .{ .int = 7 } },
        &.{ .{ .int = 1 }, .{ .int = 8 } },
    });
    try testing.expectEqual(@as(usize, 1), (try df.join(a, l, r, .{ .on = "k", .how = .inner })).len);
    try testing.expectEqual(@as(usize, 2), (try df.join(a, l, r, .{ .on = "k", .how = .inner, .nulls_equal = true })).len);
    try testing.expectEqual(@as(usize, 2), (try df.join(a, l, r, .{ .on = "k", .how = .inner, .nan_is_missing = true })).len);
}

// 5 ───────────────────────────────────────────────────────────────────────────

test "fx1-5: bin_*: a NaN is the greatest value (polars), a null has no bin; nan_is_missing drops the NaN" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // polars 2.1.0 (FX1-probe.py), x = [1, NaN, 2, null, 5, 9]: bin_intervals([2, 6]) -> [a, c, b, null, b, c],
    // bin_quantiles([0.5]) -> [a, b, a, null, b, b], bin_ranks([0.5]) -> [a, b, a, null, a, b], bin_intervals(2) -> [a, b, a, null, b, b].
    const f = try one(a, .float, &.{ fl(1), fl(nan), fl(2), .null, fl(5), fl(9) });
    const i = try df.binIntervals(a, f, .{ .col = "x", .out = "o", .breaks = .{ .at = &.{ .{ .float = 2 }, .{ .float = 6 } } } });
    try st.expectCol(i, "o", &.{ .{ .int = 0 }, .{ .int = 2 }, .{ .int = 1 }, .null, .{ .int = 1 }, .{ .int = 2 } });
    const q = try df.binQuantiles(a, f, .{ .col = "x", .out = "o", .quantiles = .{ .at = &.{0.5} } });
    try st.expectCol(q, "o", &.{ .{ .int = 0 }, .{ .int = 1 }, .{ .int = 0 }, .null, .{ .int = 1 }, .{ .int = 1 } });
    const rk = try df.binRanks(a, f, .{ .col = "x", .out = "o", .ranks = .{ .at = &.{0.5} } });
    try st.expectCol(rk, "o", &.{ .{ .int = 0 }, .{ .int = 1 }, .{ .int = 0 }, .null, .{ .int = 0 }, .{ .int = 1 } });
    const c = try df.binIntervals(a, f, .{ .col = "x", .out = "o", .breaks = .{ .count = 2 } });
    try st.expectCol(c, "o", &.{ .{ .int = 0 }, .{ .int = 1 }, .{ .int = 0 }, .null, .{ .int = 1 }, .{ .int = 1 } });
    // pandas: the NaN is missing: no bin; the ranks count 1, 2, 5, 9 (cut after round(0.5 * 4) = 2).
    const p = try df.binRanks(a, f, .{ .col = "x", .out = "o", .ranks = .{ .at = &.{0.5} }, .nan_is_missing = true });
    try st.expectCol(p, "o", &.{ .{ .int = 0 }, .null, .{ .int = 0 }, .null, .{ .int = 1 }, .{ .int = 1 } });
}

// 6 ───────────────────────────────────────────────────────────────────────────

test "fx1-6: arith with overflow = widen: UInt32 * UInt32 is an exact UInt64, also past Int64" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{.{ .name = "u", .type = .uint32 }}, &.{&.{.{ .int = 4294967295 }}});
    const r = try df.arith(a, f, f, .mul, .{ .overflow = .widen });
    try testing.expectEqual(df.ColumnType.uint64, r.columnType("u").?);
    // 4294967295^2 = 18446744065119617025 < 2^64
    try testing.expectEqual(@as(u64, 18446744065119617025), r.cell(0, "u").?.uint);
}

// 7 ───────────────────────────────────────────────────────────────────────────

test "fx1-7 (withdrawn): an expression of Int64 cells and a NaN is already a Float64 column (polars supertype)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{ .{ .name = "c", .type = .bool }, .{ .name = "i", .type = .int } }, &.{
        &.{ .{ .bool = true }, .{ .int = 1 } },
        &.{ .{ .bool = false }, .{ .int = 2 } },
    });
    const cond: df.Expr = .{ .col = "c" };
    const ie: df.Expr = .{ .col = "i" };
    const ne: df.Expr = .{ .lit = fl(nan) };
    const pick: df.Expr = .{ .if_else = .{ .cond = &cond, .then = &ie, .otherwise = &ne } };
    const g = try df.mutate(a, f, &.{.{ .out = "o", .expr = pick }});
    try testing.expectEqual(df.ColumnType.float, g.columnType("o").?);
    try st.expectCol(g, "o", &.{ fl(1), fl(nan) });
}

// 8 ───────────────────────────────────────────────────────────────────────────

fn nullsFrame(a: std.mem.Allocator) !Frame {
    // k: 1 1 2   x: 1, null | null | 5, NaN ... group 1 = {1, null}, group 2 = {null}
    return st.mk(a, &.{ .{ .name = "k", .type = .int }, .{ .name = "x", .type = .float } }, &.{
        &.{ .{ .int = 1 }, fl(1) },
        &.{ .{ .int = 1 }, .null },
        &.{ .{ .int = 2 }, .null },
    });
}

fn checkNullsSkipped(a: std.mem.Allocator, r: Frame) !void {
    // group 1 = {1, null}: mean 1 (not 0.5), count 1, min 1, max 1, sum 1; group 2 = {null}: mean null, count 0, min null, sum 0.
    try testing.expectEqual(@as(f64, 1), r.cell(0, "mean").?.float);
    try testing.expectEqual(@as(i64, 1), r.cell(0, "count").?.int);
    try testing.expectEqual(@as(f64, 1), r.cell(0, "min").?.float);
    try testing.expectEqual(@as(f64, 1), r.cell(0, "max").?.float);
    try testing.expectEqual(@as(f64, 1), r.cell(0, "sum").?.float);
    try testing.expect(r.cell(1, "mean").? == .null);
    try testing.expectEqual(@as(i64, 0), r.cell(1, "count").?.int);
    try testing.expect(r.cell(1, "min").? == .null);
    try testing.expectEqual(@as(f64, 0), r.cell(1, "sum").?.float);
    _ = a;
}

test "fx1-8: every aggregation but first/last skips a null whatever skip_na says (polars); first/last follow skip_na" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try nullsFrame(a);
    const aggs = [_]df.AggCol{
        .{ .src = "x", .out = "mean", .func = .mean },
        .{ .src = "x", .out = "count", .func = .count },
        .{ .src = "x", .out = "min", .func = .min },
        .{ .src = "x", .out = "max", .func = .max },
        .{ .src = "x", .out = "sum", .func = .sum },
    };
    for ([_]bool{ false, true }) |skip| {
        const spec: df.AggregateSpec = .{ .group_by = &.{"k"}, .aggs = &aggs, .skip_na = skip };
        try checkNullsSkipped(a, try df.aggregate(a, f, spec));
        try checkNullsSkipped(a, try vb.test_hooks.aggregateCells(a, f, spec));
    }
    // first/last return the cell as it is by default (polars), the first/last non-missing one with skip_na (pandas).
    const g = try st.mk(a, &.{ .{ .name = "k", .type = .int }, .{ .name = "x", .type = .float } }, &.{
        &.{ .{ .int = 1 }, .null },
        &.{ .{ .int = 1 }, fl(4) },
    });
    const fl_aggs = [_]df.AggCol{ .{ .src = "x", .out = "first", .func = .first }, .{ .src = "x", .out = "last", .func = .last } };
    const d = try df.aggregate(a, g, .{ .group_by = &.{"k"}, .aggs = &fl_aggs });
    try testing.expect(d.cell(0, "first").? == .null);
    try testing.expectEqual(@as(f64, 4), d.cell(0, "last").?.float);
    const s = try df.aggregate(a, g, .{ .group_by = &.{"k"}, .aggs = &fl_aggs, .skip_na = true });
    try testing.expectEqual(@as(f64, 4), s.cell(0, "first").?.float);
}

// 9 ───────────────────────────────────────────────────────────────────────────

test "fx1-9: a rolling nunique counts every NaN as one value" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try one(a, .float, &.{ fl(nan), fl(nan), fl(1) });
    const r = try df.window(a, f, .{ .value_col = "x", .out = "o", .op = .{ .rolling = .{ .window = 3, .func = .nunique, .min_periods = 1 } } });
    try st.expectCol(r, "o", &.{ fl(1), fl(1), fl(2) });
}

// 10 ──────────────────────────────────────────────────────────────────────────

test "fx1-10: a list key holding a NaN and one holding a null are one key under nan_is_missing, two by default" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cells = [_]Value{
        try lfn.makeList(a, &.{fl(nan)}),
        try lfn.makeList(a, &.{.null}),
        try lfn.makeList(a, &.{fl(1)}),
    };
    const f = try one(a, .list, &cells);
    const aggs = [_]df.AggCol{.{ .src = "x", .out = "n", .func = .size }};
    try testing.expectEqual(@as(usize, 3), (try df.aggregate(a, f, .{ .group_by = &.{"x"}, .aggs = &aggs })).len);
    try testing.expectEqual(@as(usize, 2), (try df.aggregate(a, f, .{ .group_by = &.{"x"}, .aggs = &aggs, .nan_is_missing = true })).len);
}

// 11 ──────────────────────────────────────────────────────────────────────────

test "fx1-11: quantile defaults are polars' nearest; pandas' linear is asked for" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try one(a, .float, &.{ fl(1), fl(2), fl(3), fl(4) });
    // h = 3 * 0.4 = 1.2: nearest picks the order statistic 2, linear 2.2.
    const q = try df.quantiles(a, f, .{ .qs = &.{0.4} });
    try testing.expectEqual(@as(f64, 2), q.cell(0, "x").?.float);
    const ql = try df.quantiles(a, f, .{ .qs = &.{0.4}, .interpolation = .linear });
    try testing.expectApproxEqAbs(@as(f64, 2.2), ql.cell(0, "x").?.float, 1e-12);
    // pivot: one cell holding all four values
    const p = try st.mk(a, &.{ .{ .name = "r", .type = .int }, .{ .name = "c", .type = .int }, .{ .name = "v", .type = .float } }, &.{
        &.{ .{ .int = 1 }, .{ .int = 1 }, fl(1) },
        &.{ .{ .int = 1 }, .{ .int = 1 }, fl(2) },
        &.{ .{ .int = 1 }, .{ .int = 1 }, fl(3) },
        &.{ .{ .int = 1 }, .{ .int = 1 }, fl(4) },
    });
    const pv = try df.pivot(a, p, .{ .row_key = "r", .col_key = "c", .value_col = "v", .agg = .quantile, .q = 0.4 });
    try testing.expectEqual(@as(f64, 2), pv.columnAt(1).get(0).float);
    const pl = try df.pivot(a, p, .{ .row_key = "r", .col_key = "c", .value_col = "v", .agg = .quantile, .q = 0.4, .interpolation = .linear });
    try testing.expectApproxEqAbs(@as(f64, 2.2), pl.columnAt(1).get(0).float, 1e-12);
}

// 12 ──────────────────────────────────────────────────────────────────────────

test "fx1-12: under nan_is_missing the group key comes back null whichever of NaN/null came first" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const aggs = [_]df.AggCol{.{ .src = "x", .out = "n", .func = .size }};
    for ([_][2]Value{ .{ fl(nan), .null }, .{ .null, fl(nan) } }) |pair| {
        const f = try one(a, .float, &pair);
        const g = try df.aggregate(a, f, .{ .group_by = &.{"x"}, .aggs = &aggs, .nan_is_missing = true });
        try testing.expectEqual(@as(usize, 1), g.len);
        try testing.expect(g.cell(0, "x").? == .null);
    }
}

// 13 ──────────────────────────────────────────────────────────────────────────

test "fx1-13: corr leaves out a row whose cell is no number (text in a boxed column), it does not poison the pair" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{ .{ .name = "x", .type = .float }, .{ .name = "y", .type = .float } }, &.{
        &.{ fl(1), fl(2) },
        &.{ fl(2), fl(4) },
        &.{ .{ .text = "a" }, fl(6) },
        &.{ fl(4), fl(8) },
    });
    const r = try df.corr(a, f, .{});
    try testing.expectApproxEqAbs(@as(f64, 1), r.cell(0, "y").?.float, 1e-12);
}

// 14 ──────────────────────────────────────────────────────────────────────────

test "fx1-14 (withdrawn): a NaN written as the null text under nan_is_missing is quoted exactly as a null is" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fn_ = try one(a, .float, &.{ fl(1), fl(nan) });
    const fnull = try one(a, .float, &.{ fl(1), .null });
    for ([_]df.CsvQuote{ .necessary, .always, .non_numeric, .never }) |q| {
        for ([_][]const u8{ "", "NA" }) |nt| {
            var aw: std.Io.Writer.Allocating = .init(a);
            try df.writeCsv(a, &aw.writer, fn_, .{ .nan_is_missing = true, .quote_style = q, .null_text = nt });
            var bw: std.Io.Writer.Allocating = .init(a);
            try df.writeCsv(a, &bw.writer, fnull, .{ .quote_style = q, .null_text = nt });
            try testing.expectEqualStrings(bw.written(), aw.written());
        }
    }
}

// 18 ──────────────────────────────────────────────────────────────────────────

test "fx1-18: a quantile next to an infinity is that infinity, not NaN" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try one(a, .float, &.{ fl(1), fl(inf), fl(inf) });
    const q = try df.quantiles(a, f, .{ .qs = &.{ 0.75, 1 }, .interpolation = .linear });
    // h = 2 * 0.75 = 1.5 between inf and inf: inf
    try testing.expectEqual(inf, q.cell(0, "x").?.float);
    const g = try one(a, .float, &.{ fl(-inf), fl(-inf), fl(1) });
    const q2 = try df.quantiles(a, g, .{ .qs = &.{0.25}, .interpolation = .linear });
    try testing.expectEqual(-inf, q2.cell(0, "x").?.float);
}
