// SPDX-License-Identifier: MIT
//! `nan_is_missing` on the verbs the 2026-11-29 campaign left (SPEC § Reference roles, "pandas compatibility
//! options"): pivotMany, pivotKeys, joinAsof, joinWhereIn, mergeOrdered, resample, groupByDynamic, cast, the
//! `cast`/`concat_str` expressions under `Assign.nan_is_missing`, and the format/HTML/LaTeX renderers. Each test runs
//! the verb at the default (polars: a NaN is a value) and with the option (pandas: a NaN is the missing value), on
//! one input whose answer is derived by hand from the two rules.

const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const st = @import("structure_test.zig");
const Value = df.Value;
const Expr = df.Expr;
const nan = std.math.nan(f64);
const hour: i64 = 3_600_000_000;

fn f(x: f64) Value {
    return .{ .float = x };
}
fn i(x: i64) Value {
    return .{ .int = x };
}
fn t(x: []const u8) Value {
    return .{ .text = x };
}
fn isNan(v: ?Value) bool {
    return v != null and v.? == .float and std.math.isNan(v.?.float);
}

test "pivotMany: a NaN row key is the null row key with the option, and every value block keeps its cells" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // r: 1, NaN, null   c: "x" everywhere   v, w: the row's own numbers
    const fr = try st.mk(a, &.{ .{ .name = "r", .type = .float }, .{ .name = "c", .type = .text }, .{ .name = "v", .type = .float }, .{ .name = "w", .type = .float } }, &.{
        &.{ f(1), t("x"), f(10), f(100) },
        &.{ f(nan), t("x"), f(20), f(200) },
        &.{ .null, t("x"), f(30), f(300) },
    });
    const spec: df.PivotManySpec = .{ .row_key = "r", .col_key = "c", .values = &.{ "v", "w" } };
    var opt = spec;
    opt.nan_is_missing = true;
    const p = try df.pivotMany(a, fr, spec);
    const q = try df.pivotMany(a, fr, opt);
    // polars: three row keys (1, NaN, null); pandas: two, the NaN and the null one missing key.
    try testing.expectEqual(@as(usize, 3), p.len);
    try testing.expectEqual(@as(usize, 2), q.len);
    try testing.expectEqual(p.columns.len, q.columns.len);
    // The null row key keeps the cells of every value block (the blocks were joined with null keys unequal,
    // which dropped the second block's cells of that row: fix 2026-11-29).
    var found_p = false;
    for (0..p.len) |ri| {
        if (p.columnAt(0).get(ri) != .null) continue;
        found_p = true;
        try testing.expectEqual(@as(f64, 30), p.columnAt(1).get(ri).asFloat().?);
        try testing.expectEqual(@as(f64, 300), p.columnAt(2).get(ri).asFloat().?);
    }
    try testing.expect(found_p);
    // The missing-key row of the second block is joined to the first one's: its sum is 50 / 500 under the option.
    var found = false;
    for (0..q.len) |ri| {
        if (q.columnAt(0).get(ri) != .null) continue;
        found = true;
        try testing.expectEqual(@as(f64, 50), q.columnAt(1).get(ri).asFloat().?);
        try testing.expectEqual(@as(f64, 500), q.columnAt(2).get(ri).asFloat().?);
    }
    try testing.expect(found);
}

test "pivotKeys: a NaN row or column key is the null key with the option" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fr = try st.mk(a, &.{ .{ .name = "r", .type = .float }, .{ .name = "c", .type = .float }, .{ .name = "v", .type = .float } }, &.{
        &.{ f(1), f(1), f(1) },
        &.{ f(nan), f(nan), f(2) },
        &.{ .null, .null, f(4) },
    });
    const p = try df.pivotKeys(a, fr, .{ .row_keys = &.{"r"}, .col_keys = &.{"c"}, .values = &.{"v"} });
    const q = try df.pivotKeys(a, fr, .{ .row_keys = &.{"r"}, .col_keys = &.{"c"}, .values = &.{"v"}, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 3), p.len);
    try testing.expectEqual(@as(usize, 2), q.len);
    try testing.expectEqual(p.columns.len - 1, q.columns.len);
}

test "pivotKeys: the cells skip a NaN value with the option (delta 2026-11-29)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // One row key, one column key; the values 1 and NaN fall into the one cell.
    const fr = try st.mk(a, &.{ .{ .name = "r", .type = .float }, .{ .name = "c", .type = .text }, .{ .name = "v", .type = .float } }, &.{
        &.{ f(1), t("x"), f(1) },
        &.{ f(1), t("x"), f(nan) },
    });
    // `skip_na`: without it a missing value carries into the sum in both views (pandas `skipna=False`).
    const spec: df.PivotKeysSpec = .{ .row_keys = &.{"r"}, .col_keys = &.{"c"}, .values = &.{"v"}, .agg = .sum, .skip_na = true };
    var opt = spec;
    opt.nan_is_missing = true;
    const p = try df.pivotKeys(a, fr, spec);
    const q = try df.pivotKeys(a, fr, opt);
    try testing.expectEqual(@as(usize, 1), p.len);
    try testing.expectEqual(@as(usize, 1), q.len);
    // polars: `skip_na` skips a null only, a NaN is a value and carries into the sum; pandas skips it: 1.
    try testing.expect(isNan(p.columnAt(p.columns.len - 1).get(0)));
    try testing.expectEqual(@as(f64, 1), q.columnAt(q.columns.len - 1).get(0).asFloat().?);
}

test "joinAsof: a NaN `on` matches nothing on the left and is skipped on the right with the option" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const left = try st.mk(a, &.{.{ .name = "t", .type = .float }}, &.{ &.{f(nan)}, &.{f(10)} });
    const right = try st.mk(a, &.{ .{ .name = "t", .type = .float }, .{ .name = "v", .type = .int } }, &.{ &.{ f(0), i(1) }, &.{ f(nan), i(2) } });
    // polars: NaN is the greatest key: the left NaN matches the right NaN (equal, backward); 10 matches 0 (NaN > 10).
    const p = try df.joinAsof(a, left, right, .{ .on = "t" });
    try testing.expectEqual(@as(i64, 2), p.cell(0, "v").?.int);
    try testing.expectEqual(@as(i64, 1), p.cell(1, "v").?.int);
    const q = try df.joinAsof(a, left, right, .{ .on = "t", .nan_is_missing = true });
    try testing.expectEqual(Value.null, q.cell(0, "v").?);
    try testing.expectEqual(@as(i64, 1), q.cell(1, "v").?.int);
    // forward: polars takes the right NaN for 10, pandas has nothing after 10.
    const pf = try df.joinAsof(a, left, right, .{ .on = "t", .direction = .forward });
    try testing.expectEqual(@as(i64, 2), pf.cell(1, "v").?.int);
    const qf = try df.joinAsof(a, left, right, .{ .on = "t", .direction = .forward, .nan_is_missing = true });
    try testing.expectEqual(Value.null, qf.cell(1, "v").?);
}

test "joinWhereIn: a NaN satisfies no comparison with the option" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const left = try st.mk(a, &.{.{ .name = "x", .type = .float }}, &.{ &.{f(nan)}, &.{f(0)} });
    const right = try st.mk(a, &.{.{ .name = "y", .type = .float }}, &.{&.{f(1)}});
    const preds = [_]df.JoinPredicate{.{ .left = "x", .op = .gt, .right = "y" }};
    // polars: NaN > 1.
    try testing.expectEqual(@as(usize, 1), (try df.joinWhere(a, left, right, &preds, "_r")).len);
    try testing.expectEqual(@as(usize, 1), (try df.joinWhereIn(a, left, right, &preds, "_r", false)).len);
    try testing.expectEqual(@as(usize, 0), (try df.joinWhereIn(a, left, right, &preds, "_r", true)).len);
    const ne = [_]df.JoinPredicate{.{ .left = "x", .op = .ne, .right = "y" }};
    // `ne` too: a missing cell is unknown, not different (FilterSpec's rule); 0 != 1 holds either way.
    try testing.expectEqual(@as(usize, 2), (try df.joinWhereIn(a, left, right, &ne, "_r", false)).len);
    try testing.expectEqual(@as(usize, 1), (try df.joinWhereIn(a, left, right, &ne, "_r", true)).len);
    // A NaN on the right side (delta 2026-11-29): polars, 0 < NaN; pandas, no match, and the right column
    // comes back with a null where it held a NaN.
    const left2 = try st.mk(a, &.{.{ .name = "x", .type = .float }}, &.{&.{f(0)}});
    const right2 = try st.mk(a, &.{.{ .name = "y", .type = .float }}, &.{ &.{f(nan)}, &.{f(-1)} });
    const lt = [_]df.JoinPredicate{.{ .left = "x", .op = .lt, .right = "y" }};
    const p2 = try df.joinWhereIn(a, left2, right2, &lt, "_r", false);
    try testing.expectEqual(@as(usize, 1), p2.len);
    try testing.expect(isNan(p2.cell(0, "y")));
    try testing.expectEqual(@as(usize, 0), (try df.joinWhereIn(a, left2, right2, &lt, "_r", true)).len);
    const gt = [_]df.JoinPredicate{.{ .left = "x", .op = .gt, .right = "y" }};
    const q2 = try df.joinWhereIn(a, left2, right2, &gt, "_r", true);
    try testing.expectEqual(@as(usize, 1), q2.len);
    try testing.expectEqual(@as(f64, -1), q2.cell(0, "y").?.asFloat().?);
}

test "mergeOrdered: a NaN key and a null key are one key with the option" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const left = try st.mk(a, &.{ .{ .name = "k", .type = .float }, .{ .name = "a", .type = .int } }, &.{ &.{ f(1), i(1) }, &.{ f(nan), i(2) } });
    const right = try st.mk(a, &.{ .{ .name = "k", .type = .float }, .{ .name = "b", .type = .int } }, &.{ &.{ .null, i(3) }, &.{ f(1), i(4) } });
    // polars-style: 1 matches, NaN and null are two keys: 3 rows, 1 then NaN (the greatest) then null (last).
    const p = try df.mergeOrdered(a, left, right, .{ .on = &.{"k"} });
    try testing.expectEqual(@as(usize, 3), p.len);
    try testing.expect(isNan(p.cell(1, "k")));
    // pandas: NaN matches the null key: 2 rows, the missing key last with both sides' cells.
    const q = try df.mergeOrdered(a, left, right, .{ .on = &.{"k"}, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 2), q.len);
    try testing.expectEqual(Value.null, q.cell(1, "k").?);
    try testing.expectEqual(@as(i64, 2), q.cell(1, "a").?.int);
    try testing.expectEqual(@as(i64, 3), q.cell(1, "b").?.int);
}

test "resample: a missing value is skipped with the option, a bucket of none is 0 / NaN" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fr = try st.mk(a, &.{ .{ .name = "d", .type = .text }, .{ .name = "v", .type = .float } }, &.{
        &.{ t("2024-01-01"), f(1) },
        &.{ t("2024-01-01"), f(nan) },
        &.{ t("2024-01-01"), .null },
        &.{ t("2024-01-02"), f(nan) },
    });
    const Case = struct { agg: df.ResampleAgg, d1: f64, d1p: f64, d2p: f64 };
    // default: day 1 holds 1, NaN, 0 (a null counts as 0); with the option only 1; day 2 none.
    const cases = [_]Case{
        .{ .agg = .count, .d1 = 3, .d1p = 1, .d2p = 0 },
        .{ .agg = .sum, .d1 = nan, .d1p = 1, .d2p = 0 },
        .{ .agg = .mean, .d1 = nan, .d1p = 1, .d2p = nan },
        .{ .agg = .last, .d1 = 0, .d1p = 1, .d2p = nan },
        .{ .agg = .first, .d1 = 1, .d1p = 1, .d2p = nan },
        .{ .agg = .compound, .d1 = nan, .d1p = 1, .d2p = 0 },
    };
    for (cases) |c| {
        const p = try df.resample(a, fr, .{ .date_col = "d", .value_col = "v", .freq = .day, .agg = c.agg });
        const q = try df.resample(a, fr, .{ .date_col = "d", .value_col = "v", .freq = .day, .agg = c.agg, .nan_is_missing = true });
        try testing.expectEqual(@as(usize, 2), q.len);
        const got = [_]f64{ p.cell(0, "value").?.float, q.cell(0, "value").?.float, q.cell(1, "value").?.float };
        const want = [_]f64{ c.d1, c.d1p, c.d2p };
        for (got, want) |g, w| {
            if (std.math.isNan(w)) try testing.expect(std.math.isNan(g)) else try testing.expectEqual(w, g);
        }
    }
}

test "groupByDynamic: the aggregations skip a NaN and a NaN `by` key is the null key with the option" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // two times inside one window both for `closed = left` [0, 1h) and `closed = right` (0, 1h]
    const fr = try st.mk(a, &.{ .{ .name = "ts", .type = .timestamp }, .{ .name = "v", .type = .float } }, &.{
        &.{ i(1), f(1) },
        &.{ i(2), f(nan) },
    });
    const aggs = [_]df.AggCol{.{ .src = "v", .out = "s", .func = .sum }};
    const p = try df.groupByDynamic(a, fr, .{ .index = "ts", .every = "1h", .aggs = &aggs });
    try testing.expect(isNan(p.cell(0, "s")));
    const q = try df.groupByDynamic(a, fr, .{ .index = "ts", .every = "1h", .aggs = &aggs, .nan_is_missing = true });
    try testing.expectEqual(@as(f64, 1), q.cell(0, "s").?.float);
    // The general path (closed = right) reads the option too.
    const pg = try df.groupByDynamic(a, fr, .{ .index = "ts", .every = "1h", .closed = .right, .aggs = &aggs });
    try testing.expect(isNan(pg.cell(0, "s")));
    const qg = try df.groupByDynamic(a, fr, .{ .index = "ts", .every = "1h", .closed = .right, .aggs = &aggs, .nan_is_missing = true });
    try testing.expectEqual(@as(f64, 1), qg.cell(0, "s").?.float);
}

test "groupByDynamic start_by datapoint: a NaN and a null `by` key keep their own grids (default) or share one (option)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // k = NaN first seen at 1:30, k = null first at 2:10: each group's windows start at its first time.
    const fr = try st.mk(a, &.{ .{ .name = "ts", .type = .timestamp }, .{ .name = "k", .type = .float }, .{ .name = "v", .type = .int } }, &.{
        &.{ i(3 * hour / 2), f(nan), i(1) },
        &.{ i(2 * hour + hour / 6), .null, i(1) },
    });
    const aggs = [_]df.AggCol{.{ .src = "v", .out = "n", .func = .count }};
    const p = try df.groupByDynamic(a, fr, .{ .index = "ts", .every = "1h", .start_by = .datapoint, .by = &.{"k"}, .aggs = &aggs });
    try testing.expectEqual(@as(usize, 2), p.len);
    // The null group's window is labelled by its own first time, not by the NaN group's.
    var labels: [2]i64 = undefined;
    for (&labels, 0..) |*l, ri| l.* = p.cell(ri, "ts").?.int;
    std.mem.sort(i64, &labels, {}, std.sort.asc(i64));
    try testing.expectEqual(@as(i64, 3 * hour / 2), labels[0]);
    try testing.expectEqual(@as(i64, 2 * hour + hour / 6), labels[1]);
    // pandas: one missing key, one grid from 1:30: both rows in [1:30, 2:30).
    const q = try df.groupByDynamic(a, fr, .{ .index = "ts", .every = "1h", .start_by = .datapoint, .by = &.{"k"}, .aggs = &aggs, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 1), q.len);
    try testing.expectEqual(@as(i64, 3 * hour / 2), q.cell(0, "ts").?.int);
    try testing.expectEqual(@as(i64, 2), q.cell(0, "n").?.int);
}

test "cast: a NaN casts as a null with the option (no CastFailed, no \"NaN\" text)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fr = try st.mk(a, &.{.{ .name = "x", .type = .float }}, &.{ &.{f(2)}, &.{f(nan)} });
    try testing.expectError(error.CastFailed, df.cast(a, fr, .{ .col = "x", .to = .int, .on_error = .fail }));
    const q = try df.cast(a, fr, .{ .col = "x", .to = .int, .on_error = .fail, .nan_is_missing = true });
    try testing.expectEqual(@as(i64, 2), q.cell(0, "x").?.int);
    try testing.expectEqual(Value.null, q.cell(1, "x").?);
    // `.wrap`: polars saturates a NaN to 0; pandas' missing value stays missing.
    try testing.expectEqual(@as(i64, 0), (try df.cast(a, fr, .{ .col = "x", .to = .int, .on_error = .wrap })).cell(1, "x").?.int);
    try testing.expectEqual(Value.null, (try df.cast(a, fr, .{ .col = "x", .to = .int, .on_error = .wrap, .nan_is_missing = true })).cell(1, "x").?);
    try testing.expectEqualStrings("NaN", (try df.cast(a, fr, .{ .col = "x", .to = .text })).cell(1, "x").?.text);
    try testing.expectEqual(Value.null, (try df.cast(a, fr, .{ .col = "x", .to = .text, .nan_is_missing = true })).cell(1, "x").?);
    // float to float: the NaN becomes the null pandas means by it.
    try testing.expect(isNan((try df.cast(a, fr, .{ .col = "x", .to = .float })).cell(1, "x")));
    try testing.expectEqual(Value.null, (try df.cast(a, fr, .{ .col = "x", .to = .float, .nan_is_missing = true })).cell(1, "x").?);
}

test "mutate: cast and concat_str see a NaN as missing under Assign.nan_is_missing" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fr = try st.mk(a, &.{.{ .name = "x", .type = .float }}, &.{ &.{f(2)}, &.{f(nan)} });
    const x = try a.create(Expr);
    x.* = .{ .col = "x" };
    const to_text: Expr = .{ .cast = .{ .x = x, .to = .text } };
    const p = try df.mutate(a, fr, &.{.{ .out = "o", .expr = to_text }});
    try testing.expectEqualStrings("NaN", p.cell(1, "o").?.text);
    const q = try df.mutate(a, fr, &.{.{ .out = "o", .expr = to_text, .nan_is_missing = true }});
    try testing.expectEqual(Value.null, q.cell(1, "o").?);
    const parts = [_]Expr{ .{ .col = "x" }, .{ .lit = .{ .text = "!" } } };
    const cat: Expr = .{ .concat_str = .{ .parts = &parts, .na_rep = "-" } };
    const pc = try df.mutate(a, fr, &.{.{ .out = "o", .expr = cat }});
    try testing.expectEqualStrings("NaN!", pc.cell(1, "o").?.text);
    const qc = try df.mutate(a, fr, &.{.{ .out = "o", .expr = cat, .nan_is_missing = true }});
    try testing.expectEqualStrings("-!", qc.cell(1, "o").?.text);
    try testing.expectEqualStrings("2.0!", qc.cell(0, "o").?.text);
    // Without `na_rep` a missing part makes the result null (pandas `str.cat`, polars for a null).
    const cat2: Expr = .{ .concat_str = .{ .parts = &parts } };
    try testing.expectEqual(Value.null, (try df.mutate(a, fr, &.{.{ .out = "o", .expr = cat2, .nan_is_missing = true }})).cell(1, "o").?);
    const cat3: Expr = .{ .concat_str = .{ .parts = &parts, .ignore_nulls = true } };
    try testing.expectEqualStrings("!", (try df.mutate(a, fr, &.{.{ .out = "o", .expr = cat3, .nan_is_missing = true }})).cell(1, "o").?.text);
}

test "format, toHtml, toLatex: a NaN shows null_text with the option (pandas na_rep)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fr = try st.mk(a, &.{.{ .name = "x", .type = .float }}, &.{ &.{f(nan)}, &.{.null} });
    const contains = std.mem.indexOf;
    const p = try df.format(a, fr, .{ .null_text = "NA" });
    try testing.expect(contains(u8, p, "NaN") != null);
    const q = try df.format(a, fr, .{ .null_text = "NA", .nan_is_missing = true });
    try testing.expect(contains(u8, q, "NaN") == null);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, q, "NA"));
    const ph = try df.toHtml(a, fr, .{ .null_text = "--" });
    try testing.expect(contains(u8, ph, "<td>NaN</td>") != null);
    const qh = try df.toHtml(a, fr, .{ .null_text = "--", .nan_is_missing = true });
    try testing.expect(contains(u8, qh, "NaN") == null);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, qh, "<td>--</td>"));
    const pl = try df.toLatex(a, fr, .{ .null_text = "--" });
    try testing.expect(contains(u8, pl, "NaN") != null);
    const ql = try df.toLatex(a, fr, .{ .null_text = "--", .nan_is_missing = true });
    try testing.expect(contains(u8, ql, "NaN") == null);
}
