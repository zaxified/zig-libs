// SPDX-License-Identifier: MIT
//! Delta mutation run 2026-11-29, half D1 (`more verbs expr listfn keys reshape exprfn dtype dtfn`): the tests the
//! survivors asked for. Each name ends with the mutant ids it was written for, "(d1 <id> ...)"; the ids are those of the
//! run's list (`df-d1-mutants.tsv`). Every expected value comes from the rules (polars: a NaN is a value, the greatest,
//! equal to itself; a null is the only missing cell; pandas, `nan_is_missing`: a NaN is a missing cell), never from a run.

const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const st = @import("structure_test.zig");
const more = @import("more.zig");
const lf = @import("listfn.zig");
const fnx = @import("exprfn.zig");
const Value = df.Value;
const Frame = df.Frame;
const Expr = df.Expr;
const Column = df.Column;
const nan = std.math.nan(f64);

fn isNanV(v: Value) bool {
    return v == .float and std.math.isNan(v.float);
}

fn xf(a: std.mem.Allocator, vals: []const Value) !Frame {
    const rows = try a.alloc([]const Value, vals.len);
    for (rows, vals) |*r, v| r.* = try a.dupe(Value, &.{v});
    return st.mk(a, &.{.{ .name = "x", .type = .float }}, rows);
}

fn oneRow(a: std.mem.Allocator) !Frame {
    return st.mk(a, &.{.{ .name = "s", .type = .text }}, &.{&.{.{ .text = "a" }}});
}

fn evalOne(a: std.mem.Allocator, f: Frame, e: Expr, nim: bool) !Frame {
    return df.mutate(a, f, &.{.{ .out = "o", .expr = e, .nan_is_missing = nim }});
}

// ── more.zig ────────────────────────────────────────────────────────────────

test "mutation 2026-11-29: partitionBy: a NaN key is a partition of its own, with nan_is_missing one with the null (d1 1)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{ .{ .name = "k", .type = .float }, .{ .name = "v", .type = .int } }, &.{
        &.{ .{ .float = nan }, .{ .int = 1 } },
        &.{ .null, .{ .int = 2 } },
        &.{ .{ .float = 1 }, .{ .int = 3 } },
        &.{ .{ .float = nan }, .{ .int = 4 } },
    });
    const p = try df.partitionByIn(a, f, &.{"k"}, false);
    try testing.expectEqual(@as(usize, 3), p.len);
    try testing.expectEqual(@as(usize, 2), p[0].frame.len); // the NaN rows 1 and 4
    const q = try df.partitionByIn(a, f, &.{"k"}, true);
    try testing.expectEqual(@as(usize, 2), q.len);
    try testing.expectEqual(@as(usize, 3), q[0].frame.len); // NaN, null, NaN: one missing key
}

test "mutation 2026-11-29: the cell twin of value_counts passes nan_is_missing to its aggregate (d1 3)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{.{ .name = "k", .type = .float }}, &.{
        &.{.{ .float = nan }}, &.{.null}, &.{.{ .float = 1 }}, &.{.{ .float = nan }},
    });
    const g = try more.test_hooks.valueCountsCells(a, f, .{ .cols = &.{"k"}, .keep_missing = true, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 2), g.len); // {NaN, null} and {1}
    try testing.expectEqual(@as(i64, 3), g.cell(0, "count").?.int);
    const h = try more.test_hooks.valueCountsCells(a, f, .{ .cols = &.{"k"}, .keep_missing = true });
    try testing.expectEqual(@as(usize, 3), h.len); // NaN (2), null, 1
}

test "mutation 2026-11-29: describe: a leading NaN does not seed min and max, the first number does, a decimal column is described (d1 16 20 23)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xf(a, &.{ .{ .float = nan }, .{ .float = 5 }, .{ .float = 2 } });
    const g = try df.describe(a, f, &.{"x"});
    // statistic rows: count null_count mean std min 25% 50% 75% max
    try testing.expectEqual(@as(f64, 3), g.columnAt(1).get(0).float); // a NaN is a value and is counted
    try testing.expectEqual(@as(f64, 2), g.columnAt(1).get(4).float);
    try testing.expectEqual(@as(f64, 5), g.columnAt(1).get(8).float);
    // only NaN: min and max are NaN
    const h = try df.describe(a, try xf(a, &.{ .{ .float = nan }, .{ .float = nan } }), &.{"x"});
    try testing.expect(isNanV(h.columnAt(1).get(4)));
    try testing.expect(isNanV(h.columnAt(1).get(8)));
    // a decimal column is a numeric one for describe with no names
    const dcol = [_]Column{ .{ .name = "n", .type = .int }, .{ .name = "d", .type = .decimal } };
    const d = try st.mk(a, &dcol, &.{
        &.{ .{ .int = 1 }, .{ .decimal = 1_500_000_000_000 } },
        &.{ .{ .int = 2 }, .{ .decimal = 2_500_000_000_000 } },
    });
    const r = try df.describe(a, d, &.{});
    try testing.expectEqual(@as(usize, 3), r.columns.len);
    try testing.expectEqual(@as(f64, 2), r.columnAt(2).get(2).float); // mean of 1.5 and 2.5
}

test "mutation 2026-11-29: describeWith: a 0 percentile is the minimum even beside an infinite value (d1 58)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xf(a, &.{ .{ .float = 1 }, .{ .float = std.math.inf(f64) } });
    const g = try df.describeWith(a, f, .{ .cols = &.{"x"}, .percentiles = &.{0.0} });
    var found = false;
    for (0..g.len) |i| {
        if (std.mem.eql(u8, g.cell(i, "statistic").?.text, "0%")) {
            found = true;
            try testing.expectEqual(@as(f64, 1), g.cell(i, "x").?.float); // 1 + 0 * (inf - 1) would be NaN
        }
    }
    try testing.expect(found);
}

test "mutation 2026-11-29: quantiles: a NaN is the greatest value, with nan_is_missing a missing cell left out (d1 61 62 63)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xf(a, &.{ .{ .float = 1 }, .{ .float = nan }, .{ .float = 3 } });
    const p = try df.quantiles(a, f, .{ .cols = &.{"x"}, .qs = &.{1.0} });
    try testing.expect(isNanV(p.cell(0, "x").?));
    const q = try df.quantiles(a, f, .{ .cols = &.{"x"}, .qs = &.{1.0}, .nan_is_missing = true });
    try testing.expectEqual(@as(f64, 3), q.cell(0, "x").?.float);
}

test "mutation 2026-11-29: ohlc groups a NaN key apart from a null one, with nan_is_missing together (d1 65 66)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{ .{ .name = "k", .type = .float }, .{ .name = "p", .type = .float } }, &.{
        &.{ .{ .float = nan }, .{ .float = 1 } },
        &.{ .null, .{ .float = 2 } },
        &.{ .{ .float = nan }, .{ .float = 3 } },
    });
    const g = try df.ohlc(a, f, .{ .group_by = &.{"k"}, .value_col = "p" });
    try testing.expectEqual(@as(usize, 2), g.len);
    const h = try df.ohlc(a, f, .{ .group_by = &.{"k"}, .value_col = "p", .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 1), h.len);
    try testing.expectEqual(@as(f64, 3), h.cell(0, "close").?.float);
}

test "mutation 2026-11-29: binEdges of a column without a number is BadEdges (d1 83)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xf(a, &.{ .null, .{ .float = nan } });
    try testing.expectError(error.BadEdges, df.binEdges(a, f, "x", 2, true));
}

test "mutation 2026-11-29: cut: the TooLarge bound of the texts applies to a bin count without labels only; a bin count labels like pandas (d1 93 95 105 106)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xf(a, &.{ .{ .float = 1 }, .{ .float = 2 }, .{ .float = 3 } });
    // 5000 bins over 3 rows, but with the 5000 labels given: no interval text is built, so no bound
    const labels = try a.alloc([]const u8, 5000);
    for (labels, 0..) |*l, i| l.* = try std.fmt.allocPrint(a, "L{d}", .{i});
    const g = try df.cut(a, f, .{ .col = "x", .out = "o", .bins = 5000, .interval_labels = true, .labels = labels });
    try testing.expectEqualStrings("L0", g.cell(0, "o").?.text);
    // edges given: the bin count is not read
    const h = try df.cut(a, f, .{ .col = "x", .out = "o", .edges = &.{ 0, 10, 20 }, .bins = 5000, .interval_labels = true, .style = .pandas });
    try testing.expectEqualStrings("(0.0, 10.0]", h.cell(0, "o").?.text);
    // a bin count under the default (polars) style still labels like pandas: rounded edges, Python's repr
    const k = try df.cut(a, f, .{ .col = "x", .out = "o", .bins = 2, .interval_labels = true });
    try testing.expectEqualStrings("(0.998, 2.0]", k.cell(0, "o").?.text);
}

test "mutation 2026-11-29: binIntervals: a bin count ignores NaN for the range wherever it stands; nan_is_missing bins a NaN to null (d1 128 130 132)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xf(a, &.{ .{ .float = nan }, .{ .float = 4 }, .{ .float = 1 }, .{ .float = 3 } });
    // two equal-width bins over 1..4: the break is 2.5; [left, right): 4 and 3 are in bin 1, 1 in bin 0, the NaN last
    const g = try df.binIntervals(a, f, .{ .col = "x", .out = "b", .breaks = .{ .count = 2 } });
    try testing.expectEqual(@as(i64, 1), g.cell(0, "b").?.int);
    try testing.expectEqual(@as(i64, 1), g.cell(1, "b").?.int);
    try testing.expectEqual(@as(i64, 0), g.cell(2, "b").?.int);
    try testing.expectEqual(@as(i64, 1), g.cell(3, "b").?.int);
    const h = try df.binIntervals(a, f, .{ .col = "x", .out = "b", .breaks = .{ .count = 2 }, .nan_is_missing = true });
    try testing.expect(h.cell(0, "b").? == .null);
    try testing.expectEqual(@as(i64, 1), h.cell(3, "b").?.int);
}

test "mutation 2026-11-29: binQuantiles: nan_is_missing leaves a NaN out of the quantiles and the bins; the bin count is capped at max_bins (d1 137 138)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xf(a, &.{ .{ .float = nan }, .{ .float = 4 }, .{ .float = 1 }, .{ .float = 3 } });
    // polars: sorted 1 3 4 NaN, the break is the element at 1 * 3 / 2 = 1: 3
    const g = try df.binQuantiles(a, f, .{ .col = "x", .out = "b", .quantiles = .{ .count = 2 } });
    try testing.expectEqual(@as(i64, 1), g.cell(0, "b").?.int);
    try testing.expectEqual(@as(i64, 1), g.cell(1, "b").?.int);
    try testing.expectEqual(@as(i64, 0), g.cell(2, "b").?.int);
    try testing.expectEqual(@as(i64, 1), g.cell(3, "b").?.int);
    // pandas: sorted 1 3 4, the break is the element at 1 * 2 / 2 = 1: 3; the NaN is null
    const h = try df.binQuantiles(a, f, .{ .col = "x", .out = "b", .quantiles = .{ .count = 2 }, .nan_is_missing = true });
    try testing.expect(h.cell(0, "b").? == .null);
    try testing.expectEqual(@as(i64, 0), h.cell(2, "b").?.int);
    // a count of max_bins + 1 makes max_bins breakpoints: refused (exactly the cap is too many)
    try testing.expectError(error.TooLarge, df.binQuantiles(a, f, .{ .col = "x", .out = "b", .quantiles = .{ .count = more.max_bins + 1 } }));
}

test "mutation 2026-11-29: joinAsof: a NaN by-key and a null by-key are two groups, a missing match is null, a NaN on key matches the greatest (d1 144 153 154 158 159 172)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const rcols = [_]Column{ .{ .name = "g", .type = .float }, .{ .name = "t", .type = .int }, .{ .name = "v", .type = .int } };
    const right = try st.mk(a, &rcols, &.{
        &.{ .null, .{ .int = 2 }, .{ .int = 10 } },
        &.{ .{ .float = nan }, .{ .int = 1 }, .{ .int = 20 } },
    });
    const left = try st.mk(a, &.{ .{ .name = "g", .type = .float }, .{ .name = "t", .type = .int } }, &.{&.{ .{ .float = nan }, .{ .int = 5 } }});
    // own keys: the null group {t 2} and the NaN group {t 1}, each ascending; the NaN row finds t 1, v 20
    const j = try df.joinAsof(a, left, right, .{ .on = "t", .by = &.{"g"} });
    try testing.expectEqual(@as(i64, 20), j.cell(0, "v").?.int);
    // no right row at or before the left key: null
    const l2 = try st.mk(a, &.{ .{ .name = "g", .type = .float }, .{ .name = "t", .type = .int } }, &.{&.{ .null, .{ .int = 0 } }});
    const j2 = try df.joinAsof(a, l2, right, .{ .on = "t", .by = &.{"g"} });
    try testing.expect(j2.cell(0, "v").? == .null);
    // an empty right side with a by key: every row null
    const empty = try st.mk(a, &rcols, &.{});
    const j3 = try df.joinAsof(a, left, empty, .{ .on = "t", .by = &.{"g"} });
    try testing.expect(j3.cell(0, "v").? == .null);
    const j4 = try df.joinAsof(a, left, empty, .{ .on = "t" });
    try testing.expect(j4.cell(0, "v").? == .null);
    // a float on key with a NaN: the polars order puts it after every number (the cell path)
    const fc = [_]Column{ .{ .name = "t", .type = .float }, .{ .name = "v", .type = .int } };
    const rf = try st.mk(a, &fc, &.{ &.{ .{ .float = 1 }, .{ .int = 10 } }, &.{ .{ .float = 3 }, .{ .int = 30 } } });
    const lf2 = try st.mk(a, &.{.{ .name = "t", .type = .float }}, &.{ &.{.{ .float = nan }}, &.{.{ .float = 2 }} });
    const j5 = try df.joinAsof(a, lf2, rf, .{ .on = "t" });
    try testing.expectEqual(@as(i64, 30), j5.cell(0, "v").?.int);
    try testing.expectEqual(@as(i64, 10), j5.cell(1, "v").?.int);
}

// ── verbs.zig ───────────────────────────────────────────────────────────────

test "mutation 2026-11-29: filter: the typed float kernel is not taken under nan_is_missing, and takes an int value as the cell path does (d1 184 185 186 187 182 183)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xf(a, &.{ .{ .float = 1 }, .{ .float = nan }, .{ .float = 4 } }); // no null: a plain float array
    const gt3: df.Predicate = .{ .col = "x", .op = .gt, .value = .{ .float = 3 } };
    try testing.expectEqual(@as(usize, 2), (try df.filter(a, f, .{ .where = &.{gt3} })).len); // NaN > 3 (polars) and 4
    const p = try df.filter(a, f, .{ .where = &.{gt3}, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 1), p.len); // pandas: a NaN compares false
    const gti: df.Predicate = .{ .col = "x", .op = .gt, .value = .{ .int = 3 } };
    try testing.expectEqual(@as(usize, 2), (try df.filter(a, f, .{ .where = &.{gti} })).len);
}

test "mutation 2026-11-29: a struct or list key with a NaN element: nan_is_missing reads it as null, the default as a value (d1 198 199 202 203 231)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inner = [_]Column{.{ .name = "a", .type = .float }};
    const names = [_][]const u8{"a"};
    const sc = [_]Column{.{ .name = "s", .type = .@"struct", .inner = &inner }};
    const nv = [_]Value{.{ .float = nan }};
    const nl = [_]Value{.null};
    const r1 = try lf.makeRecord(a, &names, &nv);
    const r2 = try lf.makeRecord(a, &names, &nl);
    const sf = try st.mk(a, &sc, &.{ &.{r1}, &.{r2}, &.{r1} });
    try testing.expectEqual(@as(usize, 2), (try df.distinct(a, sf, .{ .keys = &.{"s"} })).len);
    try testing.expectEqual(@as(usize, 1), (try df.distinct(a, sf, .{ .keys = &.{"s"}, .nan_is_missing = true })).len);
    // a list key
    const l1 = try lf.makeList(a, &.{ .{ .float = 1 }, .{ .float = nan } });
    const l2 = try lf.makeList(a, &.{ .{ .float = 1 }, .null });
    const lc = [_]Column{.{ .name = "l", .type = .list }};
    const lfm = try st.mk(a, &lc, &.{ &.{l1}, &.{l2} });
    try testing.expectEqual(@as(usize, 2), (try df.distinct(a, lfm, .{ .keys = &.{"l"} })).len);
    try testing.expectEqual(@as(usize, 1), (try df.distinct(a, lfm, .{ .keys = &.{"l"}, .nan_is_missing = true })).len);
}

test "mutation 2026-11-29: a column of mixed cells (boxed) with a NaN: nan_is_missing makes the NaN a null, the other cells stay (d1 222 223)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{.{ .name = "k", .type = .text }}, &.{
        &.{.{ .float = nan }}, &.{.null}, &.{.{ .text = "a" }}, &.{.{ .float = nan }},
    });
    try testing.expectEqual(@as(usize, 3), (try df.distinct(a, f, .{ .keys = &.{"k"} })).len); // NaN, null, "a"
    const g = try df.distinct(a, f, .{ .keys = &.{"k"}, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 2), g.len); // {NaN, null}, "a"
}

test "mutation 2026-11-29: aggregate: min_count counts a NaN as present, with nan_is_missing as missing (d1 256 257)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{ .{ .name = "k", .type = .int }, .{ .name = "x", .type = .float } }, &.{
        &.{ .{ .int = 1 }, .{ .float = nan } },
        &.{ .{ .int = 1 }, .{ .float = 1 } },
    });
    const ag = [_]df.AggCol{.{ .src = "x", .out = "s", .func = .sum, .min_count = 2 }};
    const p = try df.aggregate(a, f, .{ .group_by = &.{"k"}, .aggs = &ag, .skip_na = true });
    try testing.expect(isNanV(p.cell(0, "s").?)); // two present values (the NaN is one): the sum, NaN
    const q = try df.aggregate(a, f, .{ .group_by = &.{"k"}, .aggs = &ag, .skip_na = true, .nan_is_missing = true });
    try testing.expect(q.cell(0, "s").? == .null); // one present value of two required
}

test "mutation 2026-11-29: fillna per column follows nan_is_missing, and shares a column with nothing missing (d1 317 318 321)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xf(a, &.{ .{ .float = nan }, .null, .{ .float = 4 } });
    const pc = [_]df.ColumnFill{.{ .col = "x", .value = .{ .float = 0 } }};
    const g = try df.fillna(a, f, .{ .per_column = &pc });
    try testing.expect(isNanV(g.cell(0, "x").?)); // polars: a NaN is a value
    try testing.expectEqual(@as(f64, 0), g.cell(1, "x").?.float);
    const h = try df.fillna(a, f, .{ .per_column = &pc, .nan_is_missing = true });
    try testing.expectEqual(@as(f64, 0), h.cell(0, "x").?.float);
    try testing.expectEqual(@as(f64, 0), h.cell(1, "x").?.float);
    // a NaN is not missing by default: the column has nothing to fill and is shared as it is
    const only_nan = try xf(a, &.{ .{ .float = nan }, .{ .float = 2 } });
    const k = try df.fillna(a, only_nan, .{ .value = .{ .float = 0 } });
    try testing.expectEqual(@intFromPtr(only_nan.data[0].float.values.ptr), @intFromPtr(k.data[0].float.values.ptr));
}

test "mutation 2026-11-29: pivot: nan_is_missing makes a NaN key one missing key and poisons a skip_na=false sum (d1 301 309)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{ .{ .name = "r", .type = .float }, .{ .name = "c", .type = .int }, .{ .name = "v", .type = .float } }, &.{
        &.{ .{ .float = nan }, .{ .int = 1 }, .{ .float = 1 } },
        &.{ .null, .{ .int = 1 }, .{ .float = 2 } },
    });
    const g = try df.pivot(a, f, .{ .row_key = "r", .col_key = "c", .value_col = "v" });
    try testing.expectEqual(@as(usize, 2), g.len); // NaN and null: two row keys
    const h = try df.pivot(a, f, .{ .row_key = "r", .col_key = "c", .value_col = "v", .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 1), h.len); // one missing row key
    // skipna=False: the group with a missing cell is NaN with the option, a plain sum without
    const f2 = try st.mk(a, &.{ .{ .name = "r", .type = .int }, .{ .name = "c", .type = .int }, .{ .name = "v", .type = .float } }, &.{
        &.{ .{ .int = 1 }, .{ .int = 1 }, .{ .float = 1 } },
        &.{ .{ .int = 1 }, .{ .int = 1 }, .null },
    });
    const p = try df.pivot(a, f2, .{ .row_key = "r", .col_key = "c", .value_col = "v" });
    try testing.expectEqual(@as(f64, 1), p.columnAt(1).get(0).float);
    const q = try df.pivot(a, f2, .{ .row_key = "r", .col_key = "c", .value_col = "v", .nan_is_missing = true });
    try testing.expect(isNanV(q.columnAt(1).get(0)));
}

test "mutation 2026-11-29: sort with a placement of missing per key: nulls first or last, a NaN stays the greatest number (d1 297)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{ .{ .name = "k", .type = .int }, .{ .name = "y", .type = .float } }, &.{
        &.{ .{ .int = 1 }, .null },
        &.{ .{ .int = 1 }, .{ .float = 2 } },
        &.{ .{ .int = 1 }, .{ .float = nan } },
    });
    const last = try df.sort(a, f, .{ .key = "k", .then_by = &.{.{ .key = "y", .missing = .last }} });
    try testing.expectEqual(@as(f64, 2), last.cell(0, "y").?.float);
    try testing.expect(isNanV(last.cell(1, "y").?));
    try testing.expect(last.cell(2, "y").? == .null);
    const first = try df.sort(a, f, .{ .key = "k", .then_by = &.{.{ .key = "y", .missing = .first }} });
    try testing.expect(first.cell(0, "y").? == .null);
    try testing.expectEqual(@as(f64, 2), first.cell(1, "y").?.float);
    try testing.expect(isNanV(first.cell(2, "y").?));
}

// ── listfn.zig, exprfn.zig, reshape.zig ─────────────────────────────────────

test "mutation 2026-11-29: list reductions with nan_is_missing skip a NaN element and keep the other kinds (d1 527 529 530 531 532 533 534)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const l = try lf.makeList(a, &.{ .{ .int = 1 }, .{ .float = nan }, .{ .float = 3 } });
    const polars = try lf.listCellIn(a, l, .sum, false);
    try testing.expect(isNanV(polars)); // polars: a NaN is a value, the sum carries it
    const pandas = try lf.listCellIn(a, l, .sum, true);
    try testing.expectEqual(@as(f64, 4), pandas.float); // pandas: a NaN is skipped
    // a cell that is no list stays null; an op outside the reductions is the plain one
    try testing.expect((try lf.listCellIn(a, .null, .sum, true)) == .null);
    const len = try lf.listCellIn(a, l, .len, true);
    try testing.expectEqual(@as(i64, 3), len.int);
}

test "mutation 2026-11-29: list min and max: nulls are skipped, a list of NaN and nulls has the NaN (d1 536)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const l = try lf.makeList(a, &.{ .null, .{ .float = nan } });
    try testing.expect(isNanV(try lf.listCell(a, l, .min)));
    try testing.expect(isNanV(try lf.listCell(a, l, .max)));
    const m = try lf.makeList(a, &.{ .null, .{ .float = nan }, .{ .float = 2 } });
    try testing.expectEqual(@as(f64, 2), (try lf.listCell(a, m, .max)).float);
}

test "mutation 2026-11-29: list sum of an unsigned and a decimal element, diff of mixed numbers, set union of NaN and null (d1 555 592 601 602)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const big: u64 = 10_000_000_000_000_000_000; // above Int64's top
    const l = try lf.makeList(a, &.{ .{ .uint = big }, .{ .decimal = 1_000_000_000_000 } });
    const s = try lf.listCell(a, l, .sum);
    try testing.expectEqual(@as(i128, big) * 1_000_000_000_000 + 1_000_000_000_000, s.decimal);
    // diff: x - y with x the later element; a float later than an int must not be read as an int
    const d = try lf.makeList(a, &.{ .{ .int = 3 }, .{ .float = 1.5 } });
    const dv = try lf.listCell(a, d, .{ .diff = .{} });
    try testing.expect(dv.list.get(0) == .null);
    try testing.expectEqual(@as(f64, -1.5), dv.list.get(1).float);
    // polars: a NaN is a value of its own, not the null: the union of [NaN] and [null] has two elements
    const x = try lf.makeList(a, &.{.{ .float = nan }});
    const y = try lf.makeList(a, &.{.null});
    const u = try lf.setCell(a, x, y, .@"union");
    try testing.expectEqual(@as(usize, 2), u.list.len());
    const un2 = try lf.setCell(a, y, x, .@"union");
    try testing.expectEqual(@as(usize, 2), un2.list.len());
}

test "mutation 2026-11-29: eq_missing compares numbers of every kind by value and equal texts as equal (d1 681 682 685 687)" {
    try testing.expect(fnx.eqMissing(.{ .decimal = 1_000_000_000_000 }, .{ .int = 1 }));
    try testing.expect(fnx.eqMissing(.{ .uint = 5 }, .{ .int = 5 }));
    try testing.expect(fnx.eqMissing(.{ .int = 5 }, .{ .uint = 5 }));
    try testing.expect(fnx.eqMissing(.{ .text = "a" }, .{ .text = "a" }));
    try testing.expect(!fnx.eqMissing(.{ .text = "a" }, .{ .text = "b" }));
    try testing.expect(fnx.eqMissing(.{ .bool = true }, .{ .bool = true }));
    try testing.expect(!fnx.eqMissing(.{ .text = "1" }, .{ .int = 1 }));
    try testing.expect(fnx.eqMissing(.null, .null));
    try testing.expect(!fnx.eqMissing(.null, .{ .float = nan }));
}

test "mutation 2026-11-29: groupFilter and ngroup follow nan_is_missing for the keys, the aggregate and the comparison (d1 630 631 632 633 636 637 638 639)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{ .{ .name = "k", .type = .float }, .{ .name = "v", .type = .int } }, &.{
        &.{ .{ .float = nan }, .{ .int = 1 } },
        &.{ .null, .{ .int = 2 } },
        &.{ .{ .float = nan }, .{ .int = 3 } },
        &.{ .{ .float = 1 }, .{ .int = 4 } },
    });
    const agg: df.AggCol = .{ .src = "v", .out = "s", .func = .sum };
    // polars: NaN group {1, 3} sums 4, null group 2, group 1.0 sums 4; sum > 3 keeps rows 0 2 3
    const g = try df.groupFilter(a, f, .{ .by = &.{"k"}, .agg = agg, .op = .gt, .value = .{ .int = 3 } });
    try testing.expectEqual(@as(usize, 3), g.len);
    try testing.expectEqual(@as(i64, 1), g.cell(0, "v").?.int);
    try testing.expectEqual(@as(i64, 3), g.cell(1, "v").?.int);
    try testing.expectEqual(@as(i64, 4), g.cell(2, "v").?.int);
    // pandas: NaN and null are one group of 1 + 2 + 3 = 6, group 1.0 sums 4: every row kept
    const h = try df.groupFilter(a, f, .{ .by = &.{"k"}, .agg = agg, .op = .gt, .value = .{ .int = 3 }, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 4), h.len);
    // a NaN aggregate (inf + -inf): a value greater than 3 for polars, a missing value (false) for pandas
    const f2 = try st.mk(a, &.{ .{ .name = "k", .type = .int }, .{ .name = "v", .type = .float } }, &.{
        &.{ .{ .int = 1 }, .{ .float = std.math.inf(f64) } },
        &.{ .{ .int = 1 }, .{ .float = -std.math.inf(f64) } },
    });
    const agg2: df.AggCol = .{ .src = "v", .out = "s", .func = .sum };
    const p = try df.groupFilter(a, f2, .{ .by = &.{"k"}, .agg = agg2, .op = .gt, .value = .{ .int = 3 } });
    try testing.expectEqual(@as(usize, 2), p.len);
    const q = try df.groupFilter(a, f2, .{ .by = &.{"k"}, .agg = agg2, .op = .gt, .value = .{ .int = 3 }, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 0), q.len);
    // ngroup: keys in order 1.0 (0), NaN (1); the null has no group
    const n = try df.ngroup(a, f, .{ .by = &.{"k"} });
    try testing.expectEqual(@as(i64, 1), n.cell(0, "ngroup").?.int);
    try testing.expect(n.cell(1, "ngroup").? == .null);
    try testing.expectEqual(@as(i64, 0), n.cell(3, "ngroup").?.int);
    const m = try df.ngroup(a, f, .{ .by = &.{"k"}, .nan_is_missing = true });
    try testing.expect(m.cell(0, "ngroup").? == .null);
    try testing.expect(m.cell(1, "ngroup").? == .null);
    try testing.expectEqual(@as(i64, 0), m.cell(3, "ngroup").?.int);
}

test "mutation 2026-11-29: joinWhere: a null matches nothing, texts and bools are not comparable (d1 642 646)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const l = try st.mk(a, &.{.{ .name = "a", .type = .int }}, &.{ &.{.null}, &.{.{ .int = 1 }} });
    const r = try st.mk(a, &.{.{ .name = "b", .type = .int }}, &.{ &.{.null}, &.{.{ .int = 1 }} });
    const j = try df.joinWhere(a, l, r, &.{.{ .left = "a", .op = .eq, .right = "b" }}, "_r");
    try testing.expectEqual(@as(usize, 1), j.len); // only 1 = 1
    const lt = try st.mk(a, &.{.{ .name = "t", .type = .text }}, &.{&.{.{ .text = "a" }}});
    const rb = try st.mk(a, &.{.{ .name = "c", .type = .bool }}, &.{&.{.{ .bool = true }}});
    const k = try df.joinWhere(a, lt, rb, &.{.{ .left = "t", .op = .ne, .right = "c" }}, "_r");
    try testing.expectEqual(@as(usize, 0), k.len);
}

test "mutation 2026-11-29: dummies: a NaN has a dummy column of its own, with nan_is_missing it is the missing column; no missing, no null column (d1 648 651 656)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xf(a, &.{ .{ .float = 1 }, .{ .float = nan }, .null, .{ .float = 1 } });
    const g = try df.dummies(a, f, .{ .cols = &.{"x"}, .dummy_na = true });
    try testing.expectEqual(@as(usize, 3), g.columns.len); // x_1.0, x_NaN, x_null
    try testing.expectEqual(@as(i64, 1), g.columnAt(0).get(0).int);
    try testing.expectEqual(@as(i64, 1), g.columnAt(1).get(1).int);
    try testing.expectEqual(@as(i64, 0), g.columnAt(1).get(2).int);
    try testing.expectEqual(@as(i64, 1), g.columnAt(2).get(2).int);
    const h = try df.dummies(a, f, .{ .cols = &.{"x"}, .dummy_na = true, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 2), h.columns.len); // x_1.0, x_null
    try testing.expectEqual(@as(i64, 1), h.columnAt(1).get(1).int); // the NaN
    try testing.expectEqual(@as(i64, 1), h.columnAt(1).get(2).int); // the null
    try testing.expectEqual(@as(i64, 0), h.columnAt(1).get(0).int);
    // nothing missing: no column for it
    const full = try xf(a, &.{ .{ .float = 1 }, .{ .float = 2 } });
    const k = try df.dummies(a, full, .{ .cols = &.{"x"}, .dummy_na = true });
    try testing.expectEqual(@as(usize, 2), k.columns.len);
}

test "mutation 2026-11-29: combineFirst keeps a NaN of the first frame, with nan_is_missing takes the second's cell (d1 661)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xf(a, &.{ .{ .float = nan }, .null });
    const g = try xf(a, &.{ .{ .float = 9 }, .{ .float = 8 } });
    const p = try df.combineFirst(a, f, g);
    try testing.expect(isNanV(p.cell(0, "x").?));
    try testing.expectEqual(@as(f64, 8), p.cell(1, "x").?.float);
    const q = try df.combineFirstIn(a, f, g, true);
    try testing.expectEqual(@as(f64, 9), q.cell(0, "x").?.float);
}

test "mutation 2026-11-29: wideToLong: a NaN id and a null id are two ids (d1 679)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{ .{ .name = "id", .type = .float }, .{ .name = "x1", .type = .int }, .{ .name = "x2", .type = .int } }, &.{
        &.{ .{ .float = nan }, .{ .int = 1 }, .{ .int = 3 } },
        &.{ .null, .{ .int = 2 }, .{ .int = 4 } },
    });
    const g = try df.wideToLong(a, f, .{ .stubnames = &.{"x"}, .i = &.{"id"}, .j = "n" });
    try testing.expectEqual(@as(usize, 4), g.len);
}

// ── expr.zig ────────────────────────────────────────────────────────────────

test "mutation 2026-11-29: list_eval bodies read nan_is_missing: is_null of an element and an element sum (d1 342 438 444 448 449)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try oneRow(a);
    const lit_list: Expr = .{ .lit = try lf.makeList(a, &.{ .{ .float = 1 }, .{ .float = nan }, .{ .float = 3 } }) };
    const el: Expr = .element;
    const isnull: Expr = .{ .unary = .{ .op = .is_null, .x = &el } };
    const ev: Expr = .{ .list_eval = .{ .x = &lit_list, .body = &isnull } };
    const g0 = try evalOne(a, f, ev, false);
    try testing.expectEqual(false, g0.cell(0, "o").?.list.get(1).bool);
    const g1 = try evalOne(a, f, ev, true);
    try testing.expectEqual(true, g1.cell(0, "o").?.list.get(1).bool);
    // the sum of the elements: NaN carried by polars, skipped by pandas
    const body: Expr = .{ .element_op = .{ .x = &el, .op = .sum } };
    const sv: Expr = .{ .list_eval = .{ .x = &lit_list, .body = &body } };
    const s0 = try evalOne(a, f, sv, false);
    const c0 = s0.cell(0, "o").?;
    try testing.expect(isNanV(if (c0 == .list) c0.list.get(0) else c0));
    const s1 = try evalOne(a, f, sv, true);
    const c1 = s1.cell(0, "o").?;
    try testing.expectEqual(@as(f64, 4), (if (c1 == .list) c1.list.get(0) else c1).float);
}

test "mutation 2026-11-29: list_eval over a list that is no column: struct_fields on the element (col \"\") reads the scope's storage at compile time and refuses (d1 339)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try oneRow(a);
    // The sub-scope of a literal list has no storage of its own: its one column is `.nulls`, which is no record,
    // so `struct_fields` over it is `BadExpr` at compile time (the storage tag is read with zero rows in scope).
    const lit_list: Expr = .{ .lit = try lf.makeList(a, &.{ .{ .int = 1 }, .{ .int = 2 } }) };
    const el: Expr = .{ .col = "" };
    const sf: Expr = .{ .struct_fields = .{ .x = &el, .fields = &.{} } };
    const ev: Expr = .{ .list_eval = .{ .x = &lit_list, .body = &sf } };
    try testing.expectError(error.BadExpr, evalOne(a, f, ev, false));
    const ev2: Expr = .{ .list_filter = .{ .x = &lit_list, .pred = &sf } };
    try testing.expectError(error.BadExpr, evalOne(a, f, ev2, false));
}

test "mutation 2026-11-29: a width-typed operation inside another one leaves one value on the stack; a width pow of a null is a missing operand under nan_is_missing (d1 395 396 397 398)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]Column{ .{ .name = "p", .type = .int8 }, .{ .name = "q", .type = .int8 }, .{ .name = "r", .type = .int8 } };
    const f = try st.mk(a, &cols, &.{&.{ .{ .int = 1 }, .{ .int = 2 }, .{ .int = 3 } }});
    const p: Expr = .{ .col = "p" };
    const q: Expr = .{ .col = "q" };
    const r: Expr = .{ .col = "r" };
    const pq: Expr = .{ .binary = .{ .op = .add, .l = &p, .r = &q } };
    const sum3: Expr = .{ .binary = .{ .op = .add, .l = &pq, .r = &r } };
    const g = try evalOne(a, f, sum3, false);
    try testing.expectEqual(@as(i64, 6), g.cell(0, "o").?.int);
    // Float32 ** 0 of a null: null; with the option a null is a NaN and `nan ** 0` is 1
    const f32cols = [_]Column{.{ .name = "x", .type = .float32 }};
    const h = try st.mk(a, &f32cols, &.{&.{.null}});
    const x: Expr = .{ .col = "x" };
    const zero: Expr = .{ .lit = .{ .int = 0 } };
    const pw: Expr = .{ .binary = .{ .op = .pow, .l = &x, .r = &zero } };
    const g0 = try evalOne(a, h, pw, false);
    try testing.expect(g0.cell(0, "o").? == .null);
    const g1 = try evalOne(a, h, pw, true);
    try testing.expectEqual(@as(f64, 1), g1.cell(0, "o").?.float);
}

test "mutation 2026-11-29: is_close of a null stays null, and an is_close inside an and leaves one value on the stack (d1 420 422)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try oneRow(a);
    const one: Expr = .{ .lit = .{ .float = 1 } };
    const nul: Expr = .{ .lit = .null };
    const ic: Expr = .{ .is_close = .{ .l = &nul, .r = &one } };
    const g = try evalOne(a, f, ic, false);
    try testing.expect(g.cell(0, "o").? == .null);
    const ic2: Expr = .{ .is_close = .{ .l = &one, .r = &one } };
    const no: Expr = .{ .lit = .{ .bool = false } };
    const both: Expr = .{ .binary = .{ .op = .@"and", .l = &ic2, .r = &no } };
    const h = try evalOne(a, f, both, false);
    try testing.expectEqual(false, h.cell(0, "o").?.bool);
}

test "mutation 2026-11-29: min and max of two cells: a NaN or null loses to a number, anything else is null (d1 370 373 377 378 381 386)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try oneRow(a);
    const nul: Expr = .{ .lit = .null };
    const txt: Expr = .{ .lit = .{ .text = "a" } };
    const num: Expr = .{ .lit = .{ .float = 1 } };
    const nn: Expr = .{ .lit = .{ .float = nan } };
    const cases = [_]struct { op: df.Binary, l: *const Expr, r: *const Expr, want: ?f64 }{
        .{ .op = .min, .l = &nul, .r = &txt, .want = null },
        .{ .op = .max, .l = &nn, .r = &txt, .want = null },
        .{ .op = .max, .l = &txt, .r = &nn, .want = null },
        .{ .op = .max, .l = &num, .r = &nn, .want = 1 },
        .{ .op = .max, .l = &nn, .r = &num, .want = 1 },
        .{ .op = .min, .l = &num, .r = &nn, .want = 1 },
    };
    for (cases) |c| {
        const g = try evalOne(a, f, .{ .binary = .{ .op = c.op, .l = c.l, .r = c.r } }, false);
        const v = g.cell(0, "o").?;
        if (c.want) |w| {
            try testing.expectEqual(w, v.float);
        } else try testing.expect(v == .null);
    }
    // a bit operation on a float is null
    const fl: Expr = .{ .lit = .{ .float = 1.5 } };
    const three: Expr = .{ .lit = .{ .int = 3 } };
    const g = try evalOne(a, f, .{ .binary = .{ .op = .bit_and, .l = &fl, .r = &three } }, false);
    try testing.expect(g.cell(0, "o").? == .null);
}

test "mutation 2026-11-29: cast: an unknown zone is refused, a wrap cast of an unparsable text to a float is null (d1 506 517)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{.{ .name = "t", .type = .text }}, &.{&.{.{ .text = "x" }}});
    try testing.expectError(error.BadExpr, df.cast(a, f, .{ .col = "t", .to = .timestamp, .zone = "No/Such_Zone" }));
    const g = try df.cast(a, f, .{ .col = "t", .to = .float, .on_error = .wrap });
    try testing.expect(g.cell(0, "t").? == .null);
}

test "mutation 2026-11-29: argWhere reads nan_is_missing for its condition (d1 523 524)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try xf(a, &.{ .{ .float = 1 }, .{ .float = nan }, .{ .float = 4 } });
    const x: Expr = .{ .col = "x" };
    const three: Expr = .{ .lit = .{ .float = 3 } };
    const gt: Expr = .{ .binary = .{ .op = .gt, .l = &x, .r = &three } };
    const p = try df.argWhereIn(a, f, &gt, false);
    try testing.expectEqual(@as(usize, 2), p.len); // NaN > 3 and 4 > 3
    const q = try df.argWhereIn(a, f, &gt, true);
    try testing.expectEqual(@as(usize, 1), q.len);
    try testing.expectEqual(@as(u32, 2), q[0]);
}

test "mutation 2026-11-29: is_close of a number and a null is null, nan_is_missing off (d1 420)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try oneRow(a);
    const one: Expr = .{ .lit = .{ .float = 1 } };
    const nul: Expr = .{ .lit = .null };
    const g = try evalOne(a, f, .{ .is_close = .{ .l = &one, .r = &nul } }, false);
    try testing.expect(g.cell(0, "o").? == .null);
    // with the option a null is a NaN: not close to a number
    const h = try evalOne(a, f, .{ .is_close = .{ .l = &one, .r = &nul } }, true);
    try testing.expectEqual(false, h.cell(0, "o").?.bool);
}

test "mutation 2026-11-29: a join on boxed key cells: with nan_is_missing a NaN key matches a null key (d1 222 223)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const l = try st.mk(a, &.{ .{ .name = "k", .type = .text }, .{ .name = "x", .type = .int } }, &.{
        &.{ .{ .float = nan }, .{ .int = 1 } },
        &.{ .{ .text = "a" }, .{ .int = 2 } },
    });
    const r = try st.mk(a, &.{ .{ .name = "k", .type = .text }, .{ .name = "y", .type = .int } }, &.{
        &.{ .null, .{ .int = 7 } },
        &.{ .{ .text = "a" }, .{ .int = 8 } },
    });
    const g = try df.join(a, l, r, .{ .on = "k", .how = .inner });
    try testing.expectEqual(@as(usize, 1), g.len); // a NaN is not a null: only "a"
    const h = try df.join(a, l, r, .{ .on = "k", .how = .inner, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 2), h.len); // the one missing key matches itself
}

test "mutation 2026-11-29: a Float32 column keeps its NaN and rounds a float to f32 in a carried-over branch (d1 459 460 462)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{.{ .name = "x", .type = .float32 }}, &.{ &.{.null}, &.{.{ .float = nan }} });
    const x: Expr = .{ .col = "x" };
    const tenth: Expr = .{ .lit = .{ .float = 0.1 } };
    const both = [_]Expr{ x, tenth };
    const g = try evalOne(a, f, .{ .coalesce = &both }, false);
    try testing.expectEqual(@as(f64, @as(f32, 0.1)), g.cell(0, "o").?.float); // a Float32 result holds f32 values
    try testing.expect(isNanV(g.cell(1, "o").?));
}

test "mutation 2026-11-29: to_datetime infer reads the format from the first present cell, a NaN cell is not one (d1 337)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{.{ .name = "s", .type = .text }}, &.{
        &.{.{ .float = nan }},
        &.{.{ .text = "2024-01-02T03:04:05" }},
    });
    const x: Expr = .{ .col = "s" };
    const g = try evalOne(a, f, .{ .to_datetime = .{ .x = &x } }, false);
    try testing.expect(g.cell(1, "o").? != .null);
}

test "mutation 2026-11-29: aggregate with an fx rate multiplies every cell before the sum, the clean-column path does not skip it (d1 251 252)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{ .{ .name = "k", .type = .int }, .{ .name = "x", .type = .float }, .{ .name = "r", .type = .float } }, &.{
        &.{ .{ .int = 1 }, .{ .float = 10 }, .{ .float = 2 } },
        &.{ .{ .int = 1 }, .{ .float = 20 }, .{ .float = 3 } },
    });
    const g = try df.aggregate(a, f, .{ .group_by = &.{"k"}, .aggs = &.{.{ .src = "x", .out = "s", .func = .sum }}, .fx = .{ .rate_col = "r" } });
    try testing.expectEqual(@as(f64, 80), g.cell(0, "s").?.float); // 10 * 2 + 20 * 3
}

test "mutation 2026-11-29: a column of mixed int and unsigned cells: a negative int and an unsigned above Int64 meet in a float, unsigned alone make UInt64 (d1 475 476 500 501)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const big: u64 = 18_446_744_073_709_551_615;
    const m: Expr = .{ .col = "m" };
    const f = try st.mk(a, &.{.{ .name = "m", .type = .int }}, &.{ &.{.{ .int = -1 }}, &.{.{ .uint = big }} });
    const g = try evalOne(a, f, m, false);
    try testing.expectEqual(df.ColumnType.float, g.columns[g.columns.len - 1].type);
    try testing.expectEqual(@as(f64, -1), g.cell(0, "o").?.float);
    try testing.expectEqual(@as(f64, 18446744073709551616.0), g.cell(1, "o").?.float);
    const h = try st.mk(a, &.{.{ .name = "m", .type = .int }}, &.{ &.{.{ .uint = big }}, &.{.{ .uint = big - 1 }} });
    const k = try evalOne(a, h, m, false);
    try testing.expectEqual(df.ColumnType.uint64, k.columns[k.columns.len - 1].type);
    try testing.expectEqual(big - 1, k.cell(1, "o").?.uint);
}

test "mutation 2026-11-29: a Float32 branch and an Int8 branch of a coalesce: the column is Float32 and its cells are the fitted ones (d1 487 493)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try st.mk(a, &.{ .{ .name = "x", .type = .float32 }, .{ .name = "i", .type = .int8 } }, &.{
        &.{ .{ .float = 1.5 }, .{ .int = 7 } },
        &.{ .null, .{ .int = 3 } },
    });
    const x: Expr = .{ .col = "x" };
    const i: Expr = .{ .col = "i" };
    const both = [_]Expr{ x, i };
    const g = try evalOne(a, f, .{ .coalesce = &both }, false);
    try testing.expectEqual(df.ColumnType.float32, g.columns[g.columns.len - 1].type);
    try testing.expectEqual(@as(f64, 1.5), g.cell(0, "o").?.float);
    try testing.expectEqual(@as(f64, 3), g.cell(1, "o").?.float);
}
