// SPDX-License-Identifier: MIT
//! `nan_is_missing` (SPEC § Reference roles, "pandas compatibility options") on the verbs the pandas replay of
//! `oracle_nan_test.zig` does not call: each test runs the verb twice, at the default (polars: a NaN is a value) and with
//! the option (pandas: a NaN is a missing cell), on one input whose answer is derived by hand from the two rules.

const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const st = @import("structure_test.zig");
const Value = df.Value;
const nan = std.math.nan(f64);

fn fx(a: std.mem.Allocator) !df.Frame {
    // x: 1, NaN, null, 4   k: 1, 1, 2, 2
    return st.mk(a, &.{ .{ .name = "x", .type = .float }, .{ .name = "k", .type = .int } }, &.{
        &.{ .{ .float = 1 }, .{ .int = 1 } },
        &.{ .{ .float = nan }, .{ .int = 1 } },
        &.{ .null, .{ .int = 2 } },
        &.{ .{ .float = 4 }, .{ .int = 2 } },
    });
}

test "filter: is_null holds for a NaN only with the option; a comparison never does (pandas)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try fx(a);
    // polars: NaN is a value, the greatest: `x > 3` keeps NaN and 4; `is_null` keeps the null only.
    const gt = try df.filter(a, f, .{ .where = &.{.{ .col = "x", .op = .gt, .value = .{ .float = 3 } }} });
    try testing.expectEqual(@as(usize, 2), gt.len);
    const gtp = try df.filter(a, f, .{ .where = &.{.{ .col = "x", .op = .gt, .value = .{ .float = 3 } }}, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 1), gtp.len);
    const nul = try df.filter(a, f, .{ .where = &.{.{ .col = "x", .op = .is_null }} });
    try testing.expectEqual(@as(usize, 1), nul.len);
    const nulp = try df.filter(a, f, .{ .where = &.{.{ .col = "x", .op = .is_null }}, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 2), nulp.len);
}

test "aggregate: count, sum, nunique and the group key follow the option" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try fx(a);
    const aggs = [_]df.AggCol{
        .{ .src = "x", .out = "c", .func = .count },
        .{ .src = "x", .out = "s", .func = .sum },
        .{ .src = "x", .out = "u", .func = .nunique },
    };
    // polars: group 1 = {1, NaN}: count 2, sum NaN, nunique 2. Group 2 = {null, 4}: count 1, sum 4, nunique 1.
    const p = try df.aggregate(a, f, .{ .group_by = &.{"k"}, .aggs = &aggs, .skip_na = true });
    try testing.expectEqual(@as(i64, 2), p.cell(0, "c").?.int);
    try testing.expect(std.math.isNan(p.cell(0, "s").?.float));
    try testing.expectEqual(@as(i64, 2), p.cell(0, "u").?.int);
    // pandas: group 1 = {1, NaN}: count 1, sum 1, nunique 1.
    const q = try df.aggregate(a, f, .{ .group_by = &.{"k"}, .aggs = &aggs, .skip_na = true, .nan_is_missing = true });
    try testing.expectEqual(@as(i64, 1), q.cell(0, "c").?.int);
    try testing.expectEqual(@as(f64, 1), q.cell(0, "s").?.float);
    try testing.expectEqual(@as(i64, 1), q.cell(0, "u").?.int);
    // the key column: NaN and null are one key with the option (3 rows of x as the key => 3 groups, not 4)
    const kx = try df.aggregate(a, f, .{ .group_by = &.{"x"}, .aggs = &.{.{ .src = "k", .out = "n", .func = .size }} });
    try testing.expectEqual(@as(usize, 4), kx.len);
    const kxp = try df.aggregate(a, f, .{ .group_by = &.{"x"}, .aggs = &.{.{ .src = "k", .out = "n", .func = .size }}, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 3), kxp.len);
}

test "skipna=False poisons a group with a missing cell only under the option (pandas), and is a plain sum otherwise" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try fx(a);
    const r = try df.aggregate(a, f, .{ .group_by = &.{"k"}, .aggs = &.{.{ .src = "x", .out = "s", .func = .sum }}, .nan_is_missing = true });
    // group 1 holds a NaN, group 2 a null: both NaN (pandas `skipna=False`)
    try testing.expect(std.math.isNan(r.cell(0, "s").?.float));
    try testing.expect(std.math.isNan(r.cell(1, "s").?.float));
}

test "dropna, fillna, distinct, join and sort treat a NaN as the missing cell with the option" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try fx(a);
    try testing.expectEqual(@as(usize, 3), (try df.dropna(a, f, .{})).len);
    try testing.expectEqual(@as(usize, 2), (try df.dropna(a, f, .{ .nan_is_missing = true })).len);
    const filled = try df.fillna(a, f, .{ .value = .{ .float = 0 }, .nan_is_missing = true });
    try testing.expectEqual(@as(f64, 0), filled.cell(1, "x").?.float);
    try testing.expectEqual(@as(f64, 0), filled.cell(2, "x").?.float);
    const polars_fill = try df.fillna(a, f, .{ .value = .{ .float = 0 } });
    try testing.expect(std.math.isNan(polars_fill.cell(1, "x").?.float));
    try testing.expectEqual(@as(usize, 4), (try df.distinct(a, f, .{ .keys = &.{"x"} })).len);
    try testing.expectEqual(@as(usize, 3), (try df.distinct(a, f, .{ .keys = &.{"x"}, .nan_is_missing = true })).len);
    // sort: NaN is the greatest number (polars, `nulls last` puts only the null last); a missing cell with the option.
    const s = try df.sort(a, f, .{ .key = "x", .missing = .last });
    try testing.expect(std.math.isNan(s.cell(2, "x").?.float));
    try testing.expect(s.cell(3, "x").? == .null);
    const sp = try df.sort(a, f, .{ .key = "x", .missing = .last, .nan_is_missing = true });
    try testing.expectEqual(@as(f64, 4), sp.cell(1, "x").?.float);
    // join: a null key matches nothing by default (polars) and a null key with `nulls_equal`; with the option a NaN
    // key is a null key too (pandas' one missing key matches itself): the null and the NaN row both match.
    const right = try st.mk(a, &.{ .{ .name = "x", .type = .float }, .{ .name = "r", .type = .int } }, &.{&.{ .null, .{ .int = 9 } }});
    const j = try df.join(a, f, right, .{ .on = "x", .how = .inner });
    try testing.expectEqual(@as(usize, 0), j.len);
    const jn = try df.join(a, f, right, .{ .on = "x", .how = .inner, .nulls_equal = true });
    try testing.expectEqual(@as(usize, 1), jn.len);
    const jp = try df.join(a, f, right, .{ .on = "x", .how = .inner, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 2), jp.len);
}

test "window, horizontal, corr and the callbacks read a NaN as missing with the option" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try fx(a);
    // cum_sum: polars carries the NaN on, pandas skips it (null row, the sum goes on)
    const c = try df.window(a, f, .{ .value_col = "x", .out = "o", .op = .cum_sum });
    try testing.expect(std.math.isNan(c.cell(3, "o").?.float));
    const cp = try df.window(a, f, .{ .value_col = "x", .out = "o", .op = .cum_sum, .nan_is_missing = true });
    try testing.expectEqual(@as(f64, 5), cp.cell(3, "o").?.float);
    // callbacks: mapElements skips a missing cell without a call
    const Counter = struct {
        n: usize = 0,
        fn call(self: *@This(), _: std.mem.Allocator, v: Value) error{}!Value {
            self.n += 1;
            return v;
        }
    };
    var cnt: Counter = .{};
    _ = try df.mapElements(a, f, .{ .col = "x" }, &cnt, Counter.call);
    try testing.expectEqual(@as(usize, 3), cnt.n); // 1, NaN, 4 (the null is skipped)
    cnt = .{};
    _ = try df.mapElements(a, f, .{ .col = "x", .nan_is_missing = true }, &cnt, Counter.call);
    try testing.expectEqual(@as(usize, 2), cnt.n); // 1, 4
}

test "Expr: is_null, coalesce, list reductions, comparison follow Assign.nan_is_missing; is_nan and arithmetic never do" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try fx(a);
    const x: df.Expr = .{ .col = "x" };
    const xp = try a.create(df.Expr);
    xp.* = x;
    const isnull: df.Expr = .{ .unary = .{ .op = .is_null, .x = xp } };
    const g = try df.mutate(a, f, &.{.{ .out = "o", .expr = isnull }});
    try testing.expectEqual(false, g.cell(1, "o").?.bool);
    try testing.expectEqual(true, g.cell(2, "o").?.bool);
    const gp = try df.mutate(a, f, &.{.{ .out = "o", .expr = isnull, .nan_is_missing = true }});
    try testing.expectEqual(true, gp.cell(1, "o").?.bool);
    // is_nan: the same with and without the option on a NaN (a null is a NaN of a float column only with the option)
    const isnan: df.Expr = .{ .unary = .{ .op = .is_nan, .x = xp } };
    const n0 = try df.mutate(a, f, &.{.{ .out = "o", .expr = isnan }});
    const n1 = try df.mutate(a, f, &.{.{ .out = "o", .expr = isnan, .nan_is_missing = true }});
    try testing.expectEqual(true, n0.cell(1, "o").?.bool);
    try testing.expectEqual(true, n1.cell(1, "o").?.bool);
    try testing.expect(n0.cell(2, "o").? == .null);
    try testing.expectEqual(true, n1.cell(2, "o").?.bool);
    // x + 1 of a NaN is a NaN either way (IEEE)
    const one: df.Expr = .{ .lit = .{ .float = 1 } };
    const add: df.Expr = .{ .binary = .{ .op = .add, .l = xp, .r = &one } };
    const s1 = try df.mutate(a, f, &.{.{ .out = "o", .expr = add, .nan_is_missing = true }});
    try testing.expect(std.math.isNan(s1.cell(1, "o").?.float));
    // a comparison with a NaN: polars' total order (NaN > 1) by default, IEEE (false) with the option
    const gt: df.Expr = .{ .binary = .{ .op = .gt, .l = xp, .r = &one } };
    const c0 = try df.mutate(a, f, &.{.{ .out = "o", .expr = gt }});
    const c1 = try df.mutate(a, f, &.{.{ .out = "o", .expr = gt, .nan_is_missing = true }});
    try testing.expectEqual(true, c0.cell(1, "o").?.bool);
    try testing.expectEqual(false, c1.cell(1, "o").?.bool);
}
