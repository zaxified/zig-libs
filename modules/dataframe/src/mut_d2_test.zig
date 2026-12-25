// SPDX-License-Identifier: MIT
//! Delta mutation run 2026-11-29 (part D2: frameops core analysis window seriesfn corr csvio spec structure colfn
//! callback render frame root), the NaN/null campaign since the card's run (d881d3e79..d0a41f54a). One test per
//! group of surviving mutants that are not equivalent; the ids each test kills are in its name (`d2 <ids>`).
//! Expected values come from SPEC § Reference roles, the frozen vectors (`oracle_nan_vectors.json`) or by hand from
//! the rule written in each test's comment, never from a run of the code under test.

const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const fm = @import("frame.zig");
const st = @import("structure_test.zig");

const Value = df.Value;
const Frame = df.Frame;
const Column = df.Column;
const nan = std.math.nan(f64);
const inf = std.math.inf(f64);

fn i(x: i64) Value {
    return .{ .int = x };
}

fn f(x: f64) Value {
    return .{ .float = x };
}

fn isNan(v: Value) bool {
    return v == .float and std.math.isNan(v.float);
}

fn agg1(a: std.mem.Allocator, fr: Frame, func: df.AggFn, extra: df.AggCol) !Frame {
    var ag = extra;
    ag.src = "x";
    ag.out = "o";
    ag.func = func;
    return df.aggregate(a, fr, .{ .group_by = &.{"g"}, .aggs = &.{ag} });
}

// ── core.accumulate: min/max/arg_* with a NaN (polars: a NaN loses while any other value is there) ──────────────────

test "aggregate max/min/arg_max/arg_min: a NaN last, first or alone (d2 10055 10056 10058 10070 10072)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // rows 0-1: group 1 = [3, NaN]; rows 2-3: group 2 = [NaN, 3]; rows 4-5: group 3 = [NaN, NaN].
    // SPEC § Reference roles: min/max/arg_min/arg_max pass over a NaN while any other value is there,
    // all-NaN gives NaN and `arg_*` its first position.
    const fr = try st.mk(a, &.{ .{ .name = "g", .type = .int }, .{ .name = "x", .type = .float } }, &.{
        &.{ i(1), f(3) },   &.{ i(1), f(nan) },
        &.{ i(2), f(nan) }, &.{ i(2), f(3) },
        &.{ i(3), f(nan) }, &.{ i(3), f(nan) },
        &.{ i(4), f(7) },   &.{ i(4), f(7) },
    });
    const mx = try agg1(a, fr, .max, .{ .src = "", .out = "", .func = .max });
    try testing.expectEqual(@as(f64, 3), mx.cell(0, "o").?.float);
    try testing.expectEqual(@as(f64, 3), mx.cell(1, "o").?.float);
    try testing.expect(isNan(mx.cell(2, "o").?));
    const mn = try agg1(a, fr, .min, .{ .src = "", .out = "", .func = .min });
    try testing.expectEqual(@as(f64, 3), mn.cell(0, "o").?.float);
    try testing.expectEqual(@as(f64, 3), mn.cell(1, "o").?.float);
    try testing.expect(isNan(mn.cell(2, "o").?));
    // arg_*: positions in the whole frame
    const amx = try agg1(a, fr, .arg_max, .{ .src = "", .out = "", .func = .arg_max });
    try testing.expectEqual(@as(i64, 0), amx.cell(0, "o").?.int);
    try testing.expectEqual(@as(i64, 3), amx.cell(1, "o").?.int);
    try testing.expectEqual(@as(i64, 4), amx.cell(2, "o").?.int);
    // equal cells: the first position (d2 10072)
    try testing.expectEqual(@as(i64, 6), amx.cell(3, "o").?.int);
    const amn = try agg1(a, fr, .arg_min, .{ .src = "", .out = "", .func = .arg_min });
    try testing.expectEqual(@as(i64, 0), amn.cell(0, "o").?.int);
    try testing.expectEqual(@as(i64, 3), amn.cell(1, "o").?.int);
    try testing.expectEqual(@as(i64, 4), amn.cell(2, "o").?.int);
}

test "aggregate max keeps the first of equal cells: 0.0 then -0.0 is 0.0 (d2 10060)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // `Value.order` calls 0.0 and -0.0 equal; the first of equals wins (as `min`, and `arg_max`'s "first position").
    const fr = try st.mk(a, &.{ .{ .name = "g", .type = .int }, .{ .name = "x", .type = .float } }, &.{
        &.{ i(1), f(0.0) }, &.{ i(1), f(-0.0) },
    });
    const mx = try agg1(a, fr, .max, .{ .src = "", .out = "", .func = .max });
    try testing.expect(!std.math.signbit(mx.cell(0, "o").?.float));
}

// ── core.accumulate any/all: a NaN is a missing cell only with the option (pandas skipna) ───────────────────────────

test "aggregate any/all over a lone NaN: a truthy value (polars), skipped with nan_is_missing (pandas) (d2 10041)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fr = try st.mk(a, &.{ .{ .name = "g", .type = .int }, .{ .name = "x", .type = .float } }, &.{
        &.{ i(1), f(nan) }, &.{ i(1), f(0) },
    });
    const aggs = [_]df.AggCol{ .{ .src = "x", .out = "any", .func = .any }, .{ .src = "x", .out = "all", .func = .all } };
    // polars: the cells are NaN (truthy) and 0 (falsy): any true, all false.
    const p = try df.aggregate(a, fr, .{ .group_by = &.{"g"}, .aggs = &aggs });
    try testing.expect(p.cell(0, "any").?.bool);
    try testing.expect(!p.cell(0, "all").?.bool);
    // pandas: the NaN is skipped, only 0 is left: any false, all false -- and a group of NaN alone: any false, all true.
    const q = try df.aggregate(a, fr, .{ .group_by = &.{"g"}, .aggs = &aggs, .nan_is_missing = true });
    try testing.expect(!q.cell(0, "any").?.bool);
    try testing.expect(!q.cell(0, "all").?.bool);
    const one = try st.mk(a, &.{ .{ .name = "g", .type = .int }, .{ .name = "x", .type = .float } }, &.{&.{ i(1), f(nan) }});
    const r = try df.aggregate(a, one, .{ .group_by = &.{"g"}, .aggs = &aggs, .nan_is_missing = true });
    try testing.expect(!r.cell(0, "any").?.bool);
    try testing.expect(r.cell(0, "all").?.bool);
    const s = try df.aggregate(a, one, .{ .group_by = &.{"g"}, .aggs = &aggs });
    try testing.expect(s.cell(0, "any").?.bool);
    try testing.expect(s.cell(0, "all").?.bool);
}

// ── core.quantileInterp over data holding a NaN (polars: the greatest value) ────────────────────────────────────────

fn quantiles(a: std.mem.Allocator, data: []const f64, q: f64, interp: df.Interpolation) !Value {
    const rows = try a.alloc([]const Value, data.len);
    for (rows, data) |*r, x| r.* = try a.dupe(Value, &.{ i(1), f(x) });
    const fr = try st.mk(a, &.{ .{ .name = "g", .type = .int }, .{ .name = "x", .type = .float } }, rows);
    const p = try df.aggregate(a, fr, .{ .group_by = &.{"g"}, .aggs = &.{.{ .src = "x", .out = "o", .func = .quantile, .q = q, .interpolation = interp }} });
    return p.cell(0, "o").?;
}

test "quantile of [4, NaN, 1, 2]: sorted 1 2 4 NaN, every interpolation at 0.25, 0.5, 0.9, 1 (d2 10109 10112 10113 10116 10117 10119 10121 10124 10125 10142 10143)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const d = [_]f64{ 4, nan, 1, 2 };
    // n = 4, h = 3 q. q = 0.25: h = 0.75 between 1 and 2.
    try testing.expectEqual(@as(f64, 1.75), (try quantiles(a, &d, 0.25, .linear)).float);
    try testing.expectEqual(@as(f64, 1), (try quantiles(a, &d, 0.25, .lower)).float);
    try testing.expectEqual(@as(f64, 2), (try quantiles(a, &d, 0.25, .higher)).float);
    try testing.expectEqual(@as(f64, 1.5), (try quantiles(a, &d, 0.25, .midpoint)).float);
    try testing.expectEqual(@as(f64, 2), (try quantiles(a, &d, 0.25, .nearest)).float); // round(0.75) = 1
    try testing.expectEqual(@as(f64, 1), (try quantiles(a, &d, 0.25, .equiprobable)).float); // ceil(4 * 0.25) - 1 = 0
    // q = 0.5: h = 1.5 between 2 and 4; nearest rounds the tie half to even (2).
    try testing.expectEqual(@as(f64, 3), (try quantiles(a, &d, 0.5, .linear)).float);
    try testing.expectEqual(@as(f64, 2), (try quantiles(a, &d, 0.5, .lower)).float);
    try testing.expectEqual(@as(f64, 4), (try quantiles(a, &d, 0.5, .higher)).float);
    try testing.expectEqual(@as(f64, 3), (try quantiles(a, &d, 0.5, .midpoint)).float);
    try testing.expectEqual(@as(f64, 4), (try quantiles(a, &d, 0.5, .nearest)).float);
    try testing.expectEqual(@as(f64, 2), (try quantiles(a, &d, 0.5, .equiprobable)).float); // ceil(2) - 1 = 1
    // q = 0.9: h = 2.7 between 4 and NaN: an interpolation that touches the NaN is NaN.
    try testing.expect(isNan(try quantiles(a, &d, 0.9, .linear)));
    try testing.expectEqual(@as(f64, 4), (try quantiles(a, &d, 0.9, .lower)).float);
    try testing.expect(isNan(try quantiles(a, &d, 0.9, .higher)));
    try testing.expect(isNan(try quantiles(a, &d, 0.9, .midpoint)));
    try testing.expect(isNan(try quantiles(a, &d, 0.9, .nearest)));
    try testing.expect(isNan(try quantiles(a, &d, 0.9, .equiprobable)));
    // q = 1: the greatest value, the NaN, whatever the method says.
    try testing.expect(isNan(try quantiles(a, &d, 1, .linear)));
    try testing.expect(isNan(try quantiles(a, &d, 1, .lower)));
    // q = 0.8 over [1, 2, 3, NaN]: equiprobable ceil(4 * 0.8) - 1 = 3 is the NaN.
    try testing.expect(isNan(try quantiles(a, &[_]f64{ 1, 2, 3, nan }, 0.8, .equiprobable)));
    // 3 values [1, 2, NaN], q = 0.25: h = 0.5, a tie: half to even is 0, so 1 (round half away would be 2).
    try testing.expectEqual(@as(f64, 1), (try quantiles(a, &[_]f64{ 1, 2, nan }, 0.25, .nearest)).float);
    // five values [1, 2, 3, 4, NaN], q = 0.5: h = 2 exactly: higher is xs[2], not xs[3].
    try testing.expectEqual(@as(f64, 3), (try quantiles(a, &[_]f64{ 1, 2, 3, 4, nan }, 0.5, .higher)).float);
    // infinite neighbours (lerp): [-inf, 1] median is -inf; [-inf, inf] median is NaN (inf - inf).
    try testing.expectEqual(-inf, (try quantiles(a, &[_]f64{ -inf, 1 }, 0.5, .linear)).float);
    try testing.expect(isNan(try quantiles(a, &[_]f64{ -inf, inf }, 0.5, .linear)));
}

// ── core.holds: a NaN predicate value is a missing cell with the option ──────────────────────────────────────────────

test "filter: x < NaN over ints keeps every row (polars: NaN greatest) and none with nan_is_missing (d2 10154)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fr = try st.mk(a, &.{.{ .name = "x", .type = .int }}, &.{ &.{i(1)}, &.{i(2)}, &.{i(3)} });
    const w = [_]df.Predicate{.{ .col = "x", .op = .lt, .value = f(nan) }};
    const p = try df.filter(a, fr, .{ .where = &w });
    try testing.expectEqual(@as(usize, 3), p.len);
    const q = try df.filter(a, fr, .{ .where = &w, .nan_is_missing = true });
    try testing.expectEqual(@as(usize, 0), q.len);
}

// ── core.accumulateDistinct: the key encoding of a NaN inside a nested cell follows the option ──────────────────────

test "nunique of list cells [NaN] and [null]: two keys (polars), one with nan_is_missing (pandas) (d2 10098 10099)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = try a.dupe(Column, &.{
        .{ .name = "g", .type = .int },
        .{ .name = "l", .type = .list, .inner = &.{.{ .name = "", .type = .float }} },
    });
    var b = try fm.FrameBuilder.init(a, cols, 2);
    const items = try a.create(fm.ColumnData);
    items.* = try fm.columnFromCells(a, &.{ f(nan), .null });
    try b.appendRow(&.{ i(1), .{ .list = .{ .items = items, .start = 0, .end = 1 } } });
    try b.appendRow(&.{ i(1), .{ .list = .{ .items = items, .start = 1, .end = 2 } } });
    const fr = try b.toOwned();
    const aggs = [_]df.AggCol{.{ .src = "l", .out = "u", .func = .nunique }};
    const p = try df.aggregate(a, fr, .{ .group_by = &.{"g"}, .aggs = &aggs });
    try testing.expectEqual(@as(i64, 2), p.cell(0, "u").?.int);
    const q = try df.aggregate(a, fr, .{ .group_by = &.{"g"}, .aggs = &aggs, .nan_is_missing = true });
    try testing.expectEqual(@as(i64, 1), q.cell(0, "u").?.int);
}

// ── frameops: the declared type follows the operand types, also when no cell is left ────────────────────────────────

test "arithScalar: an all-null Int8 column plus 1 is declared Int64, not the cells' Float64 (d2 10158)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // polars: Int8 + 1 is Int64 whatever the cells say; no cell to say anything here.
    const fr = try st.mk(a, &.{.{ .name = "x", .type = .int8 }}, &.{ &.{.null}, &.{.null} });
    const r = try df.arithScalar(a, fr, .add, i(1), .{});
    try testing.expectEqual(df.ColumnType.int, r.columns[0].type);
}

// ── callback: the option reaches the partition keys and the present count ───────────────────────────────────────────

fn lenOf(_: void, _: std.mem.Allocator, w: []const Value) Value {
    return i(@intCast(w.len));
}

fn atLeast(k: usize, _: std.mem.Allocator, g: Frame) bool {
    return g.len >= k;
}

fn same(_: void, _: std.mem.Allocator, g: Frame) Frame {
    return g;
}

fn intsOf(fr: Frame, name: []const u8, want: []const ?i64) !void {
    const c = fr.columnIndex(name).?;
    try testing.expectEqual(want.len, fr.len);
    for (want, 0..) |w, r| {
        const v = fr.columnAt(c).get(r);
        if (w) |x| try testing.expectEqual(x, v.int) else try testing.expect(v == .null);
    }
}

test "rollingMap: min_periods counts present cells (a NaN is present, or not with the option) (d2 10574 10575)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fr = try st.mk(a, &.{.{ .name = "x", .type = .float }}, &.{ &.{f(1)}, &.{f(nan)}, &.{f(3)}, &.{f(4)} });
    // window 2, min_periods 2 (the default): polars counts the NaN as present.
    const p = try df.rollingMap(a, fr, .{ .col = "x", .out = .{ .name = "n", .type = .int }, .window = 2 }, {}, lenOf);
    try intsOf(p, "n", &.{ null, 2, 2, 2 });
    // pandas: the NaN is not present, the windows holding it fall short.
    const q = try df.rollingMap(a, fr, .{ .col = "x", .out = .{ .name = "n", .type = .int }, .window = 2, .nan_is_missing = true }, {}, lenOf);
    try intsOf(q, "n", &.{ null, null, null, 2 });
}

test "rollingMap partitions, mapGroups and filterGroups: a NaN key and a null key are two groups, one with the option (d2 10572 10573 10576 10577 10578 10579 10580 10581)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // key k: NaN, null, NaN, null; i = 1..4.
    const fr = try st.mk(a, &.{ .{ .name = "k", .type = .float }, .{ .name = "i", .type = .int } }, &.{
        &.{ f(nan), i(1) }, &.{ .null, i(2) }, &.{ f(nan), i(3) }, &.{ .null, i(4) },
    });
    // rollingMap over i, window 2, min_periods 1, partitioned by k: windows never cross a group.
    const p = try df.rollingMap(a, fr, .{ .col = "i", .out = .{ .name = "n", .type = .int }, .window = 2, .min_periods = 1, .partition_by = &.{"k"} }, {}, lenOf);
    try intsOf(p, "n", &.{ 1, 1, 2, 2 });
    const q = try df.rollingMap(a, fr, .{ .col = "i", .out = .{ .name = "n", .type = .int }, .window = 2, .min_periods = 1, .partition_by = &.{"k"}, .nan_is_missing = true }, {}, lenOf);
    try intsOf(q, "n", &.{ 1, 2, 2, 2 });
    // mapGroups returns each group in first-seen order: NaN rows then null rows; with the option one group, input order.
    const g0 = try df.mapGroups(a, fr, .{ .by = &.{"k"} }, {}, same);
    try intsOf(g0, "i", &.{ 1, 3, 2, 4 });
    const g1 = try df.mapGroups(a, fr, .{ .by = &.{"k"}, .nan_is_missing = true }, {}, same);
    try intsOf(g1, "i", &.{ 1, 2, 3, 4 });
    // filterGroups: a group of 4 rows exists only with the option.
    const h0 = try df.filterGroups(a, fr, .{ .by = &.{"k"} }, @as(usize, 4), atLeast);
    try testing.expectEqual(@as(usize, 0), h0.len);
    const h1 = try df.filterGroups(a, fr, .{ .by = &.{"k"}, .nan_is_missing = true }, @as(usize, 4), atLeast);
    try testing.expectEqual(@as(usize, 4), h1.len);
}

// ── corr: a NaN in the pair is a NaN result (polars), the row is left out with the option (pandas) ──────────────────

fn near(want: f64, got: f64) !void {
    try testing.expect(@abs(want - got) < 1e-9);
}

test "corr and cov: a NaN makes the pair NaN, nan_is_missing drops its row (d2 10520 10521 10522 10523 10524 10533)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // a: 1 2 3 4 NaN; b: 2 4 6 8 10; c: 1 NaN 3 4 5
    const fr = try st.mk(a, &.{ .{ .name = "a", .type = .float }, .{ .name = "b", .type = .float }, .{ .name = "c", .type = .float } }, &.{
        &.{ f(1), f(2), f(1) }, &.{ f(2), f(4), f(nan) },  &.{ f(3), f(6), f(3) },
        &.{ f(4), f(8), f(4) }, &.{ f(nan), f(10), f(5) },
    });
    const p = try df.corr(a, fr, .{});
    // result column j+1 holds the correlation with column `j`; row 0 is a
    try testing.expect(isNan(p.cell(0, "b").?)); // (a, b): a holds a NaN
    try testing.expect(isNan(p.cell(1, "a").?)); // symmetric, b over a
    try testing.expect(isNan(p.cell(1, "c").?)); // (b, c): c holds a NaN
    try testing.expect(isNan(p.cell(2, "b").?)); // c over b: b's pair holds c's NaN
    const q = try df.corr(a, fr, .{ .nan_is_missing = true });
    try near(1, q.cell(0, "b").?.float); // rows 0-3: b = 2a
    const cv = try df.cov(a, fr, .{ .cols = &.{ "a", "b" } });
    try testing.expect(isNan(cv.cell(0, "b").?));
    const cq = try df.cov(a, fr, .{ .cols = &.{ "a", "b" }, .nan_is_missing = true });
    try near(10.0 / 3.0, cq.cell(0, "b").?.float); // sum of products 10 over n - 1 = 3
    // one pair only, holding a NaN: cov needs n > ddof as ever, so null, not NaN
    const one = try st.mk(a, &.{ .{ .name = "a", .type = .float }, .{ .name = "b", .type = .float } }, &.{&.{ f(nan), f(1) }});
    const c1 = try df.cov(a, one, .{});
    try testing.expect(c1.cell(0, "b").? == .null);
}

test "corrWith: a NaN in either side makes the pair NaN, the option leaves its row out; no complete row is null (d2 10525 10526 10527 10528 10529 10530 10531 10532)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]Column{ .{ .name = "a", .type = .float }, .{ .name = "b", .type = .float } };
    const l = try st.mk(a, &cols, &.{
        &.{ f(1), f(1) }, &.{ f(2), f(2) }, &.{ f(3), f(3) }, &.{ f(4), f(4) }, &.{ f(nan), f(5) },
    });
    const r = try st.mk(a, &cols, &.{
        &.{ f(2), f(1) }, &.{ f(4), f(2) }, &.{ f(6), f(3) }, &.{ f(8), f(4) }, &.{ f(10), f(nan) },
    });
    const p = try df.corrWith(a, l, r, .{});
    try testing.expect(isNan(p.cell(0, "corr").?)); // NaN on the left
    try testing.expect(isNan(p.cell(1, "corr").?)); // NaN on the right
    const q = try df.corrWith(a, l, r, .{ .nan_is_missing = true });
    try near(1, q.cell(0, "corr").?.float);
    try near(1, q.cell(1, "corr").?.float);
    // no complete row: null
    const e1 = try st.mk(a, &.{.{ .name = "a", .type = .float }}, &.{ &.{.null}, &.{f(1)} });
    const e2 = try st.mk(a, &.{.{ .name = "a", .type = .float }}, &.{ &.{f(1)}, &.{.null} });
    const none = try df.corrWith(a, e1, e2, .{});
    try testing.expect(none.cell(0, "corr").? == .null);
    // one complete row: a correlation of one pair is NaN (no spread), not null
    const o1 = try st.mk(a, &.{.{ .name = "a", .type = .float }}, &.{ &.{f(1)}, &.{.null} });
    const o2 = try st.mk(a, &.{.{ .name = "a", .type = .float }}, &.{ &.{f(2)}, &.{f(3)} });
    const one = try df.corrWith(a, o1, o2, .{});
    try testing.expect(isNan(one.cell(0, "corr").?));
}

// ── seriesfn ────────────────────────────────────────────────────────────────────────────────────────────────────────

fn col1(a: std.mem.Allocator, vals: []const Value) !Frame {
    const rows = try a.alloc([]const Value, vals.len);
    for (rows, vals) |*r, v| r.* = try a.dupe(Value, &.{v});
    return st.mk(a, &.{.{ .name = "x", .type = .float }}, rows);
}

fn boolsOf(fr: Frame, name: []const u8, want: []const bool) !void {
    const c = fr.columnIndex(name).?;
    for (want, 0..) |w, r| try testing.expectEqual(w, fr.columnAt(c).get(r).bool);
}

test "peaks: a NaN is the greatest value (d2 10473 10474 10477 10478)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fr = try col1(a, &.{ f(1), f(nan), f(2), f(nan), f(nan) });
    // max: only the NaN between two numbers beats both neighbours; a NaN beside a NaN beats nothing (equal).
    const mx = try df.peaks(a, fr, "x", .max, "p");
    try boolsOf(mx, "p", &.{ false, true, false, false, false });
    // min: a number beside a NaN is below it; a NaN is below nothing.
    const mn = try df.peaks(a, fr, "x", .min, "p");
    try boolsOf(mn, "p", &.{ true, false, true, false, false });
}

test "autocorr of a constant series is null; of one holding a NaN it is NaN; entropy follows (d2 10482 10485 10486 10487)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const k = try col1(a, &.{ f(3), f(3), f(3), f(3) });
    try testing.expect(df.autocorr(k.series("x").?, 1) == null);
    const n = try col1(a, &.{ f(1), f(2), f(nan), f(4) });
    try testing.expect(std.math.isNan(df.autocorr(n.series("x").?, 1).?));
    // entropy: a NaN poisons; a proper distribution [0.5, 0.5] has ln 2; zeros without normalizing give 0, not null.
    try testing.expect(std.math.isNan(df.entropy(n.series("x").?, std.math.e, true).?));
    const h = try col1(a, &.{ f(0.5), f(0.5) });
    try near(std.math.ln2, df.entropy(h.series("x").?, std.math.e, false).?);
    const z = try col1(a, &.{ f(0), f(0) });
    try near(0, df.entropy(z.series("x").?, std.math.e, false).?);
    try testing.expect(std.math.isNan(df.entropy(z.series("x").?, std.math.e, true).?));
}

test "extremeBy, nUnique, asof: NaN in `by`, the option, the sorted-search edge (d2 10488 10489 10491 10492 10495 10501 10506 10507 10508 10509)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]Column{ .{ .name = "c", .type = .int }, .{ .name = "b", .type = .float } };
    // by = [NaN, 2]: the NaN loses to 2 for max (polars): the second row.
    const f1 = try st.mk(a, &cols, &.{ &.{ i(10), f(nan) }, &.{ i(20), f(2) } });
    try testing.expectEqual(@as(i64, 20), (try df.extremeByIn(f1, "c", "b", .max, false)).int);
    // by = [1, 3]: the later, larger row.
    const f2 = try st.mk(a, &cols, &.{ &.{ i(7), f(1) }, &.{ i(8), f(3) } });
    try testing.expectEqual(@as(i64, 8), (try df.extremeByIn(f2, "c", "b", .max, false)).int);
    // by = [NaN] alone: polars keeps the first row, pandas has no valid row.
    const f3 = try st.mk(a, &cols, &.{&.{ i(5), f(nan) }});
    try testing.expectEqual(@as(i64, 5), (try df.extremeByIn(f3, "c", "b", .max, false)).int);
    try testing.expect((try df.extremeByIn(f3, "c", "b", .max, true)) == .null);
    // nUnique(count_missing = false) of [1, NaN, null]: the null is not counted, the NaN is a value (2).
    const f4 = try col1(a, &.{ f(1), f(nan), .null });
    try testing.expectEqual(@as(usize, 2), try df.nUnique(a, f4, "x", false));
    try testing.expectEqual(@as(usize, 1), try df.nUniqueIn(a, f4, "x", false, true));
    // asof: the last row with a cell at most v; equal counts; a null v finds nothing; leading nulls are skipped.
    const s = try col1(a, &.{ f(1), f(2), f(3) });
    try testing.expectEqual(@as(usize, 1), df.asofIndex(s.series("x").?, f(2)).?);
    try testing.expect(df.asofIndex(s.series("x").?, .null) == null);
    const sn = try col1(a, &.{ .null, f(1), f(3) });
    try testing.expectEqual(@as(usize, 1), df.asofIndex(sn.series("x").?, f(2)).?);
    try testing.expect(df.asofIndex(sn.series("x").?, f(0.5)) == null);
    const sx = try col1(a, &.{ f(1), f(2), f(nan) });
    try testing.expectEqual(@as(usize, 1), df.asofIndex(sx.series("x").?, f(5)).?);
}

// ── frameops: the declared type follows the operand types when every result cell is missing ────────────────────────

fn allNull(a: std.mem.Allocator, ty: df.ColumnType) !Frame {
    return st.mk(a, try a.dupe(Column, &.{.{ .name = "x", .type = ty }}), &.{ &.{.null}, &.{.null} });
}

fn scalarType(a: std.mem.Allocator, ty: df.ColumnType, op: df.Binary, v: Value) !df.ColumnType {
    const r = try df.arithScalar(a, try allNull(a, ty), op, v, .{});
    return r.columns[0].type;
}

test "arithScalar of an all-null column: polars' supertype of the column and the literal (d2 10160 10161 10162 10164 10167 10168 10169 10204 10206 10207 10208 10210)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const T = df.ColumnType;
    // polars (probed 2026-11-29, written in frameops.literalMeet): the literal is Int64 or Float64.
    try testing.expectEqual(T.int, try scalarType(a, .int8, .add, i(1))); // Int8 + 1: Int64
    try testing.expectEqual(T.float, try scalarType(a, .int8, .add, f(1.5))); // Int8 + 1.5: Float64
    try testing.expectEqual(T.float, try scalarType(a, .int8, .div, i(2))); // `/` is Float64
    try testing.expectEqual(T.float, try scalarType(a, .float32, .add, i(1))); // Float32 + 1: Float64
    try testing.expectEqual(T.int, try scalarType(a, .int, .add, i(1))); // Int64 + 1: Int64
    try testing.expectEqual(T.float, try scalarType(a, .int, .div, i(2)));
    try testing.expectEqual(T.float, try scalarType(a, .int, .pow, i(2))); // `**` of integers is a float
    try testing.expectEqual(T.float, try scalarType(a, .float, .add, i(1)));
    try testing.expectEqual(T.float, try scalarType(a, .int, .add, f(1.5)));
}

test "arith of all-null columns: the type of the two columns, `/` a float, widen keeps a float (d2 10169 10191 10192 10194 10195)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const T = df.ColumnType;
    const fi = try allNull(a, .int);
    const ff = try allNull(a, .float);
    const g32 = try allNull(a, .float32);
    try testing.expectEqual(T.float, (try df.arith(a, ff, fi, .add, .{})).columns[0].type);
    try testing.expectEqual(T.float, (try df.arith(a, fi, ff, .add, .{})).columns[0].type);
    try testing.expectEqual(T.int, (try df.arith(a, fi, fi, .add, .{})).columns[0].type);
    try testing.expectEqual(T.float, (try df.arith(a, fi, fi, .div, .{})).columns[0].type);
    try testing.expectEqual(T.float32, (try df.arith(a, g32, g32, .add, .{ .overflow = .widen })).columns[0].type);
}

test "arith: widen keeps Int64 + Int64 an Int64; UInt64 * UInt64 past i128 is the float product; fill_value and a NaN (d2 10170 10171 10179 10198 10201)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const T = df.ColumnType;
    const one = try st.mk(a, &.{.{ .name = "x", .type = .int }}, &.{&.{i(5)}});
    const w = try df.arith(a, one, one, .add, .{ .overflow = .widen });
    try testing.expectEqual(T.int, w.columns[0].type);
    try testing.expectEqual(@as(i64, 10), w.cell(0, "x").?.int);
    // 2^64 - 1 squared does not fit i128: no exact integer, so the plain arithmetic's answer, wrapped or not.
    const big = try st.mk(a, &.{.{ .name = "x", .type = .uint64 }}, &.{&.{.{ .uint = std.math.maxInt(u64) }}});
    const m = try df.arith(a, big, big, .mul, .{ .overflow = .wrap });
    // the product (2^64 - 1)^2 = 3.4028236692093846e38 is not an integer of any width here: a float, never 0
    try testing.expect(@abs(m.cell(0, "x").?.float - 3.4028236692093846e38) < 1e25);
    const m2 = try df.arith(a, big, big, .mul, .{ .overflow = .widen });
    try testing.expect(@abs(m2.cell(0, "x").?.float - 3.4028236692093846e38) < 1e25);
    // fill_value 0 replaces a cell missing on one side: a NaN is not missing by default (NaN + 1 stays NaN)
    const l = try st.mk(a, &.{.{ .name = "x", .type = .float }}, &.{&.{f(nan)}});
    const r = try st.mk(a, &.{.{ .name = "x", .type = .float }}, &.{&.{f(1)}});
    const d = try df.arith(a, l, r, .add, .{ .fill_value = f(0) });
    try testing.expect(isNan(d.cell(0, "x").?));
    const p = try df.arith(a, l, r, .add, .{ .fill_value = f(0), .nan_is_missing = true });
    try testing.expectEqual(@as(f64, 1), p.cell(0, "x").?.float);
    // a cell missing on both sides stays missing, whatever the operator: `max(null, 5)` must not become 5
    const n1 = try st.mk(a, &.{.{ .name = "x", .type = .int }}, &.{&.{.null}});
    const mx = try df.arith(a, n1, n1, .max, .{ .fill_value = i(5) });
    try testing.expect(mx.cell(0, "x").? == .null);
}

// ── analysis ────────────────────────────────────────────────────────────────────────────────────────────────────────

fn fcol(a: std.mem.Allocator, ty: df.ColumnType, vals: []const Value) !Frame {
    const rows = try a.alloc([]const Value, vals.len);
    for (rows, vals) |*r, v| r.* = try a.dupe(Value, &.{v});
    return st.mk(a, try a.dupe(Column, &.{.{ .name = "x", .type = ty }}), rows);
}

test "duplicateMask, indexOfIn and factorize: NaN and null are one key only with the option (d2 10247 10248 10338 10339 10340 10341 10345 10346 10347 10349)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fr = try fcol(a, .float, &.{ f(nan), .null, f(nan), .null });
    const d0 = try df.duplicateMask(a, fr, .{ .mask = .is_first_distinct });
    try boolsOf(d0, "duplicated", &.{ true, true, false, false });
    const d1 = try df.duplicateMask(a, fr, .{ .mask = .is_first_distinct, .nan_is_missing = true });
    try boolsOf(d1, "duplicated", &.{ true, false, false, false });
    // indexOf: a NaN finds the NaN (polars), or the first missing cell (pandas)
    const s1 = try fcol(a, .float, &.{ f(1), .null, f(nan) });
    try testing.expectEqual(@as(usize, 2), df.indexOfIn(s1.series("x").?, f(nan), false).?);
    try testing.expectEqual(@as(usize, 1), df.indexOfIn(s1.series("x").?, f(nan), true).?);
    const s2 = try fcol(a, .float, &.{ f(1), f(nan), .null });
    try testing.expectEqual(@as(usize, 2), df.indexOfIn(s2.series("x").?, .null, false).?);
    try testing.expectEqual(@as(usize, 1), df.indexOfIn(s2.series("x").?, .null, true).?);
    // factorize: [NaN, null, 1]: the NaN has a code (polars) or none (pandas)
    const k = try fcol(a, .float, &.{ f(nan), .null, f(1) });
    const c0 = try df.factorize(a, k, .{ .cols = &.{"x"} });
    try intsOf(c0.frame, "code", &.{ 0, -1, 1 });
    const c1 = try df.factorize(a, k, .{ .cols = &.{"x"}, .nan_is_missing = true });
    try intsOf(c1.frame, "code", &.{ -1, -1, 0 });
    // two key columns: a null in the first one makes the row missing even when the second is present
    const two = try st.mk(a, &.{ .{ .name = "a", .type = .int }, .{ .name = "b", .type = .int } }, &.{ &.{ .null, i(1) }, &.{ i(1), i(1) } });
    const c2 = try df.factorize(a, two, .{ .cols = &.{ "a", "b" } });
    try intsOf(c2.frame, "code", &.{ -1, 0 });
}

test "horizontal over a text cell, replaceStrict of an unmatched null, topK past the rows, qcut edges at infinity (d2 10253 10332 10335 10362 10364 10381 10387 10394 10396)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // a text cell counts as missing for the numeric functions: sum of ("a", 2) is 2
    const m = try st.mk(a, &.{ .{ .name = "s", .type = .text }, .{ .name = "n", .type = .float } }, &.{&.{ .{ .text = "a" }, f(2) }});
    const h = try df.horizontal(a, m, .{ .func = .sum, .out = "o" });
    try testing.expectEqual(@as(f64, 2), h.cell(0, "o").?.float);
    // replaceStrict: a null no pair maps and no default stays null (polars), it is not `Unmatched`
    const r = try fcol(a, .int, &.{ i(1), .null });
    const rs = try df.replaceStrict(a, r, .{ .col = "x", .pairs = &.{.{ .from = i(1), .to = i(10) }} });
    try testing.expectEqual(@as(i64, 10), rs.cell(0, "x").?.int);
    try testing.expect(rs.cell(1, "x").? == .null);
    // topK: n past the rows returns every row (two keys: the full-sort path), n = 0 with keep = all none
    const t = try st.mk(a, &.{ .{ .name = "a", .type = .int }, .{ .name = "b", .type = .int } }, &.{ &.{ i(1), i(1) }, &.{ i(2), i(2) }, &.{ i(3), i(3) } });
    const t10 = try df.topK(a, t, .{ .by = &.{ "a", "b" }, .n = 10 });
    try testing.expectEqual(@as(usize, 3), t10.len);
    const t0 = try df.topK(a, t, .{ .by = &.{ "a", "b" }, .n = 0, .keep = .all });
    try testing.expectEqual(@as(usize, 0), t0.len);
    // qcut, pandas style: one probability is not enough for edges
    const q = try fcol(a, .float, &.{ f(1), f(2), f(3) });
    try testing.expectError(error.BadEdges, df.qcutEdges(a, q, .{ .col = "x", .out = "q", .probs = &.{0.5}, .style = .pandas }));
    // polars style over a column with no number: one open bin, one label allowed
    const none = try fcol(a, .float, &.{ .null, .null });
    const open = try df.qcutEdges(a, none, .{ .col = "x", .out = "q", .bins = 2, .labels = &.{"a"} });
    try testing.expectEqual(@as(usize, 2), open.len);
    // an edge at +inf is not added twice; duplicates = .raise refuses it
    const inf_col = try fcol(a, .float, &.{ f(1), f(inf) });
    const e = try df.qcutEdges(a, inf_col, .{ .col = "x", .out = "q", .probs = &.{0.5}, .duplicates = .drop });
    try testing.expectEqual(@as(usize, 2), e.len);
    try testing.expectError(error.BadEdges, df.qcutEdges(a, inf_col, .{ .col = "x", .out = "q", .probs = &.{0.5} }));
}

test "fillNull: forward limit resets at a present cell, a NaN max, mean of text/bool/Float32 (d2 10274 10278 10281 10286 10299 10306 10315 10321 10322)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // forward, limit 1, 192 rows (three validity words): nulls at rows 63 and 128; rows 64..127 are valid.
    const n = 192;
    const rows = try a.alloc([]const Value, n);
    for (rows, 0..) |*r, k| r.* = try a.dupe(Value, &.{if (k == 63 or k == 128) .null else f(@floatFromInt(k))});
    const big = try st.mk(a, &.{.{ .name = "x", .type = .float }}, rows);
    const filled = try df.fillNull(a, big, .{ .strategy = .forward, .limit = 1 });
    try testing.expectEqual(@as(f64, 62), filled.cell(63, "x").?.float);
    try testing.expectEqual(@as(f64, 127), filled.cell(128, "x").?.float);
    // the run counter restarts after a present cell: [1, null, 2, null, null] limit 1 -> 1 1 2 2 null
    const s = try fcol(a, .float, &.{ f(1), .null, f(2), .null, .null });
    const fs = try df.fillNull(a, s, .{ .strategy = .forward, .limit = 1 });
    try testing.expectEqual(@as(f64, 2), fs.cell(3, "x").?.float);
    try testing.expect(fs.cell(4, "x").? == .null);
    // across the columns of a row: [1, null, 2, null] limit 1 fills both nulls
    const row = try st.mk(a, &.{ .{ .name = "a", .type = .float }, .{ .name = "b", .type = .float }, .{ .name = "c", .type = .float }, .{ .name = "d", .type = .float } }, &.{&.{ f(1), .null, f(2), .null }});
    const fa = try df.fillNull(a, row, .{ .strategy = .forward, .limit = 1, .across_columns = true });
    try testing.expectEqual(@as(f64, 1), fa.cell(0, "b").?.float);
    try testing.expectEqual(@as(f64, 2), fa.cell(0, "d").?.float);
    // max skips a NaN seed: [NaN, 3, null] fills 3 (polars: max passes over a NaN while another value is there)
    const mx = try fcol(a, .float, &.{ f(nan), f(3), .null });
    const fm_ = try df.fillNull(a, mx, .{ .strategy = .max });
    try testing.expectEqual(@as(f64, 3), fm_.cell(2, "x").?.float);
    // mean fills nothing into a text or a bool column
    const tx = try fcol(a, .text, &.{ .{ .text = "a" }, .null });
    const ft = try df.fillNull(a, tx, .{ .strategy = .mean });
    try testing.expect(ft.cell(1, "x").? == .null);
    const bl = try fcol(a, .bool, &.{ .{ .bool = true }, .{ .bool = false }, .null });
    const fb = try df.fillNull(a, bl, .{ .strategy = .mean });
    try testing.expect(fb.cell(2, "x").? == .null);
    // a Float32 column keeps its type under mean
    const f3 = try fcol(a, .float32, &.{ f(1), f(2), .null });
    const f3m = try df.fillNull(a, f3, .{ .strategy = .mean });
    try testing.expectEqual(df.ColumnType.float32, f3m.columns[0].type);
}

// ── csvio, render, structure, colfn ─────────────────────────────────────────────────────────────────────────────────

fn csvType(a: std.mem.Allocator, text: []const u8) !df.ColumnType {
    const r = try df.readCsv(a, text, .{});
    return r.columns[0].type;
}

fn csvOut(a: std.mem.Allocator, fr: Frame, opts: df.CsvWriteOptions) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(a);
    try df.writeCsv(a, &aw.writer, fr, opts);
    return aw.toOwnedSlice();
}

test "readCsv infers a float column from digits, `.5`, signed numbers, NaN, inf, -inf, +inf; not from nan, -nan, Infinity (d2 10536 10538 10539 10541 10545)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const T = df.ColumnType;
    // polars infers Float64 only from digits and the spellings NaN, inf, -inf (and +inf); other spellings make text.
    try testing.expectEqual(T.float, try csvType(a, "x\n.5e1\n1.5\n"));
    try testing.expectEqual(T.float, try csvType(a, "x\n+1.5e1\n2.5\n"));
    try testing.expectEqual(T.float, try csvType(a, "x\n-1.5e1\n2.5\n"));
    try testing.expectEqual(T.float, try csvType(a, "x\n-.5e1\n2.5\n"));
    try testing.expectEqual(T.float, try csvType(a, "x\n.5\n1.5\n"));
    try testing.expectEqual(T.float, try csvType(a, "x\n+1.5\n2.5\n"));
    try testing.expectEqual(T.float, try csvType(a, "x\n-1.5\n2.5\n"));
    try testing.expectEqual(T.float, try csvType(a, "x\n-.5\n2.5\n"));
    try testing.expectEqual(T.float, try csvType(a, "x\n+.5\n2.5\n"));
    try testing.expectEqual(T.float, try csvType(a, "x\n+inf\n2.5\n"));
    try testing.expectEqual(T.float, try csvType(a, "x\ninf\n-inf\nNaN\n"));
    try testing.expectEqual(T.text, try csvType(a, "x\nnan\n1.5\n"));
    try testing.expectEqual(T.text, try csvType(a, "x\n-nan\n1.5\n"));
    try testing.expectEqual(T.text, try csvType(a, "x\nInfinity\n1.5\n"));
}

test "writeCsv: an empty column name is quoted, a boolean is quoted by non_numeric, a null text starting with the comment char (d2 10548 10549 10552 10553)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const e = try st.mk(a, &.{ .{ .name = "", .type = .int }, .{ .name = "b", .type = .int } }, &.{&.{ i(1), i(2) }});
    try testing.expectEqualStrings("\"\",b\n1,2\n", try csvOut(a, e, .{}));
    const b = try st.mk(a, &.{.{ .name = "b", .type = .bool }}, &.{&.{.{ .bool = true }}});
    try testing.expectEqualStrings("\"b\"\n\"true\"\n", try csvOut(a, b, .{ .quote_style = .non_numeric }));
    // first field of a line starting with the comment char is quoted, except the null text, written as it is (polars)
    const n = try st.mk(a, &.{.{ .name = "x", .type = .float }}, &.{ &.{.null}, &.{f(nan)} });
    try testing.expectEqualStrings("#\nNaN\n", try csvOut(a, n, .{ .header = false, .comment = '#', .null_text = "#" }));
    // with the option the NaN is the null text too, and a null text is as it is
    try testing.expectEqualStrings("#\n\"#\"\n", try csvOut(a, n, .{ .header = false, .comment = '#', .null_text = "#", .nan_is_missing = true }));
}

test "html and latex print a NaN as NaN whatever null_text says; equalsIn is not fooled by a NaN against a number (d2 10585 10586 10596)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fr = try fcol(a, .float, &.{ f(nan), .null });
    const h = try df.toHtml(a, fr, .{ .null_text = "--" });
    try testing.expect(std.mem.find(u8, h, "<td>NaN</td>") != null);
    try testing.expect(std.mem.find(u8, h, "<td>--</td>") != null);
    const l = try df.toLatex(a, fr, .{ .null_text = "--" });
    try testing.expect(std.mem.find(u8, l, "NaN") != null);
    try testing.expect(std.mem.find(u8, l, "--") != null);
    const g = try fcol(a, .float, &.{ f(5), .null });
    try testing.expect(!df.equalsIn(fr, g, true));
    const h2 = try fcol(a, .float, &.{ .null, f(nan) });
    try testing.expect(df.equalsIn(fr, h2, true)); // NaN against null, null against NaN: one missing value
    try testing.expect(!df.equalsIn(fr, h2, false));
}

test "hist of a column with no number counts 0..1 edges; with only NaN every edge is NaN (d2 10561)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const none = try fcol(a, .float, &.{ .null, .null });
    const h = try df.hist(a, none, .{ .col = "x", .bin_count = 2, .include_breakpoint = true });
    try testing.expectEqual(@as(f64, 0.5), h.cell(0, "breakpoint").?.float);
    try testing.expectEqual(@as(f64, 1), h.cell(1, "breakpoint").?.float);
    const nn = try fcol(a, .float, &.{f(nan)});
    const hn = try df.hist(a, nn, .{ .col = "x", .bin_count = 2, .include_breakpoint = true });
    try testing.expect(isNan(hn.cell(0, "breakpoint").?));
}

// ── second round: survivors of the first tests ──────────────────────────────────────────────────────────────────────

test "filter: x > 3 (an int literal) never keeps a NaN cell with the option (d2 10156)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fr = try fcol(a, .float, &.{ f(nan), f(1), f(5) });
    const w = [_]df.Predicate{.{ .col = "x", .op = .gt, .value = i(3) }};
    // polars: NaN is the greatest value, so it is kept with 5; pandas: a comparison with a NaN is false.
    try testing.expectEqual(@as(usize, 2), (try df.filter(a, fr, .{ .where = &w })).len);
    try testing.expectEqual(@as(usize, 1), (try df.filter(a, fr, .{ .where = &w, .nan_is_missing = true })).len);
}

test "arith widen: UInt64 - UInt64 has no wider type, so 5 - 7 is null in UInt64 (d2 10170 10171)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const l = try st.mk(a, &.{.{ .name = "x", .type = .uint64 }}, &.{&.{.{ .uint = 5 }}});
    const r = try st.mk(a, &.{.{ .name = "x", .type = .uint64 }}, &.{&.{.{ .uint = 7 }}});
    const d = try df.arith(a, l, r, .sub, .{ .overflow = .widen });
    try testing.expectEqual(df.ColumnType.uint64, d.columns[0].type);
    try testing.expect(d.cell(0, "x").? == .null);
}

test "interpolate by x: a gap before the first present row still fills when its x lies between present x (d2 10226)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // rows: (x 2, y null), (x 1, y 1), (x 3, y 3): linear in x gives y = x, so 2 for the first row.
    const fr = try st.mk(a, &.{ .{ .name = "x", .type = .float }, .{ .name = "y", .type = .float } }, &.{ &.{ f(2), .null }, &.{ f(1), f(1) }, &.{ f(3), f(3) } });
    const r = try df.interpolate(a, fr, .{ .col = "y", .by = "x" });
    try testing.expectEqual(@as(f64, 2), r.cell(0, "y").?.float);
}

test "groupByDynamic by a list key: [NaN] and [null] are two groups (d2 10239)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // the key encoding tells a NaN from a null inside a nested cell by the NaN mode
    const cols = try a.dupe(Column, &.{
        .{ .name = "t", .type = .timestamp },
        .{ .name = "k", .type = .list, .inner = &.{.{ .name = "", .type = .float }} },
        .{ .name = "v", .type = .int },
    });
    var b = try fm.FrameBuilder.init(a, cols, 3);
    const items = try a.create(fm.ColumnData);
    items.* = try fm.columnFromCells(a, &.{ f(nan), .null });
    try b.appendRow(&.{ i(1), .{ .list = .{ .items = items, .start = 0, .end = 1 } }, i(1) });
    try b.appendRow(&.{ i(2), .{ .list = .{ .items = items, .start = 1, .end = 2 } }, i(2) });
    try b.appendRow(&.{ i(3), .{ .list = .{ .items = items, .start = 0, .end = 1 } }, i(3) });
    const fr = try b.toOwned();
    const g = try df.groupByDynamic(a, fr, .{ .index = "t", .every = "1h", .closed = .right, .by = &.{"k"}, .aggs = &.{.{ .src = "v", .out = "n", .func = .count }} });
    try testing.expectEqual(@as(usize, 2), g.len);
}

test "spearman corr of a pair holding a NaN is NaN (ranks would hide it); autocorr with a constant window is null; a boolean prints true in the table (d2 10482 10520 10521 10531 10532 10533 10583)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fr = try st.mk(a, &.{ .{ .name = "a", .type = .float }, .{ .name = "b", .type = .float }, .{ .name = "c", .type = .float } }, &.{
        &.{ f(1), f(1), f(1) }, &.{ f(2), f(2), f(2) }, &.{ f(3), f(3), f(3) }, &.{ f(nan), f(4), f(4) },
    });
    const p = try df.corr(a, fr, .{ .method = .spearman });
    try testing.expect(isNan(p.cell(0, "b").?)); // NaN in the left of the pair (a, b)
    try testing.expect(isNan(p.cell(0, "c").?));
    const fr2 = try st.mk(a, &.{ .{ .name = "a", .type = .float }, .{ .name = "b", .type = .float } }, &.{
        &.{ f(1), f(1) }, &.{ f(2), f(2) }, &.{ f(3), f(3) }, &.{ f(4), f(nan) },
    });
    const p2 = try df.corr(a, fr2, .{ .method = .spearman });
    try testing.expect(isNan(p2.cell(0, "b").?)); // NaN in the right of the pair (a, b)
    const l = try st.mk(a, &.{.{ .name = "a", .type = .float }}, &.{ &.{f(1)}, &.{f(2)}, &.{f(3)}, &.{f(nan)} });
    const r = try st.mk(a, &.{.{ .name = "a", .type = .float }}, &.{ &.{f(1)}, &.{f(2)}, &.{f(3)}, &.{f(4)} });
    try testing.expect(isNan((try df.corrWith(a, l, r, .{ .method = .spearman })).cell(0, "corr").?));
    try testing.expect(isNan((try df.corrWith(a, r, l, .{ .method = .spearman })).cell(0, "corr").?));
    // x over the window is constant (5, 5, 5) while y (1, 5, 5) is not: no variance on one side, null
    const k = try col1(a, &.{ f(1), f(5), f(5), f(5) });
    try testing.expect(df.autocorr(k.series("x").?, 1) == null);
    const b = try st.mk(a, &.{.{ .name = "b", .type = .bool }}, &.{&.{.{ .bool = true }}});
    const table = try df.format(a, b, .{});
    try testing.expect(std.mem.find(u8, table, "true") != null);
}

// ── defaults: field defaults are comptime, so no runtime schemata mutant can reach them; pinned here ────────────────

test "polars defaults: nearest quantile, nulls_equal false, the empty field the only CSV null, true/false, no pandas view" {
    const ag: df.AggCol = .{ .src = "x", .out = "o", .func = .quantile };
    try testing.expectEqual(df.Interpolation.nearest, ag.interpolation);
    const pv: df.PivotSpec = .{ .row_key = "r", .col_key = "c", .value_col = "v" };
    try testing.expectEqual(df.Interpolation.nearest, pv.interpolation);
    try testing.expect(!pv.nan_is_missing);
    const js: df.JoinSpec = .{};
    try testing.expect(!js.nulls_equal);
    try testing.expect(!js.nan_is_missing);
    const rd: df.CsvReadOptions = .{};
    try testing.expectEqual(@as(usize, 1), rd.null_values.len);
    try testing.expectEqualStrings("", rd.null_values[0]);
    const wr: df.CsvWriteOptions = .{};
    try testing.expectEqualStrings("true", wr.true_text);
    try testing.expectEqualStrings("false", wr.false_text);
    try testing.expect(!wr.nan_is_missing);
    const ags: df.AggregateSpec = .{ .group_by = &.{}, .aggs = &.{} };
    try testing.expect(!ags.nan_is_missing);
    try testing.expect(!(df.SortSpec{ .key = "x" }).nan_is_missing);
    try testing.expect(!(df.FilterSpec{ .where = &.{} }).nan_is_missing);
    try testing.expect(!(df.DistinctSpec{ .keys = &.{} }).nan_is_missing);
    try testing.expect(!(df.DropNaSpec{}).nan_is_missing);
    try testing.expect(!(df.FillNaSpec{ .value = .null }).nan_is_missing);
}

// ── window ──────────────────────────────────────────────────────────────────────────────────────────────────────────

fn winOne(a: std.mem.Allocator, fr: Frame, op: df.WindowOp, spec_in: df.WindowSpec) !Frame {
    var sp = spec_in;
    sp.op = op;
    return df.window(a, fr, sp);
}

test "window with nan_is_missing: the order, the second series of a pair read the NaN as null (d2 10403 10404 10405)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // cum_sum of v ordered by o = [3, NaN, 1]: NaN greatest (polars) puts row 1 last: [40, 60, 30];
    // pandas: the NaN is a null, which sorts first: rows 1, 2, 0 give [60, 20, 50].
    const fr = try st.mk(a, &.{ .{ .name = "o", .type = .float }, .{ .name = "v", .type = .int } }, &.{ &.{ f(3), i(10) }, &.{ f(nan), i(20) }, &.{ f(1), i(30) } });
    const p = try winOne(a, fr, .cum_sum, .{ .value_col = "v", .out = "o2", .op = .cum_sum, .order_by = &.{"o"} });
    try testing.expectEqual(@as(i64, 40), p.cell(0, "o2").?.int);
    try testing.expectEqual(@as(i64, 60), p.cell(1, "o2").?.int);
    try testing.expectEqual(@as(i64, 30), p.cell(2, "o2").?.int);
    const q = try winOne(a, fr, .cum_sum, .{ .value_col = "v", .out = "o2", .op = .cum_sum, .order_by = &.{"o"}, .nan_is_missing = true });
    try testing.expectEqual(@as(i64, 60), q.cell(0, "o2").?.int);
    try testing.expectEqual(@as(i64, 20), q.cell(1, "o2").?.int);
    try testing.expectEqual(@as(i64, 50), q.cell(2, "o2").?.int);
    // rolling_corr / ewm_cov against a second series holding a NaN
    const xy = try st.mk(a, &.{ .{ .name = "x", .type = .float }, .{ .name = "y", .type = .float } }, &.{ &.{ f(1), f(2) }, &.{ f(2), f(4) }, &.{ f(3), f(nan) }, &.{ f(4), f(8) } });
    const rc: df.WindowOp = .{ .rolling_corr = .{ .other = "y", .window = null } };
    const c0 = try winOne(a, xy, rc, .{ .value_col = "x", .out = "o", .op = rc });
    try testing.expect(isNan(c0.cell(3, "o").?));
    const c1 = try winOne(a, xy, rc, .{ .value_col = "x", .out = "o", .op = rc, .nan_is_missing = true });
    try near(1, c1.cell(3, "o").?.float);
    const ec: df.WindowOp = .{ .ewm_cov = .{ .other = "y", .ewm = .{ .alpha = 0.5 } } };
    const e0 = try winOne(a, xy, ec, .{ .value_col = "x", .out = "o", .op = ec });
    try testing.expect(isNan(e0.cell(3, "o").?));
    const e1 = try winOne(a, xy, ec, .{ .value_col = "x", .out = "o", .op = ec, .nan_is_missing = true });
    try testing.expect(!isNan(e1.cell(3, "o").?) and e1.cell(3, "o").? != .null);
}

test "window: nunique and expanding median and dense rank order a NaN last, one value (d2 10439 10447 10464 10465)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const nu: df.WindowOp = .{ .rolling = .{ .window = 3, .func = .nunique } };
    const fr = try col1(a, &.{ f(nan), f(1), f(nan) });
    const r = try winOne(a, fr, nu, .{ .value_col = "x", .out = "o", .op = nu });
    try testing.expectEqual(@as(f64, 2), r.cell(2, "o").?.float); // {NaN, 1}
    const em: df.WindowOp = .{ .expanding = .{ .func = .median } };
    const e = try col1(a, &.{ f(nan), f(1), f(2) });
    const m = try winOne(a, e, em, .{ .value_col = "x", .out = "o", .op = em });
    try testing.expectEqual(@as(f64, 2), m.cell(2, "o").?.float); // sorted 1 2 NaN
    const rk: df.WindowOp = .{ .rolling_rank = .{ .window = 5, .method = .dense, .pct = true } };
    const d = try col1(a, &.{ f(nan), f(1), f(nan), f(2), f(nan) });
    const k = try winOne(a, d, rk, .{ .value_col = "x", .out = "o", .op = rk });
    // the last row is a NaN: two distinct values below it, three distinct in all: 3 / 3
    try testing.expectEqual(@as(f64, 1), k.cell(4, "o").?.float);
}
