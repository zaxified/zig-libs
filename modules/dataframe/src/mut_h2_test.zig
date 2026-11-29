// SPDX-License-Identifier: MIT
//! Whole-module mutation run 2026-11-28 (part H2: verbs, csvio, jsonread, frameops, keys, reshape,
//! frame, value, core, structure, csvchunk, render, ranges, textio, jsonio, nestverbs, callback,
//! dtype, fwfio, names, ndjsonchunk). One test per group of surviving mutants that are not
//! equivalent; names end with the mutant ids (`h2 <id>`) they kill. Expected values come from the
//! pandas/polars documentation, the frozen oracle vectors, or first principles (written in each
//! test's comment), never from a run of the code under test.

const std = @import("std");
const knob_skip = @import("knobs_skip.zig");
const testing = std.testing;
const df = @import("root.zig");
const vm = @import("value.zig");
const fm = @import("frame.zig");

const Value = df.Value;
const Frame = df.Frame;
const Column = df.Column;
const ColumnData = df.ColumnData;

fn int(x: i64) Value {
    return .{ .int = x };
}

fn flt(x: f64) Value {
    return .{ .float = x };
}

fn txt(s: []const u8) Value {
    return .{ .text = s };
}

/// A frame from rows, as `FrameBuilder` makes it.
fn frameOf(a: std.mem.Allocator, cols: []const Column, rows: []const []const Value) !Frame {
    var fb = try fm.FrameBuilder.init(a, cols, rows.len);
    for (rows) |r| try fb.appendRow(r);
    return fb.toOwned();
}

fn cell(f: Frame, ci: usize, ri: usize) Value {
    return f.columnAt(ci).get(ri);
}

// ── csv / json limits are exact: "more than N" is strictly more than N ───────────────────────────
// CsvReadError / JsonReadError docs: InputTooLarge "longer than max_bytes", TooManyColumns "more than
// max_columns fields", TooManyRows "more than max_rows data rows", TooManyCells "rows times columns past
// max_cells", CellTooLarge "longer than max_cell_bytes", RecordTooLarge "longer than max_record_bytes".

fn csvOk(a: std.mem.Allocator, text: []const u8, o: df.CsvReadOptions) !void {
    _ = try df.readCsv(a, text, o);
}

fn csvErr(a: std.mem.Allocator, want: anyerror, text: []const u8, o: df.CsvReadOptions) !void {
    try testing.expectError(want, df.readCsv(a, text, o));
}

test "mutation 2026-11-28: csv limits are strict, on the speculative and the two-pass reader (h2 10347 10350 10351 10353 10508 10510 10683)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const text = "a,b\n1,2\n3,4\n";
    for ([_]bool{ false, true }) |two_pass| {
        var o: df.CsvReadOptions = .{};
        o.parse_dates = two_pass; // parse_dates takes the pass-1 / pass-2 path, off the speculative one
        // max_bytes: the input is 12 bytes.
        o.max_bytes = 12;
        try csvOk(a, text, o);
        o.max_bytes = 11;
        try csvErr(a, error.InputTooLarge, text, o);
        o = .{ .parse_dates = two_pass };
        // max_columns: two columns.
        o.max_columns = 2;
        try csvOk(a, text, o);
        o.max_columns = 1;
        try csvErr(a, error.TooManyColumns, text, o);
        o = .{ .parse_dates = two_pass };
        // max_rows: two data rows.
        o.max_rows = 2;
        try csvOk(a, text, o);
        o.max_rows = 1;
        try csvErr(a, error.TooManyRows, text, o);
        o = .{ .parse_dates = two_pass };
        // max_cells: 2 rows x 2 columns = 4 cells, the limit is "past" it.
        o.max_cells = 4;
        try csvOk(a, text, o);
        o.max_cells = 3;
        try csvErr(a, error.TooManyCells, text, o);
        o = .{ .parse_dates = two_pass };
        // max_cell_bytes: the longest cell is "abc".
        const wide = "a,b\nabc,2\n";
        o.max_cell_bytes = 3;
        try csvOk(a, wide, o);
        o.max_cell_bytes = 2;
        try csvErr(a, error.CellTooLarge, wide, o);
        o = .{ .parse_dates = two_pass };
        // max_record_bytes: the longest record, "abc,2", is 5 bytes (its terminator not counted).
        o.max_record_bytes = 5;
        try csvOk(a, wide, o);
        o.max_record_bytes = 4;
        try csvErr(a, error.RecordTooLarge, wide, o);
    }
}

fn jsonOk(a: std.mem.Allocator, text: []const u8, o: df.JsonReadOptions) !Frame {
    return df.readJson(a, text, o);
}

test "mutation 2026-11-28: json limits are strict (h2 10617 10636 10634 10640 10653 10657 10658 10683)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const recs = "[{\"a\":1,\"b\":2},{\"a\":3,\"b\":4}]";
    var o: df.JsonReadOptions = .{};
    o.max_bytes = recs.len;
    _ = try jsonOk(a, recs, o);
    o.max_bytes = recs.len - 1;
    try testing.expectError(error.InputTooLarge, df.readJson(a, recs, o));
    // records, 3 distinct keys: max_columns 3 reads, 2 is TooManyColumns.
    const three = "[{\"a\":1,\"b\":2,\"c\":3}]";
    o = .{};
    o.max_columns = 3;
    _ = try jsonOk(a, three, o);
    o.max_columns = 2;
    try testing.expectError(error.TooManyColumns, df.readJson(a, three, o));
    // records, 2 rows: max_rows 2 reads, 1 is TooManyRows.
    o = .{};
    o.max_rows = 2;
    _ = try jsonOk(a, recs, o);
    o.max_rows = 1;
    try testing.expectError(error.TooManyRows, df.readJson(a, recs, o));
    // columns orient, a 2-element array.
    const cols = "{\"a\":[1,2]}";
    o = .{ .orient = .columns };
    o.max_rows = 2;
    _ = try jsonOk(a, cols, o);
    o.max_rows = 1;
    try testing.expectError(error.TooManyRows, df.readJson(a, cols, o));
    // a string of exactly max_cell_bytes reads, one more byte is CellTooLarge.
    const s3 = "[{\"a\":\"abc\"}]";
    o = .{};
    o.max_cell_bytes = 3;
    _ = try jsonOk(a, s3, o);
    o.max_cell_bytes = 2;
    try testing.expectError(error.CellTooLarge, df.readJson(a, s3, o));
    // a nested value of exactly max_cell_bytes (its JSON text "[1,2]" is 5 bytes).
    const nested = "[{\"a\":[1,2]}]";
    o = .{};
    o.max_cell_bytes = 5;
    _ = try jsonOk(a, nested, o);
    o.max_cell_bytes = 4;
    try testing.expectError(error.CellTooLarge, df.readJson(a, nested, o));
    // a deeper key path counts as a column too: {"a":{"x":1,"y":2}} is a, a.x, a.y.
    const deep = "[{\"a\":{\"x\":1,\"y\":2}}]";
    o = .{};
    o.max_columns = 3;
    _ = try jsonOk(a, deep, o);
    o.max_columns = 2;
    try testing.expectError(error.TooManyColumns, df.readJson(a, deep, o));
}

test "mutation 2026-11-28: n_rows stops every orient after exactly n rows (h2 10618 10620 10621 10622 10623 10653)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const docs = [_]struct { o: df.JsonReadOrient, text: []const u8 }{
        .{ .o = .records, .text = "[{\"a\":1},{\"a\":2},{\"a\":3}]" },
        .{ .o = .index, .text = "{\"0\":{\"a\":1},\"1\":{\"a\":2},\"2\":{\"a\":3}}" },
        .{ .o = .values, .text = "[[1],[2],[3]]" },
        .{ .o = .table, .text = "{\"schema\":{\"fields\":[],\"primaryKey\":[]},\"data\":[{\"a\":1},{\"a\":2},{\"a\":3}]}" },
        .{ .o = .split, .text = "{\"columns\":[\"a\"],\"index\":[0,1,2],\"data\":[[1],[2],[3]]}" },
        .{ .o = .columns, .text = "{\"a\":[1,2,3]}" },
    };
    for (docs) |d| {
        const f = try df.readJson(a, d.text, .{ .orient = d.o, .n_rows = 2 });
        try testing.expectEqual(@as(usize, 2), f.len);
        try testing.expectEqual(@as(i64, 2), cell(f, 0, 1).int);
    }
    // ndjson: the third line is still read for syntax, not into the frame.
    const nd = try df.readNdjson(a, "{\"a\":1}\n{\"a\":2}\n{\"a\":3}\n", .{ .n_rows = 2 });
    try testing.expectEqual(@as(usize, 2), nd.len);
}

// ── filter: every comparison at the equal element, typed arrays and the general path ───────────
// pandas/polars: `x < y` is strict, `x <= y` includes equality, a missing cell (null, NaN) matches no
// comparison, `ne` included (SQL three-valued rule, `Predicate` docs). Kept rows are named by `id`.

fn keptIds(a: std.mem.Allocator, f: Frame, op: df.CmpOp, v: Value) ![]const i64 {
    const r = try df.filter(a, f, .{ .where = &.{.{ .col = "x", .op = op, .value = v }} });
    const out = try a.alloc(i64, r.len);
    for (out, 0..) |*o, i| o.* = cell(r, 1, i).int;
    return out;
}

fn expectKept(a: std.mem.Allocator, f: Frame, v: Value, want: [6][]const i64) !void {
    const ops = [_]df.CmpOp{ .eq, .ne, .lt, .le, .gt, .ge };
    for (ops, want) |op, w| {
        const got = try keptIds(a, f, op, v);
        try testing.expectEqualSlices(i64, w, got);
    }
}

test "mutation 2026-11-28: filter comparisons at the equal element, every storage path" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // x = [1, 2, 3] against 2: eq {1}, ne {0,2}, lt {0}, le {0,1}, gt {2}, ge {1,2}.
    const want: [6][]const i64 = .{ &.{1}, &.{ 0, 2 }, &.{0}, &.{ 0, 1 }, &.{2}, &.{ 1, 2 } };
    const icols = [_]Column{ .{ .name = "x", .type = .int }, .{ .name = "id", .type = .int } };
    const fcols = [_]Column{ .{ .name = "x", .type = .float }, .{ .name = "id", .type = .int } };
    const tcols = [_]Column{ .{ .name = "x", .type = .text }, .{ .name = "id", .type = .int } };
    // typed int array (no null), then with a null (the general path), then a float value over ints.
    const int3 = try frameOf(a, &icols, &.{ &.{ int(1), int(0) }, &.{ int(2), int(1) }, &.{ int(3), int(2) } });
    try expectKept(a, int3, int(2), want);
    const int_null = try frameOf(a, &icols, &.{ &.{ int(1), int(0) }, &.{ int(2), int(1) }, &.{ int(3), int(2) }, &.{ .null, int(3) } });
    try expectKept(a, int_null, int(2), want);
    try expectKept(a, int_null, flt(2), want);
    try expectKept(a, int3, flt(2), want);
    // typed float array, a NaN (missing), a null.
    const nan = std.math.nan(f64);
    const f3 = try frameOf(a, &fcols, &.{ &.{ flt(1), int(0) }, &.{ flt(2), int(1) }, &.{ flt(3), int(2) } });
    try expectKept(a, f3, flt(2), want);
    const f_nan = try frameOf(a, &fcols, &.{ &.{ flt(1), int(0) }, &.{ flt(2), int(1) }, &.{ flt(3), int(2) }, &.{ flt(nan), int(3) } });
    // A NaN is the greatest value (polars total order, SPEC § Reference roles; vectors B-filter_gt1-*): against 2 the NaN row (id 3)
    // is in ne, gt and ge. eq {1}, ne {0,2,3}, lt {0}, le {0,1}, gt {2,3}, ge {1,2,3}.
    try expectKept(a, f_nan, flt(2), .{ &.{1}, &.{ 0, 2, 3 }, &.{0}, &.{ 0, 1 }, &.{ 2, 3 }, &.{ 1, 2, 3 } });
    const f_null = try frameOf(a, &fcols, &.{ &.{ flt(1), int(0) }, &.{ flt(2), int(1) }, &.{ flt(3), int(2) }, &.{ .null, int(3) } });
    try expectKept(a, f_null, flt(2), want);
    // a NaN value is above every number and equal to itself: eq {}, ne {0,1,2}, lt {0,1,2}, le {0,1,2}, gt {}, ge {}.
    try expectKept(a, f3, flt(nan), .{ &.{}, &.{ 0, 1, 2 }, &.{ 0, 1, 2 }, &.{ 0, 1, 2 }, &.{}, &.{} });
    // text, bytewise.
    const t3 = try frameOf(a, &tcols, &.{ &.{ txt("a"), int(0) }, &.{ txt("b"), int(1) }, &.{ txt("c"), int(2) }, &.{ .null, int(3) } });
    try expectKept(a, t3, txt("b"), want);
    // a cell of another kind than the value matches nothing; a null value matches nothing.
    try expectKept(a, int_null, txt("2"), .{ &.{}, &.{}, &.{}, &.{}, &.{}, &.{} });
    try expectKept(a, int_null, .null, .{ &.{}, &.{}, &.{}, &.{}, &.{}, &.{} });
    // is_null / not_null ignore the value, also over a typed array whose value is a float / int.
    try testing.expectEqualSlices(i64, &.{}, try keptIds(a, f3, .is_null, flt(1)));
    try testing.expectEqualSlices(i64, &.{ 0, 1, 2 }, try keptIds(a, f3, .not_null, flt(1)));
    try testing.expectEqualSlices(i64, &.{}, try keptIds(a, int3, .is_null, int(1)));
    try testing.expectEqualSlices(i64, &.{ 0, 1, 2 }, try keptIds(a, int3, .not_null, int(1)));
    try testing.expectEqualSlices(i64, &.{3}, try keptIds(a, int_null, .is_null, int(1)));
    try testing.expectEqualSlices(i64, &.{ 0, 1, 2 }, try keptIds(a, int_null, .not_null, int(1)));
    try testing.expectEqualSlices(i64, &.{}, try keptIds(a, f_nan, .is_null, flt(0))); // a NaN is not a null (polars)
    // `any` mode over two predicates keeps the union, `all` the intersection.
    const both = [_]df.Predicate{ .{ .col = "x", .op = .lt, .value = int(2) }, .{ .col = "x", .op = .gt, .value = int(2) } };
    const any_r = try df.filter(a, int3, .{ .where = &both, .mode = .any });
    try testing.expectEqual(@as(usize, 2), any_r.len);
    const all_r = try df.filter(a, int3, .{ .where = &both, .mode = .all });
    try testing.expectEqual(@as(usize, 0), all_r.len);
}

// ── value: parsers at their documented boundaries, schema helpers, nested order ─────────────────

test "mutation 2026-11-28: ISO offsets up to +-23:59 read, 24:00 and 23:60 do not (value.parseIsoTimestamp)" {
    // 2020-01-01T00:00:00Z is 1577836800 s since the epoch; an offset moves the instant the other way.
    try testing.expectEqual(@as(?i64, (1577836800 - (23 * 3600 + 59 * 60)) * 1_000_000), vm.parseIsoTimestamp("2020-01-01T00:00:00+23:59"));
    try testing.expectEqual(@as(?i64, (1577836800 + (23 * 3600 + 59 * 60)) * 1_000_000), vm.parseIsoTimestamp("2020-01-01T00:00:00-23:59"));
    try testing.expectEqual(@as(?i64, (1577836800 - 23 * 3600) * 1_000_000), vm.parseIsoTimestamp("2020-01-01T00:00:00+23:00"));
    try testing.expectEqual(@as(?i64, null), vm.parseIsoTimestamp("2020-01-01T00:00:00+24:00"));
    try testing.expectEqual(@as(?i64, null), vm.parseIsoTimestamp("2020-01-01T00:00:00+23:60"));
}

test "mutation 2026-11-28: duration text, the forms and the edges of parseDurationCell" {
    const us = 1_000_000;
    // a sign '+' on the pandas and the ISO form, lower-case ISO designators (datefmt reads both).
    try testing.expectEqual(@as(?i64, 3600 * us), vm.parseDurationCell("+01:00:00"));
    try testing.expectEqual(@as(?i64, 1 * us), vm.parseDurationCell("+PT1S"));
    try testing.expectEqual(@as(?i64, 1 * us), vm.parseDurationCell("pt1s"));
    // a positive and a negative clock without days; minutes and seconds up to 59.
    try testing.expectEqual(@as(?i64, 3600 * us), vm.parseDurationCell("01:00:00"));
    try testing.expectEqual(@as(?i64, -3600 * us), vm.parseDurationCell("-01:00:00"));
    try testing.expectEqual(@as(?i64, (3600 + 59 * 60) * us), vm.parseDurationCell("01:59:00"));
    try testing.expectEqual(@as(?i64, 59 * us), vm.parseDurationCell("00:00:59"));
    try testing.expectEqual(@as(?i64, null), vm.parseDurationCell("00:60:00"));
    try testing.expectEqual(@as(?i64, null), vm.parseDurationCell("00:00:60"));
    // `N days HH:MM:SS` (pandas `str(Timedelta)`): 1 day + 2:03:04.
    try testing.expectEqual(@as(?i64, (86400 + 2 * 3600 + 3 * 60 + 4) * us), vm.parseDurationCell("1 days 02:03:04"));
    // pandas' own negative form: -1 days +23:58:30 is -90 s.
    try testing.expectEqual(@as(?i64, -90 * us), vm.parseDurationCell("-1 days +23:58:30"));
    // a text that stops after the hours or the minutes is no duration (and must not read past its end).
    try testing.expectEqual(@as(?i64, null), vm.parseDurationCell("01"));
    try testing.expectEqual(@as(?i64, null), vm.parseDurationCell("01:02"));
    // the fraction: at most 9 digits, those past the 6th truncated.
    try testing.expectEqual(@as(?i64, 123456), vm.parseDurationCell("00:00:00.1234567"));
    try testing.expectEqual(@as(?i64, 123456), vm.parseDurationCell("00:00:00.123456789"));
    try testing.expectEqual(@as(?i64, null), vm.parseDurationCell("00:00:00.1234567890"));
}

test "mutation 2026-11-28: Value.cast to struct, eql of NaN, floatToInt at the type's lowest value" {
    try testing.expect(int(1).cast(.@"struct") == null);
    try testing.expect(int(1).cast(.list) == null);
    const nan = flt(std.math.nan(f64));
    try testing.expect(!nan.eql(nan));
    try testing.expectEqual(@as(?i8, -128), Value.floatToInt(i8, -128.0));
    try testing.expectEqual(@as(?i64, std.math.minInt(i64)), Value.floatToInt(i64, -9223372036854775808.0));
    try testing.expectEqual(@as(?i8, null), Value.floatToInt(i8, -129.0));
}

test "mutation 2026-11-28: Column schema helpers (zoneFor, withShape, innerAt, checkZone depth)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ts: Column = .{ .name = "t", .type = .timestamp, .time_zone = "UTC" };
    const tx: Column = .{ .name = "t", .type = .text, .time_zone = "UTC" };
    // a derived column keeps the zone only when both are timestamps.
    try testing.expectEqual(@as(?[]const u8, "UTC"), Column.zoneFor(ts, .timestamp));
    try testing.expectEqual(@as(?[]const u8, null), Column.zoneFor(ts, .int));
    try testing.expectEqual(@as(?[]const u8, null), Column.zoneFor(tx, .timestamp));
    // withShape copies the element column and the width only between two arrays.
    const el = try a.dupe(Column, &.{.{ .name = "item", .type = .int }});
    const arr3: Column = .{ .name = "x", .type = .array, .inner = el, .array_width = 3 };
    const plain: Column = .{ .name = "y", .type = .int };
    const kept = Column.withShape(arr3, plain);
    try testing.expectEqual(@as(u32, 3), kept.array_width);
    try testing.expectEqual(@as(usize, 1), kept.inner.len);
    const untouched = Column.withShape(plain, arr3);
    try testing.expectEqual(@as(u32, 0), untouched.array_width);
    try testing.expectEqual(@as(usize, 0), untouched.inner.len);
    // innerAt of an array column is its one element column, whatever name is asked.
    try testing.expectEqualStrings("item", arr3.innerAt(0, "").?.name);
    try testing.expectEqualStrings("item", arr3.innerAt(5, "zzz").?.name);
    // checkZone stops descending at max_nesting_depth: a bad zone 66 levels down is not looked at.
    var chain: Column = .{ .name = "bad", .type = .int, .time_zone = "no/such" };
    var depth: usize = 0;
    while (depth < vm.max_nesting_depth + 2) : (depth += 1) {
        const inner = try a.dupe(Column, &.{chain});
        chain = .{ .name = "n", .type = .list, .inner = inner };
    }
    try chain.checkZone();
    // ... but the same bad zone within the depth is refused.
    var near: Column = .{ .name = "bad", .type = .int, .time_zone = "no/such" };
    near = .{ .name = "n", .type = .list, .inner = try a.dupe(Column, &.{near}) };
    try testing.expectError(error.BadArgument, near.checkZone());
}

test "mutation 2026-11-28: records order field by field, then the shorter first; a short struct column reads null" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const names2 = try a.dupe([]const u8, &.{ "a", "b" });
    const kids2 = try a.dupe(ColumnData, &.{
        .{ .int = .{ .values = try a.dupe(i64, &.{ 1, 1 }) } },
        .{ .int = .{ .values = try a.dupe(i64, &.{ 2, 3 }) } },
    });
    const sc2 = try a.create(fm.StructColumn);
    sc2.* = .{ .names = names2, .children = kids2, .len = 2 };
    const col2: ColumnData = .{ .@"struct" = sc2 };
    // {a:1,b:2} < {a:1,b:3}: the equal first field does not end the comparison.
    try testing.expectEqual(std.math.Order.lt, col2.get(0).order(col2.get(1)));
    try testing.expectEqual(std.math.Order.gt, col2.get(1).order(col2.get(0)));
    // {a:1} < {a:1,b:2}: equal on the common fields, the shorter record first.
    const names1 = try a.dupe([]const u8, &.{"a"});
    const kids1 = try a.dupe(ColumnData, &.{.{ .int = .{ .values = try a.dupe(i64, &.{1}) } }});
    const sc1 = try a.create(fm.StructColumn);
    sc1.* = .{ .names = names1, .children = kids1, .len = 1 };
    const col1: ColumnData = .{ .@"struct" = sc1 };
    try testing.expectEqual(std.math.Order.lt, col1.get(0).order(col2.get(0)));
    try testing.expectEqual(std.math.Order.gt, col2.get(0).order(col1.get(0)));
    // a hand-built struct column with a name but no child: that field reads as null, not out of bounds.
    const sc_short = try a.create(fm.StructColumn);
    sc_short.* = .{ .names = names2, .children = kids2[0..1], .len = 2 };
    const short: ColumnData = .{ .@"struct" = sc_short };
    try testing.expect(short.get(0).record.get(1) == .null);
    // the same for lists: [1,2] < [1,3], [1] < [1,2].
    const items = try a.create(ColumnData);
    items.* = .{ .int = .{ .values = try a.dupe(i64, &.{ 1, 2, 1, 3, 1 }) } };
    const lc: fm.ListColumn = .{ .offsets = try a.dupe(u32, &.{ 0, 2, 4, 5 }), .items = items };
    const lcol: ColumnData = .{ .list = lc };
    try testing.expectEqual(std.math.Order.lt, lcol.get(0).order(lcol.get(1)));
    try testing.expectEqual(std.math.Order.lt, lcol.get(2).order(lcol.get(0)));
    try testing.expectEqual(std.math.Order.gt, lcol.get(0).order(lcol.get(2)));
}

// ── core: aggregates (fx rate, any/all, sum_exact, quantile at q = 1) ──────────────────────────

fn aggOne(a: std.mem.Allocator, f: Frame, spec: df.AggCol, fx: ?df.FxConvert) !Frame {
    return df.aggregate(a, f, .{ .group_by = &.{}, .aggs = &.{spec}, .fx = fx });
}

test "mutation 2026-11-28: aggregate with an fx rate converts by multiplying, and types the result float" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const scale = df.decimal_scale;
    // v * rate = 20, 80: the minimum is 20.0, the column is float whatever the source's type was.
    const fcols = [_]Column{ .{ .name = "v", .type = .float }, .{ .name = "rate", .type = .float } };
    const ff = try frameOf(a, &fcols, &.{ &.{ flt(10), flt(2) }, &.{ flt(20), flt(4) } });
    const r1 = try aggOne(a, ff, .{ .src = "v", .out = "m", .func = .min }, .{ .rate_col = "rate" });
    try testing.expectEqual(@as(f64, 20), cell(r1, 0, 0).float);
    const icols = [_]Column{ .{ .name = "v", .type = .int }, .{ .name = "rate", .type = .float } };
    const fi = try frameOf(a, &icols, &.{ &.{ int(10), flt(2) }, &.{ int(20), flt(4) } });
    const r2 = try aggOne(a, fi, .{ .src = "v", .out = "m", .func = .max }, .{ .rate_col = "rate" });
    try testing.expectEqual(df.ColumnType.float, r2.columns[0].type);
    try testing.expectEqual(@as(f64, 80), cell(r2, 0, 0).float);
    const dcols = [_]Column{ .{ .name = "v", .type = .decimal }, .{ .name = "rate", .type = .float } };
    const fd = try frameOf(a, &dcols, &.{&.{ .{ .decimal = 5 * scale }, flt(2) }});
    const r3 = try aggOne(a, fd, .{ .src = "v", .out = "m", .func = .first }, .{ .rate_col = "rate" });
    try testing.expectEqual(df.ColumnType.float, r3.columns[0].type);
    try testing.expectEqual(@as(f64, 10), cell(r3, 0, 0).float);
    // sum_exact converts through the rate: (1 + 2) * 2 = 6, exactly, as a decimal.
    const si = try frameOf(a, &icols, &.{ &.{ int(1), flt(2) }, &.{ int(2), flt(2) } });
    const r4 = try aggOne(a, si, .{ .src = "v", .out = "s", .func = .sum_exact }, .{ .rate_col = "rate" });
    try testing.expectEqual(@as(i128, 6 * scale), cell(r4, 0, 0).decimal);
}

test "mutation 2026-11-28: aggregate any / all, sum_exact and quantile at q = 1" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const scale = df.decimal_scale;
    const bcols = [_]Column{.{ .name = "v", .type = .bool }};
    const fb = try frameOf(a, &bcols, &.{ &.{.{ .bool = false }}, &.{.{ .bool = true }} });
    try testing.expectEqual(true, cell(try aggOne(a, fb, .{ .src = "v", .out = "r", .func = .any }, null), 0, 0).bool);
    try testing.expectEqual(false, cell(try aggOne(a, fb, .{ .src = "v", .out = "r", .func = .all }, null), 0, 0).bool);
    const fb2 = try frameOf(a, &bcols, &.{ &.{.{ .bool = true }}, &.{.{ .bool = false }} });
    try testing.expectEqual(false, cell(try aggOne(a, fb2, .{ .src = "v", .out = "r", .func = .all }, null), 0, 0).bool);
    // text is true when non-empty.
    const tcols = [_]Column{.{ .name = "v", .type = .text }};
    const ft = try frameOf(a, &tcols, &.{ &.{txt("")}, &.{txt("a")} });
    try testing.expectEqual(true, cell(try aggOne(a, ft, .{ .src = "v", .out = "r", .func = .any }, null), 0, 0).bool);
    try testing.expectEqual(false, cell(try aggOne(a, ft, .{ .src = "v", .out = "r", .func = .all }, null), 0, 0).bool);
    // sum_exact: decimals add exactly; an overflow of i128 gives null.
    const dcols = [_]Column{.{ .name = "v", .type = .decimal }};
    const fd = try frameOf(a, &dcols, &.{ &.{.{ .decimal = scale }}, &.{.{ .decimal = 2 * scale }} });
    try testing.expectEqual(@as(i128, 3 * scale), cell(try aggOne(a, fd, .{ .src = "v", .out = "r", .func = .sum_exact }, null), 0, 0).decimal);
    const big = std.math.maxInt(i128);
    const fo = try frameOf(a, &dcols, &.{ &.{.{ .decimal = big }}, &.{.{ .decimal = 1 }} });
    try testing.expect(cell(try aggOne(a, fo, .{ .src = "v", .out = "r", .func = .sum_exact }, null), 0, 0) == .null);
    // quantile at both ends of [0, 1], over a float column with no hole (the clean path).
    const qcols = [_]Column{.{ .name = "v", .type = .float }};
    const fq = try frameOf(a, &qcols, &.{ &.{flt(1)}, &.{flt(2)}, &.{flt(3)} });
    try testing.expectEqual(@as(f64, 3), cell(try aggOne(a, fq, .{ .src = "v", .out = "r", .func = .quantile, .q = 1.0 }, null), 0, 0).float);
    try testing.expectEqual(@as(f64, 1), cell(try aggOne(a, fq, .{ .src = "v", .out = "r", .func = .quantile, .q = 0.0 }, null), 0, 0).float);
    // and over a column with a hole (the row path).
    const fqn = try frameOf(a, &qcols, &.{ &.{flt(1)}, &.{.null}, &.{flt(3)} });
    try testing.expectEqual(@as(f64, 3), cell(try aggOne(a, fqn, .{ .src = "v", .out = "r", .func = .quantile, .q = 1.0 }, null), 0, 0).float);
    try testing.expectEqual(@as(f64, 1), cell(try aggOne(a, fqn, .{ .src = "v", .out = "r", .func = .quantile, .q = 0.0 }, null), 0, 0).float);
}

// ── structure: clear, selectors, columnBytes, equals, transpose, concat ───────────────────────────

fn notChain(a: std.mem.Allocator, n: usize) !df.Selector {
    var s: df.Selector = .all;
    for (0..n) |_| {
        const p = try a.create(df.Selector);
        p.* = s;
        s = .{ .not = p };
    }
    return s;
}

test "mutation 2026-11-28: clear refuses u32 rows; selectors by index, name part, position, nested; depth and visit caps" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]Column{
        .{ .name = "x", .type = .int },
        .{ .name = "yy", .type = .text },
        .{ .name = "z", .type = .array },
        .{ .name = "w", .type = .float },
    };
    const f = try frameOf(a, &cols, &.{&.{ int(1), txt("a"), .null, flt(1) }});
    try testing.expectError(error.TooLarge, df.clear(a, f, std.math.maxInt(u32)));
    const c = try df.clear(a, f, std.math.maxInt(u32) - 1);
    try testing.expectEqual(@as(usize, std.math.maxInt(u32) - 1), c.len);
    const first = try df.selectColumns(a, f, .first);
    try testing.expectEqual(@as(usize, 1), first.len);
    try testing.expectEqualStrings("x", first[0]);
    const last = try df.selectColumns(a, f, .last);
    try testing.expectEqual(@as(usize, 1), last.len);
    try testing.expectEqualStrings("w", last[0]);
    const idx = try df.selectColumns(a, f, .{ .by_index = &.{ 0, 2 } });
    try testing.expectEqual(@as(usize, 2), idx.len);
    try testing.expectEqualStrings("x", idx[0]);
    try testing.expectEqualStrings("z", idx[1]);
    const has = try df.selectColumns(a, f, .{ .contains = "y" });
    try testing.expectEqual(@as(usize, 1), has.len);
    try testing.expectEqualStrings("yy", has[0]);
    const nested = try df.selectColumns(a, f, .nested);
    try testing.expectEqual(@as(usize, 1), nested.len);
    try testing.expectEqualStrings("z", nested[0]);
    // 63 nested `not` is within max_selector_depth (64), 64 is not.
    _ = try df.selectColumns(a, f, try notChain(a, 63));
    try testing.expectError(error.BadArgument, df.selectColumns(a, f, try notChain(a, 64)));
    // a selector tree of exactly max_selector_visits nodes (the root and 4095 leaves) is fine, one more is not.
    const leaves = try a.alloc(df.Selector, df.max_selector_visits);
    for (leaves) |*l| l.* = .all;
    _ = try df.selectColumns(a, f, .{ .all_of = leaves[0 .. df.max_selector_visits - 1] });
    try testing.expectError(error.BadArgument, df.selectColumns(a, f, .{ .all_of = leaves }));
}

test "mutation 2026-11-28: columnBytes counts the rows the frame has, bitmaps by whole words, nothing for no rows" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // one float row whose bit is clear: 8 bytes of value + one 8-byte bitmap word.
    const fcol: ColumnData = .{ .float = .{ .values = try a.dupe(f64, &.{0}), .valid = try a.dupe(u64, &.{0}) } };
    const f1: Frame = .{ .columns = &.{.{ .name = "a", .type = .float }}, .data = &.{fcol}, .len = 1 };
    try testing.expectEqual(@as(usize, 16), df.columnBytes(f1, 0));
    // a frame of 1 row over a boxed column of 3 cells counts the first only (a 16-byte-or-more Value and its text).
    const cells = try a.dupe(Value, &.{ txt("abc"), txt("de"), .null });
    const f2: Frame = .{ .columns = &.{.{ .name = "b", .type = .text }}, .data = &.{.{ .boxed = cells }}, .len = 1 };
    try testing.expectEqual(@sizeOf(Value) + 3, df.columnBytes(f2, 0));
    // a list column of 3 rows seen as 1 row: offsets (1 + 1) * 4 and the elements up to offsets[1] = 2 ints.
    const items = try a.create(ColumnData);
    items.* = .{ .int = .{ .values = try a.dupe(i64, &.{ 1, 2, 3 }) } };
    const lcol: ColumnData = .{ .list = .{ .offsets = try a.dupe(u32, &.{ 0, 2, 3, 3 }), .items = items } };
    const f3: Frame = .{ .columns = &.{.{ .name = "l", .type = .list }}, .data = &.{lcol}, .len = 1 };
    try testing.expectEqual(@as(usize, 2 * 4 + 2 * 8), df.columnBytes(f3, 0));
    // ... and of no rows: nothing at all.
    const f0: Frame = .{ .columns = &.{.{ .name = "l", .type = .list }}, .data = &.{lcol}, .len = 0 };
    try testing.expectEqual(@as(usize, 0), df.columnBytes(f0, 0));
    // a struct column of 2 rows seen as 1 row: its child counts 1 value.
    const kid = try a.dupe(ColumnData, &.{.{ .int = .{ .values = try a.dupe(i64, &.{ 5, 6 }) } }});
    const sc = try a.create(fm.StructColumn);
    sc.* = .{ .names = try a.dupe([]const u8, &.{"k"}), .children = kid, .len = 2 };
    const f4: Frame = .{ .columns = &.{.{ .name = "s", .type = .@"struct" }}, .data = &.{.{ .@"struct" = sc }}, .len = 1 };
    try testing.expectEqual(@as(usize, 8), df.columnBytes(f4, 0));
}

test "mutation 2026-11-28: equals: NaN equals NaN, null equals null, neither equals a number" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]Column{.{ .name = "x", .type = .float }};
    const nan = std.math.nan(f64);
    const f_nan = try frameOf(a, &cols, &.{&.{flt(nan)}});
    const f_nan2 = try frameOf(a, &cols, &.{&.{flt(nan)}});
    const f_one = try frameOf(a, &cols, &.{&.{flt(1)}});
    const f_null = try frameOf(a, &cols, &.{&.{.null}});
    const f_null2 = try frameOf(a, &cols, &.{&.{.null}});
    try testing.expect(df.equals(f_nan, f_nan2));
    try testing.expect(!df.equals(f_nan, f_one));
    try testing.expect(!df.equals(f_one, f_nan));
    try testing.expect(df.equals(f_null, f_null2));
    try testing.expect(!df.equals(f_null, f_one));
    try testing.expect(!df.equals(f_one, f_null));
    try testing.expect(!df.equals(f_null, f_nan));
}

test "mutation 2026-11-28: transpose names from a non-text column, keeps one zone, arrays of one width" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ncols = [_]Column{ .{ .name = "id", .type = .int }, .{ .name = "v", .type = .int } };
    const fn1 = try frameOf(a, &ncols, &.{ &.{ int(10), int(1) }, &.{ .null, int(2) } });
    const t1 = try df.transpose(a, fn1, .{ .names_from = "id" });
    try testing.expectEqualStrings("10", t1.columns[0].name);
    try testing.expectEqualStrings("null", t1.columns[1].name);
    try testing.expectEqual(@as(i64, 2), cell(t1, 1, 0).int);
    // timestamps of one zone stay in it, of two zones (or one naive) lose it.
    const same = [_]Column{ .{ .name = "a", .type = .timestamp, .time_zone = "UTC" }, .{ .name = "b", .type = .timestamp, .time_zone = "UTC" } };
    const other = [_]Column{ .{ .name = "a", .type = .timestamp, .time_zone = "UTC" }, .{ .name = "b", .type = .timestamp, .time_zone = "Europe/Prague" } };
    const naive = [_]Column{ .{ .name = "a", .type = .timestamp, .time_zone = "UTC" }, .{ .name = "b", .type = .timestamp } };
    const rows = [_][]const Value{&.{ int(1), int(2) }};
    const z1 = try df.transpose(a, try frameOf(a, &same, &rows), .{});
    try testing.expectEqualStrings("UTC", z1.columns[0].time_zone.?);
    const z2 = try df.transpose(a, try frameOf(a, &other, &rows), .{});
    try testing.expect(z2.columns[0].time_zone == null);
    const z3 = try df.transpose(a, try frameOf(a, &naive, &rows), .{});
    try testing.expect(z3.columns[0].time_zone == null);
    // arrays of one width transpose to an array column, of two widths to a list column.
    const lf = @import("listfn.zig");
    const el = try a.dupe(Column, &.{.{ .name = "", .type = .int }});
    const w2 = try lf.makeList(a, &.{ int(1), int(2) });
    const w2b = try lf.makeList(a, &.{ int(3), int(4) });
    const w3 = try lf.makeList(a, &.{ int(3), int(4), int(5) });
    const same_w = [_]Column{ .{ .name = "a", .type = .array, .inner = el, .array_width = 2 }, .{ .name = "b", .type = .array, .inner = el, .array_width = 2 } };
    const diff_w = [_]Column{ .{ .name = "a", .type = .array, .inner = el, .array_width = 2 }, .{ .name = "b", .type = .array, .inner = el, .array_width = 3 } };
    const ta = try df.transpose(a, try frameOf(a, &same_w, &.{&.{ w2, w2b }}), .{});
    try testing.expectEqual(df.ColumnType.array, ta.columns[0].type);
    try testing.expectEqual(@as(u32, 2), ta.columns[0].array_width);
    const tb = try df.transpose(a, try frameOf(a, &diff_w, &.{&.{ w2, w3 }}), .{});
    try testing.expectEqual(df.ColumnType.list, tb.columns[0].type);
}

test "mutation 2026-11-28: horizontal concat pads a shorter frame past its length, not past its arrays" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // f has 2 rows but its array holds 3 values (capacity behind the slice); g has 3 rows.
    const f: Frame = .{
        .columns = &.{.{ .name = "a", .type = .int }},
        .data = &.{.{ .int = .{ .values = try a.dupe(i64, &.{ 1, 2, 3 }) } }},
        .len = 2,
    };
    const g: Frame = .{
        .columns = &.{.{ .name = "b", .type = .int }},
        .data = &.{.{ .int = .{ .values = try a.dupe(i64, &.{ 7, 8, 9 }) } }},
        .len = 3,
    };
    const h = try df.concat(a, &.{ f, g }, .horizontal);
    try testing.expectEqual(@as(usize, 3), h.len);
    try testing.expectEqual(@as(i64, 2), cell(h, 0, 1).int);
    try testing.expect(cell(h, 0, 2) == .null);
    try testing.expectEqual(@as(i64, 9), cell(h, 1, 2).int);
}

// ── verbs.map: every operator, missing operands in both modes, undefined results ───────────────

fn mapOut(a: std.mem.Allocator, f: Frame, op: df.BinOp, mode: df.OnMissing, lhs: df.Operand, rhs: df.Operand) !Frame {
    return df.map(a, f, .{ .out = "r", .lhs = lhs, .op = op, .rhs = rhs, .on_missing = mode });
}

fn expectCol(f: Frame, ci: usize, want: []const ?f64) !void {
    try testing.expectEqual(want.len, f.len);
    for (want, 0..) |w, i| {
        const v = cell(f, ci, i);
        if (w) |x| {
            try testing.expect(v != .null);
            try testing.expectEqual(x, v.asFloat().?);
        } else try testing.expect(v == .null);
    }
}

test "mutation 2026-11-28: map operators, missing operands and undefined results (zero and null modes)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]Column{ .{ .name = "x", .type = .float }, .{ .name = "y", .type = .float } };
    const f = try frameOf(a, &cols, &.{ &.{ flt(6), flt(3) }, &.{ flt(-9), flt(2) }, &.{ flt(4), flt(0) } });
    const x: df.Operand = .{ .col = "x" };
    const y: df.Operand = .{ .col = "y" };
    try expectCol(try mapOut(a, f, .add, .zero, x, y), 2, &.{ 9, -7, 4 });
    try expectCol(try mapOut(a, f, .sub, .zero, x, y), 2, &.{ 3, -11, 4 });
    try expectCol(try mapOut(a, f, .mul, .zero, x, y), 2, &.{ 18, -18, 0 });
    try expectCol(try mapOut(a, f, .min, .zero, x, y), 2, &.{ 3, -9, 0 });
    try expectCol(try mapOut(a, f, .max, .zero, x, y), 2, &.{ 6, 2, 4 });
    try expectCol(try mapOut(a, f, .abs, .zero, x, .{ .num = 0 }), 2, &.{ 6, 9, 4 });
    // division by zero: 0 in zero mode, null in null mode.
    try expectCol(try mapOut(a, f, .div, .zero, x, y), 2, &.{ 2, -4.5, 0 });
    try expectCol(try mapOut(a, f, .div, .null, x, y), 2, &.{ 2, -4.5, null });
    // sqrt: a negative number is undefined, zero is not.
    const sq = try frameOf(a, &.{.{ .name = "x", .type = .float }}, &.{ &.{flt(4)}, &.{flt(-9)}, &.{flt(0)} });
    try expectCol(try mapOut(a, sq, .sqrt, .zero, x, .{ .num = 0 }), 1, &.{ 2, 0, 0 });
    try expectCol(try mapOut(a, sq, .sqrt, .null, x, .{ .num = 0 }), 1, &.{ 2, null, 0 });
    // a missing operand: 0 in zero mode, a null result in null mode; each side's holes count.
    const holes = try frameOf(a, &cols, &.{ &.{ flt(1), flt(10) }, &.{ .null, flt(20) }, &.{ flt(3), .null } });
    try expectCol(try mapOut(a, holes, .add, .zero, x, y), 2, &.{ 11, 20, 3 });
    try expectCol(try mapOut(a, holes, .add, .null, x, y), 2, &.{ 11, null, null });
    // the same over int columns.
    const icols = [_]Column{.{ .name = "x", .type = .int }};
    const hi = try frameOf(a, &icols, &.{ &.{int(1)}, &.{.null}, &.{int(3)} });
    try expectCol(try mapOut(a, hi, .add, .null, x, .{ .num = 10 }), 1, &.{ 11, null, 13 });
    // a hole on the left and a division by zero on another row: both rows are null.
    const mixed = try frameOf(a, &cols, &.{ &.{ .null, flt(2) }, &.{ flt(6), flt(0) }, &.{ flt(8), flt(4) } });
    try expectCol(try mapOut(a, mixed, .div, .null, x, y), 2, &.{ null, null, 2 });
    // a hole on the left, then a division by zero, the result of the first row stays null (zero mode: 0).
    try expectCol(try mapOut(a, mixed, .div, .zero, x, y), 2, &.{ 0, 0, 2 });
}

// ── an allocator that fills every fresh block with 0x01: a cell a verb forgot to write is then loud ─

const Poison = struct {
    backing: std.mem.Allocator,

    fn allocator(p: *Poison) std.mem.Allocator {
        return .{ .ptr = p, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const p: *Poison = @ptrCast(@alignCast(ctx));
        const r = p.backing.rawAlloc(len, alignment, ra) orelse return null;
        @memset(r[0..len], 0x01);
        return r;
    }
    fn resize(ctx: *anyopaque, m: []u8, alignment: std.mem.Alignment, n: usize, ra: usize) bool {
        const p: *Poison = @ptrCast(@alignCast(ctx));
        return p.backing.rawResize(m, alignment, n, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, alignment: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const p: *Poison = @ptrCast(@alignCast(ctx));
        return p.backing.rawRemap(m, alignment, n, ra);
    }
    fn free(ctx: *anyopaque, m: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const p: *Poison = @ptrCast(@alignCast(ctx));
        p.backing.rawFree(m, alignment, ra);
    }
};

fn distinctCount(a: std.mem.Allocator, col: ColumnData, ty: df.ColumnType, len: usize) !usize {
    const f: Frame = .{ .columns = &.{.{ .name = "k", .type = ty }}, .data = &.{col}, .len = len };
    const r = try df.distinct(a, f, .{ .keys = &.{"k"} });
    return r.len;
}

test "mutation 2026-11-28: group keys of an int column with holes: the hole is its own key, whatever the bytes of an unwritten cell" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var poison: Poison = .{ .backing = arena.allocator() };
    const a = poison.allocator();
    const hole = struct {
        fn col(al: std.mem.Allocator, vals: []const i64) !ColumnData {
            // the last cell is null
            const bits = try al.dupe(u64, &.{(@as(u64, 1) << @intCast(vals.len - 1)) - 1});
            return .{ .int = .{ .values = try al.dupe(i64, vals), .valid = bits } };
        }
    }.col;
    // 0xAA x 8 as a key: a hole whose cell was not written would equal it.
    const poisoned: i64 = @bitCast(@as(u64, 0xAAAAAAAAAAAAAAAA)); // what a safe build leaves in a fresh allocation
    try testing.expectEqual(@as(usize, 2), try distinctCount(a, try hole(a, &.{ poisoned, 0 }), .int, 2));
    // the hole's own key stays clear of the extremes of the other keys: max-1 and min, min+1.
    try testing.expectEqual(@as(usize, 2), try distinctCount(a, try hole(a, &.{ std.math.maxInt(i64) - 1, 0 }), .int, 2));
    try testing.expectEqual(@as(usize, 3), try distinctCount(a, try hole(a, &.{ std.math.minInt(i64), std.math.minInt(i64) + 1, 0 }), .int, 3));
    // a float column of whole numbers takes the same path (NaN is the hole).
    const fvals = try a.dupe(f64, &.{ 1, std.math.nan(f64), 2 });
    try testing.expectEqual(@as(usize, 3), try distinctCount(a, .{ .float = .{ .values = fvals } }, .float, 3));
}

test "mutation 2026-11-28: a categorical code past the dictionary groups with the nulls" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // dictionary {"a"}; row 0 has code 1 (past it), row 1 is null: one group, the null group.
    const dict: fm.TextColumn = .{ .offsets = try a.dupe(usize, &.{ 0, 1 }), .bytes = "a" };
    const cat: ColumnData = .{ .categorical = .{
        .codes = .{ .values = try a.dupe(u32, &.{ 1, 0 }), .valid = try a.dupe(u64, &.{1}) },
        .dict = dict,
    } };
    try testing.expectEqual(@as(usize, 1), try distinctCount(a, cat, .categorical, 2));
    // a code inside the dictionary and one past it are two groups.
    const cat2: ColumnData = .{ .categorical = .{ .codes = .{ .values = try a.dupe(u32, &.{ 0, 1 }) }, .dict = dict } };
    try testing.expectEqual(@as(usize, 2), try distinctCount(a, cat2, .categorical, 2));
}

// ── frameops: compare, arith between widths, weekly grid; reshape: dummies, scatter, schema, wide ───

test "mutation 2026-11-28: compare reports a null against a value, not NaN against NaN" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]Column{.{ .name = "x", .type = .float }};
    const nan = std.math.nan(f64);
    const f = try frameOf(a, &cols, &.{ &.{flt(1)}, &.{.null}, &.{flt(nan)}, &.{flt(2)} });
    const g = try frameOf(a, &cols, &.{ &.{flt(1)}, &.{flt(5)}, &.{flt(nan)}, &.{.null} });
    const r = try df.compare(a, f, g);
    // rows 1 (null vs 5) and 3 (2 vs null) differ; row 2 (NaN, NaN) and row 0 do not.
    try testing.expectEqual(@as(usize, 2), r.len);
    try testing.expectEqual(@as(i64, 1), cell(r, 0, 0).int);
    try testing.expectEqual(@as(i64, 3), cell(r, 0, 1).int);
    try testing.expect(cell(r, 1, 0) == .null);
    try testing.expectEqual(@as(f64, 2), cell(r, 1, 1).float);
    try testing.expectEqual(@as(f64, 5), cell(r, 2, 0).float);
    try testing.expect(cell(r, 2, 1) == .null);
}

test "mutation 2026-11-28: arith of Float32 with Int8 stays Float32 (the supertype of two widths)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameOf(a, &.{.{ .name = "x", .type = .float32 }}, &.{&.{flt(1.5)}});
    const g = try frameOf(a, &.{.{ .name = "x", .type = .int8 }}, &.{&.{int(2)}});
    const r = try df.arith(a, f, g, .add, .{});
    try testing.expectEqual(df.ColumnType.float32, r.columns[0].type);
    try testing.expectEqual(@as(f64, 3.5), cell(r, 0, 0).float);
    // one width and one Int64: the Int64 side is no width, the result is their supertype (Int64).
    const h = try frameOf(a, &.{.{ .name = "x", .type = .int }}, &.{&.{int(3)}});
    const r2 = try df.arith(a, g, h, .add, .{});
    try testing.expectEqual(df.ColumnType.int, r2.columns[0].type);
    try testing.expectEqual(@as(i64, 5), cell(r2, 0, 0).int);
}

test "mutation 2026-11-28: a weekly epoch grid starts on Monday (1970-01-05), the window of Wednesday 2020-01-01 is 2019-12-30" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameOf(a, &.{.{ .name = "t", .type = .timestamp }}, &.{&.{int(1577836800 * 1_000_000)}});
    const r = try df.groupByDynamic(a, f, .{ .index = "t", .every = "1w", .aggs = &.{.{ .src = "t", .out = "n", .func = .count }} });
    try testing.expectEqual(@as(usize, 1), r.len);
    // 2019-12-30T00:00:00Z = 1577836800 - 2 days.
    try testing.expectEqual(@as(i64, (1577836800 - 2 * 86400) * 1_000_000), cell(r, 0, 0).int);
}

test "mutation 2026-11-28: dummies take a bool column by default; scatter refuses a value of another kind" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bf = try frameOf(a, &.{.{ .name = "flag", .type = .bool }}, &.{ &.{.{ .bool = true }}, &.{.{ .bool = false }} });
    const d = try df.dummies(a, bf, .{});
    // the bool column is replaced by one 0/1 column per value: two, and none of them is `flag` itself.
    try testing.expectEqual(@as(usize, 2), d.columns.len);
    for (d.columns) |c| try testing.expect(!std.mem.eql(u8, c.name, "flag"));
    try testing.expectEqual(@as(i64, 1), cell(d, 0, 0).int + cell(d, 1, 0).int);
    // scatter: text into text, bool into bool, int into int; any other kind is refused.
    const tf = try frameOf(a, &.{.{ .name = "t", .type = .text }}, &.{&.{txt("a")}});
    const ok_t = try df.scatter(a, tf, .{ .col = "t", .idx = &.{0}, .values = &.{txt("b")} });
    try testing.expectEqualStrings("b", cell(ok_t, 0, 0).text);
    try testing.expectError(error.BadArgument, df.scatter(a, tf, .{ .col = "t", .idx = &.{0}, .values = &.{int(1)} }));
    const bo = try frameOf(a, &.{.{ .name = "b", .type = .bool }}, &.{&.{.{ .bool = true }}});
    const ok_b = try df.scatter(a, bo, .{ .col = "b", .idx = &.{0}, .values = &.{.{ .bool = false }} });
    try testing.expectEqual(false, cell(ok_b, 0, 0).bool);
    try testing.expectError(error.BadArgument, df.scatter(a, bo, .{ .col = "b", .idx = &.{0}, .values = &.{int(1)} }));
    const nf = try frameOf(a, &.{.{ .name = "n", .type = .int }}, &.{&.{int(1)}});
    const ok_n = try df.scatter(a, nf, .{ .col = "n", .idx = &.{0}, .values = &.{.{ .uint = 5 }} });
    try testing.expectEqual(@as(u64, 5), cell(ok_n, 0, 0).uint);
    try testing.expectError(error.BadArgument, df.scatter(a, nf, .{ .col = "n", .idx = &.{0}, .values = &.{txt("x")} }));
    const ff = try frameOf(a, &.{.{ .name = "x", .type = .float }}, &.{&.{flt(1)}});
    const ok_f = try df.scatter(a, ff, .{ .col = "x", .idx = &.{0}, .values = &.{.{ .uint = 7 }} });
    try testing.expectEqual(@as(f64, 7), cell(ok_f, 0, 0).asFloat().?);
}

test "mutation 2026-11-28: matchToSchema accepts the same schema and refuses an array of another width" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameOf(a, &.{.{ .name = "n", .type = .int }}, &.{&.{int(1)}});
    const same = try df.matchToSchema(a, f, &.{.{ .name = "n", .type = .int }}, .{});
    try testing.expectEqual(@as(usize, 1), same.len);
    try testing.expectEqual(@as(i64, 1), cell(same, 0, 0).int);
    // no cast asked: a column of another type is a mismatch.
    try testing.expectError(error.SchemaMismatch, df.matchToSchema(a, f, &.{.{ .name = "n", .type = .float }}, .{}));
    const el = try a.dupe(Column, &.{.{ .name = "", .type = .int }});
    const lf = @import("listfn.zig");
    const l2 = try lf.makeList(a, &.{ int(1), int(2) });
    const af = try frameOf(a, &.{.{ .name = "v", .type = .array, .inner = el, .array_width = 2 }}, &.{&.{l2}});
    _ = try df.matchToSchema(a, af, &.{.{ .name = "v", .type = .array, .inner = el, .array_width = 2 }}, .{});
    try testing.expectError(error.SchemaMismatch, df.matchToSchema(a, af, &.{.{ .name = "v", .type = .array, .inner = el, .array_width = 3 }}, .{}));
}

test "mutation 2026-11-28: wide_to_long turns a UInt64 above Int64's top into a float in a Float64 stub" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const big: u64 = std.math.maxInt(u64);
    const f: Frame = .{
        .columns = &.{ .{ .name = "id", .type = .int }, .{ .name = "A1", .type = .uint64 }, .{ .name = "A2", .type = .float } },
        .data = &.{
            .{ .int = .{ .values = try a.dupe(i64, &.{7}) } },
            .{ .uint64 = .{ .values = try a.dupe(u64, &.{big}) } },
            .{ .float = .{ .values = try a.dupe(f64, &.{1.5}) } },
        },
        .len = 1,
    };
    const r = try df.wideToLong(a, f, .{ .stubnames = &.{"A"}, .i = &.{"id"}, .j = "t" });
    try testing.expectEqual(@as(usize, 2), r.len);
    const stub = r.columns.len - 1;
    try testing.expectEqual(df.ColumnType.float, r.columns[stub].type);
    // suffix 1 is the UInt64 column: its value as a float (2^64, the nearest f64 of u64 max).
    try testing.expect(cell(r, stub, 0) == .float);
    try testing.expectEqual(@as(f64, @floatFromInt(big)), cell(r, stub, 0).float);
    try testing.expectEqual(@as(f64, 1.5), cell(r, stub, 1).float);
}

test "mutation 2026-11-28: combineFirst and update read the other frame up to its length, not up to its arrays" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]Column{.{ .name = "x", .type = .int }};
    const f = try frameOf(a, &cols, &.{ &.{.null}, &.{.null}, &.{int(9)} });
    // g has 1 row but an array of 2 values (capacity behind the slice): row 1 is not g's.
    const g: Frame = .{ .columns = &cols, .data = &.{.{ .int = .{ .values = try a.dupe(i64, &.{ 5, 6 }) } }}, .len = 1 };
    const c = try df.combineFirst(a, f, g);
    try testing.expectEqual(@as(i64, 5), cell(c, 0, 0).int);
    try testing.expect(cell(c, 0, 1) == .null);
    try testing.expectEqual(@as(i64, 9), cell(c, 0, 2).int);
    // the same through update: only row 0 is overwritten.
    const f2 = try frameOf(a, &cols, &.{ &.{int(1)}, &.{int(2)}, &.{int(3)} });
    const u = try df.update(a, f2, g);
    try testing.expectEqual(@as(i64, 5), cell(u, 0, 0).int);
    try testing.expectEqual(@as(i64, 2), cell(u, 0, 1).int);
    try testing.expectEqual(@as(i64, 3), cell(u, 0, 2).int);
    // a column that only g has is g's up to g's length (combineFirst appends it).
    const g2cols = [_]Column{.{ .name = "y", .type = .int }};
    const g2: Frame = .{ .columns = &g2cols, .data = &.{.{ .int = .{ .values = try a.dupe(i64, &.{ 5, 6 }) } }}, .len = 1 };
    const c2 = try df.combineFirst(a, f, g2);
    try testing.expectEqual(@as(i64, 5), cell(c2, 1, 0).int);
    try testing.expect(cell(c2, 1, 1) == .null);
}

test "mutation 2026-11-28: grouping by two key columns whose key product is large (the table path of combine)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]Column{ .{ .name = "a", .type = .int }, .{ .name = "b", .type = .int } };
    // 600 rows, a = i mod 300 (300 groups), b = i mod 299 (299 groups): 89700 combinations, every row its own.
    var fb = try fm.FrameBuilder.init(a, &cols, 600);
    for (0..600) |i| try fb.appendRow(&.{ int(@intCast(i % 300)), int(@intCast(i % 299)) });
    const f = try fb.toOwned();
    const r = try df.distinct(a, f, .{ .keys = &.{ "a", "b" } });
    try testing.expectEqual(@as(usize, 600), r.len);
    // and over text keys, past the first table size: 5000 distinct texts are 5000 groups.
    var tb = try fm.FrameBuilder.init(a, &.{.{ .name = "k", .type = .text }}, 5000);
    for (0..5000) |i| try tb.appendRow(&.{txt(try std.fmt.allocPrint(a, "key{d}", .{i}))});
    const tf = try tb.toOwned();
    const tr = try df.distinct(a, tf, .{ .keys = &.{"k"} });
    try testing.expectEqual(@as(usize, 5000), tr.len);
}

// ── csv reader: record cutting with skipinitialspace, header mangling, options that need the cell reader ─

test "mutation 2026-11-28: skipinitialspace sees a quote after blanks as opening, also when the record cutter finds the line end" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // `1, "x\ny"`: the blank before the quote is skipped (pandas skipinitialspace), the quoted newline belongs to the cell.
    const f = try df.readCsv(a, "a,b\n1, \"x\ny\"\n", .{ .skipinitialspace = true });
    try testing.expectEqual(@as(usize, 1), f.len);
    try testing.expectEqualStrings("x\ny", cell(f, 1, 0).text);
}

test "mutation 2026-11-28: repeated header names skip every name the header holds (a,a,a.1 -> a, a.2, a.1)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try df.readCsv(a, "a,a,a.1\n1,2,3\n", .{});
    try testing.expectEqualStrings("a", f.columns[0].name);
    try testing.expectEqualStrings("a.2", f.columns[1].name);
    try testing.expectEqualStrings("a.1", f.columns[2].name);
}

test "mutation 2026-11-28: false_values alone make a column bool; a quoted cell that is no number keeps its text under thousands" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // pandas false_values: "N" reads as False, the usual `true` as True.
    const f = try df.readCsv(a, "b\nN\ntrue\n", .{ .false_values = &.{"N"} });
    try testing.expectEqual(df.ColumnType.bool, f.columns[0].type);
    try testing.expectEqual(false, cell(f, 0, 0).bool);
    try testing.expectEqual(true, cell(f, 0, 1).bool);
    // thousands = ',': the cell "t,rue" without its separator reads `true`, but it is no number: the text stays as it is.
    const g = try df.readCsv(a, "c\n\"t,rue\"\n", .{ .thousands = ',' });
    try testing.expectEqual(df.ColumnType.text, g.columns[0].type);
    try testing.expectEqualStrings("t,rue", cell(g, 0, 0).text);
}

test "mutation 2026-11-28: date_format with a time part reads timestamps" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try df.readCsv(a, "t\n2020-01-02 03:04\n", .{ .parse_dates = true, .date_format = "%Y-%m-%d %H:%M" });
    try testing.expectEqual(df.ColumnType.timestamp, f.columns[0].type);
    // 2020-01-02 03:04:00 UTC = 1577836800 + 86400 + 3 * 3600 + 4 * 60 s.
    try testing.expectEqual(@as(i64, (1577836800 + 86400 + 3 * 3600 + 4 * 60) * 1_000_000), cell(f, 0, 0).int);
    // a layout with a time directive anywhere (`%I %p`) is a timestamp layout too; one without is a date.
    const g = try df.readCsv(a, "d\n02/01/2020\n", .{ .parse_dates = true, .date_format = "%d/%m/%Y" });
    try testing.expectEqual(df.ColumnType.date, g.columns[0].type);
    try testing.expectEqualStrings("2020-01-02", cell(g, 0, 0).text);
}

test "mutation 2026-11-28: a time zone on a non-timestamp type is refused before the file is read" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // the file has a bad cell too: the options are refused first (BadOptions, not BadValue).
    const o: df.CsvReadOptions = .{ .types = &.{.{ .name = "a", .type = .int, .time_zone = "UTC" }} };
    try testing.expectError(error.BadOptions, df.readCsv(a, "a\nx\n", o));
    const o2: df.CsvReadOptions = .{ .types = &.{.{ .name = "a", .type = .timestamp, .time_zone = "No/Such_Zone" }} };
    try testing.expectError(error.BadOptions, df.readCsv(a, "a\nx\n", o2));
    // readJson reports the same two refusals as BadValue.
    try testing.expectError(error.BadValue, df.readJson(a, "[{\"a\":1}]", .{ .types = &.{.{ .name = "a", .type = .int, .time_zone = "UTC" }} }));
    try testing.expectError(error.BadValue, df.readJson(a, "[{\"a\":\"2020-01-01T00:00:00Z\"}]", .{ .types = &.{.{ .name = "a", .type = .timestamp, .time_zone = "No/Such_Zone" }} }));
}

fn writeOne(a: std.mem.Allocator, f: Frame, o: df.CsvWriteOptions) ![]const u8 {
    var aw: std.Io.Writer.Allocating = .init(a);
    try df.writeCsv(a, &aw.writer, f, o);
    return aw.written();
}

test "mutation 2026-11-28: writeCsv float_precision past 22 is 22; a first header starting with the comment byte is quoted" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameOf(a, &.{.{ .name = "x", .type = .float }}, &.{&.{flt(1.5)}});
    // Rust's `{:.22e}` of 1.5: 1.5 then 21 zeros then e0 (22 digits after the point).
    const sci = try writeOne(a, f, .{ .header = false, .float_scientific = true, .float_precision = 25 });
    try testing.expectEqualStrings("1.5000000000000000000000e0\n", sci);
    const plain = try writeOne(a, f, .{ .header = false, .float_scientific = false, .float_precision = 25 });
    try testing.expectEqualStrings("1.5000000000000000000000\n", plain);
    // fixed precision (pandas float_format): clamp as well.
    const fixed = try writeOne(a, f, .{ .header = false, .float_precision = 25 });
    try testing.expectEqualStrings("1.5000000000000000000000\n", fixed);
    const hf = try frameOf(a, &.{ .{ .name = "#a", .type = .int }, .{ .name = "#b", .type = .int } }, &.{&.{ int(1), int(2) }});
    const out = try writeOne(a, hf, .{ .comment = '#' });
    // only the first field of a record can be taken for a comment line.
    try testing.expectEqualStrings("\"#a\",#b\n1,2\n", out);
}

// ── json reader: enums over numbers, epoch columns, the Table Schema reader skips what is not its own ─

test "mutation 2026-11-28: json enums match cells as text, epoch columns read text digits and floor nanoseconds" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try df.readJson(a, "[{\"c\":1},{\"c\":2}]", .{ .enums = &.{.{ .name = "c", .categories = &.{ "1", "2" } }} });
    try testing.expectEqual(df.ColumnType.categorical, f.columns[0].type);
    try testing.expectEqualStrings("2", cell(f, 0, 1).text);
    // epoch_dates alone: the digits of a string are the epoch number (type int is forced).
    const t = try df.readJson(a, "[{\"t\":\"1000\"}]", .{ .epoch_dates = &.{"t"} });
    try testing.expectEqual(df.ColumnType.timestamp, t.columns[0].type);
    try testing.expectEqual(@as(i64, 1_000_000), cell(t, 0, 0).int); // 1000 ms
    // the same for durations alone.
    const d = try df.readJson(a, "[{\"t\":\"1000\"}]", .{ .epoch_durations = &.{"t"} });
    try testing.expectEqual(df.ColumnType.duration, d.columns[0].type);
    try testing.expectEqual(@as(i64, 1_000_000), cell(d, 0, 0).int);
    // one nanosecond before the epoch is the microsecond before it (floor), not the epoch.
    const n = try df.readJson(a, "[{\"t\":-1}]", .{ .epoch_dates = &.{"t"}, .date_unit = .ns });
    try testing.expectEqual(@as(i64, -1), cell(n, 0, 0).int);
    const s = try df.readJson(a, "[{\"t\":-1}]", .{ .epoch_dates = &.{"t"}, .date_unit = .ms });
    try testing.expectEqual(@as(i64, -1000), cell(s, 0, 0).int);
}

test "mutation 2026-11-28: the Table Schema reader reads only the keys `schema`, `fields`, `primaryKey`, `data` of their own level" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // decoys: an object under another key holding a `primaryKey`; an array under another key inside the schema.
    const doc =
        \\{"foo":{"primaryKey":["a"]},
        \\ "schema":{"fields":[{"name":"index","type":"integer"},{"name":"a","type":"integer"},
        \\   {"name":"t","type":"datetime","tz":"UTC"}],
        \\  "other":["a"],"primaryKey":["index"]},
        \\ "data":[{"index":0,"a":1,"t":"2020-01-01T00:00:00Z"}]}
    ;
    const f = try df.readJson(a, doc, .{ .orient = .table, .parse_dates = true });
    // the primary key `index` is dropped, `a` is not (neither decoy is a primaryKey of the schema).
    try testing.expectEqual(@as(usize, 2), f.columns.len);
    try testing.expectEqualStrings("a", f.columns[0].name);
    try testing.expectEqualStrings("t", f.columns[1].name);
    try testing.expectEqualStrings("UTC", f.columns[1].time_zone.?);
    // a decoy `fields` array under another key after the real schema does not change the zone.
    const doc2 =
        \\{"schema":{"fields":[{"name":"t","type":"datetime","tz":"UTC"}],"primaryKey":[],
        \\   "extra":[{"name":"t","tz":"Europe/Prague"}]},
        \\ "foo":{"fields":[{"name":"t","tz":"Europe/Prague"}]},
        \\ "data":[{"t":"2020-01-01T00:00:00Z"}]}
    ;
    const g = try df.readJson(a, doc2, .{ .orient = .table, .parse_dates = true });
    try testing.expectEqualStrings("UTC", g.columns[0].time_zone.?);
}

test "mutation 2026-11-28: jsonDecode refuses more cells than max_cells, exactly" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameOf(a, &.{.{ .name = "j", .type = .text }}, &.{ &.{txt("1")}, &.{txt("2")} });
    const ok = try df.jsonDecode(a, f, .{ .column = "j", .max_cells = 2 });
    try testing.expectEqual(@as(i64, 2), cell(ok, 0, 1).int);
    try testing.expectError(error.TooManyCells, df.jsonDecode(a, f, .{ .column = "j", .max_cells = 1 }));
    // every decoded row is a row of the frame, no more.
    try testing.expectEqual(@as(?usize, 2), ok.columnAt(0).storedLen());
}

// ── csv chunk reader: the first chunk's types bind the later chunks, except what the caller typed ──────

test "mutation 2026-11-28: a chunk reader keeps the inferred type of a column in later chunks (and not of one the caller typed)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    {
        // a: int in the first chunk; "z" in the second does not read as int.
        var r = std.Io.Reader.fixed("a,b\n1,x\n2,y\nz,w\n");
        var rd = try df.CsvChunkReader.init(testing.allocator, &r, .{ .types = &.{.{ .name = "b", .type = .text }} }, .{});
        defer rd.deinit();
        const c1 = (try rd.next(a, 2)).?;
        try testing.expectEqual(df.ColumnType.int, c1.columns[0].type);
        try testing.expectError(error.BadValue, rd.next(a, 2));
    }
    {
        var r = std.Io.Reader.fixed("a,b\n1,x\n2,y\nz,w\n");
        const decl = [_]df.EnumDecl{.{ .name = "b", .categories = &.{ "x", "y", "w" } }};
        var rd = try df.CsvChunkReader.init(testing.allocator, &r, .{ .enums = &decl }, .{});
        defer rd.deinit();
        _ = (try rd.next(a, 2)).?;
        try testing.expectError(error.BadValue, rd.next(a, 2));
    }
}

// ── verbs: aggregate corners, unpivot, join keys of two dictionaries, struct group keys ──────────────

test "mutation 2026-11-28: aggregate min_count, ordered categoricals under fx, group order with a missing key, timestamp mean out of range" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // sum / prod of fewer than min_count non-missing values are null (a NaN would count as a value, polars).
    const cols = [_]Column{.{ .name = "x", .type = .float }};
    const holes = try frameOf(a, &cols, &.{ &.{.null}, &.{.null} });
    for ([_]df.AggFn{ .sum, .prod }) |func| {
        const r = try aggOne(a, holes, .{ .src = "x", .out = "r", .func = func, .min_count = 1 }, null);
        try testing.expect(cell(r, 0, 0) == .null);
    }
    const one = try frameOf(a, &cols, &.{ &.{flt(3)}, &.{.null} });
    try testing.expectEqual(@as(f64, 3), cell(try aggOne(a, one, .{ .src = "x", .out = "r", .func = .sum, .min_count = 1 }, null), 0, 0).float);
    try testing.expect(cell(try aggOne(a, one, .{ .src = "x", .out = "r", .func = .sum, .min_count = 2 }, null), 0, 0) == .null);
    try testing.expectEqual(@as(f64, 3), cell(try aggOne(a, one, .{ .src = "x", .out = "r", .func = .prod, .min_count = 1 }, null), 0, 0).float);
    // ordered categorical: min/max stay categorical, arg_min/arg_max are row positions (int).
    const cat = try df.readCsv(a, "c\nlow\nhigh\nmid\n", .{ .enums = &.{.{ .name = "c", .categories = &.{ "low", "mid", "high" } }} });
    const mn = try aggOne(a, cat, .{ .src = "c", .out = "r", .func = .min }, null);
    try testing.expectEqual(df.ColumnType.categorical, mn.columns[0].type);
    try testing.expectEqualStrings("low", cell(mn, 0, 0).text);
    const mx = try aggOne(a, cat, .{ .src = "c", .out = "r", .func = .max }, null);
    try testing.expectEqualStrings("high", cell(mx, 0, 0).text);
    const amin = try aggOne(a, cat, .{ .src = "c", .out = "r", .func = .arg_min }, null);
    try testing.expectEqual(df.ColumnType.int, amin.columns[0].type);
    try testing.expectEqual(@as(i64, 0), cell(amin, 0, 0).int);
    const amax = try aggOne(a, cat, .{ .src = "c", .out = "r", .func = .arg_max }, null);
    try testing.expectEqual(df.ColumnType.int, amax.columns[0].type);
    try testing.expectEqual(@as(i64, 1), cell(amax, 0, 0).int);
    // under an fx rate the codes come back as floats: 0 * 1.0 = 0 -> "low"; 1 * 0.5 = 0.5 is no code -> null.
    const rated = try df.readCsv(a, "c,rate\nlow,1.0\nmid,0.5\n", .{ .enums = &.{.{ .name = "c", .categories = &.{ "low", "mid", "high" } }} });
    const fmin = try aggOne(a, rated, .{ .src = "c", .out = "r", .func = .min }, .{ .rate_col = "rate" });
    try testing.expectEqualStrings("low", cell(fmin, 0, 0).text);
    const fmax = try aggOne(a, rated, .{ .src = "c", .out = "r", .func = .max }, .{ .rate_col = "rate" });
    try testing.expect(cell(fmax, 0, 0) == .null);
    // an fx rate over a width column: the result is float, not the width's own aggregate type.
    const w = try frameOf(a, &.{ .{ .name = "x", .type = .int8 }, .{ .name = "rate", .type = .float } }, &.{&.{ int(3), flt(2) }});
    const fw = try aggOne(a, w, .{ .src = "x", .out = "r", .func = .sum }, .{ .rate_col = "rate" });
    try testing.expectEqual(df.ColumnType.float, fw.columns[0].type);
    try testing.expectEqual(@as(f64, 6), cell(fw, 0, 0).float);
    // sort_groups puts a missing key last.
    const g = try frameOf(a, &.{ .{ .name = "k", .type = .int }, .{ .name = "v", .type = .int } }, &.{ &.{ .null, int(1) }, &.{ int(2), int(1) }, &.{ int(1), int(1) } });
    const sg = try df.aggregate(a, g, .{ .group_by = &.{"k"}, .aggs = &.{.{ .src = "v", .out = "n", .func = .count }}, .sort_groups = true });
    try testing.expectEqual(@as(i64, 1), cell(sg, 0, 0).int);
    try testing.expectEqual(@as(i64, 2), cell(sg, 0, 1).int);
    try testing.expect(cell(sg, 0, 2) == .null);
    // the mean of two timestamps at the top of Int64 is 2^63 microseconds: no timestamp holds it, null.
    const big = std.math.maxInt(i64);
    const tf = try frameOf(a, &.{.{ .name = "t", .type = .timestamp }}, &.{ &.{int(big)}, &.{int(big)} });
    const tm = try aggOne(a, tf, .{ .src = "t", .out = "m", .func = .mean }, null);
    try testing.expect(cell(tm, 0, 0) == .null);
}

test "mutation 2026-11-28: unpivot melts the non-id columns by default, types a mix with a width as Int64, keeps array widths" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]Column{ .{ .name = "id", .type = .int }, .{ .name = "a", .type = .int8 }, .{ .name = "b", .type = .text } };
    const f = try frameOf(a, &cols, &.{&.{ int(1), int(2), txt("x") }});
    const u = try df.unpivot(a, f, .{ .id_cols = &.{"id"} });
    try testing.expectEqual(@as(usize, 3), u.columns.len);
    try testing.expectEqual(@as(usize, 2), u.len);
    try testing.expectEqualStrings("a", cell(u, 1, 0).text);
    try testing.expectEqualStrings("b", cell(u, 1, 1).text);
    // an Int8 with a text melt into a column of cells of both kinds, declared Int64 (the width's own array would drop the text).
    try testing.expectEqual(df.ColumnType.int, u.columns[2].type);
    try testing.expectEqualStrings("x", cell(u, 2, 1).text);
    // arrays of one width stay an array column, of two widths they become a list.
    const lf = @import("listfn.zig");
    const el = try a.dupe(Column, &.{.{ .name = "", .type = .int }});
    const l2 = try lf.makeList(a, &.{ int(1), int(2) });
    const l2b = try lf.makeList(a, &.{ int(3), int(4) });
    const l3 = try lf.makeList(a, &.{ int(3), int(4), int(5) });
    const same = [_]Column{ .{ .name = "p", .type = .array, .inner = el, .array_width = 2 }, .{ .name = "q", .type = .array, .inner = el, .array_width = 2 } };
    const diff = [_]Column{ .{ .name = "p", .type = .array, .inner = el, .array_width = 2 }, .{ .name = "q", .type = .array, .inner = el, .array_width = 3 } };
    const us = try df.unpivot(a, try frameOf(a, &same, &.{&.{ l2, l2b }}), .{ .id_cols = &.{} });
    try testing.expectEqual(df.ColumnType.array, us.columns[1].type);
    try testing.expectEqual(@as(u32, 2), us.columns[1].array_width);
    const ud = try df.unpivot(a, try frameOf(a, &diff, &.{&.{ l2, l3 }}), .{ .id_cols = &.{} });
    try testing.expectEqual(df.ColumnType.list, ud.columns[1].type);
    // an id column whose array is longer than the frame's rows (capacity behind the slice) is repeated for the rows only.
    const longer: Frame = .{
        .columns = &.{ .{ .name = "id", .type = .int }, .{ .name = "v", .type = .int } },
        .data = &.{ .{ .int = .{ .values = try a.dupe(i64, &.{ 7, 8, 9 }) } }, .{ .int = .{ .values = try a.dupe(i64, &.{ 1, 2, 3 }) } } },
        .len = 1,
    };
    const ul = try df.unpivot(a, longer, .{ .id_cols = &.{"id"}, .value_cols = &.{"v"} });
    try testing.expectEqual(@as(usize, 1), ul.len);
    try testing.expectEqual(@as(i64, 7), cell(ul, 0, 0).int);
}

test "mutation 2026-11-28: a join on categorical keys of two different dictionaries matches by text, not by code" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const l = try df.readCsv(a, "c\na\n", .{ .enums = &.{.{ .name = "c", .categories = &.{"a"} }} });
    const r = try df.readCsv(a, "c\nb\n", .{ .enums = &.{.{ .name = "c", .categories = &.{"b"} }} });
    const j = try df.join(a, l, r, .{ .on = "c", .how = .inner });
    try testing.expectEqual(@as(usize, 0), j.len);
    // the same text in two different dictionaries does match.
    const r2 = try df.readCsv(a, "c\na\n", .{ .enums = &.{.{ .name = "c", .categories = &.{ "b", "a" } }} });
    const j2 = try df.join(a, l, r2, .{ .on = "c", .how = .inner });
    try testing.expectEqual(@as(usize, 1), j2.len);
}

test "mutation 2026-11-28: struct group keys: a null struct is one key whatever its fields hold, and differs from a record of nulls" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // two null rows (valid bits clear) whose field cells differ: one group.
    const kids = try a.dupe(ColumnData, &.{.{ .int = .{ .values = try a.dupe(i64, &.{ 1, 2 }) } }});
    const sc = try a.create(fm.StructColumn);
    sc.* = .{ .names = try a.dupe([]const u8, &.{"x"}), .children = kids, .len = 2, .valid = try a.dupe(u64, &.{0}) };
    try testing.expectEqual(@as(usize, 1), try distinctCount(a, .{ .@"struct" = sc }, .@"struct", 2));
    // a record whose only field is null is not a null struct: two groups.
    const kids2 = try a.dupe(ColumnData, &.{.{ .int = .{ .values = try a.dupe(i64, &.{ 0, 0 }), .valid = try a.dupe(u64, &.{0}) } }});
    const sc2 = try a.create(fm.StructColumn);
    sc2.* = .{ .names = try a.dupe([]const u8, &.{"x"}), .children = kids2, .len = 2, .valid = try a.dupe(u64, &.{1}) };
    try testing.expectEqual(@as(usize, 2), try distinctCount(a, .{ .@"struct" = sc2 }, .@"struct", 2));
}

// ── ranges: the cap is "more than max_range_rows"; textio, dtype and render edges ──────────────────

/// One call with its own arena, the result's length, the arena gone before the next call.
fn rangeLen(comptime call: anytype, comptime args: anytype) !usize {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const f = try @call(.auto, call, .{arena.allocator()} ++ args);
    return f.len;
}

test "mutation 2026-11-28: a range of exactly max_range_rows values is built, one more is TooLarge" {
    const max = df.max_range_rows;
    const imax: i64 = @intCast(max);
    try testing.expectEqual(max, try rangeLen(df.intRange, .{ "r", 0, imax, 1 }));
    try testing.expectError(error.TooLarge, rangeLen(df.intRange, .{ "r", 0, imax + 1, 1 }));
    try testing.expectEqual(max, try rangeLen(df.linearSpace, .{ "x", 0.0, 1.0, max, df.Closed.both }));
    try testing.expectError(error.TooLarge, rangeLen(df.linearSpace, .{ "x", 0.0, 1.0, max + 1, df.Closed.both }));
    try testing.expectEqual(max, try rangeLen(df.datetimeSpace, .{ "t", 0, 1_000_000, max }));
    try testing.expectError(error.TooLarge, rangeLen(df.datetimeSpace, .{ "t", 0, 1_000_000, max + 1 }));
    const us: df.CalendarSpec = .{ .interval = "1us" };
    try testing.expectEqual(max, try rangeLen(df.datetimeRangePeriods, .{ "t", 0, max, us }));
    try testing.expectError(error.TooLarge, rangeLen(df.datetimeRangePeriods, .{ "t", 0, max + 1, us }));
    // the points 0 .. max-1 us with the end left open are exactly max_range_rows.
    const left: df.CalendarSpec = .{ .interval = "1us", .closed = .left };
    try testing.expectEqual(max, try rangeLen(df.datetimeRange, .{ "t", 0, imax, left }));
    try testing.expectError(error.TooLarge, rangeLen(df.datetimeRange, .{ "t", 0, imax + 1, left }));
    try testing.expectEqual(max, try rangeLen(df.ones, .{ "o", max, false }));
    try testing.expectError(error.TooLarge, rangeLen(df.ones, .{ "o", max + 1, false }));
}

test "mutation 2026-11-28: textio edges: Float32 infinities, the exact fixed form at 2^126, dtype's exact limit" {
    const textio = @import("textio.zig");
    const dtype = @import("dtype.zig");
    var buf: [textio.max_float_len]u8 = undefined;
    try testing.expectEqualStrings("inf", textio.formatFloat32(&buf, std.math.inf(f32)));
    try testing.expectEqualStrings("-inf", textio.formatFloat32(&buf, -std.math.inf(f32)));
    var big: [400]u8 = undefined;
    // 2^126 = 85070591730234615865843651857942052864, written exactly with no decimals.
    try testing.expectEqualStrings("85070591730234615865843651857942052864", textio.formatFloatFixed(&big, 0x1p126, 0));
    // the integers a numeric cell may hold exactly reach 2^64 and -2^64 themselves.
    try testing.expectEqual(@as(?i128, 1 << 64), dtype.exactI128(.{ .float = 0x1p64 }));
    try testing.expectEqual(@as(?i128, -(1 << 64)), dtype.exactI128(.{ .float = -0x1p64 }));
    try testing.expectEqual(@as(?i128, null), dtype.exactI128(.{ .float = 0x1p65 }));
}

test "mutation 2026-11-28: render: a cell of exactly max_cell_chars is whole; glimpse types; max_width; float_precision past 22" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const tf = try frameOf(a, &.{.{ .name = "s", .type = .text }}, &.{ &.{txt("abc")}, &.{txt("abcd")} });
    const out = try df.format(a, tf, .{ .max_cell_chars = 3 });
    // cells are right-aligned to the widest: "abc" whole, "abcd" cut to two characters and the ellipsis.
    try testing.expectEqualStrings("  s\nabc\nab…\n", out);
    // glimpse: the list and struct labels, and a line cut at max_width.
    const el = try a.dupe(Column, &.{.{ .name = "", .type = .int }});
    const lf = try frameOf(a, &.{ .{ .name = "l", .type = .list, .inner = el }, .{ .name = "m", .type = .list }, .{ .name = "s", .type = .@"struct", .inner = el }, .{ .name = "z", .type = .@"struct" } }, &.{&.{ .null, .null, .null, .null }});
    const gl = try df.glimpse(a, lf, .{});
    try testing.expect(std.mem.find(u8, gl, "<list[i64]>") != null);
    try testing.expect(std.mem.find(u8, gl, "<list>") != null);
    try testing.expect(std.mem.find(u8, gl, "<struct[1]>") != null);
    try testing.expect(std.mem.find(u8, gl, "<struct>") != null);
    const xf = try frameOf(a, &.{.{ .name = "x", .type = .int }}, &.{&.{int(1)}});
    try testing.expectEqualStrings("Rows: 1\nColumns: 1\n$ x <i64> 1\n", try df.glimpse(a, xf, .{ .max_width = 11 }));
    try testing.expectEqualStrings("Rows: 1\nColumns: 1\n$ x <i64>…\n", try df.glimpse(a, xf, .{ .max_width = 10 }));
    // an HTML float with float_precision 25 is written with 22 decimals.
    const ff = try frameOf(a, &.{.{ .name = "f", .type = .float }}, &.{&.{flt(1.5)}});
    const html = try df.toHtml(a, ff, .{ .float_precision = 25 });
    try testing.expect(std.mem.find(u8, html, "<td>1.5000000000000000000000</td>") != null);
}

test "mutation 2026-11-28: latex floats: %.6f of an integer-valued 2^52, of a value below 2^-75, of exact ties" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameOf(a, &.{.{ .name = "x", .type = .float }}, &.{ &.{flt(0x1p52)}, &.{flt(0x1p-76)}, &.{flt(1.0 / 128.0)}, &.{flt(3.0 / 128.0)} });
    const out = try df.toLatex(a, f, .{});
    // 2^52 = 4503599627370496; 2^-76 rounds to 0.000000; 1/128 = 0.0078125 is a tie to even (0.007812), 3/128 = 0.0234375 rounds up to 0.023438.
    try testing.expect(std.mem.find(u8, out, "4503599627370496.000000 \\\\\n") != null);
    try testing.expect(std.mem.find(u8, out, "0.000000 \\\\\n") != null);
    try testing.expect(std.mem.find(u8, out, "0.007812 \\\\\n") != null);
    try testing.expect(std.mem.find(u8, out, "0.023438 \\\\\n") != null);
}

// ── csv chunk reader: limits, the header filler beside a comment byte, column null markers, bad-line report ─

fn chunkRead(a: std.mem.Allocator, text: []const u8, o: df.CsvReadOptions, co: df.ChunkOptions, n: usize) !?Frame {
    var r = std.Io.Reader.fixed(text);
    var rd = try df.CsvChunkReader.init(testing.allocator, &r, o, co);
    defer rd.deinit();
    return rd.next(a, n);
}

test "mutation 2026-11-28: chunk reader limits are strict; a comment byte of the filler's choice; unquoted streams cut at the last newline" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // max_record_bytes 3: the record "1,2" fits, "1,23" does not.
    _ = try chunkRead(a, "a,b\n1,2\n", .{ .max_record_bytes = 3 }, .{}, 5);
    try testing.expectError(error.RecordTooLarge, chunkRead(a, "a,b\n1,23\n", .{ .max_record_bytes = 3 }, .{}, 5));
    // max_columns 2: two columns fit, three do not.
    _ = try chunkRead(a, "a,b\n1,2\n", .{ .max_columns = 2 }, .{}, 5);
    try testing.expectError(error.TooManyColumns, chunkRead(a, "a,b,c\n1,2,3\n", .{ .max_columns = 2 }, .{}, 5));
    // the comment byte is 'x': a header filler of 'x' would read as a comment line.
    const f = (try chunkRead(a, "a,b\n1,2\n", .{ .comment = 'x' }, .{}, 5)).?;
    try testing.expectEqual(@as(usize, 1), f.len);
    try testing.expectEqual(@as(i64, 2), cell(f, 1, 0).int);
    // quote = 0: no quoting, every newline ends a record, over several reads of a small reader.
    var r = std.Io.Reader.fixed("a,b\n1,2\n3,4\n5,6\n");
    var rd = try df.CsvChunkReader.init(testing.allocator, &r, .{ .quote = 0 }, .{});
    defer rd.deinit();
    const c1 = (try rd.next(a, 2)).?;
    try testing.expectEqual(@as(usize, 2), c1.len);
    try testing.expectEqual(@as(i64, 3), cell(c1, 0, 1).int);
    const c2 = (try rd.next(a, 2)).?;
    try testing.expectEqual(@as(usize, 1), c2.len);
    try testing.expectEqual(@as(i64, 5), cell(c2, 0, 0).int);
    try testing.expect((try rd.next(a, 2)) == null);
}

test "mutation 2026-11-28: chunk reader ignore_errors: the column's own null marker, a longer row, and the line of a bad record" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const types = [_]df.TypeOverride{ .{ .name = "a", .type = .int }, .{ .name = "b", .type = .int } };
    // b has no marker of its own: the global one is used (a's marker must not be taken for b).
    const cn = [_]df.ColumnNulls{.{ .name = "a", .values = &.{"AA"} }};
    const f = (try chunkRead(a, "a,b\n1,x\n", .{ .types = &types, .column_null_values = &cn, .null_values = &.{"NULLV"} }, .{ .ignore_errors = true }, 5)).?;
    try testing.expectEqual(@as(i64, 1), cell(f, 0, 0).int);
    try testing.expect(cell(f, 1, 0) == .null);
    // a has a marker of its own and there is no global one: "x" in a becomes null through it.
    const g = (try chunkRead(a, "a,b\nx,2\n", .{ .types = &types, .column_null_values = &cn, .null_values = &.{} }, .{ .ignore_errors = true }, 5)).?;
    try testing.expect(cell(g, 0, 0) == .null);
    try testing.expectEqual(@as(i64, 2), cell(g, 1, 0).int);
    // a record longer than the header (truncate_ragged) beside a bad cell: the extra field is cut, nothing read past the names.
    const h = (try chunkRead(a, "a,b\n1,2,3\nx,4\n", .{ .types = &types, .truncate_ragged = true }, .{ .ignore_errors = true }, 5)).?;
    try testing.expectEqual(@as(usize, 2), h.len);
    try testing.expectEqual(@as(i64, 1), cell(h, 0, 0).int);
    try testing.expect(cell(h, 0, 1) == .null);
    try testing.expectEqual(@as(i64, 4), cell(h, 1, 1).int);
    // a bad cell that the null marker repairs, beside an enum cell no repair reaches: still BadValue, and the line says where.
    const decl = [_]df.EnumDecl{.{ .name = "b", .categories = &.{"p"} }};
    var r = std.Io.Reader.fixed("a,b\nx,q\n");
    var rd = try df.CsvChunkReader.init(testing.allocator, &r, .{ .types = &.{.{ .name = "a", .type = .int }}, .enums = &decl }, .{ .ignore_errors = true });
    defer rd.deinit();
    try testing.expectError(error.BadValue, rd.next(a, 5));
    try testing.expectEqual(@as(u64, 2), rd.error_line);
}

// ── verbs: take of nested storage, joins (struct, width and categorical keys, cross validate), sort, pivot ─

fn nestedLists(a: std.mem.Allocator, levels: usize) !ColumnData {
    // levels nested list columns of one row each; the innermost holds one int.
    var cur: ColumnData = .{ .int = .{ .values = try a.dupe(i64, &.{1}) } };
    for (0..levels) |_| {
        const items = try a.create(ColumnData);
        items.* = cur;
        cur = .{ .list = .{ .offsets = try a.dupe(u32, &.{ 0, 1 }), .items = items } };
    }
    return cur;
}

test "mutation 2026-11-28: take reads nested storage down to max_nesting_depth and not past it; a struct with a name and no child" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const top = try nestedLists(a, vm.max_nesting_depth + 6);
    const f: Frame = .{ .columns = &.{.{ .name = "l", .type = .list }}, .data = &.{top}, .len = 1 };
    const t = try df.take(a, f, &.{ 0, 0 });
    // the column is depth 0; the columns at depth 1 .. 63 are lists, the one at depth 64 is no storage.
    var d: ColumnData = t.columnAt(0);
    var depth: usize = 0;
    while (depth < vm.max_nesting_depth) : (depth += 1) {
        try testing.expect(d == .list);
        d = d.list.items.*;
    }
    try testing.expect(d == .nulls);
    // a hand-built struct column with two names and one child: the missing child reads null after a take.
    const sc = try a.create(fm.StructColumn);
    sc.* = .{
        .names = try a.dupe([]const u8, &.{ "x", "y" }),
        .children = try a.dupe(ColumnData, &.{.{ .int = .{ .values = try a.dupe(i64, &.{ 5, 6 }) } }}),
        .len = 2,
    };
    const sf: Frame = .{ .columns = &.{.{ .name = "s", .type = .@"struct" }}, .data = &.{.{ .@"struct" = sc }}, .len = 2 };
    const st = try df.take(a, sf, &.{ 1, 0 });
    const rec = cell(st, 0, 0).record;
    try testing.expectEqual(@as(i64, 6), rec.get(0).int);
    try testing.expect(rec.get(1) == .null);
}

test "mutation 2026-11-28: join: an unmatched row has a null struct, cross validate counts rows, Float32 keys stay Float32, categorical keys coalesce" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // left join, the right side holds a struct column: the unmatched left row gets a null struct, not a record of nulls.
    const lf = try frameOf(a, &.{.{ .name = "k", .type = .int }}, &.{ &.{int(1)}, &.{int(2)} });
    const sc = try a.create(fm.StructColumn);
    sc.* = .{
        .names = try a.dupe([]const u8, &.{"x"}),
        .children = try a.dupe(ColumnData, &.{.{ .int = .{ .values = try a.dupe(i64, &.{10}) } }}),
        .len = 1,
    };
    const rf: Frame = .{
        .columns = &.{ .{ .name = "k", .type = .int }, .{ .name = "s", .type = .@"struct" } },
        .data = &.{ .{ .int = .{ .values = try a.dupe(i64, &.{1}) } }, .{ .@"struct" = sc } },
        .len = 1,
    };
    const j = try df.join(a, lf, rf, .{ .on = "k", .how = .left });
    try testing.expectEqual(@as(usize, 2), j.len);
    try testing.expectEqual(@as(i64, 10), cell(j, 1, 0).record.get(0).int);
    try testing.expect(cell(j, 1, 1) == .null);
    // cross join validate one_to_one: a side is unique with at most one row.
    const one = try frameOf(a, &.{.{ .name = "a", .type = .int }}, &.{&.{int(1)}});
    const two = try frameOf(a, &.{.{ .name = "b", .type = .int }}, &.{ &.{int(1)}, &.{int(2)} });
    const one_b = try frameOf(a, &.{.{ .name = "b", .type = .int }}, &.{&.{int(1)}});
    const cj = try df.join(a, one, one_b, .{ .how = .cross, .validate = .one_to_one });
    try testing.expectEqual(@as(usize, 1), cj.len);
    try testing.expectError(error.ValidationFailed, df.join(a, one, two, .{ .how = .cross, .validate = .one_to_one }));
    try testing.expectError(error.ValidationFailed, df.join(a, two, one_b, .{ .how = .cross, .validate = .one_to_one }));
    // a full join with a Float32 key against a Float64 one keeps the key Float32 (a float is a value of Float32).
    const l32 = try frameOf(a, &.{ .{ .name = "k", .type = .float32 }, .{ .name = "lv", .type = .int } }, &.{&.{ flt(1.5), int(1) }});
    const r64 = try frameOf(a, &.{ .{ .name = "k", .type = .float }, .{ .name = "rv", .type = .int } }, &.{&.{ flt(2.25), int(2) }});
    const fj = try df.join(a, l32, r64, .{ .on = "k", .how = .full, .coalesce_keys = true });
    try testing.expectEqual(@as(usize, 2), fj.len);
    try testing.expectEqual(df.ColumnType.float32, fj.columns[0].type);
    try testing.expectEqual(@as(f64, 2.25), cell(fj, 0, 1).float);
    // categorical key on the left, text on the right: the right-only row takes its key from the right.
    const lc = try df.readCsv(a, "c\na\n", .{ .enums = &.{.{ .name = "c", .categories = &.{ "a", "b" } }} });
    const rt = try frameOf(a, &.{.{ .name = "c", .type = .text }}, &.{ &.{txt("a")}, &.{txt("b")} });
    const cj2 = try df.join(a, lc, rt, .{ .on = "c", .how = .full, .coalesce_keys = true });
    try testing.expectEqual(@as(usize, 2), cj2.len);
    try testing.expectEqualStrings("b", cell(cj2, 0, 1).text);
}

test "mutation 2026-11-28: a full join of two categoricals of one dictionary: 65 rows (the bitmap of 64 + 1 rows), null keys stay null" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var cats: std.ArrayList([]const u8) = .empty;
    for (0..65) |i| try cats.append(a, try std.fmt.allocPrint(a, "k{d}", .{i}));
    const decl = [_]df.EnumDecl{.{ .name = "c", .categories = cats.items }};
    const l = try df.readCsv(a, "c\nk0\n", .{ .enums = &decl });
    var rtext: std.ArrayList(u8) = .empty;
    try rtext.appendSlice(a, "c\n");
    for (1..65) |i| try rtext.print(a, "k{d}\n", .{i});
    const r = try df.readCsv(a, rtext.items, .{ .enums = &decl });
    const j = try df.join(a, l, r, .{ .on = "c", .how = .full, .coalesce_keys = true });
    try testing.expectEqual(@as(usize, 65), j.len);
    try testing.expectEqualStrings("k0", cell(j, 0, 0).text);
    try testing.expectEqualStrings("k64", cell(j, 0, 64).text);
    // a null key on the left (null keys do not match) beside a right-only row: the null stays null.
    const ln = try df.readCsv(a, "c\nNA\n", .{ .enums = &decl, .null_values = &df.pandas_na_values }); // `NA` a null: pandas' list, explicit
    const r1 = try df.readCsv(a, "c\nk1\n", .{ .enums = &decl });
    const jn = try df.join(a, ln, r1, .{ .on = "c", .how = .full, .coalesce_keys = true, .null_keys = .no_match });
    try testing.expectEqual(@as(usize, 2), jn.len);
    try testing.expect(cell(jn, 0, 0) == .null);
    try testing.expectEqualStrings("k1", cell(jn, 0, 1).text);
}

test "mutation 2026-11-28: sort puts a cell past a short array last; fillna shares a column with nothing missing" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Frame = .{
        .columns = &.{.{ .name = "x", .type = .int }},
        .data = &.{.{ .int = .{ .values = try a.dupe(i64, &.{ 3, 1 }) } }},
        .len = 3,
    };
    const s = try df.sort(a, f, .{ .key = "x", .missing = .last });
    try testing.expectEqual(@as(i64, 1), cell(s, 0, 0).int);
    try testing.expectEqual(@as(i64, 3), cell(s, 0, 1).int);
    try testing.expect(cell(s, 0, 2) == .null);
    // the same with a float array one cell short.
    const ff: Frame = .{
        .columns = &.{.{ .name = "x", .type = .float }},
        .data = &.{.{ .float = .{ .values = try a.dupe(f64, &.{ 3, 1 }) } }},
        .len = 3,
    };
    const sf2 = try df.sort(a, ff, .{ .key = "x", .missing = .last });
    try testing.expectEqual(@as(f64, 1), cell(sf2, 0, 0).float);
    try testing.expectEqual(@as(f64, 3), cell(sf2, 0, 1).float);
    try testing.expect(cell(sf2, 0, 2) == .null);
    const full = try frameOf(a, &.{.{ .name = "x", .type = .int }}, &.{ &.{int(1)}, &.{int(2)} });
    const filled = try df.fillna(a, full, .{ .value = int(9) });
    try testing.expectEqual(full.data[0].int.values.ptr, filled.data[0].int.values.ptr);
}

test "mutation 2026-11-28: pivot: numeric column keys ascending, fill values by the cell type, margins of an empty frame, a date key stays a date" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]Column{ .{ .name = "k", .type = .text }, .{ .name = "c", .type = .int }, .{ .name = "v", .type = .int } };
    const f = try frameOf(a, &cols, &.{ &.{ txt("a"), int(10), int(1) }, &.{ txt("b"), int(9), int(2) }, &.{ txt("a"), int(100), int(3) } });
    const p = try df.pivot(a, f, .{ .row_key = "k", .col_key = "c", .value_col = "v" });
    try testing.expectEqualStrings("9", p.columns[1].name);
    try testing.expectEqualStrings("10", p.columns[2].name);
    try testing.expectEqualStrings("100", p.columns[3].name);
    // a whole fill value over int cells stays an int; a fraction turns the cells (and the empty ones) to floats.
    const g = try frameOf(a, &cols, &.{ &.{ txt("a"), int(1), int(5) }, &.{ txt("b"), int(2), int(6) } });
    const pw = try df.pivot(a, g, .{ .row_key = "k", .col_key = "c", .value_col = "v", .agg = .max, .fill_value = 7 });
    try testing.expectEqual(df.ColumnType.int, pw.columns[1].type);
    try testing.expectEqual(@as(i64, 5), cell(pw, 1, 0).int);
    try testing.expectEqual(@as(i64, 7), cell(pw, 1, 1).int);
    const pf = try df.pivot(a, g, .{ .row_key = "k", .col_key = "c", .value_col = "v", .agg = .max, .fill_value = 2.5 });
    try testing.expectEqual(df.ColumnType.float, pf.columns[1].type);
    try testing.expectEqual(@as(f64, 5), cell(pf, 1, 0).float);
    try testing.expectEqual(@as(f64, 2.5), cell(pf, 1, 1).float);
    // margins over no rows: the corner has nothing to aggregate, null.
    const e = try frameOf(a, &cols, &.{});
    const pe = try df.pivot(a, e, .{ .row_key = "k", .col_key = "c", .value_col = "v", .margins = true });
    try testing.expectEqual(@as(usize, 1), pe.len);
    try testing.expect(cell(pe, 1, 0) == .null);
    // margins keep a date row key a date column.
    const dcols = [_]Column{ .{ .name = "d", .type = .date }, .{ .name = "c", .type = .int }, .{ .name = "v", .type = .int } };
    const d = try frameOf(a, &dcols, &.{&.{ txt("2020-01-01"), int(1), int(5) }});
    const pd = try df.pivot(a, d, .{ .row_key = "d", .col_key = "c", .value_col = "v", .margins = true });
    try testing.expectEqual(df.ColumnType.date, pd.columns[0].type);
}

// ── jsonio, nestverbs, callback, fwfio, ndjson chunk, dtype ───────────────────────────────────────────

fn writeJsonStr(a: std.mem.Allocator, f: Frame, orient: df.JsonOrient, o: df.JsonWriteOptions) ![]const u8 {
    var aw: std.Io.Writer.Allocating = .init(a);
    try df.writeJsonOpts(a, &aw.writer, f, orient, o);
    return aw.written();
}

test "mutation 2026-11-28: json writer: an empty document needs no indent bytes; epoch durations; negative instants floor" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // "[]" indented is "[]": 2 bytes, so max_indent_bytes 2 is enough (and 1 is not).
    const none = try frameOf(a, &.{.{ .name = "a", .type = .int }}, &.{});
    try testing.expectEqualStrings("[]", try writeJsonStr(a, none, .records, .{ .indent = 2, .max_indent_bytes = 2 }));
    try testing.expectError(error.OutputTooLarge, writeJsonStr(a, none, .records, .{ .indent = 2, .max_indent_bytes = 1 }));
    // epoch form: a duration of 3 s is 3 in seconds, 3000 in milliseconds.
    const dur = try frameOf(a, &.{.{ .name = "d", .type = .duration }}, &.{&.{int(3_000_000)}});
    try testing.expectEqualStrings("[{\"d\":3}]", try writeJsonStr(a, dur, .records, .{ .date_format = .epoch, .date_unit = .s }));
    try testing.expectEqualStrings("[{\"d\":3000}]", try writeJsonStr(a, dur, .records, .{ .date_format = .epoch, .date_unit = .ms }));
    // one microsecond before the epoch is the millisecond / second before it (floor).
    const ts = try frameOf(a, &.{.{ .name = "t", .type = .timestamp }}, &.{&.{int(-1)}});
    try testing.expectEqualStrings("[{\"t\":-1}]", try writeJsonStr(a, ts, .records, .{ .date_format = .epoch, .date_unit = .ms }));
    try testing.expectEqualStrings("[{\"t\":-1}]", try writeJsonStr(a, ts, .records, .{ .date_format = .epoch, .date_unit = .s }));
}

test "mutation 2026-11-28: dtype: a decimal casts to int toward zero" {
    // -1.5 -> -1 (pandas and polars truncate toward zero), 1.5 -> 1.
    const neg: Value = .{ .decimal = -1_500_000_000_000 };
    const pos: Value = .{ .decimal = 1_500_000_000_000 };
    try testing.expectEqual(@as(i64, -1), neg.cast(.int).?.int);
    try testing.expectEqual(@as(i64, 1), pos.cast(.int).?.int);
    try testing.expectEqual(@as(i64, -1), flt(-1.5).cast(.int).?.int);
}

test "mutation 2026-11-28: nested verbs: explode of declared list/array columns with no storage, flatten and dtypes refusals" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const el = try a.dupe(Column, &.{.{ .name = "", .type = .int }});
    const cols = [_]Column{ .{ .name = "l", .type = .list, .inner = el }, .{ .name = "r", .type = .array, .inner = el, .array_width = 2 }, .{ .name = "n", .type = .int } };
    const f = try frameOf(a, &cols, &.{&.{ .null, .null, int(1) }});
    // an all-null declared list or array column explodes to one row with a null, typed by its declared element.
    const e = try df.explode(a, f, &.{"l"});
    try testing.expectEqual(@as(usize, 1), e.len);
    try testing.expectEqual(df.ColumnType.int, e.columns[0].type);
    const ea = try df.explode(a, f, &.{"r"});
    try testing.expectEqual(df.ColumnType.int, ea.columns[1].type);
    const all = try df.explodeAll(a, f);
    try testing.expectEqual(df.ColumnType.int, all.columns[0].type);
    try testing.expectEqual(df.ColumnType.int, all.columns[1].type);
    // flatten: an all-null list column is an empty frame; an int column with no storage is not a list.
    const fl = try df.flattenList(a, f, "l");
    try testing.expectEqual(@as(usize, 0), fl.len);
    try testing.expectError(error.NotNested, df.flattenList(a, f, "n"));
    const nn = try frameOf(a, &.{.{ .name = "n", .type = .int }}, &.{&.{.null}});
    try testing.expectError(error.NotNested, df.flattenList(a, nn, "n"));
    // structDtypes: an int column with no storage is no struct; a declared struct with no storage gives its declared fields.
    try testing.expectError(error.NotNested, df.structDtypes(a, nn, "n"));
    const sf = try frameOf(a, &.{.{ .name = "s", .type = .@"struct", .inner = el }}, &.{&.{.null}});
    const dt = try df.structDtypes(a, sf, "s");
    try testing.expectEqual(@as(usize, 1), dt.len);
}

fn retText(_: void, _: std.mem.Allocator, _: Value) Value {
    return txt("x");
}
fn retTenth(_: void, _: std.mem.Allocator, _: Value) Value {
    return flt(0.1);
}
fn retDay(_: void, _: std.mem.Allocator, _: Value) Value {
    return int(86_400_000_000);
}
fn retNoon(_: void, _: std.mem.Allocator, _: Value) Value {
    return int(43_200_000_000);
}
fn retList3(_: void, a: std.mem.Allocator, _: Value) error{ OutOfMemory, TooLarge }!Value {
    return @import("listfn.zig").makeList(a, &.{ int(1), int(2), int(3) });
}
fn retList2(_: void, a: std.mem.Allocator, _: Value) error{ OutOfMemory, TooLarge }!Value {
    return @import("listfn.zig").makeList(a, &.{ int(1), int(2) });
}

test "mutation 2026-11-28: callback results are checked against the declared type (time of day, Float32, array width)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameOf(a, &.{.{ .name = "x", .type = .int }}, &.{&.{int(1)}});
    const time: df.OutColumn = .{ .type = .time };
    try testing.expectError(error.WrongOutputType, df.mapElements(a, f, .{ .col = "x", .out = time }, {}, retText));
    try testing.expectError(error.WrongOutputType, df.mapElements(a, f, .{ .col = "x", .out = time }, {}, retDay));
    const ok = try df.mapElements(a, f, .{ .col = "x", .out = time }, {}, retNoon);
    try testing.expectEqual(@as(i64, 43_200_000_000), cell(ok, 0, 0).int);
    // Float32: the result is the nearest f32 (0.1 is 0.100000001490116...), a Float64 result is not rounded.
    const f32r = try df.mapElements(a, f, .{ .col = "x", .out = .{ .type = .float32 } }, {}, retTenth);
    try testing.expectEqual(@as(f64, @floatCast(@as(f32, 0.1))), cell(f32r, 0, 0).float);
    const f64r = try df.mapElements(a, f, .{ .col = "x", .out = .{ .type = .float } }, {}, retTenth);
    try testing.expectEqual(@as(f64, 0.1), cell(f64r, 0, 0).float);
    // an array result has exactly the declared width, and the column keeps it.
    const el = try a.dupe(Column, &.{.{ .name = "", .type = .int }});
    const arr: df.OutColumn = .{ .type = .array, .inner = el, .array_width = 2 };
    try testing.expectError(error.WrongOutputType, df.mapElements(a, f, .{ .col = "x", .out = arr }, {}, retList3));
    const ar = try df.mapElements(a, f, .{ .col = "x", .out = arr }, {}, retList2);
    try testing.expectEqual(@as(u32, 2), ar.columns[0].array_width);
    const lr = try df.mapElements(a, f, .{ .col = "x", .out = .{ .type = .list, .inner = el } }, {}, retList3);
    try testing.expectEqual(@as(u32, 0), lr.columns[0].array_width);
}

fn fwf(a: std.mem.Allocator, text: []const u8, o: df.FwfReadOptions) !Frame {
    return df.readFwf(a, text, o);
}

test "mutation 2026-11-28: readFwf quotes cells that hold a comma or a quote, strips a stray CR, and its limits are strict" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // a cell holding a comma or a quote is one cell.
    const f = try fwf(a, "a,b\"c  x\n", .{ .spec = .{ .widths = &.{ 3, 3, 2 } } });
    try testing.expectEqual(@as(usize, 3), f.columns.len);
    try testing.expectEqualStrings("a,b", f.columns[0].name);
    try testing.expectEqualStrings("\"c", f.columns[1].name);
    try testing.expectEqualStrings("x", f.columns[2].name);
    // blanks around a cell go; a CR left after the line's own CR LF goes too.
    const g = try fwf(a, "a b\r\r\n", .{});
    try testing.expectEqualStrings("a", g.columns[0].name);
    try testing.expectEqualStrings("b", g.columns[1].name);
    // limits: strictly more than the cap is refused.
    const w2: df.FwfSpec = .{ .widths = &.{ 1, 1 } };
    _ = try fwf(a, "ab\n", .{ .spec = w2, .csv = .{ .max_columns = 2 } });
    try testing.expectError(error.TooManyColumns, fwf(a, "ab\n", .{ .spec = w2, .csv = .{ .max_columns = 1 } }));
    _ = try fwf(a, "a b\n", .{ .csv = .{ .max_columns = 2 } });
    try testing.expectError(error.TooManyColumns, fwf(a, "a b\n", .{ .csv = .{ .max_columns = 1 } }));
    _ = try fwf(a, "ab\n", .{ .spec = .{ .colspecs = &.{ .{ .start = 0, .end = 1 }, .{ .start = 1, .end = 2 } } }, .csv = .{ .max_columns = 2 } });
    try testing.expectError(error.TooManyColumns, fwf(a, "ab\n", .{ .spec = .{ .colspecs = &.{ .{ .start = 0, .end = 1 }, .{ .start = 1, .end = 2 } } }, .csv = .{ .max_columns = 1 } }));
    _ = try fwf(a, "ab\n", .{ .spec = w2, .csv = .{ .max_bytes = 3 } });
    try testing.expectError(error.InputTooLarge, fwf(a, "ab\n", .{ .spec = w2, .csv = .{ .max_bytes = 2 } }));
    _ = try fwf(a, "ab\n", .{ .spec = w2, .csv = .{ .max_record_bytes = 2 } });
    try testing.expectError(error.RecordTooLarge, fwf(a, "ab\n", .{ .spec = w2, .csv = .{ .max_record_bytes = 1 } }));
    try testing.expectError(error.RecordTooLarge, fwf(a, "ab\n", .{ .csv = .{ .max_record_bytes = 1 } }));
    _ = try fwf(a, "ab\n", .{ .csv = .{ .max_record_bytes = 2 } });
    _ = try fwf(a, "ab\n", .{ .spec = .{ .widths = &.{2} }, .csv = .{ .max_cell_bytes = 2 } });
    try testing.expectError(error.CellTooLarge, fwf(a, "ab\n", .{ .spec = .{ .widths = &.{2} }, .csv = .{ .max_cell_bytes = 1 } }));
    // three lines are a header and two rows: max_rows 2 reads, 1 is TooManyRows.
    const w1: df.FwfSpec = .{ .widths = &.{1} };
    _ = try fwf(a, "a\nb\nc\n", .{ .spec = w1, .csv = .{ .max_rows = 2 } });
    try testing.expectError(error.TooManyRows, fwf(a, "a\nb\nc\n", .{ .spec = w1, .csv = .{ .max_rows = 1 } }));
    // a delimiter byte of 0x80 or more is refused, 0x7f is fine.
    try testing.expectError(error.BadOptions, fwf(a, "a\n", .{ .spec = w1, .delimiter = "\x80" }));
    _ = try fwf(a, "a\n", .{ .spec = w1, .delimiter = "\x7f" });
}

test "mutation 2026-11-28: the ndjson chunk reader drops the used part of its window before it grows" {
    const Slow = @import("s2w9_test.zig").Slow;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var slow: Slow = undefined;
    slow.init("{\"a\":1}\n{\"a\":2}\n{\"a\":3}\n", 1);
    // every line is 8 bytes with its newline; the cap is on a line, not on the stream.
    var rd = df.NdjsonChunkReader.init(testing.allocator, &slow.interface, .{ .max_bytes = 9 });
    defer rd.deinit();
    for ([_]i64{ 1, 2, 3 }) |want| {
        const f = (try rd.next(a, 1)).?;
        try testing.expectEqual(want, cell(f, 0, 0).int);
    }
    try testing.expect((try rd.next(a, 1)) == null);
}

// ── frame: conform, copyValue's depth, encodeCategorical of nothing, big blocks; core: NaN beside a null ──────

fn valueChain(a: std.mem.Allocator, levels: usize, record: bool) !Value {
    // `levels` nested one-element lists (or one-field records); the innermost holds one int.
    var cur: ColumnData = .{ .int = .{ .values = try a.dupe(i64, &.{1}) } };
    for (0..levels) |_| {
        if (record) {
            const sc = try a.create(fm.StructColumn);
            sc.* = .{ .names = try a.dupe([]const u8, &.{"x"}), .children = try a.dupe(ColumnData, &.{cur}), .len = 1 };
            cur = .{ .@"struct" = sc };
        } else {
            const items = try a.create(ColumnData);
            items.* = cur;
            cur = .{ .list = .{ .offsets = try a.dupe(u32, &.{ 0, 1 }), .items = items } };
        }
    }
    return cur.get(0);
}

test "mutation 2026-11-28: conform of a time column and an array column, copyValue's nesting cap, encodeCategorical of no cells" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // a Time column holds only times of the day: -1 and a day are no time, 5 is.
    const ints: ColumnData = .{ .int = .{ .values = try a.dupe(i64, &.{ -1, 5, 86_400_000_000 }) } };
    const tc = try fm.conform(a, ints, .time, 3);
    try testing.expect(tc.get(0) == .null);
    try testing.expectEqual(@as(i64, 5), tc.get(1).int);
    try testing.expect(tc.get(2) == .null);
    // an Array(2) column holds only lists of 2: a row of 3 is null.
    const lf = @import("listfn.zig");
    const cells = [_]Value{ try lf.makeList(a, &.{ int(1), int(2) }), try lf.makeList(a, &.{ int(1), int(2), int(3) }) };
    const lists = try fm.columnFromCells(a, &cells);
    const el = try a.dupe(Column, &.{.{ .name = "", .type = .int }});
    const ac = try fm.conformArray(a, lists, .{ .name = "v", .type = .array, .inner = el, .array_width = 2 }, 2);
    try testing.expect(ac.get(0) == .list);
    try testing.expect(ac.get(1) == .null);
    // copyValue keeps max_nesting_depth levels of a list or a record, the rest reads null.
    for ([_]bool{ false, true }) |record| {
        const v = try valueChain(a, vm.max_nesting_depth + 6, record);
        var copy = try fm.copyValue(a, v, 0);
        var n: usize = 0;
        while (true) {
            switch (copy) {
                .list => |l| copy = l.get(0),
                .record => |r| copy = r.get(0),
                else => break,
            }
            n += 1;
        }
        try testing.expectEqual(@as(usize, vm.max_nesting_depth), n);
    }
    // encoding a column with no cell (no storage) gives back no storage.
    const none = try fm.encodeCategorical(a, .nulls, 3);
    try testing.expect(none == .nulls);
    // the 2 MiB block allocator hands out blocks aligned to 2 MiB from 2 MiB up.
    var held: [8][]u8 = undefined;
    for (&held) |*h| {
        h.* = try df.big_block_allocator.alloc(u8, 2 * 1024 * 1024);
        try testing.expectEqual(@as(usize, 0), @intFromPtr(h.ptr) % (2 * 1024 * 1024));
    }
    for (held) |h| df.big_block_allocator.free(h);
}

test "mutation 2026-11-28: filter over a column with a NaN and a null; columnBytes of a deep column; transpose keeps cells of a declared float column" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cols = [_]Column{ .{ .name = "x", .type = .float }, .{ .name = "id", .type = .int } };
    const nan = std.math.nan(f64);
    const f = try frameOf(a, &cols, &.{ &.{ flt(1), int(0) }, &.{ flt(2), int(1) }, &.{ flt(3), int(2) }, &.{ flt(nan), int(3) }, &.{ .null, int(4) } });
    // ne holds for no null cell; a NaN is the greatest value, equal to itself (polars total order, SPEC § Reference roles); this
    // column takes the general path (it has a null). Against 2: eq {1}, ne {0,2,3}, lt {0}, le {0,1}, gt {2,3}, ge {1,2,3}.
    try expectKept(a, f, flt(2), .{ &.{1}, &.{ 0, 2, 3 }, &.{0}, &.{ 0, 1 }, &.{ 2, 3 }, &.{ 1, 2, 3 } });
    // Against NaN: eq {3}, ne {0,1,2}, lt {0,1,2}, le {0,1,2,3}, gt {}, ge {3}.
    try expectKept(a, f, flt(nan), .{ &.{3}, &.{ 0, 1, 2 }, &.{ 0, 1, 2 }, &.{ 0, 1, 2, 3 }, &.{}, &.{3} });
    // 64 nested list levels count 8 bytes each (2 offsets of 4), the 65th is not looked at.
    const top = try nestedLists(a, vm.max_nesting_depth + 6);
    const tf: Frame = .{ .columns = &.{.{ .name = "l", .type = .list }}, .data = &.{top}, .len = 1 };
    try testing.expectEqual(@as(usize, vm.max_nesting_depth) * 8, df.columnBytes(tf, 0));
    // declared float columns that store ints keep their cells under a transpose of one type.
    const ic: ColumnData = .{ .int = .{ .values = try a.dupe(i64, &.{5}) } };
    const jc: ColumnData = .{ .int = .{ .values = try a.dupe(i64, &.{6}) } };
    const xf: Frame = .{ .columns = &.{ .{ .name = "a", .type = .float }, .{ .name = "b", .type = .float } }, .data = &.{ ic, jc }, .len = 1 };
    const t = try df.transpose(a, xf, .{});
    try testing.expect(cell(t, 0, 0) == .int);
    try testing.expectEqual(@as(i64, 6), cell(t, 0, 1).int);
}

test "mutation 2026-11-28: chunk reader ignore_errors with empty_string_is_null off uses the first non-empty marker" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = (try chunkRead(a, "a\nx\n", .{
        .types = &.{.{ .name = "a", .type = .int }},
        .null_values = &.{ "", "NA" },
        .empty_string_is_null = false,
    }, .{ .ignore_errors = true }, 5)).?;
    try testing.expectEqual(@as(usize, 1), f.len);
    try testing.expect(cell(f, 0, 0) == .null);
}

fn structChain(a: std.mem.Allocator, levels: usize) !ColumnData {
    var cur: ColumnData = .{ .int = .{ .values = try a.dupe(i64, &.{1}) } };
    for (0..levels) |_| {
        const sc = try a.create(fm.StructColumn);
        sc.* = .{ .names = try a.dupe([]const u8, &.{"x"}), .children = try a.dupe(ColumnData, &.{cur}), .len = 1 };
        cur = .{ .@"struct" = sc };
    }
    return cur;
}

test "mutation 2026-11-28: take of nested structs stops at max_nesting_depth; a left join with no match nulls the struct; values and split orients refuse rows past max_rows" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const top = try structChain(a, vm.max_nesting_depth + 6);
    const f: Frame = .{ .columns = &.{.{ .name = "s", .type = .@"struct" }}, .data = &.{top}, .len = 1 };
    const t = try df.take(a, f, &.{ 0, 0 });
    var d: ColumnData = t.columnAt(0);
    var depth: usize = 0;
    while (depth < vm.max_nesting_depth) : (depth += 1) {
        try testing.expect(d == .@"struct");
        d = d.@"struct".children[0];
    }
    try testing.expect(d == .nulls);
    // a left join where no row matches: every struct cell of the right side is null.
    const lf = try frameOf(a, &.{.{ .name = "k", .type = .int }}, &.{ &.{int(2)}, &.{int(3)} });
    const sc = try a.create(fm.StructColumn);
    sc.* = .{
        .names = try a.dupe([]const u8, &.{"x"}),
        .children = try a.dupe(ColumnData, &.{.{ .int = .{ .values = try a.dupe(i64, &.{10}) } }}),
        .len = 1,
    };
    const rf: Frame = .{
        .columns = &.{ .{ .name = "k", .type = .int }, .{ .name = "s", .type = .@"struct" } },
        .data = &.{ .{ .int = .{ .values = try a.dupe(i64, &.{1}) } }, .{ .@"struct" = sc } },
        .len = 1,
    };
    const j = try df.join(a, lf, rf, .{ .on = "k", .how = .left });
    try testing.expectEqual(@as(usize, 2), j.len);
    try testing.expect(cell(j, 1, 0) == .null);
    try testing.expect(cell(j, 1, 1) == .null);
    // values and split orients: 2 rows read with max_rows 2, 1 is TooManyRows.
    var o: df.JsonReadOptions = .{ .orient = .values };
    o.max_rows = 2;
    _ = try df.readJson(a, "[[1],[2]]", o);
    o.max_rows = 1;
    try testing.expectError(error.TooManyRows, df.readJson(a, "[[1],[2]]", o));
    var o2: df.JsonReadOptions = .{ .orient = .split };
    o2.max_rows = 2;
    _ = try df.readJson(a, "{\"columns\":[\"a\"],\"data\":[[1],[2]]}", o2);
    o2.max_rows = 1;
    try testing.expectError(error.TooManyRows, df.readJson(a, "{\"columns\":[\"a\"],\"data\":[[1],[2]]}", o2));
}

// ── H2b (2026-11-28): the survivors of the first run, triaged ────────────────────────────────────

test "mutation 2026-11-28: json max_columns is exact for the columns orient and the split header; n_rows skips later cells (h2b 10617 10640 10653)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // columns orient: three keys read with max_columns 3, four-th... two is TooManyColumns.
    const cols3 = "{\"a\":[1],\"b\":[2],\"c\":[3]}";
    var o: df.JsonReadOptions = .{ .orient = .columns };
    o.max_columns = 3;
    _ = try jsonOk(a, cols3, o);
    o.max_columns = 2;
    try testing.expectError(error.TooManyColumns, df.readJson(a, cols3, o));
    // split: the `columns` array alone (no data row to hit another check) is capped exactly.
    const sp3 = "{\"columns\":[\"a\",\"b\",\"c\"],\"data\":[]}";
    o = .{ .orient = .split };
    o.max_columns = 2;
    try testing.expectError(error.TooManyColumns, df.readJson(a, sp3, o));
    const sp3row = "{\"columns\":[\"a\",\"b\",\"c\"],\"data\":[[1,2,3]]}";
    o.max_columns = 3;
    _ = try jsonOk(a, sp3row, o);
    // n_rows 2 over a column of three cells: the third cell is skipped, not typed ("x" would make it text).
    o = .{ .orient = .columns, .n_rows = 2 };
    const r = try jsonOk(a, "{\"a\":[1,2,\"x\"]}", o);
    try testing.expectEqual(@as(usize, 2), r.len);
    try testing.expectEqual(df.ColumnType.int, r.columns[0].type);
}

fn intCol(a: std.mem.Allocator, n: usize, comptime mod: usize) !ColumnData {
    const xs = try a.alloc(i64, n);
    for (xs, 0..) |*x, i| x.* = @intCast(if (mod == 0) i else i % mod);
    return .{ .int = .{ .values = xs } };
}

test "mutation 2026-11-28: pivot margins count their own row and column against the cell cap (h2b 10302 10303)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // 1984 distinct row keys x 2112 distinct column keys = 4 190 208 cells, under max_pivot_cells
    // (4 194 304); with margins the grid is 1985 x 2113 = 4 194 305, one over: TooLarge.
    const n = 2112;
    const f: Frame = .{
        .columns = &.{ .{ .name = "r", .type = .int }, .{ .name = "c", .type = .int }, .{ .name = "v", .type = .int } },
        .data = &.{ try intCol(a, n, 1984), try intCol(a, n, 0), try intCol(a, n, 0) },
        .len = n,
    };
    try testing.expectError(error.TooLarge, df.pivot(a, f, .{ .row_key = "r", .col_key = "c", .value_col = "v", .margins = true }));
}

test "mutation 2026-11-28: any and all read a non-empty text as true, an empty one as false (h2b 11347)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameOf(a, &.{ .{ .name = "k", .type = .int }, .{ .name = "t", .type = .text } }, &.{
        &.{ int(1), txt("") }, &.{ int(1), txt("") }, &.{ int(2), txt("a") }, &.{ int(2), txt("") },
    });
    const r = try df.aggregate(a, f, .{
        .group_by = &.{"k"},
        .aggs = &.{ .{ .src = "t", .out = "any_t", .func = .any }, .{ .src = "t", .out = "all_t", .func = .all } },
        .sort_groups = true,
    });
    try testing.expectEqual(@as(usize, 2), r.len);
    // group 1: two empty strings: any false, all false (python bool("") is False).
    try testing.expect(!cell(r, 1, 0).bool);
    try testing.expect(!cell(r, 2, 0).bool);
    // group 2: "a" and "": any true, all false.
    try testing.expect(cell(r, 1, 1).bool);
    try testing.expect(!cell(r, 2, 1).bool);
}

test "mutation 2026-11-28: the mean of a time-of-day column is a time of day again (h2b 10119)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameOf(a, &.{ .{ .name = "k", .type = .int }, .{ .name = "t", .type = .time } }, &.{
        &.{ int(1), int(0) }, &.{ int(1), int(2000) },
    });
    const r = try df.aggregate(a, f, .{ .group_by = &.{"k"}, .aggs = &.{.{ .src = "t", .out = "m", .func = .mean }} });
    try testing.expectEqual(df.ColumnType.time, r.columns[1].type);
    try testing.expectEqual(@as(f64, 1000), cell(r, 1, 0).asFloat().?);
}

test "mutation 2026-11-28: a struct key with no field groups its rows together (h2b 10067)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sc = try a.create(fm.StructColumn);
    sc.* = .{ .names = &.{}, .children = &.{}, .len = 2 };
    const f: Frame = .{
        .columns = &.{ .{ .name = "s", .type = .@"struct" }, .{ .name = "v", .type = .int } },
        .data = &.{ .{ .@"struct" = sc }, .{ .int = .{ .values = try a.dupe(i64, &.{ 1, 2 }) } } },
        .len = 2,
    };
    const r = try df.aggregate(a, f, .{ .group_by = &.{"s"}, .aggs = &.{.{ .src = "v", .out = "n", .func = .count }} });
    try testing.expectEqual(@as(usize, 1), r.len);
    try testing.expectEqual(@as(i64, 2), cell(r, 1, 0).int);
}

test "mutation 2026-11-28: Float32 over Int16 stays Float32 (h2b 10700)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameOf(a, &.{.{ .name = "x", .type = .float32 }}, &.{&.{flt(1.5)}});
    const g = try frameOf(a, &.{.{ .name = "x", .type = .int16 }}, &.{&.{int(2)}});
    const r = try df.arith(a, f, g, .div, .{});
    // polars: Float32 / Int16 is Float32 (an integer of 16 bits or less does not widen it).
    try testing.expectEqual(df.ColumnType.float32, r.columns[0].type);
    try testing.expectEqual(@as(f64, 0.75), cell(r, 0, 0).float);
}

test "mutation 2026-11-28: a quadratic interpolation fills a null gap from the three present points (h2b 10744)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameOf(a, &.{.{ .name = "y", .type = .float }}, &.{ &.{flt(1)}, &.{.null}, &.{flt(3)}, &.{flt(10)} });
    const r = try df.interpolate(a, f, .{ .col = "y", .method = .quadratic });
    // The parabola through (0,1), (2,3), (3,10): Lagrange at x = 1 is 1/3 + 3 - 10/3 = 0.
    try testing.expectApproxEqAbs(@as(f64, 0), cell(r, 0, 1).asFloat().?, 1e-9);
}

test "mutation 2026-11-28: a zoned calendar group's aggregate over another timestamp column keeps its instants (h2b 10802)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const t0: i64 = 1577836800 * 1_000_000; // 2020-01-01T00:00:00Z
    const uv0: i64 = t0 + 1800 * 1_000_000;
    const f = try frameOf(a, &.{ .{ .name = "t", .type = .timestamp, .time_zone = "Europe/Prague" }, .{ .name = "u", .type = .timestamp, .time_zone = "Europe/Prague" } }, &.{&.{ int(t0), int(uv0) }});
    // a calendar day (not an elapsed step) with label .right takes the general zoned path.
    const r = try df.groupByDynamic(a, f, .{ .index = "t", .every = "1d", .label = .right, .aggs = &.{.{ .src = "u", .out = "um", .func = .max }} });
    try testing.expectEqual(@as(usize, 1), r.len);
    // the aggregate is the instant of u, not u read as a Prague wall clock.
    try testing.expectEqual(uv0, cell(r, 1, 0).int);
}

test "mutation 2026-11-28: conformArray nulls a list row of another width than the declared one (h2b 11113 11130)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const items = try a.create(ColumnData);
    items.* = .{ .int = .{ .values = try a.dupe(i64, &.{ 1, 2, 3, 4, 5, 6 }) } };
    // two rows, both of three elements under a declared width of two: both null.
    const lcol: ColumnData = .{ .list = .{ .offsets = try a.dupe(u32, &.{ 0, 3, 6 }), .items = items } };
    const c: Column = .{ .name = "a", .type = .array, .array_width = 2 };
    const out = try fm.conformArray(a, lcol, c, 2);
    try testing.expect(out.get(0) == .null);
    try testing.expect(out.get(1) == .null);
    // encodeDeclared of a frame whose only declared column is an array applies the same rule.
    const f: Frame = .{ .columns = &.{c}, .data = &.{lcol}, .len = 2 };
    const e = try fm.encodeDeclared(a, f);
    try testing.expect(e.columnAt(0).get(0) == .null);
    // a row of the declared width is kept.
    const ok_items = try a.create(ColumnData);
    ok_items.* = .{ .int = .{ .values = try a.dupe(i64, &.{ 4, 5 }) } };
    const ok_col: ColumnData = .{ .list = .{ .offsets = try a.dupe(u32, &.{ 0, 2 }), .items = ok_items } };
    const kept = try fm.conformArray(a, ok_col, c, 1);
    try testing.expectEqual(@as(usize, 2), kept.get(0).list.len());
}

test "mutation 2026-11-28: a pandas duration with days then a clock reads the whole clock (h2b 11313)" {
    // "1 day 10:20:30" = 1 day + 10 h + 20 min + 30 s.
    const want: i64 = (86400 + 10 * 3600 + 20 * 60 + 30) * df.timestamp_units_per_second;
    try testing.expectEqual(want, df.parseDurationCell("1 day 10:20:30").?);
}

test "mutation 2026-11-28: a NaN equals no number, readFwf keeps a CR inside a cell in its cell (h2b 11189 11926)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const nan: Value = .{ .float = std.math.nan(f64) };
    try testing.expect(!nan.eql(.{ .int = 1 }));
    try testing.expect(!nan.eql(nan));
    // the header cell "ab\rcd" is one column name.
    const f = try fwf(a, "ab\rcd\n", .{ .spec = .{ .widths = &.{5} } });
    try testing.expectEqual(@as(usize, 1), f.columns.len);
    try testing.expectEqualStrings("ab\rcd", f.columns[0].name);
}

test "mutation 2026-11-28: epoch-origin bins: weeks start on Monday, a multiple of seven days counts from the epoch, a weekday start wins over origin start (h2b 10785 10786 10814)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const us: i64 = 1_000_000;
    // label .right: the window's upper bound, so the window start is read off the label.
    // (1) 2020-01-01 (Wed), every 1w: the window is Monday 2019-12-30 .. Monday 2020-01-06.
    const f1 = try frameOf(a, &.{.{ .name = "t", .type = .timestamp }}, &.{&.{int(1577836800 * us)}});
    const r1 = try df.groupByDynamic(a, f1, .{ .index = "t", .every = "1w", .label = .right, .aggs = &.{.{ .src = "t", .out = "n", .func = .count }} });
    try testing.expectEqual(@as(i64, 1578268800 * us), cell(r1, 0, 0).int);
    // (2) day 15 since the epoch, every 14d: windows [0,14d), [14d,28d) from 1970-01-01: label 28 d.
    const f2 = try frameOf(a, &.{.{ .name = "t", .type = .timestamp }}, &.{&.{int(15 * 86400 * us)}});
    const r2 = try df.groupByDynamic(a, f2, .{ .index = "t", .every = "14d", .label = .right, .aggs = &.{.{ .src = "t", .out = "n", .func = .count }} });
    try testing.expectEqual(@as(i64, 28 * 86400 * us), cell(r2, 0, 0).int);
    // (3) a Monday start_by beats origin .start: Wed 2020-01-01, 7d windows from Monday 2019-12-30.
    const r3 = try df.groupByDynamic(a, f1, .{ .index = "t", .every = "7d", .label = .right, .start_by = .monday, .origin = .start, .aggs = &.{.{ .src = "t", .out = "n", .func = .count }} });
    try testing.expectEqual(@as(i64, 1578268800 * us), cell(r3, 0, 0).int);
}

test "mutation 2026-11-28: a zero step is refused; end-labelled rules ignore closed (h2b 10859 10817)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const us: i64 = 1_000_000;
    const f = try frameOf(a, &.{.{ .name = "t", .type = .timestamp }}, &.{ &.{int(1580428800 * us)}, &.{int(1580515200 * us)} }); // 2020-01-31, 2020-02-01
    const aggs = [_]df.AggCol{.{ .src = "t", .out = "n", .func = .count }};
    try testing.expectError(error.BadArgument, df.groupByDynamic(a, f, .{ .index = "t", .every = "0s", .aggs = &aggs }));
    // `ME` fixes its bins (left closed, labelled by the last day): a caller's `closed` changes nothing.
    const dflt = try df.groupByDynamic(a, f, .{ .index = "t", .rule = "ME", .aggs = &aggs });
    const right = try df.groupByDynamic(a, f, .{ .index = "t", .rule = "ME", .closed = .right, .aggs = &aggs });
    try testing.expect(df.equals(dflt, right));
}

test "mutation 2026-11-28: arithmetic on a zoned timestamp column drops the zone of the number it makes (h2b 10723)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try frameOf(a, &.{.{ .name = "t", .type = .timestamp, .time_zone = "UTC" }}, &.{&.{int(5)}});
    const r = try df.arithScalar(a, f, .add, int(1), .{ .cols = &.{"t"} });
    try testing.expect(r.columns[0].type != .timestamp);
    try testing.expect(r.columns[0].time_zone == null);
}

test "mutation 2026-11-28: zoned weekly windows are calendar weeks across a DST change; a weekday start aligns an hourly zoned grid (h2b 10805 10809 10814)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const us: i64 = 1_000_000;
    // 2020-03-29T21:30:00Z = 23:30 CEST, in the week Monday 2020-03-23 00:00 CET .. Monday 2020-03-30 00:00 CEST
    // (167 elapsed hours: Europe/Prague changes to summer time on 2020-03-29).
    const z: df.Column = .{ .name = "t", .type = .timestamp, .time_zone = "Europe/Prague" };
    const f = try frameOf(a, &.{z}, &.{&.{int(1585517400 * us)}});
    const aggs = [_]df.AggCol{.{ .src = "t", .out = "n", .func = .count }};
    // the window ends on Monday 2020-03-30 00:00 CEST = 2020-03-29T22:00:00Z.
    const w = try df.groupByDynamic(a, f, .{ .index = "t", .every = "1w", .label = .right, .aggs = &aggs });
    try testing.expectEqual(@as(i64, 1585519200 * us), cell(w, 0, 0).int);
    // `period` of a week over hourly steps is not an elapsed grid either (calendar period).
    const p = try df.groupByDynamic(a, f, .{ .index = "t", .every = "1d", .period = "1w", .label = .left, .aggs = &aggs });
    try testing.expectEqual(@as(usize, 1), p.len);
    // start_by monday on an hourly zoned grid: the grid is aligned to Monday 00:00 wall, so the hour
    // holding 23:30 CEST is [23:00, 00:00) and its upper bound 2020-03-30 00:00 CEST.
    const h = try df.groupByDynamic(a, f, .{ .index = "t", .every = "1h", .start_by = .monday, .origin = .start, .label = .right, .aggs = &aggs });
    try testing.expectEqual(@as(i64, 1585519200 * us), cell(h, 0, 0).int);
}

test "mutation 2026-11-28: a null index cell in a dynamic group (h2b 10844)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const us: i64 = 1_000_000;
    const f = try frameOf(a, &.{.{ .name = "t", .type = .timestamp }}, &.{ &.{.null}, &.{int(3600 * us)} });
    const aggs = [_]df.AggCol{.{ .src = "t", .out = "n", .func = .count }};
    const plain = try df.groupByDynamic(a, f, .{ .index = "t", .every = "1h", .aggs = &aggs });
    try testing.expect(plain.len >= 1);
    const bounds = try df.groupByDynamic(a, f, .{ .index = "t", .every = "1h", .include_boundaries = true, .aggs = &aggs });
    try testing.expectEqual(plain.len, bounds.len);
    try testing.expectEqual(@as(usize, 4), bounds.columns.len);
}

test "mutation 2026-11-28: a missing cell satisfies only is_null; a ragged row is truncated to the width; a layout with only an hour carries a time (h2b 11416 10359 10419 10420 10441)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // filter ne 5 over [null, 3]: the null cell is missing and is not "not equal to 5" (a missing cell satisfies only is_null). A
    // NaN is a value now and is not equal to 5 (polars, SPEC § Reference roles): [NaN, 3] keeps both rows.
    const f = try frameOf(a, &.{.{ .name = "x", .type = .float }}, &.{ &.{.null}, &.{flt(3)} });
    const kept = try df.filter(a, f, .{ .where = &.{.{ .col = "x", .op = .ne, .value = flt(5) }} });
    try testing.expectEqual(@as(usize, 1), kept.len);
    try testing.expectEqual(@as(f64, 3), cell(kept, 0, 0).float);
    const fnan = try frameOf(a, &.{.{ .name = "x", .type = .float }}, &.{ &.{flt(std.math.nan(f64))}, &.{flt(3)} });
    try testing.expectEqual(@as(usize, 2), (try df.filter(a, fnan, .{ .where = &.{.{ .col = "x", .op = .ne, .value = flt(5) }} })).len);
    // the same through the cell path (a boxed column).
    const cells = try a.dupe(Value, &.{ .null, flt(3) });
    const bf: Frame = .{ .columns = &.{.{ .name = "x", .type = .float }}, .data = &.{.{ .boxed = cells }}, .len = 2 };
    const bkept = try df.filter(a, bf, .{ .where = &.{.{ .col = "x", .op = .ne, .value = flt(5) }} });
    try testing.expectEqual(@as(usize, 1), bkept.len);
    // truncate_ragged: "1,2,3" under a two-column header reads as 1,2.
    const r = try df.readCsv(a, "a,b\n1,2,3\n4,5\n", .{ .truncate_ragged = true });
    try testing.expectEqual(@as(usize, 2), r.columns.len);
    try testing.expectEqual(@as(usize, 2), r.len);
    try testing.expectEqual(@as(i64, 2), cell(r, 1, 0).int);
    try testing.expectEqual(@as(i64, 4), cell(r, 0, 1).int);
    // a layout whose only time directive is %H reads timestamps, one without any reads dates.
    const t = try df.readCsv(a, "d\n2020-01-02 13\n", .{ .parse_dates = true, .date_format = "%Y-%m-%d %H" });
    try testing.expectEqual(df.ColumnType.timestamp, t.columns[0].type);
    const d = try df.readCsv(a, "d\n2020-01-02\n", .{ .parse_dates = true, .date_format = "%Y-%m-%d" });
    try testing.expectEqual(df.ColumnType.date, d.columns[0].type);
}

const keys_mod = @import("keys.zig");

test "mutation 2026-11-28: no key column is one group; bool keys sort false before true; a mix of array and number columns is no list; chunk limits (h2b 10933 10880 11521 11580 11572)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // factorizeMany with no key column: every row has the same (empty) key.
    const rows = [_][]const Value{ &.{int(1)}, &.{int(2)}, &.{int(3)} };
    const fz = try keys_mod.factorizeMany(a, &.{}, &rows, &.{}, .as_null);
    try testing.expectEqual(@as(usize, 1), fz.groups());
    // group_by a bool column with sort_groups: false before true (pandas sort=True, polars maintain_order aside).
    const bf = try frameOf(a, &.{ .{ .name = "k", .type = .bool }, .{ .name = "v", .type = .int } }, &.{
        &.{ .{ .bool = true }, int(1) }, &.{ .{ .bool = false }, int(2) }, &.{ .{ .bool = true }, int(3) },
    });
    const g = try df.aggregate(a, bf, .{ .group_by = &.{"k"}, .aggs = &.{.{ .src = "v", .out = "s", .func = .sum }}, .sort_groups = true });
    try testing.expectEqual(@as(usize, 2), g.len);
    try testing.expect(!cell(g, 0, 0).bool);
    try testing.expectEqual(@as(i64, 2), cell(g, 1, 0).int);
    try testing.expect(cell(g, 0, 1).bool);
    try testing.expectEqual(@as(i64, 4), cell(g, 1, 1).int);
    // transpose of an array column and a number column: the mix is text, not a list.
    const items = try a.create(ColumnData);
    items.* = .{ .int = .{ .values = try a.dupe(i64, &.{ 1, 2 }) } };
    const arr: ColumnData = .{ .list = .{ .offsets = try a.dupe(u32, &.{ 0, 2 }), .items = items } };
    const tf: Frame = .{
        .columns = &.{ .{ .name = "a", .type = .array, .array_width = 2 }, .{ .name = "b", .type = .int } },
        .data = &.{ arr, .{ .int = .{ .values = try a.dupe(i64, &.{7}) } } },
        .len = 1,
    };
    const tr = try df.transpose(a, tf, .{});
    try testing.expect(tr.columns[0].type != .list);
    // chunk reader: max_rows is "more than N rows": N rows read, N - 1 is TooManyRows.
    _ = try chunkRead(a, "a\n1\n2\n", .{ .max_rows = 2 }, .{}, 5);
    try testing.expectError(error.TooManyRows, chunkRead(a, "a\n1\n2\n", .{ .max_rows = 1 }, .{}, 5));
    // a cell that fails its type is nulled and the record rewritten quoted: a backslash-escaped quote survives.
    const o: df.CsvReadOptions = .{ .types = &.{.{ .name = "b", .type = .int }}, .escape_char = '\\', .double_quote = false, .null_values = &.{"NA"} };
    const cf = (try chunkRead(a, "a,b\n\"x\\\"y\",zzz\n", o, .{ .ignore_errors = true }, 5)).?;
    try testing.expectEqual(@as(usize, 1), cf.len);
    try testing.expectEqualStrings("x\"y", cell(cf, 0, 0).text);
    try testing.expect(cell(cf, 1, 0) == .null);
}

test "mutation 2026-11-28: unpivot of an array column beside a text one is a list column (h2b 10141)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const items = try a.create(ColumnData);
    items.* = .{ .int = .{ .values = &.{} } };
    const arr: ColumnData = .{ .list = .{ .offsets = try a.dupe(u32, &.{ 0, 0 }), .items = items } };
    const f: Frame = .{
        .columns = &.{ .{ .name = "a", .type = .array, .array_width = 0 }, .{ .name = "b", .type = .text } },
        .data = &.{ arr, try fm.columnFromCells(a, &.{txt("x")}) },
        .len = 1,
    };
    const r = try df.unpivot(a, f, .{ .id_cols = &.{} });
    try testing.expectEqual(@as(usize, 2), r.len);
    // an array of width 0 and a text are not "one width": the value column is a list.
    try testing.expectEqual(df.ColumnType.list, r.columns[1].type);
}
