// SPDX-License-Identifier: MIT
//! A time zone carried by a column (dataframe S2 wave W7): the verbs that make and change it
//! (`convert_time_zone`, `replace_time_zone`, a cast to a zoned type), the readers of it (the
//! `dt` parts, `strftime` with `%z`/`%Z`, `truncate`, `group_by_dynamic`) and the text I/O.
//! The engines' answers for the same operations are replayed in `s2w7_oracle_test.zig`;
//! these are the cases around them that no engine can be asked: the values are worked out by
//! hand (Europe/Prague 2024: clocks forward on 31 March at 01:00Z, back on 27 October at 01:00Z).

const std = @import("std");
const testing = std.testing;
const df = @import("root.zig");
const vm = @import("value.zig");
const st = @import("structure_test.zig");
const Value = df.Value;
const Column = df.Column;
const Frame = df.Frame;
const Expr = df.Expr;

const s_us: i64 = 1_000_000;
const prague = "Europe/Prague";
const X: Expr = .{ .col = "ts" };

fn stamp(text: []const u8) i64 {
    return vm.parseIsoTimestamp(text) orelse unreachable;
}

fn one(a: std.mem.Allocator, zone: ?[]const u8, us: []const i64) !Frame {
    const cells = try a.alloc(Value, us.len);
    for (cells, us) |*c, x| c.* = .{ .int = x };
    const cols = try a.dupe(Column, &.{.{ .name = "ts", .type = .timestamp, .time_zone = zone }});
    const data = try a.alloc(df.ColumnData, 1);
    data[0] = try df.columnFromCells(a, cells);
    return .{ .columns = cols, .data = data, .len = us.len };
}

fn eval(a: std.mem.Allocator, f: Frame, e: Expr) !Frame {
    return df.mutate(a, f, &.{.{ .out = "out", .expr = e }});
}

fn cellOf(g: Frame, ri: usize) Value {
    return g.cell(ri, "out").?;
}

fn expectInt(want: i64, got: Value) !void {
    if (got != .int or got.int != want) {
        std.debug.print("got {any}, want {d}\n", .{ got, want });
        return error.TestUnexpectedResult;
    }
}

fn expectText(want: []const u8, got: Value) !void {
    if (got != .text or !std.mem.eql(u8, got.text, want)) {
        std.debug.print("got {any}, want {s}\n", .{ got, want });
        return error.TestUnexpectedResult;
    }
}

test "dt parts of a zoned column read the zone's wall clock, the epoch parts the instant" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // 2024-03-30T23:30:00Z is 00:30 on Sunday 31 March in Prague; 2024-07-15T12:00:00Z is 14:00 CEST.
    const f = try one(a, prague, &.{ stamp("2024-03-30T23:30:00Z"), stamp("2024-07-15T12:00:00Z") });
    try expectInt(31, cellOf(try eval(a, f, .{ .dt = .{ .x = &X, .part = .day } }), 0));
    try expectInt(0, cellOf(try eval(a, f, .{ .dt = .{ .x = &X, .part = .hour } }), 0));
    try expectInt(7, cellOf(try eval(a, f, .{ .dt = .{ .x = &X, .part = .weekday } }), 0));
    try expectText("2024-03-31", cellOf(try eval(a, f, .{ .dt = .{ .x = &X, .part = .date } }), 0));
    try expectInt(14, cellOf(try eval(a, f, .{ .dt = .{ .x = &X, .part = .hour } }), 1));
    // the epoch is the instant's own
    try expectInt(@divFloor(stamp("2024-07-15T12:00:00Z"), s_us), cellOf(try eval(a, f, .{ .dt = .{ .x = &X, .part = .epoch_seconds } }), 1));
    // a naive column is UTC wall clock, as before
    const n = try one(a, null, &.{stamp("2024-07-15T12:00:00Z")});
    try expectInt(12, cellOf(try eval(a, n, .{ .dt = .{ .x = &X, .part = .hour } }), 0));
    // month_start keeps the time of day and is an instant again, in the zone: 1 July 14:00 CEST = 12:00Z
    const ms = try eval(a, f, .{ .dt = .{ .x = &X, .part = .month_start } });
    try expectInt(stamp("2024-07-01T12:00:00Z"), cellOf(ms, 1));
    // ... and across the change: 31 March 00:30 CET is 1 March 00:30 CET = 29 February 23:30Z
    try expectInt(stamp("2024-02-29T23:30:00Z"), cellOf(ms, 0));
}

test "strftime of a zoned column: %z, %:z and %Z" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try one(a, prague, &.{ stamp("2024-07-15T12:00:00Z"), stamp("2024-01-15T12:00:00Z") });
    const g = try eval(a, f, .{ .strftime = .{ .x = &X, .format = "%Y-%m-%d %H:%M %z %:z %Z" } });
    try expectText("2024-07-15 14:00 +0200 +02:00 CEST", cellOf(g, 0));
    try expectText("2024-01-15 13:00 +0100 +01:00 CET", cellOf(g, 1));
    // a format the translator refuses is refused for a zoned column too
    try testing.expectError(error.BadExpr, eval(a, f, .{ .strftime = .{ .x = &X, .format = "%Q %Z" } }));
    try testing.expectError(error.BadExpr, eval(a, f, .{ .strftime = .{ .x = &X, .format = "%Q" } }));
}

test "truncate cuts on the wall clock: a DST day is 23 hours long" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // 31 March 2024 12:00Z; the day began at 00:00 CET = 30 March 23:00Z and the next one
    // begins at 00:00 CEST = 31 March 22:00Z, 23 hours later.
    const f = try one(a, prague, &.{ stamp("2024-03-31T12:00:00Z"), stamp("2024-03-31T21:59:59Z"), stamp("2024-03-31T22:00:00Z") });
    const g = try eval(a, f, .{ .truncate = .{ .x = &X, .every = "1d" } });
    try expectInt(stamp("2024-03-30T23:00:00Z"), cellOf(g, 0));
    try expectInt(stamp("2024-03-30T23:00:00Z"), cellOf(g, 1));
    try expectInt(stamp("2024-03-31T22:00:00Z"), cellOf(g, 2));
    const c = try eval(a, f, .{ .truncate = .{ .x = &X, .every = "1d", .mode = .ceil } });
    try expectInt(stamp("2024-03-31T22:00:00Z"), cellOf(c, 0));
    try expectInt(stamp("2024-03-31T22:00:00Z"), cellOf(c, 2));
    // the fold hour: 02:30 CET (01:30Z) floors to 02:00 CET (01:00Z), not to 02:00 CEST (00:00Z)
    const fold = try one(a, prague, &.{ stamp("2024-10-27T00:30:00Z"), stamp("2024-10-27T01:30:00Z") });
    const h = try eval(a, fold, .{ .truncate = .{ .x = &X, .every = "1h" } });
    try expectInt(stamp("2024-10-27T00:00:00Z"), cellOf(h, 0));
    try expectInt(stamp("2024-10-27T01:00:00Z"), cellOf(h, 1));
}

test "convert_time_zone changes the tag only; replace_time_zone reads the wall clock again" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const inst = stamp("2024-07-15T12:00:00Z");
    const f = try one(a, prague, &.{ inst, std.math.minInt(i64) });
    const g = try eval(a, f, .{ .convert_time_zone = .{ .x = &X, .zone = "Asia/Tokyo" } });
    try expectInt(inst, cellOf(g, 0));
    try expectInt(std.math.minInt(i64), cellOf(g, 1));
    try testing.expectEqualStrings("Asia/Tokyo", g.columns[g.columnIndex("out").?].time_zone.?);
    // 14:00 CEST read as 14:00 in Tokyo (+9) is 05:00Z
    const r = try eval(a, f, .{ .replace_time_zone = .{ .x = &X, .zone = "Asia/Tokyo" } });
    try expectInt(stamp("2024-07-15T05:00:00Z"), cellOf(r, 0));
    // replace with no zone: the wall clock as a naive column
    const w = try eval(a, f, .{ .replace_time_zone = .{ .x = &X, .zone = null } });
    try expectInt(stamp("2024-07-15T14:00:00Z"), cellOf(w, 0));
    try testing.expect(w.columns[w.columnIndex("out").?].time_zone == null);
    // and a naive column localised in Prague, the fold under each policy
    const naive = try one(a, null, &.{stamp("2024-10-27T02:30:00Z")});
    const early = try eval(a, naive, .{ .replace_time_zone = .{ .x = &X, .zone = prague, .policy = .earlier } });
    const late = try eval(a, naive, .{ .replace_time_zone = .{ .x = &X, .zone = prague, .policy = .later } });
    try expectInt(stamp("2024-10-27T00:30:00Z"), cellOf(early, 0));
    try expectInt(stamp("2024-10-27T01:30:00Z"), cellOf(late, 0));
    // refused: an unknown zone, a non-timestamp operand
    try testing.expectError(error.BadExpr, eval(a, f, .{ .convert_time_zone = .{ .x = &X, .zone = "Europe/Atlantis" } }));
    try testing.expectError(error.BadExpr, eval(a, f, .{ .replace_time_zone = .{ .x = &X, .zone = "Europe/Atlantis" } }));
    const d = try df.cast(a, f, .{ .col = "ts", .to = .duration });
    try testing.expectError(error.BadExpr, eval(a, d, .{ .convert_time_zone = .{ .x = &X, .zone = "UTC" } }));
}

test "the zone follows an expression that keeps an instant an instant" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try one(a, prague, &.{stamp("2024-07-15T12:00:00Z")});
    const g = try eval(a, f, .{ .offset_by = .{ .x = &X, .by = "1h" } });
    try testing.expectEqualStrings(prague, g.columns[g.columnIndex("out").?].time_zone.?);
    try expectInt(stamp("2024-07-15T13:00:00Z"), cellOf(g, 0));
    const t = try eval(a, f, .{ .convert_time_zone = .{ .x = &.{ .offset_by = .{ .x = &X, .by = "1h" } }, .zone = "UTC" } });
    try testing.expectEqualStrings("UTC", t.columns[t.columnIndex("out").?].time_zone.?);
    // an int column cast away from a timestamp loses the zone
    const i = try df.cast(a, f, .{ .col = "ts", .to = .int });
    try testing.expect(i.columns[0].time_zone == null);
    // a zoned cast of an expression
    const z = try eval(a, f, .{ .cast = .{ .x = &X, .to = .timestamp, .zone = "Asia/Tokyo" } });
    try testing.expectEqualStrings("Asia/Tokyo", z.columns[z.columnIndex("out").?].time_zone.?);
    try testing.expectError(error.BadExpr, eval(a, f, .{ .cast = .{ .x = &X, .to = .int, .zone = "UTC" } }));
}

test "before 1970 the zone shows its state at the epoch (tz.zones has no history); -Ddataframe-tz-history shows the real offset" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // 1960-06-15T12:00Z was EDT (07:00... 08:00 local) in New York; the table gives EST, 07:00.
    const f = try one(a, "America/New_York", &.{stamp("1960-06-15T12:00:00Z")});
    // With `-Ddataframe-tz-history=true` the zone has its history: EDT, 08:00.
    const want: i64 = if (@import("knobs.zig").tz_history) 8 else 7;
    try expectInt(want, cellOf(try eval(a, f, .{ .dt = .{ .x = &X, .part = .hour } }), 0));
}

test "groupByDynamic on a zoned index through the general path (rule D) cuts at local midnight" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const start = stamp("2024-03-29T12:00:00Z");
    var us: [96]i64 = undefined;
    for (&us, 0..) |*u, i| u.* = start + @as(i64, @intCast(i)) * 3600 * s_us;
    const f0 = try one(a, prague, &us);
    const vs = try a.alloc(Value, 96);
    for (vs, 0..) |*v, i| v.* = .{ .int = @intCast(i) };
    const cols = try a.dupe(Column, &.{ f0.columns[0], .{ .name = "v", .type = .int } });
    const data = try a.dupe(df.ColumnData, &.{ f0.data[0], try df.columnFromCells(a, vs) });
    const f: Frame = .{ .columns = cols, .data = data, .len = 96 };
    const g = try df.groupByDynamic(a, f, .{ .index = "ts", .rule = "D", .aggs = &.{.{ .src = "v", .out = "n", .func = .count }} });
    const want = [_]i64{ 11, 24, 23, 24, 14 };
    try testing.expectEqual(want.len, g.len);
    for (want, 0..) |n, ri| try expectInt(n, g.cell(ri, "n").?);
    try testing.expectEqualStrings(prague, g.columns[g.columnIndex("ts").?].time_zone.?);
    // the first label is local midnight of 29 March (CET): 28 March 23:00Z
    try expectInt(stamp("2024-03-28T23:00:00Z"), g.cell(0, "ts").?);
    try expectInt(stamp("2024-03-30T23:00:00Z"), g.cell(2, "ts").?);
}

/// `n` points `step_h` hours apart from `first` (an ISO instant, values 0, 1, ...) in Prague,
/// grouped by `spec`; the window starts (as instants of the ISO text list), sums and counts must be as given.
fn expectZonedWindows(first: []const u8, n: usize, step_h: i64, spec: df.DynamicSpec, starts: []const []const u8, sums: []const i64, counts: []const i64) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const us = try a.alloc(i64, n);
    for (us, 0..) |*u, i| u.* = stamp(first) + @as(i64, @intCast(i)) * step_h * 3600 * s_us;
    const f0 = try one(a, prague, us);
    const vs = try a.alloc(Value, n);
    for (vs, 0..) |*v, i| v.* = .{ .int = @intCast(i) };
    const cols = try a.dupe(Column, &.{ f0.columns[0], .{ .name = "v", .type = .int } });
    const data = try a.dupe(df.ColumnData, &.{ f0.data[0], try df.columnFromCells(a, vs) });
    const f: Frame = .{ .columns = cols, .data = data, .len = n };
    var sp = spec;
    sp.index = "ts";
    sp.aggs = &.{ .{ .src = "v", .out = "s", .func = .sum }, .{ .src = "v", .out = "n", .func = .count } };
    const g = try df.groupByDynamic(a, f, sp);
    try testing.expectEqual(sums.len, g.len);
    for (sums, counts, 0..) |sm, c, ri| {
        try expectInt(sm, g.cell(ri, "s").?);
        try expectInt(c, g.cell(ri, "n").?);
    }
    if (starts.len == 0) return;
    // starts: the first, then every `starts[1]` hours (given as "+3h")
    for (starts, 0..) |t, ri| {
        if (t[0] == '+') {
            const h = try std.fmt.parseInt(i64, t[1..], 10);
            const prev = g.cell(ri - 1, "ts").?.int;
            try expectInt(prev + h * 3600 * s_us, g.cell(ri, "ts").?);
        } else try expectInt(stamp(t), g.cell(ri, "ts").?);
    }
    try testing.expectEqualStrings(prague, g.columns[g.columnIndex("ts").?].time_zone.?);
}

test "groupByDynamic of a zoned index with a sub-day every steps by elapsed time from the first point's truncated wall clock (polars)" {
    const sums3 = [_]i64{ 3, 12, 21, 30, 39, 48, 57, 66, 75, 84 };
    const n3 = [_]i64{ 3, 3, 3, 3, 3, 3, 3, 3, 3, 3 };
    const steps3 = [_][]const u8{ "2024-03-30T20:00:00Z", "+3", "+3", "+3", "+3", "+3", "+3", "+3", "+3", "+3" };
    // across the spring change: 21:00 CET, 00:00 CET, 04:00 CEST (three hours elapsed), ...
    try expectZonedWindows("2024-03-30T20:10:00Z", 30, 1, .{ .index = "", .every = "3h", .aggs = &.{} }, &steps3, &sums3, &n3);
    try expectZonedWindows("2024-03-30T20:10:00Z", 30, 1, .{ .index = "", .every = "3h", .closed = .right, .aggs = &.{} }, &steps3, &sums3, &n3);
    // start_by datapoint: the first point itself
    const dp = [_][]const u8{ "2024-03-30T20:10:00Z", "+3", "+3", "+3", "+3", "+3", "+3", "+3", "+3", "+3" };
    try expectZonedWindows("2024-03-30T20:10:00Z", 30, 1, .{ .index = "", .every = "3h", .start_by = .datapoint, .aggs = &.{} }, &dp, &sums3, &n3);
    // an every that does not divide a day: the wall clock of the first point is cut at a multiple from 1970-01-01 (17:00)
    try expectZonedWindows("2024-03-30T20:10:00Z", 30, 1, .{ .index = "", .every = "5h", .aggs = &.{} }, &.{ "2024-03-30T16:00:00Z", "+5", "+5", "+5", "+5", "+5", "+5" }, &.{ 0, 15, 40, 65, 90, 115, 110 }, &.{ 1, 5, 5, 5, 5, 5, 4 });
    // longer than a day, and back across the autumn change
    try expectZonedWindows("2024-03-30T20:10:00Z", 30, 1, .{ .index = "", .every = "36h", .aggs = &.{} }, &.{ "2024-03-29T23:00:00Z", "+36" }, &.{ 105, 330 }, &.{ 15, 15 });
    const sums2 = [_]i64{ 1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57 };
    const n2 = [_]i64{ 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2 };
    try expectZonedWindows("2024-10-26T20:10:00Z", 30, 1, .{ .index = "", .every = "2h", .aggs = &.{} }, &.{ "2024-10-26T20:00:00Z", "+2", "+2", "+2", "+2", "+2", "+2", "+2", "+2", "+2", "+2", "+2", "+2", "+2", "+2" }, &sums2, &n2);
    // a weekday start: Monday 00:00 CET plus multiples of five hours, elapsed (probed with polars 2.1)
    try expectZonedWindows("2024-03-29T20:10:00Z", 30, 2, .{ .index = "", .every = "5h", .start_by = .monday, .aggs = &.{} }, &.{ "2024-03-29T18:00:00Z", "+5" }, &.{ 1, 5, 15, 15, 30, 25, 45, 35, 60, 45, 75, 55, 29 }, &.{ 2, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 1 });
    // offset and a closed that takes the edge
    try expectZonedWindows("2024-03-30T20:10:00Z", 30, 1, .{ .index = "", .every = "3h", .offset = "30m", .aggs = &.{} }, &.{ "2024-03-30T17:30:00Z", "+3" }, &.{ 0, 6, 15, 24, 33, 42, 51, 60, 69, 78, 57 }, &.{ 1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 2 });
}

test "resample (rule) of a zoned index with an hour rule counts elapsed time from local midnight (pandas)" {
    const sums3 = [_]i64{ 3, 12, 21, 30, 39, 48, 57, 66, 75, 84 };
    const n3 = [_]i64{ 3, 3, 3, 3, 3, 3, 3, 3, 3, 3 };
    try expectZonedWindows("2024-03-30T20:10:00Z", 30, 1, .{ .index = "", .rule = "3h", .aggs = &.{} }, &.{ "2024-03-30T20:00:00Z", "+3", "+3", "+3", "+3", "+3", "+3", "+3", "+3", "+3" }, &sums3, &n3);
    try expectZonedWindows("2024-03-30T20:10:00Z", 30, 1, .{ .index = "", .rule = "3h", .origin = .start, .aggs = &.{} }, &.{ "2024-03-30T20:10:00Z", "+3" }, &sums3, &n3);
    // 5h from the local midnight of 30 March: 20:00 CET
    try expectZonedWindows("2024-03-30T20:10:00Z", 30, 1, .{ .index = "", .rule = "5h", .aggs = &.{} }, &.{ "2024-03-30T19:00:00Z", "+5" }, &.{ 6, 30, 55, 80, 105, 130, 29 }, &.{ 4, 5, 5, 5, 5, 5, 1 });
}

test "groupByDynamic on a zoned index: aggregates of the index come back as instants in the zone" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const t = [_]i64{ stamp("2024-01-01T10:00:00Z"), stamp("2024-01-01T15:00:00Z"), stamp("2024-01-02T09:00:00Z") };
    const f0 = try one(a, prague, &t);
    const vs = try a.alloc(Value, 3);
    for (vs, 0..) |*v, i| v.* = .{ .int = @intCast(i + 1) };
    const cols = try a.dupe(Column, &.{ f0.columns[0], .{ .name = "v", .type = .int } });
    const data = try a.dupe(df.ColumnData, &.{ f0.data[0], try df.columnFromCells(a, vs) });
    const f: Frame = .{ .columns = cols, .data = data, .len = 3 };
    const g = try df.groupByDynamic(a, f, .{ .index = "ts", .every = "1d", .include_boundaries = true, .aggs = &.{
        .{ .src = "ts", .out = "ts_min", .func = .min },
        .{ .src = "ts", .out = "ts_max", .func = .max },
        .{ .src = "v", .out = "vs", .func = .sum },
        .{ .src = "ts", .out = "n", .func = .count },
    } });
    try testing.expectEqual(@as(usize, 2), g.len);
    try expectInt(t[0], g.cell(0, "ts_min").?);
    try expectInt(t[1], g.cell(0, "ts_max").?);
    try expectInt(t[2], g.cell(1, "ts_min").?);
    try expectInt(t[2], g.cell(1, "ts_max").?);
    try testing.expectEqual(@as(f64, 3), g.cell(0, "vs").?.asFloat().?);
    for ([_][]const u8{ "ts", "ts_min", "ts_max", "_lower_boundary", "_upper_boundary" }) |name| {
        const c = g.columns[g.columnIndex(name).?];
        try testing.expectEqual(vm.ColumnType.timestamp, c.type);
        try testing.expectEqualStrings(prague, c.time_zone.?);
    }
    const nc = g.columns[g.columnIndex("n").?];
    try testing.expectEqual(vm.ColumnType.int, nc.type);
    try testing.expect(nc.time_zone == null);
    try expectInt(2, g.cell(0, "n").?);
}

test "CSV: a zoned column is written as the wall clock with its offset and reads back" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try one(a, "America/New_York", &.{ stamp("2024-07-15T12:00:00Z"), stamp("2024-01-15T12:00:00Z"), stamp("2024-03-10T07:00:00Z") });
    var aw: std.Io.Writer.Allocating = .init(a);
    try df.writeCsv(a, &aw.writer, f, .{});
    try testing.expectEqualStrings("ts\n2024-07-15 08:00:00-04:00\n2024-01-15 07:00:00-05:00\n2024-03-10 03:00:00-04:00\n", aw.written());
    const g = try df.readCsv(a, aw.written(), .{ .types = &.{.{ .name = "ts", .type = .timestamp, .time_zone = "America/New_York" }} });
    try testing.expectEqualStrings("America/New_York", g.columns[0].time_zone.?);
    for (0..3) |ri| try testing.expect(st.same(f.cell(ri, "ts").?, g.cell(ri, "ts").?));
    // a naive cell is UTC (polars); an offset is applied
    const h = try df.readCsv(a, "ts\n2024-07-15T10:00:00\n2024-07-15T12:00:00+02:00\n", .{ .types = &.{.{ .name = "ts", .type = .timestamp, .time_zone = prague }} });
    try expectInt(stamp("2024-07-15T10:00:00Z"), h.cell(0, "ts").?);
    try expectInt(stamp("2024-07-15T10:00:00Z"), h.cell(1, "ts").?);
    // refused at the boundary
    try testing.expectError(error.BadOptions, df.readCsv(a, "ts\n1\n", .{ .types = &.{.{ .name = "ts", .type = .int, .time_zone = prague }} }));
    try testing.expectError(error.BadOptions, df.readCsv(a, "ts\n2024-07-15T10:00:00Z\n", .{ .types = &.{.{ .name = "ts", .type = .timestamp, .time_zone = "Nowhere/Land" }} }));
    // datetime_format on a zoned column formats the wall clock
    var bw: std.Io.Writer.Allocating = .init(a);
    try df.writeCsv(a, &bw.writer, f, .{ .datetime_format = "%d.%m.%Y %H:%M %z" });
    try testing.expectEqualStrings("ts\n15.07.2024 08:00 -0400\n15.01.2024 07:00 -0500\n10.03.2024 03:00 -0400\n", bw.written());
}

test "JSON: records carry the offset, the Table Schema its tz, both read back" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try one(a, prague, &.{ stamp("2024-07-15T10:00:00Z"), stamp("2024-01-15T11:30:05Z") });
    var aw: std.Io.Writer.Allocating = .init(a);
    try df.writeJson(&aw.writer, f, .records);
    try testing.expectEqualStrings("[{\"ts\":\"2024-07-15T12:00:00+02:00\"},{\"ts\":\"2024-01-15T12:30:05+01:00\"}]", aw.written());
    var tw: std.Io.Writer.Allocating = .init(a);
    try df.writeJson(&tw.writer, f, .table);
    try testing.expect(std.mem.find(u8, tw.written(), "{\"name\":\"ts\",\"type\":\"datetime\",\"tz\":\"Europe/Prague\"}") != null);
    const g = try df.readJson(a, tw.written(), .{ .orient = .table, .parse_dates = true });
    try testing.expectEqualStrings(prague, g.columns[0].time_zone.?);
    for (0..2) |ri| try testing.expect(st.same(f.cell(ri, "ts").?, g.cell(ri, "ts").?));
    // what pandas writes: UTC with Z and the zone in the schema
    const pandas =
        \\{"schema":{"fields":[{"name":"index","type":"integer"},{"name":"ts","type":"datetime","tz":"Europe/Prague"}],"primaryKey":["index"],"pandas_version":"1.4.0"},"data":[{"index":0,"ts":"2024-07-15T10:00:00.000Z"}]}
    ;
    const p = try df.readJson(a, pandas, .{ .orient = .table, .parse_dates = true });
    try testing.expectEqualStrings(prague, p.columns[0].time_zone.?);
    try expectInt(stamp("2024-07-15T10:00:00Z"), p.cell(0, "ts").?);
    const bad =
        \\{"schema":{"fields":[{"name":"index","type":"integer"},{"name":"ts","type":"datetime","tz":"Nowhere/Land"}],"primaryKey":["index"],"pandas_version":"1.4.0"},"data":[{"index":0,"ts":"2024-07-15T10:00:00.000Z"}]}
    ;
    try testing.expectError(error.BadValue, df.readJson(a, bad, .{ .orient = .table, .parse_dates = true }));
    // a declared zone on read
    const r = try df.readJson(a, "[{\"ts\":\"2024-07-15T12:00:00+02:00\"}]", .{ .parse_dates = true, .types = &.{.{ .name = "ts", .type = .timestamp, .time_zone = prague }} });
    try testing.expectEqualStrings(prague, r.columns[0].time_zone.?);
    try expectInt(stamp("2024-07-15T10:00:00Z"), r.cell(0, "ts").?);
}

test "HTML shows the wall clock with its offset" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try one(a, prague, &.{stamp("2024-07-15T12:00:00Z")});
    const html = try df.toHtml(a, f, .{});
    try testing.expect(std.mem.find(u8, html, "<td>2024-07-15 14:00:00+02:00</td>") != null);
}

test "matchToSchema: another zone is another type; cast retags without moving the instant" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try one(a, prague, &.{stamp("2024-07-15T12:00:00Z")});
    const schema: []const Column = &.{.{ .name = "ts", .type = .timestamp, .time_zone = "Asia/Tokyo" }};
    try testing.expectError(error.SchemaMismatch, df.matchToSchema(a, f, schema, .{}));
    const g = try df.matchToSchema(a, f, schema, .{ .cast = true });
    try testing.expectEqualStrings("Asia/Tokyo", g.columns[0].time_zone.?);
    try expectInt(stamp("2024-07-15T12:00:00Z"), g.cell(0, "ts").?);
    const same_zone: []const Column = &.{.{ .name = "ts", .type = .timestamp, .time_zone = prague }};
    _ = try df.matchToSchema(a, f, same_zone, .{});
    const bad: []const Column = &.{.{ .name = "ts", .type = .int, .time_zone = prague }};
    try testing.expectError(error.SchemaMismatch, df.matchToSchema(a, f, bad, .{ .cast = true }));
}

test "is_business_day and business_day_count of a zoned column read the local day (review fix)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // 2024-07-14T22:00:00Z is Sunday in UTC but Monday 07:00 in Tokyo.
    const tokyo = "Asia/Tokyo";
    const f = try one(a, tokyo, &.{stamp("2024-07-14T22:00:00Z")});
    const local = try eval(a, f, .{ .is_business_day = .{ .x = &X } });
    try testing.expect(cellOf(local, 0) == .bool and cellOf(local, 0).bool);
    const part = try eval(a, f, .{ .dt = .{ .x = &X, .part = .is_business_day } });
    try testing.expect(cellOf(part, 0).bool == cellOf(local, 0).bool);
    // A naive column is unchanged: the same instant is a Sunday.
    const naive = try eval(a, try one(a, null, &.{stamp("2024-07-14T22:00:00Z")}), .{ .is_business_day = .{ .x = &X } });
    try testing.expect(!cellOf(naive, 0).bool);
    // Monday 15 (local) up to Saturday 20 (local) is 5 business days; the UTC days (Sun 14 to Fri 19) give 4.
    const zoned: Column = .{ .name = "s", .type = .timestamp, .time_zone = tokyo };
    const two = try st.mk(a, &.{ zoned, .{ .name = "e", .type = .timestamp, .time_zone = tokyo } }, &.{&.{ .{ .int = stamp("2024-07-14T22:00:00Z") }, .{ .int = stamp("2024-07-19T20:00:00Z") } }});
    const n = try eval(a, two, .{ .business_day_count = .{ .start = &.{ .col = "s" }, .end = &.{ .col = "e" } } });
    try expectInt(5, cellOf(n, 0));
}

test "an expression DAG is refused by the compiler before the static helpers walk it (review fix)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try one(a, prague, &.{stamp("2024-07-15T12:00:00Z")});
    // Every level shares its child between both branches: 2^45 paths in 46 nodes.
    const t: Expr = .{ .lit = .{ .bool = true } };
    var nodes: [46]Expr = undefined;
    nodes[0] = X;
    for (nodes[1..], 0..) |*n, i| n.* = .{ .if_else = .{ .cond = &t, .then = &nodes[i], .otherwise = &nodes[i] } };
    try testing.expectError(error.ExprTooLarge, eval(a, f, .{ .dt = .{ .x = &nodes[45], .part = .hour } }));
    try testing.expectError(error.ExprTooLarge, eval(a, f, .{ .replace_time_zone = .{ .x = &nodes[45], .zone = "UTC" } }));
    try testing.expectError(error.ExprTooLarge, eval(a, f, .{ .strftime = .{ .x = &nodes[45], .format = "%Y" } }));
}

test "every zoned lookup of the module follows the build's zone table (a 1960 New York instant)" {
    const knobs = @import("knobs.zig");
    const tz = @import("tz");
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ny = "America/New_York";
    // The table the build is meant to use, looked up without `knobs.tzFind`.
    const table_zone = (if (knobs.tz_history) tz.full.find(ny) else tz.find(ny)).?;
    const i_us = stamp("1960-06-15T12:00:00Z");
    const off: i64 = tz.offsetAt(table_zone, @divFloor(i_us, s_us)).off;
    const hist = knobs.tz_history;
    const f = try one(a, ny, &.{i_us});

    try expectInt(off * s_us, cellOf(try eval(a, f, .{ .tz_offset = .{ .x = &X, .zone = ny } }), 0));
    try expectInt(i_us + off * s_us, cellOf(try eval(a, f, .{ .to_local = .{ .x = &X, .zone = ny } }), 0));
    try expectInt(i_us - off * s_us, cellOf(try eval(a, f, .{ .from_local = .{ .x = &X, .zone = ny } }), 0));
    // the old zone through `to_local`, the new one through `from_local`
    try expectInt(i_us + off * s_us, cellOf(try eval(a, f, .{ .replace_time_zone = .{ .x = &X, .zone = "UTC" } }), 0));
    const to_ny = try one(a, "UTC", &.{i_us});
    try expectInt(i_us - off * s_us, cellOf(try eval(a, to_ny, .{ .replace_time_zone = .{ .x = &X, .zone = ny } }), 0));
    // the wall clock through strftime, with and without a per-cell fraction
    const hh: []const u8 = if (hist) "08:00" else "07:00";
    const plain = cellOf(try eval(a, f, .{ .strftime = .{ .x = &X, .format = "%H:%M" } }), 0);
    try expectText(hh, plain);
    const frac = cellOf(try eval(a, f, .{ .strftime = .{ .x = &X, .format = "%H:%M%.f" } }), 0);
    try testing.expect(frac == .text and std.mem.startsWith(u8, frac.text, hh));
    // dt_replace: ten o'clock on that wall clock
    const ten: Expr = .{ .lit = .{ .int = 10 } };
    try expectInt(stamp("1960-06-15T10:00:00Z") - off * s_us, cellOf(try eval(a, f, .{ .dt_replace = .{ .x = &X, .hour = &ten } }), 0));
    // truncate to the local day
    try expectInt(stamp("1960-06-15T00:00:00Z") - off * s_us, cellOf(try eval(a, f, .{ .truncate = .{ .x = &X, .every = "1d" } }), 0));
    // a calendar day added across the 1960 spring change (24 April 02:00): 23 hours with the history, 24 without
    const j = try one(a, ny, &.{stamp("1960-04-23T20:00:00Z")});
    const day = cellOf(try eval(a, j, .{ .offset_by = .{ .x = &X, .by = "1d" } }), 0);
    try expectInt(stamp("1960-04-23T20:00:00Z") + (if (hist) @as(i64, 23) else 24) * 3600 * s_us, day);
    // the local weekday: Saturday 18 June 04:30Z is Friday 23:30 EST, but Saturday 00:30 EDT
    const sat = try one(a, ny, &.{stamp("1960-06-18T04:30:00Z")});
    const bd = cellOf(try eval(a, sat, .{ .is_business_day = .{ .x = &X } }), 0);
    try testing.expect(bd == .bool and bd.bool == !hist);
    const next: Expr = .{ .offset_by = .{ .x = &X, .by = "1d" } };
    const cnt = cellOf(try eval(a, sat, .{ .business_day_count = .{ .start = &X, .end = &next } }), 0);
    try expectInt(if (hist) 0 else 1, cnt);
    // groupByDynamic: the window labels are local midnights, on the general path (1d) and the plain one (1mo)
    const gv = try a.dupe(Value, &.{.{ .int = 1 }});
    const gcols = try a.dupe(Column, &.{ f.columns[0], .{ .name = "v", .type = .int } });
    const gdata = try a.dupe(df.ColumnData, &.{ f.data[0], try df.columnFromCells(a, gv) });
    const gf: Frame = .{ .columns = gcols, .data = gdata, .len = 1 };
    const g1 = try df.groupByDynamic(a, gf, .{ .index = "ts", .rule = "D", .aggs = &.{.{ .src = "v", .out = "n", .func = .count }} });
    try expectInt(stamp("1960-06-15T00:00:00Z") - off * s_us, g1.cell(0, "ts").?);
    const g2 = try df.groupByDynamic(a, gf, .{ .index = "ts", .every = "1mo", .aggs = &.{.{ .src = "v", .out = "n", .func = .count }} });
    try expectInt(stamp("1960-06-01T00:00:00Z") - off * s_us, g2.cell(0, "ts").?);
    // the writers
    var w: std.Io.Writer.Allocating = .init(a);
    try df.writeCsv(a, &w.writer, f, .{});
    try testing.expectEqualStrings(if (hist) "ts\n1960-06-15 08:00:00-04:00\n" else "ts\n1960-06-15 07:00:00-05:00\n", w.written());
    var jw: std.Io.Writer.Allocating = .init(a);
    try df.writeJson(&jw.writer, f, .records);
    try testing.expect(std.mem.find(u8, jw.written(), if (hist) "08:00:00-04:00" else "07:00:00-05:00") != null);
}

test "the default zone table and tz.full list the same zone names, so a validity check cannot tell them apart" {
    const tz = @import("tz");
    for (tz.zones) |z| try testing.expect(tz.full.find(z.name) != null);
    for (tz.full.zones) |z| try testing.expect(tz.find(z.name) != null);
}
