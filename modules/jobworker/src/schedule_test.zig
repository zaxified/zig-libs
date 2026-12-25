// SPDX-License-Identifier: MIT

//! The schedule through the engine: due times, missed runs, restarts, clocks
//! that jump, and a crash at every write of a firing.

const std = @import("std");
const jobqueue = @import("jobqueue");
const tz = @import("tz");
const root = @import("root.zig");
const support = @import("engine_test.zig");
const testing = std.testing;
const Engine = root.Engine;
const Queue = jobqueue.Queue;
const World = support.World;

const min: i64 = std.time.ns_per_min;
const hour: i64 = std.time.ns_per_hour;
const day: i64 = std.time.ns_per_day;
/// 2023-11-14 00:00 UTC, a Tuesday.
const midnight: i64 = support.epoch0 - (22 * 3600 + 13 * 60 + 20) * std.time.ns_per_s;

fn writeDue(_: ?*anyopaque, due_ns: i64, w: *std.Io.Writer) std.Io.Writer.Error!void {
    try w.print("{d}", .{due_ns});
}

fn entry(expr: []const u8) root.CronEntry {
    return .{ .name = "c", .expr = expr, .job_type = "t", .payload_fn = writeDue };
}

/// An engine that only schedules: nothing takes the jobs.
fn openEngine(q: *Queue, entries: []const root.CronEntry) !Engine {
    var e: Engine = try .init(testing.allocator, q, .{ .handlers = &.{support.h("t")}, .cron = entries, .compaction = null });
    e.setPaused(true);
    return e;
}

fn expectFired(e: *Engine, due: i64, what: std.meta.Tag(@FieldType(root.Fired, "what"))) !root.Fired {
    const st = e.next();
    if (st != .event or st.event != .cron) {
        std.debug.print("expected a cron event, found {any}\n", .{st});
        return error.WrongStep;
    }
    try testing.expectEqual(due, st.event.cron.due_ns);
    try testing.expectEqual(what, @as(std.meta.Tag(@FieldType(root.Fired, "what")), st.event.cron.what));
    return st.event.cron;
}

fn expectWait(e: *Engine) !u64 {
    const st = e.next();
    if (st != .wait) {
        std.debug.print("expected wait, found {any}\n", .{st});
        return error.WrongStep;
    }
    return st.wait;
}

test "each due time enqueues one job, and the wait ends at the next" {
    var w: World = .init();
    defer w.deinit();
    w.wall.set(midnight);
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{support.h("t")}, .compaction = null, .max_wait_ns = std.math.maxInt(u64), .cron = &.{
        .{ .name = "half", .expr = "*/30 * * * *", .job_type = "t", .payload = "p", .partition = "x", .priority = .high, .max_attempts = 7 },
    } });
    defer e.deinit();
    e.setPaused(true);
    // Not the minute the entry was added in: that one began before it.
    try testing.expectEqual(@as(u64, @intCast(30 * min)), try expectWait(&e));
    w.advance(@intCast(30 * min - 1));
    try testing.expectEqual(@as(u64, 1), try expectWait(&e));
    w.advance(1);
    const f = try expectFired(&e, midnight + 30 * min, .enqueued);
    try testing.expectEqualStrings("half", f.name);
    try testing.expectEqual(@as(?i64, null), f.dropped_from_ns);
    try testing.expectEqual(@as(u64, @intCast(30 * min)), try expectWait(&e));
    e.setPaused(false);
    const s = e.next().start;
    try testing.expectEqualStrings("p", s.job.payload);
    try testing.expectEqualStrings("x", s.job.partition);
    try testing.expectEqual(@as(u64, 1), e.stats().cron_enqueued);
}

test "seconds: opt-in six fields, one job for each due second" {
    var w: World = .init();
    defer w.deinit();
    w.wall.set(midnight);
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{support.h("t")}, .compaction = null, .max_wait_ns = std.math.maxInt(u64), .cron = &.{
        .{ .name = "fast", .expr = "*/5 * * * * *", .seconds = true, .job_type = "t" },
    } });
    defer e.deinit();
    e.setPaused(true);
    const step: i64 = 5 * std.time.ns_per_s;
    try testing.expectEqual(@as(u64, @intCast(step)), try expectWait(&e));
    w.advance(@intCast(step));
    _ = try expectFired(&e, midnight + step, .enqueued);
    w.advance(@intCast(step));
    _ = try expectFired(&e, midnight + 2 * step, .enqueued);
    try testing.expectEqual(@as(u64, 2), e.stats().cron_enqueued);
    try testing.expectError(error.InvalidCron, e.addCron(.{ .name = "a", .expr = "* * * * *", .seconds = true, .job_type = "t" }));
    try testing.expectError(error.InvalidCron, e.addCron(.{ .name = "b", .expr = "* * * * * *", .job_type = "t" }));
}

test "missed runs after a pause of the process: one, none, all, and none within its minute" {
    const Case = struct { missed: root.Missed, late_ns: i64, jobs: []const i64, dropped: ?i64 };
    // Every hour on the hour; stopped at 00:10, started again at 05:00 + late.
    for ([_]Case{
        .{ .missed = .one, .late_ns = 20 * min, .jobs = &.{5}, .dropped = 1 },
        .{ .missed = .none, .late_ns = min, .jobs = &.{}, .dropped = 1 },
        .{ .missed = .none, .late_ns = min - 1, .jobs = &.{5}, .dropped = 1 },
        .{ .missed = .all, .late_ns = 20 * min, .jobs = &.{ 3, 4, 5 }, .dropped = 1 },
    }) |c| {
        var w: World = .init();
        defer w.deinit();
        w.wall.set(midnight + 10 * min);
        var en = entry("0 * * * *");
        en.missed = c.missed;
        en.max_catch_up = 3;
        {
            var q = try w.open();
            defer q.close();
            var e = try openEngine(&q, &.{en});
            defer e.deinit();
            _ = try expectWait(&e);
        }
        w.wall.set(midnight + 5 * hour + c.late_ns);
        var q = try w.open();
        defer q.close();
        var e = try openEngine(&q, &.{en});
        defer e.deinit();
        if (c.jobs.len == 0) {
            const f = try expectFired(&e, midnight + 5 * hour, .missed);
            try testing.expectEqual(@as(?i64, midnight + hour), f.dropped_from_ns);
        }
        for (c.jobs, 0..) |j, i| {
            const f = try expectFired(&e, midnight + j * hour, .enqueued);
            try testing.expectEqual(if (i == 0) @as(?i64, midnight + c.dropped.? * hour) else null, f.dropped_from_ns);
        }
        _ = try expectWait(&e);
        try testing.expectEqual(c.jobs.len, q.totalCount());
        // Six o'clock is an ordinary run again.
        w.wall.set(midnight + 6 * hour);
        const f = try expectFired(&e, midnight + 6 * hour, .enqueued);
        try testing.expectEqual(@as(?i64, null), f.dropped_from_ns);
        const dl = try q.dequeue(.{ .visibility_timeout_ns = 1 });
        const first = midnight + (if (c.jobs.len == 0) 6 else c.jobs[0]) * hour;
        try testing.expectEqual(first, try std.fmt.parseInt(i64, dl.?.payload, 10));
    }
}

test "a restart fires nothing twice" {
    var w: World = .init();
    defer w.deinit();
    w.wall.set(midnight);
    for (0..5) |_| {
        var q = try w.open();
        defer q.close();
        var e = try openEngine(&q, &.{entry("0 * * * *")});
        defer e.deinit();
        w.advance(@intCast(20 * min));
        while (e.next() == .event) {}
    }
    var q = try w.open();
    defer q.close();
    try testing.expectEqual(@as(usize, 1), q.totalCount());
}

test "overlap skip: not while the last job lives, but a dead one does not stop the schedule" {
    var w: World = .init();
    defer w.deinit();
    w.wall.set(midnight);
    var q = try w.open();
    defer q.close();
    var en = entry("0 * * * *");
    en.overlap = .skip;
    en.max_attempts = 1;
    var e = try openEngine(&q, &.{en});
    defer e.deinit();
    w.advance(@intCast(hour));
    const f1 = try expectFired(&e, midnight + hour, .enqueued);
    w.advance(@intCast(hour));
    const f2 = try expectFired(&e, midnight + 2 * hour, .overlap);
    try testing.expectEqual(f1.what.enqueued, f2.what.overlap);
    const lease = (try q.dequeue(.{ .visibility_timeout_ns = 1 << 62 })).?;
    w.advance(@intCast(hour));
    _ = try expectFired(&e, midnight + 3 * hour, .overlap); // running
    try q.nack(lease, .{});
    try testing.expectEqual(@as(usize, 1), q.deadLetterCount());
    w.advance(@intCast(hour));
    _ = try expectFired(&e, midnight + 4 * hour, .enqueued);
    try q.ack((try q.dequeue(.{ .visibility_timeout_ns = 1 << 62 })).?);
    w.advance(@intCast(hour));
    _ = try expectFired(&e, midnight + 5 * hour, .enqueued);
}

test "the offset moves the expression, the due time stays UTC" {
    const Case = struct { offset: i32, first: i64 };
    for ([_]Case{
        .{ .offset = 0, .first = midnight + 3 * hour },
        .{ .offset = 3600, .first = midnight + 2 * hour },
        .{ .offset = 5 * 3600 + 1800, .first = midnight + day - 2 * hour - 30 * min },
        .{ .offset = -3600, .first = midnight + 4 * hour },
    }) |c| {
        var w: World = .init();
        defer w.deinit();
        w.wall.set(midnight);
        var q = try w.open();
        defer q.close();
        var en = entry("0 3 * * *");
        en.zone = .{ .offset = c.offset };
        var e = try openEngine(&q, &.{en});
        defer e.deinit();
        w.wall.set(c.first - 1);
        _ = try expectWait(&e);
        w.wall.set(c.first);
        _ = try expectFired(&e, c.first, .enqueued);
        w.wall.set(c.first + 3 * day);
        const f = try expectFired(&e, c.first + 3 * day, .enqueued);
        try testing.expectEqual(@as(?i64, c.first + day), f.dropped_from_ns);
    }
}

test "a wall clock set back fires nothing twice; one that was days ahead starts the entry anew" {
    var w: World = .init();
    defer w.deinit();
    w.wall.set(midnight);
    var q = try w.open();
    defer q.close();
    var second = entry("0 0 1 1 *");
    second.name = "second";
    var e = try openEngine(&q, &.{ entry("0 * * * *"), second });
    defer e.deinit();
    w.wall.set(midnight + 3 * hour);
    _ = try expectFired(&e, midnight + 3 * hour, .enqueued);
    w.wall.set(midnight + 30 * min);
    _ = try expectWait(&e);
    w.wall.set(midnight + 3 * hour);
    _ = try expectWait(&e);
    w.wall.set(midnight + 4 * hour);
    _ = try expectFired(&e, midnight + 4 * hour, .enqueued);
    // The year 2050 for a moment, then the truth.
    w.wall.set(midnight + 26 * 365 * day);
    _ = try expectFired(&e, midnight + 26 * 365 * day, .enqueued);
    try testing.expectEqualStrings("second", e.next().event.cron.name);
    w.wall.set(midnight + 5 * hour + min);
    // Every entry, not the first one only.
    try testing.expectEqualStrings("c", (try expectFired(&e, midnight + 5 * hour + min, .clock_reset)).name);
    try testing.expectEqualStrings("second", (try expectFired(&e, midnight + 5 * hour + min, .clock_reset)).name);
    _ = try expectWait(&e);
    w.wall.set(midnight + 6 * hour);
    _ = try expectFired(&e, midnight + 6 * hour, .enqueued);
}

test "another expression or offset under the same name starts anew; the same one goes on" {
    var w: World = .init();
    defer w.deinit();
    const Try = struct { en: root.CronEntry, fires: bool };
    var shifted = entry("0 * * * *");
    shifted.zone = .{ .offset = 1800 };
    for ([_]Try{
        .{ .en = entry("0 * * * *"), .fires = true },
        .{ .en = entry("0 */1 * * *"), .fires = false },
        .{ .en = shifted, .fires = false },
    }) |c| {
        w.wall.set(midnight);
        var q = try w.open();
        defer q.close();
        {
            var e = try openEngine(&q, &.{entry("0 * * * *")});
            defer e.deinit();
            _ = try e.removeCron("c");
            try e.addCron(entry("0 * * * *"));
        }
        w.wall.set(midnight + hour + 10 * min);
        var e = try openEngine(&q, &.{c.en});
        defer e.deinit();
        try testing.expectEqual(c.fires, e.next() == .event);
    }
}

test "add and remove: names, limits, the stored state, and a name used again" {
    var w: World = .init();
    defer w.deinit();
    w.wall.set(midnight);
    var q = try w.open();
    defer q.close();
    var e = try openEngine(&q, &.{entry("* * * * *")});
    defer e.deinit();
    try testing.expectError(error.DuplicateName, e.addCron(entry("* * * * *")));
    var bad = entry("0 0 31 2 *");
    bad.name = "never";
    try testing.expectError(error.InvalidCron, e.addCron(bad));
    bad = entry("* * * * *");
    bad.name = "";
    try testing.expectError(error.InvalidName, e.addCron(bad));
    const long: [root.max_cron_name_len + 1]u8 = @splat('n');
    bad.name = &long;
    try testing.expectError(error.InvalidName, e.addCron(bad));
    bad.name = "o";
    bad.zone = .{ .offset = 86400 };
    try testing.expectError(error.InvalidOffset, e.addCron(bad));
    bad.zone = .{ .offset = std.math.minInt(i32) };
    try testing.expectError(error.InvalidOffset, e.addCron(bad));

    // The longest name works to the end: its keys have to fit.
    var ok = entry("* * * * *");
    ok.name = long[1..];
    try e.addCron(ok);
    w.advance(@intCast(min));
    _ = try expectFired(&e, midnight + min, .enqueued);
    _ = try expectFired(&e, midnight + min, .enqueued);
    try testing.expect(try e.removeCron(ok.name));
    try testing.expect(!try e.removeCron(ok.name));

    try testing.expect(try e.removeCron("c"));
    try testing.expectEqual(@as(?[]u8, null), try q.db.get(testing.allocator, "w/cron/c"));
    w.advance(@intCast(5 * min));
    _ = try expectWait(&e);
    try e.addCron(entry("* * * * *"));
    _ = try expectWait(&e);
    w.advance(@intCast(min));
    _ = try expectFired(&e, midnight + 7 * min, .enqueued);

    var buf: [16]u8 = undefined;
    for (1..root.max_cron_entries) |i| {
        var more = entry("0 0 1 1 *");
        more.name = std.mem.print(&buf, "n{d}", .{i}) catch unreachable;
        try e.addCron(more);
    }
    bad = entry("* * * * *");
    bad.name = "one too many";
    try testing.expectError(error.TooManyEntries, e.addCron(bad));
}

test "a damaged state is an error, not a schedule that starts anew in silence" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    for ([_][]const u8{ "", "\x01short", "\x02" ++ "01234567890123456789" ++ "* * * * *" }) |v| {
        try q.db.put("w/cron/c", v);
        try testing.expectError(error.CorruptRecord, openEngine(&q, &.{entry("* * * * *")}));
    }
}

test "a crash at every write of a firing: each due time gets exactly one job" {
    var writes: usize = 0;
    var crashed = true;
    while (crashed) : (writes += 1) {
        var w: World = .init();
        defer w.deinit();
        w.wall.set(midnight);
        var en = entry("*/10 * * * *");
        en.missed = .all;
        {
            var q = try w.open();
            defer q.close();
            var e = try openEngine(&q, &.{en});
            defer e.deinit();
            _ = try expectWait(&e);
            w.wall.set(midnight + 30 * min);
            w.sim.ops_until_crash = writes;
            for (0..3) |_| {
                if (e.next().event == .trouble) break;
            }
            crashed = w.sim.crashed;
        }
        w.sim.reboot();
        var q = try w.open();
        defer q.close();
        var e = try openEngine(&q, &.{en});
        defer e.deinit();
        while (e.next() == .event) {}
        try testing.expectEqual(@as(usize, 3), q.totalCount());
        for (1..4) |i| {
            const l = (try q.dequeue(.{ .visibility_timeout_ns = 1 << 62 })).?;
            try testing.expectEqual(midnight + @as(i64, @intCast(i)) * 10 * min, try std.fmt.parseInt(i64, l.payload, 10));
        }
    }
    try testing.expect(writes > 9); // three firings of three durable writes at least
}

test "a last due time far ahead is noticed after a restart and by addCron, with nothing else due" {
    for ([_]bool{ false, true }) |late| {
        var w: World = .init();
        defer w.deinit();
        w.wall.set(midnight + 730 * day);
        const one = entry("0 * * * *");
        {
            var q = try w.open();
            defer q.close();
            var e = try openEngine(&q, &.{one});
            defer e.deinit();
            _ = try expectWait(&e);
        }
        w.wall.set(midnight);
        var q = try w.open();
        defer q.close();
        var e = try openEngine(&q, if (late) &.{} else &.{one});
        defer e.deinit();
        if (late) {
            _ = try expectWait(&e);
            try e.addCron(one);
        }
        _ = try expectFired(&e, midnight, .clock_reset);
        _ = try expectWait(&e);
        w.wall.set(midnight + hour);
        _ = try expectFired(&e, midnight + hour, .enqueued);
    }
}

fn failingPayload(_: ?*anyopaque, _: i64, _: *std.Io.Writer) std.Io.Writer.Error!void {
    return error.WriteFailed;
}

fn longPayload(_: ?*anyopaque, _: i64, w: *std.Io.Writer) std.Io.Writer.Error!void {
    try w.splatByteAll('x', 17);
}

test "an entry that cannot make its job is passed over once per due time; everything else goes on" {
    var w: World = .init();
    defer w.deinit();
    w.wall.set(midnight);
    var opts = w.options();
    opts.max_payload = 16;
    var q = try Queue.open(testing.allocator, w.sim.storage(), "jobs", opts);
    defer q.close();
    var broken = entry("0 * * * *");
    broken.name = "broken";
    broken.payload_fn = failingPayload;
    var long = broken;
    long.name = "long";
    long.payload_fn = longPayload;
    var good = broken;
    good.name = "good";
    good.payload_fn = null;
    good.payload = "0123456789abcdef";
    var e = try openEngine(&q, &.{ broken, long, good });
    defer e.deinit();
    var static = good;
    static.name = "static";
    static.payload = "0123456789abcdefg";
    try testing.expectError(error.PayloadTooLarge, e.addCron(static));
    for (1..3) |i| {
        const due = midnight + @as(i64, @intCast(i)) * hour;
        w.wall.set(due);
        const a = try expectFired(&e, due, .failed);
        try testing.expectEqual(error.PayloadFailed, a.what.failed);
        try testing.expectEqual(@as(?i64, due), a.dropped_from_ns);
        const b = try expectFired(&e, due, .failed);
        try testing.expectEqual(error.PayloadTooLarge, b.what.failed);
        _ = try expectFired(&e, due, .enqueued);
        w.advance(support.s_ns);
        _ = try expectWait(&e);
        try testing.expectEqual(i, q.totalCount());
    }
    e.setPaused(false);
    try testing.expect(e.next() == .start);
}

test "no memory for a payload is trouble to try again, not the entry's failure" {
    var w: World = .init();
    defer w.deinit();
    w.wall.set(midnight);
    var q = try w.open();
    defer q.close();
    var failing: testing.FailingAllocator = .init(testing.allocator, .{});
    var e: Engine = try .init(failing.allocator(), &q, .{ .handlers = &.{support.h("t")}, .cron = &.{entry("0 * * * *")}, .compaction = null });
    defer e.deinit();
    e.setPaused(true);
    _ = try expectWait(&e);
    w.advance(@intCast(hour));
    failing.fail_index = failing.alloc_index;
    const ev = e.next().event;
    try testing.expectEqual(error.OutOfMemory, ev.trouble.err);
    failing.fail_index = std.math.maxInt(usize);
    w.advance(support.s_ns);
    _ = try expectFired(&e, midnight + hour, .enqueued);
}

test "a clock set back over a day and put right again runs no due time twice, also across a restart" {
    for ([_]bool{ false, true }) |restart| {
        var w: World = .init();
        defer w.deinit();
        w.wall.set(midnight);
        var q = try w.open();
        defer q.close();
        const daily = entry("0 3 * * *");
        var e = try openEngine(&q, &.{daily});
        defer e.deinit();
        _ = try expectWait(&e);
        w.wall.set(midnight + 3 * hour);
        _ = try expectFired(&e, midnight + 3 * hour, .enqueued);
        try q.ack((try q.dequeue(.{ .visibility_timeout_ns = 1 << 62 })).?);
        w.wall.set(midnight + 10 * hour - 3 * day);
        _ = try expectFired(&e, midnight + 10 * hour - 3 * day, .clock_reset);
        if (restart) {
            e.deinit();
            e = try openEngine(&q, &.{daily});
            _ = try expectWait(&e);
        }
        w.wall.set(midnight + 10 * hour);
        _ = try expectWait(&e);
        try testing.expectEqual(@as(usize, 0), q.totalCount());
        try testing.expectEqual(@as(?[]u8, null), try q.db.get(testing.allocator, "w/cron-floor/c"));
        w.wall.set(midnight + day + 3 * hour);
        _ = try expectFired(&e, midnight + day + 3 * hour, .enqueued);
    }
}

test "after a clock that was days ahead every due time runs, but the one that already did" {
    var w: World = .init();
    defer w.deinit();
    w.wall.set(midnight + 5 * day);
    var q = try w.open();
    defer q.close();
    const daily = entry("0 0 * * *");
    var e = try openEngine(&q, &.{daily});
    defer e.deinit();
    w.wall.set(midnight + 6 * day); // runs under the wrong clock
    _ = try expectFired(&e, midnight + 6 * day, .enqueued);
    w.wall.set(midnight + hour);
    _ = try expectFired(&e, midnight + hour, .clock_reset);
    for (1..9) |i| {
        const due = midnight + @as(i64, @intCast(i)) * day;
        w.wall.set(due);
        if (i == 6) _ = try expectWait(&e) else _ = try expectFired(&e, due, .enqueued);
    }
    _ = try e.removeCron("c");
    try testing.expectEqual(@as(?[]u8, null), try q.db.get(testing.allocator, "w/cron-floor/c"));
}

test "overlap skip holds across a crash between the job and the state, whenever the restart is" {
    var writes: usize = 0;
    var crashed = true;
    while (crashed) : (writes += 1) {
        var w: World = .init();
        defer w.deinit();
        w.wall.set(midnight);
        var en = entry("0 * * * *");
        en.overlap = .skip;
        {
            var q = try w.open();
            defer q.close();
            var e = try openEngine(&q, &.{en});
            defer e.deinit();
            _ = try expectWait(&e);
            w.wall.set(midnight + hour);
            w.sim.ops_until_crash = writes;
            _ = e.next();
            crashed = w.sim.crashed;
        }
        w.sim.reboot();
        w.wall.set(midnight + 5 * hour);
        var q = try w.open();
        defer q.close();
        var e = try openEngine(&q, &.{en});
        defer e.deinit();
        while (e.next() == .event) {}
        try testing.expectEqual(@as(usize, 1), q.totalCount());
    }
    try testing.expect(writes > 3);
}

fn zoned(expr: []const u8, comptime name: []const u8) root.CronEntry {
    var en = entry(expr);
    en.zone = .{ .named = comptime tz.find(name).? };
    return en;
}

/// 2026-03-29 and 2026-10-25, 00:00 UTC, the days Prague changes its clocks.
const spring: i64 = 1_774_742_400 * std.time.ns_per_s;
const autumn: i64 = 1_792_886_400 * std.time.ns_per_s;

test "a named zone through the engine: a restart around each change neither loses nor repeats a run" {
    const Case = struct { start: i64, first: i64, second: i64 };
    for ([_]Case{
        // 02:30 is skipped: the run is at the jump, 01:00 UTC.
        .{ .start = spring - 12 * hour, .first = spring + hour, .second = spring + day + 30 * min },
        // 02:30 comes twice: the first pass only, 00:30 UTC.
        .{ .start = autumn - 12 * hour, .first = autumn + 30 * min, .second = autumn + day + hour + 30 * min },
    }) |c| {
        var w: World = .init();
        defer w.deinit();
        w.wall.set(c.start);
        const en = zoned("30 2 * * *", "Europe/Prague");
        {
            var q = try w.open();
            defer q.close();
            var e = try openEngine(&q, &.{en});
            defer e.deinit();
            _ = try expectWait(&e);
        }
        {
            w.wall.set(c.first);
            var q = try w.open();
            defer q.close();
            var e = try openEngine(&q, &.{en});
            defer e.deinit();
            _ = try expectFired(&e, c.first, .enqueued);
            _ = try expectWait(&e);
        }
        var q = try w.open();
        defer q.close();
        var e = try openEngine(&q, &.{en});
        defer e.deinit();
        // Between the two passes, and in the second one.
        for ([_]i64{ 30 * min, 30 * min }) |step| {
            w.advance(@intCast(step));
            _ = try expectWait(&e);
        }
        w.wall.set(c.second);
        const f = try expectFired(&e, c.second, .enqueued);
        try testing.expectEqual(@as(?i64, null), f.dropped_from_ns);
        try testing.expectEqual(@as(usize, 2), q.totalCount());
    }
}

test "another zone under the same name starts anew; the same zone goes on" {
    var w: World = .init();
    defer w.deinit();
    const base = zoned("0 * * * *", "Europe/Prague");
    var offset = entry("0 * * * *");
    offset.zone = .{ .offset = 3600 };
    var zero = entry("0 * * * *");
    zero.zone = .{ .offset = 0 };
    for ([_]struct { before: root.CronEntry, after: root.CronEntry, fires: bool }{
        .{ .before = base, .after = base, .fires = true },
        .{ .before = base, .after = zoned("0 * * * *", "Europe/Berlin"), .fires = false },
        .{ .before = base, .after = entry("0 * * * *"), .fires = false },
        .{ .before = base, .after = offset, .fires = false },
        .{ .before = offset, .after = base, .fires = false },
        .{ .before = offset, .after = offset, .fires = true },
        // An offset of nothing is UTC.
        .{ .before = zero, .after = entry("0 * * * *"), .fires = true },
    }) |c| {
        w.wall.set(midnight);
        var q = try w.open();
        defer q.close();
        {
            var e = try openEngine(&q, &.{});
            defer e.deinit();
            _ = try e.removeCron("c");
            try e.addCron(c.before);
            _ = try e.removeCron("c");
            try e.addCron(c.before);
        }
        w.wall.set(midnight + hour + 10 * min);
        var e = try openEngine(&q, &.{c.after});
        defer e.deinit();
        try testing.expectEqual(c.fires, e.next() == .event);
    }
}

test "zones an entry cannot have" {
    var w: World = .init();
    defer w.deinit();
    w.wall.set(midnight);
    var q = try w.open();
    defer q.close();
    var e = try openEngine(&q, &.{});
    defer e.deinit();
    var every = zoned("@every 1h", "Europe/Prague");
    try testing.expectError(error.InvalidZone, e.addCron(every));
    every.zone = .{ .offset = 0 };
    try testing.expectError(error.InvalidZone, e.addCron(every));
    var mine: tz.Zone = tz.find("UTC").?.*;
    var en = entry("0 * * * *");
    en.zone = .{ .named = &mine };
    mine.name = "";
    try testing.expectError(error.InvalidZone, e.addCron(en));
    const long: [256]u8 = @splat('z');
    mine.name = &long;
    try testing.expectError(error.InvalidZone, e.addCron(en));
    // The longest name is stored and read again.
    mine.name = long[1..];
    try e.addCron(en);
}

test "@every: the grid of the first registration, through restarts and missed runs" {
    for ([_]root.Missed{ .one, .all }) |missed| {
        var w: World = .init();
        defer w.deinit();
        const t0 = midnight + 7 * min + 123;
        w.wall.set(t0);
        var en = entry("@every 20m");
        en.missed = missed;
        {
            var q = try w.open();
            defer q.close();
            var e = try openEngine(&q, &.{en});
            defer e.deinit();
            _ = try expectWait(&e);
            w.wall.set(t0 + 20 * min);
            _ = try expectFired(&e, t0 + 20 * min, .enqueued);
        }
        // A restart between two due times moves nothing.
        {
            w.wall.set(t0 + 33 * min);
            var q = try w.open();
            defer q.close();
            var e = try openEngine(&q, &.{en});
            defer e.deinit();
            try testing.expectEqual(@as(u64, @intCast(5 * std.time.ns_per_s)), try expectWait(&e));
            w.wall.set(t0 + 40 * min);
            _ = try expectFired(&e, t0 + 40 * min, .enqueued);
        }
        // Down for an hour: the due times 60, 80 and 100.
        w.wall.set(t0 + 110 * min);
        var q = try w.open();
        defer q.close();
        var e = try openEngine(&q, &.{en});
        defer e.deinit();
        if (missed == .all) {
            _ = try expectFired(&e, t0 + 60 * min, .enqueued);
            _ = try expectFired(&e, t0 + 80 * min, .enqueued);
        }
        const f = try expectFired(&e, t0 + 100 * min, .enqueued);
        try testing.expectEqual(if (missed == .one) @as(?i64, t0 + 60 * min) else null, f.dropped_from_ns);
        _ = try expectWait(&e);
        w.wall.set(t0 + 120 * min);
        _ = try expectFired(&e, t0 + 120 * min, .enqueued);
    }
}
