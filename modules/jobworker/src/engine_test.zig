// SPDX-License-Identifier: MIT

//! The engine alone: simulated storage, clocks moved by hand, no thread. The
//! test plays the driver, so every order of events can be written down.

const std = @import("std");
const jobqueue = @import("jobqueue");
const kv = @import("kv");
const clock = @import("clock");
const root = @import("root.zig");
const testing = std.testing;
const Engine = root.Engine;
const Slot = root.Slot;
const Step = root.Step;
const Queue = jobqueue.Queue;
const JobId = jobqueue.JobId;

pub const s_ns: u64 = std.time.ns_per_s;
/// 2023-11-14 22:13:20 UTC.
pub const epoch0: i64 = 1_700_000_000 * std.time.ns_per_s;

/// Storage and clocks that outlive a queue: a machine that can be rebooted.
pub const World = struct {
    sim: kv.SimStorage,
    wall: clock.ManualWallClock = .init(epoch0),
    mono: clock.ManualClock = .init(1),

    pub fn init() World {
        return .{ .sim = .init(testing.allocator) };
    }
    pub fn deinit(w: *World) void {
        w.sim.deinit();
    }
    pub fn options(w: *World) jobqueue.Options {
        const wc = w.wall.clock();
        const mc = w.mono.clock();
        return .{
            .wall_clock = .{ .ctx = wc.ctx, .nowFn = wc.nowFn },
            .mono_clock = .{ .ctx = mc.ctx, .nowFn = mc.nowFn },
        };
    }
    pub fn open(w: *World) !Queue {
        return Queue.open(testing.allocator, w.sim.storage(), "jobs", w.options());
    }
    pub fn advance(w: *World, ns: u64) void {
        w.mono.advance(ns);
        w.wall.advance(@intCast(ns));
    }
};

fn unused(_: ?*anyopaque, _: *root.Job) anyerror!void {
    unreachable; // the test plays the handlers
}

pub fn h(job_type: []const u8) root.Handler {
    return .{ .job_type = job_type, .func = unused };
}

/// `next` until it is a step of this kind; everything else is an error.
fn expectStep(e: *Engine, comptime tag: std.meta.Tag(Step)) !@FieldType(Step, @tagName(tag)) {
    const st = e.next();
    if (st != tag) {
        std.debug.print("expected {t}, found {any}\n", .{ tag, st });
        return error.WrongStep;
    }
    return @field(st, @tagName(tag));
}

fn expectStart(e: *Engine, payload: []const u8) !*Slot {
    const s = try expectStep(e, .start);
    try testing.expectEqualStrings(payload, s.job.payload);
    return s;
}

fn expectFinished(e: *Engine, outcome: root.Outcome) !root.Finished {
    const ev = try expectStep(e, .event);
    if (ev != .finished) {
        std.debug.print("expected finished, found {any}\n", .{ev});
        return error.WrongEvent;
    }
    try testing.expectEqual(outcome, ev.finished.outcome);
    return ev.finished;
}

fn expectTrouble(e: *Engine, doing: @FieldType(root.Trouble, "doing"), err: anyerror) !void {
    const ev = try expectStep(e, .event);
    try testing.expectEqual(doing, ev.trouble.doing);
    try testing.expectEqual(err, ev.trouble.err);
}

test "a job starts, succeeds and is gone; no more than `concurrency` at once" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .concurrency = 2, .compaction = null });
    defer e.deinit();

    const ids = [_]JobId{
        try q.enqueue("t", "1", .{ .partition = "p" }),
        try q.enqueue("t", "2", .{}),
        try q.enqueue("t", "3", .{}),
    };
    const s1 = try expectStart(&e, "1");
    try testing.expectEqual(ids[0], s1.job.id);
    try testing.expectEqualStrings("t", s1.job.job_type);
    try testing.expectEqualStrings("p", s1.job.partition);
    try testing.expectEqual(@as(u32, 1), s1.job.attempt);
    try testing.expect(!s1.job.isCanceled());
    const s2 = try expectStart(&e, "2");
    _ = try expectStep(&e, .wait);
    try testing.expectEqual(@as(?jobqueue.Status, .ready), q.status(ids[2]));

    w.advance(7);
    e.complete(s2, {});
    const f = try expectFinished(&e, .done);
    try testing.expectEqualStrings("2", f.job.payload);
    try testing.expectEqual(@as(?anyerror, null), f.err);
    try testing.expectEqual(@as(u64, 7), f.duration_ns);
    try testing.expect(!f.timed_out and !f.still_running);
    try testing.expectEqual(@as(?jobqueue.Status, null), q.status(ids[1]));
    const s3 = try expectStart(&e, "3");
    e.complete(s1, {});
    e.complete(s3, {});
    _ = try expectFinished(&e, .done);
    _ = try expectFinished(&e, .done);
    _ = try expectStep(&e, .wait);
    try testing.expectEqual(@as(usize, 0), q.totalCount());
    const st = e.stats();
    try testing.expectEqual(@as(u64, 3), st.started);
    try testing.expectEqual(@as(u64, 3), st.done);
    try testing.expectEqual(@as(u32, 0), st.running);
}

test "a failure waits for the queue's backoff, the last one is dead; SkipRetry is dead at once" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .compaction = null, .max_wait_ns = 1000 * s_ns });
    defer e.deinit();

    const id = try q.enqueue("t", "x", .{ .max_attempts = 2 });
    e.complete(try expectStart(&e, "x"), error.Broken);
    const f = try expectFinished(&e, .retry);
    try testing.expectEqual(@as(?anyerror, error.Broken), f.err);
    // The backoff of attempt 1 is a second: exactly that long is the wait.
    try testing.expectEqual(s_ns, try expectStep(&e, .wait));
    w.advance(s_ns - 1);
    try testing.expectEqual(@as(u64, 1), try expectStep(&e, .wait));
    w.advance(1);
    const s = try expectStart(&e, "x");
    try testing.expectEqual(@as(u32, 2), s.job.attempt);
    e.complete(s, error.Broken);
    _ = try expectFinished(&e, .dead);
    try testing.expectEqual(@as(?jobqueue.Status, .dead), q.status(id));

    const id2 = try q.enqueue("t", "y", .{ .max_attempts = 9 });
    e.complete(try expectStart(&e, "y"), error.SkipRetry);
    _ = try expectFinished(&e, .dead);
    try testing.expectEqual(@as(?jobqueue.Status, .dead), q.status(id2));
    const st = e.stats();
    try testing.expectEqual(@as(u64, 3), st.failed);
    try testing.expectEqual(@as(u64, 2), st.dead);
}

test "snooze: again after the delay, no attempt counted, durably; the bare error is a failure" {
    var w: World = .init();
    defer w.deinit();
    {
        var q = try w.open();
        defer q.close();
        var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .compaction = null });
        defer e.deinit();
        _ = try q.enqueue("t", "x", .{ .max_attempts = 1 });
        for (0..3) |_| {
            const s = try expectStart(&e, "x");
            try testing.expectEqual(@as(u32, 1), s.job.attempt);
            e.complete(s, s.job.snooze(5));
            _ = try expectFinished(&e, .snoozed);
            try testing.expectEqual(@as(u64, 5), try expectStep(&e, .wait));
            w.advance(5);
        }
    }
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .compaction = null });
    defer e.deinit();
    const s = try expectStart(&e, "x");
    try testing.expectEqual(@as(u32, 1), s.job.attempt);
    e.complete(s, error.Snoozed);
    _ = try expectFinished(&e, .dead);
}

test "a type without a handler: retry, dead, snooze, or the fallback" {
    const Case = struct { unknown: root.Unknown, outcome: root.Outcome, status: jobqueue.Status };
    for ([_]Case{
        .{ .unknown = .retry, .outcome = .retry, .status = .scheduled },
        .{ .unknown = .dead, .outcome = .dead, .status = .dead },
        .{ .unknown = .{ .snooze = 9 }, .outcome = .snoozed, .status = .scheduled },
    }) |c| {
        var w: World = .init();
        defer w.deinit();
        var q = try w.open();
        defer q.close();
        var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .unknown = c.unknown, .compaction = null });
        defer e.deinit();
        const id = try q.enqueue("other", "x", .{});
        const f = try expectFinished(&e, c.outcome);
        try testing.expectEqual(@as(?anyerror, error.UnknownJobType), f.err);
        try testing.expectEqualStrings("other", f.job.job_type);
        try testing.expectEqual(@as(?jobqueue.Status, c.status), q.status(id));
        _ = try expectStep(&e, .wait);
        try testing.expectEqual(@as(u64, 0), e.stats().started);
    }
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .fallback = h("any"), .compaction = null });
    defer e.deinit();
    _ = try q.enqueue("other", "x", .{});
    const s = try expectStart(&e, "x");
    try testing.expectEqualStrings("any", s.handler.?.job_type);
    try testing.expectEqualStrings("other", s.job.job_type);
    // A handler may return the name of our error: that is its failure.
    e.complete(s, error.UnknownJobType);
    _ = try expectFinished(&e, .retry);
}

test "the time limit cancels at its nanosecond; what the handler then says counts" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var slow = h("slow");
    slow.timeout_ns = 100;
    var free = h("free");
    free.timeout_ns = 0;
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{ slow, free, h("t") }, .timeout_ns = 1000, .compaction = null });
    defer e.deinit();
    _ = try q.enqueue("slow", "a", .{ .max_attempts = 1 });
    _ = try q.enqueue("slow", "b", .{});
    _ = try q.enqueue("free", "f", .{});
    _ = try q.enqueue("t", "t", .{});
    const a = try expectStart(&e, "a");
    const b = try expectStart(&e, "b");
    const f = try expectStart(&e, "f");
    const t = try expectStart(&e, "t");
    try testing.expectEqual(@as(u64, 100), try expectStep(&e, .wait));
    w.advance(99);
    try testing.expectEqual(@as(u64, 1), try expectStep(&e, .wait));
    w.advance(1);
    try testing.expectEqual(a, try expectStep(&e, .cancel));
    try testing.expect(a.job.isCanceled());
    try testing.expectEqual(b, try expectStep(&e, .cancel));
    // Asked once; the slot stays taken while the handler goes on.
    try testing.expectEqual(@as(u64, 900), try expectStep(&e, .wait));
    try testing.expectEqual(@as(u32, 4), e.stats().running);
    e.complete(a, error.Canceled);
    const fa = try expectFinished(&e, .dead);
    try testing.expect(fa.timed_out);
    e.complete(b, {});
    const fb = try expectFinished(&e, .done);
    try testing.expect(fb.timed_out);
    w.advance(900);
    try testing.expectEqual(t, try expectStep(&e, .cancel));
    w.advance(1 << 60);
    _ = try expectStep(&e, .wait);
    try testing.expect(!f.job.isCanceled());
    // A lease does not run out under a handler, however long it takes.
    e.complete(f, {});
    _ = try expectFinished(&e, .done);
    e.complete(t, error.Canceled);
    _ = try expectFinished(&e, .retry);
    try testing.expectEqual(@as(u64, 3), e.stats().timed_out);
}

test "a cancel that could not be delivered is asked for again" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .timeout_ns = 10, .compaction = null });
    defer e.deinit();
    _ = try q.enqueue("t", "a", .{});
    const a = try expectStart(&e, "a");
    w.advance(10);
    try testing.expectEqual(a, try expectStep(&e, .cancel));
    e.cancelFailed(a);
    const wait = try expectStep(&e, .wait);
    w.advance(wait);
    try testing.expectEqual(a, try expectStep(&e, .cancel));
    e.complete(a, error.Canceled);
    _ = try expectFinished(&e, .retry);
}

test "a cap for a type: its jobs wait in memory, others pass, and they go in order" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var one = h("one");
    one.max_running = 1;
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{ one, h("t") }, .concurrency = 3, .max_parked = 2, .compaction = null });
    defer e.deinit();
    const o1 = try q.enqueue("one", "o1", .{});
    const o2 = try q.enqueue("one", "o2", .{});
    const o3 = try q.enqueue("one", "o3", .{});
    _ = try q.enqueue("t", "t1", .{});
    _ = o1;
    const s1 = try expectStart(&e, "o1");
    // o2 and o3 fill the parking; t1 behind them is not taken.
    _ = try expectStep(&e, .wait);
    try testing.expectEqual(@as(u32, 2), e.stats().parked);
    try testing.expectEqual(@as(?jobqueue.Status, .leased), q.status(o2));
    // Canceling a parked one makes room for t1.
    try testing.expectEqual(root.CancelResult.removed, try e.cancel(o2));
    try testing.expectEqual(@as(?jobqueue.Status, null), q.status(o2));
    const t1 = try expectStart(&e, "t1");
    _ = try expectStep(&e, .wait);
    e.complete(s1, {});
    _ = try expectFinished(&e, .done);
    const s3 = try expectStart(&e, "o3");
    try testing.expectEqual(o3, s3.job.id);
    try testing.expectEqual(@as(u32, 0), e.stats().parked);
    e.complete(s3, error.Broken);
    e.complete(t1, {});
    _ = try expectFinished(&e, .retry);
    _ = try expectFinished(&e, .done);
}

test "a parked job is not charged, and the shutdown gives it back without a write" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var one = h("one");
    one.max_running = 1;
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{one}, .compaction = null });
    defer e.deinit();
    _ = try q.enqueue("one", "a", .{});
    const b = try q.enqueue("one", "b", .{ .max_attempts = 1 });
    const a = try expectStart(&e, "a");
    _ = try expectStep(&e, .wait);
    e.complete(a, {});
    e.stop(0);
    const before = w.sim.ops_seen;
    _ = try expectFinished(&e, .done);
    const acked = w.sim.ops_seen;
    try testing.expectEqual(root.Report{}, try expectStep(&e, .stopped));
    try testing.expect(acked > before);
    try testing.expectEqual(acked, w.sim.ops_seen);
    try testing.expectEqual(@as(?jobqueue.Status, .ready), q.status(b));
    try testing.expectEqual(@as(usize, 0), q.leasedCount());
}

test "caps for partitions: the default, an exception, zero, and one at a time keeps the order" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{
        .handlers = &.{h("t")},
        .partition_max_running = 1,
        .partition_limits = &.{ .{ .partition = "two", .max_running = 2 }, .{ .partition = "off", .max_running = 0 } },
        .compaction = null,
    });
    defer e.deinit();
    for ([_][]const u8{ "a1", "a2" }) |p| _ = try q.enqueue("t", p, .{ .partition = "a" });
    for ([_][]const u8{ "w1", "w2", "w3" }) |p| _ = try q.enqueue("t", p, .{ .partition = "two" });
    _ = try q.enqueue("t", "o1", .{ .partition = "off" });
    _ = try q.enqueue("t", "d1", .{});
    const a1 = try expectStart(&e, "a1");
    _ = try expectStart(&e, "w1");
    const w2 = try expectStart(&e, "w2");
    _ = try expectStart(&e, "d1");
    _ = try expectStep(&e, .wait);
    e.complete(w2, {});
    _ = try expectFinished(&e, .done);
    _ = try expectStart(&e, "w3");
    e.complete(a1, {});
    _ = try expectFinished(&e, .done);
    _ = try expectStart(&e, "a2");
    _ = try expectStep(&e, .wait);
    try testing.expectEqual(@as(usize, 1), q.readyCount()); // "off"
}

test "a parked job holds its place in a partition of one" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var one = h("one");
    one.max_running = 1;
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{ one, h("t") }, .partition_max_running = 1, .compaction = null });
    defer e.deinit();
    _ = try q.enqueue("one", "x", .{ .partition = "x" });
    _ = try q.enqueue("one", "p1", .{ .partition = "p" });
    _ = try q.enqueue("t", "p2", .{ .partition = "p" });
    const x = try expectStart(&e, "x");
    // p1 is parked: p2 must not overtake it.
    _ = try expectStep(&e, .wait);
    e.complete(x, {});
    _ = try expectFinished(&e, .done);
    const p1 = try expectStart(&e, "p1");
    _ = try expectStep(&e, .wait);
    e.complete(p1, {});
    _ = try expectFinished(&e, .done);
    _ = try expectStart(&e, "p2");
}

test "weights choose among partitions" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{
        .handlers = &.{h("t")},
        .concurrency = 1,
        .order = .{ .weighted = &.{.{ .partition = "big", .weight = 3 }} },
        .compaction = null,
    });
    defer e.deinit();
    for (0..12) |_| {
        _ = try q.enqueue("t", "big", .{ .partition = "big" });
        _ = try q.enqueue("t", "small", .{ .partition = "small", .priority = .critical });
    }
    var big: usize = 0;
    for (0..8) |_| {
        const s = try expectStep(&e, .start);
        big += @intFromBool(std.mem.eql(u8, s.job.payload, "big"));
        e.complete(s, {});
        _ = try expectFinished(&e, .done);
    }
    try testing.expectEqual(@as(usize, 6), big);
}

test "pause: the worker and one partition" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .compaction = null });
    defer e.deinit();
    _ = try q.enqueue("t", "a", .{ .partition = "a" });
    _ = try q.enqueue("t", "b", .{ .partition = "b" });
    e.setPaused(true);
    _ = try expectStep(&e, .wait);
    e.setPaused(false);
    try e.setPartitionPaused("a", true);
    try e.setPartitionPaused("a", true);
    _ = try expectStart(&e, "b");
    _ = try expectStep(&e, .wait);
    try e.setPartitionPaused("a", false);
    try e.setPartitionPaused("never", false);
    _ = try expectStart(&e, "a");
}

test "cancel: waiting, dead and unknown jobs; a running one is removed when it fails, done when it succeeds" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .compaction = null });
    defer e.deinit();
    const later = try q.enqueue("t", "later", .{ .delay_ns = 5 });
    try testing.expectEqual(root.CancelResult.removed, try e.cancel(later));
    try testing.expectEqual(root.CancelResult.not_found, try e.cancel(later));

    const ids = [_]JobId{ try q.enqueue("t", "1", .{}), try q.enqueue("t", "2", .{}), try q.enqueue("t", "3", .{}) };
    var slots: [3]*Slot = undefined;
    for (&slots) |*s| s.* = try expectStep(&e, .start);
    for (ids) |id| try testing.expectEqual(root.CancelResult.canceling, try e.cancel(id));
    for (slots) |s| try testing.expectEqual(s, try expectStep(&e, .cancel));
    _ = try expectStep(&e, .wait);
    e.complete(slots[0], error.Canceled);
    _ = try expectFinished(&e, .removed);
    e.complete(slots[1], {});
    _ = try expectFinished(&e, .done);
    e.complete(slots[2], slots[2].job.snooze(5));
    _ = try expectFinished(&e, .removed);
    try testing.expectEqual(@as(usize, 0), q.totalCount());

    // Failed already, not yet settled: still removed, not retried.
    const late = try q.enqueue("t", "late", .{});
    const s = try expectStart(&e, "late");
    e.complete(s, error.Broken);
    try testing.expectEqual(root.CancelResult.canceling, try e.cancel(late));
    _ = try expectFinished(&e, .removed);

    // Leased by hand from the raw queue: not ours to cancel.
    const hand = try q.enqueue("t", "hand", .{});
    _ = (try q.dequeue(.{ .visibility_timeout_ns = 50 })).?;
    try testing.expectError(error.JobLeased, e.cancel(hand));
}

test "a lease taken by hand that runs out is reaped; the worker's own never" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .timeout_ns = 0, .compaction = null });
    defer e.deinit();
    _ = try q.enqueue("t", "mine", .{});
    _ = try expectStart(&e, "mine");
    _ = try q.enqueue("t", "hand", .{});
    _ = (try q.dequeue(.{ .visibility_timeout_ns = 3 * s_ns })).?;
    const wait = try expectStep(&e, .wait);
    try testing.expect(wait <= s_ns);
    w.advance(3 * s_ns);
    const ev = try expectStep(&e, .event);
    try testing.expectEqual(@as(usize, 1), ev.reaped);
    const s = try expectStart(&e, "hand");
    try testing.expectEqual(@as(u32, 2), s.job.attempt);
}

test "shutdown: nothing new, grace, cancel, and the job goes back uncounted, durably" {
    var w: World = .init();
    defer w.deinit();
    {
        var q = try w.open();
        defer q.close();
        var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .grace_ns = 100, .cancel_grace_ns = 50, .compaction = null });
        defer e.deinit();
        for ([_][]const u8{ "quick", "obeys", "fails", "wins" }) |p| _ = try q.enqueue("t", p, .{ .max_attempts = 2 });
        const quick = try expectStart(&e, "quick");
        const obeys = try expectStart(&e, "obeys");
        const fails = try expectStart(&e, "fails");
        const wins = try expectStart(&e, "wins");
        _ = try q.enqueue("t", "new", .{});
        e.stop(100);
        try testing.expectEqual(@as(u64, 100), try expectStep(&e, .wait));
        e.complete(quick, {});
        _ = try expectFinished(&e, .done);
        e.complete(fails, error.Broken); // before its cancel: an ordinary failure
        _ = try expectFinished(&e, .retry);
        w.advance(100);
        try testing.expectEqual(obeys, try expectStep(&e, .cancel));
        try testing.expectEqual(wins, try expectStep(&e, .cancel));
        try testing.expectEqual(@as(u64, 50), try expectStep(&e, .wait));
        e.complete(obeys, error.Canceled);
        _ = try expectFinished(&e, .returned);
        e.complete(wins, {});
        _ = try expectFinished(&e, .done);
        try testing.expectEqual(root.Report{}, try expectStep(&e, .stopped));
        try testing.expectEqual(root.Report{}, try expectStep(&e, .stopped));
    }
    w.advance(10 * s_ns);
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .compaction = null });
    defer e.deinit();
    try testing.expectEqual(@as(u32, 1), (try expectStart(&e, "obeys")).job.attempt);
    try testing.expectEqual(@as(u32, 2), (try expectStart(&e, "fails")).job.attempt);
    _ = try expectStart(&e, "new");
    _ = try expectStep(&e, .wait);
}

test "shutdown: a handler that does not listen is left behind, its job given back, its late result dropped" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .grace_ns = 100, .cancel_grace_ns = 50, .compaction = null });
    defer e.deinit();
    const deaf = try q.enqueue("t", "deaf", .{});
    const just = try q.enqueue("t", "just", .{});
    const s = try expectStart(&e, "deaf");
    const j = try expectStart(&e, "just");
    e.stop(100);
    e.stop(1000); // cannot lengthen
    e.stop(10); // can shorten
    w.advance(10);
    try testing.expectEqual(s, try expectStep(&e, .cancel));
    try testing.expectEqual(j, try expectStep(&e, .cancel));
    w.advance(50);
    const f = try expectFinished(&e, .returned);
    try testing.expect(f.still_running);
    try testing.expectEqualStrings("deaf", f.job.payload);
    // `just` succeeds in the moment before it is given back: that counts.
    e.complete(j, {});
    const fj = try expectFinished(&e, .done);
    try testing.expect(!fj.still_running);
    try testing.expectEqual(root.Report{ .stuck = 1 }, try expectStep(&e, .stopped));
    try testing.expectEqual(@as(?jobqueue.Status, .ready), q.status(deaf));
    try testing.expectEqual(@as(?jobqueue.Status, null), q.status(just));
    // The handler still reads its job, then ends: nothing is written.
    try testing.expectEqualStrings("deaf", s.job.payload);
    const ops = w.sim.ops_seen;
    e.complete(s, {});
    try testing.expectEqual(ops, w.sim.ops_seen);
    try testing.expectEqual(@as(?jobqueue.Status, .ready), q.status(deaf));
}

test "shutdown keeps the reason: past its time limit is a failure, canceled by hand is removed" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var t = h("t");
    t.timeout_ns = 10;
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{ t, h("u") }, .grace_ns = 100, .cancel_grace_ns = 50, .compaction = null });
    defer e.deinit();
    const late = try q.enqueue("t", "late", .{});
    const gone = try q.enqueue("u", "gone", .{});
    _ = try expectStart(&e, "late");
    _ = try expectStart(&e, "gone");
    _ = try e.cancel(gone);
    w.advance(10);
    e.stop(0);
    _ = try expectStep(&e, .cancel);
    _ = try expectStep(&e, .cancel);
    w.advance(50);
    _ = try expectFinished(&e, .retry);
    _ = try expectFinished(&e, .removed);
    try testing.expectEqual(root.Report{ .stuck = 2 }, try expectStep(&e, .stopped));
    try testing.expectEqual(@as(?jobqueue.Status, .scheduled), q.status(late));
    try testing.expectEqual(@as(?jobqueue.Status, null), q.status(gone));
}

test "no task for a job: it goes back uncounted and nothing starts for a moment" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .compaction = null });
    defer e.deinit();
    const id = try q.enqueue("t", "x", .{ .max_attempts = 1 });
    e.startFailed(try expectStart(&e, "x"));
    const wait = try expectStep(&e, .wait);
    try testing.expectEqual(@as(?jobqueue.Status, .leased), q.status(id));
    w.advance(wait);
    const s = try expectStart(&e, "x");
    try testing.expectEqual(@as(u32, 1), s.job.attempt);
    try testing.expectEqual(@as(u64, 1), e.stats().started);
}

test "a slot whose job never started is free again, also when another job ends with it" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .concurrency = 2, .compaction = null });
    defer e.deinit();
    for ([_][]const u8{ "a", "b", "c" }) |p| _ = try q.enqueue("t", p, .{});
    const a = try expectStart(&e, "a");
    const b = try expectStart(&e, "b");
    e.startFailed(a);
    e.complete(b, {});
    w.advance(s_ns);
    _ = try expectFinished(&e, .done);
    _ = try expectStart(&e, "a");
    _ = try expectStart(&e, "c");
}

test "a crash while a handler runs counts the attempt, unless told not to" {
    for ([_]bool{ true, false }) |count| {
        var w: World = .init();
        defer w.deinit();
        const id = id: {
            var q = try w.open();
            defer q.close();
            break :id try q.enqueue("t", "boom", .{ .max_attempts = 3 });
        };
        for (1..4) |n| {
            var q = try w.open();
            defer q.close();
            var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .count_crashes = count, .compaction = null });
            defer e.deinit();
            const s = try expectStart(&e, "boom");
            try testing.expectEqual(@as(u32, if (count) @intCast(n) else 1), s.job.attempt);
            // The process dies here.
        }
        var q = try w.open();
        defer q.close();
        try testing.expectEqual(@as(?jobqueue.Status, if (count) .dead else .ready), q.status(id));
    }
}

test "a crash between the handler's success and the acknowledgement runs the job again" {
    var w: World = .init();
    defer w.deinit();
    {
        var q = try w.open();
        defer q.close();
        var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .compaction = null });
        defer e.deinit();
        _ = try q.enqueue("t", "x", .{});
        _ = try q.enqueue("t", "y", .{});
        const s = try expectStart(&e, "x");
        const y = try expectStart(&e, "y");
        w.sim.ops_until_crash = 0;
        e.complete(s, {});
        try expectTrouble(&e, .settling, error.Crashed);
        // Not told as done, and nothing else moves meanwhile.
        _ = try expectStep(&e, .wait);
        try testing.expectEqual(@as(u64, 0), e.stats().done);
        w.advance(s_ns);
        try expectTrouble(&e, .settling, error.Poisoned);
        // The end: the other handler's work cannot be written either.
        try testing.expectEqual(y, try expectStep(&e, .cancel));
        e.complete(y, error.Canceled);
        try testing.expectEqual(root.Report{ .unsettled = 2, .fatal = true }, try expectStep(&e, .stopped));
    }
    w.sim.reboot();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .compaction = null });
    defer e.deinit();
    try testing.expectEqual(@as(u32, 2), (try expectStart(&e, "x")).job.attempt);
    _ = try expectStart(&e, "y");
}

test "a charge that cannot be written: the handler is not started" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{h("t")}, .compaction = null });
    defer e.deinit();
    const id = try q.enqueue("t", "x", .{});
    w.sim.ops_until_crash = 0;
    try expectTrouble(&e, .starting, error.Crashed);
    try testing.expectEqual(@as(u64, 0), e.stats().started);
    w.advance(s_ns);
    // The lease goes back (that writes nothing), and the next try finds the
    // store poisoned.
    try expectTrouble(&e, .starting, error.Poisoned);
    const r = try expectStep(&e, .stopped);
    try testing.expect(r.fatal);
    _ = id;
}

test "compaction: by dead bytes, share and interval, and the store shrinks" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{
        .handlers = &.{h("t")},
        .compaction = .{ .min_dead_bytes = 2000, .min_interval_ns = 60 * s_ns },
    });
    defer e.deinit();
    const big: [600]u8 = @splat('x');
    _ = try q.enqueue("t", "later", .{ .delay_ns = 1 << 60 });
    var compactions: usize = 0;
    for (0..10) |_| {
        _ = try q.enqueue("t", &big, .{});
        while (true) switch (e.next()) {
            .start => |s| e.complete(s, {}),
            .event => {},
            .compact => |c| {
                compactions += 1;
                try testing.expect(q.db.deadBytes() >= 2000);
                _ = try expectStep(&e, .wait); // one at a time
                e.compacted(root.compact(&q.db, testing.allocator, c));
                try testing.expect(q.db.deadBytes() < 100);
            },
            .wait => break,
            else => return error.WrongStep,
        };
        w.advance(10 * s_ns);
    }
    // 100 s in all: at the first occasion and once more a minute later.
    try testing.expectEqual(@as(usize, 2), compactions);
    try testing.expectEqual(@as(usize, 1), q.totalCount());
    // Not while the store is mostly live jobs.
    w.advance(100 * s_ns);
    for (0..10) |_| _ = try q.enqueue("t", &big, .{ .delay_ns = 1 << 60 });
    while (true) switch (e.next()) {
        .wait => break,
        else => return error.WrongStep,
    };
}

test "compaction of a store of several files merges the sealed ones" {
    var w: World = .init();
    defer w.deinit();
    var o = w.options();
    o.store.max_file_size = 1000;
    var q = try Queue.open(testing.allocator, w.sim.storage(), "jobs", o);
    defer q.close();
    for (0..40) |_| {
        _ = try q.enqueue("t", "0123456789", .{});
        try q.ack((try q.dequeue(.{ .visibility_timeout_ns = 1 })).?);
    }
    const id = try q.enqueue("t", "live", .{});
    const before = q.db.deadBytes();
    try root.compact(&q.db, testing.allocator, .{});
    try testing.expect(q.db.deadBytes() < before);
    try testing.expectEqual(@as(?jobqueue.Status, .ready), q.status(id));
}

test "init refuses what cannot work" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    const gpa = testing.allocator;
    var zero = h("z");
    zero.max_running = 0;
    try testing.expectError(error.InvalidOptions, Engine.init(gpa, &q, .{ .handlers = &.{}, .concurrency = 0 }));
    try testing.expectError(error.InvalidOptions, Engine.init(gpa, &q, .{ .handlers = &.{}, .partition_max_running = 0 }));
    try testing.expectError(error.InvalidOptions, Engine.init(gpa, &q, .{ .handlers = &.{}, .max_parked = 0 }));
    try testing.expectError(error.InvalidOptions, Engine.init(gpa, &q, .{ .handlers = &.{zero} }));
    try testing.expectError(error.InvalidOptions, Engine.init(gpa, &q, .{ .handlers = &.{}, .fallback = zero }));
    try testing.expectError(error.DuplicateHandler, Engine.init(gpa, &q, .{ .handlers = &.{ h("a"), h("b"), h("a") } }));
    try testing.expectError(error.InvalidCron, Engine.init(gpa, &q, .{ .handlers = &.{}, .cron = &.{
        .{ .name = "ok", .expr = "* * * * *", .job_type = "t" },
        .{ .name = "bad", .expr = "nonsense", .job_type = "t" },
    } }));
}

test "one allocation fails, anywhere: no job is lost, none runs twice at once, all get done" {
    // The queue and the engine share the failing allocator.
    var hit: usize = 0;
    var clean = false;
    var fail_index: usize = 0;
    while (!clean) : (fail_index += 1) {
        var w: World = .init();
        defer w.deinit();
        var failing: testing.FailingAllocator = .init(testing.allocator, .{});
        const gpa = failing.allocator();
        var q = try Queue.open(gpa, w.sim.storage(), "jobs", w.options());
        defer q.close();
        var one = h("one");
        one.max_running = 1;
        var e: Engine = try .init(gpa, &q, .{ .handlers = &.{ one, h("t") }, .concurrency = 2, .partition_max_running = 1, .compaction = null, .cron = &.{
            .{ .name = "c", .expr = "* * * * *", .job_type = "t", .payload = "cron", .partition = "c" },
        } });
        defer e.deinit();
        for ([_][]const u8{ "one", "one", "t", "t", "nobody" }, 0..) |t, i|
            _ = try q.enqueue(t, t, .{ .partition = if (i % 2 == 0) "even" else "odd", .max_attempts = 1 });
        w.advance(60 * s_ns);

        failing.fail_index = failing.alloc_index + fail_index;
        clean = true;
        var done: usize = 0;
        for (0..200) |_| {
            switch (e.next()) {
                .start => |s| e.complete(s, {}),
                .event => |ev| switch (ev) {
                    .trouble => |t| {
                        try testing.expectEqual(error.OutOfMemory, t.err);
                        failing.fail_index = std.math.maxInt(usize);
                        clean = false;
                        hit += 1;
                    },
                    .finished => |f| done += @intFromBool(f.outcome == .done),
                    else => {},
                },
                .wait => {
                    if (q.totalCount() == q.deadLetterCount()) break;
                    // Not more than a second, or a second cron time comes.
                    w.advance(s_ns);
                },
                else => return error.WrongStep,
            }
        } else return error.NotFinished;
        try testing.expectEqual(@as(usize, 5), done); // four and the cron job
        try testing.expectEqual(@as(usize, 1), q.deadLetterCount()); // "nobody"
        try testing.expectEqual(@as(usize, 0), q.leasedCount());
    }
    try testing.expect(hit > 20);
}

fn limited(job_type: []const u8, starts: u32, period_ns: u64, burst: u32) root.Handler {
    var handler = h(job_type);
    handler.rate = .{ .starts = starts, .period_ns = period_ns, .burst = burst };
    return handler;
}

test "rate: a type over its limit stays in the queue, and nothing else waits for it" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var e: Engine = try .init(testing.allocator, &q, .{
        .handlers = &.{ limited("slow", 1, 10 * s_ns, 2), limited("fast", 1, s_ns, 1), h("free") },
        .partition_max_running = 1,
        .compaction = null,
        .max_wait_ns = std.math.maxInt(u64),
    });
    defer e.deinit();
    var slow: [3]JobId = undefined;
    for (&slow) |*id| id.* = try q.enqueue("slow", "s", .{ .partition = "p" });
    _ = try q.enqueue("fast", "f1", .{ .partition = "p" });
    _ = try q.enqueue("fast", "f2", .{ .partition = "p" });
    _ = try q.enqueue("free", "x", .{ .partition = "p" });
    // The burst of two, one after the other (the partition takes one).
    for (0..2) |_| {
        e.complete(try expectStart(&e, "s"), {});
        _ = try expectFinished(&e, .done);
    }
    // The third "slow" is older than the rest, and they pass it.
    e.complete(try expectStart(&e, "f1"), {});
    _ = try expectFinished(&e, .done);
    const x = try expectStart(&e, "x");
    // Both types wait: the sooner of the two ("fast", 1 s).
    try testing.expectEqual(s_ns, (try expectStep(&e, .wait)));
    e.complete(x, {});
    _ = try expectFinished(&e, .done);
    try testing.expectEqual(s_ns, (try expectStep(&e, .wait)));
    try testing.expectEqual(@as(?jobqueue.Status, .ready), q.status(slow[2]));
    try testing.expectEqual(@as(u32, 0), e.stats().parked);
    w.advance(s_ns - 1);
    try testing.expectEqual(@as(u64, 1), (try expectStep(&e, .wait)));
    w.advance(1);
    e.complete(try expectStart(&e, "f2"), {});
    _ = try expectFinished(&e, .done);
    // "fast" has no job left: no timer for it, only for "slow".
    try testing.expectEqual(9 * s_ns, (try expectStep(&e, .wait)));
    w.advance(9 * s_ns);
    const last = try expectStart(&e, "s");
    // No attempt was used by the waiting.
    try testing.expectEqual(@as(u32, 1), last.job.attempt);
    e.complete(last, {});
    _ = try expectFinished(&e, .done);
    // Nothing waits: no timer at all.
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), (try expectStep(&e, .wait)));
}

test "rate: a type at its max_running is left in the queue, not parked; a start without a task is given back" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var one = limited("a", 1, s_ns, 2);
    one.max_running = 1;
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{ one, h("t") }, .compaction = null });
    defer e.deinit();
    _ = try q.enqueue("a", "1", .{});
    _ = try q.enqueue("a", "2", .{});
    const s1 = try expectStart(&e, "1");
    _ = try expectStep(&e, .wait);
    try testing.expectEqual(@as(u32, 0), e.stats().parked);
    try testing.expectEqual(@as(usize, 1), q.leasedCount());
    e.complete(s1, {});
    _ = try expectFinished(&e, .done);
    // The second of the burst; it gets no task, three times over.
    for (0..3) |_| {
        e.startFailed(try expectStart(&e, "2"));
        while (e.next() == .event) {}
        w.advance(100 * std.time.ns_per_ms);
    }
    // The token was given back each time: the job starts without a new period.
    _ = try expectStart(&e, "2");
}

test "rate: no more starts in any window than the rate allows, and every job runs" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    const types = [_][]const u8{ "a", "b", "c" };
    const rates = [_]root.Rate{ .{ .starts = 3, .period_ns = s_ns }, .{ .starts = 1, .period_ns = 2 * s_ns, .burst = 4 }, .{ .starts = 10, .period_ns = s_ns, .burst = 2 } };
    var handlers: [3]root.Handler = undefined;
    for (&handlers, types, rates) |*handler, name, r| {
        handler.* = h(name);
        handler.rate = r;
    }
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &handlers, .compaction = null, .max_wait_ns = std.math.maxInt(u64), .concurrency = 3 });
    defer e.deinit();
    var prng: std.Random.DefaultPrng = .init(5);
    const r = prng.random();
    var starts: [3]std.ArrayList(u64) = @splat(.empty);
    defer for (&starts) |*list| list.deinit(testing.allocator);
    var queued: usize = 0;
    var done: usize = 0;
    var steps: usize = 0;
    while (done < 120) : (steps += 1) {
        // No busy loop: far fewer steps than this are needed.
        try testing.expect(steps < 2000);
        if (queued < 120 and r.boolean()) {
            _ = try q.enqueue(types[r.uintLessThan(usize, 3)], "", .{});
            queued += 1;
        }
        switch (e.next()) {
            .start => |s| {
                const i = s.job.job_type[0] - 'a';
                try starts[i].append(testing.allocator, w.mono.clock().nowFn(w.mono.clock().ctx));
                e.complete(s, {});
            },
            .event => |ev| done += @intFromBool(ev == .finished),
            .wait => |ns| {
                if (queued < 120) {
                    w.advance(r.uintLessThan(u64, s_ns));
                } else {
                    // Something waits for its rate, so there is a timer.
                    try testing.expect(ns != std.math.maxInt(u64));
                    w.advance(ns);
                }
            },
            else => return error.TestUnexpectedResult,
        }
    }
    for (&starts, rates) |list, rate| {
        const interval = (rate.period_ns - 1) / rate.starts + 1;
        for (list.items, 0..) |from, i| for (list.items[i..], 0..) |to, n| {
            try testing.expect(n + 1 <= rate.burst + (to - from) / interval);
        };
        try testing.expect(list.items.len > 20);
    }
}

test "the dead letter says what the last failure was" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    var timed = h("timed");
    timed.timeout_ns = s_ns;
    var e: Engine = try .init(testing.allocator, &q, .{ .handlers = &.{ h("t"), timed }, .unknown = .dead, .compaction = null });
    defer e.deinit();
    const failed = try q.enqueue("t", "1", .{ .max_attempts = 1 });
    e.complete(try expectStart(&e, "1"), error.ConnectionRefused);
    _ = try expectFinished(&e, .dead);
    const skipped = try q.enqueue("t", "2", .{});
    e.complete(try expectStart(&e, "2"), error.SkipRetry);
    _ = try expectFinished(&e, .dead);
    const late = try q.enqueue("timed", "3", .{ .max_attempts = 1 });
    const slot = try expectStart(&e, "3");
    w.advance(s_ns);
    _ = try expectStep(&e, .cancel);
    e.complete(slot, error.Canceled);
    _ = try expectFinished(&e, .dead);
    const unknown = try q.enqueue("nobody", "4", .{});
    _ = try expectFinished(&e, .dead);

    const dead = try q.deadLetterList(testing.allocator);
    defer Queue.freeDeadLetterList(testing.allocator, dead);
    try testing.expectEqual(@as(usize, 4), dead.len);
    var seen: usize = 0;
    for (dead) |d| {
        const want: []const u8 = if (d.id == failed) "ConnectionRefused" else if (d.id == skipped) "SkipRetry" else if (d.id == late) "Timeout" else "UnknownJobType";
        try testing.expectEqualStrings(want, d.last_error);
        seen += @intFromBool(d.id == unknown);
    }
    try testing.expectEqual(@as(usize, 1), seen);
}

test "rate: refused options" {
    var w: World = .init();
    defer w.deinit();
    var q = try w.open();
    defer q.close();
    const gpa = testing.allocator;
    for ([_]root.Handler{ limited("a", 0, s_ns, 1), limited("a", 1, 0, 1), limited("a", 1, s_ns, 0) }) |bad| {
        try testing.expectError(error.InvalidOptions, Engine.init(gpa, &q, .{ .handlers = &.{bad} }));
    }
    try testing.expectError(error.InvalidOptions, Engine.init(gpa, &q, .{ .handlers = &.{}, .fallback = limited("", 1, s_ns, 1) }));
    // The largest values do not overflow.
    var e: Engine = try .init(gpa, &q, .{ .handlers = &.{limited("a", 1, std.math.maxInt(u64), std.math.maxInt(u32))}, .compaction = null });
    defer e.deinit();
    _ = try q.enqueue("a", "1", .{});
    e.complete(try expectStart(&e, "1"), {});
}
