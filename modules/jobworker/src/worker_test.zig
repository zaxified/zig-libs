// SPDX-License-Identifier: MIT

//! The worker with real tasks. Time limits and graces run on a clock moved by
//! hand (`poke` tells the worker), so no test waits for one to pass.

const std = @import("std");
const jobqueue = @import("jobqueue");
const kv = @import("kv");
const root = @import("root.zig");
const support = @import("engine_test.zig");
const testing = std.testing;
const Io = std.Io;
const Worker = root.Worker;
const Job = root.Job;
const Handler = root.Handler;
const Queue = jobqueue.Queue;
const JobId = jobqueue.JobId;
const World = support.World;

const io = testing.io;
const gpa = testing.allocator;

/// Counts up; `until` waits for a count.
const Gate = struct {
    n: std.atomic.Value(u32) = .init(0),

    fn add(g: *Gate) void {
        _ = g.n.fetchAdd(1, .release);
        io.futexWake(u32, &g.n.raw, std.math.maxInt(u32));
    }
    fn until(g: *Gate, n: u32) Io.Cancelable!void {
        while (true) {
            const now = g.n.load(.acquire);
            if (now >= n) return;
            try io.futexWait(u32, &g.n.raw, now);
        }
    }
    fn untilUncancelable(g: *Gate, n: u32) void {
        while (true) {
            const now = g.n.load(.acquire);
            if (now >= n) return;
            io.futexWaitUncancelable(u32, &g.n.raw, now);
        }
    }
};

const Bench = struct {
    worker: *Worker = undefined,
    started: Gate = .{},
    /// Handlers that wait go on when it is open.
    open: Gate = .{},
    ended: Gate = .{},
    canceled: std.atomic.Value(u32) = .init(0),
    sum: std.atomic.Value(u64) = .init(0),

    fn add(b: *Bench, job: *Job) anyerror!void {
        // From the arena, so that a wrong life time of it shows.
        const copy = try job.arena.dupe(u8, job.payload);
        _ = b.sum.fetchAdd(try std.fmt.parseInt(u64, copy, 10), .monotonic);
        b.ended.add();
    }
    fn wait(b: *Bench, job: *Job) anyerror!void {
        b.started.add();
        defer b.ended.add();
        b.open.until(1) catch |err| {
            if (!job.isCanceled()) return error.CancelFlagMissing;
            _ = b.canceled.fetchAdd(1, .monotonic);
            return err;
        };
    }
    fn deaf(b: *Bench, _: *Job) anyerror!void {
        b.started.add();
        b.open.untilUncancelable(1);
        b.ended.add();
    }
    /// 5 enqueues 4 and so on.
    fn chain(b: *Bench, job: *Job) anyerror!void {
        const n = try std.fmt.parseInt(u32, job.payload, 10);
        if (n > 0) {
            var buf: [8]u8 = undefined;
            _ = try b.worker.enqueue("chain", try std.mem.print(&buf, "{d}", .{n - 1}), .{});
        }
        b.ended.add();
    }
    fn failTwice(b: *Bench, job: *Job) anyerror!void {
        if (job.attempt < 3) return error.NotYet;
        b.ended.add();
    }
    /// Uses the queue after its own cancel arrived.
    fn enqueueWhenCanceled(b: *Bench, _: *Job) anyerror!void {
        b.started.add();
        b.open.until(1) catch |err| {
            // Pending again: the enqueue below runs in a canceled task.
            io.recancel();
            _ = try b.worker.enqueue("add", "7", .{});
            try testing.expectError(error.Canceled, io.checkCancel());
            return err;
        };
    }
};

fn handlers(b: *Bench) [6]Handler {
    return .{
        .of("add", b, Bench.add),             .of("wait", b, Bench.wait),
        .of("deaf", b, Bench.deaf),           .of("chain", b, Bench.chain),
        .of("failTwice", b, Bench.failTwice), .of("enqueueWhenCanceled", b, Bench.enqueueWhenCanceled),
    };
}

fn start(w: *Worker) !Io.Future(root.RunError!root.Report) {
    return io.concurrent(Worker.run, .{w});
}

test "jobs from the caller and from handlers are done, on a real clock" {
    var sim: kv.SimStorage = .init(gpa);
    defer sim.deinit();
    var q = try Queue.open(gpa, sim.storage(), "jobs", .{ .backoff_base_ns = 1000 });
    defer q.close();
    var b: Bench = .{};
    var w: Worker = try .init(gpa, io, &q, .{ .handlers = &handlers(&b), .concurrency = 4 });
    defer w.deinit();
    b.worker = &w;
    var run = try start(&w);
    errdefer _ = run.cancel(io) catch {};
    var buf: [8]u8 = undefined;
    for (1..51) |i| _ = try w.enqueue("add", try std.mem.print(&buf, "{d}", .{i}), .{});
    _ = try w.enqueue("chain", "9", .{});
    _ = try w.enqueue("failTwice", "", .{});
    try b.ended.until(50 + 10 + 1);
    w.stop();
    try testing.expectEqual(root.Report{}, try run.await(io));
    try testing.expectEqual(@as(u64, 50 * 51 / 2), b.sum.raw);
    try testing.expectEqual(@as(usize, 0), q.totalCount());
    const st = w.stats();
    try testing.expectEqual(@as(u64, 61), st.done);
    try testing.expectEqual(@as(u64, 2), st.failed);
    try testing.expectError(error.AlreadyRun, w.run());
}

test "the time limit cancels a waiting handler, `cancel` removes its job, the hooks may call the worker" {
    var world: World = .init();
    defer world.deinit();
    var q = try world.open();
    defer q.close();
    var b: Bench = .{};
    const Log = struct {
        worker: *Worker = undefined,
        retried: Gate = .{},
        removed: Gate = .{},
        timed_out: u32 = 0,
        running_seen: u32 = 0,
        fn on(l: *@This(), ev: root.Event) void {
            switch (ev) {
                .started => l.running_seen = @max(l.running_seen, l.worker.stats().running),
                .finished => |f| {
                    l.timed_out += @intFromBool(f.timed_out);
                    if (f.outcome == .retry) l.retried.add();
                    if (f.outcome == .removed) l.removed.add();
                },
                else => {},
            }
        }
    };
    var log: Log = .{};
    var w: Worker = try .init(gpa, io, &q, .{ .handlers = &handlers(&b), .timeout_ns = 100, .hooks = .of(&log, Log.on) });
    defer w.deinit();
    b.worker = &w;
    log.worker = &w;
    var run = try start(&w);
    errdefer _ = run.cancel(io) catch {};
    const slow = try w.enqueue("wait", "", .{});
    try b.started.until(1);
    world.advance(100);
    w.poke();
    try log.retried.until(1);
    try testing.expectEqual(@as(u32, 1), b.canceled.raw);
    {
        const raw = try w.lockQueue();
        defer w.unlockQueue();
        try testing.expectEqual(@as(?jobqueue.Status, .scheduled), raw.status(slow));
    }
    const gone = try w.enqueue("wait", "", .{});
    try b.started.until(2);
    try testing.expectEqual(root.CancelResult.canceling, try w.cancel(gone));
    try log.removed.until(1);
    try testing.expectEqual(root.CancelResult.not_found, try w.cancel(gone));
    try testing.expectEqual(root.CancelResult.removed, try w.cancel(slow));
    w.stop();
    _ = try run.await(io);
    try testing.expectEqual(@as(u32, 1), log.timed_out);
    try testing.expect(log.running_seen >= 1);
    try testing.expectEqual(@as(usize, 0), q.totalCount());
}

test "stop: a handler that obeys gives its job back; one that does not is left, and deinit waits for it" {
    var world: World = .init();
    defer world.deinit();
    var q = try world.open();
    var q_open = true;
    defer if (q_open) q.close();
    var b: Bench = .{};
    var w: Worker = try .init(gpa, io, &q, .{ .handlers = &handlers(&b), .cancel_grace_ns = 50 });
    var w_live = true;
    defer if (w_live) {
        b.open.add();
        w.deinit();
    };
    b.worker = &w;
    const obeys = try w.enqueue("wait", "", .{});
    const deaf = try w.enqueue("deaf", "", .{});
    var run = try start(&w);
    try b.started.until(2);
    w.stopWithin(0);
    try b.ended.until(1);
    // The handler says so a moment before it returns, and what the worker
    // knows of is the return: a grace that ended in between would count the
    // obedient one as stuck too, which is true of that moment (seen once
    // under load, 2027-01-01).
    while (w.stats().running != 1) try io.sleep(.fromMilliseconds(1), .awake);
    // The clock moves only now, so the worker saw the obedient one end
    // first; that gives the job back.
    world.advance(50);
    w.poke();
    const report = try run.await(io);
    try testing.expectEqual(@as(u32, 1), report.stuck);
    try testing.expectEqual(@as(u32, 0), report.unsettled);
    try testing.expectEqual(@as(?jobqueue.Status, .ready), q.status(obeys));
    try testing.expectEqual(@as(?jobqueue.Status, .ready), q.status(deaf));
    // Nothing here uses the queue any more: it may go.
    try testing.expectError(error.Stopped, w.enqueue("add", "1", .{}));
    try testing.expectError(error.Stopped, w.cancel(obeys));
    try testing.expectError(error.Stopped, w.lockQueue());
    try testing.expectError(error.Stopped, w.addCron(.{ .name = "c", .expr = "* * * * *", .job_type = "add" }));
    try testing.expectError(error.Stopped, w.removeCron("c"));
    w.stop();
    // The queue may go while the handler still runs.
    q.close();
    q_open = false;
    try testing.expectEqual(@as(u32, 1), b.ended.n.load(.acquire));
    b.open.add();
    w.deinit();
    w_live = false;
    try testing.expectEqual(@as(u32, 2), b.ended.n.load(.acquire));
}

test "canceling the task of `run` is a shutdown without a grace, and the cancel is not swallowed" {
    var world: World = .init();
    defer world.deinit();
    var q = try world.open();
    defer q.close();
    var b: Bench = .{};
    var w: Worker = try .init(gpa, io, &q, .{ .handlers = &handlers(&b) });
    defer w.deinit();
    b.worker = &w;
    const id = try w.enqueue("wait", "", .{});
    const outer = struct {
        fn f(worker: *Worker) !bool {
            _ = try worker.run();
            io.checkCancel() catch return true;
            return false;
        }
    };
    var run = try io.concurrent(outer.f, .{&w});
    try b.started.until(1);
    try testing.expect(try run.cancel(io));
    try testing.expectEqual(@as(?jobqueue.Status, .ready), q.status(id));
    try testing.expectEqual(root.Report{}, w.report);
    try testing.expectEqual(@as(u32, 1), b.canceled.raw);
}

test "a caller that blocked its cancel is not stopped by one" {
    var world: World = .init();
    defer world.deinit();
    var q = try world.open();
    defer q.close();
    var b: Bench = .{};
    var w: Worker = try .init(gpa, io, &q, .{ .handlers = &handlers(&b) });
    defer w.deinit();
    b.worker = &w;
    _ = try w.enqueue("wait", "", .{});
    const f = struct {
        fn outer(worker: *Worker) !bool {
            const old = io.swapCancelProtection(.blocked);
            const report = worker.run();
            _ = io.swapCancelProtection(old);
            try testing.expectEqual(root.Report{}, try report);
            io.checkCancel() catch return true;
            return false;
        }
        const Run = @typeInfo(@TypeOf(outer)).@"fn".return_type.?;
        fn cancel(run: *Io.Future(Run)) Run {
            return run.cancel(io);
        }
    };
    var run = try io.concurrent(f.outer, .{&w});
    try b.started.until(1);
    var canceler = try io.concurrent(f.cancel, .{&run});
    // Time for the cancel to arrive where it must not. It bounds nothing from above.
    try io.sleep(.fromMilliseconds(30), .awake);
    try testing.expectEqual(@as(u32, 0), b.canceled.load(.monotonic));
    try testing.expectEqual(@as(u32, 1), w.stats().running);
    b.open.add();
    try b.ended.until(1);
    w.stop();
    try testing.expect(try canceler.await(io));
    try testing.expectEqual(@as(usize, 0), q.totalCount());
}

test "a canceled handler can still enqueue: the cancel does not reach the store" {
    // Real files: only there a write is a point where a cancel arrives.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs: kv.FsStorage = .init(io, tmp.dir);
    var q = try Queue.open(gpa, fs.storage(), "jobs", .{});
    defer q.close();
    var b: Bench = .{};
    var w: Worker = try .init(gpa, io, &q, .{ .handlers = &handlers(&b) });
    defer w.deinit();
    b.worker = &w;
    var run = try start(&w);
    errdefer _ = run.cancel(io) catch {};
    const id = try w.enqueue("enqueueWhenCanceled", "", .{});
    try b.started.until(1);
    _ = try w.cancel(id);
    try b.ended.until(1); // the job it enqueued
    w.stop();
    try testing.expectEqual(root.Report{}, try run.await(io));
    try testing.expectEqual(@as(u64, 7), b.sum.raw);
    try testing.expectEqual(@as(usize, 0), q.totalCount());
}

test "compaction runs beside the handlers, on files, and the queue opens again" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs: kv.FsStorage = .init(io, tmp.dir);
    const Log = struct {
        compacted: Gate = .{},
        fn on(l: *@This(), ev: root.Event) void {
            if (ev == .compacted) l.compacted.add();
        }
    };
    var log: Log = .{};
    {
        var q = try Queue.open(gpa, fs.storage(), "jobs", .{ .store = .{ .sync = .none } });
        defer q.close();
        var b: Bench = .{};
        var w: Worker = try .init(gpa, io, &q, .{
            .handlers = &handlers(&b),
            .compaction = .{ .min_dead_bytes = 1, .min_dead_percent = 1, .min_interval_ns = 0 },
            .hooks = .of(&log, Log.on),
        });
        defer w.deinit();
        b.worker = &w;
        var run = try start(&w);
        errdefer _ = run.cancel(io) catch {};
        _ = try w.enqueue("add", "1", .{ .delay_ns = 1 << 60 });
        var n: u32 = 0;
        while (log.compacted.n.load(.acquire) < 3 or n < 100) : (n += 1) {
            _ = try w.enqueue("add", "1", .{});
            try b.ended.until(n + 1);
        }
        w.stop();
        _ = try run.await(io);
        try testing.expectEqual(@as(u64, n), b.sum.raw);
    }
    var q = try Queue.open(gpa, fs.storage(), "jobs", .{});
    defer q.close();
    try testing.expectEqual(@as(usize, 1), q.totalCount());
}

test "a store that fails ends the run with an error and says how many jobs run again" {
    var world: World = .init();
    defer world.deinit();
    var q = try world.open();
    defer q.close();
    var b: Bench = .{};
    const Log = struct {
        trouble: Gate = .{},
        fn on(l: *@This(), ev: root.Event) void {
            if (ev == .trouble) l.trouble.add();
        }
    };
    var log: Log = .{};
    var w: Worker = try .init(gpa, io, &q, .{ .handlers = &handlers(&b), .hooks = .of(&log, Log.on) });
    defer w.deinit();
    b.worker = &w;
    _ = try w.enqueue("wait", "", .{});
    var run = try start(&w);
    try b.started.until(1);
    {
        _ = try w.lockQueue();
        defer w.unlockQueue();
        world.sim.ops_until_crash = 0;
    }
    b.open.add();
    try log.trouble.until(1);
    world.advance(support.s_ns);
    w.poke();
    try testing.expectError(error.StoreFailed, run.await(io));
    try testing.expectEqual(root.Report{ .unsettled = 1, .fatal = true }, w.report);
}

test "an Io without concurrency is an error, not a hang" {
    var world: World = .init();
    defer world.deinit();
    var q = try world.open();
    defer q.close();
    var w: Worker = try .init(gpa, Io.Threaded.global_single_threaded.io(), &q, .{ .handlers = &.{} });
    defer w.deinit();
    try testing.expectError(error.ConcurrencyUnavailable, w.run());
}

test "an Io with few tasks: jobs that find none wait, and all are done" {
    var threaded: Io.Threaded = .init(gpa, .{ .concurrent_limit = .limited(2) });
    defer threaded.deinit();
    var sim: kv.SimStorage = .init(gpa);
    defer sim.deinit();
    var q = try Queue.open(gpa, sim.storage(), "jobs", .{});
    defer q.close();
    var b: Bench = .{};
    var w: Worker = try .init(gpa, threaded.io(), &q, .{ .handlers = &handlers(&b), .concurrency = 8 });
    defer w.deinit();
    b.worker = &w;
    for (0..12) |_| _ = try w.enqueue("add", "1", .{ .max_attempts = 1 });
    var run = try start(&w);
    try b.ended.until(12);
    w.stop();
    _ = try run.await(io);
    try testing.expectEqual(@as(u64, 12), w.stats().done);
}

test "cron and pause through the worker" {
    var world: World = .init();
    defer world.deinit();
    var q = try world.open();
    defer q.close();
    var b: Bench = .{};
    var w: Worker = try .init(gpa, io, &q, .{ .handlers = &handlers(&b) });
    defer w.deinit();
    b.worker = &w;
    var run = try start(&w);
    errdefer _ = run.cancel(io) catch {};
    try w.addCron(.{ .name = "tick", .expr = "* * * * *", .job_type = "add", .payload = "3" });
    try w.setPartitionPaused("p", true);
    _ = try w.enqueue("add", "100", .{ .partition = "p" });
    world.advance(60 * support.s_ns);
    w.poke();
    try b.ended.until(1);
    try testing.expectEqual(@as(u64, 3), b.sum.load(.monotonic));
    try testing.expect(try w.removeCron("tick"));
    try testing.expect(!try w.removeCron("tick"));
    w.setPaused(true);
    try w.setPartitionPaused("p", false);
    w.setPaused(false);
    try b.ended.until(2);
    try testing.expectEqual(@as(u64, 103), b.sum.load(.monotonic));
    w.stop();
    _ = try run.await(io);
}
