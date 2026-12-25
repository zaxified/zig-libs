// SPDX-License-Identifier: MIT

//! Random runs of the engine against a model: jobs, results, cancels, clock
//! jumps, shutdowns, processes that die and stores that fail at any write.
//! The clocks are moved by hand, so hours pass in milliseconds.
//!
//! What the model holds the engine to:
//!  - no job runs twice at the same time, no cap is exceeded;
//!  - a job told as done, dead or removed never starts again;
//!  - no job is lost: every accepted one ends done, dead or removed;
//!  - each due time of the schedule gets exactly one job.

const std = @import("std");
const jobqueue = @import("jobqueue");
const root = @import("root.zig");
const support = @import("engine_test.zig");
const testing = std.testing;
const Engine = root.Engine;
const Slot = root.Slot;
const Queue = jobqueue.Queue;
const JobId = jobqueue.JobId;
const World = support.World;

const gpa = testing.allocator;
const min: i64 = std.time.ns_per_min;
const cron_step = 10 * min;
const max_attempts_all: u32 = 4;
const partitions = [_][]const u8{ "", "p", "q" };
const partition_cap = 3;
const capped_cap = 2;

const Job = struct {
    id: ?JobId,
    /// Told to be: done, dead, removed.
    state: enum { live, done, dead, removed } = .live,
    running: bool = false,
    /// A write about its end failed: the store may or may not have it.
    maybe_gone: bool = false,
    /// Its enqueue failed: it may or may not exist.
    maybe_there: bool = false,
    max_attempts: u32,
    cron_due: ?i64 = null,
};

const Running = struct { slot: *Slot, job: usize, canceled: bool = false, deaf: bool };

const Reach = struct {
    starts: usize = 0,
    done: usize = 0,
    dead: usize = 0,
    removed: usize = 0,
    snoozed: usize = 0,
    returned: usize = 0,
    timeouts: usize = 0,
    stuck: usize = 0,
    crashes: usize = 0,
    kills: usize = 0,
    stops: usize = 0,
    parked: usize = 0,
    cron: usize = 0,
    rerun_after_success: usize = 0,
    maybe_enqueued: usize = 0,
    full: usize = 0,
};

const Sim = struct {
    w: World,
    r: std.Random,
    reach: *Reach,
    q: Queue = undefined,
    e: Engine = undefined,
    jobs: std.ArrayList(Job) = .empty,
    running: std.ArrayList(Running) = .empty,
    dues: std.AutoArrayHashMapUnmanaged(i64, usize) = .empty,
    chaos: bool = true,

    fn unused(_: ?*anyopaque, _: *root.Job) anyerror!void {
        unreachable;
    }

    fn due(_: ?*anyopaque, due_ns: i64, out: *std.Io.Writer) std.Io.Writer.Error!void {
        try out.print("c{d}", .{due_ns});
    }

    fn openStore(s: *Sim) !void {
        s.q = try s.w.open();
        errdefer s.q.close();
        s.e = try .init(gpa, &s.q, .{
            .handlers = &.{
                .{ .job_type = "a", .func = unused, .timeout_ns = 60 * support.s_ns },
                .{ .job_type = "capped", .func = unused, .max_running = capped_cap },
                .{ .job_type = "cron", .func = unused },
            },
            .concurrency = 5,
            .partition_max_running = partition_cap,
            .max_parked = 2,
            .compaction = .{ .min_dead_bytes = 4000, .min_interval_ns = @intCast(min) },
            .cron = &.{.{ .name = "c", .expr = "*/10 * * * *", .job_type = "cron", .payload_fn = due, .missed = .all, .max_catch_up = 1000, .max_attempts = max_attempts_all }},
            .max_wait_ns = 3600 * support.s_ns,
        });
    }

    /// The process ends, however it does. Handlers die with it.
    fn die(s: *Sim) void {
        for (s.running.items) |run| s.jobs.items[run.job].running = false;
        s.running.clearRetainingCapacity();
        s.e.deinit();
        s.q.close();
    }

    fn reopen(s: *Sim) !void {
        s.die();
        if (s.w.sim.crashed or s.w.sim.ops_until_crash != null) s.w.sim.reboot();
        try s.openStore();
    }

    fn enqueue(s: *Sim) !void {
        const n = s.jobs.items.len;
        var buf: [24]u8 = undefined;
        const payload = std.mem.print(&buf, "{d}", .{n}) catch unreachable;
        const t = ([_][]const u8{ "a", "a", "capped", "capped", "nobody" })[s.r.uintLessThan(usize, 5)];
        const max = s.r.intRangeAtMost(u32, 1, max_attempts_all);
        try s.jobs.append(gpa, .{ .id = null, .max_attempts = max });
        const j = &s.jobs.items[n];
        j.id = s.q.enqueue(t, payload, .{
            .partition = partitions[s.r.uintLessThan(usize, partitions.len)],
            .priority = s.r.enumValue(jobqueue.Priority),
            .max_attempts = max,
            .delay_ns = if (s.r.boolean()) 0 else s.r.uintLessThan(u64, 100 * support.s_ns),
        }) catch |err| {
            try testing.expect(err == error.Crashed or err == error.Poisoned);
            j.maybe_there = true;
            s.reach.maybe_enqueued += 1;
            return;
        };
    }

    fn cancel(s: *Sim) !void {
        if (s.jobs.items.len == 0) return;
        const j = &s.jobs.items[s.r.uintLessThan(usize, s.jobs.items.len)];
        const id = j.id orelse return;
        const result = s.e.cancel(id) catch |err| {
            try testing.expect(err == error.Crashed or err == error.Poisoned);
            j.maybe_gone = true;
            j.state = .live;
            return;
        };
        switch (result) {
            .removed => {
                try testing.expect(!j.running and (j.state == .live or j.state == .dead));
                j.state = .removed;
                s.reach.removed += 1;
            },
            .canceling => j.maybe_gone = true,
            .not_found => try testing.expect(j.state == .done or j.state == .removed or j.maybe_gone),
        }
    }

    fn requeue(s: *Sim) !void {
        const list = try s.q.deadLetterList(gpa);
        defer Queue.freeDeadLetterList(gpa, list);
        if (list.len == 0) return;
        const dl = list[s.r.uintLessThan(usize, list.len)];
        const j = &s.jobs.items[try s.find(dl.payload, dl.id)];
        if (s.q.requeueDead(dl.id, .{})) |ok| {
            try testing.expect(ok);
        } else |err| try testing.expect(err == error.Crashed or err == error.Poisoned);
        j.state = .live;
    }

    /// The model's job for a payload; a cron run is met here first.
    fn find(s: *Sim, payload: []const u8, id: JobId) !usize {
        if (payload[0] == 'c') return s.cronJob(try std.fmt.parseInt(i64, payload[1..], 10), id);
        const n = try std.fmt.parseInt(usize, payload, 10);
        const j = &s.jobs.items[n];
        if (j.maybe_there) {
            j.maybe_there = false;
            j.id = id;
        }
        try testing.expectEqual(@as(?JobId, id), j.id);
        return n;
    }

    fn cronJob(s: *Sim, t: i64, id: JobId) !usize {
        try testing.expectEqual(@as(i64, 0), @mod(t, cron_step));
        const got = try s.dues.getOrPut(gpa, t);
        if (!got.found_existing) {
            got.value_ptr.* = s.jobs.items.len;
            try s.jobs.append(gpa, .{ .id = id, .max_attempts = max_attempts_all, .cron_due = t });
        }
        // Exactly one job for a due time.
        try testing.expectEqual(@as(?JobId, id), s.jobs.items[got.value_ptr.*].id);
        return got.value_ptr.*;
    }

    fn started(s: *Sim, slot: *Slot) !void {
        const n = try s.find(slot.job.payload, slot.job.id);
        const j = &s.jobs.items[n];
        try testing.expect(!j.running);
        try testing.expectEqual(.live, j.state);
        try testing.expect(slot.job.attempt >= 1 and slot.job.attempt <= j.max_attempts);
        if (j.maybe_gone) s.reach.rerun_after_success += 1;
        j.maybe_gone = false;
        j.running = true;
        try s.running.append(gpa, .{ .slot = slot, .job = n, .deaf = s.chaos and s.r.uintLessThan(u8, 6) == 0 });
        s.reach.starts += 1;
        if (s.running.items.len == 5) s.reach.full += 1;

        var capped: usize = 0;
        var in_partition: usize = 0;
        for (s.running.items) |run| {
            capped += @intFromBool(std.mem.eql(u8, run.slot.job.job_type, "capped"));
            in_partition += @intFromBool(std.mem.eql(u8, run.slot.job.partition, slot.job.partition));
        }
        try testing.expect(s.running.items.len <= 5);
        try testing.expect(capped <= capped_cap);
        try testing.expect(in_partition <= partition_cap);
    }

    fn finished(s: *Sim, f: root.Finished) !void {
        const j = &s.jobs.items[try s.find(f.job.payload, f.job.id)];
        try testing.expectEqual(.live, j.state);
        if (f.still_running) {
            // Left behind: from here on its handler is on its own.
            const i = for (s.running.items, 0..) |run, i| {
                if (&run.slot.job == f.job) break i;
            } else return error.NotRunning;
            _ = s.running.swapRemove(i);
            s.reach.stuck += 1;
        }
        j.running = false;
        s.reach.timeouts += @intFromBool(f.timed_out);
        const there = s.q.status(f.job.id);
        switch (f.outcome) {
            .done => {
                try testing.expectEqual(@as(?anyerror, null), f.err);
                try testing.expectEqual(@as(?jobqueue.Status, null), there);
                j.state = .done;
                s.reach.done += 1;
            },
            .dead => {
                try testing.expectEqual(@as(?jobqueue.Status, .dead), there);
                j.state = .dead;
                s.reach.dead += 1;
            },
            .removed => {
                try testing.expectEqual(@as(?jobqueue.Status, null), there);
                j.state = .removed;
                s.reach.removed += 1;
            },
            .retry, .snoozed, .returned => {
                try testing.expect(there == .ready or there == .scheduled);
                j.maybe_gone = false;
                s.reach.snoozed += @intFromBool(f.outcome == .snoozed);
                s.reach.returned += @intFromBool(f.outcome == .returned);
            },
            .lost => return error.LeaseLost,
        }
    }

    fn endOne(s: *Sim) !void {
        if (s.running.items.len == 0) return;
        const i = s.r.uintLessThan(usize, s.running.items.len);
        const run = s.running.items[i];
        if (run.deaf and s.r.uintLessThan(u8, 8) != 0) return;
        _ = s.running.swapRemove(i);
        const j = &s.jobs.items[run.job];
        const roll = if (s.chaos) s.r.uintLessThan(u8, 10) else 0;
        const result: anyerror!void = if (run.canceled and !run.deaf) error.Canceled else switch (roll) {
            0...4 => {},
            5, 6, 7 => error.Broken,
            8 => error.SkipRetry,
            else => run.slot.job.snooze(s.r.uintLessThan(u64, 50 * support.s_ns)),
        };
        // Until the event says what was written.
        if (result) |_| {
            j.maybe_gone = true;
        } else |_| {}
        j.running = false;
        s.e.complete(run.slot, result);
    }

    /// Steps until there is nothing to do; how long that is.
    fn pump(s: *Sim) !u64 {
        for (0..10_000) |_| switch (s.e.next()) {
            .start => |slot| if (s.chaos and s.r.uintLessThan(u8, 40) == 0) s.e.startFailed(slot) else try s.started(slot),
            .cancel => |slot| {
                for (s.running.items) |*run| if (run.slot == slot) {
                    run.canceled = true;
                };
                if (s.chaos and s.r.uintLessThan(u8, 10) == 0) s.e.cancelFailed(slot);
            },
            .event => |ev| switch (ev) {
                .finished => |f| try s.finished(f),
                .cron => |f| {
                    try testing.expectEqual(@as(?i64, null), f.dropped_from_ns);
                    _ = try s.cronJob(f.due_ns, f.what.enqueued);
                    s.reach.cron += 1;
                },
                .trouble => |t| try testing.expect(t.err == error.Crashed or t.err == error.Poisoned),
                .reaped => return error.OwnLeaseReaped,
                .compacted, .started => {},
            },
            .compact => |c| s.e.compacted(root.compact(&s.q.db, gpa, c)),
            .wait => |ns| {
                try testing.expect(ns > 0);
                s.reach.parked += s.e.stats().parked;
                return ns;
            },
            .stopped => |rep| {
                if (!rep.fatal and rep.unsettled == 0 and !s.w.sim.crashed) try testing.expectEqual(@as(usize, 0), s.q.leasedCount());
                s.reach.crashes += @intFromBool(rep.fatal);
                s.reach.stops += @intFromBool(!rep.fatal);
                try s.reopen();
            },
        };
        return error.NeverIdle;
    }

    fn chaosStep(s: *Sim) !void {
        switch (s.r.uintLessThan(u8, 100)) {
            0...24 => try s.enqueue(),
            25...54 => try s.endOne(),
            55...59 => try s.cancel(),
            60...61 => try s.requeue(),
            62...91 => {
                const wait = try s.pump();
                const jump = switch (s.r.uintLessThan(u8, 8)) {
                    0 => 0,
                    1 => s.r.uintLessThan(u64, 25 * 60 * support.s_ns),
                    2, 3 => @min(wait, 600 * support.s_ns),
                    else => s.r.uintLessThan(u64, 20 * support.s_ns),
                };
                s.w.advance(jump);
            },
            92, 93 => s.e.stop(s.r.uintLessThan(u64, 10 * support.s_ns)),
            94, 95, 96 => if (s.w.sim.ops_until_crash == null and !s.w.sim.crashed) {
                s.w.sim.ops_until_crash = s.r.uintLessThan(usize, 12);
            },
            97 => {
                s.reach.kills += 1;
                try s.reopen();
            },
            else => _ = try s.pump(),
        }
    }

    /// No more trouble: everything has to come to its end.
    fn drain(s: *Sim, start: i64) !void {
        s.chaos = false;
        s.reach.kills += 1;
        try s.reopen();
        _ = try s.pump();
        // Every due time so far has its job.
        var t = @divFloor(start, cron_step) * cron_step + cron_step;
        const now = s.w.wall.clock().now();
        const list = try s.q.deadLetterList(gpa);
        for (list) |dl| _ = try s.find(dl.payload, dl.id);
        Queue.freeDeadLetterList(gpa, list);
        try testing.expect(try s.e.removeCron("c"));
        for (0..20_000) |_| {
            while (s.running.items.len != 0) try s.endOne();
            const wait = try s.pump();
            if (s.running.items.len != 0) continue;
            if (s.q.totalCount() == s.q.deadLetterCount()) break;
            s.w.advance(wait);
        } else return error.NeverDrained;
        var expected: usize = 0;
        while (t <= now) : (t += cron_step) {
            expected += 1;
            if (!s.dues.contains(t)) {
                std.debug.print("no job for the due time {d}\n", .{t});
                return error.DueTimeLost;
            }
        }
        try testing.expectEqual(expected, s.dues.count());

        var dead: usize = 0;
        for (s.jobs.items, 0..) |*j, n| {
            const id = j.id orelse continue; // never accepted, never seen
            const there = s.q.status(id);
            // Dead without a word: the attempt that crashed the process was
            // the last one.
            if (j.state == .live and there == .dead) j.state = .dead;
            if (j.state == .live and j.maybe_gone and there == null) continue;
            if (j.state == .live) {
                std.debug.print("job {d} ({any}) is lost: {any}\n", .{ n, j.*, there });
                return error.JobLost;
            }
            try testing.expectEqual(@as(?jobqueue.Status, if (j.state == .dead) .dead else null), there);
            dead += @intFromBool(j.state == .dead);
        }
        try testing.expectEqual(dead, s.q.deadLetterCount());
    }
};

test "random jobs, failures, cancels, shutdowns and crashes: nothing lost, nothing twice at once" {
    var reach: Reach = .{};
    for (0..150) |seed| {
        errdefer std.debug.print("seed {d}\n", .{seed});
        var prng: std.Random.DefaultPrng = .init(seed);
        var s: Sim = .{ .w = .init(), .r = prng.random(), .reach = &reach };
        defer {
            s.jobs.deinit(gpa);
            s.running.deinit(gpa);
            s.dues.deinit(gpa);
            s.w.deinit();
        }
        const start = s.w.wall.clock().now();
        try s.openStore();
        defer {
            s.e.deinit();
            s.q.close();
        }
        for (0..400) |_| try s.chaosStep();
        try s.drain(start);
    }
    // A run that never got to the hard places proves nothing.
    inline for (@typeInfo(Reach).@"struct".field_names, .{
        5000, 2000, 1000, 200, 200, 100, 200, 20, 100, 200, 100, 500, 1000, 10, 10, 200,
    }) |name, floor| {
        if (@field(reach, name) < floor) {
            std.debug.print("reach: {any}\n", .{reach});
            return error.WeakTest;
        }
    }
}
