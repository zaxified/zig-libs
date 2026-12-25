// SPDX-License-Identifier: MIT

//! Every decision of the worker as a state machine: which job starts, which
//! handler is canceled, what a result means for the queue, when the schedule
//! fires, how long there is nothing to do. No thread, no lock, no clock of its
//! own (it reads the queue's two injected ones) and no handler is called here.
//!
//! The driver (`Worker`, or a loop of the caller's own) repeats: `next()`, do
//! what the `Step` says, `complete()` for each handler that returned. All
//! calls from one thread at a time.

const std = @import("std");
const jobqueue = @import("jobqueue");
const kv = @import("kv");
const schedule_mod = @import("schedule.zig");
const Allocator = std.mem.Allocator;
const Queue = jobqueue.Queue;
const JobId = jobqueue.JobId;
const Lease = jobqueue.Lease;
const Schedule = schedule_mod.Schedule;
const CronEntry = schedule_mod.CronEntry;

/// No cap (`Handler.max_running`, `Options.partition_max_running`).
pub const unlimited: u32 = std.math.maxInt(u32);

/// A lease of the engine never runs out by itself: it lives in this process's
/// memory, and in this process the engine knows whether the handler runs.
const lease_forever: u64 = std.math.maxInt(u64);

const store_retry_ns: u64 = std.time.ns_per_s;
const cancel_retry_ns: u64 = 100 * std.time.ns_per_ms;
const reap_interval_ns: u64 = std.time.ns_per_s;

/// One job as its handler sees it. The strings are copies: they stay valid
/// until the handler returns, whatever becomes of the lease or the queue.
pub const Job = struct {
    /// The `Io` the handler's task runs on; its blocking calls are the points
    /// where a cancel arrives (`error.Canceled`).
    io: std.Io = undefined,
    /// Freed after the handler returned. The worker's allocator is behind it.
    arena: Allocator,
    id: JobId,
    /// 1 on the first delivery.
    attempt: u32,
    job_type: []const u8,
    payload: []const u8,
    partition: []const u8,

    snooze_ns: ?u64 = null,
    cancel_flag: std.atomic.Value(bool) = .init(false),

    /// True once this job was canceled (time limit, `cancel`, shutdown). For
    /// a handler that computes for long without a blocking call.
    pub fn isCanceled(j: *const Job) bool {
        return j.cancel_flag.load(.acquire);
    }

    /// `return job.snooze(30 * std.time.ns_per_s);`: not now, again after
    /// `delay_ns`. No attempt is counted, so it can go on for ever.
    pub fn snooze(j: *Job, delay_ns: u64) error{Snoozed} {
        j.snooze_ns = delay_ns;
        return error.Snoozed;
    }
};

/// A handler that returns `error.SkipRetry` sends its job to the dead letters
/// at once; every other error is a failed attempt, retried with the queue's
/// backoff.
pub const HandlerFn = *const fn (ctx: ?*anyopaque, job: *Job) anyerror!void;

pub const Handler = struct {
    /// Borrowed for the worker's life.
    job_type: []const u8,
    ctx: ?*anyopaque = null,
    func: HandlerFn,
    /// Time limit of one attempt; null = `Options.timeout_ns`, 0 = none.
    timeout_ns: ?u64 = null,
    /// At most this many of the type at once (at least 1).
    max_running: u32 = unlimited,
    /// How often jobs of this type may start; null = as often as there is
    /// room. A job over the limit is not leased: it stays in the queue, loses
    /// no attempt and holds neither its partition nor other types, so a later
    /// job of its partition may run before it. Not for `Options.fallback`.
    rate: ?Rate = null,

    /// `f` with a typed context: `ctx` is a pointer, `f` is a
    /// `fn (@TypeOf(ctx), *Job) !void` of any error set.
    pub fn of(job_type: []const u8, ctx: anytype, comptime f: anytype) Handler {
        const P = @TypeOf(ctx);
        const thunk = struct {
            fn call(p: ?*anyopaque, job: *Job) anyerror!void {
                return f(@as(P, @ptrCast(@alignCast(p.?))), job);
            }
        };
        return .{ .job_type = job_type, .ctx = @ptrCast(@constCast(ctx)), .func = thunk.call };
    }
};

/// `starts` starts in each `period_ns` of the queue's monotonic clock, evenly
/// spaced, of which up to `burst` may follow each other at once after a quiet
/// time. The space between two starts is rounded up to whole ns. Kept in
/// memory: a restart starts with a full burst.
pub const Rate = struct {
    starts: u32,
    period_ns: u64,
    burst: u32 = 1,
};

/// A job whose type has no handler (and there is no `Options.fallback`).
pub const Unknown = union(enum) {
    /// A failed attempt like any other: retried, at last dead (Asynq).
    retry,
    /// To the dead letters at once.
    dead,
    /// Put back for this many ns, no attempt counted: for a store that newer
    /// builds fill too.
    snooze: u64,
};

pub const Order = union(enum) {
    /// The queue's own order: strict priority, then oldest first.
    priority,
    /// `DequeueOptions.weights`. Borrowed for the worker's life.
    weighted: []const jobqueue.PartitionWeight,
};

pub const PartitionLimit = struct {
    partition: []const u8,
    /// 0 = nothing of this partition is taken.
    max_running: u32,
};

/// When the queue's store is compacted. Done jobs are dead bytes in its log.
pub const Compaction = struct {
    /// Not below this many dead bytes ...
    min_dead_bytes: u64 = 64 << 20,
    /// ... and not while they are less than this share of the store.
    min_dead_percent: u8 = 50,
    /// Not more often than this.
    min_interval_ns: u64 = 10 * std.time.ns_per_min,
    /// For a store of several files (`jobqueue.Options.store.max_file_size`):
    /// which sealed ones to merge.
    merge: kv.Db.MergeThresholds = .{},
};

pub const Options = struct {
    /// One for each job type; the slice is copied, its strings are borrowed.
    handlers: []const Handler,
    /// For every type not in `handlers`; its `job_type` is not looked at.
    fallback: ?Handler = null,
    unknown: Unknown = .retry,
    /// Handlers at once, at least 1.
    concurrency: u16 = 10,
    order: Order = .priority,
    /// Handlers at once in any one partition, at least 1. With 1 the jobs of a
    /// partition run strictly one after another.
    partition_max_running: u32 = unlimited,
    /// Exceptions from `partition_max_running`. Borrowed.
    partition_limits: []const PartitionLimit = &.{},
    /// Jobs taken from the queue whose type is at its `max_running`: they wait
    /// in memory so that jobs of other types can pass. With this many waiting
    /// nothing more is taken.
    max_parked: u16 = 64,
    /// Time limit of one attempt; 0 = none. Then the handler is canceled and
    /// the attempt has failed.
    timeout_ns: u64 = 30 * std.time.ns_per_min,
    /// Shutdown: how long the running handlers may go on ...
    grace_ns: u64 = 8 * std.time.ns_per_s,
    /// ... and how long they may take to end after their cancel.
    cancel_grace_ns: u64 = 2 * std.time.ns_per_s,
    /// Count an attempt durably before it starts (`Queue.chargeAttempt`), so
    /// that a job which crashes the process ends in the dead letters instead
    /// of starting again for ever. One more durable write for each job.
    count_crashes: bool = true,
    /// Null = the caller compacts.
    compaction: ?Compaction = .{},
    /// Taken over at the start, as by `addCron`.
    cron: []const CronEntry = &.{},
    /// Called by `Worker`, not by `Engine` (whose events are `Step.event`).
    hooks: Hooks = .{},
    /// The longest sleep: a jump of the wall clock is noticed this late.
    max_wait_ns: u64 = 5 * std.time.ns_per_s,
};

pub const InitError = error{
    OutOfMemory,
    /// A 0 where at least 1 is asked for, or a `rate` on the `fallback`.
    InvalidOptions,
    /// Two handlers for one job type.
    DuplicateHandler,
};

/// What became of the job.
pub const Outcome = enum {
    /// The handler succeeded; the job is gone.
    done,
    /// Failed; it comes again after the queue's backoff.
    retry,
    /// Failed for the last time, or `error.SkipRetry`: in the dead letters.
    dead,
    /// `Job.snooze`.
    snoozed,
    /// Canceled with `cancel`: the job is gone.
    removed,
    /// Ended by the shutdown: ready again, no attempt counted.
    returned,
    /// The lease was no longer the worker's: somebody used the raw queue on
    /// it. Nothing was written.
    lost,
};

pub const Finished = struct {
    /// Borrowed until the next `next`. `job.arena` must not be used.
    job: *const Job,
    outcome: Outcome,
    /// What the handler returned; null after a success. `UnknownJobType` when
    /// there was none.
    err: ?anyerror,
    /// The time limit canceled it.
    timed_out: bool,
    /// The handler did not end within `cancel_grace_ns` and is running still.
    still_running: bool,
    duration_ns: u64,
};

pub const Trouble = struct {
    doing: enum { settling, cron, reaping, taking, starting, releasing, compacting },
    err: anyerror,
};

pub const Event = union(enum) {
    started: *const Job,
    finished: Finished,
    cron: schedule_mod.Fired,
    /// Leases taken by hand from the raw queue that ran out.
    reaped: usize,
    compacted,
    /// A step failed. The engine tries it again after a second and starts
    /// nothing until it succeeds; `error.Poisoned` (the store wants a reopen)
    /// ends the worker.
    trouble: Trouble,
};

/// Metrics and logs. Called on the task of `Worker.run`, one event after the
/// other, with no lock held: a slow hook delays the next job, not a running
/// one. It may call the `Worker` (not `run`, not `deinit`).
pub const Hooks = struct {
    ctx: ?*anyopaque = null,
    func: ?*const fn (ctx: ?*anyopaque, event: Event) void = null,

    /// `f` with a typed context pointer.
    pub fn of(ctx: anytype, comptime f: fn (@TypeOf(ctx), Event) void) Hooks {
        const P = @TypeOf(ctx);
        const thunk = struct {
            fn call(p: ?*anyopaque, event: Event) void {
                f(@as(P, @ptrCast(@alignCast(p.?))), event);
            }
        };
        return .{ .ctx = @ptrCast(@constCast(ctx)), .func = thunk.call };
    }

    pub fn emit(h: Hooks, event: Event) void {
        if (h.func) |f| f(h.ctx, event);
    }
};

pub const Report = struct {
    /// Handlers that ignored their cancel and still run. Their jobs were
    /// given back.
    stuck: u32 = 0,
    /// Jobs whose result could not be written: they run again after a reopen.
    unsettled: u32 = 0,
    /// The store refused to go on (`error.Poisoned`).
    fatal: bool = false,
};

pub const Step = union(enum) {
    /// Call `slot.handler.?.func(slot.handler.?.ctx, &slot.job)` on a task of
    /// its own, then `complete`. If no task can be had: `startFailed`.
    start: *Slot,
    /// Cancel that task; it still ends with `complete`. If the cancel cannot
    /// be delivered: `cancelFailed`.
    cancel: *Slot,
    /// For the hooks. Borrowed until the next `next`.
    event: Event,
    /// Call `compact(&queue.db, ...)`, on another task if you like, then
    /// `compacted`.
    compact: Compaction,
    /// Nothing to do for this many ns, unless a handler returns or a job is
    /// enqueued.
    wait: u64,
    /// The end. `next` keeps saying so.
    stopped: Report,
};

pub const Stats = struct {
    running: u32 = 0,
    parked: u32 = 0,
    started: u64 = 0,
    done: u64 = 0,
    /// Failed attempts, `retry` and `dead` together.
    failed: u64 = 0,
    dead: u64 = 0,
    timed_out: u64 = 0,
    snoozed: u64 = 0,
    removed: u64 = 0,
    returned: u64 = 0,
    cron_enqueued: u64 = 0,
};

pub const CancelResult = enum {
    /// It was waiting (or dead) and is gone.
    removed,
    /// It runs; its handler is being canceled, then the job is removed,
    /// unless the handler succeeds after all.
    canceling,
    not_found,
};

/// Where a running job lives. The driver reads `index`, `handler` and `job`.
pub const Slot = struct {
    /// Position among `Options.concurrency` slots, for a driver's own table.
    index: usize,
    handler: ?*const Handler = null,
    job: Job = undefined,

    state: enum { free, running, ended, reported, abandoned } = .free,
    lease: Lease = undefined,
    type_index: ?usize = null,
    arena: std.heap.ArenaAllocator,
    counted: bool = false,
    started_ns: u64 = 0,
    ended_ns: u64 = 0,
    deadline_ns: ?u64 = null,
    cancel: enum { none, timeout, user, shutdown } = .none,
    cancel_sent: bool = false,
    result: anyerror!void = {},
    /// The lease goes back untouched, whatever `result` says.
    never_started: bool = false,
    /// Given up by the shutdown: its handler has not returned.
    left: bool = false,
};

const HandlerState = struct {
    handler: Handler,
    running: u32 = 0,
    /// The rate as a single point in time (GCRA): when the next start is due
    /// at the even pace. A start may come `ahead` before it.
    due: u64 = 0,
    interval: u64 = 0,
    ahead: u64 = 0,

    fn init(handler: Handler) HandlerState {
        var s: HandlerState = .{ .handler = handler };
        if (handler.rate) |r| {
            s.interval = (r.period_ns - 1) / r.starts + 1;
            s.ahead = s.interval *| (r.burst - 1);
        }
        return s;
    }

    /// The monotonic time from which the next start is allowed.
    fn allowedAt(s: *const HandlerState) u64 {
        return s.due -| s.ahead;
    }

    fn started(s: *HandlerState, now: u64) void {
        if (s.handler.rate != null) s.due = @max(s.due, now) +| s.interval;
    }

    /// A start that did not happen.
    fn giveBack(s: *HandlerState) void {
        s.due -|= s.interval;
    }
};
const Parked = struct { lease: Lease, type_index: usize };
const Busy = struct { name: []u8, n: u32 };

pub const Engine = struct {
    gpa: Allocator,
    q: *Queue,
    opts: Options,
    handlers: []HandlerState,
    slots: []Slot,
    schedule: Schedule = .{},
    parked: std.ArrayList(Parked) = .empty,
    /// Jobs held for each partition (running, ended, parked).
    busy: std.ArrayList(Busy) = .empty,
    paused_parts: std.ArrayList([]u8) = .empty,
    exclude: std.ArrayList([]const u8) = .empty,
    exclude_types: std.ArrayList([]const u8) = .empty,

    phase: enum { running, draining, canceling, closing, stopped } = .running,
    paused: bool = false,
    running_n: u32 = 0,
    ended_n: u32 = 0,
    phase_until: u64 = 0,
    blocked_until: u64 = 0,
    cancel_retry_at: u64 = 0,
    reap_at: u64 = 0,
    compact_at: u64 = 0,
    compacting: bool = false,
    compact_result: ?kv.CompactError!void = null,
    cron_due: ?i64 = null,
    /// The wall time of the last look at the schedule. `maxInt` = look at
    /// every entry at the next step, due or not: after a restart or `addCron` a
    /// stored last due time may be far ahead of the clock.
    wall_seen: i64 = std.math.maxInt(i64),
    /// This `next` asked the queue and got nothing.
    looked: bool = false,
    doing: @FieldType(Trouble, "doing") = .taking,
    reported: ?*Slot = null,
    report: Report = .{},
    counters: Stats = .{},

    /// `gpa` is used by the handlers through `Job.arena`: with a driver that
    /// runs them on threads it has to be thread-safe.
    /// Errors: `InitError`, those of `addCron`.
    pub fn init(gpa: Allocator, q: *Queue, options: Options) !Engine {
        if (options.concurrency == 0 or options.partition_max_running == 0 or options.max_parked == 0) return error.InvalidOptions;
        for (options.handlers, 0..) |h, i| {
            if (h.max_running == 0) return error.InvalidOptions;
            for (options.handlers[0..i]) |other| {
                if (std.mem.eql(u8, h.job_type, other.job_type)) return error.DuplicateHandler;
            }
        }
        if (options.fallback) |h| if (h.max_running == 0 or h.rate != null) return error.InvalidOptions;
        for (options.handlers) |h| if (h.rate) |r| {
            if (r.starts == 0 or r.period_ns == 0 or r.burst == 0) return error.InvalidOptions;
        };

        const n = options.handlers.len + @intFromBool(options.fallback != null);
        const handlers = try gpa.alloc(HandlerState, n);
        errdefer gpa.free(handlers);
        for (options.handlers, handlers[0..options.handlers.len]) |h, *s| s.* = .init(h);
        if (options.fallback) |h| handlers[n - 1] = .init(h);
        const slots = try gpa.alloc(Slot, options.concurrency);
        errdefer gpa.free(slots);
        for (slots, 0..) |*s, i| s.* = .{ .index = i, .arena = .init(gpa) };
        var parked: std.ArrayList(Parked) = .empty;
        errdefer parked.deinit(gpa);
        try parked.ensureTotalCapacity(gpa, options.max_parked);
        var e: Engine = .{ .gpa = gpa, .q = q, .opts = options, .handlers = handlers, .slots = slots, .parked = parked };
        errdefer e.schedule.deinit(gpa);
        for (options.cron) |c| try e.schedule.add(gpa, q, c, q.wall.now());
        e.cron_due = e.schedule.nextDue();
        return e;
    }

    /// Frees everything. No handler may be running. Does not touch the queue:
    /// what it still holds (an engine never stopped) is ready again after a
    /// reopen.
    pub fn deinit(e: *Engine) void {
        for (e.slots) |*s| s.arena.deinit();
        for (e.busy.items) |b| e.gpa.free(b.name);
        for (e.paused_parts.items) |p| e.gpa.free(p);
        e.busy.deinit(e.gpa);
        e.paused_parts.deinit(e.gpa);
        e.exclude.deinit(e.gpa);
        e.exclude_types.deinit(e.gpa);
        e.parked.deinit(e.gpa);
        e.schedule.deinit(e.gpa);
        e.gpa.free(e.slots);
        e.gpa.free(e.handlers);
        e.* = undefined;
    }

    // ── what the caller asks for ─────────────────────────────────────────────

    pub fn addCron(e: *Engine, entry: CronEntry) !void {
        try e.schedule.add(e.gpa, e.q, entry, e.q.wall.now());
        e.cron_due = e.schedule.nextDue();
        e.wall_seen = std.math.maxInt(i64);
    }

    pub fn removeCron(e: *Engine, name: []const u8) !bool {
        defer e.cron_due = e.schedule.nextDue();
        return e.schedule.remove(e.q, name);
    }

    /// Take no new jobs; the running ones and the schedule go on.
    pub fn setPaused(e: *Engine, paused: bool) void {
        e.paused = paused;
    }

    /// The same for one partition. In memory: a restart forgets it.
    pub fn setPartitionPaused(e: *Engine, partition: []const u8, paused: bool) Allocator.Error!void {
        for (e.paused_parts.items, 0..) |p, i| if (std.mem.eql(u8, p, partition)) {
            if (!paused) e.gpa.free(e.paused_parts.swapRemove(i));
            return;
        };
        if (!paused) return;
        try e.paused_parts.ensureUnusedCapacity(e.gpa, 1);
        e.paused_parts.appendAssumeCapacity(try e.gpa.dupe(u8, partition));
    }

    /// Begin the shutdown: nothing new starts; running handlers get
    /// `grace_ns`, then their cancel, then `cancel_grace_ns`. Once more, with
    /// a shorter grace, shortens it.
    pub fn stop(e: *Engine, grace_ns: u64) void {
        const at = e.q.mono.now() +| grace_ns;
        switch (e.phase) {
            .running => {
                e.phase = .draining;
                e.phase_until = at;
            },
            .draining => e.phase_until = @min(e.phase_until, at),
            else => {},
        }
    }

    pub fn cancel(e: *Engine, id: JobId) !CancelResult {
        for (e.slots) |*s| {
            if ((s.state != .running and s.state != .ended) or s.job.id != id) continue;
            s.cancel = .user;
            return .canceling;
        }
        for (e.parked.items, 0..) |p, i| {
            if (p.lease.id != id) continue;
            try e.q.ack(p.lease);
            _ = e.parked.orderedRemove(i);
            // The lease's strings are gone with the job.
            e.recountBusy();
            return .removed;
        }
        return if (try e.q.cancel(id)) .removed else .not_found;
    }

    pub fn stats(e: *const Engine) Stats {
        var s = e.counters;
        s.running = e.running_n;
        s.parked = @intCast(e.parked.items.len);
        return s;
    }

    // ── what the driver reports ──────────────────────────────────────────────

    /// The handler returned.
    pub fn complete(e: *Engine, s: *Slot, result: anyerror!void) void {
        switch (s.state) {
            .running => {
                s.result = result;
                s.state = .ended;
                s.ended_ns = e.q.mono.now();
                e.running_n -= 1;
                e.ended_n += 1;
            },
            // Given up a moment ago, but its result can still be written.
            .ended => if (s.left) {
                s.result = result;
                s.left = false;
                e.report.stuck -= 1;
            },
            .reported => if (s.left) {
                s.left = false;
                e.report.stuck -= 1;
            },
            // Its job was given back: the result comes too late.
            .abandoned => {
                s.state = .free;
                _ = s.arena.reset(.free_all);
            },
            .free => {},
        }
    }

    /// The slot of a `Step.start` got no task: the job goes back, uncounted.
    pub fn startFailed(e: *Engine, s: *Slot) void {
        e.counters.started -= 1;
        if (s.type_index) |t| e.handlers[t].giveBack();
        e.complete(s, {});
        s.never_started = true;
        e.blocked_until = e.q.mono.now() +| cancel_retry_ns;
    }

    /// The cancel of a `Step.cancel` could not be delivered; it is asked for
    /// again a little later.
    pub fn cancelFailed(e: *Engine, s: *Slot) void {
        s.cancel_sent = false;
        e.cancel_retry_at = e.q.mono.now() +| cancel_retry_ns;
    }

    pub fn compacted(e: *Engine, result: kv.CompactError!void) void {
        e.compacting = false;
        e.compact_result = result;
    }

    // ── the machine ──────────────────────────────────────────────────────────

    pub fn next(e: *Engine) Step {
        e.freeReported();
        if (e.phase == .stopped) return .{ .stopped = e.report };
        const now = e.q.mono.now();
        e.looked = false;
        e.watch(now);
        if (now >= e.cancel_retry_at) for (e.slots) |*s| {
            if (s.state != .running or s.cancel == .none or s.cancel_sent) continue;
            s.cancel_sent = true;
            s.job.cancel_flag.store(true, .release);
            return .{ .cancel = s };
        };
        if (e.compact_result) |r| {
            e.compact_result = null;
            e.doing = .compacting;
            r catch |err| return e.trouble(err, now);
            return .{ .event = .compacted };
        }
        if (!e.report.fatal and (now >= e.blocked_until or e.phase == .closing)) {
            const step = e.work(now) catch |err| return e.trouble(err, now);
            if (step) |st| return st;
        }
        if (e.phase != .running and e.running_n == 0 and !e.compacting) {
            // With the store gone nothing more can be written.
            if (e.report.fatal or e.phase == .closing) {
                e.report.unsettled += e.ended_n;
                e.ended_n = 0;
                e.parked.clearRetainingCapacity();
            }
            if (e.ended_n == 0 and e.parked.items.len == 0) {
                e.phase = .stopped;
                return .{ .stopped = e.report };
            }
        }
        return .{ .wait = e.waitFor(now) };
    }

    fn freeReported(e: *Engine) void {
        const s = e.reported orelse return;
        e.reported = null;
        if (s.left) {
            s.state = .abandoned;
            return;
        }
        s.state = .free;
        _ = s.arena.reset(.{ .retain_with_limit = 64 << 10 });
    }

    fn trouble(e: *Engine, err: anyerror, now: u64) Step {
        e.blocked_until = now +| store_retry_ns;
        if (err == error.Poisoned) {
            // No result can be written any more, so no handler's work counts.
            e.report.fatal = true;
            if (e.phase == .running or e.phase == .draining) {
                e.phase = .draining;
                e.phase_until = now;
            }
        }
        return .{ .event = .{ .trouble = .{ .doing = e.doing, .err = err } } };
    }

    /// Time limits and the phases of the shutdown.
    fn watch(e: *Engine, now: u64) void {
        for (e.slots) |*s| {
            if (s.state != .running or s.cancel != .none) continue;
            if (s.deadline_ns) |d| if (now >= d) {
                s.cancel = .timeout;
                e.counters.timed_out += 1;
            };
        }
        if (e.phase == .draining and now >= e.phase_until) {
            e.phase = .canceling;
            e.phase_until = now +| e.opts.cancel_grace_ns;
            for (e.slots) |*s| if (s.state == .running and s.cancel == .none) {
                s.cancel = .shutdown;
            };
        }
        if (e.phase == .canceling and now >= e.phase_until) {
            e.phase = .closing;
            for (e.slots) |*s| if (s.state == .running) {
                // It gets its last cancel even when none could be delivered.
                s.job.cancel_flag.store(true, .release);
                s.left = true;
                s.result = error.Canceled;
                s.state = .ended;
                s.ended_ns = now;
                e.running_n -= 1;
                e.ended_n += 1;
                e.report.stuck += 1;
            };
        }
    }

    fn work(e: *Engine, now: u64) anyerror!?Step {
        e.doing = .cron;
        try e.schedule.flush(e.gpa, e.q);
        if (e.phase == .running) {
            const wall = e.q.wall.now();
            const due = if (e.cron_due) |d| wall >= d else false;
            const back = wall < e.wall_seen;
            // A step back is kept in mind until every entry was looked at.
            if (!back) e.wall_seen = wall;
            if (due or back) {
                const fired = try e.schedule.step(e.gpa, e.q, wall);
                e.cron_due = e.schedule.nextDue();
                if (fired) |f| {
                    if (f.what == .enqueued) e.counters.cron_enqueued += 1;
                    return .{ .event = .{ .cron = f } };
                }
            }
            e.wall_seen = wall;
        }

        e.doing = .settling;
        if (e.ended_n != 0) for (e.slots) |*s| {
            if (s.state != .ended) continue;
            const finished = e.settle(s) catch |err| {
                if (e.phase != .closing) return err;
                e.report.unsettled += 1;
                e.release(s);
                return err;
            };
            e.release(s);
            if (finished) |f| return .{ .event = .{ .finished = f } };
            // Nobody hears of it: the slot is free now, not at the next call.
            e.freeReported();
        };

        e.doing = .releasing;
        if (e.phase != .running) while (e.parked.items.len > 0) {
            const p = e.parked.items[e.parked.items.len - 1];
            // An uncharged lease given back without a delay writes nothing.
            e.q.release(p.lease, .{}) catch |err| if (err != error.StaleLease) {
                if (e.phase == .closing) _ = e.parked.pop();
                return err;
            };
            _ = e.parked.pop();
        };

        e.doing = .reaping;
        if (now >= e.reap_at and e.q.leasedCount() > e.held()) {
            e.reap_at = now +| reap_interval_ns;
            const n = try e.q.reapExpiredLeases();
            if (n != 0) return .{ .event = .{ .reaped = n } };
        }

        e.doing = .taking;
        if (try e.dispatch(now)) |st| return st;

        e.doing = .compacting;
        if (e.phase == .running and !e.compacting) if (e.opts.compaction) |c| {
            if (now >= e.compact_at) {
                if (e.q.db.deadBytes() >= @max(1, c.min_dead_bytes)) {
                    e.compact_at = now +| c.min_interval_ns;
                    if (try worthCompacting(&e.q.db, e.gpa, c)) {
                        e.compacting = true;
                        return .{ .compact = c };
                    }
                } else e.compact_at = now +| e.opts.max_wait_ns;
            }
        };
        return null;
    }

    fn dispatch(e: *Engine, now: u64) anyerror!?Step {
        if (e.phase != .running or e.paused) return null;
        const free = for (e.slots) |*s| {
            if (s.state == .free) break s;
        } else return null;
        for (e.parked.items, 0..) |p, i| {
            const h = &e.handlers[p.type_index];
            if (h.running >= h.handler.max_running or e.isPausedPartition(p.lease.partition)) continue;
            _ = e.parked.orderedRemove(i);
            return try e.begin(free, p.lease, p.type_index, true, now);
        }
        while (e.parked.items.len < e.opts.max_parked) {
            const lease = (try e.take(now)) orelse {
                e.looked = true;
                return null;
            };
            const type_index = e.findHandler(lease.job_type);
            if (type_index) |t| {
                const h = &e.handlers[t];
                if (h.running >= h.handler.max_running) {
                    e.holdPartition(lease.partition) catch |err| return e.giveUp(free, lease, err);
                    e.parked.appendAssumeCapacity(.{ .lease = lease, .type_index = t });
                    continue;
                }
            }
            return try e.begin(free, lease, type_index, false, now);
        }
        return null;
    }

    fn take(e: *Engine, now: u64) !?Lease {
        // Types over their rate stay in the queue. One that is rate limited is
        // not taken at its `max_running` either: parking it would lease it.
        e.exclude_types.clearRetainingCapacity();
        try e.exclude_types.ensureTotalCapacity(e.gpa, e.handlers.len);
        for (e.handlers) |*h| {
            if (h.handler.rate == null) continue;
            if (now < h.allowedAt() or h.running >= h.handler.max_running)
                e.exclude_types.appendAssumeCapacity(h.handler.job_type);
        }
        e.exclude.clearRetainingCapacity();
        try e.exclude.ensureTotalCapacity(e.gpa, e.busy.items.len + e.paused_parts.items.len + e.opts.partition_limits.len);
        for (e.busy.items) |b| {
            if (b.n >= e.partitionLimit(b.name)) e.exclude.appendAssumeCapacity(b.name);
        }
        for (e.paused_parts.items) |p| e.exclude.appendAssumeCapacity(p);
        for (e.opts.partition_limits) |l| if (l.max_running == 0) e.exclude.appendAssumeCapacity(l.partition);
        return e.q.dequeue(.{
            .visibility_timeout_ns = lease_forever,
            .exclude = e.exclude.items,
            .exclude_types = e.exclude_types.items,
            .weights = switch (e.opts.order) {
                .priority => &.{},
                .weighted => |w| w,
            },
        });
    }

    /// A slot for `lease`. Whatever fails, the lease is in the slot and goes
    /// back to the queue through `settle`.
    fn begin(e: *Engine, s: *Slot, lease: Lease, type_index: ?usize, holds: bool, now: u64) anyerror!?Step {
        e.doing = .starting;
        if (!holds) e.holdPartition(lease.partition) catch |err| return e.giveUp(s, lease, err);
        const a = s.arena.allocator();
        s.lease = lease;
        s.counted = true;
        s.type_index = type_index;
        s.handler = null;
        s.started_ns = now;
        s.ended_ns = now;
        s.cancel = .none;
        s.cancel_sent = false;
        s.left = false;
        s.deadline_ns = null;
        s.job = .{ .arena = a, .id = lease.id, .attempt = lease.attempt, .job_type = "", .payload = "", .partition = "" };
        if (type_index) |t| e.handlers[t].running += 1;
        // Until the job is on its way, the slot is one that never started.
        s.state = .ended;
        s.never_started = true;
        e.ended_n += 1;
        s.job.partition = try a.dupe(u8, lease.partition);
        s.job.job_type = try a.dupe(u8, lease.job_type);
        s.job.payload = try a.dupe(u8, lease.payload);
        const t = type_index orelse {
            s.never_started = false;
            s.result = error.UnknownJobType;
            return e.work(now);
        };
        if (e.opts.count_crashes) try e.q.chargeAttempt(lease);

        const h = &e.handlers[t].handler;
        s.handler = h;
        const limit = h.timeout_ns orelse e.opts.timeout_ns;
        if (limit != 0) s.deadline_ns = now +| limit;
        s.never_started = false;
        s.state = .running;
        e.ended_n -= 1;
        e.running_n += 1;
        e.counters.started += 1;
        e.handlers[t].started(now);
        return .{ .start = s };
    }

    /// Out of memory before the lease was in the books.
    fn giveUp(e: *Engine, s: *Slot, lease: Lease, err: anyerror) anyerror {
        s.lease = lease;
        s.counted = false;
        s.type_index = null;
        s.handler = null;
        s.cancel = .none;
        s.left = false;
        s.job.id = lease.id;
        s.state = .ended;
        s.never_started = true;
        e.ended_n += 1;
        return err;
    }

    /// Tell the queue what became of the job. Null: it never started.
    fn settle(e: *Engine, s: *Slot) !?Finished {
        const err: ?anyerror = if (s.never_started) null else if (s.result) |_| null else |x| x;
        const outcome: Outcome = e.verdict(s, err) catch |x| switch (x) {
            error.StaleLease => .lost,
            else => return x,
        };
        if (s.never_started and outcome != .removed) return null;
        switch (outcome) {
            .done => e.counters.done += 1,
            .retry => e.counters.failed += 1,
            .dead => {
                e.counters.failed += 1;
                e.counters.dead += 1;
            },
            .snoozed => e.counters.snoozed += 1,
            .removed => e.counters.removed += 1,
            .returned => e.counters.returned += 1,
            .lost => {},
        }
        return .{
            .job = &s.job,
            .outcome = outcome,
            .err = err,
            .timed_out = s.cancel == .timeout,
            .still_running = s.left,
            .duration_ns = s.ended_ns -| s.started_ns,
        };
    }

    fn verdict(e: *Engine, s: *Slot, err: ?anyerror) !Outcome {
        const q = e.q;
        if (s.cancel == .user and (err != null or s.never_started)) {
            try q.ack(s.lease);
            return .removed;
        }
        if (s.never_started) {
            try q.release(s.lease, .{});
            return .returned;
        }
        const failure = err orelse {
            try q.ack(s.lease);
            return .done;
        };
        // What the dead letter will say.
        const text = if (s.cancel == .timeout) "Timeout" else @errorName(failure);
        switch (failure) {
            error.Snoozed => if (s.job.snooze_ns) |d| {
                try q.release(s.lease, .{ .delay_ns = d });
                return .snoozed;
            },
            error.SkipRetry => {
                try q.nack(s.lease, .{ .dead_letter = true, .last_error = text });
                return .dead;
            },
            error.UnknownJobType => if (s.type_index == null) switch (e.opts.unknown) {
                .retry => {},
                .dead => {
                    try q.nack(s.lease, .{ .dead_letter = true, .last_error = text });
                    return .dead;
                },
                .snooze => |d| {
                    try q.release(s.lease, .{ .delay_ns = d });
                    return .snoozed;
                },
            },
            else => {},
        }
        if (s.cancel == .shutdown) {
            try q.release(s.lease, .{});
            return .returned;
        }
        try q.nack(s.lease, .{ .last_error = text });
        return if (q.status(s.lease.id) == .dead) .dead else .retry;
    }

    /// The lease is dealt with: take the slot out of the books. Its strings
    /// live until the next `next`.
    fn release(e: *Engine, s: *Slot) void {
        e.ended_n -= 1;
        s.state = .reported;
        e.reported = s;
        if (s.type_index) |t| e.handlers[t].running -= 1;
        if (s.counted) e.recountBusy();
    }

    fn held(e: *const Engine) usize {
        return e.running_n + e.ended_n + e.parked.items.len;
    }

    fn findHandler(e: *const Engine, job_type: []const u8) ?usize {
        const named = e.handlers.len - @intFromBool(e.opts.fallback != null);
        for (e.handlers[0..named], 0..) |*h, i| if (std.mem.eql(u8, h.handler.job_type, job_type)) return i;
        return if (named < e.handlers.len) named else null;
    }

    fn partitionLimit(e: *const Engine, name: []const u8) u32 {
        for (e.opts.partition_limits) |l| if (std.mem.eql(u8, l.partition, name)) return l.max_running;
        return e.opts.partition_max_running;
    }

    fn isPausedPartition(e: *const Engine, name: []const u8) bool {
        for (e.paused_parts.items) |p| if (std.mem.eql(u8, p, name)) return true;
        return false;
    }

    fn holdPartition(e: *Engine, name: []const u8) Allocator.Error!void {
        for (e.busy.items) |*b| if (std.mem.eql(u8, b.name, name)) {
            b.n += 1;
            return;
        };
        try e.busy.ensureUnusedCapacity(e.gpa, 1);
        e.busy.appendAssumeCapacity(.{ .name = try e.gpa.dupe(u8, name), .n = 1 });
    }

    /// Count again who holds what: at most `concurrency` + `max_parked` jobs.
    fn recountBusy(e: *Engine) void {
        for (e.busy.items) |*b| b.n = 0;
        for (e.slots) |*s| if ((s.state == .running or s.state == .ended) and s.counted) e.bump(s.job.partition);
        for (e.parked.items) |p| e.bump(p.lease.partition);
        var i: usize = 0;
        while (i < e.busy.items.len) {
            if (e.busy.items[i].n != 0) i += 1 else e.gpa.free(e.busy.swapRemove(i).name);
        }
    }

    fn bump(e: *Engine, name: []const u8) void {
        for (e.busy.items) |*b| if (std.mem.eql(u8, b.name, name)) {
            b.n += 1;
        };
    }

    fn waitFor(e: *Engine, now: u64) u64 {
        var w = e.opts.max_wait_ns;
        const blocked = now < e.blocked_until and !e.report.fatal;
        if (blocked) w = @min(w, e.blocked_until - now);
        for (e.slots) |*s| {
            if (s.state != .running) continue;
            if (s.cancel == .none) {
                if (s.deadline_ns) |d| w = @min(w, d -| now);
            } else if (!s.cancel_sent) w = @min(w, e.cancel_retry_at -| now);
        }
        switch (e.phase) {
            .draining, .canceling => w = @min(w, e.phase_until -| now),
            else => {},
        }
        if (!blocked and e.phase == .running) {
            if (e.q.leasedCount() > e.held()) w = @min(w, e.reap_at -| now);
            if (e.opts.compaction != null and !e.compacting) w = @min(w, e.compact_at -| now);
            const wall = e.q.wall.now();
            if (e.cron_due) |d| w = @min(w, until(wall, d));
            if (e.looked) {
                if (e.q.nextRunAt()) |d| w = @min(w, until(wall, d));
                // A type whose jobs wait for its rate: until it may start.
                // Nothing to wake for when none waits (an enqueue wakes).
                for (e.handlers) |*h| {
                    if (h.handler.rate == null or now >= h.allowedAt()) continue;
                    if (e.q.hasReady(h.handler.job_type)) w = @min(w, h.allowedAt() - now);
                }
            }
        }
        return @max(w, 1);
    }

    fn until(wall: i64, t: i64) u64 {
        return if (t <= wall) 0 else @intCast(t -| wall);
    }
};

/// The dead share of the store, without its multi-file rules.
fn worthCompacting(db: *kv.Db, gpa: Allocator, c: Compaction) Allocator.Error!bool {
    const files = try db.fileStats(gpa);
    defer gpa.free(files);
    var size: u64 = 0;
    var dead: u64 = 0;
    for (files) |f| {
        size += f.size;
        dead += f.dead_bytes;
    }
    return @as(u128, dead) * 100 >= @as(u128, size) * c.min_dead_percent;
}

/// What `Step.compact` asks for: a merge of the sealed files that are due, or,
/// in a store of one file, a rewrite of it. `kv.Db` is thread-safe, so this may
/// run beside the engine: a merge holds writers up only for its last step, a
/// rewrite for all of it (it copies the live jobs only).
pub fn compact(db: *kv.Db, gpa: Allocator, c: Compaction) kv.CompactError!void {
    const files = try db.fileStats(gpa);
    defer gpa.free(files);
    if (files.len < 2) return db.compact();
    const ids = (try db.mergePlan(gpa, c.merge)) orelse return;
    defer gpa.free(ids);
    return db.merge(ids);
}
