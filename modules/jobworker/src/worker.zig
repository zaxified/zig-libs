// SPDX-License-Identifier: MIT

//! The engine with tasks: `run` on the caller's task, each handler on an
//! `io.concurrent` task of its own, one lock around engine and queue.

const std = @import("std");
const jobqueue = @import("jobqueue");
const kv = @import("kv");
const engine_mod = @import("engine.zig");
const schedule_mod = @import("schedule.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Queue = jobqueue.Queue;
const JobId = jobqueue.JobId;
const Engine = engine_mod.Engine;
const Slot = engine_mod.Slot;

pub const RunError = error{
    /// The `Io` gives no concurrent task (`std.Io.Threaded` with a
    /// `concurrent_limit` of nothing, a single-threaded build).
    ConcurrencyUnavailable,
    /// The store refused to go on (`kv`'s `Poisoned`, after a failed write):
    /// close the queue and open it again. Jobs whose result was not written
    /// run again then. `Worker.report` says how many.
    StoreFailed,
    /// A worker runs once.
    AlreadyRun,
};

pub const Worker = struct {
    io: Io,
    engine: Engine,
    mutex: Io.Mutex = .init,
    /// Changes with everything `run` should look at.
    wake: std.atomic.Value(u32) = .init(0),
    tasks: []Task,
    compactor: ?Io.Future(void) = null,
    compact_done: std.atomic.Value(bool) = .init(false),
    compact_result: kv.CompactError!void = {},
    ran: bool = false,
    /// `run` returned and left handlers behind: the queue may be gone. Under
    /// `mutex`.
    closed: bool = false,
    /// What `run` returned (also when it returned an error).
    report: engine_mod.Report = .{},
    /// The cancel protection of the task that holds the lock (`lockQueue`).
    held_protection: Io.CancelProtection = .unblocked,

    const Task = struct {
        worker: *Worker = undefined,
        slot: *Slot = undefined,
        future: ?Io.Future(void) = null,
        /// Delivers the cancel: `Future.cancel` returns only when the handler
        /// has, so it needs a task of its own.
        canceler: ?Io.Future(void) = null,
        result: anyerror!void = {},
        done: std.atomic.Value(bool) = .init(false),
    };

    /// A worker for `q`, not yet running. `gpa` has to be thread-safe (the
    /// handlers' arenas come from it). Do not move the `Worker` once another
    /// task has its address. While it lives, `q` is used through it: `enqueue`,
    /// `cancel`, `lockQueue`.
    ///
    /// Errors: `engine.InitError`, and those of `addCron` for `options.cron`.
    pub fn init(gpa: Allocator, io: Io, q: *Queue, options: engine_mod.Options) !Worker {
        const old = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(old);
        var engine: Engine = try .init(gpa, q, options);
        errdefer engine.deinit();
        const tasks = try gpa.alloc(Task, engine.slots.len);
        @memset(tasks, .{});
        return .{ .io = io, .engine = engine, .tasks = tasks };
    }

    /// Frees the worker; not while `run` is running. The queue stays the
    /// caller's and may be closed before this, once `run` has returned: from
    /// then on a handler that is still running gets `error.Stopped` from every
    /// call here that would use the queue. Calls of other tasks have to be over.
    ///
    /// **It waits for handlers that ignored their cancel** (`Report.stuck`), for
    /// as long as they run: a thread cannot be ended from outside, and its
    /// memory cannot be taken away. A program that must not wait for them exits
    /// without calling it; their jobs were already given back.
    pub fn deinit(w: *Worker) void {
        for (w.tasks) |*t| if (t.future != null) {
            w.join(t, true);
            w.engine.complete(t.slot, t.result);
        };
        if (w.compactor) |*c| c.await(w.io);
        const gpa = w.engine.gpa;
        gpa.free(w.tasks);
        w.engine.deinit();
        w.* = undefined;
    }

    // ── from any task or thread ──────────────────────────────────────────────

    /// `Queue.enqueue` under the worker's lock; an idle worker takes the job
    /// at once. Handlers may call it.
    pub fn enqueue(w: *Worker, job_type: []const u8, payload: []const u8, options: jobqueue.EnqueueOptions) !JobId {
        const q = try w.lockQueue();
        defer w.unlockQueue();
        return q.enqueue(job_type, payload, options);
    }

    /// Remove a job. One that runs is canceled, and removed when its handler
    /// ends with an error; if the handler succeeds after all, the job is done.
    /// `error.JobLeased`: somebody leased it by hand from the raw queue.
    pub fn cancel(w: *Worker, id: JobId) !engine_mod.CancelResult {
        _ = try w.lockQueue();
        defer w.unlockQueue();
        return w.engine.cancel(id);
    }

    /// Begin the shutdown and return at once; `run` returns when it is over.
    /// Running handlers may go on for `Options.grace_ns`. It takes a lock: not
    /// for a signal handler (read signals from a `signalfd`).
    pub fn stop(w: *Worker) void {
        w.stopWithin(w.engine.opts.grace_ns);
    }

    /// `stop` with a grace of the caller's; 0 cancels the handlers now. After
    /// `stop` it can only shorten the time that is left.
    pub fn stopWithin(w: *Worker, grace_ns: u64) void {
        w.lock();
        defer w.unlockQueue();
        if (!w.closed) w.engine.stop(grace_ns);
    }

    /// Take no new jobs until `setPaused(false)`; the running ones and the
    /// schedule go on.
    pub fn setPaused(w: *Worker, paused: bool) void {
        w.lock();
        defer w.unlockQueue();
        w.engine.setPaused(paused);
    }

    /// The same for one partition. In memory: a restart forgets it.
    pub fn setPartitionPaused(w: *Worker, partition: []const u8, paused: bool) Allocator.Error!void {
        w.lock();
        defer w.unlockQueue();
        return w.engine.setPartitionPaused(partition, paused);
    }

    /// Errors: `schedule.AddError`, and the store's.
    pub fn addCron(w: *Worker, entry: schedule_mod.CronEntry) !void {
        _ = try w.lockQueue();
        defer w.unlockQueue();
        return w.engine.addCron(entry);
    }

    /// Forgets the entry and when it last ran. Jobs it has enqueued stay.
    pub fn removeCron(w: *Worker, name: []const u8) !bool {
        _ = try w.lockQueue();
        defer w.unlockQueue();
        return w.engine.removeCron(name);
    }

    pub fn stats(w: *Worker) engine_mod.Stats {
        const old = w.io.swapCancelProtection(.blocked);
        defer _ = w.io.swapCancelProtection(old);
        w.mutex.lockUncancelable(w.io);
        defer w.mutex.unlock(w.io);
        return w.engine.stats();
    }

    /// The raw queue, for what has no call here: `status`, `deadLetterList`,
    /// `requeueDead`, the counters. The worker stands still until
    /// `unlockQueue`; do not call the `Worker` in between (the lock is not
    /// recursive).
    ///
    /// Misuse: `ack`, `nack`, `release` or `extendLease` on a job the worker
    /// runs, and `dequeue`: such a job is no longer the worker's, or never
    /// becomes it. If a lease taken by hand runs out, the worker reaps it.
    ///
    /// The calling task cannot be canceled until `unlockQueue`: a cancel in the
    /// middle of a write would poison the store.
    ///
    /// `error.Stopped` (nothing is locked then): `run` has returned with
    /// handlers still running, see `deinit`.
    pub fn lockQueue(w: *Worker) error{Stopped}!*Queue {
        w.lock();
        if (w.closed) {
            w.unlockQueue();
            return error.Stopped;
        }
        return w.engine.q;
    }

    fn lock(w: *Worker) void {
        const old = w.io.swapCancelProtection(.blocked);
        w.mutex.lockUncancelable(w.io);
        w.held_protection = old;
    }

    pub fn unlockQueue(w: *Worker) void {
        const old = w.held_protection;
        w.mutex.unlock(w.io);
        w.poke();
        _ = w.io.swapCancelProtection(old);
    }

    /// Have `run` look at the clocks and the queue now. Needed only after an
    /// injected clock was moved.
    pub fn poke(w: *Worker) void {
        _ = w.wake.fetchAdd(1, .release);
        w.io.futexWake(u32, &w.wake.raw, 1);
    }

    // ── run ──────────────────────────────────────────────────────────────────

    /// Work until `stop`. The caller's task takes jobs, writes their results
    /// and calls the hooks; handlers run on tasks of the `Io`.
    ///
    /// Canceling the task that runs this is a `stopWithin(0)`: the handlers are
    /// canceled, the leases given back, and then it returns; the cancel stays
    /// pending for the caller's next cancelation point.
    pub fn run(w: *Worker) RunError!engine_mod.Report {
        const io = w.io;
        if (w.ran) return error.AlreadyRun;
        w.ran = true;
        // Not a half-written record because this task was canceled.
        const old = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(old);
        var probe = io.concurrent(nothing, .{}) catch return error.ConcurrencyUnavailable;
        probe.await(io);

        var canceled = false;
        defer if (canceled) io.recancel();
        while (true) {
            const seen = w.wake.load(.acquire);
            w.mutex.lockUncancelable(io);
            w.collect();
            const step = w.engine.next();
            w.mutex.unlock(io);
            switch (step) {
                .start => |s| w.spawn(s),
                .cancel => |s| w.spawnCancel(s),
                .event => |ev| w.engine.opts.hooks.emit(ev),
                .compact => |c| w.spawnCompact(c),
                .wait => |ns| {
                    // Not `.unblocked`: a caller that blocked its cancel keeps it blocked.
                    if (!canceled) _ = io.swapCancelProtection(old);
                    defer _ = io.swapCancelProtection(.blocked);
                    io.futexWaitTimeout(u32, &w.wake.raw, seen, .{ .duration = .{
                        .raw = .fromNanoseconds(ns),
                        .clock = .awake,
                    } }) catch {
                        canceled = true;
                        w.stopWithin(0);
                    };
                },
                .stopped => |r| {
                    w.report = r;
                    if (r.stuck > 0) {
                        w.mutex.lockUncancelable(io);
                        defer w.mutex.unlock(io);
                        w.closed = true;
                    }
                    return if (r.fatal) error.StoreFailed else r;
                },
            }
        }
    }

    fn nothing() void {}

    /// Handlers and compactions that ended since the last look.
    fn collect(w: *Worker) void {
        for (w.tasks) |*t| {
            if (t.future == null or !t.done.load(.acquire)) continue;
            w.join(t, false);
            w.engine.complete(t.slot, t.result);
        }
        if (w.compactor) |*c| if (w.compact_done.load(.acquire)) {
            c.await(w.io);
            w.compactor = null;
            w.engine.compacted(w.compact_result);
        };
    }

    /// Whoever cancels a future has joined it; `Future` allows only one of the
    /// two at a time.
    fn join(w: *Worker, t: *Task, ask: bool) void {
        if (t.canceler) |*c| c.await(w.io) else if (ask) t.future.?.cancel(w.io) else t.future.?.await(w.io);
        t.canceler = null;
        t.future = null;
        t.done.store(false, .monotonic);
    }

    fn spawn(w: *Worker, s: *Slot) void {
        const t = &w.tasks[s.index];
        t.worker = w;
        t.slot = s;
        s.job.io = w.io;
        t.future = w.io.concurrent(handle, .{t}) catch {
            w.mutex.lockUncancelable(w.io);
            w.engine.startFailed(s);
            w.mutex.unlock(w.io);
            w.engine.opts.hooks.emit(.{ .trouble = .{ .doing = .starting, .err = error.ConcurrencyUnavailable } });
            return;
        };
        w.engine.opts.hooks.emit(.{ .started = &s.job });
    }

    fn handle(t: *Task) void {
        const h = t.slot.handler.?;
        t.result = h.func(h.ctx, &t.slot.job);
        const w = t.worker;
        t.done.store(true, .release);
        w.poke();
    }

    fn spawnCancel(w: *Worker, s: *Slot) void {
        const t = &w.tasks[s.index];
        t.canceler = w.io.concurrent(cancelTask, .{t}) catch {
            w.mutex.lockUncancelable(w.io);
            defer w.mutex.unlock(w.io);
            w.engine.cancelFailed(s);
            return;
        };
    }

    fn cancelTask(t: *Task) void {
        t.future.?.cancel(t.worker.io);
    }

    fn spawnCompact(w: *Worker, c: engine_mod.Compaction) void {
        w.compact_done.store(false, .monotonic);
        w.compactor = w.io.concurrent(compactTask, .{ w, c }) catch {
            w.mutex.lockUncancelable(w.io);
            defer w.mutex.unlock(w.io);
            // No task to spare: on this one, between two steps.
            w.engine.compacted(engine_mod.compact(&w.engine.q.db, w.engine.gpa, c));
            return;
        };
    }

    fn compactTask(w: *Worker, c: engine_mod.Compaction) void {
        w.compact_result = engine_mod.compact(&w.engine.q.db, w.engine.gpa, c);
        w.compact_done.store(true, .release);
        w.poke();
    }
};
