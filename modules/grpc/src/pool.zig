// SPDX-License-Identifier: MIT

//! `HandlerPool`: a bounded worker pool for gRPC handlers, wired into
//! `Router.pool`. Without one a connection's streams run one after another on
//! the connection's own task, so a handler blocked on a database or a queue
//! stops that connection reading at all (PING, SETTINGS and every other stream
//! included). With one each stream's handler runs on a worker thread and the
//! connection task goes back to reading, which is what grpc-go (a goroutine per
//! stream) and tonic (a task per stream) do by default.
//!
//! Two caps, as `http.h2_server.Dispatcher` documents: `per_connection`
//! handlers at once for one connection (the rest wait in the connection's
//! already-bounded stream table) and `global_cap` for the whole pool, over
//! which a new stream is refused with `RST_STREAM(REFUSED_STREAM)` (retryable,
//! HTTP/2 §8.7) rather than queued. The `gpa` of the `Router` must then be
//! thread-safe, and so must the handlers.

const std = @import("std");
const Allocator = std.mem.Allocator;
const http = @import("http");
const workerpool = @import("workerpool");

pub const Options = struct {
    /// Worker threads; null = one per CPU.
    workers: ?usize = null,
    /// Handlers running at once for one connection.
    per_connection: u32 = 8,
    /// Handlers running or about to run in the whole pool; null = 4 per CPU.
    global_cap: ?u32 = null,
};

pub const HandlerPool = struct {
    gpa: Allocator,
    pool: *workerpool.WorkerPool,
    per_connection: u32,
    global_cap: u32,
    live: std.atomic.Value(u32) = .init(0),

    const Slot = struct { p: *HandlerPool, task: http.h2_server.Task };

    /// Start the pool. `io` is the `std.Io` the workers park on (the one the
    /// server uses). Heap-allocated: the dispatcher keeps a pointer to it.
    pub fn init(gpa: Allocator, io: std.Io, options: Options) !*HandlerPool {
        const p = try gpa.create(HandlerPool);
        errdefer gpa.destroy(p);
        const cpus = std.Thread.getCpuCount() catch 1;
        p.* = .{
            .gpa = gpa,
            .pool = try workerpool.WorkerPool.init(gpa, .{ .io = io, .n_workers = options.workers }),
            .per_connection = @max(1, options.per_connection),
            .global_cap = options.global_cap orelse @intCast(@max(1, cpus * 4)),
        };
        return p;
    }

    /// Wait for the running handlers, stop the workers, free the pool. Stop
    /// serving first: a stream that arrives now is refused.
    pub fn deinit(p: *HandlerPool) void {
        p.pool.drain();
        p.pool.deinit();
        p.gpa.destroy(p);
    }

    /// The `http` dispatcher over this pool (what `Router.pool` installs).
    pub fn dispatcher(p: *HandlerPool) http.h2_server.Dispatcher {
        return .{ .ctx = p, .spawn = spawn, .finished = finished, .max_concurrent_handlers = p.per_connection };
    }

    fn spawn(ctx: ?*anyopaque, task: http.h2_server.Task) bool {
        const p: *HandlerPool = @ptrCast(@alignCast(ctx.?));
        // Reserve the global slot before enqueueing: a full pool refuses, it
        // never grows a queue behind itself.
        while (true) {
            const cur = p.live.load(.monotonic);
            if (cur >= p.global_cap) return false;
            if (p.live.cmpxchgWeak(cur, cur + 1, .acq_rel, .monotonic) == null) break;
        }
        const slot = p.gpa.create(Slot) catch {
            _ = p.live.fetchSub(1, .acq_rel);
            return false;
        };
        slot.* = .{ .p = p, .task = task };
        p.pool.submit(.{ .func = run, .ctx = slot }) catch {
            p.gpa.destroy(slot);
            _ = p.live.fetchSub(1, .acq_rel);
            return false;
        };
        return true;
    }

    fn run(ctx: *anyopaque) void {
        const slot: *Slot = @ptrCast(@alignCast(ctx));
        const p = slot.p;
        const task = slot.task;
        p.gpa.destroy(slot);
        task.func(task.ctx);
    }

    /// Before the connection starts the next call in the place of this one, so
    /// that the pool has the place then.
    fn finished(ctx: ?*anyopaque) void {
        const p: *HandlerPool = @ptrCast(@alignCast(ctx.?));
        _ = p.live.fetchSub(1, .acq_rel);
    }
};

// Mutation run 2026-12-15 (grpc whole module): the admission counter and the clamps.
const testing = std.testing;

const Gate = struct {
    open: std.atomic.Value(bool) = .init(false),
    ran: std.atomic.Value(u32) = .init(0),
    fn run(ctx: *anyopaque) void {
        const g: *Gate = @ptrCast(@alignCast(ctx));
        while (!g.open.load(.acquire)) std.Thread.yield() catch {};
        _ = g.ran.fetchAdd(1, .acq_rel);
    }
};

fn waitFor(cond: *const fn (*Gate, *HandlerPool, u32) bool, g: *Gate, p: *HandlerPool, want: u32) !void {
    var spins: usize = 0;
    while (!cond(g, p, want)) : (spins += 1) {
        if (spins > 5_000_000) return error.TestTimeout;
        std.Thread.yield() catch {};
    }
}

fn ranIs(g: *Gate, _: *HandlerPool, want: u32) bool {
    return g.ran.load(.acquire) == want;
}

test "HandlerPool: the global cap refuses past its count and a finished handler gives its place back" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const p = try HandlerPool.init(testing.allocator, threaded.io(), .{ .workers = 2, .per_connection = 0, .global_cap = 1 });
    defer p.deinit();
    // a per-connection limit of 0 means 1, not "nothing may run"
    try testing.expectEqual(@as(u32, 1), p.dispatcher().max_concurrent_handlers);
    var g: Gate = .{};
    const task: http.h2_server.Task = .{ .func = Gate.run, .ctx = &g };
    const d = p.dispatcher();
    try testing.expect(d.spawn(d.ctx, task));
    try testing.expect(!d.spawn(d.ctx, task)); // one live, cap 1
    g.open.store(true, .release);
    try waitFor(ranIs, &g, p, 1);
    d.finished.?(d.ctx); // the session's part
    try testing.expect(d.spawn(d.ctx, task)); // the place was given back
    try waitFor(ranIs, &g, p, 2);
    try testing.expect(!d.spawn(d.ctx, task)); // only `finished` gives it back
}

test "HandlerPool: the default cap is four handlers per CPU, and a failed spawn gives its place back" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const p = try HandlerPool.init(testing.allocator, threaded.io(), .{ .workers = 1 });
    defer p.deinit();
    const cpus = std.Thread.getCpuCount() catch 1;
    try testing.expectEqual(@as(u32, @intCast(@max(1, cpus * 4))), p.global_cap);

    var g: Gate = .{};
    g.open.store(true, .release);
    const task: http.h2_server.Task = .{ .func = Gate.run, .ctx = &g };
    const d = p.dispatcher();
    // the slot cannot be allocated
    const real = p.gpa;
    var failing = std.testing.FailingAllocator.init(real, .{ .fail_index = 0 });
    p.gpa = failing.allocator();
    try testing.expect(!d.spawn(d.ctx, task));
    p.gpa = real;
    try testing.expectEqual(@as(u32, 0), p.live.load(.acquire));
    // the queue no longer takes work
    p.pool.drain();
    try testing.expect(!d.spawn(d.ctx, task));
    try testing.expectEqual(@as(u32, 0), p.live.load(.acquire));
}
