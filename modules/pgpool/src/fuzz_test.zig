// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for the pool core (2026-12-03).
//!
//! `pgpool-ops`: one pool with drawn limits, driven by a sequence of drawn
//! operations from a single task: acquire (with no wait), queue a waiter and
//! later end its wait (woken, timed out or canceled — the pool's own
//! `afterWait`, interleaved with everything else), release (clean, dirty, or
//! with the connection dead), discard, detach, `reset`, `warm`, `maintain`
//! (with keepalive pings and leak counting), the clock moved on, connects
//! failing or not, and `close`. The manager's clock and random
//! draws come from the source, so a seed replays exactly.
//!
//! Oracles, after every operation: the connections open equal the pool's
//! total minus the slots granted and not yet connected, and never exceed
//! `max_size`; the counts in use and granted match the driver's own
//! bookkeeping; no acquire waits while an idle connection or a free slot
//! exists (no lost wakeup), and none at all once closed; a connection handed
//! out is within its lifetime and idle limit, of the current generation, and
//! not also idle; after `maintain`, no idle connection is past `keepalive`
//! unpinged and every loan past `leak_threshold` is counted; an acquire
//! refused for `max_waiting` had that many waiting; `drained` stays unset
//! while a waiter `close` failed has not returned. An acquire that times out did so only
//! with no idle connection and no free slot; one with a free slot, the
//! server up and the pool open succeeds. At the end every waiter and loan is
//! settled and `deinit` returns (a lost slot hangs it: the driver's watchdog
//! reports `HANG`) with nothing leaked.
//!
//! Driver: `PGPOOL_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver).

const std = @import("std");
const testing = std.testing;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;
const pool = @import("pool.zig");

const Label = enum {
    acquire_new,
    acquire_idle,
    acquire_timeout,
    acquire_failed,
    acquire_closed,
    stale_closed,
    waiter_conn,
    waiter_slot,
    waiter_timeout,
    waiter_canceled,
    waiter_gave_back,
    waiter_closed,
    refused,
    released,
    release_refused,
    discarded,
    detached,
    reset,
    warmed,
    warm_failed,
    keepalive_closed,
    leak,
    maintained,
    closed,
};

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

fn fail(comptime fmt: []const u8, args: anytype) error{FuzzOracle} {
    std.debug.print("pgpool fuzz: " ++ fmt ++ "\n", args);
    return error.FuzzOracle;
}

const SimConn = struct {
    id: u32,
    alive: bool = true,
    dirty: bool = false,
};

/// The manager: a clock and random draws of the driver's, connects that
/// fail on demand, and a count of what is open.
const Sim = struct {
    gpa: Allocator,
    t: i96 = std.time.ns_per_s,
    rand: std.Random.DefaultPrng,
    open: u32 = 0,
    peak: u32 = 0,
    next_id: u32 = 1,
    fail: bool = false,

    pub const Conn = *SimConn;
    pub const ConnectError = Allocator.Error || error{ConnectionFailed};

    pub fn connect(s: *Sim, io: Io) ConnectError!*SimConn {
        _ = io;
        if (s.fail) return error.ConnectionFailed;
        const c = try s.gpa.create(SimConn);
        c.* = .{ .id = s.next_id };
        s.next_id += 1;
        s.open += 1;
        s.peak = @max(s.peak, s.open);
        return c;
    }

    pub fn close(s: *Sim, c: *SimConn) void {
        s.open -= 1;
        s.gpa.destroy(c);
    }

    pub fn ping(_: *Sim, c: *SimConn) Io.Cancelable!bool {
        return c.alive;
    }

    pub fn check(_: *Sim, c: *SimConn) bool {
        return c.alive;
    }

    pub fn recycle(_: *Sim, c: *SimConn) bool {
        return !c.dirty;
    }

    pub fn now(s: *Sim, io: Io) Io.Timestamp {
        _ = io;
        return .{ .nanoseconds = s.t };
    }

    pub fn random(s: *Sim, io: Io, buf: []u8) void {
        _ = io;
        s.rand.random().bytes(buf);
    }

    pub fn deinit(_: *Sim) void {}
};

const P = pool.Pool(Sim);
const T = P.testing;

const ms = std.time.ns_per_ms;

fn optMs(comptime S: type, src: *S, lo: u16, hi: u16) ?Io.Duration {
    if (src.valueRangeAtMost(u8, 0, 3) == 0) return null;
    return .fromMilliseconds(src.valueRangeAtMost(u16, lo, hi));
}

const Model = struct {
    held: std.ArrayList(*P.Pooled) = .empty,
    waiters: std.ArrayList(*T.Waiter) = .empty,
    closed: bool = false,
};

fn fuzzOps(comptime S: type, src: *S, gpa: Allocator) !void {
    const io = testing.io;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const max: u32 = src.valueRangeAtMost(u8, 1, 4);
    var opts: pool.Options = .{
        .max_size = max,
        .min_size = src.valueRangeAtMost(u8, 0, @intCast(max)),
        .max_lifetime = optMs(S, src, 1, 100),
        .max_idle = optMs(S, src, 1, 100),
        .ping_after_idle = optMs(S, src, 0, 50),
        .keepalive = optMs(S, src, 0, 10), // short: the pruning by age or idleness comes first
        .leak_threshold = optMs(S, src, 0, 100),
        .max_waiting = if (src.value(bool)) src.valueRangeAtMost(u8, 0, 3) else null,
        .retry_min = .fromMilliseconds(src.valueRangeAtMost(u8, 1, 20)),
        .retry_max = .fromMilliseconds(src.valueRangeAtMost(u8, 20, 80)),
    };
    if (opts.max_lifetime) |l| if (src.value(bool)) {
        opts.max_lifetime_jitter = .{ .nanoseconds = @divTrunc(l.nanoseconds, src.valueRangeAtMost(u8, 1, 4)) };
    };
    const p = try P.init(gpa, io, .{ .gpa = gpa, .rand = .init(src.value(u64)) }, opts);
    var m: Model = .{};
    defer {
        // Settle everything; a slot lost on the way hangs deinit.
        for (m.waiters.items) |w| _ = T.finish(p, w, error.Canceled) catch null;
        for (m.held.items) |c| c.release();
        p.deinit();
        m.held.deinit(gpa);
        m.waiters.deinit(gpa);
    }

    const steps = src.valueRangeAtMost(u8, 1, 60);
    for (0..steps) |_| {
        const sim = &p.manager;
        switch (src.valueRangeAtMost(u8, 0, 14)) {
            0, 1 => {
                const pre = p.stats();
                if (p.acquire(.{ .timeout = .zero })) |c| {
                    try handedOut(p, &m, c, gpa);
                    if (p.stats().created > pre.created) mark(.acquire_new) else mark(.acquire_idle);
                } else |e| switch (e) {
                    error.Timeout => {
                        if (pre.idle != 0 or pre.total < max) return fail("timed out with idle {d}, total {d} of {d}", .{ pre.idle, pre.total, max });
                        mark(.acquire_timeout);
                    },
                    error.ConnectionFailed => {
                        if (!sim.fail) return fail("connect failed with the server up", .{});
                        mark(.acquire_failed);
                    },
                    error.PoolClosed => {
                        if (!m.closed) return fail("PoolClosed on an open pool", .{});
                        mark(.acquire_closed);
                    },
                    error.TooManyWaiting => {
                        const mw = p.max_waiting orelse return fail("TooManyWaiting with no limit", .{});
                        if (pre.waiting < mw or pre.idle != 0 or pre.total < max) return fail("TooManyWaiting with {d} of {d} waiting", .{ pre.waiting, mw });
                        mark(.refused);
                    },
                    else => return e,
                }
                const post = p.stats();
                if (post.closed_lifetime + post.closed_idle + post.closed_ping > pre.closed_lifetime + pre.closed_idle + pre.closed_ping) mark(.stale_closed);
            },
            2 => {
                // A waiter, when an acquire would wait now.
                const w = try arena.create(T.Waiter);
                w.* = .{};
                if (T.enqueue(p, w)) |got| {
                    if (got) |g| {
                        // It would not wait: take what it got, as acquire does.
                        if (T.claim(p, g)) |maybe| {
                            if (maybe) |c| try handedOut(p, &m, c, gpa);
                        } else |e| switch (e) {
                            error.ConnectionFailed => if (!sim.fail) return fail("connect failed with the server up", .{}),
                            else => return e,
                        }
                    } else try m.waiters.append(gpa, w);
                } else |e| switch (e) {
                    error.PoolClosed => {
                        if (!m.closed) return fail("PoolClosed on an open pool", .{});
                        mark(.acquire_closed);
                    },
                    error.TooManyWaiting => {
                        const mw = p.max_waiting orelse return fail("TooManyWaiting with no limit", .{});
                        if (p.stats().waiting < mw) return fail("TooManyWaiting with {d} of {d} waiting", .{ p.stats().waiting, mw });
                        mark(.refused);
                    },
                }
            },
            3, 4 => if (m.waiters.items.len > 0) {
                const i = src.index(m.waiters.items.len);
                const w = m.waiters.orderedRemove(i);
                const granted = w.grant;
                const outcome: Io.Event.WaitTimeoutError!void = switch (src.valueRangeAtMost(u8, 0, 2)) {
                    0 => if (granted == .none) error.Timeout else {},
                    1 => error.Timeout,
                    else => error.Canceled,
                };
                const canceled = if (outcome) |_| false else |e| e == error.Canceled;
                if (T.finish(p, w, outcome)) |maybe| {
                    if (granted == .none or granted == .closed or canceled or m.closed) return fail("an ungranted, canceled or closed wait succeeded", .{});
                    if (granted == .conn) mark(.waiter_conn) else mark(.waiter_slot);
                    if (maybe) |c| try handedOut(p, &m, c, gpa);
                } else |e| switch (e) {
                    error.Timeout => {
                        if (granted != .none) return fail("a granted wait timed out", .{});
                        mark(.waiter_timeout);
                    },
                    error.Canceled => {
                        if (!canceled) return fail("canceled without a cancel", .{});
                        if (granted == .closed) return fail("canceled after the closed grant", .{});
                        if (granted == .none) mark(.waiter_canceled) else mark(.waiter_gave_back);
                    },
                    error.PoolClosed => {
                        if (!m.closed) return fail("PoolClosed on an open pool", .{});
                        mark(.waiter_closed);
                    },
                    error.ConnectionFailed => if (!sim.fail or granted == .none or granted == .closed) return fail("connect failed with the server up", .{}),
                    else => return e,
                }
            },
            5, 6 => if (m.held.items.len > 0) {
                const c = m.held.swapRemove(src.index(m.held.items.len));
                switch (src.valueRangeAtMost(u8, 0, 5)) {
                    0 => c.conn.dirty = true,
                    1 => c.conn.alive = false,
                    else => {},
                }
                const pre = p.stats();
                const how = src.valueRangeAtMost(u8, 0, 9);
                if (how == 0) {
                    c.discard();
                    mark(.discarded);
                } else if (how == 1) {
                    // The connection is ours now: closed here, as a caller would.
                    const conn = c.detach();
                    if (p.stats().detached != pre.detached + 1) return fail("detach not counted", .{});
                    sim.close(conn);
                    mark(.detached);
                } else {
                    c.release();
                    if (p.stats().closed_release > pre.closed_release) mark(.release_refused) else mark(.released);
                }
            },
            7 => {
                // Often after a while: what the background task would see.
                if (src.value(bool)) sim.t += @as(i96, src.valueRangeAtMost(u8, 0, 30)) * ms;
                const pre = p.stats();
                _ = p.maintain();
                const post = p.stats();
                mark(.maintained);
                if (post.closed_ping > pre.closed_ping) mark(.keepalive_closed);
                if (post.leaks > pre.leaks) mark(.leak);
                const t = sim.t;
                if (!m.closed) if (p.keepalive) |k| for (p.idle[0..p.idle_len]) |c| {
                    if (c.checked.nanoseconds < t - k.nanoseconds) return fail("idle past keepalive, unpinged", .{});
                };
                // A closed pool is not maintained any more (`run` has stopped too).
                if (!m.closed) if (p.leak_threshold) |lt| for (m.held.items) |c| {
                    if (t - c.lent_at.nanoseconds >= lt.nanoseconds and !c.leak_counted) return fail("a leak not counted", .{});
                };
            },
            8 => sim.t += @as(i96, src.valueRangeAtMost(u8, 0, 120)) * ms,
            9 => sim.fail = !sim.fail,
            10 => {
                p.reset();
                if (!m.closed) mark(.reset);
                const gen = p.generation.raw;
                for (p.idle[0..p.idle_len]) |c| if (c.generation != gen) return fail("an idle connection of an older generation after reset", .{});
            },
            11 => if (p.warm()) {
                if (m.closed) return fail("warm succeeded on a closed pool", .{});
                if (p.stats().total < p.min_size) return fail("warm returned short of min_size", .{});
                mark(.warmed);
            } else |e| switch (e) {
                error.ConnectionFailed => {
                    if (!sim.fail) return fail("warm: connect failed with the server up", .{});
                    mark(.warm_failed);
                },
                error.PoolClosed => if (!m.closed) return fail("warm: PoolClosed on an open pool", .{}),
                else => return e,
            },
            12, 13 => {},
            else => if (src.valueRangeAtMost(u8, 0, 5) == 0) {
                p.close();
                m.closed = true;
                mark(.closed);
            },
        }
        try invariants(p, &m, max);
    }
}

/// `c` was just handed out: within its limits, not idle, and now on loan.
fn handedOut(p: *P, m: *Model, c: *P.Pooled, gpa: Allocator) !void {
    for (m.held.items) |h| if (h == c) return fail("handed out twice", .{});
    // Held first, so a failed check below still gives it back at the end.
    try m.held.append(gpa, c);
    const t = p.manager.t;
    if (c.expires) |e| if (t >= e.nanoseconds) return fail("handed out past its lifetime", .{});
    if (p.max_idle) |mi| if (t - c.idle_since.nanoseconds >= mi.nanoseconds) return fail("handed out past its idle limit", .{});
    if (c.conn.dirty) return fail("a connection recycle refused was handed out again", .{});
    if (c.generation != p.generation.raw) return fail("a connection of an older generation handed out", .{});
    for (p.idle[0..p.idle_len]) |i| if (i == c) return fail("handed out and idle at once", .{});
}

fn invariants(p: *P, m: *Model, max: u32) !void {
    const s = p.stats();
    var granted_conn: u32 = 0;
    var granted_slot: u32 = 0;
    var queued: u32 = 0;
    var closed_grants: u32 = 0;
    for (m.waiters.items) |w| switch (w.grant) {
        .none => queued += 1,
        .conn => granted_conn += 1,
        .slot => granted_slot += 1,
        .closed => closed_grants += 1,
        .idle => return fail("a waiter granted an idle connection", .{}),
    };
    if (s.total > max or p.manager.peak > max) return fail("{d} open (peak {d}) over max {d}", .{ s.total, p.manager.peak, max });
    if (s.creating != granted_slot) return fail("creating {d}, slots granted {d}", .{ s.creating, granted_slot });
    if (p.manager.open != s.total - s.creating) return fail("{d} open, pool counts {d} - {d}", .{ p.manager.open, s.total, s.creating });
    if (s.waiting != queued) return fail("{d} waiting, {d} queued", .{ s.waiting, queued });
    if (s.in_use != m.held.items.len + granted_conn) return fail("{d} in use, {d} held + {d} granted", .{ s.in_use, m.held.items.len, granted_conn });
    if (s.waiting > 0 and (s.idle > 0 or s.total < max)) return fail("a waiter with idle {d}, total {d} of {d}", .{ s.idle, s.total, max });
    if (m.closed and (s.idle != 0 or s.waiting != 0)) return fail("closed with idle {d}, waiting {d}", .{ s.idle, s.waiting });
    if (closed_grants > 0 and p.drained.isSet()) return fail("drained with {d} closed waiters still to return", .{closed_grants});
}

// ── driver ──────────────────────────────────────────────────────────────────

test "fuzz driver: PGPOOL_FUZZ (ops)" {
    try fuzz_driver.run(fuzzOps, .{ .prefix = "PGPOOL_FUZZ", .name = "pgpool-ops" });
}

test "fuzz harness: ops, 600 seeds, reaches every outcome" {
    counts = @splat(0);
    for (0..600) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzOps(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("pgpool-ops seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: pgpool-ops label {t} never hit in 600 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}

test "fuzz: ops never panic" {
    try testing.fuzz({}, struct {
        fn f(_: void, sm: *std.testing.Smith) anyerror!void {
            try fuzzOps(std.testing.Smith, sm, testing.allocator);
        }
    }.f, .{});
}
