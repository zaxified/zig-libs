// SPDX-License-Identifier: MIT

//! The core against a fake manager: sizing, the waiters' order, deadlines,
//! cancellation, lifetimes, idle limits, the ping, release, maintenance,
//! closing, and a concurrent run that counts what is open.

const std = @import("std");
const testing = std.testing;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const pool = @import("pool.zig");

pub const FakeConn = struct {
    id: u32,
    alive: bool = true,
    /// `recycle` refuses it.
    dirty: bool = false,
};

pub const Fake = struct {
    gpa: Allocator,
    next_id: std.atomic.Value(u32) = .init(1),
    open: std.atomic.Value(u32) = .init(0),
    peak: std.atomic.Value(u32) = .init(0),
    connects: std.atomic.Value(u32) = .init(0),
    pings: std.atomic.Value(u32) = .init(0),
    fail: std.atomic.Value(bool) = .init(false),
    /// `check` refuses every connection.
    refuse: bool = false,
    deinits: ?*u32 = null,

    pub const Conn = *FakeConn;
    pub const ConnectError = Allocator.Error || error{ConnectionFailed};

    pub fn connect(f: *Fake, io: Io) ConnectError!*FakeConn {
        _ = io;
        _ = f.connects.fetchAdd(1, .monotonic);
        if (f.fail.load(.monotonic)) return error.ConnectionFailed;
        const c = try f.gpa.create(FakeConn);
        c.* = .{ .id = f.next_id.fetchAdd(1, .monotonic) };
        const n = f.open.fetchAdd(1, .monotonic) + 1;
        _ = f.peak.fetchMax(n, .monotonic);
        return c;
    }

    pub fn close(f: *Fake, c: *FakeConn) void {
        _ = f.open.fetchSub(1, .monotonic);
        f.gpa.destroy(c);
    }

    pub fn ping(f: *Fake, c: *FakeConn) Io.Cancelable!bool {
        _ = f.pings.fetchAdd(1, .monotonic);
        return c.alive;
    }

    pub fn check(f: *Fake, c: *FakeConn) bool {
        _ = c;
        return !f.refuse;
    }

    pub fn recycle(f: *Fake, c: *FakeConn) bool {
        _ = f;
        return !c.dirty;
    }

    pub fn deinit(f: *Fake) void {
        if (f.deinits) |d| d.* += 1;
    }
};

const P = pool.Pool(Fake);

/// No timing in the way: no lifetime, idle limit or ping unless a test asks.
pub const quiet: pool.Options = .{ .max_lifetime = null, .max_idle = null, .ping_after_idle = null };

pub fn with(o: pool.Options, comptime field: []const u8, v: anytype) pool.Options {
    var r = o;
    @field(r, field) = v;
    return r;
}

fn sleepMs(io: Io, ms: i64) void {
    io.sleep(.fromMilliseconds(ms), .awake) catch {};
}

/// Polls until `pred(p)` holds (another task got there), or fails the test
/// after 10 s.
fn waitFor(io: Io, p: *P, comptime pred: fn (pool.Stats) bool) !void {
    var i: u32 = 0;
    while (i < 10_000) : (i += 1) {
        if (pred(p.stats())) return;
        sleepMs(io, 1);
    }
    return error.TestTimedOut;
}

test "acquire connects on demand; release keeps the connection; the next acquire reuses it" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 2));
    defer p.deinit();
    try testing.expectEqual(@as(u32, 0), p.manager.open.load(.monotonic)); // nothing made by init

    const a = try p.acquire(.{});
    try testing.expectEqual(@as(u32, 1), a.conn.id);
    const b = try p.acquire(.{});
    try testing.expectEqual(@as(u32, 2), b.conn.id);
    var s = p.stats();
    try testing.expectEqual(@as(u32, 2), s.total);
    try testing.expectEqual(@as(u32, 2), s.in_use);
    a.release();
    b.release();
    s = p.stats();
    try testing.expectEqual(@as(u32, 2), s.idle);
    try testing.expectEqual(@as(u32, 0), s.in_use);

    // The most recently released first.
    const c = try p.acquire(.{});
    try testing.expectEqual(@as(u32, 2), c.conn.id);
    c.release();
    try testing.expectEqual(@as(u32, 2), p.manager.connects.load(.monotonic));
    s = p.stats();
    try testing.expectEqual(@as(u64, 3), s.acquired);
    try testing.expectEqual(@as(u64, 2), s.created);
}

test "a full pool: the acquire waits and times out at its deadline; nothing is left queued" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    defer p.deinit();
    const a = try p.acquire(.{});
    const t0 = Io.Clock.awake.now(io);
    try testing.expectError(error.Timeout, p.acquire(.{ .timeout = .fromMilliseconds(30) }));
    const waited = t0.durationTo(Io.Clock.awake.now(io));
    try testing.expect(waited.nanoseconds >= 30 * std.time.ns_per_ms);
    const s = p.stats();
    try testing.expectEqual(@as(u64, 1), s.timeouts);
    try testing.expectEqual(@as(u32, 0), s.waiting);
    try testing.expectEqual(@as(u32, 1), p.manager.connects.load(.monotonic));
    a.release();
    // The timed-out waiter is gone: the release went idle, not to it.
    try testing.expectEqual(@as(u32, 1), p.stats().idle);
}

fn acquireId(p: *P, timeout: ?Io.Duration) P.AcquireError!u32 {
    const c = try p.acquire(.{ .timeout = timeout });
    defer c.release();
    return c.conn.id;
}

fn oneWaiting(s: pool.Stats) bool {
    return s.waiting == 1;
}

test "a release hands the connection to the waiting acquire" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    defer p.deinit();
    const a = try p.acquire(.{});
    var fut = try io.concurrent(acquireId, .{ p, null });
    try waitFor(io, p, oneWaiting);
    a.release();
    try testing.expectEqual(@as(u32, 1), try fut.await(io));
    const s = p.stats();
    try testing.expectEqual(@as(u64, 1), s.waited);
    try testing.expectEqual(@as(u32, 1), p.manager.connects.load(.monotonic));
}

const Order = struct {
    mutex: Io.Mutex = .init,
    seen: [8]u32 = undefined,
    len: usize = 0,

    fn waiter(o: *Order, io: Io, p: *P, tag: u32) P.AcquireError!void {
        const c = try p.acquire(.{});
        o.mutex.lockUncancelable(io);
        o.seen[o.len] = tag;
        o.len += 1;
        o.mutex.unlock(io);
        c.release();
    }
};

fn waitingIs(comptime n: u32) fn (pool.Stats) bool {
    return struct {
        fn f(s: pool.Stats) bool {
            return s.waiting == n;
        }
    }.f;
}

test "waiters are served in the order they came" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    defer p.deinit();
    const held = try p.acquire(.{});
    var o: Order = .{};
    var f1 = try io.concurrent(Order.waiter, .{ &o, io, p, 1 });
    try waitFor(io, p, waitingIs(1));
    var f2 = try io.concurrent(Order.waiter, .{ &o, io, p, 2 });
    try waitFor(io, p, waitingIs(2));
    var f3 = try io.concurrent(Order.waiter, .{ &o, io, p, 3 });
    try waitFor(io, p, waitingIs(3));
    held.release();
    try f1.await(io);
    try f2.await(io);
    try f3.await(io);
    try testing.expectEqualSlices(u32, &.{ 1, 2, 3 }, o.seen[0..o.len]);
    try testing.expectEqual(@as(u32, 1), p.manager.connects.load(.monotonic));
}

test "a release the manager refuses closes the connection; its slot goes to the waiter, which connects" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    defer p.deinit();
    const a = try p.acquire(.{});
    a.conn.dirty = true;
    var fut = try io.concurrent(acquireId, .{ p, null });
    try waitFor(io, p, oneWaiting);
    a.release();
    try testing.expectEqual(@as(u32, 2), try fut.await(io));
    const s = p.stats();
    try testing.expectEqual(@as(u64, 1), s.closed_release);
    try testing.expectEqual(@as(u32, 1), s.total);
    try testing.expectEqual(@as(u32, 1), p.manager.open.load(.monotonic));
}

test "discard closes the connection and frees its slot" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    defer p.deinit();
    const a = try p.acquire(.{});
    a.discard();
    var s = p.stats();
    try testing.expectEqual(@as(u64, 1), s.discarded);
    try testing.expectEqual(@as(u32, 0), s.total);
    const b = try p.acquire(.{ .timeout = .fromMilliseconds(1) });
    try testing.expectEqual(@as(u32, 2), b.conn.id);
    b.release();
    s = p.stats();
    try testing.expectEqual(@as(u32, 1), s.total);
}

test "lifetime: past it a connection is closed on release, and on acquire the next one is made" {
    const io = testing.io;
    var o = with(quiet, "max_size", 2);
    o.max_lifetime = .fromMilliseconds(5);
    o.max_lifetime_jitter = .zero;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
    defer p.deinit();

    const a = try p.acquire(.{});
    a.release(); // young: kept
    try testing.expectEqual(@as(u32, 1), p.stats().idle);
    sleepMs(io, 10);
    const b = try p.acquire(.{}); // the idle one expired: closed, a new one made
    try testing.expectEqual(@as(u32, 2), b.conn.id);
    try testing.expectEqual(@as(u64, 1), p.stats().closed_lifetime);
    sleepMs(io, 10);
    b.release(); // expired while on loan: closed, not kept
    const s = p.stats();
    try testing.expectEqual(@as(u64, 2), s.closed_lifetime);
    try testing.expectEqual(@as(u32, 0), s.total);
    try testing.expectEqual(@as(u32, 0), p.manager.open.load(.monotonic));
}

test "lifetime jitter: each expiry lies in [lifetime - jitter, lifetime] after creation, and they differ" {
    const io = testing.io;
    var o = with(quiet, "max_size", 32);
    o.max_lifetime = .fromSeconds(3600);
    o.max_lifetime_jitter = .fromSeconds(600);
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
    defer p.deinit();
    var held: [32]*P.Pooled = undefined;
    var distinct: std.AutoHashMapUnmanaged(i96, void) = .empty;
    defer distinct.deinit(testing.allocator);
    for (&held) |*h| {
        h.* = try p.acquire(.{});
        const life = h.*.expires.?.nanoseconds - h.*.created.nanoseconds;
        try testing.expect(life <= 3600 * std.time.ns_per_s);
        try testing.expect(life >= 3000 * std.time.ns_per_s);
        try distinct.put(testing.allocator, life, {});
    }
    for (held) |h| h.release();
    try testing.expect(distinct.count() > 16);
}

test "lifetime jitter: by default 5 % of the lifetime; none without a lifetime" {
    const io = testing.io;
    var o = quiet;
    o.max_lifetime = .fromSeconds(3600);
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
    defer p.deinit();
    try testing.expectEqual(@as(i96, 180 * std.time.ns_per_s), p.jitter.nanoseconds);
    const q = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, quiet);
    defer q.deinit();
    try testing.expectEqual(@as(i96, 0), q.jitter.nanoseconds);
    const a = try q.acquire(.{});
    try testing.expect(a.expires == null);
    a.release();
}

test "max_idle: a connection idle longer is closed on acquire and the next one is made" {
    const io = testing.io;
    var o = with(quiet, "max_size", 2);
    o.max_idle = .fromMilliseconds(5);
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    a.release();
    const b = try p.acquire(.{}); // idle a moment only: reused
    try testing.expectEqual(@as(u32, 1), b.conn.id);
    b.release();
    sleepMs(io, 10);
    const c = try p.acquire(.{});
    try testing.expectEqual(@as(u32, 2), c.conn.id);
    c.release();
    try testing.expectEqual(@as(u64, 1), p.stats().closed_idle);
}

test "ping after idleness: a dead connection is closed and the next idle one tried; a fresh one is not pinged" {
    const io = testing.io;
    var o = with(quiet, "max_size", 3);
    o.ping_after_idle = .fromMilliseconds(5);
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    const b = try p.acquire(.{});
    b.release();
    a.conn.alive = false;
    a.release(); // on top: taken first
    sleepMs(io, 10);
    const c = try p.acquire(.{});
    try testing.expectEqual(@as(u32, 2), c.conn.id);
    try testing.expectEqual(@as(u32, 2), p.manager.pings.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), p.stats().closed_ping);
    c.conn.alive = false;
    c.release();
    // Idle well under 5 ms: handed out without a ping, dead or not.
    const d = try p.acquire(.{});
    try testing.expectEqual(@as(u32, 2), d.conn.id);
    try testing.expectEqual(@as(u32, 2), p.manager.pings.load(.monotonic));
    d.discard();
}

test "check: a refused connection is closed and a new one made" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    defer p.deinit();
    const a = try p.acquire(.{});
    a.release();
    p.manager.refuse = true;
    const b = try p.acquire(.{}); // a fresh connection is not checked
    try testing.expectEqual(@as(u32, 2), b.conn.id);
    b.release();
    try testing.expectEqual(@as(u64, 1), p.stats().closed_ping);
}

test "a failed connect: the acquire gets the error and the slot is free again" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    defer p.deinit();
    p.manager.fail.store(true, .monotonic);
    try testing.expectError(error.ConnectionFailed, p.acquire(.{}));
    try testing.expectError(error.ConnectionFailed, p.acquire(.{}));
    var s = p.stats();
    try testing.expectEqual(@as(u64, 2), s.connect_failures);
    try testing.expectEqual(@as(u32, 0), s.total);
    try testing.expectEqual(@as(u32, 0), s.creating);
    p.manager.fail.store(false, .monotonic);
    const a = try p.acquire(.{});
    a.release();
    s = p.stats();
    try testing.expectEqual(@as(u32, 1), s.total);
}

test "maintain: fills to min_size, closes idle ones past max_idle down to min_size, and expired ones" {
    const io = testing.io;
    var o = with(quiet, "max_size", 4);
    o.min_size = 2;
    o.max_idle = .fromMilliseconds(5);
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
    defer p.deinit();
    try testing.expect(p.maintain());
    var s = p.stats();
    try testing.expectEqual(@as(u32, 2), s.idle);
    try testing.expectEqual(@as(u64, 0), s.acquired);

    var held: [4]*P.Pooled = undefined;
    for (&held) |*h| h.* = try p.acquire(.{});
    for (held) |h| h.release();
    try testing.expectEqual(@as(u32, 4), p.stats().idle);
    sleepMs(io, 10);
    try testing.expect(p.maintain());
    s = p.stats();
    try testing.expectEqual(@as(u32, 2), s.idle);
    try testing.expectEqual(@as(u64, 2), s.closed_idle);
    try testing.expectEqual(@as(u32, 2), p.manager.open.load(.monotonic));
}

test "maintain: an expired idle connection is replaced even at min_size" {
    const io = testing.io;
    var o = with(quiet, "max_size", 2);
    o.min_size = 1;
    o.max_lifetime = .fromMilliseconds(5);
    o.max_lifetime_jitter = .zero;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
    defer p.deinit();
    try testing.expect(p.maintain());
    sleepMs(io, 10);
    try testing.expect(p.maintain());
    const s = p.stats();
    try testing.expectEqual(@as(u64, 1), s.closed_lifetime);
    try testing.expectEqual(@as(u32, 1), s.idle);
    try testing.expectEqual(@as(u32, 2), p.manager.connects.load(.monotonic));
}

test "maintain: after a failed connect it waits out a backoff that doubles; a success resets it" {
    const io = testing.io;
    var o = with(quiet, "max_size", 2);
    o.min_size = 1;
    o.retry_min = .fromMilliseconds(20);
    o.retry_max = .fromMilliseconds(30);
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
    defer p.deinit();
    p.manager.fail.store(true, .monotonic);
    try testing.expect(!p.maintain());
    try testing.expectEqual(@as(u32, 1), p.manager.connects.load(.monotonic));
    try testing.expect(!p.maintain()); // within the backoff: no attempt
    try testing.expectEqual(@as(u32, 1), p.manager.connects.load(.monotonic));
    try testing.expectEqual(@as(i96, 30 * std.time.ns_per_ms), p.retry_delay.nanoseconds); // doubled, capped
    sleepMs(io, 25); // past 20 ms + up to 10 %
    try testing.expect(!p.maintain());
    try testing.expectEqual(@as(u32, 2), p.manager.connects.load(.monotonic));
    // An acquire is not held back by the backoff.
    try testing.expectError(error.ConnectionFailed, p.acquire(.{}));
    try testing.expectEqual(@as(u32, 3), p.manager.connects.load(.monotonic));
    p.manager.fail.store(false, .monotonic);
    sleepMs(io, 35);
    try testing.expect(p.maintain());
    try testing.expect(p.retry_at == null);
    try testing.expectEqual(@as(i96, 20 * std.time.ns_per_ms), p.retry_delay.nanoseconds);
}

fn acquireResult(p: *P) P.AcquireError!void {
    const c = try p.acquire(.{});
    c.release();
}

test "close: a waiting acquire and later ones fail; a connection on loan is closed when released" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    const held = try p.acquire(.{});
    var fut = try io.concurrent(acquireResult, .{p});
    try waitFor(io, p, oneWaiting);
    p.close();
    try testing.expectError(error.PoolClosed, fut.await(io));
    try testing.expectError(error.PoolClosed, p.acquire(.{}));
    try testing.expectEqual(@as(u32, 1), p.manager.open.load(.monotonic));
    try testing.expect(!p.maintain());
    p.close(); // again: nothing
    held.release();
    try testing.expectEqual(@as(u32, 0), p.manager.open.load(.monotonic));
    p.deinit();
}

test "close: idle connections are closed at once" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 3));
    const a = try p.acquire(.{});
    const b = try p.acquire(.{});
    const c = try p.acquire(.{});
    a.release();
    b.release();
    p.close();
    try testing.expectEqual(@as(u32, 1), p.manager.open.load(.monotonic));
    try testing.expectEqual(@as(u32, 1), p.stats().total);
    c.release();
    try testing.expectEqual(@as(u32, 0), p.manager.open.load(.monotonic));
    p.deinit();
}

test "deinit waits for a connection on loan" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    const held = try p.acquire(.{});
    var fut = try io.concurrent(P.deinit, .{p});
    // deinit is waiting on the release (it closed the pool first).
    sleepMs(io, 20);
    try testing.expectEqual(@as(u32, 1), held.pool.manager.open.load(.monotonic));
    held.release();
    fut.await(io);
}

const Holder = struct {
    fn run(p: *P, ready: *std.atomic.Value(u32), go: *std.atomic.Value(bool)) void {
        const c = p.acquire(.{}) catch unreachable;
        _ = ready.fetchAdd(1, .release);
        while (!go.load(.acquire)) std.atomic.spinLoopHint();
        c.release();
    }
};

test "deinit while eight tasks release their connections: it returns once the last is back, and nothing touches the freed pool" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var round: u32 = 0;
    while (round < 20) : (round += 1) {
        const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 8));
        var ready: std.atomic.Value(u32) = .init(0);
        var go: std.atomic.Value(bool) = .init(false);
        var futs: [8]Io.Future(void) = undefined;
        for (&futs) |*f| f.* = try io.concurrent(Holder.run, .{ p, &ready, &go });
        while (ready.load(.acquire) < 8) std.atomic.spinLoopHint();
        go.store(true, .release);
        p.deinit(); // races the releases' unlocks
        for (&futs) |*f| f.await(io);
    }
}

test "a canceled acquire leaves nothing queued; a grant that raced the cancel is given back" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    defer p.deinit();
    const held = try p.acquire(.{});
    var fut = try io.concurrent(acquireId, .{ p, null });
    try waitFor(io, p, oneWaiting);
    try testing.expectError(error.Canceled, fut.cancel(io));
    var s = p.stats();
    try testing.expectEqual(@as(u32, 0), s.waiting);
    try testing.expectEqual(@as(u64, 1), s.canceled);
    held.release();
    s = p.stats();
    try testing.expectEqual(@as(u32, 1), s.idle);
}

test "invalid options are refused, and the manager is deinitialised all the same" {
    const io = testing.io;
    var n: u32 = 0;
    try testing.expectError(error.InvalidOptions, P.init(testing.allocator, io, .{ .gpa = testing.allocator, .deinits = &n }, with(quiet, "max_size", 0)));
    var o = with(quiet, "max_size", 2);
    o.min_size = 3;
    try testing.expectError(error.InvalidOptions, P.init(testing.allocator, io, .{ .gpa = testing.allocator, .deinits = &n }, o));
    try testing.expectEqual(@as(u32, 2), n);
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator, .deinits = &n }, with(quiet, "max_size", 2));
    p.deinit();
    try testing.expectEqual(@as(u32, 3), n);
}

test "the default max_size is the CPU count, at least 4" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, quiet);
    defer p.deinit();
    try testing.expect(p.max_size >= 4);
    if (std.Thread.getCpuCount()) |n| try testing.expectEqual(@as(u32, @intCast(@max(4, n))), p.max_size) else |_| {}
}

const Churn = struct {
    fn run(p: *P, rounds: u32) P.AcquireError!void {
        var i: u32 = 0;
        while (i < rounds) : (i += 1) {
            const c = try p.acquire(.{});
            if (i % 17 == 0) c.conn.dirty = true;
            if (i % 29 == 0) c.discard() else c.release();
        }
    }
};

test "8 tasks churning over 3 connections: never more than 3 open, every acquire served, all back at the end" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 3));
    defer p.deinit();
    var futs: [8]Io.Future(P.AcquireError!void) = undefined;
    for (&futs) |*f| f.* = try io.concurrent(Churn.run, .{ p, 300 });
    for (&futs) |*f| try f.await(io);
    const s = p.stats();
    try testing.expect(p.manager.peak.load(.monotonic) <= 3);
    try testing.expectEqual(@as(u64, 8 * 300), s.acquired);
    try testing.expectEqual(@as(u32, 0), s.in_use);
    try testing.expectEqual(@as(u32, 0), s.waiting);
    try testing.expectEqual(s.total, s.idle);
    try testing.expectEqual(s.total, p.manager.open.load(.monotonic));
    try testing.expectEqual(s.created, s.closed_release + s.discarded + s.total);
}

fn runUntilClosed(p: *P) Io.Cancelable!void {
    return p.run(.fromMilliseconds(1));
}

fn twoIdle(s: pool.Stats) bool {
    return s.idle == 2;
}

test "run: keeps min_size until the pool is closed" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var o = with(quiet, "max_size", 3);
    o.min_size = 2;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
    defer p.deinit();
    var fut = try io.concurrent(runUntilClosed, .{p});
    try waitFor(io, p, twoIdle);
    const a = try p.acquire(.{});
    a.discard(); // one short: run makes it again
    try waitFor(io, p, twoIdle);
    p.close();
    try fut.await(io);
}

fn session(gpa: Allocator, io: Io) !void {
    const p = try P.init(gpa, io, .{ .gpa = gpa }, with(quiet, "max_size", 2));
    defer p.deinit();
    const a = try p.acquire(.{});
    const b = p.acquire(.{}) catch |e| {
        a.release();
        return e;
    };
    a.release();
    b.conn.dirty = true;
    b.release();
    const c = try p.acquire(.{});
    c.release();
    _ = p.maintain();
}

test "allocation failure anywhere leaves nothing behind" {
    try testing.checkAllAllocationFailures(testing.allocator, session, .{testing.io});
}
