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
    /// `ping` fails with `error.Canceled` (the acquiring task canceled).
    cancel_ping: bool = false,
    /// `connect` fails with `error.Canceled`.
    cancel_connect: bool = false,
    recycles: std.atomic.Value(u32) = .init(0),
    /// Run inside `connect` (after the connection is made), `ping` and
    /// `recycle`: something the pool does meanwhile on another task.
    during_connect: ?*const fn (ctx: ?*anyopaque) void = null,
    during_ping: ?*const fn (ctx: ?*anyopaque) void = null,
    during_recycle: ?*const fn (ctx: ?*anyopaque) void = null,
    ctx: ?*anyopaque = null,
    deinits: ?*u32 = null,

    pub const Conn = *FakeConn;
    pub const ConnectError = Allocator.Error || Io.Cancelable || error{ConnectionFailed};

    pub fn connect(f: *Fake, io: Io) ConnectError!*FakeConn {
        _ = io;
        _ = f.connects.fetchAdd(1, .monotonic);
        if (f.cancel_connect) return error.Canceled;
        if (f.fail.load(.monotonic)) return error.ConnectionFailed;
        const c = try f.gpa.create(FakeConn);
        c.* = .{ .id = f.next_id.fetchAdd(1, .monotonic) };
        const n = f.open.fetchAdd(1, .monotonic) + 1;
        _ = f.peak.fetchMax(n, .monotonic);
        if (f.during_connect) |h| h(f.ctx);
        return c;
    }

    pub fn close(f: *Fake, c: *FakeConn) void {
        _ = f.open.fetchSub(1, .monotonic);
        f.gpa.destroy(c);
    }

    pub fn ping(f: *Fake, c: *FakeConn) Io.Cancelable!bool {
        _ = f.pings.fetchAdd(1, .monotonic);
        if (f.during_ping) |h| h(f.ctx);
        if (f.cancel_ping) return error.Canceled;
        return c.alive;
    }

    pub fn check(f: *Fake, c: *FakeConn) bool {
        _ = c;
        return !f.refuse;
    }

    pub fn recycle(f: *Fake, c: *FakeConn) bool {
        _ = f.recycles.fetchAdd(1, .monotonic);
        if (f.during_recycle) |h| h(f.ctx);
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

/// The fake with a clock and random draws of the test's own: exact
/// boundaries and exact jitter.
pub const Timed = struct {
    fake: Fake,
    t: i96 = 1000 * std.time.ns_per_s,
    /// Every random byte.
    rnd: u8 = 0,
    /// Added to the clock by every connect.
    connect_cost: i96 = 0,
    /// Clock readings (from any task).
    reads: std.atomic.Value(u32) = .init(0),

    pub const Conn = Fake.Conn;
    pub const ConnectError = Fake.ConnectError;

    pub fn connect(m: *Timed, io: Io) ConnectError!Conn {
        m.t += m.connect_cost;
        return m.fake.connect(io);
    }
    pub fn close(m: *Timed, c: Conn) void {
        m.fake.close(c);
    }
    pub fn ping(m: *Timed, c: Conn) Io.Cancelable!bool {
        return m.fake.ping(c);
    }
    pub fn check(m: *Timed, c: Conn) bool {
        return m.fake.check(c);
    }
    pub fn recycle(m: *Timed, c: Conn) bool {
        return m.fake.recycle(c);
    }
    pub fn deinit(m: *Timed) void {
        m.fake.deinit();
    }
    pub fn now(m: *Timed, io: Io) Io.Timestamp {
        _ = io;
        _ = m.reads.fetchAdd(1, .monotonic);
        return .{ .nanoseconds = m.t };
    }
    pub fn random(m: *Timed, io: Io, buf: []u8) void {
        _ = io;
        @memset(buf, m.rnd);
    }
};

const TP = pool.Pool(Timed);
const s_ns = std.time.ns_per_s;

fn timed() Timed {
    return .{ .fake = .{ .gpa = testing.allocator } };
}

test "options: a negative duration and max_size 0 or over the limit are refused; a huge duration counts as a century" {
    const io = testing.io;
    var deinits: u32 = 0;
    const neg: Io.Duration = .{ .nanoseconds = -1 };
    inline for (.{ "max_lifetime", "max_lifetime_jitter", "max_idle", "ping_after_idle", "keepalive", "leak_threshold", "retry_min", "retry_max" }) |f| {
        try testing.expectError(error.InvalidOptions, P.init(testing.allocator, io, .{ .gpa = testing.allocator, .deinits = &deinits }, with(quiet, f, neg)));
    }
    try testing.expectError(error.InvalidOptions, P.init(testing.allocator, io, .{ .gpa = testing.allocator, .deinits = &deinits }, with(quiet, "max_size", pool.max_size_limit + 1)));
    try testing.expectEqual(@as(u32, 9), deinits);
    const p0 = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", pool.max_size_limit));
    p0.deinit();

    // "Forever", spelled with the largest value: nothing overflows.
    const huge: Io.Duration = .{ .nanoseconds = std.math.maxInt(i96) };
    var m = timed();
    m.rnd = 0xff;
    const p = try TP.init(testing.allocator, io, m, .{
        .max_size = 1,
        .min_size = 1,
        .max_lifetime = huge,
        .max_lifetime_jitter = huge,
        .max_idle = huge,
        .ping_after_idle = huge,
        .keepalive = huge,
        .leak_threshold = huge,
        .retry_min = huge,
        .retry_max = huge,
    });
    defer p.deinit();
    try testing.expectEqual(pool.max_duration, p.max_lifetime.?);
    try testing.expectEqual(pool.max_duration, p.retry_max);
    const c = try p.acquire(.{ .timeout = huge });
    try testing.expect(c.expires.?.nanoseconds >= c.created.nanoseconds);
    c.release();
    p.manager.fake.fail.store(true, .monotonic);
    p.manager.t += 1;
    const c2 = try p.acquire(.{ .timeout = huge });
    c2.discard();
    // Seventy failed connects, each after its backoff ran out: the delay
    // doubles up to the cap and no more.
    for (0..70) |_| {
        try testing.expect(!p.maintain());
        p.manager.t = p.retry_at.?.nanoseconds;
    }
    try testing.expectEqual(pool.max_duration, p.retry_delay);
    try testing.expectEqual(@as(u64, 70), p.stats().connect_failures);
}

test "run with a zero interval does not spin: at least a millisecond between passes" {
    const io = testing.io;
    const p = try TP.init(testing.allocator, io, timed(), quiet);
    defer p.deinit();
    var task = try io.concurrent(TP.run, .{ p, .zero });
    sleepMs(io, 30);
    p.close();
    try task.await(io);
    // A pass reads the clock once; a spinning loop would read it millions
    // of times in 30 ms.
    try testing.expect(p.manager.reads.load(.monotonic) < 1000);
}

test "the lifetime ends at its expiry exactly; the ping starts at ping_after_idle exactly" {
    const io = testing.io;
    var o = with(quiet, "max_size", 1);
    o.max_lifetime = .fromSeconds(10);
    o.max_lifetime_jitter = .zero;
    o.ping_after_idle = .fromSeconds(1);
    const p = try TP.init(testing.allocator, io, timed(), o);
    defer p.deinit();
    const a = try p.acquire(.{});
    try testing.expectEqual(a.created.nanoseconds + 10 * s_ns, a.expires.?.nanoseconds);
    a.release();
    p.manager.t += 1 * s_ns;
    const b = try p.acquire(.{});
    try testing.expectEqual(@as(u32, 1), p.manager.fake.pings.load(.monotonic));
    b.release();
    p.manager.t += 1 * s_ns - 1;
    const c = try p.acquire(.{});
    try testing.expectEqual(@as(u32, 1), p.manager.fake.pings.load(.monotonic)); // a hair short of a second
    c.release();
    p.manager.t = c.expires.?.nanoseconds;
    const d = try p.acquire(.{});
    try testing.expectEqual(@as(u64, 1), p.stats().closed_lifetime);
    try testing.expectEqual(@as(u32, 2), d.conn.id);
    d.release();
}

test "jitter longer than the lifetime: the lifetime is cut by at most itself" {
    const io = testing.io;
    var m = timed();
    m.rnd = 0xff;
    var o = with(quiet, "max_size", 1);
    o.max_lifetime = .{ .nanoseconds = 10 };
    o.max_lifetime_jitter = .{ .nanoseconds = 1000 };
    const p = try TP.init(testing.allocator, io, m, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    const cut: i96 = @intCast(std.math.maxInt(u64) % 11);
    try testing.expectEqual(a.created.nanoseconds + 10 - cut, a.expires.?.nanoseconds);
    a.release();
}

test "backoff: retry_min, plus a tenth of it at most from the random draw, then doubled; the retry starts at its time exactly" {
    const io = testing.io;
    var m = timed();
    m.rnd = 0xff;
    var o = with(quiet, "min_size", 1);
    o.retry_min = .fromSeconds(1);
    o.retry_max = .fromSeconds(60);
    const p = try TP.init(testing.allocator, io, m, o);
    defer p.deinit();
    p.manager.fake.fail.store(true, .monotonic);
    const t0 = p.manager.t;
    try testing.expect(!p.maintain());
    const extra: i96 = @intCast(std.math.maxInt(u64) % (s_ns / 10 + 1));
    try testing.expectEqual(t0 + s_ns + extra, p.retry_at.?.nanoseconds);
    try testing.expectEqual(@as(i96, 2 * s_ns), p.retry_delay.nanoseconds);
    p.manager.t = p.retry_at.?.nanoseconds - 1;
    try testing.expect(!p.maintain());
    try testing.expectEqual(@as(u32, 1), p.manager.fake.connects.load(.monotonic)); // still waiting
    p.manager.t += 1;
    p.manager.fake.fail.store(false, .monotonic);
    try testing.expect(p.maintain());
    try testing.expectEqual(@as(u32, 2), p.manager.fake.connects.load(.monotonic));
    try testing.expect(p.retry_at == null);
}

test "keepalive: maintain pings idle connections not known alive, closes the dead, keeps the rest" {
    const io = testing.io;
    var o = with(quiet, "max_size", 3);
    o.keepalive = .fromSeconds(10);
    o.ping_after_idle = .fromSeconds(1);
    const p = try TP.init(testing.allocator, io, timed(), o);
    defer p.deinit();
    const a = try p.acquire(.{});
    const b = try p.acquire(.{});
    const dead = b.conn;
    a.release();
    b.release();
    p.manager.t += 10 * s_ns;
    try testing.expect(p.maintain());
    try testing.expectEqual(@as(u32, 0), p.manager.fake.pings.load(.monotonic)); // not past it yet
    p.manager.t += 1;
    dead.alive = false;
    try testing.expect(p.maintain());
    try testing.expectEqual(@as(u32, 2), p.manager.fake.pings.load(.monotonic));
    var s = p.stats();
    try testing.expectEqual(@as(u64, 1), s.closed_ping);
    try testing.expectEqual(@as(u32, 1), s.idle);
    try testing.expectEqual(@as(u32, 1), s.total);
    // Known alive now: no ping on acquire within ping_after_idle.
    const c = try p.acquire(.{});
    try testing.expectEqual(@as(u32, 2), p.manager.fake.pings.load(.monotonic));
    c.release();
    s = p.stats();
    try testing.expectEqual(@as(u32, 0), s.in_use);
}

test "leak_threshold: a loan held past it is counted once" {
    const io = testing.io;
    const p = try TP.init(testing.allocator, io, timed(), with(quiet, "leak_threshold", Io.Duration.fromSeconds(5)));
    defer p.deinit();
    const a = try p.acquire(.{});
    p.manager.t += 5 * s_ns - 1;
    _ = p.maintain();
    try testing.expectEqual(@as(u64, 0), p.stats().leaks);
    p.manager.t += 1;
    _ = p.maintain();
    _ = p.maintain();
    try testing.expectEqual(@as(u64, 1), p.stats().leaks);
    a.release();
    const b = try p.acquire(.{});
    p.manager.t += 5 * s_ns;
    _ = p.maintain();
    try testing.expectEqual(@as(u64, 2), p.stats().leaks);
    b.release();
}

test "reset: idle connections closed now, those on loan when released, and a connect in progress when it comes back" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 3));
    defer p.deinit();
    const a = try p.acquire(.{});
    const b = try p.acquire(.{});
    b.release();
    p.reset();
    var s = p.stats();
    try testing.expectEqual(@as(u64, 1), s.closed_reset);
    try testing.expectEqual(@as(u32, 0), s.idle);
    a.release();
    s = p.stats();
    try testing.expectEqual(@as(u64, 2), s.closed_reset);
    try testing.expectEqual(@as(u32, 0), s.total);
    try testing.expectEqual(@as(u32, 0), p.manager.open.load(.monotonic));
    // A reset while a connect is in progress: that connection may carry what
    // the reset is about (old credentials, the old primary), so it is closed
    // when it comes back.
    p.manager.during_connect = struct {
        fn f(ctx: ?*anyopaque) void {
            const q: *P = @ptrCast(@alignCast(ctx.?));
            q.reset();
        }
    }.f;
    p.manager.ctx = p;
    const c = try p.acquire(.{});
    p.manager.during_connect = null;
    const old_id = c.conn.id;
    c.release();
    try testing.expectEqual(@as(u64, 3), p.stats().closed_reset);
    const d = try p.acquire(.{});
    try testing.expect(d.conn.id != old_id);
    d.release();
    const e = try p.acquire(.{});
    try testing.expectEqual(d.conn.id, e.conn.id); // of the current generation: kept
    e.release();
    try testing.expectEqual(@as(u64, 3), p.stats().closed_reset);
    p.close();
    p.reset(); // closed: nothing to do
}

test "detach: the connection is the caller's, its slot goes to a waiter" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    defer p.deinit();
    const a = try p.acquire(.{});
    var w: P.testing.Waiter = .{};
    try testing.expect(try P.testing.enqueue(p, &w) == null);
    const conn = a.detach();
    try testing.expect(w.grant == .slot);
    var s = p.stats();
    try testing.expectEqual(@as(u64, 1), s.detached);
    try testing.expectEqual(@as(u32, 1), s.creating);
    try testing.expectEqual(@as(u32, 1), p.manager.open.load(.monotonic)); // ours, still open
    p.manager.close(conn);
    const b = (try P.testing.finish(p, &w, {})).?;
    try testing.expectEqual(@as(u32, 2), p.manager.connects.load(.monotonic));
    b.release();
    s = p.stats();
    try testing.expectEqual(@as(u32, 1), s.total);
}

test "warm: connects min_size now; the first failure is returned, with no backoff; closed is PoolClosed" {
    const io = testing.io;
    {
        const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(with(quiet, "max_size", 4), "min_size", 3));
        defer p.deinit();
        try p.warm();
        const s = p.stats();
        try testing.expectEqual(@as(u32, 3), s.total);
        try testing.expectEqual(@as(u32, 3), s.idle);
        try p.warm(); // enough already
        try testing.expectEqual(@as(u32, 3), p.manager.connects.load(.monotonic));
        p.close();
        try testing.expectError(error.PoolClosed, p.warm());
    }
    {
        const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(with(quiet, "max_size", 4), "min_size", 2));
        defer p.deinit();
        p.manager.fail.store(true, .monotonic);
        try testing.expectError(error.ConnectionFailed, p.warm());
        try testing.expectEqual(@as(u64, 1), p.stats().connect_failures);
        try testing.expectEqual(@as(u32, 0), p.stats().total);
        try testing.expect(p.retry_at == null);
    }
}

test "max_waiting: one more acquire than may wait fails at once" {
    const io = testing.io;
    var o = with(quiet, "max_size", 1);
    o.max_waiting = 1;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    var w: P.testing.Waiter = .{};
    try testing.expect(try P.testing.enqueue(p, &w) == null);
    try testing.expectError(error.TooManyWaiting, p.acquire(.{ .timeout = .fromSeconds(10) }));
    try testing.expectEqual(@as(u64, 1), p.stats().refused);
    try testing.expectEqual(@as(u32, 1), p.stats().waiting);
    a.release();
    const b = (try P.testing.finish(p, &w, {})).?;
    b.release();
    // Zero: nobody waits.
    p.max_waiting = 0;
    const c = try p.acquire(.{});
    try testing.expectError(error.TooManyWaiting, p.acquire(.{}));
    c.release();
}

test "stats: acquire, wait and connect durations on the pool's clock" {
    const io = testing.io;
    var m = timed();
    m.connect_cost = 7;
    const p = try TP.init(testing.allocator, io, m, with(quiet, "max_size", 1));
    defer p.deinit();
    const a = try p.acquire(.{});
    var s = p.stats();
    try testing.expectEqual(@as(u64, 7), s.connect_ns);
    try testing.expectEqual(@as(u64, 7), s.acquire_ns);
    try testing.expectEqual(@as(u64, 0), s.wait_ns);
    // A waiter that waits 5 ns for the release.
    var w: TP.testing.Waiter = .{ .since = .{ .nanoseconds = p.manager.t } };
    try testing.expect(try TP.testing.enqueue(p, &w) == null);
    p.manager.t += 5;
    a.release();
    const b = (try TP.testing.finish(p, &w, {})).?;
    b.release();
    s = p.stats();
    try testing.expectEqual(@as(u64, 5), s.wait_ns);
    // A failed connect counts too.
    p.manager.fake.fail.store(true, .monotonic);
    const c = try p.acquire(.{});
    c.discard();
    try testing.expectError(error.ConnectionFailed, p.acquire(.{}));
    try testing.expectEqual(@as(u64, 14), p.stats().connect_ns);
}

test "close during a connect: the new connection is closed and the acquire fails with PoolClosed" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    p.manager.during_connect = struct {
        fn f(ctx: ?*anyopaque) void {
            const q: *P = @ptrCast(@alignCast(ctx.?));
            q.close();
        }
    }.f;
    p.manager.ctx = p;
    try testing.expectError(error.PoolClosed, p.acquire(.{}));
    try testing.expectEqual(@as(u32, 0), p.manager.open.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), p.stats().total);
    p.deinit();
}

test "a ping canceled on acquire puts the connection back: not closed as dead" {
    const io = testing.io;
    var o = with(quiet, "max_size", 1);
    o.ping_after_idle = .zero;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    a.release();
    p.manager.cancel_ping = true;
    try testing.expectError(error.Canceled, p.acquire(.{}));
    var s = p.stats();
    try testing.expectEqual(@as(u64, 0), s.closed_ping);
    try testing.expectEqual(@as(u32, 1), s.idle);
    p.manager.cancel_ping = false;
    const b = try p.acquire(.{});
    try testing.expectEqual(@as(u32, 1), b.conn.id);
    b.release();
    s = p.stats();
    try testing.expectEqual(@as(u32, 1), p.manager.connects.load(.monotonic));
}

test "a keepalive ping canceled in maintain puts the connection back" {
    const io = testing.io;
    var o = with(quiet, "max_size", 1);
    o.keepalive = .zero;
    const p = try TP.init(testing.allocator, io, timed(), o);
    defer p.deinit();
    const a = try p.acquire(.{});
    a.release();
    p.manager.t += 1;
    p.manager.fake.cancel_ping = true;
    try testing.expect(!p.maintain());
    const s = p.stats();
    try testing.expectEqual(@as(u32, 1), s.idle);
    try testing.expectEqual(@as(u64, 0), s.closed_ping);
}

test "the pool empty for a moment is not drained: deinit still waits for a later loan" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    defer p.deinit();
    const a = try p.acquire(.{});
    a.discard();
    try testing.expectEqual(@as(u32, 0), p.stats().total);
    try testing.expect(!p.drained.isSet());
    const b = try p.acquire(.{});
    try testing.expect(!p.drained.isSet());
    b.release();
}

test "a canceled ping leaves the connection unconfirmed: the next acquire pings it again" {
    const io = testing.io;
    var o = with(quiet, "max_size", 1);
    o.ping_after_idle = .fromSeconds(1);
    const p = try TP.init(testing.allocator, io, timed(), o);
    defer p.deinit();
    const a = try p.acquire(.{});
    a.release();
    p.manager.t += 2 * s_ns;
    p.manager.fake.cancel_ping = true;
    try testing.expectError(error.Canceled, p.acquire(.{}));
    p.manager.fake.cancel_ping = false;
    const b = try p.acquire(.{});
    try testing.expectEqual(@as(u32, 2), p.manager.fake.pings.load(.monotonic));
    b.release();
}

test "a release after close closes the connection without recycling it" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    const a = try p.acquire(.{});
    p.close();
    a.release();
    try testing.expectEqual(@as(u32, 0), p.manager.recycles.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), p.manager.open.load(.monotonic));
    p.deinit();
}

test "maintain: a connect canceled with its task is no server failure: no backoff" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "min_size", 1));
    defer p.deinit();
    p.manager.cancel_connect = true;
    try testing.expect(!p.maintain());
    try testing.expect(p.retry_at == null);
    p.manager.cancel_connect = false;
    try testing.expect(p.maintain());
}

test "keepalive keeps the idle order of use: the most recently released is still taken first" {
    const io = testing.io;
    var o = with(quiet, "max_size", 3);
    o.keepalive = .fromSeconds(10);
    const p = try TP.init(testing.allocator, io, timed(), o);
    defer p.deinit();
    const a = try p.acquire(.{});
    const b = try p.acquire(.{});
    const c = try p.acquire(.{});
    a.release();
    p.manager.t += 1;
    b.release();
    p.manager.t += 1;
    c.release();
    const last = c.conn.id;
    p.manager.t += 11 * s_ns;
    try testing.expect(p.maintain());
    try testing.expectEqual(@as(u32, 3), p.manager.fake.pings.load(.monotonic));
    const d = try p.acquire(.{});
    try testing.expectEqual(last, d.conn.id);
    d.release();
}

test "deinit while run is between passes: it waits for run to leave, then frees" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(with(quiet, "max_size", 2), "min_size", 1));
    var task = try io.concurrent(P.run, .{ p, Io.Duration.fromMilliseconds(5) });
    try waitFor(io, p, struct {
        fn f(s: pool.Stats) bool {
            return s.total == 1;
        }
    }.f);
    p.deinit(); // run is still registered: deinit waits for it
    try task.await(io);
}

test "a reused connection's loan starts at its acquire: no leak counted for the time it was idle" {
    const io = testing.io;
    var o = with(quiet, "max_size", 1);
    o.leak_threshold = .fromSeconds(10);
    const p = try TP.init(testing.allocator, io, timed(), o);
    defer p.deinit();
    const a = try p.acquire(.{});
    a.release();
    p.manager.t += 20 * s_ns;
    const b = try p.acquire(.{});
    _ = p.maintain();
    try testing.expectEqual(@as(u64, 0), p.stats().leaks);
    p.manager.t += 10 * s_ns;
    _ = p.maintain();
    try testing.expectEqual(@as(u64, 1), p.stats().leaks);
    b.release();
}

test "a connection is idle from its release, not from its connect" {
    const io = testing.io;
    var o = with(quiet, "max_size", 1);
    o.max_idle = .fromSeconds(10);
    const p = try TP.init(testing.allocator, io, timed(), o);
    defer p.deinit();
    const a = try p.acquire(.{});
    const id = a.conn.id;
    p.manager.t += 20 * s_ns;
    a.release();
    p.manager.t += 1 * s_ns;
    const b = try p.acquire(.{});
    try testing.expectEqual(id, b.conn.id);
    try testing.expectEqual(@as(u64, 0), p.stats().closed_idle);
    b.release();
}

test "a release after reset closes the connection without recycling it" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    defer p.deinit();
    const a = try p.acquire(.{});
    p.reset();
    a.release();
    try testing.expectEqual(@as(u32, 0), p.manager.recycles.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), p.stats().closed_reset);
}

test "a canceled keepalive ping confirms nothing: the next maintain pings again" {
    const io = testing.io;
    var o = with(quiet, "max_size", 1);
    o.keepalive = .fromSeconds(10);
    const p = try TP.init(testing.allocator, io, timed(), o);
    defer p.deinit();
    const a = try p.acquire(.{});
    a.release();
    p.manager.t += 11 * s_ns;
    p.manager.fake.cancel_ping = true;
    try testing.expect(!p.maintain());
    p.manager.fake.cancel_ping = false;
    try testing.expect(p.maintain());
    try testing.expectEqual(@as(u32, 2), p.manager.fake.pings.load(.monotonic));
}

test "keepalive pings some idle connections: each goes back to its place by use" {
    const io = testing.io;
    var o = with(quiet, "max_size", 3);
    o.keepalive = .fromSeconds(10);
    const p = try TP.init(testing.allocator, io, timed(), o);
    defer p.deinit();
    const a = try p.acquire(.{});
    const b = try p.acquire(.{});
    const c = try p.acquire(.{});
    a.release();
    p.manager.t += 1;
    b.release();
    p.manager.t += 5 * s_ns;
    c.release();
    const last = c.conn.id;
    p.manager.t += 7 * s_ns; // a and b past keepalive, c not
    try testing.expect(p.maintain());
    try testing.expectEqual(@as(u32, 2), p.manager.fake.pings.load(.monotonic));
    const d = try p.acquire(.{});
    try testing.expectEqual(last, d.conn.id);
    d.release();
}

test "maintain on a closed pool does nothing: no leak counted" {
    const io = testing.io;
    var o = with(quiet, "max_size", 1);
    o.leak_threshold = .fromSeconds(1);
    const p = try TP.init(testing.allocator, io, timed(), o);
    const a = try p.acquire(.{});
    p.close();
    p.manager.t += 2 * s_ns;
    try testing.expect(!p.maintain());
    try testing.expectEqual(@as(u64, 0), p.stats().leaks);
    a.release();
    p.deinit();
}

test "during a keepalive ping the connection counts as idle, not in use" {
    const io = testing.io;
    var o = with(quiet, "max_size", 1);
    o.keepalive = .zero;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    a.release();
    const Seen = struct {
        var s: ?pool.Stats = null;
        fn f(ctx: ?*anyopaque) void {
            const q: *P = @ptrCast(@alignCast(ctx.?));
            s = q.stats();
        }
    };
    Seen.s = null;
    p.manager.during_ping = Seen.f;
    p.manager.ctx = p;
    try testing.expect(p.maintain());
    const s = Seen.s.?;
    try testing.expectEqual(@as(u32, 1), s.idle);
    try testing.expectEqual(@as(u32, 0), s.in_use);
}

test "a reset during a keepalive ping: the connection is closed when the ping returns" {
    const io = testing.io;
    var o = with(quiet, "max_size", 1);
    o.keepalive = .zero;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
    defer p.deinit();
    const a = try p.acquire(.{});
    a.release();
    p.manager.during_ping = struct {
        fn f(ctx: ?*anyopaque) void {
            const q: *P = @ptrCast(@alignCast(ctx.?));
            q.reset();
        }
    }.f;
    p.manager.ctx = p;
    _ = p.maintain();
    p.manager.during_ping = null;
    const s = p.stats();
    try testing.expectEqual(@as(u64, 1), s.closed_reset);
    try testing.expectEqual(@as(u32, 0), s.total);
    try testing.expectEqual(@as(u32, 0), p.manager.open.load(.monotonic));
}

test "a reset during a release's recycle: the connection is closed, not parked" {
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, with(quiet, "max_size", 1));
    defer p.deinit();
    const a = try p.acquire(.{});
    p.manager.during_recycle = struct {
        fn f(ctx: ?*anyopaque) void {
            const q: *P = @ptrCast(@alignCast(ctx.?));
            q.reset();
        }
    }.f;
    p.manager.ctx = p;
    a.release();
    p.manager.during_recycle = null;
    const s = p.stats();
    try testing.expectEqual(@as(u64, 1), s.closed_reset);
    try testing.expectEqual(@as(u32, 0), s.idle);
    try testing.expectEqual(@as(u32, 0), p.manager.open.load(.monotonic));
}

test "a connection being given back is no leak: maintain during its recycle does not count it" {
    const io = testing.io;
    var o = with(quiet, "max_size", 1);
    o.leak_threshold = .fromSeconds(1);
    const p = try TP.init(testing.allocator, io, timed(), o);
    defer p.deinit();
    const a = try p.acquire(.{});
    p.manager.t += 2 * s_ns;
    p.manager.fake.during_recycle = struct {
        fn f(ctx: ?*anyopaque) void {
            const q: *TP = @ptrCast(@alignCast(ctx.?));
            _ = q.maintain();
        }
    }.f;
    p.manager.fake.ctx = p;
    a.release();
    p.manager.fake.during_recycle = null;
    try testing.expectEqual(@as(u64, 0), p.stats().leaks);
}
