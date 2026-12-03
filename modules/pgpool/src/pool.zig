// SPDX-License-Identifier: MIT

//! The pool core, generic over what it pools: sizing, fair waiters with a
//! deadline, lifetimes, idle limits, a liveness check on acquire, and the
//! maintenance pass that prunes and refills. It knows nothing about
//! PostgreSQL; `Manager` makes, checks and closes the connections (the pg
//! one is in root.zig).
//!
//! A `Manager` is a struct the pool keeps by value, with:
//!
//!     pub const Conn: type;            // what is pooled (usually a pointer)
//!     pub const ConnectError: type;    // an error set
//!     pub fn connect(m: *Manager, io: Io) ConnectError!Conn;
//!     pub fn close(m: *Manager, c: Conn) void;
//!     /// Is the connection still alive? Called on acquire after
//!     /// `Options.ping_after_idle` of idleness. `error.Canceled`: the
//!     /// acquiring task was canceled; the connection goes back to the pool
//!     /// (through `recycle`) and the acquire fails with it.
//!     pub fn ping(m: *Manager, c: Conn) Io.Cancelable!bool;
//!     /// May the connection be handed out now (pgx's BeforeAcquire)?
//!     pub fn check(m: *Manager, c: Conn) bool;
//!     /// On release: put the connection back in a reusable state; false
//!     /// closes it instead.
//!     pub fn recycle(m: *Manager, c: Conn) bool;
//!     pub fn deinit(m: *Manager) void;
//!
//! Optional, for a test that drives time and chance itself:
//!
//!     pub fn now(m: *Manager, io: Io) Io.Timestamp;      // else the boot clock
//!     pub fn random(m: *Manager, io: Io, buf: []u8) void; // else io.random
//!
//! The manager's functions are called with no lock held, from whichever task
//! acquires or releases, several at once: a manager with state of its own
//! guards it itself.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const builtin = @import("builtin");

pub const Options = struct {
    /// The most connections open at once (idle, in use and being made).
    /// Null: the CPU count, at least 4 (pgxpool's default).
    max_size: ?u32 = null,
    /// `maintain` keeps at least this many open. Acquiring never waits for
    /// them: a pool starts empty and fills as `maintain` runs.
    min_size: u32 = 0,
    /// A connection is closed instead of handed out once it is this old.
    /// Null: no limit.
    max_lifetime: ?Io.Duration = .fromSeconds(60 * 60),
    /// Each connection's lifetime is shortened by a random part of this, so
    /// connections made together do not all expire together; `max_lifetime`
    /// stays an upper bound (psycopg's and HikariCP's choice). Null: 5 % of
    /// `max_lifetime`.
    max_lifetime_jitter: ?Io.Duration = null,
    /// An idle connection is closed once it has been idle this long (by
    /// `maintain` down to `min_size`, and on acquire). Null: no limit.
    max_idle: ?Io.Duration = .fromSeconds(30 * 60),
    /// A connection idle at least this long is pinged before it is handed
    /// out; a dead one is closed and the next tried. Null: never pinged.
    /// pgxpool pings after 1 s: the first query after a server restart then
    /// finds a fresh connection instead of a dead one.
    ping_after_idle: ?Io.Duration = .fromSeconds(1),
    /// After a failed connect in `maintain`, the next attempt waits this
    /// long, doubled after every further failure up to `retry_max`, with up
    /// to 10 % random added. Acquiring is not delayed: a caller that asks
    /// gets its connect attempt and its error.
    retry_min: Io.Duration = .fromSeconds(1),
    retry_max: Io.Duration = .fromSeconds(60),
};

/// What a pool counts. `acquired` .. `discarded` only grow.
pub const Stats = struct {
    /// Open now: idle + in use + being made.
    total: u32 = 0,
    idle: u32 = 0,
    in_use: u32 = 0,
    /// Connects in progress.
    creating: u32 = 0,
    /// Acquires waiting for a connection.
    waiting: u32 = 0,

    acquired: u64 = 0,
    /// Acquires that had to wait for a release.
    waited: u64 = 0,
    timeouts: u64 = 0,
    canceled: u64 = 0,
    created: u64 = 0,
    connect_failures: u64 = 0,
    /// Closed for age, idleness, a failed ping or check, a release the
    /// manager refused, or `discard`.
    closed_lifetime: u64 = 0,
    closed_idle: u64 = 0,
    closed_ping: u64 = 0,
    closed_release: u64 = 0,
    discarded: u64 = 0,
};

pub fn Pool(comptime M: type) type {
    return struct {
        const Self = @This();

        pub const Manager = M;
        pub const Conn = M.Conn;

        gpa: Allocator,
        io: Io,
        manager: M,
        max_size: u32,
        min_size: u32,
        max_lifetime: ?Io.Duration,
        jitter: Io.Duration,
        max_idle: ?Io.Duration,
        ping_after_idle: ?Io.Duration,
        retry_min: Io.Duration,
        retry_max: Io.Duration,

        /// Guards everything below.
        mutex: Io.Mutex = .init,
        /// Idle connections, the most recently released last (taken first:
        /// the others stay idle long enough for `max_idle` to close them).
        /// Capacity `max_size`, so releasing never allocates.
        idle: []*Pooled,
        idle_len: u32 = 0,
        /// Open + being made + slots granted to waiters about to connect.
        total: u32 = 0,
        creating: u32 = 0,
        /// Waiting acquires, first come first served.
        waiters_head: ?*WaitNode = null,
        waiters_tail: ?*WaitNode = null,
        waiting: u32 = 0,
        closed: bool = false,
        /// Set by `close`: wakes `run`.
        closing: Io.Event = .unset,
        /// Set once closed and every connection is gone.
        drained: Io.Event = .unset,
        /// `maintain`'s connect backoff.
        retry_at: ?Io.Timestamp = null,
        retry_delay: Io.Duration,
        stats_: Stats = .{},

        /// A connection on loan, or idle in the pool. `conn` is the
        /// manager's; the rest is the pool's.
        pub const Pooled = struct {
            conn: Conn,
            pool: *Self,
            created: Io.Timestamp,
            /// Closed instead of handed out from here on.
            expires: ?Io.Timestamp,
            idle_since: Io.Timestamp,

            /// Gives the connection back: the manager's `recycle` decides
            /// whether it is reused (a waiting acquire gets it first) or
            /// closed. `p` is not to be used afterwards.
            pub fn release(p: *Pooled) void {
                p.pool.put(p);
            }

            /// Closes the connection instead of giving it back (it is known
            /// to be unusable, or must not be shared). `p` is not to be used
            /// afterwards.
            pub fn discard(p: *Pooled) void {
                const pool = p.pool;
                pool.destroy(p, .discarded);
            }
        };

        const Grant = union(enum) {
            none,
            /// An idle connection, taken without waiting.
            idle: *Pooled,
            /// A released connection, handed over.
            conn: *Pooled,
            /// Room for one more connection: the waiter connects.
            slot,
            closed,
        };

        const WaitNode = struct {
            event: Io.Event = .unset,
            grant: Grant = .none,
            prev: ?*WaitNode = null,
            next: ?*WaitNode = null,
        };

        pub const InitError = Allocator.Error || error{
            /// `max_size` 0, or `min_size` over `max_size`.
            InvalidOptions,
        };

        /// A pool over `manager`, which it owns from here on (its `deinit`
        /// runs in the pool's, also when this fails). Makes no connection:
        /// a pool is created even with the server down, and fills on
        /// demand and as `maintain` runs.
        pub fn init(gpa: Allocator, io: Io, manager: M, opts: Options) InitError!*Self {
            var m = manager;
            errdefer m.deinit();
            const max_size = opts.max_size orelse defaultMaxSize();
            if (max_size == 0 or opts.min_size > max_size) return error.InvalidOptions;
            const p = try gpa.create(Self);
            errdefer gpa.destroy(p);
            const idle = try gpa.alloc(*Pooled, max_size);
            p.* = .{
                .gpa = gpa,
                .io = io,
                .manager = m,
                .max_size = max_size,
                .min_size = opts.min_size,
                .max_lifetime = opts.max_lifetime,
                .jitter = opts.max_lifetime_jitter orelse if (opts.max_lifetime) |l| .{ .nanoseconds = @divTrunc(l.nanoseconds, 20) } else .zero,
                .max_idle = opts.max_idle,
                .ping_after_idle = opts.ping_after_idle,
                .retry_min = opts.retry_min,
                .retry_max = opts.retry_max,
                .retry_delay = opts.retry_min,
                .idle = idle,
            };
            return p;
        }

        fn defaultMaxSize() u32 {
            if (builtin.single_threaded) return 4;
            const n = std.Thread.getCpuCount() catch return 4;
            return @intCast(@max(4, @min(n, std.math.maxInt(u16))));
        }

        /// Closes the pool (`close`), waits until every connection on loan
        /// is back, and frees it, the manager included.
        pub fn deinit(p: *Self) void {
            p.close();
            p.drained.waitUncancelable(p.io);
            // The task that set `drained` did so holding the lock: wait for
            // its unlock before the lock's memory goes.
            p.mutex.lockUncancelable(p.io);
            p.mutex.unlock(p.io);
            const gpa = p.gpa;
            p.manager.deinit();
            gpa.free(p.idle);
            gpa.destroy(p);
        }

        /// Stops the pool: waiting and later acquires fail with
        /// `error.PoolClosed`, idle connections are closed now, and those on
        /// loan as they are released. Returns at once; `deinit` waits.
        pub fn close(p: *Self) void {
            p.mutex.lockUncancelable(p.io);
            if (p.closed) {
                p.mutex.unlock(p.io);
                return;
            }
            p.closed = true;
            while (p.popWaiter()) |w| p.grant(w, .closed);
            // Nothing is put back once `closed` is set, so these are ours.
            const victims = p.idle[0..p.idle_len];
            p.idle_len = 0;
            if (p.total == 0) p.drained.set(p.io);
            p.closing.set(p.io);
            p.mutex.unlock(p.io);
            for (victims) |v| p.destroy(v, null);
        }

        pub const AcquireOptions = struct {
            /// How long to wait for a connection when all `max_size` are in
            /// use. Null: as long as it takes. A connect the acquire makes
            /// is bounded by the manager's own timeout, not by this.
            timeout: ?Io.Duration = null,
        };

        pub const AcquireError = M.ConnectError || Allocator.Error || Io.Cancelable || error{
            /// No connection came free within `AcquireOptions.timeout`.
            Timeout,
            PoolClosed,
        };

        /// A connection: an idle one (pinged first if it has been idle
        /// `ping_after_idle`; one past its lifetime or idle limit, or that
        /// fails the ping or the manager's check, is closed and the next
        /// tried), else a new one while fewer than `max_size` are open, else
        /// the first one released, in the order the acquires came. Give it
        /// back with `release`.
        pub fn acquire(p: *Self, opts: AcquireOptions) AcquireError!*Pooled {
            const deadline: Io.Timeout = if (opts.timeout) |t|
                .{ .deadline = .fromNow(p.io, .{ .raw = t, .clock = .awake }) }
            else
                .none;
            while (true) {
                if (try p.claim(try p.take(deadline))) |c| return c;
            }
        }

        /// A snapshot of the counters.
        pub fn stats(p: *Self) Stats {
            p.mutex.lockUncancelable(p.io);
            defer p.mutex.unlock(p.io);
            var s = p.stats_;
            s.total = p.total;
            s.idle = p.idle_len;
            s.creating = p.creating;
            s.waiting = p.waiting;
            s.in_use = p.total - p.idle_len - p.creating;
            return s;
        }

        /// One maintenance pass: closes idle connections past their
        /// lifetime, and those idle longer than `max_idle` while more than
        /// `min_size` are open; then connects until `min_size` are open
        /// (unless a failed attempt's backoff has not run out). Returns
        /// whether all `min_size` are there.
        pub fn maintain(p: *Self) bool {
            while (p.takeStale()) |v| p.destroy(v.pooled, v.why);
            while (true) {
                const t = p.clockNow();
                p.mutex.lockUncancelable(p.io);
                if (p.closed or p.total >= p.min_size) {
                    p.mutex.unlock(p.io);
                    return !p.closed;
                }
                if (p.retry_at) |at| if (t.nanoseconds < at.nanoseconds) {
                    p.mutex.unlock(p.io);
                    return false;
                };
                p.total += 1;
                p.creating += 1;
                p.mutex.unlock(p.io);
                const c = p.create() catch |e| {
                    if (e == error.PoolClosed) return false;
                    p.mutex.lockUncancelable(p.io);
                    p.backOff(t);
                    p.mutex.unlock(p.io);
                    return false;
                };
                p.mutex.lockUncancelable(p.io);
                if (p.closed) {
                    p.mutex.unlock(p.io);
                    p.destroy(c, null);
                    return false;
                }
                p.idleOrHandOff(c);
                p.mutex.unlock(p.io);
            }
        }

        /// Runs `maintain` every `interval` until the pool is closed (or the
        /// task canceled): start it with `io.concurrent` next to the pool
        /// when `min_size` or the idle and lifetime limits should be kept
        /// without acquires driving them.
        pub fn run(p: *Self, interval: Io.Duration) Io.Cancelable!void {
            while (true) {
                _ = p.maintain();
                p.closing.waitTimeout(p.io, .{ .duration = .{ .raw = interval, .clock = .awake } }) catch |e| switch (e) {
                    error.Timeout => continue,
                    error.Canceled => return error.Canceled,
                };
                return;
            }
        }

        // ── internals ───────────────────────────────────────────────────

        fn clockNow(p: *Self) Io.Timestamp {
            if (@hasDecl(M, "now")) return p.manager.now(p.io);
            return Io.Clock.boot.now(p.io);
        }

        fn randomU64(p: *Self) u64 {
            var b: [8]u8 = undefined;
            if (@hasDecl(M, "random")) p.manager.random(p.io, &b) else p.io.random(&b);
            return std.mem.readInt(u64, &b, .little);
        }

        /// An idle connection, room for a new one, or (after waiting) what a
        /// release granted.
        fn take(p: *Self, deadline: Io.Timeout) AcquireError!Grant {
            var w: WaitNode = .{};
            if (try p.takeOrQueue(&w)) |g| return g;
            const outcome = w.event.waitTimeout(p.io, deadline);
            return p.afterWait(&w, outcome);
        }

        /// What an acquire gets without waiting, or null with `w` queued.
        fn takeOrQueue(p: *Self, w: *WaitNode) error{PoolClosed}!?Grant {
            p.mutex.lockUncancelable(p.io);
            defer p.mutex.unlock(p.io);
            if (p.closed) return error.PoolClosed;
            if (p.idle_len > 0) {
                p.idle_len -= 1;
                return .{ .idle = p.idle[p.idle_len] };
            }
            if (p.total < p.max_size) {
                p.total += 1;
                p.creating += 1;
                return .slot;
            }
            p.pushWaiter(w);
            p.stats_.waited += 1;
            return null;
        }

        /// What `take` got, as a connection to hand out; null when it was an
        /// idle one found stale (closed: the acquire takes again). A stale
        /// connection that was handed to a waiter keeps its slot for that
        /// waiter, which connects: it does not lose its place in the queue.
        fn claim(p: *Self, g: Grant) AcquireError!?*Pooled {
            const c = switch (g) {
                .slot => try p.create(),
                .idle, .conn => |c| c,
                .none, .closed => unreachable,
            };
            if (g != .slot) {
                const why = p.fresh(c) catch |e| {
                    // Canceled during the ping: back to the pool.
                    p.put(c);
                    return e;
                };
                if (why) |reason| {
                    if (g == .idle) {
                        p.destroy(c, reason);
                        return null;
                    }
                    p.destroyKeepSlot(c, reason);
                    return p.claim(.slot);
                }
            }
            p.mutex.lockUncancelable(p.io);
            p.stats_.acquired += 1;
            p.mutex.unlock(p.io);
            return c;
        }

        /// The end of a wait, woken or timed out or canceled: a grant made
        /// meanwhile is honoured (a timeout that lost the race to a release
        /// is no timeout), except that a canceled task gives it back. The
        /// lock is taken even after a wake, so the releasing task is done
        /// with `w` before its frame goes.
        fn afterWait(p: *Self, w: *WaitNode, outcome: Io.Event.WaitTimeoutError!void) AcquireError!Grant {
            p.mutex.lockUncancelable(p.io);
            const g = w.grant;
            if (g == .none) {
                p.unlinkWaiter(w);
                const e = if (outcome) |_| unreachable else |e| e;
                switch (e) {
                    error.Timeout => p.stats_.timeouts += 1,
                    error.Canceled => p.stats_.canceled += 1,
                }
                p.mutex.unlock(p.io);
                return e;
            }
            if (g == .closed) {
                p.mutex.unlock(p.io);
                return error.PoolClosed;
            }
            const canceled = if (outcome) |_| false else |e| e == error.Canceled;
            if (canceled) p.stats_.canceled += 1;
            if (p.closed) {
                // Granted before the pool closed, settled after: given back.
                switch (g) {
                    .conn => |c| {
                        p.mutex.unlock(p.io);
                        p.destroy(c, null);
                    },
                    .slot => {
                        p.creating -= 1;
                        p.freeSlot();
                        p.mutex.unlock(p.io);
                    },
                    .none, .idle, .closed => unreachable,
                }
                return if (canceled) error.Canceled else error.PoolClosed;
            }
            if (canceled) {
                switch (g) {
                    .conn => |c| p.idleOrHandOff(c),
                    .slot => {
                        p.creating -= 1;
                        p.freeSlot();
                    },
                    .none, .idle, .closed => unreachable,
                }
                p.mutex.unlock(p.io);
                return error.Canceled;
            }
            p.mutex.unlock(p.io);
            return g;
        }

        fn create(p: *Self) AcquireError!*Pooled {
            const c = p.manager.connect(p.io) catch |e| {
                p.mutex.lockUncancelable(p.io);
                p.creating -= 1;
                p.stats_.connect_failures += 1;
                p.freeSlot();
                p.mutex.unlock(p.io);
                return e;
            };
            const pooled = p.gpa.create(Pooled) catch |e| {
                p.manager.close(c);
                p.mutex.lockUncancelable(p.io);
                p.creating -= 1;
                p.freeSlot();
                p.mutex.unlock(p.io);
                return e;
            };
            const t = p.clockNow();
            pooled.* = .{ .conn = c, .pool = p, .created = t, .expires = p.expiry(t), .idle_since = t };
            p.mutex.lockUncancelable(p.io);
            p.creating -= 1;
            p.stats_.created += 1;
            p.retry_at = null;
            p.retry_delay = p.retry_min;
            const closed = p.closed;
            p.mutex.unlock(p.io);
            if (closed) {
                p.destroy(pooled, null);
                return error.PoolClosed;
            }
            return pooled;
        }

        fn expiry(p: *Self, created: Io.Timestamp) ?Io.Timestamp {
            const life = p.max_lifetime orelse return null;
            var cut: i96 = 0;
            if (p.jitter.nanoseconds > 0) {
                cut = @intCast(p.randomU64() % @as(u64, @intCast(@min(p.jitter.nanoseconds, life.nanoseconds) + 1)));
            }
            return .{ .nanoseconds = created.nanoseconds + life.nanoseconds - cut };
        }

        const Why = enum { lifetime, idle, ping, release, discarded };

        /// Null when `c` may be handed out now; else why it is closed.
        fn fresh(p: *Self, c: *Pooled) Io.Cancelable!?Why {
            const t = p.clockNow();
            if (c.expires) |e| if (t.nanoseconds >= e.nanoseconds) return .lifetime;
            const idle_for = t.nanoseconds - c.idle_since.nanoseconds;
            if (p.max_idle) |m| if (idle_for >= m.nanoseconds) return .idle;
            if (p.ping_after_idle) |a| if (idle_for >= a.nanoseconds) {
                if (!try p.manager.ping(c.conn)) return .ping;
            };
            if (!p.manager.check(c.conn)) return .ping;
            return null;
        }

        /// `release`: recycled into the pool (a waiter first), or closed.
        fn put(p: *Self, c: *Pooled) void {
            if (c.expires) |e| if (p.clockNow().nanoseconds >= e.nanoseconds) return p.destroy(c, .lifetime);
            if (!p.manager.recycle(c.conn)) return p.destroy(c, .release);
            c.idle_since = p.clockNow();
            p.mutex.lockUncancelable(p.io);
            if (p.closed) {
                p.mutex.unlock(p.io);
                return p.destroy(c, null);
            }
            p.idleOrHandOff(c);
            p.mutex.unlock(p.io);
        }

        /// (Locked, not closed.) A usable connection: to the first waiter,
        /// or idle.
        fn idleOrHandOff(p: *Self, c: *Pooled) void {
            if (p.popWaiter()) |w| {
                p.grant(w, .{ .conn = c });
            } else {
                p.idle[p.idle_len] = c;
                p.idle_len += 1;
            }
        }

        /// Closes `c` and frees its slot (to a waiter, if one waits).
        fn destroy(p: *Self, c: *Pooled, why: ?Why) void {
            p.manager.close(c.conn);
            p.gpa.destroy(c);
            p.mutex.lockUncancelable(p.io);
            if (why) |w| p.count(w);
            p.freeSlot();
            p.mutex.unlock(p.io);
        }

        /// Closes `c`, keeping its slot for the caller, which connects.
        fn destroyKeepSlot(p: *Self, c: *Pooled, why: Why) void {
            p.manager.close(c.conn);
            p.gpa.destroy(c);
            p.mutex.lockUncancelable(p.io);
            p.count(why);
            p.creating += 1;
            p.mutex.unlock(p.io);
        }

        fn count(p: *Self, why: Why) void {
            switch (why) {
                .lifetime => p.stats_.closed_lifetime += 1,
                .idle => p.stats_.closed_idle += 1,
                .ping => p.stats_.closed_ping += 1,
                .release => p.stats_.closed_release += 1,
                .discarded => p.stats_.discarded += 1,
            }
        }

        /// A slot came free (locked): the first waiter gets it, or the pool
        /// shrinks.
        fn freeSlot(p: *Self) void {
            if (!p.closed) if (p.popWaiter()) |w| {
                p.creating += 1;
                p.grant(w, .slot);
                return;
            };
            p.total -= 1;
            if (p.closed and p.total == 0) p.drained.set(p.io);
        }

        const Stale = struct { pooled: *Pooled, why: Why };

        /// An idle connection `maintain` closes, taken out of the pool.
        fn takeStale(p: *Self) ?Stale {
            const t = p.clockNow();
            p.mutex.lockUncancelable(p.io);
            defer p.mutex.unlock(p.io);
            if (p.closed) return null;
            // Oldest idle first: the front of the list.
            for (p.idle[0..p.idle_len], 0..) |c, i| {
                const why: Why = if (c.expires != null and t.nanoseconds >= c.expires.?.nanoseconds)
                    .lifetime
                else if (p.max_idle != null and p.total > p.min_size and t.nanoseconds - c.idle_since.nanoseconds >= p.max_idle.?.nanoseconds)
                    .idle
                else
                    continue;
                std.mem.copyForwards(*Pooled, p.idle[i .. p.idle_len - 1], p.idle[i + 1 .. p.idle_len]);
                p.idle_len -= 1;
                return .{ .pooled = c, .why = why };
            }
            return null;
        }

        /// (Locked.) The next connect from `maintain` waits.
        fn backOff(p: *Self, t: Io.Timestamp) void {
            const d = p.retry_delay.nanoseconds;
            const extra: i96 = @intCast(p.randomU64() % @as(u64, @intCast(@divTrunc(d, 10) + 1)));
            p.retry_at = .{ .nanoseconds = t.nanoseconds + d + extra };
            p.retry_delay = .{ .nanoseconds = @min(d * 2, p.retry_max.nanoseconds) };
        }

        fn pushWaiter(p: *Self, w: *WaitNode) void {
            w.prev = p.waiters_tail;
            w.next = null;
            if (p.waiters_tail) |t| t.next = w else p.waiters_head = w;
            p.waiters_tail = w;
            p.waiting += 1;
        }

        fn popWaiter(p: *Self) ?*WaitNode {
            const w = p.waiters_head orelse return null;
            p.unlinkWaiter(w);
            return w;
        }

        fn unlinkWaiter(p: *Self, w: *WaitNode) void {
            if (w.prev) |q| q.next = w.next else p.waiters_head = w.next;
            if (w.next) |n| n.prev = w.prev else p.waiters_tail = w.prev;
            w.prev = null;
            w.next = null;
            p.waiting -= 1;
        }

        /// Test support: an acquire's wait split in two, so a driver on one
        /// task can interleave waiters with everything else (fuzz_test.zig).
        pub const testing = if (builtin.is_test) struct {
            pub const Waiter = WaitNode;
            /// What an acquire gets without waiting, or null with `w`
            /// queued.
            pub fn enqueue(p: *Self, w: *WaitNode) error{PoolClosed}!?Grant {
                return p.takeOrQueue(w);
            }
            /// `w`'s wait ended with `outcome`; null: an idle connection
            /// found stale.
            pub fn finish(p: *Self, w: *WaitNode, outcome: Io.Event.WaitTimeoutError!void) AcquireError!?*Pooled {
                return p.claim(try p.afterWait(w, outcome));
            }
            pub fn claim(p: *Self, g: Grant) AcquireError!?*Pooled {
                return p.claim(g);
            }
        } else struct {};

        /// (Locked.) The waiter's memory is its task's stack: it is not
        /// touched after `set`, and the waiter reads the grant only after
        /// taking the lock or being woken.
        fn grant(p: *Self, w: *WaitNode, g: Grant) void {
            w.grant = g;
            w.event.set(p.io);
        }
    };
}

test "a grant that raced a cancel is given back; one that raced a timeout is honoured" {
    const testing = std.testing;
    const pt = @import("pool_test.zig");
    const P = Pool(pt.Fake);
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, pt.with(pt.quiet, "max_size", 1));
    defer p.deinit();
    var s: Stats = undefined;
    // The race, directly: a waiter granted a connection and then canceled
    // puts it back.
    const again = try p.acquire(.{});
    var w: P.WaitNode = .{};
    p.mutex.lockUncancelable(io);
    p.pushWaiter(&w);
    p.mutex.unlock(io);
    again.release(); // handed to `w`
    try testing.expect(w.grant == .conn);
    try testing.expectError(error.Canceled, p.afterWait(&w, error.Canceled));
    s = p.stats();
    try testing.expectEqual(@as(u32, 1), s.idle);
    try testing.expectEqual(@as(u32, 1), s.total);
    // And a slot: given back, the pool shrinks.
    const c = try p.acquire(.{});
    var w2: P.WaitNode = .{};
    p.mutex.lockUncancelable(io);
    p.pushWaiter(&w2);
    p.mutex.unlock(io);
    c.discard(); // the slot goes to `w2`
    try testing.expect(w2.grant == .slot);
    try testing.expectError(error.Canceled, p.afterWait(&w2, error.Canceled));
    s = p.stats();
    try testing.expectEqual(@as(u32, 0), s.total);
    try testing.expectEqual(@as(u32, 0), s.creating);
    // A timeout that lost the race to a grant is no timeout.
    const d = try p.acquire(.{});
    var w3: P.WaitNode = .{};
    p.mutex.lockUncancelable(io);
    p.pushWaiter(&w3);
    p.mutex.unlock(io);
    d.release();
    const g = try p.afterWait(&w3, error.Timeout);
    try testing.expect(g == .conn);
    g.conn.release();
    try testing.expectEqual(@as(u64, 0), p.stats().timeouts);
}

test "a grant settled after close is given back, canceled or not: nothing leaks and deinit returns" {
    const testing = std.testing;
    const pt = @import("pool_test.zig");
    const P = Pool(pt.Fake);
    const io = testing.io;
    {
        // A released connection handed to a waiter, the pool closed, then
        // the waiter canceled.
        const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, pt.with(pt.quiet, "max_size", 1));
        const c = try p.acquire(.{});
        var w: P.WaitNode = .{};
        p.mutex.lockUncancelable(io);
        p.pushWaiter(&w);
        p.mutex.unlock(io);
        c.release();
        try testing.expect(w.grant == .conn);
        p.close();
        try testing.expectError(error.Canceled, p.afterWait(&w, error.Canceled));
        try testing.expectEqual(@as(u32, 0), p.manager.open.load(.monotonic));
        try testing.expectEqual(@as(u32, 0), p.stats().idle);
        p.deinit();
    }
    {
        // The same, woken: the pool is closed, so no connection.
        const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, pt.with(pt.quiet, "max_size", 1));
        const c = try p.acquire(.{});
        var w: P.WaitNode = .{};
        p.mutex.lockUncancelable(io);
        p.pushWaiter(&w);
        p.mutex.unlock(io);
        c.release();
        p.close();
        try testing.expectError(error.PoolClosed, p.afterWait(&w, {}));
        try testing.expectEqual(@as(u32, 0), p.manager.open.load(.monotonic));
        p.deinit();
    }
    {
        // A slot granted, then the pool closed.
        const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, pt.with(pt.quiet, "max_size", 1));
        const c = try p.acquire(.{});
        var w: P.WaitNode = .{};
        p.mutex.lockUncancelable(io);
        p.pushWaiter(&w);
        p.mutex.unlock(io);
        c.discard();
        try testing.expect(w.grant == .slot);
        p.close();
        try testing.expectError(error.PoolClosed, p.afterWait(&w, {}));
        const s = p.stats();
        try testing.expectEqual(@as(u32, 0), s.total);
        try testing.expectEqual(@as(u32, 0), s.creating);
        p.deinit();
    }
}

test "a stale connection handed to a waiter: the waiter connects with its slot and keeps its place" {
    const testing = std.testing;
    const pt = @import("pool_test.zig");
    const P = Pool(pt.Fake);
    const io = testing.io;
    var o = pt.with(pt.quiet, "max_size", 1);
    o.ping_after_idle = .zero;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
    defer p.deinit();
    const c = try p.acquire(.{});
    var first: P.WaitNode = .{};
    var second: P.WaitNode = .{};
    p.mutex.lockUncancelable(io);
    p.pushWaiter(&first);
    p.pushWaiter(&second);
    p.mutex.unlock(io);
    c.conn.alive = false;
    c.release(); // to `first`, dead
    try testing.expect(first.grant == .conn);
    const got = (try p.claim(try p.afterWait(&first, {}))).?;
    try testing.expectEqual(@as(u32, 2), got.conn.id); // a new one, for `first`
    try testing.expect(second.grant == .none); // still queued, still second
    var s = p.stats();
    try testing.expectEqual(@as(u64, 1), s.closed_ping);
    try testing.expectEqual(@as(u32, 1), s.waiting);
    try testing.expectEqual(@as(u32, 1), s.total);
    got.release(); // to `second`
    const next = (try p.claim(try p.afterWait(&second, {}))).?;
    try testing.expectEqual(@as(u32, 2), next.conn.id);
    next.release();
    s = p.stats();
    try testing.expectEqual(@as(u32, 1), s.idle);
    try testing.expectEqual(@as(u32, 0), s.creating);
}
