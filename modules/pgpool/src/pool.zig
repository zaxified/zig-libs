// SPDX-License-Identifier: MIT

//! The pool core, generic over what it pools: sizing, fair waiters with a
//! deadline, lifetimes, idle limits, a liveness check on acquire and in the
//! background, and the maintenance pass that prunes and refills. It knows
//! nothing about PostgreSQL; `Manager` makes, checks and closes the
//! connections (the pg one is in root.zig).
//!
//! A `Manager` is a struct the pool keeps by value, with:
//!
//!     pub const Conn: type;            // what is pooled (usually a pointer)
//!     pub const ConnectError: type;    // an error set
//!     pub fn connect(m: *Manager, io: Io) ConnectError!Conn;
//!     pub fn close(m: *Manager, c: Conn) void;
//!     /// Is the connection still alive? Called on acquire after
//!     /// `Options.ping_after_idle` of idleness, and by `maintain` after
//!     /// `Options.keepalive`. `error.Canceled`: the calling task was
//!     /// canceled; the connection goes back to the pool (on acquire,
//!     /// through `recycle`) and the call fails with it.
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

/// The longest duration the pool keeps, about a century. A longer one in
/// `Options`, `AcquireOptions.timeout` or `run`'s interval counts as this, so
/// that adding it to a clock reading never overflows: "forever" can be
/// spelled with any large value.
pub const max_duration: Io.Duration = .{ .nanoseconds = 100 * 365 * 24 * 60 * 60 * std.time.ns_per_s };

/// The largest `Options.max_size`. The pool allocates its bookkeeping for
/// `max_size` connections up front, so the bound is also a memory bound.
pub const max_size_limit: u32 = std.math.maxInt(u16);

pub const Options = struct {
    /// The most connections open at once (idle, in use and being made),
    /// 1 .. `max_size_limit`. Null: the CPU count, at least 4 (pgxpool's
    /// default).
    max_size: ?u32 = null,
    /// `maintain` and `warm` keep at least this many open. Acquiring never
    /// waits for them: a pool starts empty and fills as `maintain` runs.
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
    /// A connection not known alive for this long (idle since its release,
    /// or since `maintain` last pinged it) is pinged before it is handed
    /// out; a dead one is closed and the next tried. Null: never pinged on
    /// acquire. pgxpool pings after 1 s: the first query after a server
    /// restart then finds a fresh connection instead of a dead one.
    ping_after_idle: ?Io.Duration = .fromSeconds(1),
    /// `maintain` pings an idle connection not known alive for longer than
    /// this and closes a dead one (HikariCP's `keepaliveTime`): a dead idle
    /// connection is found before an acquire meets it, and a firewall that
    /// drops quiet connections sees traffic. Null: idle connections are
    /// checked on acquire only.
    keepalive: ?Io.Duration = null,
    /// `maintain` counts a connection on loan longer than this in
    /// `Stats.leaks`, once per loan (HikariCP's `leakDetectionThreshold`):
    /// a borrower that never releases. Null: not checked.
    leak_threshold: ?Io.Duration = null,
    /// At most this many acquires wait; one more fails at once with
    /// `error.TooManyWaiting` (psycopg_pool's `max_waiting`): a pool that
    /// cannot keep up sheds load instead of queueing without bound. Null: no
    /// limit.
    max_waiting: ?u32 = null,
    /// After a failed connect in `maintain`, the next attempt waits this
    /// long, doubled after every further failure up to `retry_max`, with up
    /// to 10 % random added. Acquiring is not delayed: a caller that asks
    /// gets its connect attempt and its error.
    retry_min: Io.Duration = .fromSeconds(1),
    retry_max: Io.Duration = .fromSeconds(60),
};

/// What a pool counts. `acquired` .. `connect_ns` only grow. Durations are
/// in nanoseconds on the pool's clock (the boot clock, unless the manager
/// has its own).
pub const Stats = struct {
    /// Open now: idle + in use + being made.
    total: u32 = 0,
    /// Idle, `maintain`'s keepalive pings included.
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
    /// Acquires refused at once because `max_waiting` were waiting.
    refused: u64 = 0,
    created: u64 = 0,
    connect_failures: u64 = 0,
    /// Closed for age, idleness, a failed ping or check, a release the
    /// manager refused, `discard`, or `reset`.
    closed_lifetime: u64 = 0,
    closed_idle: u64 = 0,
    closed_ping: u64 = 0,
    closed_release: u64 = 0,
    discarded: u64 = 0,
    closed_reset: u64 = 0,
    /// Taken out of the pool with `detach`.
    detached: u64 = 0,
    /// Loans held past `leak_threshold`, each counted once.
    leaks: u64 = 0,
    /// All successful acquires together, from the call to the hand-out,
    /// waiting and connecting included (pgxpool's `AcquireDuration`).
    acquire_ns: u64 = 0,
    /// All waits for a release together, those that timed out or were
    /// canceled included (pgxpool's `EmptyAcquireWaitTime`, psycopg_pool's
    /// `requests_wait_ms`): the number that says the pool is too small.
    wait_ns: u64 = 0,
    /// All connects together, failed ones included.
    connect_ns: u64 = 0,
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
        keepalive: ?Io.Duration,
        leak_threshold: ?Io.Duration,
        max_waiting: ?u32,
        retry_min: Io.Duration,
        retry_max: Io.Duration,
        /// Every connection's bookkeeping, `max_size` of them, allocated by
        /// `init`: a connect and a release never allocate, and a `Pooled`
        /// stays valid memory until `deinit` (so a second release is caught).
        slots: []Pooled,
        /// Bumped by `reset`; read without the lock, written with it.
        generation: std.atomic.Value(u32) = .init(0),

        /// Guards everything below.
        mutex: Io.Mutex = .init,
        /// Idle connections, the most recently released last (taken first:
        /// the others stay idle long enough for `max_idle` to close them).
        /// Capacity `max_size`.
        idle: []*Pooled,
        idle_len: u32 = 0,
        /// Slots with no connection.
        free_head: ?*Pooled = null,
        /// Open + being made + slots granted to waiters about to connect.
        total: u32 = 0,
        creating: u32 = 0,
        /// Idle connections out of `idle` while `maintain` pings them.
        checking: u32 = 0,
        /// Waiting acquires, first come first served.
        waiters_head: ?*WaitNode = null,
        waiters_tail: ?*WaitNode = null,
        waiting: u32 = 0,
        /// Waiters `close` failed whose tasks have yet to take the lock:
        /// `deinit` waits for them as for connections on loan.
        closed_grants: u32 = 0,
        /// Calls of `maintain`, `run` and `warm` in progress: `deinit` waits
        /// for them too.
        active: u32 = 0,
        closed: bool = false,
        /// Set by `close`: wakes `run`.
        closing: Io.Event = .unset,
        /// Set once closed and every connection and waiter is gone.
        drained: Io.Event = .unset,
        /// `maintain`'s connect backoff.
        retry_at: ?Io.Timestamp = null,
        retry_delay: Io.Duration,
        stats_: Stats = .{},

        /// A connection on loan, or idle in the pool. `conn` is the
        /// manager's; the rest is the pool's.
        ///
        /// `release`, `discard` and `detach` end a loan. Calling one of them
        /// twice for the same loan panics (in every build mode) while the
        /// slot is not lent again; once it is, the stale pointer is another
        /// borrower's connection, as with any pointer used after it was given
        /// back. A `Pooled` must not be used after the pool's `deinit`.
        pub const Pooled = struct {
            conn: Conn = undefined,
            pool: *Self = undefined,
            created: Io.Timestamp = .zero,
            /// Closed instead of handed out from here on.
            expires: ?Io.Timestamp = null,
            /// Idle since (made or released).
            idle_since: Io.Timestamp = .zero,
            /// Last known alive: made, released, or pinged by `maintain`.
            checked: Io.Timestamp = .zero,
            lent_at: Io.Timestamp = .zero,
            /// `reset` closes the connections of older generations.
            generation: u32 = 0,
            state: State = .free,
            leak_counted: bool = false,
            next_free: ?*Pooled = null,

            const State = enum { free, pooled, lent, returning };

            /// Gives the connection back: the manager's `recycle` decides
            /// whether it is reused (a waiting acquire gets it first) or
            /// closed. `c` is not to be used afterwards.
            pub fn release(c: *Pooled) void {
                const p = c.pool;
                p.endLoan(c);
                p.put(c, true);
            }

            /// Closes the connection instead of giving it back (it is known
            /// to be unusable, or must not be shared). `c` is not to be used
            /// afterwards.
            pub fn discard(c: *Pooled) void {
                const p = c.pool;
                p.endLoan(c);
                p.destroy(c, .discarded);
            }

            /// Takes the connection out of the pool: it is the caller's from
            /// here on, to use and to close (pgxpool's `Hijack`, deadpool's
            /// `Object::take`), and its slot is free for another. `c` is not
            /// to be used afterwards.
            pub fn detach(c: *Pooled) Conn {
                const p = c.pool;
                p.endLoan(c);
                const conn = c.conn;
                p.mutex.lockUncancelable(p.io);
                p.stats_.detached += 1;
                p.freePooled(c);
                p.freeSlot();
                p.mutex.unlock(p.io);
                return conn;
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
            /// When the acquire started waiting (for `Stats.wait_ns`).
            since: ?Io.Timestamp = null,
            prev: ?*WaitNode = null,
            next: ?*WaitNode = null,
        };

        pub const InitError = Allocator.Error || error{
            /// `max_size` 0 or over `max_size_limit`, `min_size` over
            /// `max_size`, or a negative duration.
            InvalidOptions,
        };

        /// A pool over `manager`, which it owns from here on (its `deinit`
        /// runs in the pool's, also when this fails). Makes no connection:
        /// a pool is created even with the server down, and fills on
        /// demand, as `maintain` runs, or on `warm`.
        pub fn init(gpa: Allocator, io: Io, manager: M, opts: Options) InitError!*Self {
            var m = manager;
            errdefer m.deinit();
            const max_size = opts.max_size orelse defaultMaxSize();
            if (max_size == 0 or max_size > max_size_limit or opts.min_size > max_size) return error.InvalidOptions;
            const max_lifetime = try bounded(opts.max_lifetime);
            const jitter = try bounded(opts.max_lifetime_jitter);
            const max_idle = try bounded(opts.max_idle);
            const ping_after_idle = try bounded(opts.ping_after_idle);
            const keepalive = try bounded(opts.keepalive);
            const leak_threshold = try bounded(opts.leak_threshold);
            const retry_min = (try bounded(opts.retry_min)).?;
            const retry_max = (try bounded(opts.retry_max)).?;
            const p = try gpa.create(Self);
            errdefer gpa.destroy(p);
            const idle = try gpa.alloc(*Pooled, max_size);
            errdefer gpa.free(idle);
            const slots = try gpa.alloc(Pooled, max_size);
            p.* = .{
                .gpa = gpa,
                .io = io,
                .manager = m,
                .max_size = max_size,
                .min_size = opts.min_size,
                .max_lifetime = max_lifetime,
                .jitter = jitter orelse if (max_lifetime) |l| .{ .nanoseconds = @divTrunc(l.nanoseconds, 20) } else .zero,
                .max_idle = max_idle,
                .ping_after_idle = ping_after_idle,
                .keepalive = keepalive,
                .leak_threshold = leak_threshold,
                .max_waiting = opts.max_waiting,
                .retry_min = retry_min,
                .retry_max = retry_max,
                .retry_delay = retry_min,
                .idle = idle,
                .slots = slots,
            };
            for (slots) |*s| {
                s.* = .{ .next_free = p.free_head };
                p.free_head = s;
            }
            return p;
        }

        /// Null stays null; a negative duration is refused; a longer one
        /// than `max_duration` becomes it.
        fn bounded(d: ?Io.Duration) error{InvalidOptions}!?Io.Duration {
            const v = d orelse return null;
            if (v.nanoseconds < 0) return error.InvalidOptions;
            return .{ .nanoseconds = @min(v.nanoseconds, max_duration.nanoseconds) };
        }

        fn defaultMaxSize() u32 {
            if (builtin.single_threaded) return 4;
            const n = std.Thread.getCpuCount() catch return 4;
            return maxSizeFor(n);
        }

        /// The default `max_size` for `cpus` CPUs: that many, at least 4.
        fn maxSizeFor(cpus: usize) u32 {
            return @intCast(@max(4, @min(cpus, max_size_limit)));
        }

        /// Closes the pool (`close`), waits until every connection on loan
        /// is back, every waiter `close` failed has returned and every
        /// `maintain`, `run` and `warm` in progress has ended, and frees it,
        /// the manager included. Called last, by a task that holds no
        /// connection of this pool and runs none of those calls (it would
        /// wait for itself), when no other task is about to enter one.
        pub fn deinit(p: *Self) void {
            p.close();
            p.drained.waitUncancelable(p.io);
            // The task that set `drained` did so holding the lock: wait for
            // its unlock before the lock's memory goes.
            p.mutex.lockUncancelable(p.io);
            p.mutex.unlock(p.io);
            const gpa = p.gpa;
            p.manager.deinit();
            gpa.free(p.slots);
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
            while (p.popWaiter()) |w| {
                p.closed_grants += 1;
                p.grant(w, .closed);
            }
            // Nothing is put back once `closed` is set, so these are ours.
            const victims = p.idle[0..p.idle_len];
            p.idle_len = 0;
            p.maybeDrained();
            p.closing.set(p.io);
            p.mutex.unlock(p.io);
            for (victims) |v| p.destroy(v, null);
        }

        /// Closes every idle connection now, and every one on loan when it
        /// is released (pgxpool's `Reset`): after a failover, a credential
        /// change, or anything else that makes the open connections suspect.
        /// A connect in progress is kept. The pool stays open and refills on
        /// demand.
        pub fn reset(p: *Self) void {
            p.mutex.lockUncancelable(p.io);
            const closed = p.closed;
            if (!closed) p.generation.store(p.generation.raw +% 1, .monotonic);
            p.mutex.unlock(p.io);
            if (closed) return;
            while (p.takeOutdated()) |c| p.destroy(c, .reset);
        }

        pub const AcquireOptions = struct {
            /// How long to wait for a connection when all `max_size` are in
            /// use. Null: as long as it takes. A connect the acquire makes
            /// is bounded by the manager's own timeout, not by this.
            timeout: ?Io.Duration = null,
        };

        pub const AcquireError = M.ConnectError || Io.Cancelable || error{
            /// No connection came free within `AcquireOptions.timeout`.
            Timeout,
            PoolClosed,
            /// `Options.max_waiting` acquires were already waiting.
            TooManyWaiting,
        };

        /// A connection: an idle one (pinged first if it has not been known
        /// alive for `ping_after_idle`; one past its lifetime or idle limit,
        /// or that fails the ping or the manager's check, is closed and the
        /// next tried), else a new one while fewer than `max_size` are open,
        /// else the first one released, in the order the acquires came. Give
        /// it back with `release`.
        pub fn acquire(p: *Self, opts: AcquireOptions) AcquireError!*Pooled {
            const since = p.clockNow();
            const deadline: Io.Timeout = if (opts.timeout) |t|
                .{ .deadline = .fromNow(p.io, .{ .raw = .{ .nanoseconds = @min(t.nanoseconds, max_duration.nanoseconds) }, .clock = .awake }) }
            else
                .none;
            while (true) {
                if (try p.claim(try p.take(deadline, since), since)) |c| return c;
            }
        }

        /// A snapshot of the counters.
        pub fn stats(p: *Self) Stats {
            p.mutex.lockUncancelable(p.io);
            defer p.mutex.unlock(p.io);
            var s = p.stats_;
            s.total = p.total;
            s.idle = p.idle_len + p.checking;
            s.creating = p.creating;
            s.waiting = p.waiting;
            s.in_use = p.total - p.idle_len - p.checking - p.creating;
            return s;
        }

        /// Connects until `min_size` are open, now. The first failed connect
        /// is returned (no backoff), so a program can refuse to start
        /// without its database (HikariCP's `initializationFailTimeout`,
        /// bb8's `build`); `maintain` keeps them afterwards.
        pub fn warm(p: *Self) AcquireError!void {
            if (!p.enter()) return error.PoolClosed;
            defer p.leave();
            while (true) {
                p.mutex.lockUncancelable(p.io);
                if (p.closed) {
                    p.mutex.unlock(p.io);
                    return error.PoolClosed;
                }
                if (p.total >= p.min_size) {
                    p.mutex.unlock(p.io);
                    return;
                }
                p.total += 1;
                p.creating += 1;
                p.mutex.unlock(p.io);
                const c = try p.create();
                p.mutex.lockUncancelable(p.io);
                if (p.closed) {
                    p.mutex.unlock(p.io);
                    p.destroy(c, null);
                    return error.PoolClosed;
                }
                p.idleOrHandOff(c);
                p.mutex.unlock(p.io);
            }
        }

        /// One maintenance pass: counts loans past `leak_threshold`; closes
        /// idle connections past their lifetime, and those idle longer than
        /// `max_idle` while more than `min_size` are open; pings those not
        /// known alive for `keepalive`; then connects until `min_size` are
        /// open (unless a failed attempt's backoff has not run out). Returns
        /// whether all `min_size` are there (false also when the task was
        /// canceled during a ping).
        pub fn maintain(p: *Self) bool {
            if (!p.enter()) return false;
            defer p.leave();
            const start = p.clockNow();
            p.countLeaks(start);
            while (p.takeStale(start)) |v| {
                if (v.why) |why| {
                    p.destroy(v.pooled, why);
                } else p.keepAlive(v.pooled) catch return false;
            }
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
                    // Closed, or this task canceled: not the server's fault.
                    if (e == error.PoolClosed or e == error.Canceled) return false;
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

        /// Runs `maintain` every `interval` (at least 1 ms) until the pool
        /// is closed (or the task canceled): start it with `io.concurrent`
        /// next to the pool when `min_size`, `keepalive` or the idle and
        /// lifetime limits should be kept without acquires driving them.
        pub fn run(p: *Self, interval: Io.Duration) Io.Cancelable!void {
            const every: Io.Duration = .{ .nanoseconds = std.math.clamp(interval.nanoseconds, std.time.ns_per_ms, max_duration.nanoseconds) };
            if (!p.enter()) return;
            defer p.leave();
            while (true) {
                _ = p.maintain();
                p.closing.waitTimeout(p.io, .{ .duration = .{ .raw = every, .clock = .awake } }) catch |e| switch (e) {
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

        /// Nanoseconds from `a` to `b`, as a counter adds them (0 if the
        /// manager's clock went back).
        fn elapsed(a: Io.Timestamp, b: Io.Timestamp) u64 {
            const d = b.nanoseconds -| a.nanoseconds;
            return @intCast(std.math.clamp(d, 0, std.math.maxInt(u64)));
        }

        /// An idle connection, room for a new one, or (after waiting) what a
        /// release granted.
        fn take(p: *Self, deadline: Io.Timeout, since: Io.Timestamp) AcquireError!Grant {
            var w: WaitNode = .{ .since = since };
            if (try p.takeOrQueue(&w)) |g| return g;
            const outcome = w.event.waitTimeout(p.io, deadline);
            return p.afterWait(&w, outcome);
        }

        /// What an acquire gets without waiting, or null with `w` queued.
        fn takeOrQueue(p: *Self, w: *WaitNode) error{ PoolClosed, TooManyWaiting }!?Grant {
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
            if (p.max_waiting) |n| if (p.waiting >= n) {
                p.stats_.refused += 1;
                return error.TooManyWaiting;
            };
            p.pushWaiter(w);
            p.stats_.waited += 1;
            return null;
        }

        /// What `take` got, as a connection to hand out; null when it was an
        /// idle one found stale (closed: the acquire takes again). A stale
        /// connection that was handed to a waiter keeps its slot for that
        /// waiter, which connects: it does not lose its place in the queue.
        /// `since`: when the acquire started, for `Stats.acquire_ns`.
        fn claim(p: *Self, g: Grant, since: ?Io.Timestamp) AcquireError!?*Pooled {
            const c = switch (g) {
                .slot => try p.create(),
                .idle, .conn => |c| c,
                .none, .closed => unreachable,
            };
            if (g != .slot) {
                const why = p.fresh(c) catch |e| {
                    // Canceled during the ping: back to the pool, neither
                    // used nor known alive.
                    p.put(c, false);
                    return e;
                };
                if (why) |reason| {
                    if (g == .idle) {
                        p.destroy(c, reason);
                        return null;
                    }
                    if (!p.destroyKeepSlot(c, reason)) return error.PoolClosed;
                    return p.claim(.slot, since);
                }
            }
            const t = p.clockNow();
            p.mutex.lockUncancelable(p.io);
            c.state = .lent;
            c.lent_at = t;
            c.leak_counted = false;
            p.stats_.acquired += 1;
            if (since) |s| p.stats_.acquire_ns +|= elapsed(s, t);
            p.mutex.unlock(p.io);
            return c;
        }

        /// The end of a wait, woken or timed out or canceled: a grant made
        /// meanwhile is honoured (a timeout that lost the race to a release
        /// is no timeout), except that a canceled task gives it back. The
        /// lock is taken even after a wake, so the releasing task is done
        /// with `w` before its frame goes.
        fn afterWait(p: *Self, w: *WaitNode, outcome: Io.Event.WaitTimeoutError!void) AcquireError!Grant {
            const t = p.clockNow();
            p.mutex.lockUncancelable(p.io);
            if (w.since) |s| p.stats_.wait_ns +|= elapsed(s, t);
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
                p.closed_grants -= 1;
                p.maybeDrained();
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
                    .conn => |c| if (c.generation != p.generation.raw) {
                        p.mutex.unlock(p.io);
                        p.destroy(c, .reset);
                        return error.Canceled;
                    } else p.idleOrHandOff(c),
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

        /// Makes the connection for a slot already counted in `total` and
        /// `creating`.
        fn create(p: *Self) AcquireError!*Pooled {
            // Read before the connect: a `reset` during it makes this
            // connection one to close (it used the old credentials or host).
            const gen = p.generation.load(.monotonic);
            const t0 = p.clockNow();
            const conn = p.manager.connect(p.io) catch |e| {
                const t1 = p.clockNow();
                p.mutex.lockUncancelable(p.io);
                p.creating -= 1;
                p.stats_.connect_failures += 1;
                p.stats_.connect_ns +|= elapsed(t0, t1);
                p.freeSlot();
                p.mutex.unlock(p.io);
                return e;
            };
            const t = p.clockNow();
            const expires = p.expiry(t);
            p.mutex.lockUncancelable(p.io);
            // A connect in progress has its slot counted in `total`, so
            // fewer than `max_size` slots hold a connection: one is free.
            const c = p.free_head.?;
            p.free_head = c.next_free;
            c.* = .{
                .conn = conn,
                .pool = p,
                .created = t,
                .expires = expires,
                .idle_since = t,
                .checked = t,
                .lent_at = t,
                .generation = gen,
                .state = .pooled,
            };
            p.creating -= 1;
            p.stats_.created += 1;
            p.stats_.connect_ns +|= elapsed(t0, t);
            p.retry_at = null;
            p.retry_delay = p.retry_min;
            const closed = p.closed;
            p.mutex.unlock(p.io);
            if (closed) {
                p.destroy(c, null);
                return error.PoolClosed;
            }
            return c;
        }

        fn expiry(p: *Self, created: Io.Timestamp) ?Io.Timestamp {
            const life = p.max_lifetime orelse return null;
            var cut: i96 = 0;
            if (p.jitter.nanoseconds > 0) {
                cut = @intCast(p.randomU64() % @as(u64, @intCast(@min(p.jitter.nanoseconds, life.nanoseconds) + 1)));
            }
            return .{ .nanoseconds = created.nanoseconds + life.nanoseconds - cut };
        }

        const Why = enum { lifetime, idle, ping, release, discarded, reset };

        /// Null when `c` may be handed out now; else why it is closed.
        fn fresh(p: *Self, c: *Pooled) Io.Cancelable!?Why {
            if (c.generation != p.generation.load(.monotonic)) return .reset;
            const t = p.clockNow();
            if (c.expires) |e| if (t.nanoseconds >= e.nanoseconds) return .lifetime;
            if (p.max_idle) |m| if (t.nanoseconds - c.idle_since.nanoseconds >= m.nanoseconds) return .idle;
            if (p.ping_after_idle) |a| if (t.nanoseconds - c.checked.nanoseconds >= a.nanoseconds) {
                if (!try p.manager.ping(c.conn)) return .ping;
            };
            if (!p.manager.check(c.conn)) return .ping;
            return null;
        }

        /// Ends a loan, or panics if `c` is not on loan: the one check that
        /// turns a double release into a message instead of a corrupt pool.
        fn endLoan(p: *Self, c: *Pooled) void {
            p.mutex.lockUncancelable(p.io);
            if (c.state != .lent) {
                p.mutex.unlock(p.io);
                @panic("pgpool: release, discard or detach of a connection that is not on loan (given back twice?)");
            }
            c.state = .returning;
            p.mutex.unlock(p.io);
        }

        /// A connection coming back: recycled into the pool (a waiter
        /// first), or closed. `used`: it was lent, so it is idle (and known
        /// alive) from now.
        fn put(p: *Self, c: *Pooled, used: bool) void {
            if (c.generation != p.generation.load(.monotonic)) return p.destroy(c, .reset);
            p.mutex.lockUncancelable(p.io);
            const closed = p.closed;
            p.mutex.unlock(p.io);
            // No ROLLBACK or reset hook for a connection about to be closed.
            if (closed) return p.destroy(c, null);
            const t0 = p.clockNow();
            if (c.expires) |e| if (t0.nanoseconds >= e.nanoseconds) return p.destroy(c, .lifetime);
            if (!p.manager.recycle(c.conn)) return p.destroy(c, .release);
            if (used) {
                const t = p.clockNow();
                c.idle_since = t;
                c.checked = t;
            }
            p.mutex.lockUncancelable(p.io);
            if (p.closed or c.generation != p.generation.raw) {
                const why: ?Why = if (p.closed) null else .reset;
                p.mutex.unlock(p.io);
                return p.destroy(c, why);
            }
            p.idleOrHandOff(c);
            p.mutex.unlock(p.io);
        }

        /// (Locked, not closed.) A usable connection: to the first waiter,
        /// or idle.
        fn idleOrHandOff(p: *Self, c: *Pooled) void {
            c.state = .pooled;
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
            p.mutex.lockUncancelable(p.io);
            if (why) |w| p.count(w);
            p.freePooled(c);
            p.freeSlot();
            p.mutex.unlock(p.io);
        }

        /// Closes `c`, keeping its slot for the caller, which connects;
        /// false (the slot freed) when the pool closed meanwhile.
        fn destroyKeepSlot(p: *Self, c: *Pooled, why: Why) bool {
            p.manager.close(c.conn);
            p.mutex.lockUncancelable(p.io);
            defer p.mutex.unlock(p.io);
            p.count(why);
            p.freePooled(c);
            if (p.closed) {
                p.freeSlot();
                return false;
            }
            p.creating += 1;
            return true;
        }

        /// (Locked.) `c`'s bookkeeping back on the free list.
        fn freePooled(p: *Self, c: *Pooled) void {
            c.state = .free;
            c.next_free = p.free_head;
            p.free_head = c;
        }

        fn count(p: *Self, why: Why) void {
            switch (why) {
                .lifetime => p.stats_.closed_lifetime += 1,
                .idle => p.stats_.closed_idle += 1,
                .ping => p.stats_.closed_ping += 1,
                .release => p.stats_.closed_release += 1,
                .discarded => p.stats_.discarded += 1,
                .reset => p.stats_.closed_reset += 1,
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
            p.maybeDrained();
        }

        /// Registers a `maintain`, `run` or `warm`; false when the pool is
        /// closed (the call does nothing).
        fn enter(p: *Self) bool {
            p.mutex.lockUncancelable(p.io);
            defer p.mutex.unlock(p.io);
            if (p.closed) return false;
            p.active += 1;
            return true;
        }

        fn leave(p: *Self) void {
            p.mutex.lockUncancelable(p.io);
            p.active -= 1;
            p.maybeDrained();
            p.mutex.unlock(p.io);
        }

        /// (Locked.) Wakes `deinit` once nothing refers to the pool any more.
        fn maybeDrained(p: *Self) void {
            if (p.closed and p.total == 0 and p.closed_grants == 0 and p.active == 0) p.drained.set(p.io);
        }

        /// (Locked.) Removes `idle[i]`, keeping the order of the rest.
        fn removeIdle(p: *Self, i: usize) void {
            std.mem.copyForwards(*Pooled, p.idle[i .. p.idle_len - 1], p.idle[i + 1 .. p.idle_len]);
            p.idle_len -= 1;
        }

        /// An idle connection of an older generation, taken out of the pool.
        fn takeOutdated(p: *Self) ?*Pooled {
            p.mutex.lockUncancelable(p.io);
            defer p.mutex.unlock(p.io);
            const gen = p.generation.raw;
            for (p.idle[0..p.idle_len], 0..) |c, i| {
                if (c.generation == gen) continue;
                p.removeIdle(i);
                return c;
            }
            return null;
        }

        /// An idle connection `maintain` closes (`why`), or pings (`why`
        /// null), taken out of the pool.
        const Stale = struct { pooled: *Pooled, why: ?Why };

        fn takeStale(p: *Self, t: Io.Timestamp) ?Stale {
            p.mutex.lockUncancelable(p.io);
            defer p.mutex.unlock(p.io);
            if (p.closed) return null;
            const gen = p.generation.raw;
            // Oldest idle first: the front of the list.
            for (p.idle[0..p.idle_len], 0..) |c, i| {
                const why: ?Why = if (c.generation != gen)
                    .reset
                else if (c.expires != null and t.nanoseconds >= c.expires.?.nanoseconds)
                    .lifetime
                else if (p.max_idle != null and p.total > p.min_size and t.nanoseconds - c.idle_since.nanoseconds >= p.max_idle.?.nanoseconds)
                    .idle
                else if (p.keepalive != null and c.checked.nanoseconds < t.nanoseconds - p.keepalive.?.nanoseconds)
                    null
                else
                    continue;
                p.removeIdle(i);
                if (why == null) p.checking += 1;
                return .{ .pooled = c, .why = why };
            }
            return null;
        }

        /// `maintain`'s keepalive: `c` (out of the idle list) pinged, and
        /// back, or closed if dead.
        fn keepAlive(p: *Self, c: *Pooled) Io.Cancelable!void {
            const alive = p.manager.ping(c.conn) catch |e| {
                p.backToIdle(c, false);
                return e;
            };
            if (!alive) {
                p.mutex.lockUncancelable(p.io);
                p.checking -= 1;
                p.mutex.unlock(p.io);
                return p.destroy(c, .ping);
            }
            p.backToIdle(c, true);
        }

        fn backToIdle(p: *Self, c: *Pooled, alive: bool) void {
            const t = p.clockNow();
            p.mutex.lockUncancelable(p.io);
            p.checking -= 1;
            if (alive) c.checked = t;
            if (p.closed or c.generation != p.generation.raw) {
                const why: ?Why = if (p.closed) null else .reset;
                p.mutex.unlock(p.io);
                return p.destroy(c, why);
            }
            c.state = .pooled;
            if (p.popWaiter()) |w| {
                p.grant(w, .{ .conn = c });
            } else {
                // Back in its place by `idle_since`: the order stays that of
                // use, not of pings.
                var i: usize = 0;
                while (i < p.idle_len and p.idle[i].idle_since.nanoseconds <= c.idle_since.nanoseconds) i += 1;
                std.mem.copyBackwards(*Pooled, p.idle[i + 1 .. p.idle_len + 1], p.idle[i..p.idle_len]);
                p.idle[i] = c;
                p.idle_len += 1;
            }
            p.mutex.unlock(p.io);
        }

        /// Counts the loans past `leak_threshold` at `t` not counted yet.
        fn countLeaks(p: *Self, t: Io.Timestamp) void {
            const limit = p.leak_threshold orelse return;
            p.mutex.lockUncancelable(p.io);
            defer p.mutex.unlock(p.io);
            for (p.slots) |*c| {
                if (c.state != .lent or c.leak_counted) continue;
                if (t.nanoseconds - c.lent_at.nanoseconds < limit.nanoseconds) continue;
                c.leak_counted = true;
                p.stats_.leaks += 1;
            }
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
            pub fn enqueue(p: *Self, w: *WaitNode) error{ PoolClosed, TooManyWaiting }!?Grant {
                return p.takeOrQueue(w);
            }
            /// `w`'s wait ended with `outcome`; null: an idle connection
            /// found stale.
            pub fn finish(p: *Self, w: *WaitNode, outcome: Io.Event.WaitTimeoutError!void) AcquireError!?*Pooled {
                return p.claim(try p.afterWait(w, outcome), null);
            }
            pub fn claim(p: *Self, g: Grant) AcquireError!?*Pooled {
                return p.claim(g, null);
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
    try testing.expectEqual(@as(u64, 1), s.canceled);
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
    (try p.claim(g, null)).?.release();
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
    const got = (try p.claim(try p.afterWait(&first, {}), null)).?;
    try testing.expectEqual(@as(u32, 2), got.conn.id); // a new one, for `first`
    try testing.expect(second.grant == .none); // still queued, still second
    var s = p.stats();
    try testing.expectEqual(@as(u64, 1), s.closed_ping);
    try testing.expectEqual(@as(u32, 1), s.waiting);
    try testing.expectEqual(@as(u32, 1), s.total);
    got.release(); // to `second`
    const next = (try p.claim(try p.afterWait(&second, {}), null)).?;
    try testing.expectEqual(@as(u32, 2), next.conn.id);
    next.release();
    s = p.stats();
    try testing.expectEqual(@as(u32, 1), s.idle);
    try testing.expectEqual(@as(u32, 0), s.creating);
}

test "a waiter close failed keeps the pool alive until it has returned: deinit waits for it" {
    const testing = std.testing;
    const pt = @import("pool_test.zig");
    const P = Pool(pt.Fake);
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, pt.with(pt.quiet, "max_size", 1));
    const c = try p.acquire(.{});
    var w: P.WaitNode = .{};
    p.mutex.lockUncancelable(io);
    p.pushWaiter(&w);
    p.mutex.unlock(io);
    p.close();
    try testing.expect(w.grant == .closed);
    c.release();
    try testing.expectEqual(@as(u32, 0), p.stats().total);
    // Nothing open, but the waiter's task has yet to take the lock.
    try testing.expect(!p.drained.isSet());
    try testing.expectError(error.PoolClosed, p.afterWait(&w, {}));
    try testing.expect(p.drained.isSet());
    p.deinit();
}

test "the review fixes: a stale grant after close, a canceled grant after reset" {
    const testing = std.testing;
    const pt = @import("pool_test.zig");
    const P = Pool(pt.Fake);
    const io = testing.io;
    {
        // A stale connection handed over, the pool closed before the waiter
        // claims it: no connect for a closed pool.
        var o = pt.with(pt.quiet, "max_size", 1);
        o.ping_after_idle = .zero;
        const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, o);
        const c = try p.acquire(.{});
        var w: P.WaitNode = .{};
        p.mutex.lockUncancelable(io);
        p.pushWaiter(&w);
        p.mutex.unlock(io);
        c.conn.alive = false;
        c.release();
        const g = try p.afterWait(&w, {});
        p.close();
        try testing.expectError(error.PoolClosed, p.claim(g, null));
        try testing.expectEqual(@as(u32, 1), p.manager.connects.load(.monotonic));
        try testing.expectEqual(@as(u32, 0), p.stats().total);
        p.deinit();
    }
    {
        // A grant made before a reset and canceled after it: closed, not
        // parked idle.
        const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, pt.with(pt.quiet, "max_size", 1));
        defer p.deinit();
        const c = try p.acquire(.{});
        var w: P.WaitNode = .{};
        p.mutex.lockUncancelable(io);
        p.pushWaiter(&w);
        p.mutex.unlock(io);
        c.release();
        p.reset();
        try testing.expectError(error.Canceled, p.afterWait(&w, error.Canceled));
        const s = p.stats();
        try testing.expectEqual(@as(u64, 1), s.closed_reset);
        try testing.expectEqual(@as(u32, 0), s.idle);
        try testing.expectEqual(@as(u32, 0), s.total);
    }
}

test "the default max_size for a CPU count: at least 4, at most max_size_limit" {
    const P = Pool(@import("pool_test.zig").Fake);
    try std.testing.expectEqual(@as(u32, 4), P.maxSizeFor(1));
    try std.testing.expectEqual(@as(u32, 4), P.maxSizeFor(3));
    try std.testing.expectEqual(@as(u32, 6), P.maxSizeFor(6));
    try std.testing.expectEqual(max_size_limit, P.maxSizeFor(1 << 20));
}

test "a connection handed to a waiter, then a reset before the waiter claims it: a new one is made" {
    const testing = std.testing;
    const pt = @import("pool_test.zig");
    const P = Pool(pt.Fake);
    const io = testing.io;
    const p = try P.init(testing.allocator, io, .{ .gpa = testing.allocator }, pt.with(pt.quiet, "max_size", 1));
    defer p.deinit();
    const c = try p.acquire(.{});
    const old_id = c.conn.id;
    var w: P.WaitNode = .{};
    p.mutex.lockUncancelable(io);
    p.pushWaiter(&w);
    p.mutex.unlock(io);
    c.release(); // handed to `w`
    p.reset();
    const g = try p.afterWait(&w, {});
    const d = (try p.claim(g, null)).?;
    try testing.expect(d.conn.id != old_id);
    try testing.expectEqual(@as(u64, 1), p.stats().closed_reset);
    d.release();
}
