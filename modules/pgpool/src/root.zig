// SPDX-License-Identifier: MIT

//! pgpool — a connection pool over `pg`: min/max size, fair waiters with a
//! deadline, lifetime and idle limits, a ping after idleness, and a release
//! rule that never hands the next caller a connection left in a
//! transaction. Modelled on pgxpool (defaults, release rule, ping after 1 s
//! idle) and psycopg_pool (rollback on release, reconnect backoff); libpq has
//! no pool.
//!
//!     var cfg = try pg.Config.fromConninfo(gpa, "host=db user=app", env, null);
//!     defer cfg.deinit();
//!     const pool = try pgpool.init(gpa, io, &cfg, .{ .max_size = 10 });
//!     defer pool.deinit();
//!
//!     const c = try pool.acquire(.{ .timeout = .fromSeconds(5) });
//!     defer c.release();
//!     _ = try c.conn.exec("UPDATE t SET n = n + 1", .{});
//!
//! The pool is shared by any number of tasks; each `*pg.conn.Conn` it hands out
//! is the borrower's alone until `release` (pg's connections are
//! single-owner). The generic core (`pool.Pool`) pools anything a manager
//! can make, check and close.

const std = @import("std");
const pg = @import("pg");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const meta = .{
    .doc = "PostgreSQL connection pool over pg: min/max size, fair waiters with a deadline, lifetime and idle limits, a ping after idleness, rollback or close on release, reconnect backoff; pgxpool and psycopg_pool as the model",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .client,
    // Any number of tasks acquire and release at once; one mutex guards the
    // pool's state, and no manager call runs under it.
    .concurrency = .threadsafe,
    .model_after = "pgxpool (pgx v5) for the defaults, the release rule and the ping after idleness; psycopg_pool for rollback on release and the reconnect backoff",
    .deps = .{"pg"}, // pg: the connections pooled
};

/// The pool core, generic over what it pools.
pub const pool = @import("pool.zig");

pub const Pool = pool.Pool(Manager);
/// A connection on loan: `conn` is the `*pg.conn.Conn`; give it back with
/// `release` (or `discard`).
pub const Pooled = Pool.Pooled;
pub const Stats = pool.Stats;
pub const AcquireOptions = Pool.AcquireOptions;
pub const AcquireError = Pool.AcquireError;
pub const InitError = Pool.InitError;

/// What `release` does with a connection that is not idle.
pub const OnRelease = enum {
    /// Closed: in a transaction, in a failed one, or with a command still
    /// in progress (pgxpool).
    close,
    /// In a transaction or a failed one: `ROLLBACK`, then reused once idle
    /// (psycopg_pool). A command still in progress closes it all the same.
    rollback,
};

/// A consumer's hook on a pooled connection; false closes the connection.
pub const Hook = struct {
    ctx: ?*anyopaque = null,
    run: *const fn (ctx: ?*anyopaque, c: *pg.conn.Conn) bool,
};

pub const Options = struct {
    /// As `pool.Options`: the limits.
    max_size: ?u32 = null,
    min_size: u32 = 0,
    max_lifetime: ?Io.Duration = .fromSeconds(60 * 60),
    max_lifetime_jitter: ?Io.Duration = null,
    max_idle: ?Io.Duration = .fromSeconds(30 * 60),
    ping_after_idle: ?Io.Duration = .fromSeconds(1),
    keepalive: ?Io.Duration = null,
    leak_threshold: ?Io.Duration = null,
    max_waiting: ?u32 = null,
    retry_min: Io.Duration = .fromSeconds(1),
    retry_max: Io.Duration = .fromSeconds(60),

    on_release: OnRelease = .close,
    /// On release, once the connection is idle (psycopg_pool's `reset`):
    /// put the session back as a new borrower expects it (`DISCARD ALL`,
    /// `RESET ROLE`, …). Not called for a connection already closed.
    reset: ?Hook = null,
    /// Before a connection is handed out (pgxpool's `BeforeAcquire`), after
    /// the ping. False closes it and the next one is tried.
    check: ?Hook = null,
    /// Bounds the ping and the rollback; past it the connection is closed.
    call_timeout: ?Io.Duration = .fromSeconds(5),

    fn limits(o: Options) pool.Options {
        return .{
            .max_size = o.max_size,
            .min_size = o.min_size,
            .max_lifetime = o.max_lifetime,
            .max_lifetime_jitter = o.max_lifetime_jitter,
            .max_idle = o.max_idle,
            .ping_after_idle = o.ping_after_idle,
            .keepalive = o.keepalive,
            .leak_threshold = o.leak_threshold,
            .max_waiting = o.max_waiting,
            .retry_min = o.retry_min,
            .retry_max = o.retry_max,
        };
    }
};

/// A pool connecting with `cfg` (copied: the caller's may go). Rotating
/// credentials go through `cfg.credentials`, session setup through
/// `cfg.after_connect`: both run on every connect. Makes no connection: a
/// pool is created even with the server down.
pub fn init(gpa: Allocator, io: Io, cfg: *const pg.Config, opts: Options) InitError!*Pool {
    return Pool.init(gpa, io, .{
        .gpa = gpa,
        .cfg = try cfg.clone(gpa),
        .on_release = opts.on_release,
        .reset_hook = opts.reset,
        .check_hook = opts.check,
        .call_timeout = opts.call_timeout,
    }, opts.limits());
}

pub const ExecError = AcquireError || pg.conn.CallError;

/// Acquires a connection, runs `sql` with `args` on it (`pg.conn.Conn.exec`:
/// the extended protocol, rows dropped), and releases it: how the command
/// ended (pgxpool's `Exec`). For a statement whose rows are wanted, acquire
/// and keep the connection until they are read.
pub fn exec(p: *Pool, sql: []const u8, args: pg.conn.Args, opts: AcquireOptions) ExecError!pg.Complete {
    const c = try p.acquire(opts);
    defer c.release();
    return c.conn.exec(sql, args);
}

/// A statement's rows on a connection of the pool's (pgxpool's `Query`):
/// read them with `next`; `deinit` drains what is left and releases the
/// connection, which is the caller's until then.
pub const PooledRows = struct {
    rows: pg.conn.Rows,
    pooled: *Pooled,

    pub fn next(r: *PooledRows) pg.conn.RowsError!?pg.conn.Row {
        return r.rows.next();
    }

    pub fn deinit(r: *PooledRows) void {
        r.rows.deinit();
        r.pooled.release();
    }
};

/// Acquires a connection and runs `sql` with `args` on it
/// (`pg.conn.Conn.query`); the connection goes back on the rows' `deinit`.
pub fn query(p: *Pool, sql: []const u8, args: pg.conn.Args, opts: AcquireOptions) ExecError!PooledRows {
    const c = try p.acquire(opts);
    errdefer c.release();
    return .{ .rows = try c.conn.query(sql, args), .pooled = c };
}

/// Why the last connect failed (acquire's or `maintain`'s), until one
/// succeeds; null then.
pub const Failure = struct {
    err: pg.conn.Error,
    diagnostic: pg.conn.Diagnostic,
};

pub fn lastConnectFailure(p: *Pool) ?Failure {
    const m = &p.manager;
    m.mutex.lockUncancelable(p.io);
    defer m.mutex.unlock(p.io);
    return m.last_failure;
}

/// Makes, checks, recycles and closes `pg` connections for the core.
pub const Manager = struct {
    gpa: Allocator,
    /// Owned.
    cfg: pg.Config,
    on_release: OnRelease,
    reset_hook: ?Hook,
    check_hook: ?Hook,
    call_timeout: ?Io.Duration,
    mutex: Io.Mutex = .init,
    last_failure: ?Failure = null,

    pub const Conn = *pg.conn.Conn;
    pub const ConnectError = pg.conn.Error;

    pub fn connect(m: *Manager, io: Io) ConnectError!*pg.conn.Conn {
        var d: pg.conn.Diagnostic = .{};
        const c = pg.conn.connect(m.gpa, io, &m.cfg, &d) catch |e| {
            m.mutex.lockUncancelable(io);
            m.last_failure = .{ .err = e, .diagnostic = d };
            m.mutex.unlock(io);
            return e;
        };
        m.mutex.lockUncancelable(io);
        m.last_failure = null;
        m.mutex.unlock(io);
        return c;
    }

    pub fn close(_: *Manager, c: *pg.conn.Conn) void {
        c.close();
    }

    /// An empty query (pgx's ping): the server answers it without parsing
    /// anything.
    pub fn ping(m: *Manager, c: *pg.conn.Conn) Io.Cancelable!bool {
        return try m.simple(c, "") and c.transactionStatus() == .idle;
    }

    /// A pooled connection is idle: `recycle` saw to it, and its status
    /// changes only by a reply it reads. So only the hook decides.
    pub fn check(m: *Manager, c: *pg.conn.Conn) bool {
        const h = m.check_hook orelse return true;
        return h.run(h.ctx, c);
    }

    pub fn recycle(m: *Manager, c: *pg.conn.Conn) bool {
        switch (c.transactionStatus()) {
            .idle => {},
            .in_transaction, .in_error => {
                if (m.on_release != .rollback) return false;
                // A release cannot fail: canceled here, the connection is closed.
                const ok = m.simple(c, "ROLLBACK") catch false;
                if (!ok or c.transactionStatus() != .idle) return false;
            },
            .active, .unknown => return false,
        }
        const h = m.reset_hook orelse return true;
        return h.run(h.ctx, c) and c.transactionStatus() == .idle;
    }

    pub fn deinit(m: *Manager) void {
        m.cfg.deinit();
    }

    /// `sql` run to its end within `call_timeout`: false when it failed,
    /// `error.Canceled` when the task was canceled.
    fn simple(m: *Manager, c: *pg.conn.Conn, sql: []const u8) Io.Cancelable!bool {
        var res = c.simpleQuery(sql, .{ .timeout = m.call_timeout }) catch |e| return failed(e);
        defer res.deinit();
        while (res.next() catch |e| return failed(e)) |rows| {
            while (rows.next() catch |e| return failed(e)) |_| {}
        }
        return true;
    }

    fn failed(e: anyerror) Io.Cancelable!bool {
        if (e == error.Canceled) return error.Canceled;
        return false;
    }
};

test {
    _ = pool;
    _ = @import("pool_test.zig");
    _ = @import("pg_test.zig");
    _ = @import("fuzz_test.zig");
}
