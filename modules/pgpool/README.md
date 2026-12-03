# pgpool

**A connection pool over [`pg`](../pg):** min/max size, fair waiters with a deadline, lifetime and
idle limits, a ping after idleness and in the background, and a release rule that never hands the
next borrower a connection left in a transaction (closed, or rolled back on request). Plus `exec`
and `query` on the pool, `warm`, `reset`, `detach`, a bounded queue, leak counting and wait
durations.

- **Model after:** pgxpool (pgx v5) for the defaults, the release rule, the ping after 1 s idle
  and the API (`Exec`, `Query`, `Hijack`, `Reset`, `Stat`); psycopg_pool for rollback on release,
  the reconnect backoff and `max_waiting`; HikariCP for keepalive pings, leak detection and the
  check at start. libpq has no pool.
  **Platform:** any. **Role:** client. **Concurrency:** threadsafe (any number of tasks acquire and
  release at once). **Deps:** `pg`.
- **Status: in development** (a new module, on branch `pgpool`).

## Use

```zig
const pg = @import("pg");
const pgpool = @import("pgpool");

var cfg = try pg.Config.fromConninfo(gpa, "host=db user=app dbname=app", .none, null);
defer cfg.deinit();
const pool = try pgpool.init(gpa, io, &cfg, .{ .max_size = 10 }); // makes no connection yet
defer pool.deinit(); // waits for borrowed connections

// Optional: keep min_size and the idle/lifetime limits in the background.
var maintenance = try io.concurrent(pgpool.Pool.run, .{ pool, .fromSeconds(30) });
defer {
    pool.close();
    maintenance.await(io) catch {};
}

try pool.warm(); // min_size now, or the connect's error

const c = try pool.acquire(.{ .timeout = .fromSeconds(5) });
defer c.release();
_ = try c.conn.exec("UPDATE counters SET n = n + 1", .{});

// Or on the pool itself: acquire, run, release.
_ = try pgpool.exec(pool, "UPDATE counters SET n = n + 1", .{}, .{});
var rows = try pgpool.query(pool, "SELECT n FROM counters", .{}, .{});
defer rows.deinit(); // releases the connection
while (try rows.next()) |row| _ = row;
```

- `acquire` gives an idle connection (pinged first after 1 s of idleness), a new one while fewer
  than `max_size` are open, or waits for one in arrival order. `error.Timeout` past the deadline;
  the connect's own error when a connect fails (`pgpool.lastConnectFailure(pool)` keeps `pg`'s
  `Diagnostic`).
- `release` reuses an idle connection and closes one in a transaction. With
  `.on_release = .rollback` it rolls the transaction back and reuses the connection.
  `discard` closes it outright; `detach` hands it to the caller and frees its slot. Ending a
  loan twice panics.
- `pool.reset()`: idle connections closed now, borrowed ones when they come back (a failover, a
  password change).
- Options beyond the limits: `keepalive` (`maintain` pings idle connections), `leak_threshold`
  (`maintain` counts loans held too long), `max_waiting` (one more acquire fails at once with
  `TooManyWaiting`). A negative duration is refused; any duration is capped at a century.
- Hooks: `reset` on release (e.g. `DISCARD ALL`), `check` before handing out. `pg.Config`'s
  `credentials` and `after_connect` run on every connect.
- `pool.stats()`: open, idle, in use, waiting; counters for acquires, waits, timeouts, refusals,
  connects, closes by reason, detaches and leaks; and the time spent acquiring, waiting and
  connecting.

The core, `pgpool.pool.Pool(Manager)`, pools anything a manager can connect, ping, check, recycle
and close.

`example/main.zig` runs a pool with its server down, with no network. Given a connection string,
it also warms the pool, runs eight tasks over three connections, `exec` and `query` on the pool,
a transaction left open, a backend the server terminates, and `reset`.

Provenance: original work of the zig-libs authors (MIT). The behaviour follows the public
documentation of pgxpool, psycopg_pool, deadpool and HikariCP; no code from them was used.
