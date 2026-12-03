# pgpool

**A connection pool over [`pg`](../pg):** min/max size, fair waiters with a deadline, lifetime and
idle limits, a ping after idleness, and a release rule that never hands the next borrower a
connection left in a transaction (closed, or rolled back on request).

- **Model after:** pgxpool (pgx v5) for the defaults, the release rule and the ping after 1 s idle;
  psycopg_pool for rollback on release and the reconnect backoff. libpq has no pool.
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

const c = try pool.acquire(.{ .timeout = .fromSeconds(5) });
defer c.release();
_ = try c.conn.exec("UPDATE counters SET n = n + 1", .{});
```

- `acquire` gives an idle connection (pinged first after 1 s of idleness), a new one while fewer
  than `max_size` are open, or waits for one in arrival order. `error.Timeout` past the deadline;
  the connect's own error when a connect fails (`pgpool.lastConnectFailure(pool)` keeps `pg`'s
  `Diagnostic`).
- `release` reuses an idle connection and closes one in a transaction. With
  `.on_release = .rollback` it rolls the transaction back and reuses the connection.
  `discard` closes it outright.
- Hooks: `reset` on release (e.g. `DISCARD ALL`), `check` before handing out. `pg.Config`'s
  `credentials` and `after_connect` run on every connect.
- `pool.stats()`: open, idle, in use, waiting, and counters for acquires, waits, timeouts,
  connects and closes by reason.

The core, `pgpool.pool.Pool(Manager)`, pools anything a manager can connect, ping, check, recycle
and close.

`example/main.zig` runs a pool with its server down, with no network. Given a connection string,
it also runs eight tasks over three connections, a transaction left open, and a backend the
server terminates.

Provenance: original work of the zig-libs authors (MIT). The behaviour follows the public
documentation of pgxpool, psycopg_pool and deadpool; no code from them was used.
