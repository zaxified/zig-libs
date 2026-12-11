# pgpool — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-11** — **NO CONSUMER-VISIBLE CHANGE:** a test (`src/pg_test.zig`) for the hooks together: `check` runs once per acquire of an idle connection (not for a new one), a refusal closes it and hands out another session, a refused `reset` closes the connection on release and the pool shrinks. The backlog bullet "per-acquire hook for borrowers' metadata" is closed as covered by `check` / `reset` (pgx's `BeforeAcquire` / `AfterRelease`); a borrower tag is Decided against until a consumer asks.
- **2026-12-03** — Faster under contention: the pool spins briefly before it sleeps on its lock
  (`std.Io.Mutex` sleeps at the first contention, and the pool holds the lock for a few dozen
  instructions). 8 tasks over 4 connections: 0.65 ms per 4000 loans, was 1.46 ms. A comparative
  benchmark against pgx's pgxpool, `zig build bench-pgpool`.

- **2026-12-03** — Second review round fixes, with tests:
  - `deinit` waits for a `maintain`, `run` or `warm` in progress (each could still touch the
    pool after it was freed); after `close` they return at once.
  - A connect in progress when `reset` is called belongs to the old generation: it is closed
    when it comes back.
  - A connection released after `close` is closed without `recycle`.
  - A stale connection granted to a waiter is not replaced by a new connect once the pool is
    closed (`error.PoolClosed`); a canceled grant made before a `reset` is closed, not parked.
  - `maintain` does not back off on a connect canceled with its task.
  - A keepalive ping keeps the idle order of use.

- **2026-12-03** — Panic sweep fixes and the Scope survey's gaps (pgxpool parity), with tests:
  - **Behaviour change:** a negative duration in `Options` is refused (`InvalidOptions`), and
    every duration (options, `AcquireOptions.timeout`, `run`'s interval) is capped at the new
    `max_duration` (about a century). Huge values overflowed the clock arithmetic; negative ones
    divided by zero. `run` waits at least 1 ms between passes.
  - **Behaviour change:** `max_size` is at most `max_size_limit` (65,535).
  - **Behaviour change:** every connection's bookkeeping is allocated by `init` and lives until
    `deinit`: a connect never allocates, and a second `release`/`discard`/`detach` of the same
    loan is a checked panic instead of a use after free. `AcquireError` no longer carries the
    pool's own `OutOfMemory` (the manager's connect error still may).
  - `deinit` waits for the waiters `close` failed to return as well (one could still be taking
    the lock while the pool was freed).
  - **ADDITIVE:** `Pool.warm`, `Pool.reset`, `Pooled.detach`; `Options.keepalive`,
    `leak_threshold`, `max_waiting` (with `error.TooManyWaiting`); `Stats.refused`,
    `closed_reset`, `detached`, `leaks`, `acquire_ns`, `wait_ns`, `connect_ns`;
    `pgpool.exec`, `pgpool.query` with `PooledRows`.
  - The pg manager's `check` no longer re-reads the transaction status (a pooled connection is
    idle by construction); only the hook decides.
  - The fuzz harness drives the new operations (6M runs clean); the survey is in SPEC's
    *Compared with*.

- **2026-12-03** — Review fixes, with tests:
  - `deinit` takes the lock once after `drained`: the last release may still hold it, and the
    pool was being freed under it.
  - A grant settled after `close` is given back: a cancellation put the connection into the
    closed pool's idle list, which leaked it and hung `deinit`. The acquire fails with
    `PoolClosed` (or `Canceled`).
  - **Behaviour change:** a waiter handed a connection that fails its checks keeps its slot
    instead of queueing again.
  - **Behaviour change:** the manager's `ping` returns `Io.Cancelable!bool`, and a cancellation
    puts the connection back and fails the acquire with `Canceled`.
  - `maintain` does not back off on `PoolClosed`.
  - Optional manager decls `now` and `random`.
  - Deterministic fuzz driver `PGPOOL_FUZZ` (6M runs clean, 7 planted mutants found).

- **2026-12-03** — **ADDITIVE:** new module `pgpool`, a connection pool over `pg`. What it does:
  - min/max size;
  - acquire with a deadline, waiters served first come first served (a release hands over its
    connection, a closed one its slot), cancellation;
  - max lifetime with jitter (1 h, shortened by up to 5 %), max idle (30 min);
  - an empty-query ping after 1 s of idleness;
  - on release, a connection not idle is closed, or rolled back with `.on_release = .rollback`;
  - `reset` and `check` hooks;
  - `maintain`/`run` keep `min_size` with a connect backoff;
  - `close` and `deinit` wait for borrowed connections;
  - `stats`, and `lastConnectFailure` with `pg`'s `Diagnostic`.

  The core, `pool.Pool(Manager)`, is generic. Tests: the core against a fake manager (with churn
  by eight tasks, and allocation failure at every point); the pg layer against an in-memory
  session over `pg.Config.dial`. `example/main.zig` runs offline, and live against PostgreSQL
  given a connection string.
