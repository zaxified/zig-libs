# pgpool — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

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
