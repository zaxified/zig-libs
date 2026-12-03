# pgpool — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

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
