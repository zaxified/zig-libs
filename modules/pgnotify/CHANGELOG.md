# `pgnotify` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-16** — **BEHAVIOURAL, not breaking:** the first reconnect pause after a failure is
  `reconnect_min` as `Options` and the SPEC say; it was twice that (the doubling ran before the
  first pause). **BEHAVIOURAL, not breaking:** idle ticks come every `idle_interval` also when it is
  shorter than `poll`; after a tick the wait used to be a full `poll`, so ticks 2, 3, … came every
  `poll`. Both found by the whole-module mutation run.
- **2026-12-16** — New module: PostgreSQL LISTEN that stays up over `pg` — `Listener` with a
  handler for connected / notification / idle / disconnected events, reconnect with a doubling
  pause, LISTEN again on every connect, `stop` from any task. jackc/pgxlisten as the model.
  Verified live by `tools/interop.zig` against the pinned PostgreSQL 19 (delivery and order,
  quoted channel names, COMMIT/ROLLBACK, `pg_terminate_backend` and the session coming back,
  a failing handler, idle ticks, stop). Extracted from zig-bizui's `Listener`, its first consumer.
