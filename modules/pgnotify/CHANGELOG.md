# `pgnotify` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **Fix:** a `reconnect_min`, `reconnect_max`, `idle_interval` or `poll` near the ends of `Duration` (or below zero) no longer overflows the delay arithmetic. Documented: an empty or refused channel name fails every session until `unlisten`.
- **2026-12-22** — **Fix:** `error.Canceled` returned by the handler from `.disconnected` or `.handler_error` ends `run`, as
  from every other event: it was swallowed, and a cancellation is delivered once, so `cancel` waited for ever.
- **2026-12-22** — **BREAKING (`Event`), NEW:** `Options.config_for_attempt` (`ConfigSource`: a function that yields the `pg.Config` of each attempt, pgxlisten's `Connect`; the config given to `init` is used when it is null) and `Options.on_handler_error` (`HandlerErrorPolicy`: `.reconnect`, the default and unchanged, or `.@"continue"`, which keeps the session and reports the error as the new `Event.handler_error`). **BREAKING (minor, for exhaustive switches):** `Event` has a fifth arm, `.handler_error`, which is delivered only under `.@"continue"`; a `switch` over `Event` without an `else` needs the arm. Docs: a notification may arrive both in the catch-up read after `.connected` and as an event.
  Breaking for a caller that switches over `Event` exhaustively: it needs a `.handler_error` arm (never produced
  under the default `.reconnect`, so `.handler_error => unreachable` keeps today's behaviour).
- **2026-12-22** — **NO CONSUMER-VISIBLE CHANGE:** tests only: `tools/interop.zig` checks `listen`, `unlisten` and the changed channel set after a reconnect against the live server.
- **2026-12-21** — **NEW (additive):** `Listener.listen(channel)`, `unlisten(channel)` and `deinit()` — the channel set can change from any task while `run` is going; the live session runs the `LISTEN` / `UNLISTEN` between waits (within about `poll`) and every later session starts from the changed set. A listener that never calls them allocates nothing and needs no `deinit`.
- **2026-12-18** — **NEW (additive):** `Listener.epoch()` — grows with every session that connected and every notification lost, so one number says when to read the data again. **BEHAVIOURAL, not breaking:** `notificationsDropped()` grows while the session is up, as its doc promised; it used to change only when the session ended, so a consumer on a connection that stayed up never learned of a loss. A loss is counted before the next event is handed over. Requested by a consumer that counted the losses itself on idle ticks.
- **2026-12-17** — **NO CONSUMER-VISIBLE CHANGE:** tests only (delta mutation run): the dropped-notification counter (summed over sessions, the LISTEN reply's drops not counted) and the UTF-8 cut of a failure message on input that is not UTF-8.
- **2026-12-17** — **BREAKING (minor):** `Listener.sessions` is an atomic `usize` (was `u64`): mips32 has no 64-bit atomics. `targets` widened to linux32 and windows (not wasm32: wasi is single-threaded).
- **2026-12-17** — **NEW (additive), fixes (review):** `Listener.notificationsDropped()` — notifications `pg` dropped on a live session because its queue was full (`Config.max_pending_notifications`); before, a consumer had no way to learn it missed some. A channel name of any length is LISTENed (a name past ~150 bytes overflowed a 320-byte buffer and the listener retried forever; PostgreSQL cuts names to 63 bytes in LISTEN and NOTIFY alike). `Failure.message` is cut on a UTF-8 boundary; the docs state that everything an event points to is valid only during the handler call.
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
  a failing handler, idle ticks, stop). Extracted from its first consumer's listener.
