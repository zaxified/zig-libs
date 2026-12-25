# jobworker — specification

## Maturity

**Grade:** *(written by `zig build gen-catalog` — never by hand)*

**Scope:** unsurveyed

**Audit:** review 2026-12-25 · mutation none · src ?

**Hardening:** fuzz n/a — takes no bytes from outside; the one record it decodes (a cron state) is its own and checked for damage by a test · ct n/a — job scheduling, no secret · panic none

**Performance:** not measured

**Evidence:** model — random jobs, results, cancels, clock jumps, shutdowns and crashes against a model of every job and every due time
**Model:** src/model_test.zig:Sim · src/engine_test.zig:World

**Known defects:** none recorded

**Downstream consumer:** no

## What this module is, and what it is not

The part of a background-job system that runs: it owns the leases it takes from one `jobqueue.Queue`, calls handlers, and
tells the queue what became of each job. One process, one queue, at-least-once. It is not a queue (order, backoff, dead
letters and durability are `jobqueue`'s) and not a supervisor: a panic in a handler ends the process.

## Two layers

- **`Engine`** decides. It has no task, no lock and reads only the queue's two injected clocks. `next()` returns one
  `Step`; the driver does it and calls again until `wait`. A step is never lost: an engine that said `start` counts the
  slot as running until `complete` or `startFailed`.
- **`Worker`** drives it: `run` on the caller's task, one `Io.Mutex` around engine and queue, one `io.concurrent` task for
  each handler, one more for each cancel (`Future.cancel` returns only when the handler has), one for a compaction. No
  other task or thread exists. A futex word (`wake`) ends the sleep of `run`.

`workerpool` is not used: its threads cannot be canceled, and a time limit without a cancel would only hide the handler.

## Design and invariants

- **A lease never runs out by itself.** `jobqueue` keeps leases in the memory of this process, so nobody else can take a
  leased job, and the engine knows whether its handler runs. The lease is taken for ever, so there is no heartbeat that
  could come late, and a handler that ignores its time limit cannot get a second copy of its job started beside it. If
  `jobqueue` gets leases across processes, a heartbeat has to come back.
- **The attempt is counted before the handler starts** (`Queue.chargeAttempt`, one durable write). `jobqueue` alone
  counts an attempt when it ends; a job that kills the process would then start as attempt 1 for ever. A job given back
  (shutdown, no task, snooze) gets its attempt back, durably. `count_crashes = false` saves the write.
- **A job that cannot be started goes back uncounted**, whatever failed (memory, task, the charge itself).
- **Trouble with the store stops everything for a second**: nothing starts, nothing is settled, results are kept. This also
  makes the schedule's two writes safe: no job of the entry can be acknowledged between an error and the retry.
  `error.Poisoned` is the end: `kv` takes no write until it is opened again.
- **A cancel never reaches the store.** A write interrupted by `error.Canceled` would poison it, so the `Worker` holds
  the task's cancel protection while it has the lock, also in `enqueue` from a canceled handler and in `lockQueue`.
- **Caps for a type** are the engine's: a job whose type is full is *parked*, leased but not charged, up to `max_parked`;
  then nothing more is taken. **Caps for a partition** go to the queue as `exclude`; parked jobs count, so a partition
  capped at 1 keeps its order.
- **Why a handler was canceled decides what its error means**: time limit → failed, `cancel(id)` → removed, shutdown →
  given back. The first reason stays, except that `cancel(id)` wins over the others. A success counts whatever the reason.

## The schedule

State of one entry, at `w/cron/<name>` in the queue's store, little-endian: version `u8` = 1, last due time `i64` (wall
ns), last job `u64`, offset `i32` (s), the expression. A record that does not decode is `error.CorruptRecord`, not a
schedule that starts anew.

A firing is `enqueue` with the `unique_key` `cron/<name>/<due>` and then the state. A crash between them finds the key
held by the job and only writes the state. The key is free again when the job is done, so the state has to be written
before the job can be acknowledged: `step` is called before any dispatch, and an error blocks dispatch.

The latest due time in a gap is found by bisection over minutes with `Cron.next`, about 25 calls for ten years.

## Limits and refusals

| Limit | Value | Whence |
|---|---|---|
| Handlers at once | `concurrency` ≤ 65535, default 10 | ours |
| Parked jobs | `max_parked`, default 64 | ours |
| Cron entries | 1024 | ours: each `next` after a firing looks at all |
| Name of a cron entry | 256 bytes | the store's key |
| `utc_offset_s` | less than a day | ours |
| Sleep of `run` | `max_wait_ns`, 5 s | how late a jump of the wall clock is seen |

`concurrency`, `max_parked`, `partition_max_running` or `max_running` of 0 is `error.InvalidOptions`; two handlers of
one type `error.DuplicateHandler`; an expression that never comes due `error.InvalidCron`.

## Anchoring

No outside truth: the behaviour is this module's own design over `jobqueue`. The tests check invariants against a model,
and expected values written by hand.

**Anchor grade:** class C · oracle n/a

## Verification

`scripts/modtest jobworker`. The card's `**Audit:**` line is the current review and mutation score.

- `engine_test.zig`: every rule of the engine with clocks moved by hand and the driver played by the test: outcomes,
  time limit to the nanosecond, caps, parking, cancel in each state, the phases of the shutdown, a store that fails
  between success and acknowledgement or at the charge, compaction, each single failed allocation.
- `schedule_test.zig`: missed runs, overlap, offsets, clocks set back, a crash at each write of a firing; bisection
  against a walk (in `schedule.zig`).
- `model_test.zig`: seeded random runs with a floor for each hard place reached. No job twice at once, no cap exceeded,
  no job told as ended starts again, none lost, exactly one job for each due time.
- `worker_test.zig`: real tasks, over memory and over files: time limit, cancel, deaf handler and `deinit`, `run`
  canceled, an enqueue from a canceled handler, compaction beside handlers, an `Io` with few tasks or none.

No test bounds measured time from above.

## What is deliberately not done

- **Never: catching panics.** Zig has no recovery, and memory after a panic is not to be trusted.
- **Never: a signal handler, a global worker, threads of its own.** The library is a guest in the process.
- **Never: freeing the place of a handler that ignored its time limit** (Asynq starts the next job beside the old one).
  `concurrency` would no longer bound the handlers.
- **Middleware**: a function around the handler does it. **A page or a command line**: an application's.

## Backlog / deferred

- **Named time zones** for cron entries: needs a rule for the hour that is missing or doubled at a change, and a zone
  database (`tz`). Until then `utc_offset_s`.
- **Leases across processes**, with a heartbeat: waits for `jobqueue`.
- **The last error in the dead letter**: waits for `jobqueue`'s record (its Backlog).
- **A rate limit for a type** in `Handler`, so that jobs wait in the queue instead of being snoozed.
- **`@every`** (a fixed interval) for cron entries: due times would count from the last run, not from the calendar.
- **A survey** against Sidekiq, Asynq, River and apalis (`SURVEY-PLAYBOOK.md`), the mutation run and the measured rate of
  jobs per second.
