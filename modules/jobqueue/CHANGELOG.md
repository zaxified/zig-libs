# jobqueue — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **BREAKING:** `NackOptions.last_error` stores what went wrong with the job (512 bytes, cut at a character) and `DeadLetter.last_error` shows it. A job with a text is a new record version 4: **no way back once a job has failed under this version with a text** — an older build refuses to `open` the whole store (`error.CorruptRecord`). Records of versions 1 to 3 are read as before, and a `nack` without a text writes them.
- **2026-12-25** — ADDITIVE: `DequeueOptions.exclude_types` passes job types over as `exclude` passes partitions (their jobs are not leased; a later job of the same partition may then go first), and `Queue.hasReady(type)`. The ready jobs are now kept per partition and type, so a dequeue costs one step for each such group, not for each partition; the order of leases is unchanged.
- **2026-12-25** — ADDITIVE: what a worker runtime needs. `Queue.chargeAttempt(lease)` counts an attempt durably before the work starts, so a job that crashes the process reaches its dead letter instead of coming back for ever as attempt 1; `NackOptions.dead_letter` (dead letter now); `Queue.nextRunAt()` (when the next scheduled job becomes visible); `Options.store` (a `kv.Options` for the store underneath). Defaults change nothing: same writes, same records.
- **2026-12-23** — **SECURITY:** partition names and unique keys were hashed by std's unseeded Wyhash. A client whose value reaches `EnqueueOptions.partition` or `.unique_key` could send values chosen to share one probe chain and make every further enqueue linear, the queue quadratic; both tables now use `keyedhash`.
- **2026-12-23** — **BEHAVIOURAL:** `open` refuses (`CorruptRecord`) a store whose id counter is behind a live job; it skipped such jobs and later overwrote them. **Fix:** a payload over 4 GiB (with `max_payload` raised) is `PayloadTooLarge` instead of a panic or a truncated record; a counter at its maximum refuses the enqueue instead of overflowing.
- **2026-12-22** — **BEHAVIOURAL:** `open` refuses (`CorruptRecord`) an id counter of the wrong length and a stored job type, partition or unique key over `max_field_len`, and recovers from the job keys present instead of walking `1..counter`; `enqueue` takes `max_attempts` 0 as 1 and `open` a `backoff_factor` below 1 or non-finite as 1.0 (both were asserts). Fix: `deadLetterList` no longer leaks on allocation failure; `Cron.next` / `matches` no longer overflow at the ends of `i64`.
- **2026-12-15** — **Fixed (three defects found by the whole-module mutation run):** `Cron.next` gave up after 9 years and returned null for an expression that does fire later (`0 0 29 2 */2` after 2032-03-01 fires 2048-02-29); the horizon is now 400 years, the Gregorian cycle of 146097 days, a whole number of weeks. `Cron.next` for a time before 1970 started at 1970-01-01 00:01 and so `Cron.matches(0)` was false for `* * * * *`; the first candidate is now the epoch minute itself, 00:00. `computeBackoff` with `backoff_base_ns = 0` returned the cap from attempt 1025 on (0 × inf = NaN counted as overflow); a zero base is now a zero delay at every attempt. Behaviour change only in these edge cases.
- **2026-11-21** — New: `Cron` (`Cron.parse`, `next`, `matches`; `CronParseError`) — five-field Vixie cron expressions (UTC, minute resolution) whose `next` feeds `EnqueueOptions.run_at`. Additive.
- **2026-11-21** — New: `DequeueOptions.weights` (+ `PartitionWeight`) — smooth weighted round-robin across partitions (Asynq/Sidekiq weighted queues); empty (the default) = the strict-priority dequeue unchanged. Additive.
- **2026-11-21** — New: `EnqueueOptions.unique_ttl_ns` — a unique key lapses that many wall ns after the enqueue (Asynq `Unique(ttl)`); 0 = held until ack/cancel as before. A TTL'd job is stored as a version-3 record, so a store with TTL'd jobs is not readable by older builds (jobs without a TTL stay v1/v2). Additive otherwise.
- **2026-11-19** — New: `DequeueOptions.exclude` — partitions a `dequeue` passes over (nothing of theirs is leased or changed; a filtered partition that is excluded gives null). Default empty = the plain dequeue. Additive.
- **2026-11-19** — New: `Queue.release(lease, .{ .delay_ns })` (+ `ReleaseOptions`) hands a lease back without counting an attempt — the job keeps its attempts and its place in the partition FIFO, never dead-letters and keeps its unique key; a delay is persisted like a `nack` backoff, no delay writes nothing. A released, reaped, acked or forged lease is `error.StaleLease`, as for `ack`/`nack`. Additive; existing calls unchanged.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private OS reads behind `WallClock.system` and `MonoClock.monotonic` (duplicate-code pass) now call `clock.realtimeNs()` / `clock.monotonicNs()`; the clock types are unchanged. New dependency: `clock`.
- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the `strRepeat` helper (the Zig 0.17 stand-in for `**`) builds its string with one `@splat` + `@bitCast` instead of a comptime loop, which Sema evaluated in O(n²) (http's test binary: 323 s → 13 s). Same bytes, faster compile.

- **2026-10-04** — **mvp → core.** `cancel(id)` (ready, scheduled or dead job:
  durable delete; a leased one is `error.JobLeased`, in the new `CancelError`),
  `requeueDead(id, .{ .run_at, .reset_attempts })`, `extendLease(lease, timeout)`
  (heartbeat), unique jobs (`EnqueueOptions.unique_key` → `error.DuplicateJob`
  in the new `UniqueError`, `findUnique`), `status(id)` (`Status`). A job with a
  unique key is stored as a version-2 record; every other job is still version 1,
  so a store that uses no unique keys stays readable by older builds. Seeded
  corrupt-record sweep over `decodeJob` and a model sweep over every operation
  with crashes; mutation 23 mutants, 0 surviving. **Fixed:** `open` freed a job
  twice when an allocation failed after the job had been indexed during recovery;
  every slot is now reserved first. **Behaviour change:** `decodeJob` refuses a
  record with `max_attempts` 0, `attempts > max_attempts`, or a ready job at its
  limit (none of which this module writes; the first would underflow in
  `requeueDead`). `Error` is unchanged.
- **2026-08-14** — Provenance record completed: Faktory and Sidekiq were already
  named as behavioural design references, without their licences, which
  `/NOTICE` §0 requires the record to carry. Both are dual-licensed (Faktory
  AGPL or commercial, Sidekiq LGPL-3.0 or commercial); the open-source term is
  the one recorded. Nothing is owed either way — a design reference imposes no
  condition. Documentation only.

- **2026-07-18** — Security audit: one finding fixed (part of the collection-wide audit;
  the root changelog records no further detail than this). Modeled on Faktory / Sidekiq
  (design reference, not a test anchor).
- **2026-07-09** — New module: Durable background-job queue over `kv` — lease/retry/DLQ,
  per-partition FIFO under priority, scheduled visibility.
