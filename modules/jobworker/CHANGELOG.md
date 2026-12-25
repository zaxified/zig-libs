# jobworker — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — ADDITIVE (before the first release): `CronEntry.seconds`, a cron expression of six fields with the
  seconds first. Five-field expressions are read as before.
- **2026-12-25** — ADDITIVE (before the first release): `Handler.rate` (`Rate`: starts per period with a burst), the
  queue's jobs of a type over its rate are left in it. Every failed attempt now stores the error's name with the job
  (`DeadLetter.last_error`), which makes its record one that an older build of `jobqueue` cannot read.
- **2026-12-25** — ADDITIVE (before the first release): cron entries in named time zones, `CronEntry.zone` (`.utc`,
  `.offset`, `.named` with a `tz.Zone`), with a rule for skipped and repeated times; `@every <duration>` on a grid from
  the first registration. `utc_offset_s` is now `zone = .{ .offset = … }`, new `error.InvalidZone`, the stored cron state
  has another layout (version 2). New dependency `tz`.
- **2026-12-25** — Fix (before the first release, review): a last due time stored far ahead is noticed at the first step
  and after `addCron`; an entry whose job cannot be made no longer stops the worker (`Fired.what.failed`, once per due
  time) and `addCron` refuses a static payload over the queue's limit (`error.PayloadTooLarge`); a clock set back over a
  day and put right no longer runs a due time twice; `Overlap.skip` holds across a crash between the two writes; once
  `run` has returned with stuck handlers, calls that would use the queue get `error.Stopped`, and `Worker.lockQueue` now
  returns `error{Stopped}!*Queue`.
- **2026-12-25** — New module: the worker runtime over `jobqueue`. Handlers by job type on `std.Io` tasks, caps for
  the worker, a type and a partition, strict or weighted order, time limit and cancel of one job, cron entries with a
  rule for missed and overlapping runs, compaction of the store, graceful shutdown; `Engine` is the same logic for a
  caller with a loop of its own. Checked by a model test with random failures and crashes.
