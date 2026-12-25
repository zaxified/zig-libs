# jobworker

The worker runtime over the durable queue [`jobqueue`](../jobqueue): it takes jobs, calls the handler of their type
on tasks of the caller's `std.Io`, writes the results, fires cron entries, compacts the store and shuts down in order.
What a user of Sidekiq or Asynq calls "the server", in the process of the application and without Redis.

- **Model after:** Asynq v0.26 (server, scheduler, recoverer); Sidekiq and River for what users expect.
- **Platform:** `posix` (through `jobqueue`), and an `Io` that gives concurrent tasks (`std.Io.Threaded` does).
- **Role:** server. **Concurrency:** `threadsafe` (`Worker`); `Engine` is for one thread at a time.
- **Deps:** `jobqueue`, `kv`, `tz`.

## Usage

```zig
const Mailer = struct {
    fn send(m: *Mailer, job: *jobworker.Job) !void {
        // Any blocking call on `job.io` is where a cancel arrives.
        try m.deliver(job.io, job.payload, .{ .idempotency_key = job.id });
    }
};

var worker: jobworker.Worker = try .init(gpa, io, &queue, .{
    .handlers = &.{.of("send_email", &mailer, Mailer.send)},
    .concurrency = 20,
    .cron = &.{
        .{ .name = "report", .expr = "0 3 * * *", .job_type = "report", .zone = .{ .named = tz.find("Europe/Prague").? } },
        .{ .name = "poll", .expr = "@every 90s", .job_type = "poll" },
    },
});
defer worker.deinit();
const report = try worker.run(); // on this task, until worker.stop() from another
```

`example/main.zig` is a complete program: retries, a time limit, a missed nightly run, a shutdown in the middle of a job.

## What a handler has to know

**At-least-once.** A job is done when its handler has succeeded *and* the result is in the store. A crash between the
two, a time limit and a shutdown run the handler again. So:

- make the effect idempotent: write with `job.id` as the key, or check whether it is done already;
- let `error.Canceled` through. It arrives in a blocking call of `job.io`; a handler that computes for long asks
  `job.isCanceled()` now and then. A handler that does neither keeps its place among the `concurrency` until it
  returns: a task cannot be ended from outside;
- within one process a job never runs twice at the same time, with one exception: a handler left behind by a shutdown
  (`Report.stuck`) may still run when the next worker takes its job;
- a **panic is not caught**: it ends the process, all handlers with it. Each job that was running then counts one
  failed attempt at the next start, so one that always crashes the process ends in the dead letters (`count_crashes`).

| The handler returns | The job |
|---|---|
| nothing | is done and gone |
| any error | has failed: again after the queue's backoff, or a dead letter after `max_attempts`; its name (`Timeout` after the time limit) is stored, `DeadLetter.last_error`, in a record that a `jobqueue` from before 2026-12-25 cannot read: from the first failed job on it refuses the store |
| `error.SkipRetry` | is a dead letter at once |
| `job.snooze(ns)` | comes again after that time, no attempt counted |
| an error, after `Worker.cancel(id)` | is gone (a success still counts as done) |
| an error, after the cancel of a shutdown | is ready again, no attempt counted |

`job.arena` is freed after the return. `job.payload` and the other strings are copies that live as long.

## What runs when

- **How many:** `concurrency` in all, `Handler.max_running` of one type, `partition_max_running` /
  `partition_limits` in one partition. With a partition cap of 1 the jobs of a partition run strictly one after another.
- **How often:** `Handler.rate`, e.g. `.{ .starts = 10, .period_ns = std.time.ns_per_s, .burst = 5 }`: ten starts a
  second, evenly spaced, five at once after a quiet time. A job over the limit stays in the queue: not leased, no
  attempt used, and the worker sleeps until the next one may start. **One exception to the order of a partition:** while
  a type waits for its rate (or, being rate limited, sits at its `max_running`), a later job of another type in the
  same partition runs before it. Counted in memory, so a restart starts with a full burst; `count_crashes` and retries
  are starts like any other. Not for `fallback`.
- **In which order:** the queue's (strict priority, then oldest), or `.order = .{ .weighted = ... }` over partitions.
- **How long:** `Handler.timeout_ns`, else `Options.timeout_ns` (30 min). After it the handler is canceled and the
  attempt has failed; what the handler returns still counts, a success too.
- **A type nobody handles:** `fallback`, else `unknown` (`.retry` like any failure, `.dead`, or `.snooze` for a store
  that newer builds fill too).
- **Not now:** `setPaused`, `setPartitionPaused`.

## The schedule

A `CronEntry` enqueues one job for each due time, also when the process dies between the two writes. The last due
time is kept in the queue's store under the entry's `name`.

**When to register:** put the entries in `Options.cron`, or call `addCron` before `run`. With `addCron` after `run`, the
job of a firing that a crash interrupted can run and be acknowledged before the entry is there, and is then enqueued
once more.

- **Missed** while no worker ran: `.one` job for the latest (default), `.none` (unless it is less than a minute old),
  `.all` (the newest `max_catch_up`, oldest first). `payload_fn` is given the due time, not the time of the call.
- **Overlap:** `.allow`, or `.skip` while the previous job of the entry is not finished (also across a crash between
  the two writes).
- **A run that cannot be made** (`payload_fn` returns an error, or its payload is longer than the queue's
  `max_payload`) is passed over like a run that was made: one `cron` event with `.failed` for each such due time, no job,
  and everything else goes on. A static `payload` over the limit is refused by `addCron`. Only a failure of the store
  (or no memory) is `trouble`, which holds everything back and is tried again.
- **Expression:** five fields or an alias (`jobqueue.Cron`), or `@every <duration>`: `90s`, `15m`, `1h30m` (units h, m,
  s, whole numbers, in that order, at least 1 s). With `.seconds = true` the expression has six fields, seconds first
  (`*/10 * * * * *`), as robfig/cron's `cron.Seconds`; the rules for a change of the clocks still go by the hour and
  minute fields, and a skipped time runs once at the jump however many of its seconds match. An `@every` entry is due one period after it was first registered and
  then on that grid: a restart neither shifts nor repeats a run. It has no time zone, and the time its job takes is not
  added to the period (`.overlap = .skip` leaves out a run while the last one lives).
- **Time zone:** `.utc` (default), `.{ .offset = 3600 }` (fixed, no daylight saving) or
  `.{ .named = tz.find("Europe/Prague").? }`; see below.
- **The wall clock steps back:** nothing fires twice; the entry waits until its last due time has passed again. If the
  last due time is more than 24 h ahead, the clock was wrong before: the entry starts anew from the time shown. This is
  noticed after a restart too. The old last due time is remembered: once the clock is past it again, the due times up to
  it are not run a second time. (Only one such time is remembered, the latest: after a clock that was far ahead, a
  second wrong step backwards can repeat runs.)
- An entry with a changed `expr` or `zone` (another zone name, another offset) starts anew. A newer zone database is
  not a change: the entry goes on from its last due time under the new rules, so where the rules moved the current day,
  one run can come again or be left out.

## Changes of the clocks

A named zone skips and repeats wall-clock times. Which of two rules an entry gets is told by its text: it **repeats** when
its hour or minute field begins with `*` (`* * * * *`, `*/15 9 * * *`, `0 */2 * * *`, `@hourly`), otherwise it **names
times of day** (`30 2 * * *`, `0,30 1 * * MON`, `@daily`, also `0 0-23 * * *`).

| Over a change | names times of day | repeats |
|---|---|---|
| A skipped time (spring) | runs once, at the instant the clocks jump (02:30 in Prague runs at 03:00 CEST); several skipped times are one run | not run: the real hours go on, `*/15` every 15 minutes |
| A repeated time (autumn) | runs at the first pass only | runs in both passes: every real hour, every real quarter |
| A day that does not exist (Apia, 2011-12-30) | that day's run happens at the jump; the next one as usual, here 2 h 30 min later | nothing for it |

So a daily job runs every calendar day once, never twice and never not at all; an hourly one runs once in every real
hour (with a shift of half an hour, as on Lord Howe, a `0 * * * *` run has a neighbour 1 h 30 min or 30 min away: its
minute is a wall-clock minute). The due time of a skipped run, as `payload_fn` and `Fired` show it, is the instant of
the jump.

What others do, from their documentation:

| | skipped time | repeated time |
|---|---|---|
| this module | times of day: at the jump; repeating: not run | times of day: once; repeating: twice |
| Vixie cron, cronie (`cron(8)`) | jobs at a specific time, or less than hourly, run at once after a jump under 3 h; more frequent ones by the new time | those are not run again |
| robfig/cron v3 | "jobs scheduled during daylight-savings leap-ahead transitions will not be run" | not stated |
| Quartz 2.5 `CronTrigger` (FAQ) | not run | once; an every-15-minutes trigger is silent for the repeated hour (its best-practices page warns of duplicates) |
| systemd `OnCalendar=` | not stated in `systemd.time(7)`; reported as not run | not stated |

Vixie cron's limit of 3 h (a larger jump is a corrected clock) is not copied: a change of the zone is in the zone's
rules, and a corrected system clock is the case "the wall clock steps back" above.

**Size.** The module reads only the `*const tz.Zone` it is given and links no zone table of its own. `tz.find` refers to
the whole table (about 213 KB in ReleaseSmall); a program that needs a few zones builds with
`-Dtz-zones=Europe/Prague,America/New_York` (the option of module `tz`), and only those are in it.

## Shutdown

`stop()` (from another task, a handler or a hook): nothing new is taken, the running handlers may go on for `grace_ns`
(8 s), are then canceled and get `cancel_grace_ns` (2 s) more. Then their jobs are given back, uncounted, and `run`
returns a `Report`. Canceling the task of `run` is the same without the first grace.

`deinit` **waits for a handler that ignored its cancel**, as long as it runs. A program that must not wait exits
without it: the jobs were given back.

The queue may be closed once `run` has returned, before `deinit`. If handlers are still running (`Report.stuck`), their
`enqueue`, `cancel`, `addCron`, `removeCron` and `lockQueue` get `error.Stopped` from then on. Calls made by other tasks
of your own have to be over before the queue is closed.

The module installs no signal handler. `stop` takes a lock, so call it from a task that reads the signal
(`signalfd`), not in the handler of the signal.

## Watching it

`Options.hooks` gets every `Event`: started, finished (outcome, error, duration), cron, compacted, trouble. Hooks run on
the task of `run`, without a lock, and may call the `Worker`. `stats()` has the counters.

After a failed write the store refuses to go on. `run` then cancels the handlers and returns `error.StoreFailed`; close the
queue, open it, run a new `Worker`. `Worker.report.unsettled` jobs run again.

Everything about the queue goes through the worker while it lives: `enqueue`, `cancel`, and `lockQueue`/`unlockQueue` for
the rest (`status`, `deadLetterList`, `requeueDead`). To `ack` or `dequeue` there by hand is misuse.

## A loop of your own

`Engine` is the whole logic without tasks, locks and clocks of its own: `next()` says what to do (`start` this handler,
`cancel` that one, `compact`, `wait` so long), `complete()` takes a result. `Worker` is one driver of it; the tests are
another.

## Not provided

- Catching a panic, ending a handler by force, handlers in other processes.
- Several processes on one store: `jobqueue`'s leases live in memory.
- `CRON_TZ=` inside the text (the zone is a field); one rate over several types.
- A web page, a command line, middleware (wrap the function), a rate per customer or other key (`ratelimit` in the handler and `job.snooze`).

## Verification

`scripts/modtest jobworker`. A model test plays random jobs, failures, cancels, clock jumps, shutdowns and crashes at
any write against `Engine` with clocks moved by hand; more in [SPEC.md](SPEC.md).

Provenance: original work of the zig-libs authors (MIT). Asynq v0.26.0 (MIT) was read as a design reference: its
defaults, the retry and shutdown rules, the recoverer; nothing was ported. Of Sidekiq (LGPL-3.0 or commercial) and
River (MPL-2.0) only the public documentation was read. No `NOTICE` entry is required (root [`NOTICE`](../../NOTICE) §0).
