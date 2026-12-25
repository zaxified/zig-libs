# jobqueue

Durable **background-job queue** over the pure-Zig [`kv`](../kv) log:
`enqueue` → `dequeue` (lease) → `ack` / `nack`, with retry+backoff, a
dead-letter queue, per-partition FIFO ordering under a priority override, and
scheduled visibility (`delay_ns` / `run_at`).

- No production pure-Zig background-job queue exists.
- **Model after:** Faktory / Sidekiq (lease + retry + DLQ) over a Bitcask-style
  log; the injected-`Clock` pattern from the `resilience` / `jwt` siblings.
- **Platform:** `posix` — the OS-default wall/monotonic clocks come from the
  sibling `clock` module (`clock_gettime`; both injectable; everything else is
  pure logic + `kv`).
- **Role:** both. **Concurrency:** `single_owner` — one owner drives the queue
  and the caller-driven maintenance sweep; the in-memory index is not locked.
- **Deps:** `kv` (its `Storage` seam is passed straight through, so production
  uses `kv.FsStorage` and tests use `kv.SimStorage`) and `clock` (the default
  clocks).

Provenance: original work of the zig-libs authors (MIT), greenfield over `kv`
— no third-party source consulted line-level or copied. The
**partition-FIFO dispatch shape** is original design work. Behavioral
references (design only): Faktory (AGPL or commercial) and Sidekiq
(LGPL-3.0 or commercial) — lease/reserve, retry-with-backoff, dead-letter.
Both are dual-licensed, so the open-source term is the one named; either way
a design reference carries no condition. The clock-injection and
exponential-jitter-backoff shapes follow the `resilience` sibling.

## Why an in-memory index over `kv`

`kv` is a point store — `put` / `get` / `delete` by key, plus a key listing
(`Db.keys(prefix)`) but no record scan (private keydir). A queue must *enumerate* ready work, so jobqueue
keeps its own index (a `jobs` map, the ready pair described below, a `leased`
table, a `dlq` set) and uses `kv` purely as the durable record of truth,
rebuilt on `open`.

**Enumeration without scan — the durable id counter.** Each job is keyed
`j/<id>` from a durable monotonic counter at `m/next_id`. `enqueue` writes the
job record (fsync'd by `kv`) **then** bumps the counter (also fsync'd): a
returned `enqueue` is fully durable, and a crash between the two writes leaves
an orphan record the counter never references. Recovery is a bounded replay —
for `id in 1..next_id`, `kv.get(j/<id>)`: a `null` (acked ⇒ `kv.delete`d) is
skipped, a present record is decoded and re-indexed.

## Dispatch: a schedule heap feeding per-partition heaps

A ready job is not necessarily *visible*: a `delay_ns` / `run_at` job, or one
serving a `nack` backoff, is in the ready set but scheduled for later. A single
heap keyed by `(priority, id)` cannot express that — its top may be exactly
that invisible job, and popping past it to find a visible one destroys the
ordering. So the ready set is two structures:

- **`pending`** — one min-heap on `(run_at_ns, id)`: every ready job whose
  schedule has not been observed to arrive. Every job enters here, fresh,
  recovered or requeued after a `nack`.
- **`parts[partition]`** — the jobs visible *now*, one max-heap on
  `(priority desc, id asc)` for each job type the partition has; the
  partition's best job is the best of those tops.

`dequeue` drains the due prefix of `pending` into these heaps, then takes the
best top. With `.partition` set that is one look at each job type of the
partition; without, one at each (partition, job type) pair that has visible
jobs — either way plus O(log n) for the pop. The number of waiting jobs does
not add to it. Visibility is still
decided on every call rather than cached, so a wall clock that steps backwards
(NTP) simply demotes the affected job back to `pending`. A heap, a partition
and a job type are dropped once they empty, so churning through unbounded distinct partitions does
not accumulate them.

**Ordering is strict priority, ties FIFO by enqueue id — including across
partitions**, so an unfiltered `dequeue` returns the globally best job and a
steady stream of `.critical` work **will** starve `.low` work indefinitely.
That is deliberate: it is what a priority override means. If you need
isolation, pin a worker to a partition — `dequeue(.{ .partition = … })` is
unaffected by any other partition's priorities or load.

## Two clocks (both injected)

- **wall** (`i64` ns, Unix epoch) drives the *schedule*: `run_at` (absolute),
  `delay_ns` (relative), and the `nack` backoff visibility.
- **monotonic** (`u64` ns) drives *lease expiry*: a leased job is invisible
  until acked or its visibility timeout lapses.

## API

```zig
const jobqueue = @import("jobqueue");
const kv = @import("kv");

var fs = kv.FsStorage.init(io, dir);
var q = try jobqueue.Queue.open(gpa, fs.storage(), "jobs.kv", .{});
defer q.close();

const id = try q.enqueue("send_email", payload, .{
    .partition = "tenant-42",   // FIFO within a partition
    .priority = .high,          // .low/.normal/.high/.critical; ties are FIFO
    .delay_ns = 0,              // or .run_at = absolute wall ns
    .max_attempts = 5,
});

// A worker loop:
if (try q.dequeue(.{ .visibility_timeout_ns = 30 * std.time.ns_per_s })) |lease| {
    if (doWork(lease.payload)) try q.ack(lease)     // durable delete, never returns
    else try q.nack(lease, .{});                    // requeue w/ exp backoff, or DLQ
}

// Reclaim leases from crashed workers — caller-driven, no background thread
// (like kv's caller-driven compact):
_ = try q.reapExpiredLeases();

// Inspect the dead-letter queue, retry or discard a dead job:
const dead = try q.deadLetterList(gpa);
defer jobqueue.Queue.freeDeadLetterList(gpa, dead);
_ = try q.requeueDead(dead[0].id, .{});   // attempts reset, visible now (or .run_at)
_ = try q.cancel(dead[1].id);             // durable delete; also for ready/scheduled jobs

// A long job keeps its lease with a heartbeat:
try q.extendLease(lease, 30 * std.time.ns_per_s);

// Best job of every partition except some (e.g. ones your own code is
// backing off from); nothing of those is leased:
_ = try q.dequeue(.{ .visibility_timeout_ns = 30 * std.time.ns_per_s, .exclude = &.{ "tenant-7", "tenant-9" } });

// Or except some job types (a rate limit, a busy resource): their jobs stay
// where they are, and a later job of the same partition may go first:
_ = try q.dequeue(.{ .visibility_timeout_ns = 30 * std.time.ns_per_s, .exclude_types = &.{"report"} });
_ = q.hasReady("report"); // is one of them waiting?

// Why it failed, kept with the job (512 bytes) and shown in the dead letter:
try q.nack(lease, .{ .last_error = "connection refused" });

// Took a job it cannot run yet (a busy resource, a shutdown)? Hand it back
// without counting an attempt; never dead-letters. With no delay it keeps its
// place in its partition (with a delay, newer jobs may go first meanwhile).
try q.release(lease, .{ .delay_ns = 0 });  // or a delay, persisted like a nack backoff

// Weighted dispatch across partitions (smooth weighted round-robin; priority
// then orders jobs inside the chosen partition only):
_ = try q.dequeue(.{ .visibility_timeout_ns = 30 * std.time.ns_per_s, .weights = &.{
    .{ .partition = "paid", .weight = 3 }, .{ .partition = "free", .weight = 1 },
} });

// A repeating job: compute the next fire time from a cron expression and
// enqueue it (UTC, five fields, Vixie syntax); do this again after each run:
const cron = try jobqueue.Cron.parse("*/15 8-18 * * MON-FRI");
_ = try q.enqueue("report", payload, .{ .run_at = cron.next(now_ns).? });

// At most one live job per key (until acked or cancelled, or for `unique_ttl_ns`), durable:
_ = q.enqueue("welcome_email", payload, .{ .unique_key = "welcome:42" }) catch |e| switch (e) {
    error.DuplicateJob => {}, // already queued
    else => return e,
};
const where = q.status(id); // ?Status: .ready / .scheduled / .leased / .dead, null = gone

// A failure that no retry can mend: dead letter now, whatever attempts are left.
try q.nack(lease, .{ .dead_letter = true });

// Count the attempt BEFORE the work, so that a job which crashes the process
// is not handed out for ever as attempt 1 (one more durable write a job):
try q.chargeAttempt(lease);

// Nothing to do: how long may a worker sleep?
const wake_at = q.nextRunAt(); // ?i64, wall ns of the next scheduled job
```

**Partition order and excluded types.** A partition is served oldest first
(under priority). `exclude_types` is the one exception: while a type is
excluded, a later job of another type in the same partition is served before
the excluded one.

**A job that has an error text cannot be read by an older build.** A `nack`
with `last_error` writes a version-4 record; a build without this field
refuses to `open` a store that holds one (`error.CorruptRecord`). Passing no
text keeps the old formats.

`Options` carries the injectable `wall_clock` / `mono_clock`, the store's own
options (`store`, a `kv.Options`), the `max_payload` cap (default 1 MiB — reference large blobs out of band, e.g. via `blobstore`),
and the exponential-backoff policy (`backoff_base_ns` / `factor` / `max`, with
optional full jitter from an injected `random`).

## Delivery semantics (honesty note)

**At-least-once.** A lease is an *in-memory, single-process* reservation
(`kv` has no cross-process lock); a crash re-exposes every un-acked job as
ready on the next `open`, with its attempt count unchanged unless
`chargeAttempt` was called. A stale lease (its timeout lapsed and the job was
reaped/re-leased, or it was released) cannot `ack`/`nack`/`release` — it gets
`error.StaleLease`. Make your
consumer **idempotent**.

## The store

`q.db` is the `kv.Db` underneath. The keys under `j/` and `m/` are the queue's;
every other key is yours, and `open` ignores it. `compact` / `merge` on it are
yours to call.

## Not provided

Exactly-once delivery, rate-limited dispatch (compose `ratelimit`) and a
cron scheduler (`Cron` only computes times) are refused (SPEC *What is
deliberately not done*). The worker runtime (handlers, concurrency, cron, graceful
shutdown, maintenance) is the sibling module [`jobworker`](../jobworker).
Cross-process leases are open work (SPEC *Roadmap*); dispatch is strict priority unless `DequeueOptions.weights` is set.
