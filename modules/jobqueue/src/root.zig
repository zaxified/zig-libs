// SPDX-License-Identifier: MIT
//! jobqueue — durable background-job queue over the pure-Zig `kv` log:
//! enqueue / lease / ack / nack with retry+backoff, dead-letter queue, and
//! per-partition FIFO ordering under a priority override.
//!
//! ## Why an in-memory index over `kv`
//!
//! `kv` is a Bitcask-style point store: `put` / `get` / `delete` by key plus
//! a key listing (`Db.keys`) — no record scan, no ordered iteration.
//! A queue needs to *enumerate* ready work and pick the best candidate, so
//! jobqueue keeps its own in-memory index (a `jobs` map, the `pending`/`parts`
//! ready pair described at "the two ordered structures behind dispatch"
//! below, a `leased` table, a `dlq` set) and treats `kv` purely as the durable
//! record of truth. The index is rebuilt from `kv` on `open`.
//!
//! Dispatch order is **strict priority, ties FIFO by enqueue id, across
//! partitions as well as within one** — so high-priority work can starve
//! low-priority work indefinitely, by design. See `dequeue`.
//!
//! **Enumeration without scan — the durable id counter.** Every job is keyed
//! `j/<id>` where `<id>` comes from a durable, monotonically increasing
//! counter stored at `m/next_id`. `enqueue` writes the job record (fsync'd by
//! `kv`) and *then* bumps the counter (also fsync'd): a returned `enqueue`
//! is fully durable, and a crash between the two writes leaves an orphan
//! record that is simply never referenced (the counter still points before
//! it). Recovery is a bounded linear replay: for `id in 1..next_id`,
//! `kv.get(j/<id>)` — a `null` (acked ⇒ `kv.delete`d) is skipped, a present
//! record is decoded and re-indexed.
//!
//! ## Two clocks (both injected for deterministic tests)
//!
//! - **wall** (`WallClock`, `i64` ns since the Unix epoch) drives the
//!   *schedule*: a job's `run_at` (absolute) or `delay_ns` (relative) — when
//!   it first becomes visible — and the retry-backoff visibility after a
//!   `nack`.
//! - **monotonic** (`MonoClock`, `u64` ns) drives *lease expiry*: a dequeued
//!   job is invisible until either acked or its visibility timeout lapses.
//!   The OS defaults come from the repo's `clock` module
//!   (`realtimeNs`/`monotonicNs`); both are injectable.
//!
//! ## Delivery model (honesty note)
//!
//! This is **at-least-once**. A lease is an *in-memory*, single-process
//! reservation (there is no cross-process lock in `kv`); a crash re-exposes
//! every un-acked job as ready on the next `open`. Make your consumer
//! idempotent. See `SPEC.md` "What is deliberately not done" for the
//! full set of non-goals.

const std = @import("std");
const keyedhash = @import("keyedhash");
const clock_lib = @import("clock");
const Allocator = std.mem.Allocator;
const kv = @import("kv");

/// Cron expressions for repeating schedules (`Cron.parse`, `Cron.next`); see
/// `cron.zig`.
pub const Cron = @import("cron.zig").Cron;
pub const CronParseError = @import("cron.zig").ParseError;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Durable background-job queue over `kv` — lease/retry/dead-letter queue, per-partition FIFO under priority.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "posix",
    // The OS-default wall/monotonic clocks use posix `clock_gettime`; both
    // are injectable, everything else is pure logic + the `kv` store.
    .targets = .{.linux64},
    .platform = .posix,
    .role = .both,
    // One owner drives the queue and the caller-driven maintenance sweep
    // (`reapExpiredLeases`); the in-memory index is not internally locked.
    .concurrency = .single_owner,
    .model_after = "Faktory / Sidekiq (lease + retry + DLQ) over a Bitcask log; injected-Clock pattern from resilience/jwt",
    .deps = .{ "kv", "clock", "keyedhash" },
};

// ── clocks ───────────────────────────────────────────────────────────────────

/// Wall-clock time source (Unix-epoch nanoseconds), injected so the schedule
/// (`run_at` / `delay_ns` / backoff visibility) is deterministic under test.
pub const WallClock = struct {
    ctx: ?*anyopaque = null,
    nowFn: *const fn (?*anyopaque) i64,

    /// The OS wall clock (`CLOCK_REALTIME`, via the `clock` module) — the
    /// production default.
    pub const system: WallClock = .{ .nowFn = systemNowNs };

    pub fn now(c: WallClock) i64 {
        return c.nowFn(c.ctx);
    }
};

fn systemNowNs(_: ?*anyopaque) i64 {
    return clock_lib.realtimeNs();
}

/// Monotonic time source (nanoseconds, arbitrary origin), injected so lease
/// expiry is deterministic under test. Must be non-decreasing.
pub const MonoClock = struct {
    ctx: ?*anyopaque = null,
    nowFn: *const fn (?*anyopaque) u64,

    /// The OS monotonic clock (`CLOCK_MONOTONIC` via posix `clock_gettime`) —
    /// the production default.
    pub const monotonic: MonoClock = .{ .nowFn = monotonicNowNs };

    pub fn now(c: MonoClock) u64 {
        return c.nowFn(c.ctx);
    }
};

fn monotonicNowNs(_: ?*anyopaque) u64 {
    return clock_lib.monotonicNs();
}

// ── public value types ───────────────────────────────────────────────────────

/// Distinct durable job identifier (the monotonic counter value). Opaque —
/// use `@backingInt` only for logging.
pub const JobId = enum(u64) { _ };

/// Dispatch priority. Higher enum value = dispatched first; ties break FIFO
/// (oldest `JobId`). A real field — no id-arithmetic tricks.
pub const Priority = enum(u8) { low = 0, normal = 1, high = 2, critical = 3 };

/// Errors jobqueue adds on top of `kv`'s storage/allocation errors.
pub const Error = error{
    /// `payload` exceeds `Options.max_payload` — stash the blob elsewhere
    /// (e.g. the `blobstore` module) and enqueue a reference instead.
    PayloadTooLarge,
    /// `job_type` or `partition` exceeds `max_field_len`.
    FieldTooLarge,
    /// The lease no longer owns the job: its visibility timeout lapsed and it
    /// was reaped/re-leased, or it was already acked. The job (if still
    /// present) belongs to whoever holds the current lease — do nothing.
    StaleLease,
    /// A stored job record failed to decode (should never happen on a store
    /// this module wrote; `kv` already CRC-guards every record).
    CorruptRecord,
};

/// `enqueue` with a `unique_key` already held by a live job (see
/// `EnqueueOptions.unique_key`). Kept out of `Error` so that set is unchanged.
pub const UniqueError = error{DuplicateJob};

/// `cancel` on a job that a worker holds right now: let the lease run out,
/// or `ack`/`nack` it. Kept out of `Error` so that set is unchanged.
pub const CancelError = error{JobLeased};

/// Where a live job is (`Queue.status`).
pub const Status = enum {
    /// Visible now (its schedule has arrived), waiting for a worker.
    ready,
    /// Waiting for its `run_at` / `delay_ns` / `nack` backoff.
    scheduled,
    /// Held by a worker's lease.
    leased,
    /// In the dead-letter queue.
    dead,
};

/// A reservation handed out by `dequeue`. Borrowed fields (`job_type`,
/// `payload`, `partition`) point into the queue's own memory and stay valid
/// until you `ack`/`nack` this lease **or** its visibility timeout lapses —
/// after which `reapExpiredLeases` may recycle the job. Copy them out if you
/// need them longer.
pub const Lease = struct {
    id: JobId,
    /// Delivery number: 1 on the first dispatch, incremented by each `nack`
    /// and each reaped lease (a `release` does not count).
    attempt: u32,
    job_type: []const u8,
    payload: []const u8,
    partition: []const u8,

    // Lease generation — guards against a stale lease acking a job that has
    // since been reaped and re-leased to someone else.
    epoch: u32,
};

/// A dead-lettered job, copied out for the caller (see `deadLetterList`).
pub const DeadLetter = struct {
    id: JobId,
    job_type: []const u8,
    payload: []const u8,
    partition: []const u8,
    attempts: u32,
    /// What the last failure said (`NackOptions.last_error`), "" when it said
    /// nothing. At most `max_error_len` bytes.
    last_error: []const u8 = "",
};

pub const EnqueueOptions = struct {
    /// FIFO grouping key; "" = the default partition. Jobs within one
    /// partition dispatch oldest-first (under the priority override).
    partition: []const u8 = "",
    priority: Priority = .normal,
    /// Relative visibility delay from now (wall clock). Ignored if `run_at`
    /// is set.
    delay_ns: u64 = 0,
    /// Absolute earliest visibility (wall-clock ns since epoch). Overrides
    /// `delay_ns` when non-null.
    run_at: ?i64 = null,
    /// Total delivery attempts before dead-lettering. Must be ≥ 1.
    max_attempts: u32 = 5,
    /// Non-empty = de-duplicate: while a job enqueued with this key is live
    /// (ready, scheduled, leased or dead-lettered — until it is acked or
    /// cancelled), another `enqueue` with the same key returns
    /// `error.DuplicateJob` and writes nothing. Durable (stored in the job
    /// record), at most `max_field_len` bytes.
    unique_key: []const u8 = "",
    /// 0 = the key is held until ack/cancel. Otherwise the key is released
    /// this many ns of wall time after the enqueue even though the job is
    /// still live (Asynq `Unique(ttl)`): after that another `enqueue` with the
    /// same key is accepted, `findUnique` no longer finds the old job, and
    /// acking or cancelling the old job leaves the new holder's key alone.
    /// Durable (stored in the job record). Ignored without a `unique_key`.
    unique_ttl_ns: u64 = 0,
};

/// `Queue.requeueDead` options.
pub const RequeueOptions = struct {
    /// Earliest visibility (wall ns); null = now.
    run_at: ?i64 = null,
    /// Start the attempt count over (the job gets its full `max_attempts`
    /// again). False keeps the count, so one more failure dead-letters it.
    reset_attempts: bool = true,
};

pub const DequeueOptions = struct {
    /// null = any partition; non-null = only this partition (the ex-taskqueue
    /// `nextFor(partition)` FIFO fold).
    partition: ?[]const u8 = null,
    /// How long (monotonic ns) the lease holds the job invisible before
    /// `reapExpiredLeases` may return it to the ready set.
    visibility_timeout_ns: u64,
    /// Partitions to pass over: the best job of every OTHER partition is
    /// returned, and nothing of an excluded one is leased or changed. Empty
    /// (the default) = no exclusion, exactly the plain dequeue. A `partition`
    /// filter that is itself excluded gives null. Borrowed for this call
    /// only. Cost: a linear scan of this list per partition considered, so
    /// O(partitions × excluded) on top of the dequeue; meant for a handful
    /// of keys (e.g. those waiting out a caller-side backoff).
    exclude: []const []const u8 = &.{},
    /// Job types to pass over: their jobs stay where they are (not leased, not
    /// changed), and the best job of another type is returned, also from the
    /// same partition. So a job may be served before an older one of its
    /// partition whose type is excluded. Empty (the default) = no exclusion.
    /// Borrowed for this call only. Cost: one hash lookup for each name here,
    /// then one look at each (partition, job type) group that has visible
    /// jobs; how many jobs wait in a group does not matter.
    exclude_types: []const []const u8 = &.{},
    /// Weighted dispatch across partitions (Asynq weighted queues, Sidekiq
    /// weighted queues): when non-empty and no `partition` filter is set, the
    /// partition to serve is chosen by these weights instead of by global
    /// priority, in proportion over a run of calls: smooth weighted
    /// round-robin (the nginx algorithm), deterministic, so a partition of
    /// weight 3 is served three times for every one of a weight-1 partition
    /// while both have visible work, and no one starves. A partition not
    /// listed has weight 1; a listed weight 0 passes the partition over like
    /// `exclude`. Inside the chosen partition the order is the usual one
    /// (priority, then FIFO). The credits live in memory with the partition's
    /// heap and restart when the partition runs dry. Borrowed for the call.
    weights: []const PartitionWeight = &.{},
};

/// One entry of `DequeueOptions.weights`.
pub const PartitionWeight = struct {
    partition: []const u8,
    weight: u32,
};

pub const NackOptions = struct {
    /// Explicit requeue backoff (wall ns). null = the exponential policy
    /// (`Options.backoff_*`, optionally jittered by `Options.random`).
    backoff_ns: ?u64 = null,
    /// Dead-letter the job now, whatever attempts it has left (Asynq's
    /// `SkipRetry`): for a failure that another try cannot mend. The attempt
    /// is counted as for any `nack`, so `DeadLetter.attempts` says how many
    /// there really were.
    dead_letter: bool = false,
    /// What went wrong, kept with the job and shown in `DeadLetter`. Cut to
    /// `max_error_len` bytes at a UTF-8 character boundary. Each `nack`
    /// replaces it (empty clears it); a reaped lease and `release` leave it.
    /// A job that carries a text is stored as a version-4 record, which builds
    /// before this field cannot read.
    last_error: []const u8 = "",
};

/// `Queue.release` options.
pub const ReleaseOptions = struct {
    /// Wall-clock delay (ns) before the job is visible again. 0 = at once,
    /// with its schedule unchanged (nothing is written to storage, unless
    /// `Queue.chargeAttempt` was called for the lease).
    delay_ns: u64 = 0,
};

pub const Options = struct {
    wall_clock: WallClock = .system,
    mono_clock: MonoClock = .monotonic,
    /// App-level cap on `payload` size; above `maxInt(u32)` it has no further
    /// effect (the record's length field). `kv` itself has no meaningful cap
    /// (a value is one whole record) — keep jobs small and reference large
    /// blobs out of band.
    max_payload: usize = 1 << 20, // 1 MiB
    /// Exponential retry backoff after a `nack` (no explicit `backoff_ns`):
    /// `base × factor^(attempt-1)`, capped at `max`. Shape mirrors
    /// resilience's `Retry`.
    backoff_base_ns: u64 = std.time.ns_per_s,
    backoff_factor: f64 = 2.0,
    backoff_max_ns: u64 = 300 * std.time.ns_per_s,
    /// Optional entropy for **full jitter** on the backoff (uniform in
    /// `[0, computed]`). null = deterministic (no jitter) — Debug and
    /// ReleaseFast agree.
    random: ?std.Random = null,
    /// Options of the underlying store, passed to `kv.Db.open` as they are.
    /// None of them has to stay the same between two opens: the files say
    /// themselves how they are laid out. Two of them change what this module
    /// promises: with a `sync` other than `.always` a returned `enqueue` or
    /// `ack` may be lost in a crash, and a `read_only` store refuses every
    /// mutation (`error.AccessDenied`). A smaller `max_file_size` gives
    /// `kv.Db.merge` sealed files to work on, beside the writers.
    store: kv.Options = .{},
};

/// Largest `job_type` / `partition` accepted.
pub const max_field_len: usize = 4096;
/// The longest stored `NackOptions.last_error`, in bytes.
pub const max_error_len: usize = 512;

/// `text` cut to `max_error_len` bytes, not in the middle of a UTF-8 character.
fn cutError(text: []const u8) []const u8 {
    if (text.len <= max_error_len) return text;
    var n: usize = max_error_len;
    while (n > max_error_len - 3 and text[n] & 0xC0 == 0x80) n -= 1;
    return text[0..n];
}

// ── on-`kv` record format ────────────────────────────────────────────────────
//
// Version 1 (written for every job without a `unique_key`, so a store that
// uses no unique keys stays readable by older builds):
//
//   [0]      version  u8 (= 1)
//   [1]      state    u8 (0 = ready, 1 = dead)
//   [2]      priority u8
//   [3..7)   attempts     u32 LE
//   [7..11)  max_attempts u32 LE
//   [11..19) run_at_ns    i64 LE
//   [19..23) job_type_len  u32 LE
//   [23..27) partition_len u32 LE
//   [27..31) payload_len   u32 LE
//   [31..]   job_type ++ partition ++ payload
//
// Version 2 (a job with a `unique_key`): the same 31 bytes with version = 2,
// then
//
//   [31..35) unique_len    u32 LE
//   [35..]   job_type ++ partition ++ payload ++ unique_key
//
// Version 3 (a job with a `unique_key` and a `unique_ttl_ns`): version 2 plus
//
//   [31..35) unique_len    u32 LE
//   [35..43) unique_until_ns i64 LE (wall ns; > 0)
//   [43..]   job_type ++ partition ++ payload ++ unique_key
//
// Version 4 (a job that carries the text of its last error): the same 31 bytes
// with version = 4, then
//
//   [31..35) unique_len      u32 LE (may be 0)
//   [35..43) unique_until_ns i64 LE (0 = none; only with a unique key)
//   [43..45) error_len       u16 LE (1..max_error_len)
//   [45..]   job_type ++ partition ++ payload ++ unique_key ++ error

const rec_version: u8 = 1;
const rec_version_unique: u8 = 2;
const rec_version_unique_ttl: u8 = 3;
const rec_version_error: u8 = 4;
const rec_fixed = 31;
const rec_fixed_v2 = 35;
const rec_fixed_v3 = 43;
const rec_fixed_v4 = 45;

const JobState = enum(u8) { ready = 0, dead = 1 };

const Job = struct {
    id: u64,
    job_type: []u8,
    payload: []u8,
    partition: []u8,
    priority: Priority,
    state: JobState,
    attempts: u32,
    max_attempts: u32,
    run_at_ns: i64,
    /// In-memory lease generation (durable state does not need it).
    lease_epoch: u32,
    /// "" = none. Owned; the `unique` index borrows it as its key.
    unique_key: []u8 = &.{},
    /// Wall ns at which the key lapses; 0 = held until the job is removed.
    unique_until_ns: i64 = 0,
    /// The stored record is ahead of `attempts` and `state`: it already says
    /// that the attempt in progress failed (`Queue.chargeAttempt`).
    charged: bool = false,
    /// "" = none. Owned.
    last_error: []u8 = &.{},
};

const meta_key = "m/next_id";

fn jobKey(buf: *[24]u8, id: u64) []const u8 {
    return std.mem.print(buf, "j/{d}", .{id}) catch unreachable;
}

fn addNs(wall: i64, ns: u64) i64 {
    const clamped: i64 = @intCast(@min(ns, @as(u64, std.math.maxInt(i64))));
    return wall +| clamped;
}

// ── the two ordered structures behind dispatch ───────────────────────────────
//
// A job in the ready state is in exactly one of them:
//
//   `pending` — a single min-heap keyed by (`run_at_ns`, id): every ready job
//     whose schedule has not been observed to arrive yet. `delay_ns`/`run_at`
//     jobs and `nack` backoffs live here. Freshly enqueued jobs land here too
//     (with `run_at_ns` already in the past for the common no-delay case) so
//     that `enqueue` needs to reserve capacity in exactly one structure.
//
//   `parts[partition]` — the jobs that are visible *now*: one group for each
//     job type that has some, a max-heap keyed by (priority desc, id asc). The
//     partition's best job is the best of its group tops, so the order is that
//     of one heap per partition; a type can be passed over without touching
//     its jobs.
//
// `dequeue` first drains every due entry out of `pending` into its partition
// heap, then picks a winner among the group tops. That is the whole
// reason two structures are needed: a single heap ordered by priority would
// surface a job whose `run_at_ns` has not arrived, and popping past it to look
// for a visible one destroys the ordering.

/// Ready-but-not-yet-visible: ordered by schedule, ties by enqueue order.
const PendingEntry = struct { run_at_ns: i64, id: u64 };

fn pendingBefore(a: PendingEntry, b: PendingEntry) bool {
    if (a.run_at_ns != b.run_at_ns) return a.run_at_ns < b.run_at_ns;
    return a.id < b.id;
}

/// Visible now: highest priority first, ties by oldest id (FIFO). The id
/// tiebreak is what makes dispatch deterministic — never rely on heap layout.
const ReadyEntry = struct { priority: u8, id: u64 };

fn readyBefore(a: ReadyEntry, b: ReadyEntry) bool {
    if (a.priority != b.priority) return a.priority > b.priority;
    return a.id < b.id;
}

/// Minimal binary heap over an unmanaged array — `before(a, b)` = "a sits
/// closer to the root". Push is split into a fallible `ensureUnusedCapacity`
/// and an infallible `pushAssumeCapacity` so callers can reserve *before* the
/// durable write and keep the post-persist index commit unable to fail.
fn Heap(comptime T: type, comptime before: fn (T, T) bool) type {
    return struct {
        items: std.ArrayListUnmanaged(T) = .empty,

        const Self = @This();

        fn deinit(h: *Self, gpa: Allocator) void {
            h.items.deinit(gpa);
        }

        fn len(h: Self) usize {
            return h.items.items.len;
        }

        fn peek(h: Self) ?T {
            return if (h.items.items.len == 0) null else h.items.items[0];
        }

        fn ensureUnusedCapacity(h: *Self, gpa: Allocator, n: usize) Allocator.Error!void {
            return h.items.ensureUnusedCapacity(gpa, n);
        }

        fn pushAssumeCapacity(h: *Self, v: T) void {
            h.items.appendAssumeCapacity(v);
            var i = h.items.items.len - 1;
            while (i > 0) {
                const parent = (i - 1) / 2;
                if (!before(h.items.items[i], h.items.items[parent])) break;
                std.mem.swap(T, &h.items.items[i], &h.items.items[parent]);
                i = parent;
            }
        }

        fn pop(h: *Self) ?T {
            if (h.items.items.len == 0) return null;
            const top = h.items.items[0];
            const last = h.items.pop().?;
            if (h.items.items.len == 0) return top;
            h.items.items[0] = last;
            var i: usize = 0;
            while (true) {
                const l = 2 * i + 1;
                const r = l + 1;
                var best = i;
                if (l < h.items.items.len and before(h.items.items[l], h.items.items[best])) best = l;
                if (r < h.items.items.len and before(h.items.items[r], h.items.items[best])) best = r;
                if (best == i) break;
                std.mem.swap(T, &h.items.items[i], &h.items.items[best]);
                i = best;
            }
            return top;
        }
    };
}

const PendingHeap = Heap(PendingEntry, pendingBefore);
const PartitionHeap = Heap(ReadyEntry, readyBefore);

/// A job type that has visible jobs; freed with its last group.
const Type = struct {
    /// Owned; the `types` map borrows it as its key.
    name: []u8,
    /// Groups of this type, over all partitions.
    groups: usize = 0,
    /// Equal to `Queue.mark` = excluded by the running `dequeue`.
    mark: u64 = 0,
};

/// The visible jobs of one type in one partition. Never empty.
const Group = struct { type: *Type, heap: PartitionHeap = .{} };

/// The visible jobs of one partition. Never without a group.
const Part = struct {
    groups: std.ArrayListUnmanaged(Group) = .empty,
    /// Smooth-weighted-round-robin credit (only the weighted `dequeue` touches
    /// it; in memory, gone with the partition's last job).
    credit: i64 = 0,
};

// ── Queue ────────────────────────────────────────────────────────────────────

pub const Queue = struct {
    gpa: Allocator,
    db: kv.Db,
    opts: Options,
    wall: WallClock,
    mono: MonoClock,

    /// The single source of live in-memory job state (owns every `*Job`).
    jobs: std.AutoHashMapUnmanaged(u64, *Job),
    /// Ready jobs whose schedule has not been observed to arrive: min-heap on
    /// (`run_at_ns`, id). Drained into `parts` by `dequeue`.
    pending: PendingHeap,
    /// Ready and visible now: per partition, a max-heap on (priority, id) for
    /// each job type.
    /// Keys are owned dupes; an entry is dropped once its heap empties, so a
    /// workload with unbounded distinct partitions does not accumulate them.
    parts: keyedhash.StringMap(Part),
    /// The job types that have a group in some partition.
    types: keyedhash.StringMap(*Type) = .empty,
    /// Counts the `dequeue` calls that excluded types.
    mark: u64 = 0,
    /// Ready-set size = `pending` + every group. Kept incrementally so
    /// `readyCount` stays O(1) (it used to be one hash map's `count`).
    ready_n: usize,
    /// Leased ids → monotonic expiry deadline.
    leased: std.AutoHashMapUnmanaged(u64, u64),
    /// Dead-lettered ids (state == dead).
    dlq: std.AutoHashMapUnmanaged(u64, void),
    /// `unique_key` → id of the live job holding it (keys borrowed from the
    /// job).
    unique: keyedhash.StringMap(u64) = .empty,

    /// Next id to hand out; mirrors the durable `m/next_id` counter.
    next_id: u64,

    /// Open (or create) the queue at `path` on the given `kv` `Storage`,
    /// replaying the log to rebuild the whole in-memory index.
    pub fn open(gpa: Allocator, store: kv.Storage, path: []const u8, options: Options) !Queue {
        var self = Queue{
            .gpa = gpa,
            .db = try kv.Db.open(gpa, store, path, options.store),
            .opts = options,
            .wall = options.wall_clock,
            .mono = options.mono_clock,
            .jobs = .empty,
            .pending = .{},
            .parts = .empty,
            .ready_n = 0,
            .leased = .empty,
            .dlq = .empty,
            .next_id = 1,
        };
        // A factor below 1, infinite or NaN means no growth: a shrinking or
        // non-finite one would reach the float-to-integer conversion.
        const factor = options.backoff_factor;
        if (!(factor >= 1.0 and std.math.isFinite(factor))) self.opts.backoff_factor = 1.0;
        errdefer self.db.close();
        errdefer self.freeIndex();
        try self.recover();
        return self;
    }

    /// Close the underlying store and free all in-memory state.
    pub fn close(self: *Queue) void {
        self.freeIndex();
        self.db.close();
        self.* = undefined;
    }

    // ── enqueue ───────────────────────────────────────────────────────────────

    /// Append a new job and return its durable id. Durable when this returns:
    /// the job record and the bumped counter are both fsync'd.
    pub fn enqueue(self: *Queue, job_type: []const u8, payload: []const u8, opts: EnqueueOptions) !JobId {
        // The record stores the length in a `u32`, whatever `max_payload` says.
        if (payload.len > @min(self.opts.max_payload, std.math.maxInt(u32))) return Error.PayloadTooLarge;
        if (job_type.len > max_field_len or opts.partition.len > max_field_len or opts.unique_key.len > max_field_len)
            return Error.FieldTooLarge;
        const id = self.next_id;
        // Only a damaged counter gets here: there is no id to store after it.
        if (id == std.math.maxInt(u64)) return Error.CorruptRecord;
        const wall = self.wall.now();
        if (opts.unique_key.len != 0 and self.keyHeld(opts.unique_key, wall)) return UniqueError.DuplicateJob;
        const run_at = opts.run_at orelse addNs(wall, opts.delay_ns);

        const job = try self.gpa.create(Job);
        errdefer self.gpa.destroy(job);
        job.* = .{
            .id = id,
            .job_type = try self.gpa.dupe(u8, job_type),
            .payload = undefined,
            .partition = undefined,
            .priority = opts.priority,
            .state = .ready,
            .attempts = 0,
            // 0 would persist a record that `open` refuses as corrupt.
            .max_attempts = @max(1, opts.max_attempts),
            .run_at_ns = run_at,
            .lease_epoch = 0,
        };
        errdefer self.gpa.free(job.job_type);
        job.payload = try self.gpa.dupe(u8, payload);
        errdefer self.gpa.free(job.payload);
        job.partition = try self.gpa.dupe(u8, opts.partition);
        errdefer self.gpa.free(job.partition);
        job.unique_key = try self.gpa.dupe(u8, opts.unique_key);
        errdefer self.gpa.free(job.unique_key);
        if (opts.unique_key.len != 0 and opts.unique_ttl_ns != 0) job.unique_until_ns = addNs(wall, opts.unique_ttl_ns);

        try self.jobs.ensureUnusedCapacity(self.gpa, 1);
        if (job.unique_key.len != 0) try self.unique.ensureUnusedCapacity(self.gpa, 1);
        // Every new job enters through `pending` regardless of its schedule —
        // one structure to reserve, and `dequeue` migrates the due ones.
        try self.pending.ensureUnusedCapacity(self.gpa, 1);

        // Durable order: job record first, then the counter. A crash between
        // them orphans the record (never referenced) — a returned enqueue is
        // always fully durable.
        try self.persistJob(job);
        var nb: [8]u8 = undefined;
        std.mem.writeInt(u64, &nb, id + 1, .little);
        try self.db.put(meta_key, &nb);

        self.jobs.putAssumeCapacity(id, job);
        if (job.unique_key.len != 0) {
            // A lapsed holder is still in the index (`keyHeld` only looked);
            // drop it so the map key points into this job, not the old one.
            _ = self.unique.remove(job.unique_key);
            self.unique.putAssumeCapacity(job.unique_key, id);
        }
        self.pending.pushAssumeCapacity(.{ .run_at_ns = run_at, .id = id });
        self.ready_n += 1;
        self.next_id = id + 1;
        return @fromBackingInt(@intCast(id));
    }

    // ── dequeue / lease ───────────────────────────────────────────────────────

    /// Reserve the best ready job: highest `Priority`, ties oldest-first
    /// (FIFO), respecting `run_at`/`delay` visibility and the optional
    /// partition filter. Returns null when nothing is dispatchable.
    ///
    /// Selection is heap-based (see "the two ordered structures" above): the
    /// due entries of the `pending` schedule heap migrate into their partition
    /// heaps, then the winner is the best of the partition-heap tops — O(1)
    /// lookup with `opts.partition` set, O(partitions) without, plus O(log n)
    /// for the pop, instead of the O(ready) scan v1 used.
    ///
    /// **Ordering is strict priority, ties FIFO by id — including across
    /// partitions.** A partition is a FIFO grouping key and a dispatch filter,
    /// not a fair-share class: an unfiltered `dequeue` still returns the
    /// globally best job, so a steady stream of `.critical` work *will* starve
    /// `.low` work indefinitely. That is deliberate (it is what a priority
    /// override means, and it is v1's behaviour unchanged); a caller that needs
    /// fairness dequeues with an explicit `.partition` per worker, which is
    /// isolated from every other partition's load.
    ///
    /// The wall clock is not required to be monotonic, so a job that migrated
    /// into a partition heap can become invisible again if wall time steps
    /// back. The pop below re-checks `run_at_ns` and demotes such a job back to
    /// `pending`, which keeps the visibility rule exactly the one the v1 scan
    /// enforced: visibility is decided at `dequeue` time, never cached.
    ///
    /// The ordering contract is pinned by tests: "partition FIFO ordering",
    /// "priority ordering: high before an earlier-enqueued low", "FIFO tiebreak
    /// within equal priority", "delay / run_at: a job is invisible until its
    /// schedule", the cross-partition independence pair, and crash recovery.
    pub fn dequeue(self: *Queue, opts: DequeueOptions) !?Lease {
        const wall_now = self.wall.now();
        try self.migrateDue(wall_now);
        self.mark +%= 1;
        for (opts.exclude_types) |name| {
            if (self.types.get(name)) |t| t.mark = self.mark;
        }

        const id = id: while (true) {
            const found = self.bestReady(opts.partition, opts.exclude, opts.weights) orelse return null;
            const job = self.jobs.get(found.id) orelse {
                // Cancelled while visible: its heap entry is a tombstone.
                self.takeTop(found);
                continue;
            };
            if (job.run_at_ns > wall_now) {
                // Wall clock regressed after this job migrated — put it back.
                try self.demote(found, job.run_at_ns);
                continue;
            }
            // Reserve the lease slot before the pop, so that once the job has
            // left the ready set the commit below cannot fail (v1 relied on the
            // same ordering to avoid dropping a job on OOM).
            try self.leased.ensureUnusedCapacity(self.gpa, 1);
            self.takeTop(found);
            self.ready_n -= 1;
            break :id found.id;
        };
        const job = self.jobs.get(id).?;

        self.leased.putAssumeCapacity(id, self.mono.now() +| opts.visibility_timeout_ns);
        job.lease_epoch +%= 1;
        return .{
            .id = @fromBackingInt(@intCast(id)),
            .attempt = job.attempts + 1,
            .job_type = job.job_type,
            .payload = job.payload,
            .partition = job.partition,
            .epoch = job.lease_epoch,
        };
    }

    /// The next wall time (ns) at which a scheduled job (a delay, a `run_at`, a
    /// backoff) becomes visible, or null when none is scheduled: how long a
    /// worker may sleep once `dequeue` has nothing for it.
    ///
    /// Exact for the jobs the last `dequeue` found not yet due; a cancelled
    /// one does not count. After a `dequeue` that returned null the value is
    /// later than the wall time that call read, so sleeping until it is no busy
    /// loop. Jobs already visible are not in it: without a `dequeue` before it
    /// the value may lie in the past, and a visible job that `exclude`,
    /// `weights` or `partition` held back does not show.
    pub fn nextRunAt(self: *Queue) ?i64 {
        while (self.pending.peek()) |top| {
            if (self.jobs.contains(top.id)) return top.run_at_ns;
            _ = self.pending.pop(); // cancelled while scheduled: a tombstone
        }
        return null;
    }

    /// True when a job of this type is visible, as the last `dequeue` left it:
    /// whether a caller that excluded the type has something waiting. May also
    /// be true for one cancelled since. Jobs still scheduled are in
    /// `nextRunAt`.
    pub fn hasReady(self: *const Queue, job_type: []const u8) bool {
        return self.types.contains(job_type);
    }

    // ── ack / nack ────────────────────────────────────────────────────────────

    /// Count the attempt in progress before it runs: the stored record says
    /// from now on what a failure would leave (one attempt more, dead-lettered
    /// if it was the last one), so a job that takes the whole process down
    /// with it is not handed out for ever as attempt 1. Without this call a
    /// lease leaves no trace on disk and a crash costs the job nothing.
    ///
    /// Call it after `dequeue` and before the work. Whatever ends the lease
    /// then writes what really happened: `ack` deletes the job, `nack` and an
    /// expired lease count this attempt once, `release` puts the old count back
    /// (it writes even without a delay). In memory nothing changes: `status` is
    /// `.leased` and `Lease.attempt` stays right. One durable write; a second
    /// call for the same lease does nothing.
    ///
    /// On an error the job is still leased and unchanged: `release` it and do
    /// not start the work. `error.StaleLease` as for `ack`.
    pub fn chargeAttempt(self: *Queue, lease: Lease) !void {
        const id = try self.validate(lease);
        const job = self.jobs.get(id).?;
        if (job.charged) return;
        const attempts, const state = .{ job.attempts, job.state };
        defer {
            job.attempts = attempts;
            job.state = state;
        }
        job.attempts += 1;
        if (job.attempts >= job.max_attempts) job.state = .dead;
        try self.persistJob(job);
        job.charged = true;
    }

    /// Mark the leased job done: a durable `kv.delete`. It never reappears.
    pub fn ack(self: *Queue, lease: Lease) !void {
        const id = try self.validate(lease);
        var kb: [24]u8 = undefined;
        try self.db.delete(jobKey(&kb, id));
        _ = self.leased.remove(id);
        self.removeJob(id);
    }

    /// Fail the leased job: increment its attempt count and requeue with
    /// backoff, or dead-letter it once `max_attempts` is reached (at once with
    /// `opts.dead_letter`).
    pub fn nack(self: *Queue, lease: Lease, opts: NackOptions) !void {
        const id = try self.validate(lease);
        const job = self.jobs.get(id).?;
        const backoff = opts.backoff_ns orelse self.computeBackoff(job.attempts + 1);
        try self.expireLease(id, backoff, opts.dead_letter, cutError(opts.last_error));
    }

    /// Hand the lease back without counting an attempt: the job returns to
    /// the ready set unchanged (same attempt count, priority and id), visible
    /// again after `opts.delay_ns`. With no delay it keeps its place in its
    /// partition's FIFO; with a delay, newer jobs of the partition that are
    /// visible meanwhile are dispatched first (once due, it again sorts by
    /// its old id). Never dead-letters, and its `unique_key` stays held.
    /// For a worker that took a job it cannot run yet (a busy resource, a
    /// shutdown) — beanstalkd `release`, Celery `reject(requeue=True)`, River
    /// `JobSnooze`, SQS `ChangeMessageVisibility` to 0. A failure is `nack`.
    ///
    /// Durable as `nack`'s requeue is: with `delay_ns > 0` the new schedule
    /// is persisted before the index changes (a storage error leaves the job
    /// leased and unchanged); with 0 the stored record already says what a
    /// reopen must see — ready, same attempts — so nothing is written, unless
    /// `chargeAttempt` had counted the attempt: then the old count is. The
    /// lease is consumed: it, `ack`, `nack` and `extendLease` on it are
    /// `error.StaleLease` afterwards, as for any lease no longer current.
    pub fn release(self: *Queue, lease: Lease, opts: ReleaseOptions) !void {
        const id = try self.validate(lease);
        const job = self.jobs.get(id).?;
        // Reserved first, so the commit after the durable write cannot fail.
        try self.reserveReady();
        if (opts.delay_ns != 0 or job.charged) {
            const saved_run_at = job.run_at_ns;
            if (opts.delay_ns != 0) job.run_at_ns = addNs(self.wall.now(), opts.delay_ns);
            self.persistJob(job) catch |e| {
                job.run_at_ns = saved_run_at;
                return e;
            };
        }
        _ = self.leased.remove(id);
        job.charged = false;
        job.lease_epoch +%= 1; // invalidate the released lease
        self.commitReady(job);
    }

    /// Heartbeat: push the lease's visibility deadline to `now +
    /// visibility_timeout_ns` (monotonic), so a long job is not reaped and
    /// re-leased while it still runs. Only the current lease may extend
    /// (`error.StaleLease` otherwise — the job was already reaped, acked or
    /// re-leased). The deadline can also be shortened this way.
    pub fn extendLease(self: *Queue, lease: Lease, visibility_timeout_ns: u64) Error!void {
        const id = try self.validate(lease);
        self.leased.getPtr(id).?.* = self.mono.now() +| visibility_timeout_ns;
    }

    /// Remove a job that is not running: a ready, scheduled or dead-lettered
    /// job is deleted durably (like an `ack`) and releases its `unique_key`.
    /// True = removed, false = no such job (already acked or cancelled).
    /// A leased job is `error.JobLeased` — `ack` it, `nack` it, or let its
    /// lease lapse first. A cancelled ready job leaves a tombstone in the
    /// dispatch heaps that `dequeue` drops when it reaches it.
    pub fn cancel(self: *Queue, id: JobId) !bool {
        const raw = @backingInt(id);
        const job = self.jobs.get(raw) orelse return false;
        if (self.leased.contains(raw)) return CancelError.JobLeased;
        var kb: [24]u8 = undefined;
        try self.db.delete(jobKey(&kb, raw));
        if (job.state == .dead) {
            _ = self.dlq.remove(raw);
        } else {
            self.ready_n -= 1;
        }
        self.removeJob(raw);
        return true;
    }

    /// Put a dead-lettered job back in the ready set (an operator's "retry"):
    /// visible at `opts.run_at` (default now), with its attempt count reset
    /// unless `opts.reset_attempts` is false. Durable before it returns.
    /// False = no dead-lettered job with this id.
    pub fn requeueDead(self: *Queue, id: JobId, opts: RequeueOptions) !bool {
        const raw = @backingInt(id);
        if (!self.dlq.contains(raw)) return false;
        const job = self.jobs.get(raw).?;
        try self.reserveReady();
        const saved = .{ job.state, job.attempts, job.run_at_ns };
        job.state = .ready;
        // Without a reset, one attempt short of the limit: the next failure
        // dead-letters it again.
        if (opts.reset_attempts) job.attempts = 0 else job.attempts = job.max_attempts - 1;
        job.run_at_ns = opts.run_at orelse self.wall.now();
        self.persistJob(job) catch |e| {
            job.state, job.attempts, job.run_at_ns = saved;
            return e;
        };
        _ = self.dlq.remove(raw);
        self.commitReady(job);
        return true;
    }

    /// Where job `id` is now, or null when it is gone (acked, cancelled) or
    /// never existed. `ready` vs `scheduled` is decided against the wall
    /// clock now.
    pub fn status(self: *Queue, id: JobId) ?Status {
        const raw = @backingInt(id);
        const job = self.jobs.get(raw) orelse return null;
        if (job.state == .dead) return .dead;
        if (self.leased.contains(raw)) return .leased;
        return if (job.run_at_ns > self.wall.now()) .scheduled else .ready;
    }

    /// The live job holding `unique_key`, or null.
    pub fn findUnique(self: *const Queue, unique_key: []const u8) ?JobId {
        if (!self.keyHeld(unique_key, self.wall.now())) return null;
        const id = self.unique.get(unique_key) orelse return null;
        return @fromBackingInt(@intCast(id));
    }

    /// Caller-driven visibility-timeout sweep (like `kv`'s caller-driven
    /// `compact` — no module-owned thread): any lease whose monotonic
    /// deadline has passed is treated as an abandoned worker — the job's
    /// attempt count is bumped and it is returned to the ready set
    /// **immediately** (no backoff; a lost lease is not an app-signalled
    /// failure), or dead-lettered if it has exhausted `max_attempts`.
    /// Returns how many leases were reaped.
    pub fn reapExpiredLeases(self: *Queue) !usize {
        const now = self.mono.now();
        var expired: std.ArrayListUnmanaged(u64) = .empty;
        defer expired.deinit(self.gpa);
        var it = self.leased.iterator();
        while (it.next()) |e| {
            if (e.value_ptr.* <= now) try expired.append(self.gpa, e.key_ptr.*);
        }
        for (expired.items) |id| try self.expireLease(id, 0, false, null);
        return expired.items.len;
    }

    // ── dead-letter inspection ────────────────────────────────────────────────

    pub fn deadLetterCount(self: *const Queue) usize {
        return self.dlq.count();
    }

    /// Snapshot every dead-lettered job, copied into `gpa` (free with
    /// `freeDeadLetterList`). Order is unspecified.
    pub fn deadLetterList(self: *Queue, gpa: Allocator) ![]DeadLetter {
        var list = try gpa.alloc(DeadLetter, self.dlq.count());
        var n: usize = 0;
        errdefer {
            for (list[0..n]) |dl| freeDeadLetter(gpa, dl);
            gpa.free(list);
        }
        var it = self.dlq.keyIterator();
        while (it.next()) |id_ptr| {
            const job = self.jobs.get(id_ptr.*).?;
            const job_type = try gpa.dupe(u8, job.job_type);
            errdefer gpa.free(job_type);
            const payload = try gpa.dupe(u8, job.payload);
            errdefer gpa.free(payload);
            const partition = try gpa.dupe(u8, job.partition);
            errdefer gpa.free(partition);
            const last_error = try gpa.dupe(u8, job.last_error);
            list[n] = .{
                .id = @fromBackingInt(@intCast(job.id)),
                .job_type = job_type,
                .payload = payload,
                .partition = partition,
                .attempts = job.attempts,
                .last_error = last_error,
            };
            n += 1;
        }
        return list;
    }

    pub fn freeDeadLetterList(gpa: Allocator, list: []DeadLetter) void {
        for (list) |dl| freeDeadLetter(gpa, dl);
        gpa.free(list);
    }

    // ── observability ─────────────────────────────────────────────────────────

    /// Ready (dispatchable, ignoring not-yet-visible `run_at`) job count.
    pub fn readyCount(self: *const Queue) usize {
        return self.ready_n;
    }
    /// Currently leased (in-flight) job count.
    pub fn leasedCount(self: *const Queue) usize {
        return self.leased.count();
    }
    /// All live jobs (ready + leased + dead-lettered).
    pub fn totalCount(self: *const Queue) usize {
        return self.jobs.count();
    }

    // ── internals ─────────────────────────────────────────────────────────────

    // ── dispatch index (`pending` ⇄ `parts`) ──────────────────────────────────

    /// A group top, plus what is needed to pop it.
    const Found = struct {
        /// The map-owned partition key (freed with the partition).
        key: []const u8,
        part: *Part,
        group: usize,
        id: u64,
    };

    /// The group whose top is the partition's best job among the types this
    /// call serves.
    fn bestGroup(self: *const Queue, part: *const Part) ?struct { index: usize, top: ReadyEntry } {
        var best: ?usize = null;
        var best_top: ReadyEntry = undefined;
        for (part.groups.items, 0..) |g, i| {
            if (g.type.mark == self.mark) continue;
            const top = g.heap.peek().?;
            if (best == null or readyBefore(top, best_top)) {
                best = i;
                best_top = top;
            }
        }
        return .{ .index = best orelse return null, .top = best_top };
    }

    /// Move every `pending` entry whose schedule has arrived into its partition
    /// heap. Capacity for the destination is reserved *before* the source pop,
    /// so an allocation failure leaves the job in `pending` — never dropped —
    /// and the next `dequeue` retries it.
    ///
    /// This boundary is an *optimization* boundary, not the visibility gate:
    /// `dequeue` re-checks `run_at_ns` on the candidate it picks and demotes a
    /// job that is not due, so migrating too eagerly only costs churn and can
    /// never dispatch a job early. Both checks must be wrong together for a job
    /// to escape its schedule, which is what the nanosecond boundary tests pin.
    fn migrateDue(self: *Queue, wall_now: i64) Allocator.Error!void {
        while (self.pending.peek()) |top| {
            if (top.run_at_ns > wall_now) break; // heap is time-ordered: so is the rest
            const job = self.jobs.get(top.id) orelse {
                _ = self.pending.pop(); // cancelled while scheduled: a tombstone
                continue;
            };
            const heap = try self.reserveGroup(job.partition, job.job_type);
            _ = self.pending.pop();
            heap.pushAssumeCapacity(.{ .priority = @backingInt(job.priority), .id = top.id });
        }
    }

    /// The heap of (partition, type) with room for one more entry, created on
    /// demand. Leaves nothing behind on failure; on success the caller pushes.
    fn reserveGroup(self: *Queue, partition: []const u8, job_type: []const u8) Allocator.Error!*PartitionHeap {
        const t = self.types.get(job_type) orelse t: {
            const name = try self.gpa.dupe(u8, job_type);
            errdefer self.gpa.free(name);
            const new = try self.gpa.create(Type);
            errdefer self.gpa.destroy(new);
            new.* = .{ .name = name };
            try self.types.put(self.gpa, name, new);
            break :t new;
        };
        errdefer self.dropUnused(t);
        const part = self.parts.getPtr(partition) orelse part: {
            const key = try self.gpa.dupe(u8, partition);
            errdefer self.gpa.free(key);
            try self.parts.put(self.gpa, key, .{});
            break :part self.parts.getPtr(key).?;
        };
        errdefer if (part.groups.items.len == 0) self.dropPart(partition);
        for (part.groups.items) |*g| if (g.type == t) {
            try g.heap.ensureUnusedCapacity(self.gpa, 1);
            return &g.heap;
        };
        var group: Group = .{ .type = t };
        errdefer group.heap.deinit(self.gpa);
        try group.heap.ensureUnusedCapacity(self.gpa, 1);
        try part.groups.append(self.gpa, group);
        t.groups += 1;
        return &part.groups.items[part.groups.items.len - 1].heap;
    }

    fn dropUnused(self: *Queue, t: *Type) void {
        if (t.groups != 0) return;
        _ = self.types.remove(t.name);
        self.gpa.free(t.name);
        self.gpa.destroy(t);
    }

    fn dropPart(self: *Queue, partition: []const u8) void {
        const kve = self.parts.fetchRemove(partition).?;
        var part = kve.value;
        part.groups.deinit(self.gpa);
        self.gpa.free(kve.key);
    }

    /// Best visible job: the partition's under a filter, else the best over all
    /// partitions (same (priority, id) order as within one).
    fn bestReady(self: *Queue, filter: ?[]const u8, exclude: []const []const u8, weights: []const PartitionWeight) ?Found {
        if (filter) |p| {
            if (excluded(exclude, p)) return null;
            const e = self.parts.getEntry(p) orelse return null;
            const best = self.bestGroup(e.value_ptr) orelse return null;
            return .{ .key = e.key_ptr.*, .part = e.value_ptr, .group = best.index, .id = best.top.id };
        }
        if (weights.len != 0) return self.bestWeighted(exclude, weights);
        var best: ?Found = null;
        var best_entry: ReadyEntry = undefined;
        var it = self.parts.iterator();
        while (it.next()) |e| {
            if (excluded(exclude, e.key_ptr.*)) continue;
            const g = self.bestGroup(e.value_ptr) orelse continue;
            if (best == null or readyBefore(g.top, best_entry)) {
                best_entry = g.top;
                best = .{ .key = e.key_ptr.*, .part = e.value_ptr, .group = g.index, .id = g.top.id };
            }
        }
        return best;
    }

    /// Smooth weighted round-robin over the partitions that have a top: every
    /// candidate gains its weight, the richest is served and pays the total.
    /// Ties go to the older top (`readyBefore`), so equal credits are decided
    /// the way the unweighted dispatch decides them, not by map order.
    fn bestWeighted(self: *Queue, exclude: []const []const u8, weights: []const PartitionWeight) ?Found {
        var best: ?Found = null;
        var best_entry: ReadyEntry = undefined;
        var total: i64 = 0;
        var it = self.parts.iterator();
        while (it.next()) |e| {
            if (excluded(exclude, e.key_ptr.*)) continue;
            const g = self.bestGroup(e.value_ptr) orelse continue;
            var w: i64 = 1;
            for (weights) |pw| {
                if (std.mem.eql(u8, pw.partition, e.key_ptr.*)) {
                    w = pw.weight;
                    break;
                }
            }
            if (w == 0) continue;
            total += w;
            e.value_ptr.credit += w;
            if (best == null or e.value_ptr.credit > best.?.part.credit or
                (e.value_ptr.credit == best.?.part.credit and readyBefore(g.top, best_entry)))
            {
                best_entry = g.top;
                best = .{ .key = e.key_ptr.*, .part = e.value_ptr, .group = g.index, .id = g.top.id };
            }
        }
        if (best) |b| b.part.credit -= total;
        return best;
    }

    fn excluded(exclude: []const []const u8, partition: []const u8) bool {
        for (exclude) |x| {
            if (std.mem.eql(u8, x, partition)) return true;
        }
        return false;
    }

    /// Pop `found`'s top, freeing its group, type and partition once they run
    /// dry. `found.part` is dangling afterwards. Does not touch `ready_n`.
    fn takeTop(self: *Queue, found: Found) void {
        const g = &found.part.groups.items[found.group];
        _ = g.heap.pop();
        if (g.heap.len() != 0) return;
        const t = g.type;
        g.heap.deinit(self.gpa);
        _ = found.part.groups.swapRemove(found.group);
        t.groups -= 1;
        self.dropUnused(t);
        if (found.part.groups.items.len == 0) self.dropPart(found.key);
    }

    /// Return a no-longer-visible top to `pending`. Reserves first, so a
    /// failure leaves the job in its partition heap (still found, still
    /// re-checked) rather than losing it.
    fn demote(self: *Queue, found: Found, run_at_ns: i64) Allocator.Error!void {
        try self.pending.ensureUnusedCapacity(self.gpa, 1);
        const id = found.id;
        self.takeTop(found);
        self.pending.pushAssumeCapacity(.{ .run_at_ns = run_at_ns, .id = id });
    }

    /// Reserve room for one more ready job. Paired with `commitReady`, which
    /// cannot fail — the two bracket the durable write.
    fn reserveReady(self: *Queue) Allocator.Error!void {
        return self.pending.ensureUnusedCapacity(self.gpa, 1);
    }

    fn commitReady(self: *Queue, job: *const Job) void {
        self.pending.pushAssumeCapacity(.{ .run_at_ns = job.run_at_ns, .id = job.id });
        self.ready_n += 1;
    }

    fn validate(self: *Queue, lease: Lease) Error!u64 {
        const id = @backingInt(lease.id);
        const job = self.jobs.get(id) orelse return Error.StaleLease;
        if (job.lease_epoch != lease.epoch) return Error.StaleLease;
        if (!self.leased.contains(id)) return Error.StaleLease;
        return id;
    }

    /// Shared by `nack` and `reapExpiredLeases`: resolve a held lease by
    /// bumping the attempt count and either requeuing (with `backoff_ns`
    /// wall-visibility delay) or dead-lettering. Persists before mutating the
    /// index; a storage error leaves the job leased and unchanged.
    fn expireLease(self: *Queue, id: u64, backoff_ns: u64, dead_letter: bool, text: ?[]const u8) !void {
        const job = self.jobs.get(id).?;
        // Reserve index slots up front so the post-persist commit cannot fail.
        // A requeued job re-enters through `pending` exactly like a fresh one,
        // so its backoff `run_at_ns` gates it and it rejoins its partition heap
        // (at its own priority, behind equal-priority older ids) when due.
        try self.reserveReady();
        try self.dlq.ensureUnusedCapacity(self.gpa, 1);

        const saved_attempts = job.attempts;
        const saved_state = job.state;
        const saved_run_at = job.run_at_ns;
        const saved_error = job.last_error;
        // Null = a reaped lease: what the last failure said stays.
        if (text) |new| job.last_error = try self.gpa.dupe(u8, new);

        job.attempts += 1;
        if (dead_letter or job.attempts >= job.max_attempts) {
            job.state = .dead;
        } else {
            job.run_at_ns = addNs(self.wall.now(), backoff_ns);
        }
        self.persistJob(job) catch |e| {
            job.attempts = saved_attempts;
            job.state = saved_state;
            job.run_at_ns = saved_run_at;
            if (text != null) {
                self.gpa.free(job.last_error);
                job.last_error = saved_error;
            }
            return e;
        };
        if (text != null) self.gpa.free(saved_error);

        _ = self.leased.remove(id);
        job.charged = false;
        job.lease_epoch +%= 1; // invalidate the just-consumed lease
        if (job.state == .dead) {
            self.dlq.putAssumeCapacity(id, {});
        } else {
            self.commitReady(job);
        }
    }

    fn computeBackoff(self: *const Queue, attempt: u32) u64 {
        std.debug.assert(attempt >= 1);
        const base: f64 = @floatFromInt(self.opts.backoff_base_ns);
        const grown = base * std.math.pow(f64, self.opts.backoff_factor, @floatFromInt(attempt - 1));
        const max_f: f64 = @floatFromInt(self.opts.backoff_max_ns);
        // The comparison is false for NaN/inf, so those cap too.
        // A zero base is a zero delay at every attempt (0 * inf would be NaN).
        const capped: u64 = if (self.opts.backoff_base_ns == 0) 0 else if (!(grown < max_f)) self.opts.backoff_max_ns else @intFromFloat(grown);
        if (self.opts.random) |r| return r.uintAtMost(u64, capped); // full jitter
        return capped;
    }

    /// True while a live job holds `key` (a TTL'd key lapses at its wall time).
    fn keyHeld(self: *const Queue, key: []const u8, wall: i64) bool {
        const id = self.unique.get(key) orelse return false;
        const holder = self.jobs.get(id) orelse return true;
        return holder.unique_until_ns == 0 or wall < holder.unique_until_ns;
    }

    fn persistJob(self: *Queue, job: *const Job) !void {
        const buf = try self.encodeJob(job);
        defer self.gpa.free(buf);
        var kb: [24]u8 = undefined;
        try self.db.put(jobKey(&kb, job.id), buf);
    }

    fn encodeJob(self: *Queue, job: *const Job) ![]u8 {
        const v4 = job.last_error.len != 0;
        const v2 = job.unique_key.len != 0;
        const v3 = v2 and job.unique_until_ns != 0;
        const fixed: usize = if (v4) rec_fixed_v4 else if (v3) rec_fixed_v3 else if (v2) rec_fixed_v2 else rec_fixed;
        const total = fixed + job.job_type.len + job.partition.len + job.payload.len + job.unique_key.len + job.last_error.len;
        const buf = try self.gpa.alloc(u8, total);
        errdefer self.gpa.free(buf);
        buf[0] = if (v4) rec_version_error else if (v3) rec_version_unique_ttl else if (v2) rec_version_unique else rec_version;
        buf[1] = @backingInt(job.state);
        buf[2] = @backingInt(job.priority);
        std.mem.writeInt(u32, buf[3..7], job.attempts, .little);
        std.mem.writeInt(u32, buf[7..11], job.max_attempts, .little);
        std.mem.writeInt(i64, buf[11..19], job.run_at_ns, .little);
        std.mem.writeInt(u32, buf[19..23], @intCast(job.job_type.len), .little);
        std.mem.writeInt(u32, buf[23..27], @intCast(job.partition.len), .little);
        std.mem.writeInt(u32, buf[27..31], @intCast(job.payload.len), .little);
        if (v2 or v4) std.mem.writeInt(u32, buf[31..35], @intCast(job.unique_key.len), .little);
        if (v3 or v4) std.mem.writeInt(i64, buf[35..43], job.unique_until_ns, .little);
        if (v4) std.mem.writeInt(u16, buf[43..45], @intCast(job.last_error.len), .little);
        var o: usize = fixed;
        @memcpy(buf[o..][0..job.job_type.len], job.job_type);
        o += job.job_type.len;
        @memcpy(buf[o..][0..job.partition.len], job.partition);
        o += job.partition.len;
        @memcpy(buf[o..][0..job.payload.len], job.payload);
        o += job.payload.len;
        @memcpy(buf[o..][0..job.unique_key.len], job.unique_key);
        o += job.unique_key.len;
        @memcpy(buf[o..][0..job.last_error.len], job.last_error);
        return buf;
    }

    /// Decode a stored record into a freshly allocated, fully owned `*Job`.
    fn decodeJob(self: *Queue, id: u64, buf: []const u8) !*Job {
        if (buf.len < rec_fixed) return Error.CorruptRecord;
        const fixed: usize = switch (buf[0]) {
            rec_version => rec_fixed,
            rec_version_unique => rec_fixed_v2,
            rec_version_unique_ttl => rec_fixed_v3,
            rec_version_error => rec_fixed_v4,
            else => return Error.CorruptRecord,
        };
        const v2 = buf[0] == rec_version_unique or buf[0] == rec_version_unique_ttl;
        const v3 = buf[0] == rec_version_unique_ttl;
        const v4 = buf[0] == rec_version_error;
        if (buf.len < fixed) return Error.CorruptRecord;
        const state_raw = buf[1];
        const pri_raw = buf[2];
        if (state_raw > 1 or pri_raw > 3) return Error.CorruptRecord;
        const jt_len = std.mem.readInt(u32, buf[19..23], .little);
        const part_len = std.mem.readInt(u32, buf[23..27], .little);
        const pay_len = std.mem.readInt(u32, buf[27..31], .little);
        const uq_len: u32 = if (v2 or v4) std.mem.readInt(u32, buf[31..35], .little) else 0;
        const err_len: u16 = if (v4) std.mem.readInt(u16, buf[43..45], .little) else 0;
        // A version-4 record exists only for a non-empty error text.
        if (v4 and (err_len == 0 or err_len > max_error_len)) return Error.CorruptRecord;
        // A version-2 record exists only for a non-empty key.
        if (v2 and uq_len == 0) return Error.CorruptRecord;
        // `enqueue` caps the three names, and a caller copies `Lease.partition`
        // into a buffer of that size.
        if (@max(jt_len, part_len, uq_len) > max_field_len) return Error.CorruptRecord;
        const until: i64 = if (v3 or v4) std.mem.readInt(i64, buf[35..43], .little) else 0;
        if (v3 and until <= 0) return Error.CorruptRecord;
        if (v4 and (until < 0 or (until != 0 and uq_len == 0))) return Error.CorruptRecord;
        // What this module writes: max_attempts ≥ 1 (asserted at enqueue), a
        // ready job below its limit, a dead one at it. Anything else would
        // overflow the attempt arithmetic later, so it is refused here.
        const attempts = std.mem.readInt(u32, buf[3..7], .little);
        const max_attempts = std.mem.readInt(u32, buf[7..11], .little);
        if (max_attempts == 0 or attempts > max_attempts) return Error.CorruptRecord;
        if (state_raw == 0 and attempts == max_attempts) return Error.CorruptRecord;
        if (@as(u64, fixed) + jt_len + part_len + pay_len + uq_len + err_len != buf.len) return Error.CorruptRecord;

        var o: usize = fixed;
        const jt = buf[o..][0..jt_len];
        o += jt_len;
        const part = buf[o..][0..part_len];
        o += part_len;
        const pay = buf[o..][0..pay_len];
        o += pay_len;
        const uq = buf[o..][0..uq_len];
        o += uq_len;
        const text = buf[o..][0..err_len];

        const job = try self.gpa.create(Job);
        errdefer self.gpa.destroy(job);
        job.* = .{
            .id = id,
            .job_type = try self.gpa.dupe(u8, jt),
            .payload = undefined,
            .partition = undefined,
            .priority = @fromBackingInt(@intCast(pri_raw)),
            .state = @fromBackingInt(@intCast(state_raw)),
            .attempts = attempts,
            .max_attempts = max_attempts,
            .run_at_ns = std.mem.readInt(i64, buf[11..19], .little),
            .lease_epoch = 0,
        };
        errdefer self.gpa.free(job.job_type);
        job.payload = try self.gpa.dupe(u8, pay);
        errdefer self.gpa.free(job.payload);
        job.partition = try self.gpa.dupe(u8, part);
        errdefer self.gpa.free(job.partition);
        job.unique_key = try self.gpa.dupe(u8, uq);
        errdefer self.gpa.free(job.unique_key);
        job.last_error = try self.gpa.dupe(u8, text);
        job.unique_until_ns = until;
        return job;
    }

    fn recover(self: *Queue) !void {
        if (try self.db.get(self.gpa, meta_key)) |v| {
            defer self.gpa.free(v);
            // Ignoring it would restart the ids at 1, over live jobs.
            if (v.len != 8) return Error.CorruptRecord;
            self.next_id = std.mem.readInt(u64, v[0..8], .little);
        }
        const wall_now = self.wall.now();
        // The records that exist, in id order: the counter is stored data, and
        // walking `1..next_id` would let a damaged one stall `open` forever.
        var listed = try self.db.keys(self.gpa, "j/");
        defer listed.deinit(self.gpa);
        var ids: std.ArrayListUnmanaged(u64) = .empty;
        defer ids.deinit(self.gpa);
        for (listed.keys) |k| {
            const n = std.fmt.parseInt(u64, k[2..], 10) catch continue;
            var kb: [24]u8 = undefined;
            // Only the spelling `jobKey` writes.
            if (n == 0 or !std.mem.eql(u8, k, jobKey(&kb, n))) continue;
            // The record at the counter is an enqueue that never completed
            // (the next one overwrites it). One past it cannot be: the counter
            // is behind its jobs, and they would be overwritten one by one.
            if (n > self.next_id) return Error.CorruptRecord;
            if (n == self.next_id) continue;
            try ids.append(self.gpa, n);
        }
        std.mem.sort(u64, ids.items, {}, std.sort.asc(u64));
        for (ids.items) |id| {
            var kb: [24]u8 = undefined;
            const val = (try self.db.get(self.gpa, jobKey(&kb, id))) orelse continue;
            defer self.gpa.free(val);
            const job = try self.decodeJob(id, val);
            errdefer self.freeJob(job);
            // Reserve every slot first: once `jobs` owns the job, nothing
            // below may fail (an error after the put would free it twice —
            // here and in `open`'s `freeIndex`).
            // A TTL'd key that has lapsed is not held; it stays off the index.
            var indexed = job.unique_key.len != 0;
            if (indexed and job.unique_until_ns != 0 and wall_now >= job.unique_until_ns) indexed = false;
            if (indexed) {
                // Two live records with one key cannot be written by this
                // module (`enqueue` refuses the second) unless the older one's
                // TTL lapsed (a wall clock that stepped back can leave both
                // unexpired: the newer wins): a store that has them otherwise
                // was not written by it.
                if (self.unique.get(job.unique_key)) |old| {
                    const holder = self.jobs.get(old).?;
                    if (holder.unique_until_ns == 0) return Error.CorruptRecord;
                    _ = self.unique.remove(job.unique_key);
                }
                try self.unique.ensureUnusedCapacity(self.gpa, 1);
            }
            try self.jobs.ensureUnusedCapacity(self.gpa, 1);
            switch (job.state) {
                .ready => try self.reserveReady(),
                .dead => try self.dlq.ensureUnusedCapacity(self.gpa, 1),
            }
            self.jobs.putAssumeCapacity(id, job);
            if (indexed) self.unique.putAssumeCapacity(job.unique_key, id);
            switch (job.state) {
                // A job leased-but-not-acked at crash time was persisted as
                // `ready` (the lease was in-memory only) — it comes back ready.
                .ready => self.commitReady(job),
                .dead => self.dlq.putAssumeCapacity(id, {}),
            }
        }
    }

    fn removeJob(self: *Queue, id: u64) void {
        if (self.jobs.fetchRemove(id)) |kve| {
            // Only the holder releases the key: a lapsed holder's key may
            // belong to a newer job by now.
            if (kve.value.unique_key.len != 0) {
                if (self.unique.get(kve.value.unique_key)) |holder| {
                    if (holder == id) _ = self.unique.remove(kve.value.unique_key);
                }
            }
            self.freeJob(kve.value);
        }
    }

    fn freeJob(self: *Queue, job: *Job) void {
        self.gpa.free(job.job_type);
        self.gpa.free(job.payload);
        self.gpa.free(job.partition);
        self.gpa.free(job.unique_key);
        self.gpa.free(job.last_error);
        self.gpa.destroy(job);
    }

    fn freeIndex(self: *Queue) void {
        var it = self.jobs.valueIterator();
        while (it.next()) |job_ptr| self.freeJob(job_ptr.*);
        self.jobs.deinit(self.gpa);
        self.pending.deinit(self.gpa);
        var pit = self.parts.iterator();
        while (pit.next()) |e| {
            for (e.value_ptr.groups.items) |*g| g.heap.deinit(self.gpa);
            e.value_ptr.groups.deinit(self.gpa);
            self.gpa.free(e.key_ptr.*);
        }
        self.parts.deinit(self.gpa);
        var tit = self.types.valueIterator();
        while (tit.next()) |t| {
            self.gpa.free(t.*.name);
            self.gpa.destroy(t.*);
        }
        self.types.deinit(self.gpa);
        self.leased.deinit(self.gpa);
        self.dlq.deinit(self.gpa);
        self.unique.deinit(self.gpa);
    }
};

fn freeDeadLetter(gpa: Allocator, dl: DeadLetter) void {
    gpa.free(dl.job_type);
    gpa.free(dl.payload);
    gpa.free(dl.partition);
    gpa.free(dl.last_error);
}

// ── tests (deterministic: fake clocks + kv.SimStorage, no real time/disk) ────

const testing = std.testing;

test {
    _ = @import("cron.zig");
}

/// Controllable wall clock (epoch ns).
const FakeWall = struct {
    ns: i64 = 1_000_000_000, // a plausible non-zero epoch
    fn clock(f: *FakeWall) WallClock {
        return .{ .ctx = f, .nowFn = nowFn };
    }
    fn nowFn(ctx: ?*anyopaque) i64 {
        return @as(*FakeWall, @ptrCast(@alignCast(ctx.?))).ns;
    }
    fn advance(f: *FakeWall, ns: u64) void {
        f.ns += @intCast(ns);
    }
    /// Wall time is allowed to go backwards (NTP step) — `MonoClock` is the
    /// non-decreasing one, not this.
    fn retreat(f: *FakeWall, ns: u64) void {
        f.ns -= @intCast(ns);
    }
};

/// Controllable monotonic clock (ns).
const FakeMono = struct {
    ns: u64 = 0,
    fn clock(f: *FakeMono) MonoClock {
        return .{ .ctx = f, .nowFn = nowFn };
    }
    fn nowFn(ctx: ?*anyopaque) u64 {
        return @as(*FakeMono, @ptrCast(@alignCast(ctx.?))).ns;
    }
    fn advance(f: *FakeMono, ns: u64) void {
        f.ns += ns;
    }
};

/// Test harness: a SimStorage + fake clocks + an open Queue, all torn down
/// together. `sim` outlives reopen so crash-recovery can be exercised.
const Harness = struct {
    sim: kv.SimStorage,
    wall: FakeWall = .{},
    mono: FakeMono = .{},

    fn init(h: *Harness) void {
        h.* = .{ .sim = kv.SimStorage.init(testing.allocator) };
    }
    fn deinit(h: *Harness) void {
        h.sim.deinit();
    }
    fn openQueue(h: *Harness) !Queue {
        return Queue.open(testing.allocator, h.sim.storage(), "jq", .{
            .wall_clock = h.wall.clock(),
            .mono_clock = h.mono.clock(),
        });
    }
};

const one_ms: u64 = std.time.ns_per_ms;

test "enqueue -> lease -> ack: never reappears" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    _ = try q.enqueue("email", "hello", .{});
    try testing.expectEqual(@as(usize, 1), q.readyCount());

    const lease = (try q.dequeue(.{ .visibility_timeout_ns = 1000 })).?;
    try testing.expectEqualStrings("email", lease.job_type);
    try testing.expectEqualStrings("hello", lease.payload);
    try testing.expectEqual(@as(u32, 1), lease.attempt);
    try testing.expectEqual(@as(usize, 0), q.readyCount());
    try testing.expectEqual(@as(usize, 1), q.leasedCount());

    try q.ack(lease);
    try testing.expectEqual(@as(usize, 0), q.totalCount());
    // Nothing left to dispatch, and a second ack is a stale no-op error.
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = 1000 })) == null);
    try testing.expectError(Error.StaleLease, q.ack(lease));
}

test "visibility timeout: reap makes the job re-leasable and bumps the attempt" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    _ = try q.enqueue("job", "x", .{});
    const lease1 = (try q.dequeue(.{ .visibility_timeout_ns = 10 * one_ms })).?;
    try testing.expectEqual(@as(u32, 1), lease1.attempt);

    // Not yet expired: nothing to reap, still leased, not dispatchable.
    h.mono.advance(5 * one_ms);
    try testing.expectEqual(@as(usize, 0), try q.reapExpiredLeases());
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);

    // Past the deadline: reaped back to ready, attempt count advanced.
    h.mono.advance(6 * one_ms);
    try testing.expectEqual(@as(usize, 1), try q.reapExpiredLeases());
    try testing.expectEqual(@as(usize, 1), q.readyCount());

    const lease2 = (try q.dequeue(.{ .visibility_timeout_ns = 10 * one_ms })).?;
    try testing.expectEqual(@as(u32, 2), lease2.attempt);
    // The first, now-stale lease can no longer ack the job.
    try testing.expectError(Error.StaleLease, q.ack(lease1));
    try q.ack(lease2);
}

test "dead-letter after max_attempts failures" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    _ = try q.enqueue("flaky", "payload", .{ .max_attempts = 3 });

    // Three deliveries, each nacked with zero backoff so it re-dequeues at once.
    var attempt: u32 = 1;
    while (attempt <= 3) : (attempt += 1) {
        const lease = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqual(attempt, lease.attempt);
        try q.nack(lease, .{ .backoff_ns = 0 });
    }

    try testing.expectEqual(@as(usize, 0), q.readyCount());
    try testing.expectEqual(@as(usize, 1), q.deadLetterCount());
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);

    const dl = try q.deadLetterList(testing.allocator);
    defer Queue.freeDeadLetterList(testing.allocator, dl);
    try testing.expectEqual(@as(usize, 1), dl.len);
    try testing.expectEqualStrings("flaky", dl[0].job_type);
    try testing.expectEqual(@as(u32, 3), dl[0].attempts);
}

test "partition FIFO ordering (the taskqueue-fold oracle)" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    // Two partitions interleaved at enqueue time.
    _ = try q.enqueue("t", "a0", .{ .partition = "a" });
    _ = try q.enqueue("t", "b0", .{ .partition = "b" });
    _ = try q.enqueue("t", "a1", .{ .partition = "a" });
    _ = try q.enqueue("t", "b1", .{ .partition = "b" });
    _ = try q.enqueue("t", "a2", .{ .partition = "a" });

    // nextFor("a") folds partition "a" in strict enqueue (FIFO) order.
    const expect_a = [_][]const u8{ "a0", "a1", "a2" };
    for (expect_a) |want| {
        const lease = (try q.dequeue(.{ .partition = "a", .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqualStrings(want, lease.payload);
        try testing.expectEqualStrings("a", lease.partition);
        try q.ack(lease);
    }
    // Partition "b" untouched and still FIFO.
    const lb = (try q.dequeue(.{ .partition = "b", .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("b0", lb.payload);
}

test "priority ordering: high before an earlier-enqueued low" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    _ = try q.enqueue("t", "low-first", .{ .priority = .low }); // id 1, enqueued earlier
    _ = try q.enqueue("t", "normal", .{ .priority = .normal }); // id 2
    _ = try q.enqueue("t", "high-last", .{ .priority = .high }); // id 3, enqueued later

    // Priority wins over FIFO: high, then normal, then low.
    const l1 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("high-last", l1.payload);
    try q.ack(l1);
    const l2 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("normal", l2.payload);
    try q.ack(l2);
    const l3 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("low-first", l3.payload);
    try q.ack(l3);
}

test "FIFO tiebreak within equal priority" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    _ = try q.enqueue("t", "first", .{});
    _ = try q.enqueue("t", "second", .{});
    const a = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("first", a.payload);
    const b = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("second", b.payload);
}

test "priority ordering inside one partition" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    // Enqueued in an order that contradicts the expected dispatch order.
    _ = try q.enqueue("t", "p-low", .{ .partition = "p", .priority = .low });
    _ = try q.enqueue("t", "p-critical", .{ .partition = "p", .priority = .critical });
    _ = try q.enqueue("t", "p-normal", .{ .partition = "p", .priority = .normal });
    _ = try q.enqueue("t", "p-high", .{ .partition = "p", .priority = .high });

    const want = [_][]const u8{ "p-critical", "p-high", "p-normal", "p-low" };
    for (want) |w| {
        const lease = (try q.dequeue(.{ .partition = "p", .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqualStrings(w, lease.payload);
        try q.ack(lease);
    }
}

test "partition independence: a busy critical partition never reorders another" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    // "hot" is all-critical, "cold" is all-normal, interleaved at enqueue time.
    _ = try q.enqueue("t", "cold0", .{ .partition = "cold" }); // id 1
    _ = try q.enqueue("t", "hot0", .{ .partition = "hot", .priority = .critical }); // id 2
    _ = try q.enqueue("t", "cold1", .{ .partition = "cold" }); // id 3
    _ = try q.enqueue("t", "hot1", .{ .partition = "hot", .priority = .critical }); // id 4
    _ = try q.enqueue("t", "cold2", .{ .partition = "cold" }); // id 5

    // A worker pinned to "cold" folds "cold" in strict FIFO — "hot"'s priority
    // and its heap churn are invisible to it.
    const cold = [_][]const u8{ "cold0", "cold1", "cold2" };
    for (cold) |w| {
        const lease = (try q.dequeue(.{ .partition = "cold", .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqualStrings(w, lease.payload);
        try testing.expectEqualStrings("cold", lease.partition);
        try q.ack(lease);
    }
    try testing.expect((try q.dequeue(.{ .partition = "cold", .visibility_timeout_ns = one_ms })) == null);

    // "hot" was untouched by all of that, and is still FIFO within itself.
    const hot = [_][]const u8{ "hot0", "hot1" };
    for (hot) |w| {
        const lease = (try q.dequeue(.{ .partition = "hot", .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqualStrings(w, lease.payload);
        try q.ack(lease);
    }
}

test "unfiltered dequeue is deterministic FIFO among equal priorities across partitions" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    // Equal priority everywhere, alternating partitions: the only tiebreak left
    // is the enqueue sequence, and it must not depend on heap/hash layout.
    const seq = [_][]const u8{ "0", "1", "2", "3", "4", "5" };
    for (seq, 0..) |s, i| {
        _ = try q.enqueue("t", s, .{ .partition = if (i % 2 == 0) "x" else "y" });
    }
    for (seq) |s| {
        const lease = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqualStrings(s, lease.payload);
        try q.ack(lease);
    }
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);
}

test "a scheduled critical job does not jump ahead of its own schedule" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    // The highest-priority job in the queue is also the one that is not due:
    // the case a single (priority, id) heap gets wrong, because its top is
    // invisible and popping past it destroys the order.
    _ = try q.enqueue("t", "now-low", .{ .priority = .low });
    _ = try q.enqueue("t", "later-critical", .{ .priority = .critical, .delay_ns = 100 * one_ms });
    try testing.expectEqual(@as(usize, 2), q.readyCount());

    const l1 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("now-low", l1.payload);
    try q.ack(l1);
    // Nothing else is due, even though a critical job is sitting there.
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);
    try testing.expectEqual(@as(usize, 1), q.readyCount());

    h.wall.advance(100 * one_ms);
    const l2 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("later-critical", l2.payload);
}

test "the run_at boundary is exact to the nanosecond, from both sides" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    // The visibility gate compares at nanosecond granularity, so this test
    // steps the clock at nanosecond granularity: a millisecond-scale step
    // pins "visible at run_at" but says nothing about "not visible just
    // before it", which is the half that the delay feature is actually for.
    const run_at = h.wall.ns + @as(i64, @intCast(50 * one_ms));
    _ = try q.enqueue("t", "scheduled", .{ .run_at = run_at, .priority = .critical });

    // One nanosecond early: still invisible, still ready-set member.
    h.wall.ns = run_at - 1;
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);
    try testing.expectEqual(@as(usize, 1), q.readyCount());

    // Exactly at run_at: dispatched. `run_at` is inclusive.
    h.wall.ns = run_at;
    const lease = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("scheduled", lease.payload);
}

test "a scheduled job becomes eligible and then wins on priority" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    _ = try q.enqueue("t", "later-critical", .{ .priority = .critical, .delay_ns = 50 * one_ms });
    _ = try q.enqueue("t", "now-high", .{ .priority = .high });
    _ = try q.enqueue("t", "now-normal", .{ .priority = .normal });

    // Before the schedule arrives the visible best is the high job.
    const l1 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("now-high", l1.payload);
    try q.ack(l1);

    // Once it is due it outranks the normal job that was dispatchable all along.
    h.wall.advance(50 * one_ms);
    const l2 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("later-critical", l2.payload);
    try q.ack(l2);
    const l3 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("now-normal", l3.payload);
}

test "a wall-clock step backwards re-hides an already-eligible job" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    _ = try q.enqueue("t", "a", .{});
    _ = try q.enqueue("t", "b", .{});
    // This dequeue makes both eligible and consumes "a"; "b" stays eligible.
    const la = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("a", la.payload);
    try q.ack(la);

    // Eligibility is decided per call, never cached: an NTP step backwards
    // puts "b" behind its schedule again without losing it. One nanosecond is
    // enough — this comparison is exact too, not just the migration one.
    h.wall.retreat(1);
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);
    try testing.expectEqual(@as(usize, 1), q.readyCount());

    h.wall.retreat(10 * one_ms);
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);
    try testing.expectEqual(@as(usize, 1), q.readyCount());

    h.wall.advance(10 * one_ms + 1);
    const lb = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("b", lb.payload);
}

test "delay / run_at: a job is invisible until its schedule (wall clock)" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    _ = try q.enqueue("t", "later", .{ .delay_ns = 100 * one_ms });
    try testing.expectEqual(@as(usize, 1), q.readyCount()); // indexed…
    // …but not yet visible.
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);

    h.wall.advance(100 * one_ms);
    const lease = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("later", lease.payload);
}

test "nack backoff delays redelivery until the wall clock catches up" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();

    _ = try q.enqueue("t", "p", .{ .max_attempts = 5 });
    const lease = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try q.nack(lease, .{ .backoff_ns = 50 * one_ms });

    // Requeued but not visible until the backoff elapses on the wall clock.
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);
    h.wall.advance(50 * one_ms);
    const lease2 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqual(@as(u32, 2), lease2.attempt);
}

test "crash recovery: acked stays gone, leased-not-acked returns ready, no dup/loss" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();

    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "acked", .{ .priority = .low });
        _ = try q.enqueue("t", "leased", .{ .priority = .low });
        _ = try q.enqueue("t", "ready", .{ .priority = .low });

        // Ack one; lease another and DO NOT ack (simulating a crash mid-work).
        const la = (try q.dequeue(.{ .partition = "", .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqualStrings("acked", la.payload); // id 1, FIFO
        try q.ack(la);
        const ll = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqualStrings("leased", ll.payload);
        // no ack — the process "crashes" here
    }

    // Reopen over the SAME storage: rebuild the index from the kv log.
    var q = try h.openQueue();
    defer q.close();

    // Acked job is gone; the other two are back and ready (lease was in-memory).
    try testing.expectEqual(@as(usize, 2), q.totalCount());
    try testing.expectEqual(@as(usize, 2), q.readyCount());
    try testing.expectEqual(@as(usize, 0), q.leasedCount());
    try testing.expectEqual(@as(usize, 0), q.deadLetterCount());

    // Both survivors are dispatchable exactly once, no duplicates.
    var seen: [2][]const u8 = undefined;
    seen[0] = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?.payload;
    seen[1] = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?.payload;
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);
    const got_leased = std.mem.eql(u8, seen[0], "leased") or std.mem.eql(u8, seen[1], "leased");
    const got_ready = std.mem.eql(u8, seen[0], "ready") or std.mem.eql(u8, seen[1], "ready");
    try testing.expect(got_leased and got_ready);

    // The durable counter survived: the next id continues the sequence.
    const next = try q.enqueue("t", "fresh", .{});
    try testing.expectEqual(@as(u64, 4), @backingInt(next));
}

test "crash recovery: a dead-lettered job stays dead across reopen" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "doomed", .{ .max_attempts = 1 });
        const lease = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try q.nack(lease, .{ .backoff_ns = 0 }); // attempts 1 >= max 1 -> dead
        try testing.expectEqual(@as(usize, 1), q.deadLetterCount());
    }
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(usize, 1), q.deadLetterCount());
    try testing.expectEqual(@as(usize, 0), q.readyCount());
    const dl = try q.deadLetterList(testing.allocator);
    defer Queue.freeDeadLetterList(testing.allocator, dl);
    try testing.expectEqualStrings("doomed", dl[0].payload);
}

test "payload cap and field cap are enforced" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try Queue.open(testing.allocator, h.sim.storage(), "jq", .{
        .wall_clock = h.wall.clock(),
        .mono_clock = h.mono.clock(),
        .max_payload = 8,
    });
    defer q.close();

    try testing.expectError(Error.PayloadTooLarge, q.enqueue("t", "123456789", .{}));
    _ = try q.enqueue("t", "12345678", .{}); // exactly at the cap is fine
    const big_type = strRepeat("x", max_field_len + 1);
    try testing.expectError(Error.FieldTooLarge, q.enqueue(big_type, "ok", .{}));
}

test "computeBackoff: exponential progression, capped, deterministic without jitter" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try Queue.open(testing.allocator, h.sim.storage(), "jq", .{
        .backoff_base_ns = 100,
        .backoff_factor = 2.0,
        .backoff_max_ns = 1000,
    });
    defer q.close();

    try testing.expectEqual(@as(u64, 100), q.computeBackoff(1));
    try testing.expectEqual(@as(u64, 200), q.computeBackoff(2));
    try testing.expectEqual(@as(u64, 400), q.computeBackoff(3));
    try testing.expectEqual(@as(u64, 800), q.computeBackoff(4));
    try testing.expectEqual(@as(u64, 1000), q.computeBackoff(5)); // 1600 capped
    try testing.expectEqual(@as(u64, 1000), q.computeBackoff(60)); // overflow-safe
}

// ── core: cancel, dead-letter requeue, heartbeat, unique jobs ──

test "cancel: ready, scheduled and dead jobs go, durably; a leased one refuses" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    {
        var q = try h.openQueue();
        defer q.close();
        const ready = try q.enqueue("t", "ready", .{});
        const sched = try q.enqueue("t", "sched", .{ .delay_ns = 10 * one_ms });
        const dead = try q.enqueue("t", "dead", .{ .max_attempts = 1 });
        const held = try q.enqueue("t", "held", .{ .priority = .high });
        const keep = try q.enqueue("t", "keep", .{ .priority = .low });

        const lh = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?; // "held" (high)
        try testing.expectEqual(held, lh.id);
        // Lease "ready" (oldest normal) and nack it out? No: lease "dead" by
        // cancelling "ready" first — the tombstone must be skipped.
        try testing.expect(try q.cancel(ready));
        try testing.expectEqual(@as(?Status, null), q.status(ready));
        const ld = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqual(dead, ld.id); // not the cancelled one
        try q.nack(ld, .{});
        try testing.expectEqual(@as(?Status, .dead), q.status(dead));

        try testing.expectError(CancelError.JobLeased, q.cancel(held));
        try testing.expectEqual(@as(?Status, .scheduled), q.status(sched));
        try testing.expect(try q.cancel(sched));
        try testing.expect(try q.cancel(dead));
        try testing.expect(!try q.cancel(dead)); // already gone
        try testing.expect(!try q.cancel(@fromBackingInt(@intCast(999))));
        try testing.expectEqual(@as(usize, 0), q.deadLetterCount());
        try testing.expectEqual(@as(usize, 1), q.readyCount()); // keep
        try testing.expectEqual(@as(usize, 2), q.totalCount()); // keep + held
        // The scheduled tombstone is dropped when its time comes.
        h.wall.advance(20 * one_ms);
        const lk = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqual(keep, lk.id);
        try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);
        try q.ack(lk);
    }
    // Durable: after a crash only the leased-not-acked "held" comes back.
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(usize, 1), q.totalCount());
    try testing.expectEqualStrings("held", (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?.payload);
}

test "requeueDead: an operator retry, with and without an attempt reset, durable" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var id: JobId = undefined;
    {
        var q = try h.openQueue();
        defer q.close();
        id = try q.enqueue("t", "p", .{ .max_attempts = 2 });
        for (0..2) |_| try q.nack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{ .backoff_ns = 0 });
        try testing.expectEqual(@as(?Status, .dead), q.status(id));
        try testing.expect(!try q.requeueDead(@fromBackingInt(@intCast(77)), .{}));
        // Reset: a fresh first attempt, visible at run_at only.
        try testing.expect(try q.requeueDead(id, .{ .run_at = h.wall.ns + 5 }));
        try testing.expect(!try q.requeueDead(id, .{})); // no longer dead
        try testing.expectEqual(@as(?Status, .scheduled), q.status(id));
        try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);
        h.wall.advance(5);
        const l = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqual(@as(u32, 1), l.attempt);
        try q.nack(l, .{ .backoff_ns = 0 });
        try q.nack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{ .backoff_ns = 0 });
        try testing.expectEqual(@as(usize, 1), q.deadLetterCount());
        // No reset: one more failure dead-letters it again.
        try testing.expect(try q.requeueDead(id, .{ .reset_attempts = false }));
    }
    var q = try h.openQueue(); // survives a crash as a ready job with 1 attempt left
    defer q.close();
    const l = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqual(@as(u32, 2), l.attempt);
    try q.nack(l, .{ .backoff_ns = 0 });
    try testing.expectEqual(@as(?Status, .dead), q.status(id));
}

test "unique_ttl_ns: the key lapses on the wall clock, durably, and the old job cannot free the new holder's key" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var first: JobId = undefined;
    {
        var q = try h.openQueue();
        defer q.close();
        first = try q.enqueue("t", "a", .{ .unique_key = "k", .unique_ttl_ns = 10 * one_ms });
        var kb: [24]u8 = undefined;
        const raw = (try q.db.get(testing.allocator, jobKey(&kb, 1))).?;
        defer testing.allocator.free(raw);
        try testing.expectEqual(@as(u8, 3), raw[0]);
        h.wall.advance(9 * one_ms);
        try testing.expectError(UniqueError.DuplicateJob, q.enqueue("t", "b", .{ .unique_key = "k" }));
        try testing.expectEqual(@as(?JobId, first), q.findUnique("k"));
        h.wall.advance(one_ms); // lapses at exactly ttl
        try testing.expectEqual(@as(?JobId, null), q.findUnique("k"));
    }
    var q = try h.openQueue(); // a lapsed key stays lapsed across a reopen
    defer q.close();
    try testing.expectEqual(@as(?JobId, null), q.findUnique("k"));
    const second = try q.enqueue("t", "b", .{ .unique_key = "k", .unique_ttl_ns = 5 * one_ms });
    try testing.expectEqual(@as(?JobId, second), q.findUnique("k"));
    try testing.expect(try q.cancel(first)); // the old, lapsed holder
    try testing.expectEqual(@as(?JobId, second), q.findUnique("k")); // untouched
    try testing.expectError(UniqueError.DuplicateJob, q.enqueue("t", "c", .{ .unique_key = "k" }));
    try testing.expect(try q.cancel(second));
    try testing.expectEqual(@as(?JobId, null), q.findUnique("k"));
    // Without a key the ttl is ignored: still a version-1 record.
    _ = try q.enqueue("t", "d", .{ .unique_ttl_ns = one_ms });
    var kb: [24]u8 = undefined;
    const raw = (try q.db.get(testing.allocator, jobKey(&kb, 3))).?;
    defer testing.allocator.free(raw);
    try testing.expectEqual(@as(u8, 1), raw[0]);
}

test "weighted dispatch: proportional over partitions, priority ignored across them, weight 0 passes over" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    for (0..8) |_| _ = try q.enqueue("t", "a", .{ .partition = "a" });
    for (0..8) |_| _ = try q.enqueue("t", "b", .{ .partition = "b", .priority = .critical });
    const w = [_]PartitionWeight{ .{ .partition = "a", .weight = 3 }, .{ .partition = "b", .weight = 1 } };
    var na: usize = 0;
    var seq: [8]u8 = undefined;
    for (&seq) |*c| {
        const l = (try q.dequeue(.{ .visibility_timeout_ns = 100 * one_ms, .weights = &w })).?;
        c.* = l.payload[0];
        if (l.payload[0] == 'a') na += 1;
    }
    // 3:1 over a run of 8 (the unweighted dispatch would have served all of
    // the critical partition first).
    try testing.expectEqual(@as(usize, 6), na);
    try testing.expectEqualStrings("abaaabaa", &seq); // the second pick is a credit tie: the critical top wins
}

test "weighted dispatch: unlisted partitions weigh 1, weight 0 is passed over" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q2 = try h.openQueue();
    defer q2.close();
    for (0..3) |_| _ = try q2.enqueue("t", "x", .{ .partition = "x" });
    for (0..3) |_| _ = try q2.enqueue("t", "y", .{ .partition = "y" });
    for (0..3) |_| _ = try q2.enqueue("t", "z", .{ .partition = "z" });
    const only = [_]PartitionWeight{.{ .partition = "z", .weight = 0 }};
    var got: [6]u8 = undefined;
    for (&got) |*c| c.* = (try q2.dequeue(.{ .visibility_timeout_ns = 100 * one_ms, .weights = &only })).?.payload[0];
    try testing.expectEqual(@as(usize, 3), std.mem.count(u8, &got, "x"));
    try testing.expectEqual(@as(usize, 3), std.mem.count(u8, &got, "y"));
    try testing.expect(got[0] != got[1] and got[2] != got[3] and got[4] != got[5]);
    try testing.expectEqual(@as(?Lease, null), try q2.dequeue(.{ .visibility_timeout_ns = one_ms, .weights = &only }));
}

test "extendLease: a heartbeat keeps a long job from being reaped" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    _ = try q.enqueue("t", "long", .{});
    const l = (try q.dequeue(.{ .visibility_timeout_ns = 10 * one_ms })).?;
    h.mono.advance(8 * one_ms);
    try q.extendLease(l, 10 * one_ms); // deadline now 18 ms
    h.mono.advance(8 * one_ms); // 16 ms: past the original 10, before 18
    try testing.expectEqual(@as(usize, 0), try q.reapExpiredLeases());
    h.mono.advance(2 * one_ms); // 18 ms: the extended deadline (inclusive)
    try testing.expectEqual(@as(usize, 1), try q.reapExpiredLeases());
    // The reaped lease can neither extend nor ack.
    try testing.expectError(Error.StaleLease, q.extendLease(l, one_ms));
    try testing.expectError(Error.StaleLease, q.ack(l));
    const l2 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqual(@as(u32, 2), l2.attempt);
    try q.ack(l2);
}

test "unique jobs: one live job per key until ack or cancel, across a reopen" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    {
        var q = try h.openQueue();
        defer q.close();
        const a = try q.enqueue("email", "1", .{ .unique_key = "welcome:42" });
        try testing.expectError(UniqueError.DuplicateJob, q.enqueue("email", "2", .{ .unique_key = "welcome:42" }));
        try testing.expectEqual(@as(usize, 1), q.totalCount()); // nothing written
        try testing.expectEqual(@as(?JobId, a), q.findUnique("welcome:42"));
        _ = try q.enqueue("email", "3", .{ .unique_key = "welcome:43" });
        _ = try q.enqueue("email", "4", .{}); // no key: never de-duplicated
        _ = try q.enqueue("email", "4", .{});
        // A job without a key is still a version-1 record (older builds read it).
        var kb: [24]u8 = undefined;
        const raw4 = (try q.db.get(testing.allocator, jobKey(&kb, 3))).?;
        defer testing.allocator.free(raw4);
        try testing.expectEqual(@as(u8, 1), raw4[0]);
        const raw1 = (try q.db.get(testing.allocator, jobKey(&kb, 1))).?;
        defer testing.allocator.free(raw1);
        try testing.expectEqual(@as(u8, 2), raw1[0]);
        try testing.expectError(Error.FieldTooLarge, q.enqueue("e", "x", .{ .unique_key = strRepeat("k", max_field_len + 1) }));
    }
    var q = try h.openQueue();
    defer q.close();
    try testing.expectError(UniqueError.DuplicateJob, q.enqueue("email", "5", .{ .unique_key = "welcome:42" }));
    const l = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("1", l.payload);
    // Leased still holds the key; ack releases it.
    try testing.expectError(UniqueError.DuplicateJob, q.enqueue("email", "5", .{ .unique_key = "welcome:42" }));
    try q.ack(l);
    try testing.expectEqual(@as(?JobId, null), q.findUnique("welcome:42"));
    _ = try q.enqueue("email", "6", .{ .unique_key = "welcome:42" });
    // Cancel releases it too; a dead job holds it.
    try testing.expect(try q.cancel(q.findUnique("welcome:43").?));
    _ = try q.enqueue("email", "7", .{ .unique_key = "welcome:43", .max_attempts = 1, .priority = .critical });
    try q.nack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{});
    try testing.expectEqual(@as(?Status, .dead), q.status(q.findUnique("welcome:43").?));
    try testing.expectError(UniqueError.DuplicateJob, q.enqueue("email", "8", .{ .unique_key = "welcome:43" }));
}

test "status: scheduled, ready, leased, dead, gone" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    const id = try q.enqueue("t", "p", .{ .delay_ns = 5, .max_attempts = 1 });
    try testing.expectEqual(@as(?Status, .scheduled), q.status(id));
    h.wall.advance(5);
    try testing.expectEqual(@as(?Status, .ready), q.status(id));
    const l = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqual(@as(?Status, .leased), q.status(id));
    try q.nack(l, .{});
    try testing.expectEqual(@as(?Status, .dead), q.status(id));
    try testing.expect(try q.cancel(id));
    try testing.expectEqual(@as(?Status, null), q.status(id));
}

test "release: no attempt counted, never dead-letters, keeps its place in the partition FIFO" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    // One attempt only: a single `nack` would dead-letter it.
    const a = try q.enqueue("t", "a", .{ .partition = "p", .max_attempts = 1 });
    _ = try q.enqueue("t", "b", .{ .partition = "p" });
    for (0..10) |_| {
        const l = (try q.dequeue(.{ .partition = "p", .visibility_timeout_ns = one_ms })).?;
        // Still the partition's oldest, still its first attempt.
        try testing.expectEqual(a, l.id);
        try testing.expectEqual(@as(u32, 1), l.attempt);
        // No spare room in the schedule heap: `release` must reserve it.
        q.pending.items.clearAndFree(testing.allocator);
        try q.release(l, .{});
        try testing.expectEqual(@as(?Status, .ready), q.status(a));
        try testing.expectEqual(@as(usize, 2), q.readyCount());
        try testing.expectEqual(@as(usize, 0), q.leasedCount());
        try testing.expectEqual(@as(usize, 0), q.deadLetterCount());
    }
    // An unfiltered dequeue agrees, and a real failure still counts.
    const l = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqual(a, l.id);
    try q.nack(l, .{ .backoff_ns = 0 });
    try testing.expectEqual(@as(?Status, .dead), q.status(a));
    try testing.expectEqualStrings("b", (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?.payload);
}

test "release: the released lease is stale; acked and forged leases are refused like ack/nack" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    _ = try q.enqueue("t", "x", .{});
    const l1 = (try q.dequeue(.{ .visibility_timeout_ns = 10 * one_ms })).?;
    try q.extendLease(l1, 100 * one_ms); // the heartbeat's deadline goes with the lease
    try q.release(l1, .{});
    try testing.expectError(Error.StaleLease, q.release(l1, .{}));
    try testing.expectError(Error.StaleLease, q.ack(l1));
    try testing.expectError(Error.StaleLease, q.nack(l1, .{}));
    try testing.expectError(Error.StaleLease, q.extendLease(l1, one_ms));
    h.mono.advance(200 * one_ms);
    try testing.expectEqual(@as(usize, 0), try q.reapExpiredLeases()); // nothing leased, nothing reaped
    // The next lease is current; one with a forged generation is not.
    const l2 = (try q.dequeue(.{ .visibility_timeout_ns = 10 * one_ms })).?;
    try testing.expectEqual(@as(u32, 1), l2.attempt);
    var forged = l2;
    forged.epoch +%= 1;
    try testing.expectError(Error.StaleLease, q.release(forged, .{}));
    try testing.expectEqual(@as(usize, 1), q.leasedCount());
    // A reaped lease, then an acked one.
    h.mono.advance(10 * one_ms);
    try testing.expectEqual(@as(usize, 1), try q.reapExpiredLeases());
    try testing.expectError(Error.StaleLease, q.release(l2, .{}));
    const l3 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqual(@as(u32, 2), l3.attempt); // the reap counted, the release did not
    try q.ack(l3);
    try testing.expectError(Error.StaleLease, q.release(l3, .{}));
}

test "release: a delay hides the job and survives a reopen; no delay writes nothing; the unique key stays held" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var kb: [24]u8 = undefined;
    const id = id: {
        var q = try h.openQueue();
        defer q.close();
        const id = try q.enqueue("t", "x", .{ .unique_key = "u" });
        const before = (try q.db.get(testing.allocator, jobKey(&kb, @backingInt(id)))).?;
        defer testing.allocator.free(before);
        h.wall.advance(one_ms); // a rewritten `run_at` would differ from the stored one
        try q.release((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{});
        const after = (try q.db.get(testing.allocator, jobKey(&kb, @backingInt(id)))).?;
        defer testing.allocator.free(after);
        try testing.expectEqualSlices(u8, before, after); // delay 0: the record is untouched
        try testing.expectEqual(@as(?JobId, id), q.findUnique("u"));
        try testing.expectError(UniqueError.DuplicateJob, q.enqueue("t", "y", .{ .unique_key = "u" }));
        // With a delay: scheduled, invisible until it has passed.
        try q.release((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{ .delay_ns = 5 * one_ms });
        try testing.expectEqual(@as(?Status, .scheduled), q.status(id));
        try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);
        try testing.expectError(UniqueError.DuplicateJob, q.enqueue("t", "y", .{ .unique_key = "u" }));
        break :id id;
    };
    {
        // Reopen: the persisted delay still holds, no attempt was counted.
        var q = try h.openQueue();
        defer q.close();
        try testing.expectEqual(@as(?Status, .scheduled), q.status(id));
        try testing.expectError(UniqueError.DuplicateJob, q.enqueue("t", "y", .{ .unique_key = "u" }));
        h.wall.advance(5 * one_ms - 1);
        try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);
        h.wall.advance(1);
        const l = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqual(@as(u32, 1), l.attempt);
        // A storage failure on the delayed release leaves the lease in force.
        h.sim.ops_until_crash = 0;
        if (q.release(l, .{ .delay_ns = 5 * one_ms })) |_| return error.TestUnexpectedResult else |_| {}
        try testing.expectEqual(@as(?Status, .leased), q.status(id));
        try q.extendLease(l, one_ms); // still the current lease
        // Its schedule was rolled back too: released without a delay (no
        // storage write), it is visible at once.
        try q.release(l, .{});
        try testing.expectEqual(@as(?Status, .ready), q.status(id));
    }
    h.sim.reboot();
    var q = try h.openQueue();
    defer q.close();
    // The failed release changed nothing durable: ready at once, first attempt.
    const l = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqual(id, l.id);
    try testing.expectEqual(@as(u32, 1), l.attempt);
}

test "dequeue exclude: other partitions are served in order, an excluded one is untouched" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    const a1 = try q.enqueue("t", "a1", .{ .partition = "a" });
    const b1 = try q.enqueue("t", "b1", .{ .partition = "b" });
    const c1 = try q.enqueue("t", "c1", .{ .partition = "c", .priority = .high });
    const b2 = try q.enqueue("t", "b2", .{ .partition = "b" });
    const vt = one_ms;
    // Excluding the best partition ("c", high) gives the best of the rest:
    // FIFO by id across "a" and "b", "a" passed over too.
    const l1 = (try q.dequeue(.{ .visibility_timeout_ns = vt, .exclude = &.{ "c", "a" } })).?;
    try testing.expectEqual(b1, l1.id);
    try testing.expectEqual(@as(?Status, .ready), q.status(a1));
    try testing.expectEqual(@as(?Status, .ready), q.status(c1));
    // A filter on an excluded partition is null; on another, normal.
    try testing.expect((try q.dequeue(.{ .partition = "a", .visibility_timeout_ns = vt, .exclude = &.{"a"} })) == null);
    const l2 = (try q.dequeue(.{ .partition = "b", .visibility_timeout_ns = vt, .exclude = &.{"a"} })).?;
    try testing.expectEqual(b2, l2.id);
    // Everything excluded: null, nothing leased or changed.
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = vt, .exclude = &.{ "a", "c" } })) == null);
    try testing.expectEqual(@as(usize, 2), q.leasedCount());
    try testing.expectEqual(@as(usize, 2), q.readyCount());
    // An exclusion that matches nothing is the plain dequeue: priority first.
    const l3 = (try q.dequeue(.{ .visibility_timeout_ns = vt, .exclude = &.{"zz"} })).?;
    try testing.expectEqual(c1, l3.id);
    const l4 = (try q.dequeue(.{ .visibility_timeout_ns = vt })).?;
    try testing.expectEqual(a1, l4.id);
    try testing.expectEqual(@as(u32, 1), l4.attempt);
}

test "dequeue exclude: a scheduled job of a served partition still waits, and an excluded tombstone stays put" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    const x = try q.enqueue("t", "x", .{ .partition = "a" });
    _ = try q.enqueue("t", "y", .{ .partition = "b", .delay_ns = 5 });
    try testing.expect(try q.cancel(x)); // a tombstone at "a"'s top
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms, .exclude = &.{"a"} })) == null);
    h.wall.advance(5);
    const l = (try q.dequeue(.{ .visibility_timeout_ns = one_ms, .exclude = &.{"a"} })).?;
    try testing.expectEqualStrings("y", l.payload);
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null); // tombstone dropped
}

// ── seeded corrupt-record sweep over `decodeJob` ────────────────────────────
//
// `kv` CRC-guards every record, so a damaged record reaches `decodeJob` only
// from a store this module did not write — but then it must be refused, not
// crash the open. Valid v1 and v2 encodings are damaged at random (length
// fields, version, state/priority, attempt counts, truncation, random
// bytes); every result is either `CorruptRecord` or a job that satisfies the
// invariants the rest of the queue relies on.

test "sweep: damaged job records decode or refuse, never panic, never break an invariant" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    var reach = struct { ok: usize = 0, corrupt: usize = 0, v2_ok: usize = 0, len_field_hits: usize = 0 }{};
    const bases = [_]Job{
        .{ .id = 1, .job_type = @constCast("email"), .payload = @constCast("hello"), .partition = @constCast("p"), .priority = .high, .state = .ready, .attempts = 1, .max_attempts = 3, .run_at_ns = 5, .lease_epoch = 0 },
        .{ .id = 2, .job_type = @constCast("t"), .payload = @constCast(""), .partition = @constCast(""), .priority = .low, .state = .dead, .attempts = 2, .max_attempts = 2, .run_at_ns = -1, .lease_epoch = 0, .unique_key = @constCast("uk") },
    };
    for (bases) |base| {
        const enc = try q.encodeJob(&base);
        defer testing.allocator.free(enc);
        // The undamaged encoding round-trips.
        const back = try q.decodeJob(base.id, enc);
        try testing.expectEqualStrings(base.unique_key, back.unique_key);
        try testing.expectEqual(base.attempts, back.attempts);
        q.freeJob(back);
        var buf: [128]u8 = undefined;
        for (0..20_000) |seed| {
            var prng = std.Random.DefaultPrng.init(seed);
            const r = prng.random();
            @memcpy(buf[0..enc.len], enc);
            var len = enc.len;
            for (0..r.intRangeAtMost(usize, 1, 3)) |_| {
                switch (r.uintLessThan(u8, 6)) {
                    // A length field (19..35) — the parse that bounds the slices.
                    0 => {
                        if (len > 19) buf[19 + r.uintLessThan(usize, @min(16, len - 19))] = r.int(u8);
                        reach.len_field_hits += 1;
                    },
                    1 => buf[0] = r.uintLessThan(u8, 4), // version
                    2 => buf[1 + r.uintLessThan(usize, 2)] = r.uintLessThan(u8, 5), // state / priority
                    3 => buf[3 + r.uintLessThan(usize, 8)] = r.int(u8), // attempts / max_attempts
                    4 => len = r.uintAtMost(usize, len), // truncation
                    else => if (len > 0) {
                        buf[r.uintLessThan(usize, len)] = r.int(u8);
                    },
                }
            }
            const job = q.decodeJob(7, buf[0..len]) catch |e| {
                try testing.expectEqual(Error.CorruptRecord, e);
                reach.corrupt += 1;
                continue;
            };
            defer q.freeJob(job);
            reach.ok += 1;
            if (job.unique_key.len != 0) reach.v2_ok += 1;
            try testing.expect(job.max_attempts >= 1 and job.attempts <= job.max_attempts);
            if (job.state == .ready) try testing.expect(job.attempts < job.max_attempts);
            try testing.expect(job.job_type.len + job.partition.len + job.payload.len + job.unique_key.len <= len);
        }
    }
    // Measured: 6 732 decoded (2 865 of them v2), 33 268 refused,
    // 13 564 length-field hits.
    try testing.expect(reach.ok > 5000);
    try testing.expect(reach.corrupt > 15000);
    try testing.expect(reach.v2_ok > 1000);
}

// ── seeded model sweep: every operation, with crashes ───────────────────────
//
// Random enqueue (with and without unique keys, delays, priorities) /
// dequeue / ack / nack / extend / reap / cancel / requeueDead / reopen
// against a model of each job's status, and the counts the queue reports.

test "sweep: random operations and crashes agree with a model" {
    const Model = struct { status: Status, key: ?u8, payload: u64 };
    var reach = struct { acks: usize = 0, cancels: usize = 0, requeues: usize = 0, dups: usize = 0, reopens: usize = 0, dead: usize = 0, releases: usize = 0, excluded: usize = 0 }{};
    for (0..60) |seed| {
        var h: Harness = undefined;
        h.init();
        defer h.deinit();
        var q = try h.openQueue();
        defer q.close();
        var prng = std.Random.DefaultPrng.init(seed);
        const r = prng.random();
        var model: std.AutoHashMapUnmanaged(u64, Model) = .empty;
        defer model.deinit(testing.allocator);
        var leases: std.ArrayList(Lease) = .empty;
        defer leases.deinit(testing.allocator);
        for (0..250) |_| {
            switch (r.uintLessThan(u8, 12)) {
                0, 1, 2 => {
                    const key: ?u8 = if (r.boolean()) r.uintLessThan(u8, 6) else null;
                    var kb: [4]u8 = undefined;
                    const ks = if (key) |k| std.mem.print(&kb, "k{d}", .{k}) catch unreachable else "";
                    var held_key = false;
                    if (key) |k| {
                        var it = model.valueIterator();
                        while (it.next()) |m| held_key = held_key or (m.key != null and m.key.? == k);
                    }
                    const delay: u64 = if (r.boolean()) 0 else r.uintAtMost(u64, 3);
                    const id = q.enqueue("t", "x", .{ .unique_key = ks, .delay_ns = delay, .max_attempts = r.intRangeAtMost(u32, 1, 3), .priority = r.enumValue(Priority) }) catch |e| {
                        try testing.expectEqual(UniqueError.DuplicateJob, e);
                        try testing.expect(held_key);
                        reach.dups += 1;
                        continue;
                    };
                    try testing.expect(!held_key);
                    try model.put(testing.allocator, @backingInt(id), .{ .status = .ready, .key = key, .payload = 0 });
                },
                3, 4 => {
                    // Every job is in partition "": excluding it must lease
                    // nothing; excluding another one is the plain dequeue.
                    const pick = r.uintLessThan(u8, 4);
                    const ex: []const []const u8 = switch (pick) {
                        0 => &.{""},
                        1 => &.{"zz"},
                        else => &.{},
                    };
                    const got = try q.dequeue(.{ .visibility_timeout_ns = 5, .exclude = ex });
                    if (pick == 0) {
                        try testing.expect(got == null);
                        reach.excluded += 1;
                    }
                    if (got) |l| {
                        const m = model.getPtr(@backingInt(l.id)).?;
                        try testing.expect(m.status == .ready);
                        m.status = .leased;
                        try leases.append(testing.allocator, l);
                    }
                },
                5 => if (leases.items.len > 0) {
                    const l = leases.swapRemove(r.uintLessThan(usize, leases.items.len));
                    if (q.ack(l)) |_| {
                        _ = model.remove(@backingInt(l.id));
                        reach.acks += 1;
                    } else |e| try testing.expectEqual(Error.StaleLease, e);
                },
                6 => if (leases.items.len > 0) {
                    const l = leases.swapRemove(r.uintLessThan(usize, leases.items.len));
                    if (q.nack(l, .{ .backoff_ns = r.uintAtMost(u64, 2) })) |_| {
                        // The model keeps `ready` for both visible and scheduled.
                        model.getPtr(@backingInt(l.id)).?.status = if (q.status(l.id).? == .dead) .dead else .ready;
                    } else |e| try testing.expectEqual(Error.StaleLease, e);
                },
                7 => {
                    if (leases.items.len > 0 and r.boolean())
                        q.extendLease(leases.items[r.uintLessThan(usize, leases.items.len)], 5) catch {};
                    h.mono.advance(r.uintAtMost(u64, 4));
                    h.wall.advance(r.uintAtMost(u64, 2));
                    _ = try q.reapExpiredLeases();
                    var it = model.iterator();
                    while (it.next()) |e| {
                        if (e.value_ptr.status == .leased) {
                            const st = q.status(@fromBackingInt(@intCast(e.key_ptr.*))).?;
                            if (st != .leased) e.value_ptr.status = if (st == .dead) .dead else .ready;
                        }
                    }
                },
                8 => {
                    const id = r.intRangeAtMost(u64, 1, q.next_id);
                    const m = model.get(id);
                    if (q.cancel(@fromBackingInt(@intCast(id)))) |removed| {
                        try testing.expectEqual(m != null, removed);
                        if (m) |mm| try testing.expect(mm.status != .leased);
                        _ = model.remove(id);
                        reach.cancels += @intFromBool(removed);
                    } else |e| {
                        try testing.expectEqual(CancelError.JobLeased, e);
                        try testing.expect(m.?.status == .leased);
                    }
                },
                9 => {
                    const id = r.intRangeAtMost(u64, 1, q.next_id);
                    const was_dead = if (model.get(id)) |m| m.status == .dead else false;
                    try testing.expectEqual(was_dead, try q.requeueDead(@fromBackingInt(@intCast(id)), .{ .reset_attempts = r.boolean() }));
                    if (was_dead) {
                        model.getPtr(id).?.status = .ready;
                        reach.requeues += 1;
                    }
                },
                10 => {
                    // Crash: leases are lost, every leased job comes back ready.
                    q.close();
                    q = try h.openQueue();
                    leases.clearRetainingCapacity();
                    var it = model.valueIterator();
                    while (it.next()) |m| if (m.status == .leased) {
                        m.status = .ready;
                    };
                    reach.reopens += 1;
                },
                11 => if (leases.items.len > 0) {
                    const l = leases.swapRemove(r.uintLessThan(usize, leases.items.len));
                    if (q.release(l, .{ .delay_ns = r.uintAtMost(u64, 2) })) |_| {
                        // Never dead-letters, whatever its attempts.
                        try testing.expect(q.status(l.id).? != .dead);
                        model.getPtr(@backingInt(l.id)).?.status = .ready;
                        reach.releases += 1;
                    } else |e| try testing.expectEqual(Error.StaleLease, e);
                },
                else => {},
            }
            // The model and the queue agree on every job and every count.
            var ready: usize = 0;
            var dead: usize = 0;
            var leased: usize = 0;
            var it = model.iterator();
            while (it.next()) |e| {
                const st = q.status(@fromBackingInt(@intCast(e.key_ptr.*))) orelse return error.JobLost;
                const want = e.value_ptr.status;
                const same = st == want or (want == .ready and st == .scheduled);
                if (!same) {
                    std.debug.print("seed {d} job {d}: queue {t}, model {t}\n", .{ seed, e.key_ptr.*, st, want });
                    return error.StatusMismatch;
                }
                switch (want) {
                    .ready, .scheduled => ready += 1,
                    .dead => dead += 1,
                    .leased => leased += 1,
                }
            }
            try testing.expectEqual(model.count(), q.totalCount());
            try testing.expectEqual(ready, q.readyCount());
            try testing.expectEqual(dead, q.deadLetterCount());
            try testing.expectEqual(leased, q.leasedCount());
            reach.dead += dead;
        }
    }
    // Measured (before `release` and `exclude` joined the op mix, which shifts
    // every later draw): 588 acks, 683 cancels, 53 dead-letter requeues,
    // 1 212 refused duplicates, 1 226 crashes, 15 439 dead job-steps.
    try testing.expect(reach.cancels > 300);
    try testing.expect(reach.acks > 300);
    try testing.expect(reach.requeues > 30);
    try testing.expect(reach.dups > 100);
    try testing.expect(reach.reopens > 500);
    try testing.expect(reach.dead > 1000);
    try testing.expect(reach.releases > 100);
    try testing.expect(reach.excluded > 300);
}

// ── tests added for mutation survivors ─────────────────────────

test "decodeJob refuses what this module never writes: a keyless v2, a dead job with max_attempts 0" {
    // Canonical encoding: a job has exactly one record. A version-2 record
    // exists only for a non-empty key, and max_attempts is ≥ 1 for every job
    // (`enqueue` asserts it) — a dead record with 0 would make
    // `requeueDead(.reset_attempts = false)` compute 0 - 1.
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    const keyed: Job = .{ .id = 1, .job_type = @constCast("t"), .payload = @constCast("p"), .partition = @constCast(""), .priority = .normal, .state = .ready, .attempts = 0, .max_attempts = 1, .run_at_ns = 0, .lease_epoch = 0, .unique_key = @constCast("k") };
    const enc = try q.encodeJob(&keyed);
    defer testing.allocator.free(enc);
    // Drop the key: unique_len 0 and one byte shorter — lengths consistent.
    var keyless: [64]u8 = undefined;
    @memcpy(keyless[0 .. enc.len - 1], enc[0 .. enc.len - 1]);
    std.mem.writeInt(u32, keyless[31..35], 0, .little);
    try testing.expectError(Error.CorruptRecord, q.decodeJob(1, keyless[0 .. enc.len - 1]));

    const plain: Job = .{ .id = 2, .job_type = @constCast("t"), .payload = @constCast(""), .partition = @constCast(""), .priority = .normal, .state = .dead, .attempts = 0, .max_attempts = 1, .run_at_ns = 0, .lease_epoch = 0 };
    const enc2 = try q.encodeJob(&plain);
    defer testing.allocator.free(enc2);
    std.mem.writeInt(u32, enc2[7..11], 0, .little); // max_attempts 0, dead, attempts 0
    try testing.expectError(Error.CorruptRecord, q.decodeJob(2, enc2));
}

test "open refuses a store with two live jobs holding one unique key" {
    // `enqueue` never writes the second; a store that has them was written by
    // something else, and serving it would break "one live job per key".
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "a", .{ .unique_key = "same" });
        const b = try q.enqueue("t", "b", .{ .unique_key = "other" });
        // Overwrite job b's record with one carrying the same key as a.
        const job = q.jobs.get(@backingInt(b)).?;
        const forged: Job = .{ .id = job.id, .job_type = job.job_type, .payload = job.payload, .partition = job.partition, .priority = job.priority, .state = .ready, .attempts = 0, .max_attempts = job.max_attempts, .run_at_ns = job.run_at_ns, .lease_epoch = 0, .unique_key = @constCast("same") };
        try q.persistJob(&forged);
    }
    try testing.expectError(Error.CorruptRecord, h.openQueue());
}

// ── tests added by the 2026-12 whole-module mutation run ──────────────────────

fn lessReady(_: void, a: ReadyEntry, b: ReadyEntry) bool {
    if (a.priority != b.priority) return a.priority > b.priority;
    return a.id < b.id;
}

fn lessPending(_: void, a: PendingEntry, b: PendingEntry) bool {
    if (a.run_at_ns != b.run_at_ns) return a.run_at_ns < b.run_at_ns;
    return a.id < b.id;
}

test "the dispatch heaps pop in (priority desc, id) and (run_at, id) order whatever the push order" {
    var prng = std.Random.DefaultPrng.init(0x6a6f_6271);
    const rnd = prng.random();
    const gpa = testing.allocator;
    for (0..60) |round| {
        const n = 1 + round * 2;
        const r_in = try gpa.alloc(ReadyEntry, n);
        defer gpa.free(r_in);
        const p_in = try gpa.alloc(PendingEntry, n);
        defer gpa.free(p_in);
        for (r_in, p_in, 0..) |*r, *p, i| {
            r.* = .{ .priority = rnd.uintLessThan(u8, 4), .id = i + 1 };
            p.* = .{ .run_at_ns = rnd.uintLessThan(u8, 5), .id = i + 1 };
        }
        rnd.shuffle(ReadyEntry, r_in);
        rnd.shuffle(PendingEntry, p_in);
        var rh: PartitionHeap = .{};
        defer rh.deinit(gpa);
        var ph: PendingHeap = .{};
        defer ph.deinit(gpa);
        for (r_in) |e| {
            try rh.ensureUnusedCapacity(gpa, 1);
            rh.pushAssumeCapacity(e);
        }
        for (p_in) |e| {
            try ph.ensureUnusedCapacity(gpa, 1);
            ph.pushAssumeCapacity(e);
        }
        std.mem.sort(ReadyEntry, r_in, {}, lessReady);
        std.mem.sort(PendingEntry, p_in, {}, lessPending);
        for (r_in) |want| try testing.expectEqual(want, rh.pop().?);
        for (p_in) |want| try testing.expectEqual(want, ph.pop().?);
        try testing.expect(rh.pop() == null);
        try testing.expect(ph.pop() == null);
    }
}

test "saturation: a u64-max delay or timeout never overflows; the field caps are inclusive" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    const never = try q.enqueue("t", "later", .{ .delay_ns = std.math.maxInt(u64) });
    h.wall.advance(1_000_000_000_000_000_000); // ~31 years
    try testing.expectEqual(@as(?Status, .scheduled), q.status(never));
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);

    _ = try q.enqueue("t", "now", .{});
    h.mono.advance(one_ms);
    const l = (try q.dequeue(.{ .visibility_timeout_ns = std.math.maxInt(u64) })).?;
    try testing.expectEqualStrings("now", l.payload);
    h.mono.advance(1_000_000_000_000_000_000);
    try testing.expectEqual(@as(usize, 0), try q.reapExpiredLeases()); // a lease that never lapses
    try q.extendLease(l, std.math.maxInt(u64));
    try q.ack(l);

    const at_cap = strRepeat("x", max_field_len);
    const over = strRepeat("x", max_field_len + 1);
    _ = try q.enqueue(at_cap, "", .{});
    _ = try q.enqueue("t", "", .{ .partition = at_cap });
    _ = try q.enqueue("t", "", .{ .unique_key = at_cap });
    try testing.expectError(Error.FieldTooLarge, q.enqueue(over, "", .{}));
    try testing.expectError(Error.FieldTooLarge, q.enqueue("t", "", .{ .partition = over }));
    try testing.expectError(Error.FieldTooLarge, q.enqueue("t", "", .{ .unique_key = over }));
}

test "nack without an explicit backoff waits base * factor^(attempt-1) of wall time" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue(); // base 1 s, factor 2
    defer q.close();
    const s: u64 = std.time.ns_per_s;
    const id = try q.enqueue("t", "x", .{});
    try q.nack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{}); // failure 1: 1 s
    h.wall.advance(s - 1);
    try testing.expectEqual(@as(?Status, .scheduled), q.status(id));
    h.wall.advance(1);
    try testing.expectEqual(@as(?Status, .ready), q.status(id));
    const l2 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqual(@as(u32, 2), l2.attempt);
    try q.nack(l2, .{}); // failure 2: 2 s
    h.wall.advance(2 * s - 1);
    try testing.expectEqual(@as(?Status, .scheduled), q.status(id));
    h.wall.advance(1);
    try testing.expectEqual(@as(?Status, .ready), q.status(id));
}

test "computeBackoff: full jitter draws from [0, capped] with both ends reachable" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var prng = std.Random.DefaultPrng.init(7);
    var q = try Queue.open(testing.allocator, h.sim.storage(), "jq", .{
        .backoff_base_ns = 1,
        .backoff_factor = 2.0,
        .backoff_max_ns = 1000,
        .random = prng.random(),
    });
    defer q.close();
    var seen = [_]bool{ false, false, false };
    for (0..300) |_| {
        const d = q.computeBackoff(2); // 1 * 2^1 = 2
        try testing.expect(d <= 2);
        seen[@intCast(d)] = true;
    }
    try testing.expect(seen[0] and seen[1] and seen[2]);
}

test "computeBackoff: a zero base is a zero delay at any attempt; a positive base still caps on overflow" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var zero = try Queue.open(testing.allocator, h.sim.storage(), "jq0", .{ .backoff_base_ns = 0, .backoff_max_ns = 1000 });
    defer zero.close();
    try testing.expectEqual(@as(u64, 0), zero.computeBackoff(1));
    try testing.expectEqual(@as(u64, 0), zero.computeBackoff(50));
    try testing.expectEqual(@as(u64, 0), zero.computeBackoff(2000)); // 2^1999 overflows a double: 0 * inf
    var one = try Queue.open(testing.allocator, h.sim.storage(), "jq1", .{ .backoff_base_ns = 1, .backoff_max_ns = 1000 });
    defer one.close();
    try testing.expectEqual(@as(u64, 1000), one.computeBackoff(2000));
}

test "a lease forged for a ready job that nobody holds is stale for every call" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    const id = try q.enqueue("t", "x", .{});
    // epoch 0 is the job's own generation: only the missing lease can refuse it.
    const forged: Lease = .{ .id = id, .attempt = 1, .job_type = "t", .payload = "x", .partition = "", .epoch = 0 };
    try testing.expectError(Error.StaleLease, q.ack(forged));
    try testing.expectError(Error.StaleLease, q.nack(forged, .{}));
    try testing.expectError(Error.StaleLease, q.extendLease(forged, one_ms));
    try testing.expectError(Error.StaleLease, q.release(forged, .{}));
    try testing.expectEqual(@as(usize, 1), q.readyCount());
    try testing.expectEqual(@as(?Status, .ready), q.status(id));
}

test "requeueDead: a recovered dead job comes back visible from now on, not before" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var id: JobId = undefined;
    {
        var q = try h.openQueue();
        defer q.close();
        id = try q.enqueue("t", "x", .{ .max_attempts = 1 });
        try q.nack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{ .backoff_ns = 0 });
        try testing.expectEqual(@as(?Status, .dead), q.status(id));
    }
    // After the reopen the ready heap has no spare room: requeueDead must reserve it.
    var q = try h.openQueue();
    defer q.close();
    try testing.expect(try q.requeueDead(id, .{}));
    try testing.expectEqual(@as(?Status, .ready), q.status(id));
    h.wall.retreat(one_ms); // run_at defaults to the requeue instant
    try testing.expectEqual(@as(?Status, .scheduled), q.status(id));
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);
    h.wall.advance(one_ms);
    const l = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqual(@as(u32, 1), l.attempt); // attempts were reset
}

test "a storage failure leaves requeueDead and nack exactly as they were" {
    // requeueDead
    {
        var h: Harness = undefined;
        h.init();
        defer h.deinit();
        var q = try h.openQueue();
        defer q.close();
        const id = try q.enqueue("t", "x", .{ .max_attempts = 1 });
        try q.nack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{ .backoff_ns = 0 });
        h.sim.ops_until_crash = 0;
        if (q.requeueDead(id, .{})) |_| return error.TestUnexpectedResult else |_| {}
        try testing.expectEqual(@as(?Status, .dead), q.status(id));
        try testing.expectEqual(@as(usize, 1), q.deadLetterCount());
        try testing.expectEqual(@as(usize, 0), q.readyCount());
    }
    // nack of a job that still has attempts left: lease, attempt count and schedule unchanged
    {
        var h: Harness = undefined;
        h.init();
        defer h.deinit();
        var q = try h.openQueue();
        defer q.close();
        const id = try q.enqueue("t", "x", .{ .max_attempts = 3 });
        const l = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        h.sim.ops_until_crash = 0;
        if (q.nack(l, .{ .backoff_ns = 5 * one_ms })) |_| return error.TestUnexpectedResult else |_| {}
        try testing.expectEqual(@as(?Status, .leased), q.status(id));
        try q.release(l, .{}); // still the current lease; no storage write
        try testing.expectEqual(@as(?Status, .ready), q.status(id)); // no backoff was kept
        const l2 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqual(@as(u32, 1), l2.attempt); // the failed nack counted nothing
    }
    // nack of the last attempt: the job is not dead-lettered by a failed write
    {
        var h: Harness = undefined;
        h.init();
        defer h.deinit();
        var q = try h.openQueue();
        defer q.close();
        const id = try q.enqueue("t", "x", .{ .max_attempts = 1 });
        const l = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        h.sim.ops_until_crash = 0;
        if (q.nack(l, .{})) |_| return error.TestUnexpectedResult else |_| {}
        try testing.expectEqual(@as(?Status, .leased), q.status(id));
        try testing.expectEqual(@as(usize, 0), q.deadLetterCount());
    }
}

test "a reopen keeps every field: empty strings, priority, type, partition and a TTL deadline" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var id5: JobId = undefined;
    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("", "", .{}); // id 1: nothing but the 31 fixed bytes
        _ = try q.enqueue("typeX", "crit", .{ .partition = "part", .priority = .critical }); // 2
        _ = try q.enqueue("t", "low", .{ .priority = .low }); // 3
        _ = try q.enqueue("t", "high", .{ .priority = .high }); // 4
        id5 = try q.enqueue("t", "ttl", .{ .unique_key = "k", .unique_ttl_ns = 10 * one_ms }); // 5
    }
    h.wall.advance(5 * one_ms);
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(?JobId, id5), q.findUnique("k")); // held until 10 ms
    try testing.expectError(UniqueError.DuplicateJob, q.enqueue("t", "dup", .{ .unique_key = "k" }));
    const a = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("typeX", a.job_type);
    try testing.expectEqualStrings("part", a.partition);
    try testing.expectEqualStrings("crit", a.payload);
    try testing.expectEqual(@as(u32, 1), a.attempt);
    const b = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("high", b.payload);
    const c = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("", c.job_type);
    try testing.expectEqualStrings("", c.partition);
    try testing.expectEqualStrings("", c.payload);
    const d = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("ttl", d.payload);
    const e = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try testing.expectEqualStrings("low", e.payload);
    h.wall.advance(5 * one_ms); // exactly the deadline
    try testing.expectEqual(@as(?JobId, null), q.findUnique("k"));
}

test "decodeJob: a version-3 record needs a positive deadline and nothing may follow the declared lengths" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    const ttl: Job = .{ .id = 1, .job_type = @constCast("t"), .payload = @constCast("p"), .partition = @constCast(""), .priority = .normal, .state = .ready, .attempts = 0, .max_attempts = 2, .run_at_ns = 0, .lease_epoch = 0, .unique_key = @constCast("k"), .unique_until_ns = 7 };
    const enc = try q.encodeJob(&ttl);
    defer testing.allocator.free(enc);
    try testing.expectEqual(@as(u8, 3), enc[0]);
    const ok = try q.decodeJob(1, enc);
    try testing.expectEqual(@as(i64, 7), ok.unique_until_ns);
    q.freeJob(ok);
    std.mem.writeInt(i64, enc[35..43], 0, .little);
    try testing.expectError(Error.CorruptRecord, q.decodeJob(1, enc));
    std.mem.writeInt(i64, enc[35..43], -1, .little);
    try testing.expectError(Error.CorruptRecord, q.decodeJob(1, enc));
    std.mem.writeInt(i64, enc[35..43], 7, .little);
    const longer = try testing.allocator.alloc(u8, enc.len + 1);
    defer testing.allocator.free(longer);
    @memcpy(longer[0..enc.len], enc);
    longer[enc.len] = 0;
    try testing.expectError(Error.CorruptRecord, q.decodeJob(1, longer));
    const v1: Job = .{ .id = 2, .job_type = @constCast("t"), .payload = @constCast(""), .partition = @constCast(""), .priority = .normal, .state = .ready, .attempts = 0, .max_attempts = 2, .run_at_ns = 0, .lease_epoch = 0 };
    const enc1 = try q.encodeJob(&v1);
    defer testing.allocator.free(enc1);
    const longer1 = try testing.allocator.alloc(u8, enc1.len + 1);
    defer testing.allocator.free(longer1);
    @memcpy(longer1[0..enc1.len], enc1);
    longer1[enc1.len] = 0;
    try testing.expectError(Error.CorruptRecord, q.decodeJob(2, longer1));
}

/// Overwrite job `id`'s record with the same job holding `key` (deadline `until`, 0 = none).
fn forgeKey(q: *Queue, id: JobId, key: []const u8, until: i64) !void {
    const job = q.jobs.get(@backingInt(id)).?;
    const forged: Job = .{ .id = job.id, .job_type = job.job_type, .payload = job.payload, .partition = job.partition, .priority = job.priority, .state = .ready, .attempts = 0, .max_attempts = job.max_attempts, .run_at_ns = job.run_at_ns, .lease_epoch = 0, .unique_key = @constCast(key), .unique_until_ns = until };
    try q.persistJob(&forged);
}

test "open: of two records with one key the newer wins when the older has a TTL, and the older's removal leaves the key" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var a: JobId = undefined;
    var b: JobId = undefined;
    {
        var q = try h.openQueue();
        defer q.close();
        a = try q.enqueue("t", "old", .{ .unique_key = "k", .unique_ttl_ns = 100 * one_ms });
        b = try q.enqueue("t", "new", .{ .unique_key = "other" });
        try forgeKey(&q, b, "k", 0);
    }
    var q = try h.openQueue(); // neither deadline has passed: a clock that stepped back
    defer q.close();
    try testing.expectEqual(@as(?JobId, b), q.findUnique("k"));
    try testing.expect(try q.cancel(a));
    try testing.expectEqual(@as(?JobId, b), q.findUnique("k"));
    try testing.expectError(UniqueError.DuplicateJob, q.enqueue("t", "c", .{ .unique_key = "k" }));
}

test "open: a TTL key at exactly its deadline is lapsed, so it is no duplicate of an older live holder" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var a: JobId = undefined;
    {
        var q = try h.openQueue();
        defer q.close();
        a = try q.enqueue("t", "live", .{ .unique_key = "k" });
        const b = try q.enqueue("t", "lapsed", .{ .unique_key = "z" });
        try forgeKey(&q, b, "k", h.wall.ns); // deadline == the clock at the reopen
    }
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(?JobId, a), q.findUnique("k"));
    try testing.expectEqual(@as(usize, 2), q.totalCount());
}

test "enqueue over a lapsed holder, then removing the old holder, keeps the new holder's key" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    const a = try q.enqueue("t", "a", .{ .unique_key = "k", .unique_ttl_ns = 10 * one_ms });
    h.wall.advance(10 * one_ms);
    const b = try q.enqueue("t", "b", .{ .unique_key = "k" }); // the lapsed holder is still in the index
    try testing.expect(try q.cancel(a));
    try testing.expectEqual(@as(?JobId, b), q.findUnique("k"));
    try testing.expectError(UniqueError.DuplicateJob, q.enqueue("t", "c", .{ .unique_key = "k" }));
}

test "weighted dispatch: exclusion applies, a dry partition restarts its credit, a not-yet-due job takes no part" {
    // exclusion with weights
    {
        var h: Harness = undefined;
        h.init();
        defer h.deinit();
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "a", .{ .partition = "a" });
        _ = try q.enqueue("t", "b", .{ .partition = "b" });
        const w = [_]PartitionWeight{ .{ .partition = "a", .weight = 1 }, .{ .partition = "b", .weight = 1 } };
        const ex = [_][]const u8{"a"};
        const l = (try q.dequeue(.{ .visibility_timeout_ns = one_ms, .weights = &w, .exclude = &ex })).?;
        try testing.expectEqualStrings("b", l.payload);
        try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms, .weights = &w, .exclude = &ex })) == null);
    }
    // credit restarts when a partition runs dry: a:1 c:3, c's job is served at once (credit 3 - 4 = -1),
    // c runs dry; a new c job starts from 0 (3 against a's 2), it does not carry -1 (2 against 2: a's older top wins)
    {
        var h: Harness = undefined;
        h.init();
        defer h.deinit();
        var q = try h.openQueue();
        defer q.close();
        for (0..3) |_| _ = try q.enqueue("t", "a", .{ .partition = "a" });
        _ = try q.enqueue("t", "c", .{ .partition = "c" });
        const w = [_]PartitionWeight{ .{ .partition = "a", .weight = 1 }, .{ .partition = "c", .weight = 3 } };
        const l1 = (try q.dequeue(.{ .visibility_timeout_ns = 100 * one_ms, .weights = &w })).?;
        try testing.expectEqualStrings("c", l1.payload);
        _ = try q.enqueue("t", "c", .{ .partition = "c" });
        const l2 = (try q.dequeue(.{ .visibility_timeout_ns = 100 * one_ms, .weights = &w })).?;
        try testing.expectEqualStrings("c", l2.payload);
    }
    // a partition whose only job is not due yet takes no part (a:3 c:1, b unlisted = 1 and oldest),
    // be it an hour or a single nanosecond away
    for ([_]u64{ 3600 * std.time.ns_per_s, 1 }) |b_delay| {
        var h: Harness = undefined;
        h.init();
        defer h.deinit();
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "b", .{ .partition = "b", .delay_ns = b_delay });
        for (0..6) |_| _ = try q.enqueue("t", "a", .{ .partition = "a" });
        for (0..2) |_| _ = try q.enqueue("t", "c", .{ .partition = "c" });
        const w = [_]PartitionWeight{ .{ .partition = "a", .weight = 3 }, .{ .partition = "c", .weight = 1 } };
        var seq: [8]u8 = undefined;
        for (&seq) |*ch| ch.* = (try q.dequeue(.{ .visibility_timeout_ns = 100 * one_ms, .weights = &w })).?.payload[0];
        // smooth weighted round-robin by hand: credits (a, c) after each pick
        // (-1,1) a, (-2,2) a, (1,-1) c, (0,0) a, (-1,1) a, (-2,2) a, (1,-1) c, then a alone.
        try testing.expectEqualStrings("aacaaaca", &seq);
    }
}

test "dequeue exclude matches whole partition names, not prefixes" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    _ = try q.enqueue("t", "a", .{ .partition = "a" });
    _ = try q.enqueue("t", "ab", .{ .partition = "ab" });
    const ex_a = [_][]const u8{"a"};
    const l1 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms, .exclude = &ex_a })).?;
    try testing.expectEqualStrings("ab", l1.payload);
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms, .exclude = &ex_a })) == null);
    const ex_ab = [_][]const u8{"ab"};
    const l2 = (try q.dequeue(.{ .visibility_timeout_ns = one_ms, .exclude = &ex_ab })).?;
    try testing.expectEqualStrings("a", l2.payload);
}

test "recovery replays ids below the durable counter only: a record at the counter is an orphan" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "real", .{}); // id 1, counter now 2
        // The record of an enqueue that crashed before bumping the counter: id 2.
        const orphan: Job = .{ .id = 2, .job_type = @constCast("t"), .payload = @constCast("orphan"), .partition = @constCast(""), .priority = .normal, .state = .ready, .attempts = 0, .max_attempts = 5, .run_at_ns = 0, .lease_epoch = 0 };
        try q.persistJob(&orphan);
    }
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(usize, 1), q.totalCount());
    const fresh = try q.enqueue("t", "fresh", .{});
    try testing.expectEqual(@as(u64, 2), @backingInt(fresh)); // the orphan's id is reused
    try testing.expectEqual(@as(usize, 2), q.totalCount());
    try testing.expectEqualStrings("real", (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?.payload);
    try testing.expectEqualStrings("fresh", (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?.payload);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// -- no-panic sweep ----------------------------------------------------------

test "sweep: deadLetterList leaks nothing when an allocation fails" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    for (0..2) |_| {
        _ = try q.enqueue("t", "payload", .{ .partition = "p", .max_attempts = 1 });
        const lease = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try q.nack(lease, .{});
    }
    const run = struct {
        fn f(gpa: Allocator, queue: *Queue) !void {
            Queue.freeDeadLetterList(gpa, try queue.deadLetterList(gpa));
        }
    }.f;
    try testing.checkAllAllocationFailures(testing.allocator, run, .{&q});
}

test "sweep: an id counter of the wrong length is refused" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "a", .{});
        try q.db.put(meta_key, "abc");
    }
    try testing.expectError(Error.CorruptRecord, h.openQueue());
}

test "sweep: a stored partition over max_field_len is a corrupt record" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "a", .{});
        var rec: [rec_fixed + max_field_len + 1]u8 = @splat(0);
        rec[0] = rec_version;
        std.mem.writeInt(u32, rec[7..11], 5, .little);
        std.mem.writeInt(u32, rec[23..27], max_field_len + 1, .little);
        var kb: [24]u8 = undefined;
        try q.db.put(jobKey(&kb, 1), &rec);
    }
    try testing.expectError(Error.CorruptRecord, h.openQueue());
}

test "sweep: cron next and matches take any i64 time" {
    const c = try Cron.parse("* * * * *");
    try testing.expectEqual(@as(?i64, null), c.next(std.math.maxInt(i64)));
    try testing.expect(c.matches(std.math.maxInt(i64))); // its minute starts in range
    try testing.expect(!c.matches(std.math.minInt(i64)));
}

test "sweep-panic: max_attempts 0 counts as 1 and the queue reopens" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "a", .{ .max_attempts = 0 });
    }
    var q = try h.openQueue();
    defer q.close();
    const lease = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
    try q.nack(lease, .{});
    try testing.expectEqual(@as(usize, 1), q.deadLetterCount());
}

test "sweep-panic: a backoff factor below 1 or not a number counts as 1" {
    for ([_]f64{ -2.0, 0.5, std.math.nan(f64), std.math.inf(f64) }) |factor| {
        var h: Harness = undefined;
        h.init();
        defer h.deinit();
        var q = try Queue.open(testing.allocator, h.sim.storage(), "jq", .{
            .wall_clock = h.wall.clock(),
            .mono_clock = h.mono.clock(),
            .backoff_base_ns = 1000,
            .backoff_factor = factor,
        });
        defer q.close();
        _ = try q.enqueue("t", "a", .{});
        for (0..2) |_| {
            const lease = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
            try q.nack(lease, .{});
            h.wall.advance(1000);
        }
        try testing.expectEqual(@as(usize, 1), q.readyCount());
        // No growth: the second backoff was the base again, so the job is due.
        try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) != null);
    }
}

test "sweep-hang: a huge id counter is not walked id by id" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "a", .{});
        var nb: [8]u8 = undefined;
        std.mem.writeInt(u64, &nb, std.math.maxInt(u64) - 1, .little);
        try q.db.put(meta_key, &nb);
    }
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(usize, 1), q.totalCount());
}

test "sweep: a partition of exactly max_field_len survives a reopen" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    const partition: [max_field_len]u8 = @splat('p');
    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "a", .{ .partition = &partition });
    }
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(usize, 1), q.totalCount());
}

test "sweep: recovery takes only the key spelling it writes" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "a", .{});
        var kb: [24]u8 = undefined;
        const rec = (try q.db.get(testing.allocator, jobKey(&kb, 1))).?;
        defer testing.allocator.free(rec);
        try q.db.put("j/01", rec);
    }
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(usize, 1), q.totalCount());
    try testing.expectEqual(@as(usize, 1), q.readyCount());
}

test "sweep: recovery goes in id order, not in the order of the key bytes" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    const start = h.wall.ns;
    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "a", .{}); // id 1
        _ = try q.enqueue("t", "a", .{ .unique_key = "u", .unique_ttl_ns = one_ms }); // id 2
        for (0..7) |_| _ = try q.enqueue("t", "a", .{}); // ids 3..9
        h.wall.advance(2 * one_ms);
        _ = try q.enqueue("t", "a", .{ .unique_key = "u" }); // id 10, "j/10" < "j/2"
    }
    h.wall.ns = start; // both holders look live: the newer one must win
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(?JobId, @fromBackingInt(10)), q.findUnique("u"));
}

test "a payload past the record's u32 length is refused whatever max_payload says" {
    if (@bitSizeOf(usize) > 32) {
        var h: Harness = undefined;
        h.init();
        defer h.deinit();
        var q = try h.openQueue();
        defer q.close();
        q.opts.max_payload = std.math.maxInt(usize);
        var byte: u8 = 0;
        // Never read: the check looks at the length alone.
        const huge: []const u8 = @as([*]const u8, @ptrCast(&byte))[0 .. @as(usize, std.math.maxInt(u32)) + 1];
        try testing.expectError(Error.PayloadTooLarge, q.enqueue("t", huge, .{}));
        try testing.expectEqual(@as(usize, 0), q.totalCount());
    }
}

test "an id counter behind a live job is refused at open, not overwritten" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "a", .{});
        _ = try q.enqueue("t", "b", .{});
        var nb: [8]u8 = undefined;
        std.mem.writeInt(u64, &nb, 1, .little);
        try q.db.put(meta_key, &nb);
    }
    try testing.expectError(Error.CorruptRecord, h.openQueue());
}

test "the last id is never handed out: a counter at maxInt refuses the enqueue" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    q.next_id = std.math.maxInt(u64);
    try testing.expectError(Error.CorruptRecord, q.enqueue("t", "a", .{}));
}

test "hash flooding: partitions and unique keys that collide do not make enqueue quadratic" {
    const gpa = std.testing.allocator;
    // Strings std's unseeded Wyhash puts on one probe chain (low 12 bits alike).
    const n = 2000;
    const keys = try gpa.create([n][12]u8);
    defer gpa.destroy(keys);
    var i: u64 = 0;
    for (keys) |*k| while (true) {
        _ = std.mem.print(k, "{x:0>12}", .{i}) catch unreachable;
        i += 1;
        if (std.hash.Wyhash.hash(0, k) & 0xfff == 0) break;
    };
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    keyedhash.test_compares = 0;
    for (keys) |*k| _ = try q.enqueue("t", "p", .{ .partition = k, .unique_key = k });
    try std.testing.expectEqual(@as(usize, n), q.readyCount());
    try std.testing.expect(keyedhash.test_compares < 20 * n);
}

/// `n` ops of the store since the last call: what a queue call wrote.
fn opsSince(h: *Harness, mark: *usize) usize {
    defer mark.* = h.sim.ops_seen;
    return h.sim.ops_seen - mark.*;
}

test "chargeAttempt: a crash counts the attempt, and the last one dead-letters the job" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    const id = id: {
        var q = try h.openQueue();
        defer q.close();
        break :id try q.enqueue("boom", "p", .{ .max_attempts = 3, .priority = .high, .partition = "x" });
    };
    for (1..4) |attempt| {
        var q = try h.openQueue();
        defer q.close();
        try testing.expectEqual(@as(?Status, .ready), q.status(id));
        const lease = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqual(@as(u32, @intCast(attempt)), lease.attempt);
        try q.chargeAttempt(lease);
        // In memory it is still the running attempt, the last one too.
        try testing.expectEqual(@as(?Status, .leased), q.status(id));
        try testing.expectEqual(@as(usize, 0), q.deadLetterCount());
        // A second call writes nothing.
        var mark = h.sim.ops_seen;
        try q.chargeAttempt(lease);
        try testing.expectEqual(@as(usize, 0), opsSince(&h, &mark));
        // The process dies here: nothing unsynced survives.
        h.sim.ops_until_crash = 0;
        try testing.expectError(error.Crashed, q.enqueue("t", "", .{}));
        h.sim.reboot();
    }
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(?Status, .dead), q.status(id));
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms })) == null);
    const dl = try q.deadLetterList(testing.allocator);
    defer Queue.freeDeadLetterList(testing.allocator, dl);
    try testing.expectEqual(@as(u32, 3), dl[0].attempts);
}

test "chargeAttempt: whatever ends the lease counts the attempt once, durably" {
    const End = enum { ack, nack, dead_letter, release, release_delay, reap };
    for (std.enums.values(End)) |end| {
        var h: Harness = undefined;
        h.init();
        defer h.deinit();
        var stale: Lease = undefined;
        const id = id: {
            var q = try h.openQueue();
            defer q.close();
            const id = try q.enqueue("t", "p", .{ .max_attempts = 4, .unique_key = "k" });
            // One attempt already behind it, so that a count put back is not just 0.
            try q.nack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{ .backoff_ns = 0 });
            const lease = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
            try testing.expectEqual(@as(u32, 2), lease.attempt);
            try q.chargeAttempt(lease);
            var mark = h.sim.ops_seen;
            switch (end) {
                .ack => try q.ack(lease),
                .nack => try q.nack(lease, .{ .backoff_ns = 0 }),
                .dead_letter => try q.nack(lease, .{ .dead_letter = true }),
                .release => try q.release(lease, .{}),
                .release_delay => try q.release(lease, .{ .delay_ns = 5 }),
                .reap => {
                    h.mono.advance(2 * one_ms);
                    try testing.expectEqual(@as(usize, 1), try q.reapExpiredLeases());
                },
            }
            try testing.expect(opsSince(&h, &mark) != 0);
            try testing.expectError(Error.StaleLease, q.chargeAttempt(lease));
            stale = lease;
            break :id id;
        };
        h.wall.advance(10);
        var q = try h.openQueue();
        defer q.close();
        try testing.expectError(Error.StaleLease, q.chargeAttempt(stale));
        const next: ?u32 = switch (end) {
            .ack, .dead_letter => null,
            .nack, .reap => 3,
            .release, .release_delay => 2,
        };
        try testing.expectEqual(@as(?Status, switch (end) {
            .ack => null,
            .dead_letter => .dead,
            else => .ready,
        }), q.status(id));
        const lease = try q.dequeue(.{ .visibility_timeout_ns = one_ms });
        try testing.expectEqual(next, if (lease) |l| l.attempt else null);
        // The next lease of the same queue starts uncharged: without a charge
        // of its own a plain release writes nothing again.
        if (lease) |l| {
            var mark = h.sim.ops_seen;
            try q.release(l, .{});
            try testing.expectEqual(@as(usize, 0), opsSince(&h, &mark));
        }
    }
}

test "chargeAttempt: in the same queue the charge ends with its lease" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    _ = try q.enqueue("t", "p", .{ .max_attempts = 9 });
    for ([_]bool{ true, false }) |by_nack| {
        const lease = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try q.chargeAttempt(lease);
        if (by_nack) try q.nack(lease, .{ .backoff_ns = 0 }) else try q.release(lease, .{});
        const again = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqual(@as(u32, 2), again.attempt);
        var mark = h.sim.ops_seen;
        try q.release(again, .{});
        try testing.expectEqual(@as(usize, 0), opsSince(&h, &mark));
    }
}

test "chargeAttempt: a storage failure leaves the job leased and unchanged" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    const id = id: {
        var q = try h.openQueue();
        defer q.close();
        const id = try q.enqueue("t", "p", .{ .max_attempts = 1 });
        const lease = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        h.sim.ops_until_crash = 0;
        try testing.expectError(error.Crashed, q.chargeAttempt(lease));
        try testing.expectEqual(@as(?Status, .leased), q.status(id));
        try testing.expectEqual(@as(usize, 0), q.deadLetterCount());
        // Not charged, so giving it back writes nothing and works.
        try q.release(lease, .{});
        try testing.expectEqual(@as(?Status, .ready), q.status(id));
        break :id id;
    };
    h.sim.reboot();
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(?Status, .ready), q.status(id));
    try testing.expectEqual(@as(u32, 1), (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?.attempt);
}

test "nack dead_letter: dead at once with the real attempt count, and requeueDead brings it back" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    const id = id: {
        var q = try h.openQueue();
        defer q.close();
        const id = try q.enqueue("t", "p", .{ .max_attempts = 5 });
        try q.nack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{ .backoff_ns = 0 });
        try q.nack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{ .backoff_ns = 0, .dead_letter = true });
        try testing.expectEqual(@as(?Status, .dead), q.status(id));
        break :id id;
    };
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(?Status, .dead), q.status(id));
    const dl = try q.deadLetterList(testing.allocator);
    defer Queue.freeDeadLetterList(testing.allocator, dl);
    try testing.expectEqual(@as(u32, 2), dl[0].attempts);
    try testing.expect(try q.requeueDead(id, .{}));
    try testing.expectEqual(@as(u32, 1), (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?.attempt);
}

test "nextRunAt: the earliest scheduled job, never a cancelled one, never the past after an empty dequeue" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(?i64, null), q.nextRunAt());

    const base = h.wall.ns;
    const first = try q.enqueue("t", "1", .{ .run_at = base + 10 });
    const second = try q.enqueue("t", "2", .{ .run_at = base + 20 });
    _ = try q.enqueue("t", "3", .{ .run_at = base + 30 });
    try testing.expectEqual(@as(?i64, base + 10), q.nextRunAt());
    // Tombstones: both cancelled entries are dropped, not reported.
    try testing.expect(try q.cancel(first));
    try testing.expect(try q.cancel(second));
    try testing.expectEqual(@as(?i64, base + 30), q.nextRunAt());

    // A visible job is not a scheduled one once a dequeue has looked.
    _ = try q.enqueue("t", "now", .{ .partition = "held" });
    try testing.expectEqual(@as(?i64, base), q.nextRunAt());
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = one_ms, .exclude = &.{"held"} })) == null);
    try testing.expectEqual(@as(?i64, base + 30), q.nextRunAt());

    h.wall.ns = base + 30;
    const three = (try q.dequeue(.{ .visibility_timeout_ns = one_ms, .partition = "" })).?;
    try testing.expectEqual(@as(?i64, null), q.nextRunAt());
    try q.nack(three, .{ .backoff_ns = 7 });
    try testing.expectEqual(@as(?i64, base + 37), q.nextRunAt());
}

test "Options.store reaches the store: a small max_file_size splits the log, and a reopen without it reads all" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    {
        var q = try Queue.open(testing.allocator, h.sim.storage(), "jq", .{
            .wall_clock = h.wall.clock(),
            .mono_clock = h.mono.clock(),
            .store = .{ .max_file_size = 256 },
        });
        defer q.close();
        for (0..10) |_| _ = try q.enqueue("t", "0123456789", .{});
        const files = try q.db.fileStats(testing.allocator);
        defer testing.allocator.free(files);
        try testing.expect(files.len > 1);
    }
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(usize, 10), q.readyCount());
}

test "keys outside j/ and m/ are the caller's: a reopen keeps them and ignores them" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "p", .{});
        try q.db.put("w/cron/nightly", "state");
    }
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqual(@as(usize, 1), q.totalCount());
    const v = (try q.db.get(testing.allocator, "w/cron/nightly")).?;
    defer testing.allocator.free(v);
    try testing.expectEqualStrings("state", v);
}

// ── excluded job types ───────────────────────────────────────────────────────

test "dequeue exclude_types: the best of the other types, also from the same partition" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    var slow: [1000]JobId = undefined;
    for (&slow) |*id| id.* = try q.enqueue("slow", "s", .{ .partition = "p", .priority = .high });
    const f1 = try q.enqueue("fast", "f", .{ .partition = "p" });
    const f2 = try q.enqueue("fast", "f", .{ .partition = "o", .priority = .low });
    const vt = one_ms;
    try testing.expectEqual(f1, (try q.dequeue(.{ .visibility_timeout_ns = vt, .exclude_types = &.{ "slow", "none" } })).?.id);
    try testing.expectEqual(f2, (try q.dequeue(.{ .visibility_timeout_ns = vt, .exclude_types = &.{"slow"} })).?.id);
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = vt, .exclude_types = &.{ "slow", "fast" } })) == null);
    // The excluded jobs were not touched: all of them still in their heap.
    try testing.expectEqual(@as(usize, 1000), q.parts.getPtr("p").?.groups.items[0].heap.len());
    try testing.expect(q.hasReady("slow"));
    try testing.expect(!q.hasReady("fast"));
    try testing.expectEqual(slow[0], (try q.dequeue(.{ .visibility_timeout_ns = vt })).?.id);
    // A partition filter and an excluded partition together with a type.
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = vt, .partition = "p", .exclude_types = &.{"slow"} })) == null);
    try testing.expect((try q.dequeue(.{ .visibility_timeout_ns = vt, .exclude = &.{"p"} })) == null);
}

test "names of types and partitions that come and go leave nothing behind" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    for (0..200) |i| {
        var nb: [16]u8 = undefined;
        var pb: [16]u8 = undefined;
        const name = try std.mem.print(&nb, "type-{d}", .{i});
        const part = try std.mem.print(&pb, "part-{d}", .{i % 7});
        const a = try q.enqueue(name, "", .{ .partition = part });
        _ = try q.enqueue(name, "", .{ .partition = "fixed", .run_at = h.wall.ns });
        // One is cancelled while visible: its entry goes when it is reached.
        _ = try q.dequeue(.{ .visibility_timeout_ns = one_ms, .exclude_types = &.{name} });
        _ = try q.cancel(a);
        try q.ack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?);
        while (try q.dequeue(.{ .visibility_timeout_ns = one_ms })) |l| try q.ack(l);
        try testing.expectEqual(@as(usize, 0), q.types.count());
        try testing.expectEqual(@as(usize, 0), q.parts.count());
    }
}

/// The order of one heap for each partition, kept as plain lists: what the
/// queue did before types had groups of their own.
const OrderModel = struct {
    const Item = struct { id: JobId, part: u8, ty: u8, pri: u8, run_at: i64, visible: bool = false, leased: bool = false };
    items: std.ArrayListUnmanaged(Item) = .empty,
    credit: [part_names.len]i64 = @splat(0),

    const part_names = [_][]const u8{ "", "a", "b", "c" };
    const type_names = [_][]const u8{ "t0", "t1", "t2", "t3" };

    fn better(a: Item, b: Item) bool {
        return if (a.pri != b.pri) a.pri > b.pri else @backingInt(a.id) < @backingInt(b.id);
    }

    fn take(m: *OrderModel, wall: i64, part_filter: ?u8, ex_parts: u4, ex_types: u4, weights: ?[part_names.len]u32) ?JobId {
        for (m.items.items) |*i| {
            if (!i.leased and i.run_at <= wall) i.visible = true;
        }
        var head: [part_names.len]?usize = @splat(null);
        for (m.items.items, 0..) |i, n| {
            if (!i.visible or ex_parts >> @intCast(i.part) & 1 != 0 or ex_types >> @intCast(i.ty) & 1 != 0) continue;
            if (part_filter) |p| if (p != i.part) continue;
            if (head[i.part] == null or better(i, m.items.items[head[i.part].?])) head[i.part] = n;
        }
        var win: ?usize = null;
        var total: i64 = 0;
        for (head, 0..) |h, p| {
            const n = h orelse continue;
            if (weights == null or part_filter != null) {
                if (win == null or better(m.items.items[n], m.items.items[win.?])) win = n;
                continue;
            }
            const w = weights.?[p];
            if (w == 0) continue;
            total += w;
            m.credit[p] += w;
            const cur = if (win) |x| m.credit[m.items.items[x].part] else std.math.minInt(i64);
            if (win == null or m.credit[p] > cur or (m.credit[p] == cur and better(m.items.items[n], m.items.items[win.?]))) win = n;
        }
        const n = win orelse return null;
        const got = &m.items.items[n];
        const p = got.part;
        m.credit[p] -= total;
        got.leased = true;
        got.visible = false;
        for (m.items.items) |i| {
            if (i.visible and i.part == p) break;
        } else m.credit[p] = 0; // the partition ran dry
        return got.id;
    }
};

test "model: the order of leases is that of one heap per partition, with and without exclusion" {
    const gpa = testing.allocator;
    const M = OrderModel;
    var differs: usize = 0;
    var taken: usize = 0;
    for (0..40) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const r = prng.random();
        const weighted = seed % 2 == 0;
        var h: Harness = undefined;
        h.init();
        defer h.deinit();
        var q = try h.openQueue();
        defer q.close();
        var m: M = .{};
        defer m.items.deinit(gpa);
        var leases: std.ArrayListUnmanaged(Lease) = .empty;
        defer leases.deinit(gpa);
        for (0..400) |_| switch (r.uintLessThan(u8, 10)) {
            0...3 => {
                const part = r.uintLessThan(u8, M.part_names.len);
                const ty = r.uintLessThan(u8, M.type_names.len);
                const pri = r.uintLessThan(u8, 4);
                const run_at = h.wall.ns + if (r.boolean()) 0 else r.intRangeLessThan(i64, 0, 3 * one_ms);
                const id = try q.enqueue(M.type_names[ty], "", .{ .partition = M.part_names[part], .priority = @fromBackingInt(@intCast(pri)), .run_at = run_at });
                try m.items.append(gpa, .{ .id = id, .part = part, .ty = ty, .pri = pri, .run_at = run_at });
            },
            4...6 => {
                const ex_parts: u4 = if (r.uintLessThan(u8, 4) == 0) r.int(u4) else 0;
                const ex_types: u4 = if (r.uintLessThan(u8, 3) == 0) r.int(u4) else 0;
                const filter: ?u8 = if (r.uintLessThan(u8, 8) == 0) r.uintLessThan(u8, M.part_names.len) else null;
                var w: [M.part_names.len]u32 = undefined;
                var pw: [M.part_names.len]PartitionWeight = undefined;
                for (&w, &pw, M.part_names, 0..) |*x, *y, name, i| {
                    x.* = @intCast(i); // "" 0, a 1, b 2, c 3
                    y.* = .{ .partition = name, .weight = x.* };
                }
                var ex_p: [M.part_names.len][]const u8 = undefined;
                var ex_t: [M.type_names.len][]const u8 = undefined;
                var np: usize = 0;
                var nt: usize = 0;
                for (M.part_names, 0..) |name, i| if (ex_parts >> @intCast(i) & 1 != 0) {
                    ex_p[np] = name;
                    np += 1;
                };
                for (M.type_names, 0..) |name, i| if (ex_types >> @intCast(i) & 1 != 0) {
                    ex_t[nt] = name;
                    nt += 1;
                };
                if (ex_types != 0) {
                    var other: M = .{ .items = try m.items.clone(gpa), .credit = m.credit };
                    defer other.items.deinit(gpa);
                    var same: M = .{ .items = try m.items.clone(gpa), .credit = m.credit };
                    defer same.items.deinit(gpa);
                    const a = other.take(h.wall.ns, filter, ex_parts, 0, if (weighted) w else null);
                    const b = same.take(h.wall.ns, filter, ex_parts, ex_types, if (weighted) w else null);
                    differs += @intFromBool(!std.meta.eql(a, b));
                }
                const want = m.take(h.wall.ns, filter, ex_parts, ex_types, if (weighted) w else null);
                const got = try q.dequeue(.{
                    .visibility_timeout_ns = 1 << 62,
                    .partition = if (filter) |f| M.part_names[f] else null,
                    .exclude = ex_p[0..np],
                    .exclude_types = ex_t[0..nt],
                    .weights = if (weighted) &pw else &.{},
                });
                try testing.expectEqual(want, if (got) |l| l.id else null);
                if (got) |l| {
                    try leases.append(gpa, l);
                    taken += 1;
                }
            },
            7 => if (leases.items.len != 0) {
                const l = leases.swapRemove(r.uintLessThan(usize, leases.items.len));
                const n = for (m.items.items, 0..) |i, n| {
                    if (i.id == l.id) break n;
                } else return error.TestUnexpectedResult;
                if (r.boolean()) {
                    try q.ack(l);
                    _ = m.items.swapRemove(n);
                } else {
                    try q.release(l, .{});
                    m.items.items[n].leased = false;
                }
            },
            // A cancelled entry stays in its heap until reached, which would
            // show in the credits: only without weights.
            8 => if (!weighted and m.items.items.len != 0) {
                const n = r.uintLessThan(usize, m.items.items.len);
                if (!m.items.items[n].leased) {
                    try testing.expect(try q.cancel(m.items.items[n].id));
                    _ = m.items.swapRemove(n);
                }
            },
            else => h.wall.advance(r.uintLessThan(u64, one_ms)),
        };
    }
    // The exclusion changed what was served often enough to matter.
    try testing.expect(taken > 2000);
    try testing.expect(differs > 100);
}

// ── the text of the last error ───────────────────────────────────────────────

fn expectDeadError(q: *Queue, want: []const u8) !void {
    const dl = try q.deadLetterList(testing.allocator);
    defer Queue.freeDeadLetterList(testing.allocator, dl);
    try testing.expectEqual(@as(usize, 1), dl.len);
    try testing.expectEqualStrings(want, dl[0].last_error);
}

test "last error: kept with the job, replaced by each nack, shown in the dead letter after a reopen" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var id: JobId = undefined;
    {
        var q = try h.openQueue();
        defer q.close();
        id = try q.enqueue("t", "body", .{ .max_attempts = 3, .unique_key = "k", .unique_ttl_ns = 1000 * one_ms });
        try q.nack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{ .backoff_ns = 0, .last_error = "first" });
        // A lease that runs out and a release leave the text.
        _ = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        h.mono.advance(2 * one_ms);
        try testing.expectEqual(@as(usize, 1), try q.reapExpiredLeases());
        const l = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try q.release(l, .{ .delay_ns = 1 });
        h.wall.advance(1);
    }
    {
        var q = try h.openQueue();
        defer q.close();
        try testing.expectEqualStrings("first", q.jobs.get(@backingInt(id)).?.last_error);
        const l = (try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?;
        try testing.expectEqualStrings("body", l.payload);
        // A storage failure keeps the old text and the lease.
        h.sim.ops_until_crash = 0;
        if (q.nack(l, .{ .last_error = "not written" })) |_| return error.TestUnexpectedResult else |_| {}
        try testing.expectEqualStrings("first", q.jobs.get(@backingInt(id)).?.last_error);
    }
    h.sim.reboot();
    {
        var q = try h.openQueue();
        defer q.close();
        try q.nack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{ .dead_letter = true, .last_error = "second" });
        try expectDeadError(&q, "second");
    }
    var q = try h.openQueue();
    defer q.close();
    try expectDeadError(&q, "second");
    try testing.expect(try q.requeueDead(id, .{}));
    try testing.expectEqualStrings("second", q.jobs.get(@backingInt(id)).?.last_error);
    try testing.expectEqual(@as(?JobId, id), q.findUnique("k"));
    // A failure that says nothing clears it, and the record is version 3 again.
    try q.nack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{ .backoff_ns = 0 });
    var kb: [24]u8 = undefined;
    const rec = (try q.db.get(testing.allocator, jobKey(&kb, @backingInt(id)))).?;
    defer testing.allocator.free(rec);
    try testing.expectEqual(rec_version_unique_ttl, rec[0]);
}

test "last error: cut to 512 bytes at a character boundary" {
    const a: [max_error_len]u8 = @splat('a');
    try testing.expectEqualStrings(&a, cutError(&a));
    try testing.expectEqualStrings(&a, cutError(a ++ "b"));
    // A two-byte and a four-byte character across the limit are left out whole.
    try testing.expectEqualStrings(a[0..511], cutError(a[0..511] ++ "é"));
    try testing.expectEqualStrings(a[0..509], cutError(a[0..509] ++ "\u{1F600}"));
    try testing.expectEqual(@as(usize, 512), cutError(a[0..508] ++ "\u{1F600}xyz").len);
    // Not UTF-8 at all: no more than three bytes are given up.
    const junk: [600]u8 = @splat(0x80);
    try testing.expectEqual(@as(usize, 509), cutError(&junk).len);

    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var q = try h.openQueue();
    defer q.close();
    _ = try q.enqueue("t", "x", .{ .max_attempts = 1 });
    try q.nack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{ .last_error = a[0..511] ++ "é and more" });
    try expectDeadError(&q, a[0..511]);
}

test "last error: records of the older versions open, a damaged version-4 record is refused" {
    var h: Harness = undefined;
    h.init();
    defer h.deinit();
    var good: [128]u8 = undefined;
    var len: usize = 0;
    {
        var q = try h.openQueue();
        defer q.close();
        _ = try q.enqueue("t", "x", .{ .max_attempts = 2 });
        try q.nack((try q.dequeue(.{ .visibility_timeout_ns = one_ms })).?, .{ .backoff_ns = 0, .last_error = "boom" });
        const rec = (try q.db.get(testing.allocator, "j/1")).?;
        defer testing.allocator.free(rec);
        try testing.expectEqual(rec_version_error, rec[0]);
        len = rec.len;
        @memcpy(good[0..len], rec);
    }
    const Damage = struct { at: usize, bytes: []const u8, cut: usize = 0 };
    for ([_]Damage{
        .{ .at = 43, .bytes = &.{ 0, 0 } }, // no text in a version-4 record
        .{ .at = 43, .bytes = &.{ 1, 2 } }, // 513
        .{ .at = 43, .bytes = &.{ 5, 0 } }, // longer than the record
        .{ .at = 35, .bytes = &.{1} }, // a deadline without a key
        .{ .at = 42, .bytes = &.{0x80} }, // a negative deadline
        .{ .at = 0, .bytes = &.{5} }, // no such version
        .{ .at = 0, .bytes = &.{4}, .cut = 1 },
    }) |d| {
        var bad = good;
        @memcpy(bad[d.at..][0..d.bytes.len], d.bytes);
        {
            var db = try kv.Db.open(testing.allocator, h.sim.storage(), "jq", .{});
            defer db.close();
            try db.put("j/1", bad[0 .. len - d.cut]);
        }
        try testing.expectError(Error.CorruptRecord, h.openQueue());
    }
    var db = try kv.Db.open(testing.allocator, h.sim.storage(), "jq", .{});
    try db.put("j/1", good[0..len]);
    db.close();
    var q = try h.openQueue();
    defer q.close();
    try testing.expectEqualStrings("boom", q.jobs.get(1).?.last_error);
}
