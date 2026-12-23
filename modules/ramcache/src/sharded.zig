// SPDX-License-Identifier: MIT

//! `ramcache.Sharded` — the internally-synchronized ("threadsafe") face of this
//! module, built *alongside* `Cache`, never inside it.
//!
//! ## Why a wrapper and not a lock on `Cache`
//!
//! `Cache` is `.single_owner` on purpose: no lock, no atomics, no memory
//! barriers on the hit path. Five modules in this repo (`idempotency`,
//! `writebehind`, `pagecache`, `readthrough`, `sessions`) own an instance from
//! one thread and would pay for a lock they never need. So the shared-access
//! story is a separate type: `Sharded` holds **N independent `Cache`
//! instances**, each behind its own spinlock, and picks one by hashing the key.
//! `Cache` itself is byte-for-byte unchanged.
//!
//! ## Safety argument (structural, not empirical)
//!
//!   1. Every field of a shard's `Cache` is touched only between
//!      `lockAcquire(&shard.lock)` and `shard.lock.unlock()`. No method on this
//!      type hands out a `*Cache`, a `*Shard`, or anything reachable from one
//!      (Zig has no field privacy, so "reach into `.shards` yourself" remains
//!      physically possible and is simply outside the contract — as it is for
//!      every lock-protected struct in this repo).
//!   2. Nothing derived from a `Cache` outlives its critical section. In
//!      particular no method returns a slice into cache storage (see the value
//!      handoff section) — the only slices that leave are copies the caller
//!      owns or the caller's own buffer.
//!   3. A key maps to exactly one shard, by a pure function of the key bytes
//!      (`shardIndex`), and no entry is ever moved between shards. So two
//!      shards never share a byte of state.
//!   4. No operation ever holds two shard locks at once. The aggregate
//!      operations (`stats`, `clear`, `drainDirty`) walk the shards
//!      **sequentially**, taking and releasing one lock at a time.
//!
//! (1)+(2) give each shard a serialized single owner, which is exactly the
//! contract `Cache` was written against, so every `Cache` invariant carries
//! over per shard. (3) means correctness composes across shards. (4) means
//! there is no lock order to get wrong, hence no deadlock between shards.
//!
//! ## Value handoff — why `get` does NOT mirror `Cache.get`
//!
//! `Cache.get` returns a slice **borrowing** the cache's own storage, valid
//! until that key is next replaced, evicted or cleared. That contract cannot
//! be honoured concurrently: the instant this type released the shard lock,
//! another thread could evict or overwrite the entry and free the bytes under
//! the caller's slice. Mirroring the signature would produce an API that looks
//! identical and corrupts memory under load, so it is deliberately not
//! offered. The signatures here differ, so single-owner code copied across
//! fails to *compile* rather than failing at runtime.
//!
//! Two safe handoffs are offered, both of which finish copying before the lock
//! is released:
//!
//!   * `getBuf(key, …, buf)` — copies into a caller-supplied buffer and
//!     returns a `GetResult`. Zero allocation; the default.
//!   * `get(key, …)` — returns an allocator-owned copy, released with `free`.
//!     For callers who do not know a bound on the value size.
//!
//! Rejected alternatives:
//!
//!   * *Return the borrowed slice and document "copy it fast".* Unfixable —
//!     the window is not the caller's to control. This is the bug this section
//!     exists to prevent.
//!   * *A `withValue(key, cb)` callback invoked while the shard lock is held*
//!     (the zero-copy option; `readthrough.ifCached` does exactly this over
//!     its single global lock). Dropped because `getBuf` already delivers the
//!     zero-allocation hit path without running caller code under a
//!     non-reentrant spinlock, where a callback that touches this same cache
//!     hangs the process. Every under-lock callback is a deadlock surface;
//!     this type keeps exactly one (`drainDirty`), where it is unavoidable.
//!
//! ## Eviction is per-shard — this is NOT a sharded view of one cache
//!
//! Every piece of W-TinyLFU state is per shard: the admission gate, the
//! Count-Min Sketch, the doorkeeper, the aging counter and the recency
//! ordering. Consequences, stated plainly:
//!
//!   * **Admission quality drops.** Each sketch sees ~1/N of the traffic, so
//!     its frequency estimates are built from N× fewer samples and the aging
//!     window (~10× the *per-shard* capacity) turns over on a shorter history.
//!     A key that is globally hot but spread thin is judged only against its
//!     own shard's population.
//!   * **The caps are divided, not shared.** `max_entries` and `max_bytes`
//!     are floor-divided by the shard count; each shard enforces its slice
//!     independently. So a hot shard evicts while a cold one still has room,
//!     and the achievable occupancy is below the nominal cap whenever the key
//!     distribution is uneven. Because of the floor division the *effective*
//!     aggregate cap is `N × (cap / N)`, i.e. rounded down to a multiple of N,
//!     never above what the caller asked for.
//!   * **The single-item limit tightens.** `Cache` refuses a value larger than
//!     `max_bytes`; here the bar is `max_bytes / N`.
//!   * The shard count is rounded **up** to a power of two, then clamped down
//!     so no shard gets a zero cap (see `init`). Ask for more shards than
//!     `max_entries` and you get fewer shards, not empty ones.
//!
//! One hash per key per operation (2026-10-25; was three to five): the shard
//! is picked from bits 32 and up of the key's `Cache.Key` hash under this
//! instance's seed, and the same hash goes on into the shard's map and
//! sketch. The bits are disjoint by construction: the map indexes its slots
//! with the low bits (a shard's map stays below 2^32 slots) and keeps the
//! top 7 as fingerprints, and the sketch re-mixes the hash (`hashPair`)
//! before taking any bit. Taking the shard from the low bits instead would
//! confine each shard's keys to 1/N of its map's slots; seeding the shard
//! hash and the sketch hash alike without the re-mix would confine them to
//! 1/N of the doorkeeper's index space. A test pins both spreads.
//!
//! ## Adversarial key distribution — a liveness problem, not a hashing one
//!
//! `Cache`'s threat model says attacker-chosen keys are out of scope. Its hash
//! is Wyhash, and a seed does not keep a peer out: some keys collide under
//! every seed, so every lookup, insert and eviction among them walks all of
//! them (up to `max_entries`), and a loader behind the cache waits on that.
//! That reasoning does **not** carry over to this type, and it must not be
//! read as if it did. Here the same input picks a *lock*. Keys ground to land
//! on one shard cost:
//!
//!   * usable capacity — the other N−1 shards stay empty, so the cache holds
//!     `cap / N`; and
//!   * every writer thread queueing on one lock, making `Sharded` no better
//!     than a single global mutex in that state (and, with a purely spinning
//!     waiter, considerably worse — see `lockAcquire`).
//!
//! Two things answer it, and the second is the load-bearing one:
//!
//!   1. The shard seed is **per instance**, not a public constant, so the
//!      preimage of a shard cannot be ground out offline from the source. See
//!      `deriveSeed` for the honest limits of that (it is ASLR plus a counter,
//!      not a keyed MAC).
//!   2. `lockAcquire` yields after a bounded spin, so the funnelled case
//!      degrades to queueing rather than to N cores spinning at 100 % across
//!      an eviction loop, an allocation or a caller callback. This holds even
//!      if the seed is known — which, with no field privacy in the language,
//!      is the assumption to design against.
//!
//! ## Aggregate operations are not atomic across shards
//!
//! `stats`, `clear` and `drainDirty` take one lock at a time, so a concurrent
//! writer can change a shard that was already visited (or one not yet
//! reached). What each does guarantee:
//!
//!   * `stats` — a per-shard-consistent, globally **approximate** snapshot.
//!     Each shard's counters are read atomically with respect to that shard,
//!     the sum is not atomic with respect to the whole cache. The lifetime
//!     counters (`hits`/`misses`/`evictions`/`expired`/`admissions`/
//!     `rejections`) are monotonic, so the returned sum lies between the true
//!     aggregate at the moment the first shard was read and the true aggregate
//!     at the moment the last shard was read. `entries`/`bytes` are not
//!     monotonic and get no such bound — they are a mix of readings taken at
//!     different instants and may correspond to no state the cache was ever
//!     in. Fine for metrics, not a basis for an equality assertion in a live
//!     system.
//!   * `clear` — every entry that was present in shard *i* when shard *i*'s
//!     lock was taken is gone. It does **not** guarantee the cache was ever
//!     observably empty: a writer can repopulate shard 0 while shard 5 is
//!     still being cleared.
//!   * `drainDirty` — visits every entry that was dirty in shard *i* when
//!     shard *i*'s lock was taken, exactly once. Entries dirtied after their
//!     shard was visited are simply seen by the next sweep.
//!
//! ## `on_evict` becomes a concurrent callback — a contract change
//!
//! With `Cache`, `on_evict` fires on the one owning thread. Here it fires from
//! **whichever thread** triggered the removal (a `put` that evicted, a `get`
//! that lazily dropped a stale entry, a `clear`), while that shard's lock is
//! held. Therefore the hook:
//!
//!   * must be thread-safe and re-entrant across threads — several shards can
//!     fire it simultaneously;
//!   * **must not call any method on this `Sharded`.** Re-entering the same
//!     shard on a non-reentrant spinlock would be a hard hang; a call that
//!     reaches the held lock is caught once it has to wait for it and panics
//!     with a message naming the cause (`cb_lock`). Methods reaching a
//!     *different*, uncontended shard are not caught and still break the
//!     "one lock at a time" argument, so the rule stands.
//!     (`Cache` documents the same restriction as "unsupported".)
//!   * must stay cheap: it runs inside a critical section shared by every key
//!     that hashes to that shard.
//!   * **must not suspend in a `std.Io`** (file or socket I/O, a sleep) when
//!     the cache is shared by tasks of an `Io` that runs several of them on
//!     one thread (`std.Io.Evented`, a simulator): the shard lock waits by
//!     spinning and thread-yielding, never through the `Io`, so a waiter on
//!     the same thread would never let the suspended holder resume. The same
//!     holds for the `drainDirty` callback.
//!
//! Its `key`/`value` slices are valid only for the duration of the call —
//! unchanged from `Cache`, and for the same reason.
//!
//! ## Write-behind seam — preserved, with one addition
//!
//! `isDirty` / `markClean` / `drainDirty` / `on_evict` are all here and mean
//! what they mean on `Cache`, per shard. Two things are genuinely different
//! and cannot be papered over:
//!
//!   * `drainDirty`'s callback runs with the shard lock held and therefore
//!     **must not call back into this `Sharded`** — including `markClean`,
//!     which `Cache.drainDirty` explicitly permits. Copy what you need and act
//!     after the sweep returns.
//!   * Doing exactly that opens a race `Cache` does not have: between
//!     observing a dirty value and calling `markClean(key)`, another thread
//!     can `put` a *newer* value, and the late `markClean` would clear the
//!     dirty bit of a write that was never persisted — a silently lost write.
//!     `markCleanIf(key, flushed_value)` closes it: it clears the bit only if
//!     the stored value still equals the bytes that were persisted.
//!
//! ## Read-through — `getOrLoad`
//!
//! `getOrLoad` is the stampede guard: on a miss exactly one caller per key runs
//! the caller's `Loader` (with no shard lock held), everyone else who asks for
//! that key meanwhile waits for it and receives a copy of the same value or
//! the same error. The in-flight table is per shard and guarded by the shard
//! lock, so it adds no lock and no lock order: the lock is taken twice by the
//! leader (register, publish) and once by a waiter, never across the load.
//! Waiters wait the way lock waiters do (spin, then yield) and are released by
//! an atomic flag, so a long load keeps its waiters yielding, not spinning.
//!
//! ## Requirements on the caller
//!
//! The allocator is shared by all shards and is used from every calling
//! thread (including inside `get`, which allocates the returned copy while
//! holding a shard lock) — it **must be thread-safe**. `init`/`deinit` are
//! not synchronized against anything: like any constructor/destructor, they
//! run before the first and after the last concurrent access.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;

const root = @import("root.zig");
const Cache = root.Cache;
const Stats = root.Stats;
const OnEvictFn = root.OnEvictFn;
const DirtyFn = root.DirtyFn;
const Loader = root.Loader;
const LoadError = root.LoadError;

/// How many `tryLock` attempts a waiter makes before it starts handing the CPU
/// back. Sized for the uncontended and briefly-contended cases — a lock held
/// for a hash lookup is released well inside this — so the fast path pays no
/// syscall, while a lock held across an eviction loop, an allocation or a
/// caller callback falls through to yielding within microseconds.
const spin_budget: u32 = 64;

/// Test-only: how many times a waiter handed the CPU back instead of spinning.
/// Not compiled into non-test builds (see `lockAcquire`).
var yields_observed: std.atomic.Value(u64) = .init(0);

/// Acquire a shard lock: a bounded `spinLoopHint` spin, then yield.
///
/// The repo's plain `while (!m.tryLock()) spinLoopHint();` idiom (`idempotency`,
/// `ratelimit`, `metrics`, `readthrough`) is deliberately NOT used here, and the
/// difference is not stylistic. Those guard a handful of instructions. This
/// type's critical sections are open-ended by design and documented as such:
/// `put` runs an eviction loop plus the caller's `on_evict`, `get` allocates
/// under the lock, `clear` frees a whole shard and fires N callbacks,
/// `drainDirty` runs an arbitrary caller callback over every dirty entry.
///
/// A non-yielding waiter on a critical section of that length burns a whole
/// core for the whole callback. Sharding is supposed to make that rare, but the
/// shard a key lands in is chosen by a hash of the key — so a caller that takes
/// keys from outside (a session id, a cache key built from a request path) can
/// be fed a key set that funnels onto one shard. In that state every writer
/// spins on the same lock and `Sharded` is strictly *worse* than one global
/// mutex: same serialization, plus N cores pinned at 100 %. Yielding turns that
/// from a CPU meltdown into ordinary queueing — throughput drops to one shard's
/// worth, and the rest of the machine keeps being scheduled.
fn lockAcquire(m: *std.atomic.Mutex) void {
    var spins: u32 = 0;
    while (!m.tryLock()) {
        if (spins < spin_budget) {
            spins += 1;
            std.atomic.spinLoopHint();
        } else {
            // A contended lock that THIS thread already holds (it is inside
            // that shard's `on_evict` / `drainDirty` callback) can never be
            // acquired: a self-deadlock. Checked only here, past the spin
            // budget, so the uncontended path pays nothing for it.
            if (cb_lock == m) @panic("ramcache.Sharded: a method was called from inside an on_evict/drainDirty callback of the same shard (self-deadlock)");
            if (builtin.is_test) _ = yields_observed.fetchAdd(1, .monotonic);
            std.Thread.yield() catch std.atomic.spinLoopHint();
        }
    }
}

/// The shard lock whose `on_evict` / `drainDirty` callback this thread is
/// running right now (set by the trampolines below, which only exist to set
/// it). `lockAcquire` reads it on its contended path to turn a re-entrant call
/// from such a callback into a diagnosed panic instead of a silent hang.
threadlocal var cb_lock: ?*std.atomic.Mutex = null;

/// Per-shard `on_evict` forwarding record: the shard's `Cache` gets
/// `evictTrampoline` with this as its ctx, which marks the thread as inside a
/// callback of `lock` and calls the caller's hook with the caller's ctx.
const EvictHook = struct {
    func: OnEvictFn,
    ctx: ?*anyopaque,
    lock: *std.atomic.Mutex,
};

fn evictTrampoline(ctx: ?*anyopaque, key: []const u8, value: []const u8, dirty: bool, reason: root.EvictReason) void {
    // `ctx` is the `&shard.hook` that `Sharded.init` installed, never null.
    const h: *EvictHook = @ptrCast(@alignCast(ctx.?));
    const prev = cb_lock;
    cb_lock = h.lock;
    defer cb_lock = prev;
    h.func(h.ctx, key, value, dirty, reason);
}

/// `drainDirty` forwarding record, on the caller's stack for one sweep.
const DirtyHook = struct {
    func: DirtyFn,
    ctx: ?*anyopaque,
    lock: *std.atomic.Mutex,
};

fn dirtyTrampoline(ctx: ?*anyopaque, key: []const u8, value: []const u8) void {
    // `ctx` is the `&hook` `Sharded.drainDirty` passed, never null.
    const h: *DirtyHook = @ptrCast(@alignCast(ctx.?));
    const prev = cb_lock;
    cb_lock = h.lock;
    defer cb_lock = prev;
    h.func(h.ctx, key, value);
}

/// Wait for a flag with the shard lock's discipline: a bounded spin, then
/// `Thread.yield`.
fn waitFor(flag: *const std.atomic.Value(bool)) void {
    var spins: u32 = 0;
    while (!flag.load(.acquire)) {
        if (spins < spin_budget) {
            spins += 1;
            std.atomic.spinLoopHint();
        } else {
            waitYield();
        }
    }
}

fn waitYield() void {
    std.Thread.yield() catch std.atomic.spinLoopHint();
}

pub const Sharded = struct {
    /// Tunables, fixed at `init`. `max_bytes`/`max_entries` are **aggregate**
    /// budgets — see the per-shard division in the module doc.
    pub const Options = struct {
        /// Aggregate cap on stored value bytes; each shard enforces
        /// `max_bytes / shard_count` of it independently.
        max_bytes: usize,
        /// Aggregate cap on entry count; each shard enforces
        /// `max_entries / shard_count` of it independently.
        max_entries: usize,
        /// Requested shard count. Rounded **up** to a power of two, clamped
        /// down to `max_shards` (65536), then clamped down so every shard
        /// keeps a non-zero byte and entry cap.
        /// The useful range is "a few times the number of writer threads";
        /// more shards buy less contention and cost admission quality.
        shards: usize = 16,
        /// Seed for the shard hash. `null` (the default) derives a fresh,
        /// per-instance seed — see `deriveSeed` for what that does and does
        /// not buy. Set it explicitly only when shard placement has to be
        /// reproducible across instances (a test, or a caller with a real
        /// CSPRNG of its own); a hard-coded literal here is a public constant
        /// again, with the funnelling property `deriveSeed` exists to remove.
        shard_seed: ?u64 = null,
        /// Longest key a shard stores, per `Cache.Options.max_key_len`: a
        /// longer key is refused by `put` and misses on `get`. Key bytes are
        /// not counted in `max_bytes`, so this bounds the memory keys can take.
        max_key_len: usize = 4096,
        /// TTL applied by `putDefault`. `<= 0` = never expire by time.
        default_ttl_ns: i64 = 0,
        /// Optional write-behind hook. **Fires from any thread, with a shard
        /// lock held** — see the module doc's contract-change section.
        on_evict: ?OnEvictFn = null,
        /// Opaque pointer handed to every `on_evict` call.
        on_evict_ctx: ?*anyopaque = null,
        /// Time-to-idle, per `Cache.Options.idle_ttl_ns`: an entry not read
        /// for this long expires. Every shard applies it independently.
        idle_ttl_ns: i64 = 0,
        /// Adaptive admission window, per `Cache.Options.adaptive_window`.
        /// Each shard runs its own climber on its own traffic and its own
        /// slice of the capacity (`max_entries / shards`), so a shard under
        /// ~16 entries never moves its window.
        adaptive_window: bool = false,
    };

    /// Outcome of `getBuf`. Deliberately not `?[]const u8`: "the value is
    /// there but does not fit" is a distinct case a caller must handle, and
    /// silently reporting it as a miss would hide a sizing bug behind a
    /// plausible-looking cache miss.
    pub const GetResult = union(enum) {
        /// Absent, TTL-expired or generation-stale (and dropped in passing,
        /// exactly as `Cache.get` does).
        miss,
        /// A hit. The slice is a **prefix of the caller's own buffer**, not
        /// cache storage — it is as valid as that buffer is.
        ok: []const u8,
        /// A hit whose value does not fit `buf`; payload is the value's
        /// length, so the caller can size a buffer and retry. Nothing was
        /// written to `buf`. NOTE: the underlying lookup already happened —
        /// it counted as a hit and refreshed the entry's recency.
        buffer_too_small: usize,
    };

    /// Test-only probe fired from inside `getBuf`'s critical section, handed
    /// the shard lock the caller is holding. `void` outside test builds.
    const CopyProbe = if (builtin.is_test) ?struct {
        func: *const fn (ctx: ?*anyopaque, lock: *std.atomic.Mutex) void,
        ctx: ?*anyopaque,
    } else void;

    /// One independently-locked cache. Cache-line aligned so two shards'
    /// locks never share a line: false sharing between the lock words would
    /// give back exactly the contention sharding exists to remove.
    const Shard = struct {
        lock: std.atomic.Mutex align(std.atomic.cache_line) = .unlocked,
        cache: Cache,
        /// Forwarding record for `Options.on_evict` (see `evictTrampoline`);
        /// undefined-equivalent (never read) when no hook was given.
        hook: EvictHook = undefined,
        /// Loads in progress, by key (`getOrLoad`). Guarded by `lock`. The
        /// `Flight` lives on its leader's stack; the leader removes it from
        /// here before it can go out of scope.
        inflight: std.StringHashMapUnmanaged(*Flight) = .empty,
    };

    /// One in-progress `getOrLoad` of a key: the leader's result, published to
    /// the callers that arrived while it was running.
    ///
    /// Lifetime: it is the leader's stack object. A waiter registers itself in
    /// `waiters` while holding the shard lock *and* while the flight is still
    /// in `inflight`; the leader removes the flight under the same lock, so
    /// after that `waiters` can only fall, and the leader leaves its frame only
    /// once it reads zero. `key` borrows the leader's argument for the same
    /// span; `value`/`err` are written before `done` is released and read only
    /// after it is acquired.
    ///
    /// A caller whose `cur_gen` differs from the flight's replaces it in
    /// `inflight` (`superseded`, under the lock): the old flight still serves
    /// the waiters it already has, but no new ones, and its leader neither
    /// stores its value nor touches `inflight` when it finishes.
    const Flight = struct {
        key: []const u8,
        /// The generation the leader looked the key up at. Only callers with
        /// the same `cur_gen` share this load.
        cur_gen: u64,
        /// Set under the shard lock when a caller with another `cur_gen`
        /// took over the `inflight` slot; read by the leader under the lock.
        superseded: bool = false,
        done: std.atomic.Value(bool) = .init(false),
        waiters: std.atomic.Value(u32) = .init(0),
        err: ?LoadError = null,
        value: []const u8 = &.{},
        /// The leader's thread, so a loader that re-enters `getOrLoad` for
        /// this key on its own thread is told so instead of waiting for itself.
        leader: std.Thread.Id,
    };

    /// Ceiling on the shard count (`Options.shards`), applied after the
    /// power-of-two rounding.
    pub const max_shards: usize = 65536;

    /// Base seed, distinct from a standalone `Cache`'s default
    /// (`Options.hash_seed`, `0x2545F4914F6CDD1D`). This is only the *base* —
    /// the live seed is this mixed with per-instance entropy by `deriveSeed`.
    const shard_seed_base: u64 = 0x9AE16A3B2F90404F;

    /// Process-wide instance counter, so two caches built back to back get
    /// different seeds even if the allocator hands back the same address.
    var seed_counter: std.atomic.Value(u64) = .init(0);

    /// Derive this instance's shard-hash seed.
    ///
    /// **What this fixes.** With a public compile-time seed over an unkeyed
    /// hash, the preimage of any shard is computable *offline*: read the
    /// constant out of the source, grind keys, and every request you send lands
    /// on shard 0. Usable capacity collapses to 1/N and every writer piles onto
    /// one lock. Mixing in the shards allocation's address (ASLR) and an
    /// instance counter means the attacker would have to solve that puzzle
    /// against a seed it does not know, per process.
    ///
    /// **What this is not.** Not a keyed MAC and not a secret. `ramcache` is
    /// `platform = .any` and takes no `Io`, so there is no portable syscall
    /// entropy to draw on; ASLR plus a counter is what is available without
    /// making the module Linux-only. And Zig has no field privacy — `sc.seed`
    /// is right there for anything already inside the process. So this raises
    /// the cost of the attack rather than closing it, which is exactly why it
    /// is not the load-bearing half of the fix: `lockAcquire` is. Even with the
    /// seed fully known, a funnelled key set now costs one shard's throughput
    /// instead of pinning every core.
    fn deriveSeed(anchor: usize) u64 {
        var mix: [16]u8 = undefined;
        std.mem.writeInt(u64, mix[0..8], @as(u64, anchor), .little);
        std.mem.writeInt(u64, mix[8..16], seed_counter.fetchAdd(1, .monotonic), .little);
        return shard_seed_base ^ std.hash.Wyhash.hash(shard_seed_base, &mix);
    }

    alloc: Allocator,
    shards: []Shard,
    mask: u64,
    /// This instance's key-hash seed — `Options.shard_seed` verbatim when
    /// given, otherwise `deriveSeed`'s per-instance value. Every shard's
    /// `Cache` hashes with it too (`Options.hash_seed`), so the one hash that
    /// picks the shard is the one the shard's map and sketch use.
    seed: u64,
    /// The per-shard caps actually handed to each `Cache` — exposed because
    /// they, not `Options`, are what eviction enforces.
    per_shard_max_bytes: usize,
    per_shard_max_entries: usize,
    /// Test-only seam — see `getBuf`. `void` (zero-sized, and the call site is
    /// `comptime`-dead) in every non-test build, so production `Sharded` is
    /// byte-identical to what it was before the seam existed.
    copy_probe: CopyProbe = if (builtin.is_test) null else {},

    /// Allocate and initialize the shards. The shard count is
    /// `ceilPowerOfTwo(options.shards)`, clamped down so that neither
    /// `max_bytes / n` nor `max_entries / n` is zero (asking for 32 shards of
    /// a 4-entry cache gives 4 shards, not 32 shards that can hold nothing).
    /// A power of two lets `shardIndex` mask instead of divide.
    pub fn init(alloc: Allocator, options: Options) Allocator.Error!Sharded {
        const requested = @max(@as(usize, 1), options.shards);
        var n: usize = std.math.ceilPowerOfTwo(usize, requested) catch
            std.math.floorPowerOfTwo(usize, requested); // absurd request: round down instead
        n = @min(n, max_shards);
        if (options.max_entries < n) n = std.math.floorPowerOfTwo(usize, @max(@as(usize, 1), options.max_entries));
        if (options.max_bytes < n) n = std.math.floorPowerOfTwo(usize, @max(@as(usize, 1), options.max_bytes));
        n = @max(@as(usize, 1), n);

        const per_bytes = options.max_bytes / n;
        const per_entries = options.max_entries / n;

        const shards = try alloc.alloc(Shard, n);
        const seed = options.shard_seed orelse deriveSeed(@intFromPtr(shards.ptr));
        for (shards) |*s| {
            s.* = .{
                .cache = Cache.init(alloc, .{
                    .max_bytes = per_bytes,
                    .max_entries = per_entries,
                    .default_ttl_ns = options.default_ttl_ns,
                    .on_evict = if (options.on_evict != null) evictTrampoline else null,
                    .on_evict_ctx = &s.hook,
                    .idle_ttl_ns = options.idle_ttl_ns,
                    .adaptive_window = options.adaptive_window,
                    .hash_seed = seed,
                    .max_key_len = options.max_key_len,
                }),
            };
            if (options.on_evict) |f| s.hook = .{ .func = f, .ctx = options.on_evict_ctx, .lock = &s.lock };
        }
        return .{
            .alloc = alloc,
            .shards = shards,
            .mask = n - 1,
            .seed = seed,
            .per_shard_max_bytes = per_bytes,
            .per_shard_max_entries = per_entries,
        };
    }

    /// Free every shard and the shard array. Not synchronized — the caller
    /// guarantees no concurrent access, as for any destructor.
    pub fn deinit(self: *Sharded) void {
        for (self.shards) |*s| {
            s.inflight.deinit(self.alloc);
            s.cache.deinit();
        }
        self.alloc.free(self.shards);
    }

    /// The shard `key` lives in. A pure function of the key bytes **and this
    /// instance's seed** — which is what makes "no state is shared between
    /// shards" true by construction, and what stops the shard a key lands in
    /// from being computable from the source alone (see `deriveSeed`).
    /// Public because a skewed key distribution is a real operational
    /// question, and `shardStats` is how you answer it.
    pub fn shardIndex(self: *const Sharded, key: []const u8) usize {
        return self.shardOf(self.keyFor(key).hash);
    }

    /// `key` hashed once, as every shard's `Cache.keyFor` would hash it.
    fn keyFor(self: *const Sharded, key: []const u8) Cache.Key {
        return .{ .bytes = key, .hash = std.hash.Wyhash.hash(self.seed, key) };
    }

    /// The shard of a key hash: bits 32 and up (see the module doc for why
    /// not the low ones).
    fn shardOf(self: *const Sharded, hash: u64) usize {
        return @intCast((hash >> 32) & self.mask);
    }

    /// Number of shards actually allocated (may be less than `Options.shards`
    /// asked for — see `init`).
    pub fn shardCount(self: *const Sharded) usize {
        return self.shards.len;
    }

    // ── reads ───────────────────────────────────────────────────────────────

    /// Copy the value for `key` into `buf` if it is present and fresh.
    /// Allocation-free; the whole lookup and copy happen under one shard lock,
    /// so the bytes in `buf` are a coherent snapshot of one stored value and
    /// stay valid however the cache changes afterwards.
    ///
    /// Semantics of `key`/`now_ns`/`cur_gen` are `Cache.get`'s, unchanged: a
    /// TTL-expired or generation-stale entry is dropped in passing, and every
    /// hit records the key in that shard's frequency sketch.
    ///
    /// Deliberately NOT returning a borrowed slice — see the module doc.
    pub fn getBuf(self: *Sharded, key: []const u8, now_ns: i64, cur_gen: u64, buf: []u8) GetResult {
        const k = self.keyFor(key);
        const s = &self.shards[self.shardOf(k.hash)];
        lockAcquire(&s.lock);
        defer s.lock.unlock();
        const borrowed = s.cache.getKey(k, now_ns, cur_gen) orelse return .miss;
        if (borrowed.len > buf.len) return .{ .buffer_too_small = borrowed.len };
        // Test-only probe, fired from *inside* the critical section with the
        // shard's own lock in hand. It exists because "the lock is still held
        // when the copy starts" is the whole safety argument of this method,
        // and the only oracle for it used to be "did a racing thread happen to
        // free the bytes in the window" — measured at 5 red / 4 green over
        // nine runs, i.e. a coin flip dressed as a regression test. See the
        // copy-window test for the oracle this enables.
        if (builtin.is_test) if (self.copy_probe) |p| p.func(p.ctx, &s.lock);
        @memcpy(buf[0..borrowed.len], borrowed);
        return .{ .ok = buf[0..borrowed.len] };
    }

    /// Like `getBuf`, but returns a copy owned by the cache's allocator —
    /// release it with `free`. For callers with no bound on the value size.
    /// `null` = miss. The copy is made while the shard lock is held (the
    /// allocator must therefore be thread-safe); on allocator failure the
    /// lookup has already been counted as a hit and the error is returned
    /// rather than degraded to a miss, because losing a value that IS cached
    /// is worth telling the caller about.
    pub fn get(self: *Sharded, key: []const u8, now_ns: i64, cur_gen: u64) Allocator.Error!?[]u8 {
        const k = self.keyFor(key);
        const s = &self.shards[self.shardOf(k.hash)];
        lockAcquire(&s.lock);
        defer s.lock.unlock();
        const borrowed = s.cache.getKey(k, now_ns, cur_gen) orelse return null;
        return try self.alloc.dupe(u8, borrowed);
    }

    /// Read-through with single-flight: the value for `key` as a copy owned by
    /// `gpa` (free it with `gpa`), loading it with `loader` on a miss.
    ///
    /// * **Hit** — a copy of the cached value (`get` semantics: counts a hit,
    ///   refreshes recency and the idle deadline).
    /// * **Miss** — exactly one caller per key, the *leader*, runs
    ///   `loader.load` **without holding the shard lock**, stores the result
    ///   (`ttl_ns`/`gen` as `put`; admission may decline it, the leader still
    ///   returns its value), and returns it. Every caller that asks for the
    ///   same key while the load is in flight is a *waiter*: it blocks until
    ///   the leader is done and gets its own copy of the same value, or the
    ///   same error (`LoadFailed` / `OutOfMemory`) if the leader failed.
    ///   Waiters do not retry. A key whose load finished and was not retained
    ///   (declined by admission, or evicted at once) is loaded again by the
    ///   next caller — single-flight, not memoisation.
    /// * `cur_gen` is the generation the lookup is made at; `ttl_ns` and `gen`
    ///   describe the entry written on a miss. Only callers with the same
    ///   `cur_gen` share a load: a caller with another `cur_gen` that finds a
    ///   load in flight starts its own and takes the key's flight slot over
    ///   (later callers with its generation wait on it). The earlier load
    ///   still answers the waiters it already had, but its value is not
    ///   stored, so it cannot replace the newer generation's entry.
    ///
    /// Waiting uses the shard lock's discipline (a bounded spin, then
    /// `Thread.yield`), never an `Io`; a waiter is therefore stuck for as long
    /// as the loader runs, and the loader must not suspend an `Io` task that
    /// shares a thread with a waiter (see `Options.io` in the SPEC backlog,
    /// which this does not close). A loader that re-enters `getOrLoad` for
    /// the key it is loading, on its own thread, gets `error.LoadFailed` back
    /// at once (it would otherwise wait for itself, forever). Cycles across
    /// threads (A's loader waits on B's key while B's loader waits on A's) are
    /// not detected: a loader must not wait on another key's load. It runs with
    /// no lock held, so using this `Sharded` for other keys is fine.
    ///
    /// Behaviour anchored on Go singleflight as otter uses it: first caller
    /// loads (otter `singleflight.go:98-112`), the result and error are shared
    /// with everyone waiting on that call (`:114-132`, `cache_impl.go:766-791`).
    /// A generation change is treated as otter treats an invalidation
    /// mid-load: the call is forgotten for new callers, its waiters keep its
    /// result. Not taken: a `clear` during a load does not cancel it, its
    /// result is stored after.
    ///
    /// The same-thread check identifies OS threads. Under a cooperative `Io`
    /// that runs several tasks on one thread, a different task on the
    /// leader's thread asking for the key also gets `error.LoadFailed`
    /// instead of waiting (which could not succeed there anyway: the waiter
    /// never lets the leader's task resume).
    ///
    /// `gpa` must be thread-safe if several threads pass the same one.
    pub fn getOrLoad(
        self: *Sharded,
        gpa: Allocator,
        key: []const u8,
        now_ns: i64,
        cur_gen: u64,
        ttl_ns: i64,
        gen: u64,
        loader: Loader,
    ) LoadError![]u8 {
        const k = self.keyFor(key);
        const s = &self.shards[self.shardOf(k.hash)];
        lockAcquire(&s.lock);
        if (s.cache.getKey(k, now_ns, cur_gen)) |hit| {
            defer s.lock.unlock();
            return gpa.dupe(u8, hit);
        }
        if (s.inflight.get(key)) |f| {
            if (f.leader == std.Thread.getCurrentId()) {
                // This thread is the leader: the caller is the loader (or
                // something it called) asking for the key it is loading.
                // Waiting would be waiting for itself, forever.
                s.lock.unlock();
                return error.LoadFailed;
            }
            if (f.cur_gen == cur_gen) {
                _ = f.waiters.fetchAdd(1, .monotonic);
                s.lock.unlock();
                waitFor(&f.done);
                // The decrement is the release that lets the leader reclaim `f`;
                // nothing of `f` may be touched after it.
                defer _ = f.waiters.fetchSub(1, .release);
                if (f.err) |e| return e;
                return gpa.dupe(u8, f.value);
            }
            // Loaded at another generation: its value is not this caller's.
            // Take the slot over (below) and load at `cur_gen`.
        }
        // Leader. Reserve the table slot before running anything. `put`
        // replaces both the key slice and the flight of a superseded slot: the
        // old key borrows the old leader's argument, which may go out of scope
        // before this flight ends.
        var flight: Flight = .{ .key = key, .cur_gen = cur_gen, .leader = std.Thread.getCurrentId() };
        const slot = s.inflight.getOrPut(self.alloc, key) catch {
            s.lock.unlock();
            return error.OutOfMemory;
        };
        // Marked only once the slot is ours: on OOM above the old flight
        // still owns it and must still remove itself.
        if (slot.found_existing) slot.value_ptr.*.superseded = true;
        slot.key_ptr.* = key;
        slot.value_ptr.* = &flight;
        s.lock.unlock();

        const loaded: LoadError![]u8 = loader.load(loader.ctx, gpa, key);

        lockAcquire(&s.lock);
        if (loaded) |v| {
            // A superseded load is shared with its own waiters only; the slot
            // and the cache belong to the newer generation's flight.
            if (!flight.superseded) s.cache.putKey(k, v, now_ns, ttl_ns, gen);
            flight.value = v;
        } else |e| {
            flight.err = e;
        }
        if (!flight.superseded) _ = s.inflight.remove(key);
        flight.done.store(true, .release);
        s.lock.unlock();

        // Waiters copy `flight.value` after this point; keep it alive until
        // every one of them has said so.
        while (flight.waiters.load(.acquire) != 0) waitYield();
        return loaded;
    }

    /// Release a copy returned by `get`.
    pub fn free(self: *Sharded, value: []u8) void {
        self.alloc.free(value);
    }

    // ── writes ──────────────────────────────────────────────────────────────

    /// Insert or replace `key` in its shard. Same contract as `Cache.put`
    /// (key and value are duped, `ttl_ns <= 0` = no time expiry, `gen == 0` =
    /// TTL-only, silent no-op on OOM) — except that the size ceiling is the
    /// *per-shard* byte cap, and eviction pressure is that shard's alone.
    pub fn put(self: *Sharded, key: []const u8, value: []const u8, now_ns: i64, ttl_ns: i64, gen: u64) void {
        const k = self.keyFor(key);
        const s = &self.shards[self.shardOf(k.hash)];
        lockAcquire(&s.lock);
        defer s.lock.unlock();
        s.cache.putKey(k, value, now_ns, ttl_ns, gen);
    }

    /// `put` with `Options.default_ttl_ns` as the TTL.
    pub fn putDefault(self: *Sharded, key: []const u8, value: []const u8, now_ns: i64, gen: u64) void {
        const k = self.keyFor(key);
        const s = &self.shards[self.shardOf(k.hash)];
        lockAcquire(&s.lock);
        defer s.lock.unlock();
        s.cache.putKey(k, value, now_ns, s.cache.options.default_ttl_ns, gen);
    }

    /// Drop every entry, shard by shard. **Not atomic across shards** — see
    /// the module doc: what is guaranteed is that each entry present in a
    /// shard when that shard's lock was taken is gone, not that the cache was
    /// ever observably empty.
    pub fn clear(self: *Sharded) void {
        for (self.shards) |*s| {
            lockAcquire(&s.lock);
            defer s.lock.unlock();
            s.cache.clear();
        }
    }

    // ── observability ───────────────────────────────────────────────────────

    /// Sum of every shard's counters — an **approximate**, per-shard-consistent
    /// snapshot. See the module doc for exactly what that does and does not
    /// bound. Takes one lock at a time, never two.
    pub fn stats(self: *Sharded) Stats {
        var total: Stats = .{};
        for (self.shards) |*s| {
            lockAcquire(&s.lock);
            const st = s.cache.stats;
            s.lock.unlock();
            total.hits += st.hits;
            total.misses += st.misses;
            total.evictions += st.evictions;
            total.expired += st.expired;
            total.admissions += st.admissions;
            total.rejections += st.rejections;
            total.entries += st.entries;
            total.bytes += st.bytes;
            // Structurally always 0 while `Sharded` re-exports no `pin`/
            // `reserve`, but summing it is not optional: a field silently
            // dropped here reads as "the cache has no borrows" rather than as
            // a missing line, and the aggregation test now walks `Stats`
            // reflectively so the next field cannot be dropped the same way.
            total.pinned += st.pinned;
            total.rehashes += st.rehashes;
        }
        return total;
    }

    /// One shard's counters, read under that shard's lock — exact for that
    /// shard at the moment of the read. Use it to check key-distribution skew
    /// (`shardCount` + `shardIndex` are public for the same reason).
    ///
    /// An `index >= shardCount()` names no shard and yields all-zero `Stats`.
    pub fn shardStats(self: *Sharded, index: usize) Stats {
        if (index >= self.shards.len) return .{};
        const s = &self.shards[index];
        lockAcquire(&s.lock);
        defer s.lock.unlock();
        return s.cache.stats;
    }

    // ── write-behind seam ───────────────────────────────────────────────────

    /// True if `key` is present with its dirty bit set (`Cache.isDirty`, under
    /// the shard lock). Advisory only under concurrency: another thread may
    /// dirty or remove the entry the moment this returns.
    pub fn isDirty(self: *Sharded, key: []const u8) bool {
        const s = &self.shards[self.shardIndex(key)];
        lockAcquire(&s.lock);
        defer s.lock.unlock();
        return s.cache.isDirty(key);
    }

    /// Clear `key`'s dirty bit. Returns false if the key is absent.
    ///
    /// **Racy by nature under concurrency** — if another thread `put` a newer
    /// value between the flush and this call, this clears the dirty bit of a
    /// write that was never persisted. Prefer `markCleanIf` unless the caller
    /// can prove no concurrent write to that key.
    pub fn markClean(self: *Sharded, key: []const u8) bool {
        const s = &self.shards[self.shardIndex(key)];
        lockAcquire(&s.lock);
        defer s.lock.unlock();
        return s.cache.markClean(key);
    }

    /// Compare-and-clear: clear `key`'s dirty bit **only if** its stored value
    /// still equals `flushed` — i.e. only if the bytes that were persisted are
    /// still the bytes in the cache. Returns true when the bit was cleared
    /// (or was already clear on a matching value), false when the key is
    /// absent or has since been overwritten, in which case the entry stays
    /// dirty and the next sweep or `on_evict` picks the newer value up.
    ///
    /// This is the race-free `markClean` for an asynchronous flusher; the cost
    /// is one value comparison under the shard lock.
    pub fn markCleanIf(self: *Sharded, key: []const u8, flushed: []const u8) bool {
        const s = &self.shards[self.shardIndex(key)];
        lockAcquire(&s.lock);
        defer s.lock.unlock();
        return s.cache.markCleanIf(key, flushed);
    }

    /// Visit every dirty entry, shard by shard, via `cb(ctx, key, value)`.
    ///
    /// `cb` runs **with a shard lock held**, so — unlike `Cache.drainDirty`,
    /// which permits `markClean` from the callback — it must not call *any*
    /// method on this `Sharded` (a hard deadlock, not a detected error). The
    /// `key`/`value` slices are valid only for the duration of the call. Copy
    /// what you need, then ack with `markCleanIf` after the sweep returns.
    ///
    /// Not atomic across shards — see the module doc.
    pub fn drainDirty(self: *Sharded, cb: DirtyFn, ctx: ?*anyopaque) void {
        for (self.shards) |*s| {
            lockAcquire(&s.lock);
            defer s.lock.unlock();
            var hook: DirtyHook = .{ .func = cb, .ctx = ctx, .lock = &s.lock };
            s.cache.drainDirty(dirtyTrampoline, &hook);
        }
    }
};

// ── tests ───────────────────────────────────────────────────────────────────
// Deterministic wherever it can be (injected `now_ns`/generation, fixed key
// sets, a fixed LCG in the stress test). There is no external anchor for this
// design, so the invariants are asserted directly: byte accounting, region
// bookkeeping, key→shard mapping, and value shape.

const testing = std.testing;

fn testSharded(max_bytes: usize, max_entries: usize, shards: usize) !Sharded {
    return Sharded.init(testing.allocator, .{
        .max_bytes = max_bytes,
        .max_entries = max_entries,
        .shards = shards,
    });
}

/// Re-derive, from each shard's raw map, everything the cache tracks
/// incrementally, and assert the bookkeeping agrees. A dropped lock in any
/// single mutating path shows up here as drifted `bytes` or region counters.
/// Also asserts (3) of the safety argument: every stored key really is in the
/// shard its hash names.
fn expectInvariants(sc: *Sharded) !void {
    for (sc.shards, 0..) |*s, i| {
        var bytes: usize = 0;
        var window: usize = 0;
        var probation: usize = 0;
        var protected: usize = 0;
        var it = s.cache.map.keyIterator();
        while (it.next()) |kv| {
            bytes += kv.*.entry.value.len;
            switch (kv.*.entry.node.region) {
                .window => window += 1,
                .probation => probation += 1,
                .protected => protected += 1,
            }
            // No entry may live in a shard other than the one its key hashes
            // to — otherwise `get` would look in the wrong shard's lock.
            try testing.expectEqual(i, sc.shardIndex(kv.*.key));
        }
        try testing.expectEqual(bytes, s.cache.bytes);
        try testing.expectEqual(bytes, s.cache.stats.bytes);
        try testing.expectEqual(s.cache.map.count(), s.cache.stats.entries);
        try testing.expectEqual(s.cache.map.count(), window + probation + protected);
        try testing.expectEqual(window, s.cache.window_count);
        try testing.expectEqual(probation, s.cache.probation_count);
        try testing.expectEqual(protected, s.cache.protected_count);
        // Cap conformance — an unconditional `Cache` invariant since the
        // replace path gained the single-item ceiling and its own `maintain`
        // call, so it now holds for update-only workloads too (it did not
        // before: overwriting an entry with a larger value used to sit above
        // `max_bytes` indefinitely, since no fresh insert ever followed).
        try testing.expect(s.cache.map.count() <= sc.per_shard_max_entries);
        try testing.expect(s.cache.bytes <= sc.per_shard_max_bytes);
    }
}

test "round trip: put then getBuf copies the value into the caller's buffer" {
    var sc = try testSharded(1 << 20, 256, 8);
    defer sc.deinit();
    sc.put("k", "value", 0, 0, 0);
    var buf: [16]u8 = undefined;
    switch (sc.getBuf("k", 1, 0, &buf)) {
        .ok => |v| {
            try testing.expectEqualStrings("value", v);
            // The result aliases the CALLER's buffer, never cache storage.
            try testing.expectEqual(@intFromPtr(&buf), @intFromPtr(v.ptr));
        },
        else => return error.TestUnexpectedResult,
    }
    try testing.expect(sc.getBuf("absent", 1, 0, &buf) == .miss);
}

test "getBuf reports a too-small buffer as its own case, with the needed length" {
    var sc = try testSharded(1 << 20, 256, 8);
    defer sc.deinit();
    sc.put("k", "0123456789", 0, 0, 0);
    var small: [4]u8 = undefined;
    // A miss and a doesn't-fit must not be confusable: a caller that treats
    // "not found" as "fetch from origin" would silently re-fetch forever.
    switch (sc.getBuf("k", 1, 0, &small)) {
        .buffer_too_small => |need| try testing.expectEqual(@as(usize, 10), need),
        else => return error.TestUnexpectedResult,
    }
    var big: [10]u8 = undefined;
    switch (sc.getBuf("k", 1, 0, &big)) {
        .ok => |v| try testing.expectEqualStrings("0123456789", v),
        else => return error.TestUnexpectedResult,
    }
}

test "get returns an owned copy that outlives eviction of the entry it came from" {
    // This is the whole point of not mirroring `Cache.get`: with a borrowed
    // slice the assertion below would read freed memory.
    var sc = try testSharded(1 << 20, 64, 8);
    defer sc.deinit();
    sc.put("k", "durable", 0, 0, 0);
    const owned = (try sc.get("k", 1, 0)).?;
    defer sc.free(owned);
    sc.clear(); // frees every entry's storage, including the one just read
    try testing.expectEqualStrings("durable", owned);
    try testing.expect((try sc.get("k", 2, 0)) == null); // gone from the cache
}

test "get on a miss returns null and allocates nothing" {
    var sc = try testSharded(1 << 20, 64, 8);
    defer sc.deinit();
    // testing.allocator would flag a leak if the miss path allocated.
    try testing.expect((try sc.get("nope", 0, 0)) == null);
}

test "keys land in every shard, not all in one" {
    // Guards the shard hash itself. A degenerate `shardIndex` (e.g. always 0)
    // stays perfectly CONSISTENT between put and get, so every round-trip
    // test still passes — only distribution and achievable capacity see it.
    var sc = try testSharded(1 << 20, 4096, 8);
    defer sc.deinit();
    try testing.expectEqual(@as(usize, 8), sc.shardCount());
    var kbuf: [16]u8 = undefined;
    var i: usize = 0;
    while (i < 512) : (i += 1) {
        const key = std.mem.print(&kbuf, "key{d}", .{i}) catch unreachable;
        sc.put(key, "v", 0, 0, 0);
    }
    var idx: usize = 0;
    while (idx < sc.shardCount()) : (idx += 1) {
        // 512 keys over 8 shards: an empty shard means the hash is not
        // spreading (P(empty) < 1e-25 for a sane hash).
        try testing.expect(sc.shardStats(idx).entries > 0);
    }
    try testing.expectEqual(@as(usize, 512), sc.stats().entries);
    try expectInvariants(&sc);
}

test "aggregate occupancy reaches the requested cap when the keys spread evenly" {
    // The other half of the distribution guard: with all keys funnelled into
    // one shard, only 1/8 of the nominal capacity is reachable.
    var sc = try testSharded(1 << 20, 512, 8);
    defer sc.deinit();
    try testing.expectEqual(@as(usize, 64), sc.per_shard_max_entries);
    var kbuf: [16]u8 = undefined;
    var i: usize = 0;
    while (i < 2000) : (i += 1) {
        const key = std.mem.print(&kbuf, "k{d}", .{i}) catch unreachable;
        sc.put(key, "v", 0, 0, 0);
    }
    const st = sc.stats();
    try testing.expect(st.entries <= 512); // never above the aggregate cap
    try testing.expect(st.entries >= 448); // ...and within one shard's worth of it
    try expectInvariants(&sc);
}

test "shard count rounds up to a power of two and is clamped so no shard is starved" {
    var a = try testSharded(1 << 20, 4096, 5);
    defer a.deinit();
    try testing.expectEqual(@as(usize, 8), a.shardCount()); // 5 → 8

    // 32 shards over a 4-entry cache would give every shard a zero cap.
    var b = try testSharded(1 << 20, 4, 32);
    defer b.deinit();
    try testing.expectEqual(@as(usize, 4), b.shardCount());
    try testing.expectEqual(@as(usize, 1), b.per_shard_max_entries);
    b.put("x", "y", 0, 0, 0);
    var buf: [8]u8 = undefined;
    try testing.expect(b.getBuf("x", 1, 0, &buf) == .ok);

    // Byte budget can clamp too: 3 bytes cannot feed 8 shards.
    var c = try testSharded(3, 4096, 8);
    defer c.deinit();
    try testing.expectEqual(@as(usize, 2), c.shardCount());
    try testing.expectEqual(@as(usize, 1), c.per_shard_max_bytes);

    // Floor division: the effective aggregate cap never exceeds the request.
    var d = try testSharded(1 << 20, 100, 8);
    defer d.deinit();
    try testing.expectEqual(@as(usize, 12), d.per_shard_max_entries); // 100/8
    try testing.expect(d.per_shard_max_entries * d.shardCount() <= 100);
}

test "the DELIVERED defaults: 16 shards, and the caps divided by 16" {
    // Every other test in this file passes `.shards` explicitly, so the value
    // a caller who omits it actually gets was exercised by nothing. `1` in
    // particular — the value that silently serializes every writer — used to
    // leave the whole suite green.
    var sc = try Sharded.init(testing.allocator, .{ .max_bytes = 1 << 20, .max_entries = 4096 });
    defer sc.deinit();
    try testing.expectEqual(@as(usize, 16), sc.shardCount());
    try testing.expectEqual(@as(usize, 256), sc.per_shard_max_entries); // 4096 / 16
    try testing.expectEqual(@as(usize, 65536), sc.per_shard_max_bytes); // 1 MiB / 16
}

test "the shard seed: pinned base, distinct from a Cache's default, freshly derived per instance" {
    // (a) The delivered base, as a literal, distinct from a standalone
    //     `Cache`'s default `hash_seed` (`0x2545F4914F6CDD1D`). Until
    //     2026-10-25 the sketch hashed with that constant and the shard with
    //     this one, so the distinction kept a shard's keys from sharing
    //     doorkeeper bits; the one shared hash now gets the same spread from
    //     disjoint bits (`shardOf`, `hashPair`), pinned in root.zig's
    //     "one hash" test.
    try testing.expectEqual(@as(u64, 0x9AE16A3B2F90404F), Sharded.shard_seed_base);
    try testing.expect(Sharded.shard_seed_base != 0);
    try testing.expect(Sharded.shard_seed_base != 0x2545F4914F6CDD1D);

    // (b) ...and the seed a cache actually hashes with is NOT that constant.
    //     Two instances built from identical options must disagree about where
    //     a key lives, or the preimage of a shard is grindable offline from
    //     the source and every attacker key lands on shard 0.
    var a = try testSharded(1 << 20, 4096, 8);
    defer a.deinit();
    var b = try testSharded(1 << 20, 4096, 8);
    defer b.deinit();
    try testing.expect(a.seed != b.seed);
    try testing.expect(a.seed != Sharded.shard_seed_base);
    try testing.expect(a.seed != 0 and a.seed != 0x2545F4914F6CDD1D);
    // It has to move keys, not merely differ as a number.
    var kbuf: [16]u8 = undefined;
    var differ: usize = 0;
    var i: usize = 0;
    while (i < 256) : (i += 1) {
        const key = std.mem.print(&kbuf, "key{d}", .{i}) catch unreachable;
        if (a.shardIndex(key) != b.shardIndex(key)) differ += 1;
    }
    try testing.expect(differ > 128); // two independent seeds over 8 shards: ~7/8

    // (c) The escape hatch works and is exact: an explicit seed is used
    //     verbatim, so placement is reproducible for callers that need it.
    var x = try Sharded.init(testing.allocator, .{ .max_bytes = 1 << 20, .max_entries = 4096, .shards = 8, .shard_seed = 0xDEADBEEF });
    defer x.deinit();
    var y = try Sharded.init(testing.allocator, .{ .max_bytes = 1 << 20, .max_entries = 4096, .shards = 8, .shard_seed = 0xDEADBEEF });
    defer y.deinit();
    try testing.expectEqual(@as(u64, 0xDEADBEEF), x.seed);
    i = 0;
    while (i < 256) : (i += 1) {
        const key = std.mem.print(&kbuf, "key{d}", .{i}) catch unreachable;
        try testing.expectEqual(x.shardIndex(key), y.shardIndex(key));
    }
}

test "a waiter on a held shard lock yields the CPU instead of spinning a core" {
    // The liveness half of the adversarial-key fix, and the half that holds
    // even when the seed is known. A purely spinning waiter burns a full core
    // for as long as the holder runs — and this type's critical sections are
    // an eviction loop, an allocation, or an arbitrary caller callback.
    var sc = try testSharded(1 << 20, 256, 8);
    defer sc.deinit();
    const before = yields_observed.load(.monotonic);

    // Hold shard 0's lock by hand: no public method holds a lock across a
    // thread spawn, and this test lives inside the module.
    const s = &sc.shards[0];
    lockAcquire(&s.lock);

    var kbuf: [16]u8 = undefined;
    var i: usize = 0;
    const key = while (i < 10_000) : (i += 1) {
        const k = std.mem.print(&kbuf, "k{d}", .{i}) catch unreachable;
        if (sc.shardIndex(k) == 0) break k;
    } else {
        s.lock.unlock();
        return error.NoKeyHashedToShardZero;
    };

    const Ctx = struct {
        sc: *Sharded,
        key: []const u8,
        fn writer(c: *@This()) void {
            c.sc.put(c.key, "v", 0, 0, 0); // blocks: we hold its shard
        }
    };
    var ctx: Ctx = .{ .sc = &sc, .key = key };
    const t = try std.Thread.spawn(.{}, Ctx.writer, .{&ctx});

    // Hold on until the waiter has yielded once. Bounded, so a non-yielding
    // waiter fails the assertion below rather than hanging the suite here.
    var waited: usize = 0;
    while (yields_observed.load(.monotonic) == before and waited < 50_000_000) : (waited += 1) {
        std.atomic.spinLoopHint();
    }
    s.lock.unlock();
    t.join();

    // Deterministic by mutual exclusion: the writer CANNOT take the lock while
    // this thread holds it, so it must exhaust `spin_budget` and hand the CPU
    // back. With an unbounded spin this counter never moves.
    try testing.expect(yields_observed.load(.monotonic) > before);
}

test "clear empties every shard" {
    var sc = try testSharded(1 << 20, 4096, 8);
    defer sc.deinit();
    var kbuf: [16]u8 = undefined;
    var i: usize = 0;
    while (i < 512) : (i += 1) {
        const key = std.mem.print(&kbuf, "key{d}", .{i}) catch unreachable;
        sc.put(key, "value", 0, 0, 0);
    }
    sc.clear();
    // Aggregate AND per-shard: an aggregate check alone would be satisfied by
    // a `clear` that skips a shard if `stats` skipped the same one.
    try testing.expectEqual(@as(usize, 0), sc.stats().entries);
    try testing.expectEqual(@as(usize, 0), sc.stats().bytes);
    var idx: usize = 0;
    while (idx < sc.shardCount()) : (idx += 1) {
        try testing.expectEqual(@as(usize, 0), sc.shardStats(idx).entries);
        try testing.expectEqual(@as(usize, 0), sc.shardStats(idx).bytes);
    }
    try expectInvariants(&sc);
}

test "stats sums every shard: aggregate equals the sum of the per-shard readings" {
    var sc = try testSharded(1 << 20, 4096, 8);
    defer sc.deinit();
    var kbuf: [16]u8 = undefined;
    var i: usize = 0;
    while (i < 300) : (i += 1) {
        const key = std.mem.print(&kbuf, "key{d}", .{i}) catch unreachable;
        sc.put(key, "vv", 0, 0, 0);
        var buf: [8]u8 = undefined;
        _ = sc.getBuf(key, 1, 0, &buf); // 300 hits
    }
    _ = sc.getBuf("absent", 1, 0, &kbuf); // 1 miss

    var sum: Stats = .{};
    var idx: usize = 0;
    while (idx < sc.shardCount()) : (idx += 1) {
        const st = sc.shardStats(idx);
        sum.hits += st.hits;
        sum.misses += st.misses;
        sum.entries += st.entries;
        sum.bytes += st.bytes;
    }
    const agg = sc.stats();
    try testing.expectEqual(sum.hits, agg.hits);
    try testing.expectEqual(sum.misses, agg.misses);
    try testing.expectEqual(sum.entries, agg.entries);
    try testing.expectEqual(sum.bytes, agg.bytes);
    // Absolute values too, so a `stats` that skips a shard cannot agree with a
    // per-shard sum that skips the same shard.
    try testing.expectEqual(@as(u64, 300), agg.hits);
    try testing.expectEqual(@as(u64, 1), agg.misses);
    try testing.expectEqual(@as(usize, 300), agg.entries);
    try testing.expectEqual(@as(usize, 600), agg.bytes);
}

test "stats() aggregates EVERY Stats field, pinned included" {
    var sc = try testSharded(1 << 20, 256, 8);
    defer sc.deinit();
    var kbuf: [16]u8 = undefined;
    var i: usize = 0;
    while (i < 64) : (i += 1) {
        const key = std.mem.print(&kbuf, "key{d}", .{i}) catch unreachable;
        sc.put(key, "vv", 0, 0, 0);
        var buf: [8]u8 = undefined;
        _ = sc.getBuf(key, 1, 0, &buf);
    }
    _ = sc.getBuf("absent", 1, 0, &kbuf);

    // `pinned` is structurally 0 through the public surface — `Sharded`
    // re-exports no borrow API — so a field-by-field comparison alone would be
    // vacuously satisfied by an aggregator that drops it. Reach through to a
    // shard's `Cache` (quiescent and single-threaded here) and make it real.
    const s = &sc.shards[sc.shardIndex("key0")];
    const borrow = s.cache.pin("key0", 2, 0).?;
    defer s.cache.release(borrow);

    var sum: Stats = .{};
    for (sc.shards) |*sh| {
        const st = sh.cache.stats;
        inline for (@typeInfo(Stats).@"struct".field_names) |fname| {
            @field(sum, fname) += @field(st, fname);
        }
    }
    const agg = sc.stats();
    // Reflective, so a field added to `Stats` tomorrow cannot be dropped from
    // the aggregator the way `pinned` was — the test enumerates the struct
    // rather than a hand-written list that has to be remembered.
    inline for (@typeInfo(Stats).@"struct".field_names) |fname| {
        try testing.expectEqual(@field(sum, fname), @field(agg, fname));
    }
    try testing.expectEqual(@as(usize, 1), agg.pinned); // not vacuous
    try testing.expectEqual(@as(usize, 64), agg.entries);
}

test "TTL and generation axes work per shard, unchanged" {
    var sc = try Sharded.init(testing.allocator, .{
        .max_bytes = 1 << 20,
        .max_entries = 256,
        .shards = 4,
        .default_ttl_ns = 100,
    });
    defer sc.deinit();
    var buf: [16]u8 = undefined;

    sc.put("ttl", "v", 1000, 100, 0);
    try testing.expect(sc.getBuf("ttl", 1050, 0, &buf) == .ok);
    try testing.expect(sc.getBuf("ttl", 1201, 0, &buf) == .miss); // expired, dropped

    sc.put("gen", "rows", 0, 0, 7);
    try testing.expect(sc.getBuf("gen", 1, 7, &buf) == .ok);
    try testing.expect(sc.getBuf("gen", 1, 8, &buf) == .miss); // generation bumped

    sc.putDefault("def", "v", 2000, 0);
    try testing.expect(sc.getBuf("def", 2050, 0, &buf) == .ok);
    try testing.expect(sc.getBuf("def", 2201, 0, &buf) == .miss); // default TTL applied
    try expectInvariants(&sc);
}

test "an item larger than the PER-SHARD byte cap is not stored" {
    // Documented tightening vs `Cache`: the ceiling is max_bytes / shards.
    var sc = try testSharded(1024, 256, 8); // 128 bytes per shard
    defer sc.deinit();
    const big = @as([200]u8, @splat('x'));
    sc.put("k", &big, 0, 0, 0);
    var buf: [256]u8 = undefined;
    try testing.expect(sc.getBuf("k", 1, 0, &buf) == .miss);
    const ok = @as([100]u8, @splat('x'));
    sc.put("k2", &ok, 0, 0, 0);
    try testing.expect(sc.getBuf("k2", 1, 0, &buf) == .ok);
}

test "the per-shard ceiling and the aggregate cap hold on the REPLACE path, under an update-only workload" {
    // The three documents that advertise this bound (module doc above, SPEC.md,
    // README.md) state it unconditionally. The guard test above only ever
    // inserts fresh keys, so it never saw `Cache.put`'s replace path — which
    // used to skip both the ceiling and eviction entirely.
    var sc = try testSharded(1024, 256, 8); // 128 bytes per shard
    defer sc.deinit();
    var buf: [256]u8 = undefined;

    const fits = @as([100]u8, @splat('x'));
    sc.put("k", &fits, 0, 0, 0);
    try testing.expect(sc.getBuf("k", 1, 0, &buf) == .ok);
    const over = @as([200]u8, @splat('y')); // 200 > 128 — over the per-shard ceiling
    sc.put("k", &over, 2, 0, 0);
    try testing.expect(sc.getBuf("k", 3, 0, &buf) == .miss);
    try testing.expectEqual(@as(usize, 0), sc.stats().bytes);
    // Separates "rejected at the ceiling" from "admitted, then evicted by the
    // maintenance pass": the latter runs a capacity eviction, the former does
    // not touch the shard's occupancy at all.
    try testing.expectEqual(@as(u64, 0), sc.stats().evictions);

    // Update-only: a fixed key set, values grown by re-`put` only. No fresh
    // insert ever occurs after the first round, which is exactly when the
    // pre-fix cache stopped running eviction.
    var kbuf: [8]u8 = undefined;
    var val: [64]u8 = undefined;
    @memset(&val, 'v');
    const rounds = [_]usize{ 8, 16, 32, 64 };
    var now: i64 = 10;
    for (rounds) |vlen| {
        var i: usize = 0;
        while (i < 32) : (i += 1) {
            const key = std.mem.print(&kbuf, "s{d}", .{i}) catch unreachable;
            now += 1;
            sc.put(key, val[0..vlen], now, 0, 0);
        }
        // 32 x 64B = 2048 offered against a 1024-byte aggregate cap.
        try testing.expect(sc.stats().bytes <= 1024);
        try expectInvariants(&sc); // per-shard: bytes <= 128, entries <= 32
    }
    try testing.expect(sc.stats().entries > 0); // not vacuous: something survived
}

// ── write-behind seam ───────────────────────────────────────────────────────

test "dirty bit and markClean work through the shard, across many keys" {
    var sc = try testSharded(1 << 20, 4096, 8);
    defer sc.deinit();
    var kbuf: [16]u8 = undefined;
    var i: usize = 0;
    while (i < 64) : (i += 1) {
        const key = std.mem.print(&kbuf, "key{d}", .{i}) catch unreachable;
        sc.put(key, "v", 0, 0, 0);
        try testing.expect(sc.isDirty(key));
        try testing.expect(sc.markClean(key));
        try testing.expect(!sc.isDirty(key));
    }
    try testing.expect(!sc.markClean("absent"));
    try testing.expect(!sc.isDirty("absent"));
}

test "markCleanIf refuses to ack a value that has since been overwritten" {
    var sc = try testSharded(1 << 20, 256, 8);
    defer sc.deinit();
    sc.put("k", "v1", 0, 0, 0);
    // The flusher persisted "v1"; meanwhile a writer stored "v2".
    sc.put("k", "v2", 1, 0, 0);
    try testing.expect(!sc.markCleanIf("k", "v1")); // stale ack refused
    try testing.expect(sc.isDirty("k")); // ...and the newer write stays dirty
    try testing.expect(sc.markCleanIf("k", "v2")); // acking the current value works
    try testing.expect(!sc.isDirty("k"));
    try testing.expect(!sc.markCleanIf("gone", "v")); // absent key
    // Contrast: the racy variant would have cleared the bit on the stale ack,
    // losing "v2". This is the whole reason markCleanIf exists.
    sc.put("k", "v3", 2, 0, 0);
    try testing.expect(sc.markClean("k"));
    try testing.expect(!sc.isDirty("k"));
}

const DirtyCollector = struct {
    keys: [256][24]u8 = undefined,
    lens: [256]usize = undefined,
    len: usize = 0,

    fn hook(ctx: ?*anyopaque, key: []const u8, value: []const u8) void {
        _ = value;
        const self: *DirtyCollector = @ptrCast(@alignCast(ctx.?));
        // Copies out: the slices are only valid while the shard lock is held.
        @memcpy(self.keys[self.len][0..key.len], key);
        self.lens[self.len] = key.len;
        self.len += 1;
    }

    fn has(self: *const DirtyCollector, want: []const u8) bool {
        for (0..self.len) |i| {
            if (std.mem.eql(u8, self.keys[i][0..self.lens[i]], want)) return true;
        }
        return false;
    }
};

test "drainDirty sweeps dirty entries in every shard and skips clean ones" {
    var sc = try testSharded(1 << 20, 4096, 8);
    defer sc.deinit();
    var kbuf: [16]u8 = undefined;
    var i: usize = 0;
    while (i < 128) : (i += 1) {
        const key = std.mem.print(&kbuf, "key{d}", .{i}) catch unreachable;
        sc.put(key, "v", 0, 0, 0);
        if (i % 2 == 0) try testing.expect(sc.markClean(key)); // half are clean
    }
    var col: DirtyCollector = .{};
    sc.drainDirty(DirtyCollector.hook, &col);
    try testing.expectEqual(@as(usize, 64), col.len);
    i = 0;
    while (i < 128) : (i += 1) {
        const key = std.mem.print(&kbuf, "key{d}", .{i}) catch unreachable;
        try testing.expectEqual(i % 2 == 1, col.has(key));
    }
}

test "drainDirty holds the shard lock across the callback, with writers hammering the same shards" {
    // `drainDirty`'s lock had zero concurrent coverage: deleting both the
    // `lockAcquire` and the `defer unlock` left the whole suite green, because
    // the only caller was single-threaded. It is also the ONE under-lock
    // callback surface the module doc singles out, and the entire contract of
    // that surface is that `key`/`value` are stable for the length of the call.
    const Ctx = struct {
        sc: *Sharded,
        stop: std.atomic.Value(bool) = .init(false),
        calls: std.atomic.Value(u32) = .init(0),
        unlocked: std.atomic.Value(u32) = .init(0),
        torn: std.atomic.Value(u32) = .init(0),

        /// Runs with the lock of `key`'s shard held, so `tryLock` on that very
        /// shard must fail — `std.atomic.Mutex` is non-reentrant. That makes
        /// this oracle exact rather than probabilistic: with the lock in place
        /// it cannot report a violation on ANY schedule; without it, a free
        /// lock is observed the first time no writer happens to hold it.
        fn sweep(ctx: ?*anyopaque, key: []const u8, value: []const u8) void {
            const c: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = c.calls.fetchAdd(1, .monotonic);
            const lock = &c.sc.shards[c.sc.shardIndex(key)].lock;
            var i: u32 = 0;
            while (i < 256) : (i += 1) {
                if (lock.tryLock()) {
                    lock.unlock();
                    _ = c.unlocked.fetchAdd(1, .monotonic);
                    break;
                }
                std.atomic.spinLoopHint();
            }
            // Second oracle, on the memory itself: unlocked, the writers below
            // free and replace these bytes mid-callback, so the self-describing
            // record stops checking out.
            const id = std.fmt.parseInt(u16, key[stress_key_prefix.len..], 10) catch {
                _ = c.torn.fetchAdd(1, .monotonic);
                return;
            };
            if (!checkStressValue(value, id)) _ = c.torn.fetchAdd(1, .monotonic);
        }

        fn writer(c: *@This()) void {
            var vbuf: [stress_val_len]u8 = undefined;
            var kbuf: [16]u8 = undefined;
            var rng: u64 = 0x2545F4914F6CDD1D;
            var i: usize = 0;
            while (i < 40_000) : (i += 1) {
                rng = rng *% 6364136223846793005 +% 1442695040888963407;
                const id: u16 = @intCast((rng >> 33) % 64);
                encodeStressValue(&vbuf, id, @truncate(rng >> 5));
                c.sc.put(stressKey(&kbuf, id), &vbuf, 0, 0, 0);
            }
        }

        fn drainer(c: *@This()) void {
            while (!c.stop.load(.acquire)) c.sc.drainDirty(sweep, c);
        }
    };

    // Two shards only, so every writer and the drainer collide constantly.
    var sc = try testSharded(64 * stress_val_len, 128, 2);
    defer sc.deinit();
    var ctx: Ctx = .{ .sc = &sc };

    const d = try std.Thread.spawn(.{}, Ctx.drainer, .{&ctx});
    const w1 = try std.Thread.spawn(.{}, Ctx.writer, .{&ctx});
    const w2 = try std.Thread.spawn(.{}, Ctx.writer, .{&ctx});
    w1.join();
    w2.join();
    ctx.stop.store(true, .release);
    d.join();

    try testing.expect(ctx.calls.load(.monotonic) > 0); // the sweep really ran
    try testing.expectEqual(@as(u32, 0), ctx.unlocked.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), ctx.torn.load(.monotonic));
    try expectInvariants(&sc);
}

// ── on_evict from the sharded type ──────────────────────────────────────────

const ShardedEvictSink = struct {
    count: std.atomic.Value(u32) = .init(0),
    dirty_count: std.atomic.Value(u32) = .init(0),
    evicted: std.atomic.Value(u32) = .init(0),
    replaced: std.atomic.Value(u32) = .init(0),
    cleared: std.atomic.Value(u32) = .init(0),
    /// A value whose shape did not match its key — a coherence failure.
    bad: std.atomic.Value(u32) = .init(0),
    /// Set when the hook should verify stress-test value shapes.
    check_shape: bool = false,

    fn hook(ctx: ?*anyopaque, key: []const u8, value: []const u8, dirty: bool, reason: root.EvictReason) void {
        const self: *ShardedEvictSink = @ptrCast(@alignCast(ctx.?));
        _ = self.count.fetchAdd(1, .monotonic);
        if (dirty) _ = self.dirty_count.fetchAdd(1, .monotonic);
        switch (reason) {
            .evicted => _ = self.evicted.fetchAdd(1, .monotonic),
            .replaced => _ = self.replaced.fetchAdd(1, .monotonic),
            .cleared => _ = self.cleared.fetchAdd(1, .monotonic),
        }
        if (self.check_shape) {
            const id = std.fmt.parseInt(u16, key[stress_key_prefix.len..], 10) catch {
                _ = self.bad.fetchAdd(1, .monotonic);
                return;
            };
            if (!checkStressValue(value, id)) _ = self.bad.fetchAdd(1, .monotonic);
        }
    }
};

test "on_evict fires per shard for eviction, replacement and clear" {
    var sink: ShardedEvictSink = .{};
    var sc = try Sharded.init(testing.allocator, .{
        .max_bytes = 1 << 20,
        .max_entries = 16, // 2 entries per shard
        .shards = 8,
        .on_evict = ShardedEvictSink.hook,
        .on_evict_ctx = &sink,
    });
    defer sc.deinit();

    sc.put("k", "aaaa", 0, 0, 0);
    sc.put("k", "bb", 1, 0, 0); // replacement
    try testing.expectEqual(@as(u32, 1), sink.replaced.load(.monotonic));

    var kbuf: [16]u8 = undefined;
    var i: usize = 0;
    while (i < 400) : (i += 1) { // force capacity eviction in every shard
        const key = std.mem.print(&kbuf, "key{d}", .{i}) catch unreachable;
        sc.put(key, "v", 0, 0, 0);
    }
    try testing.expect(sink.evicted.load(.monotonic) > 0);

    const before_clear = sink.cleared.load(.monotonic);
    const live = sc.stats().entries;
    sc.clear();
    // Exactly one `.cleared` per surviving entry, across all shards.
    try testing.expectEqual(@as(u32, @intCast(live)), sink.cleared.load(.monotonic) - before_clear);
    try testing.expect(sink.dirty_count.load(.monotonic) > 0); // nothing was ever acked
}

// ── concurrent stress ───────────────────────────────────────────────────────
// The invariant is NOT "it did not crash". Every stored value is a
// self-describing 64-byte record (key id + round + a pattern derived from
// both), so:
//   * a value copied out while another thread frees or overwrites it fails the
//     pattern check (torn or foreign bytes),
//   * a value delivered under the wrong key fails the id check,
//   * `on_evict` re-checks the shape from inside the critical section,
//   * and after the join, `expectInvariants` re-derives byte totals and region
//     counters from the raw maps, so a single unsynchronized mutation shows up
//     as drifted accounting even if no read happened to catch it.

const stress_key_prefix = "key";
const stress_val_len = 64;
const stress_key_space: u16 = 400;

fn encodeStressValue(out: *[stress_val_len]u8, id: u16, round: u8) void {
    out[0] = @truncate(id);
    out[1] = @truncate(id >> 8);
    out[2] = round;
    out[3] = 0xA5;
    var i: usize = 4;
    while (i < stress_val_len) : (i += 1) {
        out[i] = @truncate(id *% 31 +% @as(u16, round) *% 7 +% @as(u16, @intCast(i)) *% 13);
    }
}

fn checkStressValue(v: []const u8, id: u16) bool {
    if (v.len != stress_val_len) return false;
    const stored_id = @as(u16, v[0]) | (@as(u16, v[1]) << 8);
    if (stored_id != id) return false;
    if (v[3] != 0xA5) return false;
    var expect: [stress_val_len]u8 = undefined;
    encodeStressValue(&expect, stored_id, v[2]);
    return std.mem.eql(u8, &expect, v);
}

fn stressKey(buf: *[16]u8, id: u16) []const u8 {
    return std.mem.print(buf, stress_key_prefix ++ "{d}", .{id}) catch unreachable;
}

const StressWorker = struct {
    sc: *Sharded,
    seed: u64,
    ops: usize,
    reads: u64 = 0,
    misses: u64 = 0,
    bad: u64 = 0,

    fn run(w: *StressWorker) void {
        var rng = w.seed;
        var vbuf: [stress_val_len]u8 = undefined;
        var rbuf: [stress_val_len]u8 = undefined;
        var kbuf: [16]u8 = undefined;
        var op: usize = 0;
        while (op < w.ops) : (op += 1) {
            rng = rng *% 6364136223846793005 +% 1442695040888963407;
            const id: u16 = @intCast((rng >> 33) % stress_key_space);
            const key = stressKey(&kbuf, id);
            switch ((rng >> 17) & 15) {
                0...6 => { // write
                    encodeStressValue(&vbuf, id, @truncate(rng >> 5));
                    w.sc.put(key, &vbuf, 0, 0, 0);
                },
                7...11 => switch (w.sc.getBuf(key, 0, 0, &rbuf)) { // zero-alloc read
                    .miss => w.misses += 1,
                    .buffer_too_small => w.bad += 1, // every value is exactly 64B
                    .ok => |v| {
                        if (checkStressValue(v, id)) w.reads += 1 else w.bad += 1;
                    },
                },
                12, 13 => { // owned-copy read; the copy must survive the lock release
                    if (w.sc.get(key, 0, 0) catch null) |owned| {
                        defer w.sc.free(owned);
                        std.atomic.spinLoopHint(); // give other threads a chance to evict it
                        if (checkStressValue(owned, id)) w.reads += 1 else w.bad += 1;
                    } else w.misses += 1;
                },
                14 => { // write-behind seam under contention
                    _ = w.sc.isDirty(key);
                    encodeStressValue(&vbuf, id, @truncate(rng >> 5));
                    _ = w.sc.markCleanIf(key, &vbuf);
                },
                else => { // aggregate operations, interleaved with everything else
                    const st = w.sc.stats();
                    if (st.entries > stress_key_space) w.bad += 1;
                    if (op % 4096 == 0) w.sc.clear();
                },
            }
        }
    }
};

test "concurrent stress: mixed get/put/evict/clear keeps every value and every counter coherent" {
    const cpus = std.Thread.getCpuCount() catch 2;
    const thread_count = @max(@as(usize, 2), @min(@as(usize, 6), cpus));
    const ops_per_thread: usize = 20_000;

    var sink: ShardedEvictSink = .{ .check_shape = true };
    var sc = try Sharded.init(testing.allocator, .{
        // 8 shards × 16 entries: far below the 400-key space, so eviction and
        // replacement run constantly and every read races a possible free.
        .max_bytes = 16 * 1024,
        .max_entries = 128,
        .shards = 8,
        .on_evict = ShardedEvictSink.hook,
        .on_evict_ctx = &sink,
    });
    defer sc.deinit();

    const workers = try testing.allocator.alloc(StressWorker, thread_count);
    defer testing.allocator.free(workers);
    const threads = try testing.allocator.alloc(std.Thread, thread_count);
    defer testing.allocator.free(threads);

    for (workers, 0..) |*w, i| {
        w.* = .{ .sc = &sc, .seed = 0x243F6A88_85A308D3 +% @as(u64, i) *% 0x9E3779B97F4A7C15, .ops = ops_per_thread };
    }
    for (threads, 0..) |*t, i| t.* = try std.Thread.spawn(.{}, StressWorker.run, .{&workers[i]});
    for (threads) |t| t.join();

    var reads: u64 = 0;
    var misses: u64 = 0;
    var bad: u64 = 0;
    for (workers) |*w| {
        reads += w.reads;
        misses += w.misses;
        bad += w.bad;
    }
    // No lost, torn, mis-keyed or foreign value — on any read path...
    try testing.expectEqual(@as(u64, 0), bad);
    // ...nor inside the eviction callback, which sees values from every thread.
    try testing.expectEqual(@as(u32, 0), sink.bad.load(.monotonic));
    // The run has to have actually exercised the paths it claims to.
    try testing.expect(reads > 1000);
    try testing.expect(misses > 0);
    try testing.expect(sink.evicted.load(.monotonic) > 0);
    try testing.expect(sink.replaced.load(.monotonic) > 0);
    try testing.expect(sink.cleared.load(.monotonic) > 0);
    // Quiescent again: every counter must re-derive exactly from the raw maps.
    try expectInvariants(&sc);
    try testing.expect(sc.stats().entries <= 128);
}

test "a value is never freed or overwritten while it is being copied out" {
    // The mixed stress test above does NOT catch a `getBuf`/`get` that
    // releases the shard lock before copying: the window is two instructions
    // wide, and 120k reads never landed in it (measured — the mutation
    // survived 5/5 runs). This test was then built around a big value, a
    // single shard and a `clear`-spinning thread so that the freed-mid-copy
    // window would be hit reliably.
    //
    // It was not reliable. Re-measured on the real mutation (`getBuf` unlocked
    // right after the lookup): **5 red / 4 green over nine fresh compiles** —
    // an early lock release slipped through two runs in five, which in a gate
    // reads as harness flake and gets re-run until it passes.
    //
    // So the memory-shaped oracle is now the *second* one. The first is exact:
    // a probe fired from inside `getBuf`'s critical section (`copy_probe`)
    // tries to take the very lock the copy is supposed to be running under.
    // `std.atomic.Mutex` is non-reentrant, so while the lock is genuinely held
    // that `tryLock` fails on every schedule, on every run, by mutual
    // exclusion — there is no window to miss and no luck involved. Release the
    // lock before the copy and the probe simply takes it.
    const big_len = 128 * 1024;
    // Comfortably above the `> 100` assertion below, so a normal (unloaded)
    // run still leaves headroom and the loop still terminates in well under
    // a second — readers verify hundreds of copies per millisecond once the
    // cache is warm.
    const verify_target: u32 = 500;
    const writer_iter_cap: usize = 2_000_000;

    const Ctx = struct {
        sc: *Sharded,
        stop: std.atomic.Value(bool) = .init(false),
        verified: std.atomic.Value(u32) = .init(0),
        torn: std.atomic.Value(u32) = .init(0),
        probes: std.atomic.Value(u32) = .init(0),
        unlocked: std.atomic.Value(u32) = .init(0),

        /// Fired between the lookup and the copy, holding — supposedly — the
        /// shard lock passed in. Bounded so a correct build pays a fixed,
        /// tiny cost per hit and can never hang.
        fn probe(ctx: ?*anyopaque, lock: *std.atomic.Mutex) void {
            const c: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = c.probes.fetchAdd(1, .monotonic);
            var i: u32 = 0;
            while (i < 256) : (i += 1) {
                if (lock.tryLock()) {
                    lock.unlock();
                    _ = c.unlocked.fetchAdd(1, .monotonic);
                    return;
                }
                std.atomic.spinLoopHint();
            }
        }

        /// Every byte of a stored value equals its round stamp, which is never
        /// 0 — so any mixture of two writes, and any zeroed page, is visible.
        fn verify(c: *@This(), v: []const u8) void {
            if (v.len != big_len or v[0] == 0) {
                _ = c.torn.fetchAdd(1, .monotonic);
                return;
            }
            for (v) |b| {
                if (b != v[0]) {
                    _ = c.torn.fetchAdd(1, .monotonic);
                    return;
                }
            }
            _ = c.verified.fetchAdd(1, .monotonic);
        }

        fn writer(c: *@This()) void {
            const buf = testing.allocator.alloc(u8, big_len) catch return;
            defer testing.allocator.free(buf);
            var round: u8 = 1;
            var i: usize = 0;
            // Keep writing until the readers have actually verified enough
            // copies — not for a fixed iteration count. A fixed count decouples
            // termination from reader progress: under CPU contention the reader
            // threads can be starved of scheduler time while this loop still
            // runs to completion, so `verified` never climbs past the assertion
            // below even though nothing is broken. `writer_iter_cap` is a hang
            // guard only (1000x the iterations that suffice on an idle
            // machine), never the pass/fail measure.
            while (c.verified.load(.monotonic) < verify_target and i < writer_iter_cap) : (i += 1) {
                @memset(buf, round);
                round = if (round == 255) 1 else round + 1;
                c.sc.put("hot", buf, 0, 0, 0); // frees the previous value
            }
            c.stop.store(true, .release);
        }

        /// Frees whatever is stored the moment it owns the lock.
        fn clearer(c: *@This()) void {
            while (!c.stop.load(.acquire)) c.sc.clear();
        }

        /// `getBuf` only, in the tightest loop possible. Deliberately no
        /// `get`: the owned-copy path allocates under the lock, and mixing the
        /// two lets one reader hold the lock across a whole writer cycle.
        fn reader(c: *@This()) void {
            const buf = testing.allocator.alloc(u8, big_len) catch return;
            defer testing.allocator.free(buf);
            while (!c.stop.load(.acquire)) {
                switch (c.sc.getBuf("hot", 0, 0, buf)) {
                    .ok => |v| c.verify(v),
                    .buffer_too_small => _ = c.torn.fetchAdd(1, .monotonic),
                    .miss => {},
                }
            }
        }

        /// The `get` counterpart, kept on its own thread so its allocation
        /// never sits inside a `getBuf` reader's critical section.
        fn owningReader(c: *@This()) void {
            while (!c.stop.load(.acquire)) {
                if (c.sc.get("hot", 0, 0) catch null) |owned| {
                    defer c.sc.free(owned);
                    c.verify(owned);
                }
            }
        }
    };

    var sc = try Sharded.init(testing.allocator, .{
        .max_bytes = 4 * big_len,
        .max_entries = 4,
        .shards = 1, // one lock: reader and writer always contend
    });
    defer sc.deinit();
    var ctx: Ctx = .{ .sc = &sc };
    sc.copy_probe = .{ .func = Ctx.probe, .ctx = &ctx };

    const r1 = try std.Thread.spawn(.{}, Ctx.reader, .{&ctx});
    const r2 = try std.Thread.spawn(.{}, Ctx.reader, .{&ctx});
    const r3 = try std.Thread.spawn(.{}, Ctx.owningReader, .{&ctx});
    const cl = try std.Thread.spawn(.{}, Ctx.clearer, .{&ctx});
    const w = try std.Thread.spawn(.{}, Ctx.writer, .{&ctx});
    w.join();
    r1.join();
    r2.join();
    r3.join();
    cl.join();

    // The exact oracle: not once, on any of thousands of copies, was the shard
    // lock available to anyone else while the copy was about to run.
    try testing.expectEqual(@as(u32, 0), ctx.unlocked.load(.monotonic));
    // The memory-shaped oracle, kept as a second opinion — it also covers a
    // release placed AFTER the probe, which the probe by construction cannot.
    try testing.expectEqual(@as(u32, 0), ctx.torn.load(.monotonic));
    // The run must actually have read values, not just raced with an empty
    // cache — otherwise "no torn value" and "never unlocked" would both be
    // vacuously true.
    try testing.expect(ctx.verified.load(.monotonic) > 100);
    try testing.expect(ctx.probes.load(.monotonic) > 100);
    try expectInvariants(&sc);
}

test "concurrent stress: parallel clear never leaves a shard behind or double-frees" {
    // A narrower race than the mixed test: writers hammer one small key set
    // while a dedicated thread clears. testing.allocator turns any double free
    // into a hard failure; `expectInvariants` catches a half-cleared shard.
    const Ctx = struct {
        sc: *Sharded,
        stop: std.atomic.Value(bool) = .init(false),

        fn writer(c: *@This()) void {
            var vbuf: [stress_val_len]u8 = undefined;
            var kbuf: [16]u8 = undefined;
            var rng: u64 = 0x123456789ABCDEF;
            var i: usize = 0;
            while (i < 30_000) : (i += 1) {
                rng = rng *% 6364136223846793005 +% 1442695040888963407;
                const id: u16 = @intCast((rng >> 33) % 64);
                encodeStressValue(&vbuf, id, @truncate(rng >> 5));
                c.sc.put(stressKey(&kbuf, id), &vbuf, 0, 0, 0);
            }
        }

        fn clearer(c: *@This()) void {
            while (!c.stop.load(.acquire)) {
                c.sc.clear();
                std.atomic.spinLoopHint();
            }
        }
    };

    var sc = try testSharded(8 * 1024, 64, 8);
    defer sc.deinit();
    var ctx: Ctx = .{ .sc = &sc };

    const w1 = try std.Thread.spawn(.{}, Ctx.writer, .{&ctx});
    const w2 = try std.Thread.spawn(.{}, Ctx.writer, .{&ctx});
    const cl = try std.Thread.spawn(.{}, Ctx.clearer, .{&ctx});
    w1.join();
    w2.join();
    ctx.stop.store(true, .release);
    cl.join();

    sc.clear();
    try testing.expectEqual(@as(usize, 0), sc.stats().entries);
    try expectInvariants(&sc);
}

// ── mutation run 2026-10-04 ─────────────────────────────────────────────────

test "stats() sums admissions, rejections, expired and evictions too -- with non-zero values" {
    // The reflective test above compares every field but its workload leaves
    // several of them at 0, where a dropped term is invisible. Here a skewed
    // workload with TTLs and a tiny cap makes each of them positive.
    var sc = try testSharded(1 << 20, 16, 2);
    defer sc.deinit();
    var kbuf: [16]u8 = undefined;
    var state: u64 = 0xDEC0DE;
    var i: i64 = 0;
    while (i < 3000) : (i += 1) {
        state = state *% 6364136223846793005 +% 1442695040888963407;
        const r = state >> 33;
        const key = if (r % 3 == 0)
            std.mem.print(&kbuf, "hot{d}", .{r % 4}) catch unreachable
        else
            std.mem.print(&kbuf, "cold{d}", .{@rem(i, 97)}) catch unreachable;
        const now = i * 10;
        sc.put(key, "vv", now, if (@rem(i, 7) == 0) 30 else 0, 0);
        var buf: [8]u8 = undefined;
        _ = sc.getBuf(key, now + 100, 0, &buf);
    }
    var sum: Stats = .{};
    for (sc.shards) |*sh| {
        const st = sh.cache.stats;
        inline for (@typeInfo(Stats).@"struct".field_names) |fname| {
            @field(sum, fname) += @field(st, fname);
        }
    }
    const agg = sc.stats();
    try testing.expect(agg.admissions > 0);
    try testing.expect(agg.rejections > 0);
    try testing.expect(agg.expired > 0);
    try testing.expect(agg.evictions > 0);
    try testing.expect(agg.rehashes > 0); // the field the aggregator once dropped
    try testing.expect(agg.entries > 0 and agg.bytes > 0);
    inline for (@typeInfo(Stats).@"struct".field_names) |fname| {
        try testing.expectEqual(@field(sum, fname), @field(agg, fname));
    }
}

test "deriveSeed gives two different seeds for the same anchor address" {
    // Doc on `seed_counter`: two caches built back to back get different
    // seeds "even if the allocator hands back the same address".
    try testing.expect(Sharded.deriveSeed(0x1000) != Sharded.deriveSeed(0x1000));
}

// ── getOrLoad (single-flight) and time-to-idle ───────────────────────────────

const LoadCtx = struct {
    sc: *Sharded,
    calls: std.atomic.Value(u32) = .init(0),
    fail: bool = false,
    /// The loader holds the load open until this many callers are waiting on
    /// its flight, so "everyone shares one load" is decided by construction
    /// and not by thread timing.
    hold_for_waiters: u32 = 0,
    waiters_seen: std.atomic.Value(u32) = .init(0),

    fn waitersOf(self: *LoadCtx, key: []const u8) u32 {
        const s = &self.sc.shards[self.sc.shardIndex(key)];
        lockAcquire(&s.lock);
        defer s.lock.unlock();
        const f = s.inflight.get(key) orelse return 0;
        return f.waiters.load(.monotonic);
    }

    fn load(ctx: ?*anyopaque, gpa: Allocator, key: []const u8) LoadError![]u8 {
        const self: *LoadCtx = @ptrCast(@alignCast(ctx.?));
        _ = self.calls.fetchAdd(1, .monotonic);
        var spins: usize = 0;
        while (spins < 2_000_000 and self.waitersOf(key) < self.hold_for_waiters) : (spins += 1) {
            std.Thread.yield() catch {};
        }
        self.waiters_seen.store(self.waitersOf(key), .monotonic);
        if (self.fail) return error.LoadFailed;
        const out = try gpa.alloc(u8, 2 + key.len);
        out[0] = 'v';
        out[1] = '-';
        @memcpy(out[2..], key);
        return out;
    }

    fn loader(self: *LoadCtx) root.Loader {
        return .{ .ctx = self, .load = load };
    }
};

test "getOrLoad: a miss loads and stores, a hit does not load again" {
    var sc = try testSharded(1 << 20, 64, 4);
    defer sc.deinit();
    var lc: LoadCtx = .{ .sc = &sc };

    const first = try sc.getOrLoad(testing.allocator, "k", 0, 0, 0, 0, lc.loader());
    defer testing.allocator.free(first);
    try testing.expectEqualStrings("v-k", first);
    try testing.expectEqual(@as(u32, 1), lc.calls.load(.monotonic));

    // Stored: a plain read finds it, and a second getOrLoad runs no loader.
    var buf: [16]u8 = undefined;
    try testing.expectEqualStrings("v-k", sc.getBuf("k", 1, 0, &buf).ok);
    const second = try sc.getOrLoad(testing.allocator, "k", 2, 0, 0, 0, lc.loader());
    defer testing.allocator.free(second);
    try testing.expectEqualStrings("v-k", second);
    try testing.expectEqual(@as(u32, 1), lc.calls.load(.monotonic));
    // The caller owns its copy: it is not the cache's storage.
    try testing.expect(first.ptr != second.ptr);
    for (sc.shards) |*s| try testing.expectEqual(@as(usize, 0), s.inflight.count());
    try expectInvariants(&sc);
}

test "getOrLoad: a loader error is returned, nothing is stored, and the next call loads again" {
    var sc = try testSharded(1 << 20, 64, 4);
    defer sc.deinit();
    var lc: LoadCtx = .{ .sc = &sc, .fail = true };

    try testing.expectError(error.LoadFailed, sc.getOrLoad(testing.allocator, "k", 0, 0, 0, 0, lc.loader()));
    var buf: [16]u8 = undefined;
    try testing.expect(sc.getBuf("k", 1, 0, &buf) == .miss);
    for (sc.shards) |*s| try testing.expectEqual(@as(usize, 0), s.inflight.count());

    lc.fail = false;
    const v = try sc.getOrLoad(testing.allocator, "k", 2, 0, 0, 0, lc.loader());
    defer testing.allocator.free(v);
    try testing.expectEqualStrings("v-k", v);
    try testing.expectEqual(@as(u32, 2), lc.calls.load(.monotonic));
}

test "getOrLoad: the entry written on a miss carries the given ttl and generation" {
    var sc = try testSharded(1 << 20, 64, 4);
    defer sc.deinit();
    var lc: LoadCtx = .{ .sc = &sc };
    const v = try sc.getOrLoad(testing.allocator, "k", 1000, 0, 100, 7, lc.loader());
    testing.allocator.free(v);
    var buf: [16]u8 = undefined;
    try testing.expect(sc.getBuf("k", 1050, 7, &buf) == .ok); // fresh: 50 < 100, gen matches
    try testing.expect(sc.getBuf("k", 1050, 8, &buf) == .miss); // generation moved on: stale, dropped
    // The same value, ttl-expired instead.
    const w = try sc.getOrLoad(testing.allocator, "k", 2000, 0, 100, 7, lc.loader());
    testing.allocator.free(w);
    try testing.expect(sc.getBuf("k", 2101, 7, &buf) == .miss);
}

test "getOrLoad: a hit that cannot be copied is OutOfMemory, not a miss and not a load" {
    var sc = try testSharded(1 << 20, 64, 4);
    defer sc.deinit();
    sc.put("k", "value", 0, 0, 0);
    var lc: LoadCtx = .{ .sc = &sc };
    var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, sc.getOrLoad(failing.allocator(), "k", 1, 0, 0, 0, lc.loader()));
    try testing.expectEqual(@as(u32, 0), lc.calls.load(.monotonic));
}

const LoadThread = struct {
    sc: *Sharded,
    lc: *LoadCtx,
    out: ?[]u8 = null,
    err: ?LoadError = null,

    fn run(t: *LoadThread) void {
        t.out = t.sc.getOrLoad(testing.allocator, "hot", 0, 0, 0, 0, t.lc.loader()) catch |e| {
            t.err = e;
            return;
        };
    }
};

fn runLoadThreads(sc: *Sharded, lc: *LoadCtx, n: usize) ![]LoadThread {
    const ts = try testing.allocator.alloc(LoadThread, n);
    errdefer testing.allocator.free(ts);
    const threads = try testing.allocator.alloc(std.Thread, n);
    defer testing.allocator.free(threads);
    for (ts) |*t| t.* = .{ .sc = sc, .lc = lc };
    for (threads, 0..) |*th, i| th.* = try std.Thread.spawn(.{}, LoadThread.run, .{&ts[i]});
    for (threads) |th| th.join();
    return ts;
}

test "getOrLoad: N threads asking for one cold key run the loader exactly once and all get the value" {
    const n: usize = 6;
    var sc = try testSharded(1 << 20, 64, 4);
    defer sc.deinit();
    var lc: LoadCtx = .{ .sc = &sc, .hold_for_waiters = n - 1 };
    const ts = try runLoadThreads(&sc, &lc, n);
    defer testing.allocator.free(ts);
    // n - 1 callers were parked on the leader's flight while it loaded:
    // single-flight really was exercised, not dodged by thread timing.
    try testing.expectEqual(@as(u32, n - 1), lc.waiters_seen.load(.monotonic));
    try testing.expectEqual(@as(u32, 1), lc.calls.load(.monotonic));
    defer for (ts) |t| if (t.out) |o| testing.allocator.free(o);
    for (ts, 0..) |t, i| {
        try testing.expect(t.err == null);
        try testing.expectEqualStrings("v-hot", t.out.?);
        // Each caller got its OWN copy.
        for (ts[0..i]) |u| try testing.expect(u.out.?.ptr != t.out.?.ptr);
    }
    for (sc.shards) |*s| try testing.expectEqual(@as(usize, 0), s.inflight.count());
    try expectInvariants(&sc);
}

test "getOrLoad: a loader failure reaches every waiter, and they do not retry" {
    const n: usize = 6;
    var sc = try testSharded(1 << 20, 64, 4);
    defer sc.deinit();
    var lc: LoadCtx = .{ .sc = &sc, .fail = true, .hold_for_waiters = n - 1 };
    const ts = try runLoadThreads(&sc, &lc, n);
    defer testing.allocator.free(ts);
    try testing.expectEqual(@as(u32, n - 1), lc.waiters_seen.load(.monotonic));
    // One load, and its error is everyone's result: no waiter ran its own.
    try testing.expectEqual(@as(u32, 1), lc.calls.load(.monotonic));
    for (ts) |t| {
        try testing.expect(t.out == null);
        try testing.expect(t.err.? == error.LoadFailed);
    }
    var buf: [16]u8 = undefined;
    try testing.expect(sc.getBuf("hot", 1, 0, &buf) == .miss);
}

/// A loader that returns `val` and, when `hold` is set, keeps its load open
/// until `release` is set or a caller is parked on a flight of generation
/// `hold_gen` (what a waiter that wrongly joined would do), so the test below
/// orders the two calls by construction, not by timing.
const GenLoadCtx = struct {
    sc: *Sharded,
    val: []const u8,
    hold: bool = false,
    hold_gen: u64 = 0,
    entered: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),
    calls: std.atomic.Value(u32) = .init(0),

    fn parkedOn(self: *GenLoadCtx, key: []const u8) bool {
        const s = &self.sc.shards[self.sc.shardIndex(key)];
        lockAcquire(&s.lock);
        defer s.lock.unlock();
        const f = s.inflight.get(key) orelse return false;
        return f.cur_gen == self.hold_gen and f.waiters.load(.monotonic) > 0;
    }

    fn load(ctx: ?*anyopaque, gpa: Allocator, key: []const u8) LoadError![]u8 {
        const self: *GenLoadCtx = @ptrCast(@alignCast(ctx.?));
        _ = self.calls.fetchAdd(1, .monotonic);
        self.entered.store(true, .release);
        var spins: usize = 0;
        while (self.hold and spins < 2_000_000 and !self.release.load(.acquire) and !self.parkedOn(key)) : (spins += 1) {
            std.Thread.yield() catch {};
        }
        return gpa.dupe(u8, self.val);
    }

    fn loader(self: *GenLoadCtx) root.Loader {
        return .{ .ctx = self, .load = load };
    }
};

const GenLoadThread = struct {
    sc: *Sharded,
    lc: *GenLoadCtx,
    cur_gen: u64,
    out: ?[]u8 = null,

    fn run(t: *GenLoadThread) void {
        t.out = t.sc.getOrLoad(testing.allocator, "k", 0, t.cur_gen, 0, t.cur_gen, t.lc.loader()) catch null;
    }
};

test "getOrLoad: a caller at another generation does not take the in-flight load's value, and that load does not overwrite its entry" {
    var sc = try testSharded(1 << 20, 64, 4);
    defer sc.deinit();
    var old: GenLoadCtx = .{ .sc = &sc, .val = "old", .hold = true, .hold_gen = 1 };
    var new: GenLoadCtx = .{ .sc = &sc, .val = "new" };

    // A load at generation 1 is in flight ...
    var t: GenLoadThread = .{ .sc = &sc, .lc = &old, .cur_gen = 1 };
    const th = try std.Thread.spawn(.{}, GenLoadThread.run, .{&t});
    var spins: usize = 0;
    while (!old.entered.load(.acquire) and spins < 2_000_000) : (spins += 1) std.Thread.yield() catch {};
    try testing.expect(old.entered.load(.acquire));

    // ... when the caller has moved on to generation 2: it loads for itself.
    const got = sc.getOrLoad(testing.allocator, "k", 0, 2, 0, 2, new.loader());
    old.release.store(true, .release);
    th.join();
    defer if (t.out) |o| testing.allocator.free(o);
    const v = try got;
    defer testing.allocator.free(v);
    try testing.expectEqualStrings("new", v);
    try testing.expectEqual(@as(u32, 1), new.calls.load(.monotonic));
    // The generation-1 caller still gets its own load's value.
    try testing.expectEqualStrings("old", t.out.?);
    try testing.expectEqual(@as(u32, 1), old.calls.load(.monotonic));
    // The superseded load finished last but stored nothing over generation 2.
    var buf: [8]u8 = undefined;
    try testing.expectEqualStrings("new", sc.getBuf("k", 1, 2, &buf).ok);
    for (sc.shards) |*s| try testing.expectEqual(@as(usize, 0), s.inflight.count());
    try expectInvariants(&sc);
}

const KeyedLoadThread = struct {
    sc: *Sharded,
    lc: *GenLoadCtx,
    key: []const u8,
    cur_gen: u64,
    out: ?[]u8 = null,

    fn run(t: *KeyedLoadThread) void {
        t.out = t.sc.getOrLoad(testing.allocator, t.key, 0, t.cur_gen, 0, t.cur_gen, t.lc.loader()) catch null;
    }
};

test "mutation 2026-11-25: getOrLoad: a superseded load that finishes first leaves the newer flight registered under the newer caller's key" {
    var sc = try testSharded(1 << 20, 64, 4);
    defer sc.deinit();
    var old: GenLoadCtx = .{ .sc = &sc, .val = "old", .hold = true, .hold_gen = 1 };
    // The newer load parks until a caller has joined its flight (generation 2).
    var new: GenLoadCtx = .{ .sc = &sc, .val = "new", .hold = true, .hold_gen = 2 };
    var third: GenLoadCtx = .{ .sc = &sc, .val = "third" };

    // The old leader's key is a buffer that dies as soon as it has finished.
    const old_key = try testing.allocator.dupe(u8, "k");
    var t1: KeyedLoadThread = .{ .sc = &sc, .lc = &old, .key = old_key, .cur_gen = 1 };
    const th1 = try std.Thread.spawn(.{}, KeyedLoadThread.run, .{&t1});
    var spins: usize = 0;
    while (!old.entered.load(.acquire) and spins < 2_000_000) : (spins += 1) std.Thread.yield() catch {};
    try testing.expect(old.entered.load(.acquire));

    // Generation 2 supersedes the flight and keeps loading.
    var t2: KeyedLoadThread = .{ .sc = &sc, .lc = &new, .key = "k", .cur_gen = 2 };
    const th2 = try std.Thread.spawn(.{}, KeyedLoadThread.run, .{&t2});
    spins = 0;
    while (!new.entered.load(.acquire) and spins < 2_000_000) : (spins += 1) std.Thread.yield() catch {};
    try testing.expect(new.entered.load(.acquire));

    // The superseded load finishes while the newer one is still in flight, and its key is freed.
    old.release.store(true, .release);
    th1.join();
    testing.allocator.free(old_key);
    try testing.expectEqualStrings("old", t1.out.?); // the superseded caller still gets its own load's value
    testing.allocator.free(t1.out.?);

    // A caller at generation 2 must find the newer flight and wait on it, not start a third load.
    var t3: KeyedLoadThread = .{ .sc = &sc, .lc = &third, .key = "k", .cur_gen = 2 };
    const th3 = try std.Thread.spawn(.{}, KeyedLoadThread.run, .{&t3});
    th3.join(); // returns once the newer loader sees the parked waiter and finishes
    new.release.store(true, .release);
    th2.join();
    defer if (t2.out) |o| testing.allocator.free(o);
    defer if (t3.out) |o| testing.allocator.free(o);
    try testing.expectEqual(@as(u32, 0), third.calls.load(.monotonic));
    try testing.expectEqual(@as(u32, 1), new.calls.load(.monotonic));
    try testing.expectEqualStrings("new", t3.out.?);
    try testing.expectEqualStrings("new", t2.out.?);
    for (sc.shards) |*s| try testing.expectEqual(@as(usize, 0), s.inflight.count());
    try expectInvariants(&sc);
}

test "idle_ttl_ns through the shards: a read refreshes the deadline, silence expires the entry, and it counts as expired" {
    var sc = try Sharded.init(testing.allocator, .{
        .max_bytes = 1 << 20,
        .max_entries = 64,
        .shards = 4,
        .idle_ttl_ns = 100,
    });
    defer sc.deinit();
    sc.put("k", "v", 0, 0, 0);
    var buf: [8]u8 = undefined;
    try testing.expect(sc.getBuf("k", 90, 0, &buf) == .ok); // 90 idle <= 100
    // Without the refresh at 90 this would be 180 idle: expired.
    try testing.expect(sc.getBuf("k", 180, 0, &buf) == .ok);
    try testing.expectEqual(@as(u64, 0), sc.stats().expired);
    try testing.expect(sc.getBuf("k", 281, 0, &buf) == .miss); // 101 idle > 100
    try testing.expectEqual(@as(u64, 1), sc.stats().expired);
    try testing.expectEqual(@as(usize, 0), sc.stats().entries);
}
