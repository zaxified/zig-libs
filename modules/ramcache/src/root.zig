// SPDX-License-Identifier: MIT

//! ramcache — bounded in-memory cache with two independent freshness axes
//! and W-TinyLFU admission/eviction.
//!
//! Serving a repeated lookup (same DB query, same fetched URL, same computed
//! blob) from RAM in ~ns instead of re-executing it in ~ms is the whole point.
//! Each entry carries two *independent* freshness axes:
//!
//!   * **TTL** (`ttl_ns`): wall-time expiry. `ttl_ns <= 0` = never expire by
//!     time. Typical for external/remote data with a tunable staleness budget.
//!   * **generation** (`gen`): logical invalidation. `gen == 0` = not tied to
//!     a generation (TTL-only). A non-zero `gen` entry is stale the moment the
//!     caller's current generation differs — bump one counter to invalidate
//!     every derived entry at once. Stale entries are dropped **lazily on the
//!     next `get`** — there is no sweep.
//!
//! Design notes:
//!   * Pure `std`, dependency-free. The caller supplies the clock (`now_ns`)
//!     and the generation counter on every call, so this module has NO
//!     time/global dependency and every test is deterministic.
//!   * Bounded by both entry count and total value bytes. Eviction is
//!     **W-TinyLFU**: new entries land in a small admission *window* (~1% of
//!     capacity, first in, first out) that feeds a segmented main region
//!     (probation + protected, a hit promotes probation → protected). Under
//!     pressure the
//!     window's LRU *candidate* contends with the main region's LRU *victim*
//!     and is admitted only if its recent access frequency is higher —
//!     otherwise the candidate is dropped and the proven-hot victim stays.
//!     One-hit wonders therefore cannot flush the hot set (scan resistance).
//!     Frequency lives in a fixed-size 4-bit Count-Min Sketch with a
//!     doorkeeper bit set and periodic halving ("aging", every ~10× capacity
//!     samples) so it tracks *recent* frequency, not all-time. TTL-expired
//!     entries are always evicted first (a free win before any frequency
//!     logic). Each region is an **intrusive doubly linked queue** (a
//!     min-heap over TTL deadlines beside it), so picking a victim is O(1)
//!     to look at and O(1) to maintain (the expiry heap O(log n)) — never a
//!     scan.
//!   * **A hit writes to its own node and nothing else** (2026-12-29): a
//!     mark that the entry was used and a 4-bit count of its hits. No queue
//!     move, no sketch write. The queues settle the marks when an eviction
//!     looks at a head of the main region: a marked probation head is
//!     promoted, a marked protected head goes to the back (CLOCK's second
//!     chance, at most 8 per look), and the count is what the entry brings
//!     to the admission contest on top of the sketch's estimate for its key
//!     (and goes into the sketch when the entry leaves). Until then a hit
//!     moved the entry in its queue and recorded it in the sketch: writes to
//!     two neighbouring nodes and two sketch lines per lookup, a quarter of
//!     a hit's time. The victim scan used to be a
//!     full-map scan per region, run up to three times per insert, which made one insert O(max_entries): the audited
//!     `pagecache` cost 93.5 us per 4 KiB page fill at a 4096-page pool,
//!     more CPU than the NVMe read it was avoiding, against 0.8 us now.
//!     A buffer pool is exactly the "modest entry counts" assumption's
//!     counterexample, so the assumption is gone rather than restated.
//!   * **Time-to-idle, read-through, adaptive window (all opt-in, 2026-10-11):**
//!     `Options.idle_ttl_ns` expires an entry that has not been read for that
//!     long (effective deadline = earlier of write TTL and idle deadline, kept
//!     in the same expiry heap); `getOrLoad` is the read-through call
//!     (`Sharded.getOrLoad` is single-flight); `Options.adaptive_window` lets a
//!     hill climber resize the admission window. Defaults keep every earlier
//!     behaviour.
//!   * **Provenance:** W-TinyLFU per Einziger & Friedman, "TinyLFU: A Highly
//!     Efficient Cache Admission Policy"; design refs Caffeine (Apache-2.0)
//!     and ristretto (MIT) — behavior only, clean-room, no source copied.
//!   * **Ownership:** keys and values are duped into the cache's own
//!     allocator on `put`; freed on evict, replace, and clear. A slice
//!     returned by `get` borrows the cache's storage — it is valid only until
//!     that key is next replaced, evicted, or cleared. Copy it if you need it
//!     longer. `bytes` tracks value payloads only (the cap the user tunes).
//!   * **Concurrency = single owner.** The cache is NOT internally
//!     synchronized — no lock, by design (`meta.concurrency = .single_owner`).
//!     One thread/event loop owns the instance; a caller who needs to share it
//!     across threads either wraps it in their own lock or uses this module's
//!     **`Sharded`** (see `sharded.zig`) — N independent `Cache` instances,
//!     each behind its own lock, selected by a hash of the key. `Sharded` is a
//!     wrapper *alongside* `Cache`, never a lock inside it: the single-owner
//!     hit path stays lock-free for the five modules that own an instance from
//!     one thread. Its semantics differ where sharding forces them to
//!     (per-shard eviction, non-atomic aggregates, a value handoff that cannot
//!     return a borrowed slice) — all of that is documented on `Sharded`.
//!   * `put` silently no-ops on OOM — a cache miss is never fatal. If the
//!     frequency sketch itself cannot be allocated, the cache degrades to
//!     plain LRU eviction (admission gate always passes).
//!   * **Write-behind seam (opt-in, for a caller-driven persistence layer):**
//!     every entry carries a *dirty* bit (`put` sets it; `markClean` clears
//!     it) and `Options.on_evict` is an optional hook fired just before an
//!     entry's value is freed — on eviction (W-TinyLFU victim or lazy
//!     TTL/generation drop), replacement (`put` over an existing key), and
//!     clear (once per entry). A write-behind coordinator marks nothing
//!     itself (every `put` is already dirty-by-definition); it periodically
//!     `drainDirty`s to flush proactively and calls `markClean` once
//!     persisted, with `on_evict`'s `dirty` flag as the safety net so a
//!     write is never silently dropped by an eviction that races the
//!     flusher. Unused (no callback, dirty bit never inspected), this costs
//!     one extra `bool` per entry and changes nothing else.

const std = @import("std");
const keyedhash = @import("keyedhash");
const builtin = @import("builtin");

/// The internally-synchronized wrapper: N independent `Cache` instances, one
/// lock each, picked by a hash of the key. Its own doc comment carries the
/// full contract — the value handoff, the per-shard eviction semantics, and
/// what the aggregate operations do and do not guarantee.
pub const Sharded = @import("sharded.zig").Sharded;

/// Private steps of `Cache` that this module's other test files drive; empty
/// outside a test build.
pub const test_steps = if (builtin.is_test) struct {
    pub fn settleHits(c: *Cache) void {
        c.settleHits();
    }
} else struct {};

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Bounded in-memory cache — W-TinyLFU admission/eviction, TTL, generation invalidation; sharded thread-safe wrapper.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    // Describes `Cache`, this module's primary type: one thread/loop owns it,
    // lock-free by design. The opt-in `Sharded` wrapper in the same module is
    // internally synchronized (it would tag `.threadsafe`); the vocabulary has
    // one tag per module, so it names the default type.
    .concurrency = .single_owner,
    .model_after = "W-TinyLFU (TinyLFU paper, Einziger & Friedman; Caffeine/ristretto design, clean-room); generation-tie novel",
    .deps = .{"keyedhash"},
};

/// Cumulative counters + current occupancy. `hits`/`misses`/`evictions`/
/// `expired`/`admissions`/`rejections` are lifetime totals (survive `clear`);
/// `entries`/`bytes` mirror the current contents.
pub const Stats = struct {
    hits: u64 = 0,
    misses: u64 = 0,
    evictions: u64 = 0,
    /// Times the index was rebuilt to shed tombstones (see `Cache.removals`).
    rehashes: u64 = 0,
    expired: u64 = 0,
    /// Candidates that won the W-TinyLFU frequency contest against the main
    /// region's LRU victim (the victim was evicted instead).
    admissions: u64 = 0,
    /// Candidates denied by the frequency gate (the candidate was dropped,
    /// the proven-hot victim stayed). Every admission/rejection also counts
    /// as one eviction — `evictions` keeps its original meaning (an entry
    /// removed to make room).
    rejections: u64 = 0,
    entries: usize = 0,
    bytes: usize = 0,
    /// Entries with at least one live borrow (`pin`/`reserve` not yet
    /// matched by `release`). Such an entry is never chosen as an eviction
    /// victim, so while this is non-zero the cache may legitimately sit
    /// **over** `max_entries`/`max_bytes`: a borrowed page is resident by
    /// definition. Includes doomed entries (overwritten or removed while
    /// still borrowed — no longer findable, memory still alive for the
    /// borrower), which is why this can exceed `entries`.
    pinned: usize = 0,
};

/// Why an entry left the cache — passed to `on_evict` alongside the outgoing
/// key/value so a write-behind coordinator can tell an ordinary
/// capacity/staleness-driven removal from an explicit overwrite from a bulk
/// flush.
pub const EvictReason = enum {
    /// W-TinyLFU capacity pressure (frequency-contest victim, or a
    /// degenerate LRU fallback) **or** a lazy TTL/generation-stale drop
    /// (both `get`'s lazy drop and `evictStep`'s expired-first check route
    /// through the same removal — a dirty-but-stale entry fires this too,
    /// not a different reason, since either way it left uninvited).
    evicted,
    /// `put` overwrote an existing key with a new value; `value`/`dirty`
    /// describe the value that was just replaced.
    replaced,
    /// `clear()` dropped every entry — fired once per entry, in map
    /// iteration order (not LRU order).
    cleared,
};

/// Caller hook fired just before an entry's backing memory is freed, for
/// every way an entry can leave the cache — see `EvictReason`. Never fired
/// on a plain `get` hit or miss. `dirty` is the entry's dirty bit at the
/// moment of removal (see the dirty-set / write-behind seam on `Cache`) so
/// the hook doubles as a last-chance flush point before the memory goes
/// away. `ctx` is `Options.on_evict_ctx` verbatim. Called synchronously from
/// inside `get`/`put`/`clear` — keep it cheap (or hand off). Calling back into
/// this `Cache` from it: read-only calls (`get` hit/miss, `isDirty`,
/// `markClean`) are fine; any call that adds or removes an entry (`put`,
/// `reserve`, `remove`, `clear`, the first `pin` of an entry, the last
/// `release`, `discard`, or a `get` that drops a stale entry) panics with
/// "ramcache: mutating call from inside an on_evict/DirtyFn callback".
pub const OnEvictFn = *const fn (ctx: ?*anyopaque, key: []const u8, value: []const u8, dirty: bool, reason: EvictReason) void;

/// `drainDirty` sweep callback — see `Cache.drainDirty`. The same re-entrancy
/// rule as `OnEvictFn` applies.
pub const DirtyFn = *const fn (ctx: ?*anyopaque, key: []const u8, value: []const u8) void;

/// Tunables, fixed at `init`.
pub const Options = struct {
    /// Cap on the sum of stored value bytes. An item larger than this is
    /// never stored at all.
    max_bytes: usize,
    /// Cap on the number of entries. ⚠ The frequency sketch is allocated and
    /// zeroed on first access: about 24 bytes x `ceilPowerOfTwo(max_entries)`
    /// (2^31 entries = 48 GiB). Size this for the memory you mean to spend.
    max_entries: usize,
    /// Longest key (bytes) the cache will store. A longer key is refused like
    /// an oversized value: `put`/`putKey`/`putDefault` are no-ops, `reserve`
    /// returns null, `getOrLoad` loads but does not store (lookups of such a
    /// key simply miss). Keys are copied into the cache but are not part of
    /// `max_bytes`, so without this cap a client choosing key lengths could
    /// make the footprint unbounded; with it the memory bound is
    /// `max_entries * max_key_len + max_bytes` plus the per-entry node
    /// overhead (~150 bytes). Raise it for legitimately long keys, e.g. URLs.
    max_key_len: usize = 4096,
    /// Cap on the value bytes held by borrows: entries with a live `pin` /
    /// `reserve`, including *parked* ones (overwritten, removed or cleared while
    /// borrowed). Those sit outside `max_bytes` eviction, so without a cap a
    /// caller holding borrows while the key is overwritten keeps every old copy
    /// alive. `pin` returns null (use the copying path) and `reserve` returns
    /// null when the borrow would push the total past the cap. `null` (the
    /// default) = `max_bytes`; raise it if more than `max_bytes` must be
    /// borrowable at once.
    max_pinned_bytes: ?usize = null,
    /// TTL applied by `putDefault`. `<= 0` = never expire by time.
    default_ttl_ns: i64 = 0,
    /// Optional write-behind hook; see `OnEvictFn`. Null (default) = no-op —
    /// behavior and performance are unchanged from before this existed.
    on_evict: ?OnEvictFn = null,
    /// Opaque pointer handed to every `on_evict` call.
    on_evict_ctx: ?*anyopaque = null,
    /// Time-to-idle (Caffeine `expireAfterAccess`, otter `ExpiryAccessing`):
    /// an entry not read for this long is expired, whatever its write-TTL says.
    /// A hit (`get`, `pin`, `Sharded.getBuf`) and a `put` both refresh the idle
    /// deadline; the effective deadline of an entry is
    /// `min(inserted + ttl, last access + idle_ttl_ns)`. Idle expiry counts in
    /// `Stats.expired` when a `get` or `pin` finds the entry, like a write-TTL
    /// expiry; an expired entry that the eviction step takes first, to make
    /// room, counts in `Stats.evictions` (as Caffeine's `evictionCount` counts
    /// expirations). `<= 0` = off (the default),
    /// treated exactly like `default_ttl_ns <= 0`: no assert, no clamp, simply
    /// "never expires by idleness". A `release` does not count as an access
    /// (it has no clock); the `pin` that opened the borrow did.
    idle_ttl_ns: i64 = 0,
    /// Adaptive admission window (Caffeine/otter hill climber). Off by
    /// default, which keeps the fixed ~1 % window and every existing behaviour.
    /// On: the hit rate is sampled over `10 x max_entries` lookups, and the
    /// window share is stepped up or down by a decaying step toward the
    /// better hit rate, bounded to `[1 entry, 80 % of max_entries]`. See
    /// `Cache.climbIfDue`. The step is `int(0.0625 x max_entries)` entries
    /// first, so a cache under ~16 entries never moves its window.
    adaptive_window: bool = false,
    /// Secret of the one key hash (`Cache.keyFor`) that the map, the frequency
    /// sketch and `Sharded`'s shard choice share. `null` (the default) takes
    /// `keyedhash.Key.local().aes()`: a key of the process's own (read its
    /// limits on `Key.local`) that hashes with AES rounds where the processor
    /// has them and with SipHash-1-3 where not (what that trades, on
    /// `Key.aes`). A key given here is used as it is: `.random(io)` where an
    /// `Io` is at hand keeps the cache on SipHash, `Key.random(io).aes()`
    /// takes the faster hash. A fixed key makes placement and admission
    /// reproducible (tests), and whoever knows it can search for keys that
    /// share one map slot.
    hash_key: ?keyedhash.Key = null,
};

/// Why `getOrLoad` produced no value. `OutOfMemory` is the allocator failing
/// (the caller's `gpa` for the returned copy, or the in-flight table);
/// `LoadFailed` is whatever the `Loader` reported -- the cache stays agnostic
/// about *why*, a caller that needs the reason keeps it in its `ctx`.
pub const LoadError = error{ LoadFailed, OutOfMemory };

/// The value producer handed to `getOrLoad`.
pub const Loader = struct {
    ctx: ?*anyopaque,
    /// Produce the value for `key` into a `gpa`-owned slice (the allocator
    /// `getOrLoad` was given; the cache or the caller frees it). `Sharded`
    /// calls it at most once per key at a time and WITHOUT holding the shard
    /// lock. A loader that re-enters `Sharded.getOrLoad` for its own key on the
    /// same thread is detected and gets `error.LoadFailed` (it would otherwise
    /// wait for itself). A cycle across threads (loader A waits on key B whose
    /// loader waits on key A) is NOT detected: a documented contract.
    load: *const fn (ctx: ?*anyopaque, gpa: std.mem.Allocator, key: []const u8) LoadError![]u8,
};

/// 4-bit Count-Min Sketch + doorkeeper with periodic aging, per the TinyLFU
/// paper (Einziger & Friedman). Tracks the *recent* access frequency of keys
/// in a fixed allocation sized to the cache capacity:
///   * `depth` 4-bit counters per key (16 packed per u64), all inside ONE
///     64-byte block picked by the key's hash — Caffeine's block layout, so a
///     record touches one cache line of counters, not `depth` scattered ones.
///     Within the block, counter `i` lives in word `2i` or `2i+1`, nibble
///     picked by a byte of the second hash. Estimate = min over the `depth`
///     counters (CMS never underestimates).
///   * A doorkeeper bit set absorbs the first occurrence of each key, so
///     one-hit wonders never touch the counters; its bit adds 1 to estimates.
///   * Aging: after ~10× capacity recorded samples, every counter is halved
///     and the doorkeeper cleared, so stale popularity decays away.
/// The layout was rows × width with one counter per row (5 cache lines per
/// record with the doorkeeper); on a 16-shard cache the sketches outgrow L1
/// and those loads were the largest part of a miss (bench 2026-10-11).
const FrequencySketch = struct {
    counters: []align(64) u64, // blocks of 8 words, 4-bit counters
    doorkeeper: []u64, // bloom-style bit set, one bit per key hash
    block_mask: usize, // number of 8-word blocks - 1 (power of two)
    dk_bits: usize, // doorkeeper size in bits, power of two
    samples: u64 = 0,
    sample_limit: u64,

    const depth = 4;
    const words_per_block = 8;

    fn init(alloc: std.mem.Allocator, capacity: usize) !FrequencySketch {
        // 8 × capacity counter columns of `depth` counters each (power of
        // two): with the sample window capped at ~10× capacity, the expected
        // per-counter collision noise stays ~1, so a cold key cannot
        // impersonate a hot one even in a tiny cache. 2 bytes per column.
        const base = try std.math.ceilPowerOfTwo(usize, @max(capacity, 16));
        // Checked: a `max_entries` near the top of `usize` (the "unlimited"
        // idiom) must degrade to the plain-LRU fallback like any other sketch
        // that cannot be allocated, not wrap in `base * 8` (sweep RC-1).
        const width = std.math.mul(usize, base, 8) catch return error.OutOfMemory;
        const words = (std.math.mul(usize, depth, width) catch return error.OutOfMemory) / 16;
        const counters = try alloc.alignedAlloc(u64, .@"64", words);
        errdefer alloc.free(counters);
        @memset(counters, 0);
        const dk_bits = std.math.mul(usize, width, 8) catch return error.OutOfMemory; // 8 doorkeeper bits per counter column
        const doorkeeper = try alloc.alloc(u64, dk_bits / 64);
        @memset(doorkeeper, 0);
        return .{
            .counters = counters,
            .doorkeeper = doorkeeper,
            .block_mask = words / words_per_block - 1,
            .dk_bits = dk_bits,
            .sample_limit = @as(u64, base) * 10, // ~10× capacity, per the paper
        };
    }

    fn deinit(self: *FrequencySketch, alloc: std.mem.Allocator) void {
        alloc.free(self.counters);
        alloc.free(self.doorkeeper);
    }

    /// Both sketch hashes re-mixed from the key's one hash (`Cache.Key.hash`,
    /// the map's own), as Caffeine re-spreads one hash: no pass over the key
    /// bytes here at all. Re-mixed twice rather than used as is, so the
    /// doorkeeper bit and the block do not reuse the bits that pick the map
    /// slot and the shard. Until 2026-10-25 the sketch ran its own Wyhash
    /// pass (and before 2026-10-11 two).
    fn hashPair(key_hash: u64) [2]u64 {
        const a = mix64(key_hash);
        return .{ a, mix64(a) };
    }

    /// splitmix64's finalizer.
    fn mix64(x: u64) u64 {
        var z = x +% 0x9E3779B97F4A7C15;
        z = (z ^ (z >> 30)) *% 0xBF58476D1CE4E5B9;
        z = (z ^ (z >> 27)) *% 0x94D049BB133111EB;
        return z ^ (z >> 31);
    }

    /// Word index and nibble shift of the key's counter `i` (< depth).
    inline fn slot(self: *const FrequencySketch, h: [2]u64, i: usize) struct { usize, u6 } {
        const block: usize = @intCast((h[0] >> 32) & self.block_mask);
        const b: u64 = h[1] >> @intCast(i * 8);
        const word = block * words_per_block + 2 * i + @as(usize, @intCast(b & 1));
        return .{ word, @intCast(((b >> 1) & 15) * 4) };
    }

    /// Record one access of `key`. O(1), allocation-free.
    fn record(self: *FrequencySketch, key_hash: u64) void {
        const h = hashPair(key_hash);
        self.samples += 1;
        const dk_idx: usize = @intCast(h[0] & (self.dk_bits - 1));
        const dk_mask = @as(u64, 1) << @intCast(dk_idx & 63);
        if (self.doorkeeper[dk_idx >> 6] & dk_mask == 0) {
            // first sighting since the last reset — the doorkeeper absorbs it
            self.doorkeeper[dk_idx >> 6] |= dk_mask;
        } else {
            for (0..depth) |i| {
                const word, const shift = self.slot(h, i);
                const cur = (self.counters[word] >> shift) & 0xF;
                if (cur < 15) self.counters[word] += @as(u64, 1) << shift;
            }
        }
        if (self.samples >= self.sample_limit) self.reset();
    }

    /// Credit `count` accesses of `key` at once: the hits an entry collected
    /// on its node, handed over when it leaves the cache, so a key that comes
    /// back is remembered. Not a sample: the hits were counted towards aging
    /// when they happened.
    fn add(self: *FrequencySketch, key_hash: u64, count: u8) void {
        const h = hashPair(key_hash);
        var left: u64 = count;
        const dk_idx: usize = @intCast(h[0] & (self.dk_bits - 1));
        const dk_mask = @as(u64, 1) << @intCast(dk_idx & 63);
        if (left != 0 and self.doorkeeper[dk_idx >> 6] & dk_mask == 0) {
            self.doorkeeper[dk_idx >> 6] |= dk_mask;
            left -= 1;
        }
        if (left == 0) return;
        for (0..depth) |i| {
            const word, const shift = self.slot(h, i);
            const cur = (self.counters[word] >> shift) & 0xF;
            self.counters[word] += @min(left, 15 - cur) << shift;
        }
    }

    /// Estimated recent frequency of `key` (never underestimates within the
    /// CMS error bounds; capped at 15 + 1 doorkeeper bit).
    fn estimate(self: *const FrequencySketch, key_hash: u64) u64 {
        const h = hashPair(key_hash);
        var min: u64 = 15;
        for (0..depth) |i| {
            const word, const shift = self.slot(h, i);
            const cur = (self.counters[word] >> shift) & 0xF;
            if (cur < min) min = cur;
        }
        const dk_idx: usize = @intCast(h[0] & (self.dk_bits - 1));
        const dk_hit = (self.doorkeeper[dk_idx >> 6] >> @intCast(dk_idx & 63)) & 1;
        return min + dk_hit;
    }

    /// Aging: halve every counter and clear the doorkeeper so the sketch
    /// tracks recent frequency, not all-time counts.
    fn reset(self: *FrequencySketch) void {
        for (self.counters) |*w| w.* = (w.* >> 1) & 0x7777777777777777;
        @memset(self.doorkeeper, 0);
        self.samples >>= 1;
    }
};

pub const Cache = struct {
    /// W-TinyLFU segment an entry currently lives in.
    const Region = enum(u2) {
        window, // admission window (~1% of capacity, plain LRU)
        probation, // main SLRU: not yet re-referenced since admission
        protected, // main SLRU: re-referenced at least once (hot)
    };

    // Hill-climber constants, from otter v2.3.0 `policy.go:30-35` (the same
    // values Caffeine uses). Kept verbatim: restart threshold 0.05, initial and
    // restart step 6.25 % of the capacity, decay 0.98 per sample.
    const hill_restart_threshold: f64 = 0.05;
    const hill_step_percent: f64 = 0.0625;
    const hill_step_decay: f64 = 0.98;
    /// Sample length in lookups, as a multiple of `max_entries` (otter takes
    /// its sketch's `sampleSize`, `sketch.go:63-65`, which is `10 x maximum`).
    const hill_sample_factor = 10;

    /// Per-entry node: the entry itself (`entry`), its key bytes, and the
    /// links that make victim selection O(1) instead of a full-map scan.
    ///
    /// One heap allocation per entry, the key bytes trailing the struct
    /// (`createNode`), and the map holds only `*Node` (Caffeine's node-in-map
    /// shape). A `*Node` is stable across rehashes, so the region queues and
    /// the expiry heap link to it directly. A lookup is the map's metadata,
    /// its key slot, then this node -- three dependent loads on three memory
    /// pages. It used to be five (metadata, key slot, a separately allocated
    /// key copy, the map's value slot, then the node): on a resident
    /// `pagecache` scan each was a cache and TLB miss per leaf, the largest
    /// part of a borrow (kvtree scan vs bbolt, 2026-10-11).
    ///
    /// Layout (2026-12-29), fixed by `extern` so that it does not follow the
    /// compiler's field order: bytes 0 to 63 are the queue line (hash, queue
    /// links, expiry heap, doom list: what eviction and the borrow seam
    /// read), bytes 64 to 119 the lookup line (lengths, times, generation,
    /// borrow count, hit count and flags: everything a hit reads or writes),
    /// the key bytes follow at 120 and the value behind them on a word
    /// boundary when node, key and value fit in `inline_limit` bytes
    /// (`Node.fits`). The allocation is aligned to a cache line, so a hit on
    /// a key of at most 8 bytes with a 64-byte value reads two lines of the
    /// node and nothing else of the entry. Until then the node was 184 bytes
    /// with a hit's fields over three of its lines, the key on a fourth and
    /// the value in an allocation of its own.
    const Node = extern struct {
        /// The key's hash under `Cache.hash_key` (`Cache.keyFor`), computed
        /// once when the key arrives: the map, the sketch and (in `Sharded`)
        /// the shard choice all read it, and a rehash or an admission contest
        /// never passes over the key bytes again.
        hash: u64,
        /// Logical time of the node's last append to its region queue
        /// (`lruPush`); ticks rise strictly from a queue's head to its tail.
        /// The queue order itself is the recency order — `tick` is what the
        /// tests check it against.
        tick: u64 = 0,
        /// Effective expiry instant (`Cache.deadlineFor`: the earlier of the
        /// write-TTL deadline and the idle deadline) — the ordering key of the
        /// expiry heap. Meaningful only while `exp_idx != not_queued`.
        deadline: i64 = 0,
        /// Links in `Cache.lru[@backingInt(region)]`, meaningful
        /// only while `bits.queued`. Not queued while the entry is deliberately
        /// out of the index (borrowed — see `pins` — or doomed).
        prev: ?*Node = null,
        next: ?*Node = null,
        /// Position in `Cache.exp`, or `not_queued` for an entry with no
        /// deadline (no TTL and no idle TTL) or while borrowed.
        exp_idx: u32 = not_queued,
        /// Position in `Cache.doomed`, or `not_queued` when the node is a
        /// live map entry. A *doomed* node is one whose entry was
        /// overwritten, removed, cleared or expired while a borrow was still
        /// outstanding: it is unlinked from the map (so it can never be
        /// served again, no stale hits) but its allocation, with the value in
        /// it or beside it, lives until the last `release`, so the borrower
        /// reads its snapshot rather than freed memory.
        doom_idx: u32 = not_queued,
        /// The expiry deadline `release` files the node under when its last
        /// borrow ends (`deadlineFor` of the entry's times), valid while
        /// `bits.pin_timed`; read and written through `pinDeadline` and
        /// `setPinDeadline`. Meaningful only while `pins > 0`. Kept current
        /// by everything that changes those times while the entry is
        /// borrowed -- `pin`, `reserve` and `touchIdle` (an overwrite of a
        /// borrowed entry dooms it instead) -- so `release` re-files the node
        /// without looking its key up again: that second hash lookup was a
        /// fifth of a resident `pagecache` borrow (kvtree scan profile,
        /// 2026-10-11).
        pin_deadline: i64 = 0,
        /// The value's bytes while `bits.external`: a value that does not
        /// fit in the node's allocation (`fits`) has one of its own.
        ext: [*]u8 = undefined,

        // ── the lookup line starts here, at byte 64 ──

        /// Length of the value (`value`).
        value_len: usize,
        /// Length of the key bytes behind the node (`keyBytes`).
        key_len: usize,
        inserted_ns: i64 = 0,
        ttl_ns: i64 = 0, // <= 0 → never expire by time
        /// Last read or write, for `Options.idle_ttl_ns`. Written even when
        /// idle expiry is off (one store per hit), so no mode switch exists.
        last_access_ns: i64 = 0,
        gen: u64 = 0, // 0 → not generation-tied (TTL only)
        /// Live borrow count: `pin`/`reserve` increment it, `release`
        /// decrements it. A node with `pins > 0` is taken out of its region
        /// and expiry heaps, and victim selection only ever reads a heap
        /// root — so a borrowed entry is normally never even *considered*,
        /// at zero cost per eviction. `release` puts it back.
        ///
        /// ⚠ Two different properties rest on two different things, and an
        /// earlier version of this comment conflated them:
        ///
        ///   * *No use-after-free* is `dropKeyReason`'s `pins > 0` check,
        ///     which dooms rather than frees. The unlinking is not what
        ///     prevents it.
        ///   * *Eviction still terminates* is the unlinking itself. A node
        ///     that stays in a heap after it is doomed has `key = &.{}`
        ///     (`parkNode`), so `regionLru`/`findExpiredKey` hand
        ///     `evictStep` a key the map does not hold and nothing is
        ///     removed. Until `evictStep` grew its progress guard that was an
        ///     unbounded loop in `maintain`; with the guard it is a cache
        ///     stuck over its cap. Neither is a fast-path concern.
        ///
        /// So: do NOT delete the unlinking on the grounds that the suites stay
        /// green. Deleting `expRemove` alone *is* green across `ramcache`,
        /// `pagecache` and `kvtree` — measured — because no test used to reach
        /// the shape; `borrow: a doomed TTL node must not stall eviction`
        /// reaches it, and that test fails when the unlinking goes.
        pins: u32 = 0,
        /// `Cache.freq_epoch` when `freq` was last brought up to date.
        freq_epoch: u16 = 0,
        /// Hits while resident, 0 to 15, halved once per aging period
        /// (`freq_epoch` says as of which): the entry's own share of the
        /// frequency the admission contest compares. The sketch holds the
        /// rest (what the key collected as inserts, and before it was last
        /// evicted). A hit used to write the sketch instead: two cache lines
        /// away from everything else a lookup touches.
        freq: u8 = 0,
        bits: Bits = .{},

        const not_queued: u32 = std.math.maxInt(u32);

        comptime {
            if (@sizeOf(usize) == 8) {
                std.debug.assert(@offsetOf(Node, "value_len") == 64);
                std.debug.assert(@sizeOf(Node) == 120);
            }
        }

        /// Where a value stored in the node starts: behind the key bytes, on
        /// a word boundary.
        fn valueOffset(key_len: usize) usize {
            return std.mem.alignForward(usize, @sizeOf(Node) + key_len, @sizeOf(usize));
        }

        /// Whether a value of `value_len` bytes lives in the allocation of a
        /// node with a key of `key_len` bytes. Decided by the two lengths
        /// alone, so a node's allocation is known from its fields
        /// (`allocLen`) and a value is inline exactly when it could be.
        fn fits(key_len: usize, value_len: usize) bool {
            return value_len <= inline_limit and valueOffset(key_len) <= inline_limit - value_len;
        }

        /// Bytes of the node's allocation.
        fn allocLen(n: *const Node) usize {
            return valueOffset(n.key_len) + if (n.bits.external) @as(usize, 0) else n.value_len;
        }

        /// The key bytes behind the node, whatever its state: what the map
        /// compares (it holds no doomed node).
        inline fn keyBytes(n: *const Node) []const u8 {
            const p: [*]const u8 = @ptrCast(n);
            return p[@sizeOf(Node)..][0..n.key_len];
        }

        /// The key while the entry is in the map; empty once the node is
        /// doomed (`parkNode`), so a stale queue or heap reference can never
        /// name a key the map holds again.
        pub fn key(n: *const Node) []const u8 {
            return if (n.doom_idx != not_queued) &.{} else n.keyBytes();
        }

        /// The value's bytes: in the node's allocation, or in their own.
        pub inline fn value(n: *Node) []u8 {
            if (n.bits.external) return n.ext[0..n.value_len];
            const p: [*]u8 = @ptrCast(n);
            return p[valueOffset(n.key_len)..][0..n.value_len];
        }

        /// The deadline `release` files the node under; null = none.
        fn pinDeadline(n: *const Node) ?i64 {
            return if (n.bits.pin_timed) n.pin_deadline else null;
        }

        fn setPinDeadline(n: *Node, deadline_ns: ?i64) void {
            n.bits.pin_timed = deadline_ns != null;
            if (deadline_ns) |d| n.pin_deadline = d;
        }
    };

    /// Largest node allocation that holds its value: node, key bytes and
    /// value together, eight cache lines. A value that does not fit gets an
    /// allocation of its own, as every value had until 2026-12-29. The bound
    /// keeps what an allocator with power-of-two size classes rounds up to
    /// no larger than the node and the value took apart before (at 4 KiB,
    /// a page cache's value, the node's 120 bytes would double the class).
    const inline_limit = 512;

    /// The node's flags: one byte of its lookup line.
    const Bits = packed struct(u8) {
        /// W-TinyLFU segment the entry lives in. On the node, so moving a
        /// queue head between regions never looks the key up again (it used
        /// to: one hash per SLRU demotion).
        region: Region = .window,
        /// Hit since the node was last appended to its queue (`lruPush`
        /// clears it). A hit sets this and moves nothing; in the main region
        /// the queue's head pays for it when it is next looked at as the
        /// region's oldest entry (`regionLru`): a referenced head is re-filed
        /// instead of taken. That is CLOCK's second chance in place of an LRU
        /// move per hit, which wrote to two neighbouring nodes every time.
        referenced: bool = false,
        /// In its region's queue (`Node.prev`, `Node.next`).
        queued: bool = false,
        /// False between `reserve` and `commit`: the entry is in the map, but
        /// its bytes are uninitialized, so `get`, `pin` and `drainDirty` treat
        /// it as absent (`lookupFilled`), and `on_evict` stays silent for it
        /// — an entry can die in that window (overwritten, removed,
        /// cleared, TTL-dropped) and its value must not be handed to a
        /// caller's hook, which is the rule `discard` already states for
        /// itself. Every other way of creating an entry writes its value
        /// before publishing it, hence the `true` default.
        filled: bool = true,
        /// Write-behind dirty bit: `put` sets it (a write not yet known to
        /// be persisted); the coordinator clears it via `markClean` once it
        /// has durably persisted the value. Unused by the cache itself —
        /// purely a passenger bit for the caller.
        dirty: bool = false,
        /// The value has an allocation of its own (`Node.ext`).
        external: bool = false,
        /// `Node.pin_deadline` holds a deadline (`Node.pinDeadline`).
        pin_timed: bool = false,
    };

    /// Key bytes and their hash under this cache's `hash_key` —
    /// `Cache.keyFor` makes one. The `*Key` methods take it so a caller that
    /// already hashed the key (`Sharded`, which picks the shard from the same
    /// hash) does not pay a second pass over the bytes. A `Key` whose `hash`
    /// is not `keyFor(bytes).hash` breaks the map's lookups: never build one by
    /// hand except from that hash.
    pub const Key = struct {
        bytes: []const u8,
        hash: u64,
    };

    /// The `Key` of `bytes` for this cache: one pass of the keyed hash under
    /// `hash_key`.
    pub fn keyFor(self: *const Cache, bytes: []const u8) Key {
        return .{ .bytes = bytes, .hash = self.hash_key.hash(bytes) };
    }

    fn keyOf(n: *const Node) Key {
        return .{ .bytes = n.key(), .hash = n.hash };
    }

    /// The map hashes a node by its stored hash and compares its key bytes.
    const NodeContext = struct {
        pub fn hash(_: NodeContext, n: *Node) u64 {
            return n.hash;
        }
        pub fn eql(_: NodeContext, a: *Node, b: *Node) bool {
            keyedhash.countCompare();
            return std.mem.eql(u8, a.keyBytes(), b.keyBytes());
        }
    };

    /// Looks a node up by a caller's `Key`.
    const KeyAdapter = struct {
        pub fn hash(_: KeyAdapter, k: Key) u64 {
            return k.hash;
        }
        pub fn eql(_: KeyAdapter, k: Key, n: *Node) bool {
            keyedhash.countCompare();
            return std.mem.eql(u8, k.bytes, n.keyBytes());
        }
    };

    alloc: std.mem.Allocator,
    /// Kept at most half full (std's default is 80 %): a miss probes until a
    /// free slot, and at 80 % those runs were the part of a miss that was
    /// ours to cut -- get_miss 37.1 → 34.2 ns, put_evict 258 → 197 ns,
    /// zipf_mixed 145 → 131 ns (`bench-ramcache`, 2026-10-25), for ~7 bytes
    /// more per entry (a slot is a pointer plus a metadata byte).
    map: std.HashMapUnmanaged(*Node, void, NodeContext, 50) = .empty,
    /// Bumped whenever the index relocates its slots (a grow, a rebuild):
    /// `scan` restarts a walk whose cursor predates it.
    map_epoch: u32 = 0,
    bytes: usize = 0,
    options: Options,
    /// `Options.hash_key`, or the one `init` took from `Key.local().aes()`.
    hash_key: keyedhash.Key,
    stats: Stats = .{},
    tick: u64 = 0, // logical clock, bumped on every region-queue append
    window_count: usize = 0,
    probation_count: usize = 0,
    protected_count: usize = 0,
    sketch: ?FrequencySketch = null, // lazily allocated on the first insert
    /// Aging periods so far (halvings of the sketch); `Node.freq` is halved
    /// lazily against it.
    freq_epoch: u16 = 0,
    /// Hits counted towards the next aging period (the sketch counts the
    /// inserts): hits and inserts together make the sample, as when every
    /// hit was recorded in the sketch.
    hit_samples: u64 = 0,
    sketch_failed: bool = false, // OOM on sketch alloc → degrade to plain LRU
    prng: u64 = 0x9E3779B97F4A7C15, // deterministic LCG for tie-break admission
    /// One intrusive doubly linked queue per region (Caffeine's access-order
    /// deque): `head` is that region's least-recently-used entry, `tail` its
    /// most recent. A hit, an insert, a move between regions and a `release`
    /// all append at the tail, so every operation is O(1) with no allocation.
    /// Was one binary min-heap per region ordered by tick: O(log n) per hit,
    /// one pointer dereference per level, the larger part of a hit's cost
    /// (bench vs otter, 2026-10-11).
    lru: [3]Queue = .{ .{}, .{}, .{} },
    /// Min-heap over `Node.deadline`, holding only entries with a TTL:
    /// `items[0]` is the soonest to expire, so "is any entry expired?" is one
    /// comparison instead of a scan. (The old scan returned whichever expired
    /// entry hash order reached first — "any", explicitly; this returns the
    /// earliest, which is a subset of the same answer.)
    exp: std.ArrayListUnmanaged(*Node) = .empty,
    /// Nodes whose entry died while borrowed (see `Node.doom_idx`). They own
    /// their value bytes and are freed by the last matching `release`. The
    /// list's capacity is reserved up-front by `pin`/`reserve` — one slot per
    /// borrowed entry — precisely so that parking a borrow can never fail
    /// midway and be forced to free memory somebody is still reading.
    doomed: std.ArrayListUnmanaged(*Node) = .empty,
    /// Entries with `node.pins > 0`, live-in-map plus doomed. Mirrored into
    /// `Stats.pinned`; also the reservation target for `doomed`'s capacity.
    pinned_entries: usize = 0,
    /// Value bytes of every entry with `pins > 0`, live or doomed (added on the
    /// 0 -> 1 pin / at `reserve`, subtracted on the last release / `discard`).
    pinned_bytes: usize = 0,
    /// Instrumentation: entries examined by `regionLru` + `findExpiredKey`,
    /// the two functions that used to walk the whole map on every insert.
    /// After this fix each call examines exactly one, so the count per `put`
    /// is flat in `max_entries`; a regression to a linear scan makes it grow
    /// with capacity. That is the acceptance criterion the audit set, and the
    /// regression test reads this counter rather than a clock.
    maintenance_visits: u64 = 0,
    /// Instrumentation: entries `removeMatching` examined (queue nodes in pass
    /// 1, the map's slot count per scan in pass 2). Linear in the cache size per call; the sweep
    /// RC-6 regression test reads this counter rather than a clock.
    match_visits: u64 = 0,
    /// Entries removed from `map` since its last rebuild. ⛔ std's open-addressing
    /// map leaves a TOMBSTONE per removal and hands the slot back to `available`
    /// (`removeByIndex`: `available += 1`), so a remove-then-insert workload --
    /// which is what a cache under miss pressure IS -- never triggers the grow
    /// that would clear them. The table fills with tombstones until it has no
    /// free slot left, and from then on every lookup of an ABSENT key (the `pin`
    /// before every `reserve`) walks the whole table. Measured on pagecache over
    /// a flat backend, 4 KiB pages, 93 % misses: 700 000 instructions per access
    /// at a 1 024-entry budget, 92 % of them in the map's probe loop; the same
    /// probe with the rebuild below: see the CHANGELOG. `maintain` rebuilds the
    /// index once this passes a quarter of the capacity.
    removals: u32 = 0,
    /// Current admission-window size in entries while `Options.adaptive_window`
    /// is on (otter `windowMaximum`); unused otherwise (`windowCap` then
    /// derives the fixed ~1 %).
    window_adapt: usize,
    /// Hill-climber sample: lookups that hit / missed since the last climb
    /// (otter `hitsInSample` / `missesInSample`).
    hc_hits: u64 = 0,
    hc_misses: u64 = 0,
    /// Hit rate of the previous sample (otter `previousSampleHitRate`).
    hc_prev_rate: f64 = 0,
    /// Signed step in entries (otter `stepSize`); negative = shrink the window.
    hc_step: f64,
    /// Instrumentation: completed climber samples. Tests read it to prove a
    /// run reached the climber at all.
    climbs: u64 = 0,
    /// True while a caller callback (`on_evict`, a `drainDirty` `DirtyFn`) is
    /// running. The structural entry points (`put`, `reserve`, `clear`, `remove`,
    /// the first `pin`, the last `release`, `discard`, lazy drops) panic when they
    /// see it, instead of mutating the maps the interrupted operation is walking
    /// (sweep RC-3). Read only on those slow paths, never on a `get` hit.
    in_hook: bool = false,

    fn pinCap(self: *const Cache) usize {
        return self.options.max_pinned_bytes orelse self.options.max_bytes;
    }

    /// ~1% of `max_entries` (min 1) — the fixed admission window.
    fn baseWindow(max_entries: usize) usize {
        if (max_entries == 0) return 0;
        return @max(1, max_entries / 100);
    }

    pub fn init(alloc: std.mem.Allocator, options: Options) Cache {
        return .{
            .alloc = alloc,
            .options = options,
            .hash_key = options.hash_key orelse keyedhash.Key.local().aes(),
            .window_adapt = baseWindow(options.max_entries),
            .hc_step = -hill_step_percent * @as(f64, @floatFromInt(options.max_entries)),
        };
    }

    pub fn deinit(self: *Cache) void {
        self.clear();
        // Tearing the cache down with borrows still outstanding is a caller
        // bug, but leaking their bytes would only turn it into a second one.
        for (self.doomed.items) |n| self.destroyNode(n);
        self.doomed.deinit(self.alloc);
        self.map.deinit(self.alloc);
        self.exp.deinit(self.alloc);
        if (self.sketch) |*s| s.deinit(self.alloc);
    }

    /// Return the cached value for `key` if it is still fresh (TTL not expired
    /// AND — for generation-tied entries — `entry.gen == cur_gen`). A stale
    /// entry is dropped in passing so its memory is reclaimed (lazy drop — the
    /// only reclamation besides eviction; there is no sweep). `null` = miss
    /// (caller fetches). Pass `cur_gen = 0` for TTL-only lookups.
    /// A hit counts on the entry itself (`Node.freq`) and marks it as used
    /// (`Node.bits.referenced`), so repeatedly used keys build up admission
    /// credit and keep their place; neither the queues nor the sketch are
    /// written. A miss records nothing (Caffeine and otter do the same): in
    /// the read-through shape the `put` that follows the miss counts the
    /// request once, in the sketch, and a key that is never stored has no
    /// use for credit.
    /// The returned slice borrows the cache's storage: valid until this key is
    /// replaced, evicted, or the cache is cleared.
    pub fn get(self: *Cache, key: []const u8, now_ns: i64, cur_gen: u64) ?[]const u8 {
        return self.getKey(self.keyFor(key), now_ns, cur_gen);
    }

    /// `get` for a key already hashed (`keyFor`).
    pub fn getKey(self: *Cache, k: Key, now_ns: i64, cur_gen: u64) ?[]const u8 {
        self.climbIfDue();
        const e = self.lookupFilled(k) orelse {
            self.stats.misses += 1;
            self.noteOutcome(false);
            return null;
        };
        const ttl_expired = self.timeExpired(e, now_ns);
        const gen_stale = e.gen != 0 and e.gen != cur_gen;
        if (ttl_expired or gen_stale) {
            self.stats.expired += 1;
            self.stats.misses += 1;
            self.noteOutcome(false);
            // Inside a callback the stale entry stays (a normal call drops it
            // later): dropping would be a structural mutation (sweep REV-RC-2).
            if (!self.in_hook) _ = self.dropKey(k);
            return null;
        }
        // The whole of a hit's bookkeeping is on the node the lookup already
        // loaded: no queue move, no sketch write. Recency and the SLRU
        // promotion are settled when the entry reaches its queue's head
        // (`regionLru`).
        self.noteHit(e);
        self.noteOutcome(true);
        self.touchIdle(e, now_ns);
        self.stats.hits += 1;
        return e.value();
    }

    /// Insert or replace `key` (both key and value are duped into the cache's
    /// allocator). `ttl_ns <= 0` = no time expiry; `gen == 0` = TTL-only (not
    /// invalidated by a generation bump). New entries land in the W-TinyLFU
    /// admission window; under capacity pressure the window's LRU contends
    /// with the main region's LRU victim on recent frequency (expired entries
    /// are always evicted first). Silently no-ops on OOM (a cache miss is
    /// never fatal).
    pub fn put(self: *Cache, key: []const u8, value: []const u8, now_ns: i64, ttl_ns: i64, gen: u64) void {
        self.putKey(self.keyFor(key), value, now_ns, ttl_ns, gen);
    }

    /// `put` for a key already hashed (`keyFor`).
    pub fn putKey(self: *Cache, k: Key, value: []const u8, now_ns: i64, ttl_ns: i64, gen: u64) void {
        const key = k.bytes;
        self.noHook();
        if (key.len > self.options.max_key_len) return; // sweep RC-4: keys are not in max_bytes
        if (self.entryOf(k)) |e| replace: {
            if (value.len > self.options.max_bytes) {
                // Same single-item ceiling a fresh insert enforces below. It
                // has to be checked HERE too: without it an update-only
                // workload (a fixed key set, written over and over — the
                // session-store / write-behind shape) never takes the insert
                // path again, so `max_bytes` stops being a bound at all.
                //
                // Dropping the entry rather than refusing the write is the
                // same call the pinned branch below makes: keeping the old
                // bytes would serve pre-write data indefinitely, which is the
                // stale-hit class a write-through cache exists to prevent. The
                // key simply becomes absent, so the next `get` misses and the
                // caller refetches. Reason is `.evicted`, not `.replaced` —
                // nothing took the entry's place.
                _ = self.dropKey(k);
                return;
            }
            if (e.pins > 0) {
                // Somebody is reading the current bytes. Freeing them here is
                // the `ocspcache` use-after-free shape verbatim, and *refusing*
                // the write would leave the cache serving pre-write bytes —
                // the stale-hit class a write-through cache exists to prevent.
                // So do neither: park the old value with its borrower (it
                // leaves the map immediately, so it can never be served again)
                // and fall through to insert the new value as a fresh entry.
                self.doomEntry(k, .replaced);
                break :replace;
            }
            var node = e; // survives a rewrite of the same size: same key, same slot
            // An entry can only be replaced in place when nothing borrows it,
            // and an unfilled reservation is borrowed by definition (`pins`
            // is 1 from birth), so this path never inherits `filled == false`.
            std.debug.assert(node.bits.filled);
            // A write over a resident key is a use of it, like a hit.
            self.noteHit(node);
            if (value.len == node.value_len) {
                // Same size: the bytes go into the storage the entry has. No
                // allocation, so nothing here can fail. The hook sees the old
                // bytes first. `value` may be the slice a `get` returned.
                const old = node.value();
                self.fireOnEvict(node, key, old, node.bits.dirty, .replaced);
                if (value.ptr != old.ptr) @memcpy(old, value);
            } else {
                // Another size: storage of the new size, the stored key and
                // the entry's place kept (`resizeValue`; `e` is stale after it).
                //
                // A `catch return` here would leave the OLD value in the map
                // and report nothing -- exactly the stale-hit class the
                // `max_bytes` branch above refuses by name, arrived at through
                // the allocator instead. `pagecache`'s write-through refresh
                // calls this after the durable write has already landed, so
                // the resident copy would then be pre-write bytes served as a
                // hit, forever. Absent is a miss; stale is corruption. Drop
                // the key instead.
                node = self.resizeValue(k, node, value) orelse {
                    _ = self.dropKey(k);
                    return;
                };
            }
            node.inserted_ns = now_ns;
            node.ttl_ns = ttl_ns;
            node.gen = gen;
            node.bits.dirty = true; // a fresh write, not yet known to be persisted
            node.last_access_ns = now_ns;
            self.expUpdate(node, self.deadlineFor(now_ns, ttl_ns, now_ns));
            // A replace can push `bytes` over the cap just as an insert can
            // (a bigger value for the same key), so it owes the same eviction
            // pass. `node` may be dangling once this returns — `maintain` can
            // evict the entry just written — so nothing below may touch it.
            self.maintain(now_ns);
            self.syncStats();
            return;
        }
        if (value.len > self.options.max_bytes) return; // never cache an item larger than the whole cache
        self.noteAccess(k.hash);
        const node = self.createNode(k, value.len) orelse return;
        @memcpy(node.value(), value);
        // Reserve the expiry slot BEFORE the map insert, so that once the
        // entry exists it is guaranteed to be reachable from the index. An
        // entry the index does not know about could never be chosen as a
        // victim. (The region queue is intrusive and needs no reservation.)
        const reserved = blk: {
            if (self.deadlineFor(now_ns, ttl_ns, now_ns) != null)
                self.exp.ensureUnusedCapacity(self.alloc, 1) catch break :blk false;
            self.reserveMapSlot() catch break :blk false;
            break :blk true;
        };
        if (!reserved) {
            self.destroyNode(node);
            return;
        }
        node.inserted_ns = now_ns;
        node.ttl_ns = ttl_ns;
        node.gen = gen;
        node.bits.dirty = true; // a fresh write, not yet known to be persisted
        node.last_access_ns = now_ns;
        self.map.putAssumeCapacityNoClobber(node, {});
        // Capacity was reserved above, so this cannot fail. Called for effect
        // in every build mode; the assert only checks the reservation held.
        self.lruPush(.window, node);
        if (self.deadlineFor(now_ns, ttl_ns, now_ns)) |d| {
            const queued = self.expPush(node, d);
            std.debug.assert(queued);
        }
        self.window_count += 1;
        self.bytes += value.len;
        self.maintain(now_ns);
        self.syncStats();
    }

    /// `put` with `Options.default_ttl_ns` as the TTL.
    pub fn putDefault(self: *Cache, key: []const u8, value: []const u8, now_ns: i64, gen: u64) void {
        self.put(key, value, now_ns, self.options.default_ttl_ns, gen);
    }

    /// Read-through: the cached value for `key` (a copy owned by `gpa`, free it
    /// with `gpa`), or on a miss the value `loader` produces, which is stored
    /// (`put` semantics: admission may decline it, the caller still gets it)
    /// and returned. `cur_gen` is the lookup's current generation, `ttl_ns` and
    /// `gen` describe the entry written on a miss (`Cache.get` / `Cache.put`).
    ///
    /// `Cache` is single-owner, so this is the trivial non-concurrent shape —
    /// no in-flight table, the loader simply runs on the owning thread. It
    /// exists so a caller can switch between `Cache` and `Sharded.getOrLoad`
    /// (which does single-flight) without touching call sites. The loader must
    /// not call back into this cache. A `LoadFailed` leaves the cache as the
    /// miss's `get` left it.
    pub fn getOrLoad(
        self: *Cache,
        gpa: std.mem.Allocator,
        key: []const u8,
        now_ns: i64,
        cur_gen: u64,
        ttl_ns: i64,
        gen: u64,
        loader: Loader,
    ) LoadError![]u8 {
        const k = self.keyFor(key);
        if (self.getKey(k, now_ns, cur_gen)) |v| return gpa.dupe(u8, v);
        const loaded = try loader.load(loader.ctx, gpa, key);
        self.putKey(k, loaded, now_ns, ttl_ns, gen);
        return loaded;
    }

    /// Drop every entry (e.g. a manual cache flush). Keeps map capacity, the
    /// cumulative hit/miss/eviction counters, and the frequency sketch (the
    /// popularity history stays useful across a flush).
    pub fn clear(self: *Cache) void {
        self.noHook();
        // Every hook runs BEFORE the first node is freed, so a hook that
        // reads the cache (`get` hit, `isDirty`, ...) never walks the map into a
        // freed node (sweep RC-3). Skipped entirely without a hook.
        if (self.options.on_evict != null) {
            var hit = self.map.keyIterator();
            while (hit.next()) |np| {
                const n = np.*;
                self.fireOnEvict(n, n.key(), n.value(), n.bits.dirty, .cleared);
            }
        }
        var it = self.map.keyIterator();
        while (it.next()) |np| {
            const n = np.*;
            if (n.pins > 0) {
                // Borrowed: unlink it like every other entry (a `clear` must
                // really leave nothing findable — that is what pagecache's
                // six invalidation guards rest on) but hand the bytes to the
                // borrower rather than freeing them under it.
                self.parkNode(n);
                continue;
            }
            self.destroyNode(n);
        }
        self.map.clearRetainingCapacity();
        self.lru = .{ .{}, .{}, .{} };
        self.exp.clearRetainingCapacity();
        self.bytes = 0;
        self.window_count = 0;
        self.probation_count = 0;
        self.protected_count = 0;
        self.syncStats();
    }

    /// Explicitly remove one entry if present — frees its key/value/index
    /// node, updates `stats`/`bytes`/region counts, and fires `on_evict` with
    /// reason `.evicted` (the same reason capacity-driven removal uses: from
    /// the caller's perspective the entry left uninvited either way). O(1)
    /// map lookup plus the same O(log n) heap removal capacity eviction
    /// already pays — never a scan. Returns `true` if `key` was resident and
    /// removed, `false` if it was already absent (harmless no-op, same shape
    /// as `markClean`).
    ///
    /// This is the targeted counterpart to `clear()`: a caller that owns a
    /// narrower invalidation scope than "everything" (e.g. `pagecache`
    /// forgetting one file's pages on close, without discarding every other
    /// open file's hot pages) does not have to pay for a full-cache wipe.
    ///
    /// Removing a key that is currently borrowed (see `pin`) still returns
    /// `true` and still makes it immediately unfindable; the value bytes are
    /// handed to the borrower and freed by the last `release` instead of here.
    pub fn remove(self: *Cache, key: []const u8) bool {
        return self.dropKey(self.keyFor(key));
    }

    /// Remove every resident entry whose key starts with `prefix`; returns how
    /// many were removed. Each removal is exactly `remove`, so a borrowed
    /// entry still becomes unfindable immediately and its bytes still outlive
    /// the call with the borrower.
    ///
    /// This exists for callers whose invalidation scope is a *key prefix*
    /// rather than one key or the whole cache -- `pagecache` forgetting one
    /// file handle's pages on close, where the alternatives were a full
    /// `clear()` (discarding every other open file's hot pages) or a side
    /// table of every page index the handle ever touched. That side table grew
    /// with the STORE, which is the one quantity a bounded page cache exists
    /// to decouple RAM from; this walks the resident set instead, which is
    /// bounded by `max_pages` by construction.
    ///
    /// Cost: O(resident entries) per call, whatever the number of matches (it
    /// walks every entry once); do not call it per request with a
    /// client-chosen prefix on a large cache.
    ///
    /// Allocation-free, and therefore infallible, and linear: one walk of the
    /// region queues removes every unborrowed match; borrowed entries (in no
    /// queue) need one map scan batched through a stack buffer, run only when
    /// something is borrowed or an `on_evict` hook is set. Until 2026-10-23 it
    /// re-scanned the map after EVERY removal (~10^10 steps for one file close
    /// over a 1 GiB resident `pagecache`), until 2026-10-30 after every 512.
    pub fn removeMatching(self: *Cache, prefix: []const u8) usize {
        var removed: usize = 0;
        // Pass 1: the three region queues hold every unborrowed resident node,
        // and unlinking one does not disturb the walk (`next` is read first;
        // `dropKey` frees only `n`). One O(n) pass (sweep RC-6).
        for (0..3) |r| {
            var cur = self.lru[r].head;
            while (cur) |n| {
                cur = n.next;
                self.match_visits += 1;
                const nk = n.key();
                if (nk.len < prefix.len or !std.mem.eql(u8, nk[0..prefix.len], prefix)) continue;
                if (self.dropKey(keyOf(n))) removed += 1;
            }
        }
        // Pass 2: borrowed (and unfilled) nodes are in no queue, and an
        // `on_evict` hook may have reordered the queues under pass 1 (a `get`
        // hit moves its node). Only then is the map scanned, batch by batch:
        // removing invalidates the map iterator.
        if (self.pinned_entries == self.doomed.items.len and self.options.on_evict == null) return removed;
        var batch: [remove_batch]Key = undefined;
        while (true) {
            var n: usize = 0;
            self.match_visits += self.map.capacity(); // a scan walks every slot
            var it = self.map.keyIterator();
            while (it.next()) |np| {
                const k = np.*.key();
                if (k.len < prefix.len) continue;
                if (!std.mem.eql(u8, k[0..prefix.len], prefix)) continue;
                batch[n] = keyOf(np.*);
                n += 1;
                if (n == batch.len) break;
            }
            // Each slice is its own node's key: dropping one frees only that
            // one, so the rest of the batch stays valid.
            for (batch[0..n]) |k| _ = self.dropKey(k);
            removed += n;
            if (n < batch.len) break;
        }
        return removed;
    }

    const remove_batch = 512;

    // ── borrow seam: zero-copy reads out of cache storage ───────────────────
    //
    // `get` returns a slice into cache storage that is only valid "until this
    // key is replaced, evicted, or the cache is cleared" — a rule a caller can
    // only obey by copying immediately, which is exactly the per-hit `memcpy`
    // `pagecache` pays. `pin` removes that rule instead of restating it: while
    // a borrow is outstanding the entry is not an eviction candidate at all
    // (it is out of the heaps victim selection reads), and any operation that
    // *would* have destroyed it parks the bytes with the borrower instead.
    //
    // The enforcement is structural rather than documentary: there is no
    // eviction path that has to remember to check a flag, because a pinned
    // node is not reachable from the structures eviction chooses from.

    /// A read-only borrow of one entry's value bytes, valid until `release`.
    /// Opaque: hold it, read `bytes`, hand it back.
    pub const Borrow = struct {
        /// Cache-owned bytes. Valid for exactly the borrow's lifetime — and
        /// unlike `get`'s result, that lifetime survives eviction pressure,
        /// an overwrite of the same key, `remove`, and `clear`.
        bytes: []const u8,
        node: *Node,
    };

    /// A borrow of *uninitialized* storage from `reserve`, to be filled in
    /// place and then `commit`ed (or `discard`ed if the fill fails).
    pub const Fill = struct {
        /// Uninitialized cache-owned bytes. Write all of them before
        /// `commit`; anything left unwritten becomes cached garbage.
        bytes: []u8,
        node: *Node,
    };

    /// Like `get`, but returns a *borrow* instead of a bare slice: no copy is
    /// needed, because the entry cannot be evicted, replaced or cleared out
    /// from under the returned bytes until `release`. `null` = miss, or the
    /// borrow bookkeeping could not be allocated (treat as a miss and use the
    /// copying path — never a silent stale hit).
    ///
    /// While borrowed the entry does not participate in eviction, so a cache
    /// whose whole capacity is borrowed simply admits nothing new (`put`
    /// no-ops, as it already does under memory pressure) and may sit over its
    /// nominal cap; `Stats.pinned` reports how many entries are in that state.
    ///
    /// Unlike `get` this does **not** promote a probation entry to protected:
    /// the entry is out of the region queues for the borrow's duration, so it
    /// has no region membership to move. It does refresh the entry's tick, so
    /// `release` re-files it as recently used.
    pub fn pin(self: *Cache, key: []const u8, now_ns: i64, cur_gen: u64) ?Borrow {
        const k = self.keyFor(key);
        self.climbIfDue();
        const e = self.lookupFilled(k) orelse {
            self.stats.misses += 1;
            self.noteOutcome(false);
            return null;
        };
        const ttl_expired = self.timeExpired(e, now_ns);
        const gen_stale = e.gen != 0 and e.gen != cur_gen;
        if (ttl_expired or gen_stale) {
            self.stats.expired += 1;
            self.stats.misses += 1;
            self.noteOutcome(false);
            // Inside a callback the stale entry stays (a normal call drops it
            // later): dropping would be a structural mutation (sweep REV-RC-2).
            if (!self.in_hook) _ = self.dropKey(k);
            return null;
        }
        const value = e.value();
        if (!self.pinEntry(e)) {
            self.stats.misses += 1;
            self.noteOutcome(false);
            return null;
        }
        self.noteHit(e);
        self.noteOutcome(true);
        // The node just left the expiry heap (`pinEntry`), so only the stamp
        // moves; `release` files it again under the deadline this implies.
        e.last_access_ns = now_ns;
        e.setPinDeadline(self.deadlineFor(e.inserted_ns, e.ttl_ns, now_ns));
        self.stats.hits += 1;
        self.syncStats();
        return .{ .bytes = value, .node = e };
    }

    /// Insert `key` with `len` bytes of **uninitialized** cache storage and
    /// hand back a writable borrow of it, so a caller that would otherwise
    /// fill a scratch buffer and then `put` (two copies of the payload) can
    /// produce the value straight into its final home (one). The entry is
    /// pinned from birth, and until `commit` it is a MISS for `get`, `pin`
    /// and `drainDirty`: its bytes are uninitialized, and the producer may
    /// have to wait for them -- a fiber reading a page from disk into the
    /// slot parks there, and another fiber on the same thread may look the
    /// key up meanwhile (found from the web-server consumer's research register H4, 2026-09-29:
    /// `pagecache.preadRef` does exactly that). The reader then fetches for
    /// itself; whichever `put`/`reserve` lands later replaces the other, and
    /// a borrow of the replaced one keeps its bytes (the doomed-entry rule).
    /// The key still occupies its map slot and its bytes count against the
    /// budget from `reserve` on.
    ///
    /// Finish with `commit` (keep it, downgrade to a read borrow) or `discard`
    /// (the fill failed — remove it without ever exposing the garbage).
    /// `null` on OOM or when `len` exceeds the whole cache's byte budget —
    /// and a `null` return leaves the cache **exactly as it was**, including
    /// any entry `key` already had. A reservation that both fails and evicts
    /// would be an invisible loss: the caller is told to use the copying path
    /// and has no way to learn that its previous value went with the refusal.
    pub fn reserve(self: *Cache, key: []const u8, len: usize, now_ns: i64, ttl_ns: i64, gen: u64) ?Fill {
        const k = self.keyFor(key);
        self.noHook();
        if (key.len > self.options.max_key_len) return null; // sweep RC-4
        self.noteAccess(k.hash);
        if (len > self.options.max_bytes) return null;
        if (self.pinned_bytes +| len > self.pinCap()) return null; // sweep REV-RC-3
        // Every fallible step runs FIRST, before anything is mutated: the
        // parking slot, the map slot, and the three allocations. That is what
        // makes the promise above true, and it is also what makes the
        // `.replaced` reason below honest — by the time the old entry is
        // dropped, the entry that replaces it is certain to exist. (`put`'s
        // ceiling path makes the same distinction the other way round: it
        // drops with `.evicted`, because nothing takes the entry's place.)
        self.doomed.ensureTotalCapacity(self.alloc, self.pinned_entries + 1) catch return null;
        self.reserveMapSlot() catch return null;
        const node = self.createNode(k, len) orelse return null;
        const vbuf = node.value();
        // Nothing below this line can fail.
        if (self.entryOf(k)) |e| {
            // Same reasoning as `put`: an existing entry is either freed or,
            // if borrowed, parked — never left findable with old bytes.
            if (e.pins > 0) self.doomEntry(k, .replaced) else _ = self.dropKeyReason(k, .replaced);
        }
        // Born borrowed, so out of the queue until `release` appends it.
        node.pins = 1;
        node.bits.filled = false;
        node.setPinDeadline(self.deadlineFor(now_ns, ttl_ns, now_ns));
        node.inserted_ns = now_ns;
        node.ttl_ns = ttl_ns;
        node.gen = gen;
        node.bits.dirty = true;
        node.last_access_ns = now_ns;
        self.map.putAssumeCapacityNoClobber(node, {});
        // Deliberately NOT pushed into the window heap or the expiry heap:
        // `pins == 1`, and a pinned node is out of the index (see `Node.pins`).
        // `release` files it in the moment the borrow ends.
        self.pinned_entries += 1;
        self.pinned_bytes += len;
        self.window_count += 1;
        self.bytes += len;
        self.maintain(now_ns); // makes room by evicting *other* entries
        self.syncStats();
        return .{ .bytes = vbuf, .node = node };
    }

    /// Downgrade a filled `Fill` to a read-only borrow of the same bytes,
    /// keeping the pin. Release it with `release` like any other borrow.
    ///
    /// A `Fill` is **consumed** by whichever of `commit`/`discard` it reaches
    /// first, and a `Borrow` by `release`. They are plain copyable structs
    /// holding a `*Node`, so a stale copy used a second time is a
    /// use-after-free the cache cannot always see: once the node has been
    /// freed there is nothing left to ask. The `filled` flag catches the half
    /// that is still detectable — a second `commit`, or a `discard` after a
    /// `commit` whose borrow is still outstanding — as a Debug assert here.
    /// Using a `Fill` after the entry it named has been freed is undetectable
    /// by construction and is the caller's rule to keep.
    pub fn commit(self: *Cache, f: Fill) Borrow {
        _ = self;
        // Checked (not `assert`: a second commit would silently skew the pin
        // count in a release build -- sweep RC-2).
        if (f.node.pins == 0 or f.node.bits.filled) @panic("ramcache: commit of a Fill that is not an outstanding reservation");
        f.node.bits.filled = true;
        return .{ .bytes = f.bytes, .node = f.node };
    }

    /// Throw away a reservation whose fill failed. The entry is removed —
    /// always, including when the caller holds a second borrow of it — without
    /// firing `on_evict`: the bytes were never written, and handing a caller's
    /// hook uninitialized memory would be a disclosure, not a hook.
    /// Consumes the `Fill`; see `commit` for what that does and does not
    /// catch.
    pub fn discard(self: *Cache, f: Fill) void {
        const n = f.node;
        self.noHook();
        if (n.pins == 0 or n.bits.filled) @panic("ramcache: discard of a Fill that is not an outstanding reservation");
        if (n.doom_idx != Node.not_queued) {
            // Something already unlinked it (a put/remove/clear/TTL drop on
            // the same key between `reserve` and here). It is out of the map
            // already and its bytes are parked, so an ordinary release — which
            // frees them if ours is the last — is exactly right.
            n.bits.filled = true; // no longer a reservation: `release` refuses unfilled nodes
            self.release(.{ .bytes = f.bytes, .node = n });
            return;
        }
        if (n.pins != 1) {
            // Unreachable through the public API since an unfilled entry is a
            // miss for `pin` (2026-09-29); kept, because the price of being
            // wrong about that is garbage served, not a slower path.
            // The caller also `pin`ned the key it was filling, so ours is not
            // the last release and the entry cannot simply be destroyed here.
            // It must still leave the map: "removed without ever exposing the
            // garbage" is the contract above, and a plain release would leave
            // the entry resident with uninitialized bytes that `get` and `pin`
            // would happily hand out. So doom it — unlinked now, its storage
            // parked with the borrow that is still outstanding and freed by
            // that borrow's release — and fire no hook, for the same reason
            // the single-owner path below fires none. (`parkNode` empties
            // `n.key`, but the bytes live in the node, which outlives the
            // call, so the slice passed here stays readable throughout.)
            self.doomEntry(keyOf(n), null);
            n.bits.filled = true;
            self.release(.{ .bytes = f.bytes, .node = n });
            return;
        }
        // Invariant: a node that is not doomed and has `pins > 0` is in the map
        // (`dropKeyReason`, `put`, `reserve` and `clear` doom or park every
        // borrowed node they unlink), and `n.key` is still the map's key
        // (`parkNode` empties it only for doomed nodes; a legitimate key may
        // itself be empty).
        const removed = self.map.removeAdapted(keyOf(n), KeyAdapter{});
        std.debug.assert(removed);
        self.removals +|= 1;
        switch (n.bits.region) {
            .window => self.window_count -= 1,
            .probation => self.probation_count -= 1,
            .protected => self.protected_count -= 1,
        }
        self.bytes -= n.value_len;
        self.pinned_bytes -= n.value_len;
        self.destroyNode(n);
        self.pinned_entries -= 1;
        self.syncStats();
    }

    /// End a borrow. The entry becomes an ordinary eviction candidate again
    /// (re-filed at its region queue's tail, as its most recent entry);
    /// a *doomed* entry — one whose logical life ended while it was borrowed —
    /// has its memory freed here, by the last release.
    ///
    /// Note it does not run `maintain`: if pins held the cache over its cap,
    /// the next `put` restores it. Evicting from inside `release` would make
    /// releasing one borrow able to invalidate an unrelated `get` slice.
    pub fn release(self: *Cache, b: Borrow) void {
        const n = b.node;
        // A second release of a borrow whose entry is still alive finds
        // `pins == 0`: ignored (total), instead of wrapping the count (sweep
        // RC-2). Once the entry has been freed there is nothing left to ask --
        // that stale copy stays the caller's rule (see `commit`).
        if (n.pins == 0) return;
        if (n.pins == 1) {
            self.noHook();
            // `pins > 0` yet this cache has no borrowed entry: `b` came from
            // another `Cache` (or was released twice behind a re-pin).
            if (self.pinned_entries == 0) @panic("ramcache: release of a Borrow that does not belong to this Cache");
        }
        n.pins -= 1;
        if (n.pins != 0) return;
        // A Borrow forged from a `Fill` (`.bytes`/`.node` copied before `commit`)
        // would serve uninitialized bytes after the entry is re-filed.
        if (!n.bits.filled) @panic("ramcache: release of a Borrow forged from a Fill");
        self.pinned_bytes -= n.value_len;
        self.pinned_entries -= 1;
        if (n.doom_idx != Node.not_queued) {
            self.freeDoomed(n);
            self.syncStats();
            return;
        }
        if (builtin.mode == .debug) std.debug.assert(self.entryOf(keyOf(n)).? == n);
        // Back in at the tail: the borrow was a use, so the entry is the
        // region's most recent one (Caffeine has no borrows; this is the
        // order its read of the same entry would leave).
        self.lruPush(n.bits.region, n);
        if (n.pinDeadline()) |d| _ = self.expPush(n, d);
        self.syncStats();
    }

    /// True while `key` is resident and has at least one live borrow.
    ///
    /// Note the *resident* half: a **doomed** entry — one overwritten,
    /// removed, cleared or expired while borrowed — has already left the map,
    /// so this answers `false` for it even though the borrow is still live and
    /// its bytes are still allocated. `false` therefore means "not a pinned
    /// map entry", never "nobody is reading anything for this key";
    /// `Stats.pinned` is the count that still includes doomed entries.
    pub fn isPinned(self: *Cache, key: []const u8) bool {
        const e = self.entryOf(self.keyFor(key)) orelse return false;
        return e.pins > 0;
    }

    // ── write-behind seam: dirty-set ────────────────────────────────────────

    /// True if `key` is present and its dirty bit is set. Side-effect-free:
    /// unlike `get`, does not touch stats, SLRU promotion, the frequency
    /// sketch, or TTL/generation freshness — a diagnostic for a write-behind
    /// coordinator, not a substitute for `get`. `false` for an absent key
    /// (indistinguishable here from "clean"; use `get` if that distinction
    /// matters), and for an uncommitted reservation, which is a miss here as
    /// for `get`, `pin` and `drainDirty` (until 2026-10-25 the three dirty
    /// calls reached it: a flusher's ack of the value a `reserve` was about
    /// to replace marked the replacement clean, so it was never written
    /// behind, and `markCleanIf` compared uninitialized bytes).
    pub fn isDirty(self: *Cache, key: []const u8) bool {
        const e = self.lookupFilled(self.keyFor(key)) orelse return false;
        return e.bits.dirty;
    }

    /// Clear the dirty bit for `key` — the write-behind coordinator's ack
    /// after it has durably persisted the current value. Returns `false`
    /// (no-op) if `key` is absent, e.g. it was evicted/replaced/cleared
    /// before the flush landed; `on_evict`'s `dirty` flag is what catches
    /// that race. Side-effect-free otherwise (no stats/promotion/sketch
    /// touch).
    pub fn markClean(self: *Cache, key: []const u8) bool {
        const e = self.lookupFilled(self.keyFor(key)) orelse return false;
        e.bits.dirty = false;
        return true;
    }

    /// `markClean` only if the resident value still equals `flushed` -- the
    /// race-free ack for a flusher that persisted a value which may have been
    /// overwritten since (`Sharded.markCleanIf` is this under the shard lock).
    /// Side-effect-free like `markClean`: going through `get` would count a
    /// hit, refresh recency, feed the sketch and lazily drop a stale entry.
    /// `false` if `key` is absent or its value differs.
    pub fn markCleanIf(self: *Cache, key: []const u8, flushed: []const u8) bool {
        const e = self.lookupFilled(self.keyFor(key)) orelse return false;
        if (!std.mem.eql(u8, e.value(), flushed)) return false;
        e.bits.dirty = false;
        return true;
    }

    /// Visit every currently-dirty entry exactly once via `cb(ctx, key,
    /// value)` — for a periodic flusher that persists dirty entries
    /// proactively rather than waiting for `on_evict` to catch them on the
    /// way out. No removal, no ordering guarantee, allocation-free. `cb` may
    /// call `markClean` on the cache (that only flips a bit, it does not
    /// touch map structure) but must not call `put`/`clear`/`get` — those
    /// can insert, evict, or resize mid-iteration, which is unsupported.
    pub fn drainDirty(self: *Cache, cb: DirtyFn, ctx: ?*anyopaque) void {
        const prev = self.in_hook;
        self.in_hook = true;
        defer self.in_hook = prev;
        var it = self.map.keyIterator();
        while (it.next()) |np| {
            const n = np.*;
            // A reservation is dirty from birth and its bytes are garbage
            // until `commit`: there is nothing to write behind yet.
            if (n.bits.dirty and n.bits.filled) cb(ctx, n.key(), n.value());
        }
    }

    /// Where a `scan` walk stands: start one with `.{}`, hand it back
    /// to every call of the same walk. Plain data (copy it, keep it between
    /// calls; it holds no pointer into the cache).
    pub const ScanCursor = struct {
        slot: u32 = 0,
        epoch: u32 = 0,
        started: bool = false,
    };

    /// Called by `scan` for each live entry, with the cache's own `key` and
    /// `value` bytes (valid only during the call).
    pub const ScanFn = *const fn (ctx: ?*anyopaque, key: []const u8, value: []const u8) void;

    /// Visit up to `max` live entries (a value that `get(key, now_ns, cur_gen)`
    /// would return: filled, not expired, not stale for `cur_gen`) through
    /// `cb`, continuing from `cursor`; returns true when the walk has reached
    /// the end of the table. A caller walks a big cache a page at a time and
    /// does its slow work between pages, with no lock held:
    /// `var c: ScanCursor = .{}; while (!cache.scan(&c, now, gen, 256, cb, ctx)) {}`.
    ///
    /// Weakly consistent, as Caffeine's `asMap()` views and otter's `Range`: an
    /// entry present for the whole walk is visited at least once, exactly once
    /// unless the index was rebuilt between two calls (a grow, a tombstone
    /// shed), in which case the walk starts again from the beginning and
    /// may show entries twice; an entry inserted or removed during the walk may
    /// or may not be seen. A `scan` neither counts as an access (no hit, no
    /// frequency, no idle refresh, no promotion) nor removes an expired entry.
    /// `cb` runs inside this call: it must not call into the cache (same
    /// rule as `drainDirty`).
    pub fn scan(self: *Cache, cursor: *ScanCursor, now_ns: i64, cur_gen: u64, max: usize, cb: ScanFn, ctx: ?*anyopaque) bool {
        if (!cursor.started or cursor.epoch != self.map_epoch) {
            cursor.* = .{ .slot = 0, .epoch = self.map_epoch, .started = true };
        }
        const prev = self.in_hook;
        self.in_hook = true;
        defer self.in_hook = prev;
        var it = self.map.iterator();
        it.index = @min(cursor.slot, self.map.capacity());
        var seen: usize = 0;
        while (seen < max) {
            const e = it.next() orelse {
                cursor.slot = it.index;
                return true;
            };
            const n = e.key_ptr.*;
            if (!n.bits.filled) continue;
            if (self.timeExpired(n, now_ns)) continue;
            if (n.gen != 0 and n.gen != cur_gen) continue;
            cb(ctx, n.key(), n.value());
            seen += 1;
        }
        cursor.slot = it.index;
        return false;
    }

    // ── internals ───────────────────────────────────────────────────────────

    /// `map.ensureUnusedCapacity(1)`, noting a relocation of the slots.
    fn reserveMapSlot(self: *Cache) std.mem.Allocator.Error!void {
        const before = self.map.capacity();
        try self.map.ensureUnusedCapacity(self.alloc, 1);
        if (self.map.capacity() != before) self.map_epoch +%= 1;
    }

    /// The entry for `key` if it holds a value -- a reservation that has not
    /// been `commit`ted yet does not (see `reserve`), and reads as a miss.
    fn lookupFilled(self: *Cache, k: Key) ?*Node {
        const n = self.map.getKeyAdapted(k, KeyAdapter{}) orelse return null;
        return if (n.bits.filled) n else null;
    }

    /// The map entry for `key`, filled or not.
    fn entryOf(self: *Cache, k: Key) ?*Node {
        return self.map.getKeyAdapted(k, KeyAdapter{});
    }

    /// One allocation, aligned to a cache line: the node, `k`'s bytes and,
    /// where the three fit (`Node.fits`), room for a value of `value_len`
    /// bytes behind them; a value that does not fit gets a second
    /// allocation. The value bytes are the caller's to write and every other
    /// field has its default, before the node is published in the map.
    fn createNode(self: *Cache, k: Key, value_len: usize) ?*Node {
        const external = !Node.fits(k.bytes.len, value_len);
        const head = Node.valueOffset(k.bytes.len);
        const mem = self.alloc.alignedAlloc(u8, .@"64", head + if (external) @as(usize, 0) else value_len) catch return null;
        const n: *Node = @ptrCast(mem.ptr);
        n.* = .{ .hash = k.hash, .key_len = k.bytes.len, .value_len = value_len };
        @memcpy(mem[@sizeOf(Node)..][0..k.bytes.len], k.bytes);
        if (external) {
            const ext = self.alloc.alloc(u8, value_len) catch {
                self.alloc.free(mem);
                return null;
            };
            n.ext = ext.ptr;
            n.bits.external = true;
        }
        return n;
    }

    /// Free the node's allocation and, if the value has one, the value's.
    fn destroyNode(self: *Cache, n: *Node) void {
        if (n.bits.external) self.alloc.free(n.ext[0..n.value_len]);
        const base: [*]align(64) u8 = @ptrCast(@alignCast(n));
        self.alloc.free(base[0..n.allocLen()]);
    }

    /// A write of another size over `old`, a resident entry nobody borrows:
    /// the value moves to storage of the new size, after `on_evict` has seen
    /// the old bytes. Returns the entry's node. That is `old` when neither
    /// value fits in a node (the value's own allocation is replaced);
    /// otherwise a new node, which takes `old`'s place in the index, in its
    /// region's queue and in the expiry heap with every field `old` had, and
    /// `old` is freed: a value is in its node exactly when it fits
    /// (`Node.fits`), so no node carries room it does not use. Null when
    /// the allocator refuses, with nothing changed and no hook fired.
    fn resizeValue(self: *Cache, k: Key, old: *Node, value: []const u8) ?*Node {
        std.debug.assert(old.pins == 0 and old.doom_idx == Node.not_queued);
        if (old.bits.external and !Node.fits(old.key_len, value.len)) {
            const vdup = self.alloc.dupe(u8, value) catch return null;
            self.fireOnEvict(old, k.bytes, old.value(), old.bits.dirty, .replaced);
            self.bytes -= old.value_len;
            self.alloc.free(old.value());
            old.ext = vdup.ptr;
            old.value_len = vdup.len;
            self.bytes += vdup.len;
            return old;
        }
        // `value` may lie in `old`'s storage (a slice `get` returned): the
        // copy is made while `old` is whole.
        const new = self.createNode(k, value.len) orelse return null;
        @memcpy(new.value(), value);
        self.fireOnEvict(old, k.bytes, old.value(), old.bits.dirty, .replaced);
        // The hook may have read `old` (a hit marks it): copy it afterwards.
        const ext = new.ext;
        const external = new.bits.external;
        new.* = old.*;
        new.ext = ext;
        new.bits.external = external;
        new.value_len = value.len;
        self.map.getKeyPtrAdapted(k, KeyAdapter{}).?.* = new;
        if (new.bits.queued) {
            const q = &self.lru[@backingInt(new.bits.region)];
            if (new.prev) |p| p.next = new else q.head = new;
            if (new.next) |x| x.prev = new else q.tail = new;
        }
        if (new.exp_idx != Node.not_queued) self.exp.items[new.exp_idx] = new;
        self.bytes = self.bytes - old.value_len + value.len;
        self.destroyNode(old);
        return new;
    }

    fn syncStats(self: *Cache) void {
        self.stats.entries = self.map.count();
        self.stats.bytes = self.bytes;
        self.stats.pinned = self.pinned_entries;
    }

    /// The admission window size in entries: ~1% of capacity (min 1), or the
    /// climber's current size under `Options.adaptive_window`.
    fn windowCap(self: *const Cache) usize {
        if (self.options.adaptive_window) return self.window_adapt;
        return baseWindow(self.options.max_entries);
    }

    /// 80% of the main (non-window) region — the protected SLRU segment.
    fn protectedCap(self: *const Cache) usize {
        const main = self.options.max_entries -| self.windowCap();
        // Widened: `main * 4` wraps for `max_entries` near maxInt(usize) (sweep RC-1).
        return @intCast(@as(u128, main) * 4 / 5);
    }

    /// Lazily create the frequency sketch, then record one access of the key
    /// whose hash is `key_hash`. On sketch OOM the cache degrades to plain
    /// LRU (gate always admits).
    fn noteAccess(self: *Cache, key_hash: u64) void {
        if (self.sketch == null and !self.sketch_failed) {
            if (FrequencySketch.init(self.alloc, self.options.max_entries)) |s| {
                self.sketch = s;
            } else |_| {
                self.sketch_failed = true;
            }
        }
        const s = if (self.sketch) |*sk| sk else return;
        const before = s.samples;
        s.record(key_hash);
        if (s.samples <= before) {
            self.aged(); // `record` closed a period itself
        } else if (s.samples +| self.hit_samples >= s.sample_limit) {
            s.reset();
            self.aged();
        }
    }

    /// One aging period ended (the sketch was just halved): the nodes' own
    /// counts halve with it, each when it is next read.
    fn aged(self: *Cache) void {
        self.freq_epoch +%= 1;
        self.hit_samples >>= 1;
    }

    /// `n.freq` as of the current aging period.
    fn nodeFreq(self: *const Cache, n: *const Node) u8 {
        const periods = self.freq_epoch -% n.freq_epoch;
        return if (periods >= 4) 0 else n.freq >> @intCast(periods);
    }

    /// A hit on `n` (a lookup, a borrow, a write over it): one more use for
    /// the admission contest, and a mark for the queue it sits in. Touches
    /// the node and this struct only.
    inline fn noteHit(self: *Cache, n: *Node) void {
        if (n.freq_epoch != self.freq_epoch) {
            n.freq = self.nodeFreq(n);
            n.freq_epoch = self.freq_epoch;
        }
        n.freq += @intFromBool(n.freq < 15);
        n.bits.referenced = true;
        self.hit_samples += 1;
    }

    /// What the admission contest compares: the sketch's estimate for the
    /// key plus the hits the entry collected while resident.
    fn frequency(self: *const Cache, s: *const FrequencySketch, n: *const Node) u64 {
        return s.estimate(n.hash) + self.nodeFreq(n);
    }

    /// Returns `true` if `key` was present and removed, `false` if it was
    /// already absent — so callers that need to know (`remove`) and callers
    /// that don't (lazy TTL/generation drop, `evictStep`) share one path.
    fn dropKey(self: *Cache, k: Key) bool {
        return self.dropKeyReason(k, .evicted);
    }

    fn dropKeyReason(self: *Cache, k: Key, reason: EvictReason) bool {
        self.noHook();
        const found = if (self.map.getKeyPtrAdapted(k, KeyAdapter{})) |slot| blk: {
            const n = slot.*;
            if (n.pins > 0) {
                // Borrowed: unlink it (no stale hit can follow) but leave the
                // bytes alive for the borrower — see `doomEntry`.
                self.doomEntry(k, reason);
                return true;
            }
            self.map.removeByPtr(slot);
            self.removals +|= 1;
            // The hits it collected go to the sketch, where they outlive it.
            if (reason == .evicted) if (self.sketch) |*s| s.add(n.hash, self.nodeFreq(n));
            self.lruRemove(n.bits.region, n);
            self.expRemove(n);
            switch (n.bits.region) {
                .window => self.window_count -= 1,
                .probation => self.probation_count -= 1,
                .protected => self.protected_count -= 1,
            }
            // The hook reads `node.bits.filled` and the key bytes the node holds,
            // so the node outlives it. It is already out of the map and out of
            // both heaps by now, so nothing can reach it either way.
            self.fireOnEvict(n, n.key(), n.value(), n.bits.dirty, reason);
            self.bytes -= n.value_len;
            self.destroyNode(n);
            break :blk true;
        } else false;
        self.syncStats();
        return found;
    }

    // ── borrow internals ────────────────────────────────────────────────────

    /// Take one borrow of `e`. On the 0→1 transition the node leaves both
    /// index heaps — that single removal is the whole "borrowed entries are
    /// unevictable" mechanism, because victim selection reads heap roots and
    /// nothing else. False on OOM reserving the parking slot, in which case
    /// nothing changed and the caller must fall back to copying: better a
    /// missed optimisation than a borrow whose destruction path can fail.
    fn pinEntry(self: *Cache, n: *Node) bool {
        if (n.pins == 0) {
            self.noHook();
            if (self.pinned_bytes +| n.value_len > self.pinCap()) return false;
            self.doomed.ensureTotalCapacity(self.alloc, self.pinned_entries + 1) catch return false;
            self.lruRemove(n.bits.region, n);
            self.expRemove(n);
            self.pinned_entries += 1;
            self.pinned_bytes += n.value_len;
        } else if (n.pins == std.math.maxInt(u32)) {
            // 2^32 - 1 live borrows of one entry (a leaking caller): refuse the
            // next one like a failed bookkeeping allocation -- the caller
            // falls back to the copying path (sweep RC-2).
            return false;
        }
        n.pins += 1;
        return true;
    }

    /// Unlink `key`'s borrowed entry from the map and hand its value bytes to
    /// the node, which now owns them until the last `release`. The entry is
    /// gone for lookup purposes the instant this returns — a doomed page can
    /// never be served again — while the outstanding borrow keeps reading the
    /// snapshot it was given.
    fn doomEntry(self: *Cache, k: Key, reason: ?EvictReason) void {
        const n = self.map.fetchRemoveAdapted(k, KeyAdapter{}).?.key;
        self.removals +|= 1;
        std.debug.assert(n.pins > 0);
        // A `null` reason means "unlink it, but tell nobody" — `discard`'s
        // case, where the bytes were never written and handing a caller's
        // hook uninitialized memory would be a disclosure, not a hook.
        if (reason) |r| self.fireOnEvict(n, n.key(), n.value(), n.bits.dirty, r);
        switch (n.bits.region) {
            .window => self.window_count -= 1,
            .probation => self.probation_count -= 1,
            .protected => self.protected_count -= 1,
        }
        self.bytes -= n.value_len;
        self.parkNode(n);
        self.syncStats();
    }

    /// Shared tail of `doomEntry` and `clear`: put the node on the doomed
    /// list. From here its `key` reads empty, and its allocation, with the
    /// value in it or beside it, lives until `freeDoomed`. `doomed`'s
    /// capacity was reserved when the first borrow was taken
    /// (`pinEntry`/`reserve`), one slot per borrowed entry, so this append
    /// cannot fail.
    fn parkNode(self: *Cache, n: *Node) void {
        std.debug.assert(n.pins > 0);
        std.debug.assert(n.doom_idx == Node.not_queued);
        self.doomed.appendAssumeCapacity(n);
        n.doom_idx = @intCast(self.doomed.items.len - 1);
    }

    /// Last release of a doomed node: free its value and the node itself.
    fn freeDoomed(self: *Cache, n: *Node) void {
        const i: usize = n.doom_idx;
        const last = self.doomed.items[self.doomed.items.len - 1];
        self.doomed.items.len -= 1;
        if (i < self.doomed.items.len) {
            self.doomed.items[i] = last;
            last.doom_idx = @intCast(i);
        }
        self.destroyNode(n);
    }

    /// Fire `Options.on_evict` if one is set. Called just before the
    /// caller-visible value memory for `key` is freed.
    ///
    /// Silent for an entry that is still between `reserve` and `commit`
    /// (`!node.bits.filled`). Its bytes are uninitialized heap, and every way such
    /// an entry can die — `put` over it, `remove`, `clear`, a lazy TTL drop —
    /// would otherwise pass that memory straight to a caller's callback.
    /// `discard` refuses to do exactly this ("a disclosure, not a hook"), and
    /// the rule cannot be discard's alone: the four paths that fire this are
    /// how such an entry usually dies. The hook is a write-behind signal, and
    /// there is nothing to write behind — the value never existed.
    fn fireOnEvict(self: *Cache, node: *const Node, key: []const u8, value: []const u8, dirty: bool, reason: EvictReason) void {
        if (!node.bits.filled) return;
        if (self.options.on_evict) |cb| {
            const prev = self.in_hook;
            self.in_hook = true;
            defer self.in_hook = prev;
            cb(self.options.on_evict_ctx, key, value, dirty, reason);
        }
    }

    /// A structural mutation reached from inside a caller callback: the
    /// interrupted operation holds node pointers / a map iterator that this call
    /// would free or invalidate (use-after-free in a release build). Documented
    /// on `OnEvictFn` / `DirtyFn`; checked here so it is a defined panic.
    inline fn noHook(self: *const Cache) void {
        if (self.in_hook) @panic("ramcache: mutating call from inside an on_evict/DirtyFn callback");
    }

    // ── the region queues ───────────────────────────────────────────────────
    //
    // One intrusive doubly linked queue per region (Caffeine's access-order
    // deque), head = least recently used. Every append stamps a fresh `tick`,
    // so ticks rise strictly from head to tail (`expectQueuesOrdered`). No
    // operation allocates, so none can fail.

    const Queue = struct {
        head: ?*Node = null,
        tail: ?*Node = null,
        len: usize = 0,
    };

    /// Append `n` at `region`'s tail as its most recent entry.
    fn lruPush(self: *Cache, region: Region, n: *Node) void {
        std.debug.assert(!n.bits.queued);
        const q = &self.lru[@backingInt(region)];
        self.tick += 1;
        n.tick = self.tick;
        n.prev = q.tail;
        n.next = null;
        if (q.tail) |t| t.next = n else q.head = n;
        q.tail = n;
        q.len += 1;
        n.bits.queued = true;
        n.bits.referenced = false;
    }

    fn lruRemove(self: *Cache, region: Region, n: *Node) void {
        if (!n.bits.queued) return; // borrowed/doomed: not indexed
        const q = &self.lru[@backingInt(region)];
        if (n.prev) |p| p.next = n.next else q.head = n.next;
        if (n.next) |x| x.prev = n.prev else q.tail = n.prev;
        n.prev = null;
        n.next = null;
        n.bits.queued = false;
        q.len -= 1;
    }

    /// A hit or a rewrite: move `n` to its region's tail.
    fn lruTouched(self: *Cache, region: Region, n: *Node) void {
        if (!n.bits.queued) return; // borrowed/doomed: not indexed
        self.lruRemove(region, n);
        self.lruPush(region, n);
    }

    /// Move `n` from `from` to the tail of `to`.
    fn lruMove(self: *Cache, n: *Node, from: Region, to: Region) void {
        self.lruRemove(from, n);
        self.lruPush(to, n);
    }

    fn expAt(h: []*Node, i: usize, n: *Node) void {
        h[i] = n;
        n.exp_idx = @intCast(i);
    }

    fn expSiftUp(h: []*Node, start: usize) void {
        var i = start;
        const item = h[i];
        while (i > 0) {
            const parent = (i - 1) / 2;
            if (h[parent].deadline <= item.deadline) break;
            expAt(h, i, h[parent]);
            i = parent;
        }
        expAt(h, i, item);
    }

    fn expSiftDown(h: []*Node, start: usize) void {
        var i = start;
        const item = h[i];
        while (true) {
            var child = i * 2 + 1;
            if (child >= h.len) break;
            if (child + 1 < h.len and h[child + 1].deadline < h[child].deadline) child += 1;
            if (item.deadline <= h[child].deadline) break;
            expAt(h, i, h[child]);
            i = child;
        }
        expAt(h, i, item);
    }

    fn expPush(self: *Cache, n: *Node, deadline: i64) bool {
        n.deadline = deadline;
        self.exp.append(self.alloc, n) catch return false;
        expAt(self.exp.items, self.exp.items.len - 1, n);
        expSiftUp(self.exp.items, self.exp.items.len - 1);
        return true;
    }

    fn expRemove(self: *Cache, n: *Node) void {
        if (n.exp_idx == Node.not_queued) return;
        const i: usize = n.exp_idx;
        n.exp_idx = Node.not_queued;
        const last = self.exp.items[self.exp.items.len - 1];
        self.exp.items.len -= 1;
        if (i >= self.exp.items.len) return;
        expAt(self.exp.items, i, last);
        if (i > 0 and last.deadline < self.exp.items[(i - 1) / 2].deadline) {
            expSiftUp(self.exp.items, i);
        } else {
            expSiftDown(self.exp.items, i);
        }
    }

    /// Effective expiry instant of an entry written at `inserted_ns` with
    /// `ttl_ns` and last accessed at `last_access_ns`: the earlier of the
    /// write-TTL deadline and the idle deadline, `null` when neither applies
    /// (no expiry by time). Saturating, so a huge TTL cannot wrap.
    fn deadlineFor(self: *const Cache, inserted_ns: i64, ttl_ns: i64, last_access_ns: i64) ?i64 {
        var d: ?i64 = null;
        if (ttl_ns > 0) d = inserted_ns +| ttl_ns;
        if (self.options.idle_ttl_ns > 0) {
            const idle = last_access_ns +| self.options.idle_ttl_ns;
            d = if (d) |w| @min(w, idle) else idle;
        }
        return d;
    }

    /// The time-based freshness predicate shared by `get` and `pin`: expired
    /// by write TTL (`now - inserted > ttl`) or by idleness
    /// (`now - last access > idle_ttl_ns`). Strict `>` on both, so an entry is
    /// still fresh at exactly its TTL, matching the heap's `now > deadline`.
    fn timeExpired(self: *const Cache, e: *const Node, now_ns: i64) bool {
        if (e.ttl_ns > 0 and (now_ns -| e.inserted_ns) > e.ttl_ns) return true;
        return self.options.idle_ttl_ns > 0 and (now_ns -| e.last_access_ns) > self.options.idle_ttl_ns;
    }

    /// A hit at `now_ns`: refresh the idle stamp and, when idle expiry is on,
    /// re-file the entry under its new deadline. A borrowed node is not in the
    /// expiry heap (`Node.pins`); it only gets the stamp.
    fn touchIdle(self: *Cache, e: *Node, now_ns: i64) void {
        e.last_access_ns = now_ns;
        if (e.pins > 0) {
            e.setPinDeadline(self.deadlineFor(e.inserted_ns, e.ttl_ns, now_ns));
            return;
        }
        if (self.options.idle_ttl_ns <= 0) return;
        self.expUpdate(e, self.deadlineFor(e.inserted_ns, e.ttl_ns, now_ns));
    }

    /// Re-file `n` after a rewrite or a hit changed its deadline (in either
    /// direction, so this sifts both ways). `null` = no deadline any more.
    fn expUpdate(self: *Cache, n: *Node, new_deadline: ?i64) void {
        const deadline = new_deadline orelse return self.expRemove(n);
        if (n.exp_idx == Node.not_queued) {
            _ = self.expPush(n, deadline); // OOM: entry simply loses expired-first priority
            return;
        }
        const i: usize = n.exp_idx;
        n.deadline = deadline;
        if (i > 0 and deadline < self.exp.items[(i - 1) / 2].deadline) {
            expSiftUp(self.exp.items, i);
        } else {
            expSiftDown(self.exp.items, i);
        }
    }

    /// Heads re-filed per `regionLru` call before it takes the head as it
    /// is. Bounds one call's work whatever the hits before it; a run of this
    /// many referenced heads means the region is all in use, where the
    /// choice matters least.
    const second_chances = 8;

    /// The entry `region` gives up first: its queue's head, once the hits
    /// that heads collected have been settled. In the main region a head hit
    /// since it was queued (`Node.bits.referenced`) is not the oldest entry in
    /// use: in protected it goes back to the tail, in probation it is
    /// promoted to protected (the SLRU promotion, made here instead of at
    /// the hit). At most `second_chances` of them per call.
    ///
    /// The window is first in, first out: its oldest entry is the admission
    /// candidate whether it was hit or not, and its hits speak for it in the
    /// contest (`frequency`). A second chance there would make the newest
    /// insert the candidate instead, before it had a window's length to
    /// collect any.
    fn regionLru(self: *Cache, region: Region) ?*Node {
        const q = &self.lru[@backingInt(region)];
        if (region == .window) {
            const head = q.head orelse return null;
            self.maintenance_visits += 1;
            return head;
        }
        var chances: usize = second_chances;
        var promoted = false;
        while (true) {
            const head = q.head orelse {
                if (!promoted) return null;
                // Probation emptied into protected: let the cap hand back.
                promoted = false;
                self.enforceProtectedCap();
                if (q.head == null) return null;
                continue;
            };
            self.maintenance_visits += 1;
            if (!head.bits.referenced or chances == 0) {
                if (promoted) self.enforceProtectedCap();
                return q.head;
            }
            chances -= 1;
            if (region == .probation) {
                self.lruMove(head, .probation, .protected);
                head.bits.region = .protected;
                self.probation_count -= 1;
                self.protected_count += 1;
                promoted = true;
            } else {
                self.lruTouched(.protected, head);
            }
        }
    }

    /// Key of a TTL-expired entry, or null (expired entries are free wins —
    /// evicted before any frequency logic runs). O(1): the expiry heap's root
    /// is the soonest deadline, so if it has not passed, none has. Was a
    /// full-map scan on every single insert, TTLs in use or not.
    fn findExpiredKey(self: *Cache, now_ns: i64) ?Key {
        if (self.exp.items.len == 0) return null;
        self.maintenance_visits += 1;
        const first = self.exp.items[0];
        // Same predicate as the scan it replaces: `(now - inserted) > ttl`.
        return if (now_ns > first.deadline) keyOf(first) else null;
    }

    /// Restore all W-TinyLFU invariants after an insert: global entry/byte
    /// caps (via admission-gated eviction), window size, protected size.
    fn maintain(self: *Cache, now_ns: i64) void {
        while (self.map.count() > self.options.max_entries or self.bytes > self.options.max_bytes) {
            if (!self.evictStep(now_ns)) break;
        }
        self.shrinkWindow();
        self.enforceProtectedCap();
        self.shedTombstones();
    }

    /// Window overflow without global pressure: the main region has room
    /// (global cap holds), so the window's LRU moves to probation freely.
    fn shrinkWindow(self: *Cache) void {
        while (self.window_count > self.windowCap()) {
            const n = self.regionLru(.window) orelse break;
            self.lruMove(n, .window, .probation);
            n.bits.region = .probation;
            self.window_count -= 1;
            self.probation_count += 1;
        }
    }

    // ── adaptive window: the hill climber ───────────────────────────────────
    //
    // Behaviour anchored on otter v2.3.0 (`policy.go`: `climb` 375,
    // `determineAdjustment` 389, `increaseWindow` 449, `decreaseWindow` 495),
    // clean-room. Kept: constants (see `hill_*`), the sample length
    // (10 x capacity), the sign convention (initial step negative, the step
    // flips when the hit rate fell, restarts at full size on a >= 5 point
    // change, decays 2 % per sample otherwise), growing the window from the
    // probation LRU first and then the protected LRU, and handing back the part
    // of a step that could not be realised. Changed: (1) the hit rate counts
    // lookup outcomes (`get`/`pin` hit vs miss) where otter counts reads that
    // hit vs inserts -- a caller that does not insert on a miss still adapts;
    // (2) the window is capped at 80 % of `max_entries` explicitly, otter
    // stops where its protected quota hits zero; (3) every entry weighs 1
    // (byte caps are separate); (4) a shrink with an under-filled window
    // lowers the limit without moving entries out of it, otter moves up to
    // the quota regardless; (5) the climber runs at the start of a `get`/`pin`
    // instead of in an asynchronous maintenance cycle.

    fn noteOutcome(self: *Cache, hit: bool) void {
        if (!self.options.adaptive_window) return;
        if (hit) self.hc_hits += 1 else self.hc_misses += 1;
    }

    /// Run one climber step if a full sample has been collected. Moves
    /// entries between regions but never frees or inserts one, so it is safe
    /// to run before the lookup it precedes.
    fn climbIfDue(self: *Cache) void {
        if (!self.options.adaptive_window) return;
        // The climber moves nodes between regions; a hook's `get` reaches here
        // in the middle of `evictOne`, which holds a window candidate (sweep REV-RC-1).
        if (self.in_hook) return;
        const period = self.options.max_entries *| hill_sample_factor;
        const requests = self.hc_hits + self.hc_misses;
        if (period == 0 or requests < period) return;

        const hit_rate = @as(f64, @floatFromInt(self.hc_hits)) / @as(f64, @floatFromInt(requests));
        const change = hit_rate - self.hc_prev_rate;
        const amount = if (change < 0) -self.hc_step else self.hc_step;
        if (@abs(change) >= hill_restart_threshold) {
            const k: f64 = if (amount >= 0) 1 else -1;
            self.hc_step = hill_step_percent * @as(f64, @floatFromInt(self.options.max_entries)) * k;
        } else {
            self.hc_step = hill_step_decay * amount;
        }
        self.hc_prev_rate = hit_rate;
        self.hc_hits = 0;
        self.hc_misses = 0;
        self.climbs += 1;

        const quota: i64 = @intFromFloat(amount); // truncates toward zero, like otter's int64()
        if (quota > 0) {
            self.growWindow(@intCast(quota));
        } else if (quota < 0) {
            self.shrinkWindowBy(@intCast(-quota));
        }
    }

    /// Largest window the climber may reach: 80 % of the capacity (min 1).
    fn windowBound(self: *const Cache) usize {
        return @max(1, self.options.max_entries / 5 * 4);
    }

    /// Grow the window by up to `quota` entries, pulling the probation LRU
    /// (then the protected LRU) in at the window's most-recent end. The limit
    /// rises only by what was actually moved.
    fn growWindow(self: *Cache, quota: usize) void {
        const bound = self.windowBound();
        if (self.window_adapt >= bound) return;
        const want = @min(quota, bound - self.window_adapt);
        var moved: usize = 0;
        while (moved < want) {
            const n = self.regionLru(.probation) orelse self.regionLru(.protected) orelse break;
            self.moveToWindow(n);
            moved += 1;
        }
        self.window_adapt += moved;
        self.enforceProtectedCap();
    }

    /// Shrink the window limit by up to `quota` entries (never below 1); the
    /// overflow leaves from the window's LRU end into probation.
    fn shrinkWindowBy(self: *Cache, quota: usize) void {
        if (self.window_adapt <= 1) return;
        self.window_adapt -= @min(quota, self.window_adapt - 1);
        self.shrinkWindow();
    }

    /// Re-file a main-region entry as the window's most recent one.
    fn moveToWindow(self: *Cache, n: *Node) void {
        const from = n.bits.region;
        self.lruMove(n, from, .window);
        switch (from) {
            .window => unreachable,
            .probation => self.probation_count -= 1,
            .protected => self.protected_count -= 1,
        }
        n.bits.region = .window;
        self.window_count += 1;
    }

    /// Rebuild the index once removals since the last rebuild pass a quarter
    /// of its capacity, so a lookup never probes more than that many
    /// tombstones. O(capacity) once per capacity/4 removals -- a few
    /// instructions per removal, against a whole-table walk per lookup
    /// without it. Only here, at the end of `maintain`: nothing in this
    /// module holds an `*Entry` across it (borrows hold `*Node`, which the
    /// rebuild does not move), and every insert passes through `maintain`.
    fn shedTombstones(self: *Cache) void {
        const cap = self.map.capacity();
        if (cap == 0) return;
        if (self.removals < @max(32, cap / 4)) return;
        self.map.rehash(NodeContext{});
        self.map_epoch +%= 1;
        self.removals = 0;
        self.stats.rehashes += 1;
    }

    /// Settles at once every hit the main region still owes: promotes each
    /// probation entry at the head of its queue that was hit, then enforces
    /// the protected cap. Eviction does the same a few entries at a time, so
    /// nothing depends on this being called; the tests use it to bring the
    /// regions to the state they then measure.
    fn settleHits(self: *Cache) void {
        while (self.lru[@backingInt(Region.probation)].head) |h| {
            if (!h.bits.referenced) break;
            _ = self.regionLru(.probation);
        }
        self.enforceProtectedCap();
    }

    /// Demote protected LRU entries back to probation while over the cap.
    fn enforceProtectedCap(self: *Cache) void {
        const cap = self.protectedCap();
        while (self.protected_count > cap) {
            const n = self.regionLru(.protected) orelse break;
            self.lruMove(n, .protected, .probation);
            n.bits.region = .probation;
            self.protected_count -= 1;
            self.probation_count += 1;
        }
    }

    /// TinyLFU admission gate: does `cand` (window LRU) deserve the slot of
    /// `victim` (main-region LRU)? Higher recent frequency wins. A moderately
    /// warm candidate (estimate >= 6) occasionally wins a tie via a
    /// deterministic ~1/128 coin so a rotating population cannot stall
    /// forever; cold candidates (one-hit wonders) are always rejected, which
    /// is what makes the cache scan-resistant.
    fn admit(self: *Cache, cand: *const Node, victim: *const Node) bool {
        const s = if (self.sketch) |*sk| sk else return true; // no sketch → plain LRU
        const cf = self.frequency(s, cand);
        const vf = self.frequency(s, victim);
        if (cf > vf) return true;
        if (cf >= 6) {
            self.prng = self.prng *% 6364136223846793005 +% 1442695040888963407;
            if (self.prng >> 57 == 0) return true; // top 7 bits zero ≈ 1/128
        }
        return false;
    }

    /// Evict exactly one entry to relieve capacity pressure. Order:
    ///   1. any TTL-expired entry (free win),
    ///   2. W-TinyLFU contest: window LRU candidate vs main-region LRU victim
    ///      — the frequency loser is evicted (admission moves the winner from
    ///      the window into probation),
    ///   3. degenerate fallbacks (main-only or window-only occupancy → LRU).
    /// Returns false when the map did not shrink — an empty map, no reachable
    /// victim, or a heap root that named a key the map no longer holds.
    ///
    /// `maintain` loops on this answer, so "true" has to mean *an entry was
    /// actually removed*, never "a branch was taken". The two are not the same
    /// thing: a node left in a region or expiry heap after it was doomed
    /// carries `key = &.{}` (`parkNode`), so `regionLru`/`findExpiredKey`
    /// hand back a key `dropKey` cannot find and every branch below would
    /// still report an eviction. That is an unbounded loop in `maintain` — a
    /// hang, which surfaces as a CI timeout rather than a failing test, and is
    /// strictly worse to diagnose than either a red test or a cache that
    /// merely sits over its cap. The guard is deliberately the *only*
    /// termination mechanism here: it is stated once, in terms of the map, so
    /// that no branch added later can forget it and no second, redundant check
    /// can hide it going wrong.
    fn evictStep(self: *Cache, now_ns: i64) bool {
        const before = self.map.count();
        if (!self.evictOne(now_ns)) return false;
        if (self.map.count() == before) return false; // progress guard
        // Counted here rather than per branch for the same reason: one
        // eviction is one entry gone, not one branch entered.
        self.stats.evictions += 1;
        return true;
    }

    /// The choice itself. May report `true` without having removed anything —
    /// `evictStep` is what turns that into an honest answer.
    fn evictOne(self: *Cache, now_ns: i64) bool {
        if (self.map.count() == 0) return false;
        if (self.findExpiredKey(now_ns)) |k| {
            _ = self.dropKey(k);
            return true;
        }
        const cand = self.regionLru(.window) orelse {
            // no window entries — evict straight from the main region
            const v = self.regionLru(.probation) orelse
                self.regionLru(.protected) orelse return false;
            _ = self.dropKey(keyOf(v));
            return true;
        };
        const victim = self.regionLru(.probation) orelse
            self.regionLru(.protected) orelse {
            // main region empty — plain LRU within the window
            _ = self.dropKey(keyOf(cand));
            return true;
        };
        if (self.admit(cand, victim)) {
            _ = self.dropKey(keyOf(victim));
            // Invariant: `cand` is the window head, a resident unborrowed node
            // distinct from `victim`; dropping `victim` runs `on_evict`, which
            // cannot remove it (`in_hook` makes every structural call panic),
            // and looking for the victim never touches the window queue.
            // Defensive (sweep REV-RC-1): only move a node still in the window
            // queue; `in_hook` already keeps the climber from relocating it.
            if (cand.bits.region == .window and cand.bits.queued) {
                self.lruMove(cand, .window, .probation);
                cand.bits.region = .probation;
                self.window_count -= 1;
                self.probation_count += 1;
            }
            self.stats.admissions += 1;
        } else {
            _ = self.dropKey(keyOf(cand));
            self.stats.rejections += 1;
        }
        return true;
    }
};

// ── tests (deterministic: injected now_ns + generation, no real clock) ──────

// Multi-file aggregator (CONVENTIONS §6.3, the dark-tests rule): a bare
// `pub const Sharded = @import("sharded.zig").Sharded` does NOT pull that
// file's tests into the test binary.
test {
    _ = @import("sharded.zig");
    _ = @import("audit_test.zig");
    _ = @import("sweep_test.zig");
    _ = @import("sweep_sharded_test.zig");
}

const testing = std.testing;

fn testCache(max_bytes: usize, max_entries: usize) Cache {
    return Cache.init(testing.allocator, .{ .hash_key = test_key, .max_bytes = max_bytes, .max_entries = max_entries });
}

/// A fixed hash key for the tests: placement and admission the same in every run.
const test_key: keyedhash.Key = .{ .bytes = "ramcache-testkey".* };

// 16 octets that `std.hash.Wyhash` sends to one value under every seed.
fn collidingKey(buf: *[16]u8, i: usize) []const u8 {
    buf.* = "____0000____abcd".*;
    buf[0..4].* = .{ 0xd1, 0x7e, 0x03, 0xe7 };
    buf[8..12].* = .{ 0xdb, 0x28, 0xb4, 0xa0 };
    var v = i;
    var at: usize = 8;
    while (at > 4) : (v /= 10) {
        at -= 1;
        buf[at] = '0' + @as(u8, @intCast(v % 10));
    }
    return buf;
}

// Keys that share a map slot (9 low bits) and the slot's fingerprint (7 top
// bits) under Wyhash with the fixed seed that was the default: what anybody can
// search for offline when the key of the hash is public.
fn sameSlotKeys(out: [][16]u8) void {
    var i: u64 = 0;
    var found: usize = 0;
    while (found < out.len) : (i += 1) {
        var k: [16]u8 = @splat('k');
        std.mem.writeInt(u64, k[0..8], i, .little);
        const h = std.hash.Wyhash.hash(0x2545F4914F6CDD1D, &k);
        if (h & 0x1ff == 0 and h >> 57 == 0) {
            out[found] = k;
            found += 1;
        }
    }
}

test "hash flooding: keys that collide under Wyhash stay cheap in a default Cache" {
    const n = 128;
    var same_slot: [n][16]u8 = undefined;
    sameSlotKeys(&same_slot);
    var colliding: [n][16]u8 = undefined;
    for (&colliding, 0..) |*k, i| _ = collidingKey(k, i);
    for ([_]*const [n][16]u8{ &colliding, &same_slot }) |keys| {
        var c = Cache.init(testing.allocator, .{ .max_bytes = 1 << 20, .max_entries = n });
        defer c.deinit();
        keyedhash.test_compares = 0;
        for (keys) |*k| c.put(k, "v", 0, 0, 0);
        for (keys) |*k| try testing.expect(c.get(k, 0, 0) != null);
        try testing.expect(c.map.capacity() <= 512); // the slot bits searched for cover the map
        try testing.expect(keyedhash.test_compares >= n); // the counter is wired
        try testing.expect(keyedhash.test_compares < 4 * n);
    }
}

test "hash flooding: keys that collide under any Wyhash seed stay cheap in a Sharded" {
    const n = 256;
    var sc = try Sharded.init(testing.allocator, .{ .max_bytes = 1 << 20, .max_entries = 4096, .shards = 4 });
    defer sc.deinit();
    var k: [16]u8 = undefined;
    var buf: [8]u8 = undefined;
    keyedhash.test_compares = 0;
    for (0..n) |i| sc.put(collidingKey(&k, i), "v", 0, 0, 0);
    for (0..n) |i| try testing.expect(sc.getBuf(collidingKey(&k, i), 0, 0, &buf) == .ok);
    try testing.expect(keyedhash.test_compares >= n);
    try testing.expect(keyedhash.test_compares < 4 * n);
    for (0..sc.shardCount()) |i| try testing.expect(sc.shardStats(i).entries > 0);
}

test "Cache and Sharded hash under Options.hash_key when one is given" {
    const key: keyedhash.Key = .{ .bytes = @splat(0x5a) };
    var c = Cache.init(testing.allocator, .{ .max_bytes = 16, .max_entries = 1, .hash_key = key });
    defer c.deinit();
    try testing.expectEqual(key.hash("k"), c.keyFor("k").hash);
    var sc = try Sharded.init(testing.allocator, .{ .max_bytes = 1 << 10, .max_entries = 16, .shards = 2, .hash_key = key });
    defer sc.deinit();
    try testing.expectEqual(key.hash("k"), sc.shards[1].cache.keyFor("k").hash);

    // Without one every cache gets its own, not a constant.
    var d1 = Cache.init(testing.allocator, .{ .max_bytes = 16, .max_entries = 1 });
    defer d1.deinit();
    var d2 = Cache.init(testing.allocator, .{ .max_bytes = 16, .max_entries = 1 });
    defer d2.deinit();
    try testing.expect(!std.mem.eql(u8, &d1.hash_key.bytes, &d2.hash_key.bytes));
    // It is the AES kind where the target has the instructions, and a given
    // key keeps the kind it came with.
    try testing.expectEqual(keyedhash.has_aes, d1.hash_key.kind == .aes);
    try testing.expectEqual(keyedhash.Key.Kind.siphash13, c.hash_key.kind);
    var sd = try Sharded.init(testing.allocator, .{ .max_bytes = 1 << 10, .max_entries = 16, .shards = 2 });
    defer sd.deinit();
    try testing.expectEqual(keyedhash.has_aes, sd.hash_key.kind == .aes);
    try testing.expectEqual(sd.hash_key, sd.shards[1].cache.hash_key);
    const fast = key.aes();
    var cf = Cache.init(testing.allocator, .{ .max_bytes = 16, .max_entries = 1, .hash_key = fast });
    defer cf.deinit();
    try testing.expectEqual(fast.hash("k"), cf.keyFor("k").hash);
}

test "hit then miss" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("k", "v", 0, 0, 0);
    try testing.expectEqualStrings("v", c.get("k", 1, 0).?);
    try testing.expect(c.get("absent", 1, 0) == null);
    try testing.expectEqual(@as(u64, 1), c.stats.hits);
    try testing.expectEqual(@as(u64, 1), c.stats.misses);
}

test "ttl expiry" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("k", "v", 1000, 100, 0); // ttl 100ns, inserted at t=1000
    try testing.expect(c.get("k", 1050, 0) != null); // 50ns old → fresh
    try testing.expect(c.get("k", 1201, 0) == null); // 201ns old → expired, dropped
    try testing.expectEqual(@as(usize, 0), c.stats.entries);
    try testing.expectEqual(@as(u64, 1), c.stats.expired);
}

test "generation invalidation is lazy (no sweep)" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("q", "rows", 0, 0, 7); // gen 7, no TTL
    try testing.expect(c.get("q", 1, 7) != null); // same gen → fresh
    // Bump the caller's generation — nothing is swept; the entry still sits
    // in the map, holding its bytes, until the next get touches it.
    try testing.expectEqual(@as(usize, 1), c.stats.entries);
    try testing.expect(c.get("q", 1, 8) == null); // gen bumped → stale, dropped in passing
    try testing.expectEqual(@as(usize, 0), c.stats.entries); // now reclaimed
    try testing.expect(c.get("q", 1, 7) == null); // and it's gone for good
}

test "gen == 0 entries are immune to generation bumps" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("ext", "payload", 0, 0, 0); // TTL-only entry (external source)
    try testing.expect(c.get("ext", 1, 5) != null); // any cur_gen → still fresh
    try testing.expect(c.get("ext", 2, 99) != null);
}

test "replace updates value and byte accounting" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("k", "aaaa", 0, 0, 0);
    try testing.expectEqual(@as(usize, 4), c.bytes);
    c.put("k", "bb", 1, 0, 0);
    try testing.expectEqualStrings("bb", c.get("k", 2, 0).?);
    try testing.expectEqual(@as(usize, 2), c.bytes);
    try testing.expectEqual(@as(usize, 1), c.stats.entries);
}

test "replace refuses a value larger than the whole cache, and drops the entry rather than serving the old bytes" {
    // The replace path used to return before the single-item ceiling, so
    // overwriting a resident key stored a value of ANY size.
    var c = testCache(64, 16); // 64-byte cache
    defer c.deinit();
    c.put("a", "aaaaaaaaaa", 0, 0, 0); // 10 bytes
    c.put("b", "bbbbbbbbbb", 1, 0, 0); // 10 bytes
    c.put("k", "small", 2, 0, 0); // 5 bytes — 25 total, well under the cap
    const big = @as([200]u8, @splat('x')); // 200 > 64 — unstorable however it arrives
    c.put("k", &big, 3, 0, 0);
    // Not the new bytes (3x the whole cache) and not the old ones either: a
    // refused write that keeps the previous value serves pre-write data
    // forever. Absent is the honest outcome — the caller refetches.
    try testing.expect(c.get("k", 4, 0) == null);
    // The oracle that separates "rejected at the ceiling" from "stored, then
    // evicted by the maintenance pass": admitting 200 bytes into a 64-byte
    // cache costs the INNOCENT residents their slots, because the freshly
    // written entry is the most-recently-used one and the LRU victims are the
    // bystanders. Rejecting it costs nothing.
    try testing.expectEqualStrings("aaaaaaaaaa", c.get("a", 5, 0).?);
    try testing.expectEqualStrings("bbbbbbbbbb", c.get("b", 5, 0).?);
    try testing.expectEqual(@as(usize, 20), c.bytes);
    try testing.expectEqual(@as(usize, 2), c.stats.entries);
    // Nothing was ever admitted, so no capacity eviction ran at all.
    try testing.expectEqual(@as(u64, 0), c.stats.evictions);
}

test "an update-only workload never grows past max_bytes (replace runs maintenance too)" {
    // The shape this matters for: a fixed key set written over and over (a
    // session store, a write-behind cache). No fresh insert ever happens after
    // the first round, so before the fix `maintain` was never reached again and
    // occupancy climbed monotonically: 256 -> 512 -> 1024 -> 2048 on a
    // 512-byte cache.
    var c = testCache(512, 64); // entry cap never binds: 32 keys < 64
    defer c.deinit();
    var kbuf: [8]u8 = undefined;
    var val: [64]u8 = undefined;
    @memset(&val, 'v');
    const rounds = [_]usize{ 8, 16, 32, 64 };
    var now: i64 = 0;
    for (rounds) |vlen| {
        var i: usize = 0;
        while (i < 32) : (i += 1) {
            const key = std.mem.print(&kbuf, "k{d}", .{i}) catch unreachable;
            now += 1;
            c.put(key, val[0..vlen], now, 0, 0);
            // The bound, checked after every single write — not just at the end.
            try testing.expect(c.bytes <= 512);
        }
    }
    // ...and the run really did apply pressure rather than fitting all along:
    // 32 x 64B = 2048 bytes were offered against a 512-byte cap.
    try testing.expect(c.stats.evictions > 0);
    try testing.expect(c.map.count() > 0);
    try testing.expect(c.bytes <= 512);
    try testing.expectEqual(c.bytes, c.stats.bytes);
}

test "entry-count eviction is LRU" {
    var c = testCache(1 << 20, 2);
    defer c.deinit();
    c.put("a", "1", 0, 0, 0);
    c.put("b", "2", 0, 0, 0);
    _ = c.get("a", 10, 0); // touch a → b is now LRU
    c.put("cc", "3", 20, 0, 0); // over cap → evict LRU (b)
    try testing.expect(c.get("a", 30, 0) != null);
    try testing.expect(c.get("cc", 30, 0) != null);
    try testing.expect(c.get("b", 30, 0) == null);
    try testing.expect(c.stats.evictions >= 1);
}

test "byte-cap eviction" {
    var c = testCache(8, 100); // 8-byte cap
    defer c.deinit();
    c.put("a", "aaaa", 0, 0, 0); // 4 bytes
    c.put("b", "bbbb", 1, 0, 0); // 8 bytes total
    c.put("cc", "cccc", 2, 0, 0); // would be 12 → evict to fit
    try testing.expect(c.bytes <= 8);
}

test "eviction takes an expired entry before the LRU one" {
    var c = testCache(8, 100); // 8-byte cap
    defer c.deinit();
    c.put("lru", "bbbb", 0, 0, 0); // never expires; oldest → LRU candidate
    c.put("exp", "aaaa", 50, 10, 0); // expires at t=60; touched more recently
    // At t=100 both fill the cap; inserting 4 more bytes forces one eviction.
    // Pure LRU would take "lru" (older) — expired-first must take "exp".
    c.put("new", "cccc", 100, 0, 0);
    // CONTROL: check residency directly, BEFORE any `get`. `get("exp", 100, …)`
    // returns null for an expired entry whether or not it was evicted (it drops
    // it lazily), so a `get`-based assertion alone cannot fail here.
    try testing.expect(!(c.entryOf(c.keyFor("exp")) != null)); // physically gone, not just stale
    try testing.expect((c.entryOf(c.keyFor("lru")) != null));
    try testing.expect((c.entryOf(c.keyFor("new")) != null));
    // CONTROL: it left via the expired-first branch, not the frequency contest.
    // Without this the test passes even with expired-first removed: "exp" is
    // also the window-LRU candidate and loses the admission gate anyway, so the
    // surviving/evicted set is identical — only these counters tell them apart.
    try testing.expectEqual(@as(u64, 0), c.stats.rejections);
    try testing.expectEqual(@as(u64, 0), c.stats.admissions);
    // ...and by eviction, not by a lazy TTL drop on read.
    try testing.expectEqual(@as(u64, 0), c.stats.expired);

    try testing.expect(c.get("exp", 100, 0) == null); // the expired one went
    try testing.expect(c.get("lru", 100, 0) != null); // the LRU survivor stays
    try testing.expect(c.get("new", 100, 0) != null);
    try testing.expectEqual(@as(u64, 1), c.stats.evictions);
    try testing.expect(c.bytes <= 8);
}

test "clear frees everything but keeps cumulative counters" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("a", "1", 0, 0, 0);
    c.put("b", "22", 0, 0, 0);
    _ = c.get("a", 1, 0); // 1 hit
    c.clear();
    try testing.expectEqual(@as(usize, 0), c.stats.entries);
    try testing.expectEqual(@as(usize, 0), c.bytes);
    try testing.expect(c.get("a", 2, 0) == null);
    try testing.expectEqual(@as(u64, 1), c.stats.hits); // lifetime counters survive
    try testing.expectEqual(@as(u64, 1), c.stats.misses);
}

// ── borrow seam ─────────────────────────────────────────────────────────────

test "miss churn sheds the index's tombstones: the map is rebuilt, every live key still answers" {
    // Every miss on a full cache is a remove plus an insert. std's map keeps
    // a tombstone per remove and never rebuilds on its own (a remove hands
    // the slot back to `available`), so without `shedTombstones` this loop
    // ends with a table that has no free slot and a probe that walks all of
    // it. RED without the rebuild: `rehashes` stays 0.
    var c = testCache(1 << 20, 64);
    defer c.deinit();
    var k: [16]u8 = undefined;
    for (0..4096) |i| {
        c.put(std.mem.print(&k, "key{d}", .{i}) catch unreachable, "v", 0, 0, 0);
    }
    try testing.expect(c.stats.rehashes >= 1);
    try testing.expect(c.stats.rehashes <= 4096 / 32);
    // The rebuild kept the live set intact: the newest keys are resident.
    var live: usize = 0;
    for (4096 - 8..4096) |i| {
        if (c.get(std.mem.print(&k, "key{d}", .{i}) catch unreachable, 0, 0)) |v| {
            try testing.expectEqualStrings("v", v);
            live += 1;
        }
    }
    try testing.expect(live >= 1);
    try testing.expectEqual(@as(usize, c.map.count()), c.stats.entries);
}

test "borrow: a pinned entry is never chosen as an eviction victim" {
    // A one-entry cache makes the choice forced and frequency-free: the
    // pinned entry is simply not in the window heap victim selection reads,
    // so the *incoming* entry is dropped instead of the borrowed one.
    var c = testCache(1 << 20, 1);
    defer c.deinit();
    c.put("hot", "AAAA", 0, 0, 0);

    const b = c.pin("hot", 0, 0).?;
    try testing.expectEqualStrings("AAAA", b.bytes);
    try testing.expectEqual(@as(usize, 1), c.stats.pinned);

    for (0..64) |i| {
        var k: [8]u8 = undefined;
        c.put(std.mem.print(&k, "cold{d}", .{i}) catch unreachable, "BBBB", 0, 0, 0);
    }
    // Still resident, still its own bytes.
    try testing.expectEqualStrings("AAAA", c.get("hot", 0, 0).?);
    try testing.expectEqualStrings("AAAA", b.bytes);

    c.release(b);
    try testing.expectEqual(@as(usize, 0), c.stats.pinned);
    // Released = an ordinary candidate again: the next insert can take it.
    c.put("evictor", "CCCC", 0, 0, 0);
    try testing.expect(c.get("hot", 0, 0) == null);
    try testing.expectEqual(@as(usize, 1), c.stats.entries);
}

test "borrow: overwrite, remove and clear park a borrowed value instead of freeing it" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();

    // 1) put over a borrowed key: the borrow keeps its snapshot, and the
    //    cache is NOT left serving the old bytes.
    c.put("k", "old", 0, 0, 0);
    const b1 = c.pin("k", 0, 0).?;
    c.put("k", "new", 0, 0, 0);
    try testing.expectEqualStrings("old", b1.bytes);
    try testing.expectEqualStrings("new", c.get("k", 0, 0).?);
    c.release(b1);
    try testing.expectEqualStrings("new", c.get("k", 0, 0).?); // the live entry is untouched

    // 2) remove of a borrowed key really removes it (lookup fails at once)
    //    while the borrower keeps reading.
    const b2 = c.pin("k", 0, 0).?;
    try testing.expect(c.remove("k"));
    try testing.expect(c.get("k", 0, 0) == null);
    try testing.expectEqualStrings("new", b2.bytes);
    c.release(b2);

    // 3) clear() with a borrow outstanding still empties the cache.
    c.put("a", "one", 0, 0, 0);
    c.put("b", "two", 0, 0, 0);
    const b3 = c.pin("a", 0, 0).?;
    c.clear();
    try testing.expectEqual(@as(usize, 0), c.stats.entries);
    try testing.expect(c.get("a", 0, 0) == null);
    try testing.expectEqualStrings("one", b3.bytes);
    c.release(b3); // frees the parked value — a leak here fails the test
    try testing.expectEqual(@as(usize, 0), c.stats.pinned);
}

test "borrow: reserve fills cache storage in place, and nested borrows are counted" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();

    const f = c.reserve("page", 8, 0, 0, 0).?;
    @memcpy(f.bytes, "12345678");
    const b = c.commit(f);
    try testing.expectEqualStrings("12345678", c.get("page", 0, 0).?);
    // The value the cache serves IS the storage we filled — no copy happened.
    try testing.expectEqual(c.get("page", 0, 0).?.ptr, b.bytes.ptr);

    // Two live borrows of one entry: only the last release un-pins it.
    const b2 = c.pin("page", 0, 0).?;
    try testing.expectEqual(@as(usize, 1), c.stats.pinned); // one *entry*, two borrows
    c.release(b);
    try testing.expectEqual(@as(usize, 1), c.stats.pinned);
    c.release(b2);
    try testing.expectEqual(@as(usize, 0), c.stats.pinned);
    try testing.expectEqualStrings("12345678", c.get("page", 0, 0).?);

    // A discarded reservation never becomes visible.
    const f2 = c.reserve("ghost", 8, 0, 0, 0).?;
    c.discard(f2);
    try testing.expect(c.get("ghost", 0, 0) == null);
    try testing.expectEqual(@as(usize, 0), c.stats.pinned);
}

test "borrow: a pinned entry with a TTL is not expired out from under the borrower" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("k", "v", 0, 1000, 0);
    const b = c.pin("k", 0, 0).?;
    // Well past the deadline: the entry must leave the lookup path...
    try testing.expect(c.get("k", 5000, 0) == null);
    // ...but its bytes are still the borrower's.
    try testing.expectEqualStrings("v", b.bytes);
    c.release(b);
}

// The next two tests are the only ones in the repo that park more than one
// value at a time, which is what makes `freeDoomed`'s swap-remove run at all.
// Three is the smallest number that discriminates, and that is measured, not
// assumed: with two parked nodes a stale `doom_idx` is self-correcting — the
// survivor's index is then out of range of a one-element list, so the fixup
// branch is skipped and it frees itself correctly either way.
//
// Parking order is deliberate rather than incidental: `clear` would park in
// map-iteration order, so which node lands in slot 0 would be a hash detail.
// Overwriting each pinned key in turn appends in call order.
test "borrow: releasing parked values out of order re-indexes the doomed list" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("a", "AAA", 0, 0, 0);
    c.put("b", "BBB", 0, 0, 0);
    c.put("c", "CCC", 0, 0, 0);
    const ba = c.pin("a", 0, 0).?;
    const bb = c.pin("b", 0, 0).?;
    const bc = c.pin("c", 0, 0).?;
    c.put("a", "aaa", 0, 0, 0);
    c.put("b", "bbb", 0, 0, 0);
    c.put("c", "ccc", 0, 0, 0);

    try testing.expectEqual(@as(usize, 3), c.doomed.items.len);
    try testing.expectEqual(@as(u32, 0), ba.node.doom_idx);
    try testing.expectEqual(@as(u32, 1), bb.node.doom_idx);
    try testing.expectEqual(@as(u32, 2), bc.node.doom_idx);

    // Release the FIRST parked node. The last one is swap-moved into slot 0
    // and has to learn where it now lives; a node whose `doom_idx` still
    // names its old slot indexes a stranger on its own release.
    c.release(ba);
    try testing.expectEqual(@as(usize, 2), c.doomed.items.len);
    try testing.expectEqual(bc.node, c.doomed.items[0]);
    try testing.expectEqual(@as(u32, 0), bc.node.doom_idx);
    try testing.expectEqual(bb.node, c.doomed.items[1]);
    try testing.expectEqual(@as(u32, 1), bb.node.doom_idx);

    // Both snapshots are intact — the swap moved a slot, not any bytes.
    try testing.expectEqualStrings("BBB", bb.bytes);
    try testing.expectEqualStrings("CCC", bc.bytes);
    c.release(bc);
    c.release(bb);
    try testing.expectEqual(@as(usize, 0), c.doomed.items.len);
    try testing.expectEqual(@as(usize, 0), c.stats.pinned);
}

test "borrow: a parked value outliving two out-of-order releases is freed exactly once" {
    // Same shape as above with no assertions on internals: the oracle is
    // `testing.allocator`. Releasing slot 0 and then the node that was swapped
    // into it, with a third borrow still outstanding at `deinit`, is the
    // ordering in which a missed re-index frees one node twice (once by
    // `release`, once by `deinit`'s sweep) and leaks the other.
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("a", "AAA", 0, 0, 0);
    c.put("b", "BBB", 0, 0, 0);
    c.put("c", "CCC", 0, 0, 0);
    const ba = c.pin("a", 0, 0).?;
    const bb = c.pin("b", 0, 0).?;
    const bc = c.pin("c", 0, 0).?;
    c.put("a", "aaa", 0, 0, 0);
    c.put("b", "bbb", 0, 0, 0);
    c.put("c", "ccc", 0, 0, 0);

    c.release(ba); // slot 0 freed, "c" swapped into it
    c.release(bc); // the swapped node — reached only through its new index
    // "b" is still borrowed and still readable; `deinit` frees it below, and
    // it must be the only thing left to free.
    try testing.expectEqualStrings("BBB", bb.bytes);
    try testing.expectEqual(@as(usize, 1), c.doomed.items.len);
}

// ── borrow-seam operation sequences (scripted + fuzzed) ─────────────────────
//
// Every scenario above is hand-built, which means the seam is only ever tested
// in shapes somebody already thought of — and the two most expensive defects
// in it (a stale `doom_idx`, and byte/region accounting that never comes back
// down) were both invisible to every hand-built shape in the repo. This drives
// arbitrary op sequences over a four-key cache instead, and checks the
// structural invariants after *every* operation rather than at the end.
//
// The script is raw bytes with a small modulus, deliberately not a weighted
// draw: a weighted draw over a random corpus never leaves its first range, so
// the rare operations would simply not exist on a plain build. And because a
// random corpus needs luck to reach the interesting interleavings at all, the
// shapes that matter are also driven as fixed scripts below, so they run in
// the ordinary suite.
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;

const SeamLabel = enum { pinned, committed, released, parked, idled };
var seam_reach: [@typeInfo(SeamLabel).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: SeamLabel) void {
    seam_reach[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const SeamHarness = struct {
    const key_pool = [_][]const u8{ "k0", "k1", "k2", "k3" };
    const payload = "abcdefgh";

    const op_put = 0;
    const op_get = 1;
    const op_pin = 2;
    const op_reserve = 3;
    const op_commit = 4;
    const op_discard = 5;
    const op_release = 6;
    const op_remove = 7;
    const op_clear = 8;
    const op_count = 9;

    c: Cache,
    /// Outstanding read borrows. A script that pins more than this simply
    /// releases the extras at once — it never drops one on the floor.
    borrows: [8]?Cache.Borrow = @splat(null),
    /// What each outstanding borrow must keep reading, slot for slot.
    snaps: [8]Snap = undefined,
    fill: ?Cache.Fill = null,
    /// The independent model (below): per key of `key_pool`, what the
    /// contract says the cache may hold.
    model: [key_pool.len]?ModelEntry = @splat(null),
    /// Key of `fill`, and whether its reservation is still the map's entry
    /// for that key (a put/remove/clear on the key dooms it).
    fill_key: usize = 0,
    fill_live: bool = false,
    now: i64 = 0,
    /// `Options.idle_ttl_ns` of the cache under test. Non-zero also switches
    /// time to advance by 1..136 ns per step instead of a flat 10, so a key's
    /// silence lands both below and above the idle limit.
    idle_ns: i64 = 0,

    /// The reference model: a per-key record of the contract, written from
    /// the doc comments of `get`/`put`/`pin`/`reserve`/`remove`/`clear` and
    /// `Options.idle_ttl_ns`, not from the implementation. It does not know
    /// the eviction policy, so it lets the cache drop an unborrowed entry
    /// only where eviction may run (`put`, `reserve`) and learns the drop;
    /// everything else is exact. After every step `reconcile` compares it
    /// with the map key by key (presence, bytes, TTL, stamps) and `step`
    /// compares every lookup result, so a phantom value, a resurrected key,
    /// a lost live entry, an evicted borrow or a wrong expiry instant fails.
    const ModelEntry = struct {
        len: usize,
        /// The value is `'z' ** len` (a committed reservation) rather than
        /// `payload[0..len]`.
        zs: bool,
        inserted: i64,
        ttl: i64,
        last: i64,
        /// False while it is an uncommitted reservation (a miss for lookups).
        filled: bool,
        /// Outstanding borrows of THIS entry (a live `fill` counts).
        pins: u32,

        fn bytesEql(m: ModelEntry, v: []const u8) bool {
            if (v.len != m.len) return false;
            for (v, 0..) |b, i| if (b != (if (m.zs) 'z' else payload[i])) return false;
            return true;
        }
    };

    /// A borrow's expected bytes, and whether it borrows the key's current
    /// model entry (so its release unpins that entry) or a doomed one.
    const Snap = struct {
        key: usize,
        bytes: [payload.len]u8,
        len: usize,
        current: bool,
    };

    fn expired(self: *const SeamHarness, m: ModelEntry) bool {
        if (m.ttl > 0 and self.now - m.inserted > m.ttl) return true;
        return self.idle_ns > 0 and self.now - m.last > self.idle_ns;
    }

    /// The key's model entry is gone (removed, replaced, cleared, dropped as
    /// expired): its borrows now read a doomed value, and a live reservation
    /// of it is doomed too.
    fn forget(self: *SeamHarness, ki: usize) void {
        self.model[ki] = null;
        for (self.borrows, &self.snaps) |b, *sn| if (b != null and sn.key == ki) {
            sn.current = false;
        };
        if (self.fill != null and self.fill_key == ki) self.fill_live = false;
    }

    /// Compare the model with the map after an operation. `may_evict` is true
    /// for the operations that run eviction; only those may lose an
    /// unborrowed entry the model still holds.
    fn reconcile(self: *SeamHarness, may_evict: bool) !void {
        for (key_pool, 0..) |kb, ki| {
            const e = self.c.entryOf(self.c.keyFor(kb));
            const m = self.model[ki] orelse {
                if (e != null) return error.ModelPhantomEntry;
                continue;
            };
            const got = e orelse {
                if (!may_evict or m.pins > 0) return error.ModelLostEntry;
                self.forget(ki);
                continue;
            };
            if (got.bits.filled != m.filled) return error.ModelFilledDiffers;
            if (m.filled and !m.bytesEql(got.value())) return error.ModelValueDiffers;
            if (got.value_len != m.len) return error.ModelValueDiffers;
            if (got.inserted_ns != m.inserted or got.ttl_ns != m.ttl) return error.ModelStampDiffers;
            if (got.last_access_ns != m.last) return error.ModelIdleStampDiffers;
        }
        // Every outstanding borrow still reads exactly what it was given.
        for (self.borrows, self.snaps) |b, sn| if (b) |bw| {
            if (!std.mem.eql(u8, bw.bytes, sn.bytes[0..sn.len])) return error.ModelBorrowBytesChanged;
        };
        // After an eviction pass with nothing borrowed or reserved, the caps
        // hold. (Only then: a `release` never evicts, so a cache that pins
        // held over its cap stays there until the next `put`.)
        var pinned = false;
        for (self.model) |mo| if (mo) |m| {
            pinned = pinned or m.pins > 0;
        };
        if (may_evict and !pinned and self.fill == null) {
            if (self.c.map.count() > self.c.options.max_entries) return error.ModelOverEntryCap;
            if (self.c.bytes > self.c.options.max_bytes) return error.ModelOverByteCap;
        }
    }

    /// The model's view of a lookup at `now`: the value if it must hit,
    /// null if it must miss. Drops an expired entry, as the lookup does.
    fn expectLookup(self: *SeamHarness, ki: usize) ?ModelEntry {
        const m = self.model[ki] orelse return null;
        if (!m.filled) return null; // an uncommitted reservation is a miss, and stays
        if (self.expired(m)) {
            self.forget(ki);
            return null;
        }
        self.model[ki].?.last = self.now;
        return self.model[ki].?;
    }

    /// Deliberately tiny caps: three entries and 24 bytes mean real eviction
    /// pressure within a handful of operations, which is where the borrow
    /// seam and the eviction machinery actually meet.
    fn init(alloc: std.mem.Allocator, idle_ns: i64) SeamHarness {
        return .{
            .c = Cache.init(alloc, .{ .hash_key = test_key, .max_bytes = 24, .max_entries = 3, .idle_ttl_ns = idle_ns }),
            .idle_ns = idle_ns,
        };
    }

    fn deinit(self: *SeamHarness) void {
        if (self.fill) |f| {
            self.c.discard(f);
            self.fill = null;
        }
        for (&self.borrows) |*slot| {
            if (slot.*) |b| self.c.release(b);
            slot.* = null;
        }
        self.c.deinit();
    }

    /// The value bytes under borrow, as `Options.max_pinned_bytes` counts
    /// them: every borrowed entry once, however many borrows it has and
    /// whether it is still the key's entry or a doomed one, and an open
    /// reservation. Counted from what the harness holds (a `Borrow` names
    /// its entry by `node`), not read from the cache.
    fn pinnedBytes(self: *const SeamHarness) usize {
        var total: usize = if (self.fill) |f| f.bytes.len else 0;
        for (self.borrows, 0..) |b, i| if (b) |bw| {
            const first = for (self.borrows[0..i]) |o| {
                if (o != null and o.?.node == bw.node) break false;
            } else true;
            if (first) total += bw.bytes.len;
        };
        return total;
    }

    /// Keep `b` with what it must keep reading; a full table releases it at
    /// once (and the model unpins).
    fn store(self: *SeamHarness, b: Cache.Borrow, ki: usize, current: bool) void {
        for (&self.borrows, &self.snaps) |*slot, *sn| {
            if (slot.* == null) {
                slot.* = b;
                sn.* = .{ .key = ki, .bytes = undefined, .len = b.bytes.len, .current = current };
                @memcpy(sn.bytes[0..b.bytes.len], b.bytes);
                return;
            }
        }
        self.c.release(b);
        if (current) self.model[ki].?.pins -= 1;
    }

    fn takeBorrow(self: *SeamHarness, which: usize) ?Cache.Borrow {
        for (0..self.borrows.len) |i| {
            const idx = (which + i) % self.borrows.len;
            if (self.borrows[idx]) |b| {
                self.borrows[idx] = null;
                const sn = self.snaps[idx];
                if (sn.current) self.model[sn.key].?.pins -= 1;
                return b;
            }
        }
        return null;
    }

    /// `arg` is packed so that no single script byte is degenerate: the low
    /// two bits pick the key, bit 3 picks a TTL, and the high nibble picks the
    /// value length. A length of zero everywhere would make the byte-accounting
    /// invariant below true for the wrong reason.
    fn step(self: *SeamHarness, op: u8, arg: u8) !void {
        const ki = arg % key_pool.len;
        const k = key_pool[ki];
        const len = (arg >> 4) % (payload.len + 1);
        const ttl: i64 = if (arg & 8 != 0) 50 else 0;
        self.now += if (self.idle_ns > 0) 1 + @as(i64, op >> 4) * 9 else 10;
        // Reach: a lookup about to find an entry that only IDLENESS has expired
        // (silent for > idle_ns, still inside its write TTL).
        if (self.idle_ns > 0 and (op % op_count == op_get or op % op_count == op_pin)) {
            if (self.c.entryOf(self.c.keyFor(k))) |e| {
                const ttl_dead = e.ttl_ns > 0 and (self.now - e.inserted_ns) > e.ttl_ns;
                if (e.bits.filled and !ttl_dead and (self.now - e.last_access_ns) > self.idle_ns) mark(.idled);
            }
        }
        var may_evict = false;
        switch (op % op_count) {
            op_put => {
                self.c.put(k, payload[0..len], self.now, ttl, 0);
                // In place when unborrowed and filled; otherwise the old
                // entry is doomed and a fresh one inserted. Either way the
                // key's model entry is the new value, which admission may
                // still turn away (`may_evict`).
                self.forget(ki);
                self.model[ki] = .{ .len = len, .zs = false, .inserted = self.now, .ttl = ttl, .last = self.now, .filled = true, .pins = 0 };
                may_evict = true;
            },
            op_get => {
                const want = self.expectLookup(ki);
                const got = self.c.get(k, self.now, 0);
                if (want) |m| {
                    if (!m.bytesEql(got orelse return error.ModelMissedLiveEntry)) return error.ModelValueDiffers;
                } else if (got != null) return error.ModelHitOnDeadEntry;
            },
            op_pin => {
                const last_before = if (self.model[ki]) |m| m.last else 0;
                const borrowed = self.pinnedBytes();
                const want = self.expectLookup(ki);
                const got = self.c.pin(k, self.now, 0);
                if (want) |m| {
                    if (m.pins == 0 and borrowed + m.len > self.c.options.max_bytes) {
                        // The first borrow of an entry past `max_pinned_bytes`
                        // is refused: a miss that is no access.
                        if (got) |b| {
                            self.c.release(b);
                            return error.ModelPinOverPinCap;
                        }
                        self.model[ki].?.last = last_before;
                    } else {
                        const b = got orelse return error.ModelMissedLiveEntry;
                        if (!m.bytesEql(b.bytes)) return error.ModelValueDiffers;
                        mark(.pinned);
                        self.model[ki].?.pins += 1;
                        self.store(b, ki, true);
                    }
                } else if (got) |b| {
                    self.c.release(b);
                    return error.ModelHitOnDeadEntry;
                }
            },
            op_reserve => if (self.fill == null) {
                const borrowed = self.pinnedBytes();
                const reserved = self.c.reserve(k, len, self.now, ttl, 0);
                if (borrowed + len > self.c.options.max_bytes) {
                    // Past `max_pinned_bytes`: refused, and a refused
                    // reservation leaves the cache exactly as it was.
                    if (reserved) |f| {
                        self.c.discard(f);
                        return error.ModelReserveOverPinCap;
                    }
                    if (self.c.doomed.items.len > 0) mark(.parked);
                    try self.reconcile(false);
                    try self.check();
                    return;
                }
                const f = reserved orelse return error.ModelReserveRefused;
                self.forget(ki);
                self.model[ki] = .{ .len = len, .zs = true, .inserted = self.now, .ttl = ttl, .last = self.now, .filled = false, .pins = 1 };
                self.fill = f;
                self.fill_key = ki;
                self.fill_live = true;
                may_evict = true;
            },
            op_commit => if (self.fill) |f| {
                @memset(f.bytes, 'z');
                mark(.committed);
                const live = self.fill_live;
                if (live) self.model[self.fill_key].?.filled = true;
                self.fill = null;
                self.fill_live = false;
                self.store(self.c.commit(f), self.fill_key, live);
            },
            op_discard => if (self.fill) |f| {
                self.c.discard(f);
                if (self.fill_live) self.model[self.fill_key] = null;
                self.fill = null;
                self.fill_live = false;
            },
            op_release => if (self.takeBorrow(arg)) |b| {
                mark(.released);
                self.c.release(b);
            },
            op_remove => {
                _ = self.c.remove(k);
                self.forget(ki);
            },
            op_clear => {
                self.c.clear();
                for (0..key_pool.len) |i| self.forget(i);
            },
            else => unreachable,
        }
        if (self.c.doomed.items.len > 0) mark(.parked);
        try self.reconcile(may_evict);
        try self.check();
    }

    /// What must be true after every single operation, borrowed or not.
    fn check(self: *SeamHarness) !void {
        // `bytes` counts live map values and nothing else — not a value that
        // was parked with a borrower, not one a discarded reservation held.
        var total: usize = 0;
        var it = self.c.map.keyIterator();
        while (it.next()) |kv| total += kv.*.value_len;
        try testing.expectEqual(total, self.c.bytes);
        // The cache's count of the bytes under borrow is the harness's own.
        try testing.expectEqual(self.pinnedBytes(), self.c.pinned_bytes);
        // The region counters partition the live map.
        try testing.expectEqual(
            @as(usize, self.c.map.count()),
            self.c.window_count + self.c.probation_count + self.c.protected_count,
        );
        // ...and they count the same entries the region queues index. That is a
        // strictly stronger statement than the partition above, which stays
        // true while an entry is counted in one region and indexed in another.
        try expectRegionQueuesAgree(&self.c);
        // Every parked node knows where it is parked, and is still borrowed.
        for (self.c.doomed.items, 0..) |n, i| {
            try testing.expectEqual(@as(u32, @intCast(i)), n.doom_idx);
            try testing.expect(n.pins > 0);
        }
        // The parking list never outgrows the reservation `pinEntry`/`reserve`
        // made for it — the invariant that lets `parkNode` be infallible.
        try testing.expect(self.c.doomed.items.len <= self.c.pinned_entries);
        try expectExpiryAgrees(&self.c);
    }

    fn run(alloc: std.mem.Allocator, script: []const u8) !void {
        return runWith(alloc, 0, script);
    }

    fn runWith(alloc: std.mem.Allocator, idle_ns: i64, script: []const u8) !void {
        var h = SeamHarness.init(alloc, idle_ns);
        defer h.deinit();
        var i: usize = 0;
        while (i + 1 < script.len) : (i += 2) try h.step(script[i], script[i + 1]);
    }
};

test "seam scripts: parked values released out of order, and reservations that die mid-fill" {
    const H = SeamHarness;
    // Three values parked at once and released out of order — the shape that
    // makes `freeDoomed`'s swap-remove run, which no other test in the repo
    // reaches by accident. Args carry a non-zero length (high nibble).
    try H.run(testing.allocator, &.{
        H.op_put,     0x30, H.op_put,     0x31, H.op_put,    0x32,
        H.op_pin,     0x30, H.op_pin,     0x31, H.op_pin,    0x32,
        H.op_remove,  0x30, H.op_remove,  0x31, H.op_remove, 0x32,
        H.op_release, 0x00, H.op_release, 0x02, H.op_get,    0x30,
    });

    // A reservation that is borrowed a second time and then discarded, and a
    // reservation that is cleared out from under the fill before it commits.
    try H.run(testing.allocator, &.{
        H.op_reserve, 0x30, H.op_pin,     0x30, H.op_discard, 0x00,
        H.op_get,     0x30, H.op_release, 0x00, H.op_reserve, 0x41,
        H.op_clear,   0x00, H.op_commit,  0x00, H.op_release, 0x00,
    });

    // Eviction pressure with everything borrowed: puts that cannot evict a
    // pinned entry, TTLs expiring underneath live borrows, then a clear.
    try H.run(testing.allocator, &.{
        H.op_put,     0x38, H.op_pin,     0x38, H.op_put,   0x59,
        H.op_pin,     0x59, H.op_put,     0x6a, H.op_put,   0x7b,
        H.op_get,     0x38, H.op_put,     0x3c, H.op_clear, 0x00,
        H.op_release, 0x00, H.op_release, 0x01,
    });
}

test "seam scripts: a live release re-files window, probation AND protected borrows" {
    // Every borrow released above is released *doomed* — parked by an
    // intervening remove/put-over/clear, so `release` takes its `freeDoomed`
    // branch. The other branch, `self.lruPush(e.bits.region, n)` (re-filing a
    // still-resident entry into its OWN region's heap), never runs above —
    // for any region, not just a non-window one. That branch is exactly
    // where `release: release re-files the entry into its OWN region queue,
    // from every region` (below) pins a real historical bug: a refactor that
    // re-files into a fixed region instead of `e.region`. This script drives
    // that branch through the harness's own op vocabulary — not a
    // hand-written assertion beside it — so `check()`'s generic
    // `expectRegionQueuesAgree` is what catches a regression, the same way it
    // would for a shape the fuzzer found on its own.
    const H = SeamHarness;
    try H.run(testing.allocator, &.{
        // Fill all three slots so the third put demotes the first two out of
        // the window (window cap 1 at max_entries=3): k0, k1 -> probation,
        // k2 stays in the window.
        H.op_put,     0x30, H.op_put,     0x31, H.op_put, 0x32,
        // .window — pin the still-resident k2 and release it live.
        H.op_pin,     0x32, H.op_release, 0x00,
        // .probation — pin the still-resident k0 and release it live.
        H.op_pin, 0x30,
        H.op_release, 0x00,
        // Promote k1 out of probation (`get` on an unpinned probation entry
        // promotes it), then pin and release it live: .protected.
        H.op_get,     0x31, H.op_pin, 0x31,
        H.op_release, 0x00,
    });
}

fn fuzzSeam(_: void, smith: *std.testing.Smith) !void {
    // One raw-byte draw of a fixed length, read as (op, arg) pairs. Lengths
    // before payloads is moot here because there is exactly one draw; what
    // matters is that no weighted draw decides which operation runs.
    var script: [65]u8 = undefined; // 1 config byte + 32 (op, arg) pairs
    smith.bytes(&script);
    var src: ScriptSource = .{ .cur = .{ .bytes = &script } };
    try seamHarness(ScriptSource, &src, testing.allocator);
}

/// `testing.fuzz`'s source: the script `smith.bytes` produced, read by a cursor.
const ScriptSource = struct {
    cur: testkit.fuzz.Cursor,

    pub fn bytes(self: *ScriptSource, buf: []u8) void {
        for (buf) |*b| b.* = self.cur.byte();
    }
};

/// The harness body, generic over its source of choices (`ScriptSource` for
/// `testing.fuzz`, `fuzz_driver.Rng` for the deterministic driver).
fn seamHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    // One config byte: bit 0 turns time-to-idle on (40 ns), so half the
    // scripts run with idle expiry in play and half without.
    var cfg: [1]u8 = undefined;
    src.bytes(&cfg);
    var script: [64]u8 = undefined;
    src.bytes(&script);
    try SeamHarness.runWith(gpa, if (cfg[0] & 1 != 0) 40 else 0, &script);
}

/// The expiry heap holds exactly the nodes that should be in it, under the
/// deadline they should have: an unborrowed entry with a deadline (write TTL
/// and/or idle TTL) is queued at `Cache.deadlineFor`, one without is not
/// queued, and a borrowed one never is (`Node.pins`).
fn expectExpiryAgrees(c: *Cache) !void {
    var it = c.map.keyIterator();
    while (it.next()) |kv| {
        const e = kv.*;
        if (e.pins > 0) {
            try testing.expectEqual(Cache.Node.not_queued, e.exp_idx);
            // `release` files the node under this without a lookup.
            try testing.expectEqual(c.deadlineFor(e.inserted_ns, e.ttl_ns, e.last_access_ns), e.pinDeadline());
            continue;
        }
        if (c.deadlineFor(e.inserted_ns, e.ttl_ns, e.last_access_ns)) |d| {
            try testing.expect(e.exp_idx != Cache.Node.not_queued);
            try testing.expectEqual(d, e.deadline);
        } else {
            try testing.expectEqual(Cache.Node.not_queued, e.exp_idx);
        }
    }
}

test "fuzz driver: RAMCACHE_FUZZ (seam)" {
    try fuzz_driver.run(seamHarness, .{ .prefix = "RAMCACHE_FUZZ", .name = "ramcache-seam" });
}

test "fuzz harness: 400 seeds in every test run, and they get everywhere" {
    seam_reach = @splat(0);
    for (0..400) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        seamHarness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("ramcache seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (seam_reach, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: label {t} never hit in 400 seeds\n", .{@as(SeamLabel, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}

test "fuzz: arbitrary borrow-seam operation sequences keep every structural invariant" {
    try testing.fuzz({}, fuzzSeam, .{});
}

test "borrow: a reservation is a miss until it is committed, for get, pin and drainDirty" {
    // the web-server consumer research register H4: the producer of a reservation may park
    // mid-fill (a fiber reading the page from disk into the slot), and a
    // second fiber on the same thread may look the key up meanwhile. Before
    // this, `get` answered a HIT on the uninitialized bytes and `pin` lent
    // them; `drainDirty` handed them to a write-behind flusher, since a
    // reservation is dirty from birth.
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("bystander", "B", 0, 0, 0);

    const f = c.reserve("half", 8, 0, 0, 0).?;
    @memset(f.bytes, 0xAA); // stands in for "whatever the heap held"
    try testing.expect(c.get("half", 0, 0) == null);
    try testing.expect(c.pin("half", 0, 0) == null);
    const Seen = struct {
        var n: usize = 0;
        fn cb(_: ?*anyopaque, key: []const u8, _: []const u8) void {
            if (std.mem.eql(u8, key, "half")) n += 1;
        }
    };
    Seen.n = 0;
    c.drainDirty(Seen.cb, null);
    try testing.expectEqual(@as(usize, 0), Seen.n);

    // The waiting reader fetched for itself and `put` its copy first: that
    // copy is what the cache serves, and the late fill still lands in the
    // borrow its producer is handed -- then goes with it.
    c.put("half", "readers!", 0, 0, 0);
    @memcpy(f.bytes, "producer");
    const b = c.commit(f);
    try testing.expectEqualStrings("producer", b.bytes);
    try testing.expectEqualStrings("readers!", c.get("half", 0, 0).?);
    c.release(b);
    try testing.expectEqualStrings("readers!", c.get("half", 0, 0).?);

    // Committed: visible, and dirty for the flusher.
    const f2 = c.reserve("full", 4, 0, 0, 0).?;
    @memcpy(f2.bytes, "done");
    c.release(c.commit(f2));
    try testing.expectEqualStrings("done", c.get("full", 0, 0).?);
    try testing.expectEqualStrings("B", c.get("bystander", 0, 0).?);
    try testing.expectEqual(@as(usize, 0), c.stats.pinned);
}

test "a replace whose value dupe fails drops the key rather than serving pre-write bytes" {
    // `put` over a resident key is the write-through refresh `pagecache` does
    // AFTER the durable write has landed, and it cannot report failure. When
    // the value dupe failed, the old value stayed in the map: the next read
    // was a HIT on pre-write bytes, indefinitely -- a silently stale cache
    // over correct media. `max_bytes` refusal three branches up already
    // reasons this out and calls `dropKey`; the allocator path did not.
    var hits: usize = 0;
    var failures: usize = 0;
    for (0..4) |n| {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{});
        var c = Cache.init(fa.allocator(), .{ .hash_key = test_key, .max_bytes = 1 << 20, .max_entries = 16 });
        defer c.deinit();
        c.put("page", "OLDOLDOLD", 0, 0, 0);
        c.put("bystander", "B", 0, 0, 0);
        fa.fail_index = fa.alloc_index + n;

        // Another length than the old value: a same-size rewrite goes into
        // the storage the entry has and cannot fail (its own test below).
        c.put("page", "NEW-AND-LONGER", 0, 0, 0);
        if (c.get("page", 0, 0)) |v| {
            // Present: it must be the value we just wrote, never the old one.
            try testing.expectEqualStrings("NEW-AND-LONGER", v);
            hits += 1;
        } else {
            // Absent is the correct degradation: a miss re-reads media.
            failures += 1;
        }
    }
    // Both outcomes have to occur, or the sweep proves nothing: all-hits would
    // mean no rung ever failed, all-misses that the write never lands.
    try testing.expect(hits > 0);
    try testing.expect(failures > 0);
}

test "removeMatching removes exactly the prefix, and nothing else" {
    var c = Cache.init(testing.allocator, .{ .hash_key = test_key, .max_bytes = 1 << 20, .max_entries = 64 });
    defer c.deinit();
    // Two "handles" sharing the cache, plus a key that merely shares a byte.
    c.put("\x01\x00page0", "a", 0, 0, 0);
    c.put("\x01\x00page1", "b", 0, 0, 0);
    c.put("\x01\x00page2", "c", 0, 0, 0);
    c.put("\x02\x00page0", "d", 0, 0, 0);
    c.put("\x01", "short", 0, 0, 0); // shorter than the prefix: not a match

    try testing.expectEqual(@as(usize, 3), c.removeMatching("\x01\x00"));
    try testing.expect(c.get("\x01\x00page0", 0, 0) == null);
    try testing.expect(c.get("\x01\x00page1", 0, 0) == null);
    try testing.expect(c.get("\x01\x00page2", 0, 0) == null);
    try testing.expectEqualStrings("d", c.get("\x02\x00page0", 0, 0).?);
    try testing.expectEqualStrings("short", c.get("\x01", 0, 0).?);
    // Idempotent, and an empty prefix is the whole cache.
    try testing.expectEqual(@as(usize, 0), c.removeMatching("\x01\x00"));
    try testing.expectEqual(@as(usize, 2), c.removeMatching(""));
}

test "removeMatching: match counts on and past the batch size are all removed, the rest kept" {
    const rb = Cache.remove_batch;
    for ([_]usize{ rb - 1, rb, rb + 1, 2 * rb + 7 }) |m| {
        var c = Cache.init(testing.allocator, .{ .hash_key = test_key, .max_bytes = 1 << 22, .max_entries = 4096 });
        defer c.deinit();
        var key: [5]u8 = undefined;
        for (0..m + 100) |i| {
            key[0] = if (i < m) 'a' else 'b';
            std.mem.writeInt(u32, key[1..5], @intCast(i), .little);
            c.put(&key, "v", 0, 0, 0);
        }
        try testing.expectEqual(m + 100, c.map.count());
        try testing.expectEqual(m, c.removeMatching("a"));
        try testing.expectEqual(@as(usize, 100), c.map.count());
        try testing.expectEqual(@as(usize, 0), c.removeMatching("a"));
    }
}

test "borrow: a reserve that fails leaves the caller's existing entry alone" {
    // Every early return in `reserve` is allocator-failure-only, so a failing
    // allocator is the only way to walk that ladder at all. Sweeping the fail
    // index takes it one rung at a time; the invariant under test is the same
    // on every rung — a refused reservation must not also evict, because the
    // caller is told "use the copying path" and has no way to notice that its
    // previous value left with the refusal.
    // Both shapes of a value: 8 bytes live in the node's allocation, 600 in
    // one of their own (a rung more: the node is freed when it fails).
    var failures: usize = 0;
    for (0..12) |round| {
        const n = round % 6;
        const want: usize = if (round < 6) 8 else 600;
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{});
        var c = Cache.init(fa.allocator(), .{ .hash_key = test_key, .max_bytes = 1 << 20, .max_entries = 16 });
        defer c.deinit();
        c.put("k", "value", 0, 0, 0);
        c.put("bystander", "B", 0, 0, 0);
        fa.fail_index = fa.alloc_index + n; // the n-th allocation from here on fails

        if (c.reserve("k", want, 0, 0, 0)) |f| {
            // This rung's allocation was not one `reserve` had to make.
            @memset(f.bytes, 'x');
            c.release(c.commit(f));
            continue;
        }
        failures += 1;
        // Spelled out rather than `.?` so that a reservation which failed AND
        // evicted reports itself as this test failing, not as a null unwrap.
        const kept = c.get("k", 0, 0) orelse return error.FailedReserveAlsoEvicted;
        try testing.expectEqualStrings("value", kept);
        const bystander = c.get("bystander", 0, 0) orelse return error.FailedReserveAlsoEvicted;
        try testing.expectEqualStrings("B", bystander);
    }
    // Guard against the whole sweep quietly becoming a no-op: several rungs
    // must really have failed for the assertions above to have meant anything.
    // Two for the small value since 2026-12-29 (parking slot, node with its
    // key and value) and three for the large one (the value's allocation).
    try testing.expect(failures >= 5);
}

test "on-evict: reserve over an existing key replaces it, and says so" {
    var sink: EvictSink = .{};
    var c = Cache.init(testing.allocator, .{
        .hash_key = test_key,
        .max_bytes = 1 << 20,
        .max_entries = 16,
        .on_evict = EvictSink.hook,
        .on_evict_ctx = &sink,
    });
    defer c.deinit();
    c.put("k", "old", 0, 0, 0);
    const f = c.reserve("k", 3, 0, 0, 0).?;
    @memcpy(f.bytes, "new");
    c.release(c.commit(f));

    try testing.expectEqual(@as(usize, 1), sink.len);
    try testing.expectEqualStrings("k", sink.recs[0].key());
    try testing.expectEqualStrings("old", sink.recs[0].val());
    // `.replaced` is only truthful because the drop now happens after the
    // last fallible step: something really did take the entry's place.
    try testing.expectEqual(EvictReason.replaced, sink.recs[0].reason);
    try testing.expectEqualStrings("new", c.get("k", 0, 0).?);
}

test "on-evict: an uncommitted reservation's uninitialized bytes never reach the hook" {
    var sink: EvictSink = .{};
    var c = Cache.init(testing.allocator, .{
        .hash_key = test_key,
        .max_bytes = 1 << 20,
        .max_entries = 16,
        .on_evict = EvictSink.hook,
        .on_evict_ctx = &sink,
    });
    defer c.deinit();

    // 1) overwritten between reserve and commit (fires from `doomEntry`)
    const f1 = c.reserve("half", 8, 0, 0, 0).?;
    c.put("half", "written", 0, 0, 0);
    try testing.expectEqual(@as(usize, 0), sink.len);
    c.discard(f1);

    // Positive control on the same hook, same key: a *filled* value does fire.
    try testing.expect(c.remove("half"));
    try testing.expectEqual(@as(usize, 1), sink.len);
    try testing.expectEqualStrings("written", sink.recs[0].val());

    // 2) removed between reserve and commit (fires from `dropKeyReason`)
    const f2 = c.reserve("gone", 8, 0, 0, 0).?;
    try testing.expect(c.remove("gone"));
    try testing.expectEqual(@as(usize, 1), sink.len);
    c.discard(f2);

    // 3) cleared between reserve and commit (fires from `clear`)
    const f3 = c.reserve("swept", 8, 0, 0, 0).?;
    c.clear();
    try testing.expectEqual(@as(usize, 1), sink.len);
    c.discard(f3);

    // 4) and once committed, the same entry is an ordinary one again.
    const f4 = c.reserve("full", 4, 0, 0, 0).?;
    @memcpy(f4.bytes, "abcd");
    c.release(c.commit(f4));
    c.clear();
    try testing.expectEqual(@as(usize, 2), sink.len);
    try testing.expectEqualStrings("abcd", sink.recs[1].val());
    try testing.expectEqual(EvictReason.cleared, sink.recs[1].reason);
}

test "borrow: isPinned tracks live borrows, and says false for a doomed entry" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    try testing.expect(!c.isPinned("absent"));
    c.put("k", "v", 0, 0, 0);
    try testing.expect(!c.isPinned("k")); // resident, nobody borrowing

    const b = c.pin("k", 0, 0).?;
    try testing.expect(c.isPinned("k"));
    c.release(b);
    try testing.expect(!c.isPinned("k"));

    // The answer that is least obvious and most likely to be misread: a
    // doomed entry is *still borrowed*, but it is no longer in the map, so
    // this is false. A caller must not read that as "safe to free".
    const b2 = c.pin("k", 0, 0).?;
    try testing.expect(c.remove("k"));
    try testing.expect(!c.isPinned("k"));
    try testing.expectEqual(@as(usize, 1), c.stats.pinned); // ...while the borrow is very much alive
    try testing.expectEqualStrings("v", b2.bytes);
    c.release(b2);
    try testing.expectEqual(@as(usize, 0), c.stats.pinned);
}

// ── borrow-path accounting ──────────────────────────────────────────────────
//
// Parking a value moves it out of the cache's books and into a node's private
// ownership, so every counter the entry contributed to has to be given back.
// Getting that wrong is not cosmetic: `bytes` never comes down again, so
// `maintain` believes the cache is over `max_bytes` for the rest of its life
// and evicts on every single insert. Each test below therefore checks the
// counter *and* keeps an innocent bystander entry that a phantom over-count
// would evict — the counter alone would also be satisfied by a cache that
// zeroed everything.

test "borrow: parking a doomed value returns its bytes to the accounting" {
    // 100-byte budget, 40-byte values: two fit, three do not. If the doomed
    // 40 bytes stay counted, the second live entry pushes the *phantom* total
    // to 120 and the cache evicts to get back under the cap.
    var c = testCache(100, 16);
    defer c.deinit();
    c.put("a", strRepeat("A", 40), 0, 0, 0);
    const b = c.pin("a", 0, 0).?;
    c.put("a", strRepeat("B", 40), 0, 0, 0); // dooms the borrowed 40 bytes
    try testing.expectEqual(@as(usize, 40), c.bytes);

    c.put("bystander", strRepeat("C", 40), 0, 0, 0);
    try testing.expectEqual(@as(usize, 80), c.bytes);
    try testing.expectEqualStrings(strRepeat("C", 40), c.get("bystander", 0, 0).?);
    try testing.expectEqualStrings(strRepeat("B", 40), c.get("a", 0, 0).?);
    try testing.expectEqualStrings(strRepeat("A", 40), b.bytes);
    c.release(b);
    try testing.expectEqual(@as(usize, 80), c.bytes); // release frees, it does not un-count
}

test "borrow: parking a doomed value returns its region slot to the accounting" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("a", "AAA", 0, 0, 0);
    c.put("b", "BBB", 0, 0, 0);
    const borrow = c.pin("a", 0, 0).?;
    c.put("a", "aaa", 0, 0, 0); // dooms the borrowed node, inserts a fresh one

    // The region counters partition the live map, and a doomed node is no
    // longer in it. This sum is the invariant `maintain`'s window/protected
    // loops are driven by; an entry counted twice makes them demote entries
    // that are not there.
    const regions = c.window_count + c.probation_count + c.protected_count;
    try testing.expectEqual(@as(usize, c.map.count()), regions);
    try testing.expectEqual(@as(usize, 2), regions);
    try testing.expectEqualStrings("AAA", borrow.bytes);
    c.release(borrow);
    try testing.expectEqual(@as(usize, c.map.count()), c.window_count + c.probation_count + c.protected_count);
}

test "borrow: a discarded reservation returns its bytes to the accounting" {
    var c = testCache(100, 16);
    defer c.deinit();
    c.put("keep", strRepeat("K", 40), 0, 0, 0);
    const f = c.reserve("tmp", 40, 0, 0, 0).?;
    try testing.expectEqual(@as(usize, 80), c.bytes);
    c.discard(f);
    try testing.expectEqual(@as(usize, 40), c.bytes);
    try testing.expectEqual(@as(usize, c.map.count()), c.window_count + c.probation_count + c.protected_count);

    // Bystander: a phantom 40 would put this insert at 120 and evict "keep".
    c.put("other", strRepeat("O", 40), 0, 0, 0);
    try testing.expectEqualStrings(strRepeat("K", 40), c.get("keep", 0, 0).?);
    try testing.expectEqualStrings(strRepeat("O", 40), c.get("other", 0, 0).?);
}

test "borrow: deinit frees values still parked for an outstanding borrow" {
    // Tearing the cache down mid-borrow is a caller bug, and this is the only
    // test in the repo that commits it — without one, `deinit`'s doomed sweep
    // could be deleted and `testing.allocator` would never see the leak.
    var c = testCache(1 << 20, 16);
    c.put("a", "AAA", 0, 0, 0);
    const b = c.pin("a", 0, 0).?;
    c.clear(); // parks the borrowed value with its node
    try testing.expectEqualStrings("AAA", b.bytes);
    try testing.expectEqual(@as(usize, 1), c.doomed.items.len);
    c.deinit(); // the oracle is `testing.allocator`: parked bytes must be freed
}

test "borrow: a doomed TTL node must not stall eviction" {
    // The shape that used to hang. A borrowed TTL entry is overwritten, so
    // its node is doomed; `parkNode` sets that node's key to `&.{}`. If the
    // node is also left in the expiry heap — which is exactly what deleting
    // `pinEntry`'s `expRemove` does — then `findExpiredKey` hands `evictStep`
    // a key `dropKey` cannot find. `evictStep` must not call that an
    // eviction: `maintain` loops until the cache is back under its cap, so a
    // branch that reports progress it did not make never terminates.
    //
    // Only the doomed node carries a TTL here, so it is the expiry heap's
    // root deterministically rather than by heap-order luck.
    var c = testCache(1 << 20, 2);
    defer c.deinit();

    c.put("k", "v", 0, 1_000, 0);
    const b = c.pin("k", 0, 0).?;
    c.put("k", "new", 0, 0, 0); // dooms the borrowed node; no TTL on the new one

    // Two inserts, both well past the doomed node's deadline and one past
    // the entry cap, so this pass consults the expiry heap and then has to
    // evict for real.
    c.put("x", "1", 5_000, 0, 0);
    c.put("y", "2", 5_000, 0, 0);

    // Terminated *and* evicted something real. The cap alone would also hold
    // for a cache that emptied itself, so the newest insert is the bystander:
    // it must still be resident.
    try testing.expectEqual(@as(u32, 2), c.map.count());
    try testing.expectEqualStrings("2", c.get("y", 5_000, 0).?);
    // ...and the borrower kept its snapshot the whole way through.
    try testing.expectEqualStrings("v", b.bytes);
    c.release(b);
}

/// The region counters and the region queues are two different structures over
/// the same entries, and they are read by different code: the counters drive
/// `maintain`'s window loop and `enforceProtectedCap`, while the queues decide
/// *which* entry those loops — and eviction — actually take. An entry counted
/// in one region but indexed in another therefore has no symptom in either
/// structure read on its own: the counters still partition the map, and every
/// queue is still a valid queue ordered by tick. This asserts the two name the
/// same entries, which is the property `release`'s re-file has to preserve.
fn expectRegionQueuesAgree(c: *Cache) !void {
    var live = [_]usize{ 0, 0, 0 }; // live map entries, by `Entry.region`
    var indexed = [_]usize{ 0, 0, 0 }; // ...of those, the ones a heap must hold
    var it = c.map.keyIterator();
    while (it.next()) |kv| {
        const r = @backingInt(kv.*.bits.region);
        live[r] += 1;
        // A borrowed node is deliberately out of both heaps (see `Node.pins`).
        if (kv.*.pins == 0) indexed[r] += 1;
    }
    try testing.expectEqual(live[0], c.window_count);
    try testing.expectEqual(live[1], c.probation_count);
    try testing.expectEqual(live[2], c.protected_count);
    for (&c.lru, 0..) |*q, r| {
        try testing.expectEqual(indexed[r], q.len);
        var walked: usize = 0;
        var it_n = q.head;
        while (it_n) |n| : (it_n = n.next) {
            try testing.expect(n.bits.queued);
            const e = c.entryOf(Cache.keyOf(n)) orelse return error.QueueHoldsAnUnmappedNode;
            try testing.expectEqual(@as(usize, r), @backingInt(e.bits.region));
            walked += 1;
        }
        try testing.expectEqual(q.len, walked);
    }
}

test "a same-size replace writes into the entry's storage: no allocation, the hook sees the old bytes, the slice of a get may be passed back" {
    const Seen = struct {
        old: [3]u8 = undefined,
        fired: usize = 0,
        dirty: bool = false,
        fn hook(ctx: ?*anyopaque, _: []const u8, value: []const u8, dirty: bool, reason: EvictReason) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (reason != .replaced) return;
            self.fired += 1;
            @memcpy(&self.old, value);
            self.dirty = dirty;
        }
    };
    var seen: Seen = .{};
    var fa = std.testing.FailingAllocator.init(testing.allocator, .{});
    var c = Cache.init(fa.allocator(), .{ .hash_key = test_key, .max_bytes = 1 << 20, .max_entries = 16, .on_evict = Seen.hook, .on_evict_ctx = &seen });
    defer c.deinit();
    c.put("k", "old", 5, 100, 7);
    try testing.expect(c.markClean("k"));
    const storage = c.get("k", 5, 7).?.ptr;
    const allocations = fa.allocations;
    fa.fail_index = fa.alloc_index; // every allocation from here on fails

    c.put("k", "new", 50, 0, 9);
    try testing.expectEqual(allocations, fa.allocations);
    try testing.expectEqual(@as(usize, 1), seen.fired);
    try testing.expectEqualStrings("old", &seen.old);
    try testing.expectEqual(false, seen.dirty); // the replaced value had been flushed
    // The entry is the new write in every field: bytes, TTL (the old one
    // ended long before this lookup), generation (the old one was 7), dirty.
    const v = c.get("k", 1_000_000, 9).?;
    try testing.expectEqualStrings("new", v);
    try testing.expectEqual(storage, v.ptr);
    try testing.expect(c.isDirty("k"));
    try testing.expectEqual(@as(usize, 3), c.stats.bytes);
    try testing.expectEqual(@as(usize, 0), c.exp.items.len); // ttl 0: out of the expiry heap

    // The caller's slice may be the one `get` returned: nothing is copied onto itself.
    c.put("k", c.get("k", 1_000_000, 9).?, 60, 0, 9);
    try testing.expectEqualStrings("new", c.get("k", 1_000_000, 9).?);
    try testing.expectEqual(@as(usize, 2), seen.fired);
    try testing.expectEqualStrings("new", &seen.old);
    try testing.expectEqual(true, seen.dirty);
}

test "borrow: release re-files the entry into its OWN region queue, from every region" {
    // `release` re-files an ended borrow with `lruPush(e.bits.region, n)`. Pushing
    // it into a fixed region instead is a plausible refactor and a real bug —
    // heap membership diverging from the region the entry is *counted* in —
    // and it used to be invisible here: only `pagecache` failed, i.e. the rule
    // lived at the consumer, so this module was free to break it the moment
    // that consumer changed.
    //
    // A cache whose entries all sit in `.window` cannot see it: correct and
    // wrong agree exactly. So every borrow below is taken from an entry that
    // has genuinely reached the region under test, through the module's own
    // promotion path, and that is asserted before the pin — otherwise a future
    // change to the promotion policy would silently turn this into a tautology.
    var c = testCache(1 << 20, 3); // window cap 1, protected cap 1
    defer c.deinit();
    c.put("a", "A", 0, 0, 0);
    c.put("b", "B", 0, 0, 0);
    c.put("c", "C", 0, 0, 0); // window overflow demotes a, then b, to probation
    try expectRegionQueuesAgree(&c);

    // .window — the newest insert, still in the admission window.
    try testing.expectEqual(Cache.Region.window, c.entryOf(c.keyFor("c")).?.bits.region);
    c.release(c.pin("c", 0, 0).?);
    try expectRegionQueuesAgree(&c);

    // .probation — demoted out of the window by `maintain`.
    try testing.expectEqual(Cache.Region.probation, c.entryOf(c.keyFor("a")).?.bits.region);
    c.release(c.pin("a", 0, 0).?);
    try expectRegionQueuesAgree(&c);

    // .protected — promoted by the SLRU re-reference rule, once the hit is settled.
    _ = c.get("b", 0, 0).?;
    c.settleHits();
    try testing.expectEqual(Cache.Region.protected, c.entryOf(c.keyFor("b")).?.bits.region);
    try testing.expectEqual(@as(usize, 1), c.protected_count);
    c.release(c.pin("b", 0, 0).?);
    try expectRegionQueuesAgree(&c);
}

test "borrow: a released protected entry keeps its SLRU standing, so demotion takes the right victim" {
    // The consequence of the divergence above, observed through a bystander:
    // `enforceProtectedCap` picks its demotion victim from the protected heap
    // and counts it in `protected_count`. If a released protected entry is
    // filed anywhere else, the heap it should head is empty, and the demotion
    // falls on whichever entry *is* in there — the one just promoted for being
    // hot — while the entry that was actually least-recently-used keeps a
    // protected slot it is not in.
    var c = testCache(1 << 20, 3); // window cap 1, protected cap 1
    defer c.deinit();
    c.put("old", "O", 0, 0, 0);
    c.put("new", "N", 0, 0, 0);
    c.put("win", "W", 0, 0, 0);

    _ = c.get("old", 0, 0).?; // probation → protected, once settled
    c.settleHits();
    try testing.expectEqual(Cache.Region.protected, c.entryOf(c.keyFor("old")).?.bits.region);
    try testing.expectEqual(@as(usize, 1), c.protected_count);

    c.release(c.pin("old", 0, 0).?); // the borrow under test

    // "new" is re-referenced and promoted, which puts the protected region one
    // over its cap and forces exactly one demotion.
    _ = c.get("new", 0, 0).?;
    c.settleHits();
    try testing.expectEqual(@as(usize, 1), c.protected_count);

    // The victim must be "old" (protected the longest ago), not the bystander
    // that just earned its place. Note both entries are still resident either
    // way, and both counters still partition the map either way — only *which*
    // entry was demoted differs.
    try testing.expectEqual(Cache.Region.protected, c.entryOf(c.keyFor("new")).?.bits.region);
    try testing.expectEqual(Cache.Region.probation, c.entryOf(c.keyFor("old")).?.bits.region);
    try expectRegionQueuesAgree(&c);
}

test "borrow: a released probation entry is still the region's eviction candidate" {
    // Same divergence, seen at the other structure that reads a heap root:
    // victim selection. The bystander here is a neighbour in the same region —
    // it survives when the released entry is where it belongs, and is evicted
    // in its place when it is not.
    var c = testCache(1 << 20, 3); // window cap 1
    defer c.deinit();
    c.put("lru", "L", 0, 0, 0);
    c.put("mru", "M", 0, 0, 0);
    c.put("win", "W", 0, 0, 0);
    try testing.expectEqual(Cache.Region.probation, c.entryOf(c.keyFor("lru")).?.bits.region);
    try testing.expectEqual(Cache.Region.probation, c.entryOf(c.keyFor("mru")).?.bits.region);

    c.release(c.pin("lru", 0, 0).?); // the borrow under test

    // The release filed "lru" behind its neighbour, as the region's most
    // recent entry. Re-write the neighbour: that marks it as used, so when
    // the eviction below looks at probation it promotes "mru" and finds
    // "lru", used longest ago, as the victim.
    try testing.expect(c.entryOf(c.keyFor("mru")).?.tick < c.entryOf(c.keyFor("lru")).?.tick);
    c.put("mru", "M2", 0, 0, 0);
    try testing.expect(c.entryOf(c.keyFor("mru")).?.bits.referenced);
    try testing.expect(!c.entryOf(c.keyFor("lru")).?.bits.referenced);

    // Borrow the sole window entry so the window heap is empty. That takes the
    // admission gate out of the eviction path entirely: with no candidate,
    // `evictOne` goes straight to the main region's LRU root, so the victim is
    // decided by heap membership alone and nothing here depends on frequency.
    const wb = c.pin("win", 0, 0).?;
    try testing.expectEqual(@as(usize, 0), c.lru[@backingInt(Cache.Region.window)].len);

    // A reservation is pinned from birth, so it adds pressure without adding a
    // window candidate: one entry over the cap, one eviction.
    const f = c.reserve("r", 1, 0, 0, 0).?;
    try testing.expectEqualStrings("M2", c.get("mru", 0, 0).?); // bystander survives
    try testing.expect(c.get("lru", 0, 0) == null); // the LRU went, as it should

    c.discard(f);
    c.release(wb);
}

test "item larger than cache is not stored" {
    var c = testCache(4, 16);
    defer c.deinit();
    c.put("k", "toolongvalue", 0, 0, 0);
    try testing.expect(c.get("k", 1, 0) == null);
    try testing.expectEqual(@as(usize, 0), c.stats.entries);
}

test "values are copied on put (caller's buffer may be reused)" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    var buf: [5]u8 = undefined;
    @memcpy(&buf, "hello");
    c.put("k", &buf, 0, 0, 0);
    @memcpy(&buf, "XXXXX"); // clobber the caller's buffer after put
    try testing.expectEqualStrings("hello", c.get("k", 1, 0).?); // cache kept its own copy
}

test "returned slice stays valid until the entry is replaced" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("k", "first", 0, 0, 0);
    const borrowed = c.get("k", 1, 0).?;
    try testing.expectEqualStrings("first", borrowed); // valid while entry lives
    c.put("k", "second", 2, 0, 0); // replace frees the old value → old slice is dead
    try testing.expectEqualStrings("second", c.get("k", 3, 0).?);
}

test "stats counters (hits/misses/expired/evictions/entries/bytes)" {
    var c = testCache(1 << 20, 2);
    defer c.deinit();
    c.put("a", "aa", 0, 100, 0);
    c.put("b", "bbb", 0, 0, 0);
    _ = c.get("a", 10, 0); // hit (a touched; b stays untouched → LRU)
    _ = c.get("a", 10, 0); // hit
    _ = c.get("nope", 10, 0); // miss
    c.put("d", "dd", 20, 0, 0); // at the entry cap → evict LRU (b)
    _ = c.get("a", 500, 0); // TTL-expired → expired + miss, dropped
    try testing.expectEqual(@as(u64, 2), c.stats.hits);
    try testing.expectEqual(@as(u64, 2), c.stats.misses);
    try testing.expectEqual(@as(u64, 1), c.stats.expired);
    try testing.expectEqual(@as(u64, 1), c.stats.evictions);
    try testing.expectEqual(@as(usize, 1), c.stats.entries); // only "d" left
    try testing.expectEqual(@as(usize, c.bytes), c.stats.bytes);
}

test "putDefault applies the configured default TTL" {
    var c = Cache.init(testing.allocator, .{
        .hash_key = test_key,
        .max_bytes = 1 << 20,
        .max_entries = 16,
        .default_ttl_ns = 100,
    });
    defer c.deinit();
    c.putDefault("k", "v", 1000, 0);
    try testing.expect(c.get("k", 1050, 0) != null); // within default TTL
    try testing.expect(c.get("k", 1201, 0) == null); // past default TTL → dropped
}

test "ttl <= 0 never expires by time" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("k", "v", 0, 0, 0);
    try testing.expect(c.get("k", std.math.maxInt(i64), 0) != null);
}

// ── write-behind seam: on-evict callback + dirty-set ────────────────────────
// The hook fires the instant before the value's memory is freed, so its
// key/value must be copied out (fixed buffers, same pattern as other
// modules' test sinks — see aaa-gate's `Sink`) rather than held as a slice.

const EvictSink = struct {
    const Rec = struct {
        key_buf: [24]u8 = undefined,
        key_len: usize = 0,
        val_buf: [24]u8 = undefined,
        val_len: usize = 0,
        dirty: bool = false,
        reason: EvictReason = .evicted,

        fn key(r: *const Rec) []const u8 {
            return r.key_buf[0..r.key_len];
        }
        fn val(r: *const Rec) []const u8 {
            return r.val_buf[0..r.val_len];
        }
    };
    recs: [16]Rec = undefined,
    len: usize = 0,

    fn hook(ctx: ?*anyopaque, key: []const u8, value: []const u8, dirty: bool, reason: EvictReason) void {
        const self: *EvictSink = @ptrCast(@alignCast(ctx.?));
        var r: Rec = .{ .dirty = dirty, .reason = reason };
        @memcpy(r.key_buf[0..key.len], key);
        r.key_len = key.len;
        @memcpy(r.val_buf[0..value.len], value);
        r.val_len = value.len;
        self.recs[self.len] = r;
        self.len += 1;
    }
};

test "on-evict fires on W-TinyLFU eviction with correct key/value/dirty, and NOT on a plain hit/miss" {
    var sink: EvictSink = .{};
    var c = Cache.init(testing.allocator, .{
        .hash_key = test_key,
        .max_bytes = 1 << 20,
        .max_entries = 2,
        .on_evict = EvictSink.hook,
        .on_evict_ctx = &sink,
    });
    defer c.deinit();
    c.put("a", "1", 0, 0, 0);
    c.put("b", "2", 0, 0, 0);
    _ = c.get("a", 10, 0); // touch a → b becomes LRU
    _ = c.get("missing", 10, 0); // positive control: a miss must not fire the hook
    try testing.expectEqual(@as(usize, 0), sink.len); // nothing fired yet — just hits/misses
    c.put("cc", "3", 20, 0, 0); // over cap → evicts b (see "entry-count eviction is LRU")
    try testing.expectEqual(@as(usize, 1), sink.len);
    const r = &sink.recs[0];
    try testing.expectEqualStrings("b", r.key());
    try testing.expectEqualStrings("2", r.val());
    try testing.expect(r.dirty); // put'd, never persisted
    try testing.expectEqual(EvictReason.evicted, r.reason);
}

test "on-evict fires on replacement with the outgoing (old) key/value/dirty" {
    var sink: EvictSink = .{};
    var c = Cache.init(testing.allocator, .{
        .hash_key = test_key,
        .max_bytes = 1 << 20,
        .max_entries = 16,
        .on_evict = EvictSink.hook,
        .on_evict_ctx = &sink,
    });
    defer c.deinit();
    c.put("k", "aaaa", 0, 0, 0);
    try testing.expect(c.markClean("k")); // simulate: already persisted
    c.put("k", "bb", 1, 0, 0); // overwrite
    try testing.expectEqual(@as(usize, 1), sink.len);
    const r = &sink.recs[0];
    try testing.expectEqualStrings("k", r.key());
    try testing.expectEqualStrings("aaaa", r.val()); // the value that just got overwritten
    try testing.expect(!r.dirty); // it had been marked clean before the overwrite
    try testing.expectEqual(EvictReason.replaced, r.reason);
    try testing.expectEqualStrings("bb", c.get("k", 2, 0).?); // new value unaffected
}

test "on-evict fires once per entry on clear, and not at all when unset" {
    var sink: EvictSink = .{};
    var c = Cache.init(testing.allocator, .{
        .hash_key = test_key,
        .max_bytes = 1 << 20,
        .max_entries = 16,
        .on_evict = EvictSink.hook,
        .on_evict_ctx = &sink,
    });
    defer c.deinit();
    c.put("a", "1", 0, 0, 0);
    c.put("b", "22", 0, 0, 0);
    c.clear();
    try testing.expectEqual(@as(usize, 2), sink.len);
    var saw_a = false;
    var saw_b = false;
    for (sink.recs[0..sink.len]) |*r| {
        try testing.expectEqual(EvictReason.cleared, r.reason);
        try testing.expect(r.dirty); // neither was ever marked clean
        if (std.mem.eql(u8, r.key(), "a")) {
            try testing.expectEqualStrings("1", r.val());
            saw_a = true;
        }
        if (std.mem.eql(u8, r.key(), "b")) {
            try testing.expectEqualStrings("22", r.val());
            saw_b = true;
        }
    }
    try testing.expect(saw_a and saw_b);
}

test "remove: drops exactly the named key, leaves siblings untouched, no-ops on absent" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("a", "1", 0, 0, 0);
    c.put("b", "22", 0, 0, 0);
    try testing.expectEqual(@as(usize, 2), c.stats.entries);
    try testing.expectEqual(@as(usize, 3), c.bytes);

    try testing.expect(c.remove("a")); // present → true, removed
    try testing.expect(!(c.entryOf(c.keyFor("a")) != null)); // physically gone
    try testing.expect((c.entryOf(c.keyFor("b")) != null)); // sibling untouched
    try testing.expectEqual(@as(usize, 1), c.stats.entries);
    try testing.expectEqual(@as(usize, 2), c.bytes); // only "b"'s 2 bytes remain
    try testing.expect(c.get("a", 1, 0) == null); // truly gone, not just stale
    try testing.expectEqualStrings("22", c.get("b", 1, 0).?);

    try testing.expect(!c.remove("a")); // already absent → false, harmless no-op
    try testing.expect(!c.remove("never-existed"));
    try testing.expectEqual(@as(usize, 1), c.stats.entries); // unchanged by the no-ops
}

test "remove: fires on_evict with reason .evicted and frees the entry's memory (no leak)" {
    var sink: EvictSink = .{};
    var c = Cache.init(testing.allocator, .{
        .hash_key = test_key,
        .max_bytes = 1 << 20,
        .max_entries = 16,
        .on_evict = EvictSink.hook,
        .on_evict_ctx = &sink,
    });
    defer c.deinit();
    c.put("k", "value", 0, 0, 0);
    try testing.expectEqual(@as(usize, 0), sink.len); // put alone must not fire it

    try testing.expect(c.remove("k"));
    try testing.expectEqual(@as(usize, 1), sink.len);
    try testing.expectEqualStrings("k", sink.recs[0].key());
    try testing.expectEqualStrings("value", sink.recs[0].val());
    try testing.expectEqual(EvictReason.evicted, sink.recs[0].reason);

    try testing.expect(!c.remove("k")); // second call: already gone → no double-fire
    try testing.expectEqual(@as(usize, 1), sink.len);
}

test "remove: a removed key's slot can be reused by a fresh put (heap index not left dangling)" {
    // Targets the index-node bookkeeping `remove` shares with capacity
    // eviction: after removing a key, inserting a new key must land cleanly
    // in the region queues rather than tripping over a stale node reference.
    var c = testCache(1 << 20, 4);
    defer c.deinit();
    c.put("a", "1", 0, 0, 0);
    c.put("b", "2", 1, 0, 0);
    c.put("c", "3", 2, 0, 0);
    try testing.expect(c.remove("b"));
    c.put("d", "4", 3, 0, 0);
    c.put("e", "5", 4, 0, 0); // more churn to exercise the heaps post-removal
    try testing.expect(c.get("a", 5, 0) != null);
    try testing.expect(c.get("b", 5, 0) == null);
    try testing.expect(c.get("c", 5, 0) != null);
    try testing.expect(c.get("d", 5, 0) != null);
    try testing.expect(c.get("e", 5, 0) != null);
}

test "dirty bit: set on put, cleared by markClean; markClean on an absent key is a harmless no-op" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    try testing.expect(!c.isDirty("k")); // absent → false, not a crash
    c.put("k", "v", 0, 0, 0);
    try testing.expect(c.isDirty("k")); // a fresh write is dirty
    try testing.expect(c.markClean("k")); // found → true
    try testing.expect(!c.isDirty("k")); // cleared
    try testing.expect(!c.markClean("nope")); // absent → false
    c.put("k", "v2", 1, 0, 0); // an update re-dirties the entry
    try testing.expect(c.isDirty("k"));
}

test "markCleanIf acks only the value that was flushed" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("k", "v1", 0, 0, 0);
    // The flusher persisted "v1", but "v2" landed before its ack.
    c.put("k", "v2", 1, 0, 0);
    try testing.expect(!c.markCleanIf("k", "v1"));
    try testing.expect(c.isDirty("k")); // "v2" still owes a write
    try testing.expect(c.markCleanIf("k", "v2"));
    try testing.expect(!c.isDirty("k"));
    try testing.expect(!c.markCleanIf("nope", "v2")); // absent → false
}

const ScanCollector = struct {
    keys: std.ArrayList([]const u8) = .empty,
    fn hook(ctx: ?*anyopaque, key: []const u8, value: []const u8) void {
        const self: *ScanCollector = @ptrCast(@alignCast(ctx.?));
        std.debug.assert(std.mem.eql(u8, key, value)); // the tests store key == value
        self.keys.append(testing.allocator, testing.allocator.dupe(u8, key) catch @panic("oom")) catch @panic("oom");
    }
    fn deinit(self: *ScanCollector) void {
        for (self.keys.items) |k| testing.allocator.free(k);
        self.keys.deinit(testing.allocator);
    }
    fn count(self: *const ScanCollector, key: []const u8) usize {
        var n: usize = 0;
        for (self.keys.items) |k| n += @intFromBool(std.mem.eql(u8, k, key));
        return n;
    }
};

test "scan: pages of a stable cache show every live entry exactly once" {
    var c = testCache(1 << 20, 4096);
    defer c.deinit();
    var buf: [16]u8 = undefined;
    for (0..1000) |i| {
        const k = std.fmt.bufPrint(&buf, "k{d}", .{i}) catch unreachable;
        c.put(k, k, 0, 0, 0);
    }
    var col: ScanCollector = .{};
    defer col.deinit();
    var cur: Cache.ScanCursor = .{};
    var pages: usize = 0;
    while (!c.scan(&cur, 0, 0, 37, ScanCollector.hook, &col)) pages += 1;
    try testing.expect(pages >= 1000 / 37 - 1);
    try testing.expectEqual(@as(usize, 1000), col.keys.items.len);
    for (0..1000) |i| {
        const k = std.fmt.bufPrint(&buf, "k{d}", .{i}) catch unreachable;
        try testing.expectEqual(@as(usize, 1), col.count(k));
    }
    // A scan is not an access.
    const before = c.stats;
    var cur2: Cache.ScanCursor = .{};
    var col2: ScanCollector = .{};
    defer col2.deinit();
    while (!c.scan(&cur2, 0, 0, 100, ScanCollector.hook, &col2)) {}
    try testing.expectEqual(before.hits, c.stats.hits);
    try testing.expectEqual(before.misses, c.stats.misses);
}

test "scan: skips expired and generation-stale entries, and a reservation; removals between pages are not shown" {
    var c = testCache(1 << 20, 64);
    defer c.deinit();
    c.put("live", "live", 0, 0, 0);
    c.put("ttl", "ttl", 0, 10, 0);
    c.put("gen1", "gen1", 0, 0, 1);
    c.put("gen2", "gen2", 0, 0, 2);
    const fill = c.reserve("pending", 3, 0, 0, 0).?;
    var col: ScanCollector = .{};
    defer col.deinit();
    var cur: Cache.ScanCursor = .{};
    while (!c.scan(&cur, 100, 2, 100, ScanCollector.hook, &col)) {}
    try testing.expectEqual(@as(usize, 1), col.count("live"));
    try testing.expectEqual(@as(usize, 1), col.count("gen2"));
    try testing.expectEqual(@as(usize, 0), col.count("ttl"));
    try testing.expectEqual(@as(usize, 0), col.count("gen1"));
    try testing.expectEqual(@as(usize, 0), col.count("pending"));
    c.discard(fill);

    // Removal between two pages: the entry is not shown if not yet reached.
    var c2 = testCache(1 << 20, 64);
    defer c2.deinit();
    for ([_][]const u8{ "a", "b", "c", "d", "e", "f" }) |k| c2.put(k, k, 0, 0, 0);
    var col2: ScanCollector = .{};
    defer col2.deinit();
    var cur2: Cache.ScanCursor = .{};
    try testing.expect(!c2.scan(&cur2, 0, 0, 2, ScanCollector.hook, &col2));
    for ([_][]const u8{ "a", "b", "c", "d", "e", "f" }) |k| {
        if (col2.count(k) == 0) _ = c2.remove(k); // drop one not yet shown
    }
    while (!c2.scan(&cur2, 0, 0, 2, ScanCollector.hook, &col2)) {}
    try testing.expect(col2.keys.items.len >= 2 and col2.keys.items.len <= 6);
}

test "scan: a grow between pages restarts the walk and misses nothing present throughout" {
    var c = testCache(1 << 24, 100_000);
    defer c.deinit();
    var buf: [16]u8 = undefined;
    for (0..40) |i| {
        const k = std.fmt.bufPrint(&buf, "s{d}", .{i}) catch unreachable;
        c.put(k, k, 0, 0, 0);
    }
    var col: ScanCollector = .{};
    defer col.deinit();
    var cur: Cache.ScanCursor = .{};
    try testing.expect(!c.scan(&cur, 0, 0, 7, ScanCollector.hook, &col));
    const epoch = c.map_epoch;
    for (0..5000) |i| { // force the index to grow
        const k = std.fmt.bufPrint(&buf, "g{d}", .{i}) catch unreachable;
        c.put(k, k, 0, 0, 0);
    }
    try testing.expect(c.map_epoch != epoch);
    while (!c.scan(&cur, 0, 0, 1000, ScanCollector.hook, &col)) {}
    for (0..40) |i| {
        const k = std.fmt.bufPrint(&buf, "s{d}", .{i}) catch unreachable;
        try testing.expect(col.count(k) >= 1);
    }
}

test "scan: an empty cache is done at once" {
    var c = testCache(1 << 20, 8);
    defer c.deinit();
    var col: ScanCollector = .{};
    defer col.deinit();
    var cur: Cache.ScanCursor = .{};
    try testing.expect(c.scan(&cur, 0, 0, 10, ScanCollector.hook, &col));
    try testing.expectEqual(@as(usize, 0), col.keys.items.len);
    c.put("x", "x", 0, 0, 0);
    try testing.expect(c.scan(&cur, 0, 0, 10, ScanCollector.hook, &col)); // the cursor was done: a new call continues at the end
}

/// Scan `c` in pages of 2 until the cursor has passed 70 % of the table (the walk is not done).
fn scanPastSeventyPercent(c: *Cache, cur: *Cache.ScanCursor, col: *ScanCollector) !void {
    var guard: usize = 0;
    while (@as(usize, cur.slot) * 10 < @as(usize, c.map.capacity()) * 7) : (guard += 1) {
        try testing.expect(!c.scan(cur, 0, 0, 2, ScanCollector.hook, col));
        try testing.expect(guard < 10_000);
    }
}

test "mutation 2026-11-25: scan: cursor fields are honoured exactly (not started, past the table), pages are exactly max, a finished walk stays finished" {
    var c = testCache(1 << 20, 64);
    defer c.deinit();
    var buf: [16]u8 = undefined;
    for (0..20) |i| {
        const k = std.fmt.bufPrint(&buf, "p{d}", .{i}) catch unreachable;
        c.put(k, k, 0, 0, 0);
    }
    // A cursor that says it has not started begins at slot 0 whatever its slot and epoch say.
    {
        var col: ScanCollector = .{};
        defer col.deinit();
        var cur: Cache.ScanCursor = .{ .slot = 40, .epoch = c.map_epoch, .started = false };
        while (!c.scan(&cur, 0, 0, 100, ScanCollector.hook, &col)) {}
        try testing.expectEqual(@as(usize, 20), col.keys.items.len);
    }
    // A cursor past the end of the table is a finished walk, not an out-of-bounds iterator.
    {
        var col: ScanCollector = .{};
        defer col.deinit();
        var cur: Cache.ScanCursor = .{ .slot = 1 << 30, .epoch = c.map_epoch, .started = true };
        try testing.expect(c.scan(&cur, 0, 0, 100, ScanCollector.hook, &col));
        try testing.expectEqual(@as(usize, 0), col.keys.items.len);
    }
    // Every page that is not the last delivers exactly `max` entries; a finished cursor delivers nothing more.
    {
        var col: ScanCollector = .{};
        defer col.deinit();
        var cur: Cache.ScanCursor = .{};
        var guard: usize = 0;
        while (true) : (guard += 1) {
            const before = col.keys.items.len;
            const done = c.scan(&cur, 0, 0, 3, ScanCollector.hook, &col);
            const got = col.keys.items.len - before;
            if (done) {
                try testing.expect(got <= 3);
                break;
            }
            try testing.expectEqual(@as(usize, 3), got);
            try testing.expect(guard < 100);
        }
        try testing.expectEqual(@as(usize, 20), col.keys.items.len);
        try testing.expect(c.scan(&cur, 0, 0, 3, ScanCollector.hook, &col));
        try testing.expect(c.scan(&cur, 0, 0, 3, ScanCollector.hook, &col));
        try testing.expectEqual(@as(usize, 20), col.keys.items.len);
    }
}

test "mutation 2026-11-25: scan: the callback runs as a hook (a get inside it does not drop an expired entry), and the flag is restored" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("ttl", "v", 0, 10, 0); // expired at t=100
    c.put("a", "a", 0, 0, 0);
    c.put("b", "b", 0, 0, 0);
    const Probe = struct {
        cache: *Cache,
        calls: usize = 0,
        fn cb(ctx: ?*anyopaque, key: []const u8, value: []const u8) void {
            _ = key;
            _ = value;
            const p: *@This() = @ptrCast(@alignCast(ctx.?));
            p.calls += 1;
            _ = p.cache.get("ttl", 100, 0); // a miss that would drop the entry outside a hook
        }
    };
    var p: Probe = .{ .cache = &c };
    var cur: Cache.ScanCursor = .{};
    while (!c.scan(&cur, 100, 0, 10, Probe.cb, &p)) {}
    try testing.expectEqual(@as(usize, 2), p.calls);
    try testing.expectEqual(@as(usize, 3), c.stats.entries); // nothing was dropped mid-walk
    try testing.expect(!c.in_hook);
    c.put("later", "v", 0, 0, 0); // a stuck flag would panic here
}

test "mutation 2026-11-25: scan: a grow late in the walk restarts it, and misses no entry that was there throughout" {
    var c = testCache(1 << 24, 100_000);
    defer c.deinit();
    var buf: [16]u8 = undefined;
    for (0..40) |i| {
        const k = std.fmt.bufPrint(&buf, "s{d}", .{i}) catch unreachable;
        c.put(k, k, 0, 0, 0);
    }
    var col: ScanCollector = .{};
    defer col.deinit();
    var cur: Cache.ScanCursor = .{};
    // The cursor stands near the end of the old table when the index doubles, so a walk that
    // ignored the epoch would skip the first 35 % of the new table.
    const cap0 = c.map.capacity();
    try scanPastSeventyPercent(&c, &cur, &col);
    const epoch = c.map_epoch;
    var i: usize = 0;
    while (c.map.capacity() == cap0) : (i += 1) {
        const k = std.fmt.bufPrint(&buf, "g{d}", .{i}) catch unreachable;
        c.put(k, k, 0, 0, 0);
        try testing.expect(i < 5000);
    }
    try testing.expect(c.map_epoch != epoch);
    while (!c.scan(&cur, 0, 0, 1000, ScanCollector.hook, &col)) {}
    for (0..40) |j| {
        const k = std.fmt.bufPrint(&buf, "s{d}", .{j}) catch unreachable;
        try testing.expect(col.count(k) >= 1);
    }
}

test "mutation 2026-11-25: scan: an in-place rehash (tombstones shed) late in the walk restarts it, and misses no entry that was there throughout" {
    var c = testCache(1 << 24, 100_000);
    defer c.deinit();
    var buf: [16]u8 = undefined;
    for (0..40) |i| {
        const k = std.fmt.bufPrint(&buf, "s{d}", .{i}) catch unreachable;
        c.put(k, k, 0, 0, 0);
    }
    for (0..300) |i| {
        const k = std.fmt.bufPrint(&buf, "f{d}", .{i}) catch unreachable;
        c.put(k, k, 0, 0, 0);
    }
    var col: ScanCollector = .{};
    defer col.deinit();
    var cur: Cache.ScanCursor = .{};
    try scanPastSeventyPercent(&c, &cur, &col);
    const epoch = c.map_epoch;
    const cap = c.map.capacity();
    const rehashes = c.stats.rehashes;
    // Enough removals that the next insert sheds the tombstones in place: the slots move, the capacity does not.
    for (0..300) |i| {
        const k = std.fmt.bufPrint(&buf, "f{d}", .{i}) catch unreachable;
        try testing.expect(c.remove(k));
    }
    c.put("z", "z", 0, 0, 0);
    try testing.expectEqual(rehashes + 1, c.stats.rehashes);
    try testing.expectEqual(cap, c.map.capacity());
    try testing.expect(c.map_epoch != epoch);
    while (!c.scan(&cur, 0, 0, 1000, ScanCollector.hook, &col)) {}
    for (0..40) |j| {
        const k = std.fmt.bufPrint(&buf, "s{d}", .{j}) catch unreachable;
        try testing.expect(col.count(k) >= 1);
    }
}

test "mutation 2026-11-25: reserve: the map growing under it counts as a relocation (map_epoch)" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    const e0 = c.map_epoch;
    const fill = c.reserve("a", 1, 0, 0, 0).?;
    try testing.expect(c.map_epoch != e0);
    c.discard(fill);
}

fn slotOf(c: *const Cache, key: []const u8) ?usize {
    var it = c.map.iterator();
    while (it.next()) |e| {
        if (std.mem.eql(u8, e.key_ptr.*.key(), key)) return it.index - 1;
    }
    return null;
}

test "mutation 2026-11-25: scan: a shed of tombstones moves a key to a slot behind the cursor, and the restarted walk still shows it" {
    var c = testCache(1 << 24, 100_000);
    defer c.deinit();
    var buf: [24]u8 = undefined;
    for (0..40) |i| {
        const k = std.fmt.bufPrint(&buf, "f{d}", .{i}) catch unreachable;
        c.put(k, k, 0, 0, 0);
    }
    const cap = c.map.capacity();
    // Three keys with the same home slot H, in a stretch of the index nothing else uses: they
    // sit in H, H+1, H+2, in insertion order.
    const used = try testing.allocator.alloc(bool, cap);
    defer testing.allocator.free(used);
    @memset(used, false);
    {
        var it = c.map.iterator();
        while (it.next()) |_| used[it.index - 1] = true;
    }
    const home: usize = for (1..cap - 6) |h| {
        if (!std.mem.containsAtLeast(bool, used[h - 1 .. h + 5], 1, &.{true})) break h;
    } else return error.SkipZigTest;
    var names: [3][24]u8 = undefined;
    var lens: [3]usize = undefined;
    var found: usize = 0;
    var n: usize = 0;
    while (found < 3) : (n += 1) {
        try testing.expect(n < 200_000);
        const k = std.fmt.bufPrint(&buf, "x{d}", .{n}) catch unreachable;
        if (c.keyFor(k).hash & (cap - 1) != home) continue;
        @memcpy(names[found][0..k.len], k);
        lens[found] = k.len;
        found += 1;
    }
    for (0..3) |i| c.put(names[i][0..lens[i]], names[i][0..lens[i]], 0, 0, 0);
    try testing.expectEqual(cap, c.map.capacity());
    for (0..3) |i| try testing.expectEqual(home + i, slotOf(&c, names[i][0..lens[i]]).?);

    // The walk has just shown the first of them: the cursor stands at H + 1.
    var col: ScanCollector = .{};
    defer col.deinit();
    var cur: Cache.ScanCursor = .{};
    var guard: usize = 0;
    while (cur.slot <= home) : (guard += 1) {
        try testing.expect(!c.scan(&cur, 0, 0, 1, ScanCollector.hook, &col));
        try testing.expect(guard < 1000);
    }
    try testing.expectEqual(home + 1, @as(usize, cur.slot));
    try testing.expectEqual(@as(usize, 1), col.count(names[0][0..lens[0]]));

    // Remove it and enough fillers for the next insert to shed the tombstones in place:
    // the second key moves back to H, behind the cursor.
    const rehashes = c.stats.rehashes;
    try testing.expect(c.remove(names[0][0..lens[0]]));
    for (0..35) |i| {
        const k = std.fmt.bufPrint(&buf, "f{d}", .{i}) catch unreachable;
        _ = c.remove(k);
    }
    c.put("z", "z", 0, 0, 0);
    try testing.expectEqual(rehashes + 1, c.stats.rehashes);
    try testing.expectEqual(cap, c.map.capacity());
    try testing.expectEqual(home, slotOf(&c, names[1][0..lens[1]]).?);
    while (!c.scan(&cur, 0, 0, 1000, ScanCollector.hook, &col)) {}
    try testing.expect(col.count(names[1][0..lens[1]]) >= 1);
    try testing.expect(col.count(names[2][0..lens[2]]) >= 1);
}

test "drainDirty visits exactly the dirty entries, skipping clean ones" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("a", "1", 0, 0, 0);
    c.put("b", "2", 0, 0, 0);
    c.put("c", "3", 0, 0, 0);
    try testing.expect(c.markClean("b")); // only a and c stay dirty

    const Collector = struct {
        seen: [8][]const u8 = undefined,
        len: usize = 0,
        fn hook(ctx: ?*anyopaque, key: []const u8, value: []const u8) void {
            _ = value;
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.seen[self.len] = key;
            self.len += 1;
        }
    };
    var collector: Collector = .{};
    c.drainDirty(Collector.hook, &collector);
    try testing.expectEqual(@as(usize, 2), collector.len);
    var saw_a = false;
    var saw_c = false;
    for (collector.seen[0..collector.len]) |k| {
        try testing.expect(!std.mem.eql(u8, k, "b")); // the clean entry must not appear
        if (std.mem.eql(u8, k, "a")) saw_a = true;
        if (std.mem.eql(u8, k, "c")) saw_c = true;
    }
    try testing.expect(saw_a and saw_c);
}

test "an evicted dirty entry is reported dirty to on_evict — the write-behind safety net" {
    var sink: EvictSink = .{};
    var c = Cache.init(testing.allocator, .{
        .hash_key = test_key,
        .max_bytes = 1 << 20,
        .max_entries = 2,
        .on_evict = EvictSink.hook,
        .on_evict_ctx = &sink,
    });
    defer c.deinit();
    c.put("a", "1", 0, 0, 0);
    c.put("b", "2", 0, 0, 0); // never markClean'd — still dirty
    _ = c.get("a", 10, 0); // touch a → b becomes LRU
    c.put("cc", "3", 20, 0, 0); // over cap → evicts b
    try testing.expectEqual(@as(usize, 1), sink.len);
    try testing.expectEqualStrings("b", sink.recs[0].key());
    try testing.expect(sink.recs[0].dirty); // coordinator must still persist it
}

test "a clean (already-persisted) entry is reported non-dirty to on_evict on the same eviction path" {
    var sink: EvictSink = .{};
    var c = Cache.init(testing.allocator, .{
        .hash_key = test_key,
        .max_bytes = 1 << 20,
        .max_entries = 2,
        .on_evict = EvictSink.hook,
        .on_evict_ctx = &sink,
    });
    defer c.deinit();
    c.put("a", "1", 0, 0, 0);
    c.put("b", "2", 0, 0, 0);
    try testing.expect(c.markClean("b")); // already persisted before eviction
    _ = c.get("a", 10, 0); // touch a → b stays LRU
    c.put("cc", "3", 20, 0, 0); // over cap → evicts b
    try testing.expectEqual(@as(usize, 1), sink.len);
    try testing.expect(!sink.recs[0].dirty);
}

test "with on_evict unset, eviction/replace/clear behave exactly as before (no crash, no-op hook)" {
    var c = testCache(1 << 20, 2);
    defer c.deinit();
    c.put("a", "1", 0, 0, 0);
    c.put("b", "2", 0, 0, 0);
    c.put("cc", "3", 20, 0, 0); // triggers an eviction path with on_evict == null
    c.put("cc", "33", 21, 0, 0); // triggers the replace path with on_evict == null
    try testing.expect(c.isDirty("cc"));
    try testing.expect(c.markClean("cc"));
    c.clear(); // triggers the clear path with on_evict == null
    try testing.expectEqual(@as(usize, 0), c.stats.entries);
}

// ── W-TinyLFU: frequency sketch ─────────────────────────────────────────────

/// A key's sketch input as a standalone `Cache` hashes it (`Cache.keyFor`).
fn sketchHash(bytes: []const u8) u64 {
    return test_key.hash(bytes);
}

test "one hash: a shard's keys still spread over its map slots and its doorkeeper" {
    // `Sharded` picks the shard from bits 32+ of the key hash and passes the
    // same hash to the shard's map (low bits = slot, top 7 = fingerprint) and
    // sketch (re-mixed). Picking the shard from the low bits, or feeding the
    // sketch the hash without the re-mix, would leave every key of shard 0
    // with the same low 4 bits of map slot / doorkeeper index.
    var sc = try Sharded.init(testing.allocator, .{ .max_bytes = 1 << 20, .max_entries = 4096, .shards = 16, .hash_key = test_key });
    defer sc.deinit();
    var slot_seen: [16]bool = @splat(false);
    var dk_seen: [16]bool = @splat(false);
    var fp_seen: [16]bool = @splat(false);
    var block_seen: [16]bool = @splat(false);
    var kbuf: [16]u8 = undefined;
    var in_shard: usize = 0;
    var i: usize = 0;
    while (i < 4096) : (i += 1) {
        const k = std.mem.print(&kbuf, "key{d}", .{i}) catch unreachable;
        if (sc.shardIndex(k) != 0) continue;
        in_shard += 1;
        const h = sc.shards[0].cache.keyFor(k).hash;
        slot_seen[@intCast(h & 15)] = true;
        fp_seen[@intCast(h >> 60)] = true;
        const hp = FrequencySketch.hashPair(h);
        dk_seen[@intCast(hp[0] & 15)] = true;
        block_seen[@intCast((hp[0] >> 32) & 15)] = true; // the sketch block reads bits 32+, as the shard does

    }
    try testing.expect(in_shard > 128);
    for (slot_seen, dk_seen, fp_seen, block_seen) |s, d, f, b| try testing.expect(s and d and f and b);
}

test "sketch: estimate tracks repeated records exactly for a lone key" {
    var s = try FrequencySketch.init(testing.allocator, 64);
    defer s.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 0), s.estimate(sketchHash("x"))); // never seen
    var i: usize = 0;
    while (i < 5) : (i += 1) s.record(sketchHash("x"));
    // doorkeeper absorbs the 1st record, CMS holds the other 4 → exactly 5
    try testing.expectEqual(@as(u64, 5), s.estimate(sketchHash("x")));
    try testing.expectEqual(@as(u64, 0), s.estimate(sketchHash("y"))); // untouched key stays 0
}

test "sketch: CMS never underestimates under collision load" {
    var s = try FrequencySketch.init(testing.allocator, 64);
    defer s.deinit(testing.allocator);
    var i: usize = 0;
    while (i < 7) : (i += 1) s.record(sketchHash("hot"));
    // hammer many other keys — collisions may only inflate, never deflate
    var kbuf: [16]u8 = undefined;
    var k: usize = 0;
    while (k < 40) : (k += 1) {
        const key = std.mem.print(&kbuf, "other{d}", .{k}) catch unreachable;
        s.record(sketchHash(key));
    }
    try testing.expect(s.estimate(sketchHash("hot")) >= 7);
}

test "sketch: counters saturate at 15 (+1 doorkeeper)" {
    var s = try FrequencySketch.init(testing.allocator, 64);
    defer s.deinit(testing.allocator);
    var i: usize = 0;
    while (i < 100) : (i += 1) s.record(sketchHash("x"));
    try testing.expectEqual(@as(u64, 16), s.estimate(sketchHash("x")));
}

test "sketch: aging halves counters and clears the doorkeeper" {
    var s = try FrequencySketch.init(testing.allocator, 64);
    defer s.deinit(testing.allocator);
    var i: usize = 0;
    while (i < 9) : (i += 1) s.record(sketchHash("x")); // doorkeeper 1 + CMS 8 → estimate 9
    try testing.expectEqual(@as(u64, 9), s.estimate(sketchHash("x")));
    s.samples = s.sample_limit; // force the next record to trigger a reset
    s.record(sketchHash("y"));
    // CMS 8 halved → 4; doorkeeper cleared (its +1 is gone)
    try testing.expectEqual(@as(u64, 4), s.estimate(sketchHash("x")));
    try testing.expectEqual(@as(u64, 0), s.estimate(sketchHash("y"))); // swept with the reset
    try testing.expect(s.samples < s.sample_limit); // sample window restarted
}

// ── W-TinyLFU: admission behavior ───────────────────────────────────────────

test "admission gate: frequent candidate evicts cold victim, cold candidate is rejected" {
    var c = testCache(1 << 20, 3); // window 1, main 2
    defer c.deinit();
    c.put("a", "1", 0, 0, 0);
    c.put("b", "2", 0, 0, 0); // a → probation
    c.put("c", "3", 0, 0, 0); // b → probation; window = {c}
    // Build admission credit for "d" before it is ever stored (misses count).
    var i: usize = 0;
    while (i < 5) : (i += 1) _ = c.get("d", 1, 0);
    c.put("d", "4", 2, 0, 0); // over cap: candidate c (freq 1) vs victim a (freq 1) → c rejected
    try testing.expectEqual(@as(u64, 1), c.stats.rejections);
    try testing.expect(c.get("c", 3, 0) == null); // the cold window entry lost
    try testing.expect(c.get("d", 3, 0) != null); // the frequent newcomer stayed
    // Now insert another cold key: candidate d (freq high) vs victim a (freq 1)
    // → d is admitted into the main region, a is evicted.
    c.put("e", "5", 4, 0, 0);
    try testing.expectEqual(@as(u64, 1), c.stats.admissions);
    try testing.expect(c.get("a", 5, 0) == null); // victim lost the frequency contest
    try testing.expect(c.get("d", 5, 0) != null);
    try testing.expect(c.get("e", 5, 0) != null); // newest window entry untouched
}

test "scan resistance: a burst of one-hit keys does not evict the hot set" {
    var c = testCache(1 << 20, 50); // window 1, main 49, protected 39
    defer c.deinit();
    var kbuf: [24]u8 = undefined;
    // Establish a hot set of 20 keys with 10 hits each.
    var i: usize = 0;
    while (i < 20) : (i += 1) {
        const key = std.mem.print(&kbuf, "hot{d}", .{i}) catch unreachable;
        c.put(key, "hotval", 0, 0, 0);
    }
    var round: usize = 0;
    while (round < 10) : (round += 1) {
        i = 0;
        while (i < 20) : (i += 1) {
            const key = std.mem.print(&kbuf, "hot{d}", .{i}) catch unreachable;
            try testing.expect(c.get(key, 1, 0) != null);
        }
    }
    // Scan burst: 150 distinct keys, each seen exactly once (get-miss + put).
    i = 0;
    while (i < 150) : (i += 1) {
        const key = std.mem.print(&kbuf, "scan{d}", .{i}) catch unreachable;
        try testing.expect(c.get(key, 2, 0) == null);
        c.put(key, "scanval", 2, 0, 0);
    }
    // Every hot key must have survived the scan.
    i = 0;
    while (i < 20) : (i += 1) {
        const key = std.mem.print(&kbuf, "hot{d}", .{i}) catch unreachable;
        try testing.expect(c.get(key, 3, 0) != null);
    }
    try testing.expect(c.stats.rejections > 0); // the gate actually did the work
}

test "victim selection is O(1): eviction bookkeeping does not scan the map" {
    // The defect: `maintain` ran on every insert and `evictStep` did up to
    // three full-map linear scans (`findExpiredKey`, `regionLruKey` twice), so
    // one page fill cost O(max_entries). Measured on `pagecache`, 20 000 fills:
    // 7.3 us/fill at 64 pages rising to 94.3 us/fill at 4096 — at a 16 MiB pool
    // the bookkeeping for one miss cost more CPU than the NVMe read it avoided.
    //
    // Judged by a counter rather than a clock: `maintenance_visits` counts the
    // entries those two functions examine. Flat per insert = O(1) selection;
    // growing with capacity = the scan is back.
    const val = @as([64]u8, @splat(0xcd));
    const rounds: usize = 8; // 8x capacity of distinct keys → steady-state eviction

    var per_put: [2]f64 = undefined;
    for ([_]usize{ 64, 4096 }, 0..) |cap, slot| {
        var c = testCache(cap * val.len, cap);
        defer c.deinit();
        const puts = cap * rounds;
        var i: usize = 0;
        while (i < puts) : (i += 1) {
            var key: [8]u8 = undefined;
            std.mem.writeInt(u64, &key, i, .little);
            c.put(&key, &val, 0, 0, 0);
        }
        // The workload really did evict, i.e. the eviction path was exercised.
        try testing.expect(c.stats.evictions >= puts - cap);
        per_put[slot] = @as(f64, @floatFromInt(c.maintenance_visits)) /
            @as(f64, @floatFromInt(puts));
    }

    // 64x the capacity must not cost meaningfully more per insert. A full-map
    // scan would make this ratio ~64; the slack is for the region queues being
    // occasionally empty, which skips a visit entirely.
    try testing.expect(per_put[1] <= per_put[0] * 2.0);
    // ...and the bookkeeping actually happens (a zero counter would satisfy
    // the ratio above for the wrong reason).
    try testing.expect(per_put[0] >= 1.0);
}

test "expired-first eviction still finds the expired entry among many live ones" {
    // The expiry heap replaced a full-map scan, so pin the behaviour it has to
    // reproduce: one TTL entry buried among entries that never expire is still
    // the one taken, and it is taken by the expired-first branch (rejections
    // and admissions stay at zero) rather than by the frequency contest.
    var c = testCache(1 << 20, 8);
    defer c.deinit();
    var i: usize = 0;
    while (i < 7) : (i += 1) {
        var key: [8]u8 = undefined;
        std.mem.writeInt(u64, &key, i, .little);
        c.put(&key, "live", 0, 0, 0); // no TTL
    }
    c.put("doomed", "x", 10, 5, 0); // expires at t = 15
    // Over the entry cap at t = 100: the expired one must go, not an LRU one.
    c.put("newcomer", "y", 100, 0, 0);

    try testing.expect(!(c.entryOf(c.keyFor("doomed")) != null));
    try testing.expect((c.entryOf(c.keyFor("newcomer")) != null));
    var zero_key: [8]u8 = undefined;
    std.mem.writeInt(u64, &zero_key, 0, .little);
    try testing.expect((c.entryOf(c.keyFor(&zero_key)) != null)); // the true LRU survived
    try testing.expectEqual(@as(u64, 0), c.stats.rejections);
    try testing.expectEqual(@as(u64, 0), c.stats.admissions);
    try testing.expectEqual(@as(u64, 1), c.stats.evictions);
}

test "hit-ratio benchmark: W-TinyLFU beats plain LRU on a skewed trace" {
    const universe: u64 = 5000; // key space far above capacity
    const capacity: usize = 100;
    const ops: usize = 60_000;

    var c = testCache(1 << 30, capacity);
    defer c.deinit();

    // Plain-LRU baseline simulated inline on the identical trace.
    var lru = std.AutoHashMapUnmanaged(u64, u64).empty; // key id → last-use tick
    defer lru.deinit(testing.allocator);
    var lru_hits: u64 = 0;
    var lru_tick: u64 = 0;

    // Deterministic LCG → Zipf-ish skew: id = floor(u^3 · universe) piles
    // accesses onto low ids (top 100 ids ≈ 27% of the trace) with a long
    // tail of one-hit wonders — the workload TinyLFU is built for.
    var seed: u64 = 0x243F6A8885A308D3;
    var kbuf: [24]u8 = undefined;
    var op: usize = 0;
    while (op < ops) : (op += 1) {
        seed = seed *% 6364136223846793005 +% 1442695040888963407;
        const u = @as(f64, @floatFromInt(seed >> 33)) / @as(f64, @floatFromInt(@as(u64, 1) << 31));
        const id: u64 = @intFromFloat(u * u * u * @as(f64, @floatFromInt(universe)));

        // W-TinyLFU cache under test
        const key = std.mem.print(&kbuf, "k{d}", .{id}) catch unreachable;
        if (c.get(key, 0, 0) == null) c.put(key, "v", 0, 0, 0);

        // LRU baseline
        lru_tick += 1;
        if (lru.getPtr(id)) |t| {
            lru_hits += 1;
            t.* = lru_tick;
        } else {
            if (lru.count() >= capacity) {
                var victim: u64 = 0;
                var oldest: u64 = std.math.maxInt(u64);
                var it = lru.iterator();
                while (it.next()) |kv| {
                    if (kv.value_ptr.* < oldest) {
                        oldest = kv.value_ptr.*;
                        victim = kv.key_ptr.*;
                    }
                }
                _ = lru.remove(victim);
            }
            lru.put(testing.allocator, id, lru_tick) catch unreachable;
        }
    }

    // The admission policy must strictly beat recency-only eviction here.
    try testing.expect(c.stats.hits > lru_hits);
    // And by a real margin, not noise: at least 10% more hits.
    try testing.expect(c.stats.hits * 10 >= lru_hits * 11);
}

// ── mutation run 2026-10-04: boundary and heap-order pins ───────────────────
//
// Each test kills mutants the earlier suite let survive (SPEC.md "Mutation
// run 2026-10-04"). The WHY of every expected value is stated per test.

test "TTL boundary: fresh at exactly ttl, expired one ns later; get, pin and the eviction pass agree" {
    // The module's predicate is `(now - inserted) > ttl` everywhere (the
    // expiry-heap comment in `findExpiredKey` says it is the same as the scan
    // it replaced), so now - inserted == ttl is still fresh.
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("k", "v", 0, 100, 0);
    try testing.expect(c.get("k", 100, 0) != null);
    try testing.expect(c.get("k", 101, 0) == null);

    c.put("p", "v", 0, 100, 0);
    const b = c.pin("p", 100, 0).?;
    c.release(b);
    try testing.expect(c.pin("p", 101, 0) == null);

    // The eviction pass must not call an entry expired that `get` still serves.
    // cap 2: B (no ttl) -> probation, A (ttl 100) stays in the window and gets hot.
    var d = testCache(1 << 20, 2);
    defer d.deinit();
    d.put("B", "b", 0, 0, 0);
    d.put("A", "a", 0, 100, 0);
    var i: usize = 0;
    while (i < 4) : (i += 1) _ = d.get("A", 50, 0);
    // Pressure at now == A's deadline: candidate A (freq 5) beats victim B
    // (freq 1), so B goes. If A were treated as expired it would go instead.
    d.put("C", "c", 100, 0, 0);
    try testing.expect(d.get("A", 100, 0) != null);
    try testing.expect(d.get("B", 100, 0) == null);
}

test "generation 0 is immune to generation bumps for pin as well as get" {
    // Documented on `put`: `gen == 0` = TTL-only, not invalidated by a bump.
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("k", "v", 0, 0, 0);
    const b = c.pin("k", 1, 7).?;
    c.release(b);
    try testing.expectEqualStrings("v", c.get("k", 1, 7).?);
}

test "a value of exactly max_bytes is stored (only a LARGER one is refused): insert, replace, reserve" {
    // Doc on `Options.max_bytes`: "An item larger than this is never stored".
    var c = testCache(8, 16);
    defer c.deinit();
    c.put("k", "12345678", 0, 0, 0);
    try testing.expectEqualStrings("12345678", c.get("k", 1, 0).?);
    c.put("k", "abcdefgh", 0, 0, 0); // replace path
    try testing.expectEqualStrings("abcdefgh", c.get("k", 1, 0).?);
    c.put("k", "123456789", 0, 0, 0); // one byte over: dropped, not served stale
    try testing.expect(c.get("k", 1, 0) == null);

    var d = testCache(8, 16);
    defer d.deinit();
    const f = d.reserve("r", 8, 0, 0, 0).?;
    d.discard(f);
    try testing.expect(d.reserve("r", 9, 0, 0, 0) == null);
}

test "region sizes: the window is ~1% and the protected segment 80% of the main region" {
    // `windowCap` doc: "~1% of capacity (min 1)"; `protectedCap` doc: "80% of
    // the main (non-window) region".
    var c = testCache(1 << 20, 300);
    defer c.deinit();
    var kbuf: [16]u8 = undefined;
    var i: usize = 0;
    while (i < 10) : (i += 1) c.put(std.mem.print(&kbuf, "k{d}", .{i}) catch unreachable, "v", 0, 0, 0);
    try testing.expectEqual(@as(usize, 3), c.window_count); // 300 / 100
    try testing.expectEqual(@as(usize, 7), c.probation_count);

    var d = testCache(1 << 20, 100);
    defer d.deinit();
    i = 0;
    while (i < 100) : (i += 1) d.put(std.mem.print(&kbuf, "k{d}", .{i}) catch unreachable, "v", 0, 0, 0);
    i = 0;
    while (i < 100) : (i += 1) _ = d.get(std.mem.print(&kbuf, "k{d}", .{i}) catch unreachable, 1, 0);
    // A hit moves nothing: the regions are as the inserts left them.
    try testing.expectEqual(@as(usize, 0), d.protected_count);
    try testing.expectEqual(@as(usize, 99), d.probation_count);
    d.settleHits();
    // window 1, main 99, protected cap 99 * 4 / 5 = 79; the rest demoted to probation.
    try testing.expectEqual(@as(usize, 1), d.window_count);
    try testing.expectEqual(@as(usize, 79), d.protected_count);
    try testing.expectEqual(@as(usize, 20), d.probation_count);
}

test "a hit is settled at the head of the main region: a hit probation head is promoted, the window stays first in, first out, and the entry's own hits count in the contest" {
    var c = testCache(1 << 20, 5); // window 1, main 4, protected cap 3
    defer c.deinit();
    for ([_][]const u8{ "a", "b", "c", "d", "e" }) |k| c.put(k, "v", 0, 0, 0);
    // window {e}, probation a b c d
    _ = c.get("a", 0, 0).?;
    try testing.expectEqual(Cache.Region.probation, c.entryOf(c.keyFor("a")).?.bits.region);

    // Over the cap. The probation head "a" was hit: it is promoted, not taken,
    // and "b" is the victim. Candidate "e" (seen once) does not beat it.
    c.put("f", "v", 0, 0, 0);
    try testing.expectEqual(Cache.Region.protected, c.entryOf(c.keyFor("a")).?.bits.region);
    try testing.expectEqual(false, c.entryOf(c.keyFor("a")).?.bits.referenced);
    try testing.expectEqual(@as(usize, 1), c.protected_count);
    try testing.expectEqual(@as(usize, 3), c.probation_count);
    try testing.expectEqual(@as(u64, 1), c.stats.rejections);
    try testing.expect(c.entryOf(c.keyFor("e")) == null);
    try testing.expect(c.entryOf(c.keyFor("b")) != null);

    // "f" is hit in the window. It is still the window's oldest entry and so
    // the next candidate, and the hit is what wins it the contest: sketch 1
    // plus one hit against "b"'s 1.
    _ = c.get("f", 0, 0).?;
    c.put("g", "v", 0, 0, 0);
    try testing.expectEqual(@as(u64, 1), c.stats.admissions);
    try testing.expect(c.entryOf(c.keyFor("b")) == null);
    try testing.expectEqual(Cache.Region.probation, c.entryOf(c.keyFor("f")).?.bits.region);
    try testing.expectEqual(Cache.Region.window, c.entryOf(c.keyFor("g")).?.bits.region);
    try expectRegionQueuesAgree(&c);
}

test "a hit protected head goes round instead of being demoted" {
    var c = testCache(1 << 20, 5); // window 1, main 4, protected cap 3
    defer c.deinit();
    for ([_][]const u8{ "a", "b", "c", "d", "e" }) |k| c.put(k, "v", 0, 0, 0);
    for ([_][]const u8{ "a", "b", "c", "d" }) |k| _ = c.get(k, 0, 0).?;
    c.settleHits();
    // All four promoted, the cap of 3 handed the oldest back: protected b c d.
    try testing.expectEqual(@as(usize, 3), c.protected_count);
    try testing.expectEqual(Cache.Region.probation, c.entryOf(c.keyFor("a")).?.bits.region);
    try testing.expectEqualStrings("b", c.lru[@backingInt(Cache.Region.protected)].head.?.key());

    _ = c.get("b", 0, 0).?; // the protected head is in use
    _ = c.get("a", 0, 0).?; // and "a" earns its way back: one demotion is due
    c.settleHits();
    try testing.expectEqual(@as(usize, 3), c.protected_count);
    try testing.expectEqual(Cache.Region.protected, c.entryOf(c.keyFor("b")).?.bits.region);
    try testing.expectEqual(Cache.Region.probation, c.entryOf(c.keyFor("c")).?.bits.region);
    // "b" went to the back of its queue and its mark is spent.
    try testing.expectEqualStrings("b", c.lru[@backingInt(Cache.Region.protected)].tail.?.key());
    try testing.expectEqualStrings("d", c.lru[@backingInt(Cache.Region.protected)].head.?.key());
    try testing.expectEqual(false, c.entryOf(c.keyFor("b")).?.bits.referenced);
    try expectRegionQueuesAgree(&c);
}

test "second chances are bounded: the ninth hit head in a row is taken as it is" {
    var c = testCache(1 << 20, 100); // window 1
    defer c.deinit();
    var kbuf: [8]u8 = undefined;
    for (0..11) |i| c.put(std.mem.print(&kbuf, "k{d}", .{i}) catch unreachable, "v", 0, 0, 0);
    for (0..10) |i| _ = c.get(std.mem.print(&kbuf, "k{d}", .{i}) catch unreachable, 0, 0).?;
    try testing.expectEqual(@as(usize, 10), c.probation_count);
    const visits = c.maintenance_visits;
    const head = c.regionLru(.probation).?;
    try testing.expectEqualStrings("k8", head.key());
    try testing.expectEqual(true, head.bits.referenced);
    try testing.expectEqual(Cache.Region.probation, head.bits.region);
    try testing.expectEqual(@as(usize, Cache.second_chances), c.protected_count);
    try testing.expectEqual(@as(usize, 2), c.probation_count);
    try testing.expectEqual(visits + Cache.second_chances + 1, c.maintenance_visits);
    try expectRegionQueuesAgree(&c);
}

test "an entry that leaves takes its hits to the sketch; a cleared one does not" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("b", "v", 0, 0, 0);
    c.put("x", "v", 0, 0, 0);
    const hb = c.keyFor("b").hash;
    const hx = c.keyFor("x").hash;
    try testing.expectEqual(@as(u64, 1), c.sketch.?.estimate(hb)); // the insert: the doorkeeper bit
    for (0..3) |_| _ = c.get("b", 0, 0).?;
    for (0..3) |_| _ = c.get("x", 0, 0).?;
    try testing.expectEqual(@as(u64, 1), c.sketch.?.estimate(hb)); // hits are on the node
    const samples = c.sketch.?.samples;
    try testing.expect(c.remove("b"));
    try testing.expectEqual(@as(u64, 4), c.sketch.?.estimate(hb));
    try testing.expectEqual(samples, c.sketch.?.samples); // counted as samples when they happened
    c.clear();
    try testing.expectEqual(@as(u64, 1), c.sketch.?.estimate(hx));
}

test "nodeFreq: an entry's hits halve once per aging period and are gone after four" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    var n = standIn(&c, "k");
    n.freq = 12;
    const want = [_]u8{ 12, 6, 3, 1, 0, 0 };
    for (want, 0..) |w, periods| {
        c.freq_epoch = @intCast(periods);
        try testing.expectEqual(w, c.nodeFreq(&n));
    }
    // The period counter wraps; the difference is what counts.
    n.freq_epoch = std.math.maxInt(u16);
    c.freq_epoch = 0;
    try testing.expectEqual(@as(u8, 6), c.nodeFreq(&n));
    // In the contest: the sketch's estimate plus what is left of the hits.
    c.noteAccess(n.hash);
    try testing.expectEqual(@as(u64, 1 + 6), c.frequency(&c.sketch.?, &n));
}

test "sketch add: the doorkeeper takes the first, the counters the rest, up to 15, and it is no sample" {
    var s = try FrequencySketch.init(testing.allocator, 16);
    defer s.deinit(testing.allocator);
    const h = sketchHash("credited");
    s.add(h, 0);
    try testing.expectEqual(@as(u64, 0), s.estimate(h));
    s.add(h, 1);
    try testing.expectEqual(@as(u64, 1), s.estimate(h));
    s.add(h, 3);
    try testing.expectEqual(@as(u64, 4), s.estimate(h));
    s.add(h, 15);
    try testing.expectEqual(@as(u64, 16), s.estimate(h)); // 3 + 15 stops at 15, plus the doorkeeper
    try testing.expectEqual(@as(u64, 0), s.samples);
    try testing.expectEqual(@as(u64, 0), s.estimate(sketchHash("another")));
}

/// A node for `key` that was never hit while resident: what `admit` reads of one.
fn standIn(c: *const Cache, key: []const u8) Cache.Node {
    return .{ .hash = c.keyFor(key).hash, .key_len = 0, .value_len = 0 };
}

test "admit: a frequency tie is broken by a ~1/128 coin, and only for candidates with estimate >= 6" {
    // `admit` doc: "A moderately warm candidate (estimate >= 6) occasionally
    // wins a tie via a deterministic ~1/128 coin"; cold candidates never do.
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.noteAccess(c.keyFor("init").hash); // creates the sketch
    const s = &c.sketch.?;
    var i: usize = 0;
    while (i < 6) : (i += 1) {
        s.record(sketchHash("warm-cand"));
        s.record(sketchHash("warm-vict"));
    }
    i = 0;
    while (i < 5) : (i += 1) {
        s.record(sketchHash("cool-cand"));
        s.record(sketchHash("cool-vict"));
    }
    try testing.expectEqual(@as(u64, 6), s.estimate(sketchHash("warm-cand")));
    try testing.expectEqual(@as(u64, 6), s.estimate(sketchHash("warm-vict")));
    try testing.expectEqual(@as(u64, 5), s.estimate(sketchHash("cool-cand")));
    try testing.expectEqual(@as(u64, 5), s.estimate(sketchHash("cool-vict")));

    var warm_wins: usize = 0;
    var cool_wins: usize = 0;
    i = 0;
    while (i < 64_000) : (i += 1) {
        if (c.admit(&standIn(&c, "warm-cand"), &standIn(&c, "warm-vict"))) warm_wins += 1;
        if (c.admit(&standIn(&c, "cool-cand"), &standIn(&c, "cool-vict"))) cool_wins += 1;
    }
    try testing.expectEqual(@as(usize, 0), cool_wins);
    // Expected 64000 / 128 = 500, sd ~22: a 1/64 or 1/256 coin lands far outside.
    try testing.expect(warm_wins > 300 and warm_wins < 700);
}

test "sketch reset halves every 4-bit counter independently and clears the doorkeeper" {
    var s = try FrequencySketch.init(testing.allocator, 16);
    defer s.deinit(testing.allocator);
    // nibbles (low to high): 3, 1 | 0, 15. floor(3/2)=1, floor(1/2)=0, 0, floor(15/2)=7.
    s.counters[0] = 0x13;
    s.counters[1] = 0xF0;
    s.doorkeeper[0] = 0xFF;
    s.samples = 10;
    s.reset();
    try testing.expectEqual(@as(u64, 0x01), s.counters[0]); // a carry from the next nibble would give 0x09
    try testing.expectEqual(@as(u64, 0x70), s.counters[1]);
    try testing.expectEqual(@as(u64, 0), s.doorkeeper[0]);
    try testing.expectEqual(@as(u64, 5), s.samples);
}

test "a huge TTL saturates the deadline instead of overflowing (insert, replace, release)" {
    // `+|` is deliberate: a practically-infinite TTL must not trap in a safe build.
    const huge = std.math.maxInt(i64);
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("k", "v", 1000, huge, 0);
    c.put("k", "w", 2000, huge, 0);
    try testing.expectEqualStrings("w", c.get("k", 3000, 0).?);
    const b = c.pin("k", 3000, 0).?;
    c.release(b);
    try testing.expectEqualStrings("w", c.get("k", 4000, 0).?);
}

test "replacing a TTL entry with ttl 0 removes it from the expiry heap (it never expires by time)" {
    // Doc on `put`: ttl_ns <= 0 = no time expiry. A stale heap node would make
    // the eviction pass drop the entry as "expired" under later pressure.
    var c = testCache(1 << 20, 2);
    defer c.deinit();
    c.put("k", "v", 0, 100, 0);
    c.put("k", "w", 10, 0, 0);
    c.put("X", "x", 10, 0, 0); // k -> probation, X in the window
    c.put("Y", "y", 1000, 0, 0); // pressure at now = 1000: window candidate X (freq 1) loses to k (freq 2)
    try testing.expectEqualStrings("w", c.get("k", 1000, 0).?);
    try testing.expect(c.get("X", 1000, 0) == null);
}

test "eviction terminates even when the chosen victim key is not in the map (progress guard)" {
    // `evictStep` doc: "true has to mean an entry was actually removed" -- a
    // node whose key the map does not hold must end the loop, not spin it.
    // Corrupt a window node's hash on purpose; without the guard `maintain`
    // loops forever (the harness kills a hang at 20 s).
    var c = testCache(1 << 20, 4);
    defer c.deinit();
    c.put("a", "1", 0, 0, 0);
    c.put("b", "2", 0, 0, 0); // a -> probation, b stays in the window
    c.options.max_entries = 1;
    const node = c.entryOf(c.keyFor("b")).?;
    const real_hash = node.hash;
    // The map finds a node by its stored hash before it compares bytes, so
    // a lookup under the wrong hash misses the node the queue still names.
    node.hash = ~real_hash;
    c.maintain(0);
    node.hash = real_hash;
    try testing.expectEqual(@as(usize, 2), c.map.count()); // nothing was removable
}

test "removeMatching removes a key equal to the prefix too" {
    // "every resident entry whose key starts with `prefix`": a key equal to the prefix does.
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("ab", "1", 0, 0, 0);
    c.put("abc", "2", 0, 0, 0);
    c.put("b", "3", 0, 0, 0);
    try testing.expectEqual(@as(usize, 2), c.removeMatching("ab"));
    try testing.expect(c.get("ab", 1, 0) == null);
    try testing.expect(c.get("abc", 1, 0) == null);
    try testing.expectEqualStrings("3", c.get("b", 1, 0).?);
}

fn expectQueuesOrdered(c: *Cache) !void {
    // Each region queue: links consistent both ways, ticks strictly rising
    // head to tail (the recency order the head is picked by).
    for (&c.lru) |*q| {
        var prev: ?*Cache.Node = null;
        var it_n = q.head;
        var walked: usize = 0;
        while (it_n) |n| : (it_n = n.next) {
            try testing.expect(n.bits.queued);
            try testing.expectEqual(prev, n.prev);
            if (prev) |p| try testing.expect(p.tick < n.tick);
            prev = n;
            walked += 1;
        }
        try testing.expectEqual(prev, q.tail);
        try testing.expectEqual(q.len, walked);
    }
    for (c.exp.items, 0..) |n, i| {
        try testing.expectEqual(@as(u32, @intCast(i)), n.exp_idx);
        if (i > 0) try testing.expect(c.exp.items[(i - 1) / 2].deadline <= n.deadline);
    }
}

test "random put/get/remove/replace sequences keep every region queue and the expiry heap ordered" {
    // A heap whose root is not the minimum silently evicts the wrong entry, so
    // the min-heap property (parent <= child on tick / deadline) and the
    // back-pointers are checked after EVERY operation. Fixed LCG, 48 keys in a
    // 100-entry cache: no eviction, so all three regions fill and entries move
    // between them.
    var c = testCache(1 << 20, 100);
    defer c.deinit();
    var state: u64 = 0x1234_5678_9ABC_DEF0;
    var now: i64 = 0;
    var kbuf: [16]u8 = undefined;
    var step: usize = 0;
    while (step < 4000) : (step += 1) {
        state = state *% 6364136223846793005 +% 1442695040888963407;
        const r = state >> 33;
        const key = std.mem.print(&kbuf, "k{d}", .{r % 48}) catch unreachable;
        now += @intCast(r % 7);
        switch ((r >> 8) % 5) {
            0, 1 => c.put(key, "v", now, if ((r >> 12) % 3 == 0) 0 else @as(i64, @intCast(20 + (r >> 14) % 400)), 0),
            2, 3 => _ = c.get(key, now, 0),
            else => _ = c.remove(key),
        }
        try expectQueuesOrdered(&c);
    }
}

// ── time-to-idle (2026-10-11) ───────────────────────────────────────────────
//
// Anchor: Caffeine `expireAfterAccess` / otter `ExpiryAccessing`
// (otter `expiry_calculator.go:108-126`): expire a fixed time after creation,
// replacement of the value, or the last read.

fn idleCache(idle_ns: i64, max_entries: usize) Cache {
    return Cache.init(testing.allocator, .{ .hash_key = test_key, .max_bytes = 1 << 20, .max_entries = max_entries, .idle_ttl_ns = idle_ns });
}

test "idle ttl: a hit refreshes the deadline, silence expires the entry, and it counts as expired" {
    var c = idleCache(100, 16);
    defer c.deinit();
    c.put("k", "v", 0, 0, 0);
    try testing.expect(c.get("k", 100, 0) != null); // exactly at the limit: still fresh (strict >)
    // 200 ns after the write but only 100 after the last read. RED if a hit
    // does not refresh the idle deadline.
    try testing.expect(c.get("k", 200, 0) != null);
    try testing.expectEqual(@as(u64, 0), c.stats.expired);
    try testing.expect(c.get("k", 301, 0) == null); // 101 ns of silence
    try testing.expectEqual(@as(u64, 1), c.stats.expired);
    try testing.expectEqual(@as(usize, 0), c.stats.entries);
    try testing.expectEqual(@as(u64, 1), c.stats.misses);
}

test "idle ttl: a put over the key refreshes the deadline too" {
    var c = idleCache(100, 16);
    defer c.deinit();
    c.put("p", "v", 1000, 0, 0);
    c.put("p", "w", 1090, 0, 0);
    // 180 after the first write, 90 after the rewrite.
    try testing.expectEqualStrings("w", c.get("p", 1180, 0).?);
}

test "idle ttl: the effective deadline is the earlier of the write TTL and the idle deadline" {
    var c = idleCache(100, 16);
    defer c.deinit();
    // Write TTL 300 binds although the entry is read every 90 ns.
    c.put("t", "v", 0, 300, 0);
    try testing.expect(c.get("t", 90, 0) != null);
    try testing.expect(c.get("t", 180, 0) != null);
    try testing.expect(c.get("t", 270, 0) != null);
    try testing.expect(c.get("t", 301, 0) == null); // 31 ns idle, but 301 > ttl 300
    // Idle binds although the write TTL is far away.
    c.put("i", "v", 1000, 100_000, 0);
    try testing.expect(c.get("i", 1101, 0) == null);
    try testing.expectEqual(@as(u64, 2), c.stats.expired);
}

test "idle ttl: eviction takes an idle-expired entry before the frequency contest" {
    var c = idleCache(100, 2);
    defer c.deinit();
    c.put("a", "1", 0, 0, 0);
    c.put("b", "2", 50, 0, 0); // a -> probation, b is the window candidate
    // At 120, "a" has been silent for 120 > 100 and "b" for 70. Without
    // idle-aware expiry the contest is b (candidate) against a (victim): a tie,
    // so b is rejected and a survives.
    c.put("c", "3", 120, 0, 0);
    try testing.expect(!(c.entryOf(c.keyFor("a")) != null));
    try testing.expect((c.entryOf(c.keyFor("b")) != null));
    try testing.expect((c.entryOf(c.keyFor("c")) != null));
    try testing.expectEqual(@as(u64, 0), c.stats.rejections);
    try testing.expectEqual(@as(u64, 0), c.stats.admissions);
    try testing.expectEqual(@as(u64, 1), c.stats.evictions);
}

test "idle ttl: a hit moves the entry's place in the expiry heap, so the NEXT one expires first" {
    var c = idleCache(100, 2);
    defer c.deinit();
    c.put("a", "1", 0, 0, 0);
    c.put("b", "2", 10, 0, 0);
    _ = c.get("a", 90, 0); // a: deadline 190 (was 100); b stays at 110
    try expectQueuesOrdered(&c);
    try expectExpiryAgrees(&c);
    // At 150 only b is idle-expired. RED if the hit left a's old deadline in
    // the heap: a would be the root and would be evicted instead.
    c.put("c", "3", 150, 0, 0);
    try testing.expect((c.entryOf(c.keyFor("a")) != null));
    try testing.expect(!(c.entryOf(c.keyFor("b")) != null));
}

test "idle ttl: pin counts as an access and release re-files the entry under the new deadline" {
    var c = idleCache(100, 16);
    defer c.deinit();
    c.put("k", "v", 0, 0, 0);
    const b = c.pin("k", 90, 0).?;
    try expectExpiryAgrees(&c); // borrowed: not in the heap
    c.release(b);
    try expectExpiryAgrees(&c); // back, at 90 + 100
    try testing.expectEqual(@as(i64, 190), c.entryOf(c.keyFor("k")).?.deadline);
    try testing.expect(c.get("k", 180, 0) != null); // 90 since the pin; 180 since the write
    // And a borrow held across the deadline does not make the entry immortal:
    const b2 = c.pin("k", 200, 0).?;
    c.release(b2);
    try testing.expect(c.get("k", 301, 0) == null);
}

test "idle ttl: off by default, and a non-positive value is off exactly like default_ttl_ns" {
    for ([_]i64{ 0, -5 }) |idle| {
        var c = idleCache(idle, 16);
        defer c.deinit();
        c.put("k", "v", 0, 0, 0);
        try testing.expect(c.get("k", 1 << 50, 0) != null);
        try testing.expectEqual(@as(u64, 0), c.stats.expired);
        try testing.expectEqual(Cache.Node.not_queued, c.entryOf(c.keyFor("k")).?.exp_idx);
    }
}

test "idle ttl: random put/get/remove sequences agree with a naive model of write TTL + idle TTL" {
    // The model is the definition, written out: an entry is fresh iff it is
    // within its write TTL and within `idle` of its last read or write. The
    // cache is big enough that nothing is ever evicted, so every difference
    // is an expiry difference. Time advances by 0..5 ns per step against an idle
    // limit of 37 and write TTLs of 20..79: a key is touched about every 15
    // steps (~37 ns), so both sides of both limits are crossed constantly.
    const idle: i64 = 37;
    const nkeys = 12;
    var c = idleCache(idle, 64);
    defer c.deinit();
    const M = struct { present: bool = false, inserted: i64 = 0, ttl: i64 = 0, last: i64 = 0, val: u8 = 0 };
    var model: [nkeys]M = @splat(.{});
    var state: u64 = 0xC0FFEE_1234_5678;
    var now: i64 = 0;
    var kbuf: [8]u8 = undefined;
    var hits: usize = 0;
    var idle_only: usize = 0;
    for (0..6000) |step| {
        state = state *% 6364136223846793005 +% 1442695040888963407;
        const r = state >> 33;
        now += @intCast(r % 6);
        const ki: usize = @intCast((r >> 5) % nkeys);
        const key = std.mem.print(&kbuf, "k{d}", .{ki}) catch unreachable;
        const m = &model[ki];
        switch ((r >> 12) % 5) {
            0, 1 => {
                const ttl: i64 = if ((r >> 16) & 1 == 0) 0 else @intCast(20 + (r >> 17) % 60);
                const val: u8 = @intCast(step % 251);
                c.put(key, &[_]u8{val}, now, ttl, 0);
                m.* = .{ .present = true, .inserted = now, .ttl = ttl, .last = now, .val = val };
            },
            2, 3 => {
                const got = c.get(key, now, 0);
                if (m.present) {
                    const ttl_dead = m.ttl > 0 and now - m.inserted > m.ttl;
                    const idle_dead = now - m.last > idle;
                    if (ttl_dead or idle_dead) {
                        if (!ttl_dead) idle_only += 1;
                        try testing.expect(got == null);
                        m.present = false;
                    } else {
                        try testing.expectEqual(m.val, got.?[0]);
                        m.last = now;
                        hits += 1;
                    }
                } else {
                    try testing.expect(got == null);
                }
            },
            else => {
                try testing.expectEqual(m.present, c.remove(key));
                m.present = false;
            },
        }
        try expectQueuesOrdered(&c);
        try expectExpiryAgrees(&c);
    }
    // The run has to have crossed the boundary it claims to: hits that were
    // saved by a refresh, and entries lost to idleness alone.
    try testing.expect(hits > 200);
    try testing.expect(idle_only > 50);
    try testing.expect(c.stats.expired > 50);
}

// ── getOrLoad on the single-owner Cache ─────────────────────────────────────

const CountingLoader = struct {
    calls: u32 = 0,
    fail: bool = false,

    fn load(ctx: ?*anyopaque, gpa: std.mem.Allocator, key: []const u8) LoadError![]u8 {
        const self: *CountingLoader = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        if (self.fail) return error.LoadFailed;
        const out = try gpa.alloc(u8, key.len + 1);
        out[0] = '=';
        @memcpy(out[1..], key);
        return out;
    }

    fn loader(self: *CountingLoader) Loader {
        return .{ .ctx = self, .load = load };
    }
};

test "Cache.getOrLoad: a miss loads and stores, a hit copies, an error stores nothing" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    var cl: CountingLoader = .{};

    const a = try c.getOrLoad(testing.allocator, "x", 0, 0, 0, 0, cl.loader());
    defer testing.allocator.free(a);
    try testing.expectEqualStrings("=x", a);
    try testing.expectEqual(@as(u32, 1), cl.calls);
    const b = try c.getOrLoad(testing.allocator, "x", 1, 0, 0, 0, cl.loader());
    defer testing.allocator.free(b);
    try testing.expectEqualStrings("=x", b);
    try testing.expectEqual(@as(u32, 1), cl.calls); // served from the cache
    try testing.expect(a.ptr != b.ptr); // the caller's own copy, not cache storage

    cl.fail = true;
    try testing.expectError(error.LoadFailed, c.getOrLoad(testing.allocator, "y", 2, 0, 0, 0, cl.loader()));
    try testing.expect(c.get("y", 3, 0) == null);
    try testing.expectEqual(@as(u32, 2), cl.calls);
}

test "Cache.getOrLoad: the stored entry carries the given ttl and generation" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    var cl: CountingLoader = .{};
    testing.allocator.free(try c.getOrLoad(testing.allocator, "x", 1000, 0, 100, 5, cl.loader()));
    try testing.expect(c.get("x", 1100, 5) != null); // 100 old: fresh
    try testing.expect(c.get("x", 1101, 5) == null); // ttl 100 passed
    testing.allocator.free(try c.getOrLoad(testing.allocator, "x", 2000, 0, 100, 5, cl.loader()));
    try testing.expect(c.get("x", 2001, 6) == null); // generation bumped
}

// ── adaptive window (hill climber) ──────────────────────────────────────────
//
// Anchor: otter v2.3.0 `policy.go` (constants 30-35, `determineAdjustment`
// 389-423, `increaseWindow` 449, `decreaseWindow` 495), see the comment on
// `Cache.climbIfDue` for what was kept and changed.

test "adaptive_window off (the default): the window stays ~1 % and the climber never runs" {
    var c = Cache.init(testing.allocator, .{ .hash_key = test_key, .max_bytes = 1 << 30, .max_entries = 200 });
    defer c.deinit();
    var kbuf: [16]u8 = undefined;
    for (0..20_000) |i| {
        const key = std.mem.print(&kbuf, "k{d}", .{(i * 7919) % 900}) catch unreachable;
        if (c.get(key, 0, 0) == null) c.put(key, "v", 0, 0, 0);
    }
    try testing.expectEqual(@as(u64, 0), c.climbs);
    try testing.expectEqual(@as(usize, 2), c.windowCap());
    try testing.expect(c.window_count <= 2);
}

fn expectAdaptiveInvariants(c: *Cache) !void {
    try expectQueuesOrdered(c);
    try expectRegionQueuesAgree(c);
    try testing.expectEqual(
        @as(usize, c.map.count()),
        c.window_count + c.probation_count + c.protected_count,
    );
    // The limit stays inside its bounds, and the regions inside the limits.
    try testing.expect(c.window_adapt >= 1);
    try testing.expect(c.window_adapt <= c.windowBound());
    try testing.expect(c.window_count <= c.windowCap());
    try testing.expect(c.protected_count <= c.protectedCap());
}

test "adaptive window: random get/put/remove keep every structural invariant while the window moves" {
    var c = Cache.init(testing.allocator, .{
        .hash_key = test_key,
        .max_bytes = 1 << 30,
        .max_entries = 100,
        .adaptive_window = true,
        .idle_ttl_ns = 400,
    });
    defer c.deinit();
    var state: u64 = 0x5EED_CAFE_0011_2233;
    var now: i64 = 0;
    var kbuf: [16]u8 = undefined;
    var lo: usize = c.window_adapt;
    var hi: usize = c.window_adapt;
    for (0..120_000) |_| {
        state = state *% 6364136223846793005 +% 1442695040888963407;
        const r = state >> 33;
        now += @intCast(r % 3);
        const key = std.mem.print(&kbuf, "k{d}", .{(r >> 4) % 300}) catch unreachable;
        switch ((r >> 20) % 10) {
            0, 1 => c.put(key, "v", now, if ((r >> 24) % 4 == 0) 150 else 0, 0),
            2 => _ = c.remove(key),
            else => if (c.get(key, now, 0) == null) c.put(key, "v", now, 0, 0),
        }
        lo = @min(lo, c.window_adapt);
        hi = @max(hi, c.window_adapt);
        try expectAdaptiveInvariants(&c);
        try expectExpiryAgrees(&c);
    }
    // Reach: the climber ran, and it actually moved the window.
    try testing.expect(c.climbs > 10);
    try testing.expect(hi > lo);
}

const TraceKind = enum { recency, zipf };

const TraceResult = struct { overall: f64, late: f64, window: usize };

/// Replay one deterministic synthetic trace through a 200-entry cache
/// (lookup, `put` on a miss) and report the hit rate over the whole run and
/// over its second half (where the climber has had time to settle).
fn replayTrace(kind: TraceKind, adaptive: bool) !TraceResult {
    const cap = 200;
    const ops: usize = 80_000;
    var c = Cache.init(testing.allocator, .{ .hash_key = test_key, .max_bytes = 1 << 30, .max_entries = cap, .adaptive_window = adaptive });
    defer c.deinit();

    const universe = 5000;
    var cdf: [universe]f64 = undefined;
    var total: f64 = 0;
    for (&cdf, 0..) |*slot, i| {
        total += 1.0 / @as(f64, @floatFromInt(i + 1)); // zipf, s = 1.0
        slot.* = total;
    }

    var state: u64 = 0xA5A5_1234_DEAD_BEEF;
    var next_new: u64 = 0;
    var hits: usize = 0;
    var late_hits: usize = 0;
    var kbuf: [24]u8 = undefined;
    for (0..ops) |i| {
        state = state *% 6364136223846793005 +% 1442695040888963407;
        const r = state >> 33;
        const id: u64 = switch (kind) {
            // Pure recency: half the accesses bring a never-seen key, half
            // re-reference one of the last 100 new keys (half the cache),
            // uniformly. Plain LRU would hit on every re-reference. A
            // frequency gate with a 2-entry window rejects nearly every new
            // key at the window's exit -- each has been seen once or twice,
            // the main region's victims at least as often -- so a fixed
            // window re-hits almost nothing.
            .recency => blk: {
                if (r & 1 == 0 or next_new < 100) {
                    next_new += 1;
                    break :blk next_new - 1;
                }
                break :blk next_new - 1 - (r >> 1) % 100;
            },
            // Frequency-skewed: zipf over 5000 keys.
            .zipf => blk: {
                const u = @as(f64, @floatFromInt(r & 0xFFFFFF)) / @as(f64, 0x1000000) * total;
                var lo: usize = 0;
                var hi: usize = universe - 1;
                while (lo < hi) {
                    const mid = (lo + hi) / 2;
                    if (cdf[mid] < u) lo = mid + 1 else hi = mid;
                }
                break :blk lo;
            },
        };
        const key = std.mem.print(&kbuf, "k{d}", .{id}) catch unreachable;
        if (c.get(key, 0, 0) != null) {
            hits += 1;
            if (i >= ops / 2) late_hits += 1;
        } else {
            c.put(key, "v", 0, 0, 0);
        }
    }
    return .{
        .overall = @as(f64, @floatFromInt(hits)) / @as(f64, ops),
        .late = @as(f64, @floatFromInt(late_hits)) / @as(f64, ops / 2),
        .window = c.window_adapt,
    };
}

test "adaptive window: on a recency-skewed trace it beats the fixed window by a wide margin" {
    const fixed = try replayTrace(.recency, false);
    const adaptive = try replayTrace(.recency, true);
    std.testing.expect(adaptive.late > fixed.late + 0.10) catch |err| {
        std.debug.print(
            "recency trace, second half: fixed {d:.4} (overall {d:.4}), adaptive {d:.4} (overall {d:.4}), adaptive window {d}\n",
            .{ fixed.late, fixed.overall, adaptive.late, adaptive.overall, adaptive.window },
        );
        return err;
    };
    // ...because the climber really did grow the window.
    try testing.expect(adaptive.window > 20);
}

test "adaptive window: on a frequency-skewed (zipf) trace it is no worse than the fixed window by 1 point" {
    const fixed = try replayTrace(.zipf, false);
    const adaptive = try replayTrace(.zipf, true);
    std.testing.expect(adaptive.overall + 0.01 >= fixed.overall) catch |err| {
        std.debug.print(
            "zipf trace: fixed {d:.4}, adaptive {d:.4} (overall), adaptive window {d}\n",
            .{ fixed.overall, adaptive.overall, adaptive.window },
        );
        return err;
    };
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "aging: a period that inserts alone complete ages the entries' counts too" {
    var c = testCache(1 << 20, 16); // sample_limit 160
    defer c.deinit();
    var kbuf: [8]u8 = undefined;
    for (0..159) |i| c.put(std.mem.print(&kbuf, "k{d}", .{i}) catch unreachable, "v", 0, 0, 0);
    try testing.expectEqual(@as(u16, 0), c.freq_epoch);
    c.put("last", "v", 0, 0, 0); // the sketch halves inside this insert's record
    try testing.expectEqual(@as(u16, 1), c.freq_epoch);
}

test "hits go to the sketch only from an entry that is evicted or removed, as aged as they are" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("r", "v", 0, 0, 0);
    const h = c.keyFor("r").hash;
    for (0..3) |_| _ = c.get("r", 0, 0).?;
    // A reservation over the key replaces the entry: only its own insert is
    // recorded, the old entry's hits are not handed over.
    const f = c.reserve("r", 1, 0, 0, 0).?;
    try testing.expectEqual(@as(u64, 2), c.sketch.?.estimate(h));
    c.discard(f);

    c.put("s", "v", 0, 0, 0);
    const hs = c.keyFor("s").hash;
    for (0..4) |_| _ = c.get("s", 0, 0).?;
    c.freq_epoch = 1; // one aging period later: the four hits count as two
    try testing.expect(c.remove("s"));
    try testing.expectEqual(@as(u64, 1 + 2), c.sketch.?.estimate(hs));
}

test "a stale get or pin counts no hit" {
    var c = testCache(1 << 20, 16);
    defer c.deinit();
    c.put("g", "v", 0, 10, 0);
    c.put("p", "v", 0, 10, 0);
    try testing.expect(c.get("g", 11, 0) == null);
    try testing.expect(c.pin("p", 11, 0) == null);
    try testing.expectEqual(@as(u64, 1), c.sketch.?.estimate(c.keyFor("g").hash));
    try testing.expectEqual(@as(u64, 1), c.sketch.?.estimate(c.keyFor("p").hash));
    try testing.expectEqual(@as(u64, 0), c.hit_samples);
}

test "probation that empties into protected takes back what the cap hands it, and is returned" {
    var c = testCache(1 << 20, 5); // window 1, main 4, protected cap 3
    defer c.deinit();
    for ([_][]const u8{ "a", "b", "c", "d", "e" }) |k| c.put(k, "v", 0, 0, 0);
    for ([_][]const u8{ "a", "b", "c", "d" }) |k| _ = c.get(k, 0, 0).?;
    const head = c.regionLru(.probation).?;
    try testing.expectEqualStrings("a", head.key());
    try testing.expectEqual(@as(usize, 3), c.protected_count);
    try testing.expectEqual(@as(usize, 1), c.probation_count);
    try expectRegionQueuesAgree(&c);
}

test "a look at an empty probation that promotes nothing moves nothing" {
    var c = Cache.init(testing.allocator, .{ .hash_key = test_key, .max_bytes = 1 << 20, .max_entries = 5, .adaptive_window = true });
    defer c.deinit();
    for ([_][]const u8{ "a", "b", "c", "d", "e" }) |k| c.put(k, "v", 0, 0, 0);
    for ([_][]const u8{ "a", "b", "c", "d" }) |k| _ = c.get(k, 0, 0).?;
    c.settleHits();
    try testing.expect(c.remove("a")); // probation is empty, protected b c d
    c.window_adapt = 3; // the protected cap drops to 1, nothing enforced it yet
    try testing.expectEqual(null, c.regionLru(.probation));
    try testing.expectEqual(@as(usize, 3), c.protected_count);
}

test "promotions on the way to a probation victim leave the protected cap enforced" {
    var c = testCache(1 << 20, 10); // window 1, main 9, protected cap 7
    defer c.deinit();
    var kbuf: [8]u8 = undefined;
    for (0..10) |i| c.put(std.mem.print(&kbuf, "k{d}", .{i}) catch unreachable, "v", 0, 0, 0);
    for (0..8) |i| _ = c.get(std.mem.print(&kbuf, "k{d}", .{i}) catch unreachable, 0, 0).?;
    const head = c.regionLru(.probation).?;
    try testing.expectEqualStrings("k8", head.key());
    try testing.expectEqual(@as(usize, 7), c.protected_count);
    try testing.expectEqual(@as(usize, 2), c.probation_count);
    try expectRegionQueuesAgree(&c);
}

test "an admitted candidate moves to probation even when the window is not over its size" {
    var c = testCache(4, 100); // window 1, four bytes
    defer c.deinit();
    c.put("a", "v", 0, 0, 0);
    c.put("b", "v", 0, 0, 0); // window b, probation a
    for (0..2) |_| _ = c.get("b", 0, 0).?;
    c.put("a", "vvvv", 0, 0, 0); // over the byte cap: "b" (3) beats "a" (2)
    try testing.expectEqual(@as(u64, 1), c.stats.admissions);
    try testing.expectEqual(Cache.Region.probation, c.entryOf(c.keyFor("b")).?.bits.region);
    try testing.expectEqual(@as(usize, 0), c.window_count);
    try expectRegionQueuesAgree(&c);
}

test "a same-size replace enforces the caps that a released borrow left exceeded" {
    var c = testCache(1 << 20, 1);
    defer c.deinit();
    c.put("a", "v", 0, 0, 0);
    const b = c.pin("a", 0, 0).?;
    const f = c.reserve("b", 1, 0, 0, 0).?; // both borrowed: nothing to evict
    c.release(b);
    try testing.expectEqual(@as(usize, 2), c.map.count());
    c.put("a", "w", 0, 0, 0);
    try testing.expectEqual(@as(usize, 1), c.map.count());
    try testing.expectEqual(@as(u64, 1), c.stats.evictions);
    c.discard(f);
}

// ── node layout (2026-12-29): the value in the node's allocation ────────────

test "layout: a value that fits lives in its node's allocation behind the key, a larger one in its own" {
    var fa = std.testing.FailingAllocator.init(testing.allocator, .{});
    var c = Cache.init(fa.allocator(), .{ .hash_key = test_key, .max_bytes = 1 << 20, .max_entries = 16 });
    defer c.deinit();
    c.put("warm", "x", 0, 0, 0); // the sketch and the index are allocated here
    const small = @as([64]u8, @splat('s'));
    const before = fa.allocations;
    c.put("k", &small, 0, 0, 0);
    try testing.expectEqual(before + 1, fa.allocations);
    const n = c.entryOf(c.keyFor("k")).?;
    try testing.expectEqual(@as(usize, 0), @intFromPtr(n) % 64);
    try testing.expect(!n.bits.external);
    try testing.expectEqualStrings("k", n.key());
    try testing.expectEqual(@intFromPtr(n) + Cache.Node.valueOffset(1), @intFromPtr(c.get("k", 0, 0).?.ptr));
    try testing.expectEqualStrings(&small, c.get("k", 0, 0).?);

    const big = @as([600]u8, @splat('b'));
    const before_big = fa.allocations;
    c.put("big", &big, 0, 0, 0);
    try testing.expectEqual(before_big + 2, fa.allocations);
    const nb = c.entryOf(c.keyFor("big")).?;
    try testing.expect(nb.bits.external);
    const at = c.get("big", 0, 0).?;
    try testing.expectEqualStrings(&big, at);
    try testing.expect(@intFromPtr(at.ptr) < @intFromPtr(nb) or @intFromPtr(at.ptr) >= @intFromPtr(nb) + nb.allocLen());
    // The same size again goes into the storage it has, wherever that is.
    c.put("big", &big, 0, 0, 0);
    try testing.expectEqual(at.ptr, c.get("big", 0, 0).?.ptr);
    try testing.expectEqual(before_big + 2, fa.allocations);
    // A doomed node keeps its value, in the node or beside it, for the borrower.
    const bb = c.pin("big", 0, 0).?;
    const bk = c.pin("k", 0, 0).?;
    try testing.expect(c.remove("big"));
    c.put("k", "other", 0, 0, 0);
    try testing.expectEqualStrings(&big, bb.bytes);
    try testing.expectEqualStrings(&small, bk.bytes);
    try testing.expectEqualStrings("other", c.get("k", 0, 0).?);
    c.release(bb);
    c.release(bk);
    try testing.expectEqual(@as(usize, 0), c.doomed.items.len);
}

test "layout: what fits is decided by the allocation's size, the key included" {
    const N = Cache.Node;
    const head = N.valueOffset(3);
    try testing.expect(N.fits(3, 0));
    try testing.expect(N.fits(3, Cache.inline_limit - head));
    try testing.expect(!N.fits(3, Cache.inline_limit - head + 1));
    try testing.expect(!N.fits(Cache.inline_limit, 0));
    try testing.expect(!N.fits(0, std.math.maxInt(usize)));

    var c = testCache(1 << 20, 16);
    defer c.deinit();
    const bytes = @as([Cache.inline_limit]u8, @splat('v'));
    c.put("abc", bytes[0 .. Cache.inline_limit - head], 0, 0, 0);
    try testing.expect(!c.entryOf(c.keyFor("abc")).?.bits.external);
    try testing.expectEqual(@as(usize, Cache.inline_limit), c.entryOf(c.keyFor("abc")).?.allocLen());
    c.put("abd", bytes[0 .. Cache.inline_limit - head + 1], 0, 0, 0);
    try testing.expect(c.entryOf(c.keyFor("abd")).?.bits.external);
    try testing.expectEqual(head, c.entryOf(c.keyFor("abd")).?.allocLen());
    // A key that leaves no room: even an empty value is outside the node.
    const long_key = @as([Cache.inline_limit]u8, @splat('k'));
    c.put(&long_key, "", 0, 0, 0);
    try testing.expect(c.entryOf(c.keyFor(&long_key)).?.bits.external);
    try testing.expectEqual(@as(usize, 0), c.get(&long_key, 0, 0).?.len);
    c.put(&long_key, "now with bytes", 0, 0, 0);
    try testing.expectEqualStrings("now with bytes", c.get(&long_key, 0, 0).?);
}

test "layout: a write of another size keeps the entry's region, queue place, expiry slot and hit count" {
    var c = Cache.init(testing.allocator, .{ .hash_key = test_key, .max_bytes = 1 << 20, .max_entries = 400 });
    defer c.deinit();
    // A window of four: a to d go on to probation, e to h stay.
    const keys = [_][]const u8{ "a", "b", "c", "d", "e", "f", "g", "h" };
    for (keys, 0..) |k, i| c.put(k, "12345678", 0, @intCast(1000 + i), 0);
    try testing.expectEqual(@as(usize, 4), c.window_count);
    _ = c.get("b", 0, 0);
    // In the node and smaller, in it and larger, out of it, out of it at
    // another size, back into it, and to the size it started with.
    const sizes = [_]usize{ 3, 40, 600, 700, 9, 8 };
    var buf: [700]u8 = undefined;
    for (sizes, 0..) |size, round| {
        for (keys, 0..) |k, i| {
            const before = c.entryOf(c.keyFor(k)).?;
            const region = before.bits.region;
            const tick = before.tick;
            const freq = before.freq;
            const prev = before.prev;
            const next = before.next;
            const exp_idx = before.exp_idx;
            const was_external = before.bits.external;
            @memset(buf[0..size], @intCast('a' + (round * 8 + i) % 26));
            c.put(k, buf[0..size], 0, @intCast(1000 + i), 0);
            const after = c.entryOf(c.keyFor(k)).?;
            try testing.expectEqual(!Cache.Node.fits(k.len, size), after.bits.external);
            // The node itself stays only when the value was and is outside it.
            try testing.expectEqual(was_external and after.bits.external, before == after);
            try testing.expectEqual(region, after.bits.region);
            try testing.expectEqual(tick, after.tick);
            try testing.expectEqual(freq + 1, after.freq);
            try testing.expectEqual(prev, after.prev);
            try testing.expectEqual(next, after.next);
            try testing.expectEqual(exp_idx, after.exp_idx);
            try testing.expectEqual(after, c.exp.items[after.exp_idx]);
            try testing.expect(after.bits.dirty);
            try testing.expectEqualStrings(buf[0..size], after.value());
        }
        try testing.expectEqual(keys.len * size, c.bytes);
        try expectQueuesOrdered(&c);
        try expectRegionQueuesAgree(&c);
        try expectExpiryAgrees(&c);
    }
    try testing.expectEqual(keys.len, c.map.count());
    try testing.expectEqual(@as(u8, 1 + sizes.len), c.entryOf(c.keyFor("b")).?.freq);
}

test "layout: a write of another size shows on_evict the old bytes, may come from the old value, and drops the key when refused" {
    var sink: EvictSink = .{};
    var fa = std.testing.FailingAllocator.init(testing.allocator, .{});
    var c = Cache.init(fa.allocator(), .{ .hash_key = test_key, .max_bytes = 1 << 20, .max_entries = 16, .on_evict = EvictSink.hook, .on_evict_ctx = &sink });
    defer c.deinit();
    c.put("k", "old", 0, 0, 0);
    c.put("k", "newer", 0, 0, 0);
    try testing.expectEqual(@as(usize, 1), sink.len);
    try testing.expectEqualStrings("old", sink.recs[0].val());
    try testing.expectEqual(EvictReason.replaced, sink.recs[0].reason);
    // Part of the bytes a `get` returned: copied before their node is freed.
    const got = c.get("k", 0, 0).?;
    try testing.expectEqualStrings("newer", got);
    c.put("k", got[1..4], 0, 0, 0);
    try testing.expectEqualStrings("ewe", c.get("k", 0, 0).?);

    // The new node is refused: the key is absent, not left at its old value.
    sink.len = 0;
    fa.fail_index = fa.alloc_index;
    c.put("k", "four", 0, 0, 0);
    fa.fail_index = std.math.maxInt(usize);
    try testing.expect(c.get("k", 0, 0) == null);
    try testing.expectEqual(@as(usize, 1), sink.len);
    try testing.expectEqualStrings("ewe", sink.recs[0].val());
    try testing.expectEqual(EvictReason.evicted, sink.recs[0].reason);

    // The node is granted and the value's own allocation refused: the node
    // is given back (the leak check of the test allocator) and the key dropped.
    c.put("big", "small", 0, 0, 0);
    const big = @as([600]u8, @splat('b'));
    fa.fail_index = fa.alloc_index + 1;
    c.put("big", &big, 0, 0, 0);
    fa.fail_index = std.math.maxInt(usize);
    try testing.expect(c.get("big", 0, 0) == null);
    try testing.expectEqual(@as(usize, 0), c.map.count());
    try testing.expectEqual(@as(usize, 0), c.bytes);

    // Outside the node at both sizes: the allocation of the value alone is
    // refused, and the key is dropped the same way. (No hook from here: the
    // sink's buffer is smaller than this value.)
    c.options.on_evict = null;
    c.put("big", &big, 0, 0, 0);
    fa.fail_index = fa.alloc_index;
    c.put("big", big[0..599], 0, 0, 0);
    fa.fail_index = std.math.maxInt(usize);
    try testing.expect(c.get("big", 0, 0) == null);
    try testing.expectEqual(@as(usize, 0), c.bytes);
}
