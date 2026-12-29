# ramcache

Bounded in-memory cache with **two independent freshness axes**: TTL (wall-time)
and **generation** (logical invalidation — bump one counter to invalidate every
generation-tied entry at once; stale entries drop **lazily on the next `get`**,
no sweep). Byte-cap + entry-cap, **W-TinyLFU** admission and eviction (an already-expired
entry is always the first victim; otherwise a window candidate takes the slot of
the main region's victim, its oldest entry not used since it was queued, only if
its estimated recent frequency wins).

Provenance: original work of the zig-libs authors (MIT) — the TTL +
generation-invalidation + byte/entry-cap cache. The W-TinyLFU
admission/eviction upgrade is clean-room from the TinyLFU paper (Einziger &
Friedman, "TinyLFU: A Highly Efficient Cache Admission Policy") with design
references Caffeine (Apache-2.0; window + SLRU probation/protected structure)
and ristretto (Go, MIT; admission anti-starvation tie-break) —
algorithm/behavior only, no source consulted or copied. The comparative benchmark under `tools/` (`bench.zig` and its `go_bench/` reference side against maypok86/otter v2.3.0) is our own tooling; it drives the reference only through its public API.

- **Model after:** W-TinyLFU (Einziger & Friedman; Caffeine/ristretto design, clean-room); the generation tie is the novel bit.
- **Platform:** any (pure `std`, dependency-free). **Role:** util.
- **Concurrency:** `Cache` is `single_owner` — NOT internally synchronized, no
  lock by design. One thread/event loop owns the instance. To share a cache
  across threads use **`Sharded`** (below), a wrapper *alongside* `Cache`, so
  the single-owner hit path stays lock-free.
- **Determinism:** the caller supplies the clock (`now_ns`) and the generation
  counter on every call — zero global/time dependency, fully deterministic tests.

## API

```zig
const ramcache = @import("ramcache");

var c = ramcache.Cache.init(gpa, .{
    .max_bytes = 32 << 20, // cap on stored value bytes
    .max_entries = 4096,   // cap on entry count
    .default_ttl_ns = 0,   // TTL used by putDefault; <= 0 = no time expiry
});
defer c.deinit();

// ttl_ns <= 0 = never expire by time; gen == 0 = TTL-only (gen-bump immune).
c.put(key, value, now_ns, ttl_ns, gen);   // dupes key+value; no-ops on OOM
c.putDefault(key, value, now_ns, gen);    // put with options.default_ttl_ns

// null = miss (expired / stale-gen entries are dropped in passing).
if (c.get(key, now_ns, cur_gen)) |bytes| { ... }

c.clear();     // drop everything; lifetime counters survive
_ = c.stats;   // hits/misses/evictions/expired (lifetime) + entries/bytes (current)
```

Also: `remove(key) bool` drops one entry and `removeMatching(prefix) usize`
drops every entry whose key starts with `prefix` (returning the count). For
zero-copy reads and fills there is a borrow seam: `pin` (like `get`, but the
entry stays valid until `release`), and `reserve` / `commit` for filling a
slot in place. See [SPEC.md](SPEC.md) § "Borrow seam".

**Ownership:** keys and values are copied into the cache's allocator on `put`.
A slice returned by `get` borrows the cache's storage — valid only until that
key is replaced, evicted, or cleared; copy it if you need it longer.

**Semantics:** an entry stamped with generation `G != 0` is stale as soon as the
caller's `cur_gen != G` — the idiom is "DB-derived entries die the instant a data
refresh bumps the generation", with external TTL-only entries (`gen == 0`)
unaffected. An item larger than `max_bytes` is never stored, nor is a key longer than
`Options.max_key_len` (4096, refused the same way).

**Time-to-idle (opt-in):** `idle_ttl_ns > 0` also expires an entry that has not been
read for that long (Caffeine `expireAfterAccess`). A hit (`get`, `pin`, `Sharded.getBuf`)
and a `put` refresh the idle deadline; the effective deadline is the earlier of the
write TTL and the idle deadline, and an idle expiry counts in `stats.expired`. `<= 0`
(default) = off.

```zig
var sessions = ramcache.Cache.init(gpa, .{
    .max_bytes = 8 << 20,
    .max_entries = 10_000,
    .idle_ttl_ns = 30 * std.time.ns_per_min, // drop a session 30 min after its last use
});
```

**Adaptive window (opt-in):** `.adaptive_window = true` lets the admission window grow
or shrink (1 entry .. 80 % of `max_entries`) by hill-climbing the hit rate, as Caffeine
does; it helps recency-skewed workloads, where the fixed ~1 % window rejects fresh keys.
Default off — the fixed window and all existing behaviour. A cache under ~16 entries
never moves its window.

**Read-through:** `getOrLoad` returns the cached value or loads it. `Sharded.getOrLoad`
is single-flight: on a miss one caller per key runs the loader (without the shard lock),
every other caller for that key at the same `cur_gen` waits and gets a copy of the same
value, or the same error (a caller at another generation loads for itself). `Cache.getOrLoad` has the same signature without the concurrency.

```zig
fn loadUser(ctx: ?*anyopaque, gpa: std.mem.Allocator, key: []const u8) ramcache.LoadError![]u8 {
    const db: *Db = @ptrCast(@alignCast(ctx.?));
    return db.fetchOwned(gpa, key) catch error.LoadFailed; // a gpa-owned slice
}

const loader: ramcache.Loader = .{ .ctx = &db, .load = loadUser };
const v = try sc.getOrLoad(gpa, key, now_ns, cur_gen, ttl_ns, gen, loader);
defer gpa.free(v); // the caller's own copy
```

The loader must not call `getOrLoad` for the same key from the same thread (it would
wait for itself). A value the cache declines to keep (admission) is still returned to
the caller that loaded it, and loaded again on the next miss.

**Write-behind seam (opt-in):** every entry has a dirty bit (`put` sets it;
`markClean(key)` clears it; `isDirty(key)` reads it), and `Options.on_evict` fires
just before a value is freed on eviction, replacement, or clear — see SPEC.md for
the full contract. A periodic flusher drains proactively; `on_evict` is the safety
net so an unpersisted write is never silently dropped:

```zig
fn onEvict(ctx: ?*anyopaque, key: []const u8, value: []const u8, dirty: bool, reason: ramcache.EvictReason) void {
    if (dirty) persistNow(key, value); // last-chance flush before the memory goes away
}

var c = ramcache.Cache.init(gpa, .{
    .max_bytes = 32 << 20,
    .max_entries = 4096,
    .on_evict = onEvict,
});

const Flusher = struct {
    fn drain(ctx: ?*anyopaque, key: []const u8, value: []const u8) void {
        persist(key, value); // caller calls c.markClean(key) once durable
    }
};
c.drainDirty(Flusher.drain, null); // call periodically
```

## `Sharded` — the thread-safe option

`ramcache.Sharded` holds **N independent `Cache` instances**, each behind its own
lock, selected by a hash of the key. `Cache` itself is untouched: a
single-owner consumer keeps its lock-free hit path.

```zig
var sc = try ramcache.Sharded.init(gpa, .{
    .max_bytes = 32 << 20,  // AGGREGATE budget — divided by the shard count
    .max_entries = 4096,    // ditto
    .shards = 16,           // rounded up to a power of two, clamped (see below)
    // .hash_key = null,    // default: keyedhash.Key.local().aes(); where there is an Io, `Key.random(io).aes()`
});
defer sc.deinit();

sc.put(key, value, now_ns, ttl_ns, gen);   // same contract as Cache.put

// Zero-allocation read: the value is copied into YOUR buffer under the lock.
var buf: [4096]u8 = undefined;
switch (sc.getBuf(key, now_ns, cur_gen, &buf)) {
    .ok => |v| use(v),                       // v aliases `buf`, not the cache
    .miss => fetchFromOrigin(),
    .buffer_too_small => |need| retryWith(need),
}

// Or an allocator-owned copy when you have no size bound:
if (try sc.get(key, now_ns, cur_gen)) |owned| {
    defer sc.free(owned);
    use(owned);
}
```

**There is no borrowed-slice `get`, deliberately.** `Cache.get` hands back a
slice into cache storage; another thread can evict that entry the instant the
lock is released, so that contract cannot be honoured concurrently. Both reads
above finish copying before the lock drops. The signatures differ from
`Cache`'s on purpose — single-owner code pasted across fails to *compile*
instead of corrupting memory under load.

**What sharding costs** (`Sharded`'s doc comment has the full statement):

- **Eviction is per shard.** The admission gate, the frequency sketch, the
  doorkeeper, the aging counter and the recency order are all per shard, so each
  sketch sees ~1/N of the traffic and admission quality drops. `max_bytes` /
  `max_entries` are floor-divided per shard, so a hot shard evicts while a cold
  one has room, and a single value must fit `max_bytes / N` — on an overwrite of
  an existing key as much as on a fresh insert.
- **Attacker-chosen keys.** Both types hash under a secret key
  (`Options.hash_key`), so keys that share a map slot or a shard cannot be
  worked out from the source. The default, `keyedhash.Key.local().aes()`, hashes
  with AES rounds (the hash of the Rust crate `ahash`) where the processor has
  them and with SipHash-1-3 where not; a key passed without `.aes()` keeps the
  cache on SipHash, the stronger and slower of the two (`keyedhash` README). On `Sharded` such keys would also pick a *lock*, so a waiter
  yields after a bounded spin: even with a known key the funnelled case degrades
  to queueing instead of pinning a core per writer.
- **Aggregate operations are not atomic across shards.** `stats()` is an
  approximate, per-shard-consistent snapshot; `clear()` guarantees only that each
  entry present when its shard was locked is gone; `drainDirty` visits each entry
  dirty at the time its shard was locked.
- **`on_evict` now fires from any thread, with a shard lock held.** It must be
  thread-safe, cheap, and must **not** call back into the same `Sharded` (a
  deadlock, not a detected error). Same for `drainDirty`'s callback — which is
  why the async flusher's ack is `markCleanIf(key, flushed_value)`, a
  compare-and-clear that refuses to ack a value another thread has overwritten.

Benchmark against maypok86/otter: `zig build bench-ramcache` (needs Go 1.26.0 and otter
v2.3.0 in the module cache).

## Not provided

No typed keys/values (values are bytes), no refresh-after-write or async cache, no weigher, no
persistence, and no keyed-hash hardening of a standalone `Cache`: `SPEC.md` *What is deliberately not
done* gives the reasons and *Backlog / deferred* what is open.

Tests: `scripts/modtest ramcache` (deterministic — injected `now_ns`/generation,
no real clock; the `Sharded` concurrency tests use real threads).
