# ramcache — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-29** — **NO CONSUMER-VISIBLE CHANGE:** tests only, from the delta mutation of the node layout and the bucket index (253 mutants, none open): the checked panics of the borrow seam each have a test in a forked child (`src/misuse_test.zig`: a second `commit`, a `discard` after `commit`, the last `release` from inside `on_evict`, a `Borrow` made from an uncommitted `Fill`); `on_evict` is seen with the old bytes when a value too large for its node is replaced by another such value, and with `.replaced` when a `reserve` lands on a borrowed entry; a new key larger than the whole cache, by `put` or by `reserve` with a larger `max_pinned_bytes`, is refused without costing another entry its place; a value in its node starts on a word boundary; the bucket index makes no new table for a reservation that fits, reads empty after `deinit`, and takes a pass-by count of 254 back. The card's `**Performance:**` line is from three sittings of the bench after the two changes.
- **2026-12-29** — **NO CONSUMER-VISIBLE CHANGE:** tests only: the seam fuzz harness writes values of 0 to 8 units of 64 octets instead of 0 to 8 octets, so its scripts reach a value with an allocation of its own and a `put` that moves an entry to another node (two new reach labels the 400 seeds of every run must hit); the bucket map's slot index is right on 32-bit targets (its tests aborted when run as an x86 program; no 64-bit build was affected).
- **2026-12-29** — Bench only: `BENCH_SOLO=ratio` runs three more traces: every key put once and read once 1 000 and 5 000 puts later (a recency workload; 9.95 % and 9.47 % hits), and a Zipf trace whose hot keys move by 1 % of the population every 5 000 operations (46.33 %). With them two cheaper admission contests were measured and not taken; the table is in the SPEC under "What is deliberately not done". No change to the cache.

- **2026-12-29** — Performance (the index, same answers): the key index is a table of 64-byte buckets (`src/bucket_map.zig`: seven hash tags, a pass-by count and seven node pointers per cache line) instead of `std.HashMapUnmanaged`. A removal leaves no tombstone, so the index is no longer rebuilt every capacity/4 removals. Cycles per operation, old → new: get miss 125 → 82–84, put evict 696–709 → 479–492, Zipf mix 444–464 → 410–431, put update 216–221 → 206–212, get hit unchanged (184–195 → 180–191). Hit ratio on three Zipf traces identical. **Visible:** `Stats.rehashes` is always 0 from now on (the field is kept; to be removed at the next BREAKING change); a `scan` restarts only when the index grows, no longer after removals, so an entry present throughout a walk without growth is shown exactly once.

- **2026-12-29** — Bench only: each preloaded cache of our side is filled on its own, as the Go and Rust sides fill theirs (one row per process). Until now the four were filled in one loop, which put each cache's nodes 1 KiB apart with the other three between them and cost get hit about a third (266–313 cycles against 182–185 on the same code) and put update a quarter to a third. `BENCH_FILL=shared` runs the old fill. Every bench figure in this file before this entry was taken with the shared fill; the cycle counts of the node layout in the entry below are restated under the new one.
- **2026-12-29** — Performance (layout only, same answers): an entry is one allocation where it fits. The node is 120 bytes in two cache lines (what eviction reads in the first, what a lookup reads in the second), the key bytes follow it, and the value follows the key when all three are at most 512 bytes; a larger value keeps an allocation of its own. A `put` of another size over a resident key moves the entry to a new node that takes the old one's place in the map, its queue and the expiry heap. A parked (borrowed and replaced) entry keeps its value in its node. **Visible only to a caller that breaks the rule:** a `Borrow` released twice, or a `Fill` committed twice, was harmless as long as the key stayed in the cache; now a `put` of another size in between frees the node the stale copy names, as an eviction always did. Per entry with a 64-byte value: 192 bytes in one allocation, was 253 in two. Cycles per operation, old → new: put evict 786–839 → 696–709, Zipf mix 490–505 → 444–464, put update 224–239 → 216–221, get hit 182–185 → 184–195 (no gain where the bench's entries lie one behind the other; 301–315 → 258–287 with the shared fill, where they are scattered), get miss 117–118 → 125. Hit ratio on three Zipf traces identical. No API change; `Cache.Node` is an internal type whose fields changed (`region`, `referenced`, `queued`, `filled`, `dirty` are now in `Node.bits`, key and value are read with `Node.key()` and `Node.value()`).
- **2026-12-29** — Tests only: the model of the seam fuzz harness knows `Options.max_pinned_bytes` (a first borrow or a reservation past the cap must be refused, one under it granted; the cache's count of borrowed bytes is compared after every step). Before, a long run (`RAMCACHE_FUZZ=200000`) reported a correctly refused reservation as a failure; the 400 seeds of a normal run did not reach it.
- **2026-12-29** — Bench only: `BENCH_SOLO=<passes>` times the rows named on the command line one at a time, without the foreign sides (for `perf stat` and `perf record`); `BENCH_SOLO=ratio` prints the hit ratio on three Zipf traces (s = 0.8, 1.0, 1.2) with a scan mixed in; `BENCH_SOLO=bytes` prints bytes and allocations per entry for 64-byte and 1 KiB values.

- **2026-12-29** — Tests only: eight tests from a mutation run of the hit path and the same-size replace (aging closed by inserts alone, hits handed to the sketch, stale lookups, the protected cap during victim selection, the admitted candidate's move, caps after a released borrow). No behaviour change.
- **2026-12-29** — **Behaviour change:** a hit (`get`, `pin`, a `put` over a resident key) writes to the entry's own node only: a mark that it was used and a 4-bit count of its hits. It no longer moves the entry in its queue and no longer records the key in the frequency sketch. The marks are settled when an eviction looks at a head of the main region (a marked probation head is promoted to protected, a marked protected head goes to the back, at most 8 per look), the count is added to the sketch's estimate in the admission contest and goes into the sketch when the entry is evicted. The admission window is first in, first out. Seen from outside: among entries that were all used since they were queued, the victim is the one queued first, not the one used longest ago. Hits on the bench's Zipf mix: 75 721 of 100 000 before, 75 743 to 75 845 after. Time per operation (same machine, alternating runs): get hit 86–114 → 71–78 ns, put update 108–125 → 87–113 ns, Zipf mix 130 → 107–113 ns; put evict unchanged.
- **2026-12-29** — `put` over a resident key whose new value has the old value's size writes into the entry's storage: no allocation, so it cannot fail with `OutOfMemory`, and the value's address stays. `on_evict` still fires with the old bytes first (`.replaced`).
- **2026-12-29** — **Behaviour change:** a cache built without `Options.hash_key` hashes its keys with `keyedhash.Key.local().aes()`: on a processor with AES instructions the AES hash of the Rust crate `ahash` (what quick_cache hashes with), elsewhere SipHash-1-3 as before. A lookup of an absent key went from 36–38 ns to 31–32 ns (0.98–1.01× of otter, was 1.20×). The AES hash is keyed but promises less than SipHash (`keyedhash` SPEC); a key given in `Options.hash_key` is used as it is, so `.hash_key = keyedhash.Key.local()` or `.random(io)` keeps SipHash.

- **2026-12-23** — ⚠ **BREAKING:** `Cache.Options.hash_seed` and `Sharded.Options.shard_seed` are replaced by `hash_key: ?keyedhash.Key` (null = `keyedhash.Key.local()`), and `Sharded.seed` by `Sharded.hash_key`. New dependency: `keyedhash`.
- **2026-12-23** — **SECURITY:** keys are hashed with SipHash-1-3 under a secret key instead of seeded Wyhash. The old hash let anybody pick keys that fall into one map slot (the default seed was public), and some key sets collide under every Wyhash seed, so no seed helped: each operation among them walked all of them. Costs a few ns per operation.
- **2026-11-21** — **Additive API:** `Cache.scan`, `Cache.ScanCursor`, `Cache.ScanFn`: a paged, weakly consistent walk over the live entries (not expired, not stale for `cur_gen`) that does not count as an access; the caller does its slow work between pages with no lock held. The index relocates its slots on a grow or a tombstone shed; a walk whose cursor predates that restarts from the beginning (an entry present throughout is shown at least once, twice only across such a restart). `Sharded` has no `scan` yet.
- **2026-11-20** — **Behaviour change:** `Sharded.getOrLoad` shares an in-flight load only with callers at the same `cur_gen`. A caller at another generation no longer receives the value of a load begun at the old one: it takes the key's in-flight slot over and loads itself; the superseded load still answers the waiters it already had but no longer stores its value (it could replace the newer generation's entry). API unchanged.
- **2026-10-30** — **CONSUMER-VISIBLE:** no-panic sweep + blind review (§ GQ). New limits with safe defaults: `Options.max_key_len` (4096; longer keys are refused like an oversized value) and `Options.max_pinned_bytes` (null = `max_bytes`; `reserve`/the first `pin` return null past it — borrowed, unfilled and parked bytes were outside every cap); `Sharded.max_shards` = 65536 (larger requests clamp) and `Sharded.Options.max_key_len`. Fixes: `max_entries` near maxInt no longer overflows (falls back to plain LRU); pin counter ceiling instead of a wrap; double `release` ignored; re-entrant mutating calls from `on_evict`/`DirtyFn` are a checked panic instead of a use-after-free, `clear` fires hooks before freeing, a hook `get` no longer runs the hill climber (window queue corruption) nor drops a stale entry; `removeMatching` is linear; `Sharded.getOrLoad` same-thread re-entry returns `error.LoadFailed` instead of waiting for itself; `Sharded` callback re-entry on a contended shard panics instead of hanging; `shardStats` out of range returns zeros; Borrow/Fill misuse is a checked panic. Tests: `src/sweep_test.zig`, `src/sweep_sharded_test.zig`.
- **2026-10-25** — **Additive API, one fix (below):** one seeded key hash per operation (was three to five): new `Cache.Key`, `Cache.keyFor`, `Cache.getKey`/`putKey` (the hashed forms `Sharded` uses), `Options.hash_seed` (`Sharded` sets its per-instance seed; a standalone `Cache` keeps a fixed default); the in-shard map is seeded (was std's unseeded `hashString`) and is kept at most half full. Against HEAD: get_hit 81.7 → 77.2 ns, get_miss 36.8 → 34.2, put_evict 314 → 198, zipf_mixed 158 → 131. **Fix (consumer-visible):** `isDirty`/`markClean`/`markCleanIf` treat an uncommitted reservation as absent (they reached it: a flusher's ack could mark a `reserve`'s replacement clean so it was never written behind); `timeExpired` saturates at the far ends of the clock. The seam fuzz harness now checks every step against an independent model of the contract; `tools/rust_fast_bench` (quick_cache, moka) joins `bench-ramcache`.


- **2026-10-23** — Performance: `removeMatching` collects up to 512 matches per scan of the map and removes them, instead of re-scanning after every removal — `ceil(matches / 512)` scans, was one per match (a 1 GiB fully resident `pagecache` file close was ~10^10 steps). Same result, still allocation-free and infallible.

- **2026-10-18** — Ported to Zig 0.17.0. Tests iterate `Stats` `field_names` (0.17 `@typeInfo`).
- **2026-10-11** — Performance (layout only, behaviour unchanged): an entry lives in its node, with its key bytes in the same allocation, and the map holds only `*Node` (Caffeine's node-in-map shape) — a lookup is three dependent loads on three memory pages instead of five (metadata, key slot, separate key copy, value slot, node), one allocation fewer per insert. `release` files the node under a deadline stashed at `pin` instead of looking its key up again. Bench vs otter v2.3.0: get hit 0.81×, worst row get miss 1.07× (was 1.10×). Added `Cache.markCleanIf` (what `Sharded.markCleanIf` did under the shard lock, now available on `Cache` too).

- **2026-10-11** — Performance (P2, **BEHAVIOURAL** in eviction order and admission, API unchanged):
  the region heaps are intrusive O(1) queues (Caffeine's access-order deque), so a hit, an insert, a
  move between regions and a `release` all make the entry its region's most recent (a released borrow
  or a demoted entry used to keep its old tick); a **miss no longer records the key in the frequency
  sketch** (Caffeine and otter record on hit and write only); the sketch takes one Wyhash instead of
  two and keeps a key's four counters in one 64-byte block. Bench vs otter v2.3.0: get hit 2.26× →
  1.00–1.03×, get miss 1.75× → 1.05–1.11×, worst row 1.10×; zipf hit total 75 000 → 75 757.
- **2026-10-11** — Added (S3 to S2, Caffeine parity; all additive, defaults unchanged): **time-to-idle**
  (`Options.idle_ttl_ns` on `Cache` and `Sharded`; a hit or a `put` refreshes the idle deadline, the
  effective deadline is the earlier of write-TTL and idle, counts in `Stats.expired`); **`getOrLoad`**
  with a `Loader`/`LoadError` (`Sharded.getOrLoad` is single-flight: one leader loads without the
  shard lock, waiters receive its value or its error; `Cache.getOrLoad` is the non-concurrent twin);
  an opt-in **adaptive admission window** (`Options.adaptive_window`, Caffeine/otter hill climber,
  window bounded to 1 entry .. 80 % of `max_entries`). New `tools/bench.zig` + `tools/go_bench`
  (`zig build bench-ramcache`) against maypok86/otter v2.3.0. The borrow-seam fuzz harness now also
  runs with idle expiry and checks the expiry heap's membership after every operation.
- **2026-10-09** — tests: deterministic fuzz driver `RAMCACHE_FUZZ` over the existing harnesses.

- **2026-10-04** — Fix (**BEHAVIOURAL**): `Sharded.stats()` now reports `rehashes` (it was
  silently always 0 because the aggregator never added the field).
- **2026-10-04** — Tests: mutation run (60 mutants, 58 killed, 2 unpinned heuristic boundaries)
  added TTL-boundary agreement of get/pin/eviction, exact `max_bytes` values, region sizes, the
  admission coin, sketch reset, saturating deadlines, the `evictStep` progress guard, heap-order
  checks after random operations and a non-vacuous reflective `Sharded.stats` test.
- **2026-09-29** — Fixed: a reservation (`reserve`, before `commit`) was a HIT for `get`
  and lendable by `pin` with its uninitialized bytes, and `drainDirty` handed them to a
  flusher (a reservation is dirty from birth). Harmless while the producer fills before
  anyone else can look -- not when it parks on I/O in between (a fiber reading a page into
  the slot; pagecache's `preadRef` does). Unfilled entries are now a miss for all three.
  Found for the web-server consumer's research register H4.

- **2026-09-21** — **A cache under miss pressure no longer degrades to a
  whole-table probe per lookup.** std's open-addressing map leaves a tombstone
  per removal and hands the slot back to `available`, so a remove-then-insert
  workload -- every miss on a full cache -- never triggered the rebuild that
  clears them; the table filled with tombstones until no free slot was left,
  and each lookup of an absent key (the `pin` before every `reserve`) walked
  all of it. Measured through pagecache over a flat backend (4 KiB pages,
  93 % misses, ReleaseFast): 74 000 / 212 000 / **697 000** user instructions
  per access at 64 / 256 / 1 024 entries -- 92 % in the probe loop -- against
  **30 000 at every size** once `maintain` rebuilds the index after removals
  reach a quarter of its capacity (`Stats.rehashes` counts them). Found by a
  the web-server consumer perf audit: a kv-store GET whose store outgrew its page cache cost
  8x a hit. Test: 4 096 puts through a 64-entry cache rebuild at least once
  and the live keys still answer.

- **2026-09-03** — **`put` over a resident key no longer leaves the OLD value
  behind when its value dupe fails.** `put` cannot report failure, and
  `pagecache`'s write-through refresh calls it *after* the durable write has
  landed — so the cache went on serving pre-write bytes as a hit,
  indefinitely, over correct media. The `max_bytes` branch three lines up
  already reasons this out by name ("keeping the old bytes would serve
  pre-write data indefinitely") and calls `dropKey`; the allocator path did
  not. Absent is a miss, stale is corruption.
- **2026-09-03** — New: `removeMatching(prefix)`, removing every resident entry
  whose key starts with `prefix` and returning the count. For callers whose
  invalidation scope is a key prefix rather than one key or the whole cache —
  `pagecache` forgetting one file handle's pages on close, where the
  alternatives were a full `clear()` or a side table that grew with the store
  instead of the cache. Allocation-free and therefore infallible.
- **2026-08-11** — Security audit: fifteen findings fixed, one documented as accepted
  (not defects) — part of the collection-wide audit. Modeled on Caffeine (Java,
  conceptual) (design reference, not a test anchor).
- **2026-07-29** — A thread-safe option, `Sharded` — N independent `Cache` instances, one
  lock each, picked by a hash of the key. `Cache` is unchanged and stays
  `single_owner`/lock-free; the five modules that own one from a single
  thread pay nothing. `Sharded` cannot mirror `Cache.get`, whose returned
  slice borrows cache storage and would dangle the moment the lock drops,
  so reads copy under the lock: `getBuf(key, …, buf)` into a
  caller-supplied buffer (with a distinct `buffer_too_small` result, not a
  fake miss) or `get` returning an allocator-owned copy freed with `free`.
  The costs are stated rather than glossed: every piece of W-TinyLFU state
  is per shard (each sketch sees ~1/N of the traffic), `max_bytes`/
  `max_entries` are floor-divided so a hot shard evicts while a cold one
  has room and a single value must fit `max_bytes / N`, and
  `stats`/`clear`/`drainDirty` walk the shards one lock at a time and are
  therefore not atomic across them. On a `Sharded`, `on_evict` fires from
  whichever thread triggered the removal with a shard lock held, so it
  must be thread-safe and must not re-enter that `Sharded`; its
  `drainDirty` callback carries the same restriction, so
  `Cache.drainDirty`'s allowance to call `markClean` from inside the
  callback does **not** carry over to `Sharded`, whose async-flusher ack
  is `markCleanIf(key, flushed)` — a compare-and-clear that will not ack a
  value another thread has overwritten. All of that is `Sharded`'s
  contract only: `Cache` keeps its callback rules, its single-owner
  `on_evict`, and has no `markCleanIf`.
