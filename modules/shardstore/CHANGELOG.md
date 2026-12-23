# shardstore — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BEHAVIOURAL:** `init` returns `ShardCountMismatch` when there is no manifest and the shard files on disk are not `0 .. n_shards-1`; it recorded whatever count was given, and keys then read as absent.
- **2026-12-22** — **Fix:** `Store.init` checks and creates the manifest under the store lock, and only after the shard table is allocated; a losing or failing creator no longer leaves its shard count on disk.
- **2026-12-16** — **Behaviour change:** `Store.init` refuses a manifest file longer than one 16-byte record with `error.CorruptManifest` (it used to read the first record and ignore the rest). Owner decision 2026-12-16; found by the 2026-12-15 mutation run.
- **2026-10-06** — ADDED: merge-sorted scan across all shards — `Store.scan(ScanOptions)` →
  `Scan` (`next`/`deinit`), with `Bound` (unbounded / inclusive / exclusive) start and end,
  `limit` and `ScanDirection` (forward / reverse); new public `KV`, `Bound`, `ScanOptions`,
  `ScanDirection`, `ScanError`. Each shard is read at the version pinned when `scan` runs;
  each key is yielded once, from its owning shard (agrees with `get`). Scope mvp -> core;
  `## Compared with` re-assessed.
- **2026-10-05** — Mutation run: 25 of 27 killed, 2 equivalent; 4 tests added (store-wide
  lock refusal, pinned routing, lock and shard release after a failed shard open, name
  validation at the highest index).
- **2026-08-06** — Security audit: five findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Modeled on Redis
  Cluster / Dynamo partitioning (design ref), over N `kvtree`s (design reference, not a
  test anchor).
- **2026-07-22** — New module: key-sharding router over N independent `kvtree` stores —
  multi-core write parallelism (per-shard single-writer, cross-shard parallel; caller
  partitions same-shard writes).
