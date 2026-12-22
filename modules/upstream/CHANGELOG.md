# upstream — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-22** — **BEHAVIOURAL:** `Pool.init` no longer asserts its options: `ewma_alpha` outside (0, 1] is 0.3, a composite `maglev_table_size` 65537, `slow_start.aggression` not above 0 is 1.0 and `min_weight_percent` over 100 is 100.
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** killing tests from the 2026-11-25 whole-module mutation run (Maglev table pinned against an independent re-implementation, priorities, slow start, outlier ejection).
- **2026-11-26** — Fix: `Pool.report` (and `PickGuard.report`) without a matching pick now really saturates the upstream's in-flight count at 0 in ReleaseFast/ReleaseSmall, as documented, instead of wrapping it to 4294967295 (the same deleted-assert-guard defect as throttle's `release`). Debug and ReleaseSafe still trap.
- **2026-11-21** — **FEATURE (source-breaking for an exhaustive `switch` over `Strategy`):** `Strategy.maglev` (Maglev table, `Options.maglev_table_size`), `Options.slow_start` and `Options.outlier` with `Pool.tick(now_ns)`, `UpstreamSpec.priority` (failover levels, every strategy), `UpstreamStats.ejected`, `SlowStart` and `Outlier` types. `pickByKey` and `ringOwner` serve `.maglev` as well; an ejected member is not `healthy`. Defaults unchanged.
- **2026-10-18** — Zig 0.17.0: `@hasDecl` sees only `pub` declarations, so the operation type passed to `Pool.call` must declare `pub fn call` (a non-`pub` one is now reported as "has no call() method" at compile time). No code change.
- **2026-10-04** — **mvp → core.** Membership changes while serving: `remove(id)`
  (drains, leaves the list and the ring, stays valid for calls in flight),
  `reap()`, `retiredCount()`, `drain`/`undrain`; `add` takes the lock and may run
  at any time. `Strategy.ring_hash` (consistent hashing, `pickByKey`,
  `ringOwner`, `ring_points_per_weight`, `max_ring_points`) and
  `Strategy.least_request` (power of two choices). `healthTick` checks a pinned
  snapshot (one tick at a time). Ring owners checked against Python's `xxhash`
  building the same ring; seeded churn sweep against a model under every
  strategy; a 3-worker + churn-thread test. Mutation 25 mutants, 0 surviving
  (1 equivalent). **Fixed:** `report` touched the member's latency fields after
  releasing its in-flight hold — harmless while members could not be freed, a
  use-after-free once `reap` exists; the decrement is now last.
  **Behaviour change:** `add` parses the address before checking the fleet
  bound (a malformed address on a full pool is `InvalidHostPort`, was
  `TooManyUpstreams`); `getById`/`count`/`stats` take the pool lock;
  `UpstreamStats.draining` and `PoolStats.retired` are new fields (defaults).
- **2026-09-09** — Docs: the `NOTICE` pointer in ``src/root.zig`` resolved to `modules/NOTICE`,
  a path that has never existed in this repository. Now ``../../../NOTICE``. No code or data
  changed. `zig build check-catalog` gained a check that resolves every relative NOTICE
  link under `modules/**`, so this cannot come back silently.
- **2026-07-19** — Security audit: one finding fixed (part of the collection-wide audit;
  the root changelog records no further detail than this). Modeled on Envoy / HAProxy
  upstream cluster, resilience4j Bulkhead (design reference, not a test anchor).
- **2026-07-08** — New module: Load-balanced upstream pool + failover —
  round-robin/weighted/least-conn/EWMA strategies, per-upstream breaker+bulkhead,
  active+passive health.
