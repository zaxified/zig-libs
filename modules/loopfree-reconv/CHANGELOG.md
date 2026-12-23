# loopfree-reconv — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — Fix: conductor timer ids could collide with FIB apply ids for a schedule of a million events or more; shrinking reports an allocation failure as `error.OutOfMemory` instead of taking the subset for one that does not reproduce.

- **2026-12-22** — **Fix (BEHAVIOURAL):** trees of different size (a topology that changed
  between two computations) are accepted by the FIB diff and update order, a missing node
  counting as unreachable; `rankOf` returns null outside the schedule; delay and apply times
  saturate. The fabric protocol reports `TooManyPendingUpdates` as a violation where it
  asserted, and ignores a delivery to a node outside its table. `findFailing` with
  `start > end` returns null.
- **2026-12-16** — **FIX:** an allocation failure inside `shortestPathTree` no longer leaks the
  topology graph (`applyInitialFib`, `applyTopologyChange`; the graph is now freed on every path),
  and the shrinker no longer leaks the candidate complement when a replay inside `keeps` runs out
  of memory. Both found by the 2026-12-15 mutation run; allocation-failure sweeps added.

- **2026-12-15** — **NO CONSUMER-VISIBLE CHANGE:** whole-module mutation run (244 of 261 killed,
  17 equivalent or unobservable); only tests were added (update order, ranks, ECMP, batching,
  conductor windows, `deliverAt`, shrinker, allocation failures), no production code moved.

- **2026-11-21** — Per-node ranks (`RankTable`, `delayOf` = rank * max_fib, RFC 6976
  section 4 timer form), ECMP next-hop sets (`Ecmp`, `computeUpdateOrderEcmp`) and
  multi-destination batching (`computeBatch`, `DestUpdate`, `TreePair`). Additive;
  `fib.UpdateOrderCtx` is now `pub` (not re-exported).

- **2026-10-05** — Mutation run: 28 of 32 killed, 4 equivalent; 3 tests added and one
  extended (equal-distance shift is class B and intra-class ties ascend by id; a moved
  distance with an unmoved next hop is not changed; frame-slot reuse, short payload,
  unminted conductor id and `reset`; `findFailing`'s `end` is inclusive). No code change.
- **2026-08-18** — Portability fix (`check-portable`): three sites indexed with a raw
  `u64` on a 32-bit target. Two (`self.pending[self.next_pending_id % MAX_PENDING]`,
  `self.pending[(timer_id - FIB_APPLY_BASE) % MAX_PENDING]`) take `% MAX_PENDING` (a
  `usize` constant = 256) first, which always yields a value `< 256` regardless of the
  dividend's width, so the cast can never truncate a value that reaches it — an
  unconditionally-safe `@intCast`. The third (`self.schedule[timer_id -
  CONDUCTOR_BASE]`) is NOT modulo-bounded; it was already checked against
  `self.schedule.len` before indexing, so restructured to compare on the wider (`u64`)
  side and only narrow (`@intCast`) after the bounds check proves the value fits, rather
  than casting first and hoping. `next_pending_id`/`timer_id` themselves stay `u64` — they
  are genuinely-unbounded sequence numbers/tag-bit-encoded ids, not accidentally-wide
  index counts. Compile-only for the two modulo sites (identical semantics); the third is
  a real boundary decision but the boundary was already enforced by the pre-existing
  `.len` check, just not on the correct side of the cast — no new test needed since the
  guard shape is unchanged, only which type it runs in. Verified: `zig build
  portable-loopfree-reconv` and `zig build test-loopfree-reconv --summary all` (11/11)
  both green.
- **2026-07-19** — Security audit: two findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this).
- **2026-07-15** — New module: Loop-free reconvergence transitions — two-class
  ordered-FIB schedule (provably no transient forwarding loop, TTL backstop),
  netsim-verified across fuzzed reconvergence schedules incl. overlapping.
