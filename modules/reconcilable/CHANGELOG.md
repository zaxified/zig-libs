# reconcilable — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **SECURITY:** the key index of `WorkQueue` and `RateLimitingQueue` was hashed by std's unseeded Wyhash. A peer whose name or public key is the object key could choose keys that share one probe chain; the index is SipHash-1-3 under a key drawn per queue.
- **2026-12-23** — **Fix:** the reconciler's failure count saturates; it overflowed after 2^32 failures of one key with `max_failures = 0`. Documented at `slotKey` and `Options.backoff`: the index and factor contracts.
- **2026-12-22** — **Fix (BEHAVIOURAL):** capacity 0 is accepted by the three queue and
  reconciler `init`s (every insert then reports a full queue) instead of asserting;
  `finish` with a wrong or idle slot does nothing; the slot accessors return 0 / do nothing
  outside the table.
- **2026-12-13** — **NO CONSUMER-VISIBLE CHANGE:** `src/workqueue.zig` gained tests only (a model over every operation and the clock, the backoff cap, equal-deadline order, the end of the clock, heap shapes); the SPEC now states the order of equal deadlines that the queue already kept.

- **2026-12-13** — **ADDED:** `RateLimitingQueue(Key)` (`src/workqueue.zig`, exported with `RateLimitingQueueOptions`): a standalone queue shaped after client-go's `workqueue` (`add`, `get(now)`, `done`, `len`, `addAfter`, `addRateLimited`, `forget`, `numRequeues`, `shutDown`, `nextDue`, `sleepFor`), bounded, no clock, no thread. Expected orders from running client-go v0.37.0 (`tools/workqueue-probe`). `Reconciler` and `WorkQueue` are unchanged. Delta mutation: not yet run.

- **2026-10-18** — Ported to Zig 0.17.0. `assertPlainKey` iterates `field_types` of struct/union. Also: comptime `strRepeat` helper quota raised.
- **2026-08-06** — Security audit: five findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Modeled on Kubernetes
  controller-runtime `workqueue` + `DelayingInterface` (design ref, documentation only)
  (design reference, not a test anchor).
- **2026-07-30** — New module: Generic desired-vs-actual reconciler (controller-runtime
  shape, clean-room from its docs).
