# sort — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **Faster:** `unstable` sorts a tail of at most half the slice on its own and merges it into a sorted (or strictly descending) head, in place with a 4 KiB stack buffer, for elements of at most 256 bytes. 100 000 `u64` with a random 1 % tail: about 12× faster; the other measured rows within 2 %. The order of equal elements may differ from before (unstable sort).
- **2026-10-30** — **CONSUMER-VISIBLE (fixes only):** no-panic sweep + blind review (§ GU). `stableBuffer`'s overlap check no longer panics on an empty `items` whose pointer lies inside `scratch`; the example checks with `must()` instead of `std.debug.assert` (compiled out in ReleaseFast). Test in `src/audit_test.zig`.
- **2026-10-25** — New module: fast in-place sorting, ported from Rust 1.93.1's
  `core::slice::sort` — `unstable` (ipnsort, a drop-in for `std.sort.pdq`),
  `stable` / `stableBuffer` (driftsort, allocating like Rust or on caller
  scratch), `selectNth` (introselect, `O(n)` worst case), `asc` / `desc` /
  `bytesLess` comparators (byte strings eight bytes at a time). Verified
  against `std.sort.block` as the model (tests and the `SORT_FUZZ` driver,
  inputs against guard pages), with comparison counts identical to Rust's on
  the same input; a comparator that is not an order gets a permutation back.
