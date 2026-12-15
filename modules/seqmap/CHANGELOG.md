# seqmap — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-15** — Tests: whole-module mutation run (27 mutants, 25 killed, 2 eq); two tests added (`clear` over the last id, `init` over a dirty allocator); no source change.
- **2026-10-04** — Tests: first mutation run (17 mutants, 17 killed by the existing tests; no test or
  source change).
- **2026-07-19** — Security audit: one finding fixed (part of the collection-wide audit;
  the root changelog records no further detail than this). Modeled on fping `seqmap.c`
  (design reference, not a test anchor).
- **2026-07-04** — New module: Fixed 65 536-slot 16-bit request/reply correlation map,
  O(1).
