# fuzzysearch — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — Fix: the doc comments of `SearchOptions.max_visited` and `Frozen.search` state the per-node cost on a crafted buffer and the stack a search needs.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** killing tests from the 2026-11-25 whole-module mutation run (UTF-8 shapes, codepoint distance, prefix search limits).
- **2026-11-21** — **Additive (pub error set unchanged, `SearchOptions` gains a field):** `Frozen.searchPrefix` (keys with a prefix within `k` edits of the query, for typeahead), `SearchOptions.unit` (`.byte` default, `.codepoint`: an edit is a Unicode scalar value), `search.Unit` / `fuzzysearch.Unit` and `osaDistanceCodepoints`. Defaults leave every existing call unchanged. Tests: differential searches of both against brute-force OSA over both trie formats, including malformed UTF-8.
- **2026-10-18** — Ported to Zig 0.17.0. comptime `strRepeat` helper: larger `@setEvalBranchQuota` (0.17 counts more branches per iteration).
- **2026-10-10** — tests: deterministic fuzz driver `FUZZYSEARCH_FUZZ` over the existing harnesses (frozen-buffer loader + search on corpus-damaged bytes, and re-sealed mutations of a valid index); reach labels count real outcomes. No code or API change.
- **2026-10-04** — Tests: first mutation run (43 mutants, 41 killed, 2 equivalent); added tests for the inclusive limits (`max_query_len`, `max_k`), a key exactly filling its `key_buf` share, the `max_visited` budget boundary, k=0 pruning work, and `osaDistance` at `max_ref_len`.

- **2026-10-04** — **Reads `trie` format version 2** (path-compressed, now
  `trie`'s default): the Levenshtein walk extends one DP row per byte of each
  edge's `label ++ tail` and may prune in the middle of an edge; the root comes
  from `trie.Frozen.rootNode`. Results are unchanged — the differential against
  brute-force OSA runs on both formats. `freezeFromPairsWith` / `FreezeOptions`
  are re-exported. Tests that decode v1 nodes by hand, and the fuzz seeds that
  name v1 header offsets, now build version 1 explicitly.

- **2026-09-07** — **Tests:** both fuzz harnesses were dead, the mutation one
  twice. `fuzzRandom` filled a buffer with `smith.bytes` and then drew the
  length with `valueRangeAtMost(u16, 0, buf.len)`; a ranged `Smith` draw reads
  eight octets as a little-endian u64 and returns the range MINIMUM when fewer
  remain, so `Frozen.load` got an empty slice on every iteration, and with no
  corpus that was the only input it ever ran. `fuzzMutated` drew its flip count
  with `valueRangeAtMost(u8, 0, 12)` as the FIRST draw, so the count was **0**
  and it re-loaded the pristine index every time — the comment claiming the
  fuzzer "spends its time past the magic/CRC gate, deep in node traversal" was
  false when written. ⭐ And fixing the count alone buys nothing: the `"ZTR1"`
  header carries a CRC-32 over `[0..32)`, so any blind flip in the 36-octet
  header returns `error.HeaderCorrupt` and the Levenshtein walk is never
  entered. The mutation script now carries a re-seal bit that recomputes
  `header_crc` (and optionally `body_crc`) after the flips. Both harnesses take
  one `smith.slice` draw and carry a corpus (11 whole frozen buffers with
  correctly computed CRCs, 11 mutation scripts). Measured: 0 octets mutated and
  0 damaged buffers loaded before; 23 octets changed, 5 damaged buffers past
  `Header.load` into the walk, 4 refused, 2 accepted by `loadVerified` after.

- **2026-08-06** — Security audit: no findings. Modeled on Hanov trie+DP / Lucene
  `FuzzyQuery` / Schulz–Mihov (design reference, not a test anchor).
- **2026-07-24** — New module: Bounded-edit-distance typo-tolerant lookup over a static
  string set — DoS-bounded, the typo-tolerant sibling of `trie`.
