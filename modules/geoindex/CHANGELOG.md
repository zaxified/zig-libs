# geoindex — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — No behaviour change: the doc comments of `format.Header.encode` and `fanout` state the contracts.
- **2026-12-22** — **Behaviour change (no-panic sweep):** `Frozen.bbox`, `within` and `knn` return `error.Corrupt` for a buffer whose internal nodes do not tile the region above the leaves (two nodes naming the same children), which used to cost quadratic work per query and return duplicates; builder output is unaffected. `knnScratchLen` no longer traps on a header `fanout` of 0 (or on a huge `k` / `item_count`): it saturates. Delta mutation 14/16 killed, 2 equivalent.
- **2026-12-16** — **Doc fix:** `knnScratchLen` is a working size, not the safe upper bound its doc and the README promised: a query inside a dense regular grid can need more and gets `error.ScratchTooSmall` (as before, never an over-read). `item_count` entries always suffice; a test pins a counterexample. Formula and behaviour unchanged.
- **2026-12-16** — Whole-module mutation run (327/359, 29 equivalent or unobservable, 3 open) with 20 new tests; no behaviour change.
- **2026-11-21** — **Behaviour change, source-breaking:** rectangle items, great-circle distance, an antimeridian-aware planar metric. `Builder.addBox` indexes a rectangle (same 39-byte leaf record with its own box; header `flags` bit 0 marks a file that has one); `bbox`, `knn` and `within` handle them. `QueryOptions.metric` (`.planar` default, `.great_circle`: haversine, radius and `dist2` in metres). `Match`, `Neighbor` and `HeapEntry` gain `max_lat` / `max_lon` (code that builds one of these needs the fields; `Match.isPoint()`, `Neighbor.dist()` added), `BuildError` gains `InvertedBox` (an exhaustive `switch` needs the new prong). **Behaviour change:** `knn` and `within` in the planar metric measure the longitude difference the short way round the antimeridian (before: the raw difference, so 179.9° and -179.9° were 359.8° apart); results for queries and points within 180° of each other in longitude are bit-identical. `Builder.fanout` is clamped to 2..65535 at `freeze` (0 and 1 used to divide by zero or loop).

- **2026-11-16** — **BEHAVIOUR CHANGE:** `Frozen.bbox` with `min_lon > max_lon` now answers the antimeridian-wrapping rectangle (`[min_lon, 180] ∪ [-180, max_lon]`, two disjoint passes: no duplicates, shared output buffer, visit budget and filter, capacity/budget statuses preserved); it used to match nothing. Non-wrapping queries are unchanged. `within`/kNN stay raw-longitude (they take no rectangle). Tests against a brute-force scan incl. lon = ±180 exactly.
- **2026-11-16** — **New:** `Frozen.within(lat, lon, radius, out, opts)` radius query (kdbush `within`; radius in the kNN equirectangular ranking metric, degrees, not metres) and `QueryOptions.filter` (`Filter{ctx, func}` predicate applied during `bbox`/`within`/`knn`, so kNN still returns k passing points). Additive; tests against a brute-force scan.


- **2026-10-18** — Ported to Zig 0.17.0: comptime `strRepeat` branch quota scaled with length.
- **2026-10-10** — tests: deterministic fuzz driver `GEOINDEX_FUZZ` over the existing harnesses (frozen-buffer loader + queries on corpus-damaged bytes, and header/body re-sealed mutations of a valid index); reach labels count real outcomes. No code or API change.
- **2026-10-05** — Mutation run: 30 of 34 killed, 4 equivalent; 8 tests added
  (header region/root/empty-index edges, `Nodes.at` at `count` and one byte
  short, reserved flag bits, exact bbox budget, `StackOverflow`, empty `out`,
  kNN budget). No code change.
- **2026-09-07** — **Tests:** both fuzz harnesses were dead, the mutation one
  twice. `fuzzRandom` filled a buffer with `smith.bytes` and then drew the
  length with `valueRangeAtMost(u16, 0, buf.len)`; a ranged `Smith` draw reads
  eight octets as a little-endian u64 and returns the range MINIMUM when fewer
  remain, so `Frozen.load` got an empty slice on every iteration, and with no
  corpus that was the only input it ever ran. `fuzzMutated` drew its flip count
  with `valueRangeAtMost(u8, 0, 16)` as the FIRST draw, so the count was **0**
  and it re-loaded the pristine index every time. ⭐ And fixing the count alone
  buys nothing: the 40-octet header carries a CRC-32 over `[0..36)`, so any
  blind flip in it returns `error.HeaderCorrupt` and the R-tree descent is never
  entered — a byte-flipping harness over a CRC-gated format measures the
  rejection path and nothing else. The mutation script now carries a re-seal bit
  that recomputes `header_crc` (and optionally `body_crc`) after the flips,
  which is what an attacker shipping a crafted index does, and is what makes a
  damaged `root_index` / `node_count` / `node_bytes` reach the bounds-checked
  walk. Both harnesses take one `smith.slice` draw and carry a corpus (14 whole
  frozen buffers with correctly computed CRCs, 11 mutation scripts). Measured:
  0 octets mutated and 0 damaged buffers loaded before; 25 octets changed, 4
  damaged buffers past `Header.load` into the descent, 5 refused, 2 accepted by
  `loadVerified` after. `Frozen.loadVerified` is now exercised too.

- **2026-08-06** — Security audit: no findings. Modeled on Flatbush (mourner/flatbush,
  design reference) (design reference, not a test anchor).
- **2026-07-24** — New module: Static spatial index for bbox + nearest-neighbour queries
  over a large fixed geo-point set — DoS-bounded, frozen zero-copy.
