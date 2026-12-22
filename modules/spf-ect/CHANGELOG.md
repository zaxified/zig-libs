# spf-ect — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-22** — **Fix (BEHAVIOURAL):** node identifiers outside the graph no longer index
  past the tables. `shortestPathTree`, `ectTree`, `disjointTrees` and `shortestPath` with a root
  outside the graph return a tree in which nothing is reachable; `Tree.distanceTo` returns
  `unreachable_dist`, `reachable` false, `Graph.neighbors` an empty slice; `Ect.key` of a node
  without a `BridgeID` is the highest key (`maxInt(u64)`). No signature changed.
- **2026-12-11** — **ADDED (additive):** the 16 IEEE 802.1aq ECT-ALGORITHMs (RFC 6329 §11–12): `Ect` (`fromAlgorithm`, `key`), `ect_masks`, `ect_algorithm_first`/`_last`, `compareEct`, `ectTree`, `ectPath`, `EctTreeError`. Fewest hops, then the lowest masked BridgeID; RFC 6329 Figure 2 reproduced, brute force against §11 for all 16 masks.
- **2026-10-05** — Mutation run: 29 of 33 killed, 4 equivalent; 4 tests added (`addEdge`
  rollback, edge key before forward order, `comparePaths` ≡ `comparePathsAlloc` on
  arbitrary sequences, `comparePathsDisjoint` overlap key). No code change.
- **2026-07-19** — Security audit: four findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this).
- **2026-07-15** — New module: Deterministic symmetric shortest-path (Dijkstra) with a
  reversal-invariant ECT tie-break (`path(A→B) == reverse(path(B→A))`, RFC 6329 idea
  generalized) + maximally-disjoint second tree (PRP mode).
