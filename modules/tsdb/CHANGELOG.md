# tsdb — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **SECURITY, fix:** the series-id cache, the new-series set of a batch and the label listings were hashed with `std`'s fixed seed, so series names or label values chosen to collide made ingest and listing cost the square of their number. They are keyed SipHash now (`keyedhash`, new dependency). No API change.
- **2026-11-21** — **Behaviour change (contract):** `Db` is thread-safe (`meta.concurrency` `.threadsafe`, was `.single_owner`): one internal `kvtree.Lock` serialises every public call and every `Range` / `SeriesIterator` `next` / `deinit`. `Db` gains a `lock` field (set by `init` / `initOptions`) and `Range` / `SeriesIterator` a `lock` pointer, so a `Db` must not be moved once shared; a tree shared with other users is still the caller's to guard. **API addition:** `Db.findSeriesAcrossNames(matchers)` (every series of any metric name matching the matchers, the metric name as a `__name__` matcher; `Db.name_label`), one reverse-index scan.
- **2026-11-21** — **API addition:** `Db.deleteRangeChunked(series, from, to, opts)` (`DeleteRangeOptions`, `DeleteRangeResult`): `deleteRange` in steps of about `chunk_points` samples, each its own transaction, so memory is one chunk (not atomic as a whole; a prefix of the window is gone after an interruption, and a second call finishes). **Behaviour change:** `sweepToBudget` commits every `chunk_deletes` inside its pop loop, so its memory no longer grows with `max_deletes` (an error after the first chunk now leaves earlier chunks committed, as an interruption always did).
- **2026-10-30** — **CONSUMER-VISIBLE:** `chunk_deletes` / `chunk_examines` of 0 now mean the default (before: an endless loop in `sweepToBudget`, one commit per key elsewhere); `deleteSeries` deletes a block whose header does not decode (counted as 0 samples) instead of failing on it; a retention chunk ends once its kept samples reach `chunk_deletes` (peak memory was up to ~256 MB). **Fixes (no-panic sweep + blind review, § GN):** a persisted series counter at `maxInt` → `CorruptIndex`; a stored series id 0 in a mixed `seriesIds` batch; caller asserts in `seriesIds`/`deleteSeries`/`compact`/`chunk.Writer`/`chunk.Reader.rebind` → total or checked panic; `canonicalize` refuses an over-long label list before copying and sorting it, `parseCanonical` before allocating; with `max_series`, the series count stays valid across this `Db`'s own commits (creating S series between appends rescanned the index S times). New diagnostic field `Db.series_recounts`.

- **2026-10-20** — `Db.seriesIds(specs, out)`: resolve many series at once, registering the missing ones in
  ONE transaction (a first scrape of 1000 new series was 1000 commits of two fsyncs each); duplicates share
  an id, all or nothing under `max_series`. `zig build bench-tsdb` (`tools/bench.zig` + `tools/tsink_bench`,
  Rust, tsink 0.10.2 with WAL fsync per append): 0.28–0.58×. Card: grade 3 → 2 (scope parity, P2).
- **2026-10-20** — S2 batch (survey 2026-10-20): `maintain(now, Policy)` (sweep + compact + byte budget in
  one call — neither consumer ran `compact`, so both stored raw 25 B/sample); `Db.initOptions` with
  `max_series` (`error.TooManySeries`) and a bounded series cache; `metricNames`/`labelNames`/
  `labelValues`; Prometheus-style `Matcher` (`eq`/`neq`/`re`/`nre`, anchored, a missing label reads as
  `""`) via `findSeriesMatching` — **new dependency `regex`**; `deleteRange(series, from, to)` (straddling
  blocks re-encoded, one transaction, crash-swept in all four modes); `aggregate` (min/max/sum/count/
  last/avg per bucket, allocation-free). **Source-breaking** only for an exhaustive `switch` over
  `tsdb.Error` (`TooManySeries`, `InvalidRegex`, `InvalidAggregate`); the terminal-UI consumer and the analytics consumer have none.
- **2026-10-17** — Perf: `range` on a store that holds no compacted block opens no block cursor (it seeked one per call: 1.37× task-clock on small scans of a never-compacted the terminal-UI consumer store). Keyed on the kvtree version, so a compact by any `Db` over the same tree is seen at the next `range`. `Range.bcur` is now optional (`?kvtree.Cursor`) — only code reaching into that field notices.
- **2026-10-09** — tests: deterministic fuzz driver `TSDB_FUZZ` over the existing harnesses.

- **2026-10-04** — ADDED, no format break: sample compression and series deletion (survey
  2026-09-30 gaps). `Db.compact(before, opts)` packs raw samples below a horizon into
  Gorilla blocks (`chunk.zig`: delta-of-delta timestamps, XOR'd values, ≤ 1024 samples / 1 KiB)
  under a new key partition `0x05` keyed by each block's LAST timestamp; `range` merges raw and
  block samples (raw shadows a block sample with the same timestamp); `sweep` deletes expired
  blocks and rewrites the one straddling the cutoff; `liveSize` counts block bytes;
  `sweepToBudget` deletes whole blocks oldest-first (its `max_deletes` counts samples and may be
  passed by less than one block). `Db.deleteSeries(id, opts)`. Measured on a copy of
  the terminal-UI consumer's history: 9.2× less live data. Stores written earlier need no migration (their samples
  stay raw until compacted). ⚠ Downgrade hazard: an OLDER tsdb opening a store that has been
  compacted does not see the `0x05` blocks — their samples are missing from its reads and never
  expire. Behaviour note: `SweepToBudgetResult.after` is now `before` minus the
  deleted entries' bytes (it was `deleted × 25`, the same thing while every entry was a point).

- **2026-09-28** — Retention now bounds the file: with kvtree dropping emptied leaves (same day),
  appending and sweeping at the same rate reaches a steady file size instead of growing ~60 KiB
  per 1000 points. No tsdb code change; README/SPEC corrected and a test pins the steady size.
- **2026-09-28** — Series listing, multi-series batches, a size budget — requested by the terminal-UI consumer
  (2026-09-27), which worked around all three in `src/diskhist.zig` (each marked `zig-libs
  request: tsdb — …`; the new API lets that workaround be deleted). New: `Db.seriesIterator()`
  (every registered series, id order, id + parsed `Descriptor`, replacing a walk of ids `1, 2,
  3, …` that only worked because ids happen to be dense today) and `Db.findSeries(name, filter)`
  (a bounded name-prefix range scan over the forward index, filtered by a label SUPERSET check —
  covers "I know the metric but not every label value" without decoding every series in the
  store); both return the new `SeriesIterator`/`SeriesEntry` (MVCC-snapshotted like `Range`, each
  entry fully owned so it survives past the next `next()` call). `Db.appendBatch([]const
  SeriesBatch{ series, points })`: every series in one kvtree transaction — a CONSTANT number of
  commits (and therefore fsyncs) regardless of how many series are batched, not one per series;
  a crash or an error partway through leaves every series in the batch untouched, verified both
  by a `FailingAllocator` failure and a `kv.SimStorage` crash sweep. `Db.liveSize()` (exact
  point-data byte count — every point is fixed-width, so this needs no estimate) and
  `Db.sweepToBudget(max_bytes, opts)` (deletes the globally OLDEST points, by timestamp across
  every series — not by key order, which sorts series-major — via a k-way merge over per-series
  candidates, not a full-store rescan). kvtree exposes no compaction/vacuum and never shrinks its
  file, so `sweepToBudget` is explicitly a budget on LIVE data, never on file size — see SPEC.md
  §5a for the full design, including `sweepToBudget`'s narrower (non-resumable) crash-safety
  compared to `sweep`'s. Purely additive — no existing type, field, or behavior changed.

- **2026-09-07** — Test-only, no production change: both fuzz targets ran one input.
  `fuzzParseCanonical` and `fuzzDecodePointKey` each opened `smith.bytes(&buf)` and then
  drew a length with `smith.valueRangeAtMost`; a ranged `Smith` draw reads eight octets as
  a little-endian `u64` and returns the range MINIMUM when fewer than eight remain, and
  `bytes` had already eaten them - so `len` was **0** every round, `parseCanonical` failed
  at its first `takeLenPrefixed`, and `decodePointKey` never saw a key of the one length it
  accepts. Neither had a corpus either. Both now draw with one `smith.slice(&buf)`. The
  descriptor corpus is built from `canonicalize`, the module's own encoder (a canonical
  descriptor is a nest of length prefixes that all have to agree with the bytes behind
  them, which arbitrary octets essentially never spell), and includes the frame this
  decoder's shape invites: a `count` claiming 65535 labels over a two-label frame, which
  must not be committed to by `gpa.alloc(Label, count)`. Measured by the two new `corpus:`
  guards: descriptors 8 non-empty seeds, 3 accepted, **3 labels decoded**; point keys 6
  non-empty, 3 decoded, **3 round-tripping** back to their own series and timestamp. The
  label count is pinned rather than `accepted > 0` because a `count = 0` descriptor is
  accepted while walking no label at all.

- **2026-08-18** — Portability fix (`check-portable`): same defect and fix as
  `kvtree`'s 2026-08-18 entry — two crash-injection tests mixed a `usize` `crash_at`
  directly with the splitmix64-style `0x9e3779b97f4a7c15` constant feeding
  `SimStorage.reorder_seed` (`u64`), which doesn't fit `usize` on a 32-bit target.
  Widened `crash_at` to `u64` for the mixing expression rather than truncating the
  constant. Compile-only, identical produced seed on every target that already built.
  Verified: `zig build portable-tsdb` and `zig build test-tsdb --summary all` (32/32)
  both green.
- **2026-08-06** — Security audit: five findings fixed, one documented as accepted (not
  defects) — part of the collection-wide audit. Modeled on Prometheus TSDB / OpenTSDB /
  InfluxDB TSM (design ref), over `kvtree` (design reference, not a test anchor).
- **2026-07-30** — New module: time-series persistence over `kvtree` — series identity,
  append, streaming range scans, retention by age. Filed as a layer over
  `kv`; that premise was wrong and was not followed. `kv` is a Bitcask log
  with an unordered keydir and no cursor, and a time series is nothing but
  ordered range scans, so `kvtree`'s COW B-tree (ordered `seek`/`next`,
  MVCC snapshots, multi-key ACID) is the substrate instead. The module's
  foundation is one identity — byte-lexicographic order over an encoded
  key equals logical `(series, timestamp)` order — which forces
  fixed-width big-endian fields and a flipped sign bit so pre-epoch
  timestamps sort below the epoch; it is asserted as a property over
  random + boundary pairs rather than round-tripped, because the strongest
  codec bug (little-endian on *both* sides) round-trips perfectly and only
  an ordering assertion sees it. Series ids come from an
  order-independent, length-prefixed (hence injective) canonicalisation of
  `(name, labels)`, allocated with their forward index, reverse index and
  counter in one transaction. Ranges are half-open `[from, to)` and
  stream. Retention runs as bounded chunks, each ONE transaction that both
  deletes ≤ N points and advances the durable resume position — so an
  interrupted sweep is consistent, re-runnable to the same end state, and
  never leaves the position ahead of the deletions it implies; a changed
  cutoff restarts rather than resumes. v1 deliberately excludes sample
  compression, rollups, a query language and aggregation (`SPEC.md` §9).
