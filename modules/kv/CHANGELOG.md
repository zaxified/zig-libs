# kv — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-29** — **ADDITIVE:** `Options.hash_key: ?keyedhash.Key = null`, the key the keydir hashes under; a key given is used as it is (`.random(io)` keeps the keydir on SipHash).
- **2026-12-29** — **Performance:** without `Options.hash_key` the keydir now hashes with `keyedhash.Key.aes()` (AES rounds where the processor has them, SipHash-1-3 elsewhere) instead of SipHash-1-3: `get_hit` 0.95 and `open_100k` 0.94 of the former time. The AES hash is keyed but promises less than SipHash (SPEC § "Keys chosen to collide").
- **2026-12-26** — **Added:** `Storage.mapShared` / `unmapShared`: the start of a file as writable memory shared between processes, for coordination beside byte locks. Optional vtable slots (Linux `FsStorage`, `SimStorage`); null elsewhere. `SimStorage.no_shared_memory` models a backend without.
- **2026-12-26** — **Added:** `Storage.lockByte`, `unlockByte`, `firstLockedByte`: one-byte advisory locks owned by the handle, shared or exclusive, waiting or not (`F_OFD_SETLK`; Linux `FsStorage` and `SimStorage`, elsewhere `error.LockUnsupported`). Optional vtable slots, so existing backends compile unchanged; `VTable.consistent` wants all three or none.
- **2026-12-25** — **FIX:** a task with a pending cancel (`Future.cancel`, `Group.cancel`, a time limit) failed a write of `FsStorage` with `error.Unexpected` and poisoned the `Db` for every user of it; reads answered `Unexpected` too. Every operation of the backend now runs with cancelation blocked and the request stays pending for the task. No API change.
- **2026-12-23** — **SECURITY, fix:** the keydir used `std`'s fixed-seed hash, so keys chosen to collide made `put`, `get` and the replay at `open` cost the square of the key count. It is now keyed SipHash (`keyedhash`, new dependency), the key drawn per store from `Storage.io`, or from addresses when the storage has none. A compaction or merge writes records in log order (data file, offset), not in hash order; the outputs of the same store are the same from run to run. No API change.
- **2026-12-11** — Added: `Options.preallocate` (default 0, off): reserve space ahead of the active data file and sync appends into it with a data-only sync; about 3x the durable puts per second on NVMe ext4 (`put_sync_100` 0.32x rosedb's time with 1 MiB, 1.0x without). The reservation is cut before a file is sealed and on `close`; after a crash `open` cuts it like any torn tail.

- **2026-11-21** — **BEHAVIOURAL, not breaking:** `FsStorage.allocate` answers `false` and `syncData` falls back to the full `sync` when the file has no kernel descriptor (`EBADF`, the files of a simulated `Io`); before they failed (`AccessDenied` / `Unexpected`). Real files are unaffected.
- **2026-11-19** — `Db.scanKeys(gpa, prefix, after, limit)` → `ScanPage` (`keys`, `more`, `last()`, `deinit`), new `ScanError`: a paged key listing whose memory per call is bounded by `limit`, resumable from the last key listed. The cursor is a key, so across pages a key live throughout is listed exactly once, in ascending order, never twice; keys put or deleted between pages follow the cursor (SPEC § "Paged key scan", compared with Redis `SCAN`, etcd/DynamoDB key paging, LevelDB/bbolt snapshots). Additive; `keys` and `iterator` unchanged. Tests: page boundaries, prefix/expiry, writes and deletes between pages, a compaction and a crash + reopen between pages, random stores against `keys`, an allocation-failure sweep.
- **2026-11-15** — Atomic batch hardening from the independent review: replay also verifies every inner record's own CRC (a forged inner record is refused with its envelope instead of opening and failing `get`/merge later); the second replay pass answers `Corrupt` instead of a safety panic if the file changed between the passes; SPEC states that an allocation failure inside a commit's rotation poisons the store.
- **2026-11-15** — **Atomic batch write.** `Db.batch()` → `Batch` with `put`, `putTtl`, `putExpiring`, `delete`, `commit`, `deinit`; new `Options.max_batch_bytes` (default 64 MiB; `error.BatchTooLarge` from `put`/`delete`, a new `BatchError` set — `MutateError` is unchanged). A batch is committed as one envelope record (new op 3, data-file format version 4: `key_len` 0, the value is a run of ordinary records, one CRC over all of it) by one append and one sync, and applied to the keydir under one exclusive lock: after a crash recovery has all of it or none of it, and a reader — also a read-only opener beside the writer — never sees half. A batch never straddles data files. **Compatibility:** files without batches open unchanged; the first commit into a store whose active file predates batches starts a new version-4 data file (a single-file store becomes a manifest store), and a build without this change refuses such a store (`Corrupt`: an unknown data-file version) instead of truncating at op 3 — do not downgrade a store that holds batches. `merge`/`compact` turn batched records into ordinary ones (no envelope in their output). `rotateLocked` takes the new file's version (private). Tests: 12 unit tests (torn at every cut, every flipped bit, forged CRC-valid envelopes, op 3 in a v1/v2 file, rotation, merge, expiry, readers, poison, OOM, one fsync), five fault-injection sweeps (every point × crash mode, `SyncPolicy.none`, rotations, merges) and VOPR runs with batch operations (recorded in the trace, replayed and shrunk as a unit; the `Replayer` no longer appends garbage to a manifest). Delta mutation over the new code, see SPEC.
- **2026-11-12** — **FIX (LOW):** A writer opening a manifest that lists a missing data file no longer creates that file empty before refusing with `error.Corrupt`: it probes with `.read_only` first, so a refused open leaves the directory as it found it (the missing file stays missing instead of turning into one with a bad header). Readers unchanged (`error.Busy` after their retries). Test: the refused open repeated, the manifest byte-identical. From the 2026-11-12 mutation run.

- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** `Prng.next` (duplicate-code pass) runs `std.Random.SplitMix64` (same constants, same sequence); a known-answer test pins the stream. The harness `splitmix` in `sim.zig` likewise.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private `clockNowMs` OS read behind `Clock.realtime` / `Clock.monotonic` (duplicate-code pass) is replaced by `clock.realtimeMs()` / `clock.monotonicNs()` ms (same truncation for non-negative values); `Clock` keeps its `i64` ms shape. New dependency: `clock` (was std only).
- **2026-10-29** — **Fix (no-panic sweep):** hostile or foreign files can no longer crash or exhaust `open`/`replay`/`compact`. A manifest whose `next_file_id` is past the id space (it collided with the manifest's own path: the first rotation truncated the manifest and overflowed) or whose active file is version 1 (`putExpiring` asserted) is `Corrupt`; file-id exhaustion in a rotation/merge returns `NoSpaceLeft` before touching anything. A hint whose per-entry expiry disagrees with its op (underflowed `expiring`, uncompactable store) is not trusted and the data file is replayed; a hint larger than twice its data file is not read at all (was up to a 4 GiB allocation). `replay` CRC-checks a record larger than the window in pieces before allocating its key (was a key-length-sized allocation from an unverified header). `FsStorage` answers a closed or out-of-range handle with `error.Unexpected` (was a null unwrap / index panic). Docs: handle contract, `close`/`Iterator` lifetime, the handle-table limit and poison on `max_file_size`.

- **2026-10-25** — **Grade 1.** `FsStorage.initMmap` (Linux): reads are lent out of a read-only shared mapping of each file (`Storage.preadRef`), mapped with room past its end so a growing log is not remapped per read; `get` reads a record in ONE access (a borrow, else one `pread` of the whole record) instead of three. `get_hit` 0.92× → 0.14× rosedb and 1.00× prologic/bitcask; `iterator` sorts its key snapshot with `pdq` and a word-wise compare (std's stable sort was 45 % of a scan): scan 0.89× → 0.17× rosedb. `bench-kv` now also times prologic/bitcask v1.0.2 and nutsdb v1.1.0 (`HintKeyAndRAMIdxMode`), the Bitcask-model field: fastest 1.13× (scan, prologic/bitcask). New `tools/lead_probe`: a read-only open beside a live writer (no one else in the field has one) and a garbage tail that never makes the store unopenable (rosedb panics in `Open`). **Fix:** `merge` read `Options.clock` with no expiring key (the clock contract says it does not). Audit: full review and mutation run (138 mutants), 27 tests added.

- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the `strRepeat` helper (the Zig 0.17 stand-in for `**`) builds its string with one `@splat` + `@bitCast` instead of a comptime loop, which Sema evaluated in O(n²) (http's test binary: 323 s → 13 s). Same bytes, faster compile.

- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.

- **2026-10-18** — Ported to Zig 0.17.0. `waitpid` status is `i32` (converted with `@bitCast` at the `reapBounded` boundary); enum `field_names`/`field_values` in a test.
- **2026-10-14** — Replay reads each data file through a 64 KiB window (one `pread` per window instead of three or more per record): `open` of a 100 000-key store 1.78× → 0.27× rosedb. New comparative benchmark `zig build bench-kv` against github.com/rosedblabs/rosedb/v2 v2.4.0 (`tools/bench.zig`, `tools/go_bench`): ref 0.27–1.01×. Scope now parity with Bitcask → **grade 2**. Found in passing: rosedb v2.4.0's `Options.Sync = true` does not fsync a `Put`.

- **2026-10-14** — Read-only open (S2 survey R5b, Bitcask `open/1`): `Options.read_only` opens a store another `Db` (any process) may be writing — no lock, nothing created, deleted, truncated or written; a mid-write tail is skipped, not cut; a file a concurrent merge deleted makes it re-read the manifest. `Db.refresh()` reloads the view. Mutations on a reader return `error.AccessDenied`. New `OpenError.Busy` (a reader that lost the race to a merging writer 16 times in a row).

- **2026-10-14** — `Db.iterator(gpa, prefix)` (S2 survey R6, Bitcask fold): a consistent snapshot of the live keys and their values in key order; the data files it points into are pinned, so merges and compactions meanwhile delete their names but keep them readable until `Iterator.deinit`. The single-file `compact` no longer rewrites its `DataFile` in place. **Fix:** `FsStorage` claims and releases handle-table slots under a lock — two threads opening at once could get the same slot (several `Db`s on one backend, or since this release one `Db`'s merge and its writer; caught by ThreadSanitizer).

- **2026-10-14** — Hint files (S2 survey R2, Bitcask): every merge output gets `<path>.<id>.hint` (keys, lengths, offsets, expiry — no values — plus the data length covered and a CRC-32); `open` applies a valid hint instead of reading the file's records and replays only what lies past it. Missing, torn or inconsistent hints are ignored (replay); `read_verify` still checks values at `get`. VOPR harness: a crash swallowed by the post-commit deletion of retired files now counts as the epoch's fault instead of failing the next read.

- **2026-10-14** — Partial, concurrent merge (S2 survey R3/R4): `Db.fileStats` (Bitcask `status`), `Db.mergePlan(gpa, MergeThresholds)` (Bitcask merge triggers/thresholds and defaults; `needs_merge`) and `Db.merge(ids)`, which rewrites only the given sealed files while writers and readers go on (only the final swap excludes them); deletion markers kept while an older unmerged file may hold the value, expired records turned into markers, outputs placed at the newest merged file's position. `compact` now also takes the merge lock. Crash sweep over partial merges, VOPR with random partial merges, a merger thread in the ThreadSanitizer stress test (which found and fixed an unlocked read of the active file's size by `fileStats`).

- **2026-10-14** — Multi-file log (S2 survey R3, Bitcask `max_file_size`): `Options.max_file_size` (default `default_max_file_size` = 2 GiB) seals the active data file and starts `<path>.<id>.data` before an append would cross it; a store that never reaches it is unchanged. The first rotation migrates the store: `<path>` becomes a manifest (format version 3) and the old file `<path>.0.data`. ⚠ An older build refuses a migrated store (`error.UnsupportedVersion`) — do not downgrade one. `compact` on a multi-file store merges every live record into new files and deletes the old ones. A bad record in a sealed file is refused (`error.Corrupt`); only the active file's torn tail is cut. Per-file live/dead accounting in `Db.DataFile`. Crash sweeps over rotation, migration and merge in all four modes, the no-sync sweep over rotations, a multi-file VOPR run (which found and fixed a merge cleanup that deleted files the new manifest already named).

- **2026-10-14** — Readers no longer wait for a writer's fsync (S2 survey R5, in-process half): `Db` now serializes writers with `lock` and guards the keydir with a new read-write lock taken exclusive only for the in-memory update, never across a write or fsync. Readers run in parallel and still never see a value before it is durable under the sync policy. Tests: a reader answered while a writer is parked in fsync; concurrent readers alongside puts/deletes/compactions on the real filesystem, clean under ThreadSanitizer. No API change.

- **2026-10-14** — Sync policy (S2 survey R1, Bitcask `sync_strategy`): `Options.sync: SyncPolicy` = `.always` (default, unchanged behaviour), `.none`, `.interval_ms`; `Options.sync_clock` (default new `Clock.monotonic`); `Db.sync()`. Under `.none`/`.interval_ms` a crash loses acknowledged writes back to the last barrier (`sync`, `compact`, `open`, interval sync) and recovers the state after a prefix of the writes; `close` syncs best-effort. Additive. New crash sweep over a `.none` workload in all four crash modes + unit tests; two mutants killed.

- **2026-10-11** — `Storage.tryLockShared` (`flock` `LOCK_SH`, non-blocking) behind a new optional vtable slot `tryLockShared` (default null → `error.LockUnsupported`), so no implementer has to change. `FsStorage` and `SimStorage` implement it (the sim models shared holders per handle, conversion both ways as `flock` does, release on close and on crash); the VOPR `FaultStorage` forwards it. For kvtree's read-only openers. Test: `sim: shared locks coexist and exclude an exclusive holder both ways`.

- **2026-10-11** — **FIX (test infrastructure):** `SimStorage.truncate` through an un-synced overwrite (with `allow_overwrite`) re-sliced the range's undo buffer to the cut, and the next `sync` or crash freed the shorter slice — an invalid free (`testing.allocator` panics; another allocator could be corrupted). The range is now clamped by its length only and undo restores `old[0..min(old.len, len)]`. Found by pagecache's model test; new test `sim: a truncate through an un-synced overwrite frees its undo buffer whole` (sync and crash paths), red with the old re-slice. Only `allow_overwrite` records undo buffers, so kv's own append-only tests never reached it; overwriting consumers' tests over `SimStorage` (pagecache) did.

- **2026-10-01** — `kv.Lock` (the `Db`'s lock: `std.Io.Mutex` when the storage has an `Io`,
  else a spinlock) is public, for wrappers that hold their own lock across `Db` calls
  (`sessions.KvStore`): `.{ .io = db.store.io }`.
- **2026-10-01** — **Fix: `Db` no longer spins on its lock under a fiber/evented `Io`.**
  A task suspended in `sync` while holding the spinlock was starved forever by a second task
  of the same thread spinning on it (found by the simio kv pilot). `Storage` gained
  `io: ?std.Io = null`, set by `FsStorage.storage()`; `Db` then locks with `std.Io.Mutex`.
  Io-less storages keep the spinlock. Additive: existing `Storage` literals still compile.
- **2026-09-30** — Key listing and per-key expiry (maturity task C9). `Db.keys(gpa, prefix)`:
  sorted copies of the live keys under a prefix (new `KeyList`). `Db.putExpiring(key, value,
  expires_at_ms)` / `Db.putTtl(key, value, ttl_ms)` / `Db.expiresAt(key) ?Expiry`: an expired key
  is absent to every read at once and dropped from memory and file by `open` and `compact`.
  Wall clock (`Options.clock`, default `CLOCK_REALTIME`, new `Clock`), read only while the store
  holds expiring keys. On-disk format **v2** (new op 2 with an `expires_at` field); a v1 store
  is upgraded by one compaction at its first expiring put, and stays v1 otherwise. ⚠ A build
  of `kv` older than this refuses a v2 file (`error.UnsupportedVersion`) — do not downgrade a
  store that has used expiry. A deleted key whose expiry had already passed still gets its
  tombstone, so a wall clock stepped back cannot revive it. Crash sweep over the upgrade and
  expiry workload in all four crash modes; mutation-checked (22 of 23 killed, the survivor
  equivalent to the CRC check).

- **2026-09-29** — `Storage.list(gpa, prefix)`: the backend's files under a prefix, sorted, as an
  owned `Storage.Listing`; `null` from a backend that cannot list (new optional
  `VTable.list`, default `null`). `FsStorage` and `SimStorage` implement it (the simulator lists
  its volatile namespace, a pure read). For recovery and tooling — `Db` never lists
  (requested by the ingest daemon's `seglog` manifest rebuild).

- **2026-09-28** — `Storage.OpenMode.create_new`: create the file or fail with the new
  `error.PathAlreadyExists` (`O_CREAT|O_EXCL`), atomically, never emptying an existing
  file. `SimStorage` models it (an un-synced name is taken until a crash loses it).
  ⚠ Implementers of `Storage` that switch on `OpenMode` must handle the new mode; the
  added error widens `Storage.Error`.
- **2026-09-27** — `Storage.allocate` (`fallocate`, returns `false` when the backend or
  filesystem cannot) and `Storage.syncData` (`fdatasync`, `sync` where absent): optional
  vtable slots defaulting to `null`, so no implementer has to change. `FsStorage` has
  both on Linux. `SimStorage` models reserved zeros: a write into them is not an
  overwrite for the tripwire, and is lost, torn or reordered by a crash like any
  un-synced write although it did not grow the file. Measured: appends into reserved
  space + `fdatasync` 2.7× the rate of growing the file (ext4, NVMe).
- **2026-09-22** — `Storage.OpenMode.read_only`: open an existing file for reading
  only — never created (`error.FileNotFound`), emptied or written (`writeAll`/`truncate`
  → `error.AccessDenied`, refused by the backend). ⚠ Implementers of `Storage` must
  switch on `OpenMode` exhaustively; `mode == .create_truncate` would treat the new
  mode as `open_or_create` and create the file a reader expected to find.
- **2026-08-11** — Security audit: four findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Modeled on Bitcask
  (Go) (design reference, not a test anchor).
- **2026-07-04** — New module: Crash-consistent embedded KV store (Bitcask-style log +
  randomized seeded VOPR: model-checked crash recovery across fuzzed fault schedules).
