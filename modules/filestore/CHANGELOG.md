# filestore — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **FIX:** a cancel arriving inside `delete` or `eraseKind` could leave the `.expiry` sidecar (the next plain `putBytes` of the key then read as expired), and inside `putWithTTL` could leave the new deadline on the old record; a listing could drop an entry. Those steps now run to the end and the request stays pending.
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** killing tests from the 2026-11-25 whole-module mutation run, with an `std.Io` wrapper that counts fsyncs per durability level and injects cross-device renames, ENOSPC, a crash at the n-th rename and vanished entries.
- **2026-11-21** — **NEW (additive API):** `Store.iterateTyped`, `iterateTypedPrefix` and `TypedIterator(T)`: `listTyped` one record at a time (`next(arena)` returns the key and the parsed value; unparseable records are counted in `skipped`), so a kind of any size is walked with a per-record arena. `listTyped` now runs on it (same results).
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** `Clock.wall_clock` (duplicate-code pass) now reads `clock.realtimeNs()`, which saturates at the `i64` range exactly as the private `nsSinceEpoch` did; that helper and its test are removed (saturation is tested in `clock`). New dependency: `clock` (was std only).
- **2026-11-01** — **Added:** `Store.durability` (`.full` default = today's fsync of file + directory; `.data` = file only, diskv's strongest; `.none` = atomic, no fsync, diskv's `Write`) and `AtomicWriteOptions.sync_file`. **Fixed (independent review):** `importFile` refuses a non-regular source (`error.NotAFile`; a moved directory or symlink became an unreadable key); `casPutBytes` over an expired record drops the stale `.expiry` deadline (the bytes it reported written were invisible); `KeyIterator` stats DT_UNKNOWN entries; `openRecord` on a directory is `error.IsDir`. **Performance:** `tools/bench.zig` vs diskv v3.0.0, ref 0.06–1.00× (P2). The fuzz model draws the durability level and checks a successful CAS is readable.
- **2026-11-01** — **Added** (scope parity with diskv v3): `iterate`/`iteratePrefix` (`KeyIterator`), `listPrefix`, `has`, `eraseKind`, streaming `createTemp`/`commit`/`discardTemp`/`openRecord`, `importFile` (copy or move), `encodeKey`/`decodeKey` (any bytes as a key), `Store.file_permissions`/`dir_permissions` and `AtomicWriteOptions.permissions`. **Fixed:** `delete` on a never-created kind returns `false` instead of `error.FileNotFound` from the directory fsync. **Tests:** model-based fuzz harness `ops` (`FILESTORE_FUZZ`, every public op against an in-memory model; 1,200 driver runs clean). `list` now shares `KeyIterator`'s filter (unchanged results).
- **2026-10-31** — **CONSUMER-VISIBLE (additive):** `writeFileAtomic(io, dir, sub_path, bytes, .{ .sync_dir = true })` + `AtomicWriteOptions`: the temp + fsync + rename + directory-fsync sequence `Store` writes every record with, for a file at a path of the caller's choosing (asked for by the network-monitor consumer, whose own copy skipped the directory fsync). `Store` now goes through it; same files, same fsyncs. SPEC backlog entry closed.

- **2026-10-31** — **BEHAVIOURAL, not breaking:** no-panic sweep + blind review (§ GW). `list` skips names the API cannot address (fail `segmentSafe`), so one foreign file no longer fails `listTyped`/`sweep` for a whole kind; `putBytes`/`putManyBytes` above 64 MiB are `error.StreamTooLong` (what `getBytes` returns), before any I/O; `wallNow` saturates.


- **2026-10-04** — **Tests:** mutation run (23 schemata mutants, 22 killed, 1 race-only survivor
  documented in SPEC). One new test pins the 128-byte name edge, whole-batch validation in
  `putManyBytes`, `delete` clearing the expiry sidecar, a newline-terminated sidecar, `list`
  skipping subdirectories and the version seed. No code change.

- **2026-09-10** — **BEHAVIOURAL, not breaking:** A1 fix campaign, six findings
  from the 2026-09-04 audit. `delete` now `fsync`s its directory too (a
  deleted record could come back after a power loss — only `putBytes` synced
  before). `nextUniq`'s temp names now mix in the pid, so two *processes*
  `putBytes`-ing the same key concurrently no longer race identical temp
  paths (one used to lose with a misleading `error.FileNotFound` instead of
  the documented last-write-wins). `sweep` no longer creates a `.lock` file
  for every listed key up front — only for ones an unlocked pre-check says
  are actually expired, so a sweep over untouched-by-TTL keys leaves no
  litter. `putWithTTL` now writes the `.expiry` sidecar *before* the record
  (was: record first) — a crash between the two writes is fail-closed (no
  record) instead of fail-open (a record that silently never expires). New
  additive `Store.putManyBytes(kind, entries)`: one directory `fsync` for a
  whole batch instead of one per record. A corrupt `.expiry` sidecar
  (non-numeric, overflowing, empty) is now treated as "no TTL" instead of
  propagating a raw `parseInt` error out of `getBytes`/`get`/`listTyped`.
  See `A1/filestore.md`'s 2026-09-10 disposition for the measured
  before/after on each.
- **2026-09-03** — Drift re-audit. **Writes are now `fsync`ed: the temp before
  the rename, the directory after it.** The module described itself as a
  "DB-less **durable** keyed document store" with "crash safety by
  construction" and issued **no `fsync` at all** — measured on its own example
  with `strace`: 5 renames, 0 fsyncs. Temp-then-rename without those two syncs
  buys tear avoidance and nothing else: a reader never sees a half-written
  record, but after a power loss a `putBytes` that RETURNED can be missing
  entirely (the rename was never durable) or present over blocks that were
  never written. The word `fsync` appeared nowhere in the module, its SPEC or
  its README. The sibling `blobstore` — same shape, same store-a-file-then-
  rename — has fsynced its temp since its own audit ("durability: fsync before
  it becomes visible"); this module never followed. Re-measured after the fix:
  5 renames, **10 fsyncs**. ⚠ The directory `fsync` needs the directory
  re-opened with `.iterate = true`: std's default handle is `O_PATH`, which
  cannot be fsynced at all. That workaround is `kv`'s `FsStorage.vSyncDir`,
  reused rather than re-derived, and the existing suite pins it — dropping
  `.iterate` turns `zig build test-filestore` red.
- **2026-08-18** — New `Store.ttl: bool = true` option: set it `false` on a store that
  never calls `putWithTTL` to skip the `.expiry` sidecar probe on every `getBytes`
  (was unconditional — an extra syscall per get, doubling the cost of a
  `list`-then-`get` sweep for a store with no TTLs). `putWithTTL` now refuses with
  `error.TtlDisabled` on a `ttl = false` store instead of creating a sidecar that
  store's own `getBytes` would then never check — matches the shape of `blobstore`'s
  `refcount = false` -> `casDelete` -> `error.RefcountDisabled`. `sweep` is still
  unaffected by the flag either way. Remaining hazard, still reachable: `ttl = false`
  does not delete or ignore a *pre-existing* `.expiry` sidecar (one written while the
  store had `ttl = true`, or by a differently configured writer sharing the same
  `base`) — such a record keeps being served past its deadline instead of reported
  absent. Only opt out on a store certain to have no pre-existing TTL'd records.
- **2026-08-18** — `readExpiry` no longer reaches for `std.heap.page_allocator`: the
  `.expiry` sidecar read (capped at 32 bytes) now goes into a fixed stack buffer via a
  direct positional read, so the module never touches a hidden global allocator
  (CONVENTIONS.md §1.2).
- **2026-07-18** — Security audit: no findings.
- **2026-07-09** — New module: DB-less durable keyed document store — one
  atomically-written file per record + a typed-JSON convenience layer.
