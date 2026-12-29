// SPDX-License-Identifier: MIT

//! kv — embedded, crash-consistent key-value store (Bitcask-style log).
//!
//! Append-only data files of length-prefixed, CRC-checked records
//! (`put` / `del`) — one file until it reaches `Options.max_file_size`, then
//! sealed files plus an active one listed by a manifest — and an in-memory
//! **keydir** mapping each live key to the file and offset of its latest
//! record. `open` replays the log to rebuild the keydir;
//! `get` reads the value back from the file (re-verifying the record CRC by
//! default — corrupt data is *never* served). `compact` rewrites live entries
//! into a fresh file and swaps it in atomically (temp + fsync + rename + dir
//! fsync) — a crash at any point mid-compaction leaves the old file intact.
//!
//! **Durability contract (honest version):** under the default
//! `SyncPolicy.always`, `put`/`delete` return only after
//! the record has been written *and* `fsync` has returned, so an acknowledged
//! write survives an OS crash or power loss — to the extent the platform's
//! `fsync` actually flushes to stable media (consumer drives with volatile
//! write caches and lying hypervisors can still betray you; that is below
//! this library). A torn trailing record (partial write / bad CRC at the
//! tail) is detected on `open` and the file is truncated back to the last
//! good record: committed data survives, a half-written tail is discarded.
//! After ANY storage-write error the store is **poisoned** (fail-stop):
//! mutations are refused, because a failed `fsync` leaves the page cache in
//! an undefined state (the "fsyncgate" lesson) — reopen to recover. Reads
//! stay available on a poisoned store (the keydir still describes the last
//! consistent state). Under `SyncPolicy.none` / `.interval_ms` an acknowledged
//! write is durable from the next barrier (`sync`, `compact`, `open`, an
//! interval sync); a crash before it recovers the state after some prefix of
//! the writes.
//!
//! Corruption policy: replay stops at the FIRST bad record (torn or CRC
//! mismatch) and truncates there. For a genuine torn tail this is exact
//! recovery; for mid-file media corruption it also discards every later
//! record — v0 trades that (rare, media-level) case for a simple, provable
//! invariant: **every record `open` replays is CRC-valid** (a hinted merge
//! output is not replayed: its records are checked when read instead).
//!
//! **Concurrency:** writers are serialized by one lock (`Db.lock`) held for
//! their whole duration, fsync included; readers take a read-write lock
//! (`Db.rw`) shared, and a writer takes it exclusive only for its in-memory
//! keydir update — never across a write or an fsync. Readers therefore run in
//! parallel, are never held up by a disk flush, and never see a value before
//! the sync policy made it durable. Over a storage with an `Io` (`FsStorage`)
//! both are `std.Io` locks, so a waiting task yields to the `Io` (required
//! under an `Io` that runs several tasks on one thread: a spinning waiter
//! would starve a holder suspended in `fsync` forever); over an io-less
//! storage they spin.
//!
//! **Cross-process exclusion (on by default):** `open` takes an exclusive
//! ADVISORY lock (`flock(2)`, non-blocking) on a sidecar `<path>.lock` and
//! holds it until `close`. A second opener — another process, or a second
//! `Db` in this one — gets `error.Locked` instead of silently becoming a
//! second writer over the same append-only log. Opt out with
//! `Options.lock = .none`. See `Storage.tryLockExclusive` for the full
//! contract (why `flock` and not `fcntl`, what `fork` does, and why NFS is
//! explicitly not promised).
//!
//! **The Storage seam:** every storage side effect (write / fsync / truncate
//! / rename / delete / dir-fsync) goes through the injectable `Storage`
//! interface. Production uses `FsStorage` (std.Io filesystem); tests use
//! `SimStorage` (`sim.zig`), a deterministic in-memory fault simulator that
//! can crash the "machine" at every single injection point — the bounded
//! mini-VOPR sweep in `fault_test.zig` is the module's reliability argument.
//!
//! **Key expiry** (`putExpiring`/`putTtl`): an expired key is absent to every
//! read at once; `open` and `compact` drop it from memory and file. Wall clock
//! (`Options.clock`), read only while expiring keys exist. Format v2, reached by
//! one compaction at the first expiring put — see SPEC § "Key expiry".
//!
//! Future phases (deliberately NOT in v0): full randomized VOPR at scale,
//! immutable/MVCC on-disk structure (HAMT/B-tree) with lockless readers,
//! ordered/ranged scans, transactions/batches, secondary indexes, automatic
//! compaction thresholds, in-memory value cache (compose with `ramcache`),
//! shared/reader locks (the store is single-writer, so the cross-process
//! lock is exclusive-only). The v0 keydir is an unordered hash map.

const std = @import("std");
const keyedhash = @import("keyedhash");
const clock_lib = @import("clock");
const Allocator = std.mem.Allocator;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Crash-consistent embedded KV store, Bitcask-style log, with randomized fuzz-tested crash recovery.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any, // all I/O via std.Io through the Storage seam
    .role = .both, // embedded read+write store
    // Internally synchronized: writers serialized, readers shared and never
    // blocked by a writer's fsync — see the module doc.
    .concurrency = .threadsafe,
    .model_after = "Bitcask / LMDB / xitdb; reliability = TigerBeetle VOPR",
    .deps = .{ "clock", "keyedhash" }, // std + clock
};

pub const SimStorage = @import("sim.zig").SimStorage;
pub const CrashMode = @import("sim.zig").CrashMode;

/// `Db`'s writer lock: `std.Io.Mutex` when the storage has an `Io` (see
/// `Storage.io`), else a spinlock (std SmpAllocator pattern; Zig 0.16 std has
/// no io-less blocking mutex).
/// Public for wrappers that hold their own lock across `Db` calls
/// (`sessions.KvStore`): `.{ .io = db.store.io }` gives them the same choice.
pub const Lock = struct {
    io: ?std.Io,
    spin: std.atomic.Mutex = .unlocked,
    mutex: std.Io.Mutex = .init,

    pub fn acquire(l: *Lock) void {
        if (l.io) |io| return l.mutex.lockUncancelable(io);
        while (!l.spin.tryLock()) std.atomic.spinLoopHint();
    }

    pub fn release(l: *Lock) void {
        if (l.io) |io| l.mutex.unlock(io) else l.spin.unlock();
    }
};

/// `Db`'s keydir lock: readers shared, the keydir update exclusive. Like
/// `Lock`, an `std.Io.RwLock` over a storage with an `Io`, else a spin lock —
/// writer-preferring (a waiting writer stops new readers), so a stream of
/// readers cannot starve the writer.
const RwLock = struct {
    io: ?std.Io,
    rw: std.Io.RwLock = .init,
    /// Spin form: bit 31 = a writer holds or waits, low bits = readers.
    state: std.atomic.Value(u32) = .init(0),

    const writer_bit: u32 = 1 << 31;

    fn lockShared(l: *RwLock) void {
        if (l.io) |io| return l.rw.lockSharedUncancelable(io);
        while (true) {
            const s = l.state.load(.monotonic);
            if (s & writer_bit == 0 and l.state.cmpxchgWeak(s, s + 1, .acquire, .monotonic) == null) return;
            std.atomic.spinLoopHint();
        }
    }

    fn unlockShared(l: *RwLock) void {
        if (l.io) |io| return l.rw.unlockShared(io);
        _ = l.state.fetchSub(1, .release);
    }

    fn lock(l: *RwLock) void {
        if (l.io) |io| return l.rw.lockUncancelable(io);
        // Claim the writer bit (one writer at a time), then wait out the
        // readers already inside.
        while (l.state.fetchOr(writer_bit, .acquire) & writer_bit != 0) std.atomic.spinLoopHint();
        while (l.state.load(.acquire) != writer_bit) std.atomic.spinLoopHint();
    }

    fn unlock(l: *RwLock) void {
        if (l.io) |io| return l.rw.unlock(io);
        l.state.store(0, .release);
    }
};

// ── on-disk format ───────────────────────────────────────────────────────────
//
// File header (8 bytes):        Record (13 [+ 8] + key_len + value_len bytes):
//   [0..4)  magic "ZKVL"          [0..4)   crc32 (IEEE) over bytes [4..end)
//   [4..8)  version u32 LE        [4]      op: 0 = put, 1 = del, 2 = put with expiry
//           1 = ops 0 and 1       [5..9)   key_len   u32 LE
//           2 = also op 2         [9..13)  value_len u32 LE (0 for del)
//           4 = also op 3 (batch envelope: key_len 0, the value is a run of
//               ordinary records, one CRC over all of it; SPEC § "Atomic batch")
//                                 op 2 only: [13..21) expires_at i64 LE (ms since
//                                            the Unix epoch, never `no_expiry`)
//                                 then key bytes, then value bytes
//
// A store stays at version 1 until its first expiring put, which upgrades it by
// compaction (the atomic rewrite, never an in-place header write). A reader that
// knows only version 1 refuses a version-2 file (`UnsupportedVersion`) instead of
// meeting op 2 mid-log, taking it for a torn record and truncating live data.

const file_magic = "ZKVL";
const version_plain: u32 = 1;
const version_expiry: u32 = 2;
/// Also op 3, the atomic batch envelope (SPEC § "Atomic batch"). The number
/// follows the manifest's 3 in the order the formats were added; a data file
/// of version 4 is never a manifest.
const version_batch: u32 = 4;
/// The multi-file store's manifest at `<path>` (see SPEC § "Multi-file log").
/// Carries the data-file magic on purpose: a build that knows only versions
/// 1–2 refuses it with `UnsupportedVersion` instead of taking it for a data
/// file and silently missing every record in the other files.
const version_manifest: u32 = 3;
const header_len = 8;
/// `DataFile.id` of a single-file (version 1/2) store's data file, which is
/// `<path>` itself. A migrated store calls that file id 0, `<path>.0.data`.
const legacy_id: u32 = std.math.maxInt(u32);
/// Largest `next_file_id` a store may hold: file ids stay below `legacy_id`
/// (that id names the manifest's own path), so `id + 1` never reaches it.
const max_next_file_id: u32 = legacy_id - 1;
/// Hint file (`<path>.<id>.hint`, merge outputs only — SPEC § "Hint files"):
/// "ZKVH" | version u32, entries, then the data-file length it describes u64
/// and a CRC-32 over everything before it. Entry: op u8 | key_len u32 |
/// val_len u32 | offset u64 | expires_at i64 | key.
const hint_magic = "ZKVH";
const hint_version: u32 = 1;
const hint_entry_fixed = 1 + 4 + 4 + 8 + 8;

/// A manifest larger than this is not one this module wrote.
const max_manifest_len = 1 << 24;

/// `Options.max_file_size`'s default — Bitcask's `max_file_size`.
pub const default_max_file_size: u64 = 2 << 30;
const rec_fixed = 13;
const exp_len = 8;

const op_put: u8 = 0;
const op_del: u8 = 1;
const op_put_exp: u8 = 2;
/// Batch envelope (version-4 files): a record whose `key_len` is 0 and whose
/// value is `value_len` bytes of ordinary records (ops 0..2), written by one
/// `writeAll` under one CRC. Recovery applies the inner records only when the
/// envelope's CRC holds.
const op_batch: u8 = 3;

/// The keydir's "this record has no expiry" marker. Never written to disk: an
/// op-2 record carrying it is not one this module wrote, and reads as corrupt.
const no_expiry: i64 = std.math.maxInt(i64);

fn recordLen(key_len: u64, value_len: u64) u64 {
    return rec_fixed + key_len + value_len;
}

fn recordLenExp(expires: bool, key_len: u64, value_len: u64) u64 {
    return recordLen(key_len, value_len) + @as(u64, if (expires) exp_len else 0);
}

/// Serialize one record into `buf` (`buf.len == recordLen(...)`).
fn encodeRecord(buf: []u8, op: u8, key: []const u8, value: []const u8) void {
    encodeRecordExp(buf, op, no_expiry, key, value);
}

/// Serialize one record; `op_put_exp` carries `expires_at` (`buf.len ==
/// recordLenExp(true, ...)`), every other op ignores it.
fn encodeRecordExp(buf: []u8, op: u8, expires_at: i64, key: []const u8, value: []const u8) void {
    buf[4] = op;
    std.mem.writeInt(u32, buf[5..9], @intCast(key.len), .little);
    std.mem.writeInt(u32, buf[9..13], @intCast(value.len), .little);
    var body: usize = rec_fixed;
    if (op == op_put_exp) {
        std.mem.writeInt(i64, buf[rec_fixed..][0..exp_len], expires_at, .little);
        body += exp_len;
    }
    @memcpy(buf[body..][0..key.len], key);
    @memcpy(buf[body + key.len ..][0..value.len], value);
    std.mem.writeInt(u32, buf[0..4], std.hash.Crc32.hash(buf[4..]), .little);
}

// ── clocks (expiry, sync interval) ───────────────────────────────────────────

/// Millisecond clock. As `Options.clock` it is the wall clock for key expiry,
/// in milliseconds since the Unix epoch.
/// Wall time and not monotonic time, because an expiry is stored on disk and
/// must still mean the same instant after a reboot, when a monotonic clock
/// starts over. Read only for keys that carry an expiry: a store that never
/// calls `putExpiring`/`putTtl` never reads it. Injected so tests are
/// deterministic.
pub const Clock = struct {
    ctx: ?*anyopaque = null,
    nowFn: *const fn (?*anyopaque) i64,

    /// `CLOCK_REALTIME`, the production default.
    pub const realtime: Clock = .{ .nowFn = realtimeNowMs };

    /// `CLOCK_MONOTONIC` in ms — `Options.sync_clock`'s default (an
    /// interval, not an instant: a wall-clock step must not stretch it).
    pub const monotonic: Clock = .{ .nowFn = monotonicNowMs };

    pub fn now(c: Clock) i64 {
        return c.nowFn(c.ctx);
    }
};

fn realtimeNowMs(_: ?*anyopaque) i64 {
    return clock_lib.realtimeMs();
}

fn monotonicNowMs(_: ?*anyopaque) i64 {
    return std.math.cast(i64, clock_lib.monotonicNs() / std.time.ns_per_ms) orelse std.math.maxInt(i64);
}

/// When `put`/`delete` make their record durable — Bitcask's
/// `sync_strategy`. See SPEC § "Sync policy".
pub const SyncPolicy = union(enum) {
    /// `fsync` before every `put`/`delete` returns: an acknowledged write
    /// survives a crash. The default (Bitcask's `o_sync`).
    always,
    /// Never `fsync` on a write; the OS writes back when it likes. A crash
    /// can lose acknowledged writes since the last durability barrier —
    /// `sync`, `compact`, `open` — but never leaves anything but the state
    /// after some prefix of the writes (Bitcask's default, `none`).
    none,
    /// `none`, plus an `fsync` inside the first `put`/`delete` that finds
    /// at least this many ms (`Options.sync_clock`) gone since the last one —
    /// no timer thread (Bitcask's `{seconds, N}`, in ms). An idle store keeps
    /// its last writes un-synced until the next write, `sync` or `close`.
    interval_ms: u64,
};

// ── Storage: the injectable seam ─────────────────────────────────────────────

/// Injectable storage interface — ALL storage side effects the store performs
/// go through this vtable, so a fault-simulating implementation can crash the
/// world at every single one of them. Production default: `FsStorage`.
/// Deterministic fault simulation: `SimStorage`.
///
/// Contract notes:
///   * `pread` may return short only at end-of-file.
///   * `writeAll` writes all bytes at the absolute offset or errors.
///   * `sync` = fsync: on success the file's current content is durable.
///   * `rename` atomically replaces `new_path` with `old_path`'s file; the
///     namespace change is durable only after `syncDir`.
///   * `delete` errors with `error.FileNotFound` if the name is absent.
///   * `syncDir` = fsync of the directory containing the store's files.
///   * `tryLockExclusive` = a non-blocking, advisory, cross-process lock
///     whose lifetime is the HANDLE's lifetime (see its doc comment).
pub const Storage = struct {
    ctx: *anyopaque,
    vtable: *const VTable,
    /// The `std.Io` this backend's calls block in, if it has one
    /// (`FsStorage` does). A `Db` over it then waits for its lock through
    /// that `Io` (`std.Io.Mutex`) instead of spinning: under an `Io` that runs
    /// several tasks on one thread (`std.Io.Evented`, a simulator), a task
    /// suspended in `sync` while holding the lock would otherwise never run
    /// again while another task spins on it. Null: the io-less spinlock.
    io: ?std.Io = null,

    /// How a byte is locked (`lockByte`): `shared` with any number of other
    /// shared holders, `exclusive` with none.
    pub const LockKind = enum { shared, exclusive };
    pub const LockWait = enum { no_wait, wait };

    /// What `mapShared` returns: page-aligned on a real file, always aligned
    /// for a 64-bit atomic.
    pub const SharedMemory = []align(8) u8;

    /// Backend-scoped open-file token (an index, not an OS fd).
    pub const Handle = u32;

    /// How `open` treats the path.
    ///
    ///   * `open_or_create` — read-write; creates an empty file if absent.
    ///   * `create_truncate` — read-write; creates, or empties an existing file.
    ///   * `create_new` — read-write; creates the file, and fails with
    ///     `error.PathAlreadyExists` if the path already exists (`O_CREAT|O_EXCL`,
    ///     Win32 `CREATE_NEW`). The check and the creation are one atomic step,
    ///     so of several concurrent creators exactly one wins — and a file
    ///     that must never be emptied (a segment a lost manifest no longer
    ///     lists) cannot be truncated by mistake.
    ///   * `read_only` — the file must already exist (`error.FileNotFound`
    ///     otherwise) and is never created, emptied or written. `writeAll` and
    ///     `truncate` on such a handle fail with `error.AccessDenied` — every
    ///     backend refuses them itself, so the answer does not depend on which
    ///     errno the OS picks for a write to an `O_RDONLY` descriptor. For a
    ///     reader that must not disturb a directory it does not own: another
    ///     process's live store, a backup, a read-only mount.
    ///
    /// ⚠ Implementers: switch on the mode exhaustively. A test such as
    /// `mode == .create_truncate` silently treats every other mode — this one
    /// included — as `open_or_create`, i.e. creates the file a reader expected
    /// to find.
    pub const OpenMode = enum { open_or_create, create_truncate, create_new, read_only };

    /// A **borrowed** run of bytes owned by the backend — the zero-copy read
    /// path (`preadRef`). `bytes` stays valid, and stays the bytes that were
    /// read, until it is handed back to `releaseRef`; the backend guarantees
    /// nothing it does in the meantime (cache eviction, an overwrite of the
    /// same region, a `clear`) can move or free it. `token` is the backend's
    /// own bookkeeping — opaque here, and the reason release is by value
    /// rather than by offset: two borrows of the same page are distinct.
    ///
    /// Only backends that genuinely hold the bytes in memory can lend; see
    /// `canLend`. There is deliberately no automatic fall-back to a copying
    /// read inside `preadRef`, because a fall-back that looks like a success
    /// makes "did the fast path actually engage?" unanswerable at the call
    /// site — exactly the question a caller adopts this API to control.
    pub const Ref = struct {
        bytes: []const u8,
        token: *anyopaque,
    };

    /// The names `list` found, sorted bytewise ascending. The slice and every
    /// name in it belong to the allocator passed to `list`; `deinit` frees them.
    pub const Listing = struct {
        names: [][]u8,

        pub fn deinit(l: Listing, gpa: Allocator) void {
            for (l.names) |n| gpa.free(n);
            gpa.free(l.names);
        }

        /// For backend authors: sort `names` (each owned by `gpa`) and take
        /// them over as a `Listing`. Frees them if that fails.
        pub fn fromOwned(gpa: Allocator, names: *std.ArrayList([]u8)) Allocator.Error!Listing {
            errdefer {
                for (names.items) |n| gpa.free(n);
                names.deinit(gpa);
            }
            std.mem.sort([]u8, names.items, {}, struct {
                fn lessThan(_: void, a: []u8, b: []u8) bool {
                    return std.mem.order(u8, a, b) == .lt;
                }
            }.lessThan);
            return .{ .names = try names.toOwnedSlice(gpa) };
        }
    };

    pub const Error = error{
        /// SimStorage only: the simulated machine died at this operation.
        Crashed,
        FileNotFound,
        /// `open` with `.create_new` on a path that already exists.
        PathAlreadyExists,
        AccessDenied,
        NoSpaceLeft,
        InputOutput,
        IsDir,
        OutOfMemory,
        Unexpected,
        /// This backend / filesystem cannot take advisory locks at all (e.g.
        /// WASI, or a filesystem whose `flock` returns EOPNOTSUPP). Reported,
        /// never swallowed: a store that silently skips locking is worse than
        /// one that refuses to open. Pass `Options.lock = .none` to proceed
        /// without cross-process exclusion.
        LockUnsupported,
        /// The backend's open-handle table is full — a backend-imposed limit,
        /// **not** the OS's `EMFILE`/`ENFILE` (those still surface as
        /// `Unexpected` from the underlying `openFile`). Distinct from
        /// `Unexpected` on purpose: this one is diagnosable and actionable —
        /// close handles, or size the backend's table for the workload
        /// (`FsStorageCapacity`). `FsStorage` used to report exactly this
        /// condition as `error.Unexpected`, which made a store that simply
        /// wanted a fifth open file indistinguishable from a real bug.
        HandleTableFull,
    };

    pub const VTable = struct {
        open: *const fn (ctx: *anyopaque, path: []const u8, mode: OpenMode) Error!Handle,
        size: *const fn (ctx: *anyopaque, h: Handle) Error!u64,
        pread: *const fn (ctx: *anyopaque, h: Handle, buf: []u8, off: u64) Error!usize,
        writeAll: *const fn (ctx: *anyopaque, h: Handle, bytes: []const u8, off: u64) Error!void,
        sync: *const fn (ctx: *anyopaque, h: Handle) Error!void,
        truncate: *const fn (ctx: *anyopaque, h: Handle, len: u64) Error!void,
        close: *const fn (ctx: *anyopaque, h: Handle) void,
        rename: *const fn (ctx: *anyopaque, old_path: []const u8, new_path: []const u8) Error!void,
        delete: *const fn (ctx: *anyopaque, path: []const u8) Error!void,
        syncDir: *const fn (ctx: *anyopaque) Error!void,
        tryLockExclusive: *const fn (ctx: *anyopaque, h: Handle) Error!bool,

        /// Optional zero-copy read. `null` (the default) means this backend
        /// cannot lend — a file-descriptor backend has nothing to lend, since
        /// the bytes only exist once the kernel has copied them somewhere.
        /// Defaulted so every existing implementer keeps compiling and keeps
        /// answering "no" truthfully, rather than being forced to write a
        /// stub that quietly copies.
        preadRef: ?*const fn (ctx: *anyopaque, h: Handle, len: usize, off: u64) Error!?Ref = null,
        /// Hand a `Ref` back. Must be non-null whenever `preadRef` is.
        releaseRef: ?*const fn (ctx: *anyopaque, ref: Ref) void = null,

        /// Optional preallocation (`Storage.allocate`). `null` (the default)
        /// means this backend cannot reserve space; a backend that can in
        /// general but not on this particular file or filesystem returns
        /// `false`. Defaulted for the same reason as `preadRef`.
        allocate: ?*const fn (ctx: *anyopaque, h: Handle, len: u64) Error!bool = null,
        /// Optional data-only sync (`Storage.syncData`). `null` means the
        /// backend has none, and `syncData` falls back to `sync`.
        syncData: ?*const fn (ctx: *anyopaque, h: Handle) Error!void = null,
        /// Optional SHARED advisory lock (`Storage.tryLockShared`). `null`
        /// (the default) means this backend cannot take one, and
        /// `tryLockShared` reports `error.LockUnsupported`, the same answer a
        /// filesystem without `flock` gives. Defaulted for the same reason as
        /// `preadRef`; a decorator forwards it to its inner backend.
        tryLockShared: ?*const fn (ctx: *anyopaque, h: Handle) Error!bool = null,
        /// Optional one-byte locks (`Storage.lockByte`, `unlockByte`,
        /// `firstLockedByte`): all three or none. `null` (the default) is
        /// `error.LockUnsupported`. A decorator that keeps its own copy of the
        /// file's bytes must NOT forward them: a caller takes these to let
        /// another process change the file under it.
        lockByte: ?*const fn (ctx: *anyopaque, h: Handle, at: u64, kind: LockKind, wait: LockWait) Error!bool = null,
        unlockByte: ?*const fn (ctx: *anyopaque, h: Handle, at: u64) Error!void = null,
        firstLockedByte: ?*const fn (ctx: *anyopaque, h: Handle, at: u64, len: u64) Error!?u64 = null,
        /// Optional writable shared mapping (`Storage.mapShared`,
        /// `unmapShared`): both or neither. `null` (the default) means this
        /// backend has none, and `mapShared` answers null.
        mapShared: ?*const fn (ctx: *anyopaque, h: Handle, len: usize) Error!SharedMemory = null,
        unmapShared: ?*const fn (ctx: *anyopaque, mem: SharedMemory) void = null,
        /// Optional directory listing (`Storage.list`). `null` (the default)
        /// means this backend cannot list; a decorator whose inner backend
        /// cannot returns `null` from its own slot. Defaulted for the same
        /// reason as `preadRef`.
        list: ?*const fn (ctx: *anyopaque, gpa: Allocator, prefix: []const u8) Error!?Listing = null,

        /// Self-check for a backend author: true iff the three byte-lock
        /// slots are set together, the two of `mapShared` likewise, and
        /// `preadRef` and `releaseRef` are either both set or both null. `Storage.releaseRef`
        /// panics at the first borrow release if this is false — call this
        /// (e.g. in a test that builds your vtable) to catch the mistake at
        /// the vtable's own construction instead of at first use.
        pub fn consistent(vt: VTable) bool {
            return (vt.preadRef == null) == (vt.releaseRef == null) and
                (vt.lockByte == null) == (vt.unlockByte == null) and
                (vt.lockByte == null) == (vt.firstLockedByte == null) and
                (vt.mapShared == null) == (vt.unmapShared == null);
        }
    };

    pub fn open(s: Storage, path: []const u8, mode: OpenMode) Error!Handle {
        return s.vtable.open(s.ctx, path, mode);
    }
    pub fn size(s: Storage, h: Handle) Error!u64 {
        return s.vtable.size(s.ctx, h);
    }
    pub fn pread(s: Storage, h: Handle, buf: []u8, off: u64) Error!usize {
        return s.vtable.pread(s.ctx, h, buf, off);
    }
    /// `pread` until `buf` is full; a premature end-of-file is corruption
    /// from the store's point of view (the keydir said the bytes exist).
    pub fn preadFull(s: Storage, h: Handle, buf: []u8, off: u64) (Error || error{Corrupt})!void {
        var index: usize = 0;
        while (index < buf.len) {
            const n = try s.pread(h, buf[index..], off + index);
            if (n == 0) return error.Corrupt;
            index += n;
        }
    }
    /// Can this backend serve reads without copying (`preadRef`)? Ask once
    /// and branch; a caller that never asks simply keeps using `pread` and
    /// pays a copy, which is always correct.
    pub fn canLend(s: Storage) bool {
        return s.vtable.preadRef != null;
    }

    /// Borrow exactly `len` bytes at `off` instead of copying them into a
    /// buffer. Returns `null` — never an error — when this backend cannot
    /// lend at all, or cannot lend *this* access (wrong shape, the bytes are
    /// not resident, a short read at end-of-file). `null` is the caller's
    /// signal to use `pread`; it is never a stale or partial success.
    ///
    /// Every non-null result must be passed to `releaseRef` exactly once.
    pub fn preadRef(s: Storage, h: Handle, len: usize, off: u64) Error!?Ref {
        const f = s.vtable.preadRef orelse return null;
        return f(s.ctx, h, len, off);
    }

    /// Return a borrow taken with `preadRef`.
    ///
    /// Precondition: `s.vtable.releaseRef` is non-null whenever
    /// `s.vtable.preadRef` is (see the field doc comments on `VTable`, and
    /// `VTable.consistent` for a self-check backend authors can call). A
    /// backend that violates this — sets `preadRef` but not `releaseRef` —
    /// is a construction bug in that backend, not a caller error, so this
    /// panics with a message that names the actual problem instead of an
    /// opaque null-unwrap.
    pub fn releaseRef(s: Storage, ref: Ref) void {
        const f = s.vtable.releaseRef orelse std.debug.panic(
            "kv.Storage.VTable contract violation: preadRef is set but releaseRef is null",
            .{},
        );
        f(s.ctx, ref);
    }

    pub fn writeAll(s: Storage, h: Handle, bytes: []const u8, off: u64) Error!void {
        return s.vtable.writeAll(s.ctx, h, bytes, off);
    }
    pub fn sync(s: Storage, h: Handle) Error!void {
        return s.vtable.sync(s.ctx, h);
    }
    pub fn truncate(s: Storage, h: Handle, len: u64) Error!void {
        return s.vtable.truncate(s.ctx, h, len);
    }

    /// Make the file at least `len` bytes long with its blocks reserved, the
    /// added range reading as zeros — `fallocate(fd, 0, 0, len)`. Never
    /// shrinks a file and never changes a byte already in it. Returns
    /// `false`, having done nothing, when the backend or the filesystem
    /// cannot preallocate; that is not an error, because nothing that
    /// follows depends on it for correctness.
    ///
    /// What it is for: writes into a reserved range cannot fail for lack of
    /// space, and they do not change the file's size, so `syncData` after
    /// them has no size to record — on ext4 that took an append-and-sync
    /// loop from about 305 to about 850 per second (2026-09-27, NVMe). It
    /// needs the size-extending form: reserving with `FALLOC_FL_KEEP_SIZE`
    /// measured no faster than not reserving at all.
    ///
    /// ⚠ The new length, like a write, is durable only after `sync` (or
    /// `syncData`). And a reader of the file now sees zeros past the data:
    /// a format written this way must recognise a zero tail as "no more
    /// data yet", not as a torn record.
    pub fn allocate(s: Storage, h: Handle, len: u64) Error!bool {
        const f = s.vtable.allocate orelse return false;
        return f(s.ctx, h, len);
    }

    /// Make the file's data durable, and its metadata only as far as reading
    /// that data back needs it (`fdatasync`): the size when it changed, not
    /// the modification time. The same guarantee for the bytes as `sync`,
    /// cheaper when the size did not change (see `allocate`). A backend
    /// without it does a full `sync` — a stronger promise, never a weaker one.
    pub fn syncData(s: Storage, h: Handle) Error!void {
        if (s.vtable.syncData) |f| return f(s.ctx, h);
        return s.vtable.sync(s.ctx, h);
    }

    /// The files in this backend's namespace whose names start with
    /// `prefix` (`""` for all), sorted bytewise ascending; `null` when the
    /// backend cannot list. Regular files only, a symbolic link counting as
    /// what it points to — what `open` would open; not recursive. The view
    /// is the running process's: a name created but not yet made durable by
    /// `syncDir` is listed, and a crash may take it away again. Not a
    /// snapshot against a concurrent create or delete.
    ///
    /// What it is for: recovery and tooling that must find files nothing
    /// else records — e.g. rebuilding a lost manifest from the segment files
    /// it listed, or finding strays to clean up.
    ///
    /// ⚠ Never derive what a store *is* from a listing on the normal path.
    /// A store that opened whatever files looked like its own would adopt
    /// any stray file of the right name (a half-written segment, a restored
    /// backup, an operator's copy); a durable record of its files (a
    /// manifest) is what says which ones belong. `Db` itself never lists.
    pub fn list(s: Storage, gpa: Allocator, prefix: []const u8) Error!?Listing {
        const f = s.vtable.list orelse return null;
        return f(s.ctx, gpa, prefix);
    }
    /// Handle contract: every `Handle` passed to a `Storage` method must come
    /// from this backend's `open` and not yet be closed. `FsStorage` answers
    /// a closed or out-of-range handle with `error.Unexpected`; other
    /// backends (and `SimStorage`) may assert.
    pub fn close(s: Storage, h: Handle) void {
        s.vtable.close(s.ctx, h);
    }
    pub fn rename(s: Storage, old_path: []const u8, new_path: []const u8) Error!void {
        return s.vtable.rename(s.ctx, old_path, new_path);
    }
    pub fn delete(s: Storage, path: []const u8) Error!void {
        return s.vtable.delete(s.ctx, path);
    }
    pub fn syncDir(s: Storage) Error!void {
        return s.vtable.syncDir(s.ctx);
    }

    /// Try to take an exclusive ADVISORY lock on the open file description
    /// `h`. Returns `true` when the lock is now held, `false` when an
    /// incompatible lock is already held by someone else. **Never blocks.**
    ///
    /// There is deliberately NO `unlock` operation: the lock's lifetime is
    /// exactly the handle's lifetime — `close` releases it, and so does the
    /// holder dying. That is not an accident of the API, it is the reason
    /// the semantics below were chosen.
    ///
    /// ### Why `flock(2)` and not `fcntl(F_SETLK)`
    ///
    /// `flock` locks belong to the **open file description**; `fcntl` locks
    /// belong to the **process**. Three consequences decide it:
    ///
    ///  1. **The `fcntl` close footgun.** A POSIX record lock is dropped as
    ///     soon as the process closes *any* descriptor for that file — even a
    ///     descriptor it never locked, opened by unrelated code elsewhere in
    ///     the program. A library cannot defend against that: some other
    ///     module stat-ing/opening the same path would silently unlock our
    ///     store. `flock` is immune (only closing the last copy of *this*
    ///     description releases it).
    ///  2. **`fork`.** `flock`: the child inherits the descriptor and thus a
    ///     *share* of the same lock — it does NOT get a second, independent
    ///     lock, and the lock is released only once parent and child have
    ///     both closed (or died). So forking a process holding an open `Db`
    ///     leaves exactly one logical writer; two forked halves must not both
    ///     write, and the lock will not tell them apart (it is one holder).
    ///     A child that wants its own store must `Db.open` afresh, which
    ///     creates a new description and is correctly refused with
    ///     `error.Locked` while the parent holds the store. `fcntl` instead
    ///     gives the child *no* lock at all, which looks safe until the child
    ///     re-locks and both halves believe they own the store.
    ///  3. **Death cleanup.** Both flavors are released by the kernel when
    ///     the holder dies, so a crashed writer never leaves a stale lock
    ///     behind and there is no PID file to garbage-collect. `flock`'s
    ///     description scope makes this exact under `fork`/`dup` too.
    ///
    /// ### What is NOT promised
    ///
    ///  * **Advisory only.** A process that never calls `Db.open` (`cat >`,
    ///     an editor, another library) is not stopped by anything here.
    ///  * **Network filesystems.** On NFS, Linux emulates `flock` on top of
    ///     POSIX record locks — which re-introduces footgun (1) — and some
    ///     configurations (`local_lock=`, `-o nolock`, several SMB/9p/FUSE
    ///     setups) make the lock **node-local**, i.e. it silently fails to
    ///     exclude a writer on another host. This module promises
    ///     cross-process exclusion on **local POSIX filesystems** only. Do
    ///     not put a `kv` store on a network share and expect this to save
    ///     you; nothing at this layer can detect the degradation.
    ///  * **Not a substitute for the durability contract.** The lock is held
    ///     across every write *and* its `fsync`, from `open` to `close` — a
    ///     lock dropped before the data is durable would protect nothing —
    ///     but it says nothing about media integrity.
    pub fn tryLockExclusive(s: Storage, h: Handle) Error!bool {
        return s.vtable.tryLockExclusive(s.ctx, h);
    }

    /// Try to take a SHARED advisory lock on `h` (`flock(fd, LOCK_SH |
    /// LOCK_NB)`): any number of descriptions may hold it together, and it
    /// excludes an exclusive holder both ways -- `true` when held, `false`
    /// when someone holds the file exclusively. Never blocks. Same lifetime
    /// rules and same caveats as `tryLockExclusive` (released by `close` and
    /// by the holder dying, advisory only, local filesystems only). The case
    /// it is for: several READ-ONLY openers of one store at once, none of
    /// them while a writer has it (bbolt's `Options.ReadOnly`).
    /// `error.LockUnsupported` from a backend without the optional slot.
    pub fn tryLockShared(s: Storage, h: Handle) Error!bool {
        const f = s.vtable.tryLockShared orelse return error.LockUnsupported;
        return f(s.ctx, h);
    }

    /// Lock the byte at offset `at` of `h`'s file (`F_OFD_SETLK`). The byte
    /// need not exist: a lock past the end stores nothing. The lock belongs to
    /// `h` like the whole-file ones: two handles on one file contend, `close`
    /// and the holder's death release it, and the whole-file locks do not see
    /// it (Linux). Taking a byte `h` already holds converts it and is not
    /// counted: one `unlockByte` frees it. A shared lock needs a handle open
    /// for reading, an exclusive one a handle open for writing.
    ///
    /// `false`: another handle holds it in a kind that excludes this one.
    /// `.wait` blocks the calling THREAD until it is free, however long that
    /// takes, and nothing cancels it; a backend that cannot wait (the
    /// simulator) answers `false` then too. Offsets reach `maxInt(i64) - 1`.
    ///
    /// Advisory, local filesystems only, `error.LockUnsupported` from a
    /// backend without it: `FsStorage` has it on Linux.
    pub fn lockByte(s: Storage, h: Handle, at: u64, kind: LockKind, wait: LockWait) Error!bool {
        const f = s.vtable.lockByte orelse return error.LockUnsupported;
        return f(s.ctx, h, at, kind, wait);
    }

    /// Release `h`'s lock on the byte at `at`; nothing if it holds none.
    pub fn unlockByte(s: Storage, h: Handle, at: u64) Error!void {
        const f = s.vtable.unlockByte orelse return error.LockUnsupported;
        return f(s.ctx, h, at);
    }

    /// The lowest byte in `at..at + len` that a handle OTHER than `h` holds
    /// locked, in either kind; null when there is none.
    pub fn firstLockedByte(s: Storage, h: Handle, at: u64, len: u64) Error!?u64 {
        const f = s.vtable.firstLockedByte orelse return error.LockUnsupported;
        return f(s.ctx, h, at, len);
    }

    /// The first `len` bytes of `h`'s file as memory shared with every process
    /// that maps them, readable and writable: a word stored in it is seen by
    /// the others without a system call (use atomics). For coordination beside
    /// byte locks, not for data: nothing is synced, and what a crash leaves of
    /// it is undefined. `h` must be open for writing and the file at least
    /// `len` bytes long, all of them written before: a store into a hole, or
    /// past an end someone cut, is a SIGBUS. Null: the backend cannot (only
    /// `FsStorage` on Linux and `SimStorage` can). The memory outlives `h`;
    /// give it back with `unmapShared`.
    pub fn mapShared(s: Storage, h: Handle, len: usize) Error!?SharedMemory {
        const f = s.vtable.mapShared orelse return null;
        return try f(s.ctx, h, len);
    }

    pub fn unmapShared(s: Storage, mem: SharedMemory) void {
        s.vtable.unmapShared.?(s.ctx, mem);
    }
};

/// Bytewise `a < b`, exactly `std.mem.order(u8, a, b) == .lt`, eight bytes per
/// step: a big-endian load turns the first differing byte of a word into the
/// word's order.
fn keyLess(a: []const u8, b: []const u8) bool {
    const n = @min(a.len, b.len);
    var i: usize = 0;
    while (i + 8 <= n) : (i += 8) {
        const x = std.mem.readInt(u64, a[i..][0..8], .big);
        const y = std.mem.readInt(u64, b[i..][0..8], .big);
        if (x != y) return x < y;
    }
    while (i < n) : (i += 1) {
        if (a[i] != b[i]) return a[i] < b[i];
    }
    return a.len < b.len;
}

// ── FsStorage: the real-filesystem backend ───────────────────────────────────

/// `Storage` over the real filesystem (`std.Io`). All paths passed to
/// `Db.open` are resolved relative to `dir`, and `syncDir` fsyncs that
/// directory handle — keep the store's files directly inside `dir`.
///
/// POSIX-oriented: `syncDir` fsyncs the directory handle, the mechanism
/// that makes file creation and rename durable on POSIX filesystems. On
/// platforms where fsync-of-a-directory is not supported the error is
/// reported (not swallowed); this backend is verified on Linux.
///
/// **Mmap reads** (`initMmap`, Linux): the backend then lends reads
/// (`preadRef`) out of a read-only shared mapping of each file, so a resident
/// read costs no syscall and no copy into a kernel buffer -- what Bitcask
/// stores that read sealed files through mmap do (prologic/bitcask), and the
/// shape LMDB and bbolt read in. Writes still go through `pwrite`; Linux's
/// unified page cache shows them through the mapping. Each file is mapped
/// with room beyond its end (at least `mmap_min_reserve`, doubling), so an
/// append-only file that grows is not remapped per read; a page past the
/// end of the file is never touched, because a lend covers only bytes the
/// caller wrote. A remap keeps the old mapping until `close` (a borrower may
/// still hold it). Two caveats, both those of every mmap store: a lent run
/// shows a later overwrite of the same bytes (kv never overwrites a record;
/// `kvtree` recycles a page only after every reader of it is gone), and a
/// file truncated BELOW a lent run by someone else is a SIGBUS on the next
/// touch -- the store's lock is what keeps other writers out.
///
/// **Cancelation.** A cancel of the calling task (`Future.cancel`,
/// `Group.cancel`, a time limit) does not interrupt an operation of this
/// backend: each runs with cancelation blocked, and the request stays pending
/// for the task's next cancelation point. Without that, a canceled `put` failed
/// its write and poisoned the `Db` for every user of it.
pub const FsStorage = FsStorageCapacity(default_max_handles);

/// The smallest mapping `FsStorage.initMmap` makes of a file: virtual
/// address space only (nothing is touched beyond the file's end).
pub const mmap_min_reserve: usize = 64 << 20;

/// How many files one `FsStorage` can hold open at once by default.
///
/// **This used to be 4**, sized for exactly one `Db` (data file + lock
/// sidecar + compaction temp, plus one spare) — but an `FsStorage` is not
/// per-`Db`: it is a backend that several stores share, and the handle table
/// is the *shared* resource. That cap was reached twice in practice, both
/// times by `shardstore`, which needs `n_shards × 2` handles when it locks
/// per shard and so could not open more than two shards over the default
/// backend. Neither site could see why: exhaustion was reported as
/// `error.Unexpected`.
///
/// 64 is not a claim that 64 is enough for everyone — it is a default sized
/// for "a handful of stores over one backend" instead of "one store", at a
/// cost of about 14 KiB of inline table (most of it the mmap bookkeeping,
/// `Maps`, about 200 bytes a handle). Callers with a known,
/// larger fan-out ask for the size they need with `FsStorageCapacity`, and
/// callers that exceed whatever they chose now get `error.HandleTableFull`,
/// which says what happened and what to change.
pub const default_max_handles = 64;

/// `FsStorage` with an explicitly sized handle table — for a caller whose
/// fan-out over a single backend is known and larger than
/// `default_max_handles` (e.g. `shardstore` with many shards, which needs
/// two handles per shard). `FsStorageCapacity(default_max_handles)` *is*
/// `FsStorage`; the types are identical, not merely compatible.
pub fn FsStorageCapacity(comptime max_handles: usize) type {
    return struct {
        const Self = @This();

        io: std.Io,
        dir: std.Io.Dir,
        files: [max_handles]?std.Io.File = @splat(null),
        /// Opened `.read_only`: writes and truncation are refused here, not
        /// left to the OS's choice of errno.
        read_only: [max_handles]bool = @splat(false),
        /// Guards slot claim and release, so threads opening and closing at
        /// once (one `Db`'s merge and its writer, or several `Db`s on one
        /// backend) never pick the same slot. Use of a held handle's slot
        /// needs no lock: only its owner touches it. Also taken by a remap.
        table_lock: std.Io.Mutex = .init,
        /// `initMmap`: reads are lent from a mapping (see `FsStorage`).
        mmap_reads: bool = false,
        /// The first mapping's size; each remap doubles the last.
        mmap_reserve: usize = mmap_min_reserve,
        /// Per handle, the mappings made so far (each twice the last); the
        /// newest, `maps[h][count - 1]`, is the one reads use. `count` is
        /// published with release after the region is stored, so a reader
        /// needs no lock.
        maps: [max_handles]Maps = @splat(.{}),

        const Maps = struct {
            count: std.atomic.Value(u8) = .init(0),
            /// Bytes known to be in the file: this backend's own writes and
            /// truncations, or the length last asked of the OS. A lend past
            /// it asks the OS again (another process may have appended).
            known: std.atomic.Value(u64) = .init(0),
            regions: [max_maps][]align(std.heap.page_size_min) const u8 = undefined,
        };
        /// 64 MiB doubled 11 times is 128 GiB; a file past its last mapping
        /// is read with `pread` (`preadRef` answers null).
        const max_maps = 12;

        /// How many files this backend can hold open at once. Exceeding it is
        /// `error.HandleTableFull`, never `error.Unexpected`.
        pub const capacity = max_handles;

        pub fn init(io: std.Io, dir: std.Io.Dir) Self {
            return .{ .io = io, .dir = dir };
        }

        /// `init` with mmap reads (Linux; elsewhere the same as `init`):
        /// `canLend` is true and `preadRef` lends from a mapping.
        pub fn initMmap(io: std.Io, dir: std.Io.Dir) Self {
            return .{ .io = io, .dir = dir, .mmap_reads = is_linux };
        }

        pub fn storage(self: *Self) Storage {
            return .{ .ctx = self, .vtable = if (self.mmap_reads) &vtable_mmap else &vtable, .io = self.io };
        }

        const vtable = Storage.VTable{
            .open = vOpen,
            .size = vSize,
            .pread = vPread,
            .writeAll = vWriteAll,
            .sync = vSync,
            .truncate = vTruncate,
            .close = vClose,
            .rename = vRename,
            .delete = vDelete,
            .syncDir = vSyncDir,
            .tryLockExclusive = vTryLockExclusive,
            .tryLockShared = vTryLockShared,
            .allocate = if (is_linux) vAllocate else null,
            .syncData = if (is_linux) vSyncData else null,
            .list = vList,
            .lockByte = if (is_linux) vLockByte else null,
            .unlockByte = if (is_linux) vUnlockByte else null,
            .firstLockedByte = if (is_linux) vFirstLockedByte else null,
            .mapShared = if (is_linux) vMapShared else null,
            .unmapShared = if (is_linux) vUnmapShared else null,
        };

        const vtable_mmap: Storage.VTable = if (!is_linux) vtable else blk: {
            var vt = vtable;
            vt.preadRef = vPreadRef;
            vt.releaseRef = vReleaseRef;
            break :blk vt;
        };

        const is_linux = @import("builtin").os.tag == .linux;

        /// Lend `len` bytes at `off` from the handle's newest mapping, mapping
        /// (again) first when it ends short of them. Null when the bytes are
        /// not all in the file: the caller's `pread` then reports it, and no
        /// page past the end is ever touched.
        fn vPreadRef(ctx: *anyopaque, h: Storage.Handle, len: usize, off: u64) Storage.Error!?Storage.Ref {
            const self = cast(ctx);
            _ = try self.fileOf(h);
            const end = std.math.add(u64, off, len) catch return null;
            const m = &self.maps[h];
            const n = m.count.load(.acquire);
            if (n > 0 and end <= m.regions[n - 1].len and end <= m.known.load(.acquire)) {
                return .{ .bytes = m.regions[n - 1][@intCast(off)..][0..len], .token = self };
            }
            return self.remapFor(h, end, len, off);
        }

        fn remapFor(self: *Self, h: Storage.Handle, end: u64, len: usize, off: u64) Storage.Error!?Storage.Ref {
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            const file = try self.fileOf(h);
            const m = &self.maps[h];
            // Under the lock `vTruncate` takes: a length read before a cut
            // must not raise `known` after it.
            self.table_lock.lockUncancelable(self.io);
            defer self.table_lock.unlock(self.io);
            const file_len = file.length(self.io) catch |e| return mapErr(e);
            _ = m.known.fetchMax(file_len, .acq_rel);
            if (end > file_len) return null;
            const n = m.count.load(.monotonic);
            if (n == 0 or end > m.regions[n - 1].len) {
                if (n == max_maps) return null;
                var want: u64 = if (n == 0) @max(self.mmap_reserve, std.heap.pageSize()) else std.math.mul(u64, m.regions[n - 1].len, 2) catch return null;
                while (want < end) want = std.math.mul(u64, want, 2) catch return null;
                const size = std.math.cast(usize, want) orelse return null;
                // A failed map is no error of the read: it is served by `pread`.
                const region = std.posix.mmap(null, size, .{ .READ = true }, .{ .TYPE = .SHARED }, file.handle, 0) catch return null;
                m.regions[n] = region;
                m.count.store(n + 1, .release);
            }
            const region = m.regions[m.count.load(.monotonic) - 1];
            return .{ .bytes = region[@intCast(off)..][0..len], .token = self };
        }

        /// A lend holds nothing: the mapping lives until the handle closes.
        fn vReleaseRef(_: *anyopaque, _: Storage.Ref) void {}

        /// Unmap every mapping of `h`. Caller holds `table_lock`.
        fn unmapAll(self: *Self, h: Storage.Handle) void {
            const m = &self.maps[h];
            for (m.regions[0..m.count.load(.monotonic)]) |r| std.posix.munmap(r);
            m.count.store(0, .monotonic);
            m.known.store(0, .monotonic);
        }

        fn cast(ctx: *anyopaque) *Self {
            return @ptrCast(@alignCast(ctx));
        }

        fn mapErr(e: anyerror) Storage.Error {
            return switch (e) {
                error.FileLocksUnsupported => error.LockUnsupported,
                error.FileNotFound => error.FileNotFound,
                error.PathAlreadyExists => error.PathAlreadyExists,
                error.AccessDenied, error.PermissionDenied => error.AccessDenied,
                error.NoSpaceLeft, error.DiskQuota => error.NoSpaceLeft,
                error.InputOutput => error.InputOutput,
                error.IsDir => error.IsDir,
                error.OutOfMemory => error.OutOfMemory,
                // No entry below lets an `Io` cancel it (see the doc comment),
                // so this comes only from an `Io` that ignores the protection:
                // a failed operation like any other.
                error.Canceled => error.Unexpected,
                else => error.Unexpected,
            };
        }

        fn vOpen(ctx: *anyopaque, path: []const u8, mode: Storage.OpenMode) Storage.Error!Storage.Handle {
            const self = cast(ctx);
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            // Held across the open itself: the slot must stay ours until the
            // file is in it (opens are rare next to reads and writes).
            self.table_lock.lockUncancelable(self.io);
            defer self.table_lock.unlock(self.io);
            // The handle table is this backend's only fixed resource. It
            // used to report exhaustion as `error.Unexpected`, so a caller
            // that simply needed one more open file could not tell a sizing
            // problem from a bug — see `default_max_handles`.
            const slot: usize = for (self.files, 0..) |f, i| {
                if (f == null) break i;
            } else return error.HandleTableFull;
            const file = switch (mode) {
                .open_or_create, .create_truncate, .create_new => self.dir.createFile(self.io, path, .{
                    .read = true,
                    .truncate = mode == .create_truncate,
                    .exclusive = mode == .create_new,
                }),
                .read_only => self.dir.openFile(self.io, path, .{ .mode = .read_only }),
            } catch |e| return mapErr(e);
            self.files[slot] = file;
            self.read_only[slot] = mode == .read_only;
            return @intCast(slot);
        }

        /// The open file of `h`. A handle that is out of range or already
        /// closed is a caller bug (`Db` never passes one); it is reported as
        /// `error.Unexpected` instead of faulting, so every `v*` entry point
        /// below is total. Check this first: it also guards `read_only[h]`
        /// and `maps[h]`.
        fn fileOf(self: *Self, h: Storage.Handle) Storage.Error!std.Io.File {
            if (h >= max_handles) return error.Unexpected;
            return self.files[h] orelse error.Unexpected;
        }

        fn vSize(ctx: *anyopaque, h: Storage.Handle) Storage.Error!u64 {
            const self = cast(ctx);
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            return (try self.fileOf(h)).length(self.io) catch |e| mapErr(e);
        }

        fn vPread(ctx: *anyopaque, h: Storage.Handle, buf: []u8, off: u64) Storage.Error!usize {
            const self = cast(ctx);
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            return (try self.fileOf(h)).readPositionalAll(self.io, buf, off) catch |e| mapErr(e);
        }

        fn vWriteAll(ctx: *anyopaque, h: Storage.Handle, bytes: []const u8, off: u64) Storage.Error!void {
            const self = cast(ctx);
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            const file = try self.fileOf(h);
            if (self.read_only[h]) return error.AccessDenied;
            file.writePositionalAll(self.io, bytes, off) catch |e| return mapErr(e);
            if (self.mmap_reads) _ = self.maps[h].known.fetchMax(off + bytes.len, .acq_rel);
        }

        fn vSync(ctx: *anyopaque, h: Storage.Handle) Storage.Error!void {
            const self = cast(ctx);
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            (try self.fileOf(h)).sync(self.io) catch |e| return mapErr(e);
        }

        fn vTruncate(ctx: *anyopaque, h: Storage.Handle, len: u64) Storage.Error!void {
            const self = cast(ctx);
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            const file = try self.fileOf(h);
            if (self.read_only[h]) return error.AccessDenied;
            if (!self.mmap_reads) return file.setLength(self.io, len) catch |e| mapErr(e);
            // With the lock a remap takes to raise `known`, and lowering it
            // first: a lend racing the cut must not pass the new end.
            self.table_lock.lockUncancelable(self.io);
            defer self.table_lock.unlock(self.io);
            const m = &self.maps[h];
            m.known.store(@min(len, m.known.load(.acquire)), .release);
            file.setLength(self.io, len) catch |e| return mapErr(e);
            m.known.store(len, .release);
        }

        /// `fallocate(fd, 0, 0, len)`, straight to the syscall: `std.Io.File`
        /// has no preallocation. A filesystem without it (`EOPNOTSUPP`) is
        /// `false`, not an error.
        fn vAllocate(ctx: *anyopaque, h: Storage.Handle, len: u64) Storage.Error!bool {
            const self = cast(ctx);
            const file = try self.fileOf(h);
            if (self.read_only[h]) return error.AccessDenied;
            const fd = file.handle;
            const signed_len = std.math.cast(i64, len) orelse return error.NoSpaceLeft;
            while (true) {
                switch (linux.errno(linux.fallocate(fd, 0, 0, signed_len))) {
                    .SUCCESS => return true,
                    .INTR => continue,
                    .OPNOTSUPP, .NOSYS => return false,
                    // A file of a simulated `Io` (simio) has no kernel descriptor:
                    // nothing to preallocate, and `Storage.allocate` says so with `false`.
                    .BADF => return false,
                    .NOSPC, .DQUOT, .FBIG => return error.NoSpaceLeft,
                    .IO => return error.InputOutput,
                    .PERM, .ACCES, .ROFS, .TXTBSY => return error.AccessDenied,
                    else => return error.Unexpected,
                }
            }
        }

        /// `fdatasync(fd)`, straight to the syscall: `std.Io.File` has only
        /// `sync`.
        fn vSyncData(ctx: *anyopaque, h: Storage.Handle) Storage.Error!void {
            const self = cast(ctx);
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            const file = try self.fileOf(h);
            const fd = file.handle;
            while (true) {
                switch (linux.errno(linux.fdatasync(fd))) {
                    .SUCCESS => return,
                    .INTR => continue,
                    // A file of a simulated `Io` (simio) has no kernel descriptor: the
                    // full `sync`, which is what a backend without `syncData` does.
                    .BADF => return file.sync(self.io) catch |e| mapErr(e),
                    .IO => return error.InputOutput,
                    .NOSPC, .DQUOT => return error.NoSpaceLeft,
                    else => return error.Unexpected,
                }
            }
        }

        fn vClose(ctx: *anyopaque, h: Storage.Handle) void {
            const self = cast(ctx);
            if (h >= max_handles) return; // not a handle of this backend: nothing to close
            const f = blk: {
                self.table_lock.lockUncancelable(self.io);
                defer self.table_lock.unlock(self.io);
                const f = self.files[h];
                self.files[h] = null;
                if (self.mmap_reads) self.unmapAll(h);
                break :blk f;
            };
            if (f) |file| file.close(self.io);
        }

        fn vRename(ctx: *anyopaque, old_path: []const u8, new_path: []const u8) Storage.Error!void {
            const self = cast(ctx);
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            std.Io.Dir.rename(self.dir, old_path, self.dir, new_path, self.io) catch |e| return mapErr(e);
        }

        fn vDelete(ctx: *anyopaque, path: []const u8) Storage.Error!void {
            const self = cast(ctx);
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            self.dir.deleteFile(self.io, path) catch |e| return mapErr(e);
        }

        fn vSyncDir(ctx: *anyopaque) Storage.Error!void {
            const self = cast(ctx);
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            // `dir` may have been opened O_PATH (std's default for non-iterable
            // dir handles), which cannot be fsync'd — re-open "." as a real
            // handle (`iterate = true` forces a non-O_PATH fd) just for the sync.
            const d = self.dir.openDir(self.io, ".", .{ .iterate = true }) catch |e| return mapErr(e);
            defer d.close(self.io);
            const as_file = std.Io.File{ .handle = d.handle, .flags = .{ .nonblocking = false } };
            as_file.sync(self.io) catch |e| return mapErr(e);
        }

        fn vList(ctx: *anyopaque, gpa: Allocator, prefix: []const u8) Storage.Error!?Storage.Listing {
            const self = cast(ctx);
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            // `dir` may be an O_PATH handle, which cannot be read (see `vSyncDir`).
            const d = self.dir.openDir(self.io, ".", .{ .iterate = true }) catch |e| return mapErr(e);
            defer d.close(self.io);
            var names: std.ArrayList([]u8) = .empty;
            errdefer {
                for (names.items) |n| gpa.free(n);
                names.deinit(gpa);
            }
            var it = d.iterate();
            while (it.next(self.io) catch |e| return mapErr(e)) |entry| {
                if (!std.mem.startsWith(u8, entry.name, prefix)) continue;
                if (!try isFile(self.io, d, entry)) continue;
                try names.append(gpa, try gpa.dupe(u8, entry.name));
            }
            return try Storage.Listing.fromOwned(gpa, &names);
        }

        /// A regular file, or a link to one: what `open` would open. A
        /// filesystem that does not report kinds in its entries (`.unknown`)
        /// is asked with a `stat`; a name gone meanwhile, or a dangling link,
        /// is not a file.
        fn isFile(io: std.Io, d: std.Io.Dir, entry: std.Io.Dir.Entry) Storage.Error!bool {
            return switch (entry.kind) {
                .file => true,
                .sym_link, .unknown => if (d.statFile(io, entry.name, .{})) |st| st.kind == .file else |e| switch (e) {
                    error.FileNotFound => false,
                    else => mapErr(e),
                },
                else => false,
            };
        }

        /// `flock(fd, LOCK_EX | LOCK_NB)` (POSIX) / `NtLockFile` with fail-
        /// immediately (Windows), via `std.Io.File.tryLock` — the non-blocking
        /// form, so a contended store reports `error.Locked` to the caller
        /// instead of parking the thread inside a library call forever.
        fn vTryLockExclusive(ctx: *anyopaque, h: Storage.Handle) Storage.Error!bool {
            const self = cast(ctx);
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            return (try self.fileOf(h)).tryLock(self.io, .exclusive) catch |e| mapErr(e);
        }

        /// `flock(fd, LOCK_SH | LOCK_NB)`, the shared sibling of the above.
        fn vTryLockShared(ctx: *anyopaque, h: Storage.Handle) Storage.Error!bool {
            const self = cast(ctx);
            const before = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(before);
            return (try self.fileOf(h)).tryLock(self.io, .shared) catch |e| mapErr(e);
        }

        /// One `F_OFD_*` call on `len` bytes at `at`, straight to the syscall:
        /// `std.Io.File` has only whole-file locks. `lk` comes back as the
        /// kernel left it. False: refused, another file holds it.
        fn fcntlLock(file: std.Io.File, cmd: i32, lk: *linux.Flock) Storage.Error!bool {
            while (true) {
                switch (linux.errno(linux.fcntl(file.handle, cmd, @intFromPtr(lk)))) {
                    .SUCCESS => return true,
                    .INTR => continue,
                    .AGAIN, .ACCES => return false,
                    // BADF: opened without the access the kind needs, or a
                    // file of a simulated `Io`, which has no descriptor.
                    .BADF => return error.AccessDenied,
                    .INVAL, .NOLCK, .NOSYS, .OPNOTSUPP => return error.LockUnsupported,
                    .IO => return error.InputOutput,
                    .NOMEM => return error.OutOfMemory,
                    else => return error.Unexpected,
                }
            }
        }

        fn flockOf(kind: i16, at: u64, len: u64) Storage.Error!linux.Flock {
            const start = std.math.cast(i64, at) orelse return error.Unexpected;
            const n = std.math.cast(i64, len) orelse return error.Unexpected;
            _ = std.math.add(i64, start, n) catch return error.Unexpected;
            // An OFD call wants `pid` zero.
            return .{ .type = kind, .whence = linux.SEEK.SET, .start = start, .len = n, .pid = 0, ._unused = if (@FieldType(linux.Flock, "_unused") == void) {} else 0 };
        }

        fn vLockByte(ctx: *anyopaque, h: Storage.Handle, at: u64, kind: Storage.LockKind, wait: Storage.LockWait) Storage.Error!bool {
            const file = try cast(ctx).fileOf(h);
            var lk = try flockOf(if (kind == .shared) linux.F.RDLCK else linux.F.WRLCK, at, 1);
            return fcntlLock(file, if (wait == .wait) linux.F.OFD_SETLKW else linux.F.OFD_SETLK, &lk);
        }

        fn vMapShared(ctx: *anyopaque, h: Storage.Handle, len: usize) Storage.Error!Storage.SharedMemory {
            const self = cast(ctx);
            const file = try self.fileOf(h);
            if (self.read_only[h]) return error.AccessDenied;
            return std.posix.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, file.handle, 0) catch |e| mapErr(e);
        }

        fn vUnmapShared(_: *anyopaque, mem: Storage.SharedMemory) void {
            std.posix.munmap(@alignCast(mem));
        }

        fn vUnlockByte(ctx: *anyopaque, h: Storage.Handle, at: u64) Storage.Error!void {
            const file = try cast(ctx).fileOf(h);
            var lk = try flockOf(linux.F.UNLCK, at, 1);
            _ = try fcntlLock(file, linux.F.OFD_SETLK, &lk);
        }

        fn vFirstLockedByte(ctx: *anyopaque, h: Storage.Handle, at: u64, len: u64) Storage.Error!?u64 {
            const file = try cast(ctx).fileOf(h);
            var found: ?u64 = null;
            var n = len;
            // The kernel names SOME conflicting lock, not the lowest: ask
            // again below each answer until nothing is there.
            while (n > 0) {
                var lk = try flockOf(linux.F.WRLCK, at, n);
                if (!try fcntlLock(file, linux.F.OFD_GETLK, &lk)) return error.Unexpected;
                if (lk.type == linux.F.UNLCK) break;
                // It may begin before the range, and be several bytes merged.
                const first = @max(at, std.math.cast(u64, lk.start) orelse 0);
                if (first - at >= n) return error.Unexpected;
                found = first;
                n = first - at;
            }
            return found;
        }
    };
}

// ── Db ───────────────────────────────────────────────────────────────────────

pub const Options = struct {
    /// The key the keydir hashes under. Null (the default) draws a SipHash-1-3
    /// key per `Db`, from `Storage.io` where there is one. A key given here is
    /// used as it is: `keyedhash.Key.random(io).aes()` hashes with AES rounds
    /// where the processor has them, which made `get` and `open` about 5 %
    /// faster on 100 000 keys and promises less against keys chosen to
    /// collide (what that trades, on `keyedhash.Key.aes`; record keys often
    /// come from the network, so it is not the default). Whoever knows a
    /// given key can search for keys that share one map slot.
    hash_key: ?keyedhash.Key = null,

    /// Re-verify the whole record's CRC on every `get` (never serve corrupt
    /// data even if the file rotted after `open`). Costs one extra read of
    /// the record header + key per get; disable only if the value copy alone
    /// is acceptable verification (replay already CRC-checked every record).
    read_verify: bool = true,

    /// Cross-process exclusion policy (default: on). See `LockPolicy`.
    lock: LockPolicy = .exclusive,

    /// Wall clock that decides whether an expiring key is still live. Read
    /// only when the store holds expiring keys. See `Clock`.
    clock: Clock = .realtime,

    /// When writes are made durable. See `SyncPolicy`.
    sync: SyncPolicy = .always,

    /// Monotonic ms source for `SyncPolicy.interval_ms`; read by no other
    /// policy.
    sync_clock: Clock = .monotonic,

    /// An append that would take the active data file past this many bytes
    /// first seals it and starts a new one (Bitcask's `max_file_size`); a
    /// record larger than this gets a file of its own. The first rotation of
    /// a single-file store turns it into a multi-file store — see SPEC
    /// § "Multi-file log". Each data file holds a storage handle for as long
    /// as the store is open (`FsStorage` has `default_max_handles` = 64 in
    /// all, shared with the lock file and temporaries), so with the 2 GiB
    /// default a store tops out near 60 files, roughly 120 GiB; the rotation
    /// that needs the next handle fails with `HandleTableFull` and — a
    /// rotation changes the namespace — poisons the store until reopen. Size
    /// the backend (`FsStorageCapacity`) or raise `max_file_size` for stores
    /// that large.
    max_file_size: u64 = default_max_file_size,

    /// Reserve this many bytes past the active data file's end whenever an
    /// append reaches the reserved end (`Storage.allocate`: the size is
    /// extended, the blocks read as zeros), and sync with `Storage.syncData`
    /// while the file has a reservation. Appends into reserved space change
    /// no metadata, so a durable put costs a data-only sync: on NVMe ext4,
    /// 800-910 synced appends/s against ~305/s growing the file (SPEC §
    /// "Optional preallocation"). The reservation is cut off before the file
    /// is sealed and on `close`; after a crash, `open`'s tail rule cuts it
    /// (zeros are not a record). `0` (the default) never reserves. A backend
    /// or filesystem that cannot preallocate turns it off for the `Db`'s
    /// lifetime, without an error.
    preallocate: u64 = 0,

    /// Open as a reader of a store another `Db` — in this process or
    /// another — may be writing (Bitcask's read-only `open/1`). Takes no
    /// lock, creates, deletes, truncates and writes nothing, and sees the
    /// store as of `open` until `refresh`; mutations return
    /// `error.AccessDenied`. See SPEC § "Read-only open".
    read_only: bool = false,

    /// The most bytes one `Batch` may hold (its records, with their
    /// headers); `Batch.put`/`putTtl`/`delete` past it return
    /// `error.BatchTooLarge`. Bounds the memory a batch takes and the size of
    /// the one append that commits it; replay allocates only after a batch's
    /// CRC holds. Capped at the format's 4 GiB - 1.
    max_batch_bytes: u64 = 64 << 20,
};

/// A key's expiry, as `expiresAt` reports it.
pub const Expiry = union(enum) {
    /// Written by `put`: lives until overwritten or deleted.
    never,
    /// Written by `putExpiring`/`putTtl`: absent from `at_ms` on (ms since the
    /// Unix epoch, `Options.clock`).
    at_ms: i64,
};

/// Live keys as `keys` returns them, sorted bytewise ascending. The slice and
/// every key in it belong to the allocator passed to `keys`.
pub const KeyList = struct {
    keys: [][]u8,

    pub fn deinit(l: KeyList, gpa: Allocator) void {
        for (l.keys) |k| gpa.free(k);
        gpa.free(l.keys);
    }
};

pub const LockPolicy = enum {
    /// Take and hold an exclusive advisory lock on `<path>.lock` for the
    /// whole lifetime of the `Db`. A second opener gets `error.Locked`.
    /// This is the default: two writers over one append-only log corrupt it,
    /// and "one instance per store is the caller's responsibility" is not a
    /// guarantee, it is a hope.
    exclusive,
    /// No locking at all. For backends where it is meaningless (a pure
    /// in-memory `Storage`), for a caller that already has its own
    /// exclusion, or for the network-filesystem case where the lock would be
    /// a lie anyway (see `Storage.tryLockExclusive`). Choosing this is
    /// choosing to be the sole writer by construction.
    none,
};

pub const OpenError = Storage.Error || error{
    /// The file exists but does not carry this store's magic.
    NotAKvFile,
    /// The file is a kv store from an incompatible (newer) format version.
    UnsupportedVersion,
    Corrupt,
    /// Another `Db` — in another process, or in this one — currently holds
    /// the store's exclusive lock. Nothing was opened, read or written; the
    /// data file was not even touched. Retrying is the caller's decision
    /// (this is the non-blocking path, by design: a library that blocks
    /// forever inside `open` is a library that hangs your program).
    Locked,
    /// `read_only` only: the writer kept deleting files (merges) between
    /// reading the manifest and opening them, 16 times in a row.
    Busy,
};

pub const MutateError = Storage.Error || error{
    /// A previous storage-write error left durability in doubt; the store
    /// refuses further mutations (fail-stop). Reopen to recover.
    Poisoned,
    KeyTooLong,
    ValueTooLong,
};

pub const GetError = Storage.Error || error{
    /// The record failed its CRC re-check on read. Nothing was served.
    Corrupt,
};

pub const CompactError = MutateError || error{Corrupt};

pub const BatchError = MutateError || error{
    /// The batch would hold more than `Options.max_batch_bytes`; nothing was
    /// added.
    BatchTooLarge,
};

/// An empty keydir under `given` (`Options.hash_key`), or else under a
/// SipHash-1-3 key of this `Db`.
fn emptyKeydir(store: Storage, given: ?keyedhash.Key) keyedhash.StringMap(Db.Entry) {
    if (given) |key| return .initKey(key);
    return if (store.io) |io| .initKey(.random(io)) else .empty;
}

/// Embedded crash-consistent KV store. See the module doc for the durability
/// contract, the corruption policy and the v0 concurrency model.
pub const Db = struct {
    gpa: Allocator,
    store: Storage,
    /// Data files in replay order; the last is the active one, every other
    /// is sealed (synced, never written again). Each is heap-allocated so
    /// keydir entries can point at it.
    files: std.ArrayListUnmanaged(*DataFile),
    /// `<path>` holds a manifest (version 3), not a data file.
    multi: bool,
    /// Id the next new data file gets (multi-file stores; never reused).
    next_file_id: u32,
    /// Retired data-file ids whose deletion failed; the next manifest still
    /// lists them as obsolete, so a later `open` retries.
    obsolete: std.ArrayListUnmanaged(u32),
    /// Ids of files a running merge has created but no manifest names yet.
    /// Any manifest written meanwhile (a rotation) lists them as obsolete,
    /// so a crash leaves nothing behind. Changed under the writer lock.
    pending: std.ArrayListUnmanaged(u32),
    /// Files no longer in the store but still pinned by an `Iterator`:
    /// handle open, closed and freed at the last unpin. Changed under the
    /// writer lock.
    retired: std.ArrayListUnmanaged(*DataFile),
    /// Serializes `merge` and `compact` (lock order: `merge_lock`, then
    /// `lock`, then `rw`). A merge copies under this lock alone, so writers
    /// and readers go on meanwhile.
    merge_lock: Lock,
    /// Owned copies of the store path (data file or manifest), the
    /// single-file compaction temp, the manifest temp and the cross-process
    /// lock sidecar path.
    path: []u8,
    tmp_path: []u8,
    manifest_tmp: []u8,
    lock_path: []u8,
    /// Handle of the held `<path>.lock` sidecar, or null with
    /// `LockPolicy.none`. Closing it releases the advisory lock.
    lock_file: ?Storage.Handle,
    /// Hashed under a key of this `Db` (random from `Storage.io`, else from
    /// addresses), never written to disk: callers often pass keys from the
    /// network, and a data file can be somebody else's.
    keydir: keyedhash.StringMap(Entry),
    /// Bytes occupied by overwritten/deleted records, all files (compaction
    /// would reclaim this much).
    dead_bytes: u64,
    poisoned: bool,
    /// `Options.preallocate` met a backend or filesystem without it.
    prealloc_off: bool = false,
    /// Serializes writers (`put`, `delete`, `compact`, `sync`) for their
    /// whole duration, fsync included. Readers never take it.
    lock: Lock,
    /// Guards the keydir, `file` and the counters readers report: shared
    /// for reads, exclusive only for a writer's in-memory update — never
    /// across a write or an fsync.
    rw: RwLock,
    options: Options,
    /// Keydir entries that carry an expiry. While it is 0 no operation reads
    /// the clock and `count` stays O(1).
    expiring: usize,
    /// Records were appended since the last `fsync` of the data file
    /// (only ever true under `SyncPolicy.none` / `.interval_ms`).
    unsynced: bool,
    /// `Options.sync_clock` at the last data-file sync (`.interval_ms` only).
    last_sync_ms: i64,

    /// One data file. `size` is the valid prefix (= the append offset of the
    /// active file); the counters describe the records in it, for merge
    /// planning.
    pub const DataFile = struct {
        id: u32,
        handle: Storage.Handle,
        size: u64,
        /// Format version in its header: `version_plain` or `version_expiry`.
        version: u32,
        /// Bytes / count of records the keydir points at.
        live_bytes: u64 = 0,
        live_keys: u64 = 0,
        /// Bytes / count of superseded records, tombstones and expired records.
        dead_bytes: u64 = 0,
        dead_keys: u64 = 0,
        /// Hint entries collected while this file is a merge output being
        /// written; empty otherwise (see `finishOutput`).
        hint: std.ArrayListUnmanaged(u8) = .empty,
        /// The file's length after `Options.preallocate` extended it (more
        /// than `size`), or 0 with no reservation. Writer-only.
        reserved: u64 = 0,
        /// Live `Iterator`s whose snapshot points into this file. A merge or
        /// compaction that retires a pinned file deletes its name but keeps
        /// the handle open (`Db.retired`) until the last unpin.
        pins: std.atomic.Value(u32) = .init(0),
    };

    const Entry = struct {
        /// The data file holding the record.
        file: *DataFile,
        /// Absolute offset of the record in `file`.
        off: u64,
        key_len: u32,
        val_len: u32,
        /// `no_expiry`, or the ms instant (Unix epoch) from which the key is
        /// absent.
        expires_at: i64 = no_expiry,

        fn expires(e: Entry) bool {
            return e.expires_at != no_expiry;
        }

        fn recLen(e: Entry) u64 {
            return recordLenExp(e.expires(), e.key_len, e.val_len);
        }

        /// Offset of the key bytes inside the file.
        fn keyOff(e: Entry) u64 {
            return e.off + rec_fixed + @as(u64, if (e.expires()) exp_len else 0);
        }

        fn liveAt(e: Entry, now: i64) bool {
            return !e.expires() or now < e.expires_at;
        }
    };

    /// Open (or create) the store at `path`, replaying the log to rebuild
    /// the keydir. A torn/corrupt tail is truncated to the last good record.
    /// A stale compaction temp file (`<path>.compact`) is removed.
    /// `path` is resolved by the given `Storage` (for `FsStorage`: relative
    /// to its directory; must not contain a separator, so the dir fsync
    /// covers it).
    ///
    /// Unless `options.lock == .none`, the store's exclusive advisory lock is
    /// taken FIRST — before the stale temp is removed, before the log is
    /// replayed, and before recovery truncates a torn tail. That ordering is
    /// the point: those are precisely the steps two concurrent openers would
    /// corrupt. A contended store returns `error.Locked` with the data file
    /// untouched.
    pub fn open(gpa: Allocator, store: Storage, path: []const u8, options: Options) OpenError!Db {
        var self = Db{
            .gpa = gpa,
            .store = store,
            .files = .empty,
            .multi = false,
            .next_file_id = 1,
            .obsolete = .empty,
            .pending = .empty,
            .retired = .empty,
            .merge_lock = .{ .io = store.io },
            .path = try gpa.dupe(u8, path),
            .tmp_path = undefined,
            .manifest_tmp = undefined,
            .lock_path = undefined,
            .lock_file = null,
            .keydir = emptyKeydir(store, options.hash_key),
            .dead_bytes = 0,
            .poisoned = false,
            .lock = .{ .io = store.io },
            .rw = .{ .io = store.io },
            .options = options,
            .expiring = 0,
            .unsynced = false,
            .last_sync_ms = if (options.sync == .interval_ms) options.sync_clock.now() else 0,
        };
        errdefer gpa.free(self.path);
        self.tmp_path = try gpa.print("{s}.compact", .{path});
        errdefer gpa.free(self.tmp_path);
        self.manifest_tmp = try gpa.print("{s}.manifest", .{path});
        errdefer gpa.free(self.manifest_tmp);
        self.lock_path = try gpa.print("{s}.lock", .{path});
        errdefer gpa.free(self.lock_path);

        // Cross-process exclusion, before anything else touches the store.
        //
        // The lock lives on a SIDECAR file, not on the data file, because
        // `compact()` replaces the data file by `rename(2)`: a lock held on
        // the data file's open description would survive as a lock on an
        // unlinked inode while the store's NAME resolves to a fresh, unlocked
        // one — mutual exclusion silently lost at exactly the moment the
        // store is being rewritten. The sidecar's inode is never renamed and
        // never deleted (unlink+recreate would hand two processes locks on
        // two different inodes of the same name), so it is a stable identity
        // for "this store" across compactions and restarts. It stays behind
        // as an empty file; that is the cost.
        // A reader (`read_only`) takes no lock: it changes nothing, and the
        // writer's exclusive lock would refuse it.
        if (options.lock == .exclusive and !options.read_only) self.lock_file = try store.open(self.lock_path, .open_or_create);
        // Closing the handle is what releases the lock, so this one errdefer
        // covers every later failure path, acquired or not.
        errdefer if (self.lock_file) |lh| store.close(lh);
        if (self.lock_file) |lh| {
            if (!try store.tryLockExclusive(lh)) return error.Locked;
        }

        errdefer self.freeFiles();
        errdefer self.freeKeydir();
        errdefer self.obsolete.deinit(gpa);
        var attempt: usize = 0;
        while (true) : (attempt += 1) {
            self.load() catch |e| switch (e) {
                // A reader raced a writer's merge (a listed file deleted
                // before we opened it): read the newer manifest.
                error.Retry => if (attempt < 16) {
                    self.resetState();
                    continue;
                } else return error.Busy,
                else => |other| return other,
            };
            return self;
        }
    }

    const LoadError = OpenError || error{Retry};

    /// Everything `open` does after taking the lock: find the layout, load
    /// every data file into the keydir. A writer also recovers (removes
    /// temps and strays, cuts the active file's torn tail, finishes a
    /// migration); a reader (`Options.read_only`) changes nothing.
    fn load(self: *Db) LoadError!void {
        const store = self.store;
        const ro = self.options.read_only;
        // A crash mid-compaction may leave a temp file behind; it is dead
        // weight (the swap either fully happened or the old file stands).
        if (!ro) try deleteIfPresent(store, self.tmp_path);

        var h = store.open(self.path, if (ro) .read_only else .open_or_create) catch |e| switch (e) {
            error.FileNotFound => {
                // A writer between the renames of a migration: its synced
                // manifest temp is the store.
                if (!ro or !try self.migrationInFlight()) return e;
                const t = store.open(self.manifest_tmp, .read_only) catch |e2| switch (e2) {
                    error.FileNotFound => return error.Retry,
                    else => return e2,
                };
                defer store.close(t);
                return self.loadManifest(t, try store.size(t));
            },
            else => return e,
        };
        var h_owned = true;
        defer if (h_owned) store.close(h);
        var file_size = try store.size(h);
        if (!ro and file_size < header_len and try self.resumeMigration()) {
            // A crash between the two renames of a migration (see
            // `rotateLocked`) left no `<path>`; the manifest is now there.
            store.close(h);
            h = try store.open(self.path, .open_or_create);
            file_size = try store.size(h);
        }
        if (file_size < header_len) {
            // Empty file — or the torn remnant of a crashed creation. Only
            // adopt it if what IS there is a prefix of our own header.
            var have: [header_len]u8 = undefined;
            const n = try store.pread(h, have[0..@intCast(file_size)], 0);
            var want: [header_len]u8 = undefined;
            writeHeader(&want, version_plain);
            if (!std.mem.eql(u8, have[0..n], want[0..n])) return error.NotAKvFile;
            if (!ro) {
                if (file_size != 0) try store.truncate(h, 0);
                try store.writeAll(h, &want, 0);
                try store.sync(h);
            }
            try self.adoptFile(legacy_id, h, version_plain);
            h_owned = false;
        } else {
            var hdr: [header_len]u8 = undefined;
            try store.preadFull(h, &hdr, 0);
            if (!std.mem.eql(u8, hdr[0..4], file_magic)) return error.NotAKvFile;
            const version = std.mem.readInt(u32, hdr[4..8], .little);
            switch (version) {
                version_plain, version_expiry => {
                    // A migration that crashed before its first rename.
                    if (!ro) try deleteIfPresent(store, self.manifest_tmp);
                    try self.adoptFile(legacy_id, h, version);
                    h_owned = false;
                    try self.replay(self.active(), header_len, file_size, if (ro) Tail.stop else Tail.truncate);
                },
                version_manifest => {
                    try self.loadManifest(h, file_size);
                },
                else => return error.UnsupportedVersion,
            }
        }
        // Make the files' very existence durable (creation + any recovery
        // truncation above are meaningless if the directory entry is lost).
        if (!ro) try store.syncDir();
    }

    /// `<path>.0.data` exists: a migration is (or was) between its renames.
    fn migrationInFlight(self: *Db) OpenError!bool {
        const data0 = try self.fileName(0, "data");
        defer self.gpa.free(data0);
        const probe = self.store.open(data0, .read_only) catch |e| switch (e) {
            error.FileNotFound => return false,
            else => return e,
        };
        self.store.close(probe);
        return true;
    }

    /// Back to the state before `load`, for a reader's retry.
    fn resetState(self: *Db) void {
        self.freeFiles();
        self.freeKeydir();
        self.files = .empty;
        self.keydir = emptyKeydir(self.store, self.options.hash_key);
        self.multi = false;
        self.next_file_id = 1;
        self.dead_bytes = 0;
        self.expiring = 0;
    }

    fn deleteIfPresent(store: Storage, path: []const u8) Storage.Error!void {
        store.delete(path) catch |e| switch (e) {
            error.FileNotFound => {},
            else => return e,
        };
    }

    fn writeHeader(buf: *[header_len]u8, version: u32) void {
        buf[0..4].* = file_magic.*;
        std.mem.writeInt(u32, buf[4..8], version, .little);
    }

    /// Append a data file to the table (it becomes the active one).
    fn adoptFile(self: *Db, id: u32, h: Storage.Handle, version: u32) Allocator.Error!void {
        try self.files.ensureUnusedCapacity(self.gpa, 1);
        const df = try self.gpa.create(DataFile);
        df.* = .{ .id = id, .handle = h, .size = header_len, .version = version };
        self.files.appendAssumeCapacity(df);
    }

    pub fn active(self: *Db) *DataFile {
        return self.files.items[self.files.items.len - 1];
    }

    /// Name of data file `id` (or of its hint), caller frees.
    fn fileName(self: *Db, id: u32, comptime ext: []const u8) Allocator.Error![]u8 {
        if (id == legacy_id) return self.gpa.dupe(u8, self.path);
        return self.gpa.print("{s}.{d}." ++ ext, .{ self.path, id });
    }

    /// `<path>` is missing but `<path>.0.data` exists: a migration crashed
    /// between its renames. Finish it from the synced manifest temp.
    fn resumeMigration(self: *Db) OpenError!bool {
        if (!try self.migrationInFlight()) return false;
        self.store.rename(self.manifest_tmp, self.path) catch |e| switch (e) {
            // The temp is written and synced before the first rename, so a
            // `.0.data` without it is not a state this module leaves.
            error.FileNotFound => return error.Corrupt,
            else => return e,
        };
        try self.store.syncDir();
        return true;
    }

    /// Manifest layout (after the 8-byte header): next_file_id u32, n_files
    /// u32, n_obsolete u32, file ids [n_files]u32 in replay order (active
    /// last), obsolete ids [n_obsolete]u32, crc32 u32 over every byte before
    /// it. Written only by `writeManifest` (temp + sync + rename + dir sync),
    /// so it is never torn; a bad CRC is corruption.
    fn loadManifest(self: *Db, h: Storage.Handle, size: u64) LoadError!void {
        const ro = self.options.read_only;
        if (size > max_manifest_len or size < header_len + 16) return error.Corrupt;
        const buf = try self.gpa.alloc(u8, @intCast(size));
        defer self.gpa.free(buf);
        try self.store.preadFull(h, buf, 0);
        const body_end = buf.len - 4;
        if (std.hash.Crc32.hash(buf[0..body_end]) != std.mem.readInt(u32, buf[body_end..][0..4], .little))
            return error.Corrupt;
        const next_id = std.mem.readInt(u32, buf[8..12], .little);
        const n_files = std.mem.readInt(u32, buf[12..16], .little);
        const n_obsolete = std.mem.readInt(u32, buf[16..20], .little);
        if (n_files == 0 or (@as(u64, n_files) + n_obsolete) * 4 != body_end - 20) return error.Corrupt;
        // A foreign counter past the id space would collide with `legacy_id`
        // (the manifest's own path) or overflow on the next file creation.
        if (next_id > max_next_file_id) return error.Corrupt;
        const ids = buf[20..][0 .. n_files * 4];
        const obs = buf[20 + n_files * 4 ..][0 .. n_obsolete * 4];
        self.multi = true;
        self.next_file_id = next_id;

        var i: usize = 0;
        if (!ro) {
            try deleteIfPresent(self.store, self.manifest_tmp);
            // Files a finished merge retired, and files a crashed rotation or
            // merge created past `next_file_id` before naming them: never part
            // of the store, so delete them (named probes — never a listing).
            while (i < n_obsolete) : (i += 1) _ = try self.deleteDataFile(std.mem.readInt(u32, obs[i * 4 ..][0..4], .little));
            var stray = next_id;
            while (stray < legacy_id and try self.deleteDataFile(stray)) stray += 1;
        }

        i = 0;
        while (i < n_files) : (i += 1) {
            const id = std.mem.readInt(u32, ids[i * 4 ..][0..4], .little);
            if (id >= next_id) return error.Corrupt;
            const name = try self.fileName(id, "data");
            defer self.gpa.free(name);
            const last = i + 1 == n_files;
            // `OpenMode` has no "existing, read-write": a writer probes with
            // `.read_only` first, so a listed file that is missing is refused
            // without being created empty (which would erase the evidence and
            // write to a directory whose open fails).
            const probe = self.store.open(name, .read_only) catch |e| switch (e) {
                // Gone between our manifest read and now: a writer's merge.
                error.FileNotFound => return if (ro) error.Retry else error.Corrupt,
                else => return e,
            };
            const fh = if (ro) probe else blk: {
                self.store.close(probe);
                break :blk try self.store.open(name, .open_or_create);
            };
            const fsize = self.store.size(fh) catch |e| {
                self.store.close(fh);
                return e;
            };
            var hdr: [header_len]u8 = undefined;
            const ok = fsize >= header_len and blk: {
                self.store.preadFull(fh, &hdr, 0) catch |e| {
                    self.store.close(fh);
                    return e;
                };
                break :blk std.mem.eql(u8, hdr[0..4], file_magic);
            };
            const version = if (ok) std.mem.readInt(u32, hdr[4..8], .little) else 0;
            if (!ok or (version != version_plain and version != version_expiry and version != version_batch)) {
                // Every listed file was created and synced, header included,
                // before a manifest named it.
                self.store.close(fh);
                return error.Corrupt;
            }
            if (last and version != version_expiry and version != version_batch) {
                // Every data file a multi-file store creates is version 2 or
                // 4 (`putExpiring` relies on it for the active file).
                self.store.close(fh);
                return error.Corrupt;
            }
            self.adoptFile(id, fh, version) catch |e| {
                self.store.close(fh);
                return e;
            };
            // A sealed file was synced before the next one was started, so a
            // bad record in it is rot, refused; only the active file may have
            // a torn tail to cut.
            const tail: Tail = if (!last) .refuse else if (ro) .stop else .truncate;
            try self.replay(self.active(), try self.loadHint(self.active(), fsize), fsize, tail);
        }
    }

    /// Delete data file `id` and its hint; false when the data file was not
    /// there.
    fn deleteDataFile(self: *Db, id: u32) (Allocator.Error || Storage.Error)!bool {
        const hint = try self.fileName(id, "hint");
        defer self.gpa.free(hint);
        try deleteIfPresent(self.store, hint);
        const data = try self.fileName(id, "data");
        defer self.gpa.free(data);
        self.store.delete(data) catch |e| switch (e) {
            error.FileNotFound => return false,
            else => return e,
        };
        return true;
    }

    /// Write the manifest for `ids` (replay order) atomically: temp, sync,
    /// rename over `<path>`, directory sync. The caller poisons on error.
    fn writeManifest(self: *Db, ids: []const u32, next_id: u32) (Allocator.Error || Storage.Error)!void {
        try self.writeManifestTemp(ids, next_id);
        try self.store.rename(self.manifest_tmp, self.path);
        try self.store.syncDir();
    }

    /// The manifest for `ids` into the synced temp `<path>.manifest`.
    fn writeManifestTemp(self: *Db, ids: []const u32, next_id: u32) (Allocator.Error || Storage.Error)!void {
        const n_obs = self.obsolete.items.len + self.pending.items.len;
        const len = header_len + 12 + (ids.len + n_obs) * 4 + 4;
        const buf = try self.gpa.alloc(u8, len);
        defer self.gpa.free(buf);
        writeHeader(buf[0..header_len], version_manifest);
        std.mem.writeInt(u32, buf[8..12], next_id, .little);
        std.mem.writeInt(u32, buf[12..16], @intCast(ids.len), .little);
        std.mem.writeInt(u32, buf[16..20], @intCast(n_obs), .little);
        var off: usize = 20;
        for (ids) |id| {
            std.mem.writeInt(u32, buf[off..][0..4], id, .little);
            off += 4;
        }
        for (self.obsolete.items) |id| {
            std.mem.writeInt(u32, buf[off..][0..4], id, .little);
            off += 4;
        }
        for (self.pending.items) |id| {
            std.mem.writeInt(u32, buf[off..][0..4], id, .little);
            off += 4;
        }
        std.mem.writeInt(u32, buf[off..][0..4], std.hash.Crc32.hash(buf[0..off]), .little);
        const t = try self.store.open(self.manifest_tmp, .create_truncate);
        defer self.store.close(t);
        try self.store.writeAll(t, buf, 0);
        try self.store.sync(t);
    }

    /// Close the store and free all memory. Under `SyncPolicy.always` there
    /// is nothing to sync; under the other policies un-synced writes get one
    /// best-effort `fsync` whose error cannot be returned — call `sync` first
    /// to learn it. Releases the cross-process lock — by closing
    /// the handle that holds it, the same mechanism the kernel applies when
    /// the process dies, so there is no path where a lock outlives its `Db`.
    ///
    /// Lifetime contract (not guarded, a violation is use after free): call
    /// `close` once, and only after every `Iterator` taken from this `Db` has
    /// been `deinit`ed; the `Db` must not be used afterwards.
    pub fn close(self: *Db) void {
        if (self.unsynced and !self.poisoned) self.store.sync(self.active().handle) catch {};
        if (!self.poisoned and !self.options.read_only) {
            // Leave no reservation at rest (a later `open` would cut it too).
            const act = self.active();
            if (act.reserved > act.size) {
                if (self.store.truncate(act.handle, act.size)) |_| {
                    self.store.sync(act.handle) catch {};
                } else |_| {}
            }
        }
        self.freeFiles();
        if (self.lock_file) |lh| self.store.close(lh);
        self.freeKeydir();
        self.obsolete.deinit(self.gpa);
        self.pending.deinit(self.gpa);
        for (self.retired.items) |df| {
            self.store.close(df.handle);
            self.gpa.destroy(df);
        }
        self.retired.deinit(self.gpa);
        self.gpa.free(self.path);
        self.gpa.free(self.tmp_path);
        self.gpa.free(self.manifest_tmp);
        self.gpa.free(self.lock_path);
        self.* = undefined;
    }

    fn freeFiles(self: *Db) void {
        for (self.files.items) |df| {
            self.store.close(df.handle);
            self.gpa.destroy(df);
        }
        self.files.deinit(self.gpa);
    }

    /// Reader (`Options.read_only`) only: reload the store as it is now —
    /// new writes, rotations, merges and compactions become visible. A
    /// full load (fast where merge outputs have hints); on error the old
    /// view stays. Live iterators keep reading their snapshot. A writer is
    /// always current: no-op.
    pub fn refresh(self: *Db) OpenError!void {
        if (!self.options.read_only) return;
        var fresh = try Db.open(self.gpa, self.store, self.path, self.options);
        self.lock.acquire();
        defer self.lock.release();
        self.retired.ensureUnusedCapacity(self.gpa, self.files.items.len) catch |e| {
            fresh.close();
            return e;
        };
        {
            self.rw.lock();
            defer self.rw.unlock();
            for (self.files.items) |df| {
                self.releaseLocked(df);
                if (std.mem.findScalar(*DataFile, self.retired.items, df) == null) self.gpa.destroy(df);
            }
            self.files.deinit(self.gpa);
            self.freeKeydir();
            self.files = fresh.files;
            self.keydir = fresh.keydir;
            self.multi = fresh.multi;
            self.next_file_id = fresh.next_file_id;
            self.dead_bytes = fresh.dead_bytes;
            self.expiring = fresh.expiring;
        }
        // What is left of `fresh`: its own paths and empty lists.
        fresh.obsolete.deinit(self.gpa);
        fresh.pending.deinit(self.gpa);
        fresh.retired.deinit(self.gpa);
        self.gpa.free(fresh.path);
        self.gpa.free(fresh.tmp_path);
        self.gpa.free(fresh.manifest_tmp);
        self.gpa.free(fresh.lock_path);
    }

    /// Insert or overwrite `key`. Under `SyncPolicy.always` (the default)
    /// durable when this returns: the record has been appended AND fsync'd
    /// (see the module doc for what fsync can and cannot promise); under the
    /// other policies at the next sync (`SyncPolicy`, `sync`). On a storage
    /// error the store poisons itself.
    /// Overwriting an expiring key removes its expiry.
    pub fn put(self: *Db, key: []const u8, value: []const u8) MutateError!void {
        if (self.options.read_only) return error.AccessDenied;
        self.lock.acquire();
        defer self.lock.release();
        return self.putLocked(key, value, no_expiry);
    }

    /// `put` with an expiry: from `expires_at_ms` (ms since the Unix epoch,
    /// read against `Options.clock`) on, `key` is absent to every read,
    /// `keys` and `count`; `compact` and `open` drop it from the file and
    /// memory. An instant already past is accepted and leaves the key absent
    /// at once (Redis `SET … EXAT` in the past does the same).
    ///
    /// The first expiring put into a store still at format version 1
    /// upgrades it to version 2 by running `compact` first — one full rewrite,
    /// once in the store's life — so that a reader knowing only version 1
    /// refuses the file instead of truncating it at the first expiring
    /// record. Compaction errors are returned as they are from `compact`.
    pub fn putExpiring(self: *Db, key: []const u8, value: []const u8, expires_at_ms: i64) CompactError!void {
        if (self.options.read_only) return error.AccessDenied;
        self.lock.acquire();
        defer self.lock.release();
        if (self.poisoned) return error.Poisoned;
        // `no_expiry` is the keydir's marker, not an instant; a key living to
        // the end of i64 time is a key without expiry.
        if (expires_at_ms == no_expiry) return self.putLocked(key, value, no_expiry);
        if (self.active().version < version_expiry) {
            // Only a single-file store can still be at version 1: every data
            // file a multi-file store creates is version 2.
            std.debug.assert(!self.multi);
            try self.compactLocked(version_expiry);
        }
        return self.putLocked(key, value, expires_at_ms);
    }

    /// `putExpiring` at `ttl_ms` from now (`Options.clock`), saturating.
    pub fn putTtl(self: *Db, key: []const u8, value: []const u8, ttl_ms: u64) CompactError!void {
        const now = self.options.clock.now();
        const ttl: i64 = std.math.cast(i64, ttl_ms) orelse std.math.maxInt(i64);
        // Saturates at `no_expiry`: a TTL past the end of i64 time never expires.
        return self.putExpiring(key, value, now +| ttl);
    }

    fn putLocked(self: *Db, key: []const u8, value: []const u8, expires_at: i64) MutateError!void {
        if (self.poisoned) return error.Poisoned;
        if (key.len > std.math.maxInt(u32)) return error.KeyTooLong;
        if (value.len > std.math.maxInt(u32)) return error.ValueTooLong;
        const expires = expires_at != no_expiry;
        std.debug.assert(!expires or self.active().version >= version_expiry);

        const rec_len: usize = @intCast(recordLenExp(expires, key.len, value.len));
        const rec = try self.gpa.alloc(u8, rec_len);
        defer self.gpa.free(rec);
        encodeRecordExp(rec, if (expires) op_put_exp else op_put, expires_at, key, value);

        // Reserve all keydir memory BEFORE the write hits the disk, so a
        // durable record can never fail to be reflected in memory.
        const existing = self.keydir.getPtr(key);
        var new_key: ?[]u8 = null;
        if (existing == null) {
            new_key = try self.gpa.dupe(u8, key);
            // May rehash: readers must not be inside the map meanwhile.
            self.rw.lock();
            defer self.rw.unlock();
            self.keydir.ensureUnusedCapacity(self.gpa, 1) catch |e| {
                self.gpa.free(new_key.?);
                return e;
            };
        }
        errdefer if (new_key) |k| self.gpa.free(k);

        // Write (and sync) outside the keydir lock: readers go on serving
        // the previous value meanwhile, and never see this one before the
        // policy made it durable. `existing` stays valid — only writers,
        // serialized by `lock`, change the map.
        const off = try self.appendLocked(rec);

        self.rw.lock();
        defer self.rw.unlock();
        const entry = Entry{ .file = self.active(), .off = off, .key_len = @intCast(key.len), .val_len = @intCast(value.len), .expires_at = expires_at };
        if (existing) |e| {
            self.supersede(e.*);
            if (e.expires()) self.expiring -= 1;
            e.* = entry;
        } else {
            self.keydir.putAssumeCapacity(new_key.?, entry);
        }
        self.addLive(entry);
        if (expires) self.expiring += 1;
    }

    /// Account `e` as no longer pointed at (overwritten or deleted).
    fn supersede(self: *Db, e: Entry) void {
        const len = e.recLen();
        e.file.live_bytes -= len;
        e.file.live_keys -= 1;
        e.file.dead_bytes += len;
        e.file.dead_keys += 1;
        self.dead_bytes += len;
    }

    fn addLive(_: *Db, e: Entry) void {
        e.file.live_bytes += e.recLen();
        e.file.live_keys += 1;
    }

    /// Account a record that never was live (tombstone, expired at replay).
    fn addDead(self: *Db, df: *DataFile, len: u64) void {
        df.dead_bytes += len;
        df.dead_keys += 1;
        self.dead_bytes += len;
    }

    /// Delete `key` (append a durable tombstone). Deleting an absent key is
    /// a no-op — no I/O, no error. A key that has expired but is still in
    /// memory (not yet dropped by `compact`/`open`) gets its tombstone
    /// anyway: without it, a wall clock stepped back before the expiry would
    /// bring the deleted key back.
    pub fn delete(self: *Db, key: []const u8) MutateError!void {
        if (self.options.read_only) return error.AccessDenied;
        self.lock.acquire();
        defer self.lock.release();
        if (self.poisoned) return error.Poisoned;
        const existing = self.keydir.getPtr(key) orelse return;

        const rec_len: usize = @intCast(recordLen(key.len, 0));
        const rec = try self.gpa.alloc(u8, rec_len);
        defer self.gpa.free(rec);
        encodeRecord(rec, op_del, key, "");

        _ = try self.appendLocked(rec);

        self.rw.lock();
        defer self.rw.unlock();
        self.supersede(existing.*);
        self.addDead(self.active(), rec_len);
        if (existing.expires()) self.expiring -= 1;
        const kv = self.keydir.fetchRemove(key).?;
        self.gpa.free(@constCast(kv.key));
    }

    /// Start an atomic batch (SPEC § "Atomic batch"): `put`/`putTtl`/
    /// `delete` into it, then `commit` — the whole batch becomes durable and
    /// visible together or, after a crash, not at all. The batch is private
    /// to the caller until `commit` and takes no lock; release it with
    /// `deinit`. A batch must not outlive its `Db`.
    pub fn batch(self: *Db) Batch {
        return .{ .db = self };
    }

    /// Append `b` as one envelope (one write, one sync under `.always`) and
    /// apply its records to the keydir under one exclusive keydir lock.
    /// Caller holds the writer lock. A delete in a batch always writes its
    /// tombstone (the key may have been put earlier in the same batch).
    fn commitBatchLocked(self: *Db, b: *Batch) MutateError!void {
        if (self.poisoned) return error.Poisoned;
        const ops = b.ops.items;
        if (ops.len == 0) return;
        const buf = b.buf.items;
        const body_len = buf.len - rec_fixed;
        buf[4] = op_batch;
        std.mem.writeInt(u32, buf[5..9], 0, .little);
        std.mem.writeInt(u32, buf[9..13], @intCast(body_len), .little);
        std.mem.writeInt(u32, buf[0..4], std.hash.Crc32.hash(buf[4..]), .little);

        // All keydir memory first, so that a batch that reached the disk can
        // not fail to reach the keydir: one owned copy of each put's key (the
        // ones an earlier operation of the batch or the keydir already holds
        // are freed afterwards) and room for every one of them.
        const dups = try self.gpa.alloc(?[]u8, ops.len);
        defer self.gpa.free(dups);
        @memset(dups, null);
        defer for (dups) |d| if (d) |k| self.gpa.free(k);
        var n_puts: usize = 0;
        for (ops, dups) |op, *d| {
            if (op.op == op_del) continue;
            d.* = try self.gpa.dupe(u8, buf[op.rec_off + op.keyOff() ..][0..op.key_len]);
            n_puts += 1;
        }
        {
            // May rehash: readers must not be inside the map meanwhile.
            self.rw.lock();
            defer self.rw.unlock();
            try self.keydir.ensureUnusedCapacity(self.gpa, @intCast(n_puts)); // ops <= 4 GiB / 13 bytes
        }

        const start = try self.appendVersioned(buf, version_batch);

        self.rw.lock();
        defer self.rw.unlock();
        const act = self.active();
        // The envelope's own header belongs to no key.
        act.dead_bytes += rec_fixed;
        self.dead_bytes += rec_fixed;
        for (ops, dups) |op, *d| {
            const key = buf[op.rec_off + op.keyOff() ..][0..op.key_len];
            const rec_off = start + op.rec_off;
            if (op.op == op_del) {
                self.addDead(act, recordLen(op.key_len, 0));
                if (self.keydir.getPtr(key)) |existing| {
                    self.supersede(existing.*);
                    if (existing.expires()) self.expiring -= 1;
                    const kv = self.keydir.fetchRemove(key).?;
                    self.gpa.free(@constCast(kv.key));
                }
                continue;
            }
            const entry = Entry{ .file = act, .off = rec_off, .key_len = op.key_len, .val_len = op.val_len, .expires_at = op.expires_at };
            if (self.keydir.getPtr(key)) |existing| {
                self.supersede(existing.*);
                if (existing.expires()) self.expiring -= 1;
                existing.* = entry;
            } else {
                self.keydir.putAssumeCapacity(d.*.?, entry);
                d.* = null;
            }
            self.addLive(entry);
            if (entry.expires()) self.expiring += 1;
        }
    }

    /// Append `rec` at the end of the log and sync it as `Options.sync`
    /// says. Poisons the store on any storage error. Caller holds the lock
    /// and advances `end` afterwards.
    /// Returns the record's offset in the (possibly new) active file.
    fn appendLocked(self: *Db, rec: []const u8) MutateError!u64 {
        return self.appendVersioned(rec, version_plain);
    }

    /// `appendLocked` for a record that needs a file of at least `min_version`
    /// (a batch envelope: `version_batch`): an older active file is sealed
    /// and a new one started, the way a full one is. A new file keeps a
    /// store that has batches on version 4, so that a rotation does not
    /// make the next batch rotate again.
    fn appendVersioned(self: *Db, rec: []const u8, min_version: u32) MutateError!u64 {
        const cur = self.active();
        const upgrade = cur.version < min_version;
        if (upgrade or (cur.size > header_len and cur.size + rec.len > self.options.max_file_size))
            self.rotateLocked(if (min_version >= version_batch or cur.version >= version_batch) version_batch else version_expiry) catch |e| {
                self.poisoned = true;
                return e;
            };
        const act = self.active();
        const off = act.size;
        if (self.options.preallocate != 0 and !self.prealloc_off and off + rec.len > act.reserved) {
            const want = off + rec.len + self.options.preallocate;
            const got = self.store.allocate(act.handle, want) catch |e| {
                self.poisoned = true;
                return e;
            };
            if (got) act.reserved = want else self.prealloc_off = true;
        }
        self.store.writeAll(act.handle, rec, off) catch |e| {
            self.poisoned = true;
            return e;
        };
        // Atomic: `fileStats` reads it under the shared lock, which a write
        // does not take (only writers ever store it).
        @atomicStore(u64, &act.size, off + rec.len, .monotonic);
        self.unsynced = true;
        const due = switch (self.options.sync) {
            .always => true,
            .none => false,
            .interval_ms => |ms| self.options.sync_clock.now() -| self.last_sync_ms >= ms,
        };
        if (due) try self.syncLocked();
        return off;
    }

    /// Seal the active file and start a new one. A single-file store becomes
    /// a multi-file one here (migration). Caller holds the writer lock and
    /// poisons on error: the namespace may be half-changed until reopen.
    fn rotateLocked(self: *Db, version: u32) (Allocator.Error || Storage.Error)!void {
        // Seal: everything in the old file durable before a newer file can
        // exist — what lets `open` treat a bad record in a sealed file as rot.
        // A reservation's zeros would be such a bad record: cut them first.
        const old = self.active();
        if (old.reserved > old.size) try self.store.truncate(old.handle, old.size);
        old.reserved = 0;
        try self.store.sync(old.handle);
        self.markSynced();

        if (self.next_file_id >= max_next_file_id) return error.NoSpaceLeft; // file id space used up
        // Memory first: once the manifest names the new file, nothing may
        // fail to reflect it.
        try self.files.ensureUnusedCapacity(self.gpa, 1);
        const df = try self.gpa.create(DataFile);
        var df_owned = true;
        defer if (df_owned) self.gpa.destroy(df);

        const id = self.next_file_id;
        const name = try self.fileName(id, "data");
        defer self.gpa.free(name);
        const h = try self.store.open(name, .create_truncate);
        var h_owned = true;
        defer if (h_owned) self.store.close(h);
        var hdr: [header_len]u8 = undefined;
        writeHeader(&hdr, version);
        try self.store.writeAll(h, &hdr, 0);
        try self.store.sync(h);

        const ids = try self.gpa.alloc(u32, self.files.items.len + 1);
        defer self.gpa.free(ids);
        for (self.files.items, 0..) |f, i| ids[i] = if (f.id == legacy_id) 0 else f.id;
        ids[ids.len - 1] = id;
        if (!self.multi) {
            // Migration: the legacy data file becomes `<path>.0.data` and a
            // manifest takes `<path>`. The manifest temp is complete and
            // synced before the first rename, and the directory is synced
            // between the renames, so a crash leaves either the single-file
            // store or a `<path>.0.data` + temp that `open` finishes.
            try self.writeManifestTemp(ids, id + 1);
            const data0 = try self.fileName(0, "data");
            defer self.gpa.free(data0);
            try self.store.rename(self.path, data0);
            try self.store.syncDir();
            try self.store.rename(self.manifest_tmp, self.path);
            try self.store.syncDir();
        } else {
            try self.writeManifest(ids, id + 1);
        }

        self.rw.lock();
        defer self.rw.unlock();
        if (!self.multi) self.files.items[0].id = 0;
        self.multi = true;
        self.next_file_id = id + 1;
        df.* = .{ .id = id, .handle = h, .size = header_len, .version = version };
        self.files.appendAssumeCapacity(df);
        df_owned = false;
        h_owned = false;
    }

    fn syncLocked(self: *Db) MutateError!void {
        const act = self.active();
        // Into reserved space no metadata changed but what `allocate` did,
        // and a data-only sync carries the size it set.
        (if (act.reserved != 0) self.store.syncData(act.handle) else self.store.sync(act.handle)) catch |e| {
            self.poisoned = true;
            return e;
        };
        self.markSynced();
    }

    fn markSynced(self: *Db) void {
        self.unsynced = false;
        if (self.options.sync == .interval_ms) self.last_sync_ms = self.options.sync_clock.now();
    }

    /// Make every acknowledged write durable now (`fsync`) — Bitcask's
    /// `sync/1`. A no-op when nothing is un-synced, so under
    /// `SyncPolicy.always` it never touches the disk. A sync error poisons
    /// the store like a write error: what reached the media is unknown.
    pub fn sync(self: *Db) MutateError!void {
        if (self.options.read_only) return; // nothing of ours to sync
        self.lock.acquire();
        defer self.lock.release();
        if (self.poisoned) return error.Poisoned;
        if (self.unsynced) try self.syncLocked();
    }

    /// The keydir entry of `key` if it is live now. Caller holds the lock.
    /// Reads the clock only for an entry that carries an expiry.
    fn liveEntry(self: *Db, key: []const u8) ?Entry {
        const e = self.keydir.get(key) orelse return null;
        if (e.expires() and !e.liveAt(self.options.clock.now())) return null;
        return e;
    }

    /// Read the current value of `key` into memory allocated from `gpa`
    /// (caller frees), or null if absent or expired. With `Options.read_verify` (the
    /// default) the whole record's CRC is re-checked — a rotten record
    /// yields `error.Corrupt`, never bad bytes. Reads work on a poisoned
    /// store (they describe the last consistent state).
    pub fn get(self: *Db, gpa: Allocator, key: []const u8) GetError!?[]u8 {
        self.rw.lockShared();
        defer self.rw.unlockShared();
        const e = self.liveEntry(key) orelse return null;

        const value = try gpa.alloc(u8, e.val_len);
        errdefer gpa.free(value);
        try self.readValueLocked(e, key, value);
        return value;
    }

    /// `get` into a caller-owned buffer: no allocation, so a read-heavy loop
    /// can reuse one buffer instead of churning the allocator per hit.
    /// Returns the sub-slice of `buf` holding the value, null when the key is
    /// absent, or `error.BufferTooSmall` when the value does not fit — the
    /// value is never truncated, since a short read that looks successful is
    /// worse than an error. `valueLen` sizes the buffer up front.
    ///
    /// Same locking, same `read_verify` CRC check as `get`.
    pub fn getBuf(self: *Db, buf: []u8, key: []const u8) (GetError || error{BufferTooSmall})!?[]u8 {
        self.rw.lockShared();
        defer self.rw.unlockShared();
        const e = self.liveEntry(key) orelse return null;
        if (e.val_len > buf.len) return error.BufferTooSmall;
        const value = buf[0..e.val_len];
        try self.readValueLocked(e, key, value);
        return value;
    }

    /// Byte length of `key`'s current value, or null if absent — for sizing a
    /// `getBuf` buffer. Pure in-memory (the keydir holds the length).
    pub fn valueLen(self: *Db, key: []const u8) ?u32 {
        self.rw.lockShared();
        defer self.rw.unlockShared();
        const e = self.liveEntry(key) orelse return null;
        return e.val_len;
    }

    /// `key`'s expiry, or null if absent or already expired. Pure in-memory.
    pub fn expiresAt(self: *Db, key: []const u8) ?Expiry {
        self.rw.lockShared();
        defer self.rw.unlockShared();
        const e = self.liveEntry(key) orelse return null;
        return if (e.expires()) .{ .at_ms = e.expires_at } else .never;
    }

    /// Fill `value` (already sized to `e.val_len`) from the log. Caller holds
    /// the lock.
    ///
    /// One read per record: borrowed from the backend when it can lend (an
    /// mmap'ed `FsStorage`, a cache in front), else one `pread` of the whole
    /// record into a stack buffer. A get used to be three preads (header,
    /// key, value), and a syscall is most of a resident get's cost (perf
    /// 2026-10-25: 40 % of `get_hit` in syscall entry/exit). A record over
    /// `small_record` is streamed as before.
    fn readValueLocked(self: *Db, e: Entry, key: []const u8, value: []u8) GetError!void {
        const key_off = e.keyOff();
        const val_off = key_off + e.key_len;
        const hdr_len: usize = @intCast(key_off - e.off);
        const verify = self.options.read_verify;
        const at: u64 = if (verify) e.off else val_off;
        const len = std.math.cast(usize, if (verify) @as(u64, hdr_len) + e.key_len + e.val_len else e.val_len) orelse return error.Corrupt;
        if (try self.store.preadRef(e.file.handle, len, at)) |r| {
            defer self.store.releaseRef(r);
            const rec = r.bytes[0..len];
            if (verify) try checkRecord(e, hdr_len, key, rec);
            @memcpy(value, rec[len - e.val_len ..]);
            return;
        }
        if (!verify) return self.store.preadFull(e.file.handle, value, val_off);
        if (len <= small_record) {
            var buf: [small_record]u8 = undefined;
            try self.store.preadFull(e.file.handle, buf[0..len], e.off);
            try checkRecord(e, hdr_len, key, buf[0..len]);
            @memcpy(value, buf[len - e.val_len .. len]);
            return;
        }

        // Full-record verification: header fields must match the keydir and
        // the CRC must hold over op+lens[+expiry]+key+value.
        var hdr: [rec_fixed + exp_len]u8 = undefined;
        try self.store.preadFull(e.file.handle, hdr[0..hdr_len], e.off);
        try checkHeader(e, hdr[0..hdr_len]);
        var crc = std.hash.Crc32.init();
        crc.update(hdr[4..hdr_len]);
        // Stream the key in bounded chunks; it must equal the requested key.
        var kbuf: [512]u8 = undefined;
        var koff: u64 = 0;
        while (koff < e.key_len) {
            const n: usize = @intCast(@min(kbuf.len, e.key_len - koff));
            try self.store.preadFull(e.file.handle, kbuf[0..n], key_off + koff);
            if (!std.mem.eql(u8, kbuf[0..n], key[@intCast(koff)..][0..n])) return error.Corrupt;
            crc.update(kbuf[0..n]);
            koff += n;
        }
        try self.store.preadFull(e.file.handle, value, val_off);
        crc.update(value);
        if (crc.final() != std.mem.readInt(u32, hdr[0..4], .little)) return error.Corrupt;
    }

    /// Largest record `readValueLocked` reads in one `pread` (stack buffer).
    const small_record = 4096;

    /// A record's header must match the keydir entry it was found by.
    fn checkHeader(e: Entry, hdr: []const u8) error{Corrupt}!void {
        if (hdr[4] != (if (e.expires()) op_put_exp else op_put) or
            std.mem.readInt(u32, hdr[5..9], .little) != e.key_len or
            std.mem.readInt(u32, hdr[9..13], .little) != e.val_len)
            return error.Corrupt;
        if (e.expires() and std.mem.readInt(i64, hdr[rec_fixed..][0..exp_len], .little) != e.expires_at)
            return error.Corrupt;
    }

    /// The whole record in memory: header, the requested key, and the CRC
    /// over everything after the CRC field.
    fn checkRecord(e: Entry, hdr_len: usize, key: []const u8, rec: []const u8) error{Corrupt}!void {
        try checkHeader(e, rec[0..hdr_len]);
        if (!std.mem.eql(u8, rec[hdr_len..][0..e.key_len], key)) return error.Corrupt;
        if (std.hash.Crc32.hash(rec[4..]) != std.mem.readInt(u32, rec[0..4], .little)) return error.Corrupt;
    }

    /// Whether `key` currently has a value (pure in-memory check).
    pub fn exists(self: *Db, key: []const u8) bool {
        self.rw.lockShared();
        defer self.rw.unlockShared();
        return self.liveEntry(key) != null;
    }

    /// Number of live keys (pure in-memory). O(1) while no key carries an
    /// expiry; otherwise one pass over the keydir, since a key can expire
    /// without any operation touching it.
    pub fn count(self: *Db) usize {
        self.rw.lockShared();
        defer self.rw.unlockShared();
        if (self.expiring == 0) return self.keydir.count();
        const now = self.options.clock.now();
        var n: usize = 0;
        var it = self.keydir.valueIterator();
        while (it.next()) |e| n += @intFromBool(e.liveAt(now));
        return n;
    }

    /// Copies of the live keys that start with `prefix` (`""` = all), sorted
    /// bytewise ascending — Bitcask's `list_keys`. A snapshot taken under the
    /// lock: later writes do not change it. Pure in-memory; the values are
    /// not read (use `get` per key).
    pub fn keys(self: *Db, gpa: Allocator, prefix: []const u8) Allocator.Error!KeyList {
        var out: std.ArrayList([]u8) = .empty;
        errdefer {
            for (out.items) |k| gpa.free(k);
            out.deinit(gpa);
        }
        {
            self.rw.lockShared();
            defer self.rw.unlockShared();
            const now: i64 = if (self.expiring == 0) 0 else self.options.clock.now();
            var it = self.keydir.iterator();
            while (it.next()) |kv| {
                if (!std.mem.startsWith(u8, kv.key_ptr.*, prefix)) continue;
                if (kv.value_ptr.expires() and !kv.value_ptr.liveAt(now)) continue;
                try out.ensureUnusedCapacity(gpa, 1);
                out.appendAssumeCapacity(try gpa.dupe(u8, kv.key_ptr.*));
            }
        }
        std.sort.pdq([]u8, out.items, {}, struct {
            fn lessThan(_: void, a: []u8, b: []u8) bool {
                return keyLess(a, b);
            }
        }.lessThan);
        return .{ .keys = try out.toOwnedSlice(gpa) };
    }

    /// One page of `scanKeys`: at most `limit` owned key copies, sorted
    /// bytewise ascending.
    pub const ScanPage = struct {
        keys: [][]u8,
        /// More live keys under the prefix sorted after the last one listed,
        /// as of this call. False = the scan is complete.
        more: bool,

        /// The cursor for the next call: the last key listed, or null for an
        /// empty page. Borrowed from the page — copy it before `deinit`.
        pub fn last(p: ScanPage) ?[]const u8 {
            return if (p.keys.len == 0) null else p.keys[p.keys.len - 1];
        }

        pub fn deinit(p: ScanPage, gpa: Allocator) void {
            for (p.keys) |k| gpa.free(k);
            gpa.free(p.keys);
        }
    };

    pub const ScanError = Allocator.Error || error{
        /// `limit` was 0.
        InvalidLimit,
    };

    /// A paged scan of the live keys starting with `prefix` (`""` = all):
    /// the at most `limit` smallest of those that sort strictly after
    /// `after` (null = from the start), sorted bytewise ascending. Resume
    /// with `after = page.last()` while `page.more`.
    ///
    /// Memory per call is bounded by `limit` (a heap of `limit` borrowed
    /// keys, then `limit` copies), never by the store; the time is one pass
    /// over the keydir under the shared keydir lock per page (no ordered
    /// index), so a full scan in pages of `limit` costs `count / limit`
    /// passes. No lock and nothing pinned between calls.
    ///
    /// Consistency: each page is a snapshot of the keydir at its call; the
    /// cursor is a key, not a position, so across pages (writes, deletes,
    /// merges, compactions, a reopen in between):
    /// - a key live for the whole scan is listed exactly once;
    /// - no key is listed twice and keys come in strictly ascending order;
    /// - a key put between pages is listed iff it sorts after the cursor
    ///   at the next call; a key deleted (or expired) between pages is not
    ///   listed if it sorts after the cursor, and stays listed if an earlier
    ///   page already returned it — read it with `get` to see it is gone.
    /// Values are not read; use `get` per key (as for `keys`).
    pub fn scanKeys(self: *Db, gpa: Allocator, prefix: []const u8, after: ?[]const u8, limit: usize) ScanError!ScanPage {
        if (limit == 0) return error.InvalidLimit;
        var n: usize = 0;
        var more = false;
        var out_buf: ?[][]u8 = null;
        var copied: usize = 0;
        errdefer if (out_buf) |out| {
            for (out[0..copied]) |k| gpa.free(k);
            gpa.free(out);
        };
        {
            self.rw.lockShared();
            defer self.rw.unlockShared();
            const heap = try gpa.alloc(Scan.Slot, @min(limit, self.keydir.count()));
            defer gpa.free(heap);
            const now: i64 = if (self.expiring == 0) 0 else self.options.clock.now();
            var it = self.keydir.iterator();
            while (it.next()) |kv| {
                const k = kv.key_ptr.*;
                if (!std.mem.startsWith(u8, k, prefix)) continue;
                if (after) |a| {
                    if (!keyLess(a, k)) continue;
                }
                if (kv.value_ptr.expires() and !kv.value_ptr.liveAt(now)) continue;
                // Keep the `limit` smallest in a max-heap (root = largest).
                if (n < heap.len) {
                    heap[n] = k;
                    Scan.siftUp(heap, n);
                    n += 1;
                } else {
                    // Full: every key from here on that is not kept is a
                    // key after the page.
                    more = true;
                    if (keyLess(k, heap[0])) {
                        heap[0] = k;
                        Scan.siftDown(heap[0..n], 0);
                    }
                }
            }
            // Copied BEFORE `unlockShared`: the heap borrows the keydir's
            // own key bytes, which a writer frees (delete, overwrite of an
            // expired key, compaction's keydir rebuild) as soon as it gets the
            // exclusive lock. Raced by the paged scan in "concurrency: readers
            // alongside puts, deletes and compactions" (run it under TSan).
            const out = try gpa.alloc([]u8, n);
            out_buf = out;
            while (copied < n) : (copied += 1) out[copied] = try gpa.dupe(u8, heap[copied]);
        }
        const out = out_buf.?;
        std.sort.pdq([]u8, out, {}, struct {
            fn lessThan(_: void, a: []u8, b: []u8) bool {
                return keyLess(a, b);
            }
        }.lessThan);
        return .{ .keys = out, .more = more };
    }

    /// The bounded max-heap `scanKeys` keeps its page in.
    const Scan = struct {
        const Slot = []const u8;

        fn siftUp(h: []Slot, start: usize) void {
            var i = start;
            while (i > 0) {
                const parent = (i - 1) / 2;
                if (!keyLess(h[parent], h[i])) break;
                std.mem.swap(Slot, &h[parent], &h[i]);
                i = parent;
            }
        }

        fn siftDown(h: []Slot, start: usize) void {
            var i = start;
            while (true) {
                const l = 2 * i + 1;
                if (l >= h.len) break;
                var big = l;
                if (l + 1 < h.len and keyLess(h[l], h[l + 1])) big = l + 1;
                if (!keyLess(h[i], h[big])) break;
                std.mem.swap(Slot, &h[i], &h[big]);
                i = big;
            }
        }
    };

    /// A consistent snapshot of the live keys under a prefix and their
    /// values, in key order — Bitcask's `fold` / iterator. See `iterator`.
    pub const Iterator = struct {
        db: *Db,
        gpa: Allocator,
        items: []Item,
        pinned: []*DataFile,
        i: usize = 0,
        value: std.ArrayListUnmanaged(u8) = .empty,

        const Item = struct { key: []u8, e: Entry };

        pub const Pair = struct { key: []const u8, value: []const u8 };

        /// The next key and value, or null at the end. Both slices belong to
        /// the iterator and stay valid until the next `next` or `deinit`. The
        /// value is read as of the snapshot — a later write, delete, merge
        /// or compaction does not change what the iterator returns — and is
        /// CRC-checked like `get` (`Options.read_verify`).
        pub fn next(it: *Iterator) GetError!?Pair {
            if (it.i == it.items.len) return null;
            const item = it.items[it.i];
            it.i += 1;
            try it.value.resize(it.gpa, item.e.val_len);
            it.db.rw.lockShared();
            defer it.db.rw.unlockShared();
            try it.db.readValueLocked(item.e, item.key, it.value.items);
            return .{ .key = item.key, .value = it.value.items };
        }

        /// Pairs not yet returned.
        pub fn remaining(it: *const Iterator) usize {
            return it.items.len - it.i;
        }

        /// Release the snapshot. Must come before the `Db` is closed.
        pub fn deinit(it: *Iterator) void {
            for (it.items) |item| it.gpa.free(item.key);
            it.gpa.free(it.items);
            for (it.pinned) |df| it.db.unpin(df);
            it.gpa.free(it.pinned);
            it.value.deinit(it.gpa);
            it.* = undefined;
        }
    };

    /// Snapshot the live keys starting with `prefix` (`""` = all) for
    /// iteration in bytewise key order; values are read as of this moment
    /// by `Iterator.next`. Holds no lock between calls: writers, merges and
    /// compactions go on, and the files the snapshot points into stay
    /// readable (pinned) until `deinit`. Memory: a copy of every listed key.
    pub fn iterator(self: *Db, gpa: Allocator, prefix: []const u8) Allocator.Error!Iterator {
        var items: std.ArrayList(Iterator.Item) = .empty;
        errdefer {
            for (items.items) |item| gpa.free(item.key);
            items.deinit(gpa);
        }
        var pinned: std.ArrayList(*DataFile) = .empty;
        errdefer pinned.deinit(gpa);
        {
            self.rw.lockShared();
            defer self.rw.unlockShared();
            try pinned.ensureTotalCapacity(gpa, self.files.items.len);
            const now: i64 = if (self.expiring == 0) 0 else self.options.clock.now();
            var it = self.keydir.iterator();
            while (it.next()) |kv| {
                if (!std.mem.startsWith(u8, kv.key_ptr.*, prefix)) continue;
                if (kv.value_ptr.expires() and !kv.value_ptr.liveAt(now)) continue;
                try items.ensureUnusedCapacity(gpa, 1);
                items.appendAssumeCapacity(.{ .key = try gpa.dupe(u8, kv.key_ptr.*), .e = kv.value_ptr.* });
                if (std.mem.findScalar(*DataFile, pinned.items, kv.value_ptr.file) == null)
                    pinned.appendAssumeCapacity(kv.value_ptr.file);
            }
            // Pinned under the shared lock: no merge can swap a file out
            // between the snapshot and the pin.
            for (pinned.items) |df| _ = df.pins.fetchAdd(1, .acq_rel);
        }
        // Keys are unique, so an unstable sort orders them the same; std's
        // stable block sort was 45 % of a 100 000-key scan (perf 2026-10-25).
        std.sort.pdq(Iterator.Item, items.items, {}, struct {
            fn lessThan(_: void, a: Iterator.Item, b: Iterator.Item) bool {
                return keyLess(a.key, b.key);
            }
        }.lessThan);
        const pinned_slice = pinned.toOwnedSlice(gpa) catch |e| {
            for (pinned.items) |df| self.unpin(df);
            return e;
        };
        const items_slice = items.toOwnedSlice(gpa) catch |e| {
            for (pinned_slice) |df| self.unpin(df);
            gpa.free(pinned_slice);
            return e;
        };
        return .{ .db = self, .gpa = gpa, .items = items_slice, .pinned = pinned_slice };
    }

    /// Bytes the log currently wastes on overwritten/deleted records and on
    /// expired keys — the caller's signal for when `compact` is worth it (v0
    /// compaction is caller-driven; automatic thresholds are a noted phase).
    pub fn deadBytes(self: *Db) u64 {
        self.rw.lockShared();
        defer self.rw.unlockShared();
        if (self.expiring == 0) return self.dead_bytes;
        const now = self.options.clock.now();
        var dead = self.dead_bytes;
        var it = self.keydir.valueIterator();
        while (it.next()) |e| {
            if (!e.liveAt(now)) dead += e.recLen();
        }
        return dead;
    }

    /// Rewrite the live records into fresh files and swap them in
    /// atomically; expired keys are left out and dropped from memory.
    ///
    /// Single-file store: one new file, temp + fsync + rename over `<path>`
    /// + dir fsync. Multi-file store: new data files (split at
    /// `max_file_size`), each synced, then one manifest naming them and
    /// listing the old files as obsolete, then the old files are deleted.
    /// Either way a crash before the swap leaves the old store untouched and
    /// from the swap on `open` finds the complete new one — never a mix.
    /// Errors before the swap leave the store fully usable (the new files
    /// are discarded); errors at/after it poison the store (the namespace
    /// state is uncertain until reopen).
    pub fn compact(self: *Db) CompactError!void {
        if (self.options.read_only) return error.AccessDenied;
        self.merge_lock.acquire();
        defer self.merge_lock.release();
        self.lock.acquire();
        defer self.lock.release();
        if (self.poisoned) return error.Poisoned;
        if (self.multi) return self.mergeAllLocked();
        return self.compactLocked(self.active().version);
    }

    /// One data file as `fileStats` reports it — Bitcask's `status`.
    pub const FileStat = struct {
        /// 0 for a single-file store's only file.
        id: u32,
        size: u64,
        live_keys: u64,
        live_bytes: u64,
        /// Superseded, deleted, and (at the time of the call) expired records.
        dead_keys: u64,
        dead_bytes: u64,
        /// The file writes go to; never part of a merge.
        active: bool,

        /// Bitcask's fragmentation: dead records as a percentage of all.
        pub fn fragmentation(s: FileStat) u8 {
            const total = s.live_keys + s.dead_keys;
            return if (total == 0) 0 else @intCast(s.dead_keys * 100 / total);
        }
    };

    /// Per-file statistics, in replay order (the active file last). Caller
    /// frees.
    pub fn fileStats(self: *Db, gpa: Allocator) Allocator.Error![]FileStat {
        self.rw.lockShared();
        defer self.rw.unlockShared();
        const out = try gpa.alloc(FileStat, self.files.items.len);
        for (self.files.items, out, 0..) |df, *st, i| st.* = .{
            .id = if (df.id == legacy_id) 0 else df.id,
            .size = @atomicLoad(u64, &df.size, .monotonic),
            .live_keys = df.live_keys,
            .live_bytes = df.live_bytes,
            .dead_keys = df.dead_keys,
            .dead_bytes = df.dead_bytes,
            .active = i + 1 == self.files.items.len,
        };
        if (self.expiring != 0) {
            // An expired key still in memory is dead weight in its file.
            const now = self.options.clock.now();
            var it = self.keydir.valueIterator();
            while (it.next()) |e| {
                if (e.liveAt(now)) continue;
                const i = std.mem.findScalar(*DataFile, self.files.items, e.file).?;
                const len = e.recLen();
                out[i].live_keys -= 1;
                out[i].live_bytes -= len;
                out[i].dead_keys += 1;
                out[i].dead_bytes += len;
            }
        }
        return out;
    }

    /// When a merge is due and which files join it — Bitcask's merge
    /// triggers and thresholds, with its defaults.
    pub const MergeThresholds = struct {
        /// A merge is due when some sealed file has at least this
        /// fragmentation (percent) …
        trigger_fragmentation: u8 = 60,
        /// … or at least this many dead bytes.
        trigger_dead_bytes: u64 = 512 << 20,
        /// A due merge takes every sealed file with at least this
        /// fragmentation, …
        threshold_fragmentation: u8 = 40,
        /// … at least this many dead bytes, …
        threshold_dead_bytes: u64 = 128 << 20,
        /// … or fewer bytes than this.
        small_file: u64 = 10 << 20,
    };

    /// The ids of the sealed files a merge should take now, or null when no
    /// trigger fires (Bitcask's `needs_merge`). Pass the result to `merge`;
    /// caller frees. A single-file store has no sealed file: null (use
    /// `compact`).
    pub fn mergePlan(self: *Db, gpa: Allocator, t: MergeThresholds) Allocator.Error!?[]u32 {
        const stats = try self.fileStats(gpa);
        defer gpa.free(stats);
        const due = for (stats) |st| {
            if (!st.active and (st.fragmentation() >= t.trigger_fragmentation or st.dead_bytes >= t.trigger_dead_bytes))
                break true;
        } else false;
        if (!due) return null;
        var ids: std.ArrayList(u32) = .empty;
        errdefer ids.deinit(gpa);
        for (stats) |st| {
            if (st.active) continue;
            if (st.fragmentation() >= t.threshold_fragmentation or st.dead_bytes >= t.threshold_dead_bytes or st.size < t.small_file)
                try ids.append(gpa, st.id);
        }
        return try ids.toOwnedSlice(gpa);
    }

    /// Merge the sealed files `ids` (from `mergePlan` or `fileStats`; ids
    /// that are not sealed files of this store are ignored): their live
    /// records go into new files that take their place, and they are deleted.
    /// Unlike `compact`, the active file and other sealed files are not
    /// touched, and the copying runs without the writer lock — writers and
    /// readers go on, and a key written meanwhile simply keeps its newer
    /// record. Only the final swap (manifest + keydir) excludes them.
    ///
    /// Deletion markers in the merged files are kept while an older sealed
    /// file outside the merge might still hold a value they hide; expired
    /// records become such markers. Crash safety and errors as `compact`.
    pub fn merge(self: *Db, ids: []const u32) CompactError!void {
        if (self.options.read_only) return error.AccessDenied;
        self.merge_lock.acquire();
        defer self.merge_lock.release();

        // Which files, at which replay positions. Only a merge or `compact`
        // changes the sealed part of `files` (we hold the merge lock); a
        // rotation meanwhile only appends.
        var sel: std.ArrayListUnmanaged(*DataFile) = .empty;
        defer sel.deinit(self.gpa);
        var sel_pos: std.ArrayListUnmanaged(usize) = .empty;
        defer sel_pos.deinit(self.gpa);
        var first_unmerged: usize = std.math.maxInt(usize);
        // Taken with the file list: `expiring` changes with the keydir, under `rw`.
        var any_expiring = false;
        {
            self.rw.lockShared();
            defer self.rw.unlockShared();
            if (!self.multi) return;
            any_expiring = self.expiring != 0;
            for (self.files.items[0 .. self.files.items.len - 1], 0..) |df, pos| {
                if (std.mem.findScalar(u32, ids, df.id) != null) {
                    try sel.append(self.gpa, df);
                    try sel_pos.append(self.gpa, pos);
                } else if (first_unmerged == std.math.maxInt(usize)) {
                    first_unmerged = pos;
                }
            }
        }
        if (sel.items.len == 0) return;
        // No expiring key, no clock read (the `Options.clock` contract): a
        // record's expiry can then only belong to a key already overwritten.
        const now: i64 = if (any_expiring) self.options.clock.now() else 0;

        const Move = struct {
            key: []u8,
            from: *DataFile,
            from_off: u64,
            /// null: the record had expired — drop the key if still there.
            to: ?*DataFile,
            to_off: u64,
            len: u64,
        };
        var moves: std.ArrayListUnmanaged(Move) = .empty;
        defer {
            for (moves.items) |m| self.gpa.free(m.key);
            moves.deinit(self.gpa);
        }
        var outs: std.ArrayListUnmanaged(*DataFile) = .empty;
        defer outs.deinit(self.gpa);
        var swapped = false;
        var named = false;
        defer if (!swapped) {
            self.lock.acquire();
            defer self.lock.release();
            for (outs.items) |df| {
                self.store.close(df.handle);
                if (!named) _ = self.deleteDataFile(df.id) catch {};
                self.dropPending(df.id);
                df.hint.deinit(self.gpa);
                self.gpa.destroy(df);
            }
        };

        var rec: std.ArrayListUnmanaged(u8) = .empty;
        defer rec.deinit(self.gpa);
        for (sel.items, sel_pos.items) |df, pos| {
            // A marker here guards a value in an older file only if such a
            // file stays outside the merge.
            const keep_markers = first_unmerged < pos;
            var off: u64 = header_len;
            while (off < df.size) {
                var hdr: [rec_fixed + exp_len]u8 = undefined;
                try self.store.preadFull(df.handle, hdr[0..rec_fixed], off);
                const op = hdr[4];
                // A batch envelope: its records follow, ordinary ones.
                if (op == op_batch) {
                    off += rec_fixed;
                    continue;
                }
                const key_len = std.mem.readInt(u32, hdr[5..9], .little);
                const val_len = std.mem.readInt(u32, hdr[9..13], .little);
                const body: u64 = rec_fixed + @as(u64, if (op == op_put_exp) exp_len else 0);
                const len = body + key_len + val_len;
                // Replay validated the sealed file at open; a mismatch now is
                // rot since, never copied.
                if (len > df.size - off) return error.Corrupt;
                try rec.resize(self.gpa, @intCast(len));
                try self.store.preadFull(df.handle, rec.items, off);
                if (std.hash.Crc32.hash(rec.items[4..]) != std.mem.readInt(u32, rec.items[0..4], .little))
                    return error.Corrupt;
                const key = rec.items[@intCast(body)..][0..key_len];
                const expires_at: i64 = if (op == op_put_exp) std.mem.readInt(i64, rec.items[rec_fixed..][0..exp_len], .little) else no_expiry;
                const rec_off = off;
                off += len;

                var live = false;
                var present = false;
                {
                    self.rw.lockShared();
                    defer self.rw.unlockShared();
                    if (self.keydir.get(key)) |e| {
                        present = true;
                        live = e.file == df and e.off == rec_off;
                    }
                }
                if (op == op_del) {
                    if (keep_markers and !present) _ = try self.mergeWrite(&outs, null, key);
                    continue;
                }
                if (!live) continue;
                try moves.ensureUnusedCapacity(self.gpa, 1);
                const key_copy = try self.gpa.dupe(u8, key);
                if (expires_at <= now) {
                    moves.appendAssumeCapacity(.{ .key = key_copy, .from = df, .from_off = rec_off, .to = null, .to_off = 0, .len = 0 });
                    if (keep_markers) _ = try self.mergeWrite(&outs, null, key);
                } else {
                    const at = self.mergeWrite(&outs, rec.items, key) catch |e| {
                        self.gpa.free(key_copy);
                        return e;
                    };
                    moves.appendAssumeCapacity(.{ .key = key_copy, .from = df, .from_off = rec_off, .to = at.file, .to_off = at.off, .len = len });
                }
            }
        }
        if (outs.items.len > 0) try self.finishOutput(outs.items[outs.items.len - 1]);

        // ── swap ──
        self.lock.acquire();
        defer self.lock.release();
        if (self.poisoned) return error.Poisoned;
        var new_files: std.ArrayListUnmanaged(*DataFile) = .empty;
        defer new_files.deinit(self.gpa);
        const last_sel = sel.items[sel.items.len - 1];
        for (self.files.items) |df| {
            if (df == last_sel) {
                try new_files.appendSlice(self.gpa, outs.items);
            } else if (std.mem.findScalar(*DataFile, sel.items, df) == null) {
                try new_files.append(self.gpa, df);
            }
        }
        const new_ids = try self.gpa.alloc(u32, new_files.items.len);
        defer self.gpa.free(new_ids);
        for (new_files.items, new_ids) |df, *id| id.* = df.id;
        try self.files.ensureTotalCapacity(self.gpa, new_files.items.len);
        try self.retired.ensureUnusedCapacity(self.gpa, sel.items.len);
        try self.obsolete.ensureUnusedCapacity(self.gpa, sel.items.len);
        for (sel.items) |df| self.obsolete.appendAssumeCapacity(df.id);
        for (outs.items) |df| self.dropPending(df.id);
        self.writeManifestTemp(new_ids, self.next_file_id) catch |e| {
            self.obsolete.shrinkRetainingCapacity(self.obsolete.items.len - sel.items.len);
            return e;
        };
        named = true;
        self.store.rename(self.manifest_tmp, self.path) catch |e| {
            self.poisoned = true;
            return e;
        };
        self.store.syncDir() catch |e| {
            self.poisoned = true;
            return e;
        };

        {
            self.rw.lock();
            defer self.rw.unlock();
            swapped = true;
            // The outputs' markers, counted dead in their file by
            // `mergeWrite`, join the store's total now.
            for (outs.items) |o| self.dead_bytes += o.dead_bytes;
            for (moves.items) |m| {
                const e = self.keydir.getPtr(m.key) orelse {
                    if (m.to) |to| self.addDead(to, m.len);
                    continue;
                };
                if (e.file != m.from or e.off != m.from_off) {
                    // Rewritten meanwhile: the copy is dead weight.
                    if (m.to) |to| self.addDead(to, m.len);
                    continue;
                }
                if (m.to) |to| {
                    e.file = to;
                    e.off = m.to_off;
                    self.addLive(e.*);
                } else {
                    const kv = self.keydir.fetchRemove(m.key).?;
                    if (kv.value.expires()) self.expiring -= 1;
                    self.gpa.free(@constCast(kv.key));
                }
            }
            for (sel.items) |df| {
                self.dead_bytes -= df.dead_bytes;
                self.releaseLocked(df);
            }
            self.files.clearRetainingCapacity();
            self.files.appendSliceAssumeCapacity(new_files.items);
        }
        self.retireFiles(sel.items);
    }

    /// Append `rec` (or, when null, a deletion marker for `key`) to the
    /// current merge output, starting a new one when there is none or it
    /// would cross `max_file_size`. A marker is accounted dead at once.
    fn mergeWrite(self: *Db, outs: *std.ArrayListUnmanaged(*DataFile), rec: ?[]const u8, key: []const u8) CompactError!struct { file: *DataFile, off: u64 } {
        var marker: std.ArrayListUnmanaged(u8) = .empty;
        defer marker.deinit(self.gpa);
        const bytes = rec orelse blk: {
            try marker.resize(self.gpa, @intCast(recordLen(key.len, 0)));
            encodeRecord(marker.items, op_del, key, "");
            break :blk marker.items;
        };
        const need_new = outs.items.len == 0 or blk: {
            const o = outs.items[outs.items.len - 1];
            break :blk o.size > header_len and o.size + bytes.len > self.options.max_file_size;
        };
        if (need_new) {
            if (outs.items.len > 0) try self.finishOutput(outs.items[outs.items.len - 1]);
            self.lock.acquire();
            defer self.lock.release();
            try self.startOutput(outs);
        }
        const out = outs.items[outs.items.len - 1];
        const off = out.size;
        try self.hintAppend(out, bytes, off);
        try self.store.writeAll(out.handle, bytes, off);
        out.size += bytes.len;
        if (rec == null) {
            out.dead_bytes += bytes.len;
            out.dead_keys += 1;
            // Joins the store's total at the swap (`addDead` there would
            // count it twice); see `merge`.
        }
        return .{ .file = out, .off = off };
    }

    /// Single-file `compact` writing the new file at format `version`.
    /// Caller holds the writer lock and has checked `poisoned`.
    fn compactLocked(self: *Db, version: u32) CompactError!void {
        std.debug.assert(!self.multi);
        const act = self.active();
        var moves: std.ArrayListUnmanaged(*Entry) = .empty;
        defer moves.deinit(self.gpa);
        const new_offs = try self.gpa.alloc(u64, self.keydir.count());
        defer self.gpa.free(new_offs);
        try moves.ensureTotalCapacity(self.gpa, self.keydir.count());
        // Expired keys: left out of the new file, removed from the keydir
        // only once the new file is in place.
        var expired: std.ArrayListUnmanaged([]const u8) = .empty;
        defer expired.deinit(self.gpa);
        const now: i64 = if (self.expiring == 0) 0 else self.options.clock.now();

        try self.retired.ensureUnusedCapacity(self.gpa, 1);
        const ndf = try self.gpa.create(DataFile);
        var swapped = false;
        defer if (!swapped) self.gpa.destroy(ndf);
        const tmp = try self.store.open(self.tmp_path, .create_truncate);
        defer if (!swapped) {
            self.store.close(tmp);
            self.store.delete(self.tmp_path) catch {};
        };

        var hdr: [header_len]u8 = undefined;
        writeHeader(&hdr, version);
        try self.store.writeAll(tmp, &hdr, 0);

        var new_end: u64 = header_len;
        var live_bytes: u64 = 0;
        const ordered = try self.inLogOrder();
        defer self.gpa.free(ordered);
        for (ordered) |kv| {
            const e = kv.value_ptr;
            if (!e.liveAt(now)) {
                try expired.append(self.gpa, kv.key_ptr.*);
                continue;
            }
            const len = try self.copyRecord(e.*, tmp, new_end, null);
            new_offs[moves.items.len] = new_end;
            moves.appendAssumeCapacity(e);
            new_end += len;
            live_bytes += len;
        }
        try self.store.sync(tmp);

        self.store.rename(self.tmp_path, self.path) catch |e| {
            self.poisoned = true;
            return e;
        };
        self.store.syncDir() catch |e| {
            self.poisoned = true;
            return e;
        };

        // The temp handle IS the new data file (rename moved the name, not
        // the file). Point the keydir at the new offsets — with no reader
        // inside, since readers pread through the entry's file.
        self.rw.lock();
        defer self.rw.unlock();
        swapped = true;
        ndf.* = .{ .id = act.id, .handle = tmp, .size = new_end, .version = version, .live_bytes = live_bytes, .live_keys = moves.items.len };
        for (moves.items, new_offs[0..moves.items.len]) |e, off| {
            e.file = ndf;
            e.off = off;
        }
        self.files.items[0] = ndf;
        // The old file's name now belongs to the new one; only the handle
        // and the struct go (at once, or at its iterators' last unpin).
        self.releaseLocked(act);
        if (std.mem.findScalar(*DataFile, self.retired.items, act) == null) self.gpa.destroy(act);
        // Removal leaves the other entries in place (no rehash), so the
        // pointers above stayed valid; drop the expired ones only now.
        for (expired.items) |k| {
            const kv = self.keydir.fetchRemove(k).?;
            self.gpa.free(@constCast(kv.key));
            self.expiring -= 1;
        }
        self.dead_bytes = 0;
        // The new file was synced before the rename: a durability barrier.
        self.markSynced();
    }

    /// Copy `e`'s record verbatim (its CRC stays valid) to `dst` at `off`,
    /// refusing to copy rot. Returns its length.
    fn copyRecord(self: *Db, e: Entry, dst: Storage.Handle, off: u64, hint: ?*std.ArrayListUnmanaged(u8)) CompactError!u64 {
        const len: usize = @intCast(e.recLen());
        const rec = try self.gpa.alloc(u8, len);
        defer self.gpa.free(rec);
        try self.store.preadFull(e.file.handle, rec, e.off);
        if (std.hash.Crc32.hash(rec[4..]) != std.mem.readInt(u32, rec[0..4], .little))
            return error.Corrupt;
        if (hint) |h| try hintEncode(self.gpa, h, rec, off);
        try self.store.writeAll(dst, rec, off);
        return len;
    }

    /// Record the hint entry for `rec`, about to be written at `off` of the
    /// merge output `df`.
    fn hintAppend(self: *Db, df: *DataFile, rec: []const u8, off: u64) Allocator.Error!void {
        return hintEncode(self.gpa, &df.hint, rec, off);
    }

    fn hintEncode(gpa: Allocator, h: *std.ArrayListUnmanaged(u8), rec: []const u8, off: u64) Allocator.Error!void {
        const op = rec[4];
        const key_len = std.mem.readInt(u32, rec[5..9], .little);
        const body: usize = rec_fixed + @as(usize, if (op == op_put_exp) exp_len else 0);
        const at = h.items.len;
        try h.resize(gpa, at + hint_entry_fixed + key_len);
        const e = h.items[at..];
        e[0] = op;
        @memcpy(e[1..9], rec[5..13]); // key_len, val_len
        std.mem.writeInt(u64, e[9..17], off, .little);
        const exp: i64 = if (op == op_put_exp) std.mem.readInt(i64, rec[rec_fixed..][0..exp_len], .little) else no_expiry;
        std.mem.writeInt(i64, e[17..25], exp, .little);
        @memcpy(e[hint_entry_fixed..], rec[body..][0..key_len]);
    }

    /// A merge output is complete: sync it, then write its hint (not
    /// atomically — a torn hint fails its CRC and `open` replays the data
    /// file instead) and sync that.
    fn finishOutput(self: *Db, df: *DataFile) CompactError!void {
        try self.store.sync(df.handle);
        defer df.hint.clearAndFree(self.gpa);
        var hdr: [header_len]u8 = undefined;
        hdr[0..4].* = hint_magic.*;
        std.mem.writeInt(u32, hdr[4..8], hint_version, .little);
        var tail: [12]u8 = undefined;
        std.mem.writeInt(u64, tail[0..8], df.size, .little);
        var crc = std.hash.Crc32.init();
        crc.update(&hdr);
        crc.update(df.hint.items);
        crc.update(tail[0..8]);
        std.mem.writeInt(u32, tail[8..12], crc.final(), .little);
        const name = try self.fileName(df.id, "hint");
        defer self.gpa.free(name);
        const h = try self.store.open(name, .create_truncate);
        defer self.store.close(h);
        try self.store.writeAll(h, &hdr, 0);
        try self.store.writeAll(h, df.hint.items, header_len);
        try self.store.writeAll(h, &tail, header_len + df.hint.items.len);
        try self.store.sync(h);
    }

    /// Multi-file `compact`: every live record into new files. Caller holds
    /// the writer lock and has checked `poisoned`.
    fn mergeAllLocked(self: *Db) CompactError!void {
        std.debug.assert(self.multi);
        const Move = struct { e: *Entry, file: *DataFile, off: u64 };
        var moves: std.ArrayListUnmanaged(Move) = .empty;
        defer moves.deinit(self.gpa);
        try moves.ensureTotalCapacity(self.gpa, self.keydir.count());
        var expired: std.ArrayListUnmanaged([]const u8) = .empty;
        defer expired.deinit(self.gpa);
        const now: i64 = if (self.expiring == 0) 0 else self.options.clock.now();

        // New files, in order; on any error before the manifest swap they
        // are closed and deleted, and the store is as it was.
        var outs: std.ArrayListUnmanaged(*DataFile) = .empty;
        defer outs.deinit(self.gpa);
        var swapped = false;
        // From the manifest rename on, the outputs may be what `<path>`
        // names: an error there leaves them in place (the store is poisoned
        // and the next `open` decides from the manifest it finds).
        var named = false;
        defer if (!swapped) for (outs.items) |df| {
            self.store.close(df.handle);
            if (!named) _ = self.deleteDataFile(df.id) catch {};
            df.hint.deinit(self.gpa);
            self.gpa.destroy(df);
        };
        defer if (!swapped) for (outs.items) |df| self.dropPending(df.id);
        try self.startOutput(&outs);

        const ordered = try self.inLogOrder();
        defer self.gpa.free(ordered);
        for (ordered) |kv| {
            const e = kv.value_ptr;
            if (!e.liveAt(now)) {
                try expired.append(self.gpa, kv.key_ptr.*);
                continue;
            }
            var out = outs.items[outs.items.len - 1];
            if (out.size > header_len and out.size + e.recLen() > self.options.max_file_size) {
                try self.finishOutput(out);
                try self.startOutput(&outs);
                out = outs.items[outs.items.len - 1];
            }
            const len = try self.copyRecord(e.*, out.handle, out.size, &out.hint);
            moves.appendAssumeCapacity(.{ .e = e, .file = out, .off = out.size });
            out.size += len;
            out.live_bytes += len;
            out.live_keys += 1;
        }
        const last = outs.items[outs.items.len - 1];
        try self.finishOutput(last);

        const ids = try self.gpa.alloc(u32, outs.items.len);
        defer self.gpa.free(ids);
        for (outs.items, ids) |df, *id| id.* = df.id;
        const n_old = self.files.items.len;
        try self.obsolete.ensureUnusedCapacity(self.gpa, n_old);
        try self.files.ensureTotalCapacity(self.gpa, outs.items.len);
        try self.retired.ensureUnusedCapacity(self.gpa, n_old);
        const old = try self.gpa.dupe(*DataFile, self.files.items);
        defer self.gpa.free(old);
        for (old) |df| self.obsolete.appendAssumeCapacity(df.id);
        // The outputs become files: no longer pending in this manifest.
        for (outs.items) |df| self.dropPending(df.id);
        self.writeManifestTemp(ids, self.next_file_id) catch |e| {
            self.obsolete.shrinkRetainingCapacity(self.obsolete.items.len - old.len);
            return e;
        };
        named = true;
        self.store.rename(self.manifest_tmp, self.path) catch |e| {
            self.poisoned = true;
            return e;
        };
        self.store.syncDir() catch |e| {
            self.poisoned = true;
            return e;
        };

        {
            self.rw.lock();
            defer self.rw.unlock();
            swapped = true;
            for (moves.items) |m| {
                m.e.file = m.file;
                m.e.off = m.off;
            }
            for (expired.items) |k| {
                const kv = self.keydir.fetchRemove(k).?;
                self.gpa.free(@constCast(kv.key));
                self.expiring -= 1;
            }
            self.files.clearRetainingCapacity();
            self.files.appendSliceAssumeCapacity(outs.items);
            self.dead_bytes = 0;
            self.markSynced();
            for (old) |df| self.releaseLocked(df);
        }
        self.retireFiles(old);
    }

    /// A file leaves the store: close its handle now, or — while an
    /// `Iterator` pins it — at the last unpin. Caller holds the writer lock
    /// and the exclusive keydir lock (so no iterator can pin it meanwhile)
    /// and has reserved a `retired` slot.
    fn releaseLocked(self: *Db, df: *DataFile) void {
        if (df.pins.load(.acquire) == 0) {
            self.store.close(df.handle);
        } else {
            self.retired.appendAssumeCapacity(df);
        }
    }

    /// Delete released data files by name and free the unpinned ones. The
    /// manifest lists them as obsolete, so a crash or an error here only
    /// delays a deletion to the next `open`.
    fn retireFiles(self: *Db, old: []const *DataFile) void {
        for (old) |df| {
            const gone = if (self.deleteDataFile(df.id)) |_| true else |_| false;
            if (gone) {
                const at = std.mem.findScalar(u32, self.obsolete.items, df.id).?;
                _ = self.obsolete.orderedRemove(at);
            }
            if (std.mem.findScalar(*DataFile, self.retired.items, df) == null) self.gpa.destroy(df);
        }
    }

    /// An iterator let go of `df`: at the last unpin of a retired file,
    /// close and free it.
    fn unpin(self: *Db, df: *DataFile) void {
        if (df.pins.fetchSub(1, .acq_rel) != 1) return;
        self.lock.acquire();
        defer self.lock.release();
        const at = std.mem.findScalar(*DataFile, self.retired.items, df) orelse return;
        _ = self.retired.swapRemove(at);
        self.store.close(df.handle);
        self.gpa.destroy(df);
    }

    fn dropPending(self: *Db, id: u32) void {
        if (std.mem.findScalar(u32, self.pending.items, id)) |at| _ = self.pending.swapRemove(at);
    }

    /// Create the next merge output (header written, not yet synced) under
    /// a fresh id, recorded as pending. Caller holds the writer lock, so ids
    /// are created in the order they are handed out — what lets `open`'s
    /// stray probe stop at the first missing id.
    fn startOutput(self: *Db, outs: *std.ArrayListUnmanaged(*DataFile)) CompactError!void {
        if (self.next_file_id >= max_next_file_id) return error.NoSpaceLeft; // file id space used up
        try outs.ensureUnusedCapacity(self.gpa, 1);
        try self.pending.ensureUnusedCapacity(self.gpa, 1);
        const df = try self.gpa.create(DataFile);
        errdefer self.gpa.destroy(df);
        const id = self.next_file_id;
        self.next_file_id += 1;
        const name = try self.fileName(id, "data");
        defer self.gpa.free(name);
        const h = try self.store.open(name, .create_truncate);
        errdefer {
            self.store.close(h);
            _ = self.deleteDataFile(id) catch {};
        }
        var hdr: [header_len]u8 = undefined;
        writeHeader(&hdr, version_expiry);
        try self.store.writeAll(h, &hdr, 0);
        df.* = .{ .id = id, .handle = h, .size = header_len, .version = version_expiry };
        outs.appendAssumeCapacity(df);
        self.pending.appendAssumeCapacity(id);
    }

    // ── internals ───────────────────────────────────────────────────────────

    const KeydirEntry = keyedhash.StringMap(Entry).Map.Entry;

    /// The keydir's entries by data file and offset. A compaction writes them
    /// in this order: the keydir's own order follows a per-store random hash
    /// key, and what reaches the storage must not.
    fn inLogOrder(self: *Db) Allocator.Error![]KeydirEntry {
        const out = try self.gpa.alloc(KeydirEntry, self.keydir.count());
        var it = self.keydir.iterator();
        for (out) |*slot| slot.* = it.next().?;
        std.sort.pdq(KeydirEntry, out, {}, struct {
            fn less(_: void, a: KeydirEntry, b: KeydirEntry) bool {
                if (a.value_ptr.file.id != b.value_ptr.file.id) return a.value_ptr.file.id < b.value_ptr.file.id;
                return a.value_ptr.off < b.value_ptr.off;
            }
        }.less);
        return out;
    }

    fn freeKeydir(self: *Db) void {
        var it = self.keydir.keyIterator();
        while (it.next()) |k| self.gpa.free(@constCast(k.*));
        self.keydir.deinit(self.gpa);
    }

    /// Apply one record (from the data file or its hint) to the keydir: a
    /// delete, or a put that has expired by `now`, removes the key; a put
    /// sets it. True when `key` (allocated by the caller) now belongs to the
    /// keydir.
    fn applyRecord(self: *Db, df: *DataFile, op: u8, key: []u8, off: u64, val_len: u32, expires_at: i64, now: i64) Allocator.Error!bool {
        const key_len: u32 = @intCast(key.len);
        const rec_len = recordLenExp(op == op_put_exp, key_len, val_len);
        if (op == op_del or (op == op_put_exp and expires_at <= now)) {
            if (self.keydir.fetchRemove(key)) |kv| {
                self.supersede(kv.value);
                if (kv.value.expires()) self.expiring -= 1;
                self.gpa.free(@constCast(kv.key));
            }
            self.addDead(df, rec_len);
            return false;
        }
        const gop = try self.keydir.getOrPut(self.gpa, key);
        const owned = !gop.found_existing;
        if (gop.found_existing) {
            self.supersede(gop.value_ptr.*);
            if (gop.value_ptr.expires()) self.expiring -= 1;
        }
        gop.value_ptr.* = .{ .file = df, .off = off, .key_len = key_len, .val_len = val_len, .expires_at = expires_at };
        self.addLive(gop.value_ptr.*);
        if (op == op_put_exp) self.expiring += 1;
        return owned;
    }

    /// Apply `df`'s hint if it has a valid one (merge outputs only). Returns
    /// where replay continues: the data length the hint describes, or the
    /// header when there is no usable hint — missing, torn, foreign, or
    /// describing more data than the file holds. A hint is checked whole
    /// before any entry is applied.
    fn loadHint(self: *Db, df: *DataFile, file_size: u64) OpenError!u64 {
        const name = try self.fileName(df.id, "hint");
        defer self.gpa.free(name);
        const h = self.store.open(name, .read_only) catch |e| switch (e) {
            error.FileNotFound => return header_len,
            else => return e,
        };
        defer self.store.close(h);
        const size = try self.store.size(h);
        // header + data_len + crc is 20 bytes; an entry is `hint_entry_fixed`
        // + key where its record is at least `rec_fixed` + key, so no hint of
        // this file's data can exceed twice the data plus the framing. A bigger
        // one is foreign (or runaway): not read, the data file is replayed.
        if (size < header_len + 12 or size > 2 * file_size + 20) return header_len;
        const buf = try self.gpa.alloc(u8, @intCast(size));
        defer self.gpa.free(buf);
        try self.store.preadFull(h, buf, 0);
        if (!std.mem.eql(u8, buf[0..4], hint_magic) or std.mem.readInt(u32, buf[4..8], .little) != hint_version)
            return header_len;
        const crc_at = buf.len - 4;
        if (std.hash.Crc32.hash(buf[0..crc_at]) != std.mem.readInt(u32, buf[crc_at..][0..4], .little))
            return header_len;
        const data_len = std.mem.readInt(u64, buf[crc_at - 8 ..][0..8], .little);
        if (data_len < header_len or data_len > file_size) return header_len;
        const entries = buf[header_len .. crc_at - 8];

        // Structure first: every entry whole, offsets ascending inside the
        // described data. Nothing is applied from a hint that fails this.
        var i: usize = 0;
        var next_off: u64 = header_len;
        while (i < entries.len) {
            if (entries.len - i < hint_entry_fixed) return header_len;
            const e = entries[i..];
            const op = e[0];
            const key_len = std.mem.readInt(u32, e[1..5], .little);
            const val_len = std.mem.readInt(u32, e[5..9], .little);
            const off = std.mem.readInt(u64, e[9..17], .little);
            if (op != op_put and op != op_del and op != op_put_exp) return header_len;
            if (op == op_del and val_len != 0) return header_len;
            if (op == op_put_exp and df.version < version_expiry) return header_len;
            // The expiry field must agree with the op, as `replay` requires of a record.
            const entry_expires = std.mem.readInt(i64, e[17..25], .little);
            if ((op == op_put_exp) == (entry_expires == no_expiry)) return header_len;
            if (entries.len - i - hint_entry_fixed < key_len) return header_len;
            if (off != next_off) return header_len;
            next_off = off + recordLenExp(op == op_put_exp, key_len, val_len);
            if (next_off > data_len) return header_len;
            i += hint_entry_fixed + key_len;
        }
        if (next_off != data_len) return header_len;

        const now: i64 = if (df.version >= version_expiry) self.options.clock.now() else 0;
        i = 0;
        while (i < entries.len) {
            const e = entries[i..];
            const key_len = std.mem.readInt(u32, e[1..5], .little);
            const key = try self.gpa.dupe(u8, e[hint_entry_fixed..][0..key_len]);
            const owned = self.applyRecord(df, e[0], key, std.mem.readInt(u64, e[9..17], .little), std.mem.readInt(u32, e[5..9], .little), std.mem.readInt(i64, e[17..25], .little), now) catch |err| {
                self.gpa.free(key);
                return err;
            };
            if (!owned) self.gpa.free(key);
            i += hint_entry_fixed + key_len;
        }
        return data_len;
    }

    /// Replay data file `df` from after its header, rebuilding the keydir.
    /// Stops at the first torn/corrupt record; with `allow_truncate` (the
    /// active file) truncates it back to the last good one (crash recovery:
    /// committed data survives, a half-written tail is discarded), otherwise
    /// (a sealed file, synced before any later file existed) refuses with
    /// `error.Corrupt`. A record that has expired by now counts as a delete
    /// of its key: it is the key's latest word, and it says "absent".
    /// What `replay` does at the first record that does not check out.
    const Tail = enum {
        /// The writer's active file: cut it there (crash recovery).
        truncate,
        /// A sealed file: refuse, it was synced whole.
        refuse,
        /// A reader's view of a live writer's active file: stop there,
        /// change nothing (the record may be mid-write).
        stop,
    };

    /// A window over a data file for `replay`'s sequential scan: one pread
    /// per `replay_window` bytes instead of three or more per record.
    const ReplayWindow = struct {
        buf: []u8,
        start: u64 = 0,
        len: usize = 0,

        /// `n` bytes at `off` (`n <= buf.len`, `off + n <= file_size`).
        fn view(w: *ReplayWindow, store: Storage, h: Storage.Handle, file_size: u64, off: u64, n: usize) ![]const u8 {
            // The contract above: a view past the end would hand back bytes
            // the window never read (a batch's length checks keep it so).
            std.debug.assert(off + n <= file_size);
            if (off < w.start or off + n > w.start + w.len) {
                w.start = off;
                w.len = @intCast(@min(w.buf.len, file_size - off));
                try store.preadFull(h, w.buf[0..w.len], off);
            }
            const at: usize = @intCast(off - w.start);
            return w.buf[at..][0..n];
        }
    };
    const replay_window = 64 << 10;

    /// One batch envelope at `off` (`hdr` its first `rec_fixed` bytes, at
    /// least that many bytes remain in the file): null when it does not
    /// check out — nothing of it is applied then, and replay treats the
    /// place as the torn tail. Otherwise applies its records in order and
    /// returns the envelope's length. Two passes: the first walks the
    /// records, checks that they tile the body exactly and are records this
    /// module writes, and the CRC over the whole; only the second allocates
    /// and touches the keydir.
    fn replayBatch(self: *Db, df: *DataFile, win: *ReplayWindow, off: u64, file_size: u64, hdr: [rec_fixed]u8, now: i64) OpenError!?u64 {
        const key_len = std.mem.readInt(u32, hdr[5..9], .little);
        const val_len = std.mem.readInt(u32, hdr[9..13], .little);
        if (df.version < version_batch) return null; // not in a v1/v2 file
        if (key_len != 0 or val_len == 0) return null;
        if (val_len > file_size - off - rec_fixed) return null; // torn body
        const end = off + rec_fixed + val_len;
        var crc = std.hash.Crc32.init();
        crc.update(hdr[4..]);
        var pos = off + rec_fixed;
        while (pos < end) {
            const r = try self.batchRecord(df, win, pos, end, file_size) orelse return null;
            // Each inner record also carries its own CRC (what `get` and
            // merge verify later): one that does not hold refuses the
            // whole envelope here, as a plain record's would.
            const want = std.mem.readInt(u32, (try win.view(self.store, df.handle, file_size, pos, 4))[0..4], .little);
            var inner = std.hash.Crc32.init();
            var done: u64 = 0;
            while (done < r.len) {
                const n: usize = @intCast(@min(replay_window, r.len - done));
                const b = try win.view(self.store, df.handle, file_size, pos + done, n);
                crc.update(b);
                inner.update(if (done == 0) b[4..] else b); // n >= rec_fixed on the first view
                done += n;
            }
            if (inner.final() != want) return null;
            pos += r.len;
        }
        if (crc.final() != std.mem.readInt(u32, hdr[0..4], .little)) return null;

        pos = off + rec_fixed;
        while (pos < end) {
            // Pass 1 accepted these bytes; they can only differ now if
            // another process rewrote the file in between — refuse, never panic.
            const r = try self.batchRecord(df, win, pos, end, file_size) orelse return error.Corrupt;
            const key = try self.gpa.alloc(u8, r.key_len);
            var key_owned = true;
            defer if (key_owned) self.gpa.free(key);
            if (r.key_len <= replay_window) {
                @memcpy(key, try win.view(self.store, df.handle, file_size, pos + r.body, r.key_len));
            } else {
                try self.store.preadFull(df.handle, key, pos + r.body);
            }
            if (try self.applyRecord(df, r.op, key, pos, r.val_len, r.expires_at, now)) key_owned = false;
            pos += r.len;
        }
        // The envelope's header belongs to no key.
        df.dead_bytes += rec_fixed;
        self.dead_bytes += rec_fixed;
        return end - off;
    }

    const BatchRec = struct { op: u8, key_len: u32, val_len: u32, expires_at: i64, body: u64, len: u64 };

    /// The record of a batch's body at `pos` (the body ends at `end`), or
    /// null when it is not one this module writes or does not fit.
    fn batchRecord(self: *Db, df: *DataFile, win: *ReplayWindow, pos: u64, end: u64, file_size: u64) OpenError!?BatchRec {
        const left = end - pos;
        if (left < rec_fixed) return null;
        const f = try win.view(self.store, df.handle, file_size, pos, @intCast(@min(left, rec_fixed + exp_len)));
        const op = f[4];
        const key_len = std.mem.readInt(u32, f[5..9], .little);
        const val_len = std.mem.readInt(u32, f[9..13], .little);
        // Not a batch inside a batch, and no op a v2 file would not know.
        if (op != op_put and op != op_del and op != op_put_exp) return null;
        if (op == op_del and val_len != 0) return null;
        const body: u64 = rec_fixed + @as(u64, if (op == op_put_exp) exp_len else 0);
        if (body > left) return null;
        if (@as(u64, key_len) + val_len > left - body) return null;
        const expires_at: i64 = if (op == op_put_exp) std.mem.readInt(i64, f[rec_fixed..][0..exp_len], .little) else no_expiry;
        // CRC-valid or not, never a record this module writes.
        if (op == op_put_exp and expires_at == no_expiry) return null;
        return .{ .op = op, .key_len = key_len, .val_len = val_len, .expires_at = expires_at, .body = body, .len = body + key_len + val_len };
    }

    fn replay(self: *Db, df: *DataFile, start: u64, file_size: u64, tail: Tail) OpenError!void {
        // The clock is read once, and only for a file that can hold expiry.
        const now: i64 = if (df.version >= version_expiry) self.options.clock.now() else 0;
        var win: ReplayWindow = .{ .buf = try self.gpa.alloc(u8, replay_window) };
        defer self.gpa.free(win.buf);
        var off: u64 = start;
        scan: while (off < file_size) {
            const remaining = file_size - off;
            if (remaining < rec_fixed) break; // torn fixed header
            const fixed = try win.view(self.store, df.handle, file_size, off, @intCast(@min(remaining, rec_fixed + exp_len)));
            const op = fixed[4];
            const key_len = std.mem.readInt(u32, fixed[5..9], .little);
            const val_len = std.mem.readInt(u32, fixed[9..13], .little);
            if (op == op_batch) {
                // A whole batch or nothing: applied only once its CRC holds.
                const hdr: [rec_fixed]u8 = fixed[0..rec_fixed].*;
                off += try self.replayBatch(df, &win, off, file_size, hdr, now) orelse break :scan;
                continue :scan;
            }
            if (op != op_put and op != op_del and op != op_put_exp) break; // corrupt op byte
            if (op == op_put_exp and df.version < version_expiry) break; // not in a v1 file
            if (op == op_del and val_len != 0) break;
            const expires = op == op_put_exp;
            const body: u64 = rec_fixed + @as(u64, if (expires) exp_len else 0);
            if (body > remaining) break; // torn expiry field
            if (@as(u64, key_len) + val_len > remaining - body) break; // torn body
            const rec_len = body + key_len + val_len;
            const stored_crc = std.mem.readInt(u32, fixed[0..4], .little);
            const expires_at: i64 = if (expires) std.mem.readInt(i64, fixed[rec_fixed..][0..exp_len], .little) else no_expiry;

            // CRC over op+lens[+expiry]+key+value; only the key is copied
            // (it may enter the keydir).
            var key: []u8 = undefined;
            if (rec_len <= replay_window) {
                const rec = try win.view(self.store, df.handle, file_size, off, @intCast(rec_len));
                if (std.hash.Crc32.hash(rec[4..]) != stored_crc) break :scan; // torn/corrupt
                key = try self.gpa.dupe(u8, rec[@intCast(body)..][0..key_len]);
            } else {
                // A record larger than the window: stream it in pieces.
                var crc = std.hash.Crc32.init();
                crc.update(fixed[4..@intCast(body)]);
                // Key and value are checked in window-sized pieces first: the
                // lengths are unverified until the CRC matches, so nothing is
                // allocated from them before that.
                var coff: u64 = 0;
                const kv_len: u64 = @as(u64, key_len) + val_len;
                while (coff < kv_len) {
                    const n: usize = @intCast(@min(replay_window, kv_len - coff));
                    crc.update(try win.view(self.store, df.handle, file_size, off + body + coff, n));
                    coff += n;
                }
                if (crc.final() != stored_crc) break :scan;
                key = try self.gpa.alloc(u8, key_len);
                errdefer self.gpa.free(key);
                try self.store.preadFull(df.handle, key, off + body);
            }
            var key_owned = true;
            defer if (key_owned) self.gpa.free(key);
            // CRC-valid, but not a record this module writes.
            if (expires and expires_at == no_expiry) break :scan;

            if (try self.applyRecord(df, op, key, off, val_len, expires_at, now)) key_owned = false;
            off += rec_len;
        }
        if (off < file_size) switch (tail) {
            .refuse => return error.Corrupt,
            .stop => {},
            .truncate => {
                // Torn/corrupt tail: discard it. Committed (fsync'd) records all
                // lie before `off` by construction.
                try self.store.truncate(df.handle, off);
                try self.store.sync(df.handle);
            },
        };
        df.size = off;
    }
};

/// An atomic batch of puts and deletes (`Db.batch`): `commit` writes them as
/// one envelope — one append, one sync under `SyncPolicy.always` — and makes
/// them visible to readers together. Operations apply in the order added, so
/// the last word on a key wins, exactly as if each had been its own call.
/// Not thread-safe by itself (one batch, one thread); different batches and
/// the `Db`'s other calls may run concurrently.
pub const Batch = struct {
    db: *Db,
    /// `rec_fixed` bytes of room for the envelope header (written at
    /// commit), then the operations as ordinary records.
    buf: std.ArrayListUnmanaged(u8) = .empty,
    ops: std.ArrayListUnmanaged(Op) = .empty,

    const Op = struct {
        op: u8,
        /// Offset of the record inside `buf`.
        rec_off: usize,
        key_len: u32,
        val_len: u32,
        expires_at: i64,

        fn keyOff(o: Op) usize {
            return rec_fixed + @as(usize, if (o.op == op_put_exp) exp_len else 0);
        }
    };

    pub fn deinit(b: *Batch) void {
        b.buf.deinit(b.db.gpa);
        b.ops.deinit(b.db.gpa);
        b.* = undefined;
    }

    /// Number of operations held.
    pub fn len(b: *const Batch) usize {
        return b.ops.items.len;
    }

    /// Drop every operation added so far.
    pub fn clear(b: *Batch) void {
        b.buf.clearRetainingCapacity();
        b.ops.clearRetainingCapacity();
    }

    /// Add "set `key` to `value`" (as `Db.put`).
    pub fn put(b: *Batch, key: []const u8, value: []const u8) BatchError!void {
        return b.add(op_put, no_expiry, key, value);
    }

    /// Add `Db.putExpiring`.
    pub fn putExpiring(b: *Batch, key: []const u8, value: []const u8, expires_at_ms: i64) BatchError!void {
        return b.add(if (expires_at_ms == no_expiry) op_put else op_put_exp, expires_at_ms, key, value);
    }

    /// Add `Db.putTtl`; the instant is taken from `Options.clock` now.
    pub fn putTtl(b: *Batch, key: []const u8, value: []const u8, ttl_ms: u64) BatchError!void {
        const now = b.db.options.clock.now();
        const ttl: i64 = std.math.cast(i64, ttl_ms) orelse std.math.maxInt(i64);
        return b.putExpiring(key, value, now +| ttl);
    }

    /// Add "delete `key`". Unlike `Db.delete` it always writes its
    /// tombstone, present key or not: an earlier operation of this batch may
    /// have put it.
    pub fn delete(b: *Batch, key: []const u8) BatchError!void {
        return b.add(op_del, no_expiry, key, "");
    }

    fn add(b: *Batch, op: u8, expires_at: i64, key: []const u8, value: []const u8) BatchError!void {
        if (key.len > std.math.maxInt(u32)) return error.KeyTooLong;
        if (value.len > std.math.maxInt(u32)) return error.ValueTooLong;
        const gpa = b.db.gpa;
        const rec_len = recordLenExp(op == op_put_exp, key.len, value.len);
        const held: u64 = if (b.buf.items.len == 0) 0 else b.buf.items.len - rec_fixed;
        const limit = @min(b.db.options.max_batch_bytes, std.math.maxInt(u32));
        // `held` and `rec_len` are each below 2^33 and 2^34: no overflow.
        if (held + rec_len > limit) return error.BatchTooLarge;
        try b.ops.ensureUnusedCapacity(gpa, 1);
        if (b.buf.items.len == 0) try b.buf.appendNTimes(gpa, 0, rec_fixed);
        const at = b.buf.items.len;
        try b.buf.resize(gpa, at + @as(usize, @intCast(rec_len)));
        encodeRecordExp(b.buf.items[at..], op, expires_at, key, value);
        b.ops.appendAssumeCapacity(.{ .op = op, .rec_off = at, .key_len = @intCast(key.len), .val_len = @intCast(value.len), .expires_at = expires_at });
    }

    /// Make the batch durable and visible: all of its operations, or — if
    /// this returns an error or the machine dies first — none. An empty
    /// batch commits nothing. On success the batch is empty again; on error
    /// it is unchanged (a storage error also poisons the `Db`, as for `put`).
    ///
    /// The first commit into a store whose active file predates batches
    /// starts a new version-4 file (a single-file store becomes a manifest
    /// store, SPEC § "Atomic batch"); older builds cannot open the result.
    pub fn commit(b: *Batch) BatchError!void {
        const db = b.db;
        if (db.options.read_only) return error.AccessDenied;
        db.lock.acquire();
        defer db.lock.release();
        try db.commitBatchLocked(b);
        b.clear();
    }
};

// ── tests (deterministic on SimStorage; one real-fs round-trip at the end) ──

const testing = std.testing;
const builtin = @import("builtin");
const linux = std.os.linux;

test {
    _ = @import("prng.zig");
    _ = @import("sim.zig");
    _ = @import("fault_test.zig");
    _ = @import("scheduler.zig");
    _ = @import("vopr.zig");
    _ = @import("shrink.zig");
}

fn expectGet(db: *Db, key: []const u8, want: ?[]const u8) !void {
    const got = try db.get(testing.allocator, key);
    defer if (got) |g| testing.allocator.free(g);
    if (want) |w| {
        try testing.expect(got != null);
        try testing.expectEqualStrings(w, got.?);
    } else {
        try testing.expect(got == null);
    }
}

test "put/get/overwrite/delete/exists/count" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();

    try testing.expectEqual(@as(usize, 0), db.count());
    try db.put("alpha", "one");
    try db.put("beta", "two");
    try testing.expectEqual(@as(usize, 2), db.count());
    try expectGet(&db, "alpha", "one");
    try expectGet(&db, "beta", "two");
    try expectGet(&db, "gamma", null);
    try testing.expect(db.exists("alpha"));
    try testing.expect(!db.exists("gamma"));

    try db.put("alpha", "uno"); // overwrite
    try expectGet(&db, "alpha", "uno");
    try testing.expectEqual(@as(usize, 2), db.count());
    try testing.expect(db.deadBytes() > 0);

    try db.delete("alpha");
    try testing.expect(!db.exists("alpha"));
    try expectGet(&db, "alpha", null);
    try testing.expectEqual(@as(usize, 1), db.count());
    try db.delete("never-existed"); // absent delete = no-op
    try testing.expectEqual(@as(usize, 1), db.count());
}

/// A wall clock the test moves by hand.
const ManualClock = struct {
    now_ms: i64,

    fn clock(mc: *ManualClock) Clock {
        return .{ .ctx = mc, .nowFn = nowFn };
    }

    fn nowFn(ctx: ?*anyopaque) i64 {
        const mc: *ManualClock = @ptrCast(@alignCast(ctx.?));
        return mc.now_ms;
    }
};

/// `Db.expiring` must equal the number of keydir entries carrying an expiry:
/// it decides whether `count`, `keys` and `deadBytes` may skip the clock.
fn expectExpiringConsistent(db: *Db) !void {
    var n: usize = 0;
    var it = db.keydir.valueIterator();
    while (it.next()) |e| n += @intFromBool(e.expires());
    try testing.expectEqual(n, db.expiring);
}

fn fileVersion(sim: *SimStorage, name: []const u8) u32 {
    return std.mem.readInt(u32, sim.fileContent(name).?[4..8], .little);
}

test "expiry: a key is live before its instant, absent from it on, everywhere" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 10_000 };
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
    defer db.close();

    try db.put("plain", "p");
    try db.putExpiring("sess", "s", 10_500);
    try db.putTtl("ttl", "t", 200); // 10_200
    try expectGet(&db, "sess", "s");
    try testing.expectEqual(@as(usize, 3), db.count());
    try testing.expectEqual(Expiry{ .at_ms = 10_500 }, db.expiresAt("sess").?);
    try testing.expectEqual(Expiry{ .at_ms = 10_200 }, db.expiresAt("ttl").?);
    try testing.expectEqual(Expiry.never, db.expiresAt("plain").?);
    const dead_before = db.deadBytes();

    mc.now_ms = 10_200; // `ttl` expires AT its instant, not after it
    try expectGet(&db, "ttl", null);
    try testing.expect(!db.exists("ttl"));
    try testing.expect(db.valueLen("ttl") == null);
    try testing.expect(db.expiresAt("ttl") == null);
    var buf: [8]u8 = undefined;
    try testing.expect((try db.getBuf(&buf, "ttl")) == null);
    try testing.expectEqual(@as(usize, 2), db.count());
    try testing.expect(db.deadBytes() > dead_before); // the expired record is waste now
    try expectGet(&db, "sess", "s");

    mc.now_ms = 10_499;
    try expectGet(&db, "sess", "s");
    mc.now_ms = 10_500;
    try expectGet(&db, "sess", null);
    try testing.expectEqual(@as(usize, 1), db.count());
    try expectGet(&db, "plain", "p");
}

test "expiry: overwrite with put clears it; an instant already past leaves the key absent" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1_000 };
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
    defer db.close();

    try db.putExpiring("k", "v1", 2_000);
    try testing.expectEqual(@as(usize, 1), db.expiring);
    try db.put("k", "v2");
    try testing.expectEqual(@as(usize, 0), db.expiring); // count() is O(1) again
    mc.now_ms = 5_000;
    try expectGet(&db, "k", "v2");
    try testing.expectEqual(Expiry.never, db.expiresAt("k").?);
    try testing.expectEqual(@as(usize, 1), db.count());

    try db.putExpiring("k", "old", 4_999); // past: the key is gone
    try expectGet(&db, "k", null);
    try testing.expectEqual(@as(usize, 0), db.count());

    // `no_expiry` is not an instant; putTtl past the end of time saturates to it.
    try db.putExpiring("forever", "f", std.math.maxInt(i64));
    try db.putTtl("forever2", "f", std.math.maxInt(u64));
    try testing.expectEqual(Expiry.never, db.expiresAt("forever").?);
    try testing.expectEqual(Expiry.never, db.expiresAt("forever2").?);
}

test "expiry: the first expiring put upgrades v1 to v2 by compaction, data intact" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1_000 };
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
        defer db.close();
        try db.put("a", "1");
        try db.put("a", "2"); // dead weight the upgrade drops
        try db.put("b", "3");
        try testing.expectEqual(@as(u32, 1), fileVersion(&sim, "db"));
        try testing.expect(db.deadBytes() > 0);
        try db.putExpiring("e", "x", 9_000);
        try testing.expectEqual(@as(u32, 2), fileVersion(&sim, "db"));
        try testing.expectEqual(@as(u64, 0), db.deadBytes()); // the upgrade compacted
        try expectGet(&db, "a", "2");
        try expectGet(&db, "b", "3");
        try expectGet(&db, "e", "x");
    }
    // Reopen: the v2 file replays, the expiry survives.
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
    defer db.close();
    try expectGet(&db, "e", "x");
    try testing.expectEqual(Expiry{ .at_ms = 9_000 }, db.expiresAt("e").?);
    try testing.expectEqual(@as(usize, 3), db.count());
}

test "expiry: stores that never expire stay version 1 and never read the clock" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const Panicking = struct {
        fn now(_: ?*anyopaque) i64 {
            @panic("clock read by a store without expiring keys");
        }
    };
    const opts: Options = .{ .clock = .{ .nowFn = Panicking.now } };
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", opts);
        defer db.close();
        try db.put("a", "1");
        try db.put("b", "2");
        try db.putExpiring("c", "3", std.math.maxInt(i64)); // "never" needs no upgrade
        try db.delete("a");
        _ = db.count();
        _ = db.deadBytes();
        const ks = try db.keys(testing.allocator, "");
        ks.deinit(testing.allocator);
        try expectGet(&db, "b", "2");
        try db.compact();
    }
    var db = try Db.open(testing.allocator, sim.storage(), "db", opts);
    defer db.close();
    try testing.expectEqual(@as(u32, 1), fileVersion(&sim, "db"));
}

test "expiry: the expiring-key counter follows put, overwrite, delete, replay and compaction" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1_000 };
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
        defer db.close();
        try db.putExpiring("a", "1", 5_000);
        try db.putExpiring("a", "2", 6_000); // expiring over expiring
        try db.putExpiring("b", "1", 5_000);
        try db.putExpiring("c", "1", 1_500);
        try db.put("b", "plain"); // plain over expiring
        try db.putExpiring("d", "1", 7_000);
        try db.delete("d"); // delete of an expiring key
        try db.putExpiring("e", "1", 7_000);
        try expectExpiringConsistent(&db);
        try testing.expectEqual(@as(usize, 3), db.expiring); // a, c, e
    }
    mc.now_ms = 2_000; // "c" has expired: replay drops it
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
        defer db.close();
        try expectExpiringConsistent(&db);
        try testing.expectEqual(@as(usize, 2), db.expiring); // a, e
        mc.now_ms = 6_500; // "a" expires while open
        try db.compact();
        try expectExpiringConsistent(&db);
        try testing.expectEqual(@as(usize, 1), db.expiring); // e
        try db.putExpiring("e", "gone", 100); // expired at once, over an expiring key
        try expectExpiringConsistent(&db);
    }
    // Replay: an expired record over an expiring one, a delete over an expiring one.
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
    defer db.close();
    try expectExpiringConsistent(&db);
    try testing.expectEqual(@as(usize, 0), db.expiring);
    try testing.expectEqual(@as(usize, 1), db.count()); // b
}

test "expiry: open and compact drop expired keys from memory and file" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1_000 };
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
        defer db.close();
        try db.putExpiring("short", "SHORTVALUE", 2_000);
        try db.putExpiring("long", "LONGVALUE", 9_000);
        try db.put("plain", "PLAINVALUE");
    }
    mc.now_ms = 3_000;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
        defer db.close();
        // Replay treated the expired record as a delete: gone from the keydir,
        // counted as waste.
        try testing.expect(!db.keydir.contains("short"));
        try testing.expectEqual(@as(usize, 1), db.expiring);
        try testing.expectEqual(@as(u64, recordLenExp(true, 5, 10)), db.deadBytes());
        try db.compact();
        try testing.expect(std.mem.find(u8, sim.fileContent("db").?, "SHORTVALUE") == null);
        try testing.expectEqual(@as(u64, 0), db.deadBytes());

        mc.now_ms = 9_000; // "long" expires while open; compact drops it
        try testing.expectEqual(@as(usize, 1), db.count());
        try db.compact();
        try testing.expect(!db.keydir.contains("long"));
        try testing.expectEqual(@as(usize, 0), db.expiring);
        const file = sim.fileContent("db").?;
        try testing.expect(std.mem.find(u8, file, "LONGVALUE") == null);
        try testing.expect(std.mem.find(u8, file, "PLAINVALUE") != null);
        try expectGet(&db, "plain", "PLAINVALUE");
    }
}

test "expiry: deleting an expired key still writes a tombstone (a clock stepped back cannot revive it)" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1_000 };
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
        defer db.close();
        try db.putExpiring("k", "v", 2_000);
        mc.now_ms = 2_500;
        try db.delete("k");
        mc.now_ms = 1_500; // NTP steps the clock back
        try expectGet(&db, "k", null);
    }
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
    defer db.close();
    try expectGet(&db, "k", null);
}

test "expiry: an expiring record in a version-1 file is not a record (replay stops there)" {
    // Build a v1 file by hand whose second record is op 2: a v1 file can
    // only come from a writer that never wrote op 2, so it is corrupt.
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var file: [header_len + rec_fixed + 1 + 1 + rec_fixed + exp_len + 1 + 1]u8 = undefined;
    file[0..4].* = file_magic.*;
    std.mem.writeInt(u32, file[4..8], version_plain, .little);
    encodeRecord(file[header_len..][0 .. rec_fixed + 2], op_put, "a", "1");
    encodeRecordExp(file[header_len + rec_fixed + 2 ..], op_put_exp, 5_000, "b", "2");
    try sim.installFile("db", &file);
    var mc: ManualClock = .{ .now_ms = 1_000 };
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
    defer db.close();
    try expectGet(&db, "a", "1");
    try expectGet(&db, "b", null);
    try testing.expectEqual(@as(usize, header_len + rec_fixed + 2), sim.fileContent("db").?.len);

    // The same record in a version-2 file is live.
    var sim2 = SimStorage.init(testing.allocator);
    defer sim2.deinit();
    std.mem.writeInt(u32, file[4..8], version_expiry, .little);
    try sim2.installFile("db", &file);
    var db2 = try Db.open(testing.allocator, sim2.storage(), "db", .{ .clock = mc.clock() });
    defer db2.close();
    try expectGet(&db2, "b", "2");
}

test "expiry: a CRC-valid op-2 record carrying the no-expiry marker is refused" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var file: [header_len + rec_fixed + exp_len + 2]u8 = undefined;
    file[0..4].* = file_magic.*;
    std.mem.writeInt(u32, file[4..8], version_expiry, .little);
    encodeRecordExp(file[header_len..], op_put_exp, no_expiry, "b", "2");
    try sim.installFile("db", &file);
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try expectGet(&db, "b", null);
    try testing.expectEqual(@as(usize, header_len), sim.fileContent("db").?.len);
}

test "expiry: read_verify catches a rotted expiry field" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1_000 };
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
    defer db.close();
    try db.putExpiring("k", "v", 5_000);
    const off = db.keydir.get("k").?.off;
    sim.flipByte("db", off + rec_fixed + 1); // inside expires_at
    try testing.expectError(error.Corrupt, db.get(testing.allocator, "k"));
}

test "keys: sorted snapshot of live keys, prefix-filtered, expired and deleted left out" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1_000 };
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
    defer db.close();

    {
        const empty = try db.keys(testing.allocator, "");
        defer empty.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 0), empty.keys.len);
    }
    for ([_][]const u8{ "user:2", "sess:b", "user:10", "sess:a", "", "user:1" }) |k| try db.put(k, "x");
    try db.delete("sess:b");
    try db.putExpiring("sess:c", "x", 1_500);
    try db.putExpiring("sess:d", "x", 3_000);
    mc.now_ms = 2_000;

    const all = try db.keys(testing.allocator, "");
    defer all.deinit(testing.allocator);
    const want_all = [_][]const u8{ "", "sess:a", "sess:d", "user:1", "user:10", "user:2" };
    try testing.expectEqual(want_all.len, all.keys.len);
    for (want_all, all.keys) |w, g| try testing.expectEqualStrings(w, g);

    const sess = try db.keys(testing.allocator, "sess:");
    defer sess.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 2), sess.keys.len);
    try testing.expectEqualStrings("sess:a", sess.keys[0]);
    try testing.expectEqualStrings("sess:d", sess.keys[1]);

    // A snapshot: later writes do not reach it.
    try db.delete("sess:a");
    try testing.expectEqualStrings("sess:a", sess.keys[0]);
}

test "keys: out-of-memory mid-listing frees what it copied" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    for ([_][]const u8{ "a", "b", "c", "d" }) |k| try db.put(k, "x");
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        const r = db.keys(fa.allocator(), "");
        if (r) |ks| {
            ks.deinit(fa.allocator());
            break;
        } else |e| try testing.expectEqual(error.OutOfMemory, e);
    }
    try testing.expect(fail_index > 4);
}

/// Crash the simulated machine at the next side effect (a put that never
/// returns), reboot and reopen.
fn crashAndReopen(sim: *SimStorage, db: *Db, options: Options) !Db {
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, db.put("crash", "x"));
    db.close();
    sim.reboot();
    return Db.open(testing.allocator, sim.storage(), "db", options);
}

test "sync policy: .none acknowledges without fsync; sync() is the barrier" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .sync = .none };
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    try db.put("a", "1");
    try db.sync();
    try db.put("b", "2");
    try db.delete("a");
    try expectGet(&db, "b", "2"); // acknowledged and served
    db = try crashAndReopen(&sim, &db, options);
    // The crash took the un-synced put and delete; the synced put stayed.
    try expectGet(&db, "a", "1");
    try expectGet(&db, "b", null);
    db.close();
}

test "sync policy: .always is the default and sync() then does no I/O" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    try db.put("a", "1");
    const before = sim.ops_seen;
    try db.sync();
    try testing.expectEqual(before, sim.ops_seen);
    db = try crashAndReopen(&sim, &db, .{});
    try expectGet(&db, "a", "1");
    db.close();
}

test "sync policy: .interval_ms syncs inside the first write past the interval" {
    const Fake = struct {
        var now: i64 = 0;
        fn read(_: ?*anyopaque) i64 {
            return now;
        }
    };
    Fake.now = 1000;
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .sync = .{ .interval_ms = 100 }, .sync_clock = .{ .nowFn = Fake.read } };
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    try db.put("a", "1"); // 0 ms since open: no sync
    Fake.now = 1099;
    try db.put("b", "2"); // 99 ms: no sync
    Fake.now = 1100;
    try db.put("c", "3"); // 100 ms: syncs a, b, c
    Fake.now = 1150;
    try db.put("d", "4"); // 50 ms since that sync: no sync
    db = try crashAndReopen(&sim, &db, options);
    try expectGet(&db, "a", "1");
    try expectGet(&db, "b", "2");
    try expectGet(&db, "c", "3");
    try expectGet(&db, "d", null);
    db.close();
}

test "sync policy: close syncs what .none left un-synced; a poisoned store refuses sync" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .sync = .none });
        try db.put("a", "1");
        db.close();
    }
    // A crash at the next side effect (the reopen's lock) must not take "a".
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, Db.open(testing.allocator, sim.storage(), "db", .{}));
    sim.reboot();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .sync = .none });
    try expectGet(&db, "a", "1");
    db.poisoned = true;
    try testing.expectError(error.Poisoned, db.sync());
    db.close();
}

test "multi-file: rotation migrates the single-file store, every file replays on reopen" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .max_file_size = 64 };
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        try db.put("a", "first value, 30 bytes long...");
        try testing.expect(!db.multi);
        try db.put("b", "second value, also around 30.."); // crosses 64: rotates
        try testing.expect(db.multi);
        try testing.expectEqual(@as(usize, 2), db.files.items.len);
        try db.put("a", "overwritten in a later file....");
        try db.delete("b"); // the tombstone lands in a later file than "b"
        try db.put("c", "3");
        try testing.expect(db.files.items.len >= 3);
        try expectGet(&db, "a", "overwritten in a later file....");
        try expectGet(&db, "b", null);
    }
    // `<path>` is now a manifest; the legacy data moved to `<path>.0.data`.
    try testing.expectEqual(@as(u32, version_manifest), std.mem.readInt(u32, sim.fileContent("db").?[4..8], .little));
    try testing.expect(sim.fileContent("db.0.data") != null);
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    try testing.expect(db.multi);
    try expectGet(&db, "a", "overwritten in a later file....");
    try expectGet(&db, "b", null);
    try expectGet(&db, "c", "3");
    try testing.expectEqual(@as(usize, 2), db.count());
    // Per-file accounting adds up to the store's.
    var dead: u64 = 0;
    var live: u64 = 0;
    for (db.files.items) |df| {
        dead += df.dead_bytes;
        live += df.live_keys;
    }
    try testing.expectEqual(db.deadBytes(), dead);
    try testing.expectEqual(@as(u64, 2), live);
}

test "multi-file: compact merges into new files and deletes the old ones" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .max_file_size = 64 };
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    for (0..12) |i| {
        var k: [4]u8 = undefined;
        try db.put(try std.mem.print(&k, "k{d}", .{i % 4}), "value-of-twenty-bytes");
    }
    try testing.expect(db.deadBytes() > 0);
    const old_ids = try testing.allocator.alloc(u32, db.files.items.len);
    defer testing.allocator.free(old_ids);
    for (db.files.items, old_ids) |df, *id| id.* = df.id;
    try db.compact();
    try testing.expectEqual(@as(u64, 0), db.deadBytes());
    for (old_ids) |id| {
        var name: [16]u8 = undefined;
        try testing.expect(sim.fileContent(try std.mem.print(&name, "db.{d}.data", .{id})) == null);
        for (db.files.items) |df| try testing.expect(df.id != id);
    }
    try testing.expectEqual(@as(usize, 0), db.obsolete.items.len);
    for (0..4) |i| {
        var k: [4]u8 = undefined;
        try expectGet(&db, try std.mem.print(&k, "k{d}", .{i}), "value-of-twenty-bytes");
    }
    // Writes go on into the merge's last file, and survive a reopen.
    try db.put("after", "merge");
    db.close();
    db = try Db.open(testing.allocator, sim.storage(), "db", options);
    try expectGet(&db, "after", "merge");
    try testing.expectEqual(@as(usize, 5), db.count());
}

test "multi-file: rot in a sealed file is refused, a torn active tail is cut" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .max_file_size = 64 };
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        try db.put("a", "first value, 30 bytes long...");
        try db.put("b", "second value, also around 30..");
        try db.put("c", "and a third one in file 2.....");
    }
    // Torn tail on the active file: cut, everything before it kept.
    const active_name = "db.2.data";
    try testing.expect(sim.fileContent(active_name) != null);
    try sim.appendDurable(active_name, "\x01\x02\x03");
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        try expectGet(&db, "c", "and a third one in file 2.....");
    }
    // A flipped byte inside a sealed file: rot, the store refuses to open.
    sim.flipByte("db.0.data", header_len + 20);
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", options));
}

test "multi-file: open finishes a migration interrupted between its renames" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .max_file_size = 64 };
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        try db.put("a", "first value, 30 bytes long...");
    }
    // Count the migration's side effects, then crash right after the first
    // rename was made durable (its syncDir) — `<path>` gone, temp there.
    var crashed_between = false;
    var point: usize = 0;
    while (point < 40 and !crashed_between) : (point += 1) {
        var s2 = SimStorage.init(testing.allocator);
        defer s2.deinit();
        try s2.installFile("db", sim.fileContent("db").?);
        {
            var db = try Db.open(testing.allocator, s2.storage(), "db", options);
            defer db.close();
            s2.ops_until_crash = point;
            db.put("b", "second value, also around 30..") catch {};
        }
        s2.reboot();
        if (s2.fileContent("db") == null and s2.fileContent("db.0.data") != null) {
            crashed_between = true;
            var db = try Db.open(testing.allocator, s2.storage(), "db", options);
            defer db.close();
            try testing.expect(db.multi);
            try expectGet(&db, "a", "first value, 30 bytes long...");
            try testing.expect(s2.fileContent("db.manifest") == null);
        }
    }
    try testing.expect(crashed_between); // teeth: the state was reached
}

test "multi-file: a data file past next_file_id is a crashed creation, deleted on open" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .max_file_size = 64 };
    var next: u32 = 0;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        try db.put("a", "first value, 30 bytes long...");
        try db.put("b", "second value, also around 30..");
        next = db.next_file_id;
    }
    var name: [16]u8 = undefined;
    const stray = try std.mem.print(&name, "db.{d}.data", .{next});
    try sim.installFile(stray, "ZKVL\x02\x00\x00\x00garbage");
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    try testing.expect(sim.fileContent(stray) == null);
    try expectGet(&db, "b", "second value, also around 30..");
}

/// A 30-byte value: two records fill a 64-byte data file past its header.
const v30 = "value of exactly thirty bytes.";

test "merge: mergePlan picks fragmented sealed files; merge rewrites only those" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .max_file_size = 100 };
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    // Files 0..: each holds two records; overwriting "a" and "b" leaves the
    // early files all dead, "keep-N" keeps later ones live.
    try db.put("a", v30);
    try db.put("b", v30);
    try db.put("a", v30);
    try db.put("b", v30);
    for (0..4) |i| {
        var k: [8]u8 = undefined;
        try db.put(try std.mem.print(&k, "keep-{d}", .{i}), v30);
    }
    const t: Db.MergeThresholds = .{ .trigger_fragmentation = 50, .threshold_fragmentation = 50, .small_file = 0 };
    const stats = try db.fileStats(testing.allocator);
    defer testing.allocator.free(stats);
    try testing.expect(stats.len >= 4);
    try testing.expectEqual(@as(u8, 100), stats[0].fragmentation());
    try testing.expect(stats[stats.len - 1].active);

    const plan = (try db.mergePlan(testing.allocator, t)).?;
    defer testing.allocator.free(plan);
    try testing.expectEqual(@as(usize, 1), plan.len); // only the all-dead first file
    try testing.expectEqual(stats[0].id, plan[0]);
    const dead_before = db.deadBytes();
    const files_before = db.files.items.len;
    try db.merge(plan);
    try testing.expect(db.deadBytes() < dead_before);
    try testing.expectEqual(files_before - 1, db.files.items.len); // nothing live: no output
    try testing.expect((try db.mergePlan(testing.allocator, t)) == null);
    try expectGet(&db, "a", v30);
    try expectGet(&db, "keep-3", v30);
    db.close();
    db = try Db.open(testing.allocator, sim.storage(), "db", options);
    try testing.expectEqual(@as(usize, 6), db.count());
    try expectGet(&db, "b", v30);
}

test "merge: a store without expiring keys never reads the clock" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .max_file_size = 100, .clock = .{ .nowFn = struct {
        fn f(_: ?*anyopaque) i64 {
            @panic("clock read with no expiring key");
        }
    }.f } };
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    for (0..6) |i| {
        var k: [8]u8 = undefined;
        try db.put(try std.mem.print(&k, "keep-{d}", .{i}), v30);
    }
    const stats = try db.fileStats(testing.allocator);
    defer testing.allocator.free(stats);
    var ids: std.ArrayList(u32) = .empty;
    defer ids.deinit(testing.allocator);
    for (stats) |st| if (!st.active) try ids.append(testing.allocator, st.id);
    try testing.expect(ids.items.len >= 2);
    try db.merge(ids.items);
    try expectGet(&db, "keep-0", v30);
    try expectGet(&db, "keep-5", v30);
}

test "merge: a deletion marker survives while an older unmerged file holds the value" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .max_file_size = 64, .clock = .{ .nowFn = struct {
        fn f(_: ?*anyopaque) i64 {
            return 1000;
        }
    }.f } };
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    try db.put("k", v30); // file 0
    try db.put("e", v30);
    try db.delete("k"); // marker in file 1
    try db.putExpiring("e", v30, 999); // expired at once: an expiry marker in file 1 or 2
    try db.put("x", v30);
    try db.put("y", v30);
    try db.put("z", v30);
    const stats = try db.fileStats(testing.allocator);
    defer testing.allocator.free(stats);
    // Merge every sealed file except the first: its "k" and "e" values stay
    // behind, so the markers must too.
    var ids: std.ArrayList(u32) = .empty;
    defer ids.deinit(testing.allocator);
    for (stats[1..]) |st| if (!st.active) try ids.append(testing.allocator, st.id);
    try testing.expect(ids.items.len >= 2);
    try db.merge(ids.items);
    try expectGet(&db, "k", null);
    try expectGet(&db, "e", null);
    db.close();
    db = try Db.open(testing.allocator, sim.storage(), "db", options);
    try expectGet(&db, "k", null); // a dropped marker would bring it back here
    try expectGet(&db, "e", null);
    try expectGet(&db, "z", v30);
    // Merging everything sealed, markers have nothing left to guard.
    const all = try db.fileStats(testing.allocator);
    defer testing.allocator.free(all);
    ids.clearRetainingCapacity();
    for (all) |st| if (!st.active) try ids.append(testing.allocator, st.id);
    try db.merge(ids.items);
    for (db.files.items[0 .. db.files.items.len - 1]) |df| try testing.expectEqual(@as(u64, 0), df.dead_keys);
    try expectGet(&db, "k", null);
}

test "merge: outputs take the newest merged file's place, after unmerged files between" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .max_file_size = 64 };
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    try db.put("p", v30); // file A
    try db.put("k", "old value in the middle file.."); // file B
    try db.put("k", "new value in the third file..."); // file C
    try db.put("q", v30); // file D (active or sealed)
    try db.put("r", v30);
    const st = try db.fileStats(testing.allocator);
    defer testing.allocator.free(st);
    try testing.expect(st.len >= 4 and !st[2].active);
    // Merge A and C around the unmerged B: C's live "k" must stay after B's
    // dead one in replay order.
    try db.merge(&.{ st[0].id, st[2].id });
    try expectGet(&db, "k", "new value in the third file...");
    db.close();
    db = try Db.open(testing.allocator, sim.storage(), "db", options);
    try expectGet(&db, "k", "new value in the third file...");
    try expectGet(&db, "p", v30);
    // A single file with live data: its output replaces it.
    const st2 = try db.fileStats(testing.allocator);
    defer testing.allocator.free(st2);
    const n_files = db.files.items.len;
    const live_one = for (st2) |f| {
        if (!f.active and f.live_keys > 0) break f.id;
    } else unreachable;
    try db.merge(&.{live_one});
    try testing.expectEqual(n_files, db.files.items.len);
    try expectGet(&db, "p", v30);
    db.close();
    db = try Db.open(testing.allocator, sim.storage(), "db", options);
    try expectGet(&db, "p", v30);
    try expectGet(&db, "k", "new value in the third file...");
}

test "hints: open applies a merge output's hint without reading its values" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .max_file_size = 100 };
    var first_id: u32 = 0;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        for (0..6) |i| {
            var k: [4]u8 = undefined;
            try db.put(try std.mem.print(&k, "k{d}", .{i}), v30);
        }
        try db.compact(); // outputs: two records each, the last one active
        try testing.expect(db.files.items.len >= 3);
        first_id = db.files.items[0].id;
        try db.put("after", "the merge"); // appended past the hint's coverage
    }
    var hb: [16]u8 = undefined;
    var db_b: [16]u8 = undefined;
    const hint_name = try std.mem.print(&hb, "db.{d}.hint", .{first_id});
    const data_name = try std.mem.print(&db_b, "db.{d}.data", .{first_id});
    try testing.expect(sim.fileContent(hint_name) != null);

    // Rot inside a value of the first (sealed) output: replaying it would
    // refuse the store; with its hint, open never reads the value — and the
    // read-time CRC check still refuses to serve it.
    const data = sim.fileContent(data_name).?;
    const val_at = std.mem.find(u8, data, v30).?;
    sim.flipByte(data_name, val_at + 3);
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        try testing.expectEqual(@as(usize, 7), db.count());
        try testing.expectError(error.Corrupt, db.get(testing.allocator, "k0"));
        try expectGet(&db, "after", "the merge");
    }
    sim.flipByte(data_name, val_at + 3); // heal

    // A rotten hint fails its CRC — here a key byte, which leaves the entry
    // structure intact: open replays the data file instead.
    const good_hint = try testing.allocator.dupe(u8, sim.fileContent(hint_name).?);
    defer testing.allocator.free(good_hint);
    const key_at = std.mem.find(u8, good_hint, "k").?;
    sim.flipByte(hint_name, key_at);
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        try testing.expectEqual(@as(usize, 7), db.count());
        try expectGet(&db, "k0", v30);
        try expectGet(&db, "after", "the merge");
    }

    // A hint whose CRC holds but whose entries stop short of the data length
    // it claims (here: last entry cut, CRC recomputed) would skip records:
    // refused, replayed instead.
    const last_entry = hint_entry_fixed + 2; // "kN"
    const forged = try testing.allocator.alloc(u8, good_hint.len - last_entry);
    defer testing.allocator.free(forged);
    const body_end = good_hint.len - 12;
    @memcpy(forged[0 .. body_end - last_entry], good_hint[0 .. body_end - last_entry]);
    @memcpy(forged[body_end - last_entry ..][0..8], good_hint[body_end..][0..8]);
    std.mem.writeInt(u32, forged[forged.len - 4 ..][0..4], std.hash.Crc32.hash(forged[0 .. forged.len - 4]), .little);
    try sim.installFile(hint_name, forged);
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        try testing.expectEqual(@as(usize, 7), db.count());
        try expectGet(&db, "k1", v30);
    }
}

test "merge: writers go on during the copy; keys rewritten meanwhile keep their newer value" {
    if (builtin.single_threaded) return error.SkipZigTest;
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var gate: GateStorage = .{ .inner = sim.storage() };
    // `.none`: the main thread's writes never sync, so only the merge parks
    // in the gate (on its output's sync, after the copy, before the swap).
    var db = try Db.open(testing.allocator, gate.storage(), "db", .{ .max_file_size = 100, .sync = .none });
    defer db.close();
    try db.put("a", v30);
    try db.put("b", v30);
    try db.put("c", v30);
    try db.put("d", v30);
    try db.put("e", v30);
    const stats = try db.fileStats(testing.allocator);
    defer testing.allocator.free(stats);
    var ids: std.ArrayList(u32) = .empty;
    defer ids.deinit(testing.allocator);
    for (stats) |st| if (!st.active) try ids.append(testing.allocator, st.id);

    gate.armed.store(true, .release);
    const Merger = struct {
        fn run(d: *Db, which: []const u32) void {
            d.merge(which) catch unreachable;
        }
    };
    {
        const t = try std.Thread.spawn(.{}, Merger.run, .{ &db, ids.items });
        defer t.join();
        defer gate.open_gate.store(true, .release);
        while (!gate.in_sync.load(.acquire)) try std.Thread.yield();
        gate.armed.store(false, .release);
        // The merge holds only its own lock now: these must not wait for it.
        try db.put("a", "rewritten during the merge");
        try db.delete("b");
        try expectGet(&db, "c", v30); // readers too
    }
    try expectGet(&db, "a", "rewritten during the merge");
    try expectGet(&db, "b", null);
    try expectGet(&db, "c", v30);
    db.close();
    db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 100 });
    try expectGet(&db, "a", "rewritten during the merge");
    try expectGet(&db, "b", null);
    try expectGet(&db, "d", v30);
}

fn expectPairs(it: *Db.Iterator, want: []const [2][]const u8) !void {
    for (want) |w| {
        const p = (try it.next()).?;
        try testing.expectEqualStrings(w[0], p.key);
        try testing.expectEqualStrings(w[1], p.value);
    }
    try testing.expect((try it.next()) == null);
}

test "iterator: a snapshot in key order, untouched by later writes" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try db.put("c", "3");
    try db.put("a", "1");
    try db.put("b", "2");
    try db.put("x:skip", "not under the prefix");
    var it = try db.iterator(testing.allocator, "");
    defer it.deinit();
    try testing.expectEqual(@as(usize, 4), it.remaining());
    try db.put("a", "rewritten");
    try db.delete("b");
    try db.put("d", "new");
    try expectPairs(&it, &.{ .{ "a", "1" }, .{ "b", "2" }, .{ "c", "3" }, .{ "x:skip", "not under the prefix" } });

    var pre = try db.iterator(testing.allocator, "x:");
    defer pre.deinit();
    try expectPairs(&pre, &.{.{ "x:skip", "not under the prefix" }});
}

test "iterator: expired keys are not listed" {
    const Fake = struct {
        var now: i64 = 1000;
        fn read(_: ?*anyopaque) i64 {
            return now;
        }
    };
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = .{ .nowFn = Fake.read } });
    defer db.close();
    try db.putExpiring("gone", "x", 1000);
    try db.putExpiring("live", "y", 2000);
    var it = try db.iterator(testing.allocator, "");
    defer it.deinit();
    try expectPairs(&it, &.{.{ "live", "y" }});
}

/// Run a whole `scanKeys` scan in pages of `limit` and append every key to
/// `out` (owned copies); checks each page's bound and order on the way.
fn scanAll(db: *Db, prefix: []const u8, limit: usize, out: *std.ArrayList([]u8)) !void {
    var cursor: ?[]u8 = null;
    defer if (cursor) |c| testing.allocator.free(c);
    while (true) {
        const page = try db.scanKeys(testing.allocator, prefix, cursor, limit);
        defer page.deinit(testing.allocator);
        try testing.expect(page.keys.len <= limit);
        for (page.keys, 0..) |k, i| {
            try testing.expect(std.mem.startsWith(u8, k, prefix));
            if (i > 0) try testing.expect(keyLess(page.keys[i - 1], k));
            if (cursor) |c| try testing.expect(keyLess(c, k));
            try out.append(testing.allocator, try testing.allocator.dupe(u8, k));
        }
        // A page that says "more" is full; a full page may still be the last.
        if (page.more) try testing.expectEqual(limit, page.keys.len);
        if (!page.more) return;
        const next = try testing.allocator.dupe(u8, page.last().?);
        if (cursor) |c| testing.allocator.free(c);
        cursor = next;
    }
}

fn freeKeys(list: *std.ArrayList([]u8)) void {
    for (list.items) |k| testing.allocator.free(k);
    list.deinit(testing.allocator);
}

fn expectPage(page: Db.ScanPage, want: []const []const u8, more: bool) !void {
    try testing.expectEqual(want.len, page.keys.len);
    for (want, page.keys) |w, k| try testing.expectEqualStrings(w, k);
    try testing.expectEqual(more, page.more);
}

test "scanKeys: page boundaries — size 1, exactly full, larger than the store, empty store" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();

    // Empty store: an empty, final page; a 0 limit is refused.
    {
        const page = try db.scanKeys(testing.allocator, "", null, 1);
        defer page.deinit(testing.allocator);
        try expectPage(page, &.{}, false);
        try testing.expectEqual(@as(?[]const u8, null), page.last());
    }
    try testing.expectError(error.InvalidLimit, db.scanKeys(testing.allocator, "", null, 0));

    for ([_][]const u8{ "c", "a", "e", "b", "d" }) |k| try db.put(k, "v");
    // Page size 1: one key per page, "more" until the last.
    const want = [_][]const u8{ "a", "b", "c", "d", "e" };
    for (want, 0..) |w, i| {
        const after: ?[]const u8 = if (i == 0) null else want[i - 1];
        const page = try db.scanKeys(testing.allocator, "", after, 1);
        defer page.deinit(testing.allocator);
        try expectPage(page, &.{w}, i + 1 < want.len);
        try testing.expectEqualStrings(w, page.last().?);
    }
    // Exactly full: the page holds every key and nothing is left.
    {
        const page = try db.scanKeys(testing.allocator, "", null, 5);
        defer page.deinit(testing.allocator);
        try expectPage(page, &want, false);
    }
    // One short of full: "more", and the next page is the last key alone.
    {
        const page = try db.scanKeys(testing.allocator, "", null, 4);
        defer page.deinit(testing.allocator);
        try expectPage(page, want[0..4], true);
        const tail = try db.scanKeys(testing.allocator, "", page.last(), 4);
        defer tail.deinit(testing.allocator);
        try expectPage(tail, &.{"e"}, false);
    }
    // A limit far over the store (the heap is sized by the store, not it).
    {
        const page = try db.scanKeys(testing.allocator, "", null, std.math.maxInt(usize));
        defer page.deinit(testing.allocator);
        try expectPage(page, &want, false);
    }
    // After the last key: empty and final.
    {
        const page = try db.scanKeys(testing.allocator, "", "e", 3);
        defer page.deinit(testing.allocator);
        try expectPage(page, &.{}, false);
    }
}

test "scanKeys: prefix, a cursor outside the prefix, expired keys, prefix-of-key ordering" {
    const Fake = struct {
        var now: i64 = 1000;
        fn read(_: ?*anyopaque) i64 {
            return now;
        }
    };
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = .{ .nowFn = Fake.read } });
    defer db.close();
    try db.put("s:ab", "1");
    try db.put("s:a", "1");
    try db.put("s:b", "1");
    try db.putExpiring("s:c", "gone", 1000); // expired at the instant
    try db.putExpiring("s:d", "live", 1001);
    try db.put("t:x", "1");
    try db.put("r:x", "1");
    {
        const page = try db.scanKeys(testing.allocator, "s:", null, 10);
        defer page.deinit(testing.allocator);
        try expectPage(page, &.{ "s:a", "s:ab", "s:b", "s:d" }, false);
    }
    {
        // "s:a" is a prefix of "s:ab": strictly after it still lists "s:ab".
        const page = try db.scanKeys(testing.allocator, "s:", "s:a", 2);
        defer page.deinit(testing.allocator);
        try expectPage(page, &.{ "s:ab", "s:b" }, true);
    }
    {
        // A cursor sorting before the prefix lists from its start.
        const page = try db.scanKeys(testing.allocator, "s:", "r:x", 1);
        defer page.deinit(testing.allocator);
        try expectPage(page, &.{"s:a"}, true);
    }
    {
        // The expired key never counts toward "more": the page after
        // "s:b" holds only "s:d".
        const page = try db.scanKeys(testing.allocator, "s:", "s:b", 1);
        defer page.deinit(testing.allocator);
        try expectPage(page, &.{"s:d"}, false);
    }
    {
        // Once "s:d" expires too, nothing is left after "s:b": an empty,
        // final page.
        Fake.now = 1001;
        defer Fake.now = 1000;
        const later = try db.scanKeys(testing.allocator, "s:", "s:b", 1);
        defer later.deinit(testing.allocator);
        try expectPage(later, &.{}, false);
    }
}

test "scanKeys: writes and deletes between pages follow the cursor" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    for ([_][]const u8{ "a", "b", "c", "d", "e", "f" }) |k| try db.put(k, "v");
    var seen: std.ArrayList([]u8) = .empty;
    defer freeKeys(&seen);

    const first = try db.scanKeys(testing.allocator, "", null, 2);
    defer first.deinit(testing.allocator);
    try expectPage(first, &.{ "a", "b" }, true);
    // Between pages: delete a listed key and an unlisted one, put keys
    // before and after the cursor, overwrite an unlisted key.
    try db.delete("a"); // already listed: stays listed
    try db.delete("c"); // after the cursor: never listed
    try db.put("a0", "v"); // before the cursor: not listed
    try db.put("bb", "v"); // after the cursor: listed
    try db.put("d", "rewritten"); // listed once
    try db.put("z", "v");
    var cursor = try testing.allocator.dupe(u8, first.last().?);
    defer testing.allocator.free(cursor);
    while (true) {
        const page = try db.scanKeys(testing.allocator, "", cursor, 2);
        defer page.deinit(testing.allocator);
        for (page.keys) |k| try seen.append(testing.allocator, try testing.allocator.dupe(u8, k));
        if (!page.more) break;
        // Deleted while its page was out: still listed (a later `get` sees
        // it gone); and a key put right after it is listed by the next page.
        if (std.mem.eql(u8, page.last().?, "d")) {
            try db.delete("d");
            try db.put("d0", "v");
        }
        testing.allocator.free(cursor);
        cursor = try testing.allocator.dupe(u8, page.last().?);
    }
    const want = [_][]const u8{ "bb", "d", "d0", "e", "f", "z" };
    try testing.expectEqual(want.len, seen.items.len);
    for (want, seen.items) |w, k| try testing.expectEqualStrings(w, k);
}

test "scanKeys: a multi-file compaction and a crash + reopen between pages" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .max_file_size = 64 };
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    var keys_put: [12][2]u8 = undefined;
    for (&keys_put, 0..) |*k, i| {
        k.* = .{ 'k', 'a' + @as(u8, @intCast(i)) };
        try db.put(k, "value-of-some-length");
        if (i % 3 == 0) try db.put(k, "rewritten"); // dead bytes for the merge
    }
    try testing.expect(db.files.items.len > 2);

    var cursor: [2]u8 = undefined;
    var seen: usize = 0;
    {
        const page = try db.scanKeys(testing.allocator, "k", null, 3);
        defer page.deinit(testing.allocator);
        try testing.expect(page.more);
        for (page.keys, 0..) |k, i| try testing.expectEqualSlices(u8, &keys_put[i], k);
        seen += page.keys.len;
        cursor = page.last().?[0..2].*;
    }
    try db.compact();
    {
        const page = try db.scanKeys(testing.allocator, "k", &cursor, 3);
        defer page.deinit(testing.allocator);
        for (page.keys, 0..) |k, i| try testing.expectEqualSlices(u8, &keys_put[seen + i], k);
        seen += page.keys.len;
        cursor = page.last().?[0..2].*;
    }
    // The cursor is a key, not a position: it survives a crash and reopen.
    db = try crashAndReopen(&sim, &db, options);
    defer db.close();
    while (true) {
        const page = try db.scanKeys(testing.allocator, "k", &cursor, 3);
        defer page.deinit(testing.allocator);
        for (page.keys, 0..) |k, i| try testing.expectEqualSlices(u8, &keys_put[seen + i], k);
        seen += page.keys.len;
        if (!page.more) break;
        cursor = page.last().?[0..2].*;
    }
    try testing.expectEqual(keys_put.len, seen);
}

test "scanKeys: random stores and page sizes list exactly what keys() lists" {
    var prng = std.Random.DefaultPrng.init(0x5ca9);
    const rnd = prng.random();
    var round: usize = 0;
    while (round < 20) : (round += 1) {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .sync = .none });
        defer db.close();
        const n = rnd.uintLessThan(usize, 120);
        var i: usize = 0;
        while (i < n) : (i += 1) {
            var key: [4]u8 = undefined;
            const len = 1 + rnd.uintLessThan(usize, key.len);
            for (key[0..len]) |*b| b.* = "abc\x00\xff"[rnd.uintLessThan(usize, 5)];
            if (rnd.uintLessThan(u8, 4) == 0) try db.delete(key[0..len]) else try db.put(key[0..len], "v");
        }
        const prefix: []const u8 = if (rnd.boolean()) "" else "a";
        const all = try db.keys(testing.allocator, prefix);
        defer all.deinit(testing.allocator);
        var paged: std.ArrayList([]u8) = .empty;
        defer freeKeys(&paged);
        try scanAll(&db, prefix, 1 + rnd.uintLessThan(usize, 9), &paged);
        try testing.expectEqual(all.keys.len, paged.items.len);
        for (all.keys, paged.items) |a, p| try testing.expectEqualSlices(u8, a, p);
    }
}

test "scanKeys: an allocation failure at any point leaks nothing" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    for ([_][]const u8{ "a", "b", "c", "d" }) |k| try db.put(k, "v");
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        if (db.scanKeys(fa.allocator(), "", "a", 2)) |page| {
            defer page.deinit(fa.allocator());
            try expectPage(page, &.{ "b", "c" }, true);
            break;
        } else |e| try testing.expectEqual(error.OutOfMemory, e);
    }
    // heap, page array, two key copies.
    try testing.expectEqual(@as(usize, 4), fail_index);
}

test "iterator: pinned files survive a merge and a compaction until deinit" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    // Multi-file: compact merges and deletes every file the snapshot uses.
    {
        var db = try Db.open(testing.allocator, sim.storage(), "m", .{ .max_file_size = 64 });
        defer db.close();
        try db.put("a", v30);
        try db.put("b", v30);
        try db.put("c", v30);
        var it = try db.iterator(testing.allocator, "");
        try db.put("a", "after the snapshot");
        try db.compact();
        try testing.expect(db.retired.items.len > 0);
        try expectPairs(&it, &.{ .{ "a", v30 }, .{ "b", v30 }, .{ "c", v30 } });
        it.deinit();
        try testing.expectEqual(@as(usize, 0), db.retired.items.len);
        try expectGet(&db, "a", "after the snapshot");
    }
    // Single-file: the compaction replaces the file under the same name.
    {
        var db = try Db.open(testing.allocator, sim.storage(), "s", .{});
        defer db.close();
        try db.put("a", "1");
        try db.put("a", "2");
        try db.put("b", "3");
        var it = try db.iterator(testing.allocator, "");
        try db.compact();
        try db.put("b", "4");
        try db.compact(); // a second retirement while still pinned
        try expectPairs(&it, &.{ .{ "a", "2" }, .{ "b", "3" } });
        it.deinit();
        try testing.expectEqual(@as(usize, 0), db.retired.items.len);
        try expectGet(&db, "b", "4");
    }
}

test "read-only: a reader beside a live writer sees the store as of open, then refresh" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const wopts: Options = .{ .max_file_size = 64 };
    const ropts: Options = .{ .max_file_size = 64, .read_only = true };
    var w = try Db.open(testing.allocator, sim.storage(), "db", wopts);
    defer w.close();
    try w.put("a", v30);
    var r = try Db.open(testing.allocator, sim.storage(), "db", ropts); // no lock taken
    defer r.close();
    try expectGet(&r, "a", v30);
    try testing.expectError(error.AccessDenied, r.put("x", "y"));
    try testing.expectError(error.AccessDenied, r.delete("a"));
    try testing.expectError(error.AccessDenied, r.compact());
    try r.sync(); // nothing of a reader's to sync

    try w.put("b", v30); // rotates: the store migrates under the reader
    try w.put("c", v30);
    try w.delete("a");
    try expectGet(&r, "a", v30); // still the view as of open
    try expectGet(&r, "b", null);
    try r.refresh();
    try expectGet(&r, "a", null);
    try expectGet(&r, "c", v30);

    // The writer compacts (deleting every file the reader has open); the
    // reader keeps serving its view from the open handles, then refreshes.
    try w.put("d", v30);
    var it = try r.iterator(testing.allocator, "");
    try w.compact();
    try expectGet(&r, "b", v30);
    try r.refresh(); // the iterator's files stay pinned
    try expectPairs(&it, &.{ .{ "b", v30 }, .{ "c", v30 } });
    it.deinit();
    try testing.expectEqual(@as(usize, 0), r.retired.items.len);
    try expectGet(&r, "d", v30);
    try testing.expectEqual(@as(usize, 3), r.count());
}

test "read-only: changes nothing — no store created, no torn tail cut, no stray deleted" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const ro: Options = .{ .read_only = true, .max_file_size = 64 };
    try testing.expectError(error.FileNotFound, Db.open(testing.allocator, sim.storage(), "db", ro));
    try testing.expect(sim.fileContent("db") == null);
    {
        var w = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64 });
        defer w.close();
        try w.put("a", v30);
        try w.put("b", v30);
    }
    // A record mid-write at the active file's end, and a stray file a
    // writer's crash left: a reader leaves both alone.
    try sim.appendDurable("db.1.data", "\x05\x06\x07");
    try sim.installFile("db.2.data", "ZKVL\x02\x00\x00\x00");
    const before = try testing.allocator.dupe(u8, sim.fileContent("db.1.data").?);
    defer testing.allocator.free(before);
    {
        var r = try Db.open(testing.allocator, sim.storage(), "db", ro);
        defer r.close();
        try expectGet(&r, "b", v30);
    }
    try testing.expectEqualSlices(u8, before, sim.fileContent("db.1.data").?);
    try testing.expect(sim.fileContent("db.2.data") != null);
}

test "read-only: a store mid-migration is read from the manifest temp" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var w = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64 });
        defer w.close();
        try w.put("a", v30);
        try w.put("b", v30);
    }
    // The state between the migration's renames: no `<path>`, temp present.
    try sim.installFile("db.manifest", sim.fileContent("db").?);
    try sim.storage().delete("db");
    var r = try Db.open(testing.allocator, sim.storage(), "db", .{ .read_only = true });
    defer r.close();
    try expectGet(&r, "a", v30);
    try expectGet(&r, "b", v30);
    try testing.expect(sim.fileContent("db") == null); // not finished by a reader
}

test "read-only: a manifest naming a file that keeps vanishing ends in Busy, not a hang" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var w = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64 });
        defer w.close();
        try w.put("a", v30);
        try w.put("b", v30);
    }
    try sim.storage().delete("db.0.data");
    try testing.expectError(error.Busy, Db.open(testing.allocator, sim.storage(), "db", .{ .read_only = true }));
    // A writer calls the same state what it is: corruption.
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", .{}));
}

test "read-only: real filesystem, writer and reader in one process" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_store = FsStorage.init(testing.io, tmp.dir);
    var w = try Db.open(testing.allocator, fs_store.storage(), "db", .{ .max_file_size = 64 });
    defer w.close();
    try w.put("a", v30);
    var r = try Db.open(testing.allocator, fs_store.storage(), "db", .{ .read_only = true });
    defer r.close();
    try w.put("b", v30);
    try w.put("c", v30);
    try w.compact();
    try expectGet(&r, "a", v30);
    try expectGet(&r, "c", null);
    try r.refresh();
    try expectGet(&r, "c", v30);
    try testing.expectEqual(@as(usize, 3), r.count());
}

test "keyLess is std.mem.order's lt: prefixes, word boundaries, high bytes" {
    var prng = std.Random.DefaultPrng.init(0x6b65796c);
    const r = prng.random();
    var a: [20]u8 = undefined;
    var b: [20]u8 = undefined;
    for (0..20_000) |_| {
        const la = r.uintAtMost(usize, a.len);
        const lb = r.uintAtMost(usize, b.len);
        // A small alphabet makes long shared prefixes and equal keys common.
        for (a[0..la]) |*c| c.* = r.uintAtMost(u8, 2) * 0x7f;
        for (b[0..lb]) |*c| c.* = r.uintAtMost(u8, 2) * 0x7f;
        if (r.boolean()) @memcpy(b[0..@min(la, lb)], a[0..@min(la, lb)]);
        try testing.expectEqual(std.mem.order(u8, a[0..la], b[0..lb]) == .lt, keyLess(a[0..la], b[0..lb]));
    }
}

test "FsStorage mmap: lends written bytes, sees appends, remaps keeping the old mapping" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs = FsStorage.initMmap(testing.io, tmp.dir);
    const page = std.heap.pageSize();
    fs.mmap_reserve = page;
    const st = fs.storage();
    try testing.expect(st.canLend());
    var plain = FsStorage.init(testing.io, tmp.dir);
    try testing.expect(!plain.storage().canLend());
    const h = try st.open("f", .create_truncate);
    defer st.close(h);
    try st.writeAll(h, "hello", 0);
    const r1 = (try st.preadRef(h, 5, 0)).?;
    defer st.releaseRef(r1);
    try testing.expectEqualStrings("hello", r1.bytes);
    // Past the file's end: no lend, the caller's pread reports it.
    try testing.expect((try st.preadRef(h, 6, 0)) == null);
    try testing.expect((try st.preadRef(h, 1, std.math.maxInt(u64))) == null);
    // An append inside the mapping shows through it, no remap.
    try st.writeAll(h, " world", 5);
    const r2 = (try st.preadRef(h, 11, 0)).?;
    try testing.expectEqualStrings("hello world", r2.bytes);
    st.releaseRef(r2);
    try testing.expectEqual(@as(u8, 1), fs.maps[h].count.load(.monotonic));
    // Past the first mapping: a larger second one; the first stays readable.
    const big = try testing.allocator.alloc(u8, 2 * page);
    defer testing.allocator.free(big);
    @memset(big, 'x');
    try st.writeAll(h, big, 11);
    const r3 = (try st.preadRef(h, 4, 11 + 2 * page - 4)).?;
    try testing.expectEqualStrings("xxxx", r3.bytes);
    st.releaseRef(r3);
    try testing.expectEqual(@as(u8, 2), fs.maps[h].count.load(.monotonic));
    try testing.expect(fs.maps[h].regions[1].len >= 11 + 2 * page);
    try testing.expectEqualStrings("hello", r1.bytes);
    // Cut below what was lent before: no lend past the new end.
    try st.truncate(h, 5);
    try testing.expect((try st.preadRef(h, 6, 0)) == null);
    try testing.expectEqualStrings("hello", r1.bytes);
}

test "FsStorage mmap: a Db reads through lends, CRC-checked, across reopen and merge" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs = FsStorage.initMmap(testing.io, tmp.dir);
    fs.mmap_reserve = std.heap.pageSize();
    {
        var db = try Db.open(testing.allocator, fs.storage(), "db", .{ .max_file_size = 100 });
        defer db.close();
        for (0..8) |i| {
            var k: [8]u8 = undefined;
            try db.put(try std.mem.print(&k, "key-{d}", .{i}), v30);
        }
        try db.put("key-0", "new");
        try expectGet(&db, "key-0", "new");
        try expectGet(&db, "key-7", v30);
        var buf: [64]u8 = undefined;
        try testing.expectEqualStrings(v30, (try db.getBuf(&buf, "key-3")).?);
        const stats = try db.fileStats(testing.allocator);
        defer testing.allocator.free(stats);
        var ids: std.ArrayList(u32) = .empty;
        defer ids.deinit(testing.allocator);
        for (stats) |s| if (!s.active) try ids.append(testing.allocator, s.id);
        try db.merge(ids.items);
        var it = try db.iterator(testing.allocator, "");
        defer it.deinit();
        var n: usize = 0;
        while (try it.next()) |p| : (n += 1) try testing.expect(p.value.len > 0);
        try testing.expectEqual(@as(usize, 8), n);
    }
    {
        var db = try Db.open(testing.allocator, fs.storage(), "db", .{ .max_file_size = 100 });
        defer db.close();
        try expectGet(&db, "key-0", "new");
        try expectGet(&db, "key-5", v30);
    }
    // Rot under the mapping: one value byte flipped with a pwrite after the
    // store mapped the file. The lend path checks the CRC like the pread
    // path; without read_verify it hands the value out as read.
    var db = try Db.open(testing.allocator, fs.storage(), "db", .{ .max_file_size = 100 });
    defer db.close();
    try expectGet(&db, "key-5", v30); // mapped now
    const e = db.keydir.get("key-5").?;
    try fs.storage().writeAll(e.file.handle, "!", e.keyOff() + e.key_len);
    try testing.expectError(error.Corrupt, db.get(testing.allocator, "key-5"));
    db.options.read_verify = false;
    const got = (try db.get(testing.allocator, "key-5")).?;
    defer testing.allocator.free(got);
    try testing.expectEqual(@as(u8, '!'), got[0]);
    try testing.expectEqualStrings(v30[1..], got[1..]);
}

test "persistence: close and reopen recovers everything" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("k1", "v1");
        try db.put("k2", "v2");
        try db.put("k1", "v1b");
    }
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try testing.expectEqual(@as(usize, 2), db.count());
    try expectGet(&db, "k1", "v1b");
    try expectGet(&db, "k2", "v2");
    try testing.expect(db.deadBytes() > 0); // the overwritten k1 is dead weight
}

test "tombstone survives reopen (deleted stays deleted)" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("doomed", "x");
        try db.put("keeper", "y");
        try db.delete("doomed");
    }
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try expectGet(&db, "doomed", null);
    try expectGet(&db, "keeper", "y");
    try testing.expectEqual(@as(usize, 1), db.count());
}

test "compaction: log shrinks, live data intact, dead entries gone" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();

    try db.put("stay", "value-that-stays");
    var i: usize = 0;
    while (i < 20) : (i += 1) try db.put("churn", "waste-waste-waste");
    try db.put("gone", "bye");
    try db.delete("gone");

    const before = sim.fileContent("db").?.len;
    try db.compact();
    const after = sim.fileContent("db").?.len;
    try testing.expect(after < before);
    try testing.expectEqual(@as(u64, 0), db.deadBytes());

    // Live data intact through the swapped handle...
    try expectGet(&db, "stay", "value-that-stays");
    try expectGet(&db, "churn", "waste-waste-waste");
    try expectGet(&db, "gone", null);
    try testing.expectEqual(@as(usize, 2), db.count());
    // ...and still usable for new writes, and after reopen.
    try db.put("post", "compact");
    db.close();
    db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    try expectGet(&db, "stay", "value-that-stays");
    try expectGet(&db, "post", "compact");
    try testing.expectEqual(@as(usize, 3), db.count());
    // No temp file left behind.
    try testing.expect(sim.fileContent("db.compact") == null);
}

test "CRC rejects a corrupted byte on get (read_verify)" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try db.put("key", "correct-value");
    // Rot one byte inside the record's value region, after open.
    const content = sim.fileContent("db").?;
    sim.flipByte("db", content.len - 3);
    try testing.expectError(error.Corrupt, db.get(testing.allocator, "key"));
}

test "corrupted byte mid-file truncates replay at the bad record" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var second_rec_off: usize = 0;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("first", "aaaa");
        second_rec_off = sim.fileContent("db").?.len;
        try db.put("second", "bbbb");
        try db.put("third", "cccc");
    }
    sim.flipByte("db", second_rec_off + rec_fixed); // corrupt "second"'s key byte
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    // v0 policy: truncate at the first bad record — "second" AND the later
    // "third" are gone; everything before is intact and CRC-valid.
    try expectGet(&db, "first", "aaaa");
    try testing.expectEqual(@as(usize, 1), db.count());
    try testing.expectEqual(second_rec_off, sim.fileContent("db").?.len);
}

test "non-contiguous persistence: a hole mid-log truncates there; a later durable record is not resurrected" {
    // Models out-of-order durability: within an fsync-free window a LATER
    // record persisted while an EARLIER one was lost, leaving a zero hole
    // between two otherwise-valid records. Recovery must (a) keep every
    // committed record BEFORE the hole (no over-truncation of durable data)
    // and (b) NOT resurrect the orphaned record BEYOND the hole.
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var hole_off: usize = 0;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("first", "aaaa"); // committed (fsync'd) before the hole
        try db.put("second", "bbbb"); // committed before the hole
        hole_off = sim.fileContent("db").?.len;
    }
    // Punch a zero hole the size of one record where "third" would have gone,
    // then append a fully-valid "third" record AFTER the hole (it reached
    // media out of order). Both are marked durable.
    const orphan_len = rec_fixed + "third".len + "cccc".len;
    const hole = try testing.allocator.alloc(u8, orphan_len);
    defer testing.allocator.free(hole);
    @memset(hole, 0);
    try sim.appendDurable("db", hole);
    var orphan: [rec_fixed + 5 + 4]u8 = undefined;
    encodeRecord(&orphan, op_put, "third", "cccc");
    try sim.appendDurable("db", &orphan);

    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    // Committed records before the hole survive intact — no over-truncation.
    try expectGet(&db, "first", "aaaa");
    try expectGet(&db, "second", "bbbb");
    // The orphan beyond the hole is NOT replayed as valid.
    try expectGet(&db, "third", null);
    try testing.expectEqual(@as(usize, 2), db.count());
    // The file is truncated exactly at the hole (everything after discarded).
    try testing.expectEqual(hole_off, sim.fileContent("db").?.len);
}

test "torn trailing record is truncated on open, committed data survives" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var good_len: usize = 0;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("committed", "safe");
        good_len = sim.fileContent("db").?.len;
    }
    // A torn tail already on media: half a record's worth of garbage.
    try sim.appendDurable("db", &[_]u8{ 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02 });
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try expectGet(&db, "committed", "safe");
    try testing.expectEqual(@as(usize, 1), db.count());
    try testing.expectEqual(good_len, sim.fileContent("db").?.len); // tail gone
}

test "torn tail that looks like a full record header is also rejected" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var good_len: usize = 0;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("committed", "safe");
        good_len = sim.fileContent("db").?.len;
    }
    // A structurally plausible record whose CRC is wrong (torn mid-write and
    // then padded by luck): op=put, key_len=1, val_len=1, "k","v", bad crc.
    var fake: [rec_fixed + 2]u8 = undefined;
    encodeRecord(&fake, op_put, "k", "v");
    fake[0] ^= 0xff; // break the CRC
    try sim.appendDurable("db", &fake);
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try expectGet(&db, "k", null);
    try testing.expectEqual(@as(usize, 1), db.count());
    try testing.expectEqual(good_len, sim.fileContent("db").?.len);
}

test "empty and one-byte keys and values" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("", "empty-key-value");
        try db.put("empty-value", "");
        try db.put("k", "v");
        try expectGet(&db, "", "empty-key-value");
        try expectGet(&db, "empty-value", "");
        try expectGet(&db, "k", "v");
    }
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try expectGet(&db, "", "empty-key-value");
    try expectGet(&db, "empty-value", "");
    try expectGet(&db, "k", "v");
    try db.delete("");
    try expectGet(&db, "", null);
    try testing.expectEqual(@as(usize, 2), db.count());
}

test "replay: rot inside a record larger than the read window cuts the log there" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const big = try testing.allocator.alloc(u8, 200 * 1024);
    defer testing.allocator.free(big);
    for (big, 0..) |*b, i| b.* = @truncate(i *% 13 + 1);
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("before", "1");
        try db.put("big", big);
        try db.put("after", "2");
    }
    const at = std.mem.find(u8, sim.fileContent("db").?, big[150 * 1024 ..][0..64]).?;
    sim.flipByte("db", at); // past the first window's worth of the value
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try expectGet(&db, "before", "1");
    try expectGet(&db, "big", null);
    try expectGet(&db, "after", null);
}

test "large value round-trips and survives reopen + compaction" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const big = try testing.allocator.alloc(u8, 100 * 1024);
    defer testing.allocator.free(big);
    for (big, 0..) |*b, i| b.* = @truncate(i *% 31 + 7);
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("big", big);
        try db.put("small", "s");
        try db.compact();
        const got = (try db.get(testing.allocator, "big")).?;
        defer testing.allocator.free(got);
        try testing.expectEqualSlices(u8, big, got);
    }
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    const got = (try db.get(testing.allocator, "big")).?;
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, big, got);
}

test "open nonexistent, reopen empty, header-only file" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    { // nonexistent → fresh empty store
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try testing.expectEqual(@as(usize, 0), db.count());
    }
    { // header-only file → still an empty store
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try testing.expectEqual(@as(usize, 0), db.count());
        try expectGet(&db, "anything", null);
    }
    // A pre-existing zero-length file → adopted as fresh.
    try sim.installFile("empty", "");
    var db = try Db.open(testing.allocator, sim.storage(), "empty", .{});
    defer db.close();
    try testing.expectEqual(@as(usize, 0), db.count());
    try db.put("works", "yes");
    try expectGet(&db, "works", "yes");
}

test "foreign file is refused; newer version is refused" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try sim.installFile("notdb", "#!/bin/sh\necho hello\n");
    try testing.expectError(error.NotAKvFile, Db.open(testing.allocator, sim.storage(), "notdb", .{}));
    // Torn-header remnant that is NOT our magic prefix → also refused.
    try sim.installFile("torn", "ZKQ");
    try testing.expectError(error.NotAKvFile, Db.open(testing.allocator, sim.storage(), "torn", .{}));
    // Our magic, incompatible version.
    var hdr: [header_len]u8 = undefined;
    hdr[0..4].* = file_magic.*;
    std.mem.writeInt(u32, hdr[4..8], 999, .little);
    try sim.installFile("future", &hdr);
    try testing.expectError(error.UnsupportedVersion, Db.open(testing.allocator, sim.storage(), "future", .{}));
    // The versions this module writes are 1, 2 (data) and 3 (manifest);
    // neither neighbour passes.
    for ([_]u32{ 0, 4 }) |v| {
        std.mem.writeInt(u32, hdr[4..8], v, .little);
        try sim.installFile("neighbour", &hdr);
        try testing.expectError(error.UnsupportedVersion, Db.open(testing.allocator, sim.storage(), "neighbour", .{}));
    }
    // A bare version-3 header is a manifest with no body: corrupt, not adopted.
    std.mem.writeInt(u32, hdr[4..8], 3, .little);
    try sim.installFile("manifest", &hdr);
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "manifest", .{}));
}

test "torn header remnant that IS our magic prefix is adopted as fresh" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try sim.installFile("db", file_magic[0..3]); // crashed during creation
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try testing.expectEqual(@as(usize, 0), db.count());
    try db.put("k", "v");
    try expectGet(&db, "k", "v");
}

test "stale compaction temp file is removed on open" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try sim.installFile("db.compact", "leftover junk from a crashed compaction");
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try testing.expect(sim.fileContent("db.compact") == null);
}

test "storage failure poisons the store: mutations refused, reads still work" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try db.put("k", "v");
    sim.ops_until_crash = 0; // the next side effect dies
    try testing.expectError(error.Crashed, db.put("k2", "v2"));
    try testing.expectError(error.Poisoned, db.put("k3", "v3"));
    try testing.expectError(error.Poisoned, db.delete("k"));
    try testing.expectError(error.Poisoned, db.compact());
    // Reads describe the last consistent state — but here the simulated
    // MACHINE is dead (I/O fails), so read errors are storage errors, not
    // corruption. Reboot the sim: now reads work against the same Db.
    sim.reboot();
    try expectGet(&db, "k", "v");
    try testing.expect(db.exists("k"));
    try testing.expectEqual(@as(usize, 1), db.count());
}

test "compaction failure before the rename does NOT poison the store" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try db.put("a", "1");
    try db.put("a", "2");
    // Crash on the compaction temp's first side effect (its open/create).
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, db.compact());
    sim.reboot();
    // The main file was never touched; the store fully recovers on reopen —
    // and this instance was not poisoned by a temp-file failure.
    try db.put("b", "3");
    try expectGet(&db, "a", "2");
    try expectGet(&db, "b", "3");
}

test "keys and values are copied; caller buffers may be reused" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    var kbuf: [3]u8 = "key".*;
    var vbuf: [5]u8 = "value".*;
    try db.put(&kbuf, &vbuf);
    kbuf = "XXX".*;
    vbuf = "YYYYY".*;
    try expectGet(&db, "key", "value");
}

/// A `SimStorage` front whose `sync` can be held shut: the syncing thread
/// parks inside it until `open_gate`, so a test can act while a writer is
/// "inside fsync".
const GateStorage = struct {
    inner: Storage,
    armed: std.atomic.Value(bool) = .init(false),
    in_sync: std.atomic.Value(bool) = .init(false),
    open_gate: std.atomic.Value(bool) = .init(false),

    fn storage(g: *GateStorage) Storage {
        return .{ .ctx = g, .vtable = &vtable };
    }

    fn innerOf(ctx: *anyopaque) Storage {
        return @as(*GateStorage, @ptrCast(@alignCast(ctx))).inner;
    }

    const vtable = Storage.VTable{
        .open = struct {
            fn f(c: *anyopaque, p: []const u8, m: Storage.OpenMode) Storage.Error!Storage.Handle {
                return innerOf(c).open(p, m);
            }
        }.f,
        .size = struct {
            fn f(c: *anyopaque, h: Storage.Handle) Storage.Error!u64 {
                return innerOf(c).size(h);
            }
        }.f,
        .pread = struct {
            fn f(c: *anyopaque, h: Storage.Handle, b: []u8, o: u64) Storage.Error!usize {
                return innerOf(c).pread(h, b, o);
            }
        }.f,
        .writeAll = struct {
            fn f(c: *anyopaque, h: Storage.Handle, b: []const u8, o: u64) Storage.Error!void {
                return innerOf(c).writeAll(h, b, o);
            }
        }.f,
        .sync = struct {
            fn f(c: *anyopaque, h: Storage.Handle) Storage.Error!void {
                const g: *GateStorage = @ptrCast(@alignCast(c));
                if (g.armed.load(.acquire)) {
                    g.in_sync.store(true, .release);
                    while (!g.open_gate.load(.acquire)) std.Thread.yield() catch {};
                }
                return g.inner.sync(h);
            }
        }.f,
        .truncate = struct {
            fn f(c: *anyopaque, h: Storage.Handle, l: u64) Storage.Error!void {
                return innerOf(c).truncate(h, l);
            }
        }.f,
        .close = struct {
            fn f(c: *anyopaque, h: Storage.Handle) void {
                innerOf(c).close(h);
            }
        }.f,
        .rename = struct {
            fn f(c: *anyopaque, a: []const u8, b: []const u8) Storage.Error!void {
                return innerOf(c).rename(a, b);
            }
        }.f,
        .delete = struct {
            fn f(c: *anyopaque, p: []const u8) Storage.Error!void {
                return innerOf(c).delete(p);
            }
        }.f,
        .syncDir = struct {
            fn f(c: *anyopaque) Storage.Error!void {
                return innerOf(c).syncDir();
            }
        }.f,
        .tryLockExclusive = struct {
            fn f(c: *anyopaque, h: Storage.Handle) Storage.Error!bool {
                return innerOf(c).tryLockExclusive(h);
            }
        }.f,
    };
};

test "concurrency: readers are served while a writer is inside fsync, and never see its value early" {
    if (builtin.single_threaded) return error.SkipZigTest;
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var gate: GateStorage = .{ .inner = sim.storage() };
    var db = try Db.open(testing.allocator, gate.storage(), "db", .{});
    defer db.close();
    try db.put("k", "old");

    gate.armed.store(true, .release);
    const Writer = struct {
        fn run(d: *Db) void {
            d.put("k", "new") catch unreachable;
        }
    };
    const writer = try std.Thread.spawn(.{}, Writer.run, .{&db});
    defer writer.join();
    // Released however this test ends, so `join` cannot hang.
    defer gate.open_gate.store(true, .release);
    while (!gate.in_sync.load(.acquire)) try std.Thread.yield();

    // The writer holds its lock and sits in fsync. A reader on another
    // thread must still be answered — from the previous value.
    const Reader = struct {
        got: [8]u8 = undefined,
        len: ?usize = null,
        exists: bool = false,
        count: usize = 0,
        done: std.atomic.Value(bool) = .init(false),
        fn run(r: *@This(), d: *Db) void {
            const v = d.getBuf(&r.got, "k") catch unreachable;
            r.len = if (v) |s| s.len else null;
            r.exists = d.exists("k");
            r.count = d.count();
            r.done.store(true, .release);
        }
    };
    var reader: Reader = .{};
    const rt = try std.Thread.spawn(.{}, Reader.run, .{ &reader, &db });
    var spins: usize = 0;
    while (!reader.done.load(.acquire) and spins < 50_000_000) : (spins += 1) try std.Thread.yield();
    const served = reader.done.load(.acquire);
    gate.open_gate.store(true, .release);
    rt.join();
    try testing.expect(served); // served while the writer was in fsync
    try testing.expectEqualStrings("old", reader.got[0..reader.len.?]);
    try testing.expect(reader.exists);
    try testing.expectEqual(@as(usize, 1), reader.count);
}

test "concurrency: readers alongside puts, deletes and compactions (real filesystem)" {
    if (builtin.single_threaded) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_store = FsStorage.init(testing.io, tmp.dir);
    // Small files: the writer rotates and merges multi-file stores under
    // the readers' feet.
    var db = try Db.open(testing.allocator, fs_store.storage(), "db", .{ .sync = .none, .max_file_size = 512 });
    defer db.close();

    // Every value starts with its own key, so a reader can tell a value read
    // through a stale offset (another record's bytes) from a right one.
    const Writer = struct {
        fn run(d: *Db, stop: *std.atomic.Value(bool)) void {
            defer stop.store(true, .release);
            var val: [32]u8 = undefined;
            for (0..400) |i| {
                var kb: [4]u8 = undefined;
                const k = std.mem.print(&kb, "k{d}", .{i % 16}) catch unreachable;
                if (i % 7 == 3) {
                    d.delete(k) catch unreachable;
                } else {
                    const v = std.mem.print(&val, "{s}={d}", .{ k, i }) catch unreachable;
                    d.put(k, v) catch unreachable;
                }
                if (i % 50 == 49) d.compact() catch unreachable;
            }
        }
    };
    const Reader = struct {
        bad: usize = 0,
        reads: usize = 0,
        scanned: usize = 0,
        fn run(r: *@This(), d: *Db, stop: *std.atomic.Value(bool)) void {
            var buf: [32]u8 = undefined;
            while (!stop.load(.acquire)) {
                for (0..16) |i| {
                    var kb: [4]u8 = undefined;
                    const k = std.mem.print(&kb, "k{d}", .{i}) catch unreachable;
                    r.reads += 1;
                    const v = (d.getBuf(&buf, k) catch {
                        r.bad += 1;
                        continue;
                    }) orelse continue;
                    if (!std.mem.startsWith(u8, v, k) or v.len <= k.len or v[k.len] != '=') r.bad += 1;
                    _ = d.count();
                }
                // A snapshot iteration racing the writer and the merger.
                var it = d.iterator(testing.allocator, "") catch unreachable;
                defer it.deinit();
                while (it.next() catch blk: {
                    r.bad += 1;
                    break :blk null;
                }) |p| {
                    if (!std.mem.startsWith(u8, p.value, p.key) or p.value[p.key.len] != '=') r.bad += 1;
                }
                // A paged scan in pages of 1-2 racing the same keys' puts,
                // deletes, compactions and merges: every page's keys are
                // copied before the shared lock is released (`scanKeys`), so
                // a key here is never freed or rewritten keydir memory —
                // well-formed "k<n>", strictly ascending across pages.
                var cursor: [4]u8 = undefined;
                var cursor_len: ?usize = null;
                var limit: usize = 1;
                while (true) : (limit = 3 - limit) {
                    const after: ?[]const u8 = if (cursor_len) |n| cursor[0..n] else null;
                    const page = d.scanKeys(testing.allocator, "", after, limit) catch unreachable;
                    defer page.deinit(testing.allocator);
                    for (page.keys) |k| {
                        r.scanned += 1;
                        const ok = k.len >= 2 and k.len <= cursor.len and k[0] == 'k' and
                            (std.fmt.parseInt(u8, k[1..], 10) catch 16) < 16 and
                            (if (cursor_len) |n| keyLess(cursor[0..n], k) else true);
                        if (!ok) {
                            r.bad += 1;
                            return;
                        }
                        @memcpy(cursor[0..k.len], k);
                        cursor_len = k.len;
                    }
                    if (!page.more) break;
                }
            }
        }
    };
    // Partial merges of the sealed files, racing the writer's rotations.
    const Merger = struct {
        merges: usize = 0,
        fn run(m: *@This(), d: *Db, stop: *std.atomic.Value(bool)) void {
            var turn: usize = 0;
            while (!stop.load(.acquire)) : (turn += 1) {
                const st = d.fileStats(testing.allocator) catch unreachable;
                defer testing.allocator.free(st);
                var ids: [64]u32 = undefined;
                var n: usize = 0;
                for (st, 0..) |f, i| {
                    if (f.active or n == ids.len or (i + turn) % 2 == 0) continue;
                    ids[n] = f.id;
                    n += 1;
                }
                d.merge(ids[0..n]) catch unreachable;
                m.merges += 1;
            }
        }
    };
    // A second, read-only Db on the same files, refreshing in a loop while
    // the writer rotates, merges and compacts under it.
    const Follower = struct {
        bad: usize = 0,
        refreshes: usize = 0,
        fn run(f: *@This(), store: Storage, stop: *std.atomic.Value(bool)) void {
            var r = Db.open(testing.allocator, store, "db", .{ .read_only = true, .max_file_size = 512 }) catch {
                f.bad += 1;
                return;
            };
            defer r.close();
            var buf: [32]u8 = undefined;
            while (!stop.load(.acquire)) {
                r.refresh() catch {
                    f.bad += 1;
                    return;
                };
                f.refreshes += 1;
                for (0..16) |i| {
                    var kb: [4]u8 = undefined;
                    const k = std.mem.print(&kb, "k{d}", .{i}) catch unreachable;
                    const v = (r.getBuf(&buf, k) catch {
                        f.bad += 1;
                        continue;
                    }) orelse continue;
                    if (!std.mem.startsWith(u8, v, k) or v[k.len] != '=') f.bad += 1;
                }
            }
        }
    };
    var stop: std.atomic.Value(bool) = .init(false);
    var readers: [2]Reader = .{ .{}, .{} };
    var merger: Merger = .{};
    var follower: Follower = .{};
    var threads: [5]std.Thread = undefined;
    threads[0] = try std.Thread.spawn(.{}, Writer.run, .{ &db, &stop });
    for (&readers, 1..) |*r, i| threads[i] = try std.Thread.spawn(.{}, Reader.run, .{ r, &db, &stop });
    threads[3] = try std.Thread.spawn(.{}, Merger.run, .{ &merger, &db, &stop });
    threads[4] = try std.Thread.spawn(.{}, Follower.run, .{ &follower, fs_store.storage(), &stop });
    for (threads) |t| t.join();
    try testing.expect(merger.merges > 0);
    try testing.expectEqual(@as(usize, 0), follower.bad);
    try testing.expect(follower.refreshes > 0);
    for (readers) |r| {
        try testing.expectEqual(@as(usize, 0), r.bad);
        try testing.expect(r.reads > 0);
        try testing.expect(r.scanned > 0);
    }
}

test "FsStorage hands its Io to the Db, whose lock then waits through it" {
    // simio kv pilot finding: a spinlock held across `sync` spins forever
    // under an `Io` that runs several tasks on one thread. Over `FsStorage`
    // the lock is an `std.Io.Mutex`; two concurrent tasks still serialize.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_store = FsStorage.init(testing.io, tmp.dir);
    try testing.expect(fs_store.storage().io != null);
    var db = try Db.open(testing.allocator, fs_store.storage(), "db", .{});
    defer db.close();
    try testing.expect(db.lock.io != null);

    const Worker = struct {
        fn run(d: *Db, prefix: u8) void {
            for (0..40) |i| {
                var key: [8]u8 = undefined;
                const k = std.mem.print(&key, "{c}-{d}", .{ prefix, i }) catch unreachable;
                d.put(k, "v") catch unreachable;
            }
        }
    };
    var a = try testing.io.concurrent(Worker.run, .{ &db, 'a' });
    var b = try testing.io.concurrent(Worker.run, .{ &db, 'b' });
    a.await(testing.io);
    b.await(testing.io);
    try testing.expectEqual(@as(usize, 80), db.count());
    try expectGet(&db, "a-39", "v");
    try expectGet(&db, "b-0", "v");
}

test "concurrent puts from two threads (coarse lock smoke test)" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();

    const Worker = struct {
        fn run(d: *Db, prefix: u8) void {
            var i: usize = 0;
            while (i < 50) : (i += 1) {
                var key: [8]u8 = undefined;
                const k = std.mem.print(&key, "{c}-{d}", .{ prefix, i }) catch unreachable;
                d.put(k, "v") catch unreachable;
            }
        }
    };
    const t1 = try std.Thread.spawn(.{}, Worker.run, .{ &db, 'a' });
    const t2 = try std.Thread.spawn(.{}, Worker.run, .{ &db, 'b' });
    t1.join();
    t2.join();
    try testing.expectEqual(@as(usize, 100), db.count());
    try expectGet(&db, "a-49", "v");
    try expectGet(&db, "b-0", "v");
}

/// Runs `body(args)` in a task with a pending cancel request and checks that
/// the request is still pending when it returns.
fn inCanceledTask(comptime body: anytype, args: anytype) !void {
    const Task = struct {
        fn run(a: @TypeOf(args)) anyerror!void {
            const io = testing.io;
            while (true) io.sleep(.fromSeconds(1), .awake) catch break;
            io.recancel();
            try @call(.auto, body, a);
            try testing.expectError(error.Canceled, io.checkCancel());
        }
    };
    var task = try testing.io.concurrent(Task.run, .{args});
    try task.cancel(testing.io);
}

fn canceledStoreOps(fs: *FsStorage) !void {
    const gpa = testing.allocator;
    const opts: Options = .{ .max_file_size = 96, .preallocate = 64 };
    var db = try Db.open(gpa, fs.storage(), "c.kv", opts);
    {
        errdefer db.close();
        try db.put("a", "1");
        try db.put("a", "2");
        try db.put("b", "a value long enough to roll the data file over");
        try db.put("c", "and another one of the same length as the last");
        try db.delete("b");
        try db.sync();
        try expectGet(&db, "a", "2");
        const stats = try db.fileStats(gpa);
        defer gpa.free(stats);
        try testing.expect(stats.len > 1); // several files: merge has work
        if (try db.mergePlan(gpa, .{})) |ids| {
            defer gpa.free(ids);
            try db.merge(ids);
        }
        try db.compact();
        try db.put("d", "4");
        var reader_fs = FsStorage.init(fs.io, fs.dir);
        var reader = try Db.open(gpa, reader_fs.storage(), "c.kv", .{ .read_only = true });
        defer reader.close();
        try expectGet(&reader, "d", "4");
    }
    db.close();
    db = try Db.open(gpa, fs.storage(), "c.kv", opts);
    defer db.close();
    try expectGet(&db, "a", "2");
    try expectGet(&db, "b", null);
    try expectGet(&db, "d", "4");

    // Entries the store above does not reach on every path.
    const st = fs.storage();
    const h = try st.open("raw", .open_or_create);
    defer st.close(h);
    try testing.expect(try st.tryLockShared(h));
    try st.writeAll(h, "x", 0);
    try st.syncData(h);
    try expectNames(try st.list(gpa, "raw"), &.{"raw"});
}

test "FsStorage: a pending cancel interrupts no operation and poisons nothing" {
    for ([_]bool{ false, true }) |mmap| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var fs = if (mmap) FsStorage.initMmap(testing.io, tmp.dir) else FsStorage.init(testing.io, tmp.dir);
        try inCanceledTask(canceledStoreOps, .{&fs});
        // The store is as good as before for everyone else.
        var db = try Db.open(testing.allocator, fs.storage(), "c.kv", .{});
        defer db.close();
        try db.put("e", "5");
        try expectGet(&db, "e", "5");
    }
}

test "real filesystem (FsStorage): persistence + compaction round-trip" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_store = FsStorage.init(testing.io, tmp.dir);
    {
        var db = try Db.open(testing.allocator, fs_store.storage(), "real.kv", .{});
        defer db.close();
        try db.put("alpha", "one");
        try db.put("alpha", "uno");
        try db.put("beta", "two");
        try db.delete("beta");
        try db.put("gamma", "three");
    }
    var fs_store2 = FsStorage.init(testing.io, tmp.dir);
    var db = try Db.open(testing.allocator, fs_store2.storage(), "real.kv", .{});
    defer db.close();
    try expectGet(&db, "alpha", "uno");
    try expectGet(&db, "beta", null);
    try expectGet(&db, "gamma", "three");
    try testing.expectEqual(@as(usize, 2), db.count());

    const st = fs_store2.storage();
    const before = try st.size(db.active().handle);
    try db.compact();
    const after = try st.size(db.active().handle);
    try testing.expect(after < before);
    try expectGet(&db, "alpha", "uno");
    try expectGet(&db, "gamma", "three");
    try db.put("delta", "four");
    try expectGet(&db, "delta", "four");
}

test "FsStorage: a full handle table is diagnosable, not error.Unexpected" {
    // The defect: exhausting the fixed handle table fell out of the `for`
    // loop's `else` as `error.Unexpected` — the same error a genuine bug
    // produces. A caller could not tell "size me differently" from "something
    // is broken", and the cap that produced it (4) was undocumented.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_store = FsStorageCapacity(2).init(testing.io, tmp.dir);
    const st = fs_store.storage();

    const a = try st.open("a.bin", .open_or_create);
    _ = try st.open("b.bin", .open_or_create);
    try testing.expectError(error.HandleTableFull, st.open("c.bin", .open_or_create));
    // Closing one frees exactly one slot: the table is a reusable resource,
    // not a one-way budget.
    st.close(a);
    const d = try st.open("d.bin", .open_or_create);
    try testing.expectError(error.HandleTableFull, st.open("e.bin", .open_or_create));
    st.close(d);
    st.close(1);
}

test "FsStorage: the default handle table holds more than one store's worth of files" {
    // The sharp part of the old cap: `max_handles == 4` was sized for a single
    // `Db` (data + lock sidecar + compaction temp), but an `FsStorage` is a
    // *shared* backend. `shardstore` needs two handles per shard, so over the
    // default backend it could not open a fourth shard at all, and two of its
    // tests had to be written with 3 shards instead of 4 to stay green.
    //
    // This pins the property those callers actually need: eight handles —
    // four two-handle stores — open at once on the default `FsStorage`.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_store = FsStorage.init(testing.io, tmp.dir);
    const st = fs_store.storage();

    var handles: [8]Storage.Handle = undefined;
    for (&handles, 0..) |*h, i| {
        var name_buf: [16]u8 = undefined;
        const name = try std.mem.print(&name_buf, "shard{d}.bin", .{i});
        h.* = try st.open(name, .open_or_create);
    }
    for (handles) |h| st.close(h);
}

test "FsStorage: the default handle table is exactly 64, not merely at least 8" {
    // F3 (2026-08-11 re-audit): the test above pins an honest but INDEPENDENT
    // floor of 8 ("four two-handle stores"), which is a lower bound only —
    // any `default_max_handles` in `[8, 16)` passes it too. That leaves the
    // actual delivered literal, 64 (chosen headroom above the 8-handle floor
    // for "a handful of stores over one backend", see the doc comment on
    // `default_max_handles`), pinned by nothing. This test writes the literal
    // 64 directly — not `default_max_handles` — so a change to the constant
    // moves this number out from under the test instead of moving with it.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_store = FsStorage.init(testing.io, tmp.dir);
    const st = fs_store.storage();

    var handles: [64]Storage.Handle = undefined;
    for (&handles, 0..) |*h, i| {
        var name_buf: [16]u8 = undefined;
        const name = try std.mem.print(&name_buf, "h{d}.bin", .{i});
        h.* = try st.open(name, .open_or_create);
    }
    // The 65th handle is refused: the table is 64 wide, not 65 or unbounded.
    try testing.expectError(error.HandleTableFull, st.open("h64.bin", .open_or_create));
    for (handles) |h| st.close(h);
}

/// The byte-lock contract, on any backend: `a` and `b` are two handles of one
/// file, `ro` a read-only one.
fn checkByteLocks(st: Storage, a: Storage.Handle, b: Storage.Handle, ro: Storage.Handle) !void {
    const far: u64 = 1 << 62; // past any file's end
    // Exclusive excludes both kinds, per byte, and the holder may convert.
    try testing.expect(try st.lockByte(a, far, .exclusive, .no_wait));
    try testing.expect(!try st.lockByte(b, far, .exclusive, .no_wait));
    try testing.expect(!try st.lockByte(ro, far, .shared, .no_wait));
    try testing.expect(try st.lockByte(b, far + 1, .exclusive, .no_wait));
    try testing.expect(try st.lockByte(a, far, .shared, .no_wait));
    try testing.expect(try st.lockByte(ro, far, .shared, .no_wait));
    try testing.expect(!try st.lockByte(a, far, .exclusive, .no_wait)); // `ro` shares it
    // Asked of others only: `a` holds `far`, but so does `ro`.
    try testing.expectEqual(far, (try st.firstLockedByte(a, far - 10, 20)).?);
    try st.unlockByte(ro, far);
    try testing.expectEqual(far + 1, (try st.firstLockedByte(a, far - 10, 20)).?);
    try testing.expectEqual(null, try st.firstLockedByte(a, far - 10, 11));
    try testing.expectEqual(far, (try st.firstLockedByte(b, far - 10, 20)).?);
    // Taken twice, freed once.
    try testing.expect(try st.lockByte(a, far, .shared, .no_wait));
    try st.unlockByte(a, far);
    try st.unlockByte(a, far); // holds nothing: no error
    try testing.expect(try st.lockByte(ro, far, .shared, .no_wait));
    try testing.expectEqual(far, (try st.firstLockedByte(a, far, 1)).?);
    try st.unlockByte(ro, far);
    // The lowest of many, whatever order they were taken in; neighbours that
    // the kernel merges into one lock are still counted from the range.
    for ([_]u64{ 70, 12, 13, 14, 90, 40 }) |d| try testing.expect(try st.lockByte(b, far + d, .shared, .no_wait));
    try testing.expectEqual(far + 12, (try st.firstLockedByte(a, far + 2, 200)).?);
    try testing.expectEqual(far + 13, (try st.firstLockedByte(a, far + 13, 200)).?);
    try testing.expectEqual(far + 40, (try st.firstLockedByte(a, far + 15, 200)).?);
    try testing.expectEqual(null, try st.firstLockedByte(a, far + 15, 25));
    try testing.expectEqual(null, try st.firstLockedByte(a, far + 15, 0));
    try st.unlockByte(b, far + 13); // out of the middle of a merged run
    try testing.expectEqual(far + 14, (try st.firstLockedByte(a, far + 13, 200)).?);
    // Apart from the whole-file lock, both ways.
    try testing.expect(try st.tryLockExclusive(a));
    try testing.expect(try st.lockByte(b, far + 300, .exclusive, .no_wait));
    // Closing lets go of everything.
    st.close(b);
    try testing.expectEqual(null, try st.firstLockedByte(a, far, 1000));
}

test "byte locks: one contract for FsStorage and SimStorage" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const ss = sim.storage();
    const sa = try ss.open("l", .open_or_create);
    try checkByteLocks(ss, sa, try ss.open("l", .open_or_create), try ss.open("l", .read_only));
    // A crash is the death of every holder.
    try testing.expect(try ss.lockByte(sa, 5, .exclusive, .no_wait));
    try ss.syncDir(); // the name outlives the crash: the same file is reopened
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, ss.sync(sa));
    sim.reboot();
    const again = try ss.open("l", .open_or_create);
    try testing.expectEqual(null, try ss.firstLockedByte(again, 0, 100));
    // The simulator refuses what the real backend refuses.
    const sro = try ss.open("l", .read_only);
    try testing.expectError(error.AccessDenied, ss.lockByte(sro, 7, .exclusive, .no_wait));
    try testing.expectError(error.Unexpected, ss.mapShared(again, 4096)); // past the end
    sim.lock_unsupported = true;
    try testing.expectError(error.LockUnsupported, ss.lockByte(again, 1, .shared, .no_wait));
    try testing.expectError(error.LockUnsupported, ss.unlockByte(again, 1));
    try testing.expectError(error.LockUnsupported, ss.firstLockedByte(again, 0, 100));
    sim.lock_unsupported = false;
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, ss.sync(again));
    try testing.expectError(error.Crashed, ss.lockByte(again, 1, .shared, .no_wait));
    try testing.expectError(error.Crashed, ss.unlockByte(again, 1));
    try testing.expectError(error.Crashed, ss.firstLockedByte(again, 0, 100));
    try testing.expectError(error.Crashed, ss.mapShared(again, 8));

    if (builtin.os.tag != .linux) return;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs = FsStorage.init(testing.io, tmp.dir);
    const st = fs.storage();
    const a = try st.open("l", .open_or_create);
    defer st.close(a);
    const ro = try st.open("l", .read_only);
    defer st.close(ro);
    try checkByteLocks(st, a, try st.open("l", .open_or_create), ro);
    try testing.expectError(error.AccessDenied, st.lockByte(ro, 7, .exclusive, .no_wait));
    try testing.expectEqual(@as(u64, 0), try st.size(a)); // stored nothing

    // Offsets and lengths a kernel lock cannot name are refused, not wrapped.
    const max: u64 = std.math.maxInt(i64);
    try testing.expectError(error.Unexpected, st.lockByte(a, std.math.maxInt(u64), .shared, .no_wait));
    try testing.expectError(error.Unexpected, st.lockByte(a, max, .shared, .no_wait));
    try testing.expectError(error.Unexpected, st.firstLockedByte(a, 0, std.math.maxInt(u64)));
    try testing.expect(try st.lockByte(a, max - 1, .shared, .no_wait));
    try st.unlockByte(a, max - 1);
}

test "Storage.mapShared: a word stored through one handle is seen through another, FsStorage and SimStorage" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs = FsStorage.init(testing.io, tmp.dir);
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    for ([_]Storage{ sim.storage(), fs.storage() }) |st| {
        try testing.expect(st.vtable.consistent());
        const a = try st.open("m", .open_or_create);
        const b = try st.open("m", .open_or_create);
        defer st.close(b);
        try st.writeAll(a, &@as([8192]u8, @splat(7)), 0);
        const ma = (try st.mapShared(a, 8192)) orelse {
            try testing.expect(@import("builtin").os.tag != .linux);
            st.close(a);
            continue;
        };
        const mb = (try st.mapShared(b, 4096)).?;
        defer st.unmapShared(mb);
        try testing.expectEqual(@as(usize, 8192), ma.len);
        try testing.expectEqual(@as(usize, 4096), mb.len);
        try testing.expectEqual(@as(u8, 7), mb[4095]);
        try st.writeAll(a, &.{9}, 100);
        try testing.expectEqual(@as(u8, 9), ma[100]); // later writes show
        st.close(a); // the memory stays
        @atomicStore(u64, @as(*u64, @ptrCast(ma[64..72])), 0x1122, .release);
        try testing.expectEqual(@as(u64, 0x1122), @atomicLoad(u64, @as(*u64, @ptrCast(mb[64..72])), .acquire));
        st.unmapShared(ma);
        const ro = try st.open("m", .read_only);
        defer st.close(ro);
        try testing.expectError(error.AccessDenied, st.mapShared(ro, 4096));
    }
    // A backend that has none says so; a half-set pair is caught.
    var st = sim.storage();
    var half = st.vtable.*;
    half.unlockByte = null;
    try testing.expect(!half.consistent());
    half = st.vtable.*;
    half.firstLockedByte = null;
    try testing.expect(!half.consistent());
    var vt = st.vtable.*;
    vt.mapShared = null;
    try testing.expect(!vt.consistent());
    vt.unmapShared = null;
    try testing.expect(vt.consistent());
    st.vtable = &vt;
    try testing.expectEqual(null, try st.mapShared(0, 8));
}

test "byte locks: .wait returns once the holder lets go" {
    if (builtin.os.tag != .linux or builtin.single_threaded) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs = FsStorage.init(testing.io, tmp.dir);
    const st = fs.storage();
    const a = try st.open("l", .open_or_create);
    defer st.close(a);
    const b = try st.open("l", .open_or_create);
    defer st.close(b);
    try testing.expect(try st.lockByte(a, 9, .exclusive, .no_wait));
    var got: std.atomic.Value(u32) = .init(0);
    const t = try std.Thread.spawn(.{}, struct {
        fn run(s: Storage, h: Storage.Handle, out: *std.atomic.Value(u32)) void {
            const ok = s.lockByte(h, 9, .exclusive, .wait) catch false;
            out.store(if (ok) 1 else 2, .release);
        }
    }.run, .{ st, b, &got });
    try testing.io.sleep(.fromMilliseconds(20), .awake);
    const early = got.load(.acquire);
    try st.unlockByte(a, 9);
    t.join();
    try testing.expectEqual(@as(u32, 0), early);
    try testing.expectEqual(@as(u32, 1), got.load(.acquire));
}

test "Storage.VTable.consistent: catches a backend that sets preadRef without releaseRef" {
    // F3's sibling gap: `Storage.releaseRef` did an unchecked `s.vtable.releaseRef.?`,
    // which panics for a backend that sets `preadRef` without `releaseRef`, with
    // nothing pinning the precondition. `releaseRef` now panics with a named
    // message instead of an opaque unwrap (see its doc comment); this test
    // pins the self-check a backend author is pointed at to catch the mistake
    // before it reaches `releaseRef` at all.
    const Stub = struct {
        fn open(_: *anyopaque, _: []const u8, _: Storage.OpenMode) Storage.Error!Storage.Handle {
            unreachable;
        }
        fn size(_: *anyopaque, _: Storage.Handle) Storage.Error!u64 {
            unreachable;
        }
        fn pread(_: *anyopaque, _: Storage.Handle, _: []u8, _: u64) Storage.Error!usize {
            unreachable;
        }
        fn writeAll(_: *anyopaque, _: Storage.Handle, _: []const u8, _: u64) Storage.Error!void {
            unreachable;
        }
        fn sync(_: *anyopaque, _: Storage.Handle) Storage.Error!void {
            unreachable;
        }
        fn truncate(_: *anyopaque, _: Storage.Handle, _: u64) Storage.Error!void {
            unreachable;
        }
        fn close(_: *anyopaque, _: Storage.Handle) void {
            unreachable;
        }
        fn rename(_: *anyopaque, _: []const u8, _: []const u8) Storage.Error!void {
            unreachable;
        }
        fn delete(_: *anyopaque, _: []const u8) Storage.Error!void {
            unreachable;
        }
        fn syncDir(_: *anyopaque) Storage.Error!void {
            unreachable;
        }
        fn tryLockExclusive(_: *anyopaque, _: Storage.Handle) Storage.Error!bool {
            unreachable;
        }
        fn preadRef(_: *anyopaque, _: Storage.Handle, _: usize, _: u64) Storage.Error!?Storage.Ref {
            unreachable;
        }
        fn releaseRef(_: *anyopaque, _: Storage.Ref) void {
            unreachable;
        }
    };
    const base = Storage.VTable{
        .open = Stub.open,
        .size = Stub.size,
        .pread = Stub.pread,
        .writeAll = Stub.writeAll,
        .sync = Stub.sync,
        .truncate = Stub.truncate,
        .close = Stub.close,
        .rename = Stub.rename,
        .delete = Stub.delete,
        .syncDir = Stub.syncDir,
        .tryLockExclusive = Stub.tryLockExclusive,
    };

    // Neither set: consistent (this is what every real backend in this repo
    // does today — none implements the borrow seam yet).
    try testing.expect(base.consistent());

    // Both set: consistent.
    var both = base;
    both.preadRef = Stub.preadRef;
    both.releaseRef = Stub.releaseRef;
    try testing.expect(both.consistent());

    // preadRef set, releaseRef missing: the exact defect F3 named — caught
    // here rather than surfacing as a panic the first time a ref is released.
    var bad = base;
    bad.preadRef = Stub.preadRef;
    try testing.expect(!bad.consistent());
}

test "real filesystem: create_new creates once and never empties an existing file" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_store = FsStorage.init(testing.io, tmp.dir);
    const st = fs_store.storage();

    const h = try st.open("seg", .create_new);
    try st.writeAll(h, "keep", 0);
    try st.sync(h);

    // The second creator loses — the open fails, the bytes stay, and no
    // handle slot is consumed by the refused open.
    try testing.expectError(error.PathAlreadyExists, st.open("seg", .create_new));
    var buf: [8]u8 = undefined;
    try testing.expectEqualStrings("keep", buf[0..try st.pread(h, &buf, 0)]);
    st.close(h);
    try testing.expectError(error.PathAlreadyExists, st.open("seg", .create_new));
    const r = try st.open("seg", .read_only);
    try testing.expectEqual(h, r);
    try testing.expectEqualStrings("keep", buf[0..try st.pread(r, &buf, 0)]);
    st.close(r);

    // Once the name is gone it can be claimed again, as an empty file.
    try st.delete("seg");
    const n = try st.open("seg", .create_new);
    defer st.close(n);
    try testing.expectEqual(@as(u64, 0), try st.size(n));
}

test "real filesystem: read_only neither creates, empties nor writes" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_store = FsStorage.init(testing.io, tmp.dir);
    const st = fs_store.storage();

    // Absent: reported, and still absent afterwards — not created.
    try testing.expectError(error.FileNotFound, st.open("missing", .read_only));
    try testing.expectError(error.FileNotFound, tmp.dir.access(testing.io, "missing", .{}));

    const w = try st.open("f", .create_truncate);
    defer st.close(w);
    try st.writeAll(w, "data", 0);
    try st.sync(w);

    const r = try st.open("f", .read_only);
    // Closed by hand below (the slot it frees is the point); until then a
    // failed check must not leak it.
    var r_open = true;
    defer if (r_open) st.close(r);
    var buf: [8]u8 = undefined;
    try testing.expectEqualStrings("data", buf[0..try st.pread(r, &buf, 0)]);
    try testing.expectError(error.AccessDenied, st.writeAll(r, "XXXX", 0));
    try testing.expectError(error.AccessDenied, st.writeAll(r, "tail", 4));
    try testing.expectError(error.AccessDenied, st.truncate(r, 0));
    try testing.expectEqual(@as(u64, 4), try st.size(r));

    // The reader follows what the writer appends through its own handle.
    try st.writeAll(w, "more", 4);
    try testing.expectEqualStrings("datamore", buf[0..try st.pread(r, &buf, 0)]);

    // The slot a read-only handle leaves behind carries no read-only flag.
    st.close(r);
    r_open = false;
    const again = try st.open("g", .open_or_create);
    defer st.close(again);
    try testing.expectEqual(r, again);
    try st.writeAll(again, "ok", 0);
}

test "real filesystem: torn tail on disk is recovered" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_store = FsStorage.init(testing.io, tmp.dir);
    {
        var db = try Db.open(testing.allocator, fs_store.storage(), "real.kv", .{});
        defer db.close();
        try db.put("committed", "data");
    }
    { // Append garbage directly (a torn tail as left by a crash).
        const f = try tmp.dir.openFile(testing.io, "real.kv", .{ .mode = .read_write });
        defer f.close(testing.io);
        const end = try f.length(testing.io);
        try f.writePositionalAll(testing.io, &[_]u8{ 0xba, 0xad, 0xf0, 0x0d }, end);
    }
    var fs_store2 = FsStorage.init(testing.io, tmp.dir);
    var db = try Db.open(testing.allocator, fs_store2.storage(), "real.kv", .{});
    defer db.close();
    try expectGet(&db, "committed", "data");
    try testing.expectEqual(@as(usize, 1), db.count());
}

test "getBuf: allocation-free reads, exact sizing, and no silent truncation" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();

    try db.put("alpha", "one");
    try db.put("beta", "a longer value than the first");

    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("one", (try db.getBuf(&buf, "alpha")).?);
    try testing.expectEqualStrings("a longer value than the first", (try db.getBuf(&buf, "beta")).?);
    try testing.expectEqual(@as(?[]u8, null), try db.getBuf(&buf, "absent"));

    // `valueLen` sizes the buffer; exactly that many bytes must suffice, and
    // one fewer must fail rather than hand back a truncated value.
    const n = db.valueLen("beta").?;
    try testing.expectEqual(@as(u32, "a longer value than the first".len), n);
    try testing.expectEqualStrings("a longer value than the first", (try db.getBuf(buf[0..n], "beta")).?);
    try testing.expectError(error.BufferTooSmall, db.getBuf(buf[0 .. n - 1], "beta"));
    try testing.expectEqual(@as(?u32, null), db.valueLen("absent"));

    // Same answer as the allocating path, including under read_verify (the
    // default), so the two cannot drift.
    const owned = (try db.get(testing.allocator, "beta")).?;
    defer testing.allocator.free(owned);
    try testing.expectEqualStrings(owned, (try db.getBuf(&buf, "beta")).?);

    // A corrupt record must fail the same way through both entry points, not
    // just through `get` — the CRC check is shared, and this proves it.
    try testing.expect(db.options.read_verify);
}

// ── cross-process locking ────────────────────────────────────────────────────

test "lock: a second Db on the same store is refused, and released on close" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("k", "v");
        // A second opener — in a real deployment, another process — is turned
        // away instead of quietly becoming a second writer over one log.
        try testing.expectError(
            error.Locked,
            Db.open(testing.allocator, sim.storage(), "db", .{}),
        );
        // The refusal costs the holder nothing.
        try expectGet(&db, "k", "v");
    }
    // Once the holder closes, the store is takeable again.
    var db2 = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db2.close();
    try expectGet(&db2, "k", "v");
}

test "lock: the sidecar survives compaction (the rename must not orphan the lock)" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try db.put("a", "1");
    try db.put("a", "2"); // dead weight for compaction to drop
    // Compaction replaces the DATA file via rename. A lock taken on the data
    // file itself would now be stranded on the unlinked inode and the store
    // would be silently takeable; the sidecar's inode is untouched.
    try db.compact();
    try testing.expectError(
        error.Locked,
        Db.open(testing.allocator, sim.storage(), "db", .{}),
    );
    try expectGet(&db, "a", "2");
}

test "lock: a crashed holder leaves no stale lock" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    try db.put("k", "v");
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, db.put("k2", "v2"));
    sim.reboot();

    // `db` is deliberately still "open" here: a killed process runs no
    // cleanup, and recovery must not depend on it having run any.
    var db2 = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db2.close();
    try expectGet(&db2, "k", "v");
    db.close();
}

test "lock: a foreign holder blocks open BEFORE the store is touched" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var good_len: usize = 0;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("committed", "safe");
        good_len = sim.fileContent("db").?.len;
    }
    // A torn tail that `open` would normally truncate away — a *write*, and
    // the exact write two concurrent openers must never race on.
    try sim.appendDurable("db", &[_]u8{ 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02 });
    const dirty_len = sim.fileContent("db").?.len;

    try sim.holdForeignLock("db.lock");
    try testing.expectError(
        error.Locked,
        Db.open(testing.allocator, sim.storage(), "db", .{}),
    );
    // Nothing was replayed and nothing was truncated: the lock is taken
    // first, so a refused open is a total no-op on the data file.
    try testing.expectEqual(dirty_len, sim.fileContent("db").?.len);

    // The other process exits; now recovery may proceed.
    sim.releaseForeignLock("db.lock");
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try expectGet(&db, "committed", "safe");
    try testing.expectEqual(good_len, sim.fileContent("db").?.len);
}

test "lock: .none opts out; a backend without locks is refused, never downgraded" {
    { // opt-out: two live Dbs on one store, by the caller's explicit choice
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var a = try Db.open(testing.allocator, sim.storage(), "db", .{ .lock = .none });
        defer a.close();
        var b = try Db.open(testing.allocator, sim.storage(), "db", .{ .lock = .none });
        defer b.close();
        try testing.expect(sim.fileContent("db.lock") == null); // no sidecar at all
    }
    { // a filesystem with no advisory locks: loud failure, not silent risk
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.lock_unsupported = true;
        try testing.expectError(
            error.LockUnsupported,
            Db.open(testing.allocator, sim.storage(), "db", .{}),
        );
        // ...and the caller can still proceed, having been told.
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .lock = .none });
        defer db.close();
        try db.put("k", "v");
    }
}

test "lock: real filesystem, two open descriptions on one store contend" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_a = FsStorage.init(testing.io, tmp.dir);
    var fs_b = FsStorage.init(testing.io, tmp.dir);
    {
        var db = Db.open(testing.allocator, fs_a.storage(), "real.kv", .{}) catch |e| switch (e) {
            // A filesystem that cannot flock (some CI overlays) — say so
            // rather than silently passing a locking test that locked nothing.
            error.LockUnsupported => return error.SkipZigTest,
            else => return e,
        };
        defer db.close();
        try db.put("k", "v");
        try testing.expectError(
            error.Locked,
            Db.open(testing.allocator, fs_b.storage(), "real.kv", .{}),
        );
    }
    var db2 = try Db.open(testing.allocator, fs_b.storage(), "real.kv", .{});
    defer db2.close();
    try expectGet(&db2, "k", "v");
}

// ── cross-process locking: REAL second processes ─────────────────────────────
//
// Everything above runs in one process. Even though `flock` is scoped to the
// open file description (so a second `Db.open` here really does contend), only
// a genuine second process proves the guarantee callers actually buy. These
// two tests fork.
//
// Neither test can wedge the runner: every child arms `alarm(2)` as a
// self-destruct before it does anything, the parent reaps with a WNOHANG poll
// under a deadline and `SIGKILL`s a child that overstays, and the parent's one
// blocking read is on a pipe whose only write end lives in that child — so a
// dead or killed child yields EOF rather than a hang.

/// Seconds after which a child self-terminates with `SIGALRM` no matter what
/// it is doing. The upper bound on how long any of this can take.
const child_watchdog_s: isize = 10;

/// Arm the watchdog above.
///
/// ⚠ NOT `alarm(2)`. That syscall exists only in the x86 tables; the "generic"
/// syscall ABI every other architecture uses (arm64 included) has no
/// `SYS_alarm` at all, so `linux.syscall1(.alarm, …)` is not a portability
/// wart — it fails to COMPILE on arm64 with "enum 'Arm64' has no member named
/// 'alarm'". Caught by the arm64 lane on 2026-08-15, the first run of this
/// module on anything but x86_64. `setitimer(ITIMER_REAL, …)` is the portable
/// spelling and is what glibc's `alarm()` itself calls there.
///
/// ⚠ The syscall is issued directly rather than through `linux.setitimer`,
/// which declares `*const itimerspec` — NANOseconds. The kernel reads
/// `struct itimerval` — MICROseconds. Both are two pairs of longs, so they
/// agree byte for byte only while the sub-second field is zero; through that
/// declaration any future sub-second value would silently mean 1000× less.
fn armWatchdog(seconds: isize) void {
    const itimerval = extern struct { interval: linux.timeval, value: linux.timeval };
    var it: itimerval = .{
        .interval = .{ .sec = 0, .usec = 0 },
        .value = .{ .sec = seconds, .usec = 0 },
    };
    _ = linux.syscall3(.setitimer, @intCast(@backingInt(linux.ITIMER.REAL)), @intFromPtr(&it), 0);
}

/// Child exit codes (0 = the expected outcome).
const child_no_lock: i32 = 71; // opened a store it should have been refused
const child_wrong_error: i32 = 72; // refused, but not with error.Locked
const child_open_failed: i32 = 73; // could not open a store it should have got

/// Reap `pid`, polling for at most `deadline_ms`, then `SIGKILL` and block.
/// Bounded by construction: this returns even for a child that ignores
/// everything.
fn reapBounded(pid: i32, deadline_ms: usize) !u32 {
    var status: i32 = 0;
    var waited: usize = 0;
    while (waited < deadline_ms) : (waited += 5) {
        const rc = linux.waitpid(pid, &status, linux.W.NOHANG);
        if (@as(isize, @bitCast(rc)) < 0) {
            if (linux.errno(rc) == .INTR) continue;
            return error.WaitFailed;
        }
        if (rc != 0) return @bitCast(status);
        var ts = linux.timespec{ .sec = 0, .nsec = 5 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
    _ = linux.kill(pid, .KILL);
    while (true) {
        const rc = linux.waitpid(pid, &status, 0);
        if (@as(isize, @bitCast(rc)) < 0 and linux.errno(rc) == .INTR) continue;
        break;
    }
    return @bitCast(status);
}

test "lock: a REAL second process is refused by the holder's flock" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_store = FsStorage.init(testing.io, tmp.dir);
    var db = Db.open(testing.allocator, fs_store.storage(), "shared.kv", .{}) catch |e| switch (e) {
        error.LockUnsupported => return error.SkipZigTest,
        else => return e,
    };
    defer db.close();
    try db.put("owner", "parent");

    const forked = linux.fork();
    if (linux.errno(forked) != .SUCCESS) return error.ForkFailed;
    const pid: i32 = @intCast(@as(isize, @bitCast(forked)));
    if (pid == 0) {
        // CHILD: a separate process with its own fd table. It never returns
        // into the test runner — `exit_group` only — so the parent's
        // allocator, io and test state are never touched.
        armWatchdog(child_watchdog_s);
        var child_fs = FsStorage.init(testing.io, tmp.dir);
        if (Db.open(std.heap.page_allocator, child_fs.storage(), "shared.kv", .{})) |_| {
            linux.exit_group(child_no_lock);
        } else |e| switch (e) {
            error.Locked => linux.exit_group(0),
            else => linux.exit_group(child_wrong_error),
        }
    }

    const status = try reapBounded(pid, 5000);
    try testing.expect(linux.W.IFEXITED(status));
    try testing.expectEqual(@as(u8, 0), linux.W.EXITSTATUS(status));
    // The rejected process left the holder's store exactly as it was.
    try expectGet(&db, "owner", "parent");
}

test "lock: the lock dies with the holding process (SIGKILL, zero cleanup)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_store = FsStorage.init(testing.io, tmp.dir);

    // The child announces "I hold the lock" on this pipe. The parent closes
    // its own write end, so if the child dies early the read returns EOF
    // instead of blocking forever.
    var fds: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&fds, .{})) != .SUCCESS) return error.PipeFailed;

    const forked = linux.fork();
    if (linux.errno(forked) != .SUCCESS) return error.ForkFailed;
    const pid: i32 = @intCast(@as(isize, @bitCast(forked)));
    if (pid == 0) {
        _ = linux.close(fds[0]);
        armWatchdog(child_watchdog_s);
        var child_fs = FsStorage.init(testing.io, tmp.dir);
        var cdb = Db.open(std.heap.page_allocator, child_fs.storage(), "shared.kv", .{}) catch
            linux.exit_group(child_open_failed);
        cdb.put("owner", "child") catch linux.exit_group(child_open_failed);
        _ = linux.write(fds[1], "L", 1);
        // Hold the store open until killed. No unlock, no close, no defer
        // will ever run — the point is that none of that is needed.
        while (true) {
            var ts = linux.timespec{ .sec = 1, .nsec = 0 };
            _ = linux.nanosleep(&ts, null);
        }
    }
    _ = linux.close(fds[1]);
    var byte: [1]u8 = undefined;
    const n = linux.read(fds[0], &byte, 1);
    _ = linux.close(fds[0]);
    if (n != 1) {
        _ = try reapBounded(pid, 5000);
        // The child could not open/lock at all (e.g. no flock on this fs).
        return error.SkipZigTest;
    }

    // While that process lives, this one cannot have the store.
    try testing.expectError(
        error.Locked,
        Db.open(testing.allocator, fs_store.storage(), "shared.kv", .{}),
    );

    // SIGKILL: no destructor, no unlock call, no `Db.close` — the kernel
    // closes the descriptors and the advisory lock goes with them. This is
    // the reason `flock` was chosen over a PID/lock-file protocol that would
    // now need stale-lock heuristics.
    _ = linux.kill(pid, .KILL);
    const status = try reapBounded(pid, 5000);
    try testing.expect(linux.W.IFSIGNALED(status));

    var db = try Db.open(testing.allocator, fs_store.storage(), "shared.kv", .{});
    defer db.close();
    // ...and the dead process's durable write is there, which also proves it
    // really was operating on THIS store and not a private copy.
    try expectGet(&db, "owner", "child");
}

test "FsStorage: allocate reserves zeros past the data; syncData makes writes into them durable" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs = FsStorage.init(std.testing.io, tmp.dir);
    const st = fs.storage();
    const h = try st.open("f", .create_truncate);
    defer st.close(h);
    try st.writeAll(h, "hello", 0);
    if (!try st.allocate(h, 4096)) return error.SkipZigTest; // a filesystem without fallocate
    try std.testing.expectEqual(@as(u64, 4096), try st.size(h));
    var buf: [16]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 16), try st.pread(h, &buf, 0));
    try std.testing.expectEqualSlices(u8, "hello" ++ strRepeat("\x00", 11), &buf);

    try st.writeAll(h, "world", 5);
    try st.syncData(h);
    try std.testing.expectEqual(@as(u64, 4096), try st.size(h)); // still the reservation
    try std.testing.expectEqual(@as(usize, 16), try st.pread(h, &buf, 0));
    try std.testing.expectEqualSlices(u8, "helloworld" ++ strRepeat("\x00", 6), &buf);
    try std.testing.expect(try st.allocate(h, 100)); // never shrinks
    try std.testing.expectEqual(@as(u64, 4096), try st.size(h));

    const ro = try st.open("f", .read_only);
    defer st.close(ro);
    try std.testing.expectError(error.AccessDenied, st.allocate(ro, 8192));
}

fn expectNames(listing: ?Storage.Listing, want: []const []const u8) !void {
    const l = listing orelse return error.TestExpectedListing;
    defer l.deinit(testing.allocator);
    try testing.expectEqual(want.len, l.names.len);
    for (want, l.names) |w, n| try testing.expectEqualStrings(w, n);
}

test "FsStorage.list: the files under a prefix, sorted; directories and dangling links left out" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_store = FsStorage.init(testing.io, tmp.dir);
    const st = fs_store.storage();
    const gpa = testing.allocator;

    try expectNames(try st.list(gpa, ""), &.{});
    for ([_][]const u8{ "seg-2.log", "MANIFEST", "seg-10.log", "seg-1.log" }) |name| st.close(try st.open(name, .create_new));
    try tmp.dir.createDir(testing.io, "seg-dir", .default_dir);
    try tmp.dir.symLink(testing.io, "seg-1.log", "seg-link", .{});
    try tmp.dir.symLink(testing.io, "gone", "seg-dangling", .{});

    // Bytewise order, not numeric: the caller parses its own ids.
    try expectNames(try st.list(gpa, "seg-"), &.{ "seg-1.log", "seg-10.log", "seg-2.log", "seg-link" });
    try expectNames(try st.list(gpa, ""), &.{ "MANIFEST", "seg-1.log", "seg-10.log", "seg-2.log", "seg-link" });
    try expectNames(try st.list(gpa, "MANIFEST.tmp"), &.{});

    try st.delete("seg-2.log");
    try expectNames(try st.list(gpa, "seg-2"), &.{});
}

test "SimStorage.list: the running view; a crash takes back a name syncDir never made durable" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const st = sim.storage();
    const gpa = testing.allocator;

    st.close(try st.open("seg-1", .create_new));
    try st.syncDir();
    st.close(try st.open("seg-2", .create_new));
    st.close(try st.open("other", .create_new));
    const ops = sim.ops_seen;
    try expectNames(try st.list(gpa, "seg-"), &.{ "seg-1", "seg-2" }); // seg-2 not durable yet
    try testing.expectEqual(ops, sim.ops_seen); // a pure read, not an injection point

    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.delete("other"));
    try testing.expectError(error.Crashed, st.list(gpa, ""));
    sim.reboot();
    try expectNames(try st.list(gpa, ""), &.{"seg-1"});
}

test "Storage.list: a backend without it answers null, not an empty listing" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var vt = sim.storage().vtable.*;
    vt.list = null;
    const st: Storage = .{ .ctx = &sim, .vtable = &vt };
    st.close(try st.open("f", .create_new));
    try testing.expect(try st.list(testing.allocator, "") == null);
}

test "Storage: a backend without allocate answers false; syncData falls back to sync" {
    var sim = SimStorage.init(std.testing.allocator);
    defer sim.deinit();
    var vt = sim.storage().vtable.*;
    vt.allocate = null;
    vt.syncData = null;
    const st: Storage = .{ .ctx = &sim, .vtable = &vt };
    const h = try st.open("f", .open_or_create);
    try std.testing.expect(!try st.allocate(h, 100));
    try std.testing.expectEqual(@as(u64, 0), try st.size(h)); // and did nothing
    try st.writeAll(h, "x", 0);
    const before = sim.ops_seen;
    try st.syncData(h);
    try std.testing.expectEqual(before + 1, sim.ops_seen); // the full sync ran
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// ── audit tests (2026-10-25): each one kills a mutant of the 2026-10-14 rewrite ──
// Found by a mutant-schemata run over this file (see the module's audit card);
// every test names the decision it pins.

const v10 = "0123456789";

/// Recompute the CRC of the record at `off` (`rec_len` bytes) after a test
/// edited its bytes: the record is then CRC-valid but disagrees with the keydir.
fn fixCrc(sim: *SimStorage, name: []const u8, off: u64, rec_len: u64) void {
    const f = sim.fileContent(name).?;
    const o: usize = @intCast(off);
    const n: usize = @intCast(rec_len);
    std.mem.writeInt(u32, f[o..][0..4], std.hash.Crc32.hash(f[o + 4 ..][0 .. n - 4]), .little);
}

/// `n` records `k0..` of exactly 25 bytes each (`recordLen(2, 10)`).
fn putN(db: *Db, n: usize) !void {
    for (0..n) |i| {
        var k: [2]u8 = undefined;
        try db.put(try std.mem.print(&k, "k{d}", .{i}), v10);
    }
}

/// A `max_file_size` that holds exactly two `putN` records.
const two_records = header_len + 2 * 25;

/// A manifest as `writeManifestTemp` lays it out, with `extra` unaccounted
/// bytes before the CRC; the CRC is valid.
fn craftManifest(gpa: Allocator, next_id: u32, ids: []const u32, obs: []const u32, extra: usize) ![]u8 {
    const len = header_len + 12 + (ids.len + obs.len) * 4 + extra + 4;
    const buf = try gpa.alloc(u8, len);
    @memset(buf, 0);
    Db.writeHeader(buf[0..header_len], version_manifest);
    std.mem.writeInt(u32, buf[8..12], next_id, .little);
    std.mem.writeInt(u32, buf[12..16], @intCast(ids.len), .little);
    std.mem.writeInt(u32, buf[16..20], @intCast(obs.len), .little);
    var off: usize = 20;
    for (ids) |id| {
        std.mem.writeInt(u32, buf[off..][0..4], id, .little);
        off += 4;
    }
    for (obs) |id| {
        std.mem.writeInt(u32, buf[off..][0..4], id, .little);
        off += 4;
    }
    std.mem.writeInt(u32, buf[len - 4 ..][0..4], std.hash.Crc32.hash(buf[0 .. len - 4]), .little);
    return buf;
}

/// A closed multi-file store at "db": `putN(6)` over `two_records`, files 0, 1, 2.
fn sixRecordStore(sim: *SimStorage) !void {
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = two_records });
    defer db.close();
    try putN(&db, 6);
    try testing.expectEqual(@as(usize, 3), db.files.items.len);
}

test "read_verify: a CRC-valid record that disagrees with the keydir is Corrupt, field by field" {
    const Case = enum { key, op, key_len, val_len, expiry };
    for ([_]Case{ .key, .op, .key_len, .val_len, .expiry }) |c| {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var mc: ManualClock = .{ .now_ms = 1_000 };
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
        defer db.close();
        if (c == .op or c == .expiry) try db.putExpiring("ab", "cde", 5_000) else try db.put("ab", "cde");
        const e = db.keydir.get("ab").?;
        const f = sim.fileContent("db").?;
        const o: usize = @intCast(e.off);
        switch (c) {
            .key => f[@intCast(e.keyOff())] = 'x',
            .op => f[o + 4] = op_put,
            .key_len => f[o + 5] += 1,
            .val_len => f[o + 9] += 1,
            .expiry => f[o + rec_fixed] ^= 1,
        }
        // Rot would fail the CRC anyway; this record passes it, so only the
        // comparison with what the keydir recorded can refuse it.
        fixCrc(&sim, "db", e.off, e.recLen());
        try testing.expectError(error.Corrupt, db.get(testing.allocator, "ab"));
    }
}

test "read_verify = false: get serves the stored bytes without re-checking the CRC" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .read_verify = false });
    defer db.close();
    try db.put("k", "value");
    const e = db.keydir.get("k").?;
    sim.flipByte("db", @intCast(e.keyOff() + e.key_len)); // first value byte
    const got = (try db.get(testing.allocator, "k")).?;
    defer testing.allocator.free(got);
    try testing.expectEqual(@as(usize, 5), got.len);
    try testing.expect(!std.mem.eql(u8, got, "value"));
}

test "accounting: a tombstone and the record it hides are both dead, live and after replay" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try db.put("a", "1");
    try db.put("b", "2");
    try db.delete("a");
    const dead: u64 = recordLen(1, 1) + recordLen(1, 0);
    for (0..2) |round| {
        try testing.expectEqual(dead, db.deadBytes());
        const st = try db.fileStats(testing.allocator);
        defer testing.allocator.free(st);
        try testing.expectEqual(@as(usize, 1), st.len);
        try testing.expectEqual(@as(u64, 1), st[0].live_keys);
        try testing.expectEqual(@as(u64, 2), st[0].dead_keys); // the hidden put + the tombstone
        try testing.expectEqual(dead, st[0].dead_bytes);
        if (round == 0) {
            db.close();
            db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        }
    }
}

test "guards: a poisoned or read-only store refuses putExpiring before it upgrades or rewrites anything" {
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("k", "v");
        db.poisoned = true;
        try testing.expectError(error.Poisoned, db.putExpiring("e", "v", 5_000));
        try testing.expectEqual(version_plain, fileVersion(&sim, "db")); // not upgraded by a compaction
    }
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        {
            var w = try Db.open(testing.allocator, sim.storage(), "db", .{});
            defer w.close();
            try w.put("k", "v");
        }
        var r = try Db.open(testing.allocator, sim.storage(), "db", .{ .read_only = true });
        defer r.close();
        try testing.expectError(error.AccessDenied, r.putExpiring("e", "v", 5_000));
        try testing.expectError(error.AccessDenied, r.putTtl("e", "v", 100));
        try testing.expectEqual(version_plain, fileVersion(&sim, "db"));
        try testing.expect(sim.fileContent("db.compact") == null);
    }
}

test "guards: merge on a reader and on a poisoned store changes nothing; refresh on a writer is a no-op" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try sixRecordStore(&sim);
    {
        var r = try Db.open(testing.allocator, sim.storage(), "db", .{ .read_only = true, .max_file_size = two_records });
        defer r.close();
        try testing.expectError(error.AccessDenied, r.merge(&.{0}));
        try testing.expectEqual(@as(usize, 3), r.files.items.len);
        try testing.expect(sim.fileContent("db.0.data") != null);
    }
    var w = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = two_records });
    defer w.close();
    try w.refresh(); // a writer is always current: no reopen (which its own lock would refuse)
    w.poisoned = true;
    // The copy phase runs, the swap sees the poison and discards the outputs.
    try testing.expectError(error.Poisoned, w.merge(&.{0}));
    w.poisoned = false;
    try testing.expectEqual(@as(usize, 3), w.files.items.len);
    try testing.expect(sim.fileContent("db.0.data") != null);
    try expectGet(&w, "k0", v10);
}

test "a failed fsync poisons the store like a failed write" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try db.put("a", "1");
    sim.ops_until_crash = 1; // the append goes through, its fsync dies
    try testing.expectError(error.Crashed, db.put("b", "2"));
    sim.reboot();
    try testing.expectError(error.Poisoned, db.put("c", "3"));
}

test "rotation: a record that exactly fills max_file_size stays; the first record never rotates an empty file" {
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = two_records });
        defer db.close();
        try putN(&db, 4);
        try testing.expectEqual(@as(usize, 2), db.files.items.len);
        for (db.files.items) |df| try testing.expectEqual(@as(u64, two_records), df.size);
    }
    {
        // Every record is larger than the limit: one per file, none empty.
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 10 });
        defer db.close();
        try db.put("k0", v10);
        try testing.expect(!db.multi);
        try testing.expectEqual(@as(usize, 1), db.files.items.len);
        try db.put("k1", v10);
        try testing.expect(db.multi);
        try testing.expectEqual(@as(usize, 2), db.files.items.len);
    }
}

test "merge and compact split their outputs at max_file_size exactly: a full file is not split early" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = two_records });
    defer db.close();
    try putN(&db, 6);
    try db.merge(&.{ db.files.items[0].id, db.files.items[1].id });
    try testing.expectEqual(@as(usize, 3), db.files.items.len); // two full outputs + the active file
    for (db.files.items) |df| try testing.expectEqual(@as(u64, two_records), df.size);
    try db.compact();
    try testing.expectEqual(@as(usize, 3), db.files.items.len);
    for (db.files.items) |df| try testing.expectEqual(@as(u64, two_records), df.size);
    for (0..6) |i| {
        var k: [2]u8 = undefined;
        try expectGet(&db, try std.mem.print(&k, "k{d}", .{i}), v10);
    }
}

test "compact: records larger than max_file_size get one file each, never an empty one" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 10 });
    defer db.close();
    try putN(&db, 3);
    try testing.expectEqual(@as(usize, 3), db.files.items.len);
    try db.compact();
    try testing.expectEqual(@as(usize, 3), db.files.items.len);
    for (db.files.items) |df| try testing.expectEqual(@as(u64, header_len + 25), df.size);
}

test "mergePlan: every threshold is inclusive, the active file never counts" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = two_records });
    defer db.close();
    try putN(&db, 6);
    const s0 = db.files.items[0];
    const s1 = db.files.items[1];
    const act = db.files.items[2];
    const never = std.math.maxInt(u64);
    // Fragmentation: S0 40%, S1 60%, the active file 100%.
    s0.live_keys = 60;
    s0.dead_keys = 40;
    s1.live_keys = 40;
    s1.dead_keys = 60;
    act.live_keys = 0;
    act.dead_keys = 10;
    const t: Db.MergeThresholds = .{ .trigger_fragmentation = 60, .trigger_dead_bytes = never, .threshold_fragmentation = 40, .threshold_dead_bytes = never, .small_file = 0 };
    {
        const plan = (try db.mergePlan(testing.allocator, t)).?;
        defer testing.allocator.free(plan);
        try testing.expectEqualSlices(u32, &.{ s0.id, s1.id }, plan); // 60 >= 60 fires, 40 >= 40 joins, never the active file
    }
    {
        var t2 = t;
        t2.trigger_fragmentation = 61;
        try testing.expect((try db.mergePlan(testing.allocator, t2)) == null);
        t2 = t;
        t2.threshold_fragmentation = 41;
        const plan = (try db.mergePlan(testing.allocator, t2)).?;
        defer testing.allocator.free(plan);
        try testing.expectEqualSlices(u32, &.{s1.id}, plan);
    }
    // Only the active file is fragmented: nothing is due.
    s1.dead_keys = 0;
    s1.live_keys = 100;
    s0.dead_keys = 0;
    s0.live_keys = 100;
    try testing.expect((try db.mergePlan(testing.allocator, t)) == null);
    // Dead bytes: trigger inclusive.
    s1.dead_bytes = 1000;
    var td = t;
    td.trigger_dead_bytes = 1000;
    td.small_file = s0.size;
    {
        const plan = (try db.mergePlan(testing.allocator, td)).?;
        defer testing.allocator.free(plan);
        // `size < small_file` is strict: a file of exactly small_file bytes is not small.
        try testing.expectEqual(@as(usize, 0), plan.len);
    }
    td.small_file = s0.size + 1;
    {
        const plan = (try db.mergePlan(testing.allocator, td)).?;
        defer testing.allocator.free(plan);
        try testing.expectEqual(@as(usize, 2), plan.len);
    }
    td.trigger_dead_bytes = 1001;
    try testing.expect((try db.mergePlan(testing.allocator, td)) == null);
}

test "merge refuses to copy rot from a sealed file, or a record that claims more than the file holds" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = two_records });
    defer db.close();
    try putN(&db, 6);
    sim.flipByte("db.0.data", header_len + rec_fixed + 2 + 3); // inside k0's value
    try testing.expectError(error.Corrupt, db.merge(&.{0}));
    sim.flipByte("db.0.data", header_len + rec_fixed + 2 + 3); // heal
    std.mem.writeInt(u32, sim.fileContent("db.0.data").?[header_len + 9 ..][0..4], 0xFFFF_FFF0, .little);
    try testing.expectError(error.Corrupt, db.merge(&.{0}));
    try testing.expect(!db.poisoned); // nothing was swapped: still a usable store
    try testing.expectEqual(@as(usize, 3), db.files.items.len);
    try db.put("z", "1");
}

test "merge copies the record the keydir points at, not an overwritten one in the same file" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = two_records });
    defer db.close();
    try db.put("k0", v10);
    try db.put("k0", "9876543210");
    try db.put("k1", v10); // rotates: file 0 holds two records of k0
    try db.merge(&.{0});
    const st = try db.fileStats(testing.allocator);
    defer testing.allocator.free(st);
    try testing.expectEqual(@as(usize, 2), st.len);
    try testing.expectEqual(@as(u64, header_len + 25), st[0].size); // one record, not two
    try testing.expectEqual(@as(u64, 0), st[0].dead_keys);
    try expectGet(&db, "k0", "9876543210");
}

test "merge and compact drop a key exactly at its expiry instant and keep the expiring counter" {
    for ([_]bool{ true, false }) |by_merge| {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var mc: ManualClock = .{ .now_ms = 1_000 };
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 66, .clock = mc.clock() });
        defer db.close();
        try db.putExpiring("k0", v10, 2_000); // 33 bytes
        try db.put("k1", v10); // 25: the file is exactly full
        try db.put("k2", v10); // rotates
        try testing.expectEqual(@as(usize, 2), db.files.items.len);
        mc.now_ms = 2_000;
        if (by_merge) try db.merge(&.{db.files.items[0].id}) else try db.compact();
        try testing.expect(db.keydir.get("k0") == null);
        try testing.expectEqual(@as(usize, 0), db.expiring);
        try expectExpiringConsistent(&db);
        try expectGet(&db, "k1", v10);
    }
}

test "merge keeps a deletion marker's accounting: dead in its file and in the store's total" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = two_records });
    defer db.close();
    try db.put("k0", v10);
    try db.put("k1", v10); // file 0 full
    try db.delete("k0"); // file 1: the tombstone (15) …
    try db.put("k2", v10); // … and k2 (25)
    try db.put("k3", v10); // rotates: file 2 active
    try testing.expectEqual(@as(u64, 25 + 15), db.deadBytes());
    try db.merge(&.{1}); // file 0 stays outside: the marker must survive
    const st = try db.fileStats(testing.allocator);
    defer testing.allocator.free(st);
    try testing.expectEqual(@as(usize, 3), st.len);
    try testing.expectEqual(@as(u64, 1), st[1].dead_keys);
    try testing.expectEqual(@as(u64, recordLen(2, 0)), st[1].dead_bytes);
    try testing.expectEqual(@as(u64, 25 + 15), db.deadBytes());
}

test "compact is a durability barrier, and refuses to copy rot" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .sync = .none });
    defer db.close();
    try db.put("a", "1");
    try testing.expect(db.unsynced);
    try db.compact();
    try testing.expect(!db.unsynced); // the new file was fsynced before the rename
    try db.put("b", "2");
    const e = db.keydir.get("b").?;
    sim.flipByte("db", @intCast(e.keyOff() + e.key_len));
    try testing.expectError(error.Corrupt, db.compact());
    try testing.expect(!db.poisoned);
    try expectGet(&db, "a", "1");
}

test "fileStats counts a key that has expired but is still in memory as dead" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1_000 };
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
    defer db.close();
    try db.putExpiring("e", "1", 2_000);
    try db.put("p", "2");
    mc.now_ms = 2_000;
    const st = try db.fileStats(testing.allocator);
    defer testing.allocator.free(st);
    try testing.expectEqual(@as(u64, 1), st[0].live_keys);
    try testing.expectEqual(@as(u64, 1), st[0].dead_keys);
    try testing.expectEqual(@as(u64, recordLenExp(true, 1, 1)), st[0].dead_bytes);
}

test "open: a record expiring exactly at the clock is dropped, one instant later it is kept" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1_000 };
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
        defer db.close();
        try db.putExpiring("k", "v", 2_000);
        try db.put("p", "1");
    }
    mc.now_ms = 1_999;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
        defer db.close();
        try testing.expectEqual(@as(usize, 1), db.expiring);
        try testing.expect(db.keydir.get("k") != null);
    }
    mc.now_ms = 2_000;
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
    defer db.close();
    try testing.expectEqual(@as(usize, 0), db.expiring);
    try testing.expect(db.keydir.get("k") == null);
    try testing.expectEqual(@as(usize, 1), db.keydir.count());
}

test "sync policy: a rotation's seal fsync restarts the interval" {
    const Fake = struct {
        var now: i64 = 0;
        fn read(_: ?*anyopaque) i64 {
            return now;
        }
    };
    Fake.now = 0;
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .sync = .{ .interval_ms = 1000 }, .sync_clock = .{ .nowFn = Fake.read }, .max_file_size = two_records };
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    try db.put("k0", v10);
    Fake.now = 1500;
    try db.put("k1", v10); // 1500 ms since open: syncs k0, k1
    Fake.now = 3000;
    try db.put("k2", v10); // rotates: the seal fsync is the last sync, 0 ms ago: k2 is not synced
    db = try crashAndReopen(&sim, &db, options);
    defer db.close();
    try expectGet(&db, "k1", v10);
    try expectGet(&db, "k2", null);
}

test "read-only refresh adopts the writer's dead-byte and expiring counters" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1_000 };
    var w = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
    defer w.close();
    try w.put("a", "1");
    var r = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock(), .read_only = true });
    defer r.close();
    try w.putExpiring("e", "1", 9_000);
    try w.put("a", "2");
    try r.refresh();
    try testing.expectEqual(@as(usize, 1), r.expiring);
    try testing.expect(w.deadBytes() > 0);
    try testing.expectEqual(w.deadBytes(), r.deadBytes());
}

/// A `Storage` front that fails the first `fails_left` opens of `fail_name`
/// with `FileNotFound` (a writer's merge deleting the file under a reader).
const FlakyStorage = struct {
    inner: Storage,
    fail_name: []const u8,
    fails_left: usize,
    attempts: usize = 0,

    fn storage(g: *FlakyStorage) Storage {
        return .{ .ctx = g, .vtable = &vtable };
    }

    fn innerOf(ctx: *anyopaque) Storage {
        return @as(*FlakyStorage, @ptrCast(@alignCast(ctx))).inner;
    }

    const vtable = Storage.VTable{
        .open = struct {
            fn f(c: *anyopaque, p: []const u8, m: Storage.OpenMode) Storage.Error!Storage.Handle {
                const g: *FlakyStorage = @ptrCast(@alignCast(c));
                if (std.mem.eql(u8, p, g.fail_name)) {
                    g.attempts += 1;
                    if (g.fails_left > 0) {
                        g.fails_left -= 1;
                        return error.FileNotFound;
                    }
                }
                return g.inner.open(p, m);
            }
        }.f,
        .size = struct {
            fn f(c: *anyopaque, h: Storage.Handle) Storage.Error!u64 {
                return innerOf(c).size(h);
            }
        }.f,
        .pread = struct {
            fn f(c: *anyopaque, h: Storage.Handle, b: []u8, o: u64) Storage.Error!usize {
                return innerOf(c).pread(h, b, o);
            }
        }.f,
        .writeAll = struct {
            fn f(c: *anyopaque, h: Storage.Handle, b: []const u8, o: u64) Storage.Error!void {
                return innerOf(c).writeAll(h, b, o);
            }
        }.f,
        .sync = struct {
            fn f(c: *anyopaque, h: Storage.Handle) Storage.Error!void {
                return innerOf(c).sync(h);
            }
        }.f,
        .truncate = struct {
            fn f(c: *anyopaque, h: Storage.Handle, l: u64) Storage.Error!void {
                return innerOf(c).truncate(h, l);
            }
        }.f,
        .close = struct {
            fn f(c: *anyopaque, h: Storage.Handle) void {
                innerOf(c).close(h);
            }
        }.f,
        .rename = struct {
            fn f(c: *anyopaque, a: []const u8, b: []const u8) Storage.Error!void {
                return innerOf(c).rename(a, b);
            }
        }.f,
        .delete = struct {
            fn f(c: *anyopaque, p: []const u8) Storage.Error!void {
                return innerOf(c).delete(p);
            }
        }.f,
        .syncDir = struct {
            fn f(c: *anyopaque) Storage.Error!void {
                return innerOf(c).syncDir();
            }
        }.f,
        .tryLockExclusive = struct {
            fn f(c: *anyopaque, h: Storage.Handle) Storage.Error!bool {
                return innerOf(c).tryLockExclusive(h);
            }
        }.f,
    };
};

test "read-only open: a file that keeps vanishing is retried exactly 17 times (16 retries), then Busy" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try sixRecordStore(&sim);
    var fl: FlakyStorage = .{ .inner = sim.storage(), .fail_name = "db.2.data", .fails_left = 1000 };
    try testing.expectError(error.Busy, Db.open(testing.allocator, fl.storage(), "db", .{ .read_only = true }));
    try testing.expectEqual(@as(usize, 17), fl.attempts);
}

test "read-only open: a retry starts from a clean slate (counters of the failed attempt are not kept)" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1_000 };
    {
        var w = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 100, .clock = mc.clock() });
        defer w.close();
        try w.putExpiring("e", "1", 9_000);
        try w.put("a", "1");
        try w.put("a", "2"); // one dead record in file 0
        try w.put("b", v30); // rotates: file 1
        try testing.expectEqual(@as(usize, 2), w.files.items.len);
    }
    var ref = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock(), .read_only = true });
    defer ref.close();
    // The reader replays file 0 (expiring key, dead record), then loses file 1 once.
    var fl: FlakyStorage = .{ .inner = sim.storage(), .fail_name = "db.1.data", .fails_left = 1 };
    var r = try Db.open(testing.allocator, fl.storage(), "db", .{ .clock = mc.clock(), .read_only = true });
    defer r.close();
    try testing.expectEqual(@as(usize, 2), fl.attempts);
    try testing.expectEqual(@as(usize, 1), ref.expiring);
    try testing.expectEqual(ref.expiring, r.expiring);
    try testing.expectEqual(ref.deadBytes(), r.deadBytes());
    try testing.expect(r.deadBytes() > 0);
    try expectExpiringConsistent(&r);
}

test "manifest: a bad CRC, an empty file list and a length that does not add up are Corrupt" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try sixRecordStore(&sim);
    // next_file_id raised by one behind the CRC's back: every other check still holds.
    sim.fileContent("db").?[8] += 1;
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", .{}));
    sim.fileContent("db").?[8] -= 1;
    {
        const m = try craftManifest(testing.allocator, 3, &.{}, &.{}, 0);
        defer testing.allocator.free(m);
        try sim.installFile("db", m);
        try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", .{}));
    }
    {
        const m = try craftManifest(testing.allocator, 3, &.{0}, &.{}, 4); // 4 bytes no count accounts for
        defer testing.allocator.free(m);
        try sim.installFile("db", m);
        try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", .{}));
    }
    {
        const m = try craftManifest(testing.allocator, 3, &.{0}, &.{}, 0);
        defer testing.allocator.free(m);
        std.mem.writeInt(u32, m[12..16], 5, .little); // claims 5 files, holds 1
        std.mem.writeInt(u32, m[m.len - 4 ..][0..4], std.hash.Crc32.hash(m[0 .. m.len - 4]), .little);
        try sim.installFile("db", m);
        try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", .{}));
    }
}

test "manifest: a reader refuses a file id at or past next_file_id" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try sixRecordStore(&sim);
    const m = try craftManifest(testing.allocator, 1, &.{ 0, 1 }, &.{}, 0);
    defer testing.allocator.free(m);
    try sim.installFile("db", m);
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", .{ .read_only = true }));
}

test "manifest: a writer deletes the files it lists as obsolete and a stale manifest temp" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try sixRecordStore(&sim);
    const m = try craftManifest(testing.allocator, 8, &.{ 0, 1, 2 }, &.{7}, 0);
    defer testing.allocator.free(m);
    try sim.installFile("db", m);
    try sim.installFile("db.7.data", "ZKVL\x02\x00\x00\x00");
    try sim.installFile("db.manifest", "junk");
    {
        // A reader changes nothing.
        var r = try Db.open(testing.allocator, sim.storage(), "db", .{ .read_only = true });
        r.close();
        try testing.expect(sim.fileContent("db.7.data") != null);
        try testing.expect(sim.fileContent("db.manifest") != null);
    }
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = two_records });
    defer db.close();
    try testing.expect(sim.fileContent("db.7.data") == null);
    try testing.expect(sim.fileContent("db.manifest") == null);
    try expectGet(&db, "k5", v10);
}

/// Re-seal a hint file after a test edited it: its trailing CRC covers everything before it.
fn fixHintCrc(sim: *SimStorage, name: []const u8) void {
    const f = sim.fileContent(name).?;
    std.mem.writeInt(u32, f[f.len - 4 ..][0..4], std.hash.Crc32.hash(f[0 .. f.len - 4]), .little);
}

test "hints: a CRC-valid hint with a wrong offset or version is not trusted" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .max_file_size = 100 };
    var first_id: u32 = 0;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        for (0..6) |i| {
            var k: [4]u8 = undefined;
            try db.put(try std.mem.print(&k, "k{d}", .{i}), v30);
        }
        try db.compact();
        first_id = db.files.items[0].id;
    }
    var hb: [16]u8 = undefined;
    var db_b: [16]u8 = undefined;
    const hint_name = try std.mem.print(&hb, "db.{d}.hint", .{first_id});
    const data_name = try std.mem.print(&db_b, "db.{d}.data", .{first_id});
    const good = try testing.allocator.dupe(u8, sim.fileContent(hint_name).?);
    defer testing.allocator.free(good);

    // The first entry claims offset header_len + 1: replay instead, every key reads back.
    sim.fileContent(hint_name).?[header_len + 9] += 1;
    fixHintCrc(&sim, hint_name);
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        for (0..6) |i| {
            var k: [4]u8 = undefined;
            try expectGet(&db, try std.mem.print(&k, "k{d}", .{i}), v30);
        }
    }
    @memcpy(sim.fileContent(hint_name).?, good);

    // A hint of another version is ignored, so replay meets the rot in the sealed file.
    const val_at = std.mem.find(u8, sim.fileContent(data_name).?, v30).?;
    sim.flipByte(data_name, val_at + 3);
    sim.fileContent(hint_name).?[4] = 2;
    fixHintCrc(&sim, hint_name);
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", options));
}

test "hints: an expiring entry in the hint of a version-1 file is not trusted" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64 });
        defer db.close();
        try db.put("a", "first value, 30 bytes long...");
        try db.put("b", "second value, also around 30..");
        try testing.expect(db.multi); // db.0.data is the migrated version-1 file
    }
    var hint: [header_len + hint_entry_fixed + 1 + 12]u8 = undefined;
    hint[0..4].* = hint_magic.*;
    std.mem.writeInt(u32, hint[4..8], hint_version, .little);
    const e = hint[header_len..];
    e[0] = op_put_exp;
    std.mem.writeInt(u32, e[1..5], 1, .little);
    std.mem.writeInt(u32, e[5..9], 1, .little);
    std.mem.writeInt(u64, e[9..17], header_len, .little);
    std.mem.writeInt(i64, e[17..25], 9_999, .little);
    e[25] = 'k';
    std.mem.writeInt(u64, hint[header_len + 26 ..][0..8], recordLenExp(true, 1, 1) + header_len, .little);
    std.mem.writeInt(u32, hint[hint.len - 4 ..][0..4], std.hash.Crc32.hash(hint[0 .. hint.len - 4]), .little);
    try sim.installFile("db.0.hint", &hint);
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64 });
    defer db.close();
    try testing.expectEqual(@as(usize, 2), db.count());
    try expectGet(&db, "a", "first value, 30 bytes long...");
}

// ── no-panic sweep (2026-10-29): foreign, CRC-valid or hostile files ──

test "manifest: a next_file_id past the id space is Corrupt, the last one is used up with NoSpaceLeft" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try sixRecordStore(&sim);
    const opts: Options = .{ .max_file_size = two_records };
    {
        // legacy_id is the manifest's own path: the stray probe would delete it.
        const m = try craftManifest(testing.allocator, legacy_id, &.{ 0, 1, 2 }, &.{}, 0);
        defer testing.allocator.free(m);
        try sim.installFile("db", m);
        try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", opts));
        try testing.expectEqualSlices(u8, m, sim.fileContent("db").?);
    }
    {
        const m = try craftManifest(testing.allocator, max_next_file_id, &.{ 0, 1, 2 }, &.{}, 0);
        defer testing.allocator.free(m);
        try sim.installFile("db", m);
        var db = try Db.open(testing.allocator, sim.storage(), "db", opts);
        defer db.close();
        // The rotation would hand out an id whose successor is legacy_id.
        try testing.expectError(error.NoSpaceLeft, db.put("zz", v10));
        try testing.expectEqualSlices(u8, m, sim.fileContent("db").?); // manifest untouched
    }
    {
        // A merge needs a fresh output id as well: none left.
        const m = try craftManifest(testing.allocator, max_next_file_id, &.{ 0, 1, 2 }, &.{}, 0);
        defer testing.allocator.free(m);
        try sim.installFile("db", m);
        // Room for the whole merge in one output: exactly the last id is wanted.
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 1 << 20 });
        defer db.close();
        try testing.expectError(error.NoSpaceLeft, db.compact());
        try testing.expectEqualSlices(u8, m, sim.fileContent("db").?);
        try testing.expectEqual(@as(usize, 6), db.count());
    }
    {
        // A stray file at the last id is deleted, and the probe stops there:
        // the next id is legacy_id, the manifest's own path.
        const m = try craftManifest(testing.allocator, max_next_file_id, &.{ 0, 1, 2 }, &.{}, 0);
        defer testing.allocator.free(m);
        try sim.installFile("db", m);
        var nb: [24]u8 = undefined;
        const stray_name = try std.mem.print(&nb, "db.{d}.data", .{max_next_file_id});
        try sim.installFile(stray_name, "stray");
        var db = try Db.open(testing.allocator, sim.storage(), "db", opts);
        defer db.close();
        try testing.expect(sim.fileContent(stray_name) == null);
        try testing.expectEqualSlices(u8, m, sim.fileContent("db").?);
    }
}

test "manifest: a version-1 file as the active file of a multi-file store is Corrupt" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try sixRecordStore(&sim);
    // Plain records are valid in a v1 file; only the version marks it.
    sim.fileContent("db.2.data").?[4] = @intCast(version_plain);
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = two_records }));
    // A sealed v1 file stays fine.
    sim.fileContent("db.2.data").?[4] = @intCast(version_expiry);
    sim.fileContent("db.0.data").?[4] = @intCast(version_plain);
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = two_records });
    defer db.close();
    try testing.expectEqual(@as(usize, 6), db.count());
}

/// A closed store at "db" whose first merge output has a hint; `exp` puts
/// every key with an expiry. Returns the first output's id.
fn hintedStore(sim: *SimStorage, mc: *ManualClock, exp: bool) !u32 {
    const options: Options = .{ .max_file_size = 100, .clock = mc.clock() };
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    for (0..6) |i| {
        var k: [4]u8 = undefined;
        const key = try std.mem.print(&k, "k{d}", .{i});
        if (exp) try db.putExpiring(key, v30, 50_000) else try db.put(key, v30);
    }
    try db.compact();
    return db.files.items[0].id;
}

test "hints: a plain put whose expiry field is set is not trusted (expiring count stays consistent)" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1_000 };
    const id = try hintedStore(&sim, &mc, false);
    var hb: [16]u8 = undefined;
    const hint_name = try std.mem.print(&hb, "db.{d}.hint", .{id});
    std.mem.writeInt(i64, sim.fileContent(hint_name).?[header_len + 17 ..][0..8], 5, .little);
    fixHintCrc(&sim, hint_name);
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 100, .clock = mc.clock() });
    defer db.close();
    try expectExpiringConsistent(&db);
    try expectGet(&db, "k0", v30);
    try db.put("k0", "again"); // used to underflow `expiring`
    try db.delete("k1");
    try expectExpiringConsistent(&db);
}

test "hints: an expiring put without an expiry is not trusted (it would not be a record)" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1_000 };
    const id = try hintedStore(&sim, &mc, true);
    var hb: [16]u8 = undefined;
    const hint_name = try std.mem.print(&hb, "db.{d}.hint", .{id});
    std.mem.writeInt(i64, sim.fileContent(hint_name).?[header_len + 17 ..][0..8], no_expiry, .little);
    fixHintCrc(&sim, hint_name);
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 100, .clock = mc.clock() });
    defer db.close();
    try expectExpiringConsistent(&db);
    try expectGet(&db, "k0", v30);
    try db.compact(); // used to meet a short, CRC-failing copy
}

test "hints: a hint far larger than its data file is not read" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try sixRecordStore(&sim);
    const big = try testing.allocator.alloc(u8, 8 << 20);
    defer testing.allocator.free(big);
    @memset(big, 0);
    try sim.installFile("db.0.hint", big);
    // The store gets a budget far below the hint's size: reading it would fail.
    const arena_buf = try testing.allocator.alloc(u8, 1 << 20);
    defer testing.allocator.free(arena_buf);
    var fba = std.heap.FixedBufferAllocator.init(arena_buf);
    var db = try Db.open(fba.allocator(), sim.storage(), "db", .{ .max_file_size = two_records });
    defer db.close();
    try testing.expectEqual(@as(usize, 6), db.count());
}

test "replay: a corrupt record header with a huge key length allocates nothing before its CRC" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const key_len = 1 << 20;
    const file = try testing.allocator.alloc(u8, header_len + rec_fixed + key_len);
    defer testing.allocator.free(file);
    @memset(file, 0);
    file[0..4].* = file_magic.*;
    std.mem.writeInt(u32, file[4..8], version_plain, .little);
    file[header_len + 4] = op_put;
    std.mem.writeInt(u32, file[header_len + 5 ..][0..4], key_len, .little); // val_len 0: it all fits
    try sim.installFile("db", file);
    const arena_buf = try testing.allocator.alloc(u8, 512 << 10);
    defer testing.allocator.free(arena_buf);
    var fba = std.heap.FixedBufferAllocator.init(arena_buf);
    var db = try Db.open(fba.allocator(), sim.storage(), "db", .{});
    defer db.close();
    try testing.expectEqual(@as(usize, 0), db.count());
    try testing.expectEqual(@as(usize, header_len), sim.fileContent("db").?.len); // torn tail cut
}

test "FsStorage: a closed or out-of-range handle is an error, never a fault" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    inline for (.{ false, true }) |mmap| {
        var fs = if (mmap) FsStorage.initMmap(testing.io, tmp.dir) else FsStorage.init(testing.io, tmp.dir);
        const st = fs.storage();
        const h = try st.open("h.dat", .create_truncate);
        st.close(h);
        for ([_]Storage.Handle{ h, default_max_handles, std.math.maxInt(u32) }) |bad| {
            var b: [1]u8 = undefined;
            try testing.expectError(error.Unexpected, st.size(bad));
            try testing.expectError(error.Unexpected, st.pread(bad, &b, 0));
            try testing.expectError(error.Unexpected, st.writeAll(bad, "x", 0));
            try testing.expectError(error.Unexpected, st.sync(bad));
            try testing.expectError(error.Unexpected, st.truncate(bad, 0));
            if (builtin.os.tag == .linux) try testing.expectError(error.Unexpected, st.allocate(bad, 4096));
            try testing.expectError(error.Unexpected, st.tryLockExclusive(bad));
            if (st.canLend()) try testing.expectError(error.Unexpected, st.preadRef(bad, 1, 0));
            st.close(bad); // a second close is a no-op
        }
    }
}

test "replay: a CRC-valid tombstone that carries a value is not a record this module writes" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var file: [header_len + 2 * (rec_fixed + 2)]u8 = undefined;
    file[0..4].* = file_magic.*;
    std.mem.writeInt(u32, file[4..8], version_plain, .little);
    encodeRecord(file[header_len..][0 .. rec_fixed + 2], op_put, "a", "1");
    encodeRecord(file[header_len + rec_fixed + 2 ..], op_del, "a", "x");
    try sim.installFile("db", &file);
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try expectGet(&db, "a", "1");
    try testing.expectEqual(@as(usize, header_len + rec_fixed + 2), sim.fileContent("db").?.len); // cut there
}

// ── second audit (2026-10-25): the mmap read path and the one-read get ──

/// Whether `/proc/self/maps` names a mapping whose path contains `name`.
fn mapsMention(gpa: Allocator, name: []const u8) !bool {
    const f = try std.Io.Dir.openFileAbsolute(testing.io, "/proc/self/maps", .{});
    defer f.close(testing.io);
    const buf = try gpa.alloc(u8, 4 << 20);
    defer gpa.free(buf);
    const n = try f.readPositionalAll(testing.io, buf, 0);
    return std.mem.find(u8, buf[0..n], name) != null;
}

test "FsStorage mmap: known follows writes and cuts, a closed slot starts clean, regions double exactly" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const page = std.heap.pageSize();
    {
        var plain = FsStorage.init(testing.io, tmp.dir);
        const ph = try plain.storage().open("pre.dat", .create_truncate);
        try plain.storage().writeAll(ph, "0123456789", 0);
        plain.storage().close(ph);
    }
    var fs = FsStorage.initMmap(testing.io, tmp.dir);
    fs.mmap_reserve = page;
    const st = fs.storage();

    // The length of a file this backend never wrote is asked of the OS once
    // and remembered: the next lend inside it needs no fstat.
    const h0 = try st.open("pre.dat", .read_only);
    defer st.close(h0);
    try testing.expectEqual(@as(u64, 0), fs.maps[h0].known.load(.monotonic));
    st.releaseRef((try st.preadRef(h0, 1, 9)).?);
    try testing.expectEqual(@as(u64, 10), fs.maps[h0].known.load(.monotonic));

    // Writes raise `known` to their end and an overwrite below it never lowers it.
    const h1 = try st.open("w.dat", .create_truncate);
    defer st.close(h1);
    try st.writeAll(h1, "hello", 0);
    try testing.expectEqual(@as(u64, 5), fs.maps[h1].known.load(.monotonic));
    try st.writeAll(h1, "HE", 0);
    try testing.expectEqual(@as(u64, 5), fs.maps[h1].known.load(.monotonic));
    try st.truncate(h1, 3);
    try testing.expectEqual(@as(u64, 3), fs.maps[h1].known.load(.monotonic));
    try st.truncate(h1, 100); // an extension is known too
    try testing.expectEqual(@as(u64, 100), fs.maps[h1].known.load(.monotonic));

    // A region is the smallest doubling of the reserve that covers the end:
    // a file of exactly two pages is mapped as two pages, not four.
    const h2 = try st.open("two.dat", .create_truncate);
    const two = try testing.allocator.alloc(u8, 2 * page);
    defer testing.allocator.free(two);
    @memset(two, 'q');
    try st.writeAll(h2, two, 0);
    st.releaseRef((try st.preadRef(h2, 1, 2 * page - 1)).?);
    try testing.expectEqual(@as(u8, 1), fs.maps[h2].count.load(.monotonic));
    try testing.expectEqual(2 * page, fs.maps[h2].regions[0].len);

    // Close unmaps (the mapping names the file in /proc/self/maps) and
    // forgets what was known: the slot's next file is not credited with
    // two pages it does not have.
    try testing.expect(try mapsMention(testing.allocator, "two.dat"));
    st.close(h2);
    try testing.expect(!(try mapsMention(testing.allocator, "two.dat")));
    try testing.expectEqual(@as(u8, 0), fs.maps[h2].count.load(.monotonic));
    const h3 = try st.open("new.dat", .create_truncate);
    defer st.close(h3);
    try testing.expectEqual(h2, h3);
    try st.writeAll(h3, "hello", 0);
    try testing.expectEqual(@as(u64, 5), fs.maps[h3].known.load(.monotonic));
    st.releaseRef((try st.preadRef(h3, 1, 0)).?);
    try testing.expect((try st.preadRef(h3, 6, 0)) == null); // one byte past the end, same page
}

test "FsStorage mmap: readers lend while a writer appends and the file is remapped" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs = FsStorage.initMmap(testing.io, tmp.dir);
    fs.mmap_reserve = std.heap.pageSize();
    const chunk = 512;
    const total = 600; // ~300 KiB from a one-page reserve: seven remaps
    const Shared = struct {
        st: Storage,
        h: Storage.Handle,
        published: std.atomic.Value(usize) = .init(0),
        bad: std.atomic.Value(u32) = .init(0),

        fn reader(s: *@This()) void {
            var next: usize = 0;
            while (next < total) {
                const p = s.published.load(.acquire);
                if (p == next) {
                    std.Thread.yield() catch {};
                    continue;
                }
                for (next..p) |i| {
                    const r = (s.st.preadRef(s.h, chunk, i * chunk) catch null) orelse {
                        _ = s.bad.fetchAdd(1, .monotonic);
                        return;
                    };
                    defer s.st.releaseRef(r);
                    for (r.bytes) |b| if (b != @as(u8, @truncate(i))) {
                        _ = s.bad.fetchAdd(1, .monotonic);
                        return;
                    };
                }
                next = p;
            }
        }
    };
    const st = fs.storage();
    const h = try st.open("grow.dat", .create_truncate);
    defer st.close(h);
    var sh: Shared = .{ .st = st, .h = h };
    var ts: [3]std.Thread = undefined;
    for (&ts) |*t| t.* = try std.Thread.spawn(.{}, Shared.reader, .{&sh});
    var row: [chunk]u8 = undefined;
    for (0..total) |i| {
        @memset(&row, @truncate(i));
        st.writeAll(h, &row, i * chunk) catch {
            _ = sh.bad.fetchAdd(1, .monotonic);
            break;
        };
        sh.published.store(i + 1, .release);
    }
    sh.published.store(total, .release); // a failed write must not strand the readers
    for (ts) |t| t.join();
    try testing.expectEqual(@as(u32, 0), sh.bad.load(.monotonic));
    try testing.expect(fs.maps[h].count.load(.monotonic) >= 6);
}

/// Records of 4094..4099 bytes (around `small_record`) and a key longer than
/// it: every size must round-trip through whichever read path serves it.
fn expectBoundaryRecords(db: *Db) !void {
    const base: usize = @intCast(recordLen(1, 0));
    var n: usize = 4096 - base - 2;
    while (n <= 4096 - base + 3) : (n += 1) {
        const v = try testing.allocator.alloc(u8, n);
        defer testing.allocator.free(v);
        for (v, 0..) |*c, i| c.* = @truncate(i *% 7 +% n);
        try db.put("k", v);
        try expectGet(db, "k", v);
        var buf: [5000]u8 = undefined;
        try testing.expectEqualSlices(u8, v, (try db.getBuf(&buf, "k")).?);
    }
    const long_key = try testing.allocator.alloc(u8, 5000);
    defer testing.allocator.free(long_key);
    for (long_key, 0..) |*c, i| c.* = @truncate(i *% 13 +% 1);
    try db.put(long_key, v10);
    try expectGet(db, long_key, v10);
}

test "one-read get: records around the stack-buffer size and a long key, copying and lending backends" {
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try expectBoundaryRecords(&db);
    }
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs = FsStorage.initMmap(testing.io, tmp.dir);
    var db = try Db.open(testing.allocator, fs.storage(), "db", .{});
    defer db.close();
    try expectBoundaryRecords(&db);
}

// ── tests added by the whole-module mutation run (2026-11) ──────────────────

/// A `Storage` decorator over `SimStorage` for what the simulator cannot do
/// by itself: refuse one kind of call on demand (a failing rename or
/// directory sync, a failing delete, a write that fails after N more), count
/// `sync` calls and open handles, and behave like a read-only mount.
const SpyStorage = struct {
    inner: Storage,
    syncs: usize = 0,
    live_handles: isize = 0,
    fail_rename: bool = false,
    fail_sync_dir: bool = false,
    fail_delete: bool = false,
    /// `writeAll` fails (`InputOutput`) once this many more writes went through.
    fail_write_in: ?usize = null,
    /// `size` / `pread` fail (`InputOutput`) once this many more calls went through.
    fail_size_in: ?usize = null,
    fail_pread_in: ?usize = null,
    /// A read-only mount: every open but `.read_only`, and every write,
    /// truncation, rename, delete and directory sync, is `AccessDenied`.
    deny_writes: bool = false,

    fn storage(s: *SpyStorage) Storage {
        return .{ .ctx = s, .vtable = &vtable };
    }

    fn of(ctx: *anyopaque) *SpyStorage {
        return @ptrCast(@alignCast(ctx));
    }

    const vtable = Storage.VTable{
        .open = vOpen,
        .size = vSize,
        .pread = vPread,
        .writeAll = vWriteAll,
        .sync = vSync,
        .truncate = vTruncate,
        .close = vClose,
        .rename = vRename,
        .delete = vDelete,
        .syncDir = vSyncDir,
        .tryLockExclusive = vLock,
    };

    fn vOpen(c: *anyopaque, p: []const u8, m: Storage.OpenMode) Storage.Error!Storage.Handle {
        const s = of(c);
        if (s.deny_writes and m != .read_only) return error.AccessDenied;
        const h = try s.inner.open(p, m);
        s.live_handles += 1;
        return h;
    }
    fn vSize(c: *anyopaque, h: Storage.Handle) Storage.Error!u64 {
        const s = of(c);
        if (s.fail_size_in) |*n| {
            if (n.* == 0) {
                s.fail_size_in = null;
                return error.InputOutput;
            }
            n.* -= 1;
        }
        return s.inner.size(h);
    }
    fn vPread(c: *anyopaque, h: Storage.Handle, b: []u8, o: u64) Storage.Error!usize {
        const s = of(c);
        if (s.fail_pread_in) |*n| {
            if (n.* == 0) {
                s.fail_pread_in = null;
                return error.InputOutput;
            }
            n.* -= 1;
        }
        return s.inner.pread(h, b, o);
    }
    fn vWriteAll(c: *anyopaque, h: Storage.Handle, b: []const u8, o: u64) Storage.Error!void {
        const s = of(c);
        if (s.deny_writes) return error.AccessDenied;
        if (s.fail_write_in) |*n| {
            if (n.* == 0) {
                s.fail_write_in = null;
                return error.InputOutput;
            }
            n.* -= 1;
        }
        return s.inner.writeAll(h, b, o);
    }
    fn vSync(c: *anyopaque, h: Storage.Handle) Storage.Error!void {
        const s = of(c);
        s.syncs += 1;
        if (s.deny_writes) return error.AccessDenied;
        return s.inner.sync(h);
    }
    fn vTruncate(c: *anyopaque, h: Storage.Handle, l: u64) Storage.Error!void {
        const s = of(c);
        if (s.deny_writes) return error.AccessDenied;
        return s.inner.truncate(h, l);
    }
    fn vClose(c: *anyopaque, h: Storage.Handle) void {
        const s = of(c);
        s.live_handles -= 1;
        s.inner.close(h);
    }
    fn vRename(c: *anyopaque, a: []const u8, b: []const u8) Storage.Error!void {
        const s = of(c);
        if (s.deny_writes) return error.AccessDenied;
        if (s.fail_rename) return error.InputOutput;
        return s.inner.rename(a, b);
    }
    fn vDelete(c: *anyopaque, p: []const u8) Storage.Error!void {
        const s = of(c);
        if (s.deny_writes) return error.AccessDenied;
        if (s.fail_delete) return error.InputOutput;
        return s.inner.delete(p);
    }
    fn vSyncDir(c: *anyopaque) Storage.Error!void {
        const s = of(c);
        if (s.deny_writes) return error.AccessDenied;
        if (s.fail_sync_dir) return error.InputOutput;
        return s.inner.syncDir();
    }
    fn vLock(c: *anyopaque, h: Storage.Handle) Storage.Error!bool {
        return of(c).inner.tryLockExclusive(h);
    }
};

/// Every byte after a data file's header belongs to one record, and that
/// record is counted live or dead: the per-file counters add up to the file,
/// the live keys to `count`, the dead bytes to `deadBytes`.
fn expectAccounting(db: *Db) !void {
    const stats = try db.fileStats(testing.allocator);
    defer testing.allocator.free(stats);
    var live_keys: u64 = 0;
    var dead_bytes: u64 = 0;
    for (stats) |st| {
        try testing.expectEqual(st.size - header_len, st.live_bytes + st.dead_bytes);
        live_keys += st.live_keys;
        dead_bytes += st.dead_bytes;
    }
    try testing.expectEqual(@as(u64, db.count()), live_keys);
    try testing.expectEqual(db.deadBytes(), dead_bytes);
}

fn dataName(buf: []u8, id: u32) []const u8 {
    return std.mem.print(buf, "db.{d}.data", .{id}) catch unreachable;
}

test "accounting: every byte after a header is a live or a dead record, through every transition" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 0 };
    const options: Options = .{ .max_file_size = 100, .clock = mc.clock() };
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        for ([_][]const u8{ "a", "b", "c", "d", "e" }) |k| try db.put(k, v30);
        try expectAccounting(&db);
        try db.put("a", v30); // overwrite
        try db.delete("b");
        try db.delete("nope"); // absent: nothing written, nothing counted
        try expectAccounting(&db);
        try db.putExpiring("x", v30, 500);
        try db.putExpiring("y", v30, 5000);
        try expectAccounting(&db);
        mc.now_ms = 1000; // "x" is expired but still in memory
        try expectAccounting(&db);
        // Merge every sealed file, then compact the lot.
        const stats = try db.fileStats(testing.allocator);
        defer testing.allocator.free(stats);
        var ids: std.ArrayList(u32) = .empty;
        defer ids.deinit(testing.allocator);
        for (stats) |st| if (!st.active) try ids.append(testing.allocator, st.id);
        try db.merge(ids.items);
        try expectAccounting(&db);
        try db.put("c", v30);
        try db.compact();
        try expectAccounting(&db);
        try db.put("z", v30);
        try db.delete("z");
        try expectAccounting(&db);
    }
    // Replay, and replay through hints, rebuild the same books.
    mc.now_ms = 0;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        try expectAccounting(&db);
        try db.putExpiring("w", v30, 100);
        mc.now_ms = 200;
        try expectAccounting(&db);
        try db.compact();
        try expectAccounting(&db);
    }
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    try expectAccounting(&db);
}

test "read-only: a reader needs no write access of any kind" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var active_id: u32 = 0;
    {
        var w = try Db.open(testing.allocator, sim.storage(), "m", .{ .max_file_size = 64 });
        defer w.close();
        try w.put("a", v30);
        try w.put("b", v30);
        try w.put("c", v30);
        active_id = w.active().id;
    }
    {
        var w = try Db.open(testing.allocator, sim.storage(), "s", .{});
        defer w.close();
        try w.put("a", v30);
    }
    try sim.installFile("e", ""); // a store whose creation never got to its header
    try sim.appendDurable("s", "\x05\x06\x07");
    var nb: [24]u8 = undefined;
    try sim.appendDurable(try std.mem.print(&nb, "m.{d}.data", .{active_id}), "\x05\x06\x07");
    for ([_][]const u8{ "m", "s" }) |name| {
        var b1: [16]u8 = undefined;
        var b2: [16]u8 = undefined;
        try sim.installFile(try std.mem.print(&b1, "{s}.compact", .{name}), "stale");
        try sim.installFile(try std.mem.print(&b2, "{s}.manifest", .{name}), "stale");
    }
    const s_before = try testing.allocator.dupe(u8, sim.fileContent("s").?);
    defer testing.allocator.free(s_before);

    var spy: SpyStorage = .{ .inner = sim.storage(), .deny_writes = true };
    const ro: Options = .{ .read_only = true };
    {
        var r = try Db.open(testing.allocator, spy.storage(), "m", ro);
        defer r.close();
        try expectGet(&r, "a", v30);
        try expectGet(&r, "c", v30);
    }
    {
        var r = try Db.open(testing.allocator, spy.storage(), "s", ro);
        defer r.close();
        try expectGet(&r, "a", v30);
    }
    {
        var r = try Db.open(testing.allocator, spy.storage(), "e", ro);
        defer r.close();
        try testing.expectEqual(@as(usize, 0), r.count());
    }
    try testing.expectEqual(@as(isize, 0), spy.live_handles);
    try testing.expectEqualSlices(u8, s_before, sim.fileContent("s").?);
    try testing.expectEqual(@as(usize, 0), sim.fileContent("e").?.len);
    for ([_][]const u8{ "m.compact", "m.manifest", "s.compact", "s.manifest" }) |n| try testing.expect(sim.fileContent(n) != null);
}

test "open: a stale manifest temp beside a single-file store is removed" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("a", v30);
    }
    // A migration that crashed before its first rename left its temp.
    try sim.installFile("db.manifest", "stale");
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try testing.expect(sim.fileContent("db.manifest") == null);
    try expectGet(&db, "a", v30);
}

/// Two data files and a manifest: "a" in `db.0.data`, "b" in `db.1.data`.
fn twoFileStore(sim: *SimStorage) !void {
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64 });
    defer db.close();
    try db.put("a", v30);
    try db.put("b", v30);
    try testing.expect(db.multi);
}

test "open: a manifest too small or too big to be one is Corrupt, never a panic or a big allocation" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    // Every size below the smallest possible manifest, each with a valid CRC
    // and a file count that would send the parser on.
    var size: usize = header_len;
    while (size < header_len + 20) : (size += 1) {
        var buf: [header_len + 20]u8 = @splat(0);
        Db.writeHeader(buf[0..header_len], version_manifest);
        std.mem.writeInt(u32, buf[8..12], 2, .little);
        std.mem.writeInt(u32, buf[12..16], 1, .little);
        if (size >= 12) std.mem.writeInt(u32, buf[size - 4 ..][0..4], std.hash.Crc32.hash(buf[0 .. size - 4]), .little);
        try sim.installFile("db", buf[0..size]);
        try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", .{}));
    }
    // A file over the cap is refused before anything is allocated for it.
    const big = try testing.allocator.alloc(u8, max_manifest_len + 16);
    defer testing.allocator.free(big);
    @memset(big, 0);
    Db.writeHeader(big[0..header_len], version_manifest);
    try sim.installFile("db", big);
    var small: [4096]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&small);
    try testing.expectError(error.Corrupt, Db.open(fba.allocator(), sim.storage(), "db", .{}));
}

test "open: every stray file past next_file_id goes, a listed file with a bad header is Corrupt" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try twoFileStore(&sim);
    var nb: [3][24]u8 = undefined;
    var strays: [3][]const u8 = undefined;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64 });
        defer db.close();
        for (&strays, 0..) |*s, i| {
            s.* = try std.mem.print(&nb[i], "db.{d}.data", .{db.next_file_id + @as(u32, @intCast(i))});
        }
    }
    for (strays) |s| try sim.installFile(s, "ZKVL\x02\x00\x00\x00garbage");
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64 });
        defer db.close();
        try expectGet(&db, "b", v30);
    }
    for (strays) |s| try testing.expect(sim.fileContent(s) == null);

    // A listed file that is not ours: wrong magic with a good version, and a
    // good magic with a version no data file has.
    const good = try testing.allocator.dupe(u8, sim.fileContent("db.0.data").?);
    defer testing.allocator.free(good);
    const bad_magic = try testing.allocator.dupe(u8, good);
    defer testing.allocator.free(bad_magic);
    bad_magic[0] = 'X';
    try sim.installFile("db.0.data", bad_magic);
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64 }));
    const bad_version = try testing.allocator.dupe(u8, good);
    defer testing.allocator.free(bad_version);
    std.mem.writeInt(u32, bad_version[4..8], 7, .little);
    try sim.installFile("db.0.data", bad_version);
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64 }));
}

test "open: a listed file that is missing is refused without being created" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try twoFileStore(&sim);
    const manifest = try testing.allocator.dupe(u8, sim.fileContent("db").?);
    defer testing.allocator.free(manifest);
    try sim.storage().delete("db.0.data");
    // A writer refuses, and leaves the directory as it found it: the missing
    // file stays missing (not an empty file that reads like a bad header),
    // the manifest is untouched.
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64 }));
    try testing.expect(sim.fileContent("db.0.data") == null);
    try testing.expectEqualSlices(u8, manifest, sim.fileContent("db").?);
    // A second writer open gives the same answer, not a different one off a
    // file the first open left behind.
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64 }));
    try testing.expect(sim.fileContent("db.0.data") == null);
    // A reader sees a file that vanished under it: Busy after its retries.
    try testing.expectError(error.Busy, Db.open(testing.allocator, sim.storage(), "db", .{ .read_only = true }));
    try testing.expect(sim.fileContent("db.0.data") == null);
}

test "open: a refused open of a listed file leaves no handle open" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try twoFileStore(&sim);
    const good0 = try testing.allocator.dupe(u8, sim.fileContent("db.0.data").?);
    defer testing.allocator.free(good0);
    const good1 = try testing.allocator.dupe(u8, sim.fileContent("db.1.data").?);
    defer testing.allocator.free(good1);
    // A sealed file with a bad magic.
    const bad = try testing.allocator.dupe(u8, good0);
    defer testing.allocator.free(bad);
    bad[0] = 'X';
    try sim.installFile("db.0.data", bad);
    {
        var spy: SpyStorage = .{ .inner = sim.storage() };
        try testing.expectError(error.Corrupt, Db.open(testing.allocator, spy.storage(), "db", .{ .max_file_size = 64 }));
        try testing.expectEqual(@as(isize, 0), spy.live_handles);
    }
    try sim.installFile("db.0.data", good0);
    // The active file with a valid version that is not the expiry one.
    const plain = try testing.allocator.dupe(u8, good1);
    defer testing.allocator.free(plain);
    std.mem.writeInt(u32, plain[4..8], version_plain, .little);
    try sim.installFile("db.1.data", plain);
    {
        var spy: SpyStorage = .{ .inner = sim.storage() };
        try testing.expectError(error.Corrupt, Db.open(testing.allocator, spy.storage(), "db", .{ .max_file_size = 64 }));
        try testing.expectEqual(@as(isize, 0), spy.live_handles);
    }
}

test "open: a failing size, pread or allocation hands the error back and leaves no handle open" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    try twoFileStore(&sim);
    inline for (.{ "fail_size_in", "fail_pread_in" }) |field| {
        var k: usize = 0;
        while (k < 64) : (k += 1) {
            var spy: SpyStorage = .{ .inner = sim.storage() };
            @field(spy, field) = k;
            if (Db.open(testing.allocator, spy.storage(), "db", .{ .max_file_size = 64 })) |db_ok| {
                var db = db_ok;
                db.close();
                try testing.expectEqual(@as(isize, 0), spy.live_handles);
                // The injected failure sits past the last call: swept.
                try testing.expect(@field(spy, field) != null);
                break;
            } else |e| {
                try testing.expectEqual(error.InputOutput, e);
                try testing.expectEqual(@as(isize, 0), spy.live_handles);
            }
        } else return error.TestUnexpectedResult;
    }
    var k: usize = 0;
    while (k < 400) : (k += 1) {
        var spy: SpyStorage = .{ .inner = sim.storage() };
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = k });
        if (Db.open(failing.allocator(), spy.storage(), "db", .{ .max_file_size = 64 })) |db_ok| {
            var db = db_ok;
            db.close();
            try testing.expectEqual(@as(isize, 0), spy.live_handles);
            break;
        } else |e| {
            try testing.expectEqual(error.OutOfMemory, e);
            try testing.expectEqual(@as(isize, 0), spy.live_handles);
        }
    } else return error.TestUnexpectedResult;
}

test "open: states around an unfinished migration are told apart" {
    // No `<path>`, `<path>.0.data` there, no manifest temp: not a state this
    // module leaves — Corrupt for a writer, "keeps vanishing" for a reader.
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        try sim.installFile("db.0.data", "ZKVL\x02\x00\x00\x00");
        try testing.expectError(error.Busy, Db.open(testing.allocator, sim.storage(), "db", .{ .read_only = true }));
        try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", .{}));
    }
    // A header-only store beside an unrelated `<path>.0.data` is just a store.
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        {
            var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
            db.close();
        }
        try sim.installFile("db.0.data", "unrelated");
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try testing.expectEqual(@as(usize, 0), db.count());
        try testing.expect(!db.multi);
    }
    // A reader never finishes a migration, even over a torn `<path>`.
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        try sim.installFile("db", "ZKV");
        try sim.installFile("db.0.data", "ZKVL\x02\x00\x00\x00");
        try sim.installFile("db.manifest", "temp");
        var r = try Db.open(testing.allocator, sim.storage(), "db", .{ .read_only = true });
        defer r.close();
        try testing.expectEqualSlices(u8, "ZKV", sim.fileContent("db").?);
        try testing.expect(sim.fileContent("db.manifest") != null);
    }
    // The handle of the half-migrated `<path>` is closed once it is replaced.
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        try twoFileStore(&sim);
        try sim.installFile("db.manifest", sim.fileContent("db").?);
        try sim.storage().delete("db");
        var spy: SpyStorage = .{ .inner = sim.storage() };
        {
            var db = try Db.open(testing.allocator, spy.storage(), "db", .{ .max_file_size = 64 });
            defer db.close();
            try expectGet(&db, "a", v30);
        }
        try testing.expectEqual(@as(isize, 0), spy.live_handles);
    }
}

test "refresh: a reader takes over the writer's file layout, not just its keys" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var w = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64 });
    defer w.close();
    try w.put("a", "x");
    var r = try Db.open(testing.allocator, sim.storage(), "db", .{ .read_only = true });
    defer r.close();
    try testing.expect(!r.multi);
    try w.put("b", v30);
    try w.put("c", v30);
    try testing.expect(w.multi);
    try r.refresh();
    try testing.expect(r.multi);
    try testing.expectEqual(w.next_file_id, r.next_file_id);
    try testing.expectEqual(w.dead_bytes, r.dead_bytes);
    try expectGet(&r, "c", v30);
}

test "manifest: the temp lists obsolete and pending files, and is cut to its length" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try db.obsolete.append(testing.allocator, 7);
    try db.pending.append(testing.allocator, 9);
    try db.writeManifestTemp(&.{ 3, 4 }, 12);
    const m = sim.fileContent("db.manifest").?;
    try testing.expectEqual(@as(usize, header_len + 12 + 4 * 4 + 4), m.len);
    try testing.expectEqualSlices(u8, file_magic, m[0..4]);
    try testing.expectEqual(version_manifest, std.mem.readInt(u32, m[4..8], .little));
    const want = [_]u32{ 12, 2, 2, 3, 4, 7, 9 };
    for (want, 0..) |w, i| try testing.expectEqual(w, std.mem.readInt(u32, m[8 + 4 * i ..][0..4], .little));
    try testing.expectEqual(std.hash.Crc32.hash(m[0 .. m.len - 4]), std.mem.readInt(u32, m[m.len - 4 ..][0..4], .little));
    // A later, shorter manifest replaces it whole: no tail of the old one.
    db.obsolete.clearRetainingCapacity();
    db.pending.clearRetainingCapacity();
    try db.writeManifestTemp(&.{3}, 12);
    const m2 = sim.fileContent("db.manifest").?;
    try testing.expectEqual(@as(usize, header_len + 12 + 4 + 4), m2.len);
}

test "stale files at the name of a new file are emptied, never extended" {
    const junk: [300]u8 = @splat(0xAB);
    // A merge output: a sealed file with a tail of junk would be refused.
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        {
            var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 100 });
            defer db.close();
            for ([_][]const u8{ "a", "b", "c", "d", "e" }) |k| try db.put(k, v30);
            // A stray that appeared after `open` swept the namespace.
            var nb: [24]u8 = undefined;
            try sim.installFile(try std.mem.print(&nb, "db.{d}.data", .{db.next_file_id}), &junk);
            try db.compact();
        }
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 100 });
        defer db.close();
        try testing.expectEqual(@as(usize, 5), db.count());
        try expectGet(&db, "a", v30);
    }
    // The single-file compaction temp.
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("a", v30);
        try db.put("b", v30);
        try sim.installFile("db.compact", &junk);
        try db.compact();
        try testing.expectEqual(@as(usize, header_len + 2 * (rec_fixed + 1 + 30)), sim.fileContent("db").?.len);
    }
}

/// Six keys "k0".."k5" in a multi-file store, compacted: every output has a hint.
/// Returns the id of the first (sealed) output.
fn hintedSixKeys(sim: *SimStorage, options: Options) !u32 {
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    for (0..6) |i| {
        var k: [4]u8 = undefined;
        try db.put(try std.mem.print(&k, "k{d}", .{i}), v30);
    }
    try db.compact();
    return db.files.items[0].id;
}

const HintForgery = enum { magic, ghost_entry, junk_tail, op_unknown, del_with_value, key_len_lie };

/// `good` (a hint) with one defect and a CRC that still holds.
fn forgeHint(gpa: Allocator, good: []const u8, kind: HintForgery) ![]u8 {
    const tail_at = good.len - 12; // data length u64, CRC u32
    const old_data_len = std.mem.readInt(u64, good[tail_at..][0..8], .little);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, good[0..tail_at]);
    var data_len = old_data_len;
    switch (kind) {
        .magic => out.items[0] ^= 1,
        .ghost_entry => {
            // An entry for a record past the end of the data file.
            var e: [hint_entry_fixed + 2]u8 = undefined;
            e[0] = op_put;
            std.mem.writeInt(u32, e[1..5], 2, .little);
            std.mem.writeInt(u32, e[5..9], 30, .little);
            std.mem.writeInt(u64, e[9..17], old_data_len, .little);
            std.mem.writeInt(i64, e[17..25], no_expiry, .little);
            @memcpy(e[25..], "gh");
            try out.appendSlice(gpa, &e);
            data_len += recordLen(2, 30);
        },
        .junk_tail => try out.appendSlice(gpa, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 }),
        .op_unknown => out.items[header_len] = 7,
        .del_with_value => out.items[header_len] = op_del,
        .key_len_lie => {
            // Last entry: a longer key and a shorter value, the same record
            // length, but the hint holds no such key.
            const last = tail_at - (hint_entry_fixed + 2);
            std.mem.writeInt(u32, out.items[last + 1 ..][0..4], 10, .little);
            std.mem.writeInt(u32, out.items[last + 5 ..][0..4], 22, .little);
        },
    }
    var tail: [12]u8 = undefined;
    std.mem.writeInt(u64, tail[0..8], data_len, .little);
    try out.appendSlice(gpa, tail[0..8]);
    try out.appendSlice(gpa, tail[8..12]);
    const crc_at = out.items.len - 4;
    std.mem.writeInt(u32, out.items[crc_at..][0..4], std.hash.Crc32.hash(out.items[0..crc_at]), .little);
    return out.toOwnedSlice(gpa);
}

test "hints: a hint with any defect is refused, even one whose CRC holds" {
    const options: Options = .{ .max_file_size = 100 };
    // The data file of the first output has a rotten value: only a replay
    // would notice, so an open that succeeds has used the hint.
    for ([_]HintForgery{ .magic, .ghost_entry, .junk_tail, .op_unknown, .del_with_value, .key_len_lie }) |kind| {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        const first_id = try hintedSixKeys(&sim, options);
        var hb: [16]u8 = undefined;
        var db_b: [16]u8 = undefined;
        const hint_name = try std.mem.print(&hb, "db.{d}.hint", .{first_id});
        const data_name = try std.mem.print(&db_b, "db.{d}.data", .{first_id});
        const forged = try forgeHint(testing.allocator, sim.fileContent(hint_name).?, kind);
        defer testing.allocator.free(forged);
        try sim.installFile(hint_name, forged);
        const val_at = std.mem.find(u8, sim.fileContent(data_name).?, v30).?;
        sim.flipByte(data_name, val_at + 3);
        testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", options)) catch |e| {
            std.debug.print("forgery {s} was accepted\n", .{@tagName(kind)});
            return e;
        };
        // The forged hint alone, with sound data, costs nothing but a replay.
        sim.flipByte(data_name, val_at + 3);
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        try testing.expectEqual(@as(usize, 6), db.count());
        try expectGet(&db, "k1", v30);
    }
    // And the unforged one is used (the control for the rot).
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const first_id = try hintedSixKeys(&sim, options);
    var db_b: [16]u8 = undefined;
    const data_name = try std.mem.print(&db_b, "db.{d}.data", .{first_id});
    sim.flipByte(data_name, std.mem.find(u8, sim.fileContent(data_name).?, v30).? + 3);
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    try testing.expectEqual(@as(usize, 6), db.count());
}

test "hints: a file too short to hold one is replayed, whatever its bytes" {
    const options: Options = .{ .max_file_size = 100 };
    var len: usize = 0;
    while (len <= hint_entry_fixed) : (len += 1) {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        const first_id = try hintedSixKeys(&sim, options);
        var hb: [16]u8 = undefined;
        const hint_name = try std.mem.print(&hb, "db.{d}.hint", .{first_id});
        var junk: [hint_entry_fixed + 1]u8 = @splat(0);
        @memcpy(junk[0..4], hint_magic);
        std.mem.writeInt(u32, junk[4..8], hint_version, .little);
        try sim.installFile(hint_name, junk[0..len]);
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        try testing.expectEqual(@as(usize, 6), db.count());
    }
}

test "hints: records with an expiry are applied from the hint, and expired ones are dropped at open" {
    var mc: ManualClock = .{ .now_ms = 0 };
    const options: Options = .{ .max_file_size = 100, .clock = mc.clock() };
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var first_id: u32 = 0;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        for (0..4) |i| {
            var k: [4]u8 = undefined;
            try db.putExpiring(try std.mem.print(&k, "k{d}", .{i}), v30, 1_000_000);
        }
        try db.put("p", v30);
        try db.compact();
        first_id = db.files.items[0].id;
    }
    var db_b: [16]u8 = undefined;
    const data_name = try std.mem.print(&db_b, "db.{d}.data", .{first_id});
    sim.flipByte(data_name, std.mem.find(u8, sim.fileContent(data_name).?, v30).? + 3);
    {
        // Used, not replayed: the rot is never read.
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        try testing.expectEqual(@as(usize, 5), db.keydir.count());
        try testing.expectEqual(@as(usize, 4), db.expiring);
        try expectAccountingCounts(&db);
    }
    mc.now_ms = 2_000_000; // every expiring key is past its instant at open
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    try testing.expectEqual(@as(usize, 1), db.keydir.count());
    try testing.expectEqual(@as(usize, 0), db.expiring);
}

/// `expectAccounting` without the file-size sum (a rotten value is not read,
/// so the file is not touched either way — this is just the counters).
fn expectAccountingCounts(db: *Db) !void {
    var live_keys: u64 = 0;
    for (db.files.items) |df| live_keys += df.live_keys;
    try testing.expectEqual(@as(u64, db.keydir.count()), live_keys);
}

test "merge: a marker is kept only for a key that is gone, and an expired record still leaves one" {
    // 1. The expired record's older value sits in an unmerged file: no marker
    //    would bring it back at the next open.
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var mc: ManualClock = .{ .now_ms = 0 };
        const options: Options = .{ .clock = mc.clock() };
        {
            var db = try Db.open(testing.allocator, sim.storage(), "db", options);
            defer db.close();
            try db.put("k", "old");
            try db.rotateLocked(version_expiry);
            try db.putExpiring("k", "new", 100);
            try db.rotateLocked(version_expiry);
            mc.now_ms = 200;
            try db.merge(&.{db.files.items[1].id});
            try expectGet(&db, "k", null);
            try expectAccounting(&db);
        }
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        try expectGet(&db, "k", null);
        try testing.expectEqual(@as(usize, 0), db.count());
    }
    // 2. A deletion marker for a key that was written again since needs no copy.
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("x", "1");
        try db.rotateLocked(version_expiry);
        try db.put("a", "1");
        try db.delete("a");
        try db.rotateLocked(version_expiry);
        try db.put("a", "2");
        try testing.expectEqual(@as(usize, 3), db.files.items.len);
        try db.merge(&.{db.files.items[1].id});
        try testing.expectEqual(@as(usize, 2), db.files.items.len); // nothing live, no marker: no output
        try expectGet(&db, "a", "2");
        try expectAccounting(&db);
    }
}

test "merge: the output has a hint that open uses; a failed delete of a merged file is retried at open" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var spy: SpyStorage = .{ .inner = sim.storage() };
    const options: Options = .{ .max_file_size = 100 };
    var merged: [2]u32 = undefined;
    var out_id: u32 = 0;
    {
        var db = try Db.open(testing.allocator, spy.storage(), "db", options);
        defer db.close();
        for (0..6) |i| {
            var k: [4]u8 = undefined;
            try db.put(try std.mem.print(&k, "k{d}", .{i}), v30);
        }
        try testing.expect(db.files.items.len >= 3);
        merged = .{ db.files.items[0].id, db.files.items[1].id };
        out_id = db.next_file_id;
        spy.fail_delete = true;
        try db.merge(&merged);
        spy.fail_delete = false;
        // Deleting the merged files failed: the books still list them.
        try testing.expectEqual(@as(usize, 2), db.obsolete.items.len);
        try expectAccounting(&db);
        // A rotation writes the manifest again; it lists them as obsolete.
        var i: usize = 0;
        while (i < 4) : (i += 1) {
            var k: [4]u8 = undefined;
            try db.put(try std.mem.print(&k, "n{d}", .{i}), v30);
        }
        const m = sim.fileContent("db").?;
        const n_files = std.mem.readInt(u32, m[12..16], .little);
        try testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, m[16..20], .little));
        for (0..2) |j| {
            const id = std.mem.readInt(u32, m[20 + 4 * (n_files + j) ..][0..4], .little);
            try testing.expect(id == merged[0] or id == merged[1]);
        }
    }
    var nb: [24]u8 = undefined;
    for (merged) |id| try testing.expect(sim.fileContent(dataName(&nb, id)) != null);
    // The merge output carries a hint, and an open uses it: rot in its data
    // is never read.
    var hb: [24]u8 = undefined;
    const hint_name = try std.mem.print(&hb, "db.{d}.hint", .{out_id});
    try testing.expect(sim.fileContent(hint_name) != null);
    const out_name = dataName(&nb, out_id);
    sim.flipByte(out_name, std.mem.find(u8, sim.fileContent(out_name).?, v30).? + 3);
    var db = try Db.open(testing.allocator, spy.storage(), "db", options);
    defer db.close();
    try testing.expectEqual(@as(usize, 10), db.count());
    for (merged) |id| try testing.expect(sim.fileContent(dataName(&nb, id)) == null);
}

test "merge: copies of keys rewritten or deleted meanwhile are dead weight; the manifest written meanwhile lists the output" {
    if (builtin.single_threaded) return error.SkipZigTest;
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var gate: GateStorage = .{ .inner = sim.storage() };
    var db = try Db.open(testing.allocator, gate.storage(), "db", .{ .max_file_size = 100, .sync = .none });
    defer db.close();
    for ([_][]const u8{ "a", "b", "c", "d", "e" }) |k| try db.put(k, v30);
    const stats = try db.fileStats(testing.allocator);
    defer testing.allocator.free(stats);
    var ids: std.ArrayList(u32) = .empty;
    defer ids.deinit(testing.allocator);
    for (stats) |st| if (!st.active) try ids.append(testing.allocator, st.id);
    try testing.expectEqual(@as(usize, 2), ids.items.len);
    ids.shrinkRetainingCapacity(1); // F0 = a, b: one output, so the gate parks after the copy
    const out_id = db.next_file_id;

    gate.armed.store(true, .release);
    const Merger = struct {
        fn run(d: *Db, which: []const u32) void {
            d.merge(which) catch unreachable;
        }
    };
    {
        const t = try std.Thread.spawn(.{}, Merger.run, .{ &db, ids.items });
        defer t.join();
        defer gate.open_gate.store(true, .release);
        while (!gate.in_sync.load(.acquire)) try std.Thread.yield();
        gate.armed.store(false, .release);
        // "b" is rewritten into the active file at the offset its old record
        // has in its sealed one; "a" is deleted. The delete's tombstone does
        // not fit the active file: a rotation writes a manifest meanwhile.
        try db.put("b", "rewritten during the merge");
        try db.delete("a");
        const m = sim.fileContent("db").?;
        const n_files = std.mem.readInt(u32, m[12..16], .little);
        const n_obs = std.mem.readInt(u32, m[16..20], .little);
        var listed = false;
        for (0..n_obs) |j| {
            if (std.mem.readInt(u32, m[20 + 4 * (n_files + j) ..][0..4], .little) == out_id) listed = true;
        }
        try testing.expect(listed);
    }
    try expectGet(&db, "a", null);
    try expectGet(&db, "b", "rewritten during the merge");
    try expectGet(&db, "c", v30);
    try expectGet(&db, "d", v30);
    try expectGet(&db, "e", v30);
    try expectAccounting(&db);
}

test "failures: a namespace change that fails poisons the store, and what it named is kept" {
    // single-file compaction: rename, then directory sync
    inline for (.{ "rename", "sync_dir" }) |which| {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var spy: SpyStorage = .{ .inner = sim.storage() };
        var db = try Db.open(testing.allocator, spy.storage(), "db", .{});
        defer db.close();
        try db.put("a", v30);
        @field(spy, "fail_" ++ which) = true;
        try testing.expectError(error.InputOutput, db.compact());
        try testing.expect(db.poisoned);
        try testing.expectError(error.Poisoned, db.put("b", v30));
        try expectGet(&db, "a", v30);
    }
    // a rotation (here: the migration)
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var spy: SpyStorage = .{ .inner = sim.storage() };
        var db = try Db.open(testing.allocator, spy.storage(), "db", .{ .max_file_size = 64 });
        defer db.close();
        try db.put("a", v30);
        spy.fail_rename = true;
        try testing.expectError(error.InputOutput, db.put("b", v30));
        try testing.expect(db.poisoned);
        try testing.expectError(error.Poisoned, db.put("c", v30));
    }
    // merge and multi-file compaction, at the rename and at the directory sync
    inline for (.{ "merge", "compact" }) |op| {
        inline for (.{ "rename", "sync_dir" }) |which| {
            var sim = SimStorage.init(testing.allocator);
            defer sim.deinit();
            var spy: SpyStorage = .{ .inner = sim.storage() };
            const options: Options = .{ .max_file_size = 100 };
            var out_first: u32 = 0;
            {
                var db = try Db.open(testing.allocator, spy.storage(), "db", options);
                defer db.close();
                for ([_][]const u8{ "a", "b", "c", "d", "e" }) |k| try db.put(k, v30);
                out_first = db.next_file_id;
                @field(spy, "fail_" ++ which) = true;
                const r = if (comptime std.mem.eql(u8, op, "merge")) db.merge(&.{ db.files.items[0].id, db.files.items[1].id }) else db.compact();
                try testing.expectError(error.InputOutput, r);
                try testing.expect(db.poisoned);
                try testing.expectError(error.Poisoned, db.put("f", v30));
                // From the manifest rename on the outputs may be what `<path>`
                // names: a failure there leaves them, and the next open decides.
                var nb: [24]u8 = undefined;
                try testing.expect(sim.fileContent(dataName(&nb, out_first)) != null);
            }
            spy.fail_rename = false;
            spy.fail_sync_dir = false;
            var db = try Db.open(testing.allocator, spy.storage(), "db", options);
            defer db.close();
            try testing.expectEqual(@as(usize, 5), db.count());
            for ([_][]const u8{ "a", "b", "c", "d", "e" }) |k| try expectGet(&db, k, v30);
        }
    }
}

test "failures: a merge or compaction that fails midway leaves no output, no handle and no pending id" {
    inline for (.{ "merge", "compact" }) |op| {
        var fail_at: usize = 0;
        while (fail_at < 5) : (fail_at += 1) {
            var sim = SimStorage.init(testing.allocator);
            defer sim.deinit();
            var spy: SpyStorage = .{ .inner = sim.storage() };
            {
                var db = try Db.open(testing.allocator, spy.storage(), "db", .{ .max_file_size = 100 });
                defer db.close();
                for ([_][]const u8{ "a", "b", "c", "d", "e" }) |k| try db.put(k, v30);
                const first_new = db.next_file_id;
                spy.fail_write_in = fail_at;
                const r = if (comptime std.mem.eql(u8, op, "merge")) db.merge(&.{ db.files.items[0].id, db.files.items[1].id }) else db.compact();
                try testing.expectError(error.InputOutput, r);
                spy.fail_write_in = null;
                try testing.expect(!db.poisoned);
                try testing.expectEqual(@as(usize, 0), db.pending.items.len);
                var nb: [24]u8 = undefined;
                var id = first_new;
                while (id < db.next_file_id) : (id += 1) try testing.expect(sim.fileContent(dataName(&nb, id)) == null);
                for ([_][]const u8{ "a", "b", "c", "d", "e" }) |k| try expectGet(&db, k, v30);
                try expectAccounting(&db);
            }
            try testing.expectEqual(@as(isize, 0), spy.live_handles);
        }
    }
}

test "failures: a poisoned store does not sync at close; compaction is a durability barrier" {
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var spy: SpyStorage = .{ .inner = sim.storage() };
        var db = try Db.open(testing.allocator, spy.storage(), "db", .{ .sync = .none });
        try db.put("a", v30);
        spy.fail_write_in = 0;
        try testing.expectError(error.InputOutput, db.put("b", v30));
        try testing.expect(db.poisoned and db.unsynced);
        const before = spy.syncs;
        db.close();
        try testing.expectEqual(before, spy.syncs);
    }
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64, .sync = .none });
        defer db.close();
        try db.put("a", v30);
        try db.put("b", v30);
        try testing.expect(db.multi and db.unsynced);
        try db.compact();
        try testing.expect(!db.unsynced);
    }
}

test "iterators: pinned files outlive a merge until the last of them lets go" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var spy: SpyStorage = .{ .inner = sim.storage() };
    {
        var db = try Db.open(testing.allocator, spy.storage(), "db", .{ .max_file_size = 100 });
        defer db.close();
        for ([_][]const u8{ "a", "b", "c", "d", "e" }) |k| try db.put(k, v30);
        var it1 = try db.iterator(testing.allocator, "");
        var it2 = try db.iterator(testing.allocator, "");
        try testing.expectEqual(@as(usize, 5), it1.remaining());
        _ = try it1.next();
        try testing.expectEqual(@as(usize, 4), it1.remaining());
        try db.merge(&.{ db.files.items[0].id, db.files.items[1].id });
        it1.deinit(); // it2 still pins the retired files
        try testing.expect(db.retired.items.len > 0);
        var n: usize = 0;
        while (try it2.next()) |p| {
            try testing.expectEqualSlices(u8, v30, p.value);
            n += 1;
        }
        try testing.expectEqual(@as(usize, 5), n);
        it2.deinit();
        try testing.expectEqual(@as(usize, 0), db.retired.items.len);
    }
    try testing.expectEqual(@as(isize, 0), spy.live_handles);
}

test "iterators: many keys in one file; an allocation failure leaves nothing pinned or leaked" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 1 << 20 });
    defer db.close();
    for (0..200) |i| {
        var k: [8]u8 = undefined;
        try db.put(try std.mem.print(&k, "key{d:0>3}", .{i}), "v");
    }
    {
        var it = try db.iterator(testing.allocator, "key");
        defer it.deinit();
        try testing.expectEqual(@as(usize, 200), it.remaining());
    }
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        if (db.iterator(fa.allocator(), "key")) |it_ok| {
            var it = it_ok;
            it.deinit();
            break;
        } else |e| {
            try testing.expectEqual(error.OutOfMemory, e);
            for (db.files.items) |df| try testing.expectEqual(@as(u32, 0), df.pins.load(.monotonic));
        }
    }
    try testing.expect(fail_index > 3);
}

test "expiry: a clock at the end of i64 time hides the expiring keys and only those" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 0 };
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
    defer db.close();
    try db.put("a", "1");
    try db.putExpiring("b", "2", 1000);
    mc.now_ms = std.math.maxInt(i64);
    const ks = try db.keys(testing.allocator, "");
    defer ks.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), ks.keys.len);
    try testing.expectEqualStrings("a", ks.keys[0]);
    var it = try db.iterator(testing.allocator, "");
    defer it.deinit();
    try testing.expectEqual(@as(usize, 1), it.remaining());
    try testing.expect(db.exists("a"));
    try testing.expect(!db.exists("b"));
    // count, deadBytes and fileStats agree: the non-expiring key stays live.
    try testing.expectEqual(@as(usize, 1), db.count());
    try testing.expectEqual(recordLenExp(true, 1, 1), db.deadBytes());
    const stats = try db.fileStats(testing.allocator);
    defer testing.allocator.free(stats);
    try testing.expectEqual(@as(u64, 1), stats[0].live_keys);
    try testing.expectEqual(@as(u64, 1), stats[0].dead_keys);
}

test "FileStat and fileStats: fragmentation of an empty file, the single file's id, expired keys" {
    const empty: Db.FileStat = .{ .id = 0, .size = header_len, .live_keys = 0, .live_bytes = 0, .dead_keys = 0, .dead_bytes = 0, .active = false };
    try testing.expectEqual(@as(u8, 0), empty.fragmentation());
    const half: Db.FileStat = .{ .id = 0, .size = 0, .live_keys = 1, .live_bytes = 0, .dead_keys = 1, .dead_bytes = 0, .active = false };
    try testing.expectEqual(@as(u8, 50), half.fragmentation());

    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 0 };
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
    defer db.close();
    try db.put("a", v30);
    try db.putExpiring("b", v30, 100);
    {
        const stats = try db.fileStats(testing.allocator);
        defer testing.allocator.free(stats);
        try testing.expectEqual(@as(usize, 1), stats.len);
        try testing.expectEqual(@as(u32, 0), stats[0].id); // not the single-file marker
        try testing.expectEqual(@as(u64, 2), stats[0].live_keys);
    }
    mc.now_ms = 200;
    const stats = try db.fileStats(testing.allocator);
    defer testing.allocator.free(stats);
    try testing.expectEqual(@as(u64, 1), stats[0].live_keys);
    try testing.expectEqual(@as(u64, rec_fixed + 1 + 30), stats[0].live_bytes);
    try testing.expectEqual(@as(u64, rec_fixed + exp_len + 1 + 30), stats[0].dead_bytes);
}

test "merge: mergePlan's dead-bytes threshold takes a file at exactly that many bytes" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 100 });
    defer db.close();
    // F0 = a, b (both overwritten later: 88 dead bytes), F1 = c, d (one dead), F2 = a, b, c.
    for ([_][]const u8{ "a", "b", "c", "d" }) |k| try db.put(k, v30);
    try db.put("a", v30);
    try db.put("b", v30);
    try db.put("c", v30);
    const stats = try db.fileStats(testing.allocator);
    defer testing.allocator.free(stats);
    try testing.expectEqual(@as(u64, 88), stats[0].dead_bytes);
    // Only the dead-bytes thresholds can fire: fragmentation and size are off.
    var t: Db.MergeThresholds = .{ .trigger_fragmentation = 255, .trigger_dead_bytes = 88, .threshold_fragmentation = 255, .threshold_dead_bytes = 88, .small_file = 0 };
    const plan = (try db.mergePlan(testing.allocator, t)).?;
    defer testing.allocator.free(plan);
    try testing.expectEqual(@as(usize, 1), plan.len);
    try testing.expectEqual(stats[0].id, plan[0]);
    t.trigger_dead_bytes = 89;
    t.threshold_dead_bytes = 88;
    try testing.expect((try db.mergePlan(testing.allocator, t)) == null);
    t.trigger_dead_bytes = 44;
    t.threshold_dead_bytes = 89;
    const plan3 = (try db.mergePlan(testing.allocator, t)) orelse return error.TestUnexpectedResult;
    defer testing.allocator.free(plan3);
    try testing.expectEqual(@as(usize, 0), plan3.len); // due, but no file reaches 89
}

test "spin locks: a writer excludes readers and writers, readers exclude a writer" {
    if (builtin.single_threaded) return error.SkipZigTest;
    const T = struct {
        fn reader(l: *RwLock, entered: *std.atomic.Value(bool)) void {
            l.lockShared();
            entered.store(true, .release);
            l.unlockShared();
        }
        fn writer(l: *RwLock, entered: *std.atomic.Value(bool)) void {
            l.lock();
            entered.store(true, .release);
            l.unlock();
        }
        /// True when the thread got in within a generous spell of yields.
        fn gotIn(entered: *std.atomic.Value(bool)) bool {
            var i: usize = 0;
            while (i < 20_000) : (i += 1) {
                if (entered.load(.acquire)) return true;
                std.Thread.yield() catch {};
            }
            return false;
        }
    };
    // A writer is inside: a reader and a second writer both wait.
    inline for (.{ T.reader, T.writer }) |body| {
        var l: RwLock = .{ .io = null };
        var entered: std.atomic.Value(bool) = .init(false);
        l.lock();
        const t = try std.Thread.spawn(.{}, body, .{ &l, &entered });
        const early = T.gotIn(&entered);
        l.unlock();
        t.join();
        try testing.expect(!early);
        try testing.expect(entered.load(.acquire));
    }
    // A reader is inside: a writer waits.
    {
        var l: RwLock = .{ .io = null };
        var entered: std.atomic.Value(bool) = .init(false);
        l.lockShared();
        const t = try std.Thread.spawn(.{}, T.writer, .{ &l, &entered });
        const early = T.gotIn(&entered);
        l.unlockShared();
        t.join();
        try testing.expect(!early);
        try testing.expect(entered.load(.acquire));
    }
}

test "sync policy: .interval_ms counts from open, not from time zero" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1_000_000 };
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .sync = .{ .interval_ms = 1000 }, .sync_clock = mc.clock() });
    defer db.close();
    try db.put("a", "1");
    try testing.expect(db.unsynced); // no time has passed since open: not due
    mc.now_ms += 1000;
    try db.put("b", "1");
    try testing.expect(!db.unsynced); // exactly the interval: due
}

test "Storage.preadFull: a short file is Corrupt, never a hang" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const st = sim.storage();
    const h = try st.open("f", .open_or_create);
    defer st.close(h);
    try st.writeAll(h, "abcd", 0);
    var buf: [8]u8 = undefined;
    try testing.expectError(error.Corrupt, st.preadFull(h, &buf, 0));
    try st.preadFull(h, buf[0..2], 2);
    try testing.expectEqualSlices(u8, "cd", buf[0..2]);
}

test "put: a key or value past u32 is refused before anything is read or allocated" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var fa = std.testing.FailingAllocator.init(testing.allocator, .{});
    var db = try Db.open(fa.allocator(), sim.storage(), "db", .{});
    defer db.close();
    var byte: u8 = 'x';
    const base: [*]const u8 = @ptrCast(&byte);
    const max = std.math.maxInt(u32);
    // The slices are never dereferenced: the length checks come first, and
    // the allocation of the record that follows them is made to fail.
    fa.fail_index = fa.alloc_index;
    try testing.expectError(error.KeyTooLong, db.put(base[0 .. max + 1], "v"));
    try testing.expectError(error.ValueTooLong, db.put("k", base[0 .. max + 1]));
    try testing.expectError(error.OutOfMemory, db.put(base[0..max], "v"));
    try testing.expectError(error.OutOfMemory, db.put("k", base[0..max]));
}

test "recovery: cutting a torn tail makes the records before it durable" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    {
        // A writer whose process dies: its records are in the OS cache, not on media.
        var dead = try Db.open(arena.allocator(), sim.storage(), "db", .{ .sync = .none, .lock = .none });
        try dead.put("a", v30);
        try dead.put("b", v30);
    }
    const h = try sim.storage().open("db", .open_or_create);
    try sim.storage().writeAll(h, "\x05\x06\x07", try sim.storage().size(h)); // a torn append
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .lock = .none });
        defer db.close();
        try testing.expectEqual(@as(usize, 2), db.count());
    }
    // Power loss now: only what the recovery made durable is left.
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, sim.storage().sync(h));
    sim.reboot();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .lock = .none });
    defer db.close();
    try testing.expectEqual(@as(usize, 2), db.count());
    try expectGet(&db, "a", v30);
}

test "get: a record past the stack buffer is checked against the entry that found it" {
    var big_a: [5000]u8 = undefined;
    for (&big_a, 0..) |*c, i| c.* = @truncate(i *% 31 +% 7);
    // Rot in the value.
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("k", &big_a);
        try expectGet(&db, "k", &big_a);
        sim.flipByte("db", header_len + rec_fixed + 1 + 2500);
        try testing.expectError(error.Corrupt, db.get(testing.allocator, "k"));
    }
    // An entry pointing at another key's record of the same shape.
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("a1", &big_a);
        try db.put("a2", &big_a);
        db.keydir.getPtr("a1").?.off = db.keydir.get("a2").?.off;
        try testing.expectError(error.Corrupt, db.get(testing.allocator, "a1"));
    }
    // An entry whose lengths are not the record's, the record's bytes and
    // CRC being sound and the bytes the entry would read being the very
    // ones the record's CRC covers.
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("a", &big_a);
        try db.put("ab", big_a[0..4999]);
        db.keydir.getPtr("a").?.off = db.keydir.get("ab").?.off;
        try testing.expectError(error.Corrupt, db.get(testing.allocator, "a"));
    }
}

test "real filesystem: create_truncate empties an existing file" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs = FsStorage.init(testing.io, tmp.dir);
    const st = fs.storage();
    const h = try st.open("f", .open_or_create);
    try st.writeAll(h, "0123456789", 0);
    st.close(h);
    const h2 = try st.open("f", .create_truncate);
    defer st.close(h2);
    try testing.expectEqual(@as(u64, 0), try st.size(h2));
}

/// A clock that counts its readings.
const CountClock = struct {
    reads: usize = 0,

    fn clock(cc: *CountClock) Clock {
        return .{ .ctx = cc, .nowFn = nowFn };
    }

    fn nowFn(ctx: ?*anyopaque) i64 {
        const cc: *CountClock = @ptrCast(@alignCast(ctx.?));
        cc.reads += 1;
        return 0;
    }
};

test "expiry: compacting a multi-file store without expiring keys never reads the clock" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var cc: CountClock = .{};
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 64, .clock = cc.clock() });
    defer db.close();
    try db.put("a", v30);
    try db.put("b", v30);
    try db.put("c", v30);
    try testing.expect(db.multi);
    const before = cc.reads;
    try db.compact();
    try testing.expectEqual(before, cc.reads);
    try expectGet(&db, "c", v30);
}

test "replay: a CRC-valid record with an op byte this module never writes ends the log there" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("a", v30);
    }
    const good_len = sim.fileContent("db").?.len;
    var rec: [rec_fixed + 3 + 1]u8 = undefined;
    encodeRecord(&rec, 5, "bad", "v");
    try sim.appendDurable("db", &rec);
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try expectGet(&db, "bad", null);
    try testing.expectEqual(@as(usize, 1), db.count());
    try testing.expectEqual(good_len, sim.fileContent("db").?.len); // the tail was cut
}

// ── atomic batch (2026-11-15) ────────────────────────────────────────────────

/// The v4 data file a first batch lands in (a fresh store: id 1).
const batch_file = "db.1.data";

/// An envelope with a valid CRC around `body` (any bytes): for forging what
/// this module would never write.
fn forgeEnvelope(gpa: Allocator, op: u8, key_len: u32, body: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, rec_fixed + body.len);
    out[4] = op;
    std.mem.writeInt(u32, out[5..9], key_len, .little);
    std.mem.writeInt(u32, out[9..13], @intCast(body.len), .little);
    @memcpy(out[rec_fixed..], body);
    std.mem.writeInt(u32, out[0..4], std.hash.Crc32.hash(out[4..]), .little);
    return out;
}

/// `forgeEnvelope` with a length field that is not the body's length: the
/// CRC covers what is there, as a forger who knows the format would make it.
fn forgeEnvelopeDeclared(gpa: Allocator, declared: u32, body: []const u8) ![]u8 {
    const out = try forgeEnvelope(gpa, op_batch, 0, body);
    std.mem.writeInt(u32, out[9..13], declared, .little);
    std.mem.writeInt(u32, out[0..4], std.hash.Crc32.hash(out[4..]), .little);
    return out;
}

test "batch: puts, overwrites and deletes commit together and survive a reopen" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("old", "1");
        try db.put("gone", "2");
        var b = db.batch();
        defer b.deinit();
        try b.put("a", "A");
        try b.put("b", "B");
        try b.put("a", "A2"); // the last word wins
        try b.delete("gone");
        try b.delete("old");
        try b.put("old", "again"); // delete, then put
        try b.put("tmp", "x");
        try b.delete("tmp"); // put, then delete: absent in the end
        try b.delete("never-there"); // a tombstone for a key nobody holds
        try testing.expectEqual(@as(usize, 9), b.len());
        // Nothing is visible before the commit.
        try expectGet(&db, "a", null);
        try expectGet(&db, "gone", "2");
        try b.commit();
        try testing.expectEqual(@as(usize, 0), b.len());
        try expectGet(&db, "a", "A2");
        try expectGet(&db, "b", "B");
        try expectGet(&db, "gone", null);
        try expectGet(&db, "old", "again");
        try expectGet(&db, "tmp", null);
        try testing.expectEqual(@as(usize, 3), db.count());
        try expectAccounting(&db);
        // The batch is reusable.
        try b.put("c", "C");
        try b.commit();
        try expectGet(&db, "c", "C");
        try expectAccounting(&db);
    }
    // The batch's file is version 4 and the store a manifest store.
    const f = sim.fileContent(batch_file).?;
    try testing.expectEqual(version_batch, std.mem.readInt(u32, f[4..8], .little));
    try testing.expectEqual(version_manifest, std.mem.readInt(u32, sim.fileContent("db").?[4..8], .little));
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try expectGet(&db, "a", "A2");
    try expectGet(&db, "b", "B");
    try expectGet(&db, "gone", null);
    try expectGet(&db, "old", "again");
    try expectGet(&db, "c", "C");
    try testing.expectEqual(@as(usize, 4), db.count());
    try expectAccounting(&db);
}

test "batch: one sync for the whole batch, none for an empty one" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var spy: SpyStorage = .{ .inner = sim.storage() };
    var db = try Db.open(testing.allocator, spy.storage(), "db", .{});
    defer db.close();
    try db.put("x", "1");
    var b = db.batch();
    defer b.deinit();
    const w0 = sim.ops_seen;
    try b.commit(); // empty
    try testing.expectEqual(w0, sim.ops_seen);
    try b.put("a", "1");
    try b.commit(); // the first one starts the v4 file (rotation syncs)
    var syncs = spy.syncs;
    for (0..20) |i| {
        var kb: [8]u8 = undefined;
        try b.put(std.mem.print(&kb, "k{d}", .{i}) catch unreachable, v30);
    }
    try b.delete("a");
    try b.commit();
    try testing.expectEqual(syncs + 1, spy.syncs); // 21 operations, one fsync
    syncs = spy.syncs;
    try db.put("p", "1"); // a plain put is one sync, as before
    try testing.expectEqual(syncs + 1, spy.syncs);
}

test "batch: a torn batch is dropped whole, at every cut of its bytes" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("p", "before");
        var b = db.batch();
        defer b.deinit();
        try b.put("q", "first");
        try b.commit(); // the v4 file exists, holds "q"
    }
    var before_len: usize = 0;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        before_len = sim.fileContent(batch_file).?.len;
        var b = db.batch();
        defer b.deinit();
        try b.put("a", "A");
        try b.put("b", v30);
        try b.delete("p");
        try b.putTtl("t", "ttl", 1000);
        try b.commit();
    }
    const full = try testing.allocator.dupe(u8, sim.fileContent(batch_file).?);
    defer testing.allocator.free(full);
    try testing.expect(full.len > before_len + 40);
    var cut: usize = before_len;
    while (cut <= full.len) : (cut += 1) {
        try sim.installFile(batch_file, full[0..cut]);
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        if (cut == full.len) {
            try expectGet(&db, "a", "A");
            try expectGet(&db, "b", v30);
            try expectGet(&db, "p", null);
            try expectGet(&db, "t", "ttl");
            try testing.expectEqual(@as(usize, 4), db.count());
        } else {
            // Not one of its operations, and nothing else changed.
            try expectGet(&db, "a", null);
            try expectGet(&db, "b", null);
            try expectGet(&db, "t", null);
            try expectGet(&db, "p", "before");
            try expectGet(&db, "q", "first");
            try testing.expectEqual(@as(usize, 2), db.count());
            // The torn tail was cut, so the next write lands on a clean log.
            try testing.expectEqual(before_len, sim.fileContent(batch_file).?.len);
        }
        try expectAccounting(&db);
    }
}

test "batch: a flipped bit anywhere in a committed batch drops it whole" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var start: usize = 0;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("p", "before");
        var b = db.batch();
        defer b.deinit();
        try b.put("q", "first");
        try b.commit();
        start = sim.fileContent(batch_file).?.len;
        try b.put("a", "A");
        try b.put("b", "B");
        try b.commit();
    }
    const full = try testing.allocator.dupe(u8, sim.fileContent(batch_file).?);
    defer testing.allocator.free(full);
    var at: usize = start;
    while (at < full.len) : (at += 1) {
        const bad = try testing.allocator.dupe(u8, full);
        defer testing.allocator.free(bad);
        bad[at] ^= 0x10;
        try sim.installFile(batch_file, bad);
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try expectGet(&db, "a", null);
        try expectGet(&db, "b", null);
        try expectGet(&db, "q", "first");
        try testing.expectEqual(@as(usize, 2), db.count());
    }
}

test "batch: a sealed file holding a damaged batch is refused, not cut" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        var b = db.batch();
        defer b.deinit();
        try b.put("a", "A");
        try b.put("b", "B");
        try b.commit();
        try db.rotateLocked(version_batch); // seal it
        try db.put("z", "Z");
    }
    sim.flipByte(batch_file, header_len + 20);
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "db", .{}));
}

test "batch: forged envelopes with a valid CRC are not applied" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        var b = db.batch();
        defer b.deinit();
        try b.put("q", "first");
        try b.commit();
    }
    const base = try testing.allocator.dupe(u8, sim.fileContent(batch_file).?);
    defer testing.allocator.free(base);

    var good: [rec_fixed + 1 + 1]u8 = undefined;
    encodeRecord(&good, op_put, "k", "v");
    var nested_inner: [rec_fixed + 1 + 1]u8 = undefined;
    encodeRecord(&nested_inner, op_put, "n", "v");
    const nested = try forgeEnvelope(testing.allocator, op_batch, 0, &nested_inner);
    defer testing.allocator.free(nested);
    var exp_rec: [rec_fixed + exp_len + 1 + 1]u8 = undefined;
    encodeRecordExp(&exp_rec, op_put_exp, no_expiry, "e", "v");
    var del_val: [rec_fixed + 1 + 1]u8 = undefined;
    encodeRecord(&del_val, op_del, "d", "v"); // a delete that carries a value
    var bad_op: [rec_fixed + 1 + 1]u8 = undefined;
    encodeRecord(&bad_op, 7, "x", "v");
    var cases: std.ArrayList([]u8) = .empty;
    defer {
        for (cases.items) |c| testing.allocator.free(c);
        cases.deinit(testing.allocator);
    }
    // key_len != 0, an empty body, a batch inside a batch, an expiry that
    // means "none", a delete with a value, an unknown op, a body that stops
    // short of its last record, bytes left over after the last record.
    try cases.append(testing.allocator, try forgeEnvelope(testing.allocator, op_batch, 1, &good));
    try cases.append(testing.allocator, try forgeEnvelope(testing.allocator, op_batch, 0, ""));
    try cases.append(testing.allocator, try forgeEnvelope(testing.allocator, op_batch, 0, nested));
    try cases.append(testing.allocator, try forgeEnvelope(testing.allocator, op_batch, 0, &exp_rec));
    try cases.append(testing.allocator, try forgeEnvelope(testing.allocator, op_batch, 0, &del_val));
    try cases.append(testing.allocator, try forgeEnvelope(testing.allocator, op_batch, 0, &bad_op));
    try cases.append(testing.allocator, try forgeEnvelope(testing.allocator, op_batch, 0, good[0 .. good.len - 1]));
    try cases.append(testing.allocator, try forgeEnvelope(testing.allocator, op_batch, 0, &(good ++ [_]u8{0})));
    // A well-formed record whose own CRC does not hold, under a valid
    // envelope CRC (review 2026-11-15 F1: `get` and merge would refuse it later).
    var bad_crc = good;
    bad_crc[0] ^= 1;
    try cases.append(testing.allocator, try forgeEnvelope(testing.allocator, op_batch, 0, &bad_crc));
    // A record whose expiry field is cut by the end of the body; a record one
    // byte longer than the body that declares it, with a CRC over what is there.
    var exp_ok: [rec_fixed + exp_len + 1 + 1]u8 = undefined;
    encodeRecordExp(&exp_ok, op_put_exp, 5000, "e", "v");
    try cases.append(testing.allocator, try forgeEnvelope(testing.allocator, op_batch, 0, exp_ok[0 .. rec_fixed + 2]));
    try cases.append(testing.allocator, try forgeEnvelopeDeclared(testing.allocator, good.len - 1, &good));
    for (cases.items, 0..) |env, i| {
        const forged = try std.mem.concat(testing.allocator, u8, &.{ base, env });
        defer testing.allocator.free(forged);
        try sim.installFile(batch_file, forged);
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        testing.expectEqual(@as(usize, 1), db.count()) catch |e| {
            std.debug.print("forged case {d} was applied\n", .{i});
            return e;
        };
        try expectGet(&db, "k", null);
        try testing.expectEqual(base.len, sim.fileContent(batch_file).?.len);
    }
    // And the control: the same shape, well formed, is applied.
    const ok = try forgeEnvelope(testing.allocator, op_batch, 0, &good);
    defer testing.allocator.free(ok);
    const forged = try std.mem.concat(testing.allocator, u8, &.{ base, ok });
    defer testing.allocator.free(forged);
    try sim.installFile(batch_file, forged);
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try expectGet(&db, "k", "v");
}

test "batch: op 3 in a version-1 or 2 file is a torn record, as op 2 is in version 1" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try db.put("a", "A");
    }
    var inner: [rec_fixed + 1 + 1]u8 = undefined;
    encodeRecord(&inner, op_put, "k", "v");
    const env = try forgeEnvelope(testing.allocator, op_batch, 0, &inner);
    defer testing.allocator.free(env);
    const len = sim.fileContent("db").?.len;
    try sim.appendDurable("db", env);
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try expectGet(&db, "k", null);
    try expectGet(&db, "a", "A");
    try testing.expectEqual(len, sim.fileContent("db").?.len);
}

test "batch: the size limit is exact, header bytes of the envelope not counted" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_batch_bytes = 100 });
    defer db.close();
    const v86 = &@as([86]u8, @splat('x'));
    var b = db.batch();
    defer b.deinit();
    try b.put("a", v86); // 13 + 1 + 86 = 100
    try testing.expectError(error.BatchTooLarge, b.delete("b"));
    try b.commit();
    try b.put("a", v30); // 44
    try b.put("b", v86[0..42]); // 56: 100 in all
    try testing.expectError(error.BatchTooLarge, b.delete("")); // 13 more
    try b.commit();
    try testing.expectError(error.BatchTooLarge, b.put("a", v86 ++ "xx")); // 101 alone
    try testing.expectEqual(@as(usize, 2), db.count());
}

test "batch: records larger than the replay window, and many new keys at once" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const big_key = try testing.allocator.alloc(u8, 70_000);
    defer testing.allocator.free(big_key);
    @memset(big_key, 'k');
    const big_val = try testing.allocator.alloc(u8, 150_000);
    defer testing.allocator.free(big_val);
    @memset(big_val, 'v');
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        var b = db.batch();
        defer b.deinit();
        for (0..200) |i| {
            var kb: [8]u8 = undefined;
            try b.put(std.mem.print(&kb, "n{d}", .{i}) catch unreachable, "v");
        }
        try b.put(big_key, big_val);
        try b.putExpiring("e", big_val, std.math.maxInt(i64) - 1);
        try b.commit();
        try testing.expectEqual(@as(usize, 202), db.count());
        try expectAccounting(&db);
    }
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try testing.expectEqual(@as(usize, 202), db.count());
    try expectGet(&db, big_key, big_val);
    try expectGet(&db, "e", big_val);
    try expectGet(&db, "n199", "v");
    try expectAccounting(&db);
}

test "batch: a reader that tries to commit changes nothing, even on a store without batches" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var w = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer w.close();
        try w.put("a", "1");
    }
    const before = try testing.allocator.dupe(u8, sim.fileContent("db").?);
    defer testing.allocator.free(before);
    var r = try Db.open(testing.allocator, sim.storage(), "db", .{ .read_only = true });
    defer r.close();
    var b = r.batch();
    defer b.deinit();
    try b.put("x", "y");
    try testing.expectError(error.AccessDenied, b.commit());
    try testing.expectEqualSlices(u8, before, sim.fileContent("db").?); // no manifest
    try testing.expect(sim.fileContent("db.0.data") == null);
    try testing.expect(sim.fileContent("db.1.data") == null);
    try testing.expectEqual(@as(usize, 1), b.len());
}

test "batch: BatchTooLarge leaves the batch as it was, memory stays bounded" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_batch_bytes = 100 });
    defer db.close();
    var b = db.batch();
    defer b.deinit();
    try b.put("a", v30); // 13 + 1 + 30 = 44
    try b.put("b", v30); // 88
    try testing.expectError(error.BatchTooLarge, b.put("c", v30)); // 132 > 100
    try testing.expectError(error.BatchTooLarge, b.putTtl("c", "", 5)); // 22 + 88 > 100
    try testing.expectEqual(@as(usize, 2), b.len());
    try testing.expectError(error.BatchTooLarge, b.delete("c")); // 88 + 14 > 100
    try b.commit();
    try testing.expectEqual(@as(usize, 2), db.count());
    // One record alone over the limit: refused, nothing held.
    try testing.expectError(error.BatchTooLarge, b.put("x", &@as([100]u8, @splat('x'))));
    try testing.expectEqual(@as(usize, 0), b.len());
    try testing.expectEqual(@as(usize, 0), b.buf.items.len);
}

test "batch: rotation — a batch never straddles files, a big one gets a file of its own" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const options: Options = .{ .max_file_size = 200 };
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        var b = db.batch();
        defer b.deinit();
        for (0..6) |round| {
            for (0..3) |i| {
                var kb: [8]u8 = undefined;
                try b.put(std.mem.print(&kb, "r{d}k{d}", .{ round, i }) catch unreachable, v30);
            }
            try b.commit();
        }
        // 3 x 44 bytes + the 13 of the envelope = 145: one batch per file at 200.
        try testing.expect(db.files.items.len >= 6);
        // (all but the migrated legacy file, which holds nothing)
        for (db.files.items[1..]) |df| try testing.expectEqual(@as(u32, version_batch), df.version);
        // A batch larger than the limit: a file of its own.
        for (0..10) |i| {
            var kb: [8]u8 = undefined;
            try b.put(std.mem.print(&kb, "big{d}", .{i}) catch unreachable, v30);
        }
        try b.commit();
        try testing.expectEqual(@as(usize, 28), db.count());
        try expectAccounting(&db);
        // Plain writes after batches stay on version 4 files.
        try db.put("plain", v30);
        try db.put("plain2", v30);
        for (db.files.items[1..]) |df| try testing.expectEqual(@as(u32, version_batch), df.version);
    }
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    try testing.expectEqual(@as(usize, 30), db.count());
    try expectGet(&db, "r5k2", v30);
    try expectGet(&db, "big9", v30);
    try expectAccounting(&db);
}

test "batch: merge and compact turn batched records into ordinary live entries" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 0 };
    const options: Options = .{ .max_file_size = 150, .clock = mc.clock() };
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        var b = db.batch();
        defer b.deinit();
        try b.put("a", v30);
        try b.put("b", v30);
        try b.putTtl("t", v30, 100);
        try b.commit();
        try b.put("a", "A2");
        try b.delete("b");
        try b.put("c", v30);
        try b.commit();
        try b.put("d", v30);
        try b.put("e", v30);
        try b.commit();
        try expectAccounting(&db);
        // Merge the sealed files (all but the active one).
        const stats = try db.fileStats(testing.allocator);
        defer testing.allocator.free(stats);
        var ids: std.ArrayList(u32) = .empty;
        defer ids.deinit(testing.allocator);
        for (stats) |st| if (!st.active) try ids.append(testing.allocator, st.id);
        try testing.expect(ids.items.len >= 2);
        try db.merge(ids.items);
        try expectAccounting(&db);
        try expectGet(&db, "a", "A2");
        try expectGet(&db, "b", null);
        try expectGet(&db, "t", v30);
        try expectGet(&db, "c", v30);
        mc.now_ms = 500; // "t" has expired
        try db.compact();
        try expectAccounting(&db);
        try expectGet(&db, "t", null);
        try expectGet(&db, "e", v30);
        try testing.expectEqual(@as(u64, 0), db.deadBytes());
    }
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    try testing.expectEqual(@as(usize, 4), db.count());
    try expectGet(&db, "a", "A2");
    try expectGet(&db, "e", v30);
    try expectAccounting(&db);
}

test "batch: per-op expiry, an op already past, and an expired key at replay" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 1000 };
    const options: Options = .{ .clock = mc.clock() };
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", options);
        defer db.close();
        try db.put("k", "plain");
        var b = db.batch();
        defer b.deinit();
        try b.putTtl("live", "v", 500);
        try b.putExpiring("past", "v", 999);
        try b.putExpiring("k", "x", 1200); // an expiring overwrite of a plain key
        try b.putExpiring("forever", "v", no_expiry); // no expiry at all
        try b.commit();
        try testing.expectEqual(@as(usize, 3), db.count());
        try expectGet(&db, "past", null);
        try testing.expectEqual(Expiry{ .at_ms = 1500 }, db.expiresAt("live").?);
        try testing.expectEqual(Expiry.never, db.expiresAt("forever").?);
        try testing.expectEqual(@as(usize, 3), db.expiring); // "past" too, as `putExpiring` keeps it until a compact
        mc.now_ms = 1300; // "k" is gone, "live" is not
        try expectGet(&db, "k", null);
        try expectGet(&db, "live", "v");
    }
    mc.now_ms = 1300;
    var db = try Db.open(testing.allocator, sim.storage(), "db", options);
    defer db.close();
    try testing.expectEqual(@as(usize, 2), db.count());
    try expectGet(&db, "k", null);
    try expectGet(&db, "live", "v");
    try expectAccounting(&db);
}

test "batch: a read-only opener beside a live writer never sees half a batch" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var w = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer w.close();
    try w.put("p", "before");
    var b = w.batch();
    defer b.deinit();
    try b.put("a", "A");
    try b.put("b", "B");
    try b.commit();
    const full = try testing.allocator.dupe(u8, sim.fileContent(batch_file).?);
    defer testing.allocator.free(full);
    try b.put("c", v30);
    try b.put("d", v30);
    try b.commit();
    const longer = try testing.allocator.dupe(u8, sim.fileContent(batch_file).?);
    defer testing.allocator.free(longer);
    // The writer's second batch is mid-write at every length: the reader
    // has the first batch whole and none of the second, and changes nothing.
    var cut: usize = full.len;
    while (cut <= longer.len) : (cut += 1) {
        try sim.installFile(batch_file, longer[0..cut]);
        var r = try Db.open(testing.allocator, sim.storage(), "db", .{ .read_only = true });
        defer r.close();
        try expectGet(&r, "a", "A");
        try expectGet(&r, "b", "B");
        if (cut == longer.len) {
            try expectGet(&r, "c", v30);
            try expectGet(&r, "d", v30);
        } else {
            try expectGet(&r, "c", null);
            try expectGet(&r, "d", null);
            try testing.expectEqual(cut, sim.fileContent(batch_file).?.len);
        }
    }
    try testing.expectError(error.AccessDenied, blk: {
        var r = try Db.open(testing.allocator, sim.storage(), "db", .{ .read_only = true });
        defer r.close();
        var rb = r.batch();
        defer rb.deinit();
        try rb.put("x", "y");
        break :blk rb.commit();
    });
}

test "batch: a storage error poisons the store and leaves the keydir as it was" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var spy: SpyStorage = .{ .inner = sim.storage() };
    {
        var db = try Db.open(testing.allocator, spy.storage(), "db", .{});
        defer db.close();
        try db.put("k", "old");
        var b = db.batch();
        defer b.deinit();
        try b.put("a", "A"); // the first batch creates the v4 file
        try b.commit();
        try b.put("k", "new");
        try b.put("b", "B");
        spy.fail_write_in = 0;
        try testing.expectError(error.InputOutput, b.commit());
        try testing.expect(db.poisoned);
        try testing.expectEqual(@as(usize, 2), b.len()); // unchanged
        try expectGet(&db, "k", "old");
        try expectGet(&db, "b", null);
        try testing.expectError(error.Poisoned, b.commit());
        try testing.expectError(error.Poisoned, db.put("z", "1"));
    }
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try expectGet(&db, "k", "old");
    try expectGet(&db, "a", "A");
    try expectGet(&db, "b", null);
}

test "batch: out of memory inside a commit leaves all or nothing, never a part" {
    var fail_at: usize = 0;
    while (fail_at < 60) : (fail_at += 1) {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = std.math.maxInt(usize) });
        {
            var db = try Db.open(fa.allocator(), sim.storage(), "db", .{});
            defer db.close();
            try db.put("k", "old");
            var b = db.batch();
            defer b.deinit();
            try b.put("k", "new");
            try b.put("a", "A");
            try b.delete("k");
            try b.put("k", "newer");
            fa.fail_index = fa.alloc_index + fail_at;
            b.commit() catch |e| {
                try testing.expectEqual(error.OutOfMemory, e);
                if (!db.poisoned) {
                    // Refused before anything was written: nothing changed.
                    try expectGet(&db, "k", "old");
                    try expectGet(&db, "a", null);
                    try testing.expectEqual(@as(usize, 1), db.count());
                    continue;
                }
            };
        }
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        const applied = db.count() == 2;
        if (applied) {
            try expectGet(&db, "k", "newer");
            try expectGet(&db, "a", "A");
        } else {
            try testing.expectEqual(@as(usize, 1), db.count());
            try expectGet(&db, "k", "old");
        }
    }
}

test "batch: deleting or overwriting an expiring key keeps the expiring counter exact" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var mc: ManualClock = .{ .now_ms = 0 };
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{ .clock = mc.clock() });
    defer db.close();
    try db.putExpiring("e1", "v", 5000);
    try db.putExpiring("e2", "v", 5000);
    try db.putExpiring("e3", "v", 5000);
    try testing.expectEqual(@as(usize, 3), db.expiring);
    var b = db.batch();
    defer b.deinit();
    try b.delete("e1");
    try b.put("e2", "plain");
    try b.commit();
    try testing.expectEqual(@as(usize, 1), db.expiring);
    try b.putExpiring("e3", "w", 7000); // an expiring overwrite: still one
    try b.putExpiring("e4", "w", 7000);
    try b.delete("e4"); // put, then delete, in one batch
    try b.commit();
    try testing.expectEqual(@as(usize, 1), db.expiring);
    try expectAccounting(&db);
}

test "batch: a record whose last chunk is one byte, flipped, drops the batch" {
    // The replay CRC walks a record in window-sized pieces; a record of
    // `replay_window + 1` bytes ends in a piece of one byte.
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const val = try testing.allocator.alloc(u8, Db.replay_window + 1 - rec_fixed - 1);
    defer testing.allocator.free(val);
    @memset(val, 'w');
    {
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        var b = db.batch();
        defer b.deinit();
        try b.put("a", "A");
        try b.put("w", val);
        try b.commit();
        try expectGet(&db, "w", val);
    }
    {
        // Whole: applied (the CRC covers the one-byte piece too).
        var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
        defer db.close();
        try expectGet(&db, "a", "A");
        try expectGet(&db, "w", val);
    }
    const f = sim.fileContent(batch_file).?;
    sim.flipByte(batch_file, f.len - 1);
    var db = try Db.open(testing.allocator, sim.storage(), "db", .{});
    defer db.close();
    try expectGet(&db, "a", null);
    try testing.expectEqual(@as(usize, 0), db.count());
}

test "mutation 2026-11-25: scanKeys' heap keeps the largest key at the root for every insertion order" {
    const keys = [_][]const u8{ "a", "b", "c", "d", "e", "f", "g" };
    const n = keys.len;
    var perm_idx: usize = 0;
    var total: usize = 1;
    for (1..n + 1) |i| total *= i;
    while (perm_idx < total) : (perm_idx += 1) {
        // Decode perm_idx as a permutation of 0..n (factoradic).
        var pool: [n]usize = undefined;
        for (&pool, 0..) |*p, i| p.* = i;
        var left: usize = n;
        var code = perm_idx;
        var order: [n]usize = undefined;
        for (&order) |*o| {
            const pick = code % left;
            code /= left;
            o.* = pool[pick];
            pool[pick] = pool[left - 1];
            left -= 1;
        }
        var heap: [n][]const u8 = undefined;
        for (order, 0..) |k, i| {
            heap[i] = keys[k];
            Db.Scan.siftUp(&heap, i);
            for (1..i + 1) |j| try testing.expect(!keyLess(heap[(j - 1) / 2], heap[j]));
        }
        try testing.expectEqualStrings("g", heap[0]);
        // Replace the root by the smallest key, as scanKeys does, and sift down.
        heap[0] = "0";
        Db.Scan.siftDown(&heap, 0);
        for (1..n) |j| try testing.expect(!keyLess(heap[(j - 1) / 2], heap[j]));
        try testing.expectEqualStrings("f", heap[0]);
    }
}

test "mutation 2026-11-25: FsStorage allocate on a handle with no kernel descriptor (EBADF) is false, not AccessDenied" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs = FsStorage.init(testing.io, tmp.dir);
    const st = fs.storage();
    const h = try st.open("h.dat", .create_truncate);
    defer st.close(h);
    // A file of a simulated Io has no usable descriptor; -1 is the same to fallocate.
    var f = fs.files[h].?;
    const real = f;
    f.handle = -1;
    fs.files[h] = f;
    defer fs.files[h] = real;
    try testing.expect(!try st.allocate(h, 4096));
}

test "hash flooding: keys chosen to collide stay cheap, live and on replay" {
    const gpa = testing.allocator;
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    const n = 2000;
    // Keys that share the low 12 bits of the unseeded Wyhash the keydir used.
    const keys = try gpa.alloc([8]u8, n);
    defer gpa.free(keys);
    var have: usize = 0;
    var i: u64 = 0;
    while (have < n) : (i += 1) {
        var key: [8]u8 = undefined;
        var x = i;
        for (&key) |*c| {
            c.* = 'a' + @as(u8, @intCast(x % 26));
            x /= 26;
        }
        if (std.hash.Wyhash.hash(0, &key) & 0xfff != 0) continue;
        keys[have] = key;
        have += 1;
    }
    keyedhash.test_compares = 0;
    {
        var db = try Db.open(gpa, sim.storage(), "db", .{});
        defer db.close();
        for (keys) |*key| try db.put(key, "v");
        try testing.expectEqual(@as(usize, n), db.count());
    }
    var db = try Db.open(gpa, sim.storage(), "db", .{});
    defer db.close();
    for (keys) |*key| try testing.expect(db.exists(key));
    // One lookup of each per replay and per `exists`; one chain would take
    // about n^2 / 2.
    try testing.expect(keyedhash.test_compares >= n and keyedhash.test_compares < 4 * n);
}

test "keydir key: SipHash by default, a given key as it is, across a reader's refresh" {
    const gpa = testing.allocator;
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    {
        var db = try Db.open(gpa, sim.storage(), "db", .{});
        defer db.close();
        try db.put("k", "v");
        try testing.expectEqual(keyedhash.Key.Kind.siphash13, db.keydir.key.kind);
    }
    // The AES form where the processor has it, else the SipHash key it hands back.
    const given = keyedhash.Key.local().aes();
    for ([_]bool{ false, true }) |read_only| {
        var db = try Db.open(gpa, sim.storage(), "db", .{ .hash_key = given, .read_only = read_only });
        defer db.close();
        if (read_only) try db.refresh();
        try testing.expectEqual(given.kind, db.keydir.key.kind);
        try testing.expectEqualSlices(u8, &given.bytes, &db.keydir.key.bytes);
        try testing.expect(db.exists("k"));
    }
}

test "keydir key: a reader that retries its open keeps the given key" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var w = try Db.open(testing.allocator, sim.storage(), "db", .{ .max_file_size = 100 });
        defer w.close();
        try w.put("a", v30);
        try w.put("b", v30);
        try w.put("c", v30);
        try w.put("d", v30); // four records of over 30 octets do not fit one file of 100
        try testing.expect(w.files.items.len >= 2);
    }
    const given = keyedhash.Key.local().aes();
    // The reader loses file 1 once: its second attempt starts from `resetState`.
    var fl: FlakyStorage = .{ .inner = sim.storage(), .fail_name = "db.1.data", .fails_left = 1 };
    var r = try Db.open(testing.allocator, fl.storage(), "db", .{ .hash_key = given, .read_only = true });
    defer r.close();
    try testing.expectEqual(@as(usize, 2), fl.attempts);
    try testing.expectEqual(given.kind, r.keydir.key.kind);
    try testing.expectEqualSlices(u8, &given.bytes, &r.keydir.key.bytes);
    try testing.expect(r.exists("a") and r.exists("d"));
}
