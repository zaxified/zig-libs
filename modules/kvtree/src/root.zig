// SPDX-License-Identifier: MIT

//! kvtree — an embedded, ordered, transactional key-value store: a
//! copy-on-write B-tree (LMDB/BoltDB lineage) with MVCC snapshot isolation,
//! multi-key ACID transactions, ordered range scans, and crash-safety proven
//! the same VOPR way `kv` v0 is. It is the ordered/transactional sibling of the
//! `kv` Bitcask point-store — `kv` stays for get/put-only workloads (e.g.
//! `jobqueue`); reach for `kvtree` when you need `scan(a..b)` in key order,
//! atomic multi-key commit/rollback, or readers that see a consistent snapshot
//! without blocking the writer.
//!
//! **Architecture: copy-on-write B-tree, not B-tree + WAL.** A write
//! transaction copies every tree node on its root-to-leaf path (never mutates
//! in place), then flips a single durable pointer — the meta page — from the
//! old root to the new one. From that one design choice, three properties fall
//! out for free instead of needing a separate write-ahead-log state machine:
//! *snapshot isolation* (a reader pins an old root and reads an immutable tree
//! version), *atomic commit* (the tree becomes visible in one pointer swap, or
//! not at all), and *crash-safety* (double-buffered meta pages mean a torn
//! commit leaves the previous meta as the newest valid one). The price COW pays
//! is write amplification (a whole path rewritten per commit) and single-writer
//! serialization — both fine for the embedded, low-contention workloads this
//! serves; see SPEC.md for the full A-vs-B decision.
//!
//! **Status: core implemented.** The irreducible correctness core — `commit`'s
//! durability-ordered COW meta swap, `recover`'s crash meta-selection, and the
//! MVCC page-reuse gate — is implemented in `core.zig` and
//! `gate.fable_core_implemented` is flipped, so the property tests drive the
//! real `Db` through commit/snapshot schedules and a crash-point sweep on
//! `kv.SimStorage` (see `harness.zig`). A value too large for a page lives in a
//! chain of overflow pages (`get` and cursors read it; `getRef` cannot lend
//! it); keys stay inline. A node a commit leaves under a quarter full is
//! merged with a sibling, and a free run at the end of the file is given back
//! (`Options.shrink_min_pages`). What is still open is in SPEC.md's backlog.

const std = @import("std");
const keyedhash = @import("keyedhash");
const Allocator = std.mem.Allocator;
const kv = @import("kv");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Ordered transactional KV store — copy-on-write B-tree (LMDB/BoltDB lineage), MVCC snapshots, crash-safe range scans.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any, // all I/O via kv's Storage seam (std.Io)
    .role = .both, // embedded ordered read+write store
    // Single writer; MVCC readers take lockless immutable snapshots (the COW
    // design). Reader/writer coordination safety = the gated reclaim invariant.
    .concurrency = .single_owner,
    .model_after = "LMDB / BoltDB (COW B-tree, meta double-buffer); VOPR = TigerBeetle",
    .deps = .{ "kv", "crc32", "keyedhash" },
};

const format = @import("format.zig");
const pager_mod = @import("pager.zig");
const core = @import("core.zig");
const gate = @import("gate.zig");
const bulk = @import("bulk.zig");

// ── re-exports ────────────────────────────────────────────────────────────────

const shared_mod = @import("shared.zig");
const Shared = shared_mod.Shared;

pub const page_size = format.page_size;
pub const PageId = format.PageId;
pub const Pager = pager_mod.Pager;
pub const Freelist = pager_mod.Freelist;
pub const Change = core.Change;
/// True since the core landed — see `gate.zig`.
pub const fable_core_implemented = gate.fable_core_implemented;

/// Re-export `kv`'s storage seam so consumers wire a backend without importing
/// `kv` directly: production `FsStorage`, deterministic `SimStorage`.
pub const Storage = kv.Storage;
pub const FsStorage = kv.FsStorage;
pub const SimStorage = kv.SimStorage;
/// `kv`'s Io-aware lock, for a caller that serializes its own access to a
/// single-writer `Db` across tasks: `.{ .io = db.io() }`.
pub const Lock = kv.Lock;

pub const OpenError = kv.Storage.Error || core.RecoverError || error{
    Corrupt,
    NotAKvtreeFile,
    /// Another `Db` — in another process, or in this one — currently holds
    /// the store's lock in a mode this open cannot share: a writer's
    /// exclusive lock, or (for a writer) a read-only opener's shared one.
    /// Nothing was opened, read or written.
    Locked,
};
pub const GetError = kv.Storage.Error || error{ Corrupt, OutOfMemory };
pub const GetRefError = kv.Storage.Error || error{ Corrupt, CannotLend };

/// A value borrowed without a copy -- see `Db.getRef` and `Txn.getRef`.
/// `bytes` is valid until `release`, and exactly one `release` is owed.
pub const ValueRef = struct {
    bytes: []const u8,
    pager: *Pager,
    /// The leaf page lent by the store, or null when `bytes` is a value
    /// buffered in a `Txn` (owned by its arena: valid until `release` AND
    /// until the txn is consumed, whichever comes first).
    ref: ?kv.Storage.Ref,
    /// `.shared` only: the version the page belongs to, kept until `release`
    /// so that no other process reuses the page under the borrow.
    pin: ?struct { db: *Db, txn_id: u64 } = null,

    pub fn release(self: *ValueRef) void {
        if (self.ref) |r| self.pager.releasePageRef(r);
        if (self.pin) |p| p.db.releaseSnapshot(p.txn_id);
        self.* = undefined;
    }
};
pub const CommitError = core.CommitError;

/// `copyTo`: the source store's read errors (`Corrupt` also for a leaf order
/// or an entry its pages could not have held), the destination's write
/// errors, and `SamePath` for a copy over the store itself.
pub const CopyError = kv.Storage.Error || error{ Corrupt, OutOfMemory, SamePath };

/// A borrowed key/value pair yielded by a `Cursor`. The slices point into the
/// cursor's current leaf-page buffer and stay valid only until the cursor's
/// next method call — `next()`, `prev()`, a `seek`, **or `first()`/`last()`**
/// (repositioning reuses the same frame storage, `clearRetainingCapacity`, so
/// it invalidates exactly like a step even though it looks like a fresh
/// start) — or `deinit()`. Copy them if you need to keep them past that.
///
/// A bucket (see `Bucket`) is yielded too, as `bucket = true` with an empty
/// `val` (bbolt's cursor gives a nil value): open it with `bucket(key)` on
/// the snapshot, transaction or bucket the cursor walks.
pub const KV = struct { key: []const u8, val: []const u8, bucket: bool = false };

/// Errors of the bucket calls on `Txn` and `Bucket`.
pub const BucketError = kv.Storage.Error || error{
    Corrupt,
    OutOfMemory,
    /// `bucket`/`deleteBucket`/a call on a deleted bucket: no such bucket.
    BucketNotFound,
    /// `createBucket` over a bucket that exists.
    BucketExists,
    /// `createBucket` where a plain value is (in the base version, or put or
    /// deleted earlier in this transaction -- commit that first).
    IncompatibleValue,
    /// An empty name, or one too long for a leaf cell.
    InvalidBucketName,
    /// `createBucket` would nest buckets deeper than `max_bucket_depth`.
    BucketTooDeep,
    /// A `put` whose key and value no leaf could ever hold, even with the
    /// value in overflow pages (see `Txn.put`).
    EntryTooLarge,
};

/// How many buckets may nest inside one another (the store's own buckets are
/// level 1); see `BucketError.BucketTooDeep`.
pub const max_bucket_depth = format.max_bucket_depth;

// ── Db ─────────────────────────────────────────────────────────────────────

/// The store. Single owner (see `meta.concurrency`).
///
/// **Untrusted file.** The file is data: forged, or rotted after `open`. `open`
/// validates what it adopts (`core.recover`); every later read compares the
/// offsets, lengths, counts and child ids it takes out of a page against the
/// page and the version (`format.zig`, "point-of-use checking") and answers
/// `error.Corrupt`, with a bounded descent (`format.max_tree_depth`). Nothing in
/// the file can make a call panic, loop or recurse without bound. A page that
/// rots is detected only when it is read: a store is not re-verified as a whole.
///
/// **Stack.** A commit holds one 4 KiB page buffer per tree level while it
/// recurses (`core.applyRec`), plus about 12 KiB of fixed buffers (`finishNodes`,
/// `commit`, `lookup`): roughly 4.5 KiB per level + 12 KiB, so about 30 KiB for
/// a four-level tree and at most about 200 KiB at the 40-level cap a file is
/// held to. Nested buckets add at most 16 more small frames. Estimated from the
/// buffer sizes, not measured. A caller on a fiber with a stack smaller than
/// 64 KiB should size it for this (`Db.get` while a commit is parked on another
/// fiber, `get`'s own 4 KiB, is the other user).
pub const Db = struct {
    gpa: Allocator,
    pager: Pager,
    /// The current committed meta (root of the newest durable tree version).
    meta_rec: format.Meta,
    path: []u8,
    /// Owned copy of the cross-process lock sidecar's path (freed on close).
    lock_path: []u8,
    /// Handle of the held `<path>.lock` sidecar, or null with
    /// `Options.lock == .none`. Closing it releases the advisory lock.
    lock_file: ?kv.Storage.Handle,
    /// Open read snapshots' pinned txn_ids — their minimum is the oldest reader
    /// the reclaim gate must respect. Kept sorted-insert-free; min computed on
    /// demand (open-snapshot counts are tiny in the embedded model).
    open_snapshots: std.ArrayList(u64),
    /// True once a `commit` has returned `error.CommitFailed` on this `Db`.
    /// The outcome of that commit is INDETERMINATE (see `CommitError`'s doc)
    /// — this in-memory `meta_rec` may already be stale. `begin` refuses to
    /// hand out another transaction once this is set; nothing clears it
    /// short of `close` + a fresh `open`, which is exactly the documented
    /// recovery ("close and reopen, let `recover` establish which version
    /// actually survived"). Reads (`get`/`cursor`/`snapshot`) are unaffected
    /// — they still serve the last version this `Db` knows to be good.
    poisoned: bool = false,
    /// `Options.shrink_min_pages`.
    shrink_min_pages: u32,
    /// `core.commit`'s scratch, kept across commits (one at a time: `in_txn`)
    /// and reset after each. See `core.commit_scratch_retain`.
    commit_scratch: std.heap.ArenaAllocator,
    /// True while a read-write transaction obtained from `begin` has not yet
    /// been consumed by `commit`/`rollback`. Single-writer is a documented
    /// caller contract; this is its enforcement — the same-process sibling of
    /// `Options.lock`'s cross-process `error.Locked`.
    in_txn: bool = false,
    /// A `begin` is between its checks and its transaction: another fiber may
    /// run while it reads the metas, and the writer lock, which belongs to the
    /// file, would not stop this same `Db` from taking it twice. Apart from
    /// `in_txn`, under which a read leaves `meta_rec` alone.
    beginning: bool = false,
    /// `Options.read_only`: `begin` refuses, nothing is ever written.
    read_only: bool = false,
    /// `Options.lock == .shared`: the locks this opener holds beside others.
    /// `meta_rec` is then only what the last call saw, never what the next
    /// one may trust.
    shared: ?Shared = null,
    /// The version known to be on media: this `Db` synced it. A commit over
    /// any other base syncs first (see `Txn.commit`).
    synced_txn: ?u64 = null,

    /// Open (or create) the store. A fresh/empty file is initialized
    /// mechanically (two meta pages + an empty-leaf root), as is one left by a
    /// creation that never finished (see `unfinishedCreation`); an existing
    /// file is recovered via `core.recover` (the Fable crash-recovery core).
    ///
    /// Unless `options.lock == .none`, an exclusive advisory lock on a
    /// `<path>.lock` sidecar is taken FIRST, before the data file is even
    /// opened — mirroring `kv.Db.open`'s ordering (see its doc comment for
    /// why the lock lives on a sidecar rather than the data file). A second
    /// concurrent opener over the same store gets `error.Locked` with
    /// nothing touched, instead of silently racing this one's COW commits.
    ///
    /// With `options.read_only` the lock is SHARED and the data file is
    /// opened read-only: any number of read-only openers, in any processes,
    /// share the store, and a writer is refused while one is open (and they
    /// while a writer is) -- bbolt's `ReadOnly`. A missing store is
    /// `error.FileNotFound`, an empty file `error.NotAKvtreeFile`: a reader
    /// creates nothing. It sees the newest commit as of `open`, which no
    /// writer can move while it holds the lock.
    ///
    /// With `options.lock == .shared` any number of openers, read-write and
    /// read-only, in any processes, have the store at once: see
    /// `LockPolicy.shared`.
    pub fn open(gpa: Allocator, store: kv.Storage, path: []const u8, options: Options) OpenError!Db {
        const lock_path = try gpa.print("{s}.lock", .{path});
        errdefer gpa.free(lock_path);

        var lock_file: ?kv.Storage.Handle = null;
        var lock_writable = true;
        if (options.lock != .none) {
            // A reader takes an existing sidecar read-only (a reader may not
            // be able to write the directory); one that was never created --
            // a store written by `copyTo` and not opened since -- is created.
            // A `.shared` reader would rather write it: its pins are cheaper then.
            const lh = if (!options.read_only)
                try store.open(lock_path, .open_or_create)
            else if (options.lock == .shared)
                store.open(lock_path, .open_or_create) catch |e| blk: {
                    lock_writable = false;
                    break :blk store.open(lock_path, .read_only) catch return e;
                }
            else
                store.open(lock_path, .read_only) catch |e| switch (e) {
                    error.FileNotFound => try store.open(lock_path, .open_or_create),
                    else => return e,
                };
            lock_file = lh;
        }
        errdefer if (lock_file) |lh| store.close(lh);
        if (lock_file) |lh| {
            const held = if (options.read_only or options.lock == .shared) try store.tryLockShared(lh) else try store.tryLockExclusive(lh);
            if (!held) return error.Locked;
        }
        var shared: ?Shared = null;
        errdefer if (shared) |*sh| sh.leave();
        if (options.lock == .shared) {
            shared = .{ .store = store, .lock = lock_file.? };
            if (!try shared.?.join(lock_writable, options.read_only)) return error.Locked;
        } else if (options.lock == .exclusive and options.read_only) {
            if (!try shared_mod.joinPlainReader(store, lock_file.?)) return error.Locked;
        }

        const handle = try store.open(path, if (options.read_only) .read_only else .open_or_create);
        errdefer store.close(handle);
        const size = try store.size(handle);

        var pager = Pager.init(store, handle, 0);
        const meta_rec = if (shared) |*sh|
            try openShared(gpa, &pager, sh, options)
        else
            try adopt(gpa, &pager, size, options);

        return .{
            .gpa = gpa,
            .pager = pager,
            .meta_rec = meta_rec,
            .path = try gpa.dupe(u8, path),
            .lock_path = lock_path,
            .lock_file = lock_file,
            .open_snapshots = .empty,
            .shrink_min_pages = options.shrink_min_pages,
            .commit_scratch = .init(gpa),
            .read_only = options.read_only,
            .shared = shared,
        };
    }

    /// The version to go on from in a file this opener has to itself, created
    /// here when the file is new.
    fn adopt(gpa: Allocator, pager: *Pager, size: u64, options: Options) OpenError!format.Meta {
        var meta_rec: format.Meta = undefined;
        if (size == 0 and options.read_only) {
            return error.NotAKvtreeFile;
        } else if (size == 0) {
            // Genuinely new: nothing exists at `path` yet, so there is
            // nothing a mechanical init could destroy.
            meta_rec = try initFresh(pager);
        } else if (size < 2 * page_size) {
            // Too short to ever be a committed kvtree store (the smallest
            // one is 3 pages: both metas plus the root leaf). Unless a crash
            // cut its creation, this is someone else's file. Destroying
            // it by silently reformatting (the previous behavior:
            // `OpenError.NotAKvtreeFile` existed but nothing ever returned
            // it) is exactly the failure mode that error was declared for.
            if (options.read_only or !try unfinishedCreation(pager, size)) return error.NotAKvtreeFile;
            meta_rec = try initFresh(pager);
        } else {
            pager.high_water = size / page_size;
            pager.file_pages = pager.high_water;
            meta_rec = core.recover(gpa, pager) catch |e| switch (e) {
                error.Unrecoverable => recreated: {
                    if (!options.read_only and try unfinishedCreation(pager, size))
                        break :recreated try initFresh(pager);
                    // Neither meta slot decoding at all (wrong magic/version/
                    // CRC from the start) means the bytes never had this
                    // format's shape, as opposed to having it and then
                    // failing the semantic/bounds checks — a real kvtree file
                    // torn or corrupted in place. Best-effort distinction:
                    // never destroys anything either way.
                    if (!looksLikeKvtree(pager)) return error.NotAKvtreeFile;
                    return error.Corrupt;
                },
                error.Storage => return error.Corrupt,
                error.OutOfMemory => return error.OutOfMemory,
            };
            pager.high_water = meta_rec.high_water;
        }

        return meta_rec;
    }

    /// `adopt` while other processes may be reading and committing.
    fn openShared(gpa: Allocator, pager: *Pager, sh: *Shared, options: Options) OpenError!format.Meta {
        // The usual case: a store somebody finished creating. Checked like
        // any other `open` does, on a version pinned meanwhile.
        var held: Shared.Held = .empty;
        defer held.deinit(gpa);
        while (try sh.pinNewest(gpa, pager, &held)) |m| {
            defer sh.unpin(m.txn_id, &held);
            const file_pages = try pager.fileSizePages();
            if (!core.highWaterOk(m.high_water, file_pages)) {
                // Too short for this version: damage, unless commits since
                // the pin gave back the end of the file (free pages of `m`,
                // which no reader of it needs). Then there is a newer one.
                const now = (try Shared.metas(pager))[0] orelse return error.Corrupt;
                if (now.txn_id == m.txn_id) return error.Corrupt;
                continue;
            }
            if (!try core.candidateValid(gpa, pager, m, file_pages)) return error.Corrupt;
            pager.high_water = m.high_water;
            return m;
        }
        // No meta at all: new, being created right now, cut short, or not a
        // store. Nobody can be reading it, and creating is a write.
        if (!try if (options.read_only) sh.awaitWriter() else sh.lockWriter(.wait)) return error.Locked;
        defer sh.unlockWriter();
        return adopt(gpa, pager, try pager.store.size(pager.handle), options);
    }

    /// The `std.Io` the storage's calls block in, if it has one (`FsStorage`
    /// does) — what a caller's `Lock` around this `Db` should wait through.
    pub fn io(self: *const Db) ?std.Io {
        return self.pager.store.io;
    }

    pub fn close(self: *Db) void {
        self.commit_scratch.deinit();
        self.pager.store.close(self.pager.handle);
        if (self.shared) |*sh| sh.leave();
        if (self.lock_file) |lh| self.pager.store.close(lh);
        self.gpa.free(self.lock_path);
        self.open_snapshots.deinit(self.gpa);
        self.gpa.free(self.path);
        self.* = undefined;
    }

    /// True iff at least one meta slot structurally decodes (magic, version,
    /// geometry and CRC all hold) — i.e. this file was plausibly written by
    /// this format at some point, even if `recover` then rejects both
    /// candidates as torn/out-of-bounds. False means the bytes never had
    /// kvtree's shape at all. Best-effort only (a `Storage` error while
    /// re-reading just falls through to false) — used solely to pick which
    /// already-failing open error to report, never to accept anything.
    fn looksLikeKvtree(pager: *Pager) bool {
        var buf: [page_size]u8 = undefined;
        for ([_]format.PageId{ format.meta_page_a, format.meta_page_b }) |pid| {
            pager.readPage(pid, &buf) catch continue;
            if (format.Meta.decode(&buf) != null) return true;
        }
        return false;
    }

    /// True iff the file can only be what a crash left of `initFresh`: at most
    /// its three pages, every byte either zero (never arrived) or the byte
    /// `initFresh` writes there. Such a file holds no entry, so a new store
    /// loses nothing: a committed entry is a non-zero count and cells in page 2,
    /// or pages past it. The metas are written after page 2 is durable, so a
    /// file shorter than three pages with a byte of a meta was cut, not left.
    fn unfinishedCreation(pager: *Pager, size: u64) OpenError!bool {
        if (size > 3 * page_size) return false;
        var image: [page_size]u8 = undefined;
        var buf: [page_size]u8 = undefined;
        var off: u64 = 0;
        while (off < size) : (off += page_size) {
            const pid: format.PageId = @intCast(off / page_size);
            if (pid == format.first_data_page) format.encodeEmptyLeaf(&image) else fresh_meta.encode(&image);
            const n: usize = @intCast(@min(page_size, size - off));
            try pager.store.preadFull(pager.handle, buf[0..n], off);
            for (buf[0..n], image[0..n]) |got, want| {
                if (got == 0) continue;
                if (got != want or (pid != format.first_data_page and size < 3 * page_size)) return false;
            }
        }
        return true;
    }

    /// The meta both slots of a new store hold.
    const fresh_meta: format.Meta = .{
        .txn_id = 0,
        .root = format.first_data_page,
        .free_root = 0,
        .free_count = 0,
        .high_water = format.first_data_page + 1,
    };

    /// Mechanical fresh-store init: an empty-leaf root at page 2, both meta
    /// slots pointing at it (txn_id 0), all durable. Not the Fable core — no
    /// prior committed state exists to be atomic against. The root is synced
    /// before the metas are written (`unfinishedCreation` relies on it).
    fn initFresh(pager: *Pager) OpenError!format.Meta {
        var page: [page_size]u8 = undefined;
        format.encodeEmptyLeaf(&page);
        try pager.writePage(format.first_data_page, &page);
        try pager.sync();
        const m = fresh_meta;
        m.encode(&page);
        try pager.writePage(format.meta_page_a, &page);
        try pager.writePage(format.meta_page_b, &page);
        try pager.sync();
        try pager.syncDir();
        pager.high_water = m.high_water;
        return m;
    }

    // ── point reads (mechanical: descend the committed tree) ────────────────

    /// Look up `key` in the newest committed version. Caller frees the result.
    ///
    /// With `.shared` that is the newest version any process has committed as
    /// of this call, pinned for its length: many reads that belong together
    /// are cheaper, and consistent, in a `Snapshot`.
    pub fn get(self: *Db, gpa: Allocator, key: []const u8) GetError!?[]u8 {
        if (self.shared == null) return lookup(&self.pager, self.meta_rec.root, gpa, key);
        const v = try self.pinNewest();
        defer self.releaseSnapshot(v.txn_id);
        return lookup(&self.pager, v.root, gpa, key);
    }

    /// Look up `key` in the newest committed version **without copying the
    /// value**: the result points into the leaf page the store lends
    /// (`kv.Storage.preadRef` -- in practice a `pagecache` in front of the
    /// backend). Nothing is allocated. Hand it back with `ValueRef.release`.
    ///
    /// The bytes are the value as of this call, and they stay those bytes
    /// until released -- a commit that rewrites the key, or recycles the
    /// page, does not reach them: a lending store parks a borrowed page's old
    /// bytes for the borrower (pagecache F3). Hold it briefly all the same: a
    /// borrowed page cannot be evicted.
    ///
    /// `error.CannotLend` from a store that holds no bytes to lend, and for a
    /// value larger than a page, which lives in overflow pages and is not one
    /// run of bytes anywhere (`get` reads it). A value that fits a page is
    /// never stored that way, so whether a key lends depends only on its
    /// value's size, never on the store's history. There is
    /// deliberately no silent fall-back to `get`: the caller chose this call
    /// to avoid the copy and the allocation, and a fall-back would make
    /// "did it?" unanswerable -- the same rule `preadRef` itself keeps.
    ///
    /// **During a commit.** `get`, `getRef`, `snapshot` and `cursor` may be
    /// called while a `Txn.commit` of this `Db` is parked in its storage I/O
    /// -- another fiber on the owner thread, over a `Storage` that suspends
    /// (for `pagecache`, see its "fiber-reentrant" note). They read the last
    /// committed version: `meta_rec` changes only when the commit returns,
    /// and a commit writes only pages the committed tree does not reach. One
    /// rule for the caller: a `get`/`getRef` that is itself parked must end
    /// before the NEXT commit begins. That commit may recycle the pages the
    /// one before it freed, which are this read's tree; a `snapshot` or
    /// `cursor` pins its version and is exempt. The web-server consumer's `Serial` keeps the rule
    /// by running such reads on the owner fiber, which starts every commit.
    pub fn getRef(self: *Db, key: []const u8) GetRefError!?ValueRef {
        if (!self.pager.store.canLend()) return error.CannotLend;
        if (self.shared == null) return lookupRef(&self.pager, self.meta_rec.root, key);
        return self.lendPinned(try self.pinNewest(), key);
    }

    /// `lookupRef` in a version this call has pinned; the pin goes with the
    /// value, or now when there is none.
    fn lendPinned(self: *Db, v: Version, key: []const u8) GetRefError!?ValueRef {
        errdefer self.releaseSnapshot(v.txn_id);
        var ref = try lookupRef(&self.pager, v.root, key) orelse {
            self.releaseSnapshot(v.txn_id);
            return null;
        };
        ref.pin = .{ .db = self, .txn_id = v.txn_id };
        return ref;
    }

    /// A cursor over the newest committed version (ordered iteration / scan).
    /// It PINS that version against the reclaim gate for its whole lifetime,
    /// exactly as `snapshot` does, and releases the pin in `Cursor.deinit`.
    ///
    /// The pin is not a convenience — it is required for memory safety. A
    /// cursor keeps a *copy* of each page on its descent path but only the
    /// page IDS of the subtrees it has not reached yet, and re-reads them
    /// lazily in `next`. Without a pin, `oldestReader` reports "no reader",
    /// so a commit two versions on recycles the very pages the cursor is
    /// still going to follow: the scan then walks into whatever replaced
    /// them. This was reachable in the *single-writer* model — the commits
    /// need only be the cursor holder's own, between two `next` calls — and
    /// it was not a stale-but-consistent read: a page recycled as a freelist
    /// chain page has an entry count where a node's kind byte belongs.
    ///
    /// Note the cost this makes explicit: a long-lived cursor holds back page
    /// reclamation for as long as it is open, so close it promptly. The same
    /// holds for a `Snapshot`; and while one is open every page the writer
    /// frees stays on the freelist, which each commit then reads and each page
    /// allocation scans, so a long-lived reader under a steady write load costs
    /// time per commit that grows with the commits made since (and the file
    /// grows too). Not measured; the remedy is a short-lived reader.
    pub fn cursor(self: *Db) GetError!Cursor {
        const v = try self.pinNewest();
        errdefer self.releaseSnapshot(v.txn_id);
        var c = try Cursor.init(self.gpa, &self.pager, v.root);
        c.pin = .{ .db = self, .txn_id = v.txn_id };
        return c;
    }

    // ── transactions ─────────────────────────────────────────────────────────

    /// Begin a read-write transaction: buffer put/del, then `commit` (atomic,
    /// via the Fable core) or `rollback`. Single-writer — one RW txn at a
    /// time, enforced: `error.TxnInProgress` if a previous `Txn` from this
    /// `Db` has not yet been consumed or is just being begun by another fiber,
    /// `error.CommitFailed` if this `Db` is
    /// poisoned (see `Db.poisoned`) — in both cases nothing was opened or
    /// touched.
    ///
    /// With `.shared` it first waits, blocking the calling thread, until no
    /// other `Db` on this store has a write transaction open, in this process
    /// or any other (`tryBegin` does not wait), and builds on the newest
    /// version there is then. Nothing detects a deadlock: a thread that holds
    /// a transaction of one `Db` and calls `begin` on another `Db` of the same
    /// store waits for itself. `error.Storage` and `error.Corrupt` come only
    /// from there: nothing was opened.
    pub fn begin(self: *Db) BeginError!Txn {
        return self.beginWrite(.wait) catch |e| switch (e) {
            // Only a backend that cannot wait answers so.
            error.Locked => error.Storage,
            else => |x| x,
        };
    }

    pub const BeginError = Allocator.Error || error{ CommitFailed, TxnInProgress, ReadOnly, Storage, Corrupt };

    /// `begin`, but `error.Locked` at once when another `Db` has a write
    /// transaction open. The same as `begin` unless the store is `.shared`.
    pub fn tryBegin(self: *Db) (BeginError || error{Locked})!Txn {
        return self.beginWrite(.no_wait);
    }

    fn beginWrite(self: *Db, wait: kv.Storage.LockWait) (BeginError || error{Locked})!Txn {
        if (self.read_only) return error.ReadOnly;
        if (self.poisoned) return error.CommitFailed;
        if (self.in_txn or self.beginning) return error.TxnInProgress;
        if (self.shared) |*sh| {
            self.beginning = true;
            defer self.beginning = false;
            if (!(sh.lockWriter(wait) catch |e| return beginError(e))) return error.Locked;
            errdefer sh.unlockWriter();
            // No commit is under way, so the newest meta is the base whether
            // or not its writer lived to see it durable (`Txn.commit`).
            const m = (Shared.metas(&self.pager) catch |e| return beginError(e))[0] orelse return error.Corrupt;
            const file_pages = self.pager.fileSizePages() catch |e| return beginError(e);
            if (!core.highWaterOk(m.high_water, file_pages)) return error.Corrupt;
            self.pager.high_water = m.high_water;
            self.pager.file_pages = file_pages;
            self.meta_rec = m;
        }
        self.in_txn = true;
        return .{
            .db = self,
            .base = self.meta_rec,
            .changes = .{},
            .arena = std.heap.ArenaAllocator.init(self.gpa),
            .buckets = .empty,
        };
    }

    fn beginError(e: shared_mod.Error) BeginError {
        return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.Corrupt => error.Corrupt,
            else => error.Storage,
        };
    }

    /// Convenience autocommit put (a one-op transaction).
    pub fn put(self: *Db, key: []const u8, val: []const u8) (CommitError || Allocator.Error)!void {
        var txn = try self.begin();
        txn.put(key, val) catch |e| {
            txn.rollback();
            return e;
        };
        // commit() consumes the txn on both outcomes — no rollback after it.
        try txn.commit();
    }

    /// Convenience autocommit delete.
    pub fn del(self: *Db, key: []const u8) (CommitError || Allocator.Error)!void {
        var txn = try self.begin();
        txn.del(key) catch |e| {
            txn.rollback();
            return e;
        };
        try txn.commit();
    }

    // ── snapshots (MVCC readers) ─────────────────────────────────────────────

    /// Pin the current committed version for repeatable reads. The pinned root
    /// stays readable even as the writer commits newer versions — its pages are
    /// protected from reuse by the reclaim gate until the snapshot is released.
    /// With `.shared` that is every process's writer.
    pub fn snapshot(self: *Db) GetError!Snapshot {
        const v = try self.pinNewest();
        return .{ .db = self, .root = v.root, .txn_id = v.txn_id };
    }

    const Version = struct { root: PageId, txn_id: u64 };

    /// The newest committed version, pinned until `releaseSnapshot`.
    fn pinNewest(self: *Db) GetError!Version {
        if (self.shared) |*sh| {
            const m = try sh.pinNewest(self.gpa, &self.pager, &self.open_snapshots) orelse return error.Corrupt;
            // What bounds a page id read from a node. Not under an open write
            // transaction: the pager's is then that commit's own, and no other
            // process can have moved the store on. Nor back from a newer one,
            // which another read had while this one was parked.
            if (!self.in_txn and m.txn_id >= self.meta_rec.txn_id) {
                self.pager.high_water = m.high_water;
                self.meta_rec = m;
            }
            return .{ .root = m.root, .txn_id = m.txn_id };
        }
        try self.open_snapshots.append(self.gpa, self.meta_rec.txn_id);
        return .{ .root = self.meta_rec.root, .txn_id = self.meta_rec.txn_id };
    }

    /// `Snapshot.copyTo` of the newest committed version, pinned for as long
    /// as the copy takes.
    pub fn copyTo(self: *Db, dest: kv.Storage, path: []const u8) CopyError!void {
        var snap = try self.snapshot();
        defer snap.release();
        return snap.copyTo(dest, path);
    }

    /// Lowest txn any open snapshot is pinned to, or "one past current" when
    /// none is open — the `oldest_reader_txn` the reclaim gate is fed.
    fn oldestReader(self: *const Db) u64 {
        var m: u64 = self.meta_rec.txn_id +| 1; // a forged `txn_id` of maxInt must not wrap
        for (self.open_snapshots.items) |t| m = @min(m, t);
        if (self.shared) |*sh| if (sh.oldestTrying()) |t| {
            m = @min(m, t);
        };
        return m;
    }

    fn releaseSnapshot(self: *Db, txn_id: u64) void {
        if (self.shared) |*sh| return sh.unpin(txn_id, &self.open_snapshots);
        for (self.open_snapshots.items, 0..) |t, i| {
            if (t == txn_id) {
                _ = self.open_snapshots.swapRemove(i);
                return;
            }
        }
    }
};

pub const Options = struct {
    /// Cross-process exclusion policy (default: on). See `LockPolicy`.
    lock: LockPolicy = .exclusive,
    /// Give the end of the file back once at least this many pages there are
    /// free and no open snapshot or cursor can still reach them: the high
    /// water drops in that commit and the file is truncated by the next one.
    /// 0 = never shrink (the file only ever grows, as previously).
    /// Only a free TAIL goes; free pages below a live one are reused by later
    /// commits but not given back (that would take moving live pages down).
    /// The default, 16 pages (64 KiB), keeps a store that breathes by a few
    /// pages per commit from truncating and regrowing its file every time.
    shrink_min_pages: u32 = 16,
    /// Open for reading only (bbolt's `ReadOnly`): a SHARED lock (see
    /// `open`), the data file opened read-only, `begin` -> `error.ReadOnly`.
    read_only: bool = false,
};

pub const LockPolicy = enum {
    /// Take and hold an exclusive advisory lock on `<path>.lock` for the
    /// whole lifetime of the `Db`. A second opener over the same store gets
    /// `error.Locked`. This is the default: kvtree's whole correctness case
    /// rests on being the sole writer of its COW meta pages, and two
    /// independent `Db`s over one file is not something the format survives.
    exclusive,
    /// Any number of processes at once, reading and writing, as LMDB and
    /// redb's `MultiWriter`. One write transaction is open at a time, in all
    /// of them together: `Db.begin` waits for it, `Db.tryBegin` does not.
    /// Readers wait for nobody and nobody waits for them. Every `get`,
    /// `getRef`, `cursor` and `snapshot` on a `Db` sees the newest version
    /// committed by anyone; a `Snapshot` (or cursor) keeps its version while
    /// others commit, and its pages out of their reach -- so one held for long
    /// makes the file grow, whichever process holds it.
    ///
    /// Excludes `.exclusive` openers of either kind, both ways
    /// (`error.Locked`). A process that dies leaves nothing behind to clean
    /// up. Needs a backend with byte locks, `kv.FsStorage` on Linux and a
    /// local filesystem, and none that caches pages (`pagecache`): others
    /// answer `error.LockUnsupported`. Do not use a `Db` across `fork`. The start
    /// of `<path>.lock` holds the table of readers (16 KiB); a read-only
    /// opener that may not write it still works, with slower reads.
    ///
    /// Waiting for another `Db` blocks the thread, not the fiber: over a
    /// `Storage` that suspends, two fibers of one thread do not `open` the
    /// same store at the same time, nor `begin` on two of its `Db`s.
    ///
    /// When the newest version is damaged, `open` answers `error.Corrupt`
    /// and does not fall back to the one before it, as other processes may be
    /// on it: open the store `.exclusive` to go back.
    shared,
    /// No locking at all. For a pure in-memory `Storage`, for a caller that
    /// already has its own exclusion (e.g. a single `Store` that itself
    /// serializes access to a shard), or where the backend cannot support
    /// locking at all. Choosing this is choosing to be the sole writer by
    /// construction.
    none,
};

// ── Txn ──────────────────────────────────────────────────────────────────────

/// A transaction's buffered puts and deletes of one tree, in call order, with a
/// lazily built index of the latest change per key: a lookup in a log of more
/// than `linear_max` entries goes through it (n puts then n gets in one
/// transaction is O(n), not O(n^2)); a short log is scanned from the end, as
/// before. Keys are slices into the transaction's arena. The index is plain
/// scratch: an allocation failure while building it falls back to the scan.
const ChangeLog = struct {
    list: std.ArrayList(core.Change) = .empty,
    /// key -> position in `list` of its LATEST change, for `list[0..indexed]`.
    index: keyedhash.StringMap(usize) = .empty,
    indexed: usize = 0,

    const linear_max = 16;

    fn append(self: *ChangeLog, gpa: Allocator, c: core.Change) Allocator.Error!void {
        try self.list.append(gpa, c);
    }

    fn clearRetainingCapacity(self: *ChangeLog) void {
        self.list.clearRetainingCapacity();
        self.index.clearRetainingCapacity();
        self.indexed = 0;
    }

    fn deinit(self: *ChangeLog, gpa: Allocator) void {
        self.list.deinit(gpa);
        self.index.deinit(gpa);
    }

    fn keyOf(c: core.Change) []const u8 {
        return switch (c) {
            .put => |p| p.key,
            .del => |k| k,
        };
    }

    /// The latest buffered change of `key`, or null. The pointer is good until
    /// the next `append`.
    fn latest(self: *ChangeLog, gpa: Allocator, key: []const u8) ?*const core.Change {
        const items = self.list.items;
        if (items.len > linear_max and self.syncIndex(gpa)) {
            const i = self.index.get(key) orelse return null;
            return &items[i];
        }
        var i = items.len;
        while (i > 0) {
            i -= 1;
            if (std.mem.eql(u8, keyOf(items[i]), key)) return &items[i];
        }
        return null;
    }

    /// Bring the index up to `list.len`; false when it could not (out of memory).
    fn syncIndex(self: *ChangeLog, gpa: Allocator) bool {
        while (self.indexed < self.list.items.len) : (self.indexed += 1) {
            self.index.put(gpa, keyOf(self.list.items[self.indexed]), self.indexed) catch return false;
        }
        return true;
    }
};

pub const Txn = struct {
    db: *Db,
    base: format.Meta,
    /// Buffered mutations (last-writer-wins per key is resolved at commit).
    changes: ChangeLog,
    /// Owns the buffered keys/values until commit or rollback.
    arena: std.heap.ArenaAllocator,
    /// Every bucket this transaction has opened, created or deleted; a
    /// `Bucket` is an index into it. Empty unless buckets are used.
    buckets: std.ArrayList(BucketState),

    /// Buffer a put. `error.EntryTooLarge` at once for an entry no leaf can
    /// hold even with the value in overflow pages (a key of about 4 KiB, or a
    /// value above 2 GiB), instead of at `commit`, which would fail the whole
    /// batch.
    pub fn put(self: *Txn, key: []const u8, val: []const u8) (Allocator.Error || error{EntryTooLarge})!void {
        if (!format.fitsEntry(key.len, val.len)) return error.EntryTooLarge;
        const a = self.arena.allocator();
        try self.changes.append(self.db.gpa, .{
            .put = .{ .key = try a.dupe(u8, key), .val = try a.dupe(u8, val) },
        });
    }

    pub fn del(self: *Txn, key: []const u8) Allocator.Error!void {
        const a = self.arena.allocator();
        try self.changes.append(self.db.gpa, .{ .del = try a.dupe(u8, key) });
    }

    /// Read within the transaction: buffered changes shadow the base tree.
    pub fn get(self: *Txn, gpa: Allocator, key: []const u8) GetError!?[]u8 {
        // Latest buffered change for this key wins.
        if (self.changes.latest(self.db.gpa, key)) |c| switch (c.*) {
            .put => |p| return try gpa.dupe(u8, p.val),
            .del => return null,
        };
        return lookup(&self.db.pager, self.base.root, gpa, key);
    }

    /// `get` without the copy: a buffered change is lent straight from the
    /// transaction's arena, anything else from the base tree exactly as
    /// `Db.getRef` lends it. Release it before the txn is consumed -- a
    /// buffered value dies with the arena at `commit`/`rollback`. The same
    /// `error.CannotLend` rule as `Db.getRef`, for a buffered key too, so
    /// whether a call borrows never depends on what the batch holds.
    pub fn getRef(self: *Txn, key: []const u8) GetRefError!?ValueRef {
        if (!self.db.pager.store.canLend()) return error.CannotLend;
        if (self.changes.latest(self.db.gpa, key)) |c| switch (c.*) {
            .put => |p| return .{ .bytes = p.val, .pager = &self.db.pager, .ref = null },
            .del => return null,
        };
        if (self.db.shared) |*sh| {
            // The base cannot go while this transaction is open; the pin is
            // for a borrow that outlives it.
            const db = self.db;
            try sh.pin(db.gpa, self.base.txn_id, &db.open_snapshots);
            return db.lendPinned(.{ .root = self.base.root, .txn_id = self.base.txn_id }, key);
        }
        return lookupRef(&self.db.pager, self.base.root, key);
    }

    /// Commit atomically (via `core.commit`). CONSUMES the transaction on
    /// BOTH outcomes: after a failed commit the txn is already torn down —
    /// do not call `rollback` on it. The store is always left on *some*
    /// committed version, never a torn one; but on `error.CommitFailed` it is
    /// indeterminate WHICH — this transaction may still be durable and get
    /// adopted by the next `recover`. Do not retry on this `Db`; close and
    /// reopen. See `CommitError.CommitFailed` for the full argument.
    pub fn commit(self: *Txn) CommitError!void {
        defer self.consume();
        const tree = try self.treeOf(root_parent);
        const db = self.db;
        // This commit may reuse the pages the base's commit freed: pages of
        // the version before the base. That is safe once the base is durable,
        // and whoever committed it may have been killed before its fsync #2.
        if (!tree.isEmpty() and db.synced_txn != self.base.txn_id) {
            db.pager.sync() catch {
                // A second try would report success over pages the first one
                // may have dropped.
                db.poisoned = true;
                return error.CommitFailed;
            };
            db.synced_txn = self.base.txn_id;
        }
        var oldest = db.oldestReader();
        if (db.shared) |*sh| {
            if (sh.oldestPin(self.base.txn_id) catch return error.Storage) |t| oldest = @min(oldest, t);
        }
        const new_meta = core.commit(
            &self.db.commit_scratch,
            &self.db.pager,
            self.base,
            tree,
            oldest,
            self.db.shrink_min_pages,
            if (db.shared) |*sh| sh else null,
        ) catch |e| {
            // CommitFailed means the outcome is indeterminate (see the error's
            // doc): `meta_rec` may already be stale relative to the file.
            // Refuse every further transaction on this `Db` rather than let a
            // caller that ignores the "close and reopen" contract retry on a
            // base the durable state may no longer agree with.
            if (e == error.CommitFailed) self.db.poisoned = true;
            return e;
        };
        self.db.meta_rec = new_meta;
        self.db.synced_txn = new_meta.txn_id;
    }

    pub fn rollback(self: *Txn) void {
        self.consume();
    }

    fn consume(self: *Txn) void {
        self.db.in_txn = false;
        if (self.db.shared) |*sh| sh.unlockWriter();
        for (self.buckets.items) |*b| b.changes.deinit(self.db.gpa);
        self.buckets.deinit(self.db.gpa);
        self.arena.deinit();
        self.changes.deinit(self.db.gpa);
        self.* = undefined;
    }

    // ── buckets ──────────────────────────────────────────────────────────

    /// The top-level bucket `name`, or null when there is none.
    pub fn bucket(self: *Txn, name: []const u8) BucketError!?Bucket {
        return self.openIn(root_parent, name);
    }

    /// Create the top-level bucket `name`: `error.BucketExists` when it is
    /// there already, `error.IncompatibleValue` when `name` is a plain key.
    pub fn createBucket(self: *Txn, name: []const u8) BucketError!Bucket {
        return self.createIn(root_parent, name, false);
    }

    /// `bucket`, or `createBucket` when there is none.
    pub fn createBucketIfNotExists(self: *Txn, name: []const u8) BucketError!Bucket {
        return self.createIn(root_parent, name, true);
    }

    /// Delete the top-level bucket `name` with everything in it, nested
    /// buckets included; `error.BucketNotFound` when there is none.
    pub fn deleteBucket(self: *Txn, name: []const u8) BucketError!void {
        return self.deleteIn(root_parent, name);
    }

    /// The tree a parent's buffered work goes to: the store's own (`root_parent`)
    /// or a bucket's.
    fn changesOf(self: *Txn, parent: u32) *ChangeLog {
        return if (parent == root_parent) &self.changes else &self.buckets.items[parent].changes;
    }

    /// The parent's tree in the base version, or null when it has none (a
    /// bucket new in this transaction, or deleted and created again).
    fn baseRootOf(self: *Txn, parent: u32) ?PageId {
        return if (parent == root_parent) self.base.root else self.buckets.items[parent].base_root;
    }

    /// A bucket this transaction can still use (or `root_parent`).
    fn live(self: *Txn, idx: u32) BucketError!void {
        if (idx == root_parent) return;
        const b = &self.buckets.items[idx];
        if (b.deleted or b.dead) return error.BucketNotFound;
    }

    fn checkName(name: []const u8) BucketError!void {
        if (name.len == 0 or !format.fitsInline(name.len, format.bucket_hdr_len)) return error.InvalidBucketName;
    }

    /// The entry for `name` under `parent` that is not dead, if any.
    fn findState(self: *Txn, parent: u32, name: []const u8) ?u32 {
        for (self.buckets.items, 0..) |*b, i| {
            if (b.parent == parent and !b.dead and std.mem.eql(u8, b.name, name)) return @intCast(i);
        }
        return null;
    }

    /// Did this transaction buffer a plain put or delete of `key` in `parent`?
    fn hasPlainChange(self: *Txn, parent: u32, key: []const u8) bool {
        return self.changesOf(parent).latest(self.db.gpa, key) != null;
    }

    fn addState(self: *Txn, parent: u32, name: []const u8, base_root: ?PageId, seq: u64) BucketError!u32 {
        const owned = try self.arena.allocator().dupe(u8, name);
        try self.buckets.append(self.db.gpa, .{
            .parent = parent,
            .name = owned,
            .base_root = base_root,
            .base_seq = seq,
            .seq = seq,
            .changes = .{},
        });
        return @intCast(self.buckets.items.len - 1);
    }

    /// Nesting level of a bucket created or opened under `parent` (a
    /// top-level bucket is 1).
    fn levelUnder(self: *Txn, parent: u32) usize {
        var level: usize = 1;
        var p = parent;
        while (p != root_parent) : (p = self.buckets.items[p].parent) level += 1;
        return level;
    }

    fn openIn(self: *Txn, parent: u32, name: []const u8) BucketError!?Bucket {
        try self.live(parent);
        try checkName(name);
        if (self.findState(parent, name)) |i| {
            if (self.buckets.items[i].deleted) return null;
            return .{ .txn = self, .idx = i };
        }
        const root = self.baseRootOf(parent) orelse return null;
        switch (try lookupCell(&self.db.pager, root, name)) {
            .bucket => |hdr| {
                // No call of this API makes a bucket this deep; a file that has
                // one is rot. Checked only once the bucket is found: a missing
                // name under a legal level-16 bucket is null, not Corrupt.
                if (self.levelUnder(parent) > max_bucket_depth) return error.Corrupt;
                return .{ .txn = self, .idx = try self.addState(parent, name, hdr.root, hdr.seq) };
            },
            .none, .plain => return null,
        }
    }

    fn createIn(self: *Txn, parent: u32, name: []const u8, if_not_exists: bool) BucketError!Bucket {
        try self.live(parent);
        try checkName(name);
        if (self.levelUnder(parent) > max_bucket_depth) return error.BucketTooDeep;
        if (self.findState(parent, name)) |i| {
            const b = &self.buckets.items[i];
            if (!b.deleted) {
                if (if_not_exists) return .{ .txn = self, .idx = i };
                return error.BucketExists;
            }
            // Deleted in this transaction and created again: an empty bucket,
            // and the tree it had goes at commit.
            if (b.base_root) |r| b.drop = r;
            b.base_root = null;
            b.deleted = false;
            b.base_seq = 0;
            b.seq = 0;
            b.changes.clearRetainingCapacity();
            return .{ .txn = self, .idx = i };
        }
        if (self.hasPlainChange(parent, name)) return error.IncompatibleValue;
        if (self.baseRootOf(parent)) |root| switch (try lookupCell(&self.db.pager, root, name)) {
            .bucket => |hdr| {
                const i = try self.addState(parent, name, hdr.root, hdr.seq);
                if (if_not_exists) return .{ .txn = self, .idx = i };
                return error.BucketExists;
            },
            .plain => return error.IncompatibleValue,
            .none => {},
        };
        return .{ .txn = self, .idx = try self.addState(parent, name, null, 0) };
    }

    fn deleteIn(self: *Txn, parent: u32, name: []const u8) BucketError!void {
        const b = (try self.openIn(parent, name)) orelse return error.BucketNotFound;
        const st = &self.buckets.items[b.idx];
        st.deleted = true;
        st.changes.clearRetainingCapacity();
        // Everything below it goes with it, for good: a handle to a nested
        // bucket now reports `BucketNotFound`, and a bucket of the same name
        // created later is a new one.
        var changed = true;
        while (changed) {
            changed = false;
            for (self.buckets.items) |*x| {
                if (x.dead or x.parent == root_parent) continue;
                const up = &self.buckets.items[x.parent];
                if ((x.parent == b.idx or up.dead) and !x.dead) {
                    x.dead = true;
                    x.changes.clearRetainingCapacity();
                    changed = true;
                }
            }
        }
    }

    /// The commit's view of `parent`'s tree: its buffered changes and the
    /// buckets in it that changed, recursively.
    fn treeOf(self: *Txn, parent: u32) Allocator.Error!core.Tree {
        const a = self.arena.allocator();
        var subs: std.ArrayList(core.Sub) = .empty;
        for (self.buckets.items, 0..) |*b, i| {
            if (b.parent != parent or b.dead) continue;
            if (b.deleted) {
                // Gone: whatever tree it had in the base (or had before it
                // was deleted, created again and deleted once more) is freed.
                // One created and deleted here never existed.
                const old = b.base_root orelse b.drop orelse continue;
                try subs.append(a, .{ .name = b.name, .drop = old });
                continue;
            }
            const sub_tree = try self.treeOf(@intCast(i));
            const changed = b.base_root == null or b.drop != null or b.seq != b.base_seq or
                sub_tree.changes.len != 0 or sub_tree.subs.len != 0;
            if (!changed) continue;
            try subs.append(a, .{
                .name = b.name,
                .drop = b.drop,
                .keep = .{ .base_root = b.base_root, .seq = b.seq, .tree = sub_tree },
            });
        }
        return .{ .changes = self.changesOf(parent).list.items, .subs = subs.items };
    }
};

/// The parent index of a top-level bucket.
const root_parent = std.math.maxInt(u32);

/// One bucket a `Txn` has touched.
const BucketState = struct {
    /// Index of the enclosing bucket in `Txn.buckets`, or `root_parent`.
    parent: u32,
    /// Owned by the txn's arena.
    name: []const u8,
    /// Its tree in the base version; null when it has none (created in this
    /// transaction, or deleted and created again).
    base_root: ?PageId,
    /// A tree of this name the commit frees whole: the bucket was deleted
    /// and created again in this transaction.
    drop: ?PageId = null,
    base_seq: u64,
    seq: u64,
    /// Deleted in this transaction; `createBucket` may bring the name back.
    deleted: bool = false,
    /// A bucket above it was deleted: gone for good, invisible to lookups.
    dead: bool = false,
    /// Its buffered puts and deletes.
    changes: ChangeLog,
};

/// A bucket inside a read-write `Txn` (bbolt's `*Bucket` in an `Update`): a
/// named, nested key space with keys, values and buckets of its own. Valid
/// until the transaction is consumed; after `deleteBucket` of it or of a
/// bucket above it, every call is `error.BucketNotFound`.
///
/// Writes are buffered like `Txn.put`'s and reach the file only through
/// `Txn.commit`, atomically with everything else in the transaction. A plain
/// `put`/`del` of a key that is a bucket in the base version is refused by
/// that commit (`error.IncompatibleValue`), not here: finding it out now
/// would cost every buffered write a read.
pub const Bucket = struct {
    txn: *Txn,
    idx: u32,

    fn state(self: Bucket) BucketError!*BucketState {
        try self.txn.live(self.idx);
        return &self.txn.buckets.items[self.idx];
    }

    pub fn put(self: Bucket, key: []const u8, val: []const u8) BucketError!void {
        if (!format.fitsEntry(key.len, val.len)) return error.EntryTooLarge;
        const st = try self.state();
        const a = self.txn.arena.allocator();
        try st.changes.append(self.txn.db.gpa, .{ .put = .{ .key = try a.dupe(u8, key), .val = try a.dupe(u8, val) } });
    }

    pub fn del(self: Bucket, key: []const u8) BucketError!void {
        const st = try self.state();
        try st.changes.append(self.txn.db.gpa, .{ .del = try self.txn.arena.allocator().dupe(u8, key) });
    }

    /// A key's value as this transaction sees it; null for a key that is
    /// absent or a bucket.
    pub fn get(self: Bucket, gpa: Allocator, key: []const u8) BucketError!?[]u8 {
        const st = try self.state();
        if (st.changes.latest(self.txn.db.gpa, key)) |c| switch (c.*) {
            .put => |p| return try gpa.dupe(u8, p.val),
            .del => return null,
        };
        const root = st.base_root orelse return null;
        return lookup(&self.txn.db.pager, root, gpa, key);
    }

    pub fn bucket(self: Bucket, name: []const u8) BucketError!?Bucket {
        return self.txn.openIn(self.idx, name);
    }

    pub fn createBucket(self: Bucket, name: []const u8) BucketError!Bucket {
        return self.txn.createIn(self.idx, name, false);
    }

    pub fn createBucketIfNotExists(self: Bucket, name: []const u8) BucketError!Bucket {
        return self.txn.createIn(self.idx, name, true);
    }

    pub fn deleteBucket(self: Bucket, name: []const u8) BucketError!void {
        return self.txn.deleteIn(self.idx, name);
    }

    /// The bucket's sequence number (bbolt's `Sequence`); 0 for a new one.
    pub fn sequence(self: Bucket) BucketError!u64 {
        return (try self.state()).seq;
    }

    pub fn setSequence(self: Bucket, v: u64) BucketError!void {
        (try self.state()).seq = v;
    }

    /// Increment the sequence and return the new value (bbolt's
    /// `NextSequence`): an id per record that commits with it.
    pub fn nextSequence(self: Bucket) BucketError!u64 {
        const st = try self.state();
        st.seq +%= 1;
        return st.seq;
    }
};

/// A bucket in a committed version, read through a `Snapshot` (bbolt's
/// `*Bucket` in a `View`). Valid while the snapshot is: the snapshot's pin is
/// what keeps the bucket's pages from being recycled.
pub const ReadBucket = struct {
    pager: *Pager,
    gpa: Allocator,
    root: PageId,
    seq: u64,

    /// Null for a key that is absent or a bucket.
    pub fn get(self: ReadBucket, gpa: Allocator, key: []const u8) GetError!?[]u8 {
        return lookup(self.pager, self.root, gpa, key);
    }

    /// `Db.getRef` inside the bucket.
    pub fn getRef(self: ReadBucket, key: []const u8) GetRefError!?ValueRef {
        if (!self.pager.store.canLend()) return error.CannotLend;
        return lookupRef(self.pager, self.root, key);
    }

    /// An ordered cursor over the bucket's keys (nested buckets yield
    /// `KV.bucket`). It holds no pin of its own: the snapshot's covers it.
    pub fn cursor(self: ReadBucket) Allocator.Error!Cursor {
        return Cursor.init(self.gpa, self.pager, self.root);
    }

    pub fn bucket(self: ReadBucket, name: []const u8) GetError!?ReadBucket {
        return readBucketIn(self.pager, self.gpa, self.root, name);
    }

    pub fn sequence(self: ReadBucket) u64 {
        return self.seq;
    }
};

fn readBucketIn(pager: *Pager, gpa: Allocator, root: PageId, name: []const u8) GetError!?ReadBucket {
    return switch (try lookupCell(pager, root, name)) {
        .bucket => |hdr| .{ .pager = pager, .gpa = gpa, .root = hdr.root, .seq = hdr.seq },
        .none, .plain => null,
    };
}

// ── Snapshot (read-only MVCC view) ───────────────────────────────────────────

pub const Snapshot = struct {
    db: *Db,
    root: PageId,
    txn_id: u64,
    /// Set by `release`, which is then a no-op: a second release must not
    /// drop the pin of another reader of the same version.
    released: bool = false,

    pub fn get(self: *Snapshot, gpa: Allocator, key: []const u8) GetError!?[]u8 {
        return lookup(&self.db.pager, self.root, gpa, key);
    }

    /// `Db.getRef` in this version: the value borrowed from the store, no
    /// copy. The snapshot's pin keeps its pages; release the ref before the
    /// snapshot.
    pub fn getRef(self: *Snapshot, key: []const u8) GetRefError!?ValueRef {
        if (!self.db.pager.store.canLend()) return error.CannotLend;
        return lookupRef(&self.db.pager, self.root, key);
    }

    pub fn cursor(self: *Snapshot) Allocator.Error!Cursor {
        return Cursor.init(self.db.gpa, &self.db.pager, self.root);
    }

    /// The top-level bucket `name` in this version, or null.
    pub fn bucket(self: *Snapshot, name: []const u8) GetError!?ReadBucket {
        return readBucketIn(&self.db.pager, self.db.gpa, self.root, name);
    }

    /// Write this version as a new store at `path` on `dest`. It is a backup
    /// that opens like any store, and a compaction: every node full, pages
    /// in key order, no free page anywhere -- so it is also how free pages
    /// BELOW live ones leave a store, which `shrink_min_pages` cannot do
    /// (bbolt's `Compact` is the same copy). The writer may commit
    /// meanwhile; the copy is this snapshot's version either way.
    ///
    /// Written to `<path>.copy`, synced, renamed over `path`, then the
    /// directory synced: a crash leaves `path` as it was -- absent, or the
    /// previous copy -- never a partial store (a stale `<path>.copy` may
    /// stay; the next copy truncates it). An existing `path` is replaced, so
    /// it must not be a store anything has open; `error.SamePath` refuses
    /// the one such case this can see, the store itself on the same
    /// `Storage`. Reads every live page once, writes the copy once; the
    /// source does not change.
    pub fn copyTo(self: *Snapshot, dest: kv.Storage, path: []const u8) CopyError!void {
        return copyVersion(self.db, self.root, dest, path);
    }

    /// Unpin the version. Releasing twice is harmless (the second call does
    /// nothing); using the snapshot or a cursor/bucket taken from it after
    /// `release` is not allowed, as before.
    pub fn release(self: *Snapshot) void {
        if (self.released) return;
        self.released = true;
        self.db.releaseSnapshot(self.txn_id);
    }
};

// ── read path: descend + ordered cursor (all mechanical) ─────────────────────

/// `Snapshot.copyTo`: the version at `root` of `db`, bulk-loaded into a temp
/// next to `path` and renamed into place.
fn copyVersion(db: *Db, root: PageId, dest: kv.Storage, path: []const u8) CopyError!void {
    if (dest.ctx == db.pager.store.ctx and std.mem.eql(u8, path, db.path)) return error.SamePath;
    const tmp_path = try db.gpa.print("{s}.copy", .{path});
    defer db.gpa.free(tmp_path);
    const h = try dest.open(tmp_path, .create_truncate);
    var renamed = false;
    defer {
        dest.close(h);
        if (!renamed) dest.delete(tmp_path) catch {};
    }
    var out = Pager.init(dest, h, 0);
    var loader = bulk.Loader.init(db.gpa, &out);
    defer loader.deinit();
    try copyTree(db, root, &loader, 0);
    loader.finish() catch |err| return switch (err) {
        error.EntryTooLarge => unreachable, // `finish` adds no entry
        else => |x| x,
    };
    try dest.rename(tmp_path, path);
    renamed = true;
    try dest.syncDir();
}

/// Every entry of the tree at `root` into `loader`, in key order; a bucket's
/// tree is loaded first, by a loader of its own over the same pages, and its
/// cell then refers to the new root.
fn copyTree(db: *Db, root: PageId, loader: *bulk.Loader, nest: usize) CopyError!void {
    // Bounds the recursion; a file this deep never opened (`core.recover`).
    if (nest > max_bucket_depth) return error.Corrupt;
    var cur = try Cursor.init(db.gpa, &db.pager, root);
    defer cur.deinit();
    try cur.first();
    while (try cur.next()) |e| {
        const added = if (e.bucket) blk: {
            const hdr = try cur.yieldedBucket();
            // On the heap: a `Loader` holds 32 levels of builders by value,
            // and one per nesting level on the stack is what bounded the
            // depth before.
            const sub = try db.gpa.create(bulk.Loader);
            defer db.gpa.destroy(sub);
            sub.* = loader.subtree();
            defer sub.deinit();
            try copyTree(db, hdr.root, sub, nest + 1);
            const sub_root = loader.adoptSubtree(sub) catch |err| break :blk err;
            break :blk loader.addBucket(e.key, .{ .root = sub_root, .seq = hdr.seq });
        } else loader.add(e.key, e.val);
        added catch |err| return switch (err) {
            // The source held this entry, so its pages are lying about it.
            error.EntryTooLarge => error.Corrupt,
            else => |x| x,
        };
    }
}

/// May `id` (read out of a node or a meta) name a node or overflow page? Every
/// page a version references lies in `[first_data_page, high_water)`.
fn nodeIdOk(pager: *const Pager, id: PageId) bool {
    return id >= format.first_data_page and id < pager.high_water;
}

/// Can a value of `len` bytes live in the overflow pages this store has? A
/// rotted length would otherwise ask the allocator for up to 2 GiB first.
fn ovfLenOk(pager: *const Pager, len: u32) bool {
    return format.ovfPages(len) <= pager.high_water;
}

/// `lookup` without the copy: the leaf page stays borrowed from the store and
/// the value points into it. The caller has checked `canLend`.
fn lookupRef(pager: *Pager, root: PageId, key: []const u8) GetRefError!?ValueRef {
    var id = root;
    var depth: usize = 0;
    while (true) : (depth += 1) {
        if (depth >= format.max_tree_depth or !nodeIdOk(pager, id)) return error.Corrupt;
        const ref = (try pager.readPageRef(id)) orelse return error.CannotLend;
        const bytes: *const [page_size]u8 = ref.bytes[0..page_size];
        switch (format.kindOf(bytes) orelse {
            pager.releasePageRef(ref);
            return error.Corrupt;
        }) {
            .branch => {
                defer pager.releasePageRef(ref);
                id = try format.Branch.init(bytes).childFor(key);
            },
            .leaf => {
                errdefer pager.releasePageRef(ref);
                const leaf = format.Leaf.init(bytes);
                const found = try leaf.search(key);
                if (!found.found or try leaf.isBucket(found.index)) {
                    pager.releasePageRef(ref);
                    return null;
                }
                if ((try leaf.ovfLen(found.index)) != null) return error.CannotLend; // errdefer releases
                return .{ .bytes = try leaf.valAt(found.index), .pager = pager, .ref = ref };
            },
        }
    }
}

/// Descend from `root` to the leaf that would hold `key` and return a copy of
/// its value, or null. No allocation beyond the returned value.
fn lookup(pager: *Pager, root: PageId, gpa: Allocator, key: []const u8) GetError!?[]u8 {
    var page: [page_size]u8 = undefined;
    var id = root;
    var depth: usize = 0;
    while (true) : (depth += 1) {
        // Bounded and range-checked at the point of use: `id` came out of a
        // page (the root of the meta, a branch's child), which can rot.
        if (depth >= format.max_tree_depth or !nodeIdOk(pager, id)) return error.Corrupt;
        // The descent only ever *reads* its pages, and holds exactly one at a
        // time, so it is the one tree path that can take the store's borrow
        // seam when there is one (a `pagecache` in front of the backend): a
        // resident page then costs no copy per level instead of a whole-page
        // `@memcpy` per level. Everything else here — the copy-on-write write
        // path — mutates its pages and so keeps its own copies; the cursor's
        // root-to-leaf frame stack borrows each page when the store can lend
        // (see `Cursor`).
        const ref = try pager.readPageRef(id);
        defer if (ref) |r| pager.releasePageRef(r);
        const bytes: *const [page_size]u8 = if (ref) |r| r.bytes[0..page_size] else blk: {
            try pager.readPage(id, &page);
            break :blk &page;
        };
        switch (format.kindOf(bytes) orelse return error.Corrupt) {
            .branch => id = try format.Branch.init(bytes).childFor(key),
            .leaf => {
                const leaf = format.Leaf.init(bytes);
                const s = try leaf.search(key);
                // A bucket is not a value: `get` of its name finds nothing,
                // as bbolt's `Get` does.
                if (!s.found or try leaf.isBucket(s.index)) return null;
                if (try leaf.ovfLen(s.index)) |len| {
                    if (!ovfLenOk(pager, len)) return error.Corrupt;
                    const out = try gpa.alloc(u8, len);
                    errdefer gpa.free(out);
                    try readOverflow(pager, try leaf.ovfFirst(s.index), out);
                    return out;
                }
                return try gpa.dupe(u8, try leaf.valAt(s.index));
            },
        }
    }
}

/// What a key is in the tree at `root`.
const Cell = union(enum) { none, plain, bucket: format.BucketHdr };

fn lookupCell(pager: *Pager, root: PageId, key: []const u8) (kv.Storage.Error || error{Corrupt})!Cell {
    var page: [page_size]u8 = undefined;
    var id = root;
    var depth: usize = 0;
    while (true) : (depth += 1) {
        if (depth >= format.max_tree_depth or !nodeIdOk(pager, id)) return error.Corrupt;
        try pager.readPage(id, &page);
        switch (format.kindOf(&page) orelse return error.Corrupt) {
            .branch => id = try format.Branch.init(&page).childFor(key),
            .leaf => {
                const leaf = format.Leaf.init(&page);
                const s = try leaf.search(key);
                if (!s.found) return .none;
                if (!(try leaf.isBucket(s.index))) return .plain;
                return .{ .bucket = try format.BucketHdr.decode(try leaf.valAt(s.index)) };
            },
        }
    }
}

/// Read the overflow value whose chain starts at `first` into `out` (exactly
/// its length). A page that is not an overflow page, or a chain that ends
/// early, is `error.Corrupt`: node and overflow pages carry no CRC, so the
/// kind byte and the `next` pointer are all there is to check.
fn readOverflow(pager: *Pager, first: PageId, out: []u8) (kv.Storage.Error || error{Corrupt})!void {
    var page: [page_size]u8 = undefined;
    var id = first;
    var done: usize = 0;
    while (done < out.len) {
        if (id < format.first_data_page or id >= pager.high_water) return error.Corrupt;
        try pager.readPage(id, &page);
        const next = format.overflowNext(&page) orelse return error.Corrupt;
        const take = @min(out.len - done, format.ovf_data);
        @memcpy(out[done..][0..take], format.overflowData(&page)[0..take]);
        done += take;
        id = next;
    }
}

/// Ordered cursor over a B-tree version, both directions. Holds a
/// root-to-leaf stack of pages — each one BORROWED from the store when it can
/// lend (`Storage.canLend`, a `pagecache` in front), else a copy; yielded `KV`
/// slices point into the leaf frame and are valid only until the cursor's next
/// method call — see `KV`'s doc (every positioning call invalidates them too,
/// same as `next()`/`prev()`). A borrowed page is handed back when its frame
/// is left or the cursor is deinitialized, so a `KV` kept past that reads a
/// page the store may already have reused: the rule is the same, its breach
/// is no longer benign.
///
/// **Position.** A cursor sits in a GAP between two adjacent keys (or before
/// the first, or after the last). `next` yields the key after the gap and
/// moves past it; `prev` yields the key before it and moves back over it. So a
/// `next` followed by a `prev` yields the same entry twice, the way Java's
/// `ListIterator` does — not bbolt's cursor, which stands ON an entry. At either
/// end the call yields null and the cursor stays where it is, so the other
/// direction still walks back. A cursor never positioned yields nothing.
///
/// **After an error** from `first`, `last`, `seek`, `seekAfter`, `next` or
/// `prev` (a storage fault, `Corrupt`, `OutOfMemory`) the cursor is unpositioned,
/// exactly as if it had never been positioned: `next`/`prev` yield null until
/// the next successful `first`/`last`/`seek`/`seekAfter`. It never keeps a
/// half-finished descent, so a retry or a loop that carries on is safe.
pub const Cursor = struct {
    gpa: Allocator,
    pager: *Pager,
    root: PageId,
    stack: std.ArrayList(Frame),
    /// Where an overflow value is assembled for `next`/`prev` to yield;
    /// reused, so a yielded value is valid until the next call, like an
    /// inline one.
    ovf_buf: std.ArrayList(u8) = .empty,
    /// Set when the cursor owns its reclaim-gate pin — i.e. it came straight
    /// from `Db.cursor`. A cursor over a `Snapshot` leaves this null, because
    /// the snapshot already holds the pin and releasing it twice would drop
    /// another reader's protection.
    pin: ?struct { db: *Db, txn_id: u64 } = null,

    const Frame = struct {
        /// The page's bytes when the store did not lend it (`ref == null`).
        page: [page_size]u8,
        /// The store's borrow of the page, when it lent one: no copy at all.
        /// A scan used to copy every page twice (into a frame, then the
        /// frame onto the stack) — 60 % of a resident scan (perf).
        ref: ?kv.Storage.Ref,
        id: PageId,
        /// For a branch: ordinal of the child we descended into. For a leaf:
        /// the gap — the number of its entries before the cursor.
        idx: u16,

        fn bytes(f: *const Frame) *const [page_size]u8 {
            return if (f.ref) |r| r.bytes[0..page_size] else &f.page;
        }
    };

    const Error = kv.Storage.Error || error{ Corrupt, OutOfMemory };

    fn init(gpa: Allocator, pager: *Pager, root: PageId) Allocator.Error!Cursor {
        return .{ .gpa = gpa, .pager = pager, .root = root, .stack = .empty };
    }

    pub fn deinit(self: *Cursor) void {
        self.dropFrames(0);
        if (self.pin) |p| p.db.releaseSnapshot(p.txn_id);
        self.stack.deinit(self.gpa);
        self.ovf_buf.deinit(self.gpa);
        // Not `undefined`: a second `deinit` is then a no-op instead of a
        // double free, and a double release of the pin is impossible.
        self.pin = null;
        self.stack = .empty;
        self.ovf_buf = .empty;
    }

    /// Position before the first (smallest) key. Like `seek`, this
    /// invalidates any `KV` still held from a previous `next()` — it reuses
    /// the same frame storage (`clearRetainingCapacity`), so a stale `KV`
    /// stays in-bounds and silently reads whatever this call wrote there,
    /// rather than crashing.
    pub fn first(self: *Cursor) Error!void {
        self.dropFrames(0);
        errdefer self.dropFrames(0);
        try self.descendLeftmost(self.root);
    }

    /// Position after the last (largest) key: `prev` then walks the keys in
    /// descending order.
    pub fn last(self: *Cursor) Error!void {
        self.dropFrames(0);
        errdefer self.dropFrames(0);
        try self.descendRightmost(self.root);
    }

    /// Position before the first key >= `key`: `next` yields it (range-scan
    /// start), `prev` the largest key < `key`.
    pub fn seek(self: *Cursor, key: []const u8) Error!void {
        return self.seekGap(key, false);
    }

    /// Position after the last key <= `key`: `prev` yields it (a reverse
    /// scan from `key` down, `key` included), `next` the smallest key > `key`.
    pub fn seekAfter(self: *Cursor, key: []const u8) Error!void {
        return self.seekGap(key, true);
    }

    fn seekGap(self: *Cursor, key: []const u8, after: bool) Error!void {
        self.dropFrames(0);
        errdefer self.dropFrames(0);
        var id = self.root;
        while (true) {
            const frame, const kind = try self.pushFrame(id);
            switch (kind) {
                .branch => {
                    // The child that holds `key`'s place: every key left of
                    // it is < `key`, every key right of it is > `key`.
                    const br = format.Branch.init(frame.bytes());
                    const ci = try br.childIndexFor(key);
                    frame.idx = @intCast(ci);
                    id = try br.childAtIndex(ci);
                },
                .leaf => {
                    const s = try format.Leaf.init(frame.bytes()).search(key);
                    frame.idx = s.index + @intFromBool(after and s.found);
                    return;
                },
            }
        }
    }

    fn descendLeftmost(self: *Cursor, from: PageId) Error!void {
        var id = from;
        while (true) {
            const frame, const kind = try self.pushFrame(id);
            if (kind == .leaf) return;
            id = try format.Branch.init(frame.bytes()).childAtIndex(0);
        }
    }

    fn descendRightmost(self: *Cursor, from: PageId) Error!void {
        var id = from;
        while (true) {
            const frame, const kind = try self.pushFrame(id);
            // A leaf's gap after its last entry; a branch's last child.
            frame.idx = switch (kind) {
                .leaf => try format.Leaf.init(frame.bytes()).count(),
                .branch => try format.Branch.init(frame.bytes()).count(),
            };
            if (kind == .leaf) return;
            id = try format.Branch.init(frame.bytes()).childAtIndex(frame.idx);
        }
    }

    /// Push the frame of page `id`, borrowed when the store lends it, read
    /// straight into the new stack slot otherwise (no intermediate copy). The
    /// returned pointer is valid until the next push. A page that fails to
    /// read or has no valid kind leaves the stack as it was.
    fn pushFrame(self: *Cursor, id: PageId) Error!struct { *Frame, format.NodeKind } {
        // The id came out of a page; the depth bound ends a rotted cycle.
        if (self.stack.items.len >= format.max_tree_depth or !nodeIdOk(self.pager, id)) return error.Corrupt;
        const frame = try self.stack.addOne(self.gpa);
        frame.ref = null;
        frame.id = id;
        frame.idx = 0;
        errdefer self.dropFrames(self.stack.items.len - 1);
        if (try self.pager.readPageRef(id)) |r| {
            frame.ref = r;
        } else {
            try self.pager.readPage(id, &frame.page);
        }
        return .{ frame, format.kindOf(frame.bytes()) orelse return error.Corrupt };
    }

    /// Shrink the stack to `len` frames, handing back every borrow above it.
    fn dropFrames(self: *Cursor, len: usize) void {
        for (self.stack.items[len..]) |f| if (f.ref) |r| self.pager.releasePageRef(r);
        self.stack.shrinkRetainingCapacity(len);
    }

    /// Yield the entry after the cursor and move past it, or null at the end.
    /// Returned slices borrow the cursor's leaf buffer — valid until the next
    /// call.
    pub fn next(self: *Cursor) Error!?KV {
        errdefer self.dropFrames(0);
        while (self.stack.items.len > 0) {
            const top = &self.stack.items[self.stack.items.len - 1];
            const leaf = format.Leaf.init(top.bytes());
            if (top.idx < try leaf.count()) {
                const i = top.idx;
                top.idx += 1;
                return try self.entry(leaf, i);
            }
            // Leaf exhausted → the nearest ancestor with a child to the
            // right. With none, the stack stays as it is: the cursor is in
            // the gap after the last key, and `prev` walks back from there.
            var lvl = self.stack.items.len - 1;
            while (lvl > 0) {
                lvl -= 1;
                const anc = &self.stack.items[lvl];
                const br = format.Branch.init(anc.bytes());
                if (anc.idx < try br.count()) { // children are 0..count
                    anc.idx += 1;
                    const child = try br.childAtIndex(anc.idx);
                    self.dropFrames(lvl + 1);
                    try self.descendLeftmost(child);
                    break; // retry the outer loop against the new leaf
                }
            } else return null;
        }
        return null;
    }

    /// Yield the entry before the cursor and move back over it, or null at
    /// the start. The mirror of `next`, with the same borrowing rule.
    pub fn prev(self: *Cursor) Error!?KV {
        errdefer self.dropFrames(0);
        while (self.stack.items.len > 0) {
            const top = &self.stack.items[self.stack.items.len - 1];
            const leaf = format.Leaf.init(top.bytes());
            if (top.idx > 0) {
                top.idx -= 1;
                return try self.entry(leaf, top.idx);
            }
            var lvl = self.stack.items.len - 1;
            while (lvl > 0) {
                lvl -= 1;
                const anc = &self.stack.items[lvl];
                if (anc.idx > 0) {
                    anc.idx -= 1;
                    const child = try format.Branch.init(anc.bytes()).childAtIndex(anc.idx);
                    self.dropFrames(lvl + 1);
                    try self.descendRightmost(child);
                    break;
                }
            } else return null;
        }
        return null;
    }

    /// The header of the bucket `next` just yielded (`copyTo`'s walk).
    fn yieldedBucket(self: *const Cursor) Error!format.BucketHdr {
        const top = &self.stack.items[self.stack.items.len - 1];
        const leaf = format.Leaf.init(top.bytes());
        if (!(try leaf.isBucket(top.idx - 1))) return error.Corrupt;
        return format.BucketHdr.decode(try leaf.valAt(top.idx - 1));
    }

    fn entry(self: *Cursor, leaf: format.Leaf, i: usize) Error!KV {
        const e = try leaf.entryAt(i);
        if (e.bucket) return .{ .key = e.key, .val = &.{}, .bucket = true };
        if (e.ovf_len) |len| {
            if (!ovfLenOk(self.pager, len)) return error.Corrupt;
            try self.ovf_buf.resize(self.gpa, len);
            try readOverflow(self.pager, try leaf.ovfFirst(i), self.ovf_buf.items);
            return .{ .key = e.key, .val = self.ovf_buf.items };
        }
        return .{ .key = e.key, .val = e.val };
    }
};

// ── dark-tests aggregator (CONVENTIONS.md §6 step 3) ─────────────────────────

test {
    std.testing.refAllDecls(@This());
    _ = @import("format.zig");
    _ = @import("pager.zig");
    _ = @import("core.zig");
    _ = @import("prng.zig");
    _ = @import("harness.zig");
    _ = @import("gate.zig");
    _ = @import("bulk.zig");
    _ = @import("shared.zig");
    _ = @import("shared_test.zig");
}

const testing = std.testing;

test "smoke: fresh store opens, is empty, and closes cleanly (mechanical init)" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true; // creation syncs the root, then writes the metas
    var db = try Db.open(testing.allocator, sim.storage(), "t.kvt", .{});
    defer db.close();
    try testing.expectEqual(@as(u64, 0), db.meta_rec.txn_id);
    const got = try db.get(testing.allocator, "absent");
    try testing.expect(got == null);
    // empty cursor yields nothing
    var cur = try db.cursor();
    defer cur.deinit();
    try cur.first();
    try testing.expect((try cur.next()) == null);
}

test "open takes an exclusive lock by default: a second concurrent opener over the same store is refused" {
    // WAVE-2 K3: `Db.open` used to discard `Options` entirely (`_ = options;`)
    // and never call `store.tryLockExclusive`, so two independent `Db`s could
    // race each other's COW commits over one file with no complaint at all —
    // three consumers (`tsdb` F6, `shardstore` F2, `pagecache` F4) filed the
    // same finding independently. Fixed once, here.
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true; // creation syncs the root, then writes the metas

    var db1 = try Db.open(testing.allocator, sim.storage(), "t.kvt", .{});

    // A second opener over the SAME store, while the first is still live,
    // must be refused — not silently allowed to race the first one's commits.
    try testing.expectError(error.Locked, Db.open(testing.allocator, sim.storage(), "t.kvt", .{}));

    // Closing the first releases the lock; a subsequent opener succeeds.
    db1.close();
    var db2 = try Db.open(testing.allocator, sim.storage(), "t.kvt", .{});
    db2.close();

    // `.lock = .none` opts back out, for a caller that already provides its
    // own exclusion (e.g. `shardstore`'s single store-wide lock).
    var db3 = try Db.open(testing.allocator, sim.storage(), "t.kvt", .{ .lock = .none });
    defer db3.close();
    var db4 = try Db.open(testing.allocator, sim.storage(), "t.kvt", .{ .lock = .none });
    db4.close();
}

test "read_only: readers share the store, a writer is refused while one reads, and nothing is written" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true; // COW page store: meta slots + page reuse
    const st = sim.storage();
    // A reader creates nothing: no store, no file.
    try testing.expectError(error.FileNotFound, Db.open(testing.allocator, st, "t.kvt", .{ .read_only = true }));
    {
        var w = try Db.open(testing.allocator, st, "t.kvt", .{});
        defer w.close();
        try w.put("a", "1");
        try w.put("b", "2");
        // A writer holds the store: a reader is refused.
        try testing.expectError(error.Locked, Db.open(testing.allocator, st, "t.kvt", .{ .read_only = true }));
    }
    var r1 = try Db.open(testing.allocator, st, "t.kvt", .{ .read_only = true });
    var r2 = try Db.open(testing.allocator, st, "t.kvt", .{ .read_only = true });
    const v = (try r2.get(testing.allocator, "b")).?;
    defer testing.allocator.free(v);
    try testing.expectEqualStrings("2", v);
    try testing.expectError(error.ReadOnly, r1.begin());
    try testing.expectError(error.ReadOnly, r1.put("c", "3"));
    // Readers hold the store: a writer is refused until the last one closes.
    try testing.expectError(error.Locked, Db.open(testing.allocator, st, "t.kvt", .{}));
    r1.close();
    try testing.expectError(error.Locked, Db.open(testing.allocator, st, "t.kvt", .{}));
    r2.close();
    var w2 = try Db.open(testing.allocator, st, "t.kvt", .{});
    defer w2.close();
    try w2.put("c", "3");
}

test "read_only opens a copy that no writer ever opened, and refuses an empty file" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true; // COW page store: meta slots + page reuse
    const st = sim.storage();
    {
        var w = try Db.open(testing.allocator, st, "t.kvt", .{});
        defer w.close();
        try w.put("k", "v");
        try w.copyTo(st, "copy.kvt"); // no `copy.kvt.lock` exists
    }
    var r = try Db.open(testing.allocator, st, "copy.kvt", .{ .read_only = true });
    const got = (try r.get(testing.allocator, "k")).?;
    testing.allocator.free(got);
    r.close();
    const h = try st.open("empty.kvt", .open_or_create);
    st.close(h);
    try testing.expectError(error.NotAKvtreeFile, Db.open(testing.allocator, st, "empty.kvt", .{ .read_only = true }));
}

test "read path over a hand-built two-level tree: get + ordered scan + seek" {
    // Build a real branch→leaf tree by writing pages directly (the write path
    // proper is the gated core; this exercises the MECHANICAL read path against
    // a genuine multi-level tree). Layout: root branch(sep="m") → leafL, leafR.
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true; // creation syncs the root, then writes the metas
    var db = try Db.open(testing.allocator, sim.storage(), "t.kvt", .{});
    defer db.close();

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var page: [page_size]u8 = undefined;

    // leafL: apple, banana ; leafR: mango, zebra
    var lb = format.LeafBuilder.init(a);
    try lb.put("apple", "1");
    try lb.put("banana", "2");
    const leafL = db.pager.growOne();
    lb.encode(&page);
    try db.pager.writePage(leafL, &page);

    var rb = format.LeafBuilder.init(a);
    try rb.put("mango", "3");
    try rb.put("zebra", "4");
    const leafR = db.pager.growOne();
    rb.encode(&page);
    try db.pager.writePage(leafR, &page);

    var branch = format.BranchBuilder.init(a, leafL);
    try branch.insert("m", leafR); // keys < "m" → leafL, >= "m" → leafR
    const root = db.pager.growOne();
    branch.encode(&page);
    try db.pager.writePage(root, &page);
    try db.pager.sync();
    db.meta_rec.root = root; // point the live view at our hand-built tree

    // get across both leaves + the routing key boundary
    try expectGet(&db, "apple", "1");
    try expectGet(&db, "banana", "2");
    try expectGet(&db, "mango", "3");
    try expectGet(&db, "zebra", "4");
    try expectGet(&db, "cherry", null); // < m, absent in leafL
    try expectGet(&db, "yak", null); // >= m, absent in leafR

    // full ordered scan
    var cur = try db.cursor();
    defer cur.deinit();
    try cur.first();
    const order = [_][]const u8{ "apple", "banana", "mango", "zebra" };
    for (order) |want| {
        const e = (try cur.next()).?;
        try testing.expectEqualStrings(want, e.key);
    }
    try testing.expect((try cur.next()) == null);

    // seek into the right leaf: first key >= "n" is "zebra"
    var cur2 = try db.cursor();
    defer cur2.deinit();
    try cur2.seek("n");
    try testing.expectEqualStrings("zebra", (try cur2.next()).?.key);
    try testing.expect((try cur2.next()) == null);

    // seek at the boundary: first key >= "m" is "mango"
    var cur3 = try db.cursor();
    defer cur3.deinit();
    try cur3.seek("m");
    try testing.expectEqualStrings("mango", (try cur3.next()).?.key);
}

test "transaction buffers reads (put/del shadow the base tree) without committing" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true; // creation syncs the root, then writes the metas
    var db = try Db.open(testing.allocator, sim.storage(), "t.kvt", .{});
    defer db.close();

    var txn = try db.begin();
    defer txn.rollback();
    try txn.put("k", "v");
    try txn.put("k", "v2"); // later write wins
    const got = try txn.get(testing.allocator, "k");
    defer if (got) |g| testing.allocator.free(g);
    try testing.expectEqualStrings("v2", got.?);
    try txn.del("k");
    try testing.expect((try txn.get(testing.allocator, "k")) == null);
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

test "smoke: module re-exports resolve; gate is readable regardless of value" {
    _ = fable_core_implemented;
    _ = Change;
    try testing.expectEqual(@as(usize, 4096), page_size);
}

test "steady state: overwriting a fixed key set stops growing the file (the freelist chain recycles)" {
    // THE REGRESSION GATE for the unbounded-growth defect. Chain-storage pages
    // used to come only from `Pager.growOne`, so every commit permanently added
    // `pagesNeeded()` entries to the freelist, which lengthened the chain, which
    // added more entries — self-amplifying. It went unnoticed because every
    // other test either commits a handful of times or checks correctness rather
    // than footprint; the cost only shows up as a store that never stops
    // growing under a steady write load. Measured downstream before the fix: a
    // modest append workload grew the file by over a gigabyte an hour.
    //
    // The workload overwrites a FIXED key set, so the tree's own size is
    // constant and any growth is pure bookkeeping leak.
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true; // COW page store: meta slots + page reuse
    var db = try Db.open(testing.allocator, sim.storage(), "steady.kvt", .{});
    defer db.close();

    var key_buf: [16]u8 = undefined;
    const val = strRepeat("v", 64);
    const keys = 16;

    // Warm up: the tree reaches its shape, and the freelist reaches the state
    // where a commit's frees can satisfy the next commit's allocations.
    var i: usize = 0;
    while (i < keys * 8) : (i += 1) {
        const key = try std.mem.print(&key_buf, "k{d:0>4}", .{i % keys});
        try db.put(key, val);
    }
    const warm = db.meta_rec.high_water;

    // Then a long run of the same thing. A leak of even ONE page per commit
    // would show as +200 here; the old code leaked at least that.
    while (i < keys * 8 + 200) : (i += 1) {
        const key = try std.mem.print(&key_buf, "k{d:0>4}", .{i % keys});
        try db.put(key, val);
    }
    try testing.expectEqual(warm, db.meta_rec.high_water);

    // …and the data is still right, so this is a steady state and not a store
    // that quietly stopped writing.
    var k: usize = 0;
    while (k < keys) : (k += 1) {
        const key = try std.mem.print(&key_buf, "k{d:0>4}", .{k});
        const got = try db.get(testing.allocator, key);
        defer if (got) |g| testing.allocator.free(g);
        try testing.expect(got != null);
        try testing.expectEqualStrings(val, got.?);
    }
}

test "recovery rejects a leaf page with corrupt geometry instead of adopting it" {
    // Regression: `candidateValid` used to accept a leaf on its KIND BYTE
    // alone. A leaf claiming 65535 entries was then adopted, and the very
    // first `get` sent `binarySearch` to slot 32767 — offset 65544 in a 4 KiB
    // page buffer. Node pages carry no CRC, so one corrupt length byte on
    // media is enough to get here; the store must reject, never crash.
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();

    const h = try sim.storage().open("corrupt.kvt", .create_truncate);
    var p = Pager.init(sim.storage(), h, 0);
    var page: [page_size]u8 = undefined;

    @memset(&page, 0);
    page[0] = @backingInt(format.NodeKind.leaf);
    std.mem.writeInt(u16, page[2..4], 0xFFFF, .little); // impossible count
    try p.writePage(2, &page);

    @memset(&page, 0); // slot B: not a meta at all
    try p.writePage(1, &page);

    // A structurally perfect meta — right magic, version, geometry and CRC —
    // pointing at that leaf. Only the leaf's own geometry can reject this.
    const m: format.Meta = .{
        .txn_id = 1,
        .root = 2,
        .free_root = 0,
        .free_count = 0,
        .high_water = 3,
    };
    m.encode(&page);
    try p.writePage(0, &page);
    try p.sync();

    try testing.expectError(
        error.Corrupt,
        Db.open(testing.allocator, sim.storage(), "corrupt.kvt", .{}),
    );
}

test "leafViewSafe accepts a real leaf, rejects an oversized value length" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var lb = format.LeafBuilder.init(arena_state.allocator());
    try lb.put("apple", "1");
    try lb.put("banana", "2");
    var page: [page_size]u8 = undefined;
    lb.encode(&page);
    try testing.expect(format.leafViewSafe(&page) != null);

    // val_len is a u32: a cell may name far more bytes than the page holds.
    // The largest INLINE length (no flag bit): 0xFFFF_FFFF would carry
    // `ovf_flag` and read as a 4-byte overflow reference, which fits — and
    // only failed here while the first slot's cell sat at the page's very
    // end (cells were laid out downward previously).
    const o = std.mem.readInt(u16, page[8..10], .little);
    std.mem.writeInt(u32, page[o + 2 ..][0..4], format.bucket_flag - 1, .little);
    try testing.expect(format.leafViewSafe(&page) == null);
}

test "a live Db.cursor keeps its pages: commits during a scan cannot recycle them" {
    // Regression: `Db.cursor` used to pin nothing. A cursor holds a COPY of
    // each page on its descent path but only the page IDS of the subtrees it
    // has not reached, re-reading them lazily -- so with `oldestReader`
    // reporting "no reader", a commit two versions on recycled the pages the
    // scan was still going to follow. Before the pin this exact test aborted
    // with "invalid enum value": a page had been recycled as a freelist chain
    // page, whose byte 0 is an entry count, not a node kind.
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "pin.kvt", .{});
    defer db.close();

    var key_buf: [16]u8 = undefined;
    const val = strRepeat("v", 64);
    const keys = 120; // enough entries at this value size for a multi-level tree

    var i: usize = 0;
    while (i < keys) : (i += 1) {
        const key = try std.mem.print(&key_buf, "k{d:0>4}", .{i});
        try db.put(key, val);
    }

    var cur = try db.cursor();
    defer cur.deinit();
    try cur.first();

    var last: [16]u8 = undefined;
    var last_len: usize = 0;
    var seen: usize = 0;
    while (try cur.next()) |e| {
        if (last_len != 0) try testing.expect(std.mem.lessThan(u8, last[0..last_len], e.key));
        @memcpy(last[0..e.key.len], e.key);
        last_len = e.key.len;
        seen += 1;
        // Partway through the scan, rewrite EVERY key several times over. Each
        // pass COWs the whole tree and frees the previous version's pages --
        // which is precisely the set this cursor has not visited yet.
        if (seen == 5) {
            var j: usize = 0;
            while (j < keys * 3) : (j += 1) {
                const key = try std.mem.print(&key_buf, "k{d:0>4}", .{j % keys});
                try db.put(key, val);
            }
        }
    }
    try testing.expectEqual(keys, seen);
}

test "a cursor over a Snapshot does not double-release the snapshot's pin" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "pin2.kvt", .{});
    defer db.close();
    try db.put("a", "1");

    var snap = try db.snapshot();
    defer snap.release();
    try testing.expectEqual(@as(usize, 1), db.open_snapshots.items.len);
    {
        var cur = try snap.cursor();
        defer cur.deinit();
        try cur.first();
        // The snapshot owns the pin; the cursor must not register a second one
        // and must not release the snapshot's on deinit.
        try testing.expectEqual(@as(usize, 1), db.open_snapshots.items.len);
    }
    try testing.expectEqual(@as(usize, 1), db.open_snapshots.items.len);
}

test "Db.cursor releases its pin on deinit, so reclamation resumes" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "pin3.kvt", .{});
    defer db.close();
    try db.put("a", "1");

    try testing.expectEqual(@as(usize, 0), db.open_snapshots.items.len);
    {
        var cur = try db.cursor();
        defer cur.deinit();
        try testing.expectEqual(@as(usize, 1), db.open_snapshots.items.len);
    }
    try testing.expectEqual(@as(usize, 0), db.open_snapshots.items.len);
}

// ── OpenError.NotAKvtreeFile: a foreign file must be refused, never reformatted ──

test "open on a short non-kvtree file returns NotAKvtreeFile and leaves it untouched" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    const foreign = "not a kvtree file, just some bytes";
    try sim.installFile("notes.txt", foreign);

    try testing.expectError(
        error.NotAKvtreeFile,
        Db.open(testing.allocator, sim.storage(), "notes.txt", .{}),
    );
    // `open` failed: it must not have written anything over the foreign file
    // (the old code called this path `initFresh` unconditionally and did).
    try testing.expectEqualStrings(foreign, sim.fileContent("notes.txt").?);
}

test "open on a bigger foreign file (past the 2-page threshold) also returns NotAKvtreeFile, not Corrupt" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    const foreign = strRepeat("x", 3 * page_size); // big enough to reach core.recover
    try sim.installFile("big.dat", foreign);
    try testing.expectError(
        error.NotAKvtreeFile,
        Db.open(testing.allocator, sim.storage(), "big.dat", .{}),
    );
}

test "open on a structurally valid but semantically unrecoverable file returns Corrupt, not NotAKvtreeFile" {
    // Distinct from the two tests above: this meta DOES decode (right magic/
    // version/CRC) — it was a real kvtree meta shape — but its root is
    // out-of-bounds, so `recover` still rejects both candidates. The two
    // outcomes must stay distinguishable: this is a damaged kvtree file, not
    // a foreign one.
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    const h = try sim.storage().open("bad.kvt", .create_truncate);
    var p = Pager.init(sim.storage(), h, 0);
    var page: [page_size]u8 = undefined;

    const m: format.Meta = .{ .txn_id = 1, .root = 99, .free_root = 0, .free_count = 0, .high_water = 3 };
    m.encode(&page);
    try p.writePage(format.meta_page_a, &page);
    try p.writePage(format.meta_page_b, &page);
    try p.sync();

    try testing.expectError(
        error.Corrupt,
        Db.open(testing.allocator, sim.storage(), "bad.kvt", .{}),
    );
}

// ── a creation that never finished opens as a fresh store ────────────────────

/// The three pages `initFresh` writes: meta A, meta B, the empty root leaf.
fn creationImage() ![3 * page_size]u8 {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "i.kvt", .{});
    db.close();
    var out: [3 * page_size]u8 = undefined;
    @memcpy(&out, sim.fileContent("i.kvt").?);
    return out;
}

fn expectOpensFresh(bytes: []const u8) !void {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    try sim.installFile("c.kvt", bytes);
    var db = try Db.open(testing.allocator, sim.storage(), "c.kvt", .{});
    defer db.close();
    try testing.expectEqual(@as(u64, 0), db.meta_rec.txn_id);
    try testing.expect(try db.get(testing.allocator, "k") == null);
    try db.put("k", "v");
    const got = (try db.get(testing.allocator, "k")).?;
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("v", got);
}

fn expectRefused(bytes: []const u8) !void {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    try sim.installFile("d.kvt", bytes);
    if (Db.open(testing.allocator, sim.storage(), "d.kvt", .{})) |opened| {
        var db = opened;
        db.close();
        return error.TestUnexpectedResult;
    } else |e| try testing.expect(e == error.NotAKvtreeFile or e == error.Corrupt);
    try testing.expectEqualSlices(u8, bytes, sim.fileContent("d.kvt").?);
}

test "every cut and torn write of a store's creation opens as a fresh store" {
    const image = try creationImage();
    var file: [3 * page_size]u8 = undefined;
    const cuts = [_]usize{ 0, 1, 4, 8, 40, page_size / 2, page_size - 1, page_size };
    // The root leaf goes first: the file ends inside page 2, the metas are not written.
    for (cuts) |k| {
        @memset(&file, 0);
        @memcpy(file[2 * page_size ..][0..k], image[2 * page_size ..][0..k]);
        try expectOpensFresh(file[0 .. 2 * page_size + k]);
    }
    // Then meta A, then meta B, each torn anywhere.
    for (cuts) |a| for (cuts) |b| {
        @memset(&file, 0);
        @memcpy(file[2 * page_size ..], image[2 * page_size ..]);
        @memcpy(file[0..a], image[0..a]);
        @memcpy(file[page_size..][0..b], image[page_size..][0..b]);
        try expectOpensFresh(&file);
    };
    // A file system may keep a length whose data never arrived.
    @memset(&file, 0);
    for ([_]usize{ 1, page_size, 2 * page_size, 2 * page_size + 1, 3 * page_size }) |n| try expectOpensFresh(file[0..n]);
    // Metas on media, the root page not.
    @memcpy(file[0 .. 2 * page_size], image[0 .. 2 * page_size]);
    try expectOpensFresh(&file);
}

test "crash at every side effect of a store's creation: the next open succeeds" {
    const modes = [_]kv.CrashMode{ .lose_unsynced, .torn_tail, .reorder_unsynced, .keep_unsynced };
    for (modes) |mode| {
        const seeds: usize = if (mode == .reorder_unsynced) 16 else 1;
        for (0..seeds) |seed| {
            var crash_at: usize = 0;
            var created = false;
            while (!created) : (crash_at += 1) {
                try testing.expect(crash_at < 40);
                var sim = kv.SimStorage.init(testing.allocator);
                defer sim.deinit();
                sim.allow_overwrite = true;
                sim.crash_mode = mode;
                sim.reorder_seed = 0x51 +% (@as(u64, seed) *% 64 + @as(u64, crash_at)) *% 0x9e3779b97f4a7c15;
                sim.ops_until_crash = crash_at;
                if (Db.open(testing.allocator, sim.storage(), "s.kvt", .{})) |opened| {
                    var db = opened;
                    db.close();
                    created = true;
                } else |_| {}
                sim.reboot();
                var db = try Db.open(testing.allocator, sim.storage(), "s.kvt", .{});
                defer db.close();
                try testing.expect(try db.get(testing.allocator, "k") == null);
                try db.put("k", "v");
            }
        }
    }
}

test "a store that held data is never taken for an unfinished creation" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "h.kvt", .{});
    try db.put("key", "value");
    const root_off = @as(usize, @intCast(db.meta_rec.root)) * page_size;
    db.close();
    const full = try testing.allocator.dupe(u8, sim.fileContent("h.kvt").?);
    defer testing.allocator.free(full);
    try testing.expect(full.len > 3 * page_size);

    // Both metas destroyed: zeroed, then garbage.
    const bytes = try testing.allocator.dupe(u8, full);
    defer testing.allocator.free(bytes);
    @memset(bytes[0 .. 2 * page_size], 0);
    try expectRefused(bytes);
    @memset(bytes[0 .. 2 * page_size], 0xa5);
    try expectRefused(bytes);

    // The same store cut to three pages, the leaf with the entry as page 2.
    var short: [3 * page_size]u8 = @splat(0);
    @memcpy(short[2 * page_size ..], full[root_off..][0..page_size]);
    try expectRefused(&short);

    // Cut below three pages with a meta still there: not what creation leaves.
    const image = try creationImage();
    try expectRefused(image[0..page_size]);
    try expectRefused(image[0 .. 2 * page_size]);

    // A foreign file of creation's size.
    short = @splat('x');
    try expectRefused(&short);
}

test "unfinished creation: more than three pages is refused, and a read-only open of a short one writes nothing" {
    const long: [4 * page_size]u8 = @splat(0);
    try expectRefused(&long);

    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    const short: [page_size]u8 = @splat(0);
    try sim.installFile("r.kvt", &short);
    try testing.expectError(error.NotAKvtreeFile, Db.open(testing.allocator, sim.storage(), "r.kvt", .{ .read_only = true }));
    try testing.expectEqualSlices(u8, &short, sim.fileContent("r.kvt").?);
}

test "creation writes no meta before the root page is synced" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var wrap = FailNthSync{ .inner = sim.storage(), .fail_at = 1 };
    if (Db.open(testing.allocator, wrap.storage(), "o.kvt", .{ .lock = .none })) |opened| {
        var db = opened;
        db.close();
        return error.TestUnexpectedResult;
    } else |_| {}
    for (sim.fileContent("o.kvt").?) |byte| try testing.expectEqual(@as(u8, 0), byte);
}

test "a failed sync of the base before a commit poisons the Db" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "b.kvt", .{});
        defer db.close();
        try db.put("a", "1");
    }
    // This Db has not synced the version it opened, so its first commit does.
    var wrap = FailNthSync{ .inner = sim.storage(), .fail_at = 1 };
    var db = try Db.open(testing.allocator, wrap.storage(), "b.kvt", .{ .lock = .none });
    defer db.close();
    try testing.expectError(error.CommitFailed, db.put("a", "2"));
    try testing.expectError(error.CommitFailed, db.begin());
}

test "read-only open of an unfinished creation writes nothing" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    const zeros: [3 * page_size]u8 = @splat(0);
    try sim.installFile("r.kvt", &zeros);
    try testing.expectError(error.NotAKvtreeFile, Db.open(testing.allocator, sim.storage(), "r.kvt", .{ .read_only = true }));
    try testing.expectEqualSlices(u8, &zeros, sim.fileContent("r.kvt").?);
}

// ── begin(): single-writer enforcement + CommitFailed poisoning ──────────────

test "begin() while a Txn from this Db is still open returns TxnInProgress, not a second writer" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true; // two commits reuse the meta slots
    var db = try Db.open(testing.allocator, sim.storage(), "onewriter.kvt", .{});
    defer db.close();

    var t1 = try db.begin();
    try testing.expectError(error.TxnInProgress, db.begin());
    try testing.expectError(error.TxnInProgress, db.put("x", "1")); // autocommit goes through begin() too
    t1.rollback();

    // Released: a fresh begin() now succeeds, and commits normally.
    var t2 = try db.begin();
    try t2.put("a", "1");
    try t2.commit();
    const got = try db.get(testing.allocator, "a");
    defer if (got) |g| testing.allocator.free(g);
    try testing.expectEqualStrings("1", got.?);
}

/// A `Storage` wrapper that fails one targeted `sync` call while still
/// forwarding it to the inner backend first — modeling the worst case
/// `CommitError.CommitFailed`'s doc names explicitly: the write reached the
/// medium (the inner `sync` really ran and really succeeded) but the call
/// itself reports failure, so the outcome is "durable but unacknowledged",
/// not "nothing happened". `sync_calls` counts 1-based across the whole
/// backend so a test can target "the Nth sync from here".
const FailNthSync = struct {
    inner: kv.Storage,
    sync_calls: usize = 0,
    fail_at: ?usize = null,
    write_calls: usize = 0,
    /// Every write from this call number on fails (and is not forwarded).
    fail_write_from: ?usize = null,
    truncate_calls: usize = 0,
    fail_truncate: bool = false,

    fn cast(ctx: *anyopaque) *FailNthSync {
        return @ptrCast(@alignCast(ctx));
    }
    fn vOpen(ctx: *anyopaque, path: []const u8, mode: kv.Storage.OpenMode) kv.Storage.Error!kv.Storage.Handle {
        return cast(ctx).inner.open(path, mode);
    }
    fn vSize(ctx: *anyopaque, h: kv.Storage.Handle) kv.Storage.Error!u64 {
        return cast(ctx).inner.size(h);
    }
    fn vPread(ctx: *anyopaque, h: kv.Storage.Handle, buf: []u8, off: u64) kv.Storage.Error!usize {
        return cast(ctx).inner.pread(h, buf, off);
    }
    fn vWriteAll(ctx: *anyopaque, h: kv.Storage.Handle, bytes: []const u8, off: u64) kv.Storage.Error!void {
        const self = cast(ctx);
        self.write_calls += 1;
        if (self.fail_write_from) |f| if (self.write_calls >= f) return error.InputOutput;
        return self.inner.writeAll(h, bytes, off);
    }
    fn vSync(ctx: *anyopaque, h: kv.Storage.Handle) kv.Storage.Error!void {
        const self = cast(ctx);
        self.sync_calls += 1;
        const n = self.sync_calls;
        const r = self.inner.sync(h); // forward first: the medium sees it regardless
        if (self.fail_at) |f| if (n == f) return error.InputOutput;
        return r;
    }
    fn vTruncate(ctx: *anyopaque, h: kv.Storage.Handle, len: u64) kv.Storage.Error!void {
        const self = cast(ctx);
        self.truncate_calls += 1;
        if (self.fail_truncate) return error.InputOutput;
        return self.inner.truncate(h, len);
    }
    fn vClose(ctx: *anyopaque, h: kv.Storage.Handle) void {
        cast(ctx).inner.close(h);
    }
    fn vRename(ctx: *anyopaque, old_path: []const u8, new_path: []const u8) kv.Storage.Error!void {
        return cast(ctx).inner.rename(old_path, new_path);
    }
    fn vDelete(ctx: *anyopaque, path: []const u8) kv.Storage.Error!void {
        return cast(ctx).inner.delete(path);
    }
    fn vSyncDir(ctx: *anyopaque) kv.Storage.Error!void {
        return cast(ctx).inner.syncDir();
    }
    fn vTryLockExclusive(ctx: *anyopaque, h: kv.Storage.Handle) kv.Storage.Error!bool {
        return cast(ctx).inner.tryLockExclusive(h);
    }

    const vtable = kv.Storage.VTable{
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
    };

    fn storage(self: *FailNthSync) kv.Storage {
        return .{ .ctx = self, .vtable = &vtable };
    }
};

test "a Db poisoned by CommitFailed refuses begin/put/del until closed and reopened; reads and reopen stay safe" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var wrap = FailNthSync{ .inner = sim.storage() };
    var db = try Db.open(testing.allocator, wrap.storage(), "poison.kvt", .{ .lock = .none });
    errdefer db.close();

    try db.put("a", "1"); // sync_calls: 2 (initFresh) + 2 (this commit's fsync#1/#2) = 4
    const good = try db.get(testing.allocator, "a");
    defer if (good) |g| testing.allocator.free(g);
    try testing.expectEqualStrings("1", good.?);

    // Fail exactly the SECOND sync of the next commit — fsync #2, the
    // linearization point `CommitError.CommitFailed`'s doc calls out as the
    // "durable but unacknowledged" case (fsync #1, for the tree pages,
    // succeeds; only the meta's own fsync reports failure).
    wrap.fail_at = wrap.sync_calls + 2;
    var txn = try db.begin();
    try txn.put("b", "2");
    try testing.expectError(error.CommitFailed, txn.commit());

    // The guard: three different entry points into "start a new write" on
    // THIS Db must all be refused now, not silently allowed to retry on a
    // base the file may no longer consider newest.
    try testing.expectError(error.CommitFailed, db.begin());
    try testing.expectError(error.CommitFailed, db.put("c", "3"));
    try testing.expectError(error.CommitFailed, db.del("a"));

    // Reads of the last-known-good version are unaffected by the poison.
    const still = try db.get(testing.allocator, "a");
    defer if (still) |g| testing.allocator.free(g);
    try testing.expectEqualStrings("1", still.?);

    // Close + reopen (the documented recovery) works normally. Because the
    // failed commit's meta write really did reach the medium (this wrapper
    // forwards before failing), `recover` finds it durable and CRC-valid
    // with the higher txn_id and correctly adopts it — the "unacknowledged
    // but durable" commit the doc says is a legal recovery target. Both "a"
    // (from before the failure) and "b" (from the failed-but-durable commit)
    // must be there.
    db.close();
    var db2 = try Db.open(testing.allocator, wrap.storage(), "poison.kvt", .{ .lock = .none });
    defer db2.close();
    const a2 = try db2.get(testing.allocator, "a");
    defer if (a2) |g| testing.allocator.free(g);
    try testing.expectEqualStrings("1", a2.?);
    const b2 = try db2.get(testing.allocator, "b");
    defer if (b2) |g| testing.allocator.free(g);
    try testing.expectEqualStrings("2", b2.?);

    try db2.put("d", "4"); // and it is fully usable again, unpoisoned
    const d2 = try db2.get(testing.allocator, "d");
    defer if (d2) |g| testing.allocator.free(g);
    try testing.expectEqualStrings("4", d2.?);
}

test "getRef on a store that cannot lend is CannotLend, never a silent copy" {
    const gpa = std.testing.allocator;
    var sim = kv.SimStorage.init(gpa);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(gpa, sim.storage(), "t.kvt", .{});
    defer db.close();
    try db.put("k", "v");
    try std.testing.expectError(error.CannotLend, db.getRef("k"));
    // The copying read still answers: the refusal is about lending only.
    const v = (try db.get(gpa, "k")).?;
    defer gpa.free(v);
    try std.testing.expectEqualStrings("v", v);
    // Txn.getRef refuses too -- for a key the batch buffers as well, so
    // whether a call borrows never depends on what the batch holds.
    var txn = try db.begin();
    defer txn.rollback();
    try txn.put("b", "2");
    try std.testing.expectError(error.CannotLend, txn.getRef("b"));
    try std.testing.expectError(error.CannotLend, txn.getRef("k"));
}

// ── emptied nodes leave the tree ────────────────────────────────
//
// A delete that empties a leaf drops it from its parent, a branch left with
// no children goes the same way, and a root left with one child collapses.
// Before this, emptied leaves stayed in the tree for good: a key range that
// only moves forward (tsdb's series, found adopting tsdb in the terminal-UI consumer) never
// wrote to them again, so retention deleted data and the file kept growing.

/// A key long enough that a branch holds ~10 separators and a leaf ~9
/// entries, so a few thousand keys make a tree 3-4 levels deep: the drops
/// under test happen at every level, not just in one root leaf.
const long_key_len = 300;

fn longKey(buf: *[long_key_len]u8, id: u64) []const u8 {
    std.mem.writeInt(u64, buf[0..8], id, .big);
    @memset(buf[8..], 'k');
    return buf;
}

const TreeShape = struct { depth: ?usize = null, tree_pages: usize = 0, keys: usize = 0, ovf_pages: usize = 0, buckets: usize = 0 };

/// Walk the current tree and check what dropping emptied nodes must keep
/// true: every leaf at one depth, no empty leaf but an empty root, no root
/// branch with a single child, every key inside its parent's separator range.
/// Then the page accounting: every page below `high_water` is a meta page, a
/// tree page, an overflow page, a freelist chain page or a freelist entry -- a
/// page dropped from the tree (or a chain from a value) but never handed to
/// the freelist would be lost for good.
fn checkTreeShape(db: *Db) !TreeShape {
    var shape: TreeShape = .{};
    try walkShape(db, db.meta_rec.root, 0, null, null, true, &shape);
    var chain = try pager_mod.readFreelistChain(testing.allocator, &db.pager, db.meta_rec.free_root);
    defer chain.deinit(testing.allocator);
    try testing.expectEqual(db.meta_rec.high_water, format.first_data_page + shape.tree_pages + shape.ovf_pages + chain.pages.items.len + chain.fl.len());
    return shape;
}

fn walkShape(db: *Db, id: PageId, depth: usize, lo: ?[]const u8, hi: ?[]const u8, is_root: bool, shape: *TreeShape) !void {
    var page: [page_size]u8 = undefined;
    try db.pager.readPage(id, &page);
    shape.tree_pages += 1;
    switch (format.kindOf(&page).?) {
        .leaf => {
            const leaf = format.Leaf.init(&page);
            if (!is_root) try testing.expect((try leaf.count()) > 0);
            if (shape.depth) |d| try testing.expectEqual(d, depth) else shape.depth = depth;
            var i: usize = 0;
            while (i < try leaf.count()) : (i += 1) {
                const k = try leaf.keyAt(i);
                if (lo) |l| try testing.expect(!std.mem.lessThan(u8, k, l));
                if (hi) |h| try testing.expect(std.mem.lessThan(u8, k, h));
                if (try leaf.isBucket(i)) {
                    // A nested tree: its own depth, its pages counted here.
                    var sub: TreeShape = .{};
                    try walkShape(db, (try format.BucketHdr.decode(try leaf.valAt(i))).root, 0, null, null, true, &sub);
                    shape.tree_pages += sub.tree_pages;
                    shape.ovf_pages += sub.ovf_pages;
                    shape.keys += sub.keys;
                    shape.buckets += 1 + sub.buckets;
                }
                if (try leaf.ovfLen(i)) |len| {
                    // Exactly the pages the length needs, each an overflow page.
                    var ovf: [page_size]u8 = undefined;
                    var pid = try leaf.ovfFirst(i);
                    for (0..format.ovfPages(len)) |_| {
                        try db.pager.readPage(pid, &ovf);
                        pid = format.overflowNext(&ovf).?;
                        shape.ovf_pages += 1;
                    }
                    try testing.expectEqual(@as(PageId, 0), pid);
                }
            }
            shape.keys += try leaf.count();
        },
        .branch => {
            const br = format.Branch.init(&page);
            if (is_root) try testing.expect((try br.count()) > 0);
            var i: usize = 0;
            while (i <= try br.count()) : (i += 1) {
                const clo = if (i == 0) lo else try br.keyAt(i - 1);
                const chi = if (i == try br.count()) hi else try br.keyAt(i);
                try walkShape(db, try br.childAtIndex(i), depth + 1, clo, chi, false, shape);
            }
        },
    }
}

test "retention on a forward-moving key range keeps the file bounded (emptied leaves are recycled)" {
    // tsdb's shape: every round appends a block of new keys at the right and
    // deletes the oldest block at the left, so the live size is constant.
    // Measured before the fix (tsdb, one series): the file grew ~60 KiB per
    // round, linearly, whatever the live size.
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "ts.kvt", .{});
    defer db.close();

    const block: u64 = 300;
    const live_blocks: u64 = 4;
    var hw_at: [3]u64 = undefined;
    var round: u64 = 0;
    while (round < 90) : (round += 1) {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        var txn = try db.begin();
        var i: u64 = 0;
        while (i < block) : (i += 1) {
            const kb = try a.create([long_key_len]u8);
            try txn.put(longKey(kb, round * block + i), "value-0123456789");
            if (round >= live_blocks) {
                const db_ = try a.create([long_key_len]u8);
                try txn.del(longKey(db_, (round - live_blocks) * block + i));
            }
        }
        try txn.commit();

        const shape = try checkTreeShape(&db);
        try testing.expectEqual(@as(usize, @intCast(@min(round + 1, live_blocks) * block)), shape.keys);
        if (round == 29) hw_at[0] = db.meta_rec.high_water;
        if (round == 59) hw_at[1] = db.meta_rec.high_water;
        if (round == 89) hw_at[2] = db.meta_rec.high_water;
    }
    // The old code grew by ~35 pages a round here; a steady state grows by 0.
    try testing.expectEqual(hw_at[0], hw_at[1]);
    try testing.expectEqual(hw_at[1], hw_at[2]);

    // The data is the last `live_blocks` blocks, in order.
    var cur = try db.cursor();
    defer cur.deinit();
    try cur.first();
    var want: u64 = (90 - live_blocks) * block;
    while (try cur.next()) |e| : (want += 1)
        try testing.expectEqual(want, std.mem.readInt(u64, e.key[0..8], .big));
    try testing.expectEqual(@as(u64, 90 * block), want);
}

test "Txn.get / Bucket.get over a long change log (the key index) agree with a model, before and after the base is committed" {
    var prng = std.Random.DefaultPrng.init(0x1d3c5e7a);
    const r = prng.random();
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "idx.kvt", .{});
    defer db.close();

    const keys = 60;
    // A committed base for half of the keys, so a lookup that finds no buffered
    // change must fall through to the tree.
    {
        var t0 = try db.begin();
        var kb: [8]u8 = undefined;
        for (0..keys) |id| {
            if (id % 2 == 0) try t0.put(std.mem.print(&kb, "k{d:0>2}", .{id}) catch unreachable, "base");
        }
        try t0.commit();
    }
    var model: [keys]?u32 = undefined;
    for (&model, 0..) |*m, id| m.* = if (id % 2 == 0) std.math.maxInt(u32) else null; // maxInt = "base"
    var bmodel: [keys]?u32 = @splat(null);

    var txn = try db.begin();
    errdefer txn.rollback();
    var vb: [600][8]u8 = undefined;
    const bkt = try txn.createBucket("b");
    // Cross the linear threshold gradually: check after every few changes.
    for (0..600) |i| {
        const id = r.uintLessThan(usize, keys);
        var kb: [8]u8 = undefined;
        const k = std.mem.print(&kb, "k{d:0>2}", .{id}) catch unreachable;
        const v = std.mem.print(&vb[i], "{d:0>8}", .{i}) catch unreachable;
        const to_bucket = r.boolean();
        if (r.uintLessThan(u8, 4) == 0) {
            if (to_bucket) {
                try bkt.del(k);
                bmodel[id] = null;
            } else {
                try txn.del(k);
                model[id] = null;
            }
        } else if (to_bucket) {
            try bkt.put(k, v);
            bmodel[id] = @intCast(i);
        } else {
            try txn.put(k, v);
            model[id] = @intCast(i);
        }
        if (i % 7 != 0 and i < 590) continue;
        for (0..keys) |q| {
            var qb: [8]u8 = undefined;
            const qk = std.mem.print(&qb, "k{d:0>2}", .{q}) catch unreachable;
            const got = try txn.get(testing.allocator, qk);
            defer if (got) |g| testing.allocator.free(g);
            try expectModel(model[q], got);
            // SimStorage cannot lend, so a buffered key is the only getRef answer.
            if (txn.getRef(qk)) |ref| {
                if (ref) |rf| {
                    try testing.expect(got != null);
                    try testing.expectEqualStrings(got.?, rf.bytes);
                } else try testing.expect(got == null);
            } else |e| try testing.expectEqual(error.CannotLend, e);
            const bgot = try bkt.get(testing.allocator, qk);
            defer if (bgot) |g| testing.allocator.free(g);
            try expectModel(bmodel[q], bgot);
        }
    }
    txn.rollback();
}

fn expectModel(want: ?u32, got: ?[]u8) !void {
    if (want) |w| {
        var buf: [8]u8 = undefined;
        const text = if (w == std.math.maxInt(u32)) "base" else std.mem.print(&buf, "{d:0>8}", .{w}) catch unreachable;
        try testing.expectEqualStrings(text, got.?);
    } else try testing.expect(got == null);
}

test "mutation 2026-11-25: a bucket deleted and created again starts with an empty change index" {
    // `deleteIn` / re-create clear the bucket's ChangeLog: its hash index and its `indexed`
    // watermark go with the list. A stale index entry answers for a key of the old life
    // (items[old position]); a stale watermark leaves the new changes unindexed.
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "idx2.kvt", .{});
    defer db.close();
    var txn = try db.begin();
    errdefer txn.rollback();
    var kb: [8]u8 = undefined;
    const old = try txn.createBucket("b");
    for (0..20) |i| try old.put(std.mem.print(&kb, "o{d:0>2}", .{i}) catch unreachable, "old");
    // Index the 20 changes (more than the linear scan covers).
    const o5 = (try old.get(testing.allocator, "o05")).?;
    defer testing.allocator.free(o5);
    try testing.expectEqualStrings("old", o5);
    try txn.deleteBucket("b");
    const fresh = try txn.createBucket("b");
    for (0..20) |i| try fresh.put(std.mem.print(&kb, "n{d:0>2}", .{i}) catch unreachable, "new");
    // A key only the old life had: a stale index entry would point into the new list.
    try testing.expect((try fresh.get(testing.allocator, "o05")) == null);
    // A key of the new life: found only when the new changes are indexed.
    const got = (try fresh.get(testing.allocator, "n05")).?;
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("new", got);
    txn.rollback();
}

test "mutation 2026-11-25: an out-of-memory index build falls back to the scan, it does not answer from a partial index" {
    var fa = testing.FailingAllocator.init(testing.allocator, .{});
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(fa.allocator(), sim.storage(), "idx3.kvt", .{});
    defer db.close();
    var txn = try db.begin();
    defer txn.rollback();
    var kb: [8]u8 = undefined;
    for (0..20) |i| try txn.put(std.mem.print(&kb, "k{d:0>2}", .{i}) catch unreachable, "v");
    // The next allocation (the index's first growth) fails.
    fa.fail_index = fa.alloc_index;
    const got = (try txn.get(testing.allocator, "k00")).?;
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("v", got);
    fa.fail_index = std.math.maxInt(usize);
    const again = (try txn.get(testing.allocator, "k19")).?;
    defer testing.allocator.free(again);
    try testing.expectEqualStrings("v", again);
}

test "one transaction, many changes per key: the last change of each key wins" {
    // `core.reduceChanges` folds a transaction's changes by key; each key here
    // takes ~80 changes with a DISTINCT value each (a put after a put is only
    // checkable when the values differ), mixed with deletes, in random order.
    var prng = std.Random.DefaultPrng.init(0x6c617374);
    const r = prng.random();
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "w.kvt", .{});
    defer db.close();

    const keys = 50;
    var model: [keys]?u32 = @splat(null);
    var txn = try db.begin();
    var kb: [keys][4]u8 = undefined;
    var vb: [4000][8]u8 = undefined;
    for (0..4000) |i| {
        const id = r.uintLessThan(usize, keys);
        const k = std.mem.print(&kb[id], "k{d:0>2}", .{id}) catch unreachable;
        if (r.uintLessThan(u8, 4) == 0) {
            try txn.del(k);
            model[id] = null;
        } else {
            try txn.put(k, std.mem.print(&vb[i], "{d:0>8}", .{i}) catch unreachable);
            model[id] = @intCast(i);
        }
    }
    try txn.commit();

    var snap = try db.snapshot();
    defer snap.release();
    for (0..keys) |id| {
        var k: [4]u8 = undefined;
        const got = try snap.get(testing.allocator, std.mem.print(&k, "k{d:0>2}", .{id}) catch unreachable);
        defer if (got) |g| testing.allocator.free(g);
        if (model[id]) |want| {
            var w: [8]u8 = undefined;
            try testing.expectEqualStrings(std.mem.print(&w, "{d:0>8}", .{want}) catch unreachable, got.?);
        } else try testing.expect(got == null);
    }
}

test "deletes that empty leaves, branches and the whole tree agree with a model, open snapshots included" {
    const key_space = 2500;
    const Model = [key_space]?u32;
    const OpenSnap = struct { snap: Snapshot, model: *Model };

    for ([_]u64{ 1, 2, 3, 4, 5, 6 }) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        const r = prng.random();
        var sim = kv.SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.allow_overwrite = true;
        var db = try Db.open(testing.allocator, sim.storage(), "m.kvt", .{});
        defer db.close();

        var model: Model = @splat(null);
        var snaps: std.ArrayList(OpenSnap) = .empty;
        defer {
            for (snaps.items) |*s| {
                s.snap.release();
                testing.allocator.destroy(s.model);
            }
            snaps.deinit(testing.allocator);
        }

        var round: u32 = 0;
        while (round < 120) : (round += 1) {
            var arena = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena.deinit();
            const a = arena.allocator();
            var txn = try db.begin();
            const Put = struct {
                fn put(t: *Txn, al: Allocator, m: *Model, id: usize, ver: u32) !void {
                    const kb = try al.create([long_key_len]u8);
                    try t.put(longKey(kb, id), try al.print("v{d:0>15}", .{ver}));
                    m[id] = ver;
                }
                fn del(t: *Txn, al: Allocator, m: *Model, id: usize) !void {
                    const kb = try al.create([long_key_len]u8);
                    try t.del(longKey(kb, id));
                    m[id] = null;
                }
            };
            switch (r.uintLessThan(u8, 20)) {
                // A contiguous run of new or overwritten keys: fills leaves.
                0...6 => {
                    const start = r.uintLessThan(usize, key_space);
                    const n = r.uintLessThan(usize, 400);
                    for (start..@min(key_space, start + n)) |id| try Put.put(&txn, a, &model, id, round);
                },
                // A contiguous range delete: empties whole leaves and branches.
                7...11 => {
                    const start = r.uintLessThan(usize, key_space);
                    const n = r.uintLessThan(usize, 800);
                    for (start..@min(key_space, start + n)) |id| try Put.del(&txn, a, &model, id);
                },
                // Scattered puts and deletes, including deletes of absent keys.
                12...18 => for (0..1 + r.uintLessThan(usize, 60)) |_| {
                    const id = r.uintLessThan(usize, key_space);
                    if (r.boolean()) try Put.put(&txn, a, &model, id, round) else try Put.del(&txn, a, &model, id);
                },
                // Everything goes (and, in one commit, some of it comes back).
                else => {
                    for (0..key_space) |id| try Put.del(&txn, a, &model, id);
                    if (r.boolean()) for (0..r.uintLessThan(usize, 30)) |_|
                        try Put.put(&txn, a, &model, r.uintLessThan(usize, key_space), round);
                },
            }
            try txn.commit();

            _ = try checkTreeShape(&db);
            try expectMatchesModel(try db.cursor(), &model);

            // Snapshots pin pages the drops free; recycling one under a
            // reader would show as a snapshot that no longer matches.
            if (snaps.items.len < 3 and r.uintLessThan(u8, 5) == 0) {
                const m = try testing.allocator.create(Model);
                m.* = model;
                try snaps.append(testing.allocator, .{ .snap = try db.snapshot(), .model = m });
            }
            var i: usize = 0;
            while (i < snaps.items.len) {
                const s = &snaps.items[i];
                try expectMatchesModel(try s.snap.cursor(), s.model);
                if (r.uintLessThan(u8, 6) == 0) {
                    s.snap.release();
                    testing.allocator.destroy(s.model);
                    _ = snaps.swapRemove(i);
                } else i += 1;
            }
        }
    }
}

fn expectMatchesModel(cursor_in: Cursor, model: []const ?u32) !void {
    var cur = cursor_in;
    defer cur.deinit();
    try cur.first();
    var next_id: usize = 0;
    while (try cur.next()) |e| {
        const id: usize = @intCast(std.mem.readInt(u64, e.key[0..8], .big));
        while (next_id < id) : (next_id += 1) try testing.expect(model[next_id] == null);
        var vb: [16]u8 = undefined;
        try testing.expectEqualStrings(try std.mem.print(&vb, "v{d:0>15}", .{model[id].?}), e.val);
        next_id = id + 1;
    }
    while (next_id < model.len) : (next_id += 1) try testing.expect(model[next_id] == null);
}

test "a two-level tree whose leaves all empty but one collapses to that leaf" {
    // Only leaves are dropped here (no branch empties), and the root is left
    // with one child: the collapse has to happen on leaf drops alone.
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "c.kvt", .{});
    defer db.close();
    var kb: [long_key_len]u8 = undefined;
    for (0..40) |id| try db.put(longKey(&kb, id), "v");
    var page: [page_size]u8 = undefined;
    try db.pager.readPage(db.meta_rec.root, &page);
    try testing.expectEqual(format.NodeKind.branch, format.kindOf(&page).?);
    try testing.expectEqual(@as(?usize, 1), (try checkTreeShape(&db)).depth);

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var txn = try db.begin();
    for (0..39) |id| try txn.del(longKey(try arena.allocator().create([long_key_len]u8), id));
    try txn.commit();

    try db.pager.readPage(db.meta_rec.root, &page);
    try testing.expectEqual(format.NodeKind.leaf, format.kindOf(&page).?);
    const shape = try checkTreeShape(&db);
    try testing.expectEqual(@as(usize, 1), shape.keys);
    try expectGet(&db, longKey(&kb, 39), "v");
}

// ── overflow values ─────────────────────────────────────────────────────────
// A value whose cell does not fit an empty leaf lives in a chain of overflow
// pages; everything that fits stays inline, as before overflow existed.

/// The longest value that stays inline next to `key`.
fn maxInline(key: []const u8) usize {
    var n: usize = 0;
    while (format.fitsInline(key.len, n + 1)) n += 1;
    return n;
}

fn filled(a: Allocator, len: usize, seed: u8) ![]u8 {
    const v = try a.alloc(u8, len);
    for (v, 0..) |*b, i| b.* = seed +% @as(u8, @truncate(i *% 31));
    return v;
}

test "overflow values: every size round-trips through get, cursor and a reopen; the format moves to v3 only then" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const inline_max = maxInline("k0");
    const sizes = [_]usize{ 0, 1, inline_max, inline_max + 1, format.ovf_data, format.ovf_data + 1, 3 * format.ovf_data + 17, 100_000 };
    var vals: [sizes.len][]u8 = undefined;
    for (sizes, &vals, 0..) |n, *v, i| v.* = try filled(a, n, @intCast(i));
    {
        var db = try Db.open(testing.allocator, sim.storage(), "o.kvt", .{});
        defer db.close();
        try db.put("small", "x");
        try testing.expectEqual(format.format_v2, db.meta_rec.version);
        var txn = try db.begin();
        for (vals, 0..) |v, i| try txn.put(try a.print("k{d}", .{i}), v);
        try txn.commit();
        try testing.expectEqual(format.format_v3, db.meta_rec.version);
        _ = try checkTreeShape(&db);
    }
    // Reopened: `recover` walks and validates every chain, then reads agree.
    var db = try Db.open(testing.allocator, sim.storage(), "o.kvt", .{});
    defer db.close();
    try testing.expectEqual(format.format_v3, db.meta_rec.version);
    for (vals, 0..) |v, i| {
        const got = (try db.get(testing.allocator, try a.print("k{d}", .{i}))).?;
        defer testing.allocator.free(got);
        try testing.expectEqualSlices(u8, v, got);
    }
    var cur = try db.cursor();
    defer cur.deinit();
    try cur.first();
    var i: usize = 0;
    while (try cur.next()) |e| : (i += 1) {
        if (i == sizes.len) {
            try testing.expectEqualStrings("small", e.key);
            continue;
        }
        try testing.expectEqualSlices(u8, vals[i], e.val);
    }
    try testing.expectEqual(sizes.len + 1, i);
    // A commit that writes no overflow value keeps v3 (sticky).
    try db.put("small", "y");
    try testing.expectEqual(format.format_v3, db.meta_rec.version);
}

test "overflow values: overwrite and delete recycle their chains; a steady overwrite stops growing the file" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "r.kvt", .{});
    defer db.close();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const big = try filled(a, 5 * format.ovf_data, 1);
    const bigger = try filled(a, 9 * format.ovf_data + 3, 2);
    try db.put("v", big);
    try expectGet(&db, "v", big);
    try db.put("v", bigger); // overflow -> overflow
    try expectGet(&db, "v", bigger);
    try db.put("v", "tiny"); // overflow -> inline
    try expectGet(&db, "v", "tiny");
    try db.put("v", big); // inline -> overflow
    try expectGet(&db, "v", big);
    _ = try checkTreeShape(&db); // every freed chain page is on the freelist
    try db.del("v");
    try expectGet(&db, "v", null);
    const shape = try checkTreeShape(&db);
    try testing.expectEqual(@as(usize, 0), shape.ovf_pages);

    var hw: [2]u64 = undefined;
    for (0..40) |round| {
        try db.put("v", if (round % 2 == 0) big else bigger);
        if (round == 19) hw[0] = db.meta_rec.high_water;
        if (round == 39) hw[1] = db.meta_rec.high_water;
    }
    try testing.expectEqual(hw[0], hw[1]);
    _ = try checkTreeShape(&db);
}

test "overflow values: a snapshot keeps the chain it saw while the writer replaces and deletes it" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "s.kvt", .{});
    defer db.close();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const old = try filled(a, 4 * format.ovf_data, 7);
    try db.put("v", old);
    var snap = try db.snapshot();
    defer snap.release();
    // Enough commits that pages freed after the snapshot would be recycled
    // if the reclaim gate did not hold them.
    for (0..12) |round| {
        try db.put("v", try filled(a, 4 * format.ovf_data, @intCast(round + 20)));
        try db.put("pad", try filled(a, 2 * format.ovf_data, @intCast(round)));
    }
    try db.del("v");
    const got = (try snap.get(testing.allocator, "v")).?;
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, old, got);
}

test "overflow values: a key too long for an overflow reference is EntryTooLarge, and nothing is written" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "t.kvt", .{});
    defer db.close();
    var key: [page_size]u8 = @splat('k');
    var klen: usize = 1;
    while (format.fitsOverflowRef(klen + 1)) klen += 1;
    const big = try filled(testing.allocator, 2 * format.ovf_data, 3);
    defer testing.allocator.free(big);
    try db.put(key[0..klen], big); // the longest key that still fits
    try expectGet(&db, key[0..klen], big);
    const hw = db.meta_rec.high_water;
    try testing.expectError(error.EntryTooLarge, db.put(key[0 .. klen + 1], big));
    try testing.expectEqual(hw, db.meta_rec.high_water);
    try db.put("after", "ok"); // the Db is not poisoned by it
}

test "long keys: a tree of near-page-sized keys splits, reads, deletes and reopens consistently" {
    // Branch separators are copies of keys, so a branch can hold only one or
    // two of the longest keys. Every key length from "a few per leaf" up to
    // the longest that fits inline must still build a readable tree.
    const lens = [_]usize{ 300, 1000, 2000, 2040, 2047, 2048, 3000, 4000 };
    for (lens) |want_len| {
        var klen = want_len;
        while (!format.fitsInline(klen, 1)) klen -= 1;
        var sim = kv.SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.allow_overwrite = true;
        const n: usize = 40;
        {
            var db = try Db.open(testing.allocator, sim.storage(), "lk.kvt", .{});
            defer db.close();
            var key: [page_size]u8 = @splat('k');
            // A stride coprime to n scatters the insertion order.
            for (0..n) |i| {
                const id = (i * 17) % n;
                key[0] = @intCast(id);
                try db.put(key[0..klen], &[_]u8{@intCast(id)});
            }
            for (0..n) |id| {
                key[0] = @intCast(id);
                try expectGet(&db, key[0..klen], &[_]u8{@intCast(id)});
            }
            for (0..n) |id| {
                if (id % 2 == 0) continue;
                key[0] = @intCast(id);
                try db.del(key[0..klen]);
            }
        }
        var db = try Db.open(testing.allocator, sim.storage(), "lk.kvt", .{});
        defer db.close();
        var key: [page_size]u8 = @splat('k');
        for (0..n) |id| {
            key[0] = @intCast(id);
            if (id % 2 == 0) try expectGet(&db, key[0..klen], &[_]u8{@intCast(id)}) else try expectGet(&db, key[0..klen], null);
        }
    }
}

test "overflow values: a broken chain is Corrupt on read, and recovery refuses a tree that has one" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    const big = try filled(testing.allocator, 3 * format.ovf_data, 5);
    defer testing.allocator.free(big);
    var chain_page: PageId = undefined;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "c.kvt", .{});
        defer db.close();
        try db.put("v", big);
        try db.put("w", "second commit: both metas now reach the chain");
        var page: [page_size]u8 = undefined;
        try db.pager.readPage(db.meta_rec.root, &page);
        const leaf = format.Leaf.init(&page);
        const s = try leaf.search("v");
        try db.pager.readPage(try leaf.ovfFirst(s.index), &page);
        chain_page = format.overflowNext(&page).?; // the second page of three
        // A read that meets a page that is not an overflow page fails closed.
        sim.flipByte("c.kvt", @as(usize, chain_page) * page_size); // kind 2 -> 0x42
        try testing.expectError(error.Corrupt, db.get(testing.allocator, "v"));
    }
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "c.kvt", .{}));
}

/// `SimStorage` with a lending `preadRef`: a copy of the page on the heap,
/// freed on release. Enough to drive `getRef` through the borrow path.
const LendingSim = struct {
    sim: kv.SimStorage,
    vt: kv.Storage.VTable = undefined,

    fn storage(self: *LendingSim) kv.Storage {
        self.vt = self.sim.storage().vtable.*;
        self.vt.preadRef = preadRef;
        self.vt.releaseRef = releaseRef;
        return .{ .ctx = &self.sim, .vtable = &self.vt };
    }
    fn preadRef(ctx: *anyopaque, h: kv.Storage.Handle, len: usize, off: u64) kv.Storage.Error!?kv.Storage.Ref {
        const sim: *kv.SimStorage = @ptrCast(@alignCast(ctx));
        const buf = try testing.allocator.alloc(u8, len);
        errdefer testing.allocator.free(buf);
        if (try sim.storage().pread(h, buf, off) != len) {
            testing.allocator.free(buf);
            return null;
        }
        return .{ .bytes = buf, .token = buf.ptr };
    }
    fn releaseRef(_: *anyopaque, ref: kv.Storage.Ref) void {
        testing.allocator.free(ref.bytes);
    }
};

test "mmap FsStorage: snapshots held across commits that free, reuse and give back pages (model)" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs = kv.FsStorage.initMmap(testing.io, tmp.dir);
    fs.mmap_reserve = 16 * page_size; // remaps as the file grows
    var db = try Db.open(testing.allocator, fs.storage(), "m.kvt", .{});
    var model: std.AutoHashMapUnmanaged(u16, u32) = .empty;
    defer model.deinit(testing.allocator);
    var prng = std.Random.DefaultPrng.init(0x6d6d6170);
    const r = prng.random();
    var val: [200]u8 = undefined;
    // An old snapshot and the model of what it must keep seeing: a lent page
    // shows the file's live bytes, so a page rewritten under a reader of it
    // (recycled too early, or a kept branch not dropped) shows here.
    var held: ?Snapshot = null;
    defer if (held) |*h| h.release();
    var held_model: std.AutoHashMapUnmanaged(u16, u32) = .empty;
    defer held_model.deinit(testing.allocator);
    for (0..80) |round| {
        var tx = try db.begin();
        // Mostly deletes in some rounds: whole subtrees die, the file's tail
        // is given back, freed pages are reused by later rounds.
        const del_heavy = round % 7 == 3;
        for (0..r.intRangeAtMost(usize, 1, 120)) |_| {
            const k: u16 = r.uintLessThan(u16, 1500);
            var kb: [8]u8 = undefined;
            const key = try std.mem.print(&kb, "k{d:0>5}", .{k});
            if (del_heavy or r.uintLessThan(u8, 5) == 0) {
                try tx.del(key);
                _ = model.remove(k);
            } else {
                const gen: u32 = @intCast(round + 1);
                @memset(&val, @truncate(gen));
                std.mem.writeInt(u32, val[0..4], gen, .little);
                try tx.put(key, &val);
                try model.put(testing.allocator, k, gen);
            }
        }
        try tx.commit();
        if (round % 10 == 0) {
            if (held) |*h| h.release();
            held = try db.snapshot();
            held_model.clearRetainingCapacity();
            var it = model.iterator();
            while (it.next()) |e| try held_model.put(testing.allocator, e.key_ptr.*, e.value_ptr.*);
        }
        for (0..40) |_| {
            const k: u16 = r.uintLessThan(u16, 1500);
            var kb: [8]u8 = undefined;
            const key = try std.mem.print(&kb, "k{d:0>5}", .{k});
            for ([_]bool{ false, true }) |old| {
                const want = if (old) held_model.get(k) else model.get(k);
                var got = if (old) try held.?.getRef(key) else try db.getRef(key);
                defer if (got) |*g| g.release();
                try testing.expectEqual(want != null, got != null);
                if (want) |w| try testing.expectEqual(w, std.mem.readInt(u32, got.?.bytes[0..4], .little));
            }
        }
    }
    // The held snapshot's whole version, by cursor (borrowed leaf frames).
    var cur = try held.?.cursor();
    var n: usize = 0;
    try cur.first();
    while (try cur.next()) |e| : (n += 1) {
        const k = try std.fmt.parseInt(u16, e.key[1..], 10);
        try testing.expectEqual(held_model.get(k).?, std.mem.readInt(u32, e.val[0..4], .little));
    }
    cur.deinit();
    try testing.expectEqual(held_model.count(), n);
    held.?.release();
    held = null;
    db.close();
    // Reopened: the current version, by get.
    db = try Db.open(testing.allocator, fs.storage(), "m.kvt", .{});
    defer db.close();
    var it = model.iterator();
    while (it.next()) |e| {
        var kb: [8]u8 = undefined;
        const key = try std.mem.print(&kb, "k{d:0>5}", .{e.key_ptr.*});
        var got = (try db.getRef(key)).?;
        defer got.release();
        try testing.expectEqual(e.value_ptr.*, std.mem.readInt(u32, got.bytes[0..4], .little));
    }
}

test "overflow values: getRef lends an inline value and refuses an overflow one (get reads it)" {
    var ls: LendingSim = .{ .sim = kv.SimStorage.init(testing.allocator) };
    defer ls.sim.deinit();
    ls.sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, ls.storage(), "l.kvt", .{});
    defer db.close();
    const inline_val = try filled(testing.allocator, maxInline("i"), 1);
    defer testing.allocator.free(inline_val);
    const big = try filled(testing.allocator, maxInline("o") + 1, 2);
    defer testing.allocator.free(big);
    try db.put("i", inline_val);
    try db.put("o", big);
    var r = (try db.getRef("i")).?;
    try testing.expectEqualSlices(u8, inline_val, r.bytes);
    r.release();
    try testing.expectError(error.CannotLend, db.getRef("o"));
    try expectGet(&db, "o", big);
    // The leaf page lent for the refused lookup was released (testing.allocator
    // reports a leak otherwise).
}

test "Snapshot.getRef lends the snapshot's version, not a later commit's" {
    var ls: LendingSim = .{ .sim = kv.SimStorage.init(testing.allocator) };
    defer ls.sim.deinit();
    ls.sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, ls.storage(), "s.kvt", .{});
    defer db.close();
    try db.put("k", "old");
    var snap = try db.snapshot();
    defer snap.release();
    try db.put("k", "new");
    try db.put("j", "later");
    var r = (try snap.getRef("k")).?;
    try testing.expectEqualStrings("old", r.bytes);
    r.release();
    try testing.expect((try snap.getRef("j")) == null);
    var now = (try db.getRef("k")).?;
    try testing.expectEqualStrings("new", now.bytes);
    now.release();
}

// ── merging underfull nodes ─────────────────────────────────────────────────
// A node a commit leaves under a quarter full is merged with a sibling (and
// split again by bytes when the pair does not fit a page: a borrow).

const Fill = struct { leaves: usize = 0, branches: usize = 0, underfull_leaves: usize = 0 };

fn countFill(db: *Db, id: PageId, is_root: bool, fill: *Fill) !void {
    var page: [page_size]u8 = undefined;
    try db.pager.readPage(id, &page);
    switch (format.kindOf(&page).?) {
        .leaf => {
            fill.leaves += 1;
            var arena = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena.deinit();
            const b = try format.LeafBuilder.fromPage(arena.allocator(), &page);
            if (!is_root and b.underflows()) fill.underfull_leaves += 1;
        },
        .branch => {
            fill.branches += 1;
            const br = format.Branch.init(&page);
            var i: usize = 0;
            while (i <= try br.count()) : (i += 1) try countFill(db, try br.childAtIndex(i), false, fill);
        },
    }
}

test "scattered deletes merge underfull leaves and branches: the tree shrinks with its data" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "m.kvt", .{});
    defer db.close();
    const n = 3000;
    {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        var txn = try db.begin();
        for (0..n) |id| try txn.put(longKey(try arena.allocator().create([long_key_len]u8), id), "v");
        try txn.commit();
    }
    var before: Fill = .{};
    try countFill(&db, db.meta_rec.root, true, &before);

    // Keep one key in ten, deleted in scattered batches so every leaf is
    // touched by several commits, as a real retention or cleanup would.
    var prng = std.Random.DefaultPrng.init(7);
    var order: [n]u32 = undefined;
    for (&order, 0..) |*o, i| o.* = @intCast(i);
    prng.random().shuffle(u32, &order);
    var k: usize = 0;
    while (k < n) {
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        var txn = try db.begin();
        const end = @min(n, k + 250);
        for (order[k..end]) |id| if (id % 10 != 0)
            try txn.del(longKey(try arena.allocator().create([long_key_len]u8), id));
        try txn.commit();
        k = end;
        _ = try checkTreeShape(&db);
    }
    var after: Fill = .{};
    try countFill(&db, db.meta_rec.root, true, &after);
    const shape = try checkTreeShape(&db);
    try testing.expectEqual(@as(usize, n / 10), shape.keys);
    // Without merging, a scattered delete empties almost no leaf: nearly all
    // of the original leaves would stay, each a tenth full. With it the
    // leaves hold the survivors at a quarter full or more.
    try testing.expect(after.leaves * 4 <= before.leaves);
    try testing.expect(after.branches < before.branches);
    try testing.expect(after.underfull_leaves * 4 <= after.leaves);
    try expectMatchesEvery10th(&db, n);
}

fn expectMatchesEvery10th(db: *Db, n: usize) !void {
    var cur = try db.cursor();
    defer cur.deinit();
    try cur.first();
    var want: u64 = 0;
    while (try cur.next()) |e| : (want += 10) {
        try testing.expectEqual(want, std.mem.readInt(u64, e.key[0..8], .big));
        try testing.expectEqualStrings("v", e.val);
    }
    try testing.expectEqual(@as(u64, n), want);
}

test "a merge that does not fit a page is split again by bytes: leaves of mixed value sizes" {
    // Big and small values interleaved: a count midpoint would leave halves
    // of very different sizes; a byte split keeps both above a quarter.
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "b.kvt", .{});
    defer db.close();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const big = try filled(a, 1500, 1);
    var txn = try db.begin();
    for (0..400) |id| {
        var kb: [8]u8 = undefined;
        std.mem.writeInt(u64, &kb, id, .big);
        try txn.put(try a.dupe(u8, &kb), if (id % 7 == 0) big else "s");
    }
    try txn.commit();
    for (0..4) |round| {
        var t = try db.begin();
        for (0..400) |id| if (id % 4 == round) {
            var kb: [8]u8 = undefined;
            std.mem.writeInt(u64, &kb, id, .big);
            try t.del(try a.dupe(u8, &kb));
        };
        try t.commit();
        const shape = try checkTreeShape(&db);
        try testing.expectEqual(@as(usize, 400 - 100 * (round + 1)), shape.keys);
        var fill: Fill = .{};
        try countFill(&db, db.meta_rec.root, true, &fill);
        try testing.expect(fill.underfull_leaves * 4 <= fill.leaves);
        for (0..400) |id| {
            var kb: [8]u8 = undefined;
            std.mem.writeInt(u64, &kb, id, .big);
            try expectGet(&db, &kb, if (id % 4 <= round) null else if (id % 7 == 0) big else "s");
        }
    }
}

// ── giving the file's tail back ─────────────────────────────────────────────

fn fileBytes(sim: *kv.SimStorage, path: []const u8) usize {
    return sim.fileContent(path).?.len;
}

/// Fill `n` long keys in one commit, then delete all but the first `keep`.
fn fillThenShrink(db: *Db, n: usize, keep: usize) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var txn = try db.begin();
    for (0..n) |id| try txn.put(longKey(try a.create([long_key_len]u8), id), "v");
    try txn.commit();
    var del = try db.begin();
    for (keep..n) |id| try del.del(longKey(try a.create([long_key_len]u8), id));
    try del.commit();
}

/// A few ordinary commits: each moves the tree's live path to the lowest free
/// pages, and the next one can then give the emptied tail back.
fn touch(db: *Db, rounds: usize) !void {
    var kb: [long_key_len]u8 = undefined;
    for (0..rounds) |r| try db.put(longKey(&kb, 0), if (r % 2 == 0) "a" else "b");
}

test "a store that loses most of its data gives the end of its file back" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "g.kvt", .{});
    defer db.close();
    try fillThenShrink(&db, 3000, 100);
    const peak = db.meta_rec.high_water;
    try testing.expect(peak > 200);
    try touch(&db, 6);
    _ = try checkTreeShape(&db); // the pages given back are nobody's now
    // The tree of 100 keys is a dozen pages; the rest of the file is gone.
    try testing.expect(db.meta_rec.high_water * 4 < peak);
    try testing.expectEqual(@as(usize, @intCast(db.meta_rec.high_water * page_size)), fileBytes(&sim, "g.kvt"));
    var kb: [long_key_len]u8 = undefined;
    try expectGet(&db, longKey(&kb, 99), "v");
    try expectGet(&db, longKey(&kb, 100), null);

    // And it opens again: the metas agree with the shorter file.
    db.close();
    db = try Db.open(testing.allocator, sim.storage(), "g.kvt", .{});
    try expectGet(&db, longKey(&kb, 42), "v");
    _ = try checkTreeShape(&db);
}

test "the tail a snapshot can still reach stays until it is released" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "p.kvt", .{});
    defer db.close();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    {
        var txn = try db.begin();
        for (0..3000) |id| try txn.put(longKey(try arena.allocator().create([long_key_len]u8), id), "v");
        try txn.commit();
    }
    var snap = try db.snapshot();
    var released = false;
    defer if (!released) snap.release();
    const peak = db.meta_rec.high_water;
    {
        var del = try db.begin();
        for (100..3000) |id| try del.del(longKey(try arena.allocator().create([long_key_len]u8), id));
        try del.commit();
    }
    try touch(&db, 6);
    // Every page the snapshot's tree used is still there, and still its.
    try testing.expect(db.meta_rec.high_water >= peak);
    var kb: [long_key_len]u8 = undefined;
    const v = (try snap.get(testing.allocator, longKey(&kb, 2999))).?;
    testing.allocator.free(v);
    snap.release();
    released = true;
    try touch(&db, 6);
    try testing.expect(db.meta_rec.high_water * 4 < peak);
    _ = try checkTreeShape(&db);
}

test "shrink_min_pages = 0 never gives pages back; the default ignores a small free tail" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "n.kvt", .{ .shrink_min_pages = 0 });
    defer db.close();
    try fillThenShrink(&db, 3000, 100);
    const peak = db.meta_rec.high_water;
    try touch(&db, 6);
    try testing.expect(db.meta_rec.high_water >= peak);
    _ = try checkTreeShape(&db);

    // A store that frees fewer than 16 pages at its end keeps its file.
    var sim2 = kv.SimStorage.init(testing.allocator);
    defer sim2.deinit();
    sim2.allow_overwrite = true;
    var db2 = try Db.open(testing.allocator, sim2.storage(), "s.kvt", .{});
    defer db2.close();
    try fillThenShrink(&db2, 60, 50);
    const hw = db2.meta_rec.high_water;
    try touch(&db2, 6);
    try testing.expect(db2.meta_rec.high_water + 16 > hw);
}

test "overflow values: recovery refuses a chain whose last page is not an overflow page, or whose end is wrong" {
    const big = try filled(testing.allocator, 3 * format.ovf_data, 5);
    defer testing.allocator.free(big);
    for ([_]enum { kind_of_last, next_of_last, next_of_first }{ .kind_of_last, .next_of_last, .next_of_first }) |how| {
        var sim = kv.SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.allow_overwrite = true;
        var pages: [3]PageId = undefined;
        {
            var db = try Db.open(testing.allocator, sim.storage(), "e.kvt", .{});
            defer db.close();
            try db.put("v", big);
            try db.put("w", "second commit: both metas reach the chain");
            var page: [page_size]u8 = undefined;
            try db.pager.readPage(db.meta_rec.root, &page);
            const leaf = format.Leaf.init(&page);
            pages[0] = try leaf.ovfFirst((try leaf.search("v")).index);
            for (1..3) |k| {
                try db.pager.readPage(pages[k - 1], &page);
                pages[k] = format.overflowNext(&page).?;
            }
        }
        const off = @as(usize, switch (how) {
            .kind_of_last, .next_of_last => pages[2],
            .next_of_first => pages[0],
        }) * page_size;
        const bytes = sim.fileContent("e.kvt").?;
        switch (how) {
            // The last page, `next` still 0: only its kind byte is wrong.
            .kind_of_last => bytes[off] = @backingInt(format.NodeKind.leaf),
            // A chain that does not end where its length says.
            .next_of_last => std.mem.writeInt(u32, bytes[off + 4 ..][0..4], pages[0], .little),
            .next_of_first => std.mem.writeInt(u32, bytes[off + 4 ..][0..4], 0, .little),
        }
        try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "e.kvt", .{}));
    }
}

test "after the file is shortened the older meta still opens: it is the fallback if the newest breaks" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var kb: [long_key_len]u8 = undefined;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "f.kvt", .{});
        defer db.close();
        try fillThenShrink(&db, 3000, 100);
        const peak = db.meta_rec.high_water;
        // Commit until the file itself has shrunk, then once more.
        var r: usize = 0;
        while (fileBytes(&sim, "f.kvt") >= peak * page_size) : (r += 1) {
            try testing.expect(r < 10);
            try touch(&db, 1);
        }
    }
    // Break the newest meta: `recover` must fall back to the other slot,
    // whose high water the shortened file still has to cover.
    const bytes = sim.fileContent("f.kvt").?;
    var newest: usize = 0;
    var best: u64 = 0;
    for ([_]usize{ 0, 1 }) |slot| {
        const m = format.Meta.decode(bytes[slot * page_size ..][0..page_size]).?;
        if (m.txn_id >= best) {
            best = m.txn_id;
            newest = slot;
        }
    }
    sim.flipByte("f.kvt", newest * page_size + 12);
    var db = try Db.open(testing.allocator, sim.storage(), "f.kvt", .{});
    defer db.close();
    try testing.expectEqual(best - 1, db.meta_rec.txn_id);
    try expectGet(&db, longKey(&kb, 7), "v");
}

test "a free tail shorter than shrink_min_pages stays; one at least that long goes" {
    for ([_]u32{ 16, 2 }) |min| {
        var sim = kv.SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.allow_overwrite = true;
        var db = try Db.open(testing.allocator, sim.storage(), "q.kvt", .{ .shrink_min_pages = min });
        defer db.close();
        try fillThenShrink(&db, 200, 140);
        const hw = db.meta_rec.high_water;
        // The free tail here is three pages (the last live leaf sits just
        // below it): under the default threshold, over a threshold of 2.
        try touch(&db, 6);
        if (min == 16) {
            try testing.expect(db.meta_rec.high_water >= hw);
        } else {
            try testing.expect(db.meta_rec.high_water + 3 <= hw);
        }
        _ = try checkTreeShape(&db);
    }
}

// ── backward iteration and `copyTo` ──────────────────────────────────────────

const walk_val_max = 2 * page_size + 100;

/// Key `id`'s value in the walk and copy tests: a few bytes, or (every 97th
/// id) one past two overflow pages.
fn walkVal(buf: *[walk_val_max]u8, id: u64) []const u8 {
    const len: usize = if (id % 97 == 0) walk_val_max else 1 + id % 40;
    for (buf[0..len], 0..) |*b, i| b.* = @truncate(id *% 31 +% i);
    return buf[0..len];
}

fn expectWalkEntry(got: ?KV, id: u64) !void {
    var kb: [long_key_len]u8 = undefined;
    var vb: [walk_val_max]u8 = undefined;
    const e = got orelse return error.TestUnexpectedResult;
    try testing.expectEqualSlices(u8, longKey(&kb, id), e.key);
    try testing.expectEqualSlices(u8, walkVal(&vb, id), e.val);
}

test "a cursor walks both ways: a random walk of next, prev and all four seeks agrees with the gap model" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "w.kvt", .{});
    defer db.close();
    // Keys 0, 2, 4, ...: an odd probe falls between two of them.
    const n = 700;
    var kb: [long_key_len]u8 = undefined;
    var vb: [walk_val_max]u8 = undefined;
    var txn = try db.begin();
    for (0..n) |i| try txn.put(longKey(&kb, 2 * i), walkVal(&vb, 2 * i));
    try txn.commit();
    // Leaves under branches under the root: a step can cross two levels.
    try testing.expectEqual(@as(?usize, 2), (try checkTreeShape(&db)).depth);

    var cur = try db.cursor();
    defer cur.deinit();
    // Never positioned: nothing either way.
    try testing.expect(try cur.next() == null);
    try testing.expect(try cur.prev() == null);

    var prng = std.Random.DefaultPrng.init(0x6a9);
    const r = prng.random();
    // The model: the number of keys before the cursor.
    var gap: usize = 0;
    try cur.first();
    var stopped_at_start: usize = 0;
    var stopped_at_end: usize = 0;
    for (0..30_000) |_| {
        switch (r.uintLessThan(u8, 24)) {
            0 => {
                try cur.first();
                gap = 0;
            },
            1 => {
                try cur.last();
                gap = n;
            },
            2, 3 => {
                // Present, absent, below the first and past the last key.
                const probe = r.uintLessThan(u64, 2 * n + 2);
                const key = if (probe == 2 * n + 1) "" else longKey(&kb, probe);
                const after = r.boolean();
                if (after) try cur.seekAfter(key) else try cur.seek(key);
                gap = if (key.len == 0) 0 else @min(n, if (after) probe / 2 + 1 else (probe + 1) / 2);
            },
            else => |op| if (op % 2 == 0) {
                const got = try cur.next();
                if (gap == n) {
                    try testing.expect(got == null);
                    stopped_at_end += 1;
                } else {
                    try expectWalkEntry(got, 2 * gap);
                    gap += 1;
                }
            } else {
                const got = try cur.prev();
                if (gap == 0) {
                    try testing.expect(got == null);
                    stopped_at_start += 1;
                } else {
                    gap -= 1;
                    try expectWalkEntry(got, 2 * gap);
                }
            },
        }
    }
    // Teeth: the walk hit both ends and turned back from them.
    try testing.expect(stopped_at_start > 10 and stopped_at_end > 10);

    // A full reverse scan yields every key, largest first.
    try cur.last();
    var i: usize = n;
    while (try cur.prev()) |e| {
        i -= 1;
        try expectWalkEntry(e, 2 * i);
    }
    try testing.expectEqual(@as(usize, 0), i);
}

test "an empty store's cursor yields nothing from either end or any seek" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true; // creation syncs the root, then writes the metas
    var db = try Db.open(testing.allocator, sim.storage(), "e.kvt", .{});
    defer db.close();
    var cur = try db.cursor();
    defer cur.deinit();
    try cur.last();
    try testing.expect(try cur.prev() == null);
    try testing.expect(try cur.next() == null);
    try cur.seekAfter("k");
    try testing.expect(try cur.prev() == null);
    try testing.expect(try cur.next() == null);
}

/// What a bulk load promises beyond `checkTreeShape`: no node but the root
/// under a quarter full, and no branch with a single child.
fn checkCompact(db: *Db, id: PageId, is_root: bool) !void {
    var page: [page_size]u8 = undefined;
    try db.pager.readPage(id, &page);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    switch (format.kindOf(&page).?) {
        .leaf => if (!is_root) try testing.expect(!(try format.LeafBuilder.fromPage(arena.allocator(), &page)).underflows()),
        .branch => {
            const br = format.Branch.init(&page);
            try testing.expect((try br.count()) > 0);
            if (!is_root) try testing.expect(!(try format.BranchBuilder.fromPage(arena.allocator(), &page)).underflows());
            var i: usize = 0;
            while (i <= try br.count()) : (i += 1) try checkCompact(db, try br.childAtIndex(i), false);
        },
    }
}

fn expectSameEntries(a: *Db, b: *Db) !void {
    var ca = try a.cursor();
    defer ca.deinit();
    var cb = try b.cursor();
    defer cb.deinit();
    try ca.first();
    try cb.first();
    while (try ca.next()) |ea| {
        // `ea` borrows `ca`'s frame only, so stepping `cb` keeps it valid.
        const eb = (try cb.next()) orelse return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, ea.key, eb.key);
        try testing.expectEqualSlices(u8, ea.val, eb.val);
    }
    try testing.expect(try cb.next() == null);
}

test "copyTo writes a compact copy: the same entries, every page accounted for, nothing free, nodes full" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "s.kvt", .{});
    defer db.close();
    var kb: [long_key_len]u8 = undefined;
    var vb: [walk_val_max]u8 = undefined;
    // Churn: grow by commits (nodes half to fully used), then delete two of
    // every three keys and rewrite some -- free pages, holes below live ones.
    for (0..6) |round| {
        var txn = try db.begin();
        for (0..250) |j| {
            const id = round * 250 + j;
            try txn.put(longKey(&kb, id), walkVal(&vb, id));
        }
        try txn.commit();
    }
    {
        var txn = try db.begin();
        for (0..1500) |id| if (id % 3 != 0) try txn.del(longKey(&kb, id));
        for (0..1500) |id| if (id % 21 == 0) try txn.put(longKey(&kb, id), walkVal(&vb, id + 1));
        try txn.commit();
    }
    const src = try checkTreeShape(&db);
    try testing.expect(db.meta_rec.free_count > 0);

    try db.copyTo(sim.storage(), "c.kvt");
    try testing.expect(sim.fileContent("c.kvt.copy") == null);
    var copy = try Db.open(testing.allocator, sim.storage(), "c.kvt", .{});
    defer copy.close();
    try expectSameEntries(&db, &copy);
    // `checkTreeShape` accounts for every page below the high water; with an
    // empty freelist that is: metas, tree, overflow chains, nothing else.
    const got = try checkTreeShape(&copy);
    try testing.expectEqual(@as(u64, 0), copy.meta_rec.free_count);
    try testing.expectEqual(src.keys, got.keys);
    try testing.expectEqual(src.ovf_pages, got.ovf_pages);
    try checkCompact(&copy, copy.meta_rec.root, true);
    // Full nodes against the commit path's half-to-full ones, and the file
    // without the source's free pages.
    try testing.expect(got.tree_pages * 10 < src.tree_pages * 7);
    try testing.expect(copy.meta_rec.high_water < db.meta_rec.high_water);
    try testing.expectEqual(format.format_v3, copy.meta_rec.version);

    // The copy is a store like any other: it takes writes (its full leaves
    // split) and deletes, and reopens.
    {
        var txn = try copy.begin();
        for (0..1500) |id| if (id % 3 == 1) try txn.put(longKey(&kb, id), walkVal(&vb, id));
        for (0..1500) |id| if (id % 6 == 0) try txn.del(longKey(&kb, id));
        try txn.commit();
    }
    _ = try checkTreeShape(&copy);
    try testing.expectEqual(@as(?[]u8, null), try copy.get(testing.allocator, longKey(&kb, 6)));
    const v = (try copy.get(testing.allocator, longKey(&kb, 97 * 4))).?;
    defer testing.allocator.free(v);
    try testing.expectEqualSlices(u8, walkVal(&vb, 97 * 4), v);
}

const fat_key_len = 1000;

/// A key that fills a quarter of a page: four to a leaf, five children to a
/// branch, so a few hundred keys are three levels of branches.
fn fatKey(buf: *[fat_key_len]u8, id: u64) []const u8 {
    std.mem.writeInt(u64, buf[0..8], id, .big);
    @memset(buf[8..], 'f');
    return buf;
}

test "copyTo at every size from empty to three branch levels: no underfull node, no one-child branch" {
    var kb: [fat_key_len]u8 = undefined;
    var vb: [8]u8 = undefined;
    var deepest: usize = 0;
    for (0..400) |n| {
        var sim = kv.SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.allow_overwrite = true;
        var db = try Db.open(testing.allocator, sim.storage(), "s.kvt", .{});
        defer db.close();
        if (n > 0) {
            var txn = try db.begin();
            for (0..n) |id| try txn.put(fatKey(&kb, id), std.mem.print(&vb, "{d}", .{id}) catch unreachable);
            try txn.commit();
        }
        try db.copyTo(sim.storage(), "c.kvt");
        var copy = try Db.open(testing.allocator, sim.storage(), "c.kvt", .{});
        defer copy.close();
        const shape = try checkTreeShape(&copy);
        try testing.expectEqual(n, shape.keys);
        try checkCompact(&copy, copy.meta_rec.root, true);
        try expectSameEntries(&db, &copy);
        try testing.expectEqual(format.format_v2, copy.meta_rec.version);
        deepest = @max(deepest, shape.depth.?);
    }
    try testing.expectEqual(@as(usize, 3), deepest);
}

test "copyTo fills a leaf and a branch to their last byte" {
    // Keys of 1014 bytes and empty values: a leaf entry is 2 + 6 + 1014
    // bytes and a branch cell the same, so four entries plus the 8-byte
    // header fill a leaf exactly, and four cells after the leftmost child a
    // branch. 40 keys: 10 full leaves under 2 full branches under the root.
    var kb: [1014]u8 = undefined;
    @memset(&kb, 'x');
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "s.kvt", .{});
    defer db.close();
    var txn = try db.begin();
    for (0..40) |id| {
        std.mem.writeInt(u64, kb[0..8], id, .big);
        try txn.put(&kb, "");
    }
    try txn.commit();
    try db.copyTo(sim.storage(), "c.kvt");
    var copy = try Db.open(testing.allocator, sim.storage(), "c.kvt", .{});
    defer copy.close();
    const shape = try checkTreeShape(&copy);
    try testing.expectEqual(@as(usize, 40), shape.keys);
    try testing.expectEqual(@as(usize, 10 + 2 + 1), shape.tree_pages);
}

test "Snapshot.copyTo copies the pinned version while the writer moves on; it replaces an older copy, never the store itself" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "s.kvt", .{});
    defer db.close();
    try db.put("a", "1");
    try db.put("b", "2");
    var snap = try db.snapshot();
    try db.del("a");
    try db.put("c", "3");
    try snap.copyTo(sim.storage(), "p.kvt");
    snap.release();
    {
        var copy = try Db.open(testing.allocator, sim.storage(), "p.kvt", .{});
        defer copy.close();
        try expectGet(&copy, "a", "1");
        try testing.expectEqual(@as(?[]u8, null), try copy.get(testing.allocator, "c"));
    }
    // Over the older copy: now the newest version.
    try db.copyTo(sim.storage(), "p.kvt");
    {
        var copy = try Db.open(testing.allocator, sim.storage(), "p.kvt", .{});
        defer copy.close();
        try expectSameEntries(&db, &copy);
    }
    try testing.expectError(error.SamePath, db.copyTo(sim.storage(), "s.kvt"));
    try expectGet(&db, "c", "3");
}

// ── buckets ──────────────────────────────────────────────────────────────────

fn expectBucketGet(b: ReadBucket, key: []const u8, want: ?[]const u8) !void {
    const got = try b.get(testing.allocator, key);
    defer if (got) |g| testing.allocator.free(g);
    if (want) |w| try testing.expectEqualStrings(w, got orelse return error.TestExpectedValue) else try testing.expect(got == null);
}

test "buckets: nested key spaces apart from the root's and each other's, a sequence each, all surviving reopen" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "b.kvt", .{});
        defer db.close();
        try db.put("k", "root");
        try testing.expectEqual(format.format_v2, db.meta_rec.version);
        var txn = try db.begin();
        const a = try txn.createBucket("a");
        try a.put("k", "in a");
        const x = try a.createBucket("x");
        try x.put("k", "in a/x");
        try testing.expectEqual(@as(u64, 1), try a.nextSequence());
        try testing.expectEqual(@as(u64, 2), try a.nextSequence());
        const b = try txn.createBucket("b");
        try b.put("only-b", "1");
        // Reads inside the transaction see its own buffered writes.
        const v = (try x.get(testing.allocator, "k")).?;
        defer testing.allocator.free(v);
        try testing.expectEqualStrings("in a/x", v);
        try txn.commit();
        // The first bucket moves the store to v4, for good.
        try testing.expectEqual(format.format_v4, db.meta_rec.version);
        try db.put("later", "1");
        try testing.expectEqual(format.format_v4, db.meta_rec.version);
    }
    var db = try Db.open(testing.allocator, sim.storage(), "b.kvt", .{});
    defer db.close();
    try expectGet(&db, "k", "root");
    // A bucket is not a value: its name reads as absent.
    try expectGet(&db, "a", null);
    var snap = try db.snapshot();
    defer snap.release();
    const a = (try snap.bucket("a")).?;
    try expectBucketGet(a, "k", "in a");
    try expectBucketGet(a, "only-b", null);
    try testing.expectEqual(@as(u64, 2), a.sequence());
    const x = (try a.bucket("x")).?;
    try expectBucketGet(x, "k", "in a/x");
    try testing.expect((try snap.bucket("x")) == null); // not top-level
    try testing.expect((try snap.bucket("k")) == null); // a plain key
    const b = (try snap.bucket("b")).?;
    try expectBucketGet(b, "only-b", "1");
    // The root's cursor yields the buckets, flagged, in key order.
    var cur = try snap.cursor();
    defer cur.deinit();
    try cur.first();
    const want = [_]struct { []const u8, bool }{ .{ "a", true }, .{ "b", true }, .{ "k", false }, .{ "later", false } };
    for (want) |w| {
        const e = (try cur.next()).?;
        try testing.expectEqualStrings(w[0], e.key);
        try testing.expectEqual(w[1], e.bucket);
        if (e.bucket) try testing.expectEqual(@as(usize, 0), e.val.len);
    }
    try testing.expect((try cur.next()) == null);
    _ = try checkTreeShape(&db);
}

test "buckets: misuse is refused, and a refused commit leaves the store as it was" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "b.kvt", .{});
    defer db.close();
    {
        var txn = try db.begin();
        const a = try txn.createBucket("a");
        _ = try a.createBucket("x");
        try a.put("plain", "v");
        try txn.put("p", "plain");
        try testing.expectError(error.BucketExists, txn.createBucket("a"));
        try testing.expectError(error.InvalidBucketName, txn.createBucket(""));
        var long: [format.page_size]u8 = undefined;
        @memset(&long, 'n');
        try testing.expectError(error.InvalidBucketName, txn.createBucket(&long));
        // `p` was put in this transaction: it cannot become a bucket in it.
        try testing.expectError(error.IncompatibleValue, txn.createBucket("p"));
        try testing.expectError(error.BucketNotFound, txn.deleteBucket("nope"));
        try testing.expect((try txn.bucket("nope")) == null);
        try txn.commit();
    }
    const before_meta = db.meta_rec;
    {
        var txn = try db.begin();
        try testing.expectError(error.BucketExists, txn.createBucket("a"));
        // A committed plain key cannot become a bucket, nor a bucket's plain key.
        try testing.expectError(error.IncompatibleValue, txn.createBucket("p"));
        const a = (try txn.bucket("a")).?;
        try testing.expectError(error.IncompatibleValue, a.createBucket("plain"));
        // IfNotExists hands back the one that is there.
        const again = try txn.createBucketIfNotExists("a");
        try testing.expectEqual(a.idx, again.idx);
        txn.rollback();
    }
    // A plain put or delete over a bucket is refused by the commit -- at the
    // top level and inside a bucket -- and the store does not move.
    for ([_]bool{ false, true }) |nested| for ([_]bool{ false, true }) |is_del| {
        var txn = try db.begin();
        try txn.put("fine", "1");
        if (nested) {
            const a = (try txn.bucket("a")).?;
            if (is_del) try a.del("x") else try a.put("x", "v");
        } else {
            if (is_del) try txn.del("a") else try txn.put("a", "v");
        }
        try testing.expectError(error.IncompatibleValue, txn.commit());
        try testing.expectEqual(before_meta.txn_id, db.meta_rec.txn_id);
        try testing.expect(!db.poisoned);
    };
    try expectGet(&db, "fine", null);
    // A handle to a deleted bucket -- or to one inside it -- is dead.
    {
        var txn = try db.begin();
        const a = (try txn.bucket("a")).?;
        const x = (try a.bucket("x")).?;
        try txn.deleteBucket("a");
        try testing.expectError(error.BucketNotFound, a.put("k", "v"));
        try testing.expectError(error.BucketNotFound, x.put("k", "v"));
        try testing.expectError(error.BucketNotFound, x.sequence());
        try testing.expect((try txn.bucket("a")) == null);
        // Created again it is a new, empty bucket, without the old `x`.
        const a2 = try txn.createBucket("a");
        try testing.expect((try a2.bucket("x")) == null);
        try testing.expect((try a2.get(testing.allocator, "plain")) == null);
        try testing.expectEqual(@as(u64, 0), try a2.sequence());
        try a2.put("new", "1");
        try txn.commit();
    }
    var snap = try db.snapshot();
    defer snap.release();
    const a = (try snap.bucket("a")).?;
    try expectBucketGet(a, "new", "1");
    try expectBucketGet(a, "plain", null);
    try testing.expect((try a.bucket("x")) == null);
    // Every page of the old `a` went to the freelist.
    _ = try checkTreeShape(&db);
}

test "buckets: deleting one frees every page of it, and a snapshot taken before still reads it all" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "b.kvt", .{ .shrink_min_pages = 0 });
    defer db.close();
    var big: [3 * format.page_size]u8 = undefined;
    @memset(&big, 'B');
    var kb: [16]u8 = undefined;
    {
        var txn = try db.begin();
        const a = try txn.createBucket("a");
        const x = try a.createBucket("x");
        for (0..2000) |i| {
            const k = try std.mem.print(&kb, "key{d:0>6}", .{i});
            try a.put(k, if (i % 100 == 0) &big else "value-0123456789");
            if (i % 4 == 0) try x.put(k, "nested");
        }
        try txn.put("root", "1");
        try txn.commit();
    }
    const full = try checkTreeShape(&db);
    try testing.expectEqual(@as(usize, 2), full.buckets);
    try testing.expect(full.ovf_pages >= 20 * 3);
    var old = try db.snapshot();
    {
        var txn = try db.begin();
        try txn.deleteBucket("a");
        try txn.commit();
    }
    // A few more commits: they may recycle only what the snapshot cannot reach.
    for (0..5) |i| try db.put(try std.mem.print(&kb, "more{d}", .{i}), &big);
    const after = try checkTreeShape(&db);
    try testing.expectEqual(@as(usize, 0), after.buckets);
    const oa = (try old.bucket("a")).?;
    for (0..2000) |i| {
        const k = try std.mem.print(&kb, "key{d:0>6}", .{i});
        const got = (try oa.get(testing.allocator, k)).?;
        defer testing.allocator.free(got);
        try testing.expectEqual(@as(usize, if (i % 100 == 0) big.len else 16), got.len);
    }
    try expectBucketGet((try oa.bucket("x")).?, "key000004", "nested");
    old.release();
    // With the snapshot gone, the bucket's pages are reused: the file stops growing.
    const hw = db.meta_rec.high_water;
    for (0..5) |i| try db.put(try std.mem.print(&kb, "again{d}", .{i}), &big);
    try testing.expectEqual(hw, db.meta_rec.high_water);
    _ = try checkTreeShape(&db);
}

test "buckets: copyTo carries them, nested and with overflow values, compactly" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "b.kvt", .{});
    defer db.close();
    var big: [2 * format.page_size]u8 = undefined;
    @memset(&big, 'C');
    var kb: [16]u8 = undefined;
    {
        var txn = try db.begin();
        for (0..300) |i| try txn.put(try std.mem.print(&kb, "r{d:0>5}", .{i}), "root-value");
        const a = try txn.createBucket("m-bucket");
        _ = try a.nextSequence();
        const x = try a.createBucket("x");
        _ = try txn.createBucket("empty");
        for (0..700) |i| {
            const k = try std.mem.print(&kb, "k{d:0>5}", .{i});
            try a.put(k, if (i % 50 == 0) &big else "in-a");
            try x.put(k, "in-x");
        }
        try txn.commit();
    }
    try db.copyTo(sim.storage(), "copy.kvt");
    var copy = try Db.open(testing.allocator, sim.storage(), "copy.kvt", .{});
    defer copy.close();
    try testing.expectEqual(format.format_v4, copy.meta_rec.version);
    try testing.expectEqual(@as(u64, 0), copy.meta_rec.free_count);
    const shape = try checkTreeShape(&copy);
    try testing.expectEqual(@as(usize, 3), shape.buckets);
    var s1 = try db.snapshot();
    defer s1.release();
    var s2 = try copy.snapshot();
    defer s2.release();
    try expectSameTree(s1.root, &db.pager, s2.root, &copy.pager);
    try testing.expectEqual(@as(u64, 1), (try s2.bucket("m-bucket")).?.sequence());
}

/// Two trees hold the same entries, buckets compared by content and sequence.
fn expectSameTree(ra: PageId, pa: *Pager, rb: PageId, pb: *Pager) !void {
    var ca = try Cursor.init(testing.allocator, pa, ra);
    defer ca.deinit();
    var cb = try Cursor.init(testing.allocator, pb, rb);
    defer cb.deinit();
    try ca.first();
    try cb.first();
    while (try ca.next()) |ea| {
        const eb = (try cb.next()).?;
        try testing.expectEqualStrings(ea.key, eb.key);
        try testing.expectEqual(ea.bucket, eb.bucket);
        if (ea.bucket) {
            const ha = try ca.yieldedBucket();
            const hb = try cb.yieldedBucket();
            try testing.expectEqual(ha.seq, hb.seq);
            try expectSameTree(ha.root, pa, hb.root, pb);
        } else try testing.expectEqualSlices(u8, ea.val, eb.val);
    }
    try testing.expect((try cb.next()) == null);
}

/// The nested model of a store for the random test below: keys and buckets
/// per bucket, by name.
const MBucket = struct {
    kvs: std.StringArrayHashMapUnmanaged([]const u8) = .empty,
    subs: std.StringArrayHashMapUnmanaged(*MBucket) = .empty,
    seq: u64 = 0,

    fn clone(self: *const MBucket, a: Allocator) !*MBucket {
        const c = try a.create(MBucket);
        c.* = .{ .seq = self.seq, .kvs = try self.kvs.clone(a) };
        for (self.subs.keys(), self.subs.values()) |k, v| try c.subs.put(a, k, try v.clone(a));
        return c;
    }
};

/// The store's tree at `root` read back into an `MBucket`.
fn observe(a: Allocator, pager: *Pager, root: PageId, seq: u64) !*MBucket {
    const m = try a.create(MBucket);
    m.* = .{ .seq = seq };
    var cur = try Cursor.init(testing.allocator, pager, root);
    defer cur.deinit();
    try cur.first();
    while (try cur.next()) |e| {
        const k = try a.dupe(u8, e.key);
        if (e.bucket) {
            const hdr = try cur.yieldedBucket();
            try m.subs.put(a, k, try observe(a, pager, hdr.root, hdr.seq));
        } else try m.kvs.put(a, k, try a.dupe(u8, e.val));
    }
    return m;
}

fn expectSameModel(want: *const MBucket, got: *const MBucket) !void {
    try testing.expectEqual(want.seq, got.seq);
    try testing.expectEqual(want.kvs.count(), got.kvs.count());
    for (want.kvs.keys(), want.kvs.values()) |k, v| try testing.expectEqualSlices(u8, v, got.kvs.get(k) orelse return error.TestMissingKey);
    try testing.expectEqual(want.subs.count(), got.subs.count());
    for (want.subs.keys(), want.subs.values()) |k, v| try expectSameModel(v, got.subs.get(k) orelse return error.TestMissingBucket);
}

test "buckets: random transactions over two levels of buckets agree with a nested model, open snapshots and reopens included" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var prng = std.Random.DefaultPrng.init(0xb0c4e75);
    const r = prng.random();
    var big: [format.page_size + 100]u8 = undefined;
    @memset(&big, 'v');
    const names = [_][]const u8{ "a", "b", "c" };
    const inner = [_][]const u8{ "x", "y" };

    var model = try a.create(MBucket);
    model.* = .{};
    var db = try Db.open(testing.allocator, sim.storage(), "m.kvt", .{});
    defer db.close();
    const Held = struct { snap: Snapshot, model: *MBucket };
    var held: std.ArrayList(Held) = .empty;
    defer held.deinit(testing.allocator);

    var kb: [8]u8 = undefined;
    for (0..400) |round| {
        var txn = try db.begin();
        var next = try model.clone(a);
        for (0..r.intRangeAtMost(usize, 1, 12)) |_| {
            // Pick a target: the root, a top-level bucket, or one inside it.
            const depth = r.uintLessThan(u8, 3);
            const n1 = names[r.uintLessThan(usize, names.len)];
            const n2 = inner[r.uintLessThan(usize, inner.len)];
            const key = try std.mem.print(&kb, "k{d:0>2}", .{r.uintLessThan(u8, 40)});
            const val: []const u8 = if (r.uintLessThan(u8, 20) == 0) &big else try a.print("v{d}", .{r.int(u16)});
            const op = r.uintLessThan(u8, 10);
            if (depth == 0) {
                if (op < 6) {
                    try txn.put(key, val);
                    try next.kvs.put(a, try a.dupe(u8, key), val);
                } else {
                    try txn.del(key);
                    _ = next.kvs.orderedRemove(key);
                }
                continue;
            }
            // Bucket structure ops first, at the chosen depth.
            if (op == 0) {
                if (depth == 1) {
                    if (next.subs.contains(n1)) {
                        try txn.deleteBucket(n1);
                        _ = next.subs.orderedRemove(n1);
                    } else try testing.expectError(error.BucketNotFound, txn.deleteBucket(n1));
                } else if (next.subs.get(n1)) |m1| {
                    const b1 = (try txn.bucket(n1)).?;
                    if (m1.subs.contains(n2)) {
                        try b1.deleteBucket(n2);
                        _ = m1.subs.orderedRemove(n2);
                    } else try testing.expectError(error.BucketNotFound, b1.deleteBucket(n2));
                }
                continue;
            }
            const b1 = try txn.createBucketIfNotExists(n1);
            const m1 = next.subs.get(n1) orelse blk: {
                const nb = try a.create(MBucket);
                nb.* = .{};
                try next.subs.put(a, n1, nb);
                break :blk nb;
            };
            var b = b1;
            var m = m1;
            if (depth == 2) {
                b = try b1.createBucketIfNotExists(n2);
                m = m1.subs.get(n2) orelse blk: {
                    const nb = try a.create(MBucket);
                    nb.* = .{};
                    try m1.subs.put(a, n2, nb);
                    break :blk nb;
                };
            }
            if (op == 1) {
                try testing.expectEqual(m.seq + 1, try b.nextSequence());
                m.seq += 1;
            } else if (op < 7) {
                try b.put(key, val);
                try m.kvs.put(a, try a.dupe(u8, key), val);
            } else {
                try b.del(key);
                _ = m.kvs.orderedRemove(key);
            }
            // The transaction reads its own writes.
            const got = try b.get(testing.allocator, key);
            defer if (got) |g| testing.allocator.free(g);
            const want = m.kvs.get(key);
            try testing.expectEqual(want == null, got == null);
            if (want) |w| try testing.expectEqualSlices(u8, w, got.?);
        }
        if (r.uintLessThan(u8, 8) == 0) {
            txn.rollback();
        } else {
            try txn.commit();
            model = next;
        }
        try expectSameModel(model, try observe(a, &db.pager, db.meta_rec.root, 0));
        _ = try checkTreeShape(&db);
        // Hold a few snapshots across later commits; each must keep reading
        // its own version.
        if (r.uintLessThan(u8, 6) == 0 and held.items.len < 4)
            try held.append(testing.allocator, .{ .snap = try db.snapshot(), .model = try model.clone(a) });
        if (held.items.len > 0 and r.uintLessThan(u8, 5) == 0) {
            var h = held.swapRemove(r.uintLessThan(usize, held.items.len));
            try expectSameModel(h.model, try observe(a, &db.pager, h.snap.root, 0));
            h.snap.release();
        }
        if (round % 97 == 96 and held.items.len == 0) {
            db.close();
            db = try Db.open(testing.allocator, sim.storage(), "m.kvt", .{});
            try expectSameModel(model, try observe(a, &db.pager, db.meta_rec.root, 0));
        }
    }
    for (held.items) |*h| {
        try expectSameModel(h.model, try observe(a, &db.pager, h.snap.root, 0));
        h.snap.release();
    }
}

test "buckets: recover rejects a version whose bucket cell is corrupt and adopts the one before" {
    // The newest version's root leaf is the only page that changed in the
    // last commit; corrupt its bucket cell -- the nested root pointing out of
    // the file, or a header length that is no header -- and `recover` must
    // refuse that meta and fall back to the previous version, which has its
    // own, intact copy of the cell.
    for ([_]bool{ false, true }) |corrupt_len| {
        var sim = kv.SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.allow_overwrite = true;
        var cell_off: usize = undefined;
        {
            var db = try Db.open(testing.allocator, sim.storage(), "c.kvt", .{});
            defer db.close();
            var txn = try db.begin();
            // `b` sits between `a` and `z`, so its cell is not the page's
            // last: a longer length still stays inside the page, and only the
            // exact-header-length check can refuse it.
            const b = try txn.createBucket("b");
            try b.put("k", "v");
            try txn.put("a", &(@as([200]u8, @splat('p')))); // room after `b`'s cell
            try txn.commit();
            try db.put("z", "newest");
            var page: [page_size]u8 = undefined;
            try db.pager.readPage(db.meta_rec.root, &page);
            const leaf = format.Leaf.init(&page);
            const s = try leaf.search("b");
            try testing.expect(s.found and try leaf.isBucket(s.index));
            const o = std.mem.readInt(u16, page[8 + 2 * @as(usize, s.index) ..][0..2], .little);
            const page_off = @as(usize, db.meta_rec.root) * page_size;
            // val_len's low byte (12 -> 76), or the nested root's high byte (the key is 1 byte).
            cell_off = page_off + o + @as(usize, if (corrupt_len) 2 else 6 + 1 + 3);
        }
        sim.flipByte("c.kvt", cell_off);
        var db = try Db.open(testing.allocator, sim.storage(), "c.kvt", .{});
        defer db.close();
        try expectGet(&db, "z", null); // the newest version was refused
        var snap = try db.snapshot();
        defer snap.release();
        try expectBucketGet((try snap.bucket("b")).?, "k", "v");
    }
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// ── audit (mutation survivors): corruption guards and boundaries ──

/// Byte offset in the file of the `cell_off`-th byte after the cell of `key`
/// in the leaf page `page_id` (`cell_off` 0 = the cell's key length field).
fn cellOffset(db: *Db, page_id: PageId, key: []const u8) !usize {
    var page: [page_size]u8 = undefined;
    try db.pager.readPage(page_id, &page);
    const leaf = format.Leaf.init(&page);
    const s = try leaf.search(key);
    try testing.expect(s.found);
    const o = std.mem.readInt(u16, page[8 + 2 * @as(usize, s.index) ..][0..2], .little);
    return @as(usize, page_id) * page_size + o;
}

/// Overwrite the u32 at `off` of the file `path`.
fn pokeU32(sim: *kv.SimStorage, path: []const u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, sim.fileContent(path).?[off..][0..4], v, .little);
}

test "references into the uncommitted tail are Corrupt: an overflow chain on read and on overwrite, a bucket tree on delete" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "t.kvt", .{});
    defer db.close();
    // One byte past inline: a single overflow page holds it.
    const v = try filled(testing.allocator, maxInline("v") + 1, 7);
    defer testing.allocator.free(v);
    try db.put("v", v);
    {
        var txn = try db.begin();
        const b = try txn.createBucket("b");
        try b.put("k", "1");
        try txn.commit();
    }
    // Two valid-looking pages BEYOND the high water, inside the file: an
    // overflow page and an empty leaf. Only the bound keeps a reference from
    // following them.
    const tail: PageId = @intCast(db.meta_rec.high_water);
    var page: [page_size]u8 = undefined;
    format.encodeOverflow(&page, 0, v);
    try db.pager.writePage(tail, &page);
    format.encodeEmptyLeaf(&page);
    try db.pager.writePage(tail + 1, &page);
    const root = db.meta_rec.root;
    pokeU32(&sim, "t.kvt", try cellOffset(&db, root, "v") + 6 + 1, tail);
    pokeU32(&sim, "t.kvt", try cellOffset(&db, root, "b") + 6 + 1, tail + 1);

    try testing.expectError(error.Corrupt, db.get(testing.allocator, "v")); // readOverflow
    try testing.expectError(error.Corrupt, db.put("v", "new")); // freeOverflow
    try testing.expectEqual(db.meta_rec.high_water, db.pager.high_water);
    {
        var txn = try db.begin();
        try txn.deleteBucket("b");
        try testing.expectError(error.Corrupt, txn.commit()); // freeSubtree
    }
    try testing.expect(!db.poisoned);
    try testing.expectEqual(db.meta_rec.high_water, db.pager.high_water);
}

test "a bucket tree that loops back on itself is Corrupt when it is freed, not an endless walk" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "t.kvt", .{});
    defer db.close();
    {
        var txn = try db.begin();
        const b = try txn.createBucket("b");
        _ = try b.createBucket("n");
        try txn.commit();
    }
    const broot = (try lookupCell(&db.pager, db.meta_rec.root, "b")).bucket.root;
    // `b`'s leaf holds the cell of `n`: point its tree at `b`'s own root.
    pokeU32(&sim, "t.kvt", try cellOffset(&db, broot, "n") + 6 + 1, broot);
    var txn = try db.begin();
    try txn.deleteBucket("b");
    try testing.expectError(error.Corrupt, txn.commit());
    try testing.expect(!db.poisoned);
}

test "recovery refuses a bucket cell that points back into the tree or past the high water, and adopts the version before" {
    for ([_]bool{ false, true }) |loop| {
        var sim = kv.SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.allow_overwrite = true;
        var cell: usize = undefined;
        var target: PageId = undefined;
        {
            var db = try Db.open(testing.allocator, sim.storage(), "c.kvt", .{});
            defer db.close();
            var txn = try db.begin();
            const b = try txn.createBucket("b");
            try b.put("k", "v");
            try txn.commit();
            try db.put("z", "newest");
            // An empty leaf past the high water, inside the file.
            var page: [page_size]u8 = undefined;
            format.encodeEmptyLeaf(&page);
            const tail: PageId = @intCast(db.meta_rec.high_water);
            try db.pager.writePage(tail, &page);
            target = if (loop) db.meta_rec.root else tail;
            cell = try cellOffset(&db, db.meta_rec.root, "b") + 6 + 1;
        }
        pokeU32(&sim, "c.kvt", cell, target);
        var db = try Db.open(testing.allocator, sim.storage(), "c.kvt", .{});
        defer db.close();
        try expectGet(&db, "z", null); // the newest version was refused
        var snap = try db.snapshot();
        defer snap.release();
        try expectBucketGet((try snap.bucket("b")).?, "k", "v");
    }
}

test "a freelist chain that loops back on itself is a refused commit, not an endless read" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "f.kvt", .{ .shrink_min_pages = 0 });
    defer db.close();
    for (0..8) |i| try db.put("k", if (i % 2 == 0) "a" else "b");
    const head = db.meta_rec.free_root;
    try testing.expect(head != 0);
    // The page's `next` pointer (bytes 2..6) names the page itself.
    pokeU32(&sim, "f.kvt", @as(usize, head) * page_size + 2, head);
    try testing.expectError(error.Storage, db.put("k", "c"));
    try testing.expect(!db.poisoned);
}

test "recovery refuses a meta whose free count is not what its freelist chain holds" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var newest: format.Meta = undefined;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "m.kvt", .{ .shrink_min_pages = 0 });
        defer db.close();
        for (0..8) |i| try db.put("k", if (i % 2 == 0) "a" else "b");
        newest = db.meta_rec;
        try testing.expect(newest.free_root != 0 and newest.free_count > 0);
    }
    // Re-seal the newest meta (CRC and all) with a count one too high.
    var bad = newest;
    bad.free_count += 1;
    var page: [page_size]u8 = undefined;
    bad.encode(&page);
    const bytes = sim.fileContent("m.kvt").?;
    for ([_]PageId{ format.meta_page_a, format.meta_page_b }) |slot| {
        const m = format.Meta.decode(bytes[@as(usize, slot) * page_size ..][0..page_size]).?;
        if (m.txn_id == newest.txn_id) @memcpy(bytes[@as(usize, slot) * page_size ..][0..page_size], &page);
    }
    var db = try Db.open(testing.allocator, sim.storage(), "m.kvt", .{ .shrink_min_pages = 0 });
    defer db.close();
    try testing.expectEqual(newest.txn_id - 1, db.meta_rec.txn_id);
}

test "a refused commit hands back the pages it grew: the pager is at the committed high water again" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "r.kvt", .{});
    defer db.close();
    {
        var txn = try db.begin();
        const b = try txn.createBucket("b");
        try b.put("k", "1");
        try txn.commit();
    }
    // The bucket's own tree is rewritten (pages grown) before the plain delete
    // of its name is found to collide with it.
    var txn = try db.begin();
    const b = (try txn.bucket("b")).?;
    var big: [1500]u8 = undefined;
    @memset(&big, 'x');
    for (0..10) |i| {
        var kb: [8]u8 = undefined;
        try b.put(try std.mem.print(&kb, "k{d}", .{i}), &big);
    }
    try txn.del("b");
    const before = db.meta_rec;
    try testing.expectError(error.IncompatibleValue, txn.commit());
    try testing.expectEqual(before.txn_id, db.meta_rec.txn_id);
    try testing.expectEqual(before.high_water, db.pager.high_water);
    try db.put("after", "1");
    try testing.expect(db.pager.high_water <= before.high_water + 4);
}

test "a bucket whose sequence alone changed keeps its tree: the same root page" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "q.kvt", .{});
    defer db.close();
    {
        var txn = try db.begin();
        const b = try txn.createBucket("b");
        try b.put("k", "1");
        try txn.commit();
    }
    const h0 = (try lookupCell(&db.pager, db.meta_rec.root, "b")).bucket;
    {
        var txn = try db.begin();
        _ = try (try txn.bucket("b")).?.nextSequence();
        try txn.commit();
    }
    const h1 = (try lookupCell(&db.pager, db.meta_rec.root, "b")).bucket;
    try testing.expectEqual(h0.root, h1.root);
    try testing.expectEqual(h0.seq + 1, h1.seq);
}

test "a file of one page, even one holding a valid meta, is not a kvtree store" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    {
        var db = try Db.open(testing.allocator, sim.storage(), "o.kvt", .{});
        defer db.close();
        try db.put("a", "1");
    }
    const s = sim.storage();
    const h = try s.open("o.kvt", .open_or_create);
    try s.truncate(h, page_size);
    s.close(h);
    try testing.expectError(error.NotAKvtreeFile, Db.open(testing.allocator, sim.storage(), "o.kvt", .{}));
}

test "a file longer than its meta says (the tail was just given back) reopens with the pager at the meta's high water" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "g.kvt", .{ .shrink_min_pages = 2 });
    defer db.close();
    try fillThenShrink(&db, 200, 140);
    // One commit at a time until the one that gives the tail back: the file is
    // shortened only by the commit after it.
    const peak = db.meta_rec.high_water;
    var rounds: usize = 0;
    while (db.meta_rec.high_water >= peak and rounds < 10) : (rounds += 1) try touch(&db, 1);
    try testing.expect(rounds < 10);
    try testing.expect(fileBytes(&sim, "g.kvt") > db.meta_rec.high_water * page_size);
    db.close();
    db = try Db.open(testing.allocator, sim.storage(), "g.kvt", .{ .shrink_min_pages = 2 });
    try testing.expectEqual(db.meta_rec.high_water, db.pager.high_water);
    _ = try checkTreeShape(&db);
}

test "a free tail of exactly shrink_min_pages goes; one page fewer stays" {
    for ([_]u32{ 3, 4 }) |min| {
        var sim = kv.SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.allow_overwrite = true;
        var db = try Db.open(testing.allocator, sim.storage(), "q.kvt", .{ .shrink_min_pages = min });
        defer db.close();
        try fillThenShrink(&db, 200, 140);
        const hw = db.meta_rec.high_water;
        try touch(&db, 6);
        // The free tail here is three pages (see the test above).
        if (min == 3) {
            try testing.expect(db.meta_rec.high_water + 3 <= hw);
        } else {
            try testing.expect(db.meta_rec.high_water >= hw);
        }
        _ = try checkTreeShape(&db);
    }
}

test "getRef of a bucket's name finds nothing, as get does" {
    var ls: LendingSim = .{ .sim = kv.SimStorage.init(testing.allocator) };
    defer ls.sim.deinit();
    ls.sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, ls.storage(), "l.kvt", .{});
    defer db.close();
    {
        var txn = try db.begin();
        _ = try txn.createBucket("b");
        try txn.put("p", "plain");
        try txn.commit();
    }
    try testing.expect((try db.getRef("b")) == null);
    try expectGet(&db, "b", null);
    var r = (try db.getRef("p")).?;
    try testing.expectEqualStrings("plain", r.bytes);
    r.release();
}

test "buckets: deleting a bucket kills the handles of every level below it, not only its children's" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "d.kvt", .{});
    defer db.close();
    var txn = try db.begin();
    const a = try txn.createBucket("a");
    const c = try a.createBucket("c");
    const g = try c.createBucket("g");
    const h = try g.createBucket("h");
    try txn.deleteBucket("a");
    for ([_]Bucket{ a, c, g, h }) |x| {
        try testing.expectError(error.BucketNotFound, x.put("k", "v"));
        try testing.expectError(error.BucketNotFound, x.sequence());
    }
    try txn.commit();
    var snap = try db.snapshot();
    defer snap.release();
    try testing.expect((try snap.bucket("a")) == null);
}

test "copyTo writes both meta slots, the same meta at txn 0" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "s.kvt", .{});
    defer db.close();
    try db.put("a", "1");
    try db.copyTo(sim.storage(), "c.kvt");
    const bytes = sim.fileContent("c.kvt").?;
    const a = format.Meta.decode(bytes[0..page_size]).?;
    const b = format.Meta.decode(bytes[page_size..][0..page_size]).?;
    try testing.expectEqual(@as(u64, 0), a.txn_id);
    try testing.expectEqual(a, b);
}

test "a commit rewrites only the path it touches: every other child of the root keeps its page" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "s.kvt", .{});
    defer db.close();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    {
        var txn = try db.begin();
        for (0..300) |id| try txn.put(longKey(try arena.allocator().create([long_key_len]u8), id), "v");
        try txn.commit();
    }
    var before: [page_size]u8 = undefined;
    var after: [page_size]u8 = undefined;
    try db.pager.readPage(db.meta_rec.root, &before);
    try testing.expectEqual(format.NodeKind.branch, format.kindOf(&before).?);
    const n = try format.Branch.init(&before).count();
    try testing.expect(n >= 2);
    var kb: [long_key_len]u8 = undefined;
    try db.put(longKey(&kb, 150), "changed");
    try db.pager.readPage(db.meta_rec.root, &after);
    try testing.expectEqual(format.NodeKind.branch, format.kindOf(&after).?);
    try testing.expectEqual(n, try format.Branch.init(&after).count());
    var moved: usize = 0;
    for (0..@as(usize, n) + 1) |i| {
        if ((try format.Branch.init(&before).childAtIndex(i)) != (try format.Branch.init(&after).childAtIndex(i))) moved += 1;
    }
    try testing.expectEqual(@as(usize, 1), moved);
}

test "an empty transaction commits nothing: the meta, the txn id and the file stay as they were" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "e.kvt", .{});
    defer db.close();
    try db.put("a", "1");
    const before = db.meta_rec;
    const bytes = try testing.allocator.dupe(u8, sim.fileContent("e.kvt").?);
    defer testing.allocator.free(bytes);
    var txn = try db.begin();
    try txn.commit();
    try testing.expectEqual(before, db.meta_rec);
    try testing.expectEqualSlices(u8, bytes, sim.fileContent("e.kvt").?);
    try db.put("b", "2");
    try testing.expectEqual(before.txn_id + 1, db.meta_rec.txn_id);
}

// ── no-panic sweep (KT-1 .. KT-11) ─────────────────────────────────
//
// The file is untrusted data: forged at open, or rotted AFTER open (the pages
// below are rewritten through the live `Pager`, the way media rot or another
// process would). Every case must end in a typed error, never a panic.

/// `n` keys `k0000..` with 64-byte values, one commit each: with `n = 120` the
/// tree is a root branch over several leaves.
fn ktFill(db: *Db, n: usize) !void {
    var kb: [16]u8 = undefined;
    const val: [64]u8 = @splat('v');
    for (0..n) |i| try db.put(try std.mem.print(&kb, "k{d:0>4}", .{i}), &val);
}

fn ktOpenSim(sim: *kv.SimStorage, path: []const u8) !Db {
    sim.allow_overwrite = true;
    return Db.open(testing.allocator, sim.storage(), path, .{});
}

/// Write `m` into both meta slots of the store behind `pager`.
fn ktWriteMetas(pager: *Pager, m: format.Meta) !void {
    var buf: [page_size]u8 = undefined;
    m.encode(&buf);
    try pager.writePage(format.meta_page_a, &buf);
    try pager.writePage(format.meta_page_b, &buf);
    try pager.sync();
}

test "kvtree sweep KT-1: a cursor that failed mid-descent is unpositioned, not left on a branch" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "kt1.kvt");
    defer db.close();
    try ktFill(&db, 120);

    var page: [page_size]u8 = undefined;
    try db.pager.readPage(db.meta_rec.root, &page);
    try testing.expectEqual(format.NodeKind.branch, format.kindOf(&page).?);
    const second_leaf = try format.Branch.init(&page).childAtIndex(1);
    try db.pager.readPage(second_leaf, &page);
    try testing.expectEqual(format.NodeKind.leaf, format.kindOf(&page).?);
    page[0] = 0x7f; // the kind byte rots after open
    try db.pager.writePage(second_leaf, &page);

    var cur = try db.cursor();
    defer cur.deinit();
    try cur.first();
    while (true) {
        const e = cur.next() catch |err| {
            try testing.expect(err == error.Corrupt);
            break;
        };
        try testing.expect(e != null); // the rotted leaf is met before the end
    }
    // Unpositioned now: nothing to yield, and above all no panic.
    try testing.expect((try cur.next()) == null);
    try testing.expect((try cur.prev()) == null);
    // Repositioning works again (`last` lands on a healthy rightmost leaf).
    try cur.last();
    try testing.expect((try cur.prev()) != null);
}

test "kvtree sweep KT-2: lengths and offsets rotted after open are Corrupt on get, cursor and commit" {
    // 0: a slot offset past the page; 1: a key length past the page; 2: an
    // inline value length past the page; 3: a count no page can hold; 4, 5: a key
    // / value length that fits a cell but not what is left of the page.
    for (0..6) |kind| {
        var sim = kv.SimStorage.init(testing.allocator);
        defer sim.deinit();
        var db = try ktOpenSim(&sim, "kt2.kvt");
        defer db.close();
        try db.put("k1", "v1");
        try db.put("k2", "v2");
        try db.put("k3", "v3");

        var page: [page_size]u8 = undefined;
        const root = db.meta_rec.root;
        try db.pager.readPage(root, &page);
        try testing.expectEqual(format.NodeKind.leaf, format.kindOf(&page).?);
        if (kind == 3) std.mem.writeInt(u16, page[2..4], 0xFFFF, .little);
        for (0..3) |i| {
            const slot = 8 + 2 * i;
            const o = std.mem.readInt(u16, page[slot..][0..2], .little);
            switch (kind) {
                0 => std.mem.writeInt(u16, page[slot..][0..2], 0xFFF0, .little),
                1 => std.mem.writeInt(u16, page[o..][0..2], 0xFFFF, .little),
                2 => std.mem.writeInt(u32, page[o + 2 ..][0..4], format.bucket_flag - 1, .little),
                4 => std.mem.writeInt(u16, page[o..][0..2], 3000, .little),
                5 => std.mem.writeInt(u32, page[o + 2 ..][0..4], 3000, .little),
                else => {},
            }
        }
        try db.pager.writePage(root, &page);

        try testing.expectError(error.Corrupt, db.get(testing.allocator, "k1"));
        try testing.expectError(error.Corrupt, db.get(testing.allocator, "k3"));
        var cur = try db.cursor();
        defer cur.deinit();
        try cur.first();
        try testing.expectError(error.Corrupt, cur.next());
        // (A search reads keys only: a rotted value length is not in its way.)
        if (kind != 2 and kind != 5) try testing.expectError(error.Corrupt, cur.seek("k2"));
        try testing.expectError(error.Corrupt, db.put("k1", "x"));
    }
}

test "kvtree sweep KT-2: a child id outside the version is Corrupt, even when a page is there" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "kt2b.kvt");
    defer db.close();
    try ktFill(&db, 120);

    var page: [page_size]u8 = undefined;
    const root = db.meta_rec.root;
    try db.pager.readPage(root, &page);
    const first_leaf = try format.Branch.init(&page).childAtIndex(0);
    // A well-formed leaf lies in the file just past the version's end.
    var stale: [page_size]u8 = undefined;
    try db.pager.readPage(first_leaf, &stale);
    const past: PageId = @intCast(db.pager.high_water);
    try db.pager.writePage(past, &stale);
    std.mem.writeInt(u32, page[4..8], past, .little); // leftmost -> the stale page
    try db.pager.writePage(root, &page);

    try testing.expectError(error.Corrupt, db.get(testing.allocator, "k0000"));
    var cur = try db.cursor();
    defer cur.deinit();
    try testing.expectError(error.Corrupt, cur.first());
    try testing.expectError(error.Corrupt, db.put("k0000", "x")); // and the commit's descent
}

test "kvtree sweep KT-2/KT-3: a branch that points back up is Corrupt, not an endless descent" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "kt3.kvt");
    defer db.close();
    try ktFill(&db, 120);

    var page: [page_size]u8 = undefined;
    const root = db.meta_rec.root;
    try db.pager.readPage(root, &page);
    const br = format.Branch.init(&page);
    const n = try br.count();
    std.mem.writeInt(u32, page[4..8], root, .little); // leftmost = itself
    for (0..n) |i| {
        const o = std.mem.readInt(u16, page[8 + 2 * i ..][0..2], .little);
        std.mem.writeInt(u32, page[o + 2 ..][0..4], root, .little); // every child = itself
    }
    try db.pager.writePage(root, &page);

    try testing.expectError(error.Corrupt, db.get(testing.allocator, "k0000"));
    try testing.expectError(error.Corrupt, db.get(testing.allocator, "k0100"));
    var cur = try db.cursor();
    defer cur.deinit();
    try testing.expectError(error.Corrupt, cur.first());
    try testing.expectError(error.Corrupt, cur.last());
    try testing.expectError(error.Corrupt, cur.seek("k0050"));
    try testing.expect((try cur.next()) == null); // and it stays unpositioned
    try testing.expectError(error.Corrupt, db.put("k0000", "x"));
}

/// Forge a store file: `pages` at page 2.., both metas pointing at page 2.
fn ktForge(sim: *kv.SimStorage, path: []const u8, pages: []const [page_size]u8, version: u32) !void {
    const h = try sim.storage().open(path, .create_truncate);
    var p = Pager.init(sim.storage(), h, 0);
    for (pages, 0..) |*pg, i| try p.writePage(@intCast(2 + i), pg);
    try ktWriteMetas(&p, .{
        .txn_id = 1,
        .root = 2,
        .free_root = 0,
        .free_count = 0,
        .high_water = 2 + pages.len,
        .version = version,
    });
}

/// `depth` single-child branches over one empty leaf.
fn ktChainOfBranches(a: Allocator, depth: usize) ![][page_size]u8 {
    const pages = try a.alloc([page_size]u8, depth + 1);
    for (0..depth) |i| {
        const bb = format.BranchBuilder.init(a, @intCast(3 + i));
        bb.encode(&pages[i]);
    }
    format.encodeEmptyLeaf(&pages[depth]);
    return pages;
}

test "kvtree sweep KT-3: a chain of single-child branches deeper than any real tree is Corrupt at open" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    // The deepest accepted: max_tree_depth node levels (branches + the leaf).
    {
        var sim = kv.SimStorage.init(testing.allocator);
        defer sim.deinit();
        try ktForge(&sim, "deep_ok.kvt", try ktChainOfBranches(a, format.max_tree_depth - 1), format.format_v2);
        var db = try Db.open(testing.allocator, sim.storage(), "deep_ok.kvt", .{});
        defer db.close();
        try expectGet(&db, "x", null);
    }
    // One level more.
    {
        var sim = kv.SimStorage.init(testing.allocator);
        defer sim.deinit();
        try ktForge(&sim, "deep.kvt", try ktChainOfBranches(a, format.max_tree_depth), format.format_v2);
        try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "deep.kvt", .{}));
    }
}

/// `nested` bucket levels: each tree is one leaf holding one bucket "b" whose
/// tree is the next page; the last tree is empty.
fn ktChainOfBuckets(a: Allocator, nested: usize) ![][page_size]u8 {
    const pages = try a.alloc([page_size]u8, nested + 1);
    for (0..nested) |i| {
        var lb = format.LeafBuilder.init(a);
        const hdr = try a.create([format.bucket_hdr_len]u8);
        (format.BucketHdr{ .root = @intCast(3 + i), .seq = 0 }).encode(hdr);
        try lb.putBucket("b", hdr);
        lb.encode(&pages[i]);
    }
    format.encodeEmptyLeaf(&pages[nested]);
    return pages;
}

test "kvtree sweep KT-4: the API nests buckets at most max_bucket_depth deep, and the copy of that depth works" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "kt4.kvt");
    defer db.close();
    var txn = try db.begin();
    var b = try txn.createBucket("b");
    for (1..max_bucket_depth) |_| b = try b.createBucket("b"); // level 16 is fine
    try testing.expectError(error.BucketTooDeep, b.createBucket("b"));
    try testing.expectError(error.BucketTooDeep, b.createBucketIfNotExists("b"));
    // Opening under the deepest legal bucket is an ordinary miss, not rot.
    try testing.expectEqual(@as(?Bucket, null), try b.bucket("b"));
    try b.put("k", "v");
    try testing.expectEqual(@as(?Bucket, null), try b.bucket("k"));
    try txn.commit();
    var snap = try db.snapshot();
    defer snap.release();
    try snap.copyTo(sim.storage(), "kt4_copy.kvt");
}

test "kvtree sweep KT-4: a file with buckets nested deeper than max_bucket_depth is Corrupt at open" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    try ktForge(&sim, "ok.kvt", try ktChainOfBuckets(a, max_bucket_depth), format.format_v4);
    var db = try Db.open(testing.allocator, sim.storage(), "ok.kvt", .{});
    db.close();
    try ktForge(&sim, "deep.kvt", try ktChainOfBuckets(a, max_bucket_depth + 1), format.format_v4);
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "deep.kvt", .{}));
}

test "kvtree sweep KT-5: a forged txn_id of maxInt reads fine and refuses a write instead of wrapping" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    {
        var db = try ktOpenSim(&sim, "kt5.kvt");
        defer db.close();
        try db.put("a", "1");
        var m = db.meta_rec;
        m.txn_id = std.math.maxInt(u64);
        try ktWriteMetas(&db.pager, m);
    }
    var db = try ktOpenSim(&sim, "kt5.kvt");
    defer db.close();
    try testing.expectEqual(std.math.maxInt(u64), db.meta_rec.txn_id);
    try expectGet(&db, "a", "1");
    try testing.expectEqual(std.math.maxInt(u64), db.oldestReader()); // one past maxInt saturates, it does not wrap to 0
    var snap = try db.snapshot(); // the oldest-reader arithmetic sees maxInt too
    snap.release();
    try testing.expectError(error.Corrupt, db.put("b", "2"));
    try expectGet(&db, "b", null);
}

test "kvtree sweep KT-6: a freelist naming a live page, or one page twice, is Corrupt at open" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "kt6.kvt");
    try db.put("a", "1");
    // A spare page, in the file and below high_water, that nothing references.
    const spare = db.pager.growOne();
    var zero: [page_size]u8 = @splat(0);
    try db.pager.writePage(spare, &zero);
    const live = db.meta_rec.root;

    const one = [_]PageId{spare};
    const named_live = [_]PageId{live};
    const twice = [_]PageId{ spare, spare };
    const cases = [_]struct { ids: []const PageId, ok: bool }{
        .{ .ids = &one, .ok = true },
        .{ .ids = &named_live, .ok = false },
        .{ .ids = &twice, .ok = false },
    };
    for (cases) |c| {
        var fl: Freelist = .{};
        defer fl.deinit(testing.allocator);
        for (c.ids) |id| try fl.push(testing.allocator, id, 1);
        const head = try fl.writeChain(testing.allocator, &db.pager);
        var m = db.meta_rec;
        m.free_root = head;
        m.free_count = c.ids.len;
        m.high_water = db.pager.high_water;
        try ktWriteMetas(&db.pager, m);
        // (Each case writes its chain on a fresh page, so earlier chains are
        // just unreferenced pages by now.)
        var again = Db.open(testing.allocator, sim.storage(), "kt6.kvt", .{ .lock = .none });
        if (c.ok) {
            if (again) |*d| d.close() else |e| return e;
        } else {
            try testing.expectError(error.Corrupt, again);
        }
    }
    db.close();
}

test "kvtree sweep KT-8: an entry no leaf can hold is refused by put, not by the commit that carries it" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "kt8.kvt");
    defer db.close();
    const huge_key: [5000]u8 = @splat('k');
    var overflow_val: [10_000]u8 = @splat('x');
    _ = &overflow_val;

    var txn = try db.begin();
    try testing.expectError(error.EntryTooLarge, txn.put(&huge_key, "v"));
    try txn.put("k", "v"); // the batch is still usable
    try txn.put("big", &overflow_val); // a value in overflow pages is fine
    var b = try txn.createBucket("bk");
    try testing.expectError(error.EntryTooLarge, b.put(&huge_key, "v"));
    try b.put("k", "v");
    try txn.commit();
    try expectGet(&db, "k", "v");
}

test "kvtree sweep KT-11: releasing a snapshot or deinit-ing a cursor twice does not drop another reader's pin" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "kt11.kvt");
    defer db.close();
    try db.put("a", "1");

    var s1 = try db.snapshot();
    var s2 = try db.snapshot();
    try testing.expectEqual(@as(usize, 2), db.open_snapshots.items.len);
    s1.release();
    s1.release();
    try testing.expectEqual(@as(usize, 1), db.open_snapshots.items.len);
    s2.release();
    try testing.expectEqual(@as(usize, 0), db.open_snapshots.items.len);

    var other = try db.snapshot();
    defer other.release();
    var c = try db.cursor();
    c.deinit();
    c.deinit();
    try testing.expectEqual(@as(usize, 1), db.open_snapshots.items.len);
}

test "kvtree sweep KT-6: a page claimed by two parents is Corrupt at open" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    // Page 2: a branch over page 3 twice; page 3: an empty leaf.
    var pages = try a.alloc([page_size]u8, 2);
    var bb = format.BranchBuilder.init(a, 3);
    try bb.insert("m", 3);
    bb.encode(&pages[0]);
    format.encodeEmptyLeaf(&pages[1]);
    try ktForge(&sim, "dag.kvt", pages, format.format_v2);
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "dag.kvt", .{}));
}

test "kvtree sweep KT-6: a freelist entry that rots to a meta page is refused by the commit that reads it" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "kt6b.kvt", .{ .shrink_min_pages = 0 });
    defer db.close();
    for (0..8) |i| try db.put("k", if (i % 2 == 0) "a" else "b");
    const head = db.meta_rec.free_root;
    try testing.expect(head != 0);
    // The first entry's page id (after count(2) and next(4)) becomes page 0:
    // handed out, the commit would overwrite a meta page.
    pokeU32(&sim, "kt6b.kvt", @as(usize, head) * page_size + 6, 0);
    try testing.expectError(error.Storage, db.put("k", "c"));
    try testing.expect(!db.poisoned);
}

test "kvtree sweep KT-2: a bucket cell whose value length rots is Corrupt on open-bucket and on the cursor" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "kt2c.kvt");
    defer db.close();
    var txn = try db.begin();
    var b = try txn.createBucket("b");
    try b.put("x", "1");
    try txn.commit();

    var page: [page_size]u8 = undefined;
    const root = db.meta_rec.root;
    try db.pager.readPage(root, &page);
    try testing.expectEqual(format.NodeKind.leaf, format.kindOf(&page).?);
    const o = std.mem.readInt(u16, page[8..10], .little);
    // 13: one byte more than a header; 5: too short to read one at all.
    for ([_]u32{ 13, 5 }) |len| {
        std.mem.writeInt(u32, page[o + 2 ..][0..4], format.bucket_flag | len, .little);
        try db.pager.writePage(root, &page);

        var t = try db.begin();
        try testing.expectError(error.Corrupt, t.bucket("b"));
        t.rollback();
        var cur = try db.cursor();
        defer cur.deinit();
        try cur.first();
        try testing.expectError(error.Corrupt, cur.next());
    }
}

test "kvtree sweep KT-2: an overflow length that rots past the file is Corrupt before anything is allocated for it" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    // An allocator that cannot give the 2 GiB the rotted length asks for: were
    // the length not checked first, `get` and the cursor would say
    // OutOfMemory (with a big allocator, they would only find the chain short).
    const mem = try testing.allocator.alloc(u8, 16 << 20);
    defer testing.allocator.free(mem);
    var fba = std.heap.FixedBufferAllocator.init(mem);
    var db = try Db.open(fba.allocator(), sim.storage(), "kt2d.kvt", .{});
    defer db.close();
    const big: [10_000]u8 = @splat('x');
    try db.put("a", &big);

    var page: [page_size]u8 = undefined;
    const root = db.meta_rec.root;
    try db.pager.readPage(root, &page);
    const o = std.mem.readInt(u16, page[8..10], .little);
    try testing.expect((try format.Leaf.init(&page).ovfLen(0)) != null);
    std.mem.writeInt(u32, page[o + 2 ..][0..4], format.ovf_flag | 0x7fff_ff00, .little);
    try db.pager.writePage(root, &page);

    try testing.expectError(error.Corrupt, db.get(fba.allocator(), "a"));
    var cur = try db.cursor();
    defer cur.deinit();
    try cur.first();
    try testing.expectError(error.Corrupt, cur.next());
}

test "kvtree sweep KT-6: an overflow chain claimed by two values is Corrupt at open" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "kt6c.kvt");
    const big: [10_000]u8 = @splat('x');
    try db.put("a", &big);
    try db.put("b", &big);
    var page: [page_size]u8 = undefined;
    const root = db.meta_rec.root;
    try db.pager.readPage(root, &page);
    const leaf = format.Leaf.init(&page);
    try testing.expectEqual(@as(u16, 2), try leaf.count());
    // "b" gets the first overflow page of "a" (same length, so the chain fits).
    const first_a = try leaf.ovfFirst(0);
    const o = std.mem.readInt(u16, page[10..12], .little);
    std.mem.writeInt(u32, page[o + 6 + 1 ..][0..4], first_a, .little);
    try db.pager.writePage(root, &page);
    try ktWriteMetas(&db.pager, db.meta_rec);
    db.close();
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "kt6c.kvt", .{}));
}

test "kvtree sweep KT-6: a freelist whose chain page is a live page is Corrupt at open" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    const h = try sim.storage().open("kt6d.kvt", .create_truncate);
    var p = Pager.init(sim.storage(), h, 0);
    var leaf: [page_size]u8 = undefined;
    format.encodeEmptyLeaf(&leaf); // read as a freelist page: no entries, no next
    try p.writePage(2, &leaf);
    try ktWriteMetas(&p, .{ .txn_id = 1, .root = 2, .free_root = 2, .free_count = 0, .high_water = 3, .version = format.format_v2 });
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "kt6d.kvt", .{}));
}

test "kvtree sweep KT-6: a freelist entry that rots to a page past the file end is refused by the commit that reads it" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "kt6e.kvt", .{ .shrink_min_pages = 0 });
    defer db.close();
    for (0..8) |i| try db.put("k", if (i % 2 == 0) "a" else "b");
    const head = db.meta_rec.free_root;
    try testing.expect(head != 0);
    pokeU32(&sim, "kt6e.kvt", @as(usize, head) * page_size + 6, @intCast(db.pager.high_water + 5));
    try testing.expectError(error.Storage, db.put("k", "c"));
    try testing.expect(!db.poisoned);
}

test "kvtree sweep KT-3: a root collapse over a branch that rotted into a self-loop ends in Corrupt" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "kt3b.kvt");
    defer db.close();
    try ktFill(&db, 120);

    var page: [page_size]u8 = undefined;
    try db.pager.readPage(db.meta_rec.root, &page);
    const br = format.Branch.init(&page);
    const first_leaf = try br.childAtIndex(0);
    const second_from = try std.fmt.parseInt(usize, (try br.keyAt(0))[1..], 10);
    // The first leaf rots into a branch without cells whose only child is itself.
    const looped = format.BranchBuilder.init(a, first_leaf);
    looped.encode(&page);
    try db.pager.writePage(first_leaf, &page);

    // Delete everything from the second leaf on: the root is left with one
    // child, and the collapse walks down the chain of single-child branches.
    var txn = try db.begin();
    var kb: [16]u8 = undefined;
    for (second_from..120) |i| try txn.del(try std.mem.print(&kb, "k{d:0>4}", .{i}));
    try testing.expectError(error.Corrupt, txn.commit());
}

test "kvtree sweep KT-4: buckets that nest deeper than max_bucket_depth after open are Corrupt to copy" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    // The deepest nesting a file may have, and a spare empty leaf after it.
    const chain = try ktChainOfBuckets(a, max_bucket_depth);
    const pages = try a.alloc([page_size]u8, chain.len + 1);
    @memcpy(pages[0..chain.len], chain);
    format.encodeEmptyLeaf(&pages[chain.len]);
    try ktForge(&sim, "kt4b.kvt", pages, format.format_v4);
    var db = try Db.open(testing.allocator, sim.storage(), "kt4b.kvt", .{});
    defer db.close();

    // After open, the deepest tree grows a bucket (the spare leaf): level 17.
    var lb = format.LeafBuilder.init(a);
    const hdr = try a.create([format.bucket_hdr_len]u8);
    (format.BucketHdr{ .root = @intCast(2 + chain.len), .seq = 0 }).encode(hdr);
    try lb.putBucket("b", hdr);
    var page: [page_size]u8 = undefined;
    lb.encode(&page);
    try db.pager.writePage(@intCast(1 + chain.len), &page);

    try testing.expectError(error.Corrupt, db.copyTo(sim.storage(), "kt4b_copy.kvt"));

    // A write transaction that walks down to it finds the rot too.
    var txn = try db.begin();
    defer txn.rollback();
    var b = (try txn.bucket("b")).?;
    for (1..max_bucket_depth) |_| b = (try b.bucket("b")).?;
    try testing.expectError(error.Corrupt, b.bucket("b"));
}

// ── tests added by the 2026-11 whole-module mutation run ─────────────────────

fn slotTxns(db: *Db) ![2]u64 {
    var page: [page_size]u8 = undefined;
    var out: [2]u64 = undefined;
    for (0..2) |s| {
        try db.pager.readPage(@intCast(s), &page);
        out[s] = format.Meta.decode(&page).?.txn_id;
    }
    return out;
}

test "meta slots: a fresh store has both at txn 0, and each commit writes the slot its base does not occupy" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "m.kvt");
    defer db.close();
    try testing.expectEqual([2]u64{ 0, 0 }, try slotTxns(&db));
    for (1..6) |k| {
        try db.put("k", "v");
        var want = [2]u64{ 0, 0 };
        want[k % 2] = k;
        want[(k + 1) % 2] = k - 1;
        try testing.expectEqual(want, try slotTxns(&db));
    }
}

test "buckets: setSequence round-trips, and a transaction that only reads a bucket commits nothing" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "s.kvt");
    defer db.close();
    {
        var txn = try db.begin();
        const b = try txn.createBucket("b");
        try b.setSequence(41);
        try testing.expectEqual(@as(u64, 41), try b.sequence());
        try b.put("k", "v");
        try txn.commit();
    }
    const before = db.meta_rec;
    {
        var txn = try db.begin();
        const b = (try txn.bucket("b")).?;
        try testing.expectEqual(@as(u64, 41), try b.sequence());
        const v = try b.get(testing.allocator, "k");
        defer if (v) |x| testing.allocator.free(x);
        try testing.expectEqualStrings("v", v.?);
        try txn.commit();
    }
    try testing.expectEqual(before.txn_id, db.meta_rec.txn_id);
    try testing.expectEqual(before.root, db.meta_rec.root);
    var snap = try db.snapshot();
    defer snap.release();
    try testing.expectEqual(@as(u64, 41), (try snap.bucket("b")).?.sequence());
}

test "buckets: a handle below a deleted bucket refuses to open or create, and a name is validated when opening too" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "d.kvt");
    defer db.close();
    var txn = try db.begin();
    defer txn.rollback();
    const b1 = try txn.createBucket("b1");
    const b2 = try b1.createBucket("b2");
    try txn.deleteBucket("b1");
    try testing.expectError(error.BucketNotFound, b1.bucket("x"));
    try testing.expectError(error.BucketNotFound, b1.createBucket("x"));
    try testing.expectError(error.BucketNotFound, b2.bucket("x"));
    try testing.expectError(error.BucketNotFound, b2.createBucket("x"));
    try testing.expectError(error.InvalidBucketName, txn.bucket(""));
    const long = try testing.allocator.alloc(u8, 5000);
    defer testing.allocator.free(long);
    @memset(long, 'n');
    try testing.expectError(error.InvalidBucketName, txn.bucket(long));
}

test "Txn.getRef: a buffered put is lent from the batch, a buffered delete hides the base value" {
    var ls: LendingSim = .{ .sim = kv.SimStorage.init(testing.allocator) };
    defer ls.sim.deinit();
    ls.sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, ls.storage(), "t.kvt", .{});
    defer db.close();
    try db.put("base", "B");
    var txn = try db.begin();
    defer txn.rollback();
    try txn.put("new", "N");
    var r = (try txn.getRef("new")).?;
    try testing.expectEqualStrings("N", r.bytes);
    r.release();
    var r2 = (try txn.getRef("base")).?;
    try testing.expectEqualStrings("B", r2.bytes);
    r2.release();
    try txn.del("base");
    try testing.expect((try txn.getRef("base")) == null);
    try txn.put("base", "B2");
    var r3 = (try txn.getRef("base")).?;
    try testing.expectEqualStrings("B2", r3.bytes);
    r3.release();
}

test "a commit that finds its base page missing reports Storage" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "t.kvt");
    defer db.close();
    try db.pager.store.truncate(db.pager.handle, 2 * page_size);
    try testing.expectError(error.Storage, db.put("b", "2"));
}

/// Pages for `ktForgeFull`: `n` empty leaves.
fn ktBlank(a: Allocator, n: usize) ![][page_size]u8 {
    const pages = try a.alloc([page_size]u8, n);
    for (pages) |*p| format.encodeEmptyLeaf(p);
    return pages;
}

/// A freelist chain page naming `ids`, followed by `next`.
fn ktFlPage(ids: []const u32, next: u32) [page_size]u8 {
    var page: [page_size]u8 = @splat(0);
    std.mem.writeInt(u16, page[0..2], @intCast(ids.len), .little);
    std.mem.writeInt(u32, page[2..6], next, .little);
    for (ids, 0..) |id, k| std.mem.writeInt(u32, page[6 + k * 12 ..][0..4], id, .little);
    return page;
}

fn ktForgeFull(sim: *kv.SimStorage, path: []const u8, pages: []const [page_size]u8, m: format.Meta) !void {
    const h = try sim.storage().open(path, .create_truncate);
    var p = Pager.init(sim.storage(), h, 0);
    for (pages, 0..) |*pg, i| try p.writePage(@intCast(2 + i), pg);
    try ktWriteMetas(&p, m);
}

fn ktMeta(root: u32, free_root: u32, free_count: u64, hw: u64) format.Meta {
    return .{ .txn_id = 1, .root = root, .free_root = free_root, .free_count = free_count, .high_water = hw };
}

fn ktExpectOpenCorrupt(pages: []const [page_size]u8, m: format.Meta) !void {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    try ktForgeFull(&sim, "f.kvt", pages, m);
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), "f.kvt", .{}));
}

fn ktExpectOpens(pages: []const [page_size]u8, m: format.Meta) !void {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    try ktForgeFull(&sim, "f.kvt", pages, m);
    var db = try Db.open(testing.allocator, sim.storage(), "f.kvt", .{});
    db.close();
}

test "open refuses ids that name pages outside the version: root, branch children, overflow chain, freelist head and entries" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    // The root id is past the high water, but a page is there (the file is longer).
    try ktExpectOpenCorrupt(try ktBlank(a, 70), ktMeta(65, 0, 0, 3));

    // A branch: leftmost / a right child outside the version.
    for ([_]bool{ true, false }) |left_bad| {
        const pages = try ktBlank(a, 108);
        var bb = format.BranchBuilder.init(a, if (left_bad) 100 else 3);
        try bb.insert("m", if (left_bad) 3 else 100);
        bb.encode(&pages[0]);
        try ktExpectOpenCorrupt(pages, ktMeta(2, 0, 0, 4));
    }

    // An overflow reference to a page outside the version.
    {
        const pages = try ktBlank(a, 108);
        var lb = format.LeafBuilder.init(a);
        const ref = [_]u8{ 100, 0, 0, 0 };
        try lb.putOverflow("k", &ref, 5000);
        lb.encode(&pages[0]);
        var m = ktMeta(2, 0, 0, 3);
        m.version = format.format_v3;
        try ktExpectOpenCorrupt(pages, m);
    }

    // A freelist whose head is outside the version.
    try ktExpectOpenCorrupt(try ktBlank(a, 108), ktMeta(2, 100, 1, 3));

    // Entries: a meta page, the high water itself.
    for ([_]u32{ 1, 4 }) |bad| {
        const pages = try ktBlank(a, 3);
        pages[1] = ktFlPage(&.{bad}, 0);
        try ktExpectOpenCorrupt(pages, ktMeta(2, 3, 1, 4));
    }

    // A count no page can hold, with enough valid entries before it to reach the end of the page.
    {
        const pages = try ktBlank(a, 343);
        var ids: [340]u32 = undefined;
        for (&ids, 0..) |*id, i| id.* = @intCast(4 + i);
        pages[1] = ktFlPage(&ids, 0);
        std.mem.writeInt(u16, pages[1][0..2], 400, .little);
        std.mem.writeInt(u32, pages[1][6 + 340 * 12 ..][0..4], 344, .little);
        try ktExpectOpenCorrupt(pages, ktMeta(2, 3, 400, 345));
    }
}

test "open accepts a full freelist page and a freelist chain of two pages" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const cap = pager_mod.Freelist.capacity;
    try testing.expectEqual(@as(usize, 340), cap);

    // Exactly one page of entries (ids 4 ..= 343).
    {
        const pages = try ktBlank(a, 342);
        var ids: [cap]u32 = undefined;
        for (&ids, 0..) |*id, i| id.* = @intCast(4 + i);
        pages[1] = ktFlPage(&ids, 0);
        try ktExpectOpens(pages, ktMeta(2, 3, cap, 344));
    }
    // Two pages: 340 + 2 entries.
    {
        const pages = try ktBlank(a, 345);
        var ids: [cap]u32 = undefined;
        for (&ids, 0..) |*id, i| id.* = @intCast(5 + i);
        pages[1] = ktFlPage(&ids, 4);
        pages[2] = ktFlPage(&.{ 345, 346 }, 0);
        try ktExpectOpens(pages, ktMeta(2, 3, cap + 2, 347));
    }
}

/// The page ids a root branch of a store holds, leftmost first.
fn ktRootKids(db: *Db, out: []PageId) !usize {
    var page: [page_size]u8 = undefined;
    try db.pager.readPage(db.meta_rec.root, &page);
    const br = format.Branch.init(&page);
    const n = try br.count();
    for (0..n + 1) |i| out[i] = try br.childAtIndex(i);
    return n + 1;
}

fn ktSetKind(sim: *kv.SimStorage, path: []const u8, page_id: PageId, kind: u8) u8 {
    const c = sim.fileContent(path).?;
    const old = c[@as(usize, page_id) * page_size];
    c[@as(usize, page_id) * page_size] = kind;
    return old;
}

test "getRef on a lending store: a child that loops or lies outside the version is Corrupt, and no page stays borrowed" {
    var ls: LendingSim = .{ .sim = kv.SimStorage.init(testing.allocator) };
    defer ls.sim.deinit();
    ls.sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, ls.storage(), "r.kvt", .{});
    defer db.close();
    try ktFill(&db, 300);
    var kids: [64]PageId = undefined;
    const nk = try ktRootKids(&db, &kids);
    try testing.expect(nk >= 3);
    const root = db.meta_rec.root;
    const left_off = @as(usize, root) * page_size + 4;
    const c = ls.sim.fileContent("r.kvt").?;
    const real_left = std.mem.readInt(u32, c[left_off..][0..4], .little);
    try testing.expectEqual(kids[0], real_left);

    pokeU32(&ls.sim, "r.kvt", left_off, @intCast(db.meta_rec.high_water + 5));
    try testing.expectError(error.Corrupt, db.getRef("k0000"));
    pokeU32(&ls.sim, "r.kvt", left_off, root);
    try testing.expectError(error.Corrupt, db.getRef("k0000"));
    pokeU32(&ls.sim, "r.kvt", left_off, real_left);

    // A page of no valid kind, reached by a borrowed read.
    const old = ktSetKind(&ls.sim, "r.kvt", kids[0], 9);
    try testing.expectError(error.Corrupt, db.getRef("k0000"));
    _ = ktSetKind(&ls.sim, "r.kvt", kids[0], old);

    // Whole scans in both directions, and cursors dropped half-way, give every borrow back.
    var cur = try db.cursor();
    defer cur.deinit();
    try cur.first();
    var n: usize = 0;
    while (try cur.next()) |_| n += 1;
    try testing.expectEqual(@as(usize, 300), n);
    while (try cur.prev()) |_| n -= 1;
    try testing.expectEqual(@as(usize, 0), n);
    var half = try db.cursor();
    defer half.deinit();
    try half.seek("k0100");
    for (0..120) |_| _ = try half.next();
}

test "a cursor whose first, last or step fails is unpositioned, not left on a half-finished descent" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "c.kvt");
    defer db.close();
    try ktFill(&db, 300);
    var kids: [64]PageId = undefined;
    const nk = try ktRootKids(&db, &kids);
    try testing.expect(nk >= 3);
    var cur = try db.cursor();
    defer cur.deinit();

    var old = ktSetKind(&sim, "c.kvt", kids[0], 9);
    try testing.expectError(error.Corrupt, cur.first());
    try testing.expect((try cur.next()) == null);
    _ = ktSetKind(&sim, "c.kvt", kids[0], old);

    old = ktSetKind(&sim, "c.kvt", kids[nk - 1], 9);
    try testing.expectError(error.Corrupt, cur.last());
    try testing.expect((try cur.prev()) == null);
    _ = ktSetKind(&sim, "c.kvt", kids[nk - 1], old);

    old = ktSetKind(&sim, "c.kvt", kids[1], 9);
    try cur.first();
    while (true) {
        const e = cur.next() catch break;
        try testing.expect(e != null);
    }
    try testing.expect((try cur.next()) == null);
    try testing.expect((try cur.prev()) == null);
    try cur.last();
    while (true) {
        const e = cur.prev() catch break;
        try testing.expect(e != null);
    }
    try testing.expect((try cur.next()) == null);
    _ = ktSetKind(&sim, "c.kvt", kids[1], old);
}

test "Txn.bucket on a tree whose child rotted: a page past the version, or a loop, is Corrupt" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "b.kvt");
    defer db.close();
    try ktFill(&db, 300);
    const root = db.meta_rec.root;
    const left_off = @as(usize, root) * page_size + 4;
    // A valid empty leaf just past the version.
    const hw: u32 = @intCast(db.meta_rec.high_water);
    var blank: [page_size]u8 = undefined;
    format.encodeEmptyLeaf(&blank);
    try db.pager.writePage(hw + 1, &blank);
    pokeU32(&sim, "b.kvt", left_off, hw + 1);
    var txn = try db.begin();
    try testing.expectError(error.Corrupt, txn.bucket("k0000"));
    pokeU32(&sim, "b.kvt", left_off, root);
    try testing.expectError(error.Corrupt, txn.bucket("k0000"));
    txn.rollback();
}

test "after reopening a file longer than its meta says, the next commit shortens it" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var db = try Db.open(testing.allocator, sim.storage(), "g.kvt", .{ .shrink_min_pages = 2 });
    defer db.close();
    try fillThenShrink(&db, 200, 140);
    const peak = db.meta_rec.high_water;
    var rounds: usize = 0;
    while (db.meta_rec.high_water >= peak and rounds < 10) : (rounds += 1) try touch(&db, 1);
    try testing.expect(fileBytes(&sim, "g.kvt") > db.meta_rec.high_water * page_size);
    db.close();
    db = try Db.open(testing.allocator, sim.storage(), "g.kvt", .{ .shrink_min_pages = 2 });
    const base_hw = db.meta_rec.high_water;
    try touch(&db, 1);
    try testing.expectEqual(@max(base_hw, db.meta_rec.high_water) * page_size, fileBytes(&sim, "g.kvt"));
}

test "copyTo: the same path on another storage is a copy; a stale temp is truncated; a failed copy leaves no temp" {
    var src = kv.SimStorage.init(testing.allocator);
    defer src.deinit();
    src.allow_overwrite = true;
    var dst = kv.SimStorage.init(testing.allocator);
    defer dst.deinit();
    dst.allow_overwrite = true;
    var db = try ktOpenSim(&src, "same.kvt");
    defer db.close();
    try ktFill(&db, 300);
    {
        const s = dst.storage();
        const h = try s.open("same.kvt.copy", .create_truncate);
        const junk: [page_size]u8 = @splat(0xEE);
        for (0..60) |i| try s.writeAll(h, &junk, i * page_size);
        s.close(h);
    }
    try db.copyTo(dst.storage(), "same.kvt");
    {
        var copy = try Db.open(testing.allocator, dst.storage(), "same.kvt", .{});
        defer copy.close();
        try testing.expectEqual(copy.meta_rec.high_water * page_size, fileBytes(&dst, "same.kvt"));
        try expectSameEntries(&db, &copy);
    }
    var kids: [64]PageId = undefined;
    _ = try ktRootKids(&db, &kids);
    _ = ktSetKind(&src, "same.kvt", kids[1], 9);
    try testing.expectError(error.Corrupt, db.copyTo(dst.storage(), "same.kvt"));
    if (dst.storage().open("same.kvt.copy", .read_only)) |h| {
        dst.storage().close(h);
        return error.TestUnexpectedResult;
    } else |_| {}
}

test "recover: a file shorter than two pages has no second meta slot and is Unrecoverable, not a storage error" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    const h = try sim.storage().open("r.kvt", .create_truncate);
    var p = Pager.init(sim.storage(), h, 0);
    var buf: [page_size]u8 = undefined;
    ktMeta(2, 0, 0, 3).encode(&buf);
    try p.writePage(0, &buf);
    try testing.expectError(error.Unrecoverable, core.recover(testing.allocator, &p));
}

test "every failed write of a commit -- node, freelist chain, meta, overflow page -- is CommitFailed and poisons the Db" {
    const big: [2 * page_size]u8 = @splat('o');
    for ([_]bool{ false, true }) |with_overflow| {
        var n: usize = 1;
        while (n < 40) : (n += 1) {
            var sim = kv.SimStorage.init(testing.allocator);
            defer sim.deinit();
            sim.allow_overwrite = true;
            var wrap = FailNthSync{ .inner = sim.storage() };
            var db = try Db.open(testing.allocator, wrap.storage(), "w.kvt", .{ .lock = .none });
            defer db.close();
            try db.put("a", "1");
            try db.put("b", "2");
            wrap.fail_write_from = wrap.write_calls + n;
            var txn = try db.begin();
            try txn.put("c", "3");
            if (with_overflow) try txn.put("o", &big);
            txn.commit() catch |e| {
                try testing.expect(e == error.CommitFailed);
                try testing.expectError(error.CommitFailed, db.begin());
                continue;
            };
            break;
        }
        try testing.expect(n > 3);
    }
}

test "a failed sync before the meta write is CommitFailed too" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var wrap = FailNthSync{ .inner = sim.storage() };
    var db = try Db.open(testing.allocator, wrap.storage(), "p.kvt", .{ .lock = .none });
    defer db.close();
    try db.put("a", "1");
    wrap.fail_at = wrap.sync_calls + 1;
    var txn = try db.begin();
    try txn.put("b", "2");
    try testing.expectError(error.CommitFailed, txn.commit());
    try testing.expectError(error.CommitFailed, db.begin());
}

test "a failed truncate after the commit is swallowed: the commit stands" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var wrap = FailNthSync{ .inner = sim.storage() };
    var db = try Db.open(testing.allocator, wrap.storage(), "t.kvt", .{ .lock = .none, .shrink_min_pages = 2 });
    defer db.close();
    wrap.fail_truncate = true;
    try fillThenShrink(&db, 200, 140);
    var rounds: usize = 0;
    while (rounds < 12) : (rounds += 1) try touch(&db, 1);
    try testing.expect(wrap.truncate_calls > 0);
}

test "core.commit refuses a value past 2 GiB by its length alone" {
    var sim = kv.SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try ktOpenSim(&sim, "h.kvt");
    defer db.close();
    var dummy: u8 = 0;
    const huge = @as([*]const u8, @ptrCast(&dummy))[0 .. format.max_value_len + 1];
    const changes = [_]core.Change{.{ .put = .{ .key = "k", .val = huge } }};
    try testing.expectError(error.EntryTooLarge, core.commit(&db.commit_scratch, &db.pager, db.meta_rec, .{ .changes = &changes }, db.oldestReader(), 0, null));
}

test "a freelist chain that rots after open is refused by the commit that reads it: a count no page holds, an entry at the high water" {
    for ([_]bool{ true, false }) |bad_count| {
        var sim = kv.SimStorage.init(testing.allocator);
        defer sim.deinit();
        var db = try ktOpenSim(&sim, "z.kvt");
        defer db.close();
        try db.put("a", "1");
        try db.put("b", "2");
        const fr = db.meta_rec.free_root;
        try testing.expect(fr != 0);
        const c = sim.fileContent("z.kvt").?;
        const off = @as(usize, fr) * page_size;
        if (bad_count) {
            // 340 entries that are valid, and a 341st at the very end of the page.
            std.mem.writeInt(u16, c[off..][0..2], 400, .little);
            std.mem.writeInt(u32, c[off + 2 ..][0..4], 0, .little);
            for (0..341) |k| std.mem.writeInt(u32, c[off + 6 + k * 12 ..][0..4], format.first_data_page, .little);
        } else {
            std.mem.writeInt(u16, c[off..][0..2], 1, .little);
            std.mem.writeInt(u32, c[off + 6 ..][0..4], @intCast(db.pager.high_water), .little);
        }
        try testing.expectError(error.Storage, db.put("z", "1"));
    }
}

test "a commit that would merge a node with a sibling of another kind finds the tree Corrupt" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const kinds = [_]bool{ true, false };
    for (kinds) |leaf_left| {
        const pages = try ktBlank(a, 5);
        var lb = format.LeafBuilder.init(a);
        if (leaf_left) {
            // root(2): L(3) | "m" -> B(4): leaf(5)
            var root = format.BranchBuilder.init(a, 3);
            try root.insert("m", 4);
            root.encode(&pages[0]);
            try lb.put("a", "1");
            try lb.put("b", "2");
            lb.encode(&pages[1]);
            const bb = format.BranchBuilder.init(a, 5);
            bb.encode(&pages[2]);
            var l5 = format.LeafBuilder.init(a);
            try l5.put("m", "3");
            l5.encode(&pages[3]);
        } else {
            // root(2): B(3) | "m" -> leaf(6);  B: X(4) | "c" -> Y(5)
            var root = format.BranchBuilder.init(a, 3);
            try root.insert("m", 6);
            root.encode(&pages[0]);
            var b3 = format.BranchBuilder.init(a, 4);
            try b3.insert("c", 5);
            b3.encode(&pages[1]);
            try lb.put("a", "1");
            try lb.put("b", "2");
            lb.encode(&pages[2]);
            var y = format.LeafBuilder.init(a);
            try y.put("c", "3");
            y.encode(&pages[3]);
            var z = format.LeafBuilder.init(a);
            try z.put("m", "4");
            z.encode(&pages[4]);
        }
        var sim = kv.SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.allow_overwrite = true;
        const len: usize = if (leaf_left) 4 else 5;
        try ktForgeFull(&sim, "k.kvt", pages[0..len], ktMeta(2, 0, 0, 2 + len));
        var db = try Db.open(testing.allocator, sim.storage(), "k.kvt", .{});
        defer db.close();
        try testing.expectError(error.Corrupt, db.del("a"));
    }
}

test "hash flooding: changed keys that collide do not make the change index quadratic" {
    const gpa = std.testing.allocator;
    // Strings std's unseeded Wyhash puts on one probe chain (low 12 bits alike).
    const n = 2000;
    const keys = try gpa.create([n][12]u8);
    defer gpa.destroy(keys);
    var i: u64 = 0;
    for (keys) |*k| while (true) {
        _ = std.mem.print(k, "{x:0>12}", .{i}) catch unreachable;
        i += 1;
        if (std.hash.Wyhash.hash(0, k) & 0xfff == 0) break;
    };
    var log: ChangeLog = .{};
    defer log.deinit(gpa);
    for (keys) |*k| try log.append(gpa, .{ .del = k });
    keyedhash.test_compares = 0;
    for (keys) |*k| try std.testing.expect(log.latest(gpa, k) != null);
    try std.testing.expect(keyedhash.test_compares < 20 * n);
}
