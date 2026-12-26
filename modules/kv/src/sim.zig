// SPDX-License-Identifier: MIT

//! Deterministic fault-simulating `Storage` backend — the mini-VOPR seam.
//!
//! `SimStorage` implements the `kv.Storage` interface entirely in memory and
//! models what an OS + disk guarantee (and, more importantly, what they do
//! NOT guarantee) across a crash:
//!
//!   * every file is `content` (the volatile view: what the process observes
//!     through the page cache) plus a `durable_len` watermark (the prefix
//!     guaranteed to be on media — advanced only by a completed `sync`);
//!   * the *namespace* (which name maps to which file) has the same split:
//!     `open`-created names, `rename`s and `delete`s land in the volatile
//!     namespace immediately but become durable only at `syncDir` — exactly
//!     the POSIX contract that makes the temp+fsync+rename+dirfsync dance
//!     necessary;
//!   * a **crash** can be scheduled at the N-th storage side effect
//!     (`ops_until_crash`). When it fires, the side effect does not complete,
//!     `error.Crashed` is returned, and the simulated media is collapsed to
//!     its post-crash state per `crash_mode`:
//!       - `.lose_unsynced` — nothing beyond the last `sync`/`syncDir`
//!         survives (the strict model);
//!       - `.keep_unsynced` — the OS happened to flush everything before
//!         dying (writes survive *without* an fsync — catches code that
//!         confuses "visible" with "durable" in the other direction);
//!       - `.torn_tail`   — half of each file's un-synced tail survives, and
//!         the write the crash landed on is itself torn in half (a partial
//!         sector flush → a torn trailing record).
//!       - `.reorder_unsynced` — models **non-contiguous durability**: within
//!         a fsync-free multi-write window, real write-caching storage can
//!         persist a LATER write while losing an EARLIER one (no ordering
//!         barrier between them). Every `writeAll` since the last durability
//!         barrier is tracked as a byte-range; on crash a seed-driven SUBSET
//!         of those ranges survives, so dropping an earlier range while
//!         keeping a later one leaves a zero-filled *hole* between persisted
//!         regions. This is the only mode that can produce a non-prefix
//!         surviving state; it targets `compact()`'s write-loop-then-single-
//!         `sync` temp-file window (root.zig). Deterministic: the subset is a
//!         function of `reorder_seed` (splitmix64), never a clock/OS-rng.
//!     After the crash every further call fails with `error.Crashed` (the
//!     process is dead) until `reboot()` — so a `defer close()` in the code
//!     under test cannot accidentally mutate post-crash state.
//!
//! Everything is deterministic: no clock, no randomness, no real I/O. The
//! sweep in `fault_test.zig` replays a scripted workload once per (crash
//! point × crash mode) pair and asserts recovery invariants after each.
//!
//! **Cross-process locking is modeled too** (`tryLockExclusive`), because a
//! lock operation the simulator does not know about is a lock operation the
//! fault sweep silently stops covering. The model mirrors `flock(2)`:
//!
//!   * a lock is held by an open file DESCRIPTION — here, by the `Handle`
//!     that took it. Two handles on the same name contend, even though this
//!     is one simulated process; that is exactly what makes a second
//!     `Db.open` behave like a second *process*;
//!   * `close` releases (no unlock op exists — see `Storage`);
//!   * a **crash releases our locks** (the kernel closes a dead process's
//!     descriptors), so a crashed store never wedges its own restart. A
//!     `holdForeignLock` holder models a *different* process and therefore
//!     survives our crash — the "reboot, still locked out" case;
//!   * `lock_unsupported` models a filesystem with no working `flock`
//!     (WASI, some FUSE/network mounts) → `error.LockUnsupported`.
//!
//! Injection points (side effects that count toward `ops_until_crash`):
//! `open`, `writeAll`, `sync` (and `syncData`), `allocate`, `truncate`,
//! `rename`, `delete`, `syncDir`, `tryLockExclusive`. Pure reads (`pread`, `size`, `list`) and `close` are not side
//! effects — crashing "at" them is indistinguishable from crashing before
//! the next side effect.

const std = @import("std");
const root = @import("root.zig");
const Storage = root.Storage;
const Allocator = std.mem.Allocator;

/// What survives of un-synced state when the simulated machine dies.
pub const CrashMode = enum {
    /// Only fsync'd data / syncDir'd namespace survives (strict).
    lose_unsynced,
    /// Everything written before the crash survives (lucky flush).
    keep_unsynced,
    /// Half of each un-synced tail survives; the in-flight write is torn.
    torn_tail,
    /// A seed-driven SUBSET of the un-synced write-ranges survives — a later
    /// write may persist while an earlier one is lost, leaving a zero-filled
    /// hole between persisted regions (non-contiguous / out-of-order
    /// durability). Driven by `reorder_seed`.
    reorder_unsynced,
};

pub const SimStorage = struct {
    gpa: Allocator,
    /// Volatile namespace: what the running process sees.
    names: std.StringHashMapUnmanaged(*SimFile) = .empty,
    /// Durable namespace: what is on media (advanced by `syncDir`).
    durable_names: std.StringHashMapUnmanaged(*SimFile) = .empty,
    /// Every file ever created — owner of the SimFile allocations (files
    /// unlinked from both namespaces stay here until `deinit`, like an
    /// inode held open).
    all_files: std.ArrayListUnmanaged(*SimFile) = .empty,
    handles: std.ArrayListUnmanaged(?*SimFile) = .empty,
    /// Parallel to `handles`: opened `.read_only`, so writes and truncation
    /// are refused with `error.AccessDenied`.
    handle_read_only: std.ArrayListUnmanaged(bool) = .empty,
    crash_mode: CrashMode = .lose_unsynced,
    /// When non-null: the side effect after this many more side effects
    /// crashes (0 = the very next one). Null = never crash.
    ops_until_crash: ?usize = null,
    /// True after a crash fired; every op fails until `reboot()`.
    crashed: bool = false,
    /// Total side effects observed (counting run → sweep bound).
    ops_seen: usize = 0,
    /// `.reorder_unsynced` only: seeds the deterministic keep/drop choice
    /// over each file's un-synced write-ranges (splitmix64, no OS-rng).
    reorder_seed: u64 = 0,
    /// `.reorder_unsynced` only: count of crashes that produced a genuine
    /// non-contiguous hole (an earlier un-synced range dropped while a later
    /// one survived). The teeth witness for the new mode — a sweep that never
    /// punches a hole has not exercised out-of-order durability.
    holes_punched: usize = 0,
    /// Permit `writeAll` below the durable watermark. `kv` itself is
    /// append-only over the durable prefix (the tripwire assert in
    /// `vWriteAll` stays armed by default), but page-store consumers of this
    /// seam (kvtree) MUST overwrite in place — the double-buffered meta slots
    /// and reused freed pages — and set this to `true`.
    ///
    /// Setting it also turns on an **undo log**: each write records the bytes
    /// it replaced, so a crash rolls the un-synced window back to the last
    /// durable state instead of merely truncating to it. That distinction is
    /// the whole point — truncation reverts appends but leaves an un-synced
    /// in-place overwrite standing, which made the simulated disk MORE durable
    /// than a real one in exactly the direction that hides a missing fsync.
    /// (It used to be documented here as an accepted optimism; it no longer
    /// is. `.reorder_unsynced` likewise restores the pre-write bytes of a
    /// dropped range rather than zero-filling it — a dropped overwrite leaves
    /// the OLD bytes on media, not zeros.)
    ///
    /// Two consequences worth knowing: overlapping writes within one sync
    /// window are now fine (undo runs in reverse issue order), lifting the old
    /// "write any byte range at most once per sync window" obligation; and
    /// `.torn_tail` is deliberately unchanged — it models a crash landing
    /// mid-write and keeps its "first half survives" rule, which consumers
    /// reason about. `.lose_unsynced` is the mode that proves fsync
    /// discipline.
    allow_overwrite: bool = false,
    /// Model a filesystem that cannot take advisory locks at all: every
    /// `tryLockExclusive` fails with `error.LockUnsupported` (WASI, some
    /// FUSE/network mounts). The store must refuse to open rather than run
    /// unprotected.
    lock_unsupported: bool = false,
    /// Model a backend without `Storage.mapShared`. Set it before `storage`.
    no_shared_memory: bool = false,

    /// A byte-range written to a file since its last durability barrier.
    /// A byte-range written since the last durability barrier, plus what it
    /// is UNDONE to. `old`/`old_file_len` are recorded only when
    /// `allow_overwrite` is set (see there): kv's own store is append-only
    /// over the durable prefix, so it has nothing to undo and pays nothing.
    const Range = struct {
        off: usize,
        len: usize,
        /// The bytes that were at `[off, off + old.len)` immediately before
        /// this write, i.e. the overlap with the then-current file. Empty when
        /// undo is not being recorded, or when the write only appended.
        /// Always the whole allocation (it is freed as such); a truncation
        /// that cuts this range shortens `len` only, and undo restores
        /// `undoBytes()` — never re-slice `old` itself.
        old: []u8 = &.{},
        /// The file's length immediately before this write. Undoing in reverse
        /// order restores both the bytes and the length exactly.
        old_file_len: usize = 0,
        /// An `allocate` (zeros added past the end), not a write.
        alloc: bool = false,

        /// The recorded old bytes that still lie inside the range: `old`
        /// up to `len` (`old.len <= len` when recorded; a later truncation
        /// may have shortened `len` below it).
        fn undoBytes(r: Range) []const u8 {
            return r.old[0..@min(r.old.len, r.len)];
        }
    };

    /// Sentinel lock holder standing for "a different process holds it" —
    /// installed by `holdForeignLock`. Unlike a holder of ours, it is NOT
    /// released by `close` or by a crash of this simulated machine.
    pub const foreign_holder: Storage.Handle = std.math.maxInt(Storage.Handle);

    const SimFile = struct {
        content: std.ArrayListUnmanaged(u8) = .empty,
        durable_len: usize = 0,
        /// Where the written data ends. Past it, up to `content.len`, lies
        /// only what `allocate` added: zeros nothing has written. Equal to
        /// `content.len` for a file never preallocated. A write there is an
        /// append into reserved space, not an overwrite — and, unsynced, it
        /// is lost to zeros by a crash, although it did not grow the file.
        data_len: usize = 0,
        /// `data_len` at the last durability barrier.
        durable_data_len: usize = 0,
        /// Byte-ranges written (in issue order) since the last `sync` /
        /// `truncate` / `create_truncate` on this file. Consumed by
        /// `.reorder_unsynced` to drop a subset; cleared by every barrier.
        unsynced_writes: std.ArrayListUnmanaged(Range) = .empty,
        /// Handle holding this file's exclusive advisory lock (or
        /// `foreign_holder`), null when unlocked. Mirrors `flock`: the lock
        /// belongs to an open file description, not to "the process".
        lock_holder: ?Storage.Handle = null,
        /// Handles holding this file's SHARED advisory lock (`flock`'s
        /// `LOCK_SH`): any number at once, never together with `lock_holder`.
        /// All ours -- a foreign process is modeled as an exclusive holder.
        shared_holders: std.ArrayListUnmanaged(Storage.Handle) = .empty,
        /// One-byte locks (`Storage.lockByte`), one entry per byte and handle.
        byte_locks: std.ArrayListUnmanaged(ByteLock) = .empty,
        /// `Storage.mapShared`'s memory, one block for every handle: the
        /// file's bytes as of the first mapping, and from then on apart from
        /// them (`pread` does not see it). A crash leaves it as it is, which
        /// is the worst a real file may hold afterwards.
        shared_mem: ?[]align(8) u8 = null,
    };

    const ByteLock = struct { holder: Storage.Handle, at: u64, kind: Storage.LockKind };

    /// splitmix64 step (public-domain, S. Vigna) — the harness's only PRNG.
    fn splitmix(state: *u64) u64 {
        var sm = std.Random.SplitMix64.init(state.*);
        defer state.* = sm.s;
        return sm.next();
    }

    pub fn init(gpa: Allocator) SimStorage {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *SimStorage) void {
        freeNames(self.gpa, &self.names);
        freeNames(self.gpa, &self.durable_names);
        for (self.all_files.items) |f| {
            f.content.deinit(self.gpa);
            self.clearUnsynced(f);
            f.unsynced_writes.deinit(self.gpa);
            f.shared_holders.deinit(self.gpa);
            f.byte_locks.deinit(self.gpa);
            if (f.shared_mem) |m| self.gpa.free(m);
            self.gpa.destroy(f);
        }
        self.all_files.deinit(self.gpa);
        self.handles.deinit(self.gpa);
        self.handle_read_only.deinit(self.gpa);
        self.* = undefined;
    }

    /// The `Storage` interface view of this simulator.
    pub fn storage(self: *SimStorage) Storage {
        return .{ .ctx = self, .vtable = if (self.no_shared_memory) &vtable_unmapped else &vtable };
    }

    /// Clear the crashed flag so the "machine" can be booted again. The
    /// post-crash media state (applied when the crash fired) is what the
    /// next `open` sees. Also disables further injection.
    pub fn reboot(self: *SimStorage) void {
        self.crashed = false;
        self.ops_until_crash = null;
    }

    /// Test helper: current volatile content of `path` (null if absent).
    pub fn fileContent(self: *SimStorage, path: []const u8) ?[]u8 {
        const f = self.names.get(path) orelse return null;
        return f.content.items;
    }

    /// Test helper: corrupt one byte of `path` at `off`, in both the
    /// volatile view and (by construction) the durable prefix.
    pub fn flipByte(self: *SimStorage, path: []const u8, off: usize) void {
        const f = self.names.get(path).?;
        f.content.items[off] ^= 0x40;
    }

    /// Test helper: append raw bytes to `path` and mark them durable —
    /// simulates a torn tail already on media (e.g. from a foreign writer
    /// or a pre-crash partial flush).
    pub fn appendDurable(self: *SimStorage, path: []const u8, bytes: []const u8) !void {
        const f = self.names.get(path).?;
        try f.content.appendSlice(self.gpa, bytes);
        f.durable_len = f.content.items.len;
        f.data_len = f.content.items.len;
        f.durable_data_len = f.data_len;
        self.clearUnsynced(f); // all content is now durable
    }

    /// Test helper: pretend ANOTHER process holds `path`'s exclusive advisory
    /// lock (creating the file if it does not exist). Our `close` and our
    /// crashes do not release it — only `releaseForeignLock` does. This is
    /// the contention case a single simulated machine cannot otherwise
    /// express, and the one a store must survive: refuse to open, touch
    /// nothing.
    pub fn holdForeignLock(self: *SimStorage, path: []const u8) !void {
        const f = self.names.get(path) orelse blk: {
            const nf = try self.newFile();
            try putName(self.gpa, &self.names, path, nf);
            try putName(self.gpa, &self.durable_names, path, nf);
            break :blk nf;
        };
        f.lock_holder = foreign_holder;
    }

    /// Test helper: the foreign holder went away (its process exited).
    pub fn releaseForeignLock(self: *SimStorage, path: []const u8) void {
        const f = self.names.get(path) orelse return;
        if (f.lock_holder == foreign_holder) f.lock_holder = null;
    }

    /// Test helper: create `path` with `bytes` as durable content and a
    /// durable name (as if it had been fully written and synced long ago).
    pub fn installFile(self: *SimStorage, path: []const u8, bytes: []const u8) !void {
        const f = try self.newFile();
        try f.content.appendSlice(self.gpa, bytes);
        f.durable_len = bytes.len;
        f.data_len = bytes.len;
        f.durable_data_len = bytes.len;
        try putName(self.gpa, &self.names, path, f);
        try putName(self.gpa, &self.durable_names, path, f);
    }

    // ── crash machinery ─────────────────────────────────────────────────────

    /// Count a side effect; fire the scheduled crash if this is the one.
    /// Returns true when the caller must abort with `error.Crashed`
    /// (media already collapsed).
    fn inject(self: *SimStorage) bool {
        self.ops_seen += 1;
        if (self.ops_until_crash) |*n| {
            if (n.* == 0) {
                self.doCrash();
                return true;
            }
            n.* -= 1;
        }
        return false;
    }

    fn doCrash(self: *SimStorage) void {
        for (self.all_files.items) |f| {
            switch (self.crash_mode) {
                // Roll every un-synced write back, overwrites included. For an
                // append-only writer this is identical to truncating at the
                // watermark; for an overwriting one it is the difference
                // between modelling a missing fsync and hiding it.
                .lose_unsynced => self.undoUnsynced(f),
                .keep_unsynced => f.durable_len = f.content.items.len,
                // Unchanged: `.torn_tail` models a crash landing mid-write,
                // and its "keep the first half" rule is relied on elsewhere
                // (kvtree's SPEC reasons about it covering a whole 48-byte
                // meta record). It stays optimistic about an in-place
                // overwrite; `.lose_unsynced` is the mode that proves fsync
                // discipline, and that is the one that changed.
                .torn_tail => self.crashTorn(f),
                .reorder_unsynced => self.crashReorder(f),
            }
            // The surviving content is now what is on media; the un-synced
            // window is consumed. (Post-crash the machine is dead until
            // `reboot`, after which a fresh `open` reads only `content`.)
            f.durable_len = f.content.items.len;
            f.data_len = @min(f.data_len, f.content.items.len);
            f.durable_data_len = f.data_len;
            self.clearUnsynced(f);
            // Our descriptors die with the process, so the kernel drops every
            // advisory lock we held — the reason a crashed writer can never
            // leave a stale lock that wedges the next `open`. A FOREIGN
            // holder is another process and is untouched by our death.
            if (f.lock_holder) |owner| {
                if (owner != foreign_holder) f.lock_holder = null;
            }
            f.shared_holders.clearRetainingCapacity();
            f.byte_locks.clearRetainingCapacity();
        }
        switch (self.crash_mode) {
            // The dying OS flushed the directory too.
            .keep_unsynced => copyNames(self.gpa, &self.durable_names, &self.names),
            // Volatile namespace changes since the last syncDir are gone.
            .lose_unsynced, .torn_tail, .reorder_unsynced => copyNames(self.gpa, &self.names, &self.durable_names),
        }
        self.crashed = true;
    }

    /// `.torn_tail` collapse for one file: half of the un-synced growth
    /// survives. Writes into preallocated zeros do not grow the file, so the
    /// length rule alone would keep every one of them — more durable than a
    /// disk, in the direction that hides a missing sync. They are torn the
    /// same way: the first half of the un-synced written data inside the
    /// reserved range survives, the rest is zeros again.
    fn crashTorn(self: *SimStorage, f: *SimFile) void {
        _ = self;
        const reserved = f.durable_len; // what was durably there, zeros included
        const keep = reserved + (f.content.items.len - reserved) / 2;
        f.content.shrinkRetainingCapacity(keep);
        const lo = f.durable_data_len;
        const hi = @min(f.data_len, reserved);
        if (hi > lo) {
            const keep_data = lo + (hi - lo) / 2;
            @memset(f.content.items[keep_data..hi], 0);
            // Anything the length rule kept past the reserved range is data.
            f.data_len = if (keep > reserved) keep else keep_data;
        } else {
            f.data_len = @min(f.data_len, keep);
        }
    }

    /// `.reorder_unsynced` collapse for one file: keep the fsync'd durable
    /// prefix plus a seed-chosen SUBSET of the un-synced write-ranges. A
    /// dropped range that sits below a kept later range becomes a zero-filled
    /// hole — the non-contiguous / out-of-order durability the other modes
    /// (which only ever keep a contiguous prefix) cannot express.
    fn crashReorder(self: *SimStorage, f: *SimFile) void {
        const ranges = f.unsynced_writes.items;
        if (ranges.len == 0) {
            // No un-synced window (or a single-write window that got dropped):
            // nothing beyond the durable prefix survives — same as `.lose`.
            f.content.shrinkRetainingCapacity(f.durable_len);
            return;
        }
        // Pass 1: the surviving length = durable prefix ∪ (ends of kept ranges).
        // Two passes over the same seed reproduce the identical keep/drop
        // decisions without allocating a bitmap.
        var s1 = self.reorder_seed;
        var new_len: usize = f.durable_len;
        for (ranges) |r| {
            if (splitmix(&s1) & 1 == 0) new_len = @max(new_len, r.off + r.len);
        }
        // Pass 2: zero every dropped range that lies below `new_len` — the
        // holes — and detect whether a genuine hole was produced.
        var s2 = self.reorder_seed;
        var punched = false;
        for (ranges) |r| {
            const keep = splitmix(&s2) & 1 == 0;
            if (!keep and r.off < new_len) {
                const end = @min(r.off + r.len, new_len);
                // Restore what was there before this write when we know it (an
                // overwriting consumer), else zero-fill. A dropped OVERWRITE
                // leaves the OLD bytes on media, not zeros — modelling it as
                // zeros both invents a state the disk never had and destroys
                // the pre-write value a reader might legitimately recover.
                const old = r.undoBytes();
                if (old.len != 0) {
                    const oend = @min(r.off + old.len, new_len);
                    @memcpy(f.content.items[r.off..oend], old[0 .. oend - r.off]);
                    if (oend < end) @memset(f.content.items[oend..end], 0);
                } else {
                    @memset(f.content.items[r.off..end], 0);
                }
                punched = true;
            }
        }
        f.content.shrinkRetainingCapacity(new_len);
        if (punched) self.holes_punched += 1;
        // Written data ends at the last surviving write (an allocation is
        // not data).
        var s3 = self.reorder_seed;
        var data_end: usize = @min(f.durable_data_len, new_len);
        for (ranges) |r| {
            if (splitmix(&s3) & 1 == 0 and !r.alloc) data_end = @max(data_end, @min(r.off + r.len, new_len));
        }
        f.data_len = data_end;
    }

    fn newFile(self: *SimStorage) !*SimFile {
        const f = try self.gpa.create(SimFile);
        errdefer self.gpa.destroy(f);
        f.* = .{};
        try self.all_files.append(self.gpa, f);
        return f;
    }

    fn freeNames(gpa: Allocator, map: *std.StringHashMapUnmanaged(*SimFile)) void {
        var it = map.iterator();
        while (it.next()) |kv| gpa.free(kv.key_ptr.*);
        map.deinit(gpa);
    }

    fn putName(gpa: Allocator, map: *std.StringHashMapUnmanaged(*SimFile), name: []const u8, f: *SimFile) !void {
        const gop = try map.getOrPut(gpa, name);
        if (!gop.found_existing) gop.key_ptr.* = try gpa.dupe(u8, name);
        gop.value_ptr.* = f;
    }

    /// dst := src (dupe keys; dst's old keys freed). OOM here would make the
    /// simulation lie, so it is a test-harness panic, not an error.
    fn copyNames(
        gpa: Allocator,
        dst: *std.StringHashMapUnmanaged(*SimFile),
        src: *const std.StringHashMapUnmanaged(*SimFile),
    ) void {
        var it = dst.iterator();
        while (it.next()) |kv| gpa.free(kv.key_ptr.*);
        dst.clearRetainingCapacity();
        var sit = src.iterator();
        while (sit.next()) |kv| {
            putName(gpa, dst, kv.key_ptr.*, kv.value_ptr.*) catch @panic("SimStorage OOM");
        }
    }

    // ── Storage vtable ──────────────────────────────────────────────────────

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
        .lockByte = vLockByte,
        .unlockByte = vUnlockByte,
        .firstLockedByte = vFirstLockedByte,
        .mapShared = vMapShared,
        .unmapShared = vUnmapShared,
        .allocate = vAllocate,
        // The simulator makes no difference between `fdatasync` and `fsync`:
        // for the bytes they promise the same, and the size — the metadata
        // `fdatasync` may skip — is needed to read the bytes back, so it
        // persists too. What `fdatasync` really skips (times) is not modelled.
        .syncData = vSync,
        .list = vList,
    };

    const vtable_unmapped: Storage.VTable = blk: {
        var vt = vtable;
        vt.mapShared = null;
        vt.unmapShared = null;
        break :blk vt;
    };

    /// The volatile namespace, as a running process's `readdir` sees it: a
    /// name not yet `syncDir`'d is listed, and gone again after a crash
    /// that drops it. A pure read, like `pread` — not an injection point.
    fn vList(ctx: *anyopaque, gpa: Allocator, prefix: []const u8) Storage.Error!?Storage.Listing {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        var names: std.ArrayList([]u8) = .empty;
        errdefer {
            for (names.items) |n| gpa.free(n);
            names.deinit(gpa);
        }
        var it = self.names.keyIterator();
        while (it.next()) |k| {
            if (std.mem.startsWith(u8, k.*, prefix)) try names.append(gpa, try gpa.dupe(u8, k.*));
        }
        return try Storage.Listing.fromOwned(gpa, &names);
    }

    fn cast(ctx: *anyopaque) *SimStorage {
        return @ptrCast(@alignCast(ctx));
    }

    fn vOpen(ctx: *anyopaque, path: []const u8, mode: Storage.OpenMode) Storage.Error!Storage.Handle {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        if (self.inject()) return error.Crashed;
        const f: *SimFile = blk: {
            if (self.names.get(path)) |existing| {
                switch (mode) {
                    .open_or_create, .read_only => {},
                    // O_EXCL: the name is taken, whether or not it is durable
                    // yet — the kernel sees the directory entry, not the disk.
                    .create_new => return error.PathAlreadyExists,
                    .create_truncate => {
                        // Model O_TRUNC as immediately effective (see module doc).
                        existing.content.clearRetainingCapacity();
                        existing.durable_len = 0;
                        existing.data_len = 0;
                        existing.durable_data_len = 0;
                        self.clearUnsynced(existing);
                    },
                }
                break :blk existing;
            }
            switch (mode) {
                .open_or_create, .create_truncate, .create_new => {},
                .read_only => return error.FileNotFound,
            }
            const f = self.newFile() catch return error.OutOfMemory;
            // A newly created name is volatile until syncDir.
            putName(self.gpa, &self.names, path, f) catch return error.OutOfMemory;
            break :blk f;
        };
        const ro = mode == .read_only;
        // Reuse a free slot or append.
        for (self.handles.items, 0..) |slot, i| {
            if (slot == null) {
                self.handles.items[i] = f;
                self.handle_read_only.items[i] = ro;
                return @intCast(i);
            }
        }
        self.handle_read_only.ensureUnusedCapacity(self.gpa, 1) catch return error.OutOfMemory;
        self.handles.append(self.gpa, f) catch return error.OutOfMemory;
        self.handle_read_only.appendAssumeCapacity(ro);
        return @intCast(self.handles.items.len - 1);
    }

    fn fileOf(self: *SimStorage, h: Storage.Handle) *SimFile {
        return self.handles.items[h].?;
    }

    fn vSize(ctx: *anyopaque, h: Storage.Handle) Storage.Error!u64 {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        return self.fileOf(h).content.items.len;
    }

    fn vPread(ctx: *anyopaque, h: Storage.Handle, buf: []u8, off: u64) Storage.Error!usize {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        const c = self.fileOf(h).content.items;
        if (off >= c.len) return 0;
        const start: usize = @intCast(off);
        const n = @min(buf.len, c.len - start);
        @memcpy(buf[0..n], c[start .. start + n]);
        return n;
    }

    fn vWriteAll(ctx: *anyopaque, h: Storage.Handle, bytes: []const u8, off: u64) Storage.Error!void {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        // Refused before it can count as an operation: it never reaches media.
        if (self.handle_read_only.items[h]) return error.AccessDenied;
        const f = self.fileOf(h);
        // The kv store never overwrites already-durable bytes (append-only +
        // truncate-first discipline) — a violation is a store bug. Consumers
        // with an overwriting page model opt out via `allow_overwrite`.
        // Reserved zeros past the written data are not an overwrite.
        std.debug.assert(self.allow_overwrite or off >= @min(f.durable_len, f.data_len) or self.crash_mode == .keep_unsynced);
        self.ops_seen += 1;
        if (self.ops_until_crash) |*n| {
            if (n.* == 0) {
                // The crash lands on this very write: apply the part of it
                // that reached the page cache before dying.
                const applied: usize = switch (self.crash_mode) {
                    .lose_unsynced => 0,
                    .keep_unsynced => bytes.len,
                    .torn_tail => (bytes.len + 1) / 2,
                    // The in-flight write fully reached the page cache; whether
                    // it survives is then decided by the reorder subset (it is
                    // just the last range in the un-synced window).
                    .reorder_unsynced => bytes.len,
                };
                self.writeBytes(f, bytes[0..applied], off) catch return error.OutOfMemory;
                self.doCrash();
                return error.Crashed;
            }
            n.* -= 1;
        }
        self.writeBytes(f, bytes, off) catch return error.OutOfMemory;
    }

    fn writeBytes(self: *SimStorage, f: *SimFile, bytes: []const u8, off: u64) !void {
        if (bytes.len == 0) return;
        const start: usize = @intCast(off);
        const end: usize = @intCast(off + bytes.len);
        const old_file_len = f.content.items.len;

        // Snapshot what this write is about to replace, so a crash can undo it
        // (see `undoUnsynced`). Only for overwriting consumers: an append-only
        // store has nothing under the write, and pays neither the copy nor the
        // allocation.
        var undo: []u8 = &.{};
        // A write into reserved zeros is undone too: without it a crash
        // would keep a write that never reached the disk.
        const into_reserved = start >= f.data_len;
        if ((self.allow_overwrite or into_reserved) and start < old_file_len) {
            undo = try self.gpa.dupe(u8, f.content.items[start..@min(end, old_file_len)]);
        }
        errdefer self.gpa.free(undo);

        if (end > old_file_len) {
            try f.content.resize(self.gpa, end);
            @memset(f.content.items[old_file_len..end], 0);
        }
        @memcpy(f.content.items[start..end], bytes);
        // The start of a file and its shared mapping are the same bytes.
        if (f.shared_mem) |m| if (start < m.len) {
            const n = @min(bytes.len, m.len - start);
            @memcpy(m[start..][0..n], bytes[0..n]);
        };
        // Track the write as un-synced (for `.reorder_unsynced` and for the
        // undo above). Overlapping ranges are fine: `undoUnsynced` walks them
        // in reverse.
        try f.unsynced_writes.append(self.gpa, .{
            .off = start,
            .len = bytes.len,
            .old = undo,
            .old_file_len = old_file_len,
        });
        f.data_len = @max(f.data_len, end);
    }

    fn vAllocate(ctx: *anyopaque, h: Storage.Handle, len: u64) Storage.Error!bool {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        if (self.handle_read_only.items[h]) return error.AccessDenied;
        if (self.inject()) return error.Crashed;
        const f = self.fileOf(h);
        const want = std.math.cast(usize, len) orelse return error.NoSpaceLeft;
        const old = f.content.items.len;
        if (want <= old) return true; // never shrinks, never touches data
        f.unsynced_writes.ensureUnusedCapacity(self.gpa, 1) catch return error.OutOfMemory;
        f.content.resize(self.gpa, want) catch return error.OutOfMemory;
        @memset(f.content.items[old..want], 0);
        // Volatile until the next sync, like a write that grows the file.
        f.unsynced_writes.appendAssumeCapacity(.{ .off = old, .len = want - old, .old_file_len = old, .alloc = true });
        return true;
    }

    fn vSync(ctx: *anyopaque, h: Storage.Handle) Storage.Error!void {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        if (self.inject()) return error.Crashed; // crash BEFORE durability advances
        const f = self.fileOf(h);
        f.durable_len = f.content.items.len;
        f.durable_data_len = f.data_len;
        self.clearUnsynced(f); // barrier: all writes durable
    }

    fn vTruncate(ctx: *anyopaque, h: Storage.Handle, len: u64) Storage.Error!void {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        if (self.handle_read_only.items[h]) return error.AccessDenied;
        if (self.inject()) return error.Crashed;
        const f = self.fileOf(h);
        std.debug.assert(len <= f.content.items.len);
        f.content.shrinkRetainingCapacity(@intCast(len));
        f.durable_len = @min(f.durable_len, f.content.items.len);
        f.data_len = @min(f.data_len, f.content.items.len);
        f.durable_data_len = @min(f.durable_data_len, f.content.items.len);
        self.dropUnsyncedAbove(f, @intCast(len)); // ranges past the cut are gone
    }

    /// Drop/clamp un-synced ranges lying at or beyond `len` (order-preserving).
    /// Release a file's un-synced window and any undo buffers in it. Every
    /// durability barrier goes through here, so an undo record can never
    /// outlive the window it belongs to.
    fn clearUnsynced(self: *SimStorage, f: *SimFile) void {
        for (f.unsynced_writes.items) |r| self.gpa.free(r.old);
        f.unsynced_writes.clearRetainingCapacity();
    }

    /// Roll `f` back to its state at the last durability barrier by undoing
    /// every un-synced write in REVERSE issue order.
    ///
    /// This is what makes a missing fsync detectable for an OVERWRITING
    /// consumer. Truncating to `durable_len` — the only thing the other modes
    /// used to do — reverts appends but leaves an un-synced in-place overwrite
    /// BELOW the watermark standing, so the store appeared to survive a crash
    /// it had not earned: the exact modelling caveat `allow_overwrite`
    /// documented, and the reason a missing FINAL meta fsync could not be
    /// caught. Reverse order also removes the old "ranges must be disjoint"
    /// obligation on such consumers: two writes to the same bytes undo
    /// correctly, last one first.
    ///
    /// Ranges with no undo record (append-only kv, or a pure append) restore
    /// by length alone, which is exactly the old behaviour.
    fn undoUnsynced(self: *SimStorage, f: *SimFile) void {
        var i = f.unsynced_writes.items.len;
        while (i > 0) {
            i -= 1;
            const r = f.unsynced_writes.items[i];
            const old = r.undoBytes();
            if (old.len != 0) @memcpy(f.content.items[r.off..][0..old.len], old);
            // Length restore is unconditional — it is what reverts a pure
            // APPEND, which has no `old` bytes to put back and is the only
            // thing an append-only store ever does.
            if (f.content.items.len > r.old_file_len)
                f.content.shrinkRetainingCapacity(r.old_file_len);
        }
        // Belt: the window began at a barrier, so undoing all of it must land
        // exactly on the durable length.
        std.debug.assert(f.content.items.len == f.durable_len or f.unsynced_writes.items.len == 0);
        f.data_len = @min(f.durable_data_len, f.content.items.len);
        self.clearUnsynced(f);
    }

    fn dropUnsyncedAbove(self: *SimStorage, f: *SimFile, len: usize) void {
        var w: usize = 0;
        for (f.unsynced_writes.items) |r| {
            if (r.off >= len) { // fully truncated away
                self.gpa.free(r.old);
                continue;
            }
            var rr = r;
            // Clamp a straddler by its length alone: `old` stays the whole
            // allocation, which `clearUnsynced` frees as such. Re-slicing it
            // here (until 2026-10-11) handed the allocator a shorter slice
            // than it allocated — an invalid free that `testing.allocator`
            // reports on the next sync or crash after a straddling truncate.
            if (rr.off + rr.len > len) rr.len = len - rr.off;
            f.unsynced_writes.items[w] = rr;
            w += 1;
        }
        f.unsynced_writes.shrinkRetainingCapacity(w);
    }

    /// `flock(fd, LOCK_EX | LOCK_NB)`: the lock belongs to this HANDLE (the
    /// open file description). A different handle on the same file contends
    /// even within one simulated process — which is precisely how a second
    /// `Db.open` stands in for a second process here. Re-locking through the
    /// handle that already holds it succeeds (as `flock` does).
    fn vTryLockExclusive(ctx: *anyopaque, h: Storage.Handle) Storage.Error!bool {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        if (self.inject()) return error.Crashed;
        if (self.lock_unsupported) return error.LockUnsupported;
        const f = self.fileOf(h);
        if (f.lock_holder) |owner| return owner == h;
        // Shared holders exclude it -- unless the only one is `h` itself,
        // whose lock `flock` then converts.
        for (f.shared_holders.items) |o| if (o != h) return false;
        f.shared_holders.clearRetainingCapacity();
        f.lock_holder = h;
        return true;
    }

    /// `flock(fd, LOCK_SH | LOCK_NB)`: shared with every other shared holder,
    /// refused while another handle (or a foreign process) holds the file
    /// exclusively. `h`'s own exclusive lock is converted, as `flock` does.
    fn vTryLockShared(ctx: *anyopaque, h: Storage.Handle) Storage.Error!bool {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        if (self.inject()) return error.Crashed;
        if (self.lock_unsupported) return error.LockUnsupported;
        const f = self.fileOf(h);
        if (f.lock_holder) |owner| {
            if (owner != h) return false;
            f.lock_holder = null;
        }
        for (f.shared_holders.items) |o| if (o == h) return true;
        f.shared_holders.append(self.gpa, h) catch return error.OutOfMemory;
        return true;
    }

    /// `F_OFD_SETLK` on one byte. Never waits: the one thread that could let
    /// the lock go is this one, so `.wait` answers false as `.no_wait` does.
    /// Not an injection point, and no media state: a crash at a lock call is a
    /// crash at the side effect before or after it.
    fn vLockByte(ctx: *anyopaque, h: Storage.Handle, at: u64, kind: Storage.LockKind, _: Storage.LockWait) Storage.Error!bool {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        if (self.lock_unsupported) return error.LockUnsupported;
        if (kind == .exclusive and self.handle_read_only.items[h]) return error.AccessDenied;
        const f = self.fileOf(h);
        var mine: ?*ByteLock = null;
        for (f.byte_locks.items) |*l| {
            if (l.at != at) continue;
            if (l.holder == h) mine = l else if (kind == .exclusive or l.kind == .exclusive) return false;
        }
        if (mine) |l| l.kind = kind else f.byte_locks.append(self.gpa, .{ .holder = h, .at = at, .kind = kind }) catch return error.OutOfMemory;
        return true;
    }

    fn vUnlockByte(ctx: *anyopaque, h: Storage.Handle, at: u64) Storage.Error!void {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        if (self.lock_unsupported) return error.LockUnsupported;
        const f = self.fileOf(h);
        for (f.byte_locks.items, 0..) |l, i| if (l.at == at and l.holder == h) {
            _ = f.byte_locks.swapRemove(i);
            return;
        };
    }

    fn vFirstLockedByte(ctx: *anyopaque, h: Storage.Handle, at: u64, len: u64) Storage.Error!?u64 {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        if (self.lock_unsupported) return error.LockUnsupported;
        var first: ?u64 = null;
        for (self.fileOf(h).byte_locks.items) |l| {
            if (l.holder == h or l.at < at or l.at - at >= len) continue;
            first = @min(first orelse l.at, l.at);
        }
        return first;
    }

    /// A second mapping must not be longer than the first. Mapping past the
    /// file's end is refused here, where the kernel would raise SIGBUS later.
    fn vMapShared(ctx: *anyopaque, h: Storage.Handle, len: usize) Storage.Error!Storage.SharedMemory {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        if (self.handle_read_only.items[h]) return error.AccessDenied;
        const f = self.fileOf(h);
        if (f.content.items.len < len) return error.Unexpected;
        if (f.shared_mem == null) {
            const m = self.gpa.alignedAlloc(u8, .@"8", len) catch return error.OutOfMemory;
            @memcpy(m, f.content.items[0..len]);
            f.shared_mem = m;
        }
        return f.shared_mem.?[0..len];
    }

    fn vUnmapShared(_: *anyopaque, _: Storage.SharedMemory) void {}

    fn vClose(ctx: *anyopaque, h: Storage.Handle) void {
        const self = cast(ctx);
        if (h >= self.handles.items.len) return;
        // Closing the description releases the lock it held — the only
        // release path there is (there is no unlock op), so a `Db` that
        // forgets to close its lock handle is a `Db` that wedges the store.
        if (self.handles.items[h]) |f| {
            if (f.lock_holder == h) f.lock_holder = null;
            for (f.shared_holders.items, 0..) |o, i| if (o == h) {
                _ = f.shared_holders.swapRemove(i);
                break;
            };
            var i: usize = 0;
            while (i < f.byte_locks.items.len) {
                if (f.byte_locks.items[i].holder == h) _ = f.byte_locks.swapRemove(i) else i += 1;
            }
        }
        self.handles.items[h] = null;
    }

    fn vRename(ctx: *anyopaque, old_path: []const u8, new_path: []const u8) Storage.Error!void {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        if (self.inject()) return error.Crashed;
        const kv = self.names.fetchRemove(old_path) orelse return error.FileNotFound;
        self.gpa.free(kv.key);
        putName(self.gpa, &self.names, new_path, kv.value) catch return error.OutOfMemory;
    }

    fn vDelete(ctx: *anyopaque, path: []const u8) Storage.Error!void {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        if (self.inject()) return error.Crashed;
        const kv = self.names.fetchRemove(path) orelse return error.FileNotFound;
        self.gpa.free(kv.key);
        // The SimFile stays in all_files (open handles stay usable), and in
        // durable_names until syncDir — a crash resurrects the name.
    }

    fn vSyncDir(ctx: *anyopaque) Storage.Error!void {
        const self = cast(ctx);
        if (self.crashed) return error.Crashed;
        if (self.inject()) return error.Crashed;
        copyNames(self.gpa, &self.durable_names, &self.names);
    }
};

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

test "sim: write is volatile until sync; crash loses unsynced tail" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const st = sim.storage();

    const h = try st.open("f", .open_or_create);
    try st.writeAll(h, "durable", 0);
    try st.sync(h);
    try st.syncDir();
    try st.writeAll(h, "-volatile", 7);
    try testing.expectEqual(@as(u64, 16), try st.size(h));

    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.sync(h)); // crash before durability advances
    try testing.expectError(error.Crashed, st.writeAll(h, "x", 0)); // machine is dead
    sim.reboot();

    const h2 = try st.open("f", .open_or_create);
    try testing.expectEqual(@as(u64, 7), try st.size(h2));
    var buf: [7]u8 = undefined;
    try testing.expectEqual(@as(usize, 7), try st.pread(h2, &buf, 0));
    try testing.expectEqualStrings("durable", &buf);
}

test "sim: create_new refuses a taken name, durable or not, and never empties it" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const st = sim.storage();

    const h = try st.open("seg", .create_new);
    try st.writeAll(h, "keep", 0);
    try st.sync(h);
    // Name not yet durable (no syncDir): still taken for O_EXCL.
    try testing.expectError(error.PathAlreadyExists, st.open("seg", .create_new));
    try testing.expectEqualSlices(u8, "keep", sim.fileContent("seg").?);

    // A crash loses the undurable name — and with it the claim.
    sim.crash_mode = .lose_unsynced;
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.syncDir());
    sim.reboot();
    try testing.expect(sim.fileContent("seg") == null);
    const h2 = try st.open("seg", .create_new);
    try st.writeAll(h2, "again", 0);
    try st.sync(h2);
    try st.syncDir();
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.sync(h2));
    sim.reboot();
    try testing.expectError(error.PathAlreadyExists, st.open("seg", .create_new));
    try testing.expectEqualSlices(u8, "again", sim.fileContent("seg").?);
}

test "sim: allocate adds zeros that are volatile until sync, and never shrinks or touches data" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const st = sim.storage();
    const h = try st.open("f", .open_or_create);
    try st.writeAll(h, "abc", 0);
    try st.sync(h);
    try st.syncDir();
    try testing.expect(try st.allocate(h, 10));
    try testing.expectEqual(@as(u64, 10), try st.size(h));
    try testing.expectEqualSlices(u8, "abc\x00\x00\x00\x00\x00\x00\x00", sim.fileContent("f").?);
    try testing.expect(try st.allocate(h, 5)); // shorter than the file: nothing changes
    try testing.expectEqual(@as(u64, 10), try st.size(h));

    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.sync(h));
    sim.reboot();
    try testing.expectEqualSlices(u8, "abc", sim.fileContent("f").?); // the allocation was never synced

    const h2 = try st.open("f", .open_or_create);
    try testing.expect(try st.allocate(h2, 10));
    try st.sync(h2);
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.sync(h2));
    sim.reboot();
    try testing.expectEqual(@as(usize, 10), sim.fileContent("f").?.len); // now it was
}

/// "abc" written and a 16-byte reservation, both synced; then `bytes` written
/// at 3 without a sync, and a crash in `mode`. Returns the surviving content.
fn reservedWriteThenCrash(sim: *SimStorage, mode: CrashMode, bytes: []const u8, sync_first: bool) ![]u8 {
    sim.crash_mode = mode;
    const st = sim.storage();
    const h = try st.open("f", .open_or_create);
    try st.writeAll(h, "abc", 0);
    try testing.expect(try st.allocate(h, 16));
    try st.sync(h);
    try st.syncDir();
    // Below the durable length, but into zeros nothing wrote: an append into
    // reserved space, which the overwrite tripwire must let through.
    try st.writeAll(h, bytes, 3);
    try testing.expectEqual(@as(u64, 16), try st.size(h)); // the file did not grow
    if (sync_first) try st.syncData(h);
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.syncDir());
    sim.reboot();
    return sim.fileContent("f").?;
}

test "sim: a write into reserved zeros is lost to zeros by a crash before its sync, and kept after" {
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        const got = try reservedWriteThenCrash(&sim, .lose_unsynced, "XYZ", false);
        try testing.expectEqualSlices(u8, "abc" ++ strRepeat("\x00", 13), got);
    }
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        const got = try reservedWriteThenCrash(&sim, .lose_unsynced, "XYZ", true);
        try testing.expectEqualSlices(u8, "abcXYZ" ++ strRepeat("\x00", 10), got);
    }
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        const got = try reservedWriteThenCrash(&sim, .keep_unsynced, "XYZ", false);
        try testing.expectEqualSlices(u8, "abcXYZ" ++ strRepeat("\x00", 10), got);
    }
    {
        // Torn: the first half of the un-synced data survives — as it would
        // had the write grown the file.
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        const got = try reservedWriteThenCrash(&sim, .torn_tail, "12345678", false);
        try testing.expectEqualSlices(u8, "abc1234" ++ strRepeat("\x00", 9), got);
    }
}

test "sim: reorder over reserved zeros keeps or zeroes each write whole, and the size" {
    var saw_hole = false;
    for (0..32) |seed| {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.crash_mode = .reorder_unsynced;
        sim.reorder_seed = seed;
        const st = sim.storage();
        const h = try st.open("f", .open_or_create);
        try testing.expect(try st.allocate(h, 12));
        try st.sync(h);
        try st.syncDir();
        try st.writeAll(h, "1111", 0);
        try st.writeAll(h, "2222", 4);
        try st.writeAll(h, "3333", 8);
        sim.ops_until_crash = 0;
        try testing.expectError(error.Crashed, st.sync(h));
        sim.reboot();
        const got = sim.fileContent("f").?;
        try testing.expectEqual(@as(usize, 12), got.len);
        for (0..3) |i| {
            const part = got[i * 4 ..][0..4];
            const digit: u8 = '1' + @as(u8, @intCast(i));
            try testing.expect(std.mem.allEqual(u8, part, digit) or std.mem.allEqual(u8, part, 0));
        }
        if (got[0] == 0 and got[8] != 0) saw_hole = true;
    }
    try testing.expect(saw_hole);
}

test "sim: truncate cuts reserved space too, and writing on from the cut is an append" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const st = sim.storage();
    const h = try st.open("f", .open_or_create);
    try st.writeAll(h, "abcdef", 0);
    try testing.expect(try st.allocate(h, 16));
    try st.sync(h);
    try st.truncate(h, 3);
    try st.sync(h);
    try testing.expectEqualSlices(u8, "abc", sim.fileContent("f").?);
    try st.writeAll(h, "Z", 3); // at the new end: allowed
    try st.syncData(h);
    try testing.expectEqualSlices(u8, "abcZ", sim.fileContent("f").?);
}

test "sim: syncData is a durability barrier, like sync" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const st = sim.storage();
    const h = try st.open("f", .open_or_create);
    try st.syncDir();
    try st.writeAll(h, "data", 0);
    const before = sim.ops_seen;
    try st.syncData(h);
    try testing.expectEqual(before + 1, sim.ops_seen); // a side effect the sweeps crash at
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.syncDir());
    sim.reboot();
    try testing.expectEqualSlices(u8, "data", sim.fileContent("f").?);
}

test "sim: keep_unsynced crash keeps everything written" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.crash_mode = .keep_unsynced;
    const st = sim.storage();

    const h = try st.open("f", .open_or_create);
    try st.writeAll(h, "abc", 0);
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.sync(h));
    sim.reboot();

    const h2 = try st.open("f", .open_or_create);
    try testing.expectEqual(@as(u64, 3), try st.size(h2));
}

test "sim: torn_tail crash tears the in-flight write in half" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.crash_mode = .torn_tail;
    const st = sim.storage();

    const h = try st.open("f", .open_or_create);
    try st.writeAll(h, "base", 0);
    try st.sync(h);
    try st.syncDir();
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.writeAll(h, "12345678", 4));
    sim.reboot();

    const h2 = try st.open("f", .open_or_create);
    // Half of the in-flight write reached the cache (4+4=8), then the
    // global crash tears the un-synced tail in half again → 4 + 2 = 6.
    try testing.expectEqual(@as(u64, 6), try st.size(h2));
}

test "sim: reorder_unsynced can drop an earlier write while keeping a later one (a hole)" {
    // Find a seed whose keep/drop choice keeps the LAST of three un-synced
    // writes but drops an earlier one — the defining non-contiguous case.
    var seed: u64 = 0;
    const hole_seed: u64 = while (seed < 64) : (seed += 1) {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.crash_mode = .reorder_unsynced;
        sim.reorder_seed = seed;
        const st = sim.storage();
        const h = try st.open("f", .open_or_create);
        try st.writeAll(h, "AAAA", 0); // durable base
        try st.sync(h);
        try st.syncDir();
        // Three un-synced writes, no sync between them (a compact-like window).
        try st.writeAll(h, "1111", 4);
        try st.writeAll(h, "2222", 8);
        try st.writeAll(h, "3333", 12);
        sim.ops_until_crash = 0;
        try testing.expectError(error.Crashed, st.sync(h));
        if (sim.holes_punched == 1) break seed; // a genuine hole was punched
    } else {
        return error.NoHoleSeedFound;
    };

    // Re-run that seed and assert the exact surviving shape: the durable base
    // survives, at least one middle range is a zero hole, and the file extends
    // past the hole to a kept later range (length > 8).
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.crash_mode = .reorder_unsynced;
    sim.reorder_seed = hole_seed;
    const st = sim.storage();
    const h = try st.open("f", .open_or_create);
    try st.writeAll(h, "AAAA", 0);
    try st.sync(h);
    try st.syncDir();
    try st.writeAll(h, "1111", 4);
    try st.writeAll(h, "2222", 8);
    try st.writeAll(h, "3333", 12);
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.sync(h));
    sim.reboot();

    const h2 = try st.open("f", .open_or_create);
    const size = try st.size(h2);
    try testing.expect(size > 8); // extends past a dropped middle → a hole
    var buf: [16]u8 = undefined;
    _ = try st.pread(h2, buf[0..@intCast(size)], 0);
    try testing.expectEqualStrings("AAAA", buf[0..4]); // durable prefix intact
    // At least one 4-byte window in [4, size) is all-zero (the hole).
    var found_hole = false;
    var off: usize = 4;
    while (off + 4 <= size) : (off += 4) {
        if (std.mem.allEqual(u8, buf[off .. off + 4], 0)) found_hole = true;
    }
    try testing.expect(found_hole);
}

test "sim: reorder_unsynced is deterministic for a fixed seed" {
    var sizes: [2]u64 = undefined;
    for (&sizes) |*sz| {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.crash_mode = .reorder_unsynced;
        sim.reorder_seed = 0xabcd_1234;
        const st = sim.storage();
        const h = try st.open("f", .open_or_create);
        try st.writeAll(h, "base", 0);
        try st.sync(h);
        try st.writeAll(h, "aaaa", 4);
        try st.writeAll(h, "bbbb", 8);
        try st.writeAll(h, "cccc", 12);
        sim.ops_until_crash = 0;
        try testing.expectError(error.Crashed, st.sync(h));
        sim.reboot();
        const h2 = try st.open("f", .open_or_create);
        sz.* = try st.size(h2);
    }
    try testing.expectEqual(sizes[0], sizes[1]);
}

test "sim: rename + delete are volatile until syncDir" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const st = sim.storage();

    try sim.installFile("a", "A");
    try sim.installFile("b", "B");
    try st.rename("a", "c");
    try st.delete("b");
    // Crash before syncDir → both namespace changes roll back.
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.syncDir());
    sim.reboot();
    try testing.expect(sim.fileContent("a") != null);
    try testing.expect(sim.fileContent("b") != null);
    try testing.expect(sim.fileContent("c") == null);

    // Now do it again with the syncDir completing → changes stick.
    try st.rename("a", "c");
    try st.delete("b");
    try st.syncDir();
    const hc = try st.open("c", .open_or_create);
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.sync(hc));
    sim.reboot();
    try testing.expect(sim.fileContent("a") == null);
    try testing.expect(sim.fileContent("b") == null);
    try testing.expect(sim.fileContent("c") != null);
}

test "sim: created file name vanishes on crash without syncDir" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const st = sim.storage();

    const h = try st.open("new", .open_or_create);
    try st.writeAll(h, "data", 0);
    try st.sync(h); // content durable, but the NAME is not
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.sync(h));
    sim.reboot();
    try testing.expect(sim.fileContent("new") == null);
}

test "sim: read_only neither creates, empties nor writes" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const st = sim.storage();

    try testing.expectError(error.FileNotFound, st.open("missing", .read_only));
    try testing.expect(sim.fileContent("missing") == null);

    const w = try st.open("f", .create_truncate);
    try st.writeAll(w, "data", 0);
    try st.sync(w);

    const r = try st.open("f", .read_only);
    try testing.expectEqualStrings("data", sim.fileContent("f").?);
    // A refused write is not an operation: an armed crash does not fire on it.
    sim.ops_until_crash = 0;
    try testing.expectError(error.AccessDenied, st.writeAll(r, "XXXX", 0));
    try testing.expectError(error.AccessDenied, st.truncate(r, 0));
    sim.ops_until_crash = null;
    try testing.expectEqualStrings("data", sim.fileContent("f").?);

    // The slot a read-only handle leaves behind carries no read-only flag.
    st.close(r);
    const again = try st.open("g", .open_or_create);
    try testing.expectEqual(r, again);
    try st.writeAll(again, "ok", 0);
}

test "sim: the exclusive lock contends between handles and is released by close" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const st = sim.storage();

    const a = try st.open("f", .open_or_create);
    const b = try st.open("f", .open_or_create); // a second open DESCRIPTION
    try testing.expect(try st.tryLockExclusive(a));
    // The second description is refused — this is the whole point of the op.
    try testing.expect(!try st.tryLockExclusive(b));
    // Re-locking through the holder itself is a no-op success (flock does).
    try testing.expect(try st.tryLockExclusive(a));

    st.close(a); // closing releases; there is no unlock op
    try testing.expect(try st.tryLockExclusive(b));
    st.close(b);

    const c = try st.open("f", .open_or_create);
    try testing.expect(try st.tryLockExclusive(c));
    st.close(c);
}

test "sim: a crash releases OUR lock, but not a foreign holder's" {
    { // our own lock: the machine dies, the kernel drops our descriptors
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        const st = sim.storage();
        const a = try st.open("f", .open_or_create);
        try testing.expect(try st.tryLockExclusive(a));
        sim.ops_until_crash = 0;
        try testing.expectError(error.Crashed, st.sync(a));
        sim.reboot();
        // Note: `a` is deliberately NOT closed — a real crashed process does
        // not get to run its cleanup, and the lock must still be gone.
        const b = try st.open("f", .open_or_create);
        try testing.expect(try st.tryLockExclusive(b));
    }
    { // a different process's lock survives our crash
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        const st = sim.storage();
        try sim.holdForeignLock("f");
        const a = try st.open("f", .open_or_create);
        try testing.expect(!try st.tryLockExclusive(a));
        sim.ops_until_crash = 0;
        try testing.expectError(error.Crashed, st.sync(a));
        sim.reboot();
        const b = try st.open("f", .open_or_create);
        try testing.expect(!try st.tryLockExclusive(b)); // still theirs
        sim.releaseForeignLock("f");
        try testing.expect(try st.tryLockExclusive(b));
    }
}

test "sim: shared locks coexist and exclude an exclusive holder both ways" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const st = sim.storage();
    const a = try st.open("f", .open_or_create);
    const b = try st.open("f", .open_or_create);
    const c = try st.open("f", .open_or_create);
    try testing.expect(try st.tryLockShared(a));
    try testing.expect(try st.tryLockShared(b)); // readers share
    try testing.expect(try st.tryLockShared(a)); // re-lock is a no-op
    try testing.expect(!try st.tryLockExclusive(c)); // a writer is refused
    st.close(a);
    try testing.expect(!try st.tryLockExclusive(c)); // b still reads
    st.close(b);
    try testing.expect(try st.tryLockExclusive(c)); // the last reader left
    const d = try st.open("f", .open_or_create);
    try testing.expect(!try st.tryLockShared(d)); // a reader is refused too
    // The writer's own lock converts to shared (flock does), and back.
    try testing.expect(try st.tryLockShared(c));
    try testing.expect(try st.tryLockShared(d));
    try testing.expect(!try st.tryLockExclusive(c)); // d shares: no upgrade
    st.close(d);
    try testing.expect(try st.tryLockExclusive(c));
    st.close(c);
    // A foreign process's exclusive lock refuses a reader; a crash drops ours.
    try sim.holdForeignLock("g");
    const e = try st.open("g", .open_or_create);
    try testing.expect(!try st.tryLockShared(e));
    sim.releaseForeignLock("g");
    try testing.expect(try st.tryLockShared(e));
    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.sync(e));
    sim.reboot();
    const f = try st.open("g", .open_or_create);
    try testing.expect(try st.tryLockExclusive(f));
}

test "sim: a filesystem without advisory locks reports it instead of pretending" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.lock_unsupported = true;
    const st = sim.storage();
    const h = try st.open("f", .open_or_create);
    try testing.expectError(error.LockUnsupported, st.tryLockExclusive(h));
}

test "sim: a crash can land ON the lock acquisition" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const st = sim.storage();
    const h = try st.open("f", .open_or_create);
    sim.ops_until_crash = 0; // the lock op is itself an injection point
    try testing.expectError(error.Crashed, st.tryLockExclusive(h));
    sim.reboot();
    // The crashed acquisition left no holder behind.
    const h2 = try st.open("f", .open_or_create);
    try testing.expect(try st.tryLockExclusive(h2));
}

test "sim: injection counting is deterministic" {
    var counts: [2]usize = undefined;
    for (&counts) |*c| {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        const st = sim.storage();
        const h = try st.open("f", .open_or_create);
        try st.writeAll(h, "x", 0);
        try st.sync(h);
        try st.syncDir();
        c.* = sim.ops_seen;
    }
    try testing.expectEqual(counts[0], counts[1]);
}

test "sim: an un-synced in-place OVERWRITE is rolled back by a crash, not kept" {
    // The modelling gap this closes (kvtree F3, and the caveat on
    // `allow_overwrite` itself): the crash used to be implemented as "truncate
    // to the durable watermark", which reverts APPENDS and silently keeps an
    // un-synced overwrite that landed BELOW the watermark. For a page store
    // with double-buffered meta slots and reused pages — every write of which
    // is such an overwrite — that made the simulated disk more durable than a
    // real one, in the direction that hides a missing fsync.
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    const st = sim.storage();

    const h = try st.open("f", .open_or_create);
    try st.writeAll(h, "OLD-committed-bytes", 0);
    try st.sync(h);
    try st.syncDir();

    // Two un-synced overwrites of the SAME durable bytes — deliberately
    // overlapping, which the old model's "ranges never overlap" obligation
    // forbade and reverse-order undo handles.
    try st.writeAll(h, "NEW", 0);
    try st.writeAll(h, "N2", 0);
    var live: [19]u8 = undefined;
    try st.preadFull(h, &live, 0);
    try testing.expectEqualStrings("N2W-committed-bytes", &live); // in the page cache

    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.sync(h));
    sim.reboot();

    const h2 = try st.open("f", .open_or_create);
    try testing.expectEqual(@as(u64, 19), try st.size(h2));
    var after: [19]u8 = undefined;
    try st.preadFull(h2, &after, 0);
    // What was never fsynced is not on media. Under the old model this read
    // back "N2W-committed-bytes".
    try testing.expectEqualStrings("OLD-committed-bytes", &after);
}

test "sim: a truncate through an un-synced overwrite frees its undo buffer whole" {
    // `dropUnsyncedAbove` used to re-slice the straddling range's undo buffer
    // to the cut, and `clearUnsynced` then freed the shorter slice — an
    // invalid free `testing.allocator` reports (found 2026-10-11 by
    // pagecache's model test). Both the sync and the crash path free it.
    for ([_]bool{ false, true }) |crash| {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.allow_overwrite = true;
        const st = sim.storage();
        const h = try st.open("f", .open_or_create);
        try st.writeAll(h, "0123456789abcdefghij", 0);
        try st.sync(h);
        try st.syncDir();
        try st.writeAll(h, "XXXXXXXXXXXX", 4); // un-synced, 12 old bytes recorded
        try st.truncate(h, 8); // cuts that range to 4 bytes
        if (crash) {
            sim.ops_until_crash = 0;
            try testing.expectError(error.Crashed, st.sync(h));
            sim.reboot();
            const h2 = try st.open("f", .open_or_create);
            var head: [4]u8 = undefined;
            try st.preadFull(h2, &head, 0);
            try testing.expectEqualStrings("0123", &head); // the durable prefix
        } else {
            try st.sync(h);
            var all: [8]u8 = undefined;
            try st.preadFull(h, &all, 0);
            try testing.expectEqualStrings("0123XXXX", &all);
        }
    }
}

test "sim: reorder mode restores the pre-write bytes of a dropped overwrite, not zeros" {
    // A dropped un-synced OVERWRITE leaves the OLD bytes on media. Zero-filling
    // it (what the reorder collapse did for every dropped range) invents a
    // state the disk never had, and destroys a value a reader could legally
    // still find there.
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    sim.allow_overwrite = true;
    sim.crash_mode = .reorder_unsynced;
    const st = sim.storage();

    const h = try st.open("f", .open_or_create);
    try st.writeAll(h, "AAAABBBBCCCCDDDD", 0);
    try st.sync(h);
    try st.syncDir();

    // Four independent 4-byte overwrites; the seed decides which survive.
    try st.writeAll(h, "1111", 0);
    try st.writeAll(h, "2222", 4);
    try st.writeAll(h, "3333", 8);
    try st.writeAll(h, "4444", 12);

    sim.ops_until_crash = 0;
    try testing.expectError(error.Crashed, st.sync(h));
    sim.reboot();

    const h2 = try st.open("f", .open_or_create);
    var after: [16]u8 = undefined;
    try st.preadFull(h2, &after, 0);
    // Every 4-byte cell is either the new value or the ORIGINAL one — never
    // zeros, and never a mix. That is the whole claim.
    const old_cells = [_][]const u8{ "AAAA", "BBBB", "CCCC", "DDDD" };
    const new_cells = [_][]const u8{ "1111", "2222", "3333", "4444" };
    var kept: usize = 0;
    for (0..4) |i| {
        const cell = after[i * 4 ..][0..4];
        if (std.mem.eql(u8, cell, new_cells[i])) {
            kept += 1;
        } else {
            try testing.expectEqualStrings(old_cells[i], cell);
        }
    }
    // The seed must actually have dropped something, or this proves nothing.
    try testing.expect(kept < 4);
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
