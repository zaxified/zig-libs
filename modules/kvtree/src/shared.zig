// SPDX-License-Identifier: MIT

//! shared — the lock protocol of `Options.lock = .shared`: any number of
//! processes over one store, one write transaction at a time, readers that
//! neither wait for it nor stop it.
//!
//! Everything lives in one-byte locks on the `<path>.lock` sidecar, far past
//! its end, owned by the open file (`kv.Storage.lockByte`). Nothing is stored:
//! the kernel drops a dead process's locks, so no reader entry can go stale.
//!
//! | Byte              | Held by                                              |
//! |-------------------|------------------------------------------------------|
//! | `writer`          | a write transaction, exclusive                       |
//! | `plain_reader`    | an `.exclusive` read-only opener, shared             |
//! | `generation`      | every `.shared` opener, shared, while open           |
//! | `unflushed + txn` | a commit between its meta write and fsync #2         |
//! | `pins + txn`      | shared, while a read of version `txn` is open        |
//!
//! **A read** (`pinNewest`): take the newest version `T`, lock `pins + T`, look
//! at the metas and the `unflushed` byte. The version to read is still T: done.
//! Otherwise let go and try with the one it is.
//!
//! **Why that is enough.** Commit T+1 never writes a page of version T
//! (`core.commit` parks what it frees after its last allocation), so the first
//! commit that could is T+2, and it asks for the lowest pin after T+1 was
//! published. A reader whose second look still says T held its pin before T+1
//! was published, so T+2 sees it. "Says" means both metas at one instant
//! (`metas`): read one after the other they can pair T with a T+3 whose commit
//! is under way, and T's pages went to T+2. A meta caught half-written fails
//! its CRC and counts as "the other slot", which is the version before it.

const std = @import("std");
const kv = @import("kv");
const format = @import("format.zig");
const pager_mod = @import("pager.zig");

const Meta = format.Meta;
const Pager = pager_mod.Pager;
const Storage = kv.Storage;

const base: u64 = 1 << 61;
/// The lock table's own layout version is a byte's position: a later protocol
/// takes the next byte and refuses to share a store with this one.
const generations = 64;
const this_generation = 0;

pub const writer: u64 = base;
pub const plain_reader: u64 = base + 1;
pub const generation: u64 = base + 64;
pub const unflushed: u64 = base + (1 << 60);
pub const pins: u64 = 1 << 62;
/// Versions past this have no byte. Only a forged meta gets there.
pub const max_txn: u64 = (1 << 60) - 1;

pub const Error = Storage.Error || error{Corrupt};

/// Announce an `.exclusive` read-only opener, whose whole-file lock is of the
/// kind `.shared` openers hold too. False: one of them has the store.
pub fn joinPlainReader(store: Storage, lock: Storage.Handle) Storage.Error!bool {
    const ok = store.lockByte(lock, plain_reader, .shared, .no_wait) catch |e| switch (e) {
        // Then no `.shared` opener can be here either.
        error.LockUnsupported => return true,
        else => return e,
    };
    return ok and try store.firstLockedByte(lock, generation, generations) == null;
}

pub const Shared = struct {
    store: Storage,
    /// The open `<path>.lock`, which owns every lock below.
    lock: Storage.Handle,
    /// This process's own commit between its meta write and fsync #2: a file
    /// never sees its own locks, so its own readers have to be told.
    publishing: ?u64 = null,

    /// Announce this opener. False: someone holds the store in a mode, or by a
    /// protocol, that cannot share it.
    pub fn join(self: *Shared) Storage.Error!bool {
        // Lock first, look second, on both sides: of two openers that
        // exclude each other at least one sees the other.
        if (!try self.store.lockByte(self.lock, generation + this_generation, .shared, .no_wait)) return false;
        if (try self.store.firstLockedByte(self.lock, plain_reader, 1) != null) return false;
        const after = this_generation + 1;
        if (try self.store.firstLockedByte(self.lock, generation + after, generations - after) != null) return false;
        if (this_generation != 0 and
            try self.store.firstLockedByte(self.lock, generation, this_generation) != null) return false;
        return true;
    }

    /// Lock out every other write transaction. False when one is open and
    /// `wait` is `.no_wait` (or the backend cannot wait).
    pub fn lockWriter(self: *Shared, wait: Storage.LockWait) Storage.Error!bool {
        return self.store.lockByte(self.lock, writer, .exclusive, wait);
    }

    /// Wait until no write transaction is open, without the right to write
    /// (a read-only file cannot take the exclusive lock).
    pub fn awaitWriter(self: *Shared) Storage.Error!bool {
        return self.store.lockByte(self.lock, writer, .shared, .wait);
    }

    pub fn unlockWriter(self: *Shared) void {
        self.store.unlockByte(self.lock, writer) catch {};
    }

    const Record = [Meta.record_len]u8;

    /// Copy meta slot `id` out of the file; all zeroes, which no meta is, when
    /// the file ends before it. A later call reads later, on every CPU.
    fn readSlot(pager: *Pager, id: format.PageId, out: *Record) Error!void {
        // Out of a mapping where there is one, no system call. Copied before
        // it is looked at: another process may be writing it. Acquire loads,
        // so that no load of the next slot is done ahead of these.
        if (try pager.readPageRef(id)) |ref| {
            defer pager.releasePageRef(ref);
            for (out, ref.bytes[0..Meta.record_len]) |*o, *b| o.* = @atomicLoad(u8, b, .acquire);
            return;
        }
        var buf: [format.page_size]u8 = undefined;
        pager.readPage(id, &buf) catch |e| switch (e) {
            error.Corrupt => {
                out.* = @splat(0);
                return;
            },
            else => |x| return x,
        };
        out.* = buf[0..Meta.record_len].*;
    }

    /// The two metas as they were at one instant, newest first; null for a
    /// slot that does not decode.
    ///
    /// One instant, or `pinNewest` is wrong: commits between the two reads
    /// would leave a version in the first slot's copy that is long gone. So
    /// the first slot is read again, and only a commit starts this over.
    pub fn metas(pager: *Pager) Error![2]?Meta {
        var a: Record = undefined;
        var b: Record = undefined;
        try readSlot(pager, format.meta_page_a, &a);
        while (true) {
            try readSlot(pager, format.meta_page_b, &b);
            var again: Record = undefined;
            try readSlot(pager, format.meta_page_a, &again);
            if (std.mem.eql(u8, &a, &again)) break;
            a = again;
        }
        var m: [2]?Meta = .{ Meta.decodeRecord(&a), Meta.decodeRecord(&b) };
        if (m[0] == null or (m[1] != null and m[1].?.txn_id > m[0].?.txn_id))
            std.mem.swap(?Meta, &m[0], &m[1]);
        if (m[0]) |x| if (x.txn_id > max_txn) return error.Corrupt;
        return m;
    }

    /// The version a read that starts now sees: the newest one, unless its
    /// commit has not returned from fsync #2 -- then the one before it.
    /// Null when no meta decodes.
    fn visible(self: *Shared, pager: *Pager) Error!?Meta {
        const m = try metas(pager);
        const newest = m[0] orelse return null;
        // The two metas of a new store are both version 0.
        if (newest.txn_id == 0) return newest;
        const pending = self.publishing == newest.txn_id or
            try self.store.firstLockedByte(self.lock, unflushed + newest.txn_id, 1) != null;
        return if (pending) m[1] orelse error.Corrupt else newest;
    }

    /// Pin the version a read sees and return it. `held` are the versions this
    /// opener pins already: their bytes are locked, and only once.
    pub fn pinNewest(self: *Shared, pager: *Pager, held: []const u64) Error!?Meta {
        // The first guess is the newest meta, durable or not: the look after
        // the pin decides, and nearly always confirms it.
        var guess = (try metas(pager))[0] orelse return null;
        while (true) {
            // Pinned here before means seen durable before.
            if (std.mem.indexOfScalar(u64, held, guess.txn_id) != null) return guess;
            try self.pin(guess.txn_id);
            errdefer self.unpin(guess.txn_id);
            const m = try self.visible(pager) orelse return error.Corrupt;
            if (m.txn_id == guess.txn_id) return m;
            self.unpin(guess.txn_id);
            guess = m;
        }
    }

    /// Lock `txn`'s pin without a second look: for a version that cannot go,
    /// because the caller holds the writer lock on it.
    pub fn pin(self: *Shared, txn: u64) Storage.Error!void {
        // Nobody takes a pin exclusively, so it is never refused.
        if (!try self.store.lockByte(self.lock, pins + txn, .shared, .no_wait)) return error.Unexpected;
    }

    pub fn unpin(self: *Shared, txn: u64) void {
        self.store.unlockByte(self.lock, pins + txn) catch {};
    }

    /// The oldest version another opener reads, among `0..=newest`.
    pub fn oldestPin(self: *Shared, newest: u64) Storage.Error!?u64 {
        const at = try self.store.firstLockedByte(self.lock, pins, newest + 1) orelse return null;
        return at - pins;
    }

    /// Commit `txn`'s meta is about to be written: readers keep to the version
    /// before it until `published`.
    pub fn publish(self: *Shared, txn: u64) Error!void {
        if (txn > max_txn) return error.Corrupt;
        if (!try self.store.lockByte(self.lock, unflushed + txn, .exclusive, .no_wait)) return error.Unexpected;
        self.publishing = txn;
    }

    /// Fsync #2 returned, or the commit failed: what the file says counts.
    pub fn published(self: *Shared) void {
        const txn = self.publishing orelse return;
        self.publishing = null;
        self.store.unlockByte(self.lock, unflushed + txn) catch {};
    }
};
