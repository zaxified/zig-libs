// SPDX-License-Identifier: MIT

//! shared — the lock protocol of `Options.lock = .shared`: any number of
//! processes over one store, one write transaction at a time, readers that
//! neither wait for it nor stop it.
//!
//! Two things live in the `<path>.lock` sidecar. **One-byte locks**, far past
//! its end, owned by the open file (`kv.Storage.lockByte`): the kernel drops a
//! dead process's. And a **table in shared memory** at its start (`Table`,
//! `kv.Storage.mapShared`), so that a read costs no system call. A word of the
//! table means something only while its owner holds the lock that goes with it,
//! so a dead process leaves nothing to clean here either.
//!
//! | Byte              | Held by                                              |
//! |-------------------|------------------------------------------------------|
//! | `writer`          | a write transaction, exclusive                       |
//! | `plain_reader`    | an `.exclusive` read-only opener, shared             |
//! | `table_setup`     | an opener that sees to the table's bytes, exclusive  |
//! | `generation + g`  | every `.shared` opener, shared, while open           |
//! | `slots + i`       | the opener whose pin is `Table.slot(i)`, exclusive   |
//! | `unflushed + txn` | a commit between its meta write and fsync #2         |
//! | `pins + txn`      | shared, while a read of version `txn` is open: only  |
//! |                   | by an opener without a slot                          |
//!
//! | Word         | Says                                                      |
//! |--------------|-----------------------------------------------------------|
//! | `unflushed`  | this commit may hold `unflushed + txn`: ask the lock      |
//! | `used`       | slots from here on were never taken                       |
//! | `slot(i)`    | the oldest version its opener reads, plus one; 0: none    |
//!
//! One word per opener is enough: a commit wants to know the oldest reader, and
//! what an old pin keeps, it keeps for every later version too.
//!
//! **A read** (`pinNewest`): take the newest version `T`, pin it, look at the
//! metas and at `unflushed` again. The version to read is still T: done.
//! Otherwise let go and try with the one it is.
//!
//! A read may be parked between any two looks, over a `Storage` that suspends,
//! while other fibers read and commit on the same `Db`. So a pin still being
//! confirmed is on a list of its own (`Trying`): the word and the byte of this
//! opener stand for that list and for the versions it holds, and so does what
//! its own commit takes for the oldest reader. The calls that lock a byte
//! without waiting are taken not to suspend.
//!
//! **Why that is enough.** Commit T+1 never writes a page of version T
//! (`core.commit` parks what it frees after its last allocation), so the first
//! commit that could is T+2, and it asks for the lowest pin after T+1 was
//! published. A reader whose second look still says T held its pin before T+1
//! was published, so T+2 sees it. "Says" means both metas at one instant
//! (`metas`): read one after the other they can pair T with a T+3 whose commit
//! is under way, and T's pages went to T+2. A meta caught half-written fails
//! its CRC and counts as "the other slot", which is the version before it.
//!
//! **The order of loads and stores.** With locks the kernel gives it. With the
//! table it takes a full fence on both sides: the reader stores its pin, fences,
//! loads the metas; the writer has stored T+1's meta or loaded it from the
//! file, fences, loads the pins. Of two such pairs at least one sees the other's
//! store: the reader sees T+1 and tries again, or T+2 sees the pin. The writer
//! also stores `unflushed` before the meta, with a fence between, and the reader
//! loads them in the opposite order: whoever sees the meta sees the mark.

const std = @import("std");
const builtin = @import("builtin");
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
/// With the table, and without: a backend or CPU that has none. The two do not
/// see each other's readers, so they do not share a store.
const with_table = 0;
const without_table = 1;

pub const writer: u64 = base;
pub const plain_reader: u64 = base + 1;
const table_setup: u64 = base + 2;
pub const generation: u64 = base + 64;
pub const slots: u64 = base + 4096;
pub const unflushed: u64 = base + (1 << 60);
pub const pins: u64 = 1 << 62;
/// Versions past this have no byte. Only a forged meta gets there.
pub const max_txn: u64 = (1 << 60) - 1;

pub const Error = Storage.Error || error{Corrupt};

/// The start of the sidecar, mapped. Each word is on a cache line of its own:
/// readers write theirs for every read.
pub const Table = struct {
    mem: Storage.SharedMemory,

    const line = 64;
    /// Openers past these pin with byte locks instead.
    pub const n_slots = 255;
    pub const len = line * (1 + n_slots);

    /// A CPU without 64-bit atomics cannot use it, and one whose full fence is
    /// not written down in `fence` does not.
    pub const supported = @sizeOf(usize) == 8 and switch (builtin.cpu.arch) {
        .x86_64, .aarch64, .riscv64, .powerpc64le, .loongarch64 => true,
        else => false,
    };

    fn word(t: Table, at: usize) *u64 {
        return @ptrCast(@alignCast(t.mem[at..][0..8]));
    }
    fn unflushedWord(t: Table) *u64 {
        return t.word(0);
    }
    fn used(t: Table) *u64 {
        return t.word(8);
    }
    pub fn slot(t: Table, i: usize) *u64 {
        return t.word(line * (1 + i));
    }

    // Behind `supported`: without 64-bit atomics these do not compile, and no
    // `Shared` has a table.
    inline fn load(w: *const u64) u64 {
        return if (comptime supported) @atomicLoad(u64, w, .acquire) else unreachable;
    }
    inline fn store(w: *u64, v: u64) void {
        if (comptime supported) @atomicStore(u64, w, v, .release) else unreachable;
    }
    inline fn raise(w: *u64, v: u64) void {
        if (comptime supported) _ = @atomicRmw(u64, w, .Max, v, .acq_rel) else unreachable;
    }

    /// No load after it is done before a store above it, on any CPU.
    inline fn fence() void {
        if (comptime !supported) unreachable;
        switch (builtin.cpu.arch) {
            // What an `mfence` promises for ordinary memory, at half the cost.
            .x86_64 => asm volatile ("lock orl $0, -4(%%rsp)" ::: .{ .memory = true, .cc = true }),
            .aarch64 => asm volatile ("dmb ish" ::: .{ .memory = true }),
            .riscv64 => asm volatile ("fence rw, rw" ::: .{ .memory = true }),
            .powerpc64le => asm volatile ("sync" ::: .{ .memory = true }),
            .loongarch64 => asm volatile ("dbar 0" ::: .{ .memory = true }),
            else => unreachable,
        }
    }
};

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

    /// The meta slots as last read and what they decode to, newest first:
    /// between two commits a read finds the same bytes again.
    seen: Slots = .{ .a = @splat(0), .b = @splat(0) },
    seen_metas: [2]?Meta = .{ null, null },
    table: ?Table = null,
    /// This opener's slot. Null: it pins with byte locks.
    slot: ?usize = null,
    /// What the slot says (`Table`).
    slot_word: u64 = 0,
    /// The pins of reads that have not had their second look yet.
    trying: ?*Trying = null,

    /// Lives in the frame of the read. Not in `held`: a version there was seen
    /// durable, this one maybe not.
    const Trying = struct { txn: u64, next: ?*Trying };
    /// The versions an opener reads, each as often as it is read.
    pub const Held = std.ArrayList(u64);

    /// Announce this opener. False: someone holds the store in a mode, or by a
    /// protocol, that cannot share it. End with `leave`, after a failure too.
    /// `can_write`: the sidecar is open for writing. A `reader` does without
    /// the table where it has to (that, or a full disk); a writer cannot, as
    /// the pins of the others are in it.
    pub fn join(self: *Shared, can_write: bool, reader: bool) Storage.Error!bool {
        const has_table = Table.supported and self.store.vtable.mapShared != null;
        const mine: u64 = if (has_table) with_table else without_table;
        // Lock first, look second, on both sides: of two openers that
        // exclude each other at least one sees the other.
        if (!try self.store.lockByte(self.lock, generation + mine, .shared, .no_wait)) return false;
        if (try self.store.firstLockedByte(self.lock, plain_reader, 1) != null) return false;
        if (try self.store.firstLockedByte(self.lock, generation, mine) != null) return false;
        if (try self.store.firstLockedByte(self.lock, generation + mine + 1, generations - mine - 1) != null) return false;
        if (!has_table or !can_write) return true;
        return self.openTable() catch |e| if (reader) true else e;
    }

    fn openTable(self: *Shared) Storage.Error!bool {
        {
            // Every byte is written, not only the length set: a store into a
            // hole of a mapped file is a SIGBUS once the disk is full.
            // Waits for another opener that is here now, blocking the thread:
            // see `LockPolicy.shared` on two fibers.
            if (!try self.store.lockByte(self.lock, table_setup, .exclusive, .wait)) return false;
            defer self.store.unlockByte(self.lock, table_setup) catch {};
            if (try self.store.size(self.lock) < Table.len)
                try self.store.writeAll(self.lock, &@as([Table.len]u8, @splat(0)), 0);
        }
        const t: Table = .{ .mem = (try self.store.mapShared(self.lock, Table.len)).? };
        self.table = t;
        for (0..Table.n_slots) |i| {
            if (!try self.store.lockByte(self.lock, slots + i, .exclusive, .no_wait)) continue;
            // What its last owner died with counted as a pin until here.
            Table.store(t.slot(i), 0);
            Table.raise(t.used(), i + 1);
            self.slot = i;
            break;
        }
        return true;
    }

    /// Before the sidecar is closed, which gives the locks back.
    pub fn leave(self: *Shared) void {
        const t = self.table orelse return;
        self.setSlot(0);
        self.store.unmapShared(t.mem);
        self.table = null;
        self.slot = null;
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

    const Slots = struct {
        a: Record,
        b: Record,

        fn read(s: *Slots, pager: *Pager) Error!void {
            try readSlot(pager, format.meta_page_a, &s.a);
            try readSlot(pager, format.meta_page_b, &s.b);
        }
        fn eql(s: *const Slots, o: *const Slots) bool {
            return std.mem.eql(u8, &s.a, &o.a) and std.mem.eql(u8, &s.b, &o.b);
        }
    };

    /// Copy meta slot `id` out of the file; all zeroes, which no meta is, when
    /// the file ends before it. A later call reads later, on every CPU.
    fn readSlot(pager: *Pager, id: format.PageId, out: *Record) Error!void {
        // Out of a mapping where there is one, no system call. Copied before
        // it is looked at: another process may be writing it. Acquire loads,
        // so that no load of the next slot is done ahead of these.
        if (try pager.readPageRef(id)) |ref| {
            defer pager.releasePageRef(ref);
            const from = ref.bytes[0..Meta.record_len];
            var at: usize = 0;
            if (std.mem.isAligned(@intFromPtr(from), @alignOf(usize))) while (at + @sizeOf(usize) <= from.len) : (at += @sizeOf(usize)) {
                const w: *const usize = @ptrCast(@alignCast(from[at..]));
                out[at..][0..@sizeOf(usize)].* = @bitCast(@atomicLoad(usize, w, .acquire));
            };
            for (out[at..], from[at..]) |*o, *b| o.* = @atomicLoad(u8, b, .acquire);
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
        return ordered(&a, &b);
    }

    fn ordered(a: *const Record, b: *const Record) error{Corrupt}![2]?Meta {
        var m: [2]?Meta = .{ Meta.decodeRecord(a), Meta.decodeRecord(b) };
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
        const pending = self.publishing == newest.txn_id or try self.unflushedElsewhere(newest.txn_id);
        return if (pending) m[1] orelse error.Corrupt else newest;
    }

    fn unflushedElsewhere(self: *Shared, txn: u64) Storage.Error!bool {
        if (self.table) |t| {
            // The metas may have come by `pread`, whose loads order nothing.
            if (comptime Table.supported and builtin.cpu.arch != .x86_64) Table.fence();
            if (Table.load(t.unflushedWord()) != txn) return false;
            // Under way, or its writer died there: only the lock knows.
        }
        return try self.store.firstLockedByte(self.lock, unflushed + txn, 1) != null;
    }

    /// Pin the version a read sees, add it to `held` and return it; `unpin`
    /// ends that. `held` are all the versions this opener has pinned.
    pub fn pinNewest(self: *Shared, gpa: std.mem.Allocator, pager: *Pager, held: *Held) (Error || error{OutOfMemory})!?Meta {
        if (try self.pinQuick(gpa, pager, held)) |m| return m;
        // The first guess is the newest meta, durable or not: the look after
        // the pin decides, and nearly always confirms it.
        var guess = (try metas(pager))[0] orelse return null;
        while (true) {
            if (contains(held, guess.txn_id)) {
                // Pinned here before means seen durable before.
                try held.append(gpa, guess.txn_id);
                return guess;
            }
            var t: Trying = undefined;
            try self.take(&t, guess.txn_id);
            errdefer self.drop(&t, held);
            const m = try self.visible(pager) orelse return error.Corrupt;
            if (m.txn_id == guess.txn_id) {
                try self.keep(&t, gpa, held);
                return m;
            }
            self.drop(&t, held);
            guess = m;
        }
    }

    /// `pinNewest` when nothing is committed meanwhile, as nearly always. Null:
    /// something was, or is unclear, and nothing is pinned.
    ///
    /// Two looks of two slots each do here for the two of `metas`. A slot never
    /// holds the same bytes again once it was written over (a version's number
    /// is in them), so slots equal in both looks did not change in between, and
    /// the start of the second look is the one instant, after the pin.
    fn pinQuick(self: *Shared, gpa: std.mem.Allocator, pager: *Pager, held: *Held) (Error || error{OutOfMemory})!?Meta {
        var first: Slots = undefined;
        try first.read(pager);
        if (!first.eql(&self.seen)) {
            self.seen_metas = ordered(&first.a, &first.b) catch return null;
            self.seen = first;
        }
        const guess = self.seen_metas[0] orelse return null;
        if (contains(held, guess.txn_id)) {
            // Pinned here before means seen durable before.
            try held.append(gpa, guess.txn_id);
            return guess;
        }
        var t: Trying = undefined;
        try self.take(&t, guess.txn_id);
        errdefer self.drop(&t, held);
        var second: Slots = undefined;
        try second.read(pager);
        if (second.eql(&first) and (guess.txn_id == 0 or
            (self.publishing != guess.txn_id and !try self.unflushedElsewhere(guess.txn_id))))
        {
            try self.keep(&t, gpa, held);
            return guess;
        }
        self.drop(&t, held);
        return null;
    }

    /// Pin `txn` and add it to `held` without a second look: for a version
    /// that cannot go, because the caller holds the writer lock on it.
    pub fn pin(self: *Shared, gpa: std.mem.Allocator, txn: u64, held: *Held) (Storage.Error || error{OutOfMemory})!void {
        var t: Trying = undefined;
        try self.take(&t, txn);
        errdefer self.drop(&t, held);
        try self.keep(&t, gpa, held);
    }

    /// One read of `txn`, which is in `held`, is over.
    pub fn unpin(self: *Shared, txn: u64, held: *Held) void {
        _ = held.swapRemove(std.mem.indexOfScalar(u64, held.items, txn) orelse return);
        self.letGo(txn, held);
    }

    /// The oldest version of a read still at its second look: a commit of this
    /// opener has to keep it as it keeps those in `held`.
    pub fn oldestTrying(self: *const Shared) ?u64 {
        var low: ?u64 = null;
        var next = self.trying;
        while (next) |t| : (next = t.next) low = @min(low orelse t.txn, t.txn);
        return low;
    }

    fn contains(held: *const Held, txn: u64) bool {
        return std.mem.indexOfScalar(u64, held.items, txn) != null;
    }

    fn take(self: *Shared, t: *Trying, txn: u64) Storage.Error!void {
        if (self.slot != null) {
            // Older ones only stay in place: `slot_word` is the oldest, plus one.
            if (self.slot_word == 0 or txn + 1 < self.slot_word) self.setSlot(txn + 1);
        } else {
            // Nobody takes a pin exclusively, so it is never refused; and one
            // this file has already, it just has.
            if (!try self.store.lockByte(self.lock, pins + txn, .shared, .no_wait)) return error.Unexpected;
        }
        t.* = .{ .txn = txn, .next = self.trying };
        self.trying = t;
    }

    fn unlink(self: *Shared, t: *Trying) void {
        var at = &self.trying;
        while (at.*.? != t) at = &at.*.?.next;
        at.* = t.next;
    }

    /// The read has its version: from `trying` to `held`, pinned throughout.
    fn keep(self: *Shared, t: *Trying, gpa: std.mem.Allocator, held: *Held) error{OutOfMemory}!void {
        try held.append(gpa, t.txn);
        self.unlink(t);
    }

    fn drop(self: *Shared, t: *Trying, held: *const Held) void {
        self.unlink(t);
        self.letGo(t.txn, held);
    }

    /// `txn` went from one of the lists: the word, or the byte, follows.
    fn letGo(self: *Shared, txn: u64, held: *const Held) void {
        var low = self.oldestTrying();
        if (self.slot != null) {
            for (held.items) |h| low = @min(low orelse h, h);
            return self.setSlot(if (low) |x| x + 1 else 0);
        }
        var next = self.trying;
        while (next) |t| : (next = t.next) if (t.txn == txn) return;
        if (contains(held, txn)) return;
        self.store.unlockByte(self.lock, pins + txn) catch {};
    }

    fn setSlot(self: *Shared, w: u64) void {
        const i = self.slot orelse return;
        // Unchanged: an older pin is in place, and covers the new one.
        if (w == self.slot_word) return;
        self.slot_word = w;
        // Release: the reads done under the old pin come before it.
        Table.store(self.table.?.slot(i), w);
        // The second look comes after it. Letting go needs no such order.
        if (comptime Table.supported) if (w != 0) Table.fence();
    }

    /// The oldest version another opener reads, among `0..=newest`. Call it
    /// with the writer lock held and `newest` read from the file or written.
    pub fn oldestPin(self: *Shared, newest: u64) Storage.Error!?u64 {
        var low: ?u64 = if (try self.store.firstLockedByte(self.lock, pins, newest + 1)) |at| at - pins else null;
        const t = self.table orelse return low;
        Table.fence();
        const n = @min(Table.load(t.used()), Table.n_slots);
        for (0..@intCast(n)) |i| {
            if (i == self.slot) continue;
            const w = Table.load(t.slot(i));
            if (w == 0 or w - 1 > newest) continue;
            if (low) |x| if (w - 1 >= x) continue;
            // Left by a process that died: nobody holds the slot.
            if (try self.store.firstLockedByte(self.lock, slots + i, 1) == null) continue;
            low = w - 1;
        }
        return low;
    }

    /// Commit `txn`'s meta is about to be written: readers keep to the version
    /// before it until `published`.
    pub fn publish(self: *Shared, txn: u64) Error!void {
        if (txn > max_txn) return error.Corrupt;
        if (!try self.store.lockByte(self.lock, unflushed + txn, .exclusive, .no_wait)) return error.Unexpected;
        self.publishing = txn;
        if (self.table) |t| {
            Table.store(t.unflushedWord(), txn);
            Table.fence();
        }
    }

    /// Fsync #2 returned, or the commit failed: what the file says counts.
    pub fn published(self: *Shared) void {
        const txn = self.publishing orelse return;
        self.publishing = null;
        if (self.table) |t| Table.store(t.unflushedWord(), 0);
        self.store.unlockByte(self.lock, unflushed + txn) catch {};
    }
};

test "pins of many reads, taken, kept, dropped and ended in any order: others see the oldest" {
    const testing = std.testing;
    for ([_]bool{ false, true }) |bytes_only| {
        var sim = kv.SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.allow_overwrite = true;
        sim.no_shared_memory = bytes_only;
        var s: [2]Shared = undefined;
        for (&s) |*x| {
            x.* = .{ .store = sim.storage(), .lock = try sim.storage().open("l", .open_or_create) };
            try testing.expect(try x.join(true, false));
        }
        defer for (&s) |*x| {
            x.leave();
            x.store.close(x.lock);
        };
        try testing.expectEqual(bytes_only or !Table.supported, s[0].slot == null);

        var held: Shared.Held = .empty;
        defer held.deinit(testing.allocator);
        // Every read under way: its node, while it has one.
        var trying: [6]?Shared.Trying = @splat(null);
        var model: std.ArrayList(u64) = .empty; // what is kept
        defer model.deinit(testing.allocator);
        var prng: std.Random.DefaultPrng = .init(0x70696e73);
        const r = prng.random();
        for (0..20_000) |_| {
            const i = r.uintLessThan(usize, trying.len);
            if (trying[i]) |*t| {
                if (r.boolean()) {
                    try model.append(testing.allocator, t.txn);
                    try s[0].keep(t, testing.allocator, &held);
                } else s[0].drop(t, &held);
                trying[i] = null;
            } else if (model.items.len != 0 and r.uintLessThan(u8, 3) != 0) {
                s[0].unpin(model.swapRemove(r.uintLessThan(usize, model.items.len)), &held);
            } else {
                trying[i] = @as(Shared.Trying, undefined);
                try s[0].take(&trying[i].?, r.uintLessThan(u64, 8));
            }
            var oldest: ?u64 = null;
            for (model.items) |x| oldest = @min(oldest orelse x, x);
            for (trying) |t| if (t) |x| {
                oldest = @min(oldest orelse x.txn, x.txn);
            };
            try testing.expectEqual(oldest, try s[1].oldestPin(100));
        }
    }
}
