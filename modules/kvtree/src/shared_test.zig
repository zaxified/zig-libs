// SPDX-License-Identifier: MIT

//! `Options.lock = .shared`: several openers over one store. Two `Db`s over
//! one `SimStorage` are two processes to the lock model (locks belong to the
//! handle), so every interleaving below is a deterministic one. The last test
//! runs real processes against the kernel's locks.

const std = @import("std");
const builtin = @import("builtin");
const kv = @import("kv");
const root = @import("root.zig");
const shared = @import("shared.zig");
const format = @import("format.zig");

const Db = root.Db;
const Storage = kv.Storage;
const testing = std.testing;
const linux = std.os.linux;

/// Every commit rewrites all of these with its own stamp, so a read that mixes
/// two versions, or follows a page another version took, cannot go unnoticed.
const n_keys: usize = 40;
/// Long enough for several leaves.
const val_len = 240;

fn keyOf(buf: *[8]u8, i: usize) []const u8 {
    return std.mem.print(buf, "k{d:0>4}", .{i}) catch unreachable;
}

fn stampTxn(txn: *root.Txn, stamp: u64) !void {
    var kb: [8]u8 = undefined;
    var vb: [val_len]u8 = @splat('v');
    std.mem.writeInt(u64, vb[0..8], stamp, .little);
    std.mem.writeInt(u64, vb[val_len - 8 ..], stamp, .little);
    for (0..n_keys) |i| try txn.put(keyOf(&kb, i), &vb);
    // The tree breathes, so pages at the end come and go (truncation too).
    for (n_keys..n_keys + 30) |i| {
        if ((stamp / 3) % 2 == 0) try txn.put(keyOf(&kb, i), &vb) else try txn.del(keyOf(&kb, i));
    }
}

fn commitStamp(db: *Db, stamp: u64) !void {
    var txn = try db.tryBegin();
    stampTxn(&txn, stamp) catch |e| {
        txn.rollback();
        return e;
    };
    try txn.commit();
}

fn stampOf(val: []const u8) !u64 {
    if (val.len != val_len) return error.TornRead;
    const s = std.mem.readInt(u64, val[0..8], .little);
    if (std.mem.readInt(u64, val[val_len - 8 ..][0..8], .little) != s) return error.TornRead;
    return s;
}

/// The one stamp a whole version carries.
fn scanStamp(cur_in: root.Cursor) !u64 {
    var cur = cur_in;
    defer cur.deinit();
    try cur.first();
    var stamp: ?u64 = null;
    var n: usize = 0;
    while (try cur.next()) |e| : (n += 1) {
        const s = try stampOf(e.val);
        if (stamp) |x| if (x != s) return error.TornRead;
        stamp = s;
    }
    const s = stamp orelse return error.TornRead;
    if (n != if ((s / 3) % 2 == 0) n_keys + 30 else n_keys) return error.TornRead;
    return s;
}

/// Forwards everything, and runs `hook` before each operation: what other
/// processes did just then.
const Hooked = struct {
    inner: Storage,
    hook: ?*const fn (ctx: *anyopaque) anyerror!void = null,
    ctx: *anyopaque = undefined,
    inside: bool = false,
    ops: usize = 0,
    failed: ?anyerror = null,
    syncs: usize = 0,
    /// Those that went through.
    synced: usize = 0,
    /// This `syncData`/`sync` call (from 1) fails and never reaches the file:
    /// with a `close` after it, the process was killed there.
    lose_sync: ?usize = null,
    /// A meta reaches the file in two steps, with an operation's gap between.
    split_meta: bool = false,
    lock_calls: usize = 0,
    /// The hook runs before a call that locks, too.
    locks_park: bool = true,
    /// The hook runs after a `pread`, not before: the bytes are there, and the
    /// fiber that asked for them has not been resumed yet.
    after_pread: bool = false,
    /// The user may read the sidecar and not write it.
    sidecar_read_only: bool = false,
    /// Every write fails for want of space.
    no_space: bool = false,
    /// Every `size` fails with this.
    fail_size: ?Storage.Error = null,

    fn before(self: *Hooked) void {
        self.ops += 1;
        if (self.inside) return;
        const f = self.hook orelse return;
        self.inside = true;
        defer self.inside = false;
        f(self.ctx) catch |e| {
            if (self.failed == null) self.failed = e;
        };
    }
    fn of(ctx: *anyopaque) *Hooked {
        const self: *Hooked = @ptrCast(@alignCast(ctx));
        self.before();
        return self;
    }
    fn ofLock(ctx: *anyopaque) *Hooked {
        const self: *Hooked = @ptrCast(@alignCast(ctx));
        return if (self.locks_park) of(ctx) else self;
    }
    fn vOpen(c: *anyopaque, p: []const u8, mode: Storage.OpenMode) Storage.Error!Storage.Handle {
        const self = of(c);
        if (self.sidecar_read_only and mode != .read_only and std.mem.endsWith(u8, p, ".lock")) return error.AccessDenied;
        return self.inner.open(p, mode);
    }
    fn vSize(c: *anyopaque, h: Storage.Handle) Storage.Error!u64 {
        const self = of(c);
        if (self.fail_size) |e| return e;
        return self.inner.size(h);
    }
    fn vPread(c: *anyopaque, h: Storage.Handle, buf: []u8, off: u64) Storage.Error!usize {
        const self: *Hooked = @ptrCast(@alignCast(c));
        if (!self.after_pread) self.before();
        const n = try self.inner.pread(h, buf, off);
        if (self.after_pread) self.before();
        return n;
    }
    fn vWriteAll(c: *anyopaque, h: Storage.Handle, bytes: []const u8, off: u64) Storage.Error!void {
        const self = of(c);
        if (self.no_space) return error.NoSpaceLeft;
        if (!self.split_meta or off >= 2 * root.page_size) return self.inner.writeAll(h, bytes, off);
        const half = 40; // inside the record
        try self.inner.writeAll(h, bytes[0..half], off);
        self.before();
        try self.inner.writeAll(h, bytes[half..], off + half);
    }
    fn vSync(c: *anyopaque, h: Storage.Handle) Storage.Error!void {
        const self = of(c);
        self.syncs += 1;
        if (self.lose_sync == self.syncs) return error.InputOutput;
        try self.inner.sync(h);
        self.synced += 1;
    }
    fn vTruncate(c: *anyopaque, h: Storage.Handle, len: u64) Storage.Error!void {
        return of(c).inner.truncate(h, len);
    }
    fn vClose(c: *anyopaque, h: Storage.Handle) void {
        of(c).inner.close(h);
    }
    fn vRename(c: *anyopaque, a: []const u8, b: []const u8) Storage.Error!void {
        return of(c).inner.rename(a, b);
    }
    fn vDelete(c: *anyopaque, p: []const u8) Storage.Error!void {
        return of(c).inner.delete(p);
    }
    fn vSyncDir(c: *anyopaque) Storage.Error!void {
        return of(c).inner.syncDir();
    }
    fn vLockEx(c: *anyopaque, h: Storage.Handle) Storage.Error!bool {
        return of(c).inner.tryLockExclusive(h);
    }
    fn vLockSh(c: *anyopaque, h: Storage.Handle) Storage.Error!bool {
        return of(c).inner.tryLockShared(h);
    }
    fn vLockByte(c: *anyopaque, h: Storage.Handle, at: u64, kind: Storage.LockKind, wait: Storage.LockWait) Storage.Error!bool {
        const self = ofLock(c);
        self.lock_calls += 1;
        return self.inner.lockByte(h, at, kind, wait);
    }
    fn vUnlockByte(c: *anyopaque, h: Storage.Handle, at: u64) Storage.Error!void {
        const self = ofLock(c);
        self.lock_calls += 1;
        return self.inner.unlockByte(h, at);
    }
    fn vFirstLocked(c: *anyopaque, h: Storage.Handle, at: u64, len: u64) Storage.Error!?u64 {
        const self = ofLock(c);
        self.lock_calls += 1;
        return self.inner.firstLockedByte(h, at, len);
    }
    const vtable: Storage.VTable = .{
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
        .tryLockExclusive = vLockEx,
        .tryLockShared = vLockSh,
        .lockByte = vLockByte,
        .unlockByte = vUnlockByte,
        .firstLockedByte = vFirstLocked,
    };
    fn vMapShared(c: *anyopaque, h: Storage.Handle, len: usize) Storage.Error!Storage.SharedMemory {
        return (try of(c).inner.mapShared(h, len)).?;
    }
    fn vUnmapShared(c: *anyopaque, mem: Storage.SharedMemory) void {
        of(c).inner.unmapShared(mem);
    }
    const vtable_mapped: Storage.VTable = blk: {
        var vt = vtable;
        vt.mapShared = vMapShared;
        vt.unmapShared = vUnmapShared;
        break :blk vt;
    };
    fn storage(self: *Hooked) Storage {
        return .{ .ctx = self, .vtable = if (self.inner.vtable.mapShared == null) &vtable else &vtable_mapped };
    }
};

/// The tests over a simulator run twice: with the reader table, and on a
/// backend that has only the byte locks.
var table_on = true;

fn newSim() kv.SimStorage {
    var sim = kv.SimStorage.init(testing.allocator);
    sim.allow_overwrite = true;
    sim.no_shared_memory = !table_on;
    return sim;
}

const name = "s.kvt";
const rw: root.Options = .{ .lock = .shared, .shrink_min_pages = 1 };
const ro: root.Options = .{ .lock = .shared, .read_only = true };

/// A reading process, run between any two operations of a writer: reads the
/// newest version whole, and keeps some versions pinned while commits go by.
const Onlooker = struct {
    db: *Db,
    writer: *Hooked,
    rng: std.Random.DefaultPrng,
    /// The newest stamp acknowledged; the next one is being committed, and is
    /// durable once the writer has synced `durable_at` times.
    acked: u64 = 0,
    durable_at: usize = 0,
    seen: u64 = 0,
    held: [3]?struct { snap: root.Snapshot, stamp: u64 } = @splat(null),

    fn hook(ctx: *anyopaque) anyerror!void {
        const self: *Onlooker = @ptrCast(@alignCast(ctx));
        const r = self.rng.random();
        const s = try scanStamp(try self.db.cursor());
        // The newest durable version: not one a power loss could still take,
        // and not one behind.
        const newest = self.acked + @intFromBool(self.writer.synced >= self.durable_at);
        if (s != newest) {
            // Between fsync #2 and the word of it, either is right.
            if (s + 1 != newest or self.seen == newest) return error.NotTheNewest;
        }
        self.seen = @max(self.seen, s);
        const i = r.uintLessThan(usize, self.held.len);
        if (self.held[i]) |*h| {
            if (try scanStamp(try h.snap.cursor()) != h.stamp) return error.SnapshotMoved;
            if (r.uintLessThan(u8, 8) == 0) {
                h.snap.release();
                self.held[i] = null;
            }
        } else if (r.uintLessThan(u8, 8) == 0) {
            self.held[i] = .{ .snap = try self.db.snapshot(), .stamp = s };
        }
    }
    fn release(self: *Onlooker) void {
        for (&self.held) |*h| if (h.*) |*x| {
            x.snap.release();
            h.* = null;
        };
    }
};

test "shared: a reader in another process, run before every operation of a writer, sees whole acknowledged versions" {
    defer table_on = true;
    for ([_]bool{ true, false }) |table| {
        table_on = table;
        for (0..4) |seed| {
            var sim = newSim();
            defer sim.deinit();
            var wrap: Hooked = .{ .inner = sim.storage() };
            var w = try Db.open(testing.allocator, wrap.storage(), name, rw);
            defer w.close();
            try commitStamp(&w, 1);
            var r = try Db.open(testing.allocator, sim.storage(), name, ro);
            defer r.close();
            // Every other time it is the writer's own `Db` that reads, from
            // another task: a file does not see its own locks.
            var eye: Onlooker = .{ .db = if (seed % 2 == 0) &r else &w, .writer = &wrap, .rng = .init(seed), .acked = 1 };
            defer eye.release();
            wrap.ctx = &eye;
            wrap.hook = Onlooker.hook;
            defer wrap.hook = null;
            for (2..40) |stamp| {
                eye.durable_at = wrap.synced + 2;
                try commitStamp(&w, stamp);
                eye.acked = stamp;
                eye.durable_at = std.math.maxInt(usize);
                if (wrap.failed) |e| return e;
            }
            try testing.expectEqual(@as(u64, 39), eye.seen);
            // Reuse went on beside the pins: without it 38 commits take 500 pages.
            try testing.expect(sim.fileContent(name).?.len / root.page_size < 250);
        }
    }
}

/// Writing processes that commit `count` times when the reader reaches its
/// `at`-th operation, taking turns.
const Burst = struct {
    writers: [2]*Db,
    stamp: u64,
    at: [2]usize,
    count: usize,
    op: usize = 0,
    fired: usize = 0,

    fn hook(ctx: *anyopaque) anyerror!void {
        const self: *Burst = @ptrCast(@alignCast(ctx));
        defer self.op += 1;
        for (self.at) |at| if (at == self.op) {
            self.fired += 1;
            for (0..self.count) |_| {
                try commitStamp(self.writers[self.stamp % 2], self.stamp + 1);
                self.stamp += 1;
            }
        };
    }
};

test "shared: commits of two other processes between any steps of a read never tear it" {
    defer table_on = true;
    for ([_]bool{ true, false }) |table| {
        table_on = table;
        const Kind = enum { cursor, get, snapshot };
        for ([_]Kind{ .cursor, .get, .snapshot }) |kind| for ([_]usize{ 1, 2, 3, 5 }) |count| {
            var first: usize = 0;
            var done = false;
            while (!done) : (first += 1) {
                // A second burst some steps later catches the read's retry.
                for ([_]usize{ 1, 3, 1000 }) |gap| {
                    var sim = newSim();
                    defer sim.deinit();
                    var a = try Db.open(testing.allocator, sim.storage(), name, rw);
                    defer a.close();
                    var b = try Db.open(testing.allocator, sim.storage(), name, rw);
                    defer b.close();
                    for (1..5) |s| try commitStamp(if (s % 2 == 0) &b else &a, s);
                    var wrap: Hooked = .{ .inner = sim.storage() };
                    var r = try Db.open(testing.allocator, wrap.storage(), name, ro);
                    defer r.close();
                    var burst: Burst = .{ .writers = .{ &a, &b }, .stamp = 4, .at = .{ first, first + gap }, .count = count };
                    wrap.ctx = &burst;
                    wrap.hook = Burst.hook;
                    const got = switch (kind) {
                        .cursor => try scanStamp(try r.cursor()),
                        .snapshot => blk: {
                            var s = try r.snapshot();
                            defer s.release();
                            const x = try scanStamp(try s.cursor());
                            try testing.expectEqual(x, try scanStamp(try s.cursor()));
                            break :blk x;
                        },
                        .get => blk: {
                            const v = (try r.get(testing.allocator, "k0031")).?;
                            defer testing.allocator.free(v);
                            break :blk try stampOf(v);
                        },
                    };
                    wrap.hook = null;
                    if (wrap.failed) |e| return e;
                    try testing.expect(got >= 4 and got <= burst.stamp);
                    try testing.expectEqual(burst.stamp, try scanStamp(try r.cursor()));
                    try testing.expectEqual(@as(usize, 0), r.open_snapshots.items.len);
                    if (burst.fired == 0) done = true;
                }
            }
            try testing.expect(first > 6); // the steps of the pin itself were among them
        };
    }
}

test "shared: the two metas are read as of one instant, whatever is committed between the reads" {
    defer table_on = true;
    for ([_]bool{ true, false }) |table| {
        table_on = table;
        for ([_]usize{ 1, 2, 3, 4 }) |count| for (0..5) |at| {
            var sim = newSim();
            defer sim.deinit();
            var a = try Db.open(testing.allocator, sim.storage(), name, rw);
            defer a.close();
            for (1..5) |s| try commitStamp(&a, s);
            var wrap: Hooked = .{ .inner = sim.storage() };
            var r = try Db.open(testing.allocator, wrap.storage(), name, ro);
            defer r.close();
            // Twice, so that the second look at the first slot is overtaken too.
            var burst: Burst = .{ .writers = .{ &a, &a }, .stamp = 4, .at = .{ at, at + 2 }, .count = count };
            wrap.ctx = &burst;
            wrap.hook = Burst.hook;
            const m = try shared.Shared.metas(&r.pager);
            wrap.hook = null;
            if (wrap.failed) |e| return e;
            try testing.expectEqual(m[0].?.txn_id, m[1].?.txn_id + 1);
        };
    }
}

/// A writing process that stands still between any two of its operations, for
/// as long as the reader likes: it runs in a thread of its own, and only while
/// the reader waits for it, so a seed is one interleaving.
const Stepper = struct {
    io: std.Io,
    wrap: Hooked,
    go: std.Io.Semaphore = .{},
    stopped: std.Io.Semaphore = .{},
    /// Operations left before it stops again; null: run to the end.
    budget: ?usize = 0,
    quit: bool = false,
    acked: u64 = 0,
    failed: ?anyerror = null,
    rng: std.Random.DefaultPrng,
    /// Reader operations since its read began. The first ones pin a version,
    /// and are the ones worth the writer's time.
    reader_op: usize = 0,

    fn pause(ctx: *anyopaque) anyerror!void {
        const self: *Stepper = @ptrCast(@alignCast(ctx));
        const left = if (self.budget) |*b| b else return;
        if (left.* == 0) {
            self.stopped.post(self.io);
            self.go.waitUncancelable(self.io);
        }
        if (self.budget) |*b| b.* -= 1;
    }

    fn run(self: *Stepper, db: *Db) void {
        self.go.waitUncancelable(self.io);
        while (!self.quit) {
            commitStamp(db, self.acked + 1) catch |e| {
                self.failed = e;
                break;
            };
            self.acked += 1;
        }
        self.budget = null;
        self.stopped.post(self.io);
    }

    /// The reader's hook: let the writer do some operations first.
    fn hook(ctx: *anyopaque) anyerror!void {
        const self: *Stepper = @ptrCast(@alignCast(ctx));
        const r = self.rng.random();
        self.reader_op += 1;
        if (self.reader_op > 16 and r.uintLessThan(u8, 32) != 0) return;
        const n = switch (r.uintLessThan(u8, 4)) {
            0, 1 => return,
            2 => r.intRangeAtMost(usize, 1, 6),
            else => r.intRangeAtMost(usize, 1, 150),
        };
        if (self.failed) |e| return e;
        self.budget = n;
        self.go.post(self.io);
        self.stopped.waitUncancelable(self.io);
    }

    fn finish(self: *Stepper) void {
        if (self.failed != null) return;
        self.quit = true;
        self.budget = null;
        self.go.post(self.io);
        self.stopped.waitUncancelable(self.io);
    }
};

test "shared: a read beside a commit stopped at any operation, its meta half written too, is whole and not stale" {
    defer table_on = true;
    for ([_]bool{ true, false }) |table| {
        table_on = table;
        if (builtin.single_threaded) return error.SkipZigTest;
        for (0..40) |seed| {
            var sim = newSim();
            defer sim.deinit();
            var st: Stepper = .{
                .io = testing.io,
                .wrap = .{ .inner = sim.storage(), .split_meta = true },
                .rng = .init(seed),
            };
            var w = try Db.open(testing.allocator, st.wrap.storage(), name, rw);
            defer w.close();
            for (1..4) |s| try commitStamp(&w, s);
            st.acked = 3;
            var wrap: Hooked = .{ .inner = sim.storage() };
            var r = try Db.open(testing.allocator, wrap.storage(), name, ro);
            defer r.close();
            st.wrap.ctx = &st;
            st.wrap.hook = Stepper.pause;
            const thread = try std.Thread.spawn(.{}, Stepper.run, .{ &st, &w });
            defer thread.join();
            defer st.finish();
            wrap.ctx = &st;
            wrap.hook = Stepper.hook;
            defer wrap.hook = null;
            for (0..40) |i| {
                const acked = st.acked;
                st.reader_op = 0;
                errdefer std.debug.print("seed {d}, read {d}, after commit {d}\n", .{ seed, i, acked });
                const got = if (i % 8 != 0) blk: {
                    const v = (try r.get(testing.allocator, "k0031")).?;
                    defer testing.allocator.free(v);
                    break :blk try stampOf(v);
                } else blk: {
                    var s = try r.snapshot();
                    defer s.release();
                    const x = try scanStamp(try s.cursor());
                    try testing.expectEqual(x, try scanStamp(try s.cursor()));
                    break :blk x;
                };
                if (wrap.failed) |e| return e;
                try testing.expect(got >= acked and got <= st.acked + 1);
            }
        }
    }
}

/// Empties a big store and lets its free end go: three commits cut the file
/// far below the high water of the version before them.
const Shrink = struct {
    db: *Db,
    at: usize,
    op: usize = 0,
    fired: bool = false,

    fn hook(ctx: *anyopaque) anyerror!void {
        const self: *Shrink = @ptrCast(@alignCast(ctx));
        defer self.op += 1;
        if (self.op != self.at) return;
        self.fired = true;
        for (0..3) |_| try self.db.put("x", "y");
    }
};

test "shared: open while another process cuts the end off the file" {
    defer table_on = true;
    for ([_]bool{ true, false }) |table| {
        table_on = table;
        for ([_]root.Options{ rw, ro }) |opts| {
            var at: usize = 0;
            while (true) : (at += 1) {
                var sim = newSim();
                defer sim.deinit();
                // This one never cuts: its last version sits in low pages and
                // still counts the free ones up to the old end.
                var a = try Db.open(testing.allocator, sim.storage(), name, .{ .lock = .shared, .shrink_min_pages = 0 });
                defer a.close();
                var kb: [8]u8 = undefined;
                var txn = try a.begin();
                for (0..400) |i| try txn.put(keyOf(&kb, i), &@as([val_len]u8, @splat('g')));
                try txn.commit();
                var del = try a.begin();
                for (0..400) |i| try del.del(keyOf(&kb, i));
                try del.commit();
                for (0..3) |_| try a.put("x", "y");
                var c = try Db.open(testing.allocator, sim.storage(), name, rw);
                defer c.close();
                const before = sim.fileContent(name).?.len;
                var wrap: Hooked = .{ .inner = sim.storage() };
                var cut: Shrink = .{ .db = &c, .at = at };
                wrap.ctx = &cut;
                wrap.hook = Shrink.hook;
                var b = try Db.open(testing.allocator, wrap.storage(), name, opts);
                defer b.close();
                wrap.hook = null;
                if (wrap.failed) |e| return e;
                if (!cut.fired) break;
                try testing.expect(sim.fileContent(name).?.len < before / 2);
                const x = (try b.get(testing.allocator, "x")).?;
                defer testing.allocator.free(x);
                try testing.expectEqualStrings("y", x);
            }
            try testing.expect(at > 8);
        }
    }
}

test "shared: power lost at any operation of a commit never undoes what another process has read" {
    defer table_on = true;
    for ([_]bool{ true, false }) |table| {
        table_on = table;
        for ([_]kv.CrashMode{ .lose_unsynced, .keep_unsynced, .torn_tail, .reorder_unsynced }) |mode| {
            var at: usize = 0;
            while (true) : (at += 1) {
                var sim = newSim();
                defer sim.deinit();
                sim.crash_mode = mode;
                sim.reorder_seed = at *% 77;
                var wrap: Hooked = .{ .inner = sim.storage() };
                var w = try Db.open(testing.allocator, wrap.storage(), name, rw);
                defer w.close();
                for (1..6) |s| try commitStamp(&w, s);
                var r = try Db.open(testing.allocator, sim.storage(), name, ro);
                defer r.close();
                var eye: Onlooker = .{ .db = &r, .writer = &wrap, .rng = .init(at), .acked = 5, .durable_at = wrap.synced + 2 };
                defer eye.release();
                wrap.ctx = &eye;
                wrap.hook = Onlooker.hook;
                defer wrap.hook = null;
                sim.ops_until_crash = at;
                const res = commitStamp(&w, 6);
                wrap.hook = null;
                if (sim.crashed) {
                    sim.reboot();
                } else {
                    try res;
                    sim.ops_until_crash = null;
                }
                if (wrap.failed) |e| if (e != error.Crashed) return e;
                var again = try Db.open(testing.allocator, sim.storage(), "s.kvt", rw);
                defer again.close();
                const s = try scanStamp(try again.cursor());
                try testing.expect(s >= eye.seen and (s == 5 or s == 6));
                if (res) |_| break else |_| {}
            }
            try testing.expect(at > 5);
        }
    }
}

test "a commit after a writer killed before its last fsync survives power loss, shared and exclusive" {
    defer table_on = true;
    for ([_]bool{ true, false }) |table| {
        table_on = table;
        for ([_]root.LockPolicy{ .exclusive, .shared }) |lock| for (0..24) |seed| {
            const opts: root.Options = .{ .lock = lock, .shrink_min_pages = 1 };
            var at: usize = 0;
            while (true) : (at += 1) {
                var sim = newSim();
                defer sim.deinit();
                sim.crash_mode = if (seed == 0) .lose_unsynced else .reorder_unsynced;
                sim.reorder_seed = seed *% 0x9e3779b97f4a7c15 +% at;
                {
                    var wrap: Hooked = .{ .inner = sim.storage() };
                    var w = try Db.open(testing.allocator, wrap.storage(), name, opts);
                    for (1..6) |s| try commitStamp(&w, s);
                    wrap.lose_sync = wrap.syncs + 2; // version 6's meta: written, not synced
                    try testing.expectError(error.CommitFailed, commitStamp(&w, 6));
                    w.close(); // only closes its files, as a kill would
                }
                var next = try Db.open(testing.allocator, sim.storage(), name, opts);
                try testing.expectEqual(@as(u64, 6), try scanStamp(try next.cursor()));
                sim.ops_until_crash = at;
                const res = commitStamp(&next, 7);
                next.close();
                if (sim.crashed) sim.reboot() else {
                    try res;
                    break;
                }
                var again = try Db.open(testing.allocator, sim.storage(), name, opts);
                defer again.close();
                const s = try scanStamp(try again.cursor());
                try testing.expect(s >= 5 and s <= 7);
            }
            try testing.expect(at > 5);
        };
    }
}

test "shared: one write transaction at a time, and it builds on what others committed" {
    defer table_on = true;
    for ([_]bool{ true, false }) |table| {
        table_on = table;
        var sim = newSim();
        defer sim.deinit();
        var a = try Db.open(testing.allocator, sim.storage(), name, rw);
        defer a.close();
        var b = try Db.open(testing.allocator, sim.storage(), name, rw);
        defer b.close();
        var ta = try a.begin();
        try ta.put("x", "1");
        try testing.expectError(error.Locked, b.tryBegin());
        // The simulator cannot wait: `begin` says so instead of going ahead.
        try testing.expectError(error.Storage, b.begin());
        try testing.expectEqual(null, try b.get(testing.allocator, "x"));
        try ta.commit();
        var tb = try b.begin();
        const x = (try tb.get(testing.allocator, "x")).?;
        defer testing.allocator.free(x);
        try testing.expectEqualStrings("1", x);
        try tb.put("y", "2");
        tb.rollback(); // lets go too
        try b.put("y", "3");
        const y = (try a.get(testing.allocator, "y")).?;
        defer testing.allocator.free(y);
        try testing.expectEqualStrings("3", y);
    }
}

test "shared: a writer gives back the end of a file another process has grown" {
    defer table_on = true;
    for ([_]bool{ true, false }) |table| {
        table_on = table;
        var sim = newSim();
        defer sim.deinit();
        var a = try Db.open(testing.allocator, sim.storage(), name, rw);
        defer a.close();
        var b = try Db.open(testing.allocator, sim.storage(), name, rw);
        defer b.close();
        var kb: [8]u8 = undefined;
        var txn = try b.begin();
        for (0..400) |i| try txn.put(keyOf(&kb, i), &@as([val_len]u8, @splat('g')));
        try txn.commit();
        try testing.expect(sim.fileContent(name).?.len > 25 * root.page_size);
        var del = try b.begin();
        for (0..400) |i| try del.del(keyOf(&kb, i));
        try del.commit();
        // `a` only ever writes low pages: it has to look how long the file is.
        for (0..4) |_| try a.put("x", "y");
        try testing.expect(sim.fileContent(name).?.len <= 12 * root.page_size);
        const x = (try b.get(testing.allocator, "x")).?;
        defer testing.allocator.free(x);
        try testing.expectEqualStrings("y", x);
    }
}

test "shared: a read costs no byte-lock call with the reader table, and three without" {
    defer table_on = true;
    for ([_]bool{ true, false }) |table| {
        table_on = table;
        var sim = newSim();
        defer sim.deinit();
        var w = try Db.open(testing.allocator, sim.storage(), name, rw);
        defer w.close();
        try commitStamp(&w, 1);
        var wrap: Hooked = .{ .inner = sim.storage() };
        var r = try Db.open(testing.allocator, wrap.storage(), name, ro);
        defer r.close();
        try commitStamp(&w, 2);
        const before = wrap.lock_calls;
        const v = (try r.get(testing.allocator, "k0001")).?;
        defer testing.allocator.free(v);
        try testing.expectEqual(@as(u64, 2), try stampOf(v));
        try testing.expectEqual(@as(usize, if (table) 0 else 3), wrap.lock_calls - before);
    }
}

test "shared: one word per opener says its oldest version, and goes with the last read" {
    var sim = newSim();
    defer sim.deinit();
    var w = try Db.open(testing.allocator, sim.storage(), name, rw);
    defer w.close();
    var r = try Db.open(testing.allocator, sim.storage(), name, ro);
    defer r.close();
    try commitStamp(&w, 1); // version 1
    var s1 = try r.snapshot();
    var s1b = try r.snapshot();
    try commitStamp(&w, 2);
    var s2 = try r.snapshot();
    try testing.expectEqual(1, try w.shared.?.oldestPin(1000));
    s1.release();
    try testing.expectEqual(1, try w.shared.?.oldestPin(1000));
    s1b.release();
    try testing.expectEqual(2, try w.shared.?.oldestPin(1000));
    // A version newer than the caller's is not its business.
    try testing.expectEqual(null, try w.shared.?.oldestPin(1));
    s2.release();
    try testing.expectEqual(null, try w.shared.?.oldestPin(1000));
    // One's own word is not another opener's.
    var own = try w.snapshot();
    defer own.release();
    try testing.expectEqual(null, try w.shared.?.oldestPin(1000));
    try testing.expectEqual(2, try r.shared.?.oldestPin(1000));
}

test "shared: a dead process's pin counts for nothing, and its slot is taken again" {
    var sim = newSim();
    defer sim.deinit();
    var w = try Db.open(testing.allocator, sim.storage(), name, rw);
    defer w.close();
    try commitStamp(&w, 1);
    var r = try Db.open(testing.allocator, sim.storage(), name, ro);
    const i = r.shared.?.slot.?;
    var snap = try r.snapshot();
    const word = r.shared.?.table.?.slot(i);
    try testing.expectEqual(1, try w.shared.?.oldestPin(1000));
    snap.release();
    r.close();
    try testing.expectEqual(@as(u64, 0), word.*);
    // A process that is killed closes its files and stores nothing.
    word.* = 2;
    try testing.expectEqual(null, try w.shared.?.oldestPin(1000));
    var next = try Db.open(testing.allocator, sim.storage(), name, ro);
    defer next.close();
    try testing.expectEqual(i, next.shared.?.slot.?);
    try testing.expectEqual(null, try w.shared.?.oldestPin(1000));
}

test "shared: an opener that joins leaves the table of the others as it is" {
    var sim = newSim();
    defer sim.deinit();
    var w = try Db.open(testing.allocator, sim.storage(), name, rw); // slot 0
    try commitStamp(&w, 1);
    var r = try Db.open(testing.allocator, sim.storage(), name, ro); // slot 1
    defer r.close();
    var snap = try r.snapshot();
    defer snap.release();
    var third = try Db.open(testing.allocator, sim.storage(), name, rw);
    defer third.close();
    try testing.expectEqual(1, try third.shared.?.oldestPin(1000));
    // The lowest slot is free again and taken again: those above still count.
    w.close();
    var again = try Db.open(testing.allocator, sim.storage(), name, rw);
    defer again.close();
    try testing.expectEqual(0, again.shared.?.slot.?);
    try testing.expectEqual(1, try again.shared.?.oldestPin(1000));
    try testing.expectEqual(1, try third.shared.?.oldestPin(1000));
}

/// Both meta slots of the simulator's store, rewritten as version `txn` of an
/// empty tree.
fn forgeMetas(sim: *kv.SimStorage, txn: u64) !void {
    var page: [root.page_size]u8 = undefined;
    const m: format.Meta = .{ .txn_id = txn, .root = format.first_data_page, .free_root = 0, .free_count = 0, .high_water = format.first_data_page + 1 };
    m.encode(&page);
    const st = sim.storage();
    const h = try st.open(name, .open_or_create);
    defer st.close(h);
    try st.writeAll(h, &page, 0);
    try st.writeAll(h, &page, root.page_size);
}

fn truncateStore(sim: *kv.SimStorage, pages: usize) !void {
    const st = sim.storage();
    const h = try st.open(name, .open_or_create);
    defer st.close(h);
    try st.truncate(h, pages * root.page_size);
}

test "shared: a version past the last lock byte is corrupt, and the last one is not committed past" {
    var sim = newSim();
    defer sim.deinit();
    var w = try Db.open(testing.allocator, sim.storage(), name, rw);
    defer w.close();
    try forgeMetas(&sim, shared.max_txn + 1);
    try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), name, rw));
    try testing.expectError(error.Corrupt, w.begin());
    try forgeMetas(&sim, shared.max_txn);
    var last = try Db.open(testing.allocator, sim.storage(), name, rw);
    defer last.close();
    try testing.expectEqual(null, try last.get(testing.allocator, "a"));
    try testing.expectError(error.CommitFailed, last.put("a", "1"));
}

test "shared: a begin that cannot go on lets go of the writer lock" {
    var sim = newSim();
    defer sim.deinit();
    var wrap: Hooked = .{ .inner = sim.storage() };
    var a = try Db.open(testing.allocator, wrap.storage(), name, rw);
    defer a.close();
    try commitStamp(&a, 1);
    const st = sim.storage();
    const other = try st.open(name ++ ".lock", .open_or_create);
    defer st.close(other);

    wrap.fail_size = error.OutOfMemory;
    try testing.expectError(error.OutOfMemory, a.begin());
    try testing.expect(try st.lockByte(other, shared.writer, .exclusive, .no_wait));
    try st.unlockByte(other, shared.writer);
    wrap.fail_size = null;

    try truncateStore(&sim, 2); // shorter than the version it holds
    try testing.expectError(error.Corrupt, a.begin());
    try testing.expect(try st.lockByte(other, shared.writer, .exclusive, .no_wait));
}

test "shared: open of a store shorter than its newest version is corrupt" {
    defer table_on = true;
    for ([_]bool{ true, false }) |table| {
        table_on = table;
        var sim = newSim();
        defer sim.deinit();
        var w = try Db.open(testing.allocator, sim.storage(), name, rw);
        try commitStamp(&w, 1);
        w.close();
        try truncateStore(&sim, 2);
        for ([_]root.Options{ rw, ro }) |opts|
            try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), name, opts));
    }
}

test "shared: creating takes the writer lock, exclusive for a writer and shared for a reader" {
    var sim = newSim();
    defer sim.deinit();
    const st = sim.storage();
    st.close(try st.open(name, .open_or_create)); // an empty file: no meta yet
    const other = try st.open(name ++ ".lock", .open_or_create);
    defer st.close(other);
    try testing.expect(try st.lockByte(other, shared.writer, .shared, .no_wait));
    try testing.expectError(error.Locked, Db.open(testing.allocator, st, name, rw));
    // Another reader of the lock does not stop a reader, which creates nothing.
    try testing.expectError(error.NotAKvtreeFile, Db.open(testing.allocator, st, name, ro));
}

test "shared: without the table, a pin of the newest version asked about counts" {
    defer table_on = true;
    table_on = false;
    var sim = newSim();
    defer sim.deinit();
    var w = try Db.open(testing.allocator, sim.storage(), name, rw);
    defer w.close();
    try commitStamp(&w, 1);
    var r = try Db.open(testing.allocator, sim.storage(), name, ro);
    defer r.close();
    var snap = try r.snapshot();
    defer snap.release();
    try testing.expectEqual(1, try w.shared.?.oldestPin(1));
    try testing.expectEqual(null, try w.shared.?.oldestPin(0));
}

test "shared: after a commit that failed at its last fsync, others read what the file says" {
    defer table_on = true;
    for ([_]bool{ true, false }) |table| {
        table_on = table;
        var sim = newSim();
        defer sim.deinit();
        var wrap: Hooked = .{ .inner = sim.storage() };
        var w = try Db.open(testing.allocator, wrap.storage(), name, rw);
        defer w.close();
        try commitStamp(&w, 1);
        var r = try Db.open(testing.allocator, sim.storage(), name, ro);
        defer r.close();
        wrap.lose_sync = wrap.syncs + 2;
        try testing.expectError(error.CommitFailed, commitStamp(&w, 2));
        try testing.expectEqual(@as(u64, 2), try scanStamp(try r.cursor()));
    }
}

test "shared: real locks -- tryBegin does not wait, and open waits for the table's setup" {
    if (builtin.os.tag != .linux or builtin.single_threaded) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_a = kv.FsStorage.init(testing.io, tmp.dir);
    var fs_b = kv.FsStorage.init(testing.io, tmp.dir);
    var a = try Db.open(testing.allocator, fs_a.storage(), name, rw);
    defer a.close();
    {
        var b = try Db.open(testing.allocator, fs_b.storage(), name, rw);
        defer b.close();
        var ta = try a.begin();
        defer ta.rollback();
        try testing.expectError(error.Locked, b.tryBegin());
    }
    if (!shared.Table.supported) return;
    const st = fs_a.storage();
    const holder = try st.open(name ++ ".lock", .open_or_create);
    defer st.close(holder);
    const table_setup = shared.plain_reader + 1;
    try testing.expect(try st.lockByte(holder, table_setup, .exclusive, .no_wait));
    var got: std.atomic.Value(u32) = .init(0);
    const Open = struct {
        fn run(s: Storage, out: *std.atomic.Value(u32)) void {
            if (Db.open(testing.allocator, s, name, rw)) |opened| {
                var db = opened;
                db.close();
                out.store(1, .release);
            } else |_| out.store(2, .release);
        }
    };
    const t = try std.Thread.spawn(.{}, Open.run, .{ fs_b.storage(), &got });
    try testing.io.sleep(.fromMilliseconds(20), .awake);
    const early = got.load(.acquire);
    try st.unlockByte(holder, table_setup);
    t.join();
    try testing.expectEqual(@as(u32, 0), early);
    try testing.expectEqual(@as(u32, 1), got.load(.acquire));
}

test "shared: a borrow from a transaction keeps its version pinned after the transaction" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs_a = kv.FsStorage.initMmap(testing.io, tmp.dir);
    var fs_b = kv.FsStorage.init(testing.io, tmp.dir);
    var a = try Db.open(testing.allocator, fs_a.storage(), name, rw);
    defer a.close();
    var b = try Db.open(testing.allocator, fs_b.storage(), name, rw);
    defer b.close();
    try a.put("k", "v");
    var txn = try a.begin();
    var ref = (try txn.getRef("k")).?;
    txn.rollback();
    try testing.expectEqual(1, try b.shared.?.oldestPin(1000));
    ref.release();
    try testing.expectEqual(null, try b.shared.?.oldestPin(1000));
}

/// What another fiber does on the same `Db` while a read of it is parked in
/// one operation of its storage.
const Meanwhile = struct {
    r: *Db,
    /// Another process.
    w: *Db,
    what: enum { get, keep, release_older, commit_here, commit_there },
    at: usize,
    op: usize = 0,
    fired: bool = false,
    stamp: u64,
    older: ?root.Snapshot = null,
    kept: ?root.Snapshot = null,

    fn hook(ctx: *anyopaque) anyerror!void {
        const s: *Meanwhile = @ptrCast(@alignCast(ctx));
        defer s.op += 1;
        if (s.op != s.at) return;
        s.fired = true;
        switch (s.what) {
            .get => {},
            .keep => s.kept = try s.r.snapshot(),
            .release_older => {
                s.older.?.release();
                s.older = null;
            },
            // The second commit from here is the first that could take a page.
            .commit_here => for (0..3) |_| try s.commit(s.r),
            .commit_there => {
                try s.commit(s.w);
                const c = try s.r.snapshot();
                s.kept = c;
                try s.commit(s.w);
            },
        }
        const v = (try s.r.get(testing.allocator, "k0001")).?;
        defer testing.allocator.free(v);
        if (try stampOf(v) != s.stamp) return error.NotTheNewest;
    }
    fn commit(s: *Meanwhile, db: *Db) !void {
        s.stamp += 1;
        try commitStamp(db, s.stamp);
    }
};

test "shared: a read parked in any operation keeps its pin, whatever its own Db does meanwhile" {
    defer table_on = true;
    for ([_]bool{ true, false }) |table| {
        table_on = table;
        for ([_]@FieldType(Meanwhile, "what"){ .get, .keep, .release_older, .commit_here, .commit_there }) |what| {
            for ([_]bool{ false, true }) |after| {
                var fired: usize = 0;
                for (0..40) |at| {
                    var sim = newSim();
                    defer sim.deinit();
                    var w = try Db.open(testing.allocator, sim.storage(), name, rw);
                    defer w.close();
                    try commitStamp(&w, 1);
                    var wrap: Hooked = .{ .inner = sim.storage(), .locks_park = false, .after_pread = after };
                    var r = try Db.open(testing.allocator, wrap.storage(), name, rw);
                    defer r.close();
                    var m: Meanwhile = .{ .r = &r, .w = &w, .what = what, .at = at, .stamp = 2 };
                    if (what == .release_older) m.older = try r.snapshot();
                    defer if (m.older) |*o| o.release();
                    try commitStamp(&w, 2);
                    wrap.ctx = &m;
                    wrap.hook = Meanwhile.hook;
                    var s = try r.snapshot();
                    defer s.release();
                    wrap.hook = null;
                    defer if (m.kept) |*k| k.release();
                    if (wrap.failed) |e| return e;
                    if (!m.fired) break;
                    fired += 1;
                    try testing.expectEqual(null, r.shared.?.trying);
                    // The newest version this Db knows of is not taken back.
                    if (m.kept) |k| try testing.expect(r.meta_rec.txn_id >= k.txn_id);
                    // The other process sees the oldest of what is read here.
                    const oldest = if (m.kept) |k| @min(k.txn_id, s.txn_id) else s.txn_id;
                    try testing.expectEqual(oldest, try w.shared.?.oldestPin(1000));
                    const stamp = try scanStamp(try s.cursor());
                    for (1..8) |k| try commitStamp(if (k % 2 == 0) &w else &r, m.stamp + k);
                    try testing.expectEqual(stamp, try scanStamp(try s.cursor()));
                    try testing.expectEqual(m.stamp + 7, try scanStamp(try r.cursor()));
                }
                try testing.expect(fired >= 4); // both looks at both metas
            }
        }
    }
}

test "shared: a begin parked in any operation is the only one of its Db" {
    const Second = struct {
        db: *Db,
        ops: usize = 0,
        fn hook(ctx: *anyopaque) anyerror!void {
            const s: *@This() = @ptrCast(@alignCast(ctx));
            s.ops += 1;
            for ([_]bool{ false, true }) |wait| {
                var t = (if (wait) s.db.begin() else s.db.tryBegin()) catch |e| {
                    if (e == error.TxnInProgress) continue;
                    return e;
                };
                t.rollback();
                return error.TwoTransactions;
            }
            // A read meanwhile finds a version that this Db has not read yet.
            if (try scanStamp(try s.db.cursor()) != 2) return error.NotTheNewest;
        }
    };
    var sim = newSim();
    defer sim.deinit();
    var other = try Db.open(testing.allocator, sim.storage(), name, rw);
    defer other.close();
    try commitStamp(&other, 1);
    var wrap: Hooked = .{ .inner = sim.storage(), .locks_park = false };
    var db = try Db.open(testing.allocator, wrap.storage(), name, rw);
    defer db.close();
    try commitStamp(&other, 2);
    var s: Second = .{ .db = &db };
    wrap.ctx = &s;
    wrap.hook = Second.hook;
    var txn = try db.begin();
    wrap.hook = null;
    if (wrap.failed) |e| return e;
    try testing.expect(s.ops >= 3); // both metas and the size
    try testing.expectError(error.Locked, other.tryBegin());
    txn.rollback();
    // A begin that failed leaves nothing behind.
    var held = try other.begin();
    try testing.expectError(error.Locked, db.tryBegin());
    held.rollback();
    try commitStamp(&db, 3);
}

test "shared: a mark left by a writer that died in its commit hides nothing" {
    var sim = newSim();
    defer sim.deinit();
    var w = try Db.open(testing.allocator, sim.storage(), name, rw);
    defer w.close();
    for (1..4) |s| try commitStamp(&w, s);
    var r = try Db.open(testing.allocator, sim.storage(), name, ro);
    defer r.close();
    const mark: *u64 = @ptrCast(@alignCast(w.shared.?.table.?.mem.ptr));
    try testing.expectEqual(@as(u64, 0), mark.*);
    mark.* = 3;
    try testing.expectEqual(@as(u64, 3), try scanStamp(try r.cursor()));
    // With the lock it does: version 3 is not durable yet.
    try testing.expect(try w.pager.store.lockByte(w.lock_file.?, shared.unflushed + 3, .exclusive, .no_wait));
    try testing.expectEqual(@as(u64, 2), try scanStamp(try r.cursor()));
}

test "shared: openers past the last slot, and readers that may not write the sidecar, are waited for too" {
    var sim = newSim();
    defer sim.deinit();
    var w = try Db.open(testing.allocator, sim.storage(), name, rw);
    defer w.close();
    try commitStamp(&w, 1);
    const lh = try sim.storage().open(name ++ ".lock", .open_or_create);
    defer sim.storage().close(lh);
    for (0..shared.Table.n_slots) |i| _ = try sim.storage().lockByte(lh, shared.slots + i, .exclusive, .no_wait);
    var late = try Db.open(testing.allocator, sim.storage(), name, rw);
    defer late.close();
    try testing.expectEqual(null, late.shared.?.slot);
    try testing.expect(late.shared.?.table != null); // it writes, so it has to see the pins

    var wrap: Hooked = .{ .inner = sim.storage(), .sidecar_read_only = true };
    var poor = try Db.open(testing.allocator, wrap.storage(), name, ro);
    defer poor.close();
    try testing.expectEqual(null, poor.shared.?.table);

    for ([_]*Db{ &late, &poor }) |db| {
        const stamp = try scanStamp(try db.cursor());
        var snap = try db.snapshot();
        try testing.expectEqual(snap.txn_id, try w.shared.?.oldestPin(1000));
        for (0..6) |k| try commitStamp(&w, stamp + 1 + k);
        try testing.expectEqual(stamp, try scanStamp(try snap.cursor()));
        snap.release();
        try testing.expectEqual(null, try w.shared.?.oldestPin(1000));
        try testing.expectEqual(stamp + 6, try scanStamp(try db.cursor()));
    }
}

test "shared: a full disk stops a writer's open, and a reader does without the table" {
    var sim = newSim();
    defer sim.deinit();
    var made = try Db.open(testing.allocator, sim.storage(), name, .{});
    try made.put("a", "1");
    made.close();
    var wrap: Hooked = .{ .inner = sim.storage(), .no_space = true };
    try testing.expectError(error.NoSpaceLeft, Db.open(testing.allocator, wrap.storage(), name, rw));
    var r = try Db.open(testing.allocator, wrap.storage(), name, ro);
    defer r.close();
    const v = (try r.get(testing.allocator, "a")).?;
    defer testing.allocator.free(v);
    try testing.expectEqualStrings("1", v);
}

test "shared: an opener without the table and one with it do not share a store" {
    var sim = newSim();
    defer sim.deinit();
    var w = try Db.open(testing.allocator, sim.storage(), name, rw);
    sim.no_shared_memory = true;
    try testing.expectError(error.Locked, Db.open(testing.allocator, sim.storage(), name, ro));
    w.close();
    var b = try Db.open(testing.allocator, sim.storage(), name, rw);
    defer b.close();
    sim.no_shared_memory = false;
    try testing.expectError(error.Locked, Db.open(testing.allocator, sim.storage(), name, rw));
}

test "shared: who may open beside whom" {
    const ex: root.Options = .{};
    const ex_ro: root.Options = .{ .read_only = true };
    const all = [_]root.Options{ ex, ex_ro, rw, ro };
    // Row: who has it. Column: who comes.
    const ok = [4][4]bool{
        .{ false, false, false, false },
        .{ false, true, false, false },
        .{ false, false, true, true },
        .{ false, false, true, true },
    };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs = kv.FsStorage.init(testing.io, tmp.dir);
    var sim = newSim();
    defer sim.deinit();
    const stores = [_]Storage{ sim.storage(), fs.storage() };
    for (stores[0..if (builtin.os.tag == .linux) 2 else 1]) |st| {
        var made = try Db.open(testing.allocator, st, name, ex);
        try made.put("a", "1");
        made.close();
        for (all, ok) |have, row| for (all, row) |come, want| {
            var h = try Db.open(testing.allocator, st, name, have);
            defer h.close();
            if (Db.open(testing.allocator, st, name, come)) |c| {
                var cc = c;
                cc.close();
                try testing.expect(want);
            } else |e| {
                try testing.expectEqual(error.Locked, e);
                try testing.expect(!want);
            }
        };
        // A later generation of the protocol is refused, not misread.
        const lh = try st.open(name ++ ".lock", .open_or_create);
        defer st.close(lh);
        try testing.expect(try st.lockByte(lh, shared.generation + 1, .shared, .no_wait));
        try testing.expectError(error.Locked, Db.open(testing.allocator, st, name, rw));
        try testing.expectError(error.Locked, Db.open(testing.allocator, st, name, ex_ro));
    }
}

test "shared: refused where the backend has no byte locks" {
    var sim = newSim();
    defer sim.deinit();
    var st = sim.storage();
    var vt = st.vtable.*;
    vt.lockByte = null;
    vt.unlockByte = null;
    vt.firstLockedByte = null;
    st.vtable = &vt;
    try testing.expectError(error.LockUnsupported, Db.open(testing.allocator, st, name, rw));
    var plain = try Db.open(testing.allocator, st, name, .{});
    try plain.put("a", "1");
    plain.close();
    // The other modes do not need them.
    var r = try Db.open(testing.allocator, st, name, .{ .read_only = true });
    r.close();
}

test "shared: a damaged newest version is Corrupt, and an exclusive open goes back" {
    defer table_on = true;
    for ([_]bool{ true, false }) |table| {
        table_on = table;
        var sim = newSim();
        defer sim.deinit();
        var w = try Db.open(testing.allocator, sim.storage(), name, rw);
        for (1..6) |s| try commitStamp(&w, s);
        const top = w.meta_rec;
        w.close();
        sim.flipByte(name, @as(usize, top.root) * root.page_size); // its kind
        try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), name, rw));
        try testing.expectError(error.Corrupt, Db.open(testing.allocator, sim.storage(), name, ro));
        var back = try Db.open(testing.allocator, sim.storage(), name, .{});
        defer back.close();
        try testing.expectEqual(@as(u64, 4), try scanStamp(try back.cursor()));
    }
}

test "shared: a borrowed value keeps its page while other processes commit" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs = kv.FsStorage.initMmap(testing.io, tmp.dir);
    var a = try Db.open(testing.allocator, fs.storage(), name, rw);
    defer a.close();
    var b = try Db.open(testing.allocator, fs.storage(), name, rw);
    defer b.close();
    for (1..4) |s| try commitStamp(&a, s);
    var v = (try b.getRef("k0007")).?;
    var txn = try b.begin();
    var in_txn = (try txn.getRef("k0009")).?;
    txn.rollback();
    for (4..12) |s| try commitStamp(&a, s);
    try testing.expectEqual(@as(u64, 3), try stampOf(v.bytes));
    try testing.expectEqual(@as(u64, 3), try stampOf(in_txn.bytes));
    v.release();
    in_txn.release();
    try testing.expectEqual(null, try b.getRef("absent"));
    try testing.expectEqual(@as(usize, 0), b.open_snapshots.items.len);
    try testing.expectEqual(null, try a.shared.?.oldestPin(1000));
}

// ── real processes ───────────────────────────────────────────────────────────

/// What the children report, in memory shared with the parent.
const Board = extern struct {
    /// Commits each writer had acknowledged.
    acked: [n_writers]u64,
    /// Whole versions each reader read.
    reads: [n_readers]u64,
    stop: u64,
};
const n_writers = 3;
const n_readers = 3;

fn writerChild(gpa: std.mem.Allocator, dir: std.Io.Dir, board: *volatile Board, id: usize) !void {
    var fs = kv.FsStorage.init(testing.io, dir);
    var db = try Db.open(gpa, fs.storage(), name, rw);
    while (board.stop == 0) {
        var txn = try db.begin();
        const old = (try txn.get(gpa, "k0000")).?;
        const stamp = try stampOf(old);
        gpa.free(old);
        try stampTxn(&txn, stamp + 1);
        try txn.commit();
        board.acked[id] += 1;
    }
}

fn readerChild(gpa: std.mem.Allocator, dir: std.Io.Dir, board: *volatile Board, id: usize) !void {
    var fs = if (id % 2 == 0) kv.FsStorage.initMmap(testing.io, dir) else kv.FsStorage.init(testing.io, dir);
    var db = try Db.open(gpa, fs.storage(), name, ro);
    var last: u64 = 0;
    while (board.stop == 0) {
        var snap = try db.snapshot();
        const s = try scanStamp(try snap.cursor());
        if (s < last) return error.WentBack;
        last = s;
        const v = (try db.get(gpa, "k0020")).?;
        defer gpa.free(v);
        if (try stampOf(v) < s) return error.WentBack;
        if (try scanStamp(try snap.cursor()) != s) return error.SnapshotMoved;
        snap.release();
        board.reads[id] += 1;
    }
}

test "shared: real processes, killed while writing and reading, lose no update and tear no read" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs = kv.FsStorage.init(testing.io, tmp.dir);
    {
        var db = try Db.open(testing.allocator, fs.storage(), name, rw);
        defer db.close();
        try commitStamp(&db, 1);
    }
    const mem = try std.posix.mmap(null, std.heap.pageSize(), .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);
    defer std.posix.munmap(mem);
    const board: *volatile Board = @ptrCast(mem.ptr);
    board.* = std.mem.zeroes(Board);

    var pids: [n_writers + n_readers]i32 = @splat(0);
    defer for (pids) |p| if (p > 0) {
        _ = linux.kill(p, .KILL);
        _ = reap(p);
    };
    for (&pids, 0..) |*pid, i| {
        const forked = linux.fork();
        if (linux.errno(forked) != .SUCCESS) return error.ForkFailed;
        pid.* = @intCast(@as(isize, @bitCast(forked)));
        if (pid.* == 0) {
            // Never back into the test runner.
            _ = linux.prctl(@backingInt(linux.PR.SET_PDEATHSIG), @backingInt(linux.SIG.KILL), 0, 0, 0);
            const r = if (i < n_writers) writerChild(std.heap.page_allocator, tmp.dir, board, i) else readerChild(std.heap.page_allocator, tmp.dir, board, i - n_writers);
            r catch |e| linux.exit_group(if (e == error.TornRead) 3 else if (e == error.WentBack or e == error.SnapshotMoved) 4 else 5);
            linux.exit_group(0);
        }
    }
    // Kill one of each in the middle of things, twice as many rounds of work
    // before and after.
    for (0..2) |round| {
        const goal = board.acked[0] + board.acked[1] + board.acked[2] + 30;
        for (0..4000) |_| {
            if (board.acked[0] + board.acked[1] + board.acked[2] >= goal) break;
            try testing.io.sleep(.fromMilliseconds(2), .awake);
        } else return error.NoProgress; // a killed writer's lock was left behind
        if (round == 0) for ([_]usize{ 0, n_writers }) |victim| {
            _ = linux.kill(pids[victim], .KILL);
            try testing.expect(linux.W.IFSIGNALED(reap(pids[victim])));
            pids[victim] = 0;
        };
    }
    board.stop = 1;
    for (&pids) |*p| if (p.* > 0) {
        const st = reap(p.*);
        p.* = 0;
        try testing.expect(linux.W.IFEXITED(st));
        try testing.expectEqual(@as(u8, 0), linux.W.EXITSTATUS(st));
    };
    for (board.reads[1..]) |n| try testing.expect(n > 0);
    // Every acknowledged increment is there; the killed writer may have
    // committed one more than it lived to count.
    var db = try Db.open(testing.allocator, fs.storage(), name, .{});
    defer db.close();
    const acked = board.acked[0] + board.acked[1] + board.acked[2];
    const s = try scanStamp(try db.cursor()) - 1;
    try testing.expect(s == acked or s == acked + 1);
}

fn reap(pid: i32) u32 {
    var status: i32 = 0;
    while (true) {
        const rc = linux.waitpid(pid, &status, 0);
        if (linux.errno(rc) != .INTR) return @bitCast(status);
    }
}
