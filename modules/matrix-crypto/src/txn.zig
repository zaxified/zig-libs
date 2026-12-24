// SPDX-License-Identifier: MIT

//! One step of a `Machine`: reads see the store with the step's own writes on
//! top, and nothing reaches the store or the machine before `commit`. A step
//! that fails anywhere is dropped whole, and the same call can be made again.

const std = @import("std");
const keyedhash = @import("keyedhash");
const olm = @import("olm");
const wipealloc = @import("wipealloc");
const record = @import("record.zig");
const store = @import("store.zig");
const gossip = @import("gossip.zig");
const key_bundle = @import("key_bundle.zig");
const machine = @import("machine.zig");
const olm_channel = @import("olm_channel.zig");
const users = @import("users.zig");
const verification = @import("verification.zig");

const Allocator = std.mem.Allocator;
const Machine = machine.Machine;
const Table = store.Table;

pub const Error = error{
    OutOfMemory,
    /// The store could not read or write.
    StoreFailed,
    /// Another machine wrote to this store. This one is stale: open it again.
    Conflict,
    /// A stored value has a form this module did not write.
    CorruptStore,
};

/// The stored account: the Olm account and what the server knows of it.
pub const AccountRecord = struct {
    pub const version = 1;
    pickle: []const u8,
    info: Info,

    pub const Info = struct {
        /// The server has the device keys.
        shared: bool = false,
        /// One-time keys the server holds, as it said last.
        uploaded: u64 = 0,
        fallback_created_ms: ?i64 = null,
        /// When to drop the fallback key before the current one.
        forget_fallback_ms: ?i64 = null,
    };
};

pub const SyncRecord = struct {
    pub const version = 1;
    next_batch: []const u8,
};

const generation_key = "generation";

pub const Txn = struct {
    m: *Machine,
    wiping: wipealloc.WipingAllocator,
    /// `arena`.
    state: std.heap.ArenaAllocator,
    /// What lives as long as the step.
    kept: std.heap.ArenaAllocator,
    /// table byte ‖ key → new value, null to delete. The keys are in `kept`; a value
    /// is a block of its own, so that one that is replaced does not stay.
    writes: keyedhash.StringArrayMap(?[]const u8) = .empty,
    /// table byte ‖ the first two parts of a key → the last of `writes` that begins with
    /// them. An import writes thousands of keys of one room and looks at each session.
    newest: keyedhash.StringMap(u32) = .empty,
    /// For each of `writes` the one before it with the same beginning.
    earlier: std.ArrayList(u32) = .empty,
    account: ?*olm.Account = null,
    /// Where `account` is or will be.
    account_place: ?*olm.Account = null,
    info: AccountRecord.Info,
    next_batch: ?[]const u8 = null,
    committed: bool = false,
    /// To-device requests made in this step.
    queued: u32 = 0,
    /// Our signed device keys, made once.
    device_keys: ?std.json.Value = null,
    /// Whether there is a backup that new room keys have to go to; null: not looked up yet.
    backs_up: ?bool = null,
    // What is counted or searched in a whole table is read once in a step, not
    // once for every event of a `/sync`. Each belongs to the file it is named after.
    verifications: ?std.ArrayList(verification.Head) = null,
    waiting_requests: ?gossip.Waiting = null,
    waiting_cancels: ?usize = null,
    key_bundles: ?key_bundle.Known = null,
    strangers: ?olm_channel.Strangers = null,
    listed_devices: keyedhash.StringArrayMap([]const users.Listed) = .empty,

    /// `t` must not move. `end` it in any case.
    pub fn begin(t: *Txn, m: *Machine) void {
        t.* = .{ .m = m, .wiping = .init(m.gpa), .state = undefined, .kept = undefined, .info = m.info };
        t.state = .init(t.wiping.allocator());
        t.kept = .init(t.wiping.allocator());
    }

    /// Wipes and frees what the step made; without `commit`, drops it.
    pub fn end(t: *Txn) void {
        if (!t.committed) if (t.account) |a| a.deinit(t.m.gpa);
        for (t.writes.values()) |v| t.free(v);
        t.state.deinit();
        t.kept.deinit();
        t.* = undefined;
    }

    fn free(t: *Txn, value: ?[]const u8) void {
        if (value) |v| t.wiping.allocator().free(v);
    }

    /// Memory until `nextEvent` or `end`, wiped then. What was read from the store
    /// is in it too.
    pub fn arena(t: *Txn) Allocator {
        return t.state.allocator();
    }

    /// One event of many is done: what it needed goes, what it changed stays.
    /// Without this a `/sync` of many small events would hold memory for all of them.
    pub fn nextEvent(t: *Txn) void {
        _ = t.state.reset(.free_all);
    }

    /// The account, to be changed. The machine's own stays as it is.
    pub fn accountMut(t: *Txn) Allocator.Error!*olm.Account {
        if (t.account == null) t.adopt(try t.accountCopy());
        return t.account.?;
    }

    /// A copy of the account for something that may turn out wrong: either
    /// `adopt` it or `deinit` it with the machine's `gpa`.
    pub fn accountCopy(t: *Txn) Allocator.Error!*olm.Account {
        if (t.account_place == null) t.account_place = try t.kept.allocator().create(olm.Account);
        const a = try t.arena().create(olm.Account);
        const now = t.accountNow();
        a.* = now.*;
        a.one_time_keys = try now.one_time_keys.clone(t.m.gpa);
        return a;
    }

    pub fn adopt(t: *Txn, a: *olm.Account) void {
        if (t.account) |old| old.deinit(t.m.gpa);
        t.account_place.?.* = a.*;
        t.account = t.account_place;
    }

    pub fn accountNow(t: *const Txn) *const olm.Account {
        return t.account orelse &t.m.account;
    }

    fn tagged(t: *Txn, table: Table, k: []const u8) Allocator.Error![]u8 {
        const out = try t.arena().alloc(u8, 1 + k.len);
        out[0] = @backingInt(table);
        @memcpy(out[1..], k);
        return out;
    }

    pub fn key(t: *Txn, parts: []const []const u8) Allocator.Error![]u8 {
        return store.join(t.arena(), parts);
    }

    pub fn getBytes(t: *Txn, table: Table, k: []const u8) Error!?[]const u8 {
        if (t.writes.get(try t.tagged(table, k))) |v| return if (v) |value| try t.arena().dupe(u8, value) else null;
        return t.m.store.get(t.arena(), table, k);
    }

    pub fn get(t: *Txn, comptime T: type, table: Table, k: []const u8) Error!?T {
        return try record.decode(T, t.arena(), try t.getBytes(table, k) orelse return null);
    }

    pub fn put(t: *Txn, table: Table, k: []const u8, value: anytype) Allocator.Error!void {
        return t.write(table, k, try record.encode(t.wiping.allocator(), value));
    }

    pub fn putBytes(t: *Txn, table: Table, k: []const u8, value: []const u8) Allocator.Error!void {
        return t.write(table, k, try t.wiping.allocator().dupe(u8, value));
    }

    pub fn delete(t: *Txn, table: Table, k: []const u8) Allocator.Error!void {
        return t.write(table, k, null);
    }

    /// Takes `value`, also when it fails.
    fn write(t: *Txn, table: Table, k: []const u8, value: ?[]const u8) Allocator.Error!void {
        errdefer t.free(value);
        const kept = t.kept.allocator();
        const name = try t.tagged(table, k);
        if (t.writes.getPtr(name)) |old| {
            t.free(old.*);
            old.* = value;
            return;
        }
        const own = try kept.dupe(u8, name);
        try t.earlier.ensureUnusedCapacity(kept, 1);
        try t.writes.ensureUnusedCapacity(kept, 1);
        var before: u32 = no_write;
        if (beginning(own)) |b| {
            const last = try t.newest.getOrPut(kept, b);
            if (last.found_existing) before = last.value_ptr.*;
            last.value_ptr.* = @intCast(t.writes.count());
        }
        t.writes.putAssumeCapacityNoClobber(own, value);
        t.earlier.appendAssumeCapacity(before);
    }

    const no_write: u32 = std.math.maxInt(u32);

    /// The table byte and the first two parts of `name`; null if it has fewer.
    fn beginning(name: []const u8) ?[]const u8 {
        var at: usize = 1;
        for (0..2) |_| {
            if (name.len - at < 4) return null;
            const n = std.mem.readInt(u32, name[at..][0..4], .big);
            if (n > name.len - at - 4) return null;
            at += 4 + n;
        }
        return name[0..at];
    }

    /// Every entry under `prefix` as this step sees it, in key order.
    pub fn scan(t: *Txn, table: Table, prefix: []const u8) Error![]store.Store.Entry {
        const page = 256;
        const a = t.arena();
        var out: std.ArrayList(store.Store.Entry) = .empty;
        var after: ?[]const u8 = null;
        while (true) {
            const entries = try t.m.store.scan(a, table, prefix, after, page);
            for (entries) |e| if (!t.writes.contains(try t.tagged(table, e.key))) try out.append(a, e);
            if (entries.len < page) break;
            after = entries[entries.len - 1].key;
        }
        const stored = out.items.len;
        const wanted = try t.tagged(table, prefix);
        if (beginning(wanted)) |b| {
            var i = t.newest.get(b) orelse no_write;
            while (i != no_write) : (i = t.earlier.items[i]) try t.addWrite(&out, i, wanted);
        } else for (0..t.writes.count()) |i| try t.addWrite(&out, i, wanted);
        if (out.items.len != stored) std.mem.sort(store.Store.Entry, out.items, {}, struct {
            fn before(_: void, x: store.Store.Entry, y: store.Store.Entry) bool {
                return std.mem.order(u8, x.key, y.key) == .lt;
            }
        }.before);
        return out.items;
    }

    fn addWrite(t: *Txn, out: *std.ArrayList(store.Store.Entry), i: usize, wanted: []const u8) Allocator.Error!void {
        const a = t.arena();
        const k = t.writes.keys()[i];
        if (!std.mem.startsWith(u8, k, wanted)) return;
        if (t.writes.values()[i]) |value| try out.append(a, .{ .key = try a.dupe(u8, k[1..]), .value = try a.dupe(u8, value) });
    }

    /// Write everything at once and make it the machine's state. Nothing of the
    /// step may leave the machine before this returns.
    pub fn commit(t: *Txn, durability: store.Durability) Error!void {
        const a = t.arena();
        const account_changed = t.account != null or !std.meta.eql(t.info, t.m.info);
        if (account_changed) {
            const account = t.accountNow();
            const pickle = try a.alloc(u8, account.encodedLength());
            _ = account.toBytes(pickle) catch unreachable; // exactly that long
            try t.put(.meta, "account", AccountRecord{ .pickle = pickle, .info = t.info });
        }
        if (t.next_batch) |n| try t.put(.meta, "sync", SyncRecord{ .next_batch = n });
        if (t.writes.count() == 0) return;

        var before: [8]u8 = undefined;
        var after: [8]u8 = undefined;
        std.mem.writeInt(u64, &before, t.m.generation, .little);
        std.mem.writeInt(u64, &after, t.m.generation + 1, .little);
        try t.putBytes(.meta, generation_key, &after);

        var recipients_changed = false;
        for (t.writes.keys()) |k| switch (@as(Table, @fromBackingInt(k[0]))) {
            .users, .dirty, .devices, .identities => recipients_changed = true,
            else => {},
        };
        const ops = try a.alloc(store.Store.Op, t.writes.count());
        for (ops, t.writes.keys(), t.writes.values()) |*op, k, v|
            op.* = .{ .table = @fromBackingInt(k[0]), .key = k[1..], .value = v };
        const next_batch = if (t.next_batch) |n| try t.m.gpa.dupe(u8, n) else null;
        errdefer if (next_batch) |n| t.m.gpa.free(n);

        try t.m.store.commit(.{
            .table = .meta,
            .key = generation_key,
            .value = if (t.m.generation == 0) null else &before,
        }, ops, durability);

        // Stored: from here on nothing may fail.
        t.committed = true;
        t.m.generation += 1;
        t.m.info = t.info;
        if (recipients_changed) t.m.forgetReady();
        if (t.account) |new| {
            t.m.account.deinit(t.m.gpa);
            t.m.account = new.*;
        }
        if (next_batch) |n| {
            if (t.m.next_batch) |old| t.m.gpa.free(old);
            t.m.next_batch = n;
        }
    }
};

/// The generation in `m`'s store: 0 for an empty one.
pub fn storedGeneration(gpa: Allocator, s: store.Store) Error!u64 {
    const bytes = try s.get(gpa, .meta, generation_key) orelse return 0;
    defer gpa.free(bytes);
    if (bytes.len != 8) return error.CorruptStore;
    const n = std.mem.readInt(u64, bytes[0..8], .little);
    // It is counted up by one per commit, the first writes 1, and is part of a request's
    // id, in 48 bits.
    return if (n != 0 and n < 1 << 47) n else error.CorruptStore;
}

test "a scan sees the store with the writes of the step, however much of a key the prefix has" {
    const testing = std.testing;
    const gpa = testing.allocator;
    const tables = [_]Table{ .inbound, .withheld };
    const names = [_][]const u8{ "", "a", "ab", "b", "abc" };
    var prng = std.Random.DefaultPrng.init(19);
    const random = prng.random();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    // `want` has every write at once, the store of the machine has the first half only.
    var memory: [2]store.MemoryStore = .{ .init(gpa), .init(gpa) };
    defer for (&memory) |*m| m.deinit();
    var m: Machine = undefined;
    m.gpa = gpa;
    m.store = memory[0].store();
    m.info = undefined;
    var t: Txn = undefined;
    t.begin(&m);
    defer t.end();
    const guard: store.Store.Guard = .{ .table = .meta, .key = "none", .value = null };
    for (0..2000) |i| {
        const table = tables[random.uintLessThan(usize, 2)];
        var parts: [4][]const u8 = undefined;
        for (&parts) |*p| p.* = names[random.uintLessThan(usize, names.len)];
        // Not every key is made of parts, and some are shorter than the length of a part.
        const key = if (random.uintLessThan(u8, 8) == 0) names[1 + random.uintLessThan(usize, 4)] else try store.join(a, parts[0 .. 1 + random.uintLessThan(usize, 4)]);
        const value: ?[]const u8 = if (random.uintLessThan(u8, 3) == 0) null else try a.print("{d}", .{i});
        for (memory[if (i < 100) 0 else 1..]) |*s| try s.store().commit(guard, &.{.{ .table = table, .key = key, .value = value }}, .durable);
        if (i >= 100) if (value) |v| try t.putBytes(table, key, v) else try t.delete(table, key);
        const prefix = try store.join(a, parts[0..random.uintLessThan(usize, 5)]);
        const want = try memory[1].store().scan(a, table, prefix, null, 10_000);
        const got = try t.scan(table, prefix);
        try testing.expectEqualDeep(want, got);
        t.nextEvent();
    }
}
