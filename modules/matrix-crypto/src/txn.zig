// SPDX-License-Identifier: MIT

//! One step of a `Machine`: reads see the store with the step's own writes on
//! top, and nothing reaches the store or the machine before `commit`. A step
//! that fails anywhere is dropped whole, and the same call can be made again.

const std = @import("std");
const olm = @import("olm");
const wipealloc = @import("wipealloc");
const record = @import("record.zig");
const store = @import("store.zig");
const machine = @import("machine.zig");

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
    state: std.heap.ArenaAllocator,
    /// table byte ‖ key → new value, null to delete.
    writes: std.array_hash_map.String(?[]const u8) = .empty,
    account: ?*olm.Account = null,
    info: AccountRecord.Info,
    next_batch: ?[]const u8 = null,
    committed: bool = false,
    /// To-device requests made in this step.
    queued: u32 = 0,
    /// Our signed device keys, made once.
    device_keys: ?std.json.Value = null,

    /// `t` must not move. `end` it in any case.
    pub fn begin(t: *Txn, m: *Machine) void {
        t.* = .{ .m = m, .wiping = .init(m.gpa), .state = undefined, .info = m.info };
        t.state = .init(t.wiping.allocator());
    }

    /// Wipes and frees what the step made; without `commit`, drops it.
    pub fn end(t: *Txn) void {
        if (!t.committed) if (t.account) |a| a.deinit(t.m.gpa);
        t.state.deinit();
        t.* = undefined;
    }

    /// Memory until `end`, wiped then.
    pub fn arena(t: *Txn) Allocator {
        return t.state.allocator();
    }

    /// The account, to be changed. The machine's own stays as it is.
    pub fn accountMut(t: *Txn) Allocator.Error!*olm.Account {
        if (t.account == null) t.account = try t.accountCopy();
        return t.account.?;
    }

    /// A copy of the account for something that may turn out wrong: either
    /// `adopt` it or `deinit` it with the machine's `gpa`.
    pub fn accountCopy(t: *Txn) Allocator.Error!*olm.Account {
        const a = try t.arena().create(olm.Account);
        const now = t.accountNow();
        a.* = now.*;
        a.one_time_keys = try now.one_time_keys.clone(t.m.gpa);
        return a;
    }

    pub fn adopt(t: *Txn, a: *olm.Account) void {
        if (t.account) |old| old.deinit(t.m.gpa);
        t.account = a;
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
        if (t.writes.get(try t.tagged(table, k))) |v| return v;
        return t.m.store.get(t.arena(), table, k);
    }

    pub fn get(t: *Txn, comptime T: type, table: Table, k: []const u8) Error!?T {
        return try record.decode(T, t.arena(), try t.getBytes(table, k) orelse return null);
    }

    pub fn put(t: *Txn, table: Table, k: []const u8, value: anytype) Allocator.Error!void {
        return t.putBytes(table, k, try record.encode(t.arena(), value));
    }

    pub fn putBytes(t: *Txn, table: Table, k: []const u8, value: []const u8) Allocator.Error!void {
        try t.writes.put(t.arena(), try t.tagged(table, k), value);
    }

    pub fn delete(t: *Txn, table: Table, k: []const u8) Allocator.Error!void {
        try t.writes.put(t.arena(), try t.tagged(table, k), null);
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
        for (t.writes.keys(), t.writes.values()) |k, v| {
            if (k[0] != @backingInt(table) or !std.mem.startsWith(u8, k[1..], prefix)) continue;
            if (v) |value| try out.append(a, .{ .key = k[1..], .value = value });
        }
        if (out.items.len != stored) std.mem.sort(store.Store.Entry, out.items, {}, struct {
            fn before(_: void, x: store.Store.Entry, y: store.Store.Entry) bool {
                return std.mem.order(u8, x.key, y.key) == .lt;
            }
        }.before);
        return out.items;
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
    // It is counted up by one per commit and is part of a request's id, in 48 bits.
    return if (n < 1 << 47) n else error.CorruptStore;
}
