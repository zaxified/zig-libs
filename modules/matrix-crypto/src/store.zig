// SPDX-License-Identifier: MIT

//! Where a `Machine` keeps everything: an ordered key/value store behind three
//! functions. The machine owns the keys and the form of the values; the store
//! only keeps bytes.

const std = @import("std");
const Allocator = std.mem.Allocator;

/// The number is part of the stored format.
pub const Table = enum(u8) {
    /// Who owns the store, the account with its private keys, the sync token,
    /// the generation, the cross-signing keys, the backup.
    meta = 0,
    /// Users whose devices are followed.
    users = 1,
    /// Followed users whose devices have to be asked for again.
    dirty = 2,
    devices = 3,
    identities = 4,
    olm_sessions = 5,
    /// Room keys for decryption.
    inbound = 6,
    /// The room key each room is encrypted with.
    outbound = 7,
    /// Which device has which outbound room key.
    shares = 8,
    /// To-device requests that are not known to have reached the server.
    outbox = 9,
    /// Which event each message index was decrypted for.
    replays = 10,
    withheld = 11,
    gossip = 12,
    secrets = 13,
    /// Devices that need an Olm session.
    claims = 14,
    /// What our user decided about a device, also while the server does not list it.
    device_trust = 15,
    /// Interactive verifications that go on or ended a short time ago.
    verifications = 16,
    /// Room keys that are not in the backup yet.
    backup = 17,
    /// Where the room keys are that members who invite us share, and whose we wait for.
    key_bundles = 18,
    /// Olm sessions with devices the server did not list.
    strangers = 19,
};

pub const Durability = enum {
    /// On stable storage when `commit` returns.
    durable,
    /// May be lost in a crash, but only together with every later commit.
    relaxed,
};

/// A store with a `Machine` on it belongs to that machine alone. Values hold
/// private keys: keep them where only the user reads them.
pub const Store = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const GetError = error{ StoreFailed, OutOfMemory };
    pub const CommitError = error{
        /// The guard does not hold: another machine wrote to this store.
        Conflict,
        StoreFailed,
        OutOfMemory,
    };

    pub const Entry = struct { key: []const u8, value: []const u8 };
    /// A write, or a deletion when `value` is null (of a key that may not exist).
    pub const Op = struct { table: Table, key: []const u8, value: ?[]const u8 };
    /// What must be stored for a commit to happen; null: nothing under that key.
    pub const Guard = struct { table: Table, key: []const u8, value: ?[]const u8 };

    pub const VTable = struct {
        /// The value, allocated with `gpa`.
        get: *const fn (ctx: *anyopaque, gpa: Allocator, table: Table, name: []const u8) GetError!?[]u8,
        /// The first `limit` entries whose key starts with `prefix` and sorts
        /// after `after`, in key order. Fewer than `limit` means there are no
        /// more. Keys and values are allocated with `arena`, an arena.
        scan: *const fn (ctx: *anyopaque, arena: Allocator, table: Table, prefix: []const u8, after: ?[]const u8, limit: usize) GetError![]Entry,
        /// All of `ops` if `guard` holds, or nothing and an error. Later
        /// operations on the same key win. A commit that fails with anything
        /// must have changed nothing, now and after a restart.
        commit: *const fn (ctx: *anyopaque, guard: Guard, ops: []const Op, durability: Durability) CommitError!void,
    };

    // secret-api-ok: copies no value, only passes slices to the caller's store; every caller in this module burns
    pub fn get(s: Store, gpa: Allocator, table: Table, name: []const u8) GetError!?[]u8 {
        return s.vtable.get(s.ctx, gpa, table, name);
    }

    // secret-api-ok: copies no value, only passes slices to the caller's store; every caller in this module burns
    pub fn scan(s: Store, arena: Allocator, table: Table, prefix: []const u8, after: ?[]const u8, limit: usize) GetError![]Entry {
        return s.vtable.scan(s.ctx, arena, table, prefix, after, limit);
    }

    // secret-api-ok: copies no value, only passes slices to the caller's store; every caller in this module burns
    pub fn commit(s: Store, guard: Guard, ops: []const Op, durability: Durability) CommitError!void {
        return s.vtable.commit(s.ctx, guard, ops, durability);
    }
};

/// A key made of `parts`, each behind its length: no content of one part can
/// reach into the next, and a key of the first parts is a prefix of the whole.
pub fn join(gpa: Allocator, parts: []const []const u8) Allocator.Error![]u8 {
    var n: usize = 0;
    for (parts) |p| n += 4 + p.len;
    const out = try gpa.alloc(u8, n);
    var pos: usize = 0;
    for (parts) |p| {
        std.mem.writeInt(u32, out[pos..][0..4], @intCast(p.len), .big);
        @memcpy(out[pos + 4 ..][0..p.len], p);
        pos += 4 + p.len;
    }
    return out;
}

/// The `index`-th part of `name`, a key made by `join`.
pub fn part(name: []const u8, index: usize) error{CorruptStore}![]const u8 {
    var rest = name;
    var i: usize = 0;
    while (rest.len >= 4) : (i += 1) {
        const n = std.mem.readInt(u32, rest[0..4], .big);
        if (n > rest.len - 4) break;
        if (i == index) return rest[4..][0..n];
        rest = rest[4 + n ..];
    }
    return error.CorruptStore;
}

/// A store in memory: for tests, and for a client that logs out when it ends
/// (a device that loses its keys cannot read what was sent to it, and the
/// server goes on handing out one-time keys nobody has the secret of).
/// A write costs time linear in the number of entries of its table.
pub const MemoryStore = struct {
    gpa: Allocator,
    tables: [table_count]std.ArrayList(Store.Entry) = @splat(.empty),

    const table_count = @typeInfo(Table).@"enum".field_names.len;

    pub fn init(gpa: Allocator) MemoryStore {
        return .{ .gpa = gpa };
    }

    /// Wipes and frees everything.
    pub fn deinit(s: *MemoryStore) void {
        for (&s.tables) |*t| {
            for (t.items) |e| s.release(e);
            t.deinit(s.gpa);
        }
        s.* = undefined;
    }

    /// `s` must stay where it is while the store is used.
    pub fn store(s: *MemoryStore) Store {
        return .{ .ctx = s, .vtable = &.{ .get = getFn, .scan = scanFn, .commit = commitFn } };
    }

    fn release(s: *MemoryStore, e: Store.Entry) void {
        std.crypto.secureZero(u8, @constCast(e.value));
        s.gpa.free(e.value);
        s.gpa.free(e.key);
    }

    const Found = struct { index: usize, exact: bool };

    fn find(items: []const Store.Entry, key: []const u8) Found {
        const index = std.sort.lowerBound(Store.Entry, items, key, struct {
            fn order(k: []const u8, e: Store.Entry) std.math.Order {
                return std.mem.order(u8, k, e.key);
            }
        }.order);
        return .{ .index = index, .exact = index < items.len and std.mem.eql(u8, items[index].key, key) };
    }

    fn getFn(ctx: *anyopaque, gpa: Allocator, table: Table, key: []const u8) Store.GetError!?[]u8 {
        const s: *MemoryStore = @ptrCast(@alignCast(ctx));
        const items = s.tables[@backingInt(table)].items;
        const f = find(items, key);
        return if (f.exact) try gpa.dupe(u8, items[f.index].value) else null;
    }

    fn scanFn(ctx: *anyopaque, arena: Allocator, table: Table, prefix: []const u8, after: ?[]const u8, limit: usize) Store.GetError![]Store.Entry {
        const s: *MemoryStore = @ptrCast(@alignCast(ctx));
        const items = s.tables[@backingInt(table)].items;
        var first = find(items, prefix).index;
        if (after) |a| {
            const f = find(items, a);
            first = @max(first, f.index + @intFromBool(f.exact));
        }
        var end = first;
        while (end < items.len and end - first < limit and std.mem.startsWith(u8, items[end].key, prefix)) end += 1;
        const out = try arena.alloc(Store.Entry, end - first);
        for (out, items[first..end]) |*o, e| o.* = .{ .key = try arena.dupe(u8, e.key), .value = try arena.dupe(u8, e.value) };
        return out;
    }

    fn commitFn(ctx: *anyopaque, guard: Store.Guard, ops: []const Store.Op, _: Durability) Store.CommitError!void {
        const s: *MemoryStore = @ptrCast(@alignCast(ctx));
        const guarded = s.tables[@backingInt(guard.table)].items;
        const g = find(guarded, guard.key);
        if (g.exact != (guard.value != null)) return error.Conflict;
        if (guard.value) |v| if (!std.mem.eql(u8, v, guarded[g.index].value)) return error.Conflict;

        // Everything that can fail first.
        const entries = try s.gpa.alloc(?Store.Entry, ops.len);
        defer s.gpa.free(entries);
        @memset(entries, null);
        errdefer for (entries) |e| if (e) |x| s.release(x);
        var puts: [table_count]usize = @splat(0);
        for (ops, entries) |op, *e| if (op.value) |v| {
            const key = try s.gpa.dupe(u8, op.key);
            errdefer s.gpa.free(key);
            const value = try s.gpa.dupe(u8, v); // not inside the literal: `e` would hold half an entry on failure
            e.* = .{ .key = key, .value = value };
            puts[@backingInt(op.table)] += 1;
        };
        for (&s.tables, puts) |*t, n| try t.ensureUnusedCapacity(s.gpa, n);

        for (ops, entries) |op, e| {
            const t = &s.tables[@backingInt(op.table)];
            const f = find(t.items, op.key);
            if (f.exact) s.release(t.items[f.index]);
            if (e) |new| {
                if (f.exact) t.items[f.index] = new else t.insertAssumeCapacity(f.index, new);
            } else if (f.exact) _ = t.orderedRemove(f.index);
        }
    }
};

const testing = std.testing;

test "keys: a part keeps to itself, and the first parts are a prefix" {
    const a = testing.allocator;
    const k = try join(a, &.{ "ab", "", "c" });
    defer a.free(k);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x02ab\x00\x00\x00\x00\x00\x00\x00\x01c", k);
    const other = try join(a, &.{ "a", "b\x00\x00", "c" });
    defer a.free(other);
    try testing.expect(!std.mem.eql(u8, k, other));
    const prefix = try join(a, &.{"ab"});
    defer a.free(prefix);
    try testing.expect(std.mem.startsWith(u8, k, prefix));
    try testing.expectEqualStrings("ab", try part(k, 0));
    try testing.expectEqualStrings("", try part(k, 1));
    try testing.expectEqualStrings("c", try part(k, 2));
    try testing.expectError(error.CorruptStore, part(k, 3));
    try testing.expectError(error.CorruptStore, part(k[0 .. k.len - 1], 2));
}

fn filled(gpa: Allocator) !MemoryStore {
    var m: MemoryStore = .init(gpa);
    errdefer m.deinit();
    try m.store().commit(.{ .table = .meta, .key = "g", .value = null }, &.{
        .{ .table = .meta, .key = "g", .value = "1" },
        .{ .table = .users, .key = "b2", .value = "x" },
        .{ .table = .users, .key = "a", .value = "y" },
        .{ .table = .users, .key = "b1", .value = "z" },
        .{ .table = .users, .key = "c", .value = "w" },
    }, .durable);
    return m;
}

test "MemoryStore: order, paging, overwriting, deleting, the guard" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var m = try filled(testing.allocator);
    defer m.deinit();
    const s = m.store();
    const all = try s.scan(a, .users, "", null, 10);
    for ([_][]const u8{ "a", "b1", "b2", "c" }, all) |want, e| try testing.expectEqualStrings(want, e.key);
    const b = try s.scan(a, .users, "b", null, 10);
    try testing.expectEqual(2, b.len);
    try testing.expectEqualStrings("z", b[0].value);
    try testing.expectEqual(1, (try s.scan(a, .users, "b", null, 1)).len);
    const rest = try s.scan(a, .users, "b", "b1", 10);
    try testing.expectEqual(1, rest.len);
    try testing.expectEqualStrings("b2", rest[0].key);
    try testing.expectEqual(0, (try s.scan(a, .users, "b", "b2", 10)).len);
    try testing.expectEqual(1, (try s.scan(a, .users, "b", "b11", 10)).len);
    try testing.expectEqual(0, (try s.scan(a, .devices, "", null, 10)).len);

    const ops = [_]Store.Op{
        .{ .table = .users, .key = "a", .value = "new" },
        .{ .table = .users, .key = "b1", .value = null },
        .{ .table = .users, .key = "missing", .value = null },
    };
    try testing.expectError(error.Conflict, s.commit(.{ .table = .meta, .key = "g", .value = "2" }, &ops, .durable));
    try testing.expectError(error.Conflict, s.commit(.{ .table = .meta, .key = "g", .value = null }, &ops, .durable));
    try testing.expectError(error.Conflict, s.commit(.{ .table = .meta, .key = "h", .value = "1" }, &ops, .durable));
    try testing.expectEqualStrings("y", (try s.get(a, .users, "a")).?);
    try s.commit(.{ .table = .meta, .key = "g", .value = "1" }, &ops, .durable);
    try testing.expectEqualStrings("new", (try s.get(a, .users, "a")).?);
    try testing.expectEqual(null, try s.get(a, .users, "b1"));
    try testing.expectEqual(3, (try s.scan(a, .users, "", null, 10)).len);
}

test "MemoryStore: a commit that runs out of memory changes nothing" {
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var m = try filled(testing.allocator);
        defer m.deinit();
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_index });
        m.gpa = failing.allocator();
        defer m.gpa = testing.allocator;
        m.store().commit(.{ .table = .meta, .key = "g", .value = "1" }, &.{
            .{ .table = .users, .key = "a", .value = "changed" },
            .{ .table = .users, .key = "b1", .value = null },
            .{ .table = .inbound, .key = "i", .value = "added" },
        }, .durable) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectEqual(4, m.tables[@backingInt(Table.users)].items.len);
            try testing.expectEqualStrings("y", m.tables[@backingInt(Table.users)].items[0].value);
            try testing.expectEqual(0, m.tables[@backingInt(Table.inbound)].items.len);
            continue;
        };
        try testing.expect(fail_index > 4);
        break;
    }
}
