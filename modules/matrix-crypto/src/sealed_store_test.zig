// SPDX-License-Identifier: MIT

//! `SealedStore`: a whole machine on it, what the store below sees, and what it
//! cannot do unnoticed.

const std = @import("std");
const harness = @import("harness.zig");
const machine = @import("machine.zig");
const store = @import("store.zig");
const SealedStore = @import("sealed_store.zig").SealedStore;

const Store = store.Store;
const Table = store.Table;
const alice = harness.alice;
const t0 = harness.t0;
const testing = std.testing;

const key: [32]u8 = @splat(0x42);

const Sealed = struct {
    fixed: harness.FixedIo,
    memory: store.MemoryStore,
    sealed: SealedStore,

    fn init(s: *Sealed, gpa: std.mem.Allocator) void {
        s.fixed = .init(4);
        s.memory = .init(gpa);
        s.sealed.init(s.memory.store(), gpa, s.fixed.io(), &key);
    }

    fn deinit(s: *Sealed) void {
        s.sealed.deinit();
        s.memory.deinit();
    }

    fn entry(s: *Sealed, table: Table, name: []const u8) *Store.Entry {
        for (s.memory.tables[@backingInt(table)].items) |*e| if (std.mem.eql(u8, e.key, name)) return e;
        unreachable;
    }
};

const none: Store.Guard = .{ .table = .meta, .key = "g", .value = null };

fn filled(s: *Sealed, gpa: std.mem.Allocator) !Store {
    s.init(gpa);
    errdefer s.deinit();
    const it = s.sealed.store();
    try it.commit(none, &.{
        .{ .table = .meta, .key = "g", .value = "1" },
        .{ .table = .users, .key = "a", .value = "the first value" },
        .{ .table = .users, .key = "b1", .value = "the first value" },
        .{ .table = .users, .key = "b2", .value = "" },
        .{ .table = .devices, .key = "a", .value = "another" },
    }, .durable);
    return it;
}

test "SealedStore behaves as the store below, which sees no value" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var s: Sealed = undefined;
    const it = try filled(&s, testing.allocator);
    defer s.deinit();
    try testing.expectEqualStrings("the first value", (try it.get(a, .users, "a")).?);
    try testing.expectEqualStrings("", (try it.get(a, .users, "b2")).?);
    try testing.expectEqual(null, try it.get(a, .users, "c"));
    const all = try it.scan(a, .users, "b", null, 10);
    try testing.expectEqual(2, all.len);
    try testing.expectEqualStrings("b1", all[0].key);
    try testing.expectEqualStrings("the first value", all[0].value);
    const rest = try it.scan(a, .users, "", "a", 1);
    try testing.expectEqual(1, rest.len);
    try testing.expectEqualStrings("b1", rest[0].key);

    // Equal values look different, and nothing of them is there.
    const one = s.entry(.users, "a").value;
    const two = s.entry(.users, "b1").value;
    try testing.expectEqual("the first value".len + SealedStore.overhead, one.len);
    try testing.expect(!std.mem.eql(u8, one, two));
    try testing.expect(!std.mem.eql(u8, one[0..24], two[0..24]));
    try testing.expectEqual(null, std.mem.find(u8, one, "first"));

    // The guard holds for what was stored, whatever it looks like below.
    const change = [_]Store.Op{ .{ .table = .meta, .key = "g", .value = "2" }, .{ .table = .users, .key = "a", .value = null } };
    for ([_]Store.Guard{ none, .{ .table = .meta, .key = "g", .value = "2" }, .{ .table = .meta, .key = "h", .value = "1" } }) |guard|
        try testing.expectError(error.Conflict, it.commit(guard, &change, .durable));
    try testing.expectEqualStrings("the first value", (try it.get(a, .users, "a")).?);
    try it.commit(.{ .table = .meta, .key = "g", .value = "1" }, &change, .relaxed);
    try testing.expectEqual(null, try it.get(a, .users, "a"));
    try testing.expectEqualStrings("2", (try it.get(a, .meta, "g")).?);
}

test "a sealed value opens only in its place, unchanged, with its key" {
    const a = testing.allocator;
    var s: Sealed = undefined;
    const it = try filled(&s, a);
    defer s.deinit();
    var arena: std.heap.ArenaAllocator = .init(a);
    defer arena.deinit();
    const e = s.entry(.users, "a");
    const right = e.value;
    defer e.value = right;
    const longer = try a.alloc(u8, right.len + 1);
    defer a.free(longer);
    @memcpy(longer[0..right.len], right);
    longer[right.len] = 0;
    const refused = [_][]const u8{
        s.entry(.users, "b1").value, // of another name
        s.entry(.devices, "a").value, // of another table
        right[0 .. right.len - 1],
        longer,
        right[0 .. SealedStore.overhead - 1],
        "",
    };
    for (refused) |v| {
        e.value = v;
        try testing.expectError(error.StoreFailed, it.get(a, .users, "a"));
        try testing.expectError(error.StoreFailed, it.scan(arena.allocator(), .users, "", null, 10));
    }
    // A name of the same length.
    const b1 = s.entry(.users, "b1");
    const b1_value = b1.value;
    defer b1.value = b1_value;
    b1.value = s.entry(.users, "b2").value;
    try testing.expectError(error.StoreFailed, it.get(a, .users, "b1"));
    const bent = try a.dupe(u8, right);
    defer a.free(bent);
    e.value = bent;
    for (0..bent.len) |i| {
        bent[i] ^= 1;
        try testing.expectError(error.StoreFailed, it.get(a, .users, "a"));
        bent[i] ^= 1;
    }
    e.value = right;

    var other: SealedStore = undefined;
    other.init(s.memory.store(), a, s.fixed.io(), &@splat(0x43));
    defer other.deinit();
    try testing.expectError(error.StoreFailed, other.store().get(a, .users, "a"));
    try testing.expectError(error.StoreFailed, other.store().commit(.{ .table = .meta, .key = "g", .value = "1" }, &.{}, .durable));
    try testing.expect(!try other.opens());
    try testing.expect(try s.sealed.opens());
    var empty: store.MemoryStore = .init(a);
    defer empty.deinit();
    other.inner = empty.store();
    try testing.expect(try other.opens());
}

test "a store that changes between our look and our commit is a conflict" {
    const a = testing.allocator;
    var s: Sealed = undefined;
    const it = try filled(&s, a);
    defer s.deinit();
    // Another process writes the same value again: its sealed form is another one.
    const Racing = struct {
        s: *Sealed,
        asked: ?store.Durability = null,
        fn get(ctx: *anyopaque, gpa: std.mem.Allocator, table: Table, name: []const u8) Store.GetError!?[]u8 {
            const r: *@This() = @ptrCast(@alignCast(ctx));
            const found = try r.s.memory.store().get(gpa, table, name);
            errdefer if (found) |f| gpa.free(f);
            r.s.sealed.store().commit(.{ .table = .meta, .key = "g", .value = "1" }, &.{.{ .table = .meta, .key = "g", .value = "1" }}, .durable) catch return error.StoreFailed;
            return found;
        }
        fn scan(_: *anyopaque, _: std.mem.Allocator, _: Table, _: []const u8, _: ?[]const u8, _: usize) Store.GetError![]Store.Entry {
            return error.StoreFailed;
        }
        fn commit(ctx: *anyopaque, guard: Store.Guard, ops: []const Store.Op, d: store.Durability) Store.CommitError!void {
            const r: *@This() = @ptrCast(@alignCast(ctx));
            r.asked = d;
            return r.s.memory.store().commit(guard, ops, d);
        }
    };
    var racing: Racing = .{ .s = &s };
    var ours: SealedStore = undefined;
    ours.init(.{ .ctx = &racing, .vtable = &.{ .get = Racing.get, .scan = Racing.scan, .commit = Racing.commit } }, a, s.fixed.io(), &key);
    defer ours.deinit();
    for ([_]store.Durability{ .durable, .relaxed }) |d| {
        try testing.expectError(error.Conflict, ours.store().commit(.{ .table = .meta, .key = "g", .value = "1" }, &.{.{ .table = .users, .key = "a", .value = "lost" }}, d));
        try testing.expectEqual(d, racing.asked);
    }
    const now = (try it.get(a, .users, "a")).?;
    defer a.free(now);
    try testing.expectEqualStrings("the first value", now);
}

test "SealedStore without memory or entropy changes nothing" {
    const a = testing.allocator;
    const ops = [_]Store.Op{ .{ .table = .meta, .key = "g", .value = "2" }, .{ .table = .users, .key = "a", .value = "changed" } };
    const guard: Store.Guard = .{ .table = .meta, .key = "g", .value = "1" };
    var s: Sealed = undefined;
    const it = try filled(&s, a);
    defer s.deinit();
    for ([_]enum { commit, get, scan, opens }{ .get, .scan, .opens, .commit }) |step| {
        var fail_index: usize = 0;
        while (true) : (fail_index += 1) {
            var failing: testing.FailingAllocator = .init(a, .{ .fail_index = fail_index });
            const gpa = failing.allocator();
            s.sealed.gpa = gpa;
            s.memory.gpa = gpa;
            defer s.sealed.gpa = a;
            defer s.memory.gpa = a;
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            const result: Store.CommitError!void = switch (step) {
                .commit => it.commit(guard, &ops, .durable),
                .get => if (it.get(gpa, .users, "a")) |v| gpa.free(v.?) else |err| err,
                .scan => if (it.scan(arena.allocator(), .users, "", null, 10)) |_| {} else |err| err,
                .opens => if (s.sealed.opens()) |yes| try testing.expect(yes) else |err| err,
            };
            if (result) |_| break else |err| try testing.expectEqual(error.OutOfMemory, err);
            s.sealed.gpa = a;
            s.memory.gpa = a;
            const v = (try s.sealed.store().get(a, .users, "a")).?;
            defer a.free(v);
            try testing.expectEqualStrings("the first value", v);
        }
        try testing.expect(fail_index > 1);
    }
    for ([_]usize{ 0, 1 }) |draws| {
        s.fixed.secure_draws = draws;
        try testing.expectError(error.StoreFailed, it.commit(.{ .table = .meta, .key = "g", .value = "2" }, &.{ .{ .table = .meta, .key = "g", .value = "3" }, .{ .table = .users, .key = "a", .value = "x" } }, .durable));
    }
    s.fixed.secure_draws = std.math.maxInt(usize);
    const v = (try it.get(a, .users, "a")).?;
    defer a.free(v);
    try testing.expectEqualStrings("changed", v);
}

test "a machine on a SealedStore, closed and opened again" {
    var s: Sealed = undefined;
    s.init(testing.allocator);
    defer s.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = s.fixed.io();
    const secret = "gr8Yd1sHqWkC2s8hSqB3c1a9y0wTq5mXo2d7uYfLw1M";
    var m: machine.Machine = undefined;
    try m.open(testing.allocator, io, t0, s.sealed.store(), alice);
    const identity = m.identityKeys();
    try m.setSecret(io, "m.megolm_backup.v1", secret);
    m.deinit();
    for (&s.memory.tables) |*t| for (t.items) |e| try testing.expectEqual(null, std.mem.find(u8, e.value, secret));

    try m.open(testing.allocator, io, t0, s.sealed.store(), alice);
    try testing.expectEqual(identity, m.identityKeys());
    try testing.expectEqualStrings(secret, (try m.secret(a, "m.megolm_backup.v1")).?);
    m.deinit();

    s.sealed.key[0] ^= 1;
    try testing.expectError(error.StoreFailed, m.open(testing.allocator, io, t0, s.sealed.store(), alice));
}
