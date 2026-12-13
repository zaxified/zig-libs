// SPDX-License-Identifier: MIT

//! The account's life on the server: what is uploaded, when new keys are made,
//! what a restart finds, and whether matrix-sdk-crypto accepts our keys.

const std = @import("std");
const json = @import("json.zig");
const harness = @import("harness.zig");
const store = @import("store.zig");
const account = @import("account.zig");
const machine = @import("machine.zig");
const matrix_json = @import("matrix-json");

const testing = std.testing;
const Value = std.json.Value;
const Machine = machine.Machine;
const alice: machine.Owner = .{ .user = "@alice:example.org", .device = "ALICEDEVICE" };
const t0: i64 = 1_800_000_000_000;
const hour = 3600 * 1000;

const World = struct {
    arena: std.heap.ArenaAllocator,
    fixed: harness.FixedIo,
    memory: store.MemoryStore,
    server: harness.Server,
    m: Machine,

    fn init(w: *World) !void {
        w.arena = .init(testing.allocator);
        w.fixed = .init(1);
        w.memory = .init(testing.allocator);
        w.server = .{ .arena = w.arena.allocator() };
        try w.m.open(testing.allocator, w.fixed.io(), t0, w.memory.store(), alice);
    }

    fn deinit(w: *World) void {
        w.m.deinit();
        w.memory.deinit();
        w.arena.deinit();
    }

    fn reopen(w: *World) !void {
        w.m.deinit();
        errdefer w.m = undefined;
        try w.m.open(testing.allocator, w.fixed.io(), t0, w.memory.store(), alice);
    }

    fn upload(w: *World) !?Value {
        const out = try w.m.outgoing(w.arena.allocator(), w.fixed.io(), t0);
        return if (out.len == 0 or out[0].kind != .keys_upload) null else out[0].body;
    }

    fn sync(w: *World, now_ms: i64, counts: ?[]const u8, fallback: ?[]const []const u8) !void {
        const a = w.arena.allocator();
        _ = try w.m.receiveSync(a, w.fixed.io(), now_ms, .{
            .one_time_keys = if (counts) |c| try harness.parse(a, c) else null,
            .unused_fallback_keys = fallback,
            .next_batch = "s1",
        });
    }
};

test "the first upload carries signed device keys and 50 signed one-time keys" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.arena.allocator();
    const out = try w.m.outgoing(a, w.fixed.io(), t0);
    try testing.expectEqual(2, out.len); // and a question about our own devices
    try testing.expectEqual(.POST, out[0].method);
    try testing.expectEqualStrings("/_matrix/client/v3/keys/upload", out[0].target);
    const keys = json.object(out[0].body, "device_keys").?;
    const public = w.m.identityKeys();
    try matrix_json.verify(a, keys, alice.user, "ed25519:ALICEDEVICE", &public.ed25519);
    try testing.expectEqualStrings(alice.user, json.string(keys, "user_id").?);
    try testing.expectEqualStrings(alice.device, json.string(keys, "device_id").?);
    try testing.expectEqual(public.curve25519, json.key(json.object(keys, "keys").?, "curve25519:ALICEDEVICE").?);
    const one_time = json.object(out[0].body, "one_time_keys").?.object;
    try testing.expectEqual(50, one_time.count());
    for (one_time.keys(), one_time.values()) |id, k| {
        try testing.expect(std.mem.startsWith(u8, id, "signed_curve25519:"));
        try matrix_json.verify(a, k, alice.user, "ed25519:ALICEDEVICE", &public.ed25519);
    }
    try testing.expectEqual(null, json.get(out[0].body, "fallback_keys"));

    // Until it is answered the same request comes out again.
    const again = try w.m.outgoing(a, w.fixed.io(), t0);
    try testing.expectEqualStrings(&out[0].id, &again[0].id);
    try testing.expectEqualStrings(try harness.canonical(a, out[0].body), try harness.canonical(a, again[0].body));
    // An answer without counts is not an answer.
    try testing.expectError(error.MalformedResponse, w.m.completed(a, w.fixed.io(), t0, &out[0].id, json.emptyObject()));
    try testing.expectError(error.UnknownRequest, w.m.completed(a, w.fixed.io(), t0, &@as([32]u8, @splat('0')), json.emptyObject()));
    try testing.expectEqual(2, try harness.pump(&w.server, &w.m, w.fixed.io(), t0));
    try testing.expectError(error.UnknownRequest, w.m.completed(a, w.fixed.io(), t0, &out[0].id, json.emptyObject()));
}

test "a restart before the answer repeats the same keys; after it there is nothing to upload" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.arena.allocator();
    const before = try harness.canonical(a, (try w.upload()).?);
    try w.reopen();
    try testing.expectEqualStrings(before, try harness.canonical(a, (try w.upload()).?));
    // No answer: the same keys in a new request, and the old one is over.
    const old = (try w.m.outgoing(a, w.fixed.io(), t0))[0];
    try w.m.failed(&old.id, .retry);
    try testing.expectError(error.UnknownRequest, w.m.failed(&old.id, .retry));
    const new = (try w.m.outgoing(a, w.fixed.io(), t0))[0];
    try testing.expect(!std.mem.eql(u8, &old.id, &new.id));
    try testing.expectEqualStrings(before, try harness.canonical(a, new.body));
    _ = try harness.pump(&w.server, &w.m, w.fixed.io(), t0);
    try w.reopen();
    try testing.expectEqual(null, try w.upload());
}

test "one-time keys are refilled to 50, and only when none wait for upload" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    _ = try harness.pump(&w.server, &w.m, w.fixed.io(), t0);
    try w.sync(t0, "{\"signed_curve25519\":50}", null);
    try testing.expectEqual(null, try w.upload());
    try w.sync(t0, null, null); // nothing said
    try testing.expectEqual(null, try w.upload());
    try w.sync(t0, "{\"signed_curve25519\":47}", null);
    const body = (try w.upload()).?;
    try testing.expectEqual(3, json.object(body, "one_time_keys").?.object.count());
    try testing.expectEqual(null, json.get(body, "device_keys"));
    try w.sync(t0, "{\"other\":50}", null); // none of ours left: still the three
    try testing.expectEqual(3, json.object((try w.upload()).?, "one_time_keys").?.object.count());
    try testing.expectEqual(53, w.m.account.one_time_keys.items.len);
    _ = try harness.pump(&w.server, &w.m, w.fixed.io(), t0);
    try testing.expectEqualStrings("s1", w.m.nextBatch().?);
    try w.reopen();
    try testing.expectEqualStrings("s1", w.m.nextBatch().?);
    // A server that claims nonsense gets no more than 50.
    for ([_][]const u8{ "{\"signed_curve25519\":-7}", "{\"signed_curve25519\":\"x\"}" }) |counts| {
        try w.sync(t0, counts, null);
        try testing.expectEqual(50, json.object((try w.upload()).?, "one_time_keys").?.object.count());
        const r = try w.m.outgoing(w.arena.allocator(), w.fixed.io(), t0);
        _ = try w.m.completed(w.arena.allocator(), w.fixed.io(), t0, &r[0].id, try harness.parse(w.arena.allocator(), "{\"one_time_key_counts\":{\"signed_curve25519\":9999999}}"));
        try testing.expectEqual(null, try w.upload());
    }
}

test "fallback keys: made when the server knows them, replaced after a week, the old one dropped an hour after" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.arena.allocator();
    const full = "{\"signed_curve25519\":50}";
    _ = try harness.pump(&w.server, &w.m, w.fixed.io(), t0);
    try w.sync(t0, full, &.{"signed_curve25519"});
    const first = json.object((try w.upload()).?, "fallback_keys").?.object;
    try testing.expectEqual(1, first.count());
    try testing.expectEqual(true, json.get(first.values()[0], "fallback").?.bool);
    try matrix_json.verify(a, first.values()[0], alice.user, "ed25519:ALICEDEVICE", &w.m.identityKeys().ed25519);
    _ = try harness.pump(&w.server, &w.m, w.fixed.io(), t0);
    const week = 7 * 24 * hour;
    try w.sync(t0, full, &.{}); // in the same millisecond
    try testing.expectEqual(null, try w.upload());
    // Used, but young.
    try w.sync(t0 + week, full, &.{});
    try testing.expectEqual(null, try w.upload());
    // Old: replaced although the server calls it unused, or says nothing.
    try w.sync(t0 + week + 1, full, null);
    try testing.expect(json.object((try w.upload()).?, "fallback_keys") != null);
    const replaced = w.m.account.previous_fallback.?.public;
    const t1 = t0 + week + 2;
    _ = try harness.pump(&w.server, &w.m, w.fixed.io(), t1);
    try w.sync(t1 + hour - 1, full, null);
    try testing.expectEqual(replaced, w.m.account.previous_fallback.?.public);
    try w.reopen();
    try w.sync(t1 + hour, full, null);
    try testing.expectEqual(null, w.m.account.previous_fallback);
    // The clock was set back: the stored time means nothing.
    try w.sync(t0, full, null);
    try testing.expect(json.object((try w.upload()).?, "fallback_keys") != null);
}

test "a fallback key that waits for its upload is not replaced, and the one before it stays until then" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const full = "{\"signed_curve25519\":50}";
    _ = try harness.pump(&w.server, &w.m, w.fixed.io(), t0);
    try w.sync(t0, full, &.{"signed_curve25519"});
    const first = w.m.account.fallback.?.public;
    const week = 7 * 24 * hour;
    try w.sync(t0 + 2 * week, full, &.{"signed_curve25519"});
    try testing.expectEqual(first, w.m.account.fallback.?.public);

    // Uploaded late: half an hour later the second one is old, and the first may still be in use.
    _ = try harness.pump(&w.server, &w.m, w.fixed.io(), t0 + 2 * week);
    const t1 = t0 + 2 * week + 1;
    try w.sync(t1, full, null);
    const second = w.m.account.fallback.?.public;
    _ = try harness.pump(&w.server, &w.m, w.fixed.io(), t1 + week - hour / 2);
    try w.sync(t1 + week + 1, full, null);
    try testing.expectEqual(second, w.m.account.previous_fallback.?.public);
    try w.sync(t1 + week + hour, full, null);
    try testing.expectEqual(second, w.m.account.previous_fallback.?.public);
}

test "a store belongs to one device" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const io = w.fixed.io();
    var other: Machine = undefined;
    const s = w.memory.store();
    try testing.expectError(error.WrongOwner, other.open(testing.allocator, io, t0, s, .{ .user = alice.user, .device = "OTHER" }));
    try testing.expectError(error.WrongOwner, other.open(testing.allocator, io, t0, s, .{ .user = "@bob:example.org", .device = alice.device }));
    try testing.expectError(error.InvalidUserId, other.open(testing.allocator, io, t0, s, .{ .user = "alice", .device = "D" }));
    for ([_][]const u8{ "", "\xff", &@as([256]u8, @splat('d')) }) |device|
        try testing.expectError(error.InvalidDeviceId, other.open(testing.allocator, io, t0, s, .{ .user = alice.user, .device = device }));
    var empty: store.MemoryStore = .init(testing.allocator);
    defer empty.deinit();
    const longest: [255]u8 = @splat('d');
    try other.open(testing.allocator, io, t0, empty.store(), .{ .user = alice.user, .device = &longest });
    other.deinit();
    // A second machine on the same store makes the first one stale.
    try other.open(testing.allocator, io, t0, s, alice);
    defer other.deinit();
    _ = try harness.pump(&w.server, &other, io, t0);
    const a = w.arena.allocator();
    const r = try w.m.outgoing(a, io, t0);
    const answer = try harness.parse(a, "{\"one_time_key_counts\":{}}");
    try testing.expectError(error.Conflict, w.m.completed(a, io, t0, &r[0].id, answer));
}

test "running out of memory anywhere leaves the machine and the store as they were" {
    var fail_index: usize = 0;
    var done = false;
    while (!done) : (fail_index += 1) {
        var w: World = undefined;
        try w.init();
        defer w.deinit();
        const a = w.arena.allocator();
        const io = w.fixed.io();
        const r = (try w.m.outgoing(a, io, t0))[0];
        const answer = try harness.parse(a, "{\"one_time_key_counts\":{\"signed_curve25519\":10}}");
        const before = try harness.canonical(a, r.body);
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_index });
        w.m.gpa = failing.allocator();
        w.memory.gpa = failing.allocator();
        const result = w.m.completed(a, io, t0, &r.id, answer);
        w.m.gpa = testing.allocator;
        w.memory.gpa = testing.allocator;
        if (result) |_| {
            done = true;
            try testing.expectEqual(40, json.object((try w.upload()).?, "one_time_keys").?.object.count());
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectEqualStrings(before, try harness.canonical(a, (try w.upload()).?));
            try w.reopen();
            try testing.expectEqualStrings(before, try harness.canonical(a, (try w.upload()).?));
        }
    }
    try testing.expect(fail_index > 10);
}

test "matrix-sdk-crypto accepts the device keys and opens a session from a one-time key" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.arena.allocator();
    var peer: harness.Peer = try .init(a, "keys", @embedFile("testdata/keys.jsonl"));
    _ = try harness.pump(&w.server, &w.m, w.fixed.io(), t0);
    const bob: harness.Sdk = try .init(&peer, &w.server, "bob", "@bob:example.org", "BOBDEVICE");
    const users = try harness.parse(a, "[\"@alice:example.org\"]");
    _ = try peer.call(.{ .op = "track", .m = "bob", .users = users });
    _ = try bob.pump();
    const seen = try peer.call(.{ .op = "device", .m = "bob", .user = alice.user, .device = alice.device });
    const public = w.m.identityKeys();
    try testing.expectEqual(public.curve25519, json.key(seen, "curve25519").?);
    try testing.expectEqual(public.ed25519, json.key(seen, "ed25519").?);
    // It claims a key, checks its signature and has a session: nothing is missing then.
    try bob.send(try peer.call(.{ .op = "missing_sessions", .m = "bob", .users = users }));
    try testing.expectEqual(49, json.integer(try w.server.count(alice.user, alice.device), "signed_curve25519").?);
    try testing.expectEqual(.null, try peer.call(.{ .op = "missing_sessions", .m = "bob", .users = users }));
    try peer.finish();
}
