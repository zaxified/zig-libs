// SPDX-License-Identifier: MIT

//! What a server or another user can make the machine spend: memory for each
//! event of a hostile `/sync`, sessions, questions to our other devices.

const std = @import("std");
const matrix_backup = @import("matrix-backup");
const backup_test = @import("backup_test.zig");
const harness = @import("harness.zig");
const gossip = @import("gossip.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const olm_channel = @import("olm_channel.zig");
const record = @import("record.zig");
const room_test = @import("room_test.zig");
const store = @import("store.zig");
const todo = @import("todo.zig");
const verification = @import("verification.zig");
const flow = @import("verification_test.zig");

const Allocator = std.mem.Allocator;
const testing = std.testing;
const Value = std.json.Value;
const World = harness.World;
const set = room_test.set;
const alice = harness.alice;
const bob = "@bob:example.org";
const t0 = harness.t0;

/// Counts what is taken from the allocator behind it.
const Meter = struct {
    total: usize = 0,
    held: usize = 0,
    most: usize = 0,

    fn allocator(m: *Meter) Allocator {
        return .{ .ptr = m, .vtable = &.{ .alloc = alloc, .resize = Allocator.noResize, .remap = Allocator.noRemap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        const m: *Meter = @ptrCast(@alignCast(ctx));
        const out = testing.allocator.rawAlloc(len, alignment, ret) orelse return null;
        m.total += len;
        m.held += len;
        m.most = @max(m.most, m.held);
        return out;
    }

    /// What was there before the measurement was not counted.
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret: usize) void {
        const m: *Meter = @ptrCast(@alignCast(ctx));
        m.held -|= memory.len;
        testing.allocator.rawFree(memory, alignment, ret);
    }
};

const Cost = struct { input: usize, total: usize, most: usize };

/// One `/sync` with `events`.
fn cost(w: *World, events: []const Value) !Cost {
    var input: usize = 0;
    for (events) |e| input += (try json.text(w.a(), e)).len;
    var meter: Meter = .{};
    const gpa = meter.allocator();
    w.m.gpa = gpa;
    w.memory.gpa = gpa;
    defer w.m.gpa = testing.allocator;
    defer w.memory.gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    _ = try w.m.receiveSync(arena.allocator(), w.fixed.io(), t0, .{ .to_device = events, .next_batch = "s" });
    return .{ .input = input, .total = meter.total, .most = meter.most };
}

const Hostile = enum {
    /// Ends of verifications that never were.
    cancels,
    /// The request of a verification that is known, once more.
    repeated,
    /// Requests of strangers when there is no more room.
    strangers,
    /// Requests for a room key, from a device the server makes up.
    key_unknown_device,
    /// … and from one that nobody verified.
    key_unverified_device,
    secret_unverified_device,
    /// Olm messages nothing opens, of a user with many devices.
    garbage,

    fn event(h: Hostile, a: Allocator, i: usize) !Value {
        const id = try a.print("id {d}", .{i});
        return switch (h) {
            .cancels => json.build(a, .{ .sender = bob, .type = "m.key.verification.cancel", .content = .{ .transaction_id = id } }),
            .repeated => json.build(a, .{ .sender = "@u1:example.org", .type = "m.key.verification.request", .content = .{ .transaction_id = "a" } }),
            .strangers => json.build(a, .{ .sender = try a.print("@s{d}:example.org", .{i}), .type = "m.key.verification.request", .content = .{
                .transaction_id = id,
                .from_device = "D",
                .timestamp = t0,
                .methods = try json.strings(a, &.{"m.sas.v1"}),
            } }),
            .key_unknown_device, .key_unverified_device => json.build(a, .{ .sender = alice.user, .type = "m.room_key_request", .content = .{
                .action = "request",
                .request_id = id,
                .requesting_device_id = if (h == .key_unknown_device) try a.print("X{d}", .{i}) else "SECOND",
                .body = .{ .algorithm = "m.megolm.v1.aes-sha2", .room_id = "!r:example.org", .session_id = "s" },
            } }),
            .secret_unverified_device => json.build(a, .{ .sender = alice.user, .type = "m.secret.request", .content = .{
                .action = "request",
                .request_id = id,
                .requesting_device_id = "SECOND",
                .name = "m.megolm_backup.v1",
            } }),
            .garbage => unreachable, // needs our key
        };
    }
};

fn batch(w: *World, what: Hostile, from: usize, n: usize) ![]Value {
    const out = try w.a().alloc(Value, n);
    const key = try json.base64(w.a(), 32, &w.m.identityKeys().curve25519);
    for (out, from..) |*e, i| {
        e.* = if (what != .garbage) try what.event(w.a(), i) else blk: {
            var texts: std.json.ObjectMap = .empty;
            try texts.put(w.a(), key, try json.build(w.a(), .{ .type = 0, .body = "AwoA" }));
            break :blk try json.build(w.a(), .{ .sender = bob, .type = "m.room.encrypted", .content = .{
                .algorithm = "m.olm.v1.curve25519-aes-sha2",
                .sender_key = try json.base64(w.a(), 32, &std.crypto.dh.X25519.recoverPublicKey(@splat(7))),
                .ciphertext = Value{ .object = texts },
            } });
        };
    }
    return out;
}

test "a sync of many small events costs memory for what it says, not for what is stored" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const second = w.person(alice.user, 50);
    try second.device("SECOND", 9, false);
    for (0..200) |i| try w.person(bob, 10).device(try a.print("D{d}", .{i}), @intCast(i), false);
    try w.m.trackUsers(&.{bob});
    _ = try w.refresh(alice.user);
    try w.pumpAll();
    // As full as it gets: verifications with the longest beginning, and requests that wait.
    const filler: [3700]u8 = @splat('x');
    for (0..verification.max_with_others) |i| {
        const start = try json.build(a, .{ .sender = try a.print("@u{d}:example.org", .{i}), .type = "m.key.verification.start", .content = .{
            .transaction_id = "a",
            .from_device = "D",
            .method = "m.sas.v1",
            .key_agreement_protocols = try json.strings(a, &.{"curve25519-hkdf-sha256"}),
            .hashes = try json.strings(a, &.{"sha256"}),
            .message_authentication_codes = try json.strings(a, &.{"hkdf-hmac-sha256.v2"}),
            .short_authentication_string = try json.strings(a, &.{"emoji"}),
            .filler = &filler,
        } });
        _ = try w.m.receiveSync(a, w.fixed.io(), t0, .{ .to_device = &.{start}, .next_batch = "s" });
    }
    try testing.expectEqual(verification.max_with_others, try w.stored(.verifications));
    // Our own devices do not stand in that queue.
    const own = try set(a, try Hostile.event(.strangers, a, 0), &.{"sender"}, .{ .string = alice.user });
    const got = try w.m.receiveSync(a, w.fixed.io(), t0, .{ .to_device = &.{own}, .next_batch = "s" });
    try testing.expect(got.to_device[0].verification.state == .asked);
    try testing.expectEqual(verification.max_with_others + 1, try w.stored(.verifications));
    _ = try w.m.receiveSync(a, w.fixed.io(), t0, .{ .to_device = try batch(&w, .key_unverified_device, 100_000, 100), .next_batch = "s" });
    _ = try w.m.receiveSync(a, w.fixed.io(), t0, .{ .to_device = try batch(&w, .key_unknown_device, 100_000, 1000), .next_batch = "s" });
    const waiting = try w.memory.store().scan(a, .gossip, "", null, 1000);
    try testing.expectEqual(gossip.max_waiting, waiting.len);

    for (std.enums.values(Hostile)) |what| {
        const few = try cost(&w, try batch(&w, what, 0, 250));
        const many = try cost(&w, try batch(&w, what, 1000, 1000));
        errdefer std.debug.print("{t}: {any} then {any}\n", .{ what, few, many });
        // What is stored is read once whatever comes, so it is in both.
        const input = many.input - few.input;
        // A known verification is read for each event that names it: 4 KiB at most.
        const factor: usize = if (what == .repeated) 80 else 16;
        try testing.expect(many.total - few.total <= factor * input);
        try testing.expect(many.most -| few.most <= 6 * input);
        try testing.expect(few.most <= 512 * 1024);
    }
}

test "events of a room that are not for this device cost what they say" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const room = "!r:example.org";
    for (0..verification.max_with_others) |i| {
        const v = try w.m.receiveRoomVerification(a, w.fixed.io(), t0, room, try json.build(a, .{
            .type = "m.room.message",
            .sender = try a.print("@u{d}:example.org", .{i}),
            .event_id = try a.print("$asks {d}", .{i}),
            .origin_server_ts = t0,
            .content = .{ .msgtype = "m.key.verification.request", .to = alice.user, .from_device = "D", .methods = try json.strings(a, &.{"m.sas.v1"}) },
        }));
        try testing.expect(v.?.state == .asked);
    }
    // Who answers: nobody we know, or another device of our user; to what: nothing, or
    // something in another room.
    for ([_][]const u8{ bob, "@u1:example.org", alice.user }) |sender| for ([_][]const u8{ "$nothing", "$asks 1" }) |id| for ([_][]const u8{ "ready", "cancel", "mac" }) |kind| {
        const event = try json.build(a, .{
            .type = try a.print("m.key.verification.{s}", .{kind}),
            .sender = sender,
            .event_id = "$e",
            .content = .{ .from_device = "D", .@"m.relates_to" = .{ .rel_type = "m.reference", .event_id = id } },
        });
        var meter: Meter = .{};
        w.m.gpa = meter.allocator();
        w.memory.gpa = meter.allocator();
        defer w.m.gpa = testing.allocator;
        defer w.memory.gpa = testing.allocator;
        var arena: std.heap.ArenaAllocator = .init(meter.allocator());
        defer arena.deinit();
        try testing.expectEqual(null, try w.m.receiveRoomVerification(arena.allocator(), w.fixed.io(), t0, "!elsewhere:example.org", event));
        errdefer std.debug.print("{s} {s} {s}: {any}\n", .{ sender, id, kind, meter });
        try testing.expect(meter.total <= 16 * (try json.text(a, event)).len);
    };
    try testing.expectEqual(verification.max_with_others, try w.stored(.verifications));
}

test "what others make us refuse waits a limited number of times for a server that is silent" {
    const in_room = "!room:example.org";
    // How often they ask; the server takes none of our answers meanwhile.
    for ([_]enum { again_in_room, again_to_device, nonsense, nonsense_at_once }{ .again_in_room, .again_to_device, .nonsense, .nonsense_at_once }) |how| for ([_]usize{ 40, 400 }) |n| {
        var w: World = undefined;
        try w.init();
        defer w.deinit();
        const a = w.a();
        const io = w.fixed.io();
        const b = w.person(bob, 10);
        try b.device("D1", 21, false);
        try w.m.trackUsers(&.{bob});
        try w.pumpAll();
        const waiting = struct {
            fn f(world: *World) !usize {
                var k: usize = 0;
                for (try world.outgoing(t0)) |r| k += @intFromBool(r.kind == .room_message or r.kind == .to_device);
                return k;
            }
        }.f;
        // Our user takes part in this one, and his refusal of the other is his own.
        const taken = try w.m.requestVerification(io, t0, bob, "D1");
        try w.pumpAll();
        _ = try w.m.requestVerification(io, t0, bob, "D1"); // waits too, and does not count
        var at_once: std.ArrayList(std.json.Value) = .empty;
        for (0..n) |i| {
            const id = try a.print("${d}", .{i});
            const content = try json.build(a, .{
                .msgtype = "m.key.verification.request",
                .body = "verify",
                .from_device = "D2",
                .methods = try json.strings(a, &.{"m.sas.v1"}),
                .to = alice.user,
                .transaction_id = id,
                .timestamp = t0,
            });
            if (how == .again_in_room) {
                _ = try w.m.receiveRoomVerification(a, io, t0, in_room, try json.build(a, .{ .type = "m.room.message", .sender = bob, .event_id = id, .origin_server_ts = t0, .content = content }));
                continue;
            }
            const asked = try json.build(a, .{ .sender = bob, .type = "m.key.verification.request", .content = content });
            const nonsense = try json.build(a, .{ .sender = bob, .type = "m.key.verification.key", .content = .{ .transaction_id = id } });
            if (how == .nonsense_at_once) {
                try at_once.appendSlice(a, &.{ asked, nonsense });
                continue;
            }
            _ = try w.m.receiveSync(a, io, t0, .{ .to_device = if (how == .nonsense) &.{ asked, nonsense } else &.{asked}, .next_batch = "s" });
        }
        if (how == .nonsense_at_once) _ = try w.m.receiveSync(a, io, t0, .{ .to_device = at_once.items, .next_batch = "s" });
        try testing.expectEqual(verification.max_waiting_cancels + 1, try waiting(&w));
        // They are refused all the same, and what our user says goes out.
        var over: usize = 0;
        for (try w.m.verifications(a)) |v| over += @intFromBool(v.state == .cancelled);
        try testing.expectEqual(verification.max_per_user - 2, over);
        // One that our user takes part in is never left without a word.
        const wrong = try json.build(a, .{ .sender = bob, .type = "m.key.verification.key", .content = .{ .transaction_id = @as([]const u8, &taken) } });
        _ = try w.m.receiveSync(a, io, t0, .{ .to_device = &.{wrong}, .next_batch = "s" });
        try testing.expect((try w.m.verification(a, bob, &taken)).?.state == .cancelled);
        try testing.expectEqual(verification.max_waiting_cancels + 2, try waiting(&w));
        const carol = "@carol:example.org";
        try testing.expect((try flow.give(&w, t0, try flow.request(a, carol, "D", "hers", t0))).verification.state == .asked);
        try w.m.cancelVerification(io, t0, carol, "hers", .user);
        try testing.expectEqual(verification.max_waiting_cancels + 3, try waiting(&w));
        // When the server has them, there is room again.
        try w.pumpAll();
        try testing.expectEqual(0, try waiting(&w));
    };
}

/// A message of `f` whose sender says that its ed25519 key is `claimed`.
fn claiming(w: *World, f: *harness.Fake, now_ms: i64, claimed: *const [32]u8) !machine.ToDevice {
    const a = w.a();
    const whole = try f.payload("m.x", json.emptyObject());
    const said = try set(a, whole, &.{ "keys", "ed25519" }, .{ .string = try json.base64(a, 32, claimed) });
    try w.server.deliver(alice.user, alice.device, try f.seal(try json.text(a, try set(a, said, &.{"sender_device_keys"}, null))));
    return (try w.receive(now_ms))[0];
}

test "one curve25519 key has 25 sessions, whatever devices it says it is, and listed ones keep theirs" {
    // The claimed keys before and after the real one in the store's order.
    for ([_]u8{ 1, 200 }) |first| {
        var w: World = undefined;
        try w.init();
        defer w.deinit();
        const a = w.a();
        const max = olm_channel.max_sessions_of_key;
        var f: harness.Fake = undefined;
        try f.init(&w.server, w.fixed.io(), bob, "BOBDEVICE");
        const real = f.account.ed25519Key();
        try testing.expect(real[0] > 1 + max and real[0] < 200);
        for (0..max + 1) |i| {
            // The server gives away more keys than it was given at once.
            try w.pumpAll();
            try f.connect();
            const claimed: [32]u8 = if (i == 1) real else @splat(first + @as(u8, @intCast(i)));
            // Out of order, so that the age counts and not the place in the store.
            const at: i64 = t0 + @as(i64, if (i == 7) 0 else @intCast(i + 1));
            try testing.expect(try claiming(&w, &f, at, &claimed) == .decrypted);
        }
        const prefix = try store.join(a, &.{ &f.account.curve25519Key(), bob });
        const under = struct {
            fn count(world: *World, start: []const u8, ed25519: *const [32]u8) !usize {
                var n: usize = 0;
                for (try world.memory.store().scan(world.a(), .olm_sessions, start, null, 1000)) |e| n += @intFromBool(std.mem.eql(u8, try store.part(e.key, 2), ed25519));
                return n;
            }
        }.count;
        try testing.expectEqual(max, try w.stored(.olm_sessions));
        try testing.expectEqual(0, try under(&w, prefix, &@as([32]u8, @splat(first + 7))));
        for ([_]u8{ 0, 2, max }) |i| try testing.expectEqual(1, try under(&w, prefix, &@as([32]u8, @splat(first + i))));
        try testing.expectEqual(1, try under(&w, prefix, &real));
        // Also when the clock was set back, the new one is not the one that goes.
        try f.connect();
        try testing.expect(try claiming(&w, &f, t0 - 1, &@as([32]u8, @splat(first + 7))) == .decrypted);
        try testing.expectEqual(1, try under(&w, prefix, &@as([32]u8, @splat(first + 7))));
        try testing.expectEqual(0, try under(&w, prefix, &@as([32]u8, @splat(first))));

        // Bob is followed now, and the server shows another device with that key.
        const other: harness.Key = .init(44);
        try w.person(bob, 10).deviceWith("SECOND", 44, &f.account.curve25519Key());
        try w.m.trackUsers(&.{bob});
        try w.pumpAll();
        for ([_]u8{ 7, 2, 3 }) |gone| {
            try testing.expectEqual(1, try under(&w, prefix, &@as([32]u8, @splat(first + gone))));
            try f.connect();
            const before = try under(&w, prefix, &other.public());
            try testing.expect(try claiming(&w, &f, t0 - 100, &other.public()) == .decrypted);
            try testing.expectEqual(before + 1, try under(&w, prefix, &other.public()));
            try testing.expectEqual(0, try under(&w, prefix, &@as([32]u8, @splat(first + gone))));
            try testing.expectEqual(1, try under(&w, prefix, &real));
            try testing.expectEqual(max, try w.stored(.olm_sessions));
        }
        // A key that is none, in the store.
        const s = w.memory.store();
        const any = (try s.scan(a, .olm_sessions, "", null, 1))[0];
        const generation = (try s.get(a, .meta, "generation")).?;
        try s.commit(.{ .table = .meta, .key = "generation", .value = generation }, &.{.{ .table = .olm_sessions, .key = try store.join(a, &.{ &f.account.curve25519Key(), bob, "short", "x" }), .value = any.value }}, .durable);
        try f.connect();
        try testing.expectError(error.CorruptStore, claiming(&w, &f, t0, &other.public()));
    }
}

test "of listed devices under one curve25519 key the oldest session goes, never one of the writer's" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const max = olm_channel.max_sessions_of_key;
    var f: harness.Fake = undefined;
    try f.init(&w.server, w.fixed.io(), bob, "BOBDEVICE");
    const curve = f.account.curve25519Key();
    const b = w.person(bob, 10);
    for (0..max) |i| try b.deviceWith(try a.print("D{d}", .{i}), @intCast(100 + i), &curve);
    try w.m.trackUsers(&.{bob});
    const claim = struct {
        fn claim(world: *World, fake: *harness.Fake, i: usize, at: i64) !void {
            try world.pumpAll();
            try fake.connect();
            try testing.expect(try claiming(world, fake, at, &harness.Key.init(@intCast(100 + i)).public()) == .decrypted);
        }
    }.claim;
    const has = struct {
        fn has(world: *World, i: usize) !usize {
            var n: usize = 0;
            for (try world.memory.store().scan(world.a(), .olm_sessions, "", null, 1000)) |e| n += @intFromBool(std.mem.eql(u8, try store.part(e.key, 2), &harness.Key.init(@intCast(100 + i)).public()));
            return n;
        }
    }.has;
    // The first device has the oldest of all, then one for each: the fourth is the oldest of those.
    for (0..max) |i| try claim(&w, &f, i, if (i == 0) t0 - 10 else if (i == 4) t0 - 5 else t0 + @as(i64, @intCast(i)));
    try claim(&w, &f, 0, t0 + 100);
    try testing.expectEqual(2, try has(&w, 0));
    for (1..max) |i| try testing.expectEqual(@intFromBool(i != 4), try has(&w, i));
}

test "a message under another curve25519 key is not from the device it names" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    try w.person(bob, 10).device("D1", 21, false);
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    var f: harness.Fake = undefined;
    try f.init(&w.server, w.fixed.io(), bob, "HIDDEN"); // the machine did not hear of it
    try f.connect();
    const got = (try claiming(&w, &f, t0, &harness.Key.init(21).public())).decrypted;
    try testing.expectEqual(null, got.sender_device);
    try testing.expectEqual(.unknown_device, got.sender_trust);
}

test "two messages that begin sessions, in one sync" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    var f: harness.Fake = undefined;
    try f.init(&w.server, w.fixed.io(), bob, "BOBDEVICE");
    for (0..2) |_| {
        try f.connect();
        try f.send("m.x", json.emptyObject());
    }
    const before = w.m.account.storedOneTimeKeyCount();
    const got = try w.receive(t0);
    try testing.expectEqual(before - 2, w.m.account.storedOneTimeKeyCount());
    try testing.expectEqual(2, got.len);
    for (got) |e| try testing.expect(e == .decrypted);
}

test "what cannot be read starts eight sessions at most" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const b = w.person(bob, 10);
    const shared = std.crypto.dh.X25519.recoverPublicKey(@splat(7));
    for (0..olm_channel.max_wedged + 3) |i| {
        const id = try a.print("D{d}", .{i});
        try b.device(id, @intCast(i + 1), false);
        try b.deviceWith(id, @intCast(i + 1), &shared);
    }
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    _ = try w.m.receiveSync(a, w.fixed.io(), t0, .{ .to_device = try batch(&w, .garbage, 0, 2), .next_batch = "s" });
    try testing.expectEqual(olm_channel.max_wedged, try w.stored(.claims));
}

test "what the server makes us ask for waits as long as its failures say" {
    const Cause = enum { key_request, verification_request };
    for (std.enums.values(Cause)) |cause| {
        var w: World = undefined;
        try w.init();
        defer w.deinit();
        const a = w.a();
        const io = w.fixed.io();
        const user = if (cause == .key_request) alice.user else bob;
        const expected = try a.print("{s} ", .{user});
        try w.person(bob, 10).device("D0", 20, false);
        try w.m.trackUsers(&.{bob});
        try w.pumpAll();
        try w.sync(&.{user}, &.{});
        const q = (try w.outgoing(t0))[0];
        // Another unknown device each time.
        const give = struct {
            fn f(world: *World, c: Cause, i: usize) !void {
                const al = world.a();
                const e = switch (c) {
                    .key_request => try Hostile.event(.key_unknown_device, al, i),
                    .verification_request => try json.build(al, .{ .sender = bob, .type = "m.key.verification.request", .content = .{
                        .transaction_id = try al.print("{d}", .{i}),
                        .from_device = try al.print("X{d}", .{i}),
                        .timestamp = t0,
                        .methods = try json.strings(al, &.{"m.sas.v1"}),
                    } }),
                };
                const got = (try world.m.receiveSync(al, world.fixed.io(), t0, .{ .to_device = &.{e}, .next_batch = "s" })).to_device[0];
                try testing.expect(got != .ignored and got != .plaintext);
            }
        }.f;
        // Nothing usable: not again before `min_retry_ms`.
        _ = try w.m.completed(a, io, t0, &q.id, json.emptyObject());
        for (0..3) |i| {
            try give(&w, cause, i);
            try testing.expectEqualStrings("", try w.asked(t0 + todo.min_retry_ms - 1));
        }
        const again = (try w.outgoing(t0 + todo.min_retry_ms))[0];
        // An answer that was made before the event does not count.
        try give(&w, cause, 3);
        _ = try w.m.completed(a, io, t0 + todo.min_retry_ms, &again.id, try w.server.query(alice.user, again.body));
        try testing.expectEqual(1, try w.stored(.dirty));
        // Nothing was open: at once.
        try w.pumpAt(t0 + 2 * todo.max_retry_ms);
        try testing.expectEqual(0, try w.stored(.dirty));
        try give(&w, cause, 4);
        try testing.expectEqualStrings(expected, try w.asked(t0));
    }
}

test "room keys are asked for a limited number of times" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    for (0..4) |_| {
        if ((try w.m.prepareRoom(a, io, t0, "!r:example.org", &.{}, .{ .history_visibility = .shared, .recipients = .all_devices })).state == .ready) break;
        try w.pumpAll();
    }
    const good = try w.m.encrypt(a, t0, "!r:example.org", "m.x", json.emptyObject());
    const second = try w.m.encrypt(a, t0, "!r:example.org", "m.x", json.emptyObject());
    const Asking = struct {
        w: *World,
        good: Value,
        fn ask(q: @This(), now_ms: i64, room: usize, session: usize, again: bool) !void {
            const al = q.w.a();
            const name = try al.print("!r{d}:example.org", .{room});
            const content = try set(al, q.good, &.{"session_id"}, .{ .string = try al.print("S{d}", .{session}) });
            return q.w.m.requestRoomKey(q.w.fixed.io(), now_ms, name, try harness.roomEvent(al, bob, name, "$1", content), again);
        }
        fn has(q: @This(), room: usize, session: usize) !bool {
            const al = q.w.a();
            const key = try store.join(al, &.{ "key", try al.print("!r{d}:example.org", .{room}), try al.print("S{d}", .{session}) });
            return try q.w.memory.store().get(al, .gossip, key) != null;
        }
        /// The `request`s and `request_cancellation`s that wait to be sent.
        fn messages(q: @This()) ![2]usize {
            var n: [2]usize = .{ 0, 0 };
            for (try q.w.outgoing(t0)) |r| if (std.mem.find(u8, r.target, "/m.room_key_request/") != null) {
                const c = json.object(r.body, "messages").?.object.get(alice.user).?.object.get("*").?;
                n[@intFromBool(std.mem.eql(u8, json.string(c, "action").?, "request_cancellation"))] += 1;
            };
            return n;
        }
    };
    const q: Asking = .{ .w = &w, .good = good };
    const hour = gossip.min_asked_ms;
    const at = struct {
        fn f(i: usize) i64 {
            // Session 5 is the oldest one.
            return if (i == 5) t0 else t0 - 9 + @as(i64, @intCast(i));
        }
    }.f;
    try (Asking{ .w = &w, .good = second }).ask(at(5), 0, 5, false);
    for (0..gossip.max_asked_per_room) |i| try q.ask(at(i + 10), 0, i, false); // for number 5 an earlier message, no new question
    try w.pumpAll();
    try testing.expectError(error.TooManyRequests, q.ask(t0 + hour - 1, 0, 1000, false));
    try testing.expectError(error.TooManyRequests, q.ask(t0 + hour - 1, 0, 1000, true));
    try testing.expectEqual([2]usize{ 0, 0 }, try q.messages());
    try testing.expectEqual(gossip.max_asked_per_room, try w.stored(.gossip));
    // One that is asked already is no new one. Asked again it is the youngest.
    try q.ask(t0 + hour - 1, 0, 1, false);
    try testing.expectEqual([2]usize{ 0, 0 }, try q.messages());
    try q.ask(t0 + hour - 1, 0, 0, true);
    try testing.expectEqual([2]usize{ 1, 1 }, try q.messages());
    try w.pumpAll();
    // After an hour the oldest gives way, and the others are told.
    try q.ask(t0 + hour, 0, 1000, false);
    try testing.expect(!try q.has(0, 5));
    try testing.expectEqual([2]usize{ 1, 1 }, try q.messages());
    try testing.expectError(error.TooManyRequests, q.ask(t0 + hour, 0, 1001, false));
    try q.ask(t0 + hour + 2, 0, 1001, false); // the one after it, not the one that was asked again
    try testing.expect(!try q.has(0, 1) and try q.has(0, 0) and try q.has(0, 1000));
    try testing.expectEqual(gossip.max_asked_per_room, try w.stored(.gossip));

    // Other rooms have their own, up to a number in all.
    for (1..gossip.max_asked / gossip.max_asked_per_room) |r| for (0..gossip.max_asked_per_room) |i| try q.ask(t0 + 2 * hour, r, i, false);
    try testing.expectEqual(gossip.max_asked, try w.stored(.gossip));
    try q.ask(t0 + 2 * hour, 99, 0, false);
    try testing.expect(!try q.has(0, 2) and try q.has(99, 0));
    try testing.expectEqual(gossip.max_asked, try w.stored(.gossip));
    // Secrets have nothing to do with it.
    try w.m.requestMissingSecrets(io, t0 + 2 * hour, false);
    try testing.expectEqual(gossip.max_asked + 4, try w.stored(.gossip));
    for (0..gossip.max_asked_per_room - 1) |i| try q.ask(t0 + 3 * hour - 1, 99, i + 1, false);
    try testing.expectError(error.TooManyRequests, q.ask(t0 + 3 * hour - 1, 99, 1000, false));
    // The clock was set back: nothing is known of their age.
    try q.ask(t0, 99, 1000, false);
    try testing.expectEqual(gossip.max_asked + 4, try w.stored(.gossip));
}

test "what is counted once in a step stays right inside it" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const sync = struct {
        fn f(world: *World, now_ms: i64, events: []const Value) ![]const machine.ToDevice {
            return (try world.m.receiveSync(world.a(), world.fixed.io(), now_ms, .{ .to_device = events, .next_batch = "s" })).to_device;
        }
    }.f;

    // Requests of one device: one is taken back in the middle, and there is room for one.
    const max = gossip.max_waiting_per_device;
    try w.person(alice.user, 50).device("SECOND", 9, false);
    _ = try w.refresh(alice.user);
    var events: std.ArrayList(Value) = .empty;
    for (0..max + 1) |i| try events.append(a, try Hostile.event(.key_unverified_device, a, i));
    try events.append(a, try set(a, events.items[3], &.{ "content", "action" }, .{ .string = "request_cancellation" }));
    for (0..2) |i| try events.append(a, try Hostile.event(.key_unverified_device, a, 100 + i));
    const asked = try sync(&w, t0, events.items);
    for (asked, 0..) |e, i| if (i != max + 1)
        try testing.expectEqual(@as(gossip.Asked.Answer, if (i == max or i == max + 3) .too_many else .unverified_device), e.request.answer);
    try testing.expectEqual(max, try w.stored(.gossip));
    // Those of other devices, up to the number in all, and one that goes.
    events.clearRetainingCapacity();
    for (0..gossip.max_waiting - max + 1) |i| try events.append(a, try Hostile.event(.key_unknown_device, a, i));
    try events.append(a, try set(a, events.items[3], &.{ "content", "action" }, .{ .string = "request_cancellation" }));
    for (0..2) |i| try events.append(a, try Hostile.event(.key_unknown_device, a, 1000 + i));
    const others = try sync(&w, t0, events.items);
    const last = others[others.len - 4 ..];
    for ([_]usize{ 0, 3 }) |i| try testing.expectEqual(.too_many, last[i].request.answer);
    for ([_]machine.ToDevice{ others[others.len - 5], last[2] }) |e| try testing.expectEqual(.waiting, e.request.answer);
    try testing.expectEqual(gossip.max_waiting, try w.stored(.gossip));

    // Verifications of one user: the eighth is the last; one ends and gives its place away,
    // a second one of the same device ends both and needs no place after that.
    const request = struct {
        fn f(al: Allocator, i: usize, device: usize) !Value {
            return json.build(al, .{ .sender = bob, .type = "m.key.verification.request", .content = .{
                .transaction_id = try al.print("{d}", .{i}),
                .from_device = try al.print("D{d}", .{device}),
                .timestamp = t0,
                .methods = try json.strings(al, &.{"m.sas.v1"}),
            } });
        }
    }.f;
    const n = verification.max_per_user;
    events.clearRetainingCapacity();
    for (0..n + 1) |i| try events.append(a, try request(a, i, i));
    try events.append(a, try json.build(a, .{ .sender = bob, .type = "m.key.verification.cancel", .content = .{ .transaction_id = "4", .code = "m.user" } }));
    for ([_]usize{ 20, 21 }) |i| try events.append(a, try request(a, i, i));
    const got = try sync(&w, t0, events.items);
    for (got, 0..) |e, i| switch (i) {
        n, n + 3 => try testing.expectEqual(.too_many_verifications, e.ignored.why),
        n + 1 => {
            try testing.expect(e.verification.state == .cancelled);
            try testing.expectEqualStrings("D4", e.verification.device.?);
        },
        else => try testing.expect(e.verification.state == .asked),
    };
    try testing.expectEqual(null, try w.m.verification(a, bob, "4"));
    try testing.expectEqual(n, try w.stored(.verifications));
    // One ended before this sync, one ends in it: the first one goes.
    _ = try sync(&w, t0, &.{try json.build(a, .{ .sender = bob, .type = "m.key.verification.cancel", .content = .{ .transaction_id = "6", .code = "m.user" } })});
    const two = try sync(&w, t0 + 1, &.{
        try request(a, 22, 22),
        try json.build(a, .{ .sender = bob, .type = "m.key.verification.cancel", .content = .{ .transaction_id = "2", .code = "m.user" } }),
    });
    for (two) |e| try testing.expect(e == .verification);
    _ = try sync(&w, t0 + 2, &.{
        try Hostile.event(.strangers, a, 0),
        try json.build(a, .{ .sender = bob, .type = "m.key.verification.cancel", .content = .{ .transaction_id = "1", .code = "m.user" } }),
        try request(a, 23, 23),
    });
    try testing.expectEqual(null, try w.m.verification(a, bob, "2"));
    try testing.expect(try w.m.verification(a, bob, "1") != null);
    // The others all end at once, so that the ninth and the tenth have room; the tenth is
    // the second one of its device.
    const later = t0 + 2 + verification.prompt_ms;
    const fresh = try sync(&w, later, &.{ try request(a, 30, 30), try request(a, 31, 30), try request(a, 32, 30) });
    try testing.expect(fresh[0].verification.state == .asked);
    for (fresh[1..2]) |e| try testing.expectEqualStrings("m.unexpected_message", e.verification.state.cancelled.code);
    try testing.expect(fresh[2].verification.state == .asked); // both before it are over
    try testing.expectEqual(1 + 3, try w.stored(.verifications)); // and number 1, which ended a moment ago
}

test "a backup the server made up costs what it says" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    var maker: room_test.Member = undefined;
    try maker.init(&w, bob, "BOBDEVICE");
    const seed: [32]u8 = @splat(7);
    var key: matrix_backup.backup.DecryptionKey = undefined;
    key.init(&seed);
    try w.m.useBackup(io, try json.build(a, .{ .version = "1", .algorithm = matrix_backup.backup.algorithm, .auth_data = try matrix_backup.backup.authData(a, &key.public) }), &seed);
    const sealed = struct {
        fn f(al: Allocator, i: std.Io, public: *const [32]u8, text: []const u8) !Value {
            return json.build(al, .{ .session_data = try matrix_backup.backup.seal(al, i, public, text) });
        }
    }.f;
    const id = try maker.sessionId();
    const genuine = try sealed(a, io, &key.public, try json.text(a, try backup_test.exportedKey(&maker)));
    // Entries that are nothing, that hold nothing, and one key for a room each.
    for ([_]Value{ json.emptyObject(), try sealed(a, io, &key.public, "[[[[[[[[]]]]]]]]"), genuine }, [_]usize{ 0, 0, 1 }) |e, new| for ([_]usize{ 200, 400 }) |n| {
        var rooms = json.emptyObject();
        var sessions = json.emptyObject();
        try sessions.object.put(a, id, e);
        for (0..n) |i| try rooms.object.put(a, try a.print("!{d} {d}", .{ n, i }), try json.build(a, .{ .sessions = sessions }));
        const response = try json.build(a, .{ .rooms = rooms });
        const input = (try json.text(a, response)).len;
        var meter: Meter = .{};
        w.m.gpa = meter.allocator();
        w.memory.gpa = meter.allocator();
        defer w.m.gpa = testing.allocator;
        defer w.memory.gpa = testing.allocator;
        var arena: std.heap.ArenaAllocator = .init(meter.allocator());
        defer arena.deinit();
        const got = try w.m.importBackup(arena.allocator(), io, .all, response);
        try testing.expectEqual(new * n, got.keys.len);
        try testing.expectEqual(n - new * n, got.refused);
        errdefer std.debug.print("{d} entries, {d} bytes: {any}\n", .{ n, input, meter });
        try testing.expect(2 * meter.most <= 7 * input);
    };
}

fn entries(w: *World, table: store.Table) !usize {
    return (try w.memory.store().scan(w.a(), table, "", null, 5000)).len;
}

test "a session with a device the server does not list is counted, until the session goes or room is needed" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const Ping = struct {
        fn send(q: *World, f: *harness.Fake) !void {
            try f.connect();
            try f.send("org.example.ping", json.emptyObject());
            try testing.expect((try q.receive(t0))[0] == .decrypted);
        }
        fn counts(q: *World, of_sessions: usize, of_strangers: usize) !void {
            try testing.expectEqual(of_sessions, try entries(q, .olm_sessions));
            try testing.expectEqual(of_strangers, try entries(q, .strangers));
        }
    };
    var f: harness.Fake = undefined;
    try f.init(&w.server, w.fixed.io(), bob, "BOBDEVICE");
    for (0..olm_channel.max_sessions) |i| {
        try Ping.send(&w, &f);
        try Ping.counts(&w, i + 1, i + 1);
    }
    // The oldest goes for each new one now, and is not counted any more.
    for (0..2) |_| {
        try Ping.send(&w, &f);
        try Ping.counts(&w, olm_channel.max_sessions, olm_channel.max_sessions);
    }
    // Once he is listed nothing is added.
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    try Ping.send(&w, &f);
    try Ping.counts(&w, olm_channel.max_sessions, olm_channel.max_sessions - 1);
    // The device logs out: the server must not be able to fill the store with one after the other.
    const device = w.server.devices.getPtr(bob).?;
    const listed = device.*;
    device.* = json.emptyObject();
    _ = try w.refresh(bob);
    try Ping.counts(&w, olm_channel.max_sessions, olm_channel.max_sessions);
    device.* = listed;
    _ = try w.refresh(bob);

    // The table is full. The oldest entries are two sessions of a device that is listed
    // by now, the next ones of strangers.
    const carol = "@carol:example.org";
    try w.person(carol, 10).publish();
    try w.person(carol, 10).device("C", 70, false);
    try w.m.trackUsers(&.{carol});
    try w.pumpAll();
    const Seed = struct {
        fn name(al: Allocator, i: usize) ![]u8 {
            var id: [8]u8 = undefined;
            std.mem.writeInt(u64, &id, i, .little);
            const curve25519 = std.crypto.dh.X25519.recoverPublicKey(@splat(70));
            const made_up: [32]u8 = @splat(9);
            return if (i < 2)
                store.join(al, &.{ &curve25519, carol, &harness.Key.init(70).public(), &id })
            else
                store.join(al, &.{ &made_up, try al.print("@s{d}:example.org", .{i}), &made_up, &id });
        }
    };
    const s = w.memory.store();
    for (0..olm_channel.max_strangers - olm_channel.max_sessions) |i| try s.commit(.{ .table = .meta, .key = "none", .value = null }, &.{
        .{ .table = .olm_sessions, .key = try Seed.name(a, i), .value = "not read" },
        .{ .table = .strangers, .key = try Seed.name(a, i), .value = try record.encode(a, olm_channel.Stranger{ .created_ms = t0 - 5000 + @as(i64, @intCast(i)) }) },
    }, .durable);
    try Ping.counts(&w, olm_channel.max_strangers, olm_channel.max_strangers);
    const Left = struct {
        fn in(q: *World, table: store.Table, i: usize) !bool {
            return try q.memory.store().get(q.a(), table, try Seed.name(q.a(), i)) != null;
        }
    };
    for (0..4) |n| {
        var x: harness.Fake = undefined;
        try x.init(&w.server, w.fixed.io(), try a.print("@new{d}:example.org", .{n}), "X");
        try Ping.send(&w, &x);
        // Two listed ones make room, then two strangers go.
        try Ping.counts(&w, olm_channel.max_strangers + @as(usize, if (n == 0) 1 else 2), olm_channel.max_strangers);
        for (0..5) |i| {
            try testing.expectEqual(i < 2 or i > n, try Left.in(&w, .olm_sessions, i));
            try testing.expectEqual(i > n, try Left.in(&w, .strangers, i));
        }
    }
}

/// A table at its limit: the oldest `n` entries are of sessions that nobody lists, made up.
fn fillStrangers(w: *World, n: usize, first_ms: i64) !void {
    const a = w.a();
    const made_up: [32]u8 = @splat(9);
    for (0..n) |i| {
        var id: [8]u8 = undefined;
        std.mem.writeInt(u64, &id, i, .little);
        const name = try store.join(a, &.{ &made_up, try a.print("@s{d}:example.org", .{i}), &made_up, &id });
        try w.memory.store().commit(.{ .table = .meta, .key = "none", .value = null }, &.{
            .{ .table = .olm_sessions, .key = name, .value = "not read" },
            .{ .table = .strangers, .key = name, .value = try record.encode(a, olm_channel.Stranger{ .created_ms = first_ms + @as(i64, @intCast(i)) }) },
        }, .durable);
    }
}

fn strangerNamed(w: *World, i: usize) ![]u8 {
    const made_up: [32]u8 = @splat(9);
    var id: [8]u8 = undefined;
    std.mem.writeInt(u64, &id, i, .little);
    return store.join(w.a(), &.{ &made_up, try w.a().print("@s{d}:example.org", .{i}), &made_up, &id });
}

test "a session that goes and one that comes in one step leave the table at its limit, and the oldest of what is left goes" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    var f: harness.Fake = undefined;
    try f.init(&w.server, w.fixed.io(), bob, "BOBDEVICE");
    var x: harness.Fake = undefined;
    try x.init(&w.server, w.fixed.io(), "@new:example.org", "X");
    // Five sessions of a device nobody lists, the first much older than the rest.
    for (0..olm_channel.max_sessions) |i| {
        try f.connect();
        try f.send("org.example.ping", json.emptyObject());
        try testing.expect((try w.receive(if (i == 0) t0 - 1000 else t0))[0] == .decrypted);
    }
    // The table is full with others, all newer than the first of them.
    try fillStrangers(&w, olm_channel.max_strangers - olm_channel.max_sessions, t0 - 500);
    try testing.expectEqual(olm_channel.max_strangers, try entries(&w, .strangers));
    // A sixth session of his makes the first one go; one of a device that is new is stored in the same step.
    try f.connect();
    try f.send("org.example.ping", json.emptyObject());
    try x.connect();
    try x.send("org.example.ping", json.emptyObject());
    const came = try w.receive(t0);
    try testing.expectEqual(2, came.len);
    for (came) |c| try testing.expect(c == .decrypted);
    // The first of his is gone and was not counted twice; the oldest of the others made room for the new one.
    try testing.expectEqual(olm_channel.max_strangers, try entries(&w, .strangers));
    try testing.expect(try w.memory.store().get(a, .strangers, try strangerNamed(&w, 0)) == null);
    try testing.expect(try w.memory.store().get(a, .strangers, try strangerNamed(&w, 1)) != null);
}

test "two devices with the same keys that the server stops listing together put their session into the table once" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    var f: harness.Fake = undefined;
    try f.init(&w.server, w.fixed.io(), bob, "BOBDEVICE");
    var g = f;
    g.device = "BOBDEVICE2";
    try (try w.server.devices.getOrPutValue(w.arena.allocator(), bob, json.emptyObject())).value_ptr.object.put(w.arena.allocator(), "BOBDEVICE2", try g.keys());
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    try f.connect();
    try f.send("org.example.ping", json.emptyObject());
    try testing.expect((try w.receive(t0))[0] == .decrypted);
    // Both are listed: the session is nobody's stranger.
    try testing.expectEqual(1, try entries(&w, .olm_sessions));
    try testing.expectEqual(0, try entries(&w, .strangers));
    try fillStrangers(&w, olm_channel.max_strangers - 1, t0 - 5000);
    // The server lists neither any more.
    w.server.devices.getPtr(bob).?.* = json.emptyObject();
    _ = try w.refresh(bob);
    try testing.expectEqual(olm_channel.max_strangers, try entries(&w, .strangers));
    try testing.expect(try w.memory.store().get(a, .strangers, try strangerNamed(&w, 0)) != null);
}
