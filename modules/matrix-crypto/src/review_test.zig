// SPDX-License-Identifier: MIT

//! What other members of a room and the server can try.

const std = @import("std");
const json = @import("json.zig");
const harness = @import("harness.zig");
const machine = @import("machine.zig");
const olm_channel = @import("olm_channel.zig");
const store = @import("store.zig");
const txn = @import("txn.zig");

const testing = std.testing;
const Value = std.json.Value;
const World = harness.World;
const Other = harness.Other;
const alice = harness.alice;
const bob = "@bob:example.org";
const t0 = harness.t0;
const room = "!room:example.org";
const everyone: machine.RoomSettings = .{ .history_visibility = .shared, .recipients = .all_devices };

/// What an honest client does before a message: prepare, send what is asked, again.
fn settle(w: *World, now_ms: i64, members: []const []const u8, settings: machine.RoomSettings) !machine.Prepared {
    const io = w.fixed.io();
    for (0..8) |_| {
        const p = try w.m.prepareRoom(w.a(), io, now_ms, room, members, settings);
        if (p.state != .send_outgoing) return p;
        for (try w.outgoing(now_ms)) |r| try harness.send(&w.server, &w.m, io, now_ms, r);
    }
    return error.NeverReady;
}

fn say(w: *World, now_ms: i64, id: []const u8, text: []const u8) !Value {
    const a = w.a();
    const content = try w.m.encrypt(a, now_ms, room, "m.room.message", try json.build(a, .{ .msgtype = "m.text", .body = text }));
    return harness.roomEvent(a, alice.user, room, id, content);
}

fn roomKeys(got: []const machine.ToDevice) usize {
    var n: usize = 0;
    for (got) |g| if (g == .room_key) {
        n += 1;
    };
    return n;
}

/// Bob's machine and Eve, a member who lists his curve25519 key as that of her own devices.
const Stolen = struct {
    w: World,
    b: Other,
    e: harness.Person,

    fn init(p: *Stolen, name: []const u8) !void {
        try p.w.init();
        errdefer p.w.deinit();
        try p.b.init(&p.w, bob, "BOBDEVICE");
        p.e = p.w.person(name, 70);
    }

    fn deinit(p: *Stolen) void {
        p.b.deinit();
        p.w.deinit();
    }

    /// The one-time key is one she knows the private half of.
    fn device(p: *Stolen, id: []const u8, seed: u8) !void {
        try p.e.device(id, seed, false);
        try p.e.deviceWith(id, seed, &p.b.m.identityKeys().curve25519);
        try p.e.oneTimeKey(id, seed);
    }

    /// Bob gets the key of a new room session and reads a message.
    fn bobReads(p: *Stolen, members: []const []const u8) !void {
        try p.w.m.discardRoomKey(room);
        try testing.expectEqual(.ready, (try settle(&p.w, t0, members, everyone)).state);
        const got = try p.b.sync();
        try testing.expectEqual(1, got.len);
        try testing.expectEqual(1, roomKeys(got));
        const d = try p.b.m.decrypt(p.w.a(), room, try say(&p.w, t0, "$1", "for bob"), .{});
        try testing.expectEqualStrings("for bob", json.string(json.get(d.event, "content").?, "body").?);
    }
};

test "a member who lists the curve25519 key of another user's device does not get in between" {
    // The store orders users by name, so one Eve is served before bob, one after him.
    for ([_][]const u8{ "@eve:example.org", "@aaa:example.org" }) |name| {
        // Both at once.
        {
            var p: Stolen = undefined;
            try p.init(name);
            defer p.deinit();
            try p.device("EVEDEV", 77);
            try p.bobReads(&.{ bob, name });
            try p.bobReads(&.{ bob, name });
        }
        // Eve has a session before we ever heard of bob.
        {
            var p: Stolen = undefined;
            try p.init(name);
            defer p.deinit();
            try p.device("EVEDEV", 77);
            try testing.expectEqual(.ready, (try settle(&p.w, t0, &.{name}, everyone)).state);
            try testing.expectEqual(1, try p.w.stored(.olm_sessions));
            try p.bobReads(&.{ bob, name });
            try testing.expectEqual(2, try p.w.stored(.olm_sessions));
        }
        // She makes more sessions than are kept with one device.
        {
            var p: Stolen = undefined;
            try p.init(name);
            defer p.deinit();
            try p.bobReads(&.{bob});
            for (0..olm_channel.max_sessions + 1) |i| try p.device(try p.w.a().print("EVEDEV{d}", .{i}), 77);
            for (0..olm_channel.max_sessions + 1) |i| try p.device(try p.w.a().print("EVE{d}", .{i}), @intCast(80 + i));
            try p.bobReads(&.{ bob, name });
            // Six ed25519 keys with a session each, five sessions with one that six devices use, and bob's.
            try testing.expectEqual(1 + 5 + 6, try p.w.stored(.olm_sessions));
        }
    }
}

test "a broken session is repaired whoever else claims the key of the device" {
    var p: Stolen = undefined;
    try p.init("@eve:example.org");
    defer p.deinit();
    const w = &p.w;
    const io = w.fixed.io();
    try p.device("EVEDEV", 77);
    try p.device("EVESECOND", 78);
    try w.m.trackUsers(&.{ bob, p.e.user });
    try w.pumpAll();
    // A session with Eve's device, just made.
    try testing.expectError(error.NoSession, w.m.sendToDevice(io, p.e.user, "EVEDEV", "m.x", json.emptyObject()));
    try w.pumpAll();
    try testing.expectEqual(1, try w.stored(.olm_sessions));
    const a = w.a();
    var texts: std.json.ObjectMap = .empty;
    const ours = try json.base64(a, 32, &w.m.identityKeys().curve25519);
    try texts.put(a, ours, try json.build(a, .{ .type = 1, .body = "AAAA" }));
    for ([_][]const u8{ bob, p.e.user }, [_]usize{ 1, 2 }) |sender, claims| {
        try w.server.deliver(alice.user, alice.device, try json.build(a, .{ .type = "m.room.encrypted", .sender = sender, .content = .{
            .algorithm = "m.olm.v1.curve25519-aes-sha2",
            .sender_key = try json.base64(a, 32, &p.b.m.identityKeys().curve25519),
            .ciphertext = Value{ .object = texts },
        } }));
        try testing.expect((try w.receive(t0))[0] == .undecryptable);
        // Bob's device gets a new session, and Eve's second one; with her first there is a young one.
        try testing.expectEqual(claims, try w.stored(.claims));
    }
}

test "of the one-time keys offered for one device three are looked at" {
    for ([_]usize{ 2, 3 }) |bad| {
        var w: World = undefined;
        try w.init();
        defer w.deinit();
        const a = w.a();
        const b = w.person(bob, 10);
        try b.device("D1", 20, false);
        try w.m.trackUsers(&.{bob});
        try w.pumpAll();
        try testing.expectError(error.NoSession, w.m.sendToDevice(w.fixed.io(), bob, "D1", "m.x", json.emptyObject()));
        const q = (try w.outgoing(t0))[0];
        try b.oneTimeKey("D1", 20);
        const good = try w.server.claim(q.body);
        const one = json.get(json.get(json.get(good, "one_time_keys").?, bob).?, "D1").?.object.values()[0];
        var keys: std.json.ObjectMap = .empty;
        try keys.put(a, "curve25519:AAAAAA", one); // another kind does not count
        for (0..bad) |i| {
            var v = try json.clone(a, one);
            try v.object.put(a, "key", .{ .string = try json.base64(a, 32, &@as([32]u8, @splat(@intCast(i + 1)))) });
            try keys.put(a, try a.print("signed_curve25519:BAD{d}", .{i}), v);
        }
        try keys.put(a, "signed_curve25519:GOOD", one);
        var answer: std.json.ObjectMap = .empty;
        try json.putNested(a, &answer, bob, "D1", .{ .object = keys });
        _ = try w.m.completed(a, w.fixed.io(), t0, &q.id, try json.build(a, .{ .one_time_keys = Value{ .object = answer } }));
        try testing.expectEqual(@as(usize, if (bad < 3) 1 else 0), try w.stored(.olm_sessions));
        try testing.expectEqual(@as(usize, if (bad < 3) 0 else 1), try w.stored(.claims)); // asked again
    }
}

test "what the user decided about a device outlives the server's list, and only for that key" {
    for ([_]machine.LocalTrust{ .blacklisted, .verified, .ignored }) |decision| {
        var w: World = undefined;
        try w.init();
        defer w.deinit();
        const b = w.person(bob, 10);
        try b.device("D", 20, false);
        try b.device("OTHER", 30, false);
        try w.m.trackUsers(&.{bob});
        try w.pumpAll();
        try w.m.setLocalTrust(bob, "D", decision);
        const Look = struct {
            fn f(x: *World) !machine.LocalTrust {
                _ = try x.refresh(bob);
                return (try x.m.device(x.a(), bob, "D")).?.local_trust;
            }
        };
        b.removeDevice("D");
        _ = try w.refresh(bob);
        try testing.expectEqual(null, try w.m.device(w.a(), bob, "D"));
        try testing.expectError(error.UnknownDevice, w.m.setLocalTrust(bob, "D", .unset));
        // Another key under the name is another device.
        try b.device("D", 21, false);
        try testing.expectEqual(.unset, try Look.f(&w));
        b.removeDevice("D");
        _ = try w.refresh(bob);
        w.m.deinit();
        try w.m.open(testing.allocator, w.fixed.io(), t0, w.memory.store(), alice);
        try b.device("D", 20, false);
        try testing.expectEqual(decision, try Look.f(&w));
        try testing.expectEqual(.unset, (try w.m.device(w.a(), bob, "OTHER")).?.local_trust);
        // Taken back, it does not come again.
        try w.m.setLocalTrust(bob, "D", .unset);
        try testing.expectEqual(0, try w.stored(.device_trust));
        b.removeDevice("D");
        _ = try w.refresh(bob);
        try b.device("D", 20, false);
        try testing.expectEqual(.unset, try Look.f(&w));
    }
}

// ---- mutated server answers ------------------------------------------------

fn nodes(v: Value) usize {
    var n: usize = 1;
    switch (v) {
        .array => |arr| for (arr.items) |e| {
            n += nodes(e);
        },
        .object => |o| for (o.values()) |e| {
            n += nodes(e);
        },
        else => {},
    }
    return n;
}

/// A copy of a JSON tree in which one node, chosen by `target`, is replaced by a
/// value of another kind.
const Mutator = struct {
    a: std.mem.Allocator,
    r: std.Random,
    target: usize,
    seen: usize = 0,

    fn replacement(m: *Mutator) !Value {
        const long = try m.a.alloc(u8, 400);
        @memset(long, 'a');
        return switch (m.r.uintLessThan(u8, 13)) {
            0 => .null,
            1 => .{ .bool = true },
            2 => .{ .bool = false },
            3 => .{ .integer = 0 },
            4 => .{ .integer = -1 },
            5 => .{ .integer = std.math.maxInt(i64) },
            6 => .{ .string = "" },
            7 => .{ .string = long },
            8 => .{ .array = .init(m.a) },
            9 => json.emptyObject(),
            10 => blk: {
                var arr: std.json.Array = .init(m.a);
                try arr.append(.null);
                break :blk .{ .array = arr };
            },
            11 => .{ .float = 1.5 },
            else => .{ .number_string = "1e400" },
        };
    }

    fn copy(m: *Mutator, v: Value) std.mem.Allocator.Error!Value {
        const here = m.seen;
        m.seen += 1;
        if (here == m.target) return m.replacement();
        return switch (v) {
            .array => |arr| blk: {
                var out: std.json.Array = .init(m.a);
                for (arr.items) |e| try out.append(try m.copy(e));
                break :blk .{ .array = out };
            },
            .object => |o| blk: {
                var out: std.json.ObjectMap = .empty;
                for (o.keys(), o.values()) |k, e| try out.put(m.a, k, try m.copy(e));
                break :blk .{ .object = out };
            },
            else => v,
        };
    }
};

fn mutated(a: std.mem.Allocator, r: std.Random, v: Value) !Value {
    var m: Mutator = .{ .a = a, .r = r, .target = r.uintLessThan(usize, nodes(v)) };
    return m.copy(v);
}

test "server answers with one node of another kind: no panic, and the store still reads" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    // Bob: an identity, one signed and one unsigned device. Alice's own identity too.
    const bp = w.person(bob, 10);
    try bp.publish();
    try bp.device("D1", 20, true);
    try bp.device("D2", 21, false);
    try bp.oneTimeKey("D1", 20);
    const ap = w.person(alice.user, 30);
    try ap.publish();
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const r = prng.random();
    var ran: usize = 0;
    for (0..40) |round| {
        try w.m.trackUsers(&.{ alice.user, bob });
        try w.sync(&.{ alice.user, bob }, &.{});
        // Questions about devices.
        for (try w.outgoing(t0)) |q| {
            if (q.kind == .keys_query) {
                const good = try w.server.query(alice.user, q.body);
                _ = w.m.completed(a, io, t0, &q.id, try mutated(a, r, good)) catch {};
                ran += 1;
            }
        }
        // Questions about one-time keys.
        w.m.sendToDevice(io, bob, "D1", "m.x", json.emptyObject()) catch {};
        for (try w.outgoing(t0)) |q| {
            if (q.kind == .keys_claim) {
                try bp.oneTimeKey("D1", 20);
                const good = try w.server.claim(q.body);
                _ = w.m.completed(a, io, t0, &q.id, try mutated(a, r, good)) catch {};
                ran += 1;
            }
        }
        // Upload answers and sync counters.
        for (try w.outgoing(t0)) |q| if (q.kind == .keys_upload) {
            const good = try json.build(a, .{ .one_time_key_counts = .{ .signed_curve25519 = 7 } });
            _ = w.m.completed(a, io, t0, &q.id, try mutated(a, r, good)) catch {};
        };
        const counts = try mutated(a, r, try json.build(a, .{ .signed_curve25519 = 3 }));
        _ = w.m.receiveSync(a, io, t0, .{ .one_time_keys = counts, .next_batch = "s" }) catch {};
        // Everything stored must still decode.
        errdefer std.debug.print("round {d}\n", .{round});
        _ = try w.m.devices(a, bob);
        _ = try w.m.identity(bob);
        _ = try w.m.identity(alice.user);
        _ = try w.m.prepareRoom(a, io, t0, room, &.{bob}, everyone);
        _ = try w.outgoing(t0);
    }
    try testing.expect(ran > 40);
}

test "room events with one node of another kind: no panic, never another text" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    var b: Other = undefined;
    try b.init(&w, bob, "BOBDEVICE");
    defer b.deinit();
    const a = w.a();
    try testing.expectEqual(.ready, (try settle(&w, t0, &.{bob}, everyone)).state);
    const good = try say(&w, t0, "$1", "the text");
    _ = try b.sync();
    var prng = std.Random.DefaultPrng.init(0xbeef);
    const r = prng.random();
    var decrypted: usize = 0;
    for (0..150) |_| {
        const bad = try mutated(a, r, good);
        const d = b.m.decrypt(a, room, bad, .{}) catch continue;
        decrypted += 1;
        try testing.expectEqualStrings("the text", json.string(json.get(d.event, "content").?, "body").?);
    }
    // The real one is read after all that, or was refused as a copy of one that was read.
    if (b.m.decrypt(a, room, good, .{})) |d| {
        try testing.expectEqualStrings("the text", json.string(json.get(d.event, "content").?, "body").?);
    } else |err| try testing.expectEqual(error.Replayed, err);
    try testing.expect(decrypted != 0 and decrypted != 150);
}

test "a session stays with the keys it began with, also while the device is not listed" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    var f: harness.Fake = undefined;
    try f.init(&w.server, w.fixed.io(), bob, "BOBDEVICE");
    try f.connect();
    try f.send("m.x", json.emptyObject());
    try testing.expect((try w.receive(t0))[0] == .decrypted);
    var text = try f.payload("m.x", json.emptyObject());
    _ = text.object.orderedRemove("sender_device_keys");
    try w.server.deliver(alice.user, alice.device, try f.seal(try json.text(a, text)));
    try testing.expect((try w.receive(t0))[0] == .decrypted);
    try text.object.put(a, "keys", try json.build(a, .{ .ed25519 = try json.base64(a, 32, &@as([32]u8, @splat(7))) }));
    try w.server.deliver(alice.user, alice.device, try f.seal(try json.text(a, text)));
    try testing.expectEqual(.misattributed, (try w.receive(t0))[0].ignored.why);
    try testing.expectEqual(1, try w.stored(.olm_sessions));
}

test "a step sees what it wrote between what was stored, in order" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    var t: txn.Txn = undefined;
    t.begin(&w.m);
    for ([_][]const u8{ "p1", "p3", "p5", "q" }) |k| try t.putBytes(.meta, k, "old");
    try t.commit(.durable);
    t.end();
    t.begin(&w.m);
    defer t.end();
    for ([_][]const u8{ "p4", "p0", "p3", "q0" }) |k| try t.putBytes(.meta, k, "new");
    try t.delete(.meta, "p5");
    const got = try t.scan(.meta, "p");
    for ([_][]const u8{ "p0", "p1", "p3", "p4" }, [_][]const u8{ "new", "old", "new", "new" }, got) |k, v, e| {
        try testing.expectEqualStrings(k, e.key);
        try testing.expectEqualStrings(v, e.value);
    }
}

test "a store with a count that this module did not write is refused" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const gpa = testing.allocator;
    const t = &w.memory.tables[@backingInt(store.Table.meta)];
    const e = for (t.items) |*e| {
        if (std.mem.eql(u8, e.key, "generation")) break e;
    } else unreachable;
    const good = try gpa.dupe(u8, e.value);
    defer gpa.free(good);
    for ([_][]const u8{ "", good[0..7], try w.a().print("{s}\x00", .{good}) }) |n| {
        var damaged: store.MemoryStore = .init(gpa);
        defer damaged.deinit();
        try damaged.store().commit(.{ .table = .meta, .key = "generation", .value = null }, &.{.{ .table = .meta, .key = "generation", .value = n }}, .durable);
        var m: machine.Machine = undefined;
        try testing.expectError(error.CorruptStore, m.open(gpa, w.fixed.io(), t0, damaged.store(), alice));
    }
    for ([_]u64{ 0, 1 << 47, std.math.maxInt(u64), (1 << 47) - 2 }) |n| {
        std.mem.writeInt(u64, @constCast(e.value)[0..8], n, .little);
        var m: machine.Machine = undefined;
        const r = m.open(gpa, w.fixed.io(), t0, w.memory.store(), alice);
        if (n == 0 or n >= 1 << 47) {
            try testing.expectError(error.CorruptStore, r);
        } else {
            try r;
            m.deinit();
        }
    }
    @memcpy(@constCast(e.value), good);
}
