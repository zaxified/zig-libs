// SPDX-License-Identifier: MIT

//! Independent review of matrix-crypto: each test states what a correct machine
//! does and is RED when the machine does something else. A test named
//! "defect:" is a proof of a finding; a test named "clean:" pins down a path
//! the review attacked without success.

const std = @import("std");
const json = @import("json.zig");
const harness = @import("harness.zig");
const machine = @import("machine.zig");
const request = @import("request.zig");
const store = @import("store.zig");
const txn = @import("txn.zig");

const testing = std.testing;
const Value = std.json.Value;
const World = harness.World;
const Other = harness.Other;
const alice = harness.alice;
const bob = "@bob:example.org";
const carol = "@carol:example.org";
const eve = "@eve:example.org";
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

test "clean: control for the next test: without Eve's device Bob reads the room key" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    var b: Other = undefined;
    try b.init(&w, bob, "BOBDEVICE");
    defer b.deinit();
    try testing.expectEqual(.ready, (try settle(&w, t0, &.{bob}, everyone)).state);
    try testing.expectEqual(1, roomKeys(try b.sync()));
}

test "defect: a member who lists the curve25519 key of another user's device takes over that device's Olm session" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    var b: Other = undefined;
    try b.init(&w, bob, "BOBDEVICE");
    defer b.deinit();
    // Eve (any member of the room) lists a device whose curve25519 key is Bob's,
    // with her own ed25519 key and a one-time key she holds the secret of.
    const e = w.person(eve, 70);
    try e.device("EVEDEV", 77, false);
    try e.deviceWith("EVEDEV", 77, &b.m.identityKeys().curve25519);
    try e.oneTimeKey("EVEDEV", 77);

    const p = try settle(&w, t0, &.{ bob, eve }, everyone);
    try testing.expectEqual(.ready, p.state);
    // Bob must be able to read the room key we wrote for him.
    const got = try b.sync();
    try testing.expectEqual(1, got.len);
    // Seen in the run: `.undecryptable`, the pre-key message names a one-time key of Eve's.
    errdefer std.debug.print("Bob got: {t}\n", .{got[0]});
    try testing.expectEqual(1, roomKeys(got));
    _ = try say(&w, t0, "$1", "x");
}

test "defect: the server drops a device and lists it again: the local decision about it is gone" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    var b: Other = undefined;
    try b.init(&w, bob, "BOBDEVICE");
    defer b.deinit();
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    try w.m.setLocalTrust(bob, "BOBDEVICE", .blacklisted);
    try testing.expectEqual(.blacklisted, (try w.m.device(w.a(), bob, "BOBDEVICE")).?.local_trust);

    const listed = w.server.devices.getPtr(bob).?.object.get("BOBDEVICE").?;
    _ = w.server.devices.getPtr(bob).?.object.orderedRemove("BOBDEVICE");
    _ = try w.refresh(bob);
    try testing.expectEqual(null, try w.m.device(w.a(), bob, "BOBDEVICE"));
    try w.server.devices.getPtr(bob).?.object.put(w.a(), "BOBDEVICE", listed);
    _ = try w.refresh(bob);
    try testing.expectEqual(.blacklisted, (try w.m.device(w.a(), bob, "BOBDEVICE")).?.local_trust);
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

test "clean: server answers with one node of another kind: no panic, and the store still reads" {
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
    for (0..150) |round| {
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
        const p = try w.m.prepareRoom(a, io, t0, room, &.{bob}, everyone);
        _ = p;
        for (try w.outgoing(t0)) |q| _ = q;
    }
    try testing.expect(ran > 100);
}

test "clean: room events with one node of another kind: no panic, never another text" {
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
    for (0..400) |_| {
        const bad = try mutated(a, r, good);
        const d = b.m.decrypt(a, room, bad, .{}) catch continue;
        decrypted += 1;
        try testing.expectEqualStrings("the text", json.string(json.get(d.event, "content").?, "body").?);
    }
    // The real one is read after all that, or was refused as a copy of one that was read.
    if (b.m.decrypt(a, room, good, .{})) |d| {
        try testing.expectEqualStrings("the text", json.string(json.get(d.event, "content").?, "body").?);
    } else |err| try testing.expectEqual(error.Replayed, err);
    try testing.expect(decrypted >= 0);
}

test "defect: strangers who use the fallback key make as many Olm sessions as they like" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    // 50 one-time keys, then the fallback key, which the server hands out again and again.
    _ = try w.m.receiveSync(a, w.fixed.io(), t0, .{ .unused_fallback_keys = &.{}, .next_batch = "s" });
    try w.pumpAll();
    const senders = 60;
    for (0..senders) |i| {
        var f: harness.Fake = undefined;
        try f.init(&w.server, w.fixed.io(), try a.print("@stranger{d}:other.example", .{i}), "DEV");
        try f.connect();
        try f.send("org.example.ping", try json.build(a, .{ .n = 1 }));
        const got = try w.receive(t0);
        try testing.expect(got[0] == .decrypted);
    }
    // A bound on what strangers can make us keep: any bound below `senders` would do.
    try testing.expect(try w.stored(.olm_sessions) < senders);
}
