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
