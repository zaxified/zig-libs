// SPDX-License-Identifier: MIT

//! Room keys and secrets between the devices of our user: with
//! matrix-sdk-crypto, with devices that may not have them, and with one that lies.

const std = @import("std");
const matrix_json = @import("matrix-json");
const megolm = @import("megolm");
const olm = @import("olm");
const gossip = @import("gossip.zig");
const harness = @import("harness.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const root_request = @import("request.zig");
const room_test = @import("room_test.zig");

const testing = std.testing;
const Value = std.json.Value;
const World = harness.World;
const Other = harness.Other;
const Fake = harness.Fake;
const Member = room_test.Member;
const set = room_test.set;
const alice = harness.alice;
const bob = "@bob:example.org";
const t0 = harness.t0;
const room = "!room:example.org";
const everyone: machine.RoomSettings = .{ .history_visibility = .shared, .recipients = .all_devices };
pub const backup_key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

pub fn own(person: harness.Person) machine.CrossSigningKeys {
    return .{ .master = @splat(person.keys), .self_signing = @splat(person.keys + 1), .user_signing = @splat(person.keys + 2) };
}

pub fn prepare(w: *World, m: *machine.Machine, members: []const []const u8) !void {
    for (0..6) |_| {
        const r = try m.prepareRoom(w.a(), w.fixed.io(), t0, room, members, everyone);
        if (r.state == .ready) return;
        _ = try harness.pump(&w.server, m, w.fixed.io(), t0);
    }
    return error.NotReady;
}

pub fn say(w: *World, m: *machine.Machine, id: []const u8, text: []const u8) !Value {
    const a = w.a();
    const content = try m.encrypt(a, t0, room, "m.room.message", try json.build(a, .{ .msgtype = "m.text", .body = text }));
    return harness.roomEvent(a, m.user_id, room, id, content);
}

pub fn expectBody(want: []const u8, d: machine.Machine.Decrypted) !void {
    try testing.expectEqualStrings(want, json.string(json.get(d.event, "content").?, "body").?);
}

/// What became of the requests in `events`, the rest left out.
fn answers(w: *World, events: []const machine.ToDevice) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (events) |e| switch (e) {
        .request => |r| try out.print(w.a(), "{s} {s} {s}\n", .{ r.device, switch (r.what) {
            .secret => |name| name,
            .room_key => |k| k.room,
        }, @tagName(r.answer) }),
        .plaintext => {},
        else => return error.Unexpected,
    };
    return out.items;
}

test "matrix-sdk-crypto gets keys and secrets from us, and we from it" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    var peer: harness.Peer = try .init(a, "gossip", @embedFile("testdata/gossip.jsonl"));
    const second: harness.Sdk = try .gossiping(&peer, &w.server, "second", alice.user, "SDKDEVICE");
    _ = try second.pump();
    _ = try w.refresh(alice.user);
    try w.m.bootstrapCrossSigning(io, .missing);
    try w.pumpAll();
    try w.m.setSecret(io, "m.megolm_backup.v1", backup_key);
    try w.m.verifyDevice(io, "SDKDEVICE", &(try w.m.device(a, alice.user, "SDKDEVICE")).?.ed25519);
    try w.pumpAll();
    _ = try second.sync(&.{alice.user});
    _ = try second.pump();
    const trust_us = .{ .op = "local_trust", .m = "second", .user = alice.user, .device = alice.device, .trust = "verified" };
    const distrust_us = .{ .op = "local_trust", .m = "second", .user = alice.user, .device = alice.device, .trust = "blacklisted" };
    _ = try peer.call(trust_us);

    // It asks for all secrets. There is no session yet, so they wait for one.
    try testing.expect((try peer.call(.{ .op = "request_secrets", .m = "second" })).bool);
    _ = try second.pump();
    const asked = try w.receive(t0);
    try testing.expectEqual(4, asked.len);
    for (asked) |e| {
        try testing.expectEqualStrings("SDKDEVICE", e.request.device);
        try testing.expectEqual(.waiting, e.request.answer);
    }
    try testing.expectEqual(4, try w.stored(.gossip));
    try w.pumpAll();
    try testing.expectEqual(0, try w.stored(.gossip));
    _ = try second.sync(&.{});
    var keys: machine.CrossSigningKeys = .{};
    defer keys.wipe();
    try w.m.exportCrossSigning(&keys);
    const got = try peer.call(.{ .op = "export_cross_signing", .m = "second" });
    for ([_][]const u8{ "master", "self_signing", "user_signing" }, [_]*const ?[32]u8{ &keys.master, &keys.self_signing, &keys.user_signing }) |name, seed|
        try testing.expectEqual(seed.*.?, json.key(got, name).?);
    // It takes back what it has; that is no request.
    _ = try second.pump();
    try testing.expectEqualStrings("", try answers(&w, try w.receive(t0)));

    // A message it has no key for: it asks, and reads it then.
    try w.m.setLocalTrust(alice.user, "SDKDEVICE", .blacklisted);
    try prepare(&w, &w.m, &.{alice.user});
    const ours = try say(&w, &w.m, "$ours", "from us");
    try w.m.setLocalTrust(alice.user, "SDKDEVICE", .unset);
    _ = try second.sync(&.{});
    try testing.expectError(error.Refused, peer.call(.{ .op = "decrypt", .m = "second", .room = room, .event = ours, .require = "untrusted" }));
    _ = try second.pump();
    try testing.expectEqualStrings("SDKDEVICE !room:example.org sent\n", try answers(&w, try w.receive(t0)));
    try w.pumpAll();
    _ = try second.sync(&.{});
    const read = try peer.call(.{ .op = "decrypt", .m = "second", .room = room, .event = ours, .require = "untrusted" });
    try testing.expectEqualStrings("from us", json.string(json.get(json.get(read, "event").?, "content").?, "body").?);
    _ = try second.pump();
    _ = try w.receive(t0);

    // The other way round.
    const there = "!there:example.org";
    _ = try peer.call(distrust_us);
    for ((try peer.call(.{ .op = "share", .m = "second", .room = there, .users = try harness.strings(a, &.{alice.user}), .strategy = "all" })).array.items) |r| try second.send(r);
    const theirs = try second.say(there, "$theirs", try json.build(a, .{ .msgtype = "m.text", .body = "from it" }));
    _ = try peer.call(trust_us);
    _ = try w.receive(t0);
    try testing.expectError(error.MissingRoomKey, w.m.decrypt(a, there, theirs, .{}));
    try w.m.requestRoomKey(io, t0, there, theirs, false);
    try w.pumpAll();
    _ = try second.sync(&.{});
    _ = try second.pump();
    const events = try w.receive(t0);
    const key = events[events.len - 1].room_key;
    try testing.expectEqual(.forwarded, key.source);
    try testing.expectEqual(null, key.sender);
    try testing.expect(key.new);
    const d = try w.m.decrypt(a, there, theirs, .{});
    try expectBody("from it", d);
    try testing.expectEqual(.unknown_device, d.trust);
    try testing.expectEqual(0, try w.stored(.gossip));

    // It starts over, and we get the new private keys from it.
    const r = try peer.call(.{ .op = "bootstrap", .m = "second", .reset = true });
    _ = try w.server.answer(alice.user, "SDKDEVICE", "signing_keys_upload", json.get(r, "signing_keys").?);
    _ = try w.server.answer(alice.user, "SDKDEVICE", "signatures", json.get(r, "signatures").?);
    const signed = try peer.call(.{ .op = "verify_device", .m = "second", .user = alice.user, .device = alice.device });
    _ = try w.server.answer(alice.user, "SDKDEVICE", "signatures", json.get(signed, "body").?);
    _ = try second.sync(&.{alice.user});
    _ = try second.pump();
    try w.sync(&.{alice.user}, &.{});
    try w.pumpAll();
    try testing.expect(!(try w.m.crossSigningStatus()).master);
    try w.m.verifyUser(io, alice.user, &(try w.m.identity(alice.user)).?.master_key);
    try w.m.requestMissingSecrets(io, t0, false);
    try testing.expectEqual(3, try w.stored(.gossip)); // the backup key is here
    try w.pumpAll();
    _ = try second.sync(&.{});
    _ = try second.pump();
    var names: usize = 0;
    for (try w.receive(t0)) |e| switch (e) {
        .secret => names += 1,
        .plaintext => {},
        else => return error.Unexpected,
    };
    try testing.expectEqual(3, names);
    try testing.expect((try w.m.crossSigningStatus()).complete());
    try testing.expectEqual(0, try w.stored(.gossip));
    try peer.finish();
}

/// Alice with an identity that the device under test has the keys of, and her
/// second device, another machine, which nobody verified.
pub const Two = struct {
    w: World,
    b: Other,

    pub fn init(p: *Two) !void {
        try p.w.init();
        errdefer p.w.deinit();
        try p.b.init(&p.w, alice.user, "SECOND");
        errdefer p.b.deinit();
        const me = p.w.person(alice.user, 50);
        try me.publish();
        _ = try p.w.refresh(alice.user);
        try p.w.m.importCrossSigning(p.w.fixed.io(), &own(me));
        try p.w.pumpAll();
        try p.listed();
        try p.b.m.verifyUser(p.w.fixed.io(), alice.user, &me.master().public());
        try p.pumpOther();
    }

    pub fn deinit(p: *Two) void {
        p.b.deinit();
        p.w.deinit();
    }

    pub fn pumpOther(p: *Two) !void {
        _ = try harness.pump(&p.w.server, &p.b.m, p.w.fixed.io(), t0);
    }

    /// Every device of alice hears that her devices changed.
    pub fn listed(p: *Two) !void {
        _ = try p.w.refresh(alice.user);
        try p.w.pumpAll();
        _ = try p.b.m.receiveSync(p.w.a(), p.w.fixed.io(), t0, .{ .devices_changed = &.{alice.user}, .next_batch = "s" });
        try p.pumpOther();
    }

    /// The names of the secrets that came to the second device.
    pub fn secrets(p: *Two) ![]const u8 {
        var out: std.ArrayList(u8) = .empty;
        for (try p.b.sync()) |e| switch (e) {
            .secret => |name| try out.print(p.w.a(), "{s} ", .{name}),
            .plaintext => {}, // its own requests
            else => return error.Unexpected,
        };
        return out.items;
    }

    pub fn verifySecond(p: *Two) !void {
        try p.w.m.verifyDevice(p.w.fixed.io(), "SECOND", &p.b.m.account.ed25519Key());
        try p.w.pumpAll();
    }
};

test "a device gets what it asks for when our verified identity has signed it, not before" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const io = w.fixed.io();
    try p.b.m.requestMissingSecrets(io, t0, false);
    try p.b.m.requestMissingSecrets(io, t0, false); // asked already
    try p.pumpOther();
    const refused = "SECOND m.cross_signing.master unverified_device\nSECOND m.cross_signing.self_signing unverified_device\n" ++
        "SECOND m.cross_signing.user_signing unverified_device\nSECOND m.megolm_backup.v1 unverified_device\n";
    try testing.expectEqualStrings(refused, try answers(w, try w.receive(t0)));
    try testing.expectEqual(4, try w.stored(.gossip));
    try testing.expectEqual(0, (try w.outgoing(t0)).len);
    // What our user said of it here alone is not enough for secrets.
    try w.m.setLocalTrust(alice.user, "SECOND", .verified);
    try p.b.m.requestMissingSecrets(io, t0, true);
    try p.pumpOther();
    try testing.expectEqualStrings(refused, try answers(w, try w.receive(t0)));
    try testing.expectEqual(4, try w.stored(.gossip)); // the old ones were taken back
    _ = try w.refresh(alice.user);
    try testing.expectEqual(0, (try w.outgoing(t0)).len);
    // Not forgotten in a restart, and answered when our user verifies the device.
    w.m.deinit();
    try w.m.open(testing.allocator, io, t0, w.memory.store(), alice);
    try p.verifySecond();
    try testing.expectEqual(0, try w.stored(.gossip));
    try testing.expectEqualStrings("m.cross_signing.master m.cross_signing.self_signing m.cross_signing.user_signing ", try p.secrets());
    try testing.expect((try p.b.m.crossSigningStatus()).complete());
    var keys: machine.CrossSigningKeys = .{};
    try p.b.m.exportCrossSigning(&keys);
    try testing.expectEqual(own(w.person(alice.user, 50)), keys);
    // It asks for the backup key only now; we have it and answer at once.
    try w.m.setSecret(io, "m.megolm_backup.v1", backup_key);
    try p.b.m.requestMissingSecrets(io, t0, true);
    try p.pumpOther();
    try testing.expectEqualStrings("SECOND m.megolm_backup.v1 sent\n", try answers(w, try w.receive(t0)));
    try w.pumpAll();
    try testing.expectEqualStrings("m.megolm_backup.v1 ", try p.secrets());
    try testing.expectEqualStrings(backup_key, (try p.b.m.secret(w.a(), "m.megolm_backup.v1")).?);
    try p.pumpOther();
    try testing.expectEqualStrings("", try answers(w, try w.receive(t0)));
}

test "two answers in one sync" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const a = w.a();
    try p.verifySecond();
    try p.b.m.requestMissingSecrets(w.fixed.io(), t0, false);
    try p.pumpOther();
    _ = try w.receive(t0);
    try w.pumpAll(); // a session, and the answers
    try testing.expectEqual(3, std.mem.count(u8, try p.secrets(), " "));
    const asked = [_]Value{
        try request(a, "SECOND", "r1", .{ .secret = "m.cross_signing.master" }),
        try request(a, "SECOND", "r2", .{ .secret = "m.cross_signing.self_signing" }),
    };
    for ((try w.m.receiveSync(a, w.fixed.io(), t0, .{ .to_device = &asked, .next_batch = "s" })).to_device) |e| try testing.expectEqual(.sent, e.request.answer);
    try w.pumpAll();
    const got = try p.b.sync();
    try testing.expectEqual(2, got.len);
    for (got) |e| try testing.expectEqual(.not_requested, e.ignored.why); // they can be read, but nobody asked
}

test "secrets of the client's own making" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    const long = try a.alloc(u8, gossip.max_secret_length + 1);
    @memset(long, 'x');
    try testing.expectEqual(null, try w.m.secret(a, "x"));
    try w.m.setSecret(io, "x", long[1..]);
    try testing.expectEqualStrings(long[1..], (try w.m.secret(a, "x")).?);
    try w.m.setSecret(io, "x", null);
    try testing.expectEqual(null, try w.m.secret(a, "x"));
    for ([_][2][]const u8{
        .{ "x", long },                           .{ "x", "\xff" },
        .{ "", "s" },                             .{ long[0..256], "s" },
        .{ "m.cross_signing.master", "s" },       .{ "m.cross_signing.self_signing", "s" },
        .{ "m.cross_signing.user_signing", "s" },
    }) |c| try testing.expectError(error.InvalidSecret, w.m.setSecret(io, c[0], c[1]));
    try w.m.setSecret(io, long[0..255], "s");
    // Ours are found under their names, and only while they are our identity's.
    try testing.expectEqual(null, try w.m.secret(a, "m.cross_signing.master"));
    const me = w.person(alice.user, 50);
    try me.publish();
    _ = try w.refresh(alice.user);
    try w.m.importCrossSigning(io, &own(me));
    const seed: [32]u8 = @splat(50);
    try testing.expectEqualStrings(&matrix_json.signing.encodeBase64(32, &seed), (try w.m.secret(a, "m.cross_signing.master")).?);
    // What was found elsewhere is not asked for any longer.
    try w.m.requestMissingSecrets(io, t0, false);
    try testing.expectEqual(1, try w.stored(.gossip));
    try w.m.setSecret(io, "m.megolm_backup.v1", backup_key);
    try testing.expectEqual(0, try w.stored(.gossip));
}

/// A request as a device would send it.
pub fn request(a: std.mem.Allocator, device: []const u8, id: []const u8, what: gossip.What) !Value {
    return switch (what) {
        .secret => |name| json.build(a, .{ .type = "m.secret.request", .sender = alice.user, .content = .{
            .action = "request",
            .name = name,
            .request_id = id,
            .requesting_device_id = device,
        } }),
        .room_key => |k| json.build(a, .{ .type = "m.room_key_request", .sender = alice.user, .content = .{
            .action = "request",
            .body = .{ .algorithm = "m.megolm.v1.aes-sha2", .room_id = k.room, .session_id = k.session_id, .sender_key = "deprecated" },
            .request_id = id,
            .requesting_device_id = device,
        } }),
    };
}

fn ask(w: *World, event: Value) !machine.ToDevice {
    return (try w.m.receiveSync(w.a(), w.fixed.io(), t0, .{ .to_device = &.{event}, .next_batch = "s" })).to_device[0];
}

test "requests that are none, that nobody answers, and that are too many" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const a = w.a();
    const good = try request(a, "SECOND", "r1", .{ .secret = "m.cross_signing.master" });
    const key = try request(a, "SECOND", "r1", .{ .room_key = .{ .room = room, .session_id = "S" } });
    const long = try a.alloc(u8, 256);
    @memset(long, 'x');
    const Case = struct { Value, []const []const u8, ?Value };
    for ([_]Case{
        .{ good, &.{"type"}, .{ .string = "m.secret.demand" } },
        .{ good, &.{"sender"}, .{ .string = bob } },
        .{ good, &.{ "content", "requesting_device_id" }, .{ .string = alice.device } }, // our own comes back to us
        .{ good, &.{ "content", "requesting_device_id" }, .{ .string = long } },
        .{ good, &.{ "content", "requesting_device_id" }, null },
        .{ good, &.{ "content", "request_id" }, .{ .string = long } },
        .{ good, &.{ "content", "request_id" }, null },
        .{ good, &.{ "content", "action" }, .{ .string = "demand" } },
        .{ good, &.{ "content", "action" }, null },
        .{ good, &.{ "content", "name" }, .{ .string = long } },
        .{ good, &.{ "content", "name" }, null },
        .{ key, &.{ "content", "body" }, null },
        .{ key, &.{ "content", "body", "algorithm" }, .{ .string = "m.olm.v1.curve25519-aes-sha2" } },
        .{ key, &.{ "content", "body", "algorithm" }, null },
        .{ key, &.{ "content", "body", "room_id" }, .{ .string = "room" } },
        .{ key, &.{ "content", "body", "room_id" }, null },
        .{ key, &.{ "content", "body", "session_id" }, .{ .string = "" } },
        .{ key, &.{ "content", "body", "session_id" }, null },
    }) |c| try testing.expect(try ask(w, try set(a, c[0], c[1], c[2])) == .plaintext);
    try testing.expectEqual(0, try w.stored(.gossip));
    // One character less, and they are.
    for ([_]Case{
        .{ good, &.{ "content", "requesting_device_id" }, .{ .string = long[1..] } },
        .{ good, &.{ "content", "request_id" }, .{ .string = long[1..] } },
        .{ good, &.{ "content", "name" }, .{ .string = long[1..] } },
    }) |c| {
        const e = try set(a, c[0], c[1], c[2]);
        const want: gossip.Asked.Answer = if (std.mem.eql(u8, c[1][1], "requesting_device_id")) .waiting else .unverified_device;
        try testing.expectEqual(want, (try ask(w, e)).request.answer);
        try testing.expectEqual(1, try w.stored(.gossip));
        _ = try ask(w, try set(a, e, &.{ "content", "action" }, .{ .string = "request_cancellation" }));
        try testing.expectEqual(0, try w.stored(.gossip));
    }
    try w.pumpAll();
    try testing.expectEqual(.unverified_device, (try ask(w, good)).request.answer);
    // Another one with the same id takes its place; only its sender's device takes it back.
    const asked = (try ask(w, key)).request;
    try testing.expectEqual(.unverified_device, asked.answer);
    try testing.expectEqualStrings("S", asked.what.room_key.session_id);
    try testing.expectEqual(1, try w.stored(.gossip));
    const back = try set(a, key, &.{ "content", "action" }, .{ .string = "request_cancellation" });
    for ([_]Value{
        try set(a, back, &.{ "content", "requesting_device_id" }, .{ .string = "OTHER" }),
        try set(a, back, &.{ "content", "request_id" }, .{ .string = "r2" }),
        try set(a, back, &.{"sender"}, .{ .string = bob }),
    }) |e| _ = try ask(w, e);
    try testing.expectEqual(1, try w.stored(.gossip));
    try testing.expect(try ask(w, try set(a, back, &.{ "content", "body" }, null)) == .plaintext);
    try testing.expectEqual(0, try w.stored(.gossip));

    // Verified, but: not here, or switched off.
    try p.verifySecond();
    try testing.expectEqual(.missing, (try ask(w, key)).request.answer);
    try testing.expectEqual(.missing, (try ask(w, try set(a, good, &.{ "content", "name" }, .{ .string = "m.other" }))).request.answer);
    try w.m.setLocalTrust(alice.user, "SECOND", .blacklisted);
    try testing.expectEqual(.blacklisted, (try ask(w, good)).request.answer);
    try testing.expectEqual(.blacklisted, (try ask(w, key)).request.answer);
    try testing.expectEqual(0, try w.stored(.gossip));
    try w.m.setLocalTrust(alice.user, "SECOND", .unset);
    w.m.answer_secret_requests = false;
    try testing.expectEqual(.switched_off, (try ask(w, good)).request.answer);
    try testing.expectEqual(.missing, (try ask(w, key)).request.answer);
    w.m.answer_secret_requests = true;
    w.m.answer_key_requests = false;
    try testing.expectEqual(.switched_off, (try ask(w, key)).request.answer);
    try testing.expectEqual(.waiting, (try ask(w, good)).request.answer);
    try testing.expectEqual(1, try w.stored(.gossip));
    // Asked again with the same id and answered at once: nothing waits any more.
    try testing.expectEqual(.switched_off, (try ask(w, key)).request.answer);
    try testing.expectEqual(0, try w.stored(.gossip));
    _ = try ask(w, good);
    try w.pumpAll();
    try testing.expectEqual(0, try w.stored(.gossip));
    try testing.expectEqual(.sent, (try ask(w, good)).request.answer);

    // A device without Olm keys cannot be answered.
    const me = w.person(alice.user, 50);
    const ssk = me.selfSigning();
    for ([_][]const u8{ "PLAIN", "NOCURVE" }) |id| {
        const olm_key = id.len == "NOCURVE".len;
        const k: harness.Key = .init(61);
        var plain = try harness.deviceKeys(a, alice.user, id, 61, &.{if (olm_key) "m.olm.v1.curve25519-aes-sha2" else "m.megolm.v1.aes-sha2"});
        if (olm_key) {
            _ = plain.object.getPtr("keys").?.object.orderedRemove("curve25519:NOCURVE");
            _ = plain.object.orderedRemove("signatures");
            try matrix_json.sign(a, &plain, alice.user, "ed25519:NOCURVE", &k);
        }
        try matrix_json.sign(a, &plain, alice.user, try harness.keyName(a, &ssk), &ssk);
        try w.server.devices.getPtr(alice.user).?.object.put(a, id, plain);
        try w.sync(&.{alice.user}, &.{});
        try w.pumpAll();
        try w.pumpAll();
        try testing.expectEqual(.missing, (try ask(w, try set(a, good, &.{ "content", "requesting_device_id" }, .{ .string = id }))).request.answer);
    }

    // So many of one device, and of all.
    try me.device("D0", 62, false);
    try w.sync(&.{alice.user}, &.{});
    try w.pumpAll();
    for (0..gossip.max_waiting_per_device) |i|
        try testing.expectEqual(.unverified_device, (try ask(w, try request(a, "D0", try a.print("{d}", .{i}), .{ .secret = "m.x" }))).request.answer);
    try testing.expectEqual(.too_many, (try ask(w, try request(a, "D0", "more", .{ .secret = "m.x" }))).request.answer);
    try testing.expectEqual(.unverified_device, (try ask(w, try request(a, "D0", "7", .{ .secret = "m.y" }))).request.answer);
    for (1..8) |d| for (0..gossip.max_waiting_per_device) |i| {
        _ = try ask(w, try request(a, try a.print("X{d}", .{d}), try a.print("{d}", .{i}), .{ .secret = "m.x" }));
    };
    try testing.expectEqual(gossip.max_waiting, try w.stored(.gossip));
    try testing.expectEqual(.too_many, (try ask(w, try request(a, "X8", "1", .{ .secret = "m.x" }))).request.answer);
    try testing.expectEqual(gossip.max_waiting, try w.stored(.gossip));
    // The server does not know seven of those devices.
    try w.pumpAll();
    try testing.expectEqual(gossip.max_waiting_per_device, try w.stored(.gossip));
}

test "a request of a device that is not listed yet waits for the list" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const a = w.a();
    const io = w.fixed.io();
    const me = w.person(alice.user, 50);
    const b = w.person(bob, 10);
    try b.device("BOBDEVICE", 20, false);
    try b.oneTimeKey("BOBDEVICE", 20);
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    try testing.expectError(error.NoSession, w.m.sendToDevice(io, bob, "BOBDEVICE", "m.x", json.emptyObject()));
    const claim = (try w.outgoing(t0))[0];
    try testing.expectEqual(.keys_claim, claim.kind);
    // The list is on its way already, without the device.
    try w.sync(&.{alice.user}, &.{});
    const early = for (try w.outgoing(t0)) |r| {
        if (r.kind == .keys_query) break r;
    } else unreachable;
    const answer = try w.server.query(alice.user, early.body);
    var f: Fake = undefined;
    try f.init(&w.server, io, alice.user, "NEW");
    try me.signDevice("NEW");
    const stock = (try w.server.one_time.getOrPutValue(a, "@alice:example.org NEW", json.emptyObject())).value_ptr;
    var one = try json.build(a, .{ .key = try json.base64(a, 32, &std.crypto.dh.X25519.recoverPublicKey(@splat(9))) });
    try matrix_json.sign(a, &one, alice.user, "ed25519:NEW", &f.account);
    try stock.object.put(a, "signed_curve25519:AAAAAQ", one);
    try testing.expectEqual(.waiting, (try ask(w, try request(a, "NEW", "1", .{ .secret = "m.cross_signing.master" }))).request.answer);
    _ = try w.m.completed(a, io, t0, &early.id, answer);
    try testing.expectEqual(1, try w.stored(.gossip));
    // A session with somebody else says nothing of the device either.
    _ = try w.m.completed(a, io, t0, &claim.id, try w.server.claim(claim.body));
    try testing.expectEqual(1, try w.stored(.gossip));
    try w.pumpAll(); // the list, a session, the answer
    try testing.expectEqual(0, try w.stored(.gossip));
    const got = try w.server.take(alice.user, "NEW");
    try testing.expectEqual(1, got.len);
    try testing.expectEqualStrings("m.room.encrypted", json.string(got[0], "type").?);
}

/// The content of `m.forwarded_room_key` for the session of `m` as it is now.
pub fn forwardedKey(m: *Member) !Value {
    const a = m.f.s.arena;
    var k: megolm.SessionKey = undefined;
    try m.out.sessionKey(&k);
    return json.build(a, .{
        .algorithm = "m.megolm.v1.aes-sha2",
        .room_id = room,
        .session_id = try m.sessionId(),
        .session_key = try k.inner.toBase64(a),
        .sender_key = try json.base64(a, 32, &m.f.account.curve25519Key()),
        .sender_claimed_ed25519_key = try json.base64(a, 32, &m.f.account.ed25519Key()),
        .forwarding_curve25519_key_chain = Value{ .array = .init(a) },
    });
}

/// Alice with a verified device SECOND whose messages the test writes, and bob,
/// whose key she does not have.
pub const Asking = struct {
    w: World,
    second: Fake,
    b: Member,
    other: Member,

    pub fn init(p: *Asking) !void {
        const w = &p.w;
        const io = w.fixed.io();
        try w.init();
        errdefer w.deinit();
        const me = w.person(alice.user, 50);
        try me.publish();
        try p.second.init(&w.server, io, alice.user, "SECOND");
        try me.signDevice("SECOND");
        _ = try w.refresh(alice.user);
        try w.m.verifyUser(io, alice.user, &me.master().public());
        try w.pumpAll();
        try p.second.connect();
        try p.b.init(w, bob, "BOBDEVICE");
        try p.other.init(w, bob, "OTHERDEVICE");
        _ = try w.receive(t0);
        _ = try w.server.take(alice.user, "SECOND");
    }

    pub fn give(p: *Asking, from: *Fake, event_type: []const u8, content: Value) !machine.ToDevice {
        try from.send(event_type, content);
        const events = try p.w.receive(t0); // our own requests come back to us, too
        return events[events.len - 1];
    }

    pub fn refused(p: *Asking, from: *Fake, event_type: []const u8, content: Value, why: machine.ToDevice.Reason) !void {
        try testing.expectEqual(why, (try p.give(from, event_type, content)).ignored.why);
    }

    /// The requests and cancellations that go out now, as "action id" lines.
    pub fn sent(p: *Asking) ![]const u8 {
        const a = p.w.a();
        var out: std.ArrayList(u8) = .empty;
        try p.w.pumpAll();
        for (try p.w.server.take(alice.user, "SECOND")) |e| {
            const c = json.get(e, "content").?;
            try testing.expectEqualStrings(alice.device, json.string(c, "requesting_device_id").?);
            try out.print(a, "{s} {s} {s}\n", .{ json.string(e, "type").?, json.string(c, "action").?, json.string(c, "request_id").? });
        }
        _ = try p.w.server.take(alice.user, alice.device); // our own come back
        return out.items;
    }
};

test "a forwarded key is taken if we asked, from our verified device, for the session it names" {
    var p: Asking = undefined;
    try p.init();
    defer p.w.deinit();
    const a = p.w.a();
    const io = p.w.fixed.io();
    const m = &p.w.m;
    const second = &p.second;
    const kind = "m.forwarded_room_key";
    const from_0 = try forwardedKey(&p.b);
    const real = p.b.out;
    p.b.out.ratchet = p.other.out.ratchet;
    const other_ratchet = try forwardedKey(&p.b);
    p.b.out = real;
    const event_0 = try p.b.event("$0", try p.b.text(room, "zero"));
    const from_1 = try forwardedKey(&p.b);
    const event_1 = try p.b.event("$1", try p.b.text(room, "one"));
    const from_2 = try forwardedKey(&p.b);
    const sender_from_2 = try p.b.key();
    try p.refused(second, kind, from_0, .not_requested);

    try testing.expectError(error.MalformedEvent, m.requestRoomKey(io, t0, room, .null, false));
    try m.requestRoomKey(io, t0, room, event_1, false);
    const first = try p.sent();
    try testing.expect(std.mem.startsWith(u8, first, "m.room_key_request request "));
    const id = first["m.room_key_request request ".len..][0..32];
    try m.requestRoomKey(io, t0, room, event_1, false);
    try testing.expectEqualStrings("", try p.sent());
    // Again: the old question goes, a new one comes. Also after a restart.
    m.deinit();
    try m.open(testing.allocator, io, t0, p.w.memory.store(), alice);
    try m.requestRoomKey(io, t0, room, event_1, false);
    try testing.expectEqualStrings("", try p.sent());
    try m.requestRoomKey(io, t0, room, event_1, true);
    const again = try p.sent();
    const taken_back = try a.print("m.room_key_request request_cancellation {s}\nm.room_key_request request ", .{id});
    try testing.expectEqualStrings(taken_back, again[0..taken_back.len]);
    const new_id = again[taken_back.len..][0..32];
    try testing.expect(!std.mem.eql(u8, id, new_id));

    try p.refused(&p.b.f, kind, from_0, .not_requested);
    var third: Fake = undefined;
    try third.init(&p.w.server, io, alice.user, "THIRD");
    try third.connect();
    try p.refused(&third, kind, from_0, .unverified_device); // not listed yet: we ask
    try p.w.pumpAll();
    try testing.expect((try m.device(a, alice.user, "THIRD")) != null);
    try p.refused(&third, kind, from_0, .unverified_device);
    try m.setLocalTrust(alice.user, "THIRD", .verified);
    try p.refused(&third, kind, from_0, .unverified_device);

    try m.setLocalTrust(alice.user, "SECOND", .blacklisted);
    try p.refused(second, kind, from_0, .unverified_device);
    try m.setLocalTrust(alice.user, "SECOND", .unset);

    for ([_]struct { []const u8, ?Value, machine.ToDevice.Reason }{
        .{ "algorithm", .{ .string = "m.olm.v1.curve25519-aes-sha2" }, .unsupported_algorithm },
        .{ "algorithm", null, .malformed },
        .{ "room_id", .{ .string = "!other:example.org" }, .not_requested },
        .{ "room_id", null, .malformed },
        .{ "session_id", .{ .string = try p.other.sessionId() }, .not_requested },
        .{ "session_id", null, .malformed },
        .{ "session_key", json.get(try forwardedKey(&p.other), "session_key"), .malformed }, // another session under this name
        .{ "session_key", json.get(try p.b.key(), "session_key"), .malformed }, // the form of `m.room_key`
        .{ "session_key", .{ .string = "AAAA" }, .malformed },
        .{ "session_key", null, .malformed },
        .{ "sender_key", null, .malformed },
        .{ "sender_claimed_ed25519_key", null, .malformed },
    }) |c| try p.refused(second, kind, try set(a, from_0, &.{c[0]}, c[1]), c[2]);
    try testing.expectEqual(0, try p.w.stored(.inbound));
    try testing.expectEqualStrings("", try p.sent());

    // It starts after the message we need it for: kept, but we go on asking.
    const info = (try p.give(second, kind, from_2)).room_key;
    try testing.expect(info.new);
    try testing.expectEqual(2, info.first_index);
    try testing.expectEqual(.forwarded, info.source);
    try testing.expectEqual(null, info.sender);
    try testing.expectEqual(.unknown_device, info.trust);
    try testing.expectEqual(.sender, (try p.give(&p.b.f, "m.room_key", sender_from_2)).room_key.source);
    try testing.expectError(error.UnknownMessageIndex, m.decrypt(a, room, event_1, .{}));
    // An older message of the session: the same question, for more.
    try m.requestRoomKey(io, t0, room, event_0, false);
    try m.requestRoomKey(io, t0, room, event_1, false); // and it stays the question for more
    // The claim of who made it differs; it is the same key all the same.
    const claim = try json.base64(a, 32, &p.other.f.account.curve25519Key());
    const better = (try p.give(second, kind, try set(a, from_1, &.{"sender_key"}, .{ .string = claim }))).room_key;
    try testing.expect(better.new);
    try testing.expectEqual(1, better.first_index);
    try testing.expectEqualStrings("", try p.sent());
    try expectBody("one", try m.decrypt(a, room, event_1, .{}));
    try testing.expect(!(try p.give(second, kind, from_2)).room_key.new);
    // Another ratchet under the same signing key does not take its place.
    const forged = (try p.give(second, kind, other_ratchet)).room_key;
    try testing.expect(!forged.new);
    try testing.expectEqual(1, forged.first_index);
    try testing.expectEqual(0, (try p.give(second, kind, from_0)).room_key.first_index);
    try testing.expectEqualStrings(try a.print("m.room_key_request request_cancellation {s}\n", .{new_id}), try p.sent());
    try testing.expectEqual(0, try p.w.stored(.gossip));
    const d = try m.decrypt(a, room, event_0, .{});
    try expectBody("zero", d);
    try testing.expectEqual(.forwarded, d.source);
    try testing.expectEqual(null, d.sender_device);
    try testing.expectEqual(null, d.given_by);
    try testing.expectError(error.SenderNotTrusted, m.decrypt(a, room, event_0, .{ .require = .cross_signed }));
    // Nothing to ask for, and nothing taken that was not asked for.
    try m.requestRoomKey(io, t0, room, event_0, true);
    try testing.expectEqualStrings("", try p.sent());
    try p.refused(second, kind, from_0, .not_requested);
}

test "the sender's own key ends the search too" {
    var p: Asking = undefined;
    try p.init();
    defer p.w.deinit();
    const key = try p.b.key();
    const event = try p.b.event("$0", try p.b.text(room, "zero"));
    try p.w.m.requestRoomKey(p.w.fixed.io(), t0, room, event, false);
    _ = try p.sent();
    _ = try p.give(&p.b.f, "m.room_key", key);
    try testing.expect(std.mem.startsWith(u8, try p.sent(), "m.room_key_request request_cancellation "));
    try testing.expectEqual(0, try p.w.stored(.gossip));
}

test "a key that names nobody opens each message once, whoever the server says it is from" {
    const eve = "@eve:example.org";
    for ([_]bool{ true, false }) |real_first| {
        var p: Asking = undefined;
        try p.init();
        defer p.w.deinit();
        const a = p.w.a();
        const m = &p.w.m;
        const io = p.w.fixed.io();
        const forwarded = try forwardedKey(&p.b);
        const named = try p.b.key();
        const real = try p.b.event("$0", try p.b.text(room, "zero"));
        const copy = try set(a, real, &.{"sender"}, .{ .string = eve });
        const again = try set(a, real, &.{"event_id"}, .{ .string = "$other" });
        try m.requestRoomKey(io, t0, room, real, false);
        _ = try p.give(&p.second, "m.forwarded_room_key", forwarded);

        const seen, const hidden = if (real_first) .{ real, copy } else .{ copy, real };
        for (0..2) |_| {
            try expectBody("zero", try m.decrypt(a, room, seen, .{}));
            try testing.expectError(error.Replayed, m.decrypt(a, room, hidden, .{}));
            m.deinit();
            try m.open(testing.allocator, io, t0, p.w.memory.store(), alice);
        }
        // The sender's own key: his message opens whatever was made of it, and once.
        _ = try p.give(&p.b.f, "m.room_key", named);
        if (!real_first) _ = try m.decrypt(a, room, real, .{});
        try testing.expectEqual(.sender, (try m.decrypt(a, room, real, .{})).source);
        try testing.expectError(error.Replayed, m.decrypt(a, room, again, .{}));
        if (real_first) try testing.expectError(error.Replayed, m.decrypt(a, room, copy, .{}));
    }
}

test "a key that starts too late does not hide the other one" {
    for ([_]bool{ true, false }) |named_is_late| {
        var p: Asking = undefined;
        try p.init();
        defer p.w.deinit();
        const a = p.w.a();
        const m = &p.w.m;
        const early: [2]Value = .{ try forwardedKey(&p.b), try p.b.key() };
        const zero = try p.b.event("$0", try p.b.text(room, "zero"));
        const late: [2]Value = .{ try forwardedKey(&p.b), try p.b.key() };
        const one = try p.b.event("$1", try p.b.text(room, "one"));
        try m.requestRoomKey(p.w.fixed.io(), t0, room, zero, false);
        _ = try p.give(&p.second, "m.forwarded_room_key", if (named_is_late) early[0] else late[0]);
        _ = try p.give(&p.b.f, "m.room_key", if (named_is_late) late[1] else early[1]);
        try testing.expectEqual(2, try p.w.stored(.inbound));
        const d = try m.decrypt(a, room, zero, .{});
        try testing.expectEqual(@as(@TypeOf(d.source), if (named_is_late) .forwarded else .sender), d.source);
        try testing.expectEqual(.sender, (try m.decrypt(a, room, one, .{})).source);
    }
}

/// The messages alice sent to `f`, opened: type and content.
fn opened(f: *Fake) ![]Value {
    const a = f.s.arena;
    const events = try f.s.take(f.user, f.device);
    var out: std.ArrayList(Value) = .empty;
    for (events) |e| {
        if (!std.mem.eql(u8, json.string(e, "type").?, "m.room.encrypted")) continue;
        const texts = json.get(json.get(e, "content").?, "ciphertext").?.object.values()[0];
        const message = try olm.OlmMessage.fromBase64(a, @intCast(json.integer(texts, "type").?), json.string(texts, "body").?);
        try out.append(a, try harness.parse(a, try f.session.decrypt(a, &message, f.io)));
    }
    return out.items;
}

test "which key is passed on, and what is said of it" {
    var p: Asking = undefined;
    try p.init();
    defer p.w.deinit();
    const a = p.w.a();
    const m = &p.w.m;
    var eve: Fake = undefined;
    try eve.init(&p.w.server, p.w.fixed.io(), "@eve:example.org", "EVE");
    try eve.connect();
    var carol: Fake = undefined;
    try carol.init(&p.w.server, p.w.fixed.io(), "@carol:example.org", "CAROL");
    try carol.connect();
    const key_0 = try p.b.key();
    const forwarded_0 = try forwardedKey(&p.b);
    const zero = try p.b.event("$0", try p.b.text(room, "zero"));
    const key_1 = try set(a, try p.b.key(), &.{"shared_history"}, .{ .bool = true });
    const forwarded_1 = try set(a, try forwardedKey(&p.b), &.{"shared_history"}, .{ .bool = true });
    _ = try p.b.event("$1", try p.b.text(room, "one"));
    const key_2 = try set(a, try p.b.key(), &.{"shared_history"}, .{ .bool = true });
    const forwarded_2 = try set(a, try forwardedKey(&p.b), &.{"shared_history"}, .{ .bool = true });
    const wants = try request(a, "SECOND", "r", .{ .room_key = .{ .room = room, .session_id = try p.b.sessionId() } });

    const Expect = struct {
        p: *Asking,
        wants: Value,
        fn f(x: @This(), maker: *const Fake, key: Value) !void {
            const al = x.p.w.a();
            try testing.expectEqual(.sent, (try ask(&x.p.w, x.wants)).request.answer);
            try x.p.w.pumpAll();
            const got = try opened(&x.p.second);
            try testing.expectEqual(1, got.len);
            try testing.expectEqualStrings("m.forwarded_room_key", json.string(got[0], "type").?);
            var want = try set(al, key, &.{"sender_key"}, .{ .string = try json.base64(al, 32, &maker.account.curve25519Key()) });
            want = try set(al, want, &.{"sender_claimed_ed25519_key"}, .{ .string = try json.base64(al, 32, &maker.account.ed25519Key()) });
            if (json.get(want, "shared_history") == null) try want.object.put(al, "shared_history", .{ .bool = false });
            try testing.expectEqualStrings(try harness.canonical(al, want), try harness.canonical(al, json.get(got[0], "content").?));
        }
    };
    const expect: Expect = .{ .p = &p, .wants = wants };
    try testing.expectEqual(.missing, (try ask(&p.w, wants)).request.answer);
    // One that another device of ours gave us, with what it claimed.
    try m.requestRoomKey(p.w.fixed.io(), t0, room, zero, false);
    _ = try p.give(&p.second, "m.forwarded_room_key", try set(a, forwarded_0, &.{"sender_key"}, .{ .string = try json.base64(a, 32, &p.other.f.account.curve25519Key()) }));
    _ = try p.w.server.take(alice.user, "SECOND");
    {
        try testing.expectEqual(.sent, (try ask(&p.w, wants)).request.answer);
        try p.w.pumpAll();
        const c = json.get((try opened(&p.second))[0], "content").?;
        try testing.expectEqual(p.other.f.account.curve25519Key(), json.key(c, "sender_key").?);
        try testing.expectEqual(p.b.f.account.ed25519Key(), json.key(c, "sender_claimed_ed25519_key").?);
        try testing.expectEqualStrings(json.string(forwarded_0, "session_key").?, json.string(c, "session_key").?);
    }
    // Who gave us the key over Olm comes first, even with less of it.
    const nobody_knows = try set(a, try eve.payload("m.room_key", key_2), &.{"sender_device_keys"}, null);
    try p.w.server.deliver(alice.user, alice.device, try eve.seal(try json.text(a, nobody_knows)));
    const events = try p.w.receive(t0);
    const from_eve = events[events.len - 1].room_key;
    try testing.expectEqual(2, from_eve.first_index);
    try testing.expectEqual(.unknown_device, from_eve.trust);
    try expect.f(&eve, forwarded_2);
    try testing.expectEqual(.unsigned_device, (try p.give(&eve, "m.room_key", key_2)).room_key.trust);
    // Of two alike, the one that opens more.
    _ = try p.give(&carol, "m.room_key", key_1);
    try expect.f(&carol, forwarded_1);
    _ = try p.give(&eve, "m.room_key", key_0);
    try expect.f(&eve, forwarded_0);
    // The surer one before both.
    const b = p.w.person(bob, 10);
    try b.publish();
    try b.signDevice("BOBDEVICE");
    try m.trackUsers(&.{bob});
    try p.w.pumpAll();
    try testing.expectEqual(.unverified_user, (try p.give(&p.b.f, "m.room_key", key_2)).room_key.trust);
    // Eve has denied that its history may be shared. Nobody knows that it is not hers.
    try expect.f(&p.b.f, try set(a, forwarded_2, &.{"shared_history"}, .{ .bool = false }));
}

test "a secret is taken if we asked, from our verified device, and if it is the right one" {
    var p: Asking = undefined;
    try p.init();
    defer p.w.deinit();
    const a = p.w.a();
    const io = p.w.fixed.io();
    const m = &p.w.m;
    const second = &p.second;
    const event = try p.b.event("$0", try p.b.text(room, "zero"));
    try m.requestRoomKey(io, t0, room, event, false);
    try m.requestMissingSecrets(io, t0, false);
    try p.w.pumpAll();
    var ids: [5][]const u8 = undefined; // the room key, master, self-signing, user-signing, backup
    const asked = try p.w.server.take(alice.user, "SECOND");
    try testing.expectEqual(ids.len, asked.len);
    const names = gossip.cross_signing_secrets ++ [_][]const u8{gossip.backup_secret};
    for (&ids, asked, 0..) |*id, e, i| {
        const c = json.get(e, "content").?;
        id.* = json.string(c, "request_id").?;
        if (i > 0) {
            try testing.expectEqualStrings("m.secret.request", json.string(e, "type").?);
            try testing.expectEqualStrings(names[i - 1], json.string(c, "name").?);
        }
    }
    const Send = struct {
        a: std.mem.Allocator,
        fn f(s: @This(), id: []const u8, secret: []const u8) !Value {
            return json.build(s.a, .{ .request_id = id, .secret = secret });
        }
        fn seed(s: @This(), n: u8) ![]const u8 {
            return json.base64(s.a, 32, &@as([32]u8, @splat(n)));
        }
    };
    const send: Send = .{ .a = a };
    const master = try send.f(ids[1], try send.seed(50));
    try p.refused(second, "m.secret.send", try send.f("nobody's", try send.seed(50)), .not_requested);
    try p.refused(second, "m.secret.send", try send.f(ids[0], try send.seed(50)), .not_requested);
    try p.refused(second, "m.secret.send", try set(a, master, &.{"request_id"}, null), .malformed);
    try p.refused(second, "m.secret.send", try set(a, master, &.{"secret"}, null), .malformed);
    try p.refused(&p.b.f, "m.secret.send", master, .not_requested);
    var third: Fake = undefined;
    try third.init(&p.w.server, io, alice.user, "THIRD");
    try third.connect();
    try p.refused(&third, "m.secret.send", master, .unverified_device);
    try p.w.pumpAll();
    try m.setLocalTrust(alice.user, "THIRD", .verified);
    try p.refused(&third, "m.secret.send", master, .unverified_device);
    const long = try a.alloc(u8, gossip.max_secret_length + 1);
    @memset(long, 'x');
    for ([_][]const u8{ try send.seed(51), "", "????", "AAAA", long }) |wrong|
        try p.refused(second, "m.secret.send", try send.f(ids[1], wrong), .wrong_secret);
    try p.refused(second, "m.secret.send", try send.f(ids[4], long), .too_large);
    try p.refused(second, "m.secret.send", try send.f(ids[4], long[1..]), .wrong_secret);
    try testing.expectEqual(5, try p.w.stored(.gossip));
    try testing.expect(!(try m.crossSigningStatus()).master);

    for (names[0..3], ids[1..4], 50..) |name, id, n|
        try testing.expectEqualStrings(name, (try p.give(second, "m.secret.send", try send.f(id, try send.seed(@intCast(n))))).secret);
    try testing.expect((try m.crossSigningStatus()).complete());
    try testing.expectEqualStrings(gossip.backup_secret, (try p.give(second, "m.secret.send", try send.f(ids[4], backup_key))).secret);
    try testing.expectEqualStrings(backup_key, (try m.secret(a, gossip.backup_secret)).?);
    try testing.expectEqual(1, try p.w.stored(.gossip));
    try p.refused(second, "m.secret.send", master, .not_requested); // once
    const back = try p.sent();
    for (ids[1..]) |id| try testing.expect(std.mem.find(u8, back, try a.print("m.secret.request request_cancellation {s}\n", .{id})) != null);
    // All here: nothing to ask for.
    try m.requestMissingSecrets(io, t0, true);
    try testing.expectEqualStrings("", try p.sent());
}

test "running out of memory while asking and answering leaves everything as it was" {
    const Step = enum { ask_key, ask_again, ask_secrets, set, get, request_waits, request_sent, listed, claimed, key, secret };
    for (std.enums.values(Step)) |step| {
        var p: Asking = undefined;
        try p.init();
        defer p.w.deinit();
        const w = &p.w;
        const a = w.a();
        const io = w.fixed.io();
        const m = &w.m;
        const key = try forwardedKey(&p.b);
        const event = try p.b.event("$0", try p.b.text(room, "zero"));
        try m.importCrossSigning(io, &own(w.person(alice.user, 50)));
        try w.pumpAll();
        var events: []const Value = &.{};
        var id: root_request.RequestId = undefined;
        var answer: Value = json.emptyObject();
        const wants = try request(a, "SECOND", "r", .{ .secret = "m.cross_signing.master" });
        switch (step) {
            .ask_key, .ask_secrets => {},
            .ask_again => try m.requestRoomKey(io, t0, room, event, false),
            .set, .get => try m.requestMissingSecrets(io, t0, false),
            .request_waits => events = &.{try set(a, wants, &.{ "content", "requesting_device_id" }, .{ .string = "NEW" })},
            .request_sent => events = &.{wants},
            .listed, .claimed => {
                var f: Fake = undefined;
                try f.init(&w.server, io, alice.user, "NEW");
                try w.person(alice.user, 50).signDevice("NEW");
                var one = try json.build(a, .{ .key = try json.base64(a, 32, &std.crypto.dh.X25519.recoverPublicKey(@splat(9))) });
                try matrix_json.sign(a, &one, alice.user, "ed25519:NEW", &f.account);
                var stock = json.emptyObject();
                try stock.object.put(a, "signed_curve25519:AAAAAQ", one);
                try w.server.one_time.put(a, "@alice:example.org NEW", stock);
                _ = try ask(w, try set(a, wants, &.{ "content", "requesting_device_id" }, .{ .string = "NEW" }));
                var r = (try w.outgoing(t0))[0];
                if (step == .claimed) {
                    _ = try m.completed(a, io, t0, &r.id, try w.server.query(alice.user, r.body));
                    r = (try w.outgoing(t0))[0];
                    answer = try w.server.claim(r.body);
                } else answer = try w.server.query(alice.user, r.body);
                id = r.id;
            },
            .key => {
                try m.requestRoomKey(io, t0, room, event, false);
                try p.second.send("m.forwarded_room_key", key);
            },
            .secret => {
                try m.forgetMasterKey();
                try m.requestMissingSecrets(io, t0, false);
                try w.pumpAll();
                const c = json.get((try w.server.take(alice.user, "SECOND"))[0], "content").?;
                _ = try w.server.take(alice.user, alice.device);
                try p.second.send("m.secret.send", try json.build(a, .{ .request_id = json.string(c, "request_id").?, .secret = try json.base64(a, 32, &@as([32]u8, @splat(50))) }));
            },
        }
        if (step == .key or step == .secret) events = try w.server.take(alice.user, alice.device);
        const before = m.generation;
        const Do = struct {
            fn f(q: *Asking, s: Step, ev: Value, in: []const Value, rid: *const root_request.RequestId, response: Value) !void {
                const n = &q.w.m;
                const i = q.w.fixed.io();
                const al = q.w.a();
                switch (s) {
                    .ask_key => try n.requestRoomKey(i, t0, room, ev, false),
                    .ask_again => try n.requestRoomKey(i, t0, room, ev, true),
                    .ask_secrets => try n.requestMissingSecrets(i, t0, false),
                    .set => try n.setSecret(i, gossip.backup_secret, backup_key),
                    .get => _ = (try n.secret(al, "m.cross_signing.master")).?,
                    .listed, .claimed => _ = try n.completed(al, i, t0, rid, response),
                    .request_waits, .request_sent, .key, .secret => {
                        const e = (try n.receiveSync(al, i, t0, .{ .to_device = in, .next_batch = "t" })).to_device[0];
                        if (e == .ignored or e == .undecryptable) return error.Unexpected;
                    },
                }
            }
        };
        // One machine for all: what a failed call left behind would show in the next.
        var fail_index: usize = 0;
        var done = false;
        while (!done) : (fail_index += 1) {
            var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_index });
            m.gpa = failing.allocator();
            w.memory.gpa = failing.allocator();
            const result = Do.f(&p, step, event, events, &id, answer);
            m.gpa = testing.allocator;
            w.memory.gpa = testing.allocator;
            if (result) |_| done = true else |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                try testing.expectEqual(before, m.generation);
            }
        }
        try testing.expectEqual(before + @intFromBool(step != .get), m.generation);
        try testing.expect(fail_index > 1);
    }
}
