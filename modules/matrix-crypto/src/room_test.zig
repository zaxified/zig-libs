// SPDX-License-Identifier: MIT

//! Room events from matrix-sdk-crypto and from a member who cheats, and the
//! room keys they are read with.

const std = @import("std");
const matrix_json = @import("matrix-json");
const megolm = @import("megolm");
const json = @import("json.zig");
const harness = @import("harness.zig");
const machine = @import("machine.zig");
const room_event = @import("room_event.zig");

const testing = std.testing;
const Value = std.json.Value;
const World = harness.World;
const Fake = harness.Fake;
const alice = harness.alice;
const bob = "@bob:example.org";
const t0 = harness.t0;
pub const room = "!room:example.org";

fn body(a: std.mem.Allocator, text: []const u8) !Value {
    return json.build(a, .{ .msgtype = "m.text", .body = text });
}

fn expectBody(want: []const u8, d: machine.Machine.Decrypted) !void {
    try testing.expectEqualStrings("m.room.message", json.string(d.event, "type").?);
    try testing.expectEqualStrings(want, json.string(json.get(d.event, "content").?, "body").?);
}

test "messages of matrix-sdk-crypto are read, and another device of ours running it trusts them the same" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    var peer: harness.Peer = try .init(a, "room_in", @embedFile("testdata/room_in.jsonl"));
    const sdk_bob: harness.Sdk = try .init(&peer, &w.server, "bob", bob, "BOBDEVICE");
    const second: harness.Sdk = try .init(&peer, &w.server, "alice2", alice.user, "SDKDEVICE");
    _ = try sdk_bob.pump();
    _ = try second.pump();
    _ = try w.refresh(alice.user);
    _ = try peer.call(.{ .op = "track", .m = "bob", .users = try harness.strings(a, &.{alice.user}) });
    _ = try sdk_bob.pump();
    try sdk_bob.share(room, &.{alice.user});
    var said: [4]Value = undefined;
    for (&said, 0..) |*e, i| e.* = try sdk_bob.say(room, try a.print("$e{d}", .{i}), try body(a, try a.print("message {d}", .{i})));

    try testing.expectError(error.MissingRoomKey, w.m.decrypt(a, room, said[0], .{}));
    const key = (try w.receive(t0))[0].room_key;
    try testing.expect(key.new);
    try testing.expectEqual(0, key.first_index);
    try testing.expectEqual(.sender, key.source);
    _ = try second.sync(&.{});
    const Both = struct {
        w: *World,
        peer: *harness.Peer,
        second: harness.Sdk,
        fn read(s: @This(), event: Value, text: []const u8) !machine.Trust {
            const d = try s.w.m.decrypt(s.w.a(), room, event, .{});
            try expectBody(text, d);
            try testing.expectEqualStrings("BOBDEVICE", d.sender_device.?);
            const theirs = try s.peer.call(.{ .op = "decrypt", .m = "alice2", .room = room, .event = event, .require = "untrusted" });
            try testing.expectEqual(try harness.sdkTrust(json.get(theirs, "state").?), d.trust);
            return d.trust;
        }
        fn refresh(s: @This(), user: []const u8) !void {
            _ = try s.w.refresh(user);
            _ = try s.second.sync(&.{user});
            _ = try s.second.pump();
        }
    };
    const both: Both = .{ .w = &w, .peer = &peer, .second = second };
    // Any order, and the same event twice.
    try testing.expectEqual(.unsigned_device, try both.read(said[2], "message 2"));
    try testing.expectEqual(.unsigned_device, try both.read(said[0], "message 0"));
    try testing.expectEqual(.unsigned_device, try both.read(said[2], "message 2"));
    try testing.expectError(error.SenderNotTrusted, w.m.decrypt(a, room, said[2], .{ .require = .cross_signed }));
    // Bob gets an identity; the old messages rise with it.
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    _ = try peer.call(.{ .op = "track", .m = "alice2", .users = try harness.strings(a, &.{bob}) });
    _ = try second.pump();
    try testing.expectEqual(.unsigned_device, try both.read(said[1], "message 1"));
    try sdk_bob.bootstrap();
    try both.refresh(bob);
    try testing.expectEqual(.unverified_user, try both.read(said[1], "message 1"));
    _ = try w.m.decrypt(a, room, said[1], .{ .require = .cross_signed });
    // After a restart too.
    w.m.deinit();
    try w.m.open(testing.allocator, w.fixed.io(), t0, w.memory.store(), alice);
    try testing.expectEqual(.unverified_user, try both.read(said[3], "message 3"));
    // A new key of a verified user is verified from the start.
    const me = w.person(alice.user, 50);
    try me.publish();
    try both.refresh(alice.user);
    const secret = struct {
        fn of(al: std.mem.Allocator, seed: u8) ![]u8 {
            return json.base64(al, 32, &@as([32]u8, @splat(seed)));
        }
    }.of;
    _ = try peer.call(.{ .op = "import_cross_signing", .m = "alice2", .master = try secret(a, 50), .self_signing = try secret(a, 51), .user_signing = try secret(a, 52) });
    try w.trustOwn();
    try me.signUser(bob);
    try both.refresh(bob);
    _ = try peer.call(.{ .op = "discard", .m = "bob", .room = room });
    try sdk_bob.share(room, &.{alice.user});
    try testing.expectEqual(.verified, (try w.receive(t0))[0].room_key.trust);
    _ = try second.sync(&.{});
    try testing.expectEqual(.verified, try both.read(try sdk_bob.say(room, "$late", try body(a, "late")), "late"));
    try peer.finish();
}

/// A member whose Megolm messages the test writes itself.
pub const Member = struct {
    f: Fake,
    out: megolm.OutboundSession,

    pub fn init(m: *Member, w: *World, user: []const u8, device: []const u8) !void {
        try m.f.init(&w.server, w.fixed.io(), user, device);
        try m.f.connect();
        megolm.OutboundSession.init(w.fixed.io(), &m.out);
    }

    pub fn sessionId(m: *Member) ![]u8 {
        return m.out.sessionId(m.f.s.arena);
    }

    /// The content of an `m.room_key` for the session as it is now.
    pub fn key(m: *Member) !Value {
        const a = m.f.s.arena;
        var k: megolm.SessionKey = undefined;
        try m.out.sessionKey(&k);
        return json.build(a, .{ .algorithm = "m.megolm.v1.aes-sha2", .room_id = room, .session_id = try m.sessionId(), .session_key = try k.toBase64(a) });
    }

    pub fn text(m: *Member, in: []const u8, words: []const u8) ![]u8 {
        const a = m.f.s.arena;
        return json.text(a, try json.build(a, .{ .type = "m.room.message", .content = try body(a, words), .room_id = in }));
    }

    pub fn event(m: *Member, id: []const u8, plaintext: []const u8) !Value {
        const a = m.f.s.arena;
        const message = try m.out.encrypt(a, plaintext);
        return harness.roomEvent(a, m.f.user, room, id, try json.build(a, .{
            .algorithm = "m.megolm.v1.aes-sha2",
            .session_id = try m.sessionId(),
            .ciphertext = try message.toBase64(a),
        }));
    }
};

const Pair = struct {
    w: World,
    b: Member,

    fn init(p: *Pair) !void {
        try p.w.init();
        errdefer p.w.deinit();
        try p.b.init(&p.w, bob, "BOBDEVICE");
    }

    fn give(p: *Pair, from: *Member, content: Value) !machine.ToDevice {
        try from.f.send("m.room_key", content);
        return (try p.w.receive(t0))[0];
    }
};

pub fn set(a: std.mem.Allocator, v: Value, path: []const []const u8, to: ?Value) !Value {
    var out = try json.clone(a, v);
    var at = &out;
    for (path[0 .. path.len - 1]) |p| at = at.object.getPtr(p).?;
    if (to) |x| try at.object.put(a, path[path.len - 1], x) else _ = at.object.orderedRemove(path[path.len - 1]);
    return out;
}

test "a room event that is not what it says is refused" {
    var p: Pair = undefined;
    try p.init();
    defer p.w.deinit();
    const a = p.w.a();
    const m = &p.w.m;
    try testing.expect((try p.give(&p.b, try p.b.key())).room_key.new);
    const good = try p.b.event("$1", try p.b.text(room, "hello"));
    const cipher = json.string(json.get(good, "content").?, "ciphertext").?;
    const broken = try a.dupe(u8, cipher);
    broken[cipher.len / 2] = if (broken[cipher.len / 2] == 'A') 'B' else 'A';
    const big = try a.alloc(u8, room_event.max_ciphertext_length + 1);
    @memset(big, 'A');
    const Case = struct { []const []const u8, ?Value, room_event.DecryptError };
    for ([_]Case{
        .{ &.{"sender"}, .{ .string = "@eve:example.org" }, error.MismatchedSender },
        .{ &.{"sender"}, null, error.MalformedEvent },
        .{ &.{"event_id"}, null, error.MalformedEvent },
        .{ &.{"origin_server_ts"}, .{ .string = "1" }, error.MalformedEvent },
        .{ &.{"content"}, .null, error.MalformedEvent },
        .{ &.{ "content", "algorithm" }, .{ .string = "m.olm.v1.curve25519-aes-sha2" }, error.UnsupportedAlgorithm },
        .{ &.{ "content", "session_id" }, .{ .string = "other" }, error.MissingRoomKey },
        .{ &.{ "content", "session_id" }, .{ .string = "" }, error.MalformedEvent },
        .{ &.{ "content", "session_id" }, .{ .string = big }, error.MalformedEvent },
        .{ &.{ "content", "ciphertext" }, .{ .string = broken }, error.InvalidMessage },
        .{ &.{ "content", "ciphertext" }, .{ .string = "AA" }, error.InvalidMessage },
        .{ &.{ "content", "ciphertext" }, .{ .string = big }, error.TooLarge },
        .{ &.{ "content", "ciphertext" }, .{ .string = big[1..] }, error.InvalidMessage },
    }) |c| try testing.expectError(c[2], m.decrypt(a, room, try set(a, good, c[0], c[1]), .{}));
    // In another room the key is not found, and where somebody put it there, the text gives it away.
    try testing.expectError(error.MissingRoomKey, m.decrypt(a, "!other:example.org", good, .{}));
    _ = try p.give(&p.b, try set(a, try p.b.key(), &.{"room_id"}, .{ .string = "!other:example.org" }));
    const moved = try p.b.event("$m", try p.b.text(room, "moved"));
    try testing.expectError(error.MismatchedRoom, m.decrypt(a, "!other:example.org", moved, .{}));
    // Deprecated fields decide nothing.
    const wrong = try set(a, try set(a, good, &.{ "content", "sender_key" }, .{ .string = "x" }), &.{ "content", "device_id" }, .{ .string = "EVEDEVICE" });
    try expectBody("hello", try m.decrypt(a, room, wrong, .{}));
    // Texts that are no events.
    for ([_][]const u8{ "", "{}", "[]", "{\"type\":\"m.x\",\"content\":{}}", "{\"type\":1,\"content\":{},\"room_id\":\"!room:example.org\"}", "{\"type\":\"m.x\",\"content\":[],\"room_id\":\"!room:example.org\"}", "{\"type\":\"m.x\",\"type\":\"m.y\",\"content\":{},\"room_id\":\"!room:example.org\"}" }) |t|
        try testing.expectError(error.MalformedEvent, m.decrypt(a, room, try p.b.event("$x", t), .{}));
    // None of the failures used up the place of the message: the good one is still read.
    try expectBody("hello", try m.decrypt(a, room, good, .{}));
}

test "a message copied into another event is refused, the same event is not" {
    var p: Pair = undefined;
    try p.init();
    defer p.w.deinit();
    const a = p.w.a();
    const m = &p.w.m;
    _ = try p.give(&p.b, try p.b.key());
    const first = try p.b.event("$1", try p.b.text(room, "pay him"));
    const d = try m.decrypt(a, room, first, .{});
    try testing.expectEqual(0, d.message_index);
    const copy = try set(a, first, &.{"event_id"}, .{ .string = "$2" });
    try testing.expectError(error.Replayed, m.decrypt(a, room, copy, .{}));
    try testing.expectError(error.Replayed, m.decrypt(a, room, try set(a, first, &.{"origin_server_ts"}, .{ .integer = t0 + 1 }), .{}));
    try expectBody("pay him", try m.decrypt(a, room, first, .{}));
    // Not forgotten in a restart.
    m.deinit();
    try m.open(testing.allocator, p.w.fixed.io(), t0, p.w.memory.store(), alice);
    try testing.expectError(error.Replayed, m.decrypt(a, room, copy, .{}));
    try expectBody("pay him", try m.decrypt(a, room, first, .{}));
}

test "what is returned: the sender's words, the server's frame, and the relation from outside" {
    var p: Pair = undefined;
    try p.init();
    defer p.w.deinit();
    const a = p.w.a();
    _ = try p.give(&p.b, try p.b.key());
    var e = try p.b.event("$1", "{\"type\":\"m.room.message\",\"content\":{\"body\":\"x\"},\"room_id\":\"!room:example.org\",\"sender\":\"@eve:example.org\",\"state_key\":\"\"}");
    const relation = try harness.parse(a, "{\"rel_type\":\"m.thread\",\"event_id\":\"$0\"}");
    e = try set(a, try set(a, e, &.{ "content", "m.relates_to" }, relation), &.{"unsigned"}, try harness.parse(a, "{\"age\":5}"));
    const d = try p.w.m.decrypt(a, room, e, .{});
    try harness.expectJson(a, "{\"type\":\"m.room.message\",\"content\":{\"body\":\"x\",\"m.relates_to\":{\"rel_type\":\"m.thread\",\"event_id\":\"$0\"}}," ++
        "\"room_id\":\"!room:example.org\",\"sender\":\"@bob:example.org\",\"event_id\":\"$1\",\"origin_server_ts\":1800000000000,\"unsigned\":{\"age\":5}}", d.event);
    // The sender's own relation is not replaced.
    e = try p.b.event("$2", "{\"type\":\"m.room.message\",\"content\":{\"m.relates_to\":{\"event_id\":\"$mine\"}},\"room_id\":\"!room:example.org\"}");
    const own = try p.w.m.decrypt(a, room, try set(a, e, &.{ "content", "m.relates_to" }, relation), .{});
    try testing.expectEqualStrings("$mine", json.string(json.get(json.get(own.event, "content").?, "m.relates_to").?, "event_id").?);
}

test "a member who passes on a key first does not become its sender" {
    var p: Pair = undefined;
    try p.init();
    defer p.w.deinit();
    const a = p.w.a();
    const m = &p.w.m;
    var eve: Member = undefined;
    try eve.init(&p.w, "@eve:example.org", "EVEDEVICE");
    const key = try p.b.key();
    try testing.expectEqualStrings("@eve:example.org", (try p.give(&eve, key)).room_key.sender.?);
    const hello = try p.b.event("$1", try p.b.text(room, "hello"));
    try testing.expectError(error.MismatchedSender, m.decrypt(a, room, hello, .{}));
    try testing.expect((try p.give(&p.b, key)).room_key.new);
    try expectBody("hello", try m.decrypt(a, room, hello, .{}));
    // The server shows his message as hers: she could have copied the text too. It costs him nothing.
    try expectBody("hello", try m.decrypt(a, room, try set(a, hello, &.{"sender"}, .{ .string = "@eve:example.org" }), .{}));
    try expectBody("hello", try m.decrypt(a, room, hello, .{}));
}

test "of two keys for one session the earlier one is kept, if they are the same session" {
    var p: Pair = undefined;
    try p.init();
    defer p.w.deinit();
    const a = p.w.a();
    const m = &p.w.m;
    const at0 = try p.b.key();
    const e0 = try p.b.event("$0", try p.b.text(room, "zero"));
    const at1 = try p.b.key();
    const e1 = try p.b.event("$1", try p.b.text(room, "one"));
    const late = (try p.give(&p.b, try set(a, at1, &.{"shared_history"}, .{ .bool = true }))).room_key;
    try testing.expectEqual(1, late.first_index);
    try testing.expect((try p.w.roomKey(room, late.session_id, bob)).shared_history);
    try testing.expectError(error.UnknownMessageIndex, m.decrypt(a, room, e0, .{}));
    try expectBody("one", try m.decrypt(a, room, e1, .{}));
    try testing.expect(!(try p.give(&p.b, at1)).room_key.new);
    // An earlier one that is another ratchet under the same signing key, and the
    // right one from another of his devices: the first one stays.
    var forged: megolm.OutboundSession = undefined;
    megolm.OutboundSession.init(p.w.fixed.io(), &forged);
    const real = p.b.out;
    p.b.out.ratchet = forged.ratchet;
    const wrong = (try p.give(&p.b, try p.b.key())).room_key;
    p.b.out = real;
    var b2: Member = undefined;
    try b2.init(&p.w, bob, "BOB2");
    for ([_]machine.RoomKeyInfo{ wrong, (try p.give(&b2, at0)).room_key }) |k| {
        try testing.expect(!k.new);
        try testing.expectEqual(1, k.first_index);
    }
    try testing.expectError(error.UnknownMessageIndex, m.decrypt(a, room, e0, .{}));
    try expectBody("one", try m.decrypt(a, room, e1, .{}));
    const early = (try p.give(&p.b, at0)).room_key;
    // Not everybody who had the later one may pass it on.
    try testing.expect(!(try p.w.roomKey(room, late.session_id, bob)).shared_history);
    try testing.expect(early.new);
    try testing.expectEqual(0, early.first_index);
    try expectBody("zero", try m.decrypt(a, room, e0, .{}));
    const again = (try p.give(&p.b, at1)).room_key;
    try testing.expect(!again.new);
    try testing.expectEqual(0, again.first_index);
    try expectBody("zero", try m.decrypt(a, room, e0, .{}));

    // Keys that are none.
    for ([_]struct { []const u8, ?Value }{
        .{ "room_id", .{ .string = "room" } },
        .{ "session_id", .{ .string = "other" } },
        .{ "session_id", null },
        .{ "session_key", .{ .string = "AAAA" } },
        .{ "session_key", null },
    }) |c| try testing.expectEqual(.malformed, (try p.give(&p.b, try set(a, at0, &.{c[0]}, c[1]))).ignored.why);
    try testing.expectEqual(.unsupported_algorithm, (try p.give(&p.b, try set(a, at0, &.{"algorithm"}, .{ .string = "x" }))).ignored.why);
}

test "what is known of a session when its sender gives the key twice" {
    // Only what both say was shared with later members was.
    for (0..4) |n| {
        var p: Pair = undefined;
        try p.init();
        defer p.w.deinit();
        const a = p.w.a();
        const at0 = try p.b.key();
        _ = try p.b.event("$0", try p.b.text(room, "zero"));
        _ = try p.give(&p.b, try set(a, try p.b.key(), &.{"shared_history"}, .{ .bool = n & 1 != 0 }));
        const k = (try p.give(&p.b, try set(a, at0, &.{"shared_history"}, .{ .bool = n & 2 != 0 }))).room_key;
        try testing.expect(k.new);
        try testing.expectEqual(n == 3, (try p.w.roomKey(room, k.session_id, bob)).shared_history);
    }
    {
        // A word that is neither yes nor no, then a message that does not name its device.
        var p: Pair = undefined;
        try p.init();
        defer p.w.deinit();
        const a = p.w.a();
        const at0 = try p.b.key();
        const e0 = try p.b.event("$0", try p.b.text(room, "zero"));
        const k = (try p.give(&p.b, try set(a, try p.b.key(), &.{"shared_history"}, .{ .string = "yes" }))).room_key;
        try testing.expect(!(try p.w.roomKey(room, k.session_id, bob)).shared_history);
        p.w.person(bob, 10).removeDevice("BOBDEVICE");
        const bare = try set(a, try p.b.f.payload("m.room_key", at0), &.{"sender_device_keys"}, null);
        try p.w.server.deliver(alice.user, alice.device, try p.b.f.seal(try json.text(a, bare)));
        try testing.expectEqual(0, (try p.w.receive(t0))[0].room_key.first_index);
        try testing.expectEqualStrings("BOBDEVICE", (try p.w.roomKey(room, k.session_id, bob)).sender_device.?);
        try expectBody("zero", try p.w.m.decrypt(a, room, e0, .{}));
    }
    {
        // Its device is known later, and gone again after a message was read.
        var p: Pair = undefined;
        try p.init();
        defer p.w.deinit();
        const a = p.w.a();
        const bare = try set(a, try p.b.f.payload("m.room_key", try p.b.key()), &.{"sender_device_keys"}, null);
        try p.w.server.deliver(alice.user, alice.device, try p.b.f.seal(try json.text(a, bare)));
        const k = (try p.w.receive(t0))[0].room_key;
        try testing.expectEqual(.unknown_device, k.trust);
        try p.w.m.trackUsers(&.{bob});
        try p.w.pumpAll();
        for ([_][]const u8{ "$0", "$1" }) |id| {
            const d = try p.w.m.decrypt(a, room, try p.b.event(id, try p.b.text(room, "x")), .{});
            try testing.expectEqual(.unsigned_device, d.trust);
            try testing.expectEqualStrings("BOBDEVICE", d.sender_device.?);
            p.w.person(bob, 10).removeDevice("BOBDEVICE");
            _ = try p.w.refresh(bob);
        }
    }
    // The second one brings trust, and fewer messages: both are kept.
    var p: Pair = undefined;
    try p.init();
    defer p.w.deinit();
    const a = p.w.a();
    const at0 = try p.b.key();
    const e0 = try p.b.event("$0", try p.b.text(room, "zero"));
    const id = try p.b.sessionId();
    try testing.expectEqual(.unsigned_device, (try p.give(&p.b, at0)).room_key.trust);
    const b = p.w.person(bob, 10);
    try b.publish();
    try b.signDevice("BOBDEVICE");
    try p.w.m.trackUsers(&.{bob});
    try p.w.pumpAll();
    // But not one that is another key, whoever signed the device since.
    var forged: megolm.OutboundSession = undefined;
    megolm.OutboundSession.init(p.w.fixed.io(), &forged);
    const real = p.b.out;
    p.b.out.ratchet = forged.ratchet;
    const wrong = (try p.give(&p.b, try p.b.key())).room_key;
    p.b.out = real;
    try testing.expect(!wrong.new);
    try testing.expectEqual(.unsigned_device, wrong.trust);
    try testing.expectEqual(.unsigned_device, (try p.w.roomKey(room, id, bob)).trust);
    const second = (try p.give(&p.b, try p.b.key())).room_key;
    try testing.expect(second.new);
    try testing.expectEqual(.unverified_user, second.trust);
    try testing.expectEqual(0, second.first_index);
    try testing.expectEqual(.unverified_user, (try p.w.roomKey(room, id, bob)).trust);
    try expectBody("zero", try p.w.m.decrypt(a, room, e0, .{}));
}

test "a room key is trusted by its sender's signatures alone, and as far as it ever was" {
    var p: Pair = undefined;
    try p.init();
    defer p.w.deinit();
    const w = &p.w;
    const a = w.a();
    const m = &w.m;
    const me = w.person(alice.user, 50);
    try me.publish();
    const b = w.person(bob, 10);
    try b.publish();
    try b.signDevice("BOBDEVICE");
    try m.trackUsers(&.{bob});
    try w.pumpAll();
    _ = try w.refresh(alice.user);
    try w.trustOwn();
    // What the user said of the device can be taken back, so it is not kept here.
    try m.setLocalTrust(bob, "BOBDEVICE", .verified);
    const at0 = try p.b.key();
    _ = try p.b.event("$0", try p.b.text(room, "zero"));
    try testing.expectEqual(.unverified_user, (try p.give(&p.b, try p.b.key())).room_key.trust);
    const e1 = try p.b.event("$1", try p.b.text(room, "one"));
    // He gets a new identity, which has not signed the device. The decision about it stays.
    try w.person(bob, 13).publish();
    const unsigned = w.server.devices.getPtr(bob).?.object.getPtr("BOBDEVICE").?;
    unsigned.* = try p.b.f.keys();
    _ = try w.refresh(bob);
    const d = (try m.device(a, bob, "BOBDEVICE")).?;
    try testing.expect(!d.cross_signed);
    try testing.expectEqual(.verified, d.local_trust);
    try testing.expectEqual(.unverified_user, (try m.decrypt(a, room, e1, .{})).trust);
    const early = (try p.give(&p.b, at0)).room_key;
    try testing.expect(early.new);
    try testing.expectEqual(.unverified_user, early.trust);
    // That he is verified says nothing about a device he did not sign.
    try me.signUser(bob);
    _ = try w.refresh(bob);
    megolm.OutboundSession.init(w.fixed.io(), &p.b.out);
    try testing.expectEqual(.unsigned_device, (try p.give(&p.b, try p.b.key())).room_key.trust);

    // A signed device that claims the curve25519 key of another one is not the sender.
    var eve: Member = undefined;
    try eve.init(w, "@eve:example.org", "EVEDEVICE");
    try testing.expectEqual(.unsigned_device, (try p.give(&eve, try eve.key())).room_key.trust);
    const person = w.person("@eve:example.org", 70);
    try person.publish();
    try person.deviceWith("EVEDEVICE", 77, &eve.f.account.curve25519Key());
    try person.signDevice("EVEDEVICE");
    try m.trackUsers(&.{"@eve:example.org"});
    try w.pumpAll();
    const listed = (try m.device(a, "@eve:example.org", "EVEDEVICE")).?;
    try testing.expect(listed.cross_signed);
    try testing.expectEqual(eve.f.account.curve25519Key(), listed.curve25519.?);
    try testing.expectEqual(.unsigned_device, (try m.decrypt(a, room, try eve.event("$e", try eve.text(room, "x")), .{})).trust);
}

test "a withheld key says why, until the key comes" {
    var p: Pair = undefined;
    try p.init();
    defer p.w.deinit();
    const a = p.w.a();
    const m = &p.w.m;
    const id = try p.b.sessionId();
    const notice = try json.build(a, .{ .type = "m.room_key.withheld", .sender = bob, .content = .{
        .algorithm = "m.megolm.v1.aes-sha2",
        .code = "m.unverified",
        .room_id = room,
        .session_id = id,
        .sender_key = "x",
    } });
    const tell = struct {
        fn f(w: *World, e: Value) ![]const machine.Withheld {
            try w.server.deliver(alice.user, alice.device, e);
            try testing.expect((try w.receive(t0))[0] == .plaintext);
            const content = json.get(e, "content").?;
            return w.m.withheld(w.a(), room, json.string(content, "session_id") orelse "");
        }
    }.f;
    try testing.expectEqual(0, (try tell(&p.w, notice)).len); // from a stranger
    try m.trackUsers(&.{bob});
    try p.w.pumpAll();
    for ([_][]const u8{ "algorithm", "code", "room_id", "session_id" }) |name|
        try testing.expectEqual(0, (try tell(&p.w, try set(a, notice, &.{ "content", name }, null))).len);
    const long: [256]u8 = @splat('m');
    for ([_]struct { []const u8, []const u8 }{
        .{ "algorithm", "m.megolm.v2.aes-sha2" },
        .{ "code", long[0..65] },
        .{ "room_id", "room" },
        .{ "session_id", "" },
        .{ "session_id", &long },
    }) |c| {
        _ = try tell(&p.w, try set(a, notice, &.{ "content", c[0] }, .{ .string = c[1] }));
        try testing.expectEqual(0, try p.w.stored(.withheld));
    }
    try testing.expectEqual(1, (try tell(&p.w, try set(a, notice, &.{ "content", "session_id" }, .{ .string = long[0..255] }))).len);
    try testing.expectEqualStrings(long[0..64], (try tell(&p.w, try set(a, notice, &.{ "content", "code" }, .{ .string = long[0..64] })))[0].code);
    const told = try tell(&p.w, notice);
    try testing.expectEqual(1, told.len);
    try testing.expectEqualStrings("m.unverified", told[0].code);
    try testing.expectEqualStrings(bob, told[0].sender);
    _ = try p.give(&p.b, try p.b.key());
    try testing.expectEqual(0, (try m.withheld(a, room, id)).len);
}

test "running out of memory while reading a room key or a message leaves everything as it was" {
    for ([_]bool{ true, false }) |keys| {
        var fail_index: usize = 0;
        var done = false;
        while (!done) : (fail_index += 1) {
            var p: Pair = undefined;
            try p.init();
            defer p.w.deinit();
            const a = p.w.a();
            const m = &p.w.m;
            const key = try p.b.key();
            const event = try p.b.event("$1", try p.b.text(room, "hello"));
            if (!keys) _ = try p.give(&p.b, key) else try p.b.f.send("m.room_key", key);
            const events = try p.w.server.take(alice.user, alice.device);
            var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_index });
            m.gpa = failing.allocator();
            p.w.memory.gpa = failing.allocator();
            const result: room_event.DecryptError!void = if (keys)
                (if (m.receiveSync(a, p.w.fixed.io(), t0, .{ .to_device = events, .next_batch = "t" })) |_| {} else |err| err)
            else
                (if (m.decrypt(a, room, event, .{})) |_| {} else |err| err);
            m.gpa = testing.allocator;
            p.w.memory.gpa = testing.allocator;
            if (result) |_| {
                done = true;
                try testing.expectEqual(1, try p.w.stored(.inbound));
                try testing.expectEqual(@as(usize, if (keys) 0 else 1), try p.w.stored(.replays));
            } else |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                try testing.expectEqual(@as(usize, if (keys) 0 else 1), try p.w.stored(.inbound));
                try testing.expectEqual(0, try p.w.stored(.replays));
                if (!keys) try expectBody("hello", try m.decrypt(a, room, event, .{}));
            }
        }
        try testing.expect(fail_index > 10);
    }
}
