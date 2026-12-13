// SPDX-License-Identifier: MIT

//! Olm messages both ways: with matrix-sdk-crypto, and with a device whose
//! messages are wrong in one place each.

const std = @import("std");
const json = @import("json.zig");
const harness = @import("harness.zig");
const identity = @import("identity.zig");
const machine = @import("machine.zig");
const olm_channel = @import("olm_channel.zig");
const room_test = @import("room_test.zig");
const todo = @import("todo.zig");
const txn = @import("txn.zig");

const matrix_json = @import("matrix-json");
const olm = @import("olm");

const testing = std.testing;
const Value = std.json.Value;
const World = harness.World;
const Fake = harness.Fake;
const alice = harness.alice;
const bob = "@bob:example.org";
const t0 = harness.t0;
const hour = 3600 * 1000;

fn ping(a: std.mem.Allocator, n: i64) !Value {
    return json.build(a, .{ .n = n });
}

test "messages go both ways between this machine and matrix-sdk-crypto" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    var peer: harness.Peer = try .init(a, "olm", @embedFile("testdata/olm.jsonl"));
    const sdk: harness.Sdk = try .init(&peer, &w.server, "bob", bob, "BOBDEVICE");
    _ = try sdk.pump();
    _ = try peer.call(.{ .op = "track", .m = "bob", .users = try harness.strings(a, &.{alice.user}) });
    _ = try sdk.pump();
    // He starts: a pre-key message from somebody we do not follow.
    try sdk.share("!one:example.org", &.{alice.user});
    const first = (try w.receive(t0))[0].room_key;
    try testing.expectEqualStrings(bob, first.sender.?);
    try testing.expectEqualStrings("!one:example.org", first.room);
    // He sends his device keys along, so the device is known although nobody asked for it.
    try testing.expectEqual(.unsigned_device, first.trust);
    try testing.expectEqual(49, w.m.account.one_time_keys.items.len);

    // We answer on the same session, twice, and the messages overtake each other.
    try testing.expectError(error.UnknownDevice, w.m.sendToDevice(io, bob, "BOBDEVICE", "org.example.ping", try ping(a, 1)));
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    for (1..3) |n| try w.m.sendToDevice(io, bob, "BOBDEVICE", "org.example.ping", try ping(a, @intCast(n)));
    const out = try w.outgoing(t0);
    try testing.expectEqual(2, out.len);
    try harness.send(&w.server, &w.m, io, t0, out[1]);
    try harness.send(&w.server, &w.m, io, t0, out[0]);
    const got = json.get(try sdk.sync(&.{}), "events").?.array.items;
    try testing.expectEqual(2, got.len);
    for (got, [_]i64{ 2, 1 }) |e, n| {
        const event = json.get(e, "decrypted").?;
        try testing.expectEqualStrings("org.example.ping", json.string(event, "type").?);
        try testing.expectEqual(n, json.integer(json.get(event, "content").?, "n").?);
        try testing.expectEqual(.unsigned_device, try harness.sdkTrust(json.get(e, "state").?));
    }
    // Both sides have received now: normal messages from here on.
    try sdk.share("!two:example.org", &.{alice.user});
    const waiting = w.server.inboxes.get("@alice:example.org ALICEDEVICE").?.items;
    const text = json.get(json.get(waiting[0], "content").?, "ciphertext").?.object.values()[0];
    try testing.expectEqual(1, json.integer(text, "type").?);
    try testing.expectEqualStrings("!two:example.org", (try w.receive(t0))[0].room_key.room);
    try testing.expectEqual(1, try w.stored(.olm_sessions));

    // Our side loses the session: his next message is lost, and a new session replaces it.
    {
        var t: txn.Txn = undefined;
        t.begin(&w.m);
        defer t.end();
        for (try t.scan(.olm_sessions, "")) |e| try t.delete(.olm_sessions, e.key);
        try t.commit(.durable);
    }
    try sdk.share("!three:example.org", &.{alice.user});
    try testing.expect((try w.receive(t0))[0] == .undecryptable);
    const claims = try w.outgoing(t0);
    try testing.expectEqual(1, claims.len);
    try testing.expectEqualStrings("/_matrix/client/v3/keys/claim", claims[0].target);
    try harness.expectJson(a, "{\"one_time_keys\":{\"@bob:example.org\":{\"BOBDEVICE\":\"signed_curve25519\"}},\"timeout\":10000}", claims[0].body);
    try w.pumpAll();
    const dummy = json.get(json.get(try sdk.sync(&.{}), "events").?.array.items[0], "decrypted").?;
    try testing.expectEqualStrings("m.dummy", json.string(dummy, "type").?);
    try peer.finish();
}

/// A world with a fake device of bob's that has a session with us.
const Pair = struct {
    w: World,
    f: Fake,

    fn init(p: *Pair) !void {
        try p.w.init();
        errdefer p.w.deinit();
        try p.f.init(&p.w.server, p.w.fixed.io(), bob, "BOBDEVICE");
        try p.f.connect();
    }

    fn deinit(p: *Pair) void {
        p.w.deinit();
    }

    fn follow(p: *Pair) !void {
        try p.w.m.trackUsers(&.{bob});
        try p.w.pumpAll();
    }
};

test "a sender we do not know yet is not a failed check: the message is kept, and its trust rises later" {
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    var payload = try p.f.payload("org.example.ping", try ping(a, 1));
    _ = payload.object.orderedRemove("sender_device_keys");
    const text = try json.text(a, payload);
    try p.w.server.deliver(alice.user, alice.device, try p.f.seal(text));
    const unknown = (try p.w.receive(t0))[0].decrypted;
    try testing.expectEqual(.unknown_device, unknown.sender_trust);
    try testing.expectEqual(null, unknown.sender_device);
    try testing.expectEqual(1, try p.w.stored(.olm_sessions));
    // The same words again, once his devices are known, then signed by him, then him verified.
    const him = p.w.person(bob, 10);
    const me = p.w.person(alice.user, 50);
    try me.publish();
    try p.follow();
    const Expect = struct {
        fn trust(q: *Pair, words: []const u8, want: identity.Trust) !void {
            try q.w.server.deliver(alice.user, alice.device, try q.f.seal(words));
            const d = (try q.w.receive(t0))[0].decrypted;
            try testing.expectEqual(want, d.sender_trust);
            try testing.expectEqualStrings("BOBDEVICE", d.sender_device.?);
        }
    };
    try Expect.trust(&p, text, .unsigned_device);
    try him.publish();
    const ssk = him.selfSigning();
    const keys = p.w.server.devices.getPtr(bob).?.object.getPtr("BOBDEVICE").?;
    keys.* = try json.clone(a, keys.*);
    try matrix_json.sign(a, keys, bob, try harness.keyName(a, &ssk), &ssk);
    _ = try p.w.refresh(bob);
    try Expect.trust(&p, text, .unverified_user);
    _ = try p.w.refresh(alice.user);
    try p.w.trustOwn();
    try me.signUser(bob);
    _ = try p.w.refresh(bob);
    try Expect.trust(&p, text, .verified);
    try p.w.person(bob, 20).publish();
    const other = p.w.person(bob, 20).selfSigning();
    keys.* = try json.clone(a, keys.*);
    try matrix_json.sign(a, keys, bob, try harness.keyName(a, &other), &other);
    _ = try p.w.refresh(bob);
    try Expect.trust(&p, text, .verification_violation);
}

test "a device that is not listed yet, signed by its owner" {
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const him = p.w.person(bob, 10);
    try him.publish();
    const ssk = him.selfSigning();
    him.removeDevice("BOBDEVICE");
    try p.follow();
    for ([_]bool{ false, true }, [_]identity.Trust{ .unsigned_device, .unverified_user }) |signed, want| {
        var payload = try p.f.payload("org.example.ping", try ping(a, 1));
        if (signed) try matrix_json.sign(a, payload.object.getPtr("sender_device_keys").?, bob, try harness.keyName(a, &ssk), &ssk);
        try p.w.server.deliver(alice.user, alice.device, try p.f.seal(try json.text(a, payload)));
        const d = (try p.w.receive(t0))[0].decrypted;
        try testing.expectEqual(want, d.sender_trust);
        try testing.expectEqualStrings("BOBDEVICE", d.sender_device.?);
    }
}

test "a message that names another sender, recipient or key is dropped, and nothing of it is kept" {
    const eve_user = "@eve:example.org";
    const Change = enum { sender, recipient, recipient_key, signing_key, no_signing_key, device_keys_user, device_keys_signature, device_keys_curve, device_keys_ed, dehydrated, not_json, duplicate, no_type, no_content, known_key };
    for (std.enums.values(Change)) |change| {
        var p: Pair = undefined;
        try p.init();
        defer p.deinit();
        const a = p.w.a();
        if (change == .known_key) try p.follow();
        var eve: Fake = undefined;
        try eve.init(&p.w.server, p.w.fixed.io(), eve_user, "EVEDEVICE");
        // Another device of bob's, whose keys are in order but are not those of the sender.
        var second: Fake = undefined;
        try second.init(&p.w.server, p.w.fixed.io(), bob, "SECOND");
        var v = try p.f.payload("org.example.ping", try ping(a, 1));
        const good = try json.text(a, v);
        const eve_key: Value = .{ .string = try json.base64(a, 32, &eve.account.ed25519Key()) };
        var why: olm_channel.ToDevice.Reason = .misattributed;
        var text: ?[]const u8 = null;
        switch (change) {
            .sender => try v.object.put(a, "sender", .{ .string = eve_user }),
            .recipient => try v.object.put(a, "recipient", .{ .string = eve_user }),
            .recipient_key => try v.object.getPtr("recipient_keys").?.object.put(a, "ed25519", eve_key),
            .signing_key => try v.object.getPtr("keys").?.object.put(a, "ed25519", eve_key),
            .no_signing_key => {
                _ = v.object.orderedRemove("keys");
                why = .malformed;
            },
            .device_keys_user => try v.object.put(a, "sender_device_keys", try eve.keys()),
            .device_keys_signature => try v.object.getPtr("sender_device_keys").?.object.put(a, "algorithms", .null),
            .device_keys_curve => {
                // Signed by the right key, for another curve25519 key.
                var mixed = p.f;
                mixed.account.identity = second.account.identity;
                try v.object.put(a, "sender_device_keys", try mixed.keys());
            },
            .device_keys_ed => {
                var mixed = p.f;
                mixed.account.signing = second.account.signing;
                try v.object.put(a, "sender_device_keys", try mixed.keys());
            },
            .dehydrated => {
                var keys = try p.f.keys();
                _ = keys.object.orderedRemove("signatures");
                try keys.object.put(a, "dehydrated", .{ .bool = true });
                try matrix_json.sign(a, &keys, bob, "ed25519:BOBDEVICE", &p.f.account);
                try v.object.put(a, "sender_device_keys", keys);
                why = .dehydrated_device;
            },
            .not_json => text = good[0 .. good.len - 1],
            .duplicate => text = try a.print("{{\"recipient\":\"@x:y\",{s}", .{good[1..]}),
            .no_type => _ = v.object.orderedRemove("type"),
            .no_content => _ = v.object.orderedRemove("content"),
            .known_key => {
                // The server's list names the key of the device; the message does not say who sent it.
                _ = v.object.orderedRemove("sender_device_keys");
                try v.object.getPtr("keys").?.object.put(a, "ed25519", eve_key);
            },
        }
        switch (change) {
            .not_json, .duplicate, .no_type, .no_content => why = .malformed,
            else => {},
        }
        const before = p.f.session; // `seal` advances it
        try p.w.server.deliver(alice.user, alice.device, try p.f.seal(text orelse try json.text(a, v)));
        const r = (try p.w.receive(t0))[0];
        try testing.expectEqual(why, r.ignored.why);
        try testing.expectEqual(50, p.w.m.account.one_time_keys.items.len);
        try testing.expectEqual(0, try p.w.stored(.olm_sessions));
        try testing.expectEqual(0, try p.w.stored(.claims));
        // The honest message with the same one-time key is read.
        p.f.session = before;
        try p.w.server.deliver(alice.user, alice.device, try p.f.seal(good));
        try testing.expect((try p.w.receive(t0))[0] == .decrypted);
        try testing.expectEqual(49, p.w.m.account.one_time_keys.items.len);
    }
}

test "events that are not encrypted for us" {
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const big = try a.alloc(u8, olm_channel.max_ciphertext_length + 1);
    @memset(big, 'A');
    const ours = try json.base64(a, 32, &p.w.m.account.curve25519Key());
    const Case = struct { []const u8, olm_channel.ToDevice.Reason };
    for ([_]Case{
        .{ "{\"type\":\"m.room_key\",\"sender\":\"@bob:example.org\",\"content\":{}}", .not_encrypted },
        .{ "{\"type\":\"m.forwarded_room_key\",\"sender\":\"@bob:example.org\",\"content\":{}}", .not_encrypted },
        .{ "{\"type\":\"m.secret.send\",\"sender\":\"@bob:example.org\",\"content\":{}}", .not_encrypted },
        .{ "{\"type\":\"m.x\",\"sender\":\"bob\",\"content\":{}}", .malformed },
        .{ "{\"type\":\"m.x\",\"content\":{}}", .malformed },
        .{ "{\"sender\":\"@bob:example.org\",\"content\":{}}", .malformed },
        .{ "{\"type\":\"m.x\",\"sender\":\"@bob:example.org\"}", .malformed },
        .{ "[]", .malformed },
        .{ "{\"type\":\"m.room.encrypted\",\"sender\":\"@bob:example.org\",\"content\":{}}", .malformed },
        .{ "{\"type\":\"m.room.encrypted\",\"sender\":\"@bob:example.org\",\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}", .unsupported_algorithm },
        .{ try a.print("{{\"type\":\"m.room.encrypted\",\"sender\":\"@bob:example.org\",\"content\":{{\"algorithm\":\"m.olm.v1.curve25519-aes-sha2\",\"sender_key\":\"{s}\",\"ciphertext\":{{\"x\":{{\"type\":0,\"body\":\"AA\"}}}}}}}}", .{ours}), .not_for_us },
        .{ try a.print("{{\"type\":\"m.room.encrypted\",\"sender\":\"@bob:example.org\",\"content\":{{\"algorithm\":\"m.olm.v1.curve25519-aes-sha2\",\"sender_key\":\"{s}\",\"ciphertext\":{{\"{s}\":{{\"type\":-1,\"body\":\"AA\"}}}}}}}}", .{ ours, ours }), .malformed },
        .{ try a.print("{{\"type\":\"m.room.encrypted\",\"sender\":\"@bob:example.org\",\"content\":{{\"algorithm\":\"m.olm.v1.curve25519-aes-sha2\",\"sender_key\":\"{s}\",\"ciphertext\":{{\"{s}\":{{\"type\":0,\"body\":\"{s}\"}}}}}}}}", .{ ours, ours, big }), .too_large },
    }) |c| {
        try p.w.server.deliver(alice.user, alice.device, try harness.parse(a, c[0]));
        try testing.expectEqual(c[1], (try p.w.receive(t0))[0].ignored.why);
    }
    const largest = try a.print("{{\"type\":\"m.room.encrypted\",\"sender\":\"@bob:example.org\",\"content\":{{\"algorithm\":\"m.olm.v1.curve25519-aes-sha2\",\"sender_key\":\"{s}\",\"ciphertext\":{{\"{s}\":{{\"type\":0,\"body\":\"{s}\"}}}}}}}}", .{ ours, ours, big[1..] });
    try p.w.server.deliver(alice.user, alice.device, try harness.parse(a, largest));
    try testing.expect((try p.w.receive(t0))[0] == .undecryptable);
    // One that seems to be from this device asks nobody for a new session.
    try testing.expect((try p.w.m.device(a, alice.user, alice.device)) != null);
    try p.w.server.deliver(alice.user, alice.device, try room_test.set(a, try harness.parse(a, largest), &.{"sender"}, .{ .string = alice.user }));
    try testing.expect((try p.w.receive(t0))[0] == .undecryptable);
    try testing.expectEqual(0, try p.w.stored(.claims));
    // Nor does one from a device that does not know Olm.
    const b = p.w.person(bob, 10);
    const theirs = p.f.account.curve25519Key();
    b.removeDevice("BOBDEVICE");
    for ([_][]const u8{ "m.megolm.v1.aes-sha2", "m.olm.v1.curve25519-aes-sha2" }, 0..) |algorithm, n| {
        var v = try harness.deviceKeys(a, bob, "OTHER", 33, &.{algorithm});
        try v.object.getPtr("keys").?.object.put(a, "curve25519:OTHER", .{ .string = try json.base64(a, 32, &theirs) });
        _ = v.object.orderedRemove("signatures");
        try matrix_json.sign(a, &v, bob, "ed25519:OTHER", &harness.Key.init(33));
        try p.w.server.devices.getPtr(bob).?.object.put(a, "OTHER", v);
        try p.w.m.trackUsers(&.{bob});
        try p.w.pumpAll();
        _ = try p.w.refresh(bob);
        try p.w.server.deliver(alice.user, alice.device, try room_test.set(a, try harness.parse(a, largest), &.{ "content", "sender_key" }, .{ .string = try json.base64(a, 32, &theirs) }));
        try testing.expect((try p.w.receive(t0))[0] == .undecryptable);
        try testing.expectEqual(n, try p.w.stored(.claims));
    }
    const plain = try harness.parse(a, "{\"type\":\"org.example.ping\",\"sender\":\"@bob:example.org\",\"content\":{}}");
    try p.w.server.deliver(alice.user, alice.device, plain);
    try testing.expectEqualStrings("org.example.ping", json.string((try p.w.receive(t0))[0].plaintext, "type").?);
}

test "a device that cannot be understood gets one new session an hour" {
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const send = struct {
        fn broken(q: *Pair, now_ms: i64) !void {
            var e = try q.f.seal("{}");
            const texts = e.object.getPtr("content").?.object.getPtr("ciphertext").?;
            try texts.object.values()[0].object.put(q.w.a(), "body", .{ .string = "AAAA" });
            try q.w.server.deliver(alice.user, alice.device, e);
            try testing.expect((try q.w.receive(now_ms))[0] == .undecryptable);
        }
        fn claims(q: *Pair, now_ms: i64) !usize {
            var n: usize = 0;
            for (try q.w.outgoing(now_ms)) |r| n += @intFromBool(r.kind == .keys_claim);
            return n;
        }
    };
    try send.broken(&p, t0);
    try testing.expectEqual(0, try send.claims(&p, t0)); // we do not know whose device it is
    try p.follow();
    try send.broken(&p, t0);
    try testing.expectEqual(1, try send.claims(&p, t0));
    // He has no keys: less and less often, and more broken messages change nothing.
    try p.w.pumpAll();
    try send.broken(&p, t0 + 1);
    try testing.expectEqual(0, try send.claims(&p, t0 + todo.min_retry_ms - 1));
    try testing.expectEqual(1, try send.claims(&p, t0 + todo.min_retry_ms));
    // A key he did not sign is no key.
    const made = try p.f.account.generateOneTimeKeys(a, p.w.fixed.io(), 2);
    const upload = struct {
        fn key(q: *Pair, public: *const [32]u8, signer: anytype) !void {
            const al = q.w.a();
            var v = try json.build(al, .{ .key = try json.base64(al, 32, public) });
            try matrix_json.sign(al, &v, bob, "ed25519:BOBDEVICE", signer);
            var one: std.json.ObjectMap = .empty;
            try one.put(al, "signed_curve25519:AAAAAA", v);
            try q.w.server.one_time.put(al, "@bob:example.org BOBDEVICE", .{ .object = one });
        }
    }.key;
    try upload(&p, &made.created[0], &harness.Key.init(77));
    const later = t0 + todo.min_retry_ms;
    _ = try harness.pump(&p.w.server, &p.w.m, p.w.fixed.io(), later);
    try testing.expectEqual(0, try p.w.stored(.olm_sessions));
    try testing.expectEqual(0, try send.claims(&p, later + 2 * todo.min_retry_ms - 1));
    // A good one: a session, and the device is told.
    try upload(&p, &made.created[0], &p.f.account);
    const at = later + 2 * todo.min_retry_ms;
    _ = try harness.pump(&p.w.server, &p.w.m, p.w.fixed.io(), at);
    try testing.expectEqual(1, try p.w.stored(.olm_sessions));
    const inbox = try p.w.server.take(bob, "BOBDEVICE");
    try testing.expectEqual(1, inbox.len);
    // Within the hour nothing new, after it one more.
    try send.broken(&p, at + hour);
    try testing.expectEqual(0, try send.claims(&p, at + hour));
    try send.broken(&p, at + hour + 1);
    try testing.expectEqual(1, try send.claims(&p, at + hour + 1));
    // Without a new one nothing is said in the old one, which he may not have.
    _ = try harness.pump(&p.w.server, &p.w.m, p.w.fixed.io(), at + hour + 1);
    try testing.expectEqual(0, (try p.w.server.take(bob, "BOBDEVICE")).len);
    const again = at + hour + 1 + todo.min_retry_ms;
    // A clock that was set back does not hold it up.
    try upload(&p, &made.created[1], &p.f.account);
    _ = try harness.pump(&p.w.server, &p.w.m, p.w.fixed.io(), again);
    try testing.expectEqual(2, try p.w.stored(.olm_sessions));
    try send.broken(&p, again + 1);
    try testing.expectEqual(0, try send.claims(&p, again + 1));
    try send.broken(&p, at - 1);
    try testing.expectEqual(1, try send.claims(&p, at - 1));
}

test "a device that is gone or lost its key is not asked about when the answer comes" {
    for ([_]bool{ true, false }) |gone| {
        var p: Pair = undefined;
        try p.init();
        defer p.deinit();
        const a = p.w.a();
        const io = p.w.fixed.io();
        try p.follow();
        try testing.expectError(error.NoSession, p.w.m.sendToDevice(io, bob, "BOBDEVICE", "x", .null));
        const claim = (try p.w.outgoing(t0))[0];
        try testing.expectEqual(.keys_claim, claim.kind);
        const listed = &p.w.server.devices.getPtr(bob).?.object;
        if (gone) {
            _ = listed.orderedRemove("BOBDEVICE");
        } else {
            var v = try json.clone(a, listed.get("BOBDEVICE").?);
            _ = v.object.getPtr("keys").?.object.orderedRemove("curve25519:BOBDEVICE");
            _ = v.object.orderedRemove("signatures");
            try matrix_json.sign(a, &v, bob, "ed25519:BOBDEVICE", &p.f.account);
            try listed.put(a, "BOBDEVICE", v);
        }
        try p.w.sync(&.{bob}, &.{});
        for (try p.w.outgoing(t0)) |r| if (r.kind == .keys_query) try harness.send(&p.w.server, &p.w.m, io, t0, r);
        try testing.expectEqual(1, try p.w.stored(.claims));
        try harness.send(&p.w.server, &p.w.m, io, t0, claim);
        try testing.expectEqual(0, try p.w.stored(.claims));
    }
}

test "five sessions are kept, and the one that received last is written with" {
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const io = p.w.fixed.io();
    try p.follow();
    var all: [olm_channel.max_sessions + 1]olm.Session = undefined;
    for (&all, 0..) |*s, i| {
        try p.f.connect();
        try p.f.send("org.example.ping", try ping(a, @intCast(i)));
        s.* = p.f.session;
        try testing.expect((try p.w.receive(t0))[0] == .decrypted);
    }
    try testing.expectEqual(olm_channel.max_sessions, try p.w.stored(.olm_sessions));
    const reads = struct {
        fn f(q: *Pair, s: *olm.Session) !bool {
            q.f.session = s.*;
            try q.f.send("org.example.ping", try ping(q.w.a(), 9));
            s.* = q.f.session;
            return (try q.w.receive(t0))[0] == .decrypted;
        }
    }.f;
    try testing.expect(!try reads(&p, &all[0])); // gone, and its one-time key with it
    // Writing uses the session of the last message read, whatever its age.
    for ([_]usize{ 2, 5, 3 }) |i| {
        try testing.expect(try reads(&p, &all[i]));
        try p.w.m.sendToDevice(io, bob, "BOBDEVICE", "org.example.ping", try ping(a, 1));
        try p.w.pumpAll();
        const e = (try p.w.server.take(bob, "BOBDEVICE"))[0];
        const text = json.get(json.get(e, "content").?, "ciphertext").?.object.values()[0];
        const message = try olm.OlmMessage.fromBase64(a, @intCast(json.integer(text, "type").?), json.string(text, "body").?);
        for (&all, 0..) |*s, j| {
            var copy = s.*;
            const ok = if (copy.decrypt(a, &message, io)) |_| true else |_| false;
            try testing.expectEqual(i == j, ok);
        }
    }
    try testing.expectEqual(olm_channel.max_sessions, try p.w.stored(.olm_sessions));
    // Session 1 is the oldest one read now: the next new one takes its place.
    try p.f.connect();
    try p.f.send("org.example.ping", try ping(a, 1));
    try testing.expect((try p.w.receive(t0))[0] == .decrypted);
    try testing.expect(!try reads(&p, &all[1]));
    try testing.expect(try reads(&p, &all[4]));
}

test "a message waits in the store until the server has it" {
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const io = p.w.fixed.io();
    try p.follow();
    try testing.expectError(error.NoSession, p.w.m.sendToDevice(io, bob, "BOBDEVICE", "x", try ping(a, 1)));
    try testing.expectEqual(1, try p.w.stored(.claims));
    try testing.expectError(error.UnsupportedDevice, p.w.m.sendToDevice(io, alice.user, alice.device, "x", try ping(a, 1)));
    try p.f.send("x", try ping(a, 1));
    _ = try p.w.receive(t0);
    {
        var t: txn.Txn = undefined;
        t.begin(&p.w.m);
        defer t.end();
        for (try t.scan(.claims, "")) |e| try t.delete(.claims, e.key);
        try t.commit(.durable);
    }
    for (0..3) |n| try p.w.m.sendToDevice(io, bob, "BOBDEVICE", "x", try ping(a, @intCast(n)));
    const before = try p.w.outgoing(t0);
    try testing.expectEqual(3, before.len);
    p.w.m.deinit();
    try p.w.m.open(testing.allocator, io, t0, p.w.memory.store(), alice);
    const after = try p.w.outgoing(t0);
    for (before, after) |x, y| {
        try testing.expectEqualStrings(x.target, y.target);
        try testing.expectEqualStrings(try harness.canonical(a, x.body), try harness.canonical(a, y.body));
    }
    try p.w.m.failed(&after[0].id, .retry);
    try testing.expectEqual(3, (try p.w.outgoing(t0)).len);
    try p.w.m.failed(&after[0].id, .refused);
    _ = try p.w.m.completed(a, io, t0, &after[2].id, json.emptyObject());
    try testing.expectError(error.UnknownRequest, p.w.m.completed(a, io, t0, &after[2].id, json.emptyObject()));
    try testing.expectError(error.UnknownRequest, p.w.m.failed(&after[0].id, .retry));
    const left = try p.w.outgoing(t0);
    try testing.expectEqual(1, left.len);
    try testing.expectEqualStrings(&after[1].id, &left[0].id);
    // More than the machine reads of them at once.
    for (0..70) |n| try p.w.m.sendToDevice(io, bob, "BOBDEVICE", "x", try ping(a, @intCast(n)));
    const many = try p.w.outgoing(t0);
    try testing.expectEqual(71, many.len);
    for (many[1..]) |r| _ = try p.w.m.completed(a, io, t0, &r.id, json.emptyObject());
    // A text too long for Olm is refused and costs nothing.
    const huge = try a.alloc(u8, 1 << 20);
    @memset(huge, 'x');
    try testing.expectError(error.TooLarge, p.w.m.sendToDevice(io, bob, "BOBDEVICE", "x", .{ .string = huge }));
    try testing.expectEqual(1, (try p.w.outgoing(t0)).len);
    // A name that is no id, in the store.
    const s = p.w.memory.store();
    const generation = (try s.get(a, .meta, "generation")).?;
    try s.commit(.{ .table = .meta, .key = "generation", .value = generation }, &.{.{ .table = .outbox, .key = "short", .value = (try s.scan(a, .outbox, "", null, 1))[0].value }}, .durable);
    try testing.expectError(error.CorruptStore, p.w.outgoing(t0));
}

test "running out of memory while reading or writing a message leaves everything as it was" {
    for ([_]bool{ true, false }) |reading| {
        var fail_index: usize = 0;
        var done = false;
        while (!done) : (fail_index += 1) {
            var p: Pair = undefined;
            try p.init();
            defer p.deinit();
            const a = p.w.a();
            const io = p.w.fixed.io();
            try p.follow();
            if (!reading) {
                try p.f.send("x", try ping(a, 1));
                _ = try p.w.receive(t0);
            }
            try p.f.send("x", try ping(a, 2));
            const events = try p.w.server.take(alice.user, alice.device);
            const sessions = try p.w.memory.store().scan(a, .olm_sessions, "", null, 10);
            const keys = p.w.m.account.one_time_keys.items.len;
            var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_index });
            p.w.m.gpa = failing.allocator();
            p.w.memory.gpa = failing.allocator();
            const result: machine.Machine.SendError!void = if (reading)
                (if (p.w.m.receiveSync(a, io, t0, .{ .to_device = events, .next_batch = "t" })) |r| std.debug.assert(r.to_device[0] == .decrypted) else |err| err)
            else
                p.w.m.sendToDevice(io, bob, "BOBDEVICE", "x", try ping(a, 3));
            p.w.m.gpa = testing.allocator;
            p.w.memory.gpa = testing.allocator;
            if (result) |_| {
                done = true;
                if (reading) try testing.expectEqual(keys - 1, p.w.m.account.one_time_keys.items.len);
                if (!reading) try testing.expectEqual(1, (try p.w.outgoing(t0)).len);
            } else |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                try testing.expectEqual(keys, p.w.m.account.one_time_keys.items.len);
                try testing.expectEqualDeep(sessions, try p.w.memory.store().scan(a, .olm_sessions, "", null, 10));
                try testing.expectEqual(0, (try p.w.outgoing(t0)).len);
                try testing.expectEqualStrings("s", p.w.m.nextBatch() orelse "s");
                // The same call again.
                if (reading) {
                    const again = try p.w.m.receiveSync(a, io, t0, .{ .to_device = events, .next_batch = "t" });
                    try testing.expect(again.to_device[0] == .decrypted);
                }
            }
        }
        try testing.expect(fail_index > 10);
    }
}
