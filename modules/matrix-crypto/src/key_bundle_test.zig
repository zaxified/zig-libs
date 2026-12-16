// SPDX-License-Identifier: MIT

//! Room keys for people who are invited, with matrix-sdk-crypto and between
//! machines of ours.

const std = @import("std");
const attachment = @import("attachment.zig");
const gossip_test = @import("gossip_test.zig");
const harness = @import("harness.zig");
const json = @import("json.zig");
const key_bundle = @import("key_bundle.zig");
const machine = @import("machine.zig");
const record = @import("record.zig");
const room_key = @import("room_key.zig");
const room_test = @import("room_test.zig");
const store = @import("store.zig");
const txn = @import("txn.zig");
const megolm = @import("megolm");

const Allocator = std.mem.Allocator;
const testing = std.testing;
const Value = std.json.Value;
const Machine = machine.Machine;
const World = harness.World;
const alice = harness.alice;
const bob = "@bob:example.org";
const carol = "@carol:example.org";
const room = room_test.room;
const stored_secrets = @import("stored_secrets.zig");
const expectBody = gossip_test.expectBody;
const say = gossip_test.say;
const set = room_test.set;
const t0 = harness.t0;
const url = "mxc://example.org/bundle";

const shared: machine.RoomSettings = .{ .history_visibility = .shared, .recipients = .all_devices };
const private: machine.RoomSettings = .{ .history_visibility = .joined, .recipients = .all_devices };

fn prepare(w: *World, m: *Machine, members: []const []const u8, settings: machine.RoomSettings) !void {
    for (0..6) |_| {
        const r = try m.prepareRoom(w.a(), w.fixed.io(), t0, room, members, settings);
        if (r.state == .ready) return;
        _ = try harness.pump(&w.server, m, w.fixed.io(), t0);
    }
    return error.NotReady;
}

/// What a server has in its media repository, and what opens it.
const Upload = struct { made: machine.KeyBundle, file: attachment.File };

fn make(w: *World, m: *Machine, user: []const u8) !Upload {
    var out: Upload = undefined;
    out.made = (try m.makeKeyBundle(w.a(), w.fixed.io(), room, user, &out.file)).?;
    return out;
}

fn share(w: *World, m: *Machine, user: []const u8, file: *const attachment.File) !machine.SharedKeyBundle {
    for (0..6) |_| {
        const r = try m.shareKeyBundle(w.a(), w.fixed.io(), room, user, url, file, .{});
        _ = try harness.pump(&w.server, m, w.fixed.io(), t0);
        if (r.state != .send_outgoing) return r;
    }
    return error.NotShared;
}

/// The text in an upload.
fn opened(w: *World, u: *const Upload) !Value {
    const text = try w.a().dupe(u8, u.made.data);
    try attachment.decrypt(&u.file, text);
    return harness.parse(w.a(), text);
}

fn sessionOf(event: Value) []const u8 {
    return json.string(json.get(event, "content").?, "session_id").?;
}

fn storedIn(w: *World, s: *store.MemoryStore, table: store.Table) !usize {
    return (try s.store().scan(w.a(), table, "", null, 5000)).len;
}

// ---- with matrix-sdk-crypto ----

test "matrix-sdk-crypto reads a room with our bundle, and we with its" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    var peer: harness.Peer = try .init(a, "key_bundle", @embedFile("testdata/key_bundle.jsonl"));
    const sdk: harness.Sdk = try .init(&peer, &w.server, "bob", bob, "BOBDEVICE");
    _ = try sdk.pump();
    try sdk.bootstrap();
    try w.m.bootstrapCrossSigning(io, .missing);
    try w.pumpAll();
    _ = try peer.call(.{ .op = "track", .m = "bob", .users = try harness.strings(a, &.{alice.user}) });
    _ = try sdk.pump();

    // Alice writes to herself, first with a history that may be shared.
    try prepare(&w, &w.m, &.{alice.user}, shared);
    const open = [_]Value{ try say(&w, &w.m, "$1", "for all"), try say(&w, &w.m, "$2", "for all, too") };
    try prepare(&w, &w.m, &.{alice.user}, private);
    const closed = try say(&w, &w.m, "$3", "for members");
    const up = try make(&w, &w.m, bob);
    try testing.expectEqual(1, up.made.keys);
    try testing.expectEqual(1, up.made.withheld);
    const given = try share(&w, &w.m, bob, &up.file);
    try testing.expectEqual(.queued, given.state);
    try testing.expectEqual(1, given.devices);
    _ = try sdk.sync(&.{});
    const where = try peer.call(.{ .op = "bundle_where", .m = "bob", .room = room, .user = alice.user });
    try testing.expectEqualStrings(room, json.string(where, "room_id").?);
    try testing.expectEqualStrings(url, json.string(json.get(where, "file").?, "url").?);
    var file: attachment.File = undefined;
    try file.parse(json.get(where, "file").?);
    try testing.expectEqualDeep(up.file, file);
    _ = try peer.call(.{ .op = "bundle_receive", .m = "bob", .room = room, .user = alice.user, .bundle = try opened(&w, &up) });
    for (open, [_][]const u8{ "for all", "for all, too" }) |event, text| {
        const read = try peer.call(.{ .op = "decrypt", .m = "bob", .room = room, .event = event, .require = "untrusted" });
        try testing.expectEqualStrings(text, json.string(json.get(json.get(read, "event").?, "content").?, "body").?);
        try testing.expectEqualStrings(alice.user, json.string(read, "forwarder").?);
    }
    try testing.expectError(error.Refused, peer.call(.{ .op = "decrypt", .m = "bob", .room = room, .event = closed, .require = "untrusted" }));
    try testing.expectEqualStrings("m.history_not_shared", (try peer.call(.{ .op = "withheld", .m = "bob", .room = room, .session_id = sessionOf(closed) })).string);

    // And Bob invites Alice to a room of his.
    const his = "!his:example.org";
    const his_url = "mxc://example.org/his";
    const none = try harness.strings(a, &.{});
    _ = try peer.call(.{ .op = "share", .m = "bob", .room = his, .users = none, .strategy = "all", .history_visibility = "shared" });
    const his_open = try sdk.say(his, "$1", try json.build(a, .{ .msgtype = "m.text", .body = "his" }));
    _ = try peer.call(.{ .op = "discard", .m = "bob", .room = his });
    _ = try peer.call(.{ .op = "share", .m = "bob", .room = his, .users = none, .strategy = "all", .history_visibility = "joined" });
    const his_closed = try sdk.say(his, "$2", try json.build(a, .{ .msgtype = "m.text", .body = "not yet" }));
    const bundle = try json.text(a, try peer.call(.{ .op = "bundle_build", .m = "bob", .room = his }));
    try attachment.encrypt(&file, io, bundle);
    const missing = try peer.call(.{ .op = "missing_sessions", .m = "bob", .users = try harness.strings(a, &.{alice.user}) });
    if (missing != .null) try sdk.send(missing);
    const content = try json.build(a, .{ .room_id = his, .file = try file.content(a, his_url) });
    for ((try peer.call(.{ .op = "bundle_share", .m = "bob", .user = alice.user, .content = content })).array.items) |r| try sdk.send(r);

    const came = try w.receive(t0);
    try testing.expectEqual(1, came.len);
    try testing.expectEqualDeep(key_bundle.Arrived{ .room = his, .sender = bob }, came[0].key_bundle);
    try testing.expectEqual(0, (try w.m.keyBundles(a, t0)).len);
    try w.m.expectKeyBundle(t0, his, bob);
    try w.pumpAll();
    const waiting = try w.m.keyBundles(a, t0);
    try testing.expectEqual(1, waiting.len);
    try testing.expectEqualDeep(machine.WaitingKeyBundle{ .room = his, .sender = bob, .url = his_url, .state = .ready }, waiting[0]);
    const got = try w.m.importKeyBundle(a, io, t0, his, bundle);
    try testing.expectEqual(1, got.keys.len);
    try testing.expectEqualStrings(bob, got.keys[0].given_by.?);
    const d = try w.m.decrypt(a, his, his_open, .{});
    try expectBody("his", d);
    try testing.expectEqual(.bundle, d.source);
    try testing.expectEqual(.unknown_device, d.trust);
    try testing.expectEqualStrings(bob, d.given_by.?);
    try testing.expectError(error.MissingRoomKey, w.m.decrypt(a, his, his_closed, .{}));
    const why = try w.m.withheld(a, his, sessionOf(his_closed));
    try testing.expectEqual(1, why.len);
    try testing.expectEqualStrings("m.history_not_shared", why[0].code);
    try testing.expectEqualStrings(bob, why[0].sender);
    try testing.expectEqual(0, (try w.m.keyBundles(a, t0)).len);
    try peer.finish();
}

// ---- alone ----

/// Alice, and Bob with an identity of his own, both with machines of this module.
const Two = struct {
    w: World,
    b: harness.Other,

    fn init(p: *Two) !void {
        try p.w.init();
        errdefer p.w.deinit();
        try p.b.init(&p.w, bob, "BOBDEVICE");
        for ([_]*Machine{ &p.w.m, &p.b.m }) |m| {
            try m.bootstrapCrossSigning(p.w.fixed.io(), .missing);
            _ = try harness.pump(&p.w.server, m, p.w.fixed.io(), t0);
        }
    }

    fn deinit(p: *Two) void {
        p.b.deinit();
        p.w.deinit();
    }

    /// Alice has a key for the room that may be shared, and one that may not.
    fn write(p: *Two) ![2]Value {
        try prepare(&p.w, &p.w.m, &.{alice.user}, shared);
        const open = try say(&p.w, &p.w.m, "$open", "open");
        try prepare(&p.w, &p.w.m, &.{alice.user}, private);
        return .{ open, try say(&p.w, &p.w.m, "$closed", "closed") };
    }

    fn give(p: *Two) !Upload {
        const up = try make(&p.w, &p.w.m, bob);
        const r = try share(&p.w, &p.w.m, bob, &up.file);
        try testing.expectEqual(.queued, r.state);
        try testing.expectEqual(1, r.devices);
        return up;
    }

    /// Share `text` with Bob as if it was a bundle.
    fn giveText(p: *Two, from: *Machine, text: []const u8) ![]const u8 {
        const data = try p.w.a().dupe(u8, text);
        var file: attachment.File = undefined;
        try attachment.encrypt(&file, p.w.fixed.io(), data);
        try testing.expectEqual(1, (try share(&p.w, from, bob, &file)).devices);
        _ = try p.b.sync();
        return data;
    }

    /// Bob accepts an invitation and asks for what `outgoing` has.
    fn accept(p: *Two, now_ms: i64, inviter: []const u8) !void {
        try p.b.m.expectKeyBundle(now_ms, room, inviter);
        _ = try harness.pump(&p.w.server, &p.b.m, p.w.fixed.io(), now_ms);
    }

    fn state(p: *Two, now_ms: i64) !?machine.WaitingKeyBundle.State {
        const all = try p.b.m.keyBundles(p.w.a(), now_ms);
        return if (all.len == 0) null else all[0].state;
    }

    fn import(p: *Two, data: []const u8) Machine.ImportKeyBundleError!machine.Imported {
        return p.b.m.importKeyBundle(p.w.a(), p.w.fixed.io(), t0, room, data);
    }
};

/// `{"room_keys":[key],"withheld":[notice]}`
fn bundleOf(a: Allocator, keys: []const Value, notices: []const Value) ![]const u8 {
    var lists: [2]std.json.Array = @splat(.init(a));
    try lists[0].appendSlice(keys);
    try lists[1].appendSlice(notices);
    return json.text(a, try json.build(a, .{ .room_keys = Value{ .array = lists[0] }, .withheld = Value{ .array = lists[1] } }));
}

test "a bundle gives what the makers of its sessions allow, and the next one passes on both" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const m = &p.b.m;
    const said = try p.write();
    const up = try p.give();
    const in = try opened(&p.w, &up);
    // The members the specification lists, and no others.
    const key = json.get(in, "room_keys").?.array.items[0];
    for ([_][]const u8{ "algorithm", "room_id", "sender_claimed_keys", "sender_key", "session_id", "session_key" }) |name|
        try testing.expect(json.get(key, name) != null);
    try testing.expectEqual(6, key.object.count());
    const notice = json.get(in, "withheld").?.array.items[0];
    try testing.expectEqualStrings(sessionOf(said[1]), json.string(notice, "session_id").?);
    try testing.expectEqualStrings(alice.device, json.string(notice, "from_device").?);
    try testing.expectEqual(null, json.get(notice, "session_key"));

    const came = try p.b.sync();
    try testing.expectEqualStrings(alice.user, came[0].key_bundle.sender);
    try testing.expectError(error.NoKeyBundle, p.import(up.made.data));
    try p.accept(t0, alice.user);
    try testing.expectEqual(.ready, (try p.state(t0)).?);
    try testing.expectEqual(1, (try p.import(up.made.data)).keys.len);
    const d = try m.decrypt(a, room, said[0], .{});
    try expectBody("open", d);
    try testing.expectEqualStrings(alice.user, d.given_by.?);
    try testing.expectError(error.SenderNotTrusted, m.decrypt(a, room, said[0], .{ .require = .cross_signed }));
    try testing.expectError(error.MissingRoomKey, m.decrypt(a, room, said[1], .{}));
    // Once.
    try testing.expectError(error.NoKeyBundle, p.import(up.made.data));
    try testing.expectEqual(0, try storedIn(&p.w, &p.b.memory, .key_bundles));

    // Bob, who has the first key out of the bundle and knows of the other one, invites Carol.
    const next = try make(&p.w, m, carol);
    try testing.expectEqual(1, next.made.keys);
    try testing.expectEqual(1, next.made.withheld);
    const passed = try opened(&p.w, &next);
    try harness.expectJson(a, try json.text(a, json.get(in, "room_keys").?), json.get(passed, "room_keys").?);
    try harness.expectJson(a, try json.text(a, try set(a, notice, &.{"from_device"}, .{ .string = "BOBDEVICE" })), json.get(passed, "withheld").?.array.items[0]);
    // The notice is gone when the key comes.
    try prepare(&p.w, &p.w.m, &.{ alice.user, bob }, private);
    _ = try p.b.sync();
    try testing.expectEqual(0, (try m.withheld(a, room, sessionOf(said[1]))).len);
}

test "there is no bundle without a key or a notice for it, and none for nobody" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const io = p.w.fixed.io();
    const m = &p.w.m;
    var file: attachment.File = undefined;
    try testing.expectEqual(null, try m.makeKeyBundle(a, io, room, bob, &file));
    _ = try p.write();
    try testing.expectEqual(null, try m.makeKeyBundle(a, io, "!other:example.org", bob, &file));
    try testing.expectError(error.InvalidRoomId, m.makeKeyBundle(a, io, "room", bob, &file));
    for ([_][]const u8{ "bob", alice.user }) |user| {
        try testing.expectError(error.InvalidUserId, m.makeKeyBundle(a, io, room, user, &file));
        try testing.expectError(error.InvalidUserId, m.shareKeyBundle(a, io, room, user, url, &file, .{}));
    }
    const up = try make(&p.w, m, bob);
    try testing.expectError(error.InvalidRoomId, m.shareKeyBundle(a, io, "room", bob, url, &up.file, .{}));
    for ([_][]const u8{ "https://example.org/bundle", "mxc://example.org/" ++ @as([1024]u8, @splat('a')) }) |bad|
        try testing.expectError(error.InvalidMxcUri, m.shareKeyBundle(a, io, room, bob, bad, &up.file, .{}));
    // 1024 bytes of address are the most that are taken.
    const prefix = "mxc://example.org/";
    const longest = prefix ++ @as([1024 - prefix.len]u8, @splat('a'));
    try testing.expectEqual(1024, longest.len);
    _ = try m.shareKeyBundle(a, io, room, bob, longest, &up.file, .{});
    try testing.expectError(error.InvalidMxcUri, m.shareKeyBundle(a, io, room, bob, longest ++ "a", &up.file, .{}));
    p.w.fixed.secure_draws = 0;
    try testing.expectError(error.EntropyUnavailable, m.makeKeyBundle(a, io, room, bob, &file));
}

test "a bundle goes to devices their owner signed, whatever was decided here" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    try prepare(&w, &w.m, &.{alice.user}, shared);
    const up = try make(&w, &w.m, bob);
    const nobody = try share(&w, &w.m, bob, &up.file);
    try testing.expectEqual(0, nobody.devices);
    try testing.expectEqual(.unknown_devices, nobody.left_out[0].why);
    const b = w.person(bob, 60);
    try b.publish();
    for ([_][]const u8{ "SIGNED", "BLOCKED", "UNSIGNED", "IGNORED", "NOKEY" }, 70..) |name, seed| {
        try b.device(name, @intCast(seed), seed < 72 or seed == 74);
        if (seed != 74) try b.oneTimeKey(name, @intCast(seed));
    }
    // Nobody tells us that he has devices now: making a bundle asks.
    _ = try make(&w, &w.m, bob);
    try w.pumpAll();
    try w.m.setLocalTrust(bob, "BLOCKED", .blacklisted);
    try w.m.setLocalTrust(bob, "UNSIGNED", .verified);
    try w.m.setLocalTrust(bob, "IGNORED", .ignored);
    const r = try share(&w, &w.m, bob, &up.file);
    try testing.expectEqual(1, r.devices);
    try testing.expectEqual(1, (try w.server.take(bob, "SIGNED")).len);
    var text: std.ArrayList(u8) = .empty;
    for (r.left_out) |l| {
        try text.print(a, "{s} {t}\n", .{ l.device.?, l.why });
        try testing.expectEqual(0, (try w.server.take(bob, l.device.?)).len);
    }
    try testing.expectEqualStrings("NOKEY no_session\nBLOCKED blacklisted\nIGNORED unverified\nUNSIGNED unverified\n", text.items);
    // Nor to one that nobody here has verified, if that is asked for.
    const strict = try w.m.shareKeyBundle(a, w.fixed.io(), room, bob, url, &up.file, .{ .only_verified = true });
    try testing.expectEqual(.queued, strict.state);
    try testing.expectEqual(0, strict.devices);
    // Another identity than the one seen first: nothing before the user has decided.
    try w.person(bob, 80).publish();
    _ = try w.refresh(bob);
    const blocked = try w.m.shareKeyBundle(a, w.fixed.io(), room, bob, url, &up.file, .{});
    try testing.expectEqual(.blocked, blocked.state);
    try testing.expectEqual(.identity_changed, blocked.blocked.?.why);
    try testing.expectEqualStrings(bob, blocked.blocked.?.user);
    try testing.expectEqual(0, (try w.outgoing(t0)).len);
}

test "who got the running key in a bundle and is no member ends it" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const m = &p.w.m;
    try prepare(w, m, &.{alice.user}, shared);
    const first = sessionOf(try say(w, m, "$1", "1"));
    _ = try p.give();
    try testing.expectError(error.RoomNotReady, say(w, m, "$2", "2"));
    // He is invited: the key goes on.
    try prepare(w, m, &.{ alice.user, bob }, shared);
    try testing.expectEqualStrings(first, sessionOf(try say(w, m, "$2", "2")));
    try prepare(w, m, &.{alice.user}, shared);
    const second = sessionOf(try say(w, m, "$3", "3"));
    try testing.expect(!std.mem.eql(u8, first, second));
    // The invitation fails.
    _ = try p.give();
    // Whoever got the key can read on: the room waits for a `prepareRoom`, though no new session was made.
    try testing.expectError(error.RoomNotReady, say(w, m, "$3b", "3b"));
    try prepare(w, m, &.{alice.user}, shared);
    try testing.expect(!std.mem.eql(u8, second, sessionOf(try say(w, m, "$4", "4"))));
    // A key that was only named in the bundle stays.
    try prepare(w, m, &.{alice.user}, private);
    const closed = sessionOf(try say(w, m, "$5", "5"));
    _ = try p.give();
    try prepare(w, m, &.{alice.user}, private);
    try testing.expectEqualStrings(closed, sessionOf(try say(w, m, "$6", "6")));
    // Nobody got this one.
    const up = try make(w, m, carol);
    try testing.expectEqual(0, (try share(w, m, carol, &up.file)).devices);
    try prepare(w, m, &.{alice.user}, private);
    try testing.expectEqualStrings(closed, sessionOf(try say(w, m, "$7", "7")));
}

test "a bundle waits for the invitation, and the invitation for a day, also over a restart" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    _ = try p.write();
    // First the invitation.
    try p.b.m.expectKeyBundle(t0, room, alice.user);
    try testing.expectEqual(null, try p.state(t0));
    const up = try p.give();
    _ = try p.b.sync();
    // Nobody has asked yet whose device that is.
    try testing.expectEqual(.send_outgoing, (try p.state(t0)).?);
    try testing.expectError(error.UntrustedSender, p.import(up.made.data));
    _ = try harness.pump(&p.w.server, &p.b.m, p.w.fixed.io(), t0);
    try testing.expectEqual(.ready, (try p.state(t0)).?);
    p.b.m.deinit();
    try p.b.m.open(testing.allocator, p.w.fixed.io(), t0, p.b.memory.store(), .{ .user = bob, .device = "BOBDEVICE" });
    try testing.expectEqual(.ready, (try p.state(t0 + key_bundle.expected_for_ms)).?);
    try testing.expectEqual(null, try p.state(t0 + key_bundle.expected_for_ms + 1));
    try testing.expectEqual(null, try p.state(t0 - 1));
    try testing.expectError(error.NoKeyBundle, p.b.m.importKeyBundle(a, p.w.fixed.io(), t0 + key_bundle.expected_for_ms + 1, room, up.made.data));
    // Not the file that was shared. It can be tried again.
    const other = try a.dupe(u8, up.made.data);
    other[3] ^= 1;
    try testing.expectError(error.WrongHash, p.import(other));
    try testing.expectError(error.WrongHash, p.import(up.made.data[1..]));
    try testing.expectEqual(1, (try p.import(up.made.data)).keys.len);

    // Another inviter than the sender, and an expectation that is over when a new one comes.
    _ = try p.give();
    _ = try p.b.sync();
    try p.b.m.expectKeyBundle(t0, room, carol);
    try testing.expectEqual(null, try p.state(t0));
    const late = t0 + key_bundle.expected_for_ms + 1;
    try p.b.m.expectKeyBundle(late, "!elsewhere:example.org", carol);
    try testing.expectEqual(2, try storedIn(&p.w, &p.b.memory, .key_bundles));
    try p.accept(late, alice.user);
    try testing.expectEqual(.ready, (try p.state(late)).?);
    // Our user gives up.
    for ([_][]const u8{ room, "!elsewhere:example.org", "!never:example.org" }) |r| try p.b.m.forgetKeyBundle(r);
    try testing.expectEqual(0, try storedIn(&p.w, &p.b.memory, .key_bundles));
    // A damaged store: an invitation from nobody is no bundle of one.
    const nobody: store.Store.Op = .{ .table = .key_bundles, .key = try store.join(a, &.{ room, "" }), .value = try record.encode(a, key_bundle.Expected{ .inviter = "", .since_ms = t0 }) };
    try p.b.memory.store().commit(.{ .table = .meta, .key = "none", .value = null }, &.{nobody}, .durable);
    try testing.expectError(error.CorruptStore, p.import(up.made.data));
    try testing.expectError(error.InvalidRoomId, p.b.m.expectKeyBundle(t0, "room", alice.user));
    try testing.expectError(error.InvalidUserId, p.b.m.expectKeyBundle(t0, room, bob));
}

test "a bundle of a device its owner did not sign, or of a changed identity, is not taken" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const said = try p.write();
    const up = try p.give();
    _ = try p.b.sync();
    const devices = p.w.server.devices.getPtr(alice.user).?;
    const signed = devices.object.get(alice.device).?;
    // The server leaves the signature of the user out.
    const own = "ed25519:" ++ alice.device;
    const signatures = json.get(json.get(signed, "signatures").?, alice.user).?;
    try testing.expectEqual(2, signatures.object.count());
    var only: std.json.ObjectMap = .empty;
    try only.put(a, own, json.get(signatures, own).?);
    try devices.object.put(a, alice.device, try set(a, signed, &.{ "signatures", alice.user }, .{ .object = only }));
    try p.accept(t0, alice.user);
    try testing.expectEqual(.untrusted, (try p.state(t0)).?);
    try testing.expectError(error.UntrustedSender, p.import(up.made.data));
    try devices.object.put(a, alice.device, signed);
    try p.accept(t0, alice.user);
    try testing.expectEqual(.ready, (try p.state(t0)).?);
    // The next one comes while the device is known. The device may go then …
    const last = try p.give();
    _ = try p.b.sync();
    devices.* = json.emptyObject();
    try p.accept(t0, alice.user);
    try testing.expectEqual(0, (try p.b.m.devices(a, alice.user)).len);
    try testing.expectEqual(.ready, (try p.state(t0)).?);
    // … the identity may not, also when our user accepts the new one, which never signed it.
    try p.w.person(alice.user, 90).publish();
    try p.accept(t0, alice.user);
    try testing.expectEqual(.untrusted, (try p.state(t0)).?);
    try p.b.m.pin(alice.user);
    try testing.expectEqual(.untrusted, (try p.state(t0)).?);
    try testing.expectError(error.UntrustedSender, p.import(last.made.data));
    try testing.expectError(error.MissingRoomKey, p.b.m.decrypt(a, room, said[0], .{}));
}

test "a message that is no bundle is refused" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    var f: harness.Fake = undefined;
    try f.init(&w.server, w.fixed.io(), bob, "BOBDEVICE");
    try f.connect();
    var file: attachment.File = undefined;
    try attachment.encrypt(&file, w.fixed.io(), try a.dupe(u8, "x"));
    const good = try json.build(a, .{ .room_id = room, .file = try file.content(a, url) });
    const Case = struct { []const []const u8, ?Value };
    for ([_]Case{
        .{ &.{"room_id"}, null },
        .{ &.{"room_id"}, .{ .string = "room" } },
        .{ &.{"file"}, null },
        .{ &.{"file"}, .{ .string = url } },
        .{ &.{ "file", "url" }, null },
        .{ &.{ "file", "url" }, .{ .string = "https://example.org/x" } },
        .{ &.{ "file", "url" }, .{ .string = "mxc://example.org/" ++ @as([1024]u8, @splat('a')) } },
        .{ &.{ "file", "v" }, .{ .string = "v3" } },
        .{ &.{ "file", "key", "k" }, .{ .string = "short" } },
        .{ &.{ "file", "hashes", "sha256" }, null },
    }) |c| {
        try f.send("m.room_key_bundle", try set(a, good, c[0], c[1]));
        try testing.expectEqual(.malformed, (try w.receive(t0))[0].ignored.why);
    }
    // The longest address that is taken.
    const prefix = "mxc://example.org/";
    const longest = try set(a, good, &.{ "file", "url" }, .{ .string = prefix ++ @as([1024 - prefix.len]u8, @splat('a')) });
    try f.send("m.room_key_bundle", longest);
    try testing.expectEqualStrings(room, (try w.receive(t0))[0].key_bundle.room);
    try w.m.expectKeyBundle(t0, room, bob);
    try w.m.forgetKeyBundle(room);
    for ([_][]const u8{ "m.room_key_bundle", "io.element.msc4268.room_key_bundle" }) |name| {
        try w.server.deliver(alice.user, alice.device, try json.build(a, .{ .type = name, .sender = bob, .content = good }));
        try testing.expectEqual(.not_encrypted, (try w.receive(t0))[0].ignored.why);
        try testing.expectEqual(0, try w.stored(.key_bundles));
        try f.send(name, good);
        try testing.expectEqualStrings(room, (try w.receive(t0))[0].key_bundle.room);
        try testing.expectEqual(1, try w.stored(.key_bundles));
        try w.m.expectKeyBundle(t0, room, bob);
        try w.m.forgetKeyBundle(room);
    }
}

test "of a bundle only the keys of its room that are what they say are taken" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const said = try p.write();
    const good = try opened(&p.w, &try p.give());
    const key = json.get(good, "room_keys").?.array.items[0];
    try p.accept(t0, alice.user);
    for ([_][]const u8{ "", "[]", "{}", "{\"room_keys\":{}}", "{\"room_keys\":[]", "{\"withheld\":[]}" }) |text|
        try testing.expectError(error.MalformedKeyBundle, p.import(try p.giveText(&p.w.m, text)));
    for ([_]struct { []const u8, ?Value }{
        .{ "room_id", .{ .string = "!other:example.org" } },
        .{ "room_id", null },
        .{ "session_id", .{ .string = sessionOf(said[1]) } },
        .{ "session_id", null },
        .{ "algorithm", .{ .string = "m.megolm.v2" } },
        .{ "session_key", .{ .string = "AQAAAA" } },
        .{ "sender_key", null },
    }) |c| {
        const r = try p.import(try p.giveText(&p.w.m, try bundleOf(a, &.{try set(a, key, &.{c[0]}, c[1])}, &.{})));
        try testing.expectEqual(1, r.refused);
        try testing.expectEqual(0, r.keys.len + r.known);
        try testing.expectEqual(0, try storedIn(&p.w, &p.b.memory, .inbound));
        try p.accept(t0, alice.user);
    }
    // Notices that are none, and one that is.
    const notice = json.get(good, "withheld").?.array.items[0];
    for ([_]struct { []const u8, ?Value, usize }{
        .{ "room_id", .{ .string = "!other:example.org" }, 0 },
        .{ "session_id", null, 0 },
        .{ "code", null, 0 },
        .{ "code", .{ .string = &@as([65]u8, @splat('x')) }, 0 },
        .{ "algorithm", .{ .string = "m.megolm.v2" }, 0 },
        .{ "sender_key", .{ .string = "x" }, 0 },
        .{ "session_id", .{ .string = "" }, 0 },
        .{ "session_id", .{ .string = &@as([room_key.max_session_id_length + 1]u8, @splat('s')) }, 0 },
        .{ "code", .{ .string = &@as([64]u8, @splat('x')) }, 1 },
        .{ "reason", null, 1 },
    }) |c| {
        const r = try p.import(try p.giveText(&p.w.m, try bundleOf(a, &.{}, &.{try set(a, notice, &.{c[0]}, c[1])})));
        try testing.expectEqual(0, r.refused + r.keys.len + r.known);
        try testing.expectEqual(c[2], try storedIn(&p.w, &p.b.memory, .withheld));
        try p.accept(t0, alice.user);
    }
    // Without claimed keys, and the same key twice; a notice for a key that is here says nothing.
    const r = try p.import(try p.giveText(&p.w.m, try bundleOf(a, &.{ try set(a, key, &.{"sender_claimed_keys"}, null), key }, &.{
        try set(a, notice, &.{"session_id"}, json.get(key, "session_id")),
    })));
    try testing.expectEqual(1, r.keys.len);
    try testing.expectEqual(1, r.known);
    try expectBody("open", try p.b.m.decrypt(a, room, said[0], .{}));
    try testing.expectEqual(0, (try p.b.m.withheld(a, room, sessionOf(said[0]))).len);
}

test "an invented key in a bundle is in nobody's way" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const io = p.w.fixed.io();
    const said = try p.write();
    const up = try p.give();
    _ = try p.b.sync();
    // The right session id, which is public, with a ratchet that nobody has.
    const key = json.get(try opened(&p.w, &up), "room_keys").?.array.items[0];
    const broken = try a.dupe(u8, json.string(key, "session_key").?);
    broken[40] = if (broken[40] == 'A') 'B' else 'A';
    // Whose name sorts before Alice's: the broken key is the first that is tried.
    const aaron = "@aaron:example.org";
    var c: harness.Other = undefined;
    try c.init(&p.w, aaron, "AARONDEVICE");
    defer c.deinit();
    try c.m.bootstrapCrossSigning(io, .missing);
    _ = try harness.pump(&p.w.server, &c.m, io, t0);
    const data = try p.giveText(&c.m, try bundleOf(a, &.{try set(a, key, &.{"session_key"}, .{ .string = broken })}, &.{}));
    try p.accept(t0, aaron);
    try testing.expectEqual(1, (try p.import(data)).keys.len);
    try testing.expectError(error.InvalidMessage, p.b.m.decrypt(a, room, said[0], .{}));
    // Alice's bundle counts all the same, and so does a key file.
    try p.accept(t0, alice.user);
    const got = try p.import(up.made.data);
    try testing.expectEqual(1, got.keys.len);
    try testing.expectEqualStrings(alice.user, got.keys[0].given_by.?);
    const d = try p.b.m.decrypt(a, room, said[0], .{});
    try expectBody("open", d);
    try testing.expectEqualStrings(alice.user, d.given_by.?);
    const from_file = try p.b.m.importRoomKeys(a, io, "words", try p.w.m.exportRoomKeys(a, io, "words", .{ .rounds = 1 }), .{});
    try testing.expectEqual(1, from_file.keys.len); // the closed one
    try testing.expectEqual(1, from_file.known);
    // Nobody gave it to us but a file.
    const closed = try p.b.m.decrypt(a, room, said[1], .{});
    try expectBody("closed", closed);
    try testing.expectEqual(.imported, closed.source);
    try testing.expectEqual(null, closed.given_by);
}

test "a history is shared only if everybody who gave us its key says so" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    // The name in the specification, and two that clients have written.
    for ([_]?[]const u8{ null, "shared_history", "org.matrix.msc3061.shared_history", "m.shared_history" }, 0..) |name, i| {
        var b: room_test.Member = undefined;
        try b.init(&w, bob, try a.print("DEVICE{d}", .{i}));
        const content = try b.key();
        try b.f.send("m.room_key", if (name) |n| try set(a, content, &.{n}, .{ .bool = true }) else content);
        try testing.expect((try w.receive(t0))[0].room_key.new);
        const up = try make(&w, &w.m, carol);
        try testing.expectEqual(i, up.made.keys);
        try testing.expectEqual(1, up.made.withheld);
    }
    // A member passes on a key as if it was hers, and says the opposite of its maker.
    var b: room_test.Member = undefined;
    try b.init(&w, bob, "MAKER");
    var eve: room_test.Member = undefined;
    try eve.init(&w, "@eve:example.org", "EVEDEVICE");
    const key = try b.key();
    // Two others say so, one of them whose name sorts before the maker's.
    var amy: room_test.Member = undefined;
    try amy.init(&w, "@amy:example.org", "AMYDEVICE");
    try b.f.send("m.room_key", key);
    try eve.f.send("m.room_key", try set(a, key, &.{"shared_history"}, .{ .bool = true }));
    try amy.f.send("m.room_key", try set(a, key, &.{"shared_history"}, .{ .bool = true }));
    for (try w.receive(t0)) |e| try testing.expect(e.room_key.new);
    const up = try make(&w, &w.m, carol);
    try testing.expectEqual(3, up.made.keys);
    try testing.expectEqual(2, up.made.withheld);
    // The name in the specification decides if there are two.
    var d: room_test.Member = undefined;
    try d.init(&w, bob, "TWONAMES");
    const names = try set(a, try set(a, try d.key(), &.{"shared_history"}, .{ .bool = false }), &.{"m.shared_history"}, .{ .bool = true });
    try d.f.send("m.room_key", names);
    try testing.expect((try w.receive(t0))[0].room_key.new);
    const last = try make(&w, &w.m, carol);
    try testing.expectEqual(3, last.made.keys);
    try testing.expectEqual(3, last.made.withheld);
    // Every key and every notice is in the file, which is a list.
    const in = try opened(&w, &last);
    try testing.expectEqual(3, json.get(in, "room_keys").?.array.items.len);
    try testing.expectEqual(3, json.get(in, "withheld").?.array.items.len);
}

/// What Bob's store has of bundles that came, written by hand.
const Shelf = struct {
    p: *Two,

    fn name(s: Shelf, in: []const u8, sender: []const u8) ![]u8 {
        return store.join(s.p.w.a(), &.{ in, sender });
    }

    fn put(s: Shelf, in: []const u8, sender: []const u8, at: i64) !void {
        return s.putWith(in, sender, at, null);
    }

    fn putWith(s: Shelf, in: []const u8, sender: []const u8, at: i64, signed_by: ?[32]u8) !void {
        const value = try record.encode(s.p.w.a(), key_bundle.Record{
            .key = @splat(1),
            .iv = @splat(0),
            .sha256 = @splat(0),
            .url = url,
            .sender_key = @splat(2),
            .sender_ed25519 = @splat(3),
            .signed_by = signed_by,
            .received_ms = at,
        });
        try s.p.b.memory.store().commit(.{ .table = .meta, .key = "none", .value = null }, &.{.{ .table = .key_bundles, .key = try s.name(in, sender), .value = value }}, .durable);
    }

    fn has(s: Shelf, in: []const u8, sender: []const u8) !bool {
        return try s.p.b.memory.store().get(s.p.w.a(), .key_bundles, try s.name(in, sender)) != null;
    }
};

test "bundles nobody waits for are limited, and the oldest gives way, strangers' first" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const shelf: Shelf = .{ .p = &p };
    _ = try p.write();
    // Alice's oldest is the one Bob waits for.
    for (0..key_bundle.max_per_sender) |i| try shelf.put(try a.print("!r{d}:example.org", .{i}), alice.user, t0 - 100 + @as(i64, @intCast(i)));
    try p.b.m.expectKeyBundle(t0, "!r0:example.org", alice.user);
    for (0..2) |_| { // the same room again takes no other place
        _ = try p.give();
        _ = try p.b.sync();
        for ([_][]const u8{ "!r0:example.org", "!r1:example.org", "!r2:example.org", room }, [_]bool{ true, false, true, true }) |in, there|
            try testing.expectEqual(there, try shelf.has(in, alice.user));
    }
    try testing.expectEqual(1 + key_bundle.max_per_sender, try storedIn(&p.w, &p.b.memory, .key_bundles));
    // Alice has few for another room, but all together are too many.
    for (0..key_bundle.max_remembered) |i| try shelf.put("!many:example.org", try a.print("@u{d}:example.org", .{i}), t0 + 9 - @as(i64, @intCast(i % 300)));
    for (try p.b.memory.store().scan(a, .key_bundles, "", null, 5000)) |e| if (std.mem.eql(u8, try store.part(e.key, 1), alice.user))
        try p.b.memory.store().commit(.{ .table = .meta, .key = "none", .value = null }, &.{.{ .table = .key_bundles, .key = e.key, .value = null }}, .durable);
    // The oldest of all is of a user whom Bob follows.
    try shelf.put("!many:example.org", "@u5:example.org", t0 - 500);
    // And one that nobody follows, but whose owner had signed the device that sent it.
    try shelf.putWith("!many:example.org", "@u6:example.org", t0 - 499, @splat(7));
    try p.b.m.trackUsers(&.{"@u5:example.org"});
    _ = try p.give();
    _ = try p.b.sync();
    try testing.expect(try shelf.has("!many:example.org", "@u5:example.org"));
    try testing.expect(try shelf.has("!many:example.org", "@u6:example.org"));
    try testing.expectEqual(1 + key_bundle.max_remembered, try storedIn(&p.w, &p.b.memory, .key_bundles)); // and one expectation
    try testing.expect(try shelf.has(room, alice.user));
    try testing.expect(!try shelf.has("!many:example.org", "@u299:example.org"));
    try testing.expect(try shelf.has("!many:example.org", "@u298:example.org"));
}

test "who makes a bundle of room keys for somebody, or is invited by somebody, follows them" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const io = p.w.fixed.io();
    _ = try p.write();
    // Nobody has told Alice of Bob's devices, nor does she follow him yet.
    _ = try make(&p.w, &p.w.m, bob);
    try p.w.pumpAll();
    try p.w.sync(&.{bob}, &.{});
    try testing.expectEqualStrings("@bob:example.org ", try p.w.asked(t0));
    // Bob follows the one whose invitation he accepts.
    try p.b.m.expectKeyBundle(t0, room, alice.user);
    _ = try harness.pump(&p.w.server, &p.b.m, io, t0);
    _ = try p.b.m.receiveSync(a, io, t0, .{ .devices_changed = &.{alice.user}, .next_batch = "s" });
    var asking = false;
    for (try p.b.m.outgoing(a, io, t0)) |r| {
        if (!std.mem.eql(u8, r.target, "/_matrix/client/v3/keys/query")) continue;
        asking = asking or json.object(r.body, "device_keys").?.object.contains(alice.user);
    }
    try testing.expect(asking);
}

test "keys are not given to somebody whom our user verified and cannot vouch for any more" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const a = w.a();
    const io = w.fixed.io();
    _ = try p.write();
    const up = try make(w, &w.m, bob);
    try testing.expectEqual(.queued, (try share(w, &w.m, bob, &up.file)).state);
    try w.m.verifyUser(io, bob, &(try w.m.identity(bob)).?.master_key);
    try w.pumpAll();
    // Our own identity is another one now: Bob's is the same, but nobody vouches for it.
    try w.person(alice.user, 60).publish();
    _ = try w.refresh(alice.user);
    const r = try w.m.shareKeyBundle(a, io, room, bob, url, &up.file, .{});
    try testing.expectEqual(.blocked, r.state);
    try testing.expectEqual(.verification_lost, r.blocked.?.why);
    try testing.expectEqualStrings(bob, r.blocked.?.user);
    try testing.expectEqual(0, (try w.outgoing(t0)).len);
}

test "a bundle of a sender whose identity is not the one accepted, or who was verified and is not, is not taken" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const io = p.w.fixed.io();
    _ = try p.write();
    const up = try p.give();
    _ = try p.b.sync();
    try p.accept(t0, alice.user);
    try testing.expectEqual(.ready, (try p.state(t0)).?);
    // Bob verified Alice. Then Bob's identity is another one, and Alice's is as it was.
    const known = (try p.b.m.identity(alice.user)).?;
    try p.b.m.verifyUser(io, alice.user, &known.master_key);
    _ = try harness.pump(&p.w.server, &p.b.m, io, t0);
    try testing.expectEqual(.ready, (try p.state(t0)).?);
    try p.w.person(bob, 60).publish();
    _ = try p.b.m.receiveSync(a, io, t0, .{ .devices_changed = &.{bob}, .next_batch = "s" });
    _ = try harness.pump(&p.w.server, &p.b.m, io, t0);
    try testing.expect((try p.b.m.identity(alice.user)).?.verification_violation);
    try testing.expectEqual(.untrusted, (try p.state(t0)).?);
    try testing.expectError(error.UntrustedSender, p.import(up.made.data));
}

test "a bundle of a sender with a new identity is not taken, though the new identity signed the device" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    _ = try p.write();
    const up = try p.give();
    _ = try p.b.sync();
    try p.accept(t0, alice.user);
    try testing.expectEqual(.ready, (try p.state(t0)).?);
    const me = p.w.person(alice.user, 90);
    try me.publish();
    try me.signDevice(alice.device);
    try p.accept(t0, alice.user);
    try testing.expect((try p.b.m.identity(alice.user)).?.pin_violation);
    try testing.expectEqual(.untrusted, (try p.state(t0)).?);
    try testing.expectError(error.UntrustedSender, p.import(up.made.data));
}

test "an expectation of a room with no bundle does not hide the bundle of another room" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    _ = try p.write();
    _ = try p.give();
    _ = try p.b.sync();
    // The table has the shorter name first.
    try p.b.m.expectKeyBundle(t0, "!a:example.org", alice.user);
    try p.accept(t0, alice.user);
    const all = try p.b.m.keyBundles(p.w.a(), t0);
    try testing.expectEqual(1, all.len);
    try testing.expectEqualStrings(room, all[0].room);
}

test "a bundle names the sessions of a device notice no more than those of a notice that is not about the history" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const io = p.w.fixed.io();
    const m = &p.b.m;
    _ = try p.write();
    const up = try p.give();
    _ = try p.b.sync();
    try p.accept(t0, alice.user);
    try testing.expectEqual(1, (try p.import(up.made.data)).keys.len);
    // A notice of a bundle that is not about the history of the session, ...
    const notice = json.get(try opened(&p.w, &up), "withheld").?.array.items[0];
    const other = try set(a, try set(a, notice, &.{"session_id"}, .{ .string = "UNVERIFIED" }), &.{"code"}, .{ .string = "m.unverified" });
    try p.accept(t0, alice.user);
    try testing.expectEqual(0, (try p.import(try p.giveText(&p.w.m, try bundleOf(a, &.{}, &.{other})))).refused);
    // ... and one that came to a device, for a session whose name is the first in the table.
    const event = try json.build(a, .{ .type = "m.room_key.withheld", .sender = alice.user, .content = .{
        .algorithm = "m.megolm.v1.aes-sha2",
        .code = "m.unverified",
        .room_id = room,
        .session_id = "A",
        .sender_key = "x",
    } });
    try p.w.server.deliver(bob, "BOBDEVICE", event);
    try testing.expect((try p.b.sync())[0] == .plaintext);
    try testing.expectEqual(1, (try m.withheld(a, room, "A")).len);
    // The key and the notice of the history are in the bundle for Carol, nothing else.
    const next = try make(&p.w, m, carol);
    try testing.expectEqual(1, next.made.keys);
    try testing.expectEqual(1, next.made.withheld);
    // A damaged store: a notice with the key of a device that is no key.
    var value: ?[]const u8 = null;
    for (try p.b.memory.store().scan(a, .withheld, "", null, 100)) |e| {
        _ = store.part(e.key, 3) catch continue;
        value = e.value;
        break;
    }
    const bad: store.Store.Op = .{ .table = .withheld, .key = try store.join(a, &.{ room, "BAD", alice.user, "short" }), .value = value.? };
    try p.b.memory.store().commit(.{ .table = .meta, .key = "none", .value = null }, &.{bad}, .durable);
    var file: attachment.File = undefined;
    try testing.expectError(error.CorruptStore, m.makeKeyBundle(a, io, room, carol, &file));
}

test "a key out of a bundle comes after the one its maker gave for what that covers, and goes back further" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const m = &p.w.m;
    const a = w.a();
    try prepare(w, m, &.{alice.user}, shared);
    const first = try say(w, m, "$1", "one");
    _ = try say(w, m, "$2", "two");
    // Bob is invited: the key goes on to him as it is.
    try prepare(w, m, &.{ alice.user, bob }, shared);
    const third = try say(w, m, "$3", "three");
    _ = try p.b.sync();
    const late = try p.b.m.decrypt(a, room, third, .{});
    try expectBody("three", late);
    try testing.expectEqual(.sender, late.source);
    try testing.expectError(error.UnknownMessageIndex, p.b.m.decrypt(a, room, first, .{}));
    // The bundle starts at the first message.
    const up = try p.give();
    _ = try p.b.sync();
    try p.accept(t0, alice.user);
    const got = try p.import(up.made.data);
    try testing.expectEqual(1, got.keys.len);
    try testing.expectEqual(0, got.known);
    const early = try p.b.m.decrypt(a, room, first, .{});
    try expectBody("one", early);
    try testing.expectEqual(.bundle, early.source);
    try testing.expectEqualStrings(alice.user, early.given_by.?);
    const again = try p.b.m.decrypt(a, room, third, .{});
    try expectBody("three", again);
    try testing.expectEqual(.sender, again.source);
    try testing.expectEqual(null, again.given_by);
}

test "the keys of a file say if their history is shared, and nobody gave them to us" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const io = p.w.fixed.io();
    const said = try p.write();
    const got = try p.b.m.importRoomKeys(a, io, "words", try p.w.m.exportRoomKeys(a, io, "words", .{ .rounds = 1 }), .{});
    try testing.expectEqual(2, got.keys.len);
    for (said, [_][]const u8{ "open", "closed" }) |event, text| {
        const d = try p.b.m.decrypt(a, room, event, .{});
        try expectBody(text, d);
        try testing.expectEqual(.imported, d.source);
        try testing.expectEqual(null, d.given_by);
    }
    const next = try make(&p.w, &p.b.m, carol);
    try testing.expectEqual(1, next.made.keys);
    try testing.expectEqual(1, next.made.withheld);
}

test "a sender over the limit loses its oldest bundle that nobody waits for, and no other sender loses one" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    const shelf: Shelf = .{ .p = &p };
    _ = try p.write();
    // Alice has all she may have, the oldest of them last in the table.
    for (0..key_bundle.max_per_sender) |i|
        try shelf.put(try a.print("!r{d}:example.org", .{i}), alice.user, if (i == 9) t0 - 1000 else t0 - 100 + @as(i64, @intCast(i)));
    // The bundle of somebody else is older still.
    try shelf.put("!x:example.org", "@zed:example.org", t0 - 5000);
    // Bob waits for Carol's bundle of the room whose bundle of Alice's is the oldest.
    try p.b.m.expectKeyBundle(t0, "!r9:example.org", carol);
    _ = try p.give();
    _ = try p.b.sync();
    try testing.expect(!try shelf.has("!r9:example.org", alice.user));
    try testing.expect(try shelf.has("!x:example.org", "@zed:example.org"));
    try testing.expect(try shelf.has(room, alice.user));
    for (0..key_bundle.max_per_sender) |i| if (i != 9)
        try testing.expect(try shelf.has(try a.print("!r{d}:example.org", .{i}), alice.user));
}

test "a bundle goes to as many devices as there are, in requests of the size the server takes" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const count = @import("share.zig").max_per_request + 1;
    try prepare(&w, &w.m, &.{alice.user}, shared);
    const up = try make(&w, &w.m, bob);
    const b = w.person(bob, 252);
    try b.publish();
    for (0..count) |i| {
        const name = try a.print("D{d}", .{i});
        try b.device(name, @intCast(i + 1), true);
        try b.oneTimeKey(name, @intCast(i + 1));
    }
    try w.pumpAll();
    const r = try share(&w, &w.m, bob, &up.file);
    try testing.expectEqual(.queued, r.state);
    try testing.expectEqual(count, r.devices);
    for (0..count) |i| try testing.expectEqual(1, (try w.server.take(bob, try a.print("D{d}", .{i}))).len);
}

test "the secret of a stored bundle is where the harnesses look for it, and an expectation has none" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r: key_bundle.Record = .{
        .key = @splat(0x5a),
        .iv = @splat(0x11),
        .sha256 = @splat(0x22),
        .url = url,
        .sender_key = @splat(0x33),
        .sender_ed25519 = @splat(0x44),
        .signed_by = null,
        .received_ms = t0,
    };
    const value = try record.encode(a, r);
    const Seen = struct {
        n: usize = 0,
        at: usize = 0,
        len: usize = 0,

        fn found(s: *@This(), at: usize, len: usize) void {
            s.n += 1;
            s.at = at;
            s.len = len;
        }
    };
    var seen: Seen = .{};
    stored_secrets.each(.key_bundles, try store.join(a, &.{ room, bob }), value, &seen, Seen.found);
    try testing.expectEqual(1, seen.n);
    try testing.expectEqual(32, seen.len);
    try testing.expectEqualSlices(u8, &r.key, value[seen.at..][0..seen.len]);
    var none: Seen = .{};
    stored_secrets.each(.key_bundles, try store.join(a, &.{ room, "" }), value, &none, Seen.found);
    try testing.expectEqual(0, none.n);
}

test "a key out of a file comes after the one its maker gave for what that covers, and goes back further" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const m = &p.w.m;
    const a = w.a();
    const io = w.fixed.io();
    try prepare(w, m, &.{alice.user}, shared);
    const first = try say(w, m, "$1", "one");
    _ = try say(w, m, "$2", "two");
    try prepare(w, m, &.{ alice.user, bob }, shared);
    const third = try say(w, m, "$3", "three");
    _ = try p.b.sync();
    try testing.expectError(error.UnknownMessageIndex, p.b.m.decrypt(a, room, first, .{}));
    // The file starts at the first message.
    const got = try p.b.m.importRoomKeys(a, io, "words", try p.w.m.exportRoomKeys(a, io, "words", .{ .rounds = 1 }), .{});
    try testing.expectEqual(1, got.keys.len);
    try testing.expectEqual(0, got.known);
    const early = try p.b.m.decrypt(a, room, first, .{});
    try expectBody("one", early);
    try testing.expectEqual(.imported, early.source);
    const again = try p.b.m.decrypt(a, room, third, .{});
    try expectBody("three", again);
    try testing.expectEqual(.sender, again.source);
}

test "of the bundles that come in one step, the one of a stranger gives way, also of the same room" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    const many = key_bundle.max_remembered - 2;
    // Bundles that are here already, of senders whose device their owner signed, older than any that come.
    var ops: std.ArrayList(store.Store.Op) = .empty;
    for (0..many) |i| try ops.append(a, .{ .table = .key_bundles, .key = try store.join(a, &.{ "!many:example.org", try a.print("@u{d}:example.org", .{i}) }), .value = try record.encode(a, key_bundle.Record{
        .key = @splat(1),
        .iv = @splat(0),
        .sha256 = @splat(0),
        .url = url,
        .sender_key = @splat(2),
        .sender_ed25519 = @splat(3),
        .signed_by = @splat(7),
        .received_ms = t0 - 5000 + @as(i64, @intCast(i)),
    }) });
    try w.memory.store().commit(.{ .table = .meta, .key = "none", .value = null }, ops.items, .durable);
    const eve = "@eve:example.org";
    const names = [_][]const u8{ bob, eve, carol };
    const rooms = [_][]const u8{ "!one:example.org", "!one:example.org", "!three:example.org" };
    var senders: [3]harness.Fake = undefined;
    for (&senders, names) |*f, user| {
        try f.init(&w.server, io, user, "DEVICE");
        try f.connect();
    }
    // Bob is followed, the others are not.
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    var file: attachment.File = undefined;
    try attachment.encrypt(&file, io, try a.dupe(u8, "x"));
    for (&senders, rooms) |*f, in| try f.send("m.room_key_bundle", try json.build(a, .{ .room_id = in, .file = try file.content(a, url) }));
    try testing.expectEqual(3, (try w.receive(t0)).len);
    // Of all that make 512 plus one, Eve's is the one that goes: nobody follows her or signed her device.
    try testing.expectEqual(key_bundle.max_remembered, try w.stored(.key_bundles));
    const has = struct {
        fn f(world: *World, in: []const u8, sender: []const u8) !bool {
            return try world.memory.store().get(world.a(), .key_bundles, try store.join(world.a(), &.{ in, sender })) != null;
        }
    }.f;
    try testing.expect(try has(&w, "!one:example.org", bob));
    try testing.expect(!try has(&w, "!one:example.org", eve));
    try testing.expect(try has(&w, "!three:example.org", carol));
    for (0..many) |i| try testing.expect(try has(&w, "!many:example.org", try a.print("@u{d}:example.org", .{i})));
}

test "who got the running key in a bundle can read on only after a prepareRoom, whatever is answered meanwhile" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const m = &p.w.m;
    const a = w.a();
    try prepare(w, m, &.{alice.user}, shared);
    const up = try make(w, m, bob);
    _ = try share(w, m, bob, &up.file);
    try prepare(w, m, &.{alice.user}, shared);
    _ = try say(w, m, "$1", "1");
    // No request is answered between the call and the next message.
    const r = try m.shareKeyBundle(a, w.fixed.io(), room, bob, url, &up.file, .{});
    try testing.expectEqual(.queued, r.state);
    try testing.expectEqual(1, r.devices);
    try testing.expectError(error.RoomNotReady, say(w, m, "$2", "2"));
}

test "a bundle that comes again in a step is the newest of its sender's, when the oldest of the strangers goes" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    const many = key_bundle.max_remembered - 2;
    const stranger = "@p:example.org";
    var ops: std.ArrayList(store.Store.Op) = .empty;
    const Put = struct {
        fn f(arena: std.mem.Allocator, list: *std.ArrayList(store.Store.Op), in: []const u8, sender: []const u8, signed: ?[32]u8, at: i64) !void {
            try list.append(arena, .{ .table = .key_bundles, .key = try store.join(arena, &.{ in, sender }), .value = try record.encode(arena, key_bundle.Record{
                .key = @splat(1),
                .iv = @splat(0),
                .sha256 = @splat(0),
                .url = url,
                .sender_key = @splat(2),
                .sender_ed25519 = @splat(3),
                .signed_by = signed,
                .received_ms = at,
            }) });
        }
    }.f;
    for (0..many) |i| try Put(a, &ops, "!many:example.org", try a.print("@u{d}:example.org", .{i}), @splat(7), t0 - 5000 + @as(i64, @intCast(i)));
    // Two of strangers: the first is the older.
    try Put(a, &ops, "!p:example.org", stranger, null, t0 - 9999);
    try Put(a, &ops, "!q:example.org", "@q:example.org", null, t0 - 100);
    try w.memory.store().commit(.{ .table = .meta, .key = "none", .value = null }, ops.items, .durable);
    var senders: [2]harness.Fake = undefined;
    for (&senders, [_][]const u8{ stranger, carol }) |*f, user| {
        try f.init(&w.server, io, user, "DEVICE");
        try f.connect();
    }
    var file: attachment.File = undefined;
    try attachment.encrypt(&file, io, try a.dupe(u8, "x"));
    // The first sends again, which makes it the newer; the second is a new one, and there is no place for it.
    for (&senders, [_][]const u8{ "!p:example.org", "!three:example.org" }) |*f, in|
        try f.send("m.room_key_bundle", try json.build(a, .{ .room_id = in, .file = try file.content(a, url) }));
    try testing.expectEqual(2, (try w.receive(t0)).len);
    try testing.expectEqual(key_bundle.max_remembered, try w.stored(.key_bundles));
    const has = struct {
        fn f(world: *World, in: []const u8, sender: []const u8) !bool {
            return try world.memory.store().get(world.a(), .key_bundles, try store.join(world.a(), &.{ in, sender })) != null;
        }
    }.f;
    try testing.expect(try has(&w, "!p:example.org", stranger));
    try testing.expect(!try has(&w, "!q:example.org", "@q:example.org"));
    try testing.expect(try has(&w, "!three:example.org", carol));
}

/// A bundle of `sender` that is here already, of nobody who is signed.
fn shelve(w: *World, in: []const u8, sender: []const u8, at: i64) !void {
    const value = try record.encode(w.a(), key_bundle.Record{
        .key = @splat(1),
        .iv = @splat(0),
        .sha256 = @splat(0),
        .url = url,
        .sender_key = @splat(2),
        .sender_ed25519 = @splat(3),
        .signed_by = null,
        .received_ms = at,
    });
    try w.memory.store().commit(.{ .table = .meta, .key = "none", .value = null }, &.{.{ .table = .key_bundles, .key = try store.join(w.a(), &.{ in, sender }), .value = value }}, .durable);
}

fn shelved(w: *World, in: []const u8, sender: []const u8) !bool {
    return try w.memory.store().get(w.a(), .key_bundles, try store.join(w.a(), &.{ in, sender })) != null;
}

/// Carol, whose devices `signed` and `unsigned` are known here, and whom nobody follows
/// any more; 15 bundles of hers, none signed, newer than any that is going to come.
fn leftBehind(w: *World, devices: []harness.Fake, names: []const []const u8, signed: []const bool) !void {
    const io = w.fixed.io();
    const c = w.person(carol, 10);
    try c.publish();
    for (devices, names, signed) |*f, name, sign| {
        try f.init(&w.server, io, carol, name);
        if (sign) try c.signDevice(name);
        try f.connect();
    }
    try w.m.trackUsers(&.{carol});
    try w.pumpAll();
    try w.sync(&.{}, &.{carol});
    for (0..key_bundle.max_per_sender - 1) |i|
        try shelve(w, try w.a().print("!r{d}:example.org", .{i}), carol, t0 + 100 + @as(i64, @intCast(i)));
}

fn sendBundle(w: *World, f: *harness.Fake, in: []const u8) !void {
    const a = w.a();
    var file: attachment.File = undefined;
    try attachment.encrypt(&file, w.fixed.io(), try a.dupe(u8, "x"));
    try f.send("m.room_key_bundle", try json.build(a, .{ .room_id = in, .file = try file.content(a, url) }));
}

test "a sender whose device is signed is known in the step his bundle came in, though nobody follows him" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    var f: [1]harness.Fake = undefined;
    try leftBehind(&w, &f, &.{"SIGNED"}, &.{true});
    // He has 15 and sends two more in one step: the first of them is older than all he had.
    try sendBundle(&w, &f[0], room);
    try sendBundle(&w, &f[0], "!other:example.org");
    try testing.expectEqual(2, (try w.receive(t0)).len);
    // At 16, the one to go is of those nobody signed, the oldest of them.
    try testing.expect(try shelved(&w, room, carol));
    try testing.expect(try shelved(&w, "!other:example.org", carol));
    try testing.expect(!try shelved(&w, "!r0:example.org", carol));
    for (1..key_bundle.max_per_sender - 1) |i| try testing.expect(try shelved(&w, try w.a().print("!r{d}:example.org", .{i}), carol));
}

test "a bundle of a room that came again from a signed device of the sender makes it known, in the same step" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    var f: [2]harness.Fake = undefined;
    try leftBehind(&w, &f, &.{ "UNSIGNED", "SIGNED" }, &.{ false, true });
    try sendBundle(&w, &f[0], room);
    try sendBundle(&w, &f[1], room);
    try sendBundle(&w, &f[1], "!other:example.org");
    try testing.expectEqual(3, (try w.receive(t0)).len);
    try testing.expect(try shelved(&w, room, carol));
    try testing.expect(try shelved(&w, "!other:example.org", carol));
    try testing.expect(!try shelved(&w, "!r0:example.org", carol));
}

/// Alice's session of the room from message `at` on, as a key of a file.
fn keyFrom(w: *World, session_id: []const u8, at: u32) ![]const u8 {
    var t: txn.Txn = undefined;
    t.begin(&w.m);
    defer t.end();
    const entries = try t.scan(.inbound, try t.key(&.{ room, session_id }));
    const r = try record.decode(room_key.Record, t.arena(), entries[0].value);
    const s = try r.load(&t);
    var k: megolm.ExportedSessionKey = undefined;
    try testing.expect(s.exportAt(at, &k));
    return k.toBase64(w.a());
}

/// What a key file or a bundle has of a session, made by the device with key `claimed`.
fn claim(a: Allocator, session_key: []const u8, claimed: u8, shares: bool) !Value {
    return json.build(a, .{
        .algorithm = "m.megolm.v1.aes-sha2",
        .session_key = session_key,
        .sender_key = try json.base64(a, 32, &@as([32]u8, @splat(claimed))),
        .sender_claimed_keys = .{ .ed25519 = try json.base64(a, 32, &@as([32]u8, @splat(claimed + 1))) },
        .shared_history = shares,
    });
}

fn inboundSession(a: Allocator, session_key: []const u8) !*megolm.InboundGroupSession {
    const key = try a.create(megolm.ExportedSessionKey);
    try megolm.ExportedSessionKey.fromBase64(a, session_key, key);
    const s = try a.create(megolm.InboundGroupSession);
    try megolm.InboundGroupSession.fromExportedKey(key, s);
    return s;
}

test "a key a device gave us, or a file, comes before one out of a bundle, however far back the bundle reaches" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    try prepare(&p.w, &p.w.m, &.{alice.user}, shared);
    _ = try say(&p.w, &p.w.m, "$1", "one");
    const second = try say(&p.w, &p.w.m, "$2", "two");
    const id = sessionOf(second);
    const late = try keyFrom(&p.w, id, 1);
    const early = try keyFrom(&p.w, id, 0);
    var t: txn.Txn = undefined;
    t.begin(&p.b.m);
    defer t.end();
    // Two claims about who made it, so that neither is the same as the other.
    try testing.expect((try room_key.receiveExported(&t, a, room, id, try claim(a, late, 1, true), .imported, "")).?.new);
    try testing.expect((try room_key.receiveExported(&t, a, room, id, try claim(a, early, 5, true), .bundle, carol)).?.new);
    const e = (try room_key.exported(&t, room, id)).?;
    try testing.expectEqual(.imported, e.source);
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(1)), &e.sender_key);
    // The ratchet goes back as far as any of them.
    try testing.expectEqual(0, e.first_index);
    try t.commit(.durable);
    // And it is the first to open a message that both open.
    const d = try p.b.m.decrypt(a, room, second, .{});
    try expectBody("two", d);
    try testing.expectEqual(.imported, d.source);
    try testing.expectEqual(null, d.given_by);
}

test "a key file that does not share its history makes the history of a key a device gave us unshared, if it goes back further" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const a = p.w.a();
    try prepare(&p.w, &p.w.m, &.{alice.user}, shared);
    _ = try say(&p.w, &p.w.m, "$1", "one");
    const second = try say(&p.w, &p.w.m, "$2", "two");
    const id = sessionOf(second);
    const late = try keyFrom(&p.w, id, 1);
    const early = try keyFrom(&p.w, id, 0);
    var t: txn.Txn = undefined;
    t.begin(&p.b.m);
    defer t.end();
    // A key the device gave us, from message 1 on, whose maker shares.
    _ = try room_key.add(&t, a, room, id, .{ .sender = alice.user }, try inboundSession(a, late), .{
        .pickle = undefined,
        .source = .sender,
        .sender_key = @splat(1),
        .sender_ed25519 = @splat(2),
        .sender_device = null,
        .trust = .unknown_device,
        .shared_history = true,
    });
    // A file with the start of the ratchet, whose maker does not.
    try testing.expect((try room_key.receiveExported(&t, a, room, id, try claim(a, early, 5, false), .imported, "")).?.new);
    const e = (try room_key.exported(&t, room, id)).?;
    try testing.expectEqual(.sender, e.source);
    try testing.expectEqual(0, e.first_index);
    try testing.expect(!e.shared_history);
}
