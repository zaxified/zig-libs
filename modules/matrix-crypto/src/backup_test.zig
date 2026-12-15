// SPDX-License-Identifier: MIT

//! Room keys in the backup and in files, with matrix-sdk-crypto and alone.

const std = @import("std");
const matrix_backup = @import("matrix-backup");
const matrix_json = @import("matrix-json");
const backup = @import("backup.zig");
const gossip = @import("gossip.zig");
const gossip_test = @import("gossip_test.zig");
const harness = @import("harness.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const request = @import("request.zig");
const room_test = @import("room_test.zig");
const store = @import("store.zig");

const megolm = @import("megolm");

const testing = std.testing;
const Asking = gossip_test.Asking;
const Member = room_test.Member;
const Two = gossip_test.Two;
const Value = std.json.Value;
const World = harness.World;
const alice = harness.alice;
const bob = "@bob:example.org";
const expectBody = gossip_test.expectBody;
const room = room_test.room;
const set = room_test.set;
const t0 = harness.t0;

fn privateKey(w: *World, m: *machine.Machine) !*const [32]u8 {
    return (try gossip.decodeKey(w.a(), (try m.secret(w.a(), gossip.backup_secret)).?)).?;
}

fn expectStatus(m: *machine.Machine, w: *World, version: []const u8, readable: bool, waiting: usize) !void {
    const s = (try m.backup(w.a())).?;
    try testing.expectEqualStrings(version, s.version);
    try testing.expectEqual(readable, s.readable);
    try testing.expectEqual(waiting, s.waiting);
}

/// The number of keys the server has.
fn there(w: *World) !i64 {
    return json.integer(try w.server.backupVersion(alice.user), "count").?;
}

/// Bob's key for the session as it is now comes to alice.
fn give(w: *World, b: *Member) !void {
    try b.f.send("m.room_key", try b.key());
    try testing.expect((try w.receive(t0))[0].room_key.new);
}

// ---- with matrix-sdk-crypto ----

test "matrix-sdk-crypto restores our backup, and we what it adds" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    var peer: harness.Peer = try .init(a, "backup", @embedFile("testdata/backup.jsonl"));
    const second: harness.Sdk = try .gossiping(&peer, &w.server, "second", alice.user, "SDKDEVICE");
    _ = try second.pump();
    _ = try w.refresh(alice.user);
    try w.m.bootstrapCrossSigning(io, .missing);
    try w.pumpAll();
    try w.m.verifyDevice(io, "SDKDEVICE", &(try w.m.device(a, alice.user, "SDKDEVICE")).?.ed25519);
    try w.pumpAll();
    _ = try second.sync(&.{alice.user});
    _ = try second.pump();

    // A key of somebody else and one of ours.
    var b: Member = undefined;
    try b.init(&w, bob, "BOBDEVICE");
    try give(&w, &b);
    const his = try b.event("$his", try b.text(room, "his"));
    try gossip_test.prepare(&w, &w.m, &.{alice.user});
    _ = try w.server.take(alice.user, "SDKDEVICE"); // it gets our key from the backup only
    const ours = try gossip_test.say(&w, &w.m, "$ours", "ours");
    try w.m.createBackup(io);
    try testing.expectEqual(null, try w.m.backup(a));
    try w.pumpAll();
    try expectStatus(&w.m, &w, "v 1", true, 0);
    try testing.expectEqual(2, try there(&w));

    const first = try w.server.backupVersion(alice.user);
    const Decrypt = struct {
        fn by(p: *harness.Peer, event: Value, in: []const u8, want: []const u8) !void {
            const read = try p.call(.{ .op = "decrypt", .m = "second", .room = in, .event = event, .require = "untrusted" });
            try testing.expectEqualStrings(want, json.string(json.get(json.get(read, "event").?, "content").?, "body").?);
        }
    };
    const verify = .{ .op = "backup_verify", .m = "second", .info = first };
    try harness.expectJson(a, "{\"trusted\":false,\"device\":false,\"identity\":false}", try peer.call(verify));
    var keys: machine.CrossSigningKeys = .{};
    defer keys.wipe();
    try w.m.exportCrossSigning(&keys);
    _ = try peer.call(.{ .op = "import_cross_signing", .m = "second", .master = try json.base64(a, 32, &keys.master.?), .self_signing = try json.base64(a, 32, &keys.self_signing.?), .user_signing = try json.base64(a, 32, &keys.user_signing.?) });
    try harness.expectJson(a, "{\"trusted\":true,\"device\":false,\"identity\":true}", try peer.call(verify));
    const secret = (try w.m.secret(a, gossip.backup_secret)).?;
    _ = try peer.call(.{ .op = "backup_enable", .m = "second", .version = "v 1", .key = secret });
    const restored = try peer.call(.{ .op = "backup_import", .m = "second", .key = secret, .version = "v 1", .rooms = json.get(try w.server.backedUp(alice.user), "rooms").? });
    try harness.expectJson(a, "{\"new\":2,\"all\":2}", restored);
    try Decrypt.by(&peer, his, room, "his");
    try Decrypt.by(&peer, ours, room, "ours");

    // It adds a key of its own, and nothing else.
    const elsewhere = "!there:example.org";
    _ = try peer.call(.{ .op = "share", .m = "second", .room = elsewhere, .users = try harness.strings(a, &.{}), .strategy = "all" });
    const theirs = try second.say(elsewhere, "$theirs", try json.build(a, .{ .msgtype = "m.text", .body = "theirs" }));
    const r = try peer.call(.{ .op = "backup", .m = "second" });
    try testing.expectEqual(1, json.object(json.get(r, "body").?, "rooms").?.object.count());
    try second.send(r);
    try testing.expectEqual(null, json.string(try peer.call(.{ .op = "backup", .m = "second" }), "id"));
    try testing.expectEqual(3, try there(&w));
    // A new device of ours gets them all with the key the user typed in.
    var third: harness.Other = undefined;
    try third.init(&w, alice.user, "THIRD");
    defer third.deinit();
    try testing.expectError(error.UntrustedBackup, third.m.useBackup(io, first, null));
    try third.m.useBackup(io, first, try privateKey(&w, &w.m));
    const got = try third.m.importBackup(a, io, .all, try w.server.backedUp(alice.user));
    try testing.expectEqual(3, got.keys.len);
    try testing.expectEqual(0, got.known + got.refused);
    for ([_]Value{ his, ours, theirs }, [_][]const u8{ room, room, elsewhere }, [_][]const u8{ "his", "ours", "theirs" }) |event, in, text| {
        const d = try third.m.decrypt(a, in, event, .{});
        try expectBody(text, d);
        try testing.expectEqual(.backup, d.source);
        try testing.expectEqual(.unknown_device, d.trust);
        // Nobody gave it to us: only a bundle has a giver.
        try testing.expectEqual(null, d.given_by);
    }
    try expectStatus(&third.m, &w, "v 1", true, 0); // they need not go back

    // It makes a new backup. Ours is refused then, and we go over to the new one.
    const new = try peer.call(.{ .op = "backup_create", .m = "second" });
    _ = try w.server.answer(alice.user, "SDKDEVICE", "backup_version", json.get(new, "info").?);
    _ = try peer.call(.{ .op = "backup_enable", .m = "second", .version = "v 2", .key = json.string(new, "key").? });
    var c: Member = undefined;
    try c.init(&w, "@carol:example.org", "C1");
    try give(&w, &c);
    try expectStatus(&w.m, &w, "v 1", true, 1);
    try w.pumpAll();
    try testing.expectEqual(null, try w.m.backup(a));
    const newest = try w.server.backupVersion(alice.user);
    try w.m.useBackup(io, newest, null); // it is signed
    try expectStatus(&w.m, &w, "v 2", false, 3);
    try w.pumpAll();
    try testing.expectEqual(3, try there(&w));
    try testing.expectError(error.MissingPrivateKey, w.m.importBackup(a, io, .all, try w.server.backedUp(alice.user)));
    while (true) {
        const more = try peer.call(.{ .op = "backup", .m = "second" });
        if (more == .null) break;
        try second.send(more);
    }
    try testing.expectEqual(4, try there(&w));
    try w.m.requestMissingSecrets(io, t0, false);
    try w.pumpAll();
    _ = try second.sync(&.{});
    _ = try second.pump();
    var secrets: usize = 0;
    for (try w.receive(t0)) |e| if (e == .secret) {
        try testing.expectEqualStrings(gossip.backup_secret, e.secret);
        secrets += 1;
    };
    try testing.expectEqual(1, secrets);
    try testing.expectEqualStrings(json.string(new, "key").?, (try w.m.secret(a, gossip.backup_secret)).?);
    const back = try w.m.importBackup(a, io, .all, try w.server.backedUp(alice.user));
    try testing.expectEqual(1, back.keys.len);
    try testing.expectEqual(3, back.known);
    try testing.expectEqual(0, back.refused);
    try expectBody("theirs", try w.m.decrypt(a, elsewhere, theirs, .{}));
    try peer.finish();
}

test "key files go to matrix-sdk-crypto and come from it" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    var peer: harness.Peer = try .init(a, "key_file", @embedFile("testdata/key_file.jsonl"));
    var b: Member = undefined;
    try b.init(&w, bob, "BOBDEVICE");
    try give(&w, &b);
    const his = try b.event("$his", try b.text(room, "his"));
    const file = try w.m.exportRoomKeys(a, io, "correct horse", .{ .rounds = 1000 });

    _ = try peer.call(.{ .op = "new", .m = "sdk", .user = alice.user, .device = "SDKDEVICE" });
    try testing.expectError(error.Refused, peer.call(.{ .op = "import_keys", .m = "sdk", .text = file, .passphrase = "battery" }));
    try harness.expectJson(a, "{\"new\":1,\"all\":1}", try peer.call(.{ .op = "import_keys", .m = "sdk", .text = file, .passphrase = "correct horse" }));
    const read = try peer.call(.{ .op = "decrypt", .m = "sdk", .room = room, .event = his, .require = "untrusted" });
    try testing.expectEqualStrings("his", json.string(json.get(json.get(read, "event").?, "content").?, "body").?);

    const elsewhere = "!there:example.org";
    _ = try peer.call(.{ .op = "share", .m = "sdk", .room = elsewhere, .users = try harness.strings(a, &.{}), .strategy = "all" });
    const sdk: harness.Sdk = .{ .p = &peer, .s = &w.server, .m = "sdk", .user = alice.user, .device = "SDKDEVICE" };
    const theirs = try sdk.say(elsewhere, "$theirs", try json.build(a, .{ .msgtype = "m.text", .body = "theirs" }));
    const back = (try peer.call(.{ .op = "export_keys", .m = "sdk", .passphrase = "hunter2", .rounds = 1000 })).string;
    try testing.expectError(error.AuthenticationFailed, w.m.importRoomKeys(a, io, "Hunter2", back, .{}));
    const got = try w.m.importRoomKeys(a, io, "hunter2", back, .{});
    try testing.expectEqual(1, got.keys.len);
    try testing.expectEqual(1, got.known);
    try testing.expectEqual(0, got.refused);
    const d = try w.m.decrypt(a, elsewhere, theirs, .{});
    try expectBody("theirs", d);
    try testing.expectEqual(.imported, d.source);
    try testing.expectEqual(.unknown_device, d.trust);
    try testing.expectEqual(.sender, (try w.m.decrypt(a, room, his, .{})).source);
    try peer.finish();
}

// ---- alone ----

/// The one request that has room keys for the backup.
fn upload(w: *World) !request.Request {
    var found: ?request.Request = null;
    for (try w.outgoing(t0)) |r| if (r.kind == .backup_keys) {
        try testing.expectEqual(null, found);
        found = r;
    };
    return found orelse error.NoUpload;
}

fn expectNoUpload(w: *World) !void {
    try testing.expectError(error.NoUpload, upload(w));
}

/// The entries in `r` of the one room `in`.
fn entries(r: request.Request, in: []const u8) std.json.ObjectMap {
    return json.object(json.object(json.object(r.body, "rooms").?, in).?, "sessions").?.object;
}

test "the requests of a backup" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    const m = &w.m;
    try w.person(alice.user, 50).publish();
    _ = try w.refresh(alice.user);
    try m.importCrossSigning(io, &gossip_test.own(w.person(alice.user, 50)));
    try w.pumpAll();
    var b: Member = undefined;
    try b.init(&w, bob, "BOBDEVICE");
    try give(&w, &b);
    try expectNoUpload(&w);

    w.fixed.secure_draws = 0;
    try testing.expectError(error.EntropyUnavailable, m.createBackup(io));
    try testing.expectEqual(0, (try w.outgoing(t0)).len);
    w.fixed.secure_draws = std.math.maxInt(usize);
    try m.createBackup(io);
    const old = (try w.outgoing(t0))[0];
    try testing.expectEqual(.backup_version, old.kind);
    try testing.expectEqual(.POST, old.method);
    try testing.expectEqualStrings("/_matrix/client/v3/room_keys/version", old.target);
    try testing.expectEqualStrings("m.megolm_backup.v1.curve25519-aes-sha2", json.string(old.body, "algorithm").?);
    // Once more, also after a restart: the same key.
    const twice = (try w.outgoing(t0))[0];
    try testing.expectEqualStrings(&old.id, &twice.id);
    try testing.expectEqualStrings(try json.text(a, old.body), try json.text(a, twice.body));
    m.deinit();
    try m.open(testing.allocator, io, t0, w.memory.store(), alice);
    const same = (try w.outgoing(t0))[0];
    try testing.expectEqualStrings(try json.text(a, old.body), try json.text(a, same.body));
    try m.failed(&same.id, .retry);
    try testing.expectError(error.UnknownRequest, m.completed(a, io, t0, &same.id, try json.build(a, .{ .version = "0" })));
    try testing.expectEqualStrings(try json.text(a, old.body), try json.text(a, (try w.outgoing(t0))[0].body));
    // Another one takes its place, and an answer to the old one counts no more.
    const waits = (try w.outgoing(t0))[0];
    try m.createBackup(io);
    const r = (try w.outgoing(t0))[0];
    try testing.expect(!std.mem.eql(u8, &waits.id, &r.id));
    try testing.expectError(error.UnknownRequest, m.completed(a, io, t0, &waits.id, try json.build(a, .{ .version = "0" })));
    const auth_data = json.object(r.body, "auth_data").?;
    try testing.expect(json.key(auth_data, "public_key") != null);
    try testing.expect(!std.mem.eql(u8, json.string(auth_data, "public_key").?, json.string(json.object(old.body, "auth_data").?, "public_key").?));
    // By the device and by the user: names and keys of both.
    const signatures = json.get(json.get(auth_data, "signatures").?, alice.user).?.object;
    try testing.expectEqual(2, signatures.count());
    const master = w.person(alice.user, 50).master();
    for ([_][]const u8{ "ed25519:" ++ alice.device, try harness.keyName(a, &master) }, [_][32]u8{ m.identityKeys().ed25519, master.public() }) |name, key|
        try matrix_json.signing.verify(a, auth_data, alice.user, name, &key);

    const long: [256]u8 = @splat('1');
    for ([_]Value{ json.emptyObject(), try json.build(a, .{ .version = 1 }), try json.build(a, .{ .version = "" }), try json.build(a, .{ .version = @as([]const u8, &long) }) }) |bad|
        try testing.expectError(error.MalformedResponse, m.completed(a, io, t0, &r.id, bad));
    try testing.expectEqual(null, try m.backup(a));
    try testing.expectEqual(null, try m.secret(a, gossip.backup_secret)); // it opens nothing yet
    const made = try json.build(a, .{ .version = "7 b" });
    _ = try m.completed(a, io, t0, &r.id, made);
    try testing.expectError(error.UnknownRequest, m.completed(a, io, t0, &r.id, made));
    try expectStatus(m, &w, "7 b", true, 1);
    try testing.expectEqualDeep(json.key(auth_data, "public_key").?, (try m.backup(a)).?.public_key);
    const u = try upload(&w);
    try testing.expectEqual(.PUT, u.method);
    try testing.expectEqualStrings("/_matrix/client/v3/room_keys/keys?version=7%20b", u.target);
    const entry = entries(u, room).get(try b.sessionId()).?;
    try harness.expectJson(a, "{\"first_message_index\":0,\"forwarded_count\":0,\"is_verified\":false}", try set(a, entry, &.{"session_data"}, null));

    // The server does not want a new one: nothing changes.
    try m.createBackup(io);
    const unwanted = for (try w.outgoing(t0)) |q| {
        if (q.kind == .backup_version) break q;
    } else unreachable;
    try m.failed(&unwanted.id, .refused);
    try testing.expectError(error.UnknownRequest, m.failed(&unwanted.id, .refused));
    for (try w.outgoing(t0)) |q| try testing.expect(q.kind != .backup_version);
    try expectStatus(m, &w, "7 b", true, 1);

    // The longest name a backup may have.
    try m.createBackup(io);
    for (try w.outgoing(t0)) |q| if (q.kind == .backup_version) {
        _ = try m.completed(a, io, t0, &q.id, try json.build(a, .{ .version = @as([]const u8, long[0..255]) }));
    };
    try testing.expectEqualStrings(long[0..255], (try m.backup(a)).?.version);

    // Where to ask for what is in it.
    for ([_]backup.Part{ .all, .{ .room = "!a/b" }, .{ .session = .{ .room = "!a", .id = "x+/y" } } }, [_][]const u8{ "", "/%21a%2Fb", "/%21a/x%2B%2Fy" }) |part, path|
        try testing.expectEqualStrings(try a.print("/_matrix/client/v3/room_keys/keys{s}?version=7%20b", .{path}), try request.backupPath(a, "7 b", part));
}

test "whose backup it is" {
    var p: Two = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const a = w.a();
    const io = w.fixed.io();
    const m = &w.m;
    const me = w.person(alice.user, 50);
    const master = me.master();
    const eve = w.person("@eve:example.org", 90);
    try eve.device("E", 91, false);
    const seed: [32]u8 = @splat(7);
    var key: matrix_backup.backup.DecryptionKey = undefined;
    key.init(&seed);
    const bare = try json.build(a, .{ .version = "1", .algorithm = "m.megolm_backup.v1.curve25519-aes-sha2", .auth_data = try matrix_backup.backup.authData(a, &key.public), .etag = "0", .count = 0 });
    const Sign = struct {
        fn by(al: std.mem.Allocator, info: Value, user: []const u8, name: []const u8, signer: anytype) !Value {
            var d = try json.clone(al, json.get(info, "auth_data").?);
            try matrix_json.sign(al, &d, user, name, signer);
            return set(al, info, &.{"auth_data"}, d);
        }
    };
    const by_us = try Sign.by(a, bare, alice.user, "ed25519:" ++ alice.device, &m.account);
    const by_master = try Sign.by(a, bare, alice.user, try harness.keyName(a, &master), &master);
    const by_second = try Sign.by(a, bare, alice.user, "ed25519:SECOND", &p.b.m.account);
    const Try = struct {
        m: *machine.Machine,
        w: *World,
        fn f(t: @This(), info: Value, want: ?anyerror) !void {
            const before = t.m.generation;
            const got = t.m.useBackup(t.w.fixed.io(), info, null);
            if (want) |err| {
                try testing.expectError(err, got);
                try testing.expectEqual(before, t.m.generation);
                return testing.expectEqual(null, try t.m.backup(t.w.a()));
            }
            try got;
            try expectStatus(t.m, t.w, "1", false, 0);
            try t.m.stopBackup();
            try testing.expectEqual(null, try t.m.backup(t.w.a()));
        }
    };
    const t: Try = .{ .m = m, .w = w };
    try t.f(bare, error.UntrustedBackup);
    try t.f(by_us, null);
    try t.f(by_master, null);
    const long: [256]u8 = @splat('1');
    try t.f(try set(a, by_us, &.{"version"}, .{ .string = &long }), error.UnsupportedBackup);
    try t.f(try set(a, by_us, &.{"version"}, .{ .string = "" }), error.UnsupportedBackup);
    try m.useBackup(io, try set(a, by_us, &.{"version"}, .{ .string = long[0..255] }), null);
    try m.stopBackup();
    // The signature of another key, and one under another name or for another user.
    const other = try set(a, by_us, &.{ "auth_data", "public_key" }, .{ .string = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo" });
    try t.f(other, error.UntrustedBackup);
    try t.f(try Sign.by(a, bare, alice.user, "ed25519:" ++ alice.device, &master), error.UntrustedBackup);
    try t.f(try Sign.by(a, bare, eve.user, "ed25519:" ++ alice.device, &m.account), error.UntrustedBackup);
    try t.f(try Sign.by(a, bare, eve.user, "ed25519:E", &harness.Key.init(91)), error.UntrustedBackup);
    try t.f(try Sign.by(a, bare, alice.user, "ed25519:NOBODY", &harness.Key.init(91)), error.UntrustedBackup);
    // Another device of ours, as far as we trust it.
    try t.f(by_second, error.UntrustedBackup);
    try m.setLocalTrust(alice.user, "SECOND", .verified);
    try t.f(by_second, null);
    try m.setLocalTrust(alice.user, "SECOND", .unset);
    try p.verifySecond();
    _ = try w.refresh(alice.user);
    try m.setLocalTrust(alice.user, "SECOND", .unset);
    try t.f(by_second, null); // our identity signed it
    try t.f(try Sign.by(a, other, alice.user, "ed25519:SECOND", &master), error.UntrustedBackup);
    try m.setLocalTrust(alice.user, "SECOND", .blacklisted);
    try t.f(by_second, error.UntrustedBackup);
    try t.f(by_master, null);
    // An identity nobody verified says nothing.
    var third: harness.Other = undefined;
    try third.init(w, alice.user, "THIRD");
    defer third.deinit();
    const new: Try = .{ .m = &third.m, .w = w };
    try new.f(by_master, error.UntrustedBackup);
    try new.f(by_second, error.UntrustedBackup);

    // With the private key, whoever signed it; that key only.
    try testing.expectError(error.WrongKey, third.m.useBackup(io, bare, &@as([32]u8, @splat(8))));
    try testing.expectError(error.WrongKey, third.m.useBackup(io, by_us, &key.public));
    try testing.expectEqual(null, try third.m.secret(a, gossip.backup_secret));
    try third.m.useBackup(io, bare, &seed);
    try expectStatus(&third.m, w, "1", true, 0);
    try testing.expectEqualStrings(try json.base64(a, 32, &seed), (try third.m.secret(a, gossip.backup_secret)).?);
    // It stays, so the next version with this key is known by it.
    try third.m.stopBackup();
    try third.m.useBackup(io, try set(a, bare, &.{"version"}, .{ .string = "2" }), null);
    try expectStatus(&third.m, w, "2", true, 0);
    try testing.expectError(error.UntrustedBackup, third.m.useBackup(io, other, null));
    try expectStatus(&third.m, w, "2", true, 0);
    // The server may count from the start again: the same version, another backup.
    const eight: [32]u8 = @splat(8);
    key.init(&eight);
    const again = try set(a, bare, &.{ "auth_data", "public_key" }, .{ .string = try json.base64(a, 32, &key.public) });
    try third.m.useBackup(io, try set(a, again, &.{"version"}, .{ .string = "2" }), &eight);
    try testing.expectEqual(key.public, (try third.m.backup(a)).?.public_key);
    // A secret that is no key is none.
    try third.m.setSecret(io, gossip.backup_secret, "something");
    try expectStatus(&third.m, w, "2", false, 0);

    // Signed by a device that has not asked the server for its own name yet.
    var memory: store.MemoryStore = .init(testing.allocator);
    defer memory.deinit();
    var lonely: machine.Machine = undefined;
    try lonely.open(testing.allocator, io, t0, memory.store(), alice);
    defer lonely.deinit();
    try testing.expectError(error.UntrustedBackup, lonely.useBackup(io, by_us, null));
    try lonely.useBackup(io, try Sign.by(a, bare, alice.user, "ed25519:" ++ alice.device, &lonely.account), null);

    // What is no backup we know.
    const longer: [256]u8 = @splat('1');
    for ([_]struct { []const []const u8, ?Value }{
        .{ &.{"version"}, null },
        .{ &.{"version"}, .{ .integer = 1 } },
        .{ &.{"version"}, .{ .string = "" } },
        .{ &.{"version"}, .{ .string = &longer } },
        .{ &.{"algorithm"}, null },
        .{ &.{"algorithm"}, .{ .string = "org.matrix.msc3270.v1.aes-hmac-sha2" } },
        .{ &.{"auth_data"}, null },
        .{ &.{ "auth_data", "public_key" }, null },
        .{ &.{ "auth_data", "public_key" }, .{ .string = "AAAA" } },
        // Keys everybody has the secret of.
        .{ &.{ "auth_data", "public_key" }, .{ .string = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" } },
        .{ &.{ "auth_data", "public_key" }, .{ .string = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" } },
    }) |c| {
        const changed = try set(a, bare, c[0], c[1]);
        const signed = if (json.object(changed, "auth_data") != null) try Sign.by(a, changed, alice.user, "ed25519:" ++ alice.device, &m.account) else changed;
        try t.f(signed, error.UnsupportedBackup);
        try testing.expectError(error.UnsupportedBackup, m.useBackup(io, signed, &seed));
    }
}

test "which keys go to the backup, and when" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    const m = &w.m;
    // More than one request takes, in one room; one of them in two parts.
    const n = backup.max_per_request + 3;
    var b: Member = undefined;
    try b.init(&w, bob, "BOBDEVICE");
    for (0..n - 1) |_| {
        megolm.OutboundSession.init(io, &b.out);
        try give(&w, &b);
    }
    const early = try b.key();
    _ = try b.event("$0", try b.text(room, "zero"));
    _ = try b.event("$1", try b.text(room, "one"));
    try m.createBackup(io);
    try completeVersion(&w);
    try expectStatus(m, &w, "v 1", true, n - 1);

    const first = try upload(&w);
    try testing.expectEqual(backup.max_per_request, entries(first, room).count());
    try testing.expectEqualStrings(&first.id, &(try upload(&w)).id);
    for ([_]Value{ json.emptyObject(), try json.build(a, .{ .etag = "1" }), try json.build(a, .{ .count = 1 }), try json.build(a, .{ .etag = 1, .count = 1 }) }) |bad|
        try testing.expectError(error.MalformedResponse, m.completed(a, io, t0, &first.id, bad));
    const taken = try json.build(a, .{ .etag = "1", .count = 100 });
    _ = try m.completed(a, io, t0, &first.id, taken);
    try expectStatus(m, &w, "v 1", true, 2);
    const second = try upload(&w);
    try testing.expect(!std.mem.eql(u8, &first.id, &second.id));
    try testing.expectEqual(2, entries(second, room).count());
    for (entries(second, room).keys()) |id| try testing.expect(entries(first, room).get(id) == null);
    try m.failed(&second.id, .retry);
    const again = try upload(&w);
    try testing.expectEqual(2, entries(again, room).count());
    // New keys while that one is on its way.
    megolm.OutboundSession.init(io, &b.out);
    const whole = try b.key();
    _ = try b.event("$0", try b.text(room, "zero"));
    try give(&w, &b);
    _ = try m.completed(a, io, t0, &again.id, taken);
    try expectStatus(m, &w, "v 1", true, 1);
    const late = try upload(&w);
    try testing.expectEqual(1, json.integer(entries(late, room).get(try b.sessionId()).?, "first_message_index").?);
    // A better one while the worse is on its way: both go.
    try b.f.send("m.room_key", whole);
    try testing.expect((try w.receive(t0))[0].room_key.new);
    _ = try m.completed(a, io, t0, &late.id, taken);
    try expectStatus(m, &w, "v 1", true, 1);
    // After a restart too.
    m.deinit();
    try m.open(testing.allocator, io, t0, w.memory.store(), alice);
    const better = try upload(&w);
    try testing.expectEqual(0, json.integer(entries(better, room).get(try b.sessionId()).?, "first_message_index").?);
    _ = try m.completed(a, io, t0, &better.id, taken);
    try expectNoUpload(&w);
    // A key that is here already does not go again.
    for ([_]Value{ whole, early }) |k| {
        try b.f.send("m.room_key", k);
        try testing.expect(!(try w.receive(t0))[0].room_key.new);
    }
    try expectNoUpload(&w);

    // Ours goes before anybody may need it.
    try gossip_test.prepare(&w, m, &.{alice.user});
    const ours = try upload(&w);
    try testing.expectEqual(.verified, (try w.roomKey(room, entries(ours, room).keys()[0], alice.user)).trust);
    // A verified key would take the place of one that opens more.
    try harness.expectJson(a, "{\"first_message_index\":0,\"forwarded_count\":0,\"is_verified\":false}", try set(a, entries(ours, room).values()[0], &.{"session_data"}, null));

    // The server has another backup now. What was sent to the old one counts no more, however it is answered.
    for ([_]bool{ true, false }) |took_it| {
        const r = try upload(&w);
        const info = try json.build(a, .{ .version = if (took_it) "8" else "9", .algorithm = "m.megolm_backup.v1.curve25519-aes-sha2", .auth_data = try matrix_backup.backup.authData(a, &(try m.backup(a)).?.public_key) });
        try m.useBackup(io, info, null);
        if (took_it) _ = try m.completed(a, io, t0, &r.id, taken) else try m.failed(&r.id, .refused);
        try expectStatus(m, &w, if (took_it) "8" else "9", true, n + 1);
        // The same one again changes nothing.
        const before = (try upload(&w)).id;
        _ = try m.completed(a, io, t0, &before, taken);
        try m.useBackup(io, info, null);
        try expectStatus(m, &w, if (took_it) "8" else "9", true, n + 1 - backup.max_per_request);
    }
    // It does not take ours any more.
    const refused = try upload(&w);
    try m.failed(&refused.id, .refused);
    try testing.expectEqual(null, try m.backup(a));
    try testing.expectEqual(0, try w.stored(.backup));
    try expectNoUpload(&w);
    megolm.OutboundSession.init(io, &b.out);
    try give(&w, &b);
    try testing.expectEqual(0, try w.stored(.backup));
    // The private key is still here.
    try testing.expect(try m.secret(a, gossip.backup_secret) != null);
}

fn completeVersion(w: *World) !void {
    for (try w.outgoing(t0)) |r| if (r.kind == .backup_version)
        return harness.send(&w.server, &w.m, w.fixed.io(), t0, r);
    return error.Unexpected;
}

/// What another client puts into the backup or a file for the session of `m` as it is now.
pub fn exportedKey(m: *Member) !Value {
    const a = m.f.s.arena;
    const k = try gossip_test.forwardedKey(m);
    return json.build(a, .{
        .algorithm = "m.megolm.v1.aes-sha2",
        .sender_key = json.string(k, "sender_key").?,
        .sender_claimed_keys = .{ .ed25519 = json.string(k, "sender_claimed_ed25519_key").? },
        .forwarding_curve25519_key_chain = Value{ .array = .init(a) },
        .session_key = json.string(k, "session_key").?,
    });
}

const Restore = struct {
    p: Asking,
    key: matrix_backup.backup.DecryptionKey,

    fn init(r: *Restore) !void {
        try r.p.init();
        errdefer r.p.w.deinit();
        const seed: [32]u8 = @splat(7);
        r.key.init(&seed);
        const a = r.p.w.a();
        try r.p.w.m.useBackup(r.p.w.fixed.io(), try json.build(a, .{
            .version = "1",
            .algorithm = "m.megolm_backup.v1.curve25519-aes-sha2",
            .auth_data = try matrix_backup.backup.authData(a, &r.key.public),
        }), &seed);
    }

    fn entry(r: *Restore, text: []const u8) !Value {
        const a = r.p.w.a();
        return json.build(a, .{ .first_message_index = 0, .forwarded_count = 0, .is_verified = false, .session_data = try matrix_backup.backup.seal(a, r.p.w.fixed.io(), &r.key.public, text) });
    }

    fn sealed(r: *Restore, content: Value) !Value {
        return r.entry(try json.text(r.p.w.a(), content));
    }

    fn import(r: *Restore, id: []const u8, e: Value) !machine.Imported {
        return r.p.w.m.importBackup(r.p.w.a(), r.p.w.fixed.io(), .{ .session = .{ .room = room, .id = id } }, e);
    }
};

test "what comes out of a backup or a file" {
    var r: Restore = undefined;
    try r.init();
    defer r.p.w.deinit();
    const w = &r.p.w;
    const a = w.a();
    const io = w.fixed.io();
    const m = &w.m;
    const b = &r.p.b;
    const id = try b.sessionId();
    const early = try exportedKey(b);
    const zero = try b.event("$0", try b.text(room, "zero"));
    const named = try b.key();
    const late = try exportedKey(b);
    const one = try b.event("$1", try b.text(room, "one"));

    // Each thing that is not a key, alone and beside a good one.
    const Bad = struct { []const u8, Value };
    var bad: std.ArrayList(Bad) = .empty;
    const good = try r.sealed(early);
    for ([_]struct { []const []const u8, ?Value }{
        .{ &.{"algorithm"}, null },
        .{ &.{"algorithm"}, .{ .string = "m.megolm.v2.aes-sha2" } },
        .{ &.{"session_key"}, null },
        .{ &.{"session_key"}, .{ .string = "AQ" } },
        .{ &.{"session_key"}, .{ .string = json.string(named, "session_key").? } }, // with a signature: another format
        .{ &.{"sender_key"}, null },
        .{ &.{"sender_key"}, .{ .string = "AAAA" } },
        .{ &.{ "sender_claimed_keys", "ed25519" }, .{ .string = "AAAA" } },
    }) |c| try bad.append(a, .{ @tagName(.content), try r.sealed(try set(a, early, c[0], c[1])) });
    for ([_][]const u8{ "", "[]", "{", "null", "{\"algorithm\":1}" }) |text| try bad.append(a, .{ text, try r.entry(text) });
    var eve: matrix_backup.backup.DecryptionKey = undefined;
    eve.init(&@splat(8));
    const spaces = try a.alloc(u8, backup.max_ciphertext_length);
    @memset(spaces, ' ');
    const huge = try std.mem.concat(a, u8, &.{ try json.text(a, early), spaces });
    for ([_]Bad{
        .{ "huge", try r.entry(huge) },
        .{ "another key", try json.build(a, .{ .session_data = try matrix_backup.backup.seal(a, io, &eve.public, try json.text(a, early)) }) },
        .{ "no data", try set(a, good, &.{ "session_data", "ciphertext" }, null) },
        .{ "data", try set(a, good, &.{ "session_data", "ciphertext" }, .{ .string = "AAAA" }) },
        .{ "mac", try set(a, good, &.{ "session_data", "mac" }, .{ .string = "AAAAAAAAAAA" }) },
        .{ "ephemeral", try set(a, good, &.{ "session_data", "ephemeral" }, null) },
    }) |x| try bad.append(a, x);
    for (bad.items) |x| {
        errdefer std.debug.print("{s}\n", .{x[0]});
        const got = try r.import(id, x[1]);
        try testing.expectEqual(1, got.refused);
        try testing.expectEqual(0, got.keys.len + got.known);
    }
    // The right key under another name; names that are none.
    const long: [256]u8 = @splat('!');
    for ([_][2][]const u8{ .{ room, try r.p.other.sessionId() }, .{ room, "x" }, .{ room, "" }, .{ "", id }, .{ &long, id } }) |names| {
        const got = try m.importBackup(a, io, .{ .session = .{ .room = names[0], .id = names[1] } }, good);
        try testing.expectEqual(1, got.refused);
    }
    try testing.expectEqual(0, try w.stored(.inbound));
    // What is no answer of the server at all.
    for ([_]Value{ json.emptyObject(), .null, try json.build(a, .{ .session_data = "x" }), try json.build(a, .{ .rooms = "x", .sessions = 1 }) }) |no| {
        for ([_]machine.BackupPart{ .all, .{ .room = room }, .{ .session = .{ .room = room, .id = id } } }) |part|
            try testing.expectError(error.MalformedResponse, m.importBackup(a, io, part, no));
    }
    try testing.expectError(error.MalformedResponse, m.importBackup(a, io, .all, try set(a, try json.build(a, .{ .rooms = .{ .x = 1 } }), &.{ "rooms", room }, .null)));

    // We look for it, so that ends: but not with a key that starts after the message.
    try m.requestRoomKey(io, t0, room, zero, false);
    const second = try r.import(id, try r.sealed(late));
    try testing.expectEqual(1, second.keys[0].first_index);
    try testing.expectEqual(null, second.keys[0].sender);
    try testing.expectEqual(.backup, second.keys[0].source);
    try testing.expectEqual(1, try w.stored(.gossip));
    try testing.expectEqual(1, (try r.import(id, try r.sealed(late))).known);
    var sessions = json.emptyObject();
    try sessions.object.put(a, id, good);
    try sessions.object.put(a, "x", good);
    const got = try m.importBackup(a, io, .{ .room = room }, try json.build(a, .{ .sessions = sessions }));
    try testing.expectEqual(1, got.keys.len);
    try testing.expectEqual(0, got.keys[0].first_index);
    try testing.expectEqual(1, got.refused);
    try testing.expectEqual(0, try w.stored(.gossip));
    try testing.expectEqual(0, (try m.backup(a)).?.waiting); // what came from there is there
    try expectBody("zero", try m.decrypt(a, room, zero, .{}));
    // It names nobody: one message, one sender.
    try testing.expectError(error.Replayed, m.decrypt(a, room, try set(a, zero, &.{"sender"}, .{ .string = "@eve:example.org" }), .{}));
    try testing.expectError(error.Replayed, m.decrypt(a, room, try set(a, zero, &.{"event_id"}, .{ .string = "$other" }), .{}));

    // The same from a file, into a machine that has the sender's own key of the second message on.
    const c = &r.p.other;
    const c_early = try exportedKey(c);
    const c_zero = try c.event("$c0", try c.text(room, "c zero"));
    _ = try r.p.give(&c.f, "m.room_key", try c.key());
    const c_late = try exportedKey(c);
    const c_id = try c.sessionId();
    const File = struct {
        fn of(al: std.mem.Allocator, x: std.Io, keys: []const Value) ![]const u8 {
            return matrix_backup.key_export.seal(al, x, "pass", 10, try json.text(al, .{ .array = .fromOwnedSlice(al, try al.dupe(Value, keys)) }));
        }
    };
    const at = struct {
        fn f(al: std.mem.Allocator, v: Value, session: []const u8) !Value {
            return set(al, try set(al, v, &.{"room_id"}, .{ .string = room }), &.{"session_id"}, .{ .string = session });
        }
    }.f;
    // Nothing more than we have from the sender: known, and it stays the sender's.
    const before = m.generation;
    const same = try m.importRoomKeys(a, io, "pass", try File.of(a, io, &.{try at(a, c_late, c_id)}), .{});
    try testing.expectEqual(1, same.known);
    try testing.expectEqual(0, same.keys.len + same.refused);
    try testing.expectEqual(2, try w.stored(.inbound));
    try testing.expect(m.generation >= before);
    const from_file = try m.importRoomKeys(a, io, "pass", try File.of(a, io, &.{ try at(a, c_early, c_id), try at(a, early, id), c_early, try at(a, c_early, id), .null }), .{});
    try testing.expectEqual(1, from_file.keys.len);
    try testing.expectEqual(1, from_file.known);
    try testing.expectEqual(3, from_file.refused);
    try testing.expectEqual(1, (try m.backup(a)).?.waiting); // that one is not in the backup
    const d = try m.decrypt(a, room, c_zero, .{});
    try testing.expectEqual(.imported, d.source);
    try testing.expectError(error.Replayed, m.decrypt(a, room, try set(a, c_zero, &.{"sender"}, .{ .string = "@eve:example.org" }), .{}));
    try expectBody("one", try m.decrypt(a, room, one, .{}));

    for ([_][]const u8{ "{}", "", "[" }) |text|
        try testing.expectError(error.Malformed, m.importRoomKeys(a, io, "pass", try matrix_backup.key_export.seal(a, io, "pass", 10, text), .{}));
    try testing.expectError(error.Malformed, m.importRoomKeys(a, io, "pass", "", .{}));
    try testing.expectError(error.TooManyRounds, m.importRoomKeys(a, io, "pass", try File.of(a, io, &.{}), .{ .max_rounds = 9 }));
    // Without a backup, and without its key.
    try m.setSecret(io, gossip.backup_secret, null);
    try testing.expectError(error.MissingPrivateKey, r.import(id, good));
    try m.stopBackup();
    try testing.expectError(error.NoBackup, r.import(id, good));
}

test "a key from the backup that is not as good as ours still has ours go there" {
    var r: Restore = undefined;
    try r.init();
    defer r.p.w.deinit();
    const w = &r.p.w;
    const a = w.a();
    const b = &r.p.b;
    const whole = try b.key();
    _ = try b.event("$0", try b.text(room, "zero"));
    const late = try r.sealed(try exportedKey(b));
    _ = try r.p.give(&b.f, "m.room_key", whole);
    try testing.expectEqual(1, (try w.m.backup(a)).?.waiting);
    try testing.expectEqual(1, (try r.import(try b.sessionId(), late)).known);
    try testing.expectEqual(1, (try w.m.backup(a)).?.waiting);
    try testing.expectEqual(0, json.integer(entries(try upload(w), room).values()[0], "first_message_index").?);
}

test "which key of a session is kept elsewhere" {
    var r: Restore = undefined;
    try r.init();
    defer r.p.w.deinit();
    const w = &r.p.w;
    const a = w.a();
    const io = w.fixed.io();
    const b = &r.p.b;
    const id = try b.sessionId();
    const early = try exportedKey(b);
    const zero = try b.event("$0", try b.text(room, "zero"));
    // From the second message on. The other one says that it was not shared with later members.
    _ = try r.p.give(&b.f, "m.room_key", try set(a, try b.key(), &.{"shared_history"}, .{ .bool = true }));
    _ = try r.import(id, try r.sealed(try set(a, early, &.{"sender_claimed_keys"}, null)));
    try testing.expectEqual(2, try w.stored(.inbound));
    const file = try w.m.exportRoomKeys(a, io, "pass", .{ .rounds = 10 });
    const list = (try harness.parse(a, try matrix_backup.key_export.open(a, "pass", file, .{}))).array.items;
    // One, with the sender's name and the first message of both.
    try testing.expectEqual(1, list.len);
    try harness.expectJson(a, try json.text(a, try set(a, try set(a, try set(a, early, &.{"room_id"}, .{ .string = room }), &.{"session_id"}, .{ .string = id }), &.{"shared_history"}, .{ .bool = false })), list[0]);
    var third: harness.Other = undefined;
    try third.init(w, alice.user, "THIRD");
    defer third.deinit();
    _ = try third.m.importRoomKeys(a, io, "pass", file, .{});
    try expectBody("zero", try third.m.decrypt(a, room, zero, .{}));

    // Only the rooms that were asked for; no keys is a file too.
    for ([_]?[]const u8{ null, room, "!other:example.org" }, [_]usize{ 1, 1, 0 }) |in, n| {
        const text = try w.m.exportRoomKeys(a, io, "pass", .{ .rounds = 10, .room = in });
        const got = try third.m.importRoomKeys(a, io, "pass", text, .{});
        try testing.expectEqual(n, got.known);
        try testing.expectEqual(0, got.keys.len + got.refused);
    }
}

test "whether a key was shared with later members is the word of all that is passed on" {
    const Case = struct { said: bool = true, whole: bool, claimed: bool, want: bool };
    for ([_]Case{
        .{ .whole = true, .claimed = true, .want = true },
        .{ .whole = true, .claimed = false, .want = false },
        .{ .said = false, .whole = true, .claimed = true, .want = false },
        // It adds nothing: what its sender said counts.
        .{ .whole = false, .claimed = false, .want = true },
    }) |c| {
        var r: Restore = undefined;
        try r.init();
        defer r.p.w.deinit();
        const w = &r.p.w;
        const a = w.a();
        const b = &r.p.b;
        const early = try exportedKey(b);
        _ = try b.event("$0", try b.text(room, "zero"));
        const late = try exportedKey(b);
        _ = try r.p.give(&b.f, "m.room_key", try set(a, try b.key(), &.{"shared_history"}, .{ .bool = c.said }));
        const other = try set(a, if (c.whole) early else late, &.{"sender_key"}, .{ .string = gossip_test.backup_key });
        _ = try r.import(try b.sessionId(), try r.sealed(try set(a, other, &.{"shared_history"}, .{ .bool = c.claimed })));
        try testing.expectEqual(2, try w.stored(.inbound));
        const file = try w.m.exportRoomKeys(a, w.fixed.io(), "pass", .{ .rounds = 1 });
        const key = (try harness.parse(a, try matrix_backup.key_export.open(a, "pass", file, .{}))).array.items[0];
        try testing.expectEqualStrings(json.string(if (c.whole) early else late, "session_key").?, json.string(key, "session_key").?);
        try testing.expectEqual(c.want, json.get(key, "shared_history").?.bool);
    }
}

test "a key whose maker nobody names" {
    var r: Restore = undefined;
    try r.init();
    defer r.p.w.deinit();
    const w = &r.p.w;
    const a = w.a();
    const io = w.fixed.io();
    const id = try r.p.b.sessionId();
    const whole = try exportedKey(&r.p.b);
    const bare = try set(a, whole, &.{"sender_claimed_keys"}, null);
    const shared = try set(a, bare, &.{"shared_history"}, .{ .bool = true });
    const Out = struct {
        fn f(world: *World) !Value {
            const file = try world.m.exportRoomKeys(world.a(), world.fixed.io(), "pass", .{ .rounds = 1 });
            const list = (try harness.parse(world.a(), try matrix_backup.key_export.open(world.a(), "pass", file, .{}))).array.items;
            try testing.expectEqual(1, list.len);
            return list[0];
        }
    };
    const question = struct {
        fn f(world: *World, session: []const u8, n: []const u8) !machine.KeyRequest.Answer {
            const q = try gossip_test.request(world.a(), "SECOND", n, .{ .room_key = .{ .room = room, .session_id = session } });
            return (try world.m.receiveSync(world.a(), world.fixed.io(), t0, .{ .to_device = &.{q}, .next_batch = "s" })).to_device[0].request.answer;
        }
    }.f;
    const File = struct {
        fn of(world: *World, v: Value, session: []const u8) ![]const u8 {
            const al = world.a();
            const named = try set(al, try set(al, v, &.{"room_id"}, .{ .string = room }), &.{"session_id"}, .{ .string = session });
            return matrix_backup.key_export.seal(al, world.fixed.io(), "pass", 1, try al.print("[{s}]", .{try json.text(al, named)}));
        }
    };
    try testing.expectEqual(1, (try w.m.importRoomKeys(a, io, "pass", try File.of(w, shared, id), .{})).keys.len);
    const there_too = entries(try upload(w), room).get(id).?;
    try testing.expectEqual(1, json.integer(there_too, "forwarded_count").?); // not from its maker
    // It goes to a file, but `m.forwarded_room_key` has to say who made it.
    const first = try Out.f(w);
    try testing.expectEqual(null, json.get(json.object(first, "sender_claimed_keys").?, "ed25519"));
    try testing.expect(json.get(first, "shared_history").?.bool);
    try testing.expectEqual(.missing, try question(w, id, "r1"));
    // Another claim about the same key changes nothing.
    try testing.expectEqual(1, (try w.m.importRoomKeys(a, io, "pass", try File.of(w, whole, id), .{})).known);
}

test "keys of one name that are not the same, or not from whom they seem" {
    var r: Restore = undefined;
    try r.init();
    defer r.p.w.deinit();
    const w = &r.p.w;
    const a = w.a();
    const io = w.fixed.io();
    // Somebody else in the room passes a key on as their own: the true one is kept beside it.
    const b = &r.p.b;
    var eve: Member = undefined;
    try eve.init(w, "@eve:example.org", "EVEDEVICE");
    _ = try r.p.give(&eve.f, "m.room_key", try b.key());
    const true_one = try r.sealed(try exportedKey(b));
    const hello = try b.event("$b", try b.text(room, "hello"));
    try testing.expectError(error.MismatchedSender, w.m.decrypt(a, room, hello, .{}));
    try testing.expectEqual(1, (try r.import(try b.sessionId(), true_one)).keys.len);
    try expectBody("hello", try w.m.decrypt(a, room, hello, .{}));

    // The right signing key and name, another ratchet: the server can put that into the backup.
    const c = &r.p.other;
    const id = try c.sessionId();
    const early = try exportedKey(c);
    var bytes: [megolm.session_key.export_len]u8 = undefined;
    try std.base64.standard_no_pad.Decoder.decode(&bytes, json.string(early, "session_key").?);
    bytes[40] ^= 1;
    const forged = try set(a, early, &.{"session_key"}, .{ .string = try json.base64Slice(a, &bytes) });
    _ = try c.event("$0", try c.text(room, "zero"));
    _ = try r.p.give(&c.f, "m.room_key", try c.key()); // from the second message on
    try testing.expectEqual(0, (try r.import(id, try r.sealed(forged))).keys[0].first_index);
    // It does not go anywhere in the name of the maker.
    const file = try w.m.exportRoomKeys(a, io, "pass", .{ .rounds = 1 });
    const list = (try harness.parse(a, try matrix_backup.key_export.open(a, "pass", file, .{}))).array.items;
    try testing.expectEqual(2, list.len);
    var key: megolm.ExportedSessionKey = undefined;
    for (list) |k| if (std.mem.eql(u8, json.string(k, "session_id").?, id)) try megolm.ExportedSessionKey.fromBase64(a, json.string(k, "session_key").?, &key);
    try testing.expectEqual(1, key.ratchet_index);
}

test "the private key of the backup from another device" {
    var p: Asking = undefined;
    try p.init();
    defer p.w.deinit();
    const w = &p.w;
    const a = w.a();
    const io = w.fixed.io();
    const m = &w.m;
    const seed: [32]u8 = @splat(7);
    var key: matrix_backup.backup.DecryptionKey = undefined;
    key.init(&seed);
    var auth_data = try matrix_backup.backup.authData(a, &key.public);
    const master = w.person(alice.user, 50).master();
    try matrix_json.sign(a, &auth_data, alice.user, try harness.keyName(a, &master), &master);
    const info = try json.build(a, .{ .version = "1", .algorithm = "m.megolm_backup.v1.curve25519-aes-sha2", .auth_data = auth_data });
    const wrong = gossip_test.backup_key;
    // Ours is that of an older backup: it opens nothing, and is asked for.
    try m.setSecret(io, gossip.backup_secret, wrong);
    try m.useBackup(io, info, null);
    try expectStatus(m, w, "1", false, 0);
    try m.importCrossSigning(io, &gossip_test.own(w.person(alice.user, 50)));
    try m.requestMissingSecrets(io, t0, false);
    try testing.expectEqual(1, try w.stored(.gossip));
    try w.pumpAll();
    const asked = json.get((try w.server.take(alice.user, "SECOND"))[0], "content").?;
    _ = try w.server.take(alice.user, alice.device);
    try testing.expectEqualStrings(gossip.backup_secret, json.string(asked, "name").?);
    const Answer = struct {
        fn f(al: std.mem.Allocator, q: Value, secret: []const u8) !Value {
            return json.build(al, .{ .request_id = json.string(q, "request_id").?, .secret = secret });
        }
    };
    for ([_][]const u8{ wrong, "", "AAAA", try json.base64(a, 32, &key.public) }) |s| {
        try p.refused(&p.second, "m.secret.send", try Answer.f(a, asked, s), .wrong_secret);
        try expectStatus(m, w, "1", false, 0);
    }
    try testing.expectEqualStrings(wrong, (try m.secret(a, gossip.backup_secret)).?);
    // Nor is it given to anybody who asks us.
    const request_of = try gossip_test.request(a, "SECOND", "r1", .{ .secret = gossip.backup_secret });
    const there_is_none = (try m.receiveSync(a, io, t0, .{ .to_device = &.{request_of}, .next_batch = "s" })).to_device[0];
    try testing.expectEqual(.missing, there_is_none.request.answer);
    // Without a backup any key will do, but a key it has to be.
    try m.stopBackup();
    try p.refused(&p.second, "m.secret.send", try Answer.f(a, asked, "AAAA"), .wrong_secret);
    try m.useBackup(io, info, null);
    const right = try json.base64(a, 32, &seed);
    try testing.expectEqualStrings(gossip.backup_secret, (try p.give(&p.second, "m.secret.send", try Answer.f(a, asked, right))).secret);
    try expectStatus(m, w, "1", true, 0);
    try m.requestMissingSecrets(io, t0, true);
    try testing.expectEqual(0, try w.stored(.gossip));
    const given = (try m.receiveSync(a, io, t0, .{ .to_device = &.{try gossip_test.request(a, "SECOND", "r2", .{ .secret = gossip.backup_secret })}, .next_batch = "s" })).to_device[0];
    try testing.expectEqual(.sent, given.request.answer);
}

test "running out of memory around a backup leaves everything as it was" {
    const Step = enum { create, created, refused, use, stop, status, upload, uploaded, upload_refused, import, write, read };
    for (std.enums.values(Step)) |step| {
        var r: Restore = undefined;
        try r.init();
        defer r.p.w.deinit();
        const w = &r.p.w;
        const a = w.a();
        const io = w.fixed.io();
        const m = &w.m;
        const b = &r.p.b;
        const other = &r.p.other;
        _ = try r.p.give(&b.f, "m.room_key", try b.key());
        const content = try exportedKey(other);
        const id = try other.sessionId();
        const entry = try r.sealed(content);
        const text = try matrix_backup.key_export.seal(a, io, "pass", 1, try a.print("[{s}]", .{try json.text(a, try set(a, try set(a, content, &.{"room_id"}, .{ .string = room }), &.{"session_id"}, .{ .string = id }))}));
        var rid: request.RequestId = undefined;
        switch (step) {
            .created, .refused => {
                try m.createBackup(io);
                for (try w.outgoing(t0)) |q| if (q.kind == .backup_version) {
                    rid = q.id;
                };
            },
            .uploaded, .upload_refused => rid = (try upload(w)).id,
            else => {},
        }
        const seed: [32]u8 = @splat(7);
        const info = try json.build(a, .{ .version = "2", .algorithm = "m.megolm_backup.v1.curve25519-aes-sha2", .auth_data = try matrix_backup.backup.authData(a, &r.key.public) });
        const version = try json.build(a, .{ .version = "3" });
        const taken = try json.build(a, .{ .etag = "1", .count = 1 });
        const Do = struct {
            w: *World,
            step: Step,
            rid: *const request.RequestId,
            info: Value,
            version: Value,
            taken: Value,
            entry: Value,
            id: []const u8,
            text: []const u8,
            fn f(d: @This(), key: *const [32]u8) !void {
                const n = &d.w.m;
                const i = d.w.fixed.io();
                const al = d.w.a();
                switch (d.step) {
                    .create => try n.createBackup(i),
                    .created => _ = try n.completed(al, i, t0, d.rid, d.version),
                    .refused, .upload_refused => try n.failed(d.rid, .refused),
                    .use => try n.useBackup(i, d.info, key),
                    .stop => try n.stopBackup(),
                    .status => try testing.expectEqual(1, (try n.backup(al)).?.waiting),
                    .upload => _ = try upload(d.w),
                    .uploaded => _ = try n.completed(al, i, t0, d.rid, d.taken),
                    .import => try testing.expectEqual(1, (try n.importBackup(al, i, .{ .session = .{ .room = room, .id = d.id } }, d.entry)).keys.len),
                    .write => _ = try n.exportRoomKeys(al, i, "pass", .{ .rounds = 1 }),
                    .read => try testing.expectEqual(1, (try n.importRoomKeys(al, i, "pass", d.text, .{})).keys.len),
                }
            }
        };
        const do: Do = .{ .w = w, .step = step, .rid = &rid, .info = info, .version = version, .taken = taken, .entry = entry, .id = id, .text = text };
        const before = m.generation;
        // One machine for all: what a failed call left behind would show in the next.
        var fail_index: usize = 0;
        var done = false;
        while (!done) : (fail_index += 1) {
            var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_index });
            m.gpa = failing.allocator();
            w.memory.gpa = failing.allocator();
            const result = do.f(&seed);
            m.gpa = testing.allocator;
            w.memory.gpa = testing.allocator;
            if (result) |_| done = true else |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                try testing.expectEqual(before, m.generation);
            }
        }
        try testing.expectEqual(before + @intFromBool(step != .status and step != .upload and step != .write), m.generation);
        try testing.expect(fail_index > 1);
    }
}
