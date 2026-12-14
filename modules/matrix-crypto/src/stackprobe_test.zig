// SPDX-License-Identifier: MIT

//! Dead-stack probe (`testkit.stackprobe`, CONVENTIONS.md §2.1.1) of the calls of
//! `Machine`, of `attachment` and of `SealedStore`, in a conversation where each
//! of them has stored secrets at hand.
//!
//! Before every call the private keys of the account and every secret in the
//! stores are gathered: none of them may be on the dead stack afterwards. What a
//! call draws itself is under the residue rule: its burn has to reach as deep as
//! it went. ReleaseFast only (`skipUnlessOptimized`).

const std = @import("std");
const sp = @import("testkit").stackprobe;
const attachment = @import("attachment.zig");
const harness = @import("harness.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const request = @import("request.zig");
const store = @import("store.zig");
const stored_secrets = @import("stored_secrets.zig");
const SealedStore = @import("sealed_store.zig").SealedStore;

const Machine = machine.Machine;
const Value = std.json.Value;
const World = harness.World;
const Other = harness.Other;
const alice = harness.alice;
const bob = "@bob:example.org";
const room = "!room:example.org";
const t0 = harness.t0;
const testing = std.testing;

/// `true` prints every call's depths (sizes a burn); false when committed: a passing
/// test is silent.
const verbose = false;

const P = sp.Probe(.{ .repeats = 1, .window = 512 * 1024, .max_windows = 1 << 17, .verbose = verbose });

/// What no dead frame may hold. Static: on this stack it would be found itself.
const Needles = struct {
    var bytes: [1 << 17]u8 = undefined;
    var list: [1 << 11][]const u8 = undefined;
    var used: usize = 0;
    var count: usize = 0;

    fn add(secret: []const u8) void {
        if (secret.len < 16) return;
        for (list[0..count]) |known| if (std.mem.eql(u8, known, secret)) return;
        @memcpy(bytes[used..][0..secret.len], secret);
        list[count] = bytes[used..][0..secret.len];
        used += secret.len;
        count += 1;
    }

    fn found(value: []const u8, at: usize, len: usize) void {
        add(value[at..][0..len]);
    }

    fn gather(machines: []const *const Machine, stores: []const *const store.MemoryStore) void {
        used = 0;
        count = 0;
        for (machines) |m| {
            const a = &m.account;
            add(&a.identity.secret_key);
            add(a.signing.secret_key.bytes[0..32]);
            for (a.one_time_keys.items) |*k| add(&k.secret);
            if (a.fallback) |*k| add(&k.secret);
        }
        for (stores) |s| for (&s.tables, 0..) |*t, i| for (t.items) |e|
            stored_secrets.each(@fromBackingInt(@intCast(i)), e.key, e.value, e.value, found);
    }
};

fn Payload(comptime f: anytype) type {
    const R = @typeInfo(@TypeOf(f)).@"fn".return_type.?;
    return if (@typeInfo(R) == .error_union) @typeInfo(R).error_union.payload else R;
}

/// `f(args)` under the probe.
fn probed(comptime name: []const u8, comptime f: anytype, args: std.meta.ArgsTuple(@TypeOf(f))) !Payload(f) {
    return probedAs(name, f, args, .{});
}

fn probedAs(comptime name: []const u8, comptime f: anytype, args: std.meta.ArgsTuple(@TypeOf(f)), expect: sp.Expect) !Payload(f) {
    const C = struct {
        var out: @typeInfo(@TypeOf(f)).@"fn".return_type.? = undefined;
        var in: std.meta.ArgsTuple(@TypeOf(f)) = undefined;
        fn body() void {
            out = @call(.never_inline, f, in);
        }
    };
    C.in = args;
    _ = P.run(name, C.body, .{}, Needles.list[0..Needles.count], expect) catch |err| if (err != error.DeadStackResidue) return err else {
        failed += 1;
    };
    return C.out;
}
var failed: usize = 0;

/// Two machines; alice's is the one that is looked at.
const Scene = struct {
    w: World,
    b: Other,

    fn gather(s: *Scene) void {
        Needles.gather(&.{ &s.w.m, &s.b.m }, &.{ &s.w.memory, &s.b.memory });
    }

    /// Everything alice's machine has to send goes to the server.
    fn pump(s: *Scene) !void {
        const w = &s.w;
        for (0..50) |_| {
            s.gather();
            const out = try probed("outgoing", Machine.outgoing, .{ &w.m, w.a(), w.fixed.io(), t0 });
            if (out.len == 0) return;
            for (out) |r| {
                const answer = try harness.answerTo(&w.server, &w.m, r);
                s.gather();
                _ = try probed("completed", Machine.completed, .{ &w.m, w.a(), w.fixed.io(), t0, &r.id, answer });
            }
        }
        return error.NeverDone;
    }

    fn pumpOther(s: *Scene) !void {
        _ = try harness.pump(&s.w.server, &s.b.m, s.w.fixed.io(), t0);
    }

    fn receive(s: *Scene) ![]const machine.ToDevice {
        const w = &s.w;
        const events = try w.server.take(alice.user, alice.device);
        s.gather();
        return (try probed("receiveSync", Machine.receiveSync, .{ &w.m, w.a(), w.fixed.io(), t0, .{ .to_device = events, .next_batch = "s" } })).to_device;
    }

    /// Messages go to and fro until nobody has one.
    fn talk(s: *Scene) !void {
        for (0..4) |_| {
            try s.pump();
            _ = try s.b.sync();
            try s.pumpOther();
            _ = try s.receive();
        }
    }

    fn restart(s: *Scene) !void {
        const w = &s.w;
        s.gather();
        w.m.deinit();
        _ = try probed("open", Machine.open, .{ &w.m, testing.allocator, w.fixed.io(), t0, w.memory.store(), alice });
        w.m.shows_codes = true;
        w.m.scans_codes = true;
    }

    /// The request of alice's machine as bob's machine has it.
    fn verification(s: *Scene) ![]const u8 {
        const w = &s.w;
        s.gather();
        const id = try probed("requestVerification", Machine.requestVerification, .{ &w.m, w.fixed.io(), t0, @as([]const u8, bob), @as(?[]const u8, null) });
        const name = try w.a().dupe(u8, &id);
        try s.pump();
        _ = try s.b.sync();
        try s.b.m.acceptVerification(w.fixed.io(), t0, alice.user, name);
        try s.pumpOther();
        _ = try s.receive();
        return name;
    }
};

test "STACKPROBE: no secret left under any call" {
    try sp.skipUnlessOptimized();
    var s: Scene = undefined;
    const w = &s.w;
    try w.init();
    defer w.deinit();
    try s.b.init(w, bob, "BOBDEVICE");
    defer s.b.deinit();
    const a = w.a();
    const io = w.fixed.io();
    const b = &s.b.m;

    {
        var memory: store.MemoryStore = .init(testing.allocator);
        defer memory.deinit();
        var fresh: Machine = undefined;
        s.gather();
        _ = try probed("open, new", Machine.open, .{ &fresh, testing.allocator, io, t0, memory.store(), alice });
        fresh.deinit();
    }
    try s.restart();

    // Identities.
    try b.bootstrapCrossSigning(io, .missing);
    try s.pumpOther();
    s.gather();
    _ = try probed("bootstrapCrossSigning", Machine.bootstrapCrossSigning, .{ &w.m, io, .missing });
    try s.pump();
    for ([_]*Machine{ &w.m, b }) |m| try m.trackUsers(&.{ alice.user, bob });
    try s.pump();
    try s.pumpOther();
    s.gather();
    const K = struct {
        var keys: machine.CrossSigningKeys = undefined;
    };
    _ = try probed("exportCrossSigning", Machine.exportCrossSigning, .{ &w.m, &K.keys });
    s.gather();
    _ = try probed("importCrossSigning", Machine.importCrossSigning, .{ &w.m, io, &K.keys });
    K.keys.wipe();
    s.gather();
    _ = try probed("crossSigningStatus", Machine.crossSigningStatus, .{&w.m});

    // Two verifications, with emoji and with a code.
    b.shows_codes = true;
    b.scans_codes = true;
    {
        const id = try s.verification();
        s.gather();
        _ = try probed("verificationCode", Machine.verificationCode, .{ &w.m, a, io, t0, @as([]const u8, bob), id });
        s.gather();
        _ = try probed("startSas", Machine.startSas, .{ &w.m, io, t0, @as([]const u8, bob), id });
        try s.talk();
        s.gather();
        const v = (try probed("verification", Machine.verification, .{ &w.m, a, @as([]const u8, bob), id })).?;
        try testing.expect(v.state == .compare);
        _ = try probed("verifications", Machine.verifications, .{ &w.m, a });
        try b.confirmVerification(io, t0, alice.user, id);
        s.gather();
        _ = try probed("confirmVerification", Machine.confirmVerification, .{ &w.m, io, t0, @as([]const u8, bob), id });
        try s.talk();
        try testing.expect((try w.m.verification(a, bob, id)).?.state == .done);
    }
    {
        const id = try s.verification();
        const code = try b.verificationCode(a, io, t0, alice.user, id);
        s.gather();
        _ = try probed("scanVerificationCode", Machine.scanVerificationCode, .{ &w.m, io, t0, @as([]const u8, bob), id, code });
        s.gather();
        _ = try probed("cancelVerification", Machine.cancelVerification, .{ &w.m, io, t0, @as([]const u8, bob), id, .user });
        try s.talk();
    }
    s.gather();
    _ = try probed("verifyUser", Machine.verifyUser, .{ &w.m, io, @as([]const u8, bob), &(try w.m.identity(bob)).?.master_key });

    // Messages, both ways.
    const members: []const []const u8 = &.{ alice.user, bob };
    const settings: machine.RoomSettings = .{ .history_visibility = .shared, .recipients = .all_devices };
    for (0..20) |_| {
        s.gather();
        if ((try probed("prepareRoom", Machine.prepareRoom, .{ &w.m, a, io, t0, @as([]const u8, room), members, settings })).state == .ready) break;
        try s.pump();
    } else return error.NeverReady;
    const said = try json.build(a, .{ .msgtype = "m.text", .body = "Meet me under the clock at a quarter past nine." });
    s.gather();
    Needles.add("Meet me under the clock at a quarter past nine.");
    _ = try probed("encrypt", Machine.encrypt, .{ &w.m, a, t0, @as([]const u8, room), @as([]const u8, "m.room.message"), said });
    while ((try b.prepareRoom(a, io, t0, room, members, settings)).state != .ready) try s.pumpOther();
    try s.pumpOther();
    _ = try s.receive();
    const event = try harness.roomEvent(a, bob, room, "$1", try b.encrypt(a, t0, room, "m.room.message", said));
    s.gather();
    Needles.add("Meet me under the clock at a quarter past nine.");
    _ = try probed("decrypt", Machine.decrypt, .{ &w.m, a, @as([]const u8, room), event, .{} });
    s.gather();
    _ = try probed("sendToDevice", Machine.sendToDevice, .{ &w.m, io, @as([]const u8, bob), @as([]const u8, "BOBDEVICE"), @as([]const u8, "org.example"), said });

    // The backup and key files.
    s.gather();
    _ = try probed("createBackup", Machine.createBackup, .{ &w.m, io });
    try s.pump();
    s.gather();
    const text = (try probed("secret", Machine.secret, .{ &w.m, a, @as([]const u8, "m.megolm_backup.v1") })).?;
    _ = try probed("setSecret", Machine.setSecret, .{ &w.m, io, @as([]const u8, "m.megolm_backup.v1"), @as(?[]const u8, text) });
    _ = try probed("backup", Machine.backup, .{ &w.m, a });
    const D = struct {
        var key: [32]u8 = undefined;
    };
    try std.base64.standard_no_pad.Decoder.decode(&D.key, text);
    Needles.add(&D.key);
    _ = try probed("useBackup", Machine.useBackup, .{ &w.m, io, try w.server.backupVersion(alice.user), &D.key });
    _ = try probed("importBackup", Machine.importBackup, .{ &w.m, a, io, .all, try w.server.backedUp(alice.user) });
    const passphrase = "correct horse battery staple";
    s.gather();
    Needles.add(passphrase);
    const file = try probed("exportRoomKeys", Machine.exportRoomKeys, .{ &w.m, a, io, @as([]const u8, passphrase), .{ .rounds = 2 } });
    _ = try probed("importRoomKeys", Machine.importRoomKeys, .{ &w.m, a, io, @as([]const u8, passphrase), file, .{} });

    // Room keys for who is invited, and from who invites.
    {
        const K2 = struct {
            var opens: attachment.File = undefined;
        };
        defer K2.opens.wipe();
        const url: []const u8 = "mxc://example.org/abc";
        s.gather();
        const made = (try probed("makeKeyBundle", Machine.makeKeyBundle, .{ &w.m, a, io, @as([]const u8, room), @as([]const u8, bob), &K2.opens })).?;
        _ = made;
        for (0..3) |_| {
            s.gather();
            Needles.add(&K2.opens.key);
            if ((try probed("shareKeyBundle", Machine.shareKeyBundle, .{ &w.m, a, io, @as([]const u8, room), @as([]const u8, bob), url, &K2.opens, .{} })).state == .queued) break;
            try s.pump();
        } else return error.NeverReady;
        const given = (try b.makeKeyBundle(a, io, room, alice.user, &K2.opens)).?;
        while ((try b.shareKeyBundle(a, io, room, alice.user, url, &K2.opens, .{})).state != .queued) try s.pumpOther();
        try s.pumpOther();
        s.gather();
        Needles.add(&K2.opens.key);
        // It reads and writes no secret, so it has nothing to wipe.
        _ = try probedAs("expectKeyBundle", Machine.expectKeyBundle, .{ &w.m, t0, @as([]const u8, room), @as([]const u8, bob) }, .{ .burn = false, .residue = false });
        try s.pump();
        _ = try s.receive();
        s.gather();
        _ = try probed("keyBundles", Machine.keyBundles, .{ &w.m, a, t0 });
        s.gather();
        _ = try probed("importKeyBundle", Machine.importKeyBundle, .{ &w.m, a, io, t0, @as([]const u8, room), given.data });
        _ = try probed("forgetKeyBundle", Machine.forgetKeyBundle, .{ &w.m, @as([]const u8, room) });
    }

    // Another device of ours asks for what we have.
    {
        var second: Other = undefined;
        try second.init(w, alice.user, "ALICE2");
        defer second.deinit();
        _ = try w.m.receiveSync(a, io, t0, .{ .devices_changed = &.{alice.user}, .next_batch = "s" });
        try s.pump();
        const listed = (try w.m.device(a, alice.user, "ALICE2")).?;
        s.gather();
        _ = try probed("verifyDevice", Machine.verifyDevice, .{ &w.m, io, @as([]const u8, "ALICE2"), &listed.ed25519 });
        try s.pump();
        try second.m.trackUsers(&.{alice.user});
        _ = try harness.pump(&w.server, &second.m, io, t0);
        try w.m.requestMissingSecrets(io, t0, true);
        try second.m.requestMissingSecrets(io, t0, true);
        _ = try second.m.requestRoomKey(io, t0, room, event, true);
        for (0..3) |_| {
            _ = try harness.pump(&w.server, &second.m, io, t0);
            _ = try s.receive();
            try s.pump();
            const events = try w.server.take(alice.user, "ALICE2");
            Needles.gather(&.{ &w.m, &second.m }, &.{ &w.memory, &second.memory });
            _ = try probed("receiveSync, secrets", Machine.receiveSync, .{ &second.m, a, io, t0, .{ .to_device = events, .next_batch = "s" } });
        }
    }
    // These have no burn: they do not look into a secret.
    s.gather();
    const open: sp.Expect = .{ .burn = false, .residue = false };
    _ = try probedAs("trackUsers", Machine.trackUsers, .{ &w.m, @as([]const []const u8, &.{"@carol:example.org"}) }, open);
    _ = try probedAs("discardRoomKey", Machine.discardRoomKey, .{ &w.m, @as([]const u8, room) }, open);
    _ = try probedAs("stopBackup", Machine.stopBackup, .{&w.m}, open);
    _ = try probedAs("device", Machine.device, .{ &w.m, a, @as([]const u8, bob), @as([]const u8, "BOBDEVICE") }, open);
    _ = try probedAs("identity", Machine.identity, .{ &w.m, @as([]const u8, bob) }, open);

    s.gather();
    _ = try probed("forgetMasterKey", Machine.forgetMasterKey, .{&w.m});

    try files(io);
    try testing.expectEqual(0, failed);
}

fn files(io: std.Io) !void {
    const S = struct {
        var file: attachment.File = undefined;
        var back: attachment.File = undefined;
        var e: attachment.Encryptor = undefined;
        var d: attachment.Decryptor = undefined;
        var data: [1000]u8 = undefined;
        var key: [32]u8 = undefined;
        var sealed: SealedStore = undefined;
        var heap: [1 << 14]u8 = undefined;
        var prng: std.Random.ChaCha = .init(@splat(5));

        fn content(f: *const attachment.File, a: std.mem.Allocator) !Value {
            return f.content(a, "mxc://example.org/abc");
        }
        fn get(it: store.Store, a: std.mem.Allocator) !?[]u8 {
            return it.get(a, .secrets, "s");
        }
    };
    S.prng.fill(&S.data);
    Needles.count = 0;
    Needles.used = 0;
    Needles.list[0] = &S.file.key;
    Needles.list[1] = try testing.allocator.dupe(u8, &S.data);
    defer testing.allocator.free(Needles.list[1]);
    Needles.count = 2;
    _ = try probed("attachment.encrypt", attachment.encrypt, .{ &S.file, io, &S.data });
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const content = try probed("File.content", S.content, .{ &S.file, arena.allocator() });
    _ = try probed("File.parse", attachment.File.parse, .{ &S.back, content });
    _ = try probed("attachment.decrypt", attachment.decrypt, .{ &S.back, &S.data });
    Needles.list[2] = &S.e.file.key;
    Needles.count = 3;
    _ = try probed("Encryptor.init", attachment.Encryptor.init, .{ &S.e, io });
    _ = try probed("Encryptor.update", attachment.Encryptor.update, .{ &S.e, &S.data, &S.data });
    Needles.list[2] = &S.file.key;
    _ = try probed("Encryptor.finish", attachment.Encryptor.finish, .{ &S.e, &S.file });
    _ = try probed("Decryptor.init", attachment.Decryptor.init, .{ &S.d, &S.file });
    _ = try probed("Decryptor.update", attachment.Decryptor.update, .{ &S.d, &S.data, &S.data });
    // It compares the hash of what everybody can read, and wipes.
    _ = try probedAs("Decryptor.finish", attachment.Decryptor.finish, .{&S.d}, .{ .burn = false });

    var memory: store.MemoryStore = .init(testing.allocator);
    defer memory.deinit();
    S.prng.fill(&S.key);
    Needles.list[0] = &S.key;
    Needles.count = 2;
    S.sealed.init(memory.store(), testing.allocator, io, &S.key);
    defer S.sealed.deinit();
    const it = S.sealed.store();
    const ops: []const store.Store.Op = &.{.{ .table = .secrets, .key = "s", .value = Needles.list[1] }};
    _ = try probed("SealedStore.commit", store.Store.commit, .{ it, .{ .table = .meta, .key = "g", .value = null }, ops, .durable });
    _ = try probed("SealedStore.get", S.get, .{ it, arena.allocator() });
}
