// SPDX-License-Identifier: MIT

//! Who gets the key of a room, when it is replaced, and what is written with it.

const std = @import("std");
const matrix_json = @import("matrix-json");
const keyedhash = @import("keyedhash");
const json = @import("json.zig");
const harness = @import("harness.zig");
const identity = @import("identity.zig");
const machine = @import("machine.zig");
const record = @import("record.zig");
const request = @import("request.zig");
const room_event = @import("room_event.zig");
const share = @import("share.zig");
const store = @import("store.zig");
const txn = @import("txn.zig");

const testing = std.testing;
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const World = harness.World;
const Other = harness.Other;
const Settings = machine.RoomSettings;
const alice = harness.alice;
const bob = "@bob:example.org";
const carol = "@carol:example.org";
const dave = "@dave:example.org";
const erin = "@erin:example.org";
const t0 = harness.t0;
const room = "!room:example.org";
const second = 1000;
const hour = 3600 * second;

const everyone: Settings = .{ .history_visibility = .shared, .recipients = .all_devices };
const signed: Settings = .{ .history_visibility = .shared };

/// What was sent until the room was ready or blocked.
const Round = struct {
    result: machine.Prepared,
    /// To-device requests of our machine, in order.
    sent: []const request.Request,

    /// "user device code" per line, sorted; the code is "key" for a room key.
    fn who(r: Round, a: Allocator) ![]const u8 {
        var lines: std.ArrayList([]const u8) = .empty;
        for (r.sent) |q| {
            const kind: []const u8 = if (std.mem.find(u8, q.target, "withheld") != null) "m.room_key.withheld" else "m.room.encrypted";
            try list(a, &lines, kind, json.get(q.body, "messages").?);
        }
        return sorted(a, &lines);
    }

    fn leftOut(r: Round, a: Allocator) ![]const u8 {
        var lines: std.ArrayList([]const u8) = .empty;
        for (r.result.left_out) |l| try lines.append(a, try a.print("{s} {s} {t}", .{ l.user, l.device orelse "-", l.why }));
        return sorted(a, &lines);
    }
};

fn list(a: Allocator, lines: *std.ArrayList([]const u8), kind: []const u8, messages: Value) !void {
    for (messages.object.keys(), messages.object.values()) |u, by_device| for (by_device.object.keys(), by_device.object.values()) |d, content| {
        // The two clients of alice have different names for "the other one".
        const name = if (std.mem.eql(u8, u, alice.user) and (std.mem.eql(u8, d, alice.device) or std.mem.eql(u8, d, "SDKDEVICE"))) "OTHER" else d;
        try lines.append(a, try a.print("{s} {s} {s}", .{ u, name, if (std.mem.eql(u8, kind, "m.room_key.withheld")) json.string(content, "code").? else "key" }));
    };
}

fn sorted(a: Allocator, lines: *std.ArrayList([]const u8)) ![]const u8 {
    std.mem.sort([]const u8, lines.items, {}, struct {
        fn before(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.before);
    return std.mem.join(a, "\n", lines.items);
}

/// What an honest client does before a message.
fn prepare(w: *World, now_ms: i64, in: []const u8, members: []const []const u8, settings: Settings) !Round {
    var sent: std.ArrayList(request.Request) = .empty;
    for (0..5) |_| {
        const p = try w.m.prepareRoom(w.a(), w.fixed.io(), now_ms, in, members, settings);
        if (p.state != .send_outgoing) {
            try testing.expectEqual(p.state == .blocked, p.blocked.len != 0);
            for (try w.outgoing(now_ms)) |r| {
                if (r.kind == .to_device) try sent.append(w.a(), r);
                try harness.send(&w.server, &w.m, w.fixed.io(), now_ms, r);
            }
            return .{ .result = p, .sent = sent.items };
        }
        try testing.expectError(error.RoomNotReady, w.m.encrypt(w.a(), now_ms, in, "m.x", json.emptyObject()));
        const out = try w.outgoing(now_ms);
        try testing.expect(out.len != 0);
        for (out) |r| {
            if (r.kind == .to_device) try sent.append(w.a(), r);
            try harness.send(&w.server, &w.m, w.fixed.io(), now_ms, r);
        }
    }
    return error.NeverReady;
}

fn say(w: *World, now_ms: i64, in: []const u8, id: []const u8, text: []const u8) !Value {
    const a = w.a();
    const content = try w.m.encrypt(a, now_ms, in, "m.room.message", try json.build(a, .{ .msgtype = "m.text", .body = text }));
    return harness.roomEvent(a, alice.user, in, id, content);
}

fn sessionOf(event: Value) []const u8 {
    return json.string(json.get(event, "content").?, "session_id").?;
}

fn expectRead(o: *Other, event: Value, index: u32) !void {
    _ = try o.sync();
    const d = try o.m.decrypt(o.w.a(), json.string(event, "room_id").?, event, .{});
    try testing.expectEqual(index, d.message_index);
}

test "matrix-sdk-crypto reads what we write, and gives the key to the same devices" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    var peer: harness.Peer = try .init(a, "room_out", @embedFile("testdata/room_out.jsonl"));
    const B = struct { harness.Sdk, harness.Sdk, harness.Sdk, harness.Sdk, harness.Sdk, harness.Sdk };
    const c: B = .{
        try .init(&peer, &w.server, "alice2", alice.user, "SDKDEVICE"),
        try .init(&peer, &w.server, "bob1", bob, "B1"),
        try .init(&peer, &w.server, "bob2", bob, "B2"),
        try .init(&peer, &w.server, "carol1", carol, "C1"),
        try .init(&peer, &w.server, "carol2", carol, "C2"),
        try .init(&peer, &w.server, "dave", dave, "D1"),
    };
    const theirs = c[0];
    inline for (c) |s| _ = try s.pump();
    try c[1].bootstrap();
    try c[3].bootstrap();
    const e = w.person(erin, 70);
    try e.publish();
    try e.device("E1", 80, true); // has no one-time keys
    const me = w.person(alice.user, 50);
    try me.publish();
    try me.signDevice(alice.device);
    try me.signDevice("SDKDEVICE");
    try me.signUser(carol);
    _ = try w.refresh(alice.user);
    try w.trustOwn();
    const members = [_][]const u8{ alice.user, bob, carol, dave, erin };
    _ = try peer.call(.{ .op = "track", .m = "alice2", .users = try harness.strings(a, &members) });
    _ = try theirs.sync(&.{alice.user});
    _ = try theirs.pump();
    const secret = struct {
        fn of(al: Allocator, seed: u8) ![]u8 {
            return json.base64(al, 32, &@as([32]u8, @splat(seed)));
        }
    }.of;
    _ = try peer.call(.{ .op = "import_cross_signing", .m = "alice2", .master = try secret(a, 50), .self_signing = try secret(a, 51), .user_signing = try secret(a, 52) });

    const Both = struct {
        w: *World,
        peer: *harness.Peer,
        sdk: harness.Sdk,
        members: []const []const u8,

        fn theirShare(s: @This(), in: []const u8, strategy: []const u8) ![]const u8 {
            const al = s.w.a();
            const users = try harness.strings(al, s.members);
            const missing = try s.peer.call(.{ .op = "missing_sessions", .m = "alice2", .users = users });
            if (missing != .null) try s.sdk.send(missing);
            var lines: std.ArrayList([]const u8) = .empty;
            const requests = try s.peer.call(.{ .op = "share", .m = "alice2", .room = in, .users = users, .strategy = strategy });
            for (requests.array.items) |r| {
                const b = json.get(r, "body").?;
                try list(al, &lines, json.string(b, "event_type").?, json.get(b, "messages").?);
                try s.sdk.send(r);
            }
            return sorted(al, &lines);
        }

        /// The same sets in a room of its own; returns ours.
        fn same(s: @This(), in: []const u8, strategy: []const u8, settings: Settings) ![]const u8 {
            const ours = try prepare(s.w, t0, in, s.members, settings);
            try testing.expectEqual(.ready, ours.result.state);
            const who = try ours.who(s.w.a());
            try testing.expectEqualStrings(try s.theirShare(in, strategy), who);
            return who;
        }

        fn blocked(s: @This(), in: []const u8, strategy: []const u8, settings: Settings, why: machine.Blocked.Reason) !machine.Blocked {
            try testing.expectError(error.Refused, s.theirShare(in, strategy));
            const ours = try prepare(s.w, t0, in, s.members, settings);
            try testing.expectEqual(.blocked, ours.result.state);
            try testing.expectEqual(1, ours.result.blocked.len);
            try testing.expectEqualStrings(carol, ours.result.blocked[0].user);
            try testing.expectEqual(why, ours.result.blocked[0].why);
            return ours.result.blocked[0];
        }
    };
    const both: Both = .{ .w = &w, .peer = &peer, .sdk = theirs, .members = &members };
    const with = struct {
        fn f(r: share.Recipients) Settings {
            return .{ .history_visibility = .joined, .recipients = r };
        }
    }.f;

    // The default here is `IdentityBasedStrategy` there.
    try testing.expectEqualStrings(
        \\@alice:example.org OTHER key
        \\@bob:example.org B1 key
        \\@bob:example.org B2 m.unverified
        \\@carol:example.org C1 key
        \\@carol:example.org C2 m.unverified
        \\@dave:example.org D1 m.unverified
        \\@erin:example.org E1 m.no_olm
    , try both.same(room, "identity", .{ .history_visibility = .joined }));
    const first = try say(&w, t0, room, "$1", "hello");
    for ([_]harness.Sdk{ theirs, c[1], c[3] }) |s| {
        _ = try s.sync(&.{});
        const d = try peer.call(.{ .op = "decrypt", .m = s.m, .room = room, .event = first, .require = "untrusted" });
        try testing.expectEqualStrings("hello", json.string(json.get(json.get(d, "event").?, "content").?, "body").?);
        try testing.expectEqualStrings(alice.device, json.string(d, "sender_device").?);
    }
    for ([_]harness.Sdk{ c[2], c[4], c[5] }) |s| {
        _ = try s.sync(&.{});
        try testing.expectError(error.Refused, peer.call(.{ .op = "decrypt", .m = s.m, .room = room, .event = first, .require = "untrusted" }));
        try testing.expectStringEndsWith(peer.refusal, "withheld code: Some(\"m.unverified\")");
    }
    // Erin's device was told once, in all rooms.
    try testing.expectEqualStrings(
        \\@alice:example.org OTHER key
        \\@bob:example.org B1 key
        \\@bob:example.org B2 key
        \\@carol:example.org C1 key
        \\@carol:example.org C2 key
        \\@dave:example.org D1 key
    , try both.same("!all:example.org", "all", with(.all_devices)));
    const before = sessionOf(try say(&w, t0, "!all:example.org", "$2", "before"));
    try testing.expectEqualStrings(
        \\@alice:example.org OTHER key
        \\@bob:example.org B1 m.unverified
        \\@bob:example.org B2 m.unverified
        \\@carol:example.org C1 key
        \\@carol:example.org C2 m.unverified
        \\@dave:example.org D1 m.unverified
        \\@erin:example.org E1 m.unverified
    , try both.same("!trusted:example.org", "trusted", with(.only_verified)));
    const problem = try both.blocked("!careful:example.org", "error_on_problem", with(.error_on_verified_user_problem), .unsigned_devices);
    try testing.expectEqualStrings("C2", problem.devices[0]);

    // The user decides about two devices.
    for ([_]struct { []const u8, []const u8, identity.LocalTrust }{ .{ carol, "C2", .ignored }, .{ dave, "D1", .blacklisted } }) |x| {
        try w.m.setLocalTrust(x[0], x[1], x[2]);
        _ = try peer.call(.{ .op = "local_trust", .m = "alice2", .user = x[0], .device = x[1], .trust = @tagName(x[2]) });
    }
    try testing.expectEqualStrings(
        \\@alice:example.org OTHER key
        \\@bob:example.org B1 key
        \\@bob:example.org B2 key
        \\@carol:example.org C1 key
        \\@carol:example.org C2 key
        \\@dave:example.org D1 m.blacklisted
    , try both.same("!careful:example.org", "error_on_problem", with(.error_on_verified_user_problem)));
    _ = try both.same("!trusted2:example.org", "trusted", with(.only_verified));
    // Dave's device had the key of this room: a new session on both sides.
    _ = try both.same("!all:example.org", "all", with(.all_devices));
    const after = try say(&w, t0, "!all:example.org", "$3", "after");
    try testing.expect(!std.mem.eql(u8, before, sessionOf(after)));
    _ = try c[5].sync(&.{});
    try testing.expectError(error.Refused, peer.call(.{ .op = "decrypt", .m = "dave", .room = "!all:example.org", .event = after, .require = "untrusted" }));
    try testing.expectStringEndsWith(peer.refusal, "withheld code: Some(\"m.blacklisted\")");

    // Carol, who was verified, gets another identity.
    const other = w.person(carol, 90);
    try other.publish();
    try other.signDevice("C1");
    _ = try w.refresh(carol);
    _ = try theirs.sync(&.{carol});
    _ = try theirs.pump();
    _ = try both.blocked(room, "identity", .{ .history_visibility = .joined }, .verification_lost);
    _ = try both.blocked("!careful:example.org", "error_on_problem", with(.error_on_verified_user_problem), .verification_lost);
    // The SDK goes on with the other two; so do we when told to.
    var ignoring = with(.all_devices);
    try testing.expectEqual(.blocked, (try prepare(&w, t0, "!all2:example.org", &members, ignoring)).result.state);
    ignoring.ignore_pin_violations = true;
    _ = try both.same("!all2:example.org", "all", ignoring);
    ignoring.recipients = .only_verified;
    _ = try both.same("!trusted3:example.org", "trusted", ignoring);
    try peer.finish();
}

/// Alice, who runs the machine under test, bob and carol. Nobody has an identity.
const Trio = struct {
    w: World,
    b: Other,
    c: Other,

    const members = [_][]const u8{ bob, carol };

    fn init(p: *Trio) !void {
        try p.w.init();
        errdefer p.w.deinit();
        try p.b.init(&p.w, bob, "BOBDEVICE");
        errdefer p.b.deinit();
        try p.c.init(&p.w, carol, "CAROLDEVICE");
    }

    fn deinit(p: *Trio) void {
        p.c.deinit();
        p.b.deinit();
        p.w.deinit();
    }

    fn ready(p: *Trio, now_ms: i64) !Round {
        const r = try prepare(&p.w, now_ms, room, &members, everyone);
        try testing.expectEqual(.ready, r.result.state);
        return r;
    }

    /// `o` loses its Olm sessions and starts a new one with alice.
    fn newSession(p: *Trio, o: *Other) !void {
        const io = p.w.fixed.io();
        var t: txn.Txn = undefined;
        t.begin(&o.m);
        for (try t.scan(.olm_sessions, "")) |e| try t.delete(.olm_sessions, e.key);
        try t.commit(.durable);
        t.end();
        try o.m.trackUsers(&.{alice.user});
        _ = try harness.pump(&p.w.server, &o.m, io, t0);
        try testing.expectError(error.NoSession, o.m.sendToDevice(io, alice.user, alice.device, "x", json.emptyObject()));
        _ = try harness.pump(&p.w.server, &o.m, io, t0);
        try o.m.sendToDevice(io, alice.user, alice.device, "x", json.emptyObject());
        _ = try harness.pump(&p.w.server, &o.m, io, t0);
        try testing.expect((try p.w.receive(t0))[0] == .decrypted);
    }

    fn reopen(p: *Trio) !void {
        p.w.m.deinit();
        try p.w.m.open(testing.allocator, p.w.fixed.io(), t0, p.w.memory.store(), alice);
    }
};

test "a session is used until it is old, used up, or somebody who had it is gone" {
    const Case = enum { nothing, joined, visibility_alike, longer, restart, count, time, clock, visibility, left, left_without_key, device_gone, blacklisted, discarded };
    for (std.enums.values(Case)) |case| {
        errdefer std.debug.print("case {t}\n", .{case});
        var p: Trio = undefined;
        try p.init();
        defer p.deinit();
        const w = &p.w;
        var settings = everyone;
        var members: []const []const u8 = &Trio.members;
        var now: i64 = t0;
        var new = true;
        if (case == .left_without_key) try w.m.trackUsers(&.{carol});
        if (case == .left_without_key) _ = try harness.pump(&w.server, &w.m, w.fixed.io(), t0);
        if (case == .left_without_key) try w.m.setLocalTrust(carol, "CAROLDEVICE", .blacklisted);
        _ = try prepare(w, now, room, members, settings);
        const before = try say(w, now, room, "$1", "one");
        _ = try say(w, now, room, "$2", "two");
        const shares = try w.stored(.shares);
        // Asked again with nothing new: nothing is written.
        const generation = w.m.generation;
        _ = try prepare(w, now, room, members, settings);
        try testing.expectEqual(generation, w.m.generation);
        switch (case) {
            .nothing, .restart => new = false,
            .joined => {
                members = &.{ bob, carol, dave };
                new = false;
            },
            .visibility_alike => {
                settings.history_visibility = .world_readable;
                new = false;
            },
            .longer => {
                settings.rotation_period_msgs = 3;
                settings.rotation_period_ms = 1; // an hour at least
                now += hour - 1;
                new = false;
            },
            .count => settings.rotation_period_msgs = 2,
            .time => {
                settings.rotation_period_ms = 1;
                now += hour;
            },
            .clock => now -= 1,
            .visibility => settings.history_visibility = .joined,
            .left, .left_without_key => members = &.{bob},
            .device_gone => {
                w.person(carol, 0).removeDevice("CAROLDEVICE");
                _ = try w.refresh(carol);
            },
            .blacklisted => try w.m.setLocalTrust(carol, "CAROLDEVICE", .blacklisted),
            .discarded => {
                try w.m.discardRoomKey(room);
                try testing.expectError(error.RoomNotReady, w.m.encrypt(w.a(), now, room, "m.x", json.emptyObject()));
                try testing.expectEqual(0, try w.stored(.shares));
            },
        }
        if (case == .restart) try p.reopen();
        const r = try prepare(w, now, room, members, settings);
        try testing.expectEqual(.ready, r.result.state);
        if (case == .longer) try testing.expectError(error.RoomNotReady, w.m.encrypt(w.a(), now + 1, room, "m.x", json.emptyObject()));
        const after = try say(w, now, room, "$3", "three");
        if (case == .longer) try testing.expectError(error.RoomNotReady, w.m.encrypt(w.a(), now, room, "m.x", json.emptyObject()));
        // Of the old session nothing is kept, of the new one the same.
        switch (case) {
            .count, .time, .clock, .visibility, .discarded => try testing.expectEqual(shares, try w.stored(.shares)),
            else => {},
        }
        try testing.expectEqual(new, !std.mem.eql(u8, sessionOf(before), sessionOf(after)));
        // Bob has every session, and nobody is sent one twice.
        try expectRead(&p.b, before, 0);
        try expectRead(&p.b, after, if (new) 0 else 2);
        if (!new) try testing.expectEqualStrings("", try r.who(w.a()));
        const gone = switch (case) {
            .left, .left_without_key, .device_gone, .blacklisted => true,
            else => false,
        };
        _ = try p.c.sync();
        if (gone) try testing.expectError(error.MissingRoomKey, p.c.m.decrypt(w.a(), room, after, .{})) else try expectRead(&p.c, after, if (new) 0 else 2);
    }
}

test "who leaves ends also a session that nobody had to be sent" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    try w.m.trackUsers(&.{carol});
    try w.pumpAll();
    try w.m.setLocalTrust(carol, "CAROLDEVICE", .blacklisted);
    var settings = everyone;
    settings.rotation_period_msgs = 1;
    _ = try prepare(w, t0, room, &.{carol}, settings);
    _ = try say(w, t0, room, "$1", "one");
    // The second session needs no key sent, so one call is enough.
    try testing.expectEqual(.ready, (try w.m.prepareRoom(w.a(), w.fixed.io(), t0, room, &.{carol}, settings)).state);
    const with_her = try say(w, t0, room, "$2", "two");
    settings.rotation_period_msgs = null;
    _ = try prepare(w, t0, room, &.{}, settings);
    try testing.expect(!std.mem.eql(u8, sessionOf(with_her), sessionOf(try say(w, t0, room, "$3", "three"))));
}

test "a session that was used up goes on when the room allows more" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    var settings = everyone;
    settings.rotation_period_msgs = 1;
    _ = try prepare(w, t0, room, &.{bob}, settings);
    const first = try say(w, t0, room, "$1", "one");
    settings.rotation_period_msgs = 2;
    _ = try prepare(w, t0, room, &.{bob}, settings);
    try testing.expectEqualStrings(sessionOf(first), sessionOf(try say(w, t0, room, "$2", "two")));
}

test "defaults and bounds of the rotation" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    for ([_]struct { ?i64, u32 }{ .{ null, 100 }, .{ 0, 1 }, .{ -5, 1 }, .{ 3, 3 }, .{ std.math.maxInt(i64), 10_000 } }, 0..) |c, i| {
        const in = try w.a().print("!r{d}:example.org", .{i});
        _ = try prepare(w, t0, in, &.{}, .{ .history_visibility = .shared, .rotation_period_msgs = c[0] });
        const stored = (try w.memory.store().get(w.a(), .outbound, in)).?;
        try testing.expectEqual(c[1], (try record.decode(share.Outbound, w.a(), stored)).max_messages);
        if (c[1] > 1000) continue;
        for (0..c[1]) |_| _ = try w.m.encrypt(w.a(), t0, in, "m.x", json.emptyObject());
        try testing.expectError(error.RoomNotReady, w.m.encrypt(w.a(), t0, in, "m.x", json.emptyObject()));
    }
    for ([_]struct { ?i64, i64 }{ .{ null, 7 * 24 * hour }, .{ std.math.minInt(i64), hour }, .{ 2 * hour, 2 * hour } }, 0..) |c, i| {
        const in = try w.a().print("!t{d}:example.org", .{i});
        _ = try prepare(w, t0, in, &.{}, .{ .history_visibility = .shared, .rotation_period_ms = c[0] });
        _ = try w.m.encrypt(w.a(), t0 + c[1] - 1, in, "m.x", json.emptyObject());
        try testing.expectError(error.RoomNotReady, w.m.encrypt(w.a(), t0 + c[1], in, "m.x", json.emptyObject()));
        try testing.expectError(error.RoomNotReady, w.m.encrypt(w.a(), t0 - 1, in, "m.x", json.emptyObject()));
    }
    for ([_][]const u8{ "", "room", "#room:example.org" }) |bad|
        try testing.expectError(error.InvalidRoomId, w.m.prepareRoom(w.a(), w.fixed.io(), t0, bad, &.{}, everyone));
}

test "ready goes stale when somebody's devices change, not otherwise" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const a = w.a();
    const io = w.fixed.io();
    const stale = struct {
        fn f(q: *Trio, want: bool) !void {
            const r = q.w.m.encrypt(q.w.a(), t0, room, "m.x", json.emptyObject());
            if (want) try testing.expectError(error.RoomNotReady, r) else _ = try r;
        }
    }.f;
    try stale(&p, true);
    _ = try p.ready(t0);
    try stale(&p, false);
    // A sync without news of devices.
    _ = try w.m.receiveSync(a, io, t0, .{ .next_batch = "s1", .one_time_keys = try w.server.count(alice.user, alice.device) });
    try stale(&p, false);
    // Somebody may have a new device.
    try w.sync(&.{bob}, &.{});
    try stale(&p, true);
    try testing.expectEqual(.send_outgoing, (try w.m.prepareRoom(a, io, t0, room, &Trio.members, everyone)).state);
    var b2: Other = undefined;
    try b2.init(w, bob, "BOB2");
    defer b2.deinit();
    const r = try p.ready(t0);
    try testing.expectEqualStrings("@bob:example.org BOB2 key", try r.who(a));
    try expectRead(&b2, try say(w, t0, room, "$1", "x"), 2);
    // An answer asked for earlier arrives after `ready`.
    try w.sync(&.{carol}, &.{});
    const query = (try w.outgoing(t0))[0];
    const only_bob = try w.m.prepareRoom(a, io, t0, room, &.{bob}, everyone); // carol is gone: new key
    try testing.expectEqual(.send_outgoing, only_bob.state);
    for (try w.outgoing(t0)) |q| if (q.kind == .to_device) try harness.send(&w.server, &w.m, io, t0, q);
    try testing.expectEqual(.ready, (try w.m.prepareRoom(a, io, t0, room, &.{bob}, everyone)).state);
    try stale(&p, false);
    try harness.send(&w.server, &w.m, io, t0, query);
    try stale(&p, true);
    // A decision about a device.
    _ = try p.ready(t0);
    try w.m.setLocalTrust(bob, "BOB2", .blacklisted);
    try stale(&p, true);
    _ = try p.ready(t0);
    try stale(&p, false);
    // A new Olm session from a device: it may have lost the key, and gets it again.
    const before = try say(w, t0, room, "$2", "y");
    try p.newSession(&p.b);
    try stale(&p, true);
    try testing.expectEqualStrings("@bob:example.org BOBDEVICE key", try (try p.ready(t0)).who(a));
    try testing.expectEqualStrings(sessionOf(before), sessionOf(try say(w, t0, room, "$3", "z")));
    // Once more, after his device was signed meanwhile.
    const b = w.person(bob, 10);
    try b.publish();
    try b.signDevice("BOBDEVICE");
    _ = try w.refresh(bob);
    try testing.expectEqualStrings("", try (try p.ready(t0)).who(a));
    try p.newSession(&p.b);
    try testing.expectEqualStrings("@bob:example.org BOBDEVICE key", try (try p.ready(t0)).who(a));
    // A failed call leaves the room not ready.
    try testing.expectEqual(.send_outgoing, (try w.m.prepareRoom(a, io, t0, room, &.{ bob, carol, dave }, everyone)).state);
    try stale(&p, true);
}

test "what is stored before a key is known to have arrived: crash, retry, restart" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const a = w.a();
    const io = w.fixed.io();
    try w.m.trackUsers(&Trio.members);
    _ = try harness.pump(&w.server, &w.m, io, t0);
    for (0..2) |_| try testing.expectEqual(.send_outgoing, (try w.m.prepareRoom(a, io, t0, room, &Trio.members, everyone)).state);
    try harness.send(&w.server, &w.m, io, t0, (try w.outgoing(t0))[0]); // claims
    try testing.expectEqual(.send_outgoing, (try w.m.prepareRoom(a, io, t0, room, &Trio.members, everyone)).state);
    const first = try w.outgoing(t0);
    try testing.expectEqual(1, first.len);
    // Crash before it is sent, or before the answer: the same request again, and no second one.
    for (0..2) |_| {
        try p.reopen();
        try testing.expectError(error.RoomNotReady, w.m.encrypt(a, t0, room, "m.x", json.emptyObject()));
        try testing.expectEqual(.send_outgoing, (try w.m.prepareRoom(a, io, t0, room, &Trio.members, everyone)).state);
        const again = try w.outgoing(t0);
        try testing.expectEqual(1, again.len);
        try testing.expectEqualStrings(&first[0].id, &again[0].id);
        try testing.expectEqualStrings(try harness.canonical(a, first[0].body), try harness.canonical(a, again[0].body));
        try w.m.failed(&again[0].id, .retry);
    }
    try harness.send(&w.server, &w.m, io, t0, (try w.outgoing(t0))[0]);
    try testing.expectEqual(.ready, (try w.m.prepareRoom(a, io, t0, room, &Trio.members, everyone)).state);
    const before = try say(w, t0, room, "$1", "x");
    // After a restart: asked to prepare, but nothing is sent and the session stays.
    try p.reopen();
    try testing.expectError(error.RoomNotReady, w.m.encrypt(a, t0, room, "m.x", json.emptyObject()));
    const r = try p.ready(t0);
    try testing.expectEqualStrings("", try r.who(a));
    const after = try say(w, t0, room, "$2", "y");
    try testing.expectEqualStrings(sessionOf(before), sessionOf(after));
    try expectRead(&p.b, before, 0);
    try expectRead(&p.b, after, 1);
    // Our own messages can be read here.
    const own = try w.m.decrypt(a, room, before, .{ .require = .cross_signed });
    try testing.expectEqual(.own, own.source);
    try testing.expectEqual(.verified, own.trust);
    try testing.expectEqualStrings(alice.device, own.sender_device.?);
}

test "only the newest request with a key counts" {
    for ([_]bool{ true, false }) |taken| {
        var p: Trio = undefined;
        try p.init();
        defer p.deinit();
        const w = &p.w;
        const io = w.fixed.io();
        const members = [_][]const u8{bob};
        try w.m.trackUsers(&members);
        try w.pumpAll();
        _ = try w.m.prepareRoom(w.a(), io, t0, room, &members, everyone);
        try harness.send(&w.server, &w.m, io, t0, (try w.outgoing(t0))[0]);
        _ = try w.m.prepareRoom(w.a(), io, t0, room, &members, everyone);
        const old = (try w.outgoing(t0))[0];
        // Before the answer the device starts again, and is sent the key again.
        try p.newSession(&p.b);
        try testing.expectEqual(.send_outgoing, (try w.m.prepareRoom(w.a(), io, t0, room, &members, everyone)).state);
        const both = try w.outgoing(t0);
        try testing.expectEqual(2, both.len);
        try testing.expectEqualStrings(&old.id, &both[0].id);
        if (taken) try harness.send(&w.server, &w.m, io, t0, old) else try w.m.failed(&old.id, .refused);
        try testing.expectEqual(.send_outgoing, (try w.m.prepareRoom(w.a(), io, t0, room, &members, everyone)).state);
        try harness.send(&w.server, &w.m, io, t0, both[1]);
        const r = try w.m.prepareRoom(w.a(), io, t0, room, &members, everyone);
        try testing.expectEqual(.ready, r.state);
        try testing.expectEqual(0, r.left_out.len);
    }
}

test "a refused request: its devices do not have the key, the room goes on, and they are tried again" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const a = w.a();
    const io = w.fixed.io();
    _ = try prepare(w, t0, room, &.{bob}, everyone);
    const only_bob = try say(w, t0, room, "$0", "before carol");
    const refuse = struct {
        fn f(q: *Trio, now: i64) ![]const u8 {
            const al = q.w.a();
            for (0..4) |_| {
                const r = try q.w.m.prepareRoom(al, q.w.fixed.io(), now, room, &Trio.members, everyone);
                if (r.state == .ready) return (Round{ .result = r, .sent = &.{} }).leftOut(al);
                for (try q.w.outgoing(now)) |out| {
                    if (out.kind == .to_device) try q.w.m.failed(&out.id, .refused) else try harness.send(&q.w.server, &q.w.m, q.w.fixed.io(), now, out);
                }
            }
            return error.NeverReady;
        }
    }.f;
    var now: i64 = t0;
    // Twice, then with a longer wait.
    for ([_]i64{ 15, 30 }) |wait| {
        try testing.expectEqualStrings("@carol:example.org CAROLDEVICE refused", try refuse(&p, now));
        try testing.expectEqual(0, (try w.outgoing(now)).len);
        try testing.expectEqualStrings("@carol:example.org CAROLDEVICE refused", try refuse(&p, now + wait * second - 1));
        // Not forgotten in a restart.
        try p.reopen();
        try testing.expectEqualStrings("@carol:example.org CAROLDEVICE refused", try refuse(&p, now + wait * second - 1));
        now += wait * second;
    }
    const missed = try say(w, now, room, "$1", "missed");
    const r = try prepare(w, now, room, &Trio.members, everyone);
    try testing.expectEqualStrings("@carol:example.org CAROLDEVICE key", try r.who(a));
    try testing.expectEqual(0, r.result.left_out.len);
    const event = try say(w, now, room, "$2", "here");
    try testing.expectEqualStrings(sessionOf(only_bob), sessionOf(event));
    try expectRead(&p.c, event, 2);
    try testing.expectError(error.UnknownMessageIndex, p.c.m.decrypt(a, room, missed, .{}));
    const key = try store.join(a, &.{ room, sessionOf(event), carol, "CAROLDEVICE" });
    const kept = try record.decode(share.Share, a, (try w.memory.store().get(a, .shares, key)).?);
    try testing.expectEqual(2, kept.index);
    // A later refusal is the first one again: 15 seconds.
    _ = try p.c.sync();
    try p.newSession(&p.c);
    try testing.expectEqualStrings("@carol:example.org CAROLDEVICE refused", try refuse(&p, now));
    try testing.expectEqualStrings("@carol:example.org CAROLDEVICE key", try (try prepare(w, now + 15 * second, room, &Trio.members, everyone)).who(a));
    // The server may have lied: when she leaves, she is counted as one who had it.
    _ = try prepare(w, now, "!two:example.org", &.{bob}, everyone);
    var q = try w.m.prepareRoom(a, io, now, "!two:example.org", &Trio.members, everyone);
    try testing.expectEqual(.send_outgoing, q.state);
    try w.m.failed(&(try w.outgoing(now))[0].id, .refused);
    q = try w.m.prepareRoom(a, io, now, "!two:example.org", &Trio.members, everyone);
    try testing.expectEqual(.ready, q.state);
    const x = try say(w, now, "!two:example.org", "$3", "x");
    _ = try prepare(w, now, "!two:example.org", &.{bob}, everyone);
    try testing.expect(!std.mem.eql(u8, sessionOf(x), sessionOf(try say(w, now, "!two:example.org", "$4", "y"))));
}

test "a refused request is tried again when the clock was set back" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    _ = try prepare(w, t0, room, &.{bob}, everyone);
    try w.m.trackUsers(&.{carol});
    try w.pumpAll();
    while ((try w.m.prepareRoom(w.a(), w.fixed.io(), t0 + 9 * second, room, &Trio.members, everyone)).state != .ready) for (try w.outgoing(t0 + 9 * second)) |r| {
        if (r.kind == .to_device) try w.m.failed(&r.id, .refused) else try harness.send(&w.server, &w.m, w.fixed.io(), t0 + 9 * second, r);
    };
    try testing.expectEqualStrings("", try (try prepare(w, t0 + 9 * second, room, &Trio.members, everyone)).who(w.a()));
    try testing.expectEqualStrings("@carol:example.org CAROLDEVICE key", try (try prepare(w, t0 + 8 * second, room, &Trio.members, everyone)).who(w.a()));
}

test "a device or server that does not answer stops nobody and is tried again" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const a = w.a();
    const down = "@dan:down.example";
    const d = w.person(dave, 30);
    try d.device("D1", 40, false); // no one-time key
    const members = [_][]const u8{ bob, dave, down };
    const r = try prepare(w, t0, room, &members, everyone);
    try testing.expectEqual(.ready, r.result.state);
    const out = "@dan:down.example - unknown_devices\n@dave:example.org D1 no_session";
    try testing.expectEqualStrings(out, try r.leftOut(a));
    try testing.expectEqualStrings("@bob:example.org BOBDEVICE key\n@dave:example.org D1 m.no_olm", try r.who(a));
    const first = try say(w, t0, room, "$1", "x");
    // The notice names no room: it is true for all of them, and is sent once.
    const notice = for (r.sent) |q| {
        if (std.mem.find(u8, q.target, "withheld") != null) break json.get(json.get(json.get(q.body, "messages").?, dave).?, "D1").?;
    } else unreachable;
    try testing.expectEqual(null, json.get(notice, "room_id"));
    try testing.expectEqual(null, json.get(notice, "session_id"));
    const other_room = try prepare(w, t0, "!other:example.org", &members, everyone);
    try testing.expectEqualStrings(out, try other_room.leftOut(a));
    try testing.expectEqualStrings("@bob:example.org BOBDEVICE key", try other_room.who(a));
    // Before its time nobody is asked again; then both are, beside the messages.
    try testing.expectEqual(0, (try w.outgoing(t0 + 15 * second - 1)).len);
    var later: Other = undefined;
    try later.init(w, down, "DAN1");
    defer later.deinit();
    const now = t0 + 15 * second;
    try d.oneTimeKey("D1", 40);
    const asked = try w.outgoing(now);
    try testing.expectEqual(2, asked.len);
    try testing.expectEqual(.ready, (try w.m.prepareRoom(a, w.fixed.io(), now, room, &members, everyone)).state);
    for (asked) |q| try harness.send(&w.server, &w.m, w.fixed.io(), now, q);
    const again = try prepare(w, now, room, &members, everyone);
    try testing.expectEqualStrings("", try again.leftOut(a));
    try testing.expectEqualStrings("@dan:down.example DAN1 key\n@dave:example.org D1 key", try again.who(a));
    const event = try say(w, now, room, "$2", "y");
    try testing.expectEqualStrings(sessionOf(first), sessionOf(event));
    try expectRead(&later, event, 1);
    try testing.expectError(error.UnknownMessageIndex, later.m.decrypt(a, room, first, .{}));
    // Dave's device comes back with another curve25519 key: the messages so far
    // are lost to it. Unreachable again, it is told again; then it gets the key again.
    try d.deviceWith("D1", 40, &std.crypto.dh.X25519.recoverPublicKey(@splat(41)));
    _ = try w.refresh(dave);
    const lost = try prepare(w, now, room, &members, everyone);
    try testing.expectEqualStrings("@dave:example.org D1 no_session", try lost.leftOut(a));
    try testing.expectEqualStrings("@dave:example.org D1 m.no_olm", try lost.who(a));
    try d.oneTimeKey("D1", 40);
    for (try w.outgoing(now + 15 * second)) |q| try harness.send(&w.server, &w.m, w.fixed.io(), now + 15 * second, q);
    try testing.expectEqualStrings("@dave:example.org D1 key", try (try prepare(w, now + 15 * second, room, &members, everyone)).who(a));
}

test "nothing is written while a member's identity is in question" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const a = w.a();
    const me = w.person(alice.user, 50);
    try me.publish();
    _ = try w.refresh(alice.user);
    try w.trustOwn();
    const b = w.person(bob, 10);
    try b.publish();
    try b.signDevice("BOBDEVICE");
    const c = w.person(carol, 20);
    try c.publish();
    try c.signDevice("CAROLDEVICE");
    try me.signUser(carol);
    var r = try prepare(w, t0, room, &Trio.members, signed);
    try testing.expectEqualStrings("@bob:example.org BOBDEVICE key\n@carol:example.org CAROLDEVICE key", try r.who(a));
    const before = try say(w, t0, room, "$1", "x");
    const Want = struct { []const u8, machine.Blocked.Reason };
    const expectBlocked = struct {
        fn f(q: *World, settings: Settings, want: []const Want) !void {
            const got = try prepare(q, t0, room, &Trio.members, settings);
            try testing.expectEqual(.blocked, got.result.state);
            try testing.expectEqual(want.len, got.result.blocked.len);
            for (want, got.result.blocked) |x, y| {
                try testing.expectEqualStrings(x[0], y.user);
                try testing.expectEqual(x[1], y.why);
            }
            try testing.expectEqual(0, got.sent.len);
            try testing.expectError(error.RoomNotReady, q.m.encrypt(q.a(), t0, room, "m.x", json.emptyObject()));
        }
    }.f;
    // Both get new identities.
    const b2 = w.person(bob, 13);
    try b2.publish();
    try b2.signDevice("BOBDEVICE");
    const c2 = w.person(carol, 23);
    try c2.publish();
    try c2.signDevice("CAROLDEVICE");
    _ = try w.refresh(bob);
    try testing.expectError(error.RoomNotReady, w.m.encrypt(a, t0, room, "m.x", json.emptyObject()));
    _ = try w.refresh(carol);
    const changed: Want = .{ bob, .identity_changed };
    const lost: Want = .{ carol, .verification_lost };
    for (std.enums.values(share.Recipients)) |recipients| {
        try expectBlocked(w, .{ .history_visibility = .shared, .recipients = recipients }, &.{ changed, lost });
        const ignoring: Settings = .{ .history_visibility = .shared, .recipients = recipients, .ignore_pin_violations = true };
        // Who was verified is still asked about where signatures count.
        if (recipients == .cross_signed or recipients == .error_on_verified_user_problem)
            try expectBlocked(w, ignoring, &.{lost})
        else
            try testing.expectEqual(.ready, (try prepare(w, t0, room, &Trio.members, ignoring)).result.state);
    }
    // The user accepts them.
    try w.m.pin(bob);
    try expectBlocked(w, signed, &.{lost});
    try w.m.pin(carol);
    try expectBlocked(w, signed, &.{lost});
    try w.m.withdrawVerification(carol);
    r = try prepare(w, t0, room, &Trio.members, signed);
    try testing.expectEqual(.ready, r.result.state);
    const after = try say(w, t0, room, "$2", "y");
    try expectRead(&p.b, before, 0);
    _ = try p.b.sync();
    _ = try p.b.m.decrypt(a, room, after, .{});
    // Our own identity is another one than it was.
    try w.person(alice.user, 60).publish();
    _ = try w.refresh(alice.user);
    try expectBlocked(w, signed, &.{.{ alice.user, .verification_lost }});
}

test "a device that is not to have the key is told once for each session" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const a = w.a();
    // Bob signed his device; carol did not sign hers; alice's second device is
    // signed, but nobody here can tell by whom.
    const b = w.person(bob, 10);
    try b.publish();
    try b.signDevice("BOBDEVICE");
    const me = w.person(alice.user, 50);
    try me.publish();
    var second_device: Other = undefined;
    try second_device.init(w, alice.user, "SECOND");
    defer second_device.deinit();
    try me.signDevice("SECOND");
    _ = try w.refresh(alice.user);
    const r = try prepare(w, t0, room, &Trio.members, signed);
    const out = "@alice:example.org SECOND unverified\n@carol:example.org CAROLDEVICE unverified";
    try testing.expectEqualStrings("@alice:example.org SECOND m.unverified\n@bob:example.org BOBDEVICE key\n@carol:example.org CAROLDEVICE m.unverified", try r.who(a));
    try testing.expectEqualStrings(out, try r.leftOut(a));
    const event = try say(w, t0, room, "$1", "x");
    _ = try second_device.sync();
    // The notice is plain, so the receiver keeps it only from a user he follows.
    for ([_]*Other{ &p.c, &second_device }) |o| {
        try o.m.trackUsers(&.{alice.user});
    }
    for (r.sent) |q| if (std.mem.find(u8, q.target, "withheld") != null) try harness.expectJson(a, try a.print(
        \\{{"algorithm":"m.megolm.v1.aes-sha2","code":"m.unverified","room_id":"{s}","session_id":"{s}","sender_key":"{s}","from_device":"ALICEDEVICE"}}
    , .{ room, sessionOf(event), try json.base64(a, 32, &w.m.account.curve25519Key()) }), json.get(json.get(json.get(q.body, "messages").?, carol).?, "CAROLDEVICE").?);
    _ = try p.c.sync();
    const told = try p.c.m.withheld(a, room, sessionOf(event));
    try testing.expectEqualStrings("m.unverified", told[0].code);
    // Not again, also after a restart; who is left out is said every time.
    for (0..2) |_| {
        const again = try prepare(w, t0, room, &Trio.members, signed);
        try testing.expectEqualStrings("", try again.who(a));
        try testing.expectEqualStrings(out, try again.leftOut(a));
        try p.reopen();
    }
    // Another reason is news. Then a new session: told again.
    try w.m.setLocalTrust(carol, "CAROLDEVICE", .blacklisted);
    try testing.expectEqualStrings("@carol:example.org CAROLDEVICE m.blacklisted", try (try prepare(w, t0, room, &Trio.members, signed)).who(a));
    try w.m.discardRoomKey(room);
    try testing.expectEqualStrings(
        "@alice:example.org SECOND m.unverified\n@bob:example.org BOBDEVICE key\n@carol:example.org CAROLDEVICE m.blacklisted",
        try (try prepare(w, t0, room, &Trio.members, signed)).who(a),
    );
    const last = try say(w, t0, room, "$2", "y");
    // Our identity turns out to be ours, and carol's device is allowed: both get the key as it is now.
    try w.trustOwn();
    try w.m.setLocalTrust(carol, "CAROLDEVICE", .verified);
    const allowed = try prepare(w, t0, room, &Trio.members, signed);
    try testing.expectEqualStrings("@alice:example.org SECOND key\n@carol:example.org CAROLDEVICE key", try allowed.who(a));
    const now_both = try say(w, t0, room, "$3", "z");
    try testing.expectEqualStrings(sessionOf(last), sessionOf(now_both));
    try expectRead(&p.c, now_both, 1);
    try expectRead(&second_device, now_both, 1);
}

test "a notice that still waits holds nothing up" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const io = w.fixed.io();
    // His device is not signed.
    while ((try w.m.prepareRoom(w.a(), io, t0, room, &.{bob}, signed)).state != .ready) try w.pumpAll();
    try testing.expectEqual(1, (try w.outgoing(t0)).len);
    try testing.expectEqual(.ready, (try w.m.prepareRoom(w.a(), io, t0, room, &.{bob}, signed)).state);
    try testing.expectEqual(1, (try w.outgoing(t0)).len);
}

test "a device without a key to write to it is left out" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const a = w.a();
    const k: harness.Key = .init(77);
    var v = try harness.deviceKeys(a, bob, "NOCURVE", 77, &.{ "m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2" });
    _ = v.object.getPtr("keys").?.object.orderedRemove("curve25519:NOCURVE");
    _ = v.object.orderedRemove("signatures");
    try matrix_json.sign(a, &v, bob, "ed25519:NOCURVE", &k);
    try w.server.devices.getPtr(bob).?.object.put(a, "NOCURVE", v);
    try w.server.devices.getPtr(bob).?.object.put(a, "NOOLM", try harness.deviceKeys(a, bob, "NOOLM", 78, &.{"m.megolm.v1.aes-sha2"}));
    const r = try prepare(w, t0, room, &.{bob}, everyone);
    try testing.expectEqualStrings("@bob:example.org BOBDEVICE key\n@bob:example.org NOCURVE m.no_olm\n@bob:example.org NOOLM m.no_olm", try r.who(a));
    try testing.expectEqualStrings("@bob:example.org NOCURVE no_session\n@bob:example.org NOOLM no_session", try r.leftOut(a));
    try testing.expectEqual(0, try w.stored(.claims));
}

test "a refused notice is sent again later, and then later still" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const tell = struct {
        /// The notices sent at `now`, all refused.
        fn f(q: *World, now: i64) !usize {
            var n: usize = 0;
            while ((try q.m.prepareRoom(q.a(), q.fixed.io(), now, room, &.{bob}, signed)).state != .ready) for (try q.outgoing(now)) |r| try harness.send(&q.server, &q.m, q.fixed.io(), now, r);
            for (try q.outgoing(now)) |r| {
                n += 1;
                try q.m.failed(&r.id, .refused);
            }
            return n;
        }
    }.f;
    try testing.expectEqual(1, try tell(w, t0));
    try testing.expectEqual(0, try tell(w, t0 + 15 * second - 1));
    try testing.expectEqual(1, try tell(w, t0 + 15 * second));
    try testing.expectEqual(0, try tell(w, t0 + 45 * second - 1));
    try testing.expectEqual(1, try tell(w, t0 + 45 * second));
}

test "which devices get the key" {
    const D = identity.DeviceRecord;
    const base: D = .{ .keys = "", .ed25519 = @splat(0), .curve25519 = null, .olm = true, .megolm = true, .dehydrated = false, .trust = .unset, .first_seen_ms = 0, .cross_signed = false, .new_sessions = 0 };
    const unverified_owner: share.Owner = .{ .verified = false, .violation = false, .signature_counts = true };
    const verified_owner: share.Owner = .{ .verified = true, .violation = false, .signature_counts = true };
    // Without a signature, then with one; per recipients in the order of the enum.
    const table = [_]struct { share.Owner, [4]share.Verdict, [4]share.Verdict }{
        .{ unverified_owner, .{ .unverified, .give, .unverified, .give }, .{ .give, .give, .unverified, .give } },
        .{ verified_owner, .{ .unverified, .give, .unverified, .ask }, .{ .give, .give, .give, .give } },
        .{ .{ .verified = false, .violation = false, .signature_counts = false }, .{ .unverified, .give, .unverified, .give }, .{ .unverified, .give, .unverified, .give } },
    };
    for (table) |row| for (std.enums.values(share.Recipients), row[1], row[2]) |r, unsigned_verdict, signed_verdict| {
        var d = base;
        try testing.expectEqual(unsigned_verdict, share.judge(&d, row[0], r));
        d.cross_signed = true;
        try testing.expectEqual(signed_verdict, share.judge(&d, row[0], r));
        // A dehydrated device needs the signature everywhere, and an owner who is not in question.
        d.dehydrated = true;
        try testing.expectEqual(if (row[0].signature_counts) signed_verdict else .unverified, share.judge(&d, row[0], r));
        var owner = row[0];
        owner.violation = true;
        try testing.expectEqual(.unverified, share.judge(&d, owner, r));
        d.cross_signed = false;
        d.trust = .verified;
        try testing.expectEqual(.unverified, share.judge(&d, row[0], r));
        // The user's own decisions.
        d.dehydrated = false;
        try testing.expectEqual(.give, share.judge(&d, row[0], r));
        d.trust = .ignored;
        try testing.expectEqual(.give, share.judge(&d, row[0], r));
        d.trust = .blacklisted;
        try testing.expectEqual(.blacklisted, share.judge(&d, row[0], r));
    };
}

test "many devices are served in requests of 250" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const b = w.person(bob, 10);
    for (0..251) |i| {
        const id = try a.print("K{d}", .{i});
        try b.device(id, @intCast(i + 1), false);
        try b.oneTimeKey(id, @intCast(i + 1));
    }
    for (0..501) |i| try w.person(carol, 20).device(try a.print("N{d}", .{i}), 254, false);
    try w.m.trackUsers(&.{ bob, carol });
    try w.pumpAll();
    const r = try prepare(&w, t0, room, &.{ bob, carol }, everyone);
    try testing.expectEqual(5, r.sent.len);
    var sizes: [5]usize = @splat(0);
    for (&sizes, r.sent) |*n, q| for (json.get(q.body, "messages").?.object.values()) |by_device| {
        n.* += by_device.object.count();
    };
    try testing.expectEqual([5]usize{ 250, 1, 250, 250, 1 }, sizes);
    try testing.expectEqual(501, r.result.left_out.len);
    const again = try prepare(&w, t0, room, &.{ bob, carol }, everyone);
    try testing.expectEqual(0, again.sent.len);
}

test "what encrypt takes and makes" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const a = w.a();
    _ = try p.ready(t0);
    try testing.expectError(error.MalformedContent, w.m.encrypt(a, t0, room, "m.x", .null));
    const relation = try harness.parse(a, "{\"body\":\"x\",\"m.relates_to\":{\"rel_type\":\"m.thread\",\"event_id\":\"$0\"}}");
    const content = try w.m.encrypt(a, t0, room, "m.room.message", relation);
    try testing.expectEqualStrings("$0", json.string(json.get(content, "m.relates_to").?, "event_id").?);
    try testing.expectEqualStrings(alice.device, json.string(content, "device_id").?);
    const event = try harness.roomEvent(a, alice.user, room, "$1", content);
    _ = try p.b.sync();
    const d = try p.b.m.decrypt(a, room, event, .{});
    try harness.expectJson(a, try harness.canonical(a, relation), json.get(d.event, "content").?);
    // The longest that fits, and one more; a refusal uses nothing up.
    const longest = room_event.max_ciphertext_length / 4 * 3 - 200;
    var fits: usize = longest;
    var not: usize = longest + 400;
    while (not - fits > 1) {
        const n = (fits + not) / 2;
        const long = try a.alloc(u8, n);
        @memset(long, 'x');
        if (w.m.encrypt(a, t0, room, "m.x", try json.build(a, .{ .body = long }))) |c| {
            try testing.expect(json.string(c, "ciphertext").?.len <= room_event.max_ciphertext_length);
            fits = n;
        } else |err| {
            try testing.expectEqual(error.TooLarge, err);
            not = n;
        }
    }
    const huge = try a.alloc(u8, 10 * room_event.max_ciphertext_length);
    @memset(huge, 'x');
    const at = try w.m.decrypt(a, room, try say(w, t0, room, "$2", "at"), .{});
    try testing.expectError(error.TooLarge, w.m.encrypt(a, t0, room, "m.x", try json.build(a, .{ .body = huge })));
    try testing.expectEqual(at.message_index + 1, (try w.m.decrypt(a, room, try say(w, t0, room, "$3", "next"), .{})).message_index);
}

test "the longest message that a reader takes" {
    var p: Trio = undefined;
    try p.init();
    defer p.deinit();
    const w = &p.w;
    const a = w.a();
    const settings: Settings = .{ .history_visibility = .shared, .recipients = .all_devices, .rotation_period_msgs = 1000 };
    try testing.expectEqual(.ready, (try prepare(w, t0, room, &.{bob}, settings)).result.state);
    // From the 128th message on the index takes two bytes, and one can have exactly that length.
    for (0..128) |_| _ = try w.m.encrypt(a, t0, room, "m.x", json.emptyObject());
    const long = try a.alloc(u8, room_event.max_ciphertext_length / 4 * 3);
    @memset(long, 'x');
    var n = long.len;
    const content = while (n > 0) : (n -= 1) {
        break w.m.encrypt(a, t0, room, "m.x", try json.build(a, .{ .body = long[0..n] })) catch |err| {
            try testing.expectEqual(error.TooLarge, err);
            continue;
        };
    } else unreachable;
    try testing.expectEqual(room_event.max_ciphertext_length, json.string(content, "ciphertext").?.len);
    try expectRead(&p.b, try harness.roomEvent(a, alice.user, room, "$1", content), 128);
}

test "running out of memory while preparing or encrypting leaves everything as it was" {
    for ([_]bool{ true, false }) |preparing| {
        var fail_index: usize = 0;
        var done = false;
        while (!done) : (fail_index += 1) {
            var p: Trio = undefined;
            try p.init();
            defer p.deinit();
            const w = &p.w;
            const a = w.a();
            const io = w.fixed.io();
            try w.m.trackUsers(&Trio.members);
            try w.pumpAll();
            if (preparing) {
                _ = try w.m.prepareRoom(a, io, t0, room, &.{bob}, everyone);
                try harness.send(&w.server, &w.m, io, t0, (try w.outgoing(t0))[0]);
            } else _ = try p.ready(t0);
            const before = w.m.generation;
            // So long that no block taken before has room for a copy.
            const long = try a.alloc(u8, 20_000);
            @memset(long, 'x');
            var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_index });
            w.m.gpa = failing.allocator();
            w.memory.gpa = failing.allocator();
            const result: (share.PrepareError || share.EncryptError)!void = if (preparing)
                (if (w.m.prepareRoom(a, io, t0, room, &.{bob}, everyone)) |_| {} else |err| err)
            else
                (if (w.m.encrypt(a, t0, room, "m.x", try json.build(a, .{ .body = long }))) |_| {} else |err| err);
            w.m.gpa = testing.allocator;
            w.memory.gpa = testing.allocator;
            if (result) |_| {
                done = true;
                try testing.expectEqual(before + 1, w.m.generation);
            } else |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                try testing.expectEqual(before, w.m.generation);
                if (preparing) {
                    try testing.expectEqual(0, (try w.outgoing(t0)).len);
                    try testing.expectEqual(0, try w.stored(.outbound));
                    try testing.expectEqual(0, try w.stored(.inbound));
                }
            }
            if (preparing) _ = try prepare(w, t0, room, &.{bob}, everyone);
            const event = try say(w, t0, room, "$1", "x");
            try expectRead(&p.b, event, if (!preparing and done) 1 else 0);
        }
        try testing.expect(fail_index > 2);
    }
}

// A step keeps what it writes under keys made of ids a server or a member chose.
// The keys below share one `std.hash.Wyhash` value under every seed. They are no
// valid UTF-8, so no server can send them; against the fixed seed std's maps use
// it takes valid ids of one probe chain, which cost the same and are not
// countable (std compares stored hashes first).
test "hash flooding: written keys that collide do not make a step quadratic" {
    const n = 2000;
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    var t: txn.Txn = undefined;
    t.begin(&w.m);
    defer t.end();
    const a = w.a();
    const names = try a.alloc([]const u8, n);
    for (names, 0..) |*name, i| {
        // Behind the table's octet and a length, the eight octets of the
        // algorithm's constant start at a 16-octet boundary of the key, which
        // makes it forget everything before them.
        const constant = std.mem.toBytes(std.mem.nativeToLittle(u64, 0xe7037ed1a0b428db));
        name.* = try t.key(&.{ try a.print("@{d:0>10}{s}:x.org", .{ i, constant }), "D" });
    }
    keyedhash.test_compares = 0;
    for (names) |name| try t.putBytes(.devices, name, "");
    for (names) |name| try testing.expect(try t.getBytes(.devices, name) != null);
    // About n with a keyed table; n^2 / 2 = 2 000 000 in one chain.
    try testing.expect(keyedhash.test_compares < 20 * n);
}
