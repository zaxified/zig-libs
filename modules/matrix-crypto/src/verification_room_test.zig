// SPDX-License-Identifier: MIT

//! Verification by messages in a room: with matrix-sdk-crypto in both roles, in
//! plain text and encrypted, and which events of a room count.

const std = @import("std");
const matrix_sas = @import("matrix-sas");
const harness = @import("harness.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const record = @import("record.zig");
const request = @import("request.zig");
const room_test = @import("room_test.zig");
const store = @import("store.zig");
const txn = @import("txn.zig");
const verification = @import("verification.zig");
const codes = @import("verification_code_test.zig");
const flow = @import("verification_test.zig");

const testing = std.testing;
const Value = std.json.Value;
const Verification = machine.Verification;
const Pair = flow.Pair;
const World = harness.World;
const set = room_test.set;
const alice = harness.alice;
const bob = "@bob:example.org";
const t0 = harness.t0;
const code = verification.code;
const room = Pair.room;

// ---- with matrix-sdk-crypto ----

/// Ours and theirs in one room, and how far each of them has read it.
const Talk = struct {
    w: *World,
    c: harness.Sdk,
    now: i64,
    encrypted: bool = false,
    ours: usize = 0,
    theirs: usize = 0,

    /// What is verified changes who may read, so every message may need this first.
    fn prepare(k: *Talk) !void {
        const io = k.w.fixed.io();
        while ((try k.w.m.prepareRoom(k.w.a(), io, k.now, room, &.{ bob, alice.user }, .{ .history_visibility = .shared, .recipients = .all_devices })).state != .ready)
            for (try k.w.outgoing(k.now)) |r| if (r.kind != .room_message) try harness.send(&k.w.server, &k.w.m, io, k.now, r);
    }

    fn send(k: *Talk) !void {
        const io = k.w.fixed.io();
        for (try k.w.outgoing(k.now)) |r| if (!k.encrypted or r.kind != .room_message) try harness.send(&k.w.server, &k.w.m, io, k.now, r);
        if (k.encrypted) for (try k.w.outgoing(k.now)) |r| {
            if (r.kind != .room_message) continue;
            try k.prepare();
            const e = try r.encrypted(k.w.a(), try k.w.m.encrypt(k.w.a(), k.now, room, r.room.?.event_type, r.body));
            try harness.send(&k.w.server, &k.w.m, io, k.now, e);
        };
    }

    fn theySend(k: *Talk, r: Value) !void {
        if (!k.encrypted or !std.mem.eql(u8, json.string(r, "kind").?, "room_message")) return k.c.send(r);
        const body = json.get(r, "body").?;
        const c = try k.c.p.call(.{ .op = "encrypt", .m = k.c.m, .room = room, .type = json.string(body, "type").?, .content = json.get(body, "content").? });
        try k.c.send(try set(k.w.a(), try set(k.w.a(), r, &.{ "body", "content" }, c), &.{ "body", "type" }, .{ .string = "m.room.encrypted" }));
    }

    fn isEncrypted(e: Value) bool {
        return std.mem.eql(u8, json.string(e, "type").?, "m.room.encrypted");
    }

    /// We read what is new; the last that concerns us.
    fn read(k: *Talk) !Verification {
        var last: ?Verification = null;
        while (k.ours < k.w.server.timeline.items.len) : (k.ours += 1) {
            const e = k.w.server.timeline.items[k.ours];
            try testing.expectEqual(k.encrypted, isEncrypted(e));
            const plain = if (k.encrypted) (try k.w.m.decrypt(k.w.a(), room, e, .{})).event else e;
            if (try k.w.m.receiveRoomVerification(k.w.a(), k.w.fixed.io(), k.now, room, plain)) |v| last = v;
        }
        return last orelse error.Nothing;
    }

    fn theyRead(k: *Talk) !void {
        while (k.theirs < k.w.server.timeline.items.len) : (k.theirs += 1) {
            const e = k.w.server.timeline.items[k.theirs];
            const plain = if (k.encrypted) json.get(try k.c.p.call(.{ .op = "decrypt", .m = k.c.m, .room = room, .event = e, .require = "untrusted" }), "event").? else e;
            _ = try k.c.p.call(.{ .op = "room_event", .m = k.c.m, .event = plain });
        }
    }

    fn act(k: *Talk, id: []const u8, what: []const u8, methods: ?Value, shown: ?[]const u8) !void {
        for ((try k.c.p.call(.{ .op = "verification", .m = k.c.m, .user = alice.user, .id = id, .act = what, .methods = methods, .code = shown })).array.items) |r| {
            if (json.string(r, "id") != null) try k.theySend(r) else _ = try k.c.s.answer(k.c.user, k.c.device, json.string(r, "kind").?, json.get(r, "body").?);
        }
    }
};

test "matrix-sdk-crypto's user and ours verify each other in a room" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    var peer: harness.Peer = try .init(a, "verify_room", @embedFile("testdata/verify_room.jsonl"));
    const now = try peer.now();
    w.server.now_ms = now;
    try w.m.bootstrapCrossSigning(io, .missing);
    try w.pumpAll();
    w.m.shows_codes = true;
    w.m.scans_codes = true;
    const friend: harness.Sdk = try .init(&peer, &w.server, "friend", bob, "BOBDEVICE");
    _ = try friend.pump();
    try friend.bootstrap();
    const members: []const []const u8 = &.{ bob, alice.user };
    _ = try peer.call(.{ .op = "track", .m = "friend", .users = try json.strings(a, members) });
    _ = try friend.pump();
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();

    var k: Talk = .{ .w = &w, .c = friend, .now = now };
    const offers = try codes.offers(a);
    const Way = enum { we_start, it_starts, we_scan, it_scans, we_refuse, it_refuses };
    for ([_]bool{ false, true }) |encrypted| for ([_]bool{ true, false }) |we_ask| for (std.enums.values(Way)) |way| {
        // What the last one left.
        try k.theyRead();
        _ = k.read() catch |err| if (err != error.Nothing) return err;
        if (encrypted and !k.encrypted) {
            k.encrypted = true;
            try k.prepare();
            _ = try friend.sync(&.{});
            try friend.share(room, members);
            _ = try w.receive(now);
        }
        const id = if (we_ask) blk: {
            _ = try w.m.requestRoomVerification(io, now, room, bob);
            try k.send();
            try k.theyRead();
            break :blk for (try w.m.verifications(a)) |v| {
                if (v.state == .requested) break v.id;
            } else return error.Nothing;
        } else blk: {
            // The client sends the content itself, and says which event it became.
            const content = try peer.call(.{ .op = "room_request", .m = "friend", .user = alice.user, .methods = offers });
            const at = w.server.timeline.items.len;
            try k.theySend(try json.build(a, .{ .id = "request", .kind = "room_message", .body = .{ .room_id = room, .type = "m.room.message", .content = content } }));
            const id = json.string(w.server.timeline.items[at], "event_id").?;
            _ = try peer.call(.{ .op = "room_request", .m = "friend", .user = alice.user, .methods = offers, .room = room, .event_id = id });
            const v = try k.read();
            try testing.expectEqualDeep(Verification{
                .user = bob,
                .device = "BOBDEVICE",
                .id = id,
                .room = room,
                .we_asked = false,
                .state = .{ .asked = .{ .device_known = true, .methods = .{ .sas = true, .show_code = true, .scan_code = true } } },
            }, v);
            break :blk id;
        };
        const it: flow.Theirs = .{ .c = friend, .user = alice.user, .id = id };
        if (way == .we_refuse or way == .it_refuses) {
            if (way == .we_refuse) {
                try w.m.cancelVerification(io, now, bob, id, .user);
                try k.send();
                try k.theyRead();
            } else try k.act(id, "cancel", null, null);
            try harness.expectJson(a, if (way == .we_refuse) "{\"code\":\"m.user\",\"by_us\":false}" else "{\"code\":\"m.user\",\"by_us\":true}", json.get(try it.state(), "cancelled").?);
            if (way == .it_refuses) _ = try k.read();
            try testing.expectEqualStrings("m.user", (try w.m.verification(a, bob, id)).?.state.cancelled.code);
            continue;
        }
        if (we_ask) try k.act(id, "accept", offers, null) else {
            try w.m.acceptVerification(io, now, bob, id);
            try k.send();
            try k.theyRead();
        }
        switch (way) {
            .we_start, .it_starts => {
                if (way == .we_start) {
                    if (we_ask) try testing.expect((try k.read()).state == .ready);
                    try w.m.startSas(io, now, bob, id);
                    try k.send();
                    try k.theyRead();
                    try k.act(id, "accept_sas", null, null);
                } else try k.act(id, "start", null, null);
                for (0..2) |_| {
                    _ = k.read() catch |err| if (err != error.Nothing) return err;
                    try k.send();
                    try k.theyRead();
                    // Its answers to `accept` and `key` are ordinary requests of it.
                    for ((try peer.call(.{ .op = "outgoing", .m = "friend" })).array.items) |r| try k.theySend(r);
                }
                _ = k.read() catch |err| if (err != error.Nothing) return err;
                try it.expectSame((try w.m.verification(a, bob, id)).?);
                try w.m.confirmVerification(io, now, bob, id);
                try k.send();
                try k.theyRead();
                try k.act(id, "confirm", null, null);
                try testing.expectEqual(Verification.State{ .done = .{ .device = true, .user = .signed } }, (try k.read()).state);
            },
            else => {
                _ = k.read() catch |err| if (err != error.Nothing) return err;
                if (way == .we_scan) {
                    try w.m.scanVerificationCode(io, now, bob, id, try codes.shown(it));
                    try k.send();
                    try k.theyRead();
                    try k.act(id, "confirm_scan", null, null);
                } else {
                    try k.act(id, "scan", null, try json.base64Slice(a, try w.m.verificationCode(a, io, now, bob, id)));
                    try testing.expectEqual(.confirm_scan, (try k.read()).state);
                    try w.m.confirmVerification(io, now, bob, id);
                    try k.send();
                    try k.theyRead();
                }
                _ = k.read() catch |err| if (err != error.Nothing) return err;
                try testing.expectEqual(Verification.State{ .done = .{ .device = false, .user = .signed } }, (try w.m.verification(a, bob, id)).?.state);
            },
        }
        try k.send();
        try k.theyRead();
        for ((try peer.call(.{ .op = "outgoing", .m = "friend" })).array.items) |r| try k.theySend(r);
        _ = k.read() catch |err| if (err != error.Nothing) return err;
        try testing.expect(try it.done());
        _ = try friend.sync(&.{alice.user});
        _ = try friend.pump();
        try testing.expect(json.get(try peer.call(.{ .op = "identity", .m = "friend", .user = alice.user }), "verified").?.bool);
        try flow.listed(&w, bob, now);
        try testing.expect((try w.m.identity(bob)).?.verified);
    };
    try peer.finish();
}

// ---- which events count ----

/// Alice's machine, and bob, whose device `D1` is known.
const Reader = struct {
    w: World,

    fn init(r: *Reader) !void {
        try r.w.init();
        errdefer r.w.deinit();
        const b = r.w.person(bob, 10);
        try b.device("D1", 21, false);
        try r.w.m.trackUsers(&.{bob});
        try r.w.pumpAll();
    }

    fn give(r: *Reader, in: []const u8, event: Value) !?Verification {
        return r.w.m.receiveRoomVerification(r.w.a(), r.w.fixed.io(), t0, in, event);
    }

    /// `give` finds nothing for us, and nothing changes.
    fn expectNothing(r: *Reader, in: []const u8, event: Value) !void {
        const before = r.w.m.generation;
        try testing.expectEqual(null, try r.give(in, event));
        try testing.expectEqual(before, r.w.m.generation);
    }

    fn asks(r: *Reader, id: []const u8) !Value {
        const a = r.w.a();
        return json.build(a, .{ .type = "m.room.message", .sender = bob, .event_id = id, .room_id = room, .origin_server_ts = t0, .content = .{
            .msgtype = "m.key.verification.request",
            .body = "verify",
            .from_device = "D1",
            .methods = try json.strings(a, &.{"m.sas.v1"}),
            .to = alice.user,
        } });
    }

    fn says(r: *Reader, sender: []const u8, kind: []const u8, event_id: []const u8, id: []const u8, content: Value) !Value {
        const a = r.w.a();
        const c = try set(a, content, &.{"m.relates_to"}, try json.build(a, .{ .rel_type = "m.reference", .event_id = id }));
        return json.build(a, .{ .type = try a.print("m.key.verification.{s}", .{kind}), .sender = sender, .event_id = event_id, .origin_server_ts = t0, .content = c });
    }
};

test "which requests in a room are for us" {
    var r: Reader = undefined;
    try r.init();
    defer r.w.deinit();
    const a = r.w.a();
    const good = try r.asks("$1");
    const long = try a.alloc(u8, 256);
    @memset(long, 'x');
    const min = 60 * 1000;
    const Case = struct { []const []const u8, ?Value };
    for ([_]Case{
        .{ &.{"sender"}, null },
        .{ &.{"sender"}, .{ .string = "bob" } },
        .{ &.{"sender"}, .{ .string = alice.user } }, // another device of ours asks somebody
        .{ &.{"type"}, null },
        .{ &.{"type"}, .{ .string = "m.room.encrypted" } },
        .{ &.{"type"}, .{ .string = "m.key.verification.request" } },
        .{ &.{"event_id"}, null },
        .{ &.{"event_id"}, .{ .string = "" } },
        .{ &.{"event_id"}, .{ .string = long } },
        .{ &.{"event_id"}, .{ .string = "$\xff" } }, // a `Value` need not be what a parser let in
        .{ &.{"origin_server_ts"}, null },
        .{ &.{"origin_server_ts"}, .{ .integer = t0 - 10 * min - 1 } },
        .{ &.{"origin_server_ts"}, .{ .integer = t0 + 5 * min + 1 } },
        .{ &.{"content"}, null },
        .{ &.{ "content", "msgtype" }, null },
        .{ &.{ "content", "msgtype" }, .{ .string = "m.text" } },
        .{ &.{ "content", "to" }, null },
        .{ &.{ "content", "to" }, .{ .string = "@carol:example.org" } },
        .{ &.{ "content", "to" }, .{ .integer = 1 } },
        .{ &.{ "content", "from_device" }, null },
        .{ &.{ "content", "from_device" }, .{ .string = "" } },
        .{ &.{ "content", "from_device" }, .{ .string = long } },
        .{ &.{ "content", "methods" }, null },
        .{ &.{ "content", "methods" }, .{ .string = "m.sas.v1" } },
    }) |c| {
        errdefer std.debug.print("{s}\n", .{c[0][c[0].len - 1]});
        try r.expectNothing(room, try set(a, good, c[0], c[1]));
    }
    for ([_][]const u8{ "", "!", "between:example.org", try a.print("!{s}", .{long[0..255]}) }) |in| try r.expectNothing(in, good);
    try testing.expectEqual(0, try r.w.stored(.verifications));
    // The longest names of both.
    try testing.expect((try r.give(try a.print("!{s}", .{long[0..254]}), try r.asks(long[1..]))).?.state == .asked);
    try r.w.m.cancelVerification(r.w.fixed.io(), t0, bob, long[1..], .user);
    try r.w.pumpAll();

    // At the edges of the time, and for one whose device we do not know.
    for ([_]i64{ t0 - 9 * min, t0 + 5 * min }, [_][]const u8{ "$old", "$ahead" }) |at, id| {
        try testing.expect((try r.give(room, try set(a, try r.asks(id), &.{"origin_server_ts"}, .{ .integer = at }))).?.state == .asked);
        try r.w.m.cancelVerification(r.w.fixed.io(), t0, bob, id, .user);
    }
    const v = (try r.give(room, good)).?;
    try testing.expectEqualDeep(Verification{
        .user = bob,
        .device = "D1",
        .id = "$1",
        .room = room,
        .we_asked = false,
        .state = .{ .asked = .{ .device_known = true, .methods = .{ .sas = true } } },
    }, v);
    // The same once more is the same, but only there.
    const before = r.w.m.generation;
    try testing.expectEqualDeep(v, (try r.give(room, good)).?);
    try r.expectNothing("!other:example.org", good);
    try testing.expectEqual(before, r.w.m.generation);
    const stranger = try set(a, try r.asks("$2"), &.{"sender"}, .{ .string = "@carol:example.org" });
    try testing.expect(!(try r.give(room, stranger)).?.state.asked.device_known);
    try testing.expectError(error.UnknownDevice, r.w.m.acceptVerification(r.w.fixed.io(), t0, "@carol:example.org", "$2"));

    // To-device messages have nothing to do with it, whatever they say.
    for ([_][]const u8{ "request", "ready", "cancel" }) |kind| {
        const e = try json.build(a, .{ .sender = bob, .type = try a.print("m.key.verification.{s}", .{kind}), .content = .{
            .transaction_id = "$1",
            .from_device = "D1",
            .timestamp = t0,
            .methods = try json.strings(a, &.{"m.sas.v1"}),
            .code = "m.user",
        } });
        const got = (try r.w.m.receiveSync(a, r.w.fixed.io(), t0, .{ .to_device = &.{e}, .next_batch = "s" })).to_device[0];
        try testing.expectEqual(.unknown_verification, got.ignored.why);
    }
    try testing.expect((try r.w.m.verification(a, bob, "$1")).?.state == .asked);
}

test "another device of ours answers a request in a room" {
    const Answer = struct { []const u8, Value, ?[]const u8 };
    var r: Reader = undefined;
    try r.init();
    defer r.w.deinit();
    const a = r.w.a();
    const long = try a.alloc(u8, 256);
    @memset(long, 'x');
    for ([_]Answer{
        .{ "ready", try json.build(a, .{ .from_device = "SECOND" }), code.accepted },
        .{ "cancel", try json.build(a, .{ .code = "m.user" }), code.user },
        .{ "cancel", try json.build(a, .{ .code = "m.timeout" }), code.timeout },
        .{ "cancel", json.emptyObject(), code.user },
        .{ "cancel", try json.build(a, .{ .code = long }), code.user },
        .{ "cancel", try json.build(a, .{ .code = long[1..] }), long[1..] },
        .{ "start", try json.build(a, .{ .from_device = "SECOND" }), null },
        .{ "done", json.emptyObject(), null },
    }, 0..) |answer, i| {
        const id = try a.print("${d}", .{i});
        _ = (try r.give(room, try r.asks(id))).?;
        const e = try r.says(alice.user, answer[0], "$answer", id, answer[1]);
        try r.expectNothing("!other:example.org", e);
        try r.expectNothing(room, try set(a, e, &.{ "content", "m.relates_to", "event_id" }, .{ .string = "$nothing" }));
        if (answer[2]) |why| {
            const c = (try r.give(room, e)).?.state.cancelled;
            try testing.expectEqualStrings(why, c.code);
            try testing.expect(!c.by_us);
            // Nobody is told: the other side has read it too.
            for (try r.w.outgoing(t0)) |q| try testing.expect(q.kind != .room_message);
            try r.expectNothing(room, e);
        } else {
            try r.expectNothing(room, e);
            try r.w.m.cancelVerification(r.w.fixed.io(), t0, bob, id, .user);
            try r.w.pumpAll();
        }
    }
    // The server gave two requests one id: the answer does not say which it is for, so
    // neither ends, until only one is left.
    const carol = "@carol:example.org";
    for ([_][2][]const u8{ .{ bob, carol }, .{ carol, bob } }, [_][]const u8{ "$twice", "$again" }) |order, id| {
        const both = try r.says(alice.user, "ready", "$answer", id, try json.build(a, .{ .from_device = "SECOND" }));
        _ = (try r.give(room, try r.asks(id))).?;
        _ = (try r.give(room, try set(a, try r.asks(id), &.{"sender"}, .{ .string = carol }))).?;
        try r.expectNothing(room, both);
        try r.w.m.cancelVerification(r.w.fixed.io(), t0, order[0], id, .user);
        try testing.expectEqualStrings(order[1], (try r.give(room, both)).?.user);
        try r.expectNothing(room, both);
    }
    try r.w.pumpAll();
    // What this device has accepted is its own.
    _ = (try r.give(room, try r.asks("$mine"))).?;
    try r.w.m.acceptVerification(r.w.fixed.io(), t0, bob, "$mine");
    try r.expectNothing(room, try r.says(alice.user, "ready", "$answer", "$mine", try json.build(a, .{ .from_device = alice.device })));
    try testing.expect((try r.w.m.verification(a, bob, "$mine")).?.state == .ready);
}

test "events of a room that do not belong to the verification" {
    var p: Pair = undefined;
    try p.init(flow.of_bob[0], flow.of_bob[1], .private);
    defer p.deinit();
    p.in_room = true;
    const a = p.w.a();
    const io = p.w.fixed.io();
    for (0..Pair.last_step + 1) |n| {
        const m = p.side(Pair.actor(n));
        while (try p.next(m)) |e| {
            const own = std.mem.eql(u8, json.string(e, "sender").?, m.user_id);
            if (n != 0 and !own and json.get(json.get(e, "content").?, "m.relates_to") != null) {
                const before = m.generation;
                for ([_]struct { []const []const u8, ?Value }{
                    .{ &.{"sender"}, .{ .string = "@carol:example.org" } },
                    .{ &.{"sender"}, .{ .string = "bob" } },
                    .{ &.{"event_id"}, null },
                    .{ &.{"type"}, .{ .string = "m.key.verification.other" } },
                    .{ &.{"type"}, .{ .string = "m.reaction" } },
                    .{ &.{ "content", "m.relates_to" }, null },
                    .{ &.{ "content", "m.relates_to", "rel_type" }, .{ .string = "m.thread" } },
                    .{ &.{ "content", "m.relates_to", "event_id" }, .{ .string = "$other" } },
                    .{ &.{ "content", "m.relates_to", "event_id" }, null },
                }) |c| try testing.expectEqual(null, try m.receiveRoomVerification(a, io, t0, room, try set(a, e, c[0], c[1])));
                try testing.expectEqual(null, try m.receiveRoomVerification(a, io, t0, "!other:example.org", e));
                try testing.expectEqual(before, m.generation);
            }
            _ = try m.receiveRoomVerification(a, io, t0, room, e);
        }
        // Everything once more, from the first event on.
        const so_far = p.w.server.timeline.items;
        if (n != 0) {
            const was = try p.stored(Pair.actor(n));
            for (so_far) |e| _ = try m.receiveRoomVerification(a, io, t0, room, e);
            try testing.expectEqualDeep(was, try p.stored(Pair.actor(n)));
            try testing.expectEqual(1, (try m.verifications(a)).len);
        }
        try p.step(n);
    }
    for ([_]u1{ 0, 1 }) |role| try testing.expectEqual(Verification.State{ .done = .{ .device = true, .user = .signed } }, try p.state(role));
}

test "more events than a verification has" {
    var p: Pair = undefined;
    try p.init(flow.of_bob[0], flow.of_bob[1], .private);
    defer p.deinit();
    p.in_room = true;
    const a = p.w.a();
    try p.run(3);
    const start = try set(a, p.w.server.timeline.items[2], &.{"sender"}, .{ .string = bob });
    const theirs = try set(a, start, &.{ "content", "from_device" }, .{ .string = "BOBDEVICE" });
    // Our own start counts, so his changes nothing; 15 of them, after his `ready`.
    for (0..16) |i| {
        const v = (try p.w.m.receiveRoomVerification(a, p.w.fixed.io(), t0, room, try set(a, theirs, &.{"event_id"}, .{ .string = try a.print("$more{d}", .{i}) }))).?;
        try testing.expect(if (i < 15) v.state == .exchanging else v.state == .cancelled);
    }
    try p.expectCancelled(0, code.unexpected_message, true);
}

test "our request in a room" {
    var r: Reader = undefined;
    try r.init();
    defer r.w.deinit();
    const a = r.w.a();
    const io = r.w.fixed.io();
    const m = &r.w.m;
    const long: [256]u8 = @splat('x');
    for ([_][]const u8{ "", "!", "room", try a.print("!{s}", .{long[0..255]}) }) |in|
        try testing.expectError(error.InvalidRoomId, m.requestRoomVerification(io, t0, in, bob));
    try testing.expectError(error.OwnUser, m.requestRoomVerification(io, t0, room, alice.user));
    try testing.expectError(error.UnknownDevice, m.requestRoomVerification(io, t0, room, "@carol:example.org"));

    const id = try m.requestRoomVerification(io, t0, room, bob);
    try testing.expectEqual(0, (try m.verifications(a)).len); // it has no name yet
    const q = (try r.w.outgoing(t0))[0];
    try testing.expectEqualStrings(&id, &q.id);
    try testing.expectEqual(.PUT, q.method);
    try testing.expectEqualStrings(try a.print("/_matrix/client/v3/rooms/%21between%3Aexample.org/send/m.room.message/{s}", .{&id}), q.target);
    const secret = try q.encrypted(a, try json.build(a, .{ .algorithm = "x" }));
    try testing.expectEqualStrings(try a.print("/_matrix/client/v3/rooms/%21between%3Aexample.org/send/m.room.encrypted/{s}", .{&id}), secret.target);
    try testing.expectEqualStrings("m.room.encrypted", secret.room.?.event_type);
    try testing.expectEqualStrings(&id, &secret.id);
    try testing.expectEqualStrings("{\"algorithm\":\"x\"}", try json.text(a, secret.body));
    const content = q.body;
    try testing.expectEqualStrings(bob, json.string(content, "to").?);
    try testing.expectEqualStrings(alice.device, json.string(content, "from_device").?);

    // An answer without an event id is none: the request stays.
    for ([_]Value{ json.emptyObject(), try json.build(a, .{ .event_id = "" }), try json.build(a, .{ .event_id = @as([]const u8, &long) }), try json.build(a, .{ .event_id = 1 }), try json.build(a, .{ .event_id = @as([]const u8, "$\xff") }) }) |bad|
        try testing.expectError(error.MalformedResponse, m.completed(a, io, t0, &id, bad));
    try testing.expectEqualStrings(&id, &(try r.w.outgoing(t0))[0].id);
    try testing.expectEqual(0, try r.w.stored(.verifications));

    // The server shows the event before its answer comes. What is believed of it is its id.
    const echo = try json.build(a, .{ .type = "m.room.message", .sender = alice.user, .event_id = "$echo", .origin_server_ts = t0, .content = content });
    for ([_]struct { []const []const u8, ?Value }{
        .{ &.{ "content", "from_device" }, .{ .string = "SECOND" } },
        .{ &.{ "content", "from_device" }, null },
        .{ &.{ "content", "to" }, .{ .string = "@carol:example.org" } },
        .{ &.{ "content", "to" }, null },
    }) |c| try r.expectNothing(room, try set(a, echo, c[0], c[1]));
    try r.expectNothing("!other:example.org", echo);
    const v = (try r.give(room, try set(a, echo, &.{ "content", "methods" }, try json.strings(a, &.{"m.qr_code.scan.v1"})))).?;
    try testing.expectEqualDeep(Verification{ .user = bob, .device = null, .id = "$echo", .room = room, .we_asked = true, .state = .requested }, v);
    try testing.expectEqualDeep(v, (try r.give(room, echo)).?);
    try testing.expectEqualDeep(v, (try m.completed(a, io, t0, &id, try json.build(a, .{ .event_id = "$echo" }))).verification.?);
    try testing.expectEqual(1, (try m.verifications(a)).len);
    try r.expectNothing(room, try set(a, echo, &.{"event_id"}, .{ .string = "$later" })); // nothing waits any more
    const ready = try r.says(bob, "ready", "$ready", "$echo", try json.build(a, .{ .from_device = "D1", .methods = try json.strings(a, &.{"m.sas.v1"}) }));
    try testing.expect((try r.give(room, ready)).?.state.ready.sas);
    // An answer that names a verification somewhere else is wrong.
    const other = try m.requestRoomVerification(io, t0, "!other:example.org", bob);
    try testing.expectError(error.MalformedResponse, m.completed(a, io, t0, &other, try json.build(a, .{ .event_id = "$echo" })));

    // The server does not take it: it never was.
    try m.failed(&other, .retry);
    try testing.expectEqualStrings(&other, &(try r.w.outgoing(t0))[0].id);
    try m.failed(&other, .refused);
    try testing.expectEqual(0, (try r.w.outgoing(t0)).len);
    try r.expectNothing("!other:example.org", try set(a, echo, &.{"event_id"}, .{ .string = "$other" }));
    // Two at once, and the server takes only the later one, which it shows first.
    const refused = try m.requestRoomVerification(io, t0, "!other:example.org", bob);
    const later = try m.requestRoomVerification(io, t0, "!other:example.org", bob);
    try m.failed(&refused, .refused);
    try testing.expectEqualStrings("$shown", (try r.give("!other:example.org", try set(a, echo, &.{"event_id"}, .{ .string = "$shown" }))).?.id);
    try m.failed(&later, .refused);
    try m.cancelVerification(io, t0, bob, "$shown", .user);
    for (try r.w.outgoing(t0)) |o| try m.failed(&o.id, .refused);
    const known = (try m.verifications(a)).len;
    // Two at once: each gets its own, in any order.
    const two = [_]@import("request.zig").RequestId{ try m.requestRoomVerification(io, t0, room, bob), try m.requestRoomVerification(io, t0, room, bob) };
    for ([_]usize{ 1, 0 }, [_][]const u8{ "$second", "$first" }) |i, name|
        try testing.expectEqualStrings(name, (try m.completed(a, io, t0, &two[i], try json.build(a, .{ .event_id = name }))).verification.?.id);
    try testing.expectEqual(known + 2, (try m.verifications(a)).len);
    for (0..verification.max_per_user - 3) |_| _ = try m.requestVerification(io, t0, bob, null);
    try testing.expectError(error.TooManyVerifications, m.requestRoomVerification(io, t0, room, bob));
    _ = try m.requestRoomVerification(io, t0 + verification.lifetime_ms, room, bob); // they are over
}

test "our request in a room under two event ids" {
    var r: Reader = undefined;
    try r.init();
    defer r.w.deinit();
    const a = r.w.a();
    const io = r.w.fixed.io();
    const m = &r.w.m;
    for ([_]bool{ false, true }, [_][]const u8{ "$shown", "$gone" }) |ended, name| {
        const id = try m.requestRoomVerification(io, t0, room, bob);
        const q = for (try r.w.outgoing(t0)) |q| {
            if (std.mem.eql(u8, &q.id, &id)) break q;
        } else unreachable;
        const echo = try json.build(a, .{ .type = "m.room.message", .sender = alice.user, .event_id = name, .origin_server_ts = t0, .content = q.body });
        try testing.expectEqualStrings(name, (try r.give(room, echo)).?.id);
        try r.expectNothing(room, try set(a, echo, &.{"event_id"}, .{ .string = "$again" }));
        const still = for (try r.w.outgoing(t0)) |again| {
            if (std.mem.eql(u8, &again.id, &id)) break again;
        } else return error.Unexpected; // it goes out until it is answered
        try testing.expectEqualStrings(try json.text(a, q.body), try json.text(a, still.body));
        try testing.expectEqualStrings(q.target, still.target);
        // One request is one verification: the one that came first, also when it is over.
        if (ended) try m.cancelVerification(io, t0, bob, name, .user);
        const before = (try m.verifications(a)).len;
        const v = (try m.completed(a, io, t0, &id, try json.build(a, .{ .event_id = "$answered" }))).verification.?;
        try testing.expectEqualStrings(name, v.id);
        try testing.expectEqual(ended, v.state == .cancelled);
        try testing.expectEqual(before, (try m.verifications(a)).len);
    }
    // Long over and forgotten: it is not begun again.
    const id = try m.requestRoomVerification(io, t0, room, bob);
    const content = for (try r.w.outgoing(t0)) |q| {
        if (std.mem.eql(u8, &q.id, &id)) break q.body;
    } else unreachable;
    _ = (try r.give(room, try json.build(a, .{ .type = "m.room.message", .sender = alice.user, .event_id = "$old", .origin_server_ts = t0, .content = content }))).?;
    _ = try r.w.outgoing(t0 + verification.lifetime_ms);
    _ = try r.w.outgoing(t0 + 2 * verification.lifetime_ms);
    try testing.expectEqual(null, try m.verification(a, bob, "$old"));
    try testing.expectEqual(null, (try m.completed(a, io, t0 + 2 * verification.lifetime_ms, &id, try json.build(a, .{ .event_id = "$old" }))).verification);
}

test "our request in a room when the places are taken meanwhile" {
    const max = verification.max_per_user;
    const late = t0 + verification.lifetime_ms;
    for ([_]bool{ false, true }) |by_echo| for ([_]enum { open, one_over, too_late }{ .open, .one_over, .too_late }) |others| {
        var r: Reader = undefined;
        try r.init();
        defer r.w.deinit();
        const a = r.w.a();
        const io = r.w.fixed.io();
        const m = &r.w.m;
        const now: i64 = if (others == .too_late) late else t0;
        // Two wait: what the answer to the first takes away is not the mark of the second.
        const first = try m.requestRoomVerification(io, t0, room, bob);
        const id = try m.requestRoomVerification(io, t0, room, bob);
        const content = for (try r.w.outgoing(t0)) |q| {
            if (std.mem.eql(u8, &q.id, &id)) break q.body;
        } else unreachable;
        _ = try m.completed(a, io, t0, &first, try json.build(a, .{ .event_id = "$first" }));
        for (1..max) |_| _ = try m.requestVerification(io, t0, bob, null);
        if (others == .one_over) try m.cancelVerification(io, t0, bob, "$first", .user);

        if (by_echo) {
            const v = try m.receiveRoomVerification(a, io, now, room, try json.build(a, .{ .type = "m.room.message", .sender = alice.user, .event_id = "$new", .content = content }));
            try testing.expectEqual(others != .open, v != null);
        }
        const v = (try m.completed(a, io, now, &id, try json.build(a, .{ .event_id = "$new" }))).verification.?;
        try testing.expect(v.state == .requested);
        // Our user asked when there was room, so this one gets its place in any case.
        try testing.expectEqual(if (others == .open) max + 1 else @as(usize, max), (try m.verifications(a)).len);
    };
}

test "a device that is not known answers in a room" {
    var r: Reader = undefined;
    try r.init();
    defer r.w.deinit();
    const a = r.w.a();
    const io = r.w.fixed.io();
    for ([_][]const u8{ "D9", "", "D9" }, [_][]const u8{ code.key_mismatch, code.invalid_message, code.key_mismatch }, 0..) |device, why, i| {
        if (i == 2) try r.w.sync(&.{}, &.{bob}); // we share no room any more
        _ = try r.w.m.requestRoomVerification(io, t0, room, bob);
        try r.w.pumpAll();
        const v = for (try r.w.m.verifications(a)) |x| {
            if (x.state == .requested) break x;
        } else unreachable;
        const c = (try r.give(room, try r.says(bob, "ready", "$r", v.id, try json.build(a, .{ .from_device = device, .methods = try json.strings(a, &.{"m.sas.v1"}) })))).?.state.cancelled;
        try testing.expectEqualStrings(why, c.code);
        try testing.expect(c.by_us);
        const sent = try r.w.outgoing(t0);
        var asked = false;
        for (sent) |q| asked = asked or q.kind == .keys_query;
        // The next try may find the device.
        try testing.expectEqual(i == 0, asked);
        try r.w.pumpAll();
    }
}

test "a verification in a room ends in time" {
    var p: Pair = undefined;
    try p.init(flow.of_bob[0], flow.of_bob[1], .private);
    defer p.deinit();
    p.in_room = true;
    const a = p.w.a();
    const io = p.w.fixed.io();
    try p.run(2);
    const late = t0 + verification.lifetime_ms;
    for ([_]u1{ 0, 1 }) |role| {
        const m = p.side(role);
        const before = p.w.server.timeline.items.len;
        _ = try harness.pump(&p.w.server, m, io, late - 1);
        try testing.expectEqual(before, p.w.server.timeline.items.len);
        // One message for all, and only one.
        for (0..2) |_| _ = try harness.pump(&p.w.server, m, io, late);
        try testing.expectEqual(before + 1, p.w.server.timeline.items.len);
        const e = p.w.server.timeline.items[before];
        try testing.expectEqualStrings("m.key.verification.cancel", json.string(e, "type").?);
        const c = json.get(e, "content").?;
        try testing.expectEqualStrings(code.timeout, json.string(c, "code").?);
        try testing.expectEqualStrings(p.id, json.string(json.get(c, "m.relates_to").?, "event_id").?);
        try testing.expectEqual(null, json.get(c, "transaction_id"));
        try p.expectCancelled(role, code.timeout, true);
    }
    // Also when the request itself is read again.
    try p.run(2);
    const request_event = for (p.w.server.timeline.items) |e| {
        if (std.mem.eql(u8, json.string(e, "event_id").?, p.id)) break e;
    } else unreachable;
    const over = (try p.side(1).receiveRoomVerification(a, io, late, room, request_event)).?;
    try testing.expectEqualStrings(code.timeout, over.state.cancelled.code);
    try p.side(0).cancelVerification(io, t0, bob, p.id, .user);
    for ([_]u1{ 0, 1 }) |role| try p.pump(p.side(role));
    for ([_]u1{ 0, 1 }) |role| _ = try p.sync(p.side(role));
    // Also when a message is what comes next, and then it is forgotten.
    try p.run(2);
    _ = try p.sync(&p.w.m);
    const says = try json.build(a, .{ .type = "m.key.verification.key", .sender = bob, .event_id = "$key", .content = .{
        .key = "x",
        .@"m.relates_to" = .{ .rel_type = "m.reference", .event_id = p.id },
    } });
    const v = (try p.w.m.receiveRoomVerification(a, io, late, room, says)).?;
    try testing.expectEqualStrings(code.timeout, v.state.cancelled.code);
    try testing.expectEqual(null, try p.w.m.receiveRoomVerification(a, io, late + verification.lifetime_ms, room, says));
    try testing.expectEqual(null, try p.w.m.verification(a, bob, p.id));
    // A question nobody answered goes without a word.
    try p.run(1);
    const m = p.side(1);
    _ = try p.sync(m);
    try testing.expect(try p.state(1) == .asked);
    const before = p.w.server.timeline.items.len;
    _ = try harness.pump(&p.w.server, m, io, t0 + verification.prompt_ms);
    try testing.expectEqual(null, try m.verification(a, alice.user, p.id));
    try testing.expectEqual(before, p.w.server.timeline.items.len);
    // Another device of his user has answered by then.
    try testing.expectEqual(null, try m.receiveRoomVerification(a, io, t0, room, try json.build(a, .{
        .type = "m.key.verification.ready",
        .sender = bob,
        .event_id = "$late",
        .content = .{ .from_device = "OTHER", .@"m.relates_to" = .{ .rel_type = "m.reference", .event_id = p.id } },
    })));

    // The same request, read again in the moment its question ends, is a new question.
    const asking = p.w.server.timeline.items[before - 1];
    for ([_]i64{ t0 + verification.prompt_ms, t0 + 2 * verification.prompt_ms }) |now|
        try testing.expect((try m.receiveRoomVerification(a, io, now, room, asking)).?.state == .asked);
    try m.acceptVerification(io, t0 + 2 * verification.prompt_ms, alice.user, p.id);
}

test "a stored verification without the other device" {
    for ([_]bool{ false, true }) |in_room| {
        var p: Pair = undefined;
        try p.init(flow.of_bob[0], flow.of_bob[1], .private);
        defer p.deinit();
        p.in_room = in_room;
        try p.run(2);
        _ = try p.sync(&p.w.m);
        var r = try p.stored(0);
        try testing.expectEqual(.ready, r.stage);
        r.devices = &.{};
        for ([_]@TypeOf(r.stage){ r.stage, .requested, .cancelled }) |stage| for ([_]bool{ true, false }) |we_asked| {
            r.stage = stage;
            r.we_asked = we_asked;
            {
                var t: txn.Txn = undefined;
                t.begin(&p.w.m);
                defer t.end();
                try t.put(.verifications, try t.key(&.{ bob, p.id }), r);
                try t.commit(.durable);
            }
            // Our question to a room is the one that may stay without an answer.
            if (in_room and we_asked and stage != .ready) {
                try testing.expectEqual(null, (try p.w.m.verification(p.w.a(), bob, p.id)).?.device);
                continue;
            }
            try testing.expectError(error.CorruptStore, p.w.m.verification(p.w.a(), bob, p.id));
            try testing.expectError(error.CorruptStore, p.w.m.startSas(p.w.fixed.io(), t0, bob, p.id));
        };
    }
}

test "questions of strangers in a room make way for two others at once" {
    var r: Reader = undefined;
    try r.init();
    defer r.w.deinit();
    const a = r.w.a();
    for (0..verification.max_with_others) |i| {
        const id = try a.print("$ask{d}", .{i});
        const e = try set(a, try r.asks(id), &.{"sender"}, .{ .string = try a.print("@u{d}:example.org", .{i}) });
        try testing.expect((try r.give(room, e)).?.state == .asked);
    }
    try r.w.sync(&.{}, &.{});
    const before = try r.w.stored(.meta);
    const two = [_]Value{ try flow.request(a, bob, "D1", "a", t0), try flow.request(a, bob, "D2", "b", t0) };
    const got = try r.w.m.receiveSync(a, r.w.fixed.io(), t0, .{ .to_device = &two, .next_batch = "s" });
    for (got.to_device) |e| try testing.expect(e.verification.state == .asked);
    try testing.expectEqual(verification.max_with_others, try r.w.stored(.verifications));
    try testing.expectEqual(before - 2, try r.w.stored(.meta)); // nothing is left of their questions
}

test "a stored verification that lacks what its step needs" {
    const Field = enum { none, ephemeral, shared, vouched, vouched_master, keys, own, master, device, devices };
    for ([_][2][]const u8{ flow.of_bob, flow.of_alice }) |other| {
        var p: Pair = undefined;
        try p.init(other[0], other[1], .public);
        defer p.deinit();
        p.useCodes();
        try p.run(2);
        const m = &p.w.m;
        _ = try p.sync(m);
        const a = p.w.a();
        const io = p.w.fixed.io();

        // A record that has everything.
        const key: [32]u8 = @splat(9);
        var full = try p.stored(0);
        full.keys = .{ .device = key, .master = key, .own = key, .own_verified = true };
        full.ephemeral = .{ .secret = key, .public = key };
        full.shared = .{ .prk = key, .ours = key, .theirs = key };
        full.vouched = .{ .device = true, .master = true, .other_master = false };
        full.code_secret = @splat(7);
        full.start = "{}";
        full.commitment = "AAAA";
        full.methods = .{ .sas = true, .show_code = true, .scan_code = true };
        const two = [_][]const u8{ other[1], "OTHER" };
        full.devices = two[0..1];
        const name = try store.join(a, &.{ other[0], p.id });
        const screen = try (matrix_sas.QrPayload{ .mode = if (other[0].ptr == alice.user.ptr) .self_trusted else .other_user, .flow_id = p.id, .first_key = key, .second_key = key, .secret = "12345678" }).encode(try a.alloc(u8, 256));

        for (std.enums.values(@TypeOf(full.stage))) |stage| for (std.enums.values(Field)) |gone| {
            var r = full;
            r.stage = stage;
            switch (gone) {
                .none => {},
                .ephemeral => r.ephemeral = null,
                .shared => r.shared = null,
                .vouched => r.vouched = null,
                .vouched_master => r.vouched.?.master = false,
                .keys => r.keys = null,
                .own => r.keys.?.own = null,
                .master => r.keys.?.master = null,
                .device => r.devices = &.{},
                .devices => r.devices = &two,
            }
            const needs = switch (stage) {
                .requested, .done, .cancelled => gone == .device,
                .asked => gone == .device or gone == .devices,
                .ready, .started => switch (gone) {
                    .keys, .own, .master, .device, .devices => true,
                    else => false,
                },
                .accepted, .key_sent => switch (gone) {
                    .keys, .own, .master, .device, .devices, .ephemeral => true,
                    else => false,
                },
                .compare, .confirmed => switch (gone) {
                    .keys, .own, .master, .device, .devices, .shared => true,
                    else => false,
                },
                .confirm_scan, .scanned => switch (gone) {
                    .keys, .own, .master, .device, .devices, .vouched => true,
                    else => false,
                },
            };
            errdefer std.debug.print("{t} without {t}\n", .{ stage, gone });
            const bytes = try record.encode(a, r);
            const text = [_]Value{ .null, .{ .string = "x" } };
            const calls = 8 + 8 * text.len;
            for (0..calls) |n| {
                // Whatever the call before did to it.
                try p.w.memory.store().commit(.{ .table = .meta, .key = "absent", .value = null }, &.{.{ .table = .verifications, .key = name, .value = bytes }}, .durable);
                const result: anyerror!void = switch (n) {
                    0 => if (m.verification(a, other[0], p.id)) |_| {} else |err| err,
                    1 => if (m.verifications(a)) |_| {} else |err| err,
                    2 => m.acceptVerification(io, t0, other[0], p.id),
                    3 => m.startSas(io, t0, other[0], p.id),
                    4 => m.confirmVerification(io, t0, other[0], p.id),
                    5 => m.cancelVerification(io, t0, other[0], p.id, .user),
                    6 => if (m.verificationCode(a, io, t0, other[0], p.id)) |_| {} else |err| err,
                    7 => m.scanVerificationCode(io, t0, other[0], p.id, screen),
                    else => blk: {
                        const kinds = [_][]const u8{ "request", "ready", "start", "accept", "key", "mac", "done", "cancel" };
                        const any = text[(n - 8) % text.len];
                        break :blk if (m.receiveSync(a, io, t0, .{ .next_batch = "s", .to_device = &.{try json.build(a, .{
                            .type = try a.print("m.key.verification.{s}", .{kinds[(n - 8) / text.len]}),
                            .sender = other[0],
                            .content = .{
                                .transaction_id = p.id,
                                .from_device = other[1],
                                .timestamp = t0,
                                .method = any,
                                .key = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo",
                                .commitment = any,
                                .secret = any,
                                .mac = .{ .x = any },
                                .keys = any,
                                .code = any,
                            },
                        })} })) |_| {} else |err| err;
                    },
                };
                if (needs) try testing.expectError(error.CorruptStore, result) else result catch |err| if (err == error.CorruptStore) return err;
            }
        };
    }
}
