// SPDX-License-Identifier: MIT

//! Verification by emoji: with matrix-sdk-crypto in every role, with keys that
//! change under it, with a side that does not keep to the order, and across
//! restarts. By QR code: `verification_code_test.zig`; what is special in a room:
//! `verification_room_test.zig`.

const std = @import("std");
const matrix_json = @import("matrix-json");
const matrix_sas = @import("matrix-sas");
const harness = @import("harness.zig");
const json = @import("json.zig");
const record = @import("record.zig");
const machine = @import("machine.zig");
const room_test = @import("room_test.zig");
const store = @import("store.zig");
const verification = @import("verification.zig");
const verification_code = @import("verification_code_test.zig");

const testing = std.testing;
const Value = std.json.Value;
const Verification = machine.Verification;
const World = harness.World;
const Other = harness.Other;
const Person = harness.Person;
const set = room_test.set;
const alice = harness.alice;
const bob = "@bob:example.org";
const t0 = harness.t0;

fn seeds(person: Person) machine.CrossSigningKeys {
    return .{ .master = @splat(person.keys), .self_signing = @splat(person.keys + 1), .user_signing = @splat(person.keys + 2) };
}

/// What `m` gets from the server, as verifications.
pub fn read(w: *World, m: *machine.Machine, now_ms: i64) ![]const Verification {
    const events = try w.server.take(m.user_id, m.device_id);
    var out: std.ArrayList(Verification) = .empty;
    for ((try m.receiveSync(w.a(), w.fixed.io(), now_ms, .{ .to_device = events, .next_batch = "s" })).to_device) |e| switch (e) {
        .verification => |v| try out.append(w.a(), v),
        .plaintext, .request, .secret, .room_key => {},
        .ignored => |i| if (i.why != .unknown_verification) return error.Unexpected, // one that gave its place to newer ones
        else => return error.Unexpected,
    };
    return out.items;
}

/// We hear that the keys of `user` changed.
pub fn listed(w: *World, user: []const u8, now_ms: i64) !void {
    try w.sync(&.{user}, &.{});
    try w.pumpAt(now_ms);
}

pub fn one(w: *World, m: *machine.Machine, now_ms: i64) !Verification {
    const all = try read(w, m, now_ms);
    try testing.expectEqual(1, all.len);
    return all[0];
}

/// The verification of the SDK under test with `user`.
pub const Theirs = struct {
    c: harness.Sdk,
    user: []const u8,
    id: []const u8,

    pub fn act(t: Theirs, what: []const u8) !void {
        return t.actWith(what, null, null);
    }

    pub fn actWith(t: Theirs, what: []const u8, methods: ?Value, code: ?[]const u8) !void {
        const p = t.c.p;
        for ((try p.call(.{ .op = "verification", .m = t.c.m, .user = t.user, .id = t.id, .act = what, .methods = methods, .code = code })).array.items) |r| {
            if (json.string(r, "id") != null) try t.c.send(r) else _ = try t.c.s.answer(t.c.user, t.c.device, json.string(r, "kind").?, json.get(r, "body").?);
        }
    }

    pub fn state(t: Theirs) !Value {
        return t.c.p.call(.{ .op = "verification_state", .m = t.c.m, .user = t.user, .id = t.id });
    }

    /// Whether it counts this as finished, by emoji or with a code.
    pub fn done(t: Theirs) !bool {
        const s = try t.state();
        if (json.string(s, "qr")) |qr| return std.mem.eql(u8, qr, "done");
        return json.get(s, "done").?.bool;
    }

    pub fn expectSame(t: Theirs, ours: Verification) !void {
        const s = try t.state();
        const short = ours.state.compare;
        for (short.emoji.?, json.get(s, "emoji").?.array.items) |e, i|
            try testing.expectEqualStrings(matrix_sas.emoji.table[@intCast(i.integer)].description, e.description);
        for (short.decimals.?, json.get(s, "decimals").?.array.items) |d, i| try testing.expectEqual(i.integer, d);
    }
};

test "matrix-sdk-crypto's new device is verified by us, and our new device by it" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    var peer: harness.Peer = try .init(a, "sas_own", @embedFile("testdata/sas_own.jsonl"));
    const now = try peer.now();
    try w.m.bootstrapCrossSigning(io, .missing);
    try w.pumpAll();
    const second: harness.Sdk = try .gossiping(&peer, &w.server, "second", alice.user, "SDKDEVICE");
    _ = try second.sync(&.{alice.user});
    _ = try second.pump();
    _ = try w.refresh(alice.user);

    // It asks, we accept, it starts.
    const asked = try peer.call(.{ .op = "request_verification", .m = "second", .user = alice.user });
    try second.send(json.get(asked, "request").?);
    const id = json.string(asked, "id").?;
    const it: Theirs = .{ .c = second, .user = alice.user, .id = id };
    var v = try one(&w, &w.m, now);
    try testing.expectEqualDeep(Verification{
        .user = alice.user,
        .device = "SDKDEVICE",
        .id = id,
        .room = null,
        .we_asked = false,
        .state = .{ .asked = .{ .device_known = true, .methods = .{ .sas = true } } },
    }, v);
    try w.m.acceptVerification(io, now, alice.user, id);
    try w.pumpAt(now);
    _ = try second.sync(&.{});
    try it.act("start");
    try testing.expectEqual(.exchanging, (try one(&w, &w.m, now)).state);
    try w.pumpAt(now);
    _ = try second.sync(&.{});
    _ = try second.pump();
    v = try one(&w, &w.m, now);
    try w.pumpAt(now);
    _ = try second.sync(&.{});
    try it.expectSame(v);
    // Its user is the first to say yes: nothing of it counts until ours does.
    try it.act("confirm");
    try testing.expect((try one(&w, &w.m, now)).state == .compare);
    try testing.expect(!(try w.m.device(a, alice.user, "SDKDEVICE")).?.cross_signed);
    try w.m.confirmVerification(io, now, alice.user, id);
    try testing.expectEqual(Verification.State{ .done = .{ .device = true, .user = .not_vouched } }, (try w.m.verification(a, alice.user, id)).?.state);
    try w.pumpAt(now);
    _ = try second.sync(&.{alice.user});
    _ = try second.pump();
    try testing.expect(try it.done());
    const own = try peer.call(.{ .op = "identity", .m = "second", .user = alice.user });
    try testing.expect(json.get(own, "verified").?.bool);
    try listed(&w, alice.user, now);
    const d = (try w.m.device(a, alice.user, "SDKDEVICE")).?;
    try testing.expect(d.cross_signed);
    try testing.expectEqual(.verified, d.local_trust);
    // It asks for the secrets by itself, and gets them.
    _ = try read(&w, &w.m, now);
    try w.pumpAt(now);
    _ = try second.sync(&.{});
    try testing.expect((try peer.call(.{ .op = "export_cross_signing", .m = "second" })) != .null);

    // Now it has the private keys and verifies a new device of ours, which starts.
    var b: Other = undefined;
    try b.init(&w, alice.user, "NEW");
    defer b.deinit();
    _ = try second.sync(&.{alice.user});
    _ = try second.pump();
    const new = try b.m.requestVerification(io, now, alice.user, "SDKDEVICE");
    _ = try harness.pump(&w.server, &b.m, io, now);
    _ = try second.sync(&.{});
    const there: Theirs = .{ .c = second, .user = alice.user, .id = &new };
    try there.act("accept");
    try testing.expect((try one(&w, &b.m, now)).state.ready.sas);
    try b.m.startSas(io, now, alice.user, &new);
    _ = try harness.pump(&w.server, &b.m, io, now);
    _ = try second.sync(&.{});
    try there.act("accept_sas");
    try testing.expectEqual(.exchanging, (try one(&w, &b.m, now)).state);
    _ = try harness.pump(&w.server, &b.m, io, now);
    _ = try second.sync(&.{});
    _ = try second.pump();
    v = try one(&w, &b.m, now);
    try there.expectSame(v);
    try b.m.confirmVerification(io, now, alice.user, &new);
    try testing.expectEqual(.confirmed, (try b.m.verification(a, alice.user, &new)).?.state);
    _ = try harness.pump(&w.server, &b.m, io, now);
    _ = try second.sync(&.{});
    try there.act("confirm");
    const last = try read(&w, &b.m, now);
    // Its `mac`, and its `done` that followed it.
    try testing.expectEqual(2, last.len);
    for (last) |l| try testing.expectEqual(Verification.State{ .done = .{ .device = true, .user = .verified } }, l.state);
    try testing.expect((try b.m.identity(alice.user)).?.verified);
    _ = try harness.pump(&w.server, &b.m, io, now);
    _ = try second.sync(&.{alice.user});
    _ = try second.pump();
    _ = try read(&w, &b.m, now);
    try testing.expect((try b.m.crossSigningStatus()).complete());
    try testing.expect(try there.done());
    try peer.finish();
}

test "matrix-sdk-crypto's user and ours verify each other, or do not" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    var peer: harness.Peer = try .init(a, "sas_user", @embedFile("testdata/sas_user.jsonl"));
    const now = try peer.now();
    try w.m.bootstrapCrossSigning(io, .missing);
    try w.pumpAll();
    const friend: harness.Sdk = try .init(&peer, &w.server, "friend", bob, "BOBDEVICE");
    _ = try friend.pump();
    try friend.bootstrap();
    _ = try peer.call(.{ .op = "track", .m = "friend", .users = try json.strings(a, &.{ bob, alice.user }) });
    _ = try friend.pump();
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();

    const Case = enum { we_start, both_start, we_mismatch, it_mismatches, it_refuses, we_refuse };
    for (std.enums.values(Case)) |case| {
        const id: []const u8 = if (case != .we_refuse) blk: {
            const id = try w.m.requestVerification(io, now, bob, null);
            break :blk try a.dupe(u8, &id);
        } else blk: {
            const asked = try peer.call(.{ .op = "request_verification", .m = "friend", .user = alice.user, .device = alice.device });
            try friend.send(json.get(asked, "request").?);
            break :blk json.string(asked, "id").?;
        };
        const it: Theirs = .{ .c = friend, .user = alice.user, .id = id };
        if (case == .we_refuse) {
            try testing.expect((try one(&w, &w.m, now)).state.asked.methods.sas);
            try w.m.cancelVerification(io, now, bob, id, .user);
            try w.pumpAt(now);
            _ = try friend.sync(&.{});
            try harness.expectJson(a, "{\"code\":\"m.user\",\"by_us\":false}", json.get(try it.state(), "cancelled").?);
            continue;
        }
        try w.pumpAt(now);
        _ = try friend.sync(&.{});
        if (case == .it_refuses) {
            try it.act("cancel");
            const s = (try one(&w, &w.m, now)).state.cancelled;
            try testing.expectEqualStrings("m.user", s.code);
            try testing.expect(!s.by_us);
            continue;
        }
        try it.act("accept");
        try testing.expect((try one(&w, &w.m, now)).state.ready.sas);
        try w.m.startSas(io, now, bob, id);
        if (case == .both_start) try it.act("start");
        try w.pumpAt(now);
        _ = try friend.sync(&.{});
        // "@alice" is smaller than "@bob", so ours counts.
        try it.act("accept_sas");
        const all = try read(&w, &w.m, now);
        try testing.expectEqual(.exchanging, all[all.len - 1].state);
        try testing.expect(!json.get(try it.state(), "we_started").?.bool);
        try w.pumpAt(now);
        _ = try friend.sync(&.{});
        _ = try friend.pump();
        const v = try one(&w, &w.m, now);
        try it.expectSame(v);
        switch (case) {
            .we_mismatch => {
                try w.m.cancelVerification(io, now, bob, id, .mismatched_sas);
                try w.pumpAt(now);
                _ = try friend.sync(&.{});
                try harness.expectJson(a, "{\"code\":\"m.mismatched_sas\",\"by_us\":false}", json.get(try it.state(), "cancelled").?);
            },
            .it_mismatches => {
                try it.act("mismatch");
                const s = (try one(&w, &w.m, now)).state.cancelled;
                try testing.expectEqualStrings("m.mismatched_sas", s.code);
                try testing.expect(!s.by_us);
            },
            else => {
                try w.m.confirmVerification(io, now, bob, id);
                try w.pumpAt(now);
                _ = try friend.sync(&.{});
                try it.act("confirm");
                for (try read(&w, &w.m, now)) |l| try testing.expectEqual(Verification.State{ .done = .{ .device = true, .user = .signed } }, l.state);
                try w.pumpAt(now);
                _ = try friend.sync(&.{});
                try testing.expect(try it.done());
                _ = try friend.pump(); // its signature
                _ = try friend.sync(&.{alice.user});
                _ = try friend.pump();
                const them = try peer.call(.{ .op = "identity", .m = "friend", .user = alice.user });
                try testing.expect(json.get(them, "verified").?.bool);
                try listed(&w, bob, now);
                try testing.expect((try w.m.identity(bob)).?.verified);
                try testing.expect((try w.m.device(a, bob, "BOBDEVICE")).?.verified);
            },
        }
    }
    try peer.finish();
}

/// The event of `kind` that waits for `m` on the server.
pub fn waiting(w: *World, m: *const machine.Machine, kind: []const u8) !*Value {
    const list = w.server.inboxes.getPtr(try w.a().print("{s} {s}", .{ m.user_id, m.device_id })) orelse return error.NoSuchEvent;
    for (list.items) |*e| if (std.mem.eql(u8, json.string(e.*, "type").?, try w.a().print("m.key.verification.{s}", .{kind}))) return e;
    return error.NoSuchEvent;
}

/// Two of our machines that verify each other: alice's, whose own identity is
/// verified and which has its keys, and one of another user or of alice.
pub const Pair = struct {
    w: World,
    b: Other,
    /// Who asks and starts: 0 is alice's.
    asker: u1 = 0,
    id: []const u8 = "",
    /// In a room, whose events alice's machine and the other one have read so far.
    in_room: bool = false,
    read_to: [2]usize = .{ 0, 0 },
    /// Both can show and scan QR codes.
    codes: bool = false,
    /// The one that was shown last.
    code: []const u8 = "",

    pub const room = "!between:example.org";

    /// The cross-signing keys of the other user. A second device of alice has `.public` ones.
    pub const Keys = enum { none, public, private };

    pub fn init(p: *Pair, user: []const u8, device: []const u8, keys: Keys) !void {
        p.* = .{ .w = undefined, .b = undefined };
        const w = &p.w;
        try w.init();
        errdefer w.deinit();
        try p.b.init(w, user, device);
        errdefer p.b.deinit();
        const me = w.person(alice.user, 50);
        try me.publish();
        if (keys != .none and !std.mem.eql(u8, user, alice.user)) try w.person(user, 10).publish();
        for ([_]*machine.Machine{ &w.m, &p.b.m }) |m| {
            try m.trackUsers(&.{ alice.user, user });
            try p.hear(m, alice.user);
            try p.hear(m, user);
        }
        try w.m.importCrossSigning(w.fixed.io(), &seeds(me));
        if (keys == .private) try p.b.m.importCrossSigning(w.fixed.io(), &seeds(w.person(user, 10)));
        try p.pump(&w.m);
        try p.pump(&p.b.m);
        for ([_]*machine.Machine{ &w.m, &p.b.m }) |m| {
            try p.hear(m, alice.user);
            try p.hear(m, user);
        }
    }

    pub fn deinit(p: *Pair) void {
        p.b.deinit();
        p.w.deinit();
    }

    pub fn pump(p: *Pair, m: *machine.Machine) !void {
        _ = try harness.pump(&p.w.server, m, p.w.fixed.io(), t0);
    }

    /// Both programs end, and start again.
    pub fn restart(p: *Pair) !void {
        const io = p.w.fixed.io();
        const owner: machine.Owner = .{ .user = try p.w.a().dupe(u8, p.b.m.user_id), .device = try p.w.a().dupe(u8, p.b.m.device_id) };
        p.w.m.deinit();
        try p.w.m.open(testing.allocator, io, t0, p.w.memory.store(), alice);
        p.b.m.deinit();
        try p.b.m.open(testing.allocator, io, t0, p.b.memory.store(), owner);
        if (p.codes) p.useCodes();
    }

    pub fn useCodes(p: *Pair) void {
        p.codes = true;
        for ([_]*machine.Machine{ &p.w.m, &p.b.m }) |m| {
            m.shows_codes = true;
            m.scans_codes = true;
        }
    }

    /// What `m` has not read yet.
    pub fn sync(p: *Pair, m: *machine.Machine) ![]const Verification {
        if (!p.in_room) return read(&p.w, m, t0);
        var out: std.ArrayList(Verification) = .empty;
        while (try p.next(m)) |e| if (try m.receiveRoomVerification(p.w.a(), p.w.fixed.io(), t0, room, e)) |v| try out.append(p.w.a(), v);
        return out.items;
    }

    /// The next event in the room.
    pub fn next(p: *Pair, m: *const machine.Machine) !?Value {
        const to = &p.read_to[@intFromBool(m != &p.w.m)];
        const all = p.w.server.timeline.items;
        if (to.* == all.len) return null;
        defer to.* += 1;
        return all[to.*];
    }

    /// `m` asks for the keys of `user` again.
    pub fn hear(p: *Pair, m: *machine.Machine, user: []const u8) !void {
        _ = try m.receiveSync(p.w.a(), p.w.fixed.io(), t0, .{ .devices_changed = &.{user}, .next_batch = "s" });
        try p.pump(m);
    }

    /// The machine that asks (0) or is asked (1).
    pub fn side(p: *Pair, role: u1) *machine.Machine {
        return if (role == p.asker) &p.w.m else &p.b.m;
    }

    pub fn state(p: *Pair, role: u1) !Verification.State {
        return (try p.side(role).verification(p.w.a(), p.side(~role).user_id, p.id)).?.state;
    }

    /// What is stored of it.
    pub fn stored(p: *Pair, role: u1) !verification.Record {
        const m = p.side(role);
        const bytes = try m.store.get(p.w.a(), .verifications, try store.join(p.w.a(), &.{ p.side(~role).user_id, p.id }));
        return record.decode(verification.Record, p.w.a(), bytes.?);
    }

    pub const last_step = 10;

    /// Who acts in step `n`.
    pub fn actor(n: usize) u1 {
        return switch (n) {
            1, 3, 5, 8, 10 => 1,
            else => 0,
        };
    }

    /// What its user does in step `n`, after it has read what came.
    fn click(p: *Pair, n: usize) !void {
        const m = p.side(actor(n));
        const to = p.side(~actor(n));
        const io = p.w.fixed.io();
        switch (n) {
            0 => if (p.in_room) {
                _ = try m.requestRoomVerification(io, t0, room, to.user_id);
            } else {
                const id = try m.requestVerification(io, t0, to.user_id, to.device_id);
                p.id = try p.w.a().dupe(u8, &id);
            },
            1 => try m.acceptVerification(io, t0, to.user_id, p.id),
            2 => try m.startSas(io, t0, to.user_id, p.id),
            7, 8 => try m.confirmVerification(io, t0, to.user_id, p.id),
            else => {},
        }
    }

    pub fn step(p: *Pair, n: usize) !void {
        const m = p.side(actor(n));
        _ = try p.sync(m);
        try p.click(n);
        try p.pump(m);
        if (n == 0 and p.in_room) for (try m.verifications(p.w.a())) |v| {
            if (v.state == .requested) p.id = v.id;
        };
    }

    /// The steps before `n`.
    pub fn run(p: *Pair, n: usize) !void {
        for (0..n) |i| try p.step(i);
    }

    pub fn expectCancelled(p: *Pair, role: u1, code: []const u8, by_us: bool) !void {
        const s = try p.state(role);
        testing.expect(s == .cancelled) catch |err| {
            std.debug.print("{any}\n", .{s});
            return err;
        };
        try testing.expectEqualStrings(code, s.cancelled.code);
        try testing.expectEqual(by_us, s.cancelled.by_us);
        try p.expectNoSecrets(role);
    }

    pub fn expectNoSecrets(p: *Pair, role: u1) !void {
        const r = try p.stored(role);
        try testing.expect(r.ephemeral == null and r.shared == null and r.start.len == 0 and r.commitment.len == 0 and r.code_secret == null and r.keys == null and r.seen.len == 0);
    }

    /// Nobody goes on with it; nothing of it waits anywhere.
    pub fn drop(p: *Pair) !void {
        for ([_]u1{ 0, 1 }) |role| p.side(role).cancelVerification(p.w.fixed.io(), t0, p.side(~role).user_id, p.id, .user) catch |err| switch (err) {
            error.WrongState => {},
            else => return err,
        };
        for ([_]u1{ 0, 1 }) |role| try p.pump(p.side(role));
        for ([_]u1{ 0, 1 }) |role| _ = try p.sync(p.side(role));
    }

    /// Alice's user says yes to what changed meanwhile.
    fn expectKeyMismatch(p: *Pair) !void {
        try p.step(7);
        try p.expectCancelled(0, verification.code.key_mismatch, true);
        try p.expectNothingVerified(0);
    }

    /// `role` did not verify the other side's keys.
    pub fn expectNothingVerified(p: *Pair, role: u1) !void {
        const m = p.side(role);
        const a = p.w.a();
        const to = p.side(~role);
        for (try m.outgoing(a, p.w.fixed.io(), t0)) |r| try testing.expect(r.kind != .signatures_upload);
        if (try m.device(a, to.user_id, to.device_id)) |d| {
            try testing.expectEqual(.unset, d.local_trust);
            try testing.expect(!d.verified);
        }
        if (!std.mem.eql(u8, to.user_id, m.user_id)) try testing.expect(!(try m.identity(to.user_id)).?.verified);
    }
};

pub const of_bob: [2][]const u8 = .{ bob, "BOBDEVICE" };
pub const of_alice: [2][]const u8 = .{ alice.user, "SECOND" };

test "a verification goes on after a restart in every step, whoever asks" {
    for ([_][2][]const u8{ of_bob, of_bob, of_alice }, [_]bool{ false, true, false }) |other, in_room| for ([_]u1{ 0, 1 }) |asker| for ([_]bool{ false, true }) |restart| {
        var p: Pair = undefined;
        const same_user = std.mem.eql(u8, other[0], alice.user);
        try p.init(other[0], other[1], if (same_user) .public else .private);
        defer p.deinit();
        p.asker = asker;
        p.in_room = in_room;
        for (0..Pair.last_step + 1) |n| {
            try p.step(n);
            if (n == 6 or n == 7) {
                const x = try p.w.m.verification(p.w.a(), other[0], p.id);
                const y = try p.b.m.verification(p.w.a(), alice.user, p.id);
                if (n == 6) try testing.expectEqualDeep(x.?.state.compare, y.?.state.compare);
                for ([_]u1{ 0, 1 }) |role| try testing.expectEqual(null, (try p.stored(role)).ephemeral); // used up
            }
            if (restart) try p.restart();
        }
        for ([_]u1{ 0, 1 }) |role| {
            try p.expectNoSecrets(role);
            const own = p.side(role) == &p.w.m;
            const want: Verification.Verified.User = if (!same_user) .signed else if (own) .not_vouched else .verified;
            try testing.expectEqual(Verification.State{ .done = .{ .device = true, .user = want } }, try p.state(role));
        }
        try p.hear(&p.w.m, other[0]);
        try p.hear(&p.b.m, alice.user);
        try testing.expect((try p.w.m.device(p.w.a(), other[0], other[1])).?.verified);
        try testing.expect((try p.b.m.device(p.w.a(), alice.user, alice.device)).?.verified);
        try testing.expect((try p.w.m.identity(other[0])).?.verified);
        try testing.expect((try p.b.m.identity(alice.user)).?.verified);
        if (same_user) try testing.expect((try p.w.m.device(p.w.a(), other[0], other[1])).?.cross_signed);
    };
}

test "what a side without keys can do, and what it vouches for" {
    var p: Pair = undefined;
    try p.init(bob, "BOBDEVICE", .public);
    defer p.deinit();
    try p.run(Pair.last_step + 1);
    // Bob's device does not know its own identity to be right, and says nothing of it.
    try testing.expectEqual(Verification.State{ .done = .{ .device = true, .user = .not_vouched } }, try p.state(0));
    try testing.expectEqual(Verification.State{ .done = .{ .device = true, .user = .not_signed } }, try p.state(1));
    try testing.expectEqual(.verified, (try p.w.m.device(p.w.a(), bob, "BOBDEVICE")).?.local_trust);
    try testing.expect(!(try p.w.m.identity(bob)).?.verified);
    try testing.expect(!(try p.b.m.identity(alice.user)).?.verified);
}

test "keys that change while the users compare are not verified" {
    const Change = enum { device_gone, device_key, device_named_like_key, their_identity, our_reset };
    for ([_][2][]const u8{ of_bob, of_alice }) |other| for ([_]u1{ 0, 1 }) |asker| for ([_]u1{ 0, 1 }) |role| for (std.enums.values(Change)) |change| {
        const same_user = std.mem.eql(u8, other[0], alice.user);
        // From the step in which the keys are fixed to the one before its last.
        const first: usize, const end: usize = if (role == 0) .{ 2, Pair.last_step - 1 } else .{ 1, Pair.last_step - 2 };
        for (first..end) |n| {
            // Only alice's first device can make new keys for its user here.
            if (change == .our_reset and role != asker) continue;
            if (n != end - 1 and (n != first or asker != 0)) continue;
            var p: Pair = undefined;
            try p.init(other[0], other[1], if (same_user) .public else .private);
            defer p.deinit();
            p.asker = asker;
            const m = p.side(role);
            const to = p.side(~role);
            try p.run(n + 1);
            const there: harness.Person = p.w.person(to.user_id, if (std.mem.eql(u8, to.user_id, alice.user)) 50 else 10);
            switch (change) {
                .device_gone => there.removeDevice(to.device_id),
                .device_key => {
                    there.removeDevice(to.device_id);
                    try p.hear(m, to.user_id);
                    try there.device(to.device_id, 90, false);
                },
                .device_named_like_key => try there.device(&matrix_json.signing.encodeBase64(32, &there.master().public()), 91, false),
                .their_identity => try p.w.person(to.user_id, 70).publish(),
                .our_reset => try m.bootstrapCrossSigning(p.w.fixed.io(), .reset),
            }
            if (change == .our_reset) try p.pump(m);
            try p.hear(m, to.user_id);
            for (n + 1..Pair.last_step + 1) |i| p.step(i) catch |err| switch (err) {
                error.WrongState => {}, // a cancelled one
                else => return err,
            };
            errdefer std.debug.print("{s} {t} after step {d}, asker {d}, role {d}\n", .{ other[1], change, n, asker, role });
            try p.expectCancelled(role, verification.code.key_mismatch, true);
            if (change != .our_reset) try p.expectNothingVerified(role);
            if (change == .their_identity) try testing.expect(!(try m.identity(to.user_id)).?.verified);
            if (change == .our_reset) try testing.expect(!(try m.device(p.w.a(), to.user_id, to.device_id)).?.verified);
        }
    };
}

test "an identity that changes or appears ends the verification of a device too" {
    for ([_]Pair.Keys{ .none, .public }) |keys| for ([_]bool{ false, true }) |change| {
        var p: Pair = undefined;
        try p.init(bob, "BOBDEVICE", keys);
        defer p.deinit();
        try p.run(7);
        if (change) {
            try p.w.person(bob, 70).publish();
            try p.hear(&p.w.m, bob);
            try p.expectKeyMismatch();
        } else {
            for (7..Pair.last_step + 1) |n| try p.step(n);
            try testing.expectEqual(Verification.State{ .done = .{ .device = true, .user = .not_vouched } }, try p.state(0));
        }
    };
    // A device that is named like the identity, which does not vouch here.
    var p: Pair = undefined;
    try p.init(bob, "BOBDEVICE", .public);
    defer p.deinit();
    try p.run(7);
    const b = p.w.person(bob, 10);
    try b.device(&matrix_json.signing.encodeBase64(32, &b.master().public()), 91, false);
    try p.hear(&p.w.m, bob);
    try p.expectKeyMismatch();
}

test "a user without an identity says first that both show the same" {
    var p: Pair = undefined;
    try p.init(bob, "BOBDEVICE", .none);
    defer p.deinit();
    p.asker = 1;
    try p.run(8);
    _ = try p.sync(&p.w.m);
    // His device vouched, and there is no identity it could have vouched for.
    try testing.expect((try p.stored(1)).vouched != null);
    try testing.expect(try p.state(1) == .compare);
    for (8..Pair.last_step + 1) |n| try p.step(n);
    try testing.expectEqual(Verification.State{ .done = .{ .device = true, .user = .not_vouched } }, try p.state(1));
}

test "how long a reason may be" {
    for ([_]usize{ 255, 256 }) |len| {
        var p: Pair = undefined;
        try p.init(bob, "BOBDEVICE", .none);
        defer p.deinit();
        const a = p.w.a();
        const why = try a.alloc(u8, len);
        @memset(why, 'x');
        try p.run(2);
        try p.w.server.deliver(alice.user, alice.device, try json.build(a, .{ .sender = bob, .type = "m.key.verification.cancel", .content = .{ .transaction_id = p.id, .code = why } }));
        _ = try p.sync(&p.w.m);
        try p.expectCancelled(0, if (len == 255) why else verification.code.invalid_message, false);
    }
}

test "a side that vouches for its identity alone" {
    var p: Pair = undefined;
    try p.init(bob, "BOBDEVICE", .private);
    defer p.deinit();
    const a = p.w.a();
    try p.run(8);
    const it = (try p.stored(1)).shared.?;
    const shared: matrix_sas.Established = .{ .prk = it.prk, .our_public = it.ours, .their_public = it.theirs };
    const master = p.w.person(bob, 10).master();
    const content = try shared.macContent(a, &.{
        .starter = .{ .user_id = alice.user, .device_id = alice.device },
        .accepter = .{ .user_id = bob, .device_id = "BOBDEVICE" },
        .transaction_id = p.id,
        .we_are = .accepter,
    }, &.{.{ .id = try harness.keyName(a, &master), .public = master.public() }});
    const e = try json.build(a, .{ .sender = bob, .type = "m.key.verification.mac", .content = content });
    _ = try give(&p.w, t0, try set(a, e, &.{ "content", "transaction_id" }, .{ .string = p.id }));
    try testing.expectEqual(Verification.State{ .done = .{ .device = false, .user = .signed } }, try p.state(0));
    try testing.expectEqual(.unset, (try p.w.m.device(a, bob, "BOBDEVICE")).?.local_trust);
}

test "the other device says that the server shows a false identity" {
    const Named = enum { other_key, unknown_key, device, nothing };
    for ([_][2][]const u8{ of_bob, of_alice }) |other| for (std.enums.values(Named)) |named| {
        const same_user = std.mem.eql(u8, other[0], alice.user);
        if (same_user and named == .unknown_key) continue; // ours is always known
        var p: Pair = undefined;
        try p.init(other[0], other[1], if (named == .unknown_key) .none else .public);
        defer p.deinit();
        const a = p.w.a();
        try p.run(8);
        const it = (try p.stored(1)).shared.?;
        const shared: matrix_sas.Established = .{ .prk = it.prk, .our_public = it.ours, .their_public = it.theirs };
        const key = p.w.person(other[0], 80).master();
        const id = switch (named) {
            .other_key, .unknown_key => try harness.keyName(a, &key),
            .device => "ed25519:THIRDDEVICE",
            .nothing => "curve25519:THIRDDEVICE",
        };
        const content = try shared.macContent(a, &.{
            .starter = .{ .user_id = alice.user, .device_id = alice.device },
            .accepter = .{ .user_id = other[0], .device_id = other[1] },
            .transaction_id = p.id,
            .we_are = .accepter,
        }, &.{
            .{ .id = try a.print("ed25519:{s}", .{other[1]}), .public = p.b.m.account.ed25519Key() },
            .{ .id = id, .public = key.public() },
        });
        const e = try json.build(a, .{ .sender = other[0], .type = "m.key.verification.mac", .content = content });
        const got = try give(&p.w, t0, try set(a, e, &.{ "content", "transaction_id" }, .{ .string = p.id }));
        const want: Verification.State = .{ .done = .{ .device = true, .user = if (named == .other_key or named == .unknown_key) .other_identity else .not_vouched } };
        try testing.expectEqual(want, got.verification.state);
        try testing.expectEqual(want, try p.state(0));
        if (!same_user) if (try p.w.m.identity(bob)) |i| try testing.expect(!i.verified);
    };
}

test "a device whose id looks like a key is not an identity" {
    var p: Pair = undefined;
    try p.init(bob, &matrix_json.signing.encodeBase64(32, &harness.Key.init(80).public()), .public);
    defer p.deinit();
    try p.run(Pair.last_step + 1);
    try testing.expectEqual(Verification.State{ .done = .{ .device = true, .user = .not_vouched } }, try p.state(0));
}

test "a call that is refused ends what is too late all the same" {
    const late = t0 + verification.lifetime_ms;
    for (0..2) |i| {
        var p: Pair = undefined;
        try p.init(bob, "BOBDEVICE", .public);
        defer p.deinit();
        const a = p.w.a();
        const io = p.w.fixed.io();
        try p.run(4);
        if (i == 0) {
            try testing.expectError(error.UnknownVerification, p.w.m.confirmVerification(io, late, bob, "other"));
        } else try testing.expectError(error.UnknownDevice, p.w.m.requestVerification(io, late, bob, "other"));
        try p.expectCancelled(0, verification.code.timeout, true);
        var told: usize = 0;
        for (try p.w.m.outgoing(a, io, late)) |r| told += @intFromBool(std.mem.find(u8, r.target, "/m.key.verification.cancel/") != null);
        try testing.expectEqual(1, told);
    }
}

test "a new device asks for the secrets once more when it is verified" {
    var p: Pair = undefined;
    try p.init(alice.user, "SECOND", .public);
    defer p.deinit();
    try p.b.m.requestMissingSecrets(p.w.fixed.io(), t0, false);
    try p.pump(&p.b.m);
    try p.run(8);
    _ = try read(&p.w, &p.b.m, t0);
    try p.b.m.confirmVerification(p.w.fixed.io(), t0, alice.user, p.id);
    var asks: usize = 0;
    for (try p.b.m.outgoing(p.w.a(), p.w.fixed.io(), t0)) |r| if (std.mem.find(u8, r.target, "/m.secret.request/") != null) {
        const c = json.object(r.body, "messages").?.object.get(alice.user).?.object.get("*").?;
        if (std.mem.eql(u8, json.string(c, "action").?, "request")) asks += 1;
    };
    try testing.expectEqual(4, asks);
}

test "both start" {
    for ([_][2][]const u8{ .{ bob, "A" }, of_alice }) |other| for ([_]?[2][]const u8{ null, .{ "method", "m.reciprocate.v1" }, .{ "from_device", "OTHER" } }) |change| {
        var p: Pair = undefined;
        try p.init(other[0], other[1], if (std.mem.eql(u8, other[0], bob)) .private else .public);
        defer p.deinit();
        const a = &p.w.m;
        const b = &p.b.m;
        try p.run(2);
        _ = try read(&p.w, a, t0);
        try a.startSas(p.w.fixed.io(), t0, b.user_id, p.id);
        try b.startSas(p.w.fixed.io(), t0, a.user_id, p.id);
        try p.pump(a);
        try p.pump(b);
        if (change) |c| {
            const e = try waiting(&p.w, a, "start");
            e.* = try set(p.w.a(), e.*, &.{ "content", c[0] }, .{ .string = c[1] });
            _ = try read(&p.w, a, t0);
            try p.expectCancelled(0, verification.code.unexpected_message, true);
            continue;
        }
        // "@alice" is smaller than "@bob", "ALICEDEVICE" than "SECOND": that start counts, the other is dropped.
        try testing.expectEqual(.exchanging, (try one(&p.w, a, t0)).state);
        try testing.expect((try p.stored(0)).we_started);
        for (3..Pair.last_step + 1) |n| try p.step(n);
        for ([_]u1{ 0, 1 }) |role| try testing.expect(try p.state(role) == .done);
    };
}

/// Every kind of message, as one valid run of `p` had them.
pub const Messages = struct {
    list: [kinds.len]Value,

    pub const kinds = [_][]const u8{ "request", "ready", "start", "accept", "key", "mac", "done" };

    /// Those that `m` gets, or would get in the other role.
    pub fn collect(p: *Pair) !Messages {
        var out: Messages = undefined;
        for (0..Pair.last_step) |n| {
            try p.step(n);
            for (kinds, &out.list) |kind, *v| for ([_]*machine.Machine{ &p.w.m, &p.b.m }) |m| {
                v.* = (waiting(&p.w, m, kind) catch continue).*;
            };
        }
        _ = try p.step(Pair.last_step);
        return out;
    }
};

test "a message out of its turn ends the verification" {
    var p: Pair = undefined;
    try p.init(bob, "BOBDEVICE", .private);
    defer p.deinit();
    const a = p.w.a();
    const messages = try Messages.collect(&p);
    // After step `n`, `role` is at a point where only `allowed` may come.
    const Point = struct { n: usize, role: u1, allowed: []const []const u8 };
    for ([_]Point{
        .{ .n = 0, .role = 0, .allowed = &.{ "ready", "request" } },
        .{ .n = 2, .role = 0, .allowed = &.{ "accept", "start", "request" } },
        .{ .n = 1, .role = 1, .allowed = &.{ "start", "request" } },
        .{ .n = 3, .role = 1, .allowed = &.{ "key", "request" } },
        .{ .n = 4, .role = 0, .allowed = &.{ "key", "request" } },
        .{ .n = 6, .role = 0, .allowed = &.{ "mac", "request" } },
        .{ .n = 7, .role = 0, .allowed = &.{ "mac", "request" } },
    }) |point| for (Messages.kinds, messages.list) |kind, message| for (point.allowed) |x| {
        if (std.mem.eql(u8, x, kind)) break;
    } else {
        errdefer std.debug.print("{s} after step {d}\n", .{ kind, point.n });
        try p.run(point.n + 1);
        const m = p.side(point.role);
        const to = p.side(~point.role);
        _ = try p.w.server.take(m.user_id, m.device_id);
        var e = try set(a, message, &.{ "content", "transaction_id" }, .{ .string = p.id });
        e = try set(a, e, &.{"sender"}, .{ .string = to.user_id });
        if (json.get(json.get(e, "content").?, "from_device") != null) e = try set(a, e, &.{ "content", "from_device" }, .{ .string = to.device_id });
        try p.w.server.deliver(m.user_id, m.device_id, e);
        const got = (try one(&p.w, m, t0)).state.cancelled;
        try testing.expectEqualStrings("m.unexpected_message", got.code);
        try testing.expect(got.by_us);
        try p.pump(m);
        _ = try read(&p.w, to, t0);
        try p.expectCancelled(~point.role, "m.unexpected_message", false);
        // What comes after the end changes nothing and is not answered.
        try p.w.server.deliver(m.user_id, m.device_id, e);
        try testing.expect((try one(&p.w, m, t0)).state == .cancelled);
        try testing.expectEqual(0, (try m.outgoing(a, p.w.fixed.io(), t0)).len);
        try p.drop();
    };
    // A second `mac` while our user still compares.
    try p.run(8);
    const mac = (try waiting(&p.w, &p.b.m, "mac")).*;
    try p.w.server.deliver(bob, "BOBDEVICE", mac);
    _ = try read(&p.w, &p.b.m, t0);
    try p.expectCancelled(1, "m.unexpected_message", true);
    try p.drop();
    // Asked, and not accepted yet.
    for (Messages.kinds[1..], messages.list[1..]) |kind, message| {
        errdefer std.debug.print("{s} while asked\n", .{kind});
        try p.run(1);
        _ = try read(&p.w, p.side(1), t0);
        var e = try set(a, message, &.{ "content", "transaction_id" }, .{ .string = p.id });
        if (json.get(json.get(e, "content").?, "from_device") != null) e = try set(a, e, &.{ "content", "from_device" }, .{ .string = alice.device });
        try p.w.server.deliver(bob, "BOBDEVICE", try set(a, e, &.{"sender"}, .{ .string = alice.user }));
        _ = try read(&p.w, p.side(1), t0);
        try p.expectCancelled(1, "m.unexpected_message", true);
        try p.drop();
    }
}

test "messages that are changed on the way" {
    var p: Pair = undefined;
    try p.init(bob, "BOBDEVICE", .private);
    defer p.deinit();
    const a = p.w.a();
    const c = verification.code;
    const zero: [32]u8 = @splat(0);
    const point: [32]u8 = std.crypto.dh.X25519.recoverPublicKey(@splat(7));
    const b64 = matrix_json.signing.encodeBase64;
    const text = struct {
        fn f(s: []const u8) ?Value {
            return .{ .string = s };
        }
    }.f;
    const none = try json.strings(a, &.{});
    const others = try json.strings(a, &.{"x"});
    const Case = struct { usize, []const u8, []const []const u8, ?Value, []const u8 };
    // The message `kind` that step `n` made, with one member changed.
    for ([_]Case{
        .{ 1, "ready", &.{"from_device"}, null, c.invalid_message },
        .{ 1, "ready", &.{"methods"}, others, c.unknown_method },
        .{ 1, "ready", &.{"methods"}, null, c.unknown_method },
        .{ 2, "start", &.{"from_device"}, null, c.invalid_message },
        .{ 2, "start", &.{"from_device"}, text("OTHER"), c.unexpected_message },
        .{ 2, "start", &.{"method"}, text("m.reciprocate.v1"), c.unexpected_message },
        .{ 2, "start", &.{"method"}, null, c.unknown_method },
        .{ 2, "start", &.{"key_agreement_protocols"}, others, c.unknown_method },
        .{ 2, "start", &.{"hashes"}, others, c.unknown_method },
        .{ 2, "start", &.{"message_authentication_codes"}, others, c.unknown_method },
        .{ 2, "start", &.{"short_authentication_string"}, none, c.unknown_method },
        .{ 2, "start", &.{"x"}, .{ .float = 1.5 }, c.invalid_message },
        .{ 3, "accept", &.{"commitment"}, null, c.invalid_message },
        .{ 3, "accept", &.{"commitment"}, text("not base64"), c.invalid_message },
        .{ 3, "accept", &.{"hash"}, text("x"), c.unknown_method },
        .{ 3, "accept", &.{"key_agreement_protocol"}, text("curve25519"), c.unknown_method },
        .{ 3, "accept", &.{"message_authentication_code"}, text("hkdf-hmac-sha256"), c.unknown_method },
        .{ 3, "accept", &.{"short_authentication_string"}, none, c.unknown_method },
        .{ 4, "key", &.{"key"}, null, c.invalid_message },
        .{ 4, "key", &.{"key"}, text("AAAA"), c.invalid_message },
        .{ 4, "key", &.{"key"}, text(&b64(32, &zero)), c.invalid_message },
        // It is not the key that was committed to.
        .{ 5, "key", &.{"key"}, text(&b64(32, &point)), c.mismatched_commitment },
        .{ 7, "mac", &.{"mac"}, null, c.invalid_message },
        .{ 7, "mac", &.{"keys"}, text(&b64(32, &zero)), c.key_mismatch },
        .{ 7, "mac", &.{ "mac", "ed25519:ALICEDEVICE" }, text(&b64(32, &zero)), c.key_mismatch },
        .{ 7, "mac", &.{ "mac", "ed25519:ALICEDEVICE" }, null, c.key_mismatch },
        .{ 7, "mac", &.{ "mac", "ed25519:OTHER" }, text(&b64(32, &zero)), c.key_mismatch },
        .{ 8, "mac", &.{ "mac", "ed25519:BOBDEVICE" }, text(&b64(32, &zero)), c.key_mismatch },
    }) |case| {
        const n, const kind, const path, const to, const code = case;
        errdefer std.debug.print("{s} {s}\n", .{ kind, path[path.len - 1] });
        try p.run(n + 1);
        const role = ~Pair.actor(n);
        const m = p.side(role);
        const e = try waiting(&p.w, m, kind);
        var full: [4][]const u8 = undefined;
        full[0] = "content";
        @memcpy(full[1..][0..path.len], path);
        e.* = try set(a, e.*, full[0 .. path.len + 1], to);
        _ = try read(&p.w, m, t0);
        try p.expectCancelled(role, code, true);
        try p.expectNothingVerified(role);
        try p.drop();
    }
    // A key that makes no secret, committed to in advance.
    try p.run(4);
    const start = (try p.w.server.take(bob, "BOBDEVICE"));
    try testing.expectEqual(0, start.len);
    var e = try waiting(&p.w, &p.w.m, "accept");
    const flow = try p.w.memory.store().scan(a, .verifications, "", null, 100);
    const sent = for (flow) |f| {
        const at = std.mem.find(u8, f.value, "{\"from_device\"") orelse continue;
        break f.value[at..][0 .. std.mem.findScalarLast(u8, f.value[at..], '}').? + 1];
    } else return error.NoStart;
    const commitment = try matrix_sas.commitment(a, &zero, try harness.parse(a, sent));
    e.* = try set(a, e.*, &.{ "content", "commitment" }, .{ .string = try a.dupe(u8, &commitment) });
    try p.step(4);
    try p.step(5);
    e = try waiting(&p.w, &p.w.m, "key");
    e.* = try set(a, e.*, &.{ "content", "key" }, .{ .string = try json.base64(a, 32, &zero) });
    _ = try read(&p.w, &p.w.m, t0);
    try p.expectCancelled(0, c.invalid_message, true);
    try p.drop();

    // One of the two strings is enough, and then only that one is shown.
    for ([_][]const u8{ "emoji", "decimal" }) |way| {
        try p.run(3);
        e = try waiting(&p.w, &p.b.m, "start");
        e.* = try set(a, e.*, &.{ "content", "short_authentication_string" }, try json.strings(a, &.{ way, "x" }));
        try p.step(3);
        const accepted = json.get(json.get((try waiting(&p.w, &p.w.m, "accept")).*, "content").?, "short_authentication_string").?.array.items;
        try testing.expectEqual(1, accepted.len);
        try testing.expectEqualStrings(way, accepted[0].string);
        try p.step(4); // it takes what was accepted, and would see later that its start was changed
        _ = try read(&p.w, &p.b.m, t0);
        const short = (try p.state(1)).compare;
        try testing.expectEqual(std.mem.eql(u8, way, "emoji"), short.emoji != null);
        try testing.expectEqual(std.mem.eql(u8, way, "decimal"), short.decimals != null);
        try p.drop();
    }
}

/// A request as another client would send it.
pub fn request(a: std.mem.Allocator, from: []const u8, device: []const u8, id: []const u8, sent_ms: i64) !Value {
    return json.build(a, .{ .sender = from, .type = "m.key.verification.request", .content = .{
        .from_device = device,
        .methods = try json.strings(a, &.{ "m.qr_code.scan.v1", "m.sas.v1" }),
        .timestamp = sent_ms,
        .transaction_id = id,
    } });
}

pub fn give(w: *World, now_ms: i64, event: Value) !machine.ToDevice {
    return (try w.m.receiveSync(w.a(), w.fixed.io(), now_ms, .{ .to_device = &.{event}, .next_batch = "s" })).to_device[0];
}

/// The kinds of the messages that are ready to be sent, and to whom.
pub fn sending(w: *World, now_ms: i64) ![]const u8 {
    const a = w.a();
    const prefix = "/_matrix/client/v3/sendToDevice/m.key.verification.";
    var out: std.ArrayList(u8) = .empty;
    for (try w.outgoing(now_ms)) |r| {
        if (!std.mem.startsWith(u8, r.target, prefix)) continue;
        const kind = r.target[prefix.len..];
        for (json.object(r.body, "messages").?.object.values()) |by_device| for (by_device.object.keys(), by_device.object.values()) |d, c|
            try out.print(a, "{s} {s} {s}\n", .{ d, kind[0..std.mem.findScalar(u8, kind, '/').?], json.string(c, "code") orelse "-" });
    }
    return out.items;
}

test "which requests reach the user" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const b = w.person(bob, 10);
    try b.device("D1", 21, false);
    try b.device("D2", 22, false);
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    const min = 60 * 1000;
    const good = try request(a, bob, "D1", "a", t0);
    const long = try a.alloc(u8, 256);
    @memset(long, 'x');
    const Case = struct { []const u8, ?Value, machine.ToDevice.Reason };
    for ([_]Case{
        .{ "transaction_id", null, .malformed },
        .{ "transaction_id", .{ .string = "" }, .malformed },
        .{ "transaction_id", .{ .string = long }, .malformed },
        .{ "from_device", null, .malformed },
        .{ "from_device", .{ .string = "" }, .malformed },
        .{ "from_device", .{ .string = long }, .malformed },
        .{ "timestamp", null, .malformed },
        .{ "timestamp", .{ .string = "now" }, .malformed },
        .{ "timestamp", .{ .integer = t0 - 10 * min - 1 }, .expired_verification },
        .{ "timestamp", .{ .integer = t0 + 5 * min + 1 }, .expired_verification },
        .{ "timestamp", .{ .integer = std.math.minInt(i64) }, .expired_verification },
        .{ "timestamp", .{ .integer = std.math.maxInt(i64) }, .expired_verification },
        .{ "methods", null, .malformed },
        .{ "methods", .{ .string = "m.sas.v1" }, .malformed },
    }) |c| {
        const got = (try give(&w, t0, try set(a, good, &.{ "content", c[0] }, c[1]))).ignored;
        try testing.expectEqual(c[2], got.why);
    }
    // Our own message, come back to us.
    try testing.expectEqual(.malformed, (try give(&w, t0, try request(a, alice.user, alice.device, "own", t0))).ignored.why);
    try testing.expectEqual(.unknown_verification, (try give(&w, t0, try json.build(a, .{ .sender = bob, .type = "m.key.verification.done", .content = .{ .transaction_id = "a" } }))).ignored.why);
    // Not ours to judge: a kind that does not exist.
    try testing.expect(try give(&w, t0, try json.build(a, .{ .sender = bob, .type = "m.key.verification.x", .content = .{ .transaction_id = "a" } })) == .plaintext);
    try testing.expectEqual(0, try w.stored(.verifications));

    const before = w.m.generation;
    _ = try w.outgoing(t0);
    try testing.expectEqual(before, w.m.generation);

    // The longest names.
    for ([_][]const u8{ "transaction_id", "from_device" }) |name| {
        const before_it = try w.stored(.meta);
        const e = try set(a, good, &.{ "content", "transaction_id" }, .{ .string = "names" });
        const v = (try give(&w, t0, try set(a, e, &.{ "content", name }, .{ .string = long[1..] }))).verification;
        try testing.expect(v.state == .asked);
        try testing.expectEqual(before_it, try w.stored(.meta)); // that is for rooms
        try w.m.cancelVerification(w.fixed.io(), t0, bob, v.id, .user);
        try w.pumpAll();
    }

    // The limits themselves are good. An old one ends with its ten minutes, others after two.
    const ages = [_]struct { i64, i64 }{ .{ -10 * min, 0 }, .{ -9 * min, min }, .{ -8 * min, 2 * min }, .{ 0, 2 * min }, .{ 5 * min, 2 * min } };
    for (ages, 0..) |age, i| {
        const id = try a.print("age {d}", .{i});
        try testing.expect((try give(&w, t0, try request(a, bob, "D1", id, t0 + age[0]))).verification.state == .asked);
        if (age[1] != 0) {
            _ = try w.outgoing(t0 + age[1] - 1);
            try testing.expect(try w.m.verification(a, bob, id) != null);
        }
        // It goes without a word: the request may be for another device of ours.
        try testing.expectEqualStrings("", try sending(&w, t0 + age[1]));
        try testing.expectEqual(null, try w.m.verification(a, bob, id));
    }
    // The two that are asked at once have to be answered in time too.
    const others = try w.stored(.verifications);
    _ = try give(&w, t0, good);
    try testing.expectError(error.UnknownVerification, w.m.acceptVerification(w.fixed.io(), t0 + 2 * min, bob, "a"));
    try testing.expectEqual(others, try w.stored(.verifications)); // gone for good, though the call was refused
    _ = try give(&w, t0, good);
    try w.m.acceptVerification(w.fixed.io(), t0 + 2 * min - 1, bob, "a");
    try testing.expectEqualStrings("D1 ready -\n", try sending(&w, t0 + 2 * min));
    try w.m.cancelVerification(w.fixed.io(), t0, bob, "a", .user);
    try w.pumpAll();
    // From a clock that is ahead: ten minutes by ours.
    _ = try give(&w, t0, try request(a, bob, "D1", "ahead", t0 + 5 * min));
    try w.m.acceptVerification(w.fixed.io(), t0, bob, "ahead");
    try testing.expectEqualStrings("D1 ready -\n", try sending(&w, t0 + 10 * min - 1));
    try testing.expectEqualStrings("D1 ready -\nD1 cancel m.timeout\n", try sending(&w, t0 + 10 * min));
    try w.pumpAll();

    // No method that both know: our user hears of it and can only refuse.
    const qr = try set(a, good, &.{ "content", "methods" }, try json.strings(a, &.{"m.qr_code.scan.v1"}));
    const asked = (try give(&w, t0, try set(a, qr, &.{ "content", "transaction_id" }, .{ .string = "qr" }))).verification.state.asked;
    try testing.expect(!asked.methods.sas and asked.device_known);
    try testing.expectError(error.NoCommonMethod, w.m.acceptVerification(w.fixed.io(), t0, bob, "qr"));
    try w.m.cancelVerification(w.fixed.io(), t0, bob, "qr", .user);
    try testing.expectEqualStrings("D1 cancel m.user\n", try sending(&w, t0));
    try w.pumpAll();

    // A second one of the same device ends both; another device may ask meanwhile.
    _ = try give(&w, t0, try request(a, bob, "D2", "other", t0));
    _ = try give(&w, t0, try request(a, bob, "D1", "first", t0));
    try testing.expect((try give(&w, t0, try request(a, bob, "D1", "first", t0))).verification.state == .asked); // the same once more
    const both = (try give(&w, t0, try request(a, bob, "D1", "again", t0))).verification.state.cancelled;
    try testing.expectEqualStrings("m.unexpected_message", both.code);
    try testing.expectEqualStrings("m.unexpected_message", (try w.m.verification(a, bob, "first")).?.state.cancelled.code);
    try testing.expect((try w.m.verification(a, bob, "other")).?.state == .asked);
    try testing.expectEqualStrings("D1 cancel m.unexpected_message\nD1 cancel m.unexpected_message\n", try sending(&w, t0));
    try w.pumpAll();
    // What we asked is not an attempt of that device.
    const ours = try w.m.requestVerification(w.fixed.io(), t0, bob, "D1");
    try testing.expect((try give(&w, t0, try request(a, bob, "D1", "theirs", t0))).verification.state == .asked);
    try testing.expect((try w.m.verification(a, bob, &ours)).?.state == .requested);
}

test "a device that is not known is asked for, and cannot be accepted before" {
    for ([_]bool{ true, false }) |followed| {
        var w: World = undefined;
        try w.init();
        defer w.deinit();
        const a = w.a();
        const io = w.fixed.io();
        if (followed) {
            try w.person(bob, 10).device("D0", 20, false);
            try w.m.trackUsers(&.{bob});
            try w.pumpAll();
        }
        const asked = (try give(&w, t0, try request(a, bob, "D1", "a", t0))).verification;
        try testing.expect(!asked.state.asked.device_known);
        try testing.expectError(error.UnknownDevice, w.m.acceptVerification(io, t0, bob, "a"));
        try w.person(bob, 10).device("D1", 21, false);
        // Whoever writes to us makes us ask nobody: only users that are followed.
        try testing.expectEqualStrings(if (followed) "@bob:example.org " else "", try w.asked(t0));
        try w.m.trackUsers(&.{bob});
        try w.pumpAll();
        try testing.expect((try w.m.verification(a, bob, "a")).?.state.asked.device_known);
        try w.m.acceptVerification(io, t0, bob, "a");
    }
}

test "how many verifications are remembered" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    const b = w.person(bob, 10);
    try b.device("D1", 21, false);
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    const dev = struct {
        fn f(al: std.mem.Allocator, i: usize) ![]const u8 {
            return al.print("X{d}", .{i});
        }
    }.f;
    for (0..verification.max_per_user) |i| _ = (try give(&w, t0 + @as(i64, @intCast(i)), try request(a, bob, try dev(a, i), try dev(a, i), t0))).verification;
    try testing.expectEqual(.too_many_verifications, (try give(&w, t0 + 10, try request(a, bob, "Y", "Y", t0))).ignored.why);
    try testing.expectError(error.TooManyVerifications, w.m.requestVerification(io, t0 + 10, bob, "D1"));
    // The one that ended first makes room.
    _ = (try give(&w, t0 + 10, try request(a, "@a:example.org", "D", "a", t0))).verification;
    try w.m.cancelVerification(io, t0 + 10, "@a:example.org", "a", .user);
    try w.m.cancelVerification(io, t0 + 11, bob, "X5", .user);
    try w.m.cancelVerification(io, t0 + 12, bob, "X3", .user);
    try w.m.cancelVerification(io, t0 + 13, bob, "X6", .user);
    _ = (try give(&w, t0 + 13, try request(a, bob, "Y", "Y", t0))).verification;
    try testing.expectEqual(null, try w.m.verification(a, bob, "X5"));
    _ = try w.m.requestVerification(io, t0 + 14, bob, "D1");
    try testing.expectEqual(null, try w.m.verification(a, bob, "X3"));
    try testing.expect(try w.m.verification(a, bob, "X6") != null);
    try testing.expectEqual(verification.max_per_user + 1, (try w.m.verifications(a)).len);

    // Our own devices are not among the others.
    for (0..verification.max_per_user) |i| _ = (try give(&w, t0 + 15, try request(a, alice.user, try dev(a, i), try dev(a, i), t0))).verification;
    try testing.expectEqual(.too_many_verifications, (try give(&w, t0 + 15, try request(a, alice.user, "Y", "Y", t0))).ignored.why);
    // All others together.
    for (verification.max_per_user + 1..verification.max_with_others) |i|
        _ = (try give(&w, t0 + 15, try request(a, try a.print("@u{d}:example.org", .{i}), "D", "a", t0))).verification;
    const stranger = struct {
        fn f(world: *World, at: i64, name: []const u8) !machine.ToDevice {
            return give(world, at, try request(world.a(), try world.a().print("@{s}:example.org", .{name}), "D", "a", t0));
        }
    }.f;
    for ([_][2][]const u8{ .{ "@a:example.org", "a" }, .{ bob, "X6" } }, [_][]const u8{ "x1", "x2" }) |gone, name| {
        try testing.expect(try w.m.verification(a, gone[0], gone[1]) != null);
        try testing.expect(try stranger(&w, t0 + 15, name) == .verification);
        try testing.expectEqual(null, try w.m.verification(a, gone[0], gone[1]));
    }
    try testing.expectEqual(.too_many_verifications, (try stranger(&w, t0 + 15, "x3")).ignored.why);
    // Our user can always ask somebody.
    const carol = w.person("@carol:example.org", 30);
    try carol.device("C1", 31, false);
    try w.m.trackUsers(&.{carol.user});
    _ = try w.outgoing(t0 + 17);
    for (try w.outgoing(t0 + 17)) |r| if (r.kind == .keys_query) {
        _ = try w.m.completed(a, io, t0 + 17, &r.id, try w.server.query(alice.user, r.body));
    };
    _ = try w.m.requestVerification(io, t0 + 17, carol.user, "C1");
    // One of another user that ended makes room for a stranger, not one of our own.
    try w.m.cancelVerification(io, t0 + 18, alice.user, "X0", .user);
    try testing.expectEqual(.too_many_verifications, (try stranger(&w, t0 + 18, "x3")).ignored.why);
    _ = try w.m.requestVerification(io, t0 + 18, bob, "D1");
    for ([_][]const u8{ "@u20:example.org", "@u12:example.org", "@u21:example.org" }, 18..) |user, at| try w.m.cancelVerification(io, t0 + @as(i64, @intCast(at)), user, "a", .user);
    try testing.expect(try stranger(&w, t0 + 21, "x3") == .verification);
    try testing.expectEqual(null, try w.m.verification(a, "@u20:example.org", "a"));
    try testing.expect(try w.m.verification(a, "@u12:example.org", "a") != null);

    // What nobody answered in time makes room too.
    try testing.expectError(error.TooManyVerifications, w.m.requestVerification(io, t0 + 22, bob, "D1"));
    _ = try w.m.requestVerification(io, t0 + verification.prompt_ms + 22, bob, "D1");
}

test "a user we follow gets the place of a stranger" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    const gone = "@gone:example.org";
    for ([_][]const u8{ bob, gone }, 21..) |user, seed| try w.person(user, 10).device("D", @intCast(seed), false);
    try w.m.trackUsers(&.{ bob, gone, "@dave:example.org", "@erin:example.org" });
    try w.pumpAll();
    const Asks = struct {
        w: *World,
        fn ask(q: @This(), at: i64, user: []const u8) !bool {
            const got = try give(q.w, at, try request(q.w.a(), user, "D", "a", at));
            if (got == .ignored) try testing.expectEqual(.too_many_verifications, got.ignored.why);
            return got != .ignored;
        }
        fn known(q: @This(), user: []const u8) !bool {
            return try q.w.m.verification(q.w.a(), user, "a") != null;
        }
        fn count(q: @This()) !usize {
            return (try q.w.m.verifications(q.w.a())).len;
        }
    };
    const q: Asks = .{ .w = &w };
    // One we are in the middle of, with a user who is not followed any more. It ends before the others.
    try testing.expect(try q.ask(t0, gone));
    try w.m.acceptVerification(io, t0, gone, "a");
    try w.sync(&.{}, &.{gone});
    const now = t0 + 9 * 60 * 1000;
    const max = verification.max_with_others;
    for (1..max) |i| try testing.expect(try q.ask(now + @as(i64, if (i == 12) 0 else @intCast(i)), try a.print("@u{d}:example.org", .{i})));
    try testing.expect(!try q.ask(now + 40, "@late:example.org"));
    // What our user asks takes nobody's place.
    _ = try w.m.requestVerification(io, now + 40, bob, null);
    try testing.expectEqual(max + 1, try q.count());
    // The question that would end first goes.
    try testing.expect(try q.ask(now + 41, "@dave:example.org"));
    try testing.expect(!try q.known("@u12:example.org"));
    try testing.expectEqual(max + 1, try q.count());
    // One that is over goes before any question.
    try w.m.cancelVerification(io, now + 42, "@u20:example.org", "a", .user);
    try testing.expect(try q.ask(now + 43, "@erin:example.org"));
    try testing.expect(!try q.known("@u20:example.org"));
    try testing.expectEqual(max + 1, try q.count());
    for ([_][]const u8{ gone, "@dave:example.org" }) |user| try testing.expect(try q.known(user));
    // Those who are followed have no place to give away.
    for (0..max) |i| {
        const user = try a.print("@f{d}:example.org", .{i});
        try w.m.trackUsers(&.{user});
        if (!try q.ask(now + 44, user)) break;
    } else return error.Unlimited;
    try testing.expectEqual(max + 1, try q.count());
    for ([_][]const u8{ gone, "@dave:example.org", "@erin:example.org", "@f0:example.org" }) |user| try testing.expect(try q.known(user));
}

test "a request to all devices is for the first that answers" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    const b = w.person(bob, 10);
    for ([_][]const u8{ "D1", "D2", "D3", "D4" }, 21..) |id, seed| try b.device(id, @intCast(seed), false);
    const all = w.server.devices.getPtr(bob).?;
    const k4: harness.Key = .init(24);
    var d4 = try set(a, all.object.get("D4").?, &.{"dehydrated"}, .{ .bool = true });
    _ = d4.object.orderedRemove("signatures");
    try matrix_json.sign(a, &d4, bob, "ed25519:D4", &k4);
    try all.object.put(a, "D4", d4);
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    try testing.expectError(error.UnknownDevice, w.m.requestVerification(io, t0, bob, "D9"));
    try testing.expectError(error.UnknownDevice, w.m.requestVerification(io, t0, bob, "D4"));
    try testing.expectError(error.UnknownDevice, w.m.requestVerification(io, t0, "@carol:example.org", null));
    try testing.expectError(error.UnknownDevice, w.m.requestVerification(io, t0, alice.user, null)); // this device is the only one
    try testing.expectError(error.UnknownDevice, w.m.requestVerification(io, t0, alice.user, alice.device));

    const End = enum { ready, refused, strange, stopped, too_late, late };
    for (std.enums.values(End)) |end| {
        const id = try w.m.requestVerification(io, t0, bob, null);
        try testing.expectEqualStrings("D1 request -\nD2 request -\nD3 request -\n", try sending(&w, t0));
        const v = (try w.m.verification(a, bob, &id)).?;
        try testing.expect(v.we_asked and v.device == null and v.state == .requested);
        try w.pumpAll();
        const ready = try json.build(a, .{ .sender = bob, .type = "m.key.verification.ready", .content = .{ .from_device = "D2", .methods = try json.strings(a, &.{"m.sas.v1"}), .transaction_id = &id } });
        switch (end) {
            .ready => {
                // One that was not asked says nothing to us.
                try testing.expect((try give(&w, t0, try set(a, ready, &.{ "content", "from_device" }, .{ .string = "D4" }))).verification.state == .requested);
                const now = (try give(&w, t0, ready)).verification;
                try testing.expectEqualStrings("D2", now.device.?);
                try testing.expect(now.state.ready.sas);
                try testing.expectEqualStrings("D1 cancel m.accepted\nD3 cancel m.accepted\n", try sending(&w, t0));
                // Another one was too late; it has been told.
                try testing.expect((try give(&w, t0, try set(a, ready, &.{ "content", "from_device" }, .{ .string = "D1" }))).verification.state.ready.sas);
                try w.m.cancelVerification(io, t0, bob, &id, .user);
            },
            .refused => {
                const now = (try give(&w, t0, try json.build(a, .{ .sender = bob, .type = "m.key.verification.cancel", .content = .{ .code = "m.user", .reason = "no", .transaction_id = &id } }))).verification;
                try testing.expectEqualStrings("m.user", now.state.cancelled.code);
                try testing.expectEqualStrings("D1 cancel m.user\nD2 cancel m.user\nD3 cancel m.user\n", try sending(&w, t0));
            },
            .strange => {
                // No reason, or an endless one.
                const long = try a.alloc(u8, 256);
                @memset(long, 'x');
                const c = try json.build(a, .{ .sender = bob, .type = "m.key.verification.cancel", .content = .{ .code = long, .transaction_id = &id } });
                try testing.expectEqualStrings("m.invalid_message", (try give(&w, t0, c)).verification.state.cancelled.code);
                const next = try w.m.requestVerification(io, t0, bob, "D1");
                try testing.expectEqualStrings("m.invalid_message", (try give(&w, t0, try set(a, try set(a, c, &.{ "content", "code" }, null), &.{ "content", "transaction_id" }, .{ .string = &next }))).verification.state.cancelled.code);
            },
            .stopped => {
                try testing.expectError(error.WrongState, w.m.cancelVerification(io, t0, bob, &id, .mismatched_sas));
                try w.m.cancelVerification(io, t0, bob, &id, .user);
                try testing.expectEqualStrings("D1 cancel m.user\nD2 cancel m.user\nD3 cancel m.user\n", try sending(&w, t0));
                try testing.expectError(error.WrongState, w.m.cancelVerification(io, t0, bob, &id, .user));
            },
            .too_late => {
                try testing.expectEqualStrings("m.timeout", (try give(&w, t0 + verification.lifetime_ms, ready)).verification.state.cancelled.code);
            },
            .late => {
                try testing.expectEqualStrings("", try sending(&w, t0 + verification.lifetime_ms - 1));
                try testing.expectEqualStrings("D1 cancel m.timeout\nD2 cancel m.timeout\nD3 cancel m.timeout\n", try sending(&w, t0 + verification.lifetime_ms));
                try testing.expect((try w.m.verification(a, bob, &id)).?.state.cancelled.by_us);
                _ = try w.outgoing(t0 + 2 * verification.lifetime_ms - 1);
                try testing.expect((try w.m.verification(a, bob, &id)) != null);
                _ = try w.outgoing(t0 + 2 * verification.lifetime_ms);
                try testing.expectEqual(null, try w.m.verification(a, bob, &id));
                // The clock was set back by more than a verification can last.
                const other = try w.m.requestVerification(io, t0, bob, null);
                try w.pumpAll();
                try testing.expectEqualStrings("", try sending(&w, t0));
                try testing.expectEqualStrings("D1 cancel m.timeout\nD2 cancel m.timeout\nD3 cancel m.timeout\n", try sending(&w, t0 - 1));
                try testing.expect((try w.m.verification(a, bob, &other)).?.state == .cancelled);
            },
        }
        try w.pumpAll();
    }
}

test "a request to very many devices goes out in parts" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    for (0..251) |i| try w.person(bob, 10).device(try a.print("D{d}", .{i}), @intCast(i), false);
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    _ = try w.m.requestVerification(w.fixed.io(), t0, bob, null);
    const out = try w.outgoing(t0);
    try testing.expectEqual(2, out.len);
    for (out, [_]usize{ 250, 1 }) |r, n| try testing.expectEqual(n, json.object(r.body, "messages").?.object.get(bob).?.object.count());
}

test "a start without a request, as old clients send it" {
    var p: Pair = undefined;
    try p.init(bob, "BOBDEVICE", .private);
    defer p.deinit();
    const a = p.w.a();
    const io = p.w.fixed.io();
    // The same flow, but the device that gets the start never saw the rest.
    try p.run(3);
    const start = (try waiting(&p.w, &p.b.m, "start")).*;
    _ = try p.w.server.take(bob, "BOBDEVICE");
    try p.b.m.cancelVerification(io, t0, alice.user, p.id, .user);
    _ = try p.b.m.outgoing(a, io, t0 + verification.lifetime_ms);
    for (try p.b.m.outgoing(a, io, t0)) |r| try p.b.m.failed(&r.id, .refused);
    try testing.expectEqual(null, try p.b.m.verification(a, alice.user, p.id));
    const unknown = try set(a, start, &.{ "content", "transaction_id" }, .{ .string = "q" });
    for ([_]Value{
        try set(a, unknown, &.{ "content", "method" }, .{ .string = "m.reciprocate.v1" }),
        try set(a, unknown, &.{ "content", "hashes" }, try json.strings(a, &.{})),
    }) |bad| {
        try p.w.server.deliver(bob, "BOBDEVICE", try set(a, bad, &.{ "content", "transaction_id" }, .{ .string = "w" }));
        try testing.expectEqualStrings("m.unknown_method", (try one(&p.w, &p.b.m, t0)).state.cancelled.code);
        _ = try p.b.m.outgoing(a, io, t0 + verification.lifetime_ms);
        for (try p.b.m.outgoing(a, io, t0)) |r| try p.b.m.failed(&r.id, .refused);
    }
    const long = try a.alloc(u8, 16 * 1024);
    @memset(long, 'x');
    try p.w.server.deliver(bob, "BOBDEVICE", try set(a, unknown, &.{ "content", "x" }, .{ .string = long }));
    try testing.expectError(error.Unexpected, read(&p.w, &p.b.m, t0));
    // 4096 bytes are what is kept of one.
    const padded = try set(a, try set(a, unknown, &.{ "content", "x" }, .{ .string = "" }), &.{ "content", "transaction_id" }, .{ .string = "long" });
    const room_left = 4096 - (try json.text(a, json.get(padded, "content").?)).len;
    try p.w.server.deliver(bob, "BOBDEVICE", try set(a, padded, &.{ "content", "x" }, .{ .string = long[0 .. room_left + 1] }));
    try testing.expectError(error.Unexpected, read(&p.w, &p.b.m, t0));
    try p.w.server.deliver(bob, "BOBDEVICE", try set(a, padded, &.{ "content", "x" }, .{ .string = long[0..room_left] }));
    try testing.expect((try one(&p.w, &p.b.m, t0)).state == .asked);
    try p.b.m.cancelVerification(io, t0, alice.user, "long", .user);
    for (try p.b.m.outgoing(a, io, t0)) |r| try p.b.m.failed(&r.id, .refused);

    try p.w.server.deliver(bob, "BOBDEVICE", start);
    const v = try one(&p.w, &p.b.m, t0);
    try testing.expect(v.state.asked.methods.sas and !v.we_asked);
    // Nothing was sent: our user decides.
    try testing.expectEqual(0, (try p.b.m.outgoing(a, io, t0)).len);
    try p.b.m.acceptVerification(io, t0, alice.user, p.id);
    try p.pump(&p.b.m);
    for (4..Pair.last_step + 1) |n| try p.step(n);
    for ([_]u1{ 0, 1 }) |role| try testing.expect(try p.state(role) == .done);
}

test "messages of a verification may come encrypted" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    var f: harness.Fake = undefined;
    try f.init(&w.server, w.fixed.io(), bob, "D1");
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();
    try f.connect();
    const r = try request(a, bob, "D1", "a", t0);
    try f.send("m.key.verification.request", json.get(r, "content").?);
    try testing.expect((try one(&w, &w.m, t0)).state.asked.device_known);
    try f.send("m.key.verification.request", try json.build(a, .{ .transaction_id = "b" }));
    const bad = (try w.receive(t0))[0].ignored;
    try testing.expectEqual(.malformed, bad.why);
    try testing.expectEqualStrings("m.room.encrypted", json.string(bad.event, "type").?);
}

test "a user with a device that is named like a key is not verified" {
    var p: Pair = undefined;
    try p.init(bob, "BOBDEVICE", .private);
    defer p.deinit();
    const b = p.w.person(bob, 10);
    const name = matrix_json.signing.encodeBase64(32, &b.master().public());
    try b.device(&name, 30, false);
    try p.hear(&p.w.m, bob);
    // Asked by it: the user is told. Asking it: it ends when the device is ready.
    p.asker = 1;
    try p.run(1);
    try testing.expectError(error.DeviceNamedLikeKey, p.step(1));
    try p.drop();
    p.asker = 0;
    try p.run(2);
    _ = try read(&p.w, &p.w.m, t0);
    try p.expectCancelled(0, verification.code.key_mismatch, true);
}

/// What `starve` does.
pub const Work = union(enum) {
    read: []const Value,
    read_room: Value,
    /// The server takes a request, which gets this answer.
    sent: struct { id: @import("request.zig").RequestId, answer: Value },
    click: usize,
    code: verification_code.Step,
    look,
    expire,

    fn do(work: Work, p: *Pair, m: *machine.Machine) !void {
        const a = p.w.a();
        const io = p.w.fixed.io();
        switch (work) {
            .read => |events| for ((try m.receiveSync(a, io, t0, .{ .to_device = events, .next_batch = "s" })).to_device) |e| {
                if (e == .ignored or e == .undecryptable) return error.Unexpected;
            },
            .read_room => |event| _ = try m.receiveRoomVerification(a, io, t0, Pair.room, event),
            .sent => |r| _ = try m.completed(a, io, t0, &r.id, r.answer),
            .click => |n| try p.click(n),
            .code => |c| try c.click(p),
            .look => {
                _ = (try m.verification(a, p.side(@intFromBool(m == p.side(0))).user_id, p.id)).?;
                try testing.expectEqual(1, (try m.verifications(a)).len);
            },
            .expire => _ = try m.outgoing(a, io, t0 + verification.lifetime_ms),
        }
    }

    /// Without memory from the first allocation on, from the second, … until it succeeds.
    pub fn starve(work: Work, p: *Pair, m: *machine.Machine) !void {
        const memory = if (m == &p.w.m) &p.w.memory else &p.b.memory;
        var fail_index: usize = 0;
        while (true) : (fail_index += 1) {
            const before = m.generation;
            var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_index });
            m.gpa = failing.allocator();
            memory.gpa = failing.allocator();
            const result = work.do(p, m);
            m.gpa = testing.allocator;
            memory.gpa = testing.allocator;
            if (result) |_| return testing.expectEqual((work != .click and work != .read_room) or failing.alloc_index != 0, fail_index != 0) else |err| try testing.expectEqual(error.OutOfMemory, err);
            // What expired is stored before the requests are put together.
            if (work == .expire and m.generation == before + 1) try p.expectCancelled(0, verification.code.timeout, true) else try testing.expectEqual(before, m.generation);
        }
    }
};

test "running out of memory in any step leaves everything as it was" {
    for ([_][2][]const u8{ of_bob, of_bob, of_alice }, [_]bool{ false, true, false }) |other, in_room| {
        var p: Pair = undefined;
        try p.init(other[0], other[1], if (std.mem.eql(u8, other[0], bob)) .private else .public);
        defer p.deinit();
        p.in_room = in_room;
        for (0..Pair.last_step + 1) |n| {
            const m = p.side(Pair.actor(n));
            if (in_room) {
                while (try p.next(m)) |e| try (Work{ .read_room = e }).starve(&p, m);
            } else try (Work{ .read = try p.w.server.take(m.user_id, m.device_id) }).starve(&p, m);
            try (Work{ .click = n }).starve(&p, m);
            if (n == 0 and in_room) {
                const r = (try m.outgoing(p.w.a(), p.w.fixed.io(), t0))[0];
                const body = try json.build(p.w.a(), .{ .room_id = Pair.room, .type = r.room.?.event_type, .content = r.body });
                const answer = try p.w.server.answer(m.user_id, m.device_id, "room_message", body);
                p.id = json.string(answer, "event_id").?;
                try (Work{ .sent = .{ .id = r.id, .answer = answer } }).starve(&p, m);
            }
            try (Work{ .look = {} }).starve(&p, m);
            try p.pump(m);
        }
        try p.run(4);
        try (Work{ .expire = {} }).starve(&p, p.side(0));
        try p.expectCancelled(0, verification.code.timeout, true);
    }
}
