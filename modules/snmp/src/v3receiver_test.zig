// SPDX-License-Identifier: MIT

//! Tests of `v3receiver`. The sender is this module's own `V3Client` (trap and
//! inform), so these prove the two halves agree; wire agreement with a foreign
//! implementation is `interop_notify.zig`.

const std = @import("std");
const testing = std.testing;
const ber = @import("ber.zig");
const message = @import("message.zig");
const usm = @import("usm.zig");
const priv = @import("priv.zig");
const v3 = @import("v3.zig");
const client_mod = @import("client.zig");
const v3client = @import("v3client.zig");
const rxm = @import("v3receiver.zig");
const Oid = @import("oid.zig").Oid;
const testkit = @import("testkit");

const V3Receiver = rxm.V3Receiver;
const ReceiverUser = rxm.ReceiverUser;
const EngineSlot = rxm.EngineSlot;
const User = v3client.User;
const SecurityLevel = v3client.SecurityLevel;

const sender_id = [_]u8{ 0x80, 0x00, 0x1f, 0x88, 0x04, 's', 'e', 'n', 'd' };
const own_id = [_]u8{ 0x80, 0x00, 0x1f, 0x88, 0x04, 'r', 'e', 'c', 'v' };
const clock: rxm.LocalClock = .{ .boots = 3, .time = 1000 };
const trap_oid_text = "1.3.6.1.6.3.1.1.5.3";

const all_auth = [_]usm.AuthProtocol{ .hmac_md5, .hmac_sha1, .hmac_sha224, .hmac_sha256, .hmac_sha384, .hmac_sha512 };
const all_priv = [_]priv.PrivProtocol{ .des_cbc, .aes128_cfb, .aes192_cfb, .aes256_cfb, .aes192_cisco_cfb, .aes256_cisco_cfb };

fn senderUser(level: SecurityLevel, a: usm.AuthProtocol, p: priv.PrivProtocol) User {
    return .{
        .name = "notifier",
        .level = level,
        .auth_protocol = a,
        .auth_password = "authpassphrase",
        .priv_protocol = p,
        .priv_password = "privpassphrase",
    };
}

fn tableUser(u: *ReceiverUser, s: User, engine_id: ?[]const u8) !void {
    try u.init(.{
        .name = s.name,
        .level = s.level,
        .auth_protocol = s.auth_protocol,
        .auth = .{ .password = s.auth_password },
        .priv_protocol = s.priv_protocol,
        .priv = .{ .password = s.priv_password },
        .engine_id = engine_id,
    });
}

/// A transport over the receiver: informs and discovery probes are answered by
/// `receive`, traps are only recorded.
const Loop = struct {
    rx: *V3Receiver,
    clock: rxm.LocalClock = clock,
    last: [v3client.max_message_len]u8 = undefined,
    len: usize = 0,
    /// The last notification seen, and whether it asked for an ack.
    got: ?rxm.Kind = null,
    got_uptime: ?u32 = null,
    rejected: ?rxm.Reason = null,

    fn transport(l: *Loop) client_mod.Transport {
        return .{ .ctx = l, .exchangeFn = exchange, .sendFn = send };
    }
    fn record(l: *Loop, req: []const u8) void {
        @memcpy(l.last[0..req.len], req);
        l.len = req.len;
    }
    fn exchange(ctx: *anyopaque, req: []const u8, reply_buf: []u8) client_mod.TransportError!usize {
        const l: *Loop = @ptrCast(@alignCast(ctx));
        l.record(req);
        const r = l.rx.receive(req, l.clock) catch return error.TransportFailed;
        const reply = switch (r) {
            .notification => |n| blk: {
                l.got = n.kind;
                l.got_uptime = n.sysUpTime();
                break :blk n.reply;
            },
            .rejected => |x| blk: {
                l.rejected = x.reason;
                break :blk x.reply;
            },
        } orelse return error.Timeout;
        @memcpy(reply_buf[0..reply.len], reply);
        return reply.len;
    }
    fn send(ctx: *anyopaque, req: []const u8) client_mod.TransportError!void {
        const l: *Loop = @ptrCast(@alignCast(ctx));
        l.record(req);
    }
    fn wire(l: *const Loop) []const u8 {
        return l.last[0..l.len];
    }
};

fn notification(uptime: u32) !message.Notification {
    return .{ .uptime = uptime, .trap_oid = try Oid.parse(trap_oid_text) };
}

/// One trap from `sender` as engine `engine_id` with the given clock.
fn makeTrap(loop: *Loop, sender: User, engine_id: []const u8, boots: u32, time: u32, uptime: u32) ![]const u8 {
    var c = v3client.V3Client.init(loop.transport(), sender, .{ .salt_seed = .{ .fixed_for_test = 7 } });
    try c.seedEngine(engine_id, boots, time);
    try c.trap(try notification(uptime));
    return loop.wire();
}

const World = struct {
    users: [1]ReceiverUser,
    cache: [4]EngineSlot,
    rx: V3Receiver,

    fn init(w: *World, sender: User, engine_id: ?[]const u8) !void {
        try tableUser(&w.users[0], sender, engine_id);
        w.rx = try V3Receiver.init(.{
            .users = &w.users,
            .cache = &w.cache,
            .engine_id = &own_id,
            .salt_seed = .{ .fixed_for_test = 99 },
        });
    }
};

fn expectNotification(r: rxm.Result) !rxm.Received {
    return switch (r) {
        .notification => |n| n,
        .rejected => |x| {
            std.debug.print("rejected: {t}\n", .{x.reason});
            return error.Rejected;
        },
    };
}

fn expectRejected(r: rxm.Result, reason: rxm.Reason) !rxm.Rejected {
    switch (r) {
        .notification => return error.Accepted,
        .rejected => |x| {
            try testing.expectEqual(reason, x.reason);
            return x;
        },
    }
}

/// Every level with every protocol pair.
const Combo = struct { level: SecurityLevel, auth: usm.AuthProtocol, priv: priv.PrivProtocol };

/// noAuthNoPriv, every auth protocol, every privacy protocol and two mixed
/// pairs. Every pair crosses the wire in the net-snmp interop run; all 43 here
/// would be minutes of password hashing in a debug build.
fn combos(buf: []Combo) []Combo {
    var n: usize = 0;
    buf[n] = .{ .level = .no_auth_no_priv, .auth = .hmac_sha1, .priv = .aes128_cfb };
    n += 1;
    for (all_auth) |a| {
        buf[n] = .{ .level = .auth_no_priv, .auth = a, .priv = .aes128_cfb };
        n += 1;
    }
    for (all_priv) |p| {
        buf[n] = .{ .level = .auth_priv, .auth = .hmac_sha1, .priv = p };
        n += 1;
    }
    buf[n] = .{ .level = .auth_priv, .auth = .hmac_sha512, .priv = .des_cbc };
    buf[n + 1] = .{ .level = .auth_priv, .auth = .hmac_md5, .priv = .aes256_cfb };
    return buf[0 .. n + 2];
}

test "trap and inform of every level and protocol pair are received; the inform is acknowledged" {
    var cbuf: [64]Combo = undefined;
    for (combos(&cbuf)) |c| {
        const sender = senderUser(c.level, c.auth, c.priv);
        var w: World = undefined;
        try w.init(sender, null);
        var loop: Loop = .{ .rx = &w.rx };

        const trap = try makeTrap(&loop, sender, &sender_id, 5, 500, 111);
        const n = try expectNotification(try w.rx.receive(trap, clock));
        try testing.expectEqual(rxm.Kind.trap, n.kind);
        try testing.expectEqualStrings("notifier", n.user_name);
        try testing.expectEqual(c.level, n.level);
        try testing.expectEqualSlices(u8, &sender_id, n.engine_id);
        try testing.expectEqual(@as(?u32, 111), n.sysUpTime());
        try testing.expect(n.snmpTrapOid().?.eql(&(try Oid.parse(trap_oid_text))));
        try testing.expect(n.reply == null);
        try testing.expect(n.first_contact);
        const again = try expectNotification(try w.rx.receive(trap, clock));
        // Known by now unless nothing authenticates the sender's clock.
        try testing.expectEqual(!c.level.hasAuth(), again.first_contact);

        // Inform: discovery (a Report), then the request and its Response.
        var client = v3client.V3Client.init(loop.transport(), sender, .{ .salt_seed = .{ .fixed_for_test = 7 } });
        try client.discover();
        try testing.expectEqual(rxm.Reason.unknown_engine_id, loop.rejected.?);
        const resp = try client.inform(try notification(222));
        try testing.expectEqual(message.ErrorStatus.no_error, resp.error_status);
        try testing.expectEqual(rxm.Kind.inform, loop.got.?);
        try testing.expectEqual(@as(?u32, 222), loop.got_uptime);
        var it = resp.varbinds.iterator();
        try testing.expectEqual(@as(u32, 222), (try it.next()).?.value.time_ticks);
    }
}

test "a client with a stale clock is resynchronised by the authenticated notInTimeWindow Report" {
    for ([_]SecurityLevel{ .auth_no_priv, .auth_priv }) |level| {
        const sender = senderUser(level, .hmac_sha256, .aes128_cfb);
        var w: World = undefined;
        try w.init(sender, null);
        var loop: Loop = .{ .rx = &w.rx };
        var client = v3client.V3Client.init(loop.transport(), sender, .{ .salt_seed = .{ .fixed_for_test = 7 } });
        try client.seedEngine(&own_id, 1, 1);
        _ = try client.inform(try notification(1));
        try testing.expectEqual(rxm.Kind.inform, loop.got.?);
        try testing.expectEqual(rxm.Reason.not_in_time_window, loop.rejected.?);
        try testing.expectEqual(@as(u32, 1), w.rx.stats[2]);
    }
}

test "rejections: user, level, digest, decryption; a Report only when asked for" {
    const good = senderUser(.auth_priv, .hmac_sha1, .aes128_cfb);
    var w: World = undefined;
    try w.init(good, null);
    var loop: Loop = .{ .rx = &w.rx };

    var bad = good;
    bad.name = "somebody";
    const r = try expectRejected(try w.rx.receive(try makeTrap(&loop, bad, &sender_id, 1, 1, 1), clock), .unknown_user);
    try testing.expect(r.reply == null); // a trap does not set reportableFlag

    bad = good;
    bad.level = .auth_no_priv;
    _ = try expectRejected(try w.rx.receive(try makeTrap(&loop, bad, &sender_id, 1, 1, 1), clock), .unsupported_sec_level);
    bad.level = .no_auth_no_priv;
    _ = try expectRejected(try w.rx.receive(try makeTrap(&loop, bad, &sender_id, 1, 1, 1), clock), .unsupported_sec_level);

    bad = good;
    bad.auth_password = "wrong password";
    _ = try expectRejected(try w.rx.receive(try makeTrap(&loop, bad, &sender_id, 1, 1, 1), clock), .wrong_digest);

    bad = good;
    bad.priv_password = "wrong password";
    _ = try expectRejected(try w.rx.receive(try makeTrap(&loop, bad, &sender_id, 1, 1, 1), clock), .decryption_error);

    // The same failures on an inform (our engine) carry a Report, which the client turns into its typed error.
    const cases = [_]struct { user: User, err: anyerror }{
        .{ .user = blk: {
            var u = good;
            u.name = "somebody";
            break :blk u;
        }, .err = error.UnknownUserName },
        .{ .user = blk: {
            var u = good;
            u.level = .auth_no_priv;
            break :blk u;
        }, .err = error.UnsupportedSecLevel },
        .{ .user = blk: {
            var u = good;
            u.auth_password = "wrong password";
            break :blk u;
        }, .err = error.WrongDigest },
        .{ .user = blk: {
            var u = good;
            u.priv_password = "wrong password";
            break :blk u;
        }, .err = error.DecryptionError },
    };
    for (cases) |case| {
        var client = v3client.V3Client.init(loop.transport(), case.user, .{ .salt_seed = .{ .fixed_for_test = 7 } });
        try client.seedEngine(&own_id, clock.boots, clock.time);
        try testing.expectError(case.err, client.inform(try notification(1)));
    }
}

test "an Inform naming another engine is answered with our engine id, a discovery probe too" {
    const sender = senderUser(.auth_no_priv, .hmac_sha1, .aes128_cfb);
    var w: World = undefined;
    try w.init(sender, null);
    var loop: Loop = .{ .rx = &w.rx };
    var client = v3client.V3Client.init(loop.transport(), sender, .{});
    try client.seedEngine(&sender_id, clock.boots, clock.time); // a stale id
    try testing.expectError(error.UnknownEngineId, client.inform(try notification(1)));
    try testing.expectEqual(rxm.Reason.unknown_engine_id, loop.rejected.?);
    try testing.expect(loop.got == null);

    var fresh = v3client.V3Client.init(loop.transport(), sender, .{});
    try fresh.discover();
    try testing.expectEqualSlices(u8, &own_id, fresh.engine.id());
    try testing.expectEqual(clock.boots, fresh.engine.clock.engine_boots);
    try testing.expectEqual(clock.time, fresh.engine.clock.engine_time);
}

test "the trap sender's time window: replay inside it accepted, older and lower boots refused" {
    const sender = senderUser(.auth_no_priv, .hmac_sha256, .aes128_cfb);
    var w: World = undefined;
    try w.init(sender, null);
    var loop: Loop = .{ .rx = &w.rx };
    var buf: [4][v3client.max_message_len]u8 = undefined;
    var len: [4]usize = undefined;
    const clocks = [4][2]u32{ .{ 5, 1000 }, .{ 5, 1151 }, .{ 5, 1001 }, .{ 4, 9000 } };
    for (clocks, 0..) |c, i| {
        const t = try makeTrap(&loop, sender, &sender_id, c[0], c[1], 1);
        @memcpy(buf[i][0..t.len], t);
        len[i] = t.len;
    }
    const at = struct {
        fn f(world: *World, b: []const u8) !rxm.Result {
            return world.rx.receive(b, clock);
        }
    }.f;
    _ = try expectNotification(try at(&w, buf[0][0..len[0]]));
    _ = try expectNotification(try at(&w, buf[0][0..len[0]])); // RFC 3414 allows the repeat
    _ = try expectNotification(try at(&w, buf[1][0..len[1]])); // newer: latched
    // 1151 - 150 = 1001: the oldest still accepted; 1000 is now 151 behind.
    _ = try expectNotification(try at(&w, buf[2][0..len[2]]));
    _ = try expectRejected(try at(&w, buf[0][0..len[0]]), .not_in_time_window);
    _ = try expectRejected(try at(&w, buf[3][0..len[3]]), .not_in_time_window); // older boots
    // After eviction the same old message is accepted again, and marked so.
    w.rx.flush();
    const n = try expectNotification(try at(&w, buf[0][0..len[0]]));
    try testing.expect(n.first_contact);
}

/// A trap of `sender_id` with the sender's clock `boots`/`time`, kept in `buf`.
fn capture(loop: *Loop, sender: User, boots: u32, time: u32, buf: []u8) ![]const u8 {
    const t = try makeTrap(loop, sender, &sender_id, boots, time, 1);
    @memcpy(buf[0..t.len], t);
    return buf[0..t.len];
}

test "the trap sender's time window ages with our clock: a captured trap is refused a day later" {
    const sender = senderUser(.auth_no_priv, .hmac_sha256, .aes128_cfb);
    var w: World = undefined;
    try w.init(sender, null);
    var loop: Loop = .{ .rx = &w.rx };
    var buf: [2][v3client.max_message_len]u8 = undefined;
    const suppressed = try capture(&loop, sender, 5, 900, &buf[0]);
    const delivered = try capture(&loop, sender, 5, 1000, &buf[1]);
    _ = try expectNotification(try w.rx.receive(delivered, clock));
    const later: rxm.LocalClock = .{ .boots = 3, .time = clock.time + 86_400 };
    _ = try expectRejected(try w.rx.receive(delivered, later), .not_in_time_window);
    _ = try expectRejected(try w.rx.receive(suppressed, later), .not_in_time_window);
}

test "the trap sender's time window: the 150 s edge is on the notion, and a repeat does not renew it" {
    const sender = senderUser(.auth_no_priv, .hmac_sha256, .aes128_cfb);
    var w: World = undefined;
    try w.init(sender, null);
    var loop: Loop = .{ .rx = &w.rx };
    var buf: [v3client.max_message_len]u8 = undefined;
    const t = try capture(&loop, sender, 5, 1000, &buf);
    _ = try expectNotification(try w.rx.receive(t, .{ .boots = 3, .time = 1000 }));
    _ = try expectNotification(try w.rx.receive(t, .{ .boots = 3, .time = 1100 }));
    _ = try expectNotification(try w.rx.receive(t, .{ .boots = 3, .time = 1150 }));
    _ = try expectRejected(try w.rx.receive(t, .{ .boots = 3, .time = 1151 }), .not_in_time_window);
    // Our clock stepping back counts as nothing elapsed.
    _ = try expectNotification(try w.rx.receive(t, .{ .boots = 3, .time = 10 }));
    _ = try expectNotification(try w.rx.receive(t, .{ .boots = 2, .time = 100_000 }));
}

test "the trap sender's time window: a sender whose clock runs slow is followed" {
    const sender = senderUser(.auth_no_priv, .hmac_sha256, .aes128_cfb);
    var w: World = undefined;
    try w.init(sender, null);
    var loop: Loop = .{ .rx = &w.rx };
    var buf: [2][v3client.max_message_len]u8 = undefined;
    const first = try capture(&loop, sender, 5, 1000, &buf[0]);
    const second = try capture(&loop, sender, 5, 1001, &buf[1]);
    _ = try expectNotification(try w.rx.receive(first, .{ .boots = 3, .time = 1000 }));
    // A day here, one second there: newer than the latest received, so taken.
    const later: rxm.LocalClock = .{ .boots = 3, .time = 87_400 };
    _ = try expectNotification(try w.rx.receive(second, later));
    // The notion is 1001 now: 1000 is inside the window again (RFC 3414).
    _ = try expectNotification(try w.rx.receive(first, later));
}

test "the trap sender's time window: after our restart our new time has elapsed" {
    const sender = senderUser(.auth_no_priv, .hmac_sha256, .aes128_cfb);
    var w: World = undefined;
    try w.init(sender, null);
    var loop: Loop = .{ .rx = &w.rx };
    var buf: [v3client.max_message_len]u8 = undefined;
    const t = try capture(&loop, sender, 5, 1000, &buf);
    _ = try expectNotification(try w.rx.receive(t, .{ .boots = 3, .time = 1000 }));
    const soon = try expectNotification(try w.rx.receive(t, .{ .boots = 4, .time = 150 }));
    try testing.expect(!soon.first_contact);
    _ = try expectRejected(try w.rx.receive(t, .{ .boots = 4, .time = 151 }), .not_in_time_window);
}

test "the trap sender's time window at the top of the engineTime range" {
    const sender = senderUser(.auth_no_priv, .hmac_sha256, .aes128_cfb);
    var w: World = undefined;
    try w.init(sender, null);
    var loop: Loop = .{ .rx = &w.rx };
    var buf: [2][v3client.max_message_len]u8 = undefined;
    const top: u32 = std.math.maxInt(i32);
    const old = try capture(&loop, sender, 5, top - 10, &buf[0]);
    const newest = try capture(&loop, sender, 5, top, &buf[1]);
    _ = try expectNotification(try w.rx.receive(old, .{ .boots = 3, .time = 0 }));
    const later: rxm.LocalClock = .{ .boots = 3, .time = std.math.maxInt(u32) };
    _ = try expectRejected(try w.rx.receive(old, later), .not_in_time_window);
    _ = try expectNotification(try w.rx.receive(newest, later));
}

test "the cache is bounded and the least recently used sender is evicted" {
    const sender = senderUser(.auth_no_priv, .hmac_sha1, .aes128_cfb);
    var w: World = undefined;
    try w.init(sender, null);
    w.rx.cache = w.cache[0..2];
    var loop: Loop = .{ .rx = &w.rx };
    var frames: [3][v3client.max_message_len]u8 = undefined;
    var lens: [3]usize = undefined;
    for (0..3) |i| {
        var id = sender_id;
        id[id.len - 1] = @intCast('0' + i);
        const t = try makeTrap(&loop, sender, &id, 1, 100, 1);
        @memcpy(frames[i][0..t.len], t);
        lens[i] = t.len;
    }
    const first = struct {
        fn f(world: *World, b: []const u8) !bool {
            return (try expectNotification(try world.rx.receive(b, clock))).first_contact;
        }
    }.f;
    try testing.expect(try first(&w, frames[0][0..lens[0]]));
    try testing.expect(try first(&w, frames[1][0..lens[1]]));
    try testing.expect(!try first(&w, frames[0][0..lens[0]])); // 1 is now the oldest
    try testing.expect(try first(&w, frames[2][0..lens[2]])); // evicts 1
    try testing.expect(!try first(&w, frames[0][0..lens[0]]));
    try testing.expect(try first(&w, frames[1][0..lens[1]]));
}

test "noAuthNoPriv never writes the cache; a flood of made-up engine ids leaves it octet for octet" {
    const open = senderUser(.no_auth_no_priv, .hmac_sha1, .aes128_cfb);
    const sender = senderUser(.auth_no_priv, .hmac_sha1, .aes128_cfb);
    var users: [2]ReceiverUser = undefined;
    try tableUser(&users[0], sender, null);
    var o = open;
    o.name = "open";
    try tableUser(&users[1], o, null);
    var cache: [2]EngineSlot = undefined;
    var rx = try V3Receiver.init(.{ .users = &users, .cache = &cache, .engine_id = &own_id });
    var loop: Loop = .{ .rx = &rx };

    // One genuine sender occupies a slot.
    _ = try expectNotification(try rx.receive(try makeTrap(&loop, sender, &sender_id, 1, 1, 1), clock));
    var before: [@sizeOf(@TypeOf(cache))]u8 = undefined;
    @memcpy(&before, std.mem.asBytes(&cache));

    // One datagram each, its engine id rewritten in place for every try: what
    // a flood is, and no password hashing on the sending side.
    var forged = sender;
    forged.auth_password = "not the password";
    var unknown = sender;
    unknown.name = "nobody";
    var frames: [3][256]u8 = undefined;
    var lens: [3]usize = undefined;
    var at: [3]usize = undefined;
    for ([_]User{ forged, unknown, o }, 0..) |u, k| {
        const t = try makeTrap(&loop, u, &sender_id, 1, 1, 1);
        @memcpy(frames[k][0..t.len], t);
        lens[k] = t.len;
        at[k] = std.mem.find(u8, t, &sender_id).?;
    }
    for (0..300) |i| {
        for (0..3) |k| {
            std.mem.writeInt(u32, frames[k][at[k] + 5 ..][0..4], @intCast(i), .big);
            // noAuthNoPriv carries the id twice (contextEngineID); only the USM one is rewritten.
            const r = try rx.receive(frames[k][0..lens[k]], clock);
            switch (k) {
                0 => _ = try expectRejected(r, .wrong_digest),
                1 => _ = try expectRejected(r, .unknown_user),
                else => try testing.expect((try expectNotification(r)).first_contact),
            }
        }
    }
    try testing.expectEqualSlices(u8, &before, std.mem.asBytes(&cache));
}

test "a pinned engine id and localized keys" {
    const sender = senderUser(.auth_priv, .hmac_sha224, .aes192_cisco_cfb);
    var w: World = undefined;
    try w.init(sender, &sender_id);
    var loop: Loop = .{ .rx = &w.rx };
    _ = try expectNotification(try w.rx.receive(try makeTrap(&loop, sender, &sender_id, 1, 1, 1), clock));
    var other = sender_id;
    other[5] +%= 1;
    _ = try expectRejected(try w.rx.receive(try makeTrap(&loop, sender, &other, 1, 1, 1), clock), .unknown_user);

    // The same user from keys localized beforehand.
    var akb: [usm.max_key_len]u8 = undefined;
    var pkb: [usm.max_key_len]u8 = undefined;
    const ak = try usm.passwordToKey(sender.auth_protocol, sender.auth_password, &sender_id, &akb);
    const pk = try priv.localizeKey(sender.priv_protocol, sender.auth_protocol, sender.priv_password, &sender_id, &pkb);
    var users: [1]ReceiverUser = undefined;
    try users[0].init(.{
        .name = sender.name,
        .level = .auth_priv,
        .auth_protocol = sender.auth_protocol,
        .auth = .{ .localized_key = ak },
        .priv_protocol = sender.priv_protocol,
        .priv = .{ .localized_key = pk },
        .engine_id = &sender_id,
    });
    var cache: [1]EngineSlot = undefined;
    var rx = try V3Receiver.init(.{ .users = &users, .cache = &cache, .engine_id = &own_id, .salt_seed = .{ .fixed_for_test = 1 } });
    _ = try expectNotification(try rx.receive(try makeTrap(&loop, sender, &sender_id, 1, 1, 1), clock));
    users[0].wipe();
    try testing.expectEqualSlices(u8, &@as([usm.max_key_len]u8, @splat(0)), &users[0].auth_key);
}

test "init refusals" {
    var u: ReceiverUser = undefined;
    try testing.expectError(error.MissingCredentials, u.init(.{ .name = "a", .level = .auth_no_priv }));
    try testing.expectError(error.MissingCredentials, u.init(.{ .name = "a", .level = .auth_priv, .auth = .{ .password = "xxxxxxxx" } }));
    try testing.expectError(error.BadEngineId, u.init(.{ .name = "a", .engine_id = "1234" }));
    try testing.expectError(error.BadUserName, u.init(.{ .name = &@as([33]u8, @splat('b')) }));
    const key = @as([20]u8, @splat(1));
    try testing.expectError(error.BadLocalizedKey, u.init(.{ .name = "a", .level = .auth_no_priv, .auth = .{ .localized_key = &key } }));
    try testing.expectError(error.BadLocalizedKey, u.init(.{ .name = "a", .level = .auth_no_priv, .auth = .{ .localized_key = key[0..19] }, .engine_id = &sender_id }));

    var cache: [1]EngineSlot = undefined;
    try testing.expectError(error.BadEngineId, V3Receiver.init(.{ .users = &.{}, .cache = &cache, .engine_id = "abcd" }));
    try testing.expectError(error.NoEngineCache, V3Receiver.init(.{ .users = &.{}, .cache = cache[0..0], .engine_id = &own_id }));
    var users: [1]ReceiverUser = undefined;
    try tableUser(&users[0], senderUser(.auth_priv, .hmac_sha1, .des_cbc), null);
    try testing.expectError(error.SaltSeedRequired, V3Receiver.init(.{ .users = &users, .cache = &cache, .engine_id = &own_id }));
}

test "every truncation and every flipped octet of an authPriv trap and inform: never a notification" {
    const sender = senderUser(.auth_priv, .hmac_sha1, .des_cbc);
    var w: World = undefined;
    try w.init(sender, null);
    var loop: Loop = .{ .rx = &w.rx };
    var good: [2][v3client.max_message_len]u8 = undefined;
    var glen: [2]usize = undefined;
    const t = try makeTrap(&loop, sender, &sender_id, 1, 1, 1);
    @memcpy(good[0][0..t.len], t);
    glen[0] = t.len;
    var client = v3client.V3Client.init(loop.transport(), sender, .{ .salt_seed = .{ .fixed_for_test = 7 } });
    try client.seedEngine(&own_id, clock.boots, clock.time);
    _ = try client.inform(try notification(1));
    @memcpy(good[1][0..loop.len], loop.wire());
    glen[1] = loop.len;

    for (0..2) |k| {
        const g = good[k][0..glen[k]];
        for (0..g.len) |cut| {
            if (w.rx.receive(g[0..cut], clock)) |r| switch (r) {
                .notification => return error.TruncatedAccepted,
                .rejected => {},
            } else |_| {}
        }
        var bad: [v3client.max_message_len]u8 = undefined;
        for (0..g.len) |i| {
            for ([_]u8{ 0x01, 0x04, 0x80, 0xff }) |x| {
                @memcpy(bad[0..g.len], g);
                bad[i] ^= x;
                if (w.rx.receive(bad[0..g.len], clock)) |r| switch (r) {
                    .notification => {
                        std.debug.print("octet {d} ^ {x:0>2} accepted (frame {d})\n", .{ i, x, k });
                        return error.DamagedAccepted;
                    },
                    .rejected => |rej| if (rej.reply) |reply| try testing.expect(reply.len <= rxm.max_report_len),
                } else |_| {}
            }
        }
    }
    try testing.expectError(error.MessageTooLarge, w.rx.receive(&@as([v3client.max_message_len + 1]u8, @splat(0x30)), clock));
}

test "a Report with the longest names and ids stays under max_report_len" {
    const long_id = @as([32]u8, @splat(0x80));
    var cache: [1]EngineSlot = undefined;
    var rx = try V3Receiver.init(.{ .users = &.{}, .cache = &cache, .engine_id = &long_id });
    var sp_buf: [160]u8 = undefined;
    const sp = try usm.encode(&sp_buf, .{
        .engine_id = &long_id,
        .engine_boots = std.math.maxInt(i32),
        .engine_time = std.math.maxInt(i32),
        .user_name = &@as([32]u8, @splat('u')),
        .auth_params = &.{},
        .priv_params = &.{},
    });
    var buf: [512]u8 = undefined;
    const wire = try v3.encode(&buf, .{
        .msg_id = std.math.maxInt(i32),
        .flags = .{ .reportable = true },
        .security_parameters = sp,
        .context_engine_id = &long_id,
        .pdu = .{ .type = .get_request, .request_id = std.math.maxInt(i32) },
    });
    const max_clock: rxm.LocalClock = .{ .boots = std.math.maxInt(i32), .time = std.math.maxInt(i32) };
    rx.stats = @splat(std.math.maxInt(u32) - 1);
    const r = try expectRejected(try rx.receive(wire, max_clock), .unknown_user);
    try testing.expect(r.reply.?.len <= rxm.max_report_len);
    const m = try v3.decode(r.reply.?);
    try testing.expectEqual(std.math.maxInt(i32), m.header.msg_id);
}
