// SPDX-License-Identifier: MIT

//! How much an address may get before it has proved itself, and that everything still works with less than the RFC
//! allows. What came and what went is judged by a book the tests keep themselves (`sim/book.zig`).

const std = @import("std");
const testing = std.testing;
const quic = @import("root.zig");
const connection = @import("connection.zig");
const paths = @import("connection_paths.zig");
const endpoint = @import("endpoint.zig");
const tokens = @import("token.zig");
const types = @import("types.zig");
const duo = @import("sim/duo.zig");
const netmod = @import("sim/net.zig");
const profiles = @import("sim/profiles.zig");
const real = @import("sim/real.zig");
const rigmod = @import("sim/rig.zig");
const town = @import("sim/town.zig");
const unit = @import("connection_unit_test.zig");
const Town = @import("endpoint_rules_test.zig").Rig;
const Address = quic.Address;
const Bench = unit.Bench;
const Rig = rigmod.Rig(real.Subject, real.Subject);
const Setup = real.Setup;
const World = real.World;
const ms = duo.ms;
const second = 1000 * ms;

const home = netmod.client_local[0];

fn port(n: u16) Address {
    var a = home;
    a.setPort(a.getPort() + n);
    return a;
}

// ── the whole of it, over a network ─────────────────────────────────────────

const kinds = [_]Setup{
    .{ .world = undefined },
    .{ .world = undefined, .long_chain = true },
    .{ .world = undefined, .huge_chain = true },
    .{ .world = undefined, .wide = true, .long_chain = true },
    .{ .world = undefined, .retry_hello = true },
    .{ .world = undefined, .client_auth = true, .long_chain = true },
    .{ .world = undefined, .client_cid_len = 0, .huge_chain = true },
};

fn over(w: *World, seed: u64, factor: u8, kind: Setup, link: netmod.Link, rebinds: []const netmod.Rebind) !void {
    const p: netmod.Profile = .{ .name = "factor", .up = link, .down = link, .rebinds = rebinds };
    var c = kind;
    c.world = w;
    var s = c;
    s.unproved_factor = factor;
    // Its server cannot reach a client whose address has changed before that says something.
    if (rebinds.len != 0) c.config.keep_alive_ms = 500;
    w.now_ms += 1000;
    var res = Rig.expectClean(testing.allocator, .{ .seed = seed, .profile = &p, .unproved_factor = factor, .workload = .{ .up = 30_000, .down = 60_000 }, .client_ctx = &c, .server_ctx = &s }) catch |e| {
        std.debug.print("factor {d}, seed {d}, loss {d}, rebinds {any}\n", .{ factor, seed, link.loss_pm, rebinds });
        return e;
    };
    defer res.deinit(testing.allocator);
    try testing.expect(res.complete[0] and res.complete[1]);
}

test "amplification: with a factor of 1 or 2 every handshake comes to its end, only later" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var lossy = profiles.all[0].up;
    lossy.loss_pm = 20;
    lossy.reorder_pm = 100;
    lossy.reorder_us = 15_000;
    for ([_]u8{ 1, 2 }) |factor| for (kinds, 0..) |kind, k| {
        try over(w, k + 1, factor, kind, profiles.all[0].up, &.{});
        const seeds: usize = if (@import("testkit").longForm("QUIC_FUZZ")) 6 else 3;
        for (0..seeds) |i| try over(w, 100 * k + i, factor, kind, lossy, &.{});
    };
}

test "amplification: with a factor of 1 or 2 a client is followed to another port or host at every moment" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var lossy = profiles.all[0].up;
    lossy.loss_pm = 20;
    var seed: u64 = 1;
    for ([_]u8{ 1, 2 }) |factor| for ([_]netmod.Link{ profiles.all[0].up, lossy }) |link| {
        var t: u64 = 0;
        while (t < 150_000) : (t += 10_000) {
            const change: [2]netmod.Rebind = .{ .{ .at_us = t, .kind = .port }, .{ .at_us = t + 300, .kind = .address } };
            for ([_][]const netmod.Rebind{ change[0..1], change[1..], &change }) |r| {
                try over(w, seed, factor, kinds[seed % 3], link, r);
                seed += 1;
            }
        }
    };
    try testing.expect(w.paths.followed > 100 and w.paths.validated > 80);
}

test "amplification: a server without the limit is found out" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    for ([_]u8{ 1, 2, 3 }) |factor| for ([_]bool{ false, true }) |unlimited| {
        const c: Setup = .{ .world = w };
        const s: Setup = .{ .world = w, .huge_chain = true, .unproved_factor = factor, .unlimited = unlimited };
        w.now_ms += 1000;
        var res = try Rig.run(testing.allocator, .{ .profile = &profiles.all[0], .unproved_factor = factor, .client_ctx = &c, .server_ctx = &s });
        defer res.deinit(testing.allocator);
        try testing.expectEqual(@as(?anyerror, if (unlimited) error.Amplification else null), res.violation);
    };
}

// ── its boundaries ──────────────────────────────────────────────────────────

test "amplification: a factor below 1 or above 3 is refused" {
    const good: connection.Config = .{};
    for ([_]u8{ 0, 1, 3, 4, 255 }) |factor| {
        const allowed = factor == 1 or factor == 3;
        const cfg: endpoint.Config = .{ .connection = &good, .server = true, .unix_at_zero = 0, .unproved_factor = factor };
        if (allowed) try cfg.check() else try testing.expectError(error.InvalidConfig, cfg.check());
        const made = Bench.init(.{ .world = undefined, .unproved_factor = factor }, null);
        if (!allowed) try testing.expectError(error.InvalidConfig, made) else {
            var b = try made;
            b.deinit();
        }
    }
}

test "amplification: headers are those of the address family, also for IPv4 behind a socket for both" {
    try testing.expectEqual(@as(u8, 28), types.headerOctets(&home));
    var six: Address = .{ .ip6 = .{ .bytes = @splat(0), .port = 1 } };
    try testing.expectEqual(@as(u8, 48), types.headerOctets(&six));
    six.ip6.bytes[10] = 0xff;
    try testing.expectEqual(@as(u8, 48), types.headerOctets(&six));
    six.ip6.bytes[11] = 0xff;
    try testing.expectEqual(@as(u8, 28), types.headerOctets(&six));
}

test "amplification: with a factor of 1 the smallest question goes out for a datagram as long, and not for a shorter one" {
    for ([_]u8{ 0, 8, 20 }) |cid_len| for ([_]u8{ 1, 2, 3 }) |factor| for ([_]bool{ true, false }) |enough| {
        var b: Bench = try .connected(.{ .world = undefined, .client_cid_len = cid_len, .unproved_factor = factor }, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        // First octet, connection ID, a short number, PATH_CHALLENGE, tag.
        const least: u64 = if (factor == 3) 72 else 1 + @as(u64, cid_len) + 1 + 9 + 16;
        const long: usize = if (factor == 3) 31 else @max(31, least);
        d.outside = port(1);
        d.arrive(port(1), try d.forge(0, &.{.ping}, .{ .pad_to = long }));
        try testing.expect(s.path.remote.eql(&port(1)) and !s.path.validated);
        const head: u64 = if (factor == 3) 0 else 28;
        try testing.expectEqual(long + head, s.path.received);
        try testing.expectEqual(least, paths.askSizeHere(s));
        // What it takes of the budget, or one octet less.
        s.path.sent = factor * s.path.received - head - least + @intFromBool(!enough);
        const before = s.path.sent;
        const n = try d.send(1);
        const here = s.path.sent - before;
        if (!enough) {
            try testing.expect(here == 0 and s.path.asked == 0 and s.path.ask and s.recovery.amplification_blocked);
            continue;
        }
        try testing.expect(n >= 1 and s.path.asked == 1 and here == least + head);
        try testing.expectEqual(@as(u64, 0), s.path.budget());
        // And it is enough: the client answers, and the address is proved. Its first answer has the number of the
        // datagram that was forged, so it takes a second question.
        try d.wait(3 * second);
        try testing.expect(s.path.validated and s.stats.paths_validated == 1);
    };
}

test "amplification: with a factor of 1 a client whose packets are small pays for the question with the second" {
    var b: Bench = try .connected(.{ .world = undefined, .client_cid_len = 20, .unproved_factor = 1 }, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    d.outside = port(1);
    d.client().ping_owed = true;
    _ = try d.send(0);
    try d.deliver(1);
    try testing.expect(!s.path.validated and s.path.received < 28 + paths.askSizeHere(s));
    _ = try d.send(1);
    try testing.expect(s.path.asked == 0 and s.path.ask);
    // Nobody answers it, so its own timer brings the rest.
    const start = d.now;
    try d.wait(2 * second);
    try testing.expect(s.path.validated and s.path.remote.eql(&port(1)) and d.now - start <= 2 * second);
}

test "amplification: with a small factor a proof has twice the time" {
    for ([_]u8{ 1, 2, 3 }) |factor| {
        var b: Bench = try .connected(.{ .world = undefined, .unproved_factor = factor }, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        d.arrive(port(1), try d.forge(0, &.{.ping}, .{ .pad_to = 200 }));
        try testing.expectEqual(d.now + @as(u64, if (factor == 3) 3 else 6) * 999 * ms, s.validation.ends_at.?);
    }
}

test "amplification: a side address that pays for one frame gets the answer first, and the question when it has paid again" {
    var b: Bench = try .connected(.{ .world = undefined, .unproved_factor = 1 }, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    // It only probes, so nobody moves.
    const least = 1 + 8 + 1 + 9 + 16;
    d.arrive(port(1), try d.forge(0, &.{.{ .path_challenge = "question".* }}, .{ .pad_to = least + 5 }));
    // The answer is filled up with what there is, so nothing is left over.
    try testing.expect(s.path.remote.eql(&home));
    const p = &s.side_paths.?.slots[0].?;
    p.ask = true;
    try testing.expectEqual(@as(usize, 1), try d.send(1));
    try testing.expect(p.answer == null and p.ask and p.asked == 0 and p.budget() == 0);
    d.lose(0);
    d.arrive(port(1), try d.forge(0, &.{.{ .padding = 1 }}, .{ .pad_to = least }));
    _ = try d.send(1);
    try testing.expect(!p.ask and p.asked == 1 and p.sent == p.received);
}

test "amplification: with a factor of 1 the figures of a connection never show more sent than received" {
    var b: Bench = try .connected(.{ .world = undefined, .unproved_factor = 1 }, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const was = s.stats;
    _ = try s.write(try s.openStream(.uni), &@as([8000]u8, @splat('a')));
    // The headers of many small datagrams pay for the payload of a few large ones.
    for (0..20) |_| d.arrive(port(1), try d.forge(0, &.{.ping}, .{ .pad_to = 40 }));
    for (0..10) |_| _ = try d.send(1);
    const in = s.stats.unproved_octets_received - was.unproved_octets_received;
    const out = s.stats.unproved_octets_sent - was.unproved_octets_sent;
    try testing.expectEqual(@as(u64, 20 * (40 + 28)), in);
    try testing.expect(!s.path.validated and out > 20 * 40 and out <= in);
    try testing.expectEqual([2]u64{ s.path.received, s.path.sent }, .{ in, out });
}

test "amplification: what is kept for later questions pays for them when their packet number has become longer" {
    var b: Bench = try .connected(.{ .world = undefined, .unproved_factor = 1 }, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const space = &s.recovery.spaces[@backingInt(@import("recovery.zig").Space.application)];
    // The next number is the last that one octet is enough for.
    space.next = s.recovery.largestAcked(.application).? + 128;
    _ = try s.write(try s.openStream(.uni), &@as([8000]u8, @splat('a')));
    d.arrive(port(1), try d.forge(0, &.{.ping}, .{ .pad_to = 400 }));
    const short = paths.askSizeHere(s);
    // Nobody there answers.
    for (0..100) |_| {
        _ = try d.send(1);
        d.lose(0);
        if (s.validation.ends_at == null or s.path.asked == paths.max_challenges) break;
        d.now = @max(d.now, s.nextTimeout().?);
        s.handleTimeout(d.now);
    }
    try testing.expectEqual(short + 1, paths.askSizeHere(s));
    try testing.expectEqual(paths.max_challenges, s.path.asked);
}

test "amplification: a client that stops its timer as early as it may comes in with every factor, with loss too" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    for ([_]u8{ 3, 2, 1 }) |factor| for (kinds, 0..) |kind, k| for ([_]u16{ 0, 20, 60 }) |loss| {
        var link = profiles.all[0].up;
        link.loss_pm = loss;
        var c = kind;
        c.impatient = true;
        const seeds: usize = if (@import("testkit").longForm("QUIC_FUZZ")) 3 else 2;
        for (0..seeds) |i| try over(w, 1000 * k + i, factor, c, link, &.{});
    };
}

// ── an endpoint, and addresses that are forged ──────────────────────────────

/// In threes of IPv4, of IPv6, and of IPv4 as a socket for both families writes it.
fn victim(k: usize) Address {
    if (k / 3 % 3 == 0) return .{ .ip4 = .{ .bytes = .{ 203, 0, 113, @intCast(k) }, .port = 53 } };
    var a: Address = .{ .ip6 = .{ .bytes = @splat(0), .port = 53 } };
    if (k / 3 % 3 == 1) a.ip6.bytes[0..4].* = .{ 0x20, 0x01, 0x0d, 0xb8 } else a.ip6.bytes[10..12].* = .{ 0xff, 0xff };
    a.ip6.bytes[15] = @intCast(k);
    return a;
}

/// Everything an attacker can send in the name of others: first datagrams of good clients, the same again, every
/// kind that is answered without a connection, and noise.
fn flood(r: *Town) !endpoint.Stats {
    const t = r.t;
    const sent = try r.initial(.{});
    const good: [1200]u8 = sent[0..1200].*;
    // Whose they are comes in, and is out of the picture.
    try t.run(20 * second);
    const was = r.server().stats();
    var prng: std.Random.DefaultPrng = .init(11);
    const random = prng.random();
    for (0..60) |k| {
        const a = victim(k);
        const to = t.hosts[0].address;
        for (0..1 + k % 3) |i| try t.throw(t.now + i * 300 * ms, a, to, .not_ect, &good);
        var x: [1500]u8 = undefined;
        random.bytes(&x);
        x[0] |= 0xc0;
        // A version nobody speaks, and connection IDs of the greatest length.
        x[5] = 255;
        x[6 + 255] = 255;
        try t.throw(t.now + ms, a, to, .not_ect, x[0..1200]);
        for ([_]usize{ 30, 42, 43, 44, 60, 1200 }) |len| {
            random.bytes(&x);
            x[0] = x[0] & 0x7f | 0x40;
            try t.throw(t.now + 2 * ms, a, to, .not_ect, x[0..len]);
        }
        // The token of a Retry that is none of ours is refused at once.
        random.bytes(&x);
        x[0] = 0xc3;
        std.mem.writeInt(u32, x[1..5], 1, .big);
        x[5] = 8;
        x[14] = 8;
        x[23] = 0x40;
        x[24] = tokens.retry_len;
        x[25] = @backingInt(tokens.Kind.retry);
        std.mem.writeInt(u16, x[25 + tokens.retry_len ..][0..2], 0x4000 | 1000, .big);
        try t.throw(t.now + 3 * ms, a, to, .not_ect, x[0..1200]);
    }
    return was;
}

fn floodAndRun(r: *Town) !void {
    _ = try flood(r);
    try r.t.run(20 * second);
}

test "amplification: whatever comes from forged addresses, none gets more than the factor allows" {
    for ([_]u8{ 1, 2, 3 }) |factor| for ([_]u32{ 0, 20, 1000 }) |retry_from| {
        var r: Town = try .init(.{ .book = true, .server = .{
            .connection = undefined,
            .server = true,
            .max_connections = 400,
            .unix_at_zero = 1_797_984_000,
            .answers_per_second = 10_000,
            .unproved_factor = factor,
            .retry_from = .{ .handshakes = retry_from, .octets = 32 << 20 },
        } });
        defer r.deinit();
        const t = r.t;
        t.tls.certificate = .{ .fixed = &r.w.ck_huge };
        const was = try flood(&r);
        // Until the last handshake of nobody has timed out.
        try t.run(20 * second);
        const s = r.server().stats();
        try testing.expect(s.connections == 0 and s.negotiations >= 60 and s.resets >= 60);
        if (retry_from == 0) try testing.expect(s.accepted == was.accepted and s.retries >= 60) else try testing.expect(s.accepted >= was.accepted + @min(retry_from, 60));
        // The server's figures are those of the book.
        var in: u64 = 0;
        var out: u64 = 0;
        for (t.book.?.pages.items) |*p| {
            if (p.addr.getPort() != 53) continue;
            try testing.expect(!p.proved);
            const here = p.sums(factor);
            in += here[0];
            out += here[1];
        }
        try testing.expect(t.book.?.watched > 100 and out > 0);
        try testing.expectEqual(in, s.unproved_octets_received + s.ended.unproved_octets_received - was.unproved_octets_received - was.ended.unproved_octets_received);
        try testing.expectEqual(out, s.unproved_octets_sent + s.ended.unproved_octets_sent - was.unproved_octets_sent - was.ended.unproved_octets_sent);
        try testing.expectEqual(was.retry_clients, s.retry_clients);
        try testing.expect(out <= factor * in);
        // Somebody who is there comes in as ever.
        const n = try t.connect(0, .{ .octets = 50_000 });
        try t.run(20 * second);
        try testing.expectEqual(town.End.done, t.ends.items[n]);
        try testing.expectEqual(was.retry_clients + @intFromBool(retry_from == 0), r.server().stats().retry_clients);
    };
}

test "amplification: an endpoint whose connections have no limit is found out" {
    for ([_]u8{ 1, 3 }) |factor| {
        var r: Town = try .init(.{ .book = true, .unlimited = true, .server = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000, .unproved_factor = factor } });
        defer r.deinit();
        r.t.tls.certificate = .{ .fixed = &r.w.ck_huge };
        try testing.expectError(error.Amplification, floodAndRun(&r));
    }
}

// ── changed while it runs ───────────────────────────────────────────────────

test "address check: another value holds for the clients that come after it" {
    var live: endpoint.AddressCheck.Shared = .init(.{});
    var r: Town = try .init(.{ .server = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000, .retry_from = .{ .handshakes = 0, .octets = 32 << 20 }, .unproved_factor = 2, .address_check = &live } });
    defer r.deinit();
    const e = r.server();
    const sent = try r.initial(.{});
    // The value counts, and not what the configuration has beside it.
    const first = try e.accept(r.t.now, r.hit(e, victim(1), r.copy(sent)).?.incoming, .{ .tls = &r.t.tls });
    try testing.expectEqual(@as(u8, 3), e.get(first).?.path.factor);
    // Always: everybody new is asked first, and who is in stays as he came in.
    live.store(.{ .retry_from = 0, .unproved_factor = 1 }, .monotonic);
    try testing.expect(r.hit(e, victim(2), r.copy(sent)).? == .reply);
    try testing.expectEqual(@as(u64, 1), e.stats().retries);
    try testing.expectEqual(@as(u8, 3), e.get(first).?.path.factor);
    // From so many on, and not from one less.
    live.store(.{ .retry_from = 3, .unproved_factor = 1 }, .monotonic);
    const next = try e.accept(r.t.now, r.hit(e, victim(3), r.copy(sent)).?.incoming, .{ .tls = &r.t.tls });
    try testing.expectEqual(@as(u8, 1), e.get(next).?.path.factor);
    _ = try e.accept(r.t.now, r.hit(e, victim(4), r.copy(sent)).?.incoming, .{ .tls = &r.t.tls });
    try testing.expect(r.hit(e, victim(5), r.copy(sent)).? == .reply);
    // What is no factor is the nearest that is one.
    for ([_][2]u8{ .{ 0, 1 }, .{ 200, 3 } }, 6..) |x, k| {
        live.store(.{ .retry_from = 1000, .unproved_factor = x[0] }, .monotonic);
        const h = try e.accept(r.t.now, r.hit(e, victim(k), r.copy(sent)).?.incoming, .{ .tls = &r.t.tls });
        try testing.expectEqual(x[1], e.get(h).?.path.factor);
    }
}

test "address check: always, and a client with a token of an earlier visit is not asked, but has the limit" {
    var live: endpoint.AddressCheck.Shared = .init(.{ .retry_from = 0, .unproved_factor = 1 });
    var r: Town = try .init(.{ .book = true, .server = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000, .address_check = &live } });
    defer r.deinit();
    const n = try r.t.connect(0, .{});
    try r.t.run(5 * second);
    try testing.expectEqual(town.End.done, r.t.ends.items[n]);
    try testing.expectEqual([3]u64{ 1, 1, 0 }, .{ r.server().stats().retries, r.server().stats().retry_clients, r.server().stats().token_clients });
    const again = try r.t.connect(0, .{ .token = true });
    const e = r.server();
    const id = r.hit(e, r.t.hosts[1].address, (try r.transmit(again)).?).?.incoming;
    try testing.expectEqual(.new_token, e.incoming(id).?.validated);
    const h = try e.accept(r.t.now, id, .{ .tls = &r.t.tls });
    try testing.expect(!e.get(h).?.path.validated and e.get(h).?.path.factor == 1);
    try testing.expectEqual([3]u64{ 1, 1, 1 }, .{ e.stats().retries, e.stats().retry_clients, e.stats().token_clients });
}
