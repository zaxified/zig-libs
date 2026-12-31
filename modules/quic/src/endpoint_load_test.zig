// SPDX-License-Identifier: MIT

//! Turns, timers and the full socket; what handshakes under way hold; what one connection costs; no
//! memory at any step; and the end of an endpoint.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const quic = @import("root.zig");
const connection = @import("connection.zig");
const endpoint = @import("endpoint.zig");
const duo = @import("sim/duo.zig");
const town = @import("sim/town.zig");
const api = @import("sim/api.zig");
const frame = @import("frame.zig");
const Rig = @import("endpoint_rules_test.zig").Rig;
const Address = quic.Address;
const End = town.End;
const Endpoint = endpoint.Endpoint;
const Handle = endpoint.Handle;
const ms = town.ms;
const second = 1000 * ms;

/// Without AES instructions std keeps key schedules bitsliced, and a handshake holds 94 KB, not 36.
const soft_aes = @sizeOf(@import("quic-crypto").PacketKey) > 1024;

const base: endpoint.Config = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000 };

fn stats() bool {
    return testkit.getEnv("QUIC_SIM_STATS") != null;
}

fn at(k: u16) Address {
    return .{ .ip4 = .{ .bytes = .{ 198, 51, @truncate(k >> 8), @truncate(k) }, .port = 4433 } };
}

/// The handles of an endpoint's connections, by slot.
fn handles(e: *Endpoint, out: []Handle) []Handle {
    var n: usize = 0;
    for (e.slots, 0..) |*s, i| if (s.c != null) {
        out[n] = .{ .index = @intCast(i), .generation = s.generation };
        n += 1;
    };
    return out[0..n];
}

// ── turns ───────────────────────────────────────────────────────────────────

test "endpoint: turns come in the order they were asked for, and the busy wait with the rest" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    for (0..4) |_| {
        _ = try r.t.connect(0, .{ .stay = true });
        try r.t.run(100 * ms);
    }
    const e = r.t.hosts[1].workers[0].e;
    var buf: [4]Handle = undefined;
    const h = handles(e, &buf);
    try testing.expectEqual(@as(usize, 4), h.len);
    const now = r.t.now;
    try testing.expect(e.next(now) == null);
    // The first deadline of all of them.
    var least: u64 = std.math.maxInt(u64);
    for (h) |x| least = @min(least, e.get(x).?.nextTimeout().?);
    try testing.expectEqual(@as(?u64, least), e.nextTimeout());
    for ([_]usize{ 2, 0, 3, 1, 2, 0 }) |i| e.wake(h[i]);
    try testing.expectEqual(@as(?u64, 0), e.nextTimeout());
    for ([_]usize{ 2, 0, 3, 1 }) |i| {
        try testing.expectEqual(h[i], e.next(now).?);
        // The greedy one is back at the end of the line.
        if (i == 2) e.wake(h[2]);
    }
    for (0..3) |_| {
        try testing.expectEqual(h[2], e.next(now).?);
        e.wake(h[2]);
    }
    // One whose time comes has its turn after one of the greedy one, and its timeout was seen to.
    r.t.now = least;
    var is_due: [4]bool = undefined;
    for (h, &is_due) |x, *y| y.* = e.get(x).?.nextTimeout().? == least;
    try testing.expect(!is_due[2]);
    try testing.expectEqual(h[2], e.next(least).?);
    e.wake(h[2]);
    const due = e.next(least).?;
    try testing.expect(is_due[due.index]);
    try testing.expect((e.get(due).?.nextTimeout() orelse least + 1) > least);
    e.rearm(due, null);
    // It leaves the lists from anywhere: first, middle, last.
    for (h) |x| e.wake(x);
    for ([_]usize{ 1, 0, 3, 2 }) |i| r.t.hosts[1].workers[0].let(h[i]);
    try testing.expect(e.next(least) == null and e.nextTimeout() == null);
    try testing.expectEqual(@as(usize, 0), e.timers.len);
}

test "endpoint: of two whose time has come both have their turn, though the owner does nothing with it" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    for (0..2) |_| _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    const e = r.t.hosts[1].workers[0].e;
    const late = r.t.now + 3600 * second;
    const a = e.next(late).?;
    const b = e.next(late).?;
    try testing.expect(a.index != b.index);
    try testing.expect(e.next(late) == null);
    try testing.expect(e.nextTimeout() == null);
}

test "endpoint: what runs over a connection has a time of its own" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    const e = r.t.hosts[1].workers[0].e;
    var buf: [1]Handle = undefined;
    const h = handles(e, &buf)[0];
    const c = e.get(h).?;
    const own = c.nextTimeout().?;
    // The earlier of the two counts, and each call says it anew.
    for ([_]?u64{ own + 5, null, own - 1000, own - 500, own }, [_]u64{ own, own, own - 1000, own - 500, own }) |also, first| {
        e.rearm(h, also);
        try testing.expectEqual(@as(?u64, first), e.nextTimeout());
    }
    // It gives a turn, one, and is not the connection's: that has nothing to see to yet.
    e.rearm(h, own - 1000);
    try testing.expect(e.next(own - 1001) == null);
    try testing.expectEqual(h, e.next(own - 1000).?);
    try testing.expectEqual(@as(?u64, own), c.nextTimeout());
    try testing.expect(e.next(own - 1000) == null and e.nextTimeout() == null);
    // One that is over gives a turn at once, and no other when the owner has seen to it.
    e.rearm(h, own - 1001);
    try testing.expectEqual(h, e.next(own - 1000).?);
    e.rearm(h, own - 999);
    try testing.expect(e.next(own - 1000) == null);
    try testing.expectEqual(@as(?u64, own - 999), e.nextTimeout());
    // One that is held has none, until its next turn.
    e.hold(h);
    e.rearm(h, own - 999);
    try testing.expect(e.nextTimeout() == null and e.next(own - 999) == null);
    e.writable();
    try testing.expectEqual(h, e.next(own - 999).?);
    e.rearm(h, own - 998);
    try testing.expectEqual(@as(?u64, own - 998), e.nextTimeout());
    // Both at once: the connection's is seen to.
    e.rearm(h, own);
    try testing.expectEqual(h, e.next(own).?);
    try testing.expect((c.nextTimeout() orelse own + 1) > own);
}

test "endpoint: a connection that waits for nothing has the time of what runs over it" {
    var r: Rig = try .init(.{ .server_connection = .{ .idle_timeout_ms = 0 }, .client_connection = .{ .idle_timeout_ms = 0 } });
    defer r.deinit();
    _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(10 * second);
    const e = r.t.hosts[1].workers[0].e;
    var buf: [1]Handle = undefined;
    const h = handles(e, &buf)[0];
    try testing.expect(e.get(h).?.nextTimeout() == null and e.nextTimeout() == null);
    e.rearm(h, r.t.now + 7);
    try testing.expectEqual(@as(?u64, r.t.now + 7), e.nextTimeout());
    try testing.expectEqual(h, e.next(r.t.now + 7).?);
    e.rearm(h, r.t.now + 9);
    e.rearm(h, null);
    try testing.expect(e.nextTimeout() == null);
}

test "endpoint: a full socket: those held come first and in order, and nobody spins" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    for (0..4) |_| _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    const e = r.t.hosts[1].workers[0].e;
    var buf: [4]Handle = undefined;
    const h = handles(e, &buf);
    const now = r.t.now;
    for (h[0..3]) |x| e.wake(x);
    try testing.expectEqual(h[0], e.next(now).?);
    e.hold(h[0]);
    // Another one may have a turn to read, and finds the socket as full.
    try testing.expectEqual(h[1], e.next(now).?);
    e.hold(h[1]);
    try testing.expectEqual(h[2], e.next(now).?);
    e.rearm(h[2], null);
    // Nothing is ready: the driver sleeps until the timer of one that is not held.
    try testing.expectEqual(@as(?u64, @min(e.get(h[2]).?.nextTimeout().?, e.get(h[3]).?.nextTimeout().?)), e.nextTimeout());
    // Neither a wake, nor a rearm, nor a datagram, nor its own time gives one that is held a turn.
    e.wake(h[0]);
    e.rearm(h[0], null);
    try testing.expectEqual(@as(usize, 2), e.timers.len);
    e.hold(h[0]);
    var chaff: [60]u8 = @splat(0x41);
    @memcpy(chaff[1..9], e.get(h[0]).?.local_cid.slice());
    try testing.expect(r.hit(e, r.t.hosts[0].address, &chaff) == null);
    try testing.expectEqual(@as(u64, 1), e.get(h[0]).?.stats.datagrams_received - e.get(h[1]).?.stats.datagrams_received);
    try testing.expect(e.next(now) == null);
    try testing.expect(e.nextTimeout().? != 0);
    e.wake(h[3]);
    e.writable();
    try testing.expectEqual(@as(?u64, 0), e.nextTimeout());
    for (h[0..2]) |x| {
        try testing.expectEqual(x, e.next(now).?);
        e.rearm(x, null);
    }
    try testing.expectEqual(h[3], e.next(now).?);
    e.rearm(h[3], null);
    try testing.expect(e.next(now) == null);
    // All held: only the socket can wake the driver, whatever the time.
    for (h) |x| e.wake(x);
    while (e.next(now)) |x| e.hold(x);
    try testing.expect(e.nextTimeout() == null);
    try testing.expect(e.next(now + 3600 * second) == null);
    e.release(h[1]);
    r.t.hosts[1].workers[0].apps[h[1].index].used = false;
    e.writable();
    // The time that passed is seen to now.
    try testing.expectEqual(h[0], e.next(now + 3600 * second).?);
    try testing.expect(e.get(h[0]).?.isOver());
    e.hold(h[0]);
    try testing.expectEqual(@as(?u64, null), e.nextTimeout());
}

// ── memory ──────────────────────────────────────────────────────────────────

/// Octets of the clients that wait: a chunk for each datagram.
fn kept(e: *const Endpoint) usize {
    var n: usize = 0;
    for (e.waiting) |*w| if (w.used) {
        n += @as(usize, w.count) * e.pool.chunk_size;
    };
    return n;
}

/// `half_open` is what its connections hold, and all there is when there are no others.
fn exact(e: *Endpoint) !void {
    _ = e.stats();
    var load: endpoint.Load = .{ .handshakes = 0, .octets = 0 };
    for (e.slots) |*s| if (s.half_open) {
        load.handshakes += 1;
        load.octets += @intCast(s.octets);
    };
    try testing.expectEqual(load, e.half_open);
    if (load.handshakes == e.used) try testing.expectEqual(e.inUse(), load.octets + kept(e));
}

/// A client that sends an Initial and takes the server's flight; from there on by hand.
const Half = struct {
    number: u32,
    from: Address,
    h: Handle,

    fn begin(r: *Rig, e: *Endpoint, k: u16) !Half {
        const n = try r.t.connect(0, .{});
        const id = r.hit(e, at(k), (try r.transmit(n)).?).?.incoming;
        return .{ .number = n, .from = at(k), .h = try e.accept(r.t.now, id, .{ .tls = &r.t.tls }) };
    }

    /// The server's flight goes to the client, and nothing of what the client says comes back.
    fn flight(x: *const Half, r: *Rig, e: *Endpoint) !void {
        var out: [1500]u8 = undefined;
        while (e.next(r.t.now)) |h| {
            while (e.get(h).?.transmit(r.t.now, &out, 1)) |t| {
                if (h == x.h) r.clientOf(x.number).receive(r.t.now, .{ .local = r.t.hosts[1].address, .remote = r.t.hosts[0].address, .bytes = out[0..t.len] });
            }
            e.rearm(h, null);
        }
    }

    fn attack(x: *const Half, r: *Rig, e: *Endpoint, frames: []const frame.Frame, o: duo.Duo.Forge) !void {
        var made: [2048]u8 = undefined;
        try testing.expect(r.hit(e, x.from, try duo.Duo.forgeOf(r.clientOf(x.number), r.t.now, &made, frames, o)) == null);
    }
};

test "endpoint: what a handshake holds is known to the octet, whatever its client sends" {
    // Its ClientHello in one datagram, and in two.
    for ([_]u16{ 0, 1000 }) |wide| try holds(wide);
}

fn holds(wide: u16) !void {
    var r: Rig = try .init(.{ .wide = wide });
    defer r.deinit();
    const e = r.server();
    var held: u64 = 0;
    for (0..3) |k| {
        const x: Half = try .begin(&r, e, @intCast(k));
        try exact(e);
        const born = e.half_open.octets - held;
        if (wide != 0) try testing.expect(r.hit(e, x.from, (try r.transmit(x.number)).?) == null);
        try x.flight(&r, e);
        try exact(e);
        const answered = e.half_open.octets - held;
        // Packets kept because the keys are not there yet: more than are taken.
        for (0..6) |_| try x.attack(&r, e, &.{.ping}, .{ .pad_to = 1200 });
        try exact(e);
        const early = e.half_open.octets - held;
        // Its last flight but for the first octet, as far as the window goes and beyond.
        const data: [1000]u8 = @splat('c');
        var from: u62 = 1;
        while (from < 32 * 1024) : (from += 1000) {
            if (e.get(x.h).?.isOver()) break;
            try x.attack(&r, e, &.{.{ .crypto = .{ .offset = from, .data = &data } }}, .{ .level = .handshake });
            try exact(e);
        }
        const most = e.half_open.octets - held;
        if (stats()) std.debug.print("half open: {d} accepted, {d} answered, {d} with kept packets, {d} at most, {d} of CRYPTO\n", .{ born, answered, early, most, from });
        // SPEC, "What it costs".
        try testing.expect(answered <= @as(usize, if (soft_aes) 104 else 36) * 1024);
        try testing.expect(most <= @as(usize, if (soft_aes) 124 else 52) * 1024);
        held = e.half_open.octets;
    }
    // One that failed still counts, until it is released.
    try testing.expectEqual(@as(u32, 3), e.stats().half_open.handshakes);
    var buf: [3]Handle = undefined;
    for (handles(e, &buf)) |h| e.release(h);
    try testing.expectEqual(endpoint.Load{ .handshakes = 0, .octets = 0 }, e.stats().half_open);
    try testing.expectEqual(@as(usize, 0), e.inUse());
}

test "endpoint: what other calls allocate is not put on the connection asked for last" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    const x: Half = try .begin(&r, e, 0);
    var sent: [1200]u8 = undefined;
    sent = (try r.initial(.{}))[0..1200].*;
    const Call = enum { accept, connect, retry, refuse, ignore, receive, close };
    for (std.enums.values(Call), 1..) |call, k| {
        const id = r.hit(e, at(@intCast(k)), r.copy(&sent)).?.incoming;
        const own = e.stats().half_open.octets;
        _ = e.get(x.h).?;
        switch (call) {
            .accept => {
                const h = try e.accept(r.t.now, id, .{ .tls = &r.t.tls });
                try exact(e);
                _ = e.get(x.h).?;
                e.release(h);
            },
            .connect => {
                e.ignore(id);
                _ = e.get(x.h).?;
                // With what an application of the client's host has, which does nothing with it now.
                const h = try e.connect(r.t.now, .{ .local = at(0), .remote = at(200), .tls = &r.t.hosts[1].workers[0].apps[0].held.?.options });
                try testing.expectEqual(own, e.stats().half_open.octets);
                e.release(h);
            },
            .retry => try testing.expect(e.retry(r.t.now, id, &r.reply) != null),
            .refuse => try testing.expect(e.refuse(r.t.now, id, &r.reply) != null),
            .ignore => e.ignore(id),
            .receive => {
                const other = r.hit(e, at(100), r.copy(&sent)).?.incoming;
                try exact(e);
                e.ignore(other);
                e.ignore(id);
            },
            .close => e.close(r.t.now, second, 0, ""),
        }
        try exact(e);
        if (call != .close) try testing.expectEqual(own, e.stats().half_open.octets);
    }
}

test "endpoint: what a handshake holds is known through all its timeouts" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    const x: Half = try .begin(&r, e, 0);
    // Or it would have nothing more to say to this address.
    e.get(x.h).?.path.validated = true;
    const other: Half = try .begin(&r, e, 1);
    try x.flight(&r, e);
    // The client is never heard again. The owner looks at the other one before each turn.
    var turns: usize = 0;
    while (!e.get(x.h).?.isOver()) : (turns += 1) {
        r.t.now = e.nextTimeout().?;
        _ = e.get(other.h).?;
        const h = e.next(r.t.now).?;
        try exact(e);
        var out: [1500]u8 = undefined;
        while (e.get(h).?.transmit(r.t.now, &out, 1)) |_| try exact(e);
        e.rearm(h, null);
        try exact(e);
    }
    try testing.expect(turns > 3);
}

test "endpoint: a client that waits comes in below the second limit, not at it" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    const x: Half = try .begin(&r, e, 0);
    const n = try r.t.connect(0, .{});
    var first: [1200]u8 = undefined;
    @memcpy(&first, (try r.transmit(n)).?[0..1200]);
    const id = r.hit(e, at(1), r.copy(&first)).?.incoming;
    const cfg = &r.t.server().cfg;
    cfg.drop_from.octets = e.stats().half_open.octets;
    try testing.expectError(error.TooMany, e.accept(r.t.now, id, .{ .tls = &r.t.tls }));
    // Nor does one that comes now wait.
    const m = try r.t.connect(0, .{});
    try testing.expect(r.hit(e, at(2), (try r.transmit(m)).?) == null);
    try testing.expectEqual([2]u64{ 1, 1 }, [2]u64{ e.stats().dropped_full, e.stats().waiting });
    // Nor when there is no place for another connection.
    cfg.max_connections = 2;
    cfg.drop_from.octets += 1;
    try testing.expect(r.hit(e, at(3), r.copy(&first)) == null);
    try testing.expectEqual(@as(u64, 2), e.stats().dropped_full);
    cfg.max_connections = base.max_connections;
    cfg.drop_from.octets -= 1;
    cfg.drop_from.octets += 1;
    const h = try e.accept(r.t.now, id, .{ .tls = &r.t.tls });
    try testing.expect(h.index != x.h.index);
}

test "endpoint: as many connections are kept for reuse as the owner said" {
    var c = base;
    c.spare_connections = 2;
    var r: Rig = try .init(.{ .server = c });
    defer r.deinit();
    const e = r.server();
    var all: [4]Half = undefined;
    for (&all, 0..) |*x, k| x.* = try .begin(&r, e, @intCast(k));
    for (&all, 1..) |*x, k| {
        e.release(x.h);
        try testing.expectEqual(@min(k, 2), e.spare_count);
    }
    _ = try Half.begin(&r, e, 9);
    try testing.expectEqual(@as(u32, 1), e.spare_count);
}

test "endpoint: every connection has a seed of its own" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    var seen: [3]u64 = undefined;
    for (&seen, 0..) |*x, k| {
        const h: Half = try .begin(&r, e, @intCast(k));
        const c = e.get(h.h).?;
        x.* = c.random_state;
        for (seen[0..k]) |y| try testing.expect(x.* != y);
        // A client without a token has not proved its address.
        try testing.expect(!c.path.validated);
    }
}

test "endpoint: the tables have room for the rows a connection may have" {
    // At a server four connection IDs, how it began and the peer's reset token, from the address before
    // as well; a client did not begin at anybody and its server stays where it is; and without connection IDs there is the address in their place.
    const cfg: connection.Config = .{};
    for ([_]struct { bool, u8, usize }{ .{ true, 8, 7 * 70 + 1 }, .{ false, 8, 5 * 70 }, .{ false, 0, 2 * 70 } }) |x| {
        const c: endpoint.Config = .{ .connection = &cfg, .server = x[0], .cid_len = x[1], .max_connections = 70, .max_waiting = 1, .unix_at_zero = 0 };
        var e: Endpoint = undefined;
        try e.init(testing.allocator, &c, &@splat(1));
        defer e.deinit();
        try testing.expectEqual(try std.math.ceilPowerOfTwo(usize, x[2] + x[2] / 3 + 1), e.routes.places.len);
    }
}

fn always(_: ?*anyopaque, _: []const u8, _: i64) bool {
    return true;
}

test "endpoint: half-open clients with 0-RTT that send all they may stay under the bound" {
    const more: u64 = if (soft_aes) 1 << 20 else 0;
    const limit: endpoint.Load = .{ .handshakes = 100, .octets = (2 << 20) + more };
    const drop: endpoint.Load = .{ .handshakes = 100, .octets = (5 << 18) + more };
    var c = base;
    c.retry_from = limit;
    c.drop_from = drop;
    var r: Rig = try .init(.{ .server = c, .early = true });
    defer r.deinit();
    const e = r.server();
    _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    // The attacker has a ticket for each connection. Here they are one, and nobody minds.
    r.w.early.replay = .{ .ctx = null, .admit = always };
    const sessions = r.w.sessions;
    const cache = r.w.cache;
    const connected = e.inUse();
    const data: [1100]u8 = @splat('0');
    var most: u64 = 0;
    var clients: u16 = 0;
    var taken: usize = 0;
    var refused: usize = 0;
    var all: [30]Half = undefined;
    var n_all: usize = 0;
    // What this many hold when nobody sends more is well below; then nobody else comes in.
    while (clients < 30) : (clients += 1) {
        // All of them at once. Ten streams each, that begin behind a gap so that nothing can be read.
        if (clients == 20) for (0..70) |i| for (all[0..n_all]) |*x| {
            const frames = [_]frame.Frame{.{ .stream = .{ .id = @fromBackingInt(@as(u62, @intCast(i % 10 * 4))), .offset = @intCast(1 + i / 10 * data.len), .data = &data, .fin = false } }};
            const before = e.get(x.h).?.stats.packets_received;
            try x.attack(&r, e, &frames, .{ .level = .early });
            taken += @intCast(e.get(x.h).?.stats.packets_received - before);
            most = @max(most, e.stats().half_open.octets);
            try testing.expect(!e.get(x.h).?.isOver());
        };
        r.w.sessions = sessions;
        r.w.cache = cache;
        const n = try r.t.connect(0, .{});
        const o = r.hit(e, at(clients), (try r.transmit(n)).?);
        if (o == null or o.? == .reply) {
            refused += 1;
            continue;
        }
        const x: Half = .{ .number = n, .from = at(clients), .h = try e.accept(r.t.now, o.?.incoming, .{ .tls = &r.t.tls }) };
        try testing.expect(e.get(x.h).?.keys.has(.read, .early));
        all[n_all] = x;
        n_all += 1;
    }
    try exact(e);
    const s = e.stats();
    if (stats()) std.debug.print("0-RTT: {d} octets at most of {d}, {d} packets taken, {d} dropped, {d} clients, {d} refused\n", .{ most, limit.octets, taken, s.dropped_early, n_all, refused });
    try testing.expect(taken > 100 and s.dropped_early > 100 and n_all == 20 and refused == 10);
    // Never over it, and every octet the connections hold is in it.
    try testing.expect(most <= limit.octets and most > limit.octets / 2);
    // Nobody else pays: the first connection goes on.
    try testing.expect(connected != 0 and s.connections > 1);
}

/// One octet on each of 100 streams, `row` chunks in: the dearest there is.
fn dear(row: usize) [100]frame.Frame {
    var frames: [100]frame.Frame = undefined;
    for (&frames, 0..) |*f, i| f.* = .{ .stream = .{ .id = @fromBackingInt(@as(u62, @intCast(i * 4))), .offset = @intCast(1 + row * 2048), .data = "x", .fin = false } };
    return frames;
}

test "endpoint: 0-RTT that waits for the end of its ClientHello counts before it is read" {
    const limit: endpoint.Load = .{ .handshakes = 100, .octets = @as(u64, 4 << 20) + if (soft_aes) 1 << 20 else 0 };
    // Both halves of the ClientHello come after the client was accepted; or all of it waits with 0-RTT between.
    for ([_]bool{ false, true }) |waits| {
        var c = base;
        c.retry_from = limit;
        var r: Rig = try .init(.{ .server = c, .early = true, .wide = 1000 });
        defer r.deinit();
        const e = r.server();
        _ = try r.t.connect(0, .{ .stay = true });
        try r.t.run(second);
        r.w.early.replay = .{ .ctx = null, .admit = always };
        const sessions = r.w.sessions;
        const cache = r.w.cache;
        var all: [20]struct { id: endpoint.WaitingId, h: Handle = undefined, rest: [1500]u8 = undefined, len: usize = 0 } = undefined;
        const early: usize = if (waits) 2 else 4;
        for (&all, 0..) |*x, k| {
            r.w.sessions = sessions;
            r.w.cache = cache;
            const n = try r.t.connect(0, .{});
            x.* = .{ .id = r.hit(e, at(@intCast(k)), (try r.transmit(n)).?).?.incoming };
            const rest = (try r.transmit(n)).?;
            x.len = rest.len;
            @memcpy(x.rest[0..x.len], rest);
            if (!waits) {
                x.h = try e.accept(r.t.now, x.id, .{ .tls = &r.t.tls });
                try testing.expect(!e.get(x.h).?.keys.has(.read, .early));
            }
            for (0..early) |i| {
                var made: [2048]u8 = undefined;
                const z = try duo.Duo.forgeOf(r.clientOf(n), r.t.now, &made, &dear(i), .{ .level = .early });
                try testing.expect(r.hit(e, at(@intCast(k)), z) == null);
            }
            if (waits) try testing.expect(r.hit(e, at(@intCast(k)), x.rest[0..x.len]) == null);
        }
        var most: u64 = 0;
        var taken: usize = 0;
        for (&all, 0..) |*x, k| {
            if (waits) x.h = try e.accept(r.t.now, x.id, .{ .tls = &r.t.tls }) else try testing.expect(r.hit(e, at(@intCast(k)), x.rest[0..x.len]) == null);
            const y = e.get(x.h).?;
            try testing.expect(!y.isOver() and y.keys.has(.read, .early) and y.kept_count == 0);
            const now = e.stats().half_open.octets;
            most = @max(most, now);
            const got: usize = @intCast(y.stats.packets_received - 2);
            // All of one client or none, and never past the limit. Handshakes alone may go on past it.
            try testing.expect(got == 0 or (got == early and now <= limit.octets));
            taken += got;
        }
        try exact(e);
        const s = e.stats();
        if (stats()) std.debug.print("0-RTT before its keys{s}: {d} octets at most of {d}, {d} packets taken, {d} dropped\n", .{ if (waits) ", not accepted" else "", most, limit.octets, taken, s.dropped_early });
        // Both happened, and every packet is accounted for.
        try testing.expect(taken != 0 and s.dropped_early != 0 and taken + s.dropped_early == all.len * early);
    }
}

test "endpoint: 0-RTT of a client that waited counts beside what its own handshake holds by then" {
    for ([_]u64{ 100, 400_000 }, 0..) |more, taken| {
        var r: Rig = try .init(.{ .server = base, .early = true });
        defer r.deinit();
        const e = r.server();
        _ = try r.t.connect(0, .{ .stay = true });
        try r.t.run(second);
        const n = try r.t.connect(0, .{});
        const id = r.hit(e, at(1), (try r.transmit(n)).?).?.incoming;
        var made: [2048]u8 = undefined;
        const z = try duo.Duo.forgeOf(r.clientOf(n), r.t.now, &made, &dear(0), .{ .level = .early });
        try testing.expect(r.hit(e, at(1), z) == null);
        // Nobody else is in a handshake.
        try testing.expectEqual(@as(u64, 0), e.stats().half_open.octets);
        r.t.server().cfg.retry_from.octets = e.earlyRoom(z.len) + more;
        const c = e.get(try e.accept(r.t.now, id, .{ .tls = &r.t.tls })).?;
        try testing.expectEqual(@as(u64, 1 + taken), c.stats.packets_received);
        try testing.expectEqual(@as(u64, 1 - taken), e.stats().dropped_early);
    }
}

test "endpoint: 0-RTT that overtook its ClientHello is read while there is room, and else dropped by itself" {
    for ([_]bool{ true, false }) |room| {
        var r: Rig = try .init(.{ .server = base, .early = true, .wide = 1000 });
        defer r.deinit();
        const e = r.server();
        _ = try r.t.connect(0, .{ .stay = true });
        try r.t.run(second);
        const n = try r.t.connect(0, .{});
        const id = r.hit(e, at(1), (try r.transmit(n)).?).?.incoming;
        const h = try e.accept(r.t.now, id, .{ .tls = &r.t.tls });
        const c = e.get(h).?;
        var made: [2048]u8 = undefined;
        for (0..2) |i| try testing.expect(r.hit(e, at(1), try duo.Duo.forgeOf(r.clientOf(n), r.t.now, &made, &dear(i), .{ .level = .early })) == null);
        try testing.expectEqual(@as(u8, 2), c.kept_count);
        // Room for one of the two and no more: a packet has some 1000 octets.
        const free = 2 * e.earlyRoom(1000) - @as(u64, if (room) 0 else e.earlyRoom(1000));
        r.t.server().cfg.retry_from.octets = e.stats().half_open.octets + free;
        // A datagram from elsewhere changes nothing.
        var no: [1200]u8 = @splat(0x40);
        @memcpy(no[1..9], c.local_cid.slice());
        try testing.expect(r.hit(e, at(2), &no) == null);
        try testing.expectEqual(@as(u8, 2), c.kept_count);
        try testing.expect(r.hit(e, at(1), (try r.transmit(n)).?) == null);
        try testing.expect(c.keys.has(.read, .early) and c.kept_count == 0 and !c.refuse_early);
        try testing.expectEqual(@as(u64, if (room) 4 else 2), c.stats.packets_received);
        try testing.expectEqual(@as(u64, if (room) 0 else 2), e.stats().dropped_early);
        try testing.expect(e.stats().half_open.octets <= e.cfg.retry_from.octets);
        try testing.expectEqual(@as(u64, 0), c.stats.dropped_no_keys);
    }
}

test "endpoint: what waits for the end of the handshake is not a handshake's when it is read" {
    for ([_]bool{ false, true }) |wrong| {
        var r: Rig = try .init(.{});
        defer r.deinit();
        const e = r.server();
        const x: Half = try .begin(&r, e, 0);
        try x.flight(&r, e);
        const c = e.get(x.h).?;
        // 1-RTT that overtook the client's Finished: a chunk each, nothing of it read.
        const before = e.stats().half_open.octets;
        for (0..3) |i| try x.attack(&r, e, &dear(i), .{});
        try x.attack(&r, e, if (wrong) &.{.handshake_done} else &.{.ping}, .{ .pad_to = 100 });
        try testing.expectEqual(@as(u8, 4), c.kept_count);
        try testing.expectEqual(before + 4 * e.pool.chunk_size, e.stats().half_open.octets);
        while (c.kept_count != 0) try testing.expect(r.hit(e, x.from, (try r.transmit(x.number)).?) == null);
        // Its Finished has them all read, and one may end the connection. Neither counts here any more.
        try testing.expectEqual(wrong, c.isOver());
        try testing.expect(e.inUse() > before + (1 << 19));
        try testing.expectEqual(endpoint.Load{ .handshakes = 0, .octets = 0 }, e.stats().half_open);
        try testing.expectEqual(!wrong, c.new_token_owed);
    }
}

test "endpoint: the most one 0-RTT packet can take is what the bound leaves for it" {
    var r: Rig = try .init(.{ .server = base, .early = true });
    defer r.deinit();
    const e = r.server();
    _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    const n = try r.t.connect(0, .{});
    const id = r.hit(e, at(1), (try r.transmit(n)).?).?.incoming;
    const x: Half = .{ .number = n, .from = at(1), .h = try e.accept(r.t.now, id, .{ .tls = &r.t.tls }) };
    // One octet each, on a stream or in a chunk of its own; the frames with an offset are longer.
    var frames: [330]frame.Frame = undefined;
    for (&frames, 0..) |*f, i| f.* = .{ .stream = .{ .id = @fromBackingInt(@as(u62, @intCast(i % 100 * 4))), .offset = @intCast(i / 100 * 2048), .data = "x", .fin = false } };
    // As many as fit.
    var k: usize = frames.len;
    var made: [2048]u8 = undefined;
    const bytes = while (k != 0) : (k -= 1) {
        const d = duo.Duo.forgeOf(r.clientOf(n), r.t.now, &made, frames[0..k], .{ .level = .early }) catch continue;
        if (d.len <= 1200) break d;
    } else return error.NothingFits;
    const room = e.earlyRoom(bytes.len);
    const before = e.stats().half_open.octets;
    const taken = e.get(x.h).?.stats.packets_received;
    // One octet less than it needs, and nothing of it is read.
    var copy: [1500]u8 = undefined;
    @memcpy(copy[0..bytes.len], bytes);
    const cfg = &r.t.server().cfg;
    cfg.retry_from.octets = before + room - 1;
    try testing.expect(r.hit(e, x.from, copy[0..bytes.len]) == null);
    try testing.expectEqual(taken, e.get(x.h).?.stats.packets_received);
    try testing.expectEqual(@as(u64, 1), e.stats().dropped_early);
    cfg.retry_from.octets = before + room;
    try testing.expect(r.hit(e, x.from, bytes) == null);
    try testing.expectEqual(taken + 1, e.get(x.h).?.stats.packets_received);
    const grown = e.stats().half_open.octets - before;
    if (stats()) std.debug.print("one 0-RTT packet: {d} frames, {d} octets of {d}\n", .{ k, grown, room });
    try testing.expect(k > 150 and grown > room / 3 and grown <= room);
    try exact(e);
}

test "endpoint: 0-RTT dropped above the bound comes again, and the connection is as good as any" {
    for ([_]u64{ 0, 1 << 30 }) |octets| {
        var c = base;
        c.retry_from = .{ .handshakes = 100, .octets = 1 << 30 };
        var r: Rig = try .init(.{ .server = c, .early = true });
        defer r.deinit();
        _ = try r.t.connect(0, .{});
        try r.t.run(second);
        const w = r.t.server();
        const a = try r.t.connect(0, .{ .octets = 5000, .token = true });
        const id = r.hit(w.e, r.t.hosts[1].address, (try r.transmit(a)).?).?.incoming;
        // Some 0-RTT comes while it waits.
        var made: [2048]u8 = undefined;
        const early = try duo.Duo.forgeOf(r.clientOf(a), r.t.now, &made, &.{.ping}, .{ .level = .early });
        try testing.expect(r.hit(w.e, r.t.hosts[1].address, early) == null);
        w.cfg.retry_from.octets = octets;
        try w.admit(id);
        try testing.expectEqual(octets == 0, w.e.stats().dropped_early != 0);
        try r.t.run(second);
        try testing.expectEqual(End.done, r.t.ends.items[a]);
        try testing.expectEqual(octets == 0, w.e.stats().dropped_early != 0);
    }
}

test "endpoint: what a connection costs its endpoint, and how often the allocator is asked" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const s = r.server();
    const c = r.t.hosts[1].workers[0].e;
    // The first one fills the pool.
    _ = try r.t.connect(0, .{});
    try r.t.run(60 * second);
    try testing.expectEqual(@as(u32, 0), s.used);
    var calls = [2]u64{ s.count.calls, c.count.calls };
    const n = try r.t.connect(0, .{ .stay = true, .octets = 1 });
    try r.t.run(5 * second);
    try testing.expectEqual(End.done, r.t.ends.items[n]);
    const shake = [2]u64{ s.count.calls - calls[0], c.count.calls - calls[1] };
    var buf: [1]Handle = undefined;
    const live = [2]usize{ s.inUse(), c.inUse() };
    // Then a megabyte.
    const h = handles(c, &buf)[0];
    const a = &r.t.hosts[1].workers[0].apps[h.index];
    a.* = .{ .used = true, .server = false, .handle = h, .number = n, .held = a.held, .connected = true, .job = .{ .octets = 1_000_000, .stay = true } };
    calls = .{ s.count.calls, c.count.calls };
    const before = [2]u64{ s.get(handles(s, &buf)[0]).?.stats.packets_sent, c.get(h).?.stats.packets_received };
    c.wake(h);
    try r.t.run(10 * second);
    const packets = [2]u64{ s.get(handles(s, &buf)[0]).?.stats.packets_sent - before[0], c.get(h).?.stats.packets_received - before[1] };
    // Datagrams of 1200 octets first, and up to 1452 after the search.
    try testing.expect(packets[0] > 680 and packets[1] > 680);
    const moved = [2]u64{ s.count.calls - calls[0], c.count.calls - calls[1] };
    const row = @sizeOf(@typeInfo(@TypeOf(s.routes.places)).pointer.child);
    const table = (s.slots.len * @sizeOf(@typeInfo(@TypeOf(s.slots)).pointer.child) + s.cids.len + s.routes.places.len * row + s.timers.places.len * (@sizeOf(@typeInfo(@TypeOf(s.timers.items)).pointer.child) + 4)) / s.slots.len;
    if (stats()) std.debug.print(
        \\allocator calls: a handshake {d} at the server, {d} at the client; a megabyte {d} for {d} packets sent, {d} for {d} received
        \\idle: {d} octets at the server, {d} at the client, and {d} of tables
        \\
    , .{ shake[0], shake[1], moved[0], packets[0], moved[1], packets[1], live[0], live[1], table });
    // No packet asks for memory once the pool has it: only the queues grow, by doubling. The sender holds two congestion
    // windows of the megabyte, more than the 128 KiB the pool keeps free, and chunks above those come from the allocator
    // and go back to it.
    try testing.expect(shake[0] <= 40 and shake[1] <= 40);
    try testing.expect(moved[0] * 2 <= packets[0] and moved[1] * 4 <= packets[1]);
    try testing.expect(table <= 250);
}

// ── no memory ───────────────────────────────────────────────────────────────

/// Keeps nothing for later, or that would hide steps.
fn frugal(c: endpoint.Config) endpoint.Config {
    var x = c;
    x.spare_connections = 0;
    x.pool = .{ .max_free = 0 };
    return x;
}

test "endpoint: no memory at any step of init, and nothing is left" {
    const cfg: connection.Config = .{};
    var c = base;
    c.connection = &cfg;
    c.max_connections = 3;
    const seed: [32]u8 = @splat(3);
    const S = struct {
        fn go(gpa: std.mem.Allocator, config: *const endpoint.Config, s: *const [32]u8) !void {
            const e = try testing.allocator.create(Endpoint);
            defer testing.allocator.destroy(e);
            try e.init(gpa, config, s);
            e.deinit();
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, S.go, .{ &c, &seed });
}

test "endpoint: no memory at any step of admission: the client still waits, and then comes in" {
    var failing: testing.FailingAllocator = .init(testing.allocator, .{});
    var r: Rig = try .init(.{ .server = frugal(base), .allocators = .{ failing.allocator(), null } });
    defer r.deinit();
    const e = r.server();
    const n = try r.t.connect(0, .{});
    const sent = (try r.transmit(n)).?;
    failing.fail_index = failing.alloc_index;
    try testing.expect(r.hit(e, r.t.hosts[1].address, r.copy(sent)) == null);
    try testing.expectEqual(@as(u64, 1), e.stats().dropped_waiting);
    try testing.expectEqual([3]usize{ 0, 0, 0 }, [3]usize{ e.stats().waiting, e.routes.len, e.inUse() });
    failing.fail_index = std.math.maxInt(usize);
    var id = r.hit(e, r.t.hosts[1].address, r.copy(sent)).?.incoming;
    const before = e.inUse();
    var steps: usize = 0;
    var junk: usize = 0;
    var died: usize = 0;
    const h = while (true) : (steps += 1) {
        errdefer std.debug.print("step {d}\n", .{steps});
        try testing.expect(steps < 200);
        failing.fail_index = std.math.maxInt(usize);
        if (e.incoming(id) == null) id = r.hit(e, r.t.hosts[1].address, r.copy(sent)).?.incoming;
        failing.fail_index = failing.alloc_index + steps;
        const h = e.accept(r.t.now, id, .{ .tls = &r.t.tls }) catch |err| switch (err) {
            error.OutOfMemory => {
                try testing.expectEqual(before, e.inUse());
                try testing.expectEqual(@as(usize, 1), e.routes.len);
                try testing.expect(e.incoming(id) != null);
                continue;
            },
            // It had no memory to read the packet.
            error.Junk => {
                junk += 1;
                try testing.expectEqual([2]usize{ 0, 0 }, [2]usize{ e.inUse(), e.routes.len });
                continue;
            },
            else => return err,
        };
        failing.fail_index = std.math.maxInt(usize);
        if (!e.get(h).?.isOver()) break h;
        died += 1;
        e.release(h);
        try testing.expectEqual([2]usize{ 0, 0 }, [2]usize{ e.inUse(), e.routes.len });
    };
    if (stats()) std.debug.print("accept: {d} steps, {d} times nothing could be read, {d} times it closed\n", .{ steps, junk, died });
    try testing.expect(steps > 5);
    const w = r.t.server();
    w.apps[h.index] = .{ .used = true, .server = true, .handle = h };
    try r.t.run(second);
    try testing.expectEqual(End.done, r.t.ends.items[n]);
}

test "endpoint: no memory at any step of connect" {
    var failing: testing.FailingAllocator = .init(testing.allocator, .{});
    var r: Rig = try .init(.{ .client = frugal(.{ .connection = undefined, .server = false, .max_connections = 4, .unix_at_zero = 0 }), .allocators = .{ null, failing.allocator() } });
    defer r.deinit();
    const e = r.t.hosts[1].workers[0].e;
    var steps: usize = 0;
    const n = while (true) : (steps += 1) {
        try testing.expect(steps < 200);
        failing.fail_index = std.math.maxInt(usize);
        failing.fail_index = failing.alloc_index + steps;
        break r.t.connect(0, .{}) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectEqual([3]usize{ 0, 0, 0 }, [3]usize{ e.inUse(), e.routes.len, e.used });
            continue;
        };
    };
    failing.fail_index = std.math.maxInt(usize);
    if (stats()) std.debug.print("connect: {d} steps\n", .{steps});
    try testing.expect(steps > 3);
    try r.t.run(second);
    try testing.expectEqual(End.done, r.t.ends.items[n]);
}

// ── the end ─────────────────────────────────────────────────────────────────

test "endpoint: closing says goodbye to all, takes no new ones, and is over in time" {
    var r: Rig = try .init(.{ .clients = 2 });
    defer r.deinit();
    const w = r.t.server();
    const e = w.e;
    var n: [6]u32 = undefined;
    for (&n, 0..) |*x, i| x.* = try r.t.connect(i % 2, .{ .stay = true });
    try r.t.run(second);
    try testing.expect(!e.closed(r.t.now));
    // One that waits is forgotten.
    const sent = try r.initial(.{});
    const id = r.hit(e, at(1), r.copy(sent)).?.incoming;
    e.close(r.t.now, 3 * second, 77, "going home");
    try testing.expect(e.incoming(id) == null);
    try testing.expect(!e.closed(r.t.now) and e.nextTimeout().? == 0);
    try testing.expectEqual(@as(u32, 6), e.stats().connections);
    // Unknown clients hear nothing, one that has a token hears that it is refused.
    try testing.expect(r.hit(e, at(1), r.copy(sent)) == null);
    const late = try r.t.connect(0, .{ .token = true });
    const start = r.t.now;
    while (!e.closed(r.t.now)) {
        try r.t.run(10 * ms);
        try testing.expect(r.t.now < start + 3 * second);
    }
    for (n) |x| try testing.expectEqual(End.peer, r.t.ends.items[x]);
    try testing.expectEqual(End.refused, r.t.ends.items[late]);
}

test "endpoint: the time to close is a bound, whatever peers do" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    e.close(r.t.now, 2 * ms, 0, "");
    // A second one does not put it off, though a connection is left.
    e.close(r.t.now, 1000 * second, 0, "");
    const by = r.t.now + 2 * ms;
    while (e.next(r.t.now)) |h| {
        var out: [1500]u8 = undefined;
        while (e.get(h).?.transmit(r.t.now, &out, 1)) |_| {}
        e.rearm(h, null);
    }
    // It would wait longer than that for its peer.
    try testing.expectEqual(@as(?u64, by), e.nextTimeout());
    try testing.expect(!e.closed(by - 1) and e.closed(by));
    try testing.expectEqual(@as(u32, 1), e.stats().connections);
    // `deinit` is next and takes the rest. A driver that does not ask `closed` and goes on is not told
    // the same time again and again: that was 266 s of a simulation in steps of a nanosecond.
    try testing.expect(e.next(by) == null);
    const later = e.nextTimeout().?;
    try testing.expect(later > by);
    // The connection has a time of its own, and with it everything is over.
    const h = e.next(later).?;
    e.rearm(h, null);
    try testing.expect(e.get(h).?.finished() and e.nextTimeout() == null);
}

test "endpoint: a connection that closes has its timer before the time to close" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    e.close(r.t.now, 1000 * second, 0, "");
    const h = e.next(r.t.now).?;
    var out: [1500]u8 = undefined;
    while (e.get(h).?.transmit(r.t.now, &out, 1)) |_| {}
    e.rearm(h, null);
    const t = e.get(h).?.nextTimeout().?;
    try testing.expect(t < r.t.now + 1000 * second);
    try testing.expectEqual(@as(?u64, t), e.nextTimeout());
}

test "endpoint: the sums of what ended" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    for (0..3) |_| _ = try r.t.connect(0, .{});
    try r.t.finish(60 * second);
    const s = r.server().stats();
    const c = r.t.hosts[1].workers[0].e.stats();
    try testing.expectEqual([3]u64{ 3, 3, 0 }, [3]u64{ s.accepted, c.connected, s.connections });
    try testing.expectEqual(s.ended.datagrams_received, s.datagrams);
    try testing.expectEqual(s.ended.packets_sent, c.ended.packets_received);
    try testing.expect(s.ended.packets_sent >= 6);
}
