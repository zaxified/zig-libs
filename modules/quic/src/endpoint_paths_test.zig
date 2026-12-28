// SPDX-License-Identifier: MIT

//! Clients of an endpoint whose address changes: which rows find them, at which worker, what they cost,
//! and what is left of a handshake that went on from somewhere else.

const std = @import("std");
const testing = std.testing;
const quic = @import("root.zig");
const connection = @import("connection.zig");
const connection_paths = @import("connection_paths.zig");
const endpoint = @import("endpoint.zig");
const testkit = @import("testkit");
const town = @import("sim/town.zig");
const api = @import("sim/api.zig");
const rules = @import("endpoint_rules_test.zig");
const Rig = rules.Rig;
const End = town.End;
const ms = town.ms;
const second = 1000 * ms;

const Connection = quic.Connection;
const patient: connection.Config = .{ .keep_alive_ms = 500 };

/// The client says something to its server, from wherever it is.
fn speak(r: *Rig, number: u32) void {
    const w, const a = appOf(r, number);
    w.e.get(a.handle).?.ping_owed = true;
    w.e.wake(a.handle);
}

/// As a client that changes its address knowingly: with another connection ID of the server's.
fn moveOver(r: *Rig, k: usize, number: u32) void {
    const c = r.clientOf(number);
    const before = c.remote_ids.slots[c.remote_ids.current].seq;
    const next = c.remote_ids.spare().?;
    std.debug.assert(c.remote_ids.use(next) and c.remote_ids.giveUp(before));
    r.t.rebind(k, .port);
    speak(r, number);
}

fn appOf(r: *Rig, number: u32) struct { *town.Worker, *town.App } {
    for (r.t.hosts[1..]) |*h| for (h.workers[0].apps) |*a| if (a.used and a.number == number) return .{ &h.workers[0], a };
    unreachable;
}

/// The only connection of `e`.
fn only(e: *endpoint.Endpoint) *Connection {
    std.debug.assert(e.used == 1);
    for (e.slots) |*s| if (s.c) |c| return c;
    unreachable;
}

fn auditAll(r: *Rig) !void {
    for (r.t.workers) |*w| try town.audit(w.e);
}

fn resetOf(buf: *[60]u8, token: *const [16]u8) []u8 {
    @memset(buf, 0x33);
    buf[0] = 0x41;
    @memcpy(buf[1..9], "nobody's");
    buf[44..60].* = token.*;
    return buf;
}

test "endpoint: while a new address is not proved, a reset is good from it and from the one before, each with its token" {
    // What arrives from which address with which token, and whether it ends the connection.
    const Case = struct { proved: bool, token: u1, at: u1, ends: bool };
    for ([_]Case{
        .{ .proved = false, .token = 0, .at = 1, .ends = false },
        .{ .proved = false, .token = 1, .at = 0, .ends = false },
        .{ .proved = false, .token = 0, .at = 0, .ends = true },
        .{ .proved = false, .token = 1, .at = 1, .ends = true },
        .{ .proved = true, .token = 0, .at = 0, .ends = false },
        .{ .proved = true, .token = 0, .at = 1, .ends = false },
        .{ .proved = true, .token = 1, .at = 1, .ends = true },
    }) |x| {
        var r: Rig = try .init(.{});
        defer r.deinit();
        const n = try r.t.connect(0, .{ .stay = true });
        try r.t.run(second);
        const e = r.server();
        const c = only(e);
        // The first connection ID of a client has no token. From here on there is one.
        moveOver(&r, 0, n);
        try r.t.run(second);
        try testing.expect(c.stats.paths_validated == 1 and c.side_paths == null);
        try auditAll(&r);
        const rows = e.routes.len;

        const old = connection_paths.resetSource(c, false).?;
        const before: [16]u8 = old.token.*;
        const from = [2]quic.Address{ old.remote.*, blk: {
            moveOver(&r, 0, n);
            break :blk r.t.hosts[1].outside;
        } };
        // Its datagram arrives, and the answer is under way.
        try r.t.run(if (x.proved) second else 12 * ms);
        try testing.expect(c.path.remote.eql(&from[1]));
        try testing.expectEqual(@as(u64, if (x.proved) 2 else 1), c.stats.paths_validated);
        try testing.expectEqual(rows + @intFromBool(!x.proved), e.routes.len);
        try auditAll(&r);

        const tokens = [2][16]u8{ before, connection_paths.resetSource(c, false).?.token.* };
        try testing.expect(!std.mem.eql(u8, &tokens[0], &tokens[1]));
        var buf: [60]u8 = undefined;
        // What is no reset is a packet for nobody, and gets one itself.
        const o = r.hit(e, from[x.at], resetOf(&buf, &tokens[x.token]));
        try testing.expect(if (x.ends) o == null else o.? == .reply);
        try testing.expectEqual(if (x.ends) .draining else connection.State.confirmed, c.state);
        try auditAll(&r);
    }
}

test "endpoint: after moves that came to nothing a reset is good with the token of the connection ID taken instead, and no other" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const n = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    const e = r.server();
    const c = only(e);
    // The first connection ID of a client has no token. From here on there is one.
    moveOver(&r, 0, n);
    try r.t.run(second);
    try testing.expect(c.stats.paths_validated == 1 and c.side_paths == null);
    const rows = e.routes.len;
    const old = connection_paths.resetSource(c, false).?;
    const before: [16]u8 = old.token.*;
    const home = old.remote.*;
    const first = c.remote_ids.slots[c.remote_ids.current].seq;
    for (0..4) |_| {
        moveOver(&r, 0, n);
        // Its datagram has arrived, and nothing else. Then it is at home again.
        try r.t.run(12 * ms);
        try testing.expect(!c.path.remote.eql(&home));
        r.t.hosts[1].outside = home;
        speak(&r, n);
        try r.t.run(second);
        try testing.expect(c.path.remote.eql(&home) and c.side_paths == null);
        try auditAll(&r);
    }
    try testing.expect(c.remote_ids.slots[c.remote_ids.current].seq != first and c.remote_ids.gone_count == 0);
    try testing.expectEqual(rows, e.routes.len);
    var buf: [60]u8 = undefined;
    try testing.expect(r.hit(e, home, resetOf(&buf, &before)).? == .reply);
    try testing.expectEqual(connection.State.confirmed, c.state);
    const now: [16]u8 = connection_paths.resetSource(c, false).?.token.*;
    try testing.expect(r.hit(e, home, resetOf(&buf, &now)) == null);
    try testing.expectEqual(connection.State.draining, c.state);
    try auditAll(&r);
}

test "endpoint: a client that never answers from its new address is found at the old one, with the rows it had" {
    for ([_]bool{ false, true }) |knowingly| {
        var r: Rig = try .init(.{});
        defer r.deinit();
        const n = try r.t.connect(0, .{ .stay = true });
        try r.t.run(second);
        const e = r.server();
        const c = only(e);
        moveOver(&r, 0, n);
        try r.t.run(second);
        try testing.expect(c.stats.paths_validated == 1 and c.side_paths == null);
        const rows = e.routes.len;
        const home = c.path.remote;
        // One datagram comes from elsewhere, and is the last one: the client is gone without a word.
        if (knowingly) moveOver(&r, 0, n) else {
            r.t.rebind(0, .port);
            speak(&r, n);
        }
        try r.t.settle();
        const away = r.t.hosts[1].outside;
        const w, const a = appOf(&r, n);
        w.let(a.handle);
        // Its endpoint would answer with a reset.
        r.t.rebind(0, .host);
        try r.t.run(100 * ms);
        try testing.expect(c.path.remote.eql(&away) and !c.path.validated);
        try auditAll(&r);
        try r.t.run(4 * second);
        try testing.expect(c.stats.paths_failed == 1 and c.path.remote.eql(&home) and c.path.validated and c.side_paths == null);
        try testing.expectEqual(rows, e.routes.len);
        try auditAll(&r);
    }
}

test "endpoint: the first Initial of a client that has moved on opens nothing when it comes late" {
    for ([_]bool{ false, true }) |proved| {
        var r: Rig = try .init(.{});
        defer r.deinit();
        const n = try r.t.connect(0, .{ .stay = true });
        var first: [1500]u8 = undefined;
        const bytes = (try r.transmit(n)).?;
        const len = bytes.len;
        @memcpy(first[0..len], bytes);
        const e = r.server();
        const at = r.t.hosts[1].address;
        try r.t.hosts[0].workers[0].admit(r.hit(e, at, bytes).?.incoming);
        try r.t.run(second);
        try testing.expectEqual(End.done, r.t.ends.items[n]);
        r.t.rebind(0, .host);
        speak(&r, n);
        try r.t.run(if (proved) second else 12 * ms);
        const c = only(e);
        try testing.expect(c.stats.paths_followed == 1 and c.stats.paths_validated == @intFromBool(proved));
        const accepted = e.stats().accepted;
        try testing.expect(r.hit(e, at, first[0..len]) == null);
        try testing.expectEqual(accepted, e.stats().accepted);
        try testing.expectEqual(@as(u32, 1), e.used);
        try testing.expectEqual(connection.State.confirmed, c.state);
        try auditAll(&r);
    }
}

test "endpoint: a client that proved another host gets a token for it, with another port it needs none" {
    var r: Rig = try .init(.{ .server_connection = patient, .client_connection = patient, .server = blk: {
        var c: endpoint.Config = .{ .connection = undefined, .server = true, .unix_at_zero = 1_797_984_000 };
        c.retry_from = .{ .handshakes = 0, .octets = 1 << 30 };
        break :blk c;
    } });
    defer r.deinit();
    const h = &r.t.hosts[1];
    const n = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    try testing.expect(h.token_len != 0);
    try testing.expectEqual(@as(u64, 1), r.server().stats().retries);
    h.token_len = 0;
    r.t.rebind(0, .port);
    try r.t.run(2 * second);
    try testing.expect(only(r.server()).stats.paths_validated == 1 and h.token_len == 0);
    r.t.rebind(0, .host);
    try r.t.run(2 * second);
    try testing.expect(only(r.server()).stats.paths_validated == 2 and h.token_len != 0);
    // It is good there: nobody asks this client to come again.
    const m = try r.t.connect(0, .{ .token = true });
    try r.t.run(2 * second);
    try testing.expectEqual(End.done, r.t.ends.items[m]);
    try testing.expectEqual(@as(u64, 1), r.server().stats().retries);
    try testing.expect(!r.clientOf(n).isOver());
}

test "endpoint: an answer that comes from a third address proves the one that was asked, and what goes there then is not too much" {
    // With 2 the limit is one of octets on the wire, and a question that comes back to an address weighs 1200.
    for ([_]u8{ 1, 2, 3 }) |factor| {
        var r: Rig = try .init(.{ .book = true, .server_connection = patient, .client_connection = patient, .server = .{ .connection = undefined, .server = true, .unix_at_zero = 0, .unproved_factor = factor } });
        defer r.deinit();
        const n = try r.t.connect(0, .{ .stay = true });
        try r.t.run(second);
        const c = only(r.server());
        r.t.rebind(0, .host);
        const second_home = r.t.hosts[1].outside;
        speak(&r, n);
        // Until what the client says to the question is in the air.
        const heard_at = search: for (0..200) |_| {
            try r.t.run(ms / 2);
            const p = (try r.t.book.?.page(&second_home)).*;
            if (!p.heard) continue;
            for (r.t.air.items) |f| if (f.from.eql(&second_home) and f.seq > p.heard_at) break :search p.heard_at;
        } else return error.NoAnswer;
        // Its NAT takes another port for it, before it is through.
        r.t.rebind(0, .port);
        for (r.t.air.items) |*f| if (f.from.eql(&second_home) and f.seq > heard_at) {
            f.from = r.t.hosts[1].outside;
            f.proves = false;
        };
        try testing.expect(c.path.remote.eql(&second_home) and !c.path.validated);
        try testing.expect(!(try r.t.book.?.page(&second_home)).proved);
        const before = c.stats.paths_validated;
        try r.t.run(2 * second);
        try testing.expect((try r.t.book.?.page(&second_home)).proved);
        try testing.expect(c.stats.paths_validated > before and c.path.remote.eql(&r.t.hosts[1].outside) and c.path.validated);
        try testing.expect(!r.clientOf(n).isOver());
        try auditAll(&r);
    }
}

test "endpoint: a token names an address that was proved, never one from where the handshake only seemed to end" {
    var r: Rig = try .init(.{ .client_connection = patient });
    defer r.deinit();
    const e = r.server();
    const h = &r.t.hosts[1];
    const home = h.outside;
    var other = home;
    other.ip4.bytes[2] = 77;
    const n = try r.t.connect(0, .{ .stay = true });
    // The client has read what the server says, and its Finished is on the way. Somebody writes another address on it.
    while (!r.clientOf(n).keys.has(.write, .application)) try r.t.run(ms);
    for (r.t.air.items) |*f| if (f.from.eql(&home)) {
        f.from = other;
    };
    const c = only(e);
    while (c.state == .handshaking) try r.t.run(ms);
    try testing.expect(c.path.remote.eql(&other) and !c.path.validated);
    try testing.expect(!c.new_token_owed and c.token.len == 0);
    // Its next word comes from where it is. That is proved, and then there is a token.
    try r.t.run(2 * second);
    try testing.expect(c.path.remote.eql(&home) and c.path.validated and h.token_len != 0);
    // It is good there, and the other address has none.
    r.t.server().cfg.retry_from.handshakes = 0;
    const m = try r.t.connect(0, .{ .token = true });
    try r.t.run(2 * second);
    try testing.expectEqual(End.done, r.t.ends.items[m]);
    try testing.expectEqual(@as(u64, 0), e.stats().retries);
}

test "endpoint: a client whose address changes between the two datagrams of its ClientHello gets through, and what it left behind ends by its timer" {
    for ([_]u8{ 1, 3 }) |workers| {
        var r: Rig = try .init(.{ .workers = workers });
        defer r.deinit();
        const n = try r.t.connect(0, .{ .stay = true, .wide = true });
        const w, const a = appOf(&r, n);
        const c = w.e.get(a.handle).?;
        // The first datagram is on its way, the second comes from another address.
        const one = c.transmit(r.t.now, &r.a, 1).?;
        try r.t.send(&one, r.a[0..one.len]);
        r.t.rebind(0, .host);
        const two = c.transmit(r.t.now, &r.a, 1).?;
        try testing.expect(two.len >= 1200);
        try r.t.send(&two, r.a[0..two.len]);
        w.e.rearm(a.handle, null);
        try r.t.run(12 * ms);
        // Neither half is a ClientHello. Both are connections, and both are counted.
        const held = sum(&r);
        try testing.expectEqual(@as(u32, 2), held.half_open.handshakes);
        try testing.expectEqual(held.connections, held.half_open.handshakes);
        try testing.expectEqual(inUse(&r), held.half_open.octets);
        try auditAll(&r);

        try r.t.run(3 * second);
        try testing.expectEqual(End.done, r.t.ends.items[n]);
        try testing.expectEqual(@as(u32, 1), sum(&r).half_open.handshakes);
        try testing.expectEqual(@as(u32, 2), sum(&r).connections);
        // The handshake timer of the other: ten seconds from its first datagram.
        try r.t.run(8 * second);
        try testing.expectEqual(@as(u32, 0), sum(&r).half_open.handshakes);
        try testing.expectEqual(@as(usize, 0), sum(&r).half_open.octets);
        try testing.expectEqual(@as(u32, 1), sum(&r).connections);
        try testing.expect(!r.clientOf(n).isOver());
        try auditAll(&r);
    }
}

fn sum(r: *Rig) endpoint.Stats {
    var out: endpoint.Stats = .{};
    for (r.t.hosts[0].workers) |*w| {
        const s = w.e.stats();
        out.connections += s.connections;
        out.half_open.handshakes += s.half_open.handshakes;
        out.half_open.octets += s.half_open.octets;
    }
    return out;
}

fn inUse(r: *Rig) usize {
    var n: usize = 0;
    for (r.t.hosts[0].workers) |*w| n += w.e.inUse();
    return n;
}

test "endpoint: every connection with a second path at once: what it costs, and that it comes back" {
    const n = 100;
    var r: Rig = try .init(.{ .clients = n, .server_connection = .{ .idle_timeout_ms = 60_000 }, .client_connection = .{ .idle_timeout_ms = 60_000 } });
    defer r.deinit();
    for (0..n) |k| _ = try r.t.connect(k, .{ .stay = true });
    try r.t.run(5 * second);
    try testing.expectEqual(@as(usize, n), r.t.count(.done));
    const e = r.server();
    const idle = e.inUse();
    const rows = e.routes.len;
    for (0..n) |k| {
        r.t.rebind(k, .host);
        speak(&r, @intCast(k));
    }
    try r.t.run(11 * ms);
    var with: usize = 0;
    for (e.slots) |*s| if (s.c) |c| {
        with += @intFromBool(c.side_paths != null);
    };
    try testing.expectEqual(@as(usize, n), with);
    try auditAll(&r);
    const peak = e.inUse();
    if ((testkit.getEnv("QUIC_SIM_STATS") != null)) std.debug.print("{d} connections: {d} octets idle, {d} more each while an address is proved\n", .{ n, idle / n, (peak - idle) / n });
    // `Side`, and the table of what is in flight.
    try testing.expect(peak > idle and peak - idle <= n * 2048);
    try r.t.run(5 * second);
    for (e.slots) |*s| if (s.c) |c| {
        try testing.expect(c.side_paths == null and c.stats.paths_validated == 1);
    };
    try testing.expectEqual(rows, e.routes.len);
    try testing.expect(e.inUse() <= idle + n * 256);
    try auditAll(&r);
}

test "endpoint: the second path of a handshake counts among what handshakes hold" {
    const n = 40;
    var r: Rig = try .init(.{ .clients = n });
    defer r.deinit();
    for (0..n) |k| _ = try r.t.connect(k, .{});
    try r.t.settle();
    // The answers are lost, and what the clients say to them. Then a client hears that its server began.
    r.t.o.loss = 1000;
    try r.t.run(1005 * ms);
    r.t.o.loss = 0;
    try r.t.run(10 * ms);
    const e = r.server();
    try testing.expectEqual(@as(u32, n), e.stats().half_open.handshakes);
    r.t.o.loss = 1000;
    try r.t.run(10 * ms);
    r.t.o.loss = 0;
    var moved: usize = 0;
    for (0..n) |k| {
        const c = r.clientOf(@intCast(k));
        try testing.expect(c.stats.packets_received != 0);
        r.t.rebind(k, .port);
        c.handleTimeout(@max(r.t.now, c.nextTimeout().?));
        const bytes = (try r.transmit(@intCast(k))) orelse continue;
        // One with nothing but the Initial keys of both: the handshake is not over with it.
        _ = r.hit(e, r.t.hosts[1 + k].outside, bytes);
    }
    for (e.slots) |*s| if (s.c) |c| {
        moved += @intFromBool(c.side_paths != null);
    };
    try testing.expect(moved != 0);
    const load = e.stats().half_open;
    try testing.expectEqual(@as(u32, n), load.handshakes);
    try testing.expectEqual(e.inUse(), load.octets);
    try auditAll(&r);
}

test "endpoint: clients without connection IDs are followed wherever they go" {
    for ([_]u8{ 1, 3 }) |workers| {
        var o: town.Options = .{ .workers = workers, .clients = 6, .rebind = 400 * ms, .loss = 10, .server_connection = patient, .client_connection = patient };
        o.client.cid_len = 0;
        o.client.max_connections = 1;
        var r: Rig = try .init(o);
        defer r.deinit();
        for (0..6) |k| _ = try r.t.connect(k, .{ .rounds = 20, .octets = 8000 });
        var followed: u64 = 0;
        for (0..12) |_| {
            try r.t.run(second);
            try auditAll(&r);
            for (r.t.hosts[0].workers) |*w| for (w.e.slots) |*s| if (s.c) |c| {
                followed = @max(followed, c.stats.paths_followed);
            };
        }
        try r.t.finish(60 * second);
        try testing.expectEqual(@as(usize, 6), r.t.count(.done));
        try testing.expect(followed > 0 and r.t.rebinds > 10);
    }
}

// ── connection IDs of the caller ────────────────────────────────────────────

/// A layout of a balancer: a first octet of its own, then the worker, then fresh octets.
fn balanced(_: ?*anyopaque, out: []u8, request: endpoint.CidGenerator.Request) void {
    @memcpy(out, request.random);
    out[0] = 0x07;
    out[1] = request.worker;
}

fn balancedWorker(_: ?*anyopaque, cid: []const u8) ?u8 {
    return if (cid.len < 2 or cid[0] != 0x07) null else cid[1];
}

/// The endpoint's own layout, made by the caller, with a mark that shows it was.
fn steered(_: ?*anyopaque, out: []u8, request: endpoint.CidGenerator.Request) void {
    @memcpy(out, request.random);
    out[0] = request.steering_octet;
    out[1] = 0xee;
}

/// Broken: the same ID every time.
fn stuck(_: ?*anyopaque, out: []u8, _: endpoint.CidGenerator.Request) void {
    @memset(out, 0x5a);
}

/// Writes a whole ID twice, the same one, and from then on only its first two octets.
fn dirty(ctx: ?*anyopaque, out: []u8, request: endpoint.CidGenerator.Request) void {
    const calls: *u8 = @ptrCast(ctx.?);
    defer calls.* +|= 1;
    if (calls.* < 2) @memset(out, 0xee);
    out[0] = request.steering_octet;
    out[1] = if (calls.* < 2) 0xee else calls.*;
}

test "endpoint: what a generator leaves out of an ID is zero, whatever the try before wrote" {
    var calls: u8 = 0;
    var o: town.Options = .{};
    o.server.cid_generator = .{ .make = dirty, .ctx = &calls };
    var r: Rig = try .init(o);
    defer r.deinit();
    const e = r.server();
    var ids: [2]quic.Cid = undefined;
    for (&ids, 0..) |*id, k| {
        const from = api.address(@intCast(77 + k), 1);
        const h = try e.accept(r.t.now, r.hit(e, from, try r.initial(.{})).?.incoming, .{ .tls = &r.t.tls });
        id.* = e.get(h).?.local_cid;
    }
    try testing.expectEqual(@as(u8, 2), ids[1].slice()[1]);
    for (ids[1].slice()[2..]) |octet| try testing.expectEqual(@as(u8, 0), octet);
}

fn generated(generator: endpoint.CidGenerator, workers: u8) !struct { handed: u64, fallbacks: u64 } {
    var o: town.Options = .{ .workers = workers, .clients = 3 };
    o.server.cid_generator = generator;
    var r: Rig = try .init(o);
    defer r.deinit();
    for (0..24) |i| _ = try r.t.connect(i % 3, .{ .octets = 3000, .rounds = 3 });
    // In the middle of the requests, while the connections are there to be looked at.
    try r.t.run(150 * ms);
    var handed: u64 = 0;
    var fallbacks: u64 = 0;
    var seen: usize = 0;
    for (r.t.hosts[0].workers, 0..) |*w, k| {
        for (w.e.slots) |*s| if (s.c) |c| for (&c.local_ids.slots) |*id| if (id.state == .active) {
            if (generator.workerOf) |of| {
                try testing.expectEqual(@as(?u8, @intCast(k)), of(null, id.cid.slice()));
            } else if (generator.make == &steered) try testing.expectEqual(@as(u8, 0xee), id.cid.buf[1]);
            seen += 1;
        };
    }
    try testing.expect(seen >= 24);
    try auditAll(&r);
    try r.t.finish(60 * second);
    try testing.expectEqual(@as(usize, 24), r.t.count(.done));
    for (r.t.hosts[0].workers) |*w| {
        handed += w.e.stats().handed_over;
        fallbacks += w.e.stats().cid_fallbacks;
    }
    return .{ .handed = handed, .fallbacks = fallbacks };
}

test "endpoint: connection IDs of the caller's layout name their worker, wherever the socket put the datagram" {
    // The kernel reads the first octet, which this layout does not use for the worker.
    const x = try generated(.{ .make = balanced, .workerOf = balancedWorker }, 3);
    try testing.expect(x.handed > 0);
    try testing.expectEqual(@as(u64, 0), x.fallbacks);
}

test "endpoint: a generator that keeps the steering octet first needs no workerOf" {
    const x = try generated(.{ .make = steered }, 3);
    try testing.expectEqual(@as(u64, 0), x.handed);
    try testing.expectEqual(@as(u64, 0), x.fallbacks);
}

test "endpoint: a generator that repeats itself is given up on, not waited for" {
    const x = try generated(.{ .make = stuck }, 1);
    try testing.expect(x.fallbacks > 0);
}

test "endpoint: a generator needs connection IDs" {
    var cfg: endpoint.Config = .{ .connection = &.{}, .server = false, .cid_len = 0, .unix_at_zero = 0 };
    try cfg.check();
    cfg.cid_generator = .{ .make = stuck };
    try testing.expectError(error.InvalidConfig, cfg.check());
}

test "migrate: through an endpoint, after 5 and after 20 seconds of silence" {
    for ([_]u64{ 5, 20 }) |idle| {
        var r: Rig = try .init(.{});
        defer r.deinit();
        const n = try r.t.connect(0, .{ .stay = true });
        try r.t.run(second);
        try r.t.run(idle * second);
        const w, const a = appOf(&r, n);
        const c = w.e.get(a.handle).?;
        try c.migrate(r.t.now, c.path.local);
        r.t.rebind(0, .port);
        w.e.wake(a.handle);
        try r.t.run(second);
        try testing.expect(c.path.validated);
        try testing.expectEqual(@as(u64, 1), c.stats.paths_validated);
        try testing.expectEqual(@as(u64, 0), c.stats.paths_failed);
    }
}

/// The NAT of client 0 gives it another port than that of `home`, for what is on its way too.
fn comesFrom(r: *Rig, home: quic.Address) void {
    r.t.rebind(0, .port);
    for (r.t.air.items) |*f| if (f.from.eql(&home)) {
        f.from = r.t.hosts[1].outside;
    };
}

/// Client 0 has just come to the end of its handshake, at an address it has not proved. `moves`: its last packets came from
/// another port. Else its port changed and changed back while the server's Initial packets went out, so that both had them.
fn unprovedAtTheEnd(r: *Rig, moves: bool) !*Connection {
    const h = &r.t.hosts[1];
    const home = h.outside;
    // A post-quantum key share, so the ServerHello takes two datagrams.
    const n = try r.t.connect(0, .{ .stay = true, .wide = !moves });
    if (moves) {
        while (!r.clientOf(n).keys.has(.write, .application)) try r.t.run(ms);
        // A NAT that forgot: what is on its way comes from the new port too.
        comesFrom(r, home);
    } else {
        while (r.server().used == 0) try r.t.run(ms);
        // Only the first of them arrives, so the client knows the server's connection ID and has no keys for more.
        var first: u64 = std.math.maxInt(u64);
        for (r.t.air.items) |*f| if (f.to.eql(&home)) {
            first = @min(first, f.seq);
        };
        for (r.t.air.items) |*f| if (f.to.eql(&home) and f.seq != first) {
            f.to.setPort(1);
        };
        while (r.clientOf(n).stats.packets_received == 0) try r.t.run(ms);
        comesFrom(r, home);
        // The server sends the rest to the new port, and the client is at the old one again.
        while (!only(r.server()).hello_moved) try r.t.run(ms);
        h.outside = home;
        try testing.expect(!r.clientOf(n).keys.has(.write, .handshake));
    }
    const c = only(r.server());
    while (c.state == .handshaking) try r.t.run(ms);
    try testing.expect(c.path.remote.eql(&h.outside) and c.path.remote.eql(&home) == !moves);
    return c;
}

test "endpoint: a client whose address is proved only after the handshake gets its token then, and one" {
    for ([_]bool{ true, false }) |moves| {
        errdefer std.debug.print("moves {}\n", .{moves});
        var r: Rig = try .init(.{ .client_connection = patient });
        defer r.deinit();
        const h = &r.t.hosts[1];
        const c = try unprovedAtTheEnd(&r, moves);
        try testing.expect(!c.path.validated and h.token_len == 0);
        try r.t.run(5 * second);
        try testing.expect(c.path.validated and c.stats.paths_validated == 1 and c.state == .confirmed and !c.token_owed);
        try testing.expect(h.token_len != 0);
        // It is good for the next visit.
        r.t.server().cfg.retry_from.handshakes = 0;
        const again = try r.t.connect(0, .{ .token = true });
        try r.t.run(5 * second);
        try testing.expectEqual(End.done, r.t.ends.items[again]);
        try testing.expectEqual([2]u64{ 0, 1 }, .{ r.server().stats().retries, r.server().stats().token_clients });
        try auditAll(&r);
    }
}

test "endpoint: no token for an address while it is not known that full datagrams arrive there" {
    // With a factor of 1 the question after the handshake is in a small datagram, and a second one follows its answer.
    var r: Rig = try .init(.{ .client_connection = patient, .server = .{ .connection = undefined, .server = true, .unix_at_zero = 0, .unproved_factor = 1 } });
    defer r.deinit();
    const c = try unprovedAtTheEnd(&r, true);
    const e = r.server();
    const handle: endpoint.Handle = for (e.slots, 0..) |*x, i| {
        if (x.c == c) break .{ .index = @intCast(i), .generation = x.generation };
    } else unreachable;
    var halfway: usize = 0;
    for (0..5000) |_| {
        try r.t.run(ms);
        if (!c.path.validated or c.validation.ends_at == null) continue;
        halfway += 1;
        // Something about its paths changes, as with a probe from elsewhere, so the endpoint looks at them again.
        c.paths_changed +%= 1;
        e.wake(handle);
        try r.t.run(ms);
        if (c.validation.ends_at != null) try testing.expect(c.token.len == 0 and !c.new_token_owed);
    }
    try testing.expect(halfway != 0);
    try testing.expect(c.stats.paths_validated == 1 and r.t.hosts[1].token_len != 0);
}
