// SPDX-License-Identifier: MIT

//! One rule of `Endpoint` a test: admission, tokens, the answers without a connection, connection
//! IDs, turns, memory. Datagrams move by hand where the order matters.

const std = @import("std");
const testing = std.testing;
const quic = @import("root.zig");
const packet = @import("packet.zig");
const connection = @import("connection.zig");
const endpoint = @import("endpoint.zig");
const answers = @import("endpoint_answers.zig");
const token = @import("token.zig");
const keyedhash = @import("keyedhash");
const routes_mod = @import("endpoint_routes.zig");
const real = @import("sim/real.zig");
const api = @import("sim/api.zig");
const town = @import("sim/town.zig");
const Address = quic.Address;
const Cid = quic.Cid;
const Town = town.Town;
const Worker = town.Worker;
const End = town.End;
const ms = town.ms;
const second = 1000 * ms;

const server_at = api.address(1, 443);

pub const Rig = struct {
    w: *real.World,
    t: *Town,
    /// Room for what goes around by hand.
    a: [16 * 1500]u8 = undefined,
    reply: [endpoint.max_reply]u8 = undefined,

    pub fn init(o: town.Options) !Rig {
        const w: *real.World = try .create(testing.allocator);
        errdefer w.destroy();
        const t = try testing.allocator.create(Town);
        errdefer testing.allocator.destroy(t);
        try t.init(testing.allocator, w, o);
        return .{ .w = w, .t = t };
    }

    pub fn deinit(r: *Rig) void {
        r.t.deinit();
        testing.allocator.destroy(r.t);
        r.w.destroy();
    }

    pub fn server(r: *Rig) *endpoint.Endpoint {
        return r.t.server().e;
    }

    /// The first datagram of a new client, which is not sent.
    pub fn initial(r: *Rig, job: town.Job) ![]u8 {
        const n = try r.t.connect(0, job);
        return (try r.transmit(n)).?;
    }

    pub fn clientOf(r: *Rig, number: u32) *quic.Connection {
        for (r.t.hosts[1..]) |*h| for (h.workers[0].apps) |*a| if (a.used and a.number == number) return h.workers[0].e.get(a.handle).?;
        unreachable;
    }

    /// What a client sends next.
    pub fn transmit(r: *Rig, number: u32) !?[]u8 {
        const x = r.clientOf(number).transmit(r.t.now, &r.a, 1) orelse return null;
        return r.a[0..x.len];
    }

    /// `bytes` arrive at `e` from `from`.
    pub fn hit(r: *Rig, e: *endpoint.Endpoint, who: Address, bytes: []u8) ?endpoint.Outcome {
        var b: endpoint.Batch = .{ .local = server_at, .remote = who, .bytes = bytes };
        const o = e.receive(r.t.now, &b, &r.reply);
        std.debug.assert(b.at == b.bytes.len);
        return o;
    }

    /// The same octets once more: `receive` changes them.
    pub fn copy(r: *Rig, bytes: []const u8) []u8 {
        @memcpy(r.a[8000..][0..bytes.len], bytes);
        return r.a[8000..][0..bytes.len];
    }
};

/// Keeps every client waiting for the test to decide.
fn wait(_: ?*anyopaque, _: *Worker, _: endpoint.WaitingId) anyerror!void {}

fn from(k: u16) Address {
    return .{ .ip4 = .{ .bytes = .{ 198, 51, @truncate(k >> 8), @truncate(k) }, .port = 4433 } };
}

const base: endpoint.Config = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000 };

fn serverWith(comptime fields: anytype) endpoint.Config {
    var c = base;
    inline for (@typeInfo(@TypeOf(fields)).@"struct".field_names) |name| @field(c, name) = @field(fields, name);
    return c;
}

const always_retry: endpoint.Load = .{ .handshakes = 0, .octets = 1 << 30 };

// ── admission ───────────────────────────────────────────────────────────────

test "endpoint: a client waits for a decision, and nothing is made for it before" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    const sent = try r.initial(.{});
    const again: [1200]u8 = sent[0..1200].*;
    const calls = e.count.calls;
    const id = r.hit(e, from(1), sent).?.incoming;
    // One chunk for the datagram.
    try testing.expectEqual(calls + 1, e.count.calls);
    const in = e.incoming(id).?;
    try testing.expect(in.remote.eql(&from(1)) and in.local.eql(&server_at) and in.validated == .no and in.version == .v1);
    try testing.expectEqual(r.t.now, in.came);
    try testing.expectEqualSlices(u8, in.dcid.slice(), in.original_dcid.slice());
    try testing.expectEqualSlices(u8, again[6..][0..8], in.dcid.slice());
    try testing.expectEqual(@as(u32, 1), e.stats().waiting);
    // The same client again: kept with the first, four in all.
    for (0..4) |i| {
        try testing.expect(r.hit(e, from(1), r.copy(&again)) == null);
        try testing.expectEqual(@as(u64, i / 3), e.stats().dropped_waiting);
    }
    // The same octets from another address are another client.
    const other = r.hit(e, from(2), r.copy(&again)).?.incoming;
    try testing.expectEqual(@as(u32, 2), e.stats().waiting);
    try testing.expectEqual(@as(usize, 2), e.routes.len);
    const h = try e.accept(r.t.now, id, .{ .tls = &r.t.tls });
    try testing.expect(e.incoming(id) == null and e.incoming(other) != null);
    try testing.expectError(error.Gone, e.accept(r.t.now, id, .{ .tls = &r.t.tls }));
    try testing.expectEqual(@as(u64, 1), e.get(h).?.stats.packets_received);
    try testing.expectEqual(@as(u64, 3), e.get(h).?.stats.dropped_duplicate);
    // Now it is the connection's.
    try testing.expect(r.hit(e, from(1), r.copy(&again)) == null);
    try testing.expectEqual(@as(u64, 4), e.get(h).?.stats.dropped_duplicate);
    e.ignore(other);
    e.ignore(other);
    try testing.expect(e.incoming(other) == null);
    try testing.expectEqual(@as(u32, 0), e.stats().waiting);
    // Our connection ID and the client's first.
    try testing.expectEqual(@as(usize, 2), e.routes.len);
}

test "endpoint: a handle and an id name what they named, or nothing" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .max_connections = 2 }) });
    defer r.deinit();
    const e = r.server();
    const sent = try r.initial(.{});
    const first = r.hit(e, from(1), r.copy(sent)).?.incoming;
    const h = try e.accept(r.t.now, first, .{ .tls = &r.t.tls });
    e.release(h);
    try testing.expect(e.get(h) == null);
    try testing.expectEqual(@as(usize, 0), e.inUse());
    const next = r.hit(e, from(1), r.copy(sent)).?.incoming;
    try testing.expectEqual(first.index, next.index);
    try testing.expect(e.incoming(first) == null);
    const g = try e.accept(r.t.now, next, .{ .tls = &r.t.tls });
    try testing.expectEqual(h.index, g.index);
    // Every call with the old one does nothing.
    try testing.expect(e.get(h) == null);
    e.release(h);
    try testing.expectEqual(g, e.next(r.t.now).?);
    e.wake(h);
    e.hold(h);
    try testing.expect(e.next(r.t.now) == null and !e.blocked);
    e.rearm(h, null);
    try testing.expectEqual(@as(usize, 0), e.timers.len);
    e.rearm(g, null);
    try testing.expectEqual(@as(usize, 1), e.timers.len);
    try testing.expect(e.get(g) != null);
    for ([_]endpoint.Handle{ .{ .index = 1, .generation = 0 }, .{ .index = 2, .generation = 0 }, .{ .index = 0xffffffff, .generation = 0 } }) |x| try testing.expect(e.get(x) == null);
    for ([_]u32{ 1, 64 }) |i| try testing.expect(e.incoming(.{ .index = i, .generation = 0 }) == null);
    try testing.expect(e.refuse(r.t.now, first, &r.reply) == null and e.retry(r.t.now, first, &r.reply) == null);
}

test "endpoint: the owner refuses, sends a Retry, or says nothing" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    r.t.policy = wait;
    const e = r.server();
    // Refused: the client knows at once.
    const a = try r.t.connect(0, .{});
    try r.t.run(12 * ms);
    var x = e.refuse(r.t.now, .{ .index = 0, .generation = 0 }, &r.reply).?;
    try testing.expect(x.len < 100);
    try r.t.send(&x, r.reply[0..x.len]);
    try r.t.run(second);
    try testing.expectEqual(End.refused, r.t.ends.items[a]);
    // A Retry: it comes back, with proof.
    const b = try r.t.connect(0, .{ .version = .v2 });
    try r.t.run(12 * ms);
    var id: endpoint.WaitingId = .{ .index = 0, .generation = 1 };
    const before = e.incoming(id).?.*;
    x = e.retry(r.t.now, id, &r.reply).?;
    try testing.expect(e.incoming(id) == null);
    try r.t.send(&x, r.reply[0..x.len]);
    try r.t.run(21 * ms);
    id.generation = 2;
    const back = e.incoming(id).?.*;
    try testing.expect(back.validated == .retry);
    try testing.expectEqualSlices(u8, before.dcid.slice(), back.original_dcid.slice());
    try testing.expect(!back.dcid.eql(before.dcid.slice()));
    // A client follows one Retry only: a second is not made, and it still waits.
    try testing.expect(e.retry(r.t.now, id, &r.reply) == null);
    r.t.policy = null;
    try r.t.server().admit(id);
    try r.t.run(second);
    try testing.expectEqual(End.done, r.t.ends.items[b]);
    // Neither: it gives up by itself.
    r.t.policy = wait;
    const c = try r.t.connect(0, .{});
    try r.t.run(12 * ms);
    e.ignore(.{ .index = 0, .generation = 3 });
    try r.t.run(400 * ms);
    try testing.expectEqual(End.running, r.t.ends.items[c]);
    try testing.expectEqual(@as(u64, 1), e.stats().refusals);
    try testing.expectEqual(@as(u64, 1), e.stats().retries);
}

test "endpoint: Retries at their own rate, each with a nonce and a connection ID of its own" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .retry_from = always_retry, .retries_per_second = 80 }) });
    defer r.deinit();
    const e = r.server();
    const sent = try r.initial(.{});
    r.t.now += second;
    // A tenth of a second's worth at once.
    var tokens: [8][token.retry_len]u8 = undefined;
    var cids: [8]Cid = undefined;
    // The bits of the first octet that mean nothing.
    var bits: u16 = 0;
    for (&tokens, &cids) |*t, *cid| {
        const o = r.hit(e, from(1), r.copy(sent)).?.reply;
        const p = (try packet.parse(r.reply[0..o.len], .{ .short_dcid_len = 8 })).retry;
        t.* = p.token[0..token.retry_len].*;
        cid.* = try .init(p.scid);
        bits |= @as(u16, 1) << @truncate(r.reply[0]);
    }
    try testing.expect(@popCount(bits) > 1);
    for (0..8) |i| for (0..i) |j| {
        try testing.expect(!std.mem.eql(u8, tokens[i][1..25], tokens[j][1..25]));
        try testing.expect(!cids[i].eql(cids[j].slice()));
    };
    try testing.expect(r.hit(e, from(1), r.copy(sent)) == null);
    const s = e.stats();
    try testing.expectEqual([3]u64{ 8, 1, 0 }, [3]u64{ s.retries, s.unsaid, s.waiting });
}

test "endpoint: with a shared address check the rate of Retries is that of the value, and changes with it" {
    var live: endpoint.AddressCheck.Shared = .init(.{ .retry_from = 0, .retries_per_second = 0 });
    var cfg = serverWith(.{ .retries_per_second = 80 });
    cfg.address_check = &live;
    var r: Rig = try .init(.{ .server = cfg });
    defer r.deinit();
    const e = r.server();
    const sent = try r.initial(.{});
    r.t.now += second;
    // None, whatever the configuration has beside it.
    try testing.expect(r.hit(e, from(1), r.copy(sent)) == null);
    try testing.expectEqual([2]u64{ 0, 1 }, [2]u64{ e.stats().retries, e.stats().unsaid });
    // A tenth of a second's worth at once: two of twenty.
    live.store(.{ .retry_from = 0, .retries_per_second = 20 }, .monotonic);
    for (0..2) |_| try testing.expect(r.hit(e, from(1), r.copy(sent)).? == .reply);
    try testing.expect(r.hit(e, from(1), r.copy(sent)) == null);
    try testing.expectEqual([2]u64{ 2, 2 }, [2]u64{ e.stats().retries, e.stats().unsaid });
    // The most the value can say is still a rate.
    live.store(.{ .retry_from = 0, .retries_per_second = std.math.maxInt(u24) }, .monotonic);
    r.t.now += second;
    for (0..100) |_| try testing.expect(r.hit(e, from(1), r.copy(sent)).? == .reply);
}

test "endpoint: a rate of Retries in the configuration that a shared value could not hold is no lower for that" {
    // One more than 24 bits hold: cut to them it would be none at all.
    var r: Rig = try .init(.{ .server = serverWith(.{ .retry_from = always_retry, .retries_per_second = 1 << 24 }) });
    defer r.deinit();
    const e = r.server();
    const sent = try r.initial(.{});
    r.t.now += second;
    for (0..100) |_| try testing.expect(r.hit(e, from(1), r.copy(sent)).? == .reply);
    try testing.expectEqual([2]u64{ 100, 0 }, [2]u64{ e.stats().retries, e.stats().unsaid });
}

test "endpoint: a place among those that wait is good for ten seconds when others want it" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .max_waiting = 3 }) });
    defer r.deinit();
    const e = r.server();
    const sent = try r.initial(.{});
    var ids: [3]endpoint.WaitingId = undefined;
    for (&ids, 0..) |*id, i| {
        id.* = r.hit(e, from(@intCast(i)), r.copy(sent)).?.incoming;
        r.t.now += second;
    }
    try testing.expect(r.hit(e, from(9), r.copy(sent)) == null);
    try testing.expectEqual(@as(u64, 1), e.stats().dropped_full);
    // One from the middle, so that the order is not that of the places.
    e.ignore(ids[1]);
    ids[1] = r.hit(e, from(4), r.copy(sent)).?.incoming;
    r.t.now += 7 * second - 1;
    try testing.expect(r.hit(e, from(9), r.copy(sent)) == null);
    r.t.now += 1;
    const new = r.hit(e, from(9), r.copy(sent)).?.incoming;
    try testing.expect(e.incoming(ids[0]) == null and e.incoming(ids[1]) != null and e.incoming(ids[2]) != null and e.incoming(new) != null);
    r.t.now += second;
    try testing.expect(r.hit(e, from(10), r.copy(sent)) == null);
    r.t.now += second;
    _ = r.hit(e, from(10), r.copy(sent)).?.incoming;
    try testing.expect(e.incoming(ids[2]) == null and e.incoming(ids[1]) != null);
    try testing.expectEqual(@as(u32, 3), e.stats().waiting);
}

test "endpoint: an Initial packet without an octet of a ClientHello begins no connection and gets no answer" {
    // What a client answers a server's first flight with, an ACK and padding under the Initial keys, is the first
    // a server sees of that client once it gave the handshake up; with a Retry's token it even proves its
    // address. The ACK names packets a new connection never sent: answered, that would be PROTOCOL_VIOLATION to
    // an honest client, and a connection kept through its closing period for nothing.
    for ([_][]const @import("frame.zig").Frame{
        &.{.{ .ack = .{ .largest = 1, .delay = 0, .first_range = 1 } }},
        &.{.ping},
        &.{},
    }) |frames| {
        var r: Rig = try .init(.{});
        defer r.deinit();
        const e = r.server();
        var first: [2048]u8 = undefined;
        const sent = try r.initial(.{});
        const hello = first[0..sent.len];
        @memcpy(hello, sent);
        var made: [2048]u8 = undefined;
        const late = try @import("sim/duo.zig").Duo.forgeOf(r.clientOf(0), r.t.now, &made, frames, .{ .level = .initial, .pad_to = 1200 });
        const id = r.hit(e, from(1), r.copy(late)).?.incoming;
        try testing.expectError(error.Junk, e.accept(r.t.now, id, .{ .tls = &r.t.tls }));
        try testing.expect(e.incoming(id) == null);
        const s = e.stats();
        try testing.expectEqual([4]u64{ 0, 0, 1, 0 }, [4]u64{ s.connections, s.half_open.octets, s.junk, s.accepted });
        try testing.expectEqual(@as(usize, 0), e.inUse());
        try testing.expectEqual(@as(usize, 0), e.routes.len);
        try testing.expect(e.next(r.t.now) == null);
        // The ClientHello itself is taken as ever.
        const again = r.hit(e, from(1), hello).?.incoming;
        _ = try e.accept(r.t.now, again, .{ .tls = &r.t.tls });
        try testing.expectEqual(@as(u64, 1), e.stats().accepted);
    }
}

test "endpoint: what is no Initial packet leaves nothing behind" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    const sent = try r.initial(.{});
    const bad = r.copy(sent);
    bad[600] ^= 1;
    const id = r.hit(e, from(1), bad).?.incoming;
    try testing.expectError(error.Junk, e.accept(r.t.now, id, .{ .tls = &r.t.tls }));
    try testing.expect(e.incoming(id) == null);
    var s = e.stats();
    try testing.expectEqual([4]u64{ 0, 0, 1, 0 }, [4]u64{ s.connections, s.half_open.octets, s.junk, s.accepted });
    try testing.expectEqual(@as(usize, 0), e.inUse());
    try testing.expectEqual(@as(usize, 0), e.routes.len);
    try testing.expect(e.next(r.t.now) == null);
    // Nothing that is too short, has a short connection ID, or no port to answer to.
    try testing.expect(r.hit(e, from(1), r.copy(sent)[0..1199]) == null);
    const short = r.copy(sent);
    short[5] = 7;
    try testing.expect(r.hit(e, from(1), short) == null);
    s = e.stats();
    // The octet moved from one connection ID to the other makes the header unreadable, or unknown.
    try testing.expectEqual(@as(u64, 2), s.dropped_unknown + s.dropped_malformed);
    try testing.expect(r.hit(e, .{ .ip4 = .{ .bytes = .{ 1, 2, 3, 4 }, .port = 0 } }, r.copy(sent)) == null);
    try testing.expectEqual(s.dropped_malformed + 1, e.stats().dropped_malformed);
    var tiny = [_]u8{0xc0};
    try testing.expect(r.hit(e, from(1), &tiny) == null);
    try testing.expectEqual(s.dropped_malformed + 2, e.stats().dropped_malformed);
}

test "endpoint: a connection ID of eight octets begins a connection, one of seven does not" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    for ([_]u8{ 7, 8, 20 }) |len| {
        @memset(&r.a, 0);
        // A Length that says 1000: whatever is in it is for later.
        const w = try packet.writeLong(&r.a, .{ .version = .v1, .type = .initial, .dcid = ("abcdefghijklmnopqrst")[0..len], .scid = "", .pn = 0, .pn_len = 1 });
        try packet.setLength(&r.a, w, 1000);
        const o = r.hit(r.server(), from(len), r.a[0..1200]);
        try testing.expectEqual(len >= 8, o != null);
    }
}

test "endpoint: full means refused for who has proved its address, and silence for others" {
    // The rate of the kind by itself: all of it is asked for by one host here, whose share is a quarter
    // (`endpoint_hosts_test.zig` has that).
    var r: Rig = try .init(.{ .server = serverWith(.{ .max_connections = 1, .answers_per_address = 0 }) });
    defer r.deinit();
    const e = r.server();
    const stays = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    try testing.expectEqual(End.done, r.t.ends.items[stays]);
    try testing.expectEqual(@as(u32, 1), e.stats().connections);
    try testing.expect(r.t.hosts[1].token_len != 0);
    const a = try r.t.connect(0, .{});
    const b = try r.t.connect(0, .{ .token = true });
    try r.t.run(100 * ms);
    try testing.expectEqual(End.running, r.t.ends.items[a]);
    try testing.expectEqual(End.refused, r.t.ends.items[b]);
    try testing.expectEqual(@as(u64, 1), e.stats().refusals);
    // Within the rate: ten at once, then a hundred in a second.
    const sent = try r.initial(.{ .token = true });
    var said: usize = 0;
    r.t.now += second;
    for (0..50) |_| said += @intFromBool(r.hit(e, r.t.hosts[1].address, r.copy(sent)) != null);
    try testing.expectEqual(@as(usize, 10), said);
    for (0..100) |_| {
        r.t.now += 10 * ms;
        said += @intFromBool(r.hit(e, r.t.hosts[1].address, r.copy(sent)) != null);
        said += @intFromBool(r.hit(e, r.t.hosts[1].address, r.copy(sent)) != null);
    }
    try testing.expectEqual(@as(usize, 110), said);
    try testing.expectEqual(@as(u64, 140), e.stats().unsaid);
}

test "endpoint: without `server` nobody comes in" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.t.hosts[1].workers[0].e;
    const sent = try r.initial(.{});
    const known = e.stats().dropped_unknown;
    try testing.expect(r.hit(e, from(1), r.copy(sent)) == null);
    std.mem.writeInt(u32, sent[1..5], 0xabcd, .big);
    try testing.expect(r.hit(e, from(1), sent) == null);
    try testing.expectEqual(known + 2, e.stats().dropped_unknown);
}

test "endpoint: a configuration nobody can work with is refused at the start" {
    const good: quic.connection.Config = .{};
    const seed: [32]u8 = @splat(1);
    var e: endpoint.Endpoint = undefined;
    var ok = base;
    ok.connection = &good;
    try e.init(testing.allocator, &ok, &seed);
    e.deinit();
    const key: token.Key = @splat(1);
    const Bad = struct {
        fn of(comptime name: []const u8, value: anytype) endpoint.Config {
            var c = base;
            c.connection = &good;
            @field(c, name) = value;
            return c;
        }
    };
    const none: []const quic.Version = &.{};
    const many: []const quic.Version = &.{ .v1, .v2, .v1, .v2, .v1 };
    var bad = [_]endpoint.Config{
        Bad.of("max_connections", 0),                Bad.of("max_connections", (1 << 24) + 1),                              Bad.of("workers", 0),
        Bad.of("worker", 1),                         Bad.of("cid_len", 7),                                                  Bad.of("cid_len", 21),
        Bad.of("cid_len", 0),                        Bad.of("versions", none),                                              Bad.of("versions", many),
        Bad.of("max_waiting", 0),                    Bad.of("workers", 2),                                                  Bad.of("answers_per_second", 1_000_000_001),
        Bad.of("retries_per_second", 1_000_000_001), Bad.of("pool", quic.pool.Pool.Options{ .chunk_size = 1199 }),          Bad.of("keys", endpoint.Config.Keys{ .token_before = &key }),
        Bad.of("workers", 257),                      Bad.of("connection", &quic.connection.Config{ .max_datagram = 1199 }), Bad.of("connection", &quic.connection.Config{ .handshake = .{ .client_message = 1 } }),
        Bad.of("trials_per_second", 1_000_000_001),
    };
    bad[15].keys.token = &key;
    for (&bad, 0..) |*c, i| {
        errdefer std.debug.print("number {d}\n", .{i});
        try testing.expectError(error.InvalidConfig, e.init(testing.allocator, c, &seed));
    }
    // A client may do without connection IDs, but not as one of several workers.
    var client = ok;
    client.server = false;
    client.cid_len = 0;
    client.versions = none;
    client.max_waiting = 0;
    try client.check();
    client.workers = 2;
    client.keys.token = &key;
    try testing.expectError(error.InvalidConfig, client.check());
    client.workers = 1;
    for ([_]u8{ 7, 21 }) |len| {
        client.cid_len = len;
        try testing.expectError(error.InvalidConfig, client.check());
    }
    client.cid_len = 8;
    client.workers = 256;
    client.worker = 255;
    try client.check();
}

// ── tokens ──────────────────────────────────────────────────────────────────

test "endpoint: what a client sends with the token of a Retry is not counted as unproved, nor the refusal it hears" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .retry_from = always_retry }) });
    defer r.deinit();
    r.t.policy = wait;
    const e = r.server();
    _ = try r.t.connect(0, .{});
    // Long enough for the client to send its second first datagram again.
    try r.t.run(3 * second);
    try testing.expectEqual(@as(u64, 1), e.stats().retries);
    try testing.expectEqual(@as(u64, 1200), e.stats().unproved_octets_received);
    const id: endpoint.WaitingId = .{ .index = 0, .generation = 0 };
    try testing.expect(e.incoming(id).?.validated == .retry);
    const sent = e.stats().unproved_octets_sent;
    _ = e.refuse(r.t.now, id, &r.reply).?;
    try testing.expectEqual(sent, e.stats().unproved_octets_sent);
}

test "endpoint: above the first limit a client comes in with a Retry only" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .retry_from = always_retry }) });
    defer r.deinit();
    const e = r.server();
    const a = try r.t.connect(0, .{});
    const b = try r.t.connect(0, .{ .version = .v2 });
    try r.t.run(second);
    try testing.expect(r.t.ends.items[a] == .done and r.t.ends.items[b] == .done);
    try testing.expectEqual(@as(u64, 2), e.stats().retries);
    // With the token of an earlier connection it does not need one.
    const c = try r.t.connect(0, .{ .token = true });
    try r.t.run(second);
    try testing.expectEqual(End.done, r.t.ends.items[c]);
    try testing.expectEqual(@as(u64, 2), e.stats().retries);
    // Unproved for good are the two datagrams that were answered with a Retry, and nothing of what came since.
    try testing.expectEqual(@as(u64, 2400), e.stats().unproved_octets_received);
    // From another address that token says nothing.
    const sent = try r.initial(.{ .token = true });
    const o = r.hit(e, from(1), sent).?.reply;
    try testing.expect((try packet.parse(r.reply[0..o.len], .{ .short_dcid_len = 8 })) == .retry);
    try testing.expect(o.remote.eql(&from(1)) and o.local.eql(&server_at) and o.len < 200);
}

test "endpoint: a Retry is asked before half of the places are gone, whatever the first limit" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .max_connections = 9 }) });
    defer r.deinit();
    const e = r.server();
    // Of nine, then of the six that three connections leave.
    for ([_]u16{ 4, 3 }) |room| {
        var all: [4]endpoint.Handle = undefined;
        for (0..room) |k| {
            const id = r.hit(e, from(@intCast(k)), try r.initial(.{})).?.incoming;
            // One that waits has its place as well.
            all[k] = try e.accept(r.t.now, id, .{ .tls = &r.t.tls });
        }
        try testing.expect(r.hit(e, from(9), try r.initial(.{})).? == .reply);
        e.release(all[0]);
        const id = r.hit(e, from(8), try r.initial(.{})).?.incoming;
        try testing.expect(r.hit(e, from(9), try r.initial(.{})).? == .reply);
        e.ignore(id);
        for (all[1..room]) |h| e.release(h);
        if (room == 3) break;
        for (0..3) |_| _ = try r.t.connect(0, .{ .stay = true });
        try r.t.run(second);
        try testing.expectEqual(@as(u32, 3), e.stats().connections);
    }
}

test "endpoint: a Retry is asked too once handshakes hold the octets of the limit" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    _ = try e.accept(r.t.now, r.hit(e, from(1), try r.initial(.{})).?.incoming, .{ .tls = &r.t.tls });
    const limit = &r.t.server().cfg.retry_from.octets;
    limit.* = e.stats().half_open.octets;
    try testing.expect(r.hit(e, from(2), try r.initial(.{})).? == .reply);
    limit.* += 1;
    try testing.expect(r.hit(e, from(2), try r.initial(.{})).? == .incoming);
}

test "endpoint: 0-RTT is found in a datagram as its connection reads it" {
    // The connection takes packets without the fixed bit, the endpoint's others do not.
    const own: connection.Config = .{ .grease = true };
    var r: Rig = try .init(.{ .early = true, .server_connection = .{ .grease = false } });
    defer r.deinit();
    const e = r.server();
    const id = r.hit(e, from(1), try r.initial(.{})).?.incoming;
    const h = try e.accept(r.t.now, id, .{ .tls = &r.t.tls, .config = &own });
    const c = e.get(h).?;
    r.t.server().cfg.retry_from.octets = e.stats().half_open.octets + 100_000;
    var made: [2048]u8 = undefined;
    for (0..2) |k| {
        const head = try packet.writeLong(&made, .{ .version = .v1, .type = .zero_rtt, .dcid = c.local_cid.slice(), .scid = c.remote_ids.cid().slice(), .pn = 1, .pn_len = 4 });
        const len = head.len + 1000;
        @memset(made[head.len..len], 0);
        try packet.setLength(&made, head, 1000);
        if (k == 1) made[0] &= 0xbf;
        try testing.expect(r.hit(e, from(1), made[0..len]) == null);
        try testing.expectEqual(@as(u64, 1 + k), e.stats().dropped_early);
        try testing.expectEqual(@as(u64, 1 + k), c.stats.dropped_early);
    }
}

test "endpoint: a handshake is counted as established when it has come to its end, and only then" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    for (0..2) |_| _ = try r.t.connect(0, .{});
    try r.t.run(second);
    try testing.expectEqual(@as(u64, 2), e.stats().established);
    _ = try e.accept(r.t.now, r.hit(e, from(1), try r.initial(.{})).?.incoming, .{ .tls = &r.t.tls });
    try testing.expectEqual(@as(u64, 2), e.stats().established);
}

test "endpoint: a client is given a token that is like no other" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    var tokens: [2][token.new_token_len]u8 = undefined;
    for (&tokens) |*t| {
        _ = try r.t.connect(0, .{});
        try r.t.run(second);
        const h = &r.t.hosts[1];
        t.* = h.token[0..h.token_len][0..token.new_token_len].*;
        // With it a client needs no Retry, but its address is not proved: whoever saw it can use it again.
        const sent = try r.initial(.{ .token = true });
        const e = r.server();
        const id = r.hit(e, h.address, sent).?.incoming;
        try testing.expect(e.incoming(id).?.validated == .new_token);
        const x = try e.accept(r.t.now, id, .{ .tls = &r.t.tls });
        try testing.expect(!e.get(x).?.path.validated);
        e.release(x);
    }
    try testing.expect(!std.mem.eql(u8, tokens[0][1..25], tokens[1][1..25]));
}

test "endpoint: a token used again gets no more than three times what came" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    _ = try r.t.connect(0, .{});
    try r.t.run(second);
    // Somebody who saw it, with the address of its client and another port each time. Nothing comes back.
    for (0..3) |k| {
        var who = r.t.hosts[1].address;
        who.ip4.port = @intCast(1000 + k);
        const sent = try r.initial(.{ .token = true });
        const came = sent.len;
        const id = r.hit(e, who, sent).?.incoming;
        try testing.expect(e.incoming(id).?.validated == .new_token);
        const x = try e.accept(r.t.now, id, .{ .tls = &r.t.tls });
        var went: usize = 0;
        var out: [12 * 1200]u8 = undefined;
        // Until its handshake has timed out and nothing more is said.
        while (e.get(x)) |c| {
            while (c.transmit(r.t.now, &out, 12)) |t| went += t.len;
            e.rearm(x, null);
            if (c.finished()) e.release(x) else r.t.now = @max(r.t.now, e.nextTimeout().?);
            while (e.next(r.t.now)) |h| e.rearm(h, null);
        }
        try testing.expect(went > came and went <= 3 * came);
    }
}

/// Everything a server says to a client that never answers, until its handshake has timed out.
fn saidInAll(r: *Rig, e: *endpoint.Endpoint, x: endpoint.Handle) usize {
    var went: usize = 0;
    var out: [12 * 1200]u8 = undefined;
    while (e.get(x)) |c| {
        while (c.transmit(r.t.now, &out, 12)) |t| went += t.len;
        e.rearm(x, null);
        if (c.finished()) e.release(x) else r.t.now = @max(r.t.now, e.nextTimeout().?);
        while (e.next(r.t.now)) |h| e.rearm(h, null);
    }
    return went;
}

test "endpoint: with a memory of used tokens the first use of a token proves the address, and no later one" {
    var buckets: [4]endpoint.UsedTokens.Bucket = undefined;
    const memory: endpoint.UsedTokens = .init(&buckets, 0xa1b2c3);
    var r: Rig = try .init(.{ .server = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000, .used_tokens = &memory } });
    defer r.deinit();
    const e = r.server();
    _ = try r.t.connect(0, .{});
    try r.t.run(second);
    const h = &r.t.hosts[1];

    // The client comes back. Its answers go nowhere here, so the server says all it has, again and again.
    const before = e.stats();
    const sent = try r.initial(.{ .token = true });
    const came = sent.len;
    const id = r.hit(e, h.address, sent).?.incoming;
    try testing.expect(e.incoming(id).?.validated == .fresh_token);
    const x = try e.accept(r.t.now, id, .{ .tls = &r.t.tls });
    try testing.expect(e.get(x).?.path.validated);
    try testing.expect(saidInAll(&r, e, x) > 3 * came);
    const after = e.stats();
    try testing.expectEqual(before.fresh_tokens + 1, after.fresh_tokens);
    try testing.expectEqual(before.token_clients + 1, after.token_clients);
    // Nothing of it was from or to an address that proved nothing.
    try testing.expectEqual(before.unproved_octets_received, after.unproved_octets_received);
    try testing.expectEqual(before.unproved_octets_sent, after.unproved_octets_sent);

    // Somebody who saw that Initial, with the address of its client: the same token, three times.
    for (0..3) |k| {
        var who = h.address;
        who.ip4.port = @intCast(1000 + k);
        const again = try r.initial(.{ .token = true });
        const seen = r.hit(e, who, again).?.incoming;
        try testing.expect(e.incoming(seen).?.validated == .new_token);
        const y = try e.accept(r.t.now, seen, .{ .tls = &r.t.tls });
        try testing.expect(!e.get(y).?.path.validated);
        const went = saidInAll(&r, e, y);
        try testing.expect(went > again.len and went <= 3 * again.len);
    }
    try testing.expectEqual(after.fresh_tokens, e.stats().fresh_tokens);
    try testing.expectEqual(after.token_clients + 3, e.stats().token_clients);
}

test "endpoint: what a client with a fresh token sends while it waits comes from a proved address too" {
    var buckets: [4]endpoint.UsedTokens.Bucket = undefined;
    const memory: endpoint.UsedTokens = .init(&buckets, 0x5eed);
    var r: Rig = try .init(.{ .server = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000, .used_tokens = &memory } });
    defer r.deinit();
    const e = r.server();
    _ = try r.t.connect(0, .{});
    try r.t.run(second);
    const h = &r.t.hosts[1];

    const before = e.stats();
    const sent = try r.initial(.{ .token = true });
    const id = r.hit(e, h.address, r.copy(sent)).?.incoming;
    try testing.expect(e.incoming(id).?.validated == .fresh_token);
    // Its datagram once more, before the owner decided: kept for the connection, and counted nowhere.
    try testing.expect(r.hit(e, h.address, r.copy(sent)) == null);
    try testing.expectEqual(before.unproved_octets_received, e.stats().unproved_octets_received);
    const x = try e.accept(r.t.now, id, .{ .tls = &r.t.tls });
    try testing.expectEqual(before.unproved_octets_received, e.stats().unproved_octets_received);
    try testing.expectEqual(@as(u64, 0), e.get(x).?.stats.unproved_octets_received);
}

test "endpoint: a client that shows its token for the first time connects, and is not sent a Retry when asked for" {
    var buckets: [4]endpoint.UsedTokens.Bucket = undefined;
    const memory: endpoint.UsedTokens = .init(&buckets, 7);
    var r: Rig = try .init(.{ .server = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000, .used_tokens = &memory } });
    defer r.deinit();
    const e = r.server();
    _ = try r.t.connect(0, .{});
    try r.t.run(second);
    // The whole handshake, over the town's network: nothing a client checks is different from one without a Retry.
    const n = try r.t.connect(0, .{ .token = true });
    try r.t.run(5 * second);
    try testing.expectEqual(town.End.done, r.t.ends.items[n]);
    try testing.expectEqual([4]u64{ 1, 1, 0, 2 }, .{ e.stats().fresh_tokens, e.stats().token_clients, e.stats().retries, e.stats().established });

    // Its owner cannot send it back for a proof it has given: a Retry would count as sent to an address that proved
    // nothing, where nothing was counted as received from one. (A host of the town keeps the token it has now and
    // then; without one it takes the next.)
    r.t.hosts[1].token_len = 0;
    _ = try r.t.connect(0, .{});
    try r.t.run(second);
    const before = e.stats();
    const id = r.hit(e, r.t.hosts[1].address, try r.initial(.{ .token = true })).?.incoming;
    try testing.expect(e.incoming(id).?.validated == .fresh_token);
    try testing.expect(e.retry(r.t.now, id, &r.reply) == null);
    try testing.expect(e.incoming(id) != null);
    try testing.expectEqual(before.unproved_octets_sent, e.stats().unproved_octets_sent);
    try testing.expectEqual(before.retries, e.stats().retries);
    // Refused, it is told so, and that answer goes to an address that is proved as well.
    try testing.expect(e.refuse(r.t.now, id, &r.reply) != null);
    try testing.expectEqual(before.refusals + 1, e.stats().refusals);
    try testing.expectEqual(before.unproved_octets_sent, e.stats().unproved_octets_sent);
    try testing.expect(e.incoming(id) == null);
}

test "endpoint: a token that was used stays used for its day, whatever comes after it" {
    // One bucket, so every token meets every other in it.
    var buckets: [1]endpoint.UsedTokens.Bucket = undefined;
    const memory: endpoint.UsedTokens = .init(&buckets, 7);
    var r: Rig = try .init(.{ .server = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000, .used_tokens = &memory } });
    defer r.deinit();
    const e = r.server();
    const h = &r.t.hosts[1];
    _ = try r.t.connect(0, .{});
    try r.t.run(second);
    var first: [token.new_token_len]u8 = undefined;
    first = h.token[0..h.token_len][0..token.new_token_len].*;
    const id = r.hit(e, h.address, try r.initial(.{ .token = true })).?.incoming;
    try testing.expect(e.incoming(id).?.validated == .fresh_token);
    e.ignore(id);

    // Three hours on eight more clients come back, each with a token of its own: seven places are left.
    r.t.now += 3 * 3600 * second;
    for (0..8) |k| {
        // A host of the town keeps the token it has now and then; without one it takes the next.
        h.token_len = 0;
        _ = try r.t.connect(0, .{});
        try r.t.run(second);
        var who = h.address;
        who.ip4.port = @intCast(3000 + k);
        const next = r.hit(e, who, try r.initial(.{ .token = true })).?.incoming;
        try testing.expectEqual(k < 7, e.incoming(next).?.validated == .fresh_token);
        e.ignore(next);
    }
    // The first token again, from another port: its place was not given away.
    h.token[0..token.new_token_len].* = first;
    h.token_len = token.new_token_len;
    var who = h.address;
    who.ip4.port = 4000;
    const again = r.hit(e, who, try r.initial(.{ .token = true })).?.incoming;
    try testing.expect(e.incoming(again).?.validated == .new_token);
    e.ignore(again);
}

test "endpoint: only the memory a token was given out with makes its first use count" {
    var buckets: [2][4]endpoint.UsedTokens.Bucket = undefined;
    const memory: endpoint.UsedTokens = .init(&buckets[0], 0xa1b2c3);
    const other: endpoint.UsedTokens = .init(&buckets[1], 0xa1b2c4);
    var r: Rig = try .init(.{ .server = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000, .used_tokens = &memory } });
    defer r.deinit();
    const e = r.server();
    // As if the process had begun again, or the client had come to another host with the same key.
    const cfg: *endpoint.Config = @constCast(e.cfg);
    const h = &r.t.hosts[1];
    const Case = struct { gives: ?*const endpoint.UsedTokens, takes: ?*const endpoint.UsedTokens, fresh: bool };
    for ([_]Case{
        .{ .gives = &memory, .takes = &other, .fresh = false },
        .{ .gives = &memory, .takes = null, .fresh = false },
        // A server without a memory gave it out: it names none.
        .{ .gives = null, .takes = &memory, .fresh = false },
        .{ .gives = &other, .takes = &other, .fresh = true },
    }, 0..) |case, k| {
        cfg.used_tokens = case.gives;
        // A host of the town keeps the token it has now and then; without one it takes the next.
        h.token_len = 0;
        _ = try r.t.connect(0, .{});
        try r.t.run(second);
        cfg.used_tokens = case.takes;
        var who = h.address;
        who.ip4.port = @intCast(2000 + k);
        const id = r.hit(e, who, try r.initial(.{ .token = true })).?.incoming;
        try testing.expectEqual(case.fresh, e.incoming(id).?.validated == .fresh_token);
        try testing.expectEqual(!case.fresh, e.incoming(id).?.validated == .new_token);
        const x = try e.accept(r.t.now, id, .{ .tls = &r.t.tls });
        try testing.expectEqual(case.fresh, e.get(x).?.path.validated);
        _ = saidInAll(&r, e, x);
    }
    // A token that named another memory was not looked up, so it left nothing: only the last case did.
    var entries: [2]usize = .{ 0, 0 };
    for (&buckets, &entries) |*half, *n| for (half) |*b| for (&b.entries) |*entry| {
        n.* += @intFromBool(entry.load(.monotonic) != 0);
    };
    try testing.expectEqual([2]usize{ 0, 1 }, entries);
}

test "endpoint: the token of a Retry that is not good ends the attempt at once" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .retry_from = always_retry }) });
    defer r.deinit();
    const e = r.server();
    const n = try r.t.connect(0, .{});
    try r.t.run(21 * ms);
    // The Retry is there: its answer goes out by hand.
    const first = (try r.transmit(n)) orelse blk: {
        // The town sent it already; the client says it again.
        r.t.now += 3 * second;
        r.clientOf(n).handleTimeout(r.t.now);
        break :blk (try r.transmit(n)).?;
    };
    // What the town has sent of it would make a connection of it.
    while (r.t.air.pop()) |f| testing.allocator.free(f.bytes);
    const p = (try packet.parse(first, .{ .short_dcid_len = 8 })).initial;
    try testing.expectEqual(@as(usize, token.retry_len), p.token.len);
    const at = @intFromPtr(p.token.ptr) - @intFromPtr(first.ptr);
    const c = r.t.hosts[1].address;
    // Another address or port, then a spoiled one.
    const wrong = [_]Address{ from(1), api.address(100, 50_001), c };
    for (wrong, 0..) |who, i| {
        const x = r.copy(first);
        if (i == 2) x[at + 40] ^= 1;
        const o = r.hit(e, who, x).?.reply;
        const answer = r.reply[0..o.len];
        try testing.expect((try packet.parse(answer, .{ .short_dcid_len = 8 })) == .initial);
        try testing.expectEqual(@as(u64, i + 1), e.stats().bad_tokens);
        if (i == 2) {
            r.clientOf(n).receive(r.t.now, .{ .local = c, .remote = server_at, .bytes = answer });
            try r.t.settle();
            try testing.expectEqual(End.bad_token, r.t.ends.items[n]);
        }
    }
    // Good for ten seconds and five more.
    r.t.now += 16 * second;
    try testing.expect(r.hit(e, c, r.copy(first)).? == .reply);
    try testing.expectEqual(@as(u64, 4), e.stats().bad_tokens);
}

test "endpoint: the key before is still good; a wrong clock costs tokens and nothing else" {
    const old: token.Key = @splat(7);
    var r: Rig = try .init(.{ .server = blk: {
        var c = serverWith(.{ .retry_from = always_retry });
        c.keys.token = &old;
        break :blk c;
    } });
    defer r.deinit();
    const w = r.t.server();
    _ = try r.t.connect(0, .{});
    try r.t.run(second);
    const new: token.Key = @splat(8);
    w.cfg.keys = .{ .token = &new, .token_before = &old };
    var a = try r.t.connect(0, .{ .token = true });
    try r.t.run(second);
    try testing.expectEqual(End.done, r.t.ends.items[a]);
    try testing.expectEqual(@as(u64, 1), w.e.stats().retries);
    // The new one was sealed under the new key.
    w.cfg.keys.token_before = null;
    a = try r.t.connect(0, .{ .token = true });
    try r.t.run(second);
    try testing.expectEqual(End.done, r.t.ends.items[a]);
    try testing.expectEqual(@as(u64, 1), w.e.stats().retries);
    // Another clock: the token is worth nothing, a Retry of its own is, and connections go on.
    const lives = try r.t.connect(0, .{ .rounds = 2, .pause = 500 * ms });
    try r.t.run(200 * ms);
    for ([_]i64{ 0, std.math.minInt(i64), std.math.maxInt(i64) }, 2..) |clock, i| {
        w.cfg.unix_at_zero = clock;
        a = try r.t.connect(0, .{ .token = true });
        r.t.hosts[1].token_len = 0;
        try r.t.run(second);
        try testing.expectEqual(End.done, r.t.ends.items[a]);
        try testing.expectEqual(@as(u64, i + 1), w.e.stats().retries);
        r.t.hosts[1].token_len = 0;
        w.cfg.unix_at_zero = base.unix_at_zero;
        a = try r.t.connect(0, .{});
        try r.t.run(second);
        w.e.counters.retries -= 1;
    }
    try testing.expectEqual(End.done, r.t.ends.items[lives]);
}

// ── answers ─────────────────────────────────────────────────────────────────

test "endpoint: Version Negotiation, and the attempt after it" {
    for ([_][2]quic.Version{ .{ .v1, .v2 }, .{ .v2, .v1 } }) |x| {
        const only: []const quic.Version = &.{x[0]};
        var c = base;
        c.versions = only;
        var r: Rig = try .init(.{ .server = c });
        defer r.deinit();
        const a = try r.t.connect(0, .{ .version = x[1] });
        try r.t.run(100 * ms);
        try testing.expectEqual(End.version, r.t.ends.items[a]);
        try testing.expectEqual(@as(u64, 1), r.server().stats().negotiations);
        // The server says which versions it has: what the first attempt was told holds (RFC 9368 §4).
        const b = try r.t.connect(0, .{ .version = x[0], .given_up = x[1] });
        try r.t.run(second);
        try testing.expectEqual(End.done, r.t.ends.items[b]);
    }
    // With both offered, a client that was told otherwise finds out.
    var r: Rig = try .init(.{});
    defer r.deinit();
    const n = try r.t.connect(0, .{ .version = .v1, .given_up = .v2 });
    try testing.expectError(error.ClientFoundFault, r.t.run(second));
    _ = n;
}

test "endpoint: Version Negotiation only for 1200 octets and more, and not more often than allowed" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    var x: [1200]u8 = @splat(0xc0);
    std.mem.writeInt(u32, x[1..5], 0x1a2a3a4a, .big);
    x[5] = 100;
    x[106] = 200;
    try testing.expect(r.hit(e, from(1), x[0..1199]) == null);
    try testing.expectEqual(@as(u64, 1), e.stats().dropped_unknown);
    const o = r.hit(e, from(1), &x).?.reply;
    const vn = (try packet.parse(r.reply[0..o.len], .{ .short_dcid_len = 8 })).version_negotiation;
    try testing.expect(vn.dcid.len == 200 and vn.scid.len == 100 and o.len < 400);
    var said: usize = 1;
    // Drawn each time: the version nobody speaks, and the bits of the
    // first octet that mean nothing.
    var first: [endpoint.max_reply]u8 = undefined;
    @memcpy(first[0..o.len], r.reply[0..o.len]);
    var differs = false;
    for (0..200) |_| if (r.hit(e, from(1), &x)) |more| {
        said += 1;
        differs = differs or !std.mem.eql(u8, first[0..o.len], r.reply[0..more.reply.len]);
    };
    try testing.expect(differs);
    try testing.expectEqual(@as(usize, 10), said);
    try testing.expectEqual(@as(u64, 191), e.stats().unsaid);
    // One that comes to us unasked is never answered.
    @memset(x[1..5], 0);
    try testing.expect(r.hit(e, from(1), &x) == null);
    r.t.now += second;
    try testing.expect(r.hit(e, from(1), &x) == null);
    try testing.expectEqual(@as(u64, 10), e.stats().negotiations);
}

test "endpoint: a server that lost its connections says so, and its clients believe it" {
    const key: token.Key = @splat(0x44);
    for ([_]bool{ true, false }) |same| {
        var c = base;
        c.keys.reset = &key;
        var r: Rig = try .init(.{ .server = c, .client_connection = .{ .idle_timeout_ms = 5000 } });
        defer r.deinit();
        // Of several streams: a packet no larger than a reset is not answered.
        const n = try r.t.connect(0, .{ .streams = 4, .rounds = 2, .pause = second });
        try r.t.run(500 * ms);
        const w = r.t.server();
        w.close();
        if (!same) c.keys.reset = &@as(token.Key, @splat(0x45));
        c.connection = &r.t.o.server_connection;
        try w.open(r.t, &r.t.hosts[0], c);
        try r.t.run(20 * second);
        try testing.expectEqual(if (same) End.reset else End.idle, r.t.ends.items[n]);
        try testing.expect(w.e.stats().resets >= 1);
    }
}

/// Any packet with a short header, as nobody has a key for it.
fn stray(out: []u8, cid: []const u8) []u8 {
    @memset(out, 0x5a);
    out[0] = 0x41;
    @memcpy(out[1..][0..cid.len], cid);
    return out;
}

test "endpoint: a stateless reset is shorter than its cause and never answers another" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    var buf: [1500]u8 = undefined;
    // Too short to hold a connection ID, and too short to be answered.
    try testing.expect(r.hit(e, from(1), stray(&buf, "somebody")[0..8]) == null);
    try testing.expectEqual(@as(u64, 1), e.stats().dropped_malformed);
    for ([_]usize{ 9, 21, 22, 42 }, 1..) |len, n| {
        try testing.expect(r.hit(e, from(1), stray(buf[0..len], "somebody")) == null);
        try testing.expectEqual(@as(u64, n), e.stats().dropped_unknown);
    }
    var o = r.hit(e, from(1), stray(buf[0..43], "somebody")).?.reply;
    try testing.expect(o.len < 43 and o.len >= 39);
    // What is in front of the token looks like nothing, and never twice the same.
    const noise = r.reply[1..23].*;
    try testing.expect(!std.mem.allEqual(u8, &noise, noise[0]));
    o = r.hit(e, from(1), stray(buf[0..43], "somebody")).?.reply;
    try testing.expect(!std.mem.eql(u8, &noise, r.reply[1..23]));
    var want: [16]u8 = undefined;
    token.reset(&want, &e.own_reset, "somebody");
    try testing.expectEqualSlices(u8, &want, r.reply[o.len - 16 ..][0..16]);
    // Without the fixed bit it is another protocol's, unless peers were told that they may clear it (RFC 9287): some do in all they send.
    const other = stray(buf[0..1200], "somebody");
    other[0] = 0x01;
    const offered = r.t.server().cfg.connection;
    var plain = offered.*;
    plain.grease = false;
    r.t.server().cfg.connection = &plain;
    try testing.expect(r.hit(e, from(1), other) == null);
    try testing.expectEqual(@as(u64, 5), e.stats().dropped_unknown);
    r.t.server().cfg.connection = offered;
    o = r.hit(e, from(1), other).?.reply;
    try testing.expectEqualSlices(u8, &want, r.reply[o.len - 16 ..][0..16]);
    // Our own answer, sent back to us, is none.
    r.t.now += second;
    for (0..8) |_| {
        o = r.hit(e, from(1), stray(buf[0..1200], "somebody")).?.reply;
        var back: [endpoint.max_reply]u8 = r.reply;
        try testing.expect(r.hit(e, from(1), back[0..o.len]) == null);
    }
    r.t.now += second;
    var said: usize = 0;
    for (0..100) |_| said += @intFromBool(r.hit(e, from(1), stray(buf[0..1200], "somebody")) != null);
    try testing.expectEqual(@as(usize, 10), said);
}

test "endpoint: a client that is through hears it when its server gave up before" {
    // What it sends is lost until the time of the server's side is over. It sends nothing but Handshake packets then.
    for ([_]u8{ 1, 2 }) |workers| {
        var r: Rig = try .init(.{ .workers = workers });
        defer r.deinit();
        const n = try r.t.connect(0, .{});
        const c = r.clientOf(n);
        // Until the answer of the server is under way.
        while (r.t.hosts[0].workers[0].e.stats().accepted + r.t.hosts[0].workers[workers - 1].e.stats().accepted == 0) try r.t.run(ms / 10);
        r.t.o.loss = 1000;
        try r.t.run(11 * second);
        r.t.o.loss = 0;
        try testing.expectEqual(End.running, r.t.ends.items[n]);
        try testing.expect(c.state != .handshaking and !c.isOver());
        const began = r.t.now;
        while (r.t.ends.items[n] == .running) try r.t.run(100 * ms);
        try testing.expectEqual(End.reset, r.t.ends.items[n]);
        // With its next probe, not at the end of its idle timeout.
        try testing.expect(r.t.now - began < 15 * second);
    }
}

test "endpoint: a Handshake packet for nobody gets a reset, also when it was handed over, and no shorter one does" {
    var r: Rig = try .init(.{ .workers = 2 });
    defer r.deinit();
    const w = &r.t.hosts[0].workers[0];
    const name: [8]u8 = .{ w.cfg.cid_mask, 2, 3, 4, 5, 6, 7, 8 };
    const Kind = enum { alone, handed, short, other_length, zero_rtt, handed_short, handed_other_length, at_client };
    for (std.enums.values(Kind)) |kind| {
        errdefer std.debug.print("kind: {t}\n", .{kind});
        const out = r.a[0..if (kind == .short or kind == .handed_short) 42 else 43];
        @memset(out, 0);
        const other = kind == .other_length or kind == .handed_other_length;
        const x = try packet.writeLong(out, .{ .version = .v1, .type = if (kind == .zero_rtt) .zero_rtt else .handshake, .dcid = if (other) name[0..7] else &name, .scid = "", .pn = 0, .pn_len = 1 });
        try packet.setLength(out, x, out.len - x.pn_offset - 1);
        const handed = kind == .handed or kind == .handed_short or kind == .handed_other_length or kind == .at_client;
        var b: endpoint.Batch = .{ .local = server_at, .remote = from(1), .bytes = out, .handed = handed };
        // Only a server has given up on a client that is through.
        const e = if (kind == .at_client) r.t.hosts[1].workers[0].e else w.e;
        const o = e.receive(r.t.now, &b, &r.reply);
        if (kind == .alone or kind == .handed) {
            const said = o.?.reply;
            try testing.expect(said.len < 43);
            var want: [16]u8 = undefined;
            token.reset(&want, w.e.resetKey(), &name);
            try testing.expectEqualSlices(u8, &want, r.reply[said.len - 16 ..][0..16]);
        } else try testing.expect(o == null);
    }
    try testing.expectEqual(@as(u64, 2), w.e.stats().resets);
}

test "endpoint: the worker a connection ID names is the same at every worker, itself included, and none for an ID of another length or octet" {
    var r: Rig = try .init(.{ .workers = 3 });
    defer r.deinit();
    const workers = r.t.hosts[0].workers;
    const mask = workers[0].cfg.cid_mask;
    for (workers) |*w| {
        for (0..3) |named| {
            const id: [8]u8 = .{ mask ^ @as(u8, @intCast(named)), 2, 3, 4, 5, 6, 7, 8 };
            try testing.expectEqual(@as(?u8, @intCast(named)), w.e.workerOf(&id));
            try testing.expectEqual(@as(?u8, null), w.e.workerOf(id[0..7]));
        }
        // The first octet that names nobody, and the last.
        try testing.expectEqual(@as(?u8, null), w.e.workerOf(&.{ mask ^ 3, 2, 3, 4, 5, 6, 7, 8 }));
        try testing.expectEqual(@as(?u8, null), w.e.workerOf(&.{ mask ^ 255, 2, 3, 4, 5, 6, 7, 8 }));
        try testing.expectEqual(@as(?u8, null), w.e.workerOf(""));
    }
    // One worker has nobody to tell apart.
    var alone: Rig = try .init(.{});
    defer alone.deinit();
    const e = alone.t.hosts[0].workers[0].e;
    try testing.expectEqual(@as(?u8, null), e.workerOf(&.{ e.cfg.cid_mask, 2, 3, 4, 5, 6, 7, 8 }));
}

test "endpoint: the reset of a peer finds its connection by token and address, before anything else" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const w = &r.t.hosts[1].workers[0];
    const e = w.e;
    const a = try r.t.connect(0, .{ .stay = true });
    const b = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    const c = r.clientOf(a);
    const t = c.remote_ids.slots[c.remote_ids.current].token.?;
    // One worker of three, for which the connection ID of the reset names another.
    w.cfg.workers = 3;
    w.cfg.worker = 0;
    const named = [8]u8{ w.cfg.cid_mask ^ 1, 2, 3, 4, 5, 6, 7, 8 };
    var x: [60]u8 = undefined;
    const reset = stray(&x, &named);
    x[44..60].* = t;
    // From somebody else it is a datagram for the other worker, though the token is right.
    var o = r.hit(e, from(1), reset).?;
    try testing.expectEqual(@as(u8, 1), o.other_worker.worker);
    try testing.expect(o.other_worker.batch.bytes.ptr == &x);
    // A token that is not one, from the right address.
    x[59] ^= 1;
    try testing.expect(r.hit(e, server_at, reset).? == .other_worker);
    x[59] ^= 1;
    try testing.expect(!r.clientOf(a).isOver());
    try testing.expect(r.hit(e, server_at, reset) == null);
    try testing.expectEqual(connection.State.draining, r.clientOf(a).state);
    try testing.expect(!r.clientOf(b).isOver());
    // At the other worker the octet names itself: nobody passes it on again.
    w.cfg.worker = 1;
    o = r.hit(e, from(1), reset).?;
    try testing.expect(o == .reply);
    try r.t.settle();
}

test "endpoint: two connections with one reset token: the first has it" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const w = &r.t.hosts[1].workers[0];
    const e = w.e;
    var c: [3]*quic.Connection = undefined;
    for (&c) |*x| {
        const n = try r.t.connect(0, .{ .stay = true });
        try r.t.run(second);
        x.* = r.clientOf(n);
    }
    // What a server that gives all of them the same would have us keep.
    const t: [16]u8 = "one for them all".*;
    const rows = e.routes.len;
    var chaff: [50]u8 = undefined;
    for (&c) |x| {
        x.remote_ids.slots[x.remote_ids.current].token = t;
        for (e.slots) |*s| if (s.c == x) {
            s.peer_seq = 99;
        };
        try testing.expect(r.hit(e, server_at, stray(&chaff, x.local_cid.slice())) == null);
    }
    try testing.expectEqual(rows - 2, e.routes.len);
    // One of the others goes, and takes nothing with it that is the first one's.
    const last = for (e.slots, 0..) |*s, i| {
        if (s.c == c[2]) break @as(endpoint.Handle, .{ .index = @intCast(i), .generation = s.generation });
    } else unreachable;
    w.let(last);
    var x: [60]u8 = undefined;
    _ = stray(&x, "nobody's");
    x[44..60].* = t;
    try testing.expect(r.hit(e, server_at, &x) == null);
    try testing.expect(c[0].isOver() and !c[1].isOver());
    // Again, and it changes nothing for the others: their own timers find out.
    try testing.expect(r.hit(e, server_at, &x) == null);
    try testing.expect(!c[1].isOver());
}

test "endpoint: a client whose address changes during its handshake: what the wrong worker makes ends by its timer" {
    var r: Rig = try .init(.{ .workers = 2 });
    defer r.deinit();
    const right = &r.t.hosts[0].workers[0];
    const wrong = &r.t.hosts[0].workers[1];
    const n = try r.t.connect(0, .{ .stay = true });
    var again: [1500]u8 = undefined;
    const bytes = (try r.transmit(n)).?;
    @memcpy(again[0..bytes.len], bytes);
    try right.admit(r.hit(right.e, r.t.hosts[1].address, bytes).?.incoming);
    // The same Initial, from a new address and so at the other worker: nobody there knows it.
    try wrong.admit(r.hit(wrong.e, from(7), again[0..bytes.len]).?.incoming);
    try testing.expectEqual(@as(u64, 0), wrong.e.stats().handed_over);
    const load = wrong.e.stats().half_open;
    try testing.expectEqual(@as(u32, 1), load.handshakes);
    try testing.expectEqual(wrong.e.inUse(), load.octets);
    try r.t.run(second);
    try testing.expectEqual(End.done, r.t.ends.items[n]);
    try testing.expectEqual(@as(u32, 0), right.e.stats().half_open.handshakes);
    try testing.expectEqual(@as(u32, 1), wrong.e.stats().half_open.handshakes);
    // Its handshake timer: ten seconds.
    try r.t.run(10 * second);
    try testing.expectEqual(@as(u32, 0), wrong.e.stats().connections);
    try testing.expectEqual(@as(u32, 0), wrong.e.stats().half_open.handshakes);
    try testing.expectEqual(@as(usize, 0), wrong.e.inUse());
    try testing.expect(!r.clientOf(n).isOver());
}

/// The answer of a server is lost, and with it what the client says to that. Then the client hears from it
/// for the first time, but only that it began: the rest waits until the server hears from the client.
fn halfHeard(r: *Rig) !u32 {
    const n = try r.t.connect(0, .{});
    try r.t.settle();
    r.t.o.loss = 1000;
    // The probe timeout of the client is over, that of the server is not.
    try r.t.run(1005 * ms);
    r.t.o.loss = 0;
    try testing.expectEqual(@as(u64, 0), r.clientOf(n).stats.packets_received);
    return n;
}

test "endpoint: a handshake goes on when the group of workers changes in the middle of it" {
    var r: Rig = try .init(.{ .workers = 3 });
    defer r.deinit();
    const n = try halfHeard(&r);
    // What the client sends arrives at another socket now, and names the worker that answered.
    r.t.shift +%= 1;
    try r.t.run(second);
    try testing.expectEqual(End.done, r.t.ends.items[n]);
    var sum: endpoint.Stats = .{};
    for (r.t.hosts[0].workers) |*w| {
        const s = w.e.stats();
        sum.accepted += s.accepted;
        sum.handed_over += s.handed_over;
        sum.trials += s.trials;
        sum.dropped_handed += s.dropped_handed;
    }
    try testing.expectEqual(@as(u64, 1), sum.accepted);
    try testing.expect(sum.trials >= 1 and sum.handed_over >= sum.trials);
    try testing.expectEqual(@as(u64, 0), sum.dropped_handed);
}

test "endpoint: a client whose port changes in the middle of its handshake is known and followed" {
    var r: Rig = try .init(.{ .workers = 3 });
    defer r.deinit();
    const n = try halfHeard(&r);
    // Its server's first words arrive, and it answers from another port.
    try r.t.run(5 * ms + 5 * ms);
    r.t.o.loss = 1000;
    try r.t.run(10 * ms);
    try testing.expect(r.clientOf(n).stats.packets_received != 0);
    const bytes = for (0..4) |_| {
        r.t.now = @max(r.t.now, r.clientOf(n).nextTimeout().?);
        r.clientOf(n).handleTimeout(r.t.now);
        if (try r.transmit(n)) |x| break x;
    } else unreachable;
    const right = for (r.t.hosts[0].workers) |*w| {
        if (w.e.stats().accepted != 0) break w;
    } else unreachable;
    const other = &r.t.hosts[0].workers[(right.cfg.worker + 1) % 3];
    const o = r.hit(other.e, from(9), bytes).?.other_worker;
    try testing.expectEqual(right.cfg.worker, o.worker);
    const c = right.e.slots[0].c.?;
    const before = c.stats;
    var b = o.batch;
    try testing.expect(right.e.receive(r.t.now, &b, &r.reply) == null);
    try testing.expectEqual(before.dropped_address, c.stats.dropped_address);
    try testing.expect(c.stats.packets_received > before.packets_received and c.stats.paths_followed == 1);
    try testing.expect(c.path.remote.eql(&from(9)));
    try testing.expectEqual(@as(u64, 0), right.e.stats().dropped_handed);
}

test "endpoint: the token of a Retry is good at a worker that did not send it" {
    var r: Rig = try .init(.{ .workers = 2, .server = serverWith(.{ .retry_from = always_retry }) });
    defer r.deinit();
    const n = try r.t.connect(0, .{});
    // The Retry is under way when the group changes: the client's answer names the other worker.
    try r.t.run(15 * ms);
    r.t.shift +%= 1;
    try r.t.run(second);
    try testing.expectEqual(End.done, r.t.ends.items[n]);
    const one = r.t.hosts[0].workers[0].e.stats();
    const two = r.t.hosts[0].workers[1].e.stats();
    try testing.expectEqual(@as(u64, 1), one.accepted + two.accepted);
    try testing.expectEqual(@as(u64, 1), one.retries + two.retries);
    try testing.expect(one.retries != one.accepted);
    try testing.expect(one.trials + two.trials >= 1);
    // Handed over, it is counted once: by neither worker but for what was answered with the Retry.
    try testing.expectEqual(@as(u64, 1200), one.unproved_octets_received + two.unproved_octets_received);
}

test "endpoint: copies of a first packet, some answered with a Retry and one accepted: the client gets in in every order" {
    // A server that is slow finds the packet two or three times, and may stop asking for Retries in between. The copy it accepts
    // then becomes a connection beside the client's own, which answers it as well.
    for ([_]enum { copy_accepted, two_retries, second_retry_first, answer_overtakes_retry, copy_when_done }{ .copy_accepted, .two_retries, .second_retry_first, .answer_overtakes_retry, .copy_when_done }) |order| {
        errdefer std.debug.print("order: {t}\n", .{order});
        var check: endpoint.AddressCheck.Shared = .init(.{ .retry_from = 0 });
        var config = base;
        config.address_check = &check;
        var r: Rig = try .init(.{ .server = config });
        defer r.deinit();
        const e = r.server();
        const who = r.t.hosts[1].address;
        const first: [1200]u8 = (try r.initial(.{ .octets = 5000 }))[0..1200].*;
        const n = r.t.ends.items.len - 1;
        var said: [2][endpoint.max_reply]u8 = undefined;
        var retries: [2]quic.connection.Transmit = undefined;
        for (&retries, &said) |*x, *bytes| {
            x.* = r.hit(e, who, r.copy(&first)).?.reply;
            bytes.* = r.reply;
        }
        const Send = struct {
            fn retry(t: *Town, x: *const quic.connection.Transmit, bytes: []const u8) !void {
                try t.send(x, bytes[0..x.len]);
            }
        };
        switch (order) {
            .copy_accepted => try Send.retry(r.t, &retries[0], &said[0]),
            .two_retries => for (&retries, &said) |*x, *bytes| try Send.retry(r.t, x, bytes),
            .second_retry_first => for ([_]usize{ 1, 0 }) |i| try Send.retry(r.t, &retries[i], &said[i]),
            .answer_overtakes_retry => {},
            .copy_when_done => {
                try Send.retry(r.t, &retries[0], &said[0]);
                try r.t.run(500 * ms);
                try testing.expectEqual(End.done, r.t.ends.items[n]);
            },
        }
        check.store(.{}, .monotonic);
        try r.t.server().admit(r.hit(e, who, r.copy(&first)).?.incoming);
        try r.t.server().turns();
        if (order == .answer_overtakes_retry) {
            try r.t.run(15 * ms);
            try Send.retry(r.t, &retries[0], &said[0]);
        }
        try r.t.run(800 * ms);
        // Before anybody had to send something twice.
        try testing.expectEqual(End.done, r.t.ends.items[n]);
        const overtook = order == .answer_overtakes_retry;
        try testing.expectEqual(@as(u64, if (overtook) 1 else 2), e.stats().accepted);
        try testing.expectEqual(@as(u64, @intFromBool(!overtook)), e.stats().retry_clients);
        try testing.expectEqual(@as(u64, 1), e.stats().established);
        try testing.expectEqual(@as(u32, @intFromBool(!overtook)), e.stats().half_open.handshakes);
        // The other one never hears of anybody, and goes when its time is over.
        try r.t.run(11 * second);
        try testing.expectEqual(@as(u32, 0), e.stats().connections);
        try testing.expectEqual(End.done, r.t.ends.items[n]);
    }
}

test "endpoint: a new client is a new client, whatever worker its connection ID names" {
    var r: Rig = try .init(.{ .workers = 2, .server = serverWith(.{ .trials_per_second = 20 }) });
    defer r.deinit();
    const w = &r.t.hosts[0].workers[0];
    // One whose own octet names the other worker.
    const name = r.t.hosts[0].workers[1].cfg.worker ^ w.cfg.cid_mask;
    var x: [1200]u8 = undefined;
    while (true) {
        const sent = try r.initial(.{});
        x = sent[0..1200].*;
        if (x[6] == name) break;
        for (r.t.hosts[1].workers[0].apps) |*a| if (a.used) r.t.hosts[1].workers[0].let(a.handle);
    }
    try testing.expect(r.hit(w.e, from(1), r.copy(&x)).? == .incoming);
    try testing.expectEqual(@as(u64, 1), w.e.stats().trials);
    // One octet spoiled, and it is a packet of somebody the other worker may know.
    x[1100] ^= 1;
    const counted = w.e.stats().unproved_octets_received;
    const o = r.hit(w.e, from(2), r.copy(&x)).?.other_worker;
    try testing.expectEqual(@as(u8, 1), o.worker);
    // The other worker counts it, not this one too.
    try testing.expectEqual(counted, w.e.stats().unproved_octets_received);
    try testing.expect(o.batch.handed and o.batch.bytes.len == 1200 and o.batch.at == 0);
    // As it came: the trial was made on a copy.
    try testing.expectEqualSlices(u8, &x, o.batch.bytes);
    // Too small for any Initial: no trial.
    try testing.expect(r.hit(w.e, from(2), r.copy(x[0..1199])) == null);
    // 0-RTT alone: nothing to try it with.
    x[0] = 0xd0;
    try testing.expect(r.hit(w.e, from(3), r.copy(&x)) == null);
    try testing.expectEqual(@as(u64, 2), w.e.stats().trials);
    // Two at once, the tenth of a second's worth. Later ones are taken for new clients.
    x[0] = 0xc0;
    try testing.expect(r.hit(w.e, from(4), r.copy(&x)).? == .incoming);
    try testing.expectEqual(@as(u64, 1), w.e.stats().untried);
    r.t.now += second;
    try testing.expect(r.hit(w.e, from(5), r.copy(&x)).? == .other_worker);
    try testing.expectEqual(@as(u64, 3), w.e.stats().trials);
    try testing.expectEqual(@as(u64, 2), w.e.stats().handed_over);
}

test "endpoint: what another worker hands over is for a connection that is here, or for nobody" {
    const key: token.Key = @splat(0x44);
    var c = base;
    c.keys.reset = &key;
    var r: Rig = try .init(.{ .workers = 3, .server = c });
    defer r.deinit();
    const w = &r.t.hosts[0].workers[1];
    const e = w.e;
    const Hand = struct {
        fn over(rig: *Rig, to: *endpoint.Endpoint, bytes: []u8) ?endpoint.Outcome {
            var b: endpoint.Batch = .{ .local = server_at, .remote = from(1), .bytes = bytes, .handed = true };
            return to.receive(rig.t.now, &b, &rig.reply);
        }
    };
    // A client's good first Initial; a version nobody speaks; a Handshake packet for a third worker.
    const sent = try r.initial(.{});
    const x: [1200]u8 = sent[0..1200].*;
    try testing.expect(Hand.over(&r, e, r.copy(&x)) == null);
    var y = x;
    std.mem.writeInt(u32, y[1..5], 0x1a2a3a4a, .big);
    try testing.expect(Hand.over(&r, e, r.copy(&y)) == null);
    y = x;
    y[0] = 0xe0;
    y[6] = w.cfg.cid_mask ^ 2;
    try testing.expect(Hand.over(&r, e, r.copy(&y)) == null);
    var s = e.stats();
    try testing.expectEqual(@as(u64, 3), s.dropped_handed);
    try testing.expectEqual(@as(u64, 0), s.trials + s.negotiations + s.retries + s.waiting + s.handed_over);
    // A short header is for a connection that has gone, perhaps with the process that had it: its peer is
    // told. The octet of a third worker sends it nowhere.
    for ([_]u8{ 1, 2 }) |named| {
        const cid = [8]u8{ w.cfg.cid_mask ^ named, 2, 3, 4, 5, 6, 7, 8 };
        var z: [60]u8 = undefined;
        const o = Hand.over(&r, e, stray(&z, &cid)).?.reply;
        var want: [16]u8 = undefined;
        token.reset(&want, &key, &cid);
        try testing.expectEqualSlices(u8, &want, r.reply[o.len - 16 ..][0..16]);
    }
    s = e.stats();
    try testing.expectEqual(@as(u64, 2), s.resets);
    try testing.expectEqual(@as(u64, 0), s.handed_over);
}

test "endpoint: a server that comes back with fewer workers says so for those that are no more" {
    const key: token.Key = @splat(0x44);
    var c = base;
    c.keys.reset = &key;
    var r: Rig = try .init(.{ .workers = 3, .server = c });
    defer r.deinit();
    const w = &r.t.hosts[0].workers[0];
    const cid = [8]u8{ w.cfg.cid_mask ^ 2, 2, 3, 4, 5, 6, 7, 8 };
    var x: [60]u8 = undefined;
    // As long as there are three, it is for the third to answer.
    const o = r.hit(w.e, from(1), stray(&x, &cid)).?.other_worker;
    try testing.expectEqual(@as(u8, 2), o.worker);
    var b = o.batch;
    try testing.expect(r.t.hosts[0].workers[2].e.receive(r.t.now, &b, &r.reply).? == .reply);
    w.cfg.workers = 2;
    const said = r.hit(w.e, from(1), stray(&x, &cid)).?.reply;
    var want: [16]u8 = undefined;
    token.reset(&want, &key, &cid);
    try testing.expectEqualSlices(u8, &want, r.reply[said.len - 16 ..][0..16]);
}

test "endpoint: how long an Initial may be that is tried, and one that is kept" {
    var r: Rig = try .init(.{ .workers = 2 });
    defer r.deinit();
    const w = &r.t.hosts[0].workers[0];
    const e = w.e;
    const chunk = e.pool.chunk_size;
    // The octet of the other worker, the own one, and one in a connection ID of another length, where
    // it says nothing.
    const names = [_][]const u8{ &.{ w.cfg.cid_mask ^ 1, 2, 3, 4, 5, 6, 7, 8 }, &.{ w.cfg.cid_mask, 2, 3, 4, 5, 6, 7, 8 }, &.{ w.cfg.cid_mask ^ 1, 2, 3, 4, 5, 6, 7, 8, 9 } };
    for (names, 0..) |name, k| for ([_]usize{ 1199, 1200, chunk, chunk + 1 }) |len| {
        @memset(&r.a, 0);
        const out = r.a[0..len];
        const x = try packet.writeLong(out, .{ .version = .v1, .type = .initial, .dcid = name, .scid = "", .pn = 0, .pn_len = 1 });
        // To the end of the datagram.
        try packet.setLength(out, x, out.len - x.pn_offset - 1);
        try testing.expectEqual(len, (try packet.parse(out, .{ .short_dcid_len = 8 })).initial.bytes.len);
        const before = e.stats();
        const o = r.hit(e, from(@intCast(len)), out);
        const s = e.stats();
        const good = len == 1200 or len == chunk;
        if (!good) try testing.expect(o == null) else if (k == 0) try testing.expectEqual(@as(u8, 1), o.?.other_worker.worker) else e.ignore(o.?.incoming);
        try testing.expectEqual(@intFromBool(good and k == 0), s.trials - before.trials);
        try testing.expectEqual(@intFromBool(len == 1199), s.dropped_unknown - before.dropped_unknown);
        try testing.expectEqual(@intFromBool(len > chunk), s.dropped_waiting - before.dropped_waiting);
        r.t.now += second;
    };
    try testing.expectEqual(@as(u64, 0), e.stats().untried);
    // The shortest long headers there are, of a version we speak, for nobody.
    for ([_][]const u8{ &.{ 0xe0, 0, 0, 0, 1, 0, 0 }, &.{ 0xe0, 0, 0, 0, 0, 0, 0 }, &.{ 0xc0, 0, 0, 0, 0, 2, 1, 2, 0 }, &.{ 0xc0, 0, 0, 0, 0, 1, 1, 2, 3, 4 } }, 0..) |bytes, k| {
        const before = e.stats();
        try testing.expect(r.hit(e, from(1), r.copy(bytes)) == null);
        const s = e.stats();
        // The first is no packet: it has no Length. To the others nobody listens.
        try testing.expectEqual([2]u64{ @intFromBool(k == 0), @intFromBool(k != 0) }, [2]u64{ s.dropped_malformed - before.dropped_malformed, s.dropped_unknown - before.dropped_unknown });
    }
    // A good Handshake packet for nobody is answered, not dropped.
    @memset(&r.a, 0);
    const x = try packet.writeLong(&r.a, .{ .version = .v1, .type = .handshake, .dcid = names[1], .scid = "", .pn = 0, .pn_len = 1 });
    try packet.setLength(&r.a, x, 100);
    const known = e.stats().dropped_unknown;
    try testing.expect(r.hit(e, from(1), r.a[0 .. x.len + 100]).? == .reply);
    try testing.expectEqual(known, e.stats().dropped_unknown);
}

test "endpoint: what is for a connection that is here or elsewhere is not counted as unproved" {
    var r: Rig = try .init(.{ .workers = 2 });
    defer r.deinit();
    const w = &r.t.hosts[0].workers[0];
    const e = w.e;
    const other = r.t.hosts[0].workers[1].cfg.worker ^ w.cfg.cid_mask;
    var name: [8]u8 = @splat(0x5a);
    name[0] = other;
    // A Handshake packet for a connection of the other worker.
    @memset(&r.a, 0);
    const x = try packet.writeLong(&r.a, .{ .version = .v1, .type = .handshake, .dcid = &name, .scid = "", .pn = 0, .pn_len = 1 });
    try packet.setLength(&r.a, x, 100);
    try testing.expect(r.hit(e, from(1), r.a[0 .. x.len + 100]).? == .other_worker);
    try testing.expectEqual(@as(u64, 0), e.stats().unproved_octets_received);
    // A datagram too short to name any connection is counted.
    @memset(r.a[0..5], 0x40);
    try testing.expect(r.hit(e, from(1), r.a[0..5]) == null);
    try testing.expectEqual(@as(u64, 1), e.stats().dropped_malformed);
    try testing.expect(e.stats().unproved_octets_received > 0);
}

// ── connection IDs ──────────────────────────────────────────────────────────

test "endpoint: two names with one hash are told apart" {
    // A collision of 32 bits, made by hand: a row under the hash of a name that is not its own.
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.server();
    const sent = try r.initial(.{});
    const x: [1200]u8 = sent[0..1200].*;
    const id = r.hit(e, from(1), r.copy(&x)).?.incoming;
    for ([_]routes_mod.Row{ .waiting, .first }) |row| {
        const ref: routes_mod.Ref = .{ .row = row, .slot = 0 };
        if (row == .first) _ = try e.accept(r.t.now, id, .{ .tls = &r.t.tls });
        // The same name from another address, another name from the same one.
        for ([_]Address{ from(2), from(1) }, 0..) |who, i| {
            var y = x;
            y[13] ^= @intCast(i);
            const hash = e.routes.ofFirst(y[6..14], &who);
            e.routes.insert(hash, ref);
            defer e.routes.remove(hash, ref);
            keyedhash.test_compares = 0;
            const other = r.hit(e, who, r.copy(&y)).?.incoming;
            try testing.expectEqual(@as(usize, 1), keyedhash.test_compares);
            e.ignore(other);
        }
    }
    const own: routes_mod.Ref = .{ .row = .own0, .slot = 0 };
    const hash = e.routes.ofCid("somebody");
    e.routes.insert(hash, own);
    keyedhash.test_compares = 0;
    try testing.expect(e.findCid("somebody") == null);
    try testing.expectEqual(@as(usize, 1), keyedhash.test_compares);
    e.routes.remove(hash, own);
}

test "endpoint: a reset token under the hash of another address resets nothing" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const e = r.t.hosts[1].workers[0].e;
    const n = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    const c = r.clientOf(n);
    const t = c.remote_ids.slots[c.remote_ids.current].token.?;
    const ref: routes_mod.Ref = .{ .row = .reset, .slot = 0 };
    const hash = e.routes.ofReset(&t, &from(2));
    e.routes.insert(hash, ref);
    var x: [60]u8 = undefined;
    _ = stray(&x, "nobody's");
    x[44..60].* = t;
    keyedhash.test_compares = 0;
    try testing.expect(r.hit(e, from(2), &x).? == .reply);
    try testing.expectEqual(@as(usize, 1), keyedhash.test_compares);
    e.routes.remove(hash, ref);
    // Nor does another token under the hash that is right for the address.
    x[59] ^= 1;
    const wrong = e.routes.ofReset(x[44..60], &server_at);
    e.routes.insert(wrong, ref);
    try testing.expect(r.hit(e, server_at, &x).? == .reply);
    e.routes.remove(wrong, ref);
    try testing.expect(!r.clientOf(n).isOver());
    // The right one is seen in the shortest datagram that can be one.
    x[59] ^= 1;
    try testing.expect(r.hit(e, server_at, x[60 - 21 ..]) == null);
    try testing.expect(r.clientOf(n).isOver());
}

test "endpoint: every connection ID a connection has leads to it, and none it has done with" {
    var r: Rig = try .init(.{ .workers = 2, .server = serverWith(.{ .cid_len = 12 }) });
    defer r.deinit();
    const n = try r.t.connect(0, .{ .rounds = 5, .pause = 50 * ms, .stay = true });
    try r.t.run(100 * ms);
    const w = for (r.t.hosts[0].workers) |*w| {
        if (w.e.used != 0) break w;
    } else unreachable;
    const c = for (w.e.slots) |*s| {
        if (s.c) |c| break c;
    } else unreachable;
    var old: [4]Cid = undefined;
    for (&old, &c.local_ids.slots) |*o, *s| {
        try testing.expect(s.state == .active and s.cid.len == 12);
        o.* = s.cid;
        try testing.expectEqual(@as(?u32, 0), w.e.findCid(s.cid.slice()));
        try testing.expectEqual(w.cfg.worker ^ w.cfg.cid_mask, s.cid.buf[0]);
        var t: [16]u8 = undefined;
        token.reset(&t, w.e.resetKey(), s.cid.slice());
        if (s.seq != 0) try testing.expectEqual(t, s.token);
    }
    try testing.expectEqual(@as(usize, 5), w.e.routes.len);
    try r.t.run(500 * ms);
    try testing.expectEqual(End.done, r.t.ends.items[n]);
    // Four rounds, four retired.
    try testing.expectEqual(@as(u62, 8), c.local_ids.next);
    for (&old) |*o| {
        const has = for (&c.local_ids.slots) |*s| {
            if (s.state == .active and s.cid.eql(o.slice())) break true;
        } else false;
        try testing.expectEqual(has, w.e.findCid(o.slice()) != null);
    }
    for (&c.local_ids.slots) |*s| try testing.expectEqual(s.state == .active, w.e.findCid(s.cid.slice()) != null);
    try r.t.finish(60 * second);
    try testing.expectEqual(@as(usize, 0), w.e.routes.len);
}

test "endpoint: a client without connection IDs has one connection to an address" {
    var r: Rig = try .init(.{ .client = .{ .connection = undefined, .server = false, .max_connections = 4, .cid_len = 0, .unix_at_zero = 0 } });
    defer r.deinit();
    const a = try r.t.connect(0, .{ .octets = 40_000, .rounds = 2 });
    keyedhash.test_compares = 0;
    try testing.expectError(error.AddressInUse, r.t.connect(0, .{}));
    try testing.expectEqual(@as(usize, 1), keyedhash.test_compares);
    try r.t.finish(60 * second);
    try testing.expectEqual(End.done, r.t.ends.items[a]);
    const e = r.t.hosts[1].workers[0].e;
    try testing.expectEqual(@as(usize, 0), e.routes.len);
    const b = try r.t.connect(0, .{});
    try testing.expectEqual(@as(usize, 1), e.routes.len);
    // From another server: nobody's, and there is no connection ID to answer with a reset for.
    var x: [100]u8 = undefined;
    try testing.expect(r.hit(e, from(1), stray(&x, "whatever")) == null);
    try r.t.finish(60 * second);
    try testing.expectEqual(End.done, r.t.ends.items[b]);
}

test "endpoint: connect as long as there is room, and until the end" {
    var r: Rig = try .init(.{ .client = .{ .connection = undefined, .server = false, .max_connections = 2, .unix_at_zero = 0 } });
    defer r.deinit();
    _ = try r.t.connect(0, .{});
    _ = try r.t.connect(0, .{ .stay = true });
    try testing.expectError(error.TooMany, r.t.connect(0, .{}));
    try r.t.run(10 * second);
    const e = r.t.hosts[1].workers[0].e;
    try testing.expectEqual(@as(u32, 1), e.stats().connections);
    try testing.expectError(error.InvalidConfig, r.t.connect(0, .{ .given_up = .v1 }));
    try testing.expectEqual(@as(u32, 1), e.stats().connections);
    e.close(r.t.now, second, 0, "");
    try testing.expectError(error.Closing, r.t.connect(0, .{}));
}

test "endpoint: the octets of a first datagram that was junk stay in the figures" {
    for ([_]u8{ 3, 1 }, [_]u64{ 1200, 1228 }) |factor, counted| {
        var c = base;
        c.unproved_factor = factor;
        var r: Rig = try .init(.{ .server = c });
        defer r.deinit();
        const e = r.server();
        const bad = r.copy(try r.initial(.{}));
        bad[600] ^= 1;
        const id = r.hit(e, from(1), bad).?.incoming;
        try testing.expectEqual(counted, e.stats().unproved_octets_received);
        try testing.expectError(error.Junk, e.accept(r.t.now, id, .{ .tls = &r.t.tls }));
        try testing.expectEqual(counted, e.stats().unproved_octets_received);
        try testing.expectEqual(@as(u64, 0), e.stats().unproved_octets_sent);
    }
}

test "endpoint: a factor that changes while a client waits leaves the figures right" {
    var live: endpoint.AddressCheck.Shared = .init(.{ .unproved_factor = 1 });
    var c = base;
    c.address_check = &live;
    var r: Rig = try .init(.{ .server = c });
    defer r.deinit();
    const e = r.server();
    const sent = try r.initial(.{});
    const id = r.hit(e, from(1), r.copy(sent)).?.incoming;
    live.store(.{}, .monotonic);
    try testing.expect(r.hit(e, from(1), r.copy(sent)) == null);
    try testing.expectEqual(@as(u64, 1228 + 1200), e.stats().unproved_octets_received);
    // The connection has the factor its client came in with.
    const h = try e.accept(r.t.now, id, .{ .tls = &r.t.tls });
    try testing.expectEqual(@as(u64, 0), e.stats().unproved_octets_received);
    try testing.expectEqual(@as(u64, 2 * 1228), e.get(h).?.stats.unproved_octets_received);
}

test "endpoint: no number of handshakes means that nobody is ever asked for a proof" {
    // Half of those at which clients are not answered any more.
    for ([_]u32{ 11, 10, 1 }, [_]usize{ 5, 5, 1 }) |drop, most| {
        var c = base;
        c.retry_from.handshakes = std.math.maxInt(u32);
        c.drop_from.handshakes = drop;
        var r: Rig = try .init(.{ .server = c });
        defer r.deinit();
        const e = r.server();
        const sent = try r.initial(.{});
        for (0..most) |i| try testing.expect(r.hit(e, from(@intCast(i)), r.copy(sent)).? == .incoming);
        const o = r.hit(e, from(100), r.copy(sent));
        if (drop == 1) try testing.expect(o == null) else try testing.expect(o.? == .reply);
        try testing.expectEqual(@as(u64, @intFromBool(drop != 1)), e.stats().retries);
    }
}
