// SPDX-License-Identifier: MIT

//! `Config.answers_per_address`: what one host may have of the answers an endpoint gives without a connection
//! (Version Negotiation, stateless resets, refusals), and that the others keep the rest. Datagrams move by hand.

const std = @import("std");
const testing = std.testing;
const quic = @import("root.zig");
const endpoint = @import("endpoint.zig");
const token = @import("token.zig");
const town = @import("sim/town.zig");
const Rig = @import("endpoint_rules_test.zig").Rig;
const Address = quic.Address;
const End = town.End;
const ms = town.ms;
const second = 1000 * ms;

const base: endpoint.Config = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000 };

fn serverWith(comptime fields: anytype) endpoint.Config {
    var c = base;
    inline for (@typeInfo(@TypeOf(fields)).@"struct".field_names) |name| @field(c, name) = @field(fields, name);
    return c;
}

fn from(k: u16) Address {
    return .{ .ip4 = .{ .bytes = .{ 198, 51, @truncate(k >> 8), @truncate(k) }, .port = 4433 } };
}

/// An Initial of a version nobody speaks: it is answered with a Version Negotiation.
fn stranger() [1200]u8 {
    var x: [1200]u8 = @splat(0xc0);
    std.mem.writeInt(u32, x[1..5], 0x1a2a3a4a, .big);
    x[5] = 8;
    x[14] = 8;
    return x;
}

/// A short packet for a connection nobody has: it is answered with a stateless reset.
fn orphan() [100]u8 {
    return @splat(0x41);
}

fn negotiated(r: *Rig, who: Address) bool {
    var x = stranger();
    return r.hit(r.server(), who, &x) != null;
}

fn reset(r: *Rig, who: Address) bool {
    var x = orphan();
    return r.hit(r.server(), who, &x) != null;
}

test "one host: a host that asks without end has its share, and the others have theirs" {
    // A hundred a second of the kind, ten of them at once. For one second host 1 asks five times every 10 ms;
    // host 2 asks once every 100 ms, behind host 1.
    const Case = struct { share: ?u32, greedy: usize, modest: usize, for_the_share: u64 };
    for ([_]Case{
        // A quarter: 25 at once and 25 more within the second. Until the greedy one has had its 25 (the ten at
        // once, then one every 10 ms as the kind has them, with what came back to it meanwhile: 0.21 s) the modest
        // one finds nothing twice; after that everything it asks for. From then on the kind always has one, so
        // what the greedy one is refused is its share's doing: 79 rounds of five, less the 20 it gets.
        .{ .share = null, .greedy = 50, .modest = 9, .for_the_share = 79 * 5 - 20 },
        // No share: the greedy one takes every answer as it becomes free. The modest one has the one that the
        // ten at once left over in the first round.
        .{ .share = 0, .greedy = 109, .modest = 1, .for_the_share = 0 },
    }) |case| {
        var c = base;
        c.answers_per_address = case.share;
        var r: Rig = try .init(.{ .server = c });
        defer r.deinit();
        const e = r.server();
        r.t.now += second;
        var greedy: usize = 0;
        var modest: usize = 0;
        for (0..101) |round| {
            if (round != 0) r.t.now += 10 * ms;
            for (0..5) |_| greedy += @intFromBool(negotiated(&r, from(1)));
            if (round % 10 == 0) modest += @intFromBool(negotiated(&r, from(2)));
        }
        try testing.expectEqual(case.greedy, greedy);
        try testing.expectEqual(case.modest, modest);
        const s = e.stats();
        try testing.expectEqual(@as(u64, greedy + modest), s.negotiations);
        try testing.expectEqual(@as(u64, 101 * 5 + 11 - greedy - modest), s.unsaid);
        try testing.expectEqual(case.for_the_share, s.unsaid_address);
    }
}

test "one host: any port of an IPv4 address, the /64 of an IPv6 address; each kind of answer by itself" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .answers_per_second = 1000, .answers_per_address = 5 }) });
    defer r.deinit();
    const e = r.server();
    r.t.now += second;
    // A second's worth at once, and no more.
    var said: usize = 0;
    for (0..20) |_| said += @intFromBool(negotiated(&r, from(1)));
    try testing.expectEqual(@as(usize, 5), said);
    try testing.expectEqual([2]u64{ 15, 15 }, [2]u64{ e.stats().unsaid, e.stats().unsaid_address });
    // Another port is the same host, also when the socket writes the address as IPv6 does.
    var other_port = from(1);
    other_port.setPort(9);
    try testing.expect(!negotiated(&r, other_port));
    try testing.expect(!negotiated(&r, try Address.parse("::ffff:198.51.0.1", 4433)));
    // Another address is another host.
    try testing.expect(negotiated(&r, from(2)));
    try testing.expect(negotiated(&r, try Address.parse("::ffff:198.51.0.3", 4433)));
    // The share is of each kind: the host that has had its Version Negotiations still hears that a connection is gone.
    said = 0;
    for (0..20) |_| said += @intFromBool(reset(&r, from(1)));
    try testing.expectEqual(@as(usize, 5), said);
    try testing.expectEqual(@as(u64, 5), e.stats().resets);

    // IPv6: the first 64 bits are the host, the rest is what a client changes by itself.
    said = 0;
    for (0..20) |i| {
        var text: [32]u8 = undefined;
        const a = try Address.parse(std.mem.print(&text, "2001:db8:1:2::{x}", .{i + 1}) catch unreachable, 4433);
        said += @intFromBool(negotiated(&r, a));
    }
    try testing.expectEqual(@as(usize, 5), said);
    try testing.expect(!negotiated(&r, try Address.parse("2001:db8:1:2:ffff:ffff:ffff:ffff", 1)));
    try testing.expect(negotiated(&r, try Address.parse("2001:db8:1:3::1", 4433)));

    // A share is given back with time: one more after a fifth of a second, five after a second.
    r.t.now += 200 * ms;
    try testing.expect(negotiated(&r, from(1)));
    try testing.expect(!negotiated(&r, from(1)));
    r.t.now += second;
    said = 0;
    for (0..20) |_| said += @intFromBool(negotiated(&r, from(1)));
    try testing.expectEqual(@as(usize, 5), said);
}

test "one host: without a number the share is a quarter of the kind's rate, and one at least" {
    // Three a second: a quarter of that is less than one.
    var r: Rig = try .init(.{ .server = serverWith(.{ .answers_per_second = 3 }) });
    defer r.deinit();
    const e = r.server();
    r.t.now += second;
    try testing.expect(negotiated(&r, from(1)));
    // The kind has the next one after a third of a second, the host after a whole one.
    r.t.now += 400 * ms;
    try testing.expect(!negotiated(&r, from(1)));
    try testing.expectEqual([2]u64{ 1, 1 }, [2]u64{ e.stats().unsaid, e.stats().unsaid_address });
    // What the host was refused it has not taken from the kind: the next host has it.
    try testing.expect(negotiated(&r, from(2)));
    r.t.now += 600 * ms;
    try testing.expect(negotiated(&r, from(1)));
}

test "one host: what the kind refuses is not taken from the host's share" {
    // Four a second of the kind, so one at once; a share of three.
    var r: Rig = try .init(.{ .server = serverWith(.{ .answers_per_second = 4, .answers_per_address = 3 }) });
    defer r.deinit();
    const e = r.server();
    r.t.now += second;
    try testing.expect(negotiated(&r, from(1)));
    // Ten more at the same instant: the kind has none, and they are not the host's fault.
    for (0..10) |_| try testing.expect(!negotiated(&r, from(1)));
    try testing.expectEqual([2]u64{ 10, 0 }, [2]u64{ e.stats().unsaid, e.stats().unsaid_address });
    // So the host still has two of its three as soon as the kind has one, a quarter of a second later. Had the
    // ten been taken from its share, the next would be due a third of a second after the first.
    r.t.now += 250 * ms;
    try testing.expect(negotiated(&r, from(1)));
    try testing.expectEqual([2]u64{ 10, 0 }, [2]u64{ e.stats().unsaid, e.stats().unsaid_address });
}

test "one host: two hosts that fall into one place share it, and they are few" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .answers_per_second = 1_000_000, .answers_per_address = 5 }) });
    defer r.deinit();
    const e = r.server();
    // Nothing is kept of a host but the time its place is paid until, so whoever falls into the place of host 1
    // while that has had its share finds it used up. Each of 4000 other hosts asks once, a second after the one
    // before, so that no two of them meet; host 1 has had its five each time. Of 512 places that is one host in
    // 512, give or take.
    var shared: usize = 0;
    for (2..4002) |k| {
        r.t.now += second;
        for (0..5) |_| try testing.expect(negotiated(&r, from(1)));
        shared += @intFromBool(!negotiated(&r, from(@intCast(k))));
    }
    try testing.expect(shared >= 1);
    try testing.expect(shared <= 24);
    try testing.expectEqual(@as(u64, shared), e.stats().unsaid_address);
    try testing.expectEqual(@as(u64, 4000 * 6 - shared), e.stats().negotiations);
}

test "each kind of answer has its own rate: one that is used up leaves the other two" {
    // Ten a second, so one at once; no share, so that only the kinds decide.
    var r: Rig = try .init(.{ .server = serverWith(.{ .max_connections = 1, .answers_per_second = 10, .answers_per_address = 0 }) });
    defer r.deinit();
    const e = r.server();
    const stays = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    try testing.expectEqual(End.done, r.t.ends.items[stays]);
    try testing.expect(r.t.hosts[1].token_len != 0);
    const sent = try r.initial(.{ .token = true });
    r.t.now += second;
    const before = e.stats();
    // The server is full: a refusal, and none for the next.
    try testing.expect(r.hit(e, r.t.hosts[1].address, r.copy(sent)) != null);
    try testing.expect(r.hit(e, r.t.hosts[1].address, r.copy(sent)) == null);
    // At the same instant a Version Negotiation, and none for the next.
    try testing.expect(negotiated(&r, from(1)));
    try testing.expect(!negotiated(&r, from(1)));
    // And a stateless reset.
    try testing.expect(reset(&r, from(1)));
    try testing.expect(!reset(&r, from(1)));
    const s = e.stats();
    try testing.expectEqual([4]u64{ 1, 1, 1, 3 }, [4]u64{
        s.refusals - before.refusals, s.negotiations - before.negotiations, s.resets - before.resets, s.unsaid - before.unsaid,
    });
    try testing.expectEqual(@as(u64, 0), s.unsaid_address);
}

test "one host: Retries are not counted" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .retry_from = always_retry, .retries_per_second = 1000, .answers_per_address = 1 }) });
    defer r.deinit();
    const e = r.server();
    const sent = try r.initial(.{});
    r.t.now += second;
    // A tenth of a second's worth of Retries at once, all to one host.
    var said: usize = 0;
    for (0..100) |_| said += @intFromBool(r.hit(e, from(1), r.copy(sent)) != null);
    try testing.expectEqual(@as(usize, 100), said);
    try testing.expectEqual([3]u64{ 100, 0, 0 }, [3]u64{ e.stats().retries, e.stats().unsaid, e.stats().unsaid_address });
}

test "one host: refusals have the share too, and a number above a thousand million is no configuration" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .max_connections = 1 }) });
    defer r.deinit();
    const e = r.server();
    const stays = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    try testing.expectEqual(End.done, r.t.ends.items[stays]);
    try testing.expect(r.t.hosts[1].token_len != 0);
    // The server is full. A client that shows a token is told; ten at once is the kind's.
    const sent = try r.initial(.{ .token = true });
    var said: usize = 0;
    r.t.now += second;
    for (0..50) |_| said += @intFromBool(r.hit(e, r.t.hosts[1].address, r.copy(sent)) != null);
    try testing.expectEqual(@as(usize, 10), said);
    try testing.expectEqual(@as(u64, 0), e.stats().unsaid_address);
    // A quarter of the hundred a second: fifteen are left of the 25 at once, and 25 more come within the second.
    for (0..100) |_| {
        r.t.now += 10 * ms;
        said += @intFromBool(r.hit(e, r.t.hosts[1].address, r.copy(sent)) != null);
        said += @intFromBool(r.hit(e, r.t.hosts[1].address, r.copy(sent)) != null);
    }
    try testing.expectEqual(@as(usize, 50), said);
    try testing.expectEqual(@as(u64, 50), e.stats().refusals);
    try testing.expect(e.stats().unsaid_address != 0);
    // The refusals were neither resets nor Version Negotiations: of those the host has had none yet.
    try testing.expect(reset(&r, r.t.hosts[1].address));
    try testing.expect(negotiated(&r, r.t.hosts[1].address));

    var c = base;
    c.connection = &r.t.o.server_connection;
    c.answers_per_address = 1_000_000_000;
    try c.check();
    c.answers_per_address = 1_000_000_001;
    try testing.expectError(error.InvalidConfig, c.check());
}

// ── handshakes ──────────────────────────────────────────────────────────────

const always_retry: endpoint.Load = .{ .handshakes = 0, .octets = 1 << 30 };
const sixteen: endpoint.Load = .{ .handshakes = 16, .octets = 1 << 30 };

/// A new client at `who` that does what a Retry asks: what the server makes of the Initial it comes back with.
fn knock(r: *Rig, who: Address) !?endpoint.Outcome {
    const n = try r.t.connect(0, .{});
    const o = r.hit(r.server(), who, (try r.transmit(n)).?) orelse return null;
    if (o != .reply) return o;
    r.clientOf(n).receive(r.t.now, .{ .local = r.t.hosts[1].address, .remote = r.t.hosts[0].address, .bytes = r.reply[0..o.reply.len] });
    return r.hit(r.server(), who, (try r.transmit(n)).?);
}

/// It comes in, or it is not answered. All tables are looked at after each.
fn enters(r: *Rig, who: Address) !?endpoint.Handle {
    defer town.audit(r.server()) catch unreachable;
    const o = (try knock(r, who)) orelse return null;
    return try r.server().accept(r.t.now, o.incoming, .{ .tls = &r.t.tls });
}

/// Where the handshakes of a host are counted: worked out here, not asked of the endpoint.
fn placesOf(e: *const endpoint.Endpoint, who: Address) [2]u16 {
    var host: [17]u8 = undefined;
    token.hostOctets(&host, &who);
    const h = e.routes.ofHost(0x80, &host);
    return .{ @intCast(h % 512), @intCast(h / 65536 % 512) };
}

fn heldBy(e: *const endpoint.Endpoint, who: Address) [2]endpoint.Load {
    const at = placesOf(e, who);
    return .{ e.host_loads[0][at[0]], e.host_loads[1][at[1]] };
}

/// Two hosts that have the same place in `row` and different ones in the other row.
fn pairIn(e: *const endpoint.Endpoint, row: usize) ![2]u16 {
    for (100..1100) |i| for (i + 1..1100) |j| {
        const a = placesOf(e, from(@intCast(i)));
        const b = placesOf(e, from(@intCast(j)));
        if (a[row] == b[row] and a[1 - row] != b[1 - row]) return .{ @intCast(i), @intCast(j) };
    };
    return error.NoSuchPair;
}

fn nothingCounted(e: *const endpoint.Endpoint) !void {
    for (&e.host_loads) |*row| for (row) |x| try testing.expectEqual(endpoint.Load{ .handshakes = 0, .octets = 0 }, x);
}

fn port(who: Address, p: u16) Address {
    var x = who;
    x.setPort(p);
    return x;
}

test "one host: a host that answers every Retry has a quarter of the handshakes under way, and the others come in" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .retry_from = always_retry, .drop_from = sixteen }) });
    defer r.deinit();
    const e = r.server();
    // Sixteen clients of one host, each at a port of its own, fill the server's handshakes, or would.
    var in: [16]?endpoint.Handle = undefined;
    for (&in, 0..) |*h, i| h.* = try enters(&r, port(from(1), @intCast(5000 + i)));
    for (in, 0..) |h, i| try testing.expectEqual(i < 4, h != null);
    var s = e.stats();
    try testing.expectEqual([3]u64{ 4, 12, 12 }, [3]u64{ s.half_open.handshakes, s.dropped_full, s.dropped_address });
    // Counted where this test says the host has its places, with every octet the four hold.
    for (heldBy(e, from(1))) |x| try testing.expectEqual(endpoint.Load{ .handshakes = 4, .octets = s.half_open.octets }, x);
    try testing.expect(s.half_open.octets > 4 * 20_000);
    // Somebody else comes in, as if the first host were not there.
    const other = (try enters(&r, from(2))).?;
    try testing.expect((try enters(&r, from(1))) == null);
    for (heldBy(e, from(2))) |x| try testing.expectEqual(@as(u32, 1), x.handshakes);
    // A handshake of the host that is over, by whatever end, makes room for its next client, and for one.
    e.release(in[0].?);
    try testing.expect((try enters(&r, from(1))) != null);
    try testing.expect((try enters(&r, from(1))) == null);
    s = e.stats();
    try testing.expectEqual([3]u64{ 5, 14, 14 }, [3]u64{ s.half_open.handshakes, s.dropped_full, s.dropped_address });
    // Everything goes back.
    e.release(other);
    for (e.slots, 0..) |*x, i| if (x.c != null) e.release(.{ .index = @intCast(i), .generation = x.generation });
    try town.audit(e);
    try nothingCounted(e);
}

test "one host: clients that wait are counted, and the place of one that is ignored, refused or released comes back" {
    const two: endpoint.Load = .{ .handshakes = 2, .octets = 1 << 30 };
    var r: Rig = try .init(.{ .server = serverWith(.{ .retry_from = always_retry, .handshakes_per_address = two }) });
    defer r.deinit();
    const e = r.server();
    const a = (try knock(&r, from(1))).?.incoming;
    const b = (try knock(&r, from(1))).?.incoming;
    try town.audit(e);
    for (heldBy(e, from(1))) |x| try testing.expectEqual(endpoint.Load{ .handshakes = 2, .octets = 0 }, x);
    try testing.expect((try knock(&r, from(1))) == null);
    try testing.expectEqual(@as(u64, 1), e.stats().dropped_address);
    e.ignore(a);
    try town.audit(e);
    const c = (try knock(&r, from(1))).?.incoming;
    try testing.expect((try knock(&r, from(1))) == null);
    _ = e.refuse(r.t.now, b, &r.reply);
    try town.audit(e);
    const d = (try knock(&r, from(1))).?.incoming;
    try testing.expect((try knock(&r, from(1))) == null);
    // One that is accepted keeps its place, now with what it holds.
    const h = try e.accept(r.t.now, c, .{ .tls = &r.t.tls });
    try town.audit(e);
    for (heldBy(e, from(1))) |x| try testing.expectEqual(endpoint.Load{ .handshakes = 2, .octets = e.stats().half_open.octets }, x);
    try testing.expect((try knock(&r, from(1))) == null);
    e.release(h);
    try town.audit(e);
    const f = (try knock(&r, from(1))).?.incoming;
    try testing.expectEqual(@as(u64, 4), e.stats().dropped_address);
    e.ignore(d);
    e.ignore(f);
    try town.audit(e);
    try nothingCounted(e);
    // What comes back from a Retry with its token and is no Initial packet after all (an octet of what is
    // encrypted is changed) is junk: counted while it waits, as nobody has looked into it yet, and not after.
    const n = try r.t.connect(0, .{});
    const o = r.hit(e, from(1), (try r.transmit(n)).?).?;
    r.clientOf(n).receive(r.t.now, .{ .local = r.t.hosts[1].address, .remote = r.t.hosts[0].address, .bytes = r.reply[0..o.reply.len] });
    const back = r.copy((try r.transmit(n)).?);
    back[900] ^= 1;
    const id = r.hit(e, from(1), back).?.incoming;
    try testing.expect(e.incoming(id).?.validated == .retry);
    for (heldBy(e, from(1))) |x| try testing.expectEqual(endpoint.Load{ .handshakes = 1, .octets = 0 }, x);
    try testing.expectError(error.Junk, e.accept(r.t.now, id, .{ .tls = &r.t.tls }));
    try town.audit(e);
    try nothingCounted(e);
}

test "one host: what its handshakes hold has a share too, which can end before their number does" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .retry_from = always_retry }) });
    defer r.deinit();
    const e = r.server();
    const cfg = &r.t.server().cfg;
    // What one handshake holds depends on the build (three times as much without AES instructions), and every one
    // that is accepted here holds the same but for some octets: the shares are set by it.
    const first = (try enters(&r, from(1))).?;
    const each = e.stats().half_open.octets;
    try testing.expect(each > 20_000);
    // Exactly what the host holds: the share is reached, as `drop_from` is by what all hold.
    cfg.handshakes_per_address = .{ .handshakes = 100, .octets = each };
    try testing.expect((try enters(&r, from(1))) == null);
    // Half as much again: a second one, and no third.
    cfg.handshakes_per_address = .{ .handshakes = 100, .octets = each + each / 2 };
    const second_one = (try enters(&r, from(1))).?;
    try testing.expect((try enters(&r, from(1))) == null);
    try testing.expectEqual(@as(u64, 2), e.stats().dropped_address);
    for (heldBy(e, from(1))) |x| try testing.expectEqual(endpoint.Load{ .handshakes = 2, .octets = e.stats().half_open.octets }, x);
    // The others are not asked what that host holds.
    try testing.expect((try enters(&r, from(2))) != null);
    // Without a value the share is a quarter of the octets of `drop_from` too: here again one handshake and a half.
    cfg.handshakes_per_address = null;
    cfg.drop_from.octets = 6 * each;
    try testing.expect((try enters(&r, from(1))) == null);
    e.release(first);
    try testing.expect((try enters(&r, from(1))) != null);
    try testing.expect((try enters(&r, from(1))) == null);
    e.release(second_one);
    for (e.slots, 0..) |*x, i| if (x.c != null) e.release(.{ .index = @intCast(i), .generation = x.generation });
    try nothingCounted(e);
}

test "one host: an address that proved nothing is not counted, so nobody uses up a host's share under its name" {
    const eight: endpoint.Load = .{ .handshakes = 8, .octets = 1 << 30 };
    var r: Rig = try .init(.{ .server = serverWith(.{ .retry_from = eight, .drop_from = sixteen }) });
    defer r.deinit();
    const e = r.server();
    // Eight Initials that name the host, maybe forged: no Retry is asked yet, and twice its share comes in.
    for (0..8) |_| {
        const sent = try r.initial(.{});
        _ = try e.accept(r.t.now, r.hit(e, from(1), sent).?.incoming, .{ .tls = &r.t.tls });
    }
    try town.audit(e);
    try nothingCounted(e);
    try testing.expectEqual(@as(u64, 0), e.stats().retries);
    // The host itself, which answers the Retry that is asked from now on, has all of its share left.
    for (0..6) |i| try testing.expectEqual(i < 4, (try enters(&r, from(1))) != null);
    const s = e.stats();
    try testing.expectEqual([4]u64{ 12, 6, 2, 2 }, [4]u64{ s.half_open.handshakes, s.retries, s.dropped_full, s.dropped_address });
}

test "one host: two hosts that meet in one row do not share what they may have; an IPv6 host is a /64; 0 is no share" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .retry_from = always_retry, .drop_from = sixteen }) });
    defer r.deinit();
    const e = r.server();
    const measured = (try enters(&r, from(9))).?;
    const each = e.stats().half_open.octets;
    e.release(measured);
    // In each row a pair that has the same place there and different ones in the other row. Once the share ends by
    // the number of handshakes, a quarter of sixteen, and once by what two and a half of them hold.
    for ([_]bool{ false, true }) |by_octets| for (0..2) |row| {
        const pair = try pairIn(e, row);
        r.t.server().cfg.handshakes_per_address = if (by_octets) .{ .handshakes = 100, .octets = 2 * each + each / 2 } else null;
        const most: usize = if (by_octets) 3 else 4;
        for (0..6) |i| try testing.expectEqual(i < most, (try enters(&r, from(pair[0]))) != null);
        for (0..6) |i| try testing.expectEqual(i < most, (try enters(&r, from(pair[1]))) != null);
        // Both are counted in the place they share, which so has all there is.
        try testing.expectEqual(endpoint.Load{ .handshakes = @intCast(2 * most), .octets = e.stats().half_open.octets }, e.host_loads[row][placesOf(e, from(pair[0]))[row]]);
        for (e.slots, 0..) |*x, i| if (x.c != null) e.release(.{ .index = @intCast(i), .generation = x.generation });
        try nothingCounted(e);
    };
    r.t.server().cfg.handshakes_per_address = null;
    // The last 64 bits of an IPv6 address are its owner's to choose, the port also.
    var six: Address = .{ .ip6 = .{ .bytes = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = 4433 } };
    for (0..6) |i| {
        six.ip6.bytes[15] = @intCast(i + 1);
        six.ip6.bytes[8] = @intCast(i * 40);
        try testing.expectEqual(i < 4, (try enters(&r, port(six, @intCast(6000 + i)))) != null);
    }
    six.ip6.bytes[7] = 2;
    try testing.expect((try enters(&r, six)) != null);
    for (e.slots, 0..) |*x, i| if (x.c != null) e.release(.{ .index = @intCast(i), .generation = x.generation });

    // No share: one host may have all there is, and nothing is counted for it.
    var q: Rig = try .init(.{ .server = serverWith(.{ .retry_from = always_retry, .drop_from = sixteen, .handshakes_per_address = endpoint.Load{ .handshakes = 0, .octets = 0 } }) });
    defer q.deinit();
    for (0..18) |i| try testing.expectEqual(i < 16, (try enters(&q, from(1))) != null);
    try testing.expectEqual([2]u64{ 2, 0 }, [2]u64{ q.server().stats().dropped_full, q.server().stats().dropped_address });
    try nothingCounted(q.server());
    // A number of the caller's own, and of a quarter of one handshake one is left.
    const six_of: endpoint.Load = .{ .handshakes = 6, .octets = 1 << 30 };
    var p: Rig = try .init(.{ .server = serverWith(.{ .retry_from = always_retry, .drop_from = sixteen, .handshakes_per_address = six_of }) });
    defer p.deinit();
    for (0..8) |i| try testing.expectEqual(i < 6, (try enters(&p, from(1))) != null);
    var o: Rig = try .init(.{ .server = serverWith(.{ .retry_from = always_retry, .drop_from = endpoint.Load{ .handshakes = 3, .octets = 1 << 30 } }) });
    defer o.deinit();
    for (0..3) |i| try testing.expectEqual(i < 1, (try enters(&o, from(1))) != null);
    try testing.expect((try enters(&o, from(2))) != null);
}

test "one host: handshakes that run to their end give back what was counted for them, octet by octet" {
    var r: Rig = try .init(.{ .server = serverWith(.{ .retry_from = always_retry }) });
    defer r.deinit();
    const e = r.server();
    const t = r.t;
    var clients: [6]u32 = undefined;
    var most: endpoint.Load = .{ .handshakes = 0, .octets = 0 };
    for (0..400) |step| {
        if (step % 3 == 0 and step / 3 < clients.len) clients[step / 3] = try t.connect(0, .{});
        try t.run(ms / 4);
        try town.audit(e);
        // All of them are that host's and came back from a Retry: what it has is all there is, at every step.
        const s = e.stats();
        for (heldBy(e, t.hosts[1].address)) |x| try testing.expectEqual(endpoint.Load{ .handshakes = s.half_open.handshakes + s.waiting, .octets = s.half_open.octets }, x);
        most = .{ .handshakes = @max(most.handshakes, s.half_open.handshakes), .octets = @max(most.octets, s.half_open.octets) };
    }
    try testing.expect(most.handshakes >= 2 and most.octets > 40_000);
    for (clients) |n| try testing.expectEqual(End.done, t.ends.items[n]);
    try testing.expectEqual([3]u64{ 6, 6, 0 }, [3]u64{ e.stats().retry_clients, e.stats().established, e.stats().dropped_address });
    try nothingCounted(e);
}
