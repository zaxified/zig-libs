// SPDX-License-Identifier: MIT

//! `Config.answers_per_address`: what one host may have of the answers an endpoint gives without a connection
//! (Version Negotiation, stateless resets, refusals), and that the others keep the rest. Datagrams move by hand.

const std = @import("std");
const testing = std.testing;
const quic = @import("root.zig");
const endpoint = @import("endpoint.zig");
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
    const always_retry: endpoint.Load = .{ .handshakes = 0, .octets = 1 << 30 };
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
