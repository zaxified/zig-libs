// SPDX-License-Identifier: MIT

//! Every element of the network layer, seen to do what it says.

const std = @import("std");
const testing = std.testing;
const netsim = @import("netsim");
const api = @import("api.zig");
const net = @import("net.zig");

const Send = struct { at: u64 = 0, node: u1 = 0, len: usize = 100, ecn: api.Ecn = .ect0, fill: u8 = 0, path: u1 = 0, from: ?api.Address = null, to: ?api.Address = null };
const Got = struct { at: u64, node: u1, bytes: []const u8, ecn: api.Ecn, remote: api.Address, local: api.Address, after_rx: bool };

const Probe = struct {
    n: net.Net,
    sends: []const Send,
    got: std.ArrayList(Got) = .empty,

    fn start(ctx: *anyopaque, sim: *netsim.Sim, node: netsim.NodeId) anyerror!void {
        const p: *Probe = @ptrCast(@alignCast(ctx));
        if (node != 0) return;
        try p.n.start(sim);
        for (p.sends, 0..) |s, i| try sim.setTimer(s.node, s.at, (@as(u64, 5) << 56) | i);
    }

    fn timer(ctx: *anyopaque, sim: *netsim.Sim, node: netsim.NodeId, id: u64) anyerror!void {
        const p: *Probe = @ptrCast(@alignCast(ctx));
        const value = id & 0x00ff_ffff_ffff_ffff;
        switch (id & 0xff00_0000_0000_0000) {
            net.timer_flight => try net.Net.land(sim, node, value),
            net.timer_rebind => try p.n.rebind(value),
            else => {
                const s = p.sends[@intCast(value)];
                var buf: [1500]u8 = undefined;
                @memset(buf[0..s.len], s.fill);
                const local = s.from orelse if (s.node == 0) net.client_local[s.path] else net.server_addr;
                const remote = s.to orelse if (s.node == 0) net.server_addr else p.n.public[s.path];
                try p.n.send(sim, node, local, remote, s.ecn, buf[0..s.len]);
            },
        }
    }

    fn message(ctx: *anyopaque, sim: *netsim.Sim, node: netsim.NodeId, _: netsim.NodeId, payload: []const u8) anyerror!void {
        const p: *Probe = @ptrCast(@alignCast(ctx));
        const a = p.n.arrive(node, payload) orelse return;
        try p.got.append(testing.allocator, .{ .at = sim.timeNow(), .node = @intCast(node), .bytes = a.bytes, .ecn = a.ecn, .remote = a.remote, .local = a.local, .after_rx = a.after_rx });
    }

    fn reset(_: *anyopaque) void {}

    fn deinit(p: *Probe) void {
        p.got.deinit(testing.allocator);
        p.n.deinit();
    }
};

fn run(profile: *const net.Profile, seed: u64, allow: ?[]const u64, sends: []const Send) !*Probe {
    const p = try testing.allocator.create(Probe);
    errdefer testing.allocator.destroy(p);
    p.* = .{ .n = .init(testing.allocator, profile, seed, allow), .sends = sends };
    errdefer p.deinit();
    const r = try netsim.replay(testing.allocator, .{
        .seed = seed,
        .scenario = net.Net.scenario,
        .protocol = .{ .ctx = p, .onStartFn = Probe.start, .onMessageFn = Probe.message, .onTimerFn = Probe.timer, .resetFn = Probe.reset },
        .until = 100_000_000,
    }, &.{}, null);
    try testing.expectEqual(netsim.RunOutcome.ok, r.outcome);
    return p;
}

fn done(p: *Probe) void {
    p.deinit();
    testing.allocator.destroy(p);
}

fn plain(l: net.Link) net.Profile {
    return .{ .name = "t", .up = l, .down = l };
}

fn burst(comptime n: usize, s: Send) [n]Send {
    var out: [n]Send = @splat(s);
    for (&out, 0..) |*x, i| x.fill = @truncate(i);
    return out;
}

test "net: propagation delay, and the two directions are their own" {
    const profile: net.Profile = .{ .name = "t", .up = .{ .delay_us = 3000 }, .down = .{ .delay_us = 7000 } };
    const p = try run(&profile, 1, null, &.{ .{ .node = 0 }, .{ .node = 1, .at = 100 } });
    defer done(p);
    try testing.expectEqual(@as(usize, 2), p.got.items.len);
    try testing.expectEqual(@as(u64, 3000), p.got.items[0].at);
    try testing.expectEqual(@as(u1, 1), p.got.items[0].node);
    try testing.expectEqual(@as(u64, 7100), p.got.items[1].at);
    try testing.expectEqual(@as(u1, 0), p.got.items[1].node);
    try testing.expect(api.sameAddress(p.got.items[0].remote, p.n.public[0]));
    try testing.expect(api.sameAddress(p.got.items[1].local, net.client_local[0]));
    try testing.expect(api.sameAddress(p.got.items[1].remote, net.server_addr));
}

test "net: a queue of n drops the n+1st and drains at the rate" {
    // 100 octets at 100 000 octets per second: 1 ms each.
    const profile = plain(.{ .delay_us = 0, .rate = 100_000, .queue_limit = 3 });
    const sends = burst(4, .{}) ++ [1]Send{.{ .at = 1000, .fill = 9 }};
    const p = try run(&profile, 1, null, &sends);
    defer done(p);
    try testing.expectEqual(@as(u64, 1), p.n.stats.drops(.queue));
    try testing.expectEqual(@as(usize, 4), p.got.items.len);
    for (p.got.items, [4]u64{ 1000, 2000, 3000, 4000 }, [4]u8{ 0, 1, 2, 9 }) |g, at, fill| {
        try testing.expectEqual(at, g.at);
        try testing.expectEqual(fill, g.bytes[0]);
    }
}

test "net: the time on the bottleneck is rounded up, and only the two ends have addresses" {
    const profile = plain(.{ .delay_us = 0, .rate = 300_000 });
    const elsewhere = api.address(9, 9);
    const p = try run(&profile, 1, null, &.{
        .{},
        .{ .to = elsewhere, .at = 5000 },
        .{ .node = 1, .to = elsewhere, .at = 5000 },
        .{ .node = 1, .from = elsewhere, .at = 5000 },
        .{ .node = 1, .at = 9000 },
    });
    defer done(p);
    try testing.expectEqual(@as(usize, 2), p.got.items.len);
    try testing.expectEqual([2]u64{ 2, 3 }, p.n.stats.sent);
    try testing.expectEqual([2]u64{ 1, 1 }, p.n.stats.delivered);
    // 100 octets at 300 000 a second are 333.3 us.
    try testing.expectEqual(@as(u64, 334), p.got.items[0].at);
    try testing.expectEqual(@as(u64, 3), p.n.stats.drops(.nobody));
}

test "net: a CE mark at the threshold and not below it, on ECN-capable datagrams only" {
    const profile = plain(.{ .rate = 100_000, .mark_at = 2 });
    const sends = burst(4, .{}) ++ burst(1, .{ .ecn = .not_ect });
    const p = try run(&profile, 1, null, &sends);
    defer done(p);
    for (p.got.items, [5]api.Ecn{ .ect0, .ect0, .ce, .ce, .not_ect }) |g, want| try testing.expectEqual(want, g.ecn);
    try testing.expectEqual(@as(u64, 2), p.n.stats.marked);
}

test "net: CoDel marks when the queue stood for an interval, then faster, and goes on from there soon after" {
    // A datagram takes a millisecond, so the nth of a burst waits n. At 5 ms the target is passed (the 5th), 100 ms
    // later the first mark is due, the next after 100, 100/sqrt(2) and so on. The second burst comes while CoDel
    // remembers the first and begins with the second distance.
    const profile = plain(.{ .rate = 100_000, .queue_limit = 1000, .codel = .{} });
    const sends = burst(300, .{}) ++ burst(300, .{ .at = 400_000, .ecn = .ect1 }) ++ burst(1, .{ .at = 800_000 });
    const p = try run(&profile, 1, null, &sends);
    defer done(p);
    try testing.expectEqual(@as(usize, 601), p.got.items.len);
    var at: [7]usize = undefined;
    var n: usize = 0;
    for (p.got.items, 0..) |g, i| if (g.ecn == .ce) {
        try testing.expect(n < at.len);
        at[n] = i;
        n += 1;
    };
    try testing.expectEqualSlices(usize, &.{ 105, 205, 276, 300 + 105, 300 + 176, 300 + 234, 300 + 284 }, at[0..n]);
    try testing.expectEqual(@as(u64, 7), p.n.stats.marked);

    // What cannot be marked is dropped, and takes no time of the link.
    const plain_sends = burst(150, .{ .ecn = .not_ect });
    const d = try run(&profile, 1, null, &plain_sends);
    defer done(d);
    try testing.expectEqual(@as(u64, 1), d.n.stats.drops(.queue));
    try testing.expectEqual(@as(usize, 149), d.got.items.len);
    try testing.expectEqual(@as(u64, 149_000 + 10_000), d.got.items[148].at);
}

test "net: a queue that marks by chance, none at the one end and all from the other" {
    const profile = plain(.{ .rate = 100_000, .queue_limit = 1000, .red = .{ .from_us = 20_000, .to_us = 220_000, .most_pm = 500 } });
    const sends = burst(300, .{});
    const p = try run(&profile, 1, null, &sends);
    defer done(p);
    var between: usize = 0;
    for (p.got.items, 0..) |g, i| {
        if (i <= 20) try testing.expectEqual(.ect0, g.ecn);
        if (i >= 220) try testing.expectEqual(.ce, g.ecn);
        if (i > 20 and i < 220) between += @intFromBool(g.ecn == .ce);
    }
    // A quarter of 199 in the mean.
    try testing.expect(between > 30 and between < 70);
    try testing.expectEqual(between + 80, p.n.stats.marked);
}

test "net: a path that erases ECN, and one that falsifies it" {
    const profile: net.Profile = .{ .name = "t", .up = .{ .ecn = .erase }, .down = .{ .ecn = .falsify } };
    const p = try run(&profile, 1, null, &.{ .{ .node = 0, .ecn = .ect0 }, .{ .node = 1, .ecn = .not_ect, .at = 1 } });
    defer done(p);
    try testing.expectEqual(api.Ecn.not_ect, p.got.items[0].ecn);
    try testing.expectEqual(api.Ecn.ce, p.got.items[1].ecn);
}

test "net: a path limit on the datagram size is silent above it" {
    const profile = plain(.{ .mtu = 1200 });
    const p = try run(&profile, 1, null, &.{ .{ .len = 1200 }, .{ .len = 1201 } });
    defer done(p);
    try testing.expectEqual(@as(usize, 1), p.got.items.len);
    try testing.expectEqual(@as(usize, 1200), p.got.items[0].bytes.len);
    try testing.expectEqual(@as(u64, 1), p.n.stats.drops(.mtu));
    try testing.expectEqual(@as(usize, 0), p.n.applied.items.len);
}

test "net: loss, duplication, flips and truncation do what they say and are listed" {
    const sends = burst(8, .{});
    {
        const profile = plain(.{ .loss_pm = 1000 });
        const p = try run(&profile, 1, null, &sends);
        defer done(p);
        try testing.expectEqual(@as(usize, 0), p.got.items.len);
        try testing.expectEqual(@as(u64, 8), p.n.stats.drops(.loss));
        try testing.expectEqual(@as(usize, 8), p.n.applied.items.len);
    }
    {
        const profile = plain(.{ .dup_pm = 1000 });
        const p = try run(&profile, 1, null, &sends);
        defer done(p);
        try testing.expectEqual(@as(usize, 16), p.got.items.len);
        try testing.expectEqual(p.got.items[0].at + 1, p.got.items[8].at);
        try testing.expect(p.got.items[0].bytes.ptr != p.got.items[8].bytes.ptr);
    }
    {
        const profile = plain(.{ .flip_pm = 1000 });
        const p = try run(&profile, 1, null, &sends);
        defer done(p);
        for (p.got.items, 0..) |g, i| {
            var bits: usize = 0;
            for (g.bytes) |b| bits += @popCount(b ^ @as(u8, @intCast(i)));
            try testing.expectEqual(@as(usize, 1), bits);
        }
    }
    {
        const profile = plain(.{ .trunc_pm = 1000 });
        const p = try run(&profile, 1, null, &sends);
        defer done(p);
        var shortest: usize = 100;
        for (p.got.items) |g| {
            try testing.expect(g.bytes.len >= 1 and g.bytes.len < 100);
            shortest = @min(shortest, g.bytes.len);
        }
        try testing.expect(shortest < 50);
    }
}

test "net: reordering and jitter change the order, and only within their bounds" {
    const sends = burst(20, .{});
    for ([_]net.Link{
        .{ .delay_us = 1000, .reorder_pm = 500, .reorder_us = 500 },
        .{ .delay_us = 1000, .jitter_us = 500 },
    }) |link| {
        const profile = plain(link);
        const p = try run(&profile, 3, null, &sends);
        defer done(p);
        var moved = false;
        for (p.got.items, 0..) |g, i| {
            try testing.expect(g.at >= 1000 and g.at <= 1500);
            if (g.bytes[0] != i) moved = true;
        }
        try testing.expect(moved);
    }
}

test "net: a blackout takes everything inside its window and nothing outside" {
    const profile: net.Profile = .{ .name = "t", .up = .{}, .down = .{}, .blackouts = &.{.{ .from_us = 100, .to_us = 200 }} };
    const p = try run(&profile, 1, null, &.{ .{ .at = 99 }, .{ .at = 100 }, .{ .at = 199, .node = 1 }, .{ .at = 200 } });
    defer done(p);
    try testing.expectEqual(@as(usize, 2), p.got.items.len);
    try testing.expectEqual(@as(u64, 2), p.n.stats.drops(.blackout));
}

test "net: a rebinding changes what the server sees; the old address reaches nobody" {
    const profile: net.Profile = .{ .name = "t", .up = .{ .delay_us = 1000 }, .down = .{ .delay_us = 1000 }, .rebinds = &.{
        .{ .at_us = 500, .kind = .port },
        .{ .at_us = 5000, .kind = .address },
    } };
    const old = api.address(200, 40000);
    const p = try run(&profile, 1, null, &.{
        .{ .at = 0 }, // sent before, arrives after: still from the old address
        .{ .at = 600, .node = 1, .to = old }, // to where nobody is any more
        .{ .at = 700 },
        .{ .at = 3000, .node = 1 }, // reaches the client at its new address
        .{ .at = 4500 }, // the client has heard something there by now
        .{ .at = 6000 },
    });
    defer done(p);
    try testing.expectEqual(@as(usize, 5), p.got.items.len);
    try testing.expect(api.sameAddress(p.got.items[0].remote, old));
    try testing.expectEqual(@as(u64, 1), p.n.stats.drops(.nobody));
    try testing.expectEqual(old.ip4.port + 7, p.got.items[1].remote.ip4.port);
    try testing.expectEqual(@as(u1, 0), p.got.items[2].node);
    try testing.expect(!p.got.items[1].after_rx);
    try testing.expect(p.got.items[3].after_rx);
    // A new address: nothing has been heard there yet.
    try testing.expect(!p.got.items[4].after_rx);
    try testing.expect(p.got.items[4].remote.ip4.bytes[2] != old.ip4.bytes[2]);
}

test "net: the second client address is a second path with its own delay" {
    const profile = plain(.{ .delay_us = 1000, .path2_extra_us = 2500 });
    const p = try run(&profile, 1, null, &.{ .{ .path = 0 }, .{ .path = 1, .at = 1 }, .{ .node = 1, .path = 1, .at = 10 } });
    defer done(p);
    try testing.expectEqual(@as(u64, 1000), p.got.items[0].at);
    try testing.expectEqual(@as(u64, 3501), p.got.items[1].at);
    try testing.expect(!api.sameAddress(p.got.items[0].remote, p.got.items[1].remote));
    try testing.expect(api.sameAddress(p.got.items[2].local, net.client_local[1]));
}

test "net: the seed decides, and a list of impairments allows exactly those" {
    const profile = plain(.{ .loss_pm = 300 });
    const sends = burst(40, .{});
    const a = try run(&profile, 11, null, &sends);
    defer done(a);
    const b = try run(&profile, 11, null, &sends);
    defer done(b);
    const c = try run(&profile, 12, null, &sends);
    defer done(c);
    try testing.expectEqualSlices(net.Item, a.n.applied.items, b.n.applied.items);
    try testing.expect(a.n.applied.items.len > 3 and a.n.applied.items.len < 30);
    try testing.expect(!std.meta.eql(a.n.applied.items.len, c.n.applied.items.len) or
        a.n.applied.items[0].ordinal != c.n.applied.items[0].ordinal);
    const only = [_]u64{ a.n.applied.items[1].key(), a.n.applied.items[3].key() };
    const d = try run(&profile, 11, &only, &sends);
    defer done(d);
    try testing.expectEqualSlices(net.Item, &.{ a.n.applied.items[1], a.n.applied.items[3] }, d.n.applied.items);
    try testing.expectEqual(@as(usize, 38), d.got.items.len);
}
