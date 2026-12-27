// SPDX-License-Identifier: MIT

//! The ceiling on what all connections of an endpoint hold together (`endpoint.Ceiling`): each of its three steps, what
//! honest clients notice of it, and a crowd of clients that ask for much and take little.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const quic = @import("root.zig");
const connection = @import("connection.zig");
const endpoint = @import("endpoint.zig");
const town = @import("sim/town.zig");
const Rig = @import("endpoint_rules_test.zig").Rig;
const Ceiling = endpoint.Ceiling;
const ms = town.ms;
const second = 1000 * ms;
const mib = 1 << 20;

const base: endpoint.Config = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000 };

fn under(ceiling: Ceiling) endpoint.Config {
    var c = base;
    c.ceiling = ceiling;
    return c;
}

/// Its credit for a whole answer is a drop, so what the server wrote stays with the server.
const stingy: connection.Config = .{ .streams = .{ .max_data = 2000, .max_data_window = 2000 }, .keep_alive_ms = 5000 };

fn slow(streams: u8, octets: u32) town.Job {
    return .{ .streams = streams, .octets = octets, .rate = 240, .config = &stingy, .stay = true };
}

test "ceiling: a value that has no room for one handshake is no configuration" {
    var c = under(.{ .octets = Ceiling.least });
    c.connection = &.{};
    try c.check();
    c.ceiling.?.octets -= 1;
    try testing.expectError(error.InvalidConfig, c.check());
}

test "ceiling: from three quarters on it is tight, from the whole on full, and what runs beside counts" {
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = 8 * mib, .shared = &shared }) });
    defer r.deinit();
    _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    const e = r.server();
    const own = e.inUse();
    for ([_]struct { usize, quic.Pressure }{
        .{ 0, .easy },
        .{ 6 * mib - own - 1, .easy },
        .{ 6 * mib - own, .tight },
        .{ 8 * mib - own - 1, .tight },
        .{ 8 * mib - own, .full },
        .{ 0, .easy },
    }) |x| {
        shared.octets.store(x[0], .monotonic);
        try testing.expect(e.next(r.t.now) == null);
        try testing.expectEqual(x[1], shared.level.load(.monotonic));
        try testing.expectEqual(x[1] != .easy, e.pool.tight);
        try testing.expectEqual(own + x[0], e.stats().memory_held);
        try town.audit(e);
    }
    // Full is not above: nobody was closed.
    try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
}

test "ceiling: a new client is told that it is refused, within the rate, and is taken when there is room again" {
    var shared: Ceiling.Shared = .{};
    var cfg = under(.{ .octets = 8 * mib, .shared = &shared });
    cfg.answers_per_second = 10;
    var r: Rig = try .init(.{ .server = cfg });
    defer r.deinit();
    const early = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    const e = r.server();
    shared.octets.store(8 * mib - e.inUse(), .monotonic);
    const held = e.inUse();
    for (0..3) |_| _ = try r.t.connect(0, .{});
    try r.t.run(second / 2);
    // One at once, a tenth of a second's worth, and more as time goes by; nothing is made for them.
    try testing.expect(r.t.count(.refused) >= 1);
    try testing.expectEqual(held, e.inUse());
    try testing.expect(e.stats().memory_refused >= 3);
    try testing.expectEqual(@as(u64, 1), e.stats().accepted);
    try testing.expectEqual(e.stats().memory_refused, e.stats().refusals + e.stats().unsaid);
    shared.octets.store(0, .monotonic);
    const late = try r.t.connect(0, .{});
    try r.t.run(5 * second);
    try testing.expectEqual(town.End.done, r.t.ends.items[late]);
    try testing.expectEqual(town.End.done, r.t.ends.items[early]);
    try town.audit(e);
}

test "ceiling: while it is tight a writer gets its share, and every transfer comes to its end" {
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = 128 * mib, .shared = &shared }), .loss = 20, .seed = 7 });
    defer r.deinit();
    const e = r.server();
    const crowd = try r.t.connect(0, slow(20, mib));
    try r.t.run(second);
    const c = for (e.slots) |*s| {
        if (s.c) |c| break c;
    } else unreachable;
    // As much as a connection may: the cap of all its streams.
    try testing.expect(c.streams.held >= 4 * mib);
    shared.octets.store(100 * mib, .monotonic);
    const second_one = try r.t.connect(0, slow(20, mib));
    try r.t.run(second);
    for (e.slots) |*s| if (s.c) |x| if (x != c) {
        try testing.expect(x.streams.held >= 19 * 16 * 1024 and x.streams.held <= 20 * 16 * 1024);
    };
    var honest: [6]u32 = undefined;
    for (&honest) |*n| n.* = try r.t.connect(0, .{ .streams = 6, .octets = 400_000, .rounds = 2 });
    // It comes and goes meanwhile: nobody who waits is forgotten in between.
    for (0..400) |i| {
        shared.octets.store(if (i % 3 == 0) 0 else 100 * mib, .monotonic);
        try r.t.run(37 * ms);
    }
    shared.octets.store(100 * mib, .monotonic);
    try r.t.run(20 * second);
    for (honest) |n| try testing.expectEqual(town.End.done, r.t.ends.items[n]);
    for ([_]u32{ crowd, second_one }) |n| try testing.expectEqual(town.End.running, r.t.ends.items[n]);
    try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
}

test "ceiling: who takes least of what is held for it is closed first, and only as many as it takes" {
    // The fast ones hold as much as the slow ones. The slow ones have taken more than they since they came.
    var r: Rig = try .init(.{ .server = under(.{ .octets = 24 * mib, .close_code = 7 }), .clients = 2 });
    defer r.deinit();
    const e = r.server();
    var fast: [3]u32 = undefined;
    for (&fast) |*n| n.* = try r.t.connect(0, .{ .streams = 8, .octets = 20 * mib });
    try r.t.run(200 * ms);
    var n: u32 = 0;
    while (e.stats().memory_closed == 0) : (n += 1) {
        try testing.expect(n < 60);
        _ = try r.t.connect(1, slow(100, mib));
        try r.t.run(100 * ms);
    }
    // Seven eighths are left, less what one turn adds.
    try testing.expect(e.inUse() <= 24 * mib and e.inUse() > 14 * mib);
    try testing.expect(e.stats().memory_closed < 6);
    for (0..100) |_| {
        _ = try r.t.connect(1, slow(100, mib));
        try r.t.run(100 * ms);
        try town.audit(e);
    }
    for (fast) |x| try testing.expect(r.t.ends.items[x] != .peer);
    try testing.expectEqual(@as(usize, e.stats().memory_closed), r.t.count(.peer));
    try testing.expect(r.server().inUse() <= 24 * mib);
}

test "ceiling: idle connections are not taken for slow ones, and a crowd of nothing else is bounded too" {
    var r: Rig = try .init(.{ .server = under(.{ .octets = 3 * mib }), .clients = 2 });
    defer r.deinit();
    const e = r.server();
    var idle: [20]u32 = undefined;
    for (&idle) |*n| n.* = try r.t.connect(0, .{ .stay = true });
    try r.t.run(3 * second);
    for (0..20) |_| {
        _ = try r.t.connect(1, slow(8, 64 * 1024));
        try r.t.run(200 * ms);
    }
    try testing.expect(e.stats().memory_closed != 0);
    for (idle) |n| try testing.expectEqual(town.End.done, r.t.ends.items[n]);
    for (r.t.hosts[1].workers[0].apps) |*a| if (a.used) try testing.expect(!r.clientOf(a.number).isOver());
    for (0..300) |_| {
        _ = r.t.connect(0, .{ .stay = true }) catch break;
        try r.t.run(10 * ms);
    }
    try testing.expect(r.t.server().peak <= 3 * mib + 200_000);
    try town.audit(e);
}

/// The endpoint weighs what it has; whose turn it is keeps it.
fn look(e: *endpoint.Endpoint, now: u64) void {
    if (e.next(now)) |h| e.wake(h);
}

test "ceiling: a pass that finds nobody to close is not made again for each datagram, and what comes back is not closed for twice" {
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = 8 * mib, .shared = &shared }) });
    defer r.deinit();
    const e = r.server();
    for (0..4) |_| _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    // What lies beside is one connection's, and it was said whose.
    for (e.slots[0..4], 0..) |*s, i| s.c.?.beside = if (i == 2) 8 * mib else 0;
    shared.octets.store(8 * mib, .monotonic);
    look(e, r.t.now);
    try testing.expectEqual(@as(u64, 1), e.stats().memory_closed);
    try testing.expect(e.slots[2].c.?.isOver());
    // Its owner has not come to give it back yet: that is known, and nobody else goes for it.
    look(e, r.t.now);
    try testing.expectEqual(@as(u64, 1), e.stats().memory_closed);
    // It has no more to give, and there is as much as before: then others do.
    e.slots[2].c.?.beside = 0;
    e.rearm(.{ .index = 2, .generation = e.slots[2].generation }, null);
    look(e, r.t.now);
    try testing.expectEqual(@as(u64, 1), e.stats().memory_closed);
    look(e, r.t.now + 10 * ms);
    try testing.expectEqual(@as(u64, 4), e.stats().memory_closed);
    try testing.expect(e.shed_from > r.t.now + 10 * ms);
    shared.octets.store(0, .monotonic);
    try r.t.run(second);
    try testing.expectEqual(@as(u64, 0), e.going);
    try testing.expectEqual(quic.Pressure.easy, e.level);
}

test "ceiling: 1,000 slow clients ask for 100 MiB each, and honest ones beside them are served" {
    const top = 64 * mib;
    var cfg = under(.{ .octets = top, .close_code = 7 });
    cfg.max_connections = 3000;
    cfg.answers_per_second = 1000;
    var client = base;
    client.server = false;
    client.max_connections = 3000;
    // Not the testing allocator, which notes where each of a million chunks came from: that nothing is left is asked below.
    const quick = std.heap.smp_allocator;
    var r: Rig = try .init(.{ .server = cfg, .client = client, .clients = 2, .allocators = .{ quick, quick } });
    defer r.deinit();
    const t = r.t;
    const e = r.server();
    var honest: [20]u32 = undefined;
    for (&honest) |*n| n.* = try t.connect(1, .{ .streams = 3, .octets = 300_000, .rounds = 5, .pause = 500 * ms });
    try t.run(200 * ms);
    // They come within two seconds, and then those that were turned away or closed come again.
    var alive: usize = 0;
    var came: usize = 0;
    for (0..70) |i| {
        alive = 0;
        for (t.hosts[1].workers[0].apps) |*a| alive += @intFromBool(a.used);
        for (0..@min(@as(usize, if (i < 20) 50 else 4), 1000 - alive)) |_| {
            _ = try t.connect(0, slow(100, mib));
            came += 1;
        }
        try t.run(100 * ms);
        if (i % 5 == 0) try town.audit(e);
    }
    const peak = t.server().peak;
    const s = e.stats();
    if (testkit.getEnv("QUIC_SIM_STATS") != null) std.debug.print("1,000 slow clients, {d} came: at most {d} octets in use of {d}; {d} refused, {d} closed, {d} connections at the end\n", .{ came, peak, @as(usize, top), s.memory_refused, s.memory_closed, s.connections });
    // One turn may fill the shares of 100 streams, in chunks of which two are not full.
    try testing.expect(peak > top / 2 and peak <= top + 5 * mib / 2);
    try testing.expect(s.memory_closed != 0);
    for (honest) |n| try testing.expectEqual(town.End.done, t.ends.items[n]);
    // They go, and everything is as before.
    for (t.hosts[1].workers[0].e.slots) |*x| if (x.c) |c| c.close(0, "");
    for (t.hosts[1].workers[0].e.slots, 0..) |*x, i| if (x.c != null) t.hosts[1].workers[0].e.wake(.{ .index = @intCast(i), .generation = x.generation });
    try t.run(5 * second);
    try testing.expectEqual(@as(u32, 0), e.stats().connections);
    try testing.expectEqual(@as(usize, 0), e.inUse());
    try testing.expectEqual(quic.Pressure.easy, e.level);
    const last = try t.connect(1, .{ .streams = 3, .octets = 300_000 });
    try t.run(5 * second);
    try testing.expectEqual(town.End.done, t.ends.items[last]);
}

test "ceiling: no memory at any moment while it is reached" {
    for (0..30) |k| {
        var failing: std.testing.FailingAllocator = .init(testing.allocator, .{});
        var r: Rig = try .init(.{ .server = under(.{ .octets = 4 * mib, .close_code = 7 }), .allocators = .{ failing.allocator(), null } });
        defer r.deinit();
        r.t.starving = true;
        for (0..8) |i| {
            _ = try r.t.connect(0, slow(50, 20_000));
            if (i == 5) failing.fail_index = failing.alloc_index + k * 80;
            try r.t.run(60 * ms);
            try town.audit(r.server());
        }
        failing.fail_index = std.math.maxInt(usize);
        const n = try r.t.connect(0, .{ .octets = 100_000 });
        try r.t.run(5 * second);
        try testing.expectEqual(town.End.done, r.t.ends.items[n]);
        try testing.expect(r.t.server().peak <= 5 * mib);
    }
}
