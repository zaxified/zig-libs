// SPDX-License-Identifier: MIT

//! Several workers for one port: where datagrams come, and how those at the wrong worker get on.

const std = @import("std");
const testing = std.testing;
const quic = @import("quic");
const root = @import("root.zig");
const tlsclient = @import("tlsclient");
const app = @import("test_app.zig");
const Group = app.Group;
const Peer = app.Peer;
const Pair = app.Pair;
const Job = app.Job;

fn make(jobs: []Job, p: *const Pair, octets: u64) void {
    for (jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = octets };
}

/// From here on the kernel gives every packet with a short header to the neighbour of its worker, as
/// after a change of address: the hand-over is the only way.
fn missteer(g: *Group) !void {
    const w = &g.workers[0];
    try w.socket.attachCidSteering(.{ .xor = w.cfg.cid_mask ^ 1 });
}

test "steering: connections spread over the workers, and nothing has to be handed over" {
    try app.needSteering();
    for ([_]quic.Address{ app.any4, app.any6 }) |address| {
        var p: Pair = .{};
        try p.init(.{ .address = address, .servers = 4, .clients = Pair.most });
        defer p.deinit();
        try testing.expect(p.server.steered());
        for (p.server.workers) |*w| try testing.expect(w.address().eql(&p.server.address()));
        try p.start();
        var jobs: [48]Job = undefined;
        make(&jobs, &p, 20_000);
        try p.run(&jobs);
        var sum: u32 = 0;
        var busy: u32 = 0;
        for (0..4) |i| {
            sum += p.opened(i);
            busy += @intFromBool(p.opened(i) != 0);
        }
        try testing.expectEqual(@as(u32, jobs.len), sum);
        // Sixteen ports at one worker: once in 10^9 runs.
        try testing.expect(busy > 1);
        try testing.expectEqual(@as(u64, 0), p.sum("handed_out"));
    }
}

test "hand-over: every packet at the wrong worker, and all arrives" {
    try app.needSteering();
    var p: Pair = .{};
    try p.init(.{ .servers = 4, .clients = Pair.most });
    defer p.deinit();
    try missteer(&p.server);
    try p.start();
    var jobs: [32]Job = undefined;
    make(&jobs, &p, 200_000);
    try p.run(&jobs);
    try testing.expect(p.sum("handed_out") > jobs.len * 100);
    // The last ones may still be in a ring.
    try p.wait(&p, struct {
        fn f(x: *Pair) bool {
            return x.sum("handed_out") == x.sum("handed_in") + x.sum("handed_lost");
        }
    }.f);
}

test "sessions: a client comes back to any worker, with 0-RTT and without, with a ClientHello of one datagram and of two" {
    try app.needSteering();
    const groups = [_][]const std.crypto.tls.NamedGroup{ &.{.x25519}, &.{ .x25519_ml_kem768, .x25519 } };
    for (groups) |offered| for ([_]bool{ false, true }) |early| {
        var sessions: app.Sessions = undefined;
        try sessions.init();
        defer sessions.deinit();
        var p: Pair = .{};
        try p.init(.{ .servers = 4, .clients = Pair.most });
        defer p.deinit();
        for (p.apps[0..4]) |*a| a.takeSessions(&sessions);
        // The first flight has no connection ID of ours: its addresses take all of it to one worker.
        try missteer(&p.server);
        try p.start();
        var kept: [24]tlsclient.Client.ClientSession = @splat(.{});
        var caches: [kept.len]tlsclient.Client.SessionCache = undefined;
        var tls: [kept.len]tlsclient.quic.Options = @splat(app.client_tls);
        for (&caches, &kept, &tls) |*c, *k, *t| {
            c.* = .init(k[0..1], null);
            t.session_cache = c;
            t.early_data = early;
            t.groups = offered;
            t.key_share_groups = offered[0..1];
        }
        defer for (&caches) |*c| c.deinit();
        var jobs: [kept.len]Job = undefined;
        for (0..3) |round| {
            make(&jobs, &p, 8_000);
            for (&jobs, &tls, &kept) |*j, *t, *k| {
                j.tls = t;
                j.session = k;
            }
            // From another port each time, so mostly to another worker.
            for (&jobs, 0..) |*j, i| try testing.expect(p.client.post((i + round * 5) % p.clients, &j.task));
            try p.wait(@as([]Job, &jobs), app.allOver);
            for (&jobs) |*j| {
                try testing.expectEqual(Job.State.over, j.state.load(.acquire));
                try testing.expectEqual(j.octets, j.back);
                if (round == 0) try testing.expect(!j.early and !j.early_refused);
                // The first time a ticket is used.
                if (round == 1) try testing.expectEqual(early, j.early);
            }
        }
        try testing.expect(p.sum("handed_out") != 0);
    };
}

test "hand-over: a ring that holds next to nothing loses datagrams, and recovery finds out" {
    try app.needSteering();
    var p: Pair = .{};
    try p.init(.{ .servers = 2, .clients = 8, .handed = 2 });
    defer p.deinit();
    try missteer(&p.server);
    try p.start();
    var jobs: [16]Job = undefined;
    make(&jobs, &p, 200_000);
    try p.run(&jobs);
    try testing.expect(p.sum("handed_lost") != 0);
}

test "without steering: all arrives" {
    var p: Pair = .{};
    try p.init(.{ .servers = 3, .clients = 8, .steering = .off });
    defer p.deinit();
    try testing.expect(!p.server.steered());
    try p.start();
    var jobs: [16]Job = undefined;
    make(&jobs, &p, 50_000);
    try p.run(&jobs);
}

test "a worker whose App does not return: the others go on, its datagrams are dropped, and later all arrives" {
    try app.needSteering();
    var p: Pair = .{};
    try p.init(.{ .servers = 4, .clients = Pair.most, .handed = 4 });
    defer p.deinit();
    // What 0 and 1 get arrives at 1 and 0; what 2 has to have, at 3.
    try missteer(&p.server);
    p.apps[2].gate.store(false, .release);
    p.apps[3].gate.store(false, .release);
    // The test must end even if it fails.
    defer for (p.apps[2..4]) |*a| a.gate.store(true, .release);
    try p.start();
    var jobs: [64]Job = undefined;
    make(&jobs, &p, 100_000);
    // Sixteen ports for four workers: at least one at the first two, but once in 65,000 runs.
    try p.begin(&jobs);
    // The clients say so: a server hears of the end only if the one datagram with it is not dropped too.
    const Served = struct {
        p: *const Pair,
        jobs: []const Job,

        fn all(x: @This()) bool {
            var n: u32 = 0;
            for (x.jobs) |*j| n += @intFromBool(j.state.load(.acquire) == .over);
            return n >= 4 and n == x.p.opened(0) + x.p.opened(1);
        }
    };
    try p.wait(Served{ .p = &p, .jobs = &jobs }, Served.all);
    for (p.apps[2..4]) |*a| a.gate.store(true, .release);
    try p.wait(@as([]Job, &jobs), app.allOver);
    for (&jobs) |*j| {
        try testing.expectEqual(Job.State.over, j.state.load(.acquire));
        try testing.expectEqual(j.octets, j.back);
    }
}

test "one group, both roles: a server that connects from its shared port" {
    var a: [3]Peer = undefined;
    for (&a) |*x| try x.init();
    var b: [2]Peer = undefined;
    for (&b) |*x| try x.init();
    var servers: Group = undefined;
    try app.make(&servers, testing.allocator, &a, .{ .address = app.any4, .endpoint = app.endpoint(true) });
    defer servers.deinit();
    var both: Group = undefined;
    try app.make(&both, testing.allocator, &b, .{ .address = app.any4, .endpoint = app.endpoint(true) });
    defer both.deinit();
    try servers.start();
    try both.start();
    // Each asks the other: what comes to a client here goes by addresses until it has a short header.
    var jobs: [24]Job = undefined;
    for (&jobs, 0..) |*j, i| {
        const out = i % 2 == 0;
        j.* = .{ .remote = if (out) servers.address() else both.address(), .octets = 30_000 };
        try testing.expect((if (out) &both else &servers).post(i / 2 % 2, &j.task));
    }
    try app.until(&.{ &servers, &both }, @as([]Job, &jobs), app.allOver);
    for (&jobs) |*j| try testing.expectEqual(j.octets, j.back);
}

test "ports of their own: each worker has one, nothing is steered, and a fixed port is refused" {
    var apps: [3]Peer = undefined;
    for (&apps) |*x| try x.init();
    var g: Group = undefined;
    var o: root.Options = .{ .address = app.any4, .endpoint = app.endpoint(true), .shared_port = false };
    try app.make(&g, testing.allocator, &apps, o);
    defer g.deinit();
    try testing.expect(!g.steered());
    try g.start();
    const ports = [_]u16{ g.workers[0].address().getPort(), g.workers[1].address().getPort(), g.workers[2].address().getPort() };
    try testing.expect(ports[0] != ports[1] and ports[1] != ports[2] and ports[0] != ports[2]);
    // Each serves, and each connects.
    var jobs: [9]Job = undefined;
    for (&jobs, 0..) |*j, i| {
        j.* = .{ .remote = g.workers[i % 3].address(), .octets = 1000 };
        try testing.expect(g.post(i / 3, &j.task));
    }
    try app.until(&.{&g}, @as([]Job, &jobs), app.allOver);
    for (&jobs) |*j| try testing.expectEqual(j.octets, j.back);
    for (0..3) |i| try testing.expectEqual(@as(u64, 0), g.stats(i).handed_out);

    o.address.setPort(ports[0]);
    var other: Group = undefined;
    try testing.expectError(error.InvalidConfig, other.init(testing.allocator, app.io, &apps, o));
}

test "many connections at once" {
    const n: usize = @intCast(try app.size("QUICIO_CONNECTIONS", 200));
    const p = try testing.allocator.create(Pair);
    defer testing.allocator.destroy(p);
    p.* = .{};
    try p.init(.{ .servers = 4, .clients = Pair.most, .connections = @intCast(n) });
    defer p.deinit();
    try p.start();
    const jobs = try testing.allocator.alloc(Job, n);
    defer testing.allocator.free(jobs);
    make(jobs, p, 5000);
    for (jobs) |*j| j.stay = true;
    try p.begin(jobs);
    // All of them are open, at the same time.
    try p.wait(jobs, struct {
        fn f(x: []Job) bool {
            for (x) |*j| if (j.state.load(.acquire) != .settled) return false;
            return true;
        }
    }.f);
    var live: u32 = 0;
    for (0..4) |i| live += p.opened(i) - p.goneAt(i);
    try testing.expectEqual(@as(u32, @intCast(n)), live);
    for (jobs) |*j| {
        j.leave.store(true, .release);
        j.link.wake();
    }
    try p.wait(jobs, app.allOver);
    // A mark of a connection that is no more does nothing.
    for (jobs) |*j| j.link.wake();
}

test "much data over one connection each way" {
    const octets = try app.size("QUICIO_OCTETS", 5_000_000);
    for ([_]quic.Address{ app.any4, app.any6 }) |address| {
        var p: Pair = .{};
        try p.init(.{ .address = address });
        defer p.deinit();
        try p.start();
        var jobs = [_]Job{.{ .remote = p.server.address(), .octets = octets }};
        try p.run(&jobs);
    }
}

/// Raises `want` and wakes, and goes on only when a turn has seen it: the worker sleeps between.
fn ping(j: *Job, rounds: u32) void {
    for (1..rounds + 1) |_| {
        const x = j.want.fetchAdd(1, .acq_rel) + 1;
        j.link.wake();
        const began = std.Io.Clock.awake.now(app.io);
        while (@as(i32, @bitCast(j.seen.load(.acquire) -% x)) < 0) {
            if (began.durationTo(std.Io.Clock.awake.now(app.io)).toSeconds() >= 20) return;
            std.atomic.spinLoopHint();
        }
        // Let it fall asleep, if the others do.
        for (0..2000) |_| {
            if (j.link.signal.word.load(.monotonic) == 2) break;
            std.atomic.spinLoopHint();
        }
    }
}

test "wakes: none is lost while the worker falls asleep between them" {
    const rounds: u32 = @intCast(try app.size("QUICIO_WAKES", 20_000));
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    try p.start();
    var jobs = [_]Job{ .{ .remote = p.server.address(), .octets = 1, .stay = true }, .{ .remote = p.server.address(), .octets = 1, .stay = true } };
    try p.begin(&jobs);
    try p.wait(@as([]Job, &jobs), struct {
        fn f(x: []Job) bool {
            return x[0].state.load(.acquire) == .settled and x[1].state.load(.acquire) == .settled;
        }
    }.f);
    var threads: [3]std.Thread = undefined;
    // Two at one connection: the second one may rely on the first one's ring.
    for (&threads, [_]usize{ 0, 1, 1 }) |*t, i| t.* = try std.Thread.spawn(.{}, ping, .{ &jobs[i], rounds });
    for (threads) |t| t.join();
    try testing.expectEqual(rounds, jobs[0].seen.load(.acquire));
    try testing.expectEqual(2 * rounds, jobs[1].seen.load(.acquire));
    try testing.expect(p.client.stats(0).sleeps > rounds / 10);
    for (&jobs) |*j| {
        j.leave.store(true, .release);
        j.link.wake();
    }
    try p.wait(@as([]Job, &jobs), app.allOver);
}

test "an App that always wants another turn: the socket, the others and the stop have theirs" {
    var p: Pair = .{};
    try p.init(.{ .servers = 1 });
    defer p.deinit();
    p.apps[0].greedy = true;
    try p.start();
    var jobs: [8]Job = undefined;
    make(&jobs, &p, 100_000);
    try p.run(&jobs);
}
