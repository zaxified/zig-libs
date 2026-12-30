// SPDX-License-Identifier: MIT

//! Several workers for one port: where datagrams come, and how those at the wrong worker get on.

const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const quic = @import("quic");
const udpio = @import("udpio");
const root = @import("root.zig");
const handover_test = @import("handover_test.zig");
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
                try testing.expectEqual(round != 0, j.resumed);
                if (round == 0) try testing.expect(!j.early and !j.early_refused);
                // The first time a ticket is used.
                if (round == 1) try testing.expectEqual(early, j.early);
            }
        }
        try testing.expect(p.sum("handed_out") != 0);
    };
}

test "sessions: a client that connected late in a turn comes back at once, and its ticket is not from the future" {
    var sessions: app.Sessions = undefined;
    try sessions.init();
    defer sessions.deinit();
    var p: Pair = .{};
    try p.init(.{ .servers = 1, .clients = 1 });
    defer p.deinit();
    p.apps[0].takeSessions(&sessions);
    try p.start();
    var kept = [_]tlsclient.Client.ClientSession{.{}};
    var cache: tlsclient.Client.SessionCache = .init(&kept, null);
    defer cache.deinit();
    var tls = app.client_tls;
    tls.session_cache = &cache;
    for ([_]u32{ 300, 0 }) |late| {
        var jobs: [1]Job = undefined;
        make(&jobs, &p, 100);
        jobs[0].tls = &tls;
        jobs[0].session = &kept[0];
        jobs[0].late_ms = late;
        try testing.expect(p.client.post(0, &jobs[0].task));
        try p.wait(@as([]Job, &jobs), app.allOver);
        try testing.expectEqual(Job.State.over, jobs[0].state.load(.acquire));
        try testing.expect(kept[0].received_ms <= std.Io.Clock.real.now(testing.io).toMilliseconds());
        try testing.expectEqual(late == 0, jobs[0].resumed);
    }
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

/// Packets with short headers for connections nobody has, each naming one of four workers, as fast as they go.
const Flood = struct {
    to: quic.Address,
    mask: u8,
    over: std.atomic.Value(bool) = .init(false),
    sent: std.atomic.Value(u64) = .init(0),
    failed: std.atomic.Value(bool) = .init(false),

    fn run(f: *Flood) void {
        f.go() catch f.failed.store(true, .release);
    }

    fn go(f: *Flood) !void {
        const s = try app.any4.bind(app.io, .{ .mode = .dgram });
        defer s.close(app.io);
        var bytes: [100]u8 = @splat(0x5a);
        bytes[0] = 0x40;
        var i: u8 = 0;
        while (!f.over.load(.acquire)) : (i +%= 1) {
            bytes[1] = i % 4 ^ f.mask;
            // A full buffer on the way is no matter.
            s.send(app.io, &f.to, &bytes) catch continue;
            _ = f.sent.fetchAdd(1, .release);
        }
    }
};

test "hand-over: a flood from outside through the workers' rings, and afterwards nothing is missing" {
    try app.needSteering();
    const n = try app.size("QUICIO_FLOOD", 100_000);
    var p: Pair = .{};
    // By addresses, so that each worker gets packets for every other one.
    try p.init(.{ .servers = 4, .clients = Pair.most, .steering = .off });
    defer p.deinit();
    try p.start();
    var flood: Flood = .{ .to = p.server.address(), .mask = p.server.workers[0].cfg.cid_mask };
    {
        var threads: [12]std.Thread = undefined;
        for (&threads) |*t| t.* = try std.Thread.spawn(.{}, Flood.run, .{&flood});
        defer for (threads) |t| t.join();
        defer flood.over.store(true, .release);
        const Enough = struct { p: *const Pair, n: u64 };
        try p.wait(Enough{ .p = &p, .n = n }, struct {
            fn f(x: Enough) bool {
                return x.p.sum("handed_in") >= x.n;
            }
        }.f);
    }
    try testing.expect(!flood.failed.load(.acquire));
    // From here on nothing arrives without a slab.
    try missteer(&p.server);
    var jobs: [16]Job = undefined;
    make(&jobs, &p, 100_000);
    try p.run(&jobs);
    p.server.stop(.{});
    try p.wait(&p.server, struct {
        fn f(g: *Group) bool {
            for (g.workers) |*w| if (@atomicLoad(@TypeOf(w.phase), &w.phase, .acquire) != .left) return false;
            return true;
        }
    }.f);
    for (p.server.workers) |*w| {
        const h = &w.handover.?;
        // What came after the last turn.
        while (h.front()) |_| h.done();
        try testing.expectEqual(@as(u32, 256), try handover_test.countFree(h));
    }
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

fn mapped(a: quic.Address) quic.Address {
    return .{ .ip6 = .fromAny(a) };
}

test "a dual-stack socket: IPv4 peers on both ways, each under its mapped address" {
    var a: [2]Peer = undefined;
    for (&a) |*x| try x.init();
    var b: [1]Peer = undefined;
    try b[0].init();
    var dual: Group = undefined;
    try app.make(&dual, testing.allocator, &a, .{ .address = .{ .ip6 = .unspecified(0) }, .ip6_only = false, .endpoint = app.endpoint(true) });
    defer dual.deinit();
    var old: Group = undefined;
    try app.make(&old, testing.allocator, &b, .{ .address = app.any4, .endpoint = app.endpoint(true) });
    defer old.deinit();
    try dual.start();
    try old.start();
    const port = dual.address().getPort();
    var out: Job = .{ .remote = old.address(), .octets = 5000 };
    var said: Job = .{ .remote = mapped(old.address()), .octets = 5000 };
    var in: Job = .{ .remote = .{ .ip4 = .loopback(port) }, .octets = 5000 };
    var six: Job = .{ .remote = .{ .ip6 = .loopback(port) }, .octets = 5000 };
    for ([_]*Job{ &in, &out, &said, &six }, 0..) |j, i| {
        try testing.expect((if (j == &in) &old else &dual).post(if (j == &said) 1 else 0, &j.task));
        try app.until(&.{ &dual, &old }, @as([]Job, j[0..1]), app.allOver);
        try testing.expectEqual(j.octets, j.back);
        if (i != 0) continue;
        // The only one so far: what the server's App was shown.
        try testing.expectEqual(1, a[0].opened.load(.acquire) + a[1].opened.load(.acquire));
        const at = if (a[0].opened.load(.acquire) == 1) a[0].shown.? else a[1].shown.?;
        try testing.expect(at.eql(&mapped(old.address())));
    }
    try testing.expect(out.shown.?.eql(&mapped(old.address())) and said.shown.?.eql(&out.shown.?));
    try testing.expect(in.shown.?.eql(&in.remote) and six.shown.?.eql(&six.remote));
}

test "connect: a peer whose family the socket never reaches is an error at once" {
    const any: quic.Address = .{ .ip6 = .unspecified(0) };
    const four: quic.Address = .{ .ip4 = .loopback(9) };
    const both = [_]quic.Address{ four, mapped(four) };
    const cases = [_]struct { from: quic.Address, only: ?bool, no: []const quic.Address, yes: []const quic.Address }{
        .{ .from = app.any4, .only = null, .no = &.{ .{ .ip6 = .loopback(9) }, mapped(four) }, .yes = &.{four} },
        .{ .from = .{ .ip4 = .unspecified(0) }, .only = null, .no = &.{.{ .ip6 = .loopback(9) }}, .yes = &.{four} },
        .{ .from = app.any6, .only = false, .no = &both, .yes = &.{.{ .ip6 = .loopback(9) }} },
        .{ .from = any, .only = true, .no = &both, .yes = &.{.{ .ip6 = .loopback(9) }} },
        .{ .from = any, .only = false, .no = &.{}, .yes = &(both ++ [_]quic.Address{.{ .ip6 = .loopback(9) }}) },
        .{ .from = mapped(app.any4), .only = false, .no = &.{.{ .ip6 = .loopback(9) }}, .yes = &both },
    };
    for (cases) |c| {
        var apps: [1]Peer = undefined;
        try apps[0].init();
        var g: Group = undefined;
        try app.make(&g, testing.allocator, &apps, .{ .address = c.from, .ip6_only = c.only, .endpoint = app.endpoint(false) });
        defer g.deinit();
        try g.start();
        for (c.no) |remote| {
            var j = [_]Job{.{ .remote = remote, .octets = 1 }};
            try testing.expect(g.post(0, &j[0].task));
            try app.until(&.{&g}, @as([]Job, &j), app.allOver);
            try testing.expectEqual(error.AddressFamilyUnsupported, j[0].err.?);
        }
        var jobs: [3]Job = undefined;
        for (jobs[0..c.yes.len], c.yes) |*j, remote| {
            j.* = .{ .remote = remote, .octets = 1 };
            try testing.expect(g.post(0, &j.task));
        }
        const Begun = struct { a: *const Peer, n: usize };
        const begun = app.until(&.{&g}, Begun{ .a = &apps[0], .n = c.yes.len }, struct {
            fn f(x: Begun) bool {
                return x.a.opened.load(.acquire) == x.n;
            }
        }.f);
        // Nobody is there: the end of the group ends them.
        g.stop(.{});
        try app.until(&.{&g}, @as([]Job, jobs[0..c.yes.len]), app.allOver);
        try begun;
        for (jobs[0..c.yes.len]) |*j| try testing.expectEqual(@as(?Group.Worker.ConnectError, null), j.err);
    }
}

test "a second group on a port that is taken hears of it" {
    var apps: [4]Peer = undefined;
    for (&apps) |*x| try x.init();
    var a: Group = undefined;
    try app.make(&a, testing.allocator, apps[0..2], .{ .address = app.any4, .endpoint = app.endpoint(true) });
    const o: root.Options = .{ .address = a.address(), .endpoint = app.endpoint(true) };
    var b: Group = undefined;
    for ([_]usize{ 1, 2 }) |n| try testing.expectError(error.AddressInUse, b.init(testing.allocator, app.io, apps[2..][0..n], o));
    a.deinit();
    // Free again: nothing of the first try is left.
    try b.init(testing.allocator, app.io, apps[2..4], o);
    b.deinit();
}

test "what the group fills in for each worker, and the keys it is given" {
    const Key = @typeInfo(@typeInfo(@FieldType(quic.endpoint.Config.Keys, "token")).optional.child).pointer.child;
    const token: Key = @splat(1);
    const reset: Key = @splat(2);
    var apps: [3]Peer = undefined;
    for (&apps) |*x| try x.init();
    for ([_]usize{ 1, 3 }) |n| for ([_]bool{ true, false }) |given| {
        var g: Group = undefined;
        var o: root.Options = .{ .address = app.any4, .endpoint = app.endpoint(true) };
        o.endpoint.worker = 5;
        o.endpoint.workers = 7;
        o.recv_buffer = 8192;
        o.send_buffer = 16384;
        if (given) o.endpoint.keys = .{ .token = &token, .reset = &reset };
        const before = std.Io.Clock.real.now(app.io).toSeconds();
        try app.make(&g, testing.allocator, apps[0..n], o);
        defer g.deinit();
        const after = std.Io.Clock.real.now(app.io).toSeconds();
        for (g.workers, 0..) |*w, i| {
            const c = &w.cfg;
            try testing.expectEqual(i, w.index);
            // The kernel doubles what it is asked for.
            for ([_]u32{ linux.SO.RCVBUF, linux.SO.SNDBUF }, [_]u32{ 16384, 32768 }) |option, size| {
                var got: u32 = 0;
                var len: linux.socklen_t = 4;
                try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getsockopt(w.socket.net.handle, linux.SOL.SOCKET, option, std.mem.asBytes(&got), &len)));
                try testing.expectEqual(size, got);
            }
            try testing.expectEqual(i, c.worker);
            try testing.expectEqual(n, c.workers);
            try testing.expect(before <= c.unix_at_zero and c.unix_at_zero <= after);
            try testing.expectEqual(if (given) &token else &g.keys.token, c.keys.token.?);
            try testing.expectEqual(if (given) &reset else &g.keys.reset, c.keys.reset.?);
            try testing.expectEqual(&g.address_check, c.address_check.?);
        }
    };
}

test "address check: changed while the group runs, and it holds for the clients that come then" {
    var p: Pair = .{};
    try p.init(.{ .servers = 2, .clients = 8 });
    defer p.deinit();
    const AddressCheck = quic.endpoint.AddressCheck;
    try testing.expectEqual(AddressCheck{ .retry_from = 1000, .unproved_factor = 3, .retries_per_second = 100_000 }, p.server.addressCheck());
    try p.start();
    var jobs: [8]Job = undefined;
    var asked: u64 = 0;
    for ([_]bool{ false, true, false }) |always| {
        const check: AddressCheck = if (always) .{ .retry_from = 0, .unproved_factor = 1 } else .{};
        p.server.setAddressCheck(check);
        try testing.expectEqual(check, p.server.addressCheck());
        const in = p.sum("unproved_octets_received");
        const out = p.sum("unproved_octets_sent");
        make(&jobs, &p, 20_000);
        try p.run(&jobs);
        if (always) asked += jobs.len;
        try testing.expectEqual(asked, p.sum("retry_clients"));
        try testing.expect(p.sum("retries") >= asked and (asked != 0 or p.sum("retries") == 0));
        // A first datagram of each has 1200 octets.
        try testing.expect(p.sum("unproved_octets_received") - in >= 1200 * jobs.len);
        const said = p.sum("unproved_octets_sent") - out;
        // A Retry is all that goes to an address without a proof, or else the first flight with the certificate.
        try testing.expect(if (always) said > 0 and said < 200 * 2 * jobs.len else said > 500 * jobs.len);
    }
}

test "kept sockets: more than `max_kept_sockets` is refused, that many is not" {
    var apps: [1]Peer = undefined;
    try apps[0].init();
    var g: Group = undefined;
    var o: root.Options = .{ .address = app.any4, .endpoint = app.endpoint(false), .kept_sockets = root.max_kept_sockets + 1 };
    try testing.expectError(error.InvalidConfig, g.init(testing.allocator, app.io, &apps, o));
    o.kept_sockets = root.max_kept_sockets;
    try g.init(testing.allocator, app.io, &apps, o);
    g.deinit();
}

test "address check: a value of the caller's own is refused, as the group has one, and a factor nobody may have" {
    var apps: [1]Peer = undefined;
    try apps[0].init();
    var g: Group = undefined;
    const own: quic.endpoint.AddressCheck.Shared = .init(.{});
    var o: root.Options = .{ .address = app.any4, .endpoint = app.endpoint(true) };
    o.endpoint.address_check = &own;
    try testing.expectError(error.InvalidConfig, g.init(testing.allocator, app.io, &apps, o));
    o.endpoint.address_check = null;
    o.endpoint.unproved_factor = 4;
    try testing.expectError(error.InvalidConfig, g.init(testing.allocator, app.io, &apps, o));
}

test "address check: the group's value begins with the rate of Retries of its options, and every worker has the caller's memory of tokens" {
    var apps: [2]Peer = undefined;
    for (&apps) |*x| try x.init();
    var buckets: [4]quic.endpoint.UsedTokens.Bucket = undefined;
    const memory: quic.endpoint.UsedTokens = .init(&buckets, 7);
    // The second is the most a configuration may say, and more than the value holds.
    for ([_][2]u32{ .{ 500, 500 }, .{ 1_000_000_000, std.math.maxInt(u24) } }) |x| {
        var g: Group = undefined;
        var o: root.Options = .{ .address = app.any4, .endpoint = app.endpoint(true) };
        o.endpoint.retries_per_second = x[0];
        o.endpoint.used_tokens = &memory;
        try app.make(&g, testing.allocator, &apps, o);
        defer g.deinit();
        try testing.expectEqual(x[1], g.addressCheck().retries_per_second);
        for (g.workers) |*w| try testing.expectEqual(&memory, w.cfg.used_tokens.?);
        // What an endpoint counts of first uses is in its worker's figures after a turn.
        g.workers[1].e.counters.fresh_tokens = 3;
        try turnAll(&.{&g}, 1);
        try testing.expectEqual([2]u64{ 0, 3 }, [2]u64{ g.stats(0).fresh_tokens, g.stats(1).fresh_tokens });
    }
}

test "icmp: refused where several workers share a port, as the kernel gives a report to any of them" {
    var apps: [2]Peer = undefined;
    for (&apps) |*x| try x.init();
    var g: Group = undefined;
    var o: root.Options = .{ .address = app.any4, .endpoint = app.endpoint(true), .icmp = true };
    try testing.expectError(error.InvalidConfig, g.init(testing.allocator, app.io, &apps, o));
    // One worker has the port to itself, and so has each with a port of its own.
    try app.make(&g, testing.allocator, apps[0..1], o);
    g.deinit();
    o.shared_port = false;
    try app.make(&g, testing.allocator, &apps, o);
    g.deinit();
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

    o.address.?.setPort(ports[0]);
    var other: Group = undefined;
    try testing.expectError(error.InvalidConfig, other.init(testing.allocator, app.io, &apps, o));
}

fn turnAll(groups: []const *Group, times: usize) !void {
    for (0..times) |_| {
        for (groups) |g| for (0..g.workers.len) |i| {
            _ = try g.turn(i);
        };
        try app.io.sleep(.fromMilliseconds(1), .awake);
    }
}

test "ports of their own: the port of another worker does not give away what ends a living connection" {
    const key: [32]u8 = @splat(7);
    for ([_]?*const [32]u8{ null, &key }) |given| {
        errdefer std.debug.print("the caller's key: {}\n", .{given != null});
        var apps: [3]Peer = undefined;
        for (&apps) |*x| try x.init();
        var g: Group = undefined;
        var o: root.Options = .{ .address = app.any4, .endpoint = app.endpoint(true), .shared_port = false };
        o.endpoint.keys.reset = given;
        try app.make(&g, testing.allocator, apps[0..2], o);
        defer g.deinit();
        var client: Group = undefined;
        try app.make(&client, testing.allocator, apps[2..], .{ .address = app.any4, .endpoint = app.endpoint(false) });
        defer client.deinit();
        const groups = [_]*Group{ &g, &client };
        var j: Job = .{ .remote = g.workers[0].address(), .octets = 100, .stay = true };
        try testing.expect(client.post(0, &j.task));
        for (0..10_000) |_| {
            if (j.state.load(.acquire) == .settled) break;
            try turnAll(&groups, 1);
        } else return error.Stuck;
        const c = for (client.workers[0].e.slots) |*s| {
            if (s.c) |x| break x;
        } else return error.NoConnection;
        const id = c.remote_ids.cid().*;
        const token = c.remote_ids.slots[c.remote_ids.current].token.?;

        var other: udpio.Socket = try .bind(app.io, app.any4, .{});
        defer other.close(app.io);
        var short: [100]u8 = @splat(0x5a);
        short[0] = 0x41;
        @memcpy(short[1..][0..id.slice().len], id.slice());
        var long: [100]u8 = @splat(0x5a);
        const h = try quic.packet.writeLong(&long, .{ .version = .v1, .type = .handshake, .dcid = id.slice(), .scid = "", .pn = 7, .pn_len = 1 });
        try quic.packet.setLength(&long, h, long.len - h.pn_offset - 1);
        const to = g.workers[1].address();
        for ([_][]const u8{ &short, &long }) |x| {
            try other.send(app.io, .{ .to = &to, .data = x });
            var got: [100]u8 = undefined;
            const n = for (0..1000) |_| {
                try turnAll(&groups, 1);
                const rc = linux.recvfrom(other.net.handle, &got, got.len, linux.MSG.DONTWAIT, null, null);
                if (linux.errno(rc) == .SUCCESS) break rc;
            } else return error.NoAnswer;
            // It is a reset, of nothing.
            try testing.expect(!std.mem.eql(u8, got[n - 16 ..][0..16], &token));
        }
        // The same key after a restart, for the same worker.
        if (given != null) {
            var again: Group = undefined;
            try app.make(&again, testing.allocator, apps[0..2], o);
            defer again.deinit();
            for (g.workers, again.workers) |*x, *y| try testing.expectEqualSlices(u8, x.e.resetKey(), y.e.resetKey());
        }
        j.leave.store(true, .release);
        try turnAll(&groups, 20);
    }
}

/// Clients that are all to be in at the same time.
const Crowd = struct {
    pair: *Pair,
    jobs: []Job,
    again: u32 = 0,
    lost: ?*Job = null,

    /// A server that is short of CPU for ten seconds answers some too late: such a client gives up, or it hears that its
    /// connection is no more, or that the places are taken (by copies of first packets, until their time is over), and
    /// comes again, as a caller would. Any other end is not one of these.
    fn in(x: *Crowd) bool {
        var all = true;
        for (x.jobs, 0..) |*j, i| switch (j.state.load(.acquire)) {
            .settled => {},
            .over => {
                all = false;
                const late = switch (j.closed orelse .local) {
                    .handshake_timeout, .stateless_reset => true,
                    .peer => j.code == @backingInt(quic.TransportError.connection_refused),
                    else => false,
                };
                if (!late) {
                    x.lost = j;
                    return true;
                }
                x.again += 1;
                j.* = .{ .remote = j.remote, .octets = j.octets, .stay = j.stay };
                if (x.pair.client.post(i % x.pair.clients, &j.task)) continue;
                x.lost = j;
                return true;
            },
            .wrong, .refused => {
                x.lost = j;
                return true;
            },
            .waiting, .open => all = false,
        };
        return all;
    }
};

test "many connections at once" {
    const n: usize = @intCast(try app.size("QUICIO_CONNECTIONS", 200));
    const p = try testing.allocator.create(Pair);
    defer testing.allocator.destroy(p);
    p.* = .{};
    // Before the groups: a worker looks at its jobs until it has ended.
    const jobs = try testing.allocator.alloc(Job, n);
    defer testing.allocator.free(jobs);
    try p.init(.{ .servers = 4, .clients = Pair.most, .connections = @intCast(n) });
    defer p.deinit();
    try p.start();
    make(jobs, p, 5000);
    for (jobs) |*j| j.stay = true;
    try p.begin(jobs);
    // All of them are open, at the same time.
    var crowd: Crowd = .{ .pair = p, .jobs = jobs };
    errdefer {
        std.debug.print("began again: {d}\n", .{crowd.again});
        for (jobs, 0..) |*j, i| if (j.state.load(.acquire) != .settled)
            std.debug.print("client {d}: {t}, closed {?t} with {d}, refused {?}, retried {}\n", .{ i, j.state.load(.acquire), j.closed, j.code, j.err, j.retried });
    }
    try p.wait(&crowd, Crowd.in);
    if (crowd.lost != null) return error.Lost;
    var live: u32 = 0;
    for (Pair.most..2 * Pair.most) |i| live += p.opened(i) - p.goneAt(i);
    try testing.expectEqual(@as(u32, @intCast(n)), live);
    // Not `opened` of the servers: under load a client sends its first packet again, and a copy that comes when Retries
    // are no longer asked for is one more client, which never answers. An answer may be here before it is counted there.
    errdefer for (0..4) |i| std.debug.print("server {d}: {any}\n", .{ i, p.server.stats(i) });
    const Counted = struct { pair: *const Pair, n: u64 };
    try p.wait(Counted{ .pair = p, .n = n }, struct {
        fn f(x: Counted) bool {
            return x.pair.sum("established") >= x.n;
        }
    }.f);
    try testing.expectEqual(@as(u64, n), p.sum("established"));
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

test "an App that always wants another turn, or names a time that is over: the socket, the others and the stop have theirs" {
    for ([_]bool{ false, true }) |late| {
        var p: Pair = .{};
        try p.init(.{ .servers = 1 });
        defer p.deinit();
        p.apps[0].greedy = !late;
        p.apps[0].late = late;
        try p.start();
        var jobs: [8]Job = undefined;
        make(&jobs, &p, 100_000);
        try p.run(&jobs);
    }
}

test "deadlines of an App: they come when nothing else happens, a nearer one replaces the first, and the end does not wait" {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    try p.start();
    var jobs: [3]Job = undefined;
    make(&jobs, &p, 1);
    const hour = 3600 * std.time.ns_per_s;
    for (&jobs) |*j| {
        j.stay = true;
        j.alarm.store(hour, .release);
    }
    try p.begin(&jobs);
    try p.wait(@as([]Job, &jobs), struct {
        fn f(x: []Job) bool {
            for (x) |*j| if (j.state.load(.acquire) != .settled) return false;
            return true;
        }
    }.f);
    const Rang = struct { j: *Job, n: u32 };
    for (jobs[0..2], [_]u64{ std.time.ns_per_ms, 3 * std.time.ns_per_ms }) |*j, every| {
        j.alarm.store(every, .release);
        j.link.wake();
    }
    // The connections are silent: nobody but the clock gives them turns.
    for (jobs[0..2]) |*j| try p.wait(Rang{ .j = j, .n = 100 }, struct {
        fn f(x: Rang) bool {
            return x.j.rang.load(.acquire) >= x.n;
        }
    }.f);
    try testing.expect(p.client.stats(0).sleeps > 20);
    try testing.expectEqual(@as(u32, 0), jobs[2].rang.load(.acquire));
    p.client.stop(.{});
    try p.wait(@as([]Job, &jobs), app.allOver);
}
