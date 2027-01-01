// SPDX-License-Identifier: MIT

//! `connection.zig` between two real ends over the simulated network.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const quic = @import("root.zig");
const real = @import("sim/real.zig");
const tlsserver = @import("tlsserver");
const rigmod = @import("sim/rig.zig");
const profiles = @import("sim/profiles.zig");
const netmod = @import("sim/net.zig");
const Neighbours = @import("sim/neighbours.zig").Neighbours;
const duo = @import("sim/duo.zig");
const streams_mod = @import("streams.zig");
const packet = @import("packet.zig");
const unit = @import("connection_unit_test.zig");
const Duo = duo.Duo;
const ms = duo.ms;
const Rig = rigmod.Rig(real.Subject, real.Subject);
const Setup = real.Setup;
const World = real.World;

const clean = &profiles.all[0];

fn expectBothClosed(res: *const rigmod.Result) !void {
    try testing.expect(res.complete[0] and res.complete[1]);
    try testing.expectEqualStrings("local", res.closed[0].?);
    try testing.expectEqualStrings("peer", res.closed[1].?);
}

test "connection: a handshake, a request and its answer over a clean network" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const s: Setup = .{ .world = w };
    var res = try Rig.expectClean(testing.allocator, .{ .profile = clean, .client_ctx = &s, .server_ctx = &s });
    defer res.deinit(testing.allocator);
    try expectBothClosed(&res);
    if (testkit.getEnv("QUIC_SIM_STATS") != null) std.debug.print("peaks: client {d}, server {d}; {d} ms\n", .{ res.alloc_peak[0], res.alloc_peak[1], res.time_us / 1000 });
}

test "connection: HelloRetryRequest, a client certificate, version 2, a client without connection IDs" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    for ([_]Setup{
        .{ .world = w, .retry_hello = true },
        .{ .world = w, .client_auth = true },
        .{ .world = w, .version = .v2 },
        .{ .world = w, .client_cid_len = 0 },
        .{ .world = w, .client_cid_len = 20, .new_token = true },
    }, 1..) |s, seed| {
        var res = try Rig.expectClean(testing.allocator, .{ .seed = seed, .profile = clean, .client_ctx = &s, .server_ctx = &s });
        defer res.deinit(testing.allocator);
        try expectBothClosed(&res);
    }
}

test "connection: resumption, 0-RTT accepted, 0-RTT rejected" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const Case = struct { client: Setup, server: Setup, early: @FieldType(quic.Connection, "early") };
    const full: Setup = .{ .world = w, .sessions = true, .tickets = true };
    var early = full;
    early.early = true;
    var smaller = early;
    smaller.config.streams.max_streams_bidi = 3;
    for ([_]Case{
        .{ .client = early, .server = early, .early = .none },
        .{ .client = full, .server = early, .early = .none },
        .{ .client = early, .server = early, .early = .accepted },
        // The server allows less than when it gave the ticket.
        .{ .client = early, .server = smaller, .early = .rejected },
    }, 1..) |case, seed| {
        var res = try Rig.expectClean(testing.allocator, .{ .seed = seed, .profile = clean, .client_ctx = &case.client, .server_ctx = &case.server });
        defer res.deinit(testing.allocator);
        try expectBothClosed(&res);
        try testing.expectEqual(case.early, w.last_early);
        w.now_ms += 1000;
    }
}

/// A handshake with both windows full of data, some datagrams of one end lost.
const Losing = struct {
    d: Duo = undefined,
    how: How,
    /// These datagrams of `from` are lost, counted from its first.
    from: u1 = 0,
    first: usize = 0,
    count: usize = 0,

    /// The server wrote its answer before the handshake was over.
    answered_early: bool = false,
    /// Handshake data of this end waited for the window with nothing in flight.
    held: [2]bool = .{ false, false },

    /// How many each end sent.
    sent: [2]usize = .{ 0, 0 },
    /// False until a client with a token is here.
    server: bool,
    ids: [2]?quic.StreamId = .{ null, null },
    left: [2]usize = @splat(data),
    got: [2]usize = .{ 0, 0 },
    /// When both ends had confirmed it, and what had been sent by then.
    took: ?u64 = null,
    sent_then: [2]usize = undefined,

    const How = struct { early: bool = false, retry: bool = false, client_auth: bool = false };
    /// More than the first congestion window, which is 12,000.
    const data = 15_000;
    const one_way = 10 * ms;
    const retry_cid = "retrycid";
    const seed = 1;

    /// In place, because the ends point at the setups.
    fn run(l: *Losing, w: *World) !void {
        const client: Setup = .{ .world = w, .wide = true, .sessions = l.how.early, .early = l.how.early, .client_auth = l.how.client_auth, .long_chain = l.how.client_auth };
        const server: Setup = .{ .world = w, .tickets = l.how.early, .early = l.how.early, .client_auth = l.how.client_auth };
        w.now_ms += 1000;
        try l.d.init(testing.allocator, .{ .seed = seed, .client = client, .server = server });
        defer l.d.deinit();
        const d = &l.d;
        const start = d.now;
        // Until all data is there, and then a little for tickets.
        var more: usize = 10;
        while (more != 0) {
            if (l.got[0] == data and l.got[1] == data and l.took != null) more -= 1;
            if (d.now - start > 30_000 * ms) return error.NotOver;
            try l.act();
            if (l.took == null and d.client().state == .confirmed and d.server().state == .confirmed) {
                l.took = d.now - start;
                l.sent_then = l.sent;
            }
            const end = d.now + one_way;
            while (true) {
                var next = end;
                for (&d.ends) |*e| if (e.c.nextTimeout()) |t| {
                    next = @min(next, @max(t, d.now));
                };
                d.now = next;
                if (next == end) break;
                for (&d.ends) |*e| if (e.c.nextTimeout()) |t| if (t <= d.now) {
                    e.c.handleTimeout(d.now);
                    if (e.c.nextTimeout()) |again| if (again <= d.now) return error.TimerNotInFuture;
                };
                try l.act();
            }
            const arrived = [2][]Duo.Dgram{ try d.queue[0].toOwnedSlice(d.gpa), try d.queue[1].toOwnedSlice(d.gpa) };
            defer for (arrived) |all| {
                for (all) |x| d.gpa.free(x.bytes);
                d.gpa.free(all);
            };
            for (arrived[0]) |x| d.hit(0, x.bytes);
            for (arrived[1]) |x| {
                if (!l.server) try l.knock(x.bytes);
                if (l.server) d.hit(1, x.bytes);
            }
        }
        if (l.count == 0 or !l.how.early) return;
        try testing.expectEqual(.accepted, d.client().early);
        // Unless the ClientHello was lost, or what came with it.
        if (l.from == 1) try testing.expect(l.answered_early);
    }

    /// What an endpoint does with an Initial of somebody new.
    fn knock(l: *Losing, bytes: []u8) !void {
        const d = &l.d;
        const c = d.client();
        const p = switch (try packet.parse(bytes, .{ .short_dcid_len = 8, .grease_bit = true })) {
            .initial => |x| x,
            else => return,
        };
        if (p.token.len == 0) {
            var buf: [200]u8 = undefined;
            const made = try unit.retryFor(c, &buf, retry_cid, "the token");
            const copy = try d.gpa.dupe(u8, made);
            errdefer d.gpa.free(copy);
            try d.queue[0].append(d.gpa, .{ .bytes = copy, .ecn = .not_ect });
            return l.losses(1, d.queue[0].items.len - 1);
        }
        // Only now the server has a connection.
        d.setups[1].retry_scid = try .init(retry_cid);
        const fresh: real.Subject = try .init(d.gpa, .{ .side = .server, .local = c.path.remote, .remote = c.path.local, .seed = seed, .now = d.now, .ctx = &d.setups[1] });
        d.ends[1].deinit();
        d.ends[1] = fresh;
        l.server = true;
    }

    /// Those of the queue from `at` on have just left.
    fn losses(l: *Losing, from: u1, at: usize) void {
        const q = &l.d.queue[from ^ 1];
        var i = at;
        while (i < q.items.len) {
            const lost = from == l.from and l.sent[from] >= l.first and l.sent[from] - l.first < l.count;
            l.sent[from] += 1;
            if (lost) l.d.gpa.free(q.orderedRemove(i).bytes) else i += 1;
        }
    }

    /// The applications read and write what they can, and everything that may go leaves.
    fn act(l: *Losing) !void {
        const chunk: [data]u8 = @splat('x');
        for (&l.d.ends, 0..) |*e, i| {
            const c = e.c;
            if (c.isOver()) return error.Over;
            while (c.notice()) |_| {}
            while (c.event()) |_| {}
            if (l.ids[i] == null) l.ids[i] = if (i == 1) try c.acceptStream(.bidi) else c.openStream(.bidi) catch null;
            if (l.ids[i]) |id| {
                if (l.left[i] != 0) {
                    if (i == 1 and c.state == .handshaking) l.answered_early = true;
                    l.left[i] -= try c.write(id, chunk[0..l.left[i]]);
                    if (l.left[i] == 0) try c.finish(id);
                }
                while (l.got[i] != data) {
                    const n = (try c.peek(id)).bytes.len;
                    if (n == 0) break;
                    c.consume(id, n);
                    l.got[i] += n;
                }
            }
            const at = l.d.queue[i ^ 1].items.len;
            _ = try l.d.send(@intCast(i));
            l.losses(@intCast(i), at);
            for (c.recovery.spaces[0..2]) |*s| if (s.held) {
                l.held[i] = true;
            };
        }
    }
};

test "connection: any datagram of the handshake lost, or two neighbours, and it is over within a few probe timeouts" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var runs: usize = 0;
    var longest: u64 = 0;
    var held: [2]usize = .{ 0, 0 };
    const l = try testing.allocator.create(Losing);
    defer testing.allocator.destroy(l);
    for ([_]Losing.How{
        .{},
        .{ .retry = true },
        .{ .early = true },
        .{ .early = true, .retry = true },
        .{ .client_auth = true },
        .{ .client_auth = true, .retry = true },
    }) |how| {
        // For the ticket.
        l.* = .{ .how = how, .server = !how.retry };
        try l.run(w);
        for ([_]u1{ 0, 1 }) |from| for ([_]usize{ 1, 2 }) |count| {
            var first: usize = 0;
            // Debug loses pairs from every second datagram on: each is still lost, alone and
            // in a pair. Optimized builds lose every pair of neighbours.
            const step: usize = if (testkit.longForm("QUIC_FUZZ")) 1 else count;
            while (true) : (first += step) {
                l.* = .{ .how = how, .server = !how.retry, .from = from, .first = first, .count = count };
                errdefer std.debug.print("{any}: {d} datagrams of {d} from {d} on lost\n", .{ how, count, from, first });
                try l.run(w);
                runs += 1;
                for (&held, l.held) |*n, x| n.* += @intFromBool(x);
                // Without a sample of the round trip a probe timeout is 999 ms.
                try testing.expect(l.took.? <= 2 * 999 * ms);
                longest = @max(longest, l.took.?);
                // Nothing was lost before the end any more.
                if (first >= l.sent_then[from]) break;
            }
        };
    }
    if (testkit.getEnv("QUIC_SIM_STATS") != null) std.debug.print("{d} handshakes with losses, the longest {d} ms, handshake data held back in {any}\n", .{ runs, longest / ms, held });
    // What this is about: at the server behind answers to 0-RTT, at the client behind its certificate.
    try testing.expect(held[0] != 0 and held[1] != 0);
}

// `QUIC_CONN_SEEDS=N` runs N seeds per profile instead of the few of an ordinary run, from
// `QUIC_CONN_FIRST`; `QUIC_SIM_PROFILE=name` only that network; `QUIC_SIM_STATS=1` prints counts.

fn envInt(name: []const u8, default: u64) !u64 {
    const text = testkit.getEnv(name) orelse return default;
    return std.fmt.parseInt(u64, text, 10);
}

/// Behind a NAT that changes, a client has to say something now and then: its server cannot reach it until
/// it knows the new address.
const keep_alive = 500;

const Named = struct { name: []const u8, w: rigmod.Workload, complete: bool = true };

const workloads = [_]Named{
    .{ .name = "one request", .w = .{} },
    .{ .name = "several streams", .w = .{ .client_bidi = 3, .server_bidi = 2, .client_uni = 2, .server_uni = 2, .up = 3000, .down = 7000, .uni_len = 2500 } },
    .{ .name = "bulk", .w = .{ .down = 300_000 } },
    .{ .name = "borrowed", .w = .{ .client_bidi = 2, .borrowed = true, .up = 20_000, .down = 20_000 } },
    .{ .name = "reset", .w = .{ .client_bidi = 2, .up = 40_000, .down = 4000, .reset_after = 10_000, .borrowed = true } },
    .{ .name = "stop sending", .w = .{ .client_bidi = 2, .down = 60_000, .stop_after = 5000 } },
    .{ .name = "server pauses reading", .w = .{ .up = 30_000, .down = 100, .pause = .{ .side = .server, .after = 2000, .for_us = 2_000_000 } } },
    .{ .name = "server closes", .w = .{ .closer = .server, .server_bidi = 1, .client_bidi = 0 } },
    .{ .name = "client closes in the middle", .w = .{ .down = 200_000, .close_after = 20_000 }, .complete = false },
    .{ .name = "server closes in the middle", .w = .{ .up = 200_000, .closer = .server, .close_after = 20_000 }, .complete = false },
};

/// The handshakes a seed goes through in turn.
fn setupOf(w: *World, seed: u64) [2]Setup {
    var c: Setup = .{ .world = w };
    var s: Setup = .{ .world = w };
    // Most of them look for a larger size of datagrams.
    if (seed % 5 != 0) for ([_]*Setup{ &c, &s }) |x| {
        x.config.max_datagram = if (seed % 5 == 1) 8952 else 1452;
    };
    switch (seed % 6) {
        1 => s.retry_hello = true,
        2 => {
            c.client_auth = true;
            s.client_auth = true;
        },
        // A session of the seed before, with 0-RTT; now and then refused for a smaller limit.
        3, 4 => {
            c.sessions = true;
            c.early = true;
            s.tickets = true;
            s.early = true;
            if (seed % 12 == 4) s.config.streams.max_streams_bidi = 50;
        },
        5 => {
            c.version = .v2;
            s.version = .v2;
            c.client_cid_len = 0;
            s.client_cid_len = 0;
            s.new_token = true;
        },
        else => s.long_chain = true,
    }
    return .{ c, s };
}

test "connection: every profile, every workload, every handshake" {
    const seeds = try envInt("QUIC_CONN_SEEDS", 12);
    const first = try envInt("QUIC_CONN_FIRST", 1);
    const stats = testkit.getEnv("QUIC_SIM_STATS") != null;
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    for (&profiles.all) |*p| {
        if (testkit.getEnv("QUIC_SIM_PROFILE")) |name| if (!std.mem.eql(u8, name, p.name)) continue;
        w.paths = .{};
        var datagrams: u64 = 0;
        var accepted: u64 = 0;
        var rejected: u64 = 0;
        var peak: [2]usize = .{ 0, 0 };
        const t0 = std.Io.Clock.awake.now(testing.io);
        var seed = first;
        while (seed < first + seeds) : (seed += 1) {
            var setups = setupOf(w, seed);
            if (p.rebinds.len != 0) setups[0].config.keep_alive_ms = keep_alive;
            const named = &workloads[@intCast(seed / 6 % workloads.len)];
            w.now_ms += 1000;
            // Every other run of each kind has its chunks directly behind one another.
            var near: Neighbours = .init(testing.allocator);
            defer near.deinit();
            const gpa = if ((seed + seed / 6) % 2 == 0) near.allocator() else testing.allocator;
            var res = Rig.expectClean(gpa, .{
                .seed = seed,
                .profile = p,
                .workload = named.w,
                .expect_complete = named.complete,
                .client_ctx = &setups[0],
                .server_ctx = &setups[1],
            }) catch |e| {
                std.debug.print("workload: {s}, seed {d}\n", .{ named.name, seed });
                return e;
            };
            defer res.deinit(gpa);
            try testing.expectEqual(named.complete, res.complete[0] and res.complete[1]);
            datagrams += res.net.sent[0] + res.net.sent[1];
            accepted += @intFromBool(w.last_early == .accepted);
            rejected += @intFromBool(w.last_early == .rejected);
            for (&peak, res.alloc_peak) |*a, b| a.* = @max(a.*, b);
        }
        if (p.rebinds.len != 0) try testing.expect(w.paths.followed != 0 and w.paths.validated != 0);
        if (stats) std.debug.print("{s}: {d} seeds, {d} datagrams, 0-RTT {d} accepted, {d} rejected, peaks {d} and {d}, paths {any}, {d} ms\n", .{
            p.name, seeds, datagrams, accepted, rejected, peak[0], peak[1], w.paths, t0.durationTo(std.Io.Clock.awake.now(testing.io)).toMilliseconds(),
        });
    }
}

/// One client behind a NAT that changes at the given moments, over `link`.
fn nat(w: *World, seed: u64, link: netmod.Link, rebinds: []const netmod.Rebind, work: rigmod.Workload) !void {
    const p: netmod.Profile = .{ .name = "nat", .up = link, .down = link, .rebinds = rebinds };
    var setups = setupOf(w, seed);
    setups[0].config.keep_alive_ms = keep_alive;
    // One that stops its timer early is stuck when its host changes and the server has much to say, or when
    // the first datagrams from its new port are lost: SPEC, "Paths".
    setups[0].impatient = seed % 2 == 0 and link.loss_pm == 0 and for (rebinds) |r| {
        if (r.kind == .address) break false;
    } else true;
    w.now_ms += 1000;
    var res = Rig.expectClean(testing.allocator, .{
        .seed = seed,
        .profile = &p,
        .workload = work,
        .client_ctx = &setups[0],
        .server_ctx = &setups[1],
    }) catch |e| {
        std.debug.print("seed {d}, loss {d}, rebinds {any}\n", .{ seed, link.loss_pm, rebinds });
        return e;
    };
    defer res.deinit(testing.allocator);
    try testing.expect(res.complete[0] and res.complete[1]);
}

test "connection: a NAT that changes port, host or both, at every moment from the first Initial on" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const step = @max(1, 5000 / try envInt("QUIC_NAT_DENSITY", 1));
    const base = clean.up;
    var lossy = base;
    lossy.loss_pm = 80;
    var mixed = base;
    mixed.loss_pm = 20;
    mixed.reorder_pm = 150;
    mixed.reorder_us = 15_000;
    mixed.jitter_us = 2000;
    var seed: u64 = try envInt("QUIC_NAT_FIRST", 1);
    for ([_]netmod.Link{ base, lossy, mixed }) |link| {
        var t: u64 = 0;
        while (t < 130_000) : (t += step) {
            const change: [2]netmod.Rebind = .{ .{ .at_us = t, .kind = .port }, .{ .at_us = t, .kind = .address } };
            for ([_][]const netmod.Rebind{ change[0..1], change[1..], &change }) |r| {
                // Both ways, and long enough that every moment above is in it.
                try nat(w, seed, link, r, .{ .up = 60_000, .down = 60_000 });
                seed += 1;
            }
        }
    }
    try testing.expect(w.paths.followed > 200 and w.paths.validated > 150);
}

test "connection: a NAT that changes all the time" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    for ([_]u64{ 7_000, 40_000, 200_000, 900_000 }, 1..) |every, i| {
        var many: [60]netmod.Rebind = undefined;
        for (&many, 1..) |*r, k| r.* = .{ .at_us = k * every, .kind = if (k % 3 == 0) .address else .port };
        for (0..3) |k| try nat(w, i * 10 + k, clean.up, &many, .{ .up = 60_000, .down = 60_000 });
    }
}

test "connection: a NAT that changes on a path that takes ECN away, or marks every packet" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var seed: u64 = 1;
    for ([_]netmod.EcnPath{ .erase, .falsify }) |ecn| for ([_]u16{ 0, 30 }) |loss| {
        var link = clean.up;
        link.ecn = ecn;
        link.loss_pm = loss;
        for ([_]u64{ 5_000, 15_000, 45_000, 90_000 }) |t| {
            const change = [_]netmod.Rebind{ .{ .at_us = t, .kind = .port }, .{ .at_us = t + 30_000, .kind = .address }, .{ .at_us = t + 500_000, .kind = .port } };
            try nat(w, seed, link, &change, .{ .up = 60_000, .down = 60_000 });
            seed += 1;
        }
    };
    try testing.expect(w.paths.followed > 16 and w.paths.validated > 8);
}

test "connection: somebody copies the client's packets and is faster, with and without a Retry" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var seed: u64 = 1;
    for ([_]bool{ false, true }) |proved| for ([_]bool{ false, true }) |long| for ([_]netmod.Copier{
        .{ .every = 2 },
        .{ .every = 2, .victims = 20 },
        .{ .every = 3 },
        .{ .every = 5, .victims = 20 },
    }) |copier| for (0..5) |_| {
        const p: netmod.Profile = .{ .name = "copier", .up = clean.up, .down = clean.up, .copier = copier };
        const c: Setup = .{ .world = w };
        const s: Setup = .{ .world = w, .long_chain = long, .proved = proved };
        w.now_ms += 1000;
        // The rig looks at the wire: no address gets more than three times what came from it, unless
        // something from there says that a datagram arrived.
        var res = Rig.expectClean(testing.allocator, .{ .seed = seed, .profile = &p, .workload = .{ .up = 20_000, .down = 20_000 }, .proved = proved, .client_ctx = &c, .server_ctx = &s }) catch |e| {
            std.debug.print("copier {any}, proved {}, long chain {}, seed {d}\n", .{ copier, proved, long, seed });
            return e;
        };
        defer res.deinit(testing.allocator);
        try testing.expect(res.complete[0] and res.complete[1]);
        seed += 1;
    };
    try testing.expect(w.paths.followed > 200);
}

// `QUIC_SIM_STATS=1`: how long the handshakes take, over many seeds; one that ends without data is counted then.
test "connection: Initial packets went to two hosts, and the server has 7 KB of certificates to say" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const show = testkit.getEnv("QUIC_SIM_STATS") != null;
    // Nothing happens; the first datagram is copied, or some of the handshake; or the client itself has another host after 5 to 40 ms.
    const copiers = [_]?netmod.Copier{ null, .{ .every = 1, .until_us = 1000 }, .{ .every = 2, .until_us = 500_000 }, .{ .every = 3, .until_us = 500_000 }, null, null, null, null };
    const moves = [_]u64{ 0, 0, 0, 0, 5_000, 15_000, 25_000, 40_000 };
    const losses: []const u16 = if (show) &.{ 0, 50, 100, 200 } else &.{ 0, 50 };
    for (losses) |loss| {
        var late: [copiers.len]u64 = undefined;
        var never: [copiers.len]usize = undefined;
        for (copiers, moves, 1..) |copier, at, k| {
            const change = [_]netmod.Rebind{.{ .at_us = at, .kind = .address }};
            var link = clean.up;
            link.loss_pm = loss;
            const p: netmod.Profile = .{ .name = "7 KB", .up = link, .down = link, .copier = copier, .rebinds = if (at == 0) &.{} else &change };
            const c: Setup = .{ .world = w };
            const s: Setup = .{ .world = w, .huge_chain = true };
            var times: [200]u64 = undefined;
            const seeds: usize = if (show) times.len else if (loss == 0) 1 else 6;
            var failed: usize = 0;
            for (times[0..seeds], 0..) |*t, i| {
                w.now_ms += 1000;
                t.* = std.math.maxInt(u64);
                var res = Rig.expectClean(testing.allocator, .{ .seed = k * 1000 + i, .profile = &p, .workload = .{ .up = 100, .down = 100 }, .client_ctx = &c, .server_ctx = &s, .expect_complete = !show }) catch |e| {
                    std.debug.print("copier {any}, host changes at {d} us, loss {d}, seed {d}\n", .{ copier, at, loss, k * 1000 + i });
                    return e;
                };
                defer res.deinit(testing.allocator);
                if (res.complete[0] and res.complete[1]) t.* = res.time_us / 1000 else failed += 1;
            }
            std.mem.sort(u64, times[0..seeds], {}, std.sort.asc(u64));
            late[k - 1] = times[seeds * 9 / 10];
            never[k - 1] = failed;
            if (!show) try testing.expectEqual(@as(usize, 0), failed);
        }
        // The runner of the tests shortens what is long.
        if (show) std.debug.print("loss {d}, by case: nine of ten over after {any} ms, never {any}\n", .{ loss, late, never });
    }
}

test "connection: a copier who is always faster stops nothing once the handshake is over" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var seed: u64 = 1;
    for ([_]netmod.Copier{
        .{ .every = 1, .from_us = 60_000 },
        .{ .every = 1, .from_us = 60_000, .victims = 20 },
        .{ .every = 1, .from_us = 200_000 },
        // Another port of the client's own host.
        .{ .every = 1, .from_us = 60_000, .victims = 0 },
    }) |copier| for ([_]rigmod.Workload{ .{ .up = 100, .down = 300_000 }, .{ .up = 1_000_000, .down = 100 }, .{ .up = 200_000, .down = 200_000 } }) |work| for (0..2) |_| {
        const p: netmod.Profile = .{ .name = "always", .up = clean.up, .down = clean.up, .copier = copier };
        var c: Setup = .{ .world = w };
        c.config.keep_alive_ms = keep_alive;
        const s: Setup = .{ .world = w };
        w.now_ms += 1000;
        var res = Rig.expectClean(testing.allocator, .{ .seed = seed, .profile = &p, .workload = work, .client_ctx = &c, .server_ctx = &s }) catch |e| {
            std.debug.print("copier {any}, work {any}, seed {d}\n", .{ copier, work, seed });
            return e;
        };
        defer res.deinit(testing.allocator);
        try testing.expect(res.complete[0] and res.complete[1]);
        seed += 1;
    };
    try testing.expect(w.paths.followed > 18 and w.paths.failed > 0);
}

test "connection: info gives nothing for the round trip before a sample, then what was measured" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    try d.init(testing.allocator, .{ .client = .{ .world = w } });
    defer d.deinit();
    const c = d.client();
    const before = c.info();
    try testing.expectEqual(@as(?quic.connection.Info.Rtt, null), before.rtt);
    try testing.expectEqual(@as(?u64, null), before.slow_start_threshold);
    try testing.expectEqual(quic.congestion.initialWindow(1200), before.congestion_window);
    try testing.expectEqual(@as(u64, 0), before.bytes_in_flight);
    try testing.expectEqual(@as(u16, 1200), before.max_datagram);

    try d.connect();
    const after = c.info();
    const rtt = after.rtt.?;
    try testing.expectEqual(c.recovery.current.rtt.smoothed, rtt.smoothed);
    try testing.expect(rtt.min != 0 and rtt.min <= rtt.smoothed and rtt.min <= rtt.latest);
    try testing.expectEqual(c.stats, after.stats);
    try testing.expect(after.stats.packets_sent != 0 and after.stats.packets_received != 0);

    // A lost packet ends slow start, and then there is a threshold.
    const id = try c.openStream(.bidi);
    const chunk: [4000]u8 = @splat('i');
    _ = try c.write(id, &chunk);
    _ = try d.send(0);
    d.lose(1);
    try d.wait(5_000 * ms);
    const lost = c.info();
    try testing.expect(lost.stats.packets_lost != 0);
    try testing.expect(lost.slow_start_threshold != null);
    try testing.expectEqual(c.inspect().bytes_in_flight, lost.bytes_in_flight);
}

test "connection: with BBR and marks the L4S way the datagrams leave as ECT(1); with another controller, or without the option, as ECT(0)" {
    const Case = struct { config: quic.connection.Config, want: quic.Ecn };
    for ([_]Case{
        .{ .config = .{ .max_datagram = 1200, .algorithm = .bbr, .marks = .l4s }, .want = .ect1 },
        .{ .config = .{ .max_datagram = 1200, .algorithm = .bbr }, .want = .ect0 },
        .{ .config = .{ .max_datagram = 1200, .algorithm = .cubic, .marks = .l4s }, .want = .ect0 },
        .{ .config = .{ .max_datagram = 1200 }, .want = .ect0 },
    }) |c| {
        const w: *World = try .create(testing.allocator);
        defer w.destroy();
        const d = try testing.allocator.create(Duo);
        defer testing.allocator.destroy(d);
        try d.init(testing.allocator, .{ .client = .{ .world = w, .config = c.config } });
        defer d.deinit();
        try testing.expect(try d.send(0) != 0);
        for (d.queue[1].items) |x| try testing.expectEqual(c.want, x.ecn);
        try testing.expectEqual(c.want, d.client().recovery.ecnToSend());
    }
}

test "connection: over a queue that marks whatever waits, BBR with marks the L4S way stays capable to the end and takes a fraction of the classic time" {
    // Two whole connections: the server counts what arrives as ECT(1) and as CE and reports it, and the client
    // holds those counts against what it sent. Were they refused, the client would stop marking its packets
    // after the first few and the queue would have nothing left to mark.
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var link = clean.up;
    link.rate = 1_250_000;
    link.queue_limit = 1_000_000;
    link.mark_at = 1;
    const p: netmod.Profile = .{ .name = "marks", .up = link, .down = link };
    var took: [2]u64 = undefined;
    var marked: [2]u64 = undefined;
    for ([_]quic.congestion.Marks{ .classic, .l4s }, 0..) |marks, i| {
        var setups: [2]Setup = .{ .{ .world = w }, .{ .world = w } };
        setups[0].config.algorithm = .bbr;
        setups[0].config.marks = marks;
        w.now_ms += 1000;
        var res = try Rig.expectClean(testing.allocator, .{
            .seed = 1,
            .profile = &p,
            .workload = .{ .up = 2 << 20, .down = 4096 },
            .client_ctx = &setups[0],
            .server_ctx = &setups[1],
        });
        defer res.deinit(testing.allocator);
        try testing.expect(res.complete[0] and res.complete[1]);
        took[i] = res.time_us;
        marked[i] = res.net.marked;
    }
    // Measured 2027-01-01: 2 MiB, which the link carries in 1.68 s, took 9.47 s the classic way (1145 of 1815
    // datagrams marked) and 2.04 s the L4S way (698 of 1816).
    try testing.expect(marked[1] > 300);
    try testing.expect(took[1] < 2_600_000);
    try testing.expect(took[1] * 3 < took[0]);
}

test "connection: with BBR info has the rate that was measured, and the model hears when the data ends" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    try d.init(testing.allocator, .{ .client = .{ .world = w, .config = .{ .max_datagram = 1200, .algorithm = .bbr } } });
    defer d.deinit();
    const c = d.client();
    try testing.expectEqual(@as(?u64, null), c.info().delivery_rate);
    try d.connect();
    const m = c.recovery.path().congestion.bbr.model.?;

    const id = try c.openStream(.bidi);
    const chunk: [20_000]u8 = @splat('b');
    var written: usize = 0;
    // A path of 40 ms.
    var rounds: usize = 0;
    errdefer std.debug.print("{d} rounds, {d} octets written, window {d}, {d} in flight\n", .{ rounds, written, c.info().congestion_window, c.info().bytes_in_flight });
    while (written < 40_000 or c.info().bytes_in_flight != 0) : (rounds += 1) {
        try testing.expect(rounds < 100);
        // More than the first windows hold; what the peer's flow control leaves waiting is no data to send either.
        if (written < 100_000) written += try c.write(id, &chunk);
        _ = try d.send(0);
        // The handshake ended with nothing more to send, and what left before that is acknowledged counts
        // for no rate.
        if (rounds == 0) try testing.expect(m.sampler.app_limited != 0);
        // The window is what ended this flight, not the data: more of the stream is waiting.
        if (rounds == 1) {
            try testing.expect(c.streams.wantsWrite());
            try testing.expectEqual(@as(u64, 0), m.sampler.app_limited);
        }
        d.now += 20 * ms;
        try d.deliver(1);
        _ = try d.send(1);
        d.now += 20 * ms;
        try d.deliver(0);
        // All of that is acknowledged now, and more is waiting: the mark is gone.
        if (rounds == 0) try testing.expectEqual(@as(u64, 0), m.sampler.app_limited);
    }
    try testing.expect(rounds >= 2);
    const info = c.info();
    try testing.expect(info.stats.packets_lost == 0);
    try testing.expectEqual(@as(?u64, null), info.slow_start_threshold);
    // The first ten datagrams came acknowledged 40 ms after they left: 300,000 octets a second at the least.
    try testing.expect(info.delivery_rate.? >= 250_000 and info.delivery_rate.? < 5_000_000);
    try testing.expectEqual(m.bw, info.delivery_rate.?);
    // What the pacer still holds leaves, and then there is nothing more: from here on a sample says how much
    // there was to send.
    try d.wait(500 * ms);
    try testing.expectEqual(@as(u64, 0), c.info().bytes_in_flight);
    try testing.expect(m.sampler.app_limited != 0);
}

test "connection: a packet given up that arrives after all is counted, and so is the reduction taken back" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    try d.init(testing.allocator, .{ .client = .{ .world = w } });
    defer d.deinit();
    try d.connect();
    const c = d.client();
    const id = try c.openStream(.bidi);
    const chunk: [6000]u8 = @splat('s');
    _ = try c.write(id, &chunk);
    const first: u62 = @intCast(c.recovery.spaces[2].next);
    _ = try d.send(0);
    d.lose(1);
    const last: u62 = @intCast(c.recovery.spaces[2].next - 1);
    try testing.expect(last >= first + 3);
    const window = c.info().congestion_window;
    const before = c.stats;

    // The server has all but the first, it says: three later ones make that one lost.
    try d.attack(1, &.{.{ .ack = .{ .largest = last, .delay = 0, .first_range = last - first - 1 } }}, .{});
    const reduced = c.info().congestion_window;
    try testing.expectEqual(before.packets_lost + 1, c.stats.packets_lost);
    try testing.expectEqual(before.packets_lost_spurious, c.stats.packets_lost_spurious);
    try testing.expect(reduced < window);
    // And then the first as well.
    try d.attack(1, &.{.{ .ack = .{ .largest = last, .delay = 0, .first_range = last - first } }}, .{});
    try testing.expectEqual(before.packets_lost + 1, c.stats.packets_lost);
    try testing.expectEqual(before.packets_lost_spurious + 1, c.stats.packets_lost_spurious);
    try testing.expectEqual(before.reductions_undone + 1, c.stats.reductions_undone);
    try testing.expect(c.info().congestion_window >= window);
}

/// The lines of one end's key log, as the file would have them.
const KeyLines = struct {
    text: [2048]u8 = undefined,
    len: usize = 0,
    calls: usize = 0,

    fn hook(k: *KeyLines) tlsserver.KeyLog {
        return .{ .ctx = k, .log = add };
    }

    fn add(ctx: ?*anyopaque, label: tlsserver.KeyLog.Label, random: *const [32]u8, secret: []const u8) void {
        const k: *KeyLines = @ptrCast(@alignCast(ctx.?));
        k.calls += 1;
        const line = tlsserver.KeyLog.formatLine(k.text[k.len..], label, random, secret) catch @panic("key log full");
        k.len += line.len;
    }

    fn count(k: *const KeyLines, line: []const u8) usize {
        var it = std.mem.splitScalar(u8, k.text[0..k.len], '\n');
        var n: usize = 0;
        while (it.next()) |l| n += @intFromBool(std.mem.eql(u8, l, line));
        return n;
    }
};

test "connection: the client's key log has the server's lines, each once, with and without 0-RTT" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var seed: u64 = 1;
    // The first connection only gets the ticket; the second one has 0-RTT.
    for ([_]usize{ 4, 5 }) |want| {
        var client_log: KeyLines = .{};
        var server_log: KeyLines = .{};
        var client: Setup = .{ .world = w, .sessions = true, .early = true };
        client.config.client_key_log = client_log.hook();
        var server: Setup = .{ .world = w, .tickets = true, .early = true, .key_log = server_log.hook() };
        // A server's connection does not read the client's hook.
        var ignored: KeyLines = .{};
        server.config.client_key_log = ignored.hook();
        const d = try testing.allocator.create(Duo);
        defer testing.allocator.destroy(d);
        try d.init(testing.allocator, .{ .seed = seed, .client = client, .server = server });
        defer d.deinit();
        try d.connect();
        try d.settle();
        try testing.expectEqual(want, client_log.calls);
        try testing.expectEqual(@as(usize, 0), ignored.calls);
        // All but the exporter secret, which the client's TLS does not give out.
        try testing.expectEqual(want + 1, server_log.calls);
        var it = std.mem.splitScalar(u8, client_log.text[0..client_log.len], '\n');
        var lines: usize = 0;
        while (it.next()) |line| {
            if (line.len == 0) continue;
            lines += 1;
            try testing.expectEqual(@as(usize, 1), client_log.count(line));
            try testing.expectEqual(@as(usize, 1), server_log.count(line));
        }
        try testing.expectEqual(want, lines);
        w.now_ms += 1000;
        seed += 1;
    }
}

test "conn: a writer under a pressed pool holds by the congestion window as it is now, not as the last datagram left it" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    try d.init(testing.allocator, .{ .client = .{ .world = w }, .server = .{ .world = w } });
    defer d.deinit();
    try d.connect();
    const c = d.client();
    const id = try c.openStream(.bidi);
    c.streams.pool.pressed = true;
    // As after a loss that a timer declared: no datagram came since the window fell.
    c.streams.windowIs(1 << 30);
    const bytes: [200_000]u8 = @splat('w');
    try testing.expectEqual(2 * c.recovery.path().congestion.window() + streams_mod.ahead, try c.write(id, &bytes));
}

test "conn: a writer that waits under a pressed pool is told when the congestion window grows, with nothing freed yet" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    try d.init(testing.allocator, .{ .client = .{ .world = w }, .server = .{ .world = w } });
    defer d.deinit();
    try d.connect();
    const c = d.client();
    const id = try c.openStream(.bidi);
    c.streams.pool.pressed = true;
    const bytes: [200_000]u8 = @splat('w');
    _ = try c.write(id, &bytes);
    try testing.expectEqual(@as(usize, 0), try c.write(id, &bytes));
    while (c.event()) |_| {}
    try testing.expect(try d.send(0) > 3);
    // The first is late; the two behind it are acknowledged, which frees none of what the stream holds.
    const late = d.queue[1].orderedRemove(0);
    defer d.gpa.free(late.bytes);
    for (d.queue[1].items[2..]) |x| d.gpa.free(x.bytes);
    d.queue[1].shrinkRetainingCapacity(2);
    try d.deliver(1);
    const held = c.streams.held;
    const window = c.recovery.path().congestion.window();
    _ = try d.send(1);
    try d.deliver(0);
    try testing.expect(c.streams.held == held and c.recovery.path().congestion.window() > window);
    var told = false;
    while (c.event()) |ev| told = told or ev == .writable;
    try testing.expect(told);
}
