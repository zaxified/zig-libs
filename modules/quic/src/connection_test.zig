// SPDX-License-Identifier: MIT

//! `connection.zig` between two real ends over the simulated network.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const quic = @import("root.zig");
const real = @import("sim/real.zig");
const rigmod = @import("sim/rig.zig");
const profiles = @import("sim/profiles.zig");
const netmod = @import("sim/net.zig");
const Neighbours = @import("sim/neighbours.zig").Neighbours;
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
