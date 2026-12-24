// SPDX-License-Identifier: MIT

//! `connection.zig` between two real ends over the simulated network.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const quic = @import("root.zig");
const real = @import("sim/real.zig");
const rigmod = @import("sim/rig.zig");
const profiles = @import("sim/profiles.zig");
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

/// The profile without the change of the client's address: path validation is to come.
fn steady(p: *const @TypeOf(profiles.all[0])) @TypeOf(profiles.all[0]) {
    var q = p.*;
    q.rebinds = &.{};
    return q;
}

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
    for (&profiles.all) |*named_profile| {
        if (testkit.getEnv("QUIC_SIM_PROFILE")) |name| if (!std.mem.eql(u8, name, named_profile.name)) continue;
        const p = steady(named_profile);
        var datagrams: u64 = 0;
        var accepted: u64 = 0;
        var rejected: u64 = 0;
        var peak: [2]usize = .{ 0, 0 };
        const t0 = std.Io.Clock.awake.now(testing.io);
        var seed = first;
        while (seed < first + seeds) : (seed += 1) {
            const setups = setupOf(w, seed);
            const named = &workloads[@intCast(seed / 6 % workloads.len)];
            w.now_ms += 1000;
            // Every other run of each kind has its chunks directly behind one another.
            var near: Neighbours = .init(testing.allocator);
            defer near.deinit();
            const gpa = if ((seed + seed / 6) % 2 == 0) near.allocator() else testing.allocator;
            var res = Rig.expectClean(gpa, .{
                .seed = seed,
                .profile = &p,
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
        if (stats) std.debug.print("{s}{s}: {d} seeds, {d} datagrams, 0-RTT {d} accepted, {d} rejected, peaks {d} and {d}, {d} ms\n", .{
            p.name,                                                             if (named_profile.rebinds.len != 0) " (address kept)" else "", seeds, datagrams, accepted, rejected, peak[0], peak[1],
            t0.durationTo(std.Io.Clock.awake.now(testing.io)).toMilliseconds(),
        });
    }
}
