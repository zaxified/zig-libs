// SPDX-License-Identifier: MIT

//! The rig against the toy: every profile, every workload, and every planted defect found.
//!
//! `QUIC_SIM_SEEDS=N` runs N seeds per profile instead of the few of an ordinary run,
//! `QUIC_SIM_SEED=N` runs that one, `QUIC_SIM_PROFILE=name` only that network,
//! `QUIC_SIM_STATS=1` prints what was done.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const rigmod = @import("rig.zig");
const net = @import("net.zig");
const profiles = @import("profiles.zig");
const api = @import("api.zig");
const toy = @import("toy.zig");

const Toy = toy.Toy;
const Rig = rigmod.Rig(Toy, Toy);
const Workload = rigmod.Workload;
const Options = rigmod.Options;

fn envInt(name: []const u8) !?u64 {
    const text = testkit.getEnv(name) orelse return null;
    return try std.fmt.parseInt(u64, text, 10);
}

const Seeds = struct {
    first: u64,
    count: u64,

    fn get(default: u64) !Seeds {
        if (try envInt("QUIC_SIM_SEED")) |one| return .{ .first = one, .count = 1 };
        return .{ .first = 1, .count = try envInt("QUIC_SIM_SEEDS") orelse default };
    }
};

fn wanted(p: *const net.Profile) bool {
    const name = testkit.getEnv("QUIC_SIM_PROFILE") orelse return true;
    return std.mem.eql(u8, name, p.name);
}

const stats_on = "QUIC_SIM_STATS";

test "sim: the toy passes every profile" {
    const seeds: Seeds = try .get(3);
    for (&profiles.all) |*p| {
        if (!wanted(p)) continue;
        var datagrams: u64 = 0;
        var virtual: u64 = 0;
        var applied: u64 = 0;
        const t0 = std.Io.Clock.awake.now(testing.io);
        var seed = seeds.first;
        while (seed < seeds.first + seeds.count) : (seed += 1) {
            var res = try Rig.expectClean(testing.allocator, .{ .seed = seed, .profile = p });
            defer res.deinit(testing.allocator);
            try testing.expect(res.complete[0] and res.complete[1]);
            datagrams += res.net.sent[0] + res.net.sent[1];
            virtual += res.time_us;
            applied += res.applied.len;
        }
        if (testkit.getEnv(stats_on) != null) std.debug.print("{s}: {d} seeds, {d} datagrams, {d} impairments, {d} virtual ms, {d} real ms\n", .{
            p.name,  seeds.count,    datagrams,
            applied, virtual / 1000, t0.durationTo(std.Io.Clock.awake.now(testing.io)).toMilliseconds(),
        });
    }
}

const Named = struct { name: []const u8, w: Workload, complete: bool = true };

const workloads = [_]Named{
    .{ .name = "several streams", .w = .{ .client_bidi = 3, .server_bidi = 2, .client_uni = 2, .server_uni = 2, .up = 3000, .down = 7000, .uni_len = 2500 } },
    .{ .name = "borrowed", .w = .{ .client_bidi = 2, .borrowed = true, .up = 20_000, .down = 20_000 } },
    .{ .name = "reset", .w = .{ .client_bidi = 2, .up = 40_000, .down = 4000, .reset_after = 10_000, .borrowed = true } },
    .{ .name = "stop sending", .w = .{ .client_bidi = 2, .down = 60_000, .stop_after = 5000 } },
    .{ .name = "stop sending, borrowed", .w = .{ .down = 200_000, .stop_after = 5000, .borrowed = true } },
    .{ .name = "server pauses reading", .w = .{ .up = 30_000, .down = 100, .pause = .{ .side = .server, .after = 2000, .for_us = 2_000_000 } } },
    .{ .name = "client pauses reading", .w = .{ .down = 60_000, .pause = .{ .side = .client, .after = 5000, .for_us = 1_000_000 } } },
    .{ .name = "server closes", .w = .{ .closer = .server, .server_bidi = 1, .client_bidi = 0 } },
    .{ .name = "client closes in the middle", .w = .{ .down = 200_000, .close_after = 20_000 }, .complete = false },
    .{ .name = "server closes in the middle", .w = .{ .up = 200_000, .closer = .server, .close_after = 20_000 }, .complete = false },
};

test "sim: the toy passes every workload over clean, lossy and everything" {
    const seeds: Seeds = try .get(2);
    var skipped: usize = 0;
    for (workloads) |named| {
        if (!Rig.supports(named.w)) {
            skipped += 1;
            continue;
        }
        for ([_][]const u8{ "clean", "lossy", "everything" }) |name| {
            const p = profiles.byName(name).?;
            if (!wanted(p)) continue;
            var seed = seeds.first;
            while (seed < seeds.first + seeds.count) : (seed += 1) {
                var res = Rig.expectClean(testing.allocator, .{ .seed = seed, .profile = p, .workload = named.w, .expect_complete = named.complete }) catch |e| {
                    std.debug.print("workload: {s}\n", .{named.name});
                    return e;
                };
                defer res.deinit(testing.allocator);
                try testing.expectEqual(named.complete, res.complete[0] and res.complete[1]);
                // The pause was taken.
                if (named.w.pause) |pause| try testing.expect(res.time_us >= pause.for_us);
            }
        }
    }
    try testing.expectEqual(@as(usize, 0), skipped);
}

test "sim: a pause is taken also when one read would bring everything" {
    // In this run a lost first packet holds the whole upload back, and it arrives in one piece.
    var res = try Rig.expectClean(testing.allocator, .{ .seed = 195, .profile = profiles.byName("lossy").?, .workload = .{ .up = 30_000, .down = 100, .pause = .{ .side = .server, .after = 2000, .for_us = 2_000_000 } } });
    defer res.deinit(testing.allocator);
    try testing.expect(res.time_us >= 2_000_000);
}

/// A toy that cannot do what most workloads want.
const Narrow = struct {
    pub const caps: api.Caps = .{};
};

test "sim: a workload a subject cannot do is told apart, and counted" {
    const Small = struct {
        pub const Rig2 = rigmod.Rig(Toy, Narrow);
    };
    var skipped: usize = 0;
    for (workloads) |named| {
        if (!Small.Rig2.supports(named.w)) skipped += 1;
    }
    // several streams, borrowed, reset, stop sending (twice), server closes (server streams).
    try testing.expectEqual(@as(usize, 6), skipped);
    try testing.expect(Small.Rig2.supports(.{}));
}

/// Flips only, so that a flipped bit is not lost among other damage.
const flipping: net.Profile = .{
    .name = "flipping",
    .up = .{ .delay_us = 10_000, .rate = 2_500_000, .flip_pm = 80 },
    .down = .{ .delay_us = 10_000, .rate = 2_500_000, .flip_pm = 80 },
};

const Planted = struct {
    defect: toy.Defect,
    profile: *const net.Profile,
    w: Workload = .{},
    /// The invariants that may catch it.
    by: []const anyerror,
    alloc_bound: usize = 4 << 20,
};

/// What the toy needs for 100 000 octets, with room to spare, and less than it leaks.
const tight_bound = 320_000;

fn planted() [12]Planted {
    const lossy = profiles.byName("lossy").?;
    const clean = profiles.byName("clean").?;
    return .{
        .{ .defect = .lost_retransmission, .profile = lossy, .by = &.{ error.Stalled, error.Incomplete } },
        .{ .defect = .wrong_offset, .profile = lossy, .by = &.{error.DataCorrupt} },
        .{ .defect = .timer_past, .profile = clean, .by = &.{error.TimerNotInFuture} },
        .{ .defect = .amplification, .profile = clean, .by = &.{error.Amplification} },
        .{ .defect = .leak, .profile = clean, .by = &.{error.Leak} },
        .{ .defect = .endless_transmit, .profile = clean, .by = &.{error.TransmitDoesNotEnd} },
        .{ .defect = .inflight_wrong, .profile = lossy, .by = &.{error.InFlightWrong} },
        .{ .defect = .accept_flipped, .profile = &flipping, .w = .{ .down = 60_000 }, .by = &.{ error.DataCorrupt, error.DataBeyondEnd, error.DataTruncated, error.Incomplete } },
        .{ .defect = .old_address, .profile = profiles.byName("rebind").?, .w = .{ .down = 200_000 }, .by = &.{ error.Stalled, error.Incomplete } },
        .{ .defect = .lost_last_ack, .profile = lossy, .w = .{ .up = 16_000, .down = 1000 }, .by = &.{ error.Stalled, error.Incomplete } },
        .{ .defect = .early_done, .profile = lossy, .w = .{ .down = 30_000, .borrowed = true }, .by = &.{error.DataCorrupt} },
        .{ .defect = .leak, .profile = clean, .w = .{ .down = 100_000 }, .by = &.{error.MemoryBound}, .alloc_bound = tight_bound },
    };
}

test "sim: the bound that catches the leak holds for the correct toy" {
    var res = try Rig.expectClean(testing.allocator, .{ .profile = profiles.byName("clean").?, .workload = .{ .down = 100_000 }, .alloc_bound = tight_bound });
    defer res.deinit(testing.allocator);
    try testing.expect(res.alloc_peak[0] > 100_000 and res.alloc_peak[0] <= tight_bound);
}

test "sim: every planted defect is found" {
    var shrunk_smaller: usize = 0;
    for (planted()) |d| {
        const config: toy.Config = .{ .defect = d.defect };
        var opts: Options = .{ .profile = d.profile, .workload = d.w, .client_ctx = &config, .server_ctx = &config, .alloc_bound = d.alloc_bound };
        var found = false;
        var seed: u64 = 1;
        while (!found and seed <= 60) : (seed += 1) {
            opts.seed = seed;
            var res = try Rig.run(testing.allocator, opts);
            defer res.deinit(testing.allocator);
            const violation = res.violation orelse continue;
            found = true;
            for (d.by) |e| {
                if (e == violation) break;
            } else {
                std.debug.print("{s}: caught as {s} at seed {d}\n", .{ @tagName(d.defect), @errorName(violation), seed });
                return error.TestUnexpectedResult;
            }
            const kept = try Rig.shrink(testing.allocator, opts, &res);
            defer testing.allocator.free(kept);
            if (kept.len < res.applied.len) shrunk_smaller += 1;
            // What is left still fails, the same way.
            var again_opts = opts;
            again_opts.allow = kept;
            var again = try Rig.run(testing.allocator, again_opts);
            defer again.deinit(testing.allocator);
            try testing.expectEqual(@as(?anyerror, violation), again.violation);
            if (testkit.getEnv(stats_on) != null) std.debug.print("{s}: {s} at seed {d}, impairments {d} -> {d}\n", .{
                @tagName(d.defect), @errorName(violation), seed, res.applied.len, kept.len,
            });
        }
        if (!found) {
            std.debug.print("{s}: not found\n", .{@tagName(d.defect)});
            return error.TestUnexpectedResult;
        }
    }
    try testing.expect(shrunk_smaller >= 5);
}

test "sim: the report of a failed run names the seed, the invariant and the last events" {
    const config: toy.Config = .{ .defect = .wrong_offset };
    var opts: Options = .{ .profile = profiles.byName("lossy").?, .server_ctx = &config };
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var seed: u64 = 1;
    while (seed <= 60) : (seed += 1) {
        opts.seed = seed;
        var res = try Rig.run(testing.allocator, opts);
        defer res.deinit(testing.allocator);
        if (res.violation == null) continue;
        try Rig.report(testing.allocator, &out.writer, opts, &res);
        break;
    }
    var head: [64]u8 = undefined;
    const text = out.written();
    try testing.expect(std.mem.find(u8, text, try std.mem.print(&head, "seed {d}, profile lossy", .{seed})) != null);
    try testing.expect(std.mem.find(u8, text, "quic sim: DataCorrupt at ") != null);
    try testing.expect(std.mem.find(u8, text, "shrunk to ") != null);
    try testing.expect(std.mem.find(u8, text, "down:loss#") != null);
    try testing.expect(std.mem.find(u8, text, "S>C ") != null);
    try testing.expect(std.mem.find(u8, text, "STREAM id=0 off=") != null);
}

test "sim: a seed gives one run, on every target and in every mode" {
    var all: std.hash.Wyhash = .init(0);
    for (&profiles.all) |*p| {
        var a = try Rig.expectClean(testing.allocator, .{ .seed = 7, .profile = p });
        defer a.deinit(testing.allocator);
        var b = try Rig.expectClean(testing.allocator, .{ .seed = 7, .profile = p });
        defer b.deinit(testing.allocator);
        try testing.expectEqual(a.fingerprint, b.fingerprint);
        try testing.expectEqual(a.events, b.events);
        all.update(std.mem.asBytes(&std.mem.nativeToLittle(u64, a.fingerprint)));
        var c = try Rig.expectClean(testing.allocator, .{ .seed = 8, .profile = p });
        defer c.deinit(testing.allocator);
        try testing.expect(a.fingerprint != c.fingerprint);
    }
    // Pinned: the same number in Debug and ReleaseSafe, on amd64, aarch64 and 32-bit x86. A change
    // of the rig, the toy or the codecs that changes what goes over the wire changes it.
    try testing.expectEqual(@as(u64, 1974612293676552699), all.final());
}

// `QUIC_SIM_BENCH=N`: N seeds of 1 MiB over the network with 10 % loss, and how long they took.
test "sim: a megabyte over a lossy network" {
    const bench = try envInt("QUIC_SIM_BENCH");
    const seeds = bench orelse 1;
    var datagrams: u64 = 0;
    var virtual: u64 = 0;
    var worst: i64 = 0;
    var total: i64 = 0;
    var seed: u64 = 1;
    while (seed <= seeds) : (seed += 1) {
        const t0 = std.Io.Clock.awake.now(testing.io);
        var res = try Rig.expectClean(testing.allocator, .{ .seed = seed, .profile = profiles.byName("lossy").?, .workload = .{ .down = 1 << 20 }, .alloc_bound = 8 << 20 });
        defer res.deinit(testing.allocator);
        try testing.expectEqual(@as(u64, 1 << 20), res.read[0]);
        const took = t0.durationTo(std.Io.Clock.awake.now(testing.io)).toMicroseconds();
        worst = @max(worst, took);
        total += took;
        datagrams += res.net.sent[0] + res.net.sent[1];
        virtual += res.time_us;
    }
    if (bench != null) std.debug.print("{d} seeds: {d} datagrams, {d} virtual ms, {d} real ms, worst seed {d} ms\n", .{
        seeds, datagrams, virtual / 1000, @divTrunc(total, 1000), @divTrunc(worst, 1000),
    });
}
