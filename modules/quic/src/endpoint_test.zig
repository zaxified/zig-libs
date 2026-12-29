// SPDX-License-Identifier: MIT

//! `Endpoint` with real connections, driven as a socket driver would (`sim/town.zig`).

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const quic = @import("root.zig");
const endpoint = @import("endpoint.zig");
const real = @import("sim/real.zig");
const town = @import("sim/town.zig");
const Town = town.Town;
const ms = town.ms;

/// A town and what it needs, for one test.
const Rig = struct {
    w: *real.World,
    t: *Town,

    fn init(o: town.Options) !Rig {
        const w: *real.World = try .create(testing.allocator);
        errdefer w.destroy();
        const t = try testing.allocator.create(Town);
        errdefer testing.allocator.destroy(t);
        try t.init(testing.allocator, w, o);
        return .{ .w = w, .t = t };
    }

    fn deinit(r: *Rig) void {
        r.t.deinit();
        testing.allocator.destroy(r.t);
        r.w.destroy();
    }
};

test "endpoint: a client and a server, one connection from Initial to release" {
    var r: Rig = try .init(.{});
    defer r.deinit();
    const n = try r.t.connect(0, .{ .octets = 100_000 });
    try r.t.finish(60_000 * ms);
    try testing.expectEqual(town.End.done, r.t.ends.items[n]);
    const s = r.t.server().e.stats();
    try testing.expectEqual(@as(u64, 1), s.accepted);
    try testing.expectEqual(@as(u32, 0), s.connections);
    try testing.expectEqual(@as(u64, 0), s.half_open.octets);
    try testing.expectEqual(@as(u32, 0), s.half_open.handshakes);
    try testing.expect(s.ended.octets_sent > 100_000);
    try testing.expect(r.t.hosts[1].token_len == @import("token.zig").new_token_len);
}

test "endpoint: hundreds of connections over a bad network, several workers and clients" {
    var r: Rig = try .init(.{ .workers = 4, .clients = 5, .loss = 20, .dup = 20, .late = 50, .jitter = 2 * ms, .full = 20 });
    defer r.deinit();
    for (0..300) |i| _ = try r.t.connect(i % 5, .{ .streams = @intCast(1 + i % 3), .octets = @intCast(100 * (i % 50)), .rounds = @intCast(1 + i % 3), .version = if (i % 4 == 0) .v2 else .v1 });
    try r.t.finish(120_000 * ms);
    try testing.expectEqual(@as(usize, 300), r.t.count(.done));
    try testing.expect(r.t.mixed_batches > 100 and r.t.sockets_full > 10);
}

/// One town drawn from `seed`, a few to a few hundred connections, and what must hold whatever happens.
fn anyTown(w: *real.World, t: *Town, seed: u64, sums: *Sums) !void {
    const count_all = testkit.getEnv("QUIC_SIM_STATS") != null;
    var prng: std.Random.DefaultPrng = .init(seed);
    const random = prng.random();
    const Pick = struct {
        fn of(r: std.Random, comptime T: type, items: []const T) T {
            return items[r.uintLessThan(usize, items.len)];
        }
    };
    const n: u32 = if (random.uintLessThan(u8, 40) == 0) 100 + random.uintLessThan(u32, 200) else 1 + random.uintLessThan(u32, 24);
    const streams: @FieldType(quic.connection.Config, "streams") = .{ .max_data = 60_000, .max_data_window = 120_000, .stream_data_bidi_local = 30_000, .stream_data_bidi_remote = 30_000, .send_stream_cap = 30_000, .send_conn_cap = 60_000 };
    const tight = random.uintLessThan(u8, 3) == 0;
    // Its own dice, so that the towns stay what they were.
    var more: std.Random.DefaultPrng = .init(~seed);
    const rebind = Pick.of(more.random(), u64, &.{ 0, 0, 100 * ms, 700 * ms, 4000 * ms });
    try t.init(testing.allocator, w, .{
        .seed = seed,
        .workers = Pick.of(random, u8, &.{ 1, 1, 2, 3, 8 }),
        .clients = 1 + random.uintLessThan(u8, 4),
        .server = .{
            .connection = undefined,
            .server = true,
            .max_connections = if (tight) 1 + random.uintLessThan(u32, 30) else 400,
            .max_waiting = if (tight) 1 + random.uintLessThan(u16, 4) else 64,
            .unproved_factor = 1 + more.random().uintLessThan(u8, 3),
            .retry_from = if (random.boolean()) .{ .handshakes = random.uintLessThan(u32, 10), .octets = Pick.of(random, u64, &.{ 1 << 20, 1 << 21, 1 << 22 }) } else .{ .handshakes = 1000, .octets = 32 << 20 },
            .drop_from = if (tight) .{ .handshakes = 5 + random.uintLessThan(u32, 30), .octets = 1 << 20 } else .{ .handshakes = 4000, .octets = 128 << 20 },
            .cid_len = Pick.of(random, u8, &.{ 8, 8, 12, 20 }),
            .spare_connections = Pick.of(random, u16, &.{ 0, 2, 64 }),
            .unix_at_zero = 1_797_984_000,
        },
        .client = .{ .connection = undefined, .server = false, .max_connections = 400, .cid_len = Pick.of(random, u8, &.{ 8, 8, 9, 20 }), .unix_at_zero = 0 },
        .server_connection = .{ .streams = streams, .idle_timeout_ms = 20_000 },
        .client_connection = .{ .streams = streams, .idle_timeout_ms = 20_000, .keep_alive_ms = if (rebind == 0) 0 else 1000 },
        .jitter = Pick.of(random, u64, &.{ 0, 0, 100_000, 5 * ms }),
        .loss = Pick.of(random, u16, &.{ 0, 0, 20, 100 }),
        .dup = Pick.of(random, u16, &.{ 0, 30 }),
        .late = Pick.of(random, u16, &.{ 0, 100 }),
        .full = Pick.of(random, u16, &.{ 0, 0, 50 }),
        .early = random.uintLessThan(u8, 3) == 0,
        .steered = random.uintLessThan(u8, 4) != 0,
        .rebind = rebind,
        .mtu = Pick.of(more.random(), usize, &.{ 65535, 1452, 1400, 1200 }),
        .wide = Pick.of(random, u16, &.{ 0, 500, 1000 }),
        .keeps_batch = random.boolean(),
        .minds_timers = random.boolean(),
        .book = true,
    });
    defer t.deinit();
    // `<seed>,<client>`: what became of its handshake.
    if (testkit.getEnv("QUIC_ENDPOINT_FOLLOW")) |text| {
        const at = std.mem.findScalar(u8, text, ',') orelse return error.InvalidArgument;
        if (seed == try std.fmt.parseInt(u64, text[0..at], 10)) t.follow = try std.fmt.parseInt(u32, text[at + 1 ..], 10);
    }
    for (0..n) |i| {
        if (random.uintLessThan(u8, 10) == 0) try t.run(random.uintLessThan(u64, 200 * ms));
        if (random.uintLessThan(u8, 20) == 0) t.shift = random.int(u8);
        _ = try t.connect(i % t.o.clients, .{
            .streams = 1 + random.uintLessThan(u8, 4),
            .octets = random.uintLessThan(u32, 8000),
            .rounds = 1 + random.uintLessThan(u8, 4),
            .version = if (random.uintLessThan(u8, 4) == 0) .v2 else .v1,
            .token = random.boolean(),
        });
    }
    try t.finish(300_000 * ms);
    sums.connections += n;
    for (std.enums.values(town.End)) |end| sums.ends[@backingInt(end)] += t.count(end);
    errdefer {
        std.debug.print("{d} connections, tight {}, options {any}\n", .{ n, tight, .{ t.o.workers, t.o.clients, t.o.steered, t.o.loss, t.o.jitter, t.o.late, t.o.full, t.o.early, t.o.rebind } });
        for (std.enums.values(town.End)) |end| std.debug.print("{t} {d}  ", .{ end, t.count(end) });
        for (t.ends.items, 0..) |end, k| if (end != .done and n < 30) std.debug.print("\nclient {d}: {t}", .{ k, end });
        for (t.workers) |*x| std.debug.print("\n{any}", .{x.e.stats()});
        std.debug.print("\n", .{});
    }
    // The token of a Retry names the port, and nobody follows a second Retry.
    const moved = if (rebind == 0) 0 else t.count(.bad_token);
    if (t.count(.running) + t.count(.bad_token) - moved + t.count(.reset) + t.count(.version) + t.count(.peer) + t.count(.local) != 0) return error.EndedBadly;
    // Too many changes in a row are looked at below, like losses.
    const late = if (rebind == 0) 0 else t.count(.no_handshake);
    const lost_touch = if (rebind == 0) 0 else t.count(.idle);
    if (!tight and t.count(.done) + moved + late + lost_touch != n and t.o.loss != 100) return error.NotAllDone;
    // Its NAT forgot it in the round trip of each of its last words: it probes ever more rarely, and heard nothing for 20 s.
    if (!tight and t.o.loss != 100) for (t.ends.items, t.stories.items) |end, *s| {
        if (end == .idle and s.nowhere < 4) return error.IdleWithoutReason;
    };
    for (t.ends.items, t.stories.items, 0..) |end, *s, k| if (end == .no_handshake) {
        const lost = s.lost[0] + s.lost[1];
        const by_limit = s.limited > lost;
        sums.silent[@intFromBool(by_limit)][@intFromBool(s.wide)][if (t.o.loss == 0) 0 else if (t.o.loss < 100) 1 else 2] += 1;
        if (count_all) std.debug.print("silent: seed {d} client {d}, {s}, loss {d}, wide {}, lost {any}, limited {d}, accepted {}\n", .{ seed, k, if (by_limit) "limit" else "loss", t.o.loss, s.wide, s.lost, s.limited, s.accepted != null });
        // It has asked at 0, 1, 3 and 7 seconds, and each time the network or a limit was in the way. Limits
        // are in the way in tight towns only. An answer to an address the client had before is a loss too.
        // So is a limit for whoever moved before it heard anything: there it is a new client.
        if (lost + (if (tight) s.limited else 0) < 4) return error.SilenceWithoutReason;
    };
    for (t.workers) |*x| {
        const s = x.e.stats();
        if (s.connections != 0 or s.waiting != 0 or s.half_open.handshakes != 0 or s.half_open.octets != 0 or x.e.inUse() != 0) return error.SomethingLeft;
        if (x.e.routes.len != 0 or x.e.timers.len != 0) return error.SomethingLeft;
        if (s.dropped_malformed != 0) return error.Malformed;
        inline for (.{ "retries", "resets", "refusals", "handed_over", "dropped_full", "dropped_waiting", "dropped_early", "junk" }) |name| @field(sums, name) += @field(s, name);
    }
    sums.mixed += t.mixed_batches;
    sums.full += t.sockets_full;
    sums.rebinds += t.rebinds;
    sums.batches_kept += t.batches_kept;
    sums.wide += t.wide;
}

const Sums = struct {
    connections: u64 = 0,
    ends: [@typeInfo(town.End).@"enum".field_names.len]u64 = @splat(0),
    retries: u64 = 0,
    resets: u64 = 0,
    refusals: u64 = 0,
    handed_over: u64 = 0,
    dropped_full: u64 = 0,
    dropped_waiting: u64 = 0,
    dropped_early: u64 = 0,
    junk: u64 = 0,
    mixed: u64 = 0,
    full: u64 = 0,
    rebinds: u64 = 0,
    batches_kept: u64 = 0,
    wide: u64 = 0,
    /// Handshakes that ran out of time: for losses or limits, X25519 or post-quantum, no loss, 2 %, 10 %.
    silent: [2][2][3]u64 = @splat(@splat(@splat(0))),
};

test "endpoint: datagrams at another worker's socket are handed over, once" {
    var r: Rig = try .init(.{ .workers = 3, .clients = 3, .steered = false });
    defer r.deinit();
    for (0..30) |i| _ = try r.t.connect(i % 3, .{ .octets = 5000, .rounds = 3 });
    // Between the Initials and the end of the handshake, then between rounds.
    for ([_]u64{ 15, 100, 100, 100 }) |pause| {
        try r.t.run(pause * ms);
        r.t.shift +%= 1;
    }
    try r.t.finish(60_000 * ms);
    try testing.expectEqual(@as(usize, 30), r.t.count(.done));
    try testing.expect(r.t.hops > 60);
    var sum: u64 = 0;
    for (r.t.hosts[0].workers) |*w| sum += w.e.stats().handed_over;
    try testing.expectEqual(r.t.hops, sum);
}

test "endpoint: any town, 30 seeds (20 in Debug) or QUIC_ENDPOINT_SEEDS" {
    const w: *real.World = try .create(testing.allocator);
    defer w.destroy();
    const t = try testing.allocator.create(Town);
    defer testing.allocator.destroy(t);
    // `<count>[,<first>]`
    const asked = testkit.getEnv("QUIC_ENDPOINT_SEEDS");
    var it = std.mem.splitScalar(u8, asked orelse if (@import("builtin").mode == .debug) "20" else "30", ',');
    const count = try std.fmt.parseInt(usize, it.first(), 10);
    const first = try std.fmt.parseInt(usize, it.next() orelse "0", 10);
    var sums: Sums = .{};
    for (first..first + count) |seed| anyTown(w, t, seed, &sums) catch |err| {
        std.debug.print("town seed {d}: {t}, a client closed with {?x}\n", .{ seed, err, t.fault });
        return err;
    };
    if (asked == null) return;
    std.debug.print("{d} towns, {d} connections, {d} of them with a post-quantum key share:", .{ count, sums.connections, sums.wide });
    for (std.enums.values(town.End), sums.ends) |end, k| std.debug.print(" {t} {d}", .{ end, k });
    std.debug.print("\n{any}\n", .{sums});
    for ([_][]const u8{ "losses", "limits" }, sums.silent) |why, x| std.debug.print("silent for {s}: X25519 {any}, post-quantum {any}, in towns with loss 0, 20, 100\n", .{ why, x[0], x[1] });
}
