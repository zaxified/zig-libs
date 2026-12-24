// SPDX-License-Identifier: MIT

//! The attack scripts. Against the toy: those it has the bound for. The others are run too, to show
//! that they are well formed and reach the server.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const rigmod = @import("rig.zig");
const net = @import("net.zig");
const toy = @import("toy.zig");
const adv = @import("adversary.zig");
const scripts = @import("scripts.zig");
const api = @import("api.zig");
const packet = @import("../packet.zig");

const Rig = rigmod.Rig(adv.Adversary, toy.Toy);

fn toySession(setup: api.Setup, out: *adv.Session) void {
    toy.Toy.traceKeys(setup, &out.keys);
}

/// No queue: a flood arrives as it was sent.
const open_road: net.Profile = .{ .name = "open", .up = .{}, .down = .{} };

fn options(script: *const adv.Script, expect: scripts.Expect, config: *const toy.Config) rigmod.Options {
    return .{
        .profile = &open_road,
        .workload = .{ .down = 64 << 10, .up = 0 },
        .client_app = false,
        .client_ctx = script,
        .server_ctx = config,
        .alloc_bound = expect.max_alloc,
        // The adversary keeps what it sent; only the server is judged.
        .client_alloc_bound = 4 << 20,
        .expect_complete = false,
    };
}

test "sim: the attack scripts against the toy" {
    var ran: usize = 0;
    var waiting: usize = 0;
    const config: toy.Config = .{};
    for (scripts.all) |s| {
        var seen: adv.Observed = .{};
        const script: adv.Script = .{ .actions = s.actions, .session = toySession, .observed = &seen };
        // What the script itself may hold is not the server's.
        var res = try Rig.run(testing.allocator, options(&script, s.expect, &config));
        defer res.deinit(testing.allocator);
        errdefer std.debug.print("row {d}, {s}: {?} close={?d} octets={d}\n", .{ s.row, s.name, res.violation, seen.close_code, seen.octets });
        // Whatever the script, no invariant of the rig is broken by the server.
        try testing.expectEqual(@as(?anyerror, null), res.violation);
        try testing.expect(seen.sent > 0 and res.net.delivered[0] == seen.sent);
        switch (s.needs) {
            .toy => {
                try scripts.verify(s.expect, &seen, res.closed[1]);
                ran += 1;
            },
            .connection => waiting += 1,
        }
    }
    if (testkit.getEnv("QUIC_SIM_STATS") != null) std.debug.print("scripts: {d} checked against the toy, {d} for the connection only\n", .{ ran, waiting });
    try testing.expectEqual(@as(usize, 14), ran);
    try testing.expectEqual(@as(usize, 7), waiting);
}

test "sim: every transport row of the attack list has a script" {
    for ([_]u8{ 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 22, 31 }) |row| {
        for (scripts.all) |s| {
            if (s.row == row) break;
        } else return error.RowWithoutScript;
    }
}

test "sim: a script fails on a server without the bound" {
    // Row 1 against a toy that forgot the 3x limit: the rig stops it on the wire.
    const config: toy.Config = .{ .defect = .amplification };
    var seen: adv.Observed = .{};
    const script: adv.Script = .{ .actions = scripts.all[0].actions, .session = toySession, .observed = &seen };
    var res = try Rig.run(testing.allocator, options(&script, scripts.all[0].expect, &config));
    defer res.deinit(testing.allocator);
    try testing.expectEqual(@as(?anyerror, error.Amplification), res.violation);
}

test "sim: the expectations tell every failure apart" {
    const seen: adv.Observed = .{ .octets = 100, .path_responses = 2, .max_ack_ranges = 40, .close_code = 3, .close_transport = true };
    try testing.expectError(error.NotClosed, scripts.verify(.{ .close = 3 }, &.{}, null));
    try testing.expectError(error.WrongCloseCode, scripts.verify(.{ .close = 4 }, &seen, null));
    try testing.expectError(error.WrongCloseCode, scripts.verify(.{ .close = 3 }, &.{ .close_code = 3 }, null));
    try scripts.verify(.{ .close = 3, .closes = true, .max_octets = 100, .max_path_responses = 2, .max_ack_ranges = 40 }, &seen, null);
    try testing.expectError(error.NotClosed, scripts.verify(.{ .closes = true }, &.{}, null));
    try testing.expectError(error.ClosedForNothing, scripts.verify(.{ .stays_open = true }, &seen, null));
    try testing.expectError(error.ClosedForNothing, scripts.verify(.{ .stays_open = true }, &.{}, "local"));
    try scripts.verify(.{ .stays_open = true }, &.{}, "idle_timeout");
    try scripts.verify(.{ .stays_open = true }, &.{}, null);
    try testing.expectError(error.NotClosed, scripts.verify(.{ .idle = true }, &.{}, null));
    try testing.expectError(error.WrongCloseCode, scripts.verify(.{ .idle = true }, &.{}, "peer"));
    try scripts.verify(.{ .idle = true }, &.{}, "idle_timeout");
    try testing.expectError(error.TooMuchSent, scripts.verify(.{ .max_octets = 99 }, &seen, null));
    try testing.expectError(error.TooManyPathResponses, scripts.verify(.{ .max_path_responses = 1 }, &seen, null));
    try testing.expectError(error.TooManyAckRanges, scripts.verify(.{ .max_ack_ranges = 39 }, &seen, null));
}

test "sim: the adversary writes long headers the codec reads back" {
    var seen: adv.Observed = .{};
    const script: adv.Script = .{ .actions = &.{ .{ .send = .{ .space = .initial, .frames = &.{.ping}, .pad_to = 1200 } }, .{ .acknowledge = true }, .{ .send = .{ .frames = &.{.ping}, .pn = 9 } }, .{ .move = 1 }, .{ .replay = 0 } }, .session = toySession, .observed = &seen };
    var a = try adv.Adversary.init(testing.allocator, .{ .side = .client, .local = api.address(100, 1), .remote = api.address(1, 443), .seed = 5, .now = 1000, .ctx = &script });
    defer a.deinit();
    a.handleTimeout(1000);
    try testing.expectEqual(@as(?api.Instant, null), a.nextTimeout());
    var out: [2048]u8 = undefined;
    const first = a.transmit(1000, &out, 8).?;
    try testing.expectEqual(@as(usize, 1200), first.len);
    const p = try packet.parse(out[0..first.len], .{ .short_dcid_len = 8 });
    try testing.expectEqual(@as(usize, 1200), p.initial.bytes.len);
    try testing.expect(a.transmit(1000, &out, 8) != null);
    const third = a.transmit(1000, &out, 8).?;
    try testing.expectEqual(@as(usize, 1200), third.len);
    try testing.expect(api.sameAddress(third.local, net.client_local[1]));
    try testing.expect(a.transmit(1000, &out, 8) == null);
    try testing.expectEqual(@as(u62, 10), a.next_pn[0]);
}

const real = @import("real.zig");
const turncoat = @import("turncoat.zig");
const RealRig = rigmod.Rig(turncoat.Turncoat, real.Subject);

test "sim: the attack scripts against the connection" {
    const world: *real.World = try .create(testing.allocator);
    defer world.destroy();
    const honest: real.Setup = .{ .world = world };
    var ran: usize = 0;
    for (scripts.all) |s| {
        // The handshake proves the address; the unit tests hold a server back before it.
        if (s.row == 1) continue;
        var seen: adv.Observed = .{};
        const script: adv.Script = .{ .actions = s.actions, .session = toySession, .observed = &seen };
        const client: turncoat.Setup = .{ .real = &honest, .script = &script };
        var res = try RealRig.run(testing.allocator, .{
            .profile = &open_road,
            .workload = .{ .down = 64 << 10, .up = 0 },
            .client_app = false,
            .client_ctx = &client,
            .server_ctx = &honest,
            // The handshake is in it.
            .alloc_bound = @max(s.expect.max_alloc, 256 << 10),
            .client_alloc_bound = 4 << 20,
            .expect_complete = false,
        });
        defer res.deinit(testing.allocator);
        errdefer std.debug.print("row {d}, {s}: {?} close={?d} octets={d} closed={?s}\n", .{ s.row, s.name, res.violation, seen.close_code, seen.octets, res.closed[1] });
        try testing.expectEqual(@as(?anyerror, null), res.violation);
        try testing.expect(seen.sent > 0);
        try scripts.verify(s.expect, &seen, res.closed[1]);
        ran += 1;
    }
    try testing.expectEqual(scripts.all.len - 1, ran);
}
