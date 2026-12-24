// SPDX-License-Identifier: MIT

//! One session, written against the contract, over both transports: the same plan has the same end.

const std = @import("std");
const testing = std.testing;
const toy = @import("toy.zig");
const StreamsTransport = @import("streams_transport.zig").StreamsTransport;
const SocketModel = @import("socket_model.zig").SocketModel;
const both = .{ StreamsTransport, SocketModel };

/// What the plan alone says becomes of a request, if the session has room for what it takes aside.
pub fn expected(r: toy.Request) toy.Outcome {
    if (r.reader == .stuck and r.action != .cancel) return .{ .reset = toy.code.excessive_load };
    return switch (r.action) {
        .answer, .echo, .answer_early => if (r.drop_at == null) .complete else .cancelled,
        .cancel => .cancelled,
        .refuse => .{ .reset = toy.code.rejected },
    };
}

/// May the session give it up? Which octets have to be taken aside is chance, how many is not.
fn mayGiveUp(r: toy.Request, plan: toy.Plan) bool {
    return r.reader == .stuck or ((r.reader == .waits or r.action == .echo) and r.size + 4 > plan.hold);
}

/// Everything in the report has to follow from the plan. A close cuts off what was not delivered, and
/// nothing else.
pub fn checkReport(plan: toy.Plan, report: *const toy.Report) !void {
    errdefer std.debug.print("{any}\n", .{plan});
    if (report.standstill) return error.Standstill;
    const closed = report.closed[0] != null;
    if (closed and plan.close == null) return error.ClosedForNoReason;
    for (plan.requests, 0..) |r, i| {
        errdefer std.debug.print("request {d} ended {any}, stops {any} {any}\n", .{ i, report.outcomes[i], report.stops[0][i], report.stops[1][i] });
        const given_up = mayGiveUp(r, plan);
        // Its own close takes from the asking side what it has not read yet.
        const cut = closed and (plan.close.?.side == r.from or !report.delivered[i]);
        const right = switch (report.outcomes[i]) {
            .aborted, .pending => cut,
            .reset => |c| if (c == toy.code.excessive_load) given_up else std.meta.eql(expected(r), report.outcomes[i]),
            else => std.meta.eql(expected(r), report.outcomes[i]),
        };
        if (!right) return error.WrongOutcome;
        // The stop may come too late to be heard; what is heard has its cause in the plan.
        const asker = @backingInt(r.from);
        if (report.stops[asker][i]) |c| if (!switch (c) {
            toy.code.excessive_load => given_up,
            toy.code.rejected => r.action == .refuse,
            toy.code.no_error => r.action == .answer_early or (r.action == .echo and r.drop_at != null),
            else => false,
        }) return error.WrongStopCode;
        if (report.stops[1 - asker][i]) |c| {
            if (c != toy.code.cancelled or (r.action != .cancel and r.drop_at == null)) return error.WrongStopCode;
        }
    }
}

test "every kind of request ends the same over both transports" {
    const plan: toy.Plan = .{ .requests = &.{
        .{ .size = 0, .reply = 0 },
        .{ .size = 5000, .reply = 3 },
        .{ .size = 1, .reply = 20_000 },
        .{ .size = 9000, .reply = 100, .action = .cancel, .at = 4000 },
        .{ .size = 9000, .reply = 100, .action = .refuse, .at = 1000 },
        .{ .size = 20_000, .reply = 6000, .action = .answer_early, .at = 10 },
        .{ .size = 3000, .reply = 3000, .reader = .slow },
        .{ .size = 700, .reply = 700, .action = .cancel, .at = 0 },
        .{ .size = 3000, .reply = 1, .reader = .waits },
        .{ .size = 20_000, .reply = 0, .action = .echo },
        .{ .size = 20_000, .reply = 0, .action = .echo, .drop_at = 9000 },
        .{ .size = 5, .reply = 20_000, .drop_at = 7000 },
        .{ .size = 5, .reply = 20_000, .drop_at = 0 },
        .{ .size = 9000, .reply = 5, .reader = .stuck },
        .{ .from = .server, .size = 5000, .reply = 5000 },
        .{ .from = .server, .size = 20_000, .reply = 0, .action = .echo },
        .{ .from = .server, .size = 9000, .reply = 100, .action = .refuse, .at = 1000 },
        .{ .from = .server, .size = 3000, .reply = 1, .reader = .waits },
        .{ .from = .server, .size = 300, .reply = 20_000, .drop_at = 7000 },
    }, .hold = 21_000 };
    var heard: [4]u32 = @splat(0);
    inline for (both) |T| {
        for (0..50) |seed| {
            const report = try toy.run(T, testing.allocator, seed, plan);
            try checkReport(plan, &report);
            // Too large to have left before the stop, and no reset beside it that could hide it.
            const client, const server = report.stops;
            try testing.expectEqual(@as(?u62, toy.code.no_error), client[5]);
            try testing.expectEqual(@as(?u62, toy.code.cancelled), server[12]);
            try testing.expectEqual(@as(?u62, toy.code.cancelled), client[18]);
            for (&heard, [_]?u62{ client[4], server[11], client[13], server[16] }) |*n, c| n.* += @intFromBool(c != null);
        }
    }
    for (heard) |n| try testing.expect(n != 0);
}

test "more requests than the peer allows at once" {
    var requests: [toy.max_requests]toy.Request = @splat(.{ .size = 300, .reply = 300 });
    requests[3].action = .cancel;
    requests[4].action = .refuse;
    const plan: toy.Plan = .{ .requests = &requests, .max_streams_bidi = 2 };
    inline for (both) |T| {
        const report = try toy.run(T, testing.allocator, 7, plan);
        try checkReport(plan, &report);
        try testing.expect(report.opens_refused != 0);
    }
}

test "standstill: a stream that waits for others may not leave its octets in the transport" {
    var plan: toy.Plan = .{
        .requests = &.{ .{ .size = 3000, .reply = 10, .reader = .waits }, .{ .size = 30_000, .reply = 10 }, .{ .size = 30_000, .reply = 10 } },
        .stream_buffer = 2048,
        .patience = null,
    };
    for (0..30) |seed| {
        // The rule followed: everything completes over both.
        plan.follow_rule = true;
        inline for (both) |T| {
            const report = try toy.run(T, testing.allocator, seed, plan);
            try checkReport(plan, &report);
            try testing.expect(report.held != 0);
        }
        // Not followed: one such stream is fine over our streams, the end over the kernel's.
        plan.follow_rule = false;
        try testing.expect(!(try toy.run(StreamsTransport, testing.allocator, seed, plan)).standstill);
        const report = try toy.run(SocketModel, testing.allocator, seed, plan);
        try testing.expect(report.standstill);
        try testing.expectEqual(toy.Outcome.pending, report.outcomes[0]);
    }
}

test "standstill: several such streams fill the connection's window whatever the caps say" {
    const waits: toy.Request = .{ .size = 3000, .reply = 10, .reader = .waits };
    var plan: toy.Plan = .{
        .requests = &.{ waits, waits, waits, waits, .{ .size = 30_000, .reply = 10 } },
        .stream_buffer = 2048,
        .connection_buffer = 3 * 2048,
        .patience = null,
    };
    for (0..30) |seed| {
        inline for (both) |T| {
            plan.follow_rule = true;
            const report = try toy.run(T, testing.allocator, seed, plan);
            try checkReport(plan, &report);
            plan.follow_rule = false;
            try testing.expect((try toy.run(T, testing.allocator, seed, plan)).standstill);
        }
    }
}

test "standstill: waiting for room to write is waiting for the connection" {
    // Each side echoes what the other sends, and reads the echo of its own at once.
    var plan: toy.Plan = .{
        .requests = &.{
            .{ .size = 40_000, .reply = 0, .action = .echo },
            .{ .size = 40_000, .reply = 0, .action = .echo },
            .{ .from = .server, .size = 40_000, .reply = 0, .action = .echo },
            .{ .from = .server, .size = 40_000, .reply = 0, .action = .echo },
        },
        .hold = 50_000,
        .patience = null,
    };
    var stood: [2]u32 = @splat(0);
    for (0..30) |seed| {
        inline for (both, &stood) |T, *n| {
            plan.follow_rule = true;
            const report = try toy.run(T, testing.allocator, seed, plan);
            try checkReport(plan, &report);
            plan.follow_rule = false;
            n.* += @intFromBool((try toy.run(T, testing.allocator, seed, plan)).standstill);
        }
    }
    try testing.expect(stood[1] != 0);
}

test "standstill: only a clock of the session's own ends a reader that is stuck" {
    var plan: toy.Plan = .{ .requests = &.{
        .{ .size = 3000, .reply = 10, .reader = .stuck },
        .{ .size = 30_000, .reply = 10 },
        .{ .size = 30_000, .reply = 10 },
    } };
    for (0..30) |seed| {
        inline for (both) |T| {
            plan.patience = 20;
            var report = try toy.run(T, testing.allocator, seed, plan);
            try checkReport(plan, &report);
            try testing.expectEqual(expected(plan.requests[0]), report.outcomes[0]);
            // Without it: nobody else goes on where the reading is one for all.
            plan.patience = null;
            report = try toy.run(T, testing.allocator, seed, plan);
            try testing.expect(report.standstill);
            const others: toy.Outcome = if (T.caps.per_stream_backpressure) .complete else .pending;
            for (report.outcomes[1..3]) |o| try testing.expectEqual(others, o);
        }
    }
}

test "the limits are not known before the handshake completes: open later" {
    const plan: toy.Plan = .{
        .requests = &.{ .{ .size = 3000, .reply = 10 }, .{ .from = .server, .size = 3000, .reply = 10 } },
        .limits_at_handshake = true,
        .handshake = 10,
    };
    inline for (both) |T| {
        for (0..20) |seed| {
            const report = try toy.run(T, testing.allocator, seed, plan);
            try checkReport(plan, &report);
            // Both kinds of stream at both ends, and once each: nobody asks again before the event.
            try testing.expectEqual(@as(u32, 4), report.opens_refused);
        }
    }
}

test "a stream that waits and brings more than the session keeps is given up, the others go on" {
    const plan: toy.Plan = .{
        .requests = &.{ .{ .size = 30_000, .reply = 10, .reader = .waits }, .{ .size = 30_000, .reply = 10 }, .{ .size = 30_000, .reply = 10 } },
        .hold = 4096,
        .patience = null,
    };
    inline for (both) |T| {
        for (0..20) |seed| {
            const report = try toy.run(T, testing.allocator, seed, plan);
            try checkReport(plan, &report);
            try testing.expectEqual(toy.Outcome{ .reset = toy.code.excessive_load }, report.outcomes[0]);
        }
    }
}

test "an echo is given up when its output waits and its room is full, not before" {
    var plan: toy.Plan = .{
        .requests = &.{
            .{ .size = 40_000, .reply = 0, .action = .echo },
            .{ .size = 40_000, .reply = 0, .action = .echo },
            .{ .from = .server, .size = 40_000, .reply = 0, .action = .echo },
            .{ .from = .server, .size = 40_000, .reply = 0, .action = .echo },
        },
        .hold = 1000,
        .patience = null,
    };
    var given_up: u32 = 0;
    for (0..30) |seed| {
        inline for (both) |T| {
            const report = try toy.run(T, testing.allocator, seed, plan);
            try checkReport(plan, &report);
            for (report.outcomes[0..4]) |o| given_up += @intFromBool(o != .complete);
        }
    }
    try testing.expect(given_up != 0);
    // Always room to write: more comes in a turn than it keeps, and it goes on.
    plan.requests = plan.requests[0..1];
    plan.connection_buffer = 100_000;
    plan.luck = false;
    const report = try toy.run(SocketModel, testing.allocator, 1, plan);
    try testing.expectEqual(toy.Outcome.complete, report.outcomes[0]);
}

test "an echo whose output was refused waits for an event, which its own unread input may hold up" {
    const dropped: toy.Request = .{ .size = 9000, .reply = 0, .action = .echo, .drop_at = 700 };
    const plan: toy.Plan = .{ .requests = &.{ dropped, dropped, dropped }, .hold = 600, .stream_buffer = 1024, .patience = null };
    for (0..200) |seed| {
        inline for (both) |T| {
            const report = try toy.run(T, testing.allocator, seed, plan);
            try checkReport(plan, &report);
        }
    }
}

test "what is lent is bounded by the session, no transport does it" {
    const large: toy.Request = .{ .size = 10, .reply = 20_000 };
    const plan: toy.Plan = .{ .requests = &.{ large, large, large, large }, .connection_buffer = 16_384 };
    const report = try toy.run(StreamsTransport, testing.allocator, 1, plan);
    try checkReport(plan, &report);
    try testing.expectEqual(toy.most_lent, report.lent);
}

test "a breach the model notices fails the run" {
    var pair: SocketModel.Pair = undefined;
    try pair.init(testing.allocator, 1, .{});
    defer pair.deinit();
    try toy.blameless(&pair.client);
    pair.client.consume(.init(.client, .bidi, 0), 0);
    try testing.expectError(error.Misuse, toy.blameless(&pair.client));
}

test "a reader that is only slow gets every octet of a body larger than all buffers" {
    const plan: toy.Plan = .{
        .requests = &.{ .{ .size = 200_000, .reply = 10, .reader = .slow }, .{ .size = 3000, .reply = 5000 }, .{ .size = 3000, .reply = 5000 } },
        .slice = 700,
    };
    inline for (both) |T| {
        for (0..5) |seed| {
            const report = try toy.run(T, testing.allocator, seed, plan);
            try checkReport(plan, &report);
            // Nothing was taken aside, nothing given up.
            try testing.expectEqual(@as(u32, 0), report.held);
            try testing.expect(report.turns >= 200_000 / 700);
        }
    }
}

test "a close at any moment: an answer is whole or not there, and both sides hear of it" {
    var plan: toy.Plan = .{
        .requests = &.{
            .{ .size = 2000, .reply = 2000 },
            .{ .size = 10, .reply = 4000 },
            .{ .size = 1000, .reply = 10, .action = .cancel, .at = 500 },
            .{ .size = 1000, .reply = 10, .action = .refuse, .at = 500 },
            .{ .from = .server, .size = 10, .reply = 4000 },
            .{ .from = .server, .size = 4000, .reply = 0, .action = .echo },
            // No answer comes, so there is none to have enough of, not even at the close.
            .{ .size = 9, .reply = 12, .reader = .stuck, .drop_at = 0 },
        },
    };
    inline for (both) |T| {
        var complete: u32 = 0;
        var aborted: u32 = 0;
        var late: u32 = 0;
        var kept: u32 = 0;
        for (0..200) |seed| {
            plan.close = .{ .side = if (seed % 2 == 0) .client else .server, .after = @intCast(1 + seed / 2) };
            const report = try toy.run(T, testing.allocator, seed, plan);
            if (report.closed[0] == null) { // over before the event it waited for
                var whole = plan;
                whole.close = null;
                try checkReport(whole, &report);
                continue;
            }
            late += report.read_after_close;
            try checkReport(plan, &report);
            for (plan.requests, report.outcomes[0..plan.requests.len], report.delivered[0..plan.requests.len]) |r, got, delivered| {
                aborted += @intFromBool(got == .aborted);
                complete += @intFromBool(got == .complete);
                kept += @intFromBool(delivered and plan.close.?.side != r.from);
            }
        }
        errdefer std.debug.print("{s}: {d} complete, {d} aborted, {d} read late\n", .{ @typeName(T), complete, aborted, late });
        try testing.expect(complete != 0 and aborted != 0 and late != 0 and kept != 0);
    }
}

test "early data: accepted requests are marked, rejected ones are sent again" {
    var plan: toy.Plan = .{ .requests = &.{ .{ .size = 2000, .reply = 2000 }, .{ .size = 10, .reply = 4000 }, .{ .size = 900, .reply = 0, .action = .cancel, .at = 0 } } };
    inline for (both) |T| {
        for ([_]@FieldType(toy.Plan, "early_data"){ .none, .accepted, .rejected }) |early| {
            plan.early_data = early;
            plan.handshake = 50;
            const report = try toy.run(T, testing.allocator, 3, plan);
            try checkReport(plan, &report);
            try testing.expectEqual(@as(u32, if (early == .accepted) 3 else 0), report.early);
        }
    }
}

test "the model depends on nothing but its seed" {
    const plan: toy.Plan = .{ .requests = &.{ .{ .size = 5000, .reply = 5000 }, .{ .size = 5000, .reply = 5000 } } };
    const a = try toy.run(SocketModel, testing.allocator, 11, plan);
    const b = try toy.run(SocketModel, testing.allocator, 11, plan);
    const c = try toy.run(SocketModel, testing.allocator, 12, plan);
    try testing.expectEqual(a, b);
    try testing.expect(a.trace != c.trace);
    try testing.expect(a.writes_short != 0);
}

test "memory may run out at any point, and nothing is left behind" {
    const plan: toy.Plan = .{ .requests = &.{
        .{ .size = 1500, .reply = 1500 },
        .{ .size = 600, .reply = 10, .reader = .waits },
        .{ .size = 600, .reply = 10, .action = .cancel, .at = 300 },
    } };
    inline for (both) |T| {
        var fail: usize = 0;
        var closed: u32 = 0;
        var failed: u32 = 0;
        while (true) : (fail += 1) {
            var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail });
            const report = toy.run(T, failing.allocator(), 5, plan) catch |err| switch (err) {
                error.OutOfMemory => {
                    failed += 1;
                    continue;
                },
                else => return err,
            };
            if (!failing.has_induced_failure) break;
            // The transport ran out inside: the connection closed.
            if (report.closed[0] != null) closed += 1;
        }
        try testing.expect(failed != 0);
        try testing.expect(closed != 0);
    }
}
