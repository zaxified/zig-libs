// SPDX-License-Identifier: MIT

//! One session, written against the contract, over both transports: the same plan has the same end.

const std = @import("std");
const testing = std.testing;
const toy = @import("toy.zig");
const StreamsTransport = @import("streams_transport.zig").StreamsTransport;
const SocketModel = @import("socket_model.zig").SocketModel;
const both = .{ StreamsTransport, SocketModel };

/// What the plan alone says becomes of a request.
pub fn expected(r: toy.Request) toy.Outcome {
    return switch (r.action) {
        .answer, .answer_early => .complete,
        .cancel => .cancelled,
        .refuse => .{ .reset = toy.code.rejected },
    };
}

fn expectOutcomes(report: *const toy.Report, plan: toy.Plan) !void {
    for (plan.requests, report.outcomes[0..plan.requests.len]) |r, got| try testing.expectEqual(expected(r), got);
}

test "every kind of request ends the same over both transports" {
    const plan: toy.Plan = .{ .requests = &.{
        .{ .size = 0, .reply = 0 },
        .{ .size = 5000, .reply = 3 },
        .{ .size = 1, .reply = 20_000 },
        .{ .size = 9000, .reply = 100, .action = .cancel, .at = 4000 },
        .{ .size = 9000, .reply = 100, .action = .refuse, .at = 1000 },
        .{ .size = 9000, .reply = 6000, .action = .answer_early, .at = 10 },
        .{ .size = 3000, .reply = 3000, .reader = .slow },
        .{ .size = 700, .reply = 700, .action = .cancel, .at = 0 },
        .{ .size = 3000, .reply = 1, .reader = .waits },
    }, .max_streams_bidi = 9 };
    inline for (both) |T| {
        for (0..50) |seed| {
            const report = try toy.run(T, testing.allocator, seed, plan);
            try testing.expect(!report.standstill);
            try expectOutcomes(&report, plan);
        }
    }
}

test "more requests than the peer allows at once" {
    var requests: [toy.max_requests]toy.Request = @splat(.{ .size = 300, .reply = 300 });
    requests[3].action = .cancel;
    requests[4].action = .refuse;
    const plan: toy.Plan = .{ .requests = &requests, .max_streams_bidi = 2 };
    inline for (both) |T| {
        const report = try toy.run(T, testing.allocator, 7, plan);
        try expectOutcomes(&report, plan);
        try testing.expect(report.opens_refused != 0);
    }
}

test "standstill: a stream that waits for the others may not leave its octets in the transport" {
    var plan: toy.Plan = .{
        .requests = &.{ .{ .size = 3000, .reply = 10, .reader = .waits }, .{ .size = 30_000, .reply = 10 }, .{ .size = 30_000, .reply = 10 } },
        .stream_buffer = 2048,
    };
    for (0..30) |seed| {
        // The rule followed: everything completes over both.
        plan.follow_rule = true;
        inline for (both) |T| {
            const report = try toy.run(T, testing.allocator, seed, plan);
            try testing.expect(!report.standstill);
            try expectOutcomes(&report, plan);
            // Only where it is needed.
            try testing.expectEqual(T == SocketModel, report.held != 0);
        }
        // Not followed: fine over our streams, the end over the kernel's.
        plan.follow_rule = false;
        try testing.expect(!(try toy.run(StreamsTransport, testing.allocator, seed, plan)).standstill);
        const report = try toy.run(SocketModel, testing.allocator, seed, plan);
        try testing.expect(report.standstill);
        try testing.expectEqual(toy.Outcome.pending, report.outcomes[0]);
    }
}

test "a stream that waits and brings more than the session keeps is given up, the others go on" {
    const plan: toy.Plan = .{
        .requests = &.{ .{ .size = 30_000, .reply = 10, .reader = .waits }, .{ .size = 30_000, .reply = 10 }, .{ .size = 30_000, .reply = 10 } },
        .hold = 4096,
    };
    for (0..20) |seed| {
        const report = try toy.run(SocketModel, testing.allocator, seed, plan);
        try testing.expectEqual(toy.Outcome{ .reset = toy.code.excessive_load }, report.outcomes[0]);
        try testing.expectEqual(toy.Outcome.complete, report.outcomes[1]);
        try testing.expectEqual(toy.Outcome.complete, report.outcomes[2]);
        // Per stream, it simply waits.
        const ours = try toy.run(StreamsTransport, testing.allocator, seed, plan);
        try expectOutcomes(&ours, plan);
    }
}

test "a reader that is only slow gets every octet of a body larger than all buffers" {
    const plan: toy.Plan = .{
        .requests = &.{ .{ .size = 200_000, .reply = 10, .reader = .slow }, .{ .size = 3000, .reply = 5000 }, .{ .size = 3000, .reply = 5000 } },
        .slice = 700,
    };
    inline for (both) |T| {
        for (0..5) |seed| {
            const report = try toy.run(T, testing.allocator, seed, plan);
            try testing.expect(!report.standstill);
            try expectOutcomes(&report, plan);
            // Nothing was taken aside, nothing given up.
            try testing.expectEqual(@as(u32, 0), report.held);
            try testing.expect(report.turns >= 200_000 / 700);
        }
    }
}

test "a close at any moment: an answer is whole or not there, and both sides hear of it" {
    var plan: toy.Plan = .{ .requests = &.{
        .{ .size = 2000, .reply = 2000 },
        .{ .size = 10, .reply = 4000 },
        .{ .size = 1000, .reply = 10, .action = .cancel, .at = 500 },
        .{ .size = 1000, .reply = 10, .action = .refuse, .at = 500 },
    } };
    inline for (both) |T| {
        var complete: u32 = 0;
        var aborted: u32 = 0;
        var late: u32 = 0;
        for (0..200) |seed| {
            plan.close = .{ .side = if (seed % 2 == 0) .client else .server, .after = @intCast(1 + seed / 10) };
            const report = try toy.run(T, testing.allocator, seed, plan);
            if (report.closed[0] == null) { // over before the event it waited for
                try expectOutcomes(&report, plan);
                continue;
            }
            late += report.read_after_close;
            for (plan.requests, report.outcomes[0..plan.requests.len]) |r, got| switch (got) {
                .aborted => aborted += 1,
                .pending => {}, // never opened
                else => {
                    try testing.expectEqual(expected(r), got);
                    complete += 1;
                },
            };
        }
        errdefer std.debug.print("{s}: {d} complete, {d} aborted, {d} read late\n", .{ @typeName(T), complete, aborted, late });
        try testing.expect(complete != 0 and aborted != 0 and late != 0);
    }
}

test "early data: accepted requests are marked, rejected ones are sent again" {
    var plan: toy.Plan = .{ .requests = &.{ .{ .size = 2000, .reply = 2000 }, .{ .size = 10, .reply = 4000 } } };
    inline for (both) |T| {
        for ([_]@FieldType(toy.Plan, "early_data"){ .none, .accepted, .rejected }) |early| {
            plan.early_data = early;
            plan.handshake = 50;
            const report = try toy.run(T, testing.allocator, 3, plan);
            try expectOutcomes(&report, plan);
            try testing.expectEqual(@as(u32, if (early == .accepted) 2 else 0), report.early);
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
