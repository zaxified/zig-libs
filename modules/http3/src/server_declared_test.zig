// SPDX-License-Identifier: MIT

//! A request whose head declares more octets than its limit allows, the route's (`Options.body_limits`) or else the
//! connection's (`Options.max_body_bytes`): it is answered 413 when the head is taken in, before an octet of its body
//! is kept, its handler does not run, and only its stream is asked to stop.

const std = @import("std");
const testing = std.testing;
const code = @import("error_code.zig");
const harness = @import("server_harness.zig");
const state = @import("server_state_test.zig");
const Rig = harness.Rig;
const Probe = state.Probe;
const both = harness.both;

fn declared(comptime path: []const u8, length: []const u8) [5]harness.Field {
    const f = state.postTo(path);
    return .{ f[0], f[1], f[2], f[3], harness.field("content-length", length) };
}

fn is413(fields: []const u8) bool {
    return std.mem.startsWith(u8, fields, ":status: 413\n");
}

const Limit = enum { route, connection };

fn Setup(comptime T: type) type {
    return struct {
        p: Probe,
        r: Rig(T),

        /// `/own` may bring 8 octets and the connection 1 MiB, or every route the connection's 1000.
        fn init(s: *@This(), limit: Limit, streamed: bool) !void {
            s.p = .{ .own = if (limit == .route) .{ .max_bytes = 8 } else .{} };
            var o = s.p.options();
            o.max_body_bytes = if (limit == .route) 1 << 20 else 1000;
            o.body_limits = Probe.ownLimits;
            if (streamed) o.stream_request = state.always;
            try s.r.init(.{ .options = o, .threads = streamed });
        }

        fn deinit(s: *@This()) void {
            s.r.deinit();
            s.p.deinit();
        }
    };
}

test "a declared length over the limit: 413 at the head, the handler does not run, the stream is asked to stop and the connection goes on" {
    const nine: [9]u8 = @splat('b');
    inline for (both) |T| for ([_]bool{ false, true }) |streamed| for ([_]Limit{ .route, .connection }) |limit| {
        errdefer std.debug.print("{s}, streamed {}, limit of the {t}\n", .{ @typeName(T), streamed, limit });
        var s: Setup(T) = undefined;
        try s.init(limit, streamed);
        defer s.deinit();
        const r = &s.r;

        // The head alone, with no octet of the body behind it.
        const over = switch (limit) {
            .route => try r.request(&declared("/own", "9"), false),
            .connection => try r.request(&declared("/up", "1001"), false),
        };
        try r.run();
        try testing.expect(is413(r.seen(over).fields.items));
        try testing.expect(r.seen(over).ended);
        try testing.expectEqual(@as(u32, 0), s.p.entered.load(.acquire));
        try testing.expectEqual(@as(?u62, code.no_error), r.seen(over).stopped);
        try testing.expectEqual(@as(?u62, null), r.seen(over).reset);

        // One octet less is a request as any other, on the same connection.
        const fits = switch (limit) {
            .route => try r.request(&declared("/own", "8"), false),
            .connection => try r.request(&declared("/up", "8"), false),
        };
        try r.send(fits, nine[0..8], true);
        try r.run();
        try testing.expectEqualStrings(nine[0..8], r.seen(fits).body.items);
        try testing.expectEqual(@as(u32, 1), s.p.entered.load(.acquire));
        try testing.expectEqual(@as(?u62, null), r.seen(fits).stopped);
        try r.sound();
    };
}

test "a declared length over the limit whose body is here whole before the answer: 413 all the same, and nothing is left to stop" {
    const nine: [9]u8 = @splat('b');
    // Over the transport of streams alone: the socket model takes the body only after a turn, and by then the
    // server has answered the head and the client is stopped while it sends (the test above).
    const T = both[0];
    for ([_]bool{ false, true }) |streamed| {
        errdefer std.debug.print("streamed {}\n", .{streamed});
        var s: Setup(T) = undefined;
        try s.init(.route, streamed);
        defer s.deinit();
        const r = &s.r;

        const over = try r.request(&declared("/own", "9"), false);
        try r.send(over, &nine, true);
        try r.run();
        try testing.expect(is413(r.seen(over).fields.items));
        try testing.expectEqual(@as(u32, 0), s.p.entered.load(.acquire));
        try testing.expectEqual(@as(?u62, null), r.seen(over).stopped);
        try testing.expectEqual(@as(?u62, null), r.seen(over).reset);

        const next = try r.request(&harness.get, true);
        try r.run();
        try testing.expectEqualStrings("ok", r.seen(next).body.items);
        try r.sound();
    }
}
