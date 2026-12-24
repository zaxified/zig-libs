// SPDX-License-Identifier: MIT

//! What the session costs: requests with a head and 100 octets of answer, over the test transport
//! that has every capability, so no network and no cryptography. Skipped unless `HTTP3_BENCH=<n>`
//! asks for n requests; build ReleaseFast. The transport's own work is in the number.

const std = @import("std");
const testing = std.testing;
const harness = @import("session_harness.zig");
const session = @import("session.zig");
const T = @import("streams_transport.zig").StreamsTransport;
const S = session.Session(T);

const body: [100]u8 = @splat('b');

test "bench: requests per second (HTTP3_BENCH=requests)" {
    const text = testing.environ.getPosix("HTTP3_BENCH") orelse return error.SkipZigTest;
    const total = try std.fmt.parseInt(usize, text, 10);
    const gpa = std.heap.smp_allocator;
    for ([_]usize{ 1, 16 }) |parallel| {
        var pair: T.Pair = undefined;
        try pair.init(gpa, 1, .{ .max_streams_bidi = 100 });
        defer pair.deinit();
        var client: S = .init(gpa, .client, .{});
        defer client.deinit();
        var server: S = .init(gpa, .server, .{});
        defer server.deinit();
        var now: u64 = 0;
        var asked: usize = 0;
        var answered: usize = 0;
        var read: usize = 0;
        const start = std.Io.Clock.awake.now(testing.io);
        while (answered < total) {
            now += std.time.ns_per_us;
            while (asked < total and asked - answered < parallel) {
                _ = client.request(&pair.client, &harness.get, true, now) catch break;
                asked += 1;
            }
            while (pair.client.event()) |e| client.handle(&pair.client, e, now);
            while (client.next(&pair.client, now)) |e| switch (e) {
                .head => |v| {
                    var fields = v.fields;
                    fields.deinit(gpa);
                },
                .body => |id| {
                    var buf: [256]u8 = undefined;
                    while (true) {
                        const n = try client.readBody(&pair.client, id, &buf, now);
                        if (n == 0) break;
                        read += n;
                    }
                },
                .end => answered += 1,
                else => {},
            };
            while (pair.server.event()) |e| server.handle(&pair.server, e, now);
            while (server.next(&pair.server, now)) |e| switch (e) {
                .head => |v| {
                    var fields = v.fields;
                    fields.deinit(gpa);
                    try server.sendHead(&pair.server, v.id, &harness.ok, false, now);
                    _ = try server.sendData(&pair.server, v.id, &body, true, now);
                },
                else => {},
            };
            _ = pair.step();
        }
        const ns: u64 = @intCast(start.durationTo(std.Io.Clock.awake.now(testing.io)).nanoseconds);
        try testing.expectEqual(total * body.len, read);
        std.debug.print("http3 bench: {d} in flight: {d} requests, {d} requests/s, {d} ns each\n", .{ parallel, total, total * std.time.ns_per_s / @max(ns, 1), ns / total });
    }
}
