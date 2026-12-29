// SPDX-License-Identifier: MIT
//! HTTP datagrams (RFC 9297) from `client.Client` to `serve.Server` over the loopback, and the capsules that carry
//! the same over a request stream.
const std = @import("std");
const testing = std.testing;
const http = @import("http");
const serve = @import("serve.zig");
const client = @import("client.zig");
const capsule = @import("capsule.zig");
const h = @import("serve_harness.zig");
const find = @import("client_find_test.zig");
const gpa = testing.allocator;
const Origin = find.Origin;

/// Sends every datagram of a "chat" back, twice the first one; then says on the stream how it ended.
const Echo = struct {
    server: *serve.Server,
    /// The most a datagram was said to take.
    most: std.atomic.Value(usize) = .init(0),

    fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        const name = req.connect_protocol orelse return Origin.answer(req, rw);
        const e: *Echo = @ptrCast(@alignCast(req.context.?));
        try rw.upgrade(name);
        const up = req.upgraded(rw).?;
        const d = e.server.datagrams(req);
        try up.writer.writeAll(if (d == null) "none " else "h3dg ");
        try up.writer.flush();
        const datagrams = d orelse return capsules(up);
        var buf: [1500]u8 = undefined;
        while (try datagrams.receive(&buf)) |bytes| {
            e.most.store(datagrams.maxSize() orelse 0, .release);
            datagrams.send(bytes) catch |err| {
                try up.writer.print("{t}", .{err});
                try up.writer.flush();
            };
        }
    }

    /// Without datagrams: the same over the stream, in DATAGRAM capsules.
    fn capsules(up: anytype) !void {
        var buf: [1500]u8 = undefined;
        while (try capsule.nextDatagram(up.reader, &buf)) |bytes| {
            try capsule.writeDatagram(up.writer, bytes);
            try up.writer.flush();
        }
    }
};

fn run(server_side: bool, client_side: bool) !void {
    var o: Origin = undefined;
    var options = find.patient;
    if (client_side) options.datagrams = .{};
    try o.init(options, .{ .http2 = .alpn() }, .{});
    defer o.deinit();
    var s: serve.Server = undefined;
    var echo: Echo = .{ .server = &s };
    var served = h.plain(Echo.handler, &echo);
    served.http.connect_protocols = &.{"chat"};
    if (server_side) served.http.datagrams = .{};
    try h.begin(&s, gpa, served);
    defer s.deinit();
    o.says("h3=\":{d}\"", .{s.address().getPort()});
    o.h3.learn(try .parse(o.url("localhost")), o.alt);
    var url_buf: [96]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://localhost:{d}/t", .{o.server.boundAddress().getPort()});

    var res = try o.http.request(.get, url, .{ .upgrade = .{ .protocol = "chat" } });
    defer res.deinit();
    try testing.expectEqual(200, res.status);
    var up = res.upgraded().?;
    try testing.expectEqualStrings(if (server_side) "h3dg " else "none ", try up.reader().take(5));
    const got = o.h3.datagrams(&res);
    if (!client_side) try testing.expect(got == null);
    if (server_side and client_side) {
        const d = got.?;
        const most = d.maxSize().?;
        try testing.expect(most > 1000);
        var buf: [1500]u8 = undefined;
        const long: [1500]u8 = @splat('x');
        try testing.expectError(error.TooLarge, d.send(long[0 .. most + 1]));
        // A datagram may be lost; these few over the loopback are not.
        for ([_][]const u8{ "one", "", long[0..1000] }) |m| {
            try d.send(m);
            try testing.expectEqualSlices(u8, m, (try d.receive(&buf)).?);
        }
        try testing.expectEqual(null, try d.tryReceive(&buf));
        try testing.expect(echo.most.load(.acquire) > 1000);
    } else {
        if (got) |d| try testing.expectError(error.Unsupported, d.send("unheard"));
        if (!server_side) {
            var buf: [64]u8 = undefined;
            for ([_][]const u8{ "over", "the stream" }) |m| {
                try capsule.writeDatagram(up.writer(), m);
                try up.flush();
                try testing.expectEqualStrings(m, (try capsule.nextDatagram(up.reader(), &buf)).?);
            }
        }
    }
    try testing.expect(up.finish(10_000));
    try testing.expectEqual(1, o.h3.stats().connections_opened);
}

test "datagrams go both ways between a handler and the client" {
    try run(true, true);
}

test "a side that does not ask for datagrams gets none, and capsules carry them over the stream" {
    try run(false, true);
    try run(true, false);
    try run(false, false);
}

test "a WebSocket has no datagrams, whatever the client and the server allow" {
    var o: Origin = undefined;
    var options = find.patient;
    options.datagrams = .{};
    try o.init(options, .{ .http2 = .alpn() }, .{});
    defer o.deinit();
    var s: serve.Server = undefined;
    var echo: Echo = .{ .server = &s };
    var served = h.plain(Echo.handler, &echo);
    served.http.websocket = true;
    served.http.datagrams = .{};
    try h.begin(&s, gpa, served);
    defer s.deinit();
    o.says("h3=\":{d}\"", .{s.address().getPort()});
    o.h3.learn(try .parse(o.url("localhost")), o.alt);
    var url_buf: [96]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://localhost:{d}/t", .{o.server.boundAddress().getPort()});
    var res = try o.http.request(.get, url, .{ .upgrade = .{ .protocol = "WebSocket" } });
    defer res.deinit();
    var up = res.upgraded().?;
    _ = try up.reader().take(5);
    try testing.expectEqual(null, o.h3.datagrams(&res));
    try testing.expect(up.finish(10_000));
}

test "sweep: a client's datagram options and handle with any lengths, before and after the tunnel ends" {
    // Before `init` below: without TLS it knows no other error, and the `switch` does not compile.
    if (comptime !http.Server.tls_enabled) return error.SkipZigTest;
    const seed: u64 = 0x6467;
    errdefer std.debug.print("client datagram sweep seed {d}\n", .{seed});
    var prng: std.Random.DefaultPrng = .init(seed);
    const random = prng.random();
    const long = try gpa.alloc(u8, 70_000);
    defer gpa.free(long);
    random.bytes(long);
    var taken: u32 = 0;
    for ([_]u16{ 0, 1, std.math.maxInt(u16) }) |queue| for ([_]u32{ 0, 1, std.math.maxInt(u32) }) |octets| {
        var o: Origin = undefined;
        var options = find.patient;
        options.datagrams = .{ .queue = queue, .octets = octets, .connection_octets = octets };
        o.init(options, .{ .http2 = .alpn() }, .{}) catch |err| switch (err) {
            error.InvalidOptions => continue,
            else => return err,
        };
        defer o.deinit();
        var s: serve.Server = undefined;
        var echo: Echo = .{ .server = &s };
        var served = h.plain(Echo.handler, &echo);
        served.http.connect_protocols = &.{"chat"};
        served.http.datagrams = .{};
        try h.begin(&s, gpa, served);
        defer s.deinit();
        o.says("h3=\":{d}\"", .{s.address().getPort()});
        o.h3.learn(try .parse(o.url("localhost")), o.alt);
        var url_buf: [96]u8 = undefined;
        const url = try std.mem.print(&url_buf, "https://localhost:{d}/t", .{o.server.boundAddress().getPort()});
        var res = try o.http.request(.get, url, .{ .upgrade = .{ .protocol = "chat" } });
        defer res.deinit();
        var up = res.upgraded().?;
        _ = try up.reader().take(5);
        const d = o.h3.datagrams(&res) orelse continue;
        taken += 1;
        var buf: [2000]u8 = undefined;
        for (0..3) |state| {
            // Open, our side ended, and the server gone.
            if (state == 1) _ = up.finish(1000);
            if (state == 2) s.stop(.{ .grace_ns = 0 });
            for (0..50) |_| {
                _ = d.maxSize();
                const n = switch (random.uintLessThan(u8, 4)) {
                    0 => 0,
                    1 => long.len,
                    2 => random.uintAtMost(usize, long.len),
                    else => random.uintAtMost(usize, 1500),
                };
                d.send(long[0..n]) catch {};
                _ = d.tryReceive(buf[0..random.uintAtMost(usize, buf.len)]) catch {};
            }
        }
    };
    try testing.expect(taken > 0);
}
