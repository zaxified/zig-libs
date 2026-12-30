// SPDX-License-Identifier: MIT

//! `Client` behind `http.Client` over loopback: what a request and its answer carry.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const transport = @import("transport.zig");
const netaddr = @import("netaddr");
const netlink = @import("netlink");
const testkit = @import("testkit");
const serve = @import("serve.zig");
const client = @import("client.zig");
const client_addresses = @import("client_addresses.zig");
const h = @import("serve_harness.zig");
const ch = @import("client_harness.zig");
const Rig = ch.Rig;
const Site = ch.Site;
const Octets = ch.Octets;

const io = testing.io;
const gpa = testing.allocator;

test "a GET through http.Client, and the next one on the same connection" {
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    for (0..2) |_| {
        var res = try r.http.request(.get, r.url("/hello"), .{});
        defer res.deinit();
        try testing.expectEqual(200, res.status);
        try testing.expectEqual(.http3, res.proto());
        try testing.expect(res.header("Date") != null);
        const body = try res.readAllAlloc(gpa, 1000);
        defer gpa.free(body);
        try testing.expectEqualStrings("Hello over HTTP/3\n", body);
    }
    const s = r.h3.stats();
    try testing.expectEqual(1, s.connections_opened);
    try testing.expectEqual(1, s.connections);
    try testing.expectEqual(2, s.answered);
    try testing.expectEqual(0, s.waiting + s.fallbacks + s.repeated);
}

test "what a request says: the fields of the caller, those of the client, and none that belong to HTTP/1.1" {
    var r: Rig = undefined;
    try r.init(ch.plain, .{ .user_agent = "test/1" }, null);
    defer r.deinit();
    const port = r.server.address().getPort();
    var want_buf: [512]u8 = undefined;
    {
        const got = try r.get("/echo-head?a=b%20c&d");
        defer gpa.free(got);
        try testing.expectEqualStrings(try std.mem.print(&want_buf, "GET /echo-head?a=b%20c&d h3\nhost: localhost:{d}\nuser-agent: test/1\naccept-encoding: identity\n", .{port}), got);
    }
    var res = try r.http.request(.other, r.url("/echo-head"), .{ .method_token = "PURGE", .body = "", .headers = &.{
        .{ .name = "HOST", .value = "other.example" },
        .{ .name = "User-Agent", .value = "mine" },
        .{ .name = "Connection", .value = "keep-alive, X-Drop" },
        .{ .name = "Keep-Alive", .value = "timeout=5" },
        .{ .name = "Transfer-Encoding", .value = "chunked" },
        .{ .name = "Content-Length", .value = "77" },
        .{ .name = "TE", .value = "gzip" },
        .{ .name = "X-Odd", .value = "  spaces around\t" },
        .{ .name = "Cookie", .value = "a=1" },
        .{ .name = "Accept-Encoding", .value = "br" },
    } });
    defer res.deinit();
    const got = try res.readAllAlloc(gpa, 1000);
    defer gpa.free(got);
    try testing.expectEqualStrings("PURGE /echo-head h3\nhost: other.example\ncontent-length: 0\nuser-agent: mine\nx-odd: spaces around\ncookie: a=1\naccept-encoding: br\n", got);
}

test "a HEAD has no body, and a status without one neither" {
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    var res = try r.http.request(.head, r.url("/big"), .{});
    defer res.deinit();
    try testing.expectEqual(200, res.status);
    const got = try res.readAllAlloc(gpa, 10);
    defer gpa.free(got);
    try testing.expectEqual(0, got.len);
    var gone = try r.http.request(.get, r.url("/nowhere"), .{});
    defer gone.deinit();
    try testing.expectEqual(404, gone.status);
}

/// Windows and buffers of a few thousand octets.
const narrow: client.Options = blk: {
    var o = ch.plain;
    o.buffer = 5000;
    o.connections.max_stream_window = 16 << 10;
    o.connections.max_connection_window = 32 << 10;
    break :blk o;
};

fn narrowServer(o: *serve.Options) void {
    o.connections.max_stream_window = 16 << 10;
    o.connections.max_connection_window = 32 << 10;
}

test "an upload larger than every window: from memory, from a reader, and of unknown length" {
    var r: Rig = undefined;
    try r.init(narrow, .{}, narrowServer);
    defer r.deinit();
    const n = 1 << 20;
    const all = try gpa.alloc(u8, n);
    defer gpa.free(all);
    for (all, 0..) |*b, i| b.* = h.octet(i);
    const want = std.fmt.comptimePrint("{d} true", .{n});
    for (0..3) |i| {
        var source: Octets = .{ .left = n };
        var res = try r.http.request(.post, r.url("/count"), if (i == 0) .{ .body = all } else .{
            .body_stream = .{ .reader = &source.reader, .length = if (i == 1) n else null },
        });
        defer res.deinit();
        const got = try res.readAllAlloc(gpa, 100);
        defer gpa.free(got);
        try testing.expectEqualStrings(want, got);
    }
    try testing.expectEqual(1, r.h3.stats().connections_opened);
}

test "a download larger than every window, by somebody who does not read: the server is held back" {
    var r: Rig = undefined;
    try r.init(narrow, .{}, null);
    defer r.deinit();
    var res = try r.http.request(.get, r.url("/endless"), .{});
    defer res.deinit();
    // What can be under way: our window and ring, and what the server holds for the stream.
    try ch.reached(&r.site.wrote, @as(usize, 16 << 10));
    var last: usize = 0;
    try h.wait(.{ &r, &last }, struct {
        fn f(x: struct { *Rig, *usize }) bool {
            const now = x[0].site.wrote.load(.acquire);
            defer x[1].* = now;
            io.sleep(.fromMilliseconds(100), .awake) catch {};
            return now == x[1].*;
        }
    }.f);
    try testing.expect(last < 2 << 20);
    // Another request on the same connection is not.
    try r.expect("/hello", "Hello over HTTP/3\n");
    try ch.expectOctets(res.reader(), 3 << 20);
    try testing.expectEqual(1, r.h3.stats().connections_opened);
}

test "a download is whole, with a length and without, read in pieces of any size" {
    var r: Rig = undefined;
    try r.init(narrow, .{}, null);
    defer r.deinit();
    const got = try r.get("/big");
    defer gpa.free(got);
    try testing.expectEqual(Site.big, got.len);
    for (got, 0..) |b, i| if (b != h.octet(i)) return error.WrongOctet;
}

test "interim responses are passed over, the body comes as it is sent, and the trailers behind it" {
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    var res = try r.http.request(.get, r.url("/halves"), .{});
    defer res.deinit();
    try testing.expectEqual(200, res.status);
    try testing.expectEqualStrings("first,", try res.reader().take(6));
    try testing.expectEqual(null, res.trailer("x-sum"));
    r.site.open.store(true, .release);
    const rest = try res.readAllAlloc(gpa, 100);
    defer gpa.free(rest);
    try testing.expectEqualStrings("second", rest);
    try testing.expectEqualStrings("12", res.trailer("X-Sum").?);
    try testing.expectEqual(null, res.trailer("x-other"));
}

/// Writes down what it is told.
const Told = struct {
    buf: [600]u8 = undefined,
    len: usize = 0,
    calls: u32 = 0,
    /// Opened at the second one.
    gate: ?*std.atomic.Value(bool) = null,

    fn hook(t: *Told) http.Client.Interim {
        return .{ .ctx = t, .received = received };
    }

    fn received(ctx: ?*anyopaque, head: *const http.h1.ResponseHead) void {
        const t: *Told = @ptrCast(@alignCast(ctx.?));
        var w: std.Io.Writer = .fixed(t.buf[t.len..]);
        w.print("{d} {s};", .{ head.status, head.reason }) catch unreachable;
        var it = head.iterate();
        while (it.next()) |f| w.print("{s}={s};", .{ f.name, f.value }) catch unreachable;
        t.len += w.end;
        t.calls += 1;
        if (t.calls == 2) if (t.gate) |g| g.store(true, .release);
    }
};

test "interim responses reach who wants them, before the answer is there" {
    var r: Rig = undefined;
    // The handler goes on when both are here. Without them the request would end with its time.
    try r.init(ch.plain, .{ .total_timeout_ms = 20_000 }, null);
    defer r.deinit();
    for ([_]?[]const u8{ null, "body" }) |body| {
        var told: Told = .{ .gate = &r.site.open };
        r.site.open.store(false, .release);
        var res = try r.http.request(if (body == null) .get else .post, r.url("/hints"), .{ .interim = told.hook(), .body = body });
        defer res.deinit();
        try testing.expectEqual(200, res.status);
        const got = try res.readAllAlloc(gpa, 100);
        defer gpa.free(got);
        try testing.expectEqualStrings("done", got);
        try testing.expectEqualStrings("103 Early Hints;link=</a.css>;link=</b.css>;102 Processing;", told.buf[0..told.len]);
    }
}

test "a server that sends interim responses without end is refused after eight, and those are told" {
    const S = struct {
        var n: u32 = 0;
        fn on(p: *ch.Script.Peer, id: transport.StreamId, _: u32) void {
            for (0..n) |_| p.head(id, "103", false);
            p.say(id, "200", "ok");
        }
    };
    for ([_]u32{ 0, 1, 8, 9 }) |n| for ([_]bool{ true, false }) |wants| {
        errdefer std.debug.print("{d} of them, wanted: {}\n", .{ n, wants });
        S.n = n;
        var s: ch.Script = undefined;
        try s.init(S.on);
        defer s.deinit();
        var h3: client.Client = undefined;
        try h3.init(gpa, ch.v4(), ch.plain);
        defer h3.deinit();
        var c: http.Client = .init(io, gpa, Rig.with(.{}, &h3));
        defer c.deinit();
        var told: Told = .{};
        var buf: [96]u8 = undefined;
        const got = c.request(.get, ch.urlOf(&buf, s.port(), "/"), .{ .interim = if (wants) told.hook() else null });
        if (got) |ok| {
            var res = ok;
            defer res.deinit();
            try testing.expect(n <= 8);
            try testing.expectEqual(200, res.status);
        } else |err| {
            try testing.expect(n > 8);
            try testing.expectEqual(error.MalformedResponse, err);
        }
        // As over TCP: the first eight are told, also when the request fails behind them.
        try testing.expectEqual(if (wants) @min(n, 8) else 0, told.calls);
    };
}

test "a body whose reader fails is the caller's error, and the server never takes it for whole" {
    var r: Rig = undefined;
    try r.init(narrow, .{}, null);
    defer r.deinit();
    for ([_]?u64{ null, 500_000 }) |length| {
        var source: Octets = .{ .left = 400_000, .fails_at = if (length == null) 200_000 else std.math.maxInt(usize) };
        // The second one ends before its time.
        try testing.expectError(error.RequestBodyFailed, r.http.request(.post, r.url("/count"), .{ .body_stream = .{ .reader = &source.reader, .length = length } }));
    }
    try ch.reached(&r.site.failed, @as(u32, 2));
    // It cost the streams, not the connection.
    try r.expect("/hello", "Hello over HTTP/3\n");
    try testing.expectEqual(1, r.h3.stats().connections_opened);
}

test "an answer that does not wait for the body is an answer" {
    var r: Rig = undefined;
    try r.init(narrow, .{}, narrowServer);
    defer r.deinit();
    var source: Octets = .{ .left = 10 << 20 };
    var res = try r.http.request(.post, r.url("/too-large"), .{ .body_stream = .{ .reader = &source.reader, .length = 10 << 20 } });
    defer res.deinit();
    try testing.expectEqual(413, res.status);
    const got = try res.readAllAlloc(gpa, 100);
    defer gpa.free(got);
    try testing.expectEqualStrings("enough", got);
    try testing.expect(source.left != 0);
    try r.expect("/hello", "Hello over HTTP/3\n");
}

test "redirects and cookies are those of http.Client" {
    const Jar = struct {
        seen: bool = false,

        fn write(ctx: *anyopaque, _: http.Url, w: *std.Io.Writer, prefix: []const u8) std.Io.Writer.Error!bool {
            const j: *@This() = @ptrCast(@alignCast(ctx));
            if (!j.seen) return false;
            try w.print("{s}seen=1", .{prefix});
            return true;
        }

        fn store(ctx: *anyopaque, _: http.Url, head: *const http.h1.ResponseHead) void {
            const j: *@This() = @ptrCast(@alignCast(ctx));
            if (head.header("set-cookie")) |v| j.seen = std.mem.eql(u8, v, "seen=1");
        }
    };
    var jar: Jar = .{};
    var r: Rig = undefined;
    try r.init(ch.plain, .{ .cookie_jar = .{ .ctx = &jar, .write_cookies = Jar.write, .store = Jar.store } }, null);
    defer r.deinit();
    const got = try r.get("/move");
    defer gpa.free(got);
    try testing.expect(std.mem.startsWith(u8, got, "GET /echo-head?moved h3\n"));
    try testing.expect(std.mem.find(u8, got, "\ncookie: seen=1\n") != null);
}

test "gzip is asked for and undone as over TCP" {
    var r: Rig = undefined;
    try r.init(ch.plain, .{ .decompress = .gzip(1 << 20) }, struct {
        fn f(o: *serve.Options) void {
            // Alone, as for `http.Server`.
            o.http.compression = .{};
        }
    }.f);
    defer r.deinit();
    const url = r.url("/echo-head");
    const long: [3000]u8 = @splat('x');
    for ([_]bool{ false, true }) |own| {
        var headers = [_]http.Header{ .{ .name = "x-long", .value = &long }, .{ .name = "accept-encoding", .value = "gzip" } };
        var res = try r.http.request(.get, url, .{ .headers = headers[0..if (own) 2 else 1] });
        defer res.deinit();
        // Who asks for it himself gets it as it is.
        try testing.expectEqual(!own, res.uncompressed);
        const got = try res.readAllAlloc(gpa, 1 << 20);
        defer gpa.free(got);
        try testing.expectEqual(!own, std.mem.find(u8, got, &long) != null);
    }
}

/// A proxy behind HTTP/3 and its backend, which answers with what it got.
const Behind = struct {
    var ph: http.proxy.ProxyHandler = undefined;

    fn tweak(o: *serve.Options) void {
        o.http.handler = http.proxy.ProxyHandler.handler;
        o.http.context = &ph;
    }

    fn backend(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        var body: [64]u8 = undefined;
        const n = try req.reader().readSliceShort(&body);
        try rw.writer().print("{s} {t} {s}", .{ req.methodName(), req.head.bodyLength(), body[0..n] });
    }

    fn run(s: *http.Server) void {
        s.serve() catch {};
    }
};

test "a request body streamed over HTTP/3 goes through ProxyHandler, its length declared or not" {
    var backend: http.Server = .init(io, gpa, .{ .handler = Behind.backend });
    defer backend.deinit();
    try backend.bind();
    const t = try std.Thread.spawn(.{}, Behind.run, .{&backend});
    defer t.join();
    defer backend.shutdown();
    var out: http.Client = .init(io, gpa, .{});
    defer out.deinit();
    Behind.ph = try .init(.{ .client = &out, .backend = .{ .host = "127.0.0.1", .port = backend.boundAddress().getPort() } });
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, Behind.tweak);
    defer r.deinit();
    for ([_]?u64{ null, 10 }) |length| {
        var source: std.Io.Reader = .fixed("0123456789");
        var res = try r.http.request(.post, r.url("/"), .{ .body_stream = .{ .reader = &source, .length = length } });
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 100);
        defer gpa.free(body);
        try testing.expectEqualStrings(if (length == null) "POST unknown 0123456789" else "POST known 0123456789", body);
    }
    try r.expect("/", "GET none ");
}

test "move: a download under way and the next request go on from another socket, on the same connection" {
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    {
        var res = try r.http.request(.get, r.url("/big"), .{});
        defer res.deinit();
        const body = res.reader();
        try body.discardAll(1000);
        try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.move(null));
        try testing.expectEqual(Site.big - 1000, try body.discardRemaining());
    }
    // A second move, with nothing under way.
    _ = try r.h3.move(null);
    try r.expect("/hello", "Hello over HTTP/3\n");
    try testing.expectEqual(1, r.h3.stats().connections_opened);
}

test "move: a connection whose server forbids it stays, ends its download, and the next request has a new one from the new socket" {
    const Fixed = struct {
        fn tweak(o: *serve.Options) void {
            o.connections.migration = false;
        }
    };
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, Fixed.tweak);
    defer r.deinit();
    {
        var res = try r.http.request(.get, r.url("/big"), .{});
        defer res.deinit();
        const body = res.reader();
        try body.discardAll(1000);
        try testing.expectEqual(client.Moved{ .stayed = 1 }, try r.h3.move(null));
        // Not on the one that stayed, though it is alive: on a network that is gone it would wait there for `silence_ms`.
        try r.expect("/hello", "Hello over HTTP/3\n");
        try testing.expectEqual(2, r.h3.stats().connections_opened);
        try testing.expectEqual(Site.big - 1000, try body.discardRemaining());
    }
    // The one that stayed has ended with its download; the new one serves, and moves no more than the first.
    try h.wait(&r, struct {
        fn f(x: *Rig) bool {
            return x.h3.stats().connections == 1;
        }
    }.f);
    try r.expect("/hello", "Hello over HTTP/3\n");
    try testing.expectEqual(2, r.h3.stats().connections_opened);
}

test "move: a download on a connection that stayed goes on through two more moves, with a new connection made after each" {
    const Fixed = struct {
        fn tweak(o: *serve.Options) void {
            o.connections.migration = false;
        }
    };
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, Fixed.tweak);
    defer r.deinit();
    var res = try r.http.request(.get, r.url("/endless"), .{});
    defer res.deinit();
    const body = res.reader();
    try body.discardAll(1000);
    try testing.expectEqual(client.Moved{ .stayed = 1 }, try r.h3.move(null));
    // A connection that is proved on the new socket: the next move gives up the one before, where the download is.
    try r.expect("/hello", "Hello over HTTP/3\n");
    try testing.expectEqual(2, r.h3.stats().connections_opened);
    for (3..5) |opened| {
        const m = try r.h3.move(null);
        // The download's, and the last one's unless it has ended already.
        try testing.expectEqual(0, m.moved);
        try testing.expect(m.stayed >= 1);
        // More than the server may be ahead: the connection takes and gives on the socket it began at.
        try body.discardAll(8 << 20);
        try r.expect("/hello", "Hello over HTTP/3\n");
        try testing.expectEqual(opened, r.h3.stats().connections_opened);
    }
    try body.discardAll(8 << 20);
}

// ── the network changes ─────────────────────────────────────────────────────

/// Where the machine would send from, as a test says.
const Net = struct {
    var at: std.atomic.Value(u8) = .init(1);

    fn from(_: netaddr.Ip) ?netaddr.Ip {
        const n = at.load(.monotonic);
        return if (n == 0) null else .{ .v4 = .{ 10, 0, 0, n } };
    }

    /// The interface, 0 for one the system does not name, and the last octet of the router's address.
    var interface: std.atomic.Value(u32) = .init(0);
    var router: std.atomic.Value(u8) = .init(0);

    fn through(_: *client_addresses.Routes, _: netaddr.Ip) client_addresses.Through {
        var t: client_addresses.Through = .{ .interface = interface.load(.monotonic) };
        if (t.known()) t.gateway[0..4].* = .{ 10, 0, 0, router.load(.monotonic) };
        return t;
    }

    fn by(i: u32, r: u8) void {
        interface.store(i, .monotonic);
        router.store(r, .monotonic);
    }
};

test "moveIfChanged: the same address after the machine had no way is a move, as it may be another network" {
    Net.at.store(1, .monotonic);
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    r.h3.engine.user.source = Net.from;
    try r.expect("/hello", "Hello over HTTP/3\n");
    try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
    Net.at.store(0, .monotonic);
    try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
    try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
    Net.at.store(1, .monotonic);
    try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.moveIfChanged());
    // Once: the way is known again.
    try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
    // So it is after a move the program made while there was none.
    Net.at.store(0, .monotonic);
    try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.move(null));
    Net.at.store(1, .monotonic);
    try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.moveIfChanged());
    try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
    try r.expect("/hello", "Hello over HTTP/3\n");
    try testing.expectEqual(1, r.h3.stats().connections_opened);
    try testing.expectEqual(2, r.h3.stats().network_moves);
}

test "moveIfChanged: the same address through another router or interface is a move; what the system does not say is no change" {
    Net.at.store(1, .monotonic);
    // When the connection begins the system names no interface.
    Net.by(0, 0);
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    r.h3.engine.user.source = Net.from;
    r.h3.engine.user.through = Net.through;
    try r.expect("/hello", "Hello over HTTP/3\n");
    const Step = struct { interface: u32, router: u8, moved: u32 };
    for ([_]Step{
        // Now it does: known from here on, and nothing to compare it with.
        .{ .interface = 3, .router = 1, .moved = 0 },
        .{ .interface = 3, .router = 1, .moved = 0 },
        // Another router at the same interface, as in the next house.
        .{ .interface = 3, .router = 254, .moved = 1 },
        .{ .interface = 3, .router = 254, .moved = 0 },
        // The same router's address at another interface: from the cable to the air.
        .{ .interface = 4, .router = 254, .moved = 1 },
        // A question without an answer changes nothing, and what was known stays.
        .{ .interface = 0, .router = 0, .moved = 0 },
        .{ .interface = 4, .router = 254, .moved = 0 },
        .{ .interface = 0, .router = 0, .moved = 0 },
        .{ .interface = 4, .router = 1, .moved = 1 },
    }, 0..) |step, i| {
        errdefer std.debug.print("step {d}\n", .{i});
        Net.by(step.interface, step.router);
        try testing.expectEqual(client.Moved{ .moved = step.moved }, try r.h3.moveIfChanged());
    }
    try r.expect("/hello", "Hello over HTTP/3\n");
    try testing.expectEqual(1, r.h3.stats().connections_opened);
    try testing.expectEqual(3, r.h3.stats().network_moves);
    // The system has no answer at the moment the program moves the client: what was known of that address stays, so
    // the router that is there after it is another one, and not the first that was ever heard of.
    Net.by(0, 0);
    try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.move(null));
    Net.by(4, 9);
    try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.moveIfChanged());
    try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
    // Another address, of whose way the system says nothing: what was known was of the address before. The
    // connections are from this one now, and the same question finds nothing new.
    Net.by(0, 0);
    Net.at.store(3, .monotonic);
    try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.moveIfChanged());
    try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
    try r.expect("/hello", "Hello over HTTP/3\n");
    try testing.expectEqual(1, r.h3.stats().connections_opened);
}

test "what the system says of the way to this machine itself: an interface, no router, and the same when asked again" {
    var routes: client_addresses.Routes = .{ .gpa = gpa };
    defer routes.deinit();
    const first = routes.ask(.{ .v4 = .{ 127, 0, 0, 1 } });
    // A sandbox without netlink, or a namespace whose loopback is down, has nothing to say. Anywhere else the answer
    // is the loopback, asked here of the system by its name.
    var nl = netlink.Socket.open(gpa) catch |err| return testkit.skip("no rtnetlink socket: {t}", .{err});
    defer nl.close();
    const lo = nl.linkByName("lo") catch |err| return testkit.skip("no loopback to be found: {t}", .{err});
    if (lo.flags & netlink.IFF.UP == 0) return testkit.skip("the loopback is down", .{});
    try testing.expectEqual(lo.index, first.interface);
    try testing.expectEqual(@as([16]u8, @splat(0)), first.gateway);
    try testing.expectEqual(first, routes.ask(.{ .v4 = .{ 127, 0, 0, 1 } }));
    // As a socket for both families names it.
    try testing.expectEqual(first, routes.ask(.{ .v6 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 } }));
    try testing.expect(!first.other(first));
    // An address of documentation, which a machine may have no way to: whatever the answer, the socket is good for
    // the next question.
    _ = routes.ask(.{ .v6 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } });
    try testing.expectEqual(first, routes.ask(.{ .v4 = .{ 127, 0, 0, 1 } }));
}

/// No descriptor is to be had until `end`, and those that are open go on. The limit is the lowest number that is
/// free, not zero: a wait on more descriptors than the limit is refused (poll(2), EINVAL), which would end a worker.
const NoDescriptors = struct {
    old: std.posix.rlimit,

    fn begin() !NoDescriptors {
        const free = std.os.linux.dup(0);
        try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(free));
        _ = std.os.linux.close(@intCast(free));
        const old = try std.posix.getrlimit(.NOFILE);
        try std.posix.setrlimit(.NOFILE, .{ .cur = free, .max = old.max });
        return .{ .old = old };
    }

    fn end(n: NoDescriptors) void {
        std.posix.setrlimit(.NOFILE, n.old) catch {};
    }
};

test "the way to an address: a question that finds no descriptor for its socket has no answer, and the next one has" {
    const lo4: netaddr.Ip = .{ .v4 = .{ 127, 0, 0, 1 } };
    var plain: client_addresses.Routes = .{ .gpa = gpa };
    defer plain.deinit();
    const there = plain.ask(lo4);
    if (!there.known()) return testkit.skip("the system says nothing of the way to the loopback", .{});
    var routes: client_addresses.Routes = .{ .gpa = gpa };
    defer routes.deinit();
    {
        const none = try NoDescriptors.begin();
        defer none.end();
        try testing.expect(!routes.ask(lo4).known());
    }
    // That was no word that the process may not have such a socket.
    try testing.expectEqual(there, routes.ask(lo4));
}

/// The loopback's index in a network namespace made for this run, with the loopback up; a skip where the network is
/// somebody's (the machine's, when the tests run as root; the one the suite is given, where they may change nothing).
/// A namespace made for this run has its loopback down, until the first test that asks here brings it up.
var namespace_is_ours = false;

fn ownNamespace(nl: *netlink.Socket) !u32 {
    const hint = "run the test binary's step under `unshare -rn`";
    const lo = try nl.linkByName("lo");
    if (namespace_is_ours) return lo.index;
    if (lo.flags & netlink.IFF.UP != 0) return testkit.skip("not in a network namespace of its own: " ++ hint, .{});
    nl.linkUp(lo.index) catch |err| switch (err) {
        error.AccessDenied => return testkit.skip("needs CAP_NET_ADMIN over its network namespace: " ++ hint, .{}),
        else => return err,
    };
    namespace_is_ours = true;
    return lo.index;
}

test "the way to an address through a router: the router's address, of either family, and none on the link (as root in a network namespace)" {
    var nl = netlink.Socket.open(gpa) catch |err| return testkit.skip("no rtnetlink socket: {t}", .{err});
    defer nl.close();
    _ = try ownNamespace(&nl);
    nl.linkAdd(.{ .name = "h3way0", .kind = "dummy", .up = true }, .{}) catch |err| switch (err) {
        error.NotSupported => return testkit.skip("no dummy links here", .{}),
        else => return err,
    };
    const link = try nl.linkByName("h3way0");
    defer nl.linkDel(link.index) catch {};
    try nl.addressAdd(.{ .ifindex = link.index, .local = &.{ 10, 9, 0, 1 }, .prefixlen = 24 }, .{});
    try nl.routeAdd(.{ .dst = &.{ 10, 77, 0, 0 }, .dst_prefixlen = 16, .gateway = &.{ 10, 9, 0, 2 }, .oif = link.index }, .{});
    var routes: client_addresses.Routes = .{ .gpa = gpa };
    defer routes.deinit();
    const far = routes.ask(.{ .v4 = .{ 10, 77, 0, 1 } });
    try testing.expectEqual(link.index, far.interface);
    var router: [16]u8 = @splat(0);
    router[0..4].* = .{ 10, 9, 0, 2 };
    try testing.expectEqual(router, far.gateway);
    // On the link there is none, which is another way than the one through the router.
    const near = routes.ask(.{ .v4 = .{ 10, 9, 0, 7 } });
    try testing.expectEqual(link.index, near.interface);
    try testing.expectEqual(@as([16]u8, @splat(0)), near.gateway);
    try testing.expect(near.other(far));
    // An IPv4 route through an IPv6 router.
    const six = [16]u8{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    try nl.routeAdd(.{ .dst = &.{ 10, 78, 0, 0 }, .dst_prefixlen = 16, .via = .{ .family = std.os.linux.AF.INET6, .addr = &six }, .oif = link.index }, .{});
    try testing.expectEqual(six, routes.ask(.{ .v4 = .{ 10, 78, 0, 1 } }).gateway);
}

test "moveIfChanged: nothing while the machine sends from where it did, or has no way; a move when it would send from elsewhere" {
    Net.at.store(1, .monotonic);
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    r.h3.engine.user.source = Net.from;
    // With no connection there is nothing to ask about.
    Net.at.store(5, .monotonic);
    try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
    Net.at.store(1, .monotonic);
    {
        var res = try r.http.request(.get, r.url("/big"), .{});
        defer res.deinit();
        const body = res.reader();
        try body.discardAll(1000);
        try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
        // Between two networks: where the way leads is seen when there is one.
        Net.at.store(0, .monotonic);
        try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
        Net.at.store(2, .monotonic);
        try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.moveIfChanged());
        // It is known from then on.
        try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
        try testing.expectEqual(Site.big - 1000, try body.discardRemaining());
    }
    // And back, which is a change as any other.
    Net.at.store(1, .monotonic);
    try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.moveIfChanged());
    try r.expect("/hello", "Hello over HTTP/3\n");
    const s = r.h3.stats();
    try testing.expectEqual(1, s.connections_opened);
    try testing.expectEqual(6, s.network_checks);
    try testing.expectEqual(2, s.network_moves);
}

test "moveIfChanged: a connection that may not move is retired, and one begun since is asked about from where it began" {
    const Fixed = struct {
        fn tweak(o: *serve.Options) void {
            o.connections.migration = false;
        }
    };
    Net.at.store(1, .monotonic);
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, Fixed.tweak);
    defer r.deinit();
    r.h3.engine.user.source = Net.from;
    try r.expect("/hello", "Hello over HTTP/3\n");
    Net.at.store(2, .monotonic);
    try testing.expectEqual(client.Moved{ .stayed = 1 }, try r.h3.moveIfChanged());
    // The client moved, though no connection came along.
    try testing.expectEqual(1, r.h3.stats().network_moves);
    try r.expect("/hello", "Hello over HTTP/3\n");
    try testing.expectEqual(2, r.h3.stats().connections_opened);
    // The new one began in this network: nothing to do, and the old one is not asked about twice.
    try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
    try r.expect("/hello", "Hello over HTTP/3\n");
    try testing.expectEqual(2, r.h3.stats().connections_opened);
    try testing.expectEqual(1, r.h3.stats().network_moves);
}

test "moveIfChanged: a move while the machine has no way keeps what was known of each connection, and the way that comes is seen" {
    Net.at.store(1, .monotonic);
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    r.h3.engine.user.source = Net.from;
    try r.expect("/hello", "Hello over HTTP/3\n");
    // The program moves the client between two networks: nobody can say where the machine sends from.
    Net.at.store(0, .monotonic);
    try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.move(null));
    try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
    Net.at.store(2, .monotonic);
    try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.moveIfChanged());
    try r.expect("/hello", "Hello over HTTP/3\n");
    try testing.expectEqual(1, r.h3.stats().connections_opened);
}

test "moveIfChanged: a worker that cannot have a socket says so, and the next change is asked about as if nothing had been" {
    Net.at.store(1, .monotonic);
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    r.h3.engine.user.source = Net.from;
    try r.expect("/hello", "Hello over HTTP/3\n");
    Net.at.store(2, .monotonic);
    {
        const none = try NoDescriptors.begin();
        defer none.end();
        try testing.expectError(error.ProcessFdQuotaExceeded, r.h3.moveIfChanged());
    }
    // Where the connection began from is as it was: the same change is seen again.
    try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.moveIfChanged());
    try r.expect("/hello", "Hello over HTTP/3\n");
    const s = r.h3.stats();
    try testing.expectEqual(1, s.connections_opened);
    try testing.expectEqual(2, s.network_checks);
    try testing.expectEqual(1, s.network_moves);
}

test "move: an address this machine does not have is an error, and the client goes on where it was" {
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    try r.expect("/hello", "Hello over HTTP/3\n");
    try testing.expectError(error.AddressUnavailable, r.h3.move(.{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 0 } }));
    try r.expect("/hello", "Hello over HTTP/3\n");
    try testing.expectEqual(1, r.h3.stats().connections_opened);
}

test "moveIfChanged: a client on an address that `move` was given stays there until `move(null)`, which is known from then on" {
    Net.at.store(1, .monotonic);
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    r.h3.engine.user.source = Net.from;
    try r.expect("/hello", "Hello over HTTP/3\n");
    // The program chose: where the routes lead is not asked.
    try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.move(.{ .ip4 = .loopback(0) }));
    Net.at.store(2, .monotonic);
    try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
    try r.expect("/hello", "Hello over HTTP/3\n");
    // The system chooses again, and that move has seen where the machine sends from now.
    try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.move(null));
    try testing.expectEqual(client.Moved{}, try r.h3.moveIfChanged());
    Net.at.store(3, .monotonic);
    try testing.expectEqual(client.Moved{ .moved = 1 }, try r.h3.moveIfChanged());
    try r.expect("/hello", "Hello over HTTP/3\n");
    const s = r.h3.stats();
    try testing.expectEqual(1, s.connections_opened);
    try testing.expectEqual(3, s.network_checks);
    try testing.expectEqual(1, s.network_moves);
}

test "watch_network: the client hears the system with it, and ends with a check under way or none" {
    var o = ch.plain;
    o.connections.watch_network = true;
    for (0..3) |_| {
        var r: Rig = undefined;
        try r.init(o, .{}, null);
        defer r.deinit();
        try testing.expect(r.h3.watch != null);
        try r.expect("/hello", "Hello over HTTP/3\n");
    }
}

test "watch_network: an address that comes to the machine makes the client ask, once for a burst (as root in a network namespace)" {
    var nl = netlink.Socket.open(gpa) catch |err| return testkit.skip("no rtnetlink socket: {t}", .{err});
    defer nl.close();
    // No address is added to a network that is somebody's.
    const lo: struct { index: u32 } = .{ .index = try ownNamespace(&nl) };
    var o = ch.plain;
    o.connections.watch_network = true;
    var r: Rig = undefined;
    try r.init(o, .{}, null);
    defer r.deinit();
    try r.expect("/hello", "Hello over HTTP/3\n");
    // Whatever the system still says of the interface that came up is over before the count is taken.
    try io.sleep(.fromMilliseconds(300), .awake);
    const before = r.h3.stats().network_checks;
    const added = [_]u8{ 71, 72, 73 };
    var n_added: usize = 0;
    defer for (added[0..n_added]) |n| {
        nl.addressDel(.{ .ifindex = lo.index, .local = &.{ 127, 0, 0, n }, .prefixlen = 32, .scope = netlink.RT_SCOPE.HOST }) catch {};
    };
    for (added) |n| {
        // Apart, and closer than `settle_ms`: three messages that are one burst only because the watch waits.
        if (n_added != 0) try io.sleep(.fromMilliseconds(20), .awake);
        try nl.addressAdd(.{ .ifindex = lo.index, .local = &.{ 127, 0, 0, n }, .prefixlen = 32, .scope = netlink.RT_SCOPE.HOST }, .{});
        n_added += 1;
    }
    const last = std.Io.Clock.awake.now(io);
    try h.wait(@as(struct { *Rig, u64 }, .{ &r, before }), struct {
        fn f(x: struct { *Rig, u64 }) bool {
            return x[0].h3.stats().network_checks > x[1];
        }
    }.f);
    // `settle_ms` of quiet after the last message, not the whole second a burst may take.
    try testing.expect(last.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 700);
    try io.sleep(.fromMilliseconds(300), .awake);
    const s = r.h3.stats();
    // Three addresses and their routes, one question; and to 127.0.0.1 the machine sends from where it did.
    try testing.expectEqual(before + 1, s.network_checks);
    try testing.expectEqual(0, s.network_moves);

    // Changes that do not stop, closer than `settle_ms` for longer than `settle_max_ms`: the client asks a second after
    // the first of them, and does not wait for a quiet moment that may never come.
    const flap: netlink.AddressSpec = .{ .ifindex = lo.index, .local = &.{ 127, 0, 0, 80 }, .prefixlen = 32, .scope = netlink.RT_SCOPE.HOST };
    var there = false;
    defer if (there) nl.addressDel(flap) catch {};
    for (0..70) |_| {
        if (there) try nl.addressDel(flap) else try nl.addressAdd(flap, .{});
        there = !there;
        try io.sleep(.fromMilliseconds(20), .awake);
    }
    try testing.expect(r.h3.stats().network_checks > s.network_checks);
    try r.expect("/hello", "Hello over HTTP/3\n");
    try testing.expectEqual(1, r.h3.stats().connections_opened);
}

// ── moves ───────────────────────────────────────────────────────────────────

test "move: a body on its way up goes on across two moves, whole and in order" {
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    const Up = struct {
        r: *Rig,
        got: [40]u8 = undefined,
        len: usize = 0,
        err: ?anyerror = null,
        fn main(x: *@This()) void {
            x.go() catch |err| {
                x.err = err;
            };
        }
        fn go(x: *@This()) !void {
            var source: Octets = .{ .left = 20 << 20 };
            var res = try x.r.http.request(.post, x.r.url("/count"), .{ .body_stream = .{ .reader = &source.reader, .length = 20 << 20 } });
            defer res.deinit();
            const body = try res.readAllAlloc(gpa, 40);
            defer gpa.free(body);
            @memcpy(x.got[0..body.len], body);
            x.len = body.len;
        }
    };
    var up: Up = .{ .r = &r };
    const t = try std.Thread.spawn(.{}, Up.main, .{&up});
    {
        defer t.join();
        for ([_]usize{ 1 << 20, 6 << 20 }) |n| {
            try h.wait(@as(struct { *Rig, usize }, .{ &r, n }), struct {
                fn f(x: struct { *Rig, usize }) bool {
                    return x[0].site.read.load(.acquire) > x[1];
                }
            }.f);
            _ = try r.h3.move(null);
        }
    }
    if (up.err) |err| return err;
    try testing.expectEqualStrings("20971520 true", up.got[0..up.len]);
    try testing.expectEqual(1, r.h3.stats().connections_opened);
}

test "move: a download survives several moves in a row, as events of one network change bring them" {
    for (1..7) |n| {
        var r: Rig = undefined;
        try r.init(ch.plain, .{}, null);
        defer r.deinit();
        var res = try r.http.request(.get, r.url("/big"), .{});
        defer res.deinit();
        const body = res.reader();
        try body.discardAll(1000);
        // Every connection ID of the server's is here.
        try io.sleep(.fromMilliseconds(100), .awake);
        for (0..n) |_| _ = try r.h3.move(null);
        const rest = try body.discardRemaining();
        try testing.expectEqual(Site.big - 1000, rest);
    }
}

test "move: any address, with and without a connection, is an answer or an error" {
    for ([_]u16{ 1, 3 }) |workers| {
        var r: Rig = undefined;
        try r.init(ch.plain, .{}, null);
        defer r.deinit();
        var h3: client.Client = undefined;
        var options = ch.plain;
        options.workers = workers;
        try h3.init(gpa, ch.v4(), options);
        defer h3.deinit();
        var http_client: http.Client = .init(io, gpa, Rig.with(.{}, &h3));
        defer http_client.deinit();
        const seed: u64 = 0x6d6f7665;
        errdefer std.debug.print("move sweep seed {d}, {d} workers\n", .{ seed, workers });
        var prng: std.Random.DefaultPrng = .init(seed);
        const random = prng.random();
        for (0..3) |state| {
            // No connection yet, one that is open, and one whose server is gone.
            if (state == 1) {
                var res = try http_client.request(.get, r.url("/hello"), .{});
                defer res.deinit();
                try testing.expectEqual(200, res.status);
                _ = try res.reader().discardRemaining();
            }
            if (state == 2) r.server.stop(.{});
            for (0..60) |_| {
                var address: ?std.Io.net.IpAddress = switch (random.uintLessThan(u8, 8)) {
                    0 => null,
                    1 => .{ .ip4 = .loopback(0) },
                    2 => .{ .ip4 = .loopback(r.server.address().getPort()) },
                    3 => .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 0 } },
                    4 => .{ .ip6 = .loopback(0) },
                    5 => .{ .ip4 = .{ .bytes = @splat(random.int(u8)), .port = random.int(u16) } },
                    else => .{ .ip6 = .loopback(0) },
                };
                if (random.boolean()) if (address) |*a| switch (a.*) {
                    .ip4 => |*x| random.bytes(&x.bytes),
                    .ip6 => |*x| {
                        random.bytes(&x.bytes);
                        x.port = random.int(u16);
                        x.flow = random.int(u32);
                        x.interface = .{ .index = random.int(u32) };
                    },
                };
                _ = h3.move(address) catch {};
            }
        }
    }
}
