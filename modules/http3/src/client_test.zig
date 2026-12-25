// SPDX-License-Identifier: MIT

//! `Client` behind `http.Client` over loopback: what a request and its answer carry.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const serve = @import("serve.zig");
const client = @import("client.zig");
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
        var scratch: http.gzip.Scratch = undefined;
        fn f(o: *serve.Options) void {
            o.http.compression = .{};
            o.http.gzip_scratch = &scratch;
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
