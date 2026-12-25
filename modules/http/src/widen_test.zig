// SPDX-License-Identifier: MIT

//! What a request of another HTTP version needs from this module, tested from
//! the caller's side: `Request.protocol` / `stream_id` / `early_data`,
//! `requireNoEarlyData`, `Options.alt_svc` and the streaming
//! `Client.synthetic`.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");
const flate = std.compress.flate;
const http = @import("root.zig");
const Client = http.Client;
const Server = http.Server;

const alt = "h3=\":443\"; ma=86400";

fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    var buf: [64]u8 = undefined;
    try rw.setHeader("X-Protocol", @tagName(req.protocol));
    if (req.stream_id) |id| try rw.setHeader("X-Stream", try std.mem.print(&buf, "{d}", .{id}));
    if (std.mem.eql(u8, req.path, "/own")) try rw.setHeader("Alt-Svc", "clear");
    if (std.mem.eql(u8, req.path, "/421")) rw.setStatus(421);
    if (std.mem.eql(u8, req.path, "/none")) rw.alt_svc = null;
    if (std.mem.eql(u8, req.path, "/guard")) {
        if (!try req.requireNoEarlyData(rw)) return;
    }
    try rw.writeAll("ran");
}

// ── socket-free, octet for octet ────────────────────────────────────────────

fn record(opts: Server.StreamOptions, wire: []const u8) !http.httptest.Recording {
    return http.httptest.record(testing.allocator, opts, wire, .{});
}

test "alt_svc: h1 sends it on every final response, a handler's own wins, 421 carries none" {
    const opts: Server.StreamOptions = .{ .handler = handler, .server_name = null, .alt_svc = alt };
    var rec = try record(opts, "GET / HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /own HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /421 HTTP/1.1\r\nHost: t\r\n\r\n");
    defer rec.deinit();
    try testing.expectEqual(3, rec.responses.len);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\nX-Protocol: h1\r\nAlt-Svc: " ++ alt ++
        "\r\nContent-Length: 3\r\n\r\nran", rec.responses[0].raw);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\nX-Protocol: h1\r\nAlt-Svc: clear\r\n" ++
        "Content-Length: 3\r\n\r\nran", rec.responses[1].raw);
    try testing.expectEqual(null, rec.responses[2].header("alt-svc"));
}

test "alt_svc: a handler leaves it off one response, the next one carries it again" {
    var rec = try record(.{ .handler = handler, .server_name = null, .alt_svc = alt }, "GET /none HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    defer rec.deinit();
    try testing.expectEqual(null, rec.responses[0].header("alt-svc"));
    try testing.expectEqualStrings(alt, rec.responses[1].header("alt-svc").?);
}

test "alt_svc: absent by default, never on 100 Continue, and a value bind would refuse is not sent" {
    for ([_]?[]const u8{ null, "", "a\r\nX-Injected: 1", "a\x00" }) |value| {
        var rec = try record(.{ .handler = handler, .server_name = null, .alt_svc = value }, "GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        defer rec.deinit();
        try testing.expectEqualStrings("HTTP/1.1 200 OK\r\nX-Protocol: h1\r\nContent-Length: 3\r\n\r\nran", rec.raw);
    }
    var rec = try record(.{ .handler = bodyReader, .server_name = null, .alt_svc = alt }, "POST / HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nhi");
    defer rec.deinit();
    try testing.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", rec.responses[0].raw);
    try testing.expectEqualStrings(alt, rec.responses[1].header("alt-svc").?);
}

fn switching(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.upgrade("x-proto");
}

test "alt_svc: none on a 101" {
    var rec = try record(.{ .handler = switching, .server_name = null, .alt_svc = alt }, "GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    defer rec.deinit();
    try testing.expect(std.mem.startsWith(u8, rec.raw, "HTTP/1.1 101 "));
    try testing.expect(std.mem.find(u8, rec.raw, "Alt-Svc") == null);
}

fn bodyReader(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    _ = try req.reader().discardRemaining();
    try rw.writeAll("ok");
}

test "alt_svc: the server's own error answers carry it, unless error_headers already names it" {
    const wire = "BROKEN\r\n\r\n";
    var rec = try record(.{ .handler = handler, .server_name = null, .alt_svc = alt }, wire);
    defer rec.deinit();
    try testing.expectEqual(400, rec.responses[0].status);
    try testing.expectEqualStrings(alt, rec.responses[0].header("alt-svc").?);

    var own = try record(.{ .handler = handler, .server_name = null, .alt_svc = alt, .error_headers = &.{.{ .name = "alt-svc", .value = "clear" }} }, wire);
    defer own.deinit();
    try testing.expectEqualStrings("clear", own.responses[0].header("alt-svc").?);
    try testing.expectEqual(1, std.mem.count(u8, own.raw, "lt-svc") + std.mem.count(u8, own.raw, "lt-Svc"));

    var none = try record(.{ .handler = handler, .server_name = null }, wire);
    defer none.deinit();
    try testing.expectEqual(null, none.responses[0].header("alt-svc"));
}

test "requireNoEarlyData: 425 for early data and for any Early-Data header, otherwise the handler goes on" {
    const Case = struct { early: bool, field: []const u8, status: u16 };
    for ([_]Case{
        .{ .early = false, .field = "", .status = 200 },
        .{ .early = true, .field = "", .status = 425 },
        .{ .early = false, .field = "Early-Data: 1\r\n", .status = 425 },
        // RFC 8470 section 5.1: invalid and repeated instances count as one "1".
        .{ .early = false, .field = "early-data: 0\r\n", .status = 425 },
        .{ .early = false, .field = "Early-Data:\r\n", .status = 425 },
        .{ .early = false, .field = "Early-Data: 1\r\nEarly-Data: 1\r\n", .status = 425 },
    }) |case| {
        var wire: [128]u8 = undefined;
        var rec = try record(.{ .handler = handler, .server_name = null, .early_data = case.early }, try std.mem.print(&wire, "GET /guard HTTP/1.1\r\nHost: t\r\n{s}\r\n", .{case.field}));
        defer rec.deinit();
        const res = try rec.only();
        try testing.expectEqual(case.status, res.status);
        try testing.expectEqualStrings(if (case.status == 200) "ran" else "Too Early\n", res.body);
    }
}

// ── the socket server: bind, and real h1 and h2 round trips ─────────────────

test "bind: an alt_svc that cannot be a field value is InvalidOptions" {
    for ([_][]const u8{ "", "h3=\":443\"\r\n", "a\rb", "a\nb", "a\x00b", "a\x01b" }) |value| {
        var server = Server.init(testing.io, testing.allocator, .{ .handler = handler, .alt_svc = value });
        defer server.deinit();
        try testing.expectError(error.InvalidOptions, server.bind());
    }
}

const kv = tlsserver.testKeyVector("p256-pkcs8");

fn noTicket(_: ?*anyopaque, _: []const u8, _: i64) bool {
    return false;
}

test "bind: a TLS config that takes 0-RTT is InvalidOptions" {
    if (!Server.tls_enabled) return error.SkipZigTest;
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, kv.cert_pem, kv.key_pem);
    defer pair.deinit(testing.allocator);
    const ck = pair.certifiedKey();
    var prng = std.Random.DefaultPrng.init(1);
    const early: tlsserver.server.EarlyData = .{ .replay = .{ .admit = noTicket } };
    var cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random(), .early_data = &early };
    var server = Server.init(testing.io, testing.allocator, .{ .handler = handler, .tls = .{ .config = &cfg } });
    defer server.deinit();
    try testing.expectError(error.InvalidOptions, server.bind());
    cfg.early_data = null;
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
}

test "TLS listener: a connection's config takes no 0-RTT, whatever it is given" {
    if (!Server.tls_enabled) return error.SkipZigTest;
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, kv.cert_pem, kv.key_pem);
    defer pair.deinit(testing.allocator);
    const ck = pair.certifiedKey();
    var prng = std.Random.DefaultPrng.init(3);
    const early: tlsserver.server.EarlyData = .{ .replay = .{ .admit = noTicket } };
    // What a config set or swapped in after `bind` looks like to `accept`.
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random(), .early_data = &early };
    const session = try @import("tls_listener.zig").Session.create(testing.allocator, testing.io, .{ .config = &cfg });
    defer session.destroy();
    try testing.expectEqual(null, session.cfg.early_data);
}

fn roundTrips(h2: bool) !void {
    if (!Server.tls_enabled) return error.SkipZigTest;
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);
    const ck = pair.certifiedKey();
    var prng = std.Random.DefaultPrng.init(2);
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random(), .alpn_protocols = &.{ "h2", "http/1.1" } };
    var server = Server.init(io, gpa, .{ .handler = handler, .alt_svc = alt, .tls = .{ .config = &cfg } });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, struct {
        fn run(s: *Server) void {
            s.serve() catch {};
        }
    }.run, .{&server});
    defer t.join();
    defer server.shutdown();
    var client = Client.init(io, gpa, .{
        .tls = .{ .verify = .insecure_no_verify },
        .http2 = if (h2) .alpn() else null,
        .connect_timeout_ms = 3000,
        .total_timeout_ms = 10000,
    });
    defer client.deinit();

    const Case = struct { path: []const u8, early: bool = false, status: u16 = 200, alt_svc: ?[]const u8 = alt, body: []const u8 = "ran" };
    for ([_]Case{
        .{ .path = "/" },
        .{ .path = "/own", .alt_svc = "clear" },
        .{ .path = "/421", .status = 421, .alt_svc = null },
        .{ .path = "/guard" },
        .{ .path = "/guard", .early = true, .status = 425, .body = "Too Early\n" },
    }, 0..) |case, i| {
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}{s}", .{ server.boundAddress().getPort(), case.path });
        var res = try client.request(.get, url, .{ .headers = if (case.early) &.{.{ .name = "Early-Data", .value = "1" }} else &.{} });
        defer res.deinit();
        try testing.expectEqual(if (h2) Client.Proto.http2 else Client.Proto.http1_1, res.proto());
        try testing.expectEqual(case.status, res.status);
        try testing.expectEqualStrings(if (h2) "h2" else "h1", res.header("x-protocol").?);
        if (!h2) try testing.expectEqual(4096, res.reader().buffer.len);
        if (h2) {
            // Client streams 1, 3, 5 ... on the one connection.
            try testing.expectEqual(@as(u64, 2 * i + 1), try std.fmt.parseInt(u64, res.header("x-stream").?, 10));
        } else try testing.expectEqual(null, res.header("x-stream"));
        if (case.alt_svc) |want| {
            try testing.expectEqualStrings(want, res.header("alt-svc").?);
        } else try testing.expectEqual(null, res.header("alt-svc"));
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings(case.body, body);
    }
}

test "round trip over HTTP/1.1: protocol, no stream id, alt_svc, 425" {
    try roundTrips(false);
}

test "round trip over HTTP/2: protocol, stream ids, alt_svc, 425" {
    try roundTrips(true);
}

// ── Client.synthetic with a streamed body ───────────────────────────────────

/// Hands out `data` one octet per call, then ends -- or fails at `fail_at`.
const Source = struct {
    data: []const u8,
    at: usize = 0,
    fail_at: ?usize = null,
    closes: u32 = 0,
    reader: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const s: *Source = @alignCast(@fieldParentPtr("reader", r));
        if (s.fail_at) |n| if (s.at == n) return error.ReadFailed;
        if (s.at == s.data.len) return error.EndOfStream;
        if (limit.toInt()) |n| if (n == 0) return 0;
        try w.writeByte(s.data[s.at]);
        s.at += 1;
        return 1;
    }

    fn close(ctx: ?*anyopaque) void {
        const s: *Source = @ptrCast(@alignCast(ctx.?));
        s.closes += 1;
    }

    fn trailerAt(_: ?*anyopaque, index: usize) ?http.Header {
        const all = [_]http.Header{
            .{ .name = "x-other", .value = "1" },
            .{ .name = "X-Sum", .value = "7" },
            .{ .name = "x-sum", .value = "8" },
        };
        return if (index < all.len) all[index] else null;
    }

    fn body(s: *Source, length: ?u64) Client.SyntheticBody {
        return .{ .reader = &s.reader, .length = length, .ctx = s, .close = close, .trailer_at = trailerAt };
    }
};

fn testClient(options: Client.Options) Client {
    return .init(testing.io, testing.allocator, options);
}

fn expectBody(res: *Client.Response, want: []const u8) !void {
    const got = try res.readAllAlloc(testing.allocator, 1 << 20);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

test "synthetic stream: one octet at a time, known and unknown length, trailers after the end, one close" {
    var client = testClient(.{});
    defer client.deinit();
    const text = "streamed body over several reads";
    for ([_]?u64{ text.len, null }) |length| {
        var source: Source = .{ .data = text };
        {
            var res = try client.synthetic(.{ .stream = source.body(length), .body = "ignored" });
            defer res.deinit();
            try testing.expectEqual(length, res.head.content_length);
            try testing.expectEqual(null, res.trailer("x-sum"));
            try testing.expectEqual(0, source.at); // nothing read up front
            try expectBody(&res, text);
            try testing.expectEqualStrings("7", res.trailer("x-sum").?);
            var arena: std.heap.ArenaAllocator = .init(testing.allocator);
            defer arena.deinit();
            const all = try res.trailersAlloc(arena.allocator());
            try testing.expectEqual(3, all.len);
            for (all, [_][]const u8{ "1", "7", "8" }) |f, value| try testing.expectEqualStrings(value, f.value);
            try testing.expectEqual(0, source.closes);
        }
        try testing.expectEqual(1, source.closes);
    }
}

test "synthetic stream: its reader reaches as far as a framed response's" {
    var client = testClient(.{});
    defer client.deinit();
    var source: Source = .{ .data = "abc" };
    var res = try client.synthetic(.{ .stream = source.body(null) });
    defer res.deinit();
    try testing.expectEqual(4096, res.reader().buffer.len);
}

test "synthetic stream: length bounds the read, a short source and a failing one are ReadFailed, abandoned closes once" {
    var client = testClient(.{});
    defer client.deinit();

    var long: Source = .{ .data = "abcdef" };
    {
        var res = try client.synthetic(.{ .stream = long.body(3) });
        defer res.deinit();
        try expectBody(&res, "abc");
        try testing.expectEqual(3, long.at);
        try testing.expectEqualStrings("7", res.trailer("x-sum").?);
    }
    try testing.expectEqual(1, long.closes);

    var zero: Source = .{ .data = "abc" };
    {
        var res = try client.synthetic(.{ .stream = zero.body(0) });
        defer res.deinit();
        try expectBody(&res, "");
        try testing.expectEqual(0, zero.at);
    }

    for ([_]Source{ .{ .data = "abc" }, .{ .data = "abcdef", .fail_at = 3 } }) |start| {
        var source = start;
        {
            var res = try client.synthetic(.{ .stream = source.body(5) });
            defer res.deinit();
            try testing.expectError(error.ReadFailed, res.readAllAlloc(testing.allocator, 100));
            try testing.expectEqual(error.ReadFailed, res.readFailure());
            try testing.expectEqual(null, res.trailer("x-sum"));
        }
        try testing.expectEqual(1, source.closes);
    }

    var failing: Source = .{ .data = "abcdef", .fail_at = 3 };
    {
        var res = try client.synthetic(.{ .stream = failing.body(null) });
        defer res.deinit();
        try testing.expectError(error.ReadFailed, res.readAllAlloc(testing.allocator, 100));
    }
    try testing.expectEqual(1, failing.closes);

    var big: Source = .{ .data = "0123456789" };
    {
        var res = try client.synthetic(.{ .stream = big.body(null) });
        defer res.deinit();
        try testing.expectError(error.BodyTooLarge, res.readAllAlloc(testing.allocator, 4));
    }
    try testing.expectEqual(1, big.closes);

    var abandoned: Source = .{ .data = "abcdef" };
    {
        var res = try client.synthetic(.{ .stream = abandoned.body(null) });
        res.deinit();
    }
    try testing.expectEqual(1, abandoned.closes);
}

test "synthetic stream: a source that writes all it may is cut at the length, and wins over `body`" {
    var client = testClient(.{});
    defer client.deinit();
    var bulk: std.Io.Reader = .fixed("abcdefgh");
    {
        var res = try client.synthetic(.{ .stream = .{ .reader = &bulk, .length = 3 } });
        defer res.deinit();
        try expectBody(&res, "abc");
        try testing.expectEqualStrings("defgh", bulk.buffered());
    }
    // `body` is ignored, also one longer than the buffer the stream gets.
    var source: Source = .{ .data = "xyz" };
    var res = try client.synthetic(.{ .body = &@as([8192]u8, @splat('b')), .stream = source.body(3) });
    defer res.deinit();
    try expectBody(&res, "xyz");
}

test "synthetic decompress: a response with no body gets no decoder" {
    var client = testClient(.{ .decompress = .gzip(1 << 20) });
    defer client.deinit();
    const headers: []const http.Header = &.{.{ .name = "Content-Encoding", .value = "gzip" }};
    for ([_]u16{ 204, 200 }) |status| {
        var res = try client.synthetic(.{ .status = status, .headers = headers, .decompress = true });
        defer res.deinit();
        try testing.expect(!res.uncompressed);
        try expectBody(&res, "");
    }
    // A 204 has no body whatever the stream it was given says.
    var source: Source = .{ .data = "abc" };
    var res = try client.synthetic(.{ .status = 204, .headers = headers, .stream = source.body(3), .decompress = true });
    defer res.deinit();
    try testing.expect(!res.uncompressed);
    try expectBody(&res, "");
}

test "synthetic: a 101 hands no connection over, a socket being what it does not have" {
    var client = testClient(.{});
    defer client.deinit();
    var res = try client.synthetic(.{ .status = 101 });
    defer res.deinit();
    try testing.expectEqual(101, res.status);
    try testing.expectEqual(null, res.upgraded());
}

test "synthetic stream: the head's Content-Length frames the stream" {
    var client = testClient(.{});
    defer client.deinit();
    const ten: []const http.Header = &.{.{ .name = "content-length", .value = "10" }};

    var short: Source = .{ .data = "abcd" };
    {
        var res = try client.synthetic(.{ .headers = ten, .stream = short.body(null) });
        defer res.deinit();
        try testing.expectError(error.ReadFailed, res.readAllAlloc(testing.allocator, 100));
    }
    var long: Source = .{ .data = "0123456789abc" };
    {
        var res = try client.synthetic(.{ .headers = ten, .stream = long.body(null) });
        defer res.deinit();
        try expectBody(&res, "0123456789");
        try testing.expectEqual(10, long.at);
    }
    var agreeing: Source = .{ .data = "0123456789" };
    {
        var res = try client.synthetic(.{ .headers = ten, .stream = agreeing.body(10) });
        defer res.deinit();
        try expectBody(&res, "0123456789");
    }
    const two: []const http.Header = &.{ ten[0], .{ .name = "Content-Length", .value = "11" } };
    const junk: []const http.Header = &.{.{ .name = "Content-Length", .value = "+10" }};
    for ([_]struct { headers: []const http.Header, length: ?u64 }{
        .{ .headers = ten, .length = 20 },
        .{ .headers = ten, .length = 9 },
        .{ .headers = two, .length = null },
        .{ .headers = junk, .length = null },
    }) |case| {
        var source: Source = .{ .data = "abc" };
        try testing.expectError(error.InvalidHeader, client.synthetic(.{ .headers = case.headers, .stream = source.body(case.length) }));
        try testing.expectEqual(1, source.closes);
    }
    // A 204 or 304 announces nothing about the stream.
    for ([_]u16{ 204, 304 }) |status| {
        var source: Source = .{ .data = "abc" };
        var res = try client.synthetic(.{ .status = status, .headers = ten, .stream = source.body(3) });
        defer res.deinit();
        try expectBody(&res, "");
    }
    // Beside `Transfer-Encoding: chunked` the header counts for nothing.
    var chunked: Source = .{ .data = "abc" };
    var res = try client.synthetic(.{ .headers = &.{ .{ .name = "Transfer-Encoding", .value = "chunked" }, ten[0] }, .stream = chunked.body(null) });
    defer res.deinit();
    try expectBody(&res, "abc");
    // There `length` alone frames the stream.
    var framed: Source = .{ .data = "abcdef" };
    var cut = try client.synthetic(.{ .headers = &.{ .{ .name = "Transfer-Encoding", .value = "chunked" }, ten[0] }, .stream = framed.body(3) });
    defer cut.deinit();
    try expectBody(&cut, "abc");
}

test "synthetic decompress: a Content-Length of 0 leaves nothing to decode" {
    var client = testClient(.{ .decompress = .gzip(1 << 20) });
    defer client.deinit();
    var source: Source = .{ .data = "" };
    var res = try client.synthetic(.{ .headers = &.{
        .{ .name = "Content-Encoding", .value = "gzip" },
        .{ .name = "Content-Length", .value = "0" },
    }, .stream = source.body(null), .decompress = true });
    defer res.deinit();
    try testing.expect(!res.uncompressed);
    try expectBody(&res, "");
}

test "synthetic decompress: a Content-Length counts the encoded octets" {
    const text = "abcdefgh";
    const gz = try gzipOf(testing.allocator, text);
    defer testing.allocator.free(gz);
    var len_buf: [8]u8 = undefined;
    var client = testClient(.{ .decompress = .gzip(1 << 20) });
    defer client.deinit();
    for ([_]usize{ gz.len, gz.len - 1 }) |announced| {
        var source: Source = .{ .data = gz };
        var res = try client.synthetic(.{ .headers = &.{
            .{ .name = "Content-Encoding", .value = "gzip" },
            .{ .name = "Content-Length", .value = try std.mem.print(&len_buf, "{d}", .{announced}) },
        }, .stream = source.body(null), .decompress = true });
        defer res.deinit();
        if (announced == gz.len) try expectBody(&res, text) else try testing.expectError(error.CorruptGzip, res.readAllAlloc(testing.allocator, 100));
    }
}

/// Fails once, then says it has ended.
const FailOnce = struct {
    failed: bool = false,
    reader: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },

    fn stream(r: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const f: *FailOnce = @alignCast(@fieldParentPtr("reader", r));
        if (f.failed) return error.EndOfStream;
        f.failed = true;
        return error.ReadFailed;
    }
};

test "synthetic stream: a failure stays a failure" {
    var client = testClient(.{});
    defer client.deinit();
    for ([_]?u64{ null, 5 }) |length| {
        var source: FailOnce = .{};
        var res = try client.synthetic(.{ .stream = .{ .reader = &source.reader, .length = length, .trailer_at = Source.trailerAt } });
        defer res.deinit();
        try testing.expectError(error.ReadFailed, res.reader().takeByte());
        try testing.expectError(error.ReadFailed, res.reader().takeByte());
        try testing.expectEqual(null, res.trailer("x-sum"));
    }
    // So does a short body, asked again.
    var short: Source = .{ .data = "ab" };
    var res = try client.synthetic(.{ .stream = short.body(5) });
    defer res.deinit();
    try testing.expectError(error.ReadFailed, res.readAllAlloc(testing.allocator, 100));
    short.data = "abcde";
    try testing.expectError(error.ReadFailed, res.reader().takeByte());
}

const HeadAnswer = struct {
    source: Source = .{ .data = "" },
    gzip: bool = false,

    fn roundTrip(ctx: ?*anyopaque, c: *Client, _: Client.RoundTripRequest) Client.Error!Client.Response {
        const h: *HeadAnswer = @ptrCast(@alignCast(ctx.?));
        return c.synthetic(.{ .headers = &.{
            .{ .name = "Content-Length", .value = "10" },
            .{ .name = "Content-Encoding", .value = if (h.gzip) "gzip" else "identity" },
        }, .stream = h.source.body(null), .decompress = true });
    }
};

test "synthetic stream: the answer to a HEAD over a round tripper has no body" {
    for ([_]bool{ false, true }) |compressed| {
        var h: HeadAnswer = .{ .gzip = compressed };
        var client = testClient(.{ .round_tripper = .{ .ctx = &h, .round_trip = HeadAnswer.roundTrip }, .decompress = .gzip(100) });
        defer client.deinit();
        {
            var res = try client.request(.head, "http://example.test/", .{});
            defer res.deinit();
            try expectBody(&res, "");
            try testing.expect(!res.uncompressed);
            try testing.expectEqualStrings("10", res.header("content-length").?);
            try testing.expectEqual(null, res.trailer("x-sum"));
        }
        try testing.expectEqual(1, h.source.closes);
    }
}

test "synthetic stream: no body for 204, and close still runs once" {
    var client = testClient(.{});
    defer client.deinit();
    var source: Source = .{ .data = "abc" };
    {
        var res = try client.synthetic(.{ .status = 204, .stream = source.body(3) });
        defer res.deinit();
        try expectBody(&res, "");
        try testing.expectEqual(null, res.head.content_length);
        try testing.expectEqual(null, res.trailer("x-sum"));
    }
    try testing.expectEqual(0, source.at);
    try testing.expectEqual(1, source.closes);
}

test "synthetic stream: close runs once when synthetic itself fails" {
    var client = testClient(.{});
    defer client.deinit();
    var source: Source = .{ .data = "abc" };
    try testing.expectError(error.InvalidHeader, client.synthetic(.{ .headers = &.{.{ .name = "a b", .value = "1" }}, .stream = source.body(3) }));
    try testing.expectEqual(1, source.closes);
}

fn allocationRun(gpa: std.mem.Allocator, gz: []const u8) !void {
    var client: Client = .init(testing.io, gpa, .{ .decompress = .gzip(1 << 20) });
    defer client.deinit();
    var source: Source = .{ .data = gz };
    errdefer std.debug.assert(source.closes == 1);
    {
        var res = try client.synthetic(.{ .headers = &.{.{ .name = "Content-Encoding", .value = "gzip" }}, .stream = source.body(gz.len), .decompress = true });
        defer res.deinit();
        const got = try res.readAllAlloc(gpa, 100);
        defer gpa.free(got);
        try testing.expectEqualStrings("zip me", got);
    }
    try testing.expectEqual(1, source.closes);
}

fn gzipOf(gpa: std.mem.Allocator, text: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = try .initCapacity(gpa, 64);
    errdefer out.deinit();
    const window = try gpa.alloc(u8, flate.max_window_len);
    defer gpa.free(window);
    const c = try gpa.create(flate.Compress);
    defer gpa.destroy(c);
    c.* = try flate.Compress.init(&out.writer, window, .gzip, .default);
    try c.writer.writeAll(text);
    try c.finish();
    return out.toOwnedSlice();
}

test "synthetic stream: every allocation may fail, and close still runs once" {
    const gz = try gzipOf(testing.allocator, "zip me");
    defer testing.allocator.free(gz);
    try testing.checkAllAllocationFailures(testing.allocator, allocationRun, .{gz});
}

test "synthetic decompress: decodes as a real response does, only when asked, under the client's cap" {
    const text = "abcdefgh";
    const gz = try gzipOf(testing.allocator, text);
    defer testing.allocator.free(gz);
    const headers: []const http.Header = &.{.{ .name = "Content-Encoding", .value = "gzip" }};

    var client = testClient(.{ .decompress = .gzip(1 << 20) });
    defer client.deinit();
    for ([_]bool{ false, true }) |streamed| {
        var source: Source = .{ .data = gz };
        var res = try client.synthetic(.{ .headers = headers, .body = if (streamed) "" else gz, .stream = if (streamed) source.body(null) else null, .decompress = true });
        defer res.deinit();
        try testing.expect(res.uncompressed);
        try testing.expectEqual(null, res.header("content-encoding"));
        try expectBody(&res, text);
        if (streamed) try testing.expectEqualStrings("7", res.trailer("x-sum").?);
    }
    {
        var res = try client.synthetic(.{ .headers = headers, .body = gz }); // not asked
        defer res.deinit();
        try testing.expect(!res.uncompressed);
        try expectBody(&res, gz);
    }
    var off = testClient(.{});
    defer off.deinit();
    {
        var res = try off.synthetic(.{ .headers = headers, .body = gz, .decompress = true });
        defer res.deinit();
        try testing.expect(!res.uncompressed);
    }
    var capped = testClient(.{ .decompress = .gzip(4) });
    defer capped.deinit();
    {
        var source: Source = .{ .data = gz };
        var res = try capped.synthetic(.{ .headers = headers, .stream = source.body(null), .decompress = true });
        defer res.deinit();
        try testing.expectError(error.BodyTooLarge, res.readAllAlloc(testing.allocator, 100));
    }
}

const Redirecting = struct {
    first: Source = .{ .data = "moved" },
    second: Source = .{ .data = "here" },

    fn roundTrip(ctx: ?*anyopaque, c: *Client, req: Client.RoundTripRequest) Client.Error!Client.Response {
        const r: *Redirecting = @ptrCast(@alignCast(ctx.?));
        if (std.mem.eql(u8, req.url.path, "/a"))
            return c.synthetic(.{ .status = 302, .headers = &.{.{ .name = "Location", .value = "/b" }}, .stream = r.first.body(5) });
        return c.synthetic(.{ .stream = r.second.body(4) });
    }
};

test "synthetic stream: a followed redirect closes the body it leaves behind, once" {
    var r: Redirecting = .{};
    var client = testClient(.{ .round_tripper = .{ .ctx = &r, .round_trip = Redirecting.roundTrip } });
    defer client.deinit();
    {
        var res = try client.request(.get, "http://origin.test/a", .{});
        defer res.deinit();
        try testing.expectEqual(1, r.first.closes);
        try testing.expectEqual(0, r.first.at);
        try expectBody(&res, "here");
    }
    try testing.expectEqual(1, r.second.closes);
}

test "synthetic stream: with wipe_buffers every block, the body's buffers included, is zero when freed" {
    const gz = try gzipOf(testing.allocator, "secret-token");
    defer testing.allocator.free(gz);
    for ([_]bool{ true, false }) |wipe| {
        var spy: testkit.WipeSpy = .{ .child = testing.allocator };
        {
            var client: Client = .init(testing.io, spy.allocator(), .{ .wipe_buffers = wipe, .decompress = .gzip(100) });
            defer client.deinit();
            for ([_]bool{ false, true }) |decode| {
                var source: Source = .{ .data = if (decode) gz else "secret-token" };
                var res = try client.synthetic(.{ .headers = if (decode) &.{.{ .name = "Content-Encoding", .value = "gzip" }} else &.{}, .stream = source.body(null), .decompress = decode });
                defer res.deinit();
                try expectBody(&res, "secret-token");
            }
        }
        if (wipe) try testing.expectEqual(0, spy.dirty_frees) else try testing.expect(spy.dirty_frees > 0);
    }
}
