// SPDX-License-Identifier: MIT

//! Tests added by the whole-module mutation run, wave 3 (Client side): one per
//! mutant the earlier waves let survive. They use only the public surface and
//! loopback peers, and each stands on its own.

const std = @import("std");
const testing = std.testing;
const net = std.Io.net;
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");

const http = @import("root.zig");
const Client = @import("Client.zig");
const Server = @import("Server.zig");

// ── https -> http redirect gate, end to end ─────────────────────────────────
//
// `Client.request` refuses a redirect from `https://` to `http://` unless
// `RequestOptions.allow_https_to_http_redirect` is set, and refuses it BEFORE
// any dial ("a refused host receives nothing"). The helper's truth table was
// tested; the gate's call in `request` was not (dropping it survived). The
// origin here is a real `tlsserver` on loopback; the redirect target is a plain
// listener that records whether anything spoke to it.

/// One-connection TLS origin on a thread (`tlsserver`): handshake, record the
/// ALPN protocol it selected, then either answer 302 to `location` or serve
/// "hello tls" as h2 (ALPN `h2`) / h1.
const TlsOrigin = struct {
    io: std.Io,
    server: net.Server,
    ck: tlsserver.CertifiedKey,
    mode: enum { redirect, app } = .app,
    alpn: []const []const u8 = &.{},
    location: []const u8 = "",
    served: std.atomic.Value(u32) = .init(0),
    /// 0 = the handshake did not finish; else 1 + the selected protocol's
    /// length (1 = no ALPN protocol selected).
    chosen_len: std.atomic.Value(u32) = .init(0),
    chosen_buf: [16]u8 = undefined,

    fn run(o: *TlsOrigin) void {
        o.serve() catch {};
    }

    fn chosenAlpn(o: *const TlsOrigin) ?[]const u8 {
        const n = o.chosen_len.load(.acquire);
        return if (n <= 1) null else o.chosen_buf[0 .. n - 1];
    }

    fn hello(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        try rw.writeAll("hello tls");
    }

    fn serve(o: *TlsOrigin) !void {
        const gpa = testing.allocator;
        const ck = o.ck;
        var prng = std.Random.DefaultPrng.init(0x302);
        const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random(), .alpn_protocols = o.alpn };

        const stream = try o.server.accept(o.io);
        defer stream.close(o.io);
        const in_buf = try gpa.alloc(u8, tlsserver.record.max_record_len);
        defer gpa.free(in_buf);
        const out_buf = try gpa.alloc(u8, tlsserver.server.minOutputLen(&cfg, &ck));
        defer gpa.free(out_buf);
        const joiner = try gpa.alloc(u8, tlsserver.inbound.Joiner.bufferLen(tlsserver.inbound.default_max_message));
        defer gpa.free(joiner);
        var sr = stream.reader(o.io, in_buf);
        var sw = stream.writer(o.io, out_buf);
        var conn = tlsserver.Connection.init(&cfg, &sr.interface, &sw.interface, joiner);
        defer conn.deinit();

        try conn.handshake();
        if (conn.server.alpnProtocol()) |p| {
            @memcpy(o.chosen_buf[0..p.len], p);
            o.chosen_len.store(@intCast(p.len + 1), .release);
        } else o.chosen_len.store(1, .release);

        switch (o.mode) {
            .redirect => {
                const data = (try conn.read()) orelse return;
                if (!std.mem.startsWith(u8, data, "GET ")) return;
                var resp: [256]u8 = undefined;
                const text = try std.mem.print(&resp, "HTTP/1.1 302 Found\r\nLocation: {s}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", .{o.location});
                try conn.writeAll(text);
            },
            .app => {
                if (o.chosenAlpn()) |p| if (std.mem.eql(u8, p, http.alpn_h2)) {
                    http.h2_server.serveStream(gpa, conn.reader(), conn.writer(), null, .{ .handler = hello });
                    _ = o.served.fetchAdd(1, .release);
                    try conn.close();
                    return;
                };
                var head: [4096]u8 = undefined;
                var request_body: [1024]u8 = undefined;
                var response_body: [1024]u8 = undefined;
                var chunk: [256]u8 = undefined;
                Server.serveStream(.{ .handler = hello }, conn.reader(), conn.writer(), .{
                    .head = &head,
                    .request_body = &request_body,
                    .response_body = &response_body,
                    .chunk = &chunk,
                });
            },
        }
        _ = o.served.fetchAdd(1, .release);
        try conn.close();
    }
};

/// One-connection plain peer: counts a request line, answers 200 "ok".
const PlainTarget = struct {
    io: std.Io,
    server: net.Server,
    hit: std.atomic.Value(u32) = .init(0),

    fn run(p: *PlainTarget) void {
        const s = p.server.accept(p.io) catch return;
        defer s.close(p.io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        var sw = s.writer(p.io, &wbuf);
        const first = sr.interface.takeDelimiterInclusive('\n') catch return;
        if (!std.mem.startsWith(u8, first, "GET ")) return;
        _ = p.hit.fetchAdd(1, .release);
        while (true) {
            const l = sr.interface.takeDelimiterInclusive('\n') catch return;
            if (l.len <= 2) break;
        }
        sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok") catch return;
        sw.interface.flush() catch return;
    }

    /// Unblock a still-waiting `accept` so the thread can be joined.
    fn release(p: *PlainTarget, port: u16) void {
        if (p.hit.load(.acquire) != 0) return;
        const addr = net.IpAddress.parse("127.0.0.1", port) catch return;
        const s = addr.connect(p.io, .{ .mode = .stream }) catch return;
        s.close(p.io);
    }
};

fn redirectRig(allow: bool) !void {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);

    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const plain_l = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    var target: PlainTarget = .{ .io = io, .server = plain_l };
    defer target.server.socket.close(io);
    const plain_port = plain_l.socket.address.getPort();

    const tls_l = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    var loc_buf: [64]u8 = undefined;
    var origin: TlsOrigin = .{
        .io = io,
        .server = tls_l,
        .ck = pair.certifiedKey(),
        .mode = .redirect,
        .location = try std.mem.print(&loc_buf, "http://127.0.0.1:{d}/secret", .{plain_port}),
    };
    defer origin.server.socket.close(io);
    const tls_port = tls_l.socket.address.getPort();

    const t_plain = try std.Thread.spawn(.{}, PlainTarget.run, .{&target});
    defer t_plain.join();
    defer target.release(plain_port);
    const t_tls = try std.Thread.spawn(.{}, TlsOrigin.run, .{&origin});
    defer t_tls.join();

    var client = Client.init(io, gpa, .{
        .tls = .{ .verify = .insecure_no_verify },
        .connect_timeout_ms = 3000,
        .total_timeout_ms = 6000,
    });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/start", .{tls_port});

    if (allow) {
        var res = try client.request(.get, url, .{ .allow_https_to_http_redirect = true });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.head.status);
        try testing.expectEqual(@as(u32, 1), target.hit.load(.acquire));
    } else {
        try testing.expectError(error.RedirectRefused, client.request(.get, url, .{}));
        // The plain target was never dialed.
        target.release(plain_port);
        try testing.expectEqual(@as(u32, 0), target.hit.load(.acquire));
    }
}

test "request: an https origin that redirects to http:// is refused by default, and nothing dials the http target" {
    try redirectRig(false);
}

test "request: allow_https_to_http_redirect follows the same redirect (control for the refusal above)" {
    try redirectRig(true);
}

// ── HTTPS through a real TLS server ─────────────────────────────────────────
// Until `tlsserver` became a test dependency nothing here ever ran the client's
// TLS path against a peer: the flush of the ciphertext, the ALPN offer and the
// h2 start were only compiled.

fn tlsRig(origin_alpn: []const []const u8, client_h2: bool, expect_h2: bool, expect_chosen: ?[]const u8) !void {
    return tlsRigPool(origin_alpn, client_h2, expect_h2, expect_chosen, true);
}

fn tlsRigPool(origin_alpn: []const []const u8, client_h2: bool, expect_h2: bool, expect_chosen: ?[]const u8, pool_enabled: bool) !void {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);

    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const tls_l = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    var origin: TlsOrigin = .{ .io = io, .server = tls_l, .ck = pair.certifiedKey(), .alpn = origin_alpn };
    defer origin.server.socket.close(io);
    const port = tls_l.socket.address.getPort();
    const t = try std.Thread.spawn(.{}, TlsOrigin.run, .{&origin});
    defer t.join();

    var client = Client.init(io, gpa, .{
        .tls = .{ .verify = .insecure_no_verify },
        .http2 = if (client_h2) .alpn() else null,
        .pool = .{ .enabled = pool_enabled },
        .connect_timeout_ms = 3000,
        .total_timeout_ms = 6000,
    });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{port});

    var res = try client.request(.get, url, .{});
    defer res.deinit();
    try testing.expectEqual(@as(u16, 200), res.status);
    try testing.expectEqual(if (expect_h2) http.Client.Proto.http2 else http.Client.Proto.http1_1, res.proto());
    const body = try res.readAllAlloc(gpa, 1024);
    defer gpa.free(body);
    try testing.expectEqualStrings("hello tls", body);
    if (expect_chosen) |want| {
        try testing.expectEqualStrings(want, origin.chosenAlpn().?);
    } else try testing.expect(origin.chosenAlpn() == null);
}

test "https over TLS: a client without http2 offers no ALPN, and the response arrives (ciphertext flushed)" {
    try tlsRig(&.{ "h2", "http/1.1" }, false, false, null);
}

test "https over TLS: http2 client against an ALPN h2 origin speaks h2" {
    try tlsRig(&.{ "h2", "http/1.1" }, true, true, "h2");
}

test "mutation 2026-11-28: https over TLS with the pool off: an h2 exchange outlives the connection's own reference, and everything is freed" {
    try tlsRigPool(&.{ "h2", "http/1.1" }, true, true, "h2", false);
}

test "https over TLS: http2 client against an http/1.1-only origin stays on HTTP/1.1" {
    try tlsRig(&.{"http/1.1"}, true, false, "http/1.1");
}

// ── native TLS listener (`Server.Options.tls`) ──────────────────────────────

fn tlsListenerHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/big")) {
        // Several TLS records of body.
        var chunk: [1000]u8 = undefined;
        @memset(&chunk, 'x');
        for (0..40) |_| try rw.writeAll(&chunk);
        return;
    }
    if (std.mem.eql(u8, req.path, "/tls")) return rw.writeAll(if (req.is_tls) "tls=1" else "tls=0");
    if (std.mem.eql(u8, req.path, "/stream")) {
        // A flushed chunk, then a pause: the client must get "a" during the pause.
        try rw.writeAll("a");
        try rw.flush();
        std.Io.Threaded.global_single_threaded.io().sleep(.fromMilliseconds(700), .awake) catch {};
        try rw.writeAll("b");
        return;
    }
    var total: usize = 0;
    var buf: [4096]u8 = undefined;
    const r = req.reader();
    while (true) {
        const n = r.readSliceShort(&buf) catch return error.ReadFailed;
        total += n;
        if (n < buf.len) break;
    }
    var out: [64]u8 = undefined;
    try rw.writeAll(try std.mem.print(&out, "n={d}", .{total}));
}

fn tlsListenerRig(client_h2: bool) !void {
    if (comptime !Server.tls_enabled) return error.SkipZigTest; // `-Dhttp-tls=false`: the refusal has its own test
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);
    const ck = pair.certifiedKey();
    var prng = std.Random.DefaultPrng.init(0x7154);
    const cfg: tlsserver.Config = .{
        .certificate = .{ .fixed = &ck },
        .random = prng.random(), // replaced per connection by the server
        .alpn_protocols = &.{ "h2", "http/1.1" },
    };

    var server = Server.init(io, gpa, .{ .handler = tlsListenerHandler, .tls = .{ .config = &cfg } });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, struct {
        fn run(s: *Server) void {
            s.serve() catch {};
        }
    }.run, .{&server});
    defer t.join();
    defer server.shutdown();
    const port = server.boundAddress().getPort();

    var client = Client.init(io, gpa, .{
        .tls = .{ .verify = .insecure_no_verify },
        .http2 = if (client_h2) .alpn() else null,
        .connect_timeout_ms = 3000,
        .total_timeout_ms = 10000,
    });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{port});
    const big_url = try std.mem.print(url_buf[0..], "https://127.0.0.1:{d}/big", .{port});

    // The request knows its transport (`Request.is_tls`), on h1 and h2.
    {
        var tls_buf: [64]u8 = undefined;
        const tls_url = try std.mem.print(&tls_buf, "https://127.0.0.1:{d}/tls", .{port});
        var res = try client.request(.get, tls_url, .{});
        defer res.deinit();
        const body = try res.readAllAlloc(gpa, 16);
        defer gpa.free(body);
        try testing.expectEqualStrings("tls=1", body);
    }
    // A flushed chunk is sealed and sent at once, not when the record fills
    // (h1: the sequential h2 loop writes its frames when the handler returns).
    if (!client_h2) {
        var s_buf: [64]u8 = undefined;
        const stream_url = try std.mem.print(&s_buf, "https://127.0.0.1:{d}/stream", .{port});
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        var res = try client.request(.get, stream_url, .{});
        defer res.deinit();
        const first = try res.reader().take(1);
        try testing.expectEqualStrings("a", first);
        const took_ms = @divFloor(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
        try testing.expect(took_ms < 500);
        const rest = try res.readAllAlloc(gpa, 16);
        defer gpa.free(rest);
        try testing.expectEqualStrings("b", rest);
    }
    // A body spread over several records, both ways.
    {
        var res = try client.request(.get, big_url, .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqual(if (client_h2) http.Client.Proto.http2 else http.Client.Proto.http1_1, res.proto());
        const body = try res.readAllAlloc(gpa, 100_000);
        defer gpa.free(body);
        try testing.expectEqual(@as(usize, 40_000), body.len);
        try testing.expect(std.mem.allEqual(u8, body, 'x'));
    }
    {
        const upload = try gpa.alloc(u8, 50_000);
        defer gpa.free(upload);
        @memset(upload, 'u');
        var res = try client.request(.post, url, .{ .body = upload });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings("n=50000", body);
    }
    // One connection served them all: the dialed h2 connection was pooled.
    if (client_h2) try testing.expectEqual(@as(usize, 1), client.dialCount());
}

test "Server.Options.tls: HTTP/1.1 over TLS, bodies across records both ways" {
    try tlsListenerRig(false);
}

test "Server.Options.tls: ALPN h2 serves HTTP/2 over TLS with the same handler" {
    try tlsListenerRig(true);
}

// ── mutation 2026-11-28 (delta audit): the TLS listener's edges ─────────────

const ErrLog = struct {
    n: std.atomic.Value(u32) = .init(0),
    kind: Server.ErrorKind = .handler_failed,
    err: ?anyerror = null,
    status: u16 = 999,

    fn record(ctx: ?*anyopaque, kind: Server.ErrorKind, err: ?anyerror, status: u16, _: ?net.IpAddress) void {
        const l: *ErrLog = @ptrCast(@alignCast(ctx.?));
        l.kind = kind;
        l.err = err;
        l.status = status;
        _ = l.n.fetchAdd(1, .release);
    }
};

fn tlsEdgeServe(s: *Server) void {
    s.serve() catch {};
}

test "mutation 2026-11-28: Server.Options.tls: a failed handshake is reported as request_refused, and a close ends with close_notify" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);
    const ck = pair.certifiedKey();
    var prng = std.Random.DefaultPrng.init(0x7155);
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    var log: ErrLog = .{};
    var server = Server.init(io, gpa, .{ .handler = tlsListenerHandler, .tls = .{ .config = &cfg }, .on_error = ErrLog.record, .on_error_ctx = &log });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, tlsEdgeServe, .{&server});
    defer t.join();
    defer server.shutdown();
    const addr = server.boundAddress();

    // Plain HTTP at the TLS port: the handshake fails, the connection ends,
    // on_error hears it (refused, status 0, an error).
    {
        const s = try addr.connect(io, .{ .mode = .stream });
        defer s.close(io);
        var wbuf: [64]u8 = undefined;
        var sw = s.writer(io, &wbuf);
        try sw.interface.writeAll("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        try sw.interface.flush();
        var rbuf: [256]u8 = undefined;
        var sr = s.reader(io, &rbuf);
        var sink: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&sink);
        _ = sr.interface.streamRemaining(&w) catch {};
        var waited: u32 = 0;
        while (log.n.load(.acquire) == 0 and waited < 2000) : (waited += 5) io.sleep(.fromMilliseconds(5), .awake) catch {};
        try testing.expectEqual(@as(u32, 1), log.n.load(.acquire));
        try testing.expectEqual(Server.ErrorKind.request_refused, log.kind);
        try testing.expect(log.err != null);
        try testing.expectEqual(@as(u16, 0), log.status);
    }

    // A client that refuses truncation sees a clean end: close_notify.
    {
        const s = try addr.connect(io, .{ .mode = .stream });
        defer s.close(io);
        const tls = @import("tlsclient");
        var sock_r: [tls.Client.min_buffer_len]u8 = undefined;
        var sock_w: [tls.Client.min_buffer_len]u8 = undefined;
        var tls_r: [tls.Client.min_buffer_len + 4096]u8 = undefined;
        var tls_w: [1024]u8 = undefined;
        var sr = s.reader(io, &sock_r);
        var sw = s.writer(io, &sock_w);
        var entropy: [tls.Client.Options.entropy_len]u8 = undefined;
        try io.randomSecure(&entropy);
        var cli: tls.Client = undefined;
        try tls.Client.initInto(&cli, &sr.interface, &sw.interface, .{
            .host = .no_verification,
            .ca = .no_verification,
            .read_buffer = &tls_r,
            .write_buffer = &tls_w,
            .entropy = &entropy,
            .realtime_now = std.Io.Clock.real.now(io),
            .allow_truncation_attacks = false,
        });
        try cli.writer.writeAll("GET /tls HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        try cli.writer.flush();
        try sw.interface.flush(); // the record sits in the socket writer until flushed
        var out: [1024]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        _ = try cli.reader.streamRemaining(&w); // no error: the stream ended with close_notify
        try testing.expect(std.mem.endsWith(u8, w.buffered(), "tls=1"));
    }
}

test "Server.Options.tls: a handshake fed one octet at a time ends at the whole-request deadline, though no single wait is long" {
    try handshakeDripEnds(300, 0);
}

test "Server.Options.tls: a handshake fed one octet at a time ends at read_header_timeout_ms when that is the shorter one" {
    // The idle timeout is not the bound of this phase, and a long one must not stretch it.
    try handshakeDripEnds(60_000, 300);
}

fn handshakeDripEnds(request_timeout_ms: u32, read_header_timeout_ms: u32) !void {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);
    const ck = pair.certifiedKey();
    var prng = std.Random.DefaultPrng.init(0x7156);
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    var log: ErrLog = .{};
    // No wait below is near the stall bound; the whole-request deadline is what has to end it.
    var server = Server.init(io, gpa, .{
        .handler = tlsListenerHandler,
        .tls = .{ .config = &cfg },
        .read_timeout_ms = 20_000,
        .request_timeout_ms = request_timeout_ms,
        .read_header_timeout_ms = read_header_timeout_ms,
        .idle_timeout_ms = 20_000,
        .on_error = ErrLog.record,
        .on_error_ctx = &log,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, tlsEdgeServe, .{&server});
    defer t.join();
    defer server.shutdown();

    const s = try server.boundAddress().connect(io, .{ .mode = .stream });
    defer s.close(io);
    var wbuf: [8]u8 = undefined;
    var sw = s.writer(io, &wbuf);
    // A handshake record of 16,384 octets that begins a ClientHello of 65,535: every octet is
    // a legal beginning, and none of them ends anything.
    const drip = [_]u8{ 0x16, 0x03, 0x01, 0x40, 0x00, 0x01, 0x00, 0xff, 0xff };
    var sent: usize = 0;
    var waited: u32 = 0;
    while (waited < 1500 and log.n.load(.acquire) == 0) : (waited += 50) {
        const octet: u8 = if (sent < drip.len) drip[sent] else 0;
        sent += 1;
        sw.interface.writeAll(&.{octet}) catch break;
        sw.interface.flush() catch break;
        io.sleep(.fromMilliseconds(50), .awake) catch {};
    }
    // Ended by the server, and long before the octets ran out.
    try testing.expectEqual(@as(u32, 1), log.n.load(.acquire));
    try testing.expectEqual(Server.ErrorKind.request_refused, log.kind);
    try testing.expect(waited < 1000);
}

test "Server.Options.tls: after the handshake, a record that never ends is cut by the whole-request deadline, counted from its first octet" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);
    const ck = pair.certifiedKey();
    var prng = std.Random.DefaultPrng.init(0x7157);
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    var log: ErrLog = .{};
    // The handshake itself has to fit the same budget, so it is not a tight one.
    var server = Server.init(io, gpa, .{
        .handler = tlsListenerHandler,
        .tls = .{ .config = &cfg },
        .read_timeout_ms = 20_000,
        .request_timeout_ms = 1000,
        .on_error = ErrLog.record,
        .on_error_ctx = &log,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, tlsEdgeServe, .{&server});
    defer t.join();
    defer server.shutdown();

    const s = try server.boundAddress().connect(io, .{ .mode = .stream });
    defer s.close(io);
    const tls = @import("tlsclient");
    var sock_r: [tls.Client.min_buffer_len]u8 = undefined;
    var sock_w: [tls.Client.min_buffer_len]u8 = undefined;
    var tls_r: [tls.Client.min_buffer_len + 4096]u8 = undefined;
    var tls_w: [1024]u8 = undefined;
    var sr = s.reader(io, &sock_r);
    var sw = s.writer(io, &sock_w);
    var entropy: [tls.Client.Options.entropy_len]u8 = undefined;
    try io.randomSecure(&entropy);
    var cli: tls.Client = undefined;
    try tls.Client.initInto(&cli, &sr.interface, &sw.interface, .{
        .host = .no_verification,
        .ca = .no_verification,
        .read_buffer = &tls_r,
        .write_buffer = &tls_w,
        .entropy = &entropy,
        .realtime_now = std.Io.Clock.real.now(io),
        .allow_truncation_attacks = false,
    });
    try sw.interface.flush();

    // The header of an application-data record of 16,384 octets, then its body, all of it an
    // octet at a time: nothing of a request ever reaches the HTTP loop, no single wait is
    // long, and no read brings more than one octet (the budget starts with the first).
    const record_head = [_]u8{ 0x17, 0x03, 0x03, 0x40, 0x00 };
    var sent: usize = 0;
    var waited: u32 = 0;
    while (waited < 4000 and log.n.load(.acquire) == 0) : (waited += 50) {
        const octet: u8 = if (sent < record_head.len) record_head[sent] else 0;
        sent += 1;
        sw.interface.writeAll(&.{octet}) catch break;
        sw.interface.flush() catch break;
        io.sleep(.fromMilliseconds(50), .awake) catch {};
    }
    try testing.expectEqual(@as(u32, 1), log.n.load(.acquire));
    try testing.expectEqual(Server.ErrorKind.timed_out, log.kind);
    try testing.expectEqual(@as(?anyerror, error.NoRequestTimeout), log.err);
    try testing.expect(waited < 3000);
}

fn h2cPingHandler(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.writeAll("here");
}

test "Server: an h2c connection outlives request_timeout_ms and read_header_timeout_ms; the deadlines of the accept phase end with it" {
    // The budget that bounds the protocol peek (and a TLS handshake) is a
    // request's; an HTTP/2 connection has its own clock (`max_h2c_connection_ms`)
    // and must not inherit one that would cut it a moment after accept.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = Server.init(io, gpa, .{
        .handler = h2cPingHandler,
        .enable_h2c = true,
        .read_timeout_ms = 20_000,
        .request_timeout_ms = 200,
        .read_header_timeout_ms = 150,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, tlsEdgeServe, .{&server});
    defer t.join();
    defer server.shutdown();

    var client = Client.init(io, gpa, .{});
    defer client.deinit();
    const hs = try client.connectH2c("127.0.0.1", server.boundAddress().getPort(), .{});
    defer hs.close();
    // Once at once, once long after both deadlines counted from accept, and
    // once more long after the second request's first octet.
    for (0..3) |i| {
        if (i != 0) io.sleep(.fromMilliseconds(450), .awake) catch {};
        const sid = try hs.request(.get, "/", .{});
        var res = try hs.awaitResponse(sid);
        defer res.deinit(gpa);
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqualStrings("here", res.body);
    }
}

/// A sink that takes nothing: what a handler streams the connection into when
/// its own destination (a file, an upstream) has failed.
const FailingSink = struct {
    var seen: ?anyerror = null;
    var done: std.atomic.Value(bool) = .init(false);

    fn drain(_: *std.Io.Writer, _: []const []const u8, _: usize) std.Io.Writer.Error!usize {
        return error.WriteFailed;
    }
    const vtable: std.Io.Writer.VTable = .{ .drain = drain };

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        defer done.store(true, .release);
        seen = null;
        try rw.upgrade("foo");
        const up = req.upgraded(rw).?;
        var sink: std.Io.Writer = .{ .vtable = &vtable, .buffer = &.{} };
        _ = up.reader.stream(&sink, .unlimited) catch |err| {
            seen = err;
        };
    }
};

// A request body does not reach the socket with the handler's writer (`h1.streamBuffered`
// fills the connection's buffer first), an upgraded connection does.
test "Server: an upgraded connection streamed into a sink that fails is the sink's failure (WriteFailed), not a read error of the peer" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = Server.init(io, gpa, .{ .handler = FailingSink.handler, .read_timeout_ms = 5000 });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, tlsEdgeServe, .{&server});
    defer t.join();
    defer server.shutdown();
    FailingSink.done.store(false, .release);

    const s = try server.boundAddress().connect(io, .{ .mode = .stream });
    defer s.close(io);
    var wbuf: [128]u8 = undefined;
    var sw = s.writer(io, &wbuf);
    try sw.interface.writeAll("GET / HTTP/1.1\r\nHost: t\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n");
    try sw.interface.flush();
    io.sleep(.fromMilliseconds(100), .awake) catch {};
    sw.interface.writeAll("hello") catch {};
    sw.interface.flush() catch {};
    var waited: u32 = 0;
    while (!FailingSink.done.load(.acquire) and waited < 3000) : (waited += 5) io.sleep(.fromMilliseconds(5), .awake) catch {};
    try testing.expect(FailingSink.done.load(.acquire));
    try testing.expectEqual(@as(?anyerror, error.WriteFailed), FailingSink.seen);
}

fn zeroFill(_: *anyopaque, buf: []u8) void {
    @memset(buf, 0);
}

test "mutation 2026-11-28: tls_listener.Session.create: every session has its own CSPRNG, the config's random is replaced, output_buffer_len is honoured" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);
    const ck = pair.certifiedKey();
    var dummy: u8 = 0;
    // A config whose own random is a constant zero: a session must not use it.
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = .{ .ptr = &dummy, .fillFn = zeroFill } };
    const tl = Server.tls_listener;
    const s1 = try tl.Session.create(gpa, io, .{ .config = &cfg });
    defer s1.destroy();
    const s2 = try tl.Session.create(gpa, io, .{ .config = &cfg, .output_buffer_len = 70_000 });
    defer s2.destroy();
    var a: [32]u8 = undefined;
    var b: [32]u8 = undefined;
    s1.cfg.random.bytes(&a);
    s2.cfg.random.bytes(&b);
    try testing.expect(!std.mem.allEqual(u8, &a, 0));
    try testing.expect(!std.mem.allEqual(u8, &b, 0));
    try testing.expect(!std.mem.eql(u8, &a, &b));
    try testing.expectEqual(@as(usize, 70_000), s2.out_buf.len);
    try testing.expect(s1.out_buf.len >= tlsserver.server.full_record_output_len);
    try testing.expect(s1.out_buf.len != 70_000);
}

// ── unsolicited responses on a pooled connection (2026-12-14) ───────────────

/// Holds an origin's extra bytes back until the client has pooled the connection.
const Late = struct {
    pooled: std.atomic.Value(bool) = .init(false),
    sent: std.atomic.Value(bool) = .init(false),

    fn wait(flag: *std.atomic.Value(bool)) void {
        while (!flag.load(.acquire)) std.Thread.yield() catch {};
    }

    /// Nagle would hold the late bytes until the client's delayed ACK of the
    /// answer, past the client's look.
    fn noDelay(s: net.Stream) void {
        std.posix.setsockopt(s.socket.handle, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&@as(c_int, 1))) catch {};
    }

    /// The client's side: the connection is idle now; back when the bytes are in.
    fn letGo(l: *Late) void {
        l.pooled.store(true, .release);
        wait(&l.sent);
    }
};

/// What happens to a connection while it is idle.
const Event = union(enum) { bytes: []const u8, fin, rst };

const LateOrigin = struct {
    io: std.Io,
    server: net.Server,
    late: Late = .{},
    /// For the first connection.
    event: Event,

    fn run(o: *LateOrigin) void {
        defer o.late.sent.store(true, .release);
        for ([_][]const u8{ "first", "honest" }, 0..) |body, i| {
            if (i == 1) o.late.sent.store(true, .release);
            const s = o.server.accept(o.io) catch return;
            defer s.close(o.io);
            Late.noDelay(s);
            var rb: [2048]u8 = undefined;
            var wb: [2048]u8 = undefined;
            var r = s.reader(o.io, &rb);
            var w = s.writer(o.io, &wb);
            while (true) {
                const line = r.interface.takeDelimiterInclusive('\n') catch return;
                if (std.mem.eql(u8, line, "\r\n")) break;
            }
            w.interface.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body }) catch return;
            w.interface.flush() catch return;
            if (i == 0) {
                Late.wait(&o.late.pooled);
                switch (o.event) {
                    .bytes => |b| {
                        w.interface.writeAll(b) catch return;
                        w.interface.flush() catch return;
                    },
                    .fin => s.shutdown(o.io, .both) catch return,
                    .rst => {
                        // With the close at the end of this iteration.
                        const l = std.posix.linger{ .onoff = 1, .linger = 0 };
                        std.posix.setsockopt(s.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.LINGER, std.mem.asBytes(&l)) catch return;
                        continue;
                    },
                }
                o.late.sent.store(true, .release);
            }
            _ = r.interface.discardRemaining() catch {}; // until the client closes
        }
    }
};

const Second = enum { get, get_plain, upload, upload_plain };

/// One request, then `event` while the connection is idle, then
/// `second`: it must be answered by a new connection.
fn lateAnswer(event: Event, second: Second, fake: ?*const @FieldType(std.Io.VTable, "batchAwaitConcurrent")) !void {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var vt = io.vtable.*;
    if (fake) |f| vt.batchAwaitConcurrent = f.*;
    const client_io: std.Io = .{ .userdata = io.userdata, .vtable = &vt };
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const l = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    var origin: LateOrigin = .{ .io = io, .server = l, .event = event };
    defer origin.server.socket.close(io);
    const port = l.socket.address.getPort();
    const t = try std.Thread.spawn(.{}, LateOrigin.run, .{&origin});
    defer t.join();
    // An origin that waits for a second connection nobody makes is released.
    defer if ((net.IpAddress{ .ip4 = .loopback(port) }).connect(io, .{ .mode = .stream })) |s| s.close(io) else |_| {};
    defer origin.late.pooled.store(true, .release);

    var client = Client.init(client_io, gpa, .{ .connect_timeout_ms = 3000, .total_timeout_ms = 6000 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});
    const first = try client.getAlloc(gpa, url, 64);
    defer gpa.free(first);
    try testing.expectEqualStrings("first", first);
    try testing.expectEqual(@as(usize, 1), client.poolIdleCount());
    origin.late.letGo();

    var res = switch (second) {
        .get => try client.request(.get, url, .{}),
        .get_plain => try client.requestPlain(.get, url, .{}),
        inline .upload, .upload_plain => |how| up: {
            var up = if (how == .upload) try client.requestStreaming(.put, url, .{}, 0) else try client.requestStreamingPlain(.put, url, .{}, 0);
            break :up try up.finish();
        },
    };
    defer res.deinit();
    const body = try res.readAllAlloc(gpa, 64);
    defer gpa.free(body);
    try testing.expectEqualStrings("honest", body);
    try testing.expectEqual(@as(usize, 2), client.dialCount());
}

test "a response that arrives while the connection is idle is not given to the next request" {
    inline for (@typeInfo(Second).@"enum".field_names) |name|
        try lateAnswer(.{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nforged" }, @field(Second, name), null);
    // One byte is as much an answer to nothing.
    try lateAnswer(.{ .bytes = "H" }, .get, null);
}

test "a connection closed while it was idle costs a dial, also for an upload that could not be retried" {
    inline for (@typeInfo(Second).@"enum".field_names) |name|
        inline for (.{ Event.fin, Event.rst }) |how| try lateAnswer(how, @field(Second, name), null);
}

var base_wait: @FieldType(std.Io.VTable, "batchAwaitConcurrent") = undefined;

test "an idle connection's read that completed although the wait reported a timeout counts" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    base_wait = threaded.io().vtable.batchAwaitConcurrent;
    threaded.deinit();
    const F = struct {
        fn wait(ud: ?*anyopaque, b: *std.Io.Batch, timeout: std.Io.Timeout) std.Io.Batch.AwaitConcurrentError!void {
            try base_wait(ud, b, timeout);
            return error.Timeout;
        }
    };
    const f: @FieldType(std.Io.VTable, "batchAwaitConcurrent") = F.wait;
    try lateAnswer(.{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nforged" }, .get, &f);
}

test "a cancelation that meets the look at an idle connection cancels the request and frees the connection" {
    const F = struct {
        fn wait(_: ?*anyopaque, _: *std.Io.Batch, _: std.Io.Timeout) std.Io.Batch.AwaitConcurrentError!void {
            return error.Canceled;
        }
    };
    const f: @FieldType(std.Io.VTable, "batchAwaitConcurrent") = F.wait;
    try testing.expectError(error.Canceled, lateAnswer(.{ .bytes = "x" }, .get, &f));
}

const EagerOrigin = struct {
    io: std.Io,
    server: net.Server,

    /// The first connection answers its one request twice in one write; the
    /// second connection answers properly.
    fn run(o: *EagerOrigin) void {
        for ([_][]const u8{
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst" ++
                "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nforsomeone",
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhonest",
        }) |reply| {
            const s = o.server.accept(o.io) catch return;
            defer s.close(o.io);
            var rb: [2048]u8 = undefined;
            var wb: [2048]u8 = undefined;
            var r = s.reader(o.io, &rb);
            var w = s.writer(o.io, &wb);
            while (true) {
                const line = r.interface.takeDelimiterInclusive('\n') catch return;
                if (std.mem.eql(u8, line, "\r\n")) break;
            }
            w.interface.writeAll(reply) catch return;
            w.interface.flush() catch return;
            _ = r.interface.discardRemaining() catch {}; // until the client closes
        }
    }
};

test "a second response nobody asked for is not given to the next request: the connection is closed, not pooled" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const l = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    var origin: EagerOrigin = .{ .io = io, .server = l };
    defer origin.server.socket.close(io);
    const t = try std.Thread.spawn(.{}, EagerOrigin.run, .{&origin});
    defer t.join();

    var client = Client.init(io, gpa, .{ .connect_timeout_ms = 3000, .total_timeout_ms = 6000 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{l.socket.address.getPort()});
    const first = try client.getAlloc(gpa, url, 64);
    defer gpa.free(first);
    try testing.expectEqualStrings("first", first);
    try testing.expectEqual(@as(usize, 0), client.poolIdleCount());
    const second = try client.getAlloc(gpa, url, 64);
    defer gpa.free(second);
    try testing.expectEqualStrings("honest", second);
    try testing.expectEqual(@as(usize, 2), client.dialCount());
}

/// Speaks TLS with two connections in turn. The first answers its request and
/// sends `extra` behind the answer, in the same write (with `late`, once the
/// client has pooled the connection); the next one is asked only
/// if the client closed the first.
const EagerTlsOrigin = struct {
    io: std.Io,
    server: net.Server,
    ck: tlsserver.CertifiedKey,
    extra: Extra,
    late: ?*Late = null,

    const Extra = enum {
        /// Another response, in a record of its own.
        response,
        /// The same, with the end of the record missing.
        cut_response,
        /// Nothing the HTTP layer would see.
        key_update,
        /// Only the first 3 bytes of a record: not even its header.
        cut_header,
        /// The server's close_notify.
        close_notify,
        /// A record header and a body that is not a record under the keys.
        garbage,
    };

    fn run(o: *EagerTlsOrigin) void {
        defer if (o.late) |l| l.sent.store(true, .release);
        for (0..2) |i| o.serve(i) catch {};
    }

    fn serve(o: *EagerTlsOrigin, index: usize) !void {
        const gpa = testing.allocator;
        var prng = std.Random.DefaultPrng.init(0x303);
        const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &o.ck }, .random = prng.random() };
        const s = try o.server.accept(o.io);
        defer s.close(o.io);
        if (o.late != null) Late.noDelay(s);
        const in_buf = try gpa.alloc(u8, tlsserver.record.max_record_len);
        defer gpa.free(in_buf);
        const out_buf = try gpa.alloc(u8, tlsserver.server.minOutputLen(&cfg, &o.ck));
        defer gpa.free(out_buf);
        const joiner = try gpa.alloc(u8, tlsserver.inbound.Joiner.bufferLen(tlsserver.inbound.default_max_message));
        defer gpa.free(joiner);
        var sr = s.reader(o.io, in_buf);
        var sw = s.writer(o.io, out_buf);
        var conn = tlsserver.Connection.init(&cfg, &sr.interface, &sw.interface, joiner);
        defer conn.deinit();
        try conn.handshake();
        if (try conn.read() == null) return;
        const first = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst";
        const second = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhonest";
        const forged = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nforged";
        if (index == 1) return conn.writeAll(second);
        if (o.late) |l| {
            try conn.writeAll(first);
            Late.wait(&l.pooled);
        } else _ = try conn.server.write(first);
        const sent_len = conn.server.pendingOutput().len;
        switch (o.extra) {
            .response, .cut_response, .cut_header => _ = try conn.server.write(forged),
            .key_update => try conn.server.keyUpdate(.update_not_requested),
            .close_notify => try conn.server.close(),
            .garbage => {},
        }
        const out = conn.server.pendingOutput();
        var raw = s.writer(o.io, &.{});
        const cut: usize = switch (o.extra) {
            .cut_response => out.len - 4,
            .cut_header => sent_len + 3,
            else => out.len,
        };
        // One write, so that the client reads it all at once.
        const noise_len: usize = if (o.extra == .garbage) 29 else 0;
        const flight = try gpa.alloc(u8, cut + noise_len);
        defer gpa.free(flight);
        @memcpy(flight[0..cut], out[0..cut]);
        // 5 bytes of header (application data, TLS 1.2 version field, length 24), then 24 bytes of noise.
        if (o.extra == .garbage) {
            @memset(flight[cut..], 'A');
            @memcpy(flight[cut..][0..5], "\x17\x03\x03\x00\x18");
        }
        try raw.interface.writeAll(flight);
        conn.server.discardOutput(out.len);
        if (o.late) |l| l.sent.store(true, .release);
        if (o.extra == .key_update) {
            if (try conn.read() == null) return; // the second request came here
            return conn.writeAll(second);
        }
        _ = conn.read() catch {}; // until the client closes
    }
};

fn eagerTls(extra: EagerTlsOrigin.Extra, is_late: bool, dials: usize) !void {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const l = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    var late: Late = .{};
    var origin: EagerTlsOrigin = .{ .io = io, .server = l, .ck = pair.certifiedKey(), .extra = extra, .late = if (is_late) &late else null };
    defer late.pooled.store(true, .release);
    defer origin.server.socket.close(io);
    const t = try std.Thread.spawn(.{}, EagerTlsOrigin.run, .{&origin});
    defer t.join();
    const port = l.socket.address.getPort();
    // An origin that waits for a second connection nobody makes is released.
    defer if ((net.IpAddress{ .ip4 = .loopback(port) }).connect(io, .{ .mode = .stream })) |s| s.close(io) else |_| {};

    var client = Client.init(io, gpa, .{ .tls = .{ .verify = .insecure_no_verify }, .connect_timeout_ms = 3000, .total_timeout_ms = 6000 });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{port});
    const first = try client.getAlloc(gpa, url, 64);
    defer gpa.free(first);
    try testing.expectEqualStrings("first", first);
    try testing.expectEqual(if (is_late) 1 else 2 - dials, client.poolIdleCount());
    if (is_late) late.letGo();
    const second = try client.getAlloc(gpa, url, 64);
    defer gpa.free(second);
    try testing.expectEqualStrings("honest", second);
    try testing.expectEqual(dials, client.dialCount());
}

test "over TLS a second response in a record of its own is not given to the next request either" {
    try eagerTls(.response, false, 2);
}

test "over TLS a record cut in the middle behind the response closes the connection" {
    try eagerTls(.cut_response, false, 2);
}

test "over TLS a record whose header is cut, a close_notify, and a record that does not open are not given to the next request either" {
    try eagerTls(.cut_header, false, 2);
    try eagerTls(.close_notify, false, 2);
    try eagerTls(.garbage, false, 2);
}

test "over TLS a KeyUpdate behind the response does not cost the connection" {
    try eagerTls(.key_update, false, 1);
}

test "over TLS too: what arrives while the connection is idle closes it, a KeyUpdate does not" {
    try eagerTls(.response, true, 2);
    try eagerTls(.cut_response, true, 2);
    try eagerTls(.key_update, true, 1);
}
