// SPDX-License-Identifier: MIT

//! `Options.body_read_timeout_ms` / `RequestOptions.body_read_timeout_ms`
//! (2026-12-13): a streamed response body whose peer goes silent ends in
//! `error.ReadFailed` from `Response.reader()` and `error.Timeout` from
//! `Response.readFailure`; a peer that trickles is not cut off; the stalled
//! connection is closed, not pooled; a cancelation stays `Canceled`.
//!
//! The origin is a scripted raw TCP peer (`Peer`): per accepted connection a
//! list of requests, each answered by a list of timed byte steps, then the
//! connection is closed or held silent until the client closes it.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const net = std.Io.net;
const tlsserver = @import("tlsserver");

const h1 = @import("h1.zig");
const Client = @import("Client.zig");
const Response = Client.Response;

const Step = struct { bytes: []const u8, delay_ms: u32 = 0 };
const Req = struct { steps: []const Step };
const ConnScript = struct {
    reqs: []const Req,
    /// After the last request: hold the connection silent (until the client
    /// closes it or `hold_max_ms` pass) instead of closing it.
    hold: bool = false,
};

const hold_max_ms: u32 = 4000;

const Peer = struct {
    io: std.Io,
    listener: *net.Server,
    /// Connection `i` follows `conns[min(i, conns.len - 1)]`.
    conns: []const ConnScript,
    accepted: std.atomic.Value(u32) = .init(0),
    /// Held connections the client closed.
    client_closed: std.atomic.Value(u32) = .init(0),
    /// Held connections nobody closed within `hold_max_ms` (a test failure).
    hold_expired: std.atomic.Value(u32) = .init(0),
    stop: std.atomic.Value(u32) = .init(0),

    fn run(p: *Peer) void {
        var i: usize = 0;
        while (p.stop.load(.acquire) == 0) : (i += 1) {
            const s = p.listener.accept(p.io) catch return;
            _ = p.accepted.fetchAdd(1, .release);
            p.serve(s, p.conns[@min(i, p.conns.len - 1)]) catch {};
            s.close(p.io);
        }
    }

    fn serve(p: *Peer, s: net.Stream, script: ConnScript) !void {
        var rbuf: [2048]u8 = undefined;
        var wbuf: [2048]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        var sw = s.writer(p.io, &wbuf);
        for (script.reqs) |req| {
            var head_buf: [2048]u8 = undefined;
            _ = h1.readHead(&sr.interface, &head_buf) catch return;
            for (req.steps) |st| {
                if (st.delay_ms != 0) try p.io.sleep(.fromMilliseconds(st.delay_ms), .awake);
                try sw.interface.writeAll(st.bytes);
                try sw.interface.flush();
            }
        }
        if (!script.hold) return;
        // Silent until the client closes: a read with a watchdog.
        var one: [1]u8 = undefined;
        var data: [1][]u8 = .{&one};
        const op: std.Io.Operation = .{ .net_read = .{ .socket_handle = s.socket.handle, .data = &data } };
        const r = p.io.operateTimeout(op, .{ .duration = .{ .raw = .fromMilliseconds(hold_max_ms), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => {
                _ = p.hold_expired.fetchAdd(1, .release);
                return;
            },
            else => return,
        };
        // EOF or reset: the client let go.
        _ = r;
        _ = p.client_closed.fetchAdd(1, .release);
    }
};

const Fixture = struct {
    threaded: std.Io.Threaded,
    io: std.Io,
    listener: net.Server,
    port: u16,
    peer: Peer,
    thread: std.Thread,

    fn init(fx: *Fixture, conns: []const ConnScript) !void {
        fx.threaded = std.Io.Threaded.init(testing.allocator, .{});
        errdefer fx.threaded.deinit();
        fx.io = fx.threaded.io();
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        fx.listener = addr.listen(fx.io, .{}) catch |err| {
            return testkit.loopbackSkip("body timeout test listen failed ({t})", .{err});
        };
        errdefer fx.listener.deinit(fx.io);
        fx.port = fx.listener.socket.address.getPort();
        fx.peer = .{ .io = fx.io, .listener = &fx.listener, .conns = conns };
        fx.thread = try std.Thread.spawn(.{}, Peer.run, .{&fx.peer});
    }

    fn deinit(fx: *Fixture) void {
        fx.peer.stop.store(1, .release);
        // Wake the `accept` the peer is blocked in (it re-checks `stop`).
        if (net.IpAddress.parse("127.0.0.1", fx.port)) |a| {
            if (a.connect(fx.io, .{ .mode = .stream })) |s| s.close(fx.io) else |_| {}
        } else |_| {}
        fx.thread.join();
        fx.listener.deinit(fx.io);
        fx.threaded.deinit();
    }

    fn url(fx: *const Fixture, buf: []u8) ![]const u8 {
        return std.mem.print(buf, "http://127.0.0.1:{d}/", .{fx.port});
    }

    fn nowMs(fx: *const Fixture) i64 {
        const ts = std.Io.Clock.Timestamp.now(fx.io, .awake);
        return @intCast(@divTrunc(ts.raw.nanoseconds, std.time.ns_per_ms));
    }

    fn waitFor(fx: *const Fixture, flag: *const std.atomic.Value(u32), want: u32) bool {
        const t0 = fx.nowMs();
        while (flag.load(.acquire) < want) {
            if (fx.nowMs() - t0 > 3000) return false;
            fx.io.sleep(.fromMilliseconds(2), .awake) catch return false;
        }
        return true;
    }
};

/// The reader ends in `ReadFailed`, `readFailure` names `Timeout`, and it
/// happened on the limit, not on some later event.
fn expectStalled(fx: *const Fixture, res: *Response, limit_ms: i64) !void {
    const t0 = fx.nowMs();
    try testing.expectError(error.ReadFailed, res.reader().allocRemaining(testing.allocator, .limited(1 << 20)));
    const took = fx.nowMs() - t0;
    try testing.expect(res.readFailure() == error.Timeout);
    try testing.expect(took >= @divTrunc(limit_ms * 8, 10));
    try testing.expect(took < limit_ms * 8 + 500);
}

const cl10_head = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";

test "body_read_timeout_ms: Content-Length body that stalls ends in Timeout, connection closed" {
    var fx: Fixture = undefined;
    try fx.init(&.{.{ .reqs = &.{.{ .steps = &.{.{ .bytes = cl10_head ++ "abc" }} }}, .hold = true }});
    defer fx.deinit();
    var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 250 });
    defer client.deinit();
    var ub: [64]u8 = undefined;
    var res = try client.request(.get, try fx.url(&ub), .{});
    try expectStalled(&fx, &res, 250);
    res.deinit();
    // The connection was closed, not pooled: the peer saw the client let go.
    try testing.expect(fx.waitFor(&fx.peer.client_closed, 1));
    try testing.expectEqual(@as(u32, 0), fx.peer.hold_expired.load(.acquire));
}

test "body_read_timeout_ms: chunked body (data, and the trailer section) that stalls ends in Timeout" {
    const data_stall: ConnScript = .{ .reqs = &.{.{ .steps = &.{.{ .bytes = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n" }} }}, .hold = true };
    // The last chunk came; the trailer section (here: nothing yet) did not.
    const trailer_stall: ConnScript = .{ .reqs = &.{.{ .steps = &.{.{ .bytes = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-T: 1\r\n" }} }}, .hold = true };
    for ([_]ConnScript{ data_stall, trailer_stall }) |script| {
        var fx: Fixture = undefined;
        try fx.init(&.{script});
        defer fx.deinit();
        var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 250 });
        defer client.deinit();
        var ub: [64]u8 = undefined;
        var res = try client.request(.get, try fx.url(&ub), .{});
        defer res.deinit();
        try expectStalled(&fx, &res, 250);
    }
}

test "body_read_timeout_ms: until-close body that stalls ends in Timeout" {
    var fx: Fixture = undefined;
    try fx.init(&.{.{ .reqs = &.{.{ .steps = &.{.{ .bytes = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc" }} }}, .hold = true }});
    defer fx.deinit();
    var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 250 });
    defer client.deinit();
    var ub: [64]u8 = undefined;
    var res = try client.request(.get, try fx.url(&ub), .{});
    defer res.deinit();
    try expectStalled(&fx, &res, 250);
}

// 46 bytes: `gzip.compress("hello world, hello world, hello world! " * 20)` of CPython.
const gz = [_]u8{
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0x28, 0xcf, 0x2f, 0xca, 0x49, 0xd1, 0x51, 0xc8,
    0xc0, 0xc1, 0x51, 0xc4, 0x29, 0x33, 0xaa, 0x6c, 0x54, 0xd9, 0xb0, 0x51, 0x06, 0x00, 0x9b, 0x8c, 0x70, 0x32, 0x0c, 0x03, 0x00, 0x00,
};
const gz_head = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 46\r\n\r\n";

test "body_read_timeout_ms: gzip body (uncompressed) that stalls ends in Timeout; a whole one still decodes" {
    {
        var fx: Fixture = undefined;
        try fx.init(&.{.{ .reqs = &.{.{ .steps = &.{.{ .bytes = gz_head ++ gz[0..20] }} }}, .hold = true }});
        defer fx.deinit();
        var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 250, .decompress = .gzip(1 << 20) });
        defer client.deinit();
        var ub: [64]u8 = undefined;
        var res = try client.request(.get, try fx.url(&ub), .{});
        defer res.deinit();
        try testing.expect(res.uncompressed);
        try expectStalled(&fx, &res, 250);
    }
    {
        // The same bytes trickled in three pieces, each gap under the limit.
        var fx: Fixture = undefined;
        try fx.init(&.{.{ .reqs = &.{.{ .steps = &.{
            .{ .bytes = gz_head ++ gz[0..20] },
            .{ .bytes = gz[20..30], .delay_ms = 150 },
            .{ .bytes = gz[30..], .delay_ms = 150 },
        } }} }});
        defer fx.deinit();
        var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 250, .decompress = .gzip(1 << 20) });
        defer client.deinit();
        var ub: [64]u8 = undefined;
        var res = try client.request(.get, try fx.url(&ub), .{});
        defer res.deinit();
        const body = try res.readAllAlloc(testing.allocator, 1 << 20);
        defer testing.allocator.free(body);
        try testing.expectEqual(@as(usize, 39 * 20), body.len);
    }
}

test "body_read_timeout_ms: every read restarts the clock — one byte per half limit does not time out" {
    var fx: Fixture = undefined;
    const steps = [_]Step{
        .{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\na" },
        .{ .bytes = "b", .delay_ms = 150 },
        .{ .bytes = "c", .delay_ms = 150 },
        .{ .bytes = "d", .delay_ms = 150 },
        .{ .bytes = "e", .delay_ms = 150 },
        .{ .bytes = "f", .delay_ms = 150 },
    };
    try fx.init(&.{.{ .reqs = &.{.{ .steps = &steps }} }});
    defer fx.deinit();
    var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 300 });
    defer client.deinit();
    var ub: [64]u8 = undefined;
    var res = try client.request(.get, try fx.url(&ub), .{});
    defer res.deinit();
    const t0 = fx.nowMs();
    const body = try res.readAllAlloc(testing.allocator, 64);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("abcdef", body);
    // Longer than the limit in total: the clock restarted on each read.
    try testing.expect(fx.nowMs() - t0 >= 600);
}

test "body_read_timeout_ms: the request's value overrides the client's (0 = off, a number = on)" {
    // Client limit 250 ms, request says 0: a 600 ms gap is fine.
    {
        var fx: Fixture = undefined;
        try fx.init(&.{.{ .reqs = &.{.{ .steps = &.{
            .{ .bytes = cl10_head ++ "abc" },
            .{ .bytes = "defghij", .delay_ms = 600 },
        } }} }});
        defer fx.deinit();
        var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 250 });
        defer client.deinit();
        var ub: [64]u8 = undefined;
        var res = try client.request(.get, try fx.url(&ub), .{ .body_read_timeout_ms = 0 });
        defer res.deinit();
        const body = try res.readAllAlloc(testing.allocator, 64);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("abcdefghij", body);
    }
    // Client limit off, request says 250: the same stall ends in Timeout.
    {
        var fx: Fixture = undefined;
        try fx.init(&.{.{ .reqs = &.{.{ .steps = &.{.{ .bytes = cl10_head ++ "abc" }} }}, .hold = true }});
        defer fx.deinit();
        var client = Client.init(fx.io, testing.allocator, .{});
        defer client.deinit();
        var ub: [64]u8 = undefined;
        var res = try client.request(.get, try fx.url(&ub), .{ .body_read_timeout_ms = 250 });
        defer res.deinit();
        try expectStalled(&fx, &res, 250);
    }
}

fn readAllOnce(res: *Response, gpa: std.mem.Allocator) Client.Error![]u8 {
    return res.readAllAlloc(gpa, 64);
}

test "body_read_timeout_ms: a canceled stalled read is Canceled, not Timeout" {
    var fx: Fixture = undefined;
    try fx.init(&.{.{ .reqs = &.{.{ .steps = &.{.{ .bytes = cl10_head ++ "abc" }} }}, .hold = true }});
    defer fx.deinit();
    // A limit far beyond the test: only the cancelation can end the read.
    var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 3000, .pool = .{ .enabled = false } });
    defer client.deinit();
    var ub: [64]u8 = undefined;
    var res = try client.request(.get, try fx.url(&ub), .{});
    defer res.deinit();
    var fut = try fx.io.concurrent(readAllOnce, .{ &res, testing.allocator });
    try fx.io.sleep(.fromMilliseconds(200), .awake);
    try testing.expectError(error.Canceled, fut.cancel(fx.io));
}

test "body_read_timeout_ms: after a stall the next request dials a new connection; after a complete body the pooled one is read untimed" {
    {
        var fx: Fixture = undefined;
        try fx.init(&.{
            .{ .reqs = &.{.{ .steps = &.{.{ .bytes = cl10_head ++ "abc" }} }}, .hold = true },
            .{ .reqs = &.{.{ .steps = &.{.{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" }} }} },
        });
        defer fx.deinit();
        var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 200 });
        defer client.deinit();
        var ub: [64]u8 = undefined;
        const u = try fx.url(&ub);
        {
            var res = try client.request(.get, u, .{});
            defer res.deinit();
            try expectStalled(&fx, &res, 200);
        }
        var res = try client.request(.get, u, .{});
        defer res.deinit();
        const body = try res.readAllAlloc(testing.allocator, 64);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("ok", body);
        try testing.expectEqual(@as(u32, 2), fx.peer.accepted.load(.acquire));
    }
    {
        // Second request on the same connection: its head arrives after 500 ms, over
        // the limit of 200 ms. The head is no body, so it must not time out.
        const ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        var fx: Fixture = undefined;
        try fx.init(&.{.{ .reqs = &.{
            .{ .steps = &.{.{ .bytes = ok }} },
            .{ .steps = &.{.{ .bytes = ok, .delay_ms = 500 }} },
        } }});
        defer fx.deinit();
        var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 200 });
        defer client.deinit();
        var ub: [64]u8 = undefined;
        const u = try fx.url(&ub);
        for (0..2) |_| {
            var res = try client.request(.get, u, .{});
            defer res.deinit();
            const body = try res.readAllAlloc(testing.allocator, 64);
            defer testing.allocator.free(body);
            try testing.expectEqualStrings("ok", body);
        }
        try testing.expectEqual(@as(u32, 1), fx.peer.accepted.load(.acquire));
    }
}

test "body_read_timeout_ms: an upgraded (101) connection is not timed" {
    var fx: Fixture = undefined;
    try fx.init(&.{.{ .reqs = &.{.{ .steps = &.{
        .{ .bytes = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x-test\r\n\r\n" },
        .{ .bytes = "hi", .delay_ms = 500 },
    } }} }});
    defer fx.deinit();
    var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 150 });
    defer client.deinit();
    var ub: [64]u8 = undefined;
    var res = try client.request(.get, try fx.url(&ub), .{ .headers = &.{
        .{ .name = "Connection", .value = "Upgrade" },
        .{ .name = "Upgrade", .value = "x-test" },
    } });
    defer res.deinit();
    const up = res.upgraded().?;
    try testing.expectEqualStrings("hi", try up.reader().take(2));
}

test "body_read_timeout_ms: off (the default) changes nothing — a 400 ms gap is read" {
    var fx: Fixture = undefined;
    try fx.init(&.{.{ .reqs = &.{.{ .steps = &.{
        .{ .bytes = cl10_head ++ "abc" },
        .{ .bytes = "defghij", .delay_ms = 400 },
    } }} }});
    defer fx.deinit();
    var client = Client.init(fx.io, testing.allocator, .{});
    defer client.deinit();
    var ub: [64]u8 = undefined;
    var res = try client.request(.get, try fx.url(&ub), .{});
    defer res.deinit();
    const body = try res.readAllAlloc(testing.allocator, 64);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("abcdefghij", body);
}

// ── over TLS ────────────────────────────────────────────────────────────────

/// A one-connection `tlsserver` origin: handshake, read the request, then
/// each step as its own TLS record(s) after its delay, then silent for
/// `hold_max_ms` (the client's close, or the limit, ends the test first).
const TlsPeer = struct {
    io: std.Io,
    server: net.Server,
    ck: tlsserver.CertifiedKey,
    steps: []const Step,

    fn run(o: *TlsPeer) void {
        o.serve() catch {};
    }

    fn serve(o: *TlsPeer) !void {
        const gpa = testing.allocator;
        const ck = o.ck;
        var prng = std.Random.DefaultPrng.init(0x302);
        const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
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
        _ = (try conn.read()) orelse return;
        for (o.steps) |st| {
            if (st.delay_ms != 0) try o.io.sleep(.fromMilliseconds(st.delay_ms), .awake);
            try conn.writeAll(st.bytes);
        }
        try o.io.sleep(.fromMilliseconds(hold_max_ms), .awake);
    }
};

fn tlsRig(steps: []const Step, limit_ms: u32, comptime body: fn (*Fixture, *Response, u32) anyerror!void) !void {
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
    var origin: TlsPeer = .{ .io = io, .server = l, .ck = pair.certifiedKey(), .steps = steps };
    defer origin.server.socket.close(io);
    const port = l.socket.address.getPort();
    const t = try std.Thread.spawn(.{}, TlsPeer.run, .{&origin});
    defer t.join();
    var client = Client.init(io, gpa, .{ .tls = .{ .verify = .insecure_no_verify }, .body_read_timeout_ms = limit_ms });
    defer client.deinit();
    var ub: [64]u8 = undefined;
    const url = try std.mem.print(&ub, "https://127.0.0.1:{d}/", .{port});
    var res = try client.request(.get, url, .{});
    defer res.deinit();
    // `Fixture` is only a clock and a place for `expectStalled`: reuse its helpers.
    var fx: Fixture = undefined;
    fx.io = io;
    try body(&fx, &res, limit_ms);
}

fn tlsStall(fx: *Fixture, res: *Response, limit_ms: u32) !void {
    try expectStalled(fx, res, limit_ms);
}

fn tlsTrickle(_: *Fixture, res: *Response, _: u32) !void {
    const body = try res.readAllAlloc(testing.allocator, 64);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("abcdef", body);
}

test "body_read_timeout_ms: over TLS a stalled Content-Length body and a stalled chunked body end in Timeout" {
    try tlsRig(&.{.{ .bytes = cl10_head ++ "abc" }}, 250, tlsStall);
    try tlsRig(&.{.{ .bytes = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n" }}, 250, tlsStall);
}

test "body_read_timeout_ms: over TLS one record per half limit does not time out" {
    try tlsRig(&.{
        .{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\na" },
        .{ .bytes = "b", .delay_ms = 150 },
        .{ .bytes = "c", .delay_ms = 150 },
        .{ .bytes = "d", .delay_ms = 150 },
        .{ .bytes = "ef", .delay_ms = 150 },
    }, 300, tlsTrickle);
}

// ── over h2 (TLS, ALPN) ─────────────────────────────────────────────────────

const Server = @import("Server.zig");
const http = @import("root.zig");
const h2 = @import("h2.zig");
const hpack = @import("hpack.zig");

/// A `Writer` in front of the socket writer that, when `split_next` is set,
/// delivers the next write in two halves with a pause between: a TLS record
/// cut in the middle on the wire.
const SplitWriter = struct {
    io: std.Io,
    inner: *std.Io.Writer,
    split_next: std.atomic.Value(bool) = .init(false),
    pause_ms: u32 = 700,
    w: std.Io.Writer,

    fn init(io: std.Io, inner: *std.Io.Writer, buffer: []u8) SplitWriter {
        return .{ .io = io, .inner = inner, .w = .{ .vtable = &.{ .drain = drain }, .buffer = buffer } };
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const s: *SplitWriter = @alignCast(@fieldParentPtr("w", w));
        var total: usize = w.end;
        try s.put(w.buffer[0..w.end]);
        for (data[0 .. data.len - 1]) |d| {
            try s.put(d);
            total += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            try s.put(last);
            total += last.len;
        }
        s.inner.flush() catch return error.WriteFailed;
        return w.consume(total);
    }

    fn put(s: *SplitWriter, bytes: []const u8) std.Io.Writer.Error!void {
        if (bytes.len > 8 and s.split_next.swap(false, .acq_rel)) {
            const half = bytes.len / 2;
            s.inner.writeAll(bytes[0..half]) catch return error.WriteFailed;
            s.inner.flush() catch return error.WriteFailed;
            s.io.sleep(.fromMilliseconds(s.pause_ms), .awake) catch {};
            s.inner.writeAll(bytes[half..]) catch return error.WriteFailed;
            return;
        }
        s.inner.writeAll(bytes) catch return error.WriteFailed;
    }
};

/// A raw h2 origin over TLS (`h2.Connection` in server role): `/stall`
/// answers HEADERS + "abc" and then nothing, anything else a whole "ok".
/// Records the RST_STREAM it receives.
const H2Peer = struct {
    io: std.Io,
    server: net.Server,
    ck: tlsserver.CertifiedKey,
    rst_cancel: std.atomic.Value(u32) = .init(0),
    requests: std.atomic.Value(u32) = .init(0),

    fn run(o: *H2Peer) void {
        o.serve() catch {};
    }

    fn serve(o: *H2Peer) !void {
        const gpa = testing.allocator;
        const ck = o.ck;
        var prng = std.Random.DefaultPrng.init(0x302);
        const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random(), .alpn_protocols = &.{http.alpn_h2} };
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
        var split = SplitWriter.init(o.io, &sw.interface, try gpa.alloc(u8, out_buf.len));
        defer gpa.free(split.w.buffer);
        var conn = tlsserver.Connection.init(&cfg, &sr.interface, &split.w, joiner);
        defer conn.deinit();
        try conn.handshake();

        var srv = h2.Connection.init(gpa, .server, .{});
        defer srv.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        var events: std.ArrayList(h2.Event) = .empty;
        defer {
            for (events.items) |*ev| ev.deinit(gpa);
            events.deinit(gpa);
        }
        try srv.sendPreface(&wire);
        try conn.writeAll(wire.items);
        wire.clearRetainingCapacity();
        const ok_fields = [_]hpack.Field{.{ .name = ":status", .value = "200" }};
        while (true) {
            const data = (conn.read() catch return) orelse return;
            try srv.recv(data, &wire, &events);
            for (events.items) |*ev| {
                switch (ev.*) {
                    .headers => |hd| {
                        _ = o.requests.fetchAdd(1, .release);
                        var path: []const u8 = "";
                        for (hd.headers.fields) |f| if (std.mem.eql(u8, f.name, ":path")) {
                            path = f.value;
                        };
                        if (std.mem.eql(u8, path, "/stall")) {
                            try srv.sendHeaders(&wire, hd.stream_id, &ok_fields, false);
                            try srv.sendData(&wire, hd.stream_id, "abc", false);
                        } else if (std.mem.eql(u8, path, "/split")) {
                            // The head whole, then one DATA record cut in
                            // the middle on the wire, its second half late.
                            try srv.sendHeaders(&wire, hd.stream_id, &ok_fields, false);
                            try conn.writeAll(wire.items);
                            wire.clearRetainingCapacity();
                            try srv.sendData(&wire, hd.stream_id, "split-body-split-body", true);
                            split.split_next.store(true, .release);
                        } else {
                            try srv.sendHeaders(&wire, hd.stream_id, &ok_fields, false);
                            try srv.sendData(&wire, hd.stream_id, "ok", true);
                        }
                    },
                    .stream_reset => |r| if (r.code == .cancel) {
                        _ = o.rst_cancel.fetchAdd(1, .release);
                    },
                    else => {},
                }
                ev.deinit(gpa);
            }
            events.clearRetainingCapacity();
            if (wire.items.len != 0) {
                try conn.writeAll(wire.items);
                wire.clearRetainingCapacity();
            }
        }
    }
};

test "body_read_timeout_ms: over h2 a stalled stream ends in Timeout, the connection stays usable and pooled" {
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
    var origin: H2Peer = .{ .io = io, .server = l, .ck = pair.certifiedKey() };
    defer origin.server.socket.close(io);
    const port = l.socket.address.getPort();
    const t = try std.Thread.spawn(.{}, H2Peer.run, .{&origin});
    defer t.join();

    var client = Client.init(io, gpa, .{ .tls = .{ .verify = .insecure_no_verify }, .http2 = .alpn(), .body_read_timeout_ms = 250 });
    defer client.deinit();
    var ub: [64]u8 = undefined;
    const base = try std.mem.print(&ub, "https://127.0.0.1:{d}", .{port});
    var url_a: [80]u8 = undefined;
    {
        var res = try client.request(.get, try std.mem.print(&url_a, "{s}/stall", .{base}), .{});
        defer res.deinit();
        try testing.expect(res.proto() == .http2);
        var fx: Fixture = undefined;
        fx.io = io;
        try expectStalled(&fx, &res, 250);
    }
    // Only that stream was given up: the connection serves the next request, no second dial.
    var url_b: [80]u8 = undefined;
    var res = try client.request(.get, try std.mem.print(&url_b, "{s}/ok", .{base}), .{ .body_read_timeout_ms = 0 });
    defer res.deinit();
    const body = try res.readAllAlloc(gpa, 64);
    defer gpa.free(body);
    try testing.expectEqualStrings("ok", body);
    try testing.expectEqual(@as(usize, 1), client.dialCount());
    // The stalled stream was reset with CANCEL, on the wire.
    try testing.expectEqual(@as(u32, 1), origin.rst_cancel.load(.acquire));
}

test "body_read_timeout_ms: over h2 a stall in the middle of a TLS record fails only that stream; the record is completed later and the connection carries on" {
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
    var origin: H2Peer = .{ .io = io, .server = l, .ck = pair.certifiedKey() };
    defer origin.server.socket.close(io);
    const port = l.socket.address.getPort();
    const t = try std.Thread.spawn(.{}, H2Peer.run, .{&origin});
    defer t.join();

    var client = Client.init(io, gpa, .{ .tls = .{ .verify = .insecure_no_verify }, .http2 = .alpn(), .body_read_timeout_ms = 250 });
    defer client.deinit();
    var ub: [64]u8 = undefined;
    const base = try std.mem.print(&ub, "https://127.0.0.1:{d}", .{port});
    var url_a: [80]u8 = undefined;
    {
        var res = try client.request(.get, try std.mem.print(&url_a, "{s}/split", .{base}), .{});
        defer res.deinit();
        var fx: Fixture = undefined;
        fx.io = io;
        try expectStalled(&fx, &res, 250);
    }
    // The rest of the cut record arrives now (700 ms after its first half)
    // and is read through; then the next request is answered on the same
    // connection. Had the cut record been lost, the TLS stream would be out of
    // step and this would fail.
    var url_b: [80]u8 = undefined;
    var res = try client.request(.get, try std.mem.print(&url_b, "{s}/ok", .{base}), .{ .body_read_timeout_ms = 0 });
    defer res.deinit();
    const body = try res.readAllAlloc(gpa, 64);
    defer gpa.free(body);
    try testing.expectEqualStrings("ok", body);
    try testing.expectEqual(@as(usize, 1), client.dialCount());
}

// ── the plain and streaming entry points, and the direct `stream` path (delta mutation 2026-12-13) ──

const stall_script: ConnScript = .{ .reqs = &.{.{ .steps = &.{.{ .bytes = cl10_head ++ "abc" }} }}, .hold = true };

test "body_read_timeout_ms: requestPlain takes the client's limit and the request's own" {
    // The client's.
    {
        var fx: Fixture = undefined;
        try fx.init(&.{stall_script});
        defer fx.deinit();
        var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 250 });
        defer client.deinit();
        var ub: [64]u8 = undefined;
        var res = try client.requestPlain(.get, try fx.url(&ub), .{});
        defer res.deinit();
        try expectStalled(&fx, &res, 250);
    }
    // The request's, over a client with none; and 0 over a client's limit.
    {
        var fx: Fixture = undefined;
        try fx.init(&.{stall_script});
        defer fx.deinit();
        var client = Client.init(fx.io, testing.allocator, .{});
        defer client.deinit();
        var ub: [64]u8 = undefined;
        var res = try client.requestPlain(.get, try fx.url(&ub), .{ .body_read_timeout_ms = 250 });
        defer res.deinit();
        try expectStalled(&fx, &res, 250);
    }
    {
        var fx: Fixture = undefined;
        try fx.init(&.{.{ .reqs = &.{.{ .steps = &.{
            .{ .bytes = cl10_head ++ "abc" },
            .{ .bytes = "defghij", .delay_ms = 600 },
        } }} }});
        defer fx.deinit();
        var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 250 });
        defer client.deinit();
        var ub: [64]u8 = undefined;
        var res = try client.requestPlain(.get, try fx.url(&ub), .{ .body_read_timeout_ms = 0 });
        defer res.deinit();
        const body = try res.readAllAlloc(testing.allocator, 64);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("abcdefghij", body);
    }
}

fn streamingStall(plain: bool, client_ms: u32, request_ms: ?u32) !void {
    var fx: Fixture = undefined;
    try fx.init(&.{stall_script});
    defer fx.deinit();
    var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = client_ms });
    defer client.deinit();
    var ub: [64]u8 = undefined;
    const u = try fx.url(&ub);
    const opts: Client.RequestOptions = .{ .body_read_timeout_ms = request_ms };
    var up = if (plain) try client.requestStreamingPlain(.post, u, opts, 3) else try client.requestStreaming(.post, u, opts, 3);
    try up.writer().writeAll("xyz");
    var res = try up.finish();
    defer res.deinit();
    try expectStalled(&fx, &res, 250);
}

test "body_read_timeout_ms: the response to a streamed upload is timed too, by the client's limit or the request's" {
    for ([_]bool{ false, true }) |plain| {
        try streamingStall(plain, 250, null);
        try streamingStall(plain, 0, 250);
        // The request's 250 wins over a client limit far above the test.
        try streamingStall(plain, 60_000, 250);
    }
}

test "body_read_timeout_ms: a body read straight into a big writer stops at the body's end and keeps every byte" {
    // 40 000 bytes, then 5 that do not belong to the body, in ONE write. The writer is larger
    // than the connection's buffer and the body is longer than it, so the body goes through the
    // socket reader's `stream` (the timed one) with a limit of what is left of the body: a
    // `stream` that read all it could would take the 5 bytes too.
    const head = "HTTP/1.1 200 OK\r\nContent-Length: 40000\r\n\r\n";
    var payload: [40_005]u8 = undefined;
    for (payload[0..40_000], 0..) |*b, i| b.* = @intCast('a' + i % 26);
    @memcpy(payload[40_000..], "EXTRA");
    const steps = [_]Step{
        .{ .bytes = head },
        .{ .bytes = &payload, .delay_ms = 150 },
    };
    var fx: Fixture = undefined;
    try fx.init(&.{.{ .reqs = &.{.{ .steps = &steps }} }});
    defer fx.deinit();
    var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 5000 });
    defer client.deinit();
    var ub: [64]u8 = undefined;
    var res = try client.request(.get, try fx.url(&ub), .{});
    defer res.deinit();
    var big: [64 * 1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&big);
    const n = try res.reader().streamRemaining(&w);
    try testing.expectEqual(@as(usize, 40_000), n);
    // What the writer holds, not what happens to lie in its buffer: the bytes must have been committed.
    try testing.expectEqualSlices(u8, payload[0..40_000], w.buffered());
}

test "body_read_timeout_ms: an until-close body that ends with the close is whole, under a limit" {
    var fx: Fixture = undefined;
    try fx.init(&.{.{ .reqs = &.{.{ .steps = &.{.{ .bytes = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc" }} }} }});
    defer fx.deinit();
    var client = Client.init(fx.io, testing.allocator, .{ .body_read_timeout_ms = 5000 });
    defer client.deinit();
    var ub: [64]u8 = undefined;
    var res = try client.request(.get, try fx.url(&ub), .{});
    defer res.deinit();
    const body = try res.readAllAlloc(testing.allocator, 64);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("abc", body);
}
