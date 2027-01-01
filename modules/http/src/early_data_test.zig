// SPDX-License-Identifier: MIT

//! `Client.TlsOptions.early_data`: requests in the first flight of a resumed
//! connection (RFC 8470), over HTTP/1.1 and HTTP/2, against this module's own
//! TLS listener; and what the client does when the server does not want them
//! there. Every step is a client of its own, so that it has to make a
//! connection; the session cache is what they share.

const std = @import("std");
const testing = std.testing;
const net = std.Io.net;
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");
const tlsresume = @import("tlsresume");

const http = @import("root.zig");
const Client = @import("Client.zig");
const Server = @import("Server.zig");

const ReplayLock = Server.tls_listener.ReplayLock;

/// What ran, by the handler's own count.
const Seen = struct {
    early: std.atomic.Value(u32) = .init(0),
    late: std.atomic.Value(u32) = .init(0),
    once: std.atomic.Value(u32) = .init(0),

    fn take(s: *Seen) [3]u32 {
        return .{ s.early.swap(0, .seq_cst), s.late.swap(0, .seq_cst), s.once.swap(0, .seq_cst) };
    }
};

/// The fields a client writes by its options and by the hop.
const told = [_][]const u8{ "authorization", "cookie", "accept-encoding", "user-agent", "connection", "x-mark" };

fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    const r: *Rig = @ptrCast(@alignCast(req.context.?));
    const seen = &r.seen;
    _ = (if (req.early_data) &seen.early else &seen.late).fetchAdd(1, .seq_cst);
    if (std.mem.eql(u8, req.path, "/once")) {
        if (!try req.requireNoEarlyData(rw)) return;
        _ = seen.once.fetchAdd(1, .seq_cst);
    }
    if (std.mem.eql(u8, req.path, "/never")) {
        rw.setStatus(425);
        return rw.writeAll("never");
    }
    if (std.mem.eql(u8, req.path, "/refill")) {
        r.refill();
        rw.setStatus(425);
        return;
    }
    if (std.mem.eql(u8, req.path, "/go")) {
        rw.setStatus(302);
        try rw.setHeader("Location", req.header("x-to") orelse "/");
        return;
    }
    if (std.mem.eql(u8, req.path, "/fields")) {
        for (told) |name| try rw.writer().print("{s}={s};", .{ name, req.header(name) orelse "-" });
        return;
    }
    if (std.mem.eql(u8, req.path, "/hints")) try rw.sendInterim(103, &.{.{ .name = "Link", .value = "</a>" }});
    try rw.writer().print("{t} {s} {s}", .{ req.method, req.path, req.header("x-mark") orelse "-" });
}

fn wallMs(ctx: ?*anyopaque) i64 {
    const io: *const std.Io = @ptrCast(@alignCast(ctx.?));
    return std.Io.Clock.real.now(io.*).toMilliseconds();
}

/// Three TLS servers with one ticket key, as machines behind one name are:
/// `both` and `twin` speak HTTP/2 and HTTP/1.1, `old` HTTP/1.1 alone. In place.
const Rig = struct {
    threaded: std.Io.Threaded,
    io: std.Io,
    pair: tlsserver.keys.CertKeyPair,
    identity: tlsserver.CertifiedKey,
    ring: tlsresume.stek.DefaultRing,
    stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing),
    tickets: tlsserver.Tickets,
    early: tlsserver.server.EarlyData,
    /// The guard: false refuses the early data of every ticket.
    admits: std.atomic.Value(bool),
    tls: tlsserver.Config,
    tls_old: tlsserver.Config,
    seen: Seen,
    both: Server,
    old: Server,
    twin: Server,
    threads: [3]std.Thread,
    entries: [1]Client.TlsSession,
    mutex: std.Io.Mutex,
    sessions: Client.SessionCache,
    anchor: [1][]const u8,

    fn create(max_early: u32) !*Rig {
        const gpa = testing.allocator;
        const r = try gpa.create(Rig);
        errdefer gpa.destroy(r);
        r.threaded = .init(gpa, .{});
        errdefer r.threaded.deinit();
        r.io = r.threaded.io();
        const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
        try tlsserver.keys.CertKeyPair.fromPem(&r.pair, gpa, kv.cert_pem, kv.key_pem);
        errdefer r.pair.deinit(gpa);
        r.identity = r.pair.certifiedKey();
        r.anchor = .{r.pair.chain[0]};
        r.ring = .init();
        r.ring.rotate(1, &@as([32]u8, @splat(0x5e)), @divFloor(wallMs(&r.io), 1000));
        r.stek = .{ .ring = &r.ring };
        r.tickets = .{ .ticketer = r.stek.ticketer(), .clock = .{ .ctx = &r.io, .now_ms = wallMs } };
        r.admits = .init(true);
        r.early = .{ .max_size = max_early, .replay = .{ .ctx = &r.admits, .admit = admit } };
        r.tls = .{
            .certificate = .{ .fixed = &r.identity },
            .random = undefined, // replaced per connection by the server
            .alpn_protocols = &.{ "h2", "http/1.1" },
            .tickets = &r.tickets,
            .early_data = &r.early,
        };
        r.tls_old = r.tls;
        r.tls_old.alpn_protocols = &.{"http/1.1"};
        r.seen = .{};
        r.mutex = .init;
        r.sessions = .init(&r.entries, .{ .io = r.io, .mutex = &r.mutex });
        errdefer r.sessions.deinit();
        r.both = Server.init(r.io, gpa, .{ .handler = handler, .context = r, .tls = .{ .config = &r.tls } });
        errdefer r.both.deinit();
        r.old = Server.init(r.io, gpa, .{ .handler = handler, .context = r, .tls = .{ .config = &r.tls_old } });
        errdefer r.old.deinit();
        r.twin = Server.init(r.io, gpa, .{ .handler = handler, .context = r, .tls = .{ .config = &r.tls } });
        errdefer r.twin.deinit();
        for (r.servers()) |s| s.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        var running: usize = 0;
        errdefer for (r.servers()[0..running], r.threads[0..running]) |s, t| {
            s.shutdown();
            t.join();
        };
        for (r.servers(), &r.threads) |s, *t| {
            t.* = try std.Thread.spawn(.{}, serve, .{s});
            running += 1;
        }
        return r;
    }

    /// As if another connection had brought a ticket in the meantime.
    fn refill(r: *Rig) void {
        r.mutex.lockUncancelable(r.io);
        defer r.mutex.unlock(r.io);
        r.entries[0].max_early_data = 14336;
    }

    fn servers(r: *Rig) [3]*Server {
        return .{ &r.both, &r.old, &r.twin };
    }

    fn admit(ctx: ?*anyopaque, _: []const u8, _: i64) bool {
        const yes: *const std.atomic.Value(bool) = @ptrCast(@alignCast(ctx.?));
        return yes.load(.seq_cst);
    }

    fn serve(s: *Server) void {
        s.serve() catch {};
    }

    fn destroy(r: *Rig) void {
        for (r.servers(), &r.threads) |s, t| {
            s.shutdown();
            t.join();
            s.deinit();
        }
        r.sessions.deinit();
        r.pair.deinit(testing.allocator);
        r.threaded.deinit();
        testing.allocator.destroy(r);
    }

    fn options(r: *Rig, h2: bool) Client.Options {
        return .{
            .tls = .{ .anchors = &r.anchor, .system_roots = false, .sessions = &r.sessions, .early_data = true },
            .http2 = if (h2) .alpn() else null,
            .total_timeout_ms = 30_000,
        };
    }

    /// A new client's only request: one connection, but for what is under test.
    fn once(r: *Rig, h2: bool, to: Step) !Result {
        var c: Client = .init(r.io, testing.allocator, r.options(h2));
        defer c.deinit();
        return r.ask(&c, to);
    }

    fn ask(r: *Rig, c: *Client, to: Step) !Result {
        var buf: [256]u8 = undefined;
        const port = to.port orelse (if (to.old) &r.old else &r.both).boundAddress().getPort();
        const url = try std.mem.print(&buf, "https://localhost:{d}{s}", .{ port, to.path });
        const at = [1]net.IpAddress{.{ .ip4 = .loopback(port) }};
        var ro = to.options;
        ro.addresses = &at;
        const before = c.dial_count.load(.monotonic);
        var res = try c.request(to.method, url, ro);
        defer res.deinit();
        var out: Result = .{ .status = res.status, .early = res.sentEarly(), .dials = undefined, .proto = res.proto() };
        out.len = try res.reader().readSliceShort(&out.body);
        out.dials = @intCast(c.dial_count.load(.monotonic) - before);
        return out;
    }

    /// A ticket that has carried no early data, in the cache.
    fn prime(r: *Rig, h2: bool) !void {
        const got = try r.once(h2, .{ .options = .{ .no_early_data = true } });
        try testing.expectEqual(200, got.status);
        try testing.expect(!got.early);
        try testing.expect(r.entries[0].max_early_data != 0);
        _ = r.seen.take();
    }
};

const Step = struct {
    method: http.Method = .get,
    path: []const u8 = "/",
    options: Client.RequestOptions = .{},
    /// The server without HTTP/2.
    old: bool = false,
    port: ?u16 = null,
};

const Result = struct {
    status: u16,
    early: bool,
    dials: u32,
    proto: Client.Proto,
    body: [256]u8 = undefined,
    len: usize = 0,

    fn text(x: *const Result) []const u8 {
        return x.body[0..x.len];
    }
};

const protocols = [_]bool{ false, true };

test "early data: a request on a resumed connection goes with the ClientHello, over HTTP/1.1 and HTTP/2, and the next on that connection does not" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    for (protocols) |h2| {
        errdefer std.debug.print("h2 {}\n", .{h2});
        _ = r.sessions.drop("localhost");
        // A full handshake: nothing to send it with.
        const first = try r.once(h2, .{});
        try testing.expect(!first.early);
        try testing.expectEqual([3]u32{ 0, 1, 0 }, r.seen.take());

        var c: Client = .init(r.io, testing.allocator, r.options(h2));
        defer c.deinit();
        const second = try r.ask(&c, .{ .path = "/a?b", .options = .{ .headers = &.{.{ .name = "X-Mark", .value = "m" }} } });
        try testing.expect(second.early);
        try testing.expectEqual(200, second.status);
        try testing.expectEqualStrings("get /a m", second.text());
        try testing.expectEqual(if (h2) Client.Proto.http2 else .http1_1, second.proto);
        try testing.expectEqual(1, second.dials);
        try testing.expectEqual([3]u32{ 1, 0, 0 }, r.seen.take());

        // The pool has the connection.
        const third = try r.ask(&c, .{});
        try testing.expect(!third.early);
        try testing.expectEqual(0, third.dials);
        try testing.expectEqualStrings("get / -", third.text());
        // And its ticket, which came behind the early answer, is there.
        const fourth = try r.once(h2, .{ .method = .head });
        try testing.expect(fourth.early);
        try testing.expectEqual(0, fourth.len);
        try testing.expectEqual([3]u32{ 1, 1, 0 }, r.seen.take());
    }
}

test "early data: HTTP/2 without a pool, and with interim responses" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    const Hints = struct {
        fn received(ctx: ?*anyopaque, head: *const http.h1.ResponseHead) void {
            const n: *usize = @ptrCast(@alignCast(ctx.?));
            if (head.status == 103 and head.header("link") != null) n.* += 1;
        }
    };
    for (protocols) |h2| {
        errdefer std.debug.print("h2 {}\n", .{h2});
        try r.prime(h2);
        var o = r.options(h2);
        o.pool.enabled = false;
        var c: Client = .init(r.io, testing.allocator, o);
        defer c.deinit();
        var hints: usize = 0;
        const got = try r.ask(&c, .{ .path = "/hints", .options = .{ .interim = .{ .ctx = &hints, .received = Hints.received } } });
        try testing.expect(got.early);
        try testing.expectEqualStrings("get /hints -", got.text());
        try testing.expectEqual(1, hints);
    }
}

test "early data: only a safe method without a body, and never with no_early_data" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    var body: std.Io.Reader = .fixed("x");
    for (protocols) |h2| for ([_]Step{
        .{ .method = .post },
        .{ .method = .post, .options = .{ .body = "x" } },
        .{ .method = .put, .options = .{ .body = "" } },
        .{ .method = .delete },
        .{ .method = .other, .options = .{ .method_token = "PURGE" } },
        .{ .options = .{ .body = "x" } },
        .{ .options = .{ .body_stream = .{ .reader = &body, .length = 1 } } },
        .{ .options = .{ .no_early_data = true } },
    }) |step| {
        errdefer std.debug.print("h2 {} {t} body {}\n", .{ h2, step.method, step.options.body != null });
        body = .fixed("x");
        try r.prime(h2);
        const got = try r.once(h2, step);
        try testing.expect(!got.early);
        try testing.expectEqual(200, got.status);
        try testing.expectEqual(1, got.dials);
        try testing.expectEqual([3]u32{ 0, 1, 0 }, r.seen.take());
        // Nothing was given away: the ticket would still have taken it.
        try testing.expect(r.entries[0].max_early_data != 0);
    };
}

test "early data: a request that the ticket has no room for waits for the handshake" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(300);
    defer r.destroy();
    for (protocols) |h2| {
        errdefer std.debug.print("h2 {}\n", .{h2});
        try r.prime(h2);
        const long: [300]u8 = @splat('~'); // HPACK's longest code: no shorter on HTTP/2
        const got = try r.once(h2, .{ .options = .{ .headers = &.{.{ .name = "X-Long", .value = &long }} } });
        try testing.expect(!got.early);
        try testing.expectEqualStrings("get / -", got.text());
        try testing.expectEqual(1, got.dials);
        try testing.expectEqual([3]u32{ 0, 1, 0 }, r.seen.take());
    }
}

test "early data: refused by the server, the request goes once more on the same connection, in its protocol" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    for (protocols) |h2| for ([_]bool{ false, true }) |old| {
        errdefer std.debug.print("h2 {} old {}\n", .{ h2, old });
        try r.prime(h2);
        r.admits.store(false, .seq_cst);
        defer r.admits.store(true, .seq_cst);
        const got = try r.once(h2, .{ .path = "/a", .old = old, .options = .{ .headers = &.{.{ .name = "X-Mark", .value = "m" }} } });
        try testing.expect(!got.early);
        try testing.expectEqualStrings("get /a m", got.text());
        // `old` refuses an HTTP/2 session's early data whatever the guard says.
        try testing.expectEqual(if (h2 and !old) Client.Proto.http2 else .http1_1, got.proto);
        try testing.expectEqual(1, got.dials);
        try testing.expectEqual([3]u32{ 0, 1, 0 }, r.seen.take());
    };
}

test "early data: 425 has the request made once more after the handshake, and a 425 to that one is the answer" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    for (protocols) |h2| {
        errdefer std.debug.print("h2 {}\n", .{h2});
        try r.prime(h2);
        const got = try r.once(h2, .{ .path = "/once" });
        try testing.expectEqual(200, got.status);
        try testing.expect(!got.early);
        try testing.expectEqualStrings("get /once -", got.text());
        try testing.expectEqual([3]u32{ 1, 1, 1 }, r.seen.take());
        // HTTP/2 has the connection still.
        try testing.expectEqual(@as(u32, if (h2) 1 else 2), got.dials);

        try r.prime(h2);
        const never = try r.once(h2, .{ .path = "/never" });
        try testing.expectEqual(425, never.status);
        try testing.expect(!never.early);
        try testing.expectEqualStrings("never", never.text());
        try testing.expectEqual([3]u32{ 1, 1, 0 }, r.seen.take());
    }
}

test "early data: a redirect is followed from an early answer" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    for (protocols) |h2| {
        errdefer std.debug.print("h2 {}\n", .{h2});
        try r.prime(h2);
        const got = try r.once(h2, .{ .path = "/go" });
        try testing.expectEqual(200, got.status);
        try testing.expectEqualStrings("get / -", got.text());
        const ran = r.seen.take();
        try testing.expectEqual(2, ran[0] + ran[1]);
        try testing.expect(ran[0] != 0);
    }
}

test "early data: a 425 is not met with early data again, whatever ticket there is by then" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    for (protocols) |h2| {
        errdefer std.debug.print("h2 {}\n", .{h2});
        try r.prime(h2);
        var o = r.options(h2);
        o.pool.enabled = false; // so that HTTP/2 makes a connection, too
        var c: Client = .init(r.io, testing.allocator, o);
        defer c.deinit();
        const got = try r.ask(&c, .{ .path = "/refill" });
        try testing.expectEqual(425, got.status);
        try testing.expect(!got.early);
        try testing.expectEqual(2, got.dials);
        try testing.expectEqual([3]u32{ 1, 1, 0 }, r.seen.take());
    }
}

test "early data: the request has the fields it would have had later: the jar's, gzip, the agent, the connection's" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    const Jar = struct {
        fn write(_: *anyopaque, _: http.Url, w: *std.Io.Writer, prefix: []const u8) std.Io.Writer.Error!bool {
            try w.print("{s}a=1", .{prefix});
            return true;
        }
        fn store(_: *anyopaque, _: http.Url, _: *const http.h1.ResponseHead) void {}
    };
    var nothing: u8 = 0;
    for (protocols) |h2| for (0..4) |case| {
        errdefer std.debug.print("h2 {} case {d}\n", .{ h2, case });
        var o = r.options(h2);
        const want = switch (case) {
            0 => "user-agent=probe/1;",
            1 => if (h2) "connection=-;" else "connection=close;",
            2 => "accept-encoding=gzip;",
            else => "cookie=a=1;",
        };
        switch (case) {
            0 => o.user_agent = "probe/1",
            1 => o.pool.enabled = false,
            2 => o.decompress = .gzip(1 << 20),
            else => o.cookie_jar = .{ .ctx = &nothing, .write_cookies = Jar.write, .store = Jar.store },
        }
        var texts: [2]Result = undefined;
        for (&texts, [_]bool{ true, false }) |*t, no_early| {
            try r.prime(h2);
            var c: Client = .init(r.io, testing.allocator, o);
            defer c.deinit();
            t.* = try r.ask(&c, .{ .path = "/fields", .options = .{ .no_early_data = no_early, .headers = &.{.{ .name = "Authorization", .value = "secret" }} } });
            try testing.expectEqual(!no_early, t.early);
        }
        try testing.expectEqualStrings(texts[0].text(), texts[1].text());
        try testing.expect(std.mem.find(u8, texts[1].text(), want) != null);
        try testing.expect(std.mem.find(u8, texts[1].text(), "authorization=secret;") != null);
    };
}

test "early data: a redirect to another origin takes no credentials along in it" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    for (protocols) |h2| {
        errdefer std.debug.print("h2 {}\n", .{h2});
        try r.prime(h2);
        var c: Client = .init(r.io, testing.allocator, r.options(h2));
        defer c.deinit();
        // The first hop runs on this connection, and leaves the ticket alone.
        _ = try r.ask(&c, .{ .options = .{ .no_early_data = true } });
        var buf: [64]u8 = undefined;
        const to = try std.mem.print(&buf, "https://localhost:{d}/fields", .{r.twin.boundAddress().getPort()});
        const got = try r.ask(&c, .{ .path = "/go", .options = .{ .headers = &.{
            .{ .name = "X-To", .value = to },
            .{ .name = "X-Mark", .value = "m" },
            .{ .name = "Authorization", .value = "secret" },
            .{ .name = "Cookie", .value = "secret" },
        } } });
        try testing.expect(got.early);
        try testing.expectEqual(1, got.dials);
        try testing.expect(std.mem.find(u8, got.text(), "authorization=-;cookie=-;") != null);
        try testing.expect(std.mem.find(u8, got.text(), "x-mark=m;") != null);
    }
}

test "early data: a request that asks for an upgrade waits for the handshake" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    for ([_]Client.RequestOptions{
        .{ .upgrade = .{ .protocol = "probe" } },
        .{ .headers = &.{ .{ .name = "Connection", .value = "Upgrade" }, .{ .name = "Upgrade", .value = "probe" } } },
    }, 0..) |options, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        try r.prime(false);
        const got = try r.once(false, .{ .options = options });
        try testing.expectEqual(200, got.status);
        try testing.expect(!got.early);
        try testing.expectEqual([3]u32{ 0, 1, 0 }, r.seen.take());
        try testing.expect(r.entries[0].max_early_data != 0);
    }
}

test "early data: a streamed request on the connection of an early one is not early" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    for (protocols) |h2| {
        errdefer std.debug.print("h2 {}\n", .{h2});
        try r.prime(h2);
        var c: Client = .init(r.io, testing.allocator, r.options(h2));
        defer c.deinit();
        try testing.expect((try r.ask(&c, .{})).early);
        const port = r.both.boundAddress().getPort();
        const at = [1]net.IpAddress{.{ .ip4 = .loopback(port) }};
        var buf: [64]u8 = undefined;
        var up = try c.requestStreaming(.post, try std.mem.print(&buf, "https://localhost:{d}/", .{port}), .{ .addresses = &at }, 0);
        var res = try up.finish();
        defer res.deinit();
        try testing.expectEqual(1, c.dial_count.load(.monotonic));
        try testing.expect(!res.sentEarly());
    }
}

test "early data: a proxy forwards after the handshake, with a client that would send early" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    try r.prime(false);
    var behind: Client = .init(r.io, testing.allocator, r.options(false));
    defer behind.deinit();
    var ph: http.proxy.ProxyHandler = try .init(.{
        .client = &behind,
        .backend = .{ .scheme = .https, .host = "localhost", .port = r.both.boundAddress().getPort() },
    });
    var front = Server.init(r.io, testing.allocator, .{ .handler = http.proxy.ProxyHandler.handler, .context = &ph });
    defer front.deinit();
    front.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, Rig.serve, .{&front});
    defer thread.join();
    defer front.shutdown();
    var c: Client = .init(r.io, testing.allocator, .{});
    defer c.deinit();
    var buf: [64]u8 = undefined;
    var res = try c.requestPlain(.get, try std.mem.print(&buf, "http://127.0.0.1:{d}/", .{front.boundAddress().getPort()}), .{});
    defer res.deinit();
    try testing.expectEqual(200, res.status);
    try testing.expectEqual([3]u32{ 0, 1, 0 }, r.seen.take());
    try testing.expect(r.entries[0].max_early_data != 0);
}

/// Takes connections and does one thing with each.
const Origin = struct {
    io: std.Io,
    rig: *Rig,
    listener: net.Server,
    task: std.Io.Future(void),
    does: []const Does,
    connections: std.atomic.Value(u32) = .init(0),
    heads: std.atomic.Value(u32) = .init(0),

    const Does = enum {
        /// Closes at once.
        close,
        /// Closes `late_ms` later.
        late,
        /// Counts the ClientHello as a head, and waits for the client to go.
        stall,
        /// Makes the handshake, reads a request (or HTTP/2's preface) and
        /// closes without an answer, with a ticket for early data in the cache.
        silence,
        /// The same with an answer, over HTTP/1.1 whatever is offered.
        answer,
    };

    const late_ms = 400;

    fn start(o: *Origin, r: *Rig, does: []const Does) !void {
        const any: net.IpAddress = .{ .ip4 = .loopback(0) };
        o.* = .{
            .io = r.io,
            .rig = r,
            .does = does,
            .task = undefined,
            .listener = any.listen(r.io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err}),
        };
        errdefer o.listener.deinit(o.io);
        o.task = try o.io.concurrent(run, .{o});
    }

    fn stop(o: *Origin) void {
        o.task.cancel(o.io);
        o.listener.deinit(o.io);
    }

    fn port(o: *const Origin) u16 {
        return o.listener.socket.address.getPort();
    }

    fn run(o: *Origin) void {
        for (o.does) |what| {
            const s = o.listener.accept(o.io) catch return;
            defer s.close(o.io);
            _ = o.connections.fetchAdd(1, .seq_cst);
            switch (what) {
                .close => {},
                .late => o.io.sleep(.fromMilliseconds(late_ms), .awake) catch return,
                .stall => o.wait(s) catch {},
                .silence, .answer => o.serve(s, what == .answer) catch {},
            }
        }
    }

    fn wait(o: *Origin, s: net.Stream) !void {
        var buf: [1024]u8 = undefined;
        var r = s.reader(o.io, &buf);
        _ = try r.interface.peekGreedy(1);
        _ = o.heads.fetchAdd(1, .seq_cst);
        _ = try r.interface.discardRemaining();
    }

    fn serve(o: *Origin, s: net.Stream, answer: bool) !void {
        const gpa = testing.allocator;
        const in_buf = try gpa.alloc(u8, tlsserver.record.max_record_len);
        defer gpa.free(in_buf);
        var cfg = if (answer) o.rig.tls_old else o.rig.tls;
        const out_buf = try gpa.alloc(u8, tlsserver.server.minOutputLen(&cfg, &o.rig.identity));
        defer gpa.free(out_buf);
        const joiner = try gpa.alloc(u8, tlsserver.inbound.Joiner.bufferLen(tlsserver.inbound.default_max_message));
        defer gpa.free(joiner);
        var r = s.reader(o.io, in_buf);
        var w = s.writer(o.io, out_buf);
        var prng: std.Random.DefaultPrng = .init(o.connections.load(.seq_cst));
        cfg.random = prng.random();
        var conn = tlsserver.Connection.init(&cfg, &r.interface, &w.interface, joiner);
        defer conn.deinit();
        try conn.handshake();
        _ = try conn.reader().peekGreedy(1); // the record that has the head
        while (!std.mem.eql(u8, try conn.reader().takeDelimiterInclusive('\n'), "\r\n")) {}
        _ = o.heads.fetchAdd(1, .seq_cst);
        if (answer) try conn.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") else o.rig.refill();
        try conn.close();
    }
};

test "early data: when the connection fails that carried it, one more is made without" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    const Case = struct {
        h2: ?bool = null,
        does: []const Origin.Does,
        ok: bool,
        connections: u32,
        heads: u32,
        what: enum { as_ever, no_ticket, too_long } = .as_ever,
    };
    const long: [14400]u8 = @splat('~');
    for (protocols) |h2| for ([_]Case{
        // Taken, then no answer.
        .{ .does = &.{ .silence, .answer }, .ok = true, .connections = 2, .heads = 2 },
        .{ .does = &.{ .silence, .silence, .answer }, .ok = false, .connections = 2, .heads = 2 },
        // No handshake.
        .{ .does = &.{ .close, .answer }, .ok = true, .connections = 2, .heads = 1 },
        .{ .does = &.{ .close, .close, .answer }, .ok = false, .connections = 2, .heads = 0 },
        // And then no answer: HTTP/2 asks once more on any connection.
        .{ .h2 = false, .does = &.{ .close, .silence, .answer }, .ok = false, .connections = 2, .heads = 1 },
        .{ .h2 = true, .does = &.{ .close, .silence, .answer }, .ok = true, .connections = 3, .heads = 2 },
        // Nothing was sent early: a failed handshake is the answer.
        .{ .what = .no_ticket, .does = &.{ .close, .answer }, .ok = false, .connections = 1, .heads = 0 },
        .{ .what = .too_long, .does = &.{ .close, .answer }, .ok = false, .connections = 1, .heads = 0 },
    }, 0..) |case, i| {
        errdefer std.debug.print("h2 {} case {d}\n", .{ h2, i });
        if (case.h2) |only| if (only != h2) continue;
        try r.prime(h2);
        if (case.what == .no_ticket) _ = r.sessions.drop("localhost");
        var o: Origin = undefined;
        try o.start(r, case.does);
        defer o.stop();
        const headers: []const http.Header = if (case.what == .too_long) &.{.{ .name = "X-Long", .value = &long }} else &.{};
        if (r.once(h2, .{ .port = o.port(), .options = .{ .headers = headers } })) |got| {
            try testing.expect(case.ok);
            try testing.expectEqualStrings("ok", got.text());
            try testing.expect(!got.early);
        } else |err| {
            if (case.ok) return err;
        }
        try testing.expectEqual(case.connections, o.connections.load(.seq_cst));
        try testing.expectEqual(case.heads, o.heads.load(.seq_cst));
    };

    // A request that was not early fails with its connection, as ever.
    try r.prime(false);
    var o: Origin = undefined;
    try o.start(r, &.{ .close, .answer });
    defer o.stop();
    if (r.once(false, .{ .port = o.port(), .options = .{ .no_early_data = true } })) |_| return error.TestUnexpectedResult else |_| {}
    try testing.expectEqual(1, o.connections.load(.seq_cst));
}

/// A cookie jar that holds the writing of the request up for a while, which no
/// cancelation ends.
const Held = struct {
    reached: std.atomic.Value(bool) = .init(false),

    fn write(ctx: *anyopaque, _: http.Url, _: *std.Io.Writer, _: []const u8) std.Io.Writer.Error!bool {
        const h: *Held = @ptrCast(@alignCast(ctx));
        h.reached.store(true, .seq_cst);
        const nap: std.os.linux.timespec = .{ .sec = 0, .nsec = 100 * std.time.ns_per_ms };
        _ = std.os.linux.nanosleep(&nap, null);
        return false;
    }

    fn store(_: *anyopaque, _: http.Url, _: *const http.h1.ResponseHead) void {}
};

test "early data: a cancelation or the end of the time during the handshake ends the request, and no second connection is made" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    for (protocols) |h2| {
        errdefer std.debug.print("h2 {}\n", .{h2});
        // The caller's. The server has the early data, and says nothing.
        {
            try r.prime(h2);
            var o: Origin = undefined;
            try o.start(r, &.{ .stall, .answer });
            defer o.stop();
            var asked = try r.io.concurrent(Rig.once, .{ r, h2, Step{ .port = o.port() } });
            for (0..30_000) |_| {
                if (o.heads.load(.seq_cst) != 0) break;
                try r.io.sleep(.fromMilliseconds(1), .awake);
            }
            try testing.expectError(error.Canceled, asked.cancel(r.io));
            try testing.expectEqual(1, o.heads.load(.seq_cst));
            try testing.expectEqual(1, o.connections.load(.seq_cst));
        }
        // The same while the early data is made, so that the write has it.
        {
            try r.prime(h2);
            var o: Origin = undefined;
            try o.start(r, &.{ .stall, .answer });
            defer o.stop();
            var held: Held = .{};
            var opts = r.options(h2);
            opts.cookie_jar = .{ .ctx = &held, .write_cookies = Held.write, .store = Held.store };
            var c: Client = .init(r.io, testing.allocator, opts);
            defer c.deinit();
            var asked = try r.io.concurrent(Rig.ask, .{ r, &c, Step{ .port = o.port() } });
            for (0..30_000) |_| {
                if (held.reached.load(.seq_cst)) break;
                try r.io.sleep(.fromMilliseconds(1), .awake);
            }
            try testing.expectError(error.Canceled, asked.cancel(r.io));
            try testing.expect(held.reached.load(.seq_cst));
            try testing.expect(o.connections.load(.seq_cst) <= 1);
        }
        // `total_timeout_ms`, by a cancelation...
        {
            try r.prime(h2);
            var o: Origin = undefined;
            try o.start(r, &.{ .stall, .answer });
            defer o.stop();
            var opts = r.options(h2);
            opts.total_timeout_ms = 500;
            var c: Client = .init(r.io, testing.allocator, opts);
            defer c.deinit();
            try testing.expectError(error.Timeout, r.ask(&c, .{ .port = o.port() }));
            try testing.expect(o.connections.load(.seq_cst) <= 1);
        }
        // ...and where no task is to be had for one, by the clock.
        {
            try r.prime(h2);
            var o: Origin = undefined;
            try o.start(r, &.{ .late, .answer });
            defer o.stop();
            var alone: std.Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .nothing });
            defer alone.deinit();
            var opts = r.options(h2);
            opts.total_timeout_ms = Origin.late_ms / 2;
            var c: Client = .init(alone.io(), testing.allocator, opts);
            defer c.deinit();
            try testing.expectError(error.Timeout, r.ask(&c, .{ .port = o.port() }));
            try testing.expectEqual(1, o.connections.load(.seq_cst));
        }
    }
}

test "early data: without a cache it is InvalidOptions; a cache alone resumes" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const r = try Rig.create(14336);
    defer r.destroy();
    var o = r.options(false);
    o.tls.sessions = null;
    var without: Client = .init(r.io, testing.allocator, o);
    defer without.deinit();
    try testing.expectError(error.InvalidOptions, r.ask(&without, .{}));

    o = r.options(true);
    o.tls.early_data = false;
    for (0..2) |round| {
        var c: Client = .init(r.io, testing.allocator, o);
        defer c.deinit();
        const got = try r.ask(&c, .{});
        try testing.expect(!got.early);
        try testing.expectEqual(200, got.status);
        try testing.expectEqual(1, c.pool.idle.items.len);
        try testing.expectEqual(round != 0, c.pool.idle.items[0].conn.tls_client.?.did_resume);
    }
    try testing.expectEqual([3]u32{ 0, 2, 0 }, r.seen.take());
}

test "early data: a RoundTripper hears of no_early_data" {
    const Rt = struct {
        var held: [2]bool = undefined;
        var n: usize = 0;
        fn trip(_: ?*anyopaque, c: *Client, req: Client.RoundTripRequest) Client.Error!Client.Response {
            held[n] = req.no_early_data;
            n += 1;
            return c.synthetic(.{});
        }
    };
    Rt.n = 0;
    var c: Client = .init(testing.io, testing.allocator, .{ .round_tripper = .{ .round_trip = Rt.trip } });
    defer c.deinit();
    for ([_]bool{ false, true }) |no| {
        var res = try c.request(.get, "https://localhost/", .{ .no_early_data = no });
        res.deinit();
    }
    try testing.expectEqual([2]bool{ false, true }, Rt.held);
}

test "Method.isSafe" {
    for ([_]http.Method{ .get, .head, .options, .trace, .query }) |m| try testing.expect(m.isSafe());
    for ([_]http.Method{ .post, .put, .delete, .patch, .connect, .other }) |m| try testing.expect(!m.isSafe());
}
