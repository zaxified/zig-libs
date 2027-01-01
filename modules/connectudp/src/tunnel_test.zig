// SPDX-License-Identifier: MIT

//! Tunnels from `connect` to `Proxy.serve` over the loopback: through `http3.Server` and `http3.Client`, and through
//! `http.Server` over HTTP/1.1 and HTTP/2, to a UDP socket that plays the target.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const http = @import("http");
const http3 = @import("http3");
const netaddr = @import("netaddr");
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");
const root = @import("root.zig");
const peers = @import("peer_test.zig");
const Peer = peers.Peer;
const capsule = http3.capsule;

const gpa = testing.allocator;

/// The policy of most tests here: the loopback, where the target is, and nothing else. The target of a test is
/// on the proxy's own host.
const loopback_policy: root.Policy = .{ .allow = loopbackOnly, .own_host = true };

fn loopbackOnly(_: ?*anyopaque, _: root.Target, ip: netaddr.Ip) bool {
    return ip.isLoopback();
}

fn anything(_: ?*anyopaque, _: root.Target, _: netaddr.Ip) bool {
    return true;
}

/// What carries a tunnel, and whether it holds its handler.
const Way = struct {
    /// `h1s`: HTTP/1.1 under TLS, as `h2` is.
    over: enum { h3, h1, h1s, h2 } = .h3,
    /// `Proxy.start`: over HTTP/2 the handler returns.
    held: bool = false,

    /// In datagrams, and in capsules by each of the proxy's ways to carry them. With TLS left out of the build
    /// (`-Dprofile=small`) HTTP/1.1 in the clear alone: a rig of another one skips the whole test, and with it the
    /// ones behind it in the list.
    const all: []const Way = if (http.Server.tls_enabled)
        &.{ .{}, .{ .over = .h1 }, .{ .over = .h2 }, .{ .over = .h2, .held = true } }
    else
        &.{.{ .over = .h1 }};
    const streams = if (http.Server.tls_enabled) all[1..] else all;

    fn told(w: Way) void {
        std.debug.print("  over {t}, held {}\n", .{ w.over, w.held });
    }
};

/// Each handler of an HTTP/2 connection on a thread of the pool of an `Io.Threaded`.
const Handlers = struct {
    io: Io,
    group: Io.Group = .init,

    fn spawn(ctx: ?*anyopaque, task: http.h2_server.Task) bool {
        const h: *Handlers = @ptrCast(@alignCast(ctx.?));
        h.group.concurrent(h.io, run, .{task}) catch return false;
        return true;
    }

    fn run(task: http.h2_server.Task) void {
        task.func(task.ctx);
    }
};

/// A proxy behind a server, and a client that asks it.
const Rig = struct {
    how: How,
    threaded: Io.Threaded,
    handlers: Handlers,
    pair: tlsserver.keys.CertKeyPair,
    identity: tlsserver.CertifiedKey,
    tls: tlsserver.Config,
    proxy: root.Proxy,
    server3: http3.Server,
    server1: http.Server,
    thread1: std.Thread,
    client3: http3.Client,
    client: http.Client,
    template_buf: [128]u8,
    template: root.Template,
    /// `Serve.policy` of every request, when a test sets it.
    judge: ?root.Policy,
    /// The handler leaves no room for a field of the proxy's in its answer.
    crowded: bool,
    /// What the last request carried.
    authorization: [32]u8,
    authorization_len: usize,
    said_capsules: bool,
    /// How many requests `Proxy.serve` has come back from, and with which error the last one did (0: with none).
    returned: std.atomic.Value(u32),
    failure: std.atomic.Value(u16),

    const How = struct {
        way: Way = .{},
        /// Of one HTTP/2 connection at once.
        max_handlers: u32 = 4,
        server_datagrams: bool = true,
        client_datagrams: bool = true,
        /// `http3.Server`: for how long a client may take nothing of an answer, in nanoseconds.
        write_timeout: ?u64 = null,
        proxy: root.proxy.Options = .{ .policy = loopback_policy },
    };

    fn start(rig: *Rig, how: How) !void {
        rig.how = how;
        rig.judge = null;
        rig.crowded = false;
        rig.authorization_len = 0;
        rig.said_capsules = false;
        rig.returned = .init(0);
        rig.failure = .init(0);
        rig.threaded = .init(gpa, .{});
        errdefer rig.threaded.deinit();
        const io = rig.threaded.io();
        rig.handlers = .{ .io = io };
        rig.proxy = try .init(gpa, io, how.proxy);
        if (how.way.held) try rig.proxy.start();
        errdefer rig.proxy.stop();
        const over = how.way.over;
        if (over != .h1) {
            if (comptime !http.Server.tls_enabled) return error.SkipZigTest;
            const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
            try tlsserver.keys.CertKeyPair.fromPem(&rig.pair, gpa, kv.cert_pem, kv.key_pem);
            rig.identity = rig.pair.certifiedKey();
            rig.tls = .{
                .certificate = .{ .fixed = &rig.identity },
                .random = undefined, // replaced per connection by the server
                .alpn_protocols = &.{ "h2", "http/1.1" },
            };
        }
        errdefer if (over != .h1) rig.pair.deinit(gpa);
        if (over != .h3) {
            rig.server1 = http.Server.init(io, gpa, .{
                .handler = handler,
                .context = rig,
                // Without TLS in the build `TlsOptions` is void, so that arm must not be analysed.
                .tls = if (comptime !http.Server.tls_enabled) null else if (over != .h1) .{ .config = &rig.tls } else null,
                .h2_connect_protocols = &.{ root.token, "websocket" },
                .h2_dispatcher = .{ .ctx = &rig.handlers, .spawn = Handlers.spawn, .max_concurrent_handlers = how.max_handlers },
            });
            errdefer rig.server1.deinit();
            rig.server1.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
            // Without HTTP/2 the server's "http/1.1" is what the two agree on.
            rig.client = http.Client.init(io, gpa, .{
                .tls = .{ .verify = .insecure_no_verify },
                .http2 = if (over == .h2) .alpn() else null,
            });
            errdefer rig.client.deinit();
            rig.thread1 = try std.Thread.spawn(.{}, serve1, .{&rig.server1});
            return rig.names(if (over != .h1) "https" else "http", rig.server1.boundAddress().getPort());
        }
        rig.server3.init(gpa, io, .{
            .http = .{
                .handler = handler,
                .context = rig,
                // The second so that a request for it reaches the handler, and the proxy has to refuse it.
                .connect_protocols = &.{ root.token, "websocket" },
                .datagrams = if (how.server_datagrams) .{} else null,
                .write_timeout = how.write_timeout orelse 60 * std.time.ns_per_s,
            },
            .tls = &rig.tls,
            .address = .{ .ip4 = .loopback(0) },
        }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        errdefer rig.server3.deinit();
        try rig.server3.start();
        try rig.client3.init(gpa, io, .{
            .mode = .http3_only,
            .tls = .{ .trust = .insecure },
            .datagrams = if (how.client_datagrams) .{} else null,
        });
        errdefer rig.client3.deinit();
        rig.client = http.Client.init(io, gpa, .{ .round_tripper = rig.client3.roundTripper() });
        return rig.names("https", rig.server3.address().getPort());
    }

    fn names(rig: *Rig, scheme: []const u8, port: u16) !void {
        const text = try std.mem.print(&rig.template_buf, "{s}://127.0.0.1:{d}{s}", .{ scheme, port, rig.how.proxy.template });
        rig.template = try .parse(text);
    }

    fn serve1(s: *http.Server) void {
        s.serve() catch {};
    }

    fn stop(rig: *Rig) void {
        rig.client.deinit();
        if (rig.how.way.over == .h3) {
            rig.client3.deinit();
            rig.server3.deinit();
        } else {
            rig.server1.shutdown();
            rig.thread1.join();
            rig.server1.deinit();
            rig.handlers.group.await(rig.handlers.io) catch {};
        }
        rig.proxy.stop();
        if (rig.how.way.over != .h1) rig.pair.deinit(gpa);
        rig.threaded.deinit();
    }

    fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        const rig: *Rig = @ptrCast(@alignCast(req.context.?));
        const authorization = req.header("proxy-authorization") orelse "";
        rig.authorization_len = @min(authorization.len, rig.authorization.len);
        @memcpy(rig.authorization[0..rig.authorization_len], authorization[0..rig.authorization_len]);
        rig.said_capsules = if (req.header(capsule.header_name)) |v| std.mem.eql(u8, v, "?1") else false;
        if (rig.crowded) while (true) rw.addHeader("x-more", "1") catch break;
        const result = rig.proxy.serve(req, rw, .{
            .datagrams = if (rig.how.way.over == .h3) rig.server3.datagrams(req) else null,
            .policy = rig.judge,
        });
        rig.failure.store(if (result) |_| 0 else |err| @intFromError(err), .release);
        _ = rig.returned.fetchAdd(1, .acq_rel);
        return result;
    }

    /// Waits until `Proxy.serve` has come back from `n` requests, and gives the error of the last one.
    fn served(rig: *Rig, n: u32) !?anyerror {
        const io = rig.threaded.io();
        const began = Io.Clock.awake.now(io);
        while (rig.returned.load(.acquire) < n) {
            if (rig.elapsedMs(began) > 10_000) return error.NeverReturned;
            try io.sleep(.fromMilliseconds(2), .awake);
        }
        const code = rig.failure.load(.acquire);
        const last: ?anyerror = if (code == 0) null else @errorFromInt(code);
        return last;
    }

    /// A tunnel to `host` and `port` through the rig's client.
    fn open(rig: *Rig, host: []const u8, port: u16, o: root.ConnectOptions) !root.Tunnel {
        var port_buf: [5]u8 = undefined;
        const to: root.Target = try .parse(host, try std.mem.print(&port_buf, "{d}", .{port}));
        var options = o;
        if (rig.how.way.over == .h3 and rig.how.client_datagrams) options.http3 = &rig.client3;
        return root.connect(&rig.client, rig.template, to, options);
    }

    /// The stream of a tunnel to `peer`, for a test that writes its capsules itself.
    fn openRaw(rig: *Rig, port: u16) !http.Client.Response {
        var url_buf: [128]u8 = undefined;
        const url = try std.mem.print(&url_buf, "{s}/.well-known/masque/udp/127.0.0.1/{d}/", .{ rig.template.origin(), port });
        var res = try rig.client.request(.get, url, .{ .upgrade = .{ .protocol = root.token } });
        errdefer res.deinit();
        try testing.expectEqual(@as(u16, if (rig.how.way.over == .h1) 101 else 200), res.status);
        return res;
    }

    /// The proxy ended the tunnel `n` of this rig: what `Proxy.serve` said of it, and how its client sees it. A
    /// handler that has returned has nothing to say, and the stream is reset or ended all the same.
    fn expectOver(rig: *Rig, up: *http.Client.Upgraded, n: u32, failure: ?anyerror) !void {
        const reset = failure != null and rig.how.way.over != .h1;
        try testing.expectError(if (reset) error.ReadFailed else error.EndOfStream, up.reader().takeByte());
        try rig.settles("open", 0);
        try testing.expectEqual(if (rig.how.way.held) null else failure, try rig.served(n));
    }

    const Answer = struct {
        status: u16,
        proxy_status_buf: [64]u8 = undefined,
        proxy_status_len: usize = 0,

        fn proxyStatus(a: *const Answer) []const u8 {
            return a.proxy_status_buf[0..a.proxy_status_len];
        }
    };

    /// One request for `path`, as an upgrade to `protocol` or as a plain GET, and how it was refused.
    fn ask(rig: *Rig, path: []const u8, protocol: ?[]const u8) !Answer {
        var url_buf: [256]u8 = undefined;
        const url = try std.mem.print(&url_buf, "{s}{s}", .{ rig.template.origin(), path });
        var res = try rig.client.request(.get, url, if (protocol) |p| .{ .upgrade = .{ .protocol = p } } else .{});
        defer res.deinit();
        var a: Answer = .{ .status = res.status };
        if (res.header("proxy-status")) |v| {
            a.proxy_status_len = v.len;
            @memcpy(a.proxy_status_buf[0..v.len], v);
        }
        try testing.expectEqual(null, res.header(capsule.header_name));
        return a;
    }

    fn elapsedMs(rig: *Rig, since: Io.Timestamp) i64 {
        const io = rig.threaded.io();
        return since.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
    }

    /// Waits until the proxy's count `field` is `want`: the counts are written on other threads.
    fn settles(rig: *Rig, comptime field: []const u8, want: u64) !void {
        const io = rig.threaded.io();
        const began = Io.Clock.awake.now(io);
        while (@field(rig.proxy.stats(), field) != want) {
            if (rig.elapsedMs(began) > 10_000) {
                std.debug.print("  {s} is {d}, not {d}\n", .{ field, @field(rig.proxy.stats(), field), want });
                return error.NeverSettled;
            }
            try io.sleep(.fromMilliseconds(2), .awake);
        }
    }
};

const long: [2000]u8 = @splat('x');

/// A payload each way through `t`, whatever carries it, and an empty one.
fn exchange(t: *root.Tunnel, peer: *const Peer) !u16 {
    var at_target: [2048]u8 = undefined;
    var at_client: [2048]u8 = undefined;
    var from: u16 = 0;
    var first: u16 = 0;
    for ([_][2][]const u8{ .{ "ping", "pong" }, .{ "", "" }, .{ long[0..1000], long[0..999] } }) |m| {
        try t.send(m[0]);
        try testing.expectEqualStrings(m[0], try peer.receive(&at_target, &from));
        if (first == 0) first = from;
        // One socket for the whole tunnel, and not the target's.
        try testing.expectEqual(first, from);
        try testing.expect(from != peer.port);
        try peer.sendTo(from, m[1]);
        try testing.expectEqualStrings(m[1], (try t.receive(&at_client)).?);
    }
    return from;
}

test "over HTTP/3 with datagrams on both sides a payload is a QUIC datagram each way, and the tunnel ends with the request" {
    var rig: Rig = undefined;
    try rig.start(.{});
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var status: u16 = 0;
    var t = try rig.open("127.0.0.1", peer.port, .{
        .headers = &.{.{ .name = "Proxy-Authorization", .value = "Basic dTpw" }},
        .status = &status,
    });
    defer t.deinit();
    try testing.expectEqual(200, status);
    try testing.expectEqual(.http3, t.res.proto());
    try testing.expectEqualStrings("?1", t.res.header(capsule.header_name).?);
    try testing.expectEqualStrings("Basic dTpw", rig.authorization[0..rig.authorization_len]);
    try testing.expect(rig.said_capsules);
    try testing.expect(t.datagrams != null);
    // What the path takes, without the Context ID: more than the IPv6 minimum leaves, and less than UDP has.
    const most = t.maxPayload();
    try testing.expect(most > 1000 and most < 65527);
    try testing.expectEqual(t.datagrams.?.maxSize().? - 1, most);
    _ = try exchange(&t, &peer);
    try rig.settles("to_target", 3);
    try rig.settles("to_client", 3);
    var s = rig.proxy.stats();
    try testing.expectEqual(1, s.open);
    try testing.expectEqual(1, s.opened);
    try testing.expectEqual(0, s.refused);

    try testing.expect(t.finish(10_000));
    try rig.settles("open", 0);
    s = rig.proxy.stats();
    try testing.expectEqual(0, s.dropped_to_target + s.dropped_to_client + s.ended_idle + s.ended_by_target);
    try testing.expectEqual(1, rig.client3.stats().connections_opened);
}

test "over HTTP/3 where a side has no datagrams the same payloads go in capsules on the stream" {
    for ([_][2]bool{ .{ false, true }, .{ true, false }, .{ false, false } }) |sides| {
        var rig: Rig = undefined;
        try rig.start(.{ .server_datagrams = sides[0], .client_datagrams = sides[1] });
        defer rig.stop();
        // After the start: a build without TLS skips there, and a skipped test says nothing.
        errdefer std.debug.print("  server {}, client {}\n", .{ sides[0], sides[1] });
        const peer: Peer = try .init();
        defer peer.deinit();
        var t = try rig.open("127.0.0.1", peer.port, .{});
        defer t.deinit();
        try testing.expectEqual(null, t.datagrams);
        try testing.expectEqual(65527, t.maxPayload());
        _ = try exchange(&t, &peer);
        try rig.settles("to_target", 3);
        try rig.settles("to_client", 3);
        try testing.expect(t.finish(10_000));
        try rig.settles("open", 0);
        try testing.expectEqual(0, rig.proxy.stats().dropped_to_target + rig.proxy.stats().dropped_to_client);
    }
}

test "over HTTP/1.1 the request is an Upgrade, the answer a 101, and the payloads go in capsules" {
    var rig: Rig = undefined;
    // Without an idle time, which is then no reason to end.
    try rig.start(.{ .way = .{ .over = .h1 }, .proxy = .{ .policy = loopback_policy, .idle_ms = 0 } });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var status: u16 = 0;
    // As many fields of its own as a request may have.
    const fields: [root.client.max_headers]http.Header = @splat(.{ .name = "X-A", .value = "b" });
    var t = try rig.open("127.0.0.1", peer.port, .{ .status = &status, .headers = &fields });
    defer t.deinit();
    try testing.expectEqual(101, status);
    try testing.expectEqual(.http1_1, t.res.proto());
    try testing.expectEqualStrings("connect-udp", t.res.header("upgrade").?);
    try testing.expectEqualStrings("?1", t.res.header(capsule.header_name).?);
    try testing.expect(rig.said_capsules);
    try testing.expectEqual(null, t.datagrams);
    _ = try exchange(&t, &peer);
    // Longer than UDP has is refused before anything is written, and the tunnel goes on.
    const too_long = try gpa.alloc(u8, 65528);
    defer gpa.free(too_long);
    @memset(too_long, 0);
    try testing.expectError(error.TooLarge, t.send(too_long));
    // The longest UDP has is sent, and is the proxy's to drop: it carries 1500 octets.
    try t.send(too_long[0..65527]);
    try t.send("still here");
    var buf: [64]u8 = undefined;
    var from: u16 = 0;
    try testing.expectEqualStrings("still here", try peer.receive(&buf, &from));
    try testing.expect(t.finish(10_000));
    try rig.settles("open", 0);
    try testing.expectEqual(4, rig.proxy.stats().to_target);
    try testing.expectEqual(1, rig.proxy.stats().dropped_to_target);
    try testing.expectEqual(0, rig.proxy.stats().ended_idle);
}

test "over HTTP/2 the payloads go in capsules, from a handler that stays and from one that has returned" {
    for ([_]bool{ false, true }) |held| {
        var rig: Rig = undefined;
        try rig.start(.{ .way = .{ .over = .h2, .held = held } });
        defer rig.stop();
        errdefer rig.how.way.told();
        const peer: Peer = try .init();
        defer peer.deinit();
        var status: u16 = 0;
        var t = try rig.open("127.0.0.1", peer.port, .{ .status = &status });
        defer t.deinit();
        try testing.expectEqual(200, status);
        try testing.expectEqual(.http2, t.res.proto());
        try testing.expectEqualStrings("?1", t.res.header(capsule.header_name).?);
        try testing.expect(rig.said_capsules);
        try testing.expectEqual(null, t.datagrams);
        if (held) try testing.expectEqual(@as(?anyerror, null), try rig.served(1));
        _ = try exchange(&t, &peer);
        try testing.expectEqual(@as(u32, @intFromBool(held)), rig.returned.load(.acquire));
        try testing.expectEqual(1, rig.proxy.stats().open);
        try testing.expect(t.finish(10_000));
        try rig.settles("open", 0);
        const s = rig.proxy.stats();
        try testing.expectEqual(3, s.to_target);
        try testing.expectEqual(3, s.to_client);
        try testing.expectEqual(0, s.dropped_to_target + s.dropped_to_client + s.ended_idle + s.ended_by_target);
    }
}

test "fifty tunnels of one connection with one handler at a time: each has its own target's payloads, and one's end is no other's" {
    var rig: Rig = undefined;
    try rig.start(.{ .way = .{ .over = .h2, .held = true }, .max_handlers = 1 });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var tunnels: [50]root.Tunnel = undefined;
    var ports: [50]u16 = undefined;
    var n: usize = 0;
    defer for (tunnels[0..n]) |*t| t.deinit();
    while (n < tunnels.len) : (n += 1) tunnels[n] = try rig.open("127.0.0.1", peer.port, .{});
    try testing.expectEqual(50, rig.proxy.stats().open);
    var buf: [64]u8 = undefined;
    for (0..3) |round| {
        for (&tunnels, &ports, 0..) |*t, *port, i| {
            if (round == 2 and i % 2 == 0) continue;
            try t.send(&.{ @intCast(round), @intCast(i) });
            try testing.expectEqualSlices(u8, &.{ @intCast(round), @intCast(i) }, try peer.receive(&buf, port));
        }
        // The answers in another order than the questions came, and all before the first is read.
        for (0..ports.len) |k| {
            const i = (k * 7 + round) % ports.len;
            if (round == 2 and i % 2 == 0) continue;
            try peer.sendTo(ports[i], &.{ 'a', @intCast(round), @intCast(i) });
        }
        for (&tunnels, 0..) |*t, i| {
            if (round == 2 and i % 2 == 0) continue;
            try testing.expectEqualSlices(u8, &.{ 'a', @intCast(round), @intCast(i) }, (try t.receive(&buf)).?);
        }
        if (round != 1) continue;
        const before = peers.openDescriptors();
        for (&tunnels, 0..) |*t, i| {
            if (i % 2 == 0) try testing.expect(t.finish(10_000));
        }
        try rig.settles("open", 25);
        // Each had a socket, and nothing else.
        try testing.expectEqual(before - 25, peers.openDescriptors());
    }
    // Their places are free again.
    var again = try rig.open("127.0.0.1", peer.port, .{});
    defer again.deinit();
    _ = try exchange(&again, &peer);
    try testing.expectEqual(26, rig.proxy.stats().open);
    try testing.expectEqual(0, rig.proxy.stats().dropped_to_client);
}

test "a held tunnel drops what its client has no room for, and no other waits for that" {
    var rig: Rig = undefined;
    try rig.start(.{ .way = .{ .over = .h2, .held = true } });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var deaf = try rig.open("127.0.0.1", peer.port, .{});
    defer deaf.deinit();
    var other = try rig.open("127.0.0.1", peer.port, .{});
    defer other.deinit();
    var buf: [2048]u8 = undefined;
    var from: u16 = 0;
    try deaf.send("here");
    _ = try peer.receive(&buf, &from);
    // Nobody reads `deaf`: its window fills, and then the proxy counts what it throws away.
    const io = rig.threaded.io();
    const began = Io.Clock.awake.now(io);
    while (rig.proxy.stats().dropped_to_client < 100) {
        if (rig.elapsedMs(began) > 20_000) return error.NeverFull;
        for (0..20) |_| peer.sendTo(from, long[0..1400]) catch {};
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    _ = try exchange(&other, &peer);
    // What was carried is whole, and the tunnel carries on once there is room.
    const carried = rig.proxy.stats().to_client - 3;
    for (0..carried) |_| try testing.expectEqual(1400, (try deaf.receive(&buf)).?.len);
    while (true) {
        if (rig.elapsedMs(began) > 30_000) return error.NeverAgain;
        const before = rig.proxy.stats().to_client;
        peer.sendTo(from, "after") catch {};
        try io.sleep(.fromMilliseconds(5), .awake);
        if (rig.proxy.stats().to_client != before) break;
    }
    while (true) {
        const got = (try deaf.receive(&buf)).?;
        if (std.mem.eql(u8, got, "after")) break;
        try testing.expectEqual(1400, got.len); // it was still at the proxy's socket
    }
}

test "the proxy's own stop ends what it holds while the server runs, and its tunnels keep their handlers from then on" {
    var rig: Rig = undefined;
    try rig.start(.{ .way = .{ .over = .h2, .held = true } });
    defer rig.stop();
    try testing.expectError(error.AlreadyStarted, rig.proxy.start());
    const peer: Peer = try .init();
    defer peer.deinit();
    var held: [3]root.Tunnel = undefined;
    for (&held) |*t| t.* = try rig.open("127.0.0.1", peer.port, .{});
    defer for (&held) |*t| t.deinit();
    for (&held) |*t| _ = try exchange(t, &peer);
    rig.proxy.stop();
    try testing.expectEqual(0, rig.proxy.stats().open);
    var buf: [64]u8 = undefined;
    for (&held) |*t| try testing.expectEqual(null, try t.receive(&buf));
    rig.proxy.stop(); // nothing to do
    {
        var t = try rig.open("127.0.0.1", peer.port, .{});
        defer t.deinit();
        _ = try exchange(&t, &peer);
        try testing.expectEqual(3, rig.returned.load(.acquire));
        // One that is served so is none of the proxy's thread's.
        try rig.proxy.start();
        rig.proxy.stop();
        _ = try exchange(&t, &peer);
        try testing.expect(t.finish(10_000));
        _ = try rig.served(4);
    }
    try rig.proxy.start();
    var t = try rig.open("127.0.0.1", peer.port, .{});
    defer t.deinit();
    _ = try rig.served(5);
    _ = try exchange(&t, &peer);
    const s = rig.proxy.stats();
    try testing.expectEqual(0, s.ended_idle + s.ended_by_target + s.ended_stalled + s.refused);
}

test "an answer that cannot be made gives back what its tunnel had already" {
    for ([_]bool{ false, true }) |held| {
        var rig: Rig = undefined;
        try rig.start(.{ .way = .{ .over = .h2, .held = held } });
        defer rig.stop();
        const peer: Peer = try .init();
        defer peer.deinit();
        var path_buf: [64]u8 = undefined;
        const path = try std.mem.print(&path_buf, "/.well-known/masque/udp/127.0.0.1/{d}/", .{peer.port});
        rig.crowded = true;
        // The connection is there before the count.
        try testing.expectEqual(500, (try rig.ask(path, root.token)).status);
        try rig.settles("open", 0);
        const before = peers.openDescriptors();
        try testing.expectEqual(500, (try rig.ask(path, root.token)).status);
        try testing.expectEqual(@as(?anyerror, error.TooManyHeaders), try rig.served(2));
        try rig.settles("open", 0);
        try testing.expectEqual(before, peers.openDescriptors());
        try testing.expectEqual(0, rig.proxy.stats().opened);
        rig.crowded = false;
        var t = try rig.open("127.0.0.1", peer.port, .{});
        defer t.deinit();
        _ = try exchange(&t, &peer);
    }
}

test "a stop among tunnels that are opened, used and ended leaves none behind" {
    for (0..10) |_| {
        var rig: Rig = undefined;
        try rig.start(.{ .way = .{ .over = .h2, .held = true } });
        defer rig.stop();
        const peer: Peer = try .init();
        defer peer.deinit();
        const Caller = struct {
            fn run(r: *Rig, to: *const Peer, ends: bool) void {
                for (0..20) |_| {
                    var t = r.open("127.0.0.1", to.port, .{}) catch continue;
                    t.send("x") catch {};
                    if (ends) _ = t.finish(10_000);
                    t.deinit();
                }
            }
        };
        // The connection that all of them share, and the lot of them on it.
        var first = try rig.open("127.0.0.1", peer.port, .{});
        defer first.deinit();
        try testing.expect(first.finish(10_000));
        try rig.settles("open", 0);
        const before = peers.openDescriptors();
        {
            var callers: [3]std.Thread = undefined;
            for (&callers, 0..) |*c, i| c.* = try std.Thread.spawn(.{}, Caller.run, .{ &rig, &peer, i % 2 == 0 });
            defer for (&callers) |c| c.join();
            for (0..5) |_| {
                try rig.threaded.io().sleep(.fromMilliseconds(3), .awake);
                rig.proxy.stop();
                try rig.proxy.start();
            }
        }
        try rig.settles("open", 0);
        try testing.expect(rig.proxy.stats().opened > 1);
        try testing.expectEqual(before, peers.openDescriptors());
    }
}

test "a request that is not one for a tunnel, or names no target, is refused with its reason" {
    for (Way.all) |way| {
        var rig: Rig = undefined;
        try rig.start(.{ .way = way });
        defer rig.stop();
        errdefer way.told();
        const cases = [_]struct { path: []const u8, upgrade: bool = true, status: u16 }{
            // A port that is none, a host a resolver could read as an address, a host that is no name.
            .{ .path = "/.well-known/masque/udp/127.0.0.1/0/", .status = 400 },
            .{ .path = "/.well-known/masque/udp/127.0.0.1/65536/", .status = 400 },
            .{ .path = "/.well-known/masque/udp/127.1/53/", .status = 400 },
            .{ .path = "/.well-known/masque/udp/a%2Fb/53/", .status = 400 },
            // Another path than the template's, by one octet.
            .{ .path = "/.well-known/masque/udp/127.0.0.1/53", .status = 404 },
            .{ .path = "/elsewhere", .status = 404 },
            // The right path, and no upgrade.
            .{ .path = "/.well-known/masque/udp/127.0.0.1/53/", .upgrade = false, .status = 400 },
        };
        for (cases, 1..) |c, n| {
            errdefer std.debug.print("  path {s}\n", .{c.path});
            const a = try rig.ask(c.path, if (c.upgrade) root.token else null);
            try testing.expectEqual(c.status, a.status);
            try testing.expectEqualStrings("", a.proxyStatus());
            try testing.expectEqual(n, rig.proxy.stats().refused);
        }
        // An upgrade to something else, or an extended CONNECT of another protocol, is not for this proxy either.
        try testing.expectEqual(400, (try rig.ask("/.well-known/masque/udp/127.0.0.1/53/", "websocket")).status);
        try testing.expectEqual(cases.len + 1, rig.proxy.stats().refused);
        try testing.expectEqual(0, rig.proxy.stats().opened);
        try testing.expectEqual(0, rig.proxy.stats().open);
    }
}

test "the default policy lets nobody reach the proxy's own host, and says why" {
    var rig: Rig = undefined;
    try rig.start(.{ .proxy = .{ .name = "edge-7" } });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var status: u16 = 0;
    try testing.expectError(error.UnexpectedStatus, rig.open("127.0.0.1", peer.port, .{ .status = &status }));
    try testing.expectEqual(403, status);
    for ([_][]const u8{ "127.0.0.1", "%3A%3A1", "10.0.0.1", "169.254.169.254", "%3A%3Affff%3A127.0.0.1", "192.168.1.1" }) |host| {
        errdefer std.debug.print("  host {s}\n", .{host});
        var path_buf: [96]u8 = undefined;
        const a = try rig.ask(try std.mem.print(&path_buf, "/.well-known/masque/udp/{s}/53/", .{host}), root.token);
        try testing.expectEqual(403, a.status);
        try testing.expectEqualStrings("edge-7; error=destination_ip_prohibited", a.proxyStatus());
    }
    // A handler that knows who asks may allow what the proxy's own policy does not.
    rig.judge = loopback_policy;
    var t = try rig.open("127.0.0.1", peer.port, .{});
    defer t.deinit();
    _ = try exchange(&t, &peer);
    try testing.expect(t.finish(10_000));
    try testing.expectEqual(7, rig.proxy.stats().refused);
    try testing.expectEqual(1, rig.proxy.stats().opened);
}

test "an address the policy allows is refused all the same when it is this host's own, until the policy says that is meant" {
    var rig: Rig = undefined;
    // Whatever the address: what keeps the loopback out here is that the host has it.
    try rig.start(.{ .proxy = .{ .policy = .{ .allow = anything } } });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    // The second is no interface's address, and the system sends there from 127.0.0.1: the host's own as well.
    for ([_][]const u8{ "127.0.0.1", "127.0.0.2" }) |host| {
        errdefer std.debug.print("  host {s}\n", .{host});
        var path_buf: [96]u8 = undefined;
        const a = try rig.ask(try std.mem.print(&path_buf, "/.well-known/masque/udp/{s}/{d}/", .{ host, peer.port }), root.token);
        try testing.expectEqual(403, a.status);
        try testing.expectEqualStrings("connectudp; error=destination_ip_prohibited", a.proxyStatus());
    }
    try testing.expectEqual(2, rig.proxy.stats().refused);
    try testing.expectEqual(0, rig.proxy.stats().opened);

    rig.judge = .{ .allow = anything, .own_host = true };
    var t = try rig.open("127.0.0.1", peer.port, .{});
    defer t.deinit();
    _ = try exchange(&t, &peer);
    try testing.expect(t.finish(10_000));
    try testing.expectEqual(1, rig.proxy.stats().opened);

    // An address the system has no way to is told apart from one that is not allowed: the limited broadcast
    // address is no target of a connected socket.
    const a = try rig.ask("/.well-known/masque/udp/255.255.255.255/53/", root.token);
    try testing.expectEqual(502, a.status);
    try testing.expectEqualStrings("connectudp; error=destination_ip_unroutable", a.proxyStatus());
    try testing.expectEqual(3, rig.proxy.stats().refused);
}

/// A resolver of a test: answers what it is told to, and keeps what it was asked.
const Names = struct {
    answers: []const netaddr.Ip = &.{},
    /// In place of the number of `answers`.
    says: ?usize = null,
    fail: bool = false,
    calls: usize = 0,
    asked: [64]u8 = undefined,
    asked_len: usize = 0,

    fn call(ctx: ?*anyopaque, name: []const u8, out: []netaddr.Ip) error{ LookupFailed, Canceled }!usize {
        const n: *Names = @ptrCast(@alignCast(ctx.?));
        n.calls += 1;
        n.asked_len = name.len;
        @memcpy(n.asked[0..name.len], name);
        if (n.fail) return error.LookupFailed;
        @memcpy(out[0..n.answers.len], n.answers);
        return n.says orelse n.answers.len;
    }
};

/// A policy of a test: the loopback only, and what it was asked about.
const Judge = struct {
    seen: [16]netaddr.Ip = undefined,
    count: usize = 0,
    port: u16 = 0,
    name: [64]u8 = undefined,
    name_len: usize = 0,

    fn allow(ctx: ?*anyopaque, asked: root.Target, ip: netaddr.Ip) bool {
        const j: *Judge = @ptrCast(@alignCast(ctx.?));
        j.seen[j.count] = ip;
        j.count += 1;
        j.port = asked.port;
        const name = switch (asked.host) {
            .name => |n| n,
            .ip => "",
        };
        j.name_len = name.len;
        @memcpy(j.name[0..name.len], name);
        return ip.isLoopback();
    }
};

test "a name is resolved before the answer, each address is judged in its order, and the socket goes to the one allowed" {
    var names: Names = .{};
    var judge: Judge = .{};
    var rig: Rig = undefined;
    try rig.start(.{ .proxy = .{
        .resolver = .{ .ctx = &names, .call = Names.call },
        .policy = .{ .ctx = &judge, .allow = Judge.allow, .own_host = true },
    } });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    const ip = netaddr.parseIp;
    const private: netaddr.Ip = .{ .v4 = .{ 10, 9, 9, 9 } };
    const mapped_loopback: netaddr.Ip = .{ .v6 = @as([10]u8, @splat(0)) ++ [_]u8{ 0xff, 0xff, 127, 0, 0, 1 } };

    // The second address is the one, given as IPv4-mapped: it is judged, and reached, as the IPv4 one it is.
    names.answers = &.{ private, mapped_loopback };
    {
        var t = try rig.open("target.test", peer.port, .{});
        defer t.deinit();
        _ = try exchange(&t, &peer);
        try testing.expect(t.finish(10_000));
    }
    try testing.expectEqual(1, names.calls);
    try testing.expectEqualStrings("target.test", names.asked[0..names.asked_len]);
    try testing.expectEqual(2, judge.count);
    try testing.expect(judge.seen[0].eql(ip("10.9.9.9").?));
    try testing.expect(judge.seen[1].eql(ip("127.0.0.1").?));
    try testing.expectEqual(peer.port, judge.port);
    try testing.expectEqualStrings("target.test", judge.name[0..judge.name_len]);

    // None of its addresses is allowed: every one was asked about.
    judge.count = 0;
    names.answers = &.{ private, .{ .v4 = .{ 192, 168, 1, 1 } }, .{ .v4 = .{ 8, 8, 8, 8 } } };
    var a = try rig.ask("/.well-known/masque/udp/other.test/53/", root.token);
    try testing.expectEqual(403, a.status);
    try testing.expectEqualStrings("connectudp; error=destination_ip_prohibited", a.proxyStatus());
    try testing.expectEqual(3, judge.count);
    try testing.expectEqualStrings("other.test", names.asked[0..names.asked_len]);

    // No address at all, in the three ways a resolver can say so; nobody is asked to judge.
    judge.count = 0;
    for ([_]Names{ .{ .fail = true }, .{ .says = 0 }, .{ .answers = &.{.{ .v4 = .{ 127, 0, 0, 1 } }}, .says = 17 } }) |n| {
        names = n;
        a = try rig.ask("/.well-known/masque/udp/none.test/53/", root.token);
        try testing.expectEqual(502, a.status);
        try testing.expectEqualStrings("connectudp; error=dns_error", a.proxyStatus());
        try testing.expectEqual(1, names.calls);
    }
    try testing.expectEqual(0, judge.count);
    // An address is not looked up.
    names = .{};
    a = try rig.ask("/.well-known/masque/udp/10.1.1.1/53/", root.token);
    try testing.expectEqual(403, a.status);
    try testing.expectEqual(0, names.calls);
    try testing.expectEqual(1, rig.proxy.stats().opened);
    try testing.expectEqual(5, rig.proxy.stats().refused);
}

test "the system's resolver: localhost is a target when the policy allows the loopback" {
    var rig: Rig = undefined;
    try rig.start(.{ .proxy = .{ .policy = .{ .allow = v4Loopback, .own_host = true } } });
    defer rig.stop();
    // A host without the name, or with ::1 alone for it, has nothing to show here; any other has to open the tunnel.
    if (!try resolvesToV4Loopback(rig.threaded.io(), "localhost")) return error.SkipZigTest;
    const peer: Peer = try .init();
    defer peer.deinit();
    var t = try rig.open("localhost", peer.port, .{});
    defer t.deinit();
    _ = try exchange(&t, &peer);
    try testing.expect(t.finish(10_000));
}

fn v4Loopback(_: ?*anyopaque, _: root.Target, ip: netaddr.Ip) bool {
    return ip == .v4 and ip.isLoopback();
}

/// What the standard library's lookup says by itself, asked the way it asks for its own connections.
fn resolvesToV4Loopback(io: Io, name: []const u8) !bool {
    var buf: [32]Io.net.HostName.LookupResult = undefined;
    var results: Io.Queue(Io.net.HostName.LookupResult) = .init(&buf);
    var looking = try io.concurrent(Io.net.HostName.lookup, .{ Io.net.HostName{ .bytes = name }, io, &results, .{ .port = 53 } });
    defer looking.cancel(io) catch {};
    var found = false;
    while (results.getOne(io)) |r| switch (r) {
        .address => |a| {
            const ip = netaddr.Ip.fromStd(a);
            if (ip == .v4 and ip.isLoopback()) found = true;
        },
        .canonical_name => {},
    } else |err| if (err != error.Closed) return err;
    return found;
}

/// An `Io` whose lookup gives a hundred addresses for every name, as a hosts file may: more than any queue of the
/// proxy holds. The sixteenth is the loopback, given as an IPv4-mapped address; the others are of a private network.
const ManyNames = struct {
    var vtable: Io.VTable = undefined;
    /// How many addresses a name has.
    var count: usize = 100;

    fn io(under: Io) Io {
        vtable = under.vtable.*;
        vtable.netLookup = lookup;
        return .{ .userdata = under.userdata, .vtable = &vtable };
    }

    fn lookup(userdata: ?*anyopaque, _: Io.net.HostName, resolved: *Io.Queue(Io.net.HostName.LookupResult), options: Io.net.HostName.LookupOptions) Io.net.HostName.LookupError!void {
        const self: Io = .{ .userdata = userdata, .vtable = &vtable };
        defer resolved.close(self);
        for (1..count + 1) |n| {
            const address: Io.net.IpAddress = if (n == 16)
                .{ .ip6 = .{ .bytes = @as([10]u8, @splat(0)) ++ [_]u8{ 0xff, 0xff, 127, 0, 0, 1 }, .port = options.port } }
            else
                .{ .ip4 = .{ .bytes = .{ 10, 0, 0, @intCast(n) }, .port = options.port } };
            resolved.putOne(self, .{ .address = address }) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.Closed => unreachable,
            };
        }
    }
};

test "a name with more addresses than a queue holds: the lookup is not left waiting, and the first sixteen are judged" {
    var judge: Judge = .{};
    var rig: Rig = undefined;
    try rig.start(.{ .proxy = .{ .policy = .{ .ctx = &judge, .allow = Judge.allow, .own_host = true } } });
    defer rig.stop();
    rig.proxy.io = ManyNames.io(rig.threaded.io());
    const peer: Peer = try .init();
    defer peer.deinit();
    {
        var t = try rig.open("many.test", peer.port, .{});
        defer t.deinit();
        _ = try exchange(&t, &peer);
        try testing.expect(t.finish(10_000));
    }
    // Fifteen that were not allowed, and the sixteenth, which was: no more are kept (`max_addresses`).
    try testing.expectEqual(16, judge.count);
    try testing.expect(judge.seen[0].eql(netaddr.parseIp("10.0.0.1").?));
    try testing.expect(judge.seen[14].eql(netaddr.parseIp("10.0.0.15").?));
    // Judged, and reached, as the IPv4 address it is.
    try testing.expect(judge.seen[15].eql(netaddr.parseIp("127.0.0.1").?));

    // A lookup that ends without an address and without an error is a name without one.
    ManyNames.count = 0;
    defer ManyNames.count = 100;
    judge.count = 0;
    const a = try rig.ask("/.well-known/masque/udp/none.test/53/", root.token);
    try testing.expectEqual(502, a.status);
    try testing.expectEqualStrings("connectudp; error=dns_error", a.proxyStatus());
    try testing.expectEqual(0, judge.count);
}

test "a tunnel nothing passes through is ended after the idle time, and one in use is not" {
    // In QUIC datagrams and in capsules: each way of carrying a payload counts it by itself.
    for (Way.all) |way| {
        var rig: Rig = undefined;
        try rig.start(.{ .way = way, .proxy = .{ .policy = loopback_policy, .idle_ms = 300 } });
        defer rig.stop();
        errdefer way.told();
        const peer: Peer = try .init();
        defer peer.deinit();
        var t = try rig.open("127.0.0.1", peer.port, .{});
        defer t.deinit();
        const io = rig.threaded.io();
        var buf: [64]u8 = undefined;
        var from: u16 = 0;
        // One way only, for longer than twice the limit: the client's payloads count as much as the target's.
        var began = Io.Clock.awake.now(io);
        while (rig.elapsedMs(began) < 700) {
            try t.send("tick");
            _ = try peer.receive(&buf, &from);
            try io.sleep(.fromMilliseconds(50), .awake);
        }
        try testing.expectEqual(0, rig.proxy.stats().ended_idle);
        try testing.expectEqual(1, rig.proxy.stats().open);
        // Then the other way only, for as long.
        began = Io.Clock.awake.now(io);
        while (rig.elapsedMs(began) < 700) {
            try peer.sendTo(from, "tock");
            try testing.expectEqualStrings("tock", (try t.receive(&buf)).?);
            try io.sleep(.fromMilliseconds(50), .awake);
        }
        try testing.expectEqual(0, rig.proxy.stats().ended_idle);
        try testing.expectEqual(1, rig.proxy.stats().open);
        // Then nothing: the proxy ends the stream, which the client reads as the tunnel's end.
        const quiet = Io.Clock.awake.now(io);
        try testing.expectEqual(null, try t.receive(&buf));
        try testing.expect(rig.elapsedMs(quiet) >= 200);
        try rig.settles("open", 0);
        try testing.expectEqual(1, rig.proxy.stats().ended_idle);
        try testing.expectEqual(0, rig.proxy.stats().ended_by_target);
        try testing.expectEqual(@as(?anyerror, null), try rig.served(1));
        // One that is never used has its time as well, from where it began.
        const opened = Io.Clock.awake.now(io);
        var unused = try rig.open("127.0.0.1", peer.port, .{});
        defer unused.deinit();
        try testing.expectEqual(null, try unused.receive(&buf));
        try testing.expect(rig.elapsedMs(opened) >= 299);
        try rig.settles("ended_idle", 2);
    }
}

test "a tunnel the proxy ends itself is no error, wherever the client's stream was" {
    for (Way.streams) |way| {
        var rig: Rig = undefined;
        try rig.start(.{ .way = way, .proxy = .{ .policy = loopback_policy, .idle_ms = 300 } });
        defer rig.stop();
        errdefer way.told();
        const peer: Peer = try .init();
        defer peer.deinit();
        var res = try rig.openRaw(peer.port);
        defer res.deinit();
        var up = res.upgraded().?;
        // Three octets of a capsule of five, and then nothing: the idle time ends the tunnel inside it.
        try up.writer().writeAll("\x00\x05\x00ab");
        try up.flush();
        try rig.settles("ended_idle", 1);
        try rig.expectOver(&up, 1, null);
    }
}

test "wherever in a capsule the client's stream ends, the handler is told that it was cut, and the stream is reset" {
    const cuts = [_]struct { sent: []const u8, cut: bool = true }{
        // In the length of a capsule.
        .{ .sent = "\x00\x80" },
        // In the value of a capsule of a type nobody knows, which is skipped.
        .{ .sent = "\x17\x05ab" },
        // In the first octets of a datagram of 64 that the proxy has no room for, where its Context ID is read;
        // and behind them, in what is skipped.
        .{ .sent = "\x00\x40\x40\x00ab" },
        .{ .sent = "\x00\x40\x40\x00123456789" },
        // Between two capsules a stream ends in order.
        .{ .sent = "\x00\x03\x00ok", .cut = false },
    };
    for (Way.streams) |way| {
        var rig: Rig = undefined;
        try rig.start(.{ .way = way, .proxy = .{ .policy = loopback_policy, .max_payload = 16 } });
        defer rig.stop();
        errdefer way.told();
        const peer: Peer = try .init();
        defer peer.deinit();
        for (cuts, 1..) |c, n| {
            errdefer std.debug.print("  stream {d}\n", .{n});
            var res = try rig.openRaw(peer.port);
            defer res.deinit();
            var up = res.upgraded().?;
            try up.writer().writeAll(c.sent);
            // True: the proxy's side ended in order as well. Over HTTP/1.1 the connection does, whatever was sent.
            try testing.expectEqual(!c.cut or way.over == .h1, up.finish(10_000));
            try testing.expectEqual(@as(?anyerror, if (c.cut and !way.held) error.Truncated else null), try rig.served(@intCast(n)));
            try rig.settles("open", 0);
        }
        const s = rig.proxy.stats();
        try testing.expectEqual(5, s.opened);
        try testing.expectEqual(1, s.to_target);
        // The one whose Context ID was read before its end.
        try testing.expectEqual(1, s.dropped_to_target);
    }
}

test "what is dropped does not keep a tunnel: a target whose every datagram is too long leaves it idle" {
    var rig: Rig = undefined;
    try rig.start(.{ .proxy = .{ .policy = loopback_policy, .max_payload = 16, .idle_ms = 300 } });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var t = try rig.open("127.0.0.1", peer.port, .{});
    defer t.deinit();
    const io = rig.threaded.io();
    var buf: [64]u8 = undefined;
    var from: u16 = 0;
    try t.send("here");
    _ = try peer.receive(&buf, &from);
    // Seventeen octets every few milliseconds: the socket is never quiet for the idle time, and carries nothing.
    const began = Io.Clock.awake.now(io);
    while (rig.proxy.stats().open != 0) {
        if (rig.elapsedMs(began) > 5_000) return error.NeverIdle;
        peer.sendTo(from, "seventeen octets!") catch {};
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    // From the one payload that passed: no sooner than the idle time, and before twice that and a little.
    try testing.expect(rig.elapsedMs(began) >= 250);
    try testing.expect(rig.elapsedMs(began) < 2_000);
    const s = rig.proxy.stats();
    try testing.expectEqual(1, s.ended_idle);
    try testing.expectEqual(1, s.to_target);
    try testing.expectEqual(0, s.to_client);
    try testing.expect(s.dropped_to_client >= 3);
    try testing.expectEqual(null, try t.receive(&buf));
}

test "a payload of the target that no QUIC datagram of the path takes is dropped, and never put in a capsule" {
    var rig: Rig = undefined;
    try rig.start(.{ .proxy = .{ .policy = loopback_policy, .max_payload = 4000 } });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var t = try rig.open("127.0.0.1", peer.port, .{});
    defer t.deinit();
    var buf: [4096]u8 = undefined;
    var from: u16 = 0;
    try t.send("here");
    _ = try peer.receive(&buf, &from);
    // One octet more than a datagram of this connection carries; the proxy's own limit is far above it.
    const most = t.maxPayload();
    try testing.expect(most < long.len);
    try peer.sendTo(from, long[0 .. most + 1]);
    try peer.sendTo(from, long[0..most]);
    try peer.sendTo(from, "after");
    try testing.expectEqual(most, (try t.receive(&buf)).?.len);
    try testing.expectEqualStrings("after", (try t.receive(&buf)).?);
    try rig.settles("to_client", 2);
    try testing.expectEqual(1, rig.proxy.stats().dropped_to_client);
    try testing.expect(t.finish(10_000));
}

test "a target that is not there ends the tunnel, over datagrams and over capsules" {
    for (Way.all) |way| {
        var rig: Rig = undefined;
        try rig.start(.{ .way = way });
        defer rig.stop();
        errdefer way.told();
        // A port that was bound a moment ago: the loopback answers with ICMP port unreachable.
        const gone: Peer = try .init();
        gone.deinit();
        var t = try rig.open("127.0.0.1", gone.port, .{});
        defer t.deinit();
        try t.send("anybody?");
        var buf: [64]u8 = undefined;
        try testing.expectEqual(null, try t.receive(&buf));
        try rig.settles("open", 0);
        try testing.expectEqual(1, rig.proxy.stats().ended_by_target);
        try testing.expectEqual(0, rig.proxy.stats().ended_idle);
        try testing.expectEqual(1, rig.proxy.stats().to_target);
    }
}

test "a target that is found gone by the next payload sent to it ends the tunnel too, and once" {
    // Payloads in one write: the loopback's answer to one is there when the next is sent, and every second one
    // meets such an answer. Whichever of the proxy's two threads meets the first, the one that sends or the one
    // that listens, the tunnel ends for it, and what the later ones meet is not counted again.
    const two = "\x00\x02\x00a\x00\x02\x00b";
    for (Way.streams) |way| for ([_][]const u8{ two, two ++ two ++ two }) |capsules| {
        errdefer std.debug.print("  {d} payloads\n", .{capsules.len / 4});
        errdefer way.told();
        var rig: Rig = undefined;
        // No idle time: nothing but the target's absence ends this tunnel.
        try rig.start(.{ .way = way, .proxy = .{ .policy = loopback_policy, .idle_ms = 0 } });
        defer rig.stop();
        const gone: Peer = try .init();
        gone.deinit();
        var res = try rig.openRaw(gone.port);
        defer res.deinit();
        var up = res.upgraded().?;
        try up.writer().writeAll(capsules);
        try up.flush();
        try rig.expectOver(&up, 1, null);
        const s = rig.proxy.stats();
        try testing.expectEqual(1, s.ended_by_target);
        // The first always leaves; the one that meets the answer when it is sent does not.
        try testing.expect(s.to_target >= 1 and s.to_target <= capsules.len / 4);
    };
}

test "what is dropped: another Context ID, no Context ID, a payload over the proxy's limit either way" {
    var rig: Rig = undefined;
    try rig.start(.{ .proxy = .{ .policy = loopback_policy, .max_payload = 16 } });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var t = try rig.open("127.0.0.1", peer.port, .{});
    defer t.deinit();
    const d = t.datagrams.?;
    var buf: [64]u8 = undefined;
    var from: u16 = 0;
    try d.send("\x01not UDP");
    try d.send("");
    try t.send("seventeen octets!");
    try t.send("sixteen octets!!");
    // The first that arrives is the one that fits: the three before it went nowhere.
    try testing.expectEqualStrings("sixteen octets!!", try peer.receive(&buf, &from));
    try rig.settles("dropped_to_target", 3);
    // Context ID 0 written in two octets is 0 still (RFC 9000 section 16).
    try d.send("\x40\x00wide");
    try testing.expectEqualStrings("wide", try peer.receive(&buf, &from));

    try peer.sendTo(from, "seventeen octets!");
    try peer.sendTo(from, "sixteen octets!!");
    try testing.expectEqualStrings("sixteen octets!!", (try t.receive(&buf)).?);
    try rig.settles("dropped_to_client", 1);
    try rig.settles("to_target", 2);
    try rig.settles("to_client", 1);

    // A buffer at the client that is too small loses that payload, and the next one is read.
    try peer.sendTo(from, "four");
    try peer.sendTo(from, "one");
    var small: [4]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, t.receive(&small));
    try testing.expectEqualStrings("one", (try t.receive(&small)).?);
    // More than the path takes is refused at the client; what it takes arrives at the proxy, which has its own limit.
    try testing.expectError(error.TooLarge, t.send(long[0 .. t.maxPayload() + 1]));
    // So is one far over it, which goes through a buffer of its own.
    try testing.expect(t.maxPayload() < long.len);
    try testing.expectError(error.TooLarge, t.send(&long));
    try t.send(long[0..t.maxPayload()]);
    try rig.settles("dropped_to_target", 4);
    // A sender faster than its connection fills the queue of the tunnel, and that is what it is told.
    for (0..10_000) |_| t.send("x") catch |err| {
        try testing.expectEqual(error.QueueFull, err);
        break;
    };
    try testing.expect(t.finish(10_000));
}

test "in capsules too a payload of the target over the proxy's limit is dropped and counted, and the next one goes on" {
    for (Way.streams) |way| {
        errdefer way.told();
        var rig: Rig = undefined;
        try rig.start(.{ .way = way, .proxy = .{ .policy = loopback_policy, .max_payload = 16 } });
        defer rig.stop();
        const peer: Peer = try .init();
        defer peer.deinit();
        var t = try rig.open("127.0.0.1", peer.port, .{});
        defer t.deinit();
        var buf: [64]u8 = undefined;
        var from: u16 = 0;
        try t.send("where");
        _ = try peer.receive(&buf, &from);
        try peer.sendTo(from, "seventeen octets!");
        try peer.sendTo(from, "sixteen octets!!");
        try testing.expectEqualStrings("sixteen octets!!", (try t.receive(&buf)).?);
        try rig.settles("dropped_to_client", 1);
        try rig.settles("to_client", 1);
    }
}

test "capsules on the stream: unknown ones are skipped, a datagram too long for the proxy is read through, one too long for UDP resets" {
    for (Way.streams) |way| {
        errdefer way.told();
        try capsulesOnTheStream(way);
    }
}

fn capsulesOnTheStream(way: Way) !void {
    var rig: Rig = undefined;
    try rig.start(.{ .way = way, .proxy = .{ .policy = loopback_policy, .max_payload = 16 } });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var res = try rig.openRaw(peer.port);
    defer res.deinit();
    var up = res.upgraded().?;
    const w = up.writer();
    var buf: [64]u8 = undefined;
    var from: u16 = 0;

    // A capsule of a type nobody knows, a UDP payload, one of Context ID 5, a capsule without any Context ID, and a
    // payload with its Context ID in two octets.
    try w.writeAll("\x17\x03abc" ++ "\x00\x04\x00one" ++ "\x00\x03\x05xy" ++ "\x00\x00" ++ "\x00\x05\x40\x00two");
    try up.flush();
    try testing.expectEqualStrings("one", try peer.receive(&buf, &from));
    try testing.expectEqualStrings("two", try peer.receive(&buf, &from));
    try rig.settles("dropped_to_target", 2);
    // The longest value this proxy keeps: a Context ID in eight octets and a payload of sixteen.
    try w.writeAll("\x00\x18\xc0\x00\x00\x00\x00\x00\x00\x00sixteen octets!!");
    try up.flush();
    try testing.expectEqualStrings("sixteen octets!!", try peer.receive(&buf, &from));

    // The proxy's buffer takes a value of 8 + 16 octets: that one is read and is a payload too long, one octet
    // more is skipped; both are dropped, and the stream is where the next capsule begins.
    try w.writeAll("\x00\x18\x00" ++ "12345678901234567890123" ++ "\x00\x19\x00" ++ "123456789012345678901234" ++ "\x00\x04\x00end");
    try up.flush();
    try testing.expectEqualStrings("end", try peer.receive(&buf, &from));
    try rig.settles("dropped_to_target", 4);

    // What the target sends comes back as a capsule: type 0, five octets, Context ID 0.
    try peer.sendTo(from, "back");
    try testing.expectEqualStrings("\x00\x05\x00back", try up.reader().take(7));

    // The longest UDP payload there is, 65527 octets, is only too long for this proxy: as a value of 1 + 65527
    // octets with the Context ID in one, and as one of 8 + 65527 with it in eight. Both are read through.
    const zeros = try gpa.alloc(u8, 70_000);
    defer gpa.free(zeros);
    @memset(zeros, 0);
    try w.writeAll("\x00\x80\x00\xff\xf8"); // type 0, 65528 octets
    try w.writeAll(zeros[0..65528]);
    try w.writeAll("\x00\x80\x00\xff\xff\xc0"); // type 0, 65535 octets, the first octet of a Context ID in eight
    try w.writeAll(zeros[0..65534]);
    try w.writeAll("\x00\x05\x00last");
    try up.flush();
    try testing.expectEqualStrings("last", try peer.receive(&buf, &from));
    try rig.settles("dropped_to_target", 6);
    try testing.expectEqual(1, rig.proxy.stats().open);

    // A datagram of another Context ID is nobody's UDP payload, however long: 70000 octets are skipped.
    try w.writeAll("\x00\x80\x01\x11\x70\x05");
    try w.writeAll(zeros[0..69_999]);
    try w.writeAll("\x00\x05\x00more");
    try up.flush();
    try testing.expectEqualStrings("more", try peer.receive(&buf, &from));
    try rig.settles("dropped_to_target", 7);
    try testing.expectEqual(1, rig.proxy.stats().open);

    // A value of 1 + 65528 octets is a payload longer than UDP has: the proxy reads where the Context ID is, no
    // further, and the tunnel is over.
    try w.writeAll("\x00\x80\x00\xff\xf9");
    try w.writeAll(zeros[0..8]);
    try up.flush();
    // The handler is told, so that the server resets the stream.
    try rig.expectOver(&up, 1, error.PayloadTooLong);
    const s = rig.proxy.stats();
    try testing.expectEqual(6, s.to_target);
    try testing.expectEqual(1, s.to_client);
    try testing.expectEqual(7, s.dropped_to_target);
    try testing.expectEqual(0, s.ended_idle + s.ended_by_target + s.ended_stalled);
}

test "a proxy that carries the longest payloads reads such a capsule whole, and one octet more than UDP has resets the stream" {
    for (Way.streams) |way| {
        errdefer way.told();
        try longestPayloads(way);
    }
}

fn longestPayloads(way: Way) !void {
    var rig: Rig = undefined;
    try rig.start(.{ .way = way, .proxy = .{ .policy = loopback_policy, .max_payload = 65527 } });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var res = try rig.openRaw(peer.port);
    defer res.deinit();
    var up = res.upgraded().?;
    const w = up.writer();
    const zeros = try gpa.alloc(u8, 65529);
    defer gpa.free(zeros);
    @memset(zeros, 0);
    var buf: [64]u8 = undefined;
    var from: u16 = 0;

    // 1 + 65527 octets: a UDP payload, which the proxy hands to its socket. The loopback's MTU of 65536 has no
    // room for it behind the headers of IPv4 and UDP, so the socket drops it; the one behind it arrives.
    try w.writeAll("\x00\x80\x00\xff\xf8");
    try w.writeAll(zeros[0..65528]);
    try w.writeAll("\x00\x03\x00hi");
    try up.flush();
    try testing.expectEqualStrings("hi", try peer.receive(&buf, &from));
    try rig.settles("dropped_to_target", 1);
    try rig.settles("to_target", 1);
    try testing.expectEqual(1, rig.proxy.stats().open);

    // 1 + 65528: read whole as well, and then it is a payload longer than UDP has.
    try w.writeAll("\x00\x80\x00\xff\xf9");
    try w.writeAll(zeros[0..65529]);
    try up.flush();
    try rig.expectOver(&up, 1, error.PayloadTooLong);
    try testing.expectEqual(1, rig.proxy.stats().dropped_to_target);
    try testing.expectEqual(1, rig.proxy.stats().to_target);
}

test "a stream that ends inside a capsule ends the tunnel, and a client that leaves without a word too" {
    for (Way.all) |way| {
        var rig: Rig = undefined;
        try rig.start(.{ .way = way });
        defer rig.stop();
        errdefer way.told();
        const peer: Peer = try .init();
        defer peer.deinit();
        {
            var res = try rig.openRaw(peer.port);
            defer res.deinit();
            var up = res.upgraded().?;
            // Five octets are promised and three come.
            try up.writer().writeAll("\x00\x05\x00ab");
            _ = up.finish(10_000);
            try rig.settles("open", 0);
            try testing.expectEqual(@as(?anyerror, if (way.held) null else error.Truncated), try rig.served(1));
        }
        try testing.expect(!peer.waits(20));
        {
            var t = try rig.open("127.0.0.1", peer.port, .{});
            _ = try exchange(&t, &peer);
            try testing.expectEqual(1, rig.proxy.stats().open);
            t.deinit();
            try rig.settles("open", 0);
            // A tunnel that ended is no error, whoever ended it.
            try testing.expectEqual(@as(?anyerror, null), try rig.served(2));
        }
        try testing.expectEqual(2, rig.proxy.stats().opened);
        try testing.expectEqual(0, rig.proxy.stats().ended_idle + rig.proxy.stats().ended_by_target);
    }
}

test "over HTTP/1.1 a client that takes nothing does not hold its tunnel: a write that stands is given up" {
    var rig: Rig = undefined;
    try rig.start(.{ .way = .{ .over = .h1 }, .proxy = .{ .policy = loopback_policy, .stall_ms = 200 } });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var url_buf: [128]u8 = undefined;
    const url = try std.mem.print(&url_buf, "{s}/.well-known/masque/udp/127.0.0.1/{d}/", .{ rig.template.origin(), peer.port });
    var res = try rig.client.request(.get, url, .{ .upgrade = .{ .protocol = root.token } });
    defer res.deinit();
    try testing.expectEqual(101, res.status);
    var up = res.upgraded().?;
    // One payload out, so that the target knows the tunnel's port. From then on the client reads nothing.
    try up.writer().writeAll("\x00\x03\x00hi");
    try up.flush();
    var buf: [64]u8 = undefined;
    var from: u16 = 0;
    _ = try peer.receive(&buf, &from);
    // The target sends until the connection to the client is full and a write to it stands.
    const io = rig.threaded.io();
    const began = Io.Clock.awake.now(io);
    while (rig.proxy.stats().open != 0) {
        if (rig.elapsedMs(began) > 15_000) return error.TunnelHeld;
        for (0..64) |_| peer.sendTo(from, long[0..1400]) catch {};
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    const s = rig.proxy.stats();
    try testing.expectEqual(1, s.ended_stalled);
    try testing.expectEqual(0, s.ended_idle + s.ended_by_target);
    // What the connection had room for was written before the write stood.
    try testing.expect(s.to_client > 0);
}

test "over HTTP/1.1 under TLS the tunnel carries both ways, and a write to a client that takes nothing holds no read" {
    var rig: Rig = undefined;
    // No bound of the proxy's own: the write to the client stands for as long as the test lasts.
    try rig.start(.{ .way = .{ .over = .h1s }, .proxy = .{ .policy = loopback_policy, .stall_ms = 0 } });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var url_buf: [128]u8 = undefined;
    const url = try std.mem.print(&url_buf, "{s}/.well-known/masque/udp/127.0.0.1/{d}/", .{ rig.template.origin(), peer.port });
    var res = try rig.client.request(.get, url, .{ .upgrade = .{ .protocol = root.token } });
    defer res.deinit();
    try testing.expectEqual(101, res.status);
    var up = res.upgraded().?;
    try up.writer().writeAll("\x00\x03\x00hi");
    try up.flush();
    var buf: [64]u8 = undefined;
    var from: u16 = 0;
    try testing.expectEqualStrings("hi", try peer.receive(&buf, &from));
    try peer.sendTo(from, "back");
    try testing.expectEqualStrings("\x00\x05\x00back", try up.reader().take(7));
    // From here the client reads nothing, and the target sends until a write to the client stands: payloads keep
    // coming, and for half a second none more is counted as carried.
    const io = rig.threaded.io();
    const began = Io.Clock.awake.now(io);
    var carried = rig.proxy.stats().to_client;
    var grew = began;
    while (rig.elapsedMs(grew) < 500) {
        if (rig.elapsedMs(began) > 15_000) return error.NeverStood;
        for (0..64) |_| peer.sendTo(from, long[0..1400]) catch {};
        try io.sleep(.fromMilliseconds(1), .awake);
        const now = rig.proxy.stats().to_client;
        if (now != carried) {
            carried = now;
            grew = Io.Clock.awake.now(io);
        }
    }
    try testing.expect(carried > 1);
    try testing.expectEqual(1, rig.proxy.stats().open);
    // The other direction is read all the same: the socket's thread and the handler share the connection.
    try up.writer().writeAll("\x00\x05\x00late");
    try up.flush();
    try testing.expectEqualStrings("late", try peer.receive(&buf, &from));
    // Counted behind the send, on the handler's thread: the target may have it first.
    try rig.settles("to_target", 2);
}

test "over HTTP/3 a client that takes nothing of its capsules is ended by the server's bound for an answer nobody takes" {
    var rig: Rig = undefined;
    try rig.start(.{ .client_datagrams = false, .write_timeout = 300 * std.time.ns_per_ms });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var url_buf: [128]u8 = undefined;
    const url = try std.mem.print(&url_buf, "{s}/.well-known/masque/udp/127.0.0.1/{d}/", .{ rig.template.origin(), peer.port });
    var res = try rig.client.request(.get, url, .{ .upgrade = .{ .protocol = root.token } });
    defer res.deinit();
    try testing.expectEqual(200, res.status);
    var up = res.upgraded().?;
    try up.writer().writeAll("\x00\x03\x00hi");
    try up.flush();
    var buf: [64]u8 = undefined;
    var from: u16 = 0;
    _ = try peer.receive(&buf, &from);
    // The target sends until the stream has no credit left and a write to it stands.
    const io = rig.threaded.io();
    const began = Io.Clock.awake.now(io);
    while (rig.proxy.stats().open != 0) {
        if (rig.elapsedMs(began) > 15_000) return error.TunnelHeld;
        for (0..64) |_| peer.sendTo(from, long[0..1400]) catch {};
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expect(rig.proxy.stats().to_client > 0);
}

test "a request for a tunnel that says it has content is malformed, whichever field says so" {
    var rig: Rig = undefined;
    try rig.start(.{ .way = .{ .over = .h1 } });
    defer rig.stop();
    const port = rig.server1.boundAddress().getPort();
    const head = "GET /.well-known/masque/udp/127.0.0.1/53/ HTTP/1.1\r\nHost: proxy.test\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\n";
    try testing.expectEqual(400, try peers.rawStatus(port, head ++ "Content-Length: 0\r\n\r\n"));
    try testing.expectEqual(400, try peers.rawStatus(port, head ++ "Content-Type: application/octet-stream\r\n\r\n"));
    try testing.expectEqual(400, try peers.rawStatus(port, head ++ "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"));
    try testing.expectEqual(3, rig.proxy.stats().refused);
    try testing.expectEqual(0, rig.proxy.stats().opened);
    // Without them the same request is a tunnel, which ends with the connection.
    try testing.expectEqual(101, try peers.rawStatus(port, head ++ "\r\n"));
    try rig.settles("opened", 1);
    try rig.settles("open", 0);
    // And it is a GET of HTTP/1.1 that says `Connection: Upgrade`: nothing else is asked about its target.
    const rest = " /.well-known/masque/udp/127.0.0.1/53/ HTTP/1.1\r\nHost: proxy.test\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\n\r\n";
    try testing.expectEqual(400, try peers.rawStatus(port, "POST" ++ rest));
    try testing.expectEqual(400, try peers.rawStatus(port, "GET /.well-known/masque/udp/127.0.0.1/53/ HTTP/1.1\r\nHost: proxy.test\r\nConnection: keep-alive\r\nUpgrade: connect-udp\r\n\r\n"));
    try testing.expectEqual(400, try peers.rawStatus(port, "GET /.well-known/masque/udp/127.0.0.1/53/ HTTP/1.0\r\nHost: proxy.test\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\n\r\n"));
    try testing.expectEqual(6, rig.proxy.stats().refused);
    try testing.expectEqual(1, rig.proxy.stats().opened);
}

test "the client takes a 101 only when it switches to connect-udp, and never an answer that says it has content" {
    const io = testing.io;
    const ok = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\n";
    const cases = [_]struct { answer: []const u8, opens: bool }{
        .{ .answer = ok ++ "\r\n", .opens = true },
        // Tokens are compared without their case, and `Connection` is a list.
        .{ .answer = "HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, UPGRADE\r\nUpgrade: Connect-UDP\r\n\r\n", .opens = true },
        .{ .answer = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", .opens = false },
        .{ .answer = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp, websocket\r\n\r\n", .opens = false },
        .{ .answer = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n", .opens = false },
        .{ .answer = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: connect-udp\r\n\r\n", .opens = false },
        .{ .answer = "HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive\r\nUpgrade: connect-udp\r\n\r\n", .opens = false },
        .{ .answer = ok ++ "Content-Length: 0\r\n\r\n", .opens = false },
        .{ .answer = ok ++ "Content-Type: text/plain\r\n\r\n", .opens = false },
        .{ .answer = ok ++ "Transfer-Encoding: chunked\r\n\r\n", .opens = false },
    };
    const to: root.Target = try .parse("192.0.2.6", "443");
    for (cases) |c| {
        errdefer std.debug.print("  answer: {s}\n", .{c.answer});
        var canned: peers.Canned = undefined;
        try canned.start(c.answer, false);
        defer canned.stop();
        var client: http.Client = .init(io, gpa, .{});
        defer client.deinit();
        var template_buf: [128]u8 = undefined;
        const template: root.Template = try .parse(try std.mem.print(&template_buf, "http://127.0.0.1:{d}{s}", .{ canned.port, root.default_path }));
        var status: u16 = 0;
        if (root.connect(&client, template, to, .{ .status = &status })) |tunnel| {
            var t = tunnel;
            defer t.deinit();
            try testing.expect(c.opens);
        } else |err| {
            try testing.expect(!c.opens);
            try testing.expectEqual(error.MalformedResponse, err);
        }
        try testing.expectEqual(101, status);
    }
}

test "the client's reading of capsules: what does not fit its buffer is told by its Context ID, and a stream cut inside one is malformed" {
    const io = testing.io;
    const head = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\n\r\n";
    const Step = union(enum) { payload: []const u8, fails: root.client.ReceiveError, ended };
    const cases = [_]struct { capsules: []const u8, steps: []const Step }{
        // A payload that fits. Then what is dropped without a word though it fits: a datagram of Context ID 5, one
        // without any Context ID, a capsule of a type nobody knows whose value looks like a payload; and such a
        // capsule that does not fit. Then a payload that fills the buffer to its last octet.
        // Then one of Context ID 5 and a capsule of a type nobody knows, both too long for the buffer and both
        // skipped without a word; a UDP payload too long for it, which is lost and said so; the next one; and the
        // first octets of a payload longer than UDP has.
        .{
            .capsules = "\x00\x05\x00back" ++ "\x00\x03\x05xy" ++ "\x00\x00" ++ "\x17\x03\x00ab" ++ "\x17\x0c\x00elevenchars" ++
                "\x00\x08\x00sevench" ++
                "\x00\x0c\x05elevenchars" ++ "\x17\x0csome capsule" ++ "\x00\x0c\x00elevenchars" ++
                "\x00\x03\x00ok" ++ "\x00\x80\x00\xff\xf9\x00\x00\x00\x00\x00\x00\x00\x00",
            .steps = &.{
                .{ .payload = "back" },        .{ .payload = "sevench" }, .{ .fails = error.BufferTooSmall }, .{ .payload = "ok" },
                .{ .fails = error.Malformed },
            },
        },
        // The stream ends where a capsule does: the tunnel's end.
        .{ .capsules = "\x00\x03\x00ok", .steps = &.{ .{ .payload = "ok" }, .ended } },
        // Inside a value that fits, inside one that does not, and inside a capsule's own length.
        .{ .capsules = "\x00\x05\x00ab", .steps = &.{.{ .fails = error.Malformed }} },
        .{ .capsules = "\x00\x0c\x00ab", .steps = &.{.{ .fails = error.Malformed }} },
        .{ .capsules = "\x00\x0c\x00elevenchar", .steps = &.{.{ .fails = error.Malformed }} },
        .{ .capsules = "\x00\x80", .steps = &.{.{ .fails = error.Malformed }} },
    };
    const to: root.Target = try .parse("192.0.2.6", "443");
    for (cases, 0..) |c, n| {
        errdefer std.debug.print("  case {d}\n", .{n});
        var answer_buf: [256]u8 = undefined;
        var canned: peers.Canned = undefined;
        try canned.start(try std.mem.print(&answer_buf, "{s}{s}", .{ head, c.capsules }), true);
        defer canned.stop();
        var client: http.Client = .init(io, gpa, .{});
        defer client.deinit();
        var template_buf: [128]u8 = undefined;
        const template: root.Template = try .parse(try std.mem.print(&template_buf, "http://127.0.0.1:{d}{s}", .{ canned.port, root.default_path }));
        var t = try root.connect(&client, template, to, .{});
        defer t.deinit();
        // Room for a Context ID in eight octets, and no payload behind it; in one octet, seven.
        var buf: [8]u8 = undefined;
        for (c.steps) |step| switch (step) {
            .payload => |want| try testing.expectEqualStrings(want, (try t.receive(&buf)).?),
            .fails => |want| try testing.expectError(want, t.receive(&buf)),
            .ended => try testing.expectEqual(null, try t.receive(&buf)),
        };
    }
}

test "a client that goes away under a write is not one that took nothing: its tunnel is not counted as stalled" {
    // Without a bound for a write, and with one that no write of this test reaches.
    for ([_]u32{ 0, 10_000 }) |stall_ms| {
        errdefer std.debug.print("  stall_ms {d}\n", .{stall_ms});
        var rig: Rig = undefined;
        try rig.start(.{ .way = .{ .over = .h1 }, .proxy = .{ .policy = loopback_policy, .stall_ms = stall_ms } });
        defer rig.stop();
        const peer: Peer = try .init();
        defer peer.deinit();
        var url_buf: [128]u8 = undefined;
        const url = try std.mem.print(&url_buf, "{s}/.well-known/masque/udp/127.0.0.1/{d}/", .{ rig.template.origin(), peer.port });
        var res = try rig.client.request(.get, url, .{ .upgrade = .{ .protocol = root.token } });
        var there = true;
        defer if (there) res.deinit();
        var up = res.upgraded().?;
        try up.writer().writeAll("\x00\x03\x00hi");
        try up.flush();
        var buf: [64]u8 = undefined;
        var from: u16 = 0;
        _ = try peer.receive(&buf, &from);
        // The target sends and the client reads nothing, so a write to it stands; then the client closes.
        const io = rig.threaded.io();
        const began = Io.Clock.awake.now(io);
        while (rig.proxy.stats().open != 0) {
            if (rig.elapsedMs(began) > 15_000) return error.TunnelHeld;
            if (there and rig.elapsedMs(began) >= 150) {
                res.deinit();
                there = false;
            }
            for (0..64) |_| peer.sendTo(from, long[0..1400]) catch {};
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        const s = rig.proxy.stats();
        try testing.expectEqual(0, s.ended_stalled);
        try testing.expectEqual(0, s.ended_idle + s.ended_by_target);
        try testing.expect(s.to_client > 0);
        try testing.expectEqual(@as(?anyerror, null), try rig.served(1));
    }
}

test "the client follows no redirect: a 302 is the proxy's refusal, with its status" {
    const io = testing.io;
    var canned: peers.Canned = undefined;
    try canned.start("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\n\r\n", false);
    defer canned.stop();
    var client: http.Client = .init(io, gpa, .{});
    defer client.deinit();
    var template_buf: [128]u8 = undefined;
    const template: root.Template = try .parse(try std.mem.print(&template_buf, "http://127.0.0.1:{d}{s}", .{ canned.port, root.default_path }));
    var status: u16 = 0;
    try testing.expectError(error.UnexpectedStatus, root.connect(&client, template, try .parse("192.0.2.6", "443"), .{ .status = &status }));
    try testing.expectEqual(302, status);
}

test "the client is told of a payload longer than UDP has whether or not its buffer holds it, and gives nothing behind it" {
    const io = testing.io;
    const head = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\n\r\n";
    // One capsule of 1 + 65528 octets, whole, and a payload behind it.
    const first = "\x00\x80\x00\xff\xf9";
    const behind = "\x00\x03\x00ok";
    const answer = try gpa.alloc(u8, head.len + first.len + 65529 + behind.len);
    defer gpa.free(answer);
    @memset(answer, 0);
    @memcpy(answer[0..head.len], head);
    @memcpy(answer[head.len..][0..first.len], first);
    @memcpy(answer[answer.len - behind.len ..], behind);
    const room = try gpa.alloc(u8, 70_000);
    defer gpa.free(room);
    for ([_]usize{ 8, room.len }) |len| {
        errdefer std.debug.print("  a buffer of {d}\n", .{len});
        var canned: peers.Canned = undefined;
        try canned.start(answer, true);
        defer canned.stop();
        var client: http.Client = .init(io, gpa, .{});
        defer client.deinit();
        var template_buf: [128]u8 = undefined;
        const template: root.Template = try .parse(try std.mem.print(&template_buf, "http://127.0.0.1:{d}{s}", .{ canned.port, root.default_path }));
        var t = try root.connect(&client, template, try .parse("192.0.2.6", "443"), .{});
        defer t.deinit();
        try testing.expectError(error.Malformed, t.receive(room[0..len]));
    }
}

test "the tunnels of a proxy are bounded: one more is refused until one ends" {
    if (comptime !http.Server.tls_enabled) return error.SkipZigTest;
    for ([_]Way{ .{}, .{ .over = .h2, .held = true } }) |way| {
        errdefer way.told();
        try tunnelsAreBounded(way);
    }
}

fn tunnelsAreBounded(way: Way) !void {
    var rig: Rig = undefined;
    try rig.start(.{ .way = way, .proxy = .{ .policy = loopback_policy, .max_tunnels = 2 } });
    defer rig.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var first = try rig.open("127.0.0.1", peer.port, .{});
    defer first.deinit();
    var second = try rig.open("127.0.0.1", peer.port, .{});
    defer second.deinit();
    try testing.expectEqual(2, rig.proxy.stats().open);
    const a = try rig.ask("/.well-known/masque/udp/127.0.0.1/53/", root.token);
    try testing.expectEqual(503, a.status);
    try testing.expectEqualStrings("connectudp; error=connection_limit_reached", a.proxyStatus());
    // The refusal took no place.
    try testing.expectEqual(2, rig.proxy.stats().open);
    // Each has a socket of its own.
    const port_first = try exchange(&first, &peer);
    const port_second = try exchange(&second, &peer);
    try testing.expect(port_first != port_second);
    try testing.expect(first.finish(10_000));
    try rig.settles("open", 1);
    var third = try rig.open("127.0.0.1", peer.port, .{});
    defer third.deinit();
    _ = try exchange(&third, &peer);
    try testing.expectEqual(3, rig.proxy.stats().opened);
    try testing.expectEqual(1, rig.proxy.stats().refused);
}

test "options that cannot be are refused, and so is a client's template without an origin or too many fields" {
    const io = testing.io;
    try testing.expectError(error.InvalidTemplate, root.Proxy.init(gpa, io, .{ .template = "/udp/{target_host}/" }));
    try testing.expectError(error.InvalidTemplate, root.Proxy.init(gpa, io, .{ .template = "ftp://p.example/{target_host}/{target_port}" }));
    // One a client may be given, and no proxy can read a request from.
    try testing.expectError(error.InvalidTemplate, root.Proxy.init(gpa, io, .{ .template = "/udp/{target_host}{target_port}" }));
    try testing.expectError(error.InvalidTemplate, root.Proxy.init(gpa, io, .{ .template = "https://p.example/udp/{target_host}x/{target_port}" }));
    try testing.expectError(error.InvalidOptions, root.Proxy.init(gpa, io, .{ .max_tunnels = 0 }));
    try testing.expectError(error.InvalidOptions, root.Proxy.init(gpa, io, .{ .max_payload = 0 }));
    try testing.expectError(error.InvalidOptions, root.Proxy.init(gpa, io, .{ .max_payload = 65528 }));
    try testing.expectError(error.InvalidOptions, root.Proxy.init(gpa, io, .{ .name = "two words" }));
    try testing.expectError(error.InvalidOptions, root.Proxy.init(gpa, io, .{ .name = "" }));
    // A token of HTTP that no item of a structured field can be: it begins with a digit, or a sign.
    try testing.expectError(error.InvalidOptions, root.Proxy.init(gpa, io, .{ .name = "7up" }));
    try testing.expectError(error.InvalidOptions, root.Proxy.init(gpa, io, .{ .name = "-edge" }));
    _ = try root.Proxy.init(gpa, io, .{ .name = "*" });
    _ = try root.Proxy.init(gpa, io, .{ .name = "Z9" });
    const name: [65]u8 = @splat('n');
    try testing.expectError(error.InvalidOptions, root.Proxy.init(gpa, io, .{ .name = &name }));
    // The edges that are allowed, and a template with its origin, of which the path is kept.
    const p: root.Proxy = try .init(gpa, io, .{
        .template = "https://p.example/masque{?target_host,target_port}",
        .max_tunnels = 1,
        .max_payload = 65527,
        .name = name[0..64],
    });
    try testing.expectEqualStrings("/masque{?target_host,target_port}", p.template.text[p.template.path_at..]);
    const s = p.stats();
    try testing.expectEqual(0, s.open + s.opened + s.refused + s.to_target + s.to_client + s.dropped_to_target + s.dropped_to_client + s.ended_idle + s.ended_by_target + s.ended_stalled);

    var client: http.Client = .init(io, gpa, .{});
    defer client.deinit();
    const to: root.Target = try .parse("192.0.2.6", "443");
    try testing.expectError(error.InvalidTemplate, root.connect(&client, try .parsePath(root.default_path), to, .{}));
    const fields: [17]http.Header = @splat(.{ .name = "X-A", .value = "b" });
    const template: root.Template = try .parse("http://127.0.0.1:1" ++ root.default_path);
    try testing.expectError(error.InvalidHeader, root.connect(&client, template, to, .{ .headers = &fields }));
}
