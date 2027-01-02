// SPDX-License-Identifier: MIT

//! Tunnels from `connect` to `Proxy.serve` over the loopback: through `http3.Server` and `http3.Client`, and through
//! `http.Server` over HTTP/1.1 and HTTP/2. The proxy's device is one end of a pair of sockets, and the test plays the network
//! at the other: what the proxy forwards is read there, and what is written there the proxy takes as come for its
//! clients.

const std = @import("std");
const Io = std.Io;
const linux = std.os.linux;
const testing = std.testing;
const http = @import("http");
const http3 = @import("http3");
const netaddr = @import("netaddr");
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");
const root = @import("root.zig");
const make = @import("packets_test.zig");
const peers = @import("peer_test.zig");
const stream = http3.capsule;
const capsule = root.capsule;

const gpa = testing.allocator;

pub fn p(comptime text: []const u8) netaddr.Prefix {
    return comptime netaddr.parsePrefix(text).?;
}

pub fn ip6(comptime text: []const u8) [16]u8 {
    return comptime netaddr.parseIp6(text).?;
}

/// What the proxy of most tests here routes to: a network of every protocol, one of UDP alone, and one of IPv6.
pub const routes = [_]root.Route{ .of(p("192.0.2.0/24"), 0), .of(p("198.51.100.0/24"), 17), .of(p("2001:db8::/32"), 0) };

/// The first tunnel of a proxy has these, by its place in the pools.
pub const client4 = [4]u8{ 10, 9, 0, 2 };
pub const client6 = ip6("fd00:9::2");
pub const host4 = [4]u8{ 192, 0, 2, 7 };
pub const host6 = ip6("2001:db8::7");
pub const path = "/.well-known/masque/ip/*/*/";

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

/// A proxy behind a server, a client that asks it, and the network behind the proxy.
pub const Rig = struct {
    /// The options of a proxy here, but for what a test changes.
    pub const defaults: root.proxy.Options = .{ .pool4 = p("10.9.0.0/24"), .pool6 = p("fd00:9::/64"), .routes = &routes };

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
    /// The proxy's device, and its other end.
    wire: [2]linux.fd_t,
    net: root.Device,
    /// `Serve.addresses` and `Serve.routes` of every request, when a test sets them.
    give: ?[]const netaddr.Prefix,
    give_routes: ?[]const root.Route,
    /// What the last request carried.
    authorization: [32]u8,
    authorization_len: usize,
    said_capsules: bool,
    /// The QUIC datagrams of the last request, for a test that plays a proxy which sends something else there.
    handle: ?http3.Datagrams,
    /// How many requests `Proxy.serve` has come back from, and with which error the last one did (0: with none).
    returned: std.atomic.Value(u32),
    failure: std.atomic.Value(u16),

    const How = struct {
        /// `h1s`: HTTP/1.1 under TLS, as `h2` is.
        over: enum { h3, h1, h1s, h2 } = .h3,
        /// Of one HTTP/2 connection at once.
        max_handlers: u32 = 4,
        server_datagrams: bool = true,
        client_datagrams: bool = true,
        /// `http3.Server`: for how long a client may take nothing of an answer, in nanoseconds.
        write_timeout: ?u64 = null,
        /// False: the proxy is never given its device.
        device: bool = true,
        proxy: root.proxy.Options = defaults,
    };

    fn start(rig: *Rig, how: How) !void {
        rig.how = how;
        rig.give = null;
        rig.give_routes = null;
        rig.authorization_len = 0;
        rig.said_capsules = false;
        rig.handle = null;
        rig.returned = .init(0);
        rig.failure = .init(0);
        rig.threaded = .init(gpa, .{});
        errdefer rig.threaded.deinit();
        const io = rig.threaded.io();
        rig.handlers = .{ .io = io };
        rig.wire = try root.device.pair();
        errdefer for (rig.wire) |fd| {
            _ = linux.close(fd);
        };
        rig.net = try .init(rig.wire[1]);
        rig.proxy = try .init(gpa, io, how.proxy);
        errdefer rig.proxy.deinit();
        if (how.device) try rig.proxy.start(try .init(rig.wire[0]));
        if (how.over != .h1) {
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
        errdefer if (how.over != .h1) rig.pair.deinit(gpa);
        if (how.over != .h3) {
            rig.server1 = http.Server.init(io, gpa, .{
                .handler = handler,
                .context = rig,
                // Without TLS in the build `TlsOptions` is void, so that arm must not be analysed.
                .tls = if (comptime !http.Server.tls_enabled) null else if (how.over != .h1) .{ .config = &rig.tls } else null,
                .h2_connect_protocols = &.{ root.token, "websocket" },
                .h2_dispatcher = .{ .ctx = &rig.handlers, .spawn = Handlers.spawn, .max_concurrent_handlers = how.max_handlers },
            });
            errdefer rig.server1.deinit();
            rig.server1.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
            // Without HTTP/2 the server's "http/1.1" is what the two agree on.
            rig.client = http.Client.init(io, gpa, .{
                .tls = .{ .verify = .insecure_no_verify },
                .http2 = if (how.over == .h2) .alpn() else null,
            });
            errdefer rig.client.deinit();
            rig.thread1 = try std.Thread.spawn(.{}, serve1, .{&rig.server1});
            return rig.names(if (how.over != .h1) "https" else "http", rig.server1.boundAddress().getPort());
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
        if (rig.how.over == .h3) {
            rig.client3.deinit();
            rig.server3.deinit();
        } else {
            rig.server1.shutdown();
            rig.thread1.join();
            rig.server1.deinit();
            rig.handlers.group.await(rig.handlers.io) catch {};
        }
        if (rig.how.over != .h1) rig.pair.deinit(gpa);
        rig.proxy.deinit();
        for (rig.wire) |fd| {
            if (fd >= 0) _ = linux.close(fd);
        }
        rig.threaded.deinit();
    }

    /// Waits until the proxy has found its device gone.
    fn gone(rig: *Rig) !void {
        const io = rig.threaded.io();
        const began = Io.Clock.awake.now(io);
        while (!rig.proxy.stats().device_gone) {
            if (rig.elapsedMs(began) > 10_000) return error.NeverNoticed;
            try io.sleep(.fromMilliseconds(2), .awake);
        }
    }

    fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        const rig: *Rig = @ptrCast(@alignCast(req.context.?));
        const authorization = req.header("authorization") orelse "";
        rig.authorization_len = @min(authorization.len, rig.authorization.len);
        @memcpy(rig.authorization[0..rig.authorization_len], authorization[0..rig.authorization_len]);
        rig.said_capsules = if (req.header(stream.header_name)) |v| std.mem.eql(u8, v, "?1") else false;
        rig.handle = if (rig.how.over == .h3) rig.server3.datagrams(req) else null;
        const result = rig.proxy.serve(req, rw, .{
            .datagrams = rig.handle,
            .addresses = rig.give,
            .routes = rig.give_routes,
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

    /// The tunnel `n` of this rig is over, and that is what `Proxy.serve` said of it. Over HTTP/2 it had returned
    /// by then and says nothing: the client sees its stream reset.
    fn expectOver(rig: *Rig, t: *root.Tunnel, n: u32, failure: ?anyerror) !void {
        try rig.settles("open", 0);
        if (rig.how.over != .h2) return testing.expectEqual(failure, try rig.served(n));
        try testing.expectEqual(@as(?anyerror, null), try rig.served(n));
        if (failure != null) try testing.expectError(error.ReadFailed, t.up.reader().discardRemaining());
    }

    /// A tunnel limited to `to` through the rig's client.
    fn open(rig: *Rig, to: root.Scope, o: root.ConnectOptions) !root.Tunnel {
        var options = o;
        if (rig.how.over == .h3) options.http3 = &rig.client3;
        options.cleartext = rig.how.over == .h1;
        const t = try root.connect(&rig.client, rig.template, to, options);
        // No test waits for the stream without an end.
        t.up.setReadTimeout(10_000);
        return t;
    }

    const Answer = struct {
        status: u16,
        proxy_status_buf: [64]u8 = undefined,
        proxy_status_len: usize = 0,

        fn proxyStatus(a: *const Answer) []const u8 {
            return a.proxy_status_buf[0..a.proxy_status_len];
        }
    };

    /// One request for `at`, as an upgrade to `protocol` or as a plain GET, and how it was refused.
    fn ask(rig: *Rig, at: []const u8, protocol: ?[]const u8) !Answer {
        var url_buf: [256]u8 = undefined;
        const url = try std.mem.print(&url_buf, "{s}{s}", .{ rig.template.origin(), at });
        var res = try rig.client.request(.get, url, if (protocol) |name| .{ .upgrade = .{ .protocol = name } } else .{});
        defer res.deinit();
        var a: Answer = .{ .status = res.status };
        if (res.header("proxy-status")) |v| {
            a.proxy_status_len = v.len;
            @memcpy(a.proxy_status_buf[0..v.len], v);
        }
        try testing.expectEqual(null, res.header(stream.header_name));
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

    /// The next packet the proxy forwarded to the network.
    fn forwarded(rig: *Rig, buf: []u8) ![]u8 {
        return peers.hears(rig.net, buf);
    }

    /// A packet of the network for the proxy. Over HTTP/2 a client may know its addresses a moment before the
    /// handler is done with the tunnel, and what comes in that moment is dropped.
    fn arrives(rig: *Rig, ip: []const u8) !void {
        if (rig.how.over == .h2) {
            const s = rig.proxy.stats();
            _ = try rig.served(@intCast(s.opened + s.refused));
        }
        try testing.expectEqual(.sent, rig.net.write(ip));
    }

    /// Every count of a packet that was not carried, together.
    fn dropped(rig: *Rig) u64 {
        const s = rig.proxy.stats();
        return s.malformed + s.other_context + s.bad_source + s.bad_destination + s.no_tunnel + s.out_of_scope + s.too_long + s.no_room + s.no_hops;
    }
};

pub const long: [2000]u8 = @splat('x');

/// What a proxy says first, in its order: the addresses, then the routes.
pub fn greeted(t: *root.Tunnel) !void {
    var buf: [64]u8 = undefined;
    try testing.expect((try t.next(&buf)).? == .assigned);
    try testing.expect((try t.next(&buf)).? == .routes);
}

pub fn expectAssigned(got: []const root.Address, want: []const root.Address) !void {
    try testing.expectEqual(want.len, got.len);
    for (want, got) |w, g| {
        try testing.expectEqual(w.request_id, g.request_id);
        try testing.expectEqual(w.prefix.bits, g.prefix.bits);
        try testing.expect(w.prefix.addr.eql(g.prefix.addr));
    }
}

pub fn expectRoutes(got: []const root.Route, want: []const root.Route) !void {
    try testing.expectEqual(want.len, got.len);
    for (want, got) |w, g| {
        try testing.expect(w.range.from.eql(g.range.from));
        try testing.expect(w.range.to.eql(g.range.to));
        try testing.expectEqual(w.protocol, g.protocol);
    }
}

/// The next packet for the client, as `Tunnel.receive` gives it, but with an end to the wait: ten seconds, which
/// for a tunnel of capsules is the bound `Rig.open` put on the stream's reads.
pub fn take(t: *root.Tunnel, buf: []u8) ![]u8 {
    const d = t.datagrams orelse return (try t.receive(buf)) orelse error.TunnelEnded;
    const datagram = (try d.receiveBy(buf, 10_000)) orelse return error.TunnelEnded;
    const ip = root.client.unwrap(datagram) orelse return error.NotOfTheTunnel;
    return datagram[datagram.len - ip.len ..];
}

/// A packet each way through `t`, whatever carries it: a short one, one of a thousand octets, one of IPv6.
fn exchange(rig: *Rig, t: *root.Tunnel) !void {
    var out: [2100]u8 = undefined;
    var at_net: [2100]u8 = undefined;
    var at_client: [2100]u8 = undefined;
    for ([_]usize{ 4, 972 }) |n| {
        const sent = make.udp4(&out, client4, host4, 4000, 53, long[0..n]);
        try t.send(sent);
        try testing.expectEqualSlices(u8, sent, try rig.forwarded(&at_net));
        const back = make.udp4(&out, host4, client4, 53, 4000, long[0 .. n - 1]);
        try rig.arrives(back);
        try testing.expectEqualSlices(u8, back, (try t.receive(&at_client)).?);
    }
    const sent = make.ip6(&out, client6, host6, 17, &.{}, "to the sixth");
    try t.send(sent);
    try testing.expectEqualSlices(u8, sent, try rig.forwarded(&at_net));
    const back = make.ip6(&out, host6, client6, 17, &.{}, "and back");
    try rig.arrives(back);
    try testing.expectEqualSlices(u8, back, (try t.receive(&at_client)).?);
}

test "over HTTP/3 with datagrams on both sides a packet is a QUIC datagram each way, and the tunnel ends with the request" {
    var rig: Rig = undefined;
    try rig.start(.{});
    defer rig.stop();
    var status: u16 = 0;
    var t = try rig.open(.{}, .{
        .headers = &.{.{ .name = "Authorization", .value = "Basic dTpw" }},
        .status = &status,
    });
    defer t.deinit();
    try testing.expectEqual(200, status);
    try testing.expectEqual(.http3, t.res.proto());
    try testing.expectEqualStrings("?1", t.res.header(stream.header_name).?);
    try testing.expectEqualStrings("Basic dTpw", rig.authorization[0..rig.authorization_len]);
    try testing.expect(rig.said_capsules);
    try testing.expect(t.datagrams != null);
    // What the path takes, without the Context ID: more than a thousand, and less than an IP packet can have.
    const most = t.maxPacket();
    try testing.expect(most > 1000 and most < 65535);
    try testing.expectEqual(t.datagrams.?.maxSize().? - 1, most);
    // Nothing is known before the proxy said it.
    try testing.expectEqual(0, t.assigned().len + t.routes().len + t.requested().len);
    try greeted(&t);
    // One address of each pool: the first two of a pool are not given out.
    try expectAssigned(t.assigned(), &.{ .{ .prefix = p("10.9.0.2/32") }, .{ .prefix = p("fd00:9::2/128") } });
    try expectRoutes(t.routes(), &routes);
    try exchange(&rig, &t);
    try rig.settles("to_device", 3);
    try rig.settles("to_client", 3);
    var s = rig.proxy.stats();
    try testing.expectEqual(1, s.open);
    try testing.expectEqual(1, s.opened);
    try testing.expectEqual(0, s.refused);
    try testing.expect(!s.device_gone);

    try testing.expect(t.finish(10_000));
    try rig.settles("open", 0);
    // Nothing is sent through a tunnel that is over, and the caller is told which it is.
    var late: [64]u8 = undefined;
    try testing.expectError(error.Closed, t.send(make.udp4(&late, client4, host4, 4000, 53, "too late")));
    s = rig.proxy.stats();
    try testing.expectEqual(0, rig.dropped() + s.ended_idle + s.ended_stalled);
    try testing.expectEqual(1, rig.client3.stats().connections_opened);
    try testing.expectEqual(@as(?anyerror, null), try rig.served(1));
}

test "over HTTP/3 where a side has no datagrams the same packets go in capsules on the stream, and longer ones too" {
    for ([_][2]bool{ .{ false, true }, .{ true, false }, .{ false, false } }) |sides| {
        var rig: Rig = undefined;
        try rig.start(.{ .server_datagrams = sides[0], .client_datagrams = sides[1] });
        defer rig.stop();
        // After the start: a build without TLS skips there, and a skipped test says nothing.
        errdefer std.debug.print("  server {}, client {}\n", .{ sides[0], sides[1] });
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        try testing.expectEqual(null, t.datagrams);
        try testing.expectEqual(65535, t.maxPacket());
        try greeted(&t);
        try exchange(&rig, &t);
        // The longest the proxy carries, which no QUIC datagram of this path would take; and one octet more.
        var out: [2100]u8 = undefined;
        var got: [2100]u8 = undefined;
        const most = make.udp4(&out, client4, host4, 4000, 53, long[0..1472]);
        try testing.expectEqual(1500, most.len);
        try t.send(most);
        try testing.expectEqualSlices(u8, most, try rig.forwarded(&got));
        try t.send(make.udp4(&out, client4, host4, 4000, 53, long[0..1473]));
        try rig.settles("too_long", 1);
        const back = make.udp4(&out, host4, client4, 53, 4000, long[0..1472]);
        try rig.arrives(back);
        try testing.expectEqualSlices(u8, back, try take(&t, &got));
        try rig.arrives(make.udp4(&out, host4, client4, 53, 4000, long[0..1473]));
        try rig.settles("too_long", 2);
        // The longest packet there is goes out whole, and the proxy reads through it; one octet more is no packet.
        var longest: [65536]u8 = undefined;
        @memset(&longest, 0);
        try t.send(longest[0..65535]);
        try rig.settles("too_long", 3);
        try testing.expectError(error.TooLarge, t.send(&longest));
        try rig.settles("to_device", 4);
        try rig.settles("to_client", 4);
        try testing.expect(t.finish(10_000));
        try rig.settles("open", 0);
        try testing.expectEqual(3, rig.dropped());
    }
}

test "over HTTP/1.1 the request is an Upgrade, the answer a 101, and the packets go in capsules" {
    for (comptime built(&.{ .{ .over = .h1 }, .{ .over = .h1s } })) |how| {
        var rig: Rig = undefined;
        try rig.start(how);
        defer rig.stop();
        errdefer std.debug.print("  over {t}\n", .{how.over});
        var status: u16 = 0;
        // As many fields of its own as a request may have.
        const fields: [root.client.max_headers]http.Header = @splat(.{ .name = "X-A", .value = "b" });
        var t = try rig.open(.{}, .{ .status = &status, .headers = &fields });
        defer t.deinit();
        try testing.expectEqual(101, status);
        try testing.expectEqual(.http1_1, t.res.proto());
        try testing.expectEqualStrings("connect-ip", t.res.header("upgrade").?);
        try testing.expectEqualStrings("?1", t.res.header(stream.header_name).?);
        try testing.expect(rig.said_capsules);
        try testing.expectEqual(null, t.datagrams);
        try greeted(&t);
        try expectAssigned(t.assigned(), &.{ .{ .prefix = p("10.9.0.2/32") }, .{ .prefix = p("fd00:9::2/128") } });
        try expectRoutes(t.routes(), &routes);
        try exchange(&rig, &t);
        try rig.settles("to_device", 3);
        try rig.settles("to_client", 3);
        try testing.expect(t.finish(10_000));
        try rig.settles("open", 0);
        try testing.expectEqual(0, rig.dropped());
        try testing.expectEqual(@as(?anyerror, null), try rig.served(1));
    }
}

/// What carries a tunnel's packets: QUIC datagrams, capsules over HTTP/3, over HTTP/1.1 and over HTTP/2.
const carriers = built(&.{ .{}, .{ .client_datagrams = false }, .{ .over = .h1 }, .{ .over = .h2 } });

/// Those of `all` that this build has: with TLS left out of it (`-Dprofile=small`) HTTP/1.1 in the clear alone. A rig of
/// another one skips the whole test, and with it the ones behind it in the list.
fn built(comptime all: []const Rig.How) []const Rig.How {
    if (http.Server.tls_enabled) return all;
    comptime {
        var some: []const Rig.How = &.{};
        for (all) |how| {
            if (how.over == .h1) some = some ++ [_]Rig.How{how};
        }
        return some;
    }
}

fn carrierName(how: Rig.How) []const u8 {
    return if (how.over == .h2) "HTTP/2" else if (how.over != .h3) "HTTP/1.1" else if (how.client_datagrams) "HTTP/3, datagrams" else "HTTP/3, capsules";
}

/// An HTTP Datagram as it is, whatever its Context ID: as a QUIC datagram, or as a capsule.
fn sendRaw(t: *root.Tunnel, datagram: []const u8) !void {
    if (t.datagrams) |d| return d.send(datagram);
    try stream.writeDatagram(t.up.writer(), datagram);
    try t.up.flush();
}

test "what a client may not send is dropped and counted: another's source, a destination that is not routed, what is no packet" {
    for (carriers) |how| {
        var rig: Rig = undefined;
        try rig.start(how);
        defer rig.stop();
        errdefer std.debug.print("  over {s}\n", .{carrierName(how)});
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        try greeted(&t);
        var out: [256]u8 = undefined;
        var got: [256]u8 = undefined;
        // The address its neighbour in the pool would have, of either family.
        try t.send(make.udp4(&out, .{ 10, 9, 0, 3 }, host4, 4000, 53, "spoofed"));
        try rig.settles("bad_source", 1);
        try t.send(make.ip6(&out, ip6("fd00:9::3"), host6, 17, &.{}, "spoofed"));
        try rig.settles("bad_source", 2);
        // The networks beside the ones that are routed.
        try t.send(make.udp4(&out, client4, .{ 192, 0, 3, 7 }, 4000, 53, "beside"));
        try rig.settles("bad_destination", 1);
        try t.send(make.ip6(&out, client6, ip6("2001:db9::1"), 17, &.{}, "beside"));
        try rig.settles("bad_destination", 2);
        // 198.51.100.0/24 is routed for UDP: not for TCP; for UDP; and for ICMP, which every route carries.
        try t.send(make.ip4(&out, client4, .{ 198, 51, 100, 1 }, 6, "a segment"));
        try rig.settles("bad_destination", 3);
        const udp = make.udp4(&out, client4, .{ 198, 51, 100, 1 }, 4000, 53, "a datagram");
        try t.send(udp);
        try testing.expectEqualSlices(u8, udp, try rig.forwarded(&got));
        const echo = make.echo4(&out, client4, .{ 198, 51, 100, 1 }, 8, 1, 1, "ping");
        try t.send(echo);
        try testing.expectEqualSlices(u8, echo, try rig.forwarded(&got));
        // What is no packet: too short for the version it says; one octet less than it says; one more.
        try t.send("no packet");
        try rig.settles("malformed", 1);
        const whole = make.udp4(&out, client4, host4, 4000, 53, "whole");
        try t.send(whole[0 .. whole.len - 1]);
        try rig.settles("malformed", 2);
        var longer: [64]u8 = undefined;
        @memcpy(longer[0..whole.len], whole);
        longer[whole.len] = 0;
        try t.send(longer[0 .. whole.len + 1]);
        try rig.settles("malformed", 3);
        // A datagram of a Context ID nobody registered, and one that has no whole Context ID.
        longer[0] = 2;
        @memcpy(longer[1..][0..whole.len], whole);
        try sendRaw(&t, longer[0 .. 1 + whole.len]);
        try rig.settles("other_context", 1);
        try sendRaw(&t, &.{0x40});
        try rig.settles("malformed", 4);
        try testing.expect(peers.silent(rig.net, 20));
        try testing.expectEqual(2, rig.proxy.stats().to_device);

        // From the network: for an address no tunnel has, and what is no packet.
        try rig.arrives(make.udp4(&out, host4, .{ 10, 9, 0, 3 }, 53, 4000, "for nobody"));
        try rig.settles("no_tunnel", 1);
        try rig.arrives(make.ip6(&out, host6, ip6("fd00:9::3"), 17, &.{}, "for nobody"));
        try rig.settles("no_tunnel", 2);
        try rig.arrives("\x45 and no more");
        try rig.settles("malformed", 5);
        // The tunnel carries as before.
        const back = make.udp4(&out, host4, client4, 53, 4000, "for the client");
        try rig.arrives(back);
        try testing.expectEqualSlices(u8, back, try take(&t, &got));
        try rig.settles("to_client", 1);
        try testing.expectEqual(1, rig.proxy.stats().open);
        try testing.expectEqual(13, rig.dropped());
    }
}

test "link-local, multicast and broadcast destinations are never forwarded, whatever the routes say" {
    var rig: Rig = undefined;
    try rig.start(.{});
    defer rig.stop();
    rig.give_routes = &.{ .all4, .all6 };
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    try greeted(&t);
    try expectRoutes(t.routes(), &.{ .all4, .all6 });
    var out: [128]u8 = undefined;
    var got: [128]u8 = undefined;
    var n: u64 = 0;
    for ([_][4]u8{ .{ 224, 0, 0, 1 }, .{ 169, 254, 1, 1 }, .{ 255, 255, 255, 255 }, .{ 239, 255, 255, 250 } }) |to| {
        try t.send(make.udp4(&out, client4, to, 4000, 53, "on the link"));
        n += 1;
        try rig.settles("bad_destination", n);
    }
    for ([_][16]u8{ ip6("ff02::1"), ip6("fe80::1"), ip6("ff0e::1") }) |to| {
        try t.send(make.ip6(&out, client6, to, 17, &.{}, "on the link"));
        n += 1;
        try rig.settles("bad_destination", n);
    }
    // Everything else is routed.
    const far = make.udp4(&out, client4, .{ 8, 8, 8, 8 }, 4000, 53, "far");
    try t.send(far);
    try testing.expectEqualSlices(u8, far, try rig.forwarded(&got));
    const far6 = make.ip6(&out, client6, ip6("2606:4700::1111"), 17, &.{}, "far");
    try t.send(far6);
    try testing.expectEqualSlices(u8, far6, try rig.forwarded(&got));
}

test "a request for one target and one protocol limits its tunnel to them both ways, and ICMP passes the limit on protocols" {
    var rig: Rig = undefined;
    try rig.start(.{});
    defer rig.stop();
    var t = try rig.open(try .parse("192.0.2.0/24", "17"), .{});
    defer t.deinit();
    try greeted(&t);
    // The routes are the proxy's, whatever was asked for.
    try expectRoutes(t.routes(), &routes);
    var out: [128]u8 = undefined;
    var got: [128]u8 = undefined;
    const udp = make.udp4(&out, client4, host4, 4000, 53, "asked for");
    try t.send(udp);
    try testing.expectEqualSlices(u8, udp, try rig.forwarded(&got));
    const echo = make.echo4(&out, client4, host4, 8, 1, 1, "ping");
    try t.send(echo);
    try testing.expectEqualSlices(u8, echo, try rig.forwarded(&got));
    // Routed, and not asked for: another network, another protocol, and ICMP to another network.
    try t.send(make.udp4(&out, client4, .{ 198, 51, 100, 1 }, 4000, 53, "routed"));
    try rig.settles("bad_destination", 1);
    try t.send(make.ip4(&out, client4, host4, 6, "a segment"));
    try rig.settles("bad_destination", 2);
    try t.send(make.echo4(&out, client4, .{ 198, 51, 100, 1 }, 8, 1, 2, "ping"));
    try rig.settles("bad_destination", 3);
    try t.send(make.ip6(&out, client6, host6, 17, &.{}, "the other family"));
    try rig.settles("bad_destination", 4);

    // From the network: what comes from the target by the protocol; not from elsewhere, not by another protocol.
    const back = make.udp4(&out, host4, client4, 53, 4000, "from the target");
    try rig.arrives(back);
    try testing.expectEqualSlices(u8, back, try take(&t, &got));
    try rig.arrives(make.udp4(&out, .{ 198, 51, 100, 9 }, client4, 53, 4000, "from elsewhere"));
    try rig.settles("out_of_scope", 1);
    try rig.arrives(make.ip4(&out, host4, client4, 6, "a segment"));
    try rig.settles("out_of_scope", 2);
    // ICMP comes from wherever a router stands.
    const unreachable4 = make.echo4(&out, .{ 203, 0, 113, 1 }, client4, 3, 0, 0, "unreachable");
    try rig.arrives(unreachable4);
    try testing.expectEqualSlices(u8, unreachable4, try take(&t, &got));
    try testing.expectEqual(2, rig.proxy.stats().to_device);
    try rig.settles("to_client", 2);
}

test "each tunnel has its own address: what comes for one goes to it alone, none sends as another, and a place that is free is given again" {
    for (comptime built(&.{ .{}, .{ .over = .h1 }, .{ .over = .h2 } })) |how| {
        var rig: Rig = undefined;
        try rig.start(how);
        defer rig.stop();
        errdefer std.debug.print("  over {s}\n", .{carrierName(how)});
        var a = try rig.open(.{}, .{});
        var a_open = true;
        defer if (a_open) a.deinit();
        try greeted(&a);
        var b = try rig.open(.{}, .{});
        defer b.deinit();
        try greeted(&b);
        try expectAssigned(a.assigned(), &.{ .{ .prefix = p("10.9.0.2/32") }, .{ .prefix = p("fd00:9::2/128") } });
        try expectAssigned(b.assigned(), &.{ .{ .prefix = p("10.9.0.3/32") }, .{ .prefix = p("fd00:9::3/128") } });
        try testing.expectEqual(2, rig.proxy.stats().open);
        var out: [128]u8 = undefined;
        var got: [128]u8 = undefined;
        const for_b = make.udp4(&out, host4, .{ 10, 9, 0, 3 }, 53, 4000, "for the second");
        try rig.arrives(for_b);
        try testing.expectEqualSlices(u8, for_b, try take(&b, &got));
        const for_a = make.ip6(&out, host6, client6, 17, &.{}, "for the first");
        try rig.arrives(for_a);
        try testing.expectEqualSlices(u8, for_a, try take(&a, &got));
        // The second with the first one's address, and with its own.
        try b.send(make.udp4(&out, client4, host4, 4000, 53, "as the first"));
        try rig.settles("bad_source", 1);
        const own = make.udp4(&out, .{ 10, 9, 0, 3 }, host4, 4000, 53, "as itself");
        try b.send(own);
        try testing.expectEqualSlices(u8, own, try rig.forwarded(&got));

        // The first leaves: its address is nobody's, until the next tunnel has its place.
        try testing.expect(a.finish(10_000));
        a.deinit();
        a_open = false;
        try rig.settles("open", 1);
        try rig.arrives(make.udp4(&out, host4, client4, 53, 4000, "too late"));
        try rig.settles("no_tunnel", 1);
        var c = try rig.open(.{}, .{});
        defer c.deinit();
        try greeted(&c);
        try expectAssigned(c.assigned(), &.{ .{ .prefix = p("10.9.0.2/32") }, .{ .prefix = p("fd00:9::2/128") } });
        const for_c = make.udp4(&out, host4, client4, 53, 4000, "for the third");
        try rig.arrives(for_c);
        try testing.expectEqualSlices(u8, for_c, try take(&c, &got));
        try testing.expectEqual(3, rig.proxy.stats().opened);
    }
}

test "a request for addresses is answered entry by entry: the address the tunnel has, or a refusal" {
    for (comptime built(&.{ .{}, .{ .over = .h1 }, .{ .over = .h2 } })) |how| {
        var rig: Rig = undefined;
        try rig.start(how);
        defer rig.stop();
        errdefer std.debug.print("  over {s}\n", .{carrierName(how)});
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        try greeted(&t);
        var buf: [64]u8 = undefined;
        // Any one IPv4 address, one that is not the tunnel's, any one IPv6 address.
        try testing.expectEqual(1, try t.request(&.{ p("0.0.0.0/32"), p("10.9.0.77/32"), p("::/128") }));
        try testing.expect((try t.next(&buf)).? == .assigned);
        try expectAssigned(t.assigned(), &.{
            .{ .request_id = 1, .prefix = p("10.9.0.2/32") },
            .{ .request_id = 2, .prefix = p("0.0.0.0/32") },
            .{ .request_id = 3, .prefix = p("fd00:9::2/128") },
        });
        try testing.expect(t.assigned()[1].isUnspecified() and !t.assigned()[0].isUnspecified());
        // The numbers go on. The very address it has; and any prefix of 24 bits, which is not what it has. What
        // answers no request stands in front, without a number.
        try testing.expectEqual(4, try t.request(&.{ p("10.9.0.2/32"), p("0.0.0.0/24") }));
        try testing.expect((try t.next(&buf)).? == .assigned);
        try expectAssigned(t.assigned(), &.{
            .{ .prefix = p("fd00:9::2/128") },
            .{ .request_id = 4, .prefix = p("10.9.0.2/32") },
            .{ .request_id = 5, .prefix = p("0.0.0.0/32") },
        });
        // What cannot be asked for is not sent, and takes no number.
        try testing.expectError(error.Invalid, t.request(&.{}));
        try testing.expectError(error.Invalid, t.request(&.{.{ .addr = .{ .v4 = .{ 10, 9, 0, 1 } }, .bits = 24 }}));
        const many: [capsule.max_addresses + 1]netaddr.Prefix = @splat(p("0.0.0.0/32"));
        try testing.expectError(error.Invalid, t.request(&many));
        try testing.expectEqual(6, try t.request(many[0..capsule.max_addresses]));
        try testing.expect((try t.next(&buf)).? == .assigned);
        // Each of the sixteen is answered, and one address answers them all.
        try testing.expectEqual(capsule.max_addresses + 1, t.assigned().len);
        try testing.expectEqual(21, t.assigned()[capsule.max_addresses].request_id);
        try testing.expectEqual(1, rig.proxy.stats().open);
    }
}

test "a handler gives a client its own prefixes and routes, and the proxy holds them against its packets" {
    if (comptime !http.Server.tls_enabled) return error.SkipZigTest;
    for ([_]Rig.How{ .{}, .{ .over = .h2 } }) |how| {
        errdefer std.debug.print("  over {s}\n", .{carrierName(how)});
        try givenByTheHandler(how);
    }
}

fn givenByTheHandler(how: Rig.How) !void {
    var rig: Rig = undefined;
    try rig.start(how);
    defer rig.stop();
    // As long as the handler is there, and no longer.
    var prefixes = [_]netaddr.Prefix{ p("10.77.0.0/24"), p("fd00:77::/64") };
    var half = [_]root.Route{.of(p("192.0.2.0/25"), 0)};
    rig.give = &prefixes;
    rig.give_routes = &half;
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    try greeted(&t);
    if (how.over == .h2) {
        _ = try rig.served(1);
        prefixes = @splat(p("10.88.0.0/16"));
        half = .{.of(p("203.0.113.0/24"), 6)};
    }
    try expectAssigned(t.assigned(), &.{ .{ .prefix = p("10.77.0.0/24") }, .{ .prefix = p("fd00:77::/64") } });
    try expectRoutes(t.routes(), &.{.of(p("192.0.2.0/25"), 0)});
    var out: [128]u8 = undefined;
    var got: [128]u8 = undefined;
    // From anywhere in its prefix, and not from beside it; to the half that is routed, and not to the other.
    const sent = make.udp4(&out, .{ 10, 77, 0, 9 }, host4, 4000, 53, "from the prefix");
    try t.send(sent);
    try testing.expectEqualSlices(u8, sent, try rig.forwarded(&got));
    try t.send(make.udp4(&out, .{ 10, 77, 1, 9 }, host4, 4000, 53, "from beside it"));
    try rig.settles("bad_source", 1);
    try t.send(make.udp4(&out, .{ 10, 77, 0, 9 }, .{ 192, 0, 2, 200 }, 4000, 53, "the other half"));
    try rig.settles("bad_destination", 1);
    const back = make.udp4(&out, host4, .{ 10, 77, 0, 200 }, 53, 4000, "to the prefix");
    try rig.arrives(back);
    try testing.expectEqualSlices(u8, back, try take(&t, &got));
    // A request for any prefix of that length is answered with it.
    var buf: [64]u8 = undefined;
    _ = try t.request(&.{p("0.0.0.0/24")});
    try testing.expect((try t.next(&buf)).? == .assigned);
    try expectAssigned(t.assigned(), &.{ .{ .prefix = p("fd00:77::/64") }, .{ .request_id = 1, .prefix = p("10.77.0.0/24") } });

    // A second tunnel for a part of what the first has: its packets would have two places to go.
    rig.give = &.{p("10.77.0.128/25")};
    var a = try rig.ask(path, root.token);
    try testing.expectEqual(503, a.status);
    try testing.expectEqualStrings("", a.proxyStatus());
    // Lists that break a rule are the handler's fault: bits behind a prefix, none, too many, routes out of order.
    rig.give = &.{.{ .addr = .{ .v4 = .{ 10, 78, 0, 1 } }, .bits = 24 }};
    a = try rig.ask(path, root.token);
    try testing.expectEqual(500, a.status);
    try testing.expectEqualStrings("connectip; error=proxy_internal_error", a.proxyStatus());
    rig.give = &.{.{ .addr = .{ .v4 = .{ 10, 78, 0, 0 } }, .bits = 33 }};
    try testing.expectEqual(500, (try rig.ask(path, root.token)).status);
    rig.give = &.{};
    try testing.expectEqual(500, (try rig.ask(path, root.token)).status);
    const nine: [root.proxy.max_assigned + 1]netaddr.Prefix = @splat(p("10.78.0.0/24"));
    rig.give = &nine;
    try testing.expectEqual(500, (try rig.ask(path, root.token)).status);
    rig.give = &.{p("10.78.0.0/24")};
    rig.give_routes = &.{ routes[2], routes[0] };
    a = try rig.ask(path, root.token);
    try testing.expectEqual(500, a.status);
    try testing.expectEqualStrings("connectip; error=proxy_internal_error", a.proxyStatus());
    try testing.expectEqual(6, rig.proxy.stats().refused);
    try testing.expectEqual(1, rig.proxy.stats().opened);
    // With as many as there may be, and routes in their order, it is a tunnel.
    rig.give_routes = &routes;
    rig.give = &.{ p("10.78.0.0/24"), p("10.79.0.0/24"), p("10.80.0.0/24"), p("10.81.0.0/24"), p("10.82.0.0/24"), p("10.83.0.0/24"), p("10.84.0.0/24"), p("10.85.0.0/24") };
    var second = try rig.open(.{}, .{});
    defer second.deinit();
    try greeted(&second);
    try testing.expectEqual(8, second.assigned().len);
}

fn with(comptime change: anytype) root.proxy.Options {
    var o = Rig.defaults;
    inline for (@typeInfo(@TypeOf(change)).@"struct".field_names) |name| @field(o, name) = @field(change, name);
    return o;
}

test "a request that is not one for a tunnel, or that asks for what cannot be one, is refused with its reason" {
    var rig: Rig = undefined;
    try rig.start(.{});
    defer rig.stop();
    const cases = [_]struct { at: []const u8, protocol: ?[]const u8, status: u16 }{
        // A plain GET of the very path, and an upgrade to something else.
        .{ .at = path, .protocol = null, .status = 400 },
        .{ .at = path, .protocol = "websocket", .status = 400 },
        // Another path, and the template's with a part missing.
        .{ .at = "/elsewhere", .protocol = root.token, .status = 404 },
        .{ .at = "/.well-known/masque/ip/*/", .protocol = root.token, .status = 404 },
        // A target by its name is not served.
        .{ .at = "/.well-known/masque/ip/example.com/*/", .protocol = root.token, .status = 501 },
        // A prefix longer than its family, bits behind a prefix, a protocol that is no number of one.
        .{ .at = "/.well-known/masque/ip/10.0.0.0%2F33/*/", .protocol = root.token, .status = 400 },
        .{ .at = "/.well-known/masque/ip/10.0.0.1%2F24/*/", .protocol = root.token, .status = 400 },
        .{ .at = "/.well-known/masque/ip/*/256/", .protocol = root.token, .status = 400 },
        .{ .at = "/.well-known/masque/ip/*/tcp/", .protocol = root.token, .status = 400 },
    };
    for (cases) |c| {
        errdefer std.debug.print("  {s} as {?s}\n", .{ c.at, c.protocol });
        const a = try rig.ask(c.at, c.protocol);
        try testing.expectEqual(c.status, a.status);
        // None of these is the proxy's failure.
        try testing.expectEqualStrings("", a.proxyStatus());
    }
    const s = rig.proxy.stats();
    try testing.expectEqual(cases.len, s.refused);
    try testing.expectEqual(0, s.opened + s.open);
}

test "a proxy without a device, or whose device is gone, refuses with 503 and says that the failure is its own" {
    if (comptime !http.Server.tls_enabled) return error.SkipZigTest;
    for ([_]Rig.How{ .{}, .{ .over = .h2 } }) |how| {
        errdefer std.debug.print("  over {s}\n", .{carrierName(how)});
        try withoutADevice(how);
    }
}

fn withoutADevice(how: Rig.How) !void {
    var rig: Rig = undefined;
    try rig.start(.{ .over = how.over, .device = false, .proxy = with(.{ .name = "edge-7" }) });
    defer rig.stop();
    var a = try rig.ask(path, root.token);
    try testing.expectEqual(503, a.status);
    try testing.expectEqualStrings("edge-7; error=proxy_internal_error", a.proxyStatus());
    // With one it is a tunnel.
    try rig.proxy.start(try .init(rig.wire[0]));
    try testing.expectError(error.AlreadyStarted, rig.proxy.start(try .init(rig.wire[0])));
    {
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        try greeted(&t);
        try testing.expect(t.finish(10_000));
        try rig.settles("open", 0);
    }
    // Stopped, it is without a device again, and started once more it serves.
    rig.proxy.stop();
    a = try rig.ask(path, root.token);
    try testing.expectEqual(503, a.status);
    try testing.expectEqualStrings("edge-7; error=proxy_internal_error", a.proxyStatus());
    try rig.proxy.start(try .init(rig.wire[0]));
    // The network behind the device goes away: the next packet for it finds that out.
    try testing.expect(!rig.proxy.stats().device_gone);
    _ = linux.close(rig.wire[1]);
    rig.wire[1] = -1;
    {
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        try greeted(&t);
        var out: [64]u8 = undefined;
        try t.send(make.udp4(&out, client4, host4, 4000, 53, "anybody?"));
        try rig.gone();
        // (Counted after the device is said to be gone.)
        try rig.settles("no_room", 1);
        try testing.expectEqual(0, rig.proxy.stats().to_device);
    }
    a = try rig.ask(path, root.token);
    try testing.expectEqual(503, a.status);
    try testing.expectEqualStrings("edge-7; error=proxy_internal_error", a.proxyStatus());
    try testing.expectEqual(3, rig.proxy.stats().refused);
    try testing.expectEqual(2, rig.proxy.stats().opened);
}

test "a device that gives nothing more is said in the counts, and a proxy that reads none takes no tunnel" {
    // A pipe of packets: what is written to its one end is a packet at the other, and that end ends with it.
    var fds: [2]linux.fd_t = undefined;
    try testing.expectEqual(.SUCCESS, linux.errno(linux.pipe2(&fds, .{ .DIRECT = true, .CLOEXEC = true })));
    defer _ = linux.close(fds[0]);
    var writer_open = true;
    defer if (writer_open) {
        _ = linux.close(fds[1]);
    };
    var rig: Rig = undefined;
    try rig.start(.{ .device = false });
    defer rig.stop();
    try rig.proxy.start(try .init(fds[0]));
    var out: [64]u8 = undefined;
    const lost = make.udp4(&out, host4, client4, 53, 4000, "for nobody");
    try testing.expectEqual(lost.len, linux.write(fds[1], lost.ptr, lost.len));
    try rig.settles("no_tunnel", 1);
    try testing.expect(!rig.proxy.stats().device_gone);
    _ = linux.close(fds[1]);
    writer_open = false;
    try rig.gone();
    const a = try rig.ask(path, root.token);
    try testing.expectEqual(503, a.status);
    try testing.expectEqualStrings("connectip; error=proxy_internal_error", a.proxyStatus());
    // Stopped and started again with a device that is there, it serves.
    rig.proxy.stop();
    try rig.proxy.start(try .init(rig.wire[0]));
    try testing.expect(!rig.proxy.stats().device_gone);
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    try greeted(&t);
}

test "the tunnels of a proxy are bounded: one more is refused until one ends; and a proxy gives only the addresses it has" {
    if (comptime !http.Server.tls_enabled) return error.SkipZigTest;
    for ([_]Rig.How{ .{}, .{ .over = .h2 } }) |how| {
        errdefer std.debug.print("  over {s}\n", .{carrierName(how)});
        try oneTunnel(how);
    }
}

fn oneTunnel(how: Rig.How) !void {
    var rig: Rig = undefined;
    // One tunnel, and a pool of IPv4 alone that holds just that one.
    try rig.start(.{ .over = how.over, .proxy = with(.{ .max_tunnels = 1, .pool4 = p("10.9.0.0/30"), .pool6 = null }) });
    defer rig.stop();
    {
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        try greeted(&t);
        try expectAssigned(t.assigned(), &.{.{ .prefix = p("10.9.0.2/32") }});
        const a = try rig.ask(path, root.token);
        try testing.expectEqual(503, a.status);
        try testing.expectEqualStrings("connectip; error=connection_limit_reached", a.proxyStatus());
        try testing.expectEqual(1, rig.proxy.stats().open);
        try testing.expect(t.finish(10_000));
        try rig.settles("open", 0);
    }
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    try greeted(&t);
    try expectAssigned(t.assigned(), &.{.{ .prefix = p("10.9.0.2/32") }});
    // A request for an address of the family it has none of is refused.
    var buf: [64]u8 = undefined;
    _ = try t.request(&.{p("::/128")});
    try testing.expect((try t.next(&buf)).? == .assigned);
    try expectAssigned(t.assigned(), &.{ .{ .prefix = p("10.9.0.2/32") }, .{ .request_id = 1, .prefix = p("::/128") } });
    // Also when it asks for a prefix as long as the address the tunnel has: that one is of the other family.
    _ = try t.request(&.{p("::/32")});
    try testing.expect((try t.next(&buf)).? == .assigned);
    try expectAssigned(t.assigned(), &.{ .{ .prefix = p("10.9.0.2/32") }, .{ .request_id = 2, .prefix = p("::/128") } });
    try testing.expectEqual(1, rig.proxy.stats().refused);
    try testing.expectEqual(2, rig.proxy.stats().opened);
}

test "a proxy with no pool and a handler that gives nothing has no address to give" {
    var rig: Rig = undefined;
    try rig.start(.{ .proxy = with(.{ .pool4 = null, .pool6 = null }) });
    defer rig.stop();
    const a = try rig.ask(path, root.token);
    try testing.expectEqual(503, a.status);
    try testing.expectEqualStrings("connectip; error=proxy_internal_error", a.proxyStatus());
    // The handler's list is then all a tunnel has.
    rig.give = &.{ p("10.77.0.5/32"), p("10.77.0.6/32") };
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    try greeted(&t);
    try expectAssigned(t.assigned(), &.{ .{ .prefix = p("10.77.0.5/32") }, .{ .prefix = p("10.77.0.6/32") } });
    // A request for any one address is answered with the first, once: the other stays what it was, unasked.
    var buf: [64]u8 = undefined;
    _ = try t.request(&.{p("0.0.0.0/32")});
    try testing.expect((try t.next(&buf)).? == .assigned);
    try expectAssigned(t.assigned(), &.{ .{ .prefix = p("10.77.0.6/32") }, .{ .request_id = 1, .prefix = p("10.77.0.5/32") } });
}

test "a request for a tunnel that says it has content is malformed, whichever field says so" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h1 });
    defer rig.stop();
    const port = rig.server1.boundAddress().getPort();
    const head = "GET /.well-known/masque/ip/*/*/ HTTP/1.1\r\nHost: proxy.test\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\n";
    try testing.expectEqual(400, try peers.rawStatus(port, head ++ "Content-Length: 0\r\n\r\n"));
    try testing.expectEqual(400, try peers.rawStatus(port, head ++ "Content-Type: application/octet-stream\r\n\r\n"));
    try testing.expectEqual(400, try peers.rawStatus(port, head ++ "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"));
    try testing.expectEqual(3, rig.proxy.stats().refused);
    try testing.expectEqual(0, rig.proxy.stats().opened);
    // Without them the same request is a tunnel, which ends with the connection.
    try testing.expectEqual(101, try peers.rawStatus(port, head ++ "\r\n"));
    try rig.settles("opened", 1);
    try rig.settles("open", 0);
    // And it is a GET of HTTP/1.1 that says `Connection: Upgrade`.
    const rest = " /.well-known/masque/ip/*/*/ HTTP/1.1\r\nHost: proxy.test\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\n\r\n";
    try testing.expectEqual(400, try peers.rawStatus(port, "POST" ++ rest));
    try testing.expectEqual(400, try peers.rawStatus(port, "GET /.well-known/masque/ip/*/*/ HTTP/1.1\r\nHost: proxy.test\r\nConnection: keep-alive\r\nUpgrade: connect-ip\r\n\r\n"));
    try testing.expectEqual(400, try peers.rawStatus(port, "GET /.well-known/masque/ip/*/*/ HTTP/1.0\r\nHost: proxy.test\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\n\r\n"));
    try testing.expectEqual(400, try peers.rawStatus(port, "GET /.well-known/masque/ip/*/*/ HTTP/1.1\r\nHost: proxy.test\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\n\r\n"));
    try testing.expectEqual(7, rig.proxy.stats().refused);
    try testing.expectEqual(1, rig.proxy.stats().opened);
}

// The capsules of RFC 9484 as octets: an ADDRESS_ASSIGN of 10.9.0.2/32 without a Request ID, a ROUTE_ADVERTISEMENT
// of 192.0.2.0 to 192.0.2.255 for every protocol, an ADDRESS_REQUEST with the number 1 for any one IPv4 address.
const assign_one = "\x01\x07" ++ "\x00\x04\x0a\x09\x00\x02\x20";
const routes_one = "\x03\x0a" ++ "\x04\xc0\x00\x02\x00\xc0\x00\x02\xff\x00";
const request_one = "\x02\x07" ++ "\x01\x04\x00\x00\x00\x00\x20";
/// Two ranges of one protocol, the second in front of the first.
const routes_unordered = "\x03\x14" ++ "\x04\xc0\x00\x02\x00\xc0\x00\x02\xff\x00" ++ "\x04\x0a\x00\x00\x00\x0a\x00\x00\xff\x00";

test "a capsule of the client that breaks a rule resets its tunnel; what is sound and of no use here is read and ignored" {
    // Seventeen entries of an ADDRESS_REQUEST, numbered from 1: one more than is answered.
    var seventeen: [3 + 17 * 7]u8 = undefined;
    seventeen[0..3].* = .{ 0x02, 0x40, 17 * 7 };
    for (0..17) |i| seventeen[3 + i * 7 ..][0..7].* = .{ @intCast(i + 1), 4, 0, 0, 0, 0, 32 };
    const broken = [_]struct { bytes: []const u8, fails: anyerror }{
        // An ADDRESS_ASSIGN that ends inside its address, and one of a version nobody has.
        .{ .bytes = "\x01\x03\x00\x04\x0a", .fails = error.Malformed },
        .{ .bytes = "\x01\x07\x00\x05\x0a\x09\x00\x02\x20", .fails = error.Malformed },
        // An ADDRESS_REQUEST with the Request ID 0, and one with no entry.
        .{ .bytes = "\x02\x07\x00\x04\x00\x00\x00\x00\x20", .fails = error.Malformed },
        .{ .bytes = "\x02\x00", .fails = error.Malformed },
        .{ .bytes = routes_unordered, .fails = error.Malformed },
        // More entries than are answered; and a request longer than any that is kept, by its length alone.
        .{ .bytes = &seventeen, .fails = error.TooMany },
        .{ .bytes = "\x02\x48\x81", .fails = error.TooMany },
    };
    for (comptime built(&.{ .{}, .{ .over = .h1 }, .{ .over = .h2 } })) |how| {
        var rig: Rig = undefined;
        try rig.start(how);
        defer rig.stop();
        errdefer std.debug.print("  over {s}\n", .{carrierName(how)});
        var n: u32 = 0;
        for (broken, 0..) |c, i| {
            errdefer std.debug.print("  case {d}\n", .{i});
            var t = try rig.open(.{}, .{});
            defer t.deinit();
            try greeted(&t);
            try t.up.writer().writeAll(c.bytes);
            try t.up.flush();
            n += 1;
            try rig.expectOver(&t, n, c.fails);
        }

        // What a client with a network behind it would say: sound, and without effect here. Then a capsule of a
        // type nobody knows, and an ADDRESS_ASSIGN with more entries than are kept, which is not looked at.
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        try greeted(&t);
        try t.assign(&.{ .{ .prefix = p("172.16.0.0/16") }, .refusal(7, .v6) });
        // As many addresses as one capsule may say, and no more.
        const seventeen_said: [capsule.max_addresses + 1]root.Address = @splat(.{ .prefix = p("172.16.0.0/16") });
        try t.assign(seventeen_said[0..capsule.max_addresses]);
        try testing.expectError(error.Invalid, t.assign(&seventeen_said));
        const w = t.up.writer();
        // Routes to sixty networks of IPv6: a capsule longer than a packet may be here, and no longer than is kept.
        var sixty: [60]root.Route = undefined;
        for (&sixty, 0..) |*r, i| {
            var network = ip6("2001:db8::");
            network[5] = @intCast(i);
            r.* = .of(.{ .addr = .{ .v6 = network }, .bits = 48 }, 0);
        }
        var sixty_buf: [capsule.max_value_len]u8 = undefined;
        const sixty_value = try capsule.writeRoutes(&sixty_buf, &sixty);
        try testing.expect(sixty_value.len > 8 + @as(usize, Rig.defaults.max_packet));
        try capsule.write(w, capsule.route_advertisement, sixty_value);
        try w.writeAll(routes_one ++ "\x17\x03abc" ++ "\x01\x40\x77");
        for (0..17) |_| try w.writeAll("\x00\x04\x0a\x09\x00\x02\x20");
        try t.up.flush();
        var out: [128]u8 = undefined;
        var got: [128]u8 = undefined;
        // It may still send from what the proxy gave it, and from nothing it named itself.
        try t.send(make.udp4(&out, .{ 172, 16, 0, 1 }, host4, 4000, 53, "its own idea"));
        try rig.settles("bad_source", 1);
        const sent = make.udp4(&out, client4, host4, 4000, 53, "as before");
        try t.send(sent);
        try testing.expectEqualSlices(u8, sent, try rig.forwarded(&got));
        try testing.expectEqual(1, rig.proxy.stats().open);
        // The stream ends inside a capsule: the handler is told that it was cut.
        try w.writeAll("\x00\x05\x00ab");
        _ = t.finish(10_000);
        n += 1;
        try rig.expectOver(&t, n, error.Truncated);

        // A client that leaves without a word is no error.
        var gone = try rig.open(.{}, .{});
        try greeted(&gone);
        gone.deinit();
        n += 1;
        try testing.expectEqual(@as(?anyerror, null), try rig.served(n));
        try rig.settles("open", 0);
        try testing.expectEqual(n, rig.proxy.stats().opened);
    }
}

test "a tunnel nothing passes through is ended after the idle time, and one in use is not; what is dropped does not keep it" {
    for (carriers) |carrier| {
        var how = carrier;
        how.proxy = with(.{ .idle_ms = 200 });
        var rig: Rig = undefined;
        try rig.start(how);
        defer rig.stop();
        errdefer std.debug.print("  over {s}\n", .{carrierName(how)});
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        try greeted(&t);
        const io = rig.threaded.io();
        var out: [128]u8 = undefined;
        var got: [128]u8 = undefined;
        // In use for three idle times, by turns from either side.
        const began = Io.Clock.awake.now(io);
        var turn: usize = 0;
        while (rig.elapsedMs(began) < 600) : (turn += 1) {
            if (turn % 2 == 0) {
                try t.send(make.udp4(&out, client4, host4, 4000, 53, "in use"));
                _ = try rig.forwarded(&got);
            } else {
                try rig.arrives(make.udp4(&out, host4, client4, 53, 4000, "in use"));
                _ = try take(&t, &got);
            }
            try io.sleep(.fromMilliseconds(50), .awake);
        }
        try testing.expectEqual(1, rig.proxy.stats().open);
        try testing.expectEqual(0, rig.proxy.stats().ended_idle);
        // From here only what is dropped, from both sides: the tunnel ends, and not at once.
        const quiet = Io.Clock.awake.now(io);
        while (rig.proxy.stats().open != 0) {
            if (rig.elapsedMs(quiet) > 5_000) return error.TunnelHeld;
            t.send(make.udp4(&out, .{ 10, 9, 0, 3 }, host4, 4000, 53, "spoofed")) catch {};
            _ = rig.net.write(make.udp4(&out, host4, .{ 10, 9, 0, 3 }, 53, 4000, "for nobody"));
            try io.sleep(.fromMilliseconds(10), .awake);
        }
        try testing.expect(rig.elapsedMs(quiet) >= 100);
        const s = rig.proxy.stats();
        try testing.expectEqual(1, s.ended_idle);
        try testing.expectEqual(0, s.ended_stalled);
        try testing.expect(s.bad_source > 0 and s.no_tunnel > 0);
        // A tunnel the proxy ended itself is no error, wherever the client's stream was.
        try testing.expectEqual(@as(?anyerror, null), try rig.served(1));
    }
}

test "over HTTP/1.1 a client that takes nothing does not hold its tunnel: a write that stands is given up" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h1, .proxy = with(.{ .stall_ms = 200 }) });
    defer rig.stop();
    var url_buf: [128]u8 = undefined;
    const url = try std.mem.print(&url_buf, "{s}{s}", .{ rig.template.origin(), path });
    var res = try rig.client.request(.get, url, .{ .upgrade = .{ .protocol = root.token } });
    defer res.deinit();
    try testing.expectEqual(101, res.status);
    // The client reads nothing, and the network sends until the connection to it is full and a write stands.
    var out: [1500]u8 = undefined;
    const flood = make.udp4(&out, host4, client4, 53, 4000, long[0..1400]);
    const io = rig.threaded.io();
    const began = Io.Clock.awake.now(io);
    while (rig.proxy.stats().open != 0) {
        if (rig.elapsedMs(began) > 15_000) return error.TunnelHeld;
        for (0..64) |_| _ = rig.net.write(flood);
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    const s = rig.proxy.stats();
    try testing.expectEqual(1, s.ended_stalled);
    try testing.expectEqual(0, s.ended_idle);
    // What the connection had room for was written before the write stood, and the rest found no room.
    try testing.expect(s.to_client > 0);
    try testing.expect(s.no_room > 0);
    try testing.expectEqual(@as(?anyerror, null), try rig.served(1));
}

test "over HTTP/1.1 a client that takes nothing and then ends its side gives its place back, with no bound on a write at all" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h1, .proxy = with(.{ .stall_ms = 0 }) });
    defer rig.stop();
    const fd = try peers.rawTunnel(rig.server1.boundAddress().getPort(), "GET /.well-known/masque/ip/*/*/ HTTP/1.1\r\nHost: proxy.test\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\n\r\n");
    defer _ = linux.close(fd);
    try rig.settles("open", 1);
    // The network sends until the connection is full and the write of the stream's thread stands: nothing more
    // reaches the client then, and the tunnel is still there, because nothing bounds the write.
    var out: [1500]u8 = undefined;
    const flood = make.udp4(&out, host4, client4, 53, 4000, long[0..1400]);
    const io = rig.threaded.io();
    const began = Io.Clock.awake.now(io);
    var last: u64 = 0;
    var still: u32 = 0;
    while (still < 150) {
        if (rig.elapsedMs(began) > 20_000) return error.NeverFull;
        for (0..64) |_| _ = rig.net.write(flood);
        try io.sleep(.fromMilliseconds(1), .awake);
        const now = rig.proxy.stats().to_client;
        still = if (now == last) still + 1 else 0;
        last = now;
    }
    try testing.expect(rig.proxy.stats().no_room > 0);
    try testing.expectEqual(1, rig.proxy.stats().open);
    // The client ends its side, still without a read: the handler leaves, and takes the standing write with it.
    try testing.expectEqual(.SUCCESS, linux.errno(linux.shutdown(fd, linux.SHUT.WR)));
    try rig.settles("open", 0);
    try testing.expectEqual(0, rig.proxy.stats().ended_stalled + rig.proxy.stats().ended_idle);
    try testing.expectEqual(@as(?anyerror, null), try rig.served(1));
}

test "over HTTP/1.1 a client that asks for addresses and takes no answer is ended as one that took nothing" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h1, .proxy = with(.{ .stall_ms = 200 }) });
    defer rig.stop();
    const fd = try peers.rawTunnel(rig.server1.boundAddress().getPort(), "GET /.well-known/masque/ip/*/*/ HTTP/1.1\r\nHost: proxy.test\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\n\r\n");
    defer _ = linux.close(fd);
    // The same request over and over: each is answered on the handler's own thread, until an answer stands.
    var many: [256 * request_one.len]u8 = undefined;
    for (0..256) |i| @memcpy(many[i * request_one.len ..][0..request_one.len], request_one);
    const io = rig.threaded.io();
    const began = Io.Clock.awake.now(io);
    var at: usize = 0;
    while (rig.proxy.stats().open != 0 or rig.proxy.stats().opened == 0) {
        if (rig.elapsedMs(began) > 20_000) return error.TunnelHeld;
        const n = linux.sendto(fd, many[at..].ptr, many.len - at, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
        switch (linux.errno(n)) {
            .SUCCESS => at = (at + n) % many.len,
            .AGAIN => try io.sleep(.fromMilliseconds(1), .awake),
            // The proxy cut the connection.
            else => break,
        }
    }
    try rig.settles("open", 0);
    const s = rig.proxy.stats();
    try testing.expectEqual(1, s.ended_stalled);
    try testing.expectEqual(0, s.ended_idle + s.to_client);
}

test "a device that fails at a write is read no more, and no request is accepted" {
    var rig: Rig = undefined;
    try rig.start(.{});
    defer rig.stop();
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    try greeted(&t);
    var out: [128]u8 = undefined;
    var got: [128 + root.client.max_prefix_len]u8 = undefined;
    const back = make.udp4(&out, host4, client4, 53, 4000, "to the client");
    try rig.arrives(back);
    try testing.expectEqualSlices(u8, back, try take(&t, &got));
    // The proxy's end of the device takes no more writes; what the network sends could still be read from it.
    try testing.expectEqual(.SUCCESS, linux.errno(linux.shutdown(rig.wire[0], linux.SHUT.WR)));
    try t.send(make.udp4(&out, client4, host4, 4000, 53, "to the network"));
    try rig.gone();
    try rig.settles("no_room", 1);
    // The thread of the device was told and is gone: what comes now goes to nobody.
    const io = rig.threaded.io();
    try io.sleep(.fromMilliseconds(50), .awake);
    try rig.arrives(make.udp4(&out, host4, client4, 53, 4000, "to nobody"));
    try io.sleep(.fromMilliseconds(150), .awake);
    const s = rig.proxy.stats();
    try testing.expectEqual(1, s.to_client);
    try testing.expectEqual(0, s.to_device + rig.dropped() - s.no_room);
    const a = try rig.ask(path, root.token);
    try testing.expectEqual(503, a.status);
}

test "a client that goes away under a write is not one that took nothing: its tunnel is not counted as stalled" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h1 });
    defer rig.stop();
    var url_buf: [128]u8 = undefined;
    const url = try std.mem.print(&url_buf, "{s}{s}", .{ rig.template.origin(), path });
    var res = try rig.client.request(.get, url, .{ .upgrade = .{ .protocol = root.token } });
    var there = true;
    defer if (there) res.deinit();
    var out: [1500]u8 = undefined;
    const flood = make.udp4(&out, host4, client4, 53, 4000, long[0..1400]);
    const io = rig.threaded.io();
    const began = Io.Clock.awake.now(io);
    while (rig.proxy.stats().open != 0) {
        if (rig.elapsedMs(began) > 15_000) return error.TunnelHeld;
        if (there and rig.elapsedMs(began) >= 150) {
            res.deinit();
            there = false;
        }
        for (0..64) |_| _ = rig.net.write(flood);
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    const s = rig.proxy.stats();
    try testing.expectEqual(0, s.ended_stalled + s.ended_idle);
    try testing.expect(s.to_client > 0);
    try testing.expectEqual(@as(?anyerror, null), try rig.served(1));
}

test "over HTTP/3 a client that takes nothing of its capsules is ended by the server's bound for an answer nobody takes" {
    var rig: Rig = undefined;
    try rig.start(.{ .client_datagrams = false, .write_timeout = 300 * std.time.ns_per_ms });
    defer rig.stop();
    var url_buf: [128]u8 = undefined;
    const url = try std.mem.print(&url_buf, "{s}{s}", .{ rig.template.origin(), path });
    var res = try rig.client.request(.get, url, .{ .upgrade = .{ .protocol = root.token } });
    defer res.deinit();
    try testing.expectEqual(200, res.status);
    var out: [1500]u8 = undefined;
    const flood = make.udp4(&out, host4, client4, 53, 4000, long[0..1400]);
    const io = rig.threaded.io();
    const began = Io.Clock.awake.now(io);
    while (rig.proxy.stats().open != 0) {
        if (rig.elapsedMs(began) > 15_000) return error.TunnelHeld;
        for (0..64) |_| _ = rig.net.write(flood);
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expect(rig.proxy.stats().to_client > 0);
}

test "a proxy that takes hops takes one from a packet that goes into a tunnel and none from one that comes out" {
    for (carriers) |carrier| {
        var how = carrier;
        how.proxy = with(.{ .hops = .take });
        var rig: Rig = undefined;
        try rig.start(how);
        defer rig.stop();
        errdefer std.debug.print("  over {s}\n", .{carrierName(how)});
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        try greeted(&t);
        var out: [128]u8 = undefined;
        var got: [128]u8 = undefined;
        // Out of the tunnel (RFC 9484 section 7.2: not upon decapsulation): to the network as it came, with its
        // last hop too, which whoever routes behind the device takes or does not.
        const sent = make.udp4(&out, client4, host4, 4000, 53, "outwards");
        sent[8] = 9;
        make.seal4(sent);
        try t.send(sent);
        try testing.expectEqualSlices(u8, sent, try rig.forwarded(&got));
        sent[8] = 1;
        make.seal4(sent);
        try t.send(sent);
        try testing.expectEqualSlices(u8, sent, try rig.forwarded(&got));
        const sent6 = make.ip6(&out, client6, host6, 17, &.{}, "outwards");
        sent6[7] = 1;
        try t.send(sent6);
        try testing.expectEqualSlices(u8, sent6, try rig.forwarded(&got));

        // Into the tunnel: the TTL is one less, the checksum is right again, and nothing else is other.
        const back = make.udp4(&out, host4, client4, 53, 4000, "inwards");
        back[8] = 2;
        make.seal4(back);
        try rig.arrives(back);
        const here = try take(&t, &got);
        try testing.expectEqual(1, here[8]);
        try testing.expectEqual(0, make.checksum(here[0..20]));
        here[8] = 2;
        make.seal4(here);
        try testing.expectEqualSlices(u8, back, here);
        // The last hop is not one to take.
        back[8] = 1;
        make.seal4(back);
        try rig.arrives(back);
        try rig.settles("no_hops", 1);
        const back6 = make.ip6(&out, host6, client6, 17, &.{}, "inwards");
        back6[7] = 0;
        try rig.arrives(back6);
        try rig.settles("no_hops", 2);
        back6[7] = 2;
        try rig.arrives(back6);
        try testing.expectEqual(1, (try take(&t, &got))[7]);
        try rig.settles("to_device", 3);
        try rig.settles("to_client", 2);
    }
}

test "a packet that no QUIC datagram of the path takes is dropped either way, and never put in a capsule" {
    var rig: Rig = undefined;
    try rig.start(.{});
    defer rig.stop();
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    try greeted(&t);
    var out: [1600]u8 = undefined;
    var got: [1600]u8 = undefined;
    // 1500 octets: more than a QUIC datagram of any path here carries.
    try testing.expectError(error.TooLarge, t.send(make.udp4(&out, client4, host4, 4000, 53, long[0..1472])));
    var longest: [65536]u8 = undefined;
    @memset(&longest, 0);
    try testing.expectError(error.TooLarge, t.send(&longest));
    // One between the two: longer than what is usual on a path, and a packet by its length.
    var between: [2000]u8 = undefined;
    try testing.expectError(error.TooLarge, t.send(make.ip4(&between, client4, host4, 17, long[0..1980])));
    try rig.arrives(make.udp4(&out, host4, client4, 53, 4000, long[0..1472]));
    try rig.settles("too_long", 1);
    // The next one is the next the client gets.
    const back = make.udp4(&out, host4, client4, 53, 4000, "short");
    try rig.arrives(back);
    try testing.expectEqualSlices(u8, back, try take(&t, &got));
    try rig.settles("to_client", 1);
    try testing.expectEqual(0, rig.proxy.stats().to_device);
    // A buffer the packet does not fit loses it, says so, and gives the next.
    try rig.arrives(make.udp4(&got, host4, client4, 53, 4000, "more than eight octets"));
    try rig.arrives(back);
    var small: [40]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, take(&t, &small));
    try testing.expectEqualSlices(u8, back, try take(&t, &small));
    // The same through `receive`, which waits for as long as it takes.
    try rig.arrives(make.udp4(&got, host4, client4, 53, 4000, "more than eight octets"));
    try rig.arrives(back);
    try testing.expectError(error.BufferTooSmall, t.receive(&small));
    try testing.expectEqualSlices(u8, back, (try t.receive(&small)) orelse return error.TunnelEnded);
    // A datagram of a Context ID that nobody registered is passed over, and the tunnel goes on behind it.
    try rig.handle.?.send(&.{ 5, 'x', 'y' });
    try rig.arrives(back);
    try testing.expectEqualSlices(u8, back, (try t.receive(&small)) orelse return error.TunnelEnded);
    // More at once than the connection queues for one request: the rest is refused, and said to be that.
    const burst = make.udp4(&out, client4, host4, 4000, 53, long[0..900]);
    var refused = false;
    for (0..100_000) |_| {
        t.send(burst) catch |err| {
            try testing.expectEqual(error.QueueFull, err);
            refused = true;
            break;
        };
    }
    try testing.expect(refused);
}

test "the client takes a 101 only when it switches to connect-ip, and never an answer that says it has content" {
    const io = testing.io;
    const ok = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\n";
    const cases = [_]struct { answer: []const u8, opens: bool }{
        .{ .answer = ok ++ "\r\n", .opens = true },
        // Tokens are compared without their case, and `Connection` is a list.
        .{ .answer = "HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, UPGRADE\r\nUpgrade: Connect-IP\r\n\r\n", .opens = true },
        .{ .answer = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-udp\r\n\r\n", .opens = false },
        .{ .answer = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip, websocket\r\n\r\n", .opens = false },
        .{ .answer = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n", .opens = false },
        .{ .answer = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: connect-ip\r\n\r\n", .opens = false },
        .{ .answer = "HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive\r\nUpgrade: connect-ip\r\n\r\n", .opens = false },
        .{ .answer = ok ++ "Content-Length: 0\r\n\r\n", .opens = false },
        .{ .answer = ok ++ "Content-Type: text/plain\r\n\r\n", .opens = false },
        .{ .answer = ok ++ "Transfer-Encoding: chunked\r\n\r\n", .opens = false },
    };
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
        if (root.connect(&client, template, .{}, .{ .status = &status, .cleartext = true })) |tunnel| {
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

test "the client follows no redirect, asks nobody without an origin or in the clear unasked, and sends no more fields than it holds" {
    const io = testing.io;
    var canned: peers.Canned = undefined;
    try canned.start("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\n\r\n", false);
    defer canned.stop();
    var client: http.Client = .init(io, gpa, .{});
    defer client.deinit();
    var template_buf: [128]u8 = undefined;
    const template: root.Template = try .parse(try std.mem.print(&template_buf, "http://127.0.0.1:{d}{s}", .{ canned.port, root.default_path }));
    const fields: [root.client.max_headers + 1]http.Header = @splat(.{ .name = "X-A", .value = "b" });
    try testing.expectError(error.InvalidHeader, root.connect(&client, template, .{}, .{ .headers = &fields, .cleartext = true }));
    try testing.expectError(error.InvalidTemplate, root.connect(&client, try .parsePath(root.default_path), .{}, .{ .cleartext = true }));
    // An `http` template is one that has to be allowed: nothing is sent, and the server's one connection stays
    // for the request behind.
    var status: u16 = 0;
    try testing.expectError(error.NotEncrypted, root.connect(&client, template, .{}, .{ .status = &status }));
    try testing.expectEqual(0, status);
    try testing.expectError(error.UnexpectedStatus, root.connect(&client, template, .{}, .{ .status = &status, .cleartext = true }));
    try testing.expectEqual(302, status);
}

test "the client's reading of the stream: what the proxy says, packets, what is skipped, and what ends the tunnel" {
    const io = testing.io;
    const head = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\n\r\n";
    const Step = union(enum) { packet: []const u8, says: std.meta.Tag(root.client.Event), fails: root.client.ReceiveError, ended };
    const cases = [_]struct { capsules: []const u8, steps: []const Step }{
        // What the proxy says, each with its event. A packet. Then what is skipped without a word: a datagram of
        // Context ID 5, one without a Context ID, a capsule of a type nobody knows. A packet that fills the buffer
        // to its last octet; a datagram too long for it, which is lost and said so; and the next.
        .{
            .capsules = assign_one ++ routes_one ++ request_one ++ "\x00\x03\x00ab" ++ "\x00\x03\x05xy" ++ "\x00\x00" ++ "\x17\x03\x00ab" ++
                "\x00\x08\x00sevench" ++ "\x00\x0c\x00elevenchars" ++ "\x00\x03\x00ok",
            .steps = &.{
                .{ .says = .assigned },   .{ .says = .routes },               .{ .says = .requested }, .{ .packet = "ab" },
                .{ .packet = "sevench" }, .{ .fails = error.BufferTooSmall }, .{ .packet = "ok" },     .ended,
            },
        },
        // The stream ends inside a value, inside a datagram, and inside a capsule's own length.
        .{ .capsules = "\x01\x07\x00\x04", .steps = &.{.{ .fails = error.Malformed }} },
        .{ .capsules = "\x00\x05\x00ab", .steps = &.{.{ .fails = error.Malformed }} },
        .{ .capsules = "\x00\x80", .steps = &.{.{ .fails = error.Malformed }} },
        // Capsules that break a rule: a version nobody has, ranges out of their order, a request with the number 0.
        .{ .capsules = "\x01\x07\x00\x05\x0a\x09\x00\x02\x20", .steps = &.{.{ .fails = error.Malformed }} },
        .{ .capsules = assign_one ++ routes_unordered, .steps = &.{ .{ .says = .assigned }, .{ .fails = error.Malformed } } },
        .{ .capsules = "\x02\x07\x00\x04\x00\x00\x00\x00\x20", .steps = &.{.{ .fails = error.Malformed }} },
        // One longer than any that is kept, by its length alone.
        .{ .capsules = "\x03\x48\x81", .steps = &.{.{ .fails = error.TooMany }} },
    };
    for (cases, 0..) |c, n| {
        errdefer std.debug.print("  case {d}\n", .{n});
        var answer_buf: [512]u8 = undefined;
        var canned: peers.Canned = undefined;
        try canned.start(try std.mem.print(&answer_buf, "{s}{s}", .{ head, c.capsules }), true);
        defer canned.stop();
        var client: http.Client = .init(io, gpa, .{});
        defer client.deinit();
        var template_buf: [128]u8 = undefined;
        const template: root.Template = try .parse(try std.mem.print(&template_buf, "http://127.0.0.1:{d}{s}", .{ canned.port, root.default_path }));
        var t = try root.connect(&client, template, .{}, .{ .cleartext = true });
        defer t.deinit();
        var buf: [8]u8 = undefined;
        for (c.steps) |step| switch (step) {
            .packet => |want| try testing.expectEqualStrings(want, (try t.next(&buf)).?.packet),
            .says => |want| try testing.expectEqual(want, std.meta.activeTag((try t.next(&buf)).?)),
            .fails => |want| try testing.expectError(want, t.next(&buf)),
            .ended => try testing.expectEqual(null, try t.next(&buf)),
        };
        if (n != 0) continue;
        try expectAssigned(t.assigned(), &.{.{ .prefix = p("10.9.0.2/32") }});
        try expectRoutes(t.routes(), &.{.of(p("192.0.2.0/24"), 0)});
        try expectAssigned(t.requested(), &.{.{ .request_id = 1, .prefix = p("0.0.0.0/32") }});
    }

    // `receive` gives the packets alone, and keeps what was said on the way.
    var canned: peers.Canned = undefined;
    try canned.start(head ++ assign_one ++ "\x00\x03\x00ab" ++ routes_one ++ "\x00\x03\x00cd", true);
    defer canned.stop();
    var client: http.Client = .init(io, gpa, .{});
    defer client.deinit();
    var template_buf: [128]u8 = undefined;
    const template: root.Template = try .parse(try std.mem.print(&template_buf, "http://127.0.0.1:{d}{s}", .{ canned.port, root.default_path }));
    var t = try root.connect(&client, template, .{}, .{ .cleartext = true });
    defer t.deinit();
    var buf: [8]u8 = undefined;
    try testing.expectEqualStrings("ab", (try t.receive(&buf)).?);
    try testing.expectEqual(1, t.assigned().len);
    try testing.expectEqual(0, t.routes().len);
    try testing.expectEqualStrings("cd", (try t.receive(&buf)).?);
    try testing.expectEqual(1, t.routes().len);
    try testing.expectEqual(null, try t.receive(&buf));
}

/// A `Link` on a tunnel, run on a thread of its own, and the host's end of its device. It stays where it is.
const Uplink = struct {
    io: Io,
    wire: [2]linux.fd_t,
    host: root.Device,
    link: root.Link,
    thread: std.Thread,
    joined: bool,
    /// True once `run` has returned.
    returned: std.atomic.Value(bool),
    result: root.link.RunError!void,
    said: [3]std.atomic.Value(u32),

    fn start(u: *Uplink, io: Io, t: *root.Tunnel) !void {
        return u.startOn(io, t, null);
    }

    /// `device`: what the link reads and writes in place of its end of the pair.
    fn startOn(u: *Uplink, io: Io, t: *root.Tunnel, device: ?linux.fd_t) !void {
        // The link reads the stream for as long as it runs, with nothing on it for most of that.
        t.up.setReadTimeout(0);
        u.io = io;
        u.wire = try root.device.pair();
        errdefer for (u.wire) |fd| {
            _ = linux.close(fd);
        };
        u.host = try .init(u.wire[1]);
        u.said = @splat(.init(0));
        u.result = {};
        u.joined = false;
        u.returned = .init(false);
        u.link = try .init(io, t, try .init(device orelse u.wire[0]), .{ .on_change = .{ .ctx = u, .call = changed } });
        errdefer u.link.deinit();
        u.thread = try std.Thread.spawn(.{}, run, .{u});
    }

    fn run(u: *Uplink) void {
        u.result = u.link.run();
        u.returned.store(true, .release);
    }

    fn changed(ctx: ?*anyopaque, _: *root.Link, what: root.link.Change) void {
        const u: *Uplink = @ptrCast(@alignCast(ctx.?));
        _ = u.said[@backingInt(what)].fetchAdd(1, .acq_rel);
    }

    /// Waits for `run` to return, ten seconds at the most, and gives what it returned.
    fn join(u: *Uplink) !void {
        const began = Io.Clock.awake.now(u.io);
        while (!u.returned.load(.acquire)) {
            if (u.elapsedMs(began) > 10_000) return error.NeverReturned;
            try u.io.sleep(.fromMilliseconds(2), .awake);
        }
        u.thread.join();
        u.joined = true;
        return u.result;
    }

    fn stop(u: *Uplink) void {
        if (!u.joined) {
            u.link.stop();
            u.thread.join();
        }
        u.link.deinit();
        for (u.wire) |fd| {
            if (fd >= 0) _ = linux.close(fd);
        }
    }

    fn elapsedMs(u: *Uplink, since: Io.Timestamp) i64 {
        return since.durationTo(Io.Clock.awake.now(u.io)).toMilliseconds();
    }

    /// Waits until the hook was told `what` for the `n`th time.
    fn told(u: *Uplink, what: root.link.Change, n: u32) !void {
        const io = u.io;
        const began = Io.Clock.awake.now(io);
        while (u.said[@backingInt(what)].load(.acquire) < n) {
            if (u.elapsedMs(began) > 10_000) return error.NeverTold;
            try io.sleep(.fromMilliseconds(2), .awake);
        }
    }

    /// Waits until the link's count `field` is `want`.
    fn settles(u: *Uplink, comptime field: []const u8, want: u64) !void {
        const io = u.io;
        const began = Io.Clock.awake.now(io);
        while (@field(u.link.stats(), field) != want) {
            if (u.elapsedMs(began) > 10_000) {
                std.debug.print("  the link's {s} is {d}, not {d}\n", .{ field, @field(u.link.stats(), field), want });
                return error.NeverSettled;
            }
            try io.sleep(.fromMilliseconds(2), .awake);
        }
    }
};

test "a link carries packets between a device and its tunnel both ways, tells what the proxy says, and holds back what the proxy would drop" {
    for (carriers) |how| {
        var rig: Rig = undefined;
        try rig.start(how);
        defer rig.stop();
        errdefer std.debug.print("  over {s}\n", .{carrierName(how)});
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        var u: Uplink = undefined;
        try u.start(rig.threaded.io(), &t);
        defer u.stop();
        try u.told(.assigned, 1);
        try u.told(.routes, 1);
        try testing.expectEqual(2, u.link.assigned().len);
        try testing.expect(u.link.assigned()[0].eql(p("10.9.0.2/32")) and u.link.assigned()[1].eql(p("fd00:9::2/128")));
        try expectRoutes(u.link.routes(), &routes);

        var out: [1600]u8 = undefined;
        var got: [1600]u8 = undefined;
        const sent = make.udp4(&out, client4, host4, 4000, 53, "from the host");
        try testing.expectEqual(.sent, u.host.write(sent));
        try testing.expectEqualSlices(u8, sent, try rig.forwarded(&got));
        const back = make.udp4(&out, host4, client4, 53, 4000, "to the host");
        try rig.arrives(back);
        try testing.expectEqualSlices(u8, back, try peers.hears(u.host, &got));
        const sent6 = make.ip6(&out, client6, host6, 17, &.{}, "from the host");
        try testing.expectEqual(.sent, u.host.write(sent6));
        try testing.expectEqualSlices(u8, sent6, try rig.forwarded(&got));
        const back6 = make.ip6(&out, host6, client6, 17, &.{}, "to the host");
        try rig.arrives(back6);
        try testing.expectEqualSlices(u8, back6, try peers.hears(u.host, &got));
        try u.settles("to_proxy", 2);
        try u.settles("to_device", 2);

        // What the proxy would drop does not leave: another source, what is not routed, what is no packet, and
        // what is longer than the device's packets are.
        _ = u.host.write(make.udp4(&out, .{ 10, 9, 0, 3 }, host4, 4000, 53, "not its address"));
        try u.settles("bad_source", 1);
        // What an interface sends by itself: from its link-local address, to every router.
        _ = u.host.write(make.ip6(&out, ip6("fe80::1"), ip6("ff02::2"), 58, &.{}, "solicit"));
        try u.settles("bad_source", 2);
        _ = u.host.write(make.udp4(&out, client4, .{ 203, 0, 113, 1 }, 4000, 53, "not routed"));
        try u.settles("bad_destination", 1);
        _ = u.host.write(make.ip4(&out, client4, .{ 198, 51, 100, 1 }, 6, "not this protocol"));
        try u.settles("bad_destination", 2);
        _ = u.host.write("no packet");
        try u.settles("malformed", 1);
        _ = u.host.write(make.udp4(&out, client4, host4, 4000, 53, long[0..1473]));
        try u.settles("too_long", 1);
        var more: u64 = 0;
        if (t.datagrams != null) {
            // Within the device's limit and beyond what a QUIC datagram of the path takes.
            _ = u.host.write(make.udp4(&out, client4, host4, 4000, 53, long[0..1472]));
            try u.settles("too_long", 2);
        } else {
            // In capsules the longest packet of the device goes whole.
            const most = make.udp4(&out, client4, host4, 4000, 53, long[0..1472]);
            try testing.expectEqual(.sent, u.host.write(most));
            try testing.expectEqualSlices(u8, most, try rig.forwarded(&got));
            more = 1;
        }
        try rig.settles("to_device", 2 + more); // counted after the write
        try testing.expectEqual(0, rig.dropped());

        // A request beside the running link: the answer is told, and a refusal is no address.
        try testing.expectEqual(1, try u.link.request(&.{p("10.9.0.77/32")}));
        try u.told(.assigned, 2);
        try testing.expectEqual(2, u.link.assigned().len);
        // What the proxy is told it may send from is read there, and changes nothing.
        try u.link.assign(&.{.{ .prefix = p("172.16.0.0/16") }});
        const again = make.udp4(&out, client4, host4, 4000, 53, "and on");
        try testing.expectEqual(.sent, u.host.write(again));
        try testing.expectEqualSlices(u8, again, try rig.forwarded(&got));

        // Stopped, it returns without an error, and the tunnel is over.
        u.link.stop();
        try u.join();
        try rig.settles("open", 0);
        try testing.expectEqual(3 + more, u.link.stats().to_proxy);
    }
}

test "a link ends with an error when its device fails, over datagrams and over capsules" {
    for (carriers) |how| {
        var rig: Rig = undefined;
        try rig.start(how);
        defer rig.stop();
        errdefer std.debug.print("  over {s}\n", .{carrierName(how)});
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        var u: Uplink = undefined;
        try u.start(rig.threaded.io(), &t);
        defer u.stop();
        try u.told(.assigned, 1);
        // The host's end goes: the next packet for it finds the device of no use.
        _ = linux.close(u.wire[1]);
        u.wire[1] = -1;
        var out: [64]u8 = undefined;
        try rig.arrives(make.udp4(&out, host4, client4, 53, 4000, "anybody?"));
        try testing.expectError(error.DeviceGone, u.join());
        try testing.expectEqual(0, u.link.stats().to_device);
        try rig.settles("open", 0);
    }
}

test "a link whose tunnel the proxy ends returns, and without an error" {
    for (comptime built(&.{ .{ .proxy = with(.{ .idle_ms = 150 }) }, .{ .over = .h1, .proxy = with(.{ .idle_ms = 150 }) } })) |how| {
        var rig: Rig = undefined;
        try rig.start(how);
        defer rig.stop();
        errdefer std.debug.print("  over {s}\n", .{carrierName(how)});
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        var u: Uplink = undefined;
        try u.start(rig.threaded.io(), &t);
        defer u.stop();
        try rig.settles("ended_idle", 1);
        // The proxy's end of the stream is the tunnel's end, and no failure.
        try u.join();
        try rig.settles("open", 0);
    }
}

test "a link returns when the proxy ends a tunnel of capsules that it took no more packets of" {
    const io = testing.io;
    const head = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\n\r\n";
    var canned: peers.Canned = undefined;
    try canned.startDeaf(head ++ assign_one ++ routes_one);
    defer canned.stop();
    var client: http.Client = .init(io, gpa, .{});
    defer client.deinit();
    var template_buf: [128]u8 = undefined;
    const template: root.Template = try .parse(try std.mem.print(&template_buf, "http://127.0.0.1:{d}{s}", .{ canned.port, root.default_path }));
    var t = try root.connect(&client, template, .{}, .{ .cleartext = true });
    defer t.deinit();
    var u: Uplink = undefined;
    try u.start(io, &t);
    defer u.stop();
    try u.told(.routes, 1);

    // Packets of the host until the stream takes no more of them: the thread of the device then stands in a
    // write, with the device's own queue full behind it.
    var out: [1500]u8 = undefined;
    const ip = make.udp4(&out, .{ 10, 9, 0, 2 }, .{ 192, 0, 2, 1 }, 4000, 53, long[0..1400]);
    const began = Io.Clock.awake.now(io);
    var last: u64 = 0;
    var still: u32 = 0;
    while (still < 150) {
        if (u.elapsedMs(began) > 20_000) return error.NeverFull;
        while (u.host.write(ip) == .sent) {}
        try io.sleep(.fromMilliseconds(1), .awake);
        const now = u.link.stats().to_proxy;
        still = if (now == last) still + 1 else 0;
        last = now;
    }
    try testing.expect(last > 0);
    // The proxy ends the tunnel without having read: the link is over, whatever its thread was doing.
    canned.release();
    try u.join();
}

test "an address of a pool that the handler gave to one client is passed over when the pool gives the next" {
    var rig: Rig = undefined;
    try rig.start(.{});
    defer rig.stop();
    // What the second place of the pool would give.
    rig.give = &.{p("10.9.0.3/32")};
    var first = try rig.open(.{}, .{});
    defer first.deinit();
    try greeted(&first);
    try expectAssigned(first.assigned(), &.{.{ .prefix = p("10.9.0.3/32") }});
    rig.give = null;
    var second = try rig.open(.{}, .{});
    defer second.deinit();
    try greeted(&second);
    try expectAssigned(second.assigned(), &.{ .{ .prefix = p("10.9.0.4/32") }, .{ .prefix = p("fd00:9::4/128") } });
    // The place that was passed over is free for a tunnel whose addresses collide with nobody's, and the next of
    // the pool goes on behind.
    var third = try rig.open(.{}, .{});
    defer third.deinit();
    try greeted(&third);
    try expectAssigned(third.assigned(), &.{ .{ .prefix = p("10.9.0.5/32") }, .{ .prefix = p("fd00:9::5/128") } });
    try testing.expectEqual(0, rig.proxy.stats().refused);
    // Each is reached at what it was given.
    var out: [64]u8 = undefined;
    var got: [64 + root.client.max_prefix_len]u8 = undefined;
    const to_first = make.udp4(&out, host4, .{ 10, 9, 0, 3 }, 53, 4000, "first");
    try rig.arrives(to_first);
    try testing.expectEqualSlices(u8, to_first, try take(&first, &got));
    const to_second = make.udp4(&out, host4, .{ 10, 9, 0, 4 }, 53, 4000, "second");
    try rig.arrives(to_second);
    try testing.expectEqualSlices(u8, to_second, try take(&second, &got));

    // A handler that gave the whole pool away leaves it nothing to give.
    var all: Rig = undefined;
    try all.start(.{ .proxy = with(.{ .pool6 = null }) });
    defer all.stop();
    all.give = &.{p("10.9.0.0/24")};
    var wide = try all.open(.{}, .{});
    defer wide.deinit();
    try greeted(&wide);
    all.give = null;
    const a = try all.ask(path, root.token);
    try testing.expectEqual(503, a.status);
    try testing.expectEqualStrings("connectip; error=proxy_internal_error", a.proxyStatus());
}

test "over HTTP/3 the client wants its HTTP/3 client named: nobody would hear the proxy's QUIC datagrams without it" {
    var rig: Rig = undefined;
    try rig.start(.{});
    defer rig.stop();
    var status: u16 = 0;
    try testing.expectError(error.Http3ClientNeeded, root.connect(&rig.client, rig.template, .{}, .{ .status = &status }));
    // The proxy had accepted: its tunnel ends with the reset.
    try testing.expectEqual(200, status);
    try rig.settles("opened", 1);
    try rig.settles("open", 0);
    // Named, the same client has its tunnel, and in QUIC datagrams.
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    try greeted(&t);
    try testing.expect(t.datagrams != null);
    try exchange(&rig, &t);
}

test "what is of one link does not go into a tunnel, and a tunnel carries nothing to it" {
    var rig: Rig = undefined;
    try rig.start(.{});
    defer rig.stop();
    rig.give_routes = &.{ .all4, .all6 };
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    try greeted(&t);
    var out: [128]u8 = undefined;
    var got: [128 + root.client.max_prefix_len]u8 = undefined;
    // From the device: sources that no router forwards from, to an address the client has.
    try rig.arrives(make.udp4(&out, .{ 169, 254, 7, 7 }, client4, 53, 4000, "link-local"));
    try rig.arrives(make.udp4(&out, .{ 127, 0, 0, 1 }, client4, 53, 4000, "loopback"));
    try rig.arrives(make.udp4(&out, .{ 0, 0, 0, 0 }, client4, 68, 67, "unspecified"));
    try rig.arrives(make.udp4(&out, .{ 224, 0, 0, 1 }, client4, 53, 4000, "multicast"));
    try rig.arrives(make.ip6(&out, ip6("fe80::1"), client6, 17, &.{}, "link-local"));
    try rig.settles("bad_source", 5);
    // From the client, with routes for everything: destinations that stay where they are.
    try t.send(make.udp4(&out, client4, .{ 169, 254, 7, 7 }, 4000, 53, "link-local"));
    try t.send(make.udp4(&out, client4, .{ 255, 255, 255, 255 }, 4000, 53, "broadcast"));
    try t.send(make.udp4(&out, client4, .{ 224, 0, 0, 251 }, 4000, 5353, "multicast"));
    try t.send(make.udp4(&out, client4, .{ 127, 0, 0, 1 }, 4000, 53, "loopback"));
    try t.send(make.udp4(&out, client4, .{ 0, 0, 0, 0 }, 4000, 53, "unspecified"));
    try t.send(make.ip6(&out, client6, ip6("ff02::1"), 17, &.{}, "multicast"));
    try t.send(make.ip6(&out, client6, ip6("::1"), 17, &.{}, "loopback"));
    try rig.settles("bad_destination", 7);
    try testing.expectEqual(0, rig.proxy.stats().to_device + rig.proxy.stats().to_client);
    // What is of no one link passes both ways.
    const sent = make.udp4(&out, client4, .{ 8, 8, 8, 8 }, 4000, 53, "anywhere");
    try t.send(sent);
    try testing.expectEqualSlices(u8, sent, try rig.forwarded(&got));
    const back = make.udp4(&out, .{ 8, 8, 8, 8 }, client4, 53, 4000, "and back");
    try rig.arrives(back);
    try testing.expectEqualSlices(u8, back, try take(&t, &got));
}

test "a proxy of longer packets carries them whole in capsules: to the last octet of its limit, and behind the longest Context ID" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h1, .proxy = with(.{ .max_packet = 4000 }) });
    defer rig.stop();
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    try greeted(&t);
    var payload: [3981]u8 = undefined;
    @memset(&payload, 'y');
    var out: [4100]u8 = undefined;
    var got: [4100]u8 = undefined;
    const most = make.ip4(&out, client4, host4, 17, payload[0..3980]);
    try testing.expectEqual(4000, most.len);
    try t.send(most);
    try testing.expectEqualSlices(u8, most, try rig.forwarded(&got));
    // The same behind Context ID 0 written in eight octets: the longest capsule that is a packet here.
    var raw: [8 + 4001]u8 = undefined;
    raw[0..8].* = .{ 0xc0, 0, 0, 0, 0, 0, 0, 0 };
    @memcpy(raw[8..][0..4000], most);
    try sendRaw(&t, raw[0 .. 8 + 4000]);
    try testing.expectEqualSlices(u8, most, try rig.forwarded(&got));
    // One octet more is read through and counted, behind that Context ID and behind the shortest.
    const longer = make.ip4(&out, client4, host4, 17, &payload);
    @memcpy(raw[8..], longer);
    try sendRaw(&t, &raw);
    try rig.settles("too_long", 1);
    try t.send(longer);
    try rig.settles("too_long", 2);
    // And the other way.
    const back = make.ip4(&out, host4, client4, 17, payload[0..3980]);
    try rig.arrives(back);
    try testing.expectEqualSlices(u8, back, try take(&t, &got));
    try rig.arrives(make.ip4(&out, host4, client4, 17, &payload));
    try rig.settles("too_long", 3);
    try testing.expectEqual(2, rig.proxy.stats().to_device);
    try testing.expectEqual(1, rig.proxy.stats().to_client);
}

test "over HTTP/1.1 under TLS a write to a client that takes nothing does not hold what that client sends" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h1s, .proxy = with(.{ .stall_ms = 0 }) });
    defer rig.stop();
    const io = rig.threaded.io();
    var out: [1500]u8 = undefined;
    const flood = make.udp4(&out, host4, client4, 53, 4000, long[0..1400]);
    // A few tunnels, one after the other: which of the two threads of a tunnel gets to the connection first is
    // not the same every time (without `share`, one tunnel in three still carried the client's packet).
    for (0..6) |round| {
        errdefer std.debug.print("  tunnel {d}\n", .{round});
        // The one before is gone with its connection.
        try rig.settles("open", 0);
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        try greeted(&t);
        // The client reads no more, and the network sends until the write of the stream's thread stands.
        const began = Io.Clock.awake.now(io);
        const before = rig.proxy.stats().to_client;
        const no_room = rig.proxy.stats().no_room;
        var last = before;
        var still: u32 = 0;
        while (still < 150) {
            if (rig.elapsedMs(began) > 20_000) return error.NeverFull;
            for (0..64) |_| _ = rig.net.write(flood);
            try io.sleep(.fromMilliseconds(1), .awake);
            const now = rig.proxy.stats().to_client;
            still = if (now == last) still + 1 else 0;
            last = now;
        }
        // Something was written before the write stood: the stream's thread is the one that stands, in a write.
        try testing.expect(last > before);
        try testing.expect(rig.proxy.stats().no_room > no_room);
        try testing.expectEqual(1, rig.proxy.stats().open);
        // What the client sends is read beside that write, and goes to the network.
        var small: [64]u8 = undefined;
        var got: [64]u8 = undefined;
        const sent = make.udp4(&small, client4, host4, 4000, 53, "past the write");
        try t.send(sent);
        try testing.expectEqualSlices(u8, sent, try rig.forwarded(&got));
    }
}

test "a place that a tunnel holds is not given to the next, whatever addresses that tunnel has" {
    var rig: Rig = undefined;
    try rig.start(.{});
    defer rig.stop();
    // The first place goes to a tunnel with an address of the handler's own; the second to one that was given
    // what the first place of the pool would give.
    rig.give = &.{p("10.77.0.5/32")};
    var a = try rig.open(.{}, .{});
    var a_open = true;
    defer if (a_open) a.deinit();
    try greeted(&a);
    rig.give = &.{p("10.9.0.2/32")};
    var b = try rig.open(.{}, .{});
    defer b.deinit();
    try greeted(&b);
    rig.give = null;
    // The first leaves. Its place is free, and the pool's address of that place is the second tunnel's: the next
    // tunnel gets neither that address nor the second one's place.
    try testing.expect(a.finish(10_000));
    a.deinit();
    a_open = false;
    try rig.settles("open", 1);
    var c = try rig.open(.{}, .{});
    defer c.deinit();
    try greeted(&c);
    try expectAssigned(c.assigned(), &.{ .{ .prefix = p("10.9.0.4/32") }, .{ .prefix = p("fd00:9::4/128") } });
    var out: [64]u8 = undefined;
    var got: [64 + root.client.max_prefix_len]u8 = undefined;
    const to_b = make.udp4(&out, host4, client4, 53, 4000, "second");
    try rig.arrives(to_b);
    try testing.expectEqualSlices(u8, to_b, try take(&b, &got));
    const to_c = make.udp4(&out, host4, .{ 10, 9, 0, 4 }, 53, 4000, "third");
    try rig.arrives(to_c);
    try testing.expectEqualSlices(u8, to_c, try take(&c, &got));
    try testing.expectEqual(0, rig.proxy.stats().no_tunnel);
}

test "packets of one side alone keep a tunnel from the idle limit, whichever side sends them and whatever carries them" {
    const Case = struct { how: Rig.How, inward: bool };
    for ([_]Case{
        .{ .how = .{ .proxy = with(.{ .idle_ms = 300 }) }, .inward = false },
        .{ .how = .{ .proxy = with(.{ .idle_ms = 300 }) }, .inward = true },
        .{ .how = .{ .over = .h1, .proxy = with(.{ .idle_ms = 300 }) }, .inward = true },
        .{ .how = .{ .over = .h2, .proxy = with(.{ .idle_ms = 300 }) }, .inward = false },
        .{ .how = .{ .over = .h2, .proxy = with(.{ .idle_ms = 300 }) }, .inward = true },
    }) |c| {
        var rig: Rig = undefined;
        try rig.start(c.how);
        defer rig.stop();
        errdefer std.debug.print("  over {s}, to the client: {}\n", .{ carrierName(c.how), c.inward });
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        try greeted(&t);
        const io = rig.threaded.io();
        var out: [128]u8 = undefined;
        var got: [128 + root.client.max_prefix_len]u8 = undefined;
        // Three idle times.
        const began = Io.Clock.awake.now(io);
        while (rig.elapsedMs(began) < 900) {
            if (c.inward) {
                try rig.arrives(make.udp4(&out, host4, client4, 53, 4000, "in use"));
                _ = try take(&t, &got);
            } else {
                try t.send(make.udp4(&out, client4, host4, 4000, 53, "in use"));
                _ = try rig.forwarded(&got);
            }
            try io.sleep(.fromMilliseconds(40), .awake);
        }
        try testing.expectEqual(1, rig.proxy.stats().open);
        try testing.expectEqual(0, rig.proxy.stats().ended_idle);
    }
}

test "what a client sends to a network that takes nothing finds no room, and is counted as that" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h1 });
    defer rig.stop();
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    try greeted(&t);
    var out: [64]u8 = undefined;
    const sent = make.udp4(&out, client4, host4, 4000, 53, "is anybody there");
    // Nobody reads the far end of the device: it holds what it holds, and the rest is dropped.
    const n = 2000;
    for (0..n) |_| try t.send(sent);
    const io = rig.threaded.io();
    const began = Io.Clock.awake.now(io);
    while (rig.proxy.stats().to_device + rig.proxy.stats().no_room != n) {
        if (rig.elapsedMs(began) > 10_000) return error.NeverSettled;
        try io.sleep(.fromMilliseconds(2), .awake);
    }
    const s = rig.proxy.stats();
    try testing.expect(s.no_room > 0 and s.to_device > 0);
    try testing.expect(!s.device_gone);
    try testing.expectEqual(1, s.open);
}

test "over HTTP/1.1 a tunnel ended for a client that took nothing is no error, though that client's stream stood inside a capsule" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h1, .proxy = with(.{ .stall_ms = 200 }) });
    defer rig.stop();
    const fd = try peers.rawTunnel(rig.server1.boundAddress().getPort(), "GET /.well-known/masque/ip/*/*/ HTTP/1.1\r\nHost: proxy.test\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\n\r\n");
    defer _ = linux.close(fd);
    try rig.settles("open", 1);
    // A capsule of five octets, and three of them.
    const half = "\x00\x05\x00ab";
    try testing.expectEqual(half.len, linux.sendto(fd, half.ptr, half.len, linux.MSG.NOSIGNAL, null, 0));
    var out: [1500]u8 = undefined;
    const flood = make.udp4(&out, host4, client4, 53, 4000, long[0..1400]);
    const io = rig.threaded.io();
    const began = Io.Clock.awake.now(io);
    while (rig.proxy.stats().open != 0) {
        if (rig.elapsedMs(began) > 15_000) return error.TunnelHeld;
        for (0..64) |_| _ = rig.net.write(flood);
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expectEqual(1, rig.proxy.stats().ended_stalled);
    // The proxy cut the stream itself: where the client's side stood then is not the client's fault.
    try testing.expectEqual(@as(?anyerror, null), try rig.served(1));
}

test "a tunnel ended for being idle is no error either, though its client's stream stood inside a capsule" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h1, .proxy = with(.{ .idle_ms = 150 }) });
    defer rig.stop();
    const fd = try peers.rawTunnel(rig.server1.boundAddress().getPort(), "GET /.well-known/masque/ip/*/*/ HTTP/1.1\r\nHost: proxy.test\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\n\r\n");
    defer _ = linux.close(fd);
    const half = "\x00\x05\x00ab";
    try testing.expectEqual(half.len, linux.sendto(fd, half.ptr, half.len, linux.MSG.NOSIGNAL, null, 0));
    try rig.settles("ended_idle", 1);
    try testing.expectEqual(@as(?anyerror, null), try rig.served(1));
    try testing.expectEqual(0, rig.proxy.stats().ended_stalled);
}

/// One tunnel with a link on it, a packet through both, and everything taken down again.
fn wholeLife(how: Rig.How) !void {
    var rig: Rig = undefined;
    try rig.start(how);
    defer rig.stop();
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    var u: Uplink = undefined;
    try u.start(rig.threaded.io(), &t);
    defer u.stop();
    try u.told(.routes, 1);
    var out: [64]u8 = undefined;
    var got: [64]u8 = undefined;
    const sent = make.udp4(&out, client4, host4, 4000, 53, "once");
    try testing.expectEqual(.sent, u.host.write(sent));
    try testing.expectEqualSlices(u8, sent, try rig.forwarded(&got));
    u.link.stop();
    try u.join();
    try rig.settles("open", 0);
    try testing.expectEqual(@as(?anyerror, null), try rig.served(1));
}

test "what a proxy, a tunnel and a link opened is closed when they are over" {
    for ([_]Rig.How{ .{ .over = .h1 }, .{ .over = .h2 } }) |how| {
        // Once so that whatever the first use of anything opens and keeps is there, and once to count.
        try wholeLife(how);
        const before = peers.openDescriptors();
        try wholeLife(how);
        try testing.expectEqual(before, peers.openDescriptors());
    }
}

test "over HTTP/2 forty tunnels of one connection hold no handler, and each packet of the network goes to the one it is for" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h2, .max_handlers = 1 });
    defer rig.stop();
    var tunnels: [40]root.Tunnel = undefined;
    var n: usize = 0;
    defer for (tunnels[0..n]) |*t| t.deinit();
    while (n < tunnels.len) : (n += 1) tunnels[n] = try rig.open(.{}, .{});
    try testing.expectEqual(@as(?anyerror, null), try rig.served(40));
    try testing.expectEqual(40, rig.proxy.stats().open);
    try testing.expectEqual(.http2, tunnels[0].res.proto());
    var out: [128]u8 = undefined;
    var got: [128]u8 = undefined;
    for (&tunnels, 0..) |*t, i| {
        try greeted(t);
        const mine: [4]u8 = .{ 10, 9, 0, @intCast(i + 2) };
        const sent = make.udp4(&out, mine, host4, 4000, 53, &mine);
        try t.send(sent);
        try testing.expectEqualSlices(u8, sent, try rig.forwarded(&got));
    }
    // All before the first is read, in another order than the tunnels came.
    for (0..tunnels.len) |k| {
        const to: [4]u8 = .{ 10, 9, 0, @intCast((k * 7) % tunnels.len + 2) };
        try rig.arrives(make.udp4(&out, host4, to, 53, 4000, &to));
    }
    for (&tunnels, 0..) |*t, i| {
        const mine: [4]u8 = .{ 10, 9, 0, @intCast(i + 2) };
        try testing.expectEqualSlices(u8, make.udp4(&out, host4, mine, 53, 4000, &mine), try take(t, &got));
    }
    for (&tunnels, 0..) |*t, i| if (i % 2 == 0) try testing.expect(t.finish(10_000));
    try rig.settles("open", 20);
    try rig.arrives(make.udp4(&out, host4, client4, 53, 4000, "too late"));
    try rig.settles("no_tunnel", 1);
    try rig.arrives(make.udp4(&out, host4, .{ 10, 9, 0, 3 }, 53, 4000, "still here"));
    _ = try take(&tunnels[1], &got);
    try testing.expectEqual(1, rig.dropped());
}

/// Packets of the network for `client4`, whose client reads none, until the tunnel has no room for the smallest.
fn fill(rig: *Rig) !void {
    const io = rig.threaded.io();
    const began = Io.Clock.awake.now(io);
    var out: [1500]u8 = undefined;
    for ([_]usize{ 1400, 1 }) |n| {
        const packet = make.udp4(&out, host4, client4, 53, 4000, long[0..n]);
        const before = rig.proxy.stats().no_room;
        while (rig.proxy.stats().no_room < before + 100) {
            if (rig.elapsedMs(began) > 20_000) return error.NeverFull;
            for (0..20) |_| _ = rig.net.write(packet);
            try io.sleep(.fromMilliseconds(1), .awake);
        }
    }
}

test "over HTTP/2 a client that takes nothing loses packets and holds nobody up, and a question it asks then is answered when it reads" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h2 });
    defer rig.stop();
    var deaf = try rig.open(.{}, .{});
    defer deaf.deinit();
    try greeted(&deaf);
    var other = try rig.open(.{}, .{});
    defer other.deinit();
    try greeted(&other);
    try fill(&rig);
    // Longer as an answer than the smallest packet was as a capsule.
    const three = [_]netaddr.Prefix{ p("0.0.0.0/32"), p("10.9.0.77/32"), p("::/128") };
    for (0..3) |_| _ = try deaf.request(&three);
    var out: [128]u8 = undefined;
    var got: [2048]u8 = undefined;
    const sent = make.udp4(&out, client4, host4, 4000, 53, "behind the question");
    try deaf.send(sent);
    try testing.expectEqualSlices(u8, sent, try rig.forwarded(&got));
    const back = make.udp4(&out, host4, .{ 10, 9, 0, 3 }, 53, 4000, "for the other");
    try rig.arrives(back);
    try testing.expectEqualSlices(u8, back, try take(&other, &got));
    // Every packet that was carried is whole, and the answers come by themselves, in their order: nothing else is
    // sent meanwhile.
    for ([_]u62{ 1, 4, 7 }) |first| {
        while (true) switch ((try deaf.next(&got)).?) {
            .packet => |ip| try testing.expect(ip.len == 1428 or ip.len == 29),
            .assigned => break,
            else => return error.NotAsked,
        };
        try testing.expectEqual(3, deaf.assigned().len);
        try testing.expectEqual(first, deaf.assigned()[0].request_id);
    }
    const again = make.udp4(&out, host4, client4, 53, 4000, "once more");
    try rig.arrives(again);
    try testing.expectEqualSlices(u8, again, try take(&deaf, &got));
    try testing.expectEqual(2, rig.proxy.stats().open);

    // Four answers wait for it. One that asks once more and takes none at all is given up.
    try fill(&rig);
    for (0..4) |_| _ = try deaf.request(&three);
    const behind = make.udp4(&out, client4, host4, 4000, 53, "behind four");
    try deaf.send(behind);
    try testing.expectEqualSlices(u8, behind, try rig.forwarded(&got));
    try testing.expectEqual(0, rig.proxy.stats().ended_stalled);
    _ = try deaf.request(&three);
    try rig.settles("open", 1);
    try testing.expectEqual(1, rig.proxy.stats().ended_stalled);
    try rig.arrives(make.udp4(&out, host4, .{ 10, 9, 0, 3 }, 53, 4000, "for the other"));
    _ = try take(&other, &got);
}

test "over HTTP/2 a client that leaves with more than a thousand packets on their way to it takes no other tunnel with it" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h2 });
    defer rig.stop();
    const io = rig.threaded.io();
    var stays = try rig.open(.{}, .{});
    defer stays.deinit();
    try greeted(&stays);
    {
        var leaves = try rig.open(.{}, .{});
        defer leaves.deinit();
        try greeted(&leaves);
        var out: [64]u8 = undefined;
        const small = make.udp4(&out, host4, .{ 10, 9, 0, 3 }, 53, 4000, "a");
        try rig.arrives(small);
        // Nobody reads the connection meanwhile: all of them are in front of what comes after.
        const began = Io.Clock.awake.now(io);
        while (rig.proxy.stats().to_client < 1300) {
            if (rig.elapsedMs(began) > 20_000) return error.NeverSent;
            for (0..20) |_| _ = rig.net.write(small);
            try io.sleep(.fromMilliseconds(1), .awake);
        }
    }
    var out: [64]u8 = undefined;
    var got: [64]u8 = undefined;
    const ip = make.udp4(&out, host4, client4, 53, 4000, "for who stays");
    try rig.arrives(ip);
    try testing.expectEqualSlices(u8, ip, try take(&stays, &got));
    try rig.settles("open", 1);
}

test "over HTTP/2 a connection outlives every tunnel its client closes on it" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h2 });
    defer rig.stop();
    var stays = try rig.open(.{}, .{});
    defer stays.deinit();
    try greeted(&stays);
    // More than the server lets a client reset requests.
    for (0..150) |_| {
        var t = try rig.open(.{}, .{});
        t.deinit();
    }
    var out: [64]u8 = undefined;
    var got: [64]u8 = undefined;
    const ip = make.udp4(&out, host4, client4, 53, 4000, "for who stays");
    try rig.arrives(ip);
    try testing.expectEqualSlices(u8, ip, try take(&stays, &got));
    try rig.settles("open", 1);
}

test "over HTTP/2 a tunnel is ended for being idle inside a capsule too, and also when its device is gone" {
    for ([_]bool{ false, true }) |gone| {
        var rig: Rig = undefined;
        try rig.start(.{ .over = .h2, .proxy = with(.{ .idle_ms = 200 }) });
        defer rig.stop();
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        try greeted(&t);
        if (gone) {
            _ = linux.close(rig.wire[1]);
            rig.wire[1] = -1;
            var out: [64]u8 = undefined;
            try t.send(make.udp4(&out, client4, host4, 4000, 53, "anybody?"));
            try rig.gone();
        }
        try t.up.writer().writeAll("\x00\x05\x00ab");
        try t.up.flush();
        try rig.settles("ended_idle", 1);
        try rig.expectOver(&t, 1, null);
        var buf: [64]u8 = undefined;
        try testing.expectEqual(null, try t.next(&buf)); // in order, and not reset
    }
}

test "over HTTP/2 clients come and go while the network sends to all of them, and nothing of them stays" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h2, .proxy = with(.{ .idle_ms = 1 }) });
    defer rig.stop();
    const Caller = struct {
        fn run(r: *Rig, how: usize, failed: *?anyerror) void {
            for (0..25) |i| {
                var t = r.open(.{}, .{}) catch |err| {
                    failed.* = err;
                    return;
                };
                // By turns without a word, in order, and when the proxy finds it idle.
                if ((i + how) % 3 == 0) _ = t.finish(10_000);
                if ((i + how) % 3 == 1) r.threaded.io().sleep(.fromMilliseconds(3), .awake) catch {};
                t.deinit();
            }
        }
    };
    var done: std.atomic.Value(bool) = .init(false);
    const Network = struct {
        fn run(r: *Rig, over: *const std.atomic.Value(bool)) void {
            var out: [128]u8 = undefined;
            while (!over.load(.acquire)) for (2..6) |last| {
                _ = r.net.write(make.udp4(&out, host4, .{ 10, 9, 0, @intCast(last) }, 53, 4000, "to whoever it is"));
            };
        }
    };
    const network = try std.Thread.spawn(.{}, Network.run, .{ &rig, &done });
    var callers: [3]std.Thread = undefined;
    var n: usize = 0;
    defer {
        for (callers[0..n]) |c| c.join();
        done.store(true, .release);
        network.join();
    }
    var failed: [callers.len]?anyerror = @splat(null);
    while (n < callers.len) : (n += 1) callers[n] = try std.Thread.spawn(.{}, Caller.run, .{ &rig, n, &failed[n] });
    while (n > 0) : (n -= 1) callers[n - 1].join();
    for (failed) |f| try testing.expectEqual(null, f);
    // All of them had a tunnel, and every place is free again.
    try rig.settles("open", 0);
    try testing.expectEqual(75, rig.proxy.stats().opened);
    for (rig.proxy.slots) |s| try testing.expectEqual(null, s);
}

test "a tunnel of QUIC datagrams whose request the proxy reset says so to who waits for a packet" {
    var rig: Rig = undefined;
    try rig.start(.{});
    defer rig.stop();
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    try greeted(&t);
    try testing.expect(t.datagrams != null);
    // An ADDRESS_REQUEST without an entry: the proxy resets the stream.
    try t.up.writer().writeAll("\x02\x00");
    try t.up.flush();
    try testing.expectEqual(@as(?anyerror, error.Malformed), try rig.served(1));
    var buf: [64]u8 = undefined;
    try testing.expectError(error.Closed, t.receive(&buf));
}

const switching = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\n\r\n";

test "the client keeps as many ranges as a proxy may say, from the longest capsule that is kept" {
    const io = testing.io;
    var list: [capsule.max_routes]root.Route = undefined;
    for (&list, 0..) |*r, i| {
        var network = ip6("2001:db8::");
        network[5] = @intCast(i);
        r.* = .of(.{ .addr = .{ .v6 = network }, .bits = 48 }, 0);
    }
    var value: [capsule.max_value_len]u8 = undefined;
    const bytes = try capsule.writeRoutes(&value, &list);
    try testing.expectEqual(capsule.max_value_len, bytes.len);
    var answer_buf: [switching.len + 8 + capsule.max_value_len]u8 = undefined;
    var w: Io.Writer = .fixed(&answer_buf);
    try w.writeAll(switching);
    try capsule.write(&w, capsule.route_advertisement, bytes);
    var canned: peers.Canned = undefined;
    try canned.start(w.buffered(), true);
    defer canned.stop();
    var client: http.Client = .init(io, gpa, .{});
    defer client.deinit();
    var template_buf: [128]u8 = undefined;
    const template: root.Template = try .parse(try std.mem.print(&template_buf, "http://127.0.0.1:{d}{s}", .{ canned.port, root.default_path }));
    var t = try root.connect(&client, template, .{}, .{ .cleartext = true });
    defer t.deinit();
    var buf: [8]u8 = undefined;
    try testing.expect((try t.next(&buf)).? == .routes);
    try expectRoutes(t.routes(), &list);
    try testing.expectEqual(null, try t.next(&buf));
}

fn never(_: ?*anyopaque, _: http.Url, _: http.Url) bool {
    return false;
}

fn always(_: ?*anyopaque, _: http.Url, _: http.Url) bool {
    return true;
}

test "the client asks its filter before the proxy is dialed: one that says no sends nothing" {
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h1 });
    defer rig.stop();
    try testing.expectError(error.RedirectRefused, rig.open(.{}, .{ .destination_filter = .{ .allow = never } }));
    try testing.expectEqual(0, rig.client.dialCount());
    var t = try rig.open(.{}, .{ .destination_filter = .{ .allow = always } });
    defer t.deinit();
    try greeted(&t);
    try testing.expectEqual(1, rig.proxy.stats().opened);
    try testing.expectEqual(0, rig.proxy.stats().refused);
}

test "a link whose packets the stream takes no more ends with that as its error, wherever the proxy's side of the stream stood" {
    const io = testing.io;
    // The second answer ends inside a capsule.
    for ([_][]const u8{ switching ++ assign_one ++ routes_one, switching ++ assign_one ++ routes_one ++ "\x00\x05\x00ab" }) |answer| {
        var canned: peers.Canned = undefined;
        try canned.startDeaf(answer);
        defer {
            canned.release();
            canned.stop();
        }
        var client: http.Client = .init(io, gpa, .{});
        defer client.deinit();
        var template_buf: [128]u8 = undefined;
        const template: root.Template = try .parse(try std.mem.print(&template_buf, "http://127.0.0.1:{d}{s}", .{ canned.port, root.default_path }));
        var t = try root.connect(&client, template, .{}, .{ .cleartext = true });
        defer t.deinit();
        var u: Uplink = undefined;
        try u.start(io, &t);
        defer u.stop();
        try u.told(.routes, 1);
        // This side of the connection takes no more writes, and the proxy is told nothing of it: the next packet
        // of the host finds that out, while the proxy's side of the stream is as it was.
        const fd = peers.connectedTo(canned.port) orelse return error.NoConnection;
        try testing.expectEqual(.SUCCESS, linux.errno(linux.shutdown(fd, linux.SHUT.WR)));
        var out: [64]u8 = undefined;
        try testing.expectEqual(.sent, u.host.write(make.udp4(&out, .{ 10, 9, 0, 2 }, .{ 192, 0, 2, 1 }, 4000, 53, "to nobody")));
        try testing.expectError(error.Closed, u.join());
        try testing.expectEqual(0, u.link.stats().to_proxy);
    }
}

test "a link tells that the proxy asks for addresses, and counts a packet of the proxy's that no buffer holds" {
    const io = testing.io;
    // A DATAGRAM capsule one octet longer than the longest packet behind the longest Context ID, and a packet.
    const too_long = root.client.max_prefix_len + root.packet.max_len + 1;
    var out: [64]u8 = undefined;
    const ours = make.udp4(&out, .{ 192, 0, 2, 1 }, .{ 10, 9, 0, 2 }, 53, 4000, "the next one");
    var answer_buf: [switching.len + 128 + too_long]u8 = undefined;
    var w: Io.Writer = .fixed(&answer_buf);
    try w.writeAll(switching ++ assign_one ++ routes_one ++ request_one);
    var header: [stream.max_header_len]u8 = undefined;
    try w.writeAll(stream.writeHeader(&header, stream.datagram, too_long));
    try w.splatByteAll(0, too_long);
    try w.writeAll(stream.writeHeader(&header, stream.datagram, @intCast(1 + ours.len)));
    try w.writeByte(0);
    try w.writeAll(ours);
    var canned: peers.Canned = undefined;
    try canned.start(w.buffered(), false);
    defer canned.stop();
    var client: http.Client = .init(io, gpa, .{});
    defer client.deinit();
    var template_buf: [128]u8 = undefined;
    const template: root.Template = try .parse(try std.mem.print(&template_buf, "http://127.0.0.1:{d}{s}", .{ canned.port, root.default_path }));
    var t = try root.connect(&client, template, .{}, .{ .cleartext = true });
    defer t.deinit();
    var u: Uplink = undefined;
    try u.start(io, &t);
    defer u.stop();
    try u.told(.requested, 1);
    try u.settles("too_long", 1);
    var got: [64]u8 = undefined;
    try testing.expectEqualSlices(u8, ours, try peers.hears(u.host, &got));
    try u.settles("to_device", 1);
    try expectAssigned(t.requested(), &.{.{ .request_id = 1, .prefix = p("0.0.0.0/32") }});
}

test "a link ends with the proxy's breach of a rule as its error" {
    const io = testing.io;
    const cases = [_]struct { answer: []const u8, fails: anyerror }{
        .{ .answer = switching ++ assign_one ++ routes_unordered, .fails = error.Malformed },
        // A ROUTE_ADVERTISEMENT longer than any that is kept, by its length alone.
        .{ .answer = switching ++ assign_one ++ "\x03\x48\x81", .fails = error.TooMany },
    };
    for (cases) |c| {
        errdefer std.debug.print("  wants {t}\n", .{c.fails});
        var canned: peers.Canned = undefined;
        try canned.start(c.answer, false);
        defer canned.stop();
        var client: http.Client = .init(io, gpa, .{});
        defer client.deinit();
        var template_buf: [128]u8 = undefined;
        const template: root.Template = try .parse(try std.mem.print(&template_buf, "http://127.0.0.1:{d}{s}", .{ canned.port, root.default_path }));
        var t = try root.connect(&client, template, .{}, .{ .cleartext = true });
        defer t.deinit();
        var u: Uplink = undefined;
        try u.start(io, &t);
        defer u.stop();
        try testing.expectError(c.fails, u.join());
        try testing.expectEqual(1, u.link.assigned().len);
    }
}

test "what finds no room is counted as that by a link: at a device nobody reads, and in the queue of its connection" {
    // To a host that takes nothing of its device.
    {
        var rig: Rig = undefined;
        try rig.start(.{ .over = .h1 });
        defer rig.stop();
        var t = try rig.open(.{}, .{});
        defer t.deinit();
        var u: Uplink = undefined;
        try u.start(rig.threaded.io(), &t);
        defer u.stop();
        try u.told(.assigned, 1);
        var out: [64]u8 = undefined;
        const for_host = make.udp4(&out, host4, client4, 53, 4000, "is anybody there");
        const io = rig.threaded.io();
        const began = Io.Clock.awake.now(io);
        while (u.link.stats().no_room == 0) {
            if (rig.elapsedMs(began) > 10_000) return error.NeverDropped;
            for (0..64) |_| _ = rig.net.write(for_host);
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        const s = u.link.stats();
        try testing.expect(s.to_device > 0);
        try testing.expectEqual(0, s.too_long + s.malformed + s.bad_destination);
    }
    // From a host that sends more at once than the connection queues for one request.
    var rig: Rig = undefined;
    try rig.start(.{});
    defer rig.stop();
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    try testing.expect(t.datagrams != null);
    var u: Uplink = undefined;
    try u.start(rig.threaded.io(), &t);
    defer u.stop();
    try u.told(.routes, 1);
    var out: [1000]u8 = undefined;
    const burst = make.udp4(&out, client4, host4, 4000, 53, long[0..900]);
    const io = rig.threaded.io();
    const began = Io.Clock.awake.now(io);
    while (u.link.stats().no_room == 0) {
        if (rig.elapsedMs(began) > 10_000) return error.NeverDropped;
        while (u.host.write(burst) == .sent) {}
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    const s = u.link.stats();
    try testing.expect(s.to_proxy > 0);
    try testing.expectEqual(0, s.too_long + s.malformed + s.bad_source + s.bad_destination);
}

test "a link whose device gives nothing more ends with that as its error" {
    // A pipe of packets: what is written to its one end is a packet at the other, and that end ends with it.
    var fds: [2]linux.fd_t = undefined;
    try testing.expectEqual(.SUCCESS, linux.errno(linux.pipe2(&fds, .{ .DIRECT = true, .CLOEXEC = true })));
    defer _ = linux.close(fds[0]);
    var writer_open = true;
    defer if (writer_open) {
        _ = linux.close(fds[1]);
    };
    var rig: Rig = undefined;
    try rig.start(.{ .over = .h1 });
    defer rig.stop();
    var t = try rig.open(.{}, .{});
    defer t.deinit();
    var u: Uplink = undefined;
    try u.startOn(rig.threaded.io(), &t, fds[0]);
    defer u.stop();
    try u.told(.routes, 1);
    // It is a device that works: a packet goes through.
    var out: [64]u8 = undefined;
    var got: [64]u8 = undefined;
    const sent = make.udp4(&out, client4, host4, 4000, 53, "from the pipe");
    try testing.expectEqual(sent.len, linux.write(fds[1], sent.ptr, sent.len));
    try testing.expectEqualSlices(u8, sent, try rig.forwarded(&got));
    _ = linux.close(fds[1]);
    writer_open = false;
    try testing.expectError(error.DeviceGone, u.join());
    try rig.settles("open", 0);
}
