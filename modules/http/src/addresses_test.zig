// SPDX-License-Identifier: MIT

//! `RequestOptions.addresses` end to end, on loopback: where the connection
//! goes, what the pool may hand out, what a redirect takes along, and what
//! refuses the option. The host of most URLs is under `.invalid`, so a request
//! that looked it up would reach no server.

const std = @import("std");
const testing = std.testing;
const net = std.Io.net;
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");

const Client = @import("Client.zig");
const Server = @import("Server.zig");

/// Answers "<name> <Host>"; `/away?<port>` redirects to another origin,
/// `/near` to another path of this one, `/open` answers head first.
fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    const name: *const []const u8 = @ptrCast(@alignCast(req.context.?));
    var buf: [128]u8 = undefined;
    if (std.mem.eql(u8, req.path, "/near")) {
        rw.status = 302;
        try rw.setHeader("Location", "/who");
        return rw.writeAll("");
    }
    if (std.mem.eql(u8, req.path, "/away")) {
        rw.status = 302;
        try rw.setHeader("Location", req.header("x-to").?);
        return rw.writeAll("");
    }
    try rw.writeAll(try std.mem.print(&buf, "{s} {s}", .{ name.*, req.header("host") orelse "-" }));
}

fn serve(s: *Server) void {
    s.serve() catch {};
}

const Origin = struct {
    name: []const u8,
    server: Server,
    thread: std.Thread,
    address: net.IpAddress,

    fn start(o: *Origin, io: std.Io, name: []const u8, ip: []const u8, tls: ?Server.TlsOptions) !void {
        o.name = name;
        o.server = Server.init(io, testing.allocator, .{ .handler = handler, .context = @ptrCast(&o.name), .addr = ip, .tls = tls });
        errdefer o.server.deinit();
        o.server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        o.address = try .parse(ip, o.server.boundAddress().getPort());
        o.thread = try std.Thread.spawn(.{}, serve, .{&o.server});
    }

    fn stop(o: *Origin) void {
        o.server.shutdown();
        o.thread.join();
        o.server.deinit();
    }

    fn port(o: *const Origin) u16 {
        return o.address.getPort();
    }
};

/// Two origins, "a" on 127.0.0.1 and "b" on 127.0.0.2.
const Pair = struct {
    threaded: std.Io.Threaded,
    a: Origin,
    b: Origin,

    fn start(p: *Pair) !void {
        p.threaded = .init(testing.allocator, .{});
        errdefer p.threaded.deinit();
        try p.a.start(p.threaded.io(), "a", "127.0.0.1", null);
        errdefer p.a.stop();
        try p.b.start(p.threaded.io(), "b", "127.0.0.2", null);
    }

    fn stop(p: *Pair) void {
        p.b.stop();
        p.a.stop();
        p.threaded.deinit();
    }

    fn client(p: *Pair, options: Client.Options) Client {
        var o = options;
        o.connect_timeout_ms = 3000;
        o.total_timeout_ms = 10000;
        return .init(p.threaded.io(), testing.allocator, o);
    }
};

const url = "http://pinned.invalid/who";

fn expectBody(res: *Client.Response, want: []const u8) !void {
    const got = try res.readAllAlloc(testing.allocator, 256);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

fn expectGet(c: *Client, u: []const u8, options: Client.RequestOptions, want: []const u8) !void {
    var res = try c.request(.get, u, options);
    defer res.deinit();
    try expectBody(&res, want);
}

/// A port of 127.0.0.1 that refuses.
fn closedPort(io: std.Io) !net.IpAddress {
    const any = try net.IpAddress.parse("127.0.0.1", 0);
    var l = try any.listen(io, .{});
    defer l.deinit(io);
    return .{ .ip4 = .loopback(l.socket.address.getPort()) };
}

test "addresses: the connection goes to the address, the name stays the URL's; port 0 is the URL's" {
    var p: Pair = undefined;
    try p.start();
    defer p.stop();
    var c = p.client(.{});
    defer c.deinit();

    try expectGet(&c, url, .{ .addresses = &.{p.a.address} }, "a pinned.invalid");
    var buf: [64]u8 = undefined;
    const with_port = try std.mem.print(&buf, "http://other.invalid:{d}/who", .{p.b.port()});
    var zero = p.b.address;
    zero.setPort(0);
    var want: [64]u8 = undefined;
    try expectGet(&c, with_port, .{ .addresses = &.{zero} }, try std.mem.print(&want, "b other.invalid:{d}", .{p.b.port()}));
}

test "addresses: the next one after a failed connect, sixteen at most" {
    var p: Pair = undefined;
    try p.start();
    defer p.stop();
    var c = p.client(.{});
    defer c.deinit();
    const io = p.threaded.io();

    var list: [Client.max_addresses + 1]net.IpAddress = @splat(try closedPort(io));
    list[list.len - 1] = p.b.address;
    try testing.expectError(error.ConnectFailed, c.request(.get, url, .{ .addresses = &list }));
    list[list.len - 2] = p.b.address;
    try expectGet(&c, url, .{ .addresses = &list }, "b pinned.invalid");
}

test "addresses: a pooled connection to another address is never taken" {
    var p: Pair = undefined;
    try p.start();
    defer p.stop();
    var c = p.client(.{});
    defer c.deinit();
    const to_a: Client.RequestOptions = .{ .addresses = &.{p.a.address} };
    const to_b: Client.RequestOptions = .{ .addresses = &.{p.b.address} };

    try expectGet(&c, url, to_a, "a pinned.invalid");
    try expectGet(&c, url, to_b, "b pinned.invalid");
    try testing.expectEqual(2, c.dialCount());
    // Both are pooled, and each is taken by the request that allows it.
    try expectGet(&c, url, to_a, "a pinned.invalid");
    try expectGet(&c, url, to_b, "b pinned.invalid");
    try expectGet(&c, url, .{ .addresses = &.{ p.b.address, p.a.address } }, "b pinned.invalid");
    try testing.expectEqual(2, c.dialCount());
}

test "addresses: a connection made by a lookup is not taken by a pinned request, nor the other way" {
    var p: Pair = undefined;
    try p.start();
    defer p.stop();
    var c = p.client(.{});
    defer c.deinit();
    var buf: [64]u8 = undefined;
    const of_a = try std.mem.print(&buf, "http://127.0.0.1:{d}/who", .{p.a.port()});
    var host: [64]u8 = undefined;
    const a_says = try std.mem.print(&host, "a 127.0.0.1:{d}", .{p.a.port()});
    var host_b: [64]u8 = undefined;
    const b_says = try std.mem.print(&host_b, "b 127.0.0.1:{d}", .{p.a.port()});

    try expectGet(&c, of_a, .{ .addresses = &.{p.b.address} }, b_says);
    try expectGet(&c, of_a, .{}, a_says);
    // The same address as the unpinned connection has, but not known to be it.
    try expectGet(&c, of_a, .{ .addresses = &.{p.a.address} }, a_says);
    try testing.expectEqual(3, c.dialCount());
}

test "addresses: at max_conns_per_host a connection the request may not use makes room" {
    var p: Pair = undefined;
    try p.start();
    defer p.stop();
    var c = p.client(.{ .pool = .{ .max_conns_per_host = 1 } });
    defer c.deinit();

    try expectGet(&c, url, .{ .addresses = &.{p.a.address} }, "a pinned.invalid");
    try expectGet(&c, url, .{ .addresses = &.{p.b.address} }, "b pinned.invalid");
    try expectGet(&c, url, .{ .addresses = &.{p.a.address} }, "a pinned.invalid");
    try testing.expectEqual(3, c.dialCount());
}

test "addresses: a redirect on the same origin keeps them, one to another origin does not" {
    var p: Pair = undefined;
    try p.start();
    defer p.stop();
    var c = p.client(.{});
    defer c.deinit();
    const to_a: []const net.IpAddress = &.{p.a.address};

    try expectGet(&c, "http://pinned.invalid/near", .{ .addresses = to_a }, "a pinned.invalid");

    var buf: [64]u8 = undefined;
    const to_b = try std.mem.print(&buf, "http://127.0.0.2:{d}/who", .{p.b.port()});
    var want: [64]u8 = undefined;
    try expectGet(&c, "http://pinned.invalid/away", .{ .addresses = to_a, .headers = &.{.{ .name = "x-to", .value = to_b }} }, try std.mem.print(&want, "b 127.0.0.2:{d}", .{p.b.port()}));
}

test "addresses: requestPlain, requestStreaming, requestStreamingPlain and putFile take them" {
    var p: Pair = undefined;
    try p.start();
    defer p.stop();
    var c = p.client(.{});
    defer c.deinit();
    const o: Client.RequestOptions = .{ .addresses = &.{p.b.address} };

    var res = try c.requestPlain(.get, url, o);
    {
        defer res.deinit();
        try expectBody(&res, "b pinned.invalid");
    }
    // A connection to "a" in the pool, which none of them may take.
    try expectGet(&c, url, .{ .addresses = &.{p.a.address} }, "a pinned.invalid");
    inline for (.{ Client.requestStreaming, Client.requestStreamingPlain }) |start| {
        var up = try start(&c, .post, url, o, 3);
        try up.writer().writeAll("abc");
        var r = try up.finish();
        defer r.deinit();
        try expectBody(&r, "b pinned.invalid");
    }
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(p.threaded.io(), .{ .sub_path = "f", .data = "xyz" });
    try testing.expectEqual(200, try c.putFile(url, tmp.dir, "f", o));
    try testing.expectEqual(2, c.dialCount());
}

/// Answers one request of each connection and closes it without saying so.
const OneShot = struct {
    io: std.Io,
    listener: net.Server,

    fn run(s: *OneShot) void {
        for (0..2) |_| {
            const stream = s.listener.accept(s.io) catch return;
            defer stream.close(s.io);
            var rbuf: [1024]u8 = undefined;
            var sr = stream.reader(s.io, &rbuf);
            while (true) {
                const line = sr.interface.takeDelimiterInclusive('\n') catch return;
                if (line.len <= 2) break;
            }
            var sw = stream.writer(s.io, &.{});
            sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch return;
        }
    }
};

test "addresses: a redial after a dead pooled connection uses them" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const any = try net.IpAddress.parse("127.0.0.1", 0);
    var peer: OneShot = .{ .io = io, .listener = any.listen(io, .{}) catch |err| return testkit.loopbackSkip("listen failed ({t})", .{err}) };
    defer peer.listener.deinit(io);
    const t = try std.Thread.spawn(.{}, OneShot.run, .{&peer});
    defer t.join();
    var c: Client = .init(io, testing.allocator, .{ .total_timeout_ms = 10000 });
    defer c.deinit();
    const o: Client.RequestOptions = .{ .addresses = &.{.{ .ip4 = .loopback(peer.listener.socket.address.getPort()) }} };
    try expectGet(&c, url, o, "ok");
    try expectGet(&c, url, o, "ok");
    try testing.expectEqual(2, c.dialCount());
}

test "addresses: refused with a proxy for the URL, before anything is dialed" {
    var p: Pair = undefined;
    try p.start();
    defer p.stop();
    var buf: [64]u8 = undefined;
    var c = p.client(.{ .proxy = .{ .http = try std.mem.print(&buf, "http://127.0.0.1:{d}", .{p.a.port()}), .no_proxy = "direct.invalid" } });
    defer c.deinit();
    const o: Client.RequestOptions = .{ .addresses = &.{p.b.address} };

    try testing.expectError(error.InvalidOptions, c.request(.get, url, o));
    try testing.expectError(error.InvalidOptions, c.requestPlain(.get, url, o));
    try testing.expectError(error.InvalidOptions, c.requestStreaming(.post, url, o, 0));
    try testing.expectError(error.InvalidOptions, c.requestStreamingPlain(.post, url, o, 0));
    try testing.expectEqual(0, c.dialCount());
    // A host the proxy is not used for takes them.
    try expectGet(&c, "http://direct.invalid/who", o, "b direct.invalid");
}

test "addresses: a round tripper gets them only when it says it takes them" {
    const Tripper = struct {
        seen: [4]usize = undefined,
        n: usize = 0,

        fn roundTrip(ctx: ?*anyopaque, hc: *Client, req: Client.RoundTripRequest) Client.Error!Client.Response {
            const t: *@This() = @ptrCast(@alignCast(ctx.?));
            t.seen[t.n] = req.addresses.len;
            t.n += 1;
            if (t.n == 1) return hc.synthetic(.{ .status = 302, .headers = &.{.{ .name = "Location", .value = "/b" }} });
            if (t.n == 2) return hc.synthetic(.{ .status = 302, .headers = &.{.{ .name = "Location", .value = "http://other.invalid/" }} });
            return hc.synthetic(.{});
        }
    };
    var t: Tripper = .{};
    const o: Client.RequestOptions = .{ .addresses = &.{.{ .ip4 = .loopback(1) }} };
    var deaf: Client = .init(testing.io, testing.allocator, .{ .round_tripper = .{ .ctx = &t, .round_trip = Tripper.roundTrip } });
    defer deaf.deinit();
    try testing.expectError(error.InvalidOptions, deaf.request(.get, url, o));
    try testing.expectEqual(0, t.n);

    var c: Client = .init(testing.io, testing.allocator, .{ .round_tripper = .{ .ctx = &t, .round_trip = Tripper.roundTrip, .takes_addresses = true } });
    defer c.deinit();
    var res = try c.request(.get, url, o);
    res.deinit();
    try testing.expectEqualSlices(usize, &.{ 1, 1, 0 }, t.seen[0..t.n]);
}

test "addresses: over TLS a shared h2 connection to another address is never taken" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, kv.cert_pem, kv.key_pem);
    defer pair.deinit(testing.allocator);
    const ck = pair.certifiedKey();
    var prng = std.Random.DefaultPrng.init(0xadd2);
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random(), .alpn_protocols = &.{ "h2", "http/1.1" } };

    var a: Origin = undefined;
    try a.start(io, "a", "127.0.0.1", .{ .config = &cfg });
    defer a.stop();
    var b: Origin = undefined;
    try b.start(io, "b", "127.0.0.2", .{ .config = &cfg });
    defer b.stop();

    for ([_]u16{ 0, 1 }) |cap| {
        var c: Client = .init(io, testing.allocator, .{
            .tls = .{ .verify = .insecure_no_verify },
            .http2 = .alpn(),
            .connect_timeout_ms = 3000,
            .total_timeout_ms = 10000,
            .pool = .{ .max_conns_per_host = cap },
        });
        defer c.deinit();
        const u = "https://pinned.invalid/who";
        // The first response stays open: its connection is in use and shared.
        var first = try c.request(.get, u, .{ .addresses = &.{a.address} });
        defer first.deinit();
        try testing.expectEqual(.http2, first.proto());
        var second = try c.request(.get, u, .{ .addresses = &.{b.address} });
        defer second.deinit();
        try testing.expectEqual(.http2, second.proto());
        try expectBody(&second, "b pinned.invalid");
        // Without a cap the first connection is still there and shared again.
        try expectGet(&c, u, .{ .addresses = &.{a.address} }, "a pinned.invalid");
        try expectBody(&first, "a pinned.invalid");
        try testing.expectEqual(@as(usize, if (cap == 0) 2 else 3), c.dialCount());
    }
}

test "address_hint: a connection is made where the hint says, and is the origin's like any other" {
    var p: Pair = undefined;
    try p.start();
    defer p.stop();
    var c = p.client(.{});
    defer c.deinit();

    try expectGet(&c, url, .{ .address_hint = &.{p.a.address} }, "a pinned.invalid");
    // No request after it needs a lookup, which would find nothing: without a hint, and with another one, the
    // connection in the pool is taken and nothing is made.
    try expectGet(&c, url, .{}, "a pinned.invalid");
    try expectGet(&c, url, .{ .address_hint = &.{p.b.address} }, "a pinned.invalid");
    try testing.expectEqual(1, c.dialCount());
    // A pin is another matter: it takes no connection it did not make, and beside it the hint counts for nothing.
    try expectGet(&c, url, .{ .addresses = &.{p.b.address}, .address_hint = &.{p.a.address} }, "b pinned.invalid");
    try testing.expectEqual(2, c.dialCount());
    // Port 0 is the URL's, as for a pin.
    var buf: [64]u8 = undefined;
    const with_port = try std.mem.print(&buf, "http://other.invalid:{d}/who", .{p.b.port()});
    var zero = p.b.address;
    zero.setPort(0);
    var want: [64]u8 = undefined;
    try expectGet(&c, with_port, .{ .address_hint = &.{zero} }, try std.mem.print(&want, "b other.invalid:{d}", .{p.b.port()}));
}

test "address_hint: one that answers among those that refuse, sixteen at most" {
    var p: Pair = undefined;
    try p.start();
    defer p.stop();
    const io = p.threaded.io();

    var list: [Client.max_addresses + 1]net.IpAddress = @splat(try closedPort(io));
    list[list.len - 1] = p.b.address;
    // All at once, and one after another on the caller's thread.
    for ([_]bool{ false, true }) |inline_blocking| {
        var c = p.client(.{ .inline_blocking = inline_blocking });
        defer c.deinit();
        try testing.expectError(error.ConnectFailed, c.request(.get, url, .{ .address_hint = &list }));
        try testing.expectError(error.ConnectFailed, c.warm(url, &list));
        try expectGet(&c, url, .{ .address_hint = list[1..] }, "b pinned.invalid");
        try testing.expectEqual(1, c.dialCount());
    }
}

/// The descriptors this process has open.
fn openFds(io: std.Io) !usize {
    var d = try std.Io.Dir.cwd().openDir(io, "/proc/self/fd", .{ .iterate = true });
    defer d.close(io);
    var it = d.iterate();
    var n: usize = 0;
    while (try it.next(io)) |_| n += 1;
    return n;
}

test "address_hint: of several that answer one connection is kept, and what the others made is closed" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // A listener that accepts nothing: the kernel answers each connect, and no descriptor here is the far end.
    const any = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = try any.listen(io, .{ .kernel_backlog = 128 });
    defer listener.deinit(io);
    const list: [8]net.IpAddress = @splat(.{ .ip4 = .loopback(listener.socket.address.getPort()) });
    // The first round has the threads made, and whatever they keep open; the later ones are counted.
    for (0..6) |round| {
        var c: Client = .init(io, testing.allocator, .{ .connect_timeout_ms = 3000, .total_timeout_ms = 10000 });
        defer c.deinit();
        const before = try openFds(io);
        const made = try c.warm(url, &list);
        const after = try openFds(io);
        if (round == 0) continue;
        try testing.expectEqual(.made, made);
        try testing.expectEqual(before + 1, after);
    }
}

test "address_hint: the other ways to send take it, a redirect to another origin and a proxy do not" {
    var p: Pair = undefined;
    try p.start();
    defer p.stop();
    const o: Client.RequestOptions = .{ .address_hint = &.{p.b.address} };
    {
        var c = p.client(.{ .pool = .{ .enabled = false } });
        defer c.deinit();
        var res = try c.requestPlain(.get, url, o);
        {
            defer res.deinit();
            try expectBody(&res, "b pinned.invalid");
        }
        inline for (.{ Client.requestStreaming, Client.requestStreamingPlain }) |start| {
            var up = try start(&c, .post, url, o, 3);
            try up.writer().writeAll("abc");
            var r = try up.finish();
            defer r.deinit();
            try expectBody(&r, "b pinned.invalid");
        }
        // The hop to another origin is looked up: it is an address, and "a" answers there.
        var buf: [64]u8 = undefined;
        const to_a = try std.mem.print(&buf, "http://127.0.0.1:{d}/who", .{p.a.port()});
        var want: [64]u8 = undefined;
        try expectGet(&c, "http://pinned.invalid/away", .{ .address_hint = o.address_hint, .headers = &.{.{ .name = "x-to", .value = to_a }} }, try std.mem.print(&want, "a 127.0.0.1:{d}", .{p.a.port()}));
    }
    // The proxy is "a", and it is asked: where the name is, is its business.
    var buf: [64]u8 = undefined;
    var c = p.client(.{ .proxy = .{ .http = try std.mem.print(&buf, "http://127.0.0.1:{d}", .{p.a.port()}) } });
    defer c.deinit();
    try expectGet(&c, url, o, "a pinned.invalid");
}

test "warm: a connection stands in the pool, and the next request takes it" {
    var p: Pair = undefined;
    try p.start();
    defer p.stop();
    var c = p.client(.{});
    defer c.deinit();
    const hint: []const net.IpAddress = &.{p.a.address};

    try testing.expectEqual(.made, try c.warm(url, hint));
    try testing.expectEqual(1, c.dialCount());
    try testing.expectEqual(1, c.poolIdleCount());
    // Once more: it is there.
    try testing.expectEqual(.stood, try c.warm(url, hint));
    try testing.expectEqual(1, c.poolIdleCount());
    try expectGet(&c, url, .{}, "a pinned.invalid");
    try testing.expectEqual(.stood, try c.warm(url, &.{}));
    try testing.expectEqual(1, c.dialCount());
    // A server that is not there.
    var buf: [64]u8 = undefined;
    const closed = try std.mem.print(&buf, "http://127.0.0.1:{d}/", .{(try closedPort(p.threaded.io())).getPort()});
    try testing.expectError(error.ConnectFailed, c.warm(closed, &.{}));
    try testing.expectEqual(1, c.poolIdleCount());
}

test "warm: at max_conns_per_host a connection that was made leaves the place it took" {
    var p: Pair = undefined;
    try p.start();
    defer p.stop();
    var c = p.client(.{ .pool = .{ .max_conns_per_host = 1 } });
    defer c.deinit();

    try testing.expectEqual(.made, try c.warm(url, &.{p.a.address}));
    // The one place of the origin is the idle connection's, and a request has it.
    var res = try c.request(.get, url, .{});
    defer res.deinit();
    try expectBody(&res, "a pinned.invalid");
    try testing.expectEqual(1, c.dialCount());
}

test "warm: refused without a pool and with a round tripper" {
    const Tripper = struct {
        fn roundTrip(_: ?*anyopaque, hc: *Client, _: Client.RoundTripRequest) Client.Error!Client.Response {
            return hc.synthetic(.{});
        }
    };
    var tripping: Client = .init(testing.io, testing.allocator, .{ .round_tripper = .{ .ctx = null, .round_trip = Tripper.roundTrip } });
    defer tripping.deinit();
    try testing.expectError(error.InvalidOptions, tripping.warm(url, &.{}));
    var poolless: Client = .init(testing.io, testing.allocator, .{ .pool = .{ .enabled = false } });
    defer poolless.deinit();
    try testing.expectError(error.InvalidOptions, poolless.warm(url, &.{.{ .ip4 = .loopback(1) }}));
    try testing.expectEqual(0, poolless.dialCount());
}

test "warm: over TLS with HTTP/2 the connection is made once, and requests share it" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, kv.cert_pem, kv.key_pem);
    defer pair.deinit(testing.allocator);
    const ck = pair.certifiedKey();
    var prng = std.Random.DefaultPrng.init(0xadd3);
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random(), .alpn_protocols = &.{ "h2", "http/1.1" } };
    var a: Origin = undefined;
    try a.start(io, "a", "127.0.0.1", .{ .config = &cfg });
    defer a.stop();

    var c: Client = .init(io, testing.allocator, .{
        .tls = .{ .verify = .insecure_no_verify },
        .http2 = .alpn(),
        .connect_timeout_ms = 3000,
        .total_timeout_ms = 10000,
    });
    defer c.deinit();
    const u = "https://pinned.invalid/who";
    try testing.expectEqual(.made, try c.warm(u, &.{a.address}));
    try testing.expectEqual(.stood, try c.warm(u, &.{}));
    var first = try c.request(.get, u, .{});
    defer first.deinit();
    try testing.expectEqual(.http2, first.proto());
    // While the first answer is open, the connection still takes another request.
    try testing.expectEqual(.stood, try c.warm(u, &.{}));
    try expectGet(&c, u, .{}, "a pinned.invalid");
    try expectBody(&first, "a pinned.invalid");
    try testing.expectEqual(1, c.dialCount());

    // Through a proxy the hint counts for nothing over TLS either: the proxy is not there, and nobody goes to "a".
    var proxy_buf: [64]u8 = undefined;
    var proxied: Client = .init(io, testing.allocator, .{
        .tls = .{ .verify = .insecure_no_verify },
        .proxy = .{ .https = try std.mem.print(&proxy_buf, "http://127.0.0.1:{d}", .{(try closedPort(io)).getPort()}) },
        .connect_timeout_ms = 3000,
        .total_timeout_ms = 10000,
    });
    defer proxied.deinit();
    try testing.expectError(error.ConnectFailed, proxied.request(.get, u, .{ .address_hint = &.{a.address} }));
}
