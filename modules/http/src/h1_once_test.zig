// SPDX-License-Identifier: MIT

//! A request that the server may have is not sent a second time over HTTP/1.1
//! (`Client.judgeRetry`, `Method.isRepeatable`): the server counts what it reads.

const std = @import("std");
const testing = std.testing;
const net = std.Io.net;
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");

const http = @import("root.zig");
const Client = @import("Client.zig");
const Server = @import("Server.zig");
const ProxyHandler = @import("proxy.zig").ProxyHandler;

const never = std.math.maxInt(usize);

/// Counts request heads; one connection after another, each kept alive.
const Origin = struct {
    io: std.Io,
    listener: net.Server,
    task: std.Io.Future(std.Io.Cancelable!void),
    /// The request with this number is read whole and has no answer: the
    /// connection is closed, or reset.
    lose: usize = never,
    reset: bool = false,
    /// The connection is closed behind the answer to this one.
    leave: usize = never,
    left: std.atomic.Value(bool) = .init(false),
    seen: std.atomic.Value(usize) = .init(0),
    stopping: std.atomic.Value(bool) = .init(false),

    fn start(o: *Origin, io: std.Io) !void {
        o.io = io;
        const any: net.IpAddress = .{ .ip4 = .loopback(0) };
        o.listener = any.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
        errdefer o.listener.deinit(io);
        o.task = try io.concurrent(run, .{o});
    }

    fn stop(o: *Origin) void {
        // A read or write that ends with the cancelation uses it up.
        o.stopping.store(true, .release);
        o.task.cancel(o.io) catch {};
        o.listener.deinit(o.io);
    }

    fn port(o: *const Origin) u16 {
        return o.listener.socket.address.getPort();
    }

    fn run(o: *Origin) std.Io.Cancelable!void {
        while (!o.stopping.load(.acquire)) {
            const s = o.listener.accept(o.io) catch return;
            const reset = o.serve(s) catch |err| switch (err) {
                error.ReadFailed, error.WriteFailed, error.EndOfStream, error.StreamTooLong, error.InvalidCharacter, error.Overflow => false,
            };
            if (reset) {
                const l = std.posix.linger{ .onoff = 1, .linger = 0 };
                std.posix.setsockopt(s.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.LINGER, std.mem.asBytes(&l)) catch {};
            }
            s.close(o.io);
            if (o.seen.load(.acquire) == o.leave) o.left.store(true, .release);
        }
    }

    /// Whether the connection is to be reset.
    fn serve(o: *Origin, s: net.Stream) !bool {
        var rb: [8192]u8 = undefined;
        var wb: [256]u8 = undefined;
        var r = s.reader(o.io, &rb);
        var w = s.writer(o.io, &wb);
        while (true) {
            var length: usize = 0;
            while (true) {
                const line = try r.interface.takeDelimiterInclusive('\n');
                if (std.mem.eql(u8, line, "\r\n")) break;
                const name = "content-length: ";
                if (std.ascii.startsWithIgnoreCase(line, name))
                    length = try std.fmt.parseInt(usize, line[name.len .. line.len - 2], 10);
            }
            const n = o.seen.fetchAdd(1, .acq_rel) + 1;
            try r.interface.discardAll(length);
            if (n == o.lose) return o.reset;
            try w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            try w.interface.flush();
            if (n == o.leave) return false;
        }
    }
};

/// An `Io` whose sockets fail at a write.
const Cut = struct {
    var base: std.Io = undefined;
    var vt: std.Io.VTable = undefined;
    /// How many writes from now on succeed; each but the last takes only
    /// what was buffered.
    var left: std.atomic.Value(usize) = .init(never);

    fn io(of: std.Io) std.Io {
        base = of;
        vt = of.vtable.*;
        vt.operate = operate;
        left.store(never, .release);
        return .{ .userdata = of.userdata, .vtable = &vt };
    }

    fn operate(ud: ?*anyopaque, op: std.Io.Operation) std.Io.Cancelable!std.Io.Operation.Result {
        const n = left.load(.acquire);
        if (op != .net_write or n == never) return base.vtable.operate(ud, op);
        if (n == 0) {
            left.store(never, .release);
            return .{ .net_write = error.ConnectionResetByPeer };
        }
        left.store(n - 1, .release);
        var some = op;
        some.net_write.data = &.{""};
        some.net_write.splat = 1;
        return base.vtable.operate(ud, some);
    }
};

const Via = enum {
    request,
    plain,

    fn send(v: Via, c: *Client, method: http.Method, url: []const u8, options: Client.RequestOptions) !u16 {
        var res = switch (v) {
            .request => try c.request(method, url, options),
            .plain => try c.requestPlain(method, url, options),
        };
        defer res.deinit();
        const body = try res.readAllAlloc(testing.allocator, 64);
        testing.allocator.free(body);
        return res.status;
    }
};

const Case = struct {
    method: http.Method,
    headers: []const http.Header = &.{},
    body: ?[]const u8 = null,
    again: bool,
};

const keyed = [_]http.Header{.{ .name = "idempotency-KEY", .value = "8e03" }};
const x_keyed = [_]http.Header{.{ .name = "X-Idempotency-Key", .value = "" }};
const other = [_]http.Header{.{ .name = "Idempotency", .value = "1" }};
const cases = [_]Case{
    .{ .method = .post, .body = "body", .again = false },
    .{ .method = .post, .again = false },
    .{ .method = .patch, .body = "body", .again = false },
    .{ .method = .post, .body = "body", .headers = &other, .again = false },
    .{ .method = .get, .again = true },
    .{ .method = .put, .body = "body", .again = true },
    .{ .method = .post, .body = "body", .headers = &keyed, .again = true },
    .{ .method = .post, .body = "body", .headers = &x_keyed, .again = true },
};

fn urlOf(buf: []u8, port: u16) ![]const u8 {
    return std.mem.print(buf, "http://127.0.0.1:{d}/", .{port});
}

test "h1 once: a request that a pooled connection took and lost is sent again only if it may be repeated" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for (std.enums.values(Via)) |via| for ([_]bool{ false, true }) |reset| for (cases, 0..) |case, i| {
        errdefer std.debug.print("{t}, reset {}, case {d}\n", .{ via, reset, i });
        var o: Origin = .{ .io = undefined, .listener = undefined, .task = undefined, .lose = 2, .reset = reset };
        try o.start(io);
        defer o.stop();
        var c: Client = .init(io, testing.allocator, .{ .total_timeout_ms = 10_000 });
        defer c.deinit();
        var buf: [64]u8 = undefined;
        const url = try urlOf(&buf, o.port());
        try testing.expectEqual(200, try via.send(&c, .get, url, .{}));
        const got = via.send(&c, case.method, url, .{ .headers = case.headers, .body = case.body });
        if (case.again) try testing.expectEqual(200, try got) else try testing.expectError(error.RequestLost, got);
        try testing.expectEqual(@as(usize, if (case.again) 3 else 2), o.seen.load(.acquire));
        try testing.expectEqual(@as(usize, if (case.again) 2 else 1), c.dialCount());
    };
}

test "h1 once: on a new connection the request fails with what the connection did" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]http.Method{ .post, .get }) |method| {
        var o: Origin = .{ .io = undefined, .listener = undefined, .task = undefined, .lose = 1 };
        try o.start(io);
        defer o.stop();
        var c: Client = .init(io, testing.allocator, .{ .total_timeout_ms = 10_000 });
        defer c.deinit();
        var buf: [64]u8 = undefined;
        try testing.expectError(error.ConnectionClosed, Via.request.send(&c, method, try urlOf(&buf, o.port()), .{}));
        try testing.expectEqual(1, o.seen.load(.acquire));
    }
}

test "h1 once: a POST after the server closed the idle connection goes out once, on a new one" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for (std.enums.values(Via)) |via| {
        var o: Origin = .{ .io = undefined, .listener = undefined, .task = undefined, .leave = 1 };
        try o.start(io);
        defer o.stop();
        var c: Client = .init(io, testing.allocator, .{ .total_timeout_ms = 10_000 });
        defer c.deinit();
        var buf: [64]u8 = undefined;
        const url = try urlOf(&buf, o.port());
        try testing.expectEqual(200, try via.send(&c, .get, url, .{}));
        while (!o.left.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);
        try testing.expectEqual(200, try via.send(&c, .post, url, .{ .body = "body" }));
        try testing.expectEqual(2, o.seen.load(.acquire));
        try testing.expectEqual(2, c.dialCount());
    }
}

test "h1 once: a POST whose first write fails goes out on a new connection; one that was begun does not" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const much: [100_000]u8 = @splat('m');
    for (std.enums.values(Via)) |via| for ([_]bool{ false, true }) |begun| {
        var o: Origin = .{ .io = undefined, .listener = undefined, .task = undefined, .lose = 3 };
        try o.start(io);
        defer o.stop();
        var c: Client = .init(Cut.io(io), testing.allocator, .{ .total_timeout_ms = 0 });
        defer c.deinit();
        var buf: [64]u8 = undefined;
        const url = try urlOf(&buf, o.port());
        try testing.expectEqual(200, try via.send(&c, .get, url, .{}));
        Cut.left.store(@intFromBool(begun), .release);
        const got = via.send(&c, .post, url, .{ .body = &much });
        try testing.expectEqual(never, Cut.left.load(.acquire));
        if (begun) try testing.expectError(error.RequestLost, got) else try testing.expectEqual(200, try got);
        try testing.expectEqual(@as(usize, if (begun) 1 else 2), c.dialCount());
        if (!begun) try testing.expectEqual(2, o.seen.load(.acquire));
        // The mark is taken back: the next loss on a pooled connection counts.
        if (!begun) try testing.expectError(error.RequestLost, via.send(&c, .post, url, .{ .body = "body" }));
    };
}

test "h1 once: over TLS a POST whose first write fails goes out on a new connection" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, kv.cert_pem, kv.key_pem);
    defer pair.deinit(testing.allocator);
    const ck = pair.certifiedKey();
    var prng: std.Random.DefaultPrng = .init(0x0ce);
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    const Count = struct {
        var posts: std.atomic.Value(usize) = .init(0);
        fn handle(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            if (req.method == .post) _ = posts.fetchAdd(1, .acq_rel);
            _ = try req.reader().discardRemaining();
            try rw.writeAll("ok");
        }
        fn serve(s: *Server) void {
            s.serve() catch {};
        }
    };
    Count.posts.store(0, .release);
    var server: Server = .init(io, testing.allocator, .{ .handler = Count.handle, .tls = .{ .config = &cfg } });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, Count.serve, .{&server});
    defer t.join();
    defer server.shutdown();
    var c: Client = .init(Cut.io(io), testing.allocator, .{ .tls = .{ .verify = .insecure_no_verify }, .total_timeout_ms = 0 });
    defer c.deinit();
    var buf: [64]u8 = undefined;
    const url = try std.mem.print(&buf, "https://127.0.0.1:{d}/", .{server.boundAddress().getPort()});
    try testing.expectEqual(200, try Via.request.send(&c, .get, url, .{}));
    Cut.left.store(0, .release);
    try testing.expectEqual(200, try Via.request.send(&c, .post, url, .{ .body = "body" }));
    try testing.expectEqual(never, Cut.left.load(.acquire));
    try testing.expectEqual(1, Count.posts.load(.acquire));
    try testing.expectEqual(2, c.dialCount());
}

/// A forwarding proxy: CONNECT, or an absolute-form request passed on to `to`,
/// whole octets both ways. With `lose` set, the next octets of the client are
/// passed on and both ends then closed, so the server has them and no answer
/// comes back.
const Relay = struct {
    io: std.Io,
    listener: net.Server,
    to: u16,
    connect: bool,
    lose: std.atomic.Value(bool) = .init(false),
    task: std.Io.Future(void) = undefined,
    group: std.Io.Group = .init,

    fn start(p: *Relay, io: std.Io, to: u16, connect: bool) !void {
        const any: net.IpAddress = .{ .ip4 = .loopback(0) };
        const listener = any.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
        p.* = .{ .io = io, .to = to, .connect = connect, .listener = listener };
        errdefer p.listener.deinit(io);
        p.task = try io.concurrent(run, .{p});
    }

    fn stop(p: *Relay) void {
        p.task.cancel(p.io);
        p.group.cancel(p.io);
        p.listener.deinit(p.io);
    }

    fn run(p: *Relay) void {
        while (true) {
            const s = p.listener.accept(p.io) catch return;
            p.group.concurrent(p.io, one, .{ p, s }) catch return;
        }
    }

    fn one(p: *Relay, s: net.Stream) std.Io.Cancelable!void {
        defer s.close(p.io);
        const addr: net.IpAddress = .{ .ip4 = .loopback(p.to) };
        const o = addr.connect(p.io, .{ .mode = .stream }) catch return;
        defer o.close(p.io);
        var rb: [4096]u8 = undefined;
        var r = s.reader(p.io, &rb);
        var w = s.writer(p.io, &.{});
        if (p.connect) {
            while (true) {
                const line = r.interface.takeDelimiterInclusive('\n') catch return;
                if (std.mem.eql(u8, line, "\r\n")) break;
            }
            w.interface.writeAll("HTTP/1.1 200 OK\r\n\r\n") catch return;
        }
        var back = p.io.concurrent(answer, .{ p, o, s }) catch return;
        defer back.cancel(p.io);
        var ow = o.writer(p.io, &.{});
        while (true) {
            const got = r.interface.peekGreedy(1) catch return;
            const lose = p.lose.load(.acquire);
            ow.interface.writeAll(got) catch return;
            r.interface.toss(got.len);
            if (lose) {
                p.io.sleep(.fromMilliseconds(100), .awake) catch {};
                p.lose.store(false, .release);
                return;
            }
        }
    }

    fn answer(p: *Relay, from: net.Stream, to: net.Stream) void {
        var rb: [4096]u8 = undefined;
        var r = from.reader(p.io, &rb);
        var w = to.writer(p.io, &.{});
        while (true) {
            const got = r.interface.peekGreedy(1) catch return;
            if (!p.lose.load(.acquire)) w.interface.writeAll(got) catch return;
            r.interface.toss(got.len);
        }
    }
};

test "h1 once: through a forwarding proxy and through a tunnel over TLS the same rule holds" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, kv.cert_pem, kv.key_pem);
    defer pair.deinit(testing.allocator);
    const ck = pair.certifiedKey();
    var prng: std.Random.DefaultPrng = .init(0x0ce);
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    const Count = struct {
        var hits: std.atomic.Value(usize) = .init(0);
        fn handle(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            if (std.mem.eql(u8, req.path, "/order")) _ = hits.fetchAdd(1, .acq_rel);
            _ = try req.reader().discardRemaining();
            try rw.writeAll("ok");
        }
        fn serve(s: *Server) void {
            s.serve() catch {};
        }
    };
    const How = enum { lose, first_write, second_write };
    const tls_rows: []const bool = if (Server.tls_enabled) &.{ false, true } else &.{false};
    for (tls_rows) |tls| for (std.enums.values(How)) |how| for ([_]http.Method{ .post, .put }) |method| {
        errdefer std.debug.print("tls {}, {t}, {t}\n", .{ tls, how, method });
        Count.hits.store(0, .release);
        var server: Server = .init(io, testing.allocator, .{ .handler = Count.handle, .tls = if (comptime !Server.tls_enabled) null else if (tls) .{ .config = &cfg } else null });
        defer server.deinit();
        server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        const t = try std.Thread.spawn(.{}, Count.serve, .{&server});
        defer t.join();
        defer server.shutdown();
        var relay: Relay = undefined;
        try relay.start(io, server.boundAddress().getPort(), tls);
        defer relay.stop();
        var pbuf: [64]u8 = undefined;
        const proxy_url = try urlOf(&pbuf, relay.listener.socket.address.getPort());
        var c: Client = .init(Cut.io(io), testing.allocator, .{ .tls = .{ .verify = .insecure_no_verify }, .total_timeout_ms = 0, .proxy = .{ .http = proxy_url, .https = proxy_url } });
        defer c.deinit();
        const scheme = if (tls) "https" else "http";
        var buf: [64]u8 = undefined;
        const url = try std.mem.print(&buf, "{s}://order.invalid/order", .{scheme});
        var buf2: [64]u8 = undefined;
        const warm = try std.mem.print(&buf2, "{s}://order.invalid/", .{scheme});
        try testing.expectEqual(200, try Via.request.send(&c, .get, warm, .{}));
        switch (how) {
            .lose => relay.lose.store(true, .release),
            .first_write => Cut.left.store(0, .release),
            .second_write => Cut.left.store(1, .release),
        }
        // Large enough for a second write.
        const big: [100_000]u8 = @splat('b');
        const got = Via.request.send(&c, method, url, .{ .body = if (how == .second_write) &big else "body" });
        Cut.left.store(never, .release);
        // Nothing sent: it goes out again whatever the method. Otherwise only
        // what may be repeated does.
        const again = how == .first_write or method == .put;
        if (again) {
            try testing.expectEqual(200, try got);
        } else try testing.expectError(error.RequestLost, got);
        try testing.expectEqual(@as(usize, if (again) 2 else 1), c.dialCount());
        switch (how) {
            .lose => try testing.expectEqual(@as(usize, if (again) 2 else 1), Count.hits.load(.acquire)),
            .first_write => try testing.expectEqual(1, Count.hits.load(.acquire)),
            // How much of a cut body the server saw is not the client's doing.
            .second_write => {},
        }
    };
}

test "h1 once: the client of a reverse proxy gets 502 for a POST its backend lost, which has it once" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const S = struct {
        fn serve(s: *Server) void {
            s.serve() catch {};
        }
    };
    for (cases, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var o: Origin = .{ .io = undefined, .listener = undefined, .task = undefined, .lose = 2 };
        try o.start(io);
        defer o.stop();
        var back: Client = .init(io, testing.allocator, .{ .total_timeout_ms = 10_000 });
        defer back.deinit();
        var ph = try ProxyHandler.init(.{ .client = &back, .backend = .{ .host = "127.0.0.1", .port = o.port() } });
        var proxy: Server = .init(io, testing.allocator, .{ .handler = ProxyHandler.handler, .context = &ph });
        defer proxy.deinit();
        proxy.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        const t = try std.Thread.spawn(.{}, S.serve, .{&proxy});
        defer t.join();
        defer proxy.shutdown();
        var c: Client = .init(io, testing.allocator, .{ .total_timeout_ms = 10_000, .pool = .{ .enabled = false } });
        defer c.deinit();
        var buf: [64]u8 = undefined;
        const url = try urlOf(&buf, proxy.boundAddress().getPort());
        try testing.expectEqual(200, try Via.request.send(&c, .get, url, .{}));
        // A body is passed on as it comes, so the proxy cannot send it again.
        const again = case.again and case.body == null;
        const got = try Via.request.send(&c, case.method, url, .{ .headers = case.headers, .body = case.body });
        try testing.expectEqual(@as(u16, if (again) 200 else 502), got);
        try testing.expectEqual(@as(usize, if (again) 3 else 2), o.seen.load(.acquire));
    }
}

test "h1 once: Method.isRepeatable" {
    try testing.expect(http.Method.isRepeatable(.delete, &.{}));
    try testing.expect(!http.Method.isRepeatable(.post, &other));
    try testing.expect(!http.Method.isRepeatable(.other, &.{}));
    try testing.expect(http.Method.isRepeatable(.other, &(other ++ x_keyed)));
    try testing.expect(http.Method.isRepeatable(.patch, &keyed));
}
