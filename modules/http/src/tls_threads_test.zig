// SPDX-License-Identifier: MIT

//! One TLS connection under several threads: with `Options.tls` and an
//! `h2_dispatcher` the connection's task reads while handlers write on threads
//! of their own (`tls_listener.Session.mutex`).

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");

const Client = @import("Client.zig");
const Server = @import("Server.zig");

/// Runs each handler on a thread of its own.
const Threads = struct {
    all: [16]std.Thread = undefined,
    n: std.atomic.Value(usize) = .init(0),

    fn dispatcher(d: *Threads) Server.H2Dispatcher {
        return .{ .ctx = d, .spawn = spawn, .max_concurrent_handlers = 8 };
    }

    fn spawn(ctx: ?*anyopaque, task: Server.H2Task) bool {
        const d: *Threads = @ptrCast(@alignCast(ctx.?));
        const i = d.n.load(.monotonic);
        if (i == d.all.len) return false;
        d.all[i] = std.Thread.spawn(.{}, run, .{task}) catch return false;
        d.n.store(i + 1, .release);
        return true;
    }

    fn run(task: Server.H2Task) void {
        task.func(task.ctx);
    }

    fn join(d: *Threads) void {
        for (d.all[0..d.n.load(.acquire)]) |t| t.join();
    }
};

/// In place: a server with `h2` over TLS, its handlers on threads.
const Rig = struct {
    threaded: std.Io.Threaded,
    pair: tlsserver.keys.CertKeyPair,
    identity: tlsserver.CertifiedKey,
    tls: tlsserver.Config,
    threads: Threads,
    server: Server,
    thread: std.Thread,

    fn start(r: *Rig, options: Server.Options) !void {
        const gpa = testing.allocator;
        r.threaded = .init(gpa, .{});
        errdefer r.threaded.deinit();
        r.threads = .{};
        const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
        try tlsserver.keys.CertKeyPair.fromPem(&r.pair, gpa, kv.cert_pem, kv.key_pem);
        errdefer r.pair.deinit(gpa);
        r.identity = r.pair.certifiedKey();
        r.tls = .{
            .certificate = .{ .fixed = &r.identity },
            .random = undefined, // replaced per connection by the server
            .alpn_protocols = &.{ "h2", "http/1.1" },
        };
        var o = options;
        o.tls = .{ .config = &r.tls };
        o.h2_dispatcher = r.threads.dispatcher();
        r.server = Server.init(r.threaded.io(), gpa, o);
        errdefer r.server.deinit();
        r.server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        r.thread = try std.Thread.spawn(.{}, serve, .{&r.server});
    }

    fn serve(s: *Server) void {
        s.serve() catch {};
    }

    fn stop(r: *Rig) void {
        r.server.shutdown();
        r.thread.join();
        r.threads.join();
        r.server.deinit();
        r.pair.deinit(testing.allocator);
        r.threaded.deinit();
    }
};

fn octet(tunnel: usize, at: usize) u8 {
    return @truncate((at *% 0x9E3779B1) >> 13 ^ tunnel *% 91);
}

fn echo(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.upgrade("websocket");
    const up = req.upgraded(rw).?;
    while (true) {
        _ = up.reader.stream(up.writer, .unlimited) catch return;
        try up.writer.flush();
    }
}

const echoed = 1 << 20;

fn send(up: Client.Upgraded, tunnel: usize) void {
    var at: usize = 0;
    while (at < echoed) {
        var part: [5000]u8 = undefined;
        const n = @min(part.len, echoed - at);
        for (part[0..n], at..) |*b, i| b.* = octet(tunnel, i);
        up.writer().writeAll(part[0..n]) catch return;
        up.flush() catch return;
        at += n;
    }
}

test "h2 over TLS: the client's DATA comes in while handlers on other threads write, and every octet is in its place" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Rig = undefined;
    try r.start(.{ .handler = echo, .h2_websocket = true });
    defer r.stop();

    var client = Client.init(r.threaded.io(), testing.allocator, .{ .tls = .{ .verify = .insecure_no_verify }, .http2 = .alpn() });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{r.server.boundAddress().getPort()});

    const Tunnel = struct {
        res: Client.Response,
        number: usize,
        sender: std.Thread,
        reader: std.Thread,
        right: usize = 0,

        fn receive(t: *@This()) void {
            const in = t.res.upgraded().?.reader();
            while (t.right < echoed) {
                const got = in.peekGreedy(1) catch return;
                for (got) |b| {
                    if (b != octet(t.number, t.right)) return;
                    t.right += 1;
                }
                in.toss(got.len);
            }
        }
    };
    var tunnels: [4]Tunnel = undefined;
    var open: usize = 0;
    defer for (tunnels[0..open]) |*t| t.res.deinit();
    for (&tunnels, 0..) |*t, i| {
        t.* = .{ .res = try client.request(.get, url, .{ .upgrade = .{ .protocol = "websocket" } }), .number = i, .sender = undefined, .reader = undefined };
        open = i + 1;
        try testing.expectEqual(.http2, t.res.proto());
        try testing.expectEqual(200, t.res.status);
        t.res.upgraded().?.setReadTimeout(30_000);
    }
    for (&tunnels) |*t| {
        t.sender = try std.Thread.spawn(.{}, send, .{ t.res.upgraded().?, t.number });
        t.reader = try std.Thread.spawn(.{}, Tunnel.receive, .{t});
    }
    for (&tunnels) |*t| {
        t.sender.join();
        t.reader.join();
    }
    for (&tunnels) |*t| try testing.expectEqual(echoed, t.right);
    try testing.expectEqual(1, client.dialCount());
}

var written: std.atomic.Value(usize) = .init(0);
var gave_up: std.atomic.Value(bool) = .init(false);

fn endless(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    const part: [16 * 1024]u8 = @splat('b');
    errdefer gave_up.store(true, .release);
    while (true) {
        try rw.writeAll(&part);
        _ = written.fetchAdd(part.len, .release);
    }
}

test "h2 over TLS: a client that takes nothing is dropped after the write timeout, also while the connection waits to read" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    written.store(0, .release);
    gave_up.store(false, .release);
    var r: Rig = undefined;
    // Only the write timeout can end it.
    try r.start(.{ .handler = endless, .write_timeout_ms = 400, .read_timeout_ms = 0, .request_timeout_ms = 0, .idle_timeout_ms = 0 });
    defer r.stop();
    const io = r.threaded.io();

    const s = r.server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer s.close(io);
    const min = tlsclient.Client.min_buffer_len;
    var bufs: struct { sock_r: [min]u8, sock_w: [min]u8, tls_r: [min + 4096]u8, tls_w: [1024]u8 } = undefined;
    var sr = s.reader(io, &bufs.sock_r);
    var sw = s.writer(io, &bufs.sock_w);
    var entropy: [tlsclient.Client.Options.entropy_len]u8 = undefined;
    try io.randomSecure(&entropy);
    var cli: tlsclient.Client = undefined;
    try tlsclient.Client.initInto(&cli, &sr.interface, &sw.interface, .{
        .host = .no_verification,
        .ca = .no_verification,
        .alpn_protocols = &.{"h2"},
        .read_buffer = &bufs.tls_r,
        .write_buffer = &bufs.tls_w,
        .entropy = &entropy,
        .realtime_now = std.Io.Clock.real.now(io),
    });
    // Windows as large as they get, so that the socket alone stops the server.
    try cli.writer.writeAll("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++
        "\x00\x00\x06\x04\x00\x00\x00\x00\x00" ++ "\x00\x04\x7f\xff\xff\xff" ++
        "\x00\x00\x04\x08\x00\x00\x00\x00\x00" ++ "\x7f\xff\x00\x00" ++
        "\x00\x00\x06\x01\x05\x00\x00\x00\x01" ++ "\x82\x84\x87\x01\x01t");
    try cli.writer.flush();
    try sw.interface.flush();
    // The handler is stuck in its write: nothing more goes out.
    var before: usize = 0;
    while (true) {
        try io.sleep(.fromMilliseconds(40), .awake);
        const now = written.load(.acquire);
        if (now != 0 and now == before) break;
        before = now;
    }
    // Something to read for the connection's task. It may be too late for it already.
    ping: for (0..4) |_| {
        cli.writer.writeAll("\x00\x00\x08\x06\x00\x00\x00\x00\x00" ++ "12345678") catch break :ping;
        cli.writer.flush() catch break :ping;
        sw.interface.flush() catch break :ping;
    }
    var waited: u32 = 0;
    while (r.server.activeConnections() != 0) : (waited += 10) {
        if (waited > 30_000) return error.ConnectionNeverDropped;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try testing.expect(gave_up.load(.acquire));
}

test "upgrade over https and HTTP/1.1: a flush of the writer itself reaches the server" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Rig = undefined;
    try r.start(.{ .handler = echo });
    defer r.stop();
    var client = Client.init(r.threaded.io(), testing.allocator, .{ .tls = .{ .verify = .insecure_no_verify } });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{r.server.boundAddress().getPort()});
    var res = try client.request(.get, url, .{ .upgrade = .{ .protocol = "websocket" } });
    defer res.deinit();
    try testing.expectEqual(101, res.status);
    const up = res.upgraded().?;
    up.setReadTimeout(10_000);
    // Short, and longer than a record.
    const long: [20_000]u8 = @splat('w');
    for ([_][]const u8{ "hello", &long }) |word| {
        try up.writer().writeAll(word);
        try up.writer().flush();
        var got: [long.len]u8 = undefined;
        try up.reader().readSliceAll(got[0..word.len]);
        try testing.expectEqualStrings(word, got[0..word.len]);
    }
}
