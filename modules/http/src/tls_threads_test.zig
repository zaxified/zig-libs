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
const h2 = @import("h2.zig");
const tls_listener = @import("tls_listener.zig");
const Pipe = @import("h2_send_test.zig").Pipe;
const Server = @import("Server.zig");

/// Runs each handler on a thread of its own.
pub const Threads = struct {
    all: [16]std.Thread = undefined,
    n: std.atomic.Value(usize) = .init(0),

    pub fn dispatcher(d: *Threads) Server.H2Dispatcher {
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

    pub fn join(d: *Threads) void {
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

fn twoOctets(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.writeAll("ok");
}

test "https and HTTP/1.1: a connection that ends with a request unread says close_notify before its end" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Rig = undefined;
    try r.start(.{ .handler = twoOctets, .max_body_bytes = 1000 });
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
        .alpn_protocols = &.{"http/1.1"},
        .read_buffer = &bufs.tls_r,
        .write_buffer = &bufs.tls_w,
        .entropy = &entropy,
        .realtime_now = std.Io.Clock.real.now(io),
    });
    // Refused at its head (413), with half of its body sent and the rest
    // never: the connection ends with the request unread.
    const octets: [100_000]u8 = @splat('u');
    try cli.writer.writeAll("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 200000\r\n\r\n");
    try cli.writer.writeAll(&octets);
    try cli.writer.flush();
    try sw.interface.flush();
    // The answer, the end of TLS, the end of the connection: without the
    // second the client cannot tell an answer that was cut from a whole one.
    var got: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&got);
    _ = cli.reader.streamRemaining(&w) catch |err| {
        std.debug.print("the read ended in {t}, close_notify seen: {}\n", .{ err, cli.eof() });
        return err;
    };
    try testing.expect(std.mem.startsWith(u8, w.buffered(), "HTTP/1.1 413 "));
    try testing.expect(cli.eof());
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
    // The server is told in order (close_notify), so it ends in order too.
    try testing.expect(up.finish(10_000));
}

const greeting = 20 * 1024;

/// Upgraded, more than a record written and not flushed, then the handler
/// says that it has two tasks, twice, and only reads.
fn greetThenShare(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.upgrade("websocket");
    const up = req.upgraded(rw).?;
    const part: [greeting]u8 = @splat('g');
    try up.writer.writeAll(&part);
    // Small enough to stay in the writer until something flushes it.
    try up.writer.writeAll("tail");
    try up.share();
    try up.share();
    while (true) {
        const got = up.reader.peekGreedy(1) catch return;
        up.reader.toss(got.len);
    }
}

test "upgrade over https and HTTP/1.1: what was written before the handler said it has two tasks is sent then, and saying it again does nothing" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Rig = undefined;
    try r.start(.{ .handler = greetThenShare });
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
    // The handler flushes nothing itself.
    var got: [greeting + 4]u8 = undefined;
    try up.reader().readSliceAll(&got);
    try testing.expectEqual(greeting, std.mem.count(u8, got[0..greeting], "g"));
    try testing.expectEqualStrings("tail", got[greeting..]);
    // And the connection ends in order: the second time changed nothing in it.
    try testing.expect(up.finish(10_000));
}

var taken: std.atomic.Value(usize) = .init(0);

/// A tunnel that only takes, or an answer without end.
fn takeOrEndless(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (req.connect_protocol == null) return endless(req, rw);
    try rw.upgrade("websocket");
    const in = req.upgraded(rw).?.reader;
    while (true) {
        const got = in.peekGreedy(1) catch return;
        _ = taken.fetchAdd(got.len, .release);
        in.toss(got.len);
    }
}

test "h2 over TLS: a client that writes before it reads is read, while a response waits for it" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const gpa = testing.allocator;
    written.store(0, .release);
    taken.store(0, .release);
    var r: Rig = undefined;
    try r.start(.{ .handler = takeOrEndless, .h2_websocket = true, .write_timeout_ms = 60_000, .read_timeout_ms = 0, .request_timeout_ms = 0, .idle_timeout_ms = 0 });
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

    var conn: h2.Connection = .init(gpa, .client, .{ .settings = .{ .initial_window_size = 1 << 30 } });
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    var events: std.ArrayList(h2.Event) = .empty;
    defer events.deinit(gpa);
    const sendWire = struct {
        fn send(c: *tlsclient.Client, out: *std.Io.Writer, w: *std.ArrayList(u8)) !void {
            try c.writer.writeAll(w.items);
            try c.writer.flush();
            try out.flush();
            w.clearRetainingCapacity();
        }
    }.send;
    try conn.sendPreface(&wire);
    try conn.sendWindowUpdate(&wire, 0, 1 << 30);
    try sendWire(&cli, &sw.interface, &wire);
    // The server says first that it takes them.
    var tunnels: [1]u31 = undefined;
    var open: usize = 0;
    var asked = false;
    while (open != tunnels.len) {
        const bytes = try cli.reader.peekGreedy(1);
        try conn.recv(bytes, &wire, &events);
        cli.reader.toss(bytes.len);
        for (events.items) |*ev| {
            if (ev.* == .headers) open += 1;
            ev.deinit(gpa);
        }
        events.clearRetainingCapacity();
        if (!asked and conn.remote_settings.enable_connect_protocol) {
            asked = true;
            for (&tunnels) |*id| id.* = try conn.startStream(&wire, &.{
                .{ .name = ":method", .value = "CONNECT" },
                .{ .name = ":protocol", .value = "websocket" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = ":authority", .value = "t" },
            }, false);
        }
        try sendWire(&cli, &sw.interface, &wire);
    }
    const down = try conn.startStream(&wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "t" },
    }, true);
    try sendWire(&cli, &sw.interface, &wire);
    var before: usize = 0;
    while (true) {
        try io.sleep(.fromMilliseconds(40), .awake);
        const now = written.load(.acquire);
        if (now != 0 and now == before) break;
        before = now;
    }
    // From here on nothing is read until the server has taken it all: the
    // whole window of the connection, which is all a client can send unread.
    const part: [h2.default_initial_window_size]u8 = @splat('t');
    for (tunnels) |id| {
        try conn.sendData(&wire, id, &part, false);
        try sendWire(&cli, &sw.interface, &wire);
    }
    var waited: u32 = 0;
    while (taken.load(.acquire) != tunnels.len * part.len) : (waited += 5) {
        if (waited > 30_000) return error.ServerStoppedReading;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    // And the response goes on where it was, record for record.
    var got: usize = 0;
    while (got < before + (1 << 20)) {
        const bytes = try cli.reader.peekGreedy(1);
        try conn.recv(bytes, &wire, &events);
        cli.reader.toss(bytes.len);
        for (events.items) |*ev| {
            switch (ev.*) {
                .data => |d| {
                    try testing.expectEqual(down, d.stream_id);
                    try testing.expect(std.mem.allEqual(u8, d.data, 'b'));
                    got += d.data.len;
                },
                else => {},
            }
            ev.deinit(gpa);
        }
        events.clearRetainingCapacity();
    }
}

/// Whether the handlers below say that they have two tasks (`Upgraded.share`).
var two_tasks = false;

/// Upgraded, then one thread writes without end while the handler's own takes
/// what comes.
fn floodAndTake(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.upgrade("websocket");
    const up = req.upgraded(rw).?;
    if (two_tasks) try up.share();
    const writer = try std.Thread.spawn(.{}, struct {
        fn run(w: *std.Io.Writer) void {
            const part: [16 * 1024]u8 = @splat('b');
            while (true) {
                w.writeAll(&part) catch return;
                w.flush() catch return;
                _ = written.fetchAdd(part.len, .release);
            }
        }
    }.run, .{up.writer});
    defer writer.join();
    // A write that waits for a client that is gone ends with the socket.
    defer up.shutdown();
    while (true) {
        const got = up.reader.peekGreedy(1) catch return;
        _ = taken.fetchAdd(got.len, .release);
        up.reader.toss(got.len);
    }
}

test "upgrade over https and HTTP/1.1: a handler that said it has two tasks reads a client that writes before it reads, while its write waits" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    written.store(0, .release);
    taken.store(0, .release);
    two_tasks = true;
    defer two_tasks = false;
    var r: Rig = undefined;
    try r.start(.{ .handler = floodAndTake, .write_timeout_ms = 60_000, .read_timeout_ms = 0, .request_timeout_ms = 0, .idle_timeout_ms = 0 });
    defer r.stop();
    const io = r.threaded.io();
    var client = Client.init(io, testing.allocator, .{ .tls = .{ .verify = .insecure_no_verify } });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{r.server.boundAddress().getPort()});
    var res = try client.request(.get, url, .{ .upgrade = .{ .protocol = "websocket" } });
    defer res.deinit();
    try testing.expectEqual(101, res.status);
    const up = res.upgraded().?;
    // Nothing is read here: the server's write comes to a stand, and has
    // stood for 400 ms before it is believed (a writer that only was not
    // scheduled for a while would make the test pass without `share`).
    var before: usize = 0;
    var still: u32 = 0;
    var rounds: u32 = 0;
    while (still < 10) : (rounds += 1) {
        // A handler that failed before its first write never gets there.
        if (rounds > 750) return error.ServerNeverWrote;
        try io.sleep(.fromMilliseconds(40), .awake);
        const now = written.load(.acquire);
        still = if (now != 0 and now == before) still + 1 else 0;
        before = now;
    }
    // Little enough to leave without the server's help, so the wait below is
    // for the server alone.
    const part: [64 * 1024]u8 = @splat('t');
    try up.writer().writeAll(&part);
    try up.flush();
    var waited: u32 = 0;
    while (taken.load(.acquire) != part.len) : (waited += 5) {
        if (waited > 30_000) return error.ServerStoppedReading;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
}

/// Upgraded, then one thread writes `echoed` octets while another reads as many.
fn duplex(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.upgrade("websocket");
    const up = req.upgraded(rw).?;
    if (two_tasks) try up.share();
    const writer = try std.Thread.spawn(.{}, struct {
        fn run(w: *std.Io.Writer) void {
            var at: usize = 0;
            while (at < echoed) {
                var part: [7000]u8 = undefined;
                const n = @min(part.len, echoed - at);
                for (part[0..n], at..) |*b, i| b.* = octet(1, i);
                w.writeAll(part[0..n]) catch return;
                w.flush() catch return;
                at += n;
            }
        }
    }.run, .{up.writer});
    defer writer.join();
    var at: usize = 0;
    while (at < echoed) {
        const got = up.reader.peekGreedy(1) catch return;
        for (got) |b| {
            if (b != octet(0, at)) return;
            at += 1;
        }
        up.reader.toss(got.len);
    }
    taken.store(at, .release);
}

test "upgrade over https and HTTP/1.1: the handler reads on one thread and writes on another, and every octet is in its place" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    // The same whether or not the handler said that it has two tasks.
    for ([_]bool{ false, true }) |said| {
        errdefer std.debug.print("two tasks said: {}\n", .{said});
        two_tasks = said;
        defer two_tasks = false;
        try duplexOnce();
    }
}

fn duplexOnce() !void {
    taken.store(0, .release);
    var r: Rig = undefined;
    try r.start(.{ .handler = duplex });
    defer r.stop();
    var client = Client.init(r.threaded.io(), testing.allocator, .{ .tls = .{ .verify = .insecure_no_verify } });
    defer client.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{r.server.boundAddress().getPort()});
    var res = try client.request(.get, url, .{ .upgrade = .{ .protocol = "websocket" } });
    defer res.deinit();
    try testing.expectEqual(101, res.status);
    const up = res.upgraded().?;
    up.setReadTimeout(30_000);
    const sender = try std.Thread.spawn(.{}, send, .{ up, 0 });
    var at: usize = 0;
    const read: anyerror!void = while (at < echoed) {
        const got = up.reader().peekGreedy(1) catch |err| break err;
        for (got) |b| {
            if (b != octet(1, at)) break;
            at += 1;
        }
        up.reader().toss(got.len);
    } else {};
    sender.join();
    try read;
    try testing.expectEqual(echoed, at);
    // The connection ends once the handler is back.
    _ = up.reader().peekGreedy(1) catch {};
    try testing.expectEqual(echoed, taken.load(.acquire));
}

/// A shared `tls_listener.Session` and its client over pipes. In place.
const Records = struct {
    threaded: std.Io.Threaded,
    pair: tlsserver.keys.CertKeyPair,
    identity: tlsserver.CertifiedKey,
    config: tlsserver.Config,
    s: *tls_listener.Session,
    to_server: Pipe,
    to_client: Pipe,
    client: tlsclient.Client,
    bufs: struct { c_in: [min]u8, c_out: [min]u8, tls_r: [min + 4096]u8, tls_w: [1024]u8, app_r: [4096]u8, app_w: [4096]u8 },
    wrote: anyerror!void,

    const min = tlsclient.Client.min_buffer_len;
    const long = 300 * 1024;

    fn start(r: *Records) !void {
        const gpa = testing.allocator;
        r.threaded = .init(gpa, .{});
        const io = r.threaded.io();
        const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
        try tlsserver.keys.CertKeyPair.fromPem(&r.pair, gpa, kv.cert_pem, kv.key_pem);
        r.identity = r.pair.certifiedKey();
        r.config = .{ .certificate = .{ .fixed = &r.identity }, .random = undefined, .alpn_protocols = &.{"h2"} };
        r.s = try .create(gpa, io, .{ .config = &r.config });
        r.to_server = .init(io, 64 * 1024, r.s.in_buf);
        r.to_client = .init(io, 64 * 1024, &r.bufs.c_in);
        r.to_client.writer.buffer = r.s.out_buf;
        const hello = try std.Thread.spawn(.{}, shake, .{r});
        var entropy: [tlsclient.Client.Options.entropy_len]u8 = undefined;
        try io.randomSecure(&entropy);
        r.to_server.writer.buffer = &r.bufs.c_out;
        const made = tlsclient.Client.initInto(&r.client, &r.to_client.reader, &r.to_server.writer, .{
            .host = .no_verification,
            .ca = .no_verification,
            .alpn_protocols = &.{"h2"},
            .read_buffer = &r.bufs.tls_r,
            .write_buffer = &r.bufs.tls_w,
            .entropy = &entropy,
            .realtime_now = std.Io.Clock.real.now(io),
        });
        hello.join();
        try made;
        try r.wrote;
        r.s.share();
    }

    fn shake(r: *Records) void {
        r.wrote = if (r.s.handshake(&r.to_server.reader, &r.to_client.writer, &r.bufs.app_r, &r.bufs.app_w)) |_| {} else |err| err;
    }

    fn stop(r: *Records) void {
        r.s.destroy();
        r.to_server.deinit();
        r.to_client.deinit();
        r.pair.deinit(testing.allocator);
        r.threaded.deinit();
    }

    fn write(r: *Records) void {
        var part: [40_000]u8 = undefined;
        var at: usize = 0;
        r.wrote = while (at < long) {
            const n = @min(part.len, long - at);
            for (part[0..n], at..) |*b, i| b.* = octet(2, i);
            r.s.app_out.writer.writeAll(part[0..n]) catch |err| break err;
            at += n;
        } else r.s.app_out.writer.flush();
    }

    fn say(r: *Records, word: []const u8) !void {
        try r.client.writer.writeAll(word);
        try r.client.writer.flush();
        try r.to_server.writer.flush();
    }

    fn hear(r: *Records, word: []const u8) !void {
        var got: [16]u8 = undefined;
        try r.s.app_in.reader.readSliceAll(got[0..word.len]);
        try testing.expectEqualStrings(word, got[0..word.len]);
    }
};

test "a shared TLS connection: while a send waits, records are read and the reading task's own join the order" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Records = undefined;
    try r.start();
    defer r.stop();
    const writer = try std.Thread.spawn(.{}, Records.write, .{&r});
    try r.to_client.waitFull();
    // What a KeyUpdate of the client's leads to: a record of the reading task,
    // and every later one under another key.
    try r.s.conn.keyUpdate(.update_requested);
    try r.say("hello");
    try r.hear("hello");
    try r.s.conn.keyUpdate(.update_not_requested);
    var at: usize = 0;
    var right = true;
    const read: anyerror!void = while (at < Records.long) {
        const got = r.client.reader.peekGreedy(1) catch |err| break err;
        for (got) |b| {
            right = right and b == octet(2, at);
            at += 1;
        }
        r.client.reader.toss(got.len);
    } else {};
    if (std.meta.isError(read)) r.to_client.end(.cut);
    writer.join();
    try read;
    try r.wrote;
    try testing.expect(right);
    // The client's answer to the first: its key is another one now.
    try r.say("again");
    try r.hear("again");
    // Alone again, the reading task sends by itself.
    try r.s.conn.keyUpdate(.update_not_requested);
    try r.s.app_out.writer.writeAll("end");
    try r.s.app_out.writer.flush();
    var end: [3]u8 = undefined;
    try r.client.reader.readSliceAll(&end);
    try testing.expectEqualStrings("end", &end);
}

test "a shared TLS connection: after a failed send no record follows, whoever has one" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Records = undefined;
    try r.start();
    defer r.stop();
    const writer = try std.Thread.spawn(.{}, Records.write, .{&r});
    try r.to_client.waitFull();
    r.to_client.end(.fail);
    writer.join();
    try testing.expectError(error.WriteFailed, r.wrote);
    try testing.expectError(error.WriteFailed, r.s.conn.keyUpdate(.update_not_requested));
    try testing.expectError(error.WriteFailed, r.s.app_out.writer.flush());
    r.s.close();
    try testing.expectEqual(0, r.to_client.after_failure);
}

test "a shared TLS connection: after a flush that found no memory the reading task sends by itself again, in order" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Records = undefined;
    try r.start();
    defer r.stop();
    const gpa = r.s.gpa;
    try r.s.app_out.writer.writeAll("kept");
    r.s.gpa = testing.failing_allocator;
    const flushed = r.s.app_out.writer.flush();
    r.s.gpa = gpa;
    try testing.expectError(error.WriteFailed, flushed);
    try r.s.conn.keyUpdate(.update_not_requested);
    // Sent, not left in the queue of a task that is gone.
    try testing.expectEqual(@as(usize, 0), r.s.queue.items.len);
    r.s.close();
    var got: [4]u8 = undefined;
    try r.client.reader.readSliceAll(&got);
    try testing.expectEqualStrings("kept", &got);
    try testing.expectError(error.EndOfStream, r.client.reader.takeByte());
}

test "a shared TLS connection: a splat goes out as often as it says" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Records = undefined;
    try r.start();
    defer r.stop();
    const n = 3 * 4096;
    try r.s.app_out.writer.splatByteAll('s', n);
    try r.s.app_out.writer.flush();
    var got: [n]u8 = undefined;
    try r.client.reader.readSliceAll(&got);
    try testing.expectEqual(@as([n]u8, @splat('s')), got);
}

fn noDrain(_: *std.Io.Writer, _: []const []const u8, _: usize) std.Io.Writer.Error!usize {
    return error.WriteFailed;
}

test "a shared TLS connection: after a failed send of the reading task the writing one sends nothing" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Records = undefined;
    try r.start();
    defer r.stop();
    const transport = r.s.raw.?;
    var broken: std.Io.Writer = .{ .vtable = &.{ .drain = noDrain }, .buffer = &.{} };
    r.s.raw = &broken;
    try testing.expectError(error.WriteFailed, r.s.conn.keyUpdate(.update_not_requested));
    // The transport takes octets again: a record behind the gap would be none.
    r.s.raw = transport;
    try testing.expectError(error.WriteFailed, r.s.app_out.writer.flush());
}
