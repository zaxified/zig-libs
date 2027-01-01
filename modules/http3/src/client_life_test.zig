// SPDX-License-Identifier: MIT

//! `Client` behind `http.Client` over loopback: connections, and requests that end in another way than well.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const tlsserver = @import("tlsserver");
const workerpool = @import("workerpool");
const transport = @import("transport.zig");
const serve = @import("serve.zig");
const client = @import("client.zig");
const code = @import("error_code.zig");
const h = @import("serve_harness.zig");
const ch = @import("client_harness.zig");
const Rig = ch.Rig;
const Script = ch.Script;

const io = testing.io;
const gpa = testing.allocator;
const Error = http.Client.Error;

fn hello(r: *Rig) !void {
    try r.expect("/hello", "Hello over HTTP/3\n");
}

/// `http.Client` over HTTP/3 to a `Script`.
const Pair = struct {
    script: Script = undefined,
    h3: client.Client = undefined,
    http: http.Client = undefined,
    buf: [96]u8 = undefined,

    fn init(p: *Pair, on: @FieldType(Script, "on"), options: client.Options, outer: http.Client.Options) !void {
        return p.initTls(on, h.server_tls, options, outer);
    }

    fn initTls(p: *Pair, on: @FieldType(Script, "on"), tls: tlsserver.Config, options: client.Options, outer: http.Client.Options) !void {
        p.* = .{};
        try p.script.initTls(on, tls);
        errdefer p.script.deinit();
        try p.h3.init(gpa, ch.v4(), options);
        p.http = .init(io, gpa, Rig.with(outer, &p.h3));
    }

    fn deinit(p: *Pair) void {
        p.http.deinit();
        p.h3.deinit();
        p.script.deinit();
    }

    /// Places of which an address goes first.
    fn remembered(p: *Pair) usize {
        const m = &p.h3.history;
        m.lock.lockUncancelable(io);
        defer m.lock.unlock(io);
        return m.used;
    }

    fn url(p: *Pair) []const u8 {
        return ch.urlOf(&p.buf, p.script.port(), "/");
    }

    fn expect(p: *Pair, status: u16, body: []const u8) !void {
        var res = try p.http.request(.get, p.url(), .{});
        defer res.deinit();
        try testing.expectEqual(status, res.status);
        const got = try res.readAllAlloc(gpa, 1 << 20);
        defer gpa.free(got);
        try testing.expectEqualStrings(body, got);
    }
};

fn ok(p: *Script.Peer, id: transport.StreamId, _: u32) void {
    p.say(id, "200", "ok");
}

test "fifty callers share one connection, though the server lets eight in at once" {
    var r: Rig = undefined;
    var options = ch.plain;
    options.connections.per_server = 1;
    try r.init(options, .{}, struct {
        fn f(o: *serve.Options) void {
            o.http.limits.max_streams_bidi = 8;
        }
    }.f);
    defer r.deinit();
    const Caller = struct {
        fn run(x: *Rig, failed: *std.atomic.Value(u32)) void {
            for (0..4) |_| hello(x) catch |err| {
                std.debug.print("caller: {t}\n", .{err});
                _ = failed.fetchAdd(1, .acq_rel);
            };
        }
    };
    var failed: std.atomic.Value(u32) = .init(0);
    var threads: [50]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, Caller.run, .{ &r, &failed });
    for (threads) |t| t.join();
    try testing.expectEqual(0, failed.load(.acquire));
    const s = r.h3.stats();
    try testing.expectEqual(1, s.connections_opened);
    try testing.expectEqual(200, s.answered);
    try testing.expectEqual(0, s.waiting);
}

test "several workers: each origin keeps to one of them" {
    var o = ch.plain;
    o.workers = 3;
    var r: Rig = undefined;
    try r.init(o, .{}, null);
    defer r.deinit();
    for (0..6) |_| try hello(&r);
    try testing.expectEqual(1, r.h3.stats().connections_opened);
}

/// A request on a thread of its own.
const Aside = struct {
    http: *http.Client,
    buf: [96]u8 = undefined,
    url: []const u8 = "",
    thread: ?std.Thread = null,
    result: Error!u16 = 0,
    over: std.atomic.Value(bool) = .init(false),

    fn start(a: *Aside, url: []const u8) !void {
        @memcpy(a.buf[0..url.len], url);
        a.url = a.buf[0..url.len];
        a.thread = try std.Thread.spawn(.{}, run, .{a});
    }

    fn run(a: *Aside) void {
        a.result = a.ask();
        a.over.store(true, .release);
    }

    fn ask(a: *Aside) Error!u16 {
        var res = try a.http.request(.get, a.url, .{});
        defer res.deinit();
        const body = res.readAllAlloc(gpa, 1 << 20) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => |e| e,
        };
        gpa.free(body);
        return res.status;
    }

    fn join(a: *Aside) Error!u16 {
        a.thread.?.join();
        return a.result;
    }
};

test "GOAWAY: what is under way is finished, and what comes next goes over a new connection" {
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, struct {
        fn f(o: *serve.Options) void {
            o.http.max_requests = 3;
        }
    }.f);
    defer r.deinit();
    var slow: [2]Aside = @splat(.{ .http = &r.http });
    for (&slow) |*a| try a.start(r.url("/slow"));
    try r.entered(2);
    for (0..5) |_| try hello(&r);
    try testing.expect(r.h3.stats().connections_opened >= 2);
    r.site.open.store(true, .release);
    for (&slow) |*a| try testing.expectEqual(200, try a.join());
}

test "a request the server did not begin with is sent once more, and not a third time" {
    const Refuse = struct {
        pool: *workerpool.WorkerPool,
        left: std.atomic.Value(u32),

        fn spawn(ctx: ?*anyopaque, task: http.mux.Task) bool {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            while (true) {
                const n = s.left.load(.acquire);
                if (n == 0) break;
                if (s.left.cmpxchgWeak(n, n - 1, .acq_rel, .acquire) == null) return false;
            }
            s.pool.submit(.{ .func = task.func, .ctx = task.ctx }) catch return false;
            return true;
        }

        var current: *@This() = undefined;

        fn tweak(o: *serve.Options) void {
            o.http.dispatcher = .{ .ctx = current, .spawn = spawn };
        }
    };
    const pool: *workerpool.WorkerPool = try .init(gpa, .{ .io = io, .n_workers = 2 });
    defer pool.deinit();
    var refuse: Refuse = .{ .pool = pool, .left = .init(1) };
    Refuse.current = &refuse;
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, Refuse.tweak);
    defer r.deinit();
    try hello(&r);
    try testing.expectEqual(1, r.h3.stats().repeated);
    refuse.left.store(2, .release);
    try testing.expectError(error.StreamReset, r.get("/hello"));
    try testing.expectEqual(0, refuse.left.load(.acquire));
    try testing.expectEqual(2, r.h3.stats().repeated);

    // A body in memory goes again; one from a reader does not.
    refuse.left.store(1, .release);
    var res = try r.http.request(.post, r.url("/count"), .{ .body = "\x00" });
    defer res.deinit();
    try testing.expectEqual(200, res.status);
    refuse.left.store(1, .release);
    var source: ch.Octets = .{ .left = 10 };
    try testing.expectError(error.StreamReset, r.http.request(.post, r.url("/count"), .{ .body_stream = .{ .reader = &source.reader } }));
    try testing.expectEqual(3, r.h3.stats().repeated);
}

test "a server that falls silent: the request fails when the silence is long enough, and the next one gets a new connection" {
    var o = ch.plain;
    o.connections.silence_ms = 400;
    o.connections.keep_alive_ms = 100;
    var p: Pair = undefined;
    try p.init(ok, o, .{});
    defer p.deinit();
    try p.expect(200, "ok");
    p.script.frozen.store(true, .release);
    // A request that is not made again: one that is would go on to a second connection, which nobody answers either.
    try testing.expectError(error.ConnectionClosed, p.http.request(.post, p.url(), .{ .body = "once" }));
    p.script.frozen.store(false, .release);
    try p.expect(200, "ok");
    try testing.expectEqual(2, p.h3.stats().connections_opened);
}

/// A script whose answer never ends, and that forbids its clients to move.
const Unending = struct {
    fn on(p: *Script.Peer, id: transport.StreamId, _: u32) void {
        p.head(id, "200", false);
        p.data(id, "first", false);
    }

    /// The request is under way, the server stands still, and the client has moved without the connection. How
    /// long until the request fails, in milliseconds.
    fn leftBehind(o: client.Options) !i64 {
        var p: Pair = undefined;
        try p.init(on, o, .{});
        defer p.deinit();
        p.script.config.migration = false;
        var res = try p.http.request(.get, p.url(), .{});
        defer res.deinit();
        try testing.expectEqualStrings("first", try res.reader().take(5));
        p.script.frozen.store(true, .release);
        const from = std.Io.Clock.awake.now(io);
        try testing.expectEqual(client.Moved{ .stayed = 1 }, try p.h3.move(null));
        try testing.expectError(error.ReadFailed, res.reader().takeByte());
        return from.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
    }
};

test "move: a connection that stayed, on a network that is gone, loses its request after `left_behind_ms` and not after `silence_ms`" {
    var o = ch.plain;
    o.connections.silence_ms = 30_000;
    o.connections.left_behind_ms = 300;
    const took = try Unending.leftBehind(o);
    errdefer std.debug.print("{d} ms\n", .{took});
    try testing.expect(took >= 250);
    try testing.expect(took < 10_000);
}

test "move: with `left_behind_ms` 0 a connection that stayed is asked nothing, and is lost when the silence is long enough" {
    var o = ch.plain;
    o.connections.silence_ms = 1500;
    o.connections.keep_alive_ms = 0;
    o.connections.left_behind_ms = 0;
    const took = try Unending.leftBehind(o);
    errdefer std.debug.print("{d} ms\n", .{took});
    // Three probe timeouts, which is what it would have had if asked, are a tenth of a second here.
    try testing.expect(took >= 1000);
}

test "move: a connection that stayed and whose server answers goes on with its download, long after `left_behind_ms`" {
    const Fixed = struct {
        fn tweak(o: *serve.Options) void {
            o.connections.migration = false;
        }
    };
    var o = ch.plain;
    o.connections.left_behind_ms = 100;
    var r: Rig = undefined;
    try r.init(o, .{}, Fixed.tweak);
    defer r.deinit();
    var res = try r.http.request(.get, r.url("/endless"), .{});
    defer res.deinit();
    const body = res.reader();
    try body.discardAll(1000);
    try testing.expectEqual(client.Moved{ .stayed = 1 }, try r.h3.move(null));
    io.sleep(.fromMilliseconds(500), .awake) catch {};
    // More than the server may be ahead: the connection takes and gives as before.
    try body.discardAll(8 << 20);
}

test "a sign of life goes out while an answer is under way and the server says nothing" {
    const S = struct {
        fn on(p: *Script.Peer, id: transport.StreamId, _: u32) void {
            p.head(id, "200", false);
            p.data(id, "first", false);
        }
    };
    var o = ch.plain;
    o.connections.keep_alive_ms = 50;
    o.connections.silence_ms = 10_000;
    var p: Pair = undefined;
    try p.init(S.on, o, .{});
    defer p.deinit();
    var res = try p.http.request(.get, p.url(), .{});
    defer res.deinit();
    try testing.expectEqualStrings("first", try res.reader().take(5));
    // The handshake and the request are over, nothing of the application is on its way: what makes the server's
    // connection move from here on are the client's PINGs.
    io.sleep(.fromMilliseconds(100), .awake) catch {};
    const before = p.script.came.load(.acquire);
    try ch.reached(&p.script.came, before + 5);
    try testing.expectEqual(1, p.h3.stats().connections);
}

test "a caller that is canceled lets go of its request and leaves the connection to the others" {
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    try hello(&r);
    var a: Aside = .{ .http = &r.http };
    @memcpy(a.buf[0..r.url("/slow").len], r.url("/slow"));
    a.url = a.buf[0..r.url("/slow").len];
    var f = io.concurrent(Aside.ask, .{&a}) catch return error.SkipZigTest;
    try r.entered(2);
    try testing.expectError(error.Canceled, f.cancel(io));
    r.site.open.store(true, .release);
    try hello(&r);
    try testing.expectEqual(1, r.h3.stats().connections_opened);
}

test "a request that is given up before the connections' thread has seen it is in nobody's way" {
    for ([_]enum { canceled, connect_timeout, total_timeout }{ .canceled, .connect_timeout, .total_timeout }) |way| {
        errdefer std.debug.print("{t}\n", .{way});
        var p: Pair = undefined;
        try p.init(ok, ch.plain, .{ .connect_timeout_ms = 5_000, .total_timeout_ms = 0 });
        defer p.deinit();
        var hold: ch.Hold = undefined;
        try hold.begin(&p.h3);
        var hasty: http.Client = .init(io, gpa, Rig.with(.{
            .connect_timeout_ms = if (way == .connect_timeout) 20 else 0,
            .total_timeout_ms = if (way == .total_timeout) 20 else 0,
        }, &p.h3));
        defer hasty.deinit();
        var a: Aside = .{ .http = &hasty };
        @memcpy(a.buf[0..p.url().len], p.url());
        a.url = a.buf[0..p.url().len];
        const got = blk: {
            // Whatever happens, the client cannot end while its thread stands.
            errdefer hold.release() catch {};
            if (way != .canceled) break :blk a.ask();
            var asking = io.concurrent(Aside.ask, .{&a}) catch {
                try hold.release();
                return error.SkipZigTest;
            };
            errdefer _ = asking.cancel(io) catch {};
            try h.wait(&p, struct {
                fn f(x: *Pair) bool {
                    return x.h3.stats().waiting == 1;
                }
            }.f);
            break :blk asking.cancel(io);
        };
        try hold.release();
        try testing.expectError(if (way == .canceled) error.Canceled else error.Timeout, got);
        try p.expect(200, "ok");
        try testing.expectEqual(1, p.script.requests.load(.acquire));
    }
}

test "a caller that is canceled at the body gets that as the reason; the server hears that nobody listens" {
    const S = struct {
        fn on(p: *Script.Peer, id: transport.StreamId, _: u32) void {
            p.head(id, "200", false);
        }

        fn read(res: *http.Client.Response) Error!void {
            _ = res.reader().takeByte() catch return res.readFailure();
        }
    };
    var p: Pair = undefined;
    try p.init(S.on, ch.plain, .{});
    defer p.deinit();
    {
        var res = try p.http.request(.get, p.url(), .{});
        defer res.deinit();
        var f = io.concurrent(S.read, .{&res}) catch return error.SkipZigTest;
        io.sleep(.fromMilliseconds(20), .awake) catch {};
        try testing.expectError(error.Canceled, f.cancel(io));
    }
    try ch.reached(&p.script.resets, @as(u32, 1));
    try testing.expectEqual(code.request_cancelled, p.script.reset_code.load(.acquire));
}

test "a response that is closed before its end stops the server, and only that answer" {
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    for (0..3) |_| {
        var res = try r.http.request(.get, r.url("/endless"), .{});
        _ = try res.reader().take(100);
        res.deinit();
    }
    try ch.reached(&r.site.failed, @as(u32, 3));
    try hello(&r);
    try testing.expectEqual(1, r.h3.stats().connections_opened);
}

test "time limits: of the whole request, and of one read of the body" {
    const S = struct {
        fn on(p: *Script.Peer, id: transport.StreamId, n: u32) void {
            if (n != 0) p.head(id, "200", false);
        }
    };
    var p: Pair = undefined;
    try p.init(S.on, ch.plain, .{ .total_timeout_ms = 200, .body_read_timeout_ms = 100 });
    defer p.deinit();
    try testing.expectError(error.Timeout, p.http.request(.get, p.url(), .{}));
    var res = try p.http.request(.get, p.url(), .{});
    defer res.deinit();
    try testing.expectError(error.ReadFailed, res.reader().takeByte());
    try testing.expectEqual(error.Timeout, res.readFailure());
    try testing.expectEqual(1, p.h3.stats().connections_opened);
}

test "a WebSocket that is refused: the handler reads no body, and the answer keeps the time limit of a body" {
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, struct {
        fn f(o: *serve.Options) void {
            o.http.websocket = true;
        }
    }.f);
    defer r.deinit();
    for ([_]bool{ false, true }) |tunnel| {
        var res = try r.http.request(.get, r.url("/refuse"), .{
            .upgrade = if (tunnel) .{ .protocol = "websocket" } else null,
            .body_read_timeout_ms = 200,
        });
        defer res.deinit();
        try testing.expectEqual(403, res.status);
        try testing.expectEqualStrings("0", try res.reader().take(1));
        try testing.expectError(error.ReadFailed, res.reader().take(1));
        try testing.expectEqual(error.Timeout, res.readFailure());
    }
    try testing.expectEqual(0, r.site.failed.load(.acquire));
}

test "nobody there, and somebody else there" {
    // A socket that never answers.
    var deaf = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram });
    defer deaf.close(io);
    var h3: client.Client = undefined;
    try h3.init(gpa, ch.v4(), ch.plain);
    defer h3.deinit();
    var hc: http.Client = .init(io, gpa, Rig.with(.{ .connect_timeout_ms = 150 }, &h3));
    defer hc.deinit();
    var buf: [96]u8 = undefined;
    try testing.expectError(error.Timeout, hc.request(.get, ch.urlOf(&buf, deaf.address.getPort(), "/"), .{}));
    try testing.expectError(error.UnknownHostName, hc.request(.get, "https://-.invalid/", .{}));

    // No way there at all: nobody waits for an answer, and there is no limit of time here that would end it.
    {
        var o = ch.plain;
        o.connections.handshake_ms = 3_600_000;
        var far: client.Client = undefined;
        try far.init(gpa, ch.v4(), o);
        defer far.deinit();
        var c: http.Client = .init(io, gpa, Rig.with(.{ .connect_timeout_ms = 0 }, &far));
        defer c.deinit();
        try testing.expectError(error.ConnectFailed, c.request(.get, "https://255.255.255.255/", .{}));
    }

    // Its certificate is for "localhost" and signs itself: neither a name of its own nor a root makes it good.
    var o = ch.plain;
    o.tls.trust = .system;
    o.connections.handshake_ms = 1_000;
    var r: Rig = undefined;
    try r.init(o, .{}, null);
    defer r.deinit();
    try testing.expectError(error.TlsFailed, r.get("/hello"));
    try testing.expectEqual(0, r.h3.stats().connections_opened);
    try testing.expectEqual(0, r.site.entered.load(.acquire));

    // `insecure` is anybody, under any name; `self_signed` looks at the name still.
    for ([_]client.Options.Trust{ .insecure, .self_signed }) |trust| {
        o.tls.trust = trust;
        var other: client.Client = undefined;
        try other.init(gpa, ch.v4(), o);
        defer other.deinit();
        var c: http.Client = .init(io, gpa, Rig.with(.{}, &other));
        defer c.deinit();
        var at: [96]u8 = undefined;
        const url = try std.mem.print(&at, "https://127.0.0.1:{d}/hello", .{r.server.address().getPort()});
        if (trust == .insecure) {
            var res = try c.request(.get, url, .{});
            defer res.deinit();
            try testing.expectEqual(200, res.status);
        } else try testing.expectError(error.TlsFailed, c.request(.get, url, .{}));
    }
}

test "a name with several addresses: the one that answers is used" {
    // "localhost" is `::1` too on most systems; the server is at 127.0.0.1 alone.
    var r: Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    try hello(&r);
    try testing.expectEqual(1, r.h3.stats().connections_opened);
}

test "an address where nobody listens says so: the next one does not wait for its turn, and with no other the request fails at once" {
    var o = ch.plain;
    // Neither runs out while the test lasts: only what the network reports makes room for the second address.
    o.connections.attempt_delay_ms = 3_600_000;
    o.connections.handshake_ms = 3_600_000;
    var r: Rig = undefined;
    try r.init(o, .{ .connect_timeout_ms = 0 }, null);
    defer r.deinit();
    // The server is at 127.0.0.1 alone: at its port of 127.0.0.2 the kernel answers "port unreachable".
    const dead: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = 0 } };
    const live: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    {
        var res = try r.http.request(.get, r.url("/hello"), .{ .addresses = &.{ dead, live } });
        defer res.deinit();
        try testing.expectEqual(200, res.status);
    }
    try testing.expectEqual(1, r.h3.stats().connections_opened);
    // Not `Timeout`, as an address that is silent: nothing was waited for.
    try testing.expectError(error.ConnectFailed, r.http.request(.get, r.url("/hello"), .{ .addresses = &.{dead} }));
    var ended: u64 = 0;
    for (0..r.h3.engine.user.group.workers.len) |i| ended += r.h3.engine.user.group.stats(i).icmp_ended;
    try testing.expectEqual(@as(u64, 2), ended);
}

test "an address that is silent has `attempt_delay_ms` before the next one is tried" {
    var o = ch.plain;
    o.connections.attempt_delay_ms = 20;
    o.connections.handshake_ms = 3_600_000;
    var r: Rig = undefined;
    try r.init(o, .{ .connect_timeout_ms = 0 }, null);
    defer r.deinit();
    // Somebody is at the server's port of 127.0.0.2 and says nothing: no report comes, only time helps.
    var deaf = try (std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = r.server.address().getPort() } }).bind(io, .{ .mode = .dgram });
    defer deaf.close(io);
    const addresses = [_]std.Io.net.IpAddress{ deaf.address, .{ .ip4 = .loopback(0) } };
    {
        var res = try r.http.request(.get, r.url("/hello"), .{ .addresses = &addresses });
        defer res.deinit();
        try testing.expectEqual(200, res.status);
    }
    // An hour of it: the second address has no turn before the caller gives up.
    o.connections.attempt_delay_ms = 3_600_000;
    var slow: client.Client = undefined;
    try slow.init(gpa, ch.v4(), o);
    defer slow.deinit();
    var c: http.Client = .init(io, gpa, Rig.with(.{ .connect_timeout_ms = 300 }, &slow));
    defer c.deinit();
    try testing.expectError(error.Timeout, c.request(.get, r.url("/hello"), .{ .addresses = &addresses }));
    try testing.expectEqual(0, slow.stats().connections_opened);
}

test "a connection with nothing to do ends after its time, and the next request makes a new one" {
    var o = ch.plain;
    o.connections.idle_ms = 60;
    var r: Rig = undefined;
    try r.init(o, .{}, null);
    defer r.deinit();
    try hello(&r);
    try r.quiet();
    try hello(&r);
    try testing.expectEqual(2, r.h3.stats().connections_opened);
}

test "at the limit of connections the one that is idle makes room" {
    var o = ch.plain;
    o.connections.max = 1;
    var r: Rig = undefined;
    try r.init(o, .{}, null);
    defer r.deinit();
    var other: serve.Server = undefined;
    try h.begin(&other, gpa, h.plain(ch.Site.handler, &r.site));
    defer other.deinit();
    var buf: [96]u8 = undefined;
    const url = ch.urlOf(&buf, other.address().getPort(), "/hello");
    for (0..3) |_| {
        try hello(&r);
        var res = try r.http.request(.get, url, .{});
        defer res.deinit();
        try testing.expectEqual(200, res.status);
    }
    try testing.expect(r.h3.stats().connections_opened >= 6);

    // Nor does one have to be idle already.
    var slow: Aside = .{ .http = &r.http };
    try slow.start(r.url("/slow"));
    try r.entered(7);
    var next: Aside = .{ .http = &r.http };
    try next.start(url);
    try h.wait(&r, struct {
        fn f(x: *Rig) bool {
            return x.h3.stats().waiting == 1;
        }
    }.f);
    r.site.open.store(true, .release);
    try testing.expectEqual(200, try slow.join());
    try testing.expectEqual(200, try next.join());
    try testing.expect(r.h3.stats().connections <= 1);
}

test "requests that may not wait any more are told so" {
    var o = ch.plain;
    o.max_waiting = 2;
    const never = struct {
        fn on(_: *Script.Peer, _: transport.StreamId, _: u32) void {}
    }.on;
    var p: Pair = undefined;
    try p.init(never, o, .{ .total_timeout_ms = 60_000, .connect_timeout_ms = 60_000 });
    defer p.deinit();
    // The server does not even do the handshake.
    p.script.frozen.store(true, .release);
    var first: Aside = .{ .http = &p.http };
    try first.start(p.url());
    _ = &first;
    var deaf = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram });
    defer deaf.close(io);
    var buf: [96]u8 = undefined;
    const url = ch.urlOf(&buf, deaf.address.getPort(), "/");
    var second: Aside = .{ .http = &p.http };
    try second.start(url);
    var third: Aside = .{ .http = &p.http };
    try third.start(url);
    try h.wait(&p, struct {
        fn f(x: *Pair) bool {
            return x.h3.stats().waiting == 2;
        }
    }.f);
    // Two of them wait, or two and one has gone; whoever comes now finds no room.
    try testing.expectError(error.ConnectFailed, p.http.request(.get, url, .{}));
    p.script.frozen.store(false, .release);
    p.http.options.round_tripper = null;
    p.h3.deinit();
    for ([_]*Aside{ &first, &second, &third }) |a| {
        if (a.join()) |_| return error.TestUnexpectedResult else |_| {}
    }
    try p.h3.init(gpa, ch.v4(), o);
}

test "the end of the client: requests under way fail, an open response gives what it has and may be closed later" {
    const S = struct {
        fn on(p: *Script.Peer, id: transport.StreamId, n: u32) void {
            if (n == 0) {
                p.head(id, "200", false);
                p.data(id, "some", false);
            }
        }
    };
    var p: Pair = undefined;
    try p.init(S.on, ch.plain, .{});
    var res = try p.http.request(.get, p.url(), .{});
    // It has come, but was not read.
    try testing.expectEqualStrings("some", try res.reader().peek(4));
    var a: Aside = .{ .http = &p.http };
    try a.start(p.url());
    try ch.reached(&p.script.requests, @as(u32, 2));
    p.h3.deinit();
    try testing.expectError(error.ConnectionClosed, a.join());
    try testing.expectEqualStrings("some", try res.reader().take(4));
    try testing.expectError(error.ReadFailed, res.reader().takeByte());
    try testing.expectEqual(error.ConnectionClosed, res.readFailure());
    res.deinit();
    p.http.deinit();
    p.script.deinit();
}

/// Names that are looked up only once a test says so.
const Names = struct {
    asked: std.atomic.Value(u32) = .init(0),
    open: std.atomic.Value(bool) = .init(true),
    vtable: std.Io.VTable = undefined,

    var gate: Names = .{};

    fn over() std.Io {
        gate = .{};
        const v4 = ch.v4();
        gate.vtable = v4.vtable.*;
        gate.vtable.netLookup = lookup;
        return .{ .userdata = v4.userdata, .vtable = &gate.vtable };
    }

    fn lookup(ctx: ?*anyopaque, name: std.Io.net.HostName, results: *std.Io.Queue(std.Io.net.HostName.LookupResult), o: std.Io.net.HostName.LookupOptions) std.Io.net.HostName.LookupError!void {
        _ = gate.asked.fetchAdd(1, .release);
        while (!gate.open.load(.acquire)) io.sleep(.fromMilliseconds(1), .awake) catch {};
        return ch.v4().vtable.netLookup(ctx, name, results, o);
    }
};

test "a socket that breaks ends the client: whoever waits is told, and whoever comes later, too" {
    // No limit of time would end the wait of any of them.
    var r: Rig = undefined;
    try r.initOver(Names.over(), ch.plain, .{ .connect_timeout_ms = 0, .total_timeout_ms = 0 }, null);
    var there = true;
    defer if (there) r.deinit();
    defer Names.gate.open.store(true, .release);
    try hello(&r);
    var asides: [3]Aside = @splat(.{ .http = &r.http });
    const begun, const asks, const late = .{ &asides[0], &asides[1], &asides[2] };
    try begun.start(r.url("/slow"));
    try r.entered(2);
    // The second one waits for the address of its server while the socket goes.
    Names.gate.open.store(false, .release);
    const n = Names.gate.asked.load(.acquire);
    try asks.start("https://127.0.0.1.nip.invalid/");
    try ch.reached(&Names.gate.asked, n + 1);
    ch.breakSocket(&r.h3);
    try ch.workersLeft(&r.h3);
    try testing.expectError(error.ConnectionClosed, begun.join());
    // Nor does it wait for a worker that has gone.
    try testing.expectError(error.Closing, r.h3.move(null));
    try late.start(r.url("/hello"));
    Names.gate.open.store(true, .release);
    const over = h.wait(@as([]Aside, asides[1..]), struct {
        fn f(xs: []Aside) bool {
            for (xs) |*x| if (!x.over.load(.acquire)) return false;
            return true;
        }
    }.f);
    // Whatever still waits is told by this, or the test would not end.
    r.site.open.store(true, .release);
    r.h3.deinit();
    there = false;
    const results = .{ asks.join(), late.join() };
    r.http.deinit();
    r.server.deinit();
    try over;
    try testing.expectError(error.ConnectionClosed, results[1]);
    if (results[0]) |_| return error.Answered else |_| {}
}

test "an answer that came whole with the end of the connection is whole" {
    const body: [60_000]u8 = @splat('w');
    const S = struct {
        fn on(p: *Script.Peer, id: transport.StreamId, _: u32) void {
            p.say(id, "200", &body);
        }
    };
    var o = ch.plain;
    o.buffer = 1000;
    o.connections.silence_ms = 300;
    o.connections.keep_alive_ms = 0;
    var p: Pair = undefined;
    try p.init(S.on, o, .{});
    defer p.deinit();
    var res = try p.http.request(.get, p.url(), .{});
    defer res.deinit();
    try ch.reached(&p.script.delivered, @as(u32, 1));
    p.script.frozen.store(true, .release);
    try h.wait(&p, struct {
        fn f(x: *Pair) bool {
            return x.h3.stats().connections == 0;
        }
    }.f);
    const got = try res.readAllAlloc(gpa, 1 << 20);
    defer gpa.free(got);
    try testing.expectEqualStrings(&body, got);
}

test "a server that breaks the rules, or gives up in the middle" {
    const S = struct {
        var half: transport.StreamId = undefined;

        fn on(p: *Script.Peer, id: transport.StreamId, n: u32) void {
            switch (n) {
                0 => for (0..9) |_| p.head(id, "103", false),
                1 => p.reset(id, code.internal_error),
                2 => {
                    p.head(id, "200", false);
                    p.data(id, "half", false);
                    half = id;
                },
                3 => {
                    p.reset(half, code.internal_error);
                    p.say(id, "200", "ok");
                },
                4 => p.h3.close(&p.carrier, code.no_error),
                else => p.say(id, "200", "ok"),
            }
        }
    };
    var p: Pair = undefined;
    try p.init(S.on, ch.plain, .{});
    defer p.deinit();
    try testing.expectError(error.MalformedResponse, p.http.request(.get, p.url(), .{}));
    try testing.expectError(error.StreamReset, p.http.request(.get, p.url(), .{}));
    {
        var res = try p.http.request(.get, p.url(), .{});
        defer res.deinit();
        try testing.expectEqualStrings("half", try res.reader().take(4));
        try p.expect(200, "ok");
        try testing.expectError(error.StreamReset, res.readAllAlloc(gpa, 100));
    }
    try testing.expectEqual(1, p.h3.stats().connections_opened);
    // What a POST asked for may be done, so it is not asked again; a GET would be, and would have its answer.
    try testing.expectError(error.ConnectionClosed, p.http.request(.post, p.url(), .{ .body = "once" }));
    try p.expect(200, "ok");
    try testing.expectEqual(0, p.h3.stats().repeated);
}

test "a server that takes connections and no requests is given up" {
    var o = ch.plain;
    o.connections.silence_ms = 100;
    o.connections.keep_alive_ms = 0;
    var p: Pair = undefined;
    try p.init(ok, o, .{});
    defer p.deinit();
    p.script.config.streams.max_streams_bidi = 0;
    try testing.expectError(error.ConnectionClosed, p.http.request(.get, p.url(), .{}));
    try testing.expectEqual(3, p.h3.stats().connections_opened);
}

test "without a way over TCP a request that waits for a stream has the whole of its time, whatever full_ms says" {
    var o = ch.plain;
    o.discovery.full_ms = 100;
    var p: Pair = undefined;
    try p.init(ok, o, .{ .connect_timeout_ms = 0, .total_timeout_ms = 600 });
    defer p.deinit();
    p.script.config.streams.max_streams_bidi = 0;
    const from = std.Io.Clock.awake.now(io);
    try testing.expectError(error.Timeout, p.http.request(.get, p.url(), .{}));
    try testing.expect(from.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() >= 600);
    try testing.expectEqual(1, p.h3.stats().connections_opened);
}

test "however a connection ends that took nothing, who waits behind it is served by the next one, or told after three" {
    const Way = struct { ending: Script.Ending, idle_ms: u32 = 30_000, silence_ms: u32 = 30_000 };
    for ([_]Way{
        .{ .ending = .goaway },
        .{ .ending = .close },
        .{ .ending = .none, .idle_ms = 60 },
        .{ .ending = .none, .silence_ms = 100 },
    }) |way| for ([_]u32{ 1, 2, std.math.maxInt(u32) }) |spoiled| {
        errdefer std.debug.print("{t}, idle {d}, silence {d}, {d} of them\n", .{ way.ending, way.idle_ms, way.silence_ms, spoiled });
        var o = ch.plain;
        o.connections.idle_ms = way.idle_ms;
        o.connections.silence_ms = way.silence_ms;
        o.connections.keep_alive_ms = 0;
        var p: Pair = undefined;
        // No clock but the last one, which is not what ends it: `error.Timeout` would be.
        try p.init(ok, o, .{ .connect_timeout_ms = 0, .total_timeout_ms = 20_000 });
        defer p.deinit();
        p.script.spoil(spoiled, way.ending);
        if (spoiled < 3) {
            try p.expect(200, "ok");
            try testing.expectEqual(spoiled + 1, p.h3.stats().connections_opened);
        } else {
            try testing.expectError(error.ConnectionClosed, p.http.request(.get, p.url(), .{}));
            try testing.expectEqual(3, p.h3.stats().connections_opened);
        }
    };
}

test "a server that says GOAWAY at each request, long before its answer, serves all who wait" {
    const S = struct {
        var peers: [6]*Script.Peer = undefined;
        var ids: [6]transport.StreamId = undefined;

        fn on(q: *Script.Peer, id: transport.StreamId, n: u32) void {
            q.h3.shutdown(&q.carrier, .final);
            peers[n] = q;
            ids[n] = id;
            // Not before the last one is here.
            if (n == 5) for (peers, ids) |peer, i| {
                peer.say(i, "200", "ok");
                peer.link.wake();
            };
        }
    };
    var p: Pair = undefined;
    var o = ch.plain;
    // Each connection has one request and is told to go with it: none is to come beside it on a machine that is slow.
    o.connections.per_server = 1;
    try p.init(S.on, o, .{ .total_timeout_ms = 20_000 });
    defer p.deinit();
    p.script.config.streams.max_streams_bidi = 1;
    var hold: ch.Hold = undefined;
    try hold.begin(&p.h3);
    var all: [6]Aside = @splat(.{ .http = &p.http });
    for (&all) |*a| try a.start(p.url());
    try h.wait(&p, struct {
        fn f(x: *Pair) bool {
            return x.h3.stats().waiting == 6;
        }
    }.f);
    try hold.release();
    for (&all) |*a| try testing.expectEqual(200, try a.join());
    try testing.expectEqual(6, p.h3.stats().connections_opened);
}

test "without a way over TCP a request that may be made twice is made again once when its connection breaks off, and one that may not fails" {
    const S = struct {
        const breaks = [_]bool{ true, false, true, true, true, true, false, true };
        fn on(q: *Script.Peer, id: transport.StreamId, n: u32) void {
            if (n < breaks.len and breaks[n]) return q.h3.close(&q.carrier, code.internal_error);
            q.say(id, "200", "ok");
        }
    };
    var p: Pair = undefined;
    try p.init(S.on, ch.plain, .{ .total_timeout_ms = 20_000 });
    defer p.deinit();
    p.script.limits.connect_protocol = true;
    // Also on a connection that has answered nobody: there is no other way.
    try p.expect(200, "ok");
    try testing.expectEqual(2, p.script.requests.load(.acquire));
    try testing.expectEqual(1, p.h3.stats().repeated);
    try testing.expectEqual(2, p.h3.stats().connections_opened);
    // Once.
    try testing.expectError(error.ConnectionClosed, p.http.request(.get, p.url(), .{}));
    try testing.expectEqual(4, p.script.requests.load(.acquire));
    try testing.expectEqual(2, p.h3.stats().repeated);
    // The server may have done what a POST asks: whether it is asked again is the caller's to say.
    try testing.expectError(error.ConnectionClosed, p.http.request(.post, p.url(), .{ .body = "once" }));
    try testing.expectEqual(5, p.script.requests.load(.acquire));
    try testing.expectEqual(2, p.h3.stats().repeated);
    var res = try p.http.request(.post, p.url(), .{ .body = "twice", .headers = &.{.{ .name = "idempotency-key", .value = "1" }} });
    defer res.deinit();
    try testing.expectEqual(200, res.status);
    try testing.expectEqual(7, p.script.requests.load(.acquire));
    try testing.expectEqual(3, p.h3.stats().repeated);
    // A tunnel is a GET to the caller and a conversation to the server: it is not begun twice.
    try testing.expectError(error.ConnectionClosed, p.http.request(.get, p.url(), .{ .upgrade = .{ .protocol = "chat" } }));
    try testing.expectEqual(8, p.script.requests.load(.acquire));
    try testing.expectEqual(3, p.h3.stats().repeated);
}

test "a client that ends while a request waits behind a connection that takes nothing: the request is told" {
    var p: Pair = undefined;
    try p.init(ok, ch.plain, .{ .connect_timeout_ms = 0, .total_timeout_ms = 60_000 });
    defer p.deinit();
    p.script.spoil(std.math.maxInt(u32), .none);
    var one: Aside = .{ .http = &p.http };
    try one.start(p.url());
    try h.wait(&p, struct {
        fn f(x: *Pair) bool {
            return x.h3.stats().connections_opened == 1;
        }
    }.f);
    p.h3.deinit();
    try testing.expectError(error.ConnectionClosed, one.join());
    try p.h3.init(gpa, ch.v4(), ch.plain);
}

test "a ticket brings the client back without a certificate, and early if it may" {
    var t: h.Tickets = undefined;
    try t.init();
    const Own = struct {
        var tls: *const tlsserver.Config = undefined;
        fn f(o: *serve.Options) void {
            o.tls = tls;
            o.early_data = .{};
        }
    };
    Own.tls = &t.tls;
    for ([_]bool{ false, true }) |early| {
        var o = ch.plain;
        o.connections.idle_ms = 60;
        o.tls.early_data = early;
        var r: Rig = undefined;
        try r.init(o, .{}, Own.f);
        defer r.deinit();
        try r.expect("/early", "false");
        try r.quiet();
        try testing.expectEqual(0, r.h3.stats().resumed);
        try r.expect("/early", if (early) "true" else "false");
        try testing.expectEqual(1, r.h3.stats().resumed);
        try testing.expectEqual(@as(u64, if (early) 1 else 0), r.h3.stats().early);
        try r.quiet();
        // Nothing with an effect goes early.
        var res = try r.http.request(.post, r.url("/early"), .{ .body = "x" });
        defer res.deinit();
        const got = try res.readAllAlloc(gpa, 100);
        defer gpa.free(got);
        try testing.expectEqualStrings("false", got);
        try r.quiet();
        // Nor what its caller keeps out, as an intermediary does for its clients (RFC 8470 section 5.2).
        var kept = try r.http.request(.get, r.url("/early"), .{ .no_early_data = true });
        defer kept.deinit();
        const said = try kept.readAllAlloc(gpa, 100);
        defer gpa.free(said);
        try testing.expectEqualStrings("false", said);
        // On a connection that had room for it: the server took the early data of all three.
        try testing.expectEqual(3, r.h3.stats().resumed);
        try testing.expectEqual(@as(u64, if (early) 3 else 0), r.h3.stats().early);
    }
}

test "tls.chain_threads: a server's chain is judged off the worker, once for a connection and not for one that comes back with a ticket; one that is not trusted fails as without" {
    var t: h.Tickets = undefined;
    try t.init();
    const Own = struct {
        var tls: *const tlsserver.Config = undefined;
        fn f(o: *serve.Options) void {
            o.tls = tls;
        }
    };
    Own.tls = &t.tls;
    var o = ch.plain;
    o.connections.idle_ms = 60;
    o.tls.chain_threads = 2;
    {
        var r: Rig = undefined;
        try r.init(o, .{}, Own.f);
        defer r.deinit();
        for (0..2) |_| try r.expect("/early", "false");
        var s = r.h3.stats();
        try testing.expectEqual(1, s.connections_opened);
        try testing.expectEqual(1, s.chains_elsewhere);
        // The ticket stands for the chain that was judged then: nothing is asked of the threads.
        try r.quiet();
        try r.expect("/early", "false");
        s = r.h3.stats();
        try testing.expectEqual(2, s.connections_opened);
        try testing.expectEqual(1, s.resumed);
        try testing.expectEqual(1, s.chains_elsewhere);
    }
    // Without the threads nothing is counted, and the same requests are answered.
    {
        var none = o;
        none.tls.chain_threads = 0;
        var r: Rig = undefined;
        try r.init(none, .{}, Own.f);
        defer r.deinit();
        try r.expect("/early", "false");
        try testing.expectEqual(0, r.h3.stats().chains_elsewhere);
    }
    // A certificate that signs itself, under the roots of the system: the verdict of a thread is the error
    // that the worker's own check is, and no connection counts as opened.
    {
        var strict = o;
        strict.tls.trust = .system;
        strict.connections.handshake_ms = 5_000;
        var r: Rig = undefined;
        try r.init(strict, .{}, null);
        defer r.deinit();
        try testing.expectError(error.TlsFailed, r.get("/hello"));
        const s = r.h3.stats();
        try testing.expectEqual(0, s.connections_opened);
        try testing.expectEqual(1, s.chains_elsewhere);
        try testing.expectEqual(0, r.site.entered.load(.acquire));
    }
    // More threads than a client may have.
    var many = o;
    many.tls.chain_threads = 257;
    var h3: client.Client = undefined;
    try testing.expectError(error.InvalidOptions, h3.init(gpa, ch.v4(), many));
}

test "a name whose first address is dead: the next connection begins with the one that answered, resumed and early" {
    // "localhost" has "::1" in front, and the server is at 127.0.0.1 alone. Without IPv6 there is nothing to see.
    {
        const six: std.Io.net.IpAddress = .{ .ip6 = .loopback(0) };
        const s = six.bind(io, .{ .mode = .dgram, .protocol = .udp }) catch return error.SkipZigTest;
        s.close(io);
    }
    var t: h.Tickets = undefined;
    try t.init();
    const Own = struct {
        var tls: *const tlsserver.Config = undefined;
        fn f(o: *serve.Options) void {
            o.tls = tls;
            o.early_data = .{};
        }
    };
    Own.tls = &t.tls;
    for ([_]bool{ false, true }) |over| {
        errdefer std.debug.print("time over: {}\n", .{over});
        var r: Rig = undefined;
        try r.initOver(io, early_bird, .{}, Own.f);
        defer r.deinit();
        // Then the dead one is tried first each time, but the ticket is not for it.
        if (over) r.h3.history.term_ns = 0;
        try r.expect("/early", "false");
        for (1..4) |n| {
            try r.quiet();
            try r.expect("/early", "true");
            try testing.expectEqual(n, r.h3.stats().resumed);
            try testing.expectEqual(n, r.h3.stats().early);
        }
    }
}

test "an address where a connection comes up and is of no use does not go first again" {
    const On = struct {
        fn busy(p: *Script.Peer, id: transport.StreamId, _: u32) void {
            p.say(id, "503", "later");
        }
        fn stranger(p: *Script.Peer, id: transport.StreamId, _: u32) void {
            p.say(id, "421", "not me");
        }
        fn close(p: *Script.Peer, _: transport.StreamId, _: u32) void {
            p.h3.close(&p.carrier, code.no_error);
        }
    };
    // That it answers is all that counts: a 503 may be the same everywhere.
    // A GET whose connection ends under it is made again, once: the second connection ends like the first.
    const Case = struct { on: @FieldType(Script, "on"), stays: bool = false, spoiled: bool = false, opened: u64 = 1 };
    for ([_]Case{ .{ .on = On.busy, .stays = true }, .{ .on = On.stranger }, .{ .on = On.close, .opened = 2 }, .{ .on = On.busy, .spoiled = true, .opened = 3 } }, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var p: Pair = undefined;
        try p.init(case.on, ch.plain, .{});
        defer p.deinit();
        if (case.spoiled) p.script.spoil(std.math.maxInt(u32), .goaway);
        if (p.http.request(.get, p.url(), .{})) |answer| {
            var res = answer;
            res.deinit();
        } else |_| {}
        try testing.expectEqual(case.opened, p.h3.stats().connections_opened);
        if (case.stays) try testing.expectEqual(1, p.remembered()) else try h.wait(&p, struct {
            fn f(x: *Pair) bool {
                return x.remembered() == 0;
            }
        }.f);
    }
}

/// Early data, and connections that go as soon as they have nothing to do.
const early_bird: client.Options = blk: {
    var o = ch.plain;
    o.tls.early_data = true;
    o.connections.idle_ms = 60;
    break :blk o;
};

test "early data the server does not take: the request goes again on that connection" {
    var e: ch.Early = undefined;
    try e.init();
    e.take.store(false, .release);
    var p: Pair = undefined;
    try p.initTls(ok, e.tls, early_bird, .{});
    defer p.deinit();
    try p.expect(200, "ok");
    try ch.alone(&p.h3);
    try p.expect(200, "ok");
    const s = p.h3.stats();
    try testing.expectEqual(1, e.asked.load(.acquire));
    try testing.expectEqual(1, s.resumed);
    try testing.expectEqual(0, s.early);
    try testing.expectEqual(2, s.connections_opened);
    try testing.expectEqual(2, p.script.requests.load(.acquire));
}

test "early data the server does not take, on a connection that takes nothing at all: the next one serves everybody" {
    var e: ch.Early = undefined;
    try e.init();
    e.take.store(false, .release);
    var p: Pair = undefined;
    try p.initTls(ok, e.tls, early_bird, .{});
    defer p.deinit();
    try p.expect(200, "ok");
    try ch.alone(&p.h3);
    // The server may still have the end of that connection to take in; frozen in the middle of it, its one thread
    // would never read the next client's first packet, and the replay guard would not be asked.
    try ch.reached(&p.script.forgotten, @as(u32, 1));
    p.script.turnAway();
    p.script.frozen.store(true, .release);
    // It goes early, and is the first in line again when that was for nothing: then the addresses are asked of it.
    var first: Aside = .{ .http = &p.http };
    try first.start(p.url());
    try ch.reached(&e.asked, @as(u32, 1));
    var second: Aside = .{ .http = &p.http };
    try second.start(p.url());
    try h.wait(&p, struct {
        fn f(x: *Pair) bool {
            return x.h3.stats().waiting == 2;
        }
    }.f);
    p.script.frozen.store(false, .release);
    try testing.expectEqual(200, try first.join());
    try testing.expectEqual(200, try second.join());
    const s = p.h3.stats();
    try testing.expectEqual(0, s.early);
    try testing.expectEqual(3, s.connections_opened);
    try testing.expectEqual(3, p.script.requests.load(.acquire));
}

test "an early request to a server that is no more fails when its connection does" {
    var e: ch.Early = undefined;
    try e.init();
    var o = early_bird;
    o.connections.handshake_ms = 300;
    var p: Pair = undefined;
    try p.initTls(ok, e.tls, o, .{ .connect_timeout_ms = 0 });
    defer p.deinit();
    for (0..2) |_| {
        try p.expect(200, "ok");
        try ch.alone(&p.h3);
    }
    // There is a ticket, and it is good for early data.
    try testing.expectEqual(1, p.h3.stats().early);
    try testing.expectEqual(1, p.remembered());
    p.script.frozen.store(true, .release);
    try testing.expectError(error.Timeout, p.http.request(.get, p.url(), .{}));
    try testing.expectEqual(0, p.h3.stats().waiting);
    // Nor does the next connection begin there.
    try testing.expectEqual(0, p.remembered());
}

test "what cannot be is refused at the start, and http3_only has no other way" {
    const Wrong = struct {
        fn f(comptime name: []const u8, v: anytype) client.Options {
            var o = ch.plain;
            @field(o, name) = v;
            return o;
        }
    };
    var h3: client.Client = undefined;
    for ([_]client.Options{ Wrong.f("workers", 0), Wrong.f("workers", 257), Wrong.f("buffer", 0), blk: {
        var o = ch.plain;
        o.connections.max = 0;
        break :blk o;
    }, blk: {
        var o = ch.plain;
        o.connections.attempt_delay_ms = 9;
        break :blk o;
    }, blk: {
        var o = ch.plain;
        o.connections.per_server = 0;
        break :blk o;
    }, blk: {
        var o = ch.plain;
        o.connections.per_server = 17;
        break :blk o;
    } }) |o| try testing.expectError(error.InvalidOptions, h3.init(gpa, ch.v4(), o));
    {
        // The most connections to one server that is taken.
        var o = ch.plain;
        o.connections.per_server = 16;
        try h3.init(gpa, ch.v4(), o);
        h3.deinit();
    }
    {
        // The least time between two attempts that is taken.
        var o = ch.plain;
        o.connections.attempt_delay_ms = 10;
        try h3.init(gpa, ch.v4(), o);
        h3.deinit();
    }

    try h3.init(gpa, ch.v4(), ch.plain);
    defer h3.deinit();
    var hc: http.Client = .init(io, gpa, Rig.with(.{ .proxy = .{ .https = "http://127.0.0.1:1", .no_proxy = "-.invalid" } }, &h3));
    defer hc.deinit();
    try testing.expectError(error.UnsupportedScheme, hc.request(.get, "http://localhost/", .{}));
    // Never past the proxy without a word.
    try testing.expectError(error.BadProxy, hc.request(.get, "https://proxied.invalid/", .{}));
    try testing.expectError(error.UnknownHostName, hc.request(.get, "https://-.invalid/", .{}));
    try testing.expectError(error.InvalidHeader, hc.request(.get, "https://-.invalid/", .{ .headers = &.{.{ .name = "Upgrade", .value = "websocket" }} }));

    // It would call itself for ever.
    var o = ch.plain;
    o.mode = .{ .discover = &hc };
    var second: client.Client = undefined;
    try testing.expectError(error.InvalidOptions, second.init(gpa, io, o));
}

test "init with every allocation failing in turn leaves nothing behind" {
    var n: usize = 0;
    while (true) : (n += 1) {
        var failing: testing.FailingAllocator = .init(gpa, .{ .fail_index = n });
        var c: client.Client = undefined;
        c.init(failing.allocator(), io, ch.plain) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        c.deinit();
        break;
    }
    try testing.expect(n > 5);
}
