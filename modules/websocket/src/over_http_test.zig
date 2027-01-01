// SPDX-License-Identifier: MIT

//! `over_http` over loopback: every case of `cases` runs over every transport,
//! with the same handler and the same client code. Tests only.

const std = @import("std");
const http = @import("http");
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");
const http3 = @import("http3");
const workerpool = @import("workerpool");
const over_http = @import("over_http.zig");
const conn = @import("conn.zig");
const deflate = @import("deflate.zig");
const handshake = @import("handshake.zig");

const testing = std.testing;

const Transport = enum { h1, h1_tls, h2, h3 };

/// A server and a client of one transport.
const Rig = struct {
    transport: Transport,
    threaded: std.Io.Threaded,
    pair: tlsserver.keys.CertKeyPair,
    identity: tlsserver.CertifiedKey,
    tls: tlsserver.Config,
    /// The handlers of h2.
    pool: *workerpool.WorkerPool,
    server: http.Server,
    thread: std.Thread,
    server3: http3.Server,
    client: http.Client,
    /// Below `client`, for h3.
    client3: http3.Client,
    scheme: []const u8,
    url_buf: [64]u8,
    /// Set by a test, watched by a handler, and the other way round.
    go: std.Io.Event,
    taken: std.atomic.Value(usize),
    broken: std.atomic.Value(usize),
    /// How `clockHandler` ended, and when (`nowNs`).
    ended: std.atomic.Value(Ended),
    ended_ns: std.atomic.Value(u64),

    const Options = struct {
        handler: http.Server.Handler = echoHandler,
        /// What the server is asked to take over h2 and h3.
        websocket: bool = true,
        /// Handlers of one connection at once.
        handlers: u32 = 8,
        /// How long a connection may be quiet.
        quiet_ms: u32 = 10_000,
    };

    fn start(rig: *Rig, transport: Transport, o: Options) !void {
        if (comptime !http.Server.tls_enabled) if (transport != .h1) return error.SkipZigTest;
        const gpa = testing.allocator;
        rig.transport = transport;
        rig.go = .unset;
        rig.taken = .init(0);
        rig.broken = .init(0);
        rig.ended = .init(.not_yet);
        rig.ended_ns = .init(0);
        rig.threaded = .init(gpa, .{});
        errdefer rig.threaded.deinit();
        const io = rig.threaded.io();
        const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
        try tlsserver.keys.CertKeyPair.fromPem(&rig.pair, gpa, kv.cert_pem, kv.key_pem);
        errdefer rig.pair.deinit(gpa);
        rig.identity = rig.pair.certifiedKey();
        rig.tls = .{
            .certificate = .{ .fixed = &rig.identity },
            .random = undefined, // replaced per connection by the server
            .alpn_protocols = &.{ "h2", "http/1.1" },
        };
        rig.scheme = if (transport == .h1) "ws" else "wss";
        if (transport == .h3) return rig.start3(io, o);
        rig.pool = try .init(gpa, .{ .io = io, .n_workers = o.handlers });
        errdefer rig.pool.deinit();
        rig.server = http.Server.init(io, gpa, .{
            .handler = o.handler,
            .context = rig,
            .h2_websocket = o.websocket,
            .h2_dispatcher = .{ .ctx = rig.pool, .spawn = submit, .max_concurrent_handlers = o.handlers },
            .read_timeout_ms = o.quiet_ms,
            .tls = if (comptime !http.Server.tls_enabled) null else if (transport == .h1) null else .{ .config = &rig.tls },
        });
        errdefer rig.server.deinit();
        rig.server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        rig.client = http.Client.init(io, gpa, .{
            .tls = .{ .verify = .insecure_no_verify },
            .http2 = if (transport == .h2) .alpn() else null,
        });
        errdefer rig.client.deinit();
        rig.thread = try std.Thread.spawn(.{}, serveWrap, .{&rig.server});
    }

    fn start3(rig: *Rig, io: std.Io, o: Options) !void {
        const gpa = testing.allocator;
        rig.server3.init(gpa, io, .{
            .http = .{ .handler = o.handler, .context = rig, .websocket = o.websocket },
            .tls = &rig.tls,
            .address = .{ .ip4 = .loopback(0) },
            .connections = .{ .idle_timeout_ms = o.quiet_ms },
            // One connection may have every thread here: all clients of a test are one host.
            .handlers = .{ .threads = @intCast(o.handlers), .per_connection = o.handlers, .per_address = 0 },
        }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        errdefer rig.server3.deinit();
        try rig.server3.start();
        try rig.client3.init(gpa, io, .{ .mode = .http3_only, .tls = .{ .trust = .insecure } });
        errdefer rig.client3.deinit();
        rig.client = http.Client.init(io, gpa, .{ .round_tripper = rig.client3.roundTripper() });
    }

    fn submit(ctx: ?*anyopaque, task: http.mux.Task) bool {
        const pool: *workerpool.WorkerPool = @ptrCast(@alignCast(ctx.?));
        pool.submit(.{ .func = task.func, .ctx = task.ctx }) catch return false;
        return true;
    }

    fn stop(rig: *Rig) void {
        rig.client.deinit();
        if (rig.transport == .h3) {
            rig.client3.deinit();
            rig.server3.deinit();
        } else {
            rig.server.shutdown();
            rig.thread.join();
            rig.server.deinit();
            rig.pool.deinit();
        }
        rig.pair.deinit(testing.allocator);
        rig.threaded.deinit();
    }

    fn url(rig: *Rig, path: []const u8) []const u8 {
        return std.mem.print(&rig.url_buf, "{s}://127.0.0.1:{d}{s}", .{ rig.scheme, rig.port(), path }) catch unreachable;
    }

    fn httpUrl(rig: *Rig, path: []const u8) []const u8 {
        return std.mem.print(&rig.url_buf, "http{s}://127.0.0.1:{d}{s}", .{ rig.scheme[2..], rig.port(), path }) catch unreachable;
    }

    fn port(rig: *const Rig) u16 {
        return if (rig.transport == .h3) rig.server3.address().getPort() else rig.server.boundAddress().getPort();
    }

    /// What a WebSocket opened by `client` goes over.
    fn proto(rig: *const Rig) http.Client.Proto {
        return switch (rig.transport) {
            .h1, .h1_tls => .http1_1,
            .h2 => .http2,
            .h3 => .http3,
        };
    }
};

fn serveWrap(s: *http.Server) void {
    s.serve() catch {};
}

/// The one handler of every transport: what it does behind the handshake is in
/// the path.
fn echoHandler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    const rig: *Rig = @ptrCast(@alignCast(req.context.?));
    const gpa = testing.allocator;
    if (req.method == .post) {
        const n = try req.reader().discardRemaining();
        return rw.writer().print("{d}", .{n});
    }
    if (std.mem.eql(u8, req.path, "/moved")) {
        rw.setStatus(302);
        try rw.setHeader("Location", "/ws");
        return rw.writeAll("");
    }
    if (!std.mem.startsWith(u8, req.path, "/ws")) return rw.writeAll("plain");
    const ws = over_http.accept(req, rw, .{
        .protocols = &.{"echo"},
        .origins = &.{"https://good.example"},
        .permessage_deflate = true,
        .deflate_takeover = if (std.mem.eql(u8, req.path, "/ws/takeover")) .{ .server = true, .client = true } else .{},
    }) catch |err| switch (err) {
        error.OriginNotAllowed => return rw.writeError(403, "origin"),
        else => return rw.writeError(400, "not a WebSocket"),
    };
    _ = rig.taken.fetchAdd(1, .release);
    errdefer _ = rig.broken.fetchAdd(1, .release);
    if (std.mem.eql(u8, req.path, "/ws/takeover")) return; // only the answer is looked at
    if (std.mem.eql(u8, req.path, "/ws/hold")) try rig.go.wait(rig.threaded.io());
    if (std.mem.eql(u8, req.path, "/ws/quiet")) try rig.threaded.io().sleep(.fromMilliseconds(quiet_for_ms), .awake);

    const message = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(message);
    const packed_state = if (ws.deflate == null) null else try gpa.create(Packed);
    defer if (packed_state) |p| gpa.destroy(p);
    const roomy = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(roomy);
    var wide = ws.reader().limited(.unlimited, roomy);
    const reader = if (std.mem.eql(u8, req.path, "/ws/wide")) &wide.interface else ws.reader();
    var c = try conn.Conn.init(.server, reader, ws.writer(), message, .{
        .deflate = if (packed_state) |p| p.options(ws.deflate.?) else null,
    });
    if (std.mem.eql(u8, req.path, "/ws/protocol")) try c.writeMessage(.text, ws.protocol orelse "none");
    if (std.mem.eql(u8, req.path, "/ws/bye")) try c.close(1001, "server goes");
    while (true) {
        const m = c.readMessage() catch |err| switch (err) {
            // The stream is gone, or the client left without a word.
            error.ReadFailed, error.EndOfStream, error.WriteFailed => return err,
            // Closed; or the client was told what it did wrong, which a reset could overtake.
            else => return,
        };
        // Not before the client has the answer to its handshake: over HTTP/3 a reset may overtake that.
        if (std.mem.eql(u8, req.path, "/ws/fail")) return error.Broken;
        try c.writeMessage(m.opcode, m.payload);
    }
}

const quiet_for_ms = 1000;

/// Everything one side of permessage-deflate works in.
const Packed = struct {
    in: [64 * 1024]u8,
    out: [64 * 1024]u8,
    window: deflate.Window,
    compressor: deflate.Compressor,

    fn options(p: *Packed, params: deflate.Params) conn.Deflate {
        return .{ .compressed_buf = &p.in, .params = params, .window = &p.window, .compressor = &p.compressor, .out_buf = &p.out };
    }
};

/// A client's end: `over_http.connect` and a `Conn` over it.
const Caller = struct {
    ws: over_http.Connected,
    c: conn.Conn,
    message: []u8,
    prng: std.Random.DefaultPrng,

    fn open(caller: *Caller, rig: *Rig, path: []const u8, options: over_http.ConnectOptions) !void {
        caller.ws = try over_http.connect(&rig.client, rig.url(path), options);
        errdefer caller.ws.deinit();
        caller.message = try testing.allocator.alloc(u8, 1 << 20);
        errdefer testing.allocator.free(caller.message);
        caller.prng = .init(1);
        caller.c = try .init(.client, caller.ws.reader(), caller.ws.writer(), caller.message, .{ .mask_random = caller.prng.random() });
    }

    fn deinit(caller: *Caller) void {
        caller.ws.deinit();
        testing.allocator.free(caller.message);
    }

    fn echo(caller: *Caller, opcode: @import("frame.zig").Opcode, payload: []const u8) !void {
        try caller.c.writeMessage(opcode, payload);
        const got = try caller.c.readMessage();
        try testing.expectEqual(opcode, got.opcode);
        try testing.expectEqualSlices(u8, payload, got.payload);
    }

    /// The closing handshake and the end of the stream behind it.
    fn bye(caller: *Caller) !void {
        try caller.c.close(1000, "bye");
        try testing.expectError(error.Closed, caller.c.readMessage());
        try testing.expectEqual(@as(?u16, 1000), caller.c.peer_close.?.code);
        try testing.expect(caller.ws.finish(10_000));
    }
};

/// An ordinary request beside the WebSockets, on the same connection over h2 and
/// h3.
fn plainGet(rig: *Rig) !void {
    var res = try rig.client.request(.get, rig.httpUrl("/plain"), .{});
    defer res.deinit();
    try testing.expectEqual(@as(u16, 200), res.status);
    const body = try res.reader().allocRemaining(testing.allocator, .limited(64));
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("plain", body);
}

fn awaitCount(rig: *Rig, count: *std.atomic.Value(usize), n: usize) !void {
    for (0..3000) |_| {
        if (count.load(.acquire) >= n) return;
        try rig.threaded.io().sleep(.fromMilliseconds(10), .awake);
    }
    return error.NeverHappened;
}

fn overEvery(o: Rig.Options, case: *const fn (rig: *Rig) anyerror!void) !void {
    for (std.enums.values(Transport)) |transport| {
        const rig = try testing.allocator.create(Rig);
        defer testing.allocator.destroy(rig);
        rig.start(transport, o) catch |err| switch (err) {
            error.SkipZigTest => continue,
            else => return err,
        };
        defer rig.stop();
        case(rig) catch |err| {
            std.debug.print("over {t}: {t}\n", .{ transport, err });
            return err;
        };
    }
}

test "every transport: one handler echoes text and binary, and both sides end in good order" {
    try overEvery(.{}, struct {
        fn case(rig: *Rig) anyerror!void {
            var caller: Caller = undefined;
            try caller.open(rig, "/ws", .{ .protocols = &.{ "other", "echo" } });
            defer caller.deinit();
            try testing.expectEqual(rig.proto(), caller.ws.proto());
            try testing.expectEqualStrings("echo", caller.ws.protocol.?);
            try testing.expectEqual(null, caller.ws.deflate);
            try caller.echo(.text, "hello");
            try caller.echo(.binary, "\x00\x01\xff");
            try caller.echo(.text, "");
            try caller.bye();
            // And none of it broke anything.
            try plainGet(rig);
            try testing.expectEqual(@as(usize, 0), rig.broken.load(.acquire));
        }
    }.case);
}

test "every transport: a message larger than any window goes through whole" {
    try overEvery(.{}, struct {
        fn case(rig: *Rig) anyerror!void {
            var caller: Caller = undefined;
            try caller.open(rig, "/ws", .{});
            defer caller.deinit();
            const big = try testing.allocator.alloc(u8, 700 * 1024);
            defer testing.allocator.free(big);
            var prng: std.Random.DefaultPrng = .init(2);
            prng.random().bytes(big);
            try caller.echo(.binary, big);
            try caller.echo(.binary, big);
            try caller.bye();
        }
    }.case);
}

test "every transport: permessage-deflate is agreed on in the same fields" {
    try overEvery(.{}, struct {
        fn case(rig: *Rig) anyerror!void {
            var caller: Caller = undefined;
            try caller.open(rig, "/ws", .{ .permessage_deflate = true });
            defer caller.deinit();
            const state = try testing.allocator.create(Packed);
            defer testing.allocator.destroy(state);
            caller.c = try .init(.client, caller.ws.reader(), caller.ws.writer(), caller.message, .{
                .mask_random = caller.prng.random(),
                .deflate = state.options(caller.ws.deflate.?),
            });
            const text = try testing.allocator.alloc(u8, 200 * 1024);
            defer testing.allocator.free(text);
            for (text, 0..) |*b, i| b.* = "the same words again and again, "[i % 32];
            try caller.echo(.text, text);
            try caller.echo(.text, text[0..1000]);
            // `Conn` wants a compressed frame whole in the reader's buffer: this one is over 4 KiB.
            const noise = text[0 .. 12 * 1024];
            var prng: std.Random.DefaultPrng = .init(3);
            for (noise) |*b| b.* = 'a' + prng.random().uintLessThan(u8, 64) % 26;
            try caller.echo(.text, noise);
            try caller.bye();
        }
    }.case);
}

test "every transport: a compressed frame over the reader's buffer needs a wider one, and gets through it" {
    try overEvery(.{}, struct {
        fn case(rig: *Rig) anyerror!void {
            const noise = try testing.allocator.alloc(u8, 40 * 1024);
            defer testing.allocator.free(noise);
            var prng: std.Random.DefaultPrng = .init(5);
            for (noise) |*b| b.* = 'a' + prng.random().uintLessThan(u8, 26);
            const state = try testing.allocator.create(Packed);
            defer testing.allocator.destroy(state);
            const roomy = try testing.allocator.alloc(u8, 64 * 1024);
            defer testing.allocator.free(roomy);
            for ([_][]const u8{ "/ws/wide", "/ws" }) |path| {
                var caller: Caller = undefined;
                try caller.open(rig, path, .{ .permessage_deflate = true });
                defer caller.deinit();
                var wide = caller.ws.reader().limited(.unlimited, roomy);
                caller.c = try .init(.client, &wide.interface, caller.ws.writer(), caller.message, .{
                    .mask_random = caller.prng.random(),
                    .deflate = state.options(caller.ws.deflate.?),
                });
                if (path.len > "/ws".len) {
                    try caller.echo(.text, noise);
                    try caller.bye();
                } else if (rig.proto() != .http1_1) {
                    try caller.c.writeMessage(.text, noise);
                    try testing.expectError(error.Closed, caller.c.readMessage());
                    try testing.expectEqual(@as(?u16, 1009), caller.c.peer_close.?.code);
                }
            }
        }
    }.case);
}

test "every transport: with every handler of a connection taken, the next WebSocket waits for one" {
    try overEvery(.{ .handlers = 1 }, struct {
        fn case(rig: *Rig) anyerror!void {
            if (rig.proto() == .http1_1) return; // a connection of its own has a handler of its own
            const Next = struct {
                fn run(r: *Rig, url: []const u8, result: *anyerror!void) void {
                    result.* = open(r, url);
                }
                fn open(r: *Rig, url: []const u8) !void {
                    var ws = try over_http.connect(&r.client, url, .{});
                    defer ws.deinit();
                    var message: [64]u8 = undefined;
                    var prng: std.Random.DefaultPrng = .init(6);
                    var c: conn.Conn = try .init(.client, ws.reader(), ws.writer(), &message, .{ .mask_random = prng.random() });
                    try c.writeMessage(.text, "at last");
                    try testing.expectEqualStrings("at last", (try c.readMessage()).payload);
                }
            };
            var first: Caller = undefined;
            try first.open(rig, "/ws", .{});
            defer first.deinit();
            var result: anyerror!void = {};
            {
                const thread = try std.Thread.spawn(.{}, Next.run, .{ rig, rig.url("/ws"), &result });
                defer thread.join();
                errdefer first.ws.up.shutdown();
                try rig.threaded.io().sleep(.fromMilliseconds(100), .awake);
                try testing.expectEqual(@as(usize, 1), rig.taken.load(.acquire));
                try first.echo(.text, "mine");
                try first.bye();
            }
            try result;
            try testing.expectEqual(@as(usize, 2), rig.taken.load(.acquire));
        }
    }.case);
}

test "every transport: an origin that is not allowed is refused, and the connection serves on" {
    try overEvery(.{}, struct {
        fn case(rig: *Rig) anyerror!void {
            var status: u16 = 0;
            try testing.expectError(error.UnexpectedStatus, over_http.connect(&rig.client, rig.url("/ws"), .{
                .headers = &.{.{ .name = "Origin", .value = "https://evil.example" }},
                .status = &status,
            }));
            try testing.expectEqual(@as(u16, 403), status);
            try testing.expectEqual(@as(usize, 0), rig.taken.load(.acquire));
            try plainGet(rig);
            var caller: Caller = undefined;
            try caller.open(rig, "/ws", .{ .headers = &.{.{ .name = "Origin", .value = "https://good.example" }} });
            defer caller.deinit();
            try caller.echo(.text, "in");
            try caller.bye();
        }
    }.case);
}

test "every transport: a handler that knows no WebSocket answers, and nothing opens" {
    try overEvery(.{}, struct {
        fn case(rig: *Rig) anyerror!void {
            var status: u16 = 0;
            try testing.expectError(error.UnexpectedStatus, over_http.connect(&rig.client, rig.url("/plain"), .{ .status = &status }));
            // Its 200 would open the tunnel over the other two.
            try testing.expectEqual(@as(u16, if (rig.proto() == .http1_1) 200 else 501), status);
            try plainGet(rig);
        }
    }.case);
}

test "every transport: a handler written for the 101 alone refuses with a status, and takes it over HTTP/1.1" {
    try overEvery(.{ .handler = struct {
        fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
            const accepted = handshake.acceptHandshake(req.head, .{}) catch return rw.writeError(400, "no");
            const up = try handshake.respondUpgraded(req, rw, accepted);
            try up.writer.writeAll("raw");
            try up.writer.flush();
        }
    }.handler }, struct {
        fn case(rig: *Rig) anyerror!void {
            var status: u16 = 0;
            var ws = over_http.connect(&rig.client, rig.url("/ws"), .{ .status = &status }) catch |err| {
                try testing.expect(rig.proto() != .http1_1);
                try testing.expectEqual(error.UnexpectedStatus, err);
                try testing.expectEqual(@as(u16, 400), status);
                return;
            };
            defer ws.deinit();
            try testing.expectEqual(http.Client.Proto.http1_1, rig.proto());
            try testing.expectEqualStrings("raw", try ws.reader().take(3));
        }
    }.case);
}

test "every transport: the server closes first" {
    try overEvery(.{}, struct {
        fn case(rig: *Rig) anyerror!void {
            var caller: Caller = undefined;
            try caller.open(rig, "/ws/bye", .{});
            defer caller.deinit();
            try testing.expectError(error.Closed, caller.c.readMessage());
            try testing.expectEqual(@as(?u16, 1001), caller.c.peer_close.?.code);
            try testing.expectEqualStrings("server goes", caller.c.peer_close.?.reason);
            try testing.expect(caller.ws.finish(10_000));
            try testing.expectEqual(@as(usize, 0), rig.broken.load(.acquire));
        }
    }.case);
}

test "every transport: a client that leaves without a word ends its own WebSocket alone" {
    try overEvery(.{}, struct {
        fn case(rig: *Rig) anyerror!void {
            var stays: Caller = undefined;
            try stays.open(rig, "/ws", .{});
            defer stays.deinit();
            {
                var leaves: Caller = undefined;
                try leaves.open(rig, "/ws", .{});
                defer leaves.deinit();
                try leaves.echo(.text, "one");
            }
            try awaitCount(rig, &rig.broken, 1); // its handler was told
            try stays.echo(.text, "two");
            try plainGet(rig);
            try stays.bye();
            try testing.expectEqual(@as(usize, 1), rig.broken.load(.acquire));
        }
    }.case);
}

test "every transport: a handler that fails ends its own WebSocket alone" {
    try overEvery(.{}, struct {
        fn case(rig: *Rig) anyerror!void {
            var stays: Caller = undefined;
            try stays.open(rig, "/ws", .{});
            defer stays.deinit();
            {
                var broken: Caller = undefined;
                try broken.open(rig, "/ws/fail", .{});
                defer broken.deinit();
                try broken.c.writeMessage(.text, "one");
                if (broken.c.readMessage()) |_| return error.TestUnexpectedResult else |err| try testing.expect(err != error.Closed);
                try testing.expect(!broken.ws.finish(10_000) or rig.proto() == .http1_1);
            }
            try stays.echo(.text, "two");
            try plainGet(rig);
            try stays.bye();
        }
    }.case);
}

test "every transport: fifty WebSockets beside ordinary requests" {
    const n = 50;
    try overEvery(.{ .handlers = n + 6 }, struct {
        fn case(rig: *Rig) anyerror!void {
            const callers = try testing.allocator.alloc(Caller, n);
            defer testing.allocator.free(callers);
            var open: usize = 0;
            defer for (callers[0..open]) |*c| c.deinit();
            for (callers) |*c| {
                try c.open(rig, "/ws", .{});
                open += 1;
            }
            try awaitCount(rig, &rig.taken, n);
            var text: [32]u8 = undefined;
            for (0..3) |round| for (callers, 0..) |*c, i| {
                try c.echo(.text, try std.mem.print(&text, "{d} in round {d}", .{ i, round }));
                if (i % 10 == 0) try plainGet(rig);
            };
            for (callers) |*c| try c.bye();
            try testing.expectEqual(@as(usize, 0), rig.broken.load(.acquire));
        }
    }.case);
}

test "every transport: a WebSocket quiet for several read timeouts stays" {
    try overEvery(.{ .quiet_ms = quiet_for_ms / 5 }, struct {
        fn case(rig: *Rig) anyerror!void {
            var caller: Caller = undefined;
            try caller.open(rig, "/ws/quiet", .{});
            defer caller.deinit();
            const io = rig.threaded.io();
            const t0 = std.Io.Clock.awake.now(io);
            try caller.echo(.text, "still here");
            try testing.expect(t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() >= quiet_for_ms - 20);
            try caller.bye();
        }
    }.case);
}

test "every transport: a handler that does not read stops its own client, not the others" {
    try overEvery(.{}, struct {
        fn case(rig: *Rig) anyerror!void {
            const io = rig.threaded.io();
            var held: Caller = undefined;
            try held.open(rig, "/ws/hold", .{});
            defer held.deinit();
            const big = try testing.allocator.alloc(u8, 900 * 1024);
            defer testing.allocator.free(big);
            @memset(big, 'b');
            var sent: std.atomic.Value(bool) = .init(false);
            const Sender = struct {
                fn run(c: *Caller, payload: []const u8, done: *std.atomic.Value(bool)) void {
                    c.c.writeMessage(.binary, payload) catch return;
                    done.store(true, .release);
                }
            };
            {
                const thread = try std.Thread.spawn(.{}, Sender.run, .{ &held, big, &sent });
                defer thread.join();
                defer rig.go.set(io);
                // Long enough for the windows to fill.
                try io.sleep(.fromMilliseconds(100), .awake);
                // Over HTTP/1.1 the kernel's socket buffers may take it all.
                if (rig.proto() != .http1_1) try testing.expect(!sent.load(.acquire));
                // Beside it an upload larger than the connection's first window, and a
                // second WebSocket.
                var res = try rig.client.request(.post, rig.httpUrl("/upload"), .{ .body = big[0 .. 300 * 1024] });
                defer res.deinit();
                try testing.expectEqual(@as(u16, 200), res.status);
                var other: Caller = undefined;
                try other.open(rig, "/ws", .{});
                defer other.deinit();
                try other.echo(.text, "beside it");
                try other.bye();
                if (rig.proto() != .http1_1) try testing.expect(!sent.load(.acquire));
            }
            try testing.expect(sent.load(.acquire));
            const got = try held.c.readMessage();
            try testing.expectEqualSlices(u8, big, got.payload);
            try held.bye();
        }
    }.case);
}

test "every transport: accept hands the handler the agreed subprotocol" {
    try overEvery(.{}, struct {
        fn case(rig: *Rig) anyerror!void {
            var caller: Caller = undefined;
            try caller.open(rig, "/ws/protocol", .{ .protocols = &.{"echo"} });
            defer caller.deinit();
            const got = try caller.c.readMessage();
            try testing.expectEqualStrings("echo", got.payload);
            try caller.bye();
        }
    }.case);
}

test "every transport: connect refuses a handshake field, follows no redirect and asks the destination filter" {
    try overEvery(.{}, struct {
        fn case(rig: *Rig) anyerror!void {
            try testing.expectError(error.InvalidHeader, over_http.connect(&rig.client, rig.url("/ws"), .{
                .headers = &.{.{ .name = "Sec-WebSocket-Version", .value = "13" }},
            }));
            var status: u16 = 0;
            try testing.expectError(error.UnexpectedStatus, over_http.connect(&rig.client, rig.url("/moved"), .{ .status = &status }));
            try testing.expectEqual(@as(u16, 302), status);
            const Refuse = struct {
                fn allow(_: ?*anyopaque, _: http.Url, _: http.Url) bool {
                    return false;
                }
            };
            try testing.expectError(error.RedirectRefused, over_http.connect(&rig.client, rig.url("/ws"), .{
                .destination_filter = .{ .allow = Refuse.allow },
            }));
            try testing.expectEqual(@as(usize, 0), rig.taken.load(.acquire));
        }
    }.case);
}

test "every transport: an upper-case scheme, and the takeover asked for is what both sides agree on" {
    try overEvery(.{}, struct {
        fn case(rig: *Rig) anyerror!void {
            var url_buf: [64]u8 = undefined;
            const low = rig.url("/ws/takeover");
            const upper = try std.mem.print(&url_buf, "{s}", .{low});
            const scheme_len = std.mem.findScalar(u8, upper, ':').?;
            for (upper[0..scheme_len]) |*ch| ch.* = std.ascii.toUpper(ch.*);
            var ws = try over_http.connect(&rig.client, upper, .{
                .permessage_deflate = true,
                .deflate_takeover = .{ .server = true, .client = true },
            });
            defer ws.deinit();
            try testing.expectEqual(false, ws.deflate.?.server_no_context_takeover);
            try testing.expectEqual(false, ws.deflate.?.client_no_context_takeover);
        }
    }.case);
}

test "every transport: the :protocol name of an extended CONNECT is compared without case" {
    try overEvery(.{}, struct {
        fn case(rig: *Rig) anyerror!void {
            // HTTP/1.1 has no `:protocol`.
            if (rig.proto() == .http1_1) return;
            for ([_][]const u8{"WebSocket"}) |name| {
                var res = try rig.client.request(.get, rig.httpUrl("/ws"), .{
                    .headers = &.{.{ .name = "Sec-WebSocket-Version", .value = "13" }},
                    .upgrade = .{ .protocol = name },
                });
                defer res.deinit();
                try testing.expectEqual(@as(u16, 200), res.status);
            }
        }
    }.case);
}

test "a server that does not offer it: a client that speaks h2 opens its WebSocket over HTTP/1.1" {
    const rig = try testing.allocator.create(Rig);
    defer testing.allocator.destroy(rig);
    try rig.start(.h2, .{ .websocket = false });
    defer rig.stop();
    {
        // An h2 connection is there already.
        var res = try rig.client.request(.get, rig.httpUrl("/plain"), .{});
        defer res.deinit();
        try testing.expectEqual(http.Client.Proto.http2, res.proto());
    }
    var caller: Caller = undefined;
    try caller.open(rig, "/ws", .{});
    defer caller.deinit();
    try testing.expectEqual(http.Client.Proto.http1_1, caller.ws.proto());
    try caller.echo(.text, "over the other one");
    try plainGet(rig);
    try caller.bye();
}

test "a server that does not offer it: a client that may speak HTTP/3 only says so" {
    const rig = try testing.allocator.create(Rig);
    defer testing.allocator.destroy(rig);
    try rig.start(.h3, .{ .websocket = false });
    defer rig.stop();
    try testing.expectError(error.UnsupportedHttpVersion, over_http.connect(&rig.client, rig.url("/ws"), .{}));
    try plainGet(rig);
    try testing.expectEqual(@as(usize, 0), rig.taken.load(.acquire));
}

// The program of the README: its handler and its dispatcher as they stand there.
const readme = struct {
    const websocket = @import("root.zig");

    fn echo(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        const ws = websocket.accept(req, rw, .{ .protocols = &.{"chat"} }) catch |err| switch (err) {
            error.OriginNotAllowed => return rw.writeError(403, "origin not allowed"),
            else => return rw.writeError(400, "a WebSocket, please"),
        };
        var message: [64 * 1024]u8 = undefined;
        var c: websocket.conn.Conn = try .init(.server, ws.reader(), ws.writer(), &message, .{});
        while (true) {
            // Closed in order, or broken; what a client did wrong it has been told in a Close. An error returned here would
            // reset the stream, and over HTTP/3 could overtake that.
            const m = c.readMessage() catch return;
            try c.writeMessage(m.opcode, m.payload);
        }
    }

    /// The handlers of HTTP/2 and HTTP/3 run on one pool; a WebSocket holds a thread of it while it is open.
    fn spawn(ctx: ?*anyopaque, task: http.mux.Task) bool {
        const pool: *workerpool.WorkerPool = @ptrCast(@alignCast(ctx.?));
        pool.submit(.{ .func = task.func, .ctx = task.ctx }) catch return false;
        return true;
    }
};

test "the program of the README: one handler and one pool behind both servers, a client over each version" {
    if (comptime !http.Server.tls_enabled) return error.SkipZigTest;
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.CertKeyPair = undefined;
    try pair.fromPem(gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);
    const certificate = pair.certifiedKey();
    const tls: tlsserver.Config = .{
        .certificate = .{ .fixed = &certificate },
        .alpn_protocols = &.{ "h2", "http/1.1" },
        .random = undefined,
    };
    const pool: *workerpool.WorkerPool = try .init(gpa, .{ .io = io, .n_workers = 4 });
    defer pool.deinit();
    const dispatcher: http.mux.Dispatcher = .{ .ctx = pool, .spawn = readme.spawn, .max_concurrent_handlers = 32 };

    var quick: http3.Server = undefined;
    quick.init(gpa, io, .{
        .http = .{ .handler = readme.echo, .websocket = true, .dispatcher = dispatcher },
        .tls = &tls,
        .address = .{ .ip4 = .loopback(0) },
    }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer quick.deinit();
    try quick.start();
    var classic: http.Server = .init(io, gpa, .{
        .handler = readme.echo,
        .tls = .{ .config = &tls },
        .h2_websocket = true,
        .h2_dispatcher = dispatcher,
    });
    defer classic.deinit();
    classic.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&classic});
    defer thread.join();
    defer classic.shutdown();

    var carrier: http3.Client = undefined;
    try carrier.init(gpa, io, .{ .mode = .http3_only, .tls = .{ .trust = .insecure } });
    defer carrier.deinit();
    const options: http.Client.Options = .{ .tls = .{ .verify = .insecure_no_verify } };
    for ([_]http.Client.Proto{ .http1_1, .http2, .http3 }) |version| {
        var o = options;
        if (version == .http2) o.http2 = .alpn();
        if (version == .http3) o.round_tripper = carrier.roundTripper();
        var client: http.Client = .init(io, gpa, o);
        defer client.deinit();
        var url_buf: [64]u8 = undefined;
        const port = (if (version == .http3) quick.address() else classic.boundAddress()).getPort();
        const url = try std.mem.print(&url_buf, "wss://127.0.0.1:{d}/chat", .{port});

        // The handler names no origins: only the server's own, by `Host` or `:authority`.
        var status: u16 = 0;
        try testing.expectError(error.UnexpectedStatus, over_http.connect(&client, url, .{
            .headers = &.{.{ .name = "Origin", .value = "https://evil.example" }},
            .status = &status,
        }));
        try testing.expectEqual(@as(u16, 403), status);
        var origin_buf: [64]u8 = undefined;
        const own = try std.mem.print(&origin_buf, "https://127.0.0.1:{d}", .{port});

        var message: [1024]u8 = undefined;
        var ws = try over_http.connect(&client, url, .{
            .protocols = &.{"chat"},
            .headers = &.{.{ .name = "Origin", .value = own }},
        });
        defer ws.deinit();
        try testing.expectEqual(version, ws.proto());
        try testing.expectEqualStrings("chat", ws.protocol.?);
        var prng: std.Random.DefaultPrng = .init(4);
        var c: conn.Conn = try .init(.client, ws.reader(), ws.writer(), &message, .{ .mask_random = prng.random() });
        try c.writeMessage(.text, "hello");
        try testing.expectEqualStrings("hello", (try c.readMessage()).payload);
        try c.close(1000, "");
        while (c.readMessage()) |_| {} else |err| if (err != error.Closed) return err;
        try testing.expect(ws.finish(10_000));
    }
}

// ── the clocks of an accepted WebSocket ─────────────────────────────────────

const Ended = enum(u8) { not_yet, read_failed, write_failed, closed, other };

fn nowNs(io: std.Io) u64 {
    return @intCast(@max(0, std.Io.Timestamp.now(io, .awake).nanoseconds));
}

/// Accepts with the clocks its path names, then echoes until a read or a write
/// fails, and says in `Rig.ended` which.
fn clockHandler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    const rig: *Rig = @ptrCast(@alignCast(req.context.?));
    const path = req.path;
    if (!std.mem.startsWith(u8, path, "/clock")) return rw.writeAll("plain");
    var options: handshake.ServerAcceptOptions = .{};
    if (std.mem.eql(u8, path, "/clock/idle")) options.idle_timeout_ms = 400;
    if (std.mem.eql(u8, path, "/clock/write")) options.write_timeout_ms = 200;
    if (std.mem.eql(u8, path, "/clock/close")) options.close_timeout_ms = 300;
    if (std.mem.eql(u8, path, "/clock/close-without")) options.close_timeout_ms = 0;
    const ws = over_http.accept(req, rw, options) catch return rw.writeError(400, "not a WebSocket");
    var message: [256]u8 = undefined;
    var c = try conn.Conn.init(.server, ws.reader(), ws.writer(), &message, .{});
    var how: Ended = .other;
    defer {
        rig.ended_ns.store(nowNs(rig.threaded.io()), .release);
        rig.ended.store(how, .release);
    }
    if (std.mem.eql(u8, path, "/clock/write")) {
        // More than the socket buffers of a loopback connection take.
        const chunk: [64 * 1024]u8 = @splat('w');
        for (0..4096) |_| c.writeMessage(.binary, &chunk) catch {
            how = .write_failed;
            return;
        };
        return;
    }
    if (std.mem.startsWith(u8, path, "/clock/close")) try ws.close(&c, 1000, "");
    while (true) {
        const m = c.readMessage() catch |err| {
            how = switch (err) {
                error.ReadFailed => .read_failed,
                error.Closed => .closed,
                else => .other,
            };
            return;
        };
        c.writeMessage(m.opcode, m.payload) catch {
            how = .write_failed;
            return;
        };
    }
}

/// How the handler ended, or null when it had not `within_ms` from now.
fn awaitEnded(rig: *Rig, within_ms: u32) !?Ended {
    var waited_ms: u32 = 0;
    while (true) : (waited_ms += 5) {
        const how = rig.ended.load(.acquire);
        if (how != .not_yet) return how;
        if (waited_ms >= within_ms) return null;
        try rig.threaded.io().sleep(.fromMilliseconds(5), .awake);
    }
}

fn overHttp1(o: Rig.Options, case: *const fn (rig: *Rig) anyerror!void) !void {
    for ([_]Transport{ .h1, .h1_tls }) |transport| {
        const rig = try testing.allocator.create(Rig);
        defer testing.allocator.destroy(rig);
        rig.start(transport, o) catch |err| switch (err) {
            error.SkipZigTest => continue,
            else => return err,
        };
        defer rig.stop();
        case(rig) catch |err| {
            std.debug.print("over {t}: {t}\n", .{ transport, err });
            return err;
        };
    }
}

test "clocks: the defaults of accept are two minutes of silence, ten seconds of a write that stands, five seconds to close" {
    const o: handshake.ServerAcceptOptions = .{};
    try testing.expectEqual(@as(u32, 120_000), o.idle_timeout_ms);
    try testing.expectEqual(@as(u32, 10_000), o.write_timeout_ms);
    try testing.expectEqual(@as(u32, 5_000), o.close_timeout_ms);
}

test "clocks: over HTTP/1.1 a client that sends nothing for idle_timeout_ms is ended and a ping renews it; over HTTP/2 and HTTP/3 the stream keeps its connection's" {
    try overEvery(.{ .handler = clockHandler }, struct {
        fn case(rig: *Rig) anyerror!void {
            const io = rig.threaded.io();
            // Taken before the server can have set its clock: the first gap
            // is from the opening to the first ping.
            var last_ns = nowNs(io);
            var caller: Caller = undefined;
            try caller.open(rig, "/clock/idle", .{});
            defer caller.deinit();
            // 640 ms of a connection whose idle time is 400 ms, with a ping
            // every 80 ms. (A machine so busy that two pings are 300 ms apart
            // proves nothing about the renewal, and is not asked to.)
            var widest_ns: u64 = 0;
            for (0..8) |_| {
                try io.sleep(.fromMilliseconds(80), .awake);
                const now = nowNs(io);
                widest_ns = @max(widest_ns, now - last_ns);
                last_ns = now;
                caller.c.ping("") catch break;
            }
            const renewed = widest_ns < 300 * std.time.ns_per_ms;
            if (renewed) try testing.expectEqual(Ended.not_yet, rig.ended.load(.acquire));
            switch (rig.transport) {
                .h1, .h1_tls => {
                    const how = (try awaitEnded(rig, 10_000)) orelse return error.NeverEnded;
                    try testing.expectEqual(Ended.read_failed, how);
                    // `last_ns` was taken before the last ping went out.
                    if (renewed) try testing.expect((rig.ended_ns.load(.acquire) -| last_ns) / std.time.ns_per_ms >= 350);
                },
                .h2, .h3 => {
                    try io.sleep(.fromMilliseconds(900), .awake);
                    try testing.expectEqual(Ended.not_yet, rig.ended.load(.acquire));
                    try caller.echo(.text, "still here");
                },
            }
        }
    }.case);
}

test "clocks: over HTTP/1.1 a client that takes nothing of a write for write_timeout_ms is ended" {
    try overHttp1(.{ .handler = clockHandler }, struct {
        fn case(rig: *Rig) anyerror!void {
            var caller: Caller = undefined;
            try caller.open(rig, "/clock/write", .{});
            defer caller.deinit();
            // Nothing is read here: the handler's write stands, and is given up.
            const how = (try awaitEnded(rig, 20_000)) orelse return error.NeverEnded;
            try testing.expectEqual(Ended.write_failed, how);
        }
    }.case);
}

test "clocks: Accepted.close gives a client close_timeout_ms for all it still sends, pings included" {
    try overHttp1(.{ .handler = clockHandler }, struct {
        fn case(rig: *Rig) anyerror!void {
            const io = rig.threaded.io();
            // Taken before the handshake: the close, and its clock, come later.
            const from_ns = nowNs(io);
            var caller: Caller = undefined;
            try caller.open(rig, "/clock/close", .{});
            defer caller.deinit();
            // The server's close is never read, so never answered: a ping
            // every 50 ms instead, which renews every idle time there is.
            for (0..200) |_| {
                if (rig.ended.load(.acquire) != .not_yet) break;
                caller.c.ping("") catch break;
                try io.sleep(.fromMilliseconds(50), .awake);
            }
            const how = (try awaitEnded(rig, 10_000)) orelse return error.NeverEnded;
            try testing.expectEqual(Ended.read_failed, how);
            try testing.expect((rig.ended_ns.load(.acquire) -| from_ns) / std.time.ns_per_ms >= 250);
        }
    }.case);
}

test "clocks: with close_timeout_ms 0 the close has no clock, and the client's answer ends it in order" {
    try overHttp1(.{ .handler = clockHandler }, struct {
        fn case(rig: *Rig) anyerror!void {
            const io = rig.threaded.io();
            var caller: Caller = undefined;
            try caller.open(rig, "/clock/close-without", .{});
            defer caller.deinit();
            for (0..14) |_| {
                try caller.c.ping("");
                try io.sleep(.fromMilliseconds(50), .awake);
            }
            try testing.expectEqual(Ended.not_yet, rig.ended.load(.acquire));
            // Now the server's close is read, and answered by the `Conn`.
            try testing.expectError(error.Closed, caller.c.readMessage());
            const how = (try awaitEnded(rig, 10_000)) orelse return error.NeverEnded;
            try testing.expectEqual(Ended.closed, how);
        }
    }.case);
}
