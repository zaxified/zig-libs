// SPDX-License-Identifier: MIT

//! `grpc.Client` against grpc-go, both ways: `zig build interop-grpc-client`.
//!
//! `interop.zig` anchors the protocol of one call against grpcio. This program
//! is about what a `Client` does around the calls, which only a server that
//! lives its own life can show: grpc-go closes connections by age, limits
//! streams, stops gracefully, counts PINGs and turns a client away for too
//! many. The other way round a grpc-go client, with its retry policy and its
//! PINGs, calls this module's server. At last a grpc-go client calls a grpc-go
//! server through `http.ProxyHandler`.
//!
//! The peer is `go_peer/`, built offline from the module cache into
//! `.zig-cache/interop-grpc`.
//!
//! Exit codes: 0 all as expected, 1 something was
//! not, 2 the peer cannot be built here.

const std = @import("std");
const http = @import("http");
const pb = @import("protobuf");
const grpc = @import("grpc");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Client = grpc.Client;

const Text = struct {
    text: []const u8 = "",
    pub const pb_fields = .{ .text = pb.Field{ .number = 1, .kind = .string } };
};
const M = grpc.Methods(Text, Text);

const peer_dir = "modules/grpc/tools/go_peer";
const exe = ".zig-cache/interop-grpc/go_peer";

var failures: u32 = 0;
var checks: u32 = 0;

fn check(what: []const u8, ok: bool) void {
    checks += 1;
    if (!ok) failures += 1;
    std.debug.print("  {s}  {s}\n", .{ if (ok) "ok  " else "FAIL", what });
}

/// The grpc-go process and what it says.
const Peer = struct {
    io: Io,
    child: std.process.Child,
    buf: [8192]u8,
    out: Io.File.Reader,

    fn start(p: *Peer, io: Io, arena: Allocator, args: []const []const u8) !void {
        const argv = try std.mem.concat(arena, []const u8, &.{ &.{exe}, args });
        p.io = io;
        p.child = try std.process.spawn(io, .{ .argv = argv, .stdin = .pipe, .stdout = .pipe });
        p.out = p.child.stdout.?.reader(io, &p.buf);
    }

    /// The rest of the next line that starts with `word`.
    fn await(p: *Peer, word: []const u8) ![]const u8 {
        while (try p.out.interface.takeDelimiter('\n')) |line| {
            if (std.mem.startsWith(u8, line, "FATAL")) std.debug.print("peer: {s}\n", .{line});
            if (std.mem.startsWith(u8, line, word)) return std.mem.trim(u8, line[word.len..], " ");
        }
        return error.PeerEnded;
    }

    fn address(p: *Peer) !grpc.Address {
        return .{ .ip4 = .loopback(try std.fmt.parseInt(u16, try p.await("listening"), 10)) };
    }

    fn say(p: *Peer, line: []const u8) !void {
        var w = p.child.stdin.?.writer(p.io, &.{});
        try w.interface.writeAll(line);
    }

    /// Its connections so far, once it has ended.
    fn end(p: *Peer) u32 {
        p.child.stdin.?.close(p.io);
        p.child.stdin = null;
        var n: u32 = 0;
        while (p.out.interface.takeDelimiter('\n') catch null) |line| {
            if (std.mem.startsWith(u8, line, "connection")) n += 1;
        }
        _ = p.child.wait(p.io) catch {};
        return n;
    }
};

fn echo(c: *Client, text: []const u8, o: grpc.ClientCallOptions) !void {
    var r = try c.unary(Text, Text, "/s.S/M", .{ .text = text }, o);
    defer r.deinit();
    if (!std.mem.eql(u8, r.value.text, text)) return error.Different;
}

fn many(c: *Client, n: usize, wrong: *std.atomic.Value(u32)) void {
    for (0..n) |_| echo(c, "many", .{}) catch |err| {
        std.debug.print("    {t}\n", .{err});
        _ = wrong.fetchAdd(1, .monotonic);
    };
}

fn do(comptime what: []const u8) grpc.ClientCallOptions {
    return .{ .metadata = &.{.{ .name = "x-do", .value = what }} };
}

/// Our client, their server.
fn forward(gpa: Allocator, io: Io, arena: Allocator) !void {
    std.debug.print("our Client, a grpc-go server\n", .{});
    {
        var p: Peer = undefined;
        try p.start(io, arena, &.{ "server", "-tls", "-streams=2" });
        const hex = try arena.dupe(u8, try p.await("cert"));
        var ca: http.Client.CaBundle = .{ .scanned = true };
        defer ca.deinit(gpa);
        try ca.bundle.bytes.resize(gpa, hex.len / 2);
        _ = try std.fmt.hexToBytes(ca.bundle.bytes.items, hex);
        try ca.bundle.parseCert(gpa, 0, Io.Clock.real.now(io).toSeconds());
        const c: *Client = try .init(gpa, io, "localhost:1", .{
            .addresses = &.{try p.address()},
            .tls = .{ .trust = .{ .bundle = &ca } },
            .service_config = .{ .methods = &.{.{ .names = &.{.{}}, .retry = .{
                .max_attempts = 4,
                .initial_backoff_ms = 1,
                .max_backoff_ms = 10,
                .retryable = &.{.unavailable},
            } }} },
        });
        defer c.deinit();
        try echo(c, "over TLS", .{});
        check("unary over TLS, the certificate checked", true);
        var who = try c.unary(Text, Text, "/s.S/M", .{}, .{ .metadata = do("who").metadata, .timeout = .fromMillis(10_000) });
        defer who.deinit();
        check("the server sees the target's authority and a deadline", std.mem.eql(u8, who.value.text, "localhost:1 0 true"));
        check("a policy's retries, counted by the server", if (echo(c, "x", do("fail 2"))) |_| true else |_| false);
        check("no more attempts than the policy has", if (echo(c, "x", do("fail 9"))) |_| false else |err| err == error.Unavailable);

        var wrong: std.atomic.Value(u32) = .init(0);
        var threads: [8]std.Thread = undefined;
        for (&threads) |*t| t.* = try std.Thread.spawn(.{}, many, .{ c, 50, &wrong });
        for (threads) |t| t.join();
        check("400 calls of 8 threads under a limit of 2 streams", wrong.load(.monotonic) == 0);

        var s = try grpc.ClientStream(Text, Text).start(c, "/s.S/Bidi", .{});
        defer s.deinit();
        const big = try arena.alloc(u8, 300_000);
        @memset(big, 'b');
        var same = true;
        for (0..10) |i| {
            try s.send(.{ .text = big[0 .. i * 30_000] });
            var r = (try s.receive()).?;
            defer r.deinit();
            same = same and std.mem.eql(u8, r.value.text, big[0 .. i * 30_000]);
        }
        try s.closeSend();
        same = same and try s.receive() == null;
        try s.finish();
        check("a bidirectional stream of messages past the windows, trailers", same and std.mem.eql(u8, s.call.metadataValue("x-end") orelse "", "yes"));

        var late = do("slow 5000");
        late.timeout = .fromMillis(100);
        check("a deadline ends the call", if (echo(c, "x", late)) |_| false else |err| err == error.DeadlineExceeded);
        _ = try p.await("slow canceled");
        c.close(0);
        check("all of it on one connection", p.end() <= 1);
    }
    {
        // MaxConnectionAge: GOAWAY about every 100 ms, while calls run.
        var p: Peer = undefined;
        try p.start(io, arena, &.{ "server", "-age=100ms" });
        const c: *Client = try .init(gpa, io, "peer:1", .{ .addresses = &.{try p.address()} });
        defer c.deinit();
        var wrong: std.atomic.Value(u32) = .init(0);
        var threads: [4]std.Thread = undefined;
        for (&threads) |*t| t.* = try std.Thread.spawn(.{}, struct {
            fn run(client: *Client, i: Io, bad: *std.atomic.Value(u32)) void {
                for (0..150) |_| {
                    many(client, 1, bad);
                    i.sleep(.fromMilliseconds(5), .awake) catch {};
                }
            }
        }.run, .{ c, io, &wrong });
        for (threads) |t| t.join();
        c.close(0);
        check("no call is lost while the server ends connections by age", wrong.load(.monotonic) == 0);
        check("and it did end some", p.end() >= 3);
    }
    {
        // GracefulStop with a call running; then another server on the port.
        var p: Peer = undefined;
        try p.start(io, arena, &.{"server"});
        const at = try p.address();
        const c: *Client = try .init(gpa, io, "peer:1", .{ .addresses = &.{at}, .backoff = .{ .base_ms = 20, .max_ms = 50 } });
        defer c.deinit();
        var slow = try io.concurrent(echo, .{ c, "slow", do("slow 300") });
        _ = try p.await("slow began");
        try p.say("graceful\n");
        check("the running call ends well when the server stops gracefully", if (slow.await(io)) |_| true else |_| false);
        _ = try p.await("stopped");
        check("a call fails while there is no server", if (echo(c, "x", .{})) |_| false else |err| err == error.Unavailable);
        var waits = try io.concurrent(echo, .{ c, "waits", grpc.ClientCallOptions{ .wait_for_ready = true } });
        _ = p.end();
        var again: Peer = undefined;
        const port = try arena.print("-addr=127.0.0.1:{d}", .{at.getPort()});
        try again.start(io, arena, &.{ "server", port });
        check("and one that waits for ready gets the next server", if (waits.await(io)) |_| true else |_| false);
        c.close(0);
        _ = again.end();
    }
    {
        // grpc-go allows a PING in five minutes and two sins.
        var p: Peer = undefined;
        try p.start(io, arena, &.{ "server", "-ping=1s" });
        const c: *Client = try .init(gpa, io, "peer:1", .{ .addresses = &.{try p.address()}, .keepalive = .{ .time_ms = 60_000 } });
        defer c.deinit();
        try echo(c, "x", .{});
        // Their PINGs are answered though no call reads: grpc-go gives up after
        // 1 s of silence and one more for the answer.
        try io.sleep(.fromMilliseconds(3_500), .awake);
        check("a server's PINGs are answered on an idle connection", c.state() == .ready);
        c.keepalive_ms = 20; // below the floor of the option
        var slow = try io.concurrent(echo, .{ c, "slow", do("slow 5000") });
        const r = slow.await(io);
        check("too many PINGs end the connection", if (r) |_| false else |err| err == error.Unavailable);
        check("and the client doubles the time between them", c.keepalive_ms == 40);
        c.close(0);
        _ = p.end();
    }
    {
        var a: Peer = undefined;
        try a.start(io, arena, &.{"server"});
        var b: Peer = undefined;
        try b.start(io, arena, &.{"server"});
        const c: *Client = try .init(gpa, io, "peer:1", .{ .addresses = &.{ try a.address(), try b.address() }, .balancing = .round_robin });
        defer c.deinit();
        for (0..100) |_| try echo(c, "x", .{ .wait_for_ready = true });
        c.close(0);
        const n = .{ a.end(), b.end() };
        check("round_robin has a connection to each server", n[0] == 1 and n[1] == 1);
    }
}

fn ours(c: *grpc.ServerCall, req: Text) anyerror!Text {
    return .{ .text = try c.arena.dupe(u8, req.text) };
}

fn oursBidi(s: *M.Stream) anyerror!void {
    while (try s.receive()) |r| {
        var in = r;
        defer in.deinit();
        try s.send(in.value);
    }
}

fn flaky(c: *grpc.ServerCall, req: Text) anyerror!Text {
    const before = c.metadataValue("grpc-previous-rpc-attempts") orelse return c.fail(.unavailable, "the first attempt");
    return .{ .text = try c.arena.print("{s} {s}", .{ req.text, before }) };
}

var server_io: Io = undefined;

fn slowly(_: *grpc.ServerCall, req: Text) anyerror!Text {
    try server_io.sleep(.fromMilliseconds(400), .awake);
    return req;
}

/// Their client, our server.
fn reverse(gpa: Allocator, io: Io, arena: Allocator, handlers: u32) !void {
    std.debug.print("a grpc-go client, our server, {d} handlers for a connection\n", .{handlers});
    server_io = io;
    const pool: *grpc.HandlerPool = try .init(gpa, io, .{ .workers = @max(1, handlers), .per_connection = @max(1, handlers), .global_cap = @max(1, handlers) });
    defer pool.deinit();
    var router: grpc.Router = .{ .gpa = gpa, .pool = if (handlers == 0) null else pool, .services = &.{.{ .name = "s.S", .methods = &.{
        M.unary("M", ours), M.bidiStreaming("Bidi", oursBidi), M.unary("Flaky", flaky), M.unary("Slow", slowly),
    } }} };
    var server: http.Server = .init(io, gpa, router.httpOptions(.{
        .handler = grpc.handleHttp,
    }));
    defer server.deinit();
    try server.bind();
    const thread = try std.Thread.spawn(.{}, struct {
        fn run(s: *http.Server) void {
            s.serve() catch {};
        }
    }.run, .{&server});
    defer thread.join();
    defer server.shutdown();

    var p: Peer = undefined;
    try p.start(io, arena, &.{ "client", try arena.print("127.0.0.1:{d}", .{server.boundAddress().getPort()}) });
    for ([_][2][]const u8{
        .{ "unary", "0" },
        .{ "bidi", "0 true" },
        .{ "retried", "<nil> again 1" },
        .{ "missing", "Unimplemented" },
        .{ "deadline", "DeadlineExceeded" },
    }) |w| {
        const got = p.await(w[0]) catch "nothing";
        if (!std.mem.eql(u8, got, w[1])) std.debug.print("    got: {s}\n", .{got});
        check(w[0], std.mem.eql(u8, got, w[1]));
    }
    _ = p.end();
}

/// Their client, `http.ProxyHandler`, their server, HTTP/2 on both sides. The
/// client waits for the answer to each message of the bidirectional call, and the
/// server announces no trailer.
fn proxied(gpa: Allocator, io: Io, arena: Allocator) !void {
    std.debug.print("a grpc-go client, http.ProxyHandler, a grpc-go server\n", .{});
    var backend: Peer = undefined;
    try backend.start(io, arena, &.{"server"});
    const at = try backend.address();
    const pool: *grpc.HandlerPool = try .init(gpa, io, .{ .workers = 40, .per_connection = 40, .global_cap = 40 });
    defer pool.deinit();
    var client: http.Client = .init(io, gpa, .{});
    defer client.deinit();
    var upstream: http.h2_upstream.Pool = .init(gpa, .{ .client = &client });
    defer upstream.deinit();
    var handler: http.proxy.ProxyHandler = try .init(.{
        .client = &client,
        .h2_upstream = &upstream,
        .backend = .{ .host = "127.0.0.1", .port = at.getPort(), .protocol = .h2c },
    });
    var server: http.Server = .init(io, gpa, .{
        .handler = http.proxy.ProxyHandler.handler,
        .context = &handler,
        .enable_h2c = true,
        .h2_stream_request = everything,
        .max_body_bytes = null, // it counts all messages of a call
        .h2_dispatcher = pool.dispatcher(),
    });
    defer server.deinit();
    try server.bind();
    const thread = try std.Thread.spawn(.{}, struct {
        fn run(s: *http.Server) void {
            s.serve() catch {};
        }
    }.run, .{&server});
    defer thread.join();
    defer server.shutdown();

    var p: Peer = undefined;
    try p.start(io, arena, &.{ "client", try arena.print("127.0.0.1:{d}", .{server.boundAddress().getPort()}) });
    for ([_][3][]const u8{
        .{ "unary", "0", "32 unary calls at once through the proxy" },
        .{ "bidi", "0 true", "a bidirectional call through the proxy, message by message" },
        .{ "missing", "Unimplemented", "a status without a message through the proxy" },
    }) |w| {
        const got = p.await(w[0]) catch "nothing";
        if (!std.mem.eql(u8, got, w[1])) std.debug.print("    got: {s}\n", .{got});
        check(w[2], std.mem.eql(u8, got, w[1]));
    }
    _ = p.end();
    check("and one connection to the server", backend.end() <= 1);
}

fn everything(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
    return true;
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    try Io.Dir.cwd().createDirPath(io, ".zig-cache/interop-grpc");
    var env = try init.environ_map.clone(arena);
    try env.put("GOPROXY", "off");
    try env.put("GOFLAGS", "-mod=readonly");
    const built = std.process.run(arena, io, .{
        .argv = &.{ "go", "build", "-o", "../../../../" ++ exe, "." },
        .cwd = .{ .path = peer_dir },
        .environ_map = &env,
    }) catch |err| {
        std.debug.print("\nREFERENCE PEER NOT AVAILABLE: cannot run `go` ({t})\n", .{err});
        return 2;
    };
    if (built.term != .exited or built.term.exited != 0) {
        std.debug.print("\nREFERENCE PEER NOT AVAILABLE: grpc-go is not in the module cache (`go mod download` in {s}):\n{s}\n", .{ peer_dir, built.stderr });
        return 2;
    }
    // A defect here is a hang as often as a wrong answer.
    var guard = try io.concurrent(giveUp, .{io});
    defer guard.cancel(io) catch {};
    try forward(init.gpa, io, arena);
    // As many handlers as calls, fewer, and one after another on the connection's own task.
    for ([_]u32{ 100, 8, 0 }) |handlers| try reverse(init.gpa, io, arena, handlers);
    try proxied(init.gpa, io, arena);
    std.debug.print("\n{d} checks, {d} failed\n", .{ checks, failures });
    return @intFromBool(failures != 0);
}

fn giveUp(io: Io) Io.Cancelable!void {
    try io.sleep(.fromSeconds(120), .awake);
    std.debug.print("\nNOT DONE after two minutes\n", .{});
    std.process.exit(1);
}
