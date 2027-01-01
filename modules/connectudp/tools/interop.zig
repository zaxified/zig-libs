// SPDX-License-Identifier: MIT

//! Tunnels between this module and quic-go's CONNECT-UDP (masque-go, `tools/masquego`), over the loopback, each way:
//!
//!   client   `connect` through `http3.Client` to masque-go's proxy, which serves a template with a query
//!   proxy    masque-go's client to `Proxy.serve` behind `http3.Server`, at the default template
//!   h2       the same over HTTP/2, which masque-go does not speak: golang.org/x/net's client and quic-go's capsules,
//!            to `Proxy.serve` behind `http.Server`
//!   h2-held  as `h2`, after `Proxy.start`: no handler stays with the tunnel
//!
//! The target of both is a UDP socket of this program that sends back what it gets. Needs `openssl` for a
//! certificate, and the Go program, built once (see `tools/README.md`):
//!
//!     (cd modules/connectudp/tools/masquego && go build -o "$OLDPWD/.zig-cache/interop-connectudp/masquego" .)
//!     zig build interop-connectudp            # or: zig build interop-connectudp -- client

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const linux = std.os.linux;
const http = @import("http");
const http3 = @import("http3");
const netaddr = @import("netaddr");
const tlsserver = @import("tlsserver");
const connectudp = @import("connectudp");

const dir = ".zig-cache/interop-connectudp";
const go_peer = dir ++ "/masquego";
const patience_s = 60;

const payloads = [_][]const u8{ "one", "", &@as([1000]u8, @splat('x')) };

/// The target: a UDP socket of the loopback that answers each datagram with itself.
const Echo = struct {
    fd: linux.fd_t,
    port: u16,
    thread: std.Thread,
    over: std.atomic.Value(bool),

    fn start(e: *Echo) !void {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.NoSocket;
        e.fd = @intCast(rc);
        errdefer _ = linux.close(e.fd);
        var addr: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &[4]u8{ 127, 0, 0, 1 }) };
        if (linux.errno(linux.bind(e.fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.NoSocket;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        if (linux.errno(linux.getsockname(e.fd, @ptrCast(&addr), &len)) != .SUCCESS) return error.NoSocket;
        e.port = std.mem.bigToNative(u16, addr.port);
        e.over = .init(false);
        e.thread = try std.Thread.spawn(.{}, run, .{e});
    }

    fn run(e: *Echo) void {
        var buf: [2048]u8 = undefined;
        while (!e.over.load(.acquire)) {
            var fds = [_]linux.pollfd{.{ .fd = e.fd, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&fds, 1, 50) != 1) continue;
            var from: linux.sockaddr.in = undefined;
            var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
            const n = linux.recvfrom(e.fd, &buf, buf.len, 0, @ptrCast(&from), &len);
            if (linux.errno(n) != .SUCCESS) continue;
            _ = linux.sendto(e.fd, &buf, n, 0, @ptrCast(&from), len);
        }
    }

    fn end(e: *Echo) void {
        e.over.store(true, .release);
        e.thread.join();
        _ = linux.close(e.fd);
    }
};

const Lab = struct {
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    tls: *const tlsserver.Config,
    echo: *Echo,
    proxy: connectudp.Proxy = undefined,
    quick: http3.Server = undefined,
    /// The handlers over HTTP/2, each on a thread, and how many have returned.
    handlers: Io.Group = .init,
    returned: std.atomic.Value(u32) = .init(0),

    /// This module's client through masque-go's proxy.
    fn client(l: *Lab) !void {
        var child = try std.process.spawn(l.io, .{ .argv = &.{ go_peer, "proxy", dir ++ "/cert.pem", dir ++ "/key.pem" }, .stdin = .pipe, .stdout = .pipe });
        defer {
            // The end of its input is its end.
            child.stdin.?.close(l.io);
            child.stdin = null;
            _ = child.wait(l.io) catch {};
        }
        var line_buf: [64]u8 = undefined;
        var r = child.stdout.?.reader(l.io, &line_buf);
        const line = try r.interface.takeDelimiterExclusive('\n');
        if (!std.mem.startsWith(u8, line, "port ")) return error.PeerFailed;
        const port = try std.fmt.parseInt(u16, line[5..], 10);

        var h3: http3.Client = undefined;
        // The certificate was made a moment ago for this run.
        try h3.init(l.gpa, l.io, .{ .mode = .http3_only, .tls = .{ .trust = .self_signed }, .datagrams = .{} });
        defer h3.deinit();
        var web: http.Client = .init(l.io, l.gpa, .{ .round_tripper = h3.roundTripper(), .connect_timeout_ms = 20_000 });
        defer web.deinit();
        const template: connectudp.Template = try .parse(try l.arena.print("https://localhost:{d}/masque?h={{target_host}}&p={{target_port}}", .{port}));
        const to: connectudp.Target = .{ .host = .{ .ip = .{ .v4 = .{ 127, 0, 0, 1 } } }, .port = l.echo.port };

        var status: u16 = 0;
        var t = connectudp.connect(&web, template, to, .{ .http3 = &h3, .status = &status }) catch |err| {
            std.debug.print("     status {d}\n", .{status});
            return err;
        };
        defer t.deinit();
        if (status != 200 or t.res.proto() != .http3) return error.AnswerDiffers;
        // Both sides have them, so the payloads go in QUIC datagrams; the wait has a time, by the handle.
        const d = t.datagrams orelse return error.NoDatagrams;
        var buf: [2048]u8 = undefined;
        for (payloads) |m| {
            try t.send(m);
            const got = (try d.receiveBy(&buf, 10_000)) orelse return error.TunnelEnded;
            const back = connectudp.frame.unwrap(got);
            if (back != .udp or !std.mem.eql(u8, back.udp, m)) return error.PayloadDiffers;
        }
        if (!t.finish(10_000)) return error.NoEnd;
    }

    /// The echo's port on the loopback, and nothing else.
    fn echoOnly(ctx: ?*anyopaque, asked: connectudp.Target, ip: netaddr.Ip) bool {
        const e: *const Echo = @ptrCast(@alignCast(ctx.?));
        return ip.isLoopback() and asked.port == e.port;
    }

    fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        const l: *Lab = @ptrCast(@alignCast(req.context.?));
        return l.proxy.serve(req, rw, .{ .datagrams = l.quick.datagrams(req) });
    }

    fn streamHandler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        const l: *Lab = @ptrCast(@alignCast(req.context.?));
        defer _ = l.returned.fetchAdd(1, .release);
        return l.proxy.serve(req, rw, .{});
    }

    fn spawn(ctx: ?*anyopaque, task: http.h2_server.Task) bool {
        const l: *Lab = @ptrCast(@alignCast(ctx.?));
        l.handlers.concurrent(l.io, runTask, .{task}) catch return false;
        return true;
    }

    fn runTask(task: http.h2_server.Task) void {
        task.func(task.ctx);
    }

    fn listen(s: *http.Server) void {
        s.serve() catch {};
    }

    fn overH2(l: *Lab) !void {
        return l.servesH2(false);
    }

    fn overH2Held(l: *Lab) !void {
        return l.servesH2(true);
    }

    /// golang.org/x/net's client through this module's proxy over HTTP/2.
    fn servesH2(l: *Lab, held: bool) !void {
        l.proxy = try .init(l.gpa, l.io, .{ .policy = .{ .ctx = l.echo, .allow = echoOnly, .own_host = true } });
        if (held) try l.proxy.start();
        defer l.proxy.stop();
        var server: http.Server = .init(l.io, l.gpa, .{
            .handler = streamHandler,
            .context = l,
            .tls = .{ .config = l.tls },
            .h2_connect_protocols = &.{connectudp.token},
            .h2_dispatcher = .{ .ctx = l, .spawn = spawn, .max_concurrent_handlers = 4 },
        });
        defer server.deinit();
        try server.bind();
        const thread = try std.Thread.spawn(.{}, listen, .{&server});
        defer {
            server.shutdown();
            thread.join();
            l.handlers.await(l.io) catch {};
        }
        try l.visited("client-h2", server.boundAddress().getPort());
        if (l.returned.load(.acquire) != 2) return error.HandlerStays;
    }

    /// masque-go's client through this module's proxy.
    fn serves(l: *Lab) !void {
        l.proxy = try .init(l.gpa, l.io, .{ .policy = .{ .ctx = l.echo, .allow = echoOnly, .own_host = true } });
        try l.quick.init(l.gpa, l.io, .{
            .http = .{ .handler = handler, .context = l, .connect_protocols = &.{connectudp.token}, .datagrams = .{} },
            .tls = l.tls,
            .address = .{ .ip4 = .loopback(0) },
        });
        defer l.quick.deinit();
        try l.quick.start();
        try l.visited("client", l.quick.address().getPort());
    }

    /// The Go program as the client `how` of the proxy on `port`, and what the proxy has counted after it.
    fn visited(l: *Lab, how: []const u8, port: u16) !void {
        const at = try l.arena.print("127.0.0.1:{d}", .{port});
        const to = try l.arena.print("127.0.0.1:{d}", .{l.echo.port});
        const said = try std.process.run(l.arena, l.io, .{
            .argv = &.{ go_peer, how, at, to, "127.0.0.1:1" },
            .timeout = .{ .duration = .{ .raw = .fromSeconds(patience_s), .clock = .awake } },
        });
        if (said.term != .exited or said.term.exited != 0) {
            std.debug.print("     {any}\n{s}{s}\n", .{ said.term, said.stdout, said.stderr });
            return error.PeerFailed;
        }
        // The target on port 1 is not the echo: refused, with the status of a target that is not allowed.
        if (!std.mem.eql(u8, said.stdout, "ok 403\n")) {
            std.debug.print("     {s}\n", .{said.stdout});
            return error.PeerDisagrees;
        }
        // Its tunnel ends with its connection; the counts are written on other threads.
        const began = Io.Clock.awake.now(l.io);
        while (l.proxy.stats().open != 0) {
            if (began.durationTo(Io.Clock.awake.now(l.io)).toMilliseconds() > 10_000) return error.TunnelStays;
            try l.io.sleep(.fromMilliseconds(5), .awake);
        }
        const s = l.proxy.stats();
        if (s.opened != 1 or s.refused != 1 or s.to_target != payloads.len or s.to_client != payloads.len or
            s.dropped_to_target != 0 or s.dropped_to_client != 0)
        {
            std.debug.print("     {any}\n", .{s});
            return error.WrongFacts;
        }
    }
};

const Case = struct { name: []const u8, run: *const fn (*Lab) anyerror!void };
const cases = [_]Case{
    .{ .name = "client", .run = Lab.client },
    .{ .name = "proxy", .run = Lab.serves },
    .{ .name = "h2", .run = Lab.overH2 },
    .{ .name = "h2-held", .run = Lab.overH2Held },
};

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len > 1 and std.mem.eql(u8, args[1], "-list")) {
        for (cases) |c| std.debug.print("{s}\n", .{c.name});
        return 0;
    }
    try Io.Dir.cwd().createDirPath(io, dir);
    const made = try std.process.run(arena, io, .{ .argv = &.{
        "openssl", "req",              "-x509", "-newkey",       "ec",      "-pkeyopt",                     "ec_paramgen_curve:prime256v1", "-nodes",
        "-days",   "2",                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout",                      dir ++ "/key.pem",
        "-out",    dir ++ "/cert.pem",
    } });
    if (made.term != .exited or made.term.exited != 0) {
        std.debug.print("openssl made no certificate: {s}\n", .{made.stderr});
        return 1;
    }
    var pair: tlsserver.CertKeyPair = undefined;
    try pair.fromPem(
        init.gpa,
        try Io.Dir.cwd().readFileAlloc(io, dir ++ "/cert.pem", arena, .limited(1 << 20)),
        try Io.Dir.cwd().readFileAlloc(io, dir ++ "/key.pem", arena, .limited(1 << 20)),
    );
    defer pair.deinit(init.gpa);
    const certificate = pair.certifiedKey();
    const tls: tlsserver.Config = .{
        .certificate = .{ .fixed = &certificate },
        .alpn_protocols = &.{ "h2", "http/1.1" },
        .random = undefined, // each server brings its own
    };
    var echo: Echo = undefined;
    try echo.start();
    defer echo.end();

    var failed: usize = 0;
    var ran: usize = 0;
    for (&cases) |*c| {
        if (args.len > 1) for (args[1..]) |x| {
            if (std.mem.eql(u8, x, c.name)) break;
        } else continue;
        ran += 1;
        var l: Lab = .{ .io = io, .gpa = init.gpa, .arena = arena, .tls = &tls, .echo = &echo };
        const began = Io.Clock.awake.now(io);
        if (c.run(&l)) |_| {
            std.debug.print("ok   {s} ({d} ms)\n", .{ c.name, began.durationTo(Io.Clock.awake.now(io)).toMilliseconds() });
        } else |e| {
            std.debug.print("FAIL {s}: {t}\n", .{ c.name, e });
            failed += 1;
        }
    }
    std.debug.print("{d} cases, {d} failed\n", .{ ran, failed });
    return @intFromBool(failed != 0 or ran == 0);
}
