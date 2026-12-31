// SPDX-License-Identifier: MIT

//! A UDP tunnel through an HTTP server, on the loopback and without a certificate: an `http.Server` whose handler
//! is `connectudp.Proxy.serve`, a UDP socket that echoes as the target, and `connectudp.connect` through an
//! `http.Client`. Over HTTP/1.1 the payloads travel as capsules on the upgraded connection; behind an
//! `http3.Server` the same handler passes `server.datagrams(req)` and they travel as QUIC datagrams (the README
//! has that form).
//!
//! It shows the three things a user of the module decides: the template of the proxy, the policy for targets (the
//! default refuses the loopback, so the first request here is answered 403), and what a tunnel is used like.

const std = @import("std");
const linux = std.os.linux;
const http = @import("http");
const netaddr = @import("netaddr");
const connectudp = @import("connectudp");

const loopback4 = [4]u8{ 127, 0, 0, 1 };

const App = struct {
    proxy: connectudp.Proxy,
    /// Set after the refusal was shown: the example's target is on the loopback.
    trust_loopback: std.atomic.Value(bool) = .init(false),

    fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        const app: *App = @ptrCast(@alignCast(req.context.?));
        // A real proxy checks who asks here (`Proxy-Authorization`), before the target is looked at.
        return app.proxy.serve(req, rw, .{
            .policy = if (app.trust_loopback.load(.acquire)) .{ .allow = loopbackOnly, .own_host = true } else null,
        });
    }

    fn loopbackOnly(_: ?*anyopaque, _: connectudp.Target, ip: netaddr.Ip) bool {
        return ip.isLoopback();
    }
};

/// The target: a UDP socket that sends back what it gets, until `stop`.
const Echo = struct {
    fd: linux.fd_t,
    port: u16,
    stop: std.atomic.Value(bool) = .init(false),

    fn init() !Echo {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.NoSocket;
        const fd: linux.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);
        var addr: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &loopback4) };
        if (linux.errno(linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.NoSocket;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        if (linux.errno(linux.getsockname(fd, @ptrCast(&addr), &len)) != .SUCCESS) return error.NoSocket;
        return .{ .fd = fd, .port = std.mem.bigToNative(u16, addr.port) };
    }

    fn run(e: *Echo) void {
        var buf: [2048]u8 = undefined;
        while (!e.stop.load(.acquire)) {
            var fds = [_]linux.pollfd{.{ .fd = e.fd, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&fds, 1, 50) != 1) continue;
            var from: linux.sockaddr.in = undefined;
            var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
            const rc = linux.recvfrom(e.fd, &buf, buf.len, 0, @ptrCast(&from), &len);
            if (linux.errno(rc) != .SUCCESS) continue;
            _ = linux.sendto(e.fd, &buf, rc, 0, @ptrCast(&from), len);
        }
    }
};

fn serve(s: *http.Server) void {
    s.serve() catch |err| std.debug.print("connectudp example: the server ended with {t}\n", .{err});
}

/// Ends the process when the exchange hangs: a tunnel of capsules waits without a time.
fn watchdog(done: *std.atomic.Value(bool)) void {
    var waited_ms: u32 = 0;
    while (waited_ms < 15_000) : (waited_ms += 50) {
        if (done.load(.acquire)) return;
        var ts: linux.timespec = .{ .sec = 0, .nsec = 50 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
    std.debug.print("connectudp example: nothing for 15 s, giving up\n", .{});
    std.process.exit(1);
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    // The template, on its own: what a client asks for and what a proxy reads back.
    const shape: connectudp.Template = try .parse("https://proxy.example/masque?h={target_host}&p={target_port}");
    var url_buf: [256]u8 = undefined;
    const url = try shape.expand(&url_buf, try .parse("2001:db8::1", "443"));
    std.debug.print("a request for [2001:db8::1]:443 goes to {s}\n", .{url});
    var name_buf: [connectudp.target.max_name + 1]u8 = undefined;
    const back = try shape.match("/masque", "h=2001%3Adb8%3A%3A1&p=443", &name_buf);
    if (back.port != 443 or back.host != .ip) return error.TemplateMismatch;

    var done: std.atomic.Value(bool) = .init(false);
    const dog = try std.Thread.spawn(.{}, watchdog, .{&done});
    defer {
        done.store(true, .release);
        dog.join();
    }

    var echo: Echo = try .init();
    defer _ = linux.close(echo.fd);
    const echo_thread = try std.Thread.spawn(.{}, Echo.run, .{&echo});
    defer {
        echo.stop.store(true, .release);
        echo_thread.join();
    }

    // The proxy: the default template and the default policy, which lets through public addresses only.
    var app: App = .{ .proxy = try .init(gpa, io, .{ .name = "example-proxy" }) };
    var server = http.Server.init(io, gpa, .{ .handler = App.handler, .context = &app });
    defer server.deinit();
    try server.bind();
    const server_thread = try std.Thread.spawn(.{}, serve, .{&server});
    defer {
        server.shutdown();
        server_thread.join();
    }

    var client = http.Client.init(io, gpa, .{});
    defer client.deinit();
    var template_buf: [128]u8 = undefined;
    const template: connectudp.Template = try .parse(try std.mem.print(&template_buf, "http://127.0.0.1:{d}{s}", .{
        server.boundAddress().getPort(), connectudp.default_path,
    }));
    var port_buf: [5]u8 = undefined;
    const to: connectudp.Target = try .parse("127.0.0.1", try std.mem.print(&port_buf, "{d}", .{echo.port}));

    // A target on the loopback is what a proxy must not reach for a stranger (RFC 9298 section 7).
    var status: u16 = 0;
    if (connectudp.connect(&client, template, to, .{ .status = &status })) |tunnel| {
        var t = tunnel;
        t.deinit();
        return error.LoopbackWasAllowed;
    } else |err| switch (err) {
        error.UnexpectedStatus => std.debug.print("the default policy refuses 127.0.0.1: {d}\n", .{status}),
        else => return err,
    }
    if (status != 403) return error.UnexpectedRefusal;

    // The same request once the handler's policy trusts the loopback.
    app.trust_loopback.store(true, .release);
    var t = try connectudp.connect(&client, template, to, .{ .status = &status });
    defer t.deinit();
    std.debug.print("the tunnel is open ({d}), payloads up to {d} octets\n", .{ status, t.maxPayload() });

    var buf: [1500 + connectudp.frame.max_prefix_len]u8 = undefined;
    for ([_][]const u8{ "ping", "", "a longer payload, to the echo and back" }) |payload| {
        try t.send(payload);
        const answer = (try t.receive(&buf)) orelse return error.TunnelEnded;
        if (!std.mem.eql(u8, payload, answer)) return error.EchoMismatch;
        std.debug.print("sent {d} octets, the target answered \"{s}\"\n", .{ payload.len, answer });
    }

    if (!t.finish(5_000)) return error.NoEnd;
    const stats = app.proxy.stats();
    std.debug.print("the proxy: opened {d}, refused {d}, to the target {d}, to the client {d}\n", .{
        stats.opened, stats.refused, stats.to_target, stats.to_client,
    });
    if (stats.opened != 1 or stats.refused != 1 or stats.to_target != 3 or stats.to_client != 3) return error.UnexpectedCounts;
    std.debug.print("OK\n", .{});
}
