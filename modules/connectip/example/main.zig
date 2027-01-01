// SPDX-License-Identifier: MIT

//! A ping through an IP tunnel, on the loopback, without a certificate and without an interface: an `http.Server`
//! whose handler is `connectip.Proxy.serve`, and `connectip.connect` through an `http.Client`. Over HTTP/1.1 the
//! packets travel as capsules on the upgraded connection; behind an `http3.Server` the same handler passes
//! `server.datagrams(req)` and they travel as QUIC datagrams (the README has that form).
//!
//! The proxy's device here is one end of a pair of sockets, and the other end is the network behind the proxy: a
//! thread that answers echo requests. A real proxy gives a TUN interface in its place (`connectip.Tun`, which
//! needs CAP_NET_ADMIN), and the host's routing is the network.
//!
//! It shows what a user of the module decides: the template of the proxy, the addresses clients are given and where
//! they may send to, and what a tunnel is used like.

const std = @import("std");
const linux = std.os.linux;
const http = @import("http");
const netaddr = @import("netaddr");
const connectip = @import("connectip");

const App = struct {
    proxy: connectip.Proxy,

    fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        const app: *App = @ptrCast(@alignCast(req.context.?));
        // A real proxy checks who asks here (`Authorization`): whoever gets a tunnel sends packets from its network.
        return app.proxy.serve(req, rw, .{});
    }
};

/// The Internet checksum of `bytes`.
fn checksum(bytes: []const u8) u16 {
    var sum: u32 = 0;
    var i: usize = 0;
    while (i + 1 < bytes.len) : (i += 2) sum += std.mem.readInt(u16, bytes[i..][0..2], .big);
    if (bytes.len % 2 == 1) sum += @as(u32, bytes[bytes.len - 1]) << 8;
    while (sum >> 16 != 0) sum = (sum & 0xffff) + (sum >> 16);
    return ~@as(u16, @intCast(sum));
}

/// An ICMP echo request of IPv4, whole, in `buf`.
fn echoRequest(buf: []u8, src: [4]u8, dst: [4]u8, seq: u16) []u8 {
    const data = "connectip example";
    const p = buf[0 .. 20 + 8 + data.len];
    @memset(p[0..28], 0);
    p[0] = 0x45;
    std.mem.writeInt(u16, p[2..4], @intCast(p.len), .big);
    p[8] = 64; // TTL
    p[9] = 1; // ICMP
    p[12..16].* = src;
    p[16..20].* = dst;
    std.mem.writeInt(u16, p[10..12], checksum(p[0..20]), .big);
    p[20] = 8; // echo request
    std.mem.writeInt(u16, p[26..28], seq, .big);
    @memcpy(p[28..], data);
    std.mem.writeInt(u16, p[22..24], checksum(p[20..]), .big);
    return p;
}

/// The network behind the proxy: every host in it answers an echo request.
const Network = struct {
    fd: linux.fd_t,
    stop: std.atomic.Value(bool) = .init(false),

    fn run(n: *Network) void {
        var buf: [2048]u8 = undefined;
        while (!n.stop.load(.acquire)) {
            var fds = [_]linux.pollfd{.{ .fd = n.fd, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&fds, 1, 50) != 1) continue;
            const rc = linux.read(n.fd, &buf, buf.len);
            if (linux.errno(rc) != .SUCCESS) continue;
            const p = buf[0..rc];
            if (p.len < 28 or p[0] != 0x45 or p[9] != 1 or p[20] != 8) continue;
            // The answer: from where the request went to, as an echo reply. The header's sum stays what it was.
            const to = p[12..16].*;
            p[12..16].* = p[16..20].*;
            p[16..20].* = to;
            p[20] = 0;
            std.mem.writeInt(u16, p[22..24], 0, .big);
            std.mem.writeInt(u16, p[22..24], checksum(p[20..]), .big);
            _ = linux.write(n.fd, p.ptr, p.len);
        }
    }
};

fn serve(s: *http.Server) void {
    s.serve() catch |err| std.debug.print("connectip example: the server ended with {t}\n", .{err});
}

/// Ends the process when the exchange hangs: a tunnel of capsules waits without a time.
fn watchdog(done: *std.atomic.Value(bool)) void {
    var waited_ms: u32 = 0;
    while (waited_ms < 15_000) : (waited_ms += 50) {
        if (done.load(.acquire)) return;
        var ts: linux.timespec = .{ .sec = 0, .nsec = 50 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    }
    std.debug.print("connectip example: nothing for 15 s, giving up\n", .{});
    std.process.exit(1);
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    // The template, on its own: what a client asks for and what a proxy reads back. A request may limit its tunnel
    // to a target and a protocol; without them it asks for everything the proxy routes to.
    const shape: connectip.Template = try .parse("https://proxy.example/vpn{?target,ipproto}");
    var url_buf: [256]u8 = undefined;
    const url = try shape.expand(&url_buf, try .parse("192.0.2.0/24", "17"));
    std.debug.print("a request for UDP to 192.0.2.0/24 goes to {s}\n", .{url});
    var name_buf: [connectip.scope.max_name + 1]u8 = undefined;
    const back = try shape.match("/vpn", "target=192.0.2.0%2F24&ipproto=17", &name_buf);
    if (back.protocol != 17 or back.target != .prefix) return error.TemplateMismatch;

    var done: std.atomic.Value(bool) = .init(false);
    const dog = try std.Thread.spawn(.{}, watchdog, .{&done});
    defer {
        done.store(true, .release);
        dog.join();
    }

    // The device and the network behind it. With an interface in their place:
    //     var tun: connectip.Tun = try .open("vpn%d");
    //     try tun.up(&netlink_socket, 1500);
    //     try app.proxy.start(tun.device());
    const wire = try connectip.device.pair();
    defer for (wire) |fd| {
        _ = linux.close(fd);
    };
    var network: Network = .{ .fd = wire[1] };
    const network_thread = try std.Thread.spawn(.{}, Network.run, .{&network});
    defer {
        network.stop.store(true, .release);
        network_thread.join();
    }

    // The proxy: each client gets an address of the pool, and may send to one network. Nothing behind this device
    // counts hops, so the proxy takes one from each packet that goes into a tunnel (RFC 9484 section 7.2).
    const served = comptime netaddr.parsePrefix("192.0.2.0/24").?;
    var app: App = .{ .proxy = try .init(gpa, io, .{
        .pool4 = comptime netaddr.parsePrefix("10.9.0.0/24").?,
        .routes = &.{.of(served, 0)},
        .name = "example-proxy",
        .hops = .take,
    }) };
    defer app.proxy.deinit();
    try app.proxy.start(try .init(wire[0]));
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
    const template: connectip.Template = try .parse(try std.mem.print(&template_buf, "http://127.0.0.1:{d}{s}", .{
        server.boundAddress().getPort(), connectip.default_path,
    }));
    // An `http` template has to be allowed: RFC 9484 wants TLS or QUIC under a tunnel, and a real client gives an
    // `https` one. Here both ends are this process.
    var status: u16 = 0;
    var t = try connectip.connect(&client, template, .{}, .{ .status = &status, .cleartext = true });
    defer t.deinit();
    std.debug.print("the tunnel is open ({d}), packets up to {d} octets\n", .{ status, t.maxPacket() });

    // The proxy speaks first: what this end may send from, and where to.
    var buf: [1500 + connectip.client.max_prefix_len]u8 = undefined;
    while (t.assigned().len == 0 or t.routes().len == 0) switch ((try t.next(&buf)) orelse return error.TunnelEnded) {
        .assigned => for (t.assigned()) |a| std.debug.print("assigned {f}\n", .{a.prefix}),
        .routes => for (t.routes()) |r| std.debug.print("routed {f} to {f}, protocol {d}\n", .{ r.range.from, r.range.to, r.protocol }),
        .packet, .requested => {},
    };
    const mine = t.assigned()[0].prefix.addr;
    if (mine != .v4) return error.NoAddress;

    var out: [128]u8 = undefined;
    for ([_][4]u8{ .{ 192, 0, 2, 1 }, .{ 192, 0, 2, 200 } }, 1..) |host, seq| {
        try t.send(echoRequest(&out, mine.v4, host, @intCast(seq)));
        const reply = (try t.receive(&buf)) orelse return error.TunnelEnded;
        const h = try connectip.packet.parse(reply);
        if (!h.src.eql(.{ .v4 = host }) or !h.dst.eql(mine) or h.protocol != 1 or reply[20] != 0) return error.NotTheReply;
        std.debug.print("{d} octets from {f}: seq={d} ttl={d}\n", .{ reply.len - 20, h.src, std.mem.readInt(u16, reply[26..28], .big), h.hops });
    }

    // Where the proxy does not route to, and from an address that is not this end's: neither leaves the proxy.
    try t.send(echoRequest(&out, mine.v4, .{ 203, 0, 113, 1 }, 3));
    try t.send(echoRequest(&out, .{ 10, 9, 0, 99 }, .{ 192, 0, 2, 1 }, 4));

    if (!t.finish(5_000)) return error.NoEnd;
    const stats = app.proxy.stats();
    std.debug.print("the proxy: opened {d}, to the network {d}, to the client {d}, dropped for the destination {d}, for the source {d}\n", .{
        stats.opened, stats.to_device, stats.to_client, stats.bad_destination, stats.bad_source,
    });
    if (stats.opened != 1 or stats.to_device != 2 or stats.to_client != 2 or stats.bad_destination != 1 or stats.bad_source != 1) return error.UnexpectedCounts;
    std.debug.print("OK\n", .{});
}
