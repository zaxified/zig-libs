// SPDX-License-Identifier: MIT

//! Tunnels between this module and quic-go's CONNECT-IP (connect-ip-go, `tools/connectipgo`), over the loopback,
//! each way:
//!
//!   client   `connect` through `http3.Client` to connect-ip-go's proxy, which serves a template without variables
//!   proxy    connect-ip-go's client to `Proxy.serve` behind `http3.Server`, at the default template
//!
//! No interface is made: the network behind either proxy is a piece of program that sends every packet back with
//! its addresses in each other's place. Needs `openssl` for a certificate, and the Go program, built once (see
//! `tools/README.md`):
//!
//!     (cd modules/connectip/tools/connectipgo && go build -o "$OLDPWD/.zig-cache/interop-connectip/connectipgo" .)
//!     zig build interop-connectip            # or: zig build interop-connectip -- client

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const linux = std.os.linux;
const http = @import("http");
const http3 = @import("http3");
const netaddr = @import("netaddr");
const tlsserver = @import("tlsserver");
const connectip = @import("connectip");

const dir = ".zig-cache/interop-connectip";
const go_peer = dir ++ "/connectipgo";
const patience_s = 60;

const payloads = [_][]const u8{ "one", "", &@as([1000]u8, @splat('x')) };

fn ip(comptime text: []const u8) netaddr.Ip {
    return comptime netaddr.parseIp(text).?;
}

fn prefix(comptime text: []const u8) netaddr.Prefix {
    return comptime netaddr.parsePrefix(text).?;
}

/// What both proxies give and route to (`connectipgo/main.go` has the same).
const given4 = prefix("10.9.0.2/32");
const given6 = prefix("fd00:9::2/128");
const routes = [_]connectip.Route{
    .of(prefix("192.0.2.0/24"), 0),
    .of(prefix("198.51.100.0/24"), 17),
    .of(prefix("2001:db8::/32"), 0),
};
const far4 = ip("192.0.2.1");
const far6 = ip("2001:db8::1");

fn octets(a: *const netaddr.Ip) []const u8 {
    return switch (a.*) {
        .v4 => |*b| b,
        .v6 => |*b| b,
    };
}

/// The sum of the Internet checksum over `parts`, each but the last of an even length; not yet complemented.
fn sum(parts: []const []const u8) u16 {
    var s: u32 = 0;
    for (parts) |part| {
        var i: usize = 0;
        while (i + 1 < part.len) : (i += 2) s += std.mem.readInt(u16, part[i..][0..2], .big);
        if (part.len % 2 == 1) s += @as(u32, part[part.len - 1]) << 8;
    }
    while (s >> 16 != 0) s = (s & 0xffff) + (s >> 16);
    return @intCast(s);
}

/// A whole UDP packet of the family of its addresses, in `buf`, with every checksum.
fn udp(buf: []u8, src: netaddr.Ip, dst: netaddr.Ip, from: u16, to: u16, hops: u8, payload: []const u8) []u8 {
    const l: u16 = @intCast(8 + payload.len);
    const head: usize = if (src == .v4) 20 else 40;
    const p = buf[0 .. head + l];
    @memset(p[0..head], 0);
    if (src == .v4) {
        p[0] = 0x45;
        std.mem.writeInt(u16, p[2..4], @intCast(p.len), .big);
        p[8] = hops;
        p[9] = 17;
        @memcpy(p[12..16], octets(&src));
        @memcpy(p[16..20], octets(&dst));
        std.mem.writeInt(u16, p[10..12], ~sum(&.{p[0..20]}), .big);
    } else {
        p[0] = 0x60;
        std.mem.writeInt(u16, p[4..6], l, .big);
        p[6] = 17;
        p[7] = hops;
        @memcpy(p[8..24], octets(&src));
        @memcpy(p[24..40], octets(&dst));
    }
    const u = p[head..];
    std.mem.writeInt(u16, u[0..2], from, .big);
    std.mem.writeInt(u16, u[2..4], to, .big);
    std.mem.writeInt(u16, u[4..6], l, .big);
    std.mem.writeInt(u16, u[6..8], 0, .big);
    @memcpy(u[8..], payload);
    // The pseudo-header of either family adds up to the same: the addresses, the protocol and the length.
    const tail = [4]u8{ 0, 17, @intCast(l >> 8), @truncate(l) };
    const c = ~sum(&.{ octets(&src), octets(&dst), &tail, u });
    std.mem.writeInt(u16, u[6..8], if (c == 0) 0xffff else c, .big);
    return p;
}

fn swap(a: []u8, b: []u8) void {
    for (a, b) |*x, *y| std.mem.swap(u8, x, y);
}

/// Makes of a packet the one that answers it: the addresses change places, and so do the ports of UDP. Every
/// checksum stays good, because no sum depends on the order of its words.
fn turn(p: []u8) bool {
    if (p.len >= 20 and p[0] >> 4 == 4) {
        const h = @as(usize, p[0] & 0x0f) * 4;
        swap(p[12..16], p[16..20]);
        if (p[9] == 17 and p.len >= h + 4) swap(p[h..][0..2], p[h + 2 ..][0..2]);
        return true;
    }
    if (p.len >= 40 and p[0] >> 4 == 6) {
        swap(p[8..24], p[24..40]);
        if (p[6] == 17 and p.len >= 44) swap(p[40..42], p[42..44]);
        return true;
    }
    return false;
}

/// The network behind this module's proxy: the other end of its device, which sends every packet back turned
/// around.
const Network = struct {
    fd: linux.fd_t,
    thread: std.Thread = undefined,
    over: std.atomic.Value(bool) = .init(false),

    fn run(n: *Network) void {
        var buf: [2048]u8 = undefined;
        while (!n.over.load(.acquire)) {
            var fds = [_]linux.pollfd{.{ .fd = n.fd, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&fds, 1, 50) != 1) continue;
            const len = linux.read(n.fd, &buf, buf.len);
            if (linux.errno(len) != .SUCCESS) continue;
            if (turn(buf[0..len])) _ = linux.write(n.fd, &buf, len);
        }
    }

    fn end(n: *Network) void {
        n.over.store(true, .release);
        n.thread.join();
    }
};

const Lab = struct {
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    tls: *const tlsserver.Config,
    proxy: connectip.Proxy = undefined,
    quick: http3.Server = undefined,

    /// One UDP packet through the tunnel and its answer back, as connect-ip-go's proxy makes it: turned around,
    /// with one hop taken as it sends and the checksum of an IPv4 header written anew.
    fn exchange(t: *connectip.Tunnel, d: http3.Datagrams, src: netaddr.Ip, dst: netaddr.Ip, m: []const u8) !void {
        var out: [2048]u8 = undefined;
        var in: [2048]u8 = undefined;
        var want: [2048]u8 = undefined;
        try t.send(udp(&out, src, dst, 4000, 7, 64, m));
        const got = (try d.receiveBy(&in, 10_000)) orelse return error.TunnelEnded;
        const back = connectip.client.unwrap(got) orelse return error.NotAPacket;
        if (!std.mem.eql(u8, back, udp(&want, dst, src, 7, 4000, 63, m))) return error.PacketDiffers;
    }

    /// This module's client through connect-ip-go's proxy.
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
        // connect-ip-go serves the whole of its network or nothing: its template has no variable.
        const template: connectip.Template = try .parse(try l.arena.print("https://localhost:{d}/vpn", .{port}));

        var status: u16 = 0;
        var t = connectip.connect(&web, template, .{}, .{ .http3 = &h3, .status = &status }) catch |err| {
            std.debug.print("     status {d}\n", .{status});
            return err;
        };
        defer t.deinit();
        if (status != 200 or t.res.proto() != .http3) return error.AnswerDiffers;
        // Both sides have them, so the packets go in QUIC datagrams.
        const d = t.datagrams orelse return error.NoDatagrams;
        // No wait on the stream is without an end.
        t.up.setReadTimeout(20_000);

        // What the tunnel is stands on the stream before anything else.
        var buf: [2048]u8 = undefined;
        var told_addresses = false;
        var told_routes = false;
        while (!told_addresses or !told_routes) switch ((try t.next(&buf)) orelse return error.TunnelEnded) {
            .assigned => told_addresses = true,
            .routes => told_routes = true,
            .packet, .requested => return error.NotAsked,
        };
        const has = t.assigned();
        if (has.len != 2 or !std.meta.eql(has[0], connectip.Address{ .prefix = given4 }) or
            !std.meta.eql(has[1], connectip.Address{ .prefix = given6 }))
        {
            std.debug.print("     assigned {any}\n", .{has});
            return error.AddressesDiffer;
        }
        const reaches = t.routes();
        if (reaches.len != routes.len) return error.RoutesDiffer;
        for (reaches, routes) |got, want| if (!std.meta.eql(got, want)) {
            std.debug.print("     routes {any}\n", .{reaches});
            return error.RoutesDiffer;
        };

        for (payloads) |m| {
            try exchange(&t, d, given4.addr, far4, m);
            try exchange(&t, d, given6.addr, far6, m);
        }

        // What the proxy has to drop: a source the client was not given, and a protocol a route is not for. The
        // answer that comes next is the one to the packet behind them.
        try t.send(udp(&buf, ip("10.9.0.3"), far4, 4000, 7, 64, "not my address"));
        const tcp = udp(&buf, given4.addr, ip("198.51.100.1"), 4000, 7, 64, "not the route's protocol");
        tcp[9] = 6;
        std.mem.writeInt(u16, tcp[10..12], 0, .big);
        std.mem.writeInt(u16, tcp[10..12], ~sum(&.{tcp[0..20]}), .big);
        try t.send(tcp);
        try exchange(&t, d, given4.addr, ip("198.51.100.1"), "the route's protocol");

        // One more address: granted inside the proxy's pool, refused outside it, each under its Request ID, and
        // the whole list again around them.
        const first = try t.request(&.{ prefix("10.9.0.77/32"), prefix("fd00:9::77/128") });
        switch ((try t.next(&buf)) orelse return error.TunnelEnded) {
            .assigned => {},
            .routes, .packet, .requested => return error.NotAsked,
        }
        const want = [_]connectip.Address{
            .{ .request_id = first, .prefix = prefix("10.9.0.77/32") },
            .refusal(first + 1, .v6),
            .{ .prefix = given4 },
            .{ .prefix = given6 },
        };
        const answer = t.assigned();
        if (answer.len != want.len) return error.AnswerDiffers;
        for (answer, want) |got, w| if (!std.meta.eql(got, w)) {
            std.debug.print("     answer {any}\n", .{answer});
            return error.AnswerDiffers;
        };
        try exchange(&t, d, ip("10.9.0.77"), far4, "from the second address");
        if (!t.finish(10_000)) return error.NoEnd;
    }

    fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        const l: *Lab = @ptrCast(@alignCast(req.context.?));
        return l.proxy.serve(req, rw, .{ .datagrams = l.quick.datagrams(req) });
    }

    /// connect-ip-go's client through this module's proxy.
    fn serves(l: *Lab) !void {
        const wire = try connectip.device.pair();
        defer for (wire) |fd| {
            _ = linux.close(fd);
        };
        var network: Network = .{ .fd = wire[1] };
        network.thread = try std.Thread.spawn(.{}, Network.run, .{&network});
        defer network.end();

        // A hop is taken from what goes into the tunnel, as connect-ip-go takes one: its client counts what is
        // left of the 64 it sent.
        l.proxy = try .init(l.gpa, l.io, .{ .pool4 = prefix("10.9.0.0/24"), .pool6 = prefix("fd00:9::/64"), .routes = &routes, .hops = .take });
        defer l.proxy.deinit();
        try l.proxy.start(try .init(wire[0]));
        try l.quick.init(l.gpa, l.io, .{
            .http = .{ .handler = handler, .context = l, .connect_protocols = &.{connectip.token}, .datagrams = .{} },
            .tls = l.tls,
            .address = .{ .ip4 = .loopback(0) },
        });
        defer l.quick.deinit();
        try l.quick.start();
        const at = try l.arena.print("127.0.0.1:{d}", .{l.quick.address().getPort()});
        const said = try std.process.run(l.arena, l.io, .{
            .argv = &.{ go_peer, "client", at },
            .timeout = .{ .duration = .{ .raw = .fromSeconds(patience_s), .clock = .awake } },
        });
        if (said.term != .exited or said.term.exited != 0) {
            std.debug.print("     {any}\n{s}{s}\n", .{ said.term, said.stdout, said.stderr });
            return error.PeerFailed;
        }
        // The first tunnel has the first addresses of the pools behind the proxy's own; all three routes were
        // said; and a protocol that is no number of one octet is a request that cannot be (400).
        if (!std.mem.eql(u8, said.stdout, "ok 10.9.0.2 fd00:9::2 3 400\n")) {
            std.debug.print("     {s}\n", .{said.stdout});
            return error.PeerDisagrees;
        }
        // Its tunnel ends with its connection; the counts are written on other threads.
        const began = Io.Clock.awake.now(l.io);
        while (l.proxy.stats().open != 0) {
            if (began.durationTo(Io.Clock.awake.now(l.io)).toMilliseconds() > 10_000) return error.TunnelStays;
            try l.io.sleep(.fromMilliseconds(5), .awake);
        }
        // Each payload in both families, one packet by the route for UDP alone, and one after the request for
        // addresses: all of them both ways, and nothing dropped. (connect-ip-go holds a packet against its own
        // addresses and routes before it sends, so what this proxy drops is not seen here: `src/tunnel_test.zig`
        // has that.)
        const carried = 2 * payloads.len + 2;
        const s = l.proxy.stats();
        if (s.opened != 1 or s.refused != 1 or s.to_device != carried or s.to_client != carried or
            s.malformed != 0 or s.other_context != 0 or s.bad_source != 0 or s.bad_destination != 0 or s.no_tunnel != 0 or
            s.out_of_scope != 0 or s.too_long != 0 or s.no_room != 0 or s.no_hops != 0)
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

    var failed: usize = 0;
    var ran: usize = 0;
    for (&cases) |*c| {
        if (args.len > 1) for (args[1..]) |x| {
            if (std.mem.eql(u8, x, c.name)) break;
        } else continue;
        ran += 1;
        var l: Lab = .{ .io = io, .gpa = init.gpa, .arena = arena, .tls = &tls };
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
