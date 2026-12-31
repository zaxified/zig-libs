// SPDX-License-Identifier: MIT

//! `http3.Client` behind `http.Client` against servers of others, over UDP on the loopback address: quic-go v0.60.0's
//! HTTP/3 (`tools/h3go serve`), with Go's own server over TCP at the same port number, ngtcp2's `wsslserver` with
//! nghttp3 (its interop image), nginx 1.29.3 (its own QUIC and HTTP/3) and Caddy 2.10.2 (quic-go), images by digest.
//! Needs `openssl`, Go with quic-go in its module cache, and podman with the images; it pulls nothing:
//!
//!     (cd modules/http3/tools/h3go && GOPROXY=off go build -o "$OLDPWD/.zig-cache/interop-http3/h3go" .)
//!     podman pull <each image below>
//!     zig build interop-http3-client -- [case… | -list]
//!
//! Each case has a server and a client of its own. Exit 1 if one fails.

const std = @import("std");
const http = @import("http");
const http3 = @import("http3");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const dir = ".zig-cache/interop-http3";
const go_peer = dir ++ "/h3go";
const image = "ghcr.io/ngtcp2/ngtcp2-interop@sha256:4ffcf6e6f5acaf0dd1c84fd44ff34f33740a48db5c62bfb07f3b6bdaa2f8853a";
const nginx_image = "docker.io/library/nginx@sha256:667473807103639a0aca5b49534a216d2b64f0fb868aaa801f023da0cdd781c7";
const caddy_image = "docker.io/library/caddy@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d";
/// A server that is there longer is ended by podman itself, also when this program is no more.
const patience_s = 40;

fn octet(i: usize) u8 {
    return @truncate(@as(u32, @truncate(i)) *% 2654435761 >> 13);
}

const Case = struct {
    name: []const u8,
    run: *const fn (l: *Lab) anyerror!void,
    /// Asks over TCP first, as somebody who knows nothing of the server.
    discover: bool = false,
    early: bool = false,
    peer: enum { go, go_tcp_only, go_datagrams, ngtcp2, nginx, caddy } = .go,
};

const cases = [_]Case{
    .{ .name = "get", .run = get },
    .{ .name = "head", .run = head },
    .{ .name = "large", .run = large },
    .{ .name = "upload", .run = upload },
    .{ .name = "many", .run = many },
    .{ .name = "hints", .run = hints },
    .{ .name = "early", .run = early, .early = true },
    .{ .name = "cancel", .run = cancel },
    .{ .name = "goaway", .run = goaway },
    .{ .name = "discover", .run = discover, .discover = true },
    .{ .name = "fallback", .run = fallback, .discover = true, .peer = .go_tcp_only },
    .{ .name = "datagrams", .run = datagrams, .peer = .go_datagrams },
    .{ .name = "ngtcp2", .run = files, .peer = .ngtcp2 },
    .{ .name = "nginx", .run = files, .peer = .nginx },
    .{ .name = "caddy", .run = files, .peer = .caddy },
};

const Lab = struct {
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    port: u16 = 0,
    h3: http3.Client = undefined,
    tcp: http.Client = undefined,
    client: http.Client = undefined,

    fn url(l: *Lab, path: []const u8) ![]const u8 {
        return l.arena.print("https://localhost:{d}{s}", .{ l.port, path });
    }

    fn want(l: *Lab, path: []const u8, text: []const u8) !void {
        var res = try l.client.request(.get, try l.url(path), .{});
        defer res.deinit();
        const got = try res.readAllAlloc(l.arena, 1 << 20);
        if (res.status == 200 and std.mem.eql(u8, got, text)) return;
        std.debug.print("     {s}: {d} '{s}'\n", .{ path, res.status, got });
        return error.AnswerDiffers;
    }

    /// Asks until somebody answers. A container's server listens a while after `podman run` was started, and until then
    /// the kernel answers for the port with ICMP "port unreachable", which the client takes at its word.
    fn listening(l: *Lab) !void {
        const began = Io.Clock.awake.now(l.io);
        while (true) {
            if (l.want("/small", "from a file\n")) |_| return else |err| {
                if (err != error.ConnectFailed or began.durationTo(Io.Clock.awake.now(l.io)).toMilliseconds() > 15_000) return err;
            }
            try l.io.sleep(.fromMilliseconds(100), .awake);
        }
    }

    fn octets(l: *Lab, path: []const u8, n: usize) !void {
        var res = try l.client.request(.get, try l.url(path), .{});
        defer res.deinit();
        if (res.status != 200 or res.proto() != .http3) return error.AnswerDiffers;
        var i: usize = 0;
        while (true) {
            var buf: [8192]u8 = undefined;
            const got = res.reader().readSliceShort(&buf) catch return res.readFailure();
            for (buf[0..got], i..) |b, at| if (b != octet(at)) return error.OctetDiffers;
            i += got;
            if (got < buf.len) break;
        }
        if (i != n) return error.LengthDiffers;
    }

    fn connections(l: *Lab, n: u64) !void {
        const got = l.h3.stats().connections_opened;
        if (got == n) return;
        std.debug.print("     {d} connections, not {d}\n", .{ got, n });
        return error.WrongFacts;
    }
};

fn get(l: *Lab) !void {
    try l.want("/hello", "hello HTTP/3.0");
    try l.want("/hello", "hello HTTP/3.0");
    try l.connections(1);
}

fn head(l: *Lab) !void {
    var res = try l.client.request(.get, try l.url("/head"), .{ .headers = &.{ .{ .name = "Host", .value = "other.example" }, .{ .name = "User-Agent", .value = "zl" }, .{ .name = "Cookie", .value = "a=1; b=2" } } });
    defer res.deinit();
    const got = try res.readAllAlloc(l.arena, 1000);
    if (!std.mem.eql(u8, got, "GET other.example \"zl\" \"a=1; b=2\" \"\"")) {
        std.debug.print("     {s}\n", .{got});
        return error.AnswerDiffers;
    }
    var none = try l.client.request(.head, try l.url("/bytes?5000"), .{});
    defer none.deinit();
    if (none.status != 200 or (try none.readAllAlloc(l.arena, 10)).len != 0) return error.AnswerDiffers;
}

fn large(l: *Lab) !void {
    try l.octets("/bytes?20000000", 20_000_000);
}

fn upload(l: *Lab) !void {
    const body = try l.gpa.alloc(u8, 5_000_000);
    defer l.gpa.free(body);
    for (body, 0..) |*b, i| b.* = octet(i);
    for (0..2) |i| {
        var source: Io.Reader = .fixed(body);
        var res = try l.client.request(.post, try l.url("/count"), if (i == 0) .{ .body = body } else .{ .body_stream = .{ .reader = &source } });
        defer res.deinit();
        const got = try res.readAllAlloc(l.arena, 100);
        if (!std.mem.eql(u8, got, "5000000 true")) return error.AnswerDiffers;
    }
}

/// 200 requests of 40 callers; the server lets 20 in at once.
fn many(l: *Lab) !void {
    const Caller = struct {
        fn run(x: *Lab, k: usize, failed: *std.atomic.Value(u32)) void {
            for (0..5) |i| {
                const n = 100 + (k * 5 + i) * 37;
                var buf: [64]u8 = undefined;
                const path = std.mem.print(&buf, "/bytes?{d}", .{n}) catch unreachable;
                x.octets(path, n) catch |err| {
                    std.debug.print("     {s}: {t}\n", .{ path, err });
                    _ = failed.fetchAdd(1, .acq_rel);
                };
            }
        }
    };
    var failed: std.atomic.Value(u32) = .init(0);
    var threads: [40]std.Thread = undefined;
    for (&threads, 0..) |*t, k| t.* = try std.Thread.spawn(.{}, Caller.run, .{ l, k, &failed });
    for (threads) |t| t.join();
    if (failed.load(.acquire) != 0) return error.CallersFailed;
    try l.connections(1);
}

fn hints(l: *Lab) !void {
    var res = try l.client.request(.get, try l.url("/hints"), .{});
    defer res.deinit();
    const got = try res.readAllAlloc(l.arena, 100);
    const sum = res.trailer("x-sum") orelse return error.TrailerMissing;
    if (!std.mem.eql(u8, got, "page") or !std.mem.eql(u8, sum, "4")) return error.AnswerDiffers;
}

/// The second connection comes with a ticket, and the request in its first flight.
fn early(l: *Lab) !void {
    try l.want("/early", "early false");
    // The ticket may still be on its way when the answer is here; the connection goes when it has nothing to do.
    while (l.h3.stats().connections != 0) try l.io.sleep(.fromMilliseconds(5), .awake);
    try l.want("/early", "early true");
    const s = l.h3.stats();
    if (s.resumed != 1 or s.early != 1) return error.WrongFacts;
}

fn cancel(l: *Lab) !void {
    var res = try l.client.request(.get, try l.url("/endless"), .{});
    _ = try res.reader().discardAll(100_000);
    res.deinit();
    try l.want("/hello", "hello HTTP/3.0");
    try l.connections(1);
}

/// The server leaves while an answer is under way: that one is finished, and the next request goes to the new server.
fn goaway(l: *Lab) !void {
    var res = try l.client.request(.get, try l.url("/bytes?3000000"), .{});
    defer res.deinit();
    try l.want("/stop", "bye");
    try l.want("/hello", "hello HTTP/3.0");
    while (l.h3.stats().connections_opened < 2) try l.want("/hello", "hello HTTP/3.0");
    var i: usize = 0;
    while (i < 3_000_000) : (i += 1) if (try res.reader().takeByte() != octet(i)) return error.OctetDiffers;
}

fn discover(l: *Lab) !void {
    try l.want("/hello", "hello HTTP/1.1");
    try l.want("/hello", "hello HTTP/3.0");
    try l.connections(1);
}

fn fallback(l: *Lab) !void {
    for (0..3) |_| try l.want("/hello", "hello HTTP/1.1");
    const s = l.h3.stats();
    if (s.fallbacks != 1 or s.connections_opened != 0) return error.WrongFacts;
}

/// What a listener was told last, and how many times.
const Heard = struct {
    count: std.atomic.Value(u32) = .init(0),
    last: [16]u8 = undefined,
    len: usize = 0,

    fn call(ctx: ?*anyopaque, payload: []const u8) void {
        const x: *Heard = @ptrCast(@alignCast(ctx.?));
        x.len = @min(payload.len, x.last.len);
        @memcpy(x.last[0..x.len], payload[0..x.len]);
        _ = x.count.fetchAdd(1, .release);
    }
};

/// An extended CONNECT with HTTP datagrams (RFC 9297): the handler there sends each one back. Taken with a wait
/// that has a time, and by a listener.
fn datagrams(l: *Lab) !void {
    var res = try l.client.request(.get, try l.url("/chat"), .{ .upgrade = .{ .protocol = "chat" } });
    defer res.deinit();
    if (res.status != 200 or res.proto() != .http3) return error.AnswerDiffers;
    var up = res.upgraded() orelse return error.NoTunnel;
    if (!std.mem.eql(u8, try up.reader().take(5), "h3dg ")) return error.AnswerDiffers;
    const d = l.h3.datagrams(&res) orelse return error.NoDatagrams;
    var buf: [1500]u8 = undefined;
    // Nothing was sent, so nothing comes back.
    if (d.receiveBy(&buf, 30)) |_| return error.DatagramFromNowhere else |err| if (err != error.Timeout) return err;
    var long: [1000]u8 = undefined;
    for (&long, 0..) |*b, i| b.* = octet(i);
    for ([_][]const u8{ "one", "", &long }) |m| {
        try d.sendBy(m, 1_000);
        const got = try d.receiveBy(&buf, 10_000) orelse return error.TunnelEnded;
        if (!std.mem.eql(u8, got, m)) return error.DatagramDiffers;
    }
    var heard: Heard = .{};
    d.listen(.{ .ctx = &heard, .call = Heard.call });
    try d.sendBy("to a listener", 1_000);
    const began = Io.Clock.awake.now(l.io);
    while (heard.count.load(.acquire) == 0) {
        if (began.durationTo(Io.Clock.awake.now(l.io)).toMilliseconds() > 10_000) return error.NeverHeard;
        try l.io.sleep(.fromMilliseconds(2), .awake);
    }
    d.listen(null);
    if (heard.count.load(.acquire) != 1 or !std.mem.eql(u8, heard.last[0..heard.len], "to a listener")) return error.DatagramDiffers;
    if (try d.tryReceive(&buf) != null) return error.DatagramFromNowhere;
    if (!up.finish(10_000)) return error.NoEnd;
    try l.connections(1);
}

/// Against a server of static files: `/large`, `/small`, and nothing else.
fn files(l: *Lab) !void {
    try l.octets("/large", 3_000_000);
    for (0..3) |_| try l.want("/small", "from a file\n");
    var res = try l.client.request(.get, try l.url("/missing"), .{});
    defer res.deinit();
    if (res.status != 404) return error.AnswerDiffers;
    try l.connections(1);
}

/// Whoever serves, until `end`.
const Peer = struct {
    child: std.process.Child,
    container: ?[]const u8 = null,

    fn start(l: *Lab, c: *const Case) !Peer {
        const cwd = Io.Dir.cwd();
        if (c.peer == .go or c.peer == .go_tcp_only or c.peer == .go_datagrams) {
            const all = [_][]const u8{ go_peer, "serve", dir ++ "/cert.pem", dir ++ "/key.pem", if (c.peer == .go_datagrams) "datagrams" else "tcp-only" };
            var child = try std.process.spawn(l.io, .{ .argv = all[0..if (c.peer == .go) 4 else 5], .stdin = .pipe, .stdout = .pipe });
            errdefer child.kill(l.io);
            var buf: [64]u8 = undefined;
            var r = child.stdout.?.reader(l.io, &buf);
            const line = try r.interface.takeDelimiterExclusive('\n');
            if (!std.mem.startsWith(u8, line, "port ")) return error.PeerFailed;
            l.port = try std.fmt.parseInt(u16, line[5..], 10);
            return .{ .child = child };
        }
        try cwd.createDirPath(l.io, dir ++ "/www");
        const body = try l.arena.alloc(u8, 3_000_000);
        for (body, 0..) |*b, i| b.* = octet(i);
        try cwd.writeFile(l.io, .{ .sub_path = dir ++ "/www/large", .data = body });
        try cwd.writeFile(l.io, .{ .sub_path = dir ++ "/www/small", .data = "from a file\n" });
        // It cannot be asked which port it got, so one that was free a moment ago.
        {
            const s = try (Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(l.io, .{ .mode = .dgram });
            defer s.close(l.io);
            l.port = s.address.getPort();
        }
        const container = try l.arena.print("zl-http3-client-{d}", .{std.os.linux.getpid()});
        const here = try cwd.realPathFileAlloc(l.io, dir, l.arena);
        var argv: std.ArrayList([]const u8) = .empty;
        try argv.appendSlice(l.arena, &.{
            "podman", "run",     "--rm",                                            "--pull=never", "--network=host",
            "--name", container, try l.arena.print("--timeout={d}", .{patience_s}), "-v",           try l.arena.print("{s}:/work:ro", .{here}),
        });
        const port = try l.arena.print("{d}", .{l.port});
        switch (c.peer) {
            .ngtcp2 => try argv.appendSlice(l.arena, &.{
                "--entrypoint", "/usr/local/bin/wsslserver", image, "-q",            "-d",
                "/work/www",    "127.0.0.1",                 port,  "/work/key.pem", "/work/cert.pem",
            }),
            .nginx => {
                try cwd.writeFile(l.io, .{ .sub_path = dir ++ "/nginx.conf", .data = try l.arena.print(
                    \\daemon off;
                    \\pid /tmp/nginx.pid;
                    \\error_log stderr;
                    \\events {{}}
                    \\http {{
                    \\    access_log off;
                    \\    server {{
                    \\        listen 127.0.0.1:{s} quic reuseport;
                    \\        ssl_certificate /work/cert.pem;
                    \\        ssl_certificate_key /work/key.pem;
                    \\        ssl_protocols TLSv1.3;
                    \\        root /work/www;
                    \\    }}
                    \\}}
                    \\
                , .{port}) });
                try argv.appendSlice(l.arena, &.{ nginx_image, "nginx", "-c", "/work/nginx.conf" });
            },
            .caddy => {
                try cwd.writeFile(l.io, .{ .sub_path = dir ++ "/Caddyfile", .data = try l.arena.print(
                    \\{{
                    \\    admin off
                    \\    auto_https off
                    \\}}
                    \\https://localhost:{s} {{
                    \\    bind 127.0.0.1
                    \\    tls /work/cert.pem /work/key.pem
                    \\    root * /work/www
                    \\    file_server
                    \\}}
                    \\
                , .{port}) });
                try argv.appendSlice(l.arena, &.{ caddy_image, "caddy", "run", "--config", "/work/Caddyfile", "--adapter", "caddyfile" });
            },
            .go, .go_tcp_only, .go_datagrams => unreachable,
        }
        const child = try std.process.spawn(l.io, .{ .stdout = .ignore, .stderr = .ignore, .argv = argv.items });
        return .{ .child = child, .container = container };
    }

    fn end(p: *Peer, l: *Lab) void {
        if (p.container) |name| {
            const r = std.process.run(l.arena, l.io, .{ .argv = &.{ "podman", "kill", name } }) catch null;
            _ = r;
        } else {
            // The end of its input is its end.
            p.child.stdin.?.close(l.io);
            p.child.stdin = null;
        }
        _ = p.child.wait(l.io) catch {};
    }
};

fn run(l: *Lab, c: *const Case) !void {
    var peer: Peer = try .start(l, c);
    defer peer.end(l);
    l.tcp = .init(l.io, l.gpa, .{ .tls = .{ .verify = .insecure_no_verify } });
    defer l.tcp.deinit();
    try l.h3.init(l.gpa, l.io, .{
        .mode = if (c.discover) .{ .discover = &l.tcp } else .http3_only,
        // The certificate was made a moment ago for this run.
        .tls = .{ .trust = .self_signed, .early_data = c.early },
        .connections = .{ .idle_ms = if (c.early) 300 else 30_000 },
        .datagrams = if (c.peer == .go_datagrams) .{} else null,
        .discovery = .{ .fallback_ms = if (c.peer == .go_tcp_only) 100 else 5_000 },
    });
    defer l.h3.deinit();
    l.client = .init(l.io, l.gpa, .{ .round_tripper = l.h3.roundTripper(), .connect_timeout_ms = 20_000 });
    defer l.client.deinit();
    if (peer.container != null) try l.listening();
    try c.run(l);
}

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
    var failed: usize = 0;
    var ran: usize = 0;
    for (&cases) |*c| {
        if (args.len > 1) for (args[1..]) |x| {
            if (std.mem.eql(u8, x, c.name)) break;
        } else continue;
        ran += 1;
        var l: Lab = .{ .io = io, .gpa = init.gpa, .arena = arena };
        const began = Io.Clock.awake.now(io);
        if (run(&l, c)) |_| {
            std.debug.print("ok   {s} ({d} ms)\n", .{ c.name, began.durationTo(Io.Clock.awake.now(io)).toMilliseconds() });
        } else |e| {
            std.debug.print("FAIL {s}: {t}\n", .{ c.name, e });
            failed += 1;
        }
    }
    std.debug.print("{d} cases, {d} failed\n", .{ ran, failed });
    return @intFromBool(failed != 0 or ran == 0);
}
