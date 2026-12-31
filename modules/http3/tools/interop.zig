// SPDX-License-Identifier: MIT

//! `http3.Server` against clients of others, over UDP on the loopback address: quic-go v0.60.0's HTTP/3
//! (`tools/h3go`), ngtcp2's `wsslclient` with nghttp3 (its interop image) and curl (the image `alpine/curl-http3`; images by digest). The same handler
//! answers HTTP/1.1 and HTTP/2 at the same port number, and one case asks for all three. Needs `openssl`, Go with
//! quic-go in its module cache, and podman with the image; it pulls nothing:
//!
//!     (cd modules/http3/tools/h3go && GOPROXY=off go build -o "$OLDPWD/.zig-cache/interop-http3/h3go" .)
//!     podman pull <each image below>
//!     zig build interop-http3 -- [case… | -list]
//!
//! The client compares each octet; here is counted what the server saw. Exit 1 if a case fails.

const std = @import("std");
const http = @import("http");
const http3 = @import("http3");
const tlsserver = @import("tlsserver");
const tlsresume = @import("tlsresume");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const dir = ".zig-cache/interop-http3";
const go_peer = dir ++ "/h3go";
const image = "ghcr.io/ngtcp2/ngtcp2-interop@sha256:4ffcf6e6f5acaf0dd1c84fd44ff34f33740a48db5c62bfb07f3b6bdaa2f8853a";
const curl_image = "docker.io/alpine/curl-http3@sha256:49bb1ade77c0ed9eb21e1b59fabc167665b2fb786c262c7e66c69409168255e8";
/// A client that takes longer is ended: also when this program is no more, by podman itself.
const patience_s = 40;

const Case = struct {
    name: []const u8,
    /// What the server must have counted when it is over.
    connections: u64 = 1,
    requests: u64 = 1,
    /// The server takes HTTP datagrams (RFC 9297), and "chat" as a protocol of an extended CONNECT.
    datagrams: bool = false,
};

/// Each is a case of `h3go` by the same name; the last two are ngtcp2's and curl's.
const cases = [_]Case{
    .{ .name = "get" },
    .{ .name = "large" },
    .{ .name = "upload" },
    .{ .name = "many", .requests = 200 },
    // Two connections, the second one with its request in the first flight.
    .{ .name = "early", .connections = 2, .requests = 2 },
    .{ .name = "hints" },
    .{ .name = "cancel", .requests = 2 },
    .{ .name = "events" },
    .{ .name = "three" },
    // The first datagram is here before its request is.
    .{ .name = "datagrams", .datagrams = true },
    .{ .name = "ngtcp2", .requests = 3 },
    .{ .name = "curl", .requests = 3 },
};

fn octet(i: usize) u8 {
    return @truncate(@as(u32, @truncate(i)) *% 2654435761 >> 13);
}

/// What the three servers have in common.
fn site(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    const is = struct {
        fn f(r: *http.Server.Request, path: []const u8) bool {
            return std.mem.eql(u8, r.path, path);
        }
    }.f;
    if (req.connect_protocol) |name| {
        // Says whether it has datagrams, and sends each one back until the client ends its side.
        const quick: *http3.Server = @ptrCast(@alignCast(req.context orelse return rw.setStatus(404)));
        try rw.upgrade(name);
        const up = req.upgraded(rw).?;
        const datagrams = quick.datagrams(req);
        try up.writer.writeAll(if (datagrams == null) "none " else "h3dg ");
        try up.writer.flush();
        var buf: [1500]u8 = undefined;
        while (try (datagrams orelse return).receive(&buf)) |bytes| try datagrams.?.sendBy(bytes, 5_000);
        return;
    }
    if (is(req, "/hello")) return rw.writer().print("hello {t}", .{req.protocol});
    if (is(req, "/early")) return rw.writer().print("early {}", .{req.early_data});
    if (is(req, "/bytes")) {
        const n = try std.fmt.parseInt(usize, req.query, 10);
        var at: usize = 0;
        while (at < n) {
            var part: [8192]u8 = undefined;
            const now = part[0..@min(part.len, n - at)];
            for (now, at..) |*b, i| b.* = octet(i);
            try rw.writeAll(now);
            at += now.len;
        }
        return;
    }
    if (is(req, "/count")) {
        var n: usize = 0;
        var right = true;
        while (true) {
            var buf: [8192]u8 = undefined;
            const got = try req.reader().readSliceShort(&buf);
            for (buf[0..got], n..) |b, i| right = right and b == octet(i);
            n += got;
            if (got < buf.len) break;
        }
        return rw.writer().print("{d} {} {s}", .{ n, right, req.trailer("x-end") orelse "-" });
    }
    if (is(req, "/hints")) {
        try rw.sendInterim(103, &.{.{ .name = "link", .value = "</a.css>; rel=preload" }});
        try rw.declareTrailer("x-sum");
        try rw.writeAll("page");
        return rw.setTrailer("x-sum", "4");
    }
    if (is(req, "/endless")) while (true) try rw.writeAll(&@as([4096]u8, @splat('e')));
    if (is(req, "/events")) {
        var events: http.sse.EventStream = try .start(rw);
        var n: u32 = 0;
        while (true) : (n += 1) {
            var text: [16]u8 = undefined;
            try events.data(try std.mem.print(&text, "{d}", .{n}));
            const io = Io.Threaded.global_single_threaded.io();
            try io.sleep(.fromMilliseconds(5), .awake);
        }
    }
    rw.setStatus(404);
}

fn whole(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
    return true;
}

const Lab = struct {
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    tls: *const tlsserver.Config,

    fn run(l: *Lab, c: *const Case) !void {
        var quick: http3.Server = undefined;
        var classic: http.Server = undefined;
        var buf: [http3.alt_svc_len]u8 = undefined;
        // A port that is free for UDP is so for TCP too, mostly.
        for (0..10) |i| {
            try quick.init(l.gpa, l.io, .{
                .http = .{
                    .handler = site,
                    .context = &quick,
                    .stream_request = whole,
                    .max_body_bytes = null,
                    .goaway_grace = 50 * std.time.ns_per_ms,
                    .connect_protocols = if (c.datagrams) &.{"chat"} else &.{},
                    .datagrams = if (c.datagrams) .{} else null,
                },
                .tls = l.tls,
                .address = .{ .ip4 = .loopback(0) },
                .workers = 2,
                .early_data = .{},
            });
            const port = quick.address().getPort();
            classic = .init(l.io, l.gpa, .{ .handler = site, .port = port, .tls = .{ .config = l.tls }, .alt_svc = http3.altSvc(&buf, port, 60) });
            if (classic.bind()) |_| break else |err| {
                classic.deinit();
                quick.deinit();
                if (i == 9) return err;
            }
        }
        defer quick.deinit();
        defer classic.deinit();
        try quick.start();
        const accepting = try std.Thread.spawn(.{}, struct {
            fn serve(s: *http.Server) void {
                s.serve() catch |err| std.debug.print("     tcp: {t}\n", .{err});
            }
        }.serve, .{&classic});
        defer accepting.join();
        defer classic.shutdown();

        const port = quick.address().getPort();
        if (std.mem.eql(u8, c.name, "ngtcp2")) try l.ngtcp2(port) else if (std.mem.eql(u8, c.name, "curl")) try l.curl(port) else {
            const said = try l.peer(&.{ go_peer, try l.arena.print("127.0.0.1:{d}", .{port}), c.name });
            if (!std.mem.eql(u8, said, "ok\n")) return error.PeerDisagrees;
        }
        quick.stop(.{ .grace_ns = 5 * std.time.ns_per_s });
        try quick.wait();
        const n = quick.stats();
        if (n.connections != 0 or n.connections_opened != c.connections or n.requests != c.requests or n.rejected != 0) {
            std.debug.print("     {any}\n", .{n});
            return error.WrongFacts;
        }
    }

    /// Three requests on a connection, which it writes to files.
    fn ngtcp2(l: *Lab, port: u16) !void {
        const cwd = Io.Dir.cwd();
        try cwd.deleteTree(l.io, dir ++ "/out");
        try cwd.createDirPath(l.io, dir ++ "/out");
        const base = try l.arena.print("https://localhost:{d}", .{port});
        const container = try l.arena.print("zl-http3-{d}", .{std.os.linux.getpid()});
        _ = try l.peer(&.{
            "podman",                      "run",                                                                                     "--rm",                                          "--pull=never",
            "--network=host",              "--name",                                                                                  container,                                       try l.arena.print("--timeout={d}", .{patience_s}),
            "-v",                          try l.arena.print("{s}:/out", .{try cwd.realPathFileAlloc(l.io, dir ++ "/out", l.arena)}), "--entrypoint",                                  "/usr/local/bin/wsslclient",
            image,                         "127.0.0.1",                                                                               try l.arena.print("{d}", .{port}),               "--download",
            "/out",                        "-q",                                                                                      "--no-quic-dump",                                "--no-http-dump",
            "--exit-on-all-streams-close", try l.arena.print("{s}/hello", .{base}),                                                   try l.arena.print("{s}/bytes?1000000", .{base}), try l.arena.print("{s}/early", .{base}),
        });
        const hello = try cwd.readFileAlloc(l.io, dir ++ "/out/hello", l.arena, .limited(1 << 10));
        if (!std.mem.eql(u8, hello, "hello h3")) return error.FileDiffers;
        const bytes = try cwd.readFileAlloc(l.io, dir ++ "/out/bytes?1000000", l.arena, .limited(1 << 24));
        if (bytes.len != 1_000_000) return error.FileDiffers;
        for (bytes, 0..) |b, i| if (b != octet(i)) return error.FileDiffers;
    }

    /// Three requests on a connection: a GET, a large one, and an upload of 1 MB.
    fn curl(l: *Lab, port: u16) !void {
        const cwd = Io.Dir.cwd();
        try cwd.deleteTree(l.io, dir ++ "/out");
        try cwd.createDirPath(l.io, dir ++ "/out");
        const body = try l.arena.alloc(u8, 1_000_000);
        for (body, 0..) |*b, i| b.* = octet(i);
        try cwd.writeFile(l.io, .{ .sub_path = dir ++ "/out/body", .data = body });
        const base = try l.arena.print("https://localhost:{d}", .{port});
        const container = try l.arena.print("zl-http3-curl-{d}", .{std.os.linux.getpid()});
        const said = try l.peer(&.{
            "podman",              "run",                                           "--rm",                                                                                    "--pull=never",
            "--network=host",      "--name",                                        container,                                                                                 try l.arena.print("--timeout={d}", .{patience_s}),
            "--user=0",            "-v",                                            try l.arena.print("{s}:/out", .{try cwd.realPathFileAlloc(l.io, dir ++ "/out", l.arena)}), "--entrypoint=curl",
            curl_image,            "--http3-only",                                  "-k",                                                                                      "-sS",
            "--no-progress-meter", "-w",                                            "%{http_version} %{response_code}\n",                                                      "-o",
            "/out/hello",          try l.arena.print("{s}/hello", .{base}),         "--next",                                                                                  "--http3-only",
            "-k",                  "-w",                                            "%{http_version} %{response_code}\n",                                                      "-o",
            "/out/bytes",          try l.arena.print("{s}/bytes?1000000", .{base}), "--next",                                                                                  "--http3-only",
            "-k",                  "-w",                                            "%{http_version} %{response_code}\n",                                                      "-o",
            "/out/count",          "--data-binary",                                 "@/out/body",                                                                              try l.arena.print("{s}/count", .{base}),
        });
        if (!std.mem.eql(u8, said, "3 200\n3 200\n3 200\n")) {
            std.debug.print("     {s}\n", .{said});
            return error.PeerDisagrees;
        }
        const hello = try cwd.readFileAlloc(l.io, dir ++ "/out/hello", l.arena, .limited(1 << 10));
        if (!std.mem.eql(u8, hello, "hello h3")) return error.FileDiffers;
        const bytes = try cwd.readFileAlloc(l.io, dir ++ "/out/bytes", l.arena, .limited(1 << 24));
        if (!std.mem.eql(u8, bytes, body)) return error.FileDiffers;
        const count = try cwd.readFileAlloc(l.io, dir ++ "/out/count", l.arena, .limited(1 << 10));
        if (!std.mem.eql(u8, count, "1000000 true -")) return error.FileDiffers;
    }

    /// Runs a client of theirs to its end.
    fn peer(l: *Lab, argv: []const []const u8) ![]const u8 {
        const r = try std.process.run(l.arena, l.io, .{ .argv = argv, .timeout = .{ .duration = .{ .raw = .fromSeconds(patience_s + 5), .clock = .awake } } });
        if (r.term != .exited or r.term.exited != 0) {
            std.debug.print("     {any}\n{s}{s}\n", .{ r.term, r.stdout[r.stdout.len -| 2000..], r.stderr[r.stderr.len -| 2000..] });
            return error.PeerFailed;
        }
        return r.stdout;
    }
};

var clock_io: Io = undefined;

fn milliseconds(_: ?*anyopaque) i64 {
    return Io.Clock.real.now(clock_io).toMilliseconds();
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    clock_io = io;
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
    var secret: [32]u8 = undefined;
    try io.randomSecure(&secret);
    var ring: tlsresume.stek.DefaultRing = .init();
    ring.rotate(1, &secret, Io.Clock.real.now(io).toSeconds());
    const stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing) = .{ .ring = &ring };
    const tickets: tlsserver.Tickets = .{ .ticketer = stek.ticketer(), .clock = .{ .now_ms = milliseconds } };
    const tls: tlsserver.Config = .{
        .certificate = .{ .fixed = &certificate },
        .alpn_protocols = &.{ "h2", "http/1.1" },
        .random = undefined, // each server brings its own
        .tickets = &tickets,
    };

    // `-serve PORT 0|1`: the server alone, until it is killed, with or without a `host_key` that a
    // second one has too. For what a restart does to clients.
    if (args.len == 4 and std.mem.eql(u8, args[1], "-serve")) {
        const host_key: [32]u8 = @splat(7);
        var quick: http3.Server = undefined;
        try quick.init(init.gpa, io, .{
            .http = .{ .handler = site, .stream_request = whole, .max_body_bytes = null },
            .tls = &tls,
            .address = .{ .ip4 = .loopback(try std.fmt.parseInt(u16, args[2], 10)) },
            .workers = 2,
            .host_key = if (std.mem.eql(u8, args[3], "1")) &host_key else null,
        });
        defer quick.deinit();
        try quick.start();
        std.debug.print("serving\n", .{});
        try quick.wait();
        return 0;
    }

    var failed: usize = 0;
    var ran: usize = 0;
    for (&cases) |*c| {
        if (args.len > 1) for (args[1..]) |x| {
            if (std.mem.eql(u8, x, c.name)) break;
        } else continue;
        ran += 1;
        var l: Lab = .{ .io = io, .gpa = init.gpa, .arena = arena, .tls = &tls };
        const began = Io.Clock.awake.now(io);
        if (l.run(c)) |_| {
            std.debug.print("ok   {s} ({d} ms)\n", .{ c.name, began.durationTo(Io.Clock.awake.now(io)).toMilliseconds() });
        } else |e| {
            std.debug.print("FAIL {s}: {t}\n", .{ c.name, e });
            failed += 1;
        }
    }
    std.debug.print("{d} cases, {d} failed\n", .{ ran, failed });
    return @intFromBool(failed != 0 or ran == 0);
}
