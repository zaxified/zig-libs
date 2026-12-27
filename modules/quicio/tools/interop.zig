// SPDX-License-Identifier: MIT

//! `quicio.Group` against quic-go v0.60.0 (`tools/hqgo`) and ngtcp2 (its interop image, by digest) over
//! UDP on the loopback addresses, as client and as server, with files over HTTP/0.9 ("hq-interop").
//! Needs `openssl`, Go with quic-go in its module cache, and podman with the image; it pulls nothing:
//!
//!     (cd modules/quicio/tools/hqgo && GOPROXY=off go build -o "$OLDPWD/.zig-cache/interop-quicio/hqgo" .)
//!     podman pull <image below>
//!     zig build interop-quicio -- [case… | -list]
//!
//! Every case compares each file octet for octet and says what else it must have met. Exit 1 if one
//! does not. With `-endpoint` it is the endpoint of the QUIC interop runner: `tools/runner/`.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const quic = @import("quic");
const quicio = @import("quicio");
const udpio = @import("udpio");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const hq = @import("hq.zig");
const Relay = @import("relay.zig").Relay;
const runner = @import("runner.zig");

const dir = ".zig-cache/interop-quicio";
const go_peer = dir ++ "/hqgo";
const image = "ghcr.io/ngtcp2/ngtcp2-interop@sha256:4ffcf6e6f5acaf0dd1c84fd44ff34f33740a48db5c62bfb07f3b6bdaa2f8853a";
/// A peer that takes longer is ended: also when this program is no more, by podman itself.
const patience_s = 40;

const Case = struct {
    peer: enum { quicgo, ngtcp2 },
    ours: quic.Side,
    what: []const u8,
    /// `size` or `size-k`: k tells files of the same size apart.
    files: []const []const u8 = &.{"50000"},
    ip6: bool = false,
    retry: bool = false,
    /// Two connections or more; the later ones resume.
    resume_: bool = false,
    early: bool = false,
    connections: usize = 1,
    /// Who changes keys first. quic-go does it by itself after 100 packets, if we have not.
    update: enum { nobody, ours, theirs } = .nobody,
    chacha20: bool = false,
    v2: bool = false,
    lossy: bool = false,
    /// The port of the client changes again and again.
    moves: bool = false,
    /// Our first Initials reach nobody, so the ticket comes seconds after the connection began.
    late: bool = false,
};

/// quic-go v0.60.0 takes one of the client's connection IDs for each new address, and neither uses nor retires it when it has
/// moved there: after the third it cannot ask at a fourth ("no connection ID is available"), and goes on to the old one until it gives up.
fn moves(server: @FieldType(Case, "peer")) u32 {
    return if (server == .quicgo) 3 else 20;
}

const five = [_][]const u8{ "1", "1000", "20000", "300000", "50000" };
const many = blk: {
    var x: [30][]const u8 = undefined;
    for (&x, 0..) |*n, i| n.* = std.fmt.comptimePrint("4000-{d}", .{i});
    break :blk x;
};
const two = [_][]const u8{ "5000-1", "5000-2" };
const small_first = [_][]const u8{ "1000-1", "1000-2", "1000-3", "1000-4", "1000-5", "1000-6", "1000-7", "1000-8", "3000000" };

const cases = blk: {
    var all: []const Case = &.{};
    for (.{ .quicgo, .ngtcp2 }) |peer| for (.{ .server, .client }) |ours| {
        all = all ++ [_]Case{
            .{ .peer = peer, .ours = ours, .what = "handshake", .files = &.{"1000"} },
            .{ .peer = peer, .ours = ours, .what = "transfer", .files = &five },
            .{ .peer = peer, .ours = ours, .what = "transfer-ip6", .files = &five, .ip6 = true },
            .{ .peer = peer, .ours = ours, .what = "large", .files = &.{"10000000"} },
            .{ .peer = peer, .ours = ours, .what = "retry", .retry = true },
            .{ .peer = peer, .ours = ours, .what = "resumption", .files = &two, .resume_ = true, .connections = 2 },
            .{ .peer = peer, .ours = ours, .what = "zerortt", .files = &two, .resume_ = true, .early = true, .connections = 2 },
            .{ .peer = peer, .ours = ours, .what = "keyupdate", .files = if (ours == .server) &.{"3000000"} else &small_first, .update = .ours },
            .{ .peer = peer, .ours = ours, .what = "multiconnect", .files = &many, .connections = 30 },
            .{ .peer = peer, .ours = ours, .what = "v2", .v2 = true },
            .{ .peer = peer, .ours = ours, .what = "loss", .files = &.{ "300000-1", "300000-2" }, .lossy = true },
            .{ .peer = peer, .ours = ours, .what = "rebinding", .files = &.{ "300000-1", "300000-2" }, .moves = true },
        };
        // What a client does with the time a ticket comes at; wolfSSL allows its age little, Go nothing asks.
        if (ours == .client) all = all ++ [_]Case{.{ .peer = peer, .ours = ours, .what = "late-ticket", .files = &two, .resume_ = true, .early = true, .connections = 2, .late = true }};
        // Go's TLS does not let its user choose the suite: as a server it takes the first it has.
        if (!(peer == .quicgo and ours == .client)) all = all ++ [_]Case{.{ .peer = peer, .ours = ours, .what = "chacha20", .chacha20 = true }};
        // ngtcp2's server has no option for it.
        if (peer == .ngtcp2 and ours == .server) all = all ++ [_]Case{.{ .peer = peer, .ours = ours, .what = "keyupdate-theirs", .files = &.{"3000000"}, .update = .theirs }};
    };
    break :blk all;
};

fn nameOf(c: *const Case, buf: []u8) []const u8 {
    return std.fmt.bufPrint(buf, "{t}-{s}-{s}", .{ c.peer, if (c.ours == .server) "our-server" else "our-client", c.what }) catch unreachable;
}

/// The octets of a file, from its name.
fn content(arena: Allocator, name: []const u8) ![]u8 {
    const cut = std.mem.findScalar(u8, name, '-') orelse name.len;
    const size = try std.fmt.parseInt(usize, name[0..cut], 10);
    const k: usize = if (cut == name.len) 0 else try std.fmt.parseInt(usize, name[cut + 1 ..], 10);
    const b = try arena.alloc(u8, size);
    for (b, 0..) |*x, i| x.* = @truncate((i +% k) *% 31 +% (i >> 8) *% 7);
    return b;
}

const Lab = struct {
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    www: []const u8,
    out: []const u8,
    certificate: runner.Certificate,
    cache: tlsclient.Client.SessionCache,
    storage: [4]tlsclient.Client.ClientSession,

    fn wait(l: *Lab, f: *hq.Fetch, state: anytype) !void {
        const began = Io.Clock.awake.now(l.io);
        while (@backingInt(f.state.load(.acquire)) < @backingInt(@as(@TypeOf(f.state.raw), state))) {
            if (began.durationTo(Io.Clock.awake.now(l.io)).toSeconds() >= patience_s) return error.TooLate;
            try l.io.sleep(.fromMilliseconds(1), .awake);
        }
    }

    fn podman(l: *Lab, argv: *std.ArrayList([]const u8), program: []const u8) !void {
        try argv.appendSlice(l.arena, &.{
            "podman",                                   "run",                                               "--rm",
            "--pull=never",                             "--network=host",                                    "--name",
            container,                                  try l.arena.print("--timeout={d}", .{patience_s}),   "-v",
            try l.arena.print("{s}:/www:ro", .{l.www}), "-v",                                                try l.arena.print("{s}:/out", .{l.out}),
            "--entrypoint",                             try l.arena.print("/usr/local/bin/{s}", .{program}), image,
        });
    }

    var container: []const u8 = "";

    fn ourServer(l: *Lab, c: *const Case) !void {
        const files = try l.arena.alloc(hq.File, c.files.len);
        for (files, c.files) |*f, name| f.* = .{ .name = name, .bytes = try content(l.arena, name) };
        const config: quic.connection.Config = .{};
        var shared: hq.Shared = undefined;
        try shared.init(l.gpa, l.io);
        defer shared.deinit();
        var tally: hq.Tally = .{};
        var apps: [2]hq.Server = undefined;
        for (&apps) |*a| try a.init(l.gpa, l.io, .{
            .files = files,
            .tally = &tally,
            .shared = &shared,
            .certificate = &l.certificate.key,
            .config = &config,
            .update = c.update == .ours,
            .retry = c.retry,
            .chacha20 = c.chacha20,
        });
        var g: quicio.Group(hq.Server) = undefined;
        try g.init(l.gpa, l.io, &apps, .{
            .address = loopback(c.ip6, 0),
            .endpoint = .{ .connection = &config, .server = true, .max_connections = 200, .unix_at_zero = 0 },
        });
        defer g.deinit();
        try g.start();
        var relay: Relay = undefined;
        const relayed = c.lossy or c.moves;
        if (relayed) try relay.start(l.io, g.address(), if (c.lossy) .lossy else .{ .moving = 20 }, 1);
        defer if (relayed) relay.deinit();
        const port = if (relayed) relay.front.address().getPort() else g.address().getPort();

        var said: []const u8 = "";
        switch (c.peer) {
            .quicgo => {
                var argv: std.ArrayList([]const u8) = .empty;
                try argv.appendSlice(l.arena, &.{ go_peer, "-connect", try l.arena.print("{s}:{d}", .{ if (c.ip6) "[::1]" else "127.0.0.1", port }), "-out", l.out });
                try argv.append(l.arena, try l.arena.print("-connections={d}", .{c.connections}));
                if (c.resume_) try argv.append(l.arena, "-resume");
                if (c.early) try argv.append(l.arena, "-early");
                if (c.v2) try argv.append(l.arena, "-v2");
                try argv.appendSlice(l.arena, c.files);
                said = try l.peer(argv.items);
                var lines = std.mem.tokenizeScalar(u8, said, '\n');
                for (0..c.connections) |i| {
                    const again = i != 0;
                    const want = try l.arena.print("resumed {} early {} version {d}", .{ c.resume_ and again, c.early and again, @as(u8, if (c.v2) 2 else 1) });
                    if (!std.mem.eql(u8, lines.next() orelse "", want)) return error.PeerDisagrees;
                }
            },
            // Its client is a program for each connection.
            .ngtcp2 => for (0..c.connections) |i| {
                var argv: std.ArrayList([]const u8) = .empty;
                try l.podman(&argv, "wsslhqclient");
                try argv.appendSlice(l.arena, &.{
                    if (c.ip6) "::1" else "127.0.0.1", try l.arena.print("{d}", .{port}), "--download",                  "/out", "-q",
                    "--no-quic-dump",                  "--no-http-dump",                  "--exit-on-all-streams-close", "-v",   if (c.v2) "0x6b3343cf" else "0x1",
                });
                if (c.resume_) try argv.appendSlice(l.arena, &.{ "--session-file=/out/session", "--tp-file=/out/tp", "--wait-for-ticket" });
                if (c.resume_ and !c.early) try argv.append(l.arena, "--disable-early-data");
                if (c.update == .theirs) try argv.appendSlice(l.arena, &.{ "--key-update=1ms", "--delay-stream=10ms" });
                const names = c.files[i * c.files.len / c.connections .. (i + 1) * c.files.len / c.connections];
                for (names) |name| try argv.append(l.arena, try l.arena.print("https://localhost:{d}/{s}", .{ port, name }));
                said = try l.peer(argv.items);
            },
        }
        for (files) |f| {
            const path = try l.arena.print("{s}/{s}", .{ l.out, f.name });
            const got = Io.Dir.cwd().readFileAlloc(l.io, path, l.arena, .limited(1 << 28)) catch return error.FileMissing;
            if (!std.mem.eql(u8, got, f.bytes)) {
                std.debug.print("     {s}: {d} octets of {d}, equal up to {?d}, moved {d} times; {f}\n{s}\n", .{ f.name, got.len, f.bytes.len, std.mem.findDiff(u8, got, f.bytes), if (relayed) relay.moved else 0, std.json.fmt(g.stats(0), .{}), said });
                return error.FileDiffers;
            }
        }
        g.stop(.{ .grace_ns = 2 * std.time.ns_per_s });
        try g.wait();
        const n: u64 = c.connections;
        const again = n - 1;
        const load = std.builtin.AtomicOrder.acquire;
        if (tally.connections.load(load) != n or tally.requests.load(load) < c.files.len or
            tally.resumed.load(load) != (if (c.resume_) again else 0) or
            tally.early.load(load) != (if (c.early) again else 0) or
            tally.retried.load(load) != (if (c.retry) n else 0) or
            tally.second_version.load(load) != (if (c.v2) n else 0) or
            (c.update != .nobody and tally.updates.load(load) == 0) or
            tally.own_updates.load(load) != (if (c.update == .ours) n else 0))
        {
            std.debug.print("     {any}\n", .{tally});
            return error.WrongFacts;
        }
        if (c.lossy and (relay.lost == 0 or relay.damaged == 0 or relay.swapped == 0)) return error.NetworkTooGood;
        if (c.moves and relay.moved < 2) return error.NetworkTooGood;
    }

    /// Runs a client of theirs to its end.
    fn peer(l: *Lab, argv: []const []const u8) ![]const u8 {
        const r = try std.process.run(l.arena, l.io, .{ .argv = argv, .timeout = .{ .duration = .{ .raw = .fromSeconds(patience_s + 5), .clock = .awake } } });
        if (r.term != .exited or r.term.exited != 0) {
            std.debug.print("     {any}\n{s}{s}\n", .{ r.term, tail(r.stdout), tail(r.stderr) });
            return error.PeerFailed;
        }
        return r.stdout;
    }

    fn ourClient(l: *Lab, c: *const Case) !void {
        for (c.files) |name| try Io.Dir.cwd().writeFile(l.io, .{ .sub_path = try l.arena.print("{s}/{s}", .{ l.www, name }), .data = try content(l.arena, name) });
        const host = if (c.ip6) "::1" else "127.0.0.1";
        var argv: std.ArrayList([]const u8) = .empty;
        var port: u16 = 0;
        switch (c.peer) {
            .quicgo => {
                try argv.appendSlice(l.arena, &.{
                    go_peer, "-listen", if (c.ip6) "[::1]:0" else "127.0.0.1:0", "-www", l.www, "-key", runner.key_file(dir), "-cert", runner.certificate_file(dir),
                });
                if (c.retry) try argv.append(l.arena, "-retry");
                if (c.v2) try argv.append(l.arena, "-v2");
            },
            .ngtcp2 => {
                // It takes a number only: one that was free a moment ago.
                const s: udpio.Socket = try .bind(l.io, loopback(c.ip6, 0), .{});
                port = s.address().getPort();
                s.close(l.io);
                try l.podman(&argv, "wsslhqserver");
                try argv.insertSlice(l.arena, 3, &.{ "-v", try l.arena.print("{s}/keys:/keys:ro", .{try Io.Dir.cwd().realPathFileAlloc(l.io, dir, l.arena)}) });
                try argv.appendSlice(l.arena, &.{ host, try l.arena.print("{d}", .{port}), "/keys/key.pem", "/keys/cert.pem", "-d", "/www", "-q", "--no-quic-dump", "--no-http-dump" });
                if (c.retry) try argv.append(l.arena, "-V");
                if (c.chacha20) try argv.append(l.arena, "--ciphers=TLS_CHACHA20_POLY1305_SHA256");
            },
        }
        var child = try std.process.spawn(l.io, .{ .argv = argv.items, .stdin = .pipe, .stdout = .pipe, .stderr = .ignore });
        defer if (c.peer == .ngtcp2) {
            // Its own end then removes the container.
            if (std.process.run(l.arena, l.io, .{ .argv = &.{ "podman", "kill", container } })) |_| {} else |_| {}
            if (child.wait(l.io)) |_| {} else |_| child.kill(l.io);
        } else child.kill(l.io);
        if (c.peer == .quicgo) {
            var buf: [256]u8 = undefined;
            var from = child.stdout.?.reader(l.io, &buf);
            const line = try from.interface.takeDelimiterExclusive('\n');
            if (!std.mem.startsWith(u8, line, "port ")) return error.PeerFailed;
            port = try std.fmt.parseInt(u16, line["port ".len..], 10);
        }
        // Asked of the kernel, never by binding the port: a try of ours at the moment the server binds makes it end
        // ("Could not bind"), and the client then talks to nobody until its handshake times out.
        if (c.peer == .ngtcp2) for (0..patience_s * 100) |_| {
            if (try isBound(l.io, c.ip6, port)) break;
            try l.io.sleep(.fromMilliseconds(10), .awake);
        } else return error.PeerNeverListened;
        var to = loopback(c.ip6, port);
        var relay: Relay = undefined;
        const relayed = c.lossy or c.late or c.moves;
        if (relayed) {
            try relay.start(l.io, to, if (c.lossy) .lossy else if (c.late) .deaf else .{ .moving = moves(c.peer) }, 2);
            to = relay.front.address();
        }
        defer if (relayed) relay.deinit();

        const config: quic.connection.Config = .{};
        var info_storage: [16 * 1024]u8 = undefined;
        var info: tlsclient.Client.ConnectionInfo = .init(&info_storage);
        const tls: tlsclient.quic.Options = .{
            .host = .{ .explicit = "localhost" },
            .ca = .self_signed,
            .alpn_protocols = &.{hq.alpn},
            .transport_parameters = "",
            .session_cache = if (c.resume_) &l.cache else null,
            .early_data = c.early,
            .connection_info = &info,
            .realtime_now = undefined,
            .entropy = undefined,
        };
        var apps = [_]hq.ClientApp{.{ .gpa = l.gpa }};
        var g: hq.Client = undefined;
        try g.init(l.gpa, l.io, &apps, .{ .address = loopback(c.ip6, 0), .endpoint = .{ .connection = &config, .server = false, .max_connections = 64, .unix_at_zero = 0 } });
        defer g.deinit();
        try g.start();
        for (0..c.connections) |i| {
            const names = c.files[i * c.files.len / c.connections .. (i + 1) * c.files.len / c.connections];
            const got = try l.arena.alloc(std.ArrayList(u8), names.len);
            @memset(got, .empty);
            defer for (got) |*x| x.deinit(l.gpa);
            info = .init(&info_storage);
            var f: hq.Fetch = .{
                .remote = to,
                .tls = &tls,
                .config = &config,
                .version = if (c.v2) .v2 else .v1,
                .names = names,
                .got = got,
                .update = c.update == .ours,
            };
            if (!g.post(0, &f.task)) return error.Unexpected;
            // Until then `f` belongs to the worker.
            errdefer {
                g.stop(.{});
                g.wait() catch {};
            }
            try l.wait(&f, .fetched);
            if (f.state.load(.acquire) != .fetched) {
                std.debug.print("     closed: {?any}, moved {d} times\n", .{ f.closed, if (relayed) relay.moved else 0 });
                return error.Closed;
            }
            // The ticket may still be on its way.
            if (c.resume_) try l.io.sleep(.fromMilliseconds(100), .awake);
            f.leave.store(true, .release);
            f.link.wake();
            try l.wait(&f, .over);
            const again = i != 0;
            for (got, names) |*x, name| if (!std.mem.eql(u8, x.items, try content(l.arena, name))) return error.FileDiffers;
            if (f.resumed != (c.resume_ and again) or f.early != (c.early and again) or f.early_refused or f.retried != c.retry or
                f.negotiated != (if (c.v2) quic.Version.v2 else .v1) or f.own_update != (c.update == .ours) or
                (c.chacha20 and info.cipher_suite != .CHACHA20_POLY1305_SHA256))
            {
                std.debug.print("     resumed {} early {} refused {} retried {} version {t} updates {d} own {} suite {t}\n", .{ f.resumed, f.early, f.early_refused, f.retried, f.negotiated, f.updates, f.own_update, info.cipher_suite });
                return error.WrongFacts;
            }
        }
        if (c.lossy and (relay.lost == 0 or relay.damaged == 0 or relay.swapped == 0)) return error.NetworkTooGood;
        if (c.late and relay.lost < 2) return error.NetworkTooGood;
        if (c.moves and relay.moved < 2) return error.NetworkTooGood;
    }
};

fn tail(b: []const u8) []const u8 {
    return b[b.len -| 2000..];
}

fn loopback(ip6: bool, port: u16) quic.Address {
    return if (ip6) .{ .ip6 = .loopback(port) } else .{ .ip4 = .loopback(port) };
}

/// Has a UDP socket of this machine the port? (The containers share its network.)
fn isBound(io: Io, ip6: bool, port: u16) !bool {
    const file = try Io.Dir.cwd().openFile(io, if (ip6) "/proc/net/udp6" else "/proc/net/udp", .{});
    defer file.close(io);
    var buf: [4096]u8 = undefined;
    var from = file.readerStreaming(io, &buf);
    var end_buf: [5]u8 = undefined;
    const end = std.fmt.bufPrint(&end_buf, ":{X:0>4}", .{port}) catch unreachable;
    while (try from.interface.takeDelimiter('\n')) |line| {
        var columns = std.mem.tokenizeScalar(u8, line, ' ');
        _ = columns.next(); // the slot
        if (std.mem.endsWith(u8, columns.next() orelse continue, end)) return true;
    }
    return false;
}

fn runCase(io: Io, gpa: Allocator, c: *const Case) !void {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const cwd = Io.Dir.cwd();
    // What the last one left.
    try cwd.deleteTree(io, dir ++ "/run");
    try cwd.createDirPath(io, dir ++ "/run/www");
    try cwd.createDirPath(io, dir ++ "/run/out");
    var l: Lab = .{
        .io = io,
        .gpa = gpa,
        .arena = arena,
        .www = try cwd.realPathFileAlloc(io, dir ++ "/run/www", arena),
        .out = try cwd.realPathFileAlloc(io, dir ++ "/run/out", arena),
        .certificate = undefined,
        .cache = undefined,
        .storage = undefined,
    };
    try l.certificate.load(arena, io, dir ++ "/keys/cert.pem", dir ++ "/keys/key.pem");
    l.cache = .init(&l.storage, null);
    defer l.cache.deinit();
    return if (c.ours == .server) l.ourServer(c) else l.ourClient(c);
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len > 1 and std.mem.eql(u8, args[1], "-endpoint")) return runner.main(init);
    var buf: [128]u8 = undefined;
    if (args.len > 1 and std.mem.eql(u8, args[1], "-list")) {
        for (cases) |*c| std.debug.print("{s}\n", .{nameOf(c, &buf)});
        return 0;
    }
    try Io.Dir.cwd().createDirPath(io, dir ++ "/keys");
    const made = try std.process.run(arena, io, .{ .argv = &.{
        "openssl", "req",                        "-x509", "-newkey",       "ec",      "-pkeyopt",                     "ec_paramgen_curve:prime256v1", "-nodes",
        "-days",   "2",                          "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout",                      runner.key_file(dir),
        "-out",    runner.certificate_file(dir),
    } });
    if (made.term != .exited or made.term.exited != 0) {
        std.debug.print("openssl made no certificate: {s}\n", .{made.stderr});
        return 1;
    }
    Lab.container = try arena.print("zl-quicio-{d}", .{std.os.linux.getpid()});
    var failed: usize = 0;
    var ran: usize = 0;
    for (cases) |*c| {
        const name = nameOf(c, &buf);
        if (args.len > 1) for (args[1..]) |x| {
            if (std.mem.eql(u8, x, name) or std.mem.startsWith(u8, name, x)) break;
        } else continue;
        ran += 1;
        const began = Io.Clock.awake.now(io);
        if (runCase(io, init.gpa, c)) |_| {
            std.debug.print("ok   {s} ({d} ms)\n", .{ name, began.durationTo(Io.Clock.awake.now(io)).toMilliseconds() });
        } else |e| {
            std.debug.print("FAIL {s}: {t} ({d} ms)\n", .{ name, e, began.durationTo(Io.Clock.awake.now(io)).toMilliseconds() });
            failed += 1;
        }
    }
    std.debug.print("{d} cases, {d} failed\n", .{ ran, failed });
    return @intFromBool(failed != 0 or ran == 0);
}
