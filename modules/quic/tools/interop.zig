// SPDX-License-Identifier: MIT

//! `quic.Connection` against quic-go v0.60.0 (`tools/quicgo-peer`), over UDP on the loopback address,
//! each side in both roles, and `quic.Endpoint` as its server. Needs Go and quic-go in its module cache:
//!
//!     (cd modules/quic/tools/quicgo-peer && GOPROXY=off go build -o "$OLDPWD/.zig-cache/interop-quic/quicgo-peer" .)
//!     zig build interop-quic -- [case…]
//!
//! Cases named `nat-` and `moves` have a client whose address changes: a NAT of ours in between forgets it, in the
//! handshake too, or the client goes by itself. Those of `ngtcp2-` run its example client from its interop image
//! (`podman pull ghcr.io/ngtcp2/ngtcp2-interop`), which speaks HTTP/0.9, and are left out without it.
//!
//! `zig build interop-quic -- measure 30` counts what no server can cure (`measures`), and never fails for it.
//!
//! Every case moves data both ways, octet for octet of a known pattern, and says what else it must
//! have met: a version, a Retry, a resumption, 0-RTT, a key update from the peer (quic-go makes its
//! first after 100 packets), ours. Exit 1 if one does not.

const std = @import("std");
const quic = @import("quic");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const tlsresume = @import("tlsresume");
const client_certs = tlsserver.test_client_fixtures;
const Io = std.Io;
const net = Io.net;
const Connection = quic.Connection;

const go_peer = ".zig-cache/interop-quic/quicgo-peer";
const ms = std.time.ns_per_ms;

const Case = struct {
    name: []const u8,
    /// Which side ours is.
    side: quic.Side,
    /// quic-go's.
    args: []const []const u8 = &.{},
    version: quic.connection.Version = .v1,
    /// Connections one after the other; the later ones resume.
    connections: u8 = 1,
    early: bool = false,
    requests: u32 = 1,
    up: u32 = 100,
    down: u32 = 100,
    /// We change our key when half has arrived.
    update: bool = false,
    client_cert: bool = false,
    /// Ours is a server behind `quic.Endpoint`, which speaks these and sends every client a Retry.
    endpoint: ?[]const quic.connection.Version = null,
    /// Then without a Retry.
    no_retry: bool = false,
    /// A NAT stands before our server, and forgets the client at some of its datagrams.
    nat: ?Nat = null,
    /// ngtcp2's client instead of quic-go's, with these arguments. It speaks HTTP/0.9.
    ngtcp2: ?[]const []const u8 = null,
    want: Want = .{},

    const Nat = struct {
        /// The first time at this datagram of the client, and then every so many.
        first: u32 = 1,
        every: u32 = std.math.maxInt(u32),
        /// Another host each time, not another port only.
        host: bool = false,
        /// Not before the client has HANDSHAKE_DONE, and counted from there.
        settled: bool = false,
        /// Once, with what the server says first after the client's Finished: HANDSHAKE_DONE goes to the port before.
        done_lost: bool = false,
    };

    fn protocol(case: *const Case) []const u8 {
        return if (case.ngtcp2 != null) "hq-interop" else "interop";
    }

    const Want = struct {
        retry: bool = false,
        early: bool = false,
        /// Key updates at least, whoever began them.
        updates: u64 = 0,
        /// The server speaks another version only.
        mismatch: ?quic.connection.Version = null,
        /// Answers of `quic.Endpoint` that say its versions.
        negotiations: u64 = 0,
        /// The server went to so many new addresses at least, and proved so many.
        followed: u64 = 0,
        validated: u64 = 0,
    };
};

const cases = [_]Case{
    .{ .name = "client", .side = .client, .requests = 5, .up = 20_000, .down = 50_000 },
    .{ .name = "client-bulk", .side = .client, .up = 3_000_000, .down = 3_000_000, .want = .{ .updates = 1 } },
    .{ .name = "client-update", .side = .client, .up = 40_000, .down = 40_000, .update = true, .want = .{ .updates = 1 } },
    .{ .name = "client-hello-retry", .side = .client, .args = &.{"-p256"} },
    .{ .name = "client-retry", .side = .client, .args = &.{"-retry"}, .want = .{ .retry = true } },
    .{ .name = "client-v2", .side = .client, .args = &.{ "-versions", "2,1" }, .version = .v2, .up = 20_000, .down = 20_000 },
    .{ .name = "client-other-version", .side = .client, .args = &.{ "-versions", "2" }, .want = .{ .mismatch = .v2 } },
    .{ .name = "client-certificate", .side = .client, .args = &.{"-client-cert"}, .client_cert = true },
    .{ .name = "client-resume", .side = .client, .connections = 2 },
    .{ .name = "client-early", .side = .client, .args = &.{"-early"}, .connections = 2, .early = true, .up = 3000, .want = .{ .early = true } },
    .{ .name = "server", .side = .server, .args = &.{ "-requests", "5", "-up", "20000", "-down", "50000" }, .requests = 5 },
    .{ .name = "server-bulk", .side = .server, .args = &.{ "-up", "3000000", "-down", "3000000" }, .want = .{ .updates = 1 } },
    .{ .name = "server-hello-retry", .side = .server, .args = &.{"-p256"} },
    .{ .name = "server-v2", .side = .server, .args = &.{ "-versions", "2" }, .version = .v2 },
    .{ .name = "server-early", .side = .server, .args = &.{"-early"}, .connections = 2, .early = true, .want = .{ .early = true } },
    .{ .name = "endpoint", .side = .server, .args = &.{ "-requests", "5", "-up", "20000", "-down", "50000" }, .requests = 5, .endpoint = &.{ .v1, .v2 }, .want = .{ .retry = true } },
    .{ .name = "endpoint-early", .side = .server, .args = &.{"-early"}, .connections = 2, .early = true, .endpoint = &.{ .v1, .v2 }, .want = .{ .retry = true, .early = true } },
    .{ .name = "endpoint-other-version", .side = .server, .args = &.{ "-versions", "2,1" }, .endpoint = &.{.v1}, .want = .{ .retry = true, .negotiations = 1 } },
    // The first datagram of quic-go is one of two with half a ClientHello each, so 2 is in the middle of it.
    .{ .name = "nat-hello", .side = .server, .args = &.{ "-up", "20000", "-down", "50000" }, .endpoint = &.{.v1}, .no_retry = true, .nat = .{ .first = 3 }, .want = .{ .followed = 1, .validated = 1 } },
    .{ .name = "nat-hello-retry", .side = .server, .args = &.{ "-up", "20000", "-down", "50000" }, .endpoint = &.{.v1}, .nat = .{ .first = 5 }, .want = .{ .retry = true, .followed = 1, .validated = 1 } },
    .{ .name = "nat-handshake", .side = .server, .args = &.{ "-up", "20000", "-down", "50000" }, .endpoint = &.{.v1}, .no_retry = true, .nat = .{ .first = 4 }, .want = .{ .followed = 1, .validated = 1 } },
    .{ .name = "nat-handshake-host", .side = .server, .args = &.{ "-up", "20000", "-down", "50000" }, .endpoint = &.{.v1}, .no_retry = true, .nat = .{ .first = 4, .host = true }, .want = .{ .followed = 1, .validated = 1 } },
    // Three times an ACK is little more than a challenge, so this is slow: 3 MB each way take more than 20 s.
    .{ .name = "nat-each", .side = .server, .args = &.{ "-up", "200000", "-down", "200000" }, .endpoint = &.{.v1}, .no_retry = true, .nat = .{ .every = 1, .settled = true }, .want = .{ .followed = 5 } },
    .{ .name = "nat-bulk", .side = .server, .args = &.{ "-up", "3000000", "-down", "3000000" }, .endpoint = &.{.v1}, .no_retry = true, .nat = .{ .first = 100, .every = 300 }, .want = .{ .updates = 1, .followed = 3, .validated = 1 } },
    .{ .name = "nat-bulk-host", .side = .server, .args = &.{ "-up", "3000000", "-down", "3000000" }, .endpoint = &.{.v1}, .no_retry = true, .nat = .{ .first = 100, .every = 300, .host = true }, .want = .{ .updates = 1, .followed = 3, .validated = 1 } },
    .{ .name = "moves", .side = .server, .args = &.{ "-move", "-up", "3000000", "-down", "3000000" }, .endpoint = &.{.v1}, .no_retry = true, .want = .{ .updates = 1, .followed = 1, .validated = 1 } },
    .{ .name = "ngtcp2", .side = .server, .down = 3_000_000, .endpoint = &.{.v1}, .no_retry = true, .ngtcp2 = &.{} },
    .{ .name = "ngtcp2-nat-hello", .side = .server, .down = 300_000, .endpoint = &.{.v1}, .no_retry = true, .ngtcp2 = &.{}, .nat = .{ .first = 2 }, .want = .{ .followed = 1, .validated = 1 } },
    .{ .name = "ngtcp2-nat-handshake", .side = .server, .down = 300_000, .endpoint = &.{.v1}, .no_retry = true, .ngtcp2 = &.{}, .nat = .{ .first = 3 }, .want = .{ .followed = 1, .validated = 1 } },
    .{ .name = "ngtcp2-nat-handshake-host", .side = .server, .down = 300_000, .endpoint = &.{.v1}, .no_retry = true, .ngtcp2 = &.{}, .nat = .{ .first = 3, .host = true }, .want = .{ .followed = 1, .validated = 1 } },
    .{ .name = "ngtcp2-nat-bulk", .side = .server, .down = 3_000_000, .endpoint = &.{.v1}, .no_retry = true, .ngtcp2 = &.{}, .nat = .{ .first = 40, .every = 40, .host = true }, .want = .{ .followed = 2, .validated = 1 } },
    .{ .name = "ngtcp2-rebinds", .side = .server, .down = 30_000_000, .endpoint = &.{.v1}, .no_retry = true, .ngtcp2 = &.{ "--change-local-addr", "10ms", "--nat-rebinding" }, .want = .{ .followed = 1, .validated = 1 } },
    .{ .name = "ngtcp2-moves", .side = .server, .down = 30_000_000, .endpoint = &.{.v1}, .no_retry = true, .ngtcp2 = &.{ "--change-local-addr", "10ms" }, .want = .{ .followed = 1, .validated = 1 } },
};

/// What becomes of a client that cannot tell its server where it is. Counted, and neither right nor wrong: until it has
/// HANDSHAKE_DONE quic-go repeats only Handshake packets, as RFC 9002 §6.2.1 lets it, and a server whose handshake is over has
/// dropped their keys, as RFC 9001 §4.9.2 demands. So it cannot know them for the client's, and must not follow them.
const measures = [_]Case{
    .{ .name = "nat-each-from-the-start", .side = .server, .args = &.{ "-up", "200000", "-down", "200000" }, .endpoint = &.{.v1}, .no_retry = true, .nat = .{ .first = 3, .every = 1 } },
    .{ .name = "nat-done-lost", .side = .server, .args = &.{ "-up", "100", "-down", "100" }, .endpoint = &.{.v1}, .no_retry = true, .nat = .{ .done_lost = true } },
};

const image = "ghcr.io/ngtcp2/ngtcp2-interop";

/// Between a client and our server: what the client sends comes from an address of this, which changes.
const Middle = struct {
    /// The datagrams of the first moments, for whoever asks why a case failed.
    log: std.ArrayList(u8) = .empty,
    began: ?Io.Timestamp = null,
    io: Io,
    nat: Case.Nat,
    front: net.Socket,
    back: net.Socket,
    server: net.IpAddress,
    client: ?net.IpAddress = null,
    seen: u32 = 0,
    host: u8 = 1,
    /// The client has HANDSHAKE_DONE.
    settled: std.atomic.Value(bool) = .init(false),
    /// It has sent a Handshake packet.
    finished: bool = false,
    moved: bool = false,
    /// `done_lost`: the socket of the address before. It hears what the server still sends there, and nobody else does.
    old: ?net.Socket = null,
    stop: std.atomic.Value(bool) = .init(false),
    failed: ?anyerror = null,

    fn note(m: *Middle, who: []const u8, bytes: []const u8) void {
        if (m.log.items.len > 4 << 20) return;
        const now: Io.Timestamp = .now(m.io, .awake);
        const from = m.began orelse now;
        m.began = from;
        m.log.print(std.heap.smp_allocator, "{d:>8} us {s} {d:>4}:", .{ @divTrunc(from.durationTo(now).nanoseconds, 1000), who, bytes.len }) catch return;
        var w: quic.packet.Walker = .init(@constCast(bytes), .{ .short_dcid_len = 0, .grease_bit = true });
        while (w.next()) |p| m.log.print(std.heap.smp_allocator, " {t}", .{p}) catch return;
        m.log.append(std.heap.smp_allocator, '\n') catch return;
    }

    fn run(m: *Middle) void {
        m.work() catch |e| {
            m.failed = e;
        };
    }

    fn work(m: *Middle) !void {
        var buf: [2048]u8 = undefined;
        while (!m.stop.load(.acquire)) {
            // A negative descriptor is one that `poll` leaves out.
            const old = if (m.old) |*o| o.handle else -1;
            var fds: [3]std.posix.pollfd = undefined;
            for (&fds, [_]std.posix.fd_t{ m.front.handle, m.back.handle, old }) |*f, fd| f.* = .{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 };
            _ = try std.posix.poll(&fds, 20);
            if (fds[2].revents != 0) m.note("server to the old port", (try m.old.?.receive(m.io, &buf)).data);
            if (fds[1].revents != 0) {
                const d = try m.back.receive(m.io, &buf);
                m.note("server", d.data);
                if (m.nat.done_lost and m.finished and !m.moved and d.data.len != 0 and d.data[0] & 0x80 == 0) {
                    m.moved = true;
                    try m.forget();
                    continue;
                }
                if (m.client) |*to| try m.front.send(m.io, to, d.data);
            }
            if (fds[0].revents == 0) continue;
            const d = try m.front.receive(m.io, &buf);
            m.client = d.from;
            m.note("client", d.data);
            if (!m.finished) {
                var w: quic.packet.Walker = .init(d.data, .{ .short_dcid_len = 0, .grease_bit = true });
                while (w.next()) |p| m.finished = m.finished or p == .handshake;
            }
            m.seen += @intFromBool(!m.nat.settled or m.settled.load(.acquire));
            if (!m.nat.done_lost and m.seen >= m.nat.first and (m.seen - m.nat.first) % m.nat.every == 0) try m.forget();
            try m.back.send(m.io, &m.server, d.data);
        }
    }

    /// What is on its way to the old address arrives nowhere.
    fn forget(m: *Middle) !void {
        if (m.nat.host) m.host = m.host % 100 + 1;
        const next: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, m.host }, .port = 0 } };
        if (m.nat.done_lost) m.old = m.back else m.back.close(m.io);
        m.back = try next.bind(m.io, .{ .mode = .dgram });
        if (m.log.items.len != 0) m.log.print(std.heap.smp_allocator, "             from port {d}\n", .{m.back.address.getPort()}) catch {};
    }
};

fn pattern(i: u64) u8 {
    return @intCast(i % 251);
}

const Clock = struct {
    io: Io,

    fn now(ctx: ?*anyopaque) i64 {
        const c: *Clock = @ptrCast(@alignCast(ctx.?));
        return Io.Clock.real.now(c.io).toMilliseconds();
    }
};

/// One stream: what was read and what is still to be written, a number and a pattern.
const Exchange = struct {
    id: quic.StreamId,
    head: [8]u8 = undefined,
    read: u64 = 0,
    fin: bool = false,
    /// Octets to write, the number included at a client.
    total: u64 = 0,
    written: u64 = 0,
    finished: bool = false,
    /// HTTP/0.9: `GET /<number>`, and the pattern alone.
    line: ?[32]u8 = null,

    fn write(x: *Exchange, c: *Connection) !void {
        if (x.finished) return;
        const head: u64 = if (c.side == .client) 8 else 0;
        while (x.written < x.total) {
            var buf: [4000]u8 = undefined;
            const n = @min(buf.len, x.total - x.written);
            for (buf[0..n], x.written..) |*b, i| b.* = if (i < head) x.head[i] else pattern(i - head);
            const w = c.write(x.id, buf[0..n]) catch |e| switch (e) {
                // The limits are not known yet, or were taken back with 0-RTT.
                error.UnknownStream => return,
                else => return e,
            };
            if (w == 0) return;
            x.written += w;
        }
        if (x.total == 0) return;
        try c.finish(x.id);
        x.finished = true;
    }

    fn take(x: *Exchange, c: *Connection) !void {
        if (x.line) |*line| {
            while (!x.fin) {
                const r = c.peek(x.id) catch return;
                if (r.bytes.len == 0 and !r.fin) return;
                if (x.read + r.bytes.len > line.len) return error.LongRequest;
                @memcpy(line[@intCast(x.read)..][0..r.bytes.len], r.bytes);
                x.read += r.bytes.len;
                x.fin = r.fin;
                c.consume(x.id, r.bytes.len);
            }
            const text = std.mem.trimEnd(u8, line[0..@intCast(x.read)], "\r\n");
            if (!std.mem.startsWith(u8, text, "GET /")) return error.WrongRequest;
            x.total = try std.fmt.parseInt(u64, text["GET /".len..], 10);
            return;
        }
        const head: u64 = if (c.side == .server) 8 else 0;
        while (!x.fin) {
            const r = c.peek(x.id) catch return;
            if (r.bytes.len == 0 and !r.fin) return;
            for (r.bytes, x.read..) |b, i| {
                if (i < head) x.head[i] = b else if (b != pattern(i - head)) return error.WrongOctet;
            }
            x.read += r.bytes.len;
            x.fin = r.fin;
            c.consume(x.id, r.bytes.len);
        }
        if (c.side == .server and x.total == 0) {
            if (x.read < 8) return error.ShortRequest;
            x.total = std.mem.readInt(u64, &x.head, .big);
        }
    }
};

const One = struct {
    /// `own`, or one of the endpoint's.
    c: *Connection,
    own: Connection = undefined,
    peer: net.IpAddress,
    exchanges: [8]Exchange = undefined,
    n: usize = 0,
    connected: bool = false,
    early: bool = false,
    closed: ?quic.connection.Closed = null,

    fn find(o: *One, id: quic.StreamId) ?*Exchange {
        for (o.exchanges[0..o.n]) |*x| if (x.id == id) return x;
        return null;
    }

    fn open(o: *One, case: *const Case) !void {
        while (o.n < case.requests) {
            const id = o.c.openStream(.bidi) catch |e| return if (e == error.StreamLimit) {} else e;
            o.exchanges[o.n] = .{ .id = id, .total = 8 + @as(u64, case.up) };
            std.mem.writeInt(u64, &o.exchanges[o.n].head, case.down, .big);
            o.n += 1;
        }
    }

    fn step(o: *One, case: *const Case) !void {
        while (o.c.notice()) |n| switch (n) {
            .connected => |x| {
                o.connected = true;
                o.early = x.early;
                if (!std.mem.eql(u8, x.alpn, case.protocol())) return error.WrongProtocol;
            },
            else => {},
        };
        while (o.c.event()) |e| switch (e) {
            .early_data_rejected => o.n = 0,
            .stream_opened => |dir| while (try o.c.acceptStream(dir)) |id| {
                if (o.n == o.exchanges.len) return error.TooManyStreams;
                o.exchanges[o.n] = .{ .id = id, .line = if (case.ngtcp2 != null) @splat(0) else null };
                o.n += 1;
            },
            .readable => |id| if (o.find(id)) |x| try x.take(o.c),
            .closed => |why| o.closed = why,
            .stream_reset, .stop_sending => return error.Aborted,
            else => {},
        };
        if (case.side == .client and !o.c.isOver()) try o.open(case);
        for (o.exchanges[0..o.n]) |*x| if (!o.c.isOver()) try x.write(o.c);
        if (case.update and o.c.stats.key_updates == 0 and o.n != 0 and o.exchanges[0].read > case.down / 2) o.c.updateKeys();
    }

    fn complete(o: *const One, case: *const Case) bool {
        if (o.n < case.requests) return false;
        for (o.exchanges[0..o.n]) |*x| if (!x.fin or !x.finished) return false;
        return o.c.state == .confirmed;
    }
};

const Runner = struct {
    io: Io,
    gpa: std.mem.Allocator,
    socket: net.Socket,
    pool: quic.pool.Pool,
    config: quic.connection.Config,
    server_tls: tlsserver.Config,
    client_tls: tlsclient.quic.Options,
    entropy: [tlsclient.Client.Options.entropy_len]u8 = undefined,
    start: Io.Timestamp,
    endpoint: ?*quic.Endpoint = null,

    fn now(r: *const Runner) quic.Instant {
        return @intCast(1 + r.start.durationTo(Io.Clock.awake.now(r.io)).nanoseconds);
    }

    fn make(r: *Runner, o: *One, case: *const Case, first: ?*const quic.packet.Long, peer: net.IpAddress) !void {
        var random: [48]u8 = undefined;
        try r.io.randomSecure(&random);
        try r.io.randomSecure(&r.entropy);
        r.client_tls.realtime_now = Io.Clock.real.now(r.io);
        o.* = .{ .c = &o.own, .peer = peer };
        try o.own.init(.{
            .now = r.now(),
            .config = &r.config,
            .tls = if (first == null) .{ .client = &r.client_tls } else .{ .server = &r.server_tls },
            .pool = &r.pool,
            .seed = random[0..32],
            .version = case.version,
            .local = r.socket.address,
            .remote = peer,
            .local_cid = try .init(random[32..40]),
            .remote_cid = if (first) |f| try .init(f.scid) else .{},
            .original_dcid = try .init(if (first) |f| f.dcid else random[40..48]),
        });
    }

    /// What came goes through the endpoint. Its connections stay until its `deinit`, for `judge`.
    fn arrived(r: *Runner, e: *quic.Endpoint, all: []One, n: *usize, m: *const net.IncomingMessage) !void {
        var batch: quic.endpoint.Batch = .{ .local = r.socket.address, .remote = m.from, .bytes = m.data };
        var reply: [quic.endpoint.max_reply]u8 = undefined;
        while (e.receive(r.now(), &batch, &reply)) |outcome| switch (outcome) {
            .reply => |t| try r.socket.send(r.io, &m.from, reply[0..t.len]),
            .incoming => |id| {
                if (n.* == all.len) return error.TooManyConnections;
                const h = try e.accept(r.now(), id, .{ .tls = &r.server_tls });
                all[n.*] = .{ .c = e.get(h).?, .peer = m.from };
                n.* += 1;
            },
            .other_worker => return error.Stranger,
        };
    }

    fn send(r: *Runner, o: *One) !void {
        var buf: [16 * 1200]u8 = undefined;
        while (o.c.transmit(r.now(), &buf, 16)) |t| {
            var at: usize = 0;
            while (at < t.len) : (at += t.segment_size) try r.socket.send(r.io, &t.remote, buf[at..@min(t.len, at + t.segment_size)]);
        }
        // An endpoint gives its connections their IDs itself.
        if (r.endpoint == null) while (o.c.cidRequest()) |q| switch (q) {
            .wanted => |n| for (0..n) |_| {
                var random: [24]u8 = undefined;
                try r.io.randomSecure(&random);
                try o.c.addLocalCid(&try .init(random[0..8]), random[8..24]);
            },
            .retired => {},
        };
    }

    /// One wait for a datagram or a timer, and what follows.
    fn turn(r: *Runner, all: []One, n: *usize, case: *const Case) !void {
        if (r.endpoint) |e| {
            while (e.next(r.now())) |h| {
                const c = e.get(h).?;
                const o = for (all[0..n.*]) |*o| {
                    if (o.c == c) break o;
                } else return error.Stranger;
                try o.step(case);
                try r.send(o);
                e.rearm(h, null);
            }
        } else for (all[0..n.*]) |*o| {
            try r.send(o);
            try o.step(case);
            try r.send(o);
        }
        var until = r.now() + 50 * ms;
        if (r.endpoint) |e| {
            until = @min(until, e.nextTimeout() orelse until);
        } else for (all[0..n.*]) |*o| if (o.c.nextTimeout()) |t| {
            until = @min(until, t);
        };
        var buf: [2048]u8 = undefined;
        const left = until -| r.now();
        if (r.socket.receiveTimeout(r.io, &buf, .{ .duration = .{ .raw = .fromNanoseconds(@intCast(left)), .clock = .awake } })) |m| {
            if (r.endpoint) |e| return r.arrived(e, all, n, &m);
            const o = for (all[0..n.*]) |*o| {
                if (o.peer.eql(&m.from)) break o;
            } else new: {
                if (case.side == .client) return error.Stranger;
                const p = quic.packet.parse(m.data, .{ .short_dcid_len = 8 }) catch return;
                if (p != .initial or n.* == all.len) return;
                try r.make(&all[n.*], case, &p.initial, m.from);
                n.* += 1;
                break :new &all[n.* - 1];
            };
            o.c.receive(r.now(), .{ .local = r.socket.address, .remote = o.peer, .bytes = m.data });
        } else |e| if (e != error.Timeout) return e;
        if (r.endpoint == null) for (all[0..n.*]) |*o| if (o.c.nextTimeout()) |t| {
            if (t <= r.now()) o.c.handleTimeout(r.now());
        };
    }
};

fn runCase(io: Io, gpa: std.mem.Allocator, case: *const Case) !void {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const chain = [_][]const u8{&tlsserver.test_fixtures.ed25519_cert};
    const key: std.crypto.sign.Ed25519.SecretKey = try .fromBytes(tlsserver.test_fixtures.ed25519_secret);
    const certificate: tlsserver.CertifiedKey = .{ .chain = &chain, .key = .{ .ed25519 = &key } };
    var secure: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
    try io.randomSecure(&secure);
    var csprng: std.Random.DefaultCsprng = .init(secure);
    var storage: [4]tlsclient.Client.ClientSession = undefined;
    var cache: tlsclient.Client.SessionCache = .init(&storage, null);
    defer cache.deinit();
    var stamp: Clock = .{ .io = io };
    var ring: tlsresume.stek.DefaultRing = .init();
    const now_ms = Clock.now(&stamp);
    ring.rotate(1, secure[0..32], @divTrunc(now_ms, 1000));
    var stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing) = .{ .ring = &ring };
    const tickets: tlsserver.Tickets = .{ .ticketer = stek.ticketer(), .clock = .{ .ctx = &stamp, .now_ms = Clock.now } };
    var strikes: tlsresume.replay.StrikeRegister = .init(gpa, 64, 3600 * 1000);
    defer strikes.deinit();
    const early: tlsserver.server.EarlyData = .{ .max_size = 0xffffffff, .replay = tlsserver.server.strikeRegisterGuard(&strikes) };
    const client_chain = [_][]const u8{&client_certs.p256_cert};
    const client_key: tlsclient.Client.ClientAuth.PrivateKey = .{ .ecdsa_secp256r1_sha256 = client_certs.p256_scalar };
    const any: net.IpAddress = .{ .ip4 = .loopback(0) };
    var r: Runner = .{
        .io = io,
        .gpa = gpa,
        .socket = try any.bind(io, .{ .mode = .dgram }),
        .pool = .init(gpa, .{}),
        .config = .{},
        .server_tls = undefined,
        .client_tls = undefined,
        .start = Io.Clock.awake.now(io),
    };
    defer r.pool.deinit();
    defer r.socket.close(io);
    const quic_mode: tlsserver.server.Quic = .{ .transport_parameters = "", .accept_early = r.config.acceptEarly() };
    r.server_tls = .{
        .certificate = .{ .fixed = &certificate },
        .alpn_protocols = &.{case.protocol()},
        .random = csprng.random(),
        .quic = &quic_mode,
        .tickets = if (case.connections > 1) &tickets else null,
        .early_data = if (case.early) &early else null,
    };
    r.client_tls = .{
        .host = .{ .explicit = "localhost" },
        .ca = .self_signed,
        .alpn_protocols = &.{"interop"},
        .transport_parameters = "",
        .realtime_now = undefined,
        .entropy = &r.entropy,
        .session_cache = if (case.connections > 1) &cache else null,
        .early_data = case.early,
        .client_auth = if (case.client_cert) .{ .certificate_chain = &client_chain, .key = &client_key } else null,
    };

    // Every client: a limit of no handshakes. 0-RTT has its room all the same.
    const endpoint_config: quic.endpoint.Config = .{
        .connection = &r.config,
        .server = true,
        .versions = case.endpoint orelse &.{.v1},
        .max_connections = 8,
        .retry_from = .{ .handshakes = if (case.no_retry) 100 else 0, .octets = 32 << 20 },
        .unix_at_zero = @divTrunc(now_ms, 1000),
    };
    var endpoint: quic.Endpoint = undefined;
    if (case.endpoint != null) {
        try endpoint.init(gpa, &endpoint_config, secure[0..32]);
        r.endpoint = &endpoint;
    }
    defer if (r.endpoint) |e| e.deinit();

    var middle: Middle = undefined;
    var between: ?std.Thread = null;
    var done_copies: usize = 0;
    if (case.nat) |nat| {
        middle = .{ .io = io, .nat = nat, .front = try any.bind(io, .{ .mode = .dgram }), .back = try any.bind(io, .{ .mode = .dgram }), .server = r.socket.address };
        between = try .spawn(.{}, Middle.run, .{&middle});
    }
    defer if (between) |t| {
        middle.stop.store(true, .release);
        t.join();
        middle.front.close(io);
        middle.back.close(io);
        if (middle.old) |*o| o.close(io);
        if (case.nat.?.done_lost) std.debug.print("{s}     HANDSHAKE_DONE in {d} packets at once that were not acknowledged\n", .{ middle.log.items, done_copies });
        if (middle.failed) |e| std.debug.print("     the NAT: {t}\n", .{e});
        middle.log.deinit(std.heap.smp_allocator);
    };
    const port_there = if (case.nat != null) middle.front.address.getPort() else r.socket.address.getPort();

    var argv: std.ArrayList([]const u8) = .empty;
    if (case.ngtcp2) |more| {
        const port = try arena.print("{d}", .{port_there});
        const url = try arena.print("https://localhost:{d}/{d}", .{ port_there, case.down });
        // What it got is counted and compared where it is: the pattern, as long as it was asked for.
        const script = "wsslhqclient -q --exit-on-all-streams-close --download /tmp \"$@\" >&2 && wc -c < /tmp/" ++
            "$(basename \"$(for x; do :; done; echo \"$x\")\") && sha256sum < /tmp/$(basename \"$(for x; do :; done; echo \"$x\")\")";
        try argv.appendSlice(arena, &.{ "podman", "run", "--rm", "--timeout", "30", "--network", "host", "--entrypoint", "bash", image, "-c", script, "client" });
        try argv.appendSlice(arena, more);
        try argv.appendSlice(arena, &.{ "127.0.0.1", port, url });
    } else {
        try argv.append(arena, go_peer);
        if (case.side == .client) try argv.append(arena, "-server") else try argv.appendSlice(arena, &.{ "-client", try arena.print("127.0.0.1:{d}", .{port_there}) });
        try argv.appendSlice(arena, case.args);
    }
    var child = try std.process.spawn(io, .{ .argv = argv.items, .stdin = .pipe, .stdout = .pipe, .stderr = .inherit });
    defer child.kill(io);
    var out_buf: [16 * 1024]u8 = undefined;
    var from = child.stdout.?.reader(io, &out_buf);

    const all = try arena.alloc(One, 4);
    var n: usize = 0;
    defer if (r.endpoint == null) for (all[0..n]) |*o| o.c.deinit();
    errdefer if (between != null and !case.nat.?.done_lost) {
        const log = middle.log.items;
        if (log.len <= 6000) std.debug.print("{s}", .{log}) else std.debug.print("{s}\n     …\n{s}", .{ log[0..1500], log[log.len - 4500 ..] });
    };
    errdefer for (all[0..n]) |*o| {
        const p = &o.c.recovery.current;
        std.debug.print("     {t}, {any}, {}\n     round trip {d} us, probes {d}, in flight {d} of {d}, {}\n", .{ o.c.state, o.closed, o.c.stats, p.rtt.smoothed / 1000, o.c.recovery.probe_count, p.in_flight, p.congestion.window(), o.c.path });
    };
    const deadline = r.now() + 20 * std.time.ns_per_s;
    if (case.side == .client) {
        const line = try from.interface.takeDelimiterExclusive('\n');
        from.interface.toss(1);
        const port = try std.fmt.parseInt(u16, line["port ".len..], 10);
        const peer: net.IpAddress = .{ .ip4 = .loopback(port) };
        while (n < case.connections) {
            const o = &all[n];
            try r.make(o, case, null, peer);
            n += 1;
            var close_at: ?quic.Instant = null;
            var one: usize = 1;
            while (!o.c.finished()) {
                if (r.now() > deadline) return error.TooLate;
                try r.turn(all[n - 1 ..][0..1], &one, case);
                // Tickets and the last ACKs still come.
                if (close_at == null and o.complete(case)) close_at = r.now() + 100 * ms;
                if (close_at) |t| if (t <= r.now()) o.c.close(7, "enough");
            }
            try o.step(case);
        }
    } else while (n < case.connections or !all[n - 1].c.finished()) {
        if (r.now() > deadline) return error.TooLate;
        try r.turn(all, &n, case);
        if (n != 0) {
            var copies: usize = 0;
            for (all[n - 1].c.own_rows.items) |*x| copies += @intFromBool(x.handshake_done);
            done_copies = @max(done_copies, copies);
        }
        if (between != null and n != 0 and hasDone(all[n - 1].c)) middle.settled.store(true, .release);
    }

    child.stdin.?.close(io);
    child.stdin = null;
    const said = try from.interface.allocRemaining(arena, .limited(1 << 16));
    errdefer std.debug.print("{s}", .{said});
    try judge(case, all[0..n], said);
    if (r.endpoint) |e| {
        const st = e.stats();
        if (st.accepted != case.connections or st.retries < (if (case.no_retry) 0 else case.connections) or st.negotiations < case.want.negotiations) {
            std.debug.print("     {}\n", .{st});
            return error.WrongStats;
        }
    }
    const last = &all[n - 1].c.stats;
    if (last.paths_followed < case.want.followed or last.paths_validated < case.want.validated or last.paths_failed != 0) {
        std.debug.print("     {}\n", .{last.*});
        return error.WrongPaths;
    }
    std.debug.print("ok   {s}: {d} connections, last: {d} packets sent, {d} received, {d} lost, {d} key updates; {d} addresses followed, {d} proved, datagrams of {d}\n", .{
        case.name, n, last.packets_sent, last.packets_received, last.packets_lost, last.key_updates, last.paths_followed, last.paths_validated, all[n - 1].c.max_datagram,
    });
}

/// Has the client acknowledged HANDSHAKE_DONE?
fn hasDone(c: *const Connection) bool {
    if (c.state != .confirmed or c.handshake_done_owed) return false;
    // What was sent and not acknowledged yet. A row that is free again has nothing set.
    for (c.own_rows.items) |*x| if (x.handshake_done) return false;
    return true;
}

/// The same loss between quic-go's client and its own server. True: the client got what it asked for.
fn foreign(io: Io, gpa: std.mem.Allocator, nat: Case.Nat) !bool {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var server = try std.process.spawn(io, .{ .argv = &.{ go_peer, "-server" }, .stdin = .pipe, .stdout = .pipe, .stderr = .inherit });
    defer server.kill(io);
    var buf: [1024]u8 = undefined;
    var from = server.stdout.?.reader(io, &buf);
    const port = try std.fmt.parseInt(u16, (try from.interface.takeDelimiterExclusive('\n'))["port ".len..], 10);
    const any: net.IpAddress = .{ .ip4 = .loopback(0) };
    var middle: Middle = .{ .io = io, .nat = nat, .front = try any.bind(io, .{ .mode = .dgram }), .back = try any.bind(io, .{ .mode = .dgram }), .server = .{ .ip4 = .loopback(port) } };
    const between: std.Thread = try .spawn(.{}, Middle.run, .{&middle});
    defer {
        middle.stop.store(true, .release);
        between.join();
        middle.front.close(io);
        middle.back.close(io);
        if (middle.old) |*o| o.close(io);
        std.debug.print("{s}", .{middle.log.items});
        middle.log.deinit(std.heap.smp_allocator);
    }
    const got = try std.process.run(arena, io, .{ .argv = &.{ go_peer, "-client", try arena.print("127.0.0.1:{d}", .{middle.front.address.getPort()}), "-up", "100", "-down", "100" } });
    if (!middle.moved) return error.NothingWasLost;
    std.debug.print("{s}", .{got.stdout});
    return std.mem.endsWith(u8, got.stdout, "ok\n");
}

fn measure(io: Io, gpa: std.mem.Allocator, times: usize, only: ?[]const u8) !void {
    for (&measures) |*case| {
        if (only) |name| if (!std.mem.eql(u8, name, case.name)) continue;
        var ended: usize = 0;
        for (0..times) |i| {
            std.debug.print("{s}, {d} of {d}\n", .{ case.name, i + 1, times });
            if (runCase(io, gpa, case)) |_| ended += 1 else |e| {
                std.debug.print("     ended with {t}\n", .{e});
                switch (e) {
                    // Everything arrived, though an address was given up on the way.
                    error.WrongPaths => ended += 1,
                    error.WrongClose, error.TooLate => {},
                    else => return e,
                }
            }
        }
        std.debug.print("measured {s}: {d} of {d} transfers came to their end\n", .{ case.name, ended, times });
    }
    var ended: usize = 0;
    for (0..times) |i| {
        std.debug.print("quic-go at both ends, {d} of {d}\n", .{ i + 1, times });
        ended += @intFromBool(try foreign(io, gpa, .{ .done_lost = true }));
    }
    std.debug.print("measured nat-done-lost, quic-go at both ends: {d} of {d} transfers came to their end\n", .{ ended, times });
}

/// What both sides say about the connections.
fn judge(case: *const Case, all: []const One, said: []const u8) !void {
    if (case.want.mismatch) |v| {
        const why = all[0].closed orelse return error.NotClosed;
        return if (why == .version_mismatch and why.version_mismatch == v) {} else error.WrongClose;
    }
    for (all, 0..) |*o, i| {
        const why = o.closed orelse return error.NotClosed;
        const close = switch (why) {
            .local => |x| x,
            .peer => |x| x,
            else => return error.WrongClose,
        };
        if (case.ngtcp2 != null) {
            if (why != .peer or close.code != 0) return error.WrongClose;
        } else if (close.space != .application or close.code != 7 or !std.mem.eql(u8, close.reason, "enough")) return error.WrongClose;
        if (o.n != case.requests) return error.StreamsMissing;
        for (o.exchanges[0..o.n]) |*x| {
            if (!x.fin or !x.finished) return error.Incomplete;
            if (case.side == .client and x.read != case.down) return error.Incomplete;
        }
        // A short piece of a stream that comes before what it follows is a glitch, and legal: quic-go
        // had one in 5 of 87 runs of `client`. More than a few would mean we mistake a good peer.
        // So is an answer to a challenge of an address that is forgotten by then.
        if (o.c.stats.dropped_refused != 0 or o.c.stats.glitches > 8 + o.c.stats.paths_followed) {
            std.debug.print("     {}\n", .{o.c.stats});
            return error.Suspicious;
        }
        if (case.want.early and i != 0 and !o.early) return error.NoEarlyData;
        if (o.c.stats.key_updates < case.want.updates) return error.NoKeyUpdate;
        if (case.want.retry != (o.c.retry_scid != null)) return error.NoRetry;
    }
    if (case.ngtcp2 != null) return judgeFile(case, said);
    // Its lines, one for each connection.
    var lines = std.mem.tokenizeScalar(u8, said, '\n');
    for (0..case.connections) |i| {
        const line = lines.next() orelse return error.PeerSaysNothing;
        const want = try std.fmt.allocPrint(std.heap.page_allocator, "version {d} resumed {} early {} certificates {d}", .{
            @as(u8, if (case.version == .v2) 2 else 1), i != 0, case.want.early and i != 0, @intFromBool(case.client_cert or case.side == .server),
        });
        defer std.heap.page_allocator.free(want);
        if (!std.mem.startsWith(u8, line, want)) return error.PeerDisagrees;
        if (case.side == .client and !std.mem.endsWith(u8, line, "closed 7 enough")) return error.PeerDisagrees;
    }
    if (case.side == .server and !std.mem.eql(u8, lines.next() orelse "", "ok")) return error.PeerFailed;
}

/// The size of the file the client wrote, and its SHA-256.
fn judgeFile(case: *const Case, said: []const u8) !void {
    var h: std.crypto.hash.sha2.Sha256 = .init(.{});
    for (0..case.down) |i| h.update(&.{pattern(i)});
    var sum: [32]u8 = undefined;
    h.final(&sum);
    var lines = std.mem.tokenizeAny(u8, said, "\n ");
    if (try std.fmt.parseInt(u64, lines.next() orelse return error.PeerSaysNothing, 10) != case.down) return error.PeerDisagrees;
    if (!std.mem.eql(u8, lines.next() orelse return error.PeerSaysNothing, &std.fmt.bytesToHex(sum, .lower))) return error.PeerDisagrees;
}

fn haveImage(io: Io, gpa: std.mem.Allocator) bool {
    const got = std.process.run(gpa, io, .{ .argv = &.{ "podman", "image", "exists", image } }) catch return false;
    gpa.free(got.stdout);
    gpa.free(got.stderr);
    return got.term == .exited and got.term.exited == 0;
}

pub fn main(init: std.process.Init) !u8 {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var failed: usize = 0;
    var ran: usize = 0;
    if (args.len >= 3 and std.mem.eql(u8, args[1], "measure")) {
        try measure(init.io, init.gpa, try std.fmt.parseInt(usize, args[2], 10), if (args.len > 3) args[3] else null);
        return 0;
    }
    const ngtcp2 = haveImage(init.io, init.gpa);
    for (&cases) |*case| {
        if (args.len > 1) for (args[1..]) |name| {
            if (std.mem.eql(u8, name, case.name)) break;
        } else continue;
        if (case.ngtcp2 != null and !ngtcp2) {
            std.debug.print("left out: {s}, no image {s}\n", .{ case.name, image });
            continue;
        }
        ran += 1;
        runCase(init.io, init.gpa, case) catch |e| {
            std.debug.print("FAIL {s}: {t}\n", .{ case.name, e });
            failed += 1;
        };
    }
    std.debug.print("{d} cases, {d} failed\n", .{ ran, failed });
    return @intFromBool(failed != 0 or ran == 0);
}
