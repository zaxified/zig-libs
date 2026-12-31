// SPDX-License-Identifier: MIT

//! DNS over QUIC (RFC 9250) against a loopback server: the collection's own `quic.Endpoint` and `tlsserver`, with
//! the published P-256 test key vector (a self-signed CA certificate, SAN `localhost`). Strict tests give that
//! certificate as `Options.tls_anchors` with `tls_system_roots` off, so chain and name are verified without a
//! system CA store. The server here and the client under test share `quic`; the foreign peer is `tools/doq_peer`
//! (quic-go).

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const netaddr = @import("netaddr");
const http = @import("http");
const Resolver = @import("Resolver.zig");
const message = @import("message.zig");

const enabled = Resolver.doq_enabled;
const quic = if (enabled) @import("quic") else void;
const tlsserver = if (enabled) @import("tlsserver") else void;
const tlsresume = if (enabled) @import("tlsresume") else void;
const doq = if (enabled) @import("doq.zig") else void;
const net = std.Io.net;
const Clock = std.Io.Clock;

const loopback_servers = [_]netaddr.Ip{.{ .v4 = .{ 127, 0, 0, 1 } }};
/// An A record for the question's name: 192.0.2.1, TTL 60.
const a_record = "\xc0\x0c" ++ "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" ++ "\xc0\x00\x02\x01";

/// A DoQ server on a thread, for as many connections as come until `stop`.
const Stub = struct {
    io: std.Io,
    sock: net.Socket,
    /// The certificate and key it serves (borrowed from the rig).
    ck: tlsserver.CertifiedKey,
    mode: Mode = .answer,
    alpn: []const u8 = "doq",
    /// The Message ID of `Mode.nonzero_id`, and the application code of `Mode.close`.
    reply_id: u16 = 0x1234,
    close_code: u62 = 0x4,
    /// What the server sends leaves from this socket instead: another port than the one the client asked.
    alt: ?net.Socket = null,
    /// Of its connections; the client's is the smaller of the two.
    idle_ms: u32 = 30_000,
    /// Session tickets after every handshake, and whether they allow 0-RTT.
    tickets: bool = false,
    early: bool = false,
    /// 0-RTT is refused from now on, whatever a ticket allows.
    refuse_early: std.atomic.Value(bool) = .init(false),
    /// No ticket is given from now on.
    no_tickets: std.atomic.Value(bool) = .init(false),
    stop: std.atomic.Value(bool) = .init(false),
    /// Handshakes completed.
    conns: std.atomic.Value(u32) = .init(0),
    /// Of them, those made with a ticket, and those whose 0-RTT data was taken.
    resumed: std.atomic.Value(u32) = .init(0),
    took_early: std.atomic.Value(u32) = .init(0),
    /// Queries that were read out of 0-RTT packets.
    early_queries: std.atomic.Value(u32) = .init(0),
    /// Queries that came whole: the length, its octets, the end of the stream.
    queries: std.atomic.Value(u32) = .init(0),
    /// Of them, those whose Message ID was not 0.
    with_id: std.atomic.Value(u32) = .init(0),
    /// Length of the last query's message.
    last_len: std.atomic.Value(u32) = .init(0),
    /// The application code of the client's last CONNECTION_CLOSE, of its last STOP_SENDING and of its last
    /// RESET_STREAM, each plus one; 0: none came.
    closed_with: std.atomic.Value(u64) = .init(0),
    stopped_with: std.atomic.Value(u64) = .init(0),
    reset_with: std.atomic.Value(u64) = .init(0),
    /// Datagrams the endpoint answered by itself: for a connection it does not know, a stateless reset.
    unknown: std.atomic.Value(u32) = .init(0),
    /// Connections dropped without a word (`Mode.forget`).
    forgotten: std.atomic.Value(u64) = .init(0),
    /// Datagrams its connections sent, counted before they leave.
    sent: std.atomic.Value(u64) = .init(0),
    /// Read when the thread has ended (`Rig.expectServerSound`).
    failed: ?anyerror = null,

    const Mode = enum {
        /// The A record for an A question, nothing for another one; then the end of the stream.
        answer,
        /// As `answer`, without the end of the stream.
        no_fin,
        /// As `answer`, one octet and then three at a time, each in a packet of its own.
        dribble,
        /// A reply of `large_len` octets.
        large,
        /// A length of 200, ten octets, the end of the stream.
        short_frame,
        /// As `short_frame`, with the end of the stream in a packet of its own, later.
        short_then_fin,
        /// One octet, the end of the stream.
        one_octet,
        /// A length of 0, the end of the stream.
        zero_length,
        /// A length of 12, then the whole answer.
        long_frame,
        /// The answer under Message ID `reply_id`.
        nonzero_id,
        /// RESET_STREAM with DOQ_EXCESSIVE_LOAD.
        reset,
        /// As `answer` for the first query, as `reset` for every later one.
        reset_later,
        /// CONNECTION_CLOSE with the application code `close_code` (DOQ_EXCESSIVE_LOAD).
        close,
        /// No reply at all.
        silent,
        /// As `answer`, and the connection is then forgotten without a word, as after a restart.
        forget,
        /// As `answer`, and a tenth of a second later the connection is closed with `close_code`.
        bye,
        /// A stream window of `stall_window` octets that never grows: the query is not read, so it cannot come whole.
        stall,
        /// The client may open no stream.
        no_streams,
        /// As `answer`, with an OPT record that carries an edns-tcp-keepalive option (RFC 7828).
        keepalive,
        /// As `stall`, and the stream is answered with STOP_SENDING.
        stop_sending,
    };

    /// `tlsserver.Clock` and `tlsserver.server.ReplayGuard` over a stub.
    fn nowMs(ctx: ?*anyopaque) i64 {
        const st: *Stub = @ptrCast(@alignCast(ctx.?));
        return @intCast(@divFloor(Clock.real.now(st.io).nanoseconds, std.time.ns_per_ms));
    }

    fn admitEarly(ctx: ?*anyopaque, _: []const u8, _: i64) bool {
        const st: *Stub = @ptrCast(@alignCast(ctx.?));
        return !st.refuse_early.load(.acquire);
    }

    const stall_window = 16;

    const large_len = 40_000;

    const Pending = struct { h: quic.endpoint.Handle, id: quic.StreamId, len: usize = 0, buf: [1024]u8 = undefined };
    /// A reply on its way, some octets a turn.
    const Drip = struct { h: quic.endpoint.Handle, id: quic.StreamId, len: usize, at: usize = 0, buf: [600]u8 = undefined };

    const Loop = struct {
        st: *Stub,
        e: *quic.Endpoint,
        pending: std.ArrayList(Pending) = .empty,
        drip: ?Drip = null,
        forget: ?struct { h: quic.endpoint.Handle, at: quic.Instant } = null,
        /// A connection to close then.
        bye: ?struct { h: quic.endpoint.Handle, at: quic.Instant } = null,
        /// A stream to end then.
        late_fin: ?struct { h: quic.endpoint.Handle, id: quic.StreamId, at: quic.Instant } = null,
        now: quic.Instant = 0,
    };

    fn send(st: *Stub, to: *const net.IpAddress, bytes: []const u8) !void {
        try (st.alt orelse st.sock).send(st.io, to, bytes);
    }

    fn run(st: *Stub) void {
        st.serve() catch |err| {
            st.failed = err;
        };
    }

    fn serve(st: *Stub) !void {
        const gpa = testing.allocator;
        const io = st.io;
        var prng = std.Random.DefaultPrng.init(0xd09);
        const conn_config: quic.connection.Config = .{
            .max_datagram = 1200,
            .idle_timeout_ms = st.idle_ms,
            .streams = switch (st.mode) {
                .stall, .stop_sending => .{ .stream_data_bidi_remote = stall_window },
                .no_streams => .{ .max_streams_bidi = 0 },
                else => .{},
            },
        };
        const quic_mode: tlsserver.server.Quic = .{ .transport_parameters = "", .accept_early = conn_config.acceptEarly() };
        const alpns = [_][]const u8{st.alpn};
        var ring: tlsresume.stek.DefaultRing = .init();
        ring.rotate(1, &@as([32]u8, @splat(0x33)), @divFloor(nowMs(st), 1000));
        const stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing) = .{ .ring = &ring };
        var tickets: tlsserver.Tickets = .{ .ticketer = stek.ticketer(), .clock = .{ .ctx = st, .now_ms = nowMs } };
        const early: tlsserver.server.EarlyData = .{ .max_size = 0xffffffff, .replay = .{ .ctx = st, .admit = admitEarly } };
        const tls: tlsserver.Config = .{
            .certificate = .{ .fixed = &st.ck },
            .alpn_protocols = &alpns,
            .random = prng.random(),
            .quic = &quic_mode,
            .tickets = if (st.tickets) &tickets else null,
            .early_data = if (st.early) &early else null,
        };
        const config: quic.endpoint.Config = .{ .connection = &conn_config, .server = true, .max_connections = 8, .unix_at_zero = 1_797_984_000 };
        const seed: [32]u8 = @splat(7);
        var e: quic.Endpoint = undefined;
        try e.init(gpa, &config, &seed);
        defer e.deinit();
        var loop: Loop = .{ .st = st, .e = &e };
        defer loop.pending.deinit(gpa);

        const began = Clock.Timestamp.now(io, .awake);
        const in = try gpa.alloc(u8, 2048);
        defer gpa.free(in);
        const out = try gpa.alloc(u8, 8 * 1200);
        defer gpa.free(out);
        while (!st.stop.load(.acquire)) {
            loop.now = instant(io, began);
            // A lifetime of 0 issues no tickets.
            if (st.no_tickets.load(.acquire)) tickets.lifetime_s = 0;
            const step = 5 * std.time.ns_per_ms;
            const wait: u64 = if (e.nextTimeout()) |t| @min(t -| loop.now, step) else step;
            const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromNanoseconds(wait), .clock = .awake } };
            if (st.sock.receiveTimeout(io, in, timeout)) |incoming| {
                loop.now = instant(io, began);
                if (!incoming.flags.trunc) {
                    var batch: quic.endpoint.Batch = .{ .local = st.sock.address, .remote = incoming.from, .bytes = incoming.data };
                    var reply: [quic.endpoint.max_reply]u8 = undefined;
                    while (e.receive(loop.now, &batch, &reply)) |outcome| switch (outcome) {
                        .incoming => |id| _ = e.accept(loop.now, id, .{ .tls = &tls }) catch |err| switch (err) {
                            error.Junk, error.Gone => {},
                            error.TooMany => e.ignore(id),
                            error.OutOfMemory, error.InvalidConfig => return err,
                        },
                        .reply => |t| {
                            _ = st.unknown.fetchAdd(1, .release);
                            try st.send(&t.remote, reply[0..t.len]);
                        },
                        .other_worker => unreachable,
                    };
                }
            } else |err| switch (err) {
                error.Timeout => loop.now = instant(io, began),
                else => return err,
            }

            if (loop.forget) |f| if (loop.now >= f.at) {
                e.release(f.h);
                loop.forget = null;
                _ = st.forgotten.fetchAdd(1, .release);
            };
            if (loop.bye) |f| if (loop.now >= f.at) {
                if (e.get(f.h)) |c| {
                    c.close(st.close_code, "");
                    e.wake(f.h);
                }
                loop.bye = null;
            };
            if (loop.late_fin) |f| if (loop.now >= f.at) {
                if (e.get(f.h)) |c| {
                    try c.finish(f.id);
                    e.wake(f.h);
                }
                loop.late_fin = null;
            };
            if (loop.drip) |*d| if (e.get(d.h)) |c| {
                const n = @min(d.len - d.at, @as(usize, if (d.at == 0) 1 else 3));
                _ = try c.write(d.id, d.buf[d.at..][0..n]);
                d.at += n;
                if (d.at == d.len) {
                    try c.finish(d.id);
                    loop.drip = null;
                }
                e.wake(d.h);
            };
            while (e.next(loop.now)) |h| {
                const c = e.get(h).?;
                try turn(&loop, c, h);
                if (c.transmit(loop.now, out, 8)) |t| {
                    const size: usize = @max(t.segment_size, 1);
                    var at: usize = 0;
                    while (at < t.len) : (at += size) {
                        _ = st.sent.fetchAdd(1, .release);
                        try st.send(&t.remote, out[at..@min(t.len, at + size)]);
                    }
                    e.wake(h);
                }
                e.rearm(h, null);
                if (c.finished()) e.release(h);
            }
        }
    }

    fn instant(io: std.Io, began: Clock.Timestamp) quic.Instant {
        return @intCast(@max(began.durationTo(Clock.Timestamp.now(io, .awake)).raw.nanoseconds, 0));
    }
};

fn turn(loop: *Stub.Loop, c: *quic.Connection, h: quic.endpoint.Handle) !void {
    const st = loop.st;
    while (c.notice()) |n| switch (n) {
        .connected => |x| {
            _ = st.conns.fetchAdd(1, .release);
            if (x.resumed) _ = st.resumed.fetchAdd(1, .release);
            if (x.early) _ = st.took_early.fetchAdd(1, .release);
        },
        else => {},
    };
    while (c.event()) |ev| switch (ev) {
        .stream_opened => |dir| while (try c.acceptStream(dir)) |id| {
            if (st.mode == .stall) continue;
            if (st.mode == .stop_sending) {
                c.stopSending(id, doq.code.excessive_load);
                continue;
            }
            try loop.pending.append(testing.allocator, .{ .h = h, .id = id });
            try read(loop, c, h, id);
        },
        .readable => |id| try read(loop, c, h, id),
        .stream_reset => |r| st.reset_with.store(@as(u64, r.code) + 1, .release),
        .stop_sending => |r| st.stopped_with.store(@as(u64, r.code) + 1, .release),
        .closed => |why| switch (why) {
            .peer => |x| if (x.space == .application) st.closed_with.store(@as(u64, x.code) + 1, .release),
            else => {},
        },
        else => {},
    };
}

fn read(loop: *Stub.Loop, c: *quic.Connection, h: quic.endpoint.Handle, id: quic.StreamId) !void {
    const i = for (loop.pending.items, 0..) |*p, i| {
        if (p.h == h and p.id == id) break i;
    } else return;
    const p = &loop.pending.items[i];
    while (true) {
        const r = c.peek(id) catch return;
        if (r.bytes.len == 0 and !r.fin) return;
        // Read while the client's Finished is still to come: it came in 0-RTT packets.
        if (c.earlyData() and p.len == 0) _ = loop.st.early_queries.fetchAdd(1, .release);
        if (p.len + r.bytes.len > p.buf.len) return error.QueryTooLong;
        @memcpy(p.buf[p.len..][0..r.bytes.len], r.bytes);
        p.len += r.bytes.len;
        c.consume(id, r.bytes.len);
        if (r.fin) break;
    }
    const whole = loop.pending.swapRemove(i);
    try answer(loop, c, h, id, whole.buf[0..whole.len]);
}

fn answer(loop: *Stub.Loop, c: *quic.Connection, h: quic.endpoint.Handle, id: quic.StreamId, framed: []const u8) !void {
    const st = loop.st;
    // RFC 9250 section 4.3.3: what a server holds a client to.
    if (framed.len < 2 + message.header_len or std.mem.readInt(u16, framed[0..2], .big) != framed.len - 2)
        return c.close(doq.code.protocol_error, "");
    const q = framed[2..];
    if (std.mem.readInt(u16, q[0..2], .big) != 0) _ = st.with_id.fetchAdd(1, .release);
    st.last_len.store(@intCast(q.len), .release);
    _ = st.queries.fetchAdd(1, .release);

    // The question: labels up to the root, type and class.
    var end: usize = message.header_len;
    while (q[end] != 0) end += 1 + @as(usize, q[end]);
    end += 5;
    const is_a = std.mem.readInt(u16, q[end - 4 ..][0..2], .big) == 1;
    var out: [2 + 512]u8 = undefined;
    var w: std.Io.Writer = .fixed(out[2..]);
    try w.writeInt(u16, if (st.mode == .nonzero_id) st.reply_id else 0, .big);
    try w.writeInt(u16, 0x8180, .big);
    try w.writeInt(u16, 1, .big);
    try w.writeInt(u16, @intFromBool(is_a), .big);
    try w.writeInt(u32, 0, .big);
    try w.writeAll(q[message.header_len..end]);
    if (is_a) try w.writeAll(a_record);
    if (st.mode == .keepalive) {
        // The root name, OPT, a payload size of 1232, no flags; one option: code 11, a timeout of two octets.
        try w.writeAll("\x00\x00\x29\x04\xd0\x00\x00\x00\x00" ++ "\x00\x06" ++ "\x00\x0b\x00\x02\x00\x64");
        out[2 + 11] = 1;
    }
    const len = w.buffered().len;
    std.mem.writeInt(u16, out[0..2], @intCast(len), .big);
    const reply = out[0 .. 2 + len];

    const mode: Stub.Mode = switch (st.mode) {
        .reset_later => if (st.queries.load(.acquire) == 1) .answer else .reset,
        else => |m| m,
    };
    switch (mode) {
        .answer, .nonzero_id, .forget, .bye, .keepalive => {
            _ = try c.write(id, reply);
            try c.finish(id);
            // Late enough for the client to have its reply, and for what it says behind it.
            if (st.mode == .forget) loop.forget = .{ .h = h, .at = loop.now + 100 * std.time.ns_per_ms };
            if (st.mode == .bye) loop.bye = .{ .h = h, .at = loop.now + 100 * std.time.ns_per_ms };
        },
        .no_fin => _ = try c.write(id, reply),
        .dribble => {
            loop.drip = .{ .h = h, .id = id, .len = reply.len };
            @memcpy(loop.drip.?.buf[0..reply.len], reply);
        },
        .large => {
            const big = try testing.allocator.alloc(u8, 2 + Stub.large_len);
            defer testing.allocator.free(big);
            @memset(big, 0);
            std.mem.writeInt(u16, big[0..2], Stub.large_len, .big);
            // The header, with no record announced; what follows it is nobody's.
            @memcpy(big[2..][0..4], reply[2..6]);
            for (big[2 + message.header_len ..], 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);
            if (try c.write(id, big) != big.len) return error.ShortWrite;
            try c.finish(id);
        },
        .short_frame, .short_then_fin => {
            var short: [12]u8 = @splat(0xab);
            std.mem.writeInt(u16, short[0..2], 200, .big);
            _ = try c.write(id, &short);
            if (mode == .short_frame) try c.finish(id) else loop.late_fin = .{ .h = h, .id = id, .at = loop.now + 30 * std.time.ns_per_ms };
        },
        .one_octet => {
            _ = try c.write(id, "\x00");
            try c.finish(id);
        },
        .zero_length => {
            _ = try c.write(id, "\x00\x00");
            try c.finish(id);
        },
        .long_frame => {
            std.mem.writeInt(u16, out[0..2], message.header_len, .big);
            _ = try c.write(id, reply);
            try c.finish(id);
        },
        .reset => c.reset(id, doq.code.excessive_load),
        .close => c.close(st.close_code, ""),
        .silent => {},
        // No query comes whole.
        .stall, .no_streams, .stop_sending => unreachable,
        // Resolved above.
        .reset_later => unreachable,
    }
}

/// A Resolver at a `Stub`'s port, with the stub's certificate trusted. The plain port is a bound but silent UDP
/// socket, so a test can prove that nothing went out as plain DNS.
const Rig = struct {
    pair: tlsserver.keys.CertKeyPair,
    stub: Stub,
    plain: net.Socket,
    r: Resolver,
    fut: ?std.Io.Future(void) = null,
    /// `Options.tls_anchors`: the stub's certificate.
    anchor: [1][]const u8 = undefined,

    const Setup = struct {
        mode: Stub.Mode = .answer,
        name: ?[]const u8 = "localhost",
        verify: http.Client.TlsOptions.Verify = .strict,
        trusted: bool = true,
        reuse: bool = false,
        timeout_ms: u32 = 5000,
        /// The server answers from another port than the one it is asked at.
        other_port: bool = false,
        /// The server gives tickets, and takes 0-RTT with them; the client keeps them, and sends its query early.
        tickets: bool = false,
        server_early: bool = false,
        resumption: bool = false,
        early_data: bool = false,
        /// An idle connection has a task of the Resolver's.
        drive: bool = false,
    };

    fn init(rig: *Rig, io: std.Io, s: Setup) !void {
        const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
        var pair: tlsserver.keys.CertKeyPair = undefined;
        try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, kv.cert_pem, kv.key_pem);
        errdefer pair.deinit(testing.allocator);
        const loopback: net.IpAddress = .{ .ip4 = .loopback(0) };
        const sock = loopback.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        errdefer sock.close(io);
        const plain = loopback.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        rig.* = .{
            .pair = pair,
            .stub = .{ .io = io, .sock = sock, .ck = undefined, .mode = s.mode, .tickets = s.tickets, .early = s.server_early },
            .plain = plain,
            .r = Resolver.init(io, testing.allocator, .{
                .servers = &loopback_servers,
                .port = plain.address.ip4.port,
                .doq_port = sock.address.ip4.port,
                .transport = .quic,
                .tls_server_name = s.name,
                .dot_tls = .{ .verify = s.verify },
                .dot_reuse = s.reuse,
                .doq_resumption = s.resumption,
                .doq_early_data = s.early_data,
                .doq_drive = s.drive,
                // The system store stays out, trusted or not.
                .tls_system_roots = false,
                .timeout_ms = s.timeout_ms,
                .attempts = 1,
                .use_hosts = false,
                .use_search = false,
            }),
        };
        rig.stub.ck = rig.pair.certifiedKey();
        if (s.other_port) rig.stub.alt = loopback.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        rig.anchor = .{rig.pair.chain[0]};
        if (s.trusted) rig.r.options.tls_anchors = &rig.anchor;
    }

    fn start(rig: *Rig, io: std.Io) !void {
        rig.fut = try io.concurrent(Stub.run, .{&rig.stub});
    }

    fn deinit(rig: *Rig, io: std.Io) void {
        rig.r.deinit();
        rig.stub.stop.store(true, .release);
        if (rig.fut) |*f| f.await(io);
        rig.pair.deinit(testing.allocator);
        rig.plain.close(io);
        rig.stub.sock.close(io);
        if (rig.stub.alt) |a| a.close(io);
    }

    /// Ends the server's thread, which until then has ended by itself only with an error: a test's last look.
    fn expectServerSound(rig: *Rig, io: std.Io) !void {
        rig.stub.stop.store(true, .release);
        if (rig.fut) |*f| f.await(io);
        rig.fut = null;
        if (rig.stub.failed) |err| return err;
    }

    /// Nothing may have arrived on the plain UDP port.
    fn expectNoPlainDns(rig: *Rig, io: std.Io) !void {
        var buf: [512]u8 = undefined;
        const t: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(100), .clock = .awake } };
        try testing.expectError(error.Timeout, rig.plain.receiveTimeout(io, &buf, t.toDeadline(io)));
    }
};

/// Waits until the server has seen it: what a client sends last, it does not wait an answer for.
fn expectSoon(io: std.Io, value: anytype, want: u64) !void {
    for (0..400) |_| {
        if (value.load(.acquire) == want) return;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try testing.expectEqual(want, @as(u64, value.load(.acquire)));
}

fn elapsedMs(io: std.Io, since: Clock.Timestamp) i64 {
    return since.durationTo(Clock.Timestamp.now(io, .awake)).raw.toMilliseconds();
}

test "DoQ: a query over transport .quic is answered through a verified connection, under Message ID 0" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{});
    defer rig.deinit(io);
    try rig.start(io);

    var msg = try rig.r.query("example.com", .a);
    defer msg.deinit();
    try testing.expectEqual(@as(usize, 1), msg.answers.len);
    try testing.expectEqual(@as(u32, 1), rig.stub.conns.load(.acquire));
    try testing.expectEqual(@as(u32, 1), rig.stub.queries.load(.acquire));
    try testing.expectEqual(@as(u32, 0), rig.stub.with_id.load(.acquire));
    // Without `dot_reuse` the connection is closed, and the server is told so with DOQ_NO_ERROR.
    try expectSoon(io, &rig.stub.closed_with, doq.code.no_error + 1);
    try rig.expectNoPlainDns(io);
    try rig.expectServerSound(io);
}

test "DoQ: insecure_no_verify and no tls_server_name still completes, with a certificate nobody trusts" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .name = null, .verify = .insecure_no_verify, .trusted = false });
    defer rig.deinit(io);
    try rig.start(io);

    var msg = try rig.r.query("example.com", .a);
    defer msg.deinit();
    try testing.expectEqual(@as(usize, 1), msg.answers.len);
    try rig.expectNoPlainDns(io);
}

test "DoQ: a certificate for another name, an untrusted one and a server without ALPN doq are TlsFailed, and nothing is asked in plain" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const Case = struct { name: ?[]const u8 = "localhost", trusted: bool = true, alpn: []const u8 = "doq" };
    // The third: no name given, so the certificate has to carry the address, and it does not.
    for ([_]Case{ .{ .name = "other.example" }, .{ .trusted = false }, .{ .name = null }, .{ .alpn = "h3" } }) |case| {
        var rig: Rig = undefined;
        try rig.init(io, .{ .name = case.name, .trusted = case.trusted });
        defer rig.deinit(io);
        rig.stub.alpn = case.alpn;
        try rig.start(io);

        try testing.expectError(error.TlsFailed, rig.r.query("example.com", .a));
        try testing.expectEqual(@as(u32, 0), rig.stub.queries.load(.acquire));
        try rig.expectNoPlainDns(io);
        try rig.expectServerSound(io);
    }
}

test "DoQ: a reply that comes a few octets a packet, one without the end of its stream and one of 40 000 octets are taken whole" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    for ([_]Stub.Mode{ .dribble, .no_fin }) |mode| {
        var rig: Rig = undefined;
        try rig.init(io, .{ .mode = mode });
        defer rig.deinit(io);
        try rig.start(io);
        var msg = try rig.r.query("example.com", .a);
        defer msg.deinit();
        try testing.expectEqual(@as(usize, 1), msg.answers.len);
        try rig.expectServerSound(io);
    }

    var rig: Rig = undefined;
    try rig.init(io, .{ .mode = .large });
    defer rig.deinit(io);
    try rig.start(io);
    var packet: [64]u8 = undefined;
    const q = try message.encodeQuery(&packet, "example.com", .a, .{ .id = 0xbeef });
    const raw = try rig.r.exchange(loopback_servers[0], q);
    defer testing.allocator.free(raw);
    try testing.expectEqual(@as(usize, Stub.large_len), raw.len);
    // The caller's Message ID is on the reply, and was not on the wire.
    try testing.expectEqual(@as(u16, 0xbeef), std.mem.readInt(u16, raw[0..2], .big));
    try testing.expectEqual(@as(u32, 0), rig.stub.with_id.load(.acquire));
    for (raw[message.header_len..], 0..) |b, i| try testing.expectEqual(@as(u8, @truncate(i *% 31 +% 7)), b);
    try rig.expectServerSound(io);
}

test "DoQ: a reply shorter or longer than its length, or under another Message ID, is MalformedResponse and closes with DOQ_PROTOCOL_ERROR" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const Case = struct { mode: Stub.Mode, id: u16 = 0 };
    for ([_]Case{
        .{ .mode = .short_frame },
        // The end of the stream alone, after octets that were not enough.
        .{ .mode = .short_then_fin },
        // Not even a length; a length that leaves no room for a Message ID.
        .{ .mode = .one_octet },
        .{ .mode = .zero_length },
        .{ .mode = .long_frame },
        // Either octet of the ID.
        .{ .mode = .nonzero_id, .id = 0x1234 },
        .{ .mode = .nonzero_id, .id = 0x0100 },
        .{ .mode = .nonzero_id, .id = 0x0001 },
    }) |case| {
        var rig: Rig = undefined;
        try rig.init(io, .{ .mode = case.mode });
        defer rig.deinit(io);
        rig.stub.reply_id = case.id;
        try rig.start(io);
        try testing.expectError(error.MalformedResponse, rig.r.query("example.com", .a));
        try expectSoon(io, &rig.stub.closed_with, doq.code.protocol_error + 1);
        try rig.expectNoPlainDns(io);
        try rig.expectServerSound(io);
    }
}

test "DoQ: a server that resets the stream or closes the connection is NetworkFailed" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const Case = struct { mode: Stub.Mode, code: u62 = doq.code.excessive_load };
    // The third: an application code in the range where a transport code would be an alert of TLS.
    for ([_]Case{ .{ .mode = .reset }, .{ .mode = .close }, .{ .mode = .close, .code = 0x100 } }) |case| {
        var rig: Rig = undefined;
        try rig.init(io, .{ .mode = case.mode });
        defer rig.deinit(io);
        rig.stub.close_code = case.code;
        try rig.start(io);
        try testing.expectError(error.NetworkFailed, rig.r.query("example.com", .a));
        try testing.expectEqual(@as(u32, 1), rig.stub.queries.load(.acquire));
        try rig.expectNoPlainDns(io);
        try rig.expectServerSound(io);
    }
}

test "DoQ: a server that never replies costs the attempt's time, and the query is cancelled with DOQ_REQUEST_CANCELLED" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .mode = .silent, .timeout_ms = 300 });
    defer rig.deinit(io);
    try rig.start(io);
    const t0 = Clock.Timestamp.now(io, .awake);
    try testing.expectError(error.Timeout, rig.r.query("example.com", .a));
    const took = elapsedMs(io, t0);
    try testing.expect(took >= 250 and took < 3000);
    try testing.expectEqual(@as(u32, 1), rig.stub.queries.load(.acquire));
    try expectSoon(io, &rig.stub.stopped_with, doq.code.request_cancelled + 1);
    try expectSoon(io, &rig.stub.closed_with, doq.code.no_error + 1);
    try rig.expectServerSound(io);
}

test "DoQ: a connection that idles out under a query is Timeout, long before the attempt's deadline" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // The second: no deadline at all, so QUIC's own timers are the only bound. The third: the query has not left
    // yet, it waits for a stream the server never grants.
    const Case = struct { mode: Stub.Mode = .silent, timeout_ms: u32, queries: u32 = 1 };
    for ([_]Case{ .{ .timeout_ms = 5000 }, .{ .timeout_ms = 0 }, .{ .mode = .no_streams, .timeout_ms = 5000, .queries = 0 } }) |case| {
        var rig: Rig = undefined;
        try rig.init(io, .{ .mode = case.mode, .timeout_ms = case.timeout_ms });
        defer rig.deinit(io);
        rig.stub.idle_ms = 150;
        try rig.start(io);
        const t0 = Clock.Timestamp.now(io, .awake);
        try testing.expectError(error.Timeout, rig.r.query("example.com", .a));
        try testing.expect(elapsedMs(io, t0) < 3000);
        try testing.expectEqual(case.queries, rig.stub.queries.load(.acquire));
        try rig.expectServerSound(io);
    }

    // A connection of one's own that idled out before its first query: the query finds that out before it sends
    // anything, and says which end it was.
    var rig: Rig = undefined;
    try rig.init(io, .{});
    defer rig.deinit(io);
    rig.stub.idle_ms = 150;
    try rig.start(io);
    const c = try doq.Conn.connect(testing.allocator, io, .{
        .remote = .{ .ip4 = .loopback(rig.stub.sock.address.ip4.port) },
        .name = "localhost",
        .ca = .{ .bundle = .{ .gpa = testing.allocator, .io = io, .lock = &rig.r.dot_ca.lock, .bundle = &rig.r.dot_ca.bundle } },
        .anchors = &rig.anchor,
    }, null);
    defer c.close();
    try io.sleep(.fromMilliseconds(400), .awake);
    var packet: [64]u8 = undefined;
    const q = try message.encodeQuery(&packet, "example.com", .a, .{ .id = 0x55 });
    try testing.expectError(error.Timeout, c.roundTrip(testing.allocator, q, null));
    try testing.expectEqual(@as(u32, 0), rig.stub.queries.load(.acquire));
    try rig.expectServerSound(io);
}

test "DoQ: a server that grants no stream costs the attempt's time, and answers from another port are nobody's" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    {
        var rig: Rig = undefined;
        try rig.init(io, .{ .mode = .no_streams, .timeout_ms = 300 });
        defer rig.deinit(io);
        try rig.start(io);
        const t0 = Clock.Timestamp.now(io, .awake);
        // The query waits for a stream until its deadline; it is not an error of the network.
        try testing.expectError(error.Timeout, rig.r.query("example.com", .a));
        try testing.expect(elapsedMs(io, t0) >= 250);
        try testing.expectEqual(@as(u32, 1), rig.stub.conns.load(.acquire));
        try testing.expectEqual(@as(u32, 0), rig.stub.queries.load(.acquire));
        try rig.expectServerSound(io);
    }
    {
        var rig: Rig = undefined;
        try rig.init(io, .{ .timeout_ms = 300, .other_port = true });
        defer rig.deinit(io);
        try rig.start(io);
        // The handshake's answers come from an address that was not asked: they are dropped, not taken for the
        // server's.
        try testing.expectError(error.Timeout, rig.r.query("example.com", .a));
        try testing.expectEqual(@as(u32, 0), rig.stub.queries.load(.acquire));
        try rig.expectServerSound(io);
    }
}

test "DoQ: a port where nobody answers the handshake costs the attempt's time, not QUIC's ten seconds" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .timeout_ms = 300 });
    defer rig.deinit(io);
    // The server's socket is bound and never read.
    const t0 = Clock.Timestamp.now(io, .awake);
    try testing.expectError(error.Timeout, rig.r.query("example.com", .a));
    const took = elapsedMs(io, t0);
    try testing.expect(took >= 250 and took < 3000);
    try rig.expectNoPlainDns(io);
}

test "DoQ: dot_reuse sends three queries over one connection, each on a stream of its own" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .reuse = true });
    defer rig.deinit(io);
    try rig.start(io);
    for (0..3) |_| {
        var msg = try rig.r.query("example.com", .a);
        defer msg.deinit();
        try testing.expectEqual(@as(usize, 1), msg.answers.len);
    }
    try testing.expectEqual(@as(u32, 1), rig.stub.conns.load(.acquire));
    try testing.expectEqual(@as(u32, 3), rig.stub.queries.load(.acquire));
    try testing.expectEqual(@as(u64, 0), rig.stub.closed_with.load(.acquire));
    try rig.expectServerSound(io);
}

test "DoQ: a kept connection whose idle time has passed is replaced before the next query" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    // A reply without the end of its stream: the client says STOP_SENDING and returns, and what the server says to
    // that (and repeats, as nobody acknowledges it) waits in the client's socket until the next query. Handed to
    // the connection then, it must not make one alive whose idle time has passed.
    try rig.init(io, .{ .mode = .no_fin, .reuse = true });
    defer rig.deinit(io);
    rig.stub.idle_ms = 150;
    try rig.start(io);
    for (0..2) |i| {
        if (i == 1) try io.sleep(.fromMilliseconds(400), .awake);
        var msg = try rig.r.query("example.com", .a);
        defer msg.deinit();
        try testing.expectEqual(@as(usize, 1), msg.answers.len);
    }
    try testing.expectEqual(@as(u32, 2), rig.stub.conns.load(.acquire));
    try testing.expectEqual(@as(u32, 2), rig.stub.queries.load(.acquire));
    // Nothing was sent on the old connection: the server had no datagram to answer with a stateless reset.
    try testing.expectEqual(@as(u32, 0), rig.stub.unknown.load(.acquire));
    try rig.expectServerSound(io);
}

test "DoQ: a kept connection acknowledges the reply as it is put away: the server repeats nothing" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .mode = .answer, .reuse = true });
    defer rig.deinit(io);
    try rig.start(io);
    // The second reply is the one packet since the client's last acknowledgement: the case in which QUIC lets the
    // acknowledgement wait (the first comes behind the handshake's last packets and is acknowledged with them).
    for (0..2) |_| {
        var msg = try rig.r.query("example.com", .a);
        defer msg.deinit();
        try testing.expectEqual(@as(usize, 1), msg.answers.len);
    }
    // Nobody drives the kept connection now. An acknowledgement that waited for its delay would never leave, and
    // the server would send the reply's packet again and again, each time after twice as long (the first time
    // some 30 ms after the reply, on a loopback path). What was on its way has a tenth of a second.
    try io.sleep(.fromMilliseconds(100), .awake);
    const sent = rig.stub.sent.load(.acquire);
    try io.sleep(.fromMilliseconds(600), .awake);
    try testing.expectEqual(sent, rig.stub.sent.load(.acquire));
    try testing.expectEqual(@as(u32, 1), rig.stub.conns.load(.acquire));
    try rig.expectServerSound(io);
}

test "DoQ: a kept connection the server no longer knows is replaced, and the query asked once more" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .mode = .forget, .reuse = true });
    defer rig.deinit(io);
    try rig.start(io);
    for (0..2) |i| {
        // The server has forgotten the first connection, long before the idle time of either side.
        if (i == 1) try expectSoon(io, &rig.stub.forgotten, 1);
        var msg = try rig.r.query("example.com", .a);
        defer msg.deinit();
        try testing.expectEqual(@as(usize, 1), msg.answers.len);
    }
    try testing.expectEqual(@as(u32, 2), rig.stub.conns.load(.acquire));
    try testing.expectEqual(@as(u32, 2), rig.stub.queries.load(.acquire));
    // The second query went out on the old connection first, and the server said that it does not know it.
    try testing.expect(rig.stub.unknown.load(.acquire) >= 1);
    try rig.expectServerSound(io);
}

test "DoQ: a kept connection is to one server: a query for another closes it and makes its own" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .reuse = true });
    defer rig.deinit(io);
    try rig.start(io);
    var msg = try rig.r.query("example.com", .a);
    msg.deinit();
    try testing.expectEqual(@as(u64, 0), rig.stub.closed_with.load(.acquire));

    // Nobody listens at this one: an answer could only come over the connection kept to the other.
    rig.r.options.servers = &.{.{ .v4 = .{ 127, 0, 0, 2 } }};
    rig.r.options.timeout_ms = 300;
    try testing.expectError(error.Timeout, rig.r.query("example.com", .a));
    try expectSoon(io, &rig.stub.closed_with, doq.code.no_error + 1);
    try testing.expectEqual(@as(u32, 1), rig.stub.queries.load(.acquire));
    try rig.expectServerSound(io);
}

test "DoQ: a kept connection that fails is replaced once: the failure of the new one is the error" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .mode = .reset_later, .reuse = true });
    defer rig.deinit(io);
    try rig.start(io);
    var msg = try rig.r.query("example.com", .a);
    msg.deinit();
    // Reset on the kept connection, asked again on a new one, reset there: no third try.
    try testing.expectError(error.NetworkFailed, rig.r.query("example.com", .a));
    try testing.expectEqual(@as(u32, 3), rig.stub.queries.load(.acquire));
    try testing.expectEqual(@as(u32, 2), rig.stub.conns.load(.acquire));
    try rig.expectServerSound(io);
}

test "DoQ: a strict query to one server loads the trust anchors itself" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .trusted = false, .timeout_ms = 2000 });
    defer rig.deinit(io);
    try rig.start(io);
    rig.r.options.tls_system_roots = true;
    // Whatever the system's store holds, it does not hold the stub's certificate.
    try testing.expectError(error.TlsFailed, rig.r.query("example.com", .a));
    // On a system without a store there is nothing to load, and the load says so.
    if (!rig.r.dot_ca.scanned) try testing.expectError(error.CertificateBundleLoadFailure, rig.r.dot_ca.load(testing.allocator, io));
    try rig.expectServerSound(io);
}

test "DoQ: a cancel is the caller's: at the bind, at the look whether a kept connection lives, and while one says its last words" {
    if (!enabled) return error.SkipZigTest;
    const Body = struct {
        fn bind(on: std.Io) !void {
            var rig: Rig = undefined;
            try rig.init(testing.io, .{});
            defer rig.deinit(testing.io);
            try rig.start(testing.io);
            rig.r.io = on;
            defer rig.r.io = testing.io;
            try testing.expectError(error.Canceled, rig.r.query("example.com", .a));
            try testing.expectEqual(@as(u32, 0), rig.stub.conns.load(.acquire));
        }
        // The first receive of the second query is the look at the kept connection.
        fn alive(rig: *Rig) !void {
            try testing.expectError(error.Canceled, rig.r.query("example.com", .a));
        }
        // The first send of this query closes the connection kept to the other server.
        fn lastWords(rig: *Rig) !void {
            rig.r.options.servers = &.{.{ .v4 = .{ 127, 0, 0, 2 } }};
            rig.r.options.timeout_ms = 300;
            try testing.expectError(error.Canceled, rig.r.query("example.com", .a));
        }
    };
    const Bind = testkit.cancel.At("netBindIp");
    try Bind.arrivesAt(0, true, Body.bind, .{Bind.io()});

    // With `doq_resumption` a socket is connected to ask which local address reaches the server. A cancel that
    // arrives there is not lost with the answer: the handshake that follows ends with it.
    {
        const Connect = testkit.cancel.At("netConnectIp");
        var rig: Rig = undefined;
        try rig.init(testing.io, .{ .resumption = true });
        defer rig.deinit(testing.io);
        try rig.start(testing.io);
        rig.r.io = Connect.io();
        defer rig.r.io = testing.io;
        try Connect.arrivesAt(0, true, Body.alive, .{&rig});
        try testing.expectEqual(@as(u32, 0), rig.stub.queries.load(.acquire));
    }

    const Receive = testkit.cancel.At("batchAwaitConcurrent");
    const Send = testkit.cancel.At("operate");
    inline for (.{ .{ Receive, Body.alive }, .{ Send, Body.lastWords } }) |case| {
        var rig: Rig = undefined;
        try rig.init(testing.io, .{ .reuse = true });
        defer rig.deinit(testing.io);
        try rig.start(testing.io);
        // The connection keeps the Io it was made with: the one where the cancel will arrive.
        rig.r.io = case[0].io();
        defer rig.r.io = testing.io;
        var msg = try rig.r.query("example.com", .a);
        msg.deinit();
        try case[0].arrivesAt(0, true, case[1], .{&rig});
        // No second handshake was made in place of the cancel.
        try testing.expectEqual(@as(u32, 1), rig.stub.conns.load(.acquire));
    }
}

test "DoQ: a query the server's window does not let out whole is given up with RESET_STREAM and DOQ_REQUEST_CANCELLED" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .mode = .stall, .timeout_ms = 300 });
    defer rig.deinit(io);
    try rig.start(io);
    try testing.expectError(error.Timeout, rig.r.query("example.com", .a));
    try expectSoon(io, &rig.stub.reset_with, doq.code.request_cancelled + 1);
    try testing.expectEqual(@as(u32, 0), rig.stub.queries.load(.acquire));
    try rig.expectServerSound(io);
}

test "DoQ: parallel_servers loads the trust anchors once, into the Resolver that is asked" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .trusted = false, .timeout_ms = 300 });
    defer rig.deinit(io);
    try rig.start(io);
    // The system's store is read, as in a program, into a bundle that is empty until then; what it holds, and
    // whether there is one, does not matter here. Each server is asked through a copy of the Resolver: anchors
    // loaded into a copy are a leak, which `testing.allocator` reports.
    rig.r.options.tls_system_roots = true;
    rig.r.options.servers = &.{ .{ .v4 = .{ 127, 0, 0, 1 } }, .{ .v4 = .{ 127, 0, 0, 2 } } };
    rig.r.options.parallel_servers = 2;
    if (rig.r.query("example.com", .a)) |m| {
        var msg = m;
        msg.deinit();
    } else |_| {}
    try rig.expectServerSound(io);
}

test "DoQ: UDP port 53 is refused before anything is sent" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{});
    defer rig.deinit(io);
    try rig.start(io);
    rig.r.options.doq_port = 53;
    try testing.expectError(error.InvalidOptions, rig.r.query("example.com", .a));
    var packet: [64]u8 = undefined;
    const q = try message.encodeQuery(&packet, "example.com", .a, .{});
    try testing.expectError(error.InvalidOptions, rig.r.exchange(loopback_servers[0], q));
    try rig.expectNoPlainDns(io);
    try rig.expectServerSound(io);
}

test "DoQ: lookupIp asks both families, each on a connection or a stream of its own" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    for ([_]bool{ false, true }) |reuse| {
        var rig: Rig = undefined;
        try rig.init(io, .{ .reuse = reuse });
        defer rig.deinit(io);
        try rig.start(io);
        var found = try rig.r.lookupIp("example.com");
        defer found.deinit();
        try testing.expectEqual(@as(usize, 1), found.items.len);
        try testing.expect(found.items[0].eql(netaddr.parseIp("192.0.2.1").?));
        try testing.expectEqual(@as(u32, 2), rig.stub.queries.load(.acquire));
        try rig.expectNoPlainDns(io);
        try rig.expectServerSound(io);
    }
}

test "DoQ: edns_padding_block pads the query, and an edns-tcp-keepalive option is refused before anything is sent" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{});
    defer rig.deinit(io);
    try rig.start(io);
    rig.r.options.edns_udp_size = 1232;
    rig.r.options.edns_padding_block = 128;
    var msg = try rig.r.query("example.com", .a);
    msg.deinit();
    try testing.expectEqual(@as(u32, 128), rig.stub.last_len.load(.acquire));

    rig.r.options.edns_options = &.{.{ .code = 11, .data = "" }};
    try testing.expectError(error.InvalidOptions, rig.r.query("example.com", .a));
    try testing.expectEqual(@as(u32, 1), rig.stub.queries.load(.acquire));
    try testing.expectEqual(@as(u32, 1), rig.stub.conns.load(.acquire));
    try rig.expectServerSound(io);
}

test "DoQ: tls_anchors are all a strict query trusts with tls_system_roots off: the server's own certificate, not somebody else's, and at most sixteen" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .timeout_ms = 2000 });
    defer rig.deinit(io);
    try rig.start(io);
    var msg = try rig.r.query("example.com", .a);
    msg.deinit();

    const kv = comptime tlsserver.testKeyVector("p384-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, kv.cert_pem, kv.key_pem);
    defer pair.deinit(testing.allocator);
    const other = [1][]const u8{pair.chain[0]};
    rig.r.options.tls_anchors = &other;
    try testing.expectError(error.TlsFailed, rig.r.query("example.com", .a));

    // The right one among others, and one more than `tlsclient` takes.
    var many: [17][]const u8 = @splat(pair.chain[0]);
    many[15] = rig.anchor[0];
    rig.r.options.tls_anchors = many[0..16];
    msg = try rig.r.query("example.com", .a);
    msg.deinit();
    rig.r.options.tls_anchors = &many;
    try testing.expectError(error.InvalidOptions, rig.r.query("example.com", .a));
    // The transport by itself, whose caller did not count them.
    try testing.expectError(error.TlsFailed, doq.Conn.connect(testing.allocator, io, .{
        .remote = .{ .ip4 = .loopback(rig.stub.sock.address.ip4.port) },
        .name = "localhost",
        .ca = .{ .bundle = .{ .gpa = testing.allocator, .io = io, .lock = &rig.r.dot_ca.lock, .bundle = &rig.r.dot_ca.bundle } },
        .anchors = &many,
    }, null));
    // Without a name nothing is verified: the anchors are not looked at, however many, and nothing is noted
    // of the server in sessions that were given all the same.
    const sessions = try testing.allocator.create(doq.Sessions);
    defer testing.allocator.destroy(sessions);
    sessions.init(io, .quic);
    defer sessions.deinit();
    const unverified = try doq.Conn.connect(testing.allocator, io, .{
        .remote = .{ .ip4 = .loopback(rig.stub.sock.address.ip4.port) },
        .name = null,
        .ca = .{ .bundle = .{ .gpa = testing.allocator, .io = io, .lock = &rig.r.dot_ca.lock, .bundle = &rig.r.dot_ca.bundle } },
        .anchors = &many,
        .sessions = sessions,
    }, null);
    unverified.close();
    for (sessions.ways) |way| try testing.expect(way == null);
    try expectSoon(io, &rig.stub.conns, 3);

    try testing.expectEqual(@as(u32, 2), rig.stub.queries.load(.acquire));
    try testing.expect(!rig.r.dot_ca.scanned);
    try rig.expectNoPlainDns(io);
    try rig.expectServerSound(io);
}

test "DoQ: doq_resumption makes a connection with the ticket of the one before; without it, or without verification, every handshake is a full one" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const Case = struct { resumption: bool, verify: http.Client.TlsOptions.Verify = .strict, resumed: u32 };
    for ([_]Case{
        .{ .resumption = true, .resumed = 2 },
        .{ .resumption = false, .resumed = 0 },
        .{ .resumption = true, .verify = .insecure_no_verify, .resumed = 0 },
    }) |case| {
        var rig: Rig = undefined;
        try rig.init(io, .{ .tickets = true, .resumption = case.resumption, .verify = case.verify });
        defer rig.deinit(io);
        try rig.start(io);
        for (0..3) |_| {
            var msg = try rig.r.query("example.com", .a);
            defer msg.deinit();
            try testing.expectEqual(@as(usize, 1), msg.answers.len);
        }
        try testing.expectEqual(@as(u32, 3), rig.stub.conns.load(.acquire));
        try testing.expectEqual(case.resumed, rig.stub.resumed.load(.acquire));
        try testing.expectEqual(@as(u32, 0), rig.stub.took_early.load(.acquire));
        // The sessions are there only where they are used.
        try testing.expectEqual(case.resumed != 0, rig.r.state != null and rig.r.state.?.doq_sessions != null);
        // An option taken back is taken back: the sessions that are there are left alone.
        rig.r.options.doq_resumption = false;
        var msg = try rig.r.query("example.com", .a);
        msg.deinit();
        try testing.expectEqual(@as(u32, 4), rig.stub.conns.load(.acquire));
        try testing.expectEqual(case.resumed, rig.stub.resumed.load(.acquire));
        try rig.expectNoPlainDns(io);
        try rig.expectServerSound(io);
    }
}

test "DoQ: a ticket is offered once, and only from the local address it came to" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .tickets = true, .server_early = true, .resumption = true, .early_data = true });
    defer rig.deinit(io);
    try rig.start(io);
    var msg = try rig.r.query("example.com", .a);
    msg.deinit();
    const sessions = rig.r.state.?.doq_sessions.?;

    // A connection that has taken the ticket for 0-RTT and sent nothing yet; one made beside it finds none.
    const o: doq.Options = .{
        .remote = .{ .ip4 = .loopback(rig.stub.sock.address.ip4.port) },
        .name = "localhost",
        .ca = .{ .bundle = .{ .gpa = testing.allocator, .io = io, .lock = &rig.r.dot_ca.lock, .bundle = &rig.r.dot_ca.bundle } },
        .anchors = &rig.anchor,
        .sessions = sessions,
        .early = true,
    };
    {
        const first = try doq.Conn.connect(testing.allocator, io, o, null);
        defer first.close();
        try testing.expect(!first.connected);
        const second = try doq.Conn.connect(testing.allocator, io, o, null);
        try testing.expect(second.connected);
        second.close();
        // The server knows a handshake done when the client's last flight has come.
        try expectSoon(io, &rig.stub.conns, 2);
        try testing.expectEqual(@as(u32, 0), rig.stub.resumed.load(.acquire));

        var packet: [64]u8 = undefined;
        const q = try message.encodeQuery(&packet, "example.com", .a, .{ .id = 0x77 });
        const raw = try first.roundTrip(testing.allocator, q, null);
        testing.allocator.free(raw);
        try testing.expect(first.connected);
        try testing.expectEqual(@as(u32, 1), rig.stub.early_queries.load(.acquire));
        try expectSoon(io, &rig.stub.conns, 3);
        try testing.expectEqual(@as(u32, 1), rig.stub.resumed.load(.acquire));
        try testing.expectEqual(@as(u32, 1), rig.stub.took_early.load(.acquire));
    }

    // From here on every query waits for its handshake, and so for the ticket that follows it. Whatever this
    // one is made with, it leaves one, and the next is made with that.
    rig.r.options.doq_early_data = false;
    msg = try rig.r.query("example.com", .a);
    msg.deinit();
    var resumed = rig.stub.resumed.load(.acquire);
    msg = try rig.r.query("example.com", .a);
    msg.deinit();
    try testing.expectEqual(resumed + 1, rig.stub.resumed.load(.acquire));
    resumed += 1;

    // Had the server last been reached from another address, or from none that could be told, the ticket
    // stays where it is: a full handshake, after which this address is the one the server knows.
    const elsewhere: [2]?net.IpAddress = .{ .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 7 }, .port = 0 } }, null };
    for (elsewhere) |local| {
        sessions.ways[0].?.local = local;
        msg = try rig.r.query("example.com", .a);
        msg.deinit();
        try testing.expectEqual(resumed, rig.stub.resumed.load(.acquire));
        msg = try rig.r.query("example.com", .a);
        msg.deinit();
        try testing.expectEqual(resumed + 1, rig.stub.resumed.load(.acquire));
        resumed += 1;
    }
    try rig.expectNoPlainDns(io);
    try rig.expectServerSound(io);
}

test "DoQ: doq_early_data sends the query of a resumed connection in 0-RTT; a server that refuses it gets the query again; only a QUERY or a NOTIFY goes early" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .tickets = true, .server_early = true, .resumption = true, .early_data = true });
    defer rig.deinit(io);
    try rig.start(io);
    const Seen = struct { conns: u32, resumed: u32, took_early: u32, early_queries: u32, queries: u32 };
    const seen = struct {
        fn of(st: *const Stub) Seen {
            return .{ .conns = st.conns.load(.acquire), .resumed = st.resumed.load(.acquire), .took_early = st.took_early.load(.acquire), .early_queries = st.early_queries.load(.acquire), .queries = st.queries.load(.acquire) };
        }
    }.of;

    // No session yet: a full handshake.
    var msg = try rig.r.query("example.com", .a);
    msg.deinit();
    try testing.expectEqual(Seen{ .conns = 1, .resumed = 0, .took_early = 0, .early_queries = 0, .queries = 1 }, seen(&rig.stub));

    msg = try rig.r.query("example.com", .a);
    try testing.expectEqual(@as(usize, 1), msg.answers.len);
    msg.deinit();
    // The reply came before the server had the client's Finished, with which it counts the connection.
    try expectSoon(io, &rig.stub.conns, 2);
    try testing.expectEqual(Seen{ .conns = 2, .resumed = 1, .took_early = 1, .early_queries = 1, .queries = 2 }, seen(&rig.stub));

    // The reply to an early query comes before the server's next ticket, and the connection is closed behind
    // it: whether a session is left is not said. A query that waits for its handshake leaves one, whatever it
    // was made with; with `doq_early_data` off the session of the one before it resumes and nothing goes early.
    rig.r.options.doq_early_data = false;
    for (0..2) |_| {
        msg = try rig.r.query("example.com", .a);
        msg.deinit();
    }
    const was = seen(&rig.stub);
    try testing.expectEqual(@as(u32, 4), was.conns);
    try testing.expect(was.resumed >= 2);
    try testing.expectEqual(@as(u32, 1), was.took_early);
    try testing.expectEqual(@as(u32, 1), was.early_queries);
    rig.r.options.doq_early_data = true;

    // Refused: the server never read the early query, and has it once, after the handshake.
    rig.stub.refuse_early.store(true, .release);
    msg = try rig.r.query("example.com", .a);
    try testing.expectEqual(@as(usize, 1), msg.answers.len);
    msg.deinit();
    try testing.expectEqual(Seen{ .conns = 5, .resumed = was.resumed + 1, .took_early = 1, .early_queries = 1, .queries = 5 }, seen(&rig.stub));
    rig.stub.refuse_early.store(false, .release);

    // An UPDATE (opcode 5) waits for the handshake; a NOTIFY (opcode 4) need not.
    var packet: [64]u8 = undefined;
    const q = try message.encodeQuery(&packet, "example.com", .a, .{ .id = 0x99 });
    packet[2] |= 5 << 3;
    var raw = try rig.r.exchange(loopback_servers[0], q);
    testing.allocator.free(raw);
    try testing.expectEqual(Seen{ .conns = 6, .resumed = was.resumed + 2, .took_early = 1, .early_queries = 1, .queries = 6 }, seen(&rig.stub));
    packet[2] = 4 << 3;
    raw = try rig.r.exchange(loopback_servers[0], q);
    testing.allocator.free(raw);
    try expectSoon(io, &rig.stub.conns, 7);
    try testing.expectEqual(Seen{ .conns = 7, .resumed = was.resumed + 3, .took_early = 2, .early_queries = 2, .queries = 7 }, seen(&rig.stub));
    try rig.expectNoPlainDns(io);
    try rig.expectServerSound(io);
}

test "DoQ: with dot_reuse the kept connection reads the ticket that comes behind an early reply, so every connection after the first begins in 0-RTT" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .tickets = true, .server_early = true, .resumption = true, .early_data = true, .reuse = true });
    defer rig.deinit(io);
    try rig.start(io);
    for (0..4) |i| {
        // Two queries over each connection: the second is a stream on the kept one.
        for (0..2) |_| {
            var msg = try rig.r.query("example.com", .a);
            defer msg.deinit();
            try testing.expectEqual(@as(usize, 1), msg.answers.len);
        }
        try testing.expectEqual(@as(u32, @intCast(i + 1)), rig.stub.conns.load(.acquire));
        try testing.expectEqual(@as(u32, @intCast(i)), rig.stub.resumed.load(.acquire));
        try testing.expectEqual(@as(u32, @intCast(i)), rig.stub.took_early.load(.acquire));
        try testing.expectEqual(@as(u32, @intCast(i)), rig.stub.early_queries.load(.acquire));
        // The kept connection is gone, as after its idle time.
        const st = rig.r.state.?;
        st.doq.?.conn.close();
        st.doq = null;
    }
    try testing.expectEqual(@as(u32, 8), rig.stub.queries.load(.acquire));
    try rig.expectNoPlainDns(io);
    try rig.expectServerSound(io);
}

test "DoQ: a reply with an edns-tcp-keepalive option and a STOP_SENDING of the server's are MalformedResponse and close with DOQ_PROTOCOL_ERROR" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    for ([_]Stub.Mode{ .keepalive, .stop_sending }) |mode| {
        var rig: Rig = undefined;
        try rig.init(io, .{ .mode = mode, .timeout_ms = 2000 });
        defer rig.deinit(io);
        try rig.start(io);
        try testing.expectError(error.MalformedResponse, rig.r.query("example.com", .a));
        try expectSoon(io, &rig.stub.closed_with, doq.code.protocol_error + 1);
        try testing.expectEqual(@as(u32, @intFromBool(mode == .keepalive)), rig.stub.queries.load(.acquire));
        try rig.expectNoPlainDns(io);
        try rig.expectServerSound(io);
    }
}

/// Waits until the Resolver holds no idle connection: its task has closed it. Two seconds are twice what a
/// connection waits for a ticket.
fn expectLetGo(io: std.Io, r: *Resolver) !void {
    const st = r.state.?;
    for (0..400) |_| {
        st.mutex.lockUncancelable(io);
        const gone = st.doq == null;
        st.mutex.unlock(io);
        if (gone) return;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    return error.ConnectionStillHeld;
}

test "DoQ: with doq_drive and without dot_reuse the connection of an early query stays for its ticket, so every connection after the first begins in 0-RTT" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .tickets = true, .server_early = true, .resumption = true, .early_data = true, .drive = true });
    defer rig.deinit(io);
    try rig.start(io);
    for (0..5) |i| {
        const n: u32 = @intCast(i);
        var msg = try rig.r.query("example.com", .a);
        try testing.expectEqual(@as(usize, 1), msg.answers.len);
        msg.deinit();
        const answered = Clock.Timestamp.now(io, .awake);
        // The reply to an early query comes before the server has the client's Finished, with which it counts.
        try expectSoon(io, &rig.stub.conns, n + 1);
        try testing.expectEqual(n, rig.stub.resumed.load(.acquire));
        try testing.expectEqual(n, rig.stub.took_early.load(.acquire));
        try testing.expectEqual(n, rig.stub.early_queries.load(.acquire));
        // The task lets go of the connection when the ticket is there, long before the second it would wait,
        // and tells the server so: no connection is left open on either side.
        try expectLetGo(io, &rig.r);
        try testing.expect(elapsedMs(io, answered) < 600);
        try testing.expect(rig.r.state.?.doq_sessions.?.ready("localhost"));
        if (i > 0) try expectSoon(io, &rig.stub.closed_with, doq.code.no_error + 1);
    }
    try testing.expectEqual(@as(u32, 5), rig.stub.queries.load(.acquire));
    try rig.expectNoPlainDns(io);
    try rig.expectServerSound(io);
}

test "DoQ: doq_drive serves the timers of a kept connection, sees the server's close, and acknowledges what the server sends, each without a query" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // The idle time passes: the task closes the connection and frees it, and the next query finds none.
    {
        var rig: Rig = undefined;
        try rig.init(io, .{ .reuse = true, .drive = true });
        defer rig.deinit(io);
        rig.stub.idle_ms = 150;
        try rig.start(io);
        for (0..2) |_| {
            var msg = try rig.r.query("example.com", .a);
            msg.deinit();
            try expectLetGo(io, &rig.r);
        }
        try testing.expectEqual(@as(u32, 2), rig.stub.conns.load(.acquire));
        // Nothing was sent on a connection the server had dropped.
        try testing.expectEqual(@as(u32, 0), rig.stub.unknown.load(.acquire));
        try rig.expectServerSound(io);
    }
    // The server closes the connection a tenth of a second after its answer: seen then, thirty seconds before
    // the idle time.
    {
        var rig: Rig = undefined;
        try rig.init(io, .{ .mode = .bye, .reuse = true, .drive = true });
        defer rig.deinit(io);
        try rig.start(io);
        const began = Clock.Timestamp.now(io, .awake);
        var msg = try rig.r.query("example.com", .a);
        msg.deinit();
        try expectLetGo(io, &rig.r);
        try testing.expect(elapsedMs(io, began) >= 100);
        // Without the task the connection waits for the next query.
        rig.r.options.doq_drive = false;
        msg = try rig.r.query("example.com", .a);
        msg.deinit();
        try io.sleep(.fromMilliseconds(300), .awake);
        try testing.expect(rig.r.state.?.doq != null);
        try rig.expectServerSound(io);
    }
    // A reply without the end of its stream: the server answers the client's STOP_SENDING, and repeats that
    // until somebody acknowledges it. The task does; what was on its way has a tenth of a second.
    {
        var rig: Rig = undefined;
        try rig.init(io, .{ .mode = .no_fin, .reuse = true, .drive = true });
        defer rig.deinit(io);
        try rig.start(io);
        var msg = try rig.r.query("example.com", .a);
        msg.deinit();
        try io.sleep(.fromMilliseconds(100), .awake);
        const sent = rig.stub.sent.load(.acquire);
        try io.sleep(.fromMilliseconds(600), .awake);
        try testing.expectEqual(sent, rig.stub.sent.load(.acquire));
        // The connection is still the one, and takes the next query.
        msg = try rig.r.query("example.com", .a);
        msg.deinit();
        try testing.expectEqual(@as(u32, 1), rig.stub.conns.load(.acquire));
        try rig.expectServerSound(io);
    }
}

test "DoQ: a query takes a kept connection from its task at any moment: right after the task began and while it waits for a timer, and no datagram is lost" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .tickets = true, .reuse = true, .drive = true });
    defer rig.deinit(io);
    try rig.start(io);
    // Back to back: each query cancels a task that has just begun, while the server's acknowledgements and
    // tickets are still coming in. A task that kept the cancellation to itself would hold the query for ever.
    for (0..40) |_| {
        var msg = try rig.r.query("example.com", .a);
        defer msg.deinit();
        try testing.expectEqual(@as(usize, 1), msg.answers.len);
    }
    // And one that sits in its read of the socket until the next timer.
    for (0..2) |_| {
        try io.sleep(.fromMilliseconds(150), .awake);
        var msg = try rig.r.query("example.com", .a);
        msg.deinit();
    }
    try testing.expectEqual(@as(u32, 1), rig.stub.conns.load(.acquire));
    try testing.expectEqual(@as(u32, 42), rig.stub.queries.load(.acquire));
    try testing.expectEqual(@as(u32, 0), rig.stub.unknown.load(.acquire));

    // Every datagram the server sent was handed to the connection, by a query or by a task: one that a cancelled
    // task had read and dropped would be missing for good, since the server sends its content in another one.
    const k = rig.r.state.?.takeDoq(io).?;
    defer k.conn.close();
    for (0..400) |_| {
        try testing.expect(try k.conn.alive());
        if (k.conn.c.stats.datagrams_received == rig.stub.sent.load(.acquire)) break;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try testing.expectEqual(rig.stub.sent.load(.acquire), k.conn.c.stats.datagrams_received);
}

test "DoQ: deinit ends the task of a connection that waits for a ticket the server never sends, and frees the connection" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: Rig = undefined;
    try rig.init(io, .{ .tickets = true, .server_early = true, .resumption = true, .early_data = true, .drive = true });
    var done = false;
    defer if (!done) rig.deinit(io);
    try rig.start(io);
    var msg = try rig.r.query("example.com", .a);
    msg.deinit();
    // The connection made with that ticket gets none in its place.
    rig.stub.no_tickets.store(true, .release);
    // The server's loop looks at that once a turn, five milliseconds at most.
    try io.sleep(.fromMilliseconds(20), .awake);
    msg = try rig.r.query("example.com", .a);
    msg.deinit();
    try expectSoon(io, &rig.stub.conns, 2);
    {
        const st = rig.r.state.?;
        st.mutex.lockUncancelable(io);
        defer st.mutex.unlock(io);
        try testing.expect(st.doq != null and st.doq.?.spent);
        try testing.expect(st.doq_driver != null);
    }
    try testing.expect(!rig.r.state.?.doq_sessions.?.ready("localhost"));
    // It would wait a second. `deinit` does not: the task is cancelled, the connection closed in order, and the
    // test's allocator finds nothing left.
    const began = Clock.Timestamp.now(io, .awake);
    done = true;
    rig.deinit(io);
    try testing.expect(elapsedMs(io, began) < 500);
}

test "DoQ: doq_drive with an Io that has no task to spare is as without it: a kept connection is not driven, a spent one is closed with its reply" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var alone = std.Io.Threaded.init(testing.allocator, .{ .concurrent_limit = .nothing });
    defer alone.deinit();

    for ([_]bool{ true, false }) |reuse| {
        var rig: Rig = undefined;
        try rig.init(io, .{ .tickets = true, .server_early = true, .resumption = true, .early_data = true, .reuse = reuse, .drive = true });
        defer rig.deinit(io);
        // The server has the one with tasks; the Resolver has none.
        rig.r.io = alone.io();
        try rig.start(io);
        for (0..2) |_| {
            var msg = try rig.r.query("example.com", .a);
            defer msg.deinit();
            try testing.expectEqual(@as(usize, 1), msg.answers.len);
        }
        const st = rig.r.state.?;
        try testing.expect(st.doq_driver == null);
        try testing.expectEqual(reuse, st.doq != null);
        try expectSoon(io, &rig.stub.conns, if (reuse) 1 else 2);
    }
}

test "DoQ: doq_drive without dot_reuse: a connection that owes no ticket gets no task, and one whose ticket never comes is closed by its task after the second it has" {
    if (!enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // A server that gives no tickets: nothing to wait for, so the connection is closed with its reply and no
    // task is started for it, sessions or not.
    for ([_]bool{ true, false }) |resumption| {
        var rig: Rig = undefined;
        try rig.init(io, .{ .resumption = resumption, .drive = true });
        defer rig.deinit(io);
        try rig.start(io);
        for (0..2) |_| {
            var msg = try rig.r.query("example.com", .a);
            msg.deinit();
            // Without sessions there is not even a place to keep one in.
            const st = rig.r.state orelse {
                try testing.expect(!resumption);
                continue;
            };
            st.mutex.lockUncancelable(io);
            defer st.mutex.unlock(io);
            try testing.expect(resumption and st.doq == null and st.doq_driver == null);
        }
        try expectSoon(io, &rig.stub.conns, 2);
    }

    // A server that gave a ticket once and gives none in its place.
    var rig: Rig = undefined;
    try rig.init(io, .{ .tickets = true, .server_early = true, .resumption = true, .early_data = true, .drive = true });
    defer rig.deinit(io);
    try rig.start(io);
    var msg = try rig.r.query("example.com", .a);
    msg.deinit();
    // The first connection was made without a ticket and got one: it owes none, and is gone with its reply.
    try testing.expect(rig.r.state.?.doq == null and rig.r.state.?.doq_driver == null);
    rig.stub.no_tickets.store(true, .release);
    // The server's loop looks at that once a turn, five milliseconds at most.
    try io.sleep(.fromMilliseconds(20), .awake);
    msg = try rig.r.query("example.com", .a);
    msg.deinit();
    const began = Clock.Timestamp.now(io, .awake);
    try testing.expect(rig.r.state.?.doq != null);
    // It stays for the ticket, and no longer than the second: then the task closes it, and the server hears so.
    try expectLetGo(io, &rig.r);
    const took = elapsedMs(io, began);
    try testing.expect(took >= 900 and took < 1900);
    try testing.expect(!rig.r.state.?.doq_sessions.?.ready("localhost"));
    try expectSoon(io, &rig.stub.closed_with, doq.code.no_error + 1);
}

// The tests inside `doq.zig`: a file that is imported for its declarations only has none collected.
test {
    if (enabled) _ = doq;
}

test "DoQ: a build without it refuses transport .quic and sends nothing" {
    if (enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const plain = (net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer plain.close(io);
    var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = plain.address.ip4.port, .transport = .quic, .use_hosts = false, .use_search = false });
    defer r.deinit();
    try testing.expectError(error.NoDoqSupport, r.query("example.com", .a));
    var packet: [64]u8 = undefined;
    const q = try message.encodeQuery(&packet, "example.com", .a, .{});
    try testing.expectError(error.NoDoqSupport, r.exchange(loopback_servers[0], q));
    var buf: [512]u8 = undefined;
    const t: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(100), .clock = .awake } };
    try testing.expectError(error.Timeout, plain.receiveTimeout(io, &buf, t.toDeadline(io)));
}

test "hasKeepalive: the option is found in an OPT record of any section, behind other records and other options, and only there" {
    if (!enabled) return error.SkipZigTest;
    const hasKeepalive = doq.hasKeepalive;
    const question = "\x07example\x03com\x00\x00\x01\x00\x01";
    const a = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01";
    const opt_head = "\x00\x00\x29\x04\xd0\x00\x00\x00\x00";
    const padding = "\x00\x0c\x00\x03\x00\x00\x00";
    const keepalive = "\x00\x0b\x00\x02\x00\x64";
    const header = "\x00\x00\x81\x80";

    // A question, an answer, an OPT record with the option behind another one.
    const with = header ++ "\x00\x01\x00\x01\x00\x00\x00\x01" ++ question ++ a ++ opt_head ++ "\x00\x0d" ++ padding ++ keepalive;
    try testing.expect(hasKeepalive(with));
    // An empty option is one too, and the first of two as well.
    try testing.expect(hasKeepalive(header ++ "\x00\x01\x00\x00\x00\x00\x00\x01" ++ question ++ opt_head ++ "\x00\x04" ++ "\x00\x0b\x00\x00"));
    try testing.expect(hasKeepalive(header ++ "\x00\x01\x00\x00\x00\x00\x00\x01" ++ question ++ opt_head ++ "\x00\x0d" ++ keepalive ++ padding));
    // Counted in the answer or the authority section, it is the same record.
    try testing.expect(hasKeepalive(header ++ "\x00\x00\x00\x01\x00\x00\x00\x00" ++ opt_head ++ "\x00\x06" ++ keepalive));
    try testing.expect(hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x01\x00\x00" ++ opt_head ++ "\x00\x06" ++ keepalive));
    // Two questions before it.
    try testing.expect(hasKeepalive(header ++ "\x00\x02\x00\x00\x00\x00\x00\x01" ++ question ++ question ++ opt_head ++ "\x00\x06" ++ keepalive));

    // None: no OPT record, an OPT record without it, the option's octets in a record of another type.
    try testing.expect(!hasKeepalive(header ++ "\x00\x01\x00\x01\x00\x00\x00\x00" ++ question ++ a));
    try testing.expect(!hasKeepalive(header ++ "\x00\x01\x00\x00\x00\x00\x00\x01" ++ question ++ opt_head ++ "\x00\x07" ++ padding));
    try testing.expect(!hasKeepalive(header ++ "\x00\x01\x00\x00\x00\x00\x00\x01" ++ question ++ opt_head ++ "\x00\x00"));
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x01\x00\x00\x00\x00" ++ "\x00\x00\x10\x00\x01\x00\x00\x00\x00" ++ "\x00\x06" ++ keepalive));
    // A code that only begins or only ends like it.
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ opt_head ++ "\x00\x04" ++ "\x00\x0a\x00\x00"));
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ opt_head ++ "\x00\x04" ++ "\x0b\x0b\x00\x00"));
    // The record the header counts is not there, or not whole: nothing to find, and nothing read past the end.
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01"));
    for (0..with.len) |n| try testing.expect(!hasKeepalive(with[0..n]));
    try testing.expect(!hasKeepalive(with[0 .. with.len - keepalive.len - 1]));
    try testing.expect(!hasKeepalive(header ++ "\x00\x01\x00\x00\x00\x00\x00\x01" ++ "\x07exam"));
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ "\x40"));
    // A label of 64 octets is none (RFC 1035 section 2.3.4): what stands behind it is not looked at.
    const label: [64]u8 = @splat('a');
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ "\x40" ++ label ++ opt_head ++ "\x00\x06" ++ keepalive));
    try testing.expect(hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ "\x3f" ++ label[0..63].* ++ opt_head ++ "\x00\x06" ++ keepalive));
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ "\xc0"));
    try testing.expect(!hasKeepalive("\x00\x00\x81\x80\x00\x00\x00\x00\x00\x00\x00"));
    // An option whose length runs past the record ends the walk of that record, not the search before it.
    try testing.expect(hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ opt_head ++ "\x00\x0a" ++ keepalive ++ "\x00\x0c\x00\x09"));
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ opt_head ++ "\x00\x0a" ++ "\x00\x0c\x00\x09" ++ keepalive));
}
