// SPDX-License-Identifier: MIT

//! DNS over QUIC (RFC 9250) against a loopback server: the collection's own `quic.Endpoint` and `tlsserver`, with
//! the published P-256 test key vector (a self-signed CA certificate, SAN `localhost`). Strict tests put that
//! certificate into the Resolver's CA bundle by hand, so chain and name are verified without a system CA store.
//! The server here and the client under test share `quic`; the foreign peer is `tools/doq_peer` (quic-go).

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
    stop: std.atomic.Value(bool) = .init(false),
    /// Handshakes completed.
    conns: std.atomic.Value(u32) = .init(0),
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
        /// A stream window of `stall_window` octets that never grows: the query is not read, so it cannot come whole.
        stall,
        /// The client may open no stream.
        no_streams,
    };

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
        const quic_mode: tlsserver.server.Quic = .{ .transport_parameters = "" };
        const alpns = [_][]const u8{st.alpn};
        const tls: tlsserver.Config = .{ .certificate = .{ .fixed = &st.ck }, .alpn_protocols = &alpns, .random = prng.random(), .quic = &quic_mode };
        const conn_config: quic.connection.Config = .{
            .max_datagram = 1200,
            .idle_timeout_ms = st.idle_ms,
            .streams = switch (st.mode) {
                .stall => .{ .stream_data_bidi_remote = stall_window },
                .no_streams => .{ .max_streams_bidi = 0 },
                else => .{},
            },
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
                    while (at < t.len) : (at += size) try st.send(&t.remote, out[at..@min(t.len, at + size)]);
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
        .connected => _ = st.conns.fetchAdd(1, .release),
        else => {},
    };
    while (c.event()) |ev| switch (ev) {
        .stream_opened => |dir| while (try c.acceptStream(dir)) |id| {
            if (st.mode == .stall) continue;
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
    const len = w.buffered().len;
    std.mem.writeInt(u16, out[0..2], @intCast(len), .big);
    const reply = out[0 .. 2 + len];

    const mode: Stub.Mode = switch (st.mode) {
        .reset_later => if (st.queries.load(.acquire) == 1) .answer else .reset,
        else => |m| m,
    };
    switch (mode) {
        .answer, .nonzero_id, .forget => {
            _ = try c.write(id, reply);
            try c.finish(id);
            // Late enough for the client to have its reply, and for what it says behind it.
            if (st.mode == .forget) loop.forget = .{ .h = h, .at = loop.now + 100 * std.time.ns_per_ms };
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
        .stall, .no_streams => unreachable,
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

    const Setup = struct {
        mode: Stub.Mode = .answer,
        name: ?[]const u8 = "localhost",
        verify: http.Client.TlsOptions.Verify = .strict,
        trusted: bool = true,
        reuse: bool = false,
        timeout_ms: u32 = 5000,
        /// The server answers from another port than the one it is asked at.
        other_port: bool = false,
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
            .stub = .{ .io = io, .sock = sock, .ck = undefined, .mode = s.mode },
            .plain = plain,
            .r = Resolver.init(io, testing.allocator, .{
                .servers = &loopback_servers,
                .port = plain.address.ip4.port,
                .doq_port = sock.address.ip4.port,
                .transport = .quic,
                .tls_server_name = s.name,
                .dot_tls = .{ .verify = s.verify },
                .dot_reuse = s.reuse,
                .timeout_ms = s.timeout_ms,
                .attempts = 1,
                .use_hosts = false,
                .use_search = false,
            }),
        };
        rig.stub.ck = rig.pair.certifiedKey();
        if (s.other_port) rig.stub.alt = loopback.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        // `scanned` keeps the system store out, trusted or not.
        const ca = &rig.r.dot_ca;
        if (s.trusted) {
            try ca.bundle.bytes.appendSlice(testing.allocator, rig.pair.chain[0]);
            try ca.bundle.parseCert(testing.allocator, 0, 0);
        }
        ca.scanned = true;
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
fn expectSoon(io: std.Io, value: *const std.atomic.Value(u64), want: u64) !void {
    for (0..400) |_| {
        if (value.load(.acquire) == want) return;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try testing.expectEqual(want, value.load(.acquire));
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

    // The second: no deadline at all, so QUIC's own timers are the only bound.
    for ([_]u32{ 5000, 0 }) |timeout_ms| {
        var rig: Rig = undefined;
        try rig.init(io, .{ .mode = .silent, .timeout_ms = timeout_ms });
        defer rig.deinit(io);
        rig.stub.idle_ms = 150;
        try rig.start(io);
        const t0 = Clock.Timestamp.now(io, .awake);
        try testing.expectError(error.Timeout, rig.r.query("example.com", .a));
        try testing.expect(elapsedMs(io, t0) < 3000);
        try testing.expectEqual(@as(u32, 1), rig.stub.queries.load(.acquire));
        try rig.expectServerSound(io);
    }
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
    rig.r.dot_ca.scanned = false;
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
    rig.r.dot_ca.scanned = false;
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
