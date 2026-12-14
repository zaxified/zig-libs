// SPDX-License-Identifier: MIT

//! `conn.connect` with TLS against a scripted server on loopback that runs
//! the collection's own TLS 1.3 server (`tlsserver`, a test dependency).
//! It covers the guards that need a handshake:
//! - roots present → the chain is verified (in memory: `Options.roots`);
//! - the verify-full host check;
//! - direct negotiation and its ALPN;
//! - a client certificate under `sslcertmode=require`;
//! - CRLs, the key-log writer.
//!
//! The live matrix against libpq covers the same with PostgreSQL itself
//! (`tools/interop.zig`).

const std = @import("std");
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const keycodec = @import("keycodec");
const conn = @import("conn.zig");
const tc = @import("test_config.zig");
const config = @import("config.zig");
const conninfo = @import("conninfo.zig");

const testing = std.testing;
const net = std.Io.net;
const Certificate = std.crypto.Certificate;

const tls_dir = "testdata/tls/";
const fx = struct {
    const ca = @embedFile(tls_dir ++ "ca.pem");
    const otherca = @embedFile(tls_dir ++ "otherca.pem");
    const server_cert = @embedFile(tls_dir ++ "server.pem");
    const server_key = @embedFile(tls_dir ++ "server.key");
    const client_cert = @embedFile(tls_dir ++ "client.pem");
    const client_key = @embedFile(tls_dir ++ "client.key");
    const revoked_crl = @embedFile(tls_dir ++ "revoked.crl");
    const ca_crl = @embedFile(tls_dir ++ "ca.crl");
};

inline fn msg(comptime tag: u8, comptime payload: []const u8) []const u8 {
    comptime {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, payload.len + 4, .big);
        return &[_]u8{tag} ++ len ++ payload[0..payload.len].*;
    }
}

const trust_ok = msg('R', "\x00\x00\x00\x00") ++ msg('S', "server_version\x0019.0\x00") ++
    msg('K', "\x00\x00\x30\x39\x01\x02\x03\x04") ++ msg('Z', "I");

const Server = struct {
    io: std.Io,
    listener: net.Server,
    thread: ?std.Thread = null,
    direct: bool,
    alpn: []const []const u8,
    /// Ask for a client certificate (optional).
    request_cert: bool,
    // Results, read after `finish`.
    handshake_ok: bool = false,
    got_client_cert: bool = false,
    startup_seen: bool = false,
    /// Sent after startup, after `later_ms`.
    later: []const u8 = "",
    later_ms: u32 = 0,
    /// What the server answers to the startup packet.
    reply: []const u8 = trust_ok,
    /// The first message is a CancelRequest: read it, answer nothing and close
    /// without a close_notify.
    cancel: bool = false,
    /// After the reply, read one more message (a SASLInitialResponse) and keep
    /// its tag and body.
    read_reply: bool = false,
    cancel_seen: bool = false,
    sni: [64]u8 = undefined,
    sni_len: ?usize = null,
    reply_tag: u8 = 0,
    reply_body: [128]u8 = undefined,
    reply_body_len: usize = 0,

    const StartOptions = struct {
        direct: bool = false,
        alpn: []const []const u8 = &.{"postgresql"},
        request_cert: bool = false,
        later: []const u8 = "",
        later_ms: u32 = 0,
        reply: []const u8 = trust_ok,
        cancel: bool = false,
        read_reply: bool = false,
    };

    fn start(s: *Server, io: std.Io, opts: StartOptions) !void {
        const ip = try net.IpAddress.parse("127.0.0.1", 0);
        s.* = .{ .io = io, .direct = opts.direct, .alpn = opts.alpn, .request_cert = opts.request_cert, .later = opts.later, .later_ms = opts.later_ms, .reply = opts.reply, .cancel = opts.cancel, .read_reply = opts.read_reply, .listener = ip.listen(io, .{ .reuse_address = true }) catch |e|
            return testkit.loopbackSkip("listen failed ({t})", .{e}) };
        s.thread = try std.Thread.spawn(.{ .stack_size = 8 << 20 }, run, .{s});
    }

    fn port(s: *const Server) u16 {
        return s.listener.socket.address.getPort();
    }

    fn finish(s: *Server) void {
        s.thread.?.join();
        s.listener.deinit(s.io);
    }

    fn run(s: *Server) void {
        const stream = s.listener.accept(s.io) catch return;
        defer stream.close(s.io);
        s.serve(stream) catch {};
    }

    fn nowMs(_: ?*anyopaque) i64 {
        return 1_800_000_000_000; // 2027
    }

    fn serve(s: *Server, stream: net.Stream) !void {
        const gpa = std.heap.page_allocator; // global-alloc-ok: the server thread outlives no test; testing.allocator is not thread-safe here
        var rbuf: [tlsserver.record.max_record_len + 1024]u8 = undefined;
        var r = stream.reader(s.io, &rbuf);
        if (!s.direct) {
            const req = try r.interface.takeArray(8);
            if (!std.mem.eql(u8, req, "\x00\x00\x00\x08\x04\xd2\x16\x2f")) return error.NotSslRequest;
            var one: [1]u8 = .{'S'};
            var plain_w = stream.writer(s.io, &.{});
            try plain_w.interface.writeAll(&one);
            try plain_w.interface.flush();
        }
        var pair: tlsserver.CertKeyPair = undefined;
        try pair.fromPem(gpa, fx.server_cert, fx.server_key);
        defer pair.deinit(gpa);
        const ck = pair.certifiedKey();
        var prng: std.Random.DefaultPrng = .init(42);
        // The client CA, for an optional client certificate.
        var ca_der_buf: [2048]u8 = undefined;
        var it = keycodec.pem.Iterator.init(fx.ca);
        const ca_der = try (try it.next()).?.decode(&ca_der_buf);
        const anchors = [_][]const u8{ca_der};
        const verifier: tlsserver.X509Verifier = .{ .gpa = gpa, .anchors = &anchors };
        const auth: tlsserver.ClientAuth = .{ .verifier = verifier.verifier(), .mandatory = false, .clock = .{ .now_ms = nowMs } };
        const cfg: tlsserver.Config = .{
            .certificate = .{ .fixed = &ck },
            .random = prng.random(),
            .alpn_protocols = s.alpn,
            .client_auth = if (s.request_cert) &auth else null,
        };
        const out_len = tlsserver.server.minOutputLen(&cfg, &ck);
        const wbuf = try gpa.alloc(u8, out_len);
        defer gpa.free(wbuf);
        var w = stream.writer(s.io, wbuf);
        const joiner = try gpa.alloc(u8, tlsserver.inbound.Joiner.bufferLen(tlsserver.inbound.default_max_message));
        defer gpa.free(joiner);
        var c = tlsserver.Connection.init(&cfg, &r.interface, &w.interface, joiner);
        defer c.deinit();
        const peer = try gpa.alloc(u8, tlsserver.server.peerBufferLen(auth.max_leaf_len));
        defer gpa.free(peer);
        if (s.request_cert) c.server.setPeerBuffer(peer);
        try c.handshake();
        s.handshake_ok = true;
        s.got_client_cert = c.server.peerCertificate() != null;
        if (c.server.serverName()) |name| {
            const n = @min(name.len, s.sni.len);
            @memcpy(s.sni[0..n], name[0..n]);
            s.sni_len = n;
        }
        const rd = c.reader();
        const len = try rd.takeInt(u32, .big);
        _ = try rd.take(len - 4);
        s.startup_seen = true;
        if (s.cancel) {
            s.cancel_seen = true;
            return;
        }
        try c.writer().writeAll(s.reply);
        try c.flush();
        if (s.read_reply) {
            s.reply_tag = try rd.takeByte();
            const plen = try rd.takeInt(u32, .big);
            const body = try rd.take(plen - 4);
            s.reply_body_len = @min(body.len, s.reply_body.len);
            @memcpy(s.reply_body[0..s.reply_body_len], body[0..s.reply_body_len]);
            // The client waits for the next message: close, as the client hangs up on an error.
            return;
        }
        if (s.later.len != 0) {
            try s.io.sleep(.fromMilliseconds(s.later_ms), .awake);
            try c.writer().writeAll(s.later);
            try c.flush();
        }
        // Until the client hangs up.
        _ = rd.discardRemaining() catch {};
    }
};

fn connectTo(io: std.Io, info: []const u8, options: anytype) !*conn.Conn {
    var p = try conninfo.parse(testing.allocator, info);
    defer p.deinit();
    var r = try config.resolve(testing.allocator, &p, .none, null);
    defer r.deinit();
    return tc.connect(testing.allocator, io, &r, options, null);
}

fn bundleOf(pem: []const u8) !Certificate.Bundle {
    var b: Certificate.Bundle = .empty;
    errdefer b.deinit(testing.allocator);
    var it = keycodec.pem.Iterator.init(pem);
    const blk = (try it.next()).?;
    const bound = blk.decodedLenBound();
    try b.bytes.ensureUnusedCapacity(testing.allocator, bound);
    const start: u32 = @intCast(b.bytes.items.len);
    const der = try blk.decode(b.bytes.unusedCapacitySlice()[0..bound]);
    b.bytes.items.len += der.len;
    try b.parseCert(testing.allocator, start, 0);
    return b;
}

/// One connect against one TLS server; returns the connect's result after
/// the server finished (`c` closed when it came up).
fn once(io: std.Io, srv_opts: Server.StartOptions, comptime fmt: []const u8, options: anytype) !struct { anyerror!bool, Server } {
    var s: Server = undefined;
    try s.start(io, srv_opts);
    var buf: [256]u8 = undefined;
    const info = try std.fmt.bufPrint(&buf, fmt, .{s.port()});
    const got = connectTo(io, info, options);
    var ssl = false;
    if (got) |c| {
        ssl = c.sslInUse();
        try testing.expect(c.peer_certificate != null);
        c.close();
    } else |_| {}
    s.finish();
    return .{ if (got) |_| ssl else |e| e, s };
}

test "TLS: roots in memory verify the chain; another CA's are refused" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var ca = try bundleOf(fx.ca);
    defer ca.deinit(testing.allocator);
    var other = try bundleOf(fx.otherca);
    defer other.deinit(testing.allocator);
    {
        const res, const s = try once(io, .{}, "host=localhost hostaddr=127.0.0.1 port={d} sslmode=verify-full user=u", .{ .roots = &ca });
        try testing.expect(try res);
        try testing.expect(s.handshake_ok and s.startup_seen);
    }
    {
        const res, _ = try once(io, .{}, "host=localhost hostaddr=127.0.0.1 port={d} sslmode=require user=u", .{ .roots = &other });
        try testing.expectError(error.ServerCertificateInvalid, res);
    }
    // require without roots: no verification at all.
    {
        const res, _ = try once(io, .{}, "host=localhost hostaddr=127.0.0.1 port={d} sslmode=require user=u", .{});
        try testing.expect(try res);
    }
}

test "TLS: verify-full checks host, not hostaddr" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var ca = try bundleOf(fx.ca);
    defer ca.deinit(testing.allocator);
    const res, _ = try once(io, .{}, "host=db.example.com hostaddr=127.0.0.1 port={d} sslmode=verify-full user=u", .{ .roots = &ca });
    try testing.expectError(error.ServerNameMismatch, res);
    // verify-ca does not look at the name.
    const res2, _ = try once(io, .{}, "host=db.example.com hostaddr=127.0.0.1 port={d} sslmode=verify-ca user=u", .{ .roots = &ca });
    try testing.expect(try res2);
}

test "TLS: direct negotiation needs the server's ALPN answer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        const res, const s = try once(io, .{ .direct = true }, "host=127.0.0.1 port={d} sslmode=require sslnegotiation=direct user=u", .{});
        try testing.expect(try res);
        try testing.expect(s.startup_seen);
    }
    {
        const res, _ = try once(io, .{ .direct = true, .alpn = &.{} }, "host=127.0.0.1 port={d} sslmode=require sslnegotiation=direct user=u", .{});
        try testing.expectError(error.DirectSslWithoutAlpn, res);
    }
}

test "TLS: sslcertmode=require, with and without a certificate to send" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var kp: tlsclient.ClientKeyPair = undefined;
    try kp.fromPem(testing.allocator, fx.client_cert, fx.client_key, null);
    defer kp.deinit(testing.allocator);
    {
        const res, const s = try once(io, .{ .request_cert = true }, "host=127.0.0.1 port={d} sslmode=require sslcertmode=require user=u", .{ .client_certificate = &kp });
        try testing.expect(try res);
        try testing.expect(s.got_client_cert);
    }
    {
        const res, const s = try once(io, .{ .request_cert = true }, "host=127.0.0.1 port={d} sslmode=require sslcertmode=require user=u", .{});
        try testing.expectError(error.ClientCertificateNotSent, res);
        try testing.expect(!s.got_client_cert);
    }
    {
        // The server asks for none.
        const res, _ = try once(io, .{}, "host=127.0.0.1 port={d} sslmode=require sslcertmode=require user=u", .{ .client_certificate = &kp });
        try testing.expectError(error.ServerDidNotRequestCertificate, res);
    }
    {
        // allow: sent when asked.
        const res, const s = try once(io, .{ .request_cert = true }, "host=127.0.0.1 port={d} sslmode=require user=u", .{ .client_certificate = &kp });
        try testing.expect(try res);
        try testing.expect(s.got_client_cert);
    }
}

test "TLS: CRLs in memory, and the key-log writer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var ca = try bundleOf(fx.ca);
    defer ca.deinit(testing.allocator);
    var b1: [2048]u8 = undefined;
    var b2: [2048]u8 = undefined;
    var it1 = keycodec.pem.Iterator.init(fx.revoked_crl);
    const revoked = try (try it1.next()).?.decode(&b1);
    var it2 = keycodec.pem.Iterator.init(fx.ca_crl);
    const good = try (try it2.next()).?.decode(&b2);
    // Typed slices: an `&.{…}` tuple passed through `tc`'s anytype becomes
    // a slice only inside it, of a temporary that is gone afterwards.
    const revoked_list = [_][]const u8{revoked};
    const good_list = [_][]const u8{good};
    {
        const res, _ = try once(io, .{}, "host=127.0.0.1 port={d} sslmode=verify-ca user=u", .{ .roots = &ca, .crls = &revoked_list });
        try testing.expectError(error.CertificateRevoked, res);
    }
    var log: std.Io.Writer.Allocating = .init(testing.allocator);
    defer log.deinit();
    {
        const res, _ = try once(io, .{}, "host=127.0.0.1 port={d} sslmode=verify-ca user=u", .{ .roots = &ca, .crls = &good_list, .key_log = &log.writer });
        try testing.expect(try res);
    }
    for ([_][]const u8{ "CLIENT_HANDSHAKE_TRAFFIC_SECRET ", "SERVER_HANDSHAKE_TRAFFIC_SECRET ", "CLIENT_TRAFFIC_SECRET_0 ", "SERVER_TRAFFIC_SECRET_0 " }) |label| {
        try testing.expect(std.mem.indexOf(u8, log.written(), label) != null);
    }
}

test "TLS: waitNotification takes a NOTIFY from a record received while waiting" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var s: Server = undefined;
    try s.start(io, .{ .later = msg('A', "\x00\x00\x30\x39ch\x00over tls\x00"), .later_ms = 150 });
    var buf: [256]u8 = undefined;
    const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} user=u sslmode=require", .{s.port()}), .{});
    var n = (try c.waitNotification(.fromSeconds(5))).?;
    try testing.expectEqualStrings("over tls", n.payload);
    n.deinit(testing.allocator);
    try testing.expect((try c.waitNotification(.fromMilliseconds(30))) == null);
    c.close();
    s.finish();
}

test "TLS: a message of about 70 kB is taken by isBusy + consumeInput without stalling" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // RowDescription (one text column), one DataRow of 70 000 bytes, the
    // completion and ReadyForQuery, sent at once after startup.
    const rd = msg('T', "\x00\x01" ++ "t\x00" ++ "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x19" ++ "\xff\xff" ++ "\xff\xff\xff\xff" ++ "\x00\x00");
    const value_len = 70_000;
    var reply: std.ArrayList(u8) = .empty;
    defer reply.deinit(testing.allocator);
    try reply.appendSlice(testing.allocator, rd);
    var head: [11]u8 = undefined;
    head[0] = 'D';
    std.mem.writeInt(u32, head[1..5], 4 + 2 + 4 + value_len, .big);
    std.mem.writeInt(u16, head[5..7], 1, .big);
    std.mem.writeInt(u32, head[7..11], value_len, .big);
    try reply.appendSlice(testing.allocator, &head);
    try reply.appendNTimes(testing.allocator, 'v', value_len);
    try reply.appendSlice(testing.allocator, msg('C', "SELECT 1\x00") ++ msg('Z', "I"));
    var s: Server = undefined;
    try s.start(io, .{ .later = reply.items, .later_ms = 100 });
    var buf: [256]u8 = undefined;
    const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} user=u sslmode=require", .{s.port()}), .{});
    try conn.libpq.sendQuery(c, "SELECT repeat('v', 70000)");
    const t0 = std.Io.Clock.awake.now(io);
    while (try conn.libpq.isBusy(c)) {
        try conn.libpq.consumeInput(c, .fromMilliseconds(200));
        if (t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() > 5000) return error.TestStalled;
    }
    var r = (try conn.libpq.getResult(c)).?;
    defer r.deinit();
    try testing.expectEqual(@as(usize, value_len), r.value(0, 0).?.len);
    c.close();
    s.finish();
}

// ── mutation run 2026-11-30, batch B: queries and replies (part X) ──

const x_rd = "\x00\x01" ++ "n\x00" ++ "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x17" ++ "\x00\x04" ++ "\xff\xff\xff\xff" ++ "\x00\x00";
const x_one_row = msg('T', x_rd) ++ msg('D', "\x00\x01\x00\x00\x00\x0242") ++ msg('C', "SELECT 1\x00");

const XStep = union(enum) {
    /// One flush: one record, or several for more than a record's worth.
    send: []const u8,
    sleep: u32,
    /// One frontend message, whatever it is (its body is skipped).
    read_message,
    /// Bytes straight onto the socket, past the TLS layer.
    raw: []const u8,
};

/// What `XServer` plays on one accepted connection, after the handshake and
/// the startup packet.
const XConn = struct {
    /// false: no SSLRequest comes (a retry in plaintext).
    tls: bool = true,
    reply: []const u8 = trust_ok,
    steps: []const XStep = &.{},
};

/// A TLS (or, per connection, plaintext) server that plays a script per
/// connection and records whether the client ended its TLS session with
/// close_notify.
const XServer = struct {
    io: std.Io,
    listener: net.Server,
    thread: ?std.Thread = null,
    conns: []const XConn,
    stop: std.atomic.Value(bool) = .init(false),
    /// The client's session ended with close_notify, per connection.
    clean: [4]bool = @splat(false),

    fn start(s: *XServer, io: std.Io, conns: []const XConn) !void {
        const ip = try net.IpAddress.parse("127.0.0.1", 0);
        s.* = .{ .io = io, .conns = conns, .listener = ip.listen(io, .{ .reuse_address = true }) catch |e|
            return testkit.loopbackSkip("listen failed ({t})", .{e}) };
        s.thread = try std.Thread.spawn(.{ .stack_size = 8 << 20 }, run, .{s});
    }

    fn port(s: *const XServer) u16 {
        return s.listener.socket.address.getPort();
    }

    fn finish(s: *XServer) void {
        s.stop.store(true, .release);
        if (net.IpAddress.parse("127.0.0.1", s.port())) |ip| {
            if (ip.connect(s.io, .{ .mode = .stream })) |c| c.close(s.io) else |_| {}
        } else |_| {}
        s.thread.?.join();
        s.listener.deinit(s.io);
    }

    fn run(s: *XServer) void {
        for (s.conns, 0..) |_, i| {
            const stream = s.listener.accept(s.io) catch return;
            defer stream.close(s.io);
            if (s.stop.load(.acquire)) return;
            s.serve(i, stream) catch {};
        }
    }

    fn serve(s: *XServer, i: usize, stream: net.Stream) !void {
        const gpa = std.heap.page_allocator; // global-alloc-ok: the server thread outlives no test; testing.allocator is not thread-safe here
        const cn = s.conns[i];
        var rbuf: [tlsserver.record.max_record_len + 1024]u8 = undefined;
        var r = stream.reader(s.io, &rbuf);
        if (!cn.tls) {
            var wbuf: [1024]u8 = undefined;
            var w = stream.writer(s.io, &wbuf);
            const len = try r.interface.takeInt(u32, .big);
            _ = try r.interface.take(len - 4);
            try w.interface.writeAll(cn.reply);
            try w.interface.flush();
            for (cn.steps) |st| switch (st) {
                .send => |b| {
                    try w.interface.writeAll(b);
                    try w.interface.flush();
                },
                .sleep => |ms| try s.io.sleep(.fromMilliseconds(ms), .awake),
                .read_message => {
                    _ = try r.interface.takeByte();
                    const n = try r.interface.takeInt(u32, .big);
                    try r.interface.discardAll(n - 4);
                },
                .raw => |b| {
                    try w.interface.writeAll(b);
                    try w.interface.flush();
                },
            };
            _ = r.interface.discardRemaining() catch {};
            return;
        }
        const req = try r.interface.takeArray(8);
        if (!std.mem.eql(u8, req, "\x00\x00\x00\x08\x04\xd2\x16\x2f")) return error.NotSslRequest;
        var one: [1]u8 = .{'S'};
        var plain_w = stream.writer(s.io, &.{});
        try plain_w.interface.writeAll(&one);
        try plain_w.interface.flush();
        var pair: tlsserver.CertKeyPair = undefined;
        try pair.fromPem(gpa, fx.server_cert, fx.server_key);
        defer pair.deinit(gpa);
        const ck = pair.certifiedKey();
        var prng: std.Random.DefaultPrng = .init(42);
        const cfg: tlsserver.Config = .{
            .certificate = .{ .fixed = &ck },
            .random = prng.random(),
            .alpn_protocols = &.{"postgresql"},
            .client_auth = null,
        };
        const out_len = tlsserver.server.minOutputLen(&cfg, &ck);
        const wbuf = try gpa.alloc(u8, out_len);
        defer gpa.free(wbuf);
        var w = stream.writer(s.io, wbuf);
        const joiner = try gpa.alloc(u8, tlsserver.inbound.Joiner.bufferLen(tlsserver.inbound.default_max_message));
        defer gpa.free(joiner);
        var c = tlsserver.Connection.init(&cfg, &r.interface, &w.interface, joiner);
        defer c.deinit();
        try c.handshake();
        const rd = c.reader();
        const len = try rd.takeInt(u32, .big);
        _ = try rd.take(len - 4);
        try c.writer().writeAll(cn.reply);
        try c.flush();
        for (cn.steps) |st| switch (st) {
            .send => |b| {
                try c.writer().writeAll(b);
                try c.flush();
            },
            .sleep => |ms| try s.io.sleep(.fromMilliseconds(ms), .awake),
            .read_message => {
                _ = try rd.takeByte();
                const n = try rd.takeInt(u32, .big);
                try rd.discardAll(n - 4);
            },
            .raw => |b| {
                var raw_w = stream.writer(s.io, &.{});
                try raw_w.interface.writeAll(b);
                try raw_w.interface.flush();
            },
        };
        // Until the client hangs up: with close_notify, or without.
        if (rd.discardRemaining()) |_| s.clean[i] = true else |_| {}
    }
};

fn xConnect(io: std.Io, s: *const XServer, comptime mode: []const u8) !*conn.Conn {
    var buf: [256]u8 = undefined;
    return connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} user=u sslmode=" ++ mode, .{s.port()}), .{});
}

inline fn xtSince(io: std.Io, t0: std.Io.Timestamp) i64 {
    return t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
}

const XStatus = @import("query.zig").Status;

fn xExpectNext(c: *conn.Conn, status: XStatus) !void {
    var r = (try conn.libpq.getResult(c)) orelse return error.TestUnexpectedResult;
    defer r.deinit();
    try testing.expectEqual(status, r.status);
}

test "TLS: close ends the session with close_notify" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var s: XServer = undefined;
    try s.start(io, &.{.{}});
    const c = try xConnect(io, &s, "require");
    try testing.expect(c.sslInUse());
    c.close();
    s.finish();
    try testing.expect(s.clean[0]);
}

test "TLS: sslmode=prefer goes on in plaintext after an error behind the handshake; no trace of the TLS session is left" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var s: XServer = undefined;
    try s.start(io, &.{
        .{ .reply = msg('E', "SFATAL\x00VFATAL\x00C28000\x00Mpg_hba.conf rejects\x00\x00") },
        .{ .tls = false },
    });
    const c = try xConnect(io, &s, "prefer");
    try testing.expect(!c.sslInUse());
    try testing.expectEqualStrings("19.0", c.parameter("server_version").?);
    c.close();
    s.finish();
}

/// A connection with a result received and not taken, and two more records
/// (a NOTIFY, a ReadyForQuery) that arrived with it and were not decrypted.
fn xBurst(io: std.Io, s: *XServer) !*conn.Conn {
    try s.start(io, &.{.{ .steps = &.{
        .{ .send = x_one_row },
        .{ .send = msg('A', "\x00\x00\x00\x01ch\x00n1\x00") },
        .{ .send = msg('Z', "I") },
    } }});
    const c = try xConnect(io, s, "require");
    try conn.libpq.sendQuery(c, "SELECT 42");
    // Everything has arrived before the first read takes it.
    try io.sleep(.fromMilliseconds(250), .awake);
    try xExpectNext(c, .tuples_ok);
    return c;
}

test "TLS: records already received are decrypted first by isBusy, nextNotification and consumeInput" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var s: XServer = undefined;
        const c = try xBurst(io, &s);
        // The ReadyForQuery is in a record received: not busy.
        try testing.expect(!(try conn.libpq.isBusy(c)));
        c.close();
        s.finish();
    }
    {
        var s: XServer = undefined;
        const c = try xBurst(io, &s);
        var n = (try c.nextNotification()).?;
        try testing.expectEqualStrings("n1", n.payload);
        n.deinit(testing.allocator);
        c.close();
        s.finish();
    }
    {
        var s: XServer = undefined;
        const c = try xBurst(io, &s);
        // Something is there to take: no waiting for more.
        const t0 = std.Io.Clock.awake.now(io);
        try conn.libpq.consumeInput(c, .fromMilliseconds(400));
        try testing.expect(xtSince(io, t0) < 200);
        try testing.expect(!(try conn.libpq.isBusy(c)));
        c.close();
        s.finish();
    }
}

test "TLS: consumeInput takes what it waited for; a second call finds nothing and waits" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var s: XServer = undefined;
    try s.start(io, &.{.{ .steps = &.{
        .{ .sleep = 100 },
        .{ .send = msg('A', "\x00\x00\x00\x01ch\x00x\x00") },
    } }});
    const c = try xConnect(io, &s, "require");
    try conn.libpq.consumeInput(c, .fromSeconds(5));
    const t0 = std.Io.Clock.awake.now(io);
    try conn.libpq.consumeInput(c, .fromMilliseconds(200));
    try testing.expect(xtSince(io, t0) >= 150);
    var n = (try c.nextNotification()).?;
    try testing.expectEqualStrings("x", n.payload);
    n.deinit(testing.allocator);
    c.close();
    s.finish();
}

/// A DataRow of one value whose message has `payload_len` payload bytes.
fn xRow(gpa: std.mem.Allocator, payload_len: usize) ![]u8 {
    const out = try gpa.alloc(u8, 5 + payload_len);
    out[0] = 'D';
    std.mem.writeInt(u32, out[1..5], @intCast(payload_len + 4), .big);
    std.mem.writeInt(u16, out[5..7], 1, .big);
    std.mem.writeInt(u32, out[7..11], @intCast(payload_len - 6), .big);
    @memset(out[11..], 'v');
    return out;
}

test "TLS: with a result waiting, more records than the plaintext buffer holds stay encrypted, nothing breaks" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const row_len = 16_000;
    const rows = 8;
    const row = try xRow(testing.allocator, row_len);
    defer testing.allocator.free(row);
    var steps: [rows + 3]XStep = undefined;
    steps[0] = .{ .send = x_one_row };
    steps[1] = .{ .send = msg('T', x_rd) };
    for (steps[2 .. 2 + rows]) |*st| st.* = .{ .send = row };
    steps[2 + rows] = .{ .send = msg('C', "SELECT 8\x00") ++ msg('Z', "I") };
    var s: XServer = undefined;
    try s.start(io, &.{.{ .steps = &steps }});
    const c = try xConnect(io, &s, "require");
    try conn.libpq.sendQuery(c, "SELECT 1; SELECT 2");
    try io.sleep(.fromMilliseconds(300), .awake);
    // The first result is ready and not taken, so what follows is not parsed
    // and stays in the buffer: more than the plaintext buffer can take.
    try testing.expect((try c.waitNotification(.fromMilliseconds(300))) == null);
    try testing.expect(!c.broken);
    // The decrypting stopped with room for no whole record, records left.
    try testing.expect(c.reader().bufferedLen() > 65_536);
    try xExpectNext(c, .tuples_ok);
    var r = (try conn.libpq.getResult(c)).?;
    defer r.deinit();
    try testing.expectEqual(XStatus.tuples_ok, r.status);
    try testing.expectEqual(@as(usize, rows), r.ntuples);
    try testing.expect((try conn.libpq.getResult(c)) == null);
    c.close();
    s.finish();
}

test "TLS: a request sent while a message is half received does not touch the half received message" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const notify = msg('A', "\x00\x00\x00\x01ch\x00hi\x00");
    var s: XServer = undefined;
    try s.start(io, &.{.{ .steps = &.{
        .{ .send = notify[0..8] },
        .read_message,
        .{ .send = notify[8..] ++ x_one_row ++ msg('Z', "I") },
    } }});
    const c = try xConnect(io, &s, "require");
    // The first 8 bytes wait, decrypted, in the read buffer.
    try conn.libpq.consumeInput(c, .fromSeconds(5));
    try testing.expect(c.reader().bufferedLen() >= 8);
    // A query long enough to cover whatever the buffers' layout puts there.
    const sql = try testing.allocator.alloc(u8, 8000);
    defer testing.allocator.free(sql);
    @memset(sql, 'a');
    try conn.libpq.sendQuery(c, sql);
    try xExpectNext(c, .tuples_ok);
    try testing.expect((try conn.libpq.getResult(c)) == null);
    var n = (try c.nextNotification()).?;
    try testing.expectEqualStrings("hi", n.payload);
    n.deinit(testing.allocator);
    c.close();
    s.finish();
}

const x_zeros19: [19]u8 = @splat(0);

test "TLS: a record header that cannot be a record breaks the connection at once; a record one byte short is waited for" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        // An application-data record of length 0: less than the AEAD tag alone.
        var s: XServer = undefined;
        try s.start(io, &.{.{ .steps = &.{.{ .raw = "\x17\x03\x03\x00\x00" }} }});
        const c = try xConnect(io, &s, "require");
        // The bytes are read, then taken for what they are: no waiting for a body.
        try conn.libpq.consumeInput(c, .fromSeconds(5));
        try testing.expect(c.broken);
        c.close();
        s.finish();
    }
    {
        // A header announcing 20 bytes and 19 of them: nothing to decrypt yet,
        // and nothing to wait for in the call. The pause before them keeps them out
        // of the connect's last read: the call would then rightly wait for more.
        var s: XServer = undefined;
        try s.start(io, &.{.{ .steps = &.{
            .{ .sleep = 200 },
            .{ .raw = "\x17\x03\x03\x00\x14" ++ &x_zeros19 },
            .{ .sleep = 800 },
            .{ .raw = "\x00" },
        } }});
        const c = try xConnect(io, &s, "require");
        const t0 = std.Io.Clock.awake.now(io);
        try conn.libpq.consumeInput(c, .fromSeconds(5));
        try testing.expect(xtSince(io, t0) < 600);
        try testing.expect(!c.broken);
        c.close();
        s.finish();
    }
}

// ── mutation run 2026-11-30, batch B: connecting, TLS, cancel (part Y) ──

test "TLS: SNI carries a host name and no address; the certificate flags follow the server's request" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        _, const s = try once(io, .{}, "host=localhost hostaddr=127.0.0.1 port={d} sslmode=require user=u", .{});
        try testing.expectEqualStrings("localhost", s.sni[0..s.sni_len.?]);
    }
    {
        _, const s = try once(io, .{}, "host=127.0.0.1 port={d} sslmode=require user=u", .{});
        try testing.expect(s.sni_len == null);
    }
    var kp: tlsclient.ClientKeyPair = undefined;
    try kp.fromPem(testing.allocator, fx.client_cert, fx.client_key, null);
    defer kp.deinit(testing.allocator);
    // A certificate in hand, none asked for: none sent (libpq's ssl_cert_sent).
    inline for (.{ false, true }) |asked| {
        var s: Server = undefined;
        try s.start(io, .{ .request_cert = asked });
        var buf: [256]u8 = undefined;
        const c = try connectTo(io, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=require user=u", .{s.port()}), .{ .client_certificate = &kp });
        try testing.expectEqual(asked, c.cert_requested);
        try testing.expectEqual(asked, c.cert_sent);
        c.close();
        s.finish();
    }
}

test "TLS: protocol version bounds reach the handshake" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // The server speaks TLS 1.3 only: a client held to 1.2 fails the handshake; below 1.2 it cannot start.
    {
        const res, _ = try once(io, .{}, "host=127.0.0.1 port={d} sslmode=require ssl_max_protocol_version=TLSv1.2 user=u", .{});
        try testing.expectError(error.TlsHandshakeFailed, res);
    }
    {
        const res, _ = try once(io, .{}, "host=127.0.0.1 port={d} sslmode=require ssl_min_protocol_version=TLSv1 ssl_max_protocol_version=TLSv1.1 user=u", .{});
        try testing.expectError(error.TlsVersionUnsupported, res);
    }
    // A minimum below 1.2 is raised to 1.2 (SPEC), one of 1.3 is kept.
    inline for (.{ "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3" }) |min| {
        const res, _ = try once(io, .{}, "host=127.0.0.1 port={d} sslmode=require ssl_min_protocol_version=" ++ min ++ " user=u", .{});
        try testing.expect(try res);
    }
}

test "TLS: sslrootcert=system without a store handed over fails the connect" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const res, _ = try once(io, .{}, "host=127.0.0.1 port={d} sslmode=verify-full sslrootcert=system user=u", .{});
    try testing.expectError(error.SystemRootCertificatesUnavailable, res);
}

test "TLS: a server starting up or refusing: what the attempt kept (the certificate) is given back" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const starting = comptime msg('E', "SFATAL\x00VFATAL\x00C57P03\x00Mthe database system is starting up\x00\x00");
    const refused = comptime msg('E', "SFATAL\x00VFATAL\x00C28000\x00Mno pg_hba.conf entry\x00\x00");
    inline for (.{ starting, refused }) |reply| {
        const res, const s = try once(io, .{ .reply = reply }, "host=127.0.0.1 port={d} sslmode=require user=u", .{});
        try testing.expectError(error.ServerError, res);
        try testing.expect(s.startup_seen);
    }
}

test "TLS: a cancel goes over TLS; the server closing without close_notify is its answer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var s: Server = undefined;
    try s.start(io, .{ .cancel = true });
    var buf: [128]u8 = undefined;
    var p = try conninfo.parse(testing.allocator, try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} sslmode=require user=u", .{s.port()}));
    defer p.deinit();
    var r = try config.resolve(testing.allocator, &p, .none, null);
    defer r.deinit();
    var tok: conn.CancelToken = .{ .host_index = 0, .pid = 7, .key_len = 4, .peer_ip = try net.IpAddress.parse("127.0.0.1", s.port()) };
    tok.key_buf[0..4].* = .{ 1, 2, 3, 4 };
    const got = tc.cancel(testing.allocator, io, &r, .{}, &tok, null);
    s.finish();
    try got;
    try testing.expect(s.cancel_seen);
}

test "TLS: SCRAM-SHA-256-PLUS is chosen when offered, bound to the certificate; channel_binding=disable takes the plain one" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const sasl = comptime msg('R', "\x00\x00\x00\x0aSCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00");
    const Case = struct { extra: []const u8, mech: []const u8, gs2: []const u8 };
    inline for ([_]Case{
        .{ .extra = "", .mech = "SCRAM-SHA-256-PLUS\x00", .gs2 = "p=tls-server-end-point,," },
        .{ .extra = " channel_binding=prefer", .mech = "SCRAM-SHA-256-PLUS\x00", .gs2 = "p=tls-server-end-point,," },
        .{ .extra = " channel_binding=disable", .mech = "SCRAM-SHA-256\x00", .gs2 = "n,," },
    }) |case| {
        const res, const s = try once(io, .{ .reply = sasl, .read_reply = true }, "host=127.0.0.1 port={d} sslmode=require user=u password=pw" ++ case.extra, .{});
        if (res) |_| return error.TestUnexpectedSuccess else |_| {}
        try testing.expectEqual(@as(u8, 'p'), s.reply_tag);
        const body = s.reply_body[0..s.reply_body_len];
        try testing.expect(std.mem.startsWith(u8, body, case.mech));
        // The mechanism, an Int32 length, then the client-first-message.
        try testing.expect(std.mem.startsWith(u8, body[case.mech.len + 4 ..], case.gs2));
    }
}

test "mutation 2026-12-03: sslAttribute names this module's TLS client and the protocol version" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var s: XServer = undefined;
    try s.start(io, &.{.{}});
    const c = try xConnect(io, &s, "require");
    try testing.expectEqualStrings(conn.ssl_library, c.sslAttribute("library").?);
    try testing.expectEqualStrings("TLSv1.3", c.sslAttribute("protocol").?);
    c.close();
    s.finish();
}

test "mutation 2026-12-03: sslAttribute answers every name it lists, from the connection's facts" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var s: XServer = undefined;
    try s.start(io, &.{.{}});
    const c = try xConnect(io, &s, "require");
    for (conn.ssl_attribute_names) |name| try testing.expect(c.sslAttribute(name) != null);
    try testing.expectEqual(@as(?[]const u8, null), c.sslAttribute("no-such-attribute"));
    try testing.expectEqualStrings("off", c.sslAttribute("compression").?);
    // The client offers ALPN "postgresql" and the server selects it.
    try testing.expectEqualStrings("postgresql", c.sslAttribute("alpn").?);
    try testing.expect(!std.mem.eql(u8, "unknown", c.sslAttribute("cipher").?));
    try testing.expect(!std.mem.eql(u8, "0", c.sslAttribute("key_bits").?));
    // The facts come from `tls_info`: set them and each name follows.
    c.tls_info.cipher_suite = .AES_256_GCM_SHA384;
    try testing.expectEqualStrings("TLS_AES_256_GCM_SHA384", c.sslAttribute("cipher").?);
    try testing.expectEqualStrings("256", c.sslAttribute("key_bits").?);
    c.tls_info.version = .tls_1_2;
    try testing.expectEqualStrings("TLSv1.2", c.sslAttribute("protocol").?);
    c.tls_info.version = .tls_1_1;
    try testing.expectEqualStrings("unknown", c.sslAttribute("protocol").?);
    c.tls_info.version = .tls_1_3;
    try testing.expectEqualStrings("TLSv1.3", c.sslAttribute("protocol").?);
    c.tls_info.alpn_protocol = null;
    try testing.expectEqualStrings("", c.sslAttribute("alpn").?);
    c.close();
    s.finish();
}
