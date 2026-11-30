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

    const StartOptions = struct {
        direct: bool = false,
        alpn: []const []const u8 = &.{"postgresql"},
        request_cert: bool = false,
        later: []const u8 = "",
        later_ms: u32 = 0,
    };

    fn start(s: *Server, io: std.Io, opts: StartOptions) !void {
        const ip = try net.IpAddress.parse("127.0.0.1", 0);
        s.* = .{ .io = io, .direct = opts.direct, .alpn = opts.alpn, .request_cert = opts.request_cert, .later = opts.later, .later_ms = opts.later_ms, .listener = ip.listen(io, .{ .reuse_address = true }) catch |e|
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
        const rd = c.reader();
        const len = try rd.takeInt(u32, .big);
        _ = try rd.take(len - 4);
        s.startup_seen = true;
        try c.writer().writeAll(trust_ok);
        try c.flush();
        if (s.later.len != 0) {
            try s.io.sleep(.fromMilliseconds(s.later_ms), .awake);
            try c.writer().writeAll(s.later);
            try c.flush();
        }
        // Until the client hangs up.
        _ = rd.discardRemaining() catch {};
    }
};

fn connectTo(io: std.Io, info: []const u8, options: conn.Options) !*conn.Conn {
    var p = try conninfo.parse(testing.allocator, info);
    defer p.deinit();
    var r = try config.resolve(testing.allocator, &p, .none, null);
    defer r.deinit();
    return conn.connect(testing.allocator, io, &r, options, null);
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
fn once(io: std.Io, srv_opts: Server.StartOptions, comptime fmt: []const u8, options: conn.Options) !struct { anyerror!bool, Server } {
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
    {
        const res, _ = try once(io, .{}, "host=127.0.0.1 port={d} sslmode=verify-ca user=u", .{ .roots = &ca, .crls = &.{revoked} });
        try testing.expectError(error.CertificateRevoked, res);
    }
    var log: std.Io.Writer.Allocating = .init(testing.allocator);
    defer log.deinit();
    {
        const res, _ = try once(io, .{}, "host=127.0.0.1 port={d} sslmode=verify-ca user=u", .{ .roots = &ca, .crls = &.{good}, .key_log = &log.writer });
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
    try c.sendQuery("SELECT repeat('v', 70000)");
    const t0 = std.Io.Clock.awake.now(io);
    while (try c.isBusy()) {
        try c.consumeInput(.fromMilliseconds(200));
        if (t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() > 5000) return error.TestStalled;
    }
    var r = (try c.getResult()).?;
    defer r.deinit();
    try testing.expectEqual(@as(usize, value_len), r.value(0, 0).?.len);
    c.close();
    s.finish();
}
