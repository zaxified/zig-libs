// SPDX-License-Identifier: MIT

//! NETCONF over TLS (RFC 7589) and Call Home (RFC 8071) over loopback
//! sockets: `tlsclient` on our side, `tlsserver` and `ssh`'s server on the
//! device's. The certificates in `testdata/` were made with OpenSSL (a CA, a
//! server leaf `device1.example`, a client leaf, a self-signed
//! `device2.example`) and are test fixtures, private keys included.

const std = @import("std");
const deadline = @import("deadline");
const tlsclient = @import("tlsclient");
const tlsserver = @import("tlsserver");
const ssh = @import("ssh");
const testkit = @import("testkit");

const callhome = @import("callhome.zig");
const capabilities = @import("capabilities.zig");
const framing = @import("framing.zig");
const client_mod = @import("client.zig");
const TlsTransport = @import("tls.zig").TlsTransport;

const testing = std.testing;
const net = std.Io.net;
const Tls = tlsclient.Client;
const Device = callhome.Device;
const Client = client_mod.Client;

const ca_pem = @embedFile("testdata/ca.crt");
const server_pem = @embedFile("testdata/server.crt");
const server_key = @embedFile("testdata/server.key");
const client_pem = @embedFile("testdata/client.crt");
const client_key = @embedFile("testdata/client.key");
const self_pem = @embedFile("testdata/selfsigned.crt");
const self_key = @embedFile("testdata/selfsigned.key");
const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;

const record_len = tlsserver.record.max_record_len;

fn wallMs(_: ?*anyopaque) i64 {
    return std.Io.Clock.real.now(testing.io).toMilliseconds();
}

/// The device's side of one connection: a TLS server that requires a client
/// certificate and a NETCONF server good enough for a session.
const Box = struct {
    const Script = enum {
        serve,
        /// After the hellos: half a chunk, then the socket is shut down.
        cut_tcp,
        /// After the hellos: half a chunk, then close_notify.
        cut_notify,
        /// After the hellos: nothing, until the peer goes away.
        mute,
    };

    pem: []const u8 = server_pem,
    key: []const u8 = server_key,
    /// Sign the CertificateVerify with a key that is not the certificate's.
    wrong_key: bool = false,
    script: Script = .serve,
    /// Call this port; null: `stream` is handed in by the caller.
    call: ?u16 = null,
    stream: net.Stream = undefined,

    handshake_done: bool = false,
    saw_client_cert: bool = false,
    saw_client_hello_msg: bool = false,
    saw_close_notify: bool = false,
    err: ?anyerror = null,

    fn run(box: *Box) void {
        box.serve() catch |e| {
            box.err = e;
        };
    }

    /// ecdsa_secp256r1_sha256 by a key nobody has a certificate for.
    fn signWithAnotherKey(_: ?*anyopaque, _: u16, message: []const u8, out: []u8) error{SigningFailed}![]const u8 {
        const other = EcdsaP256.KeyPair.generateDeterministic(@splat(9)) catch return error.SigningFailed;
        const sig = other.sign(message, null) catch return error.SigningFailed;
        var der: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
        const bytes = sig.toDer(&der);
        @memcpy(out[0..bytes.len], bytes);
        return out[0..bytes.len];
    }

    fn onClientCert(ctx: ?*const anyopaque, _: []const []const u8, _: i64) tlsserver.clientauth.VerifyError!void {
        const box: *Box = @ptrCast(@alignCast(@constCast(ctx.?)));
        box.saw_client_cert = true;
    }

    fn serve(box: *Box) !void {
        const io = testing.io;
        const gpa = std.heap.page_allocator; // global-alloc-ok: a test's server thread, testing.allocator belongs to the test
        if (box.call) |port| {
            const addr = try net.IpAddress.parse("127.0.0.1", port);
            box.stream = try addr.connect(io, .{ .mode = .stream });
        }
        defer box.stream.close(io);

        var pair: tlsserver.CertKeyPair = undefined;
        try pair.fromPem(gpa, box.pem, box.key);
        defer pair.deinit(gpa);
        var certified = pair.certifiedKey();
        if (box.wrong_key) {
            certified.key = null;
            certified.offload = .{ .schemes = &.{0x0403}, .verify = false };
        }

        var seed: [32]u8 = undefined;
        try io.randomSecure(&seed);
        var csprng: std.Random.DefaultCsprng = .init(seed);
        const auth: tlsserver.ClientAuth = .{
            .verifier = .{ .ctx = box, .verify = onClientCert },
            .clock = .{ .now_ms = wallMs },
        };
        const config: tlsserver.Config = .{
            .certificate = .{ .fixed = &certified },
            .random = csprng.random(),
            .client_auth = &auth,
        };

        const bufs = try gpa.create(struct {
            in: [record_len]u8,
            out: [32 * 1024]u8,
            joiner: [64 * 1024]u8,
            peer: [8 * 1024]u8,
        });
        defer gpa.destroy(bufs);
        var sr = box.stream.reader(io, &bufs.in);
        var sw = box.stream.writer(io, &bufs.out);
        var conn: tlsserver.Connection = .init(&config, &sr.interface, &sw.interface, &bufs.joiner);
        defer conn.deinit();
        if (box.wrong_key) conn.signer = .{ .sign = signWithAnotherKey };
        conn.server.setPeerBuffer(&bufs.peer);
        try conn.handshake();
        box.handshake_done = true;

        var framer: framing.Framer = .init(gpa, .end_of_message, .{});
        defer framer.deinit();
        {
            var aw: std.Io.Writer.Allocating = .init(gpa);
            defer aw.deinit();
            try capabilities.writeHello(&aw.writer, &capabilities.default_client_capabilities, 7);
            var framed: std.Io.Writer.Allocating = .init(gpa);
            defer framed.deinit();
            try framing.writeMessage(&framed.writer, .end_of_message, aw.written());
            try conn.writeAll(framed.written());
        }
        var hello_seen = false;
        while (try conn.read()) |data| {
            try framer.feed(data);
            while (try framer.next()) |msg| {
                if (!hello_seen) {
                    hello_seen = true;
                    box.saw_client_hello_msg = true;
                    try framer.setDialect(.chunked);
                    switch (box.script) {
                        .serve, .mute => {},
                        .cut_tcp => {
                            try conn.writeAll("\n#200\n<rpc-reply");
                            try box.stream.shutdown(io, .both);
                            return;
                        },
                        .cut_notify => {
                            try conn.writeAll("\n#200\n<rpc-reply");
                            try conn.close();
                            return;
                        },
                    }
                    continue;
                }
                if (box.script == .mute) continue;
                const tag = "message-id=\"";
                const start = (std.mem.find(u8, msg, tag) orelse return error.NoMessageId) + tag.len;
                const end = std.mem.findScalarPos(u8, msg, start, '"') orelse return error.NoMessageId;
                var reply_buf: [256]u8 = undefined;
                const reply = try std.mem.print(&reply_buf, "<rpc-reply message-id=\"{s}\" xmlns=\"{s}\"><ok/></rpc-reply>", .{ msg[start..end], capabilities.base_ns });
                var framed: std.Io.Writer.Allocating = .init(gpa);
                defer framed.deinit();
                try framing.writeMessage(&framed.writer, .chunked, reply);
                try conn.writeAll(framed.written());
            }
        }
        box.saw_close_notify = true;
        try conn.close();
    }
};

/// Our side: the client certificate, the trust anchor and the buffers of one
/// TLS session.
pub const Host = struct {
    keys: tlsclient.ClientKeyPair,
    bundle: std.crypto.Certificate.Bundle = .empty,
    lock: std.Io.RwLock = .init,
    anchor: []const u8,
    anchors: [1][]const u8 = undefined,
    ca_pair: tlsserver.CertKeyPair,
    info_storage: [32 * 1024]u8 = undefined,
    info: Tls.ConnectionInfo = undefined,
    tls_in: [std.crypto.tls.max_ciphertext_len + 4096]u8 = undefined,
    tls_out: [8 * 1024]u8 = undefined,
    net_in: [record_len + 1024]u8 = undefined,
    net_out: [record_len + 1024]u8 = undefined,
    sr: net.Stream.Reader = undefined,
    sw: net.Stream.Writer = undefined,
    tls: Tls = undefined,

    pub fn create() !*Host {
        return createFrom(client_pem, client_key, ca_pem, @embedFile("testdata/ca.key"));
    }

    pub fn createFrom(client_cert_pem: []const u8, client_key_pem: []const u8, ca_cert_pem: []const u8, ca_key_pem: []const u8) !*Host {
        const gpa = testing.allocator;
        const h = try gpa.create(Host);
        errdefer gpa.destroy(h);
        h.* = .{ .keys = undefined, .anchor = undefined, .ca_pair = undefined };
        try h.keys.fromPem(gpa, client_cert_pem, client_key_pem, null);
        errdefer h.keys.deinit(gpa);
        // Only its DER is wanted.
        try h.ca_pair.fromPem(gpa, ca_cert_pem, ca_key_pem);
        h.anchors = .{h.ca_pair.certifiedKey().chain[0]};
        return h;
    }

    pub fn destroy(h: *Host) void {
        h.keys.deinit(testing.allocator);
        h.ca_pair.deinit(testing.allocator);
        testing.allocator.destroy(h);
    }

    pub fn options(h: *Host, authority: bool, entropy: *[Tls.Options.entropy_len]u8) !Tls.Options {
        try testing.io.randomSecure(entropy);
        h.info = .init(&h.info_storage);
        return .{
            .host = .no_verification,
            .ca = if (authority) .{ .bundle = .{ .gpa = testing.allocator, .io = testing.io, .lock = &h.lock, .bundle = &h.bundle } } else .no_verification,
            .anchors = if (authority) &h.anchors else &.{},
            .client_auth = h.keys.clientAuth(),
            .write_buffer = &h.tls_out,
            .read_buffer = &h.tls_in,
            .entropy = entropy,
            .realtime_now = std.Io.Clock.real.now(testing.io),
            .connection_info = &h.info,
        };
    }

    pub fn open(h: *Host, stream: net.Stream) void {
        h.sr = stream.reader(testing.io, &h.net_in);
        h.sw = stream.writer(testing.io, &h.net_out);
    }

    pub fn callHome(h: *Host, stream: net.Stream, authority: bool, devices: []const Device) !*const Device {
        h.open(stream);
        var entropy: [Tls.Options.entropy_len]u8 = undefined;
        const opts = try h.options(authority, &entropy);
        return callhome.connectTls(Tls, &h.tls, &h.sr.interface, &h.sw.interface, opts, devices);
    }
};

fn certFingerprint(pem: []const u8, key: []const u8) !callhome.Fingerprint {
    var pair: tlsserver.CertKeyPair = undefined;
    try pair.fromPem(testing.allocator, pem, key);
    defer pair.deinit(testing.allocator);
    return callhome.fingerprint(pair.certifiedKey().chain[0]);
}

fn loopback() !callhome.Listener {
    const listener = callhome.Listener.init(testing.io, try .parse("127.0.0.1", 0), .{}) catch |e| return testkit.loopbackSkip("cannot listen: {t}", .{e});
    return listener;
}

/// hello, a lock, close-session, close_notify.
fn session(h: *Host) !void {
    var adapter: TlsTransport(Tls) = .init(&h.tls, &h.sw.interface);
    adapter.net_reader = &h.sr;
    adapter.net_writer = &h.sw;
    var c = try Client.init(testing.allocator, adapter.transport(), .{ .check_capabilities = false });
    defer c.deinit();
    try c.hello();
    try testing.expectEqual(framing.Dialect.chunked, c.dialect());
    try testing.expectEqual(@as(?u32, 7), c.sessionId());
    {
        var r = try c.lock(.running);
        defer r.deinit();
        try r.expectOk();
    }
    try c.closeSession();
    try adapter.close();
}

/// A device that calls, and what `connectTls` answers to it.
fn callOnce(box: *Box, authority: bool, devices: []const Device) !*const Device {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    box.call = listener.port();
    const thread = try std.Thread.spawn(.{}, Box.run, .{box});
    defer thread.join();
    var incoming = try listener.accept(io);
    defer incoming.close(io);
    const h = try Host.create();
    defer h.destroy();
    const device = try incoming.run(io, 30_000, Host.callHome, .{ h, incoming.stream, authority, devices });
    incoming.established();
    try testing.expectEqual(@as(u32, 0), listener.pending());
    try session(h);
    return device;
}

test "call home over TLS: a pinned self-signed certificate, a whole session" {
    var box: Box = .{ .pem = self_pem, .key = self_key };
    const devices = [_]Device{
        .{ .id = "other", .proof = .{ .certificate = @splat(1) } },
        .{ .id = "two", .proof = .{ .certificate = try certFingerprint(self_pem, self_key) } },
    };
    const device = try callOnce(&box, false, &devices);
    try testing.expectEqualStrings("two", device.id);
    try testing.expect(box.saw_client_cert);
    try testing.expect(box.saw_close_notify);
    try testing.expectEqual(@as(?anyerror, null), box.err);
}

test "call home over TLS: a name under the CA, a whole session" {
    var box: Box = .{};
    const devices = [_]Device{.{ .id = "one", .proof = .{ .name = "device1.example" } }};
    const device = try callOnce(&box, true, &devices);
    try testing.expectEqualStrings("one", device.id);
    try testing.expect(box.saw_close_notify);
}

test "call home over TLS: an unknown device gets no client certificate and no hello" {
    for ([_]bool{ false, true }) |authority| {
        var box: Box = .{};
        const devices = [_]Device{.{ .id = "two", .proof = if (authority) .{ .name = "device2.example" } else .{ .certificate = try certFingerprint(self_pem, self_key) } }};
        try testing.expectError(error.TlsConnectionRejected, callOnce(&box, authority, &devices));
        try testing.expect(!box.saw_client_cert);
        try testing.expect(!box.handshake_done);
        try testing.expect(!box.saw_client_hello_msg);
    }
}

test "call home over TLS: a self-signed certificate does not chain to the CA" {
    var box: Box = .{ .pem = self_pem, .key = self_key };
    const devices = [_]Device{.{ .id = "two", .proof = .{ .certificate = try certFingerprint(self_pem, self_key) } }};
    try testing.expectError(error.TlsCertificateNotVerified, callOnce(&box, true, &devices));
    try testing.expect(!box.saw_client_cert);
}

test "call home over TLS: the pinned certificate with another key's signature is refused" {
    var box: Box = .{ .wrong_key = true };
    const devices = [_]Device{.{ .id = "one", .proof = .{ .certificate = try certFingerprint(server_pem, server_key) } }};
    try testing.expectError(error.SignatureVerificationFailed, callOnce(&box, false, &devices));
    try testing.expect(!box.saw_client_cert);
    try testing.expect(!box.handshake_done);
}

test "call home over TLS: a certificate two entries match is a configuration error" {
    var box: Box = .{};
    const devices = [_]Device{
        .{ .id = "pin", .proof = .{ .certificate = try certFingerprint(server_pem, server_key) } },
        .{ .id = "name", .proof = .{ .name = "device1.example" } },
    };
    try testing.expectError(error.AmbiguousDevices, callOnce(&box, true, &devices));
    try testing.expect(!box.saw_client_cert);
}

test "connectTls refuses a list or options that cannot authenticate, before a byte is sent" {
    const h = try Host.create();
    defer h.destroy();
    var entropy: [Tls.Options.entropy_len]u8 = undefined;
    const base = try h.options(false, &entropy);
    var in: std.Io.Reader = .fixed("");
    var out_buf: [64]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    const pin: callhome.Proof = .{ .certificate = @splat(2) };
    const good = [_]Device{.{ .id = "a", .proof = pin }};

    const Case = struct { options: Tls.Options, devices: []const Device, err: anyerror };
    var no_cert = base;
    no_cert.client_auth = null;
    var verifier = base;
    verifier.verify_connection = .{ .verify = struct {
        fn f(_: ?*anyopaque, _: *const Tls.ConnectionInfo) anyerror!void {}
    }.f };
    var no_info = base;
    no_info.connection_info = null;
    const cases = [_]Case{
        .{ .options = base, .devices = &.{}, .err = error.NoDevices },
        .{ .options = base, .devices = &.{ good[0], .{ .id = "b", .proof = pin } }, .err = error.AmbiguousDevices },
        .{ .options = base, .devices = &.{ .{ .id = "a", .proof = .{ .name = "x.example" } }, .{ .id = "b", .proof = .{ .name = "X.example" } } }, .err = error.AmbiguousDevices },
        .{ .options = base, .devices = &.{.{ .id = "a", .proof = .{ .name = "x.example" } }}, .err = error.NameNeedsAuthority },
        .{ .options = no_cert, .devices = &good, .err = error.ClientCertificateRequired },
        .{ .options = verifier, .devices = &good, .err = error.VerifierTaken },
        .{ .options = no_info, .devices = &good, .err = error.ConnectionInfoRequired },
    };
    for (cases) |c| {
        try testing.expectError(c.err, callhome.connectTls(Tls, &h.tls, &in, &out, c.options, c.devices));
    }
    try testing.expectEqual(@as(usize, 0), out.end);
}

/// A device that listens (RFC 7589, port 6513), and our connection to it with
/// the server's name checked by `tlsclient`.
const Direct = struct {
    server: net.Server,
    stream: net.Stream = undefined,
    h: *Host,
    box: *Box,
    thread: std.Thread = undefined,

    fn start(d: *Direct, box: *Box) !void {
        const io = testing.io;
        const addr: net.IpAddress = try .parse("127.0.0.1", 0);
        d.server = addr.listen(io, .{ .reuse_address = true }) catch |e| return testkit.loopbackSkip("cannot listen: {t}", .{e});
        errdefer d.server.deinit(io);
        const port = d.server.socket.address.getPort();
        d.box = box;
        const to: net.IpAddress = try .parse("127.0.0.1", port);
        d.stream = try to.connect(io, .{ .mode = .stream });
        box.stream = try d.server.accept(io);
        d.thread = try std.Thread.spawn(.{}, Box.run, .{box});
        d.h = try Host.create();
    }

    fn handshake(d: *Direct, name: []const u8) !void {
        d.h.open(d.stream);
        var entropy: [Tls.Options.entropy_len]u8 = undefined;
        var opts = try d.h.options(true, &entropy);
        opts.host = .{ .explicit = name };
        try Tls.initInto(&d.h.tls, &d.h.sr.interface, &d.h.sw.interface, opts);
    }

    fn stop(d: *Direct) void {
        const io = testing.io;
        d.stream.shutdown(io, .both) catch {};
        d.thread.join();
        d.stream.close(io);
        d.server.deinit(io);
        d.h.destroy();
    }
};

test "NETCONF over TLS: mutual certificates, the server's name checked, close_notify" {
    var box: Box = .{};
    var d: Direct = undefined;
    try d.start(&box);
    {
        defer d.stop();
        try d.handshake("device1.example");
        try session(d.h);
    }
    try testing.expect(box.saw_client_cert);
    try testing.expect(box.saw_close_notify);
    try testing.expectEqual(@as(?anyerror, null), box.err);
}

test "NETCONF over TLS: another server name is refused" {
    var box: Box = .{};
    var d: Direct = undefined;
    try d.start(&box);
    {
        defer d.stop();
        try testing.expectError(error.CertificateHostMismatch, d.handshake("device2.example"));
    }
    try testing.expect(!box.saw_client_cert);
}

fn receiveError(script: Box.Script) !struct { err: anyerror, truncated: bool } {
    var box: Box = .{ .script = script };
    var d: Direct = undefined;
    try d.start(&box);
    defer d.stop();
    try d.handshake("device1.example");
    var adapter: TlsTransport(Tls) = .init(&d.h.tls, &d.h.sw.interface);
    var c = try Client.init(testing.allocator, adapter.transport(), .{});
    defer c.deinit();
    try c.hello();
    const got: anyerror = if (c.receive()) |_| error.GotAMessage else |e| e;
    const truncated = if (d.h.tls.read_err) |e| e == error.TlsConnectionTruncated else false;
    return .{ .err = got, .truncated = truncated };
}

test "NETCONF over TLS: a stream cut inside a message is an error, not an end" {
    const cut = try receiveError(.cut_tcp);
    try testing.expectEqual(@as(anyerror, error.ReadFailed), cut.err);
    try testing.expect(cut.truncated);
    // close_notify inside a message: the end of the stream, still no message.
    const notified = try receiveError(.cut_notify);
    try testing.expectEqual(@as(anyerror, error.EndOfStream), notified.err);
}

test "NETCONF over TLS: shutting the socket down ends a read blocked in another thread with an error" {
    var box: Box = .{ .script = .mute };
    var d: Direct = undefined;
    try d.start(&box);
    defer d.stop();
    try d.handshake("device1.example");
    var adapter: TlsTransport(Tls) = .init(&d.h.tls, &d.h.sw.interface);
    var c = try Client.init(testing.allocator, adapter.transport(), .{});
    defer c.deinit();
    try c.hello();
    const Stop = struct {
        fn f(stream: net.Stream) void {
            testing.io.sleep(.fromMilliseconds(50), .awake) catch {};
            stream.shutdown(testing.io, .both) catch {};
        }
    };
    const other = try std.Thread.spawn(.{}, Stop.f, .{d.stream});
    defer other.join();
    try testing.expectError(error.ReadFailed, c.receive());
}

/// Whether the peer closed `stream` without sending anything.
fn isClosed(stream: net.Stream) bool {
    var buf: [1]u8 = undefined;
    var reader = stream.reader(testing.io, &buf);
    _ = reader.interface.takeByte() catch return true;
    return false;
}

const Acceptor = struct {
    listener: *callhome.Listener,
    incoming: ?callhome.Incoming = null,

    fn run(a: *Acceptor) void {
        a.incoming = a.listener.accept(testing.io) catch null;
    }
};

test "the pending cap turns a connection away and counts it; a freed slot admits the next" {
    const io = testing.io;
    var listener = callhome.Listener.init(io, try .parse("127.0.0.1", 0), .{ .max_pending = 1 }) catch |e| return testkit.loopbackSkip("cannot listen: {t}", .{e});
    defer listener.deinit(io);
    const addr: net.IpAddress = try .parse("127.0.0.1", listener.port());

    var silent = try addr.connect(io, .{ .mode = .stream });
    defer silent.close(io);
    var first = try listener.accept(io);
    defer first.close(io);
    try testing.expectEqual(@as(u32, 1), listener.pending());

    var acceptor: Acceptor = .{ .listener = &listener };
    const thread = try std.Thread.spawn(.{}, Acceptor.run, .{&acceptor});
    var turned_away = try addr.connect(io, .{ .mode = .stream });
    defer turned_away.close(io);
    try testing.expect(isClosed(turned_away));
    try testing.expectEqual(@as(u64, 1), listener.refused());

    first.established();
    var next = try addr.connect(io, .{ .mode = .stream });
    defer next.close(io);
    thread.join();
    var second = acceptor.incoming orelse return error.NothingAccepted;
    try testing.expectEqual(@as(u32, 1), listener.pending());
    second.close(io);
    try testing.expectEqual(@as(u32, 0), listener.pending());
}

/// A connection to `to` from `source`: a second caller's address on loopback.
fn connectFrom(source: [4]u8, to: net.IpAddress) !net.Stream {
    const linux = std.os.linux;
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: i32 = @intCast(rc);
    errdefer _ = linux.close(fd);
    const from: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &source) };
    if (linux.errno(linux.bind(fd, @ptrCast(&from), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.BindFailed;
    const dest: linux.sockaddr.in = .{
        .port = std.mem.nativeToBig(u16, to.ip4.port),
        .addr = std.mem.bytesToValue(u32, &to.ip4.bytes),
    };
    if (linux.errno(linux.connect(fd, @ptrCast(&dest), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.ConnectFailed;
    return .{ .socket = .{ .handle = fd, .address = to } };
}

test "one address's share of the pending: its next connection is closed and counted, a device at another address is accepted, and a finished handshake gives the place back" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const io = testing.io;
    // Eight places, which would be two for an address; the option says one.
    var listener = callhome.Listener.init(io, try .parse("127.0.0.1", 0), .{ .max_pending = 8, .max_pending_per_address = 1 }) catch |e| return testkit.loopbackSkip("cannot listen: {t}", .{e});
    defer listener.deinit(io);
    const addr: net.IpAddress = try .parse("127.0.0.1", listener.port());

    var silent = try addr.connect(io, .{ .mode = .stream });
    defer silent.close(io);
    var first = try listener.accept(io);
    defer first.close(io);
    try testing.expectEqual(@as(u32, 1), listener.pendingOf(first.peer()));

    // Both wait in the listen queue; `accept` passes over the first of them.
    var turned_away = try addr.connect(io, .{ .mode = .stream });
    defer turned_away.close(io);
    var device = try connectFrom(.{ 127, 0, 0, 2 }, addr);
    defer device.close(io);
    var second = try listener.accept(io);
    defer second.close(io);
    try testing.expect(isClosed(turned_away));
    try testing.expectEqual(@as(u64, 1), listener.refusedForAddress());
    try testing.expectEqual(@as(u64, 0), listener.refused());
    const from = second.peer();
    try testing.expectEqualSlices(u8, &.{ 127, 0, 0, 2 }, &from.ip4.bytes);
    try testing.expectEqual(@as(u32, 2), listener.pending());
    try testing.expectEqual(@as(u32, 1), listener.pendingOf(from));
    try testing.expectEqual(@as(u32, 1), listener.pendingOf(first.peer()));

    second.established();
    try testing.expectEqual(@as(u32, 0), listener.pendingOf(from));
    first.established();
    var again = try addr.connect(io, .{ .mode = .stream });
    defer again.close(io);
    var third = try listener.accept(io);
    defer third.close(io);
    try testing.expectEqual(@as(u32, 1), listener.pendingOf(third.peer()));
    try testing.expectEqual(@as(u64, 1), listener.refusedForAddress());
}

test "a silent peer holds up nobody and is dropped by its timeout" {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    const addr: net.IpAddress = try .parse("127.0.0.1", listener.port());
    var silent = try addr.connect(io, .{ .mode = .stream });
    defer silent.close(io);
    var stuck = try listener.accept(io);
    defer stuck.close(io);

    var box: Box = .{ .call = listener.port() };
    const thread = try std.Thread.spawn(.{}, Box.run, .{&box});
    {
        defer thread.join();
        var good = try listener.accept(io);
        defer good.close(io);
        const h = try Host.create();
        defer h.destroy();
        const devices = [_]Device{.{ .id = "one", .proof = .{ .name = "device1.example" } }};
        _ = try good.run(io, 30_000, Host.callHome, .{ h, good.stream, true, &devices });
        good.established();
        try session(h);
    }
    try testing.expectEqual(@as(u32, 1), listener.pending());

    const h = try Host.create();
    defer h.destroy();
    const devices = [_]Device{.{ .id = "one", .proof = .{ .name = "device1.example" } }};
    try testing.expectError(error.Timeout, stuck.run(io, 200, Host.callHome, .{ h, stuck.stream, true, &devices }));
}

// ── SSH ────────────────────────────────────────────────────────────────────

const Ed25519 = std.crypto.sign.Ed25519;

/// The device's side of an SSH call home: it connects and runs the server
/// handshake with `host_key`.
const SshBox = struct {
    host_key: ssh.server.HostKey,
    port: u16,

    fn run(box: *SshBox) void {
        box.serve() catch {};
    }

    fn serve(box: *SshBox) !void {
        const io = testing.io;
        const addr: net.IpAddress = try .parse("127.0.0.1", box.port);
        var stream = try addr.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var in: [64 * 1024]u8 = undefined;
        var out: [64 * 1024]u8 = undefined;
        var sr = stream.reader(io, &in);
        var sw = stream.writer(io, &out);
        var t = try ssh.server.accept(&sr.interface, &sw.interface, std.heap.page_allocator, .{ // global-alloc-ok: a test's server thread
            .host_keys = &.{box.host_key},
        });
        t.deinit();
    }
};

/// Passes a stream on with one 32-octet string replaced by another: what a peer
/// that shows a device's public key without holding its private half sends.
const Impostor = struct {
    inner: *std.Io.Reader,
    from: [32]u8,
    to: [32]u8,
    reader: std.Io.Reader,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *Impostor = @alignCast(@fieldParentPtr("reader", r));
        const have = try self.inner.peekGreedy(1);
        const out = limit.slice(try w.writableSliceGreedy(1));
        const n = @min(out.len, have.len);
        @memcpy(out[0..n], have[0..n]);
        if (std.mem.find(u8, out[0..n], &self.from)) |at| out[at..][0..32].* = self.to;
        self.inner.toss(n);
        w.advance(n);
        return n;
    }
};

/// What our side answers: nothing, or the handshake's error. With `shown`,
/// the device's public key is replaced by that one on the way.
fn sshCall(host_key: ssh.server.HostKey, shown: ?[32]u8, pin: *callhome.HostKeyPin) !void {
    const io = testing.io;
    var listener = try loopback();
    defer listener.deinit(io);
    var box: SshBox = .{ .host_key = host_key, .port = listener.port() };
    const thread = try std.Thread.spawn(.{}, SshBox.run, .{&box});
    defer thread.join();
    var incoming = try listener.accept(io);
    defer incoming.close(io);
    var in: [64 * 1024]u8 = undefined;
    var out: [64 * 1024]u8 = undefined;
    var sr = incoming.stream.reader(io, &in);
    var sw = incoming.stream.writer(io, &out);
    var relay_buf: [64 * 1024]u8 = undefined;
    var impostor: Impostor = .{
        .inner = &sr.interface,
        .from = host_key.ed25519.public_key.toBytes(),
        .to = shown orelse host_key.ed25519.public_key.toBytes(),
        .reader = .{ .vtable = &.{ .stream = Impostor.stream }, .buffer = &relay_buf, .seek = 0, .end = 0 },
    };
    var t = try ssh.transport.connect(&impostor.reader, &sw.interface, testing.allocator, .{ .verifier = pin.verifier() });
    t.deinit();
}

fn sshFingerprint(kp: Ed25519.KeyPair) callhome.Fingerprint {
    // string "ssh-ed25519", string public key (RFC 8709 §4).
    var blob: [4 + 11 + 4 + 32]u8 = undefined;
    std.mem.writeInt(u32, blob[0..4], 11, .big);
    blob[4..15].* = "ssh-ed25519".*;
    std.mem.writeInt(u32, blob[15..19], 32, .big);
    blob[19..].* = kp.public_key.toBytes();
    return callhome.fingerprint(&blob);
}

test "call home over SSH: the pinned host key and no other, with its private half" {
    const a = try Ed25519.KeyPair.generateDeterministic(@splat(3));
    const b = try Ed25519.KeyPair.generateDeterministic(@splat(4));
    const devices = [_]Device{.{ .id = "one", .proof = .{ .host_key = sshFingerprint(a) } }};
    var pin: callhome.HostKeyPin = try .init(&devices);

    try sshCall(.{ .ed25519 = a }, null, &pin);
    try testing.expectEqualStrings("one", pin.matched.?.id);

    try testing.expectError(error.HostKeyVerificationFailed, sshCall(.{ .ed25519 = b }, null, &pin));
    try testing.expectEqual(@as(?*const Device, null), pin.matched);

    // The pinned public key, the signature by another private key: the pin
    // accepts it and the handshake does not.
    const got = sshCall(.{ .ed25519 = b }, a.public_key.toBytes(), &pin);
    try testing.expectError(error.HostKeyVerificationFailed, got);
    try testing.expectEqualStrings("one", pin.matched.?.id);

    try testing.expectError(error.NoDevices, callhome.HostKeyPin.init(&.{}));
    try testing.expectError(error.AmbiguousDevices, callhome.HostKeyPin.init(&.{ devices[0], devices[0] }));
}

// ── live interop with a foreign TLS stack (`tools/openssl_interop.py`) ─────
//
// The peer is OpenSSL's `s_server` behind a small NETCONF responder; for call
// home a relay connects to us. Without the variables these are skips.

fn envPort(name: []const u8) !u16 {
    const value = std.process.Environ.getPosix(testing.environ, name) orelse return testkit.skip("set {s} (tools/openssl_interop.py)", .{name});
    return std.fmt.parseInt(u16, value, 10);
}

test "live interop: NETCONF over TLS against OpenSSL s_server" {
    const port = try envPort("NETCONF_TLS_SERVER_PORT");
    const to: net.IpAddress = try .parse("127.0.0.1", port);
    var stream = try to.connect(testing.io, .{ .mode = .stream });
    defer stream.close(testing.io);
    try bounded(liveDirect, .{stream});
}

/// A peer that stops answering fails the test instead of hanging the run.
fn bounded(comptime func: anytype, args: std.meta.ArgsTuple(@TypeOf(func))) !void {
    try deadline.run(testing.io, deadline.fromMillis(testing.io, 30_000), func, args);
}

fn liveDirect(stream: net.Stream) !void {
    const h = try Host.create();
    defer h.destroy();
    h.open(stream);
    var entropy: [Tls.Options.entropy_len]u8 = undefined;
    var opts = try h.options(true, &entropy);
    opts.host = .{ .explicit = "device1.example" };
    try Tls.initInto(&h.tls, &h.sr.interface, &h.sw.interface, opts);
    try session(h);
}

fn liveCallHome(env: []const u8, devices: []const Device) !void {
    const io = testing.io;
    const port = try envPort(env);
    var listener = try callhome.Listener.init(io, try .parse("127.0.0.1", port), .{});
    defer listener.deinit(io);
    try bounded(liveAccept, .{ &listener, devices });
}

fn liveAccept(listener: *callhome.Listener, devices: []const Device) !void {
    const io = testing.io;
    var incoming = try listener.accept(io);
    defer incoming.close(io);
    const h = try Host.create();
    defer h.destroy();
    _ = try incoming.run(io, 60_000, Host.callHome, .{ h, incoming.stream, false, devices });
    incoming.established();
    try session(h);
}

test "live interop: call home from OpenSSL, pinned certificate" {
    const devices = [_]Device{.{ .id = "one", .proof = .{ .certificate = try certFingerprint(server_pem, server_key) } }};
    try liveCallHome("NETCONF_CALLHOME_PORT", &devices);
}

test "live interop: call home from OpenSSL, unknown device" {
    const devices = [_]Device{.{ .id = "two", .proof = .{ .certificate = try certFingerprint(self_pem, self_key) } }};
    _ = try envPort("NETCONF_CALLHOME_UNKNOWN_PORT");
    try testing.expectError(error.TlsConnectionRejected, liveCallHome("NETCONF_CALLHOME_UNKNOWN_PORT", &devices));
}
