// SPDX-License-Identifier: MIT

//! Replays the OpenSSL `s_client` and Go crypto/tls client sessions
//! `tools/interop.zig --capture` recorded (`interop_vectors.zig`): a server with the recorded
//! configuration and seed is driven through `Connection` over a reader
//! holding exactly the octets OpenSSL sent, runs the same application
//! protocol (receive "ping\n", answer "pong\n" — after a KeyUpdate asking
//! for one back, in the `key_update` cases — close_notify, read to the
//! client's close_notify), and must write exactly the octets OpenSSL
//! accepted — its NewSessionTickets included, and, in the `resumed` cases,
//! a resumption of the ticket a recorded earlier case issued; with client
//! authentication, the client certificate the server ends up with. A
//! change to anything the server puts on the wire — or to what
//! it accepts — fails here, in every test lane, with neither OpenSSL nor Go
//! around.

const std = @import("std");
const testing = std.testing;
const rsa = @import("rsa");
const record = @import("record.zig");
const inbound = @import("inbound.zig");
const outbound = @import("outbound.zig");
const server_mod = @import("server.zig");
const Connection = @import("connection.zig").Connection;
const Sink = @import("test_sink.zig").Sink;
const certs = @import("test_certs.zig");
const keys_mod = @import("keys.zig");
const vectors = @import("interop_vectors.zig");
const clientauth = @import("clientauth.zig");
const client_certs = @import("client_certs.zig");
const tlsresume = @import("tlsresume");
const x509 = @import("x509");

fn clock(_: ?*anyopaque) i64 {
    return vectors.clock_ms;
}

/// The recorded server's private keys, parsed once (an RSA key's CRT
/// set-up costs more than a handshake).
const Keys = struct {
    p256: std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey,
    p384: std.crypto.sign.ecdsa.EcdsaP384Sha384.SecretKey,
    ed: std.crypto.sign.Ed25519.SecretKey,
    rsa: *rsa.SecretKey,
    /// The interop program's P-521 and ML-DSA-65 keys (`key_vectors`).
    p521: *keys_mod.CertKeyPair,
    mldsa65: *keys_mod.CertKeyPair,

    fn init(gpa: std.mem.Allocator) !Keys {
        const rsa_key = try gpa.create(rsa.SecretKey);
        errdefer gpa.destroy(rsa_key);
        try rsa.SecretKey.fromDer(rsa_key, &certs.rsa2048_pkcs1);
        const p521 = try loadVector(gpa, "p521-pkcs8");
        errdefer freeVector(gpa, p521);
        const mldsa65 = try loadVector(gpa, "mldsa65-both");
        return .{
            .p256 = try .fromBytes(certs.p256_scalar),
            .p384 = try .fromBytes(certs.p384_scalar),
            .ed = try .fromBytes(certs.ed25519_secret),
            .rsa = rsa_key,
            .p521 = p521,
            .mldsa65 = mldsa65,
        };
    }

    fn loadVector(gpa: std.mem.Allocator, comptime name: []const u8) !*keys_mod.CertKeyPair {
        const v = @import("root.zig").testKeyVector(name);
        const pair = try gpa.create(keys_mod.CertKeyPair);
        errdefer gpa.destroy(pair);
        try pair.fromPem(gpa, v.cert_pem, v.key_pem);
        return pair;
    }

    fn freeVector(gpa: std.mem.Allocator, pair: *keys_mod.CertKeyPair) void {
        pair.deinit(gpa);
        gpa.destroy(pair);
    }

    fn deinit(k: *Keys, gpa: std.mem.Allocator) void {
        gpa.destroy(k.rsa);
        freeVector(gpa, k.p521);
        freeVector(gpa, k.mldsa65);
    }
};

/// How the application side talks to the `Connection`: `read`/`writeAll`,
/// or the zero-copy `reader()`/`writer()` streams. Both must put the same
/// octets on the wire.
const Path = enum { calls, streams };

fn replay(gpa: std.mem.Allocator, v: vectors.Case, path: Path) !void {
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    return replayWith(gpa, v, &keys, path);
}

/// The next application data through `path` (null after close_notify).
fn nextData(c: *Connection, path: Path) !?[]const u8 {
    switch (path) {
        .calls => return c.read(),
        .streams => {
            const r = c.reader();
            const d = r.peekGreedy(1) catch |err| return switch (err) {
                error.EndOfStream => null,
                error.ReadFailed => c.err.?,
            };
            r.toss(d.len);
            return d;
        },
    }
}

/// A `Connection` set up as the recorded server, its input the client's
/// recorded octets, its output a `Sink`. On the heap: the configuration
/// points into it.
const Harness = struct {
    gpa: std.mem.Allocator,
    chain: [1][]const u8,
    ck: server_mod.CertifiedKey,
    compressed: [1]server_mod.CertifiedKey.CompressedCertificate,
    suites: [8]record.CipherSuite,
    csprng: std.Random.DefaultCsprng,
    ring: tlsresume.stek.DefaultRing,
    stek: server_mod.StekTicketer(tlsresume.stek.DefaultRing),
    tickets: server_mod.Tickets,
    verifier: clientauth.X509Verifier,
    /// The `raw_client` cases' one allowed key (the client's SPKI).
    allowed: [1][]const u8,
    allow: clientauth.RawKeyAllowlist,
    client_auth: server_mod.ClientAuth,
    /// The replay register of the `early_data` cases (`strikes` is the
    /// caller's when given: a second replay of a case is a replay).
    own_strikes: tlsresume.replay.StrikeRegister,
    early: server_mod.EarlyData,
    quic_cfg: server_mod.Quic,
    veto: bool,
    ech_config: [128]u8,
    ech_cfg: server_mod.ech.Ech,
    ech_key: server_mod.ech.Key,
    ech_buf: []u8,
    cfg: server_mod.Config,
    in_buf: []u8,
    reader: std.Io.Reader,
    out: []u8,
    sink: Sink,
    joiner: []u8,
    peer: []u8,
    conn: Connection,

    fn create(gpa: std.mem.Allocator, v: vectors.Case, keys: *const Keys) !*Harness {
        return createWith(gpa, v, keys, null);
    }

    fn createWith(gpa: std.mem.Allocator, v: vectors.Case, keys: *const Keys, strikes: ?*tlsresume.replay.StrikeRegister) !*Harness {
        const h = try gpa.create(Harness);
        errdefer gpa.destroy(h);
        h.gpa = gpa;
        h.ck = switch (v.cert) {
            .p256 => blk: {
                h.chain[0] = &certs.p256_cert;
                break :blk .{ .chain = &h.chain, .key = .{ .ecdsa_p256 = &keys.p256 } };
            },
            .p384 => blk: {
                h.chain[0] = &certs.p384_cert;
                break :blk .{ .chain = &h.chain, .key = .{ .ecdsa_p384 = &keys.p384 } };
            },
            .ed25519 => blk: {
                h.chain[0] = &certs.ed25519_cert;
                break :blk .{ .chain = &h.chain, .key = .{ .ed25519 = &keys.ed } };
            },
            .rsa2048 => blk: {
                h.chain[0] = &certs.rsa2048_cert;
                break :blk .{ .chain = &h.chain, .key = .{ .rsa = keys.rsa } };
            },
            .p521 => keys.p521.certifiedKey(),
            .mldsa65 => keys.mldsa65.certifiedKey(),
        };
        if (v.raw_server) {
            h.chain[0] = (try x509.spkiOf(h.chain[0])).der;
            h.ck.raw_public_key = true;
        }
        if (v.staple) {
            h.ck.ocsp_response = &vectors.ocsp_response;
            h.ck.sct_list = &vectors.sct_list;
        }
        if (v.compressed) |c| {
            h.compressed = .{.{ .algorithm = c.algorithm, .uncompressed_len = c.uncompressed_len, .data = c.data }};
            h.ck.compressed_certificates = &h.compressed;
        }
        for (v.suites, 0..) |s, i| h.suites[i] = @fromBackingInt(s);
        h.csprng = .init(@splat(v.seed));
        h.ring = .init();
        h.ring.rotate(1, &vectors.stek_key, @divFloor(vectors.clock_ms, 1000));
        h.stek = .{ .ring = &h.ring };
        h.tickets = .{ .ticketer = h.stek.ticketer(), .clock = .{ .now_ms = clock } };
        h.verifier = .{ .gpa = gpa, .anchors = &.{&client_certs.ca_cert} };
        h.allowed = .{wantPeer(v) orelse ""};
        h.allow = .{ .keys = &h.allowed };
        h.client_auth = .{
            .verifier = h.verifier.verifier(),
            .mandatory = v.client_auth == .mandatory,
            .clock = .{ .now_ms = clock },
            .raw_public_keys = if (v.raw_client) h.allow.verifier() else null,
        };
        h.own_strikes = .init(gpa, 4, 3600 * 1000);
        h.early = .{ .max_size = vectors.max_early_data, .replay = server_mod.strikeRegisterGuard(strikes orelse &h.own_strikes) };
        h.veto = v.quic_veto;
        h.quic_cfg = .{ .transport_parameters = &vectors.quic_server_tp, .accept_early = .{ .ctx = &h.veto, .accept = quicAcceptEarly } };
        h.cfg = .{
            .certificate = .{ .fixed = &h.ck },
            .cipher_suites = h.suites[0..v.suites.len],
            .groups = v.groups,
            .alpn_protocols = v.alpn,
            .random = h.csprng.random(),
            .tickets = if (v.tickets) &h.tickets else null,
            .client_auth = if (v.client_auth != .off) &h.client_auth else null,
            .early_data = if (v.early_data) &h.early else null,
            .quic = if (v.quic) &h.quic_cfg else null,
            .ech = if (v.ech) &h.ech_cfg else null,
        };
        const ech_public = std.crypto.dh.X25519.recoverPublicKey(vectors.ech_key);
        h.ech_key = .{ .config = server_mod.ech.makeConfig(&h.ech_config, 7, &ech_public, "public.example", 0) catch unreachable, .private_key = &vectors.ech_key };
        h.ech_cfg = .{ .keys = (&h.ech_key)[0..1] };
        h.ech_buf = try gpa.alloc(u8, server_mod.ech.bufferLen(h.ech_cfg.max_client_hello_len));
        errdefer gpa.free(h.ech_buf);
        // The reader holds the whole recording in a buffer big enough for a
        // record (Connection's requirement).
        h.in_buf = try gpa.alloc(u8, @max(v.client.len, record.max_record_len));
        errdefer gpa.free(h.in_buf);
        @memcpy(h.in_buf[0..v.client.len], v.client);
        h.reader = .fixed(h.in_buf[0..v.client.len]);
        h.reader.buffer = h.in_buf;
        // Room for a full record besides the first flight.
        h.out = try gpa.alloc(u8, server_mod.minOutputLen(&h.cfg, &h.ck) + server_mod.full_record_output_len);
        errdefer gpa.free(h.out);
        h.sink = .init(gpa, h.out);
        h.joiner = try gpa.alloc(u8, inbound.Joiner.bufferLen(inbound.default_max_message));
        errdefer gpa.free(h.joiner);
        h.peer = try gpa.alloc(u8, server_mod.peerBufferLen(h.client_auth.max_leaf_len));
        h.conn = .init(&h.cfg, &h.reader, &h.sink.writer, h.joiner);
        h.conn.server.setPeerBuffer(h.peer);
        h.conn.server.setEchBuffer(h.ech_buf);
        if (v.quic) try h.conn.server.setQuicResumptionData(&vectors.quic_server_tp);
        return h;
    }

    fn destroy(h: *Harness) void {
        const gpa = h.gpa;
        h.conn.deinit();
        h.own_strikes.deinit();
        h.sink.deinit();
        gpa.free(h.joiner);
        gpa.free(h.peer);
        gpa.free(h.out);
        gpa.free(h.in_buf);
        gpa.free(h.ech_buf);
        gpa.destroy(h);
    }
};

fn replayWith(gpa: std.mem.Allocator, v: vectors.Case, keys: *const Keys, path: Path) !void {
    const h: *Harness = try .create(gpa, v, keys);
    defer h.destroy();
    const c = &h.conn;
    const written = &h.sink;
    try c.handshake();
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(gpa);
    while (!std.mem.endsWith(u8, got.items, "ping\n")) {
        const d = (try nextData(c, path)) orelse return error.ClosedBeforePing;
        try got.appendSlice(gpa, d);
    }
    // The client's KeyUpdate (no reply due; s_client's comes with
    // "again\n") arrived before the server's close_notify in the
    // recording; reading it after makes the same octets out.
    const asked = c.server.client_application_secret;
    if (v.key_update) try c.keyUpdate(.update_requested);
    switch (path) {
        .calls => try c.writeAll("pong\n"),
        // Sealed by `close`, in one record before the close_notify — the
        // octets `writeAll` sends.
        .streams => c.writer().writeAll("pong\n") catch return c.err.?,
    }
    try c.close();
    var after: std.ArrayList(u8) = .empty;
    defer after.deinit(gpa);
    while (try nextData(c, path)) |d| try after.appendSlice(gpa, d);
    if (v.key_update) {
        try testing.expect(!std.mem.eql(u8, &asked, &c.server.client_application_secret));
        if (after.items.len != 0) try testing.expectEqualStrings("again\n", after.items);
    } else try testing.expectEqual(@as(usize, 0), after.items.len);
    try testing.expectEqualStrings("ping\n", got.items);
    testing.expectEqualSlices(u8, v.server, written.written()) catch |err| {
        std.debug.print("case {s}: the server's octets differ from the recording\n", .{v.name});
        return err;
    };
    if (v.alpn.len != 0) try testing.expect(c.server.alpn != null);
    try testing.expectEqual(v.resumed, c.server.isResumed());
    try testing.expectEqual(v.ech, c.server.echAccepted());
    try testing.expectEqual(v.early_accepted, c.server.earlyDataAccepted());
    if (v.exported) |want| {
        var km: [vectors.exporter_len]u8 = undefined;
        try c.server.exportKeyingMaterial(&km, vectors.exporter_label, "");
        try testing.expectEqualSlices(u8, &want, &km);
    }
    const want_peer = wantPeer(v);
    try testing.expectEqual(v.raw_client and want_peer != null, c.server.peerRawPublicKey());
    if (want_peer) |p| try testing.expectEqualSlices(u8, p, c.server.peerCertificate().?) else try testing.expectEqual(null, c.server.peerCertificate());
}

/// The server's `peerCertificate` at the end of a recording: the client
/// certificate, or its SPKI when it went as a raw public key.
fn wantPeer(v: vectors.Case) ?[]const u8 {
    const der: []const u8 = switch (v.client_cert) {
        .none => return null,
        .p256 => &client_certs.p256_cert,
        .rsa2048 => &client_certs.rsa2048_cert,
        .ed25519 => &client_certs.ed25519_cert,
    };
    return if (v.raw_client) (x509.spkiOf(der) catch unreachable).der else der;
}

/// As `tools/interop.zig`'s: the ticket's data must be the server's
/// transport parameters, and `ctx` (a bool) must not veto.
fn quicAcceptEarly(ctx: ?*anyopaque, data: []const u8) bool {
    const veto: *const bool = @ptrCast(@alignCast(ctx.?));
    return !veto.* and std.mem.eql(u8, data, &vectors.quic_server_tp);
}

/// A QUIC recording: the client's frames through `quicFeed`; the server's
/// output, framed as `tools/interop.zig` framed it, must be the recording's
/// octet for octet.
fn replayQuic(gpa: std.mem.Allocator, v: vectors.Case) !void {
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const h: *Harness = try .create(gpa, v, &keys);
    defer h.destroy();
    const s = &h.conn.server;
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(gpa);
    var at: usize = 0;
    var done = false;
    var hs_seen = false;
    while (at < v.client.len) {
        const n = std.mem.readInt(u32, v.client[at + 1 ..][0..4], .big);
        const data = v.client[at + 5 ..][0..n];
        const r = try s.quicFeed(@fromBackingInt(@intCast(v.client[at])), data);
        at += 5 + n;
        if (r.transport_parameters) |tp| try testing.expectEqualSlices(u8, &vectors.quic_client_tp, tp);
        // The handshake secret the client read the server's flight with.
        if (s.quicSecret(.write, .handshake)) |hs| {
            try testing.expectEqualSlices(u8, v.quic_server_hs.?, hs);
            hs_seen = true;
        }
        while (s.quicOutput()) |o| {
            var hdr: [5]u8 = undefined;
            hdr[0] = @backingInt(o.level);
            std.mem.writeInt(u32, hdr[1..5], @intCast(o.data.len), .big);
            try got.appendSlice(gpa, &hdr);
            try got.appendSlice(gpa, o.data);
            s.discardOutput(o.data.len);
        }
        if (r.event) |e| if (e == .handshake_done) {
            done = true;
        };
    }
    try testing.expect(done and s.isConnected() and hs_seen);
    // Once connected the handshake secrets are gone.
    try testing.expectEqual(null, s.quicSecret(.write, .handshake));
    try testing.expect(std.mem.allEqual(u8, &s.quic_server_hs, 0));
    try testing.expectEqualSlices(u8, v.server, got.items);
    try testing.expectEqual(v.resumed, s.isResumed());
    try testing.expectEqual(v.early_accepted, s.earlyDataAccepted());
    if (v.resumed) try testing.expectEqualSlices(u8, &vectors.quic_server_tp, s.quicResumptionData().?) else try testing.expectEqual(null, s.quicResumptionData());
    if (v.quic_veto) try testing.expectEqual(server_mod.EarlyDataReason.quic_parameter_mismatch, s.earlyDataReason());
    const want_peer = wantPeer(v);
    if (want_peer) |p| try testing.expectEqualSlices(u8, p, s.peerCertificate().?) else try testing.expectEqual(null, s.peerCertificate());
    // RFC 9001 §6: a TLS KeyUpdate over QUIC is a connection error.
    try testing.expectError(error.UnexpectedMessage, s.quicFeed(.application, &.{ 24, 0, 0, 1, 0 }));
    try testing.expectEqual(@import("alert.zig").Description.unexpected_message, s.quicAlert().?);
}

test "QUIC: a Server is released at handshake_done; what was taken from it stays right (tickets included)" {
    // The recorded Go sessions once more, with everything the QUIC stack lends
    // or leaves behind made invalid at the earliest moment the documentation
    // allows: the transport parameters (this connection's own, over a Config
    // that has others) after the `quicFeed` that answered the ClientHello, the
    // resumption data at `handshake_done`, and the Server with its buffers
    // once the output is drained. The octets sent must still be the recorded.
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    var tickets: std.ArrayList(u8) = .empty; // the last ticket of "quic-resume-new"
    defer tickets.deinit(gpa);
    var cases: usize = 0;
    for (vectors.cases) |v| {
        if (!v.quic) continue;
        cases += 1;
        errdefer std.debug.print("case {s}\n", .{v.name});
        const h: *Harness = try .create(gpa, v, &keys);
        var live = true;
        defer if (live) h.destroy();
        h.quic_cfg.transport_parameters = "the configured ones";
        const s = &h.conn.server;
        var params = vectors.quic_server_tp;
        try s.setQuicTransportParameters(&params);
        var resumption = vectors.quic_server_tp;
        try s.setQuicResumptionData(&resumption);

        var got: std.ArrayList(u8) = .empty;
        defer got.deinit(gpa);
        var at: usize = 0;
        var done = false;
        while (at < v.client.len) {
            try testing.expect(!done); // nothing comes after the client's Finished
            const n = std.mem.readInt(u32, v.client[at + 1 ..][0..4], .big);
            const r = try s.quicFeed(@fromBackingInt(@intCast(v.client[at])), v.client[at + 5 ..][0..n]);
            at += 5 + n;
            if (s.quicSecret(.write, .handshake) != null) @memset(&params, 0xaa);
            if (r.event) |e| done = e == .handshake_done;
            if (done) @memset(&resumption, 0xaa);
            // The application read secret exists from the client's Finished.
            try testing.expectEqual(done, s.quicSecret(.read, .application) != null);
            while (s.quicOutput()) |o| {
                var hdr: [5]u8 = undefined;
                hdr[0] = @backingInt(o.level);
                std.mem.writeInt(u32, hdr[1..5], @intCast(o.data.len), .big);
                try got.appendSlice(gpa, &hdr);
                try got.appendSlice(gpa, o.data);
                if (done) { // at the application level: the tickets
                    try testing.expectEqual(server_mod.QuicLevel.application, o.level);
                    tickets.clearRetainingCapacity();
                    try tickets.appendSlice(gpa, o.data);
                }
                s.discardOutput(o.data.len);
            }
        }
        try testing.expect(done);

        // What a QUIC stack takes: values and copies.
        const L = s.cipherSuite().?.hashLen().?;
        var read_secret: [48]u8 = undefined;
        var write_secret: [48]u8 = undefined;
        @memcpy(read_secret[0..L], s.quicSecret(.read, .application).?);
        @memcpy(write_secret[0..L], s.quicSecret(.write, .application).?);
        try testing.expect(!std.mem.eql(u8, read_secret[0..L], write_secret[0..L]));
        const alpn = s.alpnProtocol().?; // the Config's memory
        const sni = try gpa.dupe(u8, s.serverName().?);
        defer gpa.free(sni);
        const peer: ?[]u8 = if (s.peerCertificate()) |p| try gpa.dupe(u8, p) else null;
        defer if (peer) |p| gpa.free(p);
        const received: ?[]u8 = if (s.quicResumptionData()) |d| try gpa.dupe(u8, d) else null;
        defer if (received) |d| gpa.free(d);
        var exported: [32]u8 = undefined;
        try s.exportKeyingMaterial(&exported, "EXPORTER-test", "");
        const resumed = s.isResumed();

        // The client's CRYPTO data at the application level can only be an
        // error (RFC 9001 §6, RFC 8446 §4.6): the stack answers it itself.
        for (0..256) |t| {
            var probe = s.*;
            try testing.expectError(error.UnexpectedMessage, probe.quicFeed(.application, &.{ @intCast(t), 0, 0, 0 }));
        }

        s.deinit();
        for ([_]server_mod.Server.QuicDirection{ .read, .write }) |d| for (std.enums.values(server_mod.QuicLevel)) |l|
            try testing.expectEqual(null, s.quicSecret(d, l));
        try testing.expectError(error.HandshakeNotComplete, s.exportKeyingMaterial(&exported, "EXPORTER-test", ""));
        @memset(h.joiner, 0xaa);
        @memset(h.out, 0xaa);
        @memset(h.peer, 0xaa);
        h.destroy(); // frees the Server, its buffers and its Config
        live = false;

        try testing.expectEqualSlices(u8, v.server, got.items);
        try testing.expectEqualStrings("h3", alpn);
        try testing.expectEqualStrings("localhost", sni);
        try testing.expectEqual(v.resumed, resumed);
        if (wantPeer(v)) |p| try testing.expectEqualSlices(u8, p, peer.?) else try testing.expectEqual(null, peer);
        if (v.resumed) try testing.expectEqualSlices(u8, &vectors.quic_server_tp, received.?) else try testing.expectEqual(null, received);
        // "quic-resume" resumes with a ticket of this Server, which is gone.
        if (std.mem.eql(u8, v.name, "quic-resume-new")) {
            const next = (try caseNamed("quic-resume")).client;
            var m: []const u8 = tickets.items;
            var used = false;
            while (m.len != 0) {
                const len = std.mem.readInt(u24, m[1..4], .big);
                const nonce_len = m[12];
                const t = m[13 + nonce_len ..];
                used = used or std.mem.indexOf(u8, next, t[2..][0..std.mem.readInt(u16, t[0..2], .big)]) != null;
                m = m[4 + len ..];
            }
            try testing.expect(used);
        }
    }
    try testing.expectEqual(@as(usize, 7), cases);
}

test "OpenSSL and Go client sessions replay byte-exact through Connection" {
    // One set of keys for every case: loading them (PEM, key pair checks) costs
    // more in Debug than a replay.
    var keys: Keys = try .init(testing.allocator);
    defer keys.deinit(testing.allocator);
    for (vectors.cases) |v| {
        if (v.quic) {
            replayQuic(testing.allocator, v) catch |err| {
                std.debug.print("case {s}: {t}\n", .{ v.name, err });
                return err;
            };
            continue;
        }
        replayWith(testing.allocator, v, &keys, .calls) catch |err| {
            std.debug.print("case {s}: {t}\n", .{ v.name, err });
            return err;
        };
    }
}

test "a resumption under client authentication leaves no ticket secret in the peer buffer" {
    // The ticket is opened into the caller's peer buffer (its leaf moved to
    // its place behind the head): everything before the leaf is wiped.
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const h: *Harness = try .create(gpa, try caseNamed("mtls-resume"), &keys);
    defer h.destroy();
    // No tickets re-issued: issuing builds them in the same head and wipes
    // it again, which would hide a missing wipe after the opening.
    h.tickets.count = 0;
    try h.conn.handshake();
    try testing.expect(h.conn.server.isResumed());
    const leaf = h.conn.server.peerCertificate().?;
    const head = @intFromPtr(leaf.ptr) - @intFromPtr(h.peer.ptr);
    try testing.expect(head > 0 and head < h.peer.len);
    try testing.expect(std.mem.allEqual(u8, h.peer[0..head], 0));
}

// Server-side handshakes per second, measured by replaying recorded
// sessions (the server's work only: key exchange, CertificateVerify,
// key schedule, records, the client's Finished checked; no client). Off by
// default; opt in with `TLSSERVER_BENCH` (`1` = every case, a case name =
// that one), in an optimized build:
//
//   TLSSERVER_BENCH=1 <test binary built -OReleaseFast>
test "bench: replayed handshakes per second (opt-in via TLSSERVER_BENCH)" {
    const only = std.testing.environ.getPosix("TLSSERVER_BENCH") orelse return error.SkipZigTest;
    const names = [_][]const u8{ "p256-aes256-x25519", "p256-default", "p256-p384group", "p384", "ed25519", "rsa2048-pss", "resume" };
    // An arena kept across replays: after the first one no replay asks the
    // kernel for memory.
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    var keys: Keys = try .init(std.heap.page_allocator);
    defer keys.deinit(std.heap.page_allocator);
    for (names) |name| {
        // A case name runs that case alone (for a profile).
        if (!std.mem.eql(u8, only, "1") and !std.mem.eql(u8, only, name)) continue;
        const v = for (vectors.cases) |c| {
            if (std.mem.eql(u8, c.name, name)) break c;
        } else return error.NoSuchCase;
        try replayWith(gpa, v, &keys, .calls); // warm-up, and still byte-exact
        var best: f64 = 0;
        for (0..5) |_| {
            const t0 = nowNs();
            var n: usize = 0;
            while (nowNs() - t0 < 400_000_000) : (n += 1) {
                try replayWith(gpa, v, &keys, .calls);
                _ = arena.reset(.retain_capacity);
            }
            const rate = @as(f64, @floatFromInt(n)) * 1e9 / @as(f64, @floatFromInt(nowNs() - t0));
            best = @max(best, rate);
        }
        std.debug.print("bench {s:<20} {d:>8.0} handshakes/s (best of 5)\n", .{ name, best });
    }
}

fn nowNs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

test "the same sessions replay byte-exact through reader() and writer()" {
    // One set of keys for every case: loading them (PEM, key pair checks) costs
    // more in Debug than a replay.
    var keys: Keys = try .init(testing.allocator);
    defer keys.deinit(testing.allocator);
    for (vectors.cases) |v| {
        if (v.quic) continue; // no streams over QUIC
        replayWith(testing.allocator, v, &keys, .streams) catch |err| {
            std.debug.print("case {s}: {t}\n", .{ v.name, err });
            return err;
        };
    }
}

test "0-RTT replayed: the second time the ticket's early data is refused, and the recording's Finished fails" {
    const v = try caseNamed("early");
    try testing.expect(v.early_accepted);
    var keys: Keys = try .init(testing.allocator);
    defer keys.deinit(testing.allocator);
    var strikes: tlsresume.replay.StrikeRegister = .init(testing.allocator, 4, 3600 * 1000);
    defer strikes.deinit();
    {
        const h: *Harness = try .createWith(testing.allocator, v, &keys, &strikes);
        defer h.destroy();
        try h.conn.handshake();
        try testing.expect(h.conn.server.inEarlyData());
        try testing.expectEqualStrings("ping\n", (try h.conn.read()).?);
    }
    {
        // A server that now takes more than the ticket promised holds the
        // client to the ticket's max_early_data_size (RFC 8446 §4.2.10).
        const h: *Harness = try .create(testing.allocator, v, &keys);
        defer h.destroy();
        h.early.max_size = 1 << 20;
        try h.conn.handshake();
        try testing.expectEqualStrings("ping\n", (try h.conn.read()).?);
        try testing.expectEqual(vectors.max_early_data - 5, h.conn.server.early_left);
    }
    const h: *Harness = try .createWith(testing.allocator, v, &keys, &strikes);
    defer h.destroy();
    // Same seed, same handshake keys: the early records are skipped (they
    // do not open under the handshake key), the Finished opens but was
    // computed over an EncryptedExtensions with early_data and an
    // EndOfEarlyData this server never saw.
    try testing.expectError(error.DecryptError, h.conn.handshake());
    try testing.expectEqual(server_mod.EarlyDataReason.replayed, h.conn.server.earlyDataReason());
    try testing.expect(!h.conn.server.isConnected());
}

fn caseNamed(name: []const u8) !vectors.Case {
    for (vectors.cases) |c| if (std.mem.eql(u8, c.name, name)) return c;
    return error.NoSuchCase;
}

test "writer(): records follow the data — a short write topped up, full records, a splat" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const v = try caseNamed("p256-aes256-x25519"); // no tickets: nothing sealed after the handshake
    try testing.expect(!v.tickets);
    const h: *Harness = try .create(gpa, v, &keys);
    defer h.destroy();
    const c = &h.conn;
    try c.handshake();
    const from = h.sink.written().len;
    var rx: record.Protection = undefined;
    try rx.init(c.server.suite, c.server.server_application_secret[0..48]);

    // An h2-style frame: a 9-octet header, then a payload too long for the
    // record's rest, then padding as a splat.
    var want: std.ArrayList(u8) = .empty;
    defer want.deinit(gpa);
    const w = c.writer();
    try w.writeAll("123456789");
    try want.appendSlice(gpa, "123456789");
    var payload: [40_000]u8 = undefined;
    for (&payload, 0..) |*x, i| x.* = @truncate(i *% 7 +% 1);
    try w.writeAll(&payload);
    try want.appendSlice(gpa, &payload);
    try w.splatByteAll('z', 20_000);
    try want.appendNTimes(gpa, 'z', 20_000);
    try w.flush();

    const sent = try gpa.dupe(u8, h.sink.written()[from..]);
    defer gpa.free(sent);
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(gpa);
    var lens: std.ArrayList(usize) = .empty;
    defer lens.deinit(gpa);
    var at: usize = 0;
    while (at < sent.len) {
        const hd = record.parseHeader(sent[at..][0..5]);
        const opened = try rx.open(sent[at..][0 .. 5 + hd.length]);
        try testing.expectEqual(record.ContentType.application_data, opened.content_type);
        try got.appendSlice(gpa, opened.content);
        try lens.append(gpa, opened.content.len);
        at += 5 + hd.length;
    }
    try testing.expectEqualSlices(u8, want.items, got.items);
    // 60,009 octets: three full records and the rest — the 9-octet header
    // did not go out alone.
    try testing.expectEqualSlices(usize, &.{ 16384, 16384, 16384, 60_009 - 3 * 16384 }, lens.items);

    // Octets kept across a record are refused, not copied.
    try w.writeAll("ab");
    try testing.expectError(error.WriteFailed, w.rebase(1, w.buffer.len));
    try testing.expectEqual(error.RecordBoundary, c.err.?);
}

/// Opens every record of `sent` with `rx`, collecting each one's content.
fn openAll(gpa: std.mem.Allocator, rx: *record.Protection, sent: []u8, contents: *std.ArrayList([]u8)) !void {
    var at: usize = 0;
    while (at < sent.len) {
        const hd = record.parseHeader(sent[at..][0..5]);
        const opened = try rx.open(sent[at..][0 .. 5 + hd.length]);
        try contents.append(gpa, opened.content);
        at += 5 + hd.length;
    }
}

test "writer(): octets written before a read are sealed first and keep their place" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
    defer h.destroy();
    const c = &h.conn;
    try c.handshake();
    const from = h.sink.written().len;
    var rx: record.Protection = undefined;
    try rx.init(c.server.suite, c.server.server_application_secret[0..48]);

    const w = c.writer();
    try w.writeAll("a");
    // The ping is already in the input: this read queues "a" and sends
    // nothing, and the next write must not land on the sealed record.
    try testing.expectEqualStrings("ping\n", (try nextData(c, .streams)).?);
    try w.writeAll("b");
    try w.flush();

    const sent = try gpa.dupe(u8, h.sink.written()[from..]);
    defer gpa.free(sent);
    var contents: std.ArrayList([]u8) = .empty;
    defer contents.deinit(gpa);
    try openAll(gpa, &rx, sent, &contents);
    try testing.expectEqual(@as(usize, 2), contents.items.len);
    try testing.expectEqualStrings("a", contents.items[0]);
    try testing.expectEqualStrings("b", contents.items[1]);
}

test "writeSlot: no slot while a KeyUpdate is due, even where a short record would fit" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
    defer h.destroy();
    const c = &h.conn;
    try c.handshake();
    const s = &c.server;
    // Pretend output is pending until 25 octets are left above the alert
    // reserve: a 3-octet record fits (22 of overhead), the KeyUpdate (27)
    // does not.
    s.out.len = s.out.buf.len - outbound.alert_reserve - 25;
    try s.keyUpdate(.update_not_requested);
    try testing.expect(s.tx_update != null);
    try testing.expectEqual(@as(usize, 0), (try s.writeSlot()).len);
    s.out.len = 0;
    try testing.expect((try s.writeSlot()).len != 0);
    try testing.expect(s.tx_update == null);
}

test "writer(): drain takes the last slice `splat` times — none at 0" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
    defer h.destroy();
    const c = &h.conn;
    try c.handshake();
    const w = c.writer();
    try testing.expectEqual(@as(usize, 2), try w.vtable.drain(w, &.{ "ab", "cd" }, 0));
    try testing.expectEqual(@as(usize, 3), try w.vtable.drain(w, &.{ "x", "yz" }, 1));
    try testing.expectEqual(@as(usize, 3), try w.vtable.drain(w, &.{"q"}, 3));
    try testing.expectEqualStrings("abxyzqqq", w.buffered());
}

test "writeAll into an output that never takes a record is OutputFull, not a loop" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
    defer h.destroy();
    const c = &h.conn;
    try c.handshake();
    // As if the writer's buffer were below `minOutputLen`: room for the
    // alert reserve and a few octets, never a record.
    const full = c.server.out.buf;
    c.server.out.buf = full[0 .. outbound.alert_reserve + 10];
    try testing.expectError(error.OutputFull, c.writeAll("x"));
    c.server.out.buf = full;
    c.deinit();
    // After deinit no alias is left to write into.
    try testing.expectEqual(@as(usize, 0), c.writer().buffer.len);
    try testing.expectEqual(@as(usize, 0), c.reader().buffer.len);
}

test "reader(): more contiguous octets than one record holds is RecordBoundary" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
    defer h.destroy();
    const c = &h.conn;
    // "ping\n" came in one record of five octets: six are not there.
    const r = c.reader();
    try testing.expectError(error.ReadFailed, r.peek(6));
    try testing.expectEqual(error.RecordBoundary, c.err.?);
    try testing.expectEqualStrings("ping\n", r.buffered());
}

test "reader(): std's delimiter helpers answer from the buffered record; with none buffered the first call is StreamTooLong" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    {
        const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
        defer h.destroy();
        const r = h.conn.reader();
        // Fresh: std's buffer has no spare capacity, so it asks `stream` with a
        // failing writer -- the record is loaded, the call says StreamTooLong.
        try testing.expectError(error.StreamTooLong, r.takeDelimiterInclusive('\n'));
        try testing.expectEqualStrings("ping\n", r.buffered());
        // Now it answers from the record.
        try testing.expectEqualStrings("ping\n", try r.takeDelimiterInclusive('\n'));
    }
    {
        const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
        defer h.destroy();
        const r = h.conn.reader();
        // `peekGreedy(1)` first: a record is buffered, the helper finds the line.
        _ = try r.peekGreedy(1);
        try testing.expectEqualStrings("ping", try r.peekDelimiterExclusive('\n'));
        // A delimiter the record does not hold: StreamTooLong, nothing consumed.
        try testing.expectError(error.StreamTooLong, r.takeDelimiterInclusive('x'));
        try testing.expectEqualStrings("ping\n", r.buffered());
    }
}

test "a recording with one octet of OpenSSL's flipped is refused" {
    // The client's Finished sits in the last records before the
    // application data; flipping the final octet of the recording hits
    // the client's close_notify (sealed) instead: bad_record_mac either way.
    const v = vectors.cases[1];
    try testing.expectEqualStrings("p256-aes128", v.name);
    const flipped = try testing.allocator.dupe(u8, v.client);
    defer testing.allocator.free(flipped);
    flipped[flipped.len - 1] ^= 1;
    var w = v;
    w.client = flipped;
    try testing.expectError(error.BadRecordMac, replay(testing.allocator, w, .calls));
}

// ── dead-stack probe of a whole handshake (`burn.handshake_burn`) ───────

const sp = @import("testkit").stackprobe;
/// Past the deepest burn under these handshakes (`rsa`'s private operation,
/// 160 KiB; `tls13`'s hybrid kex burns 56 on x86_64, 160 elsewhere) and the
/// frames above it. One call per measurement: a second
/// `handshake` on a connected `Connection` does nothing.
const PHs = sp.Probe(.{ .window = 320 * 1024, .repeats = 1 });

test "STACKPROBE: no secret residue after a recorded handshake (full, hybrid, HRR, resumed, mTLS, RSA)" {
    try sp.skipUnlessOptimized();
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    inline for (.{ "p256-aes256-x25519", "go-no-hybrid", "p256-default", "hrr-p256", "resume", "mtls-p256", "rsa2048-pss", "p384", "ed25519" }) |name| {
        const h: *Harness = try .create(gpa, try caseNamed(name), &keys);
        defer h.destroy();
        const s = &h.conn.server;
        // The client's Certificate and CertificateVerify are checked in
        // unburned steps (public data: its chain, its signature, the
        // transcript hash), whose verifier frames reach far below the
        // burns: needles only there.
        const mtls = comptime std.mem.startsWith(u8, name, "mtls");
        // In a build for size `Server.findShare`'s frame reaches below the
        // burn: its two zeroed bitsets of the groups the client named, and at
        // their end the length of the client's share, an octet on x86_64 and
        // seven on arm64. Public, and the rule takes the zeros for a burn, so
        // here fewer octets than one needle window are let through. To see
        // them again: with `.residue = true` here the probe prints their depth,
        // and a debugger's watchpoint at that address stops in `findShare`
        // (x86_64, 2026-12-25: `share.len`, 0x20, 60932 octets deep).
        const small = @import("builtin").mode == .small;
        const expect: sp.Expect = .{ .residue = !mtls and !small };
        const r = try PHs.run(name, Connection.handshake, .{&h.conn}, &[_][]const u8{
            &keys.p256.bytes,             &keys.p384.bytes,             &keys.ed.bytes,
            &s.client_application_secret, &s.server_application_secret, &s.exporter_master_secret,
        }, expect);
        if (small and !mtls and r.residue_bytes >= 16) {
            std.debug.print("{s}: {d} octets down to {d} below the burn\n", .{ name, r.residue_bytes, r.residue_deepest });
            return error.DeadStackResidue;
        }
        try testing.expect(s.isConnected());
    }
}

// ── the first flight alone (wave 2 of the 2026-11-06 mutation run) ──────
// The probe above ends after the client's Finished, whose burn is at the same depth as the
// ClientHello step's and cleans up after it. Here the client sends its ClientHello and stops:
// what is left on the stack is the ClientHello step's alone (`onClientHello`'s burn).

test "STACKPROBE: no secret residue while the first flight waits for the client's Finished" {
    try sp.skipUnlessOptimized();
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const h: *Harness = try .create(gpa, try caseNamed("p256-default"), &keys);
    defer h.destroy();
    // The first record is the ClientHello; the transport ends behind it.
    const first = 5 + std.mem.readInt(u16, h.in_buf[3..5], .big);
    h.reader = .fixed(h.in_buf[0..first]);
    h.reader.buffer = h.in_buf;
    const s = &h.conn.server;
    _ = try PHs.run("first flight", Connection.handshake, .{&h.conn}, &[_][]const u8{
        &keys.p256.bytes,          &s.handshake_secret,          &s.client_handshake_secret,
        &s.master_secret,          &s.client_application_secret, &s.server_application_secret,
        &s.exporter_master_secret,
    }, .{ .residue = false });
    try testing.expect(!s.isConnected());
}

// ── wave 3 of the whole-module mutation run, 2026-11-07 ─────────────────

/// Replace what is left of the recording with `contents`, each sealed as
/// one client application data record under `tx`.
fn injectRecords(h: *Harness, tx: *record.Protection, contents: []const []const u8) !void {
    var n: usize = 0;
    for (contents) |d| {
        @memcpy(h.in_buf[n + 5 ..][0..d.len], d);
        n += (try tx.seal(h.in_buf[n..], d.len, .application_data, 0)).len;
    }
    h.reader.seek = 0;
    h.reader.end = n;
}

fn clientTx(c: *Connection) !record.Protection {
    var tx: record.Protection = undefined;
    try tx.init(c.server.suite, c.server.client_application_secret[0..c.server.suite.hashLen().?]);
    return tx;
}

test "wave 3: Connection.serialize sends what the server queued and lets go of an empty writer slot" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    for (0..2) |case| {
        const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
        defer h.destroy();
        h.cfg.enable_secret_extraction = true;
        const c = &h.conn;
        try c.handshake();
        const from = h.sink.written().len;
        if (case == 0) _ = try c.writer().writableSliceGreedy(1) else _ = try c.server.write("q");
        var blob: [8192]u8 = undefined;
        const key: [32]u8 = @splat(7);
        _ = try c.serialize(&blob, &key, "");
        try testing.expectEqual(case == 1, h.sink.written().len > from);
    }
}

test "wave 3: a signature the server refuses still sends its alert" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const h: *Harness = try .create(gpa, try caseNamed("p256-default"), &keys);
    defer h.destroy();
    h.ck.key = null;
    h.ck.offload = .{ .schemes = &.{0x0403} };
    const Empty = struct {
        fn sign(_: ?*anyopaque, _: u16, _: []const u8, _: []u8) error{SigningFailed}![]const u8 {
            return "";
        }
    };
    h.conn.signer = .{ .sign = Empty.sign };
    try testing.expectError(error.InternalError, h.conn.handshake());
    try testing.expectEqual(@as(usize, 0), h.conn.server.pendingOutput().len);
}

test "wave 3: read on a fresh connection takes the early data" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const h: *Harness = try .create(gpa, try caseNamed("early"), &keys);
    defer h.destroy();
    try testing.expectEqualStrings("ping\n", (try h.conn.read()).?);
    try testing.expect(h.conn.server.inEarlyData());
}

test "wave 3: read skips an empty application data record; writeAll sends at once" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
    defer h.destroy();
    const c = &h.conn;
    try c.handshake();
    var tx = try clientTx(c);
    try injectRecords(h, &tx, &.{ "", "x" });
    try testing.expectEqualStrings("x", (try c.read()).?);
    const from = h.sink.written().len;
    try c.writeAll("hello");
    try testing.expectEqual(@as(usize, 0), c.server.pendingOutput().len);
    try testing.expect(h.sink.written().len > from);
}

test "wave 3: keyUpdate seals what writer() holds first, and goes out even behind a full output" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    {
        const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
        defer h.destroy();
        const c = &h.conn;
        try c.handshake();
        const from = h.sink.written().len;
        var secret: [48]u8 = c.server.server_application_secret[0..48].*;
        const w = c.writer();
        try w.writeAll("abc");
        try c.keyUpdate(.update_not_requested);
        try w.writeAll("def");
        try w.flush();
        const sent = try gpa.dupe(u8, h.sink.written()[from..]);
        defer gpa.free(sent);
        var rx: record.Protection = undefined;
        try rx.init(c.server.suite, &secret);
        var got: [3][]const u8 = undefined;
        var n: usize = 0;
        var at: usize = 0;
        while (at < sent.len) : (n += 1) {
            const hd = record.parseHeader(sent[at..][0..5]);
            const o = try rx.open(sent[at..][0 .. 5 + hd.length]);
            at += 5 + hd.length;
            got[n] = o.content;
            if (o.content_type == .handshake) {
                secret = std.crypto.tls.hkdfExpandLabel(std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384), secret, "traffic upd", "", 48);
                try rx.init(c.server.suite, &secret);
            }
        }
        try testing.expectEqual(@as(usize, 3), n);
        try testing.expectEqualStrings("abc", got[0]);
        try testing.expectEqualSlices(u8, &.{ 24, 0, 0, 1, 0 }, got[1]);
        try testing.expectEqualStrings("def", got[2]);
    }
    {
        const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
        defer h.destroy();
        const c = &h.conn;
        try c.handshake();
        while (c.server.out.slot().len > 64) _ = c.server.write(&@as([1024]u8, @splat('x'))) catch break;
        while (c.server.out.slot().len > 0) _ = c.server.write("y") catch break;
        try c.keyUpdate(.update_not_requested);
        try testing.expect(c.server.tx_update == null);
    }
}

test "wave 3: reader() vtable — stream and discard advance, a fresh record starts at 0, rebase keeps unread octets" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
    defer h.destroy();
    const c = &h.conn;
    try c.handshake();
    var tx = try clientTx(c);
    try injectRecords(h, &tx, &.{ "abcde", "xy" });
    const r = c.reader();
    var buf: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try testing.expectEqual(@as(usize, 3), try r.vtable.stream(r, &w, .limited(3)));
    try testing.expectEqualStrings("abc", w.buffered());
    try testing.expectEqualStrings("de", r.buffered());
    try testing.expectError(error.ReadFailed, r.vtable.rebase(r, 10));
    try testing.expectEqual(error.RecordBoundary, c.err.?);
    try testing.expectEqualStrings("de", r.buffered());
    try testing.expectEqual(@as(usize, 2), try r.vtable.discard(r, .limited(10)));
    try testing.expectEqual(@as(usize, 0), r.buffered().len);
    try testing.expectEqual(@as(usize, 2), try r.vtable.discard(r, .limited(10)));
    try testing.expectEqual(@as(usize, 0), r.buffered().len);
}

test "wave 3: writer() vtable — rebase gives a fresh record or refuses one too short; no room is OutputFull; a full-size slot sends nothing early" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    {
        const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
        defer h.destroy();
        const c = &h.conn;
        try c.handshake();
        const w = c.writer();
        try w.vtable.rebase(w, 0, 10);
        try testing.expect(w.buffer.len - w.end >= 10);
        try testing.expectError(error.WriteFailed, w.vtable.rebase(w, 0, 20000));
        try testing.expectEqual(error.RecordBoundary, c.err.?);
    }
    {
        const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
        defer h.destroy();
        const c = &h.conn;
        try c.handshake();
        _ = try c.server.write("q");
        const from = h.sink.written().len;
        try c.writer().writeAll("abc");
        try testing.expectEqual(from, h.sink.written().len);
    }
    {
        const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
        defer h.destroy();
        const c = &h.conn;
        try c.handshake();
        const full = c.server.out.buf;
        defer c.server.out.buf = full;
        c.server.out.buf = full[0 .. outbound.alert_reserve + 10];
        const w = c.writer();
        try testing.expectError(error.WriteFailed, w.vtable.drain(w, &.{"x"}, 1));
        try testing.expectEqual(error.OutputFull, c.err.?);
    }
}

test "wave 3: QUIC — secrets by state, the application read level, early data's secret, an output too small is internal_error" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const Frames = struct {
        fn feed(s: *server_mod.Server, v: vectors.Case, at: *usize) !server_mod.Server.QuicResult {
            const n = std.mem.readInt(u32, v.client[at.* + 1 ..][0..4], .big);
            const data = v.client[at.* + 5 ..][0..n];
            const level: server_mod.QuicLevel = @fromBackingInt(@intCast(v.client[at.*]));
            at.* += 5 + n;
            const r = try s.quicFeed(level, data);
            while (s.quicOutput()) |o| s.discardOutput(o.data.len);
            return r;
        }
    };
    {
        const v = try caseNamed("quic-basic");
        const h: *Harness = try .create(gpa, v, &keys);
        defer h.destroy();
        const s = &h.conn.server;
        var at: usize = 0;
        while (at < v.client.len) _ = try Frames.feed(s, v, &at);
        try testing.expect(s.isConnected());
        const L = s.suite.hashLen().?;
        try testing.expectEqualSlices(u8, s.client_application_secret[0..L], s.quicSecret(.read, .application).?);
        // After the handshake the client's CRYPTO data is read at the application level.
        _ = try s.quicFeed(.application, &.{ 24, 0 });
        try testing.expectError(error.UnexpectedMessage, s.quicFeed(.handshake, &.{0}));
    }
    {
        // Over TCP there are no QUIC secrets.
        const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
        defer h.destroy();
        try h.conn.handshake();
        try testing.expectEqual(null, h.conn.server.quicSecret(.read, .application));
        try testing.expectEqual(null, h.conn.server.quicSecret(.write, .application));
    }
    {
        // A HelloRetryRequest: a suite, no application keys yet.
        const v = try caseNamed("quic-hrr");
        const h: *Harness = try .create(gpa, v, &keys);
        defer h.destroy();
        const s = &h.conn.server;
        var at: usize = 0;
        _ = try Frames.feed(s, v, &at);
        try testing.expect(s.usedHelloRetryRequest());
        try testing.expectEqual(null, s.quicSecret(.write, .application));
    }
    {
        const v = try caseNamed("quic-early");
        const h: *Harness = try .create(gpa, v, &keys);
        defer h.destroy();
        const s = &h.conn.server;
        var at: usize = 0;
        const r = try Frames.feed(s, v, &at);
        try testing.expect(r.event.? == .early_data_accepted);
        const early = s.quicSecret(.read, .early).?;
        try testing.expect(!std.mem.allEqual(u8, early, 0));
    }
    {
        const v = try caseNamed("quic-basic");
        const h: *Harness = try .create(gpa, v, &keys);
        defer h.destroy();
        const s = &h.conn.server;
        const full = s.out.buf;
        defer s.out.buf = full;
        s.out.buf = full[0..200];
        var at: usize = 0;
        try testing.expectError(error.OutputFull, Frames.feed(s, v, &at));
        try testing.expectEqual(@import("alert.zig").Description.internal_error, s.quicAlert().?);
    }
}

test "wave 3: an EndOfEarlyData with the next message's start in its record is unexpected_message" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const h: *Harness = try .create(gpa, try caseNamed("early"), &keys);
    defer h.destroy();
    try h.conn.handshake();
    try testing.expect(h.conn.server.inEarlyData());
    // Under the client's early key, the next record's sequence number.
    var tx = h.conn.server.inbound.rx;
    var buf: [64]u8 = undefined;
    @memcpy(buf[5..][0..5], &[_]u8{ 5, 0, 0, 0, 20 });
    try testing.expectError(error.UnexpectedMessage, h.conn.server.feed(try tx.seal(&buf, 5, .handshake, 0)));
}

test "wave 3: issued tickets leave no secret in the peer buffer" {
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const v = try caseNamed("mtls-resume-new");
    try testing.expect(v.tickets and v.client_auth != .off);
    const h: *Harness = try .create(gpa, v, &keys);
    defer h.destroy();
    try h.conn.handshake();
    const leaf = h.conn.server.peerCertificate().?;
    const head = @intFromPtr(leaf.ptr) - @intFromPtr(h.peer.ptr);
    try testing.expect(head > 0 and head < h.peer.len);
    try testing.expect(std.mem.allEqual(u8, h.peer[0..head], 0));
}

test "STACKPROBE: wave 3 — no secret residue after Server.deserialize" {
    try sp.skipUnlessOptimized();
    const gpa = testing.allocator;
    var keys: Keys = try .init(gpa);
    defer keys.deinit(gpa);
    const h: *Harness = try .create(gpa, try caseNamed("p256-aes256-x25519"), &keys);
    defer h.destroy();
    h.cfg.enable_secret_extraction = true;
    try h.conn.handshake();
    // `serialize` wipes them: the needles are copies.
    const s = &h.conn.server;
    var secrets: [3][48]u8 = .{ s.client_application_secret, s.server_application_secret, s.exporter_master_secret };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&secrets));
    var blob_buf: [8192]u8 = undefined;
    const key: [32]u8 = @splat(7);
    const blob = try h.conn.serialize(&blob_buf, &key, "");
    const joiner = try gpa.alloc(u8, inbound.Joiner.bufferLen(inbound.default_max_message));
    defer gpa.free(joiner);
    const out = try gpa.alloc(u8, h.out.len);
    defer gpa.free(out);
    const peer = try gpa.alloc(u8, h.peer.len);
    defer gpa.free(peer);
    const restored = try gpa.create(server_mod.Server);
    defer gpa.destroy(restored);
    _ = try PHs.run("deserialize", server_mod.Server.deserialize, .{ restored, &h.cfg, joiner, out, peer, blob, &key, "" }, &[_][]const u8{ &secrets[0], &secrets[1], &secrets[2] }, .{});
    defer restored.deinit();
    try testing.expect(restored.isConnected());
}
