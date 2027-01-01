// SPDX-License-Identifier: MIT

//! `quic.zig` in memory: whole handshakes against `tlsserver`'s QUIC mode
//! (CRYPTO octets are plain messages there, so a genuine flight can be cut
//! and changed anywhere), and every message a server may get wrong.

const std = @import("std");
const tls = std.crypto.tls;
const mem = std.mem;
const testing = std.testing;
const tlsserver = @import("tlsserver");
const tlsresume = @import("tlsresume");
const tls13 = @import("tls13");
const Client = @import("Client.zig");
const hello = @import("hello.zig");
const ech = @import("ech.zig");
const session = @import("session.zig");
const quic = @import("quic.zig");
const verify = @import("verify.zig");
const ClientKeyPair = @import("keypair.zig").ClientKeyPair;
const QuicClient = quic.QuicClient;
const Server = tlsserver.Server;
const Suite = tlsserver.record.CipherSuite;
const certs = tlsserver.test_fixtures;

const host = "good.example.test";
/// 2026-12-23, inside every fixture's validity.
pub const base_s: i64 = 1_797_984_000;
const client_tp = "\x01\x04\x80\x00\x75\x30client parameters";
const server_tp = "\x04\x04\x80\x10\x00\x00server parameters";

fn at(seconds: i64) std.Io.Timestamp {
    return .{ .nanoseconds = @as(i96, base_s + seconds) * std.time.ns_per_s };
}

fn derFromPem(comptime pem: []const u8) []const u8 {
    const S = struct {
        const der = blk: {
            @setEvalBranchQuota(1_000_000);
            const begin = mem.find(u8, pem, "-----\n").? + 6;
            const end = mem.find(u8, pem, "\n-----END").?;
            var clean: [end - begin]u8 = undefined;
            var len: usize = 0;
            for (pem[begin..end]) |ch| if (ch != '\n') {
                clean[len] = ch;
                len += 1;
            };
            const b64 = clean[0..len];
            var out: [std.base64.standard.Decoder.calcSizeForSlice(b64) catch unreachable]u8 = undefined;
            std.base64.standard.Decoder.decode(&out, b64) catch unreachable;
            break :blk out;
        };
    };
    return &S.der;
}

pub fn entropyOf(seed: u64) [Client.Options.entropy_len]u8 {
    var prng = std.Random.DefaultPrng.init(seed);
    var e: [Client.Options.entropy_len]u8 = undefined;
    prng.random().bytes(&e);
    return e;
}

/// What the server of a test does; the client's side is `quic.Options`.
pub const ServerSetup = struct {
    cert: enum { chain, p256, p384, ed25519, rsa2048, p521, mldsa65 } = .chain,
    suites: []const Suite = &.{ .aes_128_gcm_sha256, .aes_256_gcm_sha384, .chacha20_poly1305_sha256 },
    groups: []const u16 = &tlsserver.server.default_groups,
    alpn: []const []const u8 = &.{"h3"},
    transport_parameters: []const u8 = server_tp,
    tickets: bool = false,
    early: bool = false,
    client_auth: enum { off, optional, mandatory } = .off,
    client_schemes: ?[]const u16 = null,
    accept_any_client: bool = false,
    authorities: []const []const u8 = &.{},
    ech: enum { off, right_key, wrong_key } = .off,
};

fn acceptAny(_: ?*const anyopaque, _: []const []const u8, _: i64) tlsserver.clientauth.VerifyError!void {}

/// Everything a server farm keeps between connections, and the client's trust
/// anchor. On the heap: the configurations point into it.
pub const World = struct {
    gpa: mem.Allocator,
    now_ms: i64,
    chain: *tlsserver.CertKeyPair,
    pairs: [2]?*tlsserver.CertKeyPair,
    p256: std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey,
    p384: std.crypto.sign.ecdsa.EcdsaP384Sha384.SecretKey,
    ed: std.crypto.sign.Ed25519.SecretKey,
    rsa: @import("rsa").SecretKey,
    csprng: std.Random.DefaultCsprng,
    ring: tlsresume.stek.DefaultRing,
    stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing),
    tickets: tlsserver.Tickets,
    strikes: tlsresume.replay.StrikeRegister,
    early: tlsserver.server.EarlyData,
    anchors: [2][]const u8,
    verifier: tlsserver.X509Verifier,
    ech_config: [128]u8,
    ech_list: [130]u8,
    ech_list_len: usize,
    ech_private: [32]u8,
    ech_wrong: [32]u8,
    bundle: std.crypto.Certificate.Bundle,
    lock: std.Io.RwLock,

    pub fn create(gpa: mem.Allocator) !*World {
        const w = try gpa.create(World);
        errdefer gpa.destroy(w);
        w.gpa = gpa;
        w.now_ms = base_s * 1000;
        w.chain = try gpa.create(tlsserver.CertKeyPair);
        errdefer gpa.destroy(w.chain);
        try w.chain.fromPem(gpa, @embedFile("testdata/leaf.pem") ++ @embedFile("testdata/inter.pem"), @embedFile("testdata/leaf.key.pem"));
        errdefer w.chain.deinit(gpa);
        w.pairs = @splat(null);
        w.p256 = try .fromBytes(certs.p256_scalar);
        w.p384 = try .fromBytes(certs.p384_scalar);
        w.ed = try .fromBytes(certs.ed25519_secret);
        w.csprng = .init(@splat(0x51));
        w.ring = .init();
        w.ring.rotate(1, &@as([32]u8, @splat(0x33)), base_s);
        w.stek = .{ .ring = &w.ring };
        w.tickets = .{ .ticketer = w.stek.ticketer(), .clock = .{ .ctx = w, .now_ms = clock } };
        w.strikes = .init(gpa, 64, 3600 * 1000);
        w.early = .{ .max_size = 0xffffffff, .replay = tlsserver.server.strikeRegisterGuard(&w.strikes) };
        w.anchors = .{ derFromPem(@embedFile("testdata/client-ca.pem")), &tlsserver.test_client_fixtures.ca_cert };
        w.verifier = .{ .gpa = gpa, .anchors = &w.anchors };
        w.ech_private = @splat(0x42);
        w.ech_wrong = @splat(0x43);
        w.bundle = .empty;
        errdefer w.bundle.deinit(gpa);
        try w.bundle.bytes.appendSlice(gpa, derFromPem(@embedFile("testdata/root.pem")));
        try w.bundle.parseCert(gpa, 0, base_s);
        w.lock = .init;
        return w;
    }

    pub fn destroy(w: *World) void {
        const gpa = w.gpa;
        for (w.pairs) |p| if (p) |x| {
            x.deinit(gpa);
            gpa.destroy(x);
        };
        w.chain.deinit(gpa);
        gpa.destroy(w.chain);
        w.strikes.deinit();
        w.bundle.deinit(gpa);
        gpa.destroy(w);
    }

    fn clock(ctx: ?*anyopaque) i64 {
        const w: *World = @ptrCast(@alignCast(ctx.?));
        return w.now_ms;
    }

    fn pair(w: *World, comptime name: []const u8, i: usize) !*tlsserver.CertKeyPair {
        if (w.pairs[i]) |p| return p;
        const v = tlsserver.testKeyVector(name);
        const p = try w.gpa.create(tlsserver.CertKeyPair);
        errdefer w.gpa.destroy(p);
        try p.fromPem(w.gpa, v.cert_pem, v.key_pem);
        w.pairs[i] = p;
        return p;
    }

    /// An ECHConfigList of one config naming `public_name`; the servers'
    /// `.right_key` opens what is sealed to it.
    pub fn echList(w: *World, public_name: []const u8) ![]const u8 {
        const public = std.crypto.dh.X25519.recoverPublicKey(w.ech_private);
        const config = try tlsserver.ech.makeConfig(w.ech_list[2..], 7, &public, public_name, 0);
        mem.writeInt(u16, w.ech_list[0..2], @intCast(config.len), .big);
        w.ech_list_len = 2 + config.len;
        return w.ech_list[0..w.ech_list_len];
    }

    /// The client's options for a verified connection to `host`.
    pub fn options(w: *World, entropy: *const [Client.Options.entropy_len]u8) quic.Options {
        return .{
            .host = .{ .explicit = host },
            .ca = .{ .bundle = .{ .gpa = w.gpa, .io = testing.io, .lock = &w.lock, .bundle = &w.bundle } },
            .alpn_protocols = &.{"h3"},
            .transport_parameters = client_tp,
            .realtime_now = .{ .nanoseconds = @as(i96, w.now_ms) * std.time.ns_per_ms },
            .entropy = entropy,
        };
    }
};

/// Room for an ML-DSA client certificate.
const max_leaf_len = 8192;

/// One server connection.
pub const Peer = struct {
    w: *World,
    single: [1][]const u8,
    ck: tlsserver.CertifiedKey,
    quic_cfg: tlsserver.server.Quic,
    client_auth: tlsserver.ClientAuth,
    ech_key: tlsserver.ech.Key,
    ech_cfg: tlsserver.ech.Ech,
    cfg: tlsserver.Config,
    joiner: [tlsserver.inbound.Joiner.bufferLen(tlsserver.inbound.default_max_message)]u8,
    out: [32 * 1024]u8,
    peer: [tlsserver.server.peerBufferLen(max_leaf_len)]u8,
    ech_buf: [tlsserver.ech.bufferLen(8192)]u8,
    server: Server,

    pub fn create(w: *World, setup: ServerSetup) !*Peer {
        const p = try w.gpa.create(Peer);
        errdefer w.gpa.destroy(p);
        p.w = w;
        p.ck = switch (setup.cert) {
            .chain => w.chain.certifiedKey(),
            .p521 => (try w.pair("p521-pkcs8", 0)).certifiedKey(),
            .mldsa65 => (try w.pair("mldsa65-both", 1)).certifiedKey(),
            .p256 => .{ .chain = &p.single, .key = .{ .ecdsa_p256 = &w.p256 } },
            .p384 => .{ .chain = &p.single, .key = .{ .ecdsa_p384 = &w.p384 } },
            .ed25519 => .{ .chain = &p.single, .key = .{ .ed25519 = &w.ed } },
            .rsa2048 => blk: {
                try w.rsa.fromDer(&certs.rsa2048_pkcs1);
                break :blk .{ .chain = &p.single, .key = .{ .rsa = &w.rsa } };
            },
        };
        p.single = .{switch (setup.cert) {
            .p256 => &certs.p256_cert,
            .p384 => &certs.p384_cert,
            .ed25519 => &certs.ed25519_cert,
            .rsa2048 => &certs.rsa2048_cert,
            else => "",
        }};
        p.quic_cfg = .{ .transport_parameters = setup.transport_parameters };
        p.client_auth = .{
            .verifier = if (setup.accept_any_client) .{ .ctx = null, .verify = acceptAny } else w.verifier.verifier(),
            .mandatory = setup.client_auth == .mandatory,
            .authorities = setup.authorities,
            .max_leaf_len = max_leaf_len,
            .clock = .{ .ctx = w, .now_ms = World.clock },
        };
        if (setup.client_schemes) |s| p.client_auth.schemes = s;
        if (setup.ech != .off) {
            const private = if (setup.ech == .right_key) &w.ech_private else &w.ech_wrong;
            const public = std.crypto.dh.X25519.recoverPublicKey(private.*);
            p.ech_key = .{ .config = try tlsserver.ech.makeConfig(&w.ech_config, 7, &public, "public.example", 0), .private_key = private };
            p.ech_cfg = .{ .keys = (&p.ech_key)[0..1] };
        }
        p.cfg = .{
            .certificate = .{ .fixed = &p.ck },
            .cipher_suites = setup.suites,
            .groups = setup.groups,
            .alpn_protocols = setup.alpn,
            .random = w.csprng.random(),
            .tickets = if (setup.tickets) &w.tickets else null,
            .client_auth = if (setup.client_auth != .off) &p.client_auth else null,
            .early_data = if (setup.early) &w.early else null,
            .quic = &p.quic_cfg,
            .ech = if (setup.ech != .off) &p.ech_cfg else null,
        };
        p.server = .init(&p.cfg, &p.joiner, &p.out);
        p.server.setPeerBuffer(&p.peer);
        p.server.setEchBuffer(&p.ech_buf);
        return p;
    }

    pub fn destroy(p: *Peer) void {
        p.server.deinit();
        p.w.gpa.destroy(p);
    }
};

/// How the server's octets are cut into `feed` calls.
const Cut = union(enum) { whole, every: usize, random: u64 };

/// The secrets of both sides as they appeared, and what `feed` reported.
pub const Seen = struct {
    const Slot = struct { len: usize = 0, buf: [48]u8 = undefined };
    client: [2][4]Slot = @splat(@splat(.{})),
    server: [2][4]Slot = @splat(@splat(.{})),
    /// What the server's parameters must be.
    want_params: []const u8 = server_tp,
    transport_parameters: usize = 0,
    early_data: ?bool = null,
    handshake_done: usize = 0,
    tickets: usize = 0,
    /// Times the path of the server's chain was judged outside `feed`.
    chain_needed: usize = 0,
    /// The server's view of the client's parameters.
    client_params: bool = false,

    fn note(slot: *Slot, s: ?[]const u8) !void {
        const x = s orelse return;
        if (slot.len != 0) return testing.expectEqualSlices(u8, slot.buf[0..slot.len], x);
        try testing.expect(x.len <= 48 and !mem.allEqual(u8, x, 0));
        slot.len = x.len;
        @memcpy(slot.buf[0..x.len], x);
    }

    fn look(seen: *Seen, c: *const QuicClient, s: *const Server) !void {
        inline for (.{ quic.Direction.read, quic.Direction.write }) |dir| {
            for (0..4) |l| {
                try note(&seen.client[@backingInt(dir)][l], c.secret(dir, @fromBackingInt(@intCast(l))));
                try note(&seen.server[@backingInt(dir)][l], s.quicSecret(if (dir == .read) .write else .read, @fromBackingInt(@intCast(l))));
            }
        }
    }

    /// Handshake and application secrets are there both ways and the same.
    fn expectEqualSecrets(seen: *const Seen, early: bool) !void {
        for (0..2) |dir| for (0..4) |l| {
            const want = l >= 2 or (l == 1 and early and dir == @backingInt(quic.Direction.write));
            const a = &seen.client[dir][l];
            const b = &seen.server[dir][l];
            if (!want) {
                try testing.expectEqual(@as(usize, 0), b.len);
                if (l == 0 or dir == @backingInt(quic.Direction.read)) try testing.expectEqual(@as(usize, 0), a.len);
                continue;
            }
            try testing.expect(a.len != 0);
            try testing.expectEqualSlices(u8, b.buf[0..b.len], a.buf[0..a.len]);
        };
    }
};

fn result(seen: *Seen, r: quic.Result) !void {
    if (r.transport_parameters) |p| {
        seen.transport_parameters += 1;
        try testing.expectEqualStrings(seen.want_params, p);
    }
    if (r.early_data) |e| {
        try testing.expect(seen.early_data == null);
        seen.early_data = e;
    }
    if (r.handshake_done) seen.handshake_done += 1;
    if (r.ticket_stored) seen.tickets += 1;
}

/// Both ends until neither has anything to say.
pub fn drive(c: *QuicClient, s: *Server, cut: Cut, seen: *Seen) !void {
    var prng = std.Random.DefaultPrng.init(if (cut == .random) cut.random else 0);
    const r = prng.random();
    try seen.look(c, s);
    while (true) {
        var idle = true;
        while (c.output()) |o| {
            idle = false;
            const n = switch (cut) {
                .whole => o.data.len,
                .every => |k| @min(k, o.data.len),
                .random => r.intRangeAtMost(usize, 1, o.data.len),
            };
            const got = try s.quicFeed(@fromBackingInt(@backingInt(o.level)), o.data[0..n]);
            if (got.transport_parameters) |p| {
                try testing.expectEqualStrings(client_tp, p);
                seen.client_params = true;
            }
            c.discardOutput(n);
            try seen.look(c, s);
        }
        while (s.quicOutput()) |o| {
            idle = false;
            const n = switch (cut) {
                .whole => o.data.len,
                .every => |k| @min(k, o.data.len),
                .random => r.intRangeAtMost(usize, 1, o.data.len),
            };
            var got = try c.feed(@fromBackingInt(@backingInt(o.level)), o.data[0..n]);
            if (got.chain_needed) {
                // `Options.chain_elsewhere`: the Finished is the last octet of
                // its level, and nothing of the server is believed yet.
                try testing.expectEqual(o.data.len, n);
                try testing.expect(!got.handshake_done and c.output() == null);
                try testing.expect(c.secret(.read, .application) == null and c.secret(.write, .application) == null);
                try result(seen, got);
                seen.chain_needed += 1;
                const req = c.chainRequest().?;
                const verdict = quic.checkChain(&req);
                got = try c.provideChain(&verdict);
                try testing.expect(!got.chain_needed and c.chainRequest() == null);
            }
            try result(seen, got);
            // Refused: its secret goes at once.
            if (seen.early_data == false) try testing.expect(c.secret(.write, .early) == null);
            s.discardOutput(n);
            try seen.look(c, s);
        }
        if (idle) return;
    }
}

/// Buffers for a client; static, one test at a time.
var in_static: [quic.default_input_len]u8 = undefined;
var out_static: [64 * 1024]u8 = undefined;
pub fn buffers(o: *const quic.Options) quic.Buffers {
    return .{ .in = &in_static, .out = out_static[0..QuicClient.outputLen(o)] };
}

/// A client in some state and what its two buffers held: a state that costs a
/// key exchange or a chain verification is reached once and copied back.
const Snapshot = struct {
    c: QuicClient,
    in: [quic.default_input_len]u8,
    out: [64 * 1024]u8,

    fn take(c: *const QuicClient) !*Snapshot {
        const s = try testing.allocator.create(Snapshot);
        s.* = .{ .c = c.*, .in = in_static, .out = out_static };
        return s;
    }

    fn restore(s: *const Snapshot, c: *QuicClient) void {
        c.* = s.c;
        in_static = s.in;
        out_static = s.out;
    }
};

/// A whole handshake that must succeed with equal secrets, exporters and
/// parameters on both sides; `c` is the caller's to `deinit`.
pub fn connect(c: *QuicClient, p: *Peer, o: *const quic.Options, cut: Cut) !Seen {
    try c.initInto(o, buffers(o));
    var seen: Seen = .{};
    const offered = c.earlyOffer() != null;
    drive(c, &p.server, cut, &seen) catch |e| {
        std.debug.print("client {?t} / server {?t}: {t}\n", .{ c.alert(), p.server.quicAlert(), e });
        return e;
    };
    try testing.expectEqual(@as(usize, 1), seen.handshake_done);
    try testing.expectEqual(@as(usize, 1), seen.transport_parameters);
    try testing.expectEqualStrings(server_tp, c.peerTransportParameters().?);
    try testing.expect(seen.client_params);
    try testing.expect(p.server.isConnected());
    try testing.expectEqual(p.server.isResumed(), c.didResume());
    try testing.expectEqual(offered, seen.early_data != null);
    try testing.expectEqual(seen.early_data, c.earlyDataAccepted());
    try testing.expectEqual(p.server.earlyDataAccepted(), seen.early_data orelse false);
    try seen.expectEqualSecrets(seen.early_data orelse false);
    try expectKeySharesWiped(c);
    // Only the application level is left.
    try testing.expect(c.secret(.read, .handshake) == null and c.secret(.write, .handshake) == null and c.secret(.write, .early) == null);
    try testing.expect(c.output() == null);
    try testing.expect(c.alert() == null and c.errorCode() == null);
    var ours: [40]u8 = undefined;
    var theirs: [40]u8 = undefined;
    try c.exportKeyingMaterial("EXPORTER-test", "context", &ours);
    try p.server.exportKeyingMaterial(&theirs, "EXPORTER-test", "context");
    try testing.expectEqualSlices(u8, &theirs, &ours);
    return seen;
}

/// The whole secret-bearing part of a client is zero.
fn expectWiped(c: *const QuicClient) !void {
    inline for (.{ "seed", "master", "hs_read", "hs_write", "early_write", "app_read", "app_write", "exporter" }) |f| {
        try testing.expect(mem.allEqual(u8, &@field(c, f), 0));
    }
    try expectKeySharesWiped(c);
    try testing.expect(mem.allEqual(u8, mem.asBytes(&c.ech_sealer), 0));
    inline for (.{ .read, .write }) |dir| for (0..4) |l| try testing.expect(c.secret(dir, @fromBackingInt(@intCast(l))) == null);
}

/// The key shares' private keys, the shared secret and the PSK are zero.
fn expectKeySharesWiped(c: *const QuicClient) !void {
    try testing.expect(mem.allEqual(u8, mem.asBytes(&c.key_share), 0));
    if (c.offer) |*o| try testing.expect(mem.allEqual(u8, &o.psk, 0));
}

// ── whole handshakes ────────────────────────────────────────────────────────

test "quic: a full handshake with every suite -- secrets, exporter, ALPN and transport parameters agree" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    inline for (.{
        .{ Suite.aes_128_gcm_sha256, tls.CipherSuite.AES_128_GCM_SHA256, 32 },
        .{ Suite.aes_256_gcm_sha384, tls.CipherSuite.AES_256_GCM_SHA384, 48 },
        .{ Suite.chacha20_poly1305_sha256, tls.CipherSuite.CHACHA20_POLY1305_SHA256, 32 },
    }, 0..) |s, i| {
        const p: *Peer = try .create(w, .{ .suites = &.{s[0]} });
        defer p.destroy();
        const entropy = entropyOf(i);
        var o = w.options(&entropy);
        o.alpn_protocols = &.{ "h3-29", "h3" };
        var c: QuicClient = undefined;
        const seen = try connect(&c, p, &o, .whole);
        defer c.deinit();
        try testing.expectEqual(@as(?tls.CipherSuite, s[1]), c.cipherSuite());
        try testing.expectEqual(@as(usize, s[2]), seen.client[0][3].len);
        try testing.expectEqualStrings("h3", c.alpnProtocol().?);
        try testing.expect(!c.didResume());
        try testing.expectEqualSlices(u8, entropy[0..32], c.clientRandom());
        // Both application secrets are alive, the rest is zero.
        inline for (.{ "seed", "master", "hs_read", "hs_write", "early_write" }) |f| try testing.expect(mem.allEqual(u8, &@field(c, f), 0));
        c.deinit();
        try expectWiped(&c);
        try testing.expectError(error.TlsUnexpectedMessage, c.feed(.initial, "\x02")); // what a new client reads first
        try testing.expectError(error.TlsUnexpectedMessage, c.feed(.application, "x"));
    }
}

test "quic: the flights cut every way -- one octet at a time, in sevens, whole, at random" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var first: ?Seen = null;
    for ([_]Cut{ .whole, .{ .every = 1 }, .{ .every = 7 }, .{ .random = 1 }, .{ .random = 2 }, .{ .random = 3 }, .{ .random = 4 } }) |cut| {
        // The same randomness every time: the cut may not change the result.
        w.csprng = .init(@splat(0x52));
        const p: *Peer = try .create(w, .{ .client_auth = .optional, .tickets = true, .groups = &.{0x0017} });
        defer p.destroy();
        const entropy = entropyOf(7);
        var o = w.options(&entropy);
        var c: QuicClient = undefined;
        const seen = try connect(&c, p, &o, cut);
        defer c.deinit();
        if (first) |*f| {
            for (0..2) |d| for (2..4) |l| try testing.expectEqualSlices(u8, f.client[d][l].buf[0..f.client[d][l].len], seen.client[d][l].buf[0..seen.client[d][l].len]);
        } else first = seen;
    }
}

test "quic: the first flight cut in two anywhere gives the same handshake" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{}, 11);
    // Every second feed of the ServerHello is a whole key exchange: every octet
    // over the header and fixed fields and at the end, every 11th between (the
    // reassembly does not read what it has not got whole). Every octet with
    // TLSCLIENT_FUZZ set.
    const every = @import("testkit").longForm("TLSCLIENT_FUZZ");
    var i: usize = 0;
    while (i <= g.sh.len) : (i += if (every or i < 80 or i + 40 > g.sh.len) 1 else 11) {
        var c: QuicClient = undefined;
        try g.client(&c);
        defer c.deinit();
        _ = try c.feed(.initial, g.sh[0..i]);
        _ = try c.feed(.initial, g.sh[i..]);
        try testing.expect(c.secret(.read, .handshake) != null);
    }
    var c: QuicClient = undefined;
    try g.client(&c);
    _ = try c.feed(.initial, g.sh);
    const hello_done = try Snapshot.take(&c);
    defer testing.allocator.destroy(hello_done);
    i = 0;
    while (i <= g.hs.len) : (i += if (i < 300 or i + 200 > g.hs.len) 1 else 13) {
        hello_done.restore(&c);
        defer c.deinit();
        const a = try c.feed(.handshake, g.hs[0..i]);
        const b = try c.feed(.handshake, g.hs[i..]);
        try testing.expect(a.handshake_done != b.handshake_done);
        try testing.expectEqualSlices(u8, g.client_finished[0..36], c.output().?.data);
    }
}

test "quic: every server key type verifies, self-signed ones included" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    inline for (.{ .p256, .p384, .ed25519, .rsa2048, .p521, .mldsa65 }, 0..) |cert, i| {
        const p: *Peer = try .create(w, .{ .cert = cert });
        defer p.destroy();
        const entropy = entropyOf(20 + i);
        var o = w.options(&entropy);
        o.host = .no_verification;
        o.server_name = "localhost";
        o.ca = if (cert == .p521) .no_verification else .self_signed;
        var c: QuicClient = undefined;
        _ = connect(&c, p, &o, .whole) catch |e| {
            std.debug.print("certificate {t}\n", .{@as(@FieldType(ServerSetup, "cert"), cert)});
            return e;
        };
        c.deinit();
    }
}

test "quic: a HelloRetryRequest for each group -- one new share, no session id, the transcript of both hellos" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    for ([_]u16{ 0x0017, 0x001d }, [_]tls.NamedGroup{ .secp256r1, .x25519 }, 0..) |id, g, i| {
        for ([_][]const Suite{ &.{.aes_128_gcm_sha256}, &.{.aes_256_gcm_sha384} }) |suites| {
            const p: *Peer = try .create(w, .{ .groups = &.{id}, .suites = suites });
            defer p.destroy();
            const entropy = entropyOf(30 + i);
            var storage: [16 * 1024]u8 = undefined;
            var info: Client.ConnectionInfo = .init(&storage);
            var o = w.options(&entropy);
            o.connection_info = &info;
            var c: QuicClient = undefined;
            _ = try connect(&c, p, &o, .whole);
            defer c.deinit();
            try testing.expect(info.hello_retry_request);
            try testing.expectEqual(@as(?tls.NamedGroup, g), info.negotiated_group);
            try testing.expectEqual(tls.ProtocolVersion.tls_1_3, info.version);
            try testing.expectEqualStrings("h3", info.alpn_protocol.?);
            try testing.expectEqual(@as(usize, 2), info.peerCertificates().len);
            try testing.expectEqual(@as(usize, 3), info.verifiedChain().len);
        }
    }
}

test "quic: shares of both ML-KEM sizes in one hello -- the server's choice of any, made first or last, agrees" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    // The client has room for one decapsulation key: the other is made again.
    const small = [_]tls.NamedGroup{ .x25519_ml_kem768, Client.secp256r1_mlkem768 };
    const large = [_]tls.NamedGroup{ Client.mlkem1024, Client.secp384r1_mlkem1024 };
    for (small, 0..) |a, i| for (large, 0..) |b, j| {
        for ([_][2]tls.NamedGroup{ .{ a, b }, .{ b, a } }) |offer| for (offer) |g| {
            const p: *Peer = try .create(w, .{ .groups = &.{@backingInt(g)} });
            defer p.destroy();
            const entropy = entropyOf(300 + 2 * i + j);
            var storage: [16 * 1024]u8 = undefined;
            var info: Client.ConnectionInfo = .init(&storage);
            var o = w.options(&entropy);
            o.groups = &offer;
            o.key_share_groups = &offer;
            o.connection_info = &info;
            var c: QuicClient = undefined;
            _ = try connect(&c, p, &o, .whole);
            defer c.deinit();
            try testing.expectEqual(@as(?tls.NamedGroup, g), info.negotiated_group);
            try testing.expect(!info.hello_retry_request);
        };
    };
}

test "quic: a client with its options is a block an allocator serves without mmap" {
    // `std.heap.smp_allocator` maps and unmaps what is over 32 KiB, 40 us a connection.
    try testing.expect(@sizeOf(QuicClient) + @sizeOf(quic.Options) + @sizeOf(quic.Buffers) <= 32 * 1024);
}

test "quic: the ClientHello -- empty session id, TLS 1.3 only, the three suites, the parameters once, no early data" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const entropy = entropyOf(40);
    var o = w.options(&entropy);
    var c: QuicClient = undefined;
    try c.initInto(&o, buffers(&o));
    defer c.deinit();
    const h = c.output().?;
    try testing.expectEqual(quic.Level.initial, h.level);
    try testing.expectEqual(@as(u8, 0), h.data[4 + 2 + 32]); // RFC 9001 §8.4
    try testing.expectEqual(@as(u16, 6), mem.readInt(u16, h.data[39..41], .big));
    try testing.expectEqualStrings(client_tp, ech.findExt(h.data, 57).?);
    try testing.expectEqualSlices(u8, "\x02\x03\x04", ech.findExt(h.data, @backingInt(tls.ExtensionType.supported_versions)).?);
    try testing.expectEqualSlices(u8, "\x00\x03\x02h3", ech.findExt(h.data, @backingInt(tls.ExtensionType.application_layer_protocol_negotiation)).?);
    try testing.expect(ech.findExt(h.data, @backingInt(tls.ExtensionType.early_data)) == null);
    try testing.expect(ech.findExt(h.data, @backingInt(tls.ExtensionType.pre_shared_key)) == null);
    // Taken in pieces; more than there is means all.
    c.discardOutput(10);
    try testing.expectEqualSlices(u8, h.data[10..], c.output().?.data);
    // Nothing is known yet.
    try testing.expect(c.cipherSuite() == null and c.alpnProtocol() == null and c.peerTransportParameters() == null);
    try testing.expect(c.earlyOffer() == null and c.earlyDataAccepted() == null and !c.didResume());
    var km: [16]u8 = undefined;
    try testing.expectError(error.ExporterUnavailable, c.exportKeyingMaterial("x", null, &km));
    c.discardOutput(std.math.maxInt(usize));
    try testing.expect(c.output() == null);
}

test "quic: the client may move between calls, a HelloRetryRequest included" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    // The key share of the second hello comes from the seed inside the client.
    // A key made from what is left at the old place would do for a handshake,
    // but it is not the key of a client that stayed.
    var stayed: [65]u8 = undefined;
    var moved: [65]u8 = undefined;
    try moveThroughRetry(w, false, &stayed);
    try moveThroughRetry(w, true, &moved);
    try testing.expectEqualSlices(u8, &stayed, &moved);
}

/// A handshake with a HelloRetryRequest to P-256, the client moved before every
/// answer of the server's; `share`: the public key of its second hello.
fn moveThroughRetry(w: *World, move: bool, share: *[65]u8) !void {
    const p: *Peer = try .create(w, .{ .groups = &.{0x0017} });
    defer p.destroy();
    const entropy = entropyOf(41);
    var o = w.options(&entropy);
    var slots: [2]QuicClient = undefined;
    var now: usize = 0;
    try slots[0].initInto(&o, buffers(&o));
    var hellos: usize = 0;
    var done = false;
    while (!done or slots[now].output() != null) {
        const c = &slots[now];
        while (c.output()) |x| {
            if (x.level == .initial) {
                hellos += 1;
                // KeyShareEntry: group, length, point (client_shares' length first).
                if (hellos == 2) share.* = ech.findExt(x.data, 51).?[6..71].*;
            }
            _ = try p.server.quicFeed(@fromBackingInt(@backingInt(x.level)), x.data);
            c.discardOutput(x.data.len);
        }
        if (p.server.quicOutput()) |x| {
            if (move) {
                slots[1 - now] = slots[now];
                @memset(mem.asBytes(&slots[now]), 0xaa);
                now = 1 - now;
            }
            const n = @min(x.data.len, 100);
            const r = try slots[now].feed(@fromBackingInt(@backingInt(x.level)), x.data[0..n]);
            p.server.discardOutput(n);
            done = done or r.handshake_done;
        }
    }
    try testing.expectEqual(@as(usize, 2), hellos);
    try testing.expect(p.server.isConnected());
    try testing.expectEqualSlices(u8, p.server.quicSecret(.write, .application).?, slots[now].secret(.read, .application).?);
    slots[now].deinit();
}

// ── client certificates ─────────────────────────────────────────────────────

const client_p256_der = @embedFile("testdata/client-p256.key.der");
const client_p384_der = @embedFile("testdata/client-p384.key.der");
const client_ed_der = @embedFile("testdata/client-ed25519.key.der");

test "quic: client certificates -- P-256, P-384, Ed25519, RSA-PSS, ML-DSA; none when none was given" {
    const gpa = testing.allocator;
    const w: *World = try .create(gpa);
    defer w.destroy();
    const p256_key: Client.ClientAuth.PrivateKey = .{ .ecdsa_secp256r1_sha256 = client_p256_der[7..39].* };
    const p384_key: Client.ClientAuth.PrivateKey = .{ .ecdsa_secp384r1_sha384 = client_p384_der[8..56].* };
    const ed_key: Client.ClientAuth.PrivateKey = .{ .ed25519 = client_ed_der[16..48].* };
    var rsa_pair: ClientKeyPair = undefined;
    try rsa_pair.fromPem(gpa, @embedFile("testdata/client-rsa.pem"), @embedFile("testdata/client-rsa.key.pem"), null);
    defer rsa_pair.deinit(gpa);
    var pq_pair: ClientKeyPair = undefined;
    try pq_pair.fromPem(gpa, @embedFile("testdata/pq-selfsigned.pem"), @embedFile("testdata/pq-selfsigned.key.pem"), null);
    defer pq_pair.deinit(gpa);
    const auths = [_]?Client.ClientAuth{
        .{ .certificate_chain = &.{derFromPem(@embedFile("testdata/client-p256.pem"))}, .key = &p256_key },
        .{ .certificate_chain = &.{derFromPem(@embedFile("testdata/client-p384.pem"))}, .key = &p384_key },
        .{ .certificate_chain = &.{derFromPem(@embedFile("testdata/client-ed25519.pem"))}, .key = &ed_key },
        rsa_pair.clientAuth(),
        pq_pair.clientAuth(),
        null,
    };
    for (auths, 0..) |auth, i| {
        // Both hashes: the CertificateVerify is over the transcript's.
        for ([_][]const Suite{ &.{.aes_128_gcm_sha256}, &.{.aes_256_gcm_sha384} }) |suites| {
            const p: *Peer = try .create(w, .{
                .suites = suites,
                .client_auth = .optional,
                .accept_any_client = i == 3 or i == 4, // both self-signed
                .client_schemes = if (i == 4) &.{ 0x0904, 0x0905, 0x0906 } else null,
            });
            defer p.destroy();
            const entropy = entropyOf(50 + i);
            var o = w.options(&entropy);
            o.client_auth = auth;
            var c: QuicClient = undefined;
            const seen = connect(&c, p, &o, .whole) catch |e| {
                std.debug.print("client certificate {d}\n", .{i});
                return e;
            };
            _ = seen;
            defer c.deinit();
            if (auth) |a| try testing.expectEqualSlices(u8, a.certificate_chain[0], p.server.peerCertificate().?) else try testing.expect(p.server.peerCertificate() == null);
        }
    }
}

const Selected = struct {
    auth: Client.ClientAuth,
    calls: usize = 0,
    cas: usize = 0,
    fn select(ctx: ?*anyopaque, info: *const Client.CertificateRequestInfo) ?Client.ClientAuth {
        const s: *Selected = @ptrCast(@alignCast(ctx.?));
        s.calls += 1;
        s.cas = info.certificate_authorities.len;
        return s.auth;
    }
};

test "quic: the client certificate callback sees the request; a mandatory certificate that is missing is the server's refusal" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const key: Client.ClientAuth.PrivateKey = .{ .ecdsa_secp256r1_sha256 = client_p256_der[7..39].* };
    var sel: Selected = .{ .auth = .{ .certificate_chain = &.{derFromPem(@embedFile("testdata/client-p256.pem"))}, .key = &key } };
    {
        const p: *Peer = try .create(w, .{ .client_auth = .mandatory, .authorities = &.{ &tlsserver.test_client_fixtures.ca_name, "\x30\x00" } });
        defer p.destroy();
        const entropy = entropyOf(60);
        var o = w.options(&entropy);
        o.client_auth_select = .{ .context = &sel, .select = Selected.select };
        var info_buf: [16 * 1024]u8 = undefined;
        var info: Client.ConnectionInfo = .init(&info_buf);
        o.connection_info = &info;
        var c: QuicClient = undefined;
        _ = try connect(&c, p, &o, .whole);
        c.deinit();
        try testing.expectEqual(@as(usize, 1), sel.calls);
        try testing.expectEqual(@as(usize, 2), sel.cas);
        try testing.expectEqual(1, info.localCertificates().?.len);
        try testing.expectEqualSlices(u8, sel.auth.certificate_chain[0], info.localCertificates().?[0]);
    }
    {
        const p: *Peer = try .create(w, .{ .client_auth = .mandatory });
        defer p.destroy();
        const entropy = entropyOf(61);
        var o = w.options(&entropy);
        var c: QuicClient = undefined;
        try c.initInto(&o, buffers(&o));
        defer c.deinit();
        var seen: Seen = .{};
        // The client is done (RFC 8446 §4.4.2.4 has the server alert).
        try testing.expectError(error.CertificateRequired, drive(&c, &p.server, .whole, &seen));
        try testing.expectEqual(@as(usize, 1), seen.handshake_done);
    }
}

/// A `ClientAuth.Signer` over a key the test holds, as a token or an agent
/// would be: what it was asked, and the ways it can go wrong.
const SoftSigner = struct {
    key: *const Client.ClientAuth.PrivateKey,
    mode: enum { sign, fail, empty, too_long } = .sign,
    calls: usize = 0,
    scheme: tls.SignatureScheme = @fromBackingInt(0),
    message: [tls13.certverify.max_signed_content_len]u8 = undefined,
    message_len: usize = 0,

    fn sign(ctx: ?*anyopaque, scheme: tls.SignatureScheme, message: []const u8, out: []u8) error{SigningFailed}![]const u8 {
        const s: *SoftSigner = @ptrCast(@alignCast(ctx.?));
        s.calls += 1;
        s.scheme = scheme;
        s.message_len = message.len;
        @memcpy(s.message[0..message.len], message);
        switch (s.mode) {
            .fail => return error.SigningFailed,
            .empty => return out[0..0],
            .sign, .too_long => {},
        }
        var rng = std.Random.DefaultCsprng.init(@splat(9));
        const sig = Client.signCertificateVerify(out[0..Client.max_signature_len], s.key, scheme, .{ .message = message }, rng.random()) catch return error.SigningFailed;
        // A genuine signature with one octet more than its scheme ever has.
        if (s.mode == .too_long) return out[0 .. tls13.certverify.maxSignatureLen(@fromBackingInt(@backingInt(scheme))) + 1];
        return sig;
    }
};

test "quic: a client key held elsewhere (ClientAuth.Signer) -- P-256, P-384, Ed25519, RSA-PSS: asked once, for the RFC 8446 §4.4.3 content, in the server's first scheme it has" {
    const gpa = testing.allocator;
    const w: *World = try .create(gpa);
    defer w.destroy();
    const p256_key: Client.ClientAuth.PrivateKey = .{ .ecdsa_secp256r1_sha256 = client_p256_der[7..39].* };
    const p384_key: Client.ClientAuth.PrivateKey = .{ .ecdsa_secp384r1_sha384 = client_p384_der[8..56].* };
    const ed_key: Client.ClientAuth.PrivateKey = .{ .ed25519 = client_ed_der[16..48].* };
    var rsa_pair: ClientKeyPair = undefined;
    try rsa_pair.fromPem(gpa, @embedFile("testdata/client-rsa.pem"), @embedFile("testdata/client-rsa.key.pem"), null);
    defer rsa_pair.deinit(gpa);
    const rsa_auth = rsa_pair.clientAuth();
    const Case = struct {
        leaf: []const u8,
        key: *const Client.ClientAuth.PrivateKey,
        /// What the signer says it can make.
        schemes: []const tls.SignatureScheme,
        /// What the server asks for (null: its default list).
        server: ?[]const u16 = null,
        want: tls.SignatureScheme,
        self_signed: bool = false,
        /// A second certificate, sent behind the leaf.
        behind: ?[]const u8 = null,
    };
    const cases = [_]Case{
        // Two certificates: the signer's answer is checked under the first
        // one's key (mutation 2026-12-30: the last one's refused this).
        .{
            .leaf = derFromPem(@embedFile("testdata/client-p256.pem")),
            .behind = derFromPem(@embedFile("testdata/client-p384.pem")),
            .key = &p256_key,
            .schemes = &.{.ecdsa_secp256r1_sha256},
            .want = .ecdsa_secp256r1_sha256,
            .self_signed = true,
        },
        .{ .leaf = derFromPem(@embedFile("testdata/client-p256.pem")), .key = &p256_key, .schemes = &.{.ecdsa_secp256r1_sha256}, .want = .ecdsa_secp256r1_sha256 },
        .{ .leaf = derFromPem(@embedFile("testdata/client-p384.pem")), .key = &p384_key, .schemes = &.{.ecdsa_secp384r1_sha384}, .want = .ecdsa_secp384r1_sha384 },
        .{ .leaf = derFromPem(@embedFile("testdata/client-ed25519.pem")), .key = &ed_key, .schemes = &.{.ed25519}, .want = .ed25519 },
        // The server's order decides (SHA-512 before SHA-256), not the
        // signer's; SHA-384 the signer does not have, PKCS#1 v1.5 does not count.
        .{
            .leaf = rsa_auth.certificate_chain[0],
            .key = rsa_auth.key,
            .schemes = &.{ .rsa_pkcs1_sha256, .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha512 },
            .server = &.{ 0x0403, 0x0805, 0x0806, 0x0804 },
            .want = .rsa_pss_rsae_sha512,
            .self_signed = true,
        },
    };
    for (cases, 0..) |case, i| {
        // Both hashes: the content ends with the transcript's.
        for ([_][]const Suite{ &.{.aes_128_gcm_sha256}, &.{.aes_256_gcm_sha384} }, [_]usize{ 32, 48 }) |suites, hash_len| {
            errdefer std.debug.print("signer case {d}, hash of {d}\n", .{ i, hash_len });
            const p: *Peer = try .create(w, .{ .suites = suites, .client_auth = .mandatory, .accept_any_client = case.self_signed, .client_schemes = case.server });
            defer p.destroy();
            var soft: SoftSigner = .{ .key = case.key };
            const signer: Client.ClientAuth.Signer = .{ .context = &soft, .schemes = case.schemes, .sign = SoftSigner.sign };
            const key: Client.ClientAuth.PrivateKey = .{ .external = &signer };
            const entropy = entropyOf(160 + i);
            var o = w.options(&entropy);
            const chain = [_][]const u8{ case.leaf, case.behind orelse "" };
            o.client_auth = .{ .certificate_chain = chain[0..if (case.behind == null) 1 else 2], .key = &key };
            var c: QuicClient = undefined;
            _ = try connect(&c, p, &o, .whole);
            defer c.deinit();
            try testing.expectEqualSlices(u8, case.leaf, p.server.peerCertificate().?);
            try testing.expectEqual(@as(usize, 1), soft.calls);
            try testing.expectEqual(case.want, soft.scheme);
            const head = @as([64]u8, @splat(' ')) ++ "TLS 1.3, client CertificateVerify\x00";
            try testing.expectEqual(head.len + hash_len, soft.message_len);
            try testing.expectEqualStrings(head, soft.message[0..head.len]);
        }
    }
}

test "quic: a signer that fails, returns nothing or too much, or signs with another key is ClientSignerFailed and internal_error; unchecked, another key's signature is the server's refusal" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const leaf = derFromPem(@embedFile("testdata/client-p256.pem"));
    const right: Client.ClientAuth.PrivateKey = .{ .ecdsa_secp256r1_sha256 = client_p256_der[7..39].* };
    const other: Client.ClientAuth.PrivateKey = .{ .ecdsa_secp256r1_sha256 = @splat(0x11) };
    const Mode = @FieldType(SoftSigner, "mode");
    const Case = struct { mode: Mode, key: *const Client.ClientAuth.PrivateKey, verify: bool, refused_by: enum { client, server } };
    const cases = [_]Case{
        .{ .mode = .fail, .key = &right, .verify = true, .refused_by = .client },
        .{ .mode = .fail, .key = &right, .verify = false, .refused_by = .client },
        // The length is checked with or without `verify`.
        .{ .mode = .empty, .key = &right, .verify = true, .refused_by = .client },
        .{ .mode = .empty, .key = &right, .verify = false, .refused_by = .client },
        .{ .mode = .too_long, .key = &right, .verify = true, .refused_by = .client },
        .{ .mode = .too_long, .key = &right, .verify = false, .refused_by = .client },
        .{ .mode = .sign, .key = &other, .verify = true, .refused_by = .client },
        .{ .mode = .sign, .key = &other, .verify = false, .refused_by = .server },
    };
    for (cases, 0..) |case, i| {
        errdefer std.debug.print("signer case {d}\n", .{i});
        const p: *Peer = try .create(w, .{ .client_auth = .mandatory });
        defer p.destroy();
        var soft: SoftSigner = .{ .key = case.key, .mode = case.mode };
        const signer: Client.ClientAuth.Signer = .{ .context = &soft, .schemes = &.{.ecdsa_secp256r1_sha256}, .sign = SoftSigner.sign, .verify = case.verify };
        const key: Client.ClientAuth.PrivateKey = .{ .external = &signer };
        const entropy = entropyOf(170 + i);
        var o = w.options(&entropy);
        o.client_auth = .{ .certificate_chain = &.{leaf}, .key = &key };
        var c: QuicClient = undefined;
        try c.initInto(&o, buffers(&o));
        defer c.deinit();
        var seen: Seen = .{};
        const got = drive(&c, &p.server, .whole, &seen);
        try testing.expectEqual(@as(usize, 1), soft.calls);
        try testing.expect(p.server.peerCertificate() == null);
        switch (case.refused_by) {
            .client => {
                try testing.expectError(error.ClientSignerFailed, got);
                try testing.expectEqual(@as(?tls.Alert.Description, .internal_error), c.alert());
                // Nothing of the client's last flight is left to send, the
                // Certificate included.
                try testing.expect(c.output() == null);
                try testing.expect(!p.server.isConnected());
            },
            .server => {
                try testing.expectError(error.DecryptError, got);
                try testing.expect(p.server.quicAlert() != null);
            },
        }
    }
}

/// A signer on `tls13.certverify`, not on the client's own signing code: a
/// second implementation, and the keys the client cannot hold (P-521).
const CertverifySigner = struct {
    key: tls13.certverify.SecretKey,
    calls: usize = 0,
    /// The signature stays here; `out` is not used.
    kept: [Client.max_signature_len]u8 = undefined,

    fn sign(ctx: ?*anyopaque, scheme: tls.SignatureScheme, message: []const u8, _: []u8) error{SigningFailed}![]const u8 {
        const s: *CertverifySigner = @ptrCast(@alignCast(ctx.?));
        s.calls += 1;
        var rng = std.Random.DefaultCsprng.init(@splat(8));
        return tls13.certverify.signContent(@fromBackingInt(@backingInt(scheme)), s.key, message, rng.random(), &s.kept) catch error.SigningFailed;
    }
};

test "quic: P-521 and ML-DSA-65 keys behind a signer that is not the client's code, handed out by client_auth_select, the signature in the signer's own memory" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const cases = .{
        .{ "p521-pkcs8", 0, tls.SignatureScheme.ecdsa_secp521r1_sha512 },
        .{ "mldsa65-both", 1, hello.mldsa65 },
    };
    inline for (cases, 0..) |case, i| {
        errdefer std.debug.print("signer for {s}\n", .{case[0]});
        // A server pair of the fixtures, used as a client's (self-signed).
        const pair = try w.pair(case[0], case[1]);
        const ck = pair.certifiedKey();
        var soft: CertverifySigner = .{ .key = ck.key.? };
        const signer: Client.ClientAuth.Signer = .{ .context = &soft, .schemes = &.{case[2]}, .sign = CertverifySigner.sign };
        const key: Client.ClientAuth.PrivateKey = .{ .external = &signer };
        var sel: Selected = .{ .auth = .{ .certificate_chain = ck.chain[0..1], .key = &key } };
        const p: *Peer = try .create(w, .{ .client_auth = .mandatory, .accept_any_client = true, .client_schemes = &.{@backingInt(case[2])} });
        defer p.destroy();
        const entropy = entropyOf(190 + i);
        var o = w.options(&entropy);
        o.client_auth_select = .{ .context = &sel, .select = Selected.select };
        var c: QuicClient = undefined;
        _ = try connect(&c, p, &o, .whole);
        defer c.deinit();
        try testing.expectEqualSlices(u8, ck.chain[0], p.server.peerCertificate().?);
        try testing.expectEqual(@as(usize, 1), sel.calls);
        try testing.expectEqual(@as(usize, 1), soft.calls);
    }
}

test "quic: a server that asks for no scheme of the signer's gets an empty Certificate, and the signer is not asked" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const held: Client.ClientAuth.PrivateKey = .{ .ecdsa_secp256r1_sha256 = client_p256_der[7..39].* };
    var soft: SoftSigner = .{ .key = &held };
    const signer: Client.ClientAuth.Signer = .{ .context = &soft, .schemes = &.{.ecdsa_secp256r1_sha256}, .sign = SoftSigner.sign };
    const key: Client.ClientAuth.PrivateKey = .{ .external = &signer };
    const p: *Peer = try .create(w, .{ .client_auth = .optional, .client_schemes = &.{ 0x0807, 0x0503 } });
    defer p.destroy();
    const entropy = entropyOf(180);
    var o = w.options(&entropy);
    o.client_auth = .{ .certificate_chain = &.{derFromPem(@embedFile("testdata/client-p256.pem"))}, .key = &key };
    var c: QuicClient = undefined;
    _ = try connect(&c, p, &o, .whole);
    defer c.deinit();
    try testing.expect(p.server.peerCertificate() == null);
    try testing.expectEqual(@as(usize, 0), soft.calls);
}

// ── resumption and 0-RTT ────────────────────────────────────────────────────

test "quic: resumption, its ticket renewed, and 0-RTT accepted; the replay of the same ticket's 0-RTT refused" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    for ([_][]const Suite{ &.{.aes_128_gcm_sha256}, &.{.aes_256_gcm_sha384}, &.{.chacha20_poly1305_sha256} }, 0..) |suites, i| {
        const setup: ServerSetup = .{ .suites = suites, .tickets = true, .early = true };
        var storage: [2]session.ClientSession = undefined;
        var cache: session.SessionCache = .init(&storage, null);
        defer cache.deinit();
        var c: QuicClient = undefined;
        const first = entropyOf(70 + i);
        var o = w.options(&first);
        o.session_cache = &cache;
        o.early_data = true;
        {
            const p: *Peer = try .create(w, setup);
            defer p.destroy();
            const seen = try connect(&c, p, &o, .whole);
            defer c.deinit();
            try testing.expect(seen.tickets != 0);
            try testing.expect(c.earlyOffer() == null); // nothing cached yet
        }
        // The state as it is now, for the replay below.
        const kept = storage;
        {
            const p: *Peer = try .create(w, setup);
            defer p.destroy();
            const second = entropyOf(80 + i);
            o.entropy = &second;
            const seen = try connect(&c, p, &o, .{ .every = 5 });
            defer c.deinit();
            try testing.expect(c.didResume());
            try testing.expectEqual(@as(?bool, true), seen.early_data);
            const e = c.earlyOffer().?;
            try testing.expectEqual(c.cipherSuite().?, e.cipher_suite);
            try testing.expectEqualStrings("h3", e.alpn_protocol);
            try testing.expectEqualStrings(server_tp, e.transport_parameters);
            try testing.expect(seen.tickets != 0);
        }
        // Renewed: a third connection resumes with the new ticket.
        {
            const p: *Peer = try .create(w, setup);
            defer p.destroy();
            const third = entropyOf(90 + i);
            o.entropy = &third;
            const seen = try connect(&c, p, &o, .whole);
            defer c.deinit();
            try testing.expectEqual(@as(?bool, true), seen.early_data);
        }
        // The first ticket again: the server's strike register has it.
        storage = kept;
        {
            const p: *Peer = try .create(w, setup);
            defer p.destroy();
            const fourth = entropyOf(100 + i);
            o.entropy = &fourth;
            const seen = try connect(&c, p, &o, .whole);
            defer c.deinit();
            try testing.expect(c.didResume());
            try testing.expectEqual(@as(?bool, false), seen.early_data);
            try testing.expect(c.earlyOffer() != null); // what was offered stays readable
        }
    }
}

test "quic: 0-RTT refused by a server without it, by a forgotten ticket key, and by a HelloRetryRequest" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [2]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    var c: QuicClient = undefined;
    const first = entropyOf(110);
    var o = w.options(&first);
    o.session_cache = &cache;
    o.early_data = true;
    {
        const p: *Peer = try .create(w, .{ .tickets = true, .early = true });
        defer p.destroy();
        _ = try connect(&c, p, &o, .whole);
        c.deinit();
    }
    const kept = storage;
    const cases = [_]struct { setup: ServerSetup, resumed: bool }{
        .{ .setup = .{ .tickets = true }, .resumed = true },
        .{ .setup = .{ .early = true }, .resumed = false },
        .{ .setup = .{ .tickets = true, .early = true, .groups = &.{0x0017} }, .resumed = true },
        // A HelloRetryRequest whose suite has the other hash drops the PSK.
        .{ .setup = .{ .tickets = true, .early = true, .groups = &.{0x0017}, .suites = &.{.aes_256_gcm_sha384} }, .resumed = false },
        // Another protocol: resumed, its 0-RTT not (RFC 9001 §4.6.3).
        .{ .setup = .{ .tickets = true, .early = true, .alpn = &.{"other"} }, .resumed = true },
    };
    for (cases, 0..) |case, i| {
        storage = kept;
        const p: *Peer = try .create(w, case.setup);
        defer p.destroy();
        const e = entropyOf(111 + i);
        o.entropy = &e;
        o.alpn_protocols = &.{ "h3", "other" };
        errdefer std.debug.print("case {d}\n", .{i});
        const seen = try connect(&c, p, &o, .{ .every = 9 });
        defer c.deinit();
        try testing.expectEqual(@as(?bool, false), seen.early_data);
        try testing.expectEqual(case.resumed, c.didResume());
        try testing.expect(seen.client[@backingInt(quic.Direction.write)][1].len != 0); // it was offered
    }
}

test "quic: what is not offered -- 0-RTT unasked, TCP's ticket, a session of another name or protocol, parameters over the cap" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const big: [session.max_transport_parameters_len + 1]u8 = @splat(0x11);
    var storage: [3]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    var c: QuicClient = undefined;
    const e = entropyOf(120);
    var o = w.options(&e);
    o.session_cache = &cache;
    {
        const p: *Peer = try .create(w, .{ .tickets = true, .early = true });
        defer p.destroy();
        _ = try connect(&c, p, &o, .whole);
        c.deinit();
    }
    const entry = cache.findKind(.quic, host).?;
    const psk_ext = @backingInt(tls.ExtensionType.pre_shared_key);
    const early_ext = @backingInt(tls.ExtensionType.early_data);
    const Offer = struct { psk: bool, early: bool };
    const offerOf = struct {
        fn f(cl: *QuicClient, opts: *const quic.Options) !Offer {
            try cl.initInto(opts, buffers(opts));
            defer cl.deinit();
            const h = cl.output().?.data;
            const early = ech.findExt(h, early_ext) != null;
            try testing.expectEqual(early, cl.earlyOffer() != null);
            try testing.expectEqual(early, cl.secret(.write, .early) != null);
            try testing.expect(cl.secret(.read, .early) == null);
            return .{ .psk = ech.findExt(h, psk_ext) != null, .early = early };
        }
    }.f;
    // Not asked for.
    try testing.expectEqual(Offer{ .psk = true, .early = false }, try offerOf(&c, &o));
    o.early_data = true;
    try testing.expectEqual(Offer{ .psk = true, .early = true }, try offerOf(&c, &o));
    // The ticket's protocol is not on offer any more.
    o.alpn_protocols = &.{"other"};
    try testing.expectEqual(Offer{ .psk = true, .early = false }, try offerOf(&c, &o));
    o.alpn_protocols = &.{ "other", "h3" };
    try testing.expectEqual(Offer{ .psk = true, .early = true }, try offerOf(&c, &o));
    // Another server name.
    o.host = .{ .explicit = "other.example.test" };
    try testing.expectEqual(Offer{ .psk = false, .early = false }, try offerOf(&c, &o));
    o.host = .{ .explicit = host };
    // A ticket without 0-RTT, a suite that is not QUIC's or not the hash's.
    const kept = entry.*;
    entry.max_early_data = 0;
    try testing.expectEqual(Offer{ .psk = true, .early = false }, try offerOf(&c, &o));
    entry.* = kept;
    entry.suite13 = 0x1304;
    try testing.expectEqual(Offer{ .psk = true, .early = false }, try offerOf(&c, &o));
    entry.suite13 = 0x1302;
    try testing.expectEqual(Offer{ .psk = true, .early = false }, try offerOf(&c, &o));
    entry.* = kept;
    // Too old.
    o.realtime_now = at(8 * 24 * 3600);
    try testing.expectEqual(Offer{ .psk = false, .early = false }, try offerOf(&c, &o));
    o.realtime_now = at(0);
    // The same session as TCP's: not found over QUIC, and QUIC's not over TCP.
    try testing.expect(cache.find(host) == null);
    entry.kind = .tcp;
    try testing.expect(cache.find(host) != null);
    try testing.expectEqual(Offer{ .psk = false, .early = false }, try offerOf(&c, &o));
    entry.kind = .quic;
    // Parameters over the cap: the ticket resumes, without 0-RTT.
    _ = cache.dropKind(.quic, host);
    for (0..2) |round| {
        const p: *Peer = try .create(w, .{ .tickets = true, .early = true, .transport_parameters = &big });
        defer p.destroy();
        const ent = entropyOf(121 + round);
        o.entropy = &ent;
        try c.initInto(&o, buffers(&o));
        defer c.deinit();
        try testing.expect(c.earlyOffer() == null);
        while (c.output()) |x| {
            _ = try p.server.quicFeed(@fromBackingInt(@backingInt(x.level)), x.data);
            c.discardOutput(x.data.len);
            while (p.server.quicOutput()) |y| {
                _ = try c.feed(@fromBackingInt(@backingInt(y.level)), y.data);
                p.server.discardOutput(y.data.len);
            }
        }
        try testing.expect(p.server.isConnected());
        try testing.expectEqual(round == 1, c.didResume());
        try testing.expectEqualSlices(u8, &big, c.peerTransportParameters().?);
        try testing.expect(cache.findKind(.quic, host).?.transportParameters() == null);
    }
}

test "quic: a TCP connection does not offer a QUIC ticket; one cache serves both" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [2]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    var c: QuicClient = undefined;
    const e = entropyOf(130);
    var o = w.options(&e);
    o.session_cache = &cache;
    {
        const p: *Peer = try .create(w, .{ .tickets = true });
        defer p.destroy();
        _ = try connect(&c, p, &o, .whole);
        c.deinit();
    }
    var none: [Client.min_buffer_len]u8 = undefined;
    var in: std.Io.Reader = .fixed(&none);
    in.end = 0;
    var wire: [32 * 1024]u8 = undefined;
    var out: std.Io.Writer = .fixed(&wire);
    var rb: [Client.min_buffer_len]u8 = undefined;
    var wb: [Client.min_buffer_len]u8 = undefined;
    try testing.expectError(error.TlsConnectionTruncated, Client.init(&in, &out, .{
        .host = o.host,
        .ca = .{ .bundle = .{ .gpa = w.gpa, .io = testing.io, .lock = &w.lock, .bundle = &w.bundle } },
        .read_buffer = &rb,
        .write_buffer = &wb,
        .entropy = &e,
        .realtime_now = o.realtime_now,
        .session_cache = &cache,
    }));
    const tcp = out.buffered()[5..];
    try testing.expectEqual(@as(u8, 1), tcp[0]);
    try testing.expect(ech.findExt(tcp, @backingInt(tls.ExtensionType.pre_shared_key)) == null);
    try testing.expect(ech.findExt(tcp, 57) == null);
    try testing.expect(cache.findKind(.quic, host) != null); // and it is still there
}

test "offer_once: a ticket goes into one hello, over QUIC and over TCP; the next connection is a full handshake whose ticket resumes again" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const psk = @backingInt(tls.ExtensionType.pre_shared_key);
    for ([_]bool{ true, false }) |once| {
        var storage: [2]session.ClientSession = undefined;
        var cache: session.SessionCache = .init(&storage, null);
        defer cache.deinit();
        cache.offer_once = once;

        // QUIC.
        var c: QuicClient = undefined;
        const e = entropyOf(140);
        var o = w.options(&e);
        o.session_cache = &cache;
        o.early_data = true;
        {
            const p: *Peer = try .create(w, .{ .tickets = true, .early = true });
            defer p.destroy();
            _ = try connect(&c, p, &o, .whole);
            c.deinit();
        }
        try testing.expect(cache.findKind(.quic, host).?.usable);
        {
            // A connection that takes the ticket, with 0-RTT, and is given up.
            try c.initInto(&o, buffers(&o));
            defer c.deinit();
            try testing.expect(ech.findExt(c.output().?.data, psk) != null);
            try testing.expect(c.earlyOffer() != null);
            try testing.expectEqual(!once, cache.findKind(.quic, host).?.usable);
        }
        {
            // The next one has it only where a ticket may be offered twice.
            const p: *Peer = try .create(w, .{ .tickets = true, .early = true });
            defer p.destroy();
            try c.initInto(&o, buffers(&o));
            defer c.deinit();
            try testing.expectEqual(!once, ech.findExt(c.output().?.data, psk) != null);
            var seen: Seen = .{};
            try drive(&c, &p.server, .whole, &seen);
            try testing.expectEqual(!once, c.didResume());
            try testing.expect(seen.tickets != 0);
            // Its ticket is in the entry, the given-up connection's or its own.
            try testing.expect(cache.findKind(.quic, host).?.usable);
        }
        for (0..2) |_| {
            // A resumption renews the ticket, so the one after it resumes too.
            const p: *Peer = try .create(w, .{ .tickets = true, .early = true });
            defer p.destroy();
            const seen = try connect(&c, p, &o, .whole);
            defer c.deinit();
            try testing.expect(c.didResume());
            try testing.expectEqual(@as(?bool, true), seen.early_data);
            try testing.expect(cache.findKind(.quic, host).?.usable);
        }

        // TCP, with the same cache.
        {
            const t: *TcpPair = try .create(w, .{ .tickets = true }, 141);
            defer t.destroy();
            try t.connect(&cache);
            try testing.expect(!t.info.did_resume);
        }
        try testing.expect(cache.find(host).?.usable);
        var rb: [Client.min_buffer_len]u8 = undefined;
        var wb: [Client.min_buffer_len]u8 = undefined;
        for ([_]bool{ true, !once }) |offered| {
            // A server that says nothing: the hello is all there is.
            var none: [Client.min_buffer_len]u8 = undefined;
            var in: std.Io.Reader = .fixed(&none);
            in.end = 0;
            var wire: [32 * 1024]u8 = undefined;
            var out: std.Io.Writer = .fixed(&wire);
            try testing.expectError(error.TlsConnectionTruncated, Client.init(&in, &out, .{
                .host = o.host,
                .ca = .{ .bundle = .{ .gpa = w.gpa, .io = testing.io, .lock = &w.lock, .bundle = &w.bundle } },
                .read_buffer = &rb,
                .write_buffer = &wb,
                .entropy = &e,
                .realtime_now = o.realtime_now,
                .session_cache = &cache,
            }));
            try testing.expectEqual(offered, ech.findExt(out.buffered()[5..], psk) != null);
            try testing.expectEqual(!once, cache.find(host).?.usable);
        }
        {
            const t: *TcpPair = try .create(w, .{ .tickets = true }, 142);
            defer t.destroy();
            try t.connect(&cache);
            try testing.expectEqual(!once, t.info.did_resume);
            try testing.expect(cache.find(host).?.usable);
        }
        {
            const t: *TcpPair = try .create(w, .{ .tickets = true }, 143);
            defer t.destroy();
            try t.connect(&cache);
            try testing.expect(t.info.did_resume);
        }
    }
}

test "quic: a handshake that fails takes the ticket it offered out of the cache; a later or foreign one stays" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [2]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    var c: QuicClient = undefined;
    const e = entropyOf(131);
    var o = w.options(&e);
    o.session_cache = &cache;
    {
        const p: *Peer = try .create(w, .{ .tickets = true });
        defer p.destroy();
        _ = try connect(&c, p, &o, .whole);
        c.deinit();
    }
    // Reserved again meanwhile: not the entry that was offered.
    try c.initInto(&o, buffers(&o));
    c.discardOutput(9999);
    const kept = cache.findKind(.quic, host).?.*;
    _ = cache.reserveKind(.quic, host).?;
    try testing.expectError(error.TlsUnexpectedMessage, c.feed(.initial, "\x08"));
    try testing.expect(cache.findKind(.quic, host) != null);
    c.deinit();
    cache.findKind(.quic, host).?.* = kept;
    // The offered one goes.
    try c.initInto(&o, buffers(&o));
    c.discardOutput(9999);
    try testing.expectError(error.TlsUnexpectedMessage, c.feed(.initial, "\x08"));
    try testing.expect(cache.findKind(.quic, host) == null);
    c.deinit();
}

test "quic: no session from an unverified name, from a chain that did not fit, or without a cache" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [2]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    const e = entropyOf(132);
    const big: [3000]u8 = @splat(7);
    for (0..3) |round| {
        var setup: ServerSetup = .{ .tickets = true };
        var o = w.options(&e);
        var b = buffers(&o);
        switch (round) {
            0 => {
                o.session_cache = &cache;
                o.host = .no_verification;
            },
            1 => {
                // The parameters, the chain and the room a CertificateVerify
                // needs are more than there is.
                o.session_cache = &cache;
                b.in = b.in[0..quic.min_input_len];
                setup.transport_parameters = &big;
            },
            else => {},
        }
        const p: *Peer = try .create(w, setup);
        defer p.destroy();
        var c: QuicClient = undefined;
        try c.initInto(&o, b);
        defer c.deinit();
        var seen: Seen = .{ .want_params = setup.transport_parameters };
        try drive(&c, &p.server, .whole, &seen);
        try testing.expectEqual(@as(usize, 1), seen.handshake_done);
        try testing.expectEqual(@as(usize, 0), seen.tickets);
        try testing.expect(cache.findKind(.quic, host) == null);
    }
}

test "quic: the chain kept with a session is verified again before the offer; its age is what the server is told" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    const e = entropyOf(134);
    var o = w.options(&e);
    o.session_cache = &cache;
    var c: QuicClient = undefined;
    {
        const p: *Peer = try .create(w, .{ .tickets = true });
        defer p.destroy();
        _ = try connect(&c, p, &o, .whole);
        c.deinit();
    }
    const entry = cache.findKind(.quic, host).?;
    const leaf = try std.crypto.Certificate.parse(.{ .buffer = w.chain.certifiedKey().chain[0], .index = 0 });
    try testing.expectEqual(@as(i64, @intCast(leaf.validity.not_after)), entry.leaf_not_after_s);
    const kept = storage;
    const pskOf = struct {
        fn f(cl: *QuicClient, opts: *const quic.Options) !?u32 {
            try cl.initInto(opts, buffers(opts));
            defer cl.deinit();
            const x = ech.findExt(cl.output().?.data, 41) orelse return null;
            return mem.readInt(u32, x[4 + @as(usize, mem.readInt(u16, x[2..4], .big)) ..][0..4], .big);
        }
    }.f;
    // Five seconds later.
    o.realtime_now = at(5);
    try testing.expectEqual(@as(?u32, entry.ticket_age_add +% 5000), try pskOf(&c, &o));
    // Made when nothing was verified: not for a client that verifies.
    entry.verification = .no_verification;
    try testing.expectEqual(@as(?u32, null), try pskOf(&c, &o));
    try testing.expect(cache.findKind(.quic, host) != null); // another client may still use it
    storage = kept;
    // A hash no QUIC suite has: an entry filled by hand.
    entry.hash = .sha512;
    try testing.expectEqual(@as(?u32, null), try pskOf(&c, &o));
    storage = kept;
    // The root is not trusted any more: out of the cache.
    var none: std.crypto.Certificate.Bundle = .empty;
    o.ca = .{ .bundle = .{ .gpa = w.gpa, .io = testing.io, .lock = &w.lock, .bundle = &none } };
    try testing.expectEqual(@as(?u32, null), try pskOf(&c, &o));
    try testing.expect(cache.findKind(.quic, host) == null);
}

test "quic: the cache entry -- another connection takes it during a resumption, a full handshake empties it" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    const e = entropyOf(135);
    var o = w.options(&e);
    o.session_cache = &cache;
    var c: QuicClient = undefined;
    {
        const p: *Peer = try .create(w, .{ .tickets = true });
        defer p.destroy();
        _ = try connect(&c, p, &o, .whole);
        c.deinit();
    }
    const kept = storage;
    {
        const p: *Peer = try .create(w, .{ .tickets = true });
        defer p.destroy();
        try c.initInto(&o, buffers(&o));
        defer c.deinit();
        const generation = cache.reserveKind(.quic, host).?.generation;
        var seen: Seen = .{};
        try drive(&c, &p.server, .whole, &seen);
        try testing.expect(c.didResume());
        try testing.expectEqual(@as(usize, 0), seen.tickets);
        try testing.expectEqual(generation, cache.findKind(.quic, host).?.generation);
    }
    storage = kept;
    {
        // The server has forgotten the ticket and gives no new one.
        const p: *Peer = try .create(w, .{});
        defer p.destroy();
        _ = try connect(&c, p, &o, .whole);
        c.deinit();
        try c.initInto(&o, buffers(&o));
        defer c.deinit();
        try testing.expect(ech.findExt(c.output().?.data, 41) == null);
    }
}

test "quic: a chain is kept for the cache when exactly a CertificateVerify fits behind it, and gives its room back" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    var g: Genuine = undefined;
    try g.make(w, .{}, 136);
    const chain_len = g.message(1).len;
    const spare = quic.min_input_len - chain_len - (4 + 2 + 2 + Client.max_signature_len);
    const tp: [4096]u8 = @splat(1);
    const e = entropyOf(137);
    var o = w.options(&e);
    o.session_cache = &cache;
    for ([_]usize{ server_tp.len, spare, spare + 1 }) |tp_len| {
        _ = cache.dropKind(.quic, host);
        const p: *Peer = try .create(w, .{ .tickets = true, .transport_parameters = tp[0..tp_len] });
        defer p.destroy();
        var b = buffers(&o);
        b.in = b.in[0..quic.min_input_len];
        var c: QuicClient = undefined;
        try c.initInto(&o, b);
        defer c.deinit();
        var seen: Seen = .{ .want_params = tp[0..tp_len] };
        try drive(&c, &p.server, .whole, &seen);
        try testing.expectEqual(@as(usize, 1), seen.handshake_done);
        try testing.expectEqual(tp_len <= spare, seen.tickets != 0);
        // A ticket that fills everything behind the parameters is taken in
        // (and too long to be kept).
        const n = quic.min_input_len - tp_len - (4 + 11 + 2 + 2);
        try testing.expect(!(try c.feed(.application, msgOf(4, &.{ "\x00\x00\x0e\x10\x01\x02\x03\x04\x02no", &len16(n), S136.zeros[0..n], "\x00\x00" }))).ticket_stored);
    }
}
const S136 = struct {
    const zeros: [quic.min_input_len]u8 = @splat(1);
};

test "quic: tickets may come before the client's last flight is drained" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    var g: Genuine = undefined;
    try g.make(w, .{ .tickets = true }, 138);
    g.opts.session_cache = &cache;
    var c: QuicClient = undefined;
    try g.client(&c);
    defer c.deinit();
    _ = try c.feed(.initial, g.sh);
    _ = try c.feed(.handshake, g.hs);
    try testing.expect((try c.feed(.application, g.nst)).ticket_stored);
    try testing.expectEqual(quic.Level.handshake, c.output().?.level);
}

test "quic: a HelloRetryRequest for another hash takes the PSK out of the object; 0-RTT is not accepted after one" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    const e = entropyOf(139);
    var o = w.options(&e);
    o.session_cache = &cache;
    o.early_data = true;
    var c: QuicClient = undefined;
    {
        const p: *Peer = try .create(w, .{ .tickets = true, .early = true, .suites = &.{.aes_128_gcm_sha256} });
        defer p.destroy();
        _ = try connect(&c, p, &o, .whole);
        c.deinit();
    }
    const kept = storage;
    const psk = kept[0].psk[0..32];
    var buf: [2048]u8 = undefined;
    for ([_]Suite{ .aes_256_gcm_sha384, .aes_128_gcm_sha256 }) |suite| {
        storage = kept;
        const p: *Peer = try .create(w, .{ .tickets = true, .early = true, .groups = &.{0x0017}, .suites = &.{suite} });
        defer p.destroy();
        try c.initInto(&o, buffers(&o));
        defer c.deinit();
        try testing.expect(mem.find(u8, mem.asBytes(&c), psk) != null);
        try give(&c, p);
        try testing.expectEqual(@as(?bool, false), (try c.feed(.initial, take(p, &buf))).early_data);
        if (suite == .aes_256_gcm_sha384) {
            try testing.expect(mem.find(u8, mem.asBytes(&c), psk) == null);
            continue;
        }
        try give(&c, p);
        _ = try c.feed(.initial, take(p, &buf));
        try testing.expect(c.didResume());
        // The second hello offered none.
        const x = comptime ext(16, "\x00\x03\x02h3") ++ ext(57, "p") ++ ext(42, "");
        try expectFailure(&c, .handshake, msgOf(8, &.{ &len16(x.len), x }), error.TlsUnsupportedExtension, 0x16e);
    }
}

test "quic: setTime dates the tickets that follow; no clock, set back or at its ends, stops a next connection" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    const p: *Peer = try .create(w, .{ .tickets = true });
    defer p.destroy();
    const e = entropyOf(133);
    var o = w.options(&e);
    o.session_cache = &cache;
    var c: QuicClient = undefined;
    try c.initInto(&o, buffers(&o));
    defer c.deinit();
    c.setTime(at(50));
    c.setTime(.{ .nanoseconds = std.math.maxInt(i96) }); // ignored
    var seen: Seen = .{};
    try drive(&c, &p.server, .whole, &seen);
    const entry = cache.findKind(.quic, host).?;
    try testing.expectEqual((base_s + 50) * 1000, entry.received_ms);
    // The clock set back, and at its ends: every pair of a ticket's time and
    // a next connection's gives an offer with an age or none.
    const ms = std.time.ns_per_ms;
    const now: i96 = (base_s + 50) * 1000;
    const times = [_]i96{ std.math.minInt(i64), 0, now - 7 * 24 * 3600 * 1000, now - 1, now, now + 1, std.math.maxInt(i64) };
    for (times) |then| {
        c.setTime(.{ .nanoseconds = then * ms });
        try testing.expect((try c.feed(.application, msgOf(4, &.{"\x00\x09\x3a\x80\x00\x00\x00\x00\x01n\x00\x01t\x00\x00"}))).ticket_stored);
        try testing.expectEqual(@as(i64, @intCast(then)), entry.received_ms);
        for (times) |next| {
            var other: QuicClient = undefined;
            var in: [quic.min_input_len]u8 = undefined;
            var out: [hello.max_len]u8 = undefined;
            o.realtime_now = .{ .nanoseconds = next * ms };
            const kept = entry.*;
            defer entry.* = kept; // out of the certificates' validity it is dropped
            try other.initInto(&o, .{ .in = &in, .out = &out });
            defer other.deinit();
            const fresh = next >= then and next - then < 7 * 24 * 3600 * 1000 and next >= now - 7 * 24 * 3600 * 1000 and next <= now + 1;
            const psk = ech.findExt(other.output().?.data, 41);
            try testing.expectEqual(fresh, psk != null);
            // One identity, the ticket "t", then its age.
            if (psk) |x| try testing.expectEqual(@as(u32, @intCast(next - then)), mem.readInt(u32, x[4 + 1 ..][0..4], .big));
        }
    }
}

// ── Encrypted Client Hello ──────────────────────────────────────────────────

test "quic: ECH accepted, through a HelloRetryRequest and with a resumed session too; never with 0-RTT" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    for (0..4) |round| {
        const p: *Peer = try .create(w, .{ .ech = .right_key, .tickets = true, .early = true, .groups = if (round & 1 == 0) &tlsserver.server.default_groups else &.{0x0017} });
        defer p.destroy();
        const e = entropyOf(140 + round);
        var info_buf: [16 * 1024]u8 = undefined;
        var info: Client.ConnectionInfo = .init(&info_buf);
        var o = w.options(&e);
        o.ech_config_list = try w.echList("public.example");
        o.session_cache = &cache;
        o.early_data = true;
        o.connection_info = &info;
        var c: QuicClient = undefined;
        _ = connect(&c, p, &o, if (round < 2) .whole else .{ .every = 3 }) catch |err| {
            std.debug.print("round {d}\n", .{round});
            return err;
        };
        defer c.deinit();
        try testing.expect(p.server.echAccepted());
        try testing.expect(info.ech_accepted);
        try testing.expectEqual(round != 0, c.didResume());
        try testing.expectEqual(round != 0, info.did_resume);
        try testing.expect(c.earlyOffer() == null);
        try testing.expectEqualSlices(u8, e[0..32], c.clientRandom());
    }
}

test "quic: the outer hello of ECH -- the public name, the parameters in both, the inner one never sent" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const e = entropyOf(145);
    var o = w.options(&e);
    o.ech_config_list = try w.echList("public.example");
    var c: QuicClient = undefined;
    try c.initInto(&o, buffers(&o));
    defer c.deinit();
    const h = c.output().?.data;
    try testing.expect(mem.find(u8, h, "public.example") != null);
    try testing.expect(mem.find(u8, h, host) == null);
    try testing.expectEqualStrings(client_tp, ech.findExt(h, 57).?);
    try testing.expectEqualStrings(client_tp, ech.findExt(c.hello_msg, 57).?);
    try testing.expect(mem.find(u8, c.hello_msg, host) != null);
    try testing.expect(!mem.eql(u8, h[6..38], e[0..32]));
}

test "quic: ECH declined -- the public name is verified, then ech_required with the retry configs; no client flight" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    for (0..2) |round| {
        const p: *Peer = try .create(w, .{ .ech = .wrong_key, .client_auth = .optional, .groups = if (round == 0) &tlsserver.server.default_groups else &.{0x0017} });
        defer p.destroy();
        const e = entropyOf(146 + round);
        var info_buf: [16 * 1024]u8 = undefined;
        var info: Client.ConnectionInfo = .init(&info_buf);
        var o = w.options(&e);
        o.host = .{ .explicit = "secret.example.test" };
        o.ech_config_list = try w.echList(host);
        o.connection_info = &info;
        // Neither the certificate callback nor the verdict: this is not the
        // server they are for.
        var sel: Selected = .{ .auth = undefined };
        o.client_auth_select = .{ .context = &sel, .select = Selected.select };
        o.verify_connection = .{ .verify = Verdict.accept };
        Verdict.calls = 0;
        var c: QuicClient = undefined;
        try c.initInto(&o, buffers(&o));
        defer c.deinit();
        var seen: Seen = .{};
        try testing.expectError(error.EchRejected, drive(&c, &p.server, .whole, &seen));
        try testing.expect(sel.calls == 0 and Verdict.calls == 0);
        try testing.expectEqual(@as(?u64, 0x100 + 121), c.errorCode());
        try testing.expect(c.output() == null);
        try testing.expect(!info.ech_accepted);
        try testing.expectEqualSlices(u8, p.ech_key.config, info.ech_retry_configs[2..]);
        try expectWiped(&c);
        try testing.expect(!mem.eql(u8, c.clientRandom(), e[0..32]));
    }
    // The public name's certificate is another's: refused also when the real
    // name is not verified.
    for (0..2) |round| {
        const p: *Peer = try .create(w, .{ .ech = .wrong_key });
        defer p.destroy();
        const e = entropyOf(148);
        var o = w.options(&e);
        if (round == 1) o.host = .no_verification;
        o.ech_config_list = try w.echList("public.example");
        var c: QuicClient = undefined;
        try c.initInto(&o, buffers(&o));
        defer c.deinit();
        var seen: Seen = .{};
        try testing.expectError(error.CertificateHostMismatch, drive(&c, &p.server, .whole, &seen));
        try testing.expectEqual(@as(?tls.Alert.Description, .bad_certificate), c.alert());
    }
}

/// The server's next output, copied to `buf` and taken.
fn take(p: *Peer, buf: []u8) []u8 {
    const o = p.server.quicOutput().?;
    @memcpy(buf[0..o.data.len], o.data);
    p.server.discardOutput(o.data.len);
    return buf[0..o.data.len];
}

/// The client's output to the server.
fn give(c: *QuicClient, p: *Peer) !void {
    while (c.output()) |o| {
        _ = try p.server.quicFeed(@fromBackingInt(@backingInt(o.level)), o.data);
        c.discardOutput(o.data.len);
    }
}

test "quic: ECH confirmations that are wrong -- in a HelloRetryRequest, after it, and an answer to an accepted hello" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const e = entropyOf(149);
    var o = w.options(&e);
    o.ech_config_list = try w.echList("public.example");
    for (0..3) |round| {
        errdefer std.debug.print("round {d}\n", .{round});
        const p: *Peer = try .create(w, .{ .ech = .right_key, .groups = &.{0x0017} });
        defer p.destroy();
        var c: QuicClient = undefined;
        try c.initInto(&o, buffers(&o));
        defer c.deinit();
        try give(&c, p);
        var buf: [2048]u8 = undefined;
        const hrr = take(p, &buf);
        const conf = mem.find(u8, hrr, "\xfe\x0d\x00\x08").? + 4;
        if (round == 0) hrr[conf + 7] ^= 1;
        _ = try c.feed(.initial, hrr);
        // The random of the hello that counts: the inner one, or the outer.
        try testing.expectEqual(round != 0, mem.eql(u8, c.clientRandom(), e[0..32]));
        if (round == 0) continue;
        try give(&c, p);
        const sh = take(p, &buf);
        if (round == 1) {
            // Accepted at the HelloRetryRequest, so it must be here too.
            sh[4 + 2 + 31] ^= 1;
            try expectFailure(&c, .initial, sh, error.TlsIllegalParameter, 0x12f);
            continue;
        }
        _ = try c.feed(.initial, sh);
        const x = comptime ext(16, "\x00\x03\x02h3") ++ ext(57, "p") ++ ext(0xfe0d, "retry");
        try expectFailure(&c, .handshake, msgOf(8, &.{ &len16(x.len), x }), error.TlsIllegalParameter, 0x12f);
    }
}

test "quic: a ServerHello to an ECH offer -- the extension belongs into a HelloRetryRequest, the outer hello had no PSK" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    const e = entropyOf(154);
    var o = w.options(&e);
    o.session_cache = &cache;
    var c: QuicClient = undefined;
    {
        const p: *Peer = try .create(w, .{ .tickets = true });
        defer p.destroy();
        _ = try connect(&c, p, &o, .whole);
        c.deinit();
    }
    const kept = storage;
    o.ech_config_list = try w.echList("public.example");
    o.key_share_groups = &.{.x25519};
    const public = std.crypto.dh.X25519.recoverPublicKey(@splat(5));
    const head = "\x03\x03" ++ comptime &@as([32]u8, @splat('r')) ++ "\x00\x13\x01\x00";
    const vers = comptime ext(43, "\x03\x04");
    for ([_][]const u8{ comptime ext(0xfe0d, "12345678"), comptime ext(41, "\x00\x00") }) |last| {
        storage = kept;
        try c.initInto(&o, buffers(&o));
        defer c.deinit();
        try testing.expect(ech.findExt(c.hello_msg, 41) != null and ech.findExt(c.output().?.data, 41) == null);
        c.discardOutput(9999);
        const list = len16(vers.len + 4 + 4 + 32 + last.len);
        try expectFailure(&c, .initial, msgOf(2, &.{ head, &list, vers, "\x00\x33\x00\x24\x00\x1d\x00\x20", &public, last }), error.TlsIllegalParameter, 0x12f);
    }
}

// ── options ─────────────────────────────────────────────────────────────────

test "quic: initInto refuses what the TCP client refuses, and an empty ALPN list; the object is left zero" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const e = entropyOf(150);
    const long: [256]u8 = @splat('a');
    var c: QuicClient = undefined;
    const Case = struct { err: quic.Error, change: *const fn (o: *quic.Options, b: *quic.Buffers) void };
    const S = struct {
        var l: []const u8 = undefined;
        var tp: [70000]u8 = @splat(0);
        fn noAlpn(o: *quic.Options, _: *quic.Buffers) void {
            o.alpn_protocols = &.{};
        }
        fn emptyName(o: *quic.Options, _: *quic.Buffers) void {
            o.alpn_protocols = &.{""};
        }
        fn smallIn(_: *quic.Options, b: *quic.Buffers) void {
            b.in = b.in[0 .. quic.min_input_len - 1];
        }
        fn smallOut(_: *quic.Options, b: *quic.Buffers) void {
            b.out = b.out[0 .. b.out.len - 1];
        }
        fn longHost(o: *quic.Options, _: *quic.Buffers) void {
            o.host = .{ .explicit = l };
        }
        fn twoNames(o: *quic.Options, _: *quic.Buffers) void {
            o.server_name = "x";
        }
        fn longName(o: *quic.Options, _: *quic.Buffers) void {
            o.host = .no_verification;
            o.server_name = l;
        }
        fn manyAnchors(o: *quic.Options, _: *quic.Buffers) void {
            o.anchors = &(@as([@import("verify.zig").max_extra_anchors + 1][]const u8, @splat("")));
        }
        fn noInfo(o: *quic.Options, _: *quic.Buffers) void {
            o.verify_connection = .{ .verify = Verdict.refuse };
        }
        fn schemes(o: *quic.Options, _: *quic.Buffers) void {
            o.signature_algorithms = &.{};
        }
        fn groups(o: *quic.Options, _: *quic.Buffers) void {
            o.groups = &.{};
        }
        fn parameters(o: *quic.Options, _: *quic.Buffers) void {
            o.transport_parameters = &tp;
        }
        fn echList(o: *quic.Options, _: *quic.Buffers) void {
            o.ech_config_list = "\x00\x01";
        }
        fn time(o: *quic.Options, _: *quic.Buffers) void {
            o.realtime_now = .{ .nanoseconds = std.math.maxInt(i96) };
        }
    };
    S.l = &long;
    for ([_]Case{
        .{ .err = error.AlpnRequired, .change = S.noAlpn },
        .{ .err = error.AlpnProtocolsInvalid, .change = S.emptyName },
        .{ .err = error.BufferTooSmall, .change = S.smallIn },
        .{ .err = error.BufferTooSmall, .change = S.smallOut },
        .{ .err = error.HostNameInvalid, .change = S.longHost },
        .{ .err = error.HostNameInvalid, .change = S.twoNames },
        .{ .err = error.HostNameInvalid, .change = S.longName },
        .{ .err = error.AnchorsInvalid, .change = S.manyAnchors },
        .{ .err = error.ConnectionInfoRequired, .change = S.noInfo },
        .{ .err = error.SignatureSchemesInvalid, .change = S.schemes },
        .{ .err = error.GroupsInvalid, .change = S.groups },
        .{ .err = error.ClientHelloTooLarge, .change = S.parameters },
        .{ .err = error.EchConfigInvalid, .change = S.echList },
        .{ .err = error.RealtimeInvalid, .change = S.time },
    }, 0..) |case, i| {
        var o = w.options(&e);
        var b = buffers(&o);
        case.change(&o, &b);
        if (o.ech_config_list != null) b = buffers(&o);
        testing.expectError(case.err, c.initInto(&o, b)) catch |err| {
            std.debug.print("case {d}\n", .{i});
            return err;
        };
        try testing.expect(mem.allEqual(u8, mem.asBytes(&c), 0));
    }
    // An address is no server name, but it is verified.
    var o = w.options(&e);
    o.host = .{ .explicit = "192.0.2.1" };
    try c.initInto(&o, buffers(&o));
    defer c.deinit();
    try testing.expect(ech.findExt(c.output().?.data, 0) == null);
}

test "quic: the options that shape the hello -- the name of an unverified host, groups, schemes, no OCSP and no SCTs" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const e = entropyOf(151);
    var o = w.options(&e);
    var c: QuicClient = undefined;
    try c.initInto(&o, buffers(&o));
    try testing.expect(ech.findExt(c.output().?.data, 5) != null and ech.findExt(c.output().?.data, 18) != null);
    c.deinit();
    o.host = .no_verification;
    o.server_name = "sni.example";
    o.groups = &.{ .x25519, .secp256r1 };
    o.key_share_groups = &.{.x25519};
    o.signature_algorithms = &.{ .ed25519, .ecdsa_secp256r1_sha256 };
    o.request_ocsp = false;
    o.request_scts = false;
    try c.initInto(&o, buffers(&o));
    defer c.deinit();
    const h = c.output().?.data;
    try testing.expectEqualStrings("\x00\x0e\x00\x00\x0bsni.example", ech.findExt(h, 0).?);
    try testing.expectEqualStrings("\x00\x04\x00\x1d\x00\x17", ech.findExt(h, 10).?);
    try testing.expectEqualStrings("\x00\x04\x08\x07\x04\x03", ech.findExt(h, 13).?);
    try testing.expect(ech.findExt(h, 5) == null and ech.findExt(h, 18) == null);
}

test "quic: Options.anchors alone verify a chain; an information object is reset for the next connection" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const p: *Peer = try .create(w, .{});
    defer p.destroy();
    const e = entropyOf(152);
    var o = w.options(&e);
    var none: std.crypto.Certificate.Bundle = .empty;
    o.ca = .{ .bundle = .{ .gpa = w.gpa, .io = testing.io, .lock = &w.lock, .bundle = &none } };
    o.anchors = &.{derFromPem(@embedFile("testdata/root.pem"))};
    var info_buf: [16 * 1024]u8 = undefined;
    var info: Client.ConnectionInfo = .init(&info_buf);
    o.connection_info = &info;
    // What an earlier connection may have left.
    info.did_resume = true;
    info.ech_accepted = true;
    info.ech_retry_configs = "old";
    var c: QuicClient = undefined;
    _ = try connect(&c, p, &o, .whole);
    defer c.deinit();
    try testing.expect(!info.did_resume and !info.ech_accepted and info.ech_retry_configs.len == 0);
}

test "quic: outputLen has room for whatever a certificate callback may return; more is refused, as internal_error" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const key: Client.ClientAuth.PrivateKey = .{ .ecdsa_secp256r1_sha256 = client_p256_der[7..39].* };
    const leaf = derFromPem(@embedFile("testdata/client-p256.pem"));
    const filler: [64 * 1024]u8 = @splat(0x30);
    const e = entropyOf(153);
    var o = w.options(&e);
    var chain: [2][]const u8 = .{ leaf, "" };
    var sel: Selected = .{ .auth = .{ .certificate_chain = &chain, .key = &key } };
    o.client_auth_select = .{ .context = &sel, .select = Selected.select };
    const b = buffers(&o);
    try testing.expect(b.out.len >= Client.max_client_auth_len + 4 + 48);
    // Certificate and CertificateVerify fit, but not with the Finished: the
    // signature takes 70 to 72 octets, the Finished 36.
    const cert_len = b.out.len - 36 + 10 - (4 + 2 + 2 + 70);
    chain[1] = filler[0 .. cert_len - (4 + 1 + 3 + 3 + leaf.len + 2 + 3 + 2)];
    const p: *Peer = try .create(w, .{ .client_auth = .mandatory, .suites = &.{.aes_128_gcm_sha256} });
    defer p.destroy();
    var c: QuicClient = undefined;
    try c.initInto(&o, b);
    defer c.deinit();
    var seen: Seen = .{};
    try testing.expectError(error.ClientCertificateTooLarge, drive(&c, &p.server, .whole, &seen));
    try testing.expectEqual(@as(?u64, 0x150), c.errorCode());
    try expectWiped(&c);
}

const Verdict = struct {
    var calls: usize = 0;
    fn refuse(_: ?*anyopaque, _: *const Client.ConnectionInfo) anyerror!void {
        calls += 1;
        return error.No;
    }
    fn accept(_: ?*anyopaque, i: *const Client.ConnectionInfo) anyerror!void {
        calls += 1;
        if (i.alpn_protocol == null) return error.Unfinished;
    }
};

test "quic: verify_connection is asked once, full and resumed; its refusal is bad_certificate" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    for (0..4) |round| {
        const p: *Peer = try .create(w, .{ .tickets = true });
        defer p.destroy();
        const e = entropyOf(160 + round);
        var info_buf: [16 * 1024]u8 = undefined;
        var info: Client.ConnectionInfo = .init(&info_buf);
        var o = w.options(&e);
        o.connection_info = &info;
        o.session_cache = &cache;
        o.verify_connection = .{ .verify = if (round < 2) Verdict.accept else Verdict.refuse };
        Verdict.calls = 0;
        var c: QuicClient = undefined;
        if (round < 2) {
            _ = try connect(&c, p, &o, .whole);
            try testing.expectEqual(@as(usize, 2), info.peerCertificates().len);
            try testing.expectEqual(round == 1, info.did_resume);
        } else {
            try c.initInto(&o, buffers(&o));
            var seen: Seen = .{};
            try testing.expectError(error.TlsConnectionRejected, drive(&c, &p.server, .whole, &seen));
            try testing.expectEqual(@as(?u64, 0x100 + 42), c.errorCode());
            try testing.expectEqual(round == 2, info.did_resume); // the failure took the ticket away
        }
        try testing.expectEqual(@as(usize, 1), Verdict.calls);
        c.deinit();
    }
}

test "quic: a certificate for another name, an unknown issuer, an expired chain" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const e = entropyOf(170);
    const Case = struct { cert: @FieldType(ServerSetup, "cert"), name: []const u8, at_s: i64, code: u64, self_signed: bool = false };
    for ([_]Case{
        .{ .cert = .chain, .name = "bad.example.test", .at_s = 0, .code = 0x100 + 42 },
        .{ .cert = .p256, .name = "localhost", .at_s = 0, .code = 0x100 + 42 },
        .{ .cert = .chain, .name = host, .at_s = 20 * 365 * 24 * 3600, .code = 0x100 + 42 },
        .{ .cert = .p256, .name = "localhost", .at_s = 50 * 365 * 24 * 3600, .code = 0x100 + 45, .self_signed = true },
    }) |case| {
        const p: *Peer = try .create(w, .{ .cert = case.cert });
        defer p.destroy();
        var o = w.options(&e);
        o.host = .{ .explicit = case.name };
        o.realtime_now = at(case.at_s);
        if (case.self_signed) o.ca = .self_signed;
        var c: QuicClient = undefined;
        try c.initInto(&o, buffers(&o));
        defer c.deinit();
        var seen: Seen = .{};
        if (drive(&c, &p.server, .whole, &seen)) |_| return error.TestExpectedRefusal else |err| {
            try testing.expectEqual(@as(?quic.Error, @errorCast(err)), c.failed);
        }
        try testing.expectEqual(@as(?u64, case.code), c.errorCode());
        try expectWiped(&c);
    }
}

// ── what the caller lent, and shared caches (review 2026-12-23) ─────────────

/// Pages that hold everything a caller lends for the handshake; `revoke`
/// makes them unreadable, so that a later use is a fault and not luck.
const Lent = struct {
    pages: []align(std.heap.page_size_min) u8,
    fba: std.heap.FixedBufferAllocator,

    fn init() !Lent {
        const pages = try std.heap.page_allocator.alignedAlloc(u8, .fromByteUnits(std.heap.page_size_min), 256 * 1024); // global-alloc-ok: a test fixture that takes whole pages, to make them unreadable
        return .{ .pages = pages, .fba = .init(pages) };
    }

    fn deinit(l: *Lent) void {
        std.process.protectMemory(l.pages, .{ .read = true, .write = true }) catch return; // leaked, in a test
        std.heap.page_allocator.free(l.pages); // global-alloc-ok: a test fixture that takes whole pages, to make them unreadable
    }

    fn revoke(l: *Lent) !void {
        try std.process.protectMemory(l.pages, .{});
    }

    fn put(l: *Lent, value: anytype) !*@TypeOf(value) {
        const p = try l.fba.allocator().create(@TypeOf(value));
        p.* = value;
        return p;
    }

    fn slice(l: *Lent, comptime T: type, items: []const T) ![]T {
        return l.fba.allocator().dupe(T, items);
    }

    fn slices(l: *Lent, items: []const []const u8) ![][]const u8 {
        const out = try l.slice([]const u8, items);
        for (out) |*s| s.* = try l.slice(u8, s.*);
        return out;
    }
};

test "quic: after handshake_done nothing the caller lent is read -- a KeyUpdate, a damaged ticket, a CertificateRequest, a ticket" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [2]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    // A full handshake with a client certificate, whose ticket the server
    // declines without one; a resumed one, one resumed with 0-RTT, one with
    // ECH.
    for (0..5) |round| {
        errdefer std.debug.print("round {d}\n", .{round});
        var lent: Lent = try .init();
        defer lent.deinit();
        const p: *Peer = try .create(w, .{
            .suites = &.{.aes_128_gcm_sha256},
            .tickets = true,
            .early = true,
            .client_auth = if (round == 0) .mandatory else .off,
            .ech = if (round == 4) .right_key else .off,
        });
        defer p.destroy();
        const g = lent.fba.allocator();
        const bundle = try lent.put(std.crypto.Certificate.Bundle.empty);
        try bundle.bytes.appendSlice(g, w.bundle.bytes.items);
        try bundle.parseCert(g, 0, base_s);
        const entropy = try lent.put(entropyOf(300 + round));
        const info = try lent.put(Client.ConnectionInfo.init(try g.alloc(u8, 16 * 1024)));
        const key: Client.ClientAuth.PrivateKey = .{ .ecdsa_secp256r1_sha256 = client_p256_der[7..39].* };
        const o = try lent.put(quic.Options{
            .host = .{ .explicit = try lent.slice(u8, host) },
            .ca = .{ .bundle = .{ .gpa = g, .io = testing.io, .lock = try lent.put(std.Io.RwLock.init), .bundle = bundle } },
            .anchors = try lent.slices(&.{derFromPem(@embedFile("testdata/root.pem"))}),
            .signature_algorithms = try lent.slice(tls.SignatureScheme, &hello.signature_algorithms),
            .groups = try lent.slice(tls.NamedGroup, &Client.default_groups),
            .key_share_groups = try lent.slice(tls.NamedGroup, &Client.default_key_share_groups),
            .alpn_protocols = try lent.slices(&.{ "other", "h3" }),
            .transport_parameters = try lent.slice(u8, client_tp),
            .client_auth = .{ .certificate_chain = try lent.slices(&.{derFromPem(@embedFile("testdata/client-p256.pem"))}), .key = try lent.put(key) },
            .connection_info = info,
            .verify_connection = .{ .context = try lent.put(@as(u8, 0)), .verify = Verdict.accept },
            .session_cache = &cache,
            .early_data = round == 3,
            .ech_config_list = if (round == 4) try lent.slice(u8, try w.echList("public.example")) else null,
            .realtime_now = at(@intCast(round)),
            .entropy = entropy,
        });
        var c: QuicClient = undefined;
        try c.initInto(o, buffers(o));
        defer c.deinit();
        // The server's tickets wait until the memory is gone.
        while (!p.server.isConnected()) {
            while (c.output()) |x| {
                _ = try p.server.quicFeed(@fromBackingInt(@backingInt(x.level)), x.data);
                c.discardOutput(x.data.len);
            }
            while (p.server.quicOutput()) |y| {
                if (y.level == .application) break;
                _ = try c.feed(@fromBackingInt(@backingInt(y.level)), y.data);
                p.server.discardOutput(y.data.len);
            }
        }
        try testing.expectEqual(round >= 2, c.didResume());
        try testing.expectEqual(round == 4, info.ech_accepted);
        try testing.expectEqualStrings("h3", info.alpn_protocol.?);
        // Neither the caller's list nor the client, which goes first.
        try testing.expect(@intFromPtr(info.alpn_protocol.?.ptr) -% @intFromPtr(info.storage.ptr) < info.storage.len);
        try testing.expectEqual(@as(?bool, if (round == 3) true else null), c.earlyDataAccepted());
        try lent.revoke();

        const start = "\x00\x00\x0e\x10\x01\x02\x03\x04\x02no";
        for ([_]struct { m: []const u8, err: quic.Error, code: u64 }{
            .{ .m = "\x18\x00\x00\x01\x00", .err = error.TlsUnexpectedMessage, .code = 0x10a },
            .{ .m = "\x04\x00\x00\x0b" ++ start, .err = error.TlsDecodeError, .code = 0x132 },
            .{ .m = "\x0d\x00\x00\x03\x00\x00\x00", .err = error.QuicPostHandshakeAuth, .code = 0x0a },
        }) |bad| {
            var d = c;
            try expectFailure(&d, .application, bad.m, bad.err, bad.code);
            d.deinit();
            // The server is authentic and the entry this connection's: it stays.
            try testing.expect(cache.findKind(.quic, host) != null);
        }
        c.setTime(at(@intCast(round + 1)));
        var stored: usize = 0;
        while (p.server.quicOutput()) |y| {
            if ((try c.feed(.application, y.data)).ticket_stored) stored += 1;
            p.server.discardOutput(y.data.len);
        }
        try testing.expect(stored != 0);
        const e = cache.findKind(.quic, host).?;
        try testing.expectEqualStrings("h3", e.alpn());
        try testing.expectEqualStrings(server_tp, e.transportParameters().?);
        try testing.expectEqualStrings("h3", c.alpnProtocol().?);
        try testing.expectEqualStrings(server_tp, c.peerTransportParameters().?);
        try testing.expectEqualSlices(u8, entropyOf(300 + round)[0..32], c.clientRandom());
        var km: [16]u8 = undefined;
        try c.exportKeyingMaterial("EXPORTER-test", null, &km);
        try testing.expect(c.output() == null and c.secret(.write, .application) != null);
    }
}

test "quic: connections resuming one ticket at once, with a session view -- none fails when another takes the cache entry" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const setup: ServerSetup = .{ .suites = &.{.aes_128_gcm_sha256}, .tickets = true };
    var storage: [2]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    const Racer = struct {
        entropy: [Client.Options.entropy_len]u8,
        info_buf: [16 * 1024]u8,
        info: Client.ConnectionInfo,
        in: [quic.default_input_len]u8,
        out: [64 * 1024]u8,
        o: quic.Options,
        c: QuicClient,
        p: *Peer,

        fn start(x: *@This(), world: *World, s: ServerSetup, ca: *session.SessionCache, seed: u64, view: usize) !void {
            x.entropy = entropyOf(seed);
            x.info = .init(x.info_buf[0..view]);
            x.o = world.options(&x.entropy);
            x.o.session_cache = ca;
            x.o.connection_info = &x.info;
            x.p = try .create(world, s);
            errdefer x.p.destroy();
            try x.c.initInto(&x.o, .{ .in = &x.in, .out = &x.out });
        }

        fn finish(x: *@This()) !Seen {
            defer x.p.destroy();
            var seen: Seen = .{};
            try drive(&x.c, &x.p.server, .whole, &seen);
            try testing.expectEqual(@as(usize, 1), seen.handshake_done);
            const chain = x.p.w.chain.certifiedKey().chain;
            try testing.expectEqual(chain.len, x.info.peerCertificates().len);
            for (chain, x.info.peerCertificates()) |want, got| try testing.expectEqualSlices(u8, want, got);
            try testing.expectEqual(@as(usize, 3), x.info.verifiedChain().len);
            try testing.expectEqualStrings("h3", x.info.alpn_protocol.?);
            return seen;
        }
    };
    const conns = try testing.allocator.alloc(Racer, 3);
    defer testing.allocator.free(conns);
    try conns[0].start(w, setup, &cache, 310, 16 * 1024);
    try testing.expect((try conns[0].finish()).tickets != 0);
    // What the view of a full handshake takes.
    const need = conns[0].info.used;
    const primed = storage;
    // How the entry changes hands between the offer and the server's answer.
    for ([_]enum { resumed, replaced, dropped, evicted }{ .resumed, .replaced, .dropped, .evicted }, 0..) |how, i| {
        errdefer std.debug.print("{t}\n", .{how});
        storage = primed;
        for (conns, 0..) |*x, k| try x.start(w, setup, &cache, 311 + 10 * i + k, if (k == 1) need else 16 * 1024);
        switch (how) {
            .resumed => {
                try testing.expect((try conns[0].finish()).tickets != 0);
                try testing.expect(conns[0].c.didResume());
            },
            .replaced => cache.reserveKind(.quic, host).?.wipe(),
            .dropped => try testing.expect(cache.dropKind(.quic, host)),
            .evicted => for ([_][]const u8{ "a", "b" }) |k| {
                _ = cache.reserveKind(.quic, k).?;
            },
        }
        for (conns[@intFromBool(how == .resumed)..]) |*x| {
            const seen = try x.finish();
            try testing.expect(x.c.didResume() and x.info.did_resume);
            try testing.expectEqual(@as(usize, 0), seen.tickets);
        }
        try testing.expectEqual(how == .resumed or how == .replaced, cache.findKind(.quic, host) != null);
        if (how != .resumed) continue;
        // The first one's tickets are good still.
        try conns[0].start(w, setup, &cache, 319, 16 * 1024);
        _ = try conns[0].finish();
        try testing.expect(conns[0].c.didResume());
    }
    // A view too small for the kept chain is refused only when it is needed.
    storage = primed;
    const entry = cache.findKind(.quic, host).?.*;
    try conns[0].start(w, setup, &cache, 350, need - 1);
    try testing.expectError(error.ConnectionInfoTooSmall, conns[0].finish());
    storage[0] = entry;
    storage[1] = .{};
    try conns[0].start(w, .{ .suites = &.{.aes_128_gcm_sha256} }, &cache, 351, need); // no tickets: declined
    _ = try conns[0].finish();
    try testing.expect(!conns[0].c.didResume());
}

/// A TCP `Client` and `p`'s server, in one thread: what the client reads is
/// made when it asks.
pub const TcpPair = struct {
    p: *Peer,
    reader: std.Io.Reader,
    writer: std.Io.Writer,
    in_buf: [Client.min_buffer_len]u8,
    out_buf: [Client.min_buffer_len]u8,
    rb: [Client.min_buffer_len]u8,
    wb: [Client.min_buffer_len]u8,
    wire: [64 * 1024]u8,
    wire_start: usize,
    wire_end: usize,
    entropy: [Client.Options.entropy_len]u8,
    info_buf: [16 * 1024]u8,
    info: Client.ConnectionInfo,
    client: Client,
    /// Runs when the hello is out and nothing of the server's is there.
    before_answer: ?*const fn (*TcpPair) anyerror!void,
    other: ?*TcpPair,
    /// Null: the world's bundle.
    ca: ?@FieldType(Client.Options, "ca"),
    verify_connection: ?Client.VerifyConnection,

    pub fn create(w: *World, setup: ServerSetup, seed: u64) !*TcpPair {
        const t = try w.gpa.create(TcpPair);
        errdefer w.gpa.destroy(t);
        t.p = try .create(w, setup);
        t.p.server.deinit();
        t.p.cfg.quic = null;
        t.p.server = .init(&t.p.cfg, &t.p.joiner, &t.p.out);
        t.reader = .{ .vtable = &.{ .stream = stream }, .buffer = &t.in_buf, .seek = 0, .end = 0 };
        t.writer = .{ .vtable = &.{ .drain = drain }, .buffer = &t.out_buf };
        t.wire_start = 0;
        t.wire_end = 0;
        t.entropy = entropyOf(seed);
        t.info = .init(&t.info_buf);
        t.before_answer = null;
        t.other = null;
        t.ca = null;
        t.verify_connection = null;
        return t;
    }

    pub fn destroy(t: *TcpPair) void {
        const gpa = t.p.w.gpa;
        t.p.destroy();
        gpa.destroy(t);
    }

    pub fn connect(t: *TcpPair, cache: *session.SessionCache) !void {
        const w = t.p.w;
        try Client.initInto(&t.client, &t.reader, &t.writer, .{
            .host = .{ .explicit = host },
            .ca = t.ca orelse .{ .bundle = .{ .gpa = w.gpa, .io = testing.io, .lock = &w.lock, .bundle = &w.bundle } },
            .read_buffer = &t.rb,
            .write_buffer = &t.wb,
            .entropy = &t.entropy,
            .realtime_now = at(0),
            .session_cache = cache,
            .connection_info = &t.info,
            .verify_connection = t.verify_connection,
        });
        const chain = t.p.ck.chain;
        try testing.expectEqual(chain.len, t.info.peerCertificates().len);
        for (chain, t.info.peerCertificates()) |want, got| try testing.expectEqualSlices(u8, want, got);
        try testing.expectEqual(@as(usize, if (t.ca == null) 3 else 0), t.info.verifiedChain().len);
        // One octet of data brings the tickets before it.
        try t.client.writer.flush();
        try t.pump();
        try testing.expectEqual(@as(usize, 1), try t.p.server.write("x"));
        try testing.expectEqualStrings("x", try t.client.reader.take(1));
    }

    fn pump(t: *TcpPair) !void {
        while (true) {
            const r = try t.p.server.feed(t.wire[t.wire_start..t.wire_end]);
            t.wire_start += r.consumed;
            if (r.event == .need_more) return;
        }
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const t: *TcpPair = @fieldParentPtr("reader", r);
        if (t.before_answer) |f| {
            t.before_answer = null;
            f(t) catch |e| {
                std.debug.print("the other connection: {t}\n", .{e});
                return error.ReadFailed;
            };
        }
        if (t.p.server.pendingOutput().len == 0) t.pump() catch return error.ReadFailed;
        const out = limit.sliceConst(t.p.server.pendingOutput());
        if (out.len == 0) return error.EndOfStream;
        const n = try w.write(out);
        t.p.server.discardOutput(n);
        return n;
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const t: *TcpPair = @fieldParentPtr("writer", w);
        t.append(w.buffered());
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            t.append(d);
            n += d.len;
        }
        for (0..splat) |_| t.append(data[data.len - 1]);
        return n + splat * data[data.len - 1].len;
    }

    fn append(t: *TcpPair, bytes: []const u8) void {
        @memcpy(t.wire[t.wire_end..][0..bytes.len], bytes);
        t.wire_end += bytes.len;
    }
};

test "TLS 1.3 over TCP: connections resuming one ticket at once, with a session view -- none fails, and the winner's session stays" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const setup: ServerSetup = .{ .suites = &.{.aes_128_gcm_sha256}, .tickets = true };
    var storage: [2]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    const S = struct {
        var shared_cache: *session.SessionCache = undefined;
        fn otherConnects(t: *TcpPair) anyerror!void {
            try t.other.?.connect(shared_cache);
        }
        fn otherEmpties(_: *TcpPair) anyerror!void {
            shared_cache.reserve(host).?.wipe();
        }
        fn dropped(_: *TcpPair) anyerror!void {
            _ = shared_cache.drop(host);
        }
    };
    S.shared_cache = &cache;
    {
        const t: *TcpPair = try .create(w, setup, 330);
        defer t.destroy();
        try t.connect(&cache);
        try testing.expect(!t.info.did_resume);
        try testing.expect(cache.find(host).?.usable);
    }
    const primed = storage;
    for ([_]*const fn (*TcpPair) anyerror!void{ S.otherConnects, S.otherEmpties, S.dropped }, 0..) |f, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        storage = primed;
        const a: *TcpPair = try .create(w, setup, 331 + 2 * i);
        defer a.destroy();
        const b: *TcpPair = try .create(w, setup, 332 + 2 * i);
        defer b.destroy();
        a.other = b;
        a.before_answer = f;
        try a.connect(&cache);
        try testing.expect(a.info.did_resume);
        if (i != 0) continue;
        try testing.expect(b.info.did_resume);
        try testing.expectEqual(b.client.session_generation, cache.find(host).?.generation);
        try testing.expect(b.client.session_entry != null and a.client.session_entry == null);
        // The entry is the other connection's, with its chain and tickets:
        // a third connection resumes.
        const c: *TcpPair = try .create(w, setup, 339);
        defer c.destroy();
        try c.connect(&cache);
        try testing.expect(c.info.did_resume);
    }
}

// ── a server that gets it wrong ─────────────────────────────────────────────

/// A genuine server flight for a client with fixed entropy, as messages to
/// change. Static buffers: one at a time.
pub const Genuine = struct {
    w: *World,
    entropy: [Client.Options.entropy_len]u8,
    opts: quic.Options,
    hello_buf: [hello.max_len]u8,
    client_hello: []u8,
    sh_buf: [2048]u8,
    /// ServerHello.
    sh: []u8,
    hs_buf: [16 * 1024]u8,
    /// EncryptedExtensions to Finished.
    hs: []u8,
    client_finished: [52]u8,
    /// The two NewSessionTickets, if the server gives any.
    nst_buf: [4096]u8,
    nst: []u8,
    /// `client`'s, while `opts` stay as they are.
    base: QuicClient,
    base_ready: bool,

    pub fn make(g: *Genuine, w: *World, setup: ServerSetup, seed: u64) !void {
        g.w = w;
        g.entropy = entropyOf(seed);
        g.opts = w.options(&g.entropy);
        try g.record(setup);
    }

    /// Again with `opts` changed.
    pub fn record(g: *Genuine, setup: ServerSetup) !void {
        g.base_ready = false;
        const p: *Peer = try .create(g.w, setup);
        defer p.destroy();
        var c: QuicClient = undefined;
        try c.initInto(&g.opts, buffers(&g.opts));
        defer c.deinit();
        const ch = c.output().?.data;
        @memcpy(g.hello_buf[0..ch.len], ch);
        g.client_hello = g.hello_buf[0..ch.len];
        _ = try p.server.quicFeed(.initial, ch);
        c.discardOutput(ch.len);
        const a = p.server.quicOutput().?;
        @memcpy(g.sh_buf[0..a.data.len], a.data);
        g.sh = g.sh_buf[0..a.data.len];
        _ = try c.feed(.initial, a.data);
        p.server.discardOutput(a.data.len);
        g.hs = g.hs_buf[0..0];
        while (p.server.quicOutput()) |b| {
            if (b.level != .handshake) return error.NotAFullFlight;
            @memcpy(g.hs_buf[g.hs.len..][0..b.data.len], b.data);
            g.hs = g.hs_buf[0 .. g.hs.len + b.data.len];
            _ = try c.feed(.handshake, b.data);
            p.server.discardOutput(b.data.len);
        }
        const f = c.output().?.data;
        @memcpy(g.client_finished[0..@min(f.len, 52)], f[0..@min(f.len, 52)]);
        _ = try p.server.quicFeed(.handshake, f);
        g.nst = g.nst_buf[0..0];
        while (p.server.quicOutput()) |b| {
            @memcpy(g.nst_buf[g.nst.len..][0..b.data.len], b.data);
            g.nst = g.nst_buf[0 .. g.nst.len + b.data.len];
            p.server.discardOutput(b.data.len);
        }
    }

    /// The client this flight is for, its hello sent. Made once and copied:
    /// the key shares are what a debug build spends its time on.
    pub fn client(g: *Genuine, c: *QuicClient) !void {
        if (g.base_ready) {
            c.* = g.base;
            @memcpy(out_static[0..g.client_hello.len], g.client_hello);
            return;
        }
        try c.initInto(&g.opts, buffers(&g.opts));
        try testing.expectEqualSlices(u8, g.client_hello, c.output().?.data);
        c.discardOutput(g.client_hello.len);
        g.base = c.*;
        g.base_ready = true;
    }

    /// The same, connected.
    pub fn connected(g: *Genuine, c: *QuicClient) !void {
        try g.client(c);
        _ = try c.feed(.initial, g.sh);
        const r = try c.feed(.handshake, g.hs);
        try testing.expect(r.handshake_done);
        c.discardOutput(9999);
    }

    /// The `n`th message of the handshake flight.
    fn message(g: *Genuine, n: usize) []u8 {
        var rest = g.hs;
        for (0..n) |_| rest = rest[4 + @as(usize, mem.readInt(u24, rest[1..4], .big)) ..];
        return rest[0 .. 4 + @as(usize, mem.readInt(u24, rest[1..4], .big))];
    }
};

fn expectFailure(c: *QuicClient, level: quic.Level, data: []const u8, err: quic.Error, code: u64) !void {
    testing.expectError(err, c.feed(level, data)) catch |e| {
        std.debug.print("wanted {t}, code {x}\n", .{ err, code });
        return e;
    };
    try testing.expectEqual(@as(?u64, code), c.errorCode());
    if (code >= 0x100) try testing.expectEqual(code - 0x100, @backingInt(c.alert().?));
    // It stays failed: the same error, nothing to send, no secret.
    try testing.expectError(err, c.feed(.handshake, "\x14"));
    try testing.expectError(err, c.feed(.initial, ""));
    try testing.expect(c.output() == null);
    try expectWiped(c);
    var km: [8]u8 = undefined;
    try testing.expectError(error.ExporterUnavailable, c.exportKeyingMaterial("x", null, &km));
}

fn ext(comptime t: u16, comptime data: []const u8) []const u8 {
    return &[_]u8{ t >> 8, t & 255, data.len >> 8, data.len & 255 } ++ data;
}

/// A handshake message of `parts` in a static buffer.
fn msgOf(t: u8, parts: []const []const u8) []const u8 {
    const S = struct {
        var buf: [70000]u8 = undefined;
    };
    var n: usize = 4;
    for (parts) |p| {
        @memcpy(S.buf[n..][0..p.len], p);
        n += p.len;
    }
    S.buf[0] = t;
    mem.writeInt(u24, S.buf[1..4], @intCast(n - 4), .big);
    return S.buf[0..n];
}

fn len16(n: usize) [2]u8 {
    return .{ @intCast(n >> 8), @intCast(n & 255) };
}

test "quic: levels -- wrong ones, 0-RTT, and octets of a level the handshake left" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{}, 200);
    var c: QuicClient = undefined;
    // Before the hello was sent.
    try c.initInto(&g.opts, buffers(&g.opts));
    c.discardOutput(g.client_hello.len - 1);
    try expectFailure(&c, .initial, g.sh, error.TlsUnexpectedMessage, 0x10a);
    // Empty data at any level is nothing.
    try g.client(&c);
    for ([_]quic.Level{ .initial, .early, .handshake, .application }) |l| try testing.expectEqual(quic.Result{}, try c.feed(l, ""));
    for ([_]quic.Level{ .early, .handshake, .application }) |l| {
        try g.client(&c);
        try expectFailure(&c, l, g.sh, error.TlsUnexpectedMessage, 0x10a);
    }
    // More after the ServerHello, in the same call and in the next.
    var joined: [2048]u8 = undefined;
    @memcpy(joined[0..g.sh.len], g.sh);
    joined[g.sh.len] = 8;
    try g.client(&c);
    try expectFailure(&c, .initial, joined[0 .. g.sh.len + 1], error.QuicDataAfterKeyChange, 0x0a);
    try g.client(&c);
    _ = try c.feed(.initial, g.sh);
    try expectFailure(&c, .initial, "\x08", error.QuicDataAfterKeyChange, 0x0a);
    for ([_]quic.Level{ .early, .application }) |l| {
        try g.client(&c);
        _ = try c.feed(.initial, g.sh);
        try expectFailure(&c, l, g.hs, error.TlsUnexpectedMessage, 0x10a);
    }
    // More after the Finished.
    @memcpy(g.hs_buf[g.hs.len..][0..1], "\x04");
    try g.client(&c);
    _ = try c.feed(.initial, g.sh);
    try expectFailure(&c, .handshake, g.hs_buf[0 .. g.hs.len + 1], error.QuicDataAfterKeyChange, 0x0a);
    for ([_]quic.Level{ .handshake, .initial }) |l| {
        try g.connected(&c);
        try expectFailure(&c, l, "\x04", error.QuicDataAfterKeyChange, 0x0a);
    }
    try g.connected(&c);
    try expectFailure(&c, .early, "\x04", error.TlsUnexpectedMessage, 0x10a);
}

test "quic: message types -- each out of its place, KeyUpdate, EndOfEarlyData, a post-handshake CertificateRequest" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{}, 201);
    const cert = 4 + g.message(0).len - 4;
    const cv = cert + g.message(1).len;
    const fin = cv + g.message(2).len;
    // The flight's first octets that are read, then every type.
    const places = [_]struct { hs: usize, ok: []const u8 }{
        .{ .hs = 0, .ok = &.{8} },
        .{ .hs = cert, .ok = &.{ 11, 13 } },
        .{ .hs = cv, .ok = &.{15} },
        .{ .hs = fin, .ok = &.{20} },
    };
    var c: QuicClient = undefined;
    for (0..256) |t| {
        const b = [1]u8{@intCast(t)};
        // ChangeCipherSpec is no handshake message; its octet 1 is a type.
        try g.client(&c);
        if (t == 2) try testing.expectEqual(quic.Result{}, try c.feed(.initial, &b)) else try expectFailure(&c, .initial, &b, error.TlsUnexpectedMessage, 0x10a);
        // The rest at the places where the message types matter.
        if (t > 30 and t < 250) continue;
        for (places) |pl| {
            try g.client(&c);
            _ = try c.feed(.initial, g.sh);
            _ = try c.feed(.handshake, g.hs[0..pl.hs]);
            if (mem.findScalar(u8, pl.ok, b[0]) != null) _ = try c.feed(.handshake, &b) else try expectFailure(&c, .handshake, &b, error.TlsUnexpectedMessage, 0x10a);
        }
        try g.connected(&c);
        switch (t) {
            4 => _ = try c.feed(.application, &b),
            13 => try expectFailure(&c, .application, &b, error.QuicPostHandshakeAuth, 0x0a),
            else => try expectFailure(&c, .application, &b, error.TlsUnexpectedMessage, 0x10a),
        }
    }
    // After a CertificateRequest only a Certificate.
    try g.record(.{ .client_auth = .optional });
    const cr = g.message(0).len + g.message(1).len;
    try g.client(&c);
    _ = try c.feed(.initial, g.sh);
    _ = try c.feed(.handshake, g.hs[0..cr]);
    try expectFailure(&c, .handshake, "\x0d", error.TlsUnexpectedMessage, 0x10a);
}

test "quic: the ServerHello's fields and extensions, each wrong one with its alert" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{}, 202);
    const illegal = error.TlsIllegalParameter;
    // legacy_version, random, session_id, suite, compression
    const head = "\x03\x03" ++ comptime &@as([32]u8, @splat('r'));
    const std_head = head ++ "\x00\x13\x01\x00";
    const vers = comptime ext(43, "\x03\x04");
    const p384_id = "\x00\x18";
    const share = comptime ext(51, p384_id ++ "\x00\x61\x04" ++ &@as([96]u8, @splat(9))); // no point of the curve
    const Case = struct { head: []const u8 = std_head, exts: []const []const u8, err: quic.Error, code: u64, raw_exts: bool = false };
    const cases = [_]Case{
        .{ .exts = &.{ share, vers, vers }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{share}, .err = error.TlsProtocolVersion, .code = 0x146 },
        .{ .exts = &.{}, .raw_exts = true, .err = error.TlsProtocolVersion, .code = 0x146 }, // a TLS 1.2 hello may end here
        .{ .exts = &.{ share, comptime ext(43, "\x03\x03") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ share, comptime ext(43, "\x03") }, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .exts = &.{ share, comptime ext(43, "\x03\x04\x00") }, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .exts = &.{vers}, .err = error.TlsMissingExtension, .code = 0x16d },
        .{ .head = "\x03\x04" ++ head[2..] ++ "\x00\x13\x01\x00", .exts = &.{ share, vers }, .err = illegal, .code = 0x12f },
        .{ .head = head ++ "\x01x\x13\x01\x00", .exts = &.{ share, vers }, .err = illegal, .code = 0x12f },
        .{ .head = head ++ "\x00\x13\x04\x00", .exts = &.{ share, vers }, .err = illegal, .code = 0x12f },
        .{ .head = head ++ "\x00\xc0\x2f\x00", .exts = &.{ share, vers }, .err = illegal, .code = 0x12f },
        .{ .head = head ++ "\x00\x13\x01\x01", .exts = &.{ share, vers }, .err = illegal, .code = 0x12f },
        .{ .head = head[0..33], .exts = &.{}, .raw_exts = true, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .head = head ++ "\x20", .exts = &.{}, .raw_exts = true, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .head = std_head ++ "\x00", .exts = &.{}, .raw_exts = true, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .head = std_head ++ "\x00\x02\x00\x2b", .exts = &.{}, .raw_exts = true, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .head = std_head ++ "\x00\x00\x00", .exts = &.{}, .raw_exts = true, .err = error.TlsDecodeError, .code = 0x132 },
        // A group with no share, one never offered, an unusable share.
        .{ .exts = &.{ vers, comptime ext(51, "\x00\x17\x00\x01\x04") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ vers, comptime ext(51, "\x00\x1e\x00\x01\x04") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ vers, comptime ext(51, p384_id ++ "\x00\x01\x04") }, .err = error.TlsDecryptFailure, .code = 0x12f },
        .{ .exts = &.{ vers, comptime ext(51, "\x11\xec\x00\x01\x04") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ vers, share }, .err = error.TlsDecryptFailure, .code = 0x12f },
        .{ .exts = &.{ vers, comptime ext(51, p384_id ++ "\x00\x02\x04") }, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .exts = &.{ vers, comptime ext(51, p384_id ++ "\x00\x01\x04\x04") }, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .exts = &.{ vers, comptime ext(51, p384_id ++ "\x00") }, .err = error.TlsDecodeError, .code = 0x132 },
        // Nothing was offered to answer.
        .{ .exts = &.{ share, vers, comptime ext(41, "\x00\x00") }, .err = error.TlsUnsupportedExtension, .code = 0x16e },
        .{ .exts = &.{ share, vers, comptime ext(0xfe0d, "12345678") }, .err = error.TlsUnsupportedExtension, .code = 0x16e },
        .{ .exts = &.{ share, vers, comptime ext(0x1234, "") }, .err = error.TlsUnsupportedExtension, .code = 0x16e },
        // Known, but not in a ServerHello.
        .{ .exts = &.{ share, vers, comptime ext(44, "\x00\x01c") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ share, vers, comptime ext(57, "") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ share, vers, comptime ext(16, "\x00\x03\x02h3") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ share, vers, comptime ext(42, "") }, .err = illegal, .code = 0x12f },
    };
    var c: QuicClient = undefined;
    for (cases, 0..) |case, i| {
        var block: [512]u8 = undefined;
        var n: usize = 2;
        for (case.exts) |x| {
            @memcpy(block[n..][0..x.len], x);
            n += x.len;
        }
        mem.writeInt(u16, block[0..2], @intCast(n - 2), .big);
        try g.client(&c);
        expectFailure(&c, .initial, msgOf(2, &.{ case.head, if (case.raw_exts) "" else block[0..n] }), case.err, case.code) catch |e| {
            std.debug.print("case {d}\n", .{i});
            return e;
        };
    }
    // The genuine one, to show the client accepts what is right.
    try g.client(&c);
    _ = try c.feed(.initial, g.sh);
    // An all-zero shared secret (RFC 8446 §7.4.2).
    g.opts.key_share_groups = &.{.x25519};
    try c.initInto(&g.opts, buffers(&g.opts));
    c.discardOutput(9999);
    const zero_point = comptime vers ++ ext(51, "\x00\x1d\x00\x20" ++ &@as([32]u8, @splat(0)));
    try expectFailure(&c, .initial, msgOf(2, &.{ std_head, &len16(zero_point.len), zero_point }), error.TlsDecryptFailure, 0x12f);
}

test "quic: a HelloRetryRequest that asks for nothing new, for something never offered, or comes twice" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{ .suites = &.{.aes_128_gcm_sha256} }, 203); // the suite of `head`, whatever the client prefers here
    const illegal = error.TlsIllegalParameter;
    const head = "\x03\x03" ++ tls.hello_retry_request_sequence ++ "\x00\x13\x01\x00";
    const vers = comptime ext(43, "\x03\x04");
    const cookie = comptime ext(44, "\x00\x04cook");
    const x25519 = comptime ext(51, "\x00\x1d");
    const Case = struct { exts: []const []const u8, err: ?quic.Error = null, code: u64 = 0 };
    const long_cookie = comptime ext(44, &len16(hello.max_cookie_len + 1) ++ &@as([hello.max_cookie_len + 1]u8, @splat(1)));
    var c: QuicClient = undefined;
    for ([_]Case{
        .{ .exts = &.{vers}, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ vers, comptime ext(51, "\x00\x18") }, .err = illegal, .code = 0x12f }, // had a share
        .{ .exts = &.{ vers, comptime ext(51, "\x11\xec"), cookie }, .err = illegal, .code = 0x12f }, // so had the hybrid
        .{ .exts = &.{ vers, comptime ext(51, "\x00\x1e") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ vers, comptime ext(51, "\x00\x1d\x00") }, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .exts = &.{ vers, comptime ext(44, "\x00\x00") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ vers, comptime ext(44, "\x00\x05cook") }, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .exts = &.{ vers, long_cookie }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ vers, x25519, comptime ext(41, "\x00\x00") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ vers, x25519, comptime ext(0xfe0d, "12345678") }, .err = error.TlsUnsupportedExtension, .code = 0x16e },
        .{ .exts = &.{x25519}, .err = error.TlsProtocolVersion, .code = 0x146 },
        .{ .exts = &.{ vers, x25519 } },
        .{ .exts = &.{ vers, cookie } },
        .{ .exts = &.{ vers, x25519, cookie } },
    }, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var block: [hello.max_cookie_len + 64]u8 = undefined;
        var n: usize = 2;
        for (case.exts) |x| {
            @memcpy(block[n..][0..x.len], x);
            n += x.len;
        }
        mem.writeInt(u16, block[0..2], @intCast(n - 2), .big);
        const hrr = msgOf(2, &.{ head, block[0..n] });
        try g.client(&c);
        if (case.err) |err| {
            try expectFailure(&c, .initial, hrr, err, case.code);
            continue;
        }
        try testing.expectEqual(quic.Result{}, try c.feed(.initial, hrr));
        try testing.expect(c.secret(.read, .handshake) == null);
        const again = c.output().?;
        try testing.expectEqual(quic.Level.initial, again.level);
        // RFC 8446 §4.1.2: the same hello but for the share and the cookie.
        try testing.expectEqualSlices(u8, g.client_hello[6..38], again.data[6..38]);
        const share = ech.findExt(again.data, 51).?;
        if (i != 12) {
            try testing.expectEqualSlices(u8, "\x00\x24\x00\x1d\x00\x20", share[0..6]);
        } else try testing.expectEqualSlices(u8, ech.findExt(g.client_hello, 51).?, share);
        if (i != 11) try testing.expectEqualSlices(u8, "\x00\x04cook", ech.findExt(again.data, 44).?) else try testing.expect(ech.findExt(again.data, 44) == null);
        // message_hash(ClientHello1), HelloRetryRequest, ClientHello2.
        const Sha256 = std.crypto.hash.sha2.Sha256;
        var h1: [32]u8 = undefined;
        Sha256.hash(g.client_hello, &h1, .{});
        var t: Sha256 = .init(.{});
        t.update("\xfe\x00\x00\x20" ++ h1);
        t.update(hrr);
        t.update(again.data);
        try testing.expectEqualSlices(u8, &t.finalResult(), &c.transcript.sha256.peek());
        // The second hello has to go out first.
        var early = c;
        try expectFailure(&early, .initial, g.sh, error.TlsUnexpectedMessage, 0x10a);
        c.discardOutput(again.data.len);
        // Another HelloRetryRequest; a ServerHello with another suite; one
        // with a group that was not asked for.
        var twice = c;
        try expectFailure(&twice, .initial, hrr, error.TlsUnexpectedMessage, 0x10a);
        var other = c;
        var sh: [2048]u8 = undefined;
        @memcpy(sh[0..g.sh.len], g.sh);
        sh[4 + 2 + 32 + 1 + 1] = 2;
        try expectFailure(&other, .initial, sh[0..g.sh.len], illegal, 0x12f);
        if (i != 12) try expectFailure(&c, .initial, g.sh, illegal, 0x12f) else {
            _ = try c.feed(.initial, g.sh); // the first share's group still stands
            try testing.expect(c.secret(.read, .handshake) != null);
        }
    }
}

test "quic: EncryptedExtensions -- parameters missing or doubled, no ALPN, answers to nothing, each with its alert" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{}, 204);
    const illegal = error.TlsIllegalParameter;
    const alpn = comptime ext(16, "\x00\x03\x02h3");
    const tp = comptime ext(57, "parameters");
    const Case = struct { exts: []const []const u8, err: ?quic.Error = null, code: u64 = 0, params: []const u8 = "parameters" };
    var c: QuicClient = undefined;
    for ([_]Case{
        .{ .exts = &.{alpn}, .err = error.TlsMissingExtension, .code = 0x16d },
        .{ .exts = &.{tp}, .err = error.TlsNoApplicationProtocol, .code = 0x178 },
        .{ .exts = &.{}, .err = error.TlsNoApplicationProtocol, .code = 0x178 },
        .{ .exts = &.{ tp, alpn, tp }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ alpn, alpn, tp }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ tp, comptime ext(16, "\x00\x03\x02h2") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ tp, comptime ext(16, "\x00\x06\x02h3\x02h3") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ tp, comptime ext(16, "\x00\x03\x03h3") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ tp, alpn, comptime ext(42, "") }, .err = error.TlsUnsupportedExtension, .code = 0x16e },
        .{ .exts = &.{ tp, alpn, comptime ext(0xfe0d, "") }, .err = error.TlsUnsupportedExtension, .code = 0x16e },
        .{ .exts = &.{ tp, alpn, comptime ext(0x7777, "") }, .err = error.TlsUnsupportedExtension, .code = 0x16e },
        .{ .exts = &.{ tp, alpn, comptime ext(43, "\x03\x04") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ tp, alpn, comptime ext(51, "\x00\x1d") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ tp, alpn, comptime ext(41, "\x00\x00") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ tp, alpn, comptime ext(13, "\x00\x00") }, .err = illegal, .code = 0x12f },
        .{ .exts = &.{ tp, alpn, comptime ext(0, "x") }, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .exts = &.{ tp, alpn, comptime ext(0, ""), comptime ext(10, "\x00\x02\x00\x1d") } },
        .{ .exts = &.{ comptime ext(57, ""), alpn }, .params = "" },
    }, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var block: [512]u8 = undefined;
        var n: usize = 2;
        for (case.exts) |x| {
            @memcpy(block[n..][0..x.len], x);
            n += x.len;
        }
        mem.writeInt(u16, block[0..2], @intCast(n - 2), .big);
        const ee = msgOf(8, &.{block[0..n]});
        try g.client(&c);
        _ = try c.feed(.initial, g.sh);
        if (case.err) |err| try expectFailure(&c, .handshake, ee, err, case.code) else {
            const r = try c.feed(.handshake, ee);
            try testing.expectEqualStrings(case.params, r.transport_parameters.?);
            try testing.expect(r.early_data == null);
        }
    }
    // Lengths that are not the block's.
    for ([_][]const u8{ "", "\x00", "\x00\x01", "\x00\x01\x00", "\x00\x00\x00", "\x00\x04\x00\x39\x00\x01" }) |body| {
        try g.client(&c);
        _ = try c.feed(.initial, g.sh);
        try expectFailure(&c, .handshake, msgOf(8, &.{body}), error.TlsDecodeError, 0x132);
    }
    // No name was sent to an address, so none can be acknowledged.
    g.opts.host = .no_verification;
    try g.record(.{});
    try g.client(&c);
    _ = try c.feed(.initial, g.sh);
    const named = msgOf(8, &.{ &len16(tp.len + alpn.len + 4), tp, alpn, comptime ext(0, "") });
    try expectFailure(&c, .handshake, named, error.TlsUnsupportedExtension, 0x16e);
}

test "quic: CertificateRequest, Certificate, CertificateVerify and Finished that do not check" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{}, 205);
    var c: QuicClient = undefined;
    const ee = g.message(0);
    const cert = g.message(1);
    const cv = g.message(2);
    const fin = g.message(3);
    // Up to and without message `n`.
    const upTo = struct {
        fn f(gg: *Genuine, cl: *QuicClient, n: usize) !void {
            try gg.client(cl);
            _ = try cl.feed(.initial, gg.sh);
            for (0..n) |i| _ = try cl.feed(.handshake, gg.message(i));
        }
    }.f;
    const request = "\x00\x08\x00\x0d\x00\x04\x00\x02\x04\x03";
    // A context, which only a post-handshake request has; a tail.
    try upTo(&g, &c, 1);
    try expectFailure(&c, .handshake, msgOf(13, &.{ "\x01c", request }), error.TlsIllegalParameter, 0x12f);
    try upTo(&g, &c, 1);
    try expectFailure(&c, .handshake, msgOf(13, &.{ "\x00", request, "\x00" }), error.TlsDecodeError, 0x132);
    try upTo(&g, &c, 1);
    _ = try c.feed(.handshake, msgOf(13, &.{ "\x00", request }));
    // An empty certificate list (RFC 8446 §4.4.2.4); a tail; a damaged one.
    try upTo(&g, &c, 1);
    try expectFailure(&c, .handshake, msgOf(11, &.{"\x00\x00\x00\x00"}), error.TlsDecodeError, 0x132);
    try upTo(&g, &c, 1);
    try expectFailure(&c, .handshake, msgOf(11, &.{ cert[4..], "\x00" }), error.TlsDecodeError, 0x132);
    // The signature: wrong, of a scheme not offered, with a tail, truncated.
    var bad: [2048]u8 = undefined;
    @memcpy(bad[0..cv.len], cv);
    bad[cv.len - 1] ^= 1;
    try upTo(&g, &c, 2);
    try expectFailure(&c, .handshake, bad[0..cv.len], error.TlsDecryptError, 0x133);
    @memcpy(bad[0..cv.len], cv);
    bad[4] = 2; // ecdsa_sha1
    bad[5] = 3;
    try upTo(&g, &c, 2);
    try expectFailure(&c, .handshake, bad[0..cv.len], error.TlsBadSignatureScheme, 0x12f);
    try upTo(&g, &c, 2);
    try expectFailure(&c, .handshake, msgOf(15, &.{ cv[4..], "\x00" }), error.TlsDecodeError, 0x132);
    try upTo(&g, &c, 2);
    try expectFailure(&c, .handshake, msgOf(15, &.{cv[4..7]}), error.TlsDecodeError, 0x132);
    // The Finished: each octet counts, and its length.
    for (4..fin.len) |i| {
        @memcpy(bad[0..fin.len], fin);
        bad[i] ^= 0x80;
        try upTo(&g, &c, 3);
        try expectFailure(&c, .handshake, bad[0..fin.len], error.TlsDecryptError, 0x133);
    }
    try upTo(&g, &c, 3);
    try expectFailure(&c, .handshake, msgOf(20, &.{fin[4 .. fin.len - 1]}), error.TlsDecodeError, 0x132);
    try upTo(&g, &c, 3);
    try expectFailure(&c, .handshake, msgOf(20, &.{ fin[4..], "\x00" }), error.TlsDecodeError, 0x132);
    // A change anywhere before the signature shows in it.
    @memcpy(bad[0..ee.len], ee);
    bad[mem.find(u8, bad[0..ee.len], "server parameters").?] ^= 1;
    try g.client(&c);
    _ = try c.feed(.initial, g.sh);
    _ = try c.feed(.handshake, bad[0..ee.len]);
    _ = try c.feed(.handshake, cert);
    try expectFailure(&c, .handshake, cv, error.TlsDecryptError, 0x133);
}

test "quic: a known extension in a message it does not belong to -- CertificateRequest, a certificate's entry, a ticket; unknown ones ignored but in the entry" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{ .tickets = true }, 209);
    const sigs = comptime ext(13, "\x00\x02\x04\x03");
    const chain = w.chain.certifiedKey().chain;
    const Where = enum { request, leaf, issuer, ticket };
    var c: QuicClient = undefined;
    // `belongs`: the messages RFC 8446 §4.2 lists it for. Outside them, null
    // is an extension this client has no use for: ignored.
    for ([_]struct { e: []const u8, belongs: []const Where = &.{}, known: bool = true }{
        .{ .e = comptime ext(57, server_tp) },
        .{ .e = comptime ext(0, "") },
        .{ .e = comptime ext(5, "\x01\x00\x00\x01\x30"), .belongs = &.{ .request, .leaf, .issuer } },
        .{ .e = comptime ext(10, "\x00\x02\x00\x1d") },
        .{ .e = comptime ext(13, "\x00\x02\x04\x03"), .belongs = &.{.request} },
        .{ .e = comptime ext(16, "\x00\x03\x02h3") },
        .{ .e = comptime ext(18, "\x00\x03\x00\x01s"), .belongs = &.{ .request, .leaf, .issuer } },
        .{ .e = comptime ext(41, "\x00\x00") },
        .{ .e = comptime ext(42, "\xff\xff\xff\xff"), .belongs = &.{.ticket} },
        .{ .e = comptime ext(43, "\x03\x04") },
        .{ .e = comptime ext(44, "\x00\x01c") },
        .{ .e = comptime ext(45, "\x01\x01") },
        .{ .e = comptime ext(51, "\x00\x1d") },
        .{ .e = comptime ext(0xfe0d, "\x00\x00") },
        .{ .e = comptime ext(47, "\x00\x04\x00\x02\x30\x00"), .belongs = &.{.request} },
        .{ .e = comptime ext(48, "\x00\x00"), .known = false },
        .{ .e = comptime ext(0x7a7a, "abc"), .known = false },
    }) |x| for (std.enums.values(Where)) |where| {
        errdefer std.debug.print("extension {x} in {t}\n", .{ x.e[0..2], where });
        var level: quic.Level = .handshake;
        const m = switch (where) {
            .request => if (mem.eql(u8, x.e[0..2], "\x00\x0d")) msgOf(13, &.{ "\x00", &len16(sigs.len), sigs }) else msgOf(13, &.{ "\x00", &len16(sigs.len + x.e.len), sigs, x.e }),
            .leaf, .issuer => blk: {
                const e0 = if (where == .leaf) x.e else "";
                const e1 = if (where == .leaf) "" else x.e;
                break :blk msgOf(11, &.{
                    "\x00\x00",
                    &len16(2 * (3 + 2) + chain[0].len + chain[1].len + x.e.len),
                    "\x00",
                    &len16(chain[0].len),
                    chain[0],
                    &len16(e0.len),
                    e0,
                    "\x00",
                    &len16(chain[1].len),
                    chain[1],
                    &len16(e1.len),
                    e1,
                });
            },
            .ticket => msgOf(4, &.{ "\x00\x00\x0e\x10\x01\x02\x03\x04\x02no\x00\x06ticket", &len16(x.e.len), x.e }),
        };
        if (where == .ticket) {
            level = .application;
            try g.connected(&c);
        } else {
            try g.client(&c);
            _ = try c.feed(.initial, g.sh);
            _ = try c.feed(.handshake, g.message(0));
        }
        if (!x.known and (where == .leaf or where == .issuer)) {
            // An entry's extensions answer the hello's (RFC 8446 §4.4.2).
            try expectFailure(&c, level, m, error.TlsUnsupportedExtension, 0x16e);
        } else if (!x.known or mem.findScalar(Where, x.belongs, where) != null) {
            try testing.expectEqual(quic.Result{}, try c.feed(level, m));
        } else try expectFailure(&c, level, m, error.TlsIllegalParameter, 0x12f);
    };
    // Extensions of an entry that end in the middle of one.
    try g.client(&c);
    _ = try c.feed(.initial, g.sh);
    _ = try c.feed(.handshake, g.message(0));
    try expectFailure(&c, .handshake, msgOf(11, &.{ "\x00\x00", &len16(2 * (3 + 2) + chain[0].len + chain[1].len + 3), "\x00", &len16(chain[0].len), chain[0], "\x00\x03\x7a\x7a\x00", "\x00", &len16(chain[1].len), chain[1], "\x00\x00" }), error.TlsDecodeError, 0x132);
    // An OCSP response or SCTs nobody asked for.
    for ([_][]const u8{ comptime ext(5, "\x01\x00\x00\x01\x30"), comptime ext(18, "\x00\x03\x00\x01s") }) |x| {
        var opts = g.opts;
        opts.request_ocsp = false;
        opts.request_scts = false;
        g.opts = opts;
        try g.record(.{});
        try g.client(&c);
        _ = try c.feed(.initial, g.sh);
        _ = try c.feed(.handshake, g.message(0));
        try expectFailure(&c, .handshake, msgOf(11, &.{ "\x00\x00", &len16(3 + 2 + chain[0].len + x.len), "\x00", &len16(chain[0].len), chain[0], &len16(x.len), x }), error.TlsUnsupportedExtension, 0x16e);
    }
    // Octets after the list of signature_algorithms.
    try g.client(&c);
    _ = try c.feed(.initial, g.sh);
    _ = try c.feed(.handshake, g.message(0));
    try expectFailure(&c, .handshake, msgOf(13, &.{"\x00\x00\x09\x00\x0d\x00\x05\x00\x02\x04\x03\x00"}), error.TlsDecodeError, 0x132);
    // A request without signature_algorithms (RFC 8446 §9.2).
    for ([_][]const u8{ "\x00\x00\x00", "\x00\x00\x04\x00\x30\x00\x00" }) |body| {
        try g.client(&c);
        _ = try c.feed(.initial, g.sh);
        _ = try c.feed(.handshake, g.message(0));
        try expectFailure(&c, .handshake, msgOf(13, &.{body}), error.TlsMissingExtension, 0x16d);
    }
}

test "quic: a damaged self-signed certificate of every key type is the server's fault, never internal_error" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var der: [4096]u8 = undefined;
    inline for (.{ .p256, .p384, .ed25519, .rsa2048 }, 0..) |cert, i| {
        var g: Genuine = undefined;
        g.w = w;
        g.entropy = entropyOf(210 + i);
        g.opts = w.options(&g.entropy);
        g.opts.host = .no_verification;
        g.opts.server_name = "localhost";
        g.opts.ca = .self_signed;
        try g.record(.{ .cert = cert });
        const m = g.message(1);
        const n: usize = mem.readInt(u24, m[4 + 1 + 3 ..][0..3], .big);
        @memcpy(der[0..m.len], m);
        const leaf = der[4 + 1 + 3 + 3 ..][0..n];
        var before: QuicClient = undefined;
        try g.client(&before);
        _ = try before.feed(.initial, g.sh);
        _ = try before.feed(.handshake, g.message(0));
        const extensions_done = try Snapshot.take(&before);
        defer testing.allocator.destroy(extensions_done);
        var at_octet: usize = 0;
        while (at_octet < n) : (at_octet += if (at_octet + 12 >= n) 1 else 7) {
            errdefer std.debug.print("{t}, octet {d}\n", .{ @as(@FieldType(ServerSetup, "cert"), cert), at_octet });
            leaf[at_octet] ^= 0x41;
            defer leaf[at_octet] ^= 0x41;
            var c: QuicClient = undefined;
            extensions_done.restore(&c);
            // Some octets between the signed part and the signature (the
            // algorithm's parameters) are read by nobody; the last ones are the
            // signature's.
            if (c.feed(.handshake, der[0..m.len])) |_| {} else |_| try testing.expect(c.errorCode().? != 0x150);
            if (at_octet + 12 >= n) try testing.expectEqual(@as(?u64, 0x12a), c.errorCode());
        }
    }
}

test "quic: a HelloRetryRequest's cookie -- an empty one refused beside a group too, the longest taken" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{}, 204);
    const head = "\x03\x03" ++ tls.hello_retry_request_sequence ++ "\x00\x13\x01\x00";
    const both = comptime ext(43, "\x03\x04") ++ ext(51, "\x00\x1d");
    const longest = comptime ext(44, &len16(hello.max_cookie_len) ++ &@as([hello.max_cookie_len]u8, @splat(1)));
    var c: QuicClient = undefined;
    for ([_][]const u8{ comptime ext(44, "\x00\x00"), longest }) |cookie| {
        try g.client(&c);
        const m = msgOf(2, &.{ head, &len16(both.len + cookie.len), both, cookie });
        if (cookie.len < 8) {
            try expectFailure(&c, .initial, m, error.TlsIllegalParameter, 0x12f);
            continue;
        }
        _ = try c.feed(.initial, m);
        try testing.expectEqualSlices(u8, longest[4..], ech.findExt(c.output().?.data, 44).?);
    }
}

test "quic: a CertificateVerify under a scheme that was not offered" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{}, 205);
    var c: QuicClient = undefined;
    try g.client(&c);
    _ = try c.feed(.initial, g.sh);
    // As if the hello had said so: the server's scheme is not Ed25519.
    c.opts.signature_algorithms = &.{.ed25519};
    try expectFailure(&c, .handshake, g.hs, error.TlsBadSignatureScheme, 0x12f);
}

test "quic: the input bound -- a message that does not fit is refused at its header" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{}, 206);
    var c: QuicClient = undefined;
    var o = g.opts;
    var b = buffers(&o);
    b.in = b.in[0..quic.min_input_len];
    // A ServerHello that fills `in`, and one octet more.
    for ([_]usize{ quic.min_input_len, quic.min_input_len + 1 }) |total| {
        try c.initInto(&o, b);
        c.discardOutput(9999);
        var h: [4]u8 = .{ 2, 0, 0, 0 };
        mem.writeInt(u24, h[1..4], @intCast(total - 4), .big);
        if (total == b.in.len) {
            try testing.expectEqual(quic.Result{}, try c.feed(.initial, &h));
        } else try expectFailure(&c, .initial, &h, error.TlsDecodeError, 0x132);
    }
    // The parameters in front take their room.
    try c.initInto(&o, b);
    c.discardOutput(9999);
    _ = try c.feed(.initial, g.sh);
    _ = try c.feed(.handshake, g.message(0));
    var h: [4]u8 = .{ 11, 0, 0, 0 };
    mem.writeInt(u24, h[1..4], @intCast(b.in.len - server_tp.len - 4), .big);
    var d = c;
    try testing.expectEqual(quic.Result{}, try d.feed(.handshake, &h));
    mem.writeInt(u24, h[1..4], @intCast(b.in.len - server_tp.len - 3), .big);
    try expectFailure(&c, .handshake, &h, error.TlsDecodeError, 0x132);
}

test "quic: tickets -- the early data size QUIC allows, lifetimes, damage; checked without a cache too" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    var g: Genuine = undefined;
    try g.make(w, .{ .tickets = true, .early = true }, 207);
    // The server's own: 0-RTT is 0xffffffff.
    try testing.expect(mem.find(u8, g.nst, "\x00\x2a\x00\x04\xff\xff\xff\xff") != null);
    // lifetime, age_add, nonce, ticket, extensions
    const start = "\x00\x00\x0e\x10\x01\x02\x03\x04\x02no";
    const ticket = "\x00\x06ticket";
    const Case = struct { body: []const []const u8, err: ?quic.Error = null, code: u64 = 0, stored: bool = false, early: u32 = 0 };
    const cases = [_]Case{
        .{ .body = &.{ start, ticket, "\x00\x08\x00\x2a\x00\x04\xff\xff\xff\xff" }, .stored = true, .early = 0xffffffff },
        .{ .body = &.{ start, ticket, "\x00\x00" }, .stored = true },
        .{ .body = &.{ start, ticket, "\x00\x07\x7a\x7a\x00\x03abc" }, .stored = true }, // GREASE
        .{ .body = &.{ start, ticket, "\x00\x08\x00\x2a\x00\x04\xff\xff\xff\xfe" }, .err = error.QuicTicketEarlyData, .code = 0x0a },
        .{ .body = &.{ start, ticket, "\x00\x08\x00\x2a\x00\x04\x00\x00\x00\x00" }, .err = error.QuicTicketEarlyData, .code = 0x0a },
        .{ .body = &.{ start, ticket, "\x00\x08\x00\x2a\x00\x04\x00\x00\x40\x00" }, .err = error.QuicTicketEarlyData, .code = 0x0a },
        .{ .body = &.{ start, ticket, "\x00\x07\x00\x2a\x00\x03\xff\xff\xff" }, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .body = &.{ start, ticket, "\x00\x00\x00" }, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .body = &.{ start, ticket }, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .body = &.{start}, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .body = &.{ start, "\x00\x00\x00\x00" }, .err = error.TlsDecodeError, .code = 0x132 }, // an empty ticket
        .{ .body = &.{ "\x00\x00\x00\x00" ++ start[4..], ticket, "\x00\x00" } }, // discard at once
    };
    var c: QuicClient = undefined;
    for ([_]bool{ true, false }) |with_cache| {
        g.opts.session_cache = if (with_cache) &cache else null;
        g.base_ready = false;
        for (cases, 0..) |case, i| {
            errdefer std.debug.print("case {d}\n", .{i});
            _ = cache.dropKind(.quic, host);
            try g.connected(&c);
            const m = msgOf(4, case.body);
            if (case.err) |err| {
                try expectFailure(&c, .application, m, err, case.code);
                continue;
            }
            const r = try c.feed(.application, m);
            try testing.expectEqual(case.stored and with_cache, r.ticket_stored);
            if (!r.ticket_stored) continue;
            const e = cache.findKind(.quic, host).?;
            try testing.expectEqualStrings("ticket", e.ticket());
            try testing.expectEqual(case.early, e.max_early_data);
            try testing.expectEqualStrings("h3", e.alpn());
            try testing.expectEqualStrings(server_tp, e.transportParameters().?);
            try testing.expectEqual(@backingInt(c.cipherSuite().?), e.suite13);
            // A second one replaces it; both application secrets are there.
            _ = try c.feed(.application, msgOf(4, &.{ start, "\x00\x06second", "\x00\x00" }));
            try testing.expectEqualStrings("second", e.ticket());
            try testing.expectEqual(@as(u32, 0), e.max_early_data);
            try testing.expect(c.secret(.read, .application) != null and c.secret(.write, .application) != null);
            // The entry is another connection's now.
            _ = cache.reserveKind(.quic, host).?;
            try testing.expect(!(try c.feed(.application, msgOf(4, case.body))).ticket_stored);
        }
    }
    // A ticket over the cache's size is not kept and no error.
    g.opts.session_cache = &cache;
    g.base_ready = false;
    try g.connected(&c);
    const big: [session.max_ticket_len + 1]u8 = @splat(1);
    try testing.expect(!(try c.feed(.application, msgOf(4, &.{ start, &len16(big.len), &big, "\x00\x00" }))).ticket_stored);
    try testing.expect((try c.feed(.application, msgOf(4, &.{ start, &len16(big.len - 1), big[1..], "\x00\x00" }))).ticket_stored);
}

fn feedTwo(r: *quic.TicketReader, a: []const u8, b: []const u8) quic.Error!u32 {
    const n = try r.feed(a);
    return n + try r.feed(b);
}

test "quic: TicketReader -- takes over from the client at any octet: the same tickets kept, the same errors" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    var g: Genuine = undefined;
    try g.make(w, .{ .tickets = true, .early = true }, 208);
    g.opts.session_cache = &cache;
    g.base_ready = false;
    var base: QuicClient = undefined;
    try g.connected(&base);
    const e = cache.findKind(.quic, host).?;
    try testing.expect(@sizeOf(quic.TicketReader) <= 3400);

    const most = quic.TicketReader.max_message_len;
    const start = "\x00\x00\x0e\x10\x01\x02\x03\x04\x02no";
    const ticket = "\x00\x06ticket";
    const early = "\x00\x08\x00\x2a\x00\x04\xff\xff\xff\xff";
    const wrong = "\x00\x08\x00\x2a\x00\x04\x00\x00\x40\x00";
    const big: [most]u8 = @splat(1);
    // With `wrong` behind it the message is of `most` octets.
    const fits = most - 4 - start.len - 2 - wrong.len;
    const Case = struct { type: u8 = 4, body: []const []const u8, err: ?quic.Error = null, code: u64 = 0, stored: u32 = 0, early: u32 = 0 };
    const cases = [_]Case{
        .{ .body = &.{ start, ticket, early }, .stored = 1, .early = 0xffffffff },
        .{ .body = &.{ start, ticket, "\x00\x00" }, .stored = 1 },
        .{ .body = &.{ start, ticket, "\x00\x07\x7a\x7a\x00\x03abc" }, .stored = 1 }, // GREASE
        .{ .body = &.{ start, ticket, wrong }, .err = error.QuicTicketEarlyData, .code = 0x0a },
        .{ .body = &.{ start, ticket, "\x00\x04\x00\x00\x00\x00" }, .err = error.TlsIllegalParameter, .code = 0x12f }, // server_name
        .{ .body = &.{ start, ticket, "\x00\x00\x00" }, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .body = &.{}, .err = error.TlsDecodeError, .code = 0x132 },
        .{ .body = &.{ "\x00\x00\x00\x00" ++ start[4..], ticket, "\x00\x00" } }, // discard at once
        // Over what a session keeps: checked, not kept.
        .{ .body = &.{ start, &len16(session.max_ticket_len + 1), big[0 .. session.max_ticket_len + 1], "\x00\x00" } },
        .{ .body = &.{ start, &len16(session.max_ticket_len), big[0..session.max_ticket_len], "\x00\x00" }, .stored = 1 },
        // The longest message that is read, and one octet more: passed over, whatever it says.
        .{ .body = &.{ start, &len16(fits), big[0..fits], wrong }, .err = error.QuicTicketEarlyData, .code = 0x0a },
        .{ .body = &.{ start, &len16(fits + 1), big[0 .. fits + 1], wrong } },
        .{ .type = 13, .body = &.{"\x00\x00\x00"}, .err = error.QuicPostHandshakeAuth, .code = 0x0a },
        .{ .type = 24, .body = &.{"\x00"}, .err = error.TlsUnexpectedMessage, .code = 0x10a },
    };
    var held: [most + 16]u8 = undefined;
    for (cases, 0..) |case, i| {
        const made = msgOf(case.type, case.body);
        const m = held[0..made.len];
        @memcpy(m, made);
        const kept_ticket = if (m.len > 100) big[0..session.max_ticket_len] else "ticket";
        // The client fails at the first octet of a message that is no ticket.
        const cuts = if (case.type == 4) m.len else 1;
        var k: usize = 0;
        while (k < cuts) : (k += if (k < 40 or k + 40 >= m.len) 1 else 97) {
            errdefer std.debug.print("case {d} cut {d}\n", .{ i, k });
            var c = base;
            e.usable = false;
            e.ticket_len = 0;
            e.max_early_data = 7;
            try testing.expectEqual(quic.Result{}, try c.feed(.application, m[0..k]));
            var r: quic.TicketReader = undefined;
            try testing.expect(r.initInto(&c));
            const half = k + (m.len - k) / 2;
            if (case.err) |err| {
                try testing.expectError(err, feedTwo(&r, m[k..half], m[half..]));
                try testing.expectEqual(@as(?u64, case.code), r.errorCode());
                // Final: the ticket after it is not read.
                try testing.expectError(err, r.feed(msgOf(4, &.{ start, ticket, "\x00\x00" })));
                try testing.expect(!e.usable);
                continue;
            }
            try testing.expectEqual(case.stored, try feedTwo(&r, m[k..half], m[half..]));
            try testing.expectEqual(@as(?u64, null), r.errorCode());
            try testing.expectEqual(case.stored != 0, e.usable);
            if (case.stored != 0) {
                try testing.expectEqualStrings(kept_ticket, e.ticket());
                try testing.expectEqual(case.early, e.max_early_data);
                try testing.expectEqualStrings("h3", e.alpn());
                try testing.expectEqualStrings(server_tp, e.transportParameters().?);
                try testing.expectEqual(@backingInt(c.cipherSuite().?), e.suite13);
                try testing.expectEqual(c.now_ms, e.received_ms);
            }
            // The next one replaces it, two in one piece count as two, and a later one is dated by the clock it was told.
            const second = msgOf(4, &.{ start, "\x00\x06second", "\x00\x00" });
            var twice: [64]u8 = undefined;
            @memcpy(twice[0..second.len], second);
            @memcpy(twice[second.len..][0..second.len], second);
            r.setTime(.{ .nanoseconds = 5000 * std.time.ns_per_ms });
            try testing.expectEqual(@as(u32, 2), try r.feed(twice[0 .. 2 * second.len]));
            try testing.expectEqualStrings("second", e.ticket());
            try testing.expectEqual(@as(u32, 0), e.max_early_data);
            try testing.expectEqual(@as(i64, 5000), e.received_ms);
        }
    }

    // The entry is another connection's now: nothing is kept in it.
    var c = base;
    var r: quic.TicketReader = undefined;
    try testing.expect(r.initInto(&c));
    const other = cache.reserveKind(.quic, host).?;
    other.usable = false;
    try testing.expectEqual(@as(u32, 0), try r.feed(msgOf(4, &.{ start, ticket, early })));
    try testing.expect(!other.usable);
}

test "quic: TicketReader -- only from a client that is connected, whole and keeps sessions; parameters too long for a session" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    const start = "\x00\x00\x0e\x10\x01\x02\x03\x04\x02no";
    const ticket = "\x00\x06ticket";
    const early = "\x00\x08\x00\x2a\x00\x04\xff\xff\xff\xff";
    var g: Genuine = undefined;
    try g.make(w, .{ .tickets = true, .early = true }, 209);
    var c: QuicClient = undefined;
    var r: quic.TicketReader = undefined;
    // No session cache.
    try g.connected(&c);
    try testing.expect(!r.initInto(&c));
    g.opts.session_cache = &cache;
    g.base_ready = false;
    // Not yet connected.
    try g.client(&c);
    try testing.expect(!r.initInto(&c));
    _ = try c.feed(.initial, g.sh);
    try testing.expect(!r.initInto(&c));
    // Failed after it was.
    try g.connected(&c);
    try expectFailure(&c, .application, "\x18", error.TlsUnexpectedMessage, 0x10a);
    try testing.expect(!r.initInto(&c));
    try g.connected(&c);
    try testing.expect(r.initInto(&c));

    // The server's parameters are over what a session keeps, by one octet and not at all: resumption with the first, 0-RTT with the second.
    const params: [session.max_transport_parameters_len + 1]u8 = @splat(0x11);
    for ([_]usize{ params.len, params.len - 1 }) |len| {
        _ = cache.dropKind(.quic, host);
        try g.record(.{ .tickets = true, .early = true, .transport_parameters = params[0..len] });
        try g.connected(&c);
        try testing.expect(r.initInto(&c));
        try testing.expectEqual(@as(u32, 1), try r.feed(msgOf(4, &.{ start, ticket, early })));
        const e = cache.findKind(.quic, host).?;
        try testing.expect(e.usable);
        try testing.expectEqualStrings("ticket", e.ticket());
        if (len == params.len) {
            try testing.expectEqual(@as(u32, 0), e.max_early_data);
            try testing.expect(e.transportParameters() == null);
        } else {
            try testing.expectEqual(@as(u32, 0xffffffff), e.max_early_data);
            try testing.expectEqualStrings(params[0..len], e.transportParameters().?);
        }
    }
}

test "quic: a server that answers an offer wrongly -- its PSK under another hash, 0-RTT under another protocol or after a retry" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    var c: QuicClient = undefined;
    const e = entropyOf(208);
    var o = w.options(&e);
    o.session_cache = &cache;
    o.early_data = true;
    o.alpn_protocols = &.{ "h3", "other" };
    {
        const p: *Peer = try .create(w, .{ .tickets = true, .early = true, .suites = &.{.aes_128_gcm_sha256} });
        defer p.destroy();
        _ = try connect(&c, p, &o, .whole);
        c.deinit();
    }
    const kept = storage;
    // The server's flight for the resumption.
    const p: *Peer = try .create(w, .{ .tickets = true, .early = true, .suites = &.{.aes_128_gcm_sha256} });
    defer p.destroy();
    try c.initInto(&o, buffers(&o));
    _ = try p.server.quicFeed(.initial, c.output().?.data);
    var sh: [2048]u8 = undefined;
    const sh_len = p.server.quicOutput().?.data.len;
    @memcpy(sh[0..sh_len], p.server.quicOutput().?.data);
    p.server.discardOutput(sh_len);
    var ee: [512]u8 = undefined;
    const ee_len = 4 + @as(usize, mem.readInt(u24, p.server.quicOutput().?.data[1..4], .big));
    @memcpy(ee[0..ee_len], p.server.quicOutput().?.data[0..ee_len]);
    c.discardOutput(9999);
    // As it is: resumed, 0-RTT accepted.
    var r = try c.feed(.initial, sh[0..sh_len]);
    try testing.expect(r.early_data == null and c.didResume());
    try expectKeySharesWiped(&c); // at once, not only at the end
    r = try c.feed(.handshake, ee[0..ee_len]);
    try testing.expectEqual(@as(?bool, true), r.early_data);
    // The PSK is SHA-256's.
    var bad = sh;
    bad[4 + 2 + 32 + 1 + 1] = 2;
    storage = kept;
    try c.initInto(&o, buffers(&o));
    c.discardOutput(9999);
    try expectFailure(&c, .initial, bad[0..sh_len], error.TlsIllegalParameter, 0x12f);
    // Identity 1 of one; a tail.
    bad = sh;
    const psk = mem.findLast(u8, bad[0..sh_len], "\x00\x29\x00\x02\x00\x00").?;
    bad[psk + 5] = 1;
    storage = kept;
    try c.initInto(&o, buffers(&o));
    c.discardOutput(9999);
    try expectFailure(&c, .initial, bad[0..sh_len], error.TlsIllegalParameter, 0x12f);
    // Another suite of the same hash resumes, but not with 0-RTT.
    bad = sh;
    bad[4 + 2 + 32 + 1 + 1] = 3;
    storage = kept;
    try c.initInto(&o, buffers(&o));
    c.discardOutput(9999);
    _ = try c.feed(.initial, bad[0..sh_len]);
    try expectFailure(&c, .handshake, ee[0..ee_len], error.TlsIllegalParameter, 0x12f);
    // 0-RTT accepted for another protocol; with octets in the answer.
    const tp = comptime ext(57, "p");
    inline for (.{
        .{ comptime ext(16, "\x00\x06\x05other") ++ tp ++ ext(42, ""), error.TlsIllegalParameter, 0x12f },
        .{ comptime ext(16, "\x00\x03\x02h3") ++ tp ++ ext(42, "x"), error.TlsDecodeError, 0x132 },
    }) |x| {
        storage = kept;
        try c.initInto(&o, buffers(&o));
        c.discardOutput(9999);
        _ = try c.feed(.initial, sh[0..sh_len]);
        try expectFailure(&c, .handshake, msgOf(8, &.{ &len16(x[0].len), x[0] }), x[1], x[2]);
    }
    // 0-RTT "accepted" without the PSK: the full handshake's flight.
    storage = kept;
    try c.initInto(&o, buffers(&o));
    c.discardOutput(9999);
    bad = sh;
    const ext_len = mem.readInt(u16, bad[42..44], .big);
    @memmove(bad[psk .. sh_len - 6], sh[psk + 6 .. sh_len]);
    mem.writeInt(u16, bad[42..44], ext_len - 6, .big);
    mem.writeInt(u24, bad[1..4], @intCast(sh_len - 6 - 4), .big);
    r = try c.feed(.initial, bad[0 .. sh_len - 6]);
    try testing.expectEqual(@as(?bool, false), r.early_data);
    try testing.expect(c.secret(.write, .early) == null and !c.didResume());
    try expectFailure(&c, .handshake, ee[0..ee_len], error.TlsIllegalParameter, 0x12f);
}

test "quic: no input panics -- random octets and random calls in every state" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{ .tickets = true, .client_auth = .optional }, 209);
    var prng = std.Random.DefaultPrng.init(0x9e37);
    const r = prng.random();
    var c: QuicClient = undefined;
    var junk: [600]u8 = undefined;
    try g.client(&c);
    _ = try c.feed(.initial, g.sh);
    const hello_done = try Snapshot.take(&c);
    defer testing.allocator.destroy(hello_done);
    try g.connected(&c);
    const connected = try Snapshot.take(&c);
    defer testing.allocator.destroy(connected);
    // The Finished held for a verdict (`Options.chain_elsewhere`).
    elsewhere(&g);
    const req = try heldAt(&g, &c);
    const waiting = try Snapshot.take(&c);
    defer testing.allocator.destroy(waiting);
    const good = quic.checkChain(&req);
    g.opts.chain_elsewhere = false;
    g.base_ready = false;
    for (0..3000) |round| {
        switch (round % 5) {
            0 => try g.client(&c),
            1 => hello_done.restore(&c),
            2 => {
                hello_done.restore(&c);
                _ = try c.feed(.handshake, g.hs[0..r.uintLessThan(usize, g.hs.len)]);
            },
            3 => waiting.restore(&c),
            else => connected.restore(&c),
        }
        for (0..4) |_| {
            // A verdict at any time: the right one, one for nothing, a refusal.
            if (r.uintLessThan(u8, 4) == 0) {
                var v = good;
                if (r.boolean()) r.bytes(&v.of);
                if (r.boolean()) v.err = error.TlsCertificateNotVerified;
                if (c.chainRequest()) |q| try testing.expectEqual(req.chain_len, q.chain_len);
                const held = c.chainRequest() != null;
                if (c.provideChain(&v)) |res| {
                    try testing.expectEqual(held, res.handshake_done);
                } else |_| {}
                try testing.expect(c.chainRequest() == null);
            }
            r.bytes(&junk);
            const n = r.uintAtMost(usize, junk.len);
            // A plausible header more often than chance gives one.
            if (n > 4 and r.boolean()) {
                junk[0] = ([_]u8{ 2, 4, 8, 11, 13, 15, 20, 24 })[r.uintLessThan(usize, 8)];
                mem.writeInt(u24, junk[1..4], @intCast(r.uintAtMost(usize, n)), .big);
            }
            _ = c.feed(@fromBackingInt(@intCast(r.uintLessThan(u8, 4))), junk[0..n]) catch {};
            _ = c.output();
            c.discardOutput(r.uintAtMost(usize, 50));
            _ = c.secret(.read, .handshake);
            _ = c.secret(.write, .application);
            _ = c.peerTransportParameters();
            _ = c.earlyOffer();
            _ = c.errorCode();
            _ = c.clientRandom();
            var km: [300]u8 = undefined;
            c.exportKeyingMaterial(junk[0..r.uintAtMost(usize, junk.len)], null, km[0..r.uintAtMost(usize, km.len)]) catch {};
        }
        c.deinit();
    }
}

// ── the chain's path judged elsewhere (`Options.chain_elsewhere`) ───────────

/// `g`'s flight again, for a client that has the path judged elsewhere: its
/// hello is the same one.
fn elsewhere(g: *Genuine) void {
    g.opts.chain_elsewhere = true;
    g.base_ready = false;
}

/// A client with `g`'s whole flight fed: the Finished is held.
fn heldAt(g: *Genuine, c: *QuicClient) !quic.ChainRequest {
    try g.client(c);
    _ = try c.feed(.initial, g.sh);
    const r = try c.feed(.handshake, g.hs);
    try testing.expect(r.chain_needed and !r.handshake_done);
    return c.chainRequest().?;
}

/// The verdict ends the connection with `err`, and for good.
fn expectVerdictRefused(c: *QuicClient, v: *const quic.ChainVerdict, err: quic.Error, code: u64) !void {
    try testing.expectError(err, c.provideChain(v));
    try testing.expectEqual(@as(?u64, code), c.errorCode());
    try testing.expectError(err, c.provideChain(v));
    try testing.expectError(err, c.feed(.handshake, "\x14"));
    try testing.expect(c.chainRequest() == null and c.output() == null);
    try expectWiped(c);
}

test "chain_elsewhere: the Finished is held until the verdict -- no path check in feed, no application secret; then the flight of a client that checked in feed" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{}, 300);
    elsewhere(&g);
    var c: QuicClient = undefined;
    try g.client(&c);
    try testing.expect(c.chainRequest() == null);
    _ = try c.feed(.initial, g.sh);
    try testing.expect(c.chainRequest() == null);
    const hello_done = try Snapshot.take(&c);
    defer testing.allocator.destroy(hello_done);
    const chain = w.chain.certifiedKey().chain;
    var i: usize = 0;
    while (i <= g.hs.len) : (i += if (i < 6 or i + 40 > g.hs.len) 1 else 97) {
        hello_done.restore(&c);
        const before = verify.signature_checks.load(.monotonic);
        const a = try c.feed(.handshake, g.hs[0..i]);
        try testing.expectEqual(i == g.hs.len, a.chain_needed);
        try testing.expectEqual(a.chain_needed, c.chainRequest() != null);
        const b = try c.feed(.handshake, g.hs[i..]);
        try testing.expect(a.chain_needed != b.chain_needed and !a.handshake_done and !b.handshake_done);
        // Nothing was judged, nothing is believed, nothing is said.
        try testing.expectEqual(before, verify.signature_checks.load(.monotonic));
        try testing.expect(c.output() == null);
        try testing.expect(c.secret(.read, .application) == null and c.secret(.write, .application) == null);
        try testing.expect(c.secret(.read, .handshake) != null and c.secret(.write, .handshake) != null);
        var km: [8]u8 = undefined;
        try testing.expectError(error.ExporterUnavailable, c.exportKeyingMaterial("x", null, &km));
        // Waiting is a state: no input changes nothing.
        try testing.expectEqual(quic.Result{}, try c.feed(.handshake, ""));
        const req = c.chainRequest().?;
        try testing.expectEqual(chain.len, req.chain().len);
        var octets: usize = 0;
        for (chain, req.chain()) |want, got| {
            try testing.expectEqualSlices(u8, want, got);
            octets += want.len;
        }
        try testing.expectEqual(octets, req.octets());
        try testing.expect(req.ca == .bundle and !req.record);
        // The client may move while the chain is judged: the request does not
        // point into it.
        var moved = c;
        c.deinit();
        defer moved.deinit();
        // Every other time from a copy of the chain: its verdict is the
        // request's.
        var copied: [4096]u8 = undefined;
        const apart = req.copyInto(copied[0..req.octets()]);
        for (chain, apart.chain()) |want, got| {
            try testing.expectEqualSlices(u8, want, got);
            try testing.expect(@intFromPtr(got.ptr) >= @intFromPtr(&copied) and @intFromPtr(got.ptr) < @intFromPtr(&copied) + copied.len);
        }
        const v = quic.checkChain(if (i % 2 == 1) &apart else &req);
        try testing.expectEqual(before + 1, verify.signature_checks.load(.monotonic));
        try testing.expectEqual(@as(?quic.Error, null), v.err);
        const done = try moved.provideChain(&v);
        try testing.expect(done.handshake_done and !done.chain_needed and done.transport_parameters == null);
        try testing.expectEqual(quic.Level.handshake, moved.output().?.level);
        try testing.expectEqualSlices(u8, g.client_finished[0..36], moved.output().?.data);
        try testing.expect(moved.secret(.read, .application) != null and moved.secret(.read, .handshake) == null);
        try moved.exportKeyingMaterial("x", null, &km);
        // A verdict has one use.
        try testing.expect(moved.chainRequest() == null);
        try testing.expectEqual(quic.Result{}, try moved.provideChain(&v));
        try testing.expectEqualSlices(u8, g.client_finished[0..36], moved.output().?.data);
        try testing.expectEqual(before + 1, verify.signature_checks.load(.monotonic));
    }
}

test "chain_elsewhere: whole handshakes -- every key type and trust, a client certificate, cut every way: the secrets of a client that checked in feed" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const p256_key: Client.ClientAuth.PrivateKey = .{ .ecdsa_secp256r1_sha256 = client_p256_der[7..39].* };
    inline for (.{ .chain, .p256, .p384, .ed25519, .rsa2048, .mldsa65 }, 0..) |cert, i| {
        var want: ?Seen = null;
        for ([_]?Cut{ null, .whole, .{ .every = 1 }, .{ .random = 5 + i } }) |cut| {
            // The same randomness every time: where the path is judged may not
            // change the result.
            w.csprng = .init(@splat(0x53));
            const p: *Peer = try .create(w, .{ .cert = cert, .client_auth = .optional, .tickets = true });
            defer p.destroy();
            const entropy = entropyOf(310 + i);
            var o = w.options(&entropy);
            if (cert == .chain) {
                o.client_auth = .{ .certificate_chain = &.{derFromPem(@embedFile("testdata/client-p256.pem"))}, .key = &p256_key };
            } else {
                o.host = .no_verification;
                o.server_name = "localhost";
                o.ca = .self_signed;
            }
            o.chain_elsewhere = cut != null;
            var c: QuicClient = undefined;
            const seen = connect(&c, p, &o, cut orelse .whole) catch |e| {
                std.debug.print("certificate {t}\n", .{@as(@FieldType(ServerSetup, "cert"), cert)});
                return e;
            };
            defer c.deinit();
            try testing.expectEqual(@as(usize, if (cut != null) 1 else 0), seen.chain_needed);
            try testing.expectEqual(cert == .chain, p.server.peerCertificate() != null);
            if (want) |*f| {
                for (0..2) |d| for (2..4) |l| try testing.expectEqualSlices(u8, f.client[d][l].buf[0..f.client[d][l].len], seen.client[d][l].buf[0..seen.client[d][l].len]);
            } else want = seen;
        }
    }
}

test "chain_elsewhere: a chain that does not check is the error and the code feed gives, from provideChain; another name is still feed's refusal" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const e = entropyOf(330);
    const Case = struct { cert: @FieldType(ServerSetup, "cert"), name: []const u8, at_s: i64, self_signed: bool = false, asked: usize = 1 };
    for ([_]Case{
        .{ .cert = .chain, .name = "bad.example.test", .at_s = 0, .asked = 0 },
        // An issuer nobody trusts.
        .{ .cert = .p256, .name = "localhost", .at_s = 0 },
        .{ .cert = .chain, .name = host, .at_s = 20 * 365 * 24 * 3600 },
        .{ .cert = .p256, .name = "localhost", .at_s = 50 * 365 * 24 * 3600, .self_signed = true },
    }) |case| {
        var want: ?quic.Error = null;
        var code: ?u64 = null;
        for (0..2) |round| {
            const p: *Peer = try .create(w, .{ .cert = case.cert });
            defer p.destroy();
            var o = w.options(&e);
            o.host = .{ .explicit = case.name };
            o.realtime_now = at(case.at_s);
            if (case.self_signed) o.ca = .self_signed;
            o.chain_elsewhere = round == 1;
            var c: QuicClient = undefined;
            try c.initInto(&o, buffers(&o));
            defer c.deinit();
            var seen: Seen = .{};
            if (drive(&c, &p.server, .whole, &seen)) |_| return error.TestExpectedRefusal else |err| {
                try testing.expectEqual(@as(?quic.Error, @errorCast(err)), c.failed);
            }
            try testing.expectEqual(round * case.asked, seen.chain_needed);
            if (round == 0) {
                want = c.failed;
                code = c.errorCode();
                try testing.expect(code.? >= 0x100);
            } else {
                try testing.expectEqual(want, c.failed);
                try testing.expectEqual(code, c.errorCode());
            }
            try testing.expectEqual(@as(usize, 0), seen.handshake_done);
            try testing.expect(c.chainRequest() == null and c.output() == null);
            try testing.expect(!p.server.isConnected());
            try expectWiped(&c);
        }
    }
}

test "chain_elsewhere: a verdict is taken for the chain it judged, under the trust it judged -- a refusal, an error, another chain's, another trust's end the connection" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{}, 360);
    elsewhere(&g);
    var c: QuicClient = undefined;
    const req = try heldAt(&g, &c);
    const waiting = try Snapshot.take(&c);
    defer testing.allocator.destroy(waiting);
    const good = quic.checkChain(&req);
    try testing.expectEqual(@as(?quic.Error, null), good.err);

    // The caller could not have it judged.
    try expectVerdictRefused(&c, &quic.refused(&req), error.TlsCertificateNotVerified, 0x100 + 42);
    // What the check found is what the connection ends with.
    var v = good;
    v.err = error.CertificateExpired;
    waiting.restore(&c);
    try expectVerdictRefused(&c, &v, error.CertificateExpired, 0x100 + 45);
    // Cancelled at the bundle's lock: this side's trouble, internal_error.
    v.err = error.Canceled;
    waiting.restore(&c);
    try expectVerdictRefused(&c, &v, error.Canceled, 0x100 + 80);
    // Not this chain's verdict.
    v = good;
    v.of[31] ^= 1;
    waiting.restore(&c);
    try expectVerdictRefused(&c, &v, error.TlsCertificateNotVerified, 0x100 + 42);
    // A chain of the same lengths that differs in one octet: the mark is of
    // what the certificates hold, so a yes for that one opens nothing here.
    waiting.restore(&c);
    var near_buf: [4096]u8 = undefined;
    const near = req.copyInto(near_buf[0..req.octets()]);
    near_buf[req.octets() - 1] ^= 1;
    v = quic.refused(&near);
    v.err = null;
    try expectVerdictRefused(&c, &v, error.TlsCertificateNotVerified, 0x100 + 42);
    // A request that was changed on its way: the leaf alone has no issuer
    // here, and a verdict for it opens nothing even when it says yes.
    var cut = req;
    cut.chain_len = 1;
    v = quic.checkChain(&cut);
    try testing.expect(v.err != null);
    v.err = null;
    waiting.restore(&c);
    try expectVerdictRefused(&c, &v, error.TlsCertificateNotVerified, 0x100 + 42);
    // Requests that cannot be: refused, whatever they hold.
    cut = req;
    cut.ca = .no_verification;
    try testing.expectEqual(@as(?quic.Error, error.TlsCertificateNotVerified), quic.checkChain(&cut).err);
    cut = req;
    cut.chain_len = 0;
    try testing.expectEqual(@as(?quic.Error, error.TlsCertificateNotVerified), quic.checkChain(&cut).err);
    cut.chain_len = req.chain_buf.len + 1;
    try testing.expectEqual(@as(?quic.Error, error.TlsCertificateNotVerified), quic.checkChain(&cut).err);

    // Another connection's chain, which its own trust accepts: a self-signed
    // certificate under `.self_signed`.
    var s: Genuine = undefined;
    s.w = w;
    s.entropy = entropyOf(361);
    s.opts = w.options(&s.entropy);
    const bundle = s.opts.ca;
    s.opts.host = .no_verification;
    s.opts.server_name = "localhost";
    s.opts.ca = .self_signed;
    try s.record(.{ .cert = .p256 });
    elsewhere(&s);
    var other: QuicClient = undefined;
    const self_req = try heldAt(&s, &other);
    const self_good = quic.checkChain(&self_req);
    try testing.expectEqual(@as(?quic.Error, null), self_good.err);
    // Under this trust the first certificate is all that is read: a request
    // without one, or with more than a chain can have, is refused before that.
    var odd = self_req;
    odd.chain_len = 0;
    try testing.expectEqual(@as(?quic.Error, error.TlsCertificateNotVerified), quic.checkChain(&odd).err);
    for (&odd.chain_buf) |*der| der.* = self_req.chain()[0];
    odd.chain_len = odd.chain_buf.len + 1;
    try testing.expectEqual(@as(?quic.Error, error.TlsCertificateNotVerified), quic.checkChain(&odd).err);
    other.deinit();
    waiting.restore(&c);
    try expectVerdictRefused(&c, &self_good, error.TlsCertificateNotVerified, 0x100 + 42);
    // The same certificate before a client that trusts a bundle: "it signs
    // itself" is not what that client asked.
    s.opts.ca = bundle;
    s.base_ready = false;
    const strict_req = try heldAt(&s, &other);
    try testing.expectEqualSlices(u8, self_req.chain()[0], strict_req.chain()[0]);
    try testing.expect(quic.checkChain(&strict_req).err != null);
    try expectVerdictRefused(&other, &self_good, error.TlsCertificateNotVerified, 0x100 + 42);
    other.deinit();

    // A copy of the request is all a checker reads of the connection's memory:
    // the buffers may be anything by the time it runs.
    waiting.restore(&c);
    var copied: [4096]u8 = undefined;
    const apart = req.copyInto(copied[0..req.octets()]);
    @memset(&in_static, 0xaa);
    const from_copy = quic.checkChain(&apart);
    try testing.expectEqual(@as(?quic.Error, null), from_copy.err);
    try testing.expectEqualSlices(u8, &good.of, &from_copy.of);

    // The verdict is a value: it outlived all of the above.
    waiting.restore(&c);
    defer c.deinit();
    const done = try c.provideChain(&good);
    try testing.expect(done.handshake_done);
    try testing.expectEqualSlices(u8, g.client_finished[0..36], c.output().?.data);
}

test "chain_elsewhere: while the verdict is awaited every octet is refused -- of the handshake level as octets after its last message, of another as unexpected" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var g: Genuine = undefined;
    try g.make(w, .{ .tickets = true }, 340);
    elsewhere(&g);
    var c: QuicClient = undefined;
    const Case = struct { level: quic.Level, err: quic.Error, code: u64 };
    for ([_]Case{
        .{ .level = .handshake, .err = error.QuicDataAfterKeyChange, .code = 0x0a },
        .{ .level = .initial, .err = error.QuicDataAfterKeyChange, .code = 0x0a },
        .{ .level = .application, .err = error.TlsUnexpectedMessage, .code = 0x10a },
        .{ .level = .early, .err = error.TlsUnexpectedMessage, .code = 0x10a },
    }) |case| {
        const req = try heldAt(&g, &c);
        // A ticket before the client's Finished went out, a second Finished.
        try testing.expect(g.nst.len != 0);
        try expectFailure(&c, case.level, if (case.level == .application) g.nst else "\x14", case.err, case.code);
        // The verdict comes too late.
        const v = quic.checkChain(&req);
        try testing.expectEqual(@as(?quic.Error, null), v.err);
        try testing.expectError(case.err, c.provideChain(&v));
        try testing.expect(c.chainRequest() == null and c.output() == null);
        c.deinit();
    }
    // One octet behind the Finished, in the call that brought it.
    @memcpy(g.hs_buf[g.hs.len..][0..1], "\x04");
    try g.client(&c);
    _ = try c.feed(.initial, g.sh);
    try expectFailure(&c, .handshake, g.hs_buf[0 .. g.hs.len + 1], error.QuicDataAfterKeyChange, 0x0a);
    try testing.expect(c.chainRequest() == null);
    c.deinit();
}

test "chain_elsewhere: where it does not apply the path is judged in feed and nothing is asked -- no verification, a session view, no room for the chain, a resumption; the verdict's record is the session's" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    const big: [3000]u8 = @splat(7);
    for (0..5) |round| {
        var setup: ServerSetup = .{ .tickets = true };
        const e = entropyOf(350 + round);
        var o = w.options(&e);
        o.chain_elsewhere = true;
        var b = buffers(&o);
        var info_buf: [16 * 1024]u8 = undefined;
        var info: Client.ConnectionInfo = .init(&info_buf);
        // Verdicts asked for, and path checks with signatures made anywhere.
        var asked: usize = 0;
        var checks: usize = 1;
        switch (round) {
            0 => {
                o.ca = .no_verification;
                checks = 0;
            },
            1 => o.connection_info = &info,
            2 => {
                // The parameters, the chain and the room a CertificateVerify
                // needs are more than there is.
                b.in = b.in[0..quic.min_input_len];
                setup.transport_parameters = &big;
            },
            // A full handshake that leaves a session ...
            3 => {
                o.session_cache = &cache;
                asked = 1;
            },
            // ... and its resumption: no Certificate, and the path the verdict
            // recorded is there, so the kept chain costs no signature.
            else => {
                o.session_cache = &cache;
                checks = 0;
            },
        }
        const p: *Peer = try .create(w, setup);
        defer p.destroy();
        const before = verify.signature_checks.load(.monotonic);
        var c: QuicClient = undefined;
        try c.initInto(&o, b);
        defer c.deinit();
        var seen: Seen = .{ .want_params = setup.transport_parameters };
        try drive(&c, &p.server, .whole, &seen);
        try testing.expectEqual(@as(usize, 1), seen.handshake_done);
        try testing.expectEqual(asked, seen.chain_needed);
        try testing.expectEqual(before + checks, verify.signature_checks.load(.monotonic));
        try testing.expectEqual(round == 4, c.didResume());
        try testing.expect(c.chainRequest() == null);
        switch (round) {
            1 => try testing.expectEqual(@as(usize, 2), info.peerCertificates().len),
            3 => {
                try testing.expect(seen.tickets != 0);
                const entry = cache.findKind(.quic, host).?;
                // What a check in `feed` leaves: the leaf and the
                // intermediate under the root.
                const root = derFromPem(@embedFile("testdata/root.pem"));
                try testing.expectEqual(@as(u8, 2), entry.path.len);
                try testing.expectEqual(@as(u32, @intCast(root.len)), entry.path.anchor_len);
            },
            else => {},
        }
    }
}

test "chain_elsewhere: ECH declined -- the public name's chain is judged first; trusted, ech_required, and not trusted, the chain's error" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var none: std.crypto.Certificate.Bundle = .empty;
    for (0..2) |round| {
        const p: *Peer = try .create(w, .{ .ech = .wrong_key });
        defer p.destroy();
        const e = entropyOf(370 + round);
        var o = w.options(&e);
        o.host = .{ .explicit = "secret.example.test" };
        o.ech_config_list = try w.echList(host);
        if (round == 1) o.ca = .{ .bundle = .{ .gpa = w.gpa, .io = testing.io, .lock = &w.lock, .bundle = &none } };
        o.chain_elsewhere = true;
        var c: QuicClient = undefined;
        try c.initInto(&o, buffers(&o));
        defer c.deinit();
        var seen: Seen = .{};
        if (drive(&c, &p.server, .whole, &seen)) |_| return error.TestExpectedRefusal else |err| {
            try testing.expectEqual(round == 0, err == error.EchRejected);
        }
        try testing.expectEqual(@as(usize, 1), seen.chain_needed);
        try testing.expectEqual(@as(?u64, if (round == 0) 0x100 + 121 else 0x100 + 42), c.errorCode());
        try testing.expect(c.output() == null);
        try expectWiped(&c);
    }
}

// ── recorded Go connections ─────────────────────────────────────────────────

const vectors = @import("quic_vectors.zig");

test "quic: the recorded connections with Go's tls.QUICServer, octet for octet" {
    // The hello's suite order follows the CPU's AES instructions; the
    // recording was made with them.
    if (quic.cipher_suites[0] != .AES_128_GCM_SHA256) return error.SkipZigTest;
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    try testing.expectEqual(base_s, vectors.clock_s);
    const key: Client.ClientAuth.PrivateKey = .{ .ecdsa_secp256r1_sha256 = client_p256_der[7..39].* };
    const max = comptime blk: {
        var m: usize = 0;
        for (vectors.cases) |case| for (case.conns) |conn| {
            m = @max(m, conn.log.len / 2);
        };
        break :blk m;
    };
    var log_buf: [max]u8 = undefined;
    var ech_buf: [vectors.ech_list.len / 2]u8 = undefined;
    var tp_buf: [vectors.client_tp.len / 2]u8 = undefined;
    for (vectors.cases) |case| {
        errdefer std.debug.print("case {s}\n", .{case.name});
        var storage: [1]session.ClientSession = undefined;
        var cache: session.SessionCache = .init(&storage, null);
        defer cache.deinit();
        for (case.conns) |conn| {
            var entropy: [Client.Options.entropy_len]u8 = undefined;
            _ = try std.fmt.hexToBytes(&entropy, conn.entropy);
            var o = w.options(&entropy);
            o.transport_parameters = try std.fmt.hexToBytes(&tp_buf, vectors.client_tp);
            o.session_cache = &cache;
            o.early_data = case.early_data;
            if (case.client_cert) o.client_auth = .{ .certificate_chain = &.{derFromPem(@embedFile("testdata/client-p256.pem"))}, .key = &key };
            if (case.ech) o.ech_config_list = try std.fmt.hexToBytes(&ech_buf, vectors.ech_list);
            var c: QuicClient = undefined;
            try c.initInto(&o, buffers(&o));
            defer c.deinit();
            if (conn.early_write) |x| try expectHex(x, c.secret(.write, .early).?);
            var rest: []const u8 = try std.fmt.hexToBytes(&log_buf, conn.log);
            var done = false;
            while (rest.len != 0) {
                const n = mem.readInt(u32, rest[1..5], .big);
                const data = rest[5..][0..n];
                if (rest[0] & 0x80 != 0) {
                    const x = c.output().?;
                    try testing.expectEqual(rest[0] & 0x7f, @backingInt(x.level));
                    try testing.expectEqualSlices(u8, data, x.data);
                    c.discardOutput(n);
                } else {
                    try testing.expect(c.output() == null);
                    const r = try c.feed(@fromBackingInt(@intCast(rest[0])), data);
                    done = done or r.handshake_done;
                    if (c.secret(.read, .handshake)) |x| {
                        try expectHex(conn.hs_read, x);
                        try expectHex(conn.hs_write, c.secret(.write, .handshake).?);
                    }
                }
                rest = rest[5 + n ..];
            }
            try testing.expect(done);
            try expectHex(conn.app_read, c.secret(.read, .application).?);
            try expectHex(conn.app_write, c.secret(.write, .application).?);
            try expectHex(vectors.server_tp, c.peerTransportParameters().?);
            try testing.expectEqual(conn.resumed, c.didResume());
            try testing.expectEqual(conn.early, c.earlyDataAccepted());
            var km: [32]u8 = undefined;
            try c.exportKeyingMaterial(vectors.exporter_label, "context", &km);
            try expectHex(conn.exporter, &km);
        }
    }
}

fn expectHex(want: []const u8, got: []const u8) !void {
    var buf: [128]u8 = undefined;
    try testing.expectEqualSlices(u8, try std.fmt.hexToBytes(&buf, want), got);
}

// ── the README's example ────────────────────────────────────────────────────

/// What the README leaves to the QUIC stack, played by `tlsserver`.
const Conn = struct {
    server: *tlsserver.Server,
    sent: struct { level: quic.Level, len: usize } = .{ .level = .initial, .len = 0 },
    keys: [2]usize = @splat(0),
    params: bool = false,
    closed: ?u64 = null,

    fn sendCrypto(x: *Conn, level: quic.Level, data: []const u8) !void {
        _ = try x.server.quicFeed(@fromBackingInt(@backingInt(level)), data);
    }
    fn recvCrypto(x: *Conn) !struct { level: quic.Level, data: []const u8 } {
        x.server.discardOutput(x.sent.len);
        const o = x.server.quicOutput() orelse return error.EndOfStream;
        x.sent = .{ .level = @fromBackingInt(@backingInt(o.level)), .len = o.data.len };
        return .{ .level = x.sent.level, .data = o.data };
    }
    fn installKeys(x: *Conn, level: quic.Level, suite: tls.CipherSuite, read: []const u8, write: []const u8) !void {
        try testing.expect(suite == .AES_128_GCM_SHA256 and read.len == 32 and write.len == 32);
        x.keys[@intFromBool(level == .application)] += 1;
    }
    fn applyPeerParameters(x: *Conn, tp: []const u8) !void {
        try testing.expectEqualStrings(server_tp, tp);
        x.params = true;
    }
    fn close(x: *Conn, code: u64) void {
        x.closed = code;
    }
};

// The function in README.md, *Over QUIC*, letter for letter.
fn handshake(c: *QuicClient, conn: *Conn, options: *const quic.Options, in: []u8, out: []u8) !void {
    try c.initInto(options, .{ .in = in, .out = out }); // makes the ClientHello
    errdefer c.deinit();
    while (true) {
        while (c.output()) |o| { // for CRYPTO frames in packets of o.level
            try conn.sendCrypto(o.level, o.data);
            c.discardOutput(o.data.len);
        }
        if (c.secret(.read, .application) != null) return; // done, the Finished is sent
        const got = try conn.recvCrypto(); // in order, each octet once
        const r = c.feed(got.level, got.data) catch |err| {
            conn.close(c.errorCode().?);
            return err;
        };
        // Packet keys come from the secrets: take each as soon as it is there.
        const level: quic.Level = if (r.handshake_done) .application else .handshake;
        if (c.secret(.read, level)) |read| try conn.installKeys(level, c.cipherSuite().?, read, c.secret(.write, level).?);
        if (r.transport_parameters) |tp| try conn.applyPeerParameters(tp);
    }
}

test "quic: README.md's example -- a handshake to the end, and one that is refused" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const entropy = entropyOf(400);
    for (0..2) |round| {
        const p: *Peer = try .create(w, .{ .suites = &.{.aes_128_gcm_sha256} });
        defer p.destroy();
        var o = w.options(&entropy);
        if (round == 1) o.host = .{ .explicit = "other.example" };
        const b = buffers(&o);
        var conn: Conn = .{ .server = &p.server };
        var c: QuicClient = undefined;
        if (round == 1) {
            try testing.expectError(error.CertificateHostMismatch, handshake(&c, &conn, &o, b.in, b.out));
            try testing.expectEqual(@as(?u64, 0x12a), conn.closed);
            continue;
        }
        try handshake(&c, &conn, &o, b.in, b.out);
        defer c.deinit();
        try testing.expect(p.server.isConnected() and conn.params and conn.closed == null);
        try testing.expect(conn.keys[0] >= 1);
        try testing.expectEqual(@as(usize, 1), conn.keys[1]);
        try testing.expectEqualSlices(u8, p.server.quicSecret(.read, .application).?, c.secret(.write, .application).?);
    }
}

// ── fuzz: a server's messages, damaged ──────────────────────────────────────

const fz = @import("fuzz_test.zig");

const FuzzMark = fz.Marker(enum {
    genuine,
    genuine_retry,
    genuine_client_auth,
    genuine_early,
    genuine_ech,
    ticket_stored,
    ticket_refused,
    unexpected,
    key_change,
    illegal,
    decode,
    decrypt,
    extension,
    no_parameters,
    no_alpn,
    certificate,
    version,
    unfinished,
});

const FrameRef = struct { level: quic.Level, at: usize, len: usize };

/// One genuine connection, recorded: the client with its hello sent, and
/// every message the server sent it.
const Scenario = struct {
    opts: quic.Options,
    entropy: [Client.Options.entropy_len]u8,
    base: QuicClient,
    cache: [1]session.ClientSession,
    out: [2 * hello.max_len]u8,
    data: [12 * 1024]u8,
    len: usize,
    frames: [16]FrameRef,
    n: usize,
};

const Kind = enum { full, retry, client_auth, early, ech };
var scenarios: [@typeInfo(Kind).@"enum".field_names.len]Scenario = undefined;
var scenarios_ready = false;
var fuzz_storage: [1]session.ClientSession = undefined;
var fuzz_cache: session.SessionCache = undefined;
const fuzz_chain = [1][]const u8{derFromPem(@embedFile("testdata/client-p256.pem"))};
const fuzz_key: Client.ClientAuth.PrivateKey = .{ .ecdsa_secp256r1_sha256 = client_p256_der[7..39].* };

/// Records the scenarios once; what they point to stays for the process.
fn ensureScenarios() !void {
    if (scenarios_ready) return;
    const w: *World = try .create(std.heap.smp_allocator); // global-alloc-ok: process-lifetime fuzz fixture, recorded once; outlives the per-test testing.allocator
    fuzz_cache = .init(&fuzz_storage, null);
    for (std.enums.values(Kind)) |k| {
        const sc = &scenarios[@backingInt(k)];
        const setup: ServerSetup = switch (k) {
            .full => .{ .tickets = true },
            .retry => .{ .groups = &.{0x0017}, .suites = &.{.aes_256_gcm_sha384} },
            .client_auth => .{ .client_auth = .mandatory, .suites = &.{.chacha20_poly1305_sha256} },
            .early => .{ .tickets = true, .early = true },
            .ech => .{ .ech = .right_key },
        };
        sc.entropy = entropyOf(300 + @as(u64, @backingInt(k)));
        sc.opts = w.options(&sc.entropy);
        sc.opts.session_cache = &fuzz_cache;
        switch (k) {
            .client_auth => sc.opts.client_auth = .{ .certificate_chain = &fuzz_chain, .key = &fuzz_key },
            .early => {
                // The session to resume comes from a connection of its own.
                sc.opts.early_data = true;
                try recordScenario(sc, w, setup);
            },
            .ech => sc.opts.ech_config_list = try w.echList("public.example"),
            else => {},
        }
        try recordScenario(sc, w, setup);
        _ = fuzz_cache.dropKind(.quic, host);
    }
    scenarios_ready = true;
}

fn recordScenario(sc: *Scenario, w: *World, setup: ServerSetup) !void {
    const p: *Peer = try .create(w, setup);
    defer p.destroy();
    var c: QuicClient = undefined;
    try c.initInto(&sc.opts, buffers(&sc.opts));
    @memcpy(&sc.out, out_static[0..sc.out.len]);
    sc.cache = fuzz_storage;
    sc.len = 0;
    sc.n = 0;
    var first = true;
    while (true) {
        var idle = true;
        while (c.output()) |o| {
            idle = false;
            _ = try p.server.quicFeed(@fromBackingInt(@backingInt(o.level)), o.data);
            c.discardOutput(o.data.len);
            if (first) sc.base = c;
            first = false;
        }
        while (p.server.quicOutput()) |o| {
            idle = false;
            var rest = o.data;
            while (rest.len != 0) {
                const n = 4 + @as(usize, mem.readInt(u24, rest[1..4], .big));
                sc.frames[sc.n] = .{ .level = @fromBackingInt(@backingInt(o.level)), .at = sc.len, .len = n };
                @memcpy(sc.data[sc.len..][0..n], rest[0..n]);
                sc.n += 1;
                sc.len += n;
                rest = rest[n..];
            }
            _ = try c.feed(@fromBackingInt(@backingInt(o.level)), o.data);
            p.server.discardOutput(o.data.len);
        }
        if (idle) break;
    }
    if (!p.server.isConnected()) return error.NotRecorded;
    c.deinit();
}

fn markError(e: quic.Error) void {
    switch (e) {
        error.TlsUnexpectedMessage, error.QuicPostHandshakeAuth => FuzzMark.mark(.unexpected),
        error.QuicDataAfterKeyChange => FuzzMark.mark(.key_change),
        error.TlsIllegalParameter, error.TlsDecryptFailure, error.TlsBadSignatureScheme => FuzzMark.mark(.illegal),
        error.TlsDecodeError => FuzzMark.mark(.decode),
        error.TlsDecryptError => FuzzMark.mark(.decrypt),
        error.TlsUnsupportedExtension => FuzzMark.mark(.extension),
        error.TlsMissingExtension => FuzzMark.mark(.no_parameters),
        error.TlsNoApplicationProtocol => FuzzMark.mark(.no_alpn),
        error.TlsProtocolVersion => FuzzMark.mark(.version),
        error.QuicTicketEarlyData => FuzzMark.mark(.ticket_refused),
        else => FuzzMark.mark(.certificate),
    }
}

/// Feeds `data` and checks what must hold after any `feed`.
fn fuzzFeed(c: *QuicClient, level: quic.Level, data: []const u8, stored: *bool) !?quic.Error {
    const r = c.feed(level, data) catch |e| {
        if (c.errorCode() == null or c.alert() == null) return error.NoErrorCode;
        const code = c.errorCode().?;
        if (code != 0x0a and code != 0x100 + @as(u64, @backingInt(c.alert().?))) return error.WrongErrorCode;
        if (code == 0x150) {
            std.debug.print("a server's message ended in internal_error: {t}\n", .{e});
            return error.ServerCausedInternalError;
        }
        if (c.output() != null) return error.OutputAfterError;
        try expectWiped(c);
        try testing.expectError(e, c.feed(level, data));
        return @as(?quic.Error, e);
    };
    if (r.ticket_stored) stored.* = true;
    if (c.errorCode() != null) return error.ErrorCodeWithoutError;
    c.discardOutput(std.math.maxInt(usize));
    return null;
}

pub fn fuzzQuic(comptime S: type, src: *S, _: mem.Allocator) anyerror!void {
    try ensureScenarios();
    var c: QuicClient = undefined;
    var stored = false;
    if (S != fz.fuzz_driver.Rng) {
        // The coverage-guided run brings octets: where to put them is the
        // first one's choice, the level the one the client reads.
        var buf: [2048]u8 = undefined;
        const n = src.slice(&buf);
        if (n == 0) return;
        const sc = &scenarios[buf[0] % scenarios.len];
        restore(sc, &c);
        for (sc.frames[0 .. buf[0] / scenarios.len % (sc.n + 1)]) |f| if (try fuzzFeed(&c, f.level, sc.data[f.at..][0..f.len], &stored)) |_| return error.GenuineRefused;
        _ = try fuzzFeed(&c, c.read_level, buf[1..n], &stored);
        return;
    }
    const kind: Kind = src.value(Kind);
    const sc = &scenarios[@backingInt(kind)];
    restore(sc, &c);
    // The frames, some of them damaged.
    var work: [32 * 1024]u8 = undefined;
    var used: usize = 0;
    var frames: [20]FrameRef = undefined;
    var n: usize = 0;
    const damaged = src.valueRangeAtMost(u8, 0, 7) != 0;
    const victim = if (damaged) src.index(sc.n) else sc.n;
    for (sc.frames[0..sc.n], 0..) |f, i| {
        var out: FrameRef = .{ .level = f.level, .at = used, .len = f.len };
        @memcpy(work[used..][0..f.len], sc.data[f.at..][0..f.len]);
        const m = work[used..][0..f.len];
        if (i == victim) switch (src.valueRangeAtMost(u8, 0, 16)) {
            0 => continue, // dropped
            1 => { // twice
                frames[n] = out;
                n += 1;
            },
            2 => out.level = @fromBackingInt(src.valueRangeAtMost(u2, 0, 3)),
            3 => out.len = src.index(f.len),
            4 => { // another connection's message
                const o = &scenarios[src.index(scenarios.len)];
                const x = o.frames[src.index(o.n)];
                @memcpy(work[used..][0..x.len], o.data[x.at..][0..x.len]);
                out.len = x.len;
            },
            5 => { // octets after it
                out.len += src.valueRangeAtMost(usize, 1, 40);
                src.bytes(work[used + f.len ..][0 .. out.len - f.len]);
            },
            6 => { // its extension (or list) octets cut or stretched
                const cut = src.index(f.len - 4) + 1;
                @memmove(work[used + f.len - cut ..][0 .. cut - 1], sc.data[f.at + f.len - cut + 1 ..][0 .. cut - 1]);
                out.len = f.len - 1;
                mem.writeInt(u24, m[1..4], @intCast(out.len - 4), .big);
            },
            7 => { // two octets of a length or a type
                const at2 = src.index(@min(f.len, 120) - 1);
                mem.writeInt(u16, m[at2..][0..2], src.value(u16), .big);
            },
            8 => m[src.index(4)] = src.value(u8),
            9 => m[src.index(@min(f.len, 80))] ^= @as(u8, 1) << src.value(u3),
            10...15 => if (m[0] == 8 or m[0] == 2) { // a ServerHello or EncryptedExtensions without one extension
                const list: usize = if (m[0] == 8) 4 else 4 + 2 + 32 + 1 + 2 + 1; // no session id
                var starts: [8]usize = undefined;
                var k: usize = 0;
                var at2: usize = list + 2;
                while (at2 < f.len) : (k += 1) {
                    starts[k] = at2;
                    at2 += 4 + @as(usize, mem.readInt(u16, m[at2 + 2 ..][0..2], .big));
                }
                const from = starts[src.index(k)];
                const cut = 4 + @as(usize, mem.readInt(u16, m[from + 2 ..][0..2], .big));
                @memmove(m[from .. f.len - cut], m[from + cut ..]);
                out.len = f.len - cut;
                mem.writeInt(u24, m[1..4], @intCast(out.len - 4), .big);
                mem.writeInt(u16, m[list..][0..2], @intCast(out.len - list - 2), .big);
            } else if (m[0] == 4) { // a ticket's max_early_data_size (an empty GREASE extension follows it)
                m[f.len - 5 - src.index(4)] ^= @as(u8, 1) << src.value(u3);
            } else {
                m[src.index(f.len)] ^= 0x80;
            },
            else => for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
                m[src.index(f.len)] = src.value(u8);
            },
        };
        used += out.len;
        frames[n] = out;
        n += 1;
    }
    // In pieces, and what reached the client per level.
    var fed: [2][12 * 1024]u8 = undefined;
    var fed_len: [2]usize = @splat(0);
    const step = switch (src.valueRangeAtMost(u8, 0, 3)) {
        0 => @as(usize, 1),
        1 => src.valueRangeAtMost(usize, 2, 60),
        else => work.len,
    };
    var err: ?quic.Error = null;
    var done = false;
    outer: for (frames[0..n]) |f| {
        var i: usize = 0;
        while (i < f.len) {
            const k = @min(step, f.len - i);
            const piece = work[f.at + i ..][0..k];
            const was_done = c.state == .connected;
            err = try fuzzFeed(&c, f.level, piece, &stored);
            if (err != null) break :outer;
            if (!was_done) {
                const l: usize = @intFromBool(f.level == .handshake);
                @memcpy(fed[l][fed_len[l]..][0..k], piece);
                fed_len[l] += k;
            }
            done = done or c.state == .connected;
            i += k;
        }
    }
    if (err) |e| markError(e);
    if (stored) FuzzMark.mark(.ticket_stored);
    if (!done) {
        if (err == null) FuzzMark.mark(.unfinished);
        if (!damaged) return error.GenuineRefused;
        return;
    }
    // Connected: only on the genuine octets of both handshake levels.
    var want: [2][12 * 1024]u8 = undefined;
    var want_len: [2]usize = @splat(0);
    for (sc.frames[0..sc.n]) |f| {
        if (f.level == .application) continue;
        const l: usize = @intFromBool(f.level == .handshake);
        @memcpy(want[l][want_len[l]..][0..f.len], sc.data[f.at..][0..f.len]);
        want_len[l] += f.len;
    }
    for (0..2) |l| if (!mem.eql(u8, want[l][0..want_len[l]], fed[l][0..fed_len[l]])) return error.DamagedFlightAccepted;
    if (!damaged and err != null) return error.GenuineRefused;
    switch (kind) {
        .full => FuzzMark.mark(.genuine),
        .retry => FuzzMark.mark(.genuine_retry),
        .client_auth => FuzzMark.mark(.genuine_client_auth),
        .early => FuzzMark.mark(.genuine_early),
        .ech => FuzzMark.mark(.genuine_ech),
    }
}

fn restore(sc: *const Scenario, c: *QuicClient) void {
    c.* = sc.base;
    @memcpy(out_static[0..sc.out.len], &sc.out);
    fuzz_storage = sc.cache;
}

fn fuzzQuicSmith(_: void, smith: *testing.Smith) !void {
    try fuzzQuic(testing.Smith, smith, testing.allocator);
}

test "fuzz: a QUIC server's messages, damaged, never panic and are never accepted" {
    try testing.fuzz({}, fuzzQuicSmith, .{});
}

test "fuzz driver: TLSCLIENT_FUZZ (quic)" {
    try fz.fuzz_driver.run(fuzzQuic, .{ .prefix = "TLSCLIENT_FUZZ", .name = "tlsclient-quic", .scale = 10 });
}

test "fuzz harness: quic, 600 seeds, reaches every outcome" {
    // Longer runs: TLSCLIENT_FUZZ, the driver above.
    try FuzzMark.reach(fuzzQuic, "tlsclient-quic", 600);
}
