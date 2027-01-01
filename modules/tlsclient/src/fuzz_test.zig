// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for tlsclient (added 2026-10-10).
//!
//! Three harnesses, all generic over their source of choices (`S`):
//! - `tlsclient-flight` (here): `Client.initInto` reads a malicious server's
//!   first flight. The templates are GENUINE: a complete TLS 1.3 flight
//!   (x25519 / AES-128-GCM-SHA256: ServerHello, ChangeCipherSpec, then
//!   EncryptedExtensions, Certificate, CertificateVerify and Finished under
//!   the real handshake keys, signed with the `client-p256` throwaway key)
//!   that the client ACCEPTS undamaged, and a plaintext TLS 1.2 flight
//!   (ServerHello, Certificate, ServerKeyExchange with a real signature,
//!   ServerHelloDone) that the client takes up to the point of sending its
//!   own Finished, and (2026-10-13) the TLS 1.3 flight after a cookie
//!   HelloRetryRequest. The driver damages 0-3 octets (half of them in the first
//!   96 bytes: the hello's structure), maybe truncates. Oracle: a flight that
//!   differs from the genuine 1.3 one anywhere but a record's ignored
//!   legacy_version octets is REFUSED; a TLS 1.2 flight never completes
//!   (the server's Finished is never sent).
//! - `tlsclient-chain` (verify.zig): a server's Certificate chain through the
//!   well-formedness guard and `verifyAgainstBundle`.
//! - `tlsclient-quic` (quic_test.zig, 2026-12-23): `QuicClient.feed` with the
//!   recorded messages of `tlsserver`'s QUIC mode (full, retried, client
//!   certificate, 0-RTT, ECH), one of them damaged, dropped, doubled, moved to
//!   another level or replaced, cut into pieces. Oracle: connected only on the
//!   genuine octets; after an error no secret, no output, the right code.
//!
//! Driver: `TLSCLIENT_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver;
//! `_ONLY` selects a harness by name, `_MS`, `_SEEDFILE`, `_INPUT` as
//! documented there).

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const Client = @import("Client.zig");
pub const fuzz_driver = testkit.fuzz.driver;

const tls = std.crypto.tls;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const X25519 = std.crypto.dh.X25519;
const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Hkdf = std.crypto.kdf.hkdf.Hkdf(HmacSha256);
const Aead = std.crypto.aead.aes_gcm.Aes128Gcm;
const Es256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;

/// `frame` into `buf` with 0-3 octets damaged (half of them within the first
/// 96 octets, where the structure is) and maybe truncated. The driver's `Rng`
/// only.
pub fn damage(src: anytype, buf: []u8, frame: []const u8) usize {
    var n = @min(frame.len, buf.len);
    @memcpy(buf[0..n], frame[0..n]);
    for (0..src.valueRangeAtMost(u8, 0, 3)) |_| {
        if (n == 0) break;
        const span = if (src.value(bool)) @min(n, 96) else n;
        buf[src.index(span)] = src.value(u8);
    }
    if (src.valueRangeAtMost(u8, 0, 3) == 0) n = src.index(n + 1);
    return n;
}

/// Reach counters for one harness file's labels (see jwt's fuzz_test.zig).
pub fn Marker(comptime Label: type) type {
    return struct {
        var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

        pub fn mark(comptime l: Label) void {
            counts[@backingInt(l)] += 1;
            fuzz_driver.hit(@tagName(l));
        }

        pub fn reach(comptime harness: anytype, comptime name: []const u8, seeds: usize) !void {
            counts = @splat(0);
            for (0..seeds) |seed| {
                var prng = std.Random.DefaultPrng.init(seed);
                var rng: fuzz_driver.Rng = .{ .r = prng.random() };
                harness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                    std.debug.print(name ++ " seed {d}: {t}\n", .{ seed, err });
                    return err;
                };
            }
            for (counts, 0..) |n, i| if (n == 0) {
                std.debug.print("reach: " ++ name ++ " label {t} never hit in {d} seeds\n", .{ @as(Label, @fromBackingInt(@intCast(i))), seeds });
                return error.HarnessDoesNotReach;
            };
        }
    };
}

// ── the genuine server flights ──────────────────────────────────────────────

const server_cert_der = derFromPem(@embedFile("testdata/client-p256.pem"));
const server_key_der = @embedFile("testdata/client-p256.key.der");

fn derFromPem(comptime pem: []const u8) []const u8 {
    const S = struct {
        const der = blk: {
            @setEvalBranchQuota(1_000_000);
            const begin = std.mem.find(u8, pem, "-----\n").? + 6;
            const end = std.mem.find(u8, pem, "\n-----END").?;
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

const Templates = struct {
    entropy: [Client.Options.entropy_len]u8 = undefined,
    /// The ClientHello's length on the wire (what the client writes first).
    hello_len: usize = 0,
    f13: [4096]u8 = undefined,
    f13_len: usize = 0,
    /// Offset of every record header in `f13`.
    f13_records: [12]usize = undefined,
    f13_nrecords: usize = 0,
    /// The same flight after a cookie HelloRetryRequest (added 2026-10-13):
    /// HRR record first, transcript message_hash(CH1) ‖ HRR ‖ CH2 ‖ ….
    f13h: [6144]u8 = undefined,
    f13h_len: usize = 0,
    f13h_records: [12]usize = undefined,
    f13h_nrecords: usize = 0,
    /// The genuine flight's server application key and IV (for crafted
    /// application records in the regression tests).
    akey: [16]u8 = undefined,
    aiv: [12]u8 = undefined,
    f12: [4096]u8 = undefined,
    f12_len: usize = 0,
    /// The plain flight's transcript before the ServerHello, and its ServerHello.
    th0: Sha256 = undefined,
    server_hello: [128]u8 = undefined,
    server_hello_len: usize = 0,
};
var tm: Templates = .{};
var tm_ready = false;

var in_buf: [2 * Client.min_buffer_len]u8 = undefined;
var read_buf: [Client.min_buffer_len]u8 = undefined;
var write_buf: [Client.min_buffer_len]u8 = undefined;
var big_out: [2 * Client.min_buffer_len]u8 = undefined; // mutation 2026-11-28: room for a whole handshake's output
var out_buf: [Client.min_buffer_len]u8 = undefined; // a Discarding output must hold a record (init: BufferTooSmall)
var sink: Client = undefined;
var info_storage: [32 * 1024]u8 = undefined;
var info: Client.ConnectionInfo = undefined;

fn selectNone(_: ?*anyopaque, _: *const Client.CertificateRequestInfo) ?Client.ClientAuth {
    return null;
}

const Outcome = struct {
    /// `initInto`'s error, if any.
    init_err: ?anyerror = null,
    /// After an established session: the application octets read up to the
    /// server's close_notify, and the read's error (if it did not get there).
    app_octets: u64 = 0,
    read_err: ?anyerror = null,
    /// Octets the client wrote.
    written: u64 = 0,
};

/// Per-test changes to the client's options (reset by each test that sets
/// them; the fuzz harness and the templates run with the defaults).
const Override = struct {
    key_share: ?[]const tls.NamedGroup = null,
    groups: ?[]const tls.NamedGroup = null,
    min_version: tls.ProtocolVersion = .tls_1_2,
    alpn: []const []const u8 = &.{},
    host: ?[]const u8 = null,
    cache: ?*Client.SessionCache = null,
    /// mutation 2026-11-28: an `ECHConfigList`, a connection hook, a key log.
    ech: ?[]const u8 = null,
    verify: ?Client.VerifyConnection = null,
    key_log: ?*Client.SslKeyLog = null,
    select: Client.ClientAuthSelect = .{ .select = selectNone },
    request_ocsp: bool = true,
    request_scts: bool = true,
    handshake_buffer: []u8 = &.{},
    /// Early data for the session in `cache`.
    early_data: ?Client.EarlyData = null,
};
var ov: Override = .{};

/// `Client.initInto` over `input` with the fixed entropy; on success the
/// application stream is read to its end (`close_notify`).
/// The recorded flights answer an X25519 share (Go's default shares before
/// 1.26.12), so the client offers that pair here rather than today's
/// default (X25519MLKEM768 + P-384).
const flight_key_shares = [_]std.crypto.tls.NamedGroup{ .x25519_ml_kem768, .x25519 };

fn runClient(input: []const u8, out_copy: ?*Writer) Outcome {
    return runClientHook(input, out_copy, null);
}

/// `runClient`, with `hook` run on the established `sink` before the read.
fn runClientHook(input: []const u8, out_copy: ?*Writer, hook: ?*const fn () void) Outcome {
    @memcpy(in_buf[0..input.len], input);
    var reader = Reader.fixed(&in_buf);
    reader.end = input.len;
    var dw: Writer.Discarding = .init(&out_buf);
    var fw = Writer.fixed(&big_out);
    const w: *Writer = if (out_copy != null) &fw else &dw.writer;
    // The session view and a client-certificate selector are on (2026-10-13)
    // so the OCSP/SCT, chain-copy and CertificateRequest parsers see the
    // damaged flights too.
    info = .init(&info_storage);
    const opts: Client.Options = .{
        .host = if (ov.host) |h| .{ .explicit = h } else .no_verification,
        .ca = .no_verification,
        .write_buffer = &write_buf,
        .read_buffer = &read_buf,
        .entropy = &tm.entropy,
        .realtime_now = .{ .nanoseconds = 0 },
        .connection_info = &info,
        .client_auth_select = ov.select,
        .groups = ov.groups orelse &Client.default_groups,
        .key_share_groups = ov.key_share orelse &flight_key_shares,
        .min_version = ov.min_version,
        .alpn_protocols = ov.alpn,
        .session_cache = ov.cache,
        .ech_config_list = ov.ech,
        .verify_connection = ov.verify,
        .ssl_key_log = ov.key_log,
        .request_ocsp = ov.request_ocsp,
        .request_scts = ov.request_scts,
        .handshake_buffer = ov.handshake_buffer,
        .early_data = ov.early_data,
    };
    var o: Outcome = .{};
    if (Client.initInto(&sink, &reader, w, opts)) |_| {
        if (hook) |h| h();
        if (sink.reader.discardRemaining()) |n| o.app_octets = n else |e| o.read_err = e;
    } else |e| o.init_err = e;
    o.written = if (out_copy != null) fw.end else dw.fullCount();
    if (out_copy) |c| c.* = fw;
    return o;
}

fn hsMsg(buf: []u8, typ: tls.HandshakeType, body: []const u8) []const u8 {
    buf[0] = @backingInt(typ);
    std.mem.writeInt(u24, buf[1..4], @intCast(body.len), .big);
    @memcpy(buf[4..][0..body.len], body);
    return buf[0 .. 4 + body.len];
}

/// Where `putRecord` notes record offsets (the template being built).
var cur_records: []usize = &tm.f13_records;
var cur_nrecords: *usize = &tm.f13_nrecords;

fn putRecord(w: *Writer, ct: tls.ContentType, body: []const u8) void {
    cur_records[cur_nrecords.*] = w.end;
    cur_nrecords.* += 1;
    w.writeByte(@backingInt(ct)) catch unreachable;
    w.writeAll(&.{ 3, 3 }) catch unreachable;
    w.writeInt(u16, @intCast(body.len), .big) catch unreachable;
    w.writeAll(body) catch unreachable;
}

fn putEncrypted(w: *Writer, key: [16]u8, iv: [12]u8, seq: u64, ct: tls.ContentType, msg: []const u8) void {
    var inner: [16385]u8 = undefined;
    @memcpy(inner[0..msg.len], msg);
    inner[msg.len] = @backingInt(ct);
    const n = msg.len + 1;
    var rec: [16385 + 16]u8 = undefined;
    var header: [5]u8 = .{ @backingInt(tls.ContentType.application_data), 3, 3, 0, 0 };
    std.mem.writeInt(u16, header[3..5], @intCast(n + 16), .big);
    var nonce = iv;
    var seq_be: [8]u8 = undefined;
    std.mem.writeInt(u64, &seq_be, seq, .big);
    for (nonce[4..], seq_be) |*b, s| b.* ^= s;
    Aead.encrypt(rec[0..n], rec[n..][0..16], inner[0..n], &header, nonce, key);
    putRecord(w, .application_data, rec[0 .. n + 16]);
}

fn ensureTemplates() !void {
    if (tm_ready) return;
    tm = .{};
    for (&tm.entropy, 0..) |*b, i| b.* = @truncate(i *% 37 +% 11);

    // The ClientHello this entropy produces: an empty server.
    var hello_copy: Writer = undefined;
    const e = runClient("", &hello_copy);
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), e.init_err);
    const client_hello = hello_copy.buffered();
    tm.hello_len = client_hello.len;
    const session_echo = tm.entropy[32..64];
    const client_x25519 = X25519.KeyPair.generateDeterministic(tm.entropy[208..240].*);
    const srv_sk: [32]u8 = @as([32]u8, @splat(0x5c));
    const srv_pub = X25519.recoverPublicKey(srv_sk);
    const server_rand: [32]u8 = @as([32]u8, @splat(0x77));

    // ── TLS 1.3 ─────────────────────────────────────────────────────────────
    var sh: [128]u8 = undefined;
    var shw = Writer.fixed(&sh);
    shw.writeByte(@backingInt(tls.HandshakeType.server_hello)) catch unreachable;
    shw.writeInt(u24, 0, .big) catch unreachable; // patched
    shw.writeInt(u16, 0x0303, .big) catch unreachable;
    shw.writeAll(&server_rand) catch unreachable;
    shw.writeByte(32) catch unreachable;
    shw.writeAll(session_echo) catch unreachable;
    shw.writeInt(u16, @backingInt(tls.CipherSuite.AES_128_GCM_SHA256), .big) catch unreachable;
    shw.writeByte(0) catch unreachable;
    shw.writeInt(u16, 6 + 4 + 4 + 32, .big) catch unreachable;
    shw.writeInt(u16, @backingInt(tls.ExtensionType.supported_versions), .big) catch unreachable;
    shw.writeInt(u16, 2, .big) catch unreachable;
    shw.writeInt(u16, 0x0304, .big) catch unreachable;
    shw.writeInt(u16, @backingInt(tls.ExtensionType.key_share), .big) catch unreachable;
    shw.writeInt(u16, 4 + 32, .big) catch unreachable;
    shw.writeInt(u16, @backingInt(tls.NamedGroup.x25519), .big) catch unreachable;
    shw.writeInt(u16, 32, .big) catch unreachable;
    shw.writeAll(&srv_pub) catch unreachable;
    std.mem.writeInt(u24, sh[1..4], @intCast(shw.end - 4), .big);
    const server_hello = sh[0..shw.end];

    cur_records = &tm.f13_records;
    cur_nrecords = &tm.f13_nrecords;
    var th0 = Sha256.init(.{});
    th0.update(client_hello[tls.record_header_len..]);
    tm.f13_len = try buildFlight13(&tm.f13, "", th0, server_hello, srv_sk, client_x25519.public_key, .{});
    tm.th0 = th0;
    tm.server_hello_len = server_hello.len;
    @memcpy(tm.server_hello[0..server_hello.len], server_hello);

    // The same after a cookie HRR: the client's two hellos, then the flight
    // over message_hash(CH1) ‖ HRR ‖ CH2.
    {
        var hrr_buf: [256]u8 = undefined;
        var hw = Writer.fixed(&hrr_buf);
        const cookie = "fuzz-cookie-0123";
        hw.writeAll(&.{ 22, 3, 3 }) catch unreachable;
        hw.writeInt(u16, 0, .big) catch unreachable; // patched
        hw.writeByte(@backingInt(tls.HandshakeType.server_hello)) catch unreachable;
        hw.writeInt(u24, 0, .big) catch unreachable; // patched
        hw.writeInt(u16, 0x0303, .big) catch unreachable;
        hw.writeAll(&tls.hello_retry_request_sequence) catch unreachable;
        hw.writeByte(32) catch unreachable;
        hw.writeAll(session_echo) catch unreachable;
        hw.writeInt(u16, @backingInt(tls.CipherSuite.AES_128_GCM_SHA256), .big) catch unreachable;
        hw.writeByte(0) catch unreachable;
        hw.writeInt(u16, 6 + 4 + 2 + cookie.len, .big) catch unreachable;
        hw.writeAll(&.{ 0, 43, 0, 2, 3, 4 }) catch unreachable; // supported_versions: 1.3
        hw.writeInt(u16, @backingInt(tls.ExtensionType.cookie), .big) catch unreachable;
        hw.writeInt(u16, 2 + cookie.len, .big) catch unreachable;
        hw.writeInt(u16, cookie.len, .big) catch unreachable;
        hw.writeAll(cookie) catch unreachable;
        std.mem.writeInt(u16, hrr_buf[3..5], @intCast(hw.end - 5), .big);
        std.mem.writeInt(u24, hrr_buf[6..9], @intCast(hw.end - 9), .big);
        const hrr_record = hrr_buf[0..hw.end];
        var two: Writer = undefined;
        const e2 = runClient(hrr_record, &two);
        try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), e2.init_err);
        const ch2 = two.buffered()[tm.hello_len + tls.record_header_len ..];
        var h1: [32]u8 = undefined;
        Sha256.hash(client_hello[tls.record_header_len..], &h1, .{});
        var thh = Sha256.init(.{});
        thh.update(&.{ @backingInt(tls.HandshakeType.message_hash), 0, 0, 32 });
        thh.update(&h1);
        thh.update(hrr_record[tls.record_header_len..]);
        thh.update(ch2);
        cur_records = &tm.f13h_records;
        cur_nrecords = &tm.f13h_nrecords;
        tm.f13h_records[0] = 0;
        tm.f13h_nrecords = 1;
        tm.f13h_len = try buildFlight13(&tm.f13h, hrr_record, thh, server_hello, srv_sk, client_x25519.public_key, .{});
        cur_records = &tm.f13_records;
        cur_nrecords = &tm.f13_nrecords;
    }

    // ── TLS 1.2 (plaintext until the server's Finished, which never comes) ──
    tm_ready = true;
    tm.f12_len = try buildFlight12(&tm.f12, .{});
}

/// A TLS 1.2 server flight (ServerHello, Certificate, ServerKeyExchange,
/// ServerHelloDone), with the variations the regression tests need.
const V12 = struct {
    random: [32]u8 = @splat(0x77),
    /// ServerHello extensions block content (without its length); none if "".
    sh_exts: []const u8 = "",
    /// A CertificateStatus after the Certificate.
    cert_status: bool = false,
    /// A CertificateRequest (ecdsa_sign, ecdsa_secp256r1_sha256) before ServerHelloDone.
    cert_request: bool = false,
    /// As `V13.leaf`.
    leaf: bool = false,
};

fn buildFlight12(out: []u8, v: V12) !usize {
    var body: [2048]u8 = undefined;
    const der = if (v.leaf) leaf_cert_der else server_cert_der;
    const client_rand = tm.entropy[0..32];
    const srv_pub = X25519.recoverPublicKey(@as([32]u8, @splat(0x5c)));
    const kp = try Es256.KeyPair.fromSecretKey(try Es256.SecretKey.fromBytes(if (v.leaf) pkcs8Scalar(leaf_key_der) else server_key_der[7..39].*));
    var sig_der: [Es256.Signature.der_encoded_length_max]u8 = undefined;
    var w12 = Writer.fixed(out);
    var m12: [1024]u8 = undefined;
    var bw = Writer.fixed(&body);
    bw.writeInt(u16, 0x0303, .big) catch unreachable;
    bw.writeAll(&v.random) catch unreachable;
    bw.writeByte(0) catch unreachable; // no session id
    // The certificate's key is P-256, so the suite is ECDHE_ECDSA (RFC 8422
    // §5.3; the client checks the pairing since 2026-10-13 -- std accepted
    // ECDHE_RSA here).
    bw.writeInt(u16, @backingInt(tls.CipherSuite.ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), .big) catch unreachable;
    bw.writeByte(0) catch unreachable;
    if (v.sh_exts.len > 0) {
        bw.writeInt(u16, @intCast(v.sh_exts.len), .big) catch unreachable;
        bw.writeAll(v.sh_exts) catch unreachable;
    }
    putPlain(&w12, hsMsg(&m12, .server_hello, body[0..bw.end]));

    bw = Writer.fixed(&body);
    bw.writeInt(u24, @intCast(3 + der.len), .big) catch unreachable;
    bw.writeInt(u24, @intCast(der.len), .big) catch unreachable;
    bw.writeAll(der) catch unreachable;
    putPlain(&w12, hsMsg(&m12, .certificate, body[0..bw.end]));
    if (v.cert_status) putPlain(&w12, hsMsg(&m12, @fromBackingInt(22), &.{ 1, 0, 0, 2, 0x30, 0x00 }));

    var params: [3 + 1 + 32]u8 = undefined;
    params[0] = 3;
    std.mem.writeInt(u16, params[1..3], @backingInt(tls.NamedGroup.x25519), .big);
    params[3] = 32;
    params[4..][0..32].* = srv_pub;
    var to_sign: [32 + 32 + params.len]u8 = undefined;
    to_sign[0..32].* = client_rand.*;
    to_sign[32..64].* = v.random;
    to_sign[64..].* = params;
    const sig12 = (try kp.sign(&to_sign, null)).toDer(&sig_der);
    bw = Writer.fixed(&body);
    bw.writeAll(&params) catch unreachable;
    bw.writeInt(u16, @backingInt(tls.SignatureScheme.ecdsa_secp256r1_sha256), .big) catch unreachable;
    bw.writeInt(u16, @intCast(sig12.len), .big) catch unreachable;
    bw.writeAll(sig12) catch unreachable;
    putPlain(&w12, hsMsg(&m12, .server_key_exchange, body[0..bw.end]));
    // certificate_types [ecdsa_sign], signature algorithms [0x0403], no CAs
    if (v.cert_request) putPlain(&w12, hsMsg(&m12, .certificate_request, &.{ 1, 64, 0, 2, 4, 3, 0, 0 }));
    putPlain(&w12, hsMsg(&m12, .server_hello_done, ""));
    return w12.end;
}

/// The TLS 1.3 server flight after `prefix` (records already sent) over the
/// transcript `th0` (everything before the ServerHello): ServerHello, CCS,
/// EncryptedExtensions, Certificate, CertificateVerify, Finished, then the
/// application stream. Returns its length in `out`.
/// Deliberately broken flights for the regression tests (audit 2026-10-26).
const V13 = struct {
    /// The server Finished's verify_data off by one bit (still encrypted right).
    bad_finished: bool = false,
    /// A CertificateRequest after the Certificate (RFC 8446 §4.3.2: before it).
    cr_after_cert: bool = false,
    /// ChangeCipherSpec records after the ServerHello (1 is the
    /// middlebox-compatibility one) and after the EncryptedExtensions.
    ccs_after_sh: usize = 1,
    ccs_after_ee: usize = 0,
    /// mutation 2026-11-28: the server's certificate is `leaf.pem` (SAN good.example.test), not the
    /// SAN-less client-p256 one.
    leaf: bool = false,
    /// mutation 2026-11-28: the EncryptedExtensions' extensions block (with its length).
    ee: []const u8 = &.{ 0, 0 },
    /// mutation 2026-11-28: empty handshake records after the EncryptedExtensions' record.
    empties: usize = 0,
    /// mutation 2026-11-28: this many first octets of the Certificate ride in the EncryptedExtensions'
    /// record, the rest in the next; and the same for the CertificateVerify after the Certificate.
    frag_cert: usize = 0,
    frag_cv: usize = 0,
    /// mutation 2026-11-28: a CertificateRequest (context "", signature_algorithms [ecdsa_secp256r1_sha256])
    /// right after the EncryptedExtensions, in its record (RFC 8446 §4.3.2).
    cr_before_cert: bool = false,
    /// That CertificateRequest's body.
    cr_body: []const u8 = &.{ 0, 0, 8, 0, 13, 0, 4, 0, 2, 4, 3 },
    /// The extensions of the leaf's CertificateEntry, and of a second entry
    /// (the same certificate again) when not null.
    entry_exts: []const u8 = "",
    entry_exts2: ?[]const u8 = null,
    /// Zero octets of padding in the EncryptedExtensions' record.
    ee_pad: usize = 0,
    /// `longCertificate`, over two records, the CertificateVerify sharing
    /// the second.
    long_cert: bool = false,
    /// A cleartext handshake record between those two.
    cleartext_inside: bool = false,
    /// The PSK that the ServerHello takes. (The certificate comes all the
    /// same, which the client refuses: to here, the flight was good.)
    psk: ?[32]u8 = null,
};

/// mutation 2026-11-28: handshake bytes waiting for the next encrypted record.
const Pending = struct {
    buf: [8192]u8 = undefined,
    len: usize = 0,

    fn add(p: *Pending, bytes: []const u8) void {
        @memcpy(p.buf[p.len..][0..bytes.len], bytes);
        p.len += bytes.len;
    }

    fn flush(p: *Pending, w: *Writer, key: [16]u8, iv: [12]u8, seq: *u64) void {
        if (p.len == 0) return;
        putEncrypted(w, key, iv, seq.*, .handshake, p.buf[0..p.len]);
        seq.* += 1;
        p.len = 0;
    }
};

const leaf_cert_der = derFromPem(@embedFile("testdata/leaf.pem"));
const leaf_key_der = derFromPem(@embedFile("testdata/leaf.key.pem"));

/// The P-256 scalar of a PKCS#8 key.
fn pkcs8Scalar(der: []const u8) [32]u8 {
    const marker = [_]u8{ 0x04, 0x20 };
    const at = std.mem.find(u8, der, &marker).?;
    return der[at + 2 ..][0..32].*;
}

fn buildFlight13(out: []u8, prefix: []const u8, th0: Sha256, server_hello: []const u8, srv_sk: [32]u8, client_x25519_pub: [32]u8, v: V13) !usize {
    var th = th0;
    th.update(server_hello);
    const hello_hash = th.peek();
    const shared = try X25519.scalarmult(srv_sk, client_x25519_pub);
    const zeroes = @as([32]u8, @splat(0));
    const early = Hkdf.extract(&[1]u8{0}, &(v.psk orelse zeroes));
    const empty = tls.emptyHash(Sha256);
    const hs_derived = tls.hkdfExpandLabel(Hkdf, early, "derived", &empty, 32);
    const hs = Hkdf.extract(&hs_derived, &shared);
    const s_ts = tls.hkdfExpandLabel(Hkdf, hs, "s hs traffic", &hello_hash, 32);
    const key = tls.hkdfExpandLabel(Hkdf, s_ts, "key", "", 16);
    const iv = tls.hkdfExpandLabel(Hkdf, s_ts, "iv", "", 12);

    var w13 = Writer.fixed(out);
    w13.writeAll(prefix) catch unreachable;
    putRecord(&w13, .handshake, server_hello);
    for (0..v.ccs_after_sh) |_| putRecord(&w13, .change_cipher_spec, &.{1});
    var buf: [2048]u8 = undefined;
    var body: [2048]u8 = undefined;
    var cert_buf: [2048]u8 = undefined;
    var pend: Pending = .{};
    var seq: u64 = 0;
    const ee = hsMsg(&buf, .encrypted_extensions, v.ee);
    th.update(ee);
    var cr_buf: [32]u8 = undefined;
    const cr_early = if (v.cr_before_cert) hsMsg(&cr_buf, .certificate_request, v.cr_body) else cr_buf[0..0];
    th.update(cr_early);

    const der = if (v.leaf) leaf_cert_der else server_cert_der;
    var cw = Writer.fixed(&body);
    cw.writeAll(&.{ 0, 0, 0, 0 }) catch unreachable; // context "", list length patched
    for ([_]?[]const u8{ v.entry_exts, v.entry_exts2 }) |entry| {
        const exts = entry orelse break;
        cw.writeInt(u24, @intCast(der.len), .big) catch unreachable;
        cw.writeAll(der) catch unreachable;
        cw.writeInt(u16, @intCast(exts.len), .big) catch unreachable;
        cw.writeAll(exts) catch unreachable;
    }
    std.mem.writeInt(u24, body[1..4], @intCast(cw.end - 4), .big);
    const L = struct {
        var cert: [long_entries * long_extra + 1024]u8 = undefined;
    };
    const cert = if (v.long_cert) longCertificate(&L.cert, true) else hsMsg(&cert_buf, .certificate, body[0..cw.end]);
    th.update(cert);

    pend.add(ee);
    pend.add(cr_early);
    if (v.frag_cert != 0) pend.add(cert[0..v.frag_cert]);
    if (v.ee_pad != 0) {
        const S = struct {
            var inner: [tls.max_ciphertext_len]u8 = undefined;
            var rec: [tls.max_ciphertext_len]u8 = undefined;
        };
        const n = pend.len + 1 + v.ee_pad;
        @memset(S.inner[0..n], 0);
        @memcpy(S.inner[0..pend.len], pend.buf[0..pend.len]);
        S.inner[pend.len] = @backingInt(tls.ContentType.handshake);
        var header: [5]u8 = .{ @backingInt(tls.ContentType.application_data), 3, 3, 0, 0 };
        std.mem.writeInt(u16, header[3..5], @intCast(n + 16), .big);
        Aead.encrypt(S.rec[0..n], S.rec[n..][0..16], S.inner[0..n], &header, iv, key); // sequence 0
        putRecord(&w13, .application_data, S.rec[0 .. n + 16]);
        pend.len = 0;
        seq = 1;
    }
    pend.flush(&w13, key, iv, &seq);
    for (0..v.ccs_after_ee) |_| putRecord(&w13, .change_cipher_spec, &.{1});
    for (0..v.empties) |_| {
        putEncrypted(&w13, key, iv, seq, .handshake, "");
        seq += 1;
    }
    if (v.long_cert) {
        const chunk = v.frag_cert + 18000;
        putEncrypted(&w13, key, iv, seq, .handshake, cert[v.frag_cert..][0..9000]);
        seq += 1;
        putEncrypted(&w13, key, iv, seq, .handshake, cert[v.frag_cert + 9000 .. chunk]);
        seq += 1;
        if (v.cleartext_inside) putPlain(&w13, "\x0b\x00\x00\x00");
        pend.add(cert[chunk..]);
    } else pend.add(cert[v.frag_cert..]);
    if (v.cr_after_cert) {
        pend.flush(&w13, key, iv, &seq);
        // context "", signature_algorithms [ecdsa_secp256r1_sha256]
        const cr = hsMsg(&buf, .certificate_request, &.{ 0, 0, 8, 0, 13, 0, 4, 0, 2, 4, 3 });
        th.update(cr);
        putEncrypted(&w13, key, iv, seq, .handshake, cr);
        seq += 1;
    }

    const kp = try Es256.KeyPair.fromSecretKey(try Es256.SecretKey.fromBytes(if (v.leaf) pkcs8Scalar(leaf_key_der) else server_key_der[7..39].*));
    const signed = strRepeat(" ", 64) ++ "TLS 1.3, server CertificateVerify\x00";
    var cv_msg: [signed.len + 32]u8 = undefined;
    cv_msg[0..signed.len].* = signed.*;
    cv_msg[signed.len..].* = th.peek();
    var sig_der: [Es256.Signature.der_encoded_length_max]u8 = undefined;
    const sig = (try kp.sign(&cv_msg, null)).toDer(&sig_der);
    std.mem.writeInt(u16, body[0..2], @backingInt(tls.SignatureScheme.ecdsa_secp256r1_sha256), .big);
    std.mem.writeInt(u16, body[2..4], @intCast(sig.len), .big);
    @memcpy(body[4..][0..sig.len], sig);
    const cv = hsMsg(&buf, .certificate_verify, body[0 .. 4 + sig.len]);
    th.update(cv);
    pend.add(cv[0..v.frag_cv]);
    // The CertificateVerify shares the long certificate's last record.
    if (!v.long_cert) pend.flush(&w13, key, iv, &seq);
    pend.add(cv[v.frag_cv..]);
    pend.flush(&w13, key, iv, &seq);

    const fin_key = tls.hkdfExpandLabel(Hkdf, s_ts, "finished", "", HmacSha256.key_length);
    var verify_data = tls.hmac(HmacSha256, &th.peek(), fin_key);
    if (v.bad_finished) verify_data[0] ^= 0x01;
    const fin = hsMsg(&buf, .finished, &verify_data);
    putEncrypted(&w13, key, iv, seq, .handshake, fin);
    th.update(fin);

    // The application stream: "ping", a KeyUpdate (nothing requested), "pong"
    // under the next key, close_notify.
    const ap_derived = tls.hkdfExpandLabel(Hkdf, hs, "derived", &empty, 32);
    const master = Hkdf.extract(&ap_derived, &zeroes);
    const s_ap = tls.hkdfExpandLabel(Hkdf, master, "s ap traffic", &th.peek(), 32);
    const akey = tls.hkdfExpandLabel(Hkdf, s_ap, "key", "", 16);
    const aiv = tls.hkdfExpandLabel(Hkdf, s_ap, "iv", "", 12);
    if (prefix.len == 0 and !tm_ready) { // the plain template's keys, not the HRR or a broken variant's
        tm.akey = akey;
        tm.aiv = aiv;
    }
    putEncrypted(&w13, akey, aiv, 0, .application_data, "ping");
    const ku = hsMsg(&buf, .key_update, &.{0});
    putEncrypted(&w13, akey, aiv, 1, .handshake, ku);
    const s_ap2 = tls.hkdfExpandLabel(Hkdf, s_ap, "traffic upd", "", 32);
    putEncrypted(&w13, tls.hkdfExpandLabel(Hkdf, s_ap2, "key", "", 16), tls.hkdfExpandLabel(Hkdf, s_ap2, "iv", "", 12), 0, .application_data, "pong");
    putEncrypted(&w13, tls.hkdfExpandLabel(Hkdf, s_ap2, "key", "", 16), tls.hkdfExpandLabel(Hkdf, s_ap2, "iv", "", 12), 1, .alert, &.{ 1, 0 });
    return w13.end;
}

fn putPlain(w: *Writer, msg: []const u8) void {
    w.writeByte(@backingInt(tls.ContentType.handshake)) catch unreachable;
    w.writeAll(&.{ 3, 3 }) catch unreachable;
    w.writeInt(u16, @intCast(msg.len), .big) catch unreachable;
    w.writeAll(msg) catch unreachable;
}

const FlightMark = Marker(enum {
    genuine_accepted,
    hrr_genuine_accepted,
    tls13_refused_mac,
    tls13_refused_hello,
    app_refused,
    tls12_took_flight,
    tls12_refused,
    alert,
    truncated,
    decode,
    raw,
});

/// True when `got` differs from a genuine TLS 1.3 flight only in the
/// ignored legacy_version octets of its cleartext records' headers (the
/// first `clear` records: ServerHello and CCS, with an HRR before them).
fn sameButVersions(got: []const u8, want: []const u8, records: []const usize, clear: usize) bool {
    if (got.len != want.len) return false;
    for (got, want, 0..) |a, b, i| {
        if (a == b) continue;
        var ignored = false;
        // Only cleartext records: an encrypted record's header is AAD.
        for (records[0..clear]) |r| {
            if (i == r + 1 or i == r + 2) ignored = true;
        }
        if (!ignored) return false;
    }
    return true;
}

pub fn fuzzFlight(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    try ensureTemplates();
    var buf: [6144]u8 = undefined;
    var kind: enum { f13, f13h, f12, alert, raw } = .raw;
    var n: usize = 0;
    if (S != fuzz_driver.Rng) {
        n = src.slice(&buf);
    } else switch (src.valueRangeAtMost(u8, 0, 11)) {
        0...4 => {
            kind = .f13;
            n = damage(src, &buf, tm.f13[0..tm.f13_len]);
        },
        10, 11 => {
            kind = .f13h;
            n = damage(src, &buf, tm.f13h[0..tm.f13h_len]);
        },
        5...7 => {
            kind = .f12;
            n = damage(src, &buf, tm.f12[0..tm.f12_len]);
        },
        8 => {
            kind = .alert;
            const rec = [_]u8{ 0x15, 3, 3, 0, 2, src.value(u8), src.value(u8) };
            n = damage(src, &buf, &rec);
        },
        else => n = src.slice(&buf),
    }
    const o = runClient(buf[0..n], null);
    const err: ?anyerror = if (o.init_err) |e| e else o.read_err;
    const same = switch (kind) {
        .f13 => sameButVersions(buf[0..n], tm.f13[0..tm.f13_len], &tm.f13_records, 2),
        .f13h => sameButVersions(buf[0..n], tm.f13h[0..tm.f13h_len], &tm.f13h_records, 3),
        else => false,
    };
    if (err == null) {
        // Established and read to a clean close_notify: only the genuine flight.
        if (!same or o.app_octets != 8) {
            std.debug.print("tlsclient-flight: a flight that is not the genuine one was ACCEPTED (kind {t}, {d} application octets)\n", .{ kind, o.app_octets });
            return error.DamagedFlightAccepted;
        }
        if (kind == .f13h) FlightMark.mark(.hrr_genuine_accepted) else FlightMark.mark(.genuine_accepted);
        return;
    }
    if (same) {
        std.debug.print("tlsclient-flight: the genuine flight was refused: {t}\n", .{err.?});
        return error.GenuineFlightRefused;
    }
    if (o.read_err != null) FlightMark.mark(.app_refused);
    if (o.init_err) |e| switch (e) {
        error.TlsBadRecordMac => FlightMark.mark(.tls13_refused_mac),
        error.TlsAlert => FlightMark.mark(.alert),
        error.TlsConnectionTruncated => FlightMark.mark(.truncated),
        error.TlsDecodeError => FlightMark.mark(.decode),
        else => if (kind == .f13 or kind == .f13h) FlightMark.mark(.tls13_refused_hello),
    };
    switch (kind) {
        .f12 => if (o.written > tm.hello_len) FlightMark.mark(.tls12_took_flight) else FlightMark.mark(.tls12_refused),
        .raw => FlightMark.mark(.raw),
        else => {},
    }
}

fn fuzzFlightSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzFlight(std.testing.Smith, smith, testing.allocator);
}

test "fuzz: a server's first flight, damaged, never panics and is never accepted" {
    try testing.fuzz({}, fuzzFlightSmith, .{});
}

test "fuzz driver: TLSCLIENT_FUZZ (flight)" {
    try fuzz_driver.run(fuzzFlight, .{ .prefix = "TLSCLIENT_FUZZ", .name = "tlsclient-flight", .scale = 10 });
}

test "fuzz harness: flight, 400 seeds, reaches every outcome" {
    try FlightMark.reach(fuzzFlight, "tlsclient-flight", 400);
}

test "the genuine flights: TLS 1.3 is accepted and read to close_notify, TLS 1.2 is taken up to the server's Finished" {
    try ensureTemplates();
    const o13 = runClient(tm.f13[0..tm.f13_len], null);
    try testing.expectEqual(@as(?anyerror, null), o13.init_err);
    try testing.expectEqual(@as(?anyerror, null), o13.read_err);
    try testing.expectEqual(@as(u64, 8), o13.app_octets); // "ping" + "pong", across a KeyUpdate
    // The same flight after a cookie HelloRetryRequest.
    const o13h = runClient(tm.f13h[0..tm.f13h_len], null);
    try testing.expectEqual(@as(?anyerror, null), o13h.init_err);
    try testing.expectEqual(@as(u64, 8), o13h.app_octets);
    try testing.expect(sink.hello_retry_request);
    const o12 = runClient(tm.f12[0..tm.f12_len], null);
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), o12.init_err);
    try testing.expect(o12.written > tm.hello_len);
}

// ── audit 2026-10-26: the server-message checks no test reached ─────────
// (each found as a surviving mutant; its number in the comment)

/// `msg` as one plaintext handshake record into `buf`.
fn plainRecord(buf: []u8, msg: []const u8) []const u8 {
    var w = Writer.fixed(buf);
    putPlain(&w, msg);
    return buf[0..w.end];
}

/// The template TLS 1.3 ServerHello with `suite` and `extra` appended to its
/// extensions (the length fields patched).
fn serverHello13(buf: []u8, suite: tls.CipherSuite, extra: []const u8) []const u8 {
    const sh = tm.server_hello[0..tm.server_hello_len];
    @memcpy(buf[0..sh.len], sh);
    @memcpy(buf[sh.len..][0..extra.len], extra);
    const n = sh.len + extra.len;
    // msg type(1) len(3) version(2) random(32) sid(33): suite at 71, compression 73, ext len 74.
    std.mem.writeInt(u16, buf[71..73], @backingInt(suite), .big);
    std.mem.writeInt(u24, buf[1..4], @intCast(n - 4), .big);
    std.mem.writeInt(u16, buf[74..76], @intCast(n - 76), .big);
    return buf[0..n];
}

fn scratchRecords() void {
    const S = struct {
        // Room for the handshake-budget flights' extra ChangeCipherSpecs.
        var records: [64]usize = undefined;
        var n: usize = 0;
    };
    S.n = 0;
    cur_records = &S.records;
    cur_nrecords = &S.n;
}

fn restoreRecords() void {
    cur_records = &tm.f13_records;
    cur_nrecords = &tm.f13_nrecords;
}

test "a TLS 1.3 server Finished with wrong verify_data is refused (audit mutant 59)" {
    // Damage inside the AEAD fails earlier; this flight is encrypted right
    // and only the HMAC is off.
    try ensureTemplates();
    scratchRecords();
    defer restoreRecords();
    var flight: [4096]u8 = undefined;
    const client_x25519 = X25519.KeyPair.generateDeterministic(tm.entropy[208..240].*);
    const n = try buildFlight13(&flight, "", tm.th0, tm.server_hello[0..tm.server_hello_len], @splat(0x5c), client_x25519.public_key, .{ .bad_finished = true });
    try testing.expectEqual(@as(?anyerror, error.TlsDecryptError), runClient(flight[0..n], null).init_err);
}

test "a TLS 1.3 CertificateRequest after the Certificate is unexpected_message (audit mutant 62)" {
    try ensureTemplates();
    scratchRecords();
    defer restoreRecords();
    var flight: [4096]u8 = undefined;
    const client_x25519 = X25519.KeyPair.generateDeterministic(tm.entropy[208..240].*);
    const n = try buildFlight13(&flight, "", tm.th0, tm.server_hello[0..tm.server_hello_len], @splat(0x5c), client_x25519.public_key, .{ .cr_after_cert = true });
    try testing.expectEqual(@as(?anyerror, error.TlsUnexpectedMessage), runClient(flight[0..n], null).init_err);
}

test "handshake budget: 16 ChangeCipherSpecs in a row are ignored, the 17th is unexpected_message (Go maxUselessRecords)" {
    try ensureTemplates();
    scratchRecords();
    defer restoreRecords();
    var flight: [8192]u8 = undefined;
    const client_x25519 = X25519.KeyPair.generateDeterministic(tm.entropy[208..240].*);
    const sh = tm.server_hello[0..tm.server_hello_len];
    // 16 after the ServerHello: accepted.
    scratchRecords();
    var n = try buildFlight13(&flight, "", tm.th0, sh, @splat(0x5c), client_x25519.public_key, .{ .ccs_after_sh = 16 });
    try testing.expectEqual(@as(?anyerror, null), runClient(flight[0..n], null).init_err);
    // 17: refused.
    scratchRecords();
    n = try buildFlight13(&flight, "", tm.th0, sh, @splat(0x5c), client_x25519.public_key, .{ .ccs_after_sh = 17 });
    try testing.expectEqual(@as(?anyerror, error.TlsUnexpectedMessage), runClient(flight[0..n], null).init_err);
    // 16, a handshake record, 16 more: the count restarts at handshake bytes.
    scratchRecords();
    n = try buildFlight13(&flight, "", tm.th0, sh, @splat(0x5c), client_x25519.public_key, .{ .ccs_after_sh = 16, .ccs_after_ee = 16 });
    try testing.expectEqual(@as(?anyerror, null), runClient(flight[0..n], null).init_err);
    scratchRecords();
    n = try buildFlight13(&flight, "", tm.th0, sh, @splat(0x5c), client_x25519.public_key, .{ .ccs_after_sh = 16, .ccs_after_ee = 17 });
    try testing.expectEqual(@as(?anyerror, error.TlsUnexpectedMessage), runClient(flight[0..n], null).init_err);
}

test "a HelloRetryRequest naming a TLS 1.2 suite is illegal_parameter (audit mutant 29)" {
    try ensureTemplates();
    var rec: [300]u8 = undefined;
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(hrr(&rec, .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), null).init_err);
    // The same HRR with a TLS 1.3 suite is taken (the client answers, then
    // runs out of input): the refusal above is the suite's.
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(hrr(&rec, .AES_128_GCM_SHA256), null).init_err);
}

/// A HelloRetryRequest record (supported_versions 1.3 and a cookie) naming `suite`.
fn hrr(buf: []u8, suite: tls.CipherSuite) []const u8 {
    var w = Writer.fixed(buf);
    var body: [128]u8 = undefined;
    var bw = Writer.fixed(&body);
    bw.writeInt(u16, 0x0303, .big) catch unreachable;
    bw.writeAll(&tls.hello_retry_request_sequence) catch unreachable;
    bw.writeByte(32) catch unreachable;
    bw.writeAll(tm.entropy[32..64]) catch unreachable;
    bw.writeInt(u16, @backingInt(suite), .big) catch unreachable;
    bw.writeByte(0) catch unreachable;
    bw.writeAll(&.{ 0, 14, 0, 43, 0, 2, 3, 4, 0, 44, 0, 4, 0, 2, 0xab, 0xcd }) catch unreachable;
    var m: [160]u8 = undefined;
    putPlain(&w, hsMsg(&m, .server_hello, body[0..bw.end]));
    return buf[0..w.end];
}

test "a ServerHello pre_shared_key with no PSK offered is illegal_parameter (audit mutant 53)" {
    try ensureTemplates();
    var sh_buf: [256]u8 = undefined;
    var rec: [300]u8 = undefined;
    const msg = serverHello13(&sh_buf, .AES_128_GCM_SHA256, &.{ 0, 41, 0, 2, 0, 0 });
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(plainRecord(&rec, msg), null).init_err);
}

test "a TLS 1.3 ServerHello carrying a TLS 1.2-only extension is illegal_parameter (Go checkServerHelloOrHRR)" {
    // SessionTicket (35), extended_master_secret (23), renegotiation_info
    // (0xff01), ALPN (16), status_request (5), SCT (18): Go 1.26 refuses every
    // one in a 1.3 ServerHello, asked for or not (handshake_client_tls13.go).
    try ensureTemplates();
    var sh_buf: [256]u8 = undefined;
    var rec: [300]u8 = undefined;
    const extras = [_][]const u8{
        &.{ 0, 35, 0, 0 },
        &.{ 0, 23, 0, 0 },
        &.{ 0xff, 0x01, 0, 1, 0 },
        &.{ 0, 16, 0, 5, 0, 3, 2, 'h', '2' },
        &.{ 0, 5, 0, 0 },
        &.{ 0, 18, 0, 5, 0, 3, 0, 1, 0x42 }, // a well-formed list of one 1-byte SCT
    };
    for (extras) |extra| {
        const msg = serverHello13(&sh_buf, .AES_128_GCM_SHA256, extra);
        try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(plainRecord(&rec, msg), null).init_err);
    }
    // Control: the same ServerHello without the extension gets past the check
    // (and then runs out of input).
    const plain = serverHello13(&sh_buf, .AES_128_GCM_SHA256, "");
    const got: ?anyerror = runClient(plainRecord(&rec, plain), null).init_err;
    try testing.expect(got == null or got.? != error.TlsIllegalParameter);
}

test "an accepted PSK whose suite hash is not the ticket's is illegal_parameter (audit mutant 54)" {
    // RFC 8446 §4.2.11: the server must pick a suite of the PSK's hash.
    try ensureTemplates();
    var entries: [1]Client.ClientSession = undefined;
    var cache: Client.SessionCache = .init(&entries, null);
    defer cache.deinit();
    const e = cache.reserve("psk.test").?;
    e.hash = .sha384;
    e.psk = @splat(0x11);
    @memcpy(e.ticket_buf[0..4], "tkt!");
    e.ticket_len = 4;
    e.ticket_lifetime_s = 3600;
    e.received_ms = 0;
    e.usable = true;
    ov = .{ .host = "psk.test", .cache = &cache };
    defer ov = .{};
    var sh_buf: [256]u8 = undefined;
    var rec: [300]u8 = undefined;
    // selected_identity 0 under AES_128_GCM_SHA256 (SHA-256) for a SHA-384 ticket.
    const msg = serverHello13(&sh_buf, .AES_128_GCM_SHA256, &.{ 0, 41, 0, 2, 0, 0 });
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(plainRecord(&rec, msg), null).init_err);
}

test "TLS 1.2: both downgrade sentinels in the ServerHello random are refused by a TLS 1.3 client (audit mutants 32, 33)" {
    try ensureTemplates();
    var flight: [4096]u8 = undefined;
    inline for (.{ "DOWNGRD\x00", "DOWNGRD\x01" }) |tail| {
        var r: [32]u8 = @splat(0x77);
        @memcpy(r[24..32], tail);
        const n = try buildFlight12(&flight, .{ .random = r });
        try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(flight[0..n], null).init_err);
    }
    // ... and the genuine random goes past the ServerHello.
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(tm.f12[0..tm.f12_len], null).init_err);
}

test "TLS 1.2 ServerHello to a client offering only TLS 1.3 is illegal_parameter (audit mutant 30)" {
    try ensureTemplates();
    ov = .{ .min_version = .tls_1_3 };
    defer ov = .{};
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(tm.f12[0..tm.f12_len], null).init_err);
}

test "TLS 1.2 ServerKeyExchange with a group the client did not list is illegal_parameter (audit mutant 34)" {
    try ensureTemplates();
    ov = .{ .groups = &.{.secp256r1}, .key_share = &.{.secp256r1} };
    defer ov = .{};
    // The template's ServerKeyExchange is X25519.
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(tm.f12[0..tm.f12_len], null).init_err);
}

test "TLS 1.2 ServerHello with the ALPN extension twice is illegal_parameter (audit mutant 35)" {
    try ensureTemplates();
    ov = .{ .alpn = &.{"h2"} };
    defer ov = .{};
    var flight: [4096]u8 = undefined;
    const alpn = [_]u8{ 0, 16, 0, 5, 0, 3, 2, 'h', '2' };
    const once = try buildFlight12(&flight, .{ .sh_exts = &alpn });
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(flight[0..once], null).init_err);
    const twice = try buildFlight12(&flight, .{ .sh_exts = &(alpn ++ alpn) });
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(flight[0..twice], null).init_err);
}

test "TLS 1.2 CertificateStatus without the ServerHello's status_request is unexpected_message (audit mutant 48)" {
    try ensureTemplates();
    var flight: [4096]u8 = undefined;
    const n = try buildFlight12(&flight, .{ .cert_status = true });
    try testing.expectEqual(@as(?anyerror, error.TlsUnexpectedMessage), runClient(flight[0..n], null).init_err);
}

test "TLS 1.2 CertificateRequest with no credential: an empty Certificate, no CertificateVerify (audit mutants 45, 46)" {
    try ensureTemplates();
    var flight: [4096]u8 = undefined;
    const n = try buildFlight12(&flight, .{ .cert_request = true });
    var copy: Writer = undefined;
    const o = runClient(flight[0..n], &copy);
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), o.init_err);
    const sent = copy.buffered()[tm.hello_len..];
    // Certificate (empty list) in its own record, then ClientKeyExchange: no
    // CertificateVerify (type 15) anywhere in the plaintext the client sent.
    try testing.expect(std.mem.find(u8, sent, "\x0b\x00\x00\x03\x00\x00\x00") != null);
    try testing.expectEqual(0, info.localCertificates().?.len);
    // With a credential the chain it sends is what `localCertificates` says.
    ov.select = .{ .select = selectP256 };
    defer ov = .{};
    var copy2: Writer = undefined;
    _ = runClient(flight[0..n], &copy2);
    try testing.expectEqual(1, info.localCertificates().?.len);
    try testing.expectEqualSlices(u8, server_cert_der, info.localCertificates().?[0]);
    var i: usize = 0;
    while (i + 5 <= sent.len) {
        const len = std.mem.readInt(u16, sent[i + 3 ..][0..2], .big);
        if (sent[i] == @backingInt(tls.ContentType.handshake)) try testing.expect(sent[i + 5] != 15);
        if (sent[i] == @backingInt(tls.ContentType.change_cipher_spec)) break;
        i += 5 + len;
    }
}

test "a host name over 255 bytes is HostNameInvalid before anything is written (review F5, 2026-10-26)" {
    // It reached `hello.write(...) catch unreachable` (a panic) once the
    // hello buffer ran out, and an `@intCast` to u16 beyond 64 KiB.
    const long: [256]u8 = @splat('a');
    var reader = Reader.fixed(&in_buf);
    reader.end = 0;
    var w = Writer.fixed(&out_buf);
    const opts: Client.Options = .{
        .host = .{ .explicit = &long },
        .ca = .no_verification,
        .write_buffer = &write_buf,
        .read_buffer = &read_buf,
        .entropy = &tm.entropy,
        .realtime_now = .{ .nanoseconds = 0 },
    };
    try testing.expectError(error.HostNameInvalid, Client.initInto(&sink, &reader, &w, opts));
    try testing.expectEqual(@as(usize, 0), w.end);
    var ok_reader = Reader.fixed(&in_buf);
    ok_reader.end = 0;
    var w2 = Writer.fixed(&out_buf);
    var opts255 = opts;
    opts255.host = .{ .explicit = long[0..255] };
    try testing.expect(Client.initInto(&sink, &ok_reader, &w2, opts255) != error.HostNameInvalid);
}

test "a ServerHello key_share for a group we sent no share for is illegal_parameter, even X25519 inside the hybrid (review F4, 2026-10-26)" {
    // With only the X25519MLKEM768 share sent, the X25519 key pair still
    // exists (it is the hybrid's second half), and a ServerHello choosing
    // plain X25519 was accepted -- RFC 8446 §4.2.8 wants illegal_parameter.
    try ensureTemplates();
    ov = .{ .key_share = &.{.x25519_ml_kem768} };
    defer ov = .{};
    const o = runClient(tm.f13[0..tm.f13_len], null);
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), o.init_err);
}

/// A plain ServerHello record whose key_share is `group` with `share`: the
/// template's X25519 share (its last 40 bytes) replaced.
fn serverHelloShare(buf: []u8, group: tls.NamedGroup, share: []const u8) []const u8 {
    const sh = tm.server_hello[0 .. tm.server_hello_len - 40];
    var hs: [1300]u8 = undefined;
    @memcpy(hs[0..sh.len], sh);
    var n = sh.len;
    std.mem.writeInt(u16, hs[n..][0..2], @backingInt(tls.ExtensionType.key_share), .big);
    std.mem.writeInt(u16, hs[n + 2 ..][0..2], @intCast(4 + share.len), .big);
    std.mem.writeInt(u16, hs[n + 4 ..][0..2], @backingInt(group), .big);
    std.mem.writeInt(u16, hs[n + 6 ..][0..2], @intCast(share.len), .big);
    @memcpy(hs[n + 8 ..][0..share.len], share);
    n += 8 + share.len;
    std.mem.writeInt(u24, hs[1..4], @intCast(n - 4), .big);
    std.mem.writeInt(u16, hs[74..76], @intCast(n - 76), .big);
    return plainRecord(buf, hs[0..n]);
}

test "X25519MLKEM768 ServerHello share: exactly 1088 + 32 bytes, else illegal_parameter (delta audit 2026-11-01, mlkem switch)" {
    try ensureTemplates();
    var share: [1088 + 32 + 1]u8 = undefined;
    for (&share, 0..) |*b, i| b.* = @truncate(i *% 7 +% 3);
    var rec: [1400]u8 = undefined;
    // One byte short and one byte long: refused before any decapsulation.
    for ([_]usize{ 1088 + 31, 1088 + 33 }) |len| {
        const r = serverHelloShare(&rec, .x25519_ml_kem768, share[0..len]);
        try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(r, null).init_err);
    }
    // The ML-KEM half alone, and an empty share.
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(serverHelloShare(&rec, .x25519_ml_kem768, share[0..1088]), null).init_err);
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(serverHelloShare(&rec, .x25519_ml_kem768, share[0..0]), null).init_err);
    // Positive control: the exact length is taken (ML-KEM garbage decapsulates
    // by implicit rejection; the handshake then runs out of input, no
    // illegal_parameter from the share).
    const ok = runClient(serverHelloShare(&rec, .x25519_ml_kem768, share[0..1120]), null);
    try testing.expect(ok.init_err != null and ok.init_err.? != error.TlsIllegalParameter);
}

test "X25519MLKEM768 ServerHello share: a low-order X25519 half is decrypt_error, not illegal_parameter (delta audit 2026-11-01)" {
    try ensureTemplates();
    var share: [1088 + 32]u8 = undefined;
    for (&share, 0..) |*b, i| b.* = @truncate(i *% 7 +% 3);
    @memset(share[1088..], 0); // the all-zero X25519 point: the DH result is all-zero
    var rec: [1400]u8 = undefined;
    try testing.expectEqual(@as(?anyerror, error.TlsDecryptFailure), runClient(serverHelloShare(&rec, .x25519_ml_kem768, &share), null).init_err);
}

test "ClientHello X25519MLKEM768 share: the ML-KEM-768 key of seed[0..64] (entropy 64..128), then the X25519 key (entropy 208..240) (delta audit 2026-11-01)" {
    try ensureTemplates();
    var hello: Writer = undefined;
    const saved_ov = ov;
    ov = .{};
    defer ov = saved_ov;
    const e = runClient("", &hello);
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), e.init_err);
    const mk = @import("mlkem").MLKem768.KeyPair.generateDeterministic(tm.entropy[64..128].*);
    const xk = X25519.KeyPair.generateDeterministic(tm.entropy[208..240].*);
    const want = mk.public_key.toBytes() ++ xk.public_key;
    try testing.expect(std.mem.find(u8, hello.buffered(), &want) != null);
}

test "a short or all-zero application record ends the read with an error, not an underflow (std bugs, TLSCLIENT_FUZZ 2026-10-13)" {
    try ensureTemplates();
    // The genuine handshake, up to its first application record (index 6:
    // SH, CCS, EE, Certificate, CertificateVerify, Finished).
    const hs_end = tm.f13_records[6];
    var input: [4096]u8 = undefined;
    @memcpy(input[0..hs_end], tm.f13[0..hs_end]);
    // A record shorter than the AEAD tag.
    const short = [_]u8{ 23, 3, 3, 0, 5, 1, 2, 3, 4, 5 };
    @memcpy(input[hs_end..][0..short.len], &short);
    const o1 = runClient(input[0 .. hs_end + short.len], null);
    try testing.expectEqual(@as(?anyerror, null), o1.init_err);
    // The Reader reports ReadFailed; the cause is kept in `read_err`.
    try testing.expectEqual(@as(?anyerror, error.ReadFailed), o1.read_err);
    try testing.expectEqual(@as(?Client.ReadError, error.TlsBadLength), sink.read_err);
    // A record whose plaintext is all zeros: authentic, but no content type.
    var w = Writer.fixed(input[hs_end..]);
    var rec_store: [12]usize = undefined;
    var nrec: usize = 0;
    cur_records = &rec_store;
    cur_nrecords = &nrec;
    defer {
        cur_records = &tm.f13_records;
        cur_nrecords = &tm.f13_nrecords;
    }
    var zeros: [8]u8 = @splat(0);
    putEncryptedRaw(&w, tm.akey, tm.aiv, 0, &zeros);
    const o2 = runClient(input[0 .. hs_end + w.end], null);
    try testing.expectEqual(@as(?anyerror, null), o2.init_err);
    try testing.expectEqual(@as(?anyerror, error.ReadFailed), o2.read_err);
    try testing.expectEqual(@as(?Client.ReadError, error.TlsUnexpectedMessage), sink.read_err);
}

/// The inner plaintext of a crafted post-handshake record: `msg` then the
/// handshake content type; returns the client's read error after it.
fn postHandshakeRecordError(msg: []const u8) !?Client.ReadError {
    try ensureTemplates();
    const hs_end = tm.f13_records[6];
    var input: [4096]u8 = undefined;
    @memcpy(input[0..hs_end], tm.f13[0..hs_end]);
    var inner: [64]u8 = undefined;
    @memcpy(inner[0..msg.len], msg);
    inner[msg.len] = @backingInt(tls.ContentType.handshake);
    var w = Writer.fixed(input[hs_end..]);
    var rec_store: [12]usize = undefined;
    var nrec: usize = 0;
    cur_records = &rec_store;
    cur_nrecords = &nrec;
    defer {
        cur_records = &tm.f13_records;
        cur_nrecords = &tm.f13_nrecords;
    }
    putEncryptedRaw(&w, tm.akey, tm.aiv, 0, inner[0 .. msg.len + 1]);
    const o = runClient(input[0 .. hs_end + w.end], null);
    try testing.expectEqual(@as(?anyerror, null), o.init_err);
    try testing.expectEqual(@as(?anyerror, error.ReadFailed), o.read_err);
    return sink.read_err;
}

test "a KeyUpdate with an empty or oversized body is a decode_error before any key is switched (std 0.17 check, ours missed it)" {
    // Negative control (fix reverted): body-less KeyUpdate read handshake[0]
    // out of bounds -- a panic in safe builds, UB in ReleaseFast.
    try testing.expectEqual(@as(?Client.ReadError, error.TlsDecodeError), try postHandshakeRecordError(&.{ 0x18, 0, 0, 0 }));
    try testing.expectEqual(@as(?Client.ReadError, error.TlsDecodeError), try postHandshakeRecordError(&.{ 0x18, 0, 0, 2, 0, 0 }));
    // Keys untouched: the failing record did not advance the read key.
    try testing.expectEqual(@as(u64, 1), sink.read_seq);
}

test "a handshake record shorter than a message header or empty is a decode_error, not an out-of-bounds read" {
    // Negative control (fix reverted): empty fragment indexed cleartext[0]
    // beyond the (zero-length) slice; 3 octets read cleartext[1..][0..3].
    try testing.expectEqual(@as(?Client.ReadError, error.TlsDecodeError), try postHandshakeRecordError(&.{}));
    try testing.expectEqual(@as(?Client.ReadError, error.TlsDecodeError), try postHandshakeRecordError(&.{ 0x18, 0, 0 }));
    // A second message with a truncated header after a (here empty, so
    // ignored) NewSessionTicket.
    try testing.expectEqual(@as(?Client.ReadError, error.TlsDecodeError), try postHandshakeRecordError(&.{ 0x04, 0, 0, 0, 0x18, 0 }));
    // Anything after a KeyUpdate in its record: RFC 8446 §5.1, messages do
    // not span a key change (no-panic sweep 2026-10-28, F8).
    try testing.expectEqual(@as(?Client.ReadError, error.TlsUnexpectedMessage), try postHandshakeRecordError(&.{ 0x18, 0, 0, 1, 0, 0x18, 0 }));
}

fn makeTls12() void {
    // The 1.3 session `sink` becomes a TLS 1.2 AES-128-GCM one with known keys.
    const Cipher = @FieldType(Client.ApplicationCipher, "AES_128_GCM_SHA256");
    sink.application_cipher = .{ .AES_128_GCM_SHA256 = @unionInit(Cipher, "tls_1_2", .{
        .client_write_MAC_key = @splat(0),
        .server_write_MAC_key = @splat(0),
        .client_write_key = @splat(0x11),
        .server_write_key = @splat(0x22),
        .client_write_IV = @splat(0x33),
        .server_write_IV = @splat(0x44),
        .client_salt = @splat(0),
    }) };
    sink.tls_version = .tls_1_2;
    sink.read_seq = 0;
}

test "a KeyUpdate on a TLS 1.2 connection is an unexpected_message, not a read of the inactive tls_1_3 union field" {
    // Negative control (fix reverted): `p.tls_1_3` while `tls_1_2` is active --
    // a panic in safe builds (and the decrypt of the cipher below would work).
    try ensureTemplates();
    const hs_end = tm.f13_records[6];
    var input: [4096]u8 = undefined;
    @memcpy(input[0..hs_end], tm.f13[0..hs_end]);
    // One TLS 1.2 AES-128-GCM handshake record: explicit nonce, ciphertext, tag.
    const key: [16]u8 = @splat(0x22);
    const explicit: [8]u8 = @splat(0x55);
    const plain = [_]u8{ 0x18, 0, 0, 1, 0 };
    var nonce: [12]u8 = undefined;
    nonce[0..4].* = @as([4]u8, @splat(0x44));
    nonce[4..].* = explicit;
    var ad: [13]u8 = undefined;
    std.mem.writeInt(u64, ad[0..8], 0, .big);
    ad[8..11].* = .{ @backingInt(tls.ContentType.handshake), 3, 3 };
    std.mem.writeInt(u16, ad[11..13], plain.len, .big);
    var ct: [plain.len]u8 = undefined;
    var tag: [16]u8 = undefined;
    Aead.encrypt(&ct, &tag, &plain, &ad, nonce, key);
    var w = Writer.fixed(input[hs_end..]);
    var body: [8 + plain.len + 16]u8 = undefined;
    body[0..8].* = explicit;
    body[8..][0..plain.len].* = ct;
    body[8 + plain.len ..][0..16].* = tag;
    w.writeAll(&.{ @backingInt(tls.ContentType.handshake), 3, 3 }) catch unreachable;
    w.writeInt(u16, body.len, .big) catch unreachable;
    w.writeAll(&body) catch unreachable;
    const o = runClientHook(input[0 .. hs_end + w.end], null, makeTls12);
    try testing.expectEqual(@as(?anyerror, null), o.init_err);
    try testing.expectEqual(@as(?anyerror, error.ReadFailed), o.read_err);
    try testing.expectEqual(@as(?Client.ReadError, error.TlsUnexpectedMessage), sink.read_err);
    // Control: the same record is authentic -- a plain TLS 1.2 KeyUpdate dies on
    // the type, not on a MAC failure (read_seq advanced past it).
    try testing.expectEqual(@as(u64, 1), sink.read_seq);
}

var big_in: [2 * Client.min_buffer_len]u8 = undefined;
var big_inner: [1 << 14 | 1]u8 = undefined;
var big_rec: [(1 << 14 | 1) + 16]u8 = undefined;

test "a full record with the caller's plaintext still buffered is record_overflow, not a write past read_buffer (audit 2026-10-19)" {
    // `readIndirect` decrypts a record in place after the plaintext the caller
    // has not consumed yet. std asserted room for the whole ciphertext there:
    // a `peek` of more than one record's worth, on a `min_buffer_len` read
    // buffer, met by a legal 2^14-octet record panicked in safe builds and
    // wrote past the buffer in ReleaseFast. Negative control (fix reverted):
    // the assert in `rebase` fires on the peek below.
    try ensureTemplates();
    const hs_end = tm.f13_records[6];
    @memcpy(big_in[0..hs_end], tm.f13[0..hs_end]);
    var w = Writer.fixed(big_in[hs_end..]);
    var rec_store: [12]usize = undefined;
    var nrec: usize = 0;
    cur_records = &rec_store;
    cur_nrecords = &nrec;
    defer {
        cur_records = &tm.f13_records;
        cur_nrecords = &tm.f13_nrecords;
    }
    // Record 0: 300 octets the caller keeps buffered.
    const small: [300]u8 = @splat('a');
    putEncrypted(&w, tm.akey, tm.aiv, 0, .application_data, &small);
    // Record 1: a legal full record, 2^14 octets of data + the content type.
    @memset(big_inner[0 .. 1 << 14], 'b');
    big_inner[1 << 14] = @backingInt(tls.ContentType.application_data);
    var header: [5]u8 = .{ @backingInt(tls.ContentType.application_data), 3, 3, 0, 0 };
    std.mem.writeInt(u16, header[3..5], big_rec.len, .big);
    var nonce = tm.aiv;
    nonce[11] ^= 1; // sequence 1
    Aead.encrypt(big_rec[0..big_inner.len], big_rec[big_inner.len..][0..16], &big_inner, &header, nonce, tm.akey);
    putRecord(&w, .application_data, &big_rec);

    var reader = Reader.fixed(big_in[0 .. hs_end + w.end]);
    var dw: Writer.Discarding = .init(&out_buf);
    try Client.initInto(&sink, &reader, &dw.writer, .{
        .host = .no_verification,
        .ca = .no_verification,
        .write_buffer = &write_buf,
        .read_buffer = &read_buf,
        .entropy = &tm.entropy,
        .realtime_now = .{ .nanoseconds = 0 },
        .key_share_groups = &flight_key_shares,
    });
    // Room after 300 buffered octets: min_buffer_len - 300 < 2^14 + 1.
    comptime std.debug.assert(Client.min_buffer_len - small.len < big_inner.len);
    try testing.expectError(error.ReadFailed, sink.reader.peek(small.len + 1));
    try testing.expectEqual(@as(?Client.ReadError, error.TlsRecordOverflow), sink.read_err);
    // Control: the same stream read without holding the first record back
    // delivers every octet (the full record itself is accepted).
    var reader2 = Reader.fixed(big_in[0 .. hs_end + w.end]);
    try Client.initInto(&sink, &reader2, &dw.writer, .{
        .host = .no_verification,
        .ca = .no_verification,
        .write_buffer = &write_buf,
        .read_buffer = &read_buf,
        .entropy = &tm.entropy,
        .realtime_now = .{ .nanoseconds = 0 },
        .allow_truncation_attacks = true,
        .key_share_groups = &flight_key_shares,
    });
    var got: usize = 0;
    while (sink.reader.peekGreedy(1)) |b| {
        got += b.len;
        sink.reader.toss(b.len);
    } else |e| {
        try testing.expectEqual(error.EndOfStream, e);
    }
    try testing.expectEqual(small.len + (1 << 14), got);
}

// ── competitor delta 2026-12-25: checks that rustls, BoringSSL and OpenSSL have and this client did not ──

/// `runClient` over the TLS 1.3 flight `v` with the ServerHello `sh`, for the
/// ClientHello the options in `ov` make.
fn runFlight13(sh: []const u8, v: V13) !Outcome {
    return runFlight13Copy(sh, v, null);
}

/// The same; `out_copy` as `runClient` has it.
fn runFlight13Copy(sh: []const u8, v: V13, out_copy: ?*Writer) !Outcome {
    const S = struct {
        var flight: [24 * 1024]u8 = undefined;
    };
    try ensureTemplates();
    scratchRecords();
    defer restoreRecords();
    const client_x25519 = X25519.KeyPair.generateDeterministic(tm.entropy[208..240].*);
    var sent: Writer = undefined;
    _ = runClient("", &sent);
    var th0 = Sha256.init(.{});
    th0.update(wireRecord(sent.buffered(), 0).?.body);
    const n = try buildFlight13(&S.flight, "", th0, sh, @splat(0x5c), client_x25519.public_key, v);
    // The second run is to make the same hello: with its early data, if any.
    if (ov.early_data != null) ov.cache.?.entries[0].max_early_data = early_max;
    return runClient(S.flight[0..n], out_copy);
}

const WireRecord = struct { type: tls.ContentType, body: []const u8 };

/// The record number `index` of what the client wrote.
fn wireRecord(wire: []const u8, index: usize) ?WireRecord {
    var rest = wire;
    var i: usize = 0;
    while (rest.len >= tls.record_header_len) : (i += 1) {
        const len = std.mem.readInt(u16, rest[3..5], .big);
        if (i == index) return .{ .type = @fromBackingInt(rest[0]), .body = rest[tls.record_header_len..][0..len] };
        rest = rest[tls.record_header_len + len ..];
    }
    return null;
}

// ── early data (0-RTT over TCP) against servers that answer it wrongly ───
// (The whole round trip is in `tlsserver`'s handshake tests and, against
// OpenSSL, in `interop_test.zig`.)

const early_max = 100;

/// Gives `text` and notes what it was asked for.
const EarlyGiver = struct {
    text: []const u8 = "early octets",
    asked: usize = 0,
    offer: Client.EarlyData.Offer = undefined,

    fn hook(g: *EarlyGiver) Client.EarlyData {
        return .{ .context = g, .give = give };
    }

    fn give(ctx: ?*anyopaque, offer: Client.EarlyData.Offer) []const u8 {
        const g: *EarlyGiver = @ptrCast(@alignCast(ctx.?));
        g.asked += 1;
        g.offer = offer;
        return g.text;
    }
};

/// The name in `leaf.pem`: some of these handshakes are full ones.
const early_host = "good.example.test";

/// A session of `early_host` in `cache` whose ticket takes early data.
fn earlySession(cache: *Client.SessionCache) *Client.ClientSession {
    const e = cache.reserve(early_host).?;
    e.hash = .sha256;
    e.psk = @splat(0x11);
    @memcpy(e.ticket_buf[0..4], "tkt!");
    e.ticket_len = 4;
    e.ticket_lifetime_s = 3600;
    e.received_ms = 0;
    e.usable = true;
    _ = e.setEarly(@backingInt(tls.CipherSuite.AES_128_GCM_SHA256), early_max, "");
    return e;
}

fn offersEarly(hello_record: []const u8) bool {
    return ech.findExt(hello_record, @backingInt(tls.ExtensionType.early_data)) != null;
}

test "early data: behind the ClientHello, under the session's key, once per ticket; refused by a full handshake that then goes on" {
    try ensureTemplates();
    var entries: [1]Client.ClientSession = undefined;
    var cache: Client.SessionCache = .init(&entries, null);
    defer cache.deinit();
    const e = earlySession(&cache);
    var g: EarlyGiver = .{};
    ov = .{ .host = early_host, .cache = &cache, .early_data = g.hook() };
    defer ov = .{};
    var sent: Writer = undefined;
    const o = try runFlight13Copy(tm.server_hello[0..tm.server_hello_len], .{ .leaf = true }, &sent);
    try testing.expectEqual(@as(?anyerror, null), o.init_err);
    try testing.expectEqual(@as(?anyerror, null), o.read_err);
    try testing.expectEqual(@as(u64, 8), o.app_octets);
    try testing.expectEqual(Client.EarlyDataStatus.rejected, sink.early_data);
    try testing.expect(!sink.did_resume);
    try testing.expectEqual(@as(usize, 2), g.asked); // one per run
    try testing.expectEqual(@as(u32, early_max), g.offer.max_len);
    try testing.expectEqual(@as(?[]const u8, null), g.offer.alpn_protocol);

    // ClientHello, ChangeCipherSpec, the data, and then the Finished: no second
    // ChangeCipherSpec and no EndOfEarlyData.
    const wire = sent.buffered();
    const first = wireRecord(wire, 0).?;
    try testing.expectEqual(tls.ContentType.handshake, first.type);
    try testing.expect(offersEarly(first.body));
    try testing.expectEqual(tls.ContentType.change_cipher_spec, wireRecord(wire, 1).?.type);
    const data = wireRecord(wire, 2).?;
    try testing.expectEqual(tls.ContentType.application_data, data.type);
    var th: [32]u8 = undefined;
    Sha256.hash(first.body, &th, .{});
    const es = Hkdf.extract(&[1]u8{0}, &@as([32]u8, @splat(0x11)));
    const ts = tls.hkdfExpandLabel(Hkdf, es, "c e traffic", &th, 32);
    var inner: [64]u8 = undefined;
    const n = data.body.len - 16;
    const header = [5]u8{ 23, 3, 3, 0, @intCast(data.body.len) };
    try Aead.decrypt(inner[0..n], data.body[0..n], data.body[n..][0..16].*, &header, tls.hkdfExpandLabel(Hkdf, ts, "iv", "", 12), tls.hkdfExpandLabel(Hkdf, ts, "key", "", 16));
    try testing.expectEqualStrings("early octets" ++ "\x17", inner[0..n]);
    const fin = wireRecord(wire, 3).?;
    try testing.expectEqual(tls.ContentType.application_data, fin.type);
    try testing.expectEqual(@as(usize, 4 + 32 + 1 + 16), fin.body.len);
    try testing.expectEqual(null, wireRecord(wire, 4));

    // The full handshake took the entry over, without a ticket so far. A
    // ticket that served once is not asked for again.
    const again = earlySession(&cache);
    try testing.expectEqual(e, again);
    g.asked = 0;
    _ = runClient("", &sent);
    try testing.expect(offersEarly(wireRecord(sent.buffered(), 0).?.body));
    _ = runClient("", &sent);
    try testing.expectEqual(@as(usize, 1), g.asked);
    try testing.expect(!offersEarly(wireRecord(sent.buffered(), 0).?.body));
    try testing.expect(ech.findExt(wireRecord(sent.buffered(), 0).?.body, @backingInt(tls.ExtensionType.pre_shared_key)) != null);
    try testing.expectEqual(null, wireRecord(sent.buffered(), 1));
    // A ticket that is offered once has its early data with it.
    _ = earlySession(&cache);
    cache.offer_once = true;
    _ = runClient("", &sent);
    try testing.expect(offersEarly(wireRecord(sent.buffered(), 0).?.body));
    _ = runClient("", &sent);
    try testing.expect(ech.findExt(wireRecord(sent.buffered(), 0).?.body, @backingInt(tls.ExtensionType.pre_shared_key)) == null);
    try testing.expect(!offersEarly(wireRecord(sent.buffered(), 0).?.body));
}

test "early data: none goes out when none is given, too much is, or the ticket was used while the caller was asked" {
    try ensureTemplates();
    var entries: [1]Client.ClientSession = undefined;
    var cache: Client.SessionCache = .init(&entries, null);
    defer cache.deinit();
    const e = earlySession(&cache);
    const long: [early_max + 1]u8 = @splat('x');
    var g: EarlyGiver = .{};
    ov = .{ .host = early_host, .cache = &cache, .early_data = g.hook() };
    defer ov = .{};
    var sent: Writer = undefined;
    for ([_][]const u8{ "", &long }) |text| {
        g.text = text;
        _ = runClient("", &sent);
        try testing.expect(!offersEarly(wireRecord(sent.buffered(), 0).?.body));
        try testing.expectEqual(null, wireRecord(sent.buffered(), 1));
        try testing.expectEqual(@as(u32, early_max), e.max_early_data); // still to be had
    }
    // The most the ticket takes goes.
    g.text = long[0..early_max];
    _ = runClient("", &sent);
    try testing.expectEqual(@as(usize, early_max + 1 + 16), wireRecord(sent.buffered(), 2).?.body.len);

    const Race = struct {
        var how: enum { used, next_ticket, taken } = .used;
        fn give(ctx: ?*anyopaque, _: Client.EarlyData.Offer) []const u8 {
            const c: *Client.SessionCache = @ptrCast(@alignCast(ctx.?));
            switch (how) {
                .used => c.entries[0].max_early_data = 0,
                .next_ticket => c.entries[0].ticket_buf[3] = '?',
                .taken => _ = c.reserve(early_host),
            }
            return "early";
        }
    };
    ov.early_data = .{ .context = &cache, .give = Race.give };
    for ([_]@TypeOf(Race.how){ .used, .next_ticket, .taken }) |how| {
        _ = earlySession(&cache);
        Race.how = how;
        _ = runClient("", &sent);
        try testing.expect(!offersEarly(wireRecord(sent.buffered(), 0).?.body));
        try testing.expectEqual(null, wireRecord(sent.buffered(), 1));
        // The other ticket's use is not taken for this one's.
        if (how == .next_ticket) try testing.expectEqual(@as(u32, early_max), e.max_early_data);
    }
}

test "early data: the caller is not asked with ECH, for a session of another protocol, or for a suite that is not its hash's" {
    try ensureTemplates();
    var entries: [1]Client.ClientSession = undefined;
    var cache: Client.SessionCache = .init(&entries, null);
    defer cache.deinit();
    var g: EarlyGiver = .{};
    var lb: [256]u8 = undefined;
    defer ov = .{};
    for (0..3) |case| {
        const e = earlySession(&cache);
        ov = .{ .host = early_host, .cache = &cache, .early_data = g.hook() };
        switch (case) {
            0 => ov.ech = echList(&lb, "public.example"),
            1 => ov.alpn = &.{"h2"},
            else => e.suite13 = @backingInt(tls.CipherSuite.AES_256_GCM_SHA384),
        }
        var sent: Writer = undefined;
        _ = runClient("", &sent);
        try testing.expectEqual(@as(usize, 0), g.asked);
        try testing.expectEqual(null, wireRecord(sent.buffered(), 1));
    }
}

test "early data: a server that answers it without the PSK, unasked or after a HelloRetryRequest, or with TLS 1.2, is refused" {
    try ensureTemplates();
    const taken = [_]u8{ 0, 4, 0, 42, 0, 0 };
    const sh = tm.server_hello[0..tm.server_hello_len];
    // Nobody offered any.
    try testing.expectEqual(@as(?anyerror, error.TlsUnsupportedExtension), (try runFlight13(sh, .{ .ee = &taken })).init_err);

    var entries: [1]Client.ClientSession = undefined;
    var cache: Client.SessionCache = .init(&entries, null);
    defer cache.deinit();
    _ = earlySession(&cache);
    var g: EarlyGiver = .{};
    ov = .{ .host = early_host, .cache = &cache, .early_data = g.hook() };
    defer ov = .{};
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), (try runFlight13(sh, .{ .ee = &taken })).init_err);

    // After a HelloRetryRequest the second hello offers none (and stands
    // directly behind the early data: no second ChangeCipherSpec).
    _ = earlySession(&cache);
    var rec: [300]u8 = undefined;
    var sent: Writer = undefined;
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(hrr(&rec, .AES_128_GCM_SHA256), &sent).init_err);
    try testing.expect(offersEarly(wireRecord(sent.buffered(), 0).?.body));
    const second = wireRecord(sent.buffered(), 3).?;
    try testing.expectEqual(tls.ContentType.handshake, second.type);
    try testing.expect(!offersEarly(second.body));
    try testing.expect(ech.findExt(second.body, @backingInt(tls.ExtensionType.pre_shared_key)) != null);

    // TLS 1.2: fails at the ServerHello; the next connection is taken to the
    // flight's end, since the ticket has no early data any more.
    _ = earlySession(&cache);
    var flight12: [4096]u8 = undefined;
    const f12 = flight12[0..try buildFlight12(&flight12, .{ .leaf = true })];
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(f12, null).init_err);
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(f12, null).init_err);
}

test "early data: a server that takes the PSK, and the early data for another suite or protocol, or after a HelloRetryRequest, is refused" {
    try ensureTemplates();
    defer restoreRecords();
    var entries: [1]Client.ClientSession = undefined;
    var cache: Client.SessionCache = .init(&entries, null);
    defer cache.deinit();
    var g: EarlyGiver = .{};
    defer ov = .{};
    var sh_buf: [256]u8 = undefined;
    const sh = serverHello13(&sh_buf, .AES_128_GCM_SHA256, &.{ 0, 41, 0, 2, 0, 0 }); // identity 0
    const client_x25519 = X25519.KeyPair.generateDeterministic(tm.entropy[208..240].*);
    const psk: [32]u8 = @splat(0x11); // `earlySession`'s
    const taken = [_]u8{ 0, 4, 0, 42, 0, 0 };
    const h2_taken = [_]u8{ 0, 13, 0, 16, 0, 5, 0, 3, 2, 'h', '2', 0, 42, 0, 0 };
    const h1_taken = [_]u8{ 0, 13, 0, 16, 0, 5, 0, 3, 2, 'h', '1', 0, 42, 0, 0 };
    const Case = struct {
        ee: []const u8,
        suite: tls.CipherSuite = .AES_128_GCM_SHA256,
        alpn: []const []const u8 = &.{},
        retry: bool = false,
        /// `TlsUnexpectedMessage`: the answer was taken, and the certificate
        /// behind it refused.
        err: anyerror = error.TlsIllegalParameter,
    };
    for ([_]Case{
        .{ .ee = &taken, .err = error.TlsUnexpectedMessage },
        .{ .ee = &taken, .suite = .CHACHA20_POLY1305_SHA256 },
        .{ .ee = &.{ 0, 0 }, .suite = .CHACHA20_POLY1305_SHA256, .err = error.TlsUnexpectedMessage },
        .{ .ee = &h2_taken, .alpn = &.{ "h1", "h2" }, .err = error.TlsUnexpectedMessage },
        .{ .ee = &h1_taken, .alpn = &.{ "h1", "h2" } },
        .{ .ee = &taken, .alpn = &.{ "h1", "h2" } },
        .{ .ee = &taken, .retry = true },
        .{ .ee = &.{ 0, 0 }, .retry = true, .err = error.TlsUnexpectedMessage },
    }, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        const protocol = if (case.alpn.len != 0) "h2" else "";
        ov = .{ .host = early_host, .cache = &cache, .early_data = g.hook(), .alpn = case.alpn };
        _ = earlySession(&cache).setEarly(@backingInt(case.suite), early_max, protocol);
        var rec: [300]u8 = undefined;
        const first = if (case.retry) hrr(&rec, .AES_128_GCM_SHA256) else "";
        var sent: Writer = undefined;
        _ = runClient(first, &sent);
        try testing.expect(offersEarly(wireRecord(sent.buffered(), 0).?.body));
        var th0 = Sha256.init(.{});
        if (case.retry) {
            // RFC 8446 §4.4.1: the first hello as its hash.
            var h: [32]u8 = undefined;
            Sha256.hash(wireRecord(sent.buffered(), 0).?.body, &h, .{});
            th0.update(&[_]u8{ 254, 0, 0, 32 });
            th0.update(&h);
            th0.update(first[tls.record_header_len..]);
            th0.update(wireRecord(sent.buffered(), 3).?.body);
        } else th0.update(wireRecord(sent.buffered(), 0).?.body);
        var flight: [8192]u8 = undefined;
        scratchRecords();
        const n = try buildFlight13(&flight, first, th0, sh, @splat(0x5c), client_x25519.public_key, .{ .ee = case.ee, .psk = psk });
        entries[0].max_early_data = early_max; // the same hello again
        try testing.expectEqual(@as(?anyerror, case.err), runClient(flight[0..n], null).init_err);
    }
}

test "early data refused by a server that asks for a client certificate: one ChangeCipherSpec all the same" {
    try ensureTemplates();
    var entries: [1]Client.ClientSession = undefined;
    var cache: Client.SessionCache = .init(&entries, null);
    defer cache.deinit();
    _ = earlySession(&cache);
    var g: EarlyGiver = .{};
    defer ov = .{};
    const sh = tm.server_hello[0..tm.server_hello_len];
    for ([_]bool{ true, false }) |early| {
        ov = .{ .host = early_host, .select = .{ .select = selectP256 } };
        if (early) {
            ov.cache = &cache;
            ov.early_data = g.hook();
        }
        var sent: Writer = undefined;
        const o = try runFlight13Copy(sh, .{ .leaf = true, .cr_before_cert = true }, &sent);
        try testing.expectEqual(@as(?anyerror, null), o.init_err);
        var ccs: usize = 0;
        var records: usize = 0;
        while (wireRecord(sent.buffered(), records)) |r| : (records += 1) ccs += @intFromBool(r.type == .change_cipher_spec);
        try testing.expectEqual(@as(usize, 1), ccs);
        // The hello, it, and the client's flight; with early data, that too.
        try testing.expect(records >= @as(usize, if (early) 4 else 3));
    }
}

test "TLS 1.3 comes only from supported_versions, and only beside legacy_version 0x0303" {
    try ensureTemplates();
    var buf: [256]u8 = undefined;
    const sh = buf[0..tm.server_hello_len];
    @memcpy(sh, tm.server_hello[0..sh.len]);
    try testing.expectEqual(@as(?anyerror, null), (try runFlight13(sh, .{})).init_err); // control
    // legacy_version 0x0304 beside a right supported_versions.
    sh[5] = 4;
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), (try runFlight13(sh, .{})).init_err);
    // legacy_version 0x0304 and no supported_versions (the six octets at 76).
    var bare: [256]u8 = undefined;
    @memcpy(bare[0..76], sh[0..76]);
    @memcpy(bare[76..][0 .. sh.len - 82], sh[82..]);
    const n = sh.len - 6;
    std.mem.writeInt(u24, bare[1..4], @intCast(n - 4), .big);
    std.mem.writeInt(u16, bare[74..76], @intCast(n - 76), .big);
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), (try runFlight13(bare[0..n], .{})).init_err);
    // A compression method.
    sh[5] = 3;
    sh[73] = 1;
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), (try runFlight13(sh, .{})).init_err);
}

test "a TLS 1.2 ServerHello with supported_versions or key_share is illegal_parameter" {
    try ensureTemplates();
    var flight: [4096]u8 = undefined;
    const share = comptime [_]u8{ 0, 51, 0, 36, 0, 29, 0, 32 } ++ @as([32]u8, @splat(9));
    for ([_][]const u8{ &.{ 0, 43, 0, 2, 3, 3 }, &share }) |exts| {
        const n = try buildFlight12(&flight, .{ .sh_exts = exts });
        try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(flight[0..n], null).init_err);
    }
    // Control: without them the flight is taken to its end.
    const n = try buildFlight12(&flight, .{});
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(flight[0..n], null).init_err);
}

test "a CertificateEntry extension this client did not offer is unsupported_extension, in every entry" {
    const ocsp = [_]u8{ 0, 5, 0, 5, 1, 0, 0, 1, 0x30 };
    const sct = [_]u8{ 0, 18, 0, 5, 0, 3, 0, 1, 0x42 };
    const unknown = [_]u8{ 0x7a, 0x7a, 0, 0 };
    const share = [_]u8{ 0, 51, 0, 2, 0, 29 };
    try ensureTemplates();
    const sh = tm.server_hello[0..tm.server_hello_len];
    defer ov = .{};
    const Case = struct { exts: []const u8, ocsp: bool = true, scts: bool = true, err: ?anyerror };
    for ([_]Case{
        .{ .exts = &ocsp, .err = null },
        .{ .exts = &sct, .err = null },
        .{ .exts = &(ocsp ++ sct), .err = null },
        .{ .exts = &ocsp, .ocsp = false, .err = error.TlsUnsupportedExtension },
        .{ .exts = &sct, .scts = false, .err = error.TlsUnsupportedExtension },
        .{ .exts = &unknown, .err = error.TlsUnsupportedExtension },
        // Offered, but it does not belong here (RFC 8446 §4.2).
        .{ .exts = &share, .err = error.TlsIllegalParameter },
        .{ .exts = &(ocsp ++ ocsp), .err = error.TlsIllegalParameter },
        .{ .exts = &(sct ++ sct), .err = error.TlsIllegalParameter },
    }) |case| {
        errdefer std.debug.print("extensions {x}\n", .{case.exts});
        ov = .{ .request_ocsp = case.ocsp, .request_scts = case.scts };
        try testing.expectEqual(case.err, (try runFlight13(sh, .{ .entry_exts = case.exts })).init_err);
        try testing.expectEqual(case.err, (try runFlight13(sh, .{ .entry_exts2 = case.exts })).init_err);
    }
}

test "octets after the list in a CertificateRequest's signature_algorithms or certificate_authorities are a decode_error" {
    try ensureTemplates();
    const sh = tm.server_hello[0..tm.server_hello_len];
    for ([_]struct { body: []const u8, err: ?anyerror }{
        .{ .body = &.{ 0, 0, 8, 0, 13, 0, 4, 0, 2, 4, 3 }, .err = null },
        .{ .body = &.{ 0, 0, 9, 0, 13, 0, 5, 0, 2, 4, 3, 0 }, .err = error.TlsDecodeError },
        .{ .body = &.{ 0, 0, 16, 0, 13, 0, 4, 0, 2, 4, 3, 0, 47, 0, 4, 0, 2, 0, 0 }, .err = error.TlsDecodeError }, // an empty name
        .{ .body = &.{ 0, 0, 18, 0, 13, 0, 4, 0, 2, 4, 3, 0, 47, 0, 6, 0, 3, 0, 1, 0x30, 0 }, .err = error.TlsDecodeError },
        .{ .body = &.{ 0, 0, 17, 0, 13, 0, 4, 0, 2, 4, 3, 0, 47, 0, 5, 0, 3, 0, 1, 0x30 }, .err = null },
    }) |case| {
        errdefer std.debug.print("body {x}\n", .{case.body});
        try testing.expectEqual(case.err, (try runFlight13(sh, .{ .cr_before_cert = true, .cr_body = case.body })).init_err);
    }
}

test "record lengths: 2^14 octets in the clear and 2^14 + 1 of inner plaintext, one more is record_overflow" {
    try ensureTemplates();
    const sh = tm.server_hello[0..tm.server_hello_len];
    // Encrypted handshake record: EncryptedExtensions (6 octets), type, padding.
    const full = (1 << 14) + 1 - 6 - 1;
    try testing.expectEqual(@as(?anyerror, null), (try runFlight13(sh, .{ .ee_pad = full })).init_err);
    try testing.expectEqual(@as(?anyerror, error.TlsRecordOverflow), (try runFlight13(sh, .{ .ee_pad = full + 1 })).init_err);
    // In the clear: an unfinished handshake message fills the record.
    const S = struct {
        var rec: [tls.max_ciphertext_record_len]u8 = undefined;
    };
    @memset(&S.rec, 0);
    for ([_]struct { n: u16, err: anyerror }{
        .{ .n = 1 << 14, .err = error.TlsConnectionTruncated },
        .{ .n = (1 << 14) + 1, .err = error.TlsRecordOverflow },
    }) |case| {
        S.rec[0..3].* = .{ @backingInt(tls.ContentType.handshake), 3, 3 };
        std.mem.writeInt(u16, S.rec[3..5], case.n, .big);
        S.rec[5] = @backingInt(tls.HandshakeType.server_hello);
        std.mem.writeInt(u24, S.rec[6..9], 20_000, .big);
        try testing.expectEqual(@as(?anyerror, case.err), runClient(S.rec[0 .. 5 + @as(usize, case.n)], null).init_err);
    }
    // Application data: 2^14 octets and the type are read, one more is not.
    const hs_end = tm.f13_records[6];
    for ([_]usize{ (1 << 14) + 1, (1 << 14) + 2 }) |n| {
        const Big = struct {
            var inner: [(1 << 14) + 2]u8 = undefined;
            var out: [(1 << 14) + 2 + 16]u8 = undefined;
        };
        @memcpy(big_in[0..hs_end], tm.f13[0..hs_end]);
        @memset(&Big.inner, 'b');
        Big.inner[n - 1] = @backingInt(tls.ContentType.application_data);
        var header: [5]u8 = .{ @backingInt(tls.ContentType.application_data), 3, 3, 0, 0 };
        std.mem.writeInt(u16, header[3..5], @intCast(n + 16), .big);
        Aead.encrypt(Big.out[0..n], Big.out[n..][0..16], Big.inner[0..n], &header, tm.aiv, tm.akey);
        @memcpy(big_in[hs_end..][0..5], &header);
        @memcpy(big_in[hs_end + 5 ..][0 .. n + 16], Big.out[0 .. n + 16]);
        var reader = Reader.fixed(big_in[0 .. hs_end + 5 + n + 16]);
        var dw: Writer.Discarding = .init(&out_buf);
        try Client.initInto(&sink, &reader, &dw.writer, .{
            .host = .no_verification,
            .ca = .no_verification,
            .write_buffer = &write_buf,
            .read_buffer = &read_buf,
            .entropy = &tm.entropy,
            .realtime_now = .{ .nanoseconds = 0 },
            .allow_truncation_attacks = true,
            .key_share_groups = &flight_key_shares,
        });
        if (n == (1 << 14) + 1) {
            try testing.expectEqual(@as(usize, 1 << 14), try sink.reader.discardRemaining());
        } else {
            try testing.expectError(error.ReadFailed, sink.reader.discardRemaining());
            try testing.expectEqual(@as(?Client.ReadError, error.TlsRecordOverflow), sink.read_err);
        }
    }
}

/// One TLS 1.3 record over the raw inner plaintext `inner` (content type and
/// padding included by the caller).
fn putEncryptedRaw(w: *Writer, key: [16]u8, iv: [12]u8, seq: u64, inner: []const u8) void {
    var rec: [2048 + 16]u8 = undefined;
    var header: [5]u8 = .{ @backingInt(tls.ContentType.application_data), 3, 3, 0, 0 };
    std.mem.writeInt(u16, header[3..5], @intCast(inner.len + 16), .big);
    var nonce = iv;
    var seq_be: [8]u8 = undefined;
    std.mem.writeInt(u64, &seq_be, seq, .big);
    for (nonce[4..], seq_be) |*b, sb| b.* ^= sb;
    Aead.encrypt(rec[0..inner.len], rec[inner.len..][0..16], inner, &header, nonce, key);
    putRecord(w, .application_data, rec[0 .. inner.len + 16]);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// ── mutation 2026-11-28: delta mutation audit of tlsclient (ECH, reassembly, handshake budget) ──
// A scripted server: ECH's HPKE receiver (the server's private key is `ech_kp`), the genuine TLS 1.3
// flight over the transcript the client must have kept, the acceptance confirmation of RFC 9849 §7.2.

const hpke = @import("hpke");
const aesgcm = @import("aesgcm");
const ech = @import("ech.zig");

fn echKp() X25519.KeyPair {
    return X25519.KeyPair.generateDeterministic(@splat(3));
}
const EchCtx = hpke.Context(aesgcm.Aes128Gcm, 32);

/// An `ECHConfigList` of one config: id 9, X25519, HKDF-SHA256 with AES-128-GCM, maximum_name_length 64,
/// public name `name`.
fn echList(buf: []u8, name: []const u8) []const u8 {
    var w = Writer.fixed(buf);
    const contents_len = 1 + 2 + (2 + 32) + (2 + 4) + 1 + (1 + name.len) + 2;
    w.writeInt(u16, @intCast(4 + contents_len), .big) catch unreachable;
    w.writeAll(&.{ 0xfe, 0x0d }) catch unreachable;
    w.writeInt(u16, @intCast(contents_len), .big) catch unreachable;
    w.writeByte(9) catch unreachable;
    w.writeInt(u16, 0x0020, .big) catch unreachable;
    w.writeInt(u16, 32, .big) catch unreachable;
    w.writeAll(&echKp().public_key) catch unreachable;
    w.writeAll(&.{ 0, 4, 0, 1, 0, 1 }) catch unreachable;
    w.writeByte(64) catch unreachable;
    w.writeByte(@intCast(name.len)) catch unreachable;
    w.writeAll(name) catch unreachable;
    w.writeInt(u16, 0, .big) catch unreachable;
    return w.buffered();
}

/// RFC 9849 §7.2: HKDF-Expand-Label(HKDF-Extract(0, random), label, th, 8) by hand (SHA-256).
fn echConfirm(random: []const u8, label: []const u8, th: [32]u8) [8]u8 {
    var prk: [32]u8 = undefined;
    HmacSha256.create(&prk, random, &@as([32]u8, @splat(0)));
    var ibuf: [2 + 1 + 6 + 64 + 1 + 32 + 1]u8 = undefined;
    std.mem.writeInt(u16, ibuf[0..2], 8, .big);
    ibuf[2] = @intCast(6 + label.len);
    @memcpy(ibuf[3..9], "tls13 ");
    @memcpy(ibuf[9..][0..label.len], label);
    var n: usize = 9 + label.len;
    ibuf[n] = 32;
    @memcpy(ibuf[n + 1 ..][0..32], &th);
    n += 33;
    ibuf[n] = 1;
    var t1: [32]u8 = undefined;
    HmacSha256.create(&t1, ibuf[0 .. n + 1], &prk);
    return t1[0..8].*;
}

const EchParts = struct { enc: []const u8, payload: []const u8, aad: []const u8 };

/// The `enc`, the payload and the additional data (the outer hello body, payload zero) of the outer
/// ClientHello message `msg`.
fn echParts(msg: []const u8, aad_out: []u8) EchParts {
    const data = ech.findExt(msg, ech.ext_encrypted_client_hello).?;
    const enc_len = std.mem.readInt(u16, data[6..8], .big);
    const off: usize = 8 + enc_len;
    const pl = std.mem.readInt(u16, data[off..][0..2], .big);
    const poff = @intFromPtr(data.ptr) - @intFromPtr(msg.ptr) + off + 2;
    @memcpy(aad_out[0 .. msg.len - 4], msg[4..]);
    @memset(aad_out[poff - 4 ..][0..pl], 0);
    return .{ .enc = data[8..][0..enc_len], .payload = data[off + 2 ..][0..pl], .aad = aad_out[0 .. msg.len - 4] };
}

fn echReceiver(ctx: *EchCtx, msg: []const u8, cfg: []const u8) !void {
    var aad: [hello_max]u8 = undefined;
    const parts = echParts(msg, &aad);
    var ibuf: [8 + 128]u8 = undefined;
    @memcpy(ibuf[0..8], "tls ech\x00");
    @memcpy(ibuf[8..][0..cfg.len], cfg);
    const rkp: hpke.X25519Kem.KeyPair = .{ .public_key = echKp().public_key, .secret_key = echKp().secret_key };
    try hpke.setupBaseR(hpke.X25519Kem, aesgcm.Aes128Gcm, 32, ctx, parts.enc[0..32].*, &rkp, ibuf[0 .. 8 + cfg.len]);
}

const hello_max = 8 * 1024 + 64;

/// Opens the outer hello `msg`'s payload (the receiver context is at the matching sequence number).
fn echOpen(ctx: *EchCtx, msg: []const u8, pt: []u8) ![]u8 {
    var aad: [hello_max]u8 = undefined;
    const parts = echParts(msg, &aad);
    const n = parts.payload.len - tls_tag;
    try ctx.open(parts.aad, parts.payload, pt[0..n]);
    return pt[0..n];
}

const tls_tag = 16;

/// The ClientHelloInner message of an EncodedClientHelloInner (the session id is the client's, entropy[32..64]);
/// `unpadded` gets the encoding's length before its zero padding.
fn echInnerMsg(out: []u8, encoded: []const u8, unpadded: ?*usize) []u8 {
    var i: usize = 35; // version, random, session_id<0>
    i += 2 + std.mem.readInt(u16, encoded[i..][0..2], .big);
    i += 1 + encoded[i];
    const end = i + 2 + std.mem.readInt(u16, encoded[i..][0..2], .big);
    if (unpadded) |u| u.* = end;
    const rest = encoded[35..end];
    const body_len = 34 + 1 + 32 + rest.len;
    out[0] = 1;
    std.mem.writeInt(u24, out[1..4], @intCast(body_len), .big);
    @memcpy(out[4..][0..34], encoded[0..34]);
    out[38] = 32;
    @memcpy(out[39..][0..32], tm.entropy[32..64]);
    @memcpy(out[71..][0..rest.len], rest);
    return out[0 .. 4 + body_len];
}

/// The template ServerHello with `extra` extensions whose last 8 random octets confirm ECH over `prior`,
/// `inner` and the ServerHello itself (RFC 9849 §7.2).
fn echAcceptHello(buf: []u8, extra: []const u8, prior: Sha256, inner: []const u8) []const u8 {
    const sh = serverHello13(buf, .AES_128_GCM_SHA256, extra);
    @memset(buf[30..38], 0);
    var t = prior;
    t.update(inner);
    t.update(sh);
    @memcpy(buf[30..38], &echConfirm(tm.entropy[0..32], "ech accept confirmation", t.peek()));
    return sh;
}

const EchRun = struct {
    list: []const u8,
    /// The outer ClientHello of the first run (a handshake message), copied.
    outer: [hello_max]u8 = undefined,
    outer_len: usize = 0,
    /// Its record, with the second hello when a HelloRetryRequest was answered.
    fn msg(r: *const EchRun) []const u8 {
        return r.outer[0..r.outer_len];
    }
};

fn echFirstHello(r: *EchRun) !void {
    var hw: Writer = undefined;
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient("", &hw).init_err);
    const rec = hw.buffered();
    r.outer_len = rec.len - tls.record_header_len;
    @memcpy(r.outer[0..r.outer_len], rec[tls.record_header_len..]);
}

const srv_sk_ech: [32]u8 = @splat(0x5c);

fn echClientX25519() [32]u8 {
    return X25519.KeyPair.generateDeterministic(tm.entropy[208..240].*).public_key;
}

const EchHook = struct {
    var calls: usize = 0;
    fn verify(_: ?*anyopaque, _: *const Client.ConnectionInfo) anyerror!void {
        calls += 1;
    }
};

test "mutation 2026-11-28: ECH declined: the outer hello is the transcript, the public name is checked, hook and cache are left alone, ech_required follows" {
    try ensureTemplates();
    scratchRecords();
    defer restoreRecords();
    var lb: [256]u8 = undefined;
    ov = .{ .ech = echList(&lb, "good.example.test"), .host = "inner.example" };
    defer ov = .{};
    var r: EchRun = .{ .list = ov.ech.? };
    try echFirstHello(&r);
    var th0 = Sha256.init(.{});
    th0.update(r.msg());
    const retry_variants = [_][]const u8{ &.{ 0, 0 }, &.{ 0, 7, 0xfe, 0x0d, 0, 3, 'R', 'C', '1' } };
    for (retry_variants, 0..) |ee, k| {
        var flight: [8192]u8 = undefined;
        const n = try buildFlight13(&flight, "", th0, tm.server_hello[0..tm.server_hello_len], srv_sk_ech, echClientX25519(), .{ .leaf = true, .ee = ee });
        var kl_buf: [8192]u8 = undefined;
        var klw = Writer.fixed(&kl_buf);
        var kl: Client.SslKeyLog = .{ .client_key_seq = 0, .server_key_seq = 0, .client_random = undefined, .writer = &klw };
        var entries: [1]Client.ClientSession = undefined;
        var cache: Client.SessionCache = .init(&entries, null);
        defer cache.deinit();
        EchHook.calls = 0;
        ov.key_log = &kl;
        ov.cache = &cache;
        ov.verify = .{ .verify = EchHook.verify };
        var out_w: Writer = undefined;
        const o = runClient(flight[0..n], &out_w);
        try testing.expectEqual(@as(?anyerror, error.EchRejected), o.init_err);
        // Go: the handshake completes and `ech_required` goes out after the client Finished; nothing of it is kept.
        try testing.expectEqualSlices(u8, r.msg(), out_w.buffered()[tls.record_header_len..][0..r.outer_len]);
        try testing.expect(out_w.buffered().len > tls.record_header_len + r.outer_len + 2 * (tls.record_header_len + 17));
        try testing.expectEqual(@as(usize, 0), EchHook.calls);
        try testing.expect(cache.find("inner.example") == null);
        try testing.expect(!info.ech_accepted);
        if (k == 1) try testing.expectEqualStrings("RC1", info.ech_retry_configs) else try testing.expectEqual(@as(usize, 0), info.ech_retry_configs.len);
        // The key log names the random on the wire (RFC 9849 §6.1.6), not the inner one.
        const outer_hex = std.fmt.bytesToHex(r.msg()[6..38].*, .lower);
        const inner_hex = std.fmt.bytesToHex(tm.entropy[0..32].*, .lower);
        var needle: [80]u8 = undefined;
        const want = try std.fmt.bufPrint(&needle, " {s} ", .{&outer_hex});
        // Two handshake secrets and two application secrets, all under the random on the wire.
        try testing.expectEqual(@as(usize, 4), std.mem.count(u8, klw.buffered(), want));
        try testing.expect(std.mem.find(u8, klw.buffered(), &inner_hex) == null);
    }
}

test "mutation 2026-11-28: ECH declined: the public name is checked against the certificate even without host verification; a declined offer's server may not accept a PSK" {
    try ensureTemplates();
    scratchRecords();
    defer restoreRecords();
    var lb: [256]u8 = undefined;
    ov = .{ .ech = echList(&lb, "good.example.test") };
    defer ov = .{};
    var r: EchRun = .{ .list = ov.ech.? };
    try echFirstHello(&r);
    var th0 = Sha256.init(.{});
    th0.update(r.msg());
    var flight: [8192]u8 = undefined;
    // The SAN-less certificate does not name good.example.test.
    var n = try buildFlight13(&flight, "", th0, tm.server_hello[0..tm.server_hello_len], srv_sk_ech, echClientX25519(), .{});
    try testing.expectEqual(@as(?anyerror, error.CertificateHostMismatch), runClient(flight[0..n], null).init_err);
    // The certificate that does is accepted, and ech_required follows.
    n = try buildFlight13(&flight, "", th0, tm.server_hello[0..tm.server_hello_len], srv_sk_ech, echClientX25519(), .{ .leaf = true });
    try testing.expectEqual(@as(?anyerror, error.EchRejected), runClient(flight[0..n], null).init_err);
}

test "mutation 2026-11-28: ECH accepted: the inner hello is the transcript and carries the inner marker and the §6.1.3 padding; ech_accepted; no ECH extension in ServerHello or EncryptedExtensions" {
    try ensureTemplates();
    scratchRecords();
    defer restoreRecords();
    var lb: [256]u8 = undefined;
    const list = echList(&lb, "public.example");
    ov = .{ .ech = list, .host = "good.example.test" };
    defer ov = .{};
    var r: EchRun = .{ .list = list };
    try echFirstHello(&r);
    // The server's side: open the payload, rebuild the inner hello.
    var ctx: EchCtx = undefined;
    try echReceiver(&ctx, r.msg(), list[2..]);
    var pt: [hello_max]u8 = undefined;
    const encoded = try echOpen(&ctx, r.msg(), &pt);
    var inner_buf: [hello_max]u8 = undefined;
    var unpadded: usize = 0;
    const inner = echInnerMsg(&inner_buf, encoded, &unpadded);
    // §6.1.3: the name is padded to maximum_name_length (64): 64 - 17; then the whole to a multiple of 32.
    var pad: usize = 64 - "good.example.test".len;
    pad += 31 - ((unpadded + pad - 1) % 32);
    try testing.expectEqual(unpadded + pad, encoded.len);
    try testing.expect(std.mem.allEqual(u8, encoded[unpadded..], 0));
    // The inner hello names the real host and marks itself (RFC 9849 §5: type inner).
    try testing.expectEqualStrings("good.example.test", ech.findExt(inner, @backingInt(tls.ExtensionType.server_name)).?[5..]);
    try testing.expectEqualSlices(u8, &.{1}, ech.findExt(inner, ech.ext_encrypted_client_hello).?);
    var th0 = Sha256.init(.{});
    var flight: [8192]u8 = undefined;
    var sh_buf: [256]u8 = undefined;
    // The accepting server.
    var sh = echAcceptHello(&sh_buf, "", th0, inner);
    th0.update(inner);
    var n = try buildFlight13(&flight, "", th0, sh, srv_sk_ech, echClientX25519(), .{ .leaf = true });
    var o = runClient(flight[0..n], null);
    try testing.expectEqual(@as(?anyerror, null), o.init_err);
    try testing.expect(info.ech_accepted);
    // An ECH extension in the accepted ServerHello (Go: unsupported_extension).
    sh = echAcceptHello(&sh_buf, &.{ 0xfe, 0x0d, 0, 0 }, Sha256.init(.{}), inner);
    n = try buildFlight13(&flight, "", th0, sh, srv_sk_ech, echClientX25519(), .{ .leaf = true });
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(flight[0..n], null).init_err);
    // Retry configs in the EncryptedExtensions of an accepted offer.
    sh = echAcceptHello(&sh_buf, "", Sha256.init(.{}), inner);
    n = try buildFlight13(&flight, "", th0, sh, srv_sk_ech, echClientX25519(), .{ .leaf = true, .ee = &.{ 0, 8, 0xfe, 0x0d, 0, 4, 1, 2, 3, 4 } });
    o = runClient(flight[0..n], null);
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), o.init_err);
    // A ServerHello that does not confirm is a declined offer: the outer hello is the transcript, so this flight fails.
    sh = serverHello13(&sh_buf, .AES_128_GCM_SHA256, "");
    n = try buildFlight13(&flight, "", th0, sh, srv_sk_ech, echClientX25519(), .{ .leaf = true });
    try testing.expect(runClient(flight[0..n], null).init_err != null);
}

/// A HelloRetryRequest record naming TLS_AES_128_GCM_SHA256 with a cookie and, when `conf` is given, an
/// `encrypted_client_hello` extension of those octets.
fn echHrr(buf: []u8, conf: ?[]const u8) []const u8 {
    var w = Writer.fixed(buf);
    var body: [160]u8 = undefined;
    var bw = Writer.fixed(&body);
    bw.writeInt(u16, 0x0303, .big) catch unreachable;
    bw.writeAll(&tls.hello_retry_request_sequence) catch unreachable;
    bw.writeByte(32) catch unreachable;
    bw.writeAll(tm.entropy[32..64]) catch unreachable;
    bw.writeInt(u16, @backingInt(tls.CipherSuite.AES_128_GCM_SHA256), .big) catch unreachable;
    bw.writeByte(0) catch unreachable;
    const extra: usize = if (conf) |c| 4 + c.len else 0;
    bw.writeInt(u16, @intCast(14 + extra), .big) catch unreachable;
    bw.writeAll(&.{ 0, 43, 0, 2, 3, 4, 0, 44, 0, 4, 0, 2, 0xab, 0xcd }) catch unreachable;
    if (conf) |c| {
        bw.writeAll(&.{ 0xfe, 0x0d, 0, @intCast(c.len) }) catch unreachable;
        bw.writeAll(c) catch unreachable;
    }
    var m: [200]u8 = undefined;
    putPlain(&w, hsMsg(&m, .server_hello, body[0..bw.end]));
    return buf[0..w.end];
}

test "mutation 2026-11-28: ECH with a HelloRetryRequest: declined (no extension), accepted (confirmed), confirmation of the wrong length or value" {
    try ensureTemplates();
    scratchRecords();
    defer restoreRecords();
    var lb: [256]u8 = undefined;
    const list = echList(&lb, "good.example.test");
    ov = .{ .ech = list, .host = "inner.example" };
    defer ov = .{};
    var r: EchRun = .{ .list = list };
    try echFirstHello(&r);
    const hello1 = r.msg();
    var h1: [32]u8 = undefined;
    var flight: [8192]u8 = undefined;
    var rec_buf: [400]u8 = undefined;
    var two: Writer = undefined;
    var sh_buf: [256]u8 = undefined;
    // A confirmation of 7 octets is not one (TlsDecodeError).
    try testing.expectEqual(@as(?anyerror, error.TlsDecodeError), runClient(echHrr(&rec_buf, &@as([7]u8, @splat(1))), null).init_err);
    // Declined: the HelloRetryRequest has no extension. Transcript: message_hash(outer 1), HRR, outer 2.
    {
        const hrr_rec = echHrr(&rec_buf, null);
        try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(hrr_rec, &two).init_err);
        const hello2 = two.buffered()[tls.record_header_len + hello1.len + tls.record_header_len ..];
        try testing.expectEqualSlices(u8, hello1, two.buffered()[tls.record_header_len..][0..hello1.len]);
        Sha256.hash(hello1, &h1, .{});
        var th = Sha256.init(.{});
        th.update(&.{ 254, 0, 0, 32 });
        th.update(&h1);
        th.update(hrr_rec[tls.record_header_len..]);
        th.update(hello2);
        const n = try buildFlight13(&flight, hrr_rec, th, tm.server_hello[0..tm.server_hello_len], srv_sk_ech, echClientX25519(), .{ .leaf = true });
        // The outer hello 2 is the one on the wire and in the transcript.
        try testing.expectEqual(@as(?anyerror, error.EchRejected), runClient(flight[0..n], null).init_err);
    }
    // Accepted at the HelloRetryRequest. The inner hellos come out of the two payloads (one HPKE context).
    ov.host = "good.example.test";
    r.outer_len = 0;
    try echFirstHello(&r);
    const hello1b = r.msg();
    var ctx: EchCtx = undefined;
    try echReceiver(&ctx, hello1b, list[2..]);
    var pt: [hello_max]u8 = undefined;
    var inner1_buf: [hello_max]u8 = undefined;
    const inner1 = echInnerMsg(&inner1_buf, try echOpen(&ctx, hello1b, &pt), null);
    Sha256.hash(inner1, &h1, .{});
    // HRR transcript: message_hash(inner 1), HRR with the confirmation octets zero (RFC 9849 §7.2.1).
    var zero_conf = echHrr(&rec_buf, &@as([8]u8, @splat(0)));
    var th = Sha256.init(.{});
    th.update(&.{ 254, 0, 0, 32 });
    th.update(&h1);
    th.update(zero_conf[tls.record_header_len..]);
    const conf = echConfirm(tm.entropy[0..32], "hrr ech accept confirmation", th.peek());
    const hrr_rec = echHrr(&rec_buf, &conf);
    th = Sha256.init(.{});
    th.update(&.{ 254, 0, 0, 32 });
    th.update(&h1);
    th.update(hrr_rec[tls.record_header_len..]);
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(hrr_rec, &two).init_err);
    const hello2 = two.buffered()[tls.record_header_len + hello1b.len + tls.record_header_len ..];
    var inner2_buf: [hello_max]u8 = undefined;
    const inner2 = echInnerMsg(&inner2_buf, try echOpen(&ctx, hello2, &pt), null);
    th.update(inner2);
    var sh = echAcceptHello(&sh_buf, "", th, "");
    var n = try buildFlight13(&flight, hrr_rec, th, sh, srv_sk_ech, echClientX25519(), .{ .leaf = true });
    try testing.expectEqual(@as(?anyerror, null), runClient(flight[0..n], null).init_err);
    try testing.expect(info.ech_accepted);
    // The ServerHello after an accepted HelloRetryRequest confirms too: this one does not.
    sh = serverHello13(&sh_buf, .AES_128_GCM_SHA256, "");
    n = try buildFlight13(&flight, hrr_rec, th, sh, srv_sk_ech, echClientX25519(), .{ .leaf = true });
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(flight[0..n], null).init_err);
    // The extension of another value is a declined offer (the transcript is the outer hellos').
    var bad = conf;
    bad[0] ^= 1;
    zero_conf = echHrr(&rec_buf, &bad);
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(zero_conf, null).init_err);
}

// ── reassembly of handshake messages across records, and the handshake budget ──

test "mutation 2026-11-28: a Certificate or CertificateVerify split across encrypted records is joined; a CCS or the wrong cipher state in between is unexpected_message" {
    try ensureTemplates();
    scratchRecords();
    defer restoreRecords();
    var flight: [8192]u8 = undefined;
    const cx = echClientX25519();
    const sh = tm.server_hello[0..tm.server_hello_len];
    // The Certificate's first 2 octets (a partial header) and 100 octets after the EncryptedExtensions; a
    // CertificateVerify's first 10 after the Certificate (the buffers flip meanwhile).
    for ([_]V13{ .{ .frag_cert = 2 }, .{ .frag_cert = 100 }, .{ .frag_cv = 10 }, .{ .frag_cert = 100, .frag_cv = 10 } }) |v| {
        scratchRecords();
        const n = try buildFlight13(&flight, "", tm.th0, sh, srv_sk_ech, cx, v);
        const o = runClient(flight[0..n], null);
        try testing.expectEqual(@as(?anyerror, null), o.init_err);
        try testing.expectEqual(@as(u64, 8), o.app_octets);
    }
    // A ChangeCipherSpec between the two parts of a message (RFC 8446 §5.1).
    scratchRecords();
    var n = try buildFlight13(&flight, "", tm.th0, sh, srv_sk_ech, cx, .{ .frag_cert = 100, .ccs_after_ee = 1 });
    try testing.expectEqual(@as(?anyerror, error.TlsUnexpectedMessage), runClient(flight[0..n], null).init_err);
    // Empty handshake records: 16 are ignored, the 17th is unexpected_message; with a partial message pending too.
    for ([_]usize{ 0, 100 }) |frag| {
        scratchRecords();
        n = try buildFlight13(&flight, "", tm.th0, sh, srv_sk_ech, cx, .{ .empties = 16, .frag_cert = frag });
        try testing.expectEqual(@as(?anyerror, null), runClient(flight[0..n], null).init_err);
        scratchRecords();
        n = try buildFlight13(&flight, "", tm.th0, sh, srv_sk_ech, cx, .{ .empties = 17, .frag_cert = frag });
        try testing.expectEqual(@as(?anyerror, error.TlsUnexpectedMessage), runClient(flight[0..n], null).init_err);
    }
}

test "mutation 2026-11-28: a partial cleartext handshake message grows only up to the buffer: record_overflow" {
    try ensureTemplates();
    var in: [17 * 1024]u8 = undefined;
    // A ServerHello header announcing 65535 octets, then a full record: 4 + 16384 does not fit in 16385.
    var w = Writer.fixed(&in);
    putPlainBody(&w, &.{ 2, 0, 0xff, 0xff });
    const zeros: [16384]u8 = @splat(0);
    putPlainBody(&w, &zeros);
    try testing.expectEqual(@as(?anyerror, error.TlsRecordOverflow), runClient(w.buffered(), null).init_err);
    // One record of 16500 octets whose message is not complete: more than a buffer holds.
    w = Writer.fixed(&in);
    putPlainBody(&w, &([_]u8{ 2, 0xff, 0xff, 0xff } ++ @as([16496]u8, @splat(0))));
    try testing.expectEqual(@as(?anyerror, error.TlsRecordOverflow), runClient(w.buffered(), null).init_err);
}

/// A plaintext handshake record carrying `body` as is (not necessarily a whole message).
fn putPlainBody(w: *Writer, body: []const u8) void {
    w.writeByte(@backingInt(tls.ContentType.handshake)) catch unreachable;
    w.writeAll(&.{ 3, 3 }) catch unreachable;
    w.writeInt(u16, @intCast(body.len), .big) catch unreachable;
    w.writeAll(body) catch unreachable;
}

fn selectP256(_: ?*anyopaque, _: *const Client.CertificateRequestInfo) ?Client.ClientAuth {
    const S = struct {
        var key: Client.ClientAuth.PrivateKey = undefined;
        var chain: [1][]const u8 = undefined;
    };
    S.key = .{ .ecdsa_secp256r1_sha256 = server_key_der[7..39].* };
    S.chain = .{server_cert_der};
    return .{ .certificate_chain = &S.chain, .key = &S.key };
}

test "mutation 2026-11-28: ECH declined: a CertificateRequest is answered by an empty Certificate even when a credential is configured" {
    try ensureTemplates();
    scratchRecords();
    defer restoreRecords();
    var lb: [256]u8 = undefined;
    ov = .{ .ech = echList(&lb, "good.example.test"), .host = "inner.example" };
    defer ov = .{};
    var r: EchRun = .{ .list = ov.ech.? };
    try echFirstHello(&r);
    var th0 = Sha256.init(.{});
    th0.update(r.msg());
    var flight: [8192]u8 = undefined;
    const n = try buildFlight13(&flight, "", th0, tm.server_hello[0..tm.server_hello_len], srv_sk_ech, echClientX25519(), .{ .leaf = true, .cr_before_cert = true });
    const none = runClient(flight[0..n], null);
    try testing.expectEqual(@as(?anyerror, error.EchRejected), none.init_err);
    ov.select = .{ .select = selectP256 };
    const cred = runClient(flight[0..n], null);
    try testing.expectEqual(@as(?anyerror, error.EchRejected), cred.init_err);
    try testing.expectEqual(0, info.localCertificates().?.len);
    // Nothing of the credential goes out: the same octets as with none (an empty Certificate, no CertificateVerify).
    try testing.expectEqual(none.written, cred.written);
    // Control: an accepted offer's server does get the credential (a Certificate and a CertificateVerify).
    var inner_buf: [hello_max]u8 = undefined;
    var ctx: EchCtx = undefined;
    try echReceiver(&ctx, r.msg(), ov.ech.?[2..]);
    var pt: [hello_max]u8 = undefined;
    ov.host = "good.example.test";
    r.outer_len = 0;
    try echFirstHello(&r);
    try echReceiver(&ctx, r.msg(), ov.ech.?[2..]);
    const inner = echInnerMsg(&inner_buf, try echOpen(&ctx, r.msg(), &pt), null);
    var sh_buf: [256]u8 = undefined;
    const sh = echAcceptHello(&sh_buf, "", Sha256.init(.{}), inner);
    th0 = Sha256.init(.{});
    th0.update(inner);
    const n2 = try buildFlight13(&flight, "", th0, sh, srv_sk_ech, echClientX25519(), .{ .leaf = true, .cr_before_cert = true });
    const accepted = runClient(flight[0..n2], null);
    try testing.expectEqual(@as(?anyerror, null), accepted.init_err);
    try testing.expect(accepted.written > none.written + 300);
    try testing.expectEqual(1, info.localCertificates().?.len);
    try testing.expectEqualSlices(u8, server_cert_der, info.localCertificates().?[0]);
}

test "mutation 2026-11-28: ECH offered with a cached ticket: the outer hello carries no PSK, and a server that declines ECH may not accept one" {
    try ensureTemplates();
    scratchRecords();
    defer restoreRecords();
    var entries: [1]Client.ClientSession = undefined;
    var cache: Client.SessionCache = .init(&entries, null);
    defer cache.deinit();
    const e = cache.reserve("psk.test").?;
    e.hash = .sha256;
    e.psk = @splat(0x11);
    @memcpy(e.ticket_buf[0..4], "tkt!");
    e.ticket_len = 4;
    e.ticket_lifetime_s = 3600;
    e.received_ms = 0;
    e.usable = true;
    var lb: [256]u8 = undefined;
    ov = .{ .ech = echList(&lb, "good.example.test"), .host = "psk.test", .cache = &cache };
    defer ov = .{};
    var r: EchRun = .{ .list = ov.ech.? };
    try echFirstHello(&r);
    // The PSK is the inner hello's (RFC 9849 §6.1.2 on the outer hello: no resumption secrets).
    try testing.expect(ech.findExt(r.msg(), @backingInt(tls.ExtensionType.pre_shared_key)) == null);
    // Selected identity 0 in a ServerHello of a server that declined ECH: illegal_parameter.
    var sh_buf: [256]u8 = undefined;
    var rec: [300]u8 = undefined;
    const msg = serverHello13(&sh_buf, .AES_128_GCM_SHA256, &.{ 0, 41, 0, 2, 0, 0 });
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(plainRecord(&rec, msg), null).init_err);
}

test "mutation 2026-11-28: a message started at the end of the cleartext ServerHello record cannot be continued by an encrypted record" {
    try ensureTemplates();
    scratchRecords();
    defer restoreRecords();
    var sh_plus: [160]u8 = undefined;
    const sh = tm.server_hello[0..tm.server_hello_len];
    @memcpy(sh_plus[0..sh.len], sh);
    @memcpy(sh_plus[sh.len..][0..4], &[_]u8{ 8, 0, 0, 10 }); // the header of an EncryptedExtensions, no body
    var flight: [8192]u8 = undefined;
    const n = try buildFlight13(&flight, "", tm.th0, sh_plus[0 .. sh.len + 4], srv_sk_ech, echClientX25519(), .{ .ccs_after_sh = 0 });
    try testing.expectEqual(@as(?anyerror, error.TlsUnexpectedMessage), runClient(flight[0..n], null).init_err);
}

// ── mutation 2026-12-03: Options.signature_algorithms judges the server's signature ──

/// `runClient` with the client's `signature_algorithms` set to `sigs`. The
/// ClientHello differs from the template's, so a TLS 1.3 flight for it is
/// built over this hello (`flightForSigs`).
fn runClientSigs(input: []const u8, out_copy: ?*Writer, sigs: []const tls.SignatureScheme) Outcome {
    @memcpy(in_buf[0..input.len], input);
    var reader = Reader.fixed(&in_buf);
    reader.end = input.len;
    var dw: Writer.Discarding = .init(&out_buf);
    var fw = Writer.fixed(&big_out);
    const w: *Writer = if (out_copy != null) &fw else &dw.writer;
    info = .init(&info_storage);
    const opts: Client.Options = .{
        .host = .no_verification,
        .ca = .no_verification,
        .write_buffer = &write_buf,
        .read_buffer = &read_buf,
        .entropy = &tm.entropy,
        .realtime_now = .{ .nanoseconds = 0 },
        .connection_info = &info,
        .client_auth_select = .{ .select = selectNone },
        .signature_algorithms = sigs,
        .key_share_groups = &flight_key_shares,
    };
    var o: Outcome = .{};
    if (Client.initInto(&sink, &reader, w, opts)) |_| {
        if (sink.reader.discardRemaining()) |n| o.app_octets = n else |e| o.read_err = e;
    } else |e| o.init_err = e;
    o.written = if (out_copy != null) fw.end else dw.fullCount();
    if (out_copy) |c| c.* = fw;
    return o;
}

/// The template's TLS 1.3 server flight, rebuilt over the ClientHello a client
/// with `sigs` writes.
fn flightForSigs(out: []u8, sigs: []const tls.SignatureScheme) !usize {
    var hello_copy: Writer = undefined;
    const e = runClientSigs("", &hello_copy, sigs);
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), e.init_err);
    var th0 = Sha256.init(.{});
    th0.update(hello_copy.buffered()[tls.record_header_len..]);
    const client_x25519 = X25519.KeyPair.generateDeterministic(tm.entropy[208..240].*);
    return buildFlight13(out, "", th0, tm.server_hello[0..tm.server_hello_len], @splat(0x5c), client_x25519.public_key, .{});
}

test "mutation 2026-12-03: signature_algorithms is the policy for a TLS 1.2 ServerKeyExchange signature and a TLS 1.3 CertificateVerify" {
    try ensureTemplates();
    scratchRecords();
    defer restoreRecords();
    const p256_only: []const tls.SignatureScheme = &.{.ecdsa_secp256r1_sha256};
    const ed_only: []const tls.SignatureScheme = &.{.ed25519};
    // TLS 1.2 (the template's ServerKeyExchange is signed ecdsa_secp256r1_sha256): offered, it goes
    // on to the missing ServerHelloDone; not offered, it is the signature scheme that is refused.
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClientSigs(tm.f12[0..tm.f12_len], null, p256_only).init_err);
    try testing.expectEqual(@as(?anyerror, error.TlsBadSignatureScheme), runClientSigs(tm.f12[0..tm.f12_len], null, ed_only).init_err);
    // TLS 1.3 (CertificateVerify signed ecdsa_secp256r1_sha256), over the hello each client wrote.
    var flight: [8192]u8 = undefined;
    var n = try flightForSigs(&flight, p256_only);
    const ok = runClientSigs(flight[0..n], null, p256_only);
    try testing.expectEqual(@as(?anyerror, null), ok.init_err);
    try testing.expectEqual(@as(u64, 8), ok.app_octets);
    n = try flightForSigs(&flight, ed_only);
    try testing.expectEqual(@as(?anyerror, error.TlsBadSignatureScheme), runClientSigs(flight[0..n], null, ed_only).init_err);
}

// ── a Certificate over 2^14 octets (`Options.handshake_buffer`) ─────────

/// Three further CertificateEntries of this many octets make the message
/// longer than `init` joins by itself. Each is a well-formed certificate, as
/// every entry must be, of under `x509.safe.max_certificate_len` octets.
const long_extra = 7000;
const long_entries = 3;

/// `server_cert_der` grown to `long_extra` octets by a longer signature,
/// which `.no_verification` never checks.
fn paddedCertificate(buf: *[long_extra]u8) void {
    const der = server_cert_der;
    // Past tbsCertificate and signatureAlgorithm to the signature.
    var at: usize = 4;
    for (0..2) |_| at += switch (der[at + 1]) {
        0x81 => 3 + @as(usize, der[at + 2]),
        0x82 => 4 + @as(usize, std.mem.readInt(u16, der[at + 2 ..][0..2], .big)),
        else => |n| 2 + @as(usize, n),
    };
    @memset(buf, 0);
    buf[0..2].* = .{ 0x30, 0x82 };
    std.mem.writeInt(u16, buf[2..4], long_extra - 4, .big);
    @memcpy(buf[4..at], der[4..at]);
    buf[at..][0..2].* = .{ 0x03, 0x82 };
    std.mem.writeInt(u16, buf[at + 2 ..][0..2], @intCast(long_extra - at - 4), .big);
}

var long_hb: [long_entries * long_extra + 1024]u8 = undefined;
var long_in: [3 * Client.min_buffer_len]u8 = undefined;

/// The Certificate message of `buildFlight12` / `13` (`tls13` adds the
/// request context and the extension blocks) with the long second entry.
fn longCertificate(buf: []u8, tls13_form: bool) []const u8 {
    var w = Writer.fixed(buf[4..]);
    if (tls13_form) w.writeByte(0) catch unreachable;
    const list_at = w.end;
    w.writeInt(u24, 0, .big) catch unreachable;
    var padded: [long_extra]u8 = undefined;
    paddedCertificate(&padded);
    for (0..1 + long_entries) |i| {
        const der: []const u8 = if (i == 0) server_cert_der else &padded;
        w.writeInt(u24, @intCast(der.len), .big) catch unreachable;
        w.writeAll(der) catch unreachable;
        if (tls13_form) w.writeInt(u16, 0, .big) catch unreachable;
    }
    std.mem.writeInt(u24, buf[4 + list_at ..][0..3], @intCast(w.end - list_at - 3), .big);
    buf[0] = @backingInt(tls.HandshakeType.certificate);
    std.mem.writeInt(u24, buf[1..4], @intCast(w.end), .big);
    return buf[0 .. 4 + w.end];
}

/// `buildFlight12`'s flight with that Certificate, the ServerKeyExchange
/// sharing its last record; `between` goes in after its first record.
fn longFlight12(out: []u8, between: []const u8) !usize {
    var short: [4096]u8 = undefined;
    const n = try buildFlight12(&short, .{});
    const sh_len = 5 + std.mem.readInt(u16, short[3..5], .big);
    const cert_len = 5 + std.mem.readInt(u16, short[sh_len + 3 ..][0..2], .big);
    const ske_at = sh_len + cert_len;
    const ske = short[ske_at + 5 ..][0..std.mem.readInt(u16, short[ske_at + 3 ..][0..2], .big)];
    var msgs: [long_entries * long_extra + 4096]u8 = undefined;
    const cert = longCertificate(&msgs, false);
    @memcpy(msgs[cert.len..][0..ske.len], ske);
    var w = Writer.fixed(out);
    w.writeAll(short[0..sh_len]) catch unreachable;
    putPlain(&w, msgs[0..9000]);
    w.writeAll(between) catch unreachable;
    putPlain(&w, msgs[9000..18000]);
    putPlain(&w, msgs[18000 .. cert.len + ske.len]);
    w.writeAll(short[ske_at + 5 + ske.len .. n]) catch unreachable;
    return w.end;
}

test "a TLS 1.2 Certificate over 2^14 octets: joined in handshake_buffer when lent and long enough" {
    try ensureTemplates();
    var probe: [long_entries * long_extra + 4096]u8 = undefined;
    const need = longCertificate(&probe, false).len;
    const n = try longFlight12(&long_in, "");
    const flight = long_in[0..n];
    defer ov = .{};
    // Empty, the default: as before.
    try testing.expectEqual(@as(?anyerror, error.TlsRecordOverflow), runClient(flight, null).init_err);
    ov.handshake_buffer = long_hb[0 .. need - 1];
    try testing.expectEqual(@as(?anyerror, error.TlsRecordOverflow), runClient(flight, null).init_err);
    // Exactly the message: through the ServerKeyExchange behind it in the
    // same record and ServerHelloDone, to the missing server Finished.
    ov.handshake_buffer = long_hb[0..need];
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(flight, null).init_err);
    try testing.expectEqual(1 + long_entries, info.peerCertificates().len);
    try testing.expectEqual(long_extra, info.peerCertificates()[long_entries].len);
    // Nothing else may come in between: not another content type ...
    var ccs: [6]u8 = .{ @backingInt(tls.ContentType.change_cipher_spec), 3, 3, 0, 1, 1 };
    const m = try longFlight12(&long_in, &ccs);
    try testing.expectEqual(@as(?anyerror, error.TlsUnexpectedMessage), runClient(long_in[0..m], null).init_err);
}

test "a TLS 1.3 Certificate over 2^14 octets: protected records joined in handshake_buffer" {
    try ensureTemplates();
    scratchRecords();
    defer restoreRecords();
    const client_x25519 = X25519.KeyPair.generateDeterministic(tm.entropy[208..240].*);
    var probe: [long_entries * long_extra + 4096]u8 = undefined;
    const need = longCertificate(&probe, true).len;
    const sh = tm.server_hello[0..tm.server_hello_len];
    defer ov = .{};
    // Alone in its records, and begun behind the EncryptedExtensions.
    for ([_]usize{ 0, 100 }) |frag| {
        const n = try buildFlight13(&long_in, "", tm.th0, sh, @splat(0x5c), client_x25519.public_key, .{ .long_cert = true, .frag_cert = frag });
        const flight = long_in[0..n];
        ov = .{};
        try testing.expectEqual(@as(?anyerror, error.TlsRecordOverflow), runClient(flight, null).init_err);
        ov.handshake_buffer = long_hb[0 .. need - 1];
        try testing.expectEqual(@as(?anyerror, error.TlsRecordOverflow), runClient(flight, null).init_err);
        ov.handshake_buffer = long_hb[0..need];
        const o = runClient(flight, null);
        try testing.expectEqual(@as(?anyerror, null), o.init_err);
        try testing.expectEqual(1 + long_entries, info.peerCertificates().len);
        try testing.expectEqual(long_extra, info.peerCertificates()[long_entries].len);
    }
    // A record under another key in the middle of it.
    const n = try buildFlight13(&long_in, "", tm.th0, sh, @splat(0x5c), client_x25519.public_key, .{ .long_cert = true, .cleartext_inside = true });
    try testing.expectEqual(@as(?anyerror, error.TlsUnexpectedMessage), runClient(long_in[0..n], null).init_err);
}

test "a TLS 1.2 CertificateRequest over 2^14 octets goes through handshake_buffer too" {
    try ensureTemplates();
    var short: [4096]u8 = undefined;
    const n = try buildFlight12(&short, .{});
    const done_at = n - (5 + 4); // ServerHelloDone, the last record
    // ecdsa_sign, ecdsa_secp256r1_sha256, then 64 CA names of 300 octets
    // (the most `init` reads).
    var msg: [4 + 8 + 64 * 302]u8 = undefined;
    var w = Writer.fixed(&msg);
    w.writeByte(@backingInt(tls.HandshakeType.certificate_request)) catch unreachable;
    w.writeInt(u24, msg.len - 4, .big) catch unreachable;
    w.writeAll(&.{ 1, 64, 0, 2, 4, 3 }) catch unreachable;
    w.writeInt(u16, 64 * 302, .big) catch unreachable;
    for (0..64) |_| {
        w.writeInt(u16, 300, .big) catch unreachable;
        w.splatByteAll(0x30, 300) catch unreachable;
    }
    try testing.expectEqual(msg.len, w.end);
    var out = Writer.fixed(&long_in);
    out.writeAll(short[0..done_at]) catch unreachable;
    putPlain(&out, msg[0..16384]);
    putPlain(&out, msg[16384..]);
    out.writeAll(short[done_at..n]) catch unreachable;
    defer ov = .{};
    try testing.expectEqual(@as(?anyerror, error.TlsRecordOverflow), runClient(out.buffered(), null).init_err);
    ov.handshake_buffer = long_hb[0..msg.len];
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(out.buffered(), null).init_err);
}

test "a CertificateRequest of exactly 2^14 octets whose last record goes on: only handshake_buffer has the room" {
    try ensureTemplates();
    var short: [4096]u8 = undefined;
    const n = try buildFlight12(&short, .{});
    const done_at = n - (5 + 4); // ServerHelloDone, the last record
    var msg: [16384 + 4]u8 = undefined;
    var w = Writer.fixed(&msg);
    w.writeByte(@backingInt(tls.HandshakeType.certificate_request)) catch unreachable;
    w.writeInt(u24, 16384 - 4, .big) catch unreachable;
    w.writeAll(&.{ 1, 64, 0, 2, 4, 3 }) catch unreachable;
    w.writeInt(u16, 16384 - 12, .big) catch unreachable;
    for (0..54) |i| {
        const len: u16 = if (i < 53) 300 else 16384 - 12 - 53 * 302 - 2;
        w.writeInt(u16, len, .big) catch unreachable;
        w.splatByteAll(0x30, len) catch unreachable;
    }
    try testing.expectEqual(16384, w.end);
    w.writeAll(short[done_at + 5 .. n]) catch unreachable;
    var out = Writer.fixed(&long_in);
    out.writeAll(short[0..done_at]) catch unreachable;
    putPlain(&out, msg[0..16000]);
    putPlain(&out, msg[16000..]);
    defer ov = .{};
    try testing.expectEqual(@as(?anyerror, error.TlsRecordOverflow), runClient(out.buffered(), null).init_err);
    ov.handshake_buffer = long_hb[0..16384];
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(out.buffered(), null).init_err);
    // One too short for it: joined as without one.
    ov.handshake_buffer = long_hb[0..16383];
    try testing.expectEqual(@as(?anyerror, error.TlsRecordOverflow), runClient(out.buffered(), null).init_err);
}

// ── edges a delta mutation run found untested ───────────────────────────────

test "a HelloRetryRequest with legacy_version 0x0304 and no supported_versions is illegal_parameter" {
    try ensureTemplates();
    var rec: [300]u8 = undefined;
    const n = hrr(&rec, .AES_128_GCM_SHA256).len;
    // Control: as built, the second hello is sent and the input ends.
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(rec[0..n], null).init_err);
    // Take supported_versions (six octets) from the front of the extensions,
    // which leaves the cookie, and say TLS 1.3 in legacy_version instead.
    std.mem.copyForwards(u8, rec[n - 14 .. n - 6], rec[n - 8 .. n]);
    std.mem.writeInt(u16, rec[n - 16 ..][0..2], 8, .big);
    std.mem.writeInt(u16, rec[3..5], @intCast(n - 6 - 5), .big);
    std.mem.writeInt(u24, rec[6..9], @intCast(n - 6 - 9), .big);
    rec[10] = 4;
    try testing.expectEqual(@as(?anyerror, error.TlsIllegalParameter), runClient(rec[0 .. n - 6], null).init_err);
}

test "a CertificateRequest of 2^14 + 1 octets needs no handshake_buffer" {
    try ensureTemplates();
    var short: [4096]u8 = undefined;
    const n = try buildFlight12(&short, .{});
    const done_at = n - (5 + 4); // ServerHelloDone, the last record
    // ecdsa_sign, ecdsa_secp256r1_sha256, then 54 CA names of 300 octets and
    // one of 63: 16385 octets, what `init` joins by itself.
    var msg: [(1 << 14) + 1]u8 = undefined;
    var w = Writer.fixed(&msg);
    w.writeByte(@backingInt(tls.HandshakeType.certificate_request)) catch unreachable;
    w.writeInt(u24, msg.len - 4, .big) catch unreachable;
    w.writeAll(&.{ 1, 64, 0, 2, 4, 3 }) catch unreachable;
    w.writeInt(u16, 54 * 302 + 65, .big) catch unreachable;
    for (0..55) |i| {
        const len: u16 = if (i < 54) 300 else 63;
        w.writeInt(u16, len, .big) catch unreachable;
        w.splatByteAll(0x30, len) catch unreachable;
    }
    try testing.expectEqual(msg.len, w.end);
    var out = Writer.fixed(&long_in);
    out.writeAll(short[0..done_at]) catch unreachable;
    putPlain(&out, msg[0..9000]);
    putPlain(&out, msg[9000..]);
    out.writeAll(short[done_at..n]) catch unreachable;
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(out.buffered(), null).init_err);
}

test "a Certificate longer than the lent handshake_buffer is refused at its first record" {
    try ensureTemplates();
    var probe: [long_entries * long_extra + 4096]u8 = undefined;
    const need = longCertificate(&probe, false).len;
    _ = try longFlight12(&long_in, "");
    const sh_len = 5 + @as(usize, std.mem.readInt(u16, long_in[3..5], .big));
    const first = long_in[0 .. sh_len + 5 + 9000];
    defer ov = .{};
    ov.handshake_buffer = long_hb[0 .. need - 1];
    try testing.expectEqual(@as(?anyerror, error.TlsRecordOverflow), runClient(first, null).init_err);
    // Control: with room for it the client waits for the rest.
    ov.handshake_buffer = long_hb[0..need];
    try testing.expectEqual(@as(?anyerror, error.TlsConnectionTruncated), runClient(first, null).init_err);
}
