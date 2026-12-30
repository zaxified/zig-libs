// SPDX-License-Identifier: MIT

//! ctgrind_harness — the constant-time evidence for `SPEC.md`'s Hardening line.
//! Run it through `../../../scripts/checks/ctgrind.sh tlsclient`, which builds
//! every mode/taint combination and prints the control table.
//!
//! Not wired into `zig build test-tlsclient`: memcheck's context count is
//! valgrind's own output. `zig build check-ctgrind` only compiles it.
//!
//! ## What this measures
//!
//!  * `kex` — `Client.initInto` reading a canned TLS 1.3 ServerHello
//!    (x25519, TLS_AES_128_GCM_SHA256; built as `stackprobe_test.zig` builds
//!    it). Tainted: the key-share secrets in `Options.entropy` (bytes
//!    64..240: ML-KEM-768, P-256, P-384, X25519 seeds; the client random and
//!    legacy session id in 0..64 go out in the clear and stay defined). The
//!    client generates every key share, runs the X25519 exchange and derives
//!    the handshake key schedule, then fails on the truncated input. The
//!    encrypted part of the flight is NOT measured: tainting the handshake
//!    keys taints the decrypted server messages (certificate, extensions),
//!    and the client parses those as any TLS client must -- hundreds of
//!    contexts that say nothing about secrets (measured 2026-10-10: 696).
//!  * `cv` — `Client.signCertificateVerify` (the module's TLS 1.3
//!    client-certificate addition) with the client private key tainted, for
//!    all three key types (P-256, P-384, Ed25519).
//!  * `load` — `ClientKeyPair.fromPem` with the private scalar of the P-256
//!    and the P-384 key tainted (`load` below).
//!  * `quic` — `QuicClient` (`quic.zig`) through a whole resumed handshake
//!    with 0-RTT: the same key-share secrets and the session's PSK tainted.
//!    QUIC's CRYPTO octets are plain messages, so unlike `kex` nothing a
//!    parser reads is derived from a secret, and the row covers everything:
//!    the binder, the early secret, ECDHE, the handshake and application
//!    secrets, both Finished, the exporter, and a ticket's PSK.
//!
//! The in-file pattern is this module's own files; std's X25519/ML-KEM/
//! P-256/P-384/AES-GCM/HKDF carry their own constant-time story and are
//! counted in the total only.
//!
//! ## The propagation witness
//!
//! Every result is printed as `ctgrind_result={x}` over its bytes; the hex
//! formatter is not constant-time, so the total is non-zero while the in-file
//! count is zero.

const std = @import("std");
const sha2 = @import("sha2");
const builtin = @import("builtin");
const Client = @import("Client.zig");

const tls = std.crypto.tls;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const X25519 = std.crypto.dh.X25519;
const Sha256 = sha2.Sha256;
const Sha512 = sha2.Sha512;
const HmacT = std.crypto.auth.hmac.Hmac(sha2.Sha256);
const K = std.crypto.kdf.hkdf.Hkdf(HmacT);
const Aead = std.crypto.aead.aes_gcm.Aes128Gcm;
const Es256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;

const Target = enum { kex, cv, load, quic };
const Taint = enum { yes, no };

fn derive(comptime tag: []const u8, comptime len: usize) [len]u8 {
    var out: [(len + 63) / 64 * 64]u8 = undefined;
    var i: usize = 0;
    while (i * 64 < out.len) : (i += 1) {
        Sha512.hash(tag ++ &[_]u8{@intCast(i)}, out[i * 64 ..][0..64], .{});
    }
    return out[0..len].*;
}

fn reloadVolatile(comptime n: usize, src: *const [n]u8) [n]u8 {
    var out: [n]u8 = undefined;
    for (&out, src) |*o, *b| {
        const vb: *const volatile u8 = b;
        o.* = vb.*;
    }
    return out;
}

// ── the canned server flight (as `stackprobe_test.zig` builds it) ───────────

var entropy: [Client.Options.entropy_len]u8 = undefined;
var in_buf: [Client.min_buffer_len]u8 = undefined;
var in_len: usize = 0;
/// Where the ServerHello record ends inside the full flight.
var hello_len: usize = 0;
var out_buf: [8192]u8 = undefined;
var read_buf: [Client.min_buffer_len]u8 = undefined;
var write_buf: [Client.min_buffer_len]u8 = undefined;
var in_reader: Reader = undefined;
var out_writer: Writer = undefined;
var client: Client = undefined;

fn callInit() !void {
    in_reader = Reader.fixed(&in_buf);
    in_reader.end = in_len;
    out_writer = Writer.fixed(&out_buf);
    try Client.initInto(&client, &in_reader, &out_writer, .{
        .host = .no_verification,
        .ca = .no_verification,
        .write_buffer = &write_buf,
        .read_buffer = &read_buf,
        .entropy = &entropy,
        .realtime_now = .{ .nanoseconds = 0 },
        // Every key share generated, so every key generation is measured
        // (Go's default would make only two).
        .key_share_groups = &Client.std_groups,
        .groups = &Client.std_groups,
    });
}

fn putBytes(p: *usize, bytes: []const u8) void {
    @memcpy(in_buf[p.*..][0..bytes.len], bytes);
    p.* += bytes.len;
}

fn putInt(comptime T: type, p: *usize, v: T) void {
    std.mem.writeInt(T, in_buf[p.*..][0..@sizeOf(T)], v, .big);
    p.* += @sizeOf(T);
}

fn buildServerHello(share: []const u8) void {
    var p: usize = 5;
    in_buf[0..3].* = .{ 0x16, 3, 3 };
    in_buf[p] = 2; // server_hello
    p += 4;
    putInt(u16, &p, 0x0303);
    putBytes(&p, &derive("tls-server-random", 32));
    in_buf[p] = 32;
    p += 1;
    putBytes(&p, entropy[32..64]); // legacy_session_id echo
    putInt(u16, &p, @backingInt(tls.CipherSuite.AES_128_GCM_SHA256));
    in_buf[p] = 0;
    p += 1;
    putInt(u16, &p, @intCast(6 + 4 + 4 + share.len));
    putInt(u16, &p, @backingInt(tls.ExtensionType.supported_versions));
    putInt(u16, &p, 2);
    putInt(u16, &p, 0x0304);
    putInt(u16, &p, @backingInt(tls.ExtensionType.key_share));
    putInt(u16, &p, @intCast(4 + share.len));
    putInt(u16, &p, @backingInt(tls.NamedGroup.x25519));
    putInt(u16, &p, @intCast(share.len));
    putBytes(&p, share);
    std.mem.writeInt(u24, in_buf[6..9], @intCast(p - 9), .big);
    std.mem.writeInt(u16, in_buf[3..5], @intCast(p - 5), .big);
    in_len = p;
}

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

fn hsMsg(buf: []u8, typ: tls.HandshakeType, body: []const u8) []const u8 {
    buf[0] = @backingInt(typ);
    std.mem.writeInt(u24, buf[1..4], @intCast(body.len), .big);
    @memcpy(buf[4..][0..body.len], body);
    return buf[0 .. 4 + body.len];
}

fn appendRecord(key: [Aead.key_length]u8, iv: [Aead.nonce_length]u8, seq: u64, msg: []const u8) void {
    var pt: [2048]u8 = undefined;
    @memcpy(pt[0..msg.len], msg);
    pt[msg.len] = @backingInt(tls.ContentType.handshake);
    const inner = pt[0 .. msg.len + 1];
    const rec = in_buf[in_len..];
    rec[0..3].* = .{ @backingInt(tls.ContentType.application_data), 3, 3 };
    std.mem.writeInt(u16, rec[3..5], @intCast(inner.len + Aead.tag_length), .big);
    var nonce = iv;
    var seq_be: [8]u8 = undefined;
    std.mem.writeInt(u64, &seq_be, seq, .big);
    for (nonce[nonce.len - 8 ..], seq_be) |*b, s| b.* ^= s;
    Aead.encrypt(rec[5..][0..inner.len], rec[5 + inner.len ..][0..Aead.tag_length], inner, rec[0..5], nonce, key);
    in_len += 5 + inner.len + Aead.tag_length;
}

/// Builds the whole server flight in `in_buf` from an untainted pass.
fn buildFlight() !void {
    const srv_sk = derive("tls-server-x25519", 32);
    const srv_pub = X25519.recoverPublicKey(srv_sk);
    const cli = X25519.KeyPair.generateDeterministic(entropy[208..240].*);
    const shared = try X25519.scalarmult(srv_sk, cli.public_key);
    buildServerHello(&srv_pub);
    hello_len = in_len;

    // Capture the ClientHello: this run ends on the truncated input.
    if (callInit()) |_| return error.UnexpectedSuccess else |e| if (e != error.TlsConnectionTruncated) return e;
    var th = Sha256.init(.{});
    th.update(out_writer.buffered()[tls.record_header_len..]);
    th.update(in_buf[tls.record_header_len..in_len]);

    const dl = Sha256.digest_length;
    const zeroes = @as([dl]u8, @splat(0));
    const early = K.extract(&[1]u8{0}, &zeroes);
    const empty = tls.emptyHash(Sha256);
    const hs_derived = tls.hkdfExpandLabel(K, early, "derived", &empty, dl);
    const hs = K.extract(&hs_derived, &shared);
    const hello_hash = th.peek();
    const s_ts = tls.hkdfExpandLabel(K, hs, "s hs traffic", &hello_hash, dl);
    const key = tls.hkdfExpandLabel(K, s_ts, "key", "", Aead.key_length);
    const iv = tls.hkdfExpandLabel(K, s_ts, "iv", "", Aead.nonce_length);

    var buf: [2048]u8 = undefined;
    var body: [2048]u8 = undefined;
    putBytes(&in_len, &.{ @backingInt(tls.ContentType.change_cipher_spec), 3, 3, 0, 1, 1 });

    const ee = hsMsg(&buf, .encrypted_extensions, &.{ 0, 0 });
    th.update(ee);
    appendRecord(key, iv, 0, ee);

    const der = server_cert_der;
    body[0] = 0;
    std.mem.writeInt(u24, body[1..4], @intCast(3 + der.len + 2), .big);
    std.mem.writeInt(u24, body[4..7], @intCast(der.len), .big);
    @memcpy(body[7..][0..der.len], der);
    std.mem.writeInt(u16, body[7 + der.len ..][0..2], 0, .big);
    const cert = hsMsg(&buf, .certificate, body[0 .. 7 + der.len + 2]);
    th.update(cert);
    appendRecord(key, iv, 1, cert);

    const kp = try Es256.KeyPair.fromSecretKey(try Es256.SecretKey.fromBytes(server_key_der[7..39].*));
    const signed = strRepeat(" ", 64) ++ "TLS 1.3, server CertificateVerify\x00";
    var cv_msg: [signed.len + dl]u8 = undefined;
    cv_msg[0..signed.len].* = signed.*;
    cv_msg[signed.len..].* = th.peek();
    var sig_der: [Es256.Signature.der_encoded_length_max]u8 = undefined;
    const sig = (try kp.sign(&cv_msg, null)).toDer(&sig_der);
    std.mem.writeInt(u16, body[0..2], @backingInt(tls.SignatureScheme.ecdsa_secp256r1_sha256), .big);
    std.mem.writeInt(u16, body[2..4], @intCast(sig.len), .big);
    @memcpy(body[4..][0..sig.len], sig);
    const cv = hsMsg(&buf, .certificate_verify, body[0 .. 4 + sig.len]);
    th.update(cv);
    appendRecord(key, iv, 2, cv);

    const fin_key = tls.hkdfExpandLabel(K, s_ts, "finished", "", HmacT.key_length);
    const verify_data = tls.hmac(HmacT, &th.peek(), fin_key);
    const fin = hsMsg(&buf, .finished, &verify_data);
    appendRecord(key, iv, 3, fin);

    // Reach: the untainted flight is accepted.
    try callInit();
}

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    const target = std.meta.stringToEnum(Target, it.next() orelse return error.MissingTarget) orelse
        return error.UnknownTarget;
    const taint = std.meta.stringToEnum(Taint, it.next() orelse return error.MissingTaint) orelse
        return error.UnknownTaint;

    std.debug.print("valgrind_support={} target={t}\n", .{ builtin.valgrind_support, target });

    switch (target) {
        .load => try load(taint),
        .quic => try quicHandshake(taint),
        .kex => {
            entropy = derive("tls-kex-entropy", Client.Options.entropy_len);
            try buildFlight();
            // Measured: the ServerHello alone. Bytes 0..64 of the entropy are
            // the client random and the legacy session id, both sent in the
            // clear; 64..240 are the ML-KEM, P-256, P-384 and X25519 secrets.
            in_len = hello_len;
            if (taint == .yes) std.valgrind.memcheck.makeMemUndefined(entropy[64..]);
            entropy = reloadVolatile(entropy.len, &entropy);
            if (callInit()) |_| return error.UnexpectedSuccess else |e| if (e != error.TlsConnectionTruncated) return e;
            // The key shares the client sent (derived from the secrets).
            std.debug.print("ctgrind_result={x}\n", .{out_writer.buffered()});
        },
        .cv => {
            const msg = strRepeat(" ", 64) ++ "TLS 1.3, client CertificateVerify\x00" ++ derive("transcript", 32);
            const p256 = Client.ClientAuth.PrivateKey{ .ecdsa_secp256r1_sha256 = (try Es256.KeyPair.generateDeterministic(derive("p256", 32))).secret_key.bytes };
            const p384 = Client.ClientAuth.PrivateKey{ .ecdsa_secp384r1_sha384 = (try std.crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair.generateDeterministic(derive("p384", 48))).secret_key.bytes };
            const ed = Client.ClientAuth.PrivateKey{ .ed25519 = derive("ed25519", 32) };
            for ([_]Client.ClientAuth.PrivateKey{ p256, p384, ed }) |k0| {
                var k = k0;
                if (taint == .yes) switch (k) {
                    .ecdsa_secp256r1_sha256, .ed25519 => |*raw| std.valgrind.memcheck.makeMemUndefined(raw),
                    .ecdsa_secp384r1_sha384 => |*raw| std.valgrind.memcheck.makeMemUndefined(raw),
                    .rsa => unreachable, // RSA's private op is claimed by the rsa module's own rows
                    // Not in this row: the signing is std's ML-DSA (tlsclient only
                    // dispatches to it), which no row of the collection measures yet
                    // (tlsserver signs with it too); FIPS 204's rejection loop would
                    // land in std's frames, not tlsclient's.
                    .mldsa44, .mldsa65, .mldsa87 => unreachable,
                    .external => unreachable, // no key in this process to taint
                };
                var rng = std.Random.DefaultCsprng.init(@splat(3));
                var out: [Client.max_signature_len]u8 = undefined;
                const sig = try Client.signCertificateVerify(&out, &k, k.scheme(), .{ .message = msg }, rng.random());
                std.debug.print("ctgrind_result={x}\n", .{sig});
                // TLS 1.2: the same keys over a handshake-messages digest.
                if (k != .ed25519) {
                    const sig12 = try Client.signCertificateVerify(&out, &k, .ecdsa_secp384r1_sha384, .{ .digest = &derive("digest", 48) }, rng.random());
                    std.debug.print("ctgrind_result={x}\n", .{sig12});
                }
            }
        },
    }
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

// ── the client key's load (`load`) ──────────────────────────────────────────

/// `ClientKeyPair.fromPem` of the P-256 and P-384 DER keys with the private
/// scalar's octets tainted: the DER walk, the scalar's range verdict and the
/// public point compared with the leaf's (`keypair.ecMatches`).
fn load(taint: Taint) !void {
    const ClientKeyPair = @import("keypair.zig").ClientKeyPair;
    inline for (.{ "p256", "p384" }, .{ 32, 48 }) |curve, n| {
        var buf: [1 << 16]u8 = undefined;
        var fba: std.heap.FixedBufferAllocator = .init(&buf);
        const gpa = fba.allocator();
        const chain = @embedFile("testdata/client-" ++ curve ++ ".pem");
        const der = try gpa.dupe(u8, @embedFile("testdata/client-" ++ curve ++ ".key.der"));
        // SEC1: SEQUENCE { INTEGER 1, OCTET STRING scalar, ... }.
        const at = std.mem.find(u8, der, &.{ 0x02, 0x01, 0x01, 0x04, n }).? + 5;
        if (taint == .yes) std.valgrind.memcheck.makeMemUndefined(der[at..][0..n]);
        var kp: ClientKeyPair = undefined;
        try ClientKeyPair.fromPem(&kp, gpa, chain, der, null);
        switch (kp.key) {
            .ecdsa_secp256r1_sha256 => |s| std.debug.print("p256 ctgrind_result={x}\n", .{s}),
            .ecdsa_secp384r1_sha384 => |s| std.debug.print("p384 ctgrind_result={x}\n", .{s}),
            else => unreachable,
        }
    }
}

// ── QUIC (`quic`) ───────────────────────────────────────────────────────────

const quic = @import("quic.zig");
const session = @import("session.zig");

var quic_client: quic.QuicClient = undefined;
var quic_in: [quic.default_input_len]u8 = undefined;
var quic_out: [Client.min_buffer_len]u8 = undefined;
var quic_storage: [1]session.ClientSession = undefined;

fn quicHandshake(taint: Taint) !void {
    const name = "ctgrind.example";
    entropy = derive("tls-quic-entropy", Client.Options.entropy_len);
    const psk = derive("quic-psk", 32);
    var cache: session.SessionCache = .init(&quic_storage, null);
    const e = cache.reserveKind(.quic, name).?;
    e.usable = true;
    e.hash = .sha256;
    e.psk[0..32].* = psk;
    e.ticket_buf[0..6].* = "ticket".*;
    e.ticket_len = 6;
    e.ticket_lifetime_s = 3600;
    if (!e.setQuic(0x1301, 0xffffffff, "h3", "params")) return error.NotStored;
    const kept = quic_storage;

    // The first pass is untainted: its ClientHello is the transcript the
    // server's messages are made over; the second one is measured.
    var flight: [3][512]u8 = undefined;
    var lens: [3]usize = undefined;
    for (0..2) |pass| {
        quic_storage = kept;
        if (pass == 1 and taint == .yes) {
            std.valgrind.memcheck.makeMemUndefined(entropy[64..]);
            std.valgrind.memcheck.makeMemUndefined(e.psk[0..32]);
        }
        entropy = reloadVolatile(entropy.len, &entropy);
        try quic_client.initInto(&.{
            .host = .{ .explicit = name },
            .ca = .no_verification,
            .alpn_protocols = &.{"h3"},
            .transport_parameters = "client",
            .session_cache = &cache,
            .early_data = true,
            .entropy = &entropy,
            .realtime_now = .{ .nanoseconds = 0 },
            // Every key generation, as in `kex`.
            .key_share_groups = &Client.std_groups,
            .groups = &Client.std_groups,
        }, .{ .in = &quic_in, .out = &quic_out });
        const ch = quic_client.output().?.data;
        if (pass == 0) try quicFlight(ch, &psk, &flight, &lens);
        // The key shares and the binder.
        if (pass == 1) std.debug.print("ctgrind_result={x}\n", .{ch});
        quic_client.discardOutput(ch.len);
        if (pass == 1) std.debug.print("ctgrind_result={x}\n", .{quic_client.secret(.write, .early).?});
        _ = try quic_client.feed(.initial, flight[0][0..lens[0]]);
        if (pass == 1) std.debug.print("ctgrind_result={x}\n", .{quic_client.secret(.write, .handshake).?});
        const done = try quic_client.feed(.handshake, flight[1][0..lens[1]]);
        if (!done.handshake_done or !quic_client.didResume()) return error.NotDone;
        const ticket = try quic_client.feed(.application, flight[2][0..lens[2]]);
        if (!ticket.ticket_stored) return error.NoTicket;
        if (pass == 0) continue;
        var km: [32]u8 = undefined;
        try quic_client.exportKeyingMaterial("EXPORTER-ctgrind", "context", &km);
        std.debug.print("ctgrind_result={x}\n", .{quic_client.output().?.data});
        std.debug.print("ctgrind_result={x}\n", .{quic_client.secret(.read, .application).?});
        std.debug.print("ctgrind_result={x}\n", .{quic_client.secret(.write, .application).?});
        std.debug.print("ctgrind_result={x}\n", .{km});
        std.debug.print("ctgrind_result={x}\n", .{e.psk[0..32]});
    }
}

/// ServerHello, EncryptedExtensions with the Finished, and a ticket, for the
/// ClientHello `ch` (std's functions, none of the module's).
fn quicFlight(ch: []const u8, psk: *const [32]u8, out: *[3][512]u8, lens: *[3]usize) !void {
    const dl = Sha256.digest_length;
    const srv_sk = derive("tls-server-x25519", 32);
    const cli = X25519.KeyPair.generateDeterministic(entropy[208..240].*);
    const shared = try X25519.scalarmult(srv_sk, cli.public_key);
    const sh = "\x02\x00\x00\x5c" ++ "\x03\x03" ++ strRepeat("r", 32) ++ "\x00\x13\x01\x00" ++ "\x00\x34" ++
        "\x00\x2b\x00\x02\x03\x04" ++ "\x00\x29\x00\x02\x00\x00" ++ "\x00\x33\x00\x24\x00\x1d\x00\x20" ++ X25519.recoverPublicKey(srv_sk);
    @memcpy(out[0][0..sh.len], sh);
    std.mem.writeInt(u24, out[0][1..4], sh.len - 4, .big);
    lens[0] = sh.len;
    var th = Sha256.init(.{});
    th.update(ch);
    th.update(out[0][0..sh.len]);
    const zeroes = @as([dl]u8, @splat(0));
    const empty = tls.emptyHash(Sha256);
    const early = K.extract(&zeroes, psk);
    const hs = K.extract(&tls.hkdfExpandLabel(K, early, "derived", &empty, dl), &shared);
    const s_ts = tls.hkdfExpandLabel(K, hs, "s hs traffic", &th.peek(), dl);
    // ALPN, the transport parameters, early_data.
    const ee = "\x08\x00\x00\x17\x00\x15" ++ "\x00\x10\x00\x05\x00\x03\x02h3" ++ "\x00\x39\x00\x04serv" ++ "\x00\x2a\x00\x00";
    comptime std.debug.assert(ee.len == 4 + 0x17);
    out[1][0..ee.len].* = ee.*;
    th.update(ee);
    const fin_key = tls.hkdfExpandLabel(K, s_ts, "finished", "", HmacT.key_length);
    const verify_data = tls.hmac(HmacT, &th.peek(), fin_key);
    out[1][ee.len..][0..4].* = "\x14\x00\x00\x20".*;
    out[1][ee.len + 4 ..][0..dl].* = verify_data;
    lens[1] = ee.len + 4 + dl;
    const nst = "\x04\x00\x00\x13" ++ "\x00\x00\x0e\x10" ++ "\x00\x00\x00\x01" ++ "\x01n" ++ "\x00\x05again" ++ "\x00\x00";
    comptime std.debug.assert(nst.len == 4 + 0x13);
    out[2][0..nst.len].* = nst.*;
    lens[2] = nst.len;
}
