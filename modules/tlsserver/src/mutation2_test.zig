// SPDX-License-Identifier: MIT

//! Tests added by wave 2 of the whole-module mutation run of 2026-11-06:
//! each decides a mutant of wave 1 that survived (guards, error mappings and
//! size arithmetic of the record layer).

const std = @import("std");
const testing = std.testing;
const record = @import("record.zig");
const inbound = @import("inbound.zig");
const outbound = @import("outbound.zig");
const keys = @import("keys.zig");
const key_vectors = @import("key_vectors.zig");
const keycodec = @import("keycodec");
const x509 = @import("x509");

const secret32: [32]u8 = @splat(4);

/// A protected record carrying `inner` (content, type, padding) as it is, sealed under
/// `secret32` at sequence 0 with AES-128-GCM: for inner texts `Protection.seal` refuses.
fn sealInner(out: []u8, inner: []const u8) []u8 {
    var key: [32]u8 = undefined;
    var iv: [12]u8 = undefined;
    _ = record.Protection.trafficKeyIv(.aes_128_gcm_sha256, &secret32, &key, &iv) catch unreachable;
    const len = inner.len + record.tag_len;
    out[0..5].* = .{ 23, 3, 3, @intCast(len >> 8), @intCast(len & 0xff) };
    var tag: [16]u8 = undefined;
    std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(out[5..][0..inner.len], &tag, inner, out[0..5], iv, key[0..16].*);
    @memcpy(out[5 + inner.len ..][0..16], &tag);
    return out[0 .. 5 + len];
}

var joiner_buf: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
var rec_buf: [5 + 16402 + 16]u8 = undefined;

fn protectedIn() !inbound.Inbound {
    var in = inbound.Inbound.init(&joiner_buf);
    try in.installRx(.aes_128_gcm_sha256, &secret32);
    return in;
}

test "record: trafficKeyIv refuses a secret of the wrong length" {
    var key: [32]u8 = undefined;
    var iv: [12]u8 = undefined;
    const buf: [64]u8 = @splat(7);
    const Case = struct { s: record.CipherSuite, n: usize };
    for ([_]Case{ .{ .s = .aes_128_gcm_sha256, .n = 32 }, .{ .s = .aes_256_gcm_sha384, .n = 48 }, .{ .s = .chacha20_poly1305_sha256, .n = 32 } }) |c| {
        try testing.expectError(error.BadKeyLength, record.Protection.trafficKeyIv(c.s, buf[0 .. c.n + 1], &key, &iv));
        try testing.expectError(error.BadKeyLength, record.Protection.trafficKeyIv(c.s, buf[0 .. c.n - 1], &key, &iv));
        _ = try record.Protection.trafficKeyIv(c.s, buf[0..c.n], &key, &iv);
    }
}

test "inbound: a record that opens but whose inner text is over 2^14 + 1, all zero, or out of sequence" {
    // Inner text of 2^14 + 2 octets (content, then type): RecordOverflow after the MAC.
    var inner: [16386]u8 = @splat(1);
    inner[16385] = 23;
    var in = try protectedIn();
    in.app_data_ok = true;
    try testing.expectError(error.RecordOverflow, in.next(sealInner(&rec_buf, &inner)));
    // The same bound exactly is application data.
    in = try protectedIn();
    in.app_data_ok = true;
    const r = try in.next(sealInner(&rec_buf, inner[1..]));
    try testing.expectEqual(@as(usize, 16384), r.event.app_data.len);
    // An inner text of zeros has no content type (RFC 8446 §5.4): unexpected_message.
    in = try protectedIn();
    try testing.expectError(error.UnexpectedMessage, in.next(sealInner(&rec_buf, &.{0})));
    // A receive sequence at 2^64 - 1 is exhausted, whatever the record.
    in = try protectedIn();
    in.rx.seq = std.math.maxInt(u64);
    try testing.expectError(error.SequenceExhausted, in.next(sealInner(&rec_buf, &.{ 'h', 'i', 23 })));
}

test "inbound: an early-data record that fails its MAC is skipped only within the budget, to the octet" {
    var in = try protectedIn();
    in.skip_early = 21;
    var rec: [26]u8 = @splat(9);
    rec[0..5].* = .{ 23, 3, 3, 0, 21 };
    const r = try in.next(&rec);
    try testing.expect(r.event == .need_more);
    try testing.expectEqual(@as(usize, 26), r.consumed);
    try testing.expectEqual(@as(usize, 0), in.skip_early);
    in = try protectedIn();
    in.skip_early = 20;
    try testing.expectError(error.BadRecordMac, in.next(&rec));
}

test "inbound: while protected, a plaintext record over 2^14 is an overflow and a plaintext alert is at most two octets" {
    var in = try protectedIn();
    var hdr = [_]u8{ 22, 3, 3, 0x40, 0x01 };
    try testing.expectError(error.RecordOverflow, in.next(&hdr));
    in = try protectedIn();
    var alert3 = [_]u8{ 21, 3, 3, 0, 3, 1, 0, 0 };
    try testing.expectError(error.UnexpectedMessage, in.next(&alert3));
}

test "inbound: plaintext application data is not skipped while a handshake message is half held" {
    var in = inbound.Inbound.init(&joiner_buf);
    in.skip_early = 100;
    var rec = [_]u8{ 22, 3, 3, 0, 6, 1, 0, 0, 10, 0xaa, 0xbb, 23, 3, 3, 0, 1, 0 };
    try testing.expectError(error.UnexpectedMessage, in.next(&rec));
}

test "inbound: a protected alert or application data while a handshake message is half held is interleaving" {
    var in = try protectedIn();
    try in.joiner.push(&.{ 1, 0, 0, 10, 0xaa, 0xbb });
    try testing.expectError(error.UnexpectedMessage, in.next(sealInner(&rec_buf, &.{ 2, 40, 21 })));
    in = try protectedIn();
    in.app_data_ok = true;
    try in.joiner.push(&.{ 1, 0, 0, 10, 0xaa, 0xbb });
    try testing.expectError(error.UnexpectedMessage, in.next(sealInner(&rec_buf, &.{ 'h', 'i', 23 })));
}

test "inbound: more warning alerts than max_warning_alerts are unexpected_message" {
    var in = inbound.Inbound.init(&joiner_buf);
    var stream: [7 * 5]u8 = undefined;
    for (0..5) |i| stream[i * 7 ..][0..7].* = .{ 21, 3, 3, 0, 2, 1, 90 };
    try testing.expectError(error.UnexpectedMessage, in.next(&stream));
    // Four are ignored.
    in = inbound.Inbound.init(&joiner_buf);
    const r = try in.next(stream[0 .. 4 * 7]);
    try testing.expect(r.event == .need_more);
}

test "outbound: slot reserves one more record overhead when the free space is a whole number of records" {
    var buf: [outbound.alert_reserve + 2 * 517]u8 = undefined;
    var ob = outbound.Outbound.init(&buf);
    ob.max_fragment = 512;
    // 1034 free, 517 per record: exactly two records, 5 octets of header each.
    try testing.expectEqual(@as(usize, 1034 - 2 * 5), ob.slot().len);
}

test "outbound: max_fragment above 2^14 is clamped to 2^14" {
    var buf: [3 * record.max_record_len]u8 = undefined;
    var ob = outbound.Outbound.init(&buf);
    ob.max_fragment = 0xffff;
    const s = ob.slot();
    @memset(s[0 .. record.max_plaintext_len + 1], 0x55);
    try ob.commit(.handshake, record.max_plaintext_len + 1);
    const h = record.parseHeader(ob.pending()[0..5]);
    try testing.expectEqual(@as(u16, record.max_plaintext_len), h.length);
    const h2 = record.parseHeader(ob.pending()[5 + h.length ..][0..5]);
    try testing.expectEqual(@as(u16, 1), h2.length);
}

test "outbound: committing nothing makes one empty record" {
    var buf: [128]u8 = undefined;
    var ob = outbound.Outbound.init(&buf);
    try ob.commit(.application_data, 0);
    try testing.expectEqualSlices(u8, &.{ 23, 3, 3, 0, 0 }, ob.pending());
}

test "outbound: write fits a buffer to the octet" {
    var buf: [7]u8 = undefined;
    var ob = outbound.Outbound.init(&buf);
    try ob.write(.alert, &.{ 1, 0 });
    try testing.expectEqual(@as(usize, 7), ob.len);
    ob.discard(7);
    try testing.expectError(error.OutputFull, ob.write(.alert, &.{ 1, 0, 0 }));
}

test "outbound: QUIC keeps handshake data only, to the octet, and wipes what write copied" {
    var buf: [16]u8 = @splat(0);
    var q = outbound.Outbound.init(&buf);
    q.quic = true;
    try testing.expectError(error.OutputFull, q.commit(.handshake, 17));
    try q.commit(.handshake, 16);
    try testing.expectEqual(@as(usize, 16), q.len);
    q.wipe();
    // write: only handshake data, and everything it copied is wiped.
    var q2 = outbound.Outbound.init(&buf);
    q2.quic = true;
    try q2.write(.alert, &.{ 1, 0 });
    try q2.write(.change_cipher_spec, &.{1});
    try testing.expectEqual(@as(usize, 0), q2.len);
    try q2.write(.handshake, "abc");
    try testing.expectEqual(@as(usize, 3), q2.len);
    q2.wipe();
    try testing.expect(std.mem.allEqual(u8, &buf, 0));
}

// ---- Wave 4 (2026-11-12 whole-module re-run, strict verdicts).

test "wave 4: inbound: a QUIC receive side installs no key" {
    var in = inbound.Inbound.init(&joiner_buf);
    in.quic = true;
    try in.installRx(.aes_128_gcm_sha256, &secret32);
    try testing.expect(!in.protected);
}

test "wave 4: inbound: an undecryptable record is not skipped as refused early data while a handshake message is half held" {
    var in = try protectedIn();
    in.skip_early = 100;
    try in.joiner.push(&.{ 1, 0, 0, 10, 0xaa, 0xbb });
    var rec: [26]u8 = @splat(9);
    rec[0..5].* = .{ 23, 3, 3, 0, 21 };
    try testing.expectError(error.BadRecordMac, in.next(&rec));
    // The same record with nothing held is skipped within the budget.
    in = try protectedIn();
    in.skip_early = 100;
    const r = try in.next(&rec);
    try testing.expect(r.event == .need_more);
}

test "record burns: each suite's burn keeps a quarter over the deepest reach measured on the builds the probe cannot run here" {
    // `burn.zig` records the deepest dirty stack of the record body over six
    // builds (ReleaseFast and ReleaseSafe, x86-64 and arm64, both key sizes,
    // 0 B to 16 KiB records): 1.75 KiB below the burn's top under AES-GCM and
    // 752 B above ChaCha20-Poly1305's own burn. The probe measures only the
    // build it runs in (here a shallower one), so a burn cut below the
    // others' reach passes it; the constants are what must keep the margin.
    const burn = @import("burn.zig");
    try testing.expect(burn.record_aes_burn * 4 >= 1792 * 5);
    try testing.expect(burn.record_chacha_burn * 4 >= 752 * 5);
}

test "keys: every SLH-DSA parameter set is UnsupportedKey, each arm of the loader's switch (2026-12-13)" {
    const c = key_vectors.cases[0];
    var pair: keys.CertKeyPair = undefined;
    const gpa = testing.allocator;
    // TEST keys of all twelve SLH-DSA parameter sets as OpenSSL 3.5.5 writes them (the same files as keycodec's
    // vectors_slh.zig): keycodec reads each, no TLS 1.3 scheme here signs with any of them.
    const slh_pems = [_][]const u8{
        // SLH-DSA-SHA2-128s
        \\-----BEGIN PRIVATE KEY-----
        \\MFICAQAwCwYJYIZIAWUDBAMUBEBR7Lu74Y7e7GNGgmqYc5kFT1M63ZqGZiMzCOaL
        \\iGVrMbjU8VzFdT/G5YJpo+kH0ZmSheqxSxLoGnw8+evwthSY
        \\-----END PRIVATE KEY-----
        ,
        // SLH-DSA-SHA2-128f
        \\-----BEGIN PRIVATE KEY-----
        \\MFICAQAwCwYJYIZIAWUDBAMVBEAQ64XyJQRRYOuXyplSV9TzvQvN39cGcCFqIa9S
        \\d3HtMPs7HEqHEG9BxlZd0mX1CZdSvY/D/WCkjGjmZLSnAWnc
        \\-----END PRIVATE KEY-----
        ,
        // SLH-DSA-SHA2-192s
        \\-----BEGIN PRIVATE KEY-----
        \\MHICAQAwCwYJYIZIAWUDBAMWBGBa/OkEJw3YS1ajvMRkhxPBLvdKItkZxQLn9PvC
        \\pVoYgnboN6P1/eSSXDAwnsj9N6r2U8grs0+mFpUD8HUfmwcZm5YtEQDsgGvBf9fw
        \\7UoEVOv+RMqZSNsB8Hetyzy2Mqk=
        \\-----END PRIVATE KEY-----
        ,
        // SLH-DSA-SHA2-192f
        \\-----BEGIN PRIVATE KEY-----
        \\MHICAQAwCwYJYIZIAWUDBAMXBGDOpKsySU6QGS5vLRAJs/JeD4P6+UyVd74B78Gl
        \\IaIerlx5GNL7wC8zliH33CqOQl1nY9vlepx6hj3EWdacm21B7B+zEcdyX904aqdO
        \\aGEAmRgSQhZHkRAxZFGJtY0bg8g=
        \\-----END PRIVATE KEY-----
        ,
        // SLH-DSA-SHA2-256s
        \\-----BEGIN PRIVATE KEY-----
        \\MIGTAgEAMAsGCWCGSAFlAwQDGASBgLZ1D/n3yf0ekUOSzuehE9wclSdCmfhtLspx
        \\O4DNbWYXVDafgE8IkhgKtlIW8VLimV3V2Gg81dlrhEjPYRv1gOIH3nMpZebPSAYP
        \\lh4SfMwASCa5yIeCC+jcov4jCVO/TNu60HvaBQOorjP8nmXBwrmZEZKyT/100MsL
        \\Ek9I5gFw
        \\-----END PRIVATE KEY-----
        ,
        // SLH-DSA-SHA2-256f
        \\-----BEGIN PRIVATE KEY-----
        \\MIGTAgEAMAsGCWCGSAFlAwQDGQSBgGNZ20rUb7KMIjSRaYW08Lr0kU4+2H+c4fiw
        \\YW5BXh+h/HT587RPW3Lv/Q1BN76x4cgtWGHiftSc4gpqMa4SX0lHcbC/JU8fR0jZ
        \\w/OkR+E8RjEV0+V0mBw8phmlYX1DQE+FXCaZcgnz2FzctRjVISl5v0mLzQ/HYff4
        \\cNYouBbV
        \\-----END PRIVATE KEY-----
        ,
        // SLH-DSA-SHAKE-128s
        \\-----BEGIN PRIVATE KEY-----
        \\MFICAQAwCwYJYIZIAWUDBAMaBEAmJAx8s2tyCIBR0IUuXR5dD65C2D6+uLb6Pd85
        \\Jq1tmY7qQQ6TWFQqHrF+Ydn0wwfD4ZIrg/heMBvl9pr0x3n0
        \\-----END PRIVATE KEY-----
        ,
        // SLH-DSA-SHAKE-128f
        \\-----BEGIN PRIVATE KEY-----
        \\MFICAQAwCwYJYIZIAWUDBAMbBEAD7F+HGncioOKOAy1+ndVU6Kd0ytW1baH/1gEo
        \\wbOeM3pdQRFIS41cVPrAWM5oGrhxlbAyg9pF+6ssaZLpa7Zf
        \\-----END PRIVATE KEY-----
        ,
        // SLH-DSA-SHAKE-192s
        \\-----BEGIN PRIVATE KEY-----
        \\MHICAQAwCwYJYIZIAWUDBAMcBGDcPS+Ns10wwaFib9VtzovuqocLCIfvR4HLOqHV
        \\Toj9VXTJ+jCV2aBJQP5ZZBWFZa2NfwH24Fh4pSIBkuhAH5aqIycVmBn+kvlAREXg
        \\MFFTiIdrTTQE9uQGEMIJcJdsz0s=
        \\-----END PRIVATE KEY-----
        ,
        // SLH-DSA-SHAKE-192f
        \\-----BEGIN PRIVATE KEY-----
        \\MHICAQAwCwYJYIZIAWUDBAMdBGB+if6I9lX8y7eGA4QgSh6hlW9bBpRn5+3o+axS
        \\kJpYuI/KygxIzJ7JnQXdA1tippF0+uku5ZyZShSmt6MeqVgi9hIqdnBf4sVJJ0EN
        \\E2DTy+NC/SklEZEjo0mSVPCmcOU=
        \\-----END PRIVATE KEY-----
        ,
        // SLH-DSA-SHAKE-256s
        \\-----BEGIN PRIVATE KEY-----
        \\MIGTAgEAMAsGCWCGSAFlAwQDHgSBgCvFKaCoiKsULJlnQJlm8IpaBwvGv0+92VDF
        \\4Opew6asFDDb+8mdgUwu5mxxH2IyV9LRfeTPU/dY3Hbe8N/AUHNCjYQeJ6bTRW/a
        \\JGY71v+5leJinRo1DzpS+TZCg03Ca25ik7+7tewdeo/kV42xxl6h2FC6BOaKztC+
        \\Z3GGYX9g
        \\-----END PRIVATE KEY-----
        ,
        // SLH-DSA-SHAKE-256f
        \\-----BEGIN PRIVATE KEY-----
        \\MIGTAgEAMAsGCWCGSAFlAwQDHwSBgNiKj/9+RVqTTS3Tj0X+PNF7hI39pna/Cr3Y
        \\DaxCsScO8OIGMCZDnQBtxy6hrOjKd7uNcs4Y8HSE6qZPgUcTeW6QzMZNOyGIwTyf
        \\MBZGoXKzCZk/SdrliIRX4wHm/x5acLfE7bcmYQE2XfX58k3UUjURFPhJp04lXVAi
        \\BNzFV34I
        \\-----END PRIVATE KEY-----
        ,
    };
    for (slh_pems) |pem| try testing.expectError(error.UnsupportedKey, keys.CertKeyPair.fromPem(&pair, gpa, c.cert_pem, pem));
}

// ── mutation 2026-12-15: the key-to-leaf check of an EC key (`keys.ecMatches`) ─────────────────

const EcCurve = struct {
    kind: key_vectors.Kind,
    len: usize,
    /// The curve's named-curve OBJECT IDENTIFIER with its tag and length (RFC 5480 §2.1.1.1).
    oid: []const u8,
    /// The group order n, big-endian (FIPS 186-4 D.1.2.3, D.1.2.4, D.1.2.5).
    order: []const u8,
};

fn hexBytes(comptime hex: []const u8) []const u8 {
    comptime {
        var out: [hex.len / 2]u8 = undefined;
        _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
        const final = out;
        return &final;
    }
}

const ec_curves = [_]EcCurve{
    .{ .kind = .ecdsa_p256, .len = 32, .oid = hexBytes("06082a8648ce3d030107"), .order = hexBytes("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551") },
    .{ .kind = .ecdsa_p384, .len = 48, .oid = hexBytes("06052b81040022"), .order = hexBytes("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973") },
    .{ .kind = .ecdsa_p521, .len = 66, .oid = hexBytes("06052b81040023"), .order = hexBytes("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409") },
};

fn curveOf(kind: key_vectors.Kind) ?EcCurve {
    for (ec_curves) |c| if (c.kind == kind) return c;
    return null;
}

test "mutation 2026-12-15: an EC leaf whose point is on no curve is a MalformedCertificate" {
    for (key_vectors.cases) |c| {
        _ = curveOf(c.kind) orelse continue;
        var der_buf: [4096]u8 = undefined;
        var it: keycodec.pem.Iterator = .init(c.cert_pem);
        const der = try (try it.next()).?.decode(&der_buf);
        const spki = try x509.spkiOf(der);
        const at = @intFromPtr(spki.key_bits.ptr) - @intFromPtr(der.ptr);
        // SEC 1 §2.3.3: 04 || x || y. (0, 0) is on none of the three curves: y^2 = 0, but x^3 - 3x + b = b, and b is not 0.
        @memset(der_buf[at + 1 ..][0 .. spki.key_bits.len - 1], 0);
        var pem_buf: [8192]u8 = undefined;
        const chain = try keycodec.pem.encode(&pem_buf, "CERTIFICATE", der);
        var pair: keys.CertKeyPair = undefined;
        errdefer std.debug.print("case {s}\n", .{c.name});
        try testing.expectError(error.MalformedCertificate, keys.CertKeyPair.fromPem(&pair, testing.allocator, chain, c.key_pem));
    }
}

/// A SEC1 `ECPrivateKey` PEM of `scalar` on `curve`, with the curve named, no public key.
fn sec1Pem(out: []u8, curve: EcCurve, scalar: []const u8) ![]const u8 {
    var der: [128]u8 = undefined;
    const content_len = 3 + 2 + curve.len + 2 + curve.oid.len;
    der[0] = 0x30;
    der[1] = @intCast(content_len);
    var n: usize = 2;
    @memcpy(der[n..][0..3], &[_]u8{ 0x02, 0x01, 0x01 });
    n += 3;
    der[n] = 0x04;
    der[n + 1] = @intCast(curve.len);
    n += 2;
    @memcpy(der[n..][0..curve.len], scalar);
    n += curve.len;
    der[n] = 0xa0;
    der[n + 1] = @intCast(curve.oid.len);
    n += 2;
    @memcpy(der[n..][0..curve.oid.len], curve.oid);
    n += curve.oid.len;
    return keycodec.pem.encode(out, "EC PRIVATE KEY", der[0..n]);
}

test "mutation 2026-12-15: the key n - d does not belong to the leaf of d (same x, other y), on every curve" {
    for (key_vectors.cases) |c| {
        const curve = curveOf(c.kind) orelse continue;
        var kbuf: [keys.max_key_der_len]u8 = undefined;
        const k = try keycodec.parsePrivateKeyPem(c.key_pem, &kbuf);
        var d: [66]u8 = undefined;
        try k.scalarInto(d[0..curve.len]);
        // n - d, big-endian, by hand; both d and n - d are in [1, n - 1].
        var neg: [66]u8 = undefined;
        var borrow: u8 = 0;
        var i = curve.len;
        while (i > 0) {
            i -= 1;
            const sub = @as(u16, d[i]) + borrow;
            neg[i] = @truncate(@as(u16, curve.order[i]) -% sub);
            borrow = if (@as(u16, curve.order[i]) < sub) 1 else 0;
        }
        try testing.expectEqual(@as(u8, 0), borrow);
        var pem_buf: [512]u8 = undefined;
        errdefer std.debug.print("case {s}\n", .{c.name});
        // The same file builder with d itself loads (the builder is sound).
        var pair: keys.CertKeyPair = undefined;
        try keys.CertKeyPair.fromPem(&pair, testing.allocator, c.cert_pem, try sec1Pem(&pem_buf, curve, d[0..curve.len]));
        pair.deinit(testing.allocator);
        // -(dG) = (x, -y): the leaf holds dG, so a key that agrees on x only is not its key.
        try testing.expectError(error.KeyMismatch, keys.CertKeyPair.fromPem(&pair, testing.allocator, c.cert_pem, try sec1Pem(&pem_buf, curve, neg[0..curve.len])));
    }
}
