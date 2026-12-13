// SPDX-License-Identifier: MIT

//! keycodec's SLH-DSA encodings (RFC 9909): every OpenSSL 3.5.5 key in
//! `vectors_slh.zig` parses to the parts OpenSSL prints and writes back as
//! OpenSSL's bytes; the refused shapes are built by hand from the RFC's
//! ASN.1 (expected values never come from keycodec).

const std = @import("std");
const kc = @import("root.zig");
const vectors = @import("vectors_slh.zig");
const t = std.testing;

fn hex(comptime n: usize, s: []const u8) ![n]u8 {
    var out: [n]u8 = undefined;
    _ = try std.fmt.hexToBytes(&out, s);
    return out;
}

test "OpenSSL SLH-DSA keys: parts as OpenSSL prints them, byte-identical writes, all twelve sets" {
    try t.expectEqual(@as(usize, 12), vectors.cases.len);
    var seen: [12]bool = @splat(false);
    for (vectors.cases) |c| {
        errdefer std.debug.print("case {s}\n", .{c.name});
        const a = std.meta.stringToEnum(kc.Algorithm, c.algorithm).?;
        try t.expect(a.isSlh() and !a.isPq() and !a.isEc() and !a.isRsa());
        seen[@backingInt(a) - @backingInt(kc.Algorithm.slh_dsa_sha2_128s)] = true;
        // FIPS 205 Table 2: n = 16/24/32; sk = 4n, pk = 2n.
        const n = a.slhN().?;
        try t.expectEqual(4 * n, a.secretLen().?);
        try t.expectEqual(2 * n, a.publicLen().?);
        try t.expectEqual(4 * n * 2, c.secret.len);
        try t.expectEqual(2 * n * 2, c.public.len);

        var buf: [kc.max_private_der_len]u8 = undefined;
        const k = try kc.parsePrivateKeyPem(c.pem, &buf);
        try t.expectEqual(a, k.algorithm);
        try t.expectEqual(kc.Encoding.pkcs8, k.encoding);
        try t.expect(k.pq_form == null and k.expanded.len == 0 and k.public == null);
        var want: [128]u8 = undefined;
        _ = try std.fmt.hexToBytes(want[0 .. 4 * n], c.secret);
        try t.expectEqualSlices(u8, want[0 .. 4 * n], k.secret);
        // RFC 9909 §5: PK.seed || PK.root is the tail of the private key,
        // and it is the public key OpenSSL prints.
        var pubb: [64]u8 = undefined;
        _ = try std.fmt.hexToBytes(pubb[0 .. 2 * n], c.public);
        try t.expectEqualSlices(u8, pubb[0 .. 2 * n], k.secret[2 * n ..]);

        var pbuf: [kc.max_public_der_len]u8 = undefined;
        const pk = try kc.parsePublicKeyPem(c.spki_pem, &pbuf);
        try t.expectEqual(a, pk.algorithm);
        try t.expectEqualSlices(u8, pubb[0 .. 2 * n], pk.key);
        try t.expectEqual(@as(usize, 0), pk.parameters.len);

        var out: [kc.max_private_pem_len]u8 = undefined;
        try t.expectEqualStrings(c.pem, try kc.writePrivateKeyPem(&out, k));
        try t.expectEqualStrings(c.spki_pem, try kc.writePublicKeyPem(&out, pk));
    }
    for (seen) |s| try t.expect(s);
}

/// PrivateKeyInfo by hand (RFC 5958): version, AlgorithmIdentifier
/// (OID, optional NULL parameters), privateKey OCTET STRING, optional
/// `[1]` publicKey (v2).
fn pkcs8(out: []u8, key_oid: []const u8, null_params: bool, private: []const u8, public: ?[]const u8) []const u8 {
    const alg = kc.der.tlvLen(key_oid.len) + (if (null_params) kc.der.tlvLen(0) else 0);
    var len = kc.der.tlvLen(1) + kc.der.tlvLen(alg) + kc.der.tlvLen(private.len);
    if (public) |p| len += kc.der.tlvLen(1 + p.len);
    var w = kc.der.Writer.init(out);
    w.header(0x30, len);
    w.tlv(0x02, if (public != null) &.{1} else &.{0});
    w.header(0x30, alg);
    w.tlv(0x06, key_oid);
    if (null_params) w.tlv(0x05, "");
    w.tlv(0x04, private);
    if (public) |p| {
        w.header(0x81, 1 + p.len);
        w.byte(0);
        w.bytes(p);
    }
    return w.finish() catch unreachable;
}

fn spki(out: []u8, key_oid: []const u8, null_params: bool, key: []const u8) []const u8 {
    const alg = kc.der.tlvLen(key_oid.len) + (if (null_params) kc.der.tlvLen(0) else 0);
    var w = kc.der.Writer.init(out);
    w.header(0x30, kc.der.tlvLen(alg) + kc.der.tlvLen(1 + key.len));
    w.header(0x30, alg);
    w.tlv(0x06, key_oid);
    if (null_params) w.tlv(0x05, "");
    w.header(0x03, 1 + key.len);
    w.byte(0);
    w.bytes(key);
    return w.finish() catch unreachable;
}

test "SLH-DSA private keys: the refused shapes" {
    const a: kc.Algorithm = .slh_dsa_sha2_128s;
    const key = try hex(64, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
    var buf: [256]u8 = undefined;

    // Control: the RFC 9909 shape parses, with and without a v2 public key.
    const good = try kc.parsePkcs8(pkcs8(&buf, a.oidBytes(), false, &key, null));
    try t.expectEqual(a, good.algorithm);
    try t.expectEqualSlices(u8, &key, good.secret);
    const good2 = try kc.parsePkcs8(pkcs8(&buf, a.oidBytes(), false, &key, key[32..]));
    try t.expectEqualSlices(u8, key[32..], good2.public.?);

    // Wrong length (63, 65): not 4n.
    try t.expectError(error.MalformedKey, kc.parsePkcs8(pkcs8(&buf, a.oidBytes(), false, key[0..63], null)));
    var longer: [65]u8 = undefined;
    @memcpy(longer[0..64], &key);
    longer[64] = 0;
    try t.expectError(error.MalformedKey, kc.parsePkcs8(pkcs8(&buf, a.oidBytes(), false, &longer, null)));
    // The Ed25519-style inner OCTET STRING around the key is not RFC 9909's.
    var wrapped: [66]u8 = undefined;
    wrapped[0] = 0x04;
    wrapped[1] = 64;
    @memcpy(wrapped[2..], &key);
    try t.expectError(error.MalformedKey, kc.parsePkcs8(pkcs8(&buf, a.oidBytes(), false, &wrapped, null)));
    // Parameters MUST be absent (RFC 9909 §3).
    try t.expectError(error.MalformedKey, kc.parsePkcs8(pkcs8(&buf, a.oidBytes(), true, &key, null)));
    // A v2 public key that is not the private key's tail (wrong value, wrong length).
    var other = key;
    other[63] ^= 1;
    try t.expectError(error.MalformedKey, kc.parsePkcs8(pkcs8(&buf, a.oidBytes(), false, &key, other[32..])));
    try t.expectError(error.MalformedKey, kc.parsePkcs8(pkcs8(&buf, a.oidBytes(), false, &key, key[33..])));
    // The 192/256-bit sets want 96/128 bytes: a 64-byte key under a 192 OID.
    try t.expectError(error.MalformedKey, kc.parsePkcs8(pkcs8(&buf, kc.Algorithm.slh_dsa_shake_192f.oidBytes(), false, &key, null)));
    // 2.16.840.1.101.3.4.3.32 is not assigned; .19 is ML-DSA-87, whose key is not raw.
    var unassigned = kc.oid.slh_dsa_sha2_128s;
    unassigned[unassigned.len - 1] = 32;
    try t.expectError(error.UnsupportedAlgorithm, kc.parsePkcs8(pkcs8(&buf, &unassigned, false, &key, null)));
    // Through the generic reader too.
    try t.expectEqual(a, (try kc.parsePrivateKeyDer(pkcs8(&buf, a.oidBytes(), false, &key, null))).algorithm);
}

test "SLH-DSA public keys: the refused shapes" {
    const a: kc.Algorithm = .slh_dsa_shake_256f;
    const key: [64]u8 = @splat(7);
    var buf: [256]u8 = undefined;
    const pk = try kc.parseSpki(spki(&buf, a.oidBytes(), false, &key));
    try t.expectEqual(a, pk.algorithm);
    try t.expectError(error.MalformedKey, kc.parseSpki(spki(&buf, a.oidBytes(), false, key[0..63])));
    try t.expectError(error.MalformedKey, kc.parseSpki(spki(&buf, a.oidBytes(), true, &key)));
    // 32-byte key under a 256-bit OID: that is a 128-bit set's size.
    try t.expectError(error.MalformedKey, kc.parseSpki(spki(&buf, a.oidBytes(), false, key[0..32])));
    try t.expectEqual(kc.Algorithm.slh_dsa_sha2_128f, (try kc.parseSpki(spki(&buf, kc.Algorithm.slh_dsa_sha2_128f.oidBytes(), false, key[0..32]))).algorithm);
}

test "SLH-DSA writer: refuses what the reader refuses" {
    const a: kc.Algorithm = .slh_dsa_sha2_192s;
    const key: [96]u8 = @splat(9);
    var out: [kc.max_private_der_len]u8 = undefined;
    const good: kc.PrivateKey = .{ .algorithm = a, .encoding = .pkcs8, .secret = &key };
    const der = try kc.writePrivateKeyDer(&out, good);
    try t.expectEqualSlices(u8, &key, (try kc.parsePkcs8(der)).secret);
    var o2: [kc.max_private_der_len]u8 = undefined;
    var bad = good;
    bad.secret = key[0..95];
    try t.expectError(error.MalformedKey, kc.writePrivateKeyDer(&o2, bad));
    bad = good;
    bad.public = key[0..48]; // tail is key[48..96]: here equal bytes, so it IS consistent
    _ = try kc.writePrivateKeyDer(&o2, bad);
    var other = key;
    other[0] = 1;
    bad.secret = &other;
    bad.public = key[48..]; // tail of `other` is the same bytes as key[48..]: consistent
    _ = try kc.writePrivateKeyDer(&o2, bad);
    other[95] = 2;
    bad.secret = &other;
    try t.expectError(error.MalformedKey, kc.writePrivateKeyDer(&o2, bad)); // public no longer the tail
    bad = good;
    bad.pq_form = .seed; // an ML-DSA notion
    try t.expectError(error.MalformedKey, kc.writePrivateKeyDer(&o2, bad));
    bad = good;
    bad.encoding = .sec1;
    try t.expectError(error.MalformedKey, kc.writePrivateKeyDer(&o2, bad));
    // Public: wrong length is refused, right one round-trips.
    var sp: [kc.max_public_der_len]u8 = undefined;
    try t.expectError(error.MalformedKey, kc.writeSpki(&sp, .{ .algorithm = a, .key = key[0..47] }));
    const written = try kc.writeSpki(&sp, .{ .algorithm = a, .key = key[0..48] });
    try t.expectEqualSlices(u8, key[0..48], (try kc.parseSpki(written)).key);
}
