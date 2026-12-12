// SPDX-License-Identifier: MIT

//! RFC 6605 §6 published ECDSA examples (algorithms 13 and 14), checked through the public API: key tag, DS digest
//! (SHA-256 for P-256, SHA-384 for P-384), the public key derived from the RFC's private key, the signature over
//! the canonical signed data, and the top-level `validate`. The RFC is the independent oracle: the printed
//! signatures come from other implementations.
//!
//! Quoted from RFC 6605 §6.1 (the base64 and hex lines of the RFC are joined here, nothing else is changed):
//!
//!     Private-key-format: v1.2
//!     Algorithm: 13 (ECDSAP256SHA256)
//!     PrivateKey: GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ=
//!
//!     example.net. 3600 IN DNSKEY 257 3 13 (
//!             GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb
//!             krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA== )
//!     example.net. 3600 IN DS 55648 13 2 (
//!             b4c8c1fe2e7477127b27115656ad6256f424625bf5c1
//!             e2770ce6d6e37df61d17 )
//!     www.example.net. 3600 IN A 192.0.2.1
//!     www.example.net. 3600 IN RRSIG A 13 3 3600 (
//!             20100909100439 20100812100439 55648 example.net.
//!             qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXA
//!             yGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw== )
//!
//! and RFC 6605 §6.2 (P-384):
//!
//!     Private-key-format: v1.2
//!     Algorithm: 14 (ECDSAP384SHA384)
//!     PrivateKey: WURgWHCcYIYUPWgeLmiPY2DJJk02vgrmTfitxgqcL4vw
//!                 W7BOrbawVmVe0d9V94SR
//!
//!     example.net. 3600 IN DNSKEY 257 3 14 (
//!             xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1
//!             w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8
//!             /uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40 )
//!     example.net. 3600 IN DS 10771 14 4 (
//!             72d7b62976ce06438e9c0bf319013cf801f09ecc84b8
//!             d7e9495f27e305c6a9b0563a9b5f4d288405c3008a94
//!             6df983d6 )
//!     www.example.net. 3600 IN A 192.0.2.1
//!     www.example.net. 3600 IN RRSIG A 14 3 3600 (
//!             20100909102025 20100812102025 10771 example.net.
//!             /L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP
//!             95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuz
//!             WTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm )
//!
//! The RFC's RRSIG times 20100909100439 / 20100812100439 (and ...102025 / ...102025) are 1284026679 / 1281607479
//! (1284027625 / 1281608425) seconds since the epoch.

const std = @import("std");
const testing = std.testing;
const dns = @import("dns");

const root = @import("root.zig");
const rdata = @import("rdata.zig");
const chain = @import("chain.zig");
const keys = @import("keys.zig");
const canonical = @import("canonical.zig");
const ds = @import("ds.zig");

const Example = struct {
    algorithm: u8,
    private_b64: []const u8,
    dnskey_b64: []const u8,
    key_tag: u16,
    ds_digest_type: u8,
    ds_digest_hex: []const u8,
    inception: u32,
    expiration: u32,
    sig_b64: []const u8,
};

const p256: Example = .{
    .algorithm = rdata.algorithm.ecdsap256sha256,
    .private_b64 = "GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ=",
    .dnskey_b64 = "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edb" ++ "krSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==",
    .key_tag = 55648,
    .ds_digest_type = rdata.Ds.digest_sha256,
    .ds_digest_hex = "b4c8c1fe2e7477127b27115656ad6256f424625bf5c1" ++ "e2770ce6d6e37df61d17",
    .inception = 1281607479, // 20100812100439
    .expiration = 1284026679, // 20100909100439
    .sig_b64 = "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXA" ++ "yGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==",
};

const p384: Example = .{
    .algorithm = rdata.algorithm.ecdsap384sha384,
    .private_b64 = "WURgWHCcYIYUPWgeLmiPY2DJJk02vgrmTfitxgqcL4vw" ++ "W7BOrbawVmVe0d9V94SR",
    .dnskey_b64 = "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1" ++ "w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8" ++ "/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40",
    .key_tag = 10771,
    .ds_digest_type = rdata.Ds.digest_sha384,
    .ds_digest_hex = "72d7b62976ce06438e9c0bf319013cf801f09ecc84b8" ++ "d7e9495f27e305c6a9b0563a9b5f4d288405c3008a94" ++ "6df983d6",
    .inception = 1281608425, // 20100812102025
    .expiration = 1284027625, // 20100909102025
    .sig_b64 = "/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP" ++ "95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuz" ++ "WTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm",
};

const www_a = [_]dns.Record{.{
    .name = "www.example.net",
    .ty = .a,
    .class = .in,
    .ttl = 3600,
    .data = .{ .a = .{ 192, 0, 2, 1 } },
}};

/// base64 text -> bytes in `buf`.
fn b64(buf: []u8, text: []const u8) ![]u8 {
    const n = try std.base64.standard.Decoder.calcSizeForSlice(text);
    try std.base64.standard.Decoder.decode(buf[0..n], text);
    return buf[0..n];
}

/// The DNSKEY RDATA of the RFC: flags 257, protocol 3, the algorithm, the key.
fn dnskeyRdata(buf: []u8, e: Example) ![]u8 {
    var key_buf: [96]u8 = undefined;
    const key = try b64(&key_buf, e.dnskey_b64);
    std.mem.writeInt(u16, buf[0..2], 257, .big);
    buf[2] = 3;
    buf[3] = e.algorithm;
    @memcpy(buf[4..][0..key.len], key);
    return buf[0 .. 4 + key.len];
}

fn rrsigFor(e: Example, sig: []const u8) rdata.Rrsig {
    return .{
        .type_covered = 1,
        .algorithm = e.algorithm,
        .labels = 3,
        .original_ttl = 3600,
        .expiration = e.expiration,
        .inception = e.inception,
        .key_tag = e.key_tag,
        .signer_name = "example.net",
        .signature = sig,
    };
}

test "RFC 6605 §6: key tag and DS digest of both DNSKEYs" {
    for ([_]Example{ p256, p384 }) |e| {
        var raw_buf: [100]u8 = undefined;
        const raw = try dnskeyRdata(&raw_buf, e);
        try testing.expectEqual(e.key_tag, rdata.keyTag(raw, e.algorithm));
        var out: [ds.max_digest_len]u8 = undefined;
        const d = try ds.computeDigest("example.net", raw, e.ds_digest_type, &out);
        var want: [48]u8 = undefined;
        const want_bytes = try std.fmt.hexToBytes(&want, e.ds_digest_hex);
        try testing.expectEqualSlices(u8, want_bytes, d);
    }
}

test "RFC 6605 §6: the DNSKEY is the public key of the RFC's private key" {
    const P256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const P384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
    var key_buf: [96]u8 = undefined;
    var sk_buf: [48]u8 = undefined;

    const sk256 = try P256.SecretKey.fromBytes((try b64(&sk_buf, p256.private_b64))[0..32].*);
    const kp256 = try P256.KeyPair.fromSecretKey(sk256);
    try testing.expectEqualSlices(u8, try b64(&key_buf, p256.dnskey_b64), kp256.public_key.toUncompressedSec1()[1..]);

    const sk384 = try P384.SecretKey.fromBytes((try b64(&sk_buf, p384.private_b64))[0..48].*);
    const kp384 = try P384.KeyPair.fromSecretKey(sk384);
    try testing.expectEqualSlices(u8, try b64(&key_buf, p384.dnskey_b64), kp384.public_key.toUncompressedSec1()[1..]);
}

test "RFC 6605 §6: both RRSIGs verify over the canonical signed data and validate is secure" {
    for ([_]Example{ p256, p384 }) |e| {
        var raw_buf: [100]u8 = undefined;
        const raw = try dnskeyRdata(&raw_buf, e);
        var sig_buf: [96]u8 = undefined;
        const sig = try b64(&sig_buf, e.sig_b64);
        const dnskey = try rdata.parseDnskey(raw);
        const rrsig = rrsigFor(e, sig);

        const signed = try canonical.buildSignedData(testing.allocator, &www_a, rrsig, "www.example.net");
        defer testing.allocator.free(signed);
        const key = try keys.decodePublicKey(dnskey.algorithm, dnskey.public_key);
        try keys.verifySignature(rrsig.algorithm, key, signed, sig);

        const anchor: chain.TrustAnchor = .{ .dnskey_rdata = raw };
        const opts: root.ValidateOptions = .{ .now = e.inception + 86400 };
        try testing.expectEqual(root.ValidationResult.secure, try root.validate(testing.allocator, &www_a, rrsig, "www.example.net", dnskey, anchor, opts));
        // Outside the RFC's signature window: bogus.
        try testing.expectEqual(root.ValidationResult.bogus, try root.validate(testing.allocator, &www_a, rrsig, "www.example.net", dnskey, anchor, .{ .now = e.expiration + 1 }));
        try testing.expectEqual(root.ValidationResult.bogus, try root.validate(testing.allocator, &www_a, rrsig, "www.example.net", dnskey, anchor, .{ .now = e.inception - 1 }));
    }
}

test "RFC 6605 §6: a damaged signature, the other curve's signature or another RRset does not verify" {
    for ([_]Example{ p256, p384 }, [_]Example{ p384, p256 }) |e, other| {
        var raw_buf: [100]u8 = undefined;
        const raw = try dnskeyRdata(&raw_buf, e);
        var sig_buf: [96]u8 = undefined;
        const sig = try b64(&sig_buf, e.sig_b64);
        const dnskey = try rdata.parseDnskey(raw);
        const key = try keys.decodePublicKey(dnskey.algorithm, dnskey.public_key);
        const rrsig = rrsigFor(e, sig);
        const signed = try canonical.buildSignedData(testing.allocator, &www_a, rrsig, "www.example.net");
        defer testing.allocator.free(signed);

        // One flipped bit in r and in s.
        for ([_]usize{ 0, sig.len - 1 }) |pos| {
            var bad: [96]u8 = undefined;
            @memcpy(bad[0..sig.len], sig);
            bad[pos] ^= 0x01;
            try testing.expectError(error.SignatureVerificationFailed, keys.verifySignature(rrsig.algorithm, key, signed, bad[0..sig.len]));
        }
        // The other example's signature (another length: an encoding error; either way not a verification).
        var other_buf: [96]u8 = undefined;
        const other_sig = try b64(&other_buf, other.sig_b64);
        if (keys.verifySignature(rrsig.algorithm, key, signed, other_sig)) |_| return error.TestUnexpectedResult else |_| {}
        // Another RRset: 192.0.2.2.
        const www_a2 = [_]dns.Record{.{ .name = "www.example.net", .ty = .a, .class = .in, .ttl = 3600, .data = .{ .a = .{ 192, 0, 2, 2 } } }};
        const signed2 = try canonical.buildSignedData(testing.allocator, &www_a2, rrsig, "www.example.net");
        defer testing.allocator.free(signed2);
        try testing.expectError(error.SignatureVerificationFailed, keys.verifySignature(rrsig.algorithm, key, signed2, sig));
    }
}
