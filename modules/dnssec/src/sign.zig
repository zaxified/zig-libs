// SPDX-License-Identifier: MIT
//! Zone signing primitives: DNSKEY and DS record data, and RRSIG creation (RFC 4034 §3, §5; RFC 4035 §2.2;
//! RFC 6605 for ECDSA; RFC 8080 for Ed25519). The counterpart of `canonical.buildSignedData` + `keys.verifySignature`:
//! the RRSIG signed data is built by the same function the validator uses, so a signature made here verifies
//! through `validate` by construction (and the tests run exactly that).
//!
//! No clock and no randomness: inception and expiration are the caller's, and ECDSA signatures are
//! deterministic (P-256: std's construction, `noise` null; P-384: RFC 6979); RSA PKCS#1 v1.5 and Ed25519
//! are deterministic anyway.
//! ECDSA signs through the `p256` / `p384` modules, not std: in a program that multiplies only the base point
//! std's field addition is compiled to a branch on a bit of the unblinded nonce point.
//! Algorithms: RSASHA256 (8), RSASHA512 (10), ECDSAP256SHA256 (13), ECDSAP384SHA384 (14), ED25519 (15), ED448 (16).
//! RSASHA1 is not offered (RFC 8624: MUST NOT sign).

const std = @import("std");
const dns = @import("dns");
const rsa = @import("rsa");
const p256 = @import("p256");
const p384 = @import("p384");
const rdata = @import("rdata.zig");
const wire = @import("wire.zig");
const canonical = @import("canonical.zig");
const ds = @import("ds.zig");
const burn = @import("burn.zig");

const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const Ed25519 = std.crypto.sign.Ed25519;
const ed448 = @import("ed448").ed448;

/// A zone key pair for signing, by algorithm. Held by pointer (an RSA secret key is large).
///
/// The ECDSA pairs are std's types. Build one from the private scalar with `ecdsaPairFromScalar`, not with std's
/// `KeyPair.fromSecretKey`, `generateDeterministic` or `generate`: those multiply the base point by the secret in
/// your own program, where std's code can branch on it.
pub const SigningKey = union(enum) {
    rsa_sha256: *const rsa.SecretKey,
    rsa_sha512: *const rsa.SecretKey,
    ecdsa_p256: *const EcdsaP256.KeyPair,
    ecdsa_p384: *const EcdsaP384.KeyPair,
    ed25519: *const Ed25519.KeyPair,
    ed448: *const ed448.KeyPair,

    /// The DNSSEC algorithm number (`rdata.algorithm`).
    pub fn algorithm(self: SigningKey) u8 {
        return switch (self) {
            .rsa_sha256 => rdata.algorithm.rsasha256,
            .rsa_sha512 => rdata.algorithm.rsasha512,
            .ecdsa_p256 => rdata.algorithm.ecdsap256sha256,
            .ecdsa_p384 => rdata.algorithm.ecdsap384sha384,
            .ed25519 => rdata.algorithm.ed25519,
            .ed448 => rdata.algorithm.ed448,
        };
    }
};

pub const SignError = canonical.BuildSignedDataError || error{
    /// The key could not sign (an RSA key too small for the padded hash, a fault check).
    SigningFailed,
    /// `signer_name` is not a valid domain name.
    InvalidName,
};

pub const SignParams = struct {
    /// The zone apex that owns the signing DNSKEY.
    signer_name: []const u8,
    /// `rdata.keyTag` of the signing DNSKEY's RDATA.
    key_tag: u16,
    /// Seconds since the epoch (RFC 4034 §3.1.5; the wire field is 32 bits).
    inception: u32,
    expiration: u32,
    /// The TTL the RRset was published with; null takes the first record's TTL.
    original_ttl: ?u32 = null,
    /// RRSIG Labels (§3.1.3: the owner's label count without the root, and without a leading `*`). Null counts
    /// the owner name; give it explicitly to sign a wildcard owner or an RRset that was expanded from one.
    labels: ?u8 = null,
};

/// RRSIG RDATA (owned by `gpa`) covering `rrset` (one owner name, type and class; `owner_name` is its text name)
/// signed with `key`. The RRset's records are canonicalized and sorted exactly as `validate` expects.
/// The stack the signing dirtied is burned (`burn.sign_burn`).
pub fn signRrset(
    gpa: std.mem.Allocator,
    rrset: []const dns.Record,
    owner_name: []const u8,
    key: SigningKey,
    params: SignParams,
) SignError![]u8 {
    return burn.run(burn.sign_burn, SignError![]u8, signRrsetBody, .{ gpa, rrset, owner_name, key, params });
}

fn signRrsetBody(
    gpa: std.mem.Allocator,
    rrset: []const dns.Record,
    owner_name: []const u8,
    key: SigningKey,
    params: SignParams,
) SignError![]u8 {
    if (rrset.len == 0) return error.InconsistentRrset;
    const owner = canonical.stripDot(owner_name);
    const labels: u8 = params.labels orelse blk: {
        if (owner.len == 0) break :blk 0;
        var n: u8 = 1;
        for (owner) |c| {
            if (c == '.') n +|= 1;
        }
        break :blk n;
    };
    const proto: rdata.Rrsig = .{
        .type_covered = @backingInt(rrset[0].ty),
        .algorithm = key.algorithm(),
        .labels = labels,
        .original_ttl = params.original_ttl orelse rrset[0].ttl,
        .expiration = params.expiration,
        .inception = params.inception,
        .key_tag = params.key_tag,
        .signer_name = params.signer_name,
        .signature = &.{},
    };
    const signed = try canonical.buildSignedData(gpa, rrset, proto, owner_name);
    defer gpa.free(signed);

    var signer_buf: [wire.max_canonical_wire_len]u8 = undefined;
    const signer_wire = wire.encodeCanonicalName(params.signer_name, &signer_buf) catch return error.InvalidName;
    const prefix_len = 18 + signer_wire.len;

    var sig_buf: [rsa.max_modulus_len]u8 = undefined;
    const sig: []const u8 = switch (key) {
        .rsa_sha256 => |sk| rsa.signPkcs1v15(sk, std.crypto.hash.sha2.Sha256, signed, &sig_buf) catch return error.SigningFailed,
        .rsa_sha512 => |sk| rsa.signPkcs1v15(sk, std.crypto.hash.sha2.Sha512, signed, &sig_buf) catch return error.SigningFailed,
        .ecdsa_p256 => |kp| try signEcdsa(p256.EcdsaP256Sha256, &kp.secret_key.bytes, signed, &sig_buf),
        .ecdsa_p384 => |kp| try signEcdsa(p384.EcdsaP384Sha384, &kp.secret_key.bytes, signed, &sig_buf),
        .ed25519 => |kp| blk: {
            const s = kp.sign(signed, null) catch return error.SigningFailed;
            const raw = s.toBytes();
            @memcpy(sig_buf[0..raw.len], &raw);
            break :blk sig_buf[0..raw.len];
        },
        .ed448 => |kp| blk: {
            // RFC 8080 §4: pure Ed448 with the empty context.
            const s = ed448.sign(kp, signed, "") catch return error.SigningFailed;
            const raw = s.toBytes();
            @memcpy(sig_buf[0..raw.len], &raw);
            break :blk sig_buf[0..raw.len];
        },
    };
    const out = try gpa.alloc(u8, prefix_len + sig.len);
    @memcpy(out[0..prefix_len], signed[0..prefix_len]);
    @memcpy(out[prefix_len..], sig);
    return out;
}

/// `r || s` (RFC 6605 §4) over `msg` with the private scalar `scalar`, through the sibling curve module `S`.
fn signEcdsa(comptime S: type, scalar: *const [S.SecretKey.encoded_length]u8, msg: []const u8, buf: []u8) SignError![]const u8 {
    var sk: S.SecretKey = .{ .bytes = scalar.* };
    defer std.crypto.secureZero(u8, &sk.bytes);
    var sig: S.Signature = undefined;
    S.signWithSecretKey(&sig, &sk, msg, null) catch return error.SigningFailed;
    const raw = sig.toBytes();
    @memcpy(buf[0..raw.len], &raw);
    return buf[0..raw.len];
}

/// The std ECDSA key pair `E.KeyPair` (P-256 or P-384) of the big-endian private scalar `scalar` (a BIND
/// `PrivateKey:` value), its public point computed by the `p256` / `p384` module (see `SigningKey`).
/// `error.InvalidKey` for a scalar outside [1, n - 1]; `out` is then zeroed.
pub fn ecdsaPairFromScalar(comptime E: type, out: *E.KeyPair, scalar: *const [E.SecretKey.encoded_length]u8) error{InvalidKey}!void {
    burn.run(burn.sign_burn, error{InvalidKey}!void, ecdsaPairBody, .{ E, out, scalar }) catch |e| {
        std.crypto.secureZero(u8, std.mem.asBytes(out));
        return e;
    };
}

fn ecdsaPairBody(comptime E: type, out: *E.KeyPair, scalar: *const [E.SecretKey.encoded_length]u8) error{InvalidKey}!void {
    const S, const order = switch (E) {
        EcdsaP256 => .{ p256.EcdsaP256Sha256, p256.P256.scalar },
        EcdsaP384 => .{ p384.EcdsaP384Sha384, p384.P384.scalar },
        else => @compileError("ecdsaPairFromScalar: std's ECDSA P-256 or P-384"),
    };
    // p256 and std take a scalar >= n here and refuse it only when signing.
    order.rejectNonCanonical(scalar.*, .big) catch return error.InvalidKey;
    var sk: S.SecretKey = .{ .bytes = scalar.* };
    defer std.crypto.secureZero(u8, &sk.bytes);
    var pair: S.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pair));
    S.KeyPair.fromSecretKeyInto(&pair, &sk) catch return error.InvalidKey;
    out.secret_key.bytes = scalar.*;
    const sec1 = pair.public_key.toUncompressedSec1();
    std.valgrind.memcheck.makeMemDefined(&sec1); // ctgrind: the public key is public
    out.public_key = E.PublicKey.fromSec1(&sec1) catch return error.InvalidKey;
}

/// DNSKEY RDATA (owned by `gpa`): flags, protocol 3, `algorithm`, `public_key` (RFC 3110 RSA / RFC 6605 ECDSA
/// `x || y` / RFC 8080 Ed25519 raw key — the encoding `keys.decodePublicKey` reads).
pub fn encodeDnskey(gpa: std.mem.Allocator, flags: u16, algorithm: u8, public_key: []const u8) std.mem.Allocator.Error![]u8 {
    const out = try gpa.alloc(u8, 4 + public_key.len);
    std.mem.writeInt(u16, out[0..2], flags, .big);
    out[2] = 3;
    out[3] = algorithm;
    @memcpy(out[4..], public_key);
    return out;
}

/// RFC 3110 RSA public key encoding (exponent length, exponent, modulus; both without leading zeros) for a
/// DNSKEY of algorithm 8 or 10. Owned by `gpa`.
pub fn encodeRsaPublicKey(gpa: std.mem.Allocator, exponent: []const u8, modulus: []const u8) std.mem.Allocator.Error![]u8 {
    const e = std.mem.trimStart(u8, exponent, "\x00");
    const n = std.mem.trimStart(u8, modulus, "\x00");
    const lead: usize = if (e.len < 256) 1 else 3;
    const out = try gpa.alloc(u8, lead + e.len + n.len);
    if (e.len < 256) {
        out[0] = @intCast(e.len);
    } else {
        out[0] = 0;
        std.mem.writeInt(u16, out[1..3], @intCast(e.len), .big);
    }
    @memcpy(out[lead..][0..e.len], e);
    @memcpy(out[lead + e.len ..], n);
    return out;
}

/// DS RDATA (owned by `gpa`) for the DNSKEY `dnskey_rdata` of zone `owner_name`: key tag, algorithm, `digest_type`
/// (`rdata.Ds.digest_sha256` / `_sha384`; SHA-1 is computable but RFC 8624 says not to publish it), digest.
pub fn encodeDs(gpa: std.mem.Allocator, owner_name: []const u8, dnskey_rdata: []const u8, digest_type: u8) (ds.DigestError || error{ OutOfMemory, BadRecord })![]u8 {
    const key = rdata.parseDnskey(dnskey_rdata) catch return error.BadRecord;
    var buf: [ds.max_digest_len]u8 = undefined;
    const digest = try ds.computeDigest(owner_name, dnskey_rdata, digest_type, &buf);
    const out = try gpa.alloc(u8, 4 + digest.len);
    std.mem.writeInt(u16, out[0..2], rdata.keyTag(dnskey_rdata, key.algorithm), .big);
    out[2] = key.algorithm;
    out[3] = digest_type;
    @memcpy(out[4..], digest);
    return out;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const keys = @import("keys.zig");

fn aRecord(name: []const u8, last: u8) dns.Record {
    return .{ .name = name, .ty = .a, .class = .in, .ttl = 300, .data = .{ .a = .{ 192, 0, 2, last } } };
}

fn checkRoundTrip(key: SigningKey, public_key: []const u8, flags: u16) !void {
    const gpa = testing.allocator;
    const rrset = [_]dns.Record{ aRecord("www.example.org", 2), aRecord("www.example.org", 1) };
    const dnskey = try encodeDnskey(gpa, flags, key.algorithm(), public_key);
    defer gpa.free(dnskey);
    const tag = rdata.keyTag(dnskey, key.algorithm());
    const rrsig_rdata = try signRrset(gpa, &rrset, "www.example.org", key, .{
        .signer_name = "example.org",
        .key_tag = tag,
        .inception = 1_000_000,
        .expiration = 2_000_000,
    });
    defer gpa.free(rrsig_rdata);
    const rrsig = try rdata.parseRrsig(gpa, rrsig_rdata);
    defer gpa.free(rrsig.signer_name);
    try testing.expectEqual(key.algorithm(), rrsig.algorithm);
    try testing.expectEqual(@as(u8, 3), rrsig.labels);
    try testing.expectEqual(@as(u32, 300), rrsig.original_ttl);
    try testing.expectEqual(tag, rrsig.key_tag);
    // The validator accepts it: DS built from the DNSKEY is the trust anchor.
    const parsed_key = try rdata.parseDnskey(dnskey);
    const signed = try canonical.buildSignedData(gpa, &rrset, rrsig, "www.example.org");
    defer gpa.free(signed);
    const decoded = try keys.decodePublicKey(parsed_key.algorithm, parsed_key.public_key);
    try keys.verifySignature(rrsig.algorithm, decoded, signed, rrsig.signature);
    // Another RRset does not verify under the same signature.
    const other = [_]dns.Record{aRecord("www.example.org", 9)};
    const other_signed = try canonical.buildSignedData(gpa, &other, rrsig, "www.example.org");
    defer gpa.free(other_signed);
    try testing.expectError(error.SignatureVerificationFailed, keys.verifySignature(rrsig.algorithm, decoded, other_signed, rrsig.signature));
}

test "signRrset: ECDSA P-256 and P-384, Ed25519 and Ed448 signatures verify under keys.verifySignature" {
    const kp256 = try EcdsaP256.KeyPair.generateDeterministic(@as([32]u8, @splat(0x21)));
    try checkRoundTrip(.{ .ecdsa_p256 = &kp256 }, kp256.public_key.toUncompressedSec1()[1..], 0x0101);
    const kp384 = try EcdsaP384.KeyPair.generateDeterministic(@as([48]u8, @splat(0x22)));
    try checkRoundTrip(.{ .ecdsa_p384 = &kp384 }, kp384.public_key.toUncompressedSec1()[1..], 0x0101);
    const ed = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x23)));
    try checkRoundTrip(.{ .ed25519 = &ed }, &ed.public_key.toBytes(), 0x0101);
    const ed4 = ed448.KeyPair.create(&@as([57]u8, @splat(0x26)));
    try checkRoundTrip(.{ .ed448 = &ed4 }, &ed4.public_key.toBytes(), 0x0101);
}

test "ecdsaPairFromScalar: std's own pair on P-256 and P-384; 0, n and n + 1 refused, out zeroed" {
    var prng: std.Random.DefaultPrng = .init(0xd5ec);
    inline for (.{ EcdsaP256, EcdsaP384 }, .{ p256.P256, p384.P384 }) |E, C| {
        const N = E.SecretKey.encoded_length;
        for (0..8) |_| {
            var d: [N]u8 = undefined;
            prng.random().bytes(&d);
            d[0] &= 0x7f;
            const want = try E.KeyPair.fromSecretKey(try E.SecretKey.fromBytes(d));
            var got: E.KeyPair = undefined;
            try ecdsaPairFromScalar(E, &got, &d);
            try testing.expectEqualSlices(u8, &want.secret_key.bytes, &got.secret_key.bytes);
            try testing.expectEqualSlices(u8, &want.public_key.toUncompressedSec1(), &got.public_key.toUncompressedSec1());
        }
        var n: [N]u8 = undefined;
        std.mem.writeInt(@Int(.unsigned, 8 * N), &n, C.scalar.field_order, .big);
        var n1 = n; // n + 1 (n is odd): a valid point, so only the range tells it from 1
        n1[N - 1] += 1;
        for ([_][N]u8{ @splat(0), n, n1 }) |bad| {
            var got: E.KeyPair = undefined;
            @memset(std.mem.asBytes(&got), 0xaa);
            try testing.expectError(error.InvalidKey, ecdsaPairFromScalar(E, &got, &bad));
            try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&got), 0));
        }
    }
}

test "signRrset: ECDSA P-256 is byte-identical to std's signature, P-384 is the p384 module's RFC 6979 one" {
    const gpa = testing.allocator;
    const rrset = [_]dns.Record{ aRecord("www.example.org", 2), aRecord("www.example.org", 1) };
    const params: SignParams = .{ .signer_name = "example.org", .key_tag = 7, .inception = 1_000_000, .expiration = 2_000_000 };
    var k256: EcdsaP256.KeyPair = undefined;
    try ecdsaPairFromScalar(EcdsaP256, &k256, &@splat(0x21));
    var k384: EcdsaP384.KeyPair = undefined;
    try ecdsaPairFromScalar(EcdsaP384, &k384, &@splat(0x22));
    for ([_]SigningKey{ .{ .ecdsa_p256 = &k256 }, .{ .ecdsa_p384 = &k384 } }) |key| {
        const out = try signRrset(gpa, &rrset, "www.example.org", key, params);
        defer gpa.free(out);
        const rrsig = try rdata.parseRrsig(gpa, out);
        defer gpa.free(rrsig.signer_name);
        const signed = try canonical.buildSignedData(gpa, &rrset, rrsig, "www.example.org");
        defer gpa.free(signed);
        switch (key) {
            .ecdsa_p256 => |kp| try testing.expectEqualSlices(u8, &(try kp.sign(signed, null)).toBytes(), rrsig.signature),
            .ecdsa_p384 => |kp| {
                const pair = try p384.EcdsaP384Sha384.KeyPair.fromSecretKey(.{ .bytes = kp.secret_key.bytes });
                try testing.expectEqualSlices(u8, &(try pair.sign(signed, null)).toBytes(), rrsig.signature);
                try EcdsaP384.Signature.fromBytes(rrsig.signature[0..96].*).verify(signed, kp.public_key);
            },
            else => unreachable,
        }
    }
}

test "signRrset: an ECDSA key whose scalar is 0 cannot sign (SigningFailed), P-256 and P-384" {
    const gpa = testing.allocator;
    const rrset = [_]dns.Record{aRecord("www.example.org", 1)};
    const params: SignParams = .{ .signer_name = "example.org", .key_tag = 7, .inception = 1_000_000, .expiration = 2_000_000 };
    var k256: EcdsaP256.KeyPair = undefined;
    try ecdsaPairFromScalar(EcdsaP256, &k256, &@splat(0x21));
    k256.secret_key.bytes = @splat(0);
    var k384: EcdsaP384.KeyPair = undefined;
    try ecdsaPairFromScalar(EcdsaP384, &k384, &@splat(0x22));
    k384.secret_key.bytes = @splat(0);
    try testing.expectError(error.SigningFailed, signRrset(gpa, &rrset, "www.example.org", .{ .ecdsa_p256 = &k256 }, params));
    try testing.expectError(error.SigningFailed, signRrset(gpa, &rrset, "www.example.org", .{ .ecdsa_p384 = &k384 }, params));
}

test "signRrset: RSASHA256 and RSASHA512 verify; the RFC 3110 key encoding round-trips" {
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x24)));
    var kp: rsa.KeyPair = undefined;
    try rsa.generate(&kp, prng.random(), 1024, 65537);
    var nbuf: [128]u8 = undefined;
    try kp.public_key.n.toBytes(&nbuf, .big);
    const e = [_]u8{ 0x01, 0x00, 0x01 };
    const pk = try encodeRsaPublicKey(testing.allocator, &e, &nbuf);
    defer testing.allocator.free(pk);
    try checkRoundTrip(.{ .rsa_sha256 = &kp.secret_key }, pk, 0x0100);
    try checkRoundTrip(.{ .rsa_sha512 = &kp.secret_key }, pk, 0x0100);
}

test "encodeDs: the DS digest matches the DNSKEY it was built from" {
    const gpa = testing.allocator;
    const ed = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x25)));
    const dnskey = try encodeDnskey(gpa, 0x0101, rdata.algorithm.ed25519, &ed.public_key.toBytes());
    defer gpa.free(dnskey);
    const ds_rdata = try encodeDs(gpa, "example.org", dnskey, rdata.Ds.digest_sha256);
    defer gpa.free(ds_rdata);
    const parsed = try rdata.parseDs(ds_rdata);
    try testing.expectEqual(rdata.keyTag(dnskey, rdata.algorithm.ed25519), parsed.key_tag);
    try testing.expect(try ds.matches(parsed, "example.org", dnskey));
    try testing.expect(!(try ds.matches(parsed, "example.com", dnskey)));
}

test "mutation 2026-11-25: signRrset refuses an empty RRset itself, takes an explicit original TTL, and the DNSKEY / DS encoders fix their bytes" {
    const gpa = testing.allocator;
    const ed = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x31)));
    const params: SignParams = .{ .signer_name = "example.org", .key_tag = 7, .inception = 1, .expiration = 2 };
    try testing.expectError(error.InconsistentRrset, signRrset(gpa, &.{}, "www.example.org", .{ .ed25519 = &ed }, params));

    // An explicit original_ttl is the RRSIG's, whatever the record's own TTL is.
    const rrset = [_]dns.Record{aRecord("www.example.org", 1)};
    var p2 = params;
    p2.original_ttl = 60;
    const rr = try signRrset(gpa, &rrset, "www.example.org", .{ .ed25519 = &ed }, p2);
    defer gpa.free(rr);
    const parsed = try rdata.parseRrsig(gpa, rr);
    defer gpa.free(parsed.signer_name);
    try testing.expectEqual(@as(u32, 60), parsed.original_ttl);

    // DNSKEY RDATA: flags big-endian (an asymmetric value), protocol 3, algorithm, key.
    const dk = try encodeDnskey(gpa, 0x0180, 13, "KEY");
    defer gpa.free(dk);
    try testing.expectEqualSlices(u8, &.{ 0x01, 0x80, 3, 13, 'K', 'E', 'Y' }, dk);

    // DS of garbage DNSKEY RDATA is BadRecord, not another error.
    try testing.expectError(error.BadRecord, encodeDs(gpa, "example.org", "ab", rdata.Ds.digest_sha256));
}

test "mutation 2026-11-25: encodeRsaPublicKey trims leading zeros and switches to the long form at 256 exponent bytes" {
    const gpa = testing.allocator;
    // Leading zeros are trimmed from both parts.
    const short = try encodeRsaPublicKey(gpa, &.{ 0, 0, 3 }, &.{ 0, 0, 0xab, 0xcd });
    defer gpa.free(short);
    try testing.expectEqualSlices(u8, &.{ 1, 3, 0xab, 0xcd }, short);
    // 255 bytes: still the one-byte length; 256: the 0 marker and a big-endian u16.
    var e255: [255]u8 = @splat(0x55);
    const k255 = try encodeRsaPublicKey(gpa, &e255, &.{ 0xab, 0xcd });
    defer gpa.free(k255);
    try testing.expectEqual(@as(usize, 1 + 255 + 2), k255.len);
    try testing.expectEqual(@as(u8, 255), k255[0]);
    var e256: [256]u8 = @splat(0x55);
    const k256 = try encodeRsaPublicKey(gpa, &e256, &.{ 0xab, 0xcd });
    defer gpa.free(k256);
    try testing.expectEqual(@as(usize, 3 + 256 + 2), k256.len);
    try testing.expectEqualSlices(u8, &.{ 0, 0x01, 0x00 }, k256[0..3]);
    try testing.expectEqualSlices(u8, &e256, k256[3..259]);
    try testing.expectEqualSlices(u8, &.{ 0xab, 0xcd }, k256[259..]);
}
