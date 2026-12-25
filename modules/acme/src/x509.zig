// SPDX-License-Identifier: MIT

//! Minimal X.509/PKCS building blocks for ACME: a small DER encoder, the
//! PKCS#10 certification request (RFC 2986) with a subjectAltName extension
//! request — the one ASN.1 structure an ACME client must *produce* — plus
//! PEM encode/decode and RFC 5915 EC private-key serialization. Reading a
//! CA-supplied certificate (`notAfter`, the ARI CertID, the issuer CN) is the
//! `x509` module's — an independent parser from the encoder here.
//!
//! Scope is deliberately tiny: P-256, P-384 and P-521 keys (ES256 / ES384 /
//! ES512 signatures) and RSA 2048..4096 keys (RS256: sha256WithRSAEncryption;
//! keys are the `rsa` module's), dNSName and iPAddress SANs (RFC 8738 IP
//! identifiers), RFC 5915, PKCS#1 and PKCS#8 key PEM, the RFC 9773 CertID.
//! The CSR uses an **empty subject** — RFC 8555 §7.4 requires the SAN
//! extension to carry the identifiers and Let's Encrypt ignores (and is
//! phasing out) the CN; skipping CN also avoids its 64-byte limit.
//! Everything decodes back: `parseCsr` is the bounds-checked structural
//! parser used by tests and by the mock CA to validate what we emit.

const std = @import("std");
const keycodec = @import("keycodec");
const Allocator = std.mem.Allocator;
const burn = @import("burn.zig");
const rsa = @import("rsa");
/// The `x509` module (named apart from this file, which `root.zig` exports
/// as `acme.x509`): every READ of a CA-supplied certificate goes through it.
const pkix = @import("x509");
const entropy = @import("entropy");
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Test-only: the corpus format `Smith.slice` actually reads. A corpus entry is
/// not the frame — the length draw reads a little-endian `u32` first, so a raw
/// CSR would arrive minus its own first four octets, which for DER means minus
/// its outer tag. `testkit/src/fuzz.zig` carries the other two hazards.
const testkit = @import("testkit");
const seedHex = testkit.fuzz.seedHex;

/// p256's burned wrapper, not std's: std's signer leaves the private key and
/// the nonce on the dead stack after every signature (measured 2026-10-08,
/// `stackprobe_test.zig`).
pub const Es256 = @import("p256").EcdsaP256Sha256;
/// ES384 over the `p384` module (same reason).
pub const Es384 = jws.Es384;
/// ES512 over the `p521` module (same reason).
pub const Es512 = jws.Es512;

const jws = @import("jws.zig");
const mldsa = @import("mldsa.zig");
const ownstack = @import("ownstack.zig");
const netaddr = @import("netaddr");
const Alg = jws.Alg;

// ── DER encoding (bottom-up, arena-backed) ──────────────────────────────────

/// `ValueTooLarge` is kept for the public error sets' stability; the shared
/// encoder (`rsa.der_writer`) encodes any length, so it is no longer returned.
pub const DerEncodeError = error{ OutOfMemory, ValueTooLarge };

/// The shared arena-backed DER builder (every helper returns a complete TLV
/// allocated from `a`; use an arena and free everything at once).
const Der = rsa.der_writer.Builder;

// Pre-encoded OID content bytes.
const oid_ec_public_key = "\x2a\x86\x48\xce\x3d\x02\x01"; // 1.2.840.10045.2.1
const oid_p256 = &pkix.safe.oid_prime256v1; // 1.2.840.10045.3.1.7
const oid_ecdsa_sha256 = "\x2a\x86\x48\xce\x3d\x04\x03\x02"; // 1.2.840.10045.4.3.2
const oid_p384 = &pkix.safe.oid_secp384r1; // 1.3.132.0.34 (secp384r1)
const oid_ecdsa_sha384 = "\x2a\x86\x48\xce\x3d\x04\x03\x03"; // 1.2.840.10045.4.3.3
const oid_p521 = "\x2b\x81\x04\x00\x23"; // 1.3.132.0.35 (secp521r1)
const oid_ecdsa_sha512 = "\x2a\x86\x48\xce\x3d\x04\x03\x04"; // 1.2.840.10045.4.3.4
const oid_rsa_encryption = &pkix.safe.oid_rsa_encryption; // 1.2.840.113549.1.1.1
const oid_sha256_with_rsa = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"; // 1.2.840.113549.1.1.11

/// The named-curve OID of an EC algorithm. An RSA or ML-DSA key has none: it
/// panics (`acme: curveOid`).
fn curveOid(alg: Alg) []const u8 {
    return switch (alg) {
        .es256 => oid_p256,
        .es384 => oid_p384,
        .es512 => oid_p521,
        .rs256, .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => @panic("acme: curveOid: not an EC key"),
    };
}

/// The signature-algorithm OID of `alg`.
fn sigAlgOid(alg: Alg) []const u8 {
    return switch (alg) {
        .es256 => oid_ecdsa_sha256,
        .es384 => oid_ecdsa_sha384,
        .es512 => oid_ecdsa_sha512,
        .rs256 => oid_sha256_with_rsa,
        .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => mlDsaOid(alg.mlDsa().?),
    };
}

/// AlgorithmIdentifier of the signature algorithm. ecdsa-with-SHA2 omits the
/// parameters (RFC 5758 §3.2); sha256WithRSAEncryption carries an explicit
/// NULL (RFC 4055 §5).
fn sigAlgId(d: Der, alg: Alg) DerEncodeError![]const u8 {
    if (alg == .rs256) return d.seq(&.{ try d.oid(sigAlgOid(alg)), try d.tlv(0x05, "") });
    return d.seq(&.{try d.oid(sigAlgOid(alg))});
}

fn algFromCurveOid(oid: []const u8) ?Alg {
    if (std.mem.eql(u8, oid, oid_p256)) return .es256;
    if (std.mem.eql(u8, oid, oid_p384)) return .es384;
    if (std.mem.eql(u8, oid, oid_p521)) return .es512;
    return null;
}
const oid_extension_request = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x0e"; // 1.2.840.113549.1.9.14
const oid_subject_alt_name = "\x55\x1d\x11"; // 2.5.29.17
const oid_acme_identifier = "\x2b\x06\x01\x05\x05\x07\x01\x1f"; // 1.3.6.1.5.5.7.1.31 (id-pe-acmeIdentifier)

// ── domain validation ───────────────────────────────────────────────────────

/// LDH hostname check (letters/digits/hyphen labels, 1–63 chars each, ≤253
/// total). Deliberately rejects wildcards (`isValidWildcardDomain` accepts
/// them) — RFC 8555 §7.1.3 allows them only for the dns-01 challenge, so the
/// caller decides whether it has one. Note it accepts a dotted-quad such as
/// `203.0.113.5` (all-digit labels are valid LDH): test for an IP literal
/// first where that matters.
pub fn isValidDomain(name: []const u8) bool {
    if (name.len == 0 or name.len > 253) return false;
    var it = std.mem.splitScalar(u8, name, '.');
    while (it.next()) |label| {
        if (label.len == 0 or label.len > 63) return false;
        if (label[0] == '-' or label[label.len - 1] == '-') return false;
        for (label) |c| switch (c) {
            'a'...'z', 'A'...'Z', '0'...'9', '-' => {},
            else => return false,
        };
    }
    return true;
}

/// A wildcard dNSName, `*.` followed by a valid LDH name (RFC 8555 §7.1.3:
/// the asterisk is the whole leftmost label). Only DNS-01 can validate one.
pub fn isValidWildcardDomain(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "*.") and isValidDomain(name[2..]);
}

// ── PKCS#10 CSR ─────────────────────────────────────────────────────────────

/// `ThreadUnavailable` comes with an ML-DSA key only (`jws.ThreadError`).
pub const CsrError = error{ OutOfMemory, ValueTooLarge, InvalidDomain, SigningFailed, DuplicateExtension, ThreadUnavailable };

/// One extra X.509 extension for the CSR's extensionRequest (`csrDerWith`),
/// e.g. `must_staple`. The CA decides which it copies into the certificate.
pub const Extension = struct {
    /// The OID's content octets (no tag/length), e.g. "\x2b\x06\x01\x05\x05\x07\x01\x18".
    oid: []const u8,
    critical: bool = false,
    /// The DER the extnValue OCTET STRING wraps.
    value: []const u8,
};

/// TLS Feature `status_request` (RFC 7633, OCSP Must-Staple): OID
/// 1.3.6.1.5.5.7.1.24, value `SEQUENCE { INTEGER 5 }`.
pub const must_staple: Extension = .{
    .oid = "\x2b\x06\x01\x05\x05\x07\x01\x18",
    .value = "\x30\x03\x02\x01\x05",
};

/// Build a DER-encoded PKCS#10 CSR for `domains`, signed with `key_pair` (a
/// pointer to an `Es256.KeyPair`, an `Es384.KeyPair`, an `Es512.KeyPair`, an
/// `rsa.KeyPair`, a `jws.AnyKeyPair` or an `MlDsaKeyPair` (id-ml-dsa-44/65/87,
/// RFC 9881: SPKI and signature algorithm are the one OID, no parameters, the
/// signature the raw FIPS 204 signature with an empty context); ecdsa-with-SHA256 / -SHA384 / -SHA512
/// by curve, sha256WithRSAEncryption for RSA — the SPKI is rsaEncryption with
/// NULL parameters over the PKCS#1 `RSAPublicKey`, the signature algorithm
/// carries a NULL parameter and the signature is the raw PKCS#1 v1.5 value).
/// Structure: version 0, empty subject,
/// the key's SPKI, one extensionRequest attribute carrying subjectAltName =
/// dNSName list. A wildcard (`*.example.org`) is a valid dNSName here; whether
/// it can be validated is the order flow's business. Caller owns the returned
/// bytes.
pub fn csrDer(gpa: Allocator, key_pair: anytype, domains: []const []const u8) CsrError![]u8 {
    return csrDerWith(gpa, key_pair, domains, &.{});
}

/// `csrDer` with `extra` extensions after the subjectAltName in the
/// extensionRequest (autocert `ExtraExtensions`, certbot `--must-staple`).
/// An OID given twice, or the subjectAltName itself, is `DuplicateExtension`.
pub fn csrDerWith(gpa: Allocator, key_pair: anytype, domains: []const []const u8, extra: []const Extension) CsrError![]u8 {
    if (comptime @TypeOf(key_pair.*) == MlDsaKeyPair) {
        return csrDerMlDsa(gpa, key_pair, domains, extra);
    } else if (comptime @TypeOf(key_pair.*) == jws.AnyKeyPair) {
        return switch (key_pair.*) {
            inline .es256, .es384, .es512 => |*kp| csrDerTyped(gpa, kp, domains, extra),
            .rs256 => |kp| csrDerRsa(gpa, kp, domains, extra),
            inline .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => |*kp| blk: {
                var ml: MlDsaKeyPair = .{ .set = @TypeOf(kp.*).param_set, .seed = kp.seed };
                defer std.crypto.secureZero(u8, std.mem.asBytes(&ml));
                break :blk csrDerMlDsa(gpa, &ml, domains, extra);
            },
        };
    } else if (comptime @TypeOf(key_pair.*) == rsa.KeyPair) {
        return csrDerRsa(gpa, key_pair, domains, extra);
    } else {
        return csrDerTyped(gpa, key_pair, domains, extra);
    }
}

/// An RSA key signs on a thread of its own, as an ML-DSA one does.
fn csrDerRsa(gpa: Allocator, key_pair: *const rsa.KeyPair, domains: []const []const u8, extra: []const Extension) CsrError![]u8 {
    const r = try ownstack.onOwnStack(ownstack.rsa_stack_size, CsrError![]u8, csrDerRsaThread, .{ gpa, key_pair, domains, extra });
    return r;
}

fn csrDerRsaThread(gpa: Allocator, key_pair: *const rsa.KeyPair, domains: []const []const u8, extra: []const Extension) CsrError![]u8 {
    return csrDerTyped(gpa, key_pair, domains, extra);
}

fn csrDerTyped(gpa: Allocator, key_pair: anytype, domains: []const []const u8, extra: []const Extension) CsrError![]u8 {
    return burn.run(burn.sign_burn, CsrError![]u8, CsrBody(@TypeOf(key_pair.*)).run, .{ gpa, key_pair, domains, extra });
}

fn CsrBody(comptime KP: type) type {
    return struct {
        fn run(gpa: Allocator, key_pair: *const KP, domains: []const []const u8, extra: []const Extension) CsrError![]u8 {
            return csrDerBody(KP, gpa, key_pair, domains, extra);
        }
    };
}

fn checkCsrInput(domains: []const []const u8, extra: []const Extension) CsrError!void {
    if (domains.len == 0) return error.InvalidDomain;
    for (domains) |name| {
        if (!isValidSanName(name)) return error.InvalidDomain;
    }
    for (extra, 0..) |ext, i| {
        if (std.mem.eql(u8, ext.oid, oid_subject_alt_name)) return error.DuplicateExtension;
        for (extra[0..i]) |prev| if (std.mem.eql(u8, prev.oid, ext.oid)) return error.DuplicateExtension;
    }
}

/// The `CertificationRequestInfo` (RFC 2986 §4.1) for `spki`: version 0, empty
/// subject, the SPKI and one extensionRequest attribute (subjectAltName, then
/// `extra`). Shared by the ECDSA/RSA and the ML-DSA encoders; the identifiers
/// and extensions are checked by the caller (`checkCsrInput`).
fn csrInfo(d: Der, spki: []const u8, domains: []const []const u8, extra: []const Extension) CsrError![]const u8 {
    // subjectAltName GeneralNames: dNSName is [2] IMPLICIT IA5String,
    // iPAddress [7] IMPLICIT OCTET STRING of 4 or 16 octets (RFC 5280
    // §4.2.1.6; an IP identifier, RFC 8738 §3).
    const names = try d.a.alloc([]const u8, domains.len);
    for (names, domains) |*slot, name| slot.* = try sanEntry(d, name);
    const san_value = try d.seq(names);
    const san_ext = try d.seq(&.{
        try d.oid(oid_subject_alt_name),
        // criticality omitted (DEFAULT FALSE), then extnValue OCTET STRING.
        try d.tlv(0x04, san_value),
    });
    const ext_list = try d.a.alloc([]const u8, 1 + extra.len);
    ext_list[0] = san_ext;
    for (ext_list[1..], extra) |*slot, ext| {
        slot.* = if (ext.critical)
            try d.seq(&.{ try d.oid(ext.oid), try d.tlv(0x01, "\xff"), try d.tlv(0x04, ext.value) })
        else
            try d.seq(&.{ try d.oid(ext.oid), try d.tlv(0x04, ext.value) });
    }
    const extensions = try d.seq(ext_list);

    // Attributes [0]: one extensionRequest attribute (OID + SET { Extensions }).
    const attribute = try d.seq(&.{
        try d.oid(oid_extension_request),
        try d.tlv(0x31, extensions),
    });
    const attributes = try d.tlv(0xa0, attribute);

    return d.seq(&.{
        try d.tlv(0x02, "\x00"), // version 0
        try d.seq(&.{}), // empty subject — see the module doc
        spki,
        attributes,
    });
}

fn csrDerBody(comptime KP: type, gpa: Allocator, key_pair: *const KP, domains: []const []const u8, extra: []const Extension) CsrError![]u8 {
    const alg = comptime jws.algOf(KP);
    try checkCsrInput(domains, extra);

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const d: Der = .{ .a = arena.allocator() };

    // SubjectPublicKeyInfo: { { id-ecPublicKey, namedCurve }, BIT STRING key },
    // or for RSA { { rsaEncryption, NULL }, BIT STRING { RSAPublicKey } } —
    // which `rsa` already emits as a finished DER element.
    const spki = if (comptime alg == .rs256) blk: {
        var spki_buf: [rsa.max_spki_der_len]u8 = undefined;
        const spki_der = key_pair.public_key.toSpkiDer(&spki_buf) catch unreachable; // sized for the largest key
        break :blk try d.a.dupe(u8, spki_der);
    } else blk: {
        const pub_sec1 = key_pair.public_key.toUncompressedSec1();
        break :blk try d.seq(&.{
            try d.seq(&.{ try d.oid(oid_ec_public_key), try d.oid(curveOid(alg)) }),
            try d.bitString(&pub_sec1),
        });
    };

    const info = try csrInfo(d, spki, domains, extra);

    // The signature covers the full DER encoding of certificationRequestInfo.
    const sig_bits = if (comptime alg == .rs256) blk: {
        var rsa_sig: [rsa.max_modulus_len]u8 = undefined;
        const raw = rsa.signPkcs1v15(&key_pair.secret_key, Sha256, info, &rsa_sig) catch return error.SigningFailed;
        break :blk try d.bitString(raw);
    } else blk: {
        const sig = key_pair.sign(info, null) catch return error.SigningFailed;
        var sig_buf: [@TypeOf(sig).der_encoded_length_max]u8 = undefined;
        const sig_der = sig.toDer(&sig_buf);
        break :blk try d.bitString(sig_der);
    };

    const csr = try d.seq(&.{
        info,
        try sigAlgId(d, alg), // ecdsa-with-SHA256/384/512 (params absent) or sha256WithRSAEncryption (NULL)
        sig_bits,
    });
    return gpa.dupe(u8, csr);
}

// ── ML-DSA certificate keys (RFC 9881) ──────────────────────────────────────

/// The ML-DSA parameter sets (`x509.MlDsa`: ML-DSA-44, -65, -87).
pub const MlDsa = mldsa.MlDsa;

/// The algorithm of the certificate keys `Client.obtain` mints
/// (`Client.Options.cert_key_alg`): the ECDSA curves and RSA of `jws.Alg`,
/// plus the three ML-DSA parameter sets (RFC 9881). A separate type from
/// `jws.Alg` on purpose: that one is the JWS algorithm of the ACCOUNT key.
pub const CertKeyAlg = enum {
    es256,
    es384,
    es512,
    rs256,
    ml_dsa_44,
    ml_dsa_65,
    ml_dsa_87,

    /// The `jws.Alg` of an ECDSA/RSA algorithm; null for ML-DSA, whose
    /// certificate keys are an `MlDsaKeyPair`, not a `jws.AnyKeyPair`.
    pub fn jwsAlg(a: CertKeyAlg) ?Alg {
        return switch (a) {
            .es256 => .es256,
            .es384 => .es384,
            .es512 => .es512,
            .rs256 => .rs256,
            .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => null,
        };
    }

    /// The ML-DSA parameter set; null for ECDSA/RSA.
    pub fn mlDsa(a: CertKeyAlg) ?MlDsa {
        return switch (a) {
            .ml_dsa_44 => .ml_dsa_44,
            .ml_dsa_65 => .ml_dsa_65,
            .ml_dsa_87 => .ml_dsa_87,
            else => null,
        };
    }
};

/// An ML-DSA certificate key: the parameter set and its 32-byte seed
/// (`publicKey`, `sign`).
pub const MlDsaKeyPair = mldsa.KeyPair;

/// Mint an ML-DSA certificate key: a fresh seed from the fail-closed
/// `entropy.fill` (never `io.random`), as for the EC keys. Every 32-byte seed is
/// a valid key, so there is no retry loop. The pair goes into `out`.
pub fn generateMlDsaKeyPair(out: *MlDsaKeyPair, set: MlDsa, io: std.Io) void {
    out.* = .{ .set = set, .seed = undefined };
    entropy.fill(io, &out.seed);
    burn.stack(burn.key_burn);
}

fn mlDsaKeycodecAlg(set: MlDsa) keycodec.Algorithm {
    return switch (set) {
        .ml_dsa_44 => .ml_dsa_44,
        .ml_dsa_65 => .ml_dsa_65,
        .ml_dsa_87 => .ml_dsa_87,
    };
}

/// The id-ml-dsa-44/65/87 OID content octets (2.16.840.1.101.3.4.3.17-19): the
/// SubjectPublicKeyInfo algorithm AND the signature algorithm (RFC 9881 §2-3).
pub fn mlDsaOid(set: MlDsa) []const u8 {
    return mlDsaKeycodecAlg(set).oidBytes();
}

/// A `PKCS#10` CSR signed with an ML-DSA key (see `csrDer`). The key works on
/// threads of its own (`mldsa.onOwnStack`).
fn csrDerMlDsa(gpa: Allocator, kp: *const MlDsaKeyPair, domains: []const []const u8, extra: []const Extension) CsrError![]u8 {
    try checkCsrInput(domains, extra);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const d: Der = .{ .a = arena.allocator() };

    var pk_buf: [MlDsaKeyPair.max_public_len]u8 = undefined;
    const spki = try d.seq(&.{
        try d.seq(&.{try d.oid(mlDsaOid(kp.set))}), // parameters MUST be absent (RFC 9881 §2)
        try d.bitString(try mlDsaPublic(kp, &pk_buf)),
    });
    const info = try csrInfo(d, spki, domains, extra);
    var sig_buf: [MlDsaKeyPair.max_signature_len]u8 = undefined;
    const sig: []const u8 = switch (kp.set) {
        inline else => |s| blk: {
            const out = sig_buf[0..comptime mldsa.signatureLen(s)];
            try mldsa.signOwnStack(s, &kp.seed, info, out);
            break :blk out;
        },
    };
    const csr = try d.seq(&.{
        info,
        try d.seq(&.{try d.oid(mlDsaOid(kp.set))}),
        try d.bitString(sig),
    });
    return gpa.dupe(u8, csr);
}

/// `kp.publicKey` on a thread of its own instead of the caller's stack.
pub fn mlDsaPublic(kp: *const MlDsaKeyPair, out: *[MlDsaKeyPair.max_public_len]u8) jws.ThreadError![]const u8 {
    switch (kp.set) {
        inline else => |s| {
            const n = comptime mldsa.publicLen(s);
            try mldsa.publicOwnStack(s, &kp.seed, out[0..n]);
            return out[0..n];
        },
    }
}

/// Serialize an ML-DSA key as a PKCS#8 `PRIVATE KEY` PEM in the seed form
/// (`seed [0] IMPLICIT OCTET STRING`, RFC 9881 §6; the form OpenSSL 3.5's
/// `-provparam ml-dsa.output_formats=seed-only` writes, and `keycodec` /
/// `jwt` / `tlsserver` read). The text exists only in a wiped buffer and in
/// the returned allocation, which the caller wipes.
pub fn mlDsaPrivateKeyToPem(gpa: Allocator, kp: *const MlDsaKeyPair) error{OutOfMemory}![]u8 {
    const r = mlDsaSeedToPem(gpa, kp.set, &kp.seed);
    burn.stack(burn.pem_write_burn);
    return r;
}

noinline fn mlDsaSeedToPem(gpa: Allocator, set: MlDsa, seed: *const [mldsa.seed_len]u8) error{OutOfMemory}![]u8 {
    const k: keycodec.PrivateKey = .{
        .algorithm = mlDsaKeycodecAlg(set),
        .encoding = .pkcs8,
        .secret = seed,
        .pq_form = .seed,
    };
    var buf: [keycodec.pem.encodedLen("PRIVATE KEY", 128)]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    const pem = keycodec.writePrivateKeyPem(&buf, k) catch unreachable; // a 32-byte seed of a known set fits
    return gpa.dupe(u8, pem);
}

/// Load an ML-DSA key from a PKCS#8 `PRIVATE KEY` PEM (the first such block;
/// other blocks before it are skipped): the `seed` form, or OpenSSL's `both`
/// form with the expanded key checked against the one the seed derives. The
/// `expandedKey`-only form is `MalformedKey` (no seed to keep; every issuing
/// tool writes seed or both), as is any key that is not ML-DSA. The check of the
/// `both` form derives the key on a thread of its own, the one source of a
/// `jws.ThreadError` here. `out` is zeroed on error.
pub fn mlDsaPrivateKeyFromPem(out: *MlDsaKeyPair, text: []const u8) (KeyPemError || jws.ThreadError)!void {
    errdefer std.crypto.secureZero(u8, std.mem.asBytes(out));
    const block = (keycodec.pem.find(text, "PRIVATE KEY") catch return error.InvalidPem) orelse return error.MissingPemBlock;
    if (block.isEncrypted()) return error.InvalidPem;
    var der_buf: [keycodec.max_private_der_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &der_buf);
    const der_bytes = block.decode(&der_buf) catch return error.InvalidPem;
    const k = keycodec.parsePkcs8(der_bytes) catch return error.MalformedKey;
    const set: MlDsa = switch (k.algorithm) {
        .ml_dsa_44 => .ml_dsa_44,
        .ml_dsa_65 => .ml_dsa_65,
        .ml_dsa_87 => .ml_dsa_87,
        else => return error.MalformedKey,
    };
    const form = k.pq_form orelse return error.MalformedKey;
    if (form == .expanded or k.secret.len != 32) return error.MalformedKey;
    out.* = .{ .set = set, .seed = k.secret[0..32].* };
    if (form == .both) switch (set) {
        inline else => |s| if (!try mldsa.matchesOwnStack(s, &out.seed, k.expanded)) return error.MalformedKey,
    };
    burn.stack(burn.pem_read_burn);
}

// ── RFC 8737 TLS-ALPN-01 validation certificate ─────────────────────────────

pub const TlsAlpnError = error{ OutOfMemory, ValueTooLarge, InvalidDomain, SigningFailed };

/// A fixed, wide validity window for the ephemeral validation certificate.
/// The CA connects over TLS immediately to read the `acmeIdentifier`
/// extension and does not path-validate a self-signed leaf, so a constant
/// window avoids needing a system clock. ASN.1 UTCTime (`YYMMDDHHMMSSZ`,
/// `YY` 00–49 ⇒ 20YY): 2000-01-01 … 2049-12-31.
pub const tls_alpn_not_before = "000101000000Z";
pub const tls_alpn_not_after = "491231235959Z";

/// The ALPN protocol the validation certificate is served under (RFC 8737 §3).
pub const tls_alpn_protocol = "acme-tls/1";

/// The self-signed TLS-ALPN-01 validation certificate (RFC 8737): a freshly
/// generated leaf key plus the DER certificate carrying the critical
/// `id-pe-acmeIdentifier` extension and a dNSName SAN for the domain. The
/// caller serves `cert_der` + `key_pem` from a TLS listener under ALPN
/// `acme-tls/1`; running that listener is app-side (out of scope here).
pub const TlsAlpnCert = struct {
    /// The validation certificate, DER.
    cert_der: []u8,
    /// The matching leaf key as an `EC PRIVATE KEY` PEM (RFC 5915).
    key_pem: []u8,

    pub fn deinit(self: *TlsAlpnCert, gpa: Allocator) void {
        gpa.free(self.cert_der);
        std.crypto.secureZero(u8, self.key_pem);
        gpa.free(self.key_pem);
        self.* = undefined;
    }
};

/// Build the DER of the RFC 8737 self-signed validation certificate for
/// `domain`. Deterministic (same inputs → same bytes) — the keyed core the
/// tests pin. Structure (X.509 v3, `ecdsa-with-SHA256`, empty issuer/subject):
///
///   - `subjectAltName` (critical — empty subject, RFC 5280 §4.2.1.6) with a
///     single dNSName = `domain`.
///   - `id-pe-acmeIdentifier` (1.3.6.1.5.5.7.1.31), **critical**, whose
///     extnValue is `OCTET STRING( OCTET STRING(acme_identifier) )` — the
///     double wrap: extnValue is itself an OCTET STRING wrapping the DER of
///     `Authorization ::= OCTET STRING (SIZE (32))` (RFC 8737 §3).
///
/// `acme_identifier` is `SHA-256(keyAuthorization)` (see `jws.acmeIdentifier`).
/// `serial` is the (positive, minimal, ≤20-byte) INTEGER content. `not_before`
/// / `not_after` are ASN.1 UTCTime strings. Caller owns the returned bytes.
pub fn tlsAlpnCertDer(
    gpa: Allocator,
    key_pair: anytype,
    domain: []const u8,
    acme_identifier: [32]u8,
    serial: []const u8,
    not_before: []const u8,
    not_after: []const u8,
) TlsAlpnError![]u8 {
    if (comptime @TypeOf(key_pair.*) == jws.AnyKeyPair) {
        return switch (key_pair.*) {
            inline .es256, .es384, .es512 => |*kp| tlsAlpnCertDerTyped(gpa, kp, domain, acme_identifier, serial, not_before, not_after),
            // The validation certificate's key is EC by design (it is minted
            // fresh, `tlsAlpnCert`, and never an account key); an RSA or ML-DSA pair is refused.
            .rs256, .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => error.SigningFailed,
        };
    } else {
        return tlsAlpnCertDerTyped(gpa, key_pair, domain, acme_identifier, serial, not_before, not_after);
    }
}

fn tlsAlpnCertDerTyped(
    gpa: Allocator,
    key_pair: anytype,
    domain: []const u8,
    acme_identifier: [32]u8,
    serial: []const u8,
    not_before: []const u8,
    not_after: []const u8,
) TlsAlpnError![]u8 {
    const KP = @TypeOf(key_pair.*);
    const Body = struct {
        fn run(
            g: Allocator,
            kp: *const KP,
            dom: []const u8,
            id: [32]u8,
            ser: []const u8,
            nb: []const u8,
            na: []const u8,
        ) TlsAlpnError![]u8 {
            return tlsAlpnCertDerBody(KP, g, kp, dom, id, ser, nb, na);
        }
    };
    return burn.run(burn.sign_burn, TlsAlpnError![]u8, Body.run, .{ gpa, key_pair, domain, acme_identifier, serial, not_before, not_after });
}

fn tlsAlpnCertDerBody(
    comptime KP: type,
    gpa: Allocator,
    key_pair: *const KP,
    domain: []const u8,
    acme_identifier: [32]u8,
    serial: []const u8,
    not_before: []const u8,
    not_after: []const u8,
) TlsAlpnError![]u8 {
    const alg = comptime jws.algOf(KP);
    if (comptime alg == .rs256) @compileError("the TLS-ALPN-01 validation certificate key is EC (P-256, tlsAlpnCert)");
    if (!isValidDomain(domain) and netaddr.parseIp(domain) == null) return error.InvalidDomain;

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const d: Der = .{ .a = arena.allocator() };

    // SubjectPublicKeyInfo — identical shape to the CSR's.
    const pub_sec1 = key_pair.public_key.toUncompressedSec1();
    const spki = try d.seq(&.{
        try d.seq(&.{ try d.oid(oid_ec_public_key), try d.oid(curveOid(alg)) }),
        try d.bitString(&pub_sec1),
    });

    // AlgorithmIdentifier ecdsa-with-SHA256/384/512 (params absent) — shared by
    // the inner `signature` field and the outer `signatureAlgorithm`.
    const alg_id = try sigAlgId(d, alg);

    // Validity ::= SEQUENCE { notBefore UTCTime, notAfter UTCTime }.
    const validity = try d.seq(&.{
        try d.tlv(0x17, not_before),
        try d.tlv(0x17, not_after),
    });

    // subjectAltName: GeneralNames { [2] dNSName }, marked critical because
    // the subject is empty (RFC 5280 §4.2.1.6).
    const san_names = try d.seq(&.{try sanEntry(d, domain)}); // RFC 8738 §6: an IP as iPAddress
    const san_ext = try d.seq(&.{
        try d.oid(oid_subject_alt_name),
        try d.tlv(0x01, "\xff"), // critical TRUE
        try d.tlv(0x04, san_names), // extnValue OCTET STRING
    });

    // id-pe-acmeIdentifier: critical, extnValue = OCTET STRING wrapping the
    // DER OCTET STRING of the 32-byte identifier (RFC 8737 §3 double wrap).
    const inner_octet = try d.tlv(0x04, &acme_identifier); // Authorization
    const acme_ext = try d.seq(&.{
        try d.oid(oid_acme_identifier),
        try d.tlv(0x01, "\xff"), // critical TRUE (RFC 8737 MUST)
        try d.tlv(0x04, inner_octet), // extnValue OCTET STRING( OCTET STRING(hash) )
    });

    const extensions = try d.tlv(0xa3, try d.seq(&.{ san_ext, acme_ext })); // [3] EXPLICIT

    const name = try d.seq(&.{}); // empty Name — reused for issuer and subject
    const tbs = try d.seq(&.{
        try d.tlv(0xa0, try d.tlv(0x02, "\x02")), // version [0] EXPLICIT INTEGER 2 (v3)
        try d.tlv(0x02, serial), // serialNumber
        alg_id, // signature (must match signatureAlgorithm)
        name, // issuer
        validity,
        name, // subject
        spki,
        extensions,
    });

    // Self-sign the TBSCertificate.
    const sig = key_pair.sign(tbs, null) catch return error.SigningFailed;
    var sig_buf: [@TypeOf(sig).der_encoded_length_max]u8 = undefined;
    const sig_der = sig.toDer(&sig_buf);

    const cert = try d.seq(&.{
        tbs,
        alg_id,
        try d.bitString(sig_der),
    });
    return gpa.dupe(u8, cert);
}

/// Convenience: generate a fresh P-256 leaf key and build the RFC 8737
/// validation certificate for `domain`. `random` supplies the key seed and
/// the serial number (no `std.crypto.random` dependency — pass a CSPRNG such
/// as `std.crypto.random` shims or a seeded PRNG in tests). Uses the fixed
/// `tls_alpn_not_before`/`tls_alpn_not_after` window. Caller owns the result
/// (`TlsAlpnCert.deinit`).
pub fn tlsAlpnCert(
    gpa: Allocator,
    domain: []const u8,
    acme_identifier: [32]u8,
    random: std.Random,
) TlsAlpnError!TlsAlpnCert {
    var seed: [32]u8 = undefined;
    random.bytes(&seed);
    defer std.crypto.secureZero(u8, &seed);
    var key_pair: Es256.KeyPair = undefined;
    Es256.KeyPair.generateDeterministicInto(&key_pair, &seed) catch return error.SigningFailed;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key_pair));

    // 16-byte positive, minimal serial: force the top byte to 0x01..0x7f so
    // it is nonzero and has no leading-zero / high-bit ambiguity.
    var serial: [16]u8 = undefined;
    random.bytes(&serial);
    serial[0] = (serial[0] & 0x7f) | 0x01;

    const cert_der = try tlsAlpnCertDer(
        gpa,
        &key_pair,
        domain,
        acme_identifier,
        &serial,
        tls_alpn_not_before,
        tls_alpn_not_after,
    );
    errdefer gpa.free(cert_der);
    const key_pem = try ecPrivateKeyToPem(gpa, &key_pair);
    return .{ .cert_der = cert_der, .key_pem = key_pem };
}

// ── bounds-checked DER reading (the decode half) ────────────────────────────

/// One decoded TLV. `start..end` is the content; `hdr` is where the tag
/// byte sits (so `bytes[hdr..end]` is the full element, what signatures
/// cover).
const Elem = struct {
    tag: u8,
    hdr: usize,
    start: usize,
    end: usize,

    fn content(e: Elem, bytes: []const u8) []const u8 {
        return bytes[e.start..e.end];
    }
};

const ReadError = error{Malformed};

/// Fully bounds-checked DER TLV read at `index` (unlike
/// `std.crypto.Certificate.der.Element.parse`, malformed input can never
/// index out of bounds here — malformed CA output must not panic).
fn readElem(bytes: []const u8, index: usize) ReadError!Elem {
    if (index + 2 > bytes.len) return error.Malformed;
    const tag = bytes[index];
    const first = bytes[index + 1];
    var start = index + 2;
    var len: usize = 0;
    if (first < 0x80) {
        len = first;
    } else {
        const len_size: usize = first & 0x7f;
        if (len_size == 0 or len_size > 4) return error.Malformed;
        if (start + len_size > bytes.len) return error.Malformed;
        for (bytes[start..][0..len_size]) |b| len = (len << 8) | b;
        start += len_size;
    }
    if (len > bytes.len or start > bytes.len - len) return error.Malformed;
    return .{ .tag = tag, .hdr = index, .start = start, .end = start + len };
}

fn expectElem(bytes: []const u8, index: usize, tag: u8) ReadError!Elem {
    const e = try readElem(bytes, index);
    if (e.tag != tag) return error.Malformed;
    return e;
}

/// One GeneralName for `name`: iPAddress for an IP literal, else dNSName.
fn sanEntry(d: Der, name: []const u8) DerEncodeError![]const u8 {
    return if (netaddr.parseIp(name)) |ip| switch (ip) {
        .v4 => |q| try d.tlv(0x87, &q),
        .v6 => |b| try d.tlv(0x87, &b),
    } else try d.tlv(0x82, name);
}

/// A SAN value `csrDer` and `tlsAlpnCertDer` accept: an LDH name, a
/// wildcard name, or an IPv4/IPv6 literal (RFC 8738).
fn isValidSanName(name: []const u8) bool {
    return isValidDomain(name) or isValidWildcardDomain(name) or netaddr.parseIp(name) != null;
}

// ── CSR parse-back (test / mock-CA oracle) ──────────────────────────────────

pub const ParseCsrError = error{ OutOfMemory, MalformedCsr, UnsupportedCsr, BadCsrSignature };

/// A structurally validated, signature-checked P-256 CSR.
pub const ParsedCsr = struct {
    gpa: Allocator,
    /// dNSName SAN values, slices into the DER passed to `parseCsr`.
    sans: []const []const u8,
    public_key: Es256.PublicKey,

    pub fn deinit(p: *ParsedCsr) void {
        p.gpa.free(p.sans);
        p.* = undefined;
    }
};

/// `ParsedCsr` for any supported key.
pub const ParsedCsrAny = struct {
    gpa: Allocator,
    /// dNSName SAN values, slices into the DER.
    sans: []const []const u8,
    /// iPAddress SAN values (4 or 16 octets each), slices into the DER.
    ip_sans: []const []const u8 = &.{},
    public_key: jws.AnyPublicKey,

    pub fn deinit(p: *ParsedCsrAny) void {
        p.gpa.free(p.sans);
        p.gpa.free(p.ip_sans);
        p.* = undefined;
    }
};

/// Decode + verify a CSR of the exact shape `csrDer` produces with a P-256
/// key (ES256 / SAN extension request): checks version, algorithms, extracts
/// the dNSName SANs and verifies the self-signature. The oracle half of the
/// encoder — also what the mock CA runs against the client's finalize. A
/// P-384 or P-521 CSR is `UnsupportedCsr` here (see `parseCsrAny`).
pub fn parseCsr(gpa: Allocator, der_bytes: []const u8) ParseCsrError!ParsedCsr {
    var any = try parseCsrAny(gpa, der_bytes);
    switch (any.public_key) {
        .es256 => |k| {
            gpa.free(any.ip_sans);
            return .{ .gpa = gpa, .sans = any.sans, .public_key = k };
        },
        .es384, .es512, .rs256, .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => {
            any.deinit();
            return error.UnsupportedCsr;
        },
    }
}

/// `parseCsr` for P-256, P-384 and P-521 (ecdsa-with-SHA256 / -SHA384 / -SHA512; the
/// signature algorithm must match the key's curve) and for RSA keys of
/// `jws.rsa_min_bits` .. `jws.rsa_max_bits` bits (rsaEncryption SPKI,
/// sha256WithRSAEncryption — any other RSA signature OID is `UnsupportedCsr`).
pub fn parseCsrAny(gpa: Allocator, der_bytes: []const u8) ParseCsrError!ParsedCsrAny {
    var p = try parseCsrAnyKey(gpa, der_bytes);
    switch (p.key) {
        .classic => |k| return .{ .gpa = gpa, .sans = p.sans, .ip_sans = p.ip_sans, .public_key = k },
        // `parseCsrAnyKey` reads an ML-DSA CSR; this one keeps refusing it.
        .ml_dsa => {
            p.deinit();
            return error.UnsupportedCsr;
        },
    }
}

/// The public key of a CSR read by `parseCsrAnyKey`.
pub const CsrKey = union(enum) {
    classic: jws.AnyPublicKey,
    ml_dsa: MlDsaPublicKey,
};

/// An ML-DSA public key as it sits in a CSR or certificate (RFC 9881 §4).
pub const MlDsaPublicKey = struct {
    set: MlDsa,
    /// FIPS 204 `pkEncode`, a slice of the DER that was parsed.
    bytes: []const u8,
};

/// `ParsedCsrAny` with a `CsrKey`: also an ML-DSA CSR (`MlDsaKeyPair` /
/// `csrDer`'s output, or another tool's: id-ml-dsa-44/65/87 SPKI, the same OID
/// as the signature algorithm, parameters absent), its signature verified with
/// std's ML-DSA over the exact `CertificationRequestInfo` bytes.
pub const ParsedCsrKey = struct {
    gpa: Allocator,
    sans: []const []const u8,
    ip_sans: []const []const u8 = &.{},
    key: CsrKey,

    pub fn deinit(p: *ParsedCsrKey) void {
        p.gpa.free(p.sans);
        p.gpa.free(p.ip_sans);
        p.* = undefined;
    }
};

/// `parseCsrAny` for every key a `Client` can mint, ML-DSA included.
pub fn parseCsrAnyKey(gpa: Allocator, der_bytes: []const u8) ParseCsrError!ParsedCsrKey {
    return parseCsrInner(gpa, der_bytes) catch |err| switch (err) {
        error.Malformed => error.MalformedCsr,
        error.OutOfMemory => error.OutOfMemory,
        error.UnsupportedCsr => error.UnsupportedCsr,
        error.BadCsrSignature => error.BadCsrSignature,
    };
}

fn parseCsrInner(
    gpa: Allocator,
    bytes: []const u8,
) (ReadError || error{ OutOfMemory, UnsupportedCsr, BadCsrSignature })!ParsedCsrKey {
    const csr = try expectElem(bytes, 0, 0x30);
    if (csr.end != bytes.len) return error.Malformed; // no trailing garbage

    const info = try expectElem(bytes, csr.start, 0x30);
    const info_full = bytes[info.hdr..info.end]; // signed bytes (header included)

    // version INTEGER 0
    const version = try expectElem(bytes, info.start, 0x02);
    if (!std.mem.eql(u8, version.content(bytes), "\x00")) return error.UnsupportedCsr;
    // subject (content not interpreted)
    const subject = try expectElem(bytes, version.end, 0x30);

    // SPKI: alg = { id-ecPublicKey, prime256v1 }, key = BIT STRING; or
    // { rsaEncryption, NULL } over a PKCS#1 RSAPublicKey.
    const spki = try expectElem(bytes, subject.end, 0x30);
    const spki_alg = try expectElem(bytes, spki.start, 0x30);
    const alg_oid = try expectElem(bytes, spki_alg.start, 0x06);
    if (pkix.MlDsa.map.get(alg_oid.content(bytes))) |set| {
        // RFC 9881 §2: parameters MUST be absent; the key is the raw pkEncode.
        if (alg_oid.end != spki_alg.end) return error.UnsupportedCsr;
        const key_bits = try expectElem(bytes, spki_alg.end, 0x03);
        if (key_bits.end != spki.end) return error.Malformed;
        const key_content = key_bits.content(bytes);
        if (key_content.len < 1 or key_content[0] != 0) return error.UnsupportedCsr;
        const pk = key_content[1..];

        const attributes = try expectElem(bytes, spki.end, 0xa0);
        const found = try findSans(gpa, bytes, attributes);
        errdefer {
            gpa.free(found.dns);
            gpa.free(found.ip);
        }
        // The signature algorithm is the key's own OID, parameters absent (RFC 9881 §3).
        const sig_alg = try expectElem(bytes, info.end, 0x30);
        const sig_oid = try expectElem(bytes, sig_alg.start, 0x06);
        if (!std.mem.eql(u8, sig_oid.content(bytes), mlDsaOid(set)) or sig_oid.end != sig_alg.end) return error.UnsupportedCsr;
        const sig_bits = try expectElem(bytes, sig_alg.end, 0x03);
        const sig_content = sig_bits.content(bytes);
        if (sig_content.len < 1 or sig_content[0] != 0) return error.Malformed;
        mldsa.verify(set, pk, sig_content[1..], info_full) catch |err| return switch (err) {
            error.InvalidKey => error.UnsupportedCsr,
            error.BadSignature => error.BadCsrSignature,
        };
        return .{ .gpa = gpa, .sans = found.dns, .ip_sans = found.ip, .key = .{ .ml_dsa = .{ .set = set, .bytes = pk } } };
    }
    const public_key: jws.AnyPublicKey = if (std.mem.eql(u8, alg_oid.content(bytes), oid_rsa_encryption)) blk: {
        const params = try expectElem(bytes, alg_oid.end, 0x05); // NULL, required (RFC 3279 §2.3.1)
        if (params.end != params.start or params.end != spki_alg.end) return error.UnsupportedCsr;
        const rsa_bits = try expectElem(bytes, spki_alg.end, 0x03);
        if (rsa_bits.end != spki.end) return error.Malformed;
        const vk = rsa.VerifyKey.fromDer(bytes[spki.hdr..spki.end]) catch return error.UnsupportedCsr;
        if (vk.bits() < jws.rsa_min_bits or vk.bits() > jws.rsa_max_bits) return error.UnsupportedCsr;
        break :blk .{ .rs256 = vk };
    } else blk: {
        if (!std.mem.eql(u8, alg_oid.content(bytes), oid_ec_public_key)) return error.UnsupportedCsr;
        const curve_oid = try expectElem(bytes, alg_oid.end, 0x06);
        const curve = algFromCurveOid(curve_oid.content(bytes)) orelse return error.UnsupportedCsr;
        const key_bits = try expectElem(bytes, spki_alg.end, 0x03);
        const key_content = key_bits.content(bytes);
        if (key_content.len != 2 + 2 * curve.coordLen().? or key_content[0] != 0) return error.UnsupportedCsr;
        break :blk switch (curve) {
            .es256 => .{ .es256 = Es256.PublicKey.fromSec1(key_content[1..]) catch return error.UnsupportedCsr },
            .es384 => .{ .es384 = Es384.PublicKey.fromSec1(key_content[1..]) catch return error.UnsupportedCsr },
            .es512 => .{ .es512 = Es512.PublicKey.fromSec1(key_content[1..]) catch return error.UnsupportedCsr },
            .rs256, .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => unreachable, // `algFromCurveOid` names curves only
        };
    };
    const alg = public_key.alg();

    // Attributes [0] → extensionRequest → Extensions → subjectAltName.
    const attributes = try expectElem(bytes, spki.end, 0xa0);
    const found = try findSans(gpa, bytes, attributes);
    errdefer {
        gpa.free(found.dns);
        gpa.free(found.ip);
    }

    // signatureAlgorithm must be the ecdsa-with-SHA2 of the key's curve, or
    // sha256WithRSAEncryption for an RSA key (parameters NULL or absent);
    // signature a BIT STRING.
    const sig_alg = try expectElem(bytes, info.end, 0x30);
    const sig_oid = try expectElem(bytes, sig_alg.start, 0x06);
    if (!std.mem.eql(u8, sig_oid.content(bytes), sigAlgOid(alg))) return error.UnsupportedCsr;
    if (alg == .rs256 and sig_oid.end != sig_alg.end) {
        const params = try expectElem(bytes, sig_oid.end, 0x05);
        if (params.end != params.start or params.end != sig_alg.end) return error.Malformed;
    }
    const sig_bits = try expectElem(bytes, sig_alg.end, 0x03);
    const sig_content = sig_bits.content(bytes);
    if (sig_content.len < 1 or sig_content[0] != 0) return error.Malformed;

    switch (public_key) {
        .es256 => |k| {
            const sig = Es256.Signature.fromDer(sig_content[1..]) catch return error.BadCsrSignature;
            sig.verify(info_full, k) catch return error.BadCsrSignature;
        },
        .es384 => |k| {
            const sig = Es384.Signature.fromDer(sig_content[1..]) catch return error.BadCsrSignature;
            sig.verify(info_full, k) catch return error.BadCsrSignature;
        },
        .es512 => |k| {
            const sig = Es512.Signature.fromDer(sig_content[1..]) catch return error.BadCsrSignature;
            sig.verify(info_full, k) catch return error.BadCsrSignature;
        },
        .rs256 => |*k| k.verifyPkcs1v15(Sha256, info_full, sig_content[1..]) catch return error.BadCsrSignature,
        .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => unreachable, // the ML-DSA branch above returned
    }

    return .{ .gpa = gpa, .sans = found.dns, .ip_sans = found.ip, .key = .{ .classic = public_key } };
}

fn findSans(
    gpa: Allocator,
    bytes: []const u8,
    attributes: Elem,
) (ReadError || error{ OutOfMemory, UnsupportedCsr })!SanLists {
    var attr_at = attributes.start;
    while (attr_at < attributes.end) {
        const attribute = try expectElem(bytes, attr_at, 0x30);
        attr_at = attribute.end;
        const attr_oid = try expectElem(bytes, attribute.start, 0x06);
        if (!std.mem.eql(u8, attr_oid.content(bytes), oid_extension_request)) continue;

        const values = try expectElem(bytes, attr_oid.end, 0x31); // SET
        const extensions = try expectElem(bytes, values.start, 0x30);
        var ext_at = extensions.start;
        while (ext_at < extensions.end) {
            const ext = try expectElem(bytes, ext_at, 0x30);
            ext_at = ext.end;
            const ext_oid = try expectElem(bytes, ext.start, 0x06);
            if (!std.mem.eql(u8, ext_oid.content(bytes), oid_subject_alt_name)) continue;
            var next = try readElem(bytes, ext_oid.end);
            if (next.tag == 0x01) next = try readElem(bytes, next.end); // optional critical BOOLEAN
            if (next.tag != 0x04) return error.Malformed; // extnValue OCTET STRING
            return collectSans(gpa, bytes, next);
        }
    }
    return error.UnsupportedCsr; // no SAN — not a CSR this module produced
}

const SanLists = struct { dns: []const []const u8, ip: []const []const u8 };

fn collectSans(
    gpa: Allocator,
    bytes: []const u8,
    extn_value: Elem,
) (ReadError || error{OutOfMemory})!SanLists {
    const general_names = try expectElem(bytes, extn_value.start, 0x30);
    var dns: std.ArrayList([]const u8) = .empty;
    errdefer dns.deinit(gpa);
    var ip: std.ArrayList([]const u8) = .empty;
    errdefer ip.deinit(gpa);
    var at = general_names.start;
    while (at < general_names.end) {
        const name = try readElem(bytes, at);
        at = name.end;
        switch (name.tag) {
            0x82 => try dns.append(gpa, name.content(bytes)), // dNSName
            0x87 => { // iPAddress
                const octets = name.content(bytes);
                if (octets.len != 4 and octets.len != 16) return error.Malformed;
                try ip.append(gpa, octets);
            },
            else => {},
        }
    }
    const dns_owned = try dns.toOwnedSlice(gpa);
    errdefer gpa.free(dns_owned);
    return .{ .dns = dns_owned, .ip = try ip.toOwnedSlice(gpa) };
}

// ── PEM ─────────────────────────────────────────────────────────────────────

pub const PemDecodeError = error{ OutOfMemory, MissingPemBlock, InvalidPem, LabelTooLong };

const max_pem_label_len = 48;

/// Encode DER as one PEM block (RFC 7468 shape: 64-char base64 lines), by
/// `keycodec.pem.encode` (constant-time base64, written straight into the
/// result: no scratch copy of the text). Caller owns the result. The error set
/// is fixed, so a label `keycodec` refuses (over 64 bytes, a '-' or a line
/// break in it) is reported as `OutOfMemory` too; every caller passes a
/// literal.
pub fn pemEncode(gpa: Allocator, label: []const u8, der_bytes: []const u8) error{OutOfMemory}![]u8 {
    const total = keycodec.pem.encodedLen(label, der_bytes.len);
    if (total == std.math.maxInt(usize)) return error.OutOfMemory;
    const buf = try gpa.alloc(u8, total);
    errdefer gpa.free(buf);
    const out = keycodec.pem.encode(buf, label, der_bytes) catch return error.OutOfMemory;
    std.debug.assert(out.len == buf.len);
    return buf;
}

/// Decode the FIRST `-----BEGIN <label>-----` block in `text` (other labels
/// are skipped) with `keycodec.pem`: a malformed block ahead of it (a BEGIN
/// without its END, an END naming another label) is `InvalidPem`, as is an
/// empty or non-base64 body. Caller owns the returned DER bytes.
pub fn pemDecode(gpa: Allocator, label: []const u8, text: []const u8) PemDecodeError![]u8 {
    if (label.len > max_pem_label_len) return error.LabelTooLong;
    const block = (keycodec.pem.find(text, label) catch return error.InvalidPem) orelse return error.MissingPemBlock;
    const buf = try gpa.alloc(u8, block.decodedLenBound());
    errdefer gpa.free(buf);
    const n = (block.decode(buf) catch return error.InvalidPem).len;
    return gpa.realloc(buf, n) catch |err| switch (err) {
        error.OutOfMemory => buf[0..n], // shrink failing is not fatal
    };
}

/// The longest private-key DER the EC key paths handle (a P-256
/// `EC PRIVATE KEY` is 121 bytes, a P-521 one 223).
const max_secret_der = 1024;

/// Where the first `-----BEGIN <label>-----` block of `text` starts, or null
/// (also when a block before it is malformed). Safe over text that also
/// holds SECRET blocks of other labels (a key file searched for a label it
/// does not have, a key stored before its chain): `keycodec.pem.Iterator`
/// walks the blocks and crosses each body by a scan for its END line's first
/// '-', never a Boyer-Moore-Horspool search over the key's base64
/// (2026-10-18, now keycodec's).
pub fn pemBlockStart(text: []const u8, label: []const u8) ?usize {
    var it: keycodec.pem.Iterator = .init(text);
    while (it.next() catch return null) |b| {
        if (std.mem.eql(u8, b.label, label)) return @intFromPtr(b.label.ptr) - @intFromPtr(text.ptr) - "-----BEGIN ".len;
    }
    return null;
}

/// Number of `-----BEGIN <label>-----` blocks in `text` (`keycodec.pem.Iterator`
/// walk). Text that holds a malformed block counts 0 (fail-closed: the one
/// caller refuses a chain with no certificate).
pub fn pemBlockCount(label: []const u8, text: []const u8) error{LabelTooLong}!usize {
    if (label.len > max_pem_label_len) return error.LabelTooLong;
    var n: usize = 0;
    var it: keycodec.pem.Iterator = .init(text);
    while (it.next() catch return 0) |b| {
        if (std.mem.eql(u8, b.label, label)) n += 1;
    }
    return n;
}

// ── EC private key (RFC 5915) ───────────────────────────────────────────────

pub const KeyPemError = error{ OutOfMemory, MissingPemBlock, InvalidPem, MalformedKey, LabelTooLong };

/// Serialize a key pair (a pointer to an `Es256.KeyPair`, an `Es384.KeyPair`,
/// an `Es512.KeyPair` or a `jws.AnyKeyPair`) as an openssl-compatible `EC PRIVATE KEY` PEM
/// (RFC 5915: version 1, private scalar, curve OID, public point).
/// An `rsa.KeyPair` (or a `jws.AnyKeyPair` holding one) is written as the
/// PKCS#1 `RSA PRIVATE KEY` PEM instead — see `rsaPrivateKeyToPem` — and an
/// `AnyKeyPair` holding an ML-DSA key as `mlDsaPrivateKeyToPem` writes it.
pub fn ecPrivateKeyToPem(gpa: Allocator, key_pair: anytype) error{OutOfMemory}![]u8 {
    const r = privateKeyToPemUnburned(.sec1, gpa, key_pair);
    burn.stack(burn.pem_write_burn);
    return r;
}

/// Serialize a key pair as a PKCS#8 `PRIVATE KEY` PEM (RFC 5958 over RFC
/// 5915, the shape `openssl genpkey` writes: the curve rides in the
/// AlgorithmIdentifier, the inner ECPrivateKey omits the parameters).
pub fn pkcs8PrivateKeyToPem(gpa: Allocator, key_pair: anytype) error{OutOfMemory}![]u8 {
    const r = privateKeyToPemUnburned(.pkcs8, gpa, key_pair);
    burn.stack(burn.pem_write_burn);
    return r;
}

const KeyForm = enum { sec1, pkcs8 };

noinline fn privateKeyToPemUnburned(comptime form: KeyForm, gpa: Allocator, key_pair: anytype) error{OutOfMemory}![]u8 {
    if (comptime @TypeOf(key_pair.*) == jws.AnyKeyPair) {
        return switch (key_pair.*) {
            inline .es256, .es384, .es512 => |*kp| privateKeyToPemTyped(form, gpa, kp),
            .rs256 => |kp| rsaKeyToPem(form, gpa, kp),
            // ML-DSA has the one form, PKCS#8 with the seed, whatever `form` says.
            inline .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => |*kp| mlDsaSeedToPem(gpa, @TypeOf(kp.*).param_set, &kp.seed),
        };
    } else if (comptime @TypeOf(key_pair.*) == rsa.KeyPair) {
        return rsaKeyToPem(form, gpa, key_pair);
    } else {
        return privateKeyToPemTyped(form, gpa, key_pair);
    }
}

/// An RSA pair as PKCS#1 `RSA PRIVATE KEY` (`.sec1`, what `openssl rsa
/// -traditional` and autocert write) or PKCS#8 `PRIVATE KEY` (`.pkcs8`),
/// through `rsa`'s own encoder. The PEM is assembled in a wiped stack buffer
/// and only the returned allocation keeps a copy. `rsa`'s base64 is the
/// same constant-time `b64ct` keycodec uses for the EC paths (since 2026-10-17).
fn rsaKeyToPem(comptime form: KeyForm, gpa: Allocator, key_pair: *const rsa.KeyPair) error{OutOfMemory}![]u8 {
    var buf: [rsa.max_private_pem_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    const pem = key_pair.secret_key.toPem(switch (form) {
        .sec1 => .pkcs1,
        .pkcs8 => .pkcs8,
    }, &buf) catch unreachable; // max_private_pem_len fits any key rsa accepts
    return gpa.dupe(u8, pem);
}

/// Serialize an RSA key pair as a PKCS#1 `RSA PRIVATE KEY` PEM (RFC 8017
/// A.1.2 — `openssl rsa -traditional`, what autocert writes). `ecPrivateKeyToPem`
/// and `pkcs8PrivateKeyToPem` of a `jws.AnyKeyPair` holding an RSA pair write
/// the same PKCS#1 / the PKCS#8 form, so `Client` needs no case of its own.
/// Caller owns (and should wipe) the returned text.
pub fn rsaPrivateKeyToPem(gpa: Allocator, key_pair: *const rsa.KeyPair) error{OutOfMemory}![]u8 {
    const r = privateKeyToPemUnburned(.sec1, gpa, key_pair);
    burn.stack(burn.pem_write_burn);
    return r;
}

/// Load an RSA key pair from a PEM holding a PKCS#1 `RSA PRIVATE KEY` or a
/// PKCS#8 `PRIVATE KEY` with rsaEncryption (the first such block; other blocks
/// before it are skipped). The public half is derived from the secret key.
/// The key must be `jws.rsa_min_bits` .. `jws.rsa_max_bits` bits, else
/// `MalformedKey`; multi-prime keys and keys `rsa.SecretKey.fromPem` finds
/// inconsistent (`openssl rsa -check` fails) are `MalformedKey` too. The pair
/// goes into `out` (zeroed on error). `rsa`'s PEM decoder is std's base64
/// (not constant-time) into a stack block that `rsa` burns afterwards.
/// Runs on the calling thread and needs about 513 KiB of its stack (ReleaseFast,
/// x86_64; see `rsa`).
pub fn rsaPrivateKeyFromPem(out: *rsa.KeyPair, text: []const u8) KeyPemError!void {
    const r = rsaKeyFromPemUnburned(out, text);
    burn.stack(burn.key_burn);
    return r;
}

noinline fn rsaKeyFromPemUnburned(out: *rsa.KeyPair, text: []const u8) KeyPemError!void {
    errdefer std.crypto.secureZero(u8, std.mem.asBytes(out));
    // The first `RSA PRIVATE KEY` or `PRIVATE KEY` block, decoded in constant
    // time into a wiped stack buffer (`keycodec`; until 2026-11-06 `rsa`'s
    // std-base64 PEM reader).
    var it: keycodec.pem.Iterator = .init(text);
    const block, const pkcs1 = while (it.next() catch return error.InvalidPem) |b| {
        if (std.mem.eql(u8, b.label, "RSA PRIVATE KEY")) break .{ b, true };
        if (std.mem.eql(u8, b.label, "PRIVATE KEY")) break .{ b, false };
    } else return error.MissingPemBlock;
    if (block.isEncrypted()) return error.InvalidPem;
    var der_buf: [rsa.max_pkcs8_der_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &der_buf);
    const der = block.decode(&der_buf) catch |err| return switch (err) {
        error.InvalidPem => error.InvalidPem,
        error.NoSpaceLeft => error.MalformedKey, // longer than any key `rsa` takes
    };
    const k = (if (pkcs1) keycodec.parsePkcs1(der) else keycodec.parsePkcs8(der)) catch return error.MalformedKey;
    if (k.algorithm != .rsa) return error.MalformedKey;
    out.secret_key.fromDer(k.secret) catch return error.MalformedKey;
    out.public_key = out.secret_key.publicKey();
    const bits = out.public_key.bits();
    if (bits < jws.rsa_min_bits or bits > jws.rsa_max_bits) return error.MalformedKey;
}

fn privateKeyToPemTyped(comptime form: KeyForm, gpa: Allocator, key_pair: anytype) error{OutOfMemory}![]u8 {
    const alg = comptime jws.algOf(@TypeOf(key_pair.*));
    var sk = key_pair.secret_key.toBytes();
    defer std.crypto.secureZero(u8, &sk);
    const pub_sec1 = key_pair.public_key.toUncompressedSec1();
    // SEC1 with `[0]` curve and `[1]` public point (`openssl ec`); PKCS#8 v1
    // with the curve in the AlgorithmIdentifier and the inner ECPrivateKey
    // without `[0]` (`openssl genpkey`). keycodec builds the DER in a wiped
    // stack buffer and armours it in constant time; the text exists only in
    // `buf`, wiped, and in the returned allocation.
    const k: keycodec.PrivateKey = .{
        .algorithm = keycodecAlg(alg),
        .encoding = switch (form) {
            .sec1 => .sec1,
            .pkcs8 => .pkcs8,
        },
        .secret = &sk,
        .public = &pub_sec1,
    };
    var buf: [keycodec.pem.encodedLen("EC PRIVATE KEY", max_secret_der)]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    const pem = keycodec.writePrivateKeyPem(&buf, k) catch unreachable; // a valid pair of a known curve, sized above
    return gpa.dupe(u8, pem);
}

fn keycodecAlg(alg: Alg) keycodec.Algorithm {
    return switch (alg) {
        .es256 => .ec_p256,
        .es384 => .ec_p384,
        .es512 => .ec_p521,
        .rs256, .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => unreachable, // EC callers only
    };
}

/// Load a key pair from an `EC PRIVATE KEY` PEM (RFC 5915 — the format
/// `ecPrivateKeyToPem` and `openssl ecparam -genkey` write). `out` is a
/// pointer to an `Es256.KeyPair`, an `Es384.KeyPair`, an `Es512.KeyPair` (the
/// PEM's curve must be that one, else `MalformedKey`) or a `jws.AnyKeyPair` (the PEM's curve
/// picks the variant; the `[0]` parameters are then required). The pair goes
/// into `out` (zeroed on error), never through a return value: a returned
/// pair would sit in the caller's error-union temporary. `gpa` is no longer
/// used (since 2026-10-13 the DER is decoded into a wiped stack buffer, in
/// constant time; a `realloc`ed heap copy could not be wiped) and stays for
/// the signature.
pub fn ecPrivateKeyFromPem(out: anytype, gpa: Allocator, text: []const u8) KeyPemError!void {
    _ = gpa;
    return keyFromPem("EC PRIVATE KEY", .sec1, out, text);
}

/// `ecPrivateKeyFromPem` for a PKCS#8 `PRIVATE KEY` PEM (RFC 5958, what
/// `openssl genpkey` writes and `openssl pkcs8` converts to): an EC key on
/// P-256, P-384 or P-521, the curve taken from the AlgorithmIdentifier.
pub fn pkcs8PrivateKeyFromPem(out: anytype, gpa: Allocator, text: []const u8) KeyPemError!void {
    _ = gpa;
    return keyFromPem("PRIVATE KEY", .pkcs8, out, text);
}

/// Load any key an `AnyKeyPair` can own: `EC PRIVATE KEY` first, else
/// `PRIVATE KEY` holding an EC or an ML-DSA key (the seed or the `both` form,
/// `mlDsaPrivateKeyFromPem`; its public key is derived on a thread of its own,
/// `jws.anyFromMlDsa`). An `AnyKeyPair` holds an RSA pair by pointer
/// (`jws.AnyKeyPair.rs256`) and has no storage to load one into, so an RSA PEM
/// is refused (an error, never a key: `InvalidPem` or `MalformedKey` for
/// PKCS#8, `MissingPemBlock` for PKCS#1); load it with `rsaPrivateKeyFromPem`
/// into a pair of your own and point an `AnyKeyPair` at that.
pub fn privateKeyFromPem(out: *jws.AnyKeyPair, gpa: Allocator, text: []const u8) (KeyPemError || jws.ThreadError)!void {
    ecPrivateKeyFromPem(out, gpa, text) catch |ec_err| switch (ec_err) {
        // `InvalidPem` too: the search for an `EC PRIVATE KEY` block walks
        // past a PKCS#8 key into whatever follows it, so a broken block AFTER
        // the key (a BEGIN line without its END) must not hide the key
        // (delta audit E F1, 2026-11-06). Without a PKCS#8 block either,
        // the EC step's own error stands.
        error.MissingPemBlock, error.InvalidPem => return pkcs8PrivateKeyFromPem(out, gpa, text) catch |err| switch (err) {
            error.MissingPemBlock => ec_err,
            // `InvalidPem` too: the `both` form is longer than the EC reader's buffer.
            error.MalformedKey, error.InvalidPem => {
                var ml: MlDsaKeyPair = undefined;
                defer std.crypto.secureZero(u8, std.mem.asBytes(&ml));
                mlDsaPrivateKeyFromPem(&ml, text) catch |ml_err| return switch (ml_err) {
                    error.OutOfMemory, error.ThreadUnavailable => |e| e,
                    else => err, // not an ML-DSA key: the EC reader's error stands
                };
                return jws.anyFromMlDsa(out, &ml);
            },
            else => err,
        },
        else => return ec_err,
    };
}

fn keyFromPem(comptime label: []const u8, comptime form: KeyForm, out: anytype, text: []const u8) KeyPemError!void {
    if (comptime @TypeOf(out.*) == rsa.KeyPair) @compileError("use rsaPrivateKeyFromPem for an RSA key");
    // The first block of `label` (others skipped), decoded in constant time
    // (`keycodec.pem`) into a wiped stack buffer.
    const block = (keycodec.pem.find(text, label) catch return error.InvalidPem) orelse return error.MissingPemBlock;
    if (block.isEncrypted()) return error.InvalidPem;
    var der_buf: [max_secret_der]u8 = undefined;
    defer std.crypto.secureZero(u8, &der_buf);
    const der_bytes = block.decode(&der_buf) catch return error.InvalidPem;
    return keyFromDerBurned(form, out, der_bytes);
}

fn keyFromDerBurned(comptime form: KeyForm, out: anytype, bytes: []const u8) error{MalformedKey}!void {
    const r = keyFromDer(form, out, bytes);
    burn.stack(burn.key_burn);
    return r;
}

/// Where a decoded key of curve `E` goes: `out` itself when it is that
/// curve's pair, the matching variant of an `AnyKeyPair`, else null.
fn pairDest(comptime E: type, out: anytype) ?*E.KeyPair {
    const Out = @TypeOf(out.*);
    if (Out == E.KeyPair) return out;
    if (Out == jws.AnyKeyPair) {
        if (E == Es256) {
            out.* = .{ .es256 = undefined };
            return &out.es256;
        }
        if (E == Es384) {
            out.* = .{ .es384 = undefined };
            return &out.es384;
        }
        out.* = .{ .es512 = undefined };
        return &out.es512;
    }
    return null;
}

noinline fn keyFromDer(comptime form: KeyForm, out: anytype, bytes: []const u8) error{MalformedKey}!void {
    errdefer std.crypto.secureZero(u8, std.mem.asBytes(out));
    // keycodec: strict DER, version, curve (named in the AlgorithmIdentifier
    // or `[0]`, the two agreeing), scalar in [1, n).
    // A typed `out` names the curve, so a bare SEC1 key without `[0]` loads
    // into it; an `AnyKeyPair` needs the `[0]`.
    const typed: ?keycodec.Algorithm = if (@TypeOf(out.*) == jws.AnyKeyPair) null else keycodecAlg(jws.algOf(@TypeOf(out.*)));
    const k = (switch (form) {
        .sec1 => keycodec.parseSec1(bytes, typed),
        .pkcs8 => keycodec.parsePkcs8(bytes),
    }) catch return error.MalformedKey;
    const alg: Alg = switch (k.algorithm) {
        .ec_p256 => .es256,
        .ec_p384 => .es384,
        .ec_p521 => .es512,
        else => return error.MalformedKey,
    };
    // A typed `out` fixes the curve; an `AnyKeyPair` takes it from the key.
    if (@TypeOf(out.*) != jws.AnyKeyPair and jws.algOf(@TypeOf(out.*)) != alg) return error.MalformedKey;
    switch (alg) {
        .es256 => try fillPair(Es256, out, k.secret),
        .es384 => try fillPair(Es384, out, k.secret),
        .es512 => try fillPair(Es512, out, k.secret),
        .rs256, .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => unreachable,
    }
}

fn fillPair(comptime E: type, out: anytype, raw: []const u8) error{MalformedKey}!void {
    const dst = pairDest(E, out) orelse return error.MalformedKey;
    var sk: E.SecretKey = .{ .bytes = @splat(0) };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&sk));
    @memcpy(sk.bytes[sk.bytes.len - raw.len ..], raw); // RFC 5915 fixes the length; tolerate short
    E.KeyPair.fromSecretKeyInto(dst, &sk) catch return error.MalformedKey;
}

// ── certificate readers (the `x509` module) ────────────────────────────────

pub const CertError = error{ OutOfMemory, MissingPemBlock, InvalidPem, MalformedCertificate, LabelTooLong };

/// `notAfter` (epoch seconds, UTC) of the FIRST certificate in a PEM chain,
/// read by the `x509` module's bounded walk (an independent parser from the
/// encoder here; CA-supplied DER errors instead of tripping safety checks).
pub fn certNotAfter(gpa: Allocator, cert_pem: []const u8) CertError!u64 {
    const der_bytes = try pemDecode(gpa, "CERTIFICATE", cert_pem);
    defer gpa.free(der_bytes);
    const validity = pkix.chain.certValidity(der_bytes) catch return error.MalformedCertificate;
    return validity.not_after;
}

// ── ARI CertID (RFC 9773 §4.1) ──────────────────────────────────────────────

pub const AriCertIdError = error{ OutOfMemory, MalformedCertificate, NoAuthorityKeyIdentifier };

/// The ARI CertID of a certificate (RFC 9773 §4.1):
/// `base64url(AKI keyIdentifier) "." base64url(serial)`, no padding, where
/// the serial is the content octets of the DER INTEGER (tag and length
/// stripped, a leading 0x00 kept). The certificate needs an
/// authorityKeyIdentifier extension with a keyIdentifier, as every publicly
/// trusted one has. Caller owns the result.
pub fn ariCertId(gpa: Allocator, cert_der: []const u8) AriCertIdError![]u8 {
    const serial = (pkix.chain.certSerialAndIssuer(cert_der) catch return error.MalformedCertificate).serial;
    if (serial.len == 0) return error.MalformedCertificate;
    const key_id = (pkix.chain.certAuthorityKeyId(cert_der) catch return error.MalformedCertificate) orelse
        return error.NoAuthorityKeyIdentifier;
    const out = try gpa.alloc(u8, jws.base64UrlLen(key_id.len) + 1 + jws.base64UrlLen(serial.len));
    // `out` is sized for both encodings above.
    const n = (jws.base64UrlEncode(out, key_id) catch unreachable).len;
    out[n] = '.';
    _ = jws.base64UrlEncode(out[n + 1 ..], serial) catch unreachable;
    return out;
}

/// `ariCertId` of the first certificate in a PEM chain.
pub fn ariCertIdFromPem(gpa: Allocator, cert_pem: []const u8) (AriCertIdError || PemDecodeError)![]u8 {
    const der_bytes = try pemDecode(gpa, "CERTIFICATE", cert_pem);
    defer gpa.free(der_bytes);
    return ariCertId(gpa, der_bytes);
}

/// The first commonName (2.5.4.3) value in a certificate's issuer Name, or
/// null (no CN, or the DER does not walk). Used by `Client` to pick an
/// alternate chain by its topmost issuer.
pub fn issuerCommonName(cert_der: []const u8) ?[]const u8 {
    const issuer = (pkix.chain.certSerialAndIssuer(cert_der) catch return null).issuer;
    return pkix.names.nameAttribute(issuer, &pkix.names.oid_common_name) catch null;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// A fixed, non-secret test key pair per seed byte, in static storage (one
/// derivation per seed), so tests pass it by pointer like production code.
fn testKeyPair(comptime seed_byte: u8) *const Es256.KeyPair {
    const S = struct {
        var kp: Es256.KeyPair = undefined;
        var ready = false;
    };
    if (!S.ready) {
        const seed: [Es256.KeyPair.seed_length]u8 = @splat(seed_byte);
        Es256.KeyPair.generateDeterministicInto(&S.kp, &seed) catch unreachable;
        S.ready = true;
    }
    return &S.kp;
}

test "DER: header length forms (short, 0x81, 0x82)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const d: Der = .{ .a = arena.allocator() };

    const short = try d.tlv(0x04, "abc");
    try testing.expectEqualSlices(u8, "\x04\x03abc", short);

    const mid = try d.tlv(0x04, strRepeat("x", 200));
    try testing.expectEqualSlices(u8, "\x04\x81\xc8", mid[0..3]);
    try testing.expectEqual(@as(usize, 203), mid.len);

    const long = try d.tlv(0x04, strRepeat("y", 300));
    try testing.expectEqualSlices(u8, "\x04\x82\x01\x2c", long[0..4]);
    try testing.expectEqual(@as(usize, 304), long.len);

    // Golden: SEQUENCE { INTEGER 0, OCTET STRING "hi" }.
    const seq = try d.seq(&.{ try d.tlv(0x02, "\x00"), try d.tlv(0x04, "hi") });
    try testing.expectEqualSlices(u8, "\x30\x07\x02\x01\x00\x04\x02hi", seq);

    // readElem round-trips the encodings and rejects truncation.
    const e = try readElem(long, 0);
    try testing.expectEqual(@as(usize, 4), e.start);
    try testing.expectEqual(@as(usize, 304), e.end);
    try testing.expectError(error.Malformed, readElem(long[0 .. long.len - 1], 0));
    try testing.expectError(error.Malformed, readElem("\x30", 0));
    try testing.expectError(error.Malformed, readElem("\x30\x85\x01\x01\x01\x01\x01", 0)); // 5-byte length
}

test "CSR: build, parse back, SANs + signature verify" {
    const kp = testKeyPair(42);
    const domains = [_][]const u8{ "example.com", "www.example.com" };
    const der_bytes = try csrDer(testing.allocator, kp, &domains);
    defer testing.allocator.free(der_bytes);

    var parsed = try parseCsr(testing.allocator, der_bytes);
    defer parsed.deinit();
    try testing.expectEqual(@as(usize, 2), parsed.sans.len);
    try testing.expectEqualStrings("example.com", parsed.sans[0]);
    try testing.expectEqualStrings("www.example.com", parsed.sans[1]);
    try testing.expectEqualSlices(
        u8,
        &kp.public_key.toUncompressedSec1(),
        &parsed.public_key.toUncompressedSec1(),
    );

    // Deterministic signing → identical CSR bytes on rebuild.
    const again = try csrDer(testing.allocator, kp, &domains);
    defer testing.allocator.free(again);
    try testing.expectEqualSlices(u8, der_bytes, again);
}

test "CSR: any tampered byte breaks the signature (or the structure)" {
    const kp = testKeyPair(43);
    const der_bytes = try csrDer(testing.allocator, kp, &.{"tamper.example"});
    defer testing.allocator.free(der_bytes);

    // Flip one byte inside the SAN name (deep in certificationRequestInfo).
    const at = std.mem.find(u8, der_bytes, "tamper").?;
    const mutated = try testing.allocator.dupe(u8, der_bytes);
    defer testing.allocator.free(mutated);
    mutated[at] ^= 0x01;
    try testing.expectError(error.BadCsrSignature, parseCsr(testing.allocator, mutated));

    // Truncation errors out (never panics).
    var l: usize = 0;
    while (l < der_bytes.len) : (l += 7) {
        try testing.expect(if (parseCsr(testing.allocator, der_bytes[0..l])) |_| false else |_| true);
    }
}

test "CSR: domain validation" {
    const kp = testKeyPair(44);
    const cases = [_][]const u8{
        "",                  ".",               "example..com", "-bad.example",   "bad-.example",
        "exa mple.com",
        "chybí.diakritika",
        strRepeat("x", 254),
        // A wildcard is only the whole leftmost label (RFC 8555 §7.1.3).
        "*",               "*.",           "**.example.com", "*example.com",
        "a.*.example.com",   "*.*.example.com",
    };
    for (cases) |bad| {
        try testing.expectError(error.InvalidDomain, csrDer(testing.allocator, kp, &.{bad}));
        try testing.expect(!isValidDomain(bad));
        try testing.expect(!isValidWildcardDomain(bad));
    }
    try testing.expectError(error.InvalidDomain, csrDer(testing.allocator, kp, &.{}));
    try testing.expect(isValidDomain("a.example"));
    try testing.expect(isValidDomain("xn--hkyrky-ptac70bc.example"));
    try testing.expect(isValidDomain("127.0.0.1")); // IP-shaped names pass the LDH check (mock/test use)

    // A wildcard is a valid dNSName for the CSR (since 2026-09-30, with
    // DNS-01); it is still not a plain LDH name.
    try testing.expect(isValidWildcardDomain("*.example.com"));
    try testing.expect(!isValidDomain("*.example.com"));
    const der = try csrDer(testing.allocator, kp, &.{ "*.example.com", "example.com" });
    defer testing.allocator.free(der);
    var parsed = try parseCsr(testing.allocator, der);
    defer parsed.deinit();
    try testing.expectEqual(@as(usize, 2), parsed.sans.len);
    try testing.expectEqualStrings("*.example.com", parsed.sans[0]);
}

/// Navigate a self-signed cert and verify its ECDSA signature over the exact
/// TBSCertificate bytes with the embedded public key (test oracle, reusing
/// the file's bounds-checked DER reader).
fn verifySelfSigned(bytes: []const u8) !void {
    const cert = try expectElem(bytes, 0, 0x30);
    const tbs = try expectElem(bytes, cert.start, 0x30);
    const tbs_full = bytes[tbs.hdr..tbs.end];

    const version = try expectElem(bytes, tbs.start, 0xa0);
    const serial = try expectElem(bytes, version.end, 0x02);
    const sig_alg_in = try expectElem(bytes, serial.end, 0x30);
    const issuer = try expectElem(bytes, sig_alg_in.end, 0x30);
    const validity = try expectElem(bytes, issuer.end, 0x30);
    const subject = try expectElem(bytes, validity.end, 0x30);
    const spki = try expectElem(bytes, subject.end, 0x30);
    const spki_alg = try expectElem(bytes, spki.start, 0x30);
    const key_bits = try expectElem(bytes, spki_alg.end, 0x03);
    const key_content = key_bits.content(bytes);
    if (key_content.len != 66 or key_content[0] != 0) return error.Malformed;
    const public_key = try Es256.PublicKey.fromSec1(key_content[1..]);

    const sig_alg = try expectElem(bytes, tbs.end, 0x30);
    const sig_bits = try expectElem(bytes, sig_alg.end, 0x03);
    const sig_content = sig_bits.content(bytes);
    const sig = try Es256.Signature.fromDer(sig_content[1..]);
    try sig.verify(tbs_full, public_key);
}

test "TLS-ALPN-01 cert: RFC 8737 extension encoding + SAN + self-signature" {
    const kp = testKeyPair(70);
    // Oracle acmeIdentifier (cross-referenced in jws.zig's acmeIdentifier test).
    const acme_id = [_]u8{
        0x54, 0x88, 0x65, 0x39, 0xb5, 0x35, 0xe1, 0x2b, 0x33, 0xb8, 0x68, 0x89, 0x8d, 0x81, 0x24, 0x48,
        0x25, 0xb3, 0x6b, 0xdf, 0x97, 0xf9, 0x41, 0x54, 0xbb, 0x31, 0xa1, 0xd5, 0x0b, 0x22, 0x61, 0xc5,
    };
    const der_bytes = try tlsAlpnCertDer(
        testing.allocator,
        kp,
        "example.org",
        acme_id,
        "\x01",
        tls_alpn_not_before,
        tls_alpn_not_after,
    );
    defer testing.allocator.free(der_bytes);

    // RFC 8737 §3, byte-exact: SEQUENCE { OID 1.3.6.1.5.5.7.1.31, critical
    // TRUE, extnValue OCTET STRING( OCTET STRING(32-byte identifier) ) }.
    const acme_ext =
        "\x30\x31" ++ // SEQUENCE, len 0x31 = 49
        "\x06\x08\x2b\x06\x01\x05\x05\x07\x01\x1f" ++ // OID id-pe-acmeIdentifier
        "\x01\x01\xff" ++ // critical BOOLEAN TRUE
        "\x04\x22\x04\x20" ++ // OCTET STRING(len 34) { OCTET STRING(len 32) ... }
        acme_id;
    try testing.expect(std.mem.find(u8, der_bytes, acme_ext) != null);

    // subjectAltName dNSName = the domain ([2] IMPLICIT IA5String).
    try testing.expect(std.mem.find(u8, der_bytes, "\x82\x0b" ++ "example.org") != null);
    // The SAN extension is marked critical (empty subject).
    try testing.expect(std.mem.find(u8, der_bytes, "\x06\x03\x55\x1d\x11\x01\x01\xff") != null);

    // Self-signed: the signature verifies over the TBSCertificate.
    try verifySelfSigned(der_bytes);

    // Deterministic: identical inputs rebuild byte-for-byte.
    const again = try tlsAlpnCertDer(
        testing.allocator,
        kp,
        "example.org",
        acme_id,
        "\x01",
        tls_alpn_not_before,
        tls_alpn_not_after,
    );
    defer testing.allocator.free(again);
    try testing.expectEqualSlices(u8, der_bytes, again);

    // Wildcards / bad domains are rejected (dNSName must be a real host).
    try testing.expectError(error.InvalidDomain, tlsAlpnCertDer(
        testing.allocator,
        kp,
        "*.example.org",
        acme_id,
        "\x01",
        tls_alpn_not_before,
        tls_alpn_not_after,
    ));
}

test "TLS-ALPN-01 cert: tlsAlpnCert convenience generates a usable key + cert" {
    var prng = std.Random.DefaultPrng.init(0x8737);
    const acme_id: [32]u8 = @splat(0xAB);
    var cert = try tlsAlpnCert(testing.allocator, "example.com", acme_id, prng.random());
    defer cert.deinit(testing.allocator);

    // The certificate self-verifies and carries the identifier + SAN.
    try verifySelfSigned(cert.cert_der);
    try testing.expect(std.mem.find(u8, cert.cert_der, "\x04\x22\x04\x20" ++ &acme_id) != null);
    try testing.expect(std.mem.find(u8, cert.cert_der, "\x82\x0b" ++ "example.com") != null);

    // The emitted key PEM parses back and matches the cert's SPKI point.
    var kp: Es256.KeyPair = undefined;
    try ecPrivateKeyFromPem(&kp, testing.allocator, cert.key_pem);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    const point = kp.public_key.toUncompressedSec1();
    try testing.expect(std.mem.find(u8, cert.cert_der, &point) != null);
}

// openssl-built fixture for the `id-pe-acmeIdentifier` extension (RFC 8737
// §3): the double-wrap encoding above (extnValue OCTET STRING wrapping the
// DER of `Authorization ::= OCTET STRING (SIZE (32))`) is this module's own
// construction, so it needed a real, independent oracle. openssl has no
// built-in name for this OID, but its generic-extension syntax (`DER:<hex>`)
// accepts caller-supplied extnValue content, builds a real self-signed
// certificate around it, and `openssl x509 -text` / `openssl asn1parse`
// re-parse that certificate back into the SEQUENCE/OID/BOOLEAN/OCTET STRING
// shown below — a genuine build-and-reparse round trip, not a self-check.
// Reproduced with (P-256 key in `key.pem`, hash = the same 32-byte
// `acme_id` used by the test above and by jws.zig's `acmeIdentifier` test):
//
//   openssl req -x509 -new -key key.pem -subj "/" -days 3650 -sha256 \
//     -out cert.pem \
//     -addext "subjectAltName=critical,DNS:example.org" \
//     -addext "1.3.6.1.5.5.7.1.31=critical,DER:0420548865...61c5"
//
//   $ openssl x509 -in cert.pem -noout -text
//     1.3.6.1.5.5.7.1.31: critical
//         . T.e9.5.+3.h...$H%.k...AT.1..."a.
//   $ openssl asn1parse -in cert.der -inform DER | grep -A2 1.3.6.1.5.5.7.1.31
//     288:d=4  hl=2 l=  49 cons: SEQUENCE
//     290:d=5  hl=2 l=   8 prim: OBJECT   :1.3.6.1.5.5.7.1.31
//     300:d=5  hl=2 l=   1 prim: BOOLEAN  :255
//     303:d=5  hl=2 l=  34 prim: OCTET STRING [HEX DUMP]:0420548865...61c5
//
// (openssl also default-adds subjectKeyIdentifier/authorityKeyIdentifier/
// basicConstraints, harmless noise around the extension under test.)
const test_tls_alpn_openssl_cert_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBpTCCAUugAwIBAgIULccuKbyy5iea5LEYnXfYRWUz124wCgYIKoZIzj0EAwIw
    \\ADAeFw0yNjA4MDExNDI2NTJaFw0zNjA3MjkxNDI2NTJaMAAwWTATBgcqhkjOPQIB
    \\BggqhkjOPQMBBwNCAAROuQlU2wcguLnwZh1LmNttftSuMXTH3TNzFOTo6mOle2Nz
    \\LdA9225cMBJe/GrszwZyyRcO7sUX8OOeVr7Zot6Wo4GiMIGfMB0GA1UdDgQWBBS2
    \\Z7RCabPsFuzW/TJZyzg/bloYFTAfBgNVHSMEGDAWgBS2Z7RCabPsFuzW/TJZyzg/
    \\bloYFTAPBgNVHRMBAf8EBTADAQH/MBkGA1UdEQEB/wQPMA2CC2V4YW1wbGUub3Jn
    \\MDEGCCsGAQUFBwEfAQH/BCIEIFSIZTm1NeErM7hoiY2BJEgls2vfl/lBVLsxodUL
    \\ImHFMAoGCCqGSM49BAMCA0gAMEUCIQCorf12038TiYhtWhmaAEdFxHzI3/lcCe+Z
    \\4lzoneFx9wIgeyMQEPrYYNsD9cC2RPbAEa45gZU0GNuAOQUwXs07lF8=
    \\-----END CERTIFICATE-----
    \\
;

test "TLS-ALPN-01 extension: openssl builds + re-parses the same bytes we do" {
    const acme_id = [_]u8{
        0x54, 0x88, 0x65, 0x39, 0xb5, 0x35, 0xe1, 0x2b, 0x33, 0xb8, 0x68, 0x89, 0x8d, 0x81, 0x24, 0x48,
        0x25, 0xb3, 0x6b, 0xdf, 0x97, 0xf9, 0x41, 0x54, 0xbb, 0x31, 0xa1, 0xd5, 0x0b, 0x22, 0x61, 0xc5,
    };
    // Byte-exact, frozen from the `openssl asn1parse` dump above: SEQUENCE {
    // OID id-pe-acmeIdentifier, critical TRUE, extnValue OCTET STRING(34) {
    // OCTET STRING(32) acme_id } } — the real oracle's answer, not derived
    // from this module's own encoder.
    const acme_ext_oracle =
        "\x30\x31" ++
        "\x06\x08\x2b\x06\x01\x05\x05\x07\x01\x1f" ++
        "\x01\x01\xff" ++
        "\x04\x22\x04\x20" ++
        acme_id;
    try testing.expectEqual(@as(usize, 51), acme_ext_oracle.len); // count canary

    const oracle_der = try pemDecode(testing.allocator, "CERTIFICATE", test_tls_alpn_openssl_cert_pem);
    defer testing.allocator.free(oracle_der);
    try testing.expect(std.mem.find(u8, oracle_der, acme_ext_oracle) != null);
    // The oracle certificate is itself a well-formed, self-signed P-256 cert
    // (extra confidence the fixture is real, not truncated/garbled).
    try verifySelfSigned(oracle_der);

    // Our own encoder, fed the identical acme_id, produces the identical
    // extension bytes — the cross-check the governing rule requires: an
    // external answer, compared byte-for-byte against our own output.
    const kp = testKeyPair(70);
    const ours_der = try tlsAlpnCertDer(
        testing.allocator,
        kp,
        "example.org",
        acme_id,
        "\x01",
        tls_alpn_not_before,
        tls_alpn_not_after,
    );
    defer testing.allocator.free(ours_der);
    try testing.expect(std.mem.find(u8, ours_der, acme_ext_oracle) != null);
}

test "PEM: encode/decode round-trip, wrapping, labels, garbage" {
    const payload = "\x01\x02\x03" ++ (strRepeat("D", 100)); // forces a 2-line body
    const pem = try pemEncode(testing.allocator, "CERTIFICATE", payload);
    defer testing.allocator.free(pem);
    try testing.expect(std.mem.startsWith(u8, pem, "-----BEGIN CERTIFICATE-----\n"));
    try testing.expect(std.mem.endsWith(u8, pem, "-----END CERTIFICATE-----\n"));
    // 64-char body lines.
    var lines = std.mem.splitScalar(u8, pem, '\n');
    _ = lines.next(); // BEGIN
    try testing.expectEqual(@as(usize, 64), lines.next().?.len);

    const back = try pemDecode(testing.allocator, "CERTIFICATE", pem);
    defer testing.allocator.free(back);
    try testing.expectEqualSlices(u8, payload, back);

    // Surrounding garbage + a preceding block with another label.
    const noisy = try std.mem.concat(testing.allocator, u8, &.{
        "leading junk\n-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n",
        pem,
        "trailing junk",
    });
    defer testing.allocator.free(noisy);
    const picked = try pemDecode(testing.allocator, "CERTIFICATE", noisy);
    defer testing.allocator.free(picked);
    try testing.expectEqualSlices(u8, payload, picked);
    try testing.expectEqual(@as(usize, 1), try pemBlockCount("CERTIFICATE", noisy));
    try testing.expectEqual(@as(usize, 1), try pemBlockCount("EC PRIVATE KEY", noisy));

    // The length guard used to be an `std.debug.assert`, which compiles out of
    // ReleaseFast/ReleaseSmall — the over-long label then reached the
    // `bufPrint(...) catch unreachable` below it.
    const too_long = strRepeat("A", max_pem_label_len + 1);
    try testing.expectError(error.LabelTooLong, pemBlockCount(too_long, noisy));

    try testing.expectError(error.MissingPemBlock, pemDecode(testing.allocator, "CERTIFICATE REQUEST", noisy));
    try testing.expectError(error.InvalidPem, pemDecode(
        testing.allocator,
        "CERTIFICATE",
        "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
    ));
    try testing.expectError(error.InvalidPem, pemDecode(
        testing.allocator,
        "CERTIFICATE",
        "-----BEGIN CERTIFICATE-----\nAAAA", // END marker missing
    ));
}

test "EC private key PEM: round-trip ours, parse openssl's" {
    const kp = testKeyPair(45);
    const pem = try ecPrivateKeyToPem(testing.allocator, kp);
    defer testing.allocator.free(pem);
    var back: Es256.KeyPair = undefined;
    try ecPrivateKeyFromPem(&back, testing.allocator, pem);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&back));
    try testing.expectEqualSlices(u8, &kp.secret_key.toBytes(), &back.secret_key.toBytes());
    try testing.expectEqualSlices(
        u8,
        &kp.public_key.toUncompressedSec1(),
        &back.public_key.toUncompressedSec1(),
    );

    // openssl-generated fixture (openssl ecparam -name prime256v1 -genkey).
    const openssl_key =
        \\-----BEGIN EC PRIVATE KEY-----
        \\MHcCAQEEIPmjCX1tDF32kw9U4M23KMOZT1+KMVELotqIPeVfB6s6oAoGCCqGSM49
        \\AwEHoUQDQgAEb+JvbKV4Cc0ewU3MD9T3q0w0ToXqcJraSE4q5yfZg1FgnKx49uo7
        \\oBZrKpL5YPo7lUbIVH6MSrPk9JrltTXSPg==
        \\-----END EC PRIVATE KEY-----
        \\
    ;
    var parsed: Es256.KeyPair = undefined;
    try ecPrivateKeyFromPem(&parsed, testing.allocator, openssl_key);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&parsed));
    // The [1] public-key BIT STRING in the fixture must match the point we
    // re-derive from the private scalar (cross-checks scalar-mult too).
    const der_bytes = try pemDecode(testing.allocator, "EC PRIVATE KEY", openssl_key);
    defer testing.allocator.free(der_bytes);
    const derived = parsed.public_key.toUncompressedSec1();
    try testing.expect(std.mem.find(u8, der_bytes, &derived) != null);

    var scratch: Es256.KeyPair = undefined;
    try testing.expectError(error.MissingPemBlock, ecPrivateKeyFromPem(&scratch, testing.allocator, "no pem here"));
    try testing.expectError(error.MalformedKey, ecPrivateKeyFromPem(
        &scratch,
        testing.allocator,
        "-----BEGIN EC PRIVATE KEY-----\nMAA=\n-----END EC PRIVATE KEY-----\n",
    ));
}

// openssl req -x509 (P-256): notBefore 2025-01-01T00:00:00Z (1735689600),
// notAfter 2030-12-31T23:59:59Z (1924991999). Shared with root.zig's
// needsRenewal tests and the mock CA.
pub const test_cert_not_after: u64 = 1924991999;
pub const test_cert_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBqjCCAU+gAwIBAgIUVrv8ibqbXrZOhdcCjfShaw5SMFIwCgYIKoZIzj0EAwIw
    \\HDEaMBgGA1UEAwwRYWNtZS10ZXN0LWZpeHR1cmUwHhcNMjUwMTAxMDAwMDAwWhcN
    \\MzAxMjMxMjM1OTU5WjAcMRowGAYDVQQDDBFhY21lLXRlc3QtZml4dHVyZTBZMBMG
    \\ByqGSM49AgEGCCqGSM49AwEHA0IABG/ib2yleAnNHsFNzA/U96tMNE6F6nCa2khO
    \\Kucn2YNRYJysePbqO6AWayqS+WD6O5VGyFR+jEqz5PSa5bU10j6jbzBtMB0GA1Ud
    \\DgQWBBTV5giKKPpSYzcftjnA/sM6fEW6HzAfBgNVHSMEGDAWgBTV5giKKPpSYzcf
    \\tjnA/sM6fEW6HzAPBgNVHRMBAf8EBTADAQH/MBoGA1UdEQQTMBGCD2ZpeHR1cmUu
    \\ZXhhbXBsZTAKBggqhkjOPQQDAgNJADBGAiEAtFqnJ4bJ1VdhYQJ5UJwbdUmI1VUs
    \\I1XJd1xSCaaY3DECIQCQe0e6QlftFHSkNxXMHi2WBAfZGp7+XwODJf9Kkhtvrg==
    \\-----END CERTIFICATE-----
    \\
;

/// A second (independent) fixture: plays the issuer in mock chains.
pub const test_root_cert_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBhjCCAS2gAwIBAgIUSP8yPGtPtcduRGbdIMjNtjPY2VkwCgYIKoZIzj0EAwIw
    \\GTEXMBUGA1UEAwwOYWNtZS10ZXN0LXJvb3QwHhcNMjUwMTAxMDAwMDAwWhcNMzUx
    \\MjMxMjM1OTU5WjAZMRcwFQYDVQQDDA5hY21lLXRlc3Qtcm9vdDBZMBMGByqGSM49
    \\AgEGCCqGSM49AwEHA0IABEWWjTC+x0pS8fXJ7/vMkrU8zVigaQrZR8ltTXdoHeza
    \\LkAYE/juoYp/Jc4WiQSyO/KNYntLiUmn8JV1qPri7hujUzBRMB0GA1UdDgQWBBTT
    \\yzuCh1F+kLGkAf1zg1uhwyWw7zAfBgNVHSMEGDAWgBTTyzuCh1F+kLGkAf1zg1uh
    \\wyWw7zAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIEinz8NQpsHF
    \\1MTYFbqBqfarZnf2knqOq3/9XVj6uFz+AiAxut3Jdge1TKRIk+pCET6YJqRIFCgG
    \\T52E7TLdhp3fJA==
    \\-----END CERTIFICATE-----
    \\
;

test "certNotAfter: openssl fixture parses to the known epoch" {
    try testing.expectEqual(
        test_cert_not_after,
        try certNotAfter(testing.allocator, test_cert_pem),
    );

    // First-of-chain semantics: leaf ++ root reports the leaf's notAfter.
    const chain = test_cert_pem ++ test_root_cert_pem;
    try testing.expectEqual(test_cert_not_after, try certNotAfter(testing.allocator, chain));

    try testing.expectError(error.MissingPemBlock, certNotAfter(testing.allocator, "nothing"));
    try testing.expectError(error.MalformedCertificate, certNotAfter(
        testing.allocator,
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    ));
    // Truncated DER inside valid PEM must error, not panic.
    const der_bytes = try pemDecode(testing.allocator, "CERTIFICATE", test_cert_pem);
    defer testing.allocator.free(der_bytes);
    const cut = try pemEncode(testing.allocator, "CERTIFICATE", der_bytes[0 .. der_bytes.len / 2]);
    defer testing.allocator.free(cut);
    try testing.expectError(error.MalformedCertificate, certNotAfter(testing.allocator, cut));
}

// ── fuzz: the CSR DER decoder ──────────────────────────────────────────
//
// ⚠ This harness used to open with `smith.bytes(&buf)` followed by
// `smith.valueRangeAtMost(u16, 0, buf.len)`. `bytes` copies `min(buf.len,
// in.len)` octets and the ranged draw then reads EIGHT more as a little-endian
// u64, returning the range minimum when fewer remain -- so `len` was 0 for
// every input a corpus can carry and `parseCsr` was handed an EMPTY slice while
// the DER sat unread in `buf`. One `slice` draw reads the corpus entry's own
// length header and hands the bytes over intact.

/// The DER shapes `parseCsr` must refuse, in the format the length draw reads.
/// Hand-written because they are structural: a CSR that stops being a
/// SEQUENCE, one with trailing garbage, one whose version is not 0. Everything
/// `parseCsr` ACCEPTS is built by `csrDer` below instead -- there is no
/// captured CSR in this module and a pasted one would freeze a copy of the
/// encoder rather than track it.
const csr_reject_seeds = [_][]const u8{
    seedHex("3000"), // an empty SEQUENCE: nothing inside to read
    seedHex("300602010030008000"), // version 0, empty subject, then a wrong tag
    seedHex("3006020101300000"), // version 1: UnsupportedCsr, not Malformed
    seedHex("31060201003000"), // a SET where the outer SEQUENCE belongs
    seedHex("30"), // a bare tag with no length
    seedHex("308501010101"), // a 5-octet length: refused by readElem
    seedHex("0500"), // ASN.1 NULL: the wrong type entirely
    seedHex("00"), // one octet
};

/// The whole corpus: the refusals above, plus the CSRs this decoder ACCEPTS,
/// which only `csrDer` can produce. Built at run time so the corpus follows the
/// encoder.
///
/// ⭐ The fuzz harness and the corpus guard below both build it from HERE. A
/// guard measuring a different corpus from the one the harness gets is not a
/// guard.
const CsrCorpus = struct {
    one_store: [4 + 1024]u8 = undefined,
    two_store: [4 + 1024]u8 = undefined,
    tampered_store: [4 + 1024]u8 = undefined,
    truncated_store: [4 + 1024]u8 = undefined,
    entries: [csr_reject_seeds.len + 4][]const u8 = undefined,

    fn build(self: *CsrCorpus, gpa: Allocator) ![]const []const u8 {
        @memcpy(self.entries[0..csr_reject_seeds.len], &csr_reject_seeds);

        const one = try csrDer(gpa, testKeyPair(42), &.{"example.com"});
        defer gpa.free(one);
        const two = try csrDer(gpa, testKeyPair(43), &.{ "example.com", "www.example.com" });
        defer gpa.free(two);

        self.entries[csr_reject_seeds.len + 0] = testkit.fuzz.seedInto(&self.one_store, one);
        self.entries[csr_reject_seeds.len + 1] = testkit.fuzz.seedInto(&self.two_store, two);

        // A structurally perfect CSR whose SAN was edited: the one shape that
        // reaches the signature check and fails it. No hand-written literal can
        // stand in for this -- it has to be a real CSR to get that far.
        var tampered: [1024]u8 = undefined;
        @memcpy(tampered[0..one.len], one);
        const at = std.mem.find(u8, tampered[0..one.len], "example").?;
        tampered[at] ^= 0x01;
        self.entries[csr_reject_seeds.len + 2] =
            testkit.fuzz.seedInto(&self.tampered_store, tampered[0..one.len]);

        // Truncated mid-signature: structure walks, then runs off the end.
        self.entries[csr_reject_seeds.len + 3] =
            testkit.fuzz.seedInto(&self.truncated_store, one[0 .. one.len - 9]);

        return &self.entries;
    }
};

test "fuzz: parseCsr never panics on arbitrary bytes" {
    var corpus: CsrCorpus = .{};
    try testing.fuzz({}, fuzzParseCsr, .{ .corpus = try corpus.build(testing.allocator) });
}

fn fuzzParseCsr(_: void, smith: *std.testing.Smith) !void {
    return csrHarness(std.testing.Smith, smith, testing.allocator);
}

const fuzz_driver = testkit.fuzz.driver;
const CsrLabel = enum { raw_rejected, raw_accepted, genuine_parsed, truncated_rejected, trailing_rejected, flipped_rejected };
var csr_reach: [@typeInfo(CsrLabel).@"enum".field_names.len]usize = @splat(0);

fn markCsr(comptime l: CsrLabel) void {
    csr_reach[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

/// Generic over its source (`Smith` under `--fuzz`, `fuzz_driver.Rng` under the
/// driver). The drawn octets are parsed raw (any outcome, no panic, success
/// freed); then they seed a PRNG that names 1..3 domains and has `csrDer` sign
/// a genuine CSR, which must parse back to those names. Every truncation, one
/// trailing octet and any single flipped bit must be REFUSED: the CSR is
/// self-signed over every octet of its body, so an accepted flip is a forgery.
fn csrHarness(comptime S: type, smith: *S, gpa: Allocator) anyerror!void {
    var buf: [1024]u8 = undefined;
    const len: usize = smith.slice(&buf);
    if (parseCsr(gpa, buf[0..len])) |parsed| {
        var p = parsed;
        p.deinit();
        markCsr(.raw_accepted);
    } else |_| markCsr(.raw_rejected);

    var prng = std.Random.DefaultPrng.init(std.hash.Wyhash.hash(0, buf[0..len]));
    const rnd = prng.random();
    var names_store: [3][24]u8 = undefined;
    var names: [3][]const u8 = undefined;
    const n_names = 1 + rnd.uintLessThan(usize, 3);
    for (names[0..n_names], names_store[0..n_names]) |*nm, *st| {
        const label_len = 1 + rnd.uintLessThan(usize, 8);
        for (st[0..label_len]) |*c| c.* = 'a' + rnd.uintLessThan(u8, 26);
        const suffix = ".example.com";
        @memcpy(st[label_len..][0..suffix.len], suffix);
        nm.* = st[0 .. label_len + suffix.len];
    }
    const der = csrDer(gpa, testKeyPair(42), names[0..n_names]) catch return error.CsrDerFailed;
    defer gpa.free(der);
    {
        var parsed = parseCsr(gpa, der) catch return error.GenuineCsrRejected;
        defer parsed.deinit();
        if (parsed.sans.len != n_names) return error.RoundTripMismatch;
        for (parsed.sans, names[0..n_names]) |g, want| {
            if (!std.mem.eql(u8, g, want)) return error.RoundTripMismatch;
        }
    }
    markCsr(.genuine_parsed);

    const cut = rnd.uintLessThan(usize, der.len);
    if (parseCsr(gpa, der[0..cut])) |p| {
        var pp = p;
        pp.deinit();
        return error.TruncatedCsrAccepted;
    } else |_| {}
    markCsr(.truncated_rejected);

    var ext: [1024]u8 = undefined;
    @memcpy(ext[0..der.len], der);
    ext[der.len] = rnd.int(u8);
    if (parseCsr(gpa, ext[0 .. der.len + 1])) |p| {
        var pp = p;
        pp.deinit();
        return error.TrailingOctetAccepted;
    } else |_| {}
    markCsr(.trailing_rejected);

    ext[rnd.uintLessThan(usize, der.len)] ^= @as(u8, 1) << rnd.int(u3);
    if (parseCsr(gpa, ext[0..der.len])) |p| {
        var pp = p;
        pp.deinit();
        return error.ForgedCsrAccepted;
    } else |_| {}
    markCsr(.flipped_rejected);
}

test "fuzz driver: ACME_FUZZ (acme-csr)" {
    try fuzz_driver.run(csrHarness, .{ .prefix = "ACME_FUZZ", .name = "acme-csr" });
}

test "fuzz harness: 200 CSR seeds in every test run, and they get everywhere" {
    csr_reach = @splat(0);
    for (0..200) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        csrHarness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("acme-csr seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (csr_reach, 0..) |n, i| {
        const l: CsrLabel = @fromBackingInt(@intCast(i));
        // Random octets are never a self-signed CSR: `raw_accepted` is reached
        // through the corpus only.
        if (l == .raw_accepted) continue;
        if (n == 0) {
            std.debug.print("reach: label {t} never hit in 200 seeds\n", .{l});
            return error.HarnessDoesNotReach;
        }
    }
}

test "corpus: every CSR seed reaches parseCsr, and the SANs recovered are pinned" {
    // ⭐ The measurement, executable rather than written in a comment. The
    // buffer went 512 → 1024 with it: the two CSRs here measure 232 and 248
    // octets, so 512 held them, but the margin was about four more domain
    // names wide and a seed over the buffer reads back EMPTY rather than
    // large — silently, which is how three harnesses elsewhere in this tree
    // ended up unable to pass their own module's largest fixture.
    //
    // `sans_recovered` is the second number, and it is the one that matters:
    // `parseCsr` refuses the empty input, so acceptance alone looks
    // discriminating -- but a corpus of version-0/empty-subject stubs could
    // still be "accepted" by a future, laxer decoder while recovering no name
    // at all, and the SAN list is the entire product of this parser.
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var sans_recovered: usize = 0;
    var corpus: CsrCorpus = .{};
    const entries = try corpus.build(testing.allocator);
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [1024]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        var parsed = parseCsr(testing.allocator, buf[0..len]) catch continue;
        defer parsed.deinit();
        accepted += 1;
        sans_recovered += parsed.sans.len;
    }
    try testing.expectEqual(entries.len, nonempty);
    // Measured 2026-09-07: 0 of 12 seeds non-empty, 0 accepted and 0 SANs
    // recovered before the draw was fixed.
    try testing.expectEqual(@as(usize, 2), accepted);
    try testing.expectEqual(@as(usize, 3), sans_recovered);
}

// ── audit 2026-10-04: tests asked for by mutation survivors ──────────────────

test "isValidDomain: the RFC 1035 limits and the LDH alphabet" {
    // RFC 1035 §2.3.4: labels ≤ 63 octets, names ≤ 255 octets on the wire
    // (≤ 253 as text without the trailing dot); RFC 952/1123 LDH: letters,
    // digits, hyphen — no underscore in a hostname.
    const l63 = strRepeat("a", 63);
    try testing.expect(isValidDomain(l63 ++ ".example"));
    try testing.expect(!isValidDomain(strRepeat("a", 64) ++ ".example"));
    const n253 = l63 ++ "." ++ l63 ++ "." ++ l63 ++ "." ++ strRepeat("a", 61); // 253
    try testing.expect(isValidDomain(n253));
    try testing.expect(!isValidDomain(n253 ++ "a"));
    try testing.expect(!isValidDomain("under_score.example"));
}

test "readElem: indefinite length and a truncated long-form length are malformed" {
    // X.690 §10.1 (DER): definite length only — 0x80 is BER's indefinite
    // form; and a long-form length whose octets are missing cannot be read.
    try testing.expectError(error.Malformed, readElem("\x04\x80\x00\x00", 0));
    try testing.expectError(error.Malformed, readElem("\x04\x82\x01", 0));
}

test "parseCsr: trailing bytes, a foreign version or algorithm, and a nonzero unused-bits octet are refused by name" {
    // `parseCsr` checks version 0 and the P-256/ES256 algorithms (RFC 2986
    // §4.1, RFC 5480, RFC 5758 §3.2) before the signature and reports them
    // as `UnsupportedCsr`; bytes after the CSR are not part of it.
    const kp = testKeyPair(5);
    const good = try csrDer(testing.allocator, kp, &.{"example.org"});
    defer testing.allocator.free(good);
    var p = try parseCsr(testing.allocator, good); // control
    p.deinit();

    var buf: [1024]u8 = undefined;
    @memcpy(buf[0..good.len], good);
    buf[good.len] = 0;
    try testing.expectError(error.MalformedCsr, parseCsr(testing.allocator, buf[0 .. good.len + 1]));

    const Case = struct { pattern: []const u8, delta: usize, last: bool };
    const cases = [_]Case{
        .{ .pattern = "\x02\x01\x00", .delta = 2, .last = false }, // version 0 -> 1
        .{ .pattern = oid_ec_public_key, .delta = 0, .last = false },
        .{ .pattern = oid_p256, .delta = 0, .last = false },
        .{ .pattern = "\x03\x42\x00\x04", .delta = 2, .last = false }, // BIT STRING unused bits
        .{ .pattern = oid_ecdsa_sha256, .delta = 0, .last = true }, // signatureAlgorithm (unsigned)
    };
    for (cases) |c| {
        @memcpy(buf[0..good.len], good);
        const at = (if (c.last) std.mem.findLast(u8, good, c.pattern) else std.mem.find(u8, good, c.pattern)).? + c.delta;
        buf[at] ^= 1;
        try testing.expectError(error.UnsupportedCsr, parseCsr(testing.allocator, buf[0..good.len]));
    }
}

/// `csrDer`'s structure with two knobs it never sets: an explicit
/// `critical` flag on the SAN extension, and an extra iPAddress GeneralName.
fn csrVariant(gpa: Allocator, key_pair: *const Es256.KeyPair, critical: bool, ip: bool) ![]u8 {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const d: Der = .{ .a = arena.allocator() };
    const pub_sec1 = key_pair.public_key.toUncompressedSec1();
    const spki = try d.seq(&.{
        try d.seq(&.{ try d.oid(oid_ec_public_key), try d.oid(oid_p256) }),
        try d.bitString(&pub_sec1),
    });
    const names = if (ip)
        try d.seq(&.{ try d.tlv(0x87, "\x7f\x00\x00\x01"), try d.tlv(0x82, "example.org") })
    else
        try d.seq(&.{try d.tlv(0x82, "example.org")});
    const san_ext = if (critical)
        try d.seq(&.{ try d.oid(oid_subject_alt_name), try d.tlv(0x01, "\xff"), try d.tlv(0x04, names) })
    else
        try d.seq(&.{ try d.oid(oid_subject_alt_name), try d.tlv(0x04, names) });
    const attributes = try d.tlv(0xa0, try d.seq(&.{ try d.oid(oid_extension_request), try d.tlv(0x31, try d.seq(&.{san_ext})) }));
    const info = try d.seq(&.{ try d.tlv(0x02, "\x00"), try d.seq(&.{}), spki, attributes });
    const sig = try key_pair.sign(info, null);
    var sig_buf: [Es256.Signature.der_encoded_length_max]u8 = undefined;
    const csr = try d.seq(&.{ info, try d.seq(&.{try d.oid(oid_ecdsa_sha256)}), try d.bitString(sig.toDer(&sig_buf)) });
    return gpa.dupe(u8, csr);
}

test "parseCsr: a critical SAN extension is read, and only dNSName entries are returned" {
    // RFC 5280 §4.1: Extension ::= SEQUENCE { extnID, critical BOOLEAN
    // DEFAULT FALSE, extnValue } — the flag may be present. §4.2.1.6: a
    // GeneralName is one of several choices; dNSName is [2], iPAddress [7],
    // and an IP address is not a DNS name.
    const kp = testKeyPair(6);
    const crit = try csrVariant(testing.allocator, kp, true, false);
    defer testing.allocator.free(crit);
    var p1 = try parseCsr(testing.allocator, crit);
    defer p1.deinit();
    try testing.expectEqual(@as(usize, 1), p1.sans.len);
    try testing.expectEqualStrings("example.org", p1.sans[0]);
    const with_ip = try csrVariant(testing.allocator, kp, false, true);
    defer testing.allocator.free(with_ip);
    var p2 = try parseCsr(testing.allocator, with_ip);
    defer p2.deinit();
    try testing.expectEqual(@as(usize, 1), p2.sans.len);
    try testing.expectEqualStrings("example.org", p2.sans[0]);
}

test "EC private key PEM: found among other blocks; the first key block is used" {
    // keycodec.pem finds the END line by the first '-' after the body
    // (2026-10-18: std's Boyer-Moore-Horspool ran over the key's base64). A
    // key between certificate blocks — the Manager stores key, then chain —
    // loads; of two key blocks the first is used; a '-' in the body that does
    // not start the END line is refused.
    const kp = testKeyPair(46);
    const key_pem = try ecPrivateKeyToPem(testing.allocator, kp);
    defer testing.allocator.free(key_pem);
    const cert = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
    const text = try std.mem.concat(testing.allocator, u8, &.{ cert, key_pem, cert, cert });
    defer testing.allocator.free(text);
    var back: Es256.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&back));
    try ecPrivateKeyFromPem(&back, testing.allocator, text);
    try testing.expectEqualSlices(u8, &kp.secret_key.toBytes(), &back.secret_key.toBytes());
    const other = try ecPrivateKeyToPem(testing.allocator, testKeyPair(47));
    defer testing.allocator.free(other);
    const two = try std.mem.concat(testing.allocator, u8, &.{ key_pem, other });
    defer testing.allocator.free(two);
    try ecPrivateKeyFromPem(&back, testing.allocator, two);
    try testing.expectEqualSlices(u8, &kp.secret_key.toBytes(), &back.secret_key.toBytes());
    try testing.expectError(error.InvalidPem, ecPrivateKeyFromPem(
        &back,
        testing.allocator,
        "-----BEGIN EC PRIVATE KEY-----\nMAA-=\n-----END EC PRIVATE KEY-----\n",
    ));
    // The END line before the BEGIN line is no block.
    try testing.expectError(error.InvalidPem, ecPrivateKeyFromPem(
        &back,
        testing.allocator,
        "-----END EC PRIVATE KEY-----\n-----BEGIN EC PRIVATE KEY-----\nMAA=\n",
    ));
}

test "pemDecode: an over-long label and an empty body are typed errors" {
    // The label is caller-supplied and formatted into fixed buffers (see
    // `pemDecode`'s comment); RFC 7468 §3: a block carries base64 data.
    try testing.expectError(error.LabelTooLong, pemDecode(testing.allocator, strRepeat("L", max_pem_label_len + 1), "x"));
    try testing.expectError(error.InvalidPem, pemDecode(testing.allocator, "CERTIFICATE", "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"));
}

test "ecPrivateKeyFromPem: version must be 1 and the private octets at most 32" {
    // RFC 5915 §3: ECPrivateKey version is ecPrivkeyVer1 (1); privateKey is
    // ceiling(log2(n)/8) = 32 octets for P-256.
    const kp = testKeyPair(7);
    const pem = try ecPrivateKeyToPem(testing.allocator, kp);
    defer testing.allocator.free(pem);
    const der_bytes = try pemDecode(testing.allocator, "EC PRIVATE KEY", pem);
    defer testing.allocator.free(der_bytes);
    const v_at = std.mem.find(u8, der_bytes, "\x02\x01\x01").? + 2;
    der_bytes[v_at] = 2;
    const pem_v2 = try pemEncode(testing.allocator, "EC PRIVATE KEY", der_bytes);
    defer testing.allocator.free(pem_v2);
    var scratch: Es256.KeyPair = undefined;
    try testing.expectError(error.MalformedKey, ecPrivateKeyFromPem(&scratch, testing.allocator, pem_v2));

    const long_priv = "\x30\x26\x02\x01\x01\x04\x21" ++ strRepeat("\x01", 33);
    const pem_long = try pemEncode(testing.allocator, "EC PRIVATE KEY", long_priv);
    defer testing.allocator.free(pem_long);
    try testing.expectError(error.MalformedKey, ecPrivateKeyFromPem(&scratch, testing.allocator, pem_long));
}

// `pemBlockStart` (2026-10-18) replaced `std.mem.indexOf` for the header in
// every search over text that may hold a key: it must find what the plain
// search found, in order, across blocks of other labels.
test "pemBlockStart: first block of the label, past blocks of other labels; labels match whole" {
    const key = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIBEND+PRIVATE/KEY\n-----END EC PRIVATE KEY-----\n";
    const cert = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
    const crlf = "-----BEGIN CERTIFICATE-----\r\nMAE=\r\n-----END CERTIFICATE-----\r\n";
    const text = "junk\n" ++ key ++ cert ++ crlf;
    try testing.expectEqual(@as(?usize, 5), pemBlockStart(text, "EC PRIVATE KEY"));
    try testing.expectEqual(@as(?usize, 5 + key.len), pemBlockStart(text, "CERTIFICATE"));
    try testing.expectEqual(@as(?usize, 0), pemBlockStart(crlf ++ cert, "CERTIFICATE"));
    try testing.expectEqual(@as(?usize, key.len), pemBlockStart(key ++ crlf, "CERTIFICATE"));
    // A label is matched whole: neither a prefix nor a suffix of another.
    try testing.expectEqual(@as(?usize, null), pemBlockStart(text, "PRIVATE KEY"));
    try testing.expectEqual(@as(?usize, null), pemBlockStart(text, "EC PRIVATE"));
    try testing.expectEqual(@as(?usize, null), pemBlockStart(text, "CERTIFICATE REQUEST"));
    try testing.expectEqual(@as(?usize, null), pemBlockStart("", "CERTIFICATE"));
    // A block with no END line hides everything after it (no '-' to stop at).
    try testing.expectEqual(@as(?usize, null), pemBlockStart("-----BEGIN X-----\nAAAA", "CERTIFICATE"));

    // The callers: a PKCS#8 text through `privateKeyFromPem` (its EC search
    // misses), and the RSA loader over a text whose first block is a cert.
    const kp = testKeyPair384(0x5a);
    const pk8 = try pkcs8PrivateKeyToPem(testing.allocator, kp);
    defer testing.allocator.free(pk8);
    var any: jws.AnyKeyPair = undefined;
    try privateKeyFromPem(&any, testing.allocator, pk8);
    try testing.expectEqualSlices(u8, &kp.secret_key.bytes, &any.es384.secret_key.bytes);
    const both = try std.mem.concat(testing.allocator, u8, &.{ cert, pk8 });
    defer testing.allocator.free(both);
    try privateKeyFromPem(&any, testing.allocator, both);
    try testing.expectEqualSlices(u8, &kp.secret_key.bytes, &any.es384.secret_key.bytes);
}

// ── ES384 / PKCS#8 / ARI (2026-10-13) ───────────────────────────────────────

fn testKeyPair384(comptime seed_byte: u8) *const Es384.KeyPair {
    const S = struct {
        var kp: Es384.KeyPair = undefined;
        var ready = false;
    };
    if (!S.ready) {
        const seed: [Es384.KeyPair.seed_length]u8 = @splat(seed_byte);
        Es384.KeyPair.generateDeterministicInto(&S.kp, &seed) catch unreachable;
        S.ready = true;
    }
    return &S.kp;
}

// openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 (a throwaway
// key, published here as a fixture), and `openssl ec -in` of the same key.
const openssl_p384_pkcs8 =
    \\-----BEGIN PRIVATE KEY-----
    \\MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDCE0QplzHY7BC1IafxZ
    \\4JBjKxOAtmJiuqr7HbZNwl5gR7oRR9Er2iRTLts739glAxOhZANiAASLZ6+pBa5E
    \\woUvL3usqhUrTPAU5uQko58suo+aYRKPhw2gcJ3LigSH3IDM3Mxq36T3aCXdvFHy
    \\Q9GC3el14cUCesuVLW7yYaid1BWgCHqCf4pL7HjKgAs/DKyQdGXfjZM=
    \\-----END PRIVATE KEY-----
    \\
;
const openssl_p384_sec1 =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MIGkAgEBBDCE0QplzHY7BC1IafxZ4JBjKxOAtmJiuqr7HbZNwl5gR7oRR9Er2iRT
    \\Lts739glAxOgBwYFK4EEACKhZANiAASLZ6+pBa5EwoUvL3usqhUrTPAU5uQko58s
    \\uo+aYRKPhw2gcJ3LigSH3IDM3Mxq36T3aCXdvFHyQ9GC3el14cUCesuVLW7yYaid
    \\1BWgCHqCf4pL7HjKgAs/DKyQdGXfjZM=
    \\-----END EC PRIVATE KEY-----
    \\
;
// openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256
const openssl_p256_pkcs8 =
    \\-----BEGIN PRIVATE KEY-----
    \\MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgSgsW16H9kHCpshJG
    \\NehQcK4Aeuct6AWEyLfuwelCWKehRANCAAQXEOm3ln0/R5mvfwdk4lV9eN1YLL07
    \\JsH2FbaDsZV6IrhIon9lwTWaP5BJeTveQCGv4Ke7d7tNkV73ghq3vSXs
    \\-----END PRIVATE KEY-----
    \\
;
// openssl req -new -key <the P-384 key> -subj / -sha384 -addext subjectAltName=DNS:example.org,DNS:*.example.org
const openssl_p384_csr =
    \\-----BEGIN CERTIFICATE REQUEST-----
    \\MIIBMTCBtwIBADAAMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEi2evqQWuRMKFLy97
    \\rKoVK0zwFObkJKOfLLqPmmESj4cNoHCdy4oEh9yAzNzMat+k92gl3bxR8kPRgt3p
    \\deHFAnrLlS1u8mGondQVoAh6gn+KS+x4yoALPwyskHRl342ToDgwNgYJKoZIhvcN
    \\AQkOMSkwJzAlBgNVHREEHjAcggtleGFtcGxlLm9yZ4INKi5leGFtcGxlLm9yZzAK
    \\BggqhkjOPQQDAwNpADBmAjEA8cZ0EN2IpYc4vRTU7vRn4GN/QpZzp8KUtiS1DfoT
    \\vFf8uRwG084HYNvB04E6CHB6AjEAnC/y58faanKq/eRMQgWS7oaZO3INCdZ9kStW
    \\u58Hgz6Lm5OftsLWgDoJs+O6nuL4
    \\-----END CERTIFICATE REQUEST-----
    \\
;

test "ES384 CSR: openssl's CSR verifies, ours round-trips, and the P-256-only parser refuses it" {
    // External oracle: a CSR openssl built and `openssl req -verify` accepted.
    const ossl_der = try pemDecode(testing.allocator, "CERTIFICATE REQUEST", openssl_p384_csr);
    defer testing.allocator.free(ossl_der);
    var theirs = try parseCsrAny(testing.allocator, ossl_der);
    defer theirs.deinit();
    try testing.expectEqual(@as(usize, 2), theirs.sans.len);
    try testing.expectEqualStrings("example.org", theirs.sans[0]);
    try testing.expectEqualStrings("*.example.org", theirs.sans[1]);
    try testing.expectEqual(Alg.es384, theirs.public_key.alg());
    try testing.expectError(error.UnsupportedCsr, parseCsr(testing.allocator, ossl_der));
    // One flipped bit in the signed part must break the signature.
    const bad = try testing.allocator.dupe(u8, ossl_der);
    defer testing.allocator.free(bad);
    bad[40] ^= 1;
    try testing.expect(std.meta.isError(parseCsrAny(testing.allocator, bad)));

    // Ours: build with a P-384 key, parse back, same key and SANs.
    const kp = testKeyPair384(46);
    const der_bytes = try csrDer(testing.allocator, kp, &.{ "example.org", "www.example.org" });
    defer testing.allocator.free(der_bytes);
    try testing.expect(std.mem.find(u8, der_bytes, oid_ecdsa_sha384) != null);
    try testing.expect(std.mem.find(u8, der_bytes, oid_ecdsa_sha256) == null);
    var back = try parseCsrAny(testing.allocator, der_bytes);
    defer back.deinit();
    try testing.expectEqual(@as(usize, 2), back.sans.len);
    try testing.expect(back.public_key.eql(.{ .es384 = kp.public_key }));
    // The same bytes through an AnyKeyPair.
    var any: jws.AnyKeyPair = .{ .es384 = kp.* };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&any));
    const via_any = try csrDer(testing.allocator, &any, &.{ "example.org", "www.example.org" });
    defer testing.allocator.free(via_any);
    try testing.expectEqualSlices(u8, der_bytes, via_any);

    // A signature algorithm that disagrees with the key's curve is refused by name.
    const mismatched = try testing.allocator.dupe(u8, der_bytes);
    defer testing.allocator.free(mismatched);
    const at = std.mem.findLast(u8, mismatched, oid_ecdsa_sha384).? + oid_ecdsa_sha384.len - 1;
    mismatched[at] = 0x02; // ecdsa-with-SHA256
    try testing.expectError(error.UnsupportedCsr, parseCsrAny(testing.allocator, mismatched));
}

test "ES384 TLS-ALPN-01 validation certificate: independent parser reads it, carries the P-384 OIDs" {
    const kp = testKeyPair384(71);
    const id: [32]u8 = @splat(0x5a);
    const cert_der = try tlsAlpnCertDer(testing.allocator, kp, "example.org", id, "\x01\x02", tls_alpn_not_before, tls_alpn_not_after);
    defer testing.allocator.free(cert_der);
    try pkix.safe.validateForStdParse(cert_der);
    const cert: std.crypto.Certificate = .{ .buffer = cert_der, .index = 0 };
    const parsed = try cert.parse();
    try testing.expectEqual(std.crypto.Certificate.NamedCurve.secp384r1, parsed.pub_key_algo.X9_62_id_ecPublicKey);
    try testing.expectEqual(std.crypto.Certificate.Algorithm.ecdsa_with_SHA384, parsed.signature_algorithm);
    try testing.expect(std.mem.find(u8, cert_der, oid_p384) != null);
    // The self-signature verifies over the TBSCertificate with the P-384 key.
    const tbs = try expectElem(cert_der, (try expectElem(cert_der, 0, 0x30)).start, 0x30);
    const cert_elem = try expectElem(cert_der, 0, 0x30);
    const sig_alg = try expectElem(cert_der, tbs.end, 0x30);
    const sig_bits = try expectElem(cert_der, sig_alg.end, 0x03);
    try testing.expectEqual(cert_elem.end, sig_bits.end);
    const sig = try Es384.Signature.fromDer(sig_bits.content(cert_der)[1..]);
    try sig.verify(cert_der[tbs.hdr..tbs.end], kp.public_key);
}

test "PKCS#8 and SEC1 PEM: openssl's P-384 and P-256 keys load, ours reproduce openssl's bytes" {
    // P-384: PKCS#8 and SEC1 of the same key.
    var any: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&any));
    try privateKeyFromPem(&any, testing.allocator, openssl_p384_pkcs8);
    try testing.expectEqual(Alg.es384, any.alg());
    const out8 = try pkcs8PrivateKeyToPem(testing.allocator, &any);
    defer testing.allocator.free(out8);
    try testing.expectEqualStrings(openssl_p384_pkcs8, out8);
    const out1 = try ecPrivateKeyToPem(testing.allocator, &any);
    defer testing.allocator.free(out1);
    try testing.expectEqualStrings(openssl_p384_sec1, out1);

    var sec1_any: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&sec1_any));
    try privateKeyFromPem(&sec1_any, testing.allocator, openssl_p384_sec1);
    try testing.expectEqualSlices(u8, &any.es384.secret_key.toBytes(), &sec1_any.es384.secret_key.toBytes());

    // Typed targets: the right curve loads, the wrong one is refused.
    var typed: Es384.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&typed));
    try pkcs8PrivateKeyFromPem(&typed, testing.allocator, openssl_p384_pkcs8);
    try testing.expectEqualSlices(u8, &any.es384.secret_key.toBytes(), &typed.secret_key.toBytes());
    var wrong: Es256.KeyPair = undefined;
    try testing.expectError(error.MalformedKey, pkcs8PrivateKeyFromPem(&wrong, testing.allocator, openssl_p384_pkcs8));
    try testing.expectError(error.MalformedKey, ecPrivateKeyFromPem(&wrong, testing.allocator, openssl_p384_sec1));
    var wrong384: Es384.KeyPair = undefined;
    try testing.expectError(error.MalformedKey, pkcs8PrivateKeyFromPem(&wrong384, testing.allocator, openssl_p256_pkcs8));
    // The EC PRIVATE KEY reader does not take a PRIVATE KEY block, and vice versa.
    try testing.expectError(error.MissingPemBlock, ecPrivateKeyFromPem(&typed, testing.allocator, openssl_p384_pkcs8));
    try testing.expectError(error.MissingPemBlock, pkcs8PrivateKeyFromPem(&typed, testing.allocator, openssl_p384_sec1));

    // P-256 PKCS#8, byte-exact both ways.
    var p256: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&p256));
    try privateKeyFromPem(&p256, testing.allocator, openssl_p256_pkcs8);
    try testing.expectEqual(Alg.es256, p256.alg());
    const p256_out = try pkcs8PrivateKeyToPem(testing.allocator, &p256.es256);
    defer testing.allocator.free(p256_out);
    try testing.expectEqualStrings(openssl_p256_pkcs8, p256_out);
    var p256_typed: Es256.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&p256_typed));
    try pkcs8PrivateKeyFromPem(&p256_typed, testing.allocator, p256_out);
    try testing.expectEqualSlices(u8, &p256.es256.secret_key.toBytes(), &p256_typed.secret_key.toBytes());

    // Our own keys round-trip through both forms, on both curves.
    const kp = testKeyPair384(47);
    const pem = try pkcs8PrivateKeyToPem(testing.allocator, kp);
    defer testing.allocator.free(pem);
    var rt: Es384.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&rt));
    try pkcs8PrivateKeyFromPem(&rt, testing.allocator, pem);
    try testing.expectEqualSlices(u8, &kp.secret_key.toBytes(), &rt.secret_key.toBytes());
    try testing.expectEqualSlices(u8, &kp.public_key.toUncompressedSec1(), &rt.public_key.toUncompressedSec1());

    // Damage: a PKCS#8 whose inner key is a different curve than its AlgorithmIdentifier says.
    const der_bytes = try pemDecode(testing.allocator, "PRIVATE KEY", openssl_p384_pkcs8);
    defer testing.allocator.free(der_bytes);
    const curve_at = std.mem.find(u8, der_bytes, oid_p384).? + oid_p384.len - 1;
    der_bytes[curve_at] = 0x21; // secp224r1 — not supported
    const bad_pem = try pemEncode(testing.allocator, "PRIVATE KEY", der_bytes);
    defer testing.allocator.free(bad_pem);
    try testing.expectError(error.MalformedKey, privateKeyFromPem(&any, testing.allocator, bad_pem));
}

// ── ES512 (2026-10-16) ──────────────────────────────────────────────────────

fn testKeyPair521(comptime seed_byte: u8) *const Es512.KeyPair {
    const S = struct {
        var kp: Es512.KeyPair = undefined;
        var ready = false;
    };
    if (!S.ready) {
        const seed: [Es512.KeyPair.seed_length]u8 = @splat(seed_byte);
        Es512.KeyPair.generateDeterministicInto(&S.kp, &seed) catch unreachable;
        S.ready = true;
    }
    return &S.kp;
}

// openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out k.pkcs8.pem (a throwaway
// key, published here as a fixture); `openssl pkcs8 -topk8 -nocrypt` of the SEC1 form below
// gives the same bytes.
const openssl_p521_pkcs8 =
    \\-----BEGIN PRIVATE KEY-----
    \\MIHuAgEAMBAGByqGSM49AgEGBSuBBAAjBIHWMIHTAgEBBEIAg5E++wD4V6KAYY76
    \\DM8S8SOaqHPs0rzYug8sEVEVDFVtu5+aWBixPcynqpkG2Y9oXSwhYvp3gP7CfvYh
    \\Q5UhInmhgYkDgYYABADp1kMjY64eqTo2tF6E0OfCwtK4oFP0m8dMpcSaT0T6Z/p/
    \\caX6QWUM5jtpWfazsfD+eargrs4irCEPta5dTMJocgAfLe430ZFgyVqspyzSGeCI
    \\iumKf0t00QbX394B0CGiC8x9g5xqnHE3AMfYE1ULbcEbZmN313bTS1rL5vOArJzc
    \\vQ==
    \\-----END PRIVATE KEY-----
    \\
;
// openssl ec -in k.pkcs8.pem -out k.sec1.pem (the same key, RFC 5915)
const openssl_p521_sec1 =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MIHcAgEBBEIAg5E++wD4V6KAYY76DM8S8SOaqHPs0rzYug8sEVEVDFVtu5+aWBix
    \\PcynqpkG2Y9oXSwhYvp3gP7CfvYhQ5UhInmgBwYFK4EEACOhgYkDgYYABADp1kMj
    \\Y64eqTo2tF6E0OfCwtK4oFP0m8dMpcSaT0T6Z/p/caX6QWUM5jtpWfazsfD+earg
    \\rs4irCEPta5dTMJocgAfLe430ZFgyVqspyzSGeCIiumKf0t00QbX394B0CGiC8x9
    \\g5xqnHE3AMfYE1ULbcEbZmN313bTS1rL5vOArJzcvQ==
    \\-----END EC PRIVATE KEY-----
    \\
;
// openssl req -new -key k.pkcs8.pem -subj / -sha512 -addext subjectAltName=DNS:example.org,DNS:*.example.org -out k.csr.pem
// openssl req -in k.csr.pem -verify -noout   ->  "Certificate request self-signature verify OK"
const openssl_p521_csr =
    \\-----BEGIN CERTIFICATE REQUEST-----
    \\MIIBezCB3QIBADAAMIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQA6dZDI2OuHqk6
    \\NrRehNDnwsLSuKBT9JvHTKXEmk9E+mf6f3Gl+kFlDOY7aVn2s7Hw/nmq4K7OIqwh
    \\D7WuXUzCaHIAHy3uN9GRYMlarKcs0hngiIrpin9LdNEG19/eAdAhogvMfYOcapxx
    \\NwDH2BNVC23BG2Zjd9d200tay+bzgKyc3L2gODA2BgkqhkiG9w0BCQ4xKTAnMCUG
    \\A1UdEQQeMByCC2V4YW1wbGUub3Jngg0qLmV4YW1wbGUub3JnMAoGCCqGSM49BAME
    \\A4GMADCBiAJCAcRVdVAAZt5fc9bLRUJgNAatN74vlgaLE4M5EByh+cELgIvLS6Dm
    \\XGUu9MHDwGJDkNHxEaLPgMAXUViUnPG3Yz53AkIAwsaZS3Ua07gSCIM9Ue/ns+hr
    \\k7Lz2PEGsQrWfXrTW8sJXRFi+3sLIjW9D8JQTXhatHIQJwNHz1hD35nGJdONXUY=
    \\-----END CERTIFICATE REQUEST-----
    \\
;

test "ES512 CSR: openssl's CSR verifies, ours round-trips, and the P-256-only parser refuses it" {
    // External oracle: a CSR openssl built and `openssl req -verify` accepted.
    const ossl_der = try pemDecode(testing.allocator, "CERTIFICATE REQUEST", openssl_p521_csr);
    defer testing.allocator.free(ossl_der);
    var theirs = try parseCsrAny(testing.allocator, ossl_der);
    defer theirs.deinit();
    try testing.expectEqual(@as(usize, 2), theirs.sans.len);
    try testing.expectEqualStrings("example.org", theirs.sans[0]);
    try testing.expectEqualStrings("*.example.org", theirs.sans[1]);
    try testing.expectEqual(Alg.es512, theirs.public_key.alg());
    try testing.expectError(error.UnsupportedCsr, parseCsr(testing.allocator, ossl_der));
    // One flipped bit in the signed part must break the signature.
    const bad = try testing.allocator.dupe(u8, ossl_der);
    defer testing.allocator.free(bad);
    bad[40] ^= 1;
    try testing.expect(std.meta.isError(parseCsrAny(testing.allocator, bad)));

    // Ours: build with a P-521 key, parse back, same key and SANs.
    const kp = testKeyPair521(46);
    const der_bytes = try csrDer(testing.allocator, kp, &.{ "example.org", "www.example.org" });
    defer testing.allocator.free(der_bytes);
    try testing.expect(std.mem.find(u8, der_bytes, oid_ecdsa_sha512) != null);
    try testing.expect(std.mem.find(u8, der_bytes, oid_ecdsa_sha256) == null);
    var back = try parseCsrAny(testing.allocator, der_bytes);
    defer back.deinit();
    try testing.expectEqual(@as(usize, 2), back.sans.len);
    try testing.expect(back.public_key.eql(.{ .es512 = kp.public_key }));
    // The same bytes through an AnyKeyPair.
    var any: jws.AnyKeyPair = .{ .es512 = kp.* };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&any));
    const via_any = try csrDer(testing.allocator, &any, &.{ "example.org", "www.example.org" });
    defer testing.allocator.free(via_any);
    try testing.expectEqualSlices(u8, der_bytes, via_any);

    // A signature algorithm that disagrees with the key's curve is refused by name.
    const mismatched = try testing.allocator.dupe(u8, der_bytes);
    defer testing.allocator.free(mismatched);
    const at = std.mem.findLast(u8, mismatched, oid_ecdsa_sha512).? + oid_ecdsa_sha512.len - 1;
    mismatched[at] = 0x02; // ecdsa-with-SHA256
    try testing.expectError(error.UnsupportedCsr, parseCsrAny(testing.allocator, mismatched));
}

test "ES512 TLS-ALPN-01 validation certificate: independent parser reads it, carries the P-521 OIDs" {
    const kp = testKeyPair521(71);
    const id: [32]u8 = @splat(0x5a);
    const cert_der = try tlsAlpnCertDer(testing.allocator, kp, "example.org", id, "\x01\x02", tls_alpn_not_before, tls_alpn_not_after);
    defer testing.allocator.free(cert_der);
    try pkix.safe.validateForStdParse(cert_der);
    const cert: std.crypto.Certificate = .{ .buffer = cert_der, .index = 0 };
    const parsed = try cert.parse();
    try testing.expectEqual(std.crypto.Certificate.NamedCurve.secp521r1, parsed.pub_key_algo.X9_62_id_ecPublicKey);
    try testing.expectEqual(std.crypto.Certificate.Algorithm.ecdsa_with_SHA512, parsed.signature_algorithm);
    try testing.expect(std.mem.find(u8, cert_der, oid_p521) != null);
    // The self-signature verifies over the TBSCertificate with the P-521 key.
    const tbs = try expectElem(cert_der, (try expectElem(cert_der, 0, 0x30)).start, 0x30);
    const cert_elem = try expectElem(cert_der, 0, 0x30);
    const sig_alg = try expectElem(cert_der, tbs.end, 0x30);
    const sig_bits = try expectElem(cert_der, sig_alg.end, 0x03);
    try testing.expectEqual(cert_elem.end, sig_bits.end);
    const sig = try Es512.Signature.fromDer(sig_bits.content(cert_der)[1..]);
    try sig.verify(cert_der[tbs.hdr..tbs.end], kp.public_key);
}

test "PKCS#8 and SEC1 PEM: openssl's P-521 key loads, ours reproduce openssl's bytes" {
    var any: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&any));
    try privateKeyFromPem(&any, testing.allocator, openssl_p521_pkcs8);
    try testing.expectEqual(Alg.es512, any.alg());
    const out8 = try pkcs8PrivateKeyToPem(testing.allocator, &any);
    defer testing.allocator.free(out8);
    try testing.expectEqualStrings(openssl_p521_pkcs8, out8);
    const out1 = try ecPrivateKeyToPem(testing.allocator, &any);
    defer testing.allocator.free(out1);
    try testing.expectEqualStrings(openssl_p521_sec1, out1);

    var sec1_any: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&sec1_any));
    try privateKeyFromPem(&sec1_any, testing.allocator, openssl_p521_sec1);
    try testing.expectEqualSlices(u8, &any.es512.secret_key.toBytes(), &sec1_any.es512.secret_key.toBytes());

    // Typed targets: the right curve loads, the wrong ones are refused.
    var typed: Es512.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&typed));
    try pkcs8PrivateKeyFromPem(&typed, testing.allocator, openssl_p521_pkcs8);
    try testing.expectEqualSlices(u8, &any.es512.secret_key.toBytes(), &typed.secret_key.toBytes());
    try ecPrivateKeyFromPem(&typed, testing.allocator, openssl_p521_sec1);
    var wrong: Es256.KeyPair = undefined;
    try testing.expectError(error.MalformedKey, pkcs8PrivateKeyFromPem(&wrong, testing.allocator, openssl_p521_pkcs8));
    try testing.expectError(error.MalformedKey, ecPrivateKeyFromPem(&wrong, testing.allocator, openssl_p521_sec1));
    var wrong384: Es384.KeyPair = undefined;
    try testing.expectError(error.MalformedKey, pkcs8PrivateKeyFromPem(&wrong384, testing.allocator, openssl_p521_pkcs8));
    var wrong521: Es512.KeyPair = undefined;
    try testing.expectError(error.MalformedKey, pkcs8PrivateKeyFromPem(&wrong521, testing.allocator, openssl_p384_pkcs8));
    try testing.expectError(error.MalformedKey, pkcs8PrivateKeyFromPem(&wrong521, testing.allocator, openssl_p256_pkcs8));
    // The EC PRIVATE KEY reader does not take a PRIVATE KEY block, and vice versa.
    try testing.expectError(error.MissingPemBlock, ecPrivateKeyFromPem(&typed, testing.allocator, openssl_p521_pkcs8));
    try testing.expectError(error.MissingPemBlock, pkcs8PrivateKeyFromPem(&typed, testing.allocator, openssl_p521_sec1));

    // Our own key round-trips through both forms.
    const kp = testKeyPair521(47);
    const pem = try pkcs8PrivateKeyToPem(testing.allocator, kp);
    defer testing.allocator.free(pem);
    var rt: Es512.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&rt));
    try pkcs8PrivateKeyFromPem(&rt, testing.allocator, pem);
    try testing.expectEqualSlices(u8, &kp.secret_key.toBytes(), &rt.secret_key.toBytes());
    try testing.expectEqualSlices(u8, &kp.public_key.toUncompressedSec1(), &rt.public_key.toUncompressedSec1());
    const pem1 = try ecPrivateKeyToPem(testing.allocator, kp);
    defer testing.allocator.free(pem1);
    var rt1: Es512.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&rt1));
    try ecPrivateKeyFromPem(&rt1, testing.allocator, pem1);
    try testing.expectEqualSlices(u8, &kp.secret_key.toBytes(), &rt1.secret_key.toBytes());

    // Damage: a PKCS#8 whose curve OID names an unsupported curve (secp224r1).
    const der_bytes = try pemDecode(testing.allocator, "PRIVATE KEY", openssl_p521_pkcs8);
    defer testing.allocator.free(der_bytes);
    const curve_at = std.mem.find(u8, der_bytes, oid_p521).? + oid_p521.len - 1;
    der_bytes[curve_at] = 0x21;
    const bad_pem = try pemEncode(testing.allocator, "PRIVATE KEY", der_bytes);
    defer testing.allocator.free(bad_pem);
    try testing.expectError(error.MalformedKey, privateKeyFromPem(&any, testing.allocator, bad_pem));
}

test "ariCertId: the RFC 9773 §4.1 example (AKI 69885B6B…C8D4, serial 00876543 21)" {
    // The example certificate of RFC 9773 Appendix A; §4.1 gives its CertID.
    const pem =
        \\-----BEGIN CERTIFICATE-----
        \\MIIBQzCB66ADAgECAgUAh2VDITAKBggqhkjOPQQDAjAVMRMwEQYDVQQDEwpFeGFt
        \\cGxlIENBMCIYDzAwMDEwMTAxMDAwMDAwWhgPMDAwMTAxMDEwMDAwMDBaMBYxFDAS
        \\BgNVBAMTC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeBZu
        \\7cbpAYNXZLbbh8rNIzuOoqOOtmxA1v7cRm//AwyMwWxyHz4zfwmBhcSrf47NUAFf
        \\qzLQ2PPQxdTXREYEnKMjMCEwHwYDVR0jBBgwFoAUaYhba4dGQEHhs3uEe6CuLN4B
        \\yNQwCgYIKoZIzj0EAwIDRwAwRAIge09+S5TZAlw5tgtiVvuERV6cT4mfutXIlwTb
        \\+FYN/8oCIClDsqBklhB9KAelFiYt9+6FDj3z4KGVelYM5MdsO3pK
        \\-----END CERTIFICATE-----
        \\
    ;
    const id = try ariCertIdFromPem(testing.allocator, pem);
    defer testing.allocator.free(id);
    try testing.expectEqualStrings("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE", id);

    // The serial's leading 0x00 is content, not padding: the base64 starts "AI".
    const der_bytes = try pemDecode(testing.allocator, "CERTIFICATE", pem);
    defer testing.allocator.free(der_bytes);
    try testing.expectEqualSlices(u8, "\x00\x87\x65\x43\x21", (try pkix.chain.certSerialAndIssuer(der_bytes)).serial);
    try testing.expectEqual(@as(usize, 20), (try pkix.chain.certAuthorityKeyId(der_bytes)).?.len);

    // Junk and a truncated certificate: a typed error, not a panic.
    try testing.expectError(error.MalformedCertificate, ariCertId(testing.allocator, "junk"));
    try testing.expectError(error.MalformedCertificate, ariCertId(testing.allocator, der_bytes[0 .. der_bytes.len - 3]));
}

test "csrDerWith: must-staple encodes as openssl writes it; duplicates refused" {
    const kp = testKeyPair(42);
    const der_bytes = try csrDerWith(testing.allocator, kp, &.{"a.example"}, &.{must_staple});
    defer testing.allocator.free(der_bytes);
    // `openssl req -new -key k.pem -subj / -addext subjectAltName=DNS:a.example
    //  -addext tlsfeature=status_request -outform DER` (OpenSSL 3.5.5) carries
    // exactly this Extension: OID 1.3.6.1.5.5.7.1.24, no critical flag,
    // OCTET STRING { SEQUENCE { INTEGER 5 } }.
    const openssl_ext = "\x30\x11\x06\x08\x2b\x06\x01\x05\x05\x07\x01\x18\x04\x05\x30\x03\x02\x01\x05";
    try testing.expect(std.mem.find(u8, der_bytes, openssl_ext) != null);
    var parsed = try parseCsrAny(testing.allocator, der_bytes);
    defer parsed.deinit();
    try testing.expectEqual(@as(usize, 1), parsed.sans.len);
    try testing.expectEqualStrings("a.example", parsed.sans[0]);

    const critical: Extension = .{ .oid = must_staple.oid, .critical = true, .value = must_staple.value };
    const crit_der = try csrDerWith(testing.allocator, kp, &.{"a.example"}, &.{critical});
    defer testing.allocator.free(crit_der);
    try testing.expect(std.mem.find(u8, crit_der, "\x2b\x06\x01\x05\x05\x07\x01\x18\x01\x01\xff\x04\x05") != null);

    try testing.expectError(error.DuplicateExtension, csrDerWith(testing.allocator, kp, &.{"a.example"}, &.{ must_staple, must_staple }));
    const san_again: Extension = .{ .oid = oid_subject_alt_name, .value = "\x30\x00" };
    try testing.expectError(error.DuplicateExtension, csrDerWith(testing.allocator, kp, &.{"a.example"}, &.{san_again}));
}

test "issuerCommonName: the fixtures' issuers, and truncations never read past the end" {
    const leaf = try pemDecode(testing.allocator, "CERTIFICATE", test_cert_pem);
    defer testing.allocator.free(leaf);
    try testing.expectEqualStrings("acme-test-fixture", issuerCommonName(leaf).?);
    const root = try pemDecode(testing.allocator, "CERTIFICATE", test_root_cert_pem);
    defer testing.allocator.free(root);
    try testing.expectEqualStrings("acme-test-root", issuerCommonName(root).?);
    for (0..leaf.len) |n| _ = issuerCommonName(leaf[0..n]); // bounded: no panic on any prefix
    try testing.expectEqual(@as(?[]const u8, null), issuerCommonName(""));
}

// ── RSA (2026-10-16) ────────────────────────────────────────────────────────

// Fixtures (OpenSSL 3.5.5), a throwaway RSA-2048 key — not a secret:
//   openssl genrsa -out k.pkcs8.pem 2048                  (PKCS#8 "PRIVATE KEY")
//   openssl rsa -in k.pkcs8.pem -traditional -out k.pkcs1.pem   (PKCS#1 "RSA PRIVATE KEY")
const test_rsa_pkcs8_pem =
    \\-----BEGIN PRIVATE KEY-----
    \\MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCFclHEPYa49gNd
    \\vBIPrMUfKEKaeE3xmM469V6sBhj5FHYgQcd0JgA5ZfpGMLWd8caTT8Pq/KjIS3cF
    \\ThcTD3o0sEmGUVdIH8NiZBkZcps4VuRLjB1oi619M8TG8qqOLaTDlmt3SOaj5oRS
    \\cRUzb2vFYAQwK6iylBY4Lg+vIL0pHb5NqzPiW4K9996mCKXP7HOD+bECsTmcDKeh
    \\/iDxibaumlA5ojkF245wyf+yhJkB5iFIVdV97+nyTVHDvtTHGkgv463kTZ1nNrMS
    \\YXoqO2mLK11BxT2K/JgHMsRbpQnvHKx/qZxx4Rz0edQglZkHAr6USor7Rkj/Wrlu
    \\znvKVeqjAgMBAAECggEALP62Xj5Gmj/tM6JRzrI5Bv/qsS3mThNxWgTY5pTpv7Zr
    \\/AVh7KJRigj+AcOzwS1AAPSwwR9vA5YabBIACr+5u2FDcUQk818uYJMSuXdgqfb2
    \\ZBi648DQ/vnBHDm/U1BFkWM7Gg3dIp97t1aEyQKFKphs4RcfexMeiNPTGwAld+Kg
    \\W/BdFgbQrzEKkxSzSVbZ+8hTGfd1Okfancr/tfaV4xdHFeVUVk/yWfjeKEHMmBGQ
    \\YbXmSB2cYypcQ1LMYWoyw8uWTzEihe3rrNZt8TcAMAG6osRYrjV+cXlnqUnv87oQ
    \\0Ei6WgAdpmKIIEtCUwfIZ0C6me4aq4sMOY7emc0igQKBgQC7amDC5++Pj92r/oFI
    \\i/mn+0vyIkzoEVPkYo+TeImJk38owRbPZ58shX+pEL+iM40XbGa9+MrqExTmApSv
    \\s2ugZGtxGRim7CnihMB1SzWma85lD2lshK7vJ0vGgpCQGtCShJi6+fSZE1uyQZGT
    \\5niFOxSdmmJZA13cbHEik1zDgQKBgQC2R/k/VnFRL8kMKWk6OGQI7tZu/RfTf/hK
    \\U9H1Ng8a8END6Pvmgj+8BcVtgU2JLDgqpbf1dztvEUywkr+fvg5zLPuGBPtmcAQX
    \\BZ0j/h+HRjJ2YXyaS90UmSp6gxs9HzM0blqSTLBgJTZcvJYbE86HspNy87GBtenJ
    \\FO8ww38wIwKBgQCzYH+4TNFnMKVUJ0WKMB8FfmoUGGxPebY303XkCexp9vgwA49X
    \\d7BLpoKnSFaCYqDaGHDFxsg//X91Hmc9O5b5buO+3exQZ503JyQln5R78pca9wNK
    \\UDw2vf+yweinZGLYuXyNCQvpLzQGiudRDbewnPmAVvFmjOhbPpeSJkUVAQKBgBHj
    \\CCtV8TK1TLY7zg6ff/l8bmBfx5nCgfvRM9YrItpS31bnouhguZ5atp/jQ1eFllFh
    \\B6c3twZUHUFqdRFY1hQpQtlI3d6UeWJE88GXa0Kb+dGyCUce0Kf3y7pP6TlbOWwY
    \\tByNF/WnUSlSfCxWCjs4o81w6mc/EZzgyAPx+yYfAoGAOuKqYZUlQf6qESwycemd
    \\vWdplgQS86KELyJe4+i1vDSc7nEV4vLfw19Fq1RnPFbQyU/VBTi0yHnZm0VIm12F
    \\SfARyPbKN2wXy61GVGk8KjO7iKAa8ChCp9ZrtD3qErzG4ixRU/dxc5/zJgPY4HBO
    \\nKhgr4xUe9OqdoSafb5oCtM=
    \\-----END PRIVATE KEY-----
    \\
;
pub const test_rsa_pkcs1_pem =
    \\-----BEGIN RSA PRIVATE KEY-----
    \\MIIEowIBAAKCAQEAhXJRxD2GuPYDXbwSD6zFHyhCmnhN8ZjOOvVerAYY+RR2IEHH
    \\dCYAOWX6RjC1nfHGk0/D6vyoyEt3BU4XEw96NLBJhlFXSB/DYmQZGXKbOFbkS4wd
    \\aIutfTPExvKqji2kw5Zrd0jmo+aEUnEVM29rxWAEMCuospQWOC4PryC9KR2+Tasz
    \\4luCvffepgilz+xzg/mxArE5nAynof4g8Ym2rppQOaI5BduOcMn/soSZAeYhSFXV
    \\fe/p8k1Rw77UxxpIL+Ot5E2dZzazEmF6KjtpiytdQcU9ivyYBzLEW6UJ7xysf6mc
    \\ceEc9HnUIJWZBwK+lEqK+0ZI/1q5bs57ylXqowIDAQABAoIBACz+tl4+Rpo/7TOi
    \\Uc6yOQb/6rEt5k4TcVoE2OaU6b+2a/wFYeyiUYoI/gHDs8EtQAD0sMEfbwOWGmwS
    \\AAq/ubthQ3FEJPNfLmCTErl3YKn29mQYuuPA0P75wRw5v1NQRZFjOxoN3SKfe7dW
    \\hMkChSqYbOEXH3sTHojT0xsAJXfioFvwXRYG0K8xCpMUs0lW2fvIUxn3dTpH2p3K
    \\/7X2leMXRxXlVFZP8ln43ihBzJgRkGG15kgdnGMqXENSzGFqMsPLlk8xIoXt66zW
    \\bfE3ADABuqLEWK41fnF5Z6lJ7/O6ENBIuloAHaZiiCBLQlMHyGdAupnuGquLDDmO
    \\3pnNIoECgYEAu2pgwufvj4/dq/6BSIv5p/tL8iJM6BFT5GKPk3iJiZN/KMEWz2ef
    \\LIV/qRC/ojONF2xmvfjK6hMU5gKUr7NroGRrcRkYpuwp4oTAdUs1pmvOZQ9pbISu
    \\7ydLxoKQkBrQkoSYuvn0mRNbskGRk+Z4hTsUnZpiWQNd3GxxIpNcw4ECgYEAtkf5
    \\P1ZxUS/JDClpOjhkCO7Wbv0X03/4SlPR9TYPGvBDQ+j75oI/vAXFbYFNiSw4KqW3
    \\9Xc7bxFMsJK/n74Ocyz7hgT7ZnAEFwWdI/4fh0YydmF8mkvdFJkqeoMbPR8zNG5a
    \\kkywYCU2XLyWGxPOh7KTcvOxgbXpyRTvMMN/MCMCgYEAs2B/uEzRZzClVCdFijAf
    \\BX5qFBhsT3m2N9N15Ansafb4MAOPV3ewS6aCp0hWgmKg2hhwxcbIP/1/dR5nPTuW
    \\+W7jvt3sUGedNyckJZ+Ue/KXGvcDSlA8Nr3/ssHop2Ri2Ll8jQkL6S80BornUQ23
    \\sJz5gFbxZozoWz6XkiZFFQECgYAR4wgrVfEytUy2O84On3/5fG5gX8eZwoH70TPW
    \\KyLaUt9W56LoYLmeWraf40NXhZZRYQenN7cGVB1BanURWNYUKULZSN3elHliRPPB
    \\l2tCm/nRsglHHtCn98u6T+k5WzlsGLQcjRf1p1EpUnwsVgo7OKPNcOpnPxGc4MgD
    \\8fsmHwKBgDriqmGVJUH+qhEsMnHpnb1naZYEEvOihC8iXuPotbw0nO5xFeLy38Nf
    \\RatUZzxW0MlP1QU4tMh52ZtFSJtdhUnwEcj2yjdsF8utRlRpPCozu4igGvAoQqfW
    \\a7Q96hK8xuIsUVP3cXOf8yYD2OBwTpyoYK+MVHvTqnaEmn2+aArT
    \\-----END RSA PRIVATE KEY-----
    \\
;
// openssl genrsa -traditional -out k1024.pkcs1.pem 1024  (below the 2048-bit floor)
const test_rsa1024_pkcs1_pem =
    \\-----BEGIN RSA PRIVATE KEY-----
    \\MIICXgIBAAKBgQC3BdtOcvFZXdcEN67G+cr0x1x1EoggtxUT4PrJej4Gs7vRUT17
    \\1RKULU+WqideA60mO4SeEKJYESk0BkN5ocJdZ69TzKyCWPND10ef5+27PnJ8vNXM
    \\Kw0sfKrWssAKZhi3OgMxUByMdUqX9YjWgQSjQ/04pcXdAPgxkYduu147IwIDAQAB
    \\AoGAWRBMjHx63lZAEBlYwBNGpJ9vark97U2qwCW3ZNxL2s8UEuRJ2zzw8ZKrLFJZ
    \\HfMEC5rjClhl6B1Rw7NYmpQRFLh4Wzxqm/1w2DPD8rWbMLlKS/+mGYryhVYv6Gzv
    \\1ex0LAZCzEDF9bmNAdWg11ol5zlQumwpBoWIPKU6H4Ndr2ECQQDYviyRgm1Aubad
    \\XLL2f91Wdaa3IyEN9eocb4riWruj/cVbjxzsJi9pWwByIkO8wVErVT1VPWomEWwc
    \\oPfCbox3AkEA2CwruFcQHg/UZ9TY5R3NTWTK5atGH9oGvrdwL6CGTana9Mc4WvRJ
    \\2Yk0BTm1xdu6Y/uYD3xi8N+gMv3dpJwttQJBAMFHRWM01cxkT+6gHY8nku9o1xR1
    \\JSLX6r8U0NrtYmrpADeXtYj4vErNNeaRm6oVEhb8WkdLDv+Hhcs51/bwsh0CQQC1
    \\bEy9BwSV1j8zbSUjFOHqpD7MhfPyY27pvNZAgn50y6rhaBlZ7E/WbBnmkMqHZaOG
    \\qe6ygHghI+01Hm5X6mNJAkEAlVXEfGLAuoWEct995I+GN8GChfk45FKMz31cXNQE
    \\ejMOD3pYK2SpFW7U8Aqyu+NyGsW18BIuf/faksPY4ZRsrA==
    \\-----END RSA PRIVATE KEY-----
    \\
;
// openssl genrsa -traditional -out k4096.pkcs1.pem 4096  (exactly `jws.rsa_max_bits`; throwaway test key)
const test_rsa4096_pkcs1_pem =
    \\-----BEGIN RSA PRIVATE KEY-----
    \\MIIJKAIBAAKCAgEAqCF8szlu+YtN6zqmyMWN8opnfNCBHjQ3YZbZK/NqNqFFDz4N
    \\hAeokdlJ4638NPaPOUlmQ4JLTSfyCTbBj4An5fsvt/B7v7YsV9NinJdJ+un6ICM9
    \\/o/Qgsu2qaucK+mlfZIhNe6gFaLbJwbqrAtw8mNJvxVVinKucI/MgBg5tJwoAI0p
    \\AG4nnLSfCzCJ2fz3KPISjsotv6AD1V5hZ7DoI+qFIJ7njs6KOwTILHoOu4o8riO6
    \\Lz3SHbsBZMt2tux79bcrJIilHZ3IULXc72IWB/aMqEukQ7pgdiMLoxNkcB8sAlqA
    \\vXiQ/gQBymsVpbVM9bkT6px4t6gnhZp7ArxjT5B85C6r0cnH7Ee298Kp8yAw6a/c
    \\xqgy5Z+KYS0+9dJSHVuc1SK5CmxV1eXKz3rUZnS31ElVcBUyFF4pBt5zAtH0Wv6+
    \\OZYWfzEVW9Xa3I3Qf/XUIlN/C8k8ocezm53/8UZwgvCOxhR3hOwneN0EMZdIqBb1
    \\idhWBfDXDtOjfiLk7KHy9rPBCfIO6bffj50iYJ8PB/s8WVpZ3btCASRXTKROCr1c
    \\Vc7tHTsn6gp+coXgCyh0eytvZC5IiRZid9+chary1V+Z+QLEl09iuhUZ8vMoIfT/
    \\c1W6twWHfbv5nk7GEtjKlvvq2PG5mrPUtb7Lo16jem9EFMXuRdQIxK+fibECAwEA
    \\AQKCAgBI+0BGDAhAClgoY61COX8EaU/Cvj9N/RyNIA3lJiRU0mxH0YfMaAakSM3q
    \\JvvzgZNqKpJZe5V0SIKnvT0ILXkkO4TbM2iEL2/QL9H+Zy2V3TrV+HZQqdy46fTA
    \\cd24shNEDsqbvpl+ytKWfkofpFfC35aDe59GGcHe2ozKjbl+zMoQczX5GdfYDg97
    \\q/YqycP/4hRsJxb0t2DynaVqfUBHVuWy40dglgcq10iNBe6fOcJdVOTc3Nj4TtSs
    \\DCXcAYtNfdUcZrRFxtfNMSRWRR2LF1q3Mx56x8xXe57xitluUhmoa+C2Xj+SA+tD
    \\EnizFZ/yigQ7MvCzyCpftE7xQRVaH64vxdmTvKCqv0DzksQQGoUhFDJ/0vqgKbH/
    \\x7s7V+Z+U9GbSqQ/xxne+mXtNOgcIiZSZrtXX0/6O4I0BNN6/HNYooSBLBMtEho3
    \\6h7RmpjVh7n1AiCIV6bWv2d7ZFvVZGwX/tr48tw3pgyTDlQDXnloeO5QNeXYW0mB
    \\w5GqJZGetflM+95vhZvDSv8vKuy/G6uK3cuEnXr8remu4L5PuOkaARb6JUDfGd5k
    \\r9lgxJaRfgjSwfcc+q8QG4S1Id/SX8KKwUUWUtJjMNRHcoHxGsYo0j73qDbTbLVG
    \\MBcm+sNlFsPTD49NWf8ubpFsXsse6YHTkQFhWJ7zSB02Ph5qgQKCAQEA3qOdtIGY
    \\UfpqhbVQIVvMUc1PDxQV36r5MKa+baXjV7WlvHenSRGjDBhfdp2V40LvkW1ooDAa
    \\q+rpVhSPox3ArdBtrTeK+EiKc/N3DZ5Y+sb4PlyYgT87VfFxw1z+YRoQ+wYodPTx
    \\swE4a5LsHzWWu50Q34lcRsM72rlXMY72NM/IWdhBwxHwJSOhLeURofloIgL7KS5U
    \\DWsV2o1Sq5eskJpJrIwoD8rhWf0peoEvqQJY/0dY6+TvMvebAgdU+EDtDdJjZw4v
    \\PnMGDXth5ZqefIsgv0lTs9LekUJXhjZ5+rwsTvvlA7xSG8yITzXar5Syaq0+GNx5
    \\WRlaOscuqVYT8wKCAQEAwVLx7GcK5+zUHcL/SByYkJLepcqGsPfE8XYfx/5oaHPz
    \\yQtqEYXn/mO1By1xyqJNCm6E4lO2gNMtO16e6FT42t5WhDvHO2z5THkOf3cCVniK
    \\A+0Om6FW//izRbjbVOC/wJp5xbmUVAZ5Z31JZ1qvIx1GIjI3CJeOd7gXsggGbNMo
    \\0hxocG/vJTj0Gs1Vkz3m2M/OiUlR0WZWoLh0NYjDk1W1Kt13yYuW7GuOndQ4g6zU
    \\0a+35HSUyRoepnRTzGN6F+YujZGfgkvl49Dz6bnBDik1+b6sYdjpH9GBckI24nzM
    \\rJIiY5IwppZRnxQaQ/0Uw0oPPuQhYeLsZiNdVnFoywKCAQBfncEzLp0uR+/LsMzT
    \\JsufLh+QCD5EqvcOT+5kxOPYXWjqgjDUDsEJhsYo+RDQY4Tj3isa8M3jm6XOlFID
    \\6dlATM1toPcMHotntN4ieSkZuq4OilHs4C0pgeIr1xpgtYMpa8GgSToseI+0k4rY
    \\9Hjh5ljCyAlbUqm4C/VIkW9nyvzuqRPFJUUPjjfAsCpcd/Ki+MjJLN5oTN8714nz
    \\q9Yu3DRb6G2kKquRrEpOFIFVgm6aZBfqZ43bQ7/MpT12yNuGHh8WuV7M4TVuQNkQ
    \\dNEwB8hunp1WE3AGzoksWOUWLA6TdVcrvYs96R95dVWQJrphWjnbD4UGIP9BUx3V
    \\F+TFAoIBAGHR33m39eu+iOH6TgOl/IiC2EfZf2fCJxPqqlAe6aOYsE0VCnmNYQL2
    \\Xp4gH4jhsMvLek+u/hSXRjbZPNzgSf8tK2fDe58VF9vbETvr8vHgEi3EYHTdIVFp
    \\/QQVcl2zTzNctqsWqPgPQpTb7y1t1FqXMGqTMAeX8E2hh9PcfavI+Mm/+BSUftQ9
    \\yj5ZkahsVQd1ttL+l3i2KLUwQBTqe9NsNbxXzYncqOQ91C8GOAZgiFsFZ64gUzyi
    \\i8m76L7twtSe8wVNHwHl94/bpd+ozwekUJxrH3xvLh6cerxexri5XzMeymnJifZw
    \\7yHoIRYv07axHZ+7/Swzj1xrHopj3hsCggEBAKz6qyZbxRIaHPAlUxHMP7QYmp0g
    \\TS+bOOHajZTMiR4oQAudlYNeyQWKqdz0QecdxB299b1R+AAEmQ7V7ZAuNm4jI8gP
    \\Lw9KKBPKt68paq1qStB1VO2O0EmrR1rgqe9hU7/w3gC190ORSEJ3Y0hOHPG9eMY5
    \\wO6vdxhWdeeqrL7t/H1imXWFqqok3zsGrZ7Oc5ROP8CUPyiN7dXSKZbgXuaDOKkU
    \\0GpcRoI+mMpsI/BbQAlzz14i0jvyr68LWb/K/Th25jDop0iXUUtQMuQbUapu/siR
    \\2z4FpSM0Ewsn0xnZkG0VRwKAkIiwmUq1Cevn3X6PRmjx7EgXGmLh4FjV11Q=
    \\-----END RSA PRIVATE KEY-----
    \\
;
// The CSR openssl builds for that key over the same two names:
//   openssl req -new -key k.pkcs8.pem -subj "/" -sha256 \
//     -addext "subjectAltName=DNS:example.com,DNS:www.example.com" -out csr.pem
//   $ openssl req -in csr.pem -verify -noout
//   Certificate request self-signature verify OK
// PKCS#1 v1.5 is deterministic, so `csrDer` for the same key and names must
// produce these exact bytes (so ours verifies under `openssl req -verify` too).
const test_rsa_openssl_csr_pem =
    \\-----BEGIN CERTIFICATE REQUEST-----
    \\MIICfzCCAWcCAQAwADCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAIVy
    \\UcQ9hrj2A128Eg+sxR8oQpp4TfGYzjr1XqwGGPkUdiBBx3QmADll+kYwtZ3xxpNP
    \\w+r8qMhLdwVOFxMPejSwSYZRV0gfw2JkGRlymzhW5EuMHWiLrX0zxMbyqo4tpMOW
    \\a3dI5qPmhFJxFTNva8VgBDArqLKUFjguD68gvSkdvk2rM+Jbgr333qYIpc/sc4P5
    \\sQKxOZwMp6H+IPGJtq6aUDmiOQXbjnDJ/7KEmQHmIUhV1X3v6fJNUcO+1McaSC/j
    \\reRNnWc2sxJheio7aYsrXUHFPYr8mAcyxFulCe8crH+pnHHhHPR51CCVmQcCvpRK
    \\ivtGSP9auW7Oe8pV6qMCAwEAAaA6MDgGCSqGSIb3DQEJDjErMCkwJwYDVR0RBCAw
    \\HoILZXhhbXBsZS5jb22CD3d3dy5leGFtcGxlLmNvbTANBgkqhkiG9w0BAQsFAAOC
    \\AQEAaI/HPSAWF0mTMCcdUExhGDS02sk8GZu2tsPjguyP8Z4vhJyFkDzImGju/H6H
    \\MwwRXjJXs9zA+gGA55UrhoqXU6dG9Pz+iNYx9ZG8sCIVH7JR/2X/zyjT9izeG3dP
    \\n0U/2BEyEjFYhWmyg3cUPEur486ccPZoINWotnXxuuAjUpFWoZWhqfdLq86PJKRn
    \\EEbNGqn0yywvN/gOi49ad987xJQSeBBCwDHJy8I1o4rMMQnz2dMrxK3cpYm61LOj
    \\wq5+8TYiya3KL7SUqHhnSybZaxS3KcdnMYZQuJdtdM77wLGI6xLhQuAgB2ke7qSu
    \\xEd1CgMqgBIVHmIK1iaSDejkrw==
    \\-----END CERTIFICATE REQUEST-----
    \\
;

var test_rsa_pair_storage: rsa.KeyPair = undefined;
var test_rsa_pair_ready = false;

/// The fixture key as a pair in static storage, so tests pass it by pointer like production code.
fn testRsaPair() !*const rsa.KeyPair {
    if (!test_rsa_pair_ready) {
        try rsaPrivateKeyFromPem(&test_rsa_pair_storage, test_rsa_pkcs8_pem);
        test_rsa_pair_ready = true;
    }
    return &test_rsa_pair_storage;
}

test "RSA CSR: byte-identical to openssl's, parses back, SANs and signature verify" {
    const kp = try testRsaPair();
    const domains = [_][]const u8{ "example.com", "www.example.com" };
    const oracle = try pemDecode(testing.allocator, "CERTIFICATE REQUEST", test_rsa_openssl_csr_pem);
    defer testing.allocator.free(oracle);

    const ours = try csrDer(testing.allocator, kp, &domains);
    defer testing.allocator.free(ours);
    try testing.expectEqualSlices(u8, oracle, ours);
    // Through an AnyKeyPair (a borrowed pointer), the same bytes.
    const any: jws.AnyKeyPair = .{ .rs256 = kp };
    const via_any = try csrDer(testing.allocator, &any, &domains);
    defer testing.allocator.free(via_any);
    try testing.expectEqualSlices(u8, oracle, via_any);

    // openssl's own CSR parses and verifies.
    var parsed = try parseCsrAny(testing.allocator, oracle);
    defer parsed.deinit();
    try testing.expectEqual(Alg.rs256, parsed.public_key.alg());
    try testing.expectEqual(@as(usize, 2), parsed.sans.len);
    try testing.expectEqualStrings("example.com", parsed.sans[0]);
    try testing.expectEqualStrings("www.example.com", parsed.sans[1]);
    try testing.expect(parsed.public_key.eql(jws.publicOfPair(kp)));
    // The ES256-only parser names the algorithm as unsupported.
    try testing.expectError(error.UnsupportedCsr, parseCsr(testing.allocator, oracle));

    // Structure the CA sees: SPKI rsaEncryption + NULL, signatureAlgorithm sha256WithRSAEncryption + NULL.
    try testing.expect(std.mem.find(u8, ours, "\x30\x0d\x06\x09" ++ oid_rsa_encryption ++ "\x05\x00\x03") != null);
    try testing.expect(std.mem.find(u8, ours, "\x30\x0d\x06\x09" ++ oid_sha256_with_rsa ++ "\x05\x00\x03") != null);
}

test "RSA CSR: tampering, truncation and other RSA signature algorithms are refused" {
    const kp = try testRsaPair();
    const der_bytes = try csrDer(testing.allocator, kp, &.{"tamper.example"});
    defer testing.allocator.free(der_bytes);

    const at = std.mem.find(u8, der_bytes, "tamper").?;
    const mutated = try testing.allocator.dupe(u8, der_bytes);
    defer testing.allocator.free(mutated);
    mutated[at] ^= 0x01;
    try testing.expectError(error.BadCsrSignature, parseCsrAny(testing.allocator, mutated));
    mutated[at] ^= 0x01;
    mutated[mutated.len - 1] ^= 0x01; // the signature's last octet
    try testing.expectError(error.BadCsrSignature, parseCsrAny(testing.allocator, mutated));
    mutated[mutated.len - 1] ^= 0x01;

    // sha384WithRSAEncryption (…01 01 0c) is a real RSA signature OID this module does not verify.
    const sig_oid_at = std.mem.findLast(u8, mutated, oid_sha256_with_rsa).?;
    mutated[sig_oid_at + oid_sha256_with_rsa.len - 1] = 0x0c;
    try testing.expectError(error.UnsupportedCsr, parseCsrAny(testing.allocator, mutated));

    var l: usize = 0;
    while (l < der_bytes.len) : (l += 13) {
        try testing.expect(if (parseCsrAny(testing.allocator, der_bytes[0..l])) |_| false else |_| true);
    }
    // Wildcards and domain validation behave as for EC keys.
    try testing.expectError(error.InvalidDomain, csrDer(testing.allocator, kp, &.{"-bad.example"}));
}

test "RSA key PEM: openssl's PKCS#1 and PKCS#8 load; ours is byte-identical to openssl" {
    var from8: rsa.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&from8));
    try rsaPrivateKeyFromPem(&from8, test_rsa_pkcs8_pem);
    var from1: rsa.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&from1));
    try rsaPrivateKeyFromPem(&from1, test_rsa_pkcs1_pem);
    try testing.expect(from8.public_key.equal(&from1.public_key));
    try testing.expect(from8.public_key.equal(&from8.secret_key.publicKey()));
    try testing.expectEqual(@as(usize, 2048), from8.public_key.bits());

    // `openssl rsa -traditional` / `openssl genrsa` write exactly these bytes.
    const pem1 = try rsaPrivateKeyToPem(testing.allocator, &from8);
    defer testing.allocator.free(pem1);
    defer std.crypto.secureZero(u8, pem1);
    try testing.expectEqualStrings(test_rsa_pkcs1_pem, pem1);
    const pem8 = try pkcs8PrivateKeyToPem(testing.allocator, &from1);
    defer testing.allocator.free(pem8);
    defer std.crypto.secureZero(u8, pem8);
    try testing.expectEqualStrings(test_rsa_pkcs8_pem, pem8);
    // An AnyKeyPair holding the pair writes the same text (Client's cert-key PEM path).
    const any: jws.AnyKeyPair = .{ .rs256 = &from8 };
    const any1 = try ecPrivateKeyToPem(testing.allocator, &any);
    defer testing.allocator.free(any1);
    defer std.crypto.secureZero(u8, any1);
    try testing.expectEqualStrings(test_rsa_pkcs1_pem, any1);
    const any8 = try pkcs8PrivateKeyToPem(testing.allocator, &any);
    defer testing.allocator.free(any8);
    defer std.crypto.secureZero(u8, any8);
    try testing.expectEqualStrings(test_rsa_pkcs8_pem, any8);

    // Leading junk and other PEM blocks are skipped; a PKCS#8 block is found after a PKCS#1-less preamble.
    var skip: rsa.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&skip));
    try rsaPrivateKeyFromPem(&skip, "junk\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" ++ test_rsa_pkcs8_pem);
    try testing.expect(skip.public_key.equal(&from8.public_key));

    // Refusals (and `out` zeroed): no block, a block that is not a key, a 1024-bit key.
    var bad: rsa.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&bad));
    try testing.expectError(error.MissingPemBlock, rsaPrivateKeyFromPem(&bad, "no pem here"));
    try testing.expectError(error.MissingPemBlock, rsaPrivateKeyFromPem(&bad, "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"));
    @memset(std.mem.asBytes(&bad), 0xaa);
    try testing.expectError(error.MalformedKey, rsaPrivateKeyFromPem(&bad, "-----BEGIN RSA PRIVATE KEY-----\nMAA=\n-----END RSA PRIVATE KEY-----\n"));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&bad), 0));
    @memset(std.mem.asBytes(&bad), 0xaa);
    try testing.expectError(error.MalformedKey, rsaPrivateKeyFromPem(&bad, test_rsa1024_pkcs1_pem));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&bad), 0));
    // An EC PKCS#8 key is not an RSA key.
    try testing.expectError(error.MalformedKey, rsaPrivateKeyFromPem(&bad, openssl_p256_pkcs8));

    // The EC loaders refuse RSA PEMs (an AnyKeyPair has no storage for an RSA pair).
    var ec: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ec));
    // A 2048-bit PKCS#8 body overflows the EC loaders' 1 KiB secret-DER buffer first.
    try testing.expectError(error.InvalidPem, privateKeyFromPem(&ec, testing.allocator, test_rsa_pkcs8_pem));
    try testing.expectError(error.MissingPemBlock, privateKeyFromPem(&ec, testing.allocator, test_rsa_pkcs1_pem));
}

test "RSA key PEM: the 4096-bit ceiling is inclusive; with both labels present the first block wins" {
    var kp: rsa.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    try rsaPrivateKeyFromPem(&kp, test_rsa4096_pkcs1_pem);
    try testing.expectEqual(@as(usize, jws.rsa_max_bits), kp.public_key.bits());

    // PKCS#1 before PKCS#8 and the other way round: the earlier block is
    // read. The 1024-bit key is the marker (refused), the 2048-bit one good.
    try testing.expectError(error.MalformedKey, rsaPrivateKeyFromPem(&kp, test_rsa1024_pkcs1_pem ++ test_rsa_pkcs8_pem));
    try rsaPrivateKeyFromPem(&kp, test_rsa_pkcs8_pem ++ test_rsa1024_pkcs1_pem);
    try testing.expectEqual(@as(usize, 2048), kp.public_key.bits());
}

test "TLS-ALPN-01 certificate: an RSA pair is refused (the validation key is EC)" {
    const kp = try testRsaPair();
    const any: jws.AnyKeyPair = .{ .rs256 = kp };
    const id: [32]u8 = @splat(0xAB);
    try testing.expectError(error.SigningFailed, tlsAlpnCertDer(testing.allocator, &any, "example.org", id, "\x01", tls_alpn_not_before, tls_alpn_not_after));
}

// `openssl req -new -key k.pem -subj / -addext
//  "subjectAltName=IP:192.0.2.1,IP:2001:db8::1,DNS:a.example" -outform DER`
// (OpenSSL 3.5.5, P-256 key; `openssl req -verify` OK).
const openssl_ip_csr_hex = "3081fb3081a102010030003059301306072a8648ce3d020106082a8648ce3d03010703420004f45aeeb349ed660135e274eacec814bbd7eb0a10ae13397b6a1d1a99fa64ee8b9ddabd6aedf91d8a236927a8c0c97936275d3b418c099475f5b7f74cb71f6145a03f303d06092a864886f70d01090e3130302e302c0603551d11042530238704c0000201871020010db80000000000000000000000018209612e6578616d706c65300a06082a8648ce3d0403020349003046022100a365eb67b0eefc069f5012522ac5fc4a74b933e9ade91a70944f49459a44ec37022100ed949f0931d7d0e242daa0973ccbfd7e930a966af166668e5993b1df16f24d60";

test "IP SANs (RFC 8738): csrDer writes openssl's GeneralNames; both CSRs parse back" {
    // The GeneralNames inside openssl's CSR: [7] c0000201, [7] 2001:db8::1, [2] a.example.
    const openssl_names = "\x30\x23\x87\x04\xc0\x00\x02\x01\x87\x10\x20\x01\x0d\xb8" ++ strRepeat("\x00", 11) ++
        "\x01\x82\x09a.example";
    const ours = try csrDer(testing.allocator, testKeyPair(42), &.{ "192.0.2.1", "2001:db8::1", "a.example" });
    defer testing.allocator.free(ours);
    try testing.expect(std.mem.find(u8, ours, openssl_names) != null);

    var csr: [openssl_ip_csr_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&csr, openssl_ip_csr_hex);
    for ([_][]const u8{ ours, &csr }) |der_bytes| {
        var parsed = try parseCsrAny(testing.allocator, der_bytes);
        defer parsed.deinit();
        try testing.expectEqual(@as(usize, 1), parsed.sans.len);
        try testing.expectEqualStrings("a.example", parsed.sans[0]);
        try testing.expectEqual(@as(usize, 2), parsed.ip_sans.len);
        try testing.expectEqualSlices(u8, &.{ 192, 0, 2, 1 }, parsed.ip_sans[0]);
        try testing.expectEqualSlices(u8, &(netaddr.parseIp6("2001:db8::1").?), parsed.ip_sans[1]);
    }
    // A 5-octet iPAddress is malformed.
    var bad = csr;
    const at = std.mem.find(u8, &bad, "\x87\x04").?;
    bad[at + 1] = 5;
    try testing.expectError(error.MalformedCsr, parseCsrAny(testing.allocator, &bad));
}

// ── audit 2026-10-18: tests asked for by mutation survivors ─────────────────

test "isValidDomain: upper-case letters are hostname characters" {
    try testing.expect(isValidDomain("ZZ.Example"));
    try testing.expect(isValidDomain("Zed"));
}

test "pemDecode: an END line before the BEGIN line is not the end of the block" {
    const gpa = testing.allocator;
    const pem = try pemEncode(gpa, "CERTIFICATE", "abc-der");
    defer gpa.free(pem);
    const text = try gpa.print("-----END CERTIFICATE-----\n{s}", .{pem});
    defer gpa.free(text);
    const der_bytes = try pemDecode(gpa, "CERTIFICATE", text);
    defer gpa.free(der_bytes);
    try testing.expectEqualStrings("abc-der", der_bytes);
}

test "EC private key PEM: an empty block body is InvalidPem" {
    var kp: Es256.KeyPair = undefined;
    try testing.expectError(error.InvalidPem, ecPrivateKeyFromPem(&kp, testing.allocator, "-----BEGIN EC PRIVATE KEY-----\n-----END EC PRIVATE KEY-----\n"));
}

test "PKCS#8 PEM: a version other than 0 or 1, or another key algorithm, is MalformedKey" {
    const gpa = testing.allocator;
    const pem = try pkcs8PrivateKeyToPem(gpa, testKeyPair(7));
    defer gpa.free(pem);
    const good = try pemDecode(gpa, "PRIVATE KEY", pem);
    defer gpa.free(good);
    var out: Es256.KeyPair = undefined;
    try pkcs8PrivateKeyFromPem(&out, gpa, pem);

    const off: usize = if (good[1] == 0x81) 3 else if (good[1] == 0x82) 4 else 2; // after SEQUENCE's header
    try testing.expectEqual(@as(u8, 0x02), good[off]);
    try testing.expectEqual(@as(u8, 0x00), good[off + 2]);
    const bad_version = try gpa.dupe(u8, good);
    defer gpa.free(bad_version);
    bad_version[off + 2] = 2;
    const bad_version_pem = try pemEncode(gpa, "PRIVATE KEY", bad_version);
    defer gpa.free(bad_version_pem);
    try testing.expectError(error.MalformedKey, pkcs8PrivateKeyFromPem(&out, gpa, bad_version_pem));

    const bad_alg = try gpa.dupe(u8, good);
    defer gpa.free(bad_alg);
    const at = std.mem.find(u8, bad_alg, oid_ec_public_key).?;
    bad_alg[at + oid_ec_public_key.len - 1] ^= 1;
    const bad_alg_pem = try pemEncode(gpa, "PRIVATE KEY", bad_alg);
    defer gpa.free(bad_alg_pem);
    try testing.expectError(error.MalformedKey, pkcs8PrivateKeyFromPem(&out, gpa, bad_alg_pem));
}

test "EC private key PEM: a bare ECPrivateKey with only version and scalar loads into a typed pair" {
    const gpa = testing.allocator;
    const der_bytes = [_]u8{ 0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20 } ++ @as([32]u8, @splat(0x01));
    const pem = try pemEncode(gpa, "EC PRIVATE KEY", &der_bytes);
    defer gpa.free(pem);
    var out: Es256.KeyPair = undefined;
    try ecPrivateKeyFromPem(&out, gpa, pem);
    try testing.expectEqualSlices(u8, &(@as([32]u8, @splat(0x01))), &out.secret_key.toBytes());
}

test "keycodec edges: EC key readers refuse trailing DER, scalars >= n, headers; PKCS#8 without AlgorithmIdentifier curve; RSA reader refusals" {
    const gpa = testing.allocator;
    const d: [32]u8 = @splat(0x01);
    const sec1_bare = "\x30\x25\x02\x01\x01\x04\x20" ++ d;
    const sec1_named = "\x30\x31\x02\x01\x01\x04\x20" ++ d ++ "\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";
    var typed: Es256.KeyPair = undefined;
    var any: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&any));

    // Trailing DER after the key.
    const trailing = try pemEncode(gpa, "EC PRIVATE KEY", sec1_bare ++ "\x00");
    defer gpa.free(trailing);
    try testing.expectError(error.MalformedKey, ecPrivateKeyFromPem(&typed, gpa, trailing));

    // A scalar equal to the order and a zero scalar.
    const n256 = "\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xbc\xe6\xfa\xad\xa7\x17\x9e\x84\xf3\xb9\xca\xc2\xfc\x63\x25\x51";
    const zero: [32]u8 = @splat(0);
    inline for (.{ n256, zero }) |bad_d| {
        const pem = try pemEncode(gpa, "EC PRIVATE KEY", "\x30\x25\x02\x01\x01\x04\x20" ++ bad_d);
        defer gpa.free(pem);
        try testing.expectError(error.MalformedKey, ecPrivateKeyFromPem(&typed, gpa, pem));
    }

    // An AnyKeyPair needs the SEC1 `[0]`; a typed pair does not.
    const bare_pem = try pemEncode(gpa, "EC PRIVATE KEY", sec1_bare);
    defer gpa.free(bare_pem);
    try testing.expectError(error.MalformedKey, ecPrivateKeyFromPem(&any, gpa, bare_pem));
    try ecPrivateKeyFromPem(&typed, gpa, bare_pem);
    // A `[0]` naming another curve than the typed pair's.
    const p384_named = "\x30\x31\x02\x01\x01\x04\x20" ++ d ++ "\xa0\x07\x06\x05\x2b\x81\x04\x00\x22";
    const p384_pem = try pemEncode(gpa, "EC PRIVATE KEY", p384_named);
    defer gpa.free(p384_pem);
    try testing.expectError(error.MalformedKey, ecPrivateKeyFromPem(&typed, gpa, p384_pem));

    // PKCS#8 whose AlgorithmIdentifier has no curve: the inner `[0]` names it; with neither, MalformedKey.
    const alg_bare = "\x30\x09\x06\x07\x2a\x86\x48\xce\x3d\x02\x01";
    const info_named = "\x30\x43\x02\x01\x00" ++ alg_bare ++ "\x04\x33" ++ sec1_named;
    const info_named_pem = try pemEncode(gpa, "PRIVATE KEY", info_named);
    defer gpa.free(info_named_pem);
    try privateKeyFromPem(&any, gpa, info_named_pem);
    try testing.expectEqual(Alg.es256, std.meta.activeTag(any));
    const info_none = "\x30\x41\x02\x01\x00" ++ alg_bare ++ "\x04\x31" ++ "\x30\x25\x02\x01\x01\x04\x20" ++ d;
    const info_none_pem = try pemEncode(gpa, "PRIVATE KEY", info_none);
    defer gpa.free(info_none_pem);
    try testing.expectError(error.MalformedKey, privateKeyFromPem(&any, gpa, info_none_pem));

    // RFC 1421 encrypted block: InvalidPem for the EC and RSA readers (a "Proc-Type" body is not base64).
    const legacy = "-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END EC PRIVATE KEY-----\n";
    try testing.expectError(error.InvalidPem, ecPrivateKeyFromPem(&typed, gpa, legacy));
    var rsa_out: rsa.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&rsa_out));
    try testing.expectError(error.InvalidPem, rsaPrivateKeyFromPem(&rsa_out, "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n"));
    // PKCS#8-encrypted is a different label: no RSA block at all.
    try testing.expectError(error.MissingPemBlock, rsaPrivateKeyFromPem(&rsa_out, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"));
    // A malformed block ahead of the key, and a body that is not base64.
    try testing.expectError(error.InvalidPem, rsaPrivateKeyFromPem(&rsa_out, "-----BEGIN X-----\nAAAA\n-----END Y-----\n" ++ test_rsa_pkcs1_pem));
    try testing.expectError(error.InvalidPem, rsaPrivateKeyFromPem(&rsa_out, "-----BEGIN RSA PRIVATE KEY-----\n!!!!\n-----END RSA PRIVATE KEY-----\n"));

    // An Ed25519 / X25519 PKCS#8 key is no EC key: MalformedKey, never a P-256 pair made of its 32 bytes.
    inline for (.{ keycodec.Algorithm.ed25519, keycodec.Algorithm.x25519 }) |a| {
        var pem_buf: [512]u8 = undefined;
        const kc: keycodec.PrivateKey = .{ .algorithm = a, .encoding = .pkcs8, .secret = &d };
        const text = try keycodec.writePrivateKeyPem(&pem_buf, kc);
        try testing.expectError(error.MalformedKey, privateKeyFromPem(&any, gpa, text));
        try testing.expectError(error.MalformedKey, pkcs8PrivateKeyFromPem(&typed, gpa, text));
    }
    // RSA reader: a body longer than any key `rsa` takes is MalformedKey (not InvalidPem); a
    // PKCS#1 shape (nine INTEGER zeros) that `rsa` rejects is MalformedKey.
    {
        const big = try gpa.alloc(u8, rsa.max_pkcs8_der_len * 2);
        defer gpa.free(big);
        @memset(big, 'A');
        const text = try std.fmt.allocPrint(gpa, "-----BEGIN RSA PRIVATE KEY-----\n{s}\n-----END RSA PRIVATE KEY-----\n", .{big});
        defer gpa.free(text);
        try testing.expectError(error.MalformedKey, rsaPrivateKeyFromPem(&rsa_out, text));
        const nine = "\x30\x1b" ++ "\x02\x01\x00\x02\x01\x00\x02\x01\x00\x02\x01\x00\x02\x01\x00\x02\x01\x00\x02\x01\x00\x02\x01\x00\x02\x01\x00";
        const nine_pem = try pemEncode(gpa, "RSA PRIVATE KEY", nine);
        defer gpa.free(nine_pem);
        try testing.expectError(error.MalformedKey, rsaPrivateKeyFromPem(&rsa_out, nine_pem));
    }

    // pemBlockStart: a block with no END line, or a malformed block ahead, is not a start (null).
    try testing.expectEqual(@as(?usize, null), pemBlockStart("-----BEGIN CERTIFICATE-----\nAAAA\n", "CERTIFICATE"));
    try testing.expectEqual(@as(?usize, null), pemBlockStart("-----BEGIN X-----\nAAAA\n-----END Y-----\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "CERTIFICATE"));
    // A one-line PEM and a BEGIN glued to the previous END are found at their BEGIN.
    const glued = "-----BEGIN X-----\nAA==\n-----END X----------BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
    try testing.expectEqual(@as(?usize, std.mem.find(u8, glued, "-----BEGIN CERTIFICATE").?), pemBlockStart(glued, "CERTIFICATE"));
}

test "EC private key PEM: a dash inside the body is not the END line" {
    var kp: Es256.KeyPair = undefined;
    try testing.expectError(error.InvalidPem, ecPrivateKeyFromPem(&kp, testing.allocator, "-----BEGIN EC PRIVATE KEY-----\nAAAA-XYZ\n-----END EC PRIVATE KEY-----\n"));
}

test "pemBlockCount counts every block; PKCS#8 version 1 is accepted" {
    const gpa = testing.allocator;
    const pem = try pkcs8PrivateKeyToPem(gpa, testKeyPair(7));
    defer gpa.free(pem);
    const two = try gpa.print("{s}{s}", .{ pem, pem });
    defer gpa.free(two);
    try testing.expectEqual(@as(usize, 2), try pemBlockCount("PRIVATE KEY", two));

    const good = try pemDecode(gpa, "PRIVATE KEY", pem);
    defer gpa.free(good);
    const off: usize = if (good[1] == 0x81) 3 else if (good[1] == 0x82) 4 else 2;
    const v1 = try gpa.dupe(u8, good);
    defer gpa.free(v1);
    v1[off + 2] = 1; // RFC 5958 version 2 (v2) writes 1
    const v1_pem = try pemEncode(gpa, "PRIVATE KEY", v1);
    defer gpa.free(v1_pem);
    var out: Es256.KeyPair = undefined;
    try pkcs8PrivateKeyFromPem(&out, gpa, v1_pem);
}

// ── mutation 2026-10-23: survivors of the acme mutation run ─────────────────

test "readElem: a header that ends exactly at the buffer end, and the 0x81 / 0x84 length forms at their bounds" {
    // mutation 2026-10-23: #301 -- `05 00` fills the buffer to the last byte.
    const null_elem = try readElem("\x05\x00", 0);
    try testing.expectEqual(@as(u8, 0x05), null_elem.tag);
    try testing.expectEqual(@as(usize, 2), null_elem.start);
    try testing.expectEqual(@as(usize, 2), null_elem.end);
    // One byte less is no header at all.
    try testing.expectError(error.Malformed, readElem("\x05", 0));

    // mutation 2026-10-23: #305 -- the long-form length octets end exactly at
    // the buffer end (`04 81 00`: an empty element, content at 3..3).
    const long_empty = try readElem("\x04\x81\x00", 0);
    try testing.expectEqual(@as(usize, 3), long_empty.start);
    try testing.expectEqual(@as(usize, 3), long_empty.end);
    try testing.expectError(error.Malformed, readElem("\x04\x81", 0));

    // mutation 2026-10-23: #304 -- four length octets are the widest form read.
    const four = try readElem("\x04\x84\x00\x00\x00\x02ab", 0);
    try testing.expectEqual(@as(usize, 6), four.start);
    try testing.expectEqual(@as(usize, 8), four.end);
    try testing.expectError(error.Malformed, readElem("\x04\x85\x00\x00\x00\x00\x00", 0));

    // mutation 2026-10-23: #302 -- 0x80 is the indefinite form even when 128
    // bytes follow (read as a short length it would be a 128-byte element).
    var ind: [2 + 128]u8 = @splat(0);
    ind[0] = 0x30;
    ind[1] = 0x80;
    try testing.expectError(error.Malformed, readElem(&ind, 0));
    // 0x7f is the longest short form and still reads.
    var short: [2 + 127]u8 = @splat(0);
    short[0] = 0x04;
    short[1] = 0x7f;
    const e127 = try readElem(&short, 0);
    try testing.expectEqual(@as(usize, 129), e127.end);
}

test "TLS-ALPN-01 cert: an IPv6 or IPv4 literal is an iPAddress SAN, and the TBS version is v3 (INTEGER 2)" {
    const kp = testKeyPair(70);
    const acme_id: [32]u8 = @splat(0x5a);

    // mutation 2026-10-23: #296 -- an IPv6 literal fails `isValidDomain`
    // (colons) and must be accepted through `netaddr.parseIp`.
    const v6 = try tlsAlpnCertDer(testing.allocator, kp, "2001:db8::1", acme_id, "\x01", tls_alpn_not_before, tls_alpn_not_after);
    defer testing.allocator.free(v6);
    try verifySelfSigned(v6);
    var v6_san: [2 + 16]u8 = @splat(0);
    v6_san[0] = 0x87;
    v6_san[1] = 16;
    v6_san[2..6].* = .{ 0x20, 0x01, 0x0d, 0xb8 };
    v6_san[17] = 0x01;
    try testing.expect(std.mem.find(u8, v6, &v6_san) != null);
    try testing.expect(std.mem.find(u8, v6, "\x82\x0b") == null); // no dNSName

    const v4 = try tlsAlpnCertDer(testing.allocator, kp, "192.0.2.1", acme_id, "\x01", tls_alpn_not_before, tls_alpn_not_after);
    defer testing.allocator.free(v4);
    try testing.expect(std.mem.find(u8, v4, "\x87\x04\xc0\x00\x02\x01") != null);

    // Neither a host name nor an address.
    try testing.expectError(error.InvalidDomain, tlsAlpnCertDer(testing.allocator, kp, "2001:db8::zz", acme_id, "\x01", tls_alpn_not_before, tls_alpn_not_after));

    // mutation 2026-10-23: #300 -- parse the TBS back: [0] EXPLICIT INTEGER 2.
    const cert = try readElem(v6, 0);
    const tbs = try expectElem(v6, cert.start, 0x30);
    const version = try expectElem(v6, tbs.start, 0xa0);
    try testing.expectEqualSlices(u8, "\x02\x01\x02", version.content(v6));
}

/// `csrVariant` with the SAN extension's extnValue under a tag of the caller's choosing.
fn csrExtnTagVariant(gpa: Allocator, key_pair: *const Es256.KeyPair, extn_tag: u8) ![]u8 {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const d: Der = .{ .a = arena.allocator() };
    const pub_sec1 = key_pair.public_key.toUncompressedSec1();
    const spki = try d.seq(&.{
        try d.seq(&.{ try d.oid(oid_ec_public_key), try d.oid(oid_p256) }),
        try d.bitString(&pub_sec1),
    });
    const names = try d.seq(&.{try d.tlv(0x82, "example.org")});
    const san_ext = try d.seq(&.{ try d.oid(oid_subject_alt_name), try d.tlv(extn_tag, names) });
    const attributes = try d.tlv(0xa0, try d.seq(&.{ try d.oid(oid_extension_request), try d.tlv(0x31, try d.seq(&.{san_ext})) }));
    const info = try d.seq(&.{ try d.tlv(0x02, "\x00"), try d.seq(&.{}), spki, attributes });
    const sig = try key_pair.sign(info, null);
    var sig_buf: [Es256.Signature.der_encoded_length_max]u8 = undefined;
    const csr = try d.seq(&.{ info, try d.seq(&.{try d.oid(oid_ecdsa_sha256)}), try d.bitString(sig.toDer(&sig_buf)) });
    return gpa.dupe(u8, csr);
}

test "parseCsr: the SAN extension's extnValue must be an OCTET STRING" {
    const kp = testKeyPair(5);
    const good = try csrExtnTagVariant(testing.allocator, kp, 0x04); // control
    defer testing.allocator.free(good);
    var p = try parseCsr(testing.allocator, good);
    p.deinit();
    // mutation 2026-10-23: #315 -- a BIT STRING (0x03) holding the very same
    // GeneralNames is not an extnValue; the signature over it is valid.
    const bits = try csrExtnTagVariant(testing.allocator, kp, 0x03);
    defer testing.allocator.free(bits);
    try testing.expectError(error.MalformedCsr, parseCsr(testing.allocator, bits));
}

const RsaSpkiShape = enum { plain, alg_trailing, spki_trailing };

/// An RSA CSR like `csrDer`'s, signed for real, whose SPKI is bent: `alg_trailing`
/// puts a second NULL after the parameters inside the AlgorithmIdentifier,
/// `spki_trailing` a NULL after the BIT STRING inside the SPKI.
fn rsaCsrSpkiVariant(gpa: Allocator, kp: *const rsa.KeyPair, shape: RsaSpkiShape) ![]u8 {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const d: Der = .{ .a = arena.allocator() };
    var spki_buf: [rsa.max_spki_der_len]u8 = undefined;
    const spki_der = try d.a.dupe(u8, try kp.public_key.toSpkiDer(&spki_buf));
    const outer = try readElem(spki_der, 0);
    const alg = try readElem(spki_der, outer.start);
    const bits_elem = spki_der[alg.end..outer.end];
    const null_elem = try d.tlv(0x05, "");
    const spki = switch (shape) {
        .plain => spki_der,
        .alg_trailing => try d.seq(&.{ try d.seq(&.{ try d.oid(oid_rsa_encryption), null_elem, null_elem }), bits_elem }),
        .spki_trailing => try d.seq(&.{ spki_der[outer.start..outer.end], null_elem }),
    };
    const names = try d.seq(&.{try d.tlv(0x82, "example.org")});
    const san_ext = try d.seq(&.{ try d.oid(oid_subject_alt_name), try d.tlv(0x04, names) });
    const attributes = try d.tlv(0xa0, try d.seq(&.{ try d.oid(oid_extension_request), try d.tlv(0x31, try d.seq(&.{san_ext})) }));
    const info = try d.seq(&.{ try d.tlv(0x02, "\x00"), try d.seq(&.{}), spki, attributes });
    var rsa_sig: [rsa.max_modulus_len]u8 = undefined;
    const raw = try rsa.signPkcs1v15(&kp.secret_key, Sha256, info, &rsa_sig);
    const csr = try d.seq(&.{ info, try sigAlgId(d, .rs256), try d.bitString(raw) });
    return gpa.dupe(u8, csr);
}

test "parseCsr: an RSA SPKI with anything after the NULL parameter or after the key is refused by name" {
    const kp = try testRsaPair();
    const plain = try rsaCsrSpkiVariant(testing.allocator, kp, .plain); // control: the helper's own CSR is good
    defer testing.allocator.free(plain);
    var ok = try parseCsrAny(testing.allocator, plain);
    ok.deinit();

    // mutation 2026-10-23: #309 -- the AlgorithmIdentifier is { rsaEncryption,
    // NULL, NULL }; `rsa.VerifyKey.fromDer` ignores the tail, so only the
    // NULL-is-last check refuses it (the signature is valid).
    const alg_tail = try rsaCsrSpkiVariant(testing.allocator, kp, .alg_trailing);
    defer testing.allocator.free(alg_tail);
    try testing.expectError(error.UnsupportedCsr, parseCsrAny(testing.allocator, alg_tail));

    // mutation 2026-10-23: #310 -- a NULL after the BIT STRING inside the SPKI:
    // `Malformed` here, while the key parser alone would say UnsupportedCsr.
    const spki_tail = try rsaCsrSpkiVariant(testing.allocator, kp, .spki_trailing);
    defer testing.allocator.free(spki_tail);
    try testing.expectError(error.MalformedCsr, parseCsrAny(testing.allocator, spki_tail));
}

test "pemDecode and pemBlockCount: a 48-character label is the longest accepted, 49 is LabelTooLong" {
    const gpa = testing.allocator;
    const l48 = strRepeat("L", max_pem_label_len);
    const l49 = strRepeat("L", max_pem_label_len + 1);
    const pem = try pemEncode(gpa, l48, "abc-der");
    defer gpa.free(pem);
    // mutation 2026-10-23: #318
    const der_bytes = try pemDecode(gpa, l48, pem);
    defer gpa.free(der_bytes);
    try testing.expectEqualStrings("abc-der", der_bytes);
    try testing.expectError(error.LabelTooLong, pemDecode(gpa, l49, pem));
    // mutation 2026-10-23: #323
    try testing.expectEqual(@as(usize, 1), try pemBlockCount(l48, pem));
    try testing.expectError(error.LabelTooLong, pemBlockCount(l49, pem));
}

test "ariCertId: a zero-length serial INTEGER is a malformed certificate, not a missing AKI" {
    // mutation 2026-10-23: #330 -- the x509 module reads `02 00` as a serial of
    // no octets, so only this check refuses it. The TLS-ALPN certificate has
    // no authorityKeyIdentifier: with a serial it is `NoAuthorityKeyIdentifier`
    // (control), with an empty serial the serial check comes first.
    const kp = testKeyPair(70);
    const acme_id: [32]u8 = @splat(0x5a);
    const with_serial = try tlsAlpnCertDer(testing.allocator, kp, "example.org", acme_id, "\x01", tls_alpn_not_before, tls_alpn_not_after);
    defer testing.allocator.free(with_serial);
    try testing.expectError(error.NoAuthorityKeyIdentifier, ariCertId(testing.allocator, with_serial));
    const empty_serial = try tlsAlpnCertDer(testing.allocator, kp, "example.org", acme_id, "", tls_alpn_not_before, tls_alpn_not_after);
    defer testing.allocator.free(empty_serial);
    try testing.expectError(error.MalformedCertificate, ariCertId(testing.allocator, empty_serial));
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    const rep_result = comptime blk: {
        @setEvalBranchQuota(n * (s.len + 4) + 1000);
        var buf: [s.len * n:0]u8 = undefined;
        for (0..n) |i| @memcpy(buf[i * s.len ..][0..s.len], s);
        const rep_final = buf;
        break :blk rep_final;
    };
    return &rep_result;
}

test "privateKeyFromPem: a broken block after a PKCS#8 key does not hide it (delta audit E F1)" {
    const kp = testKeyPair(48);
    const pem = try pkcs8PrivateKeyToPem(testing.allocator, kp);
    defer testing.allocator.free(pem);
    const text = try std.mem.concat(testing.allocator, u8, &.{ pem, "-----BEGIN CERTIFICATE-----\nAAAA\n" });
    defer testing.allocator.free(text);
    var back: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&back));
    try privateKeyFromPem(&back, testing.allocator, text);
    try testing.expectEqualSlices(u8, &kp.secret_key.toBytes(), &back.es256.secret_key.toBytes());
    // With no PKCS#8 block, a broken EC block's own error stands.
    try testing.expectError(error.InvalidPem, privateKeyFromPem(&back, testing.allocator, "-----BEGIN EC PRIVATE KEY-----\nAAAA\n"));
    try testing.expectError(error.MissingPemBlock, privateKeyFromPem(&back, testing.allocator, "no key here\n"));
}

test "mutation 2026-11-06: isValidWildcardDomain wants the *. prefix; PEM of a whole number of lines has no empty line" {
    try testing.expect(!isValidWildcardDomain("example.org"));
    try testing.expect(isValidWildcardDomain("*.example.org"));
    try testing.expect(!isValidWildcardDomain("x.example.org"));
    const der48: [48]u8 = @splat(1);
    const pem = try pemEncode(testing.allocator, "X", &der48);
    defer testing.allocator.free(pem);
    try testing.expectEqual(@as(usize, 3), std.mem.count(u8, pem, "\n")); // BEGIN, one 64-character line, END
    const empty = try pemEncode(testing.allocator, "X", "");
    defer testing.allocator.free(empty);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, empty, "\n")); // BEGIN, END: no empty body line
}

test "mutation 2026-11-06: the TLS-ALPN-01 certificate's window is 2000..2049 and its serial positive and nonzero" {
    const kp = testKeyPair(5);
    const id: [32]u8 = @splat(7);
    const serial = [_]u8{ 1, 2, 3 };
    const der = try tlsAlpnCertDer(testing.allocator, kp, "example.org", id, &serial, tls_alpn_not_before, tls_alpn_not_after);
    defer testing.allocator.free(der);
    const v = try pkix.chain.certValidity(der);
    try testing.expectEqual(@as(u64, 946684800), v.not_before);
    try testing.expectEqual(@as(u64, 2524607999), v.not_after);

    const Fill = struct {
        fn fill(_: *anyopaque, buf: []u8) void {
            @memset(buf, if (buf.len == 32) 0x11 else 0x80);
        }
    };
    var ctx: u8 = 0;
    const rnd: std.Random = .{ .ptr = &ctx, .fillFn = Fill.fill };
    var cert = try tlsAlpnCert(testing.allocator, "example.org", id, rnd);
    defer cert.deinit(testing.allocator);
    const s = (try pkix.chain.certSerialAndIssuer(cert.cert_der)).serial;
    try testing.expectEqual(@as(u8, 0x01), s[0]); // 0x80 -> 0x00 | 0x01
}

test "mutation 2026-11-06: a CSR whose ES384 or ES512 signature is altered is BadCsrSignature" {
    inline for (.{ Es384, Es512 }) |E| {
        var kp: E.KeyPair = undefined;
        const seed: [E.KeyPair.seed_length]u8 = @splat(9);
        try E.KeyPair.generateDeterministicInto(&kp, &seed);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
        const der = try csrDer(testing.allocator, &kp, &.{"example.org"});
        defer testing.allocator.free(der);
        const bad = try testing.allocator.dupe(u8, der);
        defer testing.allocator.free(bad);
        bad[bad.len - 1] ^= 0x01;
        try testing.expectError(error.BadCsrSignature, parseCsrAny(testing.allocator, bad));
    }
}

// ── whole-module mutation run, the last open ids (2026-11-06) ───────────────
// Each hand-built CSR breaks one structure check that runs before the
// signature. The check's own error tells it apart from a skipped check,
// which reaches the (now failing) signature, or passes.

/// `der` with the element at `at` (whole TLV, `old_len` octets; 0 = insert
/// before the element starting at `at`) replaced by `new`, every enclosing
/// constructed element's length re-encoded.
fn testSplice(gpa: Allocator, der: []const u8, at: usize, old_len: usize, new: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try testSpliceElem(gpa, &out, der, 0, at, old_len, new);
    return out.toOwnedSlice(gpa);
}

fn testSpliceElem(gpa: Allocator, out: *std.ArrayList(u8), der: []const u8, pos: usize, at: usize, old_len: usize, new: []const u8) !void {
    const e = try readElem(der, pos);
    if (e.tag & 0x20 == 0 or at < e.start or at >= e.end) return out.appendSlice(gpa, der[e.hdr..e.end]);
    var content: std.ArrayList(u8) = .empty;
    defer content.deinit(gpa);
    var p = e.start;
    while (p < e.end) {
        const c = try readElem(der, p);
        if (c.hdr == at) {
            try content.appendSlice(gpa, new);
            if (old_len == 0) try content.appendSlice(gpa, der[c.hdr..c.end]);
        } else try testSpliceElem(gpa, &content, der, p, at, old_len, new);
        p = c.end;
    }
    try out.append(gpa, e.tag);
    const n = content.items.len;
    if (n < 0x80) {
        try out.append(gpa, @intCast(n));
    } else if (n <= 0xff) {
        try out.appendSlice(gpa, &.{ 0x81, @intCast(n) });
    } else {
        try out.appendSlice(gpa, &.{ 0x82, @intCast(n >> 8), @truncate(n) });
    }
    try out.appendSlice(gpa, content.items);
}

fn expectCsrError(want: ParseCsrError, der: []const u8) !void {
    if (parseCsrAny(testing.allocator, der)) |p| {
        var parsed = p;
        parsed.deinit();
        return error.TestUnexpectedResult;
    } else |err| try testing.expectEqual(want, err);
}

test "mutation: RSA CSR structure checks before the signature (SPKI NULL, signature algorithm NULL, empty signature)" {
    const gpa = testing.allocator;
    const der = try pemDecode(gpa, "CERTIFICATE REQUEST", test_rsa_openssl_csr_pem);
    defer gpa.free(der);
    var ok = try parseCsrAny(gpa, der);
    ok.deinit();

    // rsaEncryption's NULL with content, and a second element after it.
    const spki_null = std.mem.find(u8, der, "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00").? + 11;
    for ([_][]const u8{ "\x05\x01\x00", "\x05\x00\x05\x00" }) |bad| {
        const d = try testSplice(gpa, der, spki_null, 2, bad);
        defer gpa.free(d);
        try expectCsrError(error.UnsupportedCsr, d);
    }
    // sha256WithRSAEncryption's NULL (outside the signed info) the same.
    const sig_null = std.mem.find(u8, der, "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00").? + 11;
    for ([_][]const u8{ "\x05\x01\x00", "\x05\x00\x05\x00" }) |bad| {
        const d = try testSplice(gpa, der, sig_null, 2, bad);
        defer gpa.free(d);
        try expectCsrError(error.MalformedCsr, d);
    }
    // An empty signature BIT STRING (no unused-bits octet).
    const csr = try readElem(der, 0);
    const info = try readElem(der, csr.start);
    const sig_alg = try readElem(der, info.end);
    const sig = try readElem(der, sig_alg.end);
    const d = try testSplice(gpa, der, sig.hdr, sig.end - sig.hdr, "\x03\x00");
    defer gpa.free(d);
    try expectCsrError(error.MalformedCsr, d);
}

test "mutation: EC CSR structure checks before the signature (key length, attribute and extension OIDs)" {
    const gpa = testing.allocator;
    const der = try csrDer(gpa, testKeyPair(44), &.{"m.example"});
    defer gpa.free(der);

    // The point compressed: 34 octets of BIT STRING where 66 belong.
    const key_at = std.mem.find(u8, der, "\x03\x42\x00\x04").?;
    var comp: [36]u8 = undefined;
    comp[0..3].* = "\x03\x22\x00".*;
    comp[3] = 0x02 | (der[key_at + 4 + 63] & 1);
    @memcpy(comp[4..36], der[key_at + 4 ..][0..32]);
    {
        const d = try testSplice(gpa, der, key_at, 2 + 0x42, &comp);
        defer gpa.free(d);
        try expectCsrError(error.UnsupportedCsr, d);
    }
    // A challengePassword attribute before the extensionRequest: skipped.
    const ext_req = std.mem.find(u8, der, "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x0e").?;
    try testing.expectEqual(@as(u8, 0x30), der[ext_req - 2]);
    {
        const d = try testSplice(gpa, der, ext_req - 2, 0, "\x30\x11\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x07\x31\x04\x0c\x02pw");
        defer gpa.free(d);
        try expectCsrError(error.BadCsrSignature, d); // reached the signature: the attribute was skipped
    }
    // A basicConstraints extension before the subjectAltName: skipped.
    const san = std.mem.find(u8, der, "\x06\x03\x55\x1d\x11").?;
    try testing.expectEqual(@as(u8, 0x30), der[san - 2]);
    {
        const d = try testSplice(gpa, der, san - 2, 0, "\x30\x0a\x06\x03\x55\x1d\x13\x04\x03\x01\x01\xff");
        defer gpa.free(d);
        try expectCsrError(error.BadCsrSignature, d);
    }
}

test "mutation 2026-11-12: pemBlockCount counts the blocks of its label and reads a malformed tail as no block at all" {
    try testing.expectEqual(@as(usize, 1), try pemBlockCount("CERTIFICATE", test_cert_pem));
    try testing.expectEqual(@as(usize, 2), try pemBlockCount("CERTIFICATE", test_cert_pem ++ test_root_cert_pem));
    try testing.expectEqual(@as(usize, 0), try pemBlockCount("CERTIFICATE REQUEST", test_cert_pem));
    // A well-formed BEGIN line without its END line is an iterator error: the
    // count is 0, not the one good block before it (fail closed).
    try testing.expectEqual(@as(usize, 0), try pemBlockCount("CERTIFICATE", test_cert_pem ++ "-----BEGIN CERTIFICATE-----\nAAAA\n"));
}

// ── ML-DSA certificate keys (RFC 9881) ──────────────────────────────────────

fn mlTestKey(set: MlDsa, seed_byte: u8) MlDsaKeyPair {
    return .{ .set = set, .seed = @splat(seed_byte) };
}

test "ML-DSA CSR: every parameter set round-trips; the signature verifies with std's ML-DSA over the exact CertificationRequestInfo" {
    const gpa = testing.allocator;
    inline for (.{ MlDsa.ml_dsa_44, MlDsa.ml_dsa_65, MlDsa.ml_dsa_87 }, 0..) |set, i| {
        var kp = mlTestKey(set, 0x40 + i);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
        const der = try csrDer(gpa, &kp, &.{ "a.example", "*.a.example", "10.0.0.1" });
        defer gpa.free(der);

        var parsed = try parseCsrAnyKey(gpa, der);
        defer parsed.deinit();
        try testing.expectEqual(@as(usize, 2), parsed.sans.len);
        try testing.expectEqualStrings("a.example", parsed.sans[0]);
        try testing.expectEqual(@as(usize, 1), parsed.ip_sans.len);
        try testing.expectEqual(set, parsed.key.ml_dsa.set);
        var pk_buf: [MlDsaKeyPair.max_public_len]u8 = undefined;
        try testing.expectEqualSlices(u8, kp.publicKey(&pk_buf), parsed.key.ml_dsa.bytes);

        // The oracle: std's verifier on the bytes cut straight out of the DER
        // (outer SEQUENCE { info, AlgorithmIdentifier, BIT STRING }), not our parser.
        const Impl = set.Impl();
        const csr = try expectElem(der, 0, 0x30);
        const info = try expectElem(der, csr.start, 0x30);
        const sig_alg = try expectElem(der, info.end, 0x30);
        try testing.expectEqualSlices(u8, mlDsaOid(set), (try expectElem(der, sig_alg.start, 0x06)).content(der));
        try testing.expectEqual(sig_alg.start + 2 + mlDsaOid(set).len, sig_alg.end); // no parameters
        const sig_bits = try expectElem(der, sig_alg.end, 0x03);
        const sig = sig_bits.content(der);
        try testing.expectEqual(@as(u8, 0), sig[0]);
        try testing.expectEqual(Impl.Signature.encoded_length, sig.len - 1);
        const pk = try Impl.PublicKey.fromBytes(parsed.key.ml_dsa.bytes[0..Impl.PublicKey.encoded_length].*);
        const sg = try Impl.Signature.fromBytes(sig[1..][0..Impl.Signature.encoded_length].*);
        try sg.verify(der[info.hdr..info.end], pk);

        // SPKI is { OID } with no parameters (RFC 9881 §2).
        const spki = try expectElem(der, info.start + 3 + 2, 0x30); // version (3) + empty subject (2)
        const spki_alg = try expectElem(der, spki.start, 0x30);
        try testing.expectEqual(spki_alg.start + 2 + mlDsaOid(set).len, spki_alg.end);

        // A classic parse refuses it by name; the typed parseCsr too.
        try testing.expectError(error.UnsupportedCsr, parseCsrAny(gpa, der));
        try testing.expectError(error.UnsupportedCsr, parseCsr(gpa, der));
    }
}

test "ML-DSA CSR: tampering is refused by name and never panics; input checks match the ECDSA encoder" {
    const gpa = testing.allocator;
    var kp = mlTestKey(.ml_dsa_44, 7);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    const der = try csrDer(gpa, &kp, &.{"a.example"});
    defer gpa.free(der);
    // Deterministic: the same key and names give the same bytes.
    const again = try csrDer(gpa, &kp, &.{"a.example"});
    defer gpa.free(again);
    try testing.expectEqualSlices(u8, der, again);

    // Last signature octet, a SAN octet, a public-key octet: each breaks the signature.
    for ([_]usize{ der.len - 1, std.mem.find(u8, der, "a.example").? + 2, 40 }) |at| {
        const mut = try gpa.dupe(u8, der);
        defer gpa.free(mut);
        mut[at] ^= 0x01;
        if (parseCsrAnyKey(gpa, mut)) |p| {
            var pp = p;
            pp.deinit();
            return error.TestExpectedError;
        } else |err| try testing.expect(err == error.BadCsrSignature or err == error.UnsupportedCsr or err == error.MalformedCsr);
    }
    // Trailing bytes after the CSR.
    {
        const ext = try gpa.alloc(u8, der.len + 1);
        defer gpa.free(ext);
        @memcpy(ext[0..der.len], der);
        ext[der.len] = 0;
        try testing.expectError(error.MalformedCsr, parseCsrAnyKey(gpa, ext));
    }
    // Every strict prefix is refused without a panic (stride keeps the Debug run short).
    var cut: usize = 0;
    while (cut < der.len) : (cut += 37) {
        if (parseCsrAnyKey(gpa, der[0..cut])) |p| {
            var pp = p;
            pp.deinit();
            return error.TestExpectedError;
        } else |_| {}
    }
    try testing.expectError(error.InvalidDomain, csrDer(gpa, &kp, &.{}));
    try testing.expectError(error.InvalidDomain, csrDer(gpa, &kp, &.{"not a domain"}));
    try testing.expectError(error.DuplicateExtension, csrDerWith(gpa, &kp, &.{"a.example"}, &.{ must_staple, must_staple }));
    // A SAN-carrying extra extension is accepted and read back through the SAN list unchanged.
    const with_ms = try csrDerWith(gpa, &kp, &.{"a.example"}, &.{must_staple});
    defer gpa.free(with_ms);
    var p2 = try parseCsrAnyKey(gpa, with_ms);
    defer p2.deinit();
    try testing.expectEqualStrings("a.example", p2.sans[0]);
}

test "ML-DSA PEM: the seed form is the PKCS#8 OpenSSL writes, round-trips, and the both form is checked against the seed" {
    const gpa = testing.allocator;
    inline for (.{ MlDsa.ml_dsa_44, MlDsa.ml_dsa_65, MlDsa.ml_dsa_87 }, .{ 0x11, 0x12, 0x13 }) |set, last| {
        var kp = mlTestKey(set, 0x5a);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
        const pem = try mlDsaPrivateKeyToPem(gpa, &kp);
        defer {
            std.crypto.secureZero(u8, pem);
            gpa.free(pem);
        }
        try testing.expect(std.mem.startsWith(u8, pem, "-----BEGIN PRIVATE KEY-----\n"));
        // Independent encoding oracle: the RFC 9881 §6 seed-only PrivateKeyInfo, byte for byte:
        // SEQ{ INTEGER 0, SEQ{ OID }, OCTET STRING { [0] seed } }.
        const der_bytes = try pemDecode(gpa, "PRIVATE KEY", pem);
        defer {
            std.crypto.secureZero(u8, der_bytes);
            gpa.free(der_bytes);
        }
        const head = "\x30\x34\x02\x01\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03" ++ [_]u8{last} ++ "\x04\x22\x80\x20";
        var expect: [head.len + 32]u8 = undefined;
        @memcpy(expect[0..head.len], head);
        @memset(expect[head.len..], 0x5a);
        try testing.expectEqualSlices(u8, &expect, der_bytes);

        var back: MlDsaKeyPair = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&back));
        try mlDsaPrivateKeyFromPem(&back, pem);
        try testing.expectEqual(set, back.set);
        try testing.expectEqualSlices(u8, &kp.seed, &back.seed);
        // Other blocks before it are skipped.
        const mixed = try std.mem.concat(gpa, u8, &.{ test_cert_pem, "\n", pem });
        defer {
            std.crypto.secureZero(u8, mixed);
            gpa.free(mixed);
        }
        try mlDsaPrivateKeyFromPem(&back, mixed);
        try testing.expectEqualSlices(u8, &kp.seed, &back.seed);

        // OpenSSL's `both`: seed + expanded key. The right expanded key loads, a wrong one does not.
        const Impl = set.Impl();
        const keys = Impl.newKeyFromSeed(&kp.seed);
        var sk = keys.sk.toBytes();
        defer std.crypto.secureZero(u8, &sk);
        var buf: [keycodec.max_private_der_len * 2]u8 = undefined;
        defer std.crypto.secureZero(u8, &buf);
        const both: keycodec.PrivateKey = .{
            .algorithm = mlDsaKeycodecAlg(set),
            .encoding = .pkcs8,
            .secret = &kp.seed,
            .expanded = &sk,
            .pq_form = .both,
        };
        const both_pem = try keycodec.writePrivateKeyPem(&buf, both);
        try mlDsaPrivateKeyFromPem(&back, both_pem);
        try testing.expectEqualSlices(u8, &kp.seed, &back.seed);
        // The reader of any key takes both forms, as an account key.
        var any: jws.AnyKeyPair = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&any));
        for ([_][]const u8{ pem, both_pem }) |text| {
            try privateKeyFromPem(&any, gpa, text);
            try testing.expectEqualSlices(u8, &kp.seed, &@field(any, @tagName(set)).seed);
            try testing.expectEqualSlices(u8, &keys.pk.toBytes(), &@field(any, @tagName(set)).public_key.bytes);
        }
        sk[sk.len - 1] ^= 1;
        var buf2: [keycodec.max_private_der_len * 2]u8 = undefined;
        defer std.crypto.secureZero(u8, &buf2);
        const bad_pem = try keycodec.writePrivateKeyPem(&buf2, both);
        try testing.expectError(error.MalformedKey, mlDsaPrivateKeyFromPem(&back, bad_pem));
        try testing.expect(std.meta.isError(privateKeyFromPem(&any, gpa, bad_pem)));
        // `out` is zeroed on error.
        try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &back.seed);
        // expandedKey-only: no seed to keep.
        sk[sk.len - 1] ^= 1;
        const expanded_only: keycodec.PrivateKey = .{
            .algorithm = mlDsaKeycodecAlg(set),
            .encoding = .pkcs8,
            .secret = &sk,
            .pq_form = .expanded,
        };
        const exp_pem = try keycodec.writePrivateKeyPem(&buf2, expanded_only);
        try testing.expectError(error.MalformedKey, mlDsaPrivateKeyFromPem(&back, exp_pem));
    }
}

test "ML-DSA PEM: other keys and junk are refused by name" {
    const gpa = testing.allocator;
    var out: MlDsaKeyPair = undefined;
    var ec: jws.AnyKeyPair = undefined;
    try jws.generateAnyKeyPair(&ec, .es256, testing.io);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ec));
    const ec_pkcs8 = try pkcs8PrivateKeyToPem(gpa, &ec);
    defer gpa.free(ec_pkcs8);
    try testing.expectError(error.MalformedKey, mlDsaPrivateKeyFromPem(&out, ec_pkcs8));
    const ec_sec1 = try ecPrivateKeyToPem(gpa, &ec);
    defer gpa.free(ec_sec1);
    try testing.expectError(error.MissingPemBlock, mlDsaPrivateKeyFromPem(&out, ec_sec1));
    try testing.expectError(error.MissingPemBlock, mlDsaPrivateKeyFromPem(&out, ""));
    try testing.expectError(error.InvalidPem, mlDsaPrivateKeyFromPem(&out, "-----BEGIN PRIVATE KEY-----\n!!!\n-----END PRIVATE KEY-----\n"));
    try testing.expectError(error.MalformedKey, mlDsaPrivateKeyFromPem(&out, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"));
    // A BEGIN line without its END line, and an END line naming another label,
    // are an invalid PEM (keycodec.pem.Error, RFC 7468 §3), found while looking
    // for the block, before any decoding.
    try testing.expectError(error.InvalidPem, mlDsaPrivateKeyFromPem(&out, "-----BEGIN PRIVATE KEY-----\nAAAA\n"));
    try testing.expectError(error.InvalidPem, mlDsaPrivateKeyFromPem(&out, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END CERTIFICATE-----\n"));
    // The EC readers do not take an ML-DSA PEM either; the reader of any key does.
    var kp = mlTestKey(.ml_dsa_65, 3);
    const pem = try mlDsaPrivateKeyToPem(gpa, &kp);
    defer gpa.free(pem);
    var es: jws.Es256.KeyPair = undefined;
    try testing.expectError(error.MalformedKey, pkcs8PrivateKeyFromPem(&es, gpa, pem));
    try testing.expectError(error.MissingPemBlock, ecPrivateKeyFromPem(&es, gpa, pem));
    var any: jws.AnyKeyPair = undefined;
    try privateKeyFromPem(&any, gpa, pem);
    try testing.expectEqualSlices(u8, &kp.seed, &any.ml_dsa_65.seed);
}

test "ML-DSA key generation: two draws differ, the PEM is a seed, and the CertKeyAlg bookkeeping" {
    var a: MlDsaKeyPair = undefined;
    var b: MlDsaKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&a));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&b));
    generateMlDsaKeyPair(&a, .ml_dsa_65, testing.io);
    generateMlDsaKeyPair(&b, .ml_dsa_65, testing.io);
    try testing.expect(!std.mem.eql(u8, &a.seed, &b.seed));
    try testing.expect(!std.mem.eql(u8, &a.seed, &@as([32]u8, @splat(0))));
    try testing.expectEqual(@as(?MlDsa, .ml_dsa_87), CertKeyAlg.ml_dsa_87.mlDsa());
    try testing.expectEqual(@as(?Alg, null), CertKeyAlg.ml_dsa_44.jwsAlg());
    try testing.expectEqual(@as(?Alg, .rs256), CertKeyAlg.rs256.jwsAlg());
    try testing.expectEqual(@as(?MlDsa, null), CertKeyAlg.es384.mlDsa());
}

// ── ML-DSA CSR reader: each structural refusal on its own (delta audit 2026-12-04) ──

const MlCsrOpts = struct {
    spki_null_param: bool = false,
    spki_trailing: bool = false,
    key_lead: u8 = 0,
    pk_extra: bool = false,
    sig_oid_other: bool = false,
    sig_null_param: bool = false,
    sig_lead: u8 = 0,
    sig_extra: bool = false,
};

/// A CSR for `kp` with exactly one malformation (`o`), signed over the malformed
/// `CertificationRequestInfo` with the real key: the signature is valid, so only
/// the reader's structural check can refuse it.
fn mlCsrWith(gpa: Allocator, kp: *const MlDsaKeyPair, o: MlCsrOpts) ![]u8 {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const d: Der = .{ .a = arena.allocator() };
    var pk_buf: [MlDsaKeyPair.max_public_len]u8 = undefined;
    const pk = kp.publicKey(&pk_buf);
    const key_bits = try d.a.alloc(u8, 1 + pk.len + @intFromBool(o.pk_extra));
    @memset(key_bits, 0);
    key_bits[0] = o.key_lead;
    @memcpy(key_bits[1..][0..pk.len], pk);
    const alg_oid = try d.oid(mlDsaOid(kp.set));
    const null_el = try d.tlv(0x05, "");
    const alg_el = if (o.spki_null_param) try d.seq(&.{ alg_oid, null_el }) else try d.seq(&.{alg_oid});
    const bits_el = try d.tlv(0x03, key_bits);
    const spki = if (o.spki_trailing) try d.seq(&.{ alg_el, bits_el, null_el }) else try d.seq(&.{ alg_el, bits_el });
    const info = try csrInfo(d, spki, &.{"a.example"}, &.{});
    var sig_buf: [MlDsaKeyPair.max_signature_len]u8 = undefined;
    const sig = try kp.sign(info, &sig_buf);
    const sig_bits = try d.a.alloc(u8, 1 + sig.len + @intFromBool(o.sig_extra));
    @memset(sig_bits, 0);
    sig_bits[0] = o.sig_lead;
    @memcpy(sig_bits[1..][0..sig.len], sig);
    const other: MlDsa = if (kp.set == .ml_dsa_44) .ml_dsa_65 else .ml_dsa_44;
    const sa_oid = try d.oid(mlDsaOid(if (o.sig_oid_other) other else kp.set));
    const sa_el = if (o.sig_null_param) try d.seq(&.{ sa_oid, null_el }) else try d.seq(&.{sa_oid});
    const csr = try d.seq(&.{ info, sa_el, try d.tlv(0x03, sig_bits) });
    return gpa.dupe(u8, csr);
}

test "ML-DSA CSR reader: every structural refusal fires on its own, with a valid signature under it" {
    const gpa = testing.allocator;
    var kp = mlTestKey(.ml_dsa_44, 0x52);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    const cases = [_]struct { o: MlCsrOpts, want: ?ParseCsrError }{
        .{ .o = .{}, .want = null }, // the builder itself is sound
        .{ .o = .{ .spki_null_param = true }, .want = error.UnsupportedCsr }, // RFC 9881 §2: parameters absent
        .{ .o = .{ .spki_trailing = true }, .want = error.MalformedCsr }, // the key is the SPKI's last element
        .{ .o = .{ .key_lead = 1 }, .want = error.UnsupportedCsr }, // unused-bits octet
        .{ .o = .{ .pk_extra = true }, .want = error.UnsupportedCsr }, // public key longer than the set's
        .{ .o = .{ .sig_oid_other = true }, .want = error.UnsupportedCsr }, // signature OID is another set's
        .{ .o = .{ .sig_null_param = true }, .want = error.UnsupportedCsr }, // RFC 9881 §3: parameters absent
        .{ .o = .{ .sig_lead = 1 }, .want = error.MalformedCsr },
        .{ .o = .{ .sig_extra = true }, .want = error.BadCsrSignature }, // signature longer than the set's
    };
    for (cases, 0..) |c, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        const der = try mlCsrWith(gpa, &kp, c.o);
        defer gpa.free(der);
        if (c.want) |e| {
            try testing.expectError(e, parseCsrAnyKey(gpa, der));
        } else {
            var p = try parseCsrAnyKey(gpa, der);
            p.deinit();
        }
    }
}

test "ML-DSA key PEM: an encrypted PEM block is refused by name, not read as a key" {
    var kp = mlTestKey(.ml_dsa_65, 5);
    const pem = try mlDsaPrivateKeyToPem(testing.allocator, &kp);
    defer testing.allocator.free(pem);
    const nl = std.mem.find(u8, pem, "\n").?;
    const enc = try std.mem.concat(testing.allocator, u8, &.{ pem[0 .. nl + 1], "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n", pem[nl + 1 ..] });
    defer testing.allocator.free(enc);
    var out: MlDsaKeyPair = undefined;
    try testing.expectError(error.InvalidPem, mlDsaPrivateKeyFromPem(&out, enc));
}
