// SPDX-License-Identifier: MIT

//! zig-libs tlsclient: a client certificate chain and its private key loaded
//! from PEM (Go `tls.X509KeyPair`), as `Options.client_auth` takes them.
//!
//!     var kp: tlsclient.ClientKeyPair = undefined;
//!     try kp.fromPem(gpa, chain_pem, key_text, password);
//!     defer kp.deinit(gpa);
//!     options.client_auth = kp.clientAuth();
//!
//! - The chain: every `CERTIFICATE` block of `chain_pem`, leaf first; other
//!   blocks are skipped, so one file can hold the chain and the key.
//! - The key: the first private-key block of `key_text` (`PRIVATE KEY`,
//!   `EC PRIVATE KEY`, `RSA PRIVATE KEY`), or an `ENCRYPTED PRIVATE KEY`
//!   (PKCS#8, PBES2) opened with `password`. When `key_text` has no PEM key
//!   block at all, it is read as DER (PKCS#8, SEC1 or PKCS#1), as OpenSSL
//!   falls back to it.
//! - The key types this client signs with: P-256, P-384, Ed25519, RSA and
//!   ML-DSA-44/65/87 (2026-12-03; PKCS#8 per RFC 9881 in the seed or
//!   seed-and-expanded form, OpenSSL 3.5's default -- a `both` key's halves
//!   must agree; the expanded-only form is refused, as `jwt` and `tlsserver`
//!   refuse it: std cannot recompute its parts, so a damaged one would sign
//!   garbage). An ML-DSA key is expanded on the heap (std's key pair, up to
//!   ~110 KiB) under a burn of up to 1.25 MiB of stack (ML-DSA-87).
//! - The key must belong to the leaf (`KeyMismatch`), as Go's
//!   `X509KeyPair` and OpenSSL's `SSL_check_private_key` require.
//!
//! The PEM walk, base64 and DER read are `keycodec`'s (constant-time in the
//! key's bytes). Every buffer that held key material is wiped; the body runs
//! under a dead-stack burn.

const std = @import("std");
const keycodec = @import("keycodec");
const rsa = @import("rsa");
const x509 = @import("x509");
const Client = @import("Client.zig");
const burn = @import("burn.zig");

// Not std's: this module multiplies only the base point by the key's scalar
// (`ecMatches`), and std's code for that case branches on it.
const EcdsaP256 = @import("p256").EcdsaP256Sha256;
const EcdsaP384 = @import("p384").EcdsaP384Sha384;
const Ed25519 = std.crypto.sign.Ed25519;
const PrivateKey = Client.ClientAuth.PrivateKey;

pub const Error = error{
    OutOfMemory,
    /// No `CERTIFICATE` block in the chain text.
    MissingCertificate,
    /// A block without its END line, or a body that is not base64.
    InvalidPem,
    /// A certificate whose public key cannot be read.
    MalformedCertificate,
    /// No private key in the key text, as PEM or as DER.
    MissingPrivateKey,
    /// The key's DER, or a scalar out of range.
    MalformedKey,
    /// An algorithm this client does not sign with (P-521, Ed448,
    /// RSASSA-PSS keys…), an ML-DSA key in the expanded-only form, an
    /// `OPENSSH PRIVATE KEY`, or OpenSSL's legacy `Proc-Type: 4,ENCRYPTED`
    /// form.
    UnsupportedKey,
    /// An encrypted key and no password.
    PasswordRequired,
    /// The password does not open the key (or the file is damaged).
    IncorrectPassword,
    /// The key derivation asks for more work than `keycodec` allows.
    KeyDerivationTooExpensive,
    /// The private key does not belong to the leaf certificate.
    KeyMismatch,
};

/// The burn of an ML-DSA key's expansion from its seed (std's
/// `newKeyFromSeed`), per parameter set -- `jwt`'s, measured there
/// (ReleaseFast, 2026-10-21) on the same std call.
const mldsa_key_burn = .{ .ml_dsa_44 = 448 * 1024, .ml_dsa_65 = 704 * 1024, .ml_dsa_87 = 1280 * 1024 };

const MlDsa44 = x509.MlDsa.Impl(.ml_dsa_44);
const MlDsa65 = x509.MlDsa.Impl(.ml_dsa_65);
const MlDsa87 = x509.MlDsa.Impl(.ml_dsa_87);

/// An ML-DSA key pair `ClientKeyPair` owns (heap: std's expanded pair).
const MlDsaOwned = union(enum) {
    none,
    ml_dsa_44: *MlDsa44.KeyPair,
    ml_dsa_65: *MlDsa65.KeyPair,
    ml_dsa_87: *MlDsa87.KeyPair,
};

pub const ClientKeyPair = struct {
    /// Every certificate's DER, concatenated.
    der: []u8,
    /// Slices of `der`, leaf first.
    chain: [][]const u8,
    key: PrivateKey,
    /// The RSA key pair `key.rsa` points at; null for other keys.
    rsa_key: ?*rsa.KeyPair = null,
    /// The ML-DSA key pair `key.mldsa*` points at.
    mldsa_key: MlDsaOwned = .none,

    /// Loads into `out`, which must not move afterwards (`clientAuth`
    /// borrows from it). On an error nothing stays allocated.
    pub fn fromPem(out: *ClientKeyPair, gpa: std.mem.Allocator, chain_pem: []const u8, key_text: []const u8, password: ?[]const u8) Error!void {
        return burn.run(burn.key_burn, Error!void, fromPemBody, .{ out, gpa, chain_pem, key_text, password });
    }

    fn fromPemBody(out: *ClientKeyPair, gpa: std.mem.Allocator, chain_pem: []const u8, key_text: []const u8, password: ?[]const u8) Error!void {
        out.* = .{ .der = &.{}, .chain = &.{}, .key = .{ .ed25519 = undefined } };
        try loadChain(out, gpa, chain_pem);
        errdefer {
            gpa.free(out.chain);
            gpa.free(out.der);
            out.* = .{ .der = &.{}, .chain = &.{}, .key = .{ .ed25519 = undefined } };
        }
        try loadKey(out, gpa, key_text, password);
        errdefer out.wipeKey(gpa);
        const spki = x509.spkiOf(out.chain[0]) catch return error.MalformedCertificate;
        try matches(out, spki);
    }

    /// What `Options.client_auth` takes; borrows from `kp`.
    pub fn clientAuth(kp: *const ClientKeyPair) Client.ClientAuth {
        return .{ .certificate_chain = kp.chain, .key = &kp.key };
    }

    pub fn deinit(kp: *ClientKeyPair, gpa: std.mem.Allocator) void {
        kp.wipeKey(gpa);
        gpa.free(kp.chain);
        gpa.free(kp.der);
        kp.* = undefined;
    }

    fn wipeKey(kp: *ClientKeyPair, gpa: std.mem.Allocator) void {
        if (kp.rsa_key) |k| {
            std.crypto.secureZero(u8, std.mem.asBytes(k));
            gpa.destroy(k);
            kp.rsa_key = null;
        }
        switch (kp.mldsa_key) {
            .none => {},
            inline else => |k| {
                std.crypto.secureZero(u8, std.mem.asBytes(k));
                gpa.destroy(k);
            },
        }
        kp.mldsa_key = .none;
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.key));
    }
};

fn loadChain(out: *ClientKeyPair, gpa: std.mem.Allocator, text: []const u8) Error!void {
    var count: usize = 0;
    var total: usize = 0;
    var it: keycodec.pem.Iterator = .init(text);
    while (it.next() catch return error.InvalidPem) |b| if (std.mem.eql(u8, b.label, "CERTIFICATE")) {
        count += 1;
        total += b.decodedLenBound();
    };
    if (count == 0) return error.MissingCertificate;
    const der = try gpa.alloc(u8, total);
    errdefer gpa.free(der);
    const chain = try gpa.alloc([]const u8, count);
    errdefer gpa.free(chain);
    it = .init(text);
    var used: usize = 0;
    var i: usize = 0;
    // The first pass walked the same text without an error.
    while (it.next() catch unreachable) |b| {
        if (!std.mem.eql(u8, b.label, "CERTIFICATE")) continue;
        const d = b.decode(der[used..]) catch return error.InvalidPem;
        _ = x509.spkiOf(d) catch return error.MalformedCertificate;
        chain[i] = d;
        i += 1;
        used += d.len;
    }
    out.der = der;
    out.chain = chain;
}

fn loadKey(out: *ClientKeyPair, gpa: std.mem.Allocator, text: []const u8, password: ?[]const u8) Error!void {
    var der_buf: [keycodec.max_private_der_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &der_buf);
    const k = keycodec.parsePrivateKeyPem(text, &der_buf) catch |err| switch (err) {
        error.EncryptedKey => try encryptedKey(text, password, &der_buf),
        // No PEM key at all: the bytes may be the DER itself.
        error.MissingKey => keycodec.parsePrivateKeyDer(text) catch |e| return switch (e) {
            error.UnsupportedAlgorithm => error.UnsupportedKey,
            else => error.MissingPrivateKey,
        },
        error.InvalidPem => return error.InvalidPem,
        error.MalformedKey, error.NoSpaceLeft => return error.MalformedKey,
        error.UnsupportedFormat, error.UnsupportedAlgorithm => return error.UnsupportedKey,
    };
    switch (k.algorithm) {
        .ec_p256 => {
            var s: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &s);
            k.scalarInto(&s) catch return error.MalformedKey;
            out.key = .{ .ecdsa_secp256r1_sha256 = s };
        },
        .ec_p384 => {
            var s: [48]u8 = undefined;
            defer std.crypto.secureZero(u8, &s);
            k.scalarInto(&s) catch return error.MalformedKey;
            out.key = .{ .ecdsa_secp384r1_sha384 = s };
        },
        .ed25519 => {
            if (k.secret.len != 32) return error.MalformedKey;
            out.key = .{ .ed25519 = k.secret[0..32].* };
        },
        // `secret` is the RSAPrivateKey (PKCS#1) DER in either encoding.
        .rsa => {
            const kp = try gpa.create(rsa.KeyPair);
            errdefer {
                std.crypto.secureZero(u8, std.mem.asBytes(kp));
                gpa.destroy(kp);
            }
            rsa.SecretKey.fromDer(&kp.secret_key, k.secret) catch return error.MalformedKey;
            kp.public_key = kp.secret_key.publicKey();
            out.rsa_key = kp;
            out.key = .{ .rsa = kp };
        },
        inline .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => |tag| {
            const M = x509.MlDsa.Impl(@field(x509.MlDsa, @tagName(tag)));
            const form = k.pq_form orelse return error.MalformedKey;
            if (form == .expanded) return error.UnsupportedKey; // see the file header
            if (k.secret.len != M.seed_length) return error.MalformedKey;
            const kp = try gpa.create(M.KeyPair);
            errdefer {
                std.crypto.secureZero(u8, std.mem.asBytes(kp));
                gpa.destroy(kp);
            }
            try burn.run(@field(mldsa_key_burn, @tagName(tag)), Error!void, expandMlDsa, .{ M, kp, &k });
            out.mldsa_key = @unionInit(MlDsaOwned, @tagName(tag), kp);
            out.key = switch (tag) {
                .ml_dsa_44 => .{ .mldsa44 = &kp.secret_key },
                .ml_dsa_65 => .{ .mldsa65 = &kp.secret_key },
                .ml_dsa_87 => .{ .mldsa87 = &kp.secret_key },
                else => comptime unreachable,
            };
        },
        else => return error.UnsupportedKey,
    }
}

/// std's ML-DSA key pair from the seed, into `kp`; a `both` key's expanded
/// half must be the seed's (as `jwt`'s and `tlsserver`'s loaders check).
fn expandMlDsa(comptime M: type, kp: *M.KeyPair, k: *const keycodec.PrivateKey) Error!void {
    const keys = M.newKeyFromSeed(k.secret[0..M.seed_length]);
    kp.* = .{ .public_key = keys.pk, .secret_key = keys.sk };
    if (k.pq_form.? == .both) {
        if (k.expanded.len != M.SecretKey.encoded_length) return error.MalformedKey;
        var own = kp.secret_key.toBytes();
        defer std.crypto.secureZero(u8, &own);
        if (!std.crypto.timing_safe.eql([M.SecretKey.encoded_length]u8, own, k.expanded[0..M.SecretKey.encoded_length].*))
            return error.MalformedKey;
    }
}

fn encryptedKey(text: []const u8, password: ?[]const u8, der_buf: []u8) Error!keycodec.PrivateKey {
    const pw = password orelse return error.PasswordRequired;
    return keycodec.parseEncryptedPrivateKeyPem(text, pw, der_buf, .{}) catch |e| switch (e) {
        error.IncorrectPasswordOrCorrupt => error.IncorrectPassword,
        error.KdfParamsTooLarge => error.KeyDerivationTooExpensive,
        error.InvalidPem => error.InvalidPem,
        error.MissingKey => error.MissingPrivateKey,
        error.UnsupportedAlgorithm, error.UnsupportedEncryption, error.UnsupportedFormat => error.UnsupportedKey,
        else => error.MalformedKey,
    };
}

fn matches(kp: *const ClientKeyPair, spki: x509.Spki) Error!void {
    switch (kp.key) {
        .ecdsa_secp256r1_sha256 => |s| try ecMatches(EcdsaP256, &x509.safe.oid_prime256v1, s, spki),
        .ecdsa_secp384r1_sha384 => |s| try ecMatches(EcdsaP384, &x509.safe.oid_secp384r1, s, spki),
        .ed25519 => |seed| {
            if (!spki.algorithmIs(&x509.safe.oid_ed25519)) return error.KeyMismatch;
            var pair = Ed25519.KeyPair.generateDeterministic(seed) catch return error.MalformedKey;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&pair));
            if (!std.mem.eql(u8, spki.key_bits, &pair.public_key.toBytes())) return error.KeyMismatch;
        },
        .rsa => |k| {
            if (!spki.algorithmIs(&x509.safe.oid_rsa_encryption)) return error.KeyMismatch;
            const cert_key = rsa.PublicKey.fromDer(spki.der) catch return error.MalformedCertificate;
            if (!k.public_key.equal(&cert_key)) return error.KeyMismatch;
        },
        // The public key is the expanded pair's (derived from the seed).
        .mldsa44, .mldsa65, .mldsa87 => {
            const set = x509.MlDsa.map.get(spki.algorithm_oid) orelse return error.KeyMismatch;
            switch (kp.mldsa_key) {
                .none => unreachable,
                inline else => |pair, tag| {
                    if (set != @field(x509.MlDsa, @tagName(tag))) return error.KeyMismatch;
                    if (!std.mem.eql(u8, spki.key_bits, &pair.public_key.toBytes())) return error.KeyMismatch;
                },
            }
        },
        // A pair loaded from PEM holds its key; a signer's key is elsewhere.
        .external => unreachable,
    }
}

fn ecMatches(comptime E: type, curve_oid: []const u8, scalar: [E.SecretKey.encoded_length]u8, spki: x509.Spki) Error!void {
    if (!spki.algorithmIs(&x509.safe.oid_ec_public_key)) return error.KeyMismatch;
    const named = spki.namedCurveOid() orelse return error.KeyMismatch;
    if (!std.mem.eql(u8, named, curve_oid)) return error.KeyMismatch;
    const cert_point = E.PublicKey.fromSec1(spki.key_bits) catch return error.MalformedCertificate;
    const sk = E.SecretKey.fromBytes(scalar) catch return error.MalformedKey;
    var pair = E.KeyPair.fromSecretKey(sk) catch return error.MalformedKey;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pair));
    if (!std.mem.eql(u8, &pair.public_key.toUncompressedSec1(), &cert_point.toUncompressedSec1())) return error.KeyMismatch;
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

fn derToPem(buf: []u8, label: []const u8, der: []const u8) []const u8 {
    return keycodec.pem.encode(buf, label, der) catch unreachable;
}

test "ClientKeyPair: P-256, P-384, Ed25519 keys as PEM and as DER, matched against the leaf" {
    // The EC keys are SEC1 DER, the Ed25519 one PKCS#8.
    const cases = [_]struct { chain: []const u8, key_der: []const u8, label: []const u8, tag: std.meta.Tag(PrivateKey) }{
        .{ .chain = @embedFile("testdata/client-p256.pem"), .key_der = @embedFile("testdata/client-p256.key.der"), .label = "EC PRIVATE KEY", .tag = .ecdsa_secp256r1_sha256 },
        .{ .chain = @embedFile("testdata/client-p384.pem"), .key_der = @embedFile("testdata/client-p384.key.der"), .label = "EC PRIVATE KEY", .tag = .ecdsa_secp384r1_sha384 },
        .{ .chain = @embedFile("testdata/client-ed25519.pem"), .key_der = @embedFile("testdata/client-ed25519.key.der"), .label = "PRIVATE KEY", .tag = .ed25519 },
    };
    for (cases) |c| {
        var pem_buf: [4096]u8 = undefined;
        const key_pem = derToPem(&pem_buf, c.label, c.key_der);
        for ([_][]const u8{ key_pem, c.key_der }) |key_text| {
            var kp: ClientKeyPair = undefined;
            try kp.fromPem(testing.allocator, c.chain, key_text, null);
            defer kp.deinit(testing.allocator);
            try testing.expectEqual(c.tag, std.meta.activeTag(kp.key));
            const auth = kp.clientAuth();
            try testing.expect(auth.certificate_chain.len >= 1);
            try testing.expect(auth.key == &kp.key);
        }
    }
}

test "ClientKeyPair: an encrypted PKCS#8 key needs its password" {
    const chain = @embedFile("testdata/client-p256.pem");
    const plain = try keycodec.parsePrivateKeyDer(@embedFile("testdata/client-p256.key.der"));
    var prng: std.Random.DefaultPrng = .init(7);
    var enc_buf: [4096]u8 = undefined;
    const enc_pem = try keycodec.writeEncryptedPrivateKeyPem(&enc_buf, plain, "s3cret", prng.random(), .{});
    {
        var kp: ClientKeyPair = undefined;
        try kp.fromPem(testing.allocator, chain, enc_pem, "s3cret");
        kp.deinit(testing.allocator);
    }
    var kp: ClientKeyPair = undefined;
    try testing.expectError(error.PasswordRequired, kp.fromPem(testing.allocator, chain, enc_pem, null));
    try testing.expectError(error.IncorrectPassword, kp.fromPem(testing.allocator, chain, enc_pem, "wrong"));
}

test "ClientKeyPair: a key of another certificate, no certificate, no key, garbage" {
    const p256_chain = @embedFile("testdata/client-p256.pem");
    const p384_key = @embedFile("testdata/client-p384.key.der");
    const ed_key = @embedFile("testdata/client-ed25519.key.der");
    var kp: ClientKeyPair = undefined;
    try testing.expectError(error.KeyMismatch, kp.fromPem(testing.allocator, p256_chain, p384_key, null));
    try testing.expectError(error.KeyMismatch, kp.fromPem(testing.allocator, p256_chain, ed_key, null));
    try testing.expectError(error.KeyMismatch, kp.fromPem(testing.allocator, @embedFile("testdata/leaf.pem"), @embedFile("testdata/client-p256.key.der"), null));
    try testing.expectError(error.MissingCertificate, kp.fromPem(testing.allocator, "no pem here", p384_key, null));
    try testing.expectError(error.MissingPrivateKey, kp.fromPem(testing.allocator, p256_chain, "no key here", null));
    try testing.expectError(error.InvalidPem, kp.fromPem(testing.allocator, p256_chain, "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n", null));
}

test "ClientKeyPair: an RSA key (PKCS#1 PEM) with its certificate, and in one combined file" {
    const chain = @embedFile("testdata/client-rsa.pem");
    const key = @embedFile("testdata/client-rsa.key.pem");
    var kp: ClientKeyPair = undefined;
    try kp.fromPem(testing.allocator, chain, key, null);
    try testing.expect(kp.key == .rsa and kp.rsa_key != null);
    kp.deinit(testing.allocator);
    // One file with the key and the certificate serves for both.
    const both = key ++ chain;
    try kp.fromPem(testing.allocator, both, both, null);
    try testing.expectEqual(@as(usize, 1), kp.chain.len);
    kp.deinit(testing.allocator);
    try testing.expectError(error.KeyMismatch, kp.fromPem(testing.allocator, @embedFile("testdata/client-p256.pem"), key, null));
    // Another RSA key for the same certificate.
    try testing.expectError(error.KeyMismatch, kp.fromPem(testing.allocator, chain, @embedFile("testdata/other-rsa.key.pem"), null));
}

test "ClientKeyPair: another Ed25519 key for an Ed25519 certificate; a damaged certificate in the chain" {
    // PKCS#8 Ed25519 (RFC 8410) around a seed that is not the certificate's.
    const other_ed = [_]u8{ 0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20 } ++ @as([32]u8, @splat(0x42));
    var kp: ClientKeyPair = undefined;
    try testing.expectError(error.KeyMismatch, kp.fromPem(testing.allocator, @embedFile("testdata/client-ed25519.pem"), &other_ed, null));
    // The leaf is fine, the second CERTIFICATE block is not a certificate.
    const chain = @embedFile("testdata/client-p256.pem") ++ "-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n";
    try testing.expectError(error.MalformedCertificate, kp.fromPem(testing.allocator, chain, @embedFile("testdata/client-p256.key.der"), null));
}

test "ClientKeyPair: allocation failure at every point leaks nothing" {
    const chain = @embedFile("testdata/client-p256.pem");
    const key = @embedFile("testdata/client-p256.key.der");
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn f(gpa: std.mem.Allocator, c: []const u8, k: []const u8) !void {
            var kp: ClientKeyPair = undefined;
            try kp.fromPem(gpa, c, k, null);
            kp.deinit(gpa);
        }
    }.f, .{ chain, key });
}

/// The certificate's DER with the first occurrence of `from` replaced by `to`
/// (same length): a certificate whose key is the right bytes under another
/// algorithm. Its signature no longer verifies, which loading does not check.
fn patchedCertPem(buf: []u8, der_buf: []u8, pem_text: []const u8, from: []const u8, to: []const u8) ![]const u8 {
    var it: keycodec.pem.Iterator = .init(pem_text);
    const der = try (try it.next()).?.decode(der_buf);
    const at = std.mem.indexOf(u8, der, from) orelse return error.TestUnexpectedResult;
    @memcpy(der[at..][0..to.len], to);
    return keycodec.pem.encode(buf, "CERTIFICATE", der);
}

test "ClientKeyPair: the right key bits under another algorithm do not match" {
    var pem_buf: [4096]u8 = undefined;
    var der_buf: [2048]u8 = undefined;
    var kp: ClientKeyPair = undefined;
    // Ed25519 (1.3.101.112) relabelled X25519 (1.3.101.110).
    const x25519_cert = try patchedCertPem(&pem_buf, &der_buf, @embedFile("testdata/client-ed25519.pem"), &.{ 0x06, 0x03, 0x2b, 0x65, 0x70 }, &.{ 0x06, 0x03, 0x2b, 0x65, 0x6e });
    try testing.expectError(error.KeyMismatch, kp.fromPem(testing.allocator, x25519_cert, @embedFile("testdata/client-ed25519.key.der"), null));
    // id-ecPublicKey (1.2.840.10045.2.1) relabelled 1.2.840.10045.2.2, the
    // P-256 parameters kept.
    const ec_cert = try patchedCertPem(&pem_buf, &der_buf, @embedFile("testdata/client-p256.pem"), &.{ 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 }, &.{ 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x02 });
    try testing.expectError(error.KeyMismatch, kp.fromPem(testing.allocator, ec_cert, @embedFile("testdata/client-p256.key.der"), null));
}

// ── mutation 2026-12-03: ML-DSA client keys ────────────────────────────────

/// An allocator that, for every `free` of exactly `watch` bytes, notes
/// whether the memory is all zero at that moment -- what a heap scan after
/// the free would find. A key pair freed without its wipe shows up here.
const FreeCheck = @import("testkit").WipeSpy;

/// DER built bottom-up into one buffer: each `tlv` appends its element and
/// returns it; the parts it wraps are earlier, disjoint slices.
const DerBuf = @import("testkit").der.Buf(16384);

const mldsa44_oid = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11 };
const mldsa65_oid = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
const mldsa87_oid = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13 };

/// A certificate (v3, no extensions) for the key `key_bits` under the
/// algorithm `oid`; the signature is a placeholder, loading does not check it.
fn mldsaCertDer(d: *DerBuf, oid: []const u8, key_bits: []const u8) []const u8 {
    const ecdsa_oid = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
    const cn_oid = [_]u8{ 0x55, 0x04, 0x03 };
    const version = [_]u8{ 0xa0, 0x03, 0x02, 0x01, 0x02 };
    const serial = [_]u8{ 0x02, 0x01, 0x01 };
    const zero = [_]u8{0};
    const placeholder_sig = [_]u8{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };
    const spki = d.tlv(0x30, &.{ d.tlv(0x30, &.{d.tlv(0x06, &.{oid})}), d.tlv(0x03, &.{ &zero, key_bits }) });
    const sigalg = d.tlv(0x30, &.{d.tlv(0x06, &.{&ecdsa_oid})});
    const cn = d.tlv(0x30, &.{d.tlv(0x31, &.{d.tlv(0x30, &.{ d.tlv(0x06, &.{&cn_oid}), d.tlv(0x0c, &.{"t"}) })})});
    const time = d.tlv(0x17, &.{"250101000000Z"});
    const validity = d.tlv(0x30, &.{ time, time });
    const tbs = d.tlv(0x30, &.{ &version, &serial, sigalg, cn, validity, cn, spki });
    return d.tlv(0x30, &.{ tbs, sigalg, d.tlv(0x03, &.{ &zero, &placeholder_sig }) });
}

/// PKCS#8 (RFC 9881) of an ML-DSA key: the seed alone (`expanded` empty) or
/// OpenSSL's `both` (seed and expanded key).
fn mldsaKeyDer(d: *DerBuf, oid: []const u8, seed: []const u8, expanded: []const u8) []const u8 {
    const version = [_]u8{ 0x02, 0x01, 0x00 };
    const seed_tag = [_]u8{ 0x80, 0x20 };
    const inner = if (expanded.len == 0)
        d.tlv(0x04, &.{ &seed_tag, seed })
    else
        d.tlv(0x04, &.{d.tlv(0x30, &.{ d.tlv(0x04, &.{seed}), d.tlv(0x04, &.{expanded}) })});
    return d.tlv(0x30, &.{ &version, d.tlv(0x30, &.{d.tlv(0x06, &.{oid})}), inner });
}

const M44 = x509.MlDsa.Impl(.ml_dsa_44);

test "mutation 2026-12-03: an ML-DSA client key loads from its seed; wipeKey zeroes the heap pair before freeing it and leaves no pointer behind" {
    const seed: [32]u8 = @splat(0x11);
    const keys = M44.newKeyFromSeed(&seed);
    var cd: DerBuf = .{};
    const cert = mldsaCertDer(&cd, &mldsa44_oid, &keys.pk.toBytes());
    var pem_buf: [4096]u8 = undefined;
    const cert_pem = derToPem(&pem_buf, "CERTIFICATE", cert);
    var kd: DerBuf = .{};
    const key_der = mldsaKeyDer(&kd, &mldsa44_oid, &seed, "");

    var chk: FreeCheck = .{ .child = testing.allocator, .watch_len = @sizeOf(M44.KeyPair) };
    const gpa = chk.allocator();
    var kp: ClientKeyPair = undefined;
    try kp.fromPem(gpa, cert_pem, key_der, null);
    try testing.expect(kp.key == .mldsa44);
    try testing.expect(kp.mldsa_key == .ml_dsa_44);
    // The key signs what the certificate's key verifies.
    const sig = try kp.mldsa_key.ml_dsa_44.sign("msg", null);
    try sig.verify("msg", keys.pk);
    // wipeKey: the pair is freed and no pointer to it stays (a second wipe,
    // `deinit`'s, must find nothing to free).
    kp.wipeKey(gpa);
    try testing.expect(kp.mldsa_key == .none);
    try testing.expectEqual(@as(usize, 1), chk.frees());
    // The memory was all zero when it went back to the allocator.
    try testing.expectEqual(@as(usize, 0), chk.dirty_frees);
    kp.deinit(gpa);
    try testing.expectEqual(@as(usize, 1), chk.frees());
}

test "mutation 2026-12-03: an ML-DSA both-form key whose expanded half is not the seed's is MalformedKey, the heap pair wiped and freed; the genuine one loads" {
    const seed: [32]u8 = @splat(0x22);
    const other_seed: [32]u8 = @splat(0x23);
    const keys = M44.newKeyFromSeed(&seed);
    const genuine = keys.sk.toBytes();
    const foreign = M44.newKeyFromSeed(&other_seed).sk.toBytes();
    var cd: DerBuf = .{};
    const cert = mldsaCertDer(&cd, &mldsa44_oid, &keys.pk.toBytes());
    var pem_buf: [4096]u8 = undefined;
    const cert_pem = derToPem(&pem_buf, "CERTIFICATE", cert);

    var chk: FreeCheck = .{ .child = testing.allocator, .watch_len = @sizeOf(M44.KeyPair) };
    const gpa = chk.allocator();
    var kp: ClientKeyPair = undefined;
    {
        var kd: DerBuf = .{};
        const key_der = mldsaKeyDer(&kd, &mldsa44_oid, &seed, &genuine);
        try kp.fromPem(gpa, cert_pem, key_der, null);
        try testing.expect(kp.mldsa_key == .ml_dsa_44);
        kp.deinit(gpa);
        try testing.expectEqual(@as(usize, 1), chk.frees());
        try testing.expectEqual(@as(usize, 0), chk.dirty_frees);
    }
    {
        var kd: DerBuf = .{};
        const key_der = mldsaKeyDer(&kd, &mldsa44_oid, &seed, &foreign);
        try testing.expectError(error.MalformedKey, kp.fromPem(gpa, cert_pem, key_der, null));
        // The pair made for the check was freed (no leak: `testing.allocator`
        // would also say so) and was all zero when it was.
        try testing.expectEqual(@as(usize, 2), chk.frees());
        try testing.expectEqual(@as(usize, 0), chk.dirty_frees);
    }
}

test "mutation 2026-12-03: an ML-DSA key matches its leaf by parameter set and by key bits" {
    const seed: [32]u8 = @splat(0x33);
    const other_seed: [32]u8 = @splat(0x34);
    const pk = M44.newKeyFromSeed(&seed).pk.toBytes();
    const other_pk = M44.newKeyFromSeed(&other_seed).pk.toBytes();
    var kd: DerBuf = .{};
    const key_der = mldsaKeyDer(&kd, &mldsa44_oid, &seed, "");
    var pem_buf: [4096]u8 = undefined;
    var kp: ClientKeyPair = undefined;
    // The right key under the right parameter set: loads.
    {
        var cd: DerBuf = .{};
        try kp.fromPem(testing.allocator, derToPem(&pem_buf, "CERTIFICATE", mldsaCertDer(&cd, &mldsa44_oid, &pk)), key_der, null);
        kp.deinit(testing.allocator);
    }
    // The same key bits labelled ML-DSA-65: another parameter set.
    {
        var cd: DerBuf = .{};
        try testing.expectError(error.KeyMismatch, kp.fromPem(testing.allocator, derToPem(&pem_buf, "CERTIFICATE", mldsaCertDer(&cd, &mldsa65_oid, &pk)), key_der, null));
    }
    // The right parameter set, another key.
    {
        var cd: DerBuf = .{};
        try testing.expectError(error.KeyMismatch, kp.fromPem(testing.allocator, derToPem(&pem_buf, "CERTIFICATE", mldsaCertDer(&cd, &mldsa44_oid, &other_pk)), key_der, null));
    }
}

test "mutation 2026-12-03: keycodec's seed and expanded-key lengths are std's, so loadKey's own length checks can never fire" {
    // `loadKey` re-checks `k.secret.len == M.seed_length` and `expandMlDsa`
    // `k.expanded.len == M.SecretKey.encoded_length`; `keycodec` has
    // already refused any other length (parsePq), for as long as the two
    // agree on these numbers.
    inline for (.{ .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 }) |tag| {
        const M = x509.MlDsa.Impl(@field(x509.MlDsa, @tagName(tag)));
        const a = @field(keycodec.Algorithm, @tagName(tag));
        try testing.expectEqual(@as(?usize, M.seed_length), a.secretLen());
        try testing.expectEqual(@as(?usize, M.SecretKey.encoded_length), a.expandedLen());
    }
    // And keycodec does refuse them (a DER that does not parse is no key at all here): a seed of 31 octets, an expanded half of the wrong size.
    const seed: [32]u8 = @splat(0x44);
    var kd: DerBuf = .{};
    const short_seed = mldsaKeyDer(&kd, &mldsa44_oid, seed[0..31], "");
    var kp: ClientKeyPair = undefined;
    var cd: DerBuf = .{};
    var pem_buf: [4096]u8 = undefined;
    const pk = M44.newKeyFromSeed(&seed).pk.toBytes();
    const cert_pem = derToPem(&pem_buf, "CERTIFICATE", mldsaCertDer(&cd, &mldsa44_oid, &pk));
    try testing.expectError(error.MissingPrivateKey, kp.fromPem(testing.allocator, cert_pem, short_seed, null));
    var kd2: DerBuf = .{};
    const short_both = mldsaKeyDer(&kd2, &mldsa44_oid, &seed, &@as([100]u8, @splat(1)));
    try testing.expectError(error.MissingPrivateKey, kp.fromPem(testing.allocator, cert_pem, short_both, null));
}

test "STACKPROBE: ClientKeyPair.fromPem leaves no EC scalar on the dead stack" {
    const sp = @import("testkit").stackprobe;
    try sp.skipUnlessOptimized();
    const P = sp.Probe(.{ .window = 256 * 1024 });
    const S = struct {
        var pair: ClientKeyPair = undefined;
        fn load(chain: []const u8, key: []const u8) void {
            ClientKeyPair.fromPem(&pair, testing.allocator, chain, key, null) catch unreachable;
            pair.deinit(testing.allocator);
        }
    };
    inline for (.{ "p256", "p384" }, .{ 32, 48 }) |curve, n| {
        const der = @embedFile("testdata/client-" ++ curve ++ ".key.der");
        // SEC1: SEQUENCE { INTEGER 1, OCTET STRING scalar, ... }.
        const at = std.mem.find(u8, der, &.{ 0x02, 0x01, 0x01, 0x04, n }).? + 5;
        var buf: [1024]u8 = undefined;
        const pem_text = derToPem(&buf, "EC PRIVATE KEY", der);
        const chain = @embedFile("testdata/client-" ++ curve ++ ".pem");
        _ = try P.run("fromPem " ++ curve ++ " DER", S.load, .{ chain, der }, &.{der[at..][0..n]}, .{});
        _ = try P.run("fromPem " ++ curve ++ " PEM", S.load, .{ chain, pem_text }, &.{der[at..][0..n]}, .{});
    }
}

// ReleaseSafe's frames are far deeper than the other modes' (an EC scalar was
// left below a 64 KiB burn there, 2026-12-28), so this runs there too, with
// the burn as shipped and cut to four fifths (reach * 5 <= burn * 4).
test "STACKPROBE: key_burn covers every key kind of fromPem with a quarter to spare" {
    if (@import("builtin").mode == .debug) return error.SkipZigTest;
    const sp = @import("testkit").stackprobe;
    // Past the deepest ML-DSA expansion burn (1280 KiB).
    const P = sp.Probe(.{ .window = 1536 * 1024, .repeats = 1 });
    const S = struct {
        var pair: ClientKeyPair = undefined;
        fn load(chain: []const u8, key: []const u8, password: ?[]const u8) void {
            ClientKeyPair.fromPem(&pair, std.heap.page_allocator, chain, key, password) catch unreachable; // global-alloc-ok: freed by the line below
            pair.deinit(std.heap.page_allocator); // global-alloc-ok: the fixture above
        }
    };
    const p256_der = @embedFile("testdata/client-p256.key.der");
    var prng: std.Random.DefaultPrng = .init(7);
    var enc_buf: [4096]u8 = undefined;
    const enc_pem = try keycodec.writeEncryptedPrivateKeyPem(&enc_buf, try keycodec.parsePrivateKeyDer(p256_der), "s3cret", prng.random(), .{});
    var pem_buf: [3][1024]u8 = undefined;
    const Case = struct { name: []const u8, chain: []const u8, key: []const u8, password: ?[]const u8 = null, secret: []const u8 };
    const p384_der = @embedFile("testdata/client-p384.key.der");
    const ed_der = @embedFile("testdata/client-ed25519.key.der");
    const p256_scalar = p256_der[std.mem.find(u8, p256_der, &.{ 0x02, 0x01, 0x01, 0x04, 32 }).? + 5 ..][0..32];
    const p384_scalar = p384_der[std.mem.find(u8, p384_der, &.{ 0x02, 0x01, 0x01, 0x04, 48 }).? + 5 ..][0..48];
    // RSA: the last octets of the DER are the CRT coefficient's.
    var rsa_buf: [4096]u8 = undefined;
    var rsa_it: keycodec.pem.Iterator = .init(@embedFile("testdata/client-rsa.key.pem"));
    const rsa_der = try (try rsa_it.next()).?.decode(&rsa_buf);
    var mldsa_cert: [2]DerBuf = .{ .{}, .{} };
    var mldsa_pem: [2][12 * 1024]u8 = undefined;
    var mldsa_key: [2]DerBuf = .{ .{}, .{} };
    const seed: [32]u8 = .{ 0x6d, 0x6c, 0x2d, 0x64, 0x73, 0x61, 0x20, 0x70, 0x72, 0x6f, 0x62, 0x65, 0x20, 0x73, 0x65, 0x65, 0x64, 0x20, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x41, 0x42, 0x43, 0x44, 0x45 };
    var cases: [8]Case = .{
        .{ .name = "p256 DER", .chain = @embedFile("testdata/client-p256.pem"), .key = p256_der, .secret = p256_scalar },
        .{ .name = "p256 PEM", .chain = @embedFile("testdata/client-p256.pem"), .key = derToPem(&pem_buf[0], "EC PRIVATE KEY", p256_der), .secret = p256_scalar },
        .{ .name = "p256 encrypted", .chain = @embedFile("testdata/client-p256.pem"), .key = enc_pem, .password = "s3cret", .secret = p256_scalar },
        .{ .name = "p384 PEM", .chain = @embedFile("testdata/client-p384.pem"), .key = derToPem(&pem_buf[1], "EC PRIVATE KEY", p384_der), .secret = p384_scalar },
        .{ .name = "ed25519 PEM", .chain = @embedFile("testdata/client-ed25519.pem"), .key = derToPem(&pem_buf[2], "PRIVATE KEY", ed_der), .secret = ed_der[ed_der.len - 32 ..] },
        .{ .name = "rsa PEM", .chain = @embedFile("testdata/client-rsa.pem"), .key = @embedFile("testdata/client-rsa.key.pem"), .secret = rsa_der[rsa_der.len - 64 ..] },
        undefined,
        undefined,
    };
    // ML-DSA: the smallest and the largest set (seed form, RFC 9881).
    inline for (.{ .{ 6, MlDsa44, mldsa44_oid, "mldsa44" }, .{ 7, MlDsa87, mldsa87_oid, "mldsa87" } }, 0..) |m, i| {
        const pk = m[1].newKeyFromSeed(&seed).pk.toBytes();
        const oid = m[2];
        const chain = derToPem(&mldsa_pem[i], "CERTIFICATE", mldsaCertDer(&mldsa_cert[i], &oid, &pk));
        const key = mldsaKeyDer(&mldsa_key[i], &oid, &seed, "");
        cases[m[0]] = .{ .name = m[3], .chain = chain, .key = key, .secret = &seed };
    }
    defer burn.probe_four_fifths = false;
    var failed: usize = 0;
    for ([_]bool{ false, true }) |short| {
        burn.probe_four_fifths = short;
        for (cases) |c| {
            _ = P.run("fromPem", S.load, .{ c.chain, c.key, c.password }, &.{c.secret}, .{}) catch {
                std.debug.print("    the case above: {s}, burn {s}\n", .{ c.name, if (short) "four fifths" else "as shipped" });
                failed += 1;
            };
        }
    }
    try testing.expectEqual(@as(usize, 0), failed);
}

test "mutation 2026-12-15: ecMatches refuses a leaf with no named curve, a point off the curve and a scalar that is no key, each with its own error" {
    inline for (.{ "p256", "p384" }, .{ 32, 48 }, .{ EcdsaP256, EcdsaP384 }, .{ &x509.safe.oid_prime256v1, &x509.safe.oid_secp384r1 }) |curve, n, E, oid| {
        const chain_pem = @embedFile("testdata/client-" ++ curve ++ ".pem");
        const der = @embedFile("testdata/client-" ++ curve ++ ".key.der");
        var buf: [1024]u8 = undefined;
        var kp: ClientKeyPair = undefined;
        try kp.fromPem(testing.allocator, chain_pem, derToPem(&buf, "EC PRIVATE KEY", der), null);
        defer kp.deinit(testing.allocator);
        const spki = try x509.spkiOf(kp.chain[0]);
        // SEC1: SEQUENCE { INTEGER 1, OCTET STRING scalar, ... }.
        const scalar = der[std.mem.find(u8, der, &.{ 0x02, 0x01, 0x01, 0x04, n }).? + 5 ..][0..n].*;
        try ecMatches(E, oid, scalar, spki);
        // RFC 5480 §2.1.1: a leaf that names no curve cannot be compared.
        var no_curve = spki;
        no_curve.parameters = null;
        try testing.expectError(error.KeyMismatch, ecMatches(E, oid, scalar, no_curve));
        // (0, 0) is on neither curve (y^2 = 0, x^3 - 3x + b = b != 0): the certificate is malformed.
        var origin: [1 + 2 * n]u8 = @splat(0);
        origin[0] = 0x04;
        var off_curve = spki;
        off_curve.key_bits = &origin;
        try testing.expectError(error.MalformedCertificate, ecMatches(E, oid, scalar, off_curve));
        // The scalar 0 is no private key (SEC 1 §2.3.6: 1 <= d < n).
        try testing.expectError(error.MalformedKey, ecMatches(E, oid, @as([n]u8, @splat(0)), spki));
    }
}
