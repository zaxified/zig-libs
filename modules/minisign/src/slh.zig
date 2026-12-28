// SPDX-License-Identifier: MIT
//! SLH-DSA-SHA2-128s (FIPS 205) keys and signatures as minisign 2.0 writes
//! them (algorithm "SL"), over the sibling `slhdsa`.
//!
//! - Public and secret key files have the Ed25519 layout and sizes (42 and
//!   158 raw bytes) with `sig_alg = "SL"`; the 64-byte secret key is
//!   `SK.seed || SK.prf || PK.seed || PK.root`.
//! - A secret key's checksum is written and checked for an unencrypted file
//!   too, unlike Ed25519's.
//! - A signature file has three lines: `untrusted comment: ...`,
//!   base64(`"SL" || key_number(8) || signature(7856)`) and
//!   `trusted comment: ...`. There is no global signature line: the one
//!   signature covers `SHA-256(file) || trusted_comment`, with the context
//!   string "minisign", and is hedged.
//!
//! Format facts from jedisct1/minisign 2.0.1 `minisign.h`/`minisign.c` (ISC);
//! see `../NOTICE`. The Ed25519 functions of this module do not accept "SL"
//! keys, and these do not accept Ed25519 keys.

const std = @import("std");
const entropy = @import("entropy");
const slhdsa = @import("slhdsa");
const m = @import("root.zig");
const burn = @import("burn.zig");
const secret = @import("secret.zig");

const Impl = slhdsa.SlhDsaSha2_128s;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const sig_alg: [2]u8 = "SL".*;
/// The FIPS 205 context string minisign signs under.
pub const context = "minisign";
pub const public_key_length = Impl.public_key_length; // 32
pub const secret_key_length = Impl.secret_key_length; // 64
pub const signature_length = Impl.signature_length; // 7856
/// SHA-256 of the signed file.
pub const digest_length = Sha256.digest_length;

pub const default_signature_comment = "signature from minisign2 secret key";
pub const default_secret_key_comment = "minisign2 encrypted secret key";
pub const public_key_comment_prefix = "minisign2 public key ";

comptime {
    std.debug.assert(public_key_length == m.public_key_length);
    std.debug.assert(secret_key_length == m.secret_key_length);
}

// ── public key ───────────────────────────────────────────────────────────────

/// `m.parsePublicKeyFile` for an "SL" key; `m.writePublicKeyFile` writes one.
pub fn parsePublicKeyFile(text: []const u8) m.FormatError!m.ParsedPublicKey {
    return m.parsePublicKeyFileAlg(text, sig_alg);
}

/// The inline `-P <base64>` form of an "SL" key.
pub fn parsePublicKeyBase64(text: []const u8) m.FormatError!m.RawPublicKey {
    return m.parsePublicKeyBase64Alg(text, sig_alg);
}

// ── signature file ───────────────────────────────────────────────────────────

pub const RawSignature = struct {
    sig_alg: [2]u8,
    key_number: [m.key_number_length]u8,
    signature: [signature_length]u8,

    pub const wire_length = 2 + m.key_number_length + signature_length; // 7866

    pub fn toBytes(self: *const RawSignature) [wire_length]u8 {
        var out: [wire_length]u8 = undefined;
        out[0..2].* = self.sig_alg;
        out[2..10].* = self.key_number;
        out[10..].* = self.signature;
        return out;
    }

    pub fn fromBytes(bytes: *const [wire_length]u8) RawSignature {
        return .{
            .sig_alg = bytes[0..2].*,
            .key_number = bytes[2..10].*,
            .signature = bytes[10..].*,
        };
    }
};

const SignatureCodec = m.Base64Codec(RawSignature.wire_length);

pub const ParsedSignature = struct {
    untrusted_comment: []const u8,
    signature: RawSignature,
    trusted_comment: []const u8,
};

/// Parse a 3-line signature file. The comments are slices into `text`; the
/// trusted comment is validated with `isPrintableComment`.
pub fn parseSignatureFile(text: []const u8) m.FormatError!ParsedSignature {
    var it = std.mem.splitScalar(u8, text, '\n');
    const comment_line = try m.nextLine(&it);
    if (!std.mem.startsWith(u8, comment_line, m.untrusted_comment_prefix))
        return error.MissingUntrustedCommentPrefix;
    const sig_b64 = try m.nextLine(&it);
    var wire: [RawSignature.wire_length]u8 = undefined;
    try SignatureCodec.decodeInto(&wire, sig_b64);
    const signature = RawSignature.fromBytes(&wire);
    if (!std.mem.eql(u8, &signature.sig_alg, &sig_alg)) return error.UnsupportedAlgorithm;

    const trusted_line = try m.nextLine(&it);
    if (!std.mem.startsWith(u8, trusted_line, m.trusted_comment_prefix))
        return error.MissingTrustedCommentPrefix;
    const trusted_comment = trusted_line[m.trusted_comment_prefix.len..];
    if (!m.isPrintableComment(trusted_comment)) return error.UnprintableComment;

    return .{
        .untrusted_comment = comment_line[m.untrusted_comment_prefix.len..],
        .signature = signature,
        .trusted_comment = trusted_comment,
    };
}

pub fn writeSignatureFile(
    w: *std.Io.Writer,
    untrusted_comment: []const u8,
    signature: *const RawSignature,
    trusted_comment: []const u8,
) !void {
    try m.checkComment(untrusted_comment);
    try m.checkComment(trusted_comment);
    if (!m.isPrintableComment(trusted_comment)) return error.UnprintableComment;
    var wire = signature.toBytes();
    var line: [SignatureCodec.encoded_length]u8 = undefined;
    SignatureCodec.encodeInto(&line, &wire);
    try w.print("{s}{s}\n", .{ m.untrusted_comment_prefix, untrusted_comment });
    try w.print("{s}\n", .{&line});
    try w.print("{s}{s}\n", .{ m.trusted_comment_prefix, trusted_comment });
}

// ── key pair and secret key file ─────────────────────────────────────────────

pub const KeyPair = struct {
    key_number: [m.key_number_length]u8,
    slh: Impl.SecretKey,

    /// A fresh key pair into `out`. The seed is fail-closed (`entropy`); the
    /// key number is a public identifier.
    pub fn generate(out: *KeyPair, io: std.Io) void {
        burn.run(burn.codec_burn, void, generateBody, .{ out, io });
    }

    fn generateBody(out: *KeyPair, io: std.Io) void {
        var seed: [3 * Impl.n]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        entropy.fill(io, &seed);
        var kp: Impl.KeyPair = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
        Impl.keyGen(&kp, &seed);
        io.random(&out.key_number);
        out.slh = kp.sk;
    }

    pub fn publicKey(self: *const KeyPair) m.RawPublicKey {
        return .{ .sig_alg = sig_alg, .key_number = self.key_number, .key = self.slh.pk.toBytes() };
    }

    /// The unencrypted (`-W`) secret key struct, checksum filled in (a reader
    /// refuses an "SL" key without it). Write it with `m.writeSecretKeyFile`.
    pub fn toRawSecretKeyPlain(self: *const KeyPair, out: *m.RawSecretKey) void {
        burn.run(burn.codec_burn, void, toRawSecretKeyPlainBody, .{ self, out });
    }

    fn toRawSecretKeyPlainBody(self: *const KeyPair, out: *m.RawSecretKey) void {
        out.* = .{
            .sig_alg = sig_alg,
            .kdf_alg = m.kdf_alg_none,
            .chk_alg = m.chk_alg_blake2b,
            .salt = @splat(0),
            .ops_limit = 0,
            .mem_limit = 0,
            .key_number = self.key_number,
            .secret_key = undefined,
            .checksum = undefined,
        };
        self.slh.toBytes(&out.secret_key);
        secret.computeChecksum(&out.checksum, sig_alg, out.key_number, out.secret_key);
    }

    /// Destroy the secret key; the public half and key number stay.
    pub fn wipe(self: *KeyPair) void {
        std.crypto.secureZero(u8, &self.slh.seed);
        std.crypto.secureZero(u8, &self.slh.prf);
    }
};

/// `m.parseSecretKeyFile` for an "SL" key; `m.writeSecretKeyFile` writes one.
pub fn parseSecretKeyFile(out: *m.ParsedSecretKey, text: []const u8) m.FormatError!void {
    return burn.run(burn.codec_burn, m.FormatError!void, secret.parseSecretKeyFileBody, .{ out, text, sig_alg });
}

/// `m.sealSecretKey` for an "SL" key pair.
pub fn sealSecretKey(
    allocator: std.mem.Allocator,
    out: *m.RawSecretKey,
    key_pair: *const KeyPair,
    password: []const u8,
    salt: [m.salt_length]u8,
    ops_limit: u64,
    mem_limit: usize,
) m.SealSecretKeyError!void {
    return burn.run(burn.kdf_burn, m.SealSecretKeyError!void, sealSecretKeyBody, .{ allocator, out, key_pair, password, salt, ops_limit, mem_limit });
}

fn sealSecretKeyBody(
    allocator: std.mem.Allocator,
    out: *m.RawSecretKey,
    key_pair: *const KeyPair,
    password: []const u8,
    salt: [m.salt_length]u8,
    ops_limit: u64,
    mem_limit: usize,
) m.SealSecretKeyError!void {
    var sk_bytes: [secret_key_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &sk_bytes);
    key_pair.slh.toBytes(&sk_bytes);
    return secret.sealBytes(allocator, out, sig_alg, key_pair.key_number, &sk_bytes, password, salt, ops_limit, mem_limit);
}

/// `m.openSecretKey` for an "SL" key, under the same default cost caps. The
/// checksum is checked for an unencrypted file too (`error.WrongPassword` on a
/// damaged one). The public half is not recomputed from the seed.
pub fn openSecretKey(
    allocator: std.mem.Allocator,
    out: *KeyPair,
    raw: *const m.RawSecretKey,
    password: ?[]const u8,
) m.OpenError!void {
    return openSecretKeyLimited(allocator, out, raw, password, .{});
}

/// `openSecretKey` with explicit cost caps.
// secret-api-ok: `limits` holds public cost caps, not a secret.
pub fn openSecretKeyLimited(
    allocator: std.mem.Allocator,
    out: *KeyPair,
    raw: *const m.RawSecretKey,
    password: ?[]const u8,
    limits: m.SecretKeyLimits,
) m.OpenError!void {
    return burn.run(burn.kdf_burn, m.OpenError!void, openSecretKeyBody, .{ allocator, out, raw, password, limits });
}

fn openSecretKeyBody(
    allocator: std.mem.Allocator,
    out: *KeyPair,
    raw: *const m.RawSecretKey,
    password: ?[]const u8,
    limits: m.SecretKeyLimits,
) m.OpenError!void {
    errdefer std.crypto.secureZero(u8, std.mem.asBytes(out));
    if (!std.mem.eql(u8, &raw.sig_alg, &sig_alg)) return error.UnsupportedSignatureAlgorithm;
    var key_number: [m.key_number_length]u8 = undefined;
    var sk_bytes: [secret_key_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &sk_bytes);
    try secret.unlockBytes(allocator, raw, password, limits, true, &key_number, &sk_bytes);
    out.key_number = key_number;
    Impl.SecretKey.fromBytes(&out.slh, &sk_bytes);
}

// ── sign / verify ────────────────────────────────────────────────────────────

/// SHA-256 of `message`, the digest that is signed. Stream a large file with
/// `std.crypto.hash.sha2.Sha256` and use the `*Digest` functions.
pub fn digest(message: []const u8) [digest_length]u8 {
    var out: [digest_length]u8 = undefined;
    Sha256.hash(message, &out, .{});
    return out;
}

/// The signed bytes: `digest || trusted_comment`. Caller frees.
fn signedBytes(allocator: std.mem.Allocator, file_digest: *const [digest_length]u8, trusted_comment: []const u8) error{OutOfMemory}![]u8 {
    return std.mem.concat(allocator, u8, &.{ file_digest, trusted_comment });
}

/// Sign a file's SHA-256 digest and its trusted comment into `out`, hedged
/// with 16 bytes from `entropy`. Takes on the order of a second or less
/// (SLH-DSA-SHA2-128s signs slowly and verifies fast).
pub fn signDigest(
    allocator: std.mem.Allocator,
    io: std.Io,
    out: *RawSignature,
    key_pair: *const KeyPair,
    file_digest: [digest_length]u8,
    trusted_comment: []const u8,
) (error{OutOfMemory} || m.FormatError)!void {
    try m.checkComment(trusted_comment);
    if (!m.isPrintableComment(trusted_comment)) return error.UnprintableComment;
    const bytes = try signedBytes(allocator, &file_digest, trusted_comment);
    defer allocator.free(bytes);
    var randomness: [Impl.n]u8 = undefined;
    entropy.fill(io, &randomness);
    out.sig_alg = sig_alg;
    out.key_number = key_pair.key_number;
    Impl.sign(&out.signature, bytes, &key_pair.slh, context, randomness) catch unreachable; // context is 8 bytes
}

/// `signDigest` of `message`.
pub fn signFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    out: *RawSignature,
    key_pair: *const KeyPair,
    message: []const u8,
    trusted_comment: []const u8,
) (error{OutOfMemory} || m.FormatError)!void {
    return signDigest(allocator, io, out, key_pair, digest(message), trusted_comment);
}

pub const VerifyError = error{ KeyIdMismatch, UnsupportedAlgorithm, SignatureVerificationFailed, OutOfMemory };

/// Verify a parsed signature (file and trusted comment, one signature) against
/// the file's SHA-256 digest.
pub fn verifyDigest(
    allocator: std.mem.Allocator,
    public_key: m.RawPublicKey,
    file_digest: [digest_length]u8,
    parsed: *const ParsedSignature,
) VerifyError!void {
    if (!std.mem.eql(u8, &public_key.sig_alg, &sig_alg)) return error.UnsupportedAlgorithm;
    if (!std.mem.eql(u8, &parsed.signature.sig_alg, &sig_alg)) return error.UnsupportedAlgorithm;
    if (!std.mem.eql(u8, &parsed.signature.key_number, &public_key.key_number)) return error.KeyIdMismatch;
    const bytes = try signedBytes(allocator, &file_digest, parsed.trusted_comment);
    defer allocator.free(bytes);
    const pk = Impl.PublicKey.fromBytes(public_key.key);
    if (!Impl.verify(&parsed.signature.signature, bytes, pk, context)) return error.SignatureVerificationFailed;
}

/// `verifyDigest` of `message`.
pub fn verifyFile(
    allocator: std.mem.Allocator,
    public_key: m.RawPublicKey,
    message: []const u8,
    parsed: *const ParsedSignature,
) VerifyError!void {
    return verifyDigest(allocator, public_key, digest(message), parsed);
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;
const kat = @import("kat_vectors.zig");
const vec = @import("slh_vectors.zig");

test "minisign 2.0.1 vectors: verify both signatures, refuse a changed file or comment" {
    const gpa = testing.allocator;
    for ([_]struct { pk: []const u8, sig: []const u8, tc: []const u8 }{
        .{ .pk = vec.public_key_file, .sig = vec.signature_file, .tc = "trusted comment test 1" },
        .{ .pk = vec.encrypted_public_key_file, .sig = vec.encrypted_key_signature_file, .tc = "trusted comment test 2" },
    }) |case| {
        const pk = (try parsePublicKeyFile(case.pk)).key;
        var parsed = try parseSignatureFile(case.sig);
        try testing.expectEqualStrings(case.tc, parsed.trusted_comment);
        try verifyFile(gpa, pk, kat.message, &parsed);
        try testing.expectError(error.SignatureVerificationFailed, verifyFile(gpa, pk, "another file", &parsed));
        parsed.trusted_comment = "trusted comment test 3";
        try testing.expectError(error.SignatureVerificationFailed, verifyFile(gpa, pk, kat.message, &parsed));
        parsed.trusted_comment = case.tc;
        parsed.signature.signature[100] ^= 1;
        try testing.expectError(error.SignatureVerificationFailed, verifyFile(gpa, pk, kat.message, &parsed));
        parsed.signature.key_number[0] ^= 1;
        try testing.expectError(error.KeyIdMismatch, verifyFile(gpa, pk, kat.message, &parsed));
    }
}

test "minisign 2.0.1 vectors: open both secret keys, sign, verify, rewrite byte for byte" {
    const gpa = testing.allocator;
    const io = testing.io;
    for ([_]struct { sk: []const u8, pk: []const u8, password: ?[]const u8 }{
        .{ .sk = vec.secret_key_file, .pk = vec.public_key_file, .password = null },
        .{ .sk = vec.encrypted_secret_key_file, .pk = vec.encrypted_public_key_file, .password = vec.password },
    }) |case| {
        const pk = (try parsePublicKeyFile(case.pk)).key;
        var parsed_sk: m.ParsedSecretKey = undefined;
        try parseSecretKeyFile(&parsed_sk, case.sk);
        var kp: KeyPair = undefined;
        try openSecretKey(gpa, &kp, &parsed_sk.key, case.password);
        defer kp.wipe();
        try testing.expectEqual(pk, kp.publicKey());

        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        try m.writeSecretKeyFile(&out.writer, parsed_sk.untrusted_comment, &parsed_sk.key);
        try testing.expectEqualStrings(case.sk, out.written());

        var sig: RawSignature = undefined;
        try signFile(gpa, io, &sig, &kp, "a file", "a comment");
        out.clearRetainingCapacity();
        try writeSignatureFile(&out.writer, default_signature_comment, &sig, "a comment");
        const back = try parseSignatureFile(out.written());
        try verifyFile(gpa, pk, "a file", &back);
    }
}

test "SL secret key: a wrong password and a damaged unencrypted file are refused" {
    const gpa = testing.allocator;
    var parsed: m.ParsedSecretKey = undefined;
    var kp: KeyPair = undefined;
    try parseSecretKeyFile(&parsed, vec.encrypted_secret_key_file);
    try testing.expectError(error.WrongPassword, openSecretKey(gpa, &kp, &parsed.key, "wrong"));
    try testing.expectError(error.PasswordRequired, openSecretKey(gpa, &kp, &parsed.key, null));
    try parseSecretKeyFile(&parsed, vec.secret_key_file);
    parsed.key.secret_key[0] ^= 1;
    try testing.expectError(error.WrongPassword, openSecretKey(gpa, &kp, &parsed.key, null));
}

test "generate, seal, open; SL and Ed25519 readers refuse each other" {
    const gpa = testing.allocator;
    const io = testing.io;
    var kp: KeyPair = undefined;
    KeyPair.generate(&kp, io);
    var raw: m.RawSecretKey = undefined;
    const salt: [m.salt_length]u8 = @splat(7);
    try sealSecretKey(gpa, &raw, &kp, "pw", salt, 32768, 1 << 16);
    var back: KeyPair = undefined;
    try openSecretKey(gpa, &back, &raw, "pw");
    try testing.expectEqual(kp.publicKey(), back.publicKey());
    kp.toRawSecretKeyPlain(&raw);
    try openSecretKey(gpa, &back, &raw, null);

    var ed: m.KeyPair = undefined;
    try testing.expectError(error.UnsupportedSignatureAlgorithm, m.openSecretKey(gpa, &ed, &raw, null));
    ed.toRawSecretKeyPlain(&raw);
    try testing.expectError(error.UnsupportedSignatureAlgorithm, openSecretKey(gpa, &back, &raw, null));

    try testing.expectError(error.UnsupportedAlgorithm, parsePublicKeyFile(kat.unencrypted_public_key_file));
    try testing.expectError(error.UnsupportedAlgorithm, m.parsePublicKeyFile(vec.public_key_file));
    var parsed: m.ParsedSecretKey = undefined;
    try testing.expectError(error.UnsupportedAlgorithm, m.parseSecretKeyFile(&parsed, vec.secret_key_file));
    try testing.expectError(error.UnsupportedAlgorithm, parseSecretKeyFile(&parsed, kat.unencrypted_secret_key_file));
    try testing.expectError(error.WrongLength, m.parseSignatureFile(vec.signature_file));
    try testing.expectError(error.WrongLength, parseSignatureFile(kat.prehashed_signature_file));
}

test "Ed25519 verification refuses a public key labelled SL, at every entry" {
    const gpa = testing.allocator;
    var pk = (try m.parsePublicKeyFile(kat.unencrypted_public_key_file)).key;
    const parsed = try m.parseSignatureFile(kat.prehashed_signature_file);
    const file_digest: [64]u8 = @splat(0); // refused before it is looked at
    try m.verifyMessage(pk, kat.message, parsed.signature);
    pk.sig_alg = sig_alg;
    try testing.expectError(error.UnsupportedAlgorithm, m.verifyMessage(pk, kat.message, parsed.signature));
    try testing.expectError(error.UnsupportedAlgorithm, m.verifyDigest(pk, file_digest, parsed.signature));
    try testing.expectError(error.UnsupportedAlgorithm, m.verifyTrustedComment(gpa, pk, parsed.signature, parsed.trusted_comment, parsed.global_signature));
}

test "SL signature file: a wrong line prefix, algorithm or comment is refused" {
    const gpa = testing.allocator;
    const pk = (try parsePublicKeyFile(vec.public_key_file)).key;
    var parsed = try parseSignatureFile(vec.signature_file);

    const bad_first = try std.mem.concat(gpa, u8, &.{ "x", vec.signature_file });
    defer gpa.free(bad_first);
    try testing.expectError(error.MissingUntrustedCommentPrefix, parseSignatureFile(bad_first));

    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try writeSignatureFile(&out.writer, "u", &parsed.signature, "t");
    const at = std.mem.findLast(u8, out.written(), "trusted comment: ").?;
    out.written()[at] = 'x';
    try testing.expectError(error.MissingTrustedCommentPrefix, parseSignatureFile(out.written()));
    out.written()[at] = 't';
    out.written()[out.written().len - 2] = 0x1b;
    try testing.expectError(error.UnprintableComment, parseSignatureFile(out.written()));

    try testing.expectError(error.EmbeddedNewline, writeSignatureFile(&out.writer, "a\nb", &parsed.signature, "t"));
    try testing.expectError(error.EmbeddedNewline, writeSignatureFile(&out.writer, "u", &parsed.signature, "a\nb"));
    try testing.expectError(error.UnprintableComment, writeSignatureFile(&out.writer, "u", &parsed.signature, "a\x1bb"));

    // The algorithm is checked, not only the key number and the signature bytes.
    parsed.signature.sig_alg = "Ed".*;
    out.clearRetainingCapacity();
    try writeSignatureFile(&out.writer, "u", &parsed.signature, parsed.trusted_comment);
    try testing.expectError(error.UnsupportedAlgorithm, parseSignatureFile(out.written()));
    try testing.expectError(error.UnsupportedAlgorithm, verifyFile(gpa, pk, kat.message, &parsed));
    parsed.signature.sig_alg = sig_alg;
    var ed_pk = pk;
    ed_pk.sig_alg = "Ed".*;
    try testing.expectError(error.UnsupportedAlgorithm, verifyFile(gpa, ed_pk, kat.message, &parsed));
}

test "SL signing refuses a trusted comment it could not write; wipe clears the secret half" {
    var kp: KeyPair = undefined;
    KeyPair.generate(&kp, testing.io);
    var sig: RawSignature = undefined;
    try testing.expectError(error.EmbeddedNewline, signFile(testing.allocator, testing.io, &sig, &kp, "f", "a\nb"));
    try testing.expectError(error.UnprintableComment, signFile(testing.allocator, testing.io, &sig, &kp, "f", "a\x1bb"));
    const before = kp.publicKey();
    kp.wipe();
    try testing.expectEqualSlices(u8, &@as([Impl.n]u8, @splat(0)), &kp.slh.seed);
    try testing.expectEqualSlices(u8, &@as([Impl.n]u8, @splat(0)), &kp.slh.prf);
    try testing.expectEqual(before, kp.publicKey());
}

test "the secret paths shared with root.zig are not part of the module's API" {
    inline for (.{ "parseSecretKeyFileBody", "computeChecksum", "sealBytes", "unlockBytes" }) |name| {
        try testing.expect(!@hasDecl(m, name));
    }
}
