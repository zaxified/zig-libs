// SPDX-License-Identifier: MIT

//! `ssh-mldsa44-ed25519`: the ML-DSA-44 + Ed25519 composite signature
//! OpenSSH signs host and user keys with (first in OpenSSH's signature
//! preference since OpenBSD `myproposal.h` 1.84, 2026-12-03).
//!
//! Sources, read for the wire format (nothing copied):
//!   - draft-miller-sshm-mldsa44-ed25519-composite-sigs-00 (the SSH layer:
//!     key, private key and signature encodings). The draft still names the
//!     algorithm `ssh-mldsa44-ed25519@openssh.com` and gives the ML-DSA
//!     signature as `byte[3309]` (ML-DSA-65's size); OpenSSH uses the IANA
//!     name `ssh-mldsa44-ed25519` (portable 27eaaf0e0, 2026-09-02) and
//!     ML-DSA-44's 2420 bytes (`crypto_api.h` `MLDSA44_SIGBYTES`).
//!   - draft-ietf-lamps-pq-composite-sigs-18 (the composite scheme), as
//!     OpenSSH portable `ssh-mldsa-eddsa.c` 1.7 implements it (portable
//!     7eb0ba1cb, 2026-11-30).
//!
//! Encodings (RFC 4251 types):
//!   public key blob  `string "ssh-mldsa44-ed25519" || string(mldsa_pk[1312] || ed25519_pk[32])`
//!   signature blob   `string "ssh-mldsa44-ed25519" || string(mldsa_sig[2420] || ed25519_sig[64])`
//!   openssh-key-v1   `string name || string pk(1344) || string(mldsa_seed[32] || ed25519_seed[32])`
//!
//! Signing: `M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA44-Ed25519-SHA512"
//! || u8 len(ctx) || ctx || SHA-512(M)`, with `ctx` empty everywhere in SSH;
//! ML-DSA-44 signs `M'` with the label as its FIPS 204 context string,
//! Ed25519 signs `M'` as is. A signature is valid only when BOTH halves
//! verify.
//!
//! ML-DSA-44 is std's (`std.crypto.sign.mldsa.MLDSA44`, the one every module
//! in this collection uses); this file adds no lattice code. Signing is
//! FIPS 204's deterministic variant (`rnd` = 0), the same choice as this
//! module's RFC 6979 ECDSA: a verifier cannot tell it from the hedged one
//! OpenSSH uses, and a session driven by a deterministic `std.Io` stays
//! reproducible. Deterministic ML-DSA gives up the hedged variant's
//! fault-injection margin.

const std = @import("std");
const burn = @import("burn.zig");
const composite = @import("composite.zig");
const messages = @import("messages.zig");

pub const MlDsa44 = std.crypto.sign.mldsa.MLDSA44;
const Ed25519 = std.crypto.sign.Ed25519;
const Sha512 = std.crypto.hash.sha2.Sha512;

/// The algorithm name, also the key-blob type name.
pub const name = "ssh-mldsa44-ed25519";

/// `mldsa_pk || ed25519_pk`: 1312 + 32.
pub const public_length = MlDsa44.PublicKey.encoded_length + Ed25519.PublicKey.encoded_length;
/// `mldsa_sig || ed25519_sig`: 2420 + 64.
pub const signature_length = MlDsa44.Signature.encoded_length + Ed25519.Signature.encoded_length;
/// `mldsa_seed || ed25519_seed`: the private-key field of openssh-key-v1.
pub const seed_length = MlDsa44.seed_length + Ed25519.KeyPair.seed_length;

const mldsa_pk_len = MlDsa44.PublicKey.encoded_length;
const mldsa_sig_len = MlDsa44.Signature.encoded_length;

const prefix = composite.prefix;
const label = "COMPSIG-MLDSA44-Ed25519-SHA512";

const max_context_len = composite.max_context_len;
const MPrime = composite.MPrime(label);
const max_m_prime_len = MPrime.max_len;
const messagePrime = MPrime.build;

comptime {
    std.debug.assert(public_length == 1344);
    std.debug.assert(signature_length == 2484);
    std.debug.assert(seed_length == 64);
}

pub const VerifyError = error{
    /// A half does not decode (an ML-DSA signature whose `z` or hint is out
    /// of range, a non-canonical Ed25519 key) or does not verify.
    SignatureVerificationFailed,
};

/// Verify a raw composite signature (the inner `string` of the signature
/// blob) over `msg` with SSH's empty context.
pub fn verify(public: *const [public_length]u8, sig: *const [signature_length]u8, msg: []const u8) VerifyError!void {
    return verifyWithContext(public, sig, msg, "");
}

/// `verify` with a context string. SSH uses none; this is here for the
/// draft's known-answer vector, which carries one. `ctx` over 255 bytes
/// fails.
pub fn verifyWithContext(public: *const [public_length]u8, sig: *const [signature_length]u8, msg: []const u8, ctx: []const u8) VerifyError!void {
    if (ctx.len > max_context_len) return error.SignatureVerificationFailed;
    var mp_buf: [max_m_prime_len]u8 = undefined;
    const mp = messagePrime(&mp_buf, msg, ctx);

    // Both halves are checked, in the draft's order; either failing fails
    // the whole signature.
    const ml_pk = MlDsa44.PublicKey.fromBytes(public[0..mldsa_pk_len].*) catch return error.SignatureVerificationFailed;
    const ml_sig = MlDsa44.Signature.fromBytes(sig[0..mldsa_sig_len].*) catch return error.SignatureVerificationFailed;
    ml_sig.verifyWithContext(mp, ml_pk, label) catch return error.SignatureVerificationFailed;

    const ed_pk = Ed25519.PublicKey.fromBytes(public[mldsa_pk_len..][0..Ed25519.PublicKey.encoded_length].*) catch
        return error.SignatureVerificationFailed;
    const ed_sig = Ed25519.Signature.fromBytes(sig[mldsa_sig_len..][0..Ed25519.Signature.encoded_length].*);
    ed_sig.verify(mp, ed_pk) catch return error.SignatureVerificationFailed;
}

/// The private-key field of openssh-key-v1 and of the agent protocol (the
/// two seeds) into `out`. False (and `out` zeroed) at any other length.
pub fn privateFromWire(out: *[seed_length]u8, wire: []const u8) bool {
    if (wire.len == seed_length) {
        out.* = wire[0..seed_length].*;
        return true;
    }
    std.crypto.secureZero(u8, out);
    return false;
}

/// The inverse of `privateFromWire`, framed as the `string` it travels in.
// secret-api-ok: writes the key's own bytes where the caller asked for them, no copy
pub fn writePrivate(w: *std.Io.Writer, seed: *const [seed_length]u8) std.Io.Writer.Error!void {
    try messages.writeString(w, seed);
}

/// Whether `public` decodes: any 1312 bytes are an ML-DSA-44 key (FIPS 204
/// pkDecode has no invalid input), so this is about the Ed25519 half, which
/// must be a canonical point.
pub fn validPublic(public: *const [public_length]u8) bool {
    _ = Ed25519.PublicKey.fromBytes(public[mldsa_pk_len..].*) catch return false;
    return true;
}

/// A composite key pair held as OpenSSH holds it: the two 32-byte seeds and
/// the public key. The ML-DSA secret key is expanded from its seed for each
/// signature (on the stack, wiped after; the caller's burn covers the
/// frames), so a loaded key stays 1.4 KiB rather than std's ~50 KiB
/// expanded form.
pub const KeyPair = struct {
    /// `mldsa_seed || ed25519_seed`.
    seed: [seed_length]u8,
    /// `mldsa_pk || ed25519_pk`.
    public_key: [public_length]u8,

    pub const FromSeedError = error{
        /// The Ed25519 seed derives the identity point (practically never).
        InvalidPrivateKey,
    };

    /// Derive the pair from the 64-byte private field (FIPS 204
    /// `ML-DSA.KeyGen_internal(xi)` and RFC 8032 key generation).
    // secret-api-ok: by-value compatibility form; `setFromSeed` is the out-parameter twin and the burned entry (the seed is a pointer here, only the result is by value).
    pub fn fromSeed(seed: *const [seed_length]u8) FromSeedError!KeyPair {
        var out: KeyPair = undefined;
        try out.setFromSeed(seed);
        return out;
    }

    /// `fromSeed` into `self`, so no copy of the seed is returned by value.
    /// On error `self` is zeroed. Runs under `burn.load_mldsa_burn` (needs
    /// about 512 KiB of free stack, as `parseMldsa44Ed25519OpenSSH`).
    pub fn setFromSeed(self: *KeyPair, seed: *const [seed_length]u8) FromSeedError!void {
        return burn.run(burn.load_mldsa_burn, FromSeedError!void, setFromSeedBody, .{ self, seed });
    }

    /// The body of `setFromSeed`, one frame below its burn.
    fn setFromSeedBody(self: *KeyPair, seed: *const [seed_length]u8) FromSeedError!void {
        errdefer std.crypto.secureZero(u8, std.mem.asBytes(self));
        @memcpy(&self.seed, seed);
        {
            var keys = MlDsa44.newKeyFromSeed(seed[0..MlDsa44.seed_length]);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&keys.sk));
            self.public_key[0..mldsa_pk_len].* = keys.pk.toBytes();
        }
        var ed = Ed25519.KeyPair.generateDeterministic(seed[MlDsa44.seed_length..][0..32].*) catch
            return error.InvalidPrivateKey;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&ed));
        self.public_key[mldsa_pk_len..].* = ed.public_key.toBytes();
    }

    /// Composite signature over `msg` (empty context). Cannot fail for a pair
    /// `fromSeed` built; a pair assembled by hand whose Ed25519 half does not
    /// sign is reported as `error.InvalidPrivateKey`.
    pub fn sign(self: *const KeyPair, msg: []const u8, out: *[signature_length]u8) FromSeedError!void {
        return self.signWithContext(msg, "", out);
    }

    fn signWithContext(self: *const KeyPair, msg: []const u8, ctx: []const u8, out: *[signature_length]u8) FromSeedError!void {
        var mp_buf: [max_m_prime_len]u8 = undefined;
        const mp = messagePrime(&mp_buf, msg, ctx);
        {
            // Key expansion and signing each in a frame of their own
            // (`never_inline`), side by side under this one: inlined here,
            // std's signing locals (masking vectors, `w`, the signature)
            // sat next to the 62 KiB expanded key and added to
            // `newKeyFromSeed`'s depth instead of reusing it — 305 KB of
            // stack, past `HostKey.sign`'s 256 KiB burn (stack probe,
            // 2026-12-05).
            var keys = @call(.never_inline, MlDsa44.newKeyFromSeed, .{self.seed[0..MlDsa44.seed_length]});
            defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));
            // The label is 30 bytes, far under FIPS 204's 255-byte context cap.
            var signer = keys.sk.signerWithContext(null, label) catch unreachable;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&signer));
            signer.update(mp);
            @call(.never_inline, mldsaFinalize, .{ &signer, out[0..mldsa_sig_len] });
        }
        var ed = Ed25519.KeyPair.generateDeterministic(self.seed[MlDsa44.seed_length..][0..32].*) catch
            return error.InvalidPrivateKey;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&ed));
        const ed_sig = ed.sign(mp, null) catch return error.InvalidPrivateKey;
        out[mldsa_sig_len..].* = ed_sig.toBytes();
    }

    /// FIPS 204 `Sign_internal` of the absorbed message into `out` (the
    /// signature is public; its own frame, see `signWithContext`).
    fn mldsaFinalize(signer: *MlDsa44.Signer, out: *[mldsa_sig_len]u8) void {
        out.* = signer.finalize().toBytes();
    }

    /// Zero the whole pair (seed and public key).
    pub fn zeroize(self: *KeyPair) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

/// Known-answer vector of draft-ietf-lamps-pq-composite-sigs (the
/// `id-MLDSA44-Ed25519-SHA512` entry), as OpenSSH portable ships it in
/// `regress/unittests/crypto/testdata/draft-ietf-lamps-pq-composite-sigs.json`
/// (5a474d1b, 2026-06-14). `s` and `sWithContext` are the draft's
/// (hedged) signatures, so only verification is a known answer; key
/// expansion from the seeds is compared byte for byte.
pub const lamps_kat = @import("mldsa_ed25519_vectors.zig");

fn b64Decode(comptime n: usize, text: []const u8) ![n]u8 {
    const d = std.base64.standard.Decoder;
    if (try d.calcSizeForSlice(text) != n) return error.BadVector;
    var out: [n]u8 = undefined;
    try d.decode(&out, text);
    return out;
}

test "lamps KAT: key expansion from the two seeds gives the draft's public key" {
    const sk = try b64Decode(seed_length, lamps_kat.sk);
    const pk = try b64Decode(public_length, lamps_kat.pk);
    const kp = try KeyPair.fromSeed(&sk);
    try std.testing.expectEqualSlices(u8, &pk, &kp.public_key);
}

test "lamps KAT: the draft's signatures verify, with and without context" {
    const pk = try b64Decode(public_length, lamps_kat.pk);
    const s = try b64Decode(signature_length, lamps_kat.s);
    const s_ctx = try b64Decode(signature_length, lamps_kat.s_with_context);
    var m_buf: [128]u8 = undefined;
    const m_len = try std.base64.standard.Decoder.calcSizeForSlice(lamps_kat.m);
    try std.base64.standard.Decoder.decode(m_buf[0..m_len], lamps_kat.m);
    const m = m_buf[0..m_len];
    var c_buf: [128]u8 = undefined;
    const c_len = try std.base64.standard.Decoder.calcSizeForSlice(lamps_kat.ctx);
    try std.base64.standard.Decoder.decode(c_buf[0..c_len], lamps_kat.ctx);
    const ctx = c_buf[0..c_len];

    try verify(&pk, &s, m);
    try verifyWithContext(&pk, &s_ctx, m, ctx);
    // The context is bound: each signature fails under the other's context.
    try std.testing.expectError(error.SignatureVerificationFailed, verifyWithContext(&pk, &s, m, ctx));
    try std.testing.expectError(error.SignatureVerificationFailed, verify(&pk, &s_ctx, m));
    // And the message is bound.
    try std.testing.expectError(error.SignatureVerificationFailed, verify(&pk, &s, m[1..]));
}

test "sign then verify; the signature is deterministic and binds the message" {
    var seed: [seed_length]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast(i);
    const kp = try KeyPair.fromSeed(&seed);
    var sig: [signature_length]u8 = undefined;
    try kp.sign("exchange hash", &sig);
    try verify(&kp.public_key, &sig, "exchange hash");
    var sig2: [signature_length]u8 = undefined;
    try kp.sign("exchange hash", &sig2);
    try std.testing.expectEqualSlices(u8, &sig, &sig2);
    try std.testing.expectError(error.SignatureVerificationFailed, verify(&kp.public_key, &sig, "exchange hasH"));
}

test "both halves must verify: a valid half never carries an invalid one" {
    const t = std.testing;
    var seed_a: [seed_length]u8 = @splat(0x11);
    var seed_b: [seed_length]u8 = @splat(0x22);
    const a = try KeyPair.fromSeed(&seed_a);
    const b = try KeyPair.fromSeed(&seed_b);
    const msg = "m";
    var sig_a: [signature_length]u8 = undefined;
    var sig_b: [signature_length]u8 = undefined;
    try a.sign(msg, &sig_a);
    try b.sign(msg, &sig_b);
    try verify(&a.public_key, &sig_a, msg);

    // ML-DSA half valid (a's), Ed25519 half from another key (b's).
    var mixed = sig_a;
    @memcpy(mixed[mldsa_sig_len..], sig_b[mldsa_sig_len..]);
    try t.expectError(error.SignatureVerificationFailed, verify(&a.public_key, &mixed, msg));
    // Ed25519 half valid (a's), ML-DSA half from another key (b's).
    mixed = sig_a;
    @memcpy(mixed[0..mldsa_sig_len], sig_b[0..mldsa_sig_len]);
    try t.expectError(error.SignatureVerificationFailed, verify(&a.public_key, &mixed, msg));
    // A public key mixing the two keys' halves accepts neither signature.
    var pk_mixed = a.public_key;
    @memcpy(pk_mixed[mldsa_pk_len..], b.public_key[mldsa_pk_len..]);
    try t.expectError(error.SignatureVerificationFailed, verify(&pk_mixed, &sig_a, msg));
    try t.expectError(error.SignatureVerificationFailed, verify(&pk_mixed, &sig_b, msg));
    pk_mixed = a.public_key;
    @memcpy(pk_mixed[0..mldsa_pk_len], b.public_key[0..mldsa_pk_len]);
    try t.expectError(error.SignatureVerificationFailed, verify(&pk_mixed, &sig_a, msg));
    // One flipped bit in either half.
    for ([_]usize{ 0, mldsa_sig_len - 1, mldsa_sig_len, signature_length - 1 }) |pos| {
        var bad = sig_a;
        bad[pos] ^= 0x01;
        try t.expectError(error.SignatureVerificationFailed, verify(&a.public_key, &bad, msg));
    }
    // Plain ML-DSA-44 over the raw message (no composite M') is refused:
    // a stripped composite is no ML-DSA signature of M either way round.
    var raw = sig_a;
    {
        var keys = MlDsa44.newKeyFromSeed(seed_a[0..32]);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));
        var s = try keys.sk.signer(null);
        s.update(msg);
        raw[0..mldsa_sig_len].* = s.finalize().toBytes();
    }
    try t.expectError(error.SignatureVerificationFailed, verify(&a.public_key, &raw, msg));
    std.crypto.secureZero(u8, &seed_a);
    std.crypto.secureZero(u8, &seed_b);
}

test "an over-long context fails, it does not panic" {
    const kp = try KeyPair.fromSeed(&@as([seed_length]u8, @splat(3)));
    var sig: [signature_length]u8 = undefined;
    try kp.sign("x", &sig);
    const long: [256]u8 = @splat('c');
    try std.testing.expectError(error.SignatureVerificationFailed, verifyWithContext(&kp.public_key, &sig, "x", &long));
}

test "M' layout: prefix, label, context length, context, SHA-512(M)" {
    var buf: [max_m_prime_len]u8 = undefined;
    const mp = messagePrime(&buf, "abc", "");
    try std.testing.expectEqual(@as(usize, 32 + 30 + 1 + 64), mp.len);
    try std.testing.expectEqualStrings(prefix ++ label ++ "\x00", mp[0..63]);
    var h: [64]u8 = undefined;
    Sha512.hash("abc", &h, .{});
    try std.testing.expectEqualSlices(u8, &h, mp[63..]);
}

test "a 255-byte context signs and verifies; one byte more is refused" {
    const t = std.testing;
    const kp = try KeyPair.fromSeed(&@as([seed_length]u8, @splat(7)));
    var ctx: [255]u8 = undefined;
    for (&ctx, 0..) |*c, i| c.* = @intCast(i);
    var sig: [signature_length]u8 = undefined;
    try kp.signWithContext("msg", &ctx, &sig);
    try verifyWithContext(&kp.public_key, &sig, "msg", &ctx);
    // The context is bound (and SSH's empty one is another message).
    try t.expectError(error.SignatureVerificationFailed, verifyWithContext(&kp.public_key, &sig, "msg", ctx[0..254]));
    try t.expectError(error.SignatureVerificationFailed, verify(&kp.public_key, &sig, "msg"));
    var long: [256]u8 = @splat(0);
    try t.expectError(error.SignatureVerificationFailed, verifyWithContext(&kp.public_key, &sig, "msg", &long));
}

test "signing is deterministic FIPS 204 (rnd = 0) and RFC 8032: each half equals std's own signature over M'" {
    // Expected values come from std's ML-DSA-44 and Ed25519 signing M' built
    // by hand from the draft's layout, not from `messagePrime` or `sign`.
    const t = std.testing;
    var seed: [seed_length]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast(0xA0 ^ i);
    const kp = try KeyPair.fromSeed(&seed);
    const msg = "the exchange hash";

    var mp: [32 + 30 + 1 + 64]u8 = undefined;
    @memcpy(mp[0..32], "CompositeAlgorithmSignatures2025");
    @memcpy(mp[32..62], "COMPSIG-MLDSA44-Ed25519-SHA512");
    mp[62] = 0;
    Sha512.hash(msg, mp[63..][0..64], .{});

    var want: [signature_length]u8 = undefined;
    {
        var keys = MlDsa44.newKeyFromSeed(seed[0..32]);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));
        var signer = try keys.sk.signerWithContext(null, "COMPSIG-MLDSA44-Ed25519-SHA512");
        signer.update(&mp);
        want[0..mldsa_sig_len].* = signer.finalize().toBytes();
    }
    {
        const ed = try Ed25519.KeyPair.generateDeterministic(seed[32..64].*);
        want[mldsa_sig_len..].* = (try ed.sign(&mp, null)).toBytes();
    }
    var got: [signature_length]u8 = undefined;
    try kp.sign(msg, &got);
    try t.expectEqualSlices(u8, &want, &got);
}

test "privateFromWire: exactly the seed; anything else is refused and the output zeroed" {
    const wire: [seed_length + 1]u8 = @splat(0x07);
    var out: [seed_length]u8 = undefined;
    try std.testing.expect(privateFromWire(&out, wire[0..seed_length]));
    for ([_]usize{ 0, seed_length - 1, seed_length + 1 }) |n| {
        out = @splat(0xee);
        try std.testing.expect(!privateFromWire(&out, wire[0..n]));
        try std.testing.expect(std.mem.allEqual(u8, &out, 0));
    }
}

test "zeroize wipes the seed and the public key" {
    var kp = try KeyPair.fromSeed(&@as([seed_length]u8, @splat(9)));
    try std.testing.expect(!std.mem.allEqual(u8, &kp.seed, 0));
    kp.zeroize();
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&kp), 0));
}
