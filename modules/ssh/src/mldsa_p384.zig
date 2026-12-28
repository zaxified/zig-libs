// SPDX-License-Identifier: MIT

//! `ssh-mldsa87-p384`: the ML-DSA-87 + ECDSA P-384 composite signature, the
//! larger of the two hybrid host/user key types of OpenSSH (portable
//! fc6f26530, 2026-12-05). `mldsa_ed25519.zig` is the smaller one.
//!
//! Sources, read for the wire format (nothing copied):
//!   - draft-ietf-sshm-composite-sigs-04 (2026-12-23), the SSH layer. The
//!     encodings are those of -01, which OpenSSH names as its source.
//!   - RFC 10073, the composite scheme (`MLDSA87-ECDSA-P384-SHA512`).
//!   - OpenSSH portable `ssh-mldsa-ecdsa.c` at be00e0e67, for what a reader
//!     refuses.
//!
//! Encodings (RFC 4251 types):
//!   public key blob  `string "ssh-mldsa87-p384" || string(mldsa_pk[2592] || string Q[97])`
//!   signature blob   `string "ssh-mldsa87-p384" || string(mldsa_sig[4627] || mpint r || mpint s)`
//!   openssh-key-v1   `string name || string pk(2693) || string(mldsa_seed[32] || mpint d)`
//! `Q` is the uncompressed SEC1 point. A signature has no fixed length: `r`
//! and `s` are mpints.
//!
//! Signing: `M'` (`composite.zig`) under the label
//! `COMPSIG-MLDSA87-ECDSA-P384-SHA512`; ML-DSA-87 signs it with the label as
//! its FIPS 204 context, ECDSA P-384 signs it with SHA-384 and an RFC 6979
//! nonce. A signature is valid only when BOTH halves verify.
//!
//! ML-DSA-87 is std's, signing in FIPS 204's deterministic variant as in
//! `mldsa_ed25519.zig`; P-384 is this collection's `p384`.

const std = @import("std");
const burn = @import("burn.zig");
const composite = @import("composite.zig");
const messages = @import("messages.zig");
const p384 = @import("p384");

pub const MlDsa87 = std.crypto.sign.mldsa.MLDSA87;
const Ecdsa = p384.EcdsaP384Sha384;

/// The algorithm name, also the key-blob type name.
pub const name = "ssh-mldsa87-p384";

const mldsa_pk_len = MlDsa87.PublicKey.encoded_length;
const mldsa_sig_len = MlDsa87.Signature.encoded_length;
const point_len = Ecdsa.PublicKey.uncompressed_sec1_encoded_length;
const scalar_len = Ecdsa.SecretKey.encoded_length;
/// Longest mpint of a P-384 scalar: length, sign byte, 48 bytes.
const max_mpint_len = 4 + 1 + scalar_len;

/// `mldsa_pk || string Q`: 2592 + 4 + 97.
pub const public_length = mldsa_pk_len + 4 + point_len;
/// `mldsa_sig || mpint r || mpint s` at its longest: 4627 + 2 * 53.
pub const max_signature_length = mldsa_sig_len + 2 * max_mpint_len;
/// `mldsa_seed || d`, `d` big-endian in 48 bytes: how `KeyPair` holds it (on
/// the wire `d` is an mpint, `privateFromWire`).
pub const seed_length = MlDsa87.seed_length + scalar_len;

const label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512";
const MPrime = composite.MPrime(label);

comptime {
    std.debug.assert(public_length == 2693);
    std.debug.assert(max_signature_length == 4733);
    std.debug.assert(seed_length == 80);
}

pub const VerifyError = error{
    /// The signature is malformed (too short, trailing bytes, an `r` or `s`
    /// that is negative or longer than a scalar), a half does not decode, or
    /// a half does not verify.
    SignatureVerificationFailed,
};

/// The `string Q` half of a composite public key, or null when it is not the
/// uncompressed encoding of a point on the curve.
fn pointOf(public: *const [public_length]u8) ?Ecdsa.PublicKey {
    const q = public[mldsa_pk_len..];
    if (std.mem.readInt(u32, q[0..4], .big) != point_len or q[4] != 0x04) return null;
    return Ecdsa.PublicKey.fromSec1(q[4..]) catch null;
}

/// Whether `public` decodes: any 2592 bytes are an ML-DSA-87 key (FIPS 204
/// pkDecode has no invalid input), so this is about `Q`.
pub fn validPublic(public: *const [public_length]u8) bool {
    return pointOf(public) != null;
}

/// An mpint of `c` as a 48-byte scalar in `out`. False when it is cut short,
/// negative or longer than 48 bytes; leading zero bytes are accepted, as in
/// OpenSSH's `sshbuf_get_bignum2`.
fn readScalar(c: *messages.Cursor, out: *[scalar_len]u8) bool {
    const wire = c.string() catch return false;
    if (wire.len > 0 and wire[0] & 0x80 != 0) return false;
    // ct-ok: the count of leading zero bytes is the mpint's own length on the wire
    const m = std.mem.trimStart(u8, wire, &.{0});
    if (m.len > scalar_len) return false;
    @memset(out[0 .. scalar_len - m.len], 0);
    @memcpy(out[scalar_len - m.len ..], m);
    return true;
}

/// Verify a raw composite signature (the inner `string` of the signature
/// blob) over `msg` with SSH's empty context.
pub fn verify(public: *const [public_length]u8, sig: []const u8, msg: []const u8) VerifyError!void {
    if (sig.len < mldsa_sig_len) return error.SignatureVerificationFailed;
    var ec_sig: Ecdsa.Signature = undefined;
    var c: messages.Cursor = .{ .b = sig, .i = mldsa_sig_len };
    if (!readScalar(&c, &ec_sig.r) or !readScalar(&c, &ec_sig.s) or !c.atEnd())
        return error.SignatureVerificationFailed;

    var mp_buf: [MPrime.max_len]u8 = undefined;
    const mp = MPrime.build(&mp_buf, msg, "");

    // The cheap half first; either failing fails the whole signature.
    const ec_pk = pointOf(public) orelse return error.SignatureVerificationFailed;
    ec_sig.verify(mp, ec_pk) catch return error.SignatureVerificationFailed;

    const ml_pk = MlDsa87.PublicKey.fromBytes(public[0..mldsa_pk_len].*) catch return error.SignatureVerificationFailed;
    const ml_sig = MlDsa87.Signature.fromBytes(sig[0..mldsa_sig_len].*) catch return error.SignatureVerificationFailed;
    ml_sig.verifyWithContext(mp, ml_pk, label) catch return error.SignatureVerificationFailed;
}

/// The private-key field of openssh-key-v1 and of the agent protocol
/// (`mldsa_seed || mpint d`) into `out`. False (and `out` zeroed) when it is
/// malformed; whether `d` is a valid scalar is `setFromSeed`'s to say.
pub fn privateFromWire(out: *[seed_length]u8, wire: []const u8) bool {
    if (wire.len >= MlDsa87.seed_length) {
        out[0..MlDsa87.seed_length].* = wire[0..MlDsa87.seed_length].*;
        var c: messages.Cursor = .{ .b = wire, .i = MlDsa87.seed_length };
        if (readScalar(&c, out[MlDsa87.seed_length..]) and c.atEnd()) return true;
    }
    std.crypto.secureZero(u8, out);
    return false;
}

/// The inverse of `privateFromWire`, framed as the `string` it travels in.
// secret-api-ok: writes the key's own bytes where the caller asked for them; the scratch copy is wiped
pub fn writePrivate(w: *std.Io.Writer, seed: *const [seed_length]u8) std.Io.Writer.Error!void {
    var buf: [MlDsa87.seed_length + max_mpint_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    var bw: std.Io.Writer = .fixed(&buf);
    bw.writeAll(seed[0..MlDsa87.seed_length]) catch unreachable;
    messages.writeMpint(&bw, seed[MlDsa87.seed_length..]) catch unreachable;
    try messages.writeString(w, bw.buffered());
}

/// A composite key pair: the ML-DSA seed, the ECDSA scalar and the public
/// key in its wire form. The ML-DSA secret key is expanded from its seed for
/// each signature, on the stack, and wiped after.
pub const KeyPair = struct {
    /// `mldsa_seed || d`.
    seed: [seed_length]u8,
    /// `mldsa_pk || string Q`.
    public_key: [public_length]u8,

    pub const FromSeedError = error{
        /// `d` is not in [1, n - 1].
        InvalidPrivateKey,
    };

    /// Derive the pair from `mldsa_seed || d` (FIPS 204
    /// `ML-DSA.KeyGen_internal(xi)`, `Q = d * G`).
    // secret-api-ok: by-value compatibility form; `setFromSeed` is the out-parameter twin and the burned entry (the seed is a pointer here, only the result is by value).
    pub fn fromSeed(seed: *const [seed_length]u8) FromSeedError!KeyPair {
        var out: KeyPair = undefined;
        try out.setFromSeed(seed);
        return out;
    }

    /// `fromSeed` into `self`, so no copy of the secret is returned by value.
    /// On error `self` is zeroed. Runs under `burn.load_mldsa87_burn` (see
    /// `HostKey.mldsa87_p384` for the stack it needs).
    pub fn setFromSeed(self: *KeyPair, seed: *const [seed_length]u8) FromSeedError!void {
        return burn.run(burn.load_mldsa87_burn, FromSeedError!void, setFromSeedBody, .{ self, seed });
    }

    fn setFromSeedBody(self: *KeyPair, seed: *const [seed_length]u8) FromSeedError!void {
        errdefer std.crypto.secureZero(u8, std.mem.asBytes(self));
        @memcpy(&self.seed, seed);
        const q = self.public_key[mldsa_pk_len..];
        std.mem.writeInt(u32, q[0..4], point_len, .big);
        try @call(.never_inline, derivePoint, .{ seed[MlDsa87.seed_length..], q[4..] });
        var keys = MlDsa87.newKeyFromSeed(seed[0..MlDsa87.seed_length]);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&keys.sk));
        self.public_key[0..mldsa_pk_len].* = keys.pk.toBytes();
    }

    fn derivePoint(d: *const [scalar_len]u8, q: *[point_len]u8) FromSeedError!void {
        // `p384` takes a scalar >= n here and refuses it only when signing.
        p384.scalar.rejectNonCanonical(d.*, .big) catch return error.InvalidPrivateKey;
        var sk: Ecdsa.SecretKey = .{ .bytes = d.* };
        defer std.crypto.secureZero(u8, &sk.bytes);
        var pair: Ecdsa.KeyPair = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&pair));
        Ecdsa.KeyPair.fromSecretKeyInto(&pair, &sk) catch return error.InvalidPrivateKey;
        q.* = pair.public_key.toUncompressedSec1();
    }

    /// Composite signature over `msg` (empty context), a prefix of `out`.
    /// Cannot fail for a pair `fromSeed` built; one assembled by hand with a
    /// `d` outside [1, n - 1] is `error.InvalidPrivateKey`.
    pub fn sign(self: *const KeyPair, msg: []const u8, out: *[max_signature_length]u8) FromSeedError![]const u8 {
        var mp_buf: [MPrime.max_len]u8 = undefined;
        const mp = MPrime.build(&mp_buf, msg, "");
        var ec_sig: Ecdsa.Signature = undefined;
        {
            var sk: Ecdsa.SecretKey = .{ .bytes = self.seed[MlDsa87.seed_length..].* };
            defer std.crypto.secureZero(u8, &sk.bytes);
            Ecdsa.signWithSecretKey(&ec_sig, &sk, mp, null) catch return error.InvalidPrivateKey;
        }
        {
            // Sibling frames for the key expansion and the signing, for the
            // reason given in `mldsa_ed25519.KeyPair.signWithContext`.
            var keys = @call(.never_inline, MlDsa87.newKeyFromSeed, .{self.seed[0..MlDsa87.seed_length]});
            defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));
            // The label is 33 bytes, far under FIPS 204's 255-byte context cap.
            var signer = keys.sk.signerWithContext(null, label) catch unreachable;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&signer));
            signer.update(mp);
            @call(.never_inline, mldsaFinalize, .{ &signer, out[0..mldsa_sig_len] });
        }
        var w: std.Io.Writer = .fixed(out);
        w.end = mldsa_sig_len;
        messages.writeMpint(&w, &ec_sig.r) catch unreachable;
        messages.writeMpint(&w, &ec_sig.s) catch unreachable;
        return w.buffered();
    }

    fn mldsaFinalize(signer: *MlDsa87.Signer, out: *[mldsa_sig_len]u8) void {
        out.* = signer.finalize().toBytes();
    }

    /// Zero the whole pair (secret and public key).
    pub fn zeroize(self: *KeyPair) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const t = std.testing;
const kat = @import("mldsa_p384_vectors.zig");

/// The inner `string` of a `string name || string body` blob.
fn inner(blob: []const u8) ![]const u8 {
    var c: messages.Cursor = .{ .b = blob };
    try t.expectEqualStrings(name, try c.string());
    const body = try c.string();
    try t.expect(c.atEnd());
    return body;
}

test "draft-ietf-sshm-composite-sigs-04 example: the 80-byte secret gives its public key, private encoding and a key its signature verifies under" {
    var seed: [seed_length]u8 = undefined;
    std.crypto.hash.sha3.Shake256.hash(kat.seed_text, &seed, .{});
    const kp = try KeyPair.fromSeed(&seed);
    const public = try inner(&kat.public_blob);
    try t.expectEqualSlices(u8, public, &kp.public_key);

    var buf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writePrivate(&w, &seed);
    try t.expectEqualSlices(u8, &kat.private_string, w.buffered());
    var back: [seed_length]u8 = undefined;
    try t.expect(privateFromWire(&back, kat.private_string[4..]));
    try t.expectEqualSlices(u8, &seed, &back);

    const sig = try inner(&kat.signature_blob);
    try verify(&kp.public_key, sig, kat.message);
    try t.expectError(error.SignatureVerificationFailed, verify(&kp.public_key, sig, kat.message[1..]));
}

test "sign then verify; deterministic; over a hand-built M' the ML-DSA half is std's own and std verifies the ECDSA half" {
    var seed: [seed_length]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast(i + 1);
    const kp = try KeyPair.fromSeed(&seed);
    var b1: [max_signature_length]u8 = undefined;
    const sig = try kp.sign("exchange hash", &b1);
    try verify(&kp.public_key, sig, "exchange hash");
    try t.expectError(error.SignatureVerificationFailed, verify(&kp.public_key, sig, "exchange hasH"));

    var mp: [32 + 33 + 1 + 64]u8 = undefined;
    @memcpy(mp[0..32], "CompositeAlgorithmSignatures2025");
    @memcpy(mp[32..65], "COMPSIG-MLDSA87-ECDSA-P384-SHA512");
    mp[65] = 0;
    std.crypto.hash.sha2.Sha512.hash("exchange hash", mp[66..], .{});
    var keys = MlDsa87.newKeyFromSeed(seed[0..32]);
    var signer = try keys.sk.signerWithContext(null, "COMPSIG-MLDSA87-ECDSA-P384-SHA512");
    signer.update(&mp);
    try t.expectEqualSlices(u8, &signer.finalize().toBytes(), sig[0..mldsa_sig_len]);

    // Not compared byte for byte: std's nonce is not RFC 6979's.
    const Std = std.crypto.sign.ecdsa.EcdsaP384Sha384;
    const pair = try Std.KeyPair.fromSecretKey(try .fromBytes(seed[32..].*));
    try t.expectEqualSlices(u8, &pair.public_key.toUncompressedSec1(), kp.public_key[mldsa_pk_len + 4 ..]);
    var c: messages.Cursor = .{ .b = sig, .i = mldsa_sig_len };
    var ec: Std.Signature = undefined;
    try t.expect(readScalar(&c, &ec.r) and readScalar(&c, &ec.s) and c.atEnd());
    try ec.verify(&mp, pair.public_key);

    var b2: [max_signature_length]u8 = undefined;
    try t.expectEqualSlices(u8, sig, try kp.sign("exchange hash", &b2));
}

test "both halves must verify: a valid half never carries an invalid one" {
    const a = try KeyPair.fromSeed(&@as([seed_length]u8, @splat(0x11)));
    const b = try KeyPair.fromSeed(&@as([seed_length]u8, @splat(0x22)));
    var ab: [max_signature_length]u8 = undefined;
    var bb: [max_signature_length]u8 = undefined;
    const sa = try a.sign("m", &ab);
    const sb = try b.sign("m", &bb);
    try verify(&a.public_key, sa, "m");

    var mixed: [max_signature_length]u8 = undefined;
    // ML-DSA half a's, ECDSA half b's; then the reverse.
    @memcpy(mixed[0..mldsa_sig_len], sa[0..mldsa_sig_len]);
    @memcpy(mixed[mldsa_sig_len..sb.len], sb[mldsa_sig_len..]);
    try t.expectError(error.SignatureVerificationFailed, verify(&a.public_key, mixed[0..sb.len], "m"));
    @memcpy(mixed[0..mldsa_sig_len], sb[0..mldsa_sig_len]);
    @memcpy(mixed[mldsa_sig_len..sa.len], sa[mldsa_sig_len..]);
    try t.expectError(error.SignatureVerificationFailed, verify(&a.public_key, mixed[0..sa.len], "m"));
    // A public key mixing the two keys' halves accepts neither signature.
    var pk = a.public_key;
    @memcpy(pk[mldsa_pk_len..], b.public_key[mldsa_pk_len..]);
    try t.expectError(error.SignatureVerificationFailed, verify(&pk, sa, "m"));
    try t.expectError(error.SignatureVerificationFailed, verify(&pk, sb, "m"));
    // One flipped bit at the ends of each half.
    for ([_]usize{ 0, mldsa_sig_len - 1, mldsa_sig_len + 10, sa.len - 1 }) |pos| {
        @memcpy(mixed[0..sa.len], sa);
        mixed[pos] ^= 1;
        try t.expectError(error.SignatureVerificationFailed, verify(&a.public_key, mixed[0..sa.len], "m"));
    }
}

test "verify: the ECDSA half's mpints as OpenSSH reads them" {
    const kp = try KeyPair.fromSeed(&@as([seed_length]u8, @splat(0x33)));
    var sb: [max_signature_length]u8 = undefined;
    const sig = try kp.sign("m", &sb);
    var c: messages.Cursor = .{ .b = sig, .i = mldsa_sig_len };
    const r = try c.string();
    const s = try c.string();

    const zeros: [60]u8 = @splat(0);
    const Case = struct { r: []const u8, s: []const u8, tail: []const u8 = "", ok: bool = false };
    var neg_r: [48]u8 = @splat(0xff);
    var long_s: [49]u8 = @splat(0x01);
    var padded: [60]u8 = @splat(0);
    @memcpy(padded[60 - s.len ..], s);
    for ([_]Case{
        .{ .r = r, .s = s, .ok = true },
        .{ .r = r, .s = &padded, .ok = true }, // superfluous zeros
        .{ .r = r, .s = s, .tail = "\x00" }, // trailing byte
        .{ .r = &neg_r, .s = s }, // negative
        .{ .r = r, .s = &long_s }, // 49 significant bytes
        .{ .r = "", .s = s }, // zero
        .{ .r = r, .s = &zeros },
    }, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var buf: [max_signature_length + 128]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try w.writeAll(sig[0..mldsa_sig_len]);
        try messages.writeString(&w, case.r);
        try messages.writeString(&w, case.s);
        try w.writeAll(case.tail);
        if (case.ok) try verify(&kp.public_key, w.buffered(), "m") else try t.expectError(error.SignatureVerificationFailed, verify(&kp.public_key, w.buffered(), "m"));
    }
    // Cut anywhere the framing still can be: never a panic.
    for ([_]usize{ 0, mldsa_sig_len - 1, mldsa_sig_len, mldsa_sig_len + 3, mldsa_sig_len + 4 + r.len, sig.len - 1 }) |n|
        try t.expectError(error.SignatureVerificationFailed, verify(&kp.public_key, sig[0..n], "m"));
}

test "validPublic: only an uncompressed point on the curve under the right length" {
    const kp = try KeyPair.fromSeed(&@as([seed_length]u8, @splat(0x44)));
    try t.expect(validPublic(&kp.public_key));
    for ([_]usize{ mldsa_pk_len + 3, mldsa_pk_len + 4, public_length - 1 }) |pos| {
        var bad = kp.public_key;
        bad[pos] ^= 1;
        try t.expect(!validPublic(&bad));
    }
}

test "setFromSeed: d outside [1, n - 1] is refused and the pair zeroed; privateFromWire refuses bad framing" {
    const n = @as([24]u8, @splat(0xff)) ++ [_]u8{
        0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2,
        0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
    };
    for ([_][48]u8{ @splat(0), n, @splat(0xff) }) |d| {
        const seed = @as([32]u8, @splat(1)) ++ d;
        var kp: KeyPair = .{ .seed = @splat(0xee), .public_key = @splat(0xee) };
        try t.expectError(error.InvalidPrivateKey, kp.setFromSeed(&seed));
        try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&kp), 0));
    }
    var last = n;
    last[47] -= 1;
    _ = try KeyPair.fromSeed(&(@as([32]u8, @splat(1)) ++ last));

    const good = kat.private_string[4..];
    var out: [seed_length]u8 = undefined;
    for ([_][]const u8{ "", good[0..31], good[0..32], good[0 .. good.len - 1] }) |wire| {
        out = @splat(0xee);
        try t.expect(!privateFromWire(&out, wire));
        try t.expect(std.mem.allEqual(u8, &out, 0));
    }
    var long: [good.len + 1]u8 = undefined;
    @memcpy(long[0..good.len], good);
    long[good.len] = 0;
    try t.expect(!privateFromWire(&out, &long));
}

test "privateFromWire: a short scalar is padded with zeros, a negative one is refused" {
    var wire: [MlDsa87.seed_length + 5]u8 = @splat(0x07);
    wire[MlDsa87.seed_length..].* = .{ 0, 0, 0, 1, 0x05 };
    var out: [seed_length]u8 = @splat(0xee);
    try t.expect(privateFromWire(&out, &wire));
    try t.expect(std.mem.allEqual(u8, out[MlDsa87.seed_length .. seed_length - 1], 0));
    try t.expectEqual(@as(u8, 5), out[seed_length - 1]);
    // 0x80 without the leading zero is a negative mpint.
    wire[wire.len - 1] = 0x80;
    try t.expect(!privateFromWire(&out, &wire));
}

test "zeroize wipes the secret and the public key" {
    var kp = try KeyPair.fromSeed(&@as([seed_length]u8, @splat(9)));
    kp.zeroize();
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&kp), 0));
}
