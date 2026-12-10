// SPDX-License-Identifier: MIT

//! sign — end-to-end signature schemes over k256, present so the scaffold can be
//! anchored against EXTERNAL vectors (BIP340's official test-vectors) and against
//! std's signer (ECDSA), not just against std's low-level field/group. Every
//! field multiply, point op, and scalar multiply the schemes below touch runs on
//! k256's own arithmetic, so a passing BIP340 official vector is an end-to-end
//! proof that the whole k256 stack agrees with the reference.
//!
//!   * `bip340Sign` / `bip340Verify` — BIP340 Schnorr (the scheme behind Taproot),
//!     exercised by the 19 official vectors in `kat_test.zig`.
//!   * `ecdsaVerify` — secp256k1 ECDSA/SHA-256 verification, cross-checked in
//!     `oracle_test.zig` against signatures produced by
//!     `std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256`.
//!
//! This layer is intentionally thin: it is a verification harness surface, not
//! the module's reason to exist. A later phase can grow it into a full drop-in
//! for `std.crypto.sign` if desired; for now it proves the primitives.

const std = @import("std");
/// Test-only (`build.zig`'s `test_deps`, never `deps`): fuzz corpus framing.
const group = @import("group.zig");
const scalarmod = @import("scalar.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;
const Secp256k1 = group.Secp256k1;
const Blinding = group.Blinding;
const IdentityElementError = std.crypto.errors.IdentityElementError;
const Scalar = scalarmod.Scalar;
const Fe = @import("field.zig").Fe;

// ── tagged hashing (BIP340 "Design") ────────────────────────────────────────

/// `SHA256(SHA256(tag) || SHA256(tag) || msg)` — BIP340 domain-separated hash.
fn taggedHash(comptime tag: []const u8, parts: []const []const u8) [32]u8 {
    var tag_digest: [32]u8 = undefined;
    Sha256.hash(tag, &tag_digest, .{});
    var h = Sha256.init(.{});
    h.update(&tag_digest);
    h.update(&tag_digest);
    for (parts) |p| h.update(p);
    return h.finalResult();
}

/// `int(bytes32) mod n` — reduce a 32-byte value into the scalar field (a
/// 32-byte hash can exceed `n`, so a plain `fromBytes` would wrongly reject it).
fn reduceToScalar(bytes32: [32]u8) Scalar {
    var wide = @as([48]u8, @splat(0));
    wide[16..48].* = bytes32;
    return Scalar.fromBytes48(wide, .big);
}

// ── BIP340 Schnorr ──────────────────────────────────────────────────────────

pub const SignError = error{ InvalidSecretKey, InvalidNonce };

/// BIP340 "Default Signing". Returns the 64-byte `r || s` signature.
///
/// Review R3 (HIGH): the dead stack held the effective scalar `d`
/// once and the nonce `k'`/`n − k'` up to twice per signature (ReleaseFast,
/// `stackprobe_test.zig`) — and a nonce next to its published signature is the
/// private key. Same shape as `ecdsa_recover.sign` (A1 G2): the computation
/// runs one frame down, then `bip340_stack_burn` bytes at that depth are
/// zeroed.
///
/// The key by pointer (BREAKING): by value, the caller's frame kept
/// a copy of it (`stackprobe_test.zig`, direct-region engine).
pub fn bip340Sign(secret_key: *const [32]u8, msg: []const u8, aux_rand: [32]u8) SignError![64]u8 {
    const result = bip340SignInner(secret_key, msg, aux_rand, null);
    burnBip340Stack();
    return result;
}

/// `bip340Sign` with both fixed-base multiplies (`d'·G`, `k'·G`) blinded by
/// `blinding` (`Secp256k1.combMulBaseBlinded`, libsecp256k1's
/// `secp256k1_context_randomize`). The same signature as `bip340Sign`.
pub fn bip340SignBlinded(blinding: *const Blinding, secret_key: *const [32]u8, msg: []const u8, aux_rand: [32]u8) SignError![64]u8 {
    const result = bip340SignInner(secret_key, msg, aux_rand, blinding);
    burnBip340Stack();
    return result;
}

/// `s·G` through the comb, blinded when a `Blinding` is given.
inline fn mulG(bl: ?*const Blinding, s: [32]u8) IdentityElementError!Secp256k1 {
    return if (bl) |b| Secp256k1.combMulBaseBlinded(b, s, .big) else Secp256k1.combMulBase(s, .big);
}

/// `bip340SignInner`'s call tree reached 2.7 KiB in ReleaseFast;
/// `stackprobe_test.zig` goes red when it outgrows this.
const bip340_stack_burn = 16 * 1024;

noinline fn burnBip340Stack() void {
    // Volatile 16-byte vector stores (`secureZero` is a volatile byte memset,
    // ~3 B/ns without libc; this is ~50 B/ns). 16, not 32: with a
    // 32-byte vector LLVM raised the buffer's alignment to 32 for small burns
    // (n <= 2 KiB) and realigned the frame (`and $-32, %rsp`), leaving 32..63 bytes
    // between the buffer top and the saved frame pointer unzeroed -- a callee's
    // 32-byte scalar survived there (voprf stack probe,; `align(16)` on
    // the buffer alone did not stop it). At 16 the frame needs no realignment and
    // the buffer ends at the saved frame pointer.
    const V = @Vector(2, u64);
    var buf: [bip340_stack_burn / @sizeOf(V)]V align(16) = undefined;
    const p: [*]align(16) volatile V = &buf;
    for (0..buf.len) |i| p[i] = @splat(0);
}

noinline fn bip340SignInner(secret_key_ptr: *const [32]u8, msg: []const u8, aux_rand: [32]u8, bl: ?*const Blinding) SignError![64]u8 {
    // The copy lives in this burned frame, not in `bip340Sign`'s.
    const secret_key = secret_key_ptr.*;
    // d' = int(sk), 0 < d' < n.
    const dp = Scalar.fromBytes(secret_key, .big) catch return error.InvalidSecretKey;
    if (dp.isZero()) return error.InvalidSecretKey;

    // P = d'·G; even-y-normalize the effective scalar d. Constant-time
    // fixed-base comb multiply (secret scalar `d'`).
    const P = mulG(bl, secret_key) catch return error.InvalidSecretKey;
    const Pa = P.affineCoordinates();
    const d = if (Pa.y.isOdd()) dp.neg() else dp;
    const d_bytes = d.toBytes(.big);
    const px = Pa.x.toBytes(.big);

    // t = bytes(d) xor taggedHash("aux", aux_rand).
    const aux_hash = taggedHash("BIP0340/aux", &.{&aux_rand});
    var t: [32]u8 = undefined;
    for (&t, d_bytes, aux_hash) |*ti, di, ai| ti.* = di ^ ai;

    // rand = taggedHash("nonce", t || bytes(P) || msg); k' = int(rand) mod n.
    const rand = taggedHash("BIP0340/nonce", &.{ &t, &px, msg });
    const k0 = reduceToScalar(rand);
    if (k0.isZero()) return error.InvalidNonce;

    // R = k'·G; even-y-normalize k. Constant-time fixed-base comb multiply
    // (SECRET nonce `k'` — the security-critical call).
    const R = mulG(bl, k0.toBytes(.big)) catch return error.InvalidNonce;
    const Ra = R.affineCoordinates();
    const rx = Ra.x.toBytes(.big);
    const k = if (Ra.y.isOdd()) k0.neg() else k0;

    // e = int(taggedHash("challenge", bytes(R) || bytes(P) || msg)) mod n.
    const e = reduceToScalar(taggedHash("BIP0340/challenge", &.{ &rx, &px, msg }));

    // sig = bytes(R) || bytes((k + e·d) mod n).
    const s = k.add(e.mul(d));
    var sig: [64]u8 = undefined;
    sig[0..32].* = rx;
    sig[32..64].* = s.toBytes(.big);
    return sig;
}

/// BIP340 "Verification". Returns `false` on every failure path.
pub fn bip340Verify(pubkey_xonly: [32]u8, msg: []const u8, sig: [64]u8) bool {
    // Lift P from the x-only pubkey (even y), re-check r < p and s < n.
    const px = Fe.fromBytes(pubkey_xonly, .big) catch return false;
    const py = Secp256k1.recoverY(px, false) catch return false;
    const P = Secp256k1.fromAffineCoordinates(.{ .x = px, .y = py }) catch return false;

    const rbytes = sig[0..32].*;
    _ = Fe.fromBytes(rbytes, .big) catch return false; // r must be a valid field element
    const s = Scalar.fromBytes(sig[32..64].*, .big) catch return false; // s < n

    // e = challenge.
    const e = reduceToScalar(taggedHash("BIP0340/challenge", &.{ &rbytes, &pubkey_xonly, msg }));

    // R = s·G + (n−e)·P; reject identity; require even y and x(R) == r.
    const R = Secp256k1.mulDoubleBasePublic(
        Secp256k1.basePoint,
        s.toBytes(.big),
        P,
        e.neg().toBytes(.big),
        .big,
    ) catch return false;
    const Ra = R.affineCoordinatesPublic();
    if (Ra.y.isOdd()) return false;
    return std.mem.eql(u8, &Ra.x.toBytes(.big), &rbytes);
}

// ── secp256k1 ECDSA / SHA-256 verification ──────────────────────────────────

/// Verify a secp256k1 ECDSA signature over SHA-256(`msg`). `pubkey_sec1` is a
/// SEC1-encoded public key (compressed 33-byte or uncompressed 65-byte);
/// `sig_rs` is `r (32) || s (32)` big-endian. Variable-time (all inputs public).
///
/// **This is textbook ECDSA, so it is malleable**: `(r, s)` and `(r, n − s)`
/// are both valid signatures on the same message under the same key, and this
/// function accepts both — exactly like `std.crypto.sign.ecdsa` (which is what
/// `oracle_test.zig` differentials it against) and like OpenSSL. That is the
/// right behavior for a primitive, but it is the wrong behavior for any caller
/// that treats a signature as an identifier: deriving a transaction id, a
/// replay-cache key, or a dedup key from signature bytes lets anyone who can
/// see a signature mint a second distinct-looking one that still verifies.
///
/// Callers that need a signature to be unique per (key, message) must use
/// `ecdsaVerifyLowS` instead. `libsecp256k1`'s `secp256k1_ecdsa_verify` and
/// Bitcoin (BIP62 rule 5 / BIP146) make that the default; we do not, because
/// this function's contract is "agree with std".
pub fn ecdsaVerify(pubkey_sec1: []const u8, msg: []const u8, sig_rs: [64]u8) bool {
    var h: [32]u8 = undefined;
    Sha256.hash(msg, &h, .{});
    return ecdsaVerifyPrehashed(pubkey_sec1, h, sig_rs);
}

/// `ecdsaVerify`'s exact arithmetic, minus the internal `SHA256(msg)` step —
/// verifies `sig_rs` against an already-computed 32-byte digest. For a caller
/// that has its OWN hash of the signed data already in hand (a Bitcoin
/// sighash is itself `SHA256(SHA256(preimage))`, computed by the consensus
/// serialization layer, not by this module) and must not hash it again:
/// `ecdsaVerify(pk, msg, sig)` would compute `SHA256(msg)` where `msg` here
/// would have to be the digest itself, silently verifying against
/// `SHA256(digest)` instead of `digest` — a third hash the signer never
/// applied. Variable-time, same as `ecdsaVerify` (every input — pubkey,
/// digest, signature — is public in every known caller).
///
/// Added so `bitcoinscript`'s script-level ECDSA check (BIP66/legacy +
/// segwit v0 `OP_CHECKSIG`) can share this arithmetic instead of carrying a
/// second copy (A1 `k256` G4, perf pass, round-2 decision Q4).
pub fn ecdsaVerifyPrehashed(pubkey_sec1: []const u8, digest: [32]u8, sig_rs: [64]u8) bool {
    const Q = Secp256k1.fromSec1(pubkey_sec1) catch return false;
    const r = Scalar.fromBytes(sig_rs[0..32].*, .big) catch return false;
    const s = Scalar.fromBytes(sig_rs[32..64].*, .big) catch return false;
    if (r.isZero() or s.isZero()) return false;

    const e = reduceToScalar(digest);

    // `s` is public: the variable-time inverse (libsecp256k1's
    // `secp256k1_scalar_inverse_var`), ~2 µs less than the constant-time one.
    const sinv = scalarmod.invertPublic(s);
    const uu1 = e.mul(sinv);
    const uu2 = r.mul(sinv);

    const R = Secp256k1.mulDoubleBasePublic(
        Secp256k1.basePoint,
        uu1.toBytes(.big),
        Q,
        uu2.toBytes(.big),
        .big,
    ) catch return false;
    // Accept iff x(R) mod n == r, compared projectively (no field inversion).
    return xModNEquals(R, sig_rs[0..32].*);
}

/// `x(R) mod n == r` for a PUBLIC non-identity `R` in homogeneous projective
/// coordinates (`x = X/Z`) and `0 < r < n`, without the affine conversion:
/// `r·Z == X`, or, since `x(R) < p < 2n`, `x(R) = r + n` — possible only when
/// `r + n < p` — `(r + n)·Z == X`. libsecp256k1's `secp256k1_ecdsa_sig_verify`
/// (`secp256k1_gej_eq_x_var`); the second case has probability ~2^-128 for
/// an honest signature and is pinned by a constructed one in the tests.
fn xModNEquals(R: Secp256k1, r_be: [32]u8) bool {
    const p = @import("field.zig").field_order;
    const n = scalarmod.field_order;
    const r = Fe.fromBytes(r_be, .big) catch return false; // r < n < p
    if (r.mul(R.z).equivalent(R.x)) return true;
    const rv = std.mem.readInt(u256, &r_be, .big);
    if (rv >= p - n) return false;
    var rn_be: [32]u8 = undefined;
    std.mem.writeInt(u256, &rn_be, rv + n, .big);
    const rn = Fe.fromBytes(rn_be, .big) catch return false;
    return rn.mul(R.z).equivalent(R.x);
}

test "ecdsaVerifyPrehashed: x(R) ≥ n (r = x(R) − n) verifies; a different r does not" {
    const recover = @import("ecdsa_recover.zig");
    // Construct the rare case: pick r with r + n a curve x, a digest and an
    // s, and let recovery (recid 2/3: x = r + n) produce the key for which
    // (r, s) is a valid signature with x(R) = r + n.
    var digest: [32]u8 = undefined;
    @memset(&digest, 0x5a);
    var s_be: [32]u8 = undefined;
    @memset(&s_be, 0x11);
    var found: usize = 0;
    var rv: u256 = 1;
    while (found < 4 and rv < 200) : (rv += 1) {
        var r_be: [32]u8 = undefined;
        std.mem.writeInt(u256, &r_be, rv, .big);
        const Q = recover.recoverPubkey(digest, r_be, s_be, 2) catch continue;
        found += 1;
        const q33 = Q.toCompressedSec1();
        try std.testing.expect(ecdsaVerifyPrehashed(&q33, digest, r_be ++ s_be));
        // The affine route agrees: x(R) mod n == r.
        var bad_r = r_be;
        bad_r[31] ^= 1;
        try std.testing.expect(!ecdsaVerifyPrehashed(&q33, digest, bad_r ++ s_be));
    }
    try std.testing.expect(found >= 1);
}

/// `ecdsaVerify`, plus the low-S rule: a signature whose `s` exceeds `n/2` is
/// rejected outright rather than accepted as the malleated twin of a valid
/// one. This is what `libsecp256k1`'s `secp256k1_ecdsa_verify` enforces and
/// what Bitcoin requires of relayed signatures (BIP62 rule 5, consensus for
/// segwit inputs via BIP146); use it whenever a verified signature's *bytes*
/// carry meaning beyond "this verified".
///
/// Exactly one of `(r, s)` and `(r, n − s)` passes this, so a signature that
/// verifies here is unique for its (key, message) pair — which is the whole
/// point. A signer that emits high-S is producing a valid-but-non-canonical
/// signature; normalise at the signer (`s = n − s`), do not relax this.
pub fn ecdsaVerifyLowS(pubkey_sec1: []const u8, msg: []const u8, sig_rs: [64]u8) bool {
    // Checked before any curve arithmetic: the cheap rejection first, and it
    // keeps the malleated form from ever reaching the expensive path.
    if (!isLowS(sig_rs[32..64].*)) return false;
    return ecdsaVerify(pubkey_sec1, msg, sig_rs);
}

/// `true` iff `s <= n/2` — the "low-S" / BIP62-rule-5 canonical form.
/// Re-exported from `ecdsa_recover` so callers reach it from the same place as
/// the verifier that enforces it; the two must never disagree on the boundary.
pub const isLowS = @import("ecdsa_recover.zig").isLowS;

// Mutation run: with the double-base multiply's identity-input
// check removed, every test stayed green — and this forgery verified. SEC 1
// v2 §3.2.2.1: a valid public key is not O, and `fromSec1` decodes the
// one-octet `00` as O. Under Q = O the verification equation
// u1·G + u2·Q == R no longer involves any key, so anyone satisfies it: pick
// k, set r = x(k·G) mod n and s = e·k⁻¹, then u1 = e·s⁻¹ = k.
test "ecdsaVerify: the 00 (point at infinity) public key verifies nothing, not even a pair that solves the equation" {
    const msg = "pay to anyone";
    var h: [32]u8 = undefined;
    Sha256.hash(msg, &h, .{});
    const e = reduceToScalar(h);
    const k = try Scalar.fromBytes(@as([31]u8, @splat(0)) ++ [_]u8{7}, .big);
    const R = try Secp256k1.combMulBase(k.toBytes(.big), .big);
    const r = reduceToScalar(R.affineCoordinates().x.toBytes(.big));
    const s = e.mul(k.invert());
    var sig: [64]u8 = undefined;
    sig[0..32].* = r.toBytes(.big);
    sig[32..64].* = s.toBytes(.big);

    // The pair does solve the key-free equation: u1·G == R.
    const u_g = e.mul(s.invert());
    try std.testing.expect((try Secp256k1.combMulBase(u_g.toBytes(.big), .big)).equivalent(R));

    try std.testing.expect(!ecdsaVerify(&.{0x00}, msg, sig));
    try std.testing.expect(!ecdsaVerifyPrehashed(&.{0x00}, h, sig));
}

// ── fuzz: bip340Verify never panics on arbitrary signature/pubkey bytes ──
//
// `bip340Verify` is a Schnorr *verifier* — by construction it runs on data
// an adversary controls end to end (a forged Taproot spend, a malicious
// relay's signature). It touches three independent byte-loaders in
// sequence (`Fe.fromBytes` on the x-only pubkey, `Fe.fromBytes` on `r`,
// `Scalar.fromBytes` on `s`) before ever doing curve arithmetic, and must
// return `false` — never panic, never accept — for anything that fails any
// of them. `msg` is also fuzzed independently since it participates in the
// challenge hash.

/// ⛔ A BIP340 signature that verifies is not reachable from arbitrary bytes,
/// so the accepting frames come from the module's own `bip340Sign`. A seed is
/// the 32-octet x-only pubkey and the 64-octet signature RAW (both are drawn
/// with `smith.bytes`, which reads no length header), then the message as a
/// the local slice-seed helper.
const Bip340Corpus = struct {
    store: [8 * (32 + 64 + 4 + 96)]u8 = undefined,
    used: usize = 0,
    entries: [8][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *Bip340Corpus, pubkey: [32]u8, sig: [64]u8, msg: []const u8) void {
        const start = self.used;
        @memcpy(self.store[start..][0..32], &pubkey);
        @memcpy(self.store[start + 32 ..][0..64], &sig);
        var at = start + 96;
        at += fuzzSeedIntoLocal(self.store[at..], msg).len;
        self.entries[self.n] = self.store[start..at];
        self.used = at;
        self.n += 1;
    }

    fn build(self: *Bip340Corpus) []const []const u8 {
        const sk = @as([31]u8, @splat(0)) ++ [_]u8{1};
        const pk = Secp256k1.basePoint.affineCoordinates().x.toBytes(.big);
        const msg = @as([32]u8, @splat(0xAB));
        const sig = bip340Sign(&sk, &msg, @as([32]u8, @splat(0))) catch unreachable;
        self.push(pk, sig, &msg); // a real signature over a real key
        var flipped = sig;
        flipped[63] ^= 0x01; // one octet in `s`: still parses, fails the equation
        self.push(pk, flipped, &msg);
        var bad_r = sig;
        @memset(bad_r[0..32], 0xff); // `r >= p`: refused by `Fe.fromBytes`
        self.push(pk, bad_r, &msg);
        var bad_s = sig;
        @memset(bad_s[32..], 0xff); // `s >= n`: refused by `Scalar.fromBytes`
        self.push(pk, bad_s, &msg);
        var bad_pk = pk;
        bad_pk[31] ^= 0x01; // an x-only key with no even-y point
        self.push(bad_pk, sig, &msg);
        // The right signature over the WRONG message — the challenge-hash
        // path, which needs a non-empty message to differ at all.
        self.push(pk, sig, "a different message entirely");
        self.push(pk, sig, ""); // an empty message is legal for BIP340
        self.push(@splat(0), @splat(0), ""); // the all-zero input this used to run
        return self.entries[0..self.n];
    }
};

test "fuzz: bip340Verify never panics on arbitrary bytes" {
    var corpus: Bip340Corpus = .{};
    try std.testing.fuzz({}, fuzzBip340Verify, .{ .corpus = corpus.build() });
}

fn fuzzBip340Verify(_: void, smith: *std.testing.Smith) !void {
    var pubkey: [32]u8 = undefined;
    smith.bytes(&pubkey);
    var sig: [64]u8 = undefined;
    smith.bytes(&sig);
    var msg_buf: [96]u8 = undefined;
    // ⚠ One `smith.slice` call, never `bytes` followed by a ranged length: the
    // latter drew `msg_len == 0` on every input this target ever ran outside
    // `--fuzz`, so the message — which participates in the challenge hash, and
    // which this harness's own comment says is "fuzzed independently" — was
    // the empty string every round.
    const msg_len: usize = smith.slice(&msg_buf);

    _ = bip340Verify(pubkey, msg_buf[0..msg_len], sig);
}

test "corpus: the BIP340 seeds reach the verifier, and the counts are pinned" {
    var corpus: Bip340Corpus = .{};
    var accepted: usize = 0;
    // ⛔ The number the collapsed draw could not produce: message octets that
    // actually entered the challenge hash. It was 0 on every input.
    var msg_octets: usize = 0;
    for (corpus.build()) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var pubkey: [32]u8 = undefined;
        smith.bytes(&pubkey);
        var sig: [64]u8 = undefined;
        smith.bytes(&sig);
        var msg_buf: [96]u8 = undefined;
        const msg_len: usize = smith.slice(&msg_buf);
        msg_octets += msg_len;
        if (bip340Verify(pubkey, msg_buf[0..msg_len], sig)) accepted += 1;
    }
    try std.testing.expectEqual(@as(usize, 1), accepted);
    try std.testing.expectEqual(@as(usize, 188), msg_octets);
}

/// ⛔ A LOCAL COPY of `testkit.fuzz.seedInto`, and it has to be one. Enrolling this
/// module in `test_deps` puts it into `zig build check-testonly`, whose probe
/// imports the PUBLISHED module and references every declaration three levels
/// deep. That reaches `std.crypto.pcurves`'s secp256k1 scalar `sqrt`, which is a
/// `@compileError("unimplemented")` because the group order is 1 mod 4 — so the
/// probe cannot compile, through no fault of this module. Two of this
/// repository's own gates contradict each other for any module with a
/// declaration that refuses to be referenced outside a test build.
///
/// The anchor test below is what stops this copy drifting from
/// `modules/testkit/src/fuzz.zig`: it drives the real `std.testing.Smith` over
/// what this produces, exactly as testkit's own tests do.
fn fuzzSeedIntoLocal(out: []u8, frame: []const u8) []const u8 {
    std.debug.assert(out.len >= 4 + frame.len);
    std.mem.writeInt(u32, out[0..4], @intCast(frame.len), .little);
    @memcpy(out[4..][0..frame.len], frame);
    return out[0 .. 4 + frame.len];
}

test "the local seedInto helper produces what Smith.slice reads back" {
    var storage: [32]u8 = undefined;
    const s = fuzzSeedIntoLocal(&storage, "abcdef");
    var smith: std.testing.Smith = .{ .in = s };
    var buf: [32]u8 = undefined;
    const n = smith.slice(&buf);
    try std.testing.expectEqualStrings("abcdef", buf[0..n]);
}

test "bip340SignBlinded == bip340Sign, and it verifies" {
    const sk: [32]u8 = @splat(0x3c);
    const aux: [32]u8 = @splat(0x07);
    const seed: [32]u8 = @splat(0x99);
    var bl: Blinding = undefined;
    Blinding.fromSeedInto(&bl, &seed);
    var fixed: Blinding = undefined;
    Blinding.fromSeedInto(&fixed, null);
    const msg = "blinded";
    const want = try bip340Sign(&sk, msg, aux);
    try std.testing.expectEqualSlices(u8, &want, &(try bip340SignBlinded(&bl, &sk, msg, aux)));
    try std.testing.expectEqualSlices(u8, &want, &(try bip340SignBlinded(&fixed, &sk, msg, aux)));
    const P = try Secp256k1.combMulBase(sk, .big);
    try std.testing.expect(bip340Verify(P.affineCoordinates().x.toBytes(.big), msg, want));
    const zero: [32]u8 = @splat(0);
    try std.testing.expectError(error.InvalidSecretKey, bip340SignBlinded(&bl, &zero, msg, aux));
}

test "mutation 2026-11-25: bip340SignBlinded takes the blinded path for both fixed-base multiplies (a b·G off by G moves x(R) as modelled; one that cancels d'·G makes P the identity)" {
    const sk: [32]u8 = @splat(0x3c);
    const aux: [32]u8 = @splat(0x07);
    const seed: [32]u8 = @splat(0x99);
    var bl: Blinding = undefined;
    Blinding.fromSeedInto(&bl, &seed);
    defer bl.wipe();
    const good = try bip340Sign(&sk, "blinded", aux);
    try std.testing.expectEqualSlices(u8, &good, &(try bip340SignBlinded(&bl, &sk, "blinded", aux)));
    // A b·G off by E = G: every blinded product is off by E, so P' = P + E and R' = k'G + E,
    // k' derived from P' (BIP340). The model below recomputes x(R') from public pieces only.
    var base_pt = Secp256k1.basePoint; // a runtime copy: the affine conversion must not run at comptime
    std.mem.doNotOptimizeAway(&base_pt);
    const n = scalarmod.field_order;
    const b = n - bl.neg_b;
    var b_be: [32]u8 = undefined;
    std.mem.writeInt(u256, &b_be, b, .big);
    var bad = bl;
    bad.b_g = (try Secp256k1.combMulBase(b_be, .big)).add(base_pt).affineCoordinates();
    const Pp = (try Secp256k1.combMulBase(sk, .big)).add(base_pt).affineCoordinates();
    const dp = try Scalar.fromBytes(sk, .big);
    const d = if (Pp.y.isOdd()) dp.neg() else dp;
    const d_bytes = d.toBytes(.big);
    const px = Pp.x.toBytes(.big);
    const aux_hash = taggedHash("BIP0340/aux", &.{&aux});
    var t: [32]u8 = undefined;
    for (&t, d_bytes, aux_hash) |*ti, di, ai| ti.* = di ^ ai;
    const k0 = reduceToScalar(taggedHash("BIP0340/nonce", &.{ &t, &px, "blinded" }));
    const Rp = (try Secp256k1.combMulBase(k0.toBytes(.big), .big)).add(base_pt).affineCoordinates();
    const sig = try bip340SignBlinded(&bad, &sk, "blinded", aux);
    try std.testing.expectEqualSlices(u8, &Rp.x.toBytes(.big), sig[0..32]);
    // d'G blinded with b·G replaced by (b - d')G is the identity: InvalidSecretKey, only if the FIRST multiply is blinded too.
    const dk = std.mem.readInt(u256, &sk, .big);
    const x = if (b >= dk) b - dk else b + (n - dk);
    var x_be: [32]u8 = undefined;
    std.mem.writeInt(u256, &x_be, x, .big);
    var cancel = bl;
    cancel.b_g = (try Secp256k1.combMulBase(x_be, .big)).affineCoordinates();
    try std.testing.expectError(error.InvalidSecretKey, bip340SignBlinded(&cancel, &sk, "blinded", aux));
}
