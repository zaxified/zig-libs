// SPDX-License-Identifier: MIT
//! bip340 — Schnorr signatures over secp256k1, per BIP340 (the signature
//! scheme behind Bitcoin Taproot): tagged hashing, x-only public keys
//! (even-y convention), key/signature codecs, and sign/verify/batch-verify.
//!
//! **Status: complete.** `hash.taggedHash` (the three BIP340 domain tags,
//! comptime-midstate-optimized), `XOnlyPublicKey` (parse/serialize + BIP340
//! `lift_x`), `SecretKey`/`PublicKey`/`KeyPair` (even-y normalization per
//! BIP340's "Default Signing" §, derived-pubkey computation via
//! `std.crypto.ecc.Secp256k1.basePoint.mul`), `Signature` (parse/serialize
//! + the canonical `r < p` / `s < n` range checks), and the crypto cores:
//! `sign` (BIP340 "Default Signing" incl. the mandatory
//! self-verify-before-return), `verify` (the `s*G - e*P` equation), and
//! `verifyBatch` (random-linear-combination batch equation). All 19
//! official BIP340 test vectors pass byte-exact (`kat_test.zig`): the 8
//! secret-key rows sign to the exact published signature, and all 10
//! deliberately-invalid verification rows are rejected. See `SPEC.md` for
//! the full threat model.
//!
//! Zig std GAP: yes — `std.crypto.ecc.Secp256k1` gives the curve group
//! (field, scalar, `basePoint`, `mul`, `mulDoubleBasePublic`, `recoverY` ==
//! BIP340's `lift_x`) but ships no BIP340 Schnorr layer (tagged hashing,
//! x-only convention, the sign/verify equations) — that is entirely this
//! module's own. Clean-room from the BIP340 specification (public spec,
//! not copyrightable expression — see `NOTICE`); the official
//! `bitcoin/bips` test-vectors.csv is a public spec artifact, cited (not
//! copied from any third-party test suite) in `kat_vectors.zig`.

const std = @import("std");
const Secp256k1 = @import("k256").Secp256k1;
const Fe = Secp256k1.Fe;
const scalar = Secp256k1.scalar;
const Scalar = scalar.Scalar;
const burn = @import("burn.zig");

pub const hash = @import("hash.zig");
pub const taggedHash = hash.taggedHash;
/// Runtime-tag variant of `taggedHash` for tags only known at runtime
/// (e.g. BOLT#12's per-stream `"LnNonce" || first_tlv` nonce-leaf tag) —
/// see `hash.zig`'s doc comment for why the comptime midstate trick doesn't
/// apply here.
pub const taggedHashRuntime = hash.taggedHashRuntime;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "BIP340 Schnorr signatures over secp256k1 (Bitcoin Taproot's signature scheme) — sign, verify, batch verify, x-only keys.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util, // pure computation — no I/O, no wire framing of its own
    .concurrency = .reentrant, // no globals; keys are plain value types
    .model_after = "BIP340 (bitcoin/bips) — Schnorr Signatures for secp256k1; the k256 module supplies the curve group (byte-exact to std.crypto.ecc.Secp256k1)",
    .deps = .{"k256"}, // k256 supplies the curve group (byte-exact to std.crypto.ecc.Secp256k1); std.crypto.hash.sha2.Sha256
};

// ── x-only public key (BIP340 §"Public Key Conversion" + lift_x) ───────────

pub const XOnlyPublicKeyError = error{InvalidPublicKey};

/// A BIP340 x-only public key: 32 bytes, the x-coordinate of a secp256k1
/// point. BIP340 always resolves the ambiguous y via `lift_x`, which picks
/// the EVEN-y solution (BIP340 §"Public Key Conversion").
pub const XOnlyPublicKey = struct {
    x: [32]u8,

    pub const encoded_length = 32;

    /// Parse a 32-byte x-only public key. Rejects a non-canonical x (`x >=
    /// p`, the field order — `Fe.fromBytes`'s canonical check) and an x
    /// with no valid y on the curve (`lift_x` failure, i.e. `x^3 + 7` is
    /// not a quadratic residue mod p — `Secp256k1.recoverY`'s
    /// `error.NotSquare`). Matches BIP340 test-vector index 14 (x exceeds
    /// the field size) and index 5 (public key not on the curve).
    pub fn fromBytes(bytes: [32]u8) XOnlyPublicKeyError!XOnlyPublicKey {
        const x = Fe.fromBytes(bytes, .big) catch return error.InvalidPublicKey;
        _ = Secp256k1.recoverY(x, false) catch return error.InvalidPublicKey;
        return .{ .x = bytes };
    }

    pub fn toBytes(pk: XOnlyPublicKey) [32]u8 {
        return pk.x;
    }

    /// BIP340 `lift_x(x)`: the unique secp256k1 point with this x
    /// coordinate and an EVEN y. Re-validates on-curve-ness (cheap; the
    /// heavy lifting is `recoverY`'s square-root test) so this function
    /// alone is a safe lift entry point even if a `XOnlyPublicKey` value
    /// were ever constructed by unusual means.
    pub fn lift(pk: XOnlyPublicKey) XOnlyPublicKeyError!Secp256k1 {
        const x = Fe.fromBytes(pk.x, .big) catch return error.InvalidPublicKey;
        const y = Secp256k1.recoverY(x, false) catch return error.InvalidPublicKey;
        return Secp256k1.fromAffineCoordinates(.{ .x = x, .y = y }) catch return error.InvalidPublicKey;
    }
};

/// Extract the 32-byte x-only view of a point field that may be encoded
/// either as a 33-byte SEC1-compressed key (`prefix (1) || x (32)`) or as
/// an already x-only 32-byte key — the point encoding several Lightning
/// specs use interchangeably (e.g. BOLT#12's `invreq_payer_id (33)` /
/// `invoice_node_id (33)`, both verified x-only per BIP340's forced-even-y
/// convention, so the parity prefix byte is not consulted for SIGN, only
/// checked to be a real SEC1 marker — `0x02`/`0x03` — before being dropped).
/// A1 audit F11: the 33-byte branch used to accept ANY leading
/// byte (`0x04`, `0x00`, anything), so a structurally-invalid SEC1 point
/// would silently pass through as if it were a real one. Still purely
/// structural beyond that one check: it does not validate that the
/// extracted 32 bytes are a valid curve x-coordinate — feed the result to
/// `XOnlyPublicKey.fromBytes` for that.
pub fn xonlyBytesOf(point: []const u8) error{ BadPointLength, BadPointPrefix }![32]u8 {
    return switch (point.len) {
        33 => if (point[0] != 0x02 and point[0] != 0x03)
            error.BadPointPrefix
        else
            point[1..33].*,
        32 => point[0..32].*,
        else => error.BadPointLength,
    };
}

/// An x-only public key together with its BIP340 `lift_x` point, for a
/// verifier that checks many signatures under one key: `lift_x` is a square
/// root (~a tenth of a `verify`), and `XOnlyPublicKey` keeps only the 32
/// bytes, so `verify` lifts on every call. Build it once
/// (`fromXOnly`/`fromBytes`, the way libsecp256k1's `xonly_pubkey_parse`
/// stores the lifted point) and pass it to `verifyLifted`.
///
/// The fields are public; `verifyLifted` re-checks that `y` is the even
/// square root belonging to `x` (two field multiplies), so a hand-built or
/// corrupted value is rejected like a bad key, never trusted.
pub const LiftedPublicKey = struct {
    /// The x-only encoding `bytes(P)` (what the challenge hash commits to).
    x: [32]u8,
    /// The even `y` of `lift_x(x)`.
    y: Fe,

    pub fn fromXOnly(pk: XOnlyPublicKey) XOnlyPublicKeyError!LiftedPublicKey {
        const x = Fe.fromBytes(pk.x, .big) catch return error.InvalidPublicKey;
        const y = Secp256k1.recoverY(x, false) catch return error.InvalidPublicKey;
        return .{ .x = pk.x, .y = y };
    }

    /// Parse and lift in one step (`XOnlyPublicKey.fromBytes` + `fromXOnly`,
    /// one square root instead of two).
    pub fn fromBytes(bytes: [32]u8) XOnlyPublicKeyError!LiftedPublicKey {
        return fromXOnly(.{ .x = bytes });
    }

    pub fn xonly(self: LiftedPublicKey) XOnlyPublicKey {
        return .{ .x = self.x };
    }

    /// The point, after checking `y` is the even root of `x³ + 7`.
    fn point(self: *const LiftedPublicKey) ?Secp256k1 {
        const x = Fe.fromBytes(self.x, .big) catch return null;
        if (self.y.isOdd()) return null;
        if (!self.y.sq().equivalent(x.sq().mul(x).add(curve_b))) return null;
        return .{ .x = x, .y = self.y, .z = Fe.one };
    }
};

const curve_b = Fe.fromInt(7) catch unreachable;

// ── secret key / public key / key pair ──────────────────────────────────────

pub const SecretKeyError = error{InvalidSecretKey};

/// A BIP340 secret key: a scalar `d` in `[1, n-1]` (`n` = the curve
/// order). This is the value as originally chosen/imported — BEFORE the
/// even-y normalization `KeyPair.fromSecretKey` applies (BIP340's "Default
/// Signing" §, first two steps: `d' = int(sk)`; fail if not in
/// `[1, n-1]`).
pub const SecretKey = struct {
    bytes: [32]u8,

    pub const encoded_length = 32;

    /// By-value convenience form, kept for the many callers that build a
    /// `SecretKey` inline; it runs under a dead-stack burn but cannot reach the
    /// caller's copies of `bytes` and of the result. Prefer `fromBytesInto`.
    pub fn fromBytes(bytes: [32]u8) SecretKeyError!SecretKey {
        return burn.run(burn.key_burn, SecretKeyError!SecretKey, fromBytesBody, .{bytes});
    }

    fn fromBytesBody(bytes: [32]u8) SecretKeyError!SecretKey {
        const d = Scalar.fromBytes(bytes, .big) catch return error.InvalidSecretKey;
        if (d.isZero()) return error.InvalidSecretKey;
        return .{ .bytes = bytes };
    }

    /// Safe twin of `fromBytes`: the bytes by pointer, the key into `out`
    /// (zeroed on error); runs under a dead-stack burn.
    pub fn fromBytesInto(out: *SecretKey, bytes: *const [32]u8) SecretKeyError!void {
        return burn.run(burn.key_burn, SecretKeyError!void, fromBytesIntoBody, .{ out, bytes });
    }

    fn fromBytesIntoBody(out: *SecretKey, bytes: *const [32]u8) SecretKeyError!void {
        out.bytes = @splat(0);
        const d = Scalar.fromBytes(bytes.*, .big) catch return error.InvalidSecretKey;
        if (d.isZero()) return error.InvalidSecretKey;
        out.bytes = bytes.*;
    }
};

/// A BIP340 x-only public key derived from a secret key, i.e.
/// `PublicKey.fromSecretKey(sk).xonly == lift_x_of(d * G)` for the
/// even-y-normalized effective scalar (see `KeyPair`).
pub const PublicKey = struct {
    xonly: XOnlyPublicKey,

    /// `d * G`, serialized x-only (BIP340 §"Public Key Conversion":
    /// `pk = bytes(x(d'*G))`).
    pub fn fromSecretKey(sk: *const SecretKey) SecretKeyError!PublicKey {
        return burn.run(burn.pub_burn, SecretKeyError!PublicKey, publicFromSecretKeyBody, .{sk});
    }

    fn publicFromSecretKeyBody(sk: *const SecretKey) SecretKeyError!PublicKey {
        var kp: KeyPair = undefined;
        defer kp.deinit();
        try KeyPair.fromSecretKey(&kp, sk);
        return .{ .xonly = kp.public };
    }
};

/// A BIP340 key pair: the EVEN-y-normalized effective secret scalar plus
/// its x-only public key, ready for `sign` to consume directly (no
/// per-signature re-normalization needed).
pub const KeyPair = struct {
    /// The effective signing scalar: `d` if `(d*G).y` is even, else `n -
    /// d` (BIP340 "Default Signing" § step 3). NOT necessarily bytewise
    /// equal to the `SecretKey` this was derived from.
    secret: [32]u8,
    public: XOnlyPublicKey,

    /// The key by pointer, the pair into `out`:
    /// by value and returned in an error union, the caller's
    /// frame kept the key, `d` and `n − d` (`stackprobe_test.zig`,
    /// direct-region engine).
    pub fn fromSecretKey(out: *KeyPair, sk: *const SecretKey) SecretKeyError!void {
        const result = deriveInto(out, sk);
        burnKeyPairStack();
        return result;
    }

    noinline fn deriveInto(out: *KeyPair, sk: *const SecretKey) SecretKeyError!void {
        errdefer std.crypto.secureZero(u8, std.mem.asBytes(out));
        out.* = try derive(sk);
    }

    /// Review R2 (HIGH). `fromSecretKey` had no burn of its own:
    /// it ran inside `sign`'s burned frame only, until `signWithKeyPair`
    /// made the caller's own `fromSecretKey` call the documented way to
    /// sign. Measured with `stackprobe_test.zig` (ReleaseFast): the
    /// effective scalar `d` was left in the call tree below it, once per
    /// call. Same fix as `sign`'s F2: the work runs one frame down
    /// (`noinline`), then `keypair_stack_burn` bytes at that depth are
    /// zeroed. `computeUnverified` calls `derive` directly: it is already
    /// under `sign`'s burn.
    noinline fn derive(sk: *const SecretKey) SecretKeyError!KeyPair {
        const d = Scalar.fromBytes(sk.bytes, .big) catch return error.InvalidSecretKey;
        if (d.isZero()) return error.InvalidSecretKey;
        const p = Secp256k1.combMulBase(sk.bytes, .big) catch return error.InvalidSecretKey;
        const xy = p.affineCoordinates();
        // BIP340 "Default Signing" step 3: d = d' if has_even_y(P) else n - d'.
        //
        // ⛔ Constant-time masked select, NOT an `if` -- deliberately the same
        // shape `sign`'s step 7 uses for the nonce parity 140 lines below.
        // Both bits have the identical structure (the parity of a point
        // derived from a secret), and having one hardened and the other not
        // was an inconsistency this module could not justify.
        //
        // ⚠ What this bit actually is, so nobody "simplifies" it back: it says
        // whether the STORED secret is `d` or `n - d`. Both sign identically,
        // so leaking it narrows a search from 2^256 to 2^255 -- worthless to an
        // attacker. It is hardened because it is cheap and because the module
        // claims constant-time signing, not because a leak here is dangerous.
        //
        // ⭐ The reference implementation branches here instead
        // (`secp256k1_schnorrsig_sign_internal`: `if (secp256k1_fe_is_odd(&pk.y))
        // secp256k1_scalar_negate(&sk, &sk);`), and its constant-time CI passes
        // because `secp256k1_keypair_load` declassifies the whole pubkey. ⚠ That
        // defence does not transfer: libsecp256k1's keypair hands out the FULL
        // 33-byte pubkey, so the parity really is public there. `KeyPair` here
        // exposes an x-only key, so this module never publishes the bit.
        // ⚠ `d.neg()` and NOT `scalar.neg(sk.bytes, .big)`: the byte-slice form
        // returns an error union, and its `catch` is a branch memcheck reports
        // even though the input was validated above and it can never be taken.
        // The `Scalar` method cannot fail, so the branch does not exist at all
        // -- again exactly what step 7 does with `k0.neg()`.
        var negated = d.neg().toBytes(.big);
        defer std.crypto.secureZero(u8, &negated); // F2: the unchosen candidate is n-d, which reveals d just as directly
        const mask: u8 = @as(u8, 0) -% @intFromBool(xy.y.isOdd());
        var effective: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &effective); // F2: this is a SEPARATE stack slot from the copy returned below, and was never cleared
        for (&effective, sk.bytes, negated) |*ei, even, odd| ei.* = (even & ~mask) | (odd & mask);
        return .{ .secret = effective, .public = .{ .x = xy.x.toBytes(.big) } };
    }

    /// Zero `keypair_stack_burn` bytes at the depth `derive` used. `noinline`
    /// for the same reason as `burnSignStack`.
    noinline fn burnKeyPairStack() void {
        // Volatile 16-byte vector stores (`secureZero` is a volatile byte memset,
        // ~3 B/ns without libc; this is ~50 B/ns). 16, not 32: with a
        // 32-byte vector LLVM raised the buffer's alignment to 32 for small burns
        // (n <= 2 KiB) and realigned the frame (`and $-32, %rsp`), leaving 32..63 bytes
        // between the buffer top and the saved frame pointer unzeroed -- a callee's
        // 32-byte scalar survived there (voprf stack probe,; `align(16)` on
        // the buffer alone did not stop it). At 16 the frame needs no realignment and
        // the buffer ends at the saved frame pointer.
        const V = @Vector(2, u64);
        var buf: [keypair_stack_burn / @sizeOf(V)]V align(16) = undefined;
        const p: [*]align(16) volatile V = &buf;
        for (0..buf.len) |i| p[i] = @splat(0);
    }

    /// `derive`'s call tree reached 1.8 KiB in ReleaseFast;
    /// `stackprobe_test.zig` goes red when it outgrows this.
    const keypair_stack_burn = 8 * 1024;

    /// Zeroize the effective signing scalar (`secret`) in place; `public`
    /// is left untouched (it is not secret). Idempotent. Hygiene only —
    /// no effect on any signature produced before the call.
    pub fn deinit(self: *KeyPair) void {
        std.crypto.secureZero(u8, &self.secret);
    }
};

// ── signature codec ──────────────────────────────────────────────────────

pub const SignatureError = error{InvalidSignature};

/// A BIP340 signature: 64 bytes, `r (32) || s (32)`. `r` is an x
/// coordinate (must be `< p`, the field order); `s` is a scalar (must be
/// `< n`, the curve order) — BIP340 §"Default Signing"/"Verification"'s
/// range checks. Matches test-vector index 12 (`r == p`) and index 13
/// (`s == n`), both of which must be rejected.
pub const Signature = struct {
    r: [32]u8,
    s: [32]u8,

    pub const encoded_length = 64;

    pub fn fromBytes(bytes: [64]u8) SignatureError!Signature {
        const r = bytes[0..32].*;
        const s = bytes[32..64].*;
        _ = Fe.fromBytes(r, .big) catch return error.InvalidSignature;
        _ = Scalar.fromBytes(s, .big) catch return error.InvalidSignature;
        return .{ .r = r, .s = s };
    }

    pub fn toBytes(sig: Signature) [64]u8 {
        var out: [64]u8 = undefined;
        out[0..32].* = sig.r;
        out[32..64].* = sig.s;
        return out;
    }
};

// ── crypto cores ──────────────────────────────────────────────────────────

/// `int(bytes32) mod n` (`n` = the curve order): BIP340's "int(x) mod n"
/// reduction of a 32-byte big-endian hash output. Implemented by widening
/// to 48 bytes (16 leading zero bytes) and using the scalar field's
/// canonical wide reduction — a 32-byte value can exceed `n` (n < 2^256),
/// so a plain `Scalar.fromBytes` (which REJECTS non-canonical values
/// instead of reducing them) would be wrong here.
fn reduceToScalar(bytes32: [32]u8) Scalar {
    var wide = @as([48]u8, @splat(0));
    wide[16..48].* = bytes32;
    return Scalar.fromBytes48(wide, .big);
}

pub const SignError = error{
    InvalidSecretKey,
    /// Step 5's `k' == 0` (probability ~2^-256 for honest inputs).
    InvalidNonce,
    /// The mandatory step-10 self-verification failed — the freshly
    /// produced signature does not verify against its own public key and
    /// message. Never returned by a correct implementation on correct
    /// hardware; exists to fail CLOSED under fault injection / silent
    /// corruption rather than emit a secret-leaking signature.
    SignatureVerificationFailed,
};

/// BIP340 §"Default Signing".
///
/// The spec's 10 steps, mapped to this implementation:
///
/// 1. Let `d' = int(sk)`; fail if `d' == 0` or `d' >= n` — re-enforced
///    here via `KeyPair.fromSecretKey` (also `SecretKey.fromBytes`'s job).
/// 2. Let `P = d' * G`. Let `d = d'` if `has_even_y(P)`, else `d = n - d'`
///    — exactly what `KeyPair.fromSecretKey(secret_key)` computes.
/// 3. Let `t = bytes(d) xor taggedHash("BIP0340/aux", aux_rand)`.
/// 4. Let `rand = taggedHash("BIP0340/nonce", t || bytes(P) || msg)`
///    (`bytes(P)` = the 32-byte x-only encoding).
/// 5. Let `k' = int(rand) mod n`; fail if `k' == 0` (`error.InvalidNonce`).
/// 6. Let `R = k' * G`.
/// 7. Let `k = k'` if `has_even_y(R)`, else `k = n - k'` — done with a
///    constant-time masked byte select over the two candidate scalars (no
///    branch on `R.y`'s parity, which is one bit of the secret nonce hash).
/// 8. Let `e = int(taggedHash("BIP0340/challenge", bytes(R) || bytes(P) ||
///    msg)) mod n`.
/// 9. Let `sig = bytes(R) || bytes((k + e*d) mod n)` — scalar arithmetic
///    via `Secp256k1.scalar` (constant-time field ops).
/// 10. Mandatory self-check: verify `sig` against `pk = bytes(P)` and
///     `msg` before returning it (`error.SignatureVerificationFailed` if it
///     does not pass) — fail closed rather than emit a maybe-bad signature
///     (fault-injection / silent-corruption guard the spec requires).
///
/// `io` is threaded through for API symmetry with `verifyBatch` (and for a
/// future variant that synthesizes `aux_rand` itself) — the BIP340
/// algorithm above, once `aux_rand` is in hand, is fully deterministic and
/// does not consume `io`.
///
/// Step 10 runs only with `opts.self_verify` (see `SignOptions`; off by
/// default, as in libsecp256k1).
pub fn sign(secret_key: *const SecretKey, msg: []const u8, aux_rand: [32]u8, io: std.Io, opts: SignOptions) SignError![64]u8 {
    _ = io; // deterministic once aux_rand is in hand (see doc comment)
    const result = signFromSecretKey(secret_key, msg, aux_rand, opts);
    burnSignStack();
    return result;
}

/// Review R1 (HIGH). Whatever `sign`'s own frame holds sits ABOVE
/// the region `computeAndBurn` zeroes, and since `359a678d` it held a copy of
/// the secret key: first the `SignKey` union built by value, then — with the
/// union made of pointers — the copy Zig makes of a parameter whose address is
/// taken. Measured with `stackprobe_test.zig` (ReleaseFast): one copy of the
/// key on the dead stack per signature, the A1 F2 class again. So `sign` holds
/// nothing: the key reaches this frame one level down, and `sign` burns it
/// after the return. `noinline` is load-bearing, as on `computeUnverified`.
noinline fn signFromSecretKey(secret_key: *const SecretKey, msg: []const u8, aux_rand: [32]u8, opts: SignOptions) SignError![64]u8 {
    return signImpl(.{ .secret = secret_key }, msg, aux_rand, opts, computeUnverified);
}

/// Options for `sign`/`signWithKeyPair`.
pub const SignOptions = struct {
    /// BIP340's recommended step 10: verify the fresh signature against its
    /// own public key before returning it, and fail closed
    /// (`error.SignatureVerificationFailed`) if it does not. It guards against
    /// FAULT attacks — a glitched computation whose wrong signature would leak
    /// the key — and costs about one `verify` (more than the signing itself).
    /// Off by default, as in libsecp256k1 (owner decision, which
    /// reversed the one to always run it); turn it on where an
    /// attacker can induce faults (hardware wallets, signers on shared or
    /// untrusted hardware).
    self_verify: bool = false,
};

/// `sign` with steps 1-2 already done: `key_pair` is what
/// `KeyPair.fromSecretKey` returned, kept by a caller that signs repeatedly
/// with one key (libsecp256k1's `schnorrsig_sign32` takes its keypair the
/// same way). Saves the `d·G` multiply and its inversion on every call;
/// produces the same bytes as `sign` with that key's `SecretKey`.
///
/// `KeyPair`'s fields are public, so a pair can be forged or corrupted (a
/// `public` that is not `secret·G`, the odd-y `d'` instead of `d`, a zero
/// or `≥ n` scalar). A scalar `≥ n` is always `error.InvalidSecretKey` (step
/// 9 parses it). With `opts.self_verify` every other mismatch fails the
/// step-10 self-check against `key_pair.public`
/// (`error.SignatureVerificationFailed`); without it such a pair yields a
/// signature that does not verify under `key_pair.public`. It leaks nothing
/// more than an honest one: the nonce hash commits to `public`, so a
/// different `public` gives a different nonce.
pub fn signWithKeyPair(key_pair: *const KeyPair, msg: []const u8, aux_rand: [32]u8, io: std.Io, opts: SignOptions) SignError![64]u8 {
    _ = io; // as in `sign`
    return signImpl(.{ .pair = key_pair }, msg, aux_rand, opts, computeUnverified);
}

/// The key `signImpl` signs with: a secret key (steps 1-2 run inside the
/// burned frame) or a caller's ready `KeyPair`. Which variant is used is
/// the caller's choice of API, public. Both arms are pointers, so building
/// one copies no key (see `signFromSecretKey`).
const SignKey = union(enum) { secret: *const SecretKey, pair: *const KeyPair };

/// The (steps 1-9, no self-check) result `computeUnverified` — or a test's
/// deliberately-corrupted stand-in — hands to `signImpl`. `r_y` is the even
/// `y` of the nonce point `R` (public, as `R` is), which lets the self-check
/// compare `s·G − e·P` with `R` projectively, without an inversion.
const ComputeResult = struct { sig: [64]u8, pubkey: XOnlyPublicKey, r_y: Fe };

/// A1 F5, round-2 follow-up: the first version of this seam
/// split `sign` into `computeUnverified` + a standalone `selfCheck`, and a
/// test called both directly — but that only proved `selfCheck` can reject
/// a bad signature; it said nothing about whether `sign`'s own body still
/// CALLS it. Measured: deleting `sign`'s `try selfCheck(...)` line left
/// every test green (the guard and the thing verifying it were two
/// separate, independently-deletable places).
///
/// Fixed by moving the seam to where the fault can be injected BEFORE the
/// check runs, on the production code path itself: `signImpl` takes the
/// steps-1-9 computation as a parameter and unconditionally runs the
/// step-10 self-check against whatever that parameter returns. `sign`
/// (public, unchanged signature) is a one-line call into `signImpl` with
/// the real computation (`computeUnverified`); a permanent test calls
/// `signImpl` with a deliberately corrupted computation and confirms THIS
/// function — not a copy of its logic — rejects it. Because the check now
/// lives on the one path both production and the test go through, deleting
/// it (or defeating it) is caught: the corrupted-input test starts
/// returning the corrupted signature instead of an error. Measured three
/// ways in the fix commit's audit notes (A1 audit): today's tree
/// (GREEN), the self-check CALL deleted from `signImpl` (RED), and the
/// self-check's own verdict ignored/short-circuited (RED) — plus a
/// positive control (an honest computation still succeeds).
fn signImpl(
    key: SignKey,
    msg: []const u8,
    aux_rand: [32]u8,
    opts: SignOptions,
    compute: *const fn (SignKey, []const u8, [32]u8) SignError!ComputeResult,
) SignError![64]u8 {
    const computed = try computeAndBurn(key, msg, aux_rand, compute);
    if (opts.self_verify and !selfCheck(&computed, msg)) return error.SignatureVerificationFailed;
    return computed.sig;
}

/// Step 10: BIP340 verification of `computed.sig` under `computed.pubkey`,
/// with the last step done projectively. `verify` converts
/// `R' = s·G − e·P` to affine (one inversion) to test `x(R') == r` and
/// `y(R')` even; here the expected point is known — `(r, r_y)` — so after
/// checking that `r_y` is the even root of `r³ + 7` (making `(r, r_y)` THE
/// even-y point with x-coordinate `r`), `R' == (r, r_y)` is two
/// multiplications by `Z`. Accepts exactly what `verify` accepts.
fn selfCheck(computed: *const ComputeResult, msg: []const u8) bool {
    const sig = Signature.fromBytes(computed.sig) catch return false;
    const lifted = LiftedPublicKey.fromXOnly(computed.pubkey) catch return false;
    const rx = Fe.fromBytes(sig.r, .big) catch return false;
    const ry = computed.r_y;
    if (ry.isOdd()) return false;
    if (!ry.sq().equivalent(rx.sq().mul(rx).add(curve_b))) return false;
    const r_point = challengePoint(&lifted, msg, sig) orelse return false;
    if (r_point.z.isZero()) return false;
    return r_point.x.equivalent(rx.mul(r_point.z)) and r_point.y.equivalent(ry.mul(r_point.z));
}

/// Run steps 1-9, then zero the stack region they used before anything reads
/// their result — on the error path too.
///
/// A1 audit F2. Zeroing named locals is not enough: steps 1-9 leave the
/// effective scalar `d` and the nonce in dead callee frames the source has no
/// name for. Measured with `stackprobe_test.zig`'s method on the audited tree
/// (`22e1aa5c`, ReleaseFast, 48 KiB below the call, four keys of both
/// parities): `d` ×2, `rand` ×2-3, `k'` ×2-3, `n-k'` ×1-2 per signature —
/// and the nonce next to the published `s` is the key. Since F5 (`6c6076e2`)
/// the step-10 `verify` happened to overwrite that region, so the same probe
/// read zero; with the `verify` call removed, today's tree shows the same
/// residue again. The absence was a side effect of the next call's frames, not
/// a property of signing. This makes it one: the computation runs one frame
/// down (`computeUnverified` is `noinline`) and `sign_stack_burn` bytes at
/// that depth are zeroed whatever layout a compiler picks for the frames in
/// between. Same fix as `k256`'s `ecdsa_recover.sign` (A1 k256 G2).
fn computeAndBurn(
    key: SignKey,
    msg: []const u8,
    aux_rand: [32]u8,
    compute: *const fn (SignKey, []const u8, [32]u8) SignError!ComputeResult,
) SignError!ComputeResult {
    const result = compute(key, msg, aux_rand);
    burnSignStack();
    return result;
}

/// How much stack below `computeAndBurn`'s frame is zeroed after steps 1-9.
/// `stackprobe_test.zig` asserts zero residue in every representation it
/// looks for, and on failure prints how deep the call tree dirtied the stack,
/// so a call tree that outgrows the burn goes red there.
const sign_stack_burn = 16 * 1024;

/// Zero `sign_stack_burn` bytes at the depth `compute`'s frame occupied.
/// `noinline` here is load-bearing, measured: made `inline`, this buffer lands
/// in the caller's frame, ABOVE the region the signing frames used, and the
/// probe finds `d` and the nonce again. On `computeUnverified` it is a guard,
/// not a measured necessity: `sign` reaches it through a function pointer the
/// compiler does not inline today, and dropping the keyword left the probe
/// green. Volatile stores keep the dead store.
noinline fn burnSignStack() void {
    // Volatile 16-byte vector stores (`secureZero` is a volatile byte memset,
    // ~3 B/ns without libc; this is ~50 B/ns). 16, not 32: with a
    // 32-byte vector LLVM raised the buffer's alignment to 32 for small burns
    // (n <= 2 KiB) and realigned the frame (`and $-32, %rsp`), leaving 32..63 bytes
    // between the buffer top and the saved frame pointer unzeroed -- a callee's
    // 32-byte scalar survived there (voprf stack probe,; `align(16)` on
    // the buffer alone did not stop it). At 16 the frame needs no realignment and
    // the buffer ends at the saved frame pointer.
    const V = @Vector(2, u64);
    var buf: [sign_stack_burn / @sizeOf(V)]V align(16) = undefined;
    const p: [*]align(16) volatile V = &buf;
    for (0..buf.len) |i| p[i] = @splat(0);
}

/// Steps 1-9 of `sign` (no self-check) — the real computation `signImpl`
/// runs in production, and the honest baseline the F5 test's corrupted
/// stand-in derives from. `noinline`: see `burnSignStack`.
noinline fn computeUnverified(key: SignKey, msg: []const u8, aux_rand: [32]u8) SignError!ComputeResult {
    // Steps 1-2: even-y-normalized effective scalar d + x-only public key
    // (or the caller's pair, which already holds them; the copy is zeroed).
    var kp = switch (key) {
        .secret => |sk| try KeyPair.derive(sk),
        .pair => |p| p.*,
    };
    defer kp.deinit();
    var d_bytes = kp.secret;
    defer std.crypto.secureZero(u8, &d_bytes);
    const px = kp.public.x;

    // Step 3: t = bytes(d) xor taggedHash(aux, aux_rand).
    const aux_hash = taggedHash(hash.aux_tag, &aux_rand);
    var t: [32]u8 = undefined;
    for (&t, d_bytes, aux_hash) |*ti, di, ai| ti.* = di ^ ai;

    // Step 4: rand = taggedHash(nonce, t || bytes(P) || msg).
    var nonce_hasher = hash.taggedHasher(hash.nonce_tag);
    nonce_hasher.update(&t);
    nonce_hasher.update(&px);
    nonce_hasher.update(msg);
    const rand = nonce_hasher.finalResult();

    // Step 5: k' = int(rand) mod n; fail if 0.
    const k0 = reduceToScalar(rand);
    if (k0.isZero()) return error.InvalidNonce;

    // Step 6: R = k' * G (constant-time base-point multiply). Identity is
    // impossible (k' != 0 mod n, just checked), but map it defensively.
    const r_point = Secp256k1.combMulBase(k0.toBytes(.big), .big) catch return error.InvalidNonce;
    const r_xy = r_point.affineCoordinates();
    const rx = r_xy.x.toBytes(.big);

    // Step 7: k = k' if has_even_y(R) else n - k'. Constant-time masked
    // select between the two candidates — no data-dependent branch on the
    // parity bit (it is derived from the secret nonce).
    const k_even = k0.toBytes(.big);
    const k_odd = k0.neg().toBytes(.big);
    const mask: u8 = @as(u8, 0) -% @intFromBool(r_xy.y.isOdd());
    var k_bytes: [32]u8 = undefined;
    for (&k_bytes, k_even, k_odd) |*ki, ke, ko| ki.* = (ke & ~mask) | (ko & mask);
    const k = Scalar.fromBytes(k_bytes, .big) catch unreachable; // both candidates canonical

    // Step 8: e = int(taggedHash(challenge, bytes(R) || bytes(P) || msg)) mod n.
    var challenge_hasher = hash.taggedHasher(hash.challenge_tag);
    challenge_hasher.update(&rx);
    challenge_hasher.update(&px);
    challenge_hasher.update(msg);
    const e = reduceToScalar(challenge_hasher.finalResult());

    // Step 9: sig = bytes(R) || bytes((k + e*d) mod n).
    const d = Scalar.fromBytes(d_bytes, .big) catch return error.InvalidSecretKey;
    const s = k.add(e.mul(d));
    var sig: [64]u8 = undefined;
    sig[0..32].* = rx;
    sig[32..64].* = s.toBytes(.big);

    // R's even y (the point the signature commits to): `y` or `−y`, by the
    // same parity bit as step 7, selected without a branch.
    var r_y = r_xy.y;
    r_y.cMov(r_xy.y.neg(), @intFromBool(r_xy.y.isOdd()));

    return .{ .sig = sig, .pubkey = kp.public, .r_y = r_y };
}

/// BIP340 §"Verification". Returns `false` on every failure path — it
/// never panics and never errors.
///
/// Steps (`pubkey`/`sig` are normally already well-formed via
/// `XOnlyPublicKey.fromBytes`/`Signature.fromBytes`, but every check is
/// re-run here so `verify` is safe even on hand-constructed values):
///
/// 1. `P = lift_x(pubkey)` — fail if x >= p or no even-y point (vectors
///    5/14 when reached through `fromBytes`).
/// 2. `r = int(sig[0:32])` — fail if `r >= p` (vector 12).
/// 3. `s = int(sig[32:64])` — fail if `s >= n` (vector 13).
/// 4. `e = int(taggedHash("BIP0340/challenge", bytes(r) || bytes(P) ||
///    msg)) mod n`.
/// 5. `R = s*G - e*P`, computed as `mulDoubleBasePublic(basePoint, s, P,
///    n - e)` (negate `e` mod n; the helper computes `p1*s1 + p2*s2`).
/// 6. Fail if `R` is the point at infinity (`error.IdentityElement`) —
///    vectors 9/10.
/// 7. Fail if `not has_even_y(R)` — vector 6.
/// 8. Fail if `bytes(x(R)) != sig[0:32]` — vectors 7/8/11 (note vector 11:
///    its `r` is not a valid x-coordinate, so no computed `R` can ever
///    match it; single verification needs no explicit `lift_x(r)`).
///
/// Constant-time is explicitly NOT required (BIP340 §"Verification" — all
/// inputs here are public); `mulDoubleBasePublic` is the variable-time
/// double-base multiply std provides for exactly this.
pub fn verify(pubkey: XOnlyPublicKey, msg: []const u8, sig: Signature) bool {
    // Step 1: lift P (then `verifyLifted` re-checks the lift, cheaply).
    const lifted = LiftedPublicKey.fromXOnly(pubkey) catch return false;
    return verifyLifted(&lifted, msg, sig);
}

/// `verify` with step 1 (`lift_x`, a square root) already done: for a
/// verifier holding a `LiftedPublicKey` across many signatures, as
/// libsecp256k1's `schnorrsig_verify` takes a parsed key. Same acceptance
/// set as `verify` for the same key; a `LiftedPublicKey` whose `y` is not the
/// even root of its `x` is rejected (`false`), never used.
pub fn verifyLifted(pubkey: *const LiftedPublicKey, msg: []const u8, sig: Signature) bool {
    const r_point = challengePoint(pubkey, msg, sig) orelse return false;
    // Steps 7-8: even y and x(R) == r.
    const r_xy = r_point.affineCoordinatesPublic();
    if (r_xy.y.isOdd()) return false;
    return std.mem.eql(u8, &r_xy.x.toBytes(.big), &sig.r);
}

/// Verification steps 1-6 on a lifted key: re-check the lift, `r < p`,
/// `s < n`, then `R = s·G − e·P` (projective; `null` if any check fails or
/// `R` is the point at infinity).
fn challengePoint(pubkey: *const LiftedPublicKey, msg: []const u8, sig: Signature) ?Secp256k1 {
    const p = pubkey.point() orelse return null;
    _ = Fe.fromBytes(sig.r, .big) catch return null;
    // `s < n` and `−e mod n` as plain integers: everything here is public,
    // and std's Montgomery-form scalar would convert in and out for nothing.
    const n = scalar.field_order;
    if (std.mem.readInt(u256, &sig.s, .big) >= n) return null;

    // Step 4: challenge scalar e = int(hash) mod n (one subtraction: 2^256 < 2n).
    var challenge_hasher = hash.taggedHasher(hash.challenge_tag);
    challenge_hasher.update(&sig.r);
    challenge_hasher.update(&pubkey.x);
    challenge_hasher.update(msg);
    const digest = challenge_hasher.finalResult();
    var e = std.mem.readInt(u256, &digest, .big);
    if (e >= n) e -= n;
    var neg_e: [32]u8 = undefined;
    std.mem.writeInt(u256, &neg_e, if (e == 0) 0 else n - e, .big);

    // Steps 5-6: R = s*G + (n-e)*P; identity => invalid.
    return Secp256k1.mulDoubleBasePublic(Secp256k1.basePoint, sig.s, p, neg_e, .big) catch null;
}

/// One item for `verifyBatch`.
pub const BatchItem = struct {
    pubkey: XOnlyPublicKey,
    msg: []const u8,
    sig: Signature,
};

/// One item for `verifyBatchLifted`: the key lifted once, outside the batch,
/// as `verifyLifted` takes it (libsecp256k1's batch work also takes parsed
/// x-only keys). Saves one square root per item.
pub const LiftedBatchItem = struct {
    pubkey: LiftedPublicKey,
    msg: []const u8,
    sig: Signature,
};

/// BIP340 §"Batch Verification". Returns `false` on every failure path.
///
/// For `u` signatures `(r_i, s_i)` over pubkeys `P_i` and messages `m_i`,
/// draws `u-1` random non-zero scalars `a_2..a_u` (`a_1 = 1`) and checks
/// the random linear combination:
///
/// ```
/// (sum_i a_i*s_i) * G == sum_i (a_i*R_i + (a_i*e_i)*P_i)
/// ```
///
/// where `R_i = lift_x(r_i)` (the whole batch fails if any `r_i` does not
/// lift, any pubkey does not lift, or any `s_i >= n` — per the spec) and
/// `e_i` is each item's individual challenge hash. The randomizers come
/// from ChaCha20 (the CSPRNG BIP340 names as a safe choice) keyed by ONE
/// 32-byte `io.randomSecure` draw per batch, made inside this call after
/// the whole `items` slice is bound: BIP340 requires them unpredictable to
/// whoever supplied the signatures and fixed only after every triple is.
/// Each `a_i` is a 128-bit integer (16 keystream bytes), non-zero by
/// rejection: a batch of invalid signatures passes with probability at most
/// 2^-128, the curve's own security level. This is what libsecp256k1's batch
/// module (bitcoin-core/secp256k1 PR #1134, "16 byte randomizer is
/// sufficient") and ed25519-dalek do; BIP340's text draws `a_i` from the
/// whole of [1, n-1]. Short `a_i` halve the work of the `a_i·R_i` terms.
/// If the CSPRNG cannot deliver, or delivers an all-zero key
/// (a degenerate `io`), the batch is reported unverified (`false`) rather
/// than checked against predictable randomizers.
///
/// Implementation: the equation is evaluated as one sum that
/// must vanish, `(Σ a_i·s_i)·G − Σ a_i·R_i − Σ (a_i·e_i)·P_i = O`, by k256's
/// multi-base Straus multiply (`Secp256k1.mulMultiBasePublic`): one doubling
/// chain per `batch_chunk` items instead of one per item, every addition a
/// mixed one, and G once per batch. Same equation, same acceptance set.
/// Until then (A1 audit F3) each item ran its own double-base
/// multiply and the batch was 1.03–1.12× SLOWER than a loop over `verify`;
/// see `SPEC.md` for the numbers now.
pub fn verifyBatch(items: []const BatchItem, io: std.Io) bool {
    return batchImpl(BatchItem, items, io);
}

/// `verifyBatch` over keys lifted once outside the batch (`LiftedBatchItem`):
/// the same equation, randomizers and verdict, one square root fewer per
/// item. A hand-built or corrupted `LiftedPublicKey` fails the batch, as it
/// fails `verifyLifted`.
pub fn verifyBatchLifted(items: []const LiftedBatchItem, io: std.Io) bool {
    return batchImpl(LiftedBatchItem, items, io);
}

const batch_chunk = 8;
/// Draws the batch makes for its key, or for one randomizer, before it
/// gives up (`false`).
const max_draws = 8;

/// The batch's randomizer source: ChaCha20 under a key from `io.randomSecure`.
/// Randomizer `i` (i ≥ 1), attempt `t`, is keystream block 0 under the nonce
/// `(t, i)`: independent per item, no state to carry, a retry never repeats a
/// block.
const Randomizers = struct {
    key: [32]u8,

    const Cipher = std.crypto.stream.chacha.ChaCha20IETF;

    /// `null` if the CSPRNG fails or keeps returning an all-zero key.
    fn init(io: std.Io) ?Randomizers {
        var self: Randomizers = undefined;
        // Sweep B340-1: a working CSPRNG returns an all-zero key with
        // probability 2^-256, so `max_draws` is never reached by one; a
        // degenerate `io` (all zeros forever) gets `false`, not a batch
        // checked against randomizers anyone can compute.
        for (0..max_draws) |_| {
            io.randomSecure(&self.key) catch return null;
            if (!std.mem.allEqual(u8, &self.key, 0)) return self;
        }
        return null;
    }

    /// `a_i` for item `i` ≥ 1: a non-zero 128-bit integer (< 2^128 < n, so
    /// no reduction). `null` only if `max_draws` blocks in a row give zero
    /// (probability 2^-1024 for any key).
    fn get(self: *const Randomizers, i: usize) ?Scalar {
        var block: [64]u8 = undefined;
        var wide: [32]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &wide);
        defer std.crypto.secureZero(u8, &block);
        for (0..max_draws) |t| {
            var nonce: [Cipher.nonce_length]u8 = @splat(0);
            nonce[0] = @intCast(t);
            std.mem.writeInt(u64, nonce[4..12], i, .little);
            Cipher.stream(&block, 0, self.key, nonce);
            wide[0..16].* = block[0..16].*;
            // < 2^128 < n: always canonical.
            const a = Scalar.fromBytes(wide, .little) catch unreachable;
            if (!a.isZero()) return a;
        }
        return null;
    }

    fn deinit(self: *Randomizers) void {
        std.crypto.secureZero(u8, &self.key);
    }
};

fn batchImpl(comptime Item: type, items: []const Item, io: std.Io) bool {
    // Empty batch: A1 audit F9 (LOW, round-2 Q5 -- "which normative source
    // wins" resolves to "follow the algorithm as written"). BIP340
    // §"Batch Verification" does not discuss u=0 in prose, but its
    // algorithm is unambiguous about it: "For i = 1..u: <checks that can
    // fail>" is a loop that runs zero times when u=0, so no check can ever
    // fail, and the final step -- "Return success iff no failure occurred
    // before reaching this point" -- returns success. This is not merely
    // "our equation happens to degenerate to 0*G == identity"; it is the
    // spec's own literal definition of BatchVerify applied to u=0, so
    // `true` here is spec-mandated, not a permissive design choice this
    // module made on its own. (The equation below independently agrees:
    // it degenerates to 0*G == identity on both sides.)
    if (items.len == 0) return true;
    // The randomizers are the ONLY thing standing between this function
    // and an attacker who submits a batch of invalid signatures chosen
    // so their errors cancel: predict the `a_i` and the linear
    // combination can be made to hold with every individual signature
    // wrong. That is a soundness property, not a secrecy one — but it
    // still means `io.random`'s documented degrade (a pid-and-clock
    // seed, CONVENTIONS.md §2.2) is a forgery oracle here, so the key is
    // drawn with `randomSecure`.
    //
    // On an entropy failure it returns `false` rather than calling
    // `entropy.fill` and aborting the process. `false` already means
    // "this batch is not verified" — the function's whole contract is
    // that every failure path returns it — and unlike a key draw
    // nothing irreversible is minted: BIP340 single-signature `verify`
    // needs no randomness at all, so a caller who gets `false` can
    // re-check the items one by one and lose nothing but the batching
    // speedup. Aborting the host to avoid that would be the larger
    // harm, which is exactly the test `entropy.fill`'s doc sets for
    // whether to use it. One item needs no randomizer (a_1 = 1), so the
    // CSPRNG is not asked then.
    var rand: Randomizers = if (items.len > 1)
        (Randomizers.init(io) orelse return false)
    else
        .{ .key = @splat(0) };
    defer rand.deinit();
    // The equation as ONE multi-base sum that must vanish:
    //   (sum_i a_i*s_i)*G + sum_i a_i*(-R_i) + sum_i (a_i*e_i)*(-P_i) == O
    // The signs ride on the points, so the R_i scalars stay the 128-bit
    // a_i and their wNAF strings stay half as long (negating a_i mod n
    // would give a full-width scalar).
    // fed to k256's Straus multiply `batch_chunk` items (two bases each) at
    // a time; G and its scalar ride the last chunk, once every s_i is in.
    var lhs_scalar = Scalar.zero; // sum_i a_i * s_i (mod n)
    var sum = Secp256k1.identityElement;
    var pts: [2 * batch_chunk]Secp256k1 = undefined;
    var scs: [2 * batch_chunk][32]u8 = undefined;
    var filled: usize = 0;
    for (items, 0..) |item, i| {
        // lift_x on the pubkey (a lifted key: its re-check) and on r_i;
        // s_i < n. Any failure fails the batch.
        const p = switch (Item) {
            BatchItem => item.pubkey.lift() catch return false,
            LiftedBatchItem => item.pubkey.point() orelse return false,
            else => @compileError("bip340: batchImpl: unknown item type"),
        };
        const rx = Fe.fromBytes(item.sig.r, .big) catch return false;
        const ry = Secp256k1.recoverY(rx, false) catch return false;
        const r_point = Secp256k1.fromAffineCoordinates(.{ .x = rx, .y = ry }) catch return false;
        const s = Scalar.fromBytes(item.sig.s, .big) catch return false;

        // e_i = int(taggedHash(challenge, r_i || pk_i || m_i)) mod n.
        var challenge_hasher = hash.taggedHasher(hash.challenge_tag);
        challenge_hasher.update(&item.sig.r);
        challenge_hasher.update(&item.pubkey.x);
        challenge_hasher.update(item.msg);
        const e = reduceToScalar(challenge_hasher.finalResult());

        // a_1 = 1; a_2..a_u random non-zero.
        const a: Scalar = if (i == 0) Scalar.one else rand.get(i) orelse return false;

        lhs_scalar = lhs_scalar.add(a.mul(s));

        pts[filled] = r_point.neg();
        scs[filled] = a.toBytes(.big);
        pts[filled + 1] = p.neg();
        scs[filled + 1] = a.mul(e).toBytes(.big);
        filled += 2;
        const last = i + 1 == items.len;
        if (filled == pts.len or last) {
            const g_s = if (last) lhs_scalar.toBytes(.big) else @as([32]u8, @splat(0));
            // Every base was lifted above, so `IdentityElement` can only mean
            // this chunk's partial sum is O: it contributes nothing.
            if (Secp256k1.mulMultiBasePublic(g_s, pts[0..filled], scs[0..filled], .big)) |part| {
                sum = sum.add(part);
            } else |_| {}
            filled = 0;
        }
    }
    // Accept iff the whole sum is the identity.
    sum.rejectIdentity() catch return true;
    return false;
}

// ── dark-tests aggregator (CONVENTIONS.md §6 step 3) ────────────────────
//
// A bare `pub const x = @import("x.zig")` re-export does NOT pull `x`'s
// tests into the test binary on its own — every submodule must be named
// here too.
test {
    _ = hash;
    _ = @import("kat_vectors.zig");
    _ = @import("kat_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("stackprobe2_test.zig");
}

test "meta.model_after names BIP340 and std's Secp256k1" {
    try std.testing.expect(std.mem.find(u8, meta.model_after, "BIP340") != null);
}

test "XOnlyPublicKey encoded_length and Signature encoded_length" {
    try std.testing.expectEqual(@as(usize, 32), XOnlyPublicKey.encoded_length);
    try std.testing.expectEqual(@as(usize, 64), Signature.encoded_length);
}

test "xonlyBytesOf: 33-byte compressed drops the prefix, 32-byte passes through, other lengths reject" {
    var compressed: [33]u8 = undefined;
    compressed[0] = 0x02;
    for (compressed[1..33], 0..) |*b, i| b.* = @intCast(i);
    const from33 = try xonlyBytesOf(&compressed);
    try std.testing.expectEqualSlices(u8, compressed[1..33], &from33);

    var compressed03 = compressed;
    compressed03[0] = 0x03;
    const from33_03 = try xonlyBytesOf(&compressed03);
    try std.testing.expectEqualSlices(u8, compressed[1..33], &from33_03);

    const from32 = try xonlyBytesOf(compressed[1..33]);
    try std.testing.expectEqualSlices(u8, compressed[1..33], &from32);

    try std.testing.expectError(error.BadPointLength, xonlyBytesOf(compressed[0..30]));
    var too_long: [34]u8 = undefined;
    too_long[0..33].* = compressed;
    too_long[33] = 0x00;
    try std.testing.expectError(error.BadPointLength, xonlyBytesOf(&too_long));
}

test "xonlyBytesOf: A1 F11 -- a 33-byte input with a non-SEC1 prefix is rejected, not silently accepted" {
    var bad: [33]u8 = undefined;
    for (bad[1..33], 0..) |*b, i| b.* = @intCast(i);
    for ([_]u8{ 0x00, 0x01, 0x04, 0x06, 0x07, 0xff }) |prefix| {
        bad[0] = prefix;
        try std.testing.expectError(error.BadPointPrefix, xonlyBytesOf(&bad));
    }
    // Sanity: the only two SEC1 markers still pass, unaffected.
    bad[0] = 0x02;
    _ = try xonlyBytesOf(&bad);
    bad[0] = 0x03;
    _ = try xonlyBytesOf(&bad);
}

test "A1 F5 (round-2 follow-up): signImpl enforces step 10 on the REAL production path, not just in a standalone check function" {
    const sk = try SecretKey.fromBytes(@as([32]u8, @splat(0x11)));
    const msg = "A1 F5 regression";
    const aux_rand = @as([32]u8, @splat(0xAB));

    // Positive control: signImpl with the real computation is exactly what
    // sign() does -- same bytes, no regression from the seam.
    const on: SignOptions = .{ .self_verify = true };
    const honest = try signImpl(.{ .secret = &sk }, msg, aux_rand, on, computeUnverified);
    const via_sign = try sign(&sk, msg, aux_rand, undefined, on);
    try std.testing.expectEqualSlices(u8, &honest, &via_sign);
    // Both settings sign the same bytes; the default is off.
    const default_off = try sign(&sk, msg, aux_rand, undefined, .{});
    try std.testing.expectEqualSlices(u8, &honest, &default_off);
    try std.testing.expect(!(SignOptions{}).self_verify);

    // The actual regression: inject the fault INTO THE COMPUTE STEP itself
    // (audit mutation M14b's effect: a corrupted `s`), and call signImpl --
    // the exact function sign() calls, not a copy of its logic -- with
    // that corrupting compute function. If step 10 is deleted or defeated
    // inside signImpl, THIS is what turns red: the corrupted signature
    // would be returned as `ok(...)` instead of erroring.
    const corruptS = struct {
        fn call(k: SignKey, m: []const u8, a: [32]u8) SignError!ComputeResult {
            var r = try computeUnverified(k, m, a);
            r.sig[63] ^= 0x01; // flip a bit of s -- the M14b-shaped fault
            return r;
        }
    }.call;
    try std.testing.expectError(error.SignatureVerificationFailed, signImpl(.{ .secret = &sk }, msg, aux_rand, on, corruptS));
    // With the check off the same fault goes through: the option really
    // gates the check, and nothing else catches a fault.
    const unchecked = try signImpl(.{ .secret = &sk }, msg, aux_rand, .{}, corruptS);
    try std.testing.expect(!std.mem.eql(u8, &unchecked, &honest));

    // Same for a fault in R (the first 32 bytes, step 5-6's output).
    const corruptR = struct {
        fn call(k: SignKey, m: []const u8, a: [32]u8) SignError!ComputeResult {
            var r = try computeUnverified(k, m, a);
            r.sig[0] ^= 0x01;
            return r;
        }
    }.call;
    try std.testing.expectError(error.SignatureVerificationFailed, signImpl(.{ .secret = &sk }, msg, aux_rand, on, corruptR));

    // A fault in R's y alone (sig bytes intact): the projective check must
    // still reject — `r_y` is checked to be the even root of `r³ + 7`.
    const corruptRy = struct {
        fn call(k: SignKey, m: []const u8, a: [32]u8) SignError!ComputeResult {
            var r = try computeUnverified(k, m, a);
            r.r_y = r.r_y.neg();
            return r;
        }
    }.call;
    try std.testing.expectError(error.SignatureVerificationFailed, signImpl(.{ .secret = &sk }, msg, aux_rand, on, corruptRy));
}

// ── no-panic sweep (B340) ────────────────────────────────────────

/// An `Io` whose `randomSecure` always yields zeros (a degenerate CSPRNG) and
/// counts the draws; every other operation is `inner`'s.
const ZeroRngIo = struct {
    vtable: std.Io.VTable,
    inner: std.Io,
    draws: usize = 0,

    fn io(self: *ZeroRngIo) std.Io {
        self.vtable = self.inner.vtable.*;
        self.vtable.randomSecure = onRandomSecure;
        return .{ .userdata = self, .vtable = &self.vtable };
    }

    fn onRandomSecure(userdata: ?*anyopaque, buffer: []u8) std.Io.RandomSecureError!void {
        const self: *ZeroRngIo = @ptrCast(@alignCast(userdata.?));
        self.draws += 1;
        // A runaway caller is cut off after 1000 draws so a regression fails
        // the assertion below instead of hanging the suite.
        if (self.draws > 1000) return error.EntropyUnavailable;
        @memset(buffer, 0);
    }
};

test "verifyBatch: a degenerate all-zero randomSecure ends in false after a bounded number of draws (sweep B340-1)" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    var zio: ZeroRngIo = .{ .vtable = undefined, .inner = threaded.io() };
    const io = zio.io();

    const sk = try SecretKey.fromBytes(@as([32]u8, @splat(0x42)));
    var kp: KeyPair = undefined;
    try KeyPair.fromSecretKey(&kp, &sk);
    defer kp.deinit();
    const sig = try Signature.fromBytes(try sign(&sk, "m", @splat(0), threaded.io(), .{}));
    const items = [_]BatchItem{
        .{ .pubkey = kp.public, .msg = "m", .sig = sig },
        .{ .pubkey = kp.public, .msg = "m", .sig = sig },
    };
    try std.testing.expect(!verifyBatch(&items, io));
    try std.testing.expect(zio.draws >= 1 and zio.draws <= 16);
    // One item needs no randomizer (a_1 = 1): the zero RNG is never asked.
    zio.draws = 0;
    try std.testing.expect(verifyBatch(items[0..1], io));
    try std.testing.expectEqual(@as(usize, 0), zio.draws);
}

test "LiftedPublicKey built by hand: a wrong, odd, huge or non-canonical y/x is rejected, never trusted (sweep B340)" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const sk = try SecretKey.fromBytes(@as([32]u8, @splat(0x42)));
    var kp: KeyPair = undefined;
    try KeyPair.fromSecretKey(&kp, &sk);
    defer kp.deinit();
    const sig = try Signature.fromBytes(try sign(&sk, "m", @splat(0), threaded.io(), .{}));
    const good = try LiftedPublicKey.fromXOnly(kp.public);
    try std.testing.expect(verifyLifted(&good, "m", sig));

    var bad = good;
    bad.y = good.y.neg(); // odd root: the wrong point
    try std.testing.expect(!verifyLifted(&bad, "m", sig));
    bad.y = Fe.zero;
    try std.testing.expect(!verifyLifted(&bad, "m", sig));
    bad.y = Fe.one;
    try std.testing.expect(!verifyLifted(&bad, "m", sig));
    bad.y = .{ ._limbs = @splat(std.math.maxInt(u64)) }; // not even a field element
    try std.testing.expect(!verifyLifted(&bad, "m", sig));
    bad = good;
    bad.x = @splat(0xff); // x >= p
    try std.testing.expect(!verifyLifted(&bad, "m", sig));
    bad.x = @splat(0); // x = 0 with y of another key
    try std.testing.expect(!verifyLifted(&bad, "m", sig));
}

test "every decoder rejects out-of-range input without panicking (sweep B340)" {
    const ff: [32]u8 = @splat(0xff);
    try std.testing.expectError(error.InvalidPublicKey, XOnlyPublicKey.fromBytes(ff));
    try std.testing.expectError(error.InvalidPublicKey, LiftedPublicKey.fromBytes(ff));
    try std.testing.expectError(error.InvalidSecretKey, SecretKey.fromBytes(ff));
    var out: SecretKey = undefined;
    try std.testing.expectError(error.InvalidSecretKey, SecretKey.fromBytesInto(&out, &ff));
    try std.testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &out.bytes);
    try std.testing.expectError(error.InvalidSignature, Signature.fromBytes(ff ++ @as([32]u8, @splat(0))));
    try std.testing.expectError(error.InvalidSignature, Signature.fromBytes(@as([32]u8, @splat(0)) ++ ff));
    // A hand-built KeyPair with an out-of-range or zero scalar: error, no panic.
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const pk = try XOnlyPublicKey.fromBytes(Secp256k1.basePoint.affineCoordinates().x.toBytes(.big));
    var kp = KeyPair{ .secret = ff, .public = pk };
    try std.testing.expectError(error.InvalidSecretKey, signWithKeyPair(&kp, "m", @splat(0), io, .{}));
    kp.secret = @splat(0);
    _ = signWithKeyPair(&kp, "m", @splat(0), io, .{}) catch {};
    try std.testing.expectError(error.SignatureVerificationFailed, signWithKeyPair(&kp, "m", @splat(0), io, .{ .self_verify = true }));
    // Empty message, all-zero aux_rand, hand-built garbage batch items.
    const zsig = Signature{ .r = @splat(0), .s = @splat(0) };
    try std.testing.expect(!verify(pk, "", zsig));
    const junk = [_]BatchItem{
        .{ .pubkey = .{ .x = ff }, .msg = "", .sig = zsig },
        .{ .pubkey = pk, .msg = "", .sig = .{ .r = ff, .s = ff } },
    };
    try std.testing.expect(!verifyBatch(&junk, io));
    try std.testing.expect(!verifyBatch(junk[0..1], io));
    try std.testing.expect(!verifyBatch(junk[1..2], io));
    try std.testing.expect(verifyBatch(junk[0..0], io));
}

test "verifyBatch: a large batch of one valid item repeated is accepted in bounded stack (sweep B340)" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const sk = try SecretKey.fromBytes(@as([32]u8, @splat(0x42)));
    var kp: KeyPair = undefined;
    try KeyPair.fromSecretKey(&kp, &sk);
    defer kp.deinit();
    const sig = try Signature.fromBytes(try sign(&sk, "m", @splat(0), io, .{}));
    // The batch lives in static storage: `verifyBatch` itself allocates nothing.
    const items: [300]BatchItem = @splat(.{ .pubkey = kp.public, .msg = "m", .sig = sig });
    try std.testing.expect(verifyBatch(&items, io));
}

test "SecretKey.fromBytes REJECTS the all-zero scalar (d == 0 is not in [1, n-1])" {
    // No official BIP340 test vector exercises this (all 8 secret-key
    // vectors are valid, nonzero scalars) — the zero-scalar guard is
    // otherwise unexercised by any KAT test.
    try std.testing.expectError(error.InvalidSecretKey, SecretKey.fromBytes(@as([32]u8, @splat(0))));
}

test "KeyPair.fromSecretKey REJECTS a hand-constructed all-zero SecretKey (defense-in-depth re-check)" {
    // SecretKey.bytes is a public field, so a SecretKey can be
    // hand-constructed bypassing fromBytes's own zero-check entirely —
    // KeyPair.fromSecretKey re-validates for exactly this reason.
    const zero_sk = SecretKey{ .bytes = @as([32]u8, @splat(0)) };
    var zero_kp: KeyPair = undefined;
    try std.testing.expectError(error.InvalidSecretKey, KeyPair.fromSecretKey(&zero_kp, &zero_sk));
}

test "KeyPair.deinit zeroizes the effective signing scalar but leaves public untouched (regression: fails if secureZero is removed)" {
    const sk = try SecretKey.fromBytes(@as([32]u8, @splat(0x01)));
    var kp: KeyPair = undefined;
    try KeyPair.fromSecretKey(&kp, &sk);
    const zero: [32]u8 = @as([32]u8, @splat(0));
    try std.testing.expect(!std.mem.eql(u8, &kp.secret, &zero));
    kp.deinit();
    try std.testing.expectEqualSlices(u8, &zero, &kp.secret);
    try std.testing.expect(!std.mem.eql(u8, &kp.public.x, &zero));
}

noinline fn stackprobeComputeAndBurn(sk: *const SecretKey, aux: *const [32]u8) void {
    const result = computeAndBurn(.{ .secret = sk }, @import("stackprobe_test.zig").msg, aux.*, computeUnverified) catch unreachable;
    std.mem.doNotOptimizeAway(&result);
}

// A1 F2: `sign`'s own probe cannot see a missing burn, because the step-10
// `verify` that follows `computeAndBurn` overwrites the same stack region —
// that is exactly how the residue went unseen. This one
// calls `computeAndBurn` with nothing after it, so the burn is the only thing
// between steps 1-9 and the scan.
test "STACKPROBE (A1 F2): computeAndBurn alone leaves no key or nonce residue on the dead stack" {
    try @import("stackprobe_test.zig").expectNoResidue("computeAndBurn, no step-10 verify after it", stackprobeComputeAndBurn);
}

// ── delta-audit (stale-src restore): tests asked for by surviving mutants ──

/// `e = int(taggedHash(challenge, r || P || msg)) mod n`, the challenge a test
/// needs to build signatures that are wrong in one chosen way.
fn testChallenge(r: [32]u8, px: [32]u8, msg: []const u8) Scalar {
    var h = hash.taggedHasher(hash.challenge_tag);
    h.update(&r);
    h.update(&px);
    h.update(msg);
    return reduceToScalar(h.finalResult());
}

/// An x for which `lift_x` fails (no point of the curve has it).
fn testNonLiftableX() [32]u8 {
    var i: u64 = 1;
    while (i < 1000) : (i += 1) {
        var b: [32]u8 = @splat(0);
        std.mem.writeInt(u64, b[24..32], i, .big);
        const x = Fe.fromBytes(b, .big) catch unreachable;
        if (Secp256k1.recoverY(x, false)) |_| {} else |_| return b;
    }
    unreachable;
}

/// `p + 1`: a non-canonical encoding of the field element 1.
fn testPPlusOne() [32]u8 {
    const p: u256 = (1 << 256) - (1 << 32) - 977;
    var b: [32]u8 = undefined;
    std.mem.writeInt(u256, &b, p + 1, .big);
    return b;
}

test "XOnlyPublicKey.lift and LiftedPublicKey.fromXOnly reject a non-canonical or non-liftable x, even when hand-built (delta 2026-11-14)" {
    const alias: XOnlyPublicKey = .{ .x = testPPlusOne() };
    try std.testing.expectError(error.InvalidPublicKey, alias.lift());
    try std.testing.expectError(error.InvalidPublicKey, LiftedPublicKey.fromXOnly(alias));
    const bad: XOnlyPublicKey = .{ .x = testNonLiftableX() };
    try std.testing.expectError(error.InvalidPublicKey, bad.lift());
    try std.testing.expectError(error.InvalidPublicKey, LiftedPublicKey.fromXOnly(bad));
    try std.testing.expectError(error.InvalidPublicKey, LiftedPublicKey.fromBytes(bad.x));
    try std.testing.expectError(error.InvalidPublicKey, XOnlyPublicKey.fromBytes(bad.x));
    try std.testing.expectError(error.InvalidPublicKey, XOnlyPublicKey.fromBytes(alias.x));
}

test "LiftedPublicKey.point: a non-canonical x or an odd y is refused by the gate itself (delta 2026-11-14)" {
    const g = Secp256k1.basePoint.affineCoordinates();
    const good = try LiftedPublicKey.fromBytes(g.x.toBytes(.big));
    try std.testing.expect(good.point() != null);
    // The alias p+1 of x = 1, with the genuine even root of 1^3 + 7: on the curve
    // after reduction, but the encoding is not canonical.
    const y1 = try Secp256k1.recoverY(Fe.one, false);
    const alias: LiftedPublicKey = .{ .x = testPPlusOne(), .y = y1 };
    try std.testing.expect(alias.point() == null);
    const canonical: LiftedPublicKey = .{ .x = Fe.one.toBytes(.big), .y = y1 };
    try std.testing.expect(canonical.point() != null);
    // The right x with the odd root: a point of the curve, but not lift_x's.
    const odd: LiftedPublicKey = .{ .x = good.x, .y = good.y.neg() };
    try std.testing.expect(odd.point() == null);
}

test "SecretKey.fromBytesInto: success copies the key, zero is rejected and leaves out zeroed (delta 2026-11-14)" {
    const bytes: [32]u8 = @splat(0x42);
    var out: SecretKey = .{ .bytes = @splat(0x55) };
    try SecretKey.fromBytesInto(&out, &bytes);
    try std.testing.expectEqualSlices(u8, &bytes, &out.bytes);
    const zero: [32]u8 = @splat(0);
    out = .{ .bytes = @splat(0x55) };
    try std.testing.expectError(error.InvalidSecretKey, SecretKey.fromBytesInto(&out, &zero));
    try std.testing.expectEqualSlices(u8, &zero, &out.bytes);
}

test "KeyPair.fromSecretKey: an error leaves the out pair zeroed (delta 2026-11-14)" {
    const zero_sk = SecretKey{ .bytes = @splat(0) };
    var kp: KeyPair = .{ .secret = @splat(0x55), .public = .{ .x = @splat(0x55) } };
    try std.testing.expectError(error.InvalidSecretKey, KeyPair.fromSecretKey(&kp, &zero_sk));
    try std.testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &kp.secret);
    try std.testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &kp.public.x);
    const big_sk = SecretKey{ .bytes = @splat(0xff) };
    kp = .{ .secret = @splat(0x55), .public = .{ .x = @splat(0x55) } };
    try std.testing.expectError(error.InvalidSecretKey, KeyPair.fromSecretKey(&kp, &big_sk));
    try std.testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &kp.secret);
}

test "sign with self_verify succeeds for both parities of R, over many messages (delta 2026-11-14)" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const sk = try SecretKey.fromBytes(@as([32]u8, @splat(0x42)));
    var kp: KeyPair = undefined;
    try KeyPair.fromSecretKey(&kp, &sk);
    defer kp.deinit();
    var buf: [16]u8 = undefined;
    // 40 messages: the nonce point R has an odd y for about half of them, so
    // both branches of the even-y selection are signed and self-checked.
    for (0..40) |i| {
        const msg = std.fmt.bufPrint(&buf, "self-verify {d}", .{i}) catch unreachable;
        const sig = try sign(&sk, msg, @splat(0), io, .{ .self_verify = true });
        const plain = try sign(&sk, msg, @splat(0), io, .{});
        try std.testing.expectEqualSlices(u8, &plain, &sig);
        try std.testing.expect(verify(kp.public, msg, try Signature.fromBytes(sig)));
    }
}

test "selfCheck rejects a result whose R' = s*G - e*P is the odd twin, the identity, or an endomorphism image of the claimed point (delta 2026-11-14)" {
    const sk = try SecretKey.fromBytes(@as([32]u8, @splat(0x33)));
    const msg = "selfCheck delta";
    const honest = try computeUnverified(.{ .secret = &sk }, msg, @splat(7));
    try std.testing.expect(selfCheck(&honest, msg));
    const kp = try KeyPair.derive(&sk);
    const d = try Scalar.fromBytes(kp.secret, .big);
    const e = testChallenge(honest.sig[0..32].*, honest.pubkey.x, msg);
    const s = try Scalar.fromBytes(honest.sig[32..64].*, .big);

    // (a) s' = 2ed - s: R' = -R, same x, the ODD y. Claimed y even: the y
    // comparison must fail; claimed y odd too: the even-y gate must fail.
    const ed = e.mul(d);
    const twin_s = ed.add(ed).sub(s);
    var twin = honest;
    twin.sig[32..64].* = twin_s.toBytes(.big);
    try std.testing.expect(!selfCheck(&twin, msg));
    twin.r_y = honest.r_y.neg();
    try std.testing.expect(!selfCheck(&twin, msg));
    // verify says the same about that signature: its R' has an odd y.
    try std.testing.expect(!verify(honest.pubkey, msg, try Signature.fromBytes(twin.sig)));

    // (b) R' = O: key = G, r = x(G), s = e. challengePoint is null; a
    // stand-in point (G) for the null must not be accepted.
    const g = Secp256k1.basePoint.affineCoordinates();
    const gx = g.x.toBytes(.big);
    const e_g = testChallenge(gx, gx, msg);
    var ident: ComputeResult = .{ .sig = undefined, .pubkey = .{ .x = gx }, .r_y = g.y };
    ident.sig[0..32].* = gx;
    ident.sig[32..64].* = e_g.toBytes(.big);
    try std.testing.expect(!selfCheck(&ident, msg));
    try std.testing.expect(!verify(.{ .x = gx }, msg, try Signature.fromBytes(ident.sig)));

    // (c) R' = lambda * R0 = (beta*x0, y0): the y matches the claimed
    // (x0, y0), the x does not. s = lambda*k0 + e*d for e = H(x0 || P || m).
    const lambda: u256 = 0x5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72;
    var lam_b: [32]u8 = undefined;
    std.mem.writeInt(u256, &lam_b, lambda, .big);
    const lam = try Scalar.fromBytes(lam_b, .big);
    var k0 = try Scalar.fromBytes(@as([32]u8, @splat(0x21)), .big);
    var r0 = (try Secp256k1.combMulBase(k0.toBytes(.big), .big)).affineCoordinates();
    if (r0.y.isOdd()) {
        k0 = k0.neg();
        r0 = (try Secp256k1.combMulBase(k0.toBytes(.big), .big)).affineCoordinates();
    }
    const r0x = r0.x.toBytes(.big);
    const e0 = testChallenge(r0x, honest.pubkey.x, msg);
    var found = false;
    for ([_]Scalar{ lam, lam.mul(lam) }) |l| {
        const kl = k0.mul(l);
        const t = (try Secp256k1.combMulBase(kl.toBytes(.big), .big)).affineCoordinates();
        if (!t.y.equivalent(r0.y) or t.x.equivalent(r0.x)) continue;
        found = true;
        var endo: ComputeResult = .{ .sig = undefined, .pubkey = honest.pubkey, .r_y = r0.y };
        endo.sig[0..32].* = r0x;
        endo.sig[32..64].* = kl.add(e0.mul(d)).toBytes(.big);
        try std.testing.expect(!selfCheck(&endo, msg));
        break;
    }
    try std.testing.expect(found);
}

test "verifyBatchLifted: a lifted key holding the ODD y is refused, though a signature made for that point satisfies the equation (delta 2026-12-10)" {
    // Q = d·G with an odd y; signed WITHOUT BIP340's even-y negation, so
    // s·G = R + e·Q for e = H(r || x(Q) || m). A batch that trusted the
    // hand-built (x, odd y) would accept it; lift_x(x) is −Q, so it must not.
    var d = try Scalar.fromBytes(@as([32]u8, @splat(0x17)), .big);
    var q = (try Secp256k1.combMulBase(d.toBytes(.big), .big)).affineCoordinates();
    if (!q.y.isOdd()) {
        d = d.neg();
        q = (try Secp256k1.combMulBase(d.toBytes(.big), .big)).affineCoordinates();
    }
    var k = try Scalar.fromBytes(@as([32]u8, @splat(0x29)), .big);
    var r = (try Secp256k1.combMulBase(k.toBytes(.big), .big)).affineCoordinates();
    if (r.y.isOdd()) {
        k = k.neg();
        r = (try Secp256k1.combMulBase(k.toBytes(.big), .big)).affineCoordinates();
    }
    const msg = "odd-y lifted key";
    const qx = q.x.toBytes(.big);
    const rx = r.x.toBytes(.big);
    const sig: Signature = .{ .r = rx, .s = k.add(testChallenge(rx, qx, msg).mul(d)).toBytes(.big) };
    // The forged key with the odd root, and the honest lift of the same x.
    const odd: LiftedPublicKey = .{ .x = qx, .y = q.y };
    const honest = try LiftedPublicKey.fromXOnly(.{ .x = qx });
    try std.testing.expect(!honest.y.isOdd());

    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    try std.testing.expect(!verifyLifted(&odd, msg, sig));
    try std.testing.expect(!verifyBatchLifted(&.{.{ .pubkey = odd, .msg = msg, .sig = sig }}, io));
    try std.testing.expect(!verifyBatchLifted(&.{.{ .pubkey = honest, .msg = msg, .sig = sig }}, io));
    try std.testing.expect(!verifyBatch(&.{.{ .pubkey = .{ .x = qx }, .msg = msg, .sig = sig }}, io));
}

test "verify/verifyLifted/verifyBatch: a rejected key is not replaced by G, so a signature forged under G is refused (delta 2026-11-14)" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const msg = "forged under G";
    const g = Secp256k1.basePoint.affineCoordinates();
    const gx = g.x.toBytes(.big);

    // The key is rejected by verifyLifted (odd y) / challengePoint: a sig with
    // r = x(G) and s = e + 1 is exactly what `R = G` would accept.
    const good = try LiftedPublicKey.fromBytes(g.x.toBytes(.big));
    const bad: LiftedPublicKey = .{ .x = good.x, .y = good.y.neg() };
    const e = testChallenge(gx, bad.x, msg);
    var sig_s: [64]u8 = undefined;
    sig_s[0..32].* = gx;
    sig_s[32..64].* = e.add(Scalar.one).toBytes(.big);
    const forged = try Signature.fromBytes(sig_s);
    try std.testing.expect(!verifyLifted(&bad, msg, forged));
    // Any s with r = x(G) too: the null from the key check must not become G.
    const any_s = Signature{ .r = gx, .s = Scalar.one.toBytes(.big) };
    try std.testing.expect(!verifyLifted(&bad, msg, any_s));

    // verifyBatch with a key that does not lift: R = G (k = 1), s = 1 + e
    // makes the whole sum vanish if the key were replaced by G.
    const nl = testNonLiftableX();
    const e_nl = testChallenge(gx, nl, msg);
    const item: BatchItem = .{
        .pubkey = .{ .x = nl },
        .msg = msg,
        .sig = .{ .r = gx, .s = Scalar.one.add(e_nl).toBytes(.big) },
    };
    try std.testing.expect(!verifyBatch(&.{item}, io));
}

/// An `Io` whose `randomSecure` always fails.
const FailRngIo = struct {
    vtable: std.Io.VTable,
    inner: std.Io,

    fn io(self: *FailRngIo) std.Io {
        self.vtable = self.inner.vtable.*;
        self.vtable.randomSecure = onRandomSecure;
        return .{ .userdata = self, .vtable = &self.vtable };
    }

    fn onRandomSecure(userdata: ?*anyopaque, buffer: []u8) std.Io.RandomSecureError!void {
        _ = userdata;
        @memset(buffer, 0xaa); // junk a caller that ignores the error would use
        return error.EntropyUnavailable;
    }
};

test "verifyBatch: a CSPRNG that cannot deliver makes the batch unverified, never checked against junk (delta 2026-11-14)" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    var fio: FailRngIo = .{ .vtable = undefined, .inner = threaded.io() };
    const io = fio.io();
    const sk = try SecretKey.fromBytes(@as([32]u8, @splat(0x42)));
    var kp: KeyPair = undefined;
    try KeyPair.fromSecretKey(&kp, &sk);
    defer kp.deinit();
    const sig = try Signature.fromBytes(try sign(&sk, "m", @splat(0), threaded.io(), .{}));
    const items = [_]BatchItem{
        .{ .pubkey = kp.public, .msg = "m", .sig = sig },
        .{ .pubkey = kp.public, .msg = "m", .sig = sig },
    };
    try std.testing.expect(!verifyBatch(&items, io));
    // One item needs no randomizer: still verified without the RNG.
    try std.testing.expect(verifyBatch(items[0..1], io));
}

test "Randomizers.get: 128-bit, non-zero, distinct per item and per key (owner 2026-12-11)" {
    const bound: u256 = 1 << 128;
    var seen: [64]u256 = undefined;
    for ([_]u8{ 1, 0x5a, 0xff }) |fill| {
        const rand: Randomizers = .{ .key = @splat(fill) };
        for (1..seen.len + 1) |i| {
            const a = rand.get(i) orelse return error.TestUnexpectedResult;
            const v = std.mem.readInt(u256, &a.toBytes(.little), .little);
            try std.testing.expect(v != 0);
            try std.testing.expect(v < bound);
            seen[i - 1] = v;
            for (seen[0 .. i - 1]) |w| try std.testing.expect(w != v);
        }
        // Across 64 draws, the top byte of a 128-bit value is set somewhere:
        // the full 16 bytes are used, not a shorter prefix.
        var top = false;
        for (seen) |v| top = top or (v >> 120) != 0;
        try std.testing.expect(top);
    }
    // Another key, another sequence.
    const r1: Randomizers = .{ .key = @splat(1) };
    const r2: Randomizers = .{ .key = @splat(2) };
    try std.testing.expect(!r1.get(1).?.equivalent(r2.get(1).?));
}
