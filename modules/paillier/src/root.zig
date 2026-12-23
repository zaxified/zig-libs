// SPDX-License-Identifier: MIT
//! paillier — pure-Zig Paillier additively-homomorphic public-key cryptosystem
//! (Paillier 1999). `std.crypto.ff` carries every value (the same fixed-width
//! constant-time modular-arithmetic primitive this repo's `rsa` module builds
//! on) and does keygen, the L-function, the CRT/Garner recombination, and all
//! serialization; the modular-exponentiation HOT PATHS — encrypt's `r^n mod n²`
//! and decrypt's `c^λ mod n²` — are routed through the sibling `montint` module
//! (full-radix-2^64 Montgomery modexp, ~3–4× faster than `ff` on the portable
//! path). Decrypt additionally uses **Paillier-CRT** (compute `c^(λ mod p(p-1))
//! mod p²` and `c^(λ mod q(q-1)) mod q²`, Garner-recombine) for a further ~3.4×.
//! Measured net on a 2048-bit key (ReleaseFast, this host): encrypt 59→16 ms
//! (~3.7×), decrypt 118→7.8 ms (~15×). The montint moduli + Montgomery
//! constants are precomputed ONCE per key (`MontParams`, carried on the key).
//!
//! **Status: IMPLEMENTED.** Keygen (`generate`/`fromPrimes`), `encrypt`/
//! `decrypt`, and the homomorphic ops (`addCiphertexts`/`addPlaintext`/
//! `mulPlaintext`) are all real: cross-checked value-exact against `phe`
//! (python-paillier) 1.5.0 toy-key vectors (p=11, q=17 — see "Tests" below
//! and NOTICE), plus self-checking round-trip/homomorphic-property tests and
//! a full-size `generate` round trip.
//!
//! Paillier is the additively-homomorphic sub-primitive GG20/CMP
//! threshold-ECDSA's MtA (multiplicative-to-additive) protocol builds on. The
//! zero-knowledge proofs that protocol actually needs (proof of correct
//! Paillier encryption, range proofs, MtA itself) are deliberately OUT OF
//! SCOPE here — see "Phase-2 boundary" below.
//!
//! ## Fe construction contract — READ BEFORE CALLING `encrypt`/the homomorphic ops
//!
//! Every value below is represented as `Fe` (`std.crypto.ff.Modulus(max_bits).Fe`),
//! but "canonical" is relative to WHICH modulus instance shrunk it (`Modulus.shrink`
//! only ever narrows a value's limb width, it never widens one back). Concretely:
//!
//!   - Plaintexts (`m`) and randomness (`r`) passed to `encrypt`, and the plaintext
//!     operands (`m`/`k`) passed to `addPlaintext`/`mulPlaintext`, are used as a
//!     base/exponent in a `pk.n_sq`-modulus operation (`pow`/`mul`). They MUST be
//!     constructed canonical mod `pk.n_sq` — e.g. `Fe.fromBytes(pk.n_sq, bytes, .big)`
//!     or `Fe.fromPrimitive(T, pk.n_sq, x)` — NOT mod `pk.n`. Every value < n is
//!     automatically < n² too, so constructing directly against `n_sq` is always
//!     safe and free; the trap is constructing against `pk.n` first (which shrinks
//!     the `Fe`'s internal limb count down to `n`'s width) and then reusing that
//!     same value as a base/exponent under `n_sq` — `Modulus.shrink`/`toMontgomery`
//!     will fail with `error.Overflow` because they only narrow, never widen.
//!   - `SecretKey.lambda` is canonical mod `sk.n_sq` (it is the exponent in
//!     `c^lambda mod n²`); `SecretKey.mu` is canonical mod `sk.n` (it is used in
//!     the final `L(...) * mu mod n` step, which is entirely inside `n`'s domain).
//!   - `decrypt`'s returned plaintext `Fe` is canonical mod `sk.n` (the natural
//!     domain of a plaintext) — comparing it against a value built mod `pk.n_sq`
//!     (e.g. the `m` you fed to `encrypt`) with `.eql()` still works correctly
//!     (`Fe.eql` compares the full fixed-size limb buffer, not just the active
//!     `limbs_len` prefix, and unused high limbs are always zero by construction);
//!     `.toPrimitive()` is likewise unaffected by which modulus a value was shrunk
//!     against.

const std = @import("std");
const burn = @import("burn.zig");

// Dead-stack burns of the secret entry points (`burn.zig`), each a little
// above the depth its body reached in `stackprobe_test.zig` (ReleaseFast,
// x86_64; `verbose = true` prints the depths). The probe asserts
// that no secret survives, which a body outgrowing its burn would break.
const generate_stack_burn = 176 * 1024;
const from_primes_stack_burn = 176 * 1024;
const secret_key_from_bytes_stack_burn = 240 * 1024;
const encrypt_stack_burn = 88 * 1024;
const encrypt_random_stack_burn = 104 * 1024;
const rerandomize_stack_burn = 104 * 1024;
const decrypt_stack_burn = 120 * 1024;
const add_plaintext_stack_burn = 72 * 1024;
const mul_plaintext_stack_burn = 80 * 1024;
const lambda_to_bytes_stack_burn = 4 * 1024;
const mu_to_bytes_stack_burn = 4 * 1024;
const pack_stack_burn = 16 * 1024;
const unpack_stack_burn = 24 * 1024;
const signed_stack_burn = 168 * 1024; // `fromSigned`, `toSigned`: big.int scratch

/// Fast constant-time Montgomery modexp backend for the Paillier hot paths
/// (encrypt `r^n mod n²`, decrypt `c^λ mod n²` and its CRT halves `mod p²/q²`).
/// See `montint`'s SPEC.md; same MontParams-per-key + limb-dispatch pattern the
/// `rsa` module uses. `std.crypto.ff` is retained for keygen, the L-function,
/// the CRT/Garner recombination arithmetic, and all serialization — only the
/// exponentiation primitive moved.
const montint = @import("montint");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Paillier additively-homomorphic public-key encryption (EUROCRYPT 1999) — 2048-bit keygen, encrypt/decrypt, homomorphic add; const-time decrypt path.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util, // pure computation (no I/O of its own)
    // PublicKey/SecretKey/Ciphertext are plain value types, no shared/global
    // state — safe to use from multiple threads as long as they aren't
    // mutated concurrently (they never are; every op returns a new value).
    .concurrency = .reentrant,
    .model_after = "P. Paillier, \"Public-Key Cryptosystems Based on Composite Degree Residuosity Classes\", EUROCRYPT 1999; std.crypto.ff carrier + montint modexp hot path (this repo's `rsa` module builds on the same pairing)",
    .deps = .{"montint"}, // std.crypto.ff carrier + montint modexp hot path
};

// ── parameter sizes ──────────────────────────────────────────────────────────

/// Bit-size of `n` this module is sized for. Paillier security is governed by
/// the difficulty of factoring `n = p*q`, exactly like RSA — 2048-bit `n`
/// (two 1024-bit primes) matches this repo's `rsa` module's default modulus
/// size / comparable real-world security margin. `generate`/`fromPrimes`
/// accept any `p`,`q` that fit within `max_bits/2` (including much smaller
/// ones, e.g. for KATs); this constant is only the size this module is
/// *designed and sized* for.
pub const modulus_bits = 2048;

/// Ciphertexts and all `n²`-modulus arithmetic need double `modulus_bits` of
/// headroom (`n² < 2^(2*modulus_bits)`) — this is the ceiling the fixed-width
/// `Uint`/`Modulus`/`Fe` types below are sized to.
pub const max_bits = modulus_bits * 2;

/// Fixed-capacity big-unsigned-integer type sized to `max_bits` (i.e. to `n²`
/// at the canonical `modulus_bits` size). `n`-modulus values (which need only
/// `modulus_bits`) use the *same* type, just holding a smaller actual value —
/// mirrors how `rsa` sizes `p`/`q`/`n` all as one `Modulus` type at
/// `max_modulus_bits`.
pub const Uint = std.crypto.ff.Uint(max_bits);

/// Constant-time finite-field modulus type sized to `max_bits`. Every
/// `PublicKey`/`SecretKey` field of "modulus" kind (`n`, `n_sq`) is this
/// type; see `std.crypto.ff` doc comments for the underlying Montgomery-
/// ladder details.
pub const Modulus = std.crypto.ff.Modulus(max_bits);

/// Field element type for `Modulus` — every Paillier integer (plaintexts,
/// randomness, ciphertexts, `lambda`/`mu`) is carried as this type. See the
/// "Fe construction contract" note above the module doc comment for which
/// modulus instance a given value must be canonical against.
pub const Fe = Modulus.Fe;

/// Byte length of a canonical `n`-sized value at `modulus_bits`.
pub const modulus_bytes = modulus_bits / 8;

/// Byte length of a canonical `n²`-sized value (ciphertexts, `n_sq`) at
/// `modulus_bits`.
pub const modulus_sq_bytes = max_bits / 8;

/// Byte length needed to serialize a value of `bit_count` bits.
fn byteLen(bit_count: usize) usize {
    return (bit_count + 7) / 8;
}

// ── montint backend (every secret-touching operation) ──────────────────────
//
// `montint.DynModint` carries a modulus chosen at run time — `n²` (L=64 at the
// canonical size), `n`, or the CRT halves' `p²`/`q²` (L=32) — on the smallest
// comptime `Modint` slot (a multiple of 4 limbs) that holds it. Constants are
// computed once per key.
//
// All of it runs on `DynModint` now. `std.crypto.ff` stays the public carrier
// type (`Fe`, `Modulus`) and the key-derivation arithmetic; values cross
// between the two through `feToElem`/`elemToFe`, which repack limbs by
// position only.

/// A modulus plus its Montgomery constants (run-time size).
const MontParams = montint.DynModint(max_bits);
/// A normal-domain element of a `MontParams`, see `montint.DynModint`.
const MontElem = MontParams.Elem;

/// Precompute the montint modulus for an `ff` modulus — branchless in the
/// value (`DynModint.fromFf`): `p²`/`q²` are secrets.
fn montParamsFromModulus(mod: Modulus) MontParams {
    return MontParams.fromFf(mod) catch unreachable; // odd, ≥ 3
}

/// An `ff` value as a montint element, by position only
/// (`DynModint.elemFromFf`).
fn uintToElem(u: *const Uint) MontElem {
    return MontParams.elemFromFf(u);
}

/// `fe` (normal domain, as every `Fe` here is) as a montint element.
fn feToElem(fe: *const Fe) MontElem {
    return MontParams.elemFromFf(&fe.v);
}

/// A canonical element of `m` back into an `Fe` of `m`, by position only
/// (`DynModint.elemToFf`) — `Fe.fromBytes(m, …)` without its value-dependent
/// canonicality checks.
fn elemToFe(m: Modulus, e: *const MontElem) Fe {
    return MontParams.elemToFf(Fe, m, e);
}

/// `x ← x − 1` over the limbs (borrow chain, no branch). `x ≥ 1`.
fn decrementElem(x: *MontElem) void {
    var one = MontParams.zero;
    one[0] = 1;
    _ = montint.limbs.subInto(x, &one);
}

// ── big-int scratch helpers (mechanical n² / n+1 derivation only — NO
//    keygen number theory: no primality, no gcd/lcm, no modular inverse) ────

const BigInt = std.math.big.int.Managed;

/// Limb capacity covering a `max_bits`-wide product plus headroom.
const big_capacity = (2 * max_bits) / @bitSizeOf(std.math.big.Limb) + 4;

/// Scratch arena size for the one-time, mechanical n²/n+1 derivations below.
/// Not on any per-ciphertext hot path. Matches `rsa`'s scratch sizing for
/// the same class of one-time big.int derivation.
const scratch_bytes = 128 * 1024;

fn newBig(gpa: std.mem.Allocator) !BigInt {
    return BigInt.initCapacity(gpa, big_capacity);
}

fn bigFromBytes(gpa: std.mem.Allocator, bytes: []const u8) !BigInt {
    var x = try newBig(gpa);
    if (bytes.len == 0) {
        try x.set(0);
        return x;
    }
    try x.ensureCapacity(bytes.len / @sizeOf(std.math.big.Limb) + 2);
    var m = x.toMutable();
    m.readTwosComplement(bytes, bytes.len * 8, .big, .unsigned);
    x.setMetadata(m.positive, m.len);
    return x;
}

/// `n_sq = n * n` — plain multiplication. Mechanical (no primality testing,
/// no modular inverse, no lambda/mu derivation happens here); used by
/// `PublicKey.fromBytes` / `SecretKey.fromBytes` to derive `n_sq` from a
/// serialized `n` without re-deriving the secret key material.
fn squareModulus(n_bytes: []const u8) !Modulus {
    var scratch: [scratch_bytes]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&scratch);
    const gpa = fba.allocator();

    var bn = try bigFromBytes(gpa, n_bytes);
    var bn_sq = try newBig(gpa);
    try bn_sq.mul(&bn, &bn);
    if (bn_sq.bitCountAbs() > max_bits) return error.Overflow;
    var buf: [modulus_sq_bytes]u8 = undefined;
    bn_sq.toConst().writeTwosComplement(&buf, .big);
    return try Modulus.fromBytes(&buf, .big);
}

/// `g = n + 1` (the standard-variant generator; Paillier 1999 §3, the choice
/// this module's `encrypt`/`decrypt` formulas assume) as an `Fe` canonical
/// mod `n_sq`. Plain addition — mechanical.
fn standardGenerator(n_bytes: []const u8, n_sq: Modulus) !Fe {
    var scratch: [scratch_bytes]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&scratch);
    const gpa = fba.allocator();

    var bn = try bigFromBytes(gpa, n_bytes);
    var bg = try newBig(gpa);
    try bg.addScalar(&bn, 1);
    var buf: [modulus_sq_bytes]u8 = undefined;
    bg.toConst().writeTwosComplement(&buf, .big);
    return try Fe.fromBytes(n_sq, &buf, .big);
}

// ── PublicKey ─────────────────────────────────────────────────────────────

/// Smallest `n` `PublicKey.fromBytes`/`SecretKey.fromBytes` accept, in bits —
/// the same floor as `rsa`'s `PublicKey.fromBytes` and this module's own
/// `min_generate_bits`. A loaded key is untrusted input; `fromPrimes` has no
/// floor, because its caller chose the factors (the KATs use 11 × 17).
pub const min_modulus_bits = 512;

/// Whether a byte loader applies `min_modulus_bits`. Only the tests in this
/// file pass `.unchecked`, to parse the hand-verified 8-bit KAT key.
const ModulusFloor = enum { enforced, unchecked };

/// Paillier public key: `n` (the RSA-like composite modulus), `n_sq` (= n²,
/// precomputed since every ciphertext operation needs it), and `g` (the
/// generator; the standard variant `g = n+1` unless the key was built with an
/// explicit `g`).
pub const PublicKey = struct {
    n: Modulus,
    n_sq: Modulus,
    /// Canonical mod `n_sq` (see the "Fe construction contract" note above).
    g: Fe,
    /// Precomputed montint modulus + Montgomery constants for `n²` (the
    /// `r^n mod n²` public op of `encrypt`).
    n_sq_mont: MontParams,

    pub const FromBytesError = error{InvalidPublicKey};

    /// Build a `PublicKey` from a raw big-endian `n` and (optionally) an
    /// explicit `g`; `n_sq` is always re-derived here (mechanical squaring),
    /// never trusted from an external source. If `g_bytes` is `null`, the
    /// standard variant `g = n+1` is used. This is pure parsing/derivation of
    /// an *already-chosen* `n` — it does NOT generate or validate that `n` is
    /// a product of two primes (that is `generate`/`fromPrimes`'s job). An `n`
    /// shorter than `min_modulus_bits` is refused.
    ///
    /// An explicit `g` is only checked for its range (`g < n²`). Whether it is
    /// a usable generator (a unit modulo `n²` whose order is a multiple of `n`)
    /// cannot be told without the secret key: under a bad one everything
    /// encrypts, and the owner of the key decrypts something else or gets an
    /// error. Pass `null` unless the peer really uses another generator than
    /// `n + 1`; no current implementation does.
    pub fn fromBytes(n_bytes: []const u8, g_bytes: ?[]const u8) FromBytesError!PublicKey {
        return fromBytesImpl(n_bytes, g_bytes, .enforced) catch error.InvalidPublicKey;
    }

    fn fromBytesImpl(n_bytes_in: []const u8, g_bytes: ?[]const u8, comptime floor: ModulusFloor) !PublicKey {
        const n_bytes = std.mem.trimStart(u8, n_bytes_in, &.{0});
        if (n_bytes.len == 0 or n_bytes.len > modulus_bytes) return error.InvalidPublicKey;
        const n = Modulus.fromBytes(n_bytes, .big) catch return error.InvalidPublicKey;
        if (floor == .enforced and n.bits() < min_modulus_bits) return error.InvalidPublicKey;

        const n_sq = squareModulus(n_bytes) catch return error.InvalidPublicKey;

        const g: Fe = if (g_bytes) |gb| blk: {
            const gs = std.mem.trimStart(u8, gb, &.{0});
            break :blk Fe.fromBytes(n_sq, gs, .big) catch return error.InvalidPublicKey;
        } else standardGenerator(n_bytes, n_sq) catch return error.InvalidPublicKey;

        return .{ .n = n, .n_sq = n_sq, .g = g, .n_sq_mont = montParamsFromModulus(n_sq) };
    }

    /// `n` is a `Modulus` (`Modulus.toBytes` only fails with `Overflow`);
    /// `g` is an `Fe` (`Fe.toBytes` can additionally fail with
    /// `UnexpectedRepresentation` if it were ever left in Montgomery form —
    /// never true for values this module hands back to a caller).
    pub const ByteError = std.crypto.ff.OverflowError || std.crypto.ff.RepresentationError;

    /// Minimum buffer length (bytes) `nToBytes` needs.
    pub fn nByteLen(self: PublicKey) usize {
        return byteLen(self.n.bits());
    }

    /// Encodes `n` as big-endian bytes into `out` (`out.len` must be >=
    /// `nByteLen()`; shorter values are zero-padded from the left).
    pub fn nToBytes(self: PublicKey, out: []u8) ByteError!void {
        return self.n.toBytes(out, .big);
    }

    /// Encodes `g` (canonical mod `n_sq`) as big-endian bytes into `out`
    /// (`out.len` must be >= `modulus_sq_bytes`, or exactly big enough to
    /// hold the actual value — see `Fe.toBytes`).
    pub fn gToBytes(self: PublicKey, out: []u8) ByteError!void {
        return self.g.toBytes(out, .big);
    }
};

// ── SecretKey ─────────────────────────────────────────────────────────────

/// CRT decryption parameters (Paillier-CRT / Hazay-Lindell). Rather than one
/// full-width `c^λ mod n²`, decrypt computes the two half-width exponentiations
/// `c^(λ mod p(p-1)) mod p²` and `c^(λ mod q(q-1)) mod q²` — each over a
/// half-size modulus (L=32 vs L=64: montint's O(L²) modmul is ~4× cheaper) and
/// a half-size exponent — then Garner-recombines them into `x = c^λ mod n²`.
/// The reduced exponents are valid because a well-formed ciphertext is a unit
/// mod `p²`/`q²`, so `c^λ ≡ c^(λ mod |(Z/p²)*|)` with `|(Z/p²)*| = p(p-1)`
/// (Lagrange). The recombined `x` is byte-identical to the single-modulus
/// result, so the downstream `L(x)·µ mod n` step (and the phe cross-check) is
/// unchanged. Net ~4× on decrypt on top of the montint constant-factor win.
///
/// All fields are factorization-equivalent secrets (or derived from them).
const CrtParams = struct {
    /// montint constants for `p²` (the `c^dp mod p²` CRT half).
    p_sq_mont: MontParams,
    /// montint constants for `q²` (the `c^dq mod q²` CRT half).
    q_sq_mont: MontParams,
    /// `λ mod p(p-1)`, the reduced CRT exponent, big-endian, `< 2^modulus_bits`.
    dp: [modulus_bytes]u8,
    /// `λ mod q(q-1)`, the reduced CRT exponent, big-endian.
    dq: [modulus_bytes]u8,
    /// `(p²)⁻¹ mod q²`, canonical montint limbs mod `q²` — the Garner
    /// coefficient. `p²` and `q²` themselves are `p_sq_mont.m`/`q_sq_mont.m`.
    p_sq_inv: MontElem,
};

/// Paillier secret key: `lambda` = Carmichael function λ(n) = lcm(p-1, q-1)
/// (canonical mod `n_sq` — it is used as the exponent in `c^lambda mod n²`),
/// `mu` = L(g^lambda mod n²)⁻¹ mod n (canonical mod `n`), plus `n`/`n_sq` for
/// convenience so `decrypt` doesn't need a separate `PublicKey`, and an
/// optional `crt` block (the factors + derived CRT material) enabling the ~4×
/// CRT decrypt path.
pub const SecretKey = struct {
    n: Modulus,
    n_sq: Modulus,
    /// Canonical mod `n_sq` (see the "Fe construction contract" note above).
    lambda: Fe,
    /// Canonical mod `n`.
    mu: Fe,
    /// Precomputed montint constants for `n²` — the non-CRT decrypt path
    /// (`c^λ mod n²`), used when `crt` is `null` (e.g. keys loaded via
    /// `fromBytes`, which carries no factors).
    n_sq_mont: MontParams,
    /// Precomputed montint constants for `n` — `decrypt`'s final `L(x)*mu
    /// mod n` multiply (paillier F2). PUBLIC, like `n`/`n_sq`/`n_sq_mont`
    /// themselves (derived from `n` alone) — untouched by `deinit`.
    n_mont: MontParams,
    /// CRT decryption parameters (the factors `p`,`q` and everything derived
    /// from them). Present for keys built by `fromPrimes`/`generate`; `null`
    /// for keys parsed from `n`/`lambda`/`mu` alone (`fromBytes`), which then
    /// fall back to the single-modulus `c^λ mod n²` path. The factors are
    /// already-secret material, so retaining them changes no exposure.
    crt: ?CrtParams,

    pub const FromBytesError = error{InvalidPrivateKey};

    /// Parse an already-derived `SecretKey` from raw big-endian `n`/`lambda`/
    /// `mu` bytes (e.g. round-tripping a key this module itself produced, or
    /// loading one from storage). This does NOT derive `lambda`/`mu` from
    /// primes — that is `fromPrimes`'s job; this is pure mechanical parsing
    /// plus the same mechanical `n_sq = n*n` re-derivation
    /// `PublicKey.fromBytes` does, and the same `min_modulus_bits` floor.
    /// `mu = 0` is refused: no key has it, and one that did would decrypt every
    /// ciphertext to 0.
    pub fn fromBytes(n_bytes: []const u8, lambda_bytes: []const u8, mu_bytes: []const u8, out: *SecretKey) FromBytesError!void {
        const result = fromBytesUnburned(n_bytes, lambda_bytes, mu_bytes, out);
        burn.stack(secret_key_from_bytes_stack_burn);
        return result;
    }

    noinline fn fromBytesUnburned(n_bytes: []const u8, lambda_bytes: []const u8, mu_bytes: []const u8, out: *SecretKey) FromBytesError!void {
        out.* = try fromBytesByValue(n_bytes, lambda_bytes, mu_bytes);
    }

    fn fromBytesByValue(n_bytes: []const u8, lambda_bytes: []const u8, mu_bytes: []const u8) FromBytesError!SecretKey {
        return fromBytesImpl(n_bytes, lambda_bytes, mu_bytes, .enforced) catch error.InvalidPrivateKey;
    }

    fn fromBytesImpl(n_bytes_in: []const u8, lambda_bytes_in: []const u8, mu_bytes_in: []const u8, comptime floor: ModulusFloor) !SecretKey {
        const n_bytes = std.mem.trimStart(u8, n_bytes_in, &.{0});
        if (n_bytes.len == 0 or n_bytes.len > modulus_bytes) return error.InvalidPrivateKey;
        const n = Modulus.fromBytes(n_bytes, .big) catch return error.InvalidPrivateKey;
        if (floor == .enforced and n.bits() < min_modulus_bits) return error.InvalidPrivateKey;
        const n_sq = squareModulus(n_bytes) catch return error.InvalidPrivateKey;

        const lambda_bytes = std.mem.trimStart(u8, lambda_bytes_in, &.{0});
        const lambda = Fe.fromBytes(n_sq, lambda_bytes, .big) catch return error.InvalidPrivateKey;

        const mu_bytes = std.mem.trimStart(u8, mu_bytes_in, &.{0});
        if (mu_bytes.len == 0) return error.InvalidPrivateKey; // zero
        const mu = Fe.fromBytes(n, mu_bytes, .big) catch return error.InvalidPrivateKey;

        // No factors available from a serialized n/λ/µ key → no CRT block;
        // decrypt falls back to the single-modulus `c^λ mod n²` montint path.
        return .{
            .n = n,
            .n_sq = n_sq,
            .lambda = lambda,
            .mu = mu,
            .n_sq_mont = montParamsFromModulus(n_sq),
            .n_mont = montParamsFromModulus(n),
            .crt = null,
        };
    }

    pub const ByteError = std.crypto.ff.OverflowError || std.crypto.ff.RepresentationError;

    /// By pointer: `SecretKey` holds `lambda`/`mu`/the CRT block inline, so a
    /// by-value receiver would copy them into the caller's frame.
    pub fn nByteLen(self: *const SecretKey) usize {
        return byteLen(self.n.bits());
    }

    // secret-api-ok: reads only the PUBLIC modulus `n` of the key (no `lambda`/`mu`/CRT field is
    // touched), so there is nothing to burn; the receiver is a pointer so no secret is copied.
    pub fn nToBytes(self: *const SecretKey, out: []u8) ByteError!void {
        return self.n.toBytes(out, .big);
    }

    /// `lambda` is canonical mod `n_sq`; `out.len` should be sized
    /// accordingly (see the "Fe construction contract" note above).
    pub fn lambdaToBytes(self: *const SecretKey, out: []u8) ByteError!void {
        const result = lambdaToBytesUnburned(self, out);
        burn.stack(lambda_to_bytes_stack_burn);
        return result;
    }

    noinline fn lambdaToBytesUnburned(self: *const SecretKey, out: []u8) ByteError!void {
        return self.lambda.toBytes(out, .big);
    }

    /// `mu` is canonical mod `n`.
    pub fn muToBytes(self: *const SecretKey, out: []u8) ByteError!void {
        const result = muToBytesUnburned(self, out);
        burn.stack(mu_to_bytes_stack_burn);
        return result;
    }

    noinline fn muToBytesUnburned(self: *const SecretKey, out: []u8) ByteError!void {
        return self.mu.toBytes(out, .big);
    }

    /// Zero this key's SECRET material: `lambda`/`mu`, and (when present)
    /// the entire `crt` block. `crt.p_sq_mont`/`crt.q_sq_mont` carry `p²`/`q²` —
    /// from which the factorization `p`,`q` is directly recoverable (a square
    /// root over the integers) — so every field of the block
    /// (`p_sq_mont`/`q_sq_mont`/`dp`/`dq`/`p_sq_inv`) is
    /// factorization-equivalent secret material too (see `CrtParams`'s doc
    /// comment). `n`/`n_sq`/`n_sq_mont` are PUBLIC — the same values the
    /// `PublicKey` carries — and are left untouched. Idempotent; the key
    /// must not be used again after calling this: `decrypt` with a wiped key
    /// built by `generate`/`fromPrimes` stops the program (its zeroed modulus is
    /// `unreachable` in `montint`, undefined behaviour in ReleaseFast), one
    /// loaded by `fromBytes` refuses everything with `InvalidCiphertext`.
    pub fn deinit(sk: *SecretKey) void {
        std.crypto.secureZero(u8, std.mem.asBytes(&sk.lambda));
        std.crypto.secureZero(u8, std.mem.asBytes(&sk.mu));
        if (sk.crt) |*crt| std.crypto.secureZero(u8, std.mem.asBytes(crt));
    }
};

// ── Ciphertext ────────────────────────────────────────────────────────────

/// A Paillier ciphertext: a single `Fe`, canonical mod the `PublicKey`'s
/// `n_sq`.
///
/// A ciphertext does not carry its key. `fromBytes` checks the range against
/// the key it is given and nothing checks it later: used with another key, or
/// combined with a ciphertext of another key, it gives a wrong plaintext (the
/// limbs above the other key's size are cut), not an error. The same holds for
/// a plaintext or scalar `Fe` built for another key.
pub const Ciphertext = struct {
    c: Fe,

    pub const FromBytesError = error{InvalidCiphertext};

    /// Parse a ciphertext from raw big-endian bytes, canonical mod `pk.n_sq`.
    pub fn fromBytes(pk: PublicKey, bytes: []const u8) FromBytesError!Ciphertext {
        const b = std.mem.trimStart(u8, bytes, &.{0});
        const c = Fe.fromBytes(pk.n_sq, b, .big) catch return error.InvalidCiphertext;
        return .{ .c = c };
    }

    pub const ByteError = std.crypto.ff.OverflowError || std.crypto.ff.RepresentationError;

    /// Encodes the ciphertext as big-endian bytes into `out` (`out.len` must
    /// be >= `modulus_sq_bytes`, or exactly big enough for the actual value).
    pub fn toBytes(self: Ciphertext, out: []u8) ByteError!void {
        return self.c.toBytes(out, .big);
    }
};

// ── keygen ────────────────────────────────────────────────────────────────

pub const KeyPair = struct {
    public: PublicKey,
    secret: SecretKey,
};

pub const FromPrimesError = error{ InvalidPrimes, Overflow };
pub const GenerateError = FromPrimesError || error{InvalidBits};

/// Derive a `KeyPair` from two prime factors `p`, `q` (raw big-endian
/// bytes), for deterministic/reproducible construction (KATs, testing) —
/// mirrors `rsa.SecretKey.fromPrimes`.
///
/// The factors are CHECKED, not trusted (audit F7):
///   - each must be prime — exact trial division up to 32 bits, otherwise a
///     sieve plus 64-round Miller-Rabin whose witnesses come from a CSPRNG
///     keyed by the factor itself (no `random` parameter needed; a composite
///     built to pass has ~4^-64 odds per attempt). The derivation's own
///     self-checks (L-exactness, mu invertibility) catch random composites
///     but accepted 24 of 32 base-2 strong pseudoprime pairings, and such a
///     key silently decrypts some plaintexts wrong.
///   - `|p − q| > 2^(nlen/2 − 100)` (FIPS 186-5 §A.1.3) when `nlen/2 > 100`;
///     closer factors fall to Fermat's method in a handful of steps.
///     `generate` enforces this itself with `topBitsMatch`; a caller of this
///     function had nothing.
/// Both refusals are `error.InvalidPrimes`.
///
/// A SECOND, independent precondition beyond primality: `gcd(n, phi(n)) = 1`
/// (equivalently `gcd(lambda, n) = 1`), which `generate`'s same-length
/// prime search satisfies by construction but which genuinely prime,
/// differently-shaped `p`/`q` can violate — e.g. `p = 5, q = 11` (`n = 55`,
/// `lambda = 20`, and `5 | gcd(20, 55)`). That case fails the `mu`
/// invertibility self-check below and is returned as `error.InvalidPrimes`
/// alongside every other rejection reason this function has — the name
/// does not distinguish "not prime" from "prime but gcd(n, phi(n)) != 1"
/// (paillier F9, wave-3 audit). Round-tripping a key `generate` itself
/// produced is unaffected; this only bites a caller supplying its own
/// prime pair.
///
/// Construction (Paillier 1999 §3, standard `g = n+1` variant):
///   1. `n = p * q`; reject `p == q` and products over `modulus_bits`
///      (`error.Overflow`).
///   2. `lambda = lcm(p-1, q-1)` (`montint.nt.lcm`, constant-time).
///   3. `g = n + 1`.
///   4. `mu = L(g^lambda mod n²)⁻¹ mod n`, `L(x) = (x-1)/n` — for `g = n+1`
///      that is `lambda⁻¹ mod n` exactly (`(1+n)^λ ≡ 1 + λn`, `λ < n`),
///      computed by montint's constant-time `inverse`.
/// Every step on p, q is montint limb arithmetic,
/// constant-time in their values up to the verdicts, except building the
/// `std.crypto.ff` carriers of `p²`, `q²` (SPEC Backlog).
pub fn fromPrimes(p_bytes: []const u8, q_bytes: []const u8, out: *KeyPair) FromPrimesError!void {
    const result = fromPrimesUnburned(p_bytes, q_bytes, out);
    burn.stack(from_primes_stack_burn);
    return result;
}

noinline fn fromPrimesUnburned(p_bytes: []const u8, q_bytes: []const u8, out: *KeyPair) FromPrimesError!void {
    out.* = try fromPrimesByValue(p_bytes, q_bytes);
}

fn fromPrimesByValue(p_bytes: []const u8, q_bytes: []const u8) FromPrimesError!KeyPair {
    return fromPrimesImpl(p_bytes, q_bytes, .checked) catch |err| switch (err) {
        error.Overflow => error.Overflow,
        else => error.InvalidPrimes,
    };
}

/// `.checked`: a caller's factors — primality and closeness are verified.
/// `.generated`: `generate`'s own factors, which already passed 64-round
/// Miller-Rabin and `topBitsMatch` in its search; checking again would only
/// repeat the most expensive part of key generation.
const FactorOrigin = enum { checked, generated };

fn fromPrimesImpl(p_bytes_in: []const u8, q_bytes_in: []const u8, comptime origin: FactorOrigin) !KeyPair {
    const pb = std.mem.trimStart(u8, p_bytes_in, &.{0});
    const qb = std.mem.trimStart(u8, q_bytes_in, &.{0});
    if (pb.len == 0 or qb.len == 0) return error.InvalidPrimes;
    if (pb.len > modulus_bytes or qb.len > modulus_bytes) return error.InvalidPrimes;

    // The derivation runs on montint limbs, constant-time in p, q
    // (until then std.math.big.int — gcd, divFloor and an
    // extended Euclid on secrets). The verdicts are the only branches on
    // them. (`std.crypto.ff` carriers of p², q² are no longer built: the CRT
    // block is montint only.)
    const L = MontParams.max_limbs;
    var pv = MontParams.loadBE(pb) catch return error.InvalidPrimes;
    defer std.crypto.secureZero(u64, &pv);
    var qv = MontParams.loadBE(qb) catch return error.InvalidPrimes;
    defer std.crypto.secureZero(u64, &qv);
    if (MontParams.eql(&pv, &qv)) return error.InvalidPrimes; // p == q
    // p, q >= 3: p = 2 would make n even (Montgomery needs odd) and p <= 1
    // breaks p-1; reject explicitly rather than let later steps fail.
    if (below3(&pv) or below3(&qv)) return error.InvalidPrimes;

    // 1. n = p*q, capped at modulus_bits (n is public: its size may branch).
    var nw: [2 * L]u64 = undefined;
    montint.limbs.mulSchoolbook(&nw, &pv, &qv);
    for (nw[modulus_bits / 64 ..]) |w| if (w != 0) return error.Overflow;
    const n_bits = montint.prime.bitLenLimbs(nw[0..L]);
    // The factor checks run after the size cap: an oversized product stays
    // `Overflow`, and Miller-Rabin is never spent on it.
    if (origin == .checked) {
        if (!factorIsPrime(pb) or !factorIsPrime(qb)) return error.InvalidPrimes;
        if (factorsTooClose(&pv, &qv, n_bits)) return error.InvalidPrimes;
    }
    var n_buf: [modulus_bytes]u8 = undefined;
    montint.prime.limbsToBe(nw[0..L], &n_buf);
    const n = Modulus.fromBytes(&n_buf, .big) catch return error.InvalidPrimes; // rejects even n

    // n² and 3. g = n + 1 — public.
    var nsq_w: [2 * L]u64 = undefined;
    montint.limbs.mulSchoolbook(&nsq_w, nw[0..L], nw[0..L]);
    var nsq_buf: [modulus_sq_bytes]u8 = undefined;
    montint.prime.limbsToBe(nsq_w[0..L], &nsq_buf); // n < 2^modulus_bits ⇒ n² fits
    const n_sq = Modulus.fromBytes(&nsq_buf, .big) catch return error.InvalidPrimes;
    var gw: MontElem = nw[0..L].*;
    var one = MontParams.zero;
    one[0] = 1;
    _ = montint.limbs.addInto(&gw, &one);
    var g_buf: [modulus_sq_bytes]u8 = undefined;
    montint.prime.limbsToBe(&gw, &g_buf);
    // Canonical mod n_sq per the Fe construction contract (n+1 < n² always).
    const g = Fe.fromBytes(n_sq, &g_buf, .big) catch return error.InvalidPrimes;

    // 2. λ = lcm(p−1, q−1) (p, q odd — n is: p − 1 is p with bit 0 cleared).
    var p1 = pv;
    p1[0] &= ~@as(u64, 1);
    defer std.crypto.secureZero(u64, &p1);
    var q1 = qv;
    q1[0] &= ~@as(u64, 1);
    defer std.crypto.secureZero(u64, &q1);
    var lam_w = montint.nt.lcm(L, &p1, &q1);
    defer std.crypto.secureZero(u64, &lam_w);
    var lam: MontElem = lam_w[0..L].*; // λ ≤ φ < n
    defer std.crypto.secureZero(u64, &lam);
    // Canonical mod n_sq — λ is the exponent of c^λ mod n², λ < n < n².
    const lambda = elemToFe(n_sq, &lam);

    // 4. µ = L(g^λ mod n²)⁻¹ mod n. For g = n + 1, (1 + n)^λ ≡ 1 + λ·n
    //    (mod n²) and λ < n, so L(·) = λ exactly and µ = λ⁻¹ mod n — no
    //    modexp, no division. (The old L-exactness check could never fail
    //    for this g: the remainder of (λ·n)/n is 0 for any p, q.) The
    //    inversion's verdict proves gcd(λ, n) = 1, i.e. gcd(n, φ(n)) = 1
    //    (paillier F9).
    const n_mont = montParamsFromModulus(n);
    var mu_el: MontElem = undefined;
    defer std.crypto.secureZero(u64, &mu_el);
    if (!n_mont.inverse(&lam, &mu_el)) return error.InvalidPrimes;
    const mu = elemToFe(n, &mu_el);

    // ── CRT decryption parameters (Paillier-CRT / Hazay-Lindell) ──────────
    // p², q² (odd; p,q ≥ 3 ⇒ p²,q² ≥ 9; both < n² < 2^max_bits).
    var psq_w: [2 * L]u64 = undefined;
    defer std.crypto.secureZero(u64, &psq_w);
    montint.limbs.mulSchoolbook(&psq_w, &pv, &pv);
    var qsq_w: [2 * L]u64 = undefined;
    defer std.crypto.secureZero(u64, &qsq_w);
    montint.limbs.mulSchoolbook(&qsq_w, &qv, &qv);

    // Reduced CRT exponents: dp = λ mod p(p-1), dq = λ mod q(q-1). Valid to
    // reduce because a well-formed ciphertext is a unit mod p²/q² and
    // |(Z/p²)*| = p(p-1) (Lagrange), so c^λ ≡ c^(λ mod p(p-1)) (mod p²).
    // (p−1) | λ, so λ mod p(p−1) = (p−1)·((λ/(p−1)) mod p): an exact
    // division by the even p − 1 (`nt.divExact`) and a reduction mod p.
    var dp_buf = @as([modulus_bytes]u8, @splat(0));
    var dq_buf = @as([modulus_bytes]u8, @splat(0));
    try crtExponent(&lam, &pv, &p1, 8 * pb.len - @clz(pb[0]), &dp_buf);
    try crtExponent(&lam, &qv, &q1, 8 * qb.len - @clz(qb[0]), &dq_buf);

    // Garner coefficient (p²)⁻¹ mod q² (gcd(p²,q²)=1 for distinct primes).
    // p² has 2b or 2b − 1 bits for a b-bit p: built from the limbs with
    // that length (one verdict) instead of `montParamsFromModulus`'s scan of
    // the secret value — both reveal the same one bit.
    const p_sq_mont = try montFromSquare(psq_w[0..L], 2 * (8 * pb.len - @clz(pb[0])));
    const q_sq_mont = try montFromSquare(qsq_w[0..L], 2 * (8 * qb.len - @clz(qb[0])));
    var psq_mod = q_sq_mont.reduceLimbs(psq_w[0..L]);
    defer std.crypto.secureZero(u64, &psq_mod);
    var p_sq_inv: MontElem = undefined;
    defer std.crypto.secureZero(u64, &p_sq_inv); // after the copy into the key below
    if (!q_sq_mont.inverse(&psq_mod, &p_sq_inv)) return error.InvalidPrimes;

    const n_sq_mont = montParamsFromModulus(n_sq);

    return .{
        .public = .{ .n = n, .n_sq = n_sq, .g = g, .n_sq_mont = n_sq_mont },
        .secret = .{
            .n = n,
            .n_sq = n_sq,
            .lambda = lambda,
            .mu = mu,
            .n_sq_mont = n_sq_mont,
            .n_mont = n_mont,
            .crt = .{
                .p_sq_mont = p_sq_mont,
                .q_sq_mont = q_sq_mont,
                .dp = dp_buf,
                .dq = dq_buf,
                .p_sq_inv = p_sq_inv,
            },
        },
    };
}

/// `λ mod r(r−1)` as big-endian bytes into `out`, for a prime `r`
/// (`rv`, with `r1 = r − 1`): `(r−1)·((λ/(r−1)) mod r)` — `(r−1) | λ`.
/// Constant-time in `λ` and `r`.
fn crtExponent(lam: *const MontElem, rv: *const MontElem, r1: *const MontElem, r_bits: usize, out: *[modulus_bytes]u8) !void {
    const L = MontParams.max_limbs;
    var k = montint.nt.divExact(L, lam, r1) catch return error.InvalidPrimes; // (r−1) ∤ λ: not a prime of this key
    defer std.crypto.secureZero(u64, &k);
    // The prime's length from its byte string (public), not a scan of it.
    const r_mod = MontParams.fromLimbsBits(rv, r_bits) catch return error.InvalidPrimes; // odd, ≥ 3
    var kr = r_mod.reduceLimbs(&k);
    defer std.crypto.secureZero(u64, &kr);
    var e: [2 * L]u64 = undefined;
    defer std.crypto.secureZero(u64, &e);
    montint.limbs.mulSchoolbook(&e, r1, &kr);
    montint.prime.limbsToBe(e[0 .. modulus_bits / 64], out); // < r(r−1) < n < 2^modulus_bits
}

/// A montint modulus for a square of known maximal length `bits2`.
fn montFromSquare(v: *const MontElem, bits2: usize) !MontParams {
    return MontParams.fromLimbsBits(v, bits2) catch
        MontParams.fromLimbsBits(v, bits2 - 1) catch error.InvalidPrimes;
}

/// `v < 3` (one limb, below 3) — a reject verdict.
fn below3(v: *const MontElem) bool {
    var hi: u64 = 0;
    for (v[1..]) |w| hi |= w;
    return hi == 0 and v[0] < 3;
}

// ── prime generation (mirrors `rsa`'s probable-prime search) ──────────────
//
// Same construction as this repo's `rsa` module: draw random odd candidates
// of exactly `prime_bits` bits with the two top bits set (so n = p·q always
// lands on exactly 2·prime_bits bits), trial-divide against a comptime
// sieve, then Miller-Rabin with 64 random witnesses (FIPS 186-5 Table B.1's
// largest requirement is 44 rounds; 64 dominates every entry and gives a
// worst-case 4^-64 = 2^-128 error bound per accepted candidate). Unlike
// `rsa` there is no public exponent `e` to keep coprime, so that filter is
// dropped. gcd(n, φ(n)) = 1 — which the g = n+1 decryption relies on —
// holds by construction for two same-length primes: p | q-1 would need
// q-1 >= p, impossible when both lie in [2^(b-1)+2^(b-2), 2^b) with p ≠ q.
//
// Timing: the search loop is data-dependent (every implementation's is),
// but what it reveals is about REJECTED candidates; all candidate buffers
// are secureZero'ed. Along a kept prime's path Miller-Rabin is
// constant-time in its value (`montint.DynModint.isProbablePrime`; `ff`'s
// pow, used until then, branches on the exponent windows in ReleaseFast).
// The pre-sieve's remainders are computed without a division instruction
// (`bytesModCt`). Still observable: the squaring count `s` (the 2-adic
// valuation of `p − 1`) inside `montint`'s Miller-Rabin.

/// Miller-Rabin rounds per candidate — see the section comment above.
const mr_rounds = 64;

/// Miller-Rabin with `mr_rounds` witnesses on a candidate whose bit length
/// `bits` is known (public: the search's size) — `montint`'s constant-time
/// test (see the section comment). `false` for an even or wrongly sized `v`.
fn isProbablePrimeLimbs(v: *const MontElem, bits: usize, random: std.Random) bool {
    var m = MontParams.fromLimbsBits(v, bits) catch return false;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&m));
    return m.isProbablePrime(random, mr_rounds);
}

/// The same on an `ff` modulus (the tests' known primes and composites).
fn isProbablePrime(m: Modulus, random: std.Random) bool {
    var v = MontParams.elemFromFf(&m.v);
    defer std.crypto.secureZero(u64, &v);
    return isProbablePrimeLimbs(&v, m.bits(), random);
}

/// Draw random odd candidates of exactly `prime_bits` bits with the top two
/// bits set (so p·q of two such primes always reaches 2·`prime_bits` bits),
/// pre-sieve by trial division, and Miller-Rabin test until a probable
/// prime lands in `out` (`out.len == byteLen(prime_bits)`) —
/// `montint.prime.generate` without a public exponent.
fn generatePrime(random: std.Random, prime_bits: usize, out: []u8) void {
    std.debug.assert(out.len == byteLen(prime_bits));
    montint.prime.generate(MontParams, random, prime_bits, out, null, mr_rounds);
}

/// Primality of a caller-supplied factor (stripped big-endian, >= 3) for
/// `fromPrimes` (audit F7 m7). Up to 32 bits: exact trial division —
/// `isProbablePrime` needs `m >= 5` and its witness range `[2, m-2]` is
/// empty for `m = 3`. Above: the `generatePrime` sieve, then Miller-Rabin
/// with witnesses from a ChaCha CSPRNG keyed by SHA-256 of the factor, so
/// the result is deterministic without a `random` parameter while a
/// composite chosen to pass would still have to beat 64 unpredictable
/// rounds (4^-64 per attempt).
fn factorIsPrime(bytes: []const u8) bool {
    if (bytes.len <= 4) {
        const v = std.mem.readVarInt(u32, bytes, .big);
        if (v < 2) return false;
        if (v % 2 == 0) return v == 2;
        var d: u32 = 3;
        while (d <= v / d) : (d += 2) {
            if (v % d == 0) return false;
        }
        return true;
    }
    for (montint.prime.sieve_primes, montint.prime.sieve_reciprocals) |sp, m| {
        if (montint.prime.bytesModCt(bytes, sp, m) == 0) return false;
    }
    var v = MontParams.loadBE(bytes) catch return false;
    defer std.crypto.secureZero(u64, &v);
    // The factor's bit length is public (the key size); the value is not.
    const bits = 8 * bytes.len - @clz(bytes[0]); // bytes stripped: bytes[0] != 0
    var seed: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("zig-libs/paillier/fromPrimes/miller-rabin/v1");
    h.update(bytes);
    h.final(&seed);
    var csprng = std.Random.DefaultCsprng.init(seed);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&csprng)); // keyed by a secret factor
    return isProbablePrimeLimbs(&v, bits, csprng.random()); // even → false
}

/// FIPS 186-5 §A.1.3: `|p − q|` must exceed `2^(nlen/2 − 100)` (audit F7
/// m8). Not defined for `nlen/2 <= 100`, where nothing is refused.
/// Constant-time in p, q: `|p − q|` by a masked negation, the comparison a
/// borrow — the returned verdict is the only branch.
fn factorsTooClose(p: *const MontElem, q: *const MontElem, n_bits: usize) bool {
    if (n_bits / 2 <= 100) return false;
    var d = p.*;
    defer std.crypto.secureZero(u64, &d);
    const borrow = montint.limbs.subInto(&d, q); // p − q mod 2^W
    montint.nt.condNeg(MontParams.max_limbs, &d, montint.nt.blackBox(0 -% @as(u64, borrow)));
    // too close ⟺ |p − q| ≤ 2^h ⟺ |p − q| − (2^h + 1) borrows
    const h = n_bits / 2 - 100;
    var bound = MontParams.zero;
    bound[h / 64] = @as(u64, 1) << @intCast(h % 64);
    bound[0] |= 1; // h ≥ 1, so bit 0 is free
    return montint.limbs.subInto(&d, &bound) == 1;
}

/// Floor `generate` enforces on `bits` — mirrors `rsa`'s 512-bit minimum
/// (any real deployment uses `modulus_bits`; the floor only guards against
/// sizes the prime search above cannot honor).
pub const min_generate_bits = 512;

/// Generate a random `KeyPair` with an `n` of exactly `bits` bits (two
/// random `bits/2`-bit probable primes p, q, both with their top two bits
/// set), then derive the key material via `fromPrimes`. `random` MUST be a
/// cryptographically secure generator for real keys (the primes are drawn
/// straight from it); a seeded deterministic generator is acceptable only
/// for tests, and a constant one (all zero octets, say) never yields a prime:
/// the search has no bound on its draws and does not end. `bits` must be even and in [`min_generate_bits`,
/// `modulus_bits`]; expect a slow search as `bits` grows (2048 is
/// noticeably slow in Debug builds).
pub fn generate(random: std.Random, bits: usize, out: *KeyPair) GenerateError!void {
    const result = generateUnburned(random, bits, out);
    burn.stack(generate_stack_burn);
    return result;
}

noinline fn generateUnburned(random: std.Random, bits: usize, out: *KeyPair) GenerateError!void {
    out.* = try generateByValue(random, bits);
}

fn generateByValue(random: std.Random, bits: usize) GenerateError!KeyPair {
    if (bits < min_generate_bits or bits > modulus_bits or bits % 2 != 0) return error.InvalidBits;
    const half = bits / 2;
    const half_len = byteLen(half);

    var p_buf: [modulus_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, p_buf[0..half_len]);
    var q_buf: [modulus_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, q_buf[0..half_len]);
    const p_bytes = p_buf[0..half_len];
    const q_bytes = q_buf[0..half_len];

    while (true) {
        generatePrime(random, half, p_bytes);
        while (true) {
            generatePrime(random, half, q_bytes);
            if (!montint.prime.topBitsMatch(p_bytes, q_bytes)) break;
        }
        // p ≠ q and both (probable) primes: `fromPrimes` can only fail here
        // if a Miller-Rabin false positive slipped through (<= 2^-128 per
        // prime) and tripped its L-exactness/invertibility self-checks —
        // restart the search instead of surfacing an error for an input the
        // caller never chose (mirrors `rsa.generate`).
        return fromPrimesImpl(p_bytes, q_bytes, .generated) catch continue;
    }
}

// ── encrypt / decrypt ─────────────────────────────────────────────────────

pub const EncryptError = std.crypto.ff.NullExponentError || std.crypto.ff.RepresentationError || error{InvalidRandomness};

/// `n`'s value as an `Fe` canonical mod `n_sq` — the one "widening"
/// direction the Fe construction contract requires a fresh byte-level
/// construction for (`Modulus.shrink` never widens).
fn nAsFeModNsq(n: Modulus, n_sq: Modulus) Fe {
    var buf: [modulus_bytes]u8 = undefined;
    const n_len = byteLen(n.bits());
    n.toBytes(buf[0..n_len], .big) catch unreachable; // exact-size buffer
    return Fe.fromBytes(n_sq, buf[0..n_len], .big) catch unreachable; // n < n² always
}

/// `g^m mod n²` with the two special cases `encrypt`/`addPlaintext` need:
///
///   - **Standard generator `g = n+1` (the only kind this module ever
///     derives):** the binomial theorem collapses `(1+n)^m = Σ C(m,k)·n^k ≡
///     1 + m·n (mod n²)` — every k >= 2 term carries an n² factor — so one
///     constant-time `mul` + `add` replaces a full modexp. This also handles
///     `m = 0` for free (1 + 0·n = 1) with no data-dependent branch, and a
///     possibly-secret `m` never enters a bit-scanned exponent path at all.
///   - **A caller-supplied non-standard `g` (`PublicKey.fromBytes` with
///     explicit `g_bytes`):** the general modexp through montint
///     (`DynModint.pow`), constant-time in `m` — a plaintext, so possibly
///     secret.
///     window select compiles to a conditional jump on the exponent in
///     ReleaseFast (ctgrind, the threshold_ecdsa `fac` finding). montint
///     yields `g^0 = 1` with no special case, so `m = 0` needs no branch.
fn gPow(pk: PublicKey, m: Fe) HomomorphicError!Fe {
    var r = gPowElem(&pk, &m);
    defer std.crypto.secureZero(u64, &r);
    return elemToFe(pk.n_sq, &r);
}

/// `gPow` on montint elements — what `encrypt`/`addPlaintext` multiply with.
/// Both branches run on montint; the branch itself is on the PUBLIC
/// generator.
fn gPowElem(pk: *const PublicKey, m: *const Fe) MontElem {
    const n_fe = nAsFeModNsq(pk.n, pk.n_sq);
    const g_std = pk.n_sq.add(n_fe, pk.n_sq.one()); // the standard generator, n+1
    var m_el = feToElem(m);
    defer std.crypto.secureZero(u64, &m_el);
    if (pk.g.eql(g_std)) {
        var one = MontParams.zero;
        one[0] = 1;
        const n_el = uintToElem(&pk.n.v); // n < n²: already canonical
        return pk.n_sq_mont.add(&pk.n_sq_mont.mul(&m_el, &n_el), &one);
    }
    return pk.n_sq_mont.pow(&feToElem(&pk.g), &m_el);
}

/// `x < n` over all limbs, from the outgoing borrow (no branch on `x`).
fn belowN(n: Modulus, x: *const Fe) bool {
    var d = feToElem(x);
    defer std.crypto.secureZero(u64, &d);
    return montint.limbs.subInto(&d, &uintToElem(&n.v)) == 1;
}

/// Paillier encryption: `c = g^m * r^n mod n²` (Paillier 1999 §3). `m` must
/// be canonical mod `pk.n_sq` and `< pk.n` (see the "Fe construction
/// contract" note above the module doc comment — construct it via
/// `Fe.fromBytes(pk.n_sq, ...)`/`Fe.fromPrimitive(T, pk.n_sq, ...)`, NOT
/// `pk.n`). `r` (the blinding randomness) must likewise be canonical mod
/// `pk.n_sq`, `0 < r < pk.n`, and coprime to `pk.n` (gcd(r, n) = 1 — for a
/// random `r` drawn from a large `n`'s factors this holds with overwhelming
/// probability and is not checked by most reference implementations,
/// including phe/python-paillier; see `encryptRandom`, which samples `r`
/// this way). Caller-supplied `r` here is for deterministic/KAT-reproducible
/// encryption; use `encryptRandom` to have `r` sampled automatically.
/// **A reused or unit `r` (`r = 1`, or any `r` such that `r^n ≡ 1 mod n²`,
/// `r = n+1 = g` before it was refused) makes the ciphertext publicly decryptable without the
/// key** — `c = g^m` then, and `m = L(c)` needs no secret (paillier F11,
/// wave-3 audit). `r = 0` is rejected below
/// (`error.InvalidRandomness`) since it can only ever produce a ciphertext
/// `decrypt` itself then rejects (`gcd(0, n) = n`); `r >= n` is rejected the
/// same way: only `r mod n` counts, so `r = n` is a zero and `r = n + 1` a
/// one. No other unsafe-but-representable `r` (`r = 1`, `r` sharing a factor
/// with `n`) is checked — silently degrading security rather than failing is `encrypt`'s
/// documented contract for a caller-supplied `r`, same as `phe`'s.
///
/// **`r` is consumed.** Its limbs are zeroed on every return, so the same
/// variable passed again is `error.InvalidRandomness`: two ciphertexts under
/// one `r` differ by `g^(m1 - m2)`, which anybody can read without the key. A
/// caller that needs `r` afterwards (a proof about the ciphertext) keeps its
/// own copy and must not encrypt with it again.
///
/// The `g^m` term goes through `gPow` (see there): for the standard
/// `g = n+1` it is the binomial shortcut `1 + m·n mod n²` (no modexp, and
/// `m = 0` needs no special case); for a caller-supplied `g` it is a
/// constant-time `pow` with `g^0 = 1` special-cased around `ff`'s
/// `NullExponent` guard. The `r^n` term uses `powPublic` — the exponent `n`
/// is the public modulus (the *base* `r` is still processed in constant
/// time), and `r` is never legitimately zero (gcd(0,n) = n != 1), so no
/// zero-exponent case can arise there.
pub fn encrypt(pk: PublicKey, m: *const Fe, r: *Fe) EncryptError!Ciphertext {
    const result = encryptUnburned(pk, m, r);
    std.crypto.secureZero(@TypeOf(r.v.limbs_buffer[0]), &r.v.limbs_buffer);
    burn.stack(encrypt_stack_burn);
    return result;
}

noinline fn encryptUnburned(pk: PublicKey, m: *const Fe, r: *const Fe) EncryptError!Ciphertext {
    return encryptByValue(pk, m.*, r.*);
}

fn encryptByValue(pk: PublicKey, m: Fe, r: Fe) EncryptError!Ciphertext {
    // `r = 0` never produces anything `decrypt` will accept (gcd(0,n) = n)
    // — reject it here rather than let the caller discover a dead
    // ciphertext later (paillier F11, wave-3 audit).
    if (m.montgomery or r.montgomery) return error.UnexpectedRepresentation;
    if (r.isZero()) return error.InvalidRandomness;
    // `r^n mod n²` depends on `r mod n` only: `r = n` is a zero and `r = n + 1`
    // a one in disguise. One verdict, taken from the borrow of `r - n`.
    if (!belowN(pk.n, &r)) return error.InvalidRandomness;
    var gm = gPowElem(&pk, &m);
    defer std.crypto.secureZero(u64, &gm);
    // r^n mod n² — the modexp hot path, routed through montint. `n` is the
    // PUBLIC modulus (variable-time in the exponent is fine); the base `r`
    // still goes through montint's constant-time Montgomery multiply.
    var n_be: [modulus_bytes]u8 = undefined;
    const n_len = byteLen(pk.n.bits());
    pk.n.toBytes(n_be[0..n_len], .big) catch unreachable; // exact-size buffer
    var r_el = feToElem(&r);
    defer std.crypto.secureZero(u64, &r_el);
    var rn = pk.n_sq_mont.powPublic(&r_el, n_be[0..n_len]);
    defer std.crypto.secureZero(u64, &rn);
    return .{ .c = elemToFe(pk.n_sq, &pk.n_sq_mont.mul(&gm, &rn)) };
}

/// `encrypt` with `r` sampled uniformly from `[1, pk.n)` by rejection
/// sampling (mirrors `rsa`'s `randomWitness` pattern: mask to `n`'s bit
/// length, redraw on out-of-range or zero). Production callers MUST use
/// this (or equivalent care drawing `r`) for every real encryption —
/// Paillier's IND-CPA security lives entirely in the fresh uniform `r`;
/// see SPEC.md. `random` must be cryptographically secure: with one that
/// repeats its output the ciphertexts are readable without the key, and one
/// that only returns zeros (or only values from `n` up) never returns, because
/// the redraws are not counted.
pub fn encryptRandom(pk: PublicKey, m: *const Fe, random: std.Random) EncryptError!Ciphertext {
    const result = encryptRandomUnburned(pk, m, random);
    burn.stack(encrypt_random_stack_burn);
    return result;
}

noinline fn encryptRandomUnburned(pk: PublicKey, m: *const Fe, random: std.Random) EncryptError!Ciphertext {
    return encryptRandomByValue(pk, m.*, random);
}

fn encryptRandomByValue(pk: PublicKey, m: Fe, random: std.Random) EncryptError!Ciphertext {
    var r = sampleNonzeroLtN(pk, random);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&r));
    return encrypt(pk, &m, &r);
}

fn sampleNonzeroLtN(pk: PublicKey, random: std.Random) Fe {
    const n_bits = pk.n.bits();
    const n_len = byteLen(n_bits);
    var n_be: [modulus_bytes]u8 = undefined;
    pk.n.toBytes(n_be[0..n_len], .big) catch unreachable; // exact-size buffer
    var buf: [modulus_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, buf[0..n_len]);
    while (true) {
        random.bytes(buf[0..n_len]);
        buf[0] &= @as(u8, 0xff) >> @intCast(8 * n_len - n_bits);
        // Explicit rejection against `n` itself — this is the redraw the doc
        // comment above and SPEC.md both promise ("uniformly from [1, n)").
        // The OLD code only rejected on `Fe.fromBytes(pk.n_sq, ...)` failure,
        // which is dead: `n_len` bytes is always `< n_sq` (n_sq = n², double
        // the width), so that construction never fails and roughly the top
        // half of the masked range (everything in `[n, 2^n_bits)`) silently
        // folded onto its residue `r - n` instead of being redrawn — measured
        // 28.90% of draws (paillier F1, wave-3 audit). `n < n_sq` always (for
        // n > 1), so an `n_len`-byte value `< n` is always representable mod
        // `n_sq` too; the construction below cannot fail for a value that
        // passed the `< n` check.
        if (std.mem.order(u8, buf[0..n_len], n_be[0..n_len]) != .lt) continue; // >= n: redraw
        // Constructed against n_sq (not n) per the Fe construction contract
        // — encrypt() uses this value as the base of r^n mod n^2.
        const r = Fe.fromBytes(pk.n_sq, buf[0..n_len], .big) catch continue;
        if (r.isZero()) continue;
        return r;
    }
}

pub const DecryptError = std.crypto.ff.NullExponentError || std.crypto.ff.RepresentationError || error{InvalidCiphertext};

/// Paillier decryption: `m = L(c^lambda mod n²) * mu mod n`, where
/// `L(x) = (x-1)/n` (exact integer division: Paillier 1999 Theorem 2
/// guarantees `c^lambda ≡ 1 (mod n)` for a well-formed ciphertext, so `x - 1`
/// is always an exact multiple of `n`).
///
/// Every step runs on montint and is constant-time in `λ`/`µ`/the CRT block
/// and in the plaintext: the modexp(s), the CRT recombination, `L` (a Hensel
/// exact division, `DynModint.divExact`) and the final multiply. The only
/// value-dependent branches are the two rejections, each on a verdict about
/// the ciphertext: `x = 0` (`c` shares a factor with `n`) and `x − 1` not a
/// multiple of `n` (`c` not a ciphertext under this key) — both
/// `error.InvalidCiphertext`, never a silently decrypted garbage value.
///
/// `L` is computed on montint limbs, not with `std.math.big.int`'s
/// variable-time `divFloor`, whose quotient is `m·λ mod n`: its timing would
/// be a function of the plaintext and of `λ` — measured reaching that line (ctgrind
/// `paillier/crt`, `noncrt`; `threshold_ecdsa` F5 and `paillier` F3 traced
/// what it could reveal). Exact division by a known odd divisor needs no
/// long division: `q = (x − 1)·n⁻¹ mod 2^(64·L)` is the quotient whenever
/// the division is exact, and `q·n = x − 1` checks that it was.
///
/// `x = c^λ mod n²` via the single-modulus montint path. Returns `null` iff
/// `λ = 0` (a malformed key — not a real Paillier secret), preserving the old
/// `NullExponent → InvalidCiphertext` behavior. Used when no CRT block is
/// available (`fromBytes` keys). `sk` is passed BY POINTER (not by value):
/// `SecretKey` is a large (~13.9 KB) struct, and a by-value copy here would
/// leave a second full copy of `lambda` on this function's own stack frame
/// after `decrypt` returns — one of the residues `paillier` F2 (wave-3 audit)
/// measured with a poisoned-stack probe.
fn decryptNonCrtX(sk: *const SecretKey, c: *const MontElem) ?MontElem {
    var lam = feToElem(&sk.lambda);
    defer std.crypto.secureZero(u64, &lam); // F2: no limb image of λ left behind
    if (MontParams.isZero(&lam)) return null;
    return sk.n_sq_mont.pow(c, &lam);
}

/// `x = c^λ mod n²` via Paillier-CRT: two half-width constant-time modexps
/// `c^dp mod p²` and `c^dq mod q²`, Garner-recombined into `x` mod `n²`.
/// Byte-identical to `decryptNonCrtX` for a well-formed ciphertext, but ~4×
/// cheaper. Takes only `crt` (not the enclosing `SecretKey`) — the old
/// by-value `sk: SecretKey` parameter left an unused ~13.9 KB copy of the key
/// on the stack for every CRT decrypt (paillier F2, wave-3 audit).
fn decryptCrtX(n_sq: *const MontParams, crt: *const CrtParams, c: *const MontElem) MontElem {
    const ps = &crt.p_sq_mont;
    const qs = &crt.q_sq_mont;
    var dp = MontParams.loadBE(&crt.dp) catch unreachable; // < p², fits
    defer std.crypto.secureZero(u64, &dp);
    var dq = MontParams.loadBE(&crt.dq) catch unreachable;
    defer std.crypto.secureZero(u64, &dq);
    // x_p = c^dp mod p², x_q = c^dq mod q² (c reduced into each domain first).
    var xp = ps.pow(&ps.reduceLimbs(c[0..n_sq.L]), &dp);
    defer std.crypto.secureZero(u64, &xp);
    var xq = qs.pow(&qs.reduceLimbs(c[0..n_sq.L]), &dq);
    defer std.crypto.secureZero(u64, &xq);
    // Garner: u = (x_q − x_p)·(p²)⁻¹ mod q²;  x = x_p + p²·u   (0 ≤ x < n²).
    var u = qs.mul(&qs.sub(&xq, &qs.reduceLimbs(xp[0..ps.L])), &crt.p_sq_inv);
    defer std.crypto.secureZero(u64, &u);
    // x_p < p², u < q² and p² < n² are all already canonical mod n².
    return n_sq.add(&xp, &n_sq.mul(&ps.m, &u));
}

pub fn decrypt(sk_in: *const SecretKey, c: Ciphertext, out: *Fe) DecryptError!void {
    const result = decryptUnburned(sk_in, c, out);
    burn.stack(decrypt_stack_burn);
    return result;
}

noinline fn decryptUnburned(sk_in: *const SecretKey, c: Ciphertext, out: *Fe) DecryptError!void {
    out.* = try decryptByValue(sk_in.*, c);
}

fn decryptByValue(sk_in: SecretKey, c: Ciphertext) DecryptError!Fe {
    // `sk_in` is this function's one unavoidable by-value copy (the public
    // signature stays call-compatible — see the module doc's Fe construction
    // contract note; no consumer needs to change). Shadowed as `var` so it
    // can be zeroed on every exit path: F2 (wave-3 audit) measured 57,379 B
    // of secret-key residue (a full λ limb image, 2× λ big-endian, 2× μ, 2×
    // dp, 2× dq, and 128 B of CRT block) still present on the stack after a
    // `decrypt` + `SecretKey.deinit()` pair — `deinit()` only reaches the
    // CALLER's struct, never a callee's copy of it.
    var sk = sk_in;
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&sk.lambda));
        std.crypto.secureZero(u8, std.mem.asBytes(&sk.mu));
        if (sk.crt) |*crt| std.crypto.secureZero(u8, std.mem.asBytes(crt));
    }

    // c must be a unit mod n² for L to be defined; c = 0 never is. `c` is
    // public, so is this check.
    const c_el = feToElem(&c.c);
    if (MontParams.isZero(&c_el)) return error.InvalidCiphertext;

    // x = c^lambda mod n² — constant-time. CRT path (~4×) when the key carries
    // its factors, else the single-modulus fallback.
    var x = if (sk.crt) |*crt|
        decryptCrtX(&sk.n_sq_mont, crt, &c_el)
    else
        (decryptNonCrtX(&sk, &c_el) orelse return error.InvalidCiphertext);
    defer std.crypto.secureZero(u64, &x);
    if (MontParams.isZero(&x)) return error.InvalidCiphertext; // gcd(c, n) != 1

    // L(x) = (x − 1)/n, exact for a well-formed ciphertext (x ≡ 1 mod n,
    // Paillier 1999 Theorem 2); x < n², so the quotient is < n.
    decrementElem(&x);
    var l: MontElem = undefined;
    defer std.crypto.secureZero(u64, &l);
    if (!sk.n_mont.divExact(x[0..sk.n_sq_mont.L], &l)) return error.InvalidCiphertext;

    // m = L(x) * mu mod n.
    var mu = feToElem(&sk.mu);
    defer std.crypto.secureZero(u64, &mu);
    var m = sk.n_mont.mul(&l, &mu);
    defer std.crypto.secureZero(u64, &m);
    return elemToFe(sk.n, &m);
}

// ── homomorphic ops (the whole point of this module) ─────────────────────
//
// Out of scope: the zero-knowledge proofs GG20/CMP threshold-ECDSA actually
// needs around these operations (proof of correct Paillier encryption,
// range proofs bounding the plaintext/randomness, and the MtA protocol that
// composes addPlaintext+mulPlaintext+addCiphertexts into a secure share
// conversion). This module provides only the core additively-homomorphic
// PKE; MtA and the range proofs live in `threshold_ecdsa`, which depends on
// this module.

pub const HomomorphicError = std.crypto.ff.NullExponentError || std.crypto.ff.RepresentationError;

/// Ciphertext addition: `E(m1 + m2 mod n) = E(m1) * E(m2) mod n²` — the core
/// additively-homomorphic property this module exists for (Paillier 1999
/// §3.1). One modular multiplication, no exponentiation (unlike
/// `addPlaintext`/`mulPlaintext` below), on montint: a ciphertext operand
/// can be an intermediate its owner never publishes — `threshold_ecdsa`'s MtA
/// combines `c_A^b` with `Enc(β')` here — and `std.crypto.ff`'s `mul`
/// branches on the Montgomery extra-reduction bit (ctgrind,
/// `threshold_ecdsa` rows). Cannot fail, and so cannot report a `Ciphertext`
/// whose `c` was left in Montgomery form (this module never makes one): the sum
/// is then wrong.
pub fn addCiphertexts(pk: PublicKey, c1: Ciphertext, c2: Ciphertext) Ciphertext {
    var r = pk.n_sq_mont.mul(&feToElem(&c1.c), &feToElem(&c2.c));
    defer std.crypto.secureZero(u64, &r);
    return .{ .c = elemToFe(pk.n_sq, &r) };
}

/// Re-randomise a ciphertext: `c' = c * r^n mod n²` with a fresh `r`
/// uniform in `[1, pk.n)` (the same sampling as `encryptRandom`). `c'`
/// decrypts to the same plaintext as `c` (`r^n` is an `n`-th power, so it is
/// `E(0)` and drops out under `L`) but is unlinkable to it without the key:
/// use it before re-sending a ciphertext or after homomorphic operations whose
/// operand randomness the other party knows. This is `phe`'s `obfuscate` and
/// `rust-paillier`'s `Rerandomize`, and equals
/// `addCiphertexts(pk, c, encrypt(pk, 0, r))` for the same `r`.
///
/// Constant-time policy as `encrypt`: the blinding `r` is secret and goes
/// through montint's constant-time multiply as the base of `powPublic` (the
/// exponent `n` is public); `c` is treated like `addCiphertexts`' operands
/// (possibly an unpublished intermediate), so no branch depends on it.
/// `r` and every intermediate are wiped and the dead stack burnt. `c` must be
/// a canonical ciphertext for `pk` (as `Ciphertext.fromBytes` yields); like
/// `addCiphertexts`, nothing is checked and it cannot fail. `random` as in
/// `encryptRandom`.
pub fn rerandomize(pk: PublicKey, c: Ciphertext, random: std.Random) Ciphertext {
    const result = rerandomizeUnburned(pk, c, random);
    burn.stack(rerandomize_stack_burn);
    return result;
}

noinline fn rerandomizeUnburned(pk: PublicKey, c: Ciphertext, random: std.Random) Ciphertext {
    return rerandomizeByValue(pk, c, random);
}

fn rerandomizeByValue(pk: PublicKey, c: Ciphertext, random: std.Random) Ciphertext {
    var r = sampleNonzeroLtN(pk, random);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&r));
    var n_be: [modulus_bytes]u8 = undefined;
    const n_len = byteLen(pk.n.bits());
    pk.n.toBytes(n_be[0..n_len], .big) catch unreachable; // exact-size buffer
    var r_el = feToElem(&r);
    defer std.crypto.secureZero(u64, &r_el);
    var rn = pk.n_sq_mont.powPublic(&r_el, n_be[0..n_len]);
    defer std.crypto.secureZero(u64, &rn);
    var c_el = feToElem(&c.c);
    defer std.crypto.secureZero(u64, &c_el);
    var out = pk.n_sq_mont.mul(&c_el, &rn);
    defer std.crypto.secureZero(u64, &out);
    return .{ .c = elemToFe(pk.n_sq, &out) };
}

/// Plaintext addition: `E(m1 + m2 mod n) = E(m1) * g^m2 mod n²`. `m` must be
/// canonical mod `pk.n_sq` (Fe construction contract, see module doc
/// comment). The `g^m` term goes through `gPow` (binomial shortcut for the
/// standard `g = n+1`, `m = 0` handled — see there).
pub fn addPlaintext(pk: PublicKey, c: Ciphertext, m: *const Fe) HomomorphicError!Ciphertext {
    const result = addPlaintextUnburned(pk, c, m);
    burn.stack(add_plaintext_stack_burn);
    return result;
}

noinline fn addPlaintextUnburned(pk: PublicKey, c: Ciphertext, m: *const Fe) HomomorphicError!Ciphertext {
    return addPlaintextByValue(pk, c, m.*);
}

fn addPlaintextByValue(pk: PublicKey, c: Ciphertext, m: Fe) HomomorphicError!Ciphertext {
    if (c.c.montgomery or m.montgomery) return error.UnexpectedRepresentation;
    var gm = gPowElem(&pk, &m);
    defer std.crypto.secureZero(u64, &gm);
    return .{ .c = elemToFe(pk.n_sq, &pk.n_sq_mont.mul(&feToElem(&c.c), &gm)) };
}

/// Plaintext (scalar) multiplication: `E(k*m mod n) = E(m)^k mod n²`. `k`
/// must be canonical mod `pk.n_sq` (Fe construction contract). `k = 0`
/// returns the deterministic, unblinded encryption of 0 (`c^0 = 1`, and
/// `L(1^lambda) = 0` decrypts to 0) — exactly what `phe`'s `raw_mul` (python
/// `pow(c, 0, n²) = 1`) produces. montint's ladder gives `c^0 = 1` itself,
/// so there is no special case: earlier one was kept, and its
/// `k.isZero()` was a branch on the (possibly secret) scalar.
///
/// Routed through montint (same `pk.n_sq_mont` params `encrypt`'s public
/// `r^n` term precomputes), matching this module's other modexp hot paths —
/// `ff.Modulus.pow` always serialized/walked the exponent at the fixed
/// `max_bits` width regardless of `k`'s actual magnitude, measured
/// independent of scalar width and ~16.5× slower than `decrypt` (paillier
/// F5, wave-3 audit; numbers in CHANGELOG.md). `k` may be a secret scalar
/// (e.g. in a future MtA context), so this keeps `decrypt`'s posture:
/// constant-time in the exponent VALUE (`DynModint.pow`'s full-width
/// ladder, no early exit on leading zero bits) — not the variable-time-in-
/// k's-actual-bit-width trim the audit flagged as a separate, undecided
/// optimization.
pub fn mulPlaintext(pk: PublicKey, c: Ciphertext, k: *const Fe) HomomorphicError!Ciphertext {
    const result = mulPlaintextUnburned(pk, c, k);
    burn.stack(mul_plaintext_stack_burn);
    return result;
}

noinline fn mulPlaintextUnburned(pk: PublicKey, c: Ciphertext, k: *const Fe) HomomorphicError!Ciphertext {
    return mulPlaintextByValue(pk, c, k.*);
}

fn mulPlaintextByValue(pk: PublicKey, c: Ciphertext, k: Fe) HomomorphicError!Ciphertext {
    if (c.c.montgomery or k.montgomery) return error.UnexpectedRepresentation;
    var k_el = feToElem(&k);
    defer std.crypto.secureZero(u64, &k_el);
    return .{ .c = elemToFe(pk.n_sq, &pk.n_sq_mont.pow(&feToElem(&c.c), &k_el)) };
}

// ── signed plaintexts (`phe`'s convention) ───────────────────────────────
//
// Plaintexts live in `Z_n`; a negative `-x` is carried as `n - x`. The decode
// range follows python-paillier (`phe`) 1.5.1: with `max = n / 3 - 1` (integer
// division), a residue `x <= max` is the non-negative `x`, `x >= n - max` is
// the negative `x - n`, and anything between is refused as an overflow (a sum
// or product that left the safe range, a wrong key, or a corrupted
// ciphertext). The same `max` bounds what `fromSigned` accepts, as `phe`'s
// `encode` does. Everything here handles values a caller is about to read or
// has just decrypted: it is variable-time in the value, unlike `decrypt`. The
// frames of `fromSigned` / `toSigned` (and `pack` / `unpack`) are burned, and
// the plaintext goes through `out` only (untouched on an error): returned by
// value it would leave a copy in the caller's frame that nobody can wipe.

/// A plaintext read as a signed integer: `-magnitude` when `negative`.
/// `magnitude` is canonical mod `pk.n_sq` (the Fe construction contract), so it
/// can be fed straight back to `encrypt`, `addPlaintext` or `mulPlaintext`.
pub const Signed = struct {
    negative: bool,
    magnitude: Fe,
};

/// `phe`'s overflow: the value lies outside `[-max, max]` (see `maxSigned`),
/// or (decoding) is not below `n`, or is an `Fe` left in Montgomery form (no
/// plain integer to read).
pub const SignedError = error{Overflow};

fn bigFromFe(gpa: std.mem.Allocator, fe: *const Fe) !BigInt {
    var buf: [modulus_sq_bytes]u8 = undefined;
    try fe.toBytes(&buf, .big); // fails for an Fe the caller left in Montgomery form only
    return bigFromBytes(gpa, &buf);
}

fn bigFromModulus(gpa: std.mem.Allocator, m: Modulus) !BigInt {
    var buf: [modulus_sq_bytes]u8 = undefined;
    m.toBytes(&buf, .big) catch unreachable;
    return bigFromBytes(gpa, &buf);
}

/// `b` (non-negative, below `pk.n_sq`) as an `Fe` canonical mod `pk.n_sq`.
fn feFromBig(pk: PublicKey, b: *const BigInt) Fe {
    var buf: [modulus_sq_bytes]u8 = undefined;
    b.toConst().writeTwosComplement(&buf, .big);
    return Fe.fromBytes(pk.n_sq, &buf, .big) catch unreachable;
}

/// `n / 3 - 1` (integer division) as a big integer: `phe`'s `max_int`.
fn maxSignedBig(gpa: std.mem.Allocator, n: *const BigInt) !BigInt {
    var three = try newBig(gpa);
    try three.set(3);
    var one = try newBig(gpa);
    try one.set(1);
    var q = try newBig(gpa);
    var r = try newBig(gpa);
    try q.divFloor(&r, n, &three);
    var out = try newBig(gpa);
    try out.sub(&q, &one);
    return out;
}

/// Largest magnitude `fromSigned` accepts and `toSigned` decodes: `n / 3 - 1`
/// (integer division), `phe`'s `max_int`.
pub fn maxSigned(pk: PublicKey) Fe {
    var scratch: [scratch_bytes]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&scratch);
    const gpa = fba.allocator();
    var n = bigFromModulus(gpa, pk.n) catch unreachable;
    const max = maxSignedBig(gpa, &n) catch unreachable;
    return feFromBig(pk, &max);
}

/// Carry `-magnitude` (when `negative`) or `magnitude` as a plaintext residue:
/// `n - magnitude`, or the magnitude itself (zero stays zero). The result is
/// canonical mod `pk.n_sq`. `error.Overflow` when `magnitude > maxSigned(pk)`.
/// `out` may be `magnitude` itself.
pub fn fromSigned(pk: PublicKey, negative: bool, magnitude: *const Fe, out: *Fe) SignedError!void {
    const result = fromSignedUnburned(pk, negative, magnitude, out);
    burn.stack(signed_stack_burn);
    return result;
}

noinline fn fromSignedUnburned(pk: PublicKey, negative: bool, magnitude: *const Fe, out: *Fe) SignedError!void {
    var scratch: [scratch_bytes]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&scratch);
    const gpa = fba.allocator();
    var n = bigFromModulus(gpa, pk.n) catch unreachable;
    const max = maxSignedBig(gpa, &n) catch unreachable;
    var x = bigFromFe(gpa, magnitude) catch return error.Overflow;
    if (x.order(max) == .gt) return error.Overflow;
    if (!negative or x.eqlZero()) {
        out.* = feFromBig(pk, &x);
        return;
    }
    var neg = newBig(gpa) catch unreachable;
    neg.sub(&n, &x) catch unreachable;
    out.* = feFromBig(pk, &neg);
}

/// Read a decrypted plaintext `m` as a signed integer, `phe`'s way (see the
/// section comment): `m <= n/3 - 1` is `+m`, `m >= n - (n/3 - 1)` is `-(n - m)`,
/// `error.Overflow` for the gap in between and for `m >= n`.
pub fn toSigned(pk: PublicKey, m: *const Fe, out: *Signed) SignedError!void {
    const result = toSignedUnburned(pk, m, out);
    burn.stack(signed_stack_burn);
    return result;
}

noinline fn toSignedUnburned(pk: PublicKey, m: *const Fe, out: *Signed) SignedError!void {
    var scratch: [scratch_bytes]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&scratch);
    const gpa = fba.allocator();
    var n = bigFromModulus(gpa, pk.n) catch unreachable;
    const max = maxSignedBig(gpa, &n) catch unreachable;
    var x = bigFromFe(gpa, m) catch return error.Overflow;
    if (x.order(n) != .lt) return error.Overflow;
    if (x.order(max) != .gt) {
        out.* = .{ .negative = false, .magnitude = feFromBig(pk, &x) };
        return;
    }
    var low = newBig(gpa) catch unreachable; // n - max, the smallest negative encoding
    low.sub(&n, &max) catch unreachable;
    if (x.order(low) == .lt) return error.Overflow;
    var mag = newBig(gpa) catch unreachable;
    mag.sub(&n, &x) catch unreachable;
    out.* = .{ .negative = true, .magnitude = feFromBig(pk, &mag) };
}

/// Ciphertext negation: `E(-m mod n) = E(m)^(n-1) mod n²`, the scalar rule
/// with `k = n - 1`; `phe`'s `-c` is the same call (`c * -1`, with `-1` carried
/// as `n - 1`). It is a fresh-looking valid encryption of `-m`, not the modular
/// inverse of `c` (that would need an inversion, which this module has none
/// of); like every `mulPlaintext` result it keeps `c`'s randomness raised to
/// the power, so it is no more or less blinded than `c` was. Cost and
/// constant-time posture of `mulPlaintext` (the exponent is public).
pub fn negate(pk: PublicKey, c: Ciphertext) HomomorphicError!Ciphertext {
    var scratch: [scratch_bytes]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&scratch);
    const gpa = fba.allocator();
    var n = bigFromModulus(gpa, pk.n) catch unreachable;
    var k = newBig(gpa) catch unreachable;
    k.addScalar(&n, -1) catch unreachable;
    const k_fe = feFromBig(pk, &k);
    return mulPlaintext(pk, c, &k_fe);
}

// ── packed encoding (several small values in one plaintext) ──────────────

pub const PackError = error{
    /// `component_bits` is outside `1..64`.
    InvalidComponentBits,
    /// `values.len · component_bits` does not fit below `n` (at most
    /// `bitLen(n) − 1` bits are used, so the packed value is always `< n`).
    TooManyComponents,
    /// A value does not fit in `component_bits` bits.
    ValueTooLarge,
    /// `unpack` only: the plaintext is not below `n` (a value built against
    /// `n_sq`, or for another key), so it is no packed plaintext of this key.
    PlaintextTooLarge,
};

/// How many `component_bits`-bit components one plaintext of `pk` holds.
pub fn packCapacity(pk: PublicKey, component_bits: u8) usize {
    if (component_bits == 0) return 0;
    return (pk.n.bits() - 1) / component_bits;
}

/// Pack `values` into one plaintext `out`, value `i` in bits
/// `[i·component_bits, (i+1)·component_bits)` (rust-paillier's packed
/// encoding). Homomorphic addition of packed ciphertexts then adds
/// component-wise, and `mulPlaintext` by a small scalar scales every component,
/// as long as no component overflows its `component_bits`: leave headroom
/// (e.g. 32-bit values in 40-bit components allow 2^8 additions). The bits are
/// set without a branch on any value.
pub fn pack(pk: PublicKey, values: []const u64, component_bits: u8, out: *Fe) PackError!void {
    const result = packUnburned(pk, values, component_bits, out);
    burn.stack(pack_stack_burn);
    return result;
}

noinline fn packUnburned(pk: PublicKey, values: []const u64, component_bits: u8, out: *Fe) PackError!void {
    if (component_bits == 0 or component_bits > 64) return error.InvalidComponentBits;
    if (values.len > packCapacity(pk, component_bits)) return error.TooManyComponents;
    var buf: [modulus_bytes]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &buf);
    for (values, 0..) |v, i| {
        if (component_bits < 64 and v >> @intCast(component_bits) != 0) return error.ValueTooLarge;
        for (0..component_bits) |b| {
            const pos = i * component_bits + b;
            const bit: u8 = @truncate(v >> @intCast(b) & 1);
            buf[buf.len - 1 - pos / 8] |= bit << @intCast(pos % 8);
        }
    }
    // < 2^(bitLen(n)−1) ≤ n: always canonical.
    out.* = Fe.fromBytes(pk.n, &buf, .big) catch unreachable;
}

/// The inverse of `pack`: component `i` of `m` into `out[i]`, for
/// `out.len` components (`≤ packCapacity`, else `error.TooManyComponents`).
/// `m` must be below `n`, as `decrypt` and `pack` return it, else
/// `error.PlaintextTooLarge`.
pub fn unpack(pk: PublicKey, m: *const Fe, component_bits: u8, out: []u64) PackError!void {
    const result = unpackUnburned(pk, m, component_bits, out);
    burn.stack(unpack_stack_burn);
    return result;
}

noinline fn unpackUnburned(pk: PublicKey, m: *const Fe, component_bits: u8, out: []u64) PackError!void {
    if (component_bits == 0 or component_bits > 64) return error.InvalidComponentBits;
    if (out.len > packCapacity(pk, component_bits)) return error.TooManyComponents;
    var buf: [modulus_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    if (!belowN(pk.n, m)) return error.PlaintextTooLarge;
    var m_el = feToElem(m);
    defer std.crypto.secureZero(u64, &m_el);
    montint.prime.limbsToBe(&m_el, &buf); // m < n < 2^modulus_bits
    for (out, 0..) |*o, i| {
        var v: u64 = 0;
        for (0..component_bits) |b| {
            const pos = i * component_bits + b;
            const bit: u64 = (buf[buf.len - 1 - pos / 8] >> @intCast(pos % 8)) & 1;
            v |= bit << @intCast(b);
        }
        o.* = v;
    }
}

/// Ciphertext subtraction: `E(m1 - m2 mod n)`, computed as
/// `addCiphertexts(c1, negate(c2))` — `phe`'s `a - b` (`a + (b * -1)`).
pub fn subCiphertexts(pk: PublicKey, c1: Ciphertext, c2: Ciphertext) HomomorphicError!Ciphertext {
    return addCiphertexts(pk, c1, try negate(pk, c2));
}

// ── tests ────────────────────────────────────────────────────────────────
//
// Paillier has no official RFC/standard KAT vectors. Two groups below:
//
//   1. Mechanical serialization tests (PublicKey/SecretKey/Ciphertext
//      fromBytes/toBytes, n_sq/standard-g derivation).
//   2. Round-trip + homomorphic-property + cross-check tests exercising
//      `fromPrimes`/`generate`/`encrypt`/`decrypt`/the homomorphic ops —
//      the concrete (m, r) -> c values are cross-checked against phe
//      (python-paillier) 1.5.0 (see NOTICE); the property tests are
//      self-checking and need no external oracle.

const testing = std.testing;

// Toy fixed key used by every test below: p=11, q=17 (NOT secure — chosen
// only because it's small enough to hand-verify and hex-dump). n = 187,
// n² = 34969, lambda = lcm(10,16) = 80, g = n+1 = 188,
// mu = L(g^lambda mod n²)^-1 mod n = 180. All five derived values, plus
// every ciphertext below, were independently verified against phe
// (python-paillier) 1.5.0's `PaillierPublicKey`/`PaillierPrivateKey`
// (`raw_encrypt`/`raw_decrypt` with an explicit `r_value`, same `g = n+1`
// standard variant) — see NOTICE for the recomputation this was checked
// against. The public byte loaders refuse it (`min_modulus_bits`), so the
// tests load it through `fromBytesImpl(…, .unchecked)`.
const kat_p = [_]u8{11};
const kat_q = [_]u8{17};
const kat_n = [_]u8{187};
const kat_lambda = [_]u8{80};
const kat_g = [_]u8{188};
const kat_mu = [_]u8{180};

/// Test-only convenience for expressions that need the plaintext inline.
fn decryptTest(sk: *const SecretKey, c: Ciphertext) DecryptError!Fe {
    var m: Fe = undefined;
    try decrypt(sk, c, &m);
    return m;
}

/// The same for `pack`, `fromSigned` and `toSigned`.
fn packTest(pk: PublicKey, values: []const u64, component_bits: u8) PackError!Fe {
    var m: Fe = undefined;
    try pack(pk, values, component_bits, &m);
    return m;
}

fn fromSignedTest(pk: PublicKey, negative: bool, magnitude: *const Fe) SignedError!Fe {
    var m: Fe = undefined;
    try fromSigned(pk, negative, magnitude, &m);
    return m;
}

fn toSignedTest(pk: PublicKey, m: *const Fe) SignedError!Signed {
    var s: Signed = undefined;
    try toSigned(pk, m, &s);
    return s;
}

test "SecretKey.fromBytes refuses mu = 0" {
    try testing.expectError(error.InvalidPrivateKey, SecretKey.fromBytesImpl(&kat_n, &kat_lambda, &.{0}, .unchecked));
    try testing.expectError(error.InvalidPrivateKey, SecretKey.fromBytesImpl(&kat_n, &kat_lambda, &.{}, .unchecked));
    _ = try SecretKey.fromBytesImpl(&kat_n, &kat_lambda, &kat_mu, .unchecked);
}

test "a value left in Montgomery form is refused, not computed with" {
    const pk = try PublicKey.fromBytesImpl(&kat_n, null, .unchecked);
    const five = try Fe.fromPrimitive(u32, pk.n_sq, 5);
    var mont = five;
    try pk.n_sq.toMontgomery(&mont);
    var r = five;
    const c = try encrypt(pk, &five, &r);
    r = five;
    try testing.expectError(error.UnexpectedRepresentation, encrypt(pk, &mont, &r));
    r = mont;
    try testing.expectError(error.UnexpectedRepresentation, encrypt(pk, &five, &r));
    const bad: Ciphertext = .{ .c = mont };
    try testing.expectError(error.UnexpectedRepresentation, addPlaintext(pk, c, &mont));
    try testing.expectError(error.UnexpectedRepresentation, addPlaintext(pk, bad, &five));
    try testing.expectError(error.UnexpectedRepresentation, mulPlaintext(pk, c, &mont));
    try testing.expectError(error.UnexpectedRepresentation, mulPlaintext(pk, bad, &five));
}

test "pack, fromSigned and toSigned leave out alone on an error" {
    const pk = try PublicKey.fromBytesImpl(&kat_n, null, .unchecked);
    const five = try Fe.fromPrimitive(u32, pk.n_sq, 5);
    const gap = try Fe.fromPrimitive(u32, pk.n_sq, 93); // 61 < 93 < 126
    var out = five;
    try testing.expectError(error.ValueTooLarge, pack(pk, &.{16}, 4, &out));
    try testing.expectError(error.Overflow, fromSigned(pk, true, &gap, &out));
    try testing.expect(out.eql(five));
    var s: Signed = .{ .negative = true, .magnitude = five };
    try testing.expectError(error.Overflow, toSigned(pk, &gap, &s));
    try testing.expect(s.negative and s.magnitude.eql(five));
    // In place is allowed.
    try fromSigned(pk, true, &out, &out);
    try testing.expectEqual(@as(u32, 182), try out.toPrimitive(u32));
}

test "PublicKey.fromBytes derives n_sq and the standard generator g=n+1" {
    const pk = try PublicKey.fromBytesImpl(&kat_n, null, .unchecked);
    try testing.expectEqual(@as(u32, 187), try pk.n.v.toPrimitive(u32));
    try testing.expectEqual(@as(u32, 34969), try pk.n_sq.v.toPrimitive(u32));
    try testing.expectEqual(@as(u32, 188), try pk.g.toPrimitive(u32));

    var n_out: [1]u8 = undefined;
    try pk.nToBytes(&n_out);
    try testing.expectEqualSlices(u8, &kat_n, &n_out);

    var g_out: [1]u8 = undefined;
    try pk.gToBytes(&g_out);
    try testing.expectEqualSlices(u8, &kat_g, &g_out);
}

test "PublicKey.fromBytes accepts an explicit g" {
    // g need not be n+1 in general (a caller-supplied generator is
    // permitted by the API even though this module only ever *derives*
    // the standard variant); use g=2 here just to exercise the branch.
    const pk = try PublicKey.fromBytesImpl(&kat_n, &[_]u8{2}, .unchecked);
    try testing.expectEqual(@as(u32, 2), try pk.g.toPrimitive(u32));
}

test "gPow under a non-standard g is g^m mod n² (montint path), m = 0 included" {
    // n = 187, n² = 34969, g = 2: plain integer arithmetic is the oracle.
    const pk = try PublicKey.fromBytesImpl(&kat_n, &[_]u8{2}, .unchecked);
    const ms = [_]u32{ 0, 1, 2, 17, 186 };
    for (ms) |m| {
        var want: u64 = 1;
        for (0..m) |_| want = want * 2 % 34969;
        const got = try gPow(pk, try Fe.fromPrimitive(u32, pk.n_sq, m));
        try testing.expectEqual(want, try got.toPrimitive(u64));
    }
}

test "SecretKey.fromBytes round-trips n/lambda/mu" {
    const sk = try SecretKey.fromBytesImpl(&kat_n, &kat_lambda, &kat_mu, .unchecked);
    try testing.expectEqual(@as(u32, 187), try sk.n.v.toPrimitive(u32));
    try testing.expectEqual(@as(u32, 34969), try sk.n_sq.v.toPrimitive(u32));
    try testing.expectEqual(@as(u32, 80), try sk.lambda.toPrimitive(u32));
    try testing.expectEqual(@as(u32, 180), try sk.mu.toPrimitive(u32));

    var lambda_out: [1]u8 = undefined;
    try sk.lambdaToBytes(&lambda_out);
    try testing.expectEqualSlices(u8, &kat_lambda, &lambda_out);

    var mu_out: [1]u8 = undefined;
    try sk.muToBytes(&mu_out);
    try testing.expectEqualSlices(u8, &kat_mu, &mu_out);
}

test "SecretKey.deinit zeroes lambda/mu (no-crt key, e.g. loaded via fromBytes)" {
    var sk = try SecretKey.fromBytesImpl(&kat_n, &kat_lambda, &kat_mu, .unchecked);
    try testing.expect(sk.crt == null);
    try testing.expect(!std.mem.allEqual(u8, std.mem.asBytes(&sk.lambda), 0)); // present before wipe
    try testing.expect(!std.mem.allEqual(u8, std.mem.asBytes(&sk.mu), 0));

    sk.deinit();

    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&sk.lambda), 0)); // wiped after
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&sk.mu), 0));
    // Public fields untouched by deinit — still usable to build a PublicKey view.
    try testing.expectEqual(@as(u32, 187), try sk.n.v.toPrimitive(u32));
}

test "SecretKey.deinit zeroes lambda/mu/crt (fromPrimes key, factorization-bearing block present)" {
    var kp: KeyPair = undefined;
    try fromPrimes(&.{61}, &.{53}, &kp);
    try testing.expect(kp.secret.crt != null);
    try testing.expect(!std.mem.allEqual(u8, std.mem.asBytes(&kp.secret.lambda), 0));
    try testing.expect(!std.mem.allEqual(u8, std.mem.asBytes(&kp.secret.mu), 0));
    try testing.expect(!std.mem.allEqual(u8, std.mem.asBytes(&kp.secret.crt.?), 0));

    kp.secret.deinit();

    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&kp.secret.lambda), 0));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&kp.secret.mu), 0));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&kp.secret.crt.?), 0));
    // Public fields (n/n_sq, and the PublicKey half) untouched.
    try testing.expectEqual(@as(u32, 61 * 53), try kp.secret.n.v.toPrimitive(u32));
    try testing.expectEqual(@as(u32, 61 * 53), try kp.public.n.v.toPrimitive(u32));
}

test "Ciphertext bytes round-trip" {
    const pk = try PublicKey.fromBytesImpl(&kat_n, null, .unchecked);
    // c=28686 = E(0, r=3) under this key (see the round-trip test below
    // for the full vector table + phe cross-check).
    const c_bytes = [_]u8{ 0x70, 0x0e }; // 28686
    const c = try Ciphertext.fromBytes(pk, &c_bytes);
    try testing.expectEqual(@as(u32, 28686), try c.c.toPrimitive(u32));

    var out: [2]u8 = undefined;
    try c.toBytes(&out);
    try testing.expectEqualSlices(u8, &c_bytes, &out);
}

test "n_sq derivation matches a from-scratch big.int square (sanity, no phe needed)" {
    // Cross-check squareModulus/PublicKey.fromBytes's mechanical n^2
    // derivation against a second, independently-written computation.
    var n: u64 = 187;
    var acc: u64 = 1;
    var i: u64 = 0;
    while (i < 2) : (i += 1) acc *= n;
    _ = &n;
    try testing.expectEqual(@as(u64, 34969), acc);
    const pk = try PublicKey.fromBytesImpl(&kat_n, null, .unchecked);
    try testing.expectEqual(acc, try pk.n_sq.v.toPrimitive(u64));
}

test "fromBytes refuses an n below min_modulus_bits; the floor-free parser is the control (F8)" {
    // 2^511 + 1: 512 bits, the narrowest n accepted.
    var at_floor = @as([64]u8, @splat(0));
    at_floor[0] = 0x80;
    at_floor[63] = 0x01;
    // 2^511 - 1: 511 bits.
    var below_floor = @as([64]u8, @splat(0xff));
    below_floor[0] = 0x7f;
    // The same 511-bit n behind leading zero octets: the floor counts bits, not bytes.
    var below_padded = @as([72]u8, @splat(0));
    @memcpy(below_padded[8..], &below_floor);
    const one = [_]u8{1};

    try testing.expectEqual(@as(usize, 512), (try PublicKey.fromBytes(&at_floor, null)).n.bits());
    var sk_floor: SecretKey = undefined;
    try SecretKey.fromBytes(&at_floor, &one, &one, &sk_floor);
    try testing.expectEqual(@as(usize, 512), sk_floor.n.bits());

    // Below the floor, then the toy KAT modulus, a prime n and a 4-bit n.
    for ([_][]const u8{ &below_floor, &below_padded, &kat_n, &[_]u8{3}, &[_]u8{15} }) |n| {
        try testing.expectError(error.InvalidPublicKey, PublicKey.fromBytes(n, null));
        try testing.expectError(error.InvalidPublicKey, PublicKey.fromBytes(n, &[_]u8{2}));
        try testing.expectError(error.InvalidPrivateKey, SecretKey.fromBytes(n, &one, &one, &sk_floor));
        // The same bytes parse without the floor, so the floor is what refused them.
        _ = try PublicKey.fromBytesImpl(n, null, .unchecked);
        _ = try SecretKey.fromBytesImpl(n, &one, &one, .unchecked);
    }
}

// ── crypto-core tests ─────────────────────────────────────────────────────

test "fromPrimes derives the phe-cross-checked toy key exactly (p=11, q=17)" {
    var kp: KeyPair = undefined;
    try fromPrimes(&kat_p, &kat_q, &kp);
    try testing.expectEqual(@as(u32, 187), try kp.public.n.v.toPrimitive(u32));
    try testing.expectEqual(@as(u32, 34969), try kp.public.n_sq.v.toPrimitive(u32));
    try testing.expectEqual(@as(u32, 188), try kp.public.g.toPrimitive(u32));
    try testing.expectEqual(@as(u32, 187), try kp.secret.n.v.toPrimitive(u32));
    try testing.expectEqual(@as(u32, 34969), try kp.secret.n_sq.v.toPrimitive(u32));
    try testing.expectEqual(@as(u32, 80), try kp.secret.lambda.toPrimitive(u32)); // lcm(10, 16)
    try testing.expectEqual(@as(u32, 180), try kp.secret.mu.toPrimitive(u32)); // 80^-1 mod 187
}

// F7 (wave-3 audit) flagged this test's guards as mutation-invisible: `m9`
// (delete the `p == q` check, line ~730) and `m10` (delete both `p, q >= 3`
// checks, line ~733-734) survive the suite GREEN, same as `m11` did for the
// later L-exactness check (see the census test below). Unlike `m11`, the
// audit did not run a redundancy census for `m9`/`m10` and left them as
// unexamined "real gaps" in its accounting. Ran one directly (
// dojezd): with each guard disabled in turn (`if (false and ...)`),
// exhaustive `p == q` over `v` in `[2, 99]` and exhaustive `p` (or `q`) in
// `{0, 1, 2}` against `q` (or `p`) in `[2, 99]`, both orders — **0 of either
// census got ACCEPTED, identical to the guards-enabled baseline (also 0)**.
// Every case this test pins below is independently caught downstream (the
// L-exactness check / the µ inversion's implicit `gcd` requirement) even
// with its own dedicated guard removed. `m9`/`m10` are therefore REFUTED —
// harmless defense-in-depth, the same class as `m1`/`m2`/`m16`/`m11` — not
// confirmed gaps; no new pin needed since this test already exercises every
// case the census covered.
test "fromPrimes rejects p == q, degenerate factors, and oversized products" {
    var scratch_kp: KeyPair = undefined;
    try testing.expectError(error.InvalidPrimes, fromPrimes(&kat_p, &kat_p, &scratch_kp)); // p == q
    try testing.expectError(error.InvalidPrimes, fromPrimes(&[_]u8{0}, &kat_q, &scratch_kp));
    try testing.expectError(error.InvalidPrimes, fromPrimes(&[_]u8{1}, &kat_q, &scratch_kp));
    try testing.expectError(error.InvalidPrimes, fromPrimes(&[_]u8{2}, &kat_q, &scratch_kp)); // n even
    try testing.expectError(error.InvalidPrimes, fromPrimes(&[_]u8{}, &kat_q, &scratch_kp));

    // Two full-width odd values: product needs 2*modulus_bits > modulus_bits.
    var big1: [modulus_bytes]u8 = undefined;
    @memset(&big1, 0xff);
    var big2 = big1;
    big2[modulus_bytes - 1] = 0xfd; // differ from big1, still odd
    try testing.expectError(error.Overflow, fromPrimes(&big1, &big2, &scratch_kp));
}

test "fromPrimes closeness guard: |p − q| = 2^(nlen/2 − 100) exactly is refused" {
    var scratch_kp: KeyPair = undefined;
    // Two 256-bit primes exactly 2^156 apart (n is 512 bits, so the bound
    // is 2^(256 − 100)); FIPS 186-5 wants |p − q| > 2^156. Found offline
    // (Python, 40-round Miller-Rabin); the mutation run had
    // `< 2^156` survive without this pair.
    var p: [32]u8 = undefined;
    var q: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&p, "efc9a3c047a982350a5df5ac011898c389262496b8913f664dd15c52eefb6ba5");
    _ = try std.fmt.hexToBytes(&q, "efc9a3c047a982350a5df5ac111898c389262496b8913f664dd15c52eefb6ba5");
    try testing.expectError(error.InvalidPrimes, fromPrimes(&p, &q, &scratch_kp));
    // Control: `.generated` skips the guard and derives a key from the same
    // pair, so the refusal above is the closeness check.
    _ = try fromPrimesImpl(&p, &q, .generated);
}

test "fromPrimes CRT exponents are λ mod p(p−1) exactly (factors of unequal size)" {
    // p 64-bit, q 256-bit: λ = lcm(p−1, q−1) exceeds p(p−1), so dp is a
    // real reduction (for same-size factors dp = λ, which hid a skipped
    // reduction from the mutation run of). Expected values from
    // Python's integers.
    var p: [8]u8 = undefined;
    var q: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&p, "ad78dc4bfb9e8ddb");
    _ = try std.fmt.hexToBytes(&q, "ac6f9f32ccf71d1ae7fe9bb833a10b7c9c83c19d6fb3c23f19b78bf9dacfedd7");
    var kp: KeyPair = undefined;
    try fromPrimes(&p, &q, &kp);
    defer kp.secret.deinit();
    var want_dp = @as([modulus_bytes]u8, @splat(0));
    _ = try std.fmt.hexToBytes(want_dp[modulus_bytes - 16 ..], "4776ec7037a754bd972d839646d9666a");
    var want_dq = @as([modulus_bytes]u8, @splat(0));
    _ = try std.fmt.hexToBytes(want_dq[modulus_bytes - 40 ..], "3a6c6ba587a94e074f6ce5849e17300c4f8fd748950d870f4e0a009a4ea367eda0e1a8403b91b31e");
    try testing.expectEqualSlices(u8, &want_dp, &kp.secret.crt.?.dp);
    try testing.expectEqualSlices(u8, &want_dq, &kp.secret.crt.?.dq);
}

// F7 (wave-3 audit) reported `m7` (Miller-Rabin round count 64 -> 1) and
// `m8` (FIPS 186-5 closeness guard bypassed at `generate`'s call site) as
// GREEN mutations, in the same accounting that also named `m9`/`m10`/`m11`
// -- all five later turned out to need the SAME redundancy census m9/m10/
// m11 already got. Unlike those three, **m7 and m8 are CONFIRMED real,
// not refuted**: this module has a THIRD instance of "the guard the audit
// named turns out not to be the one that matters", but this time in the
// opposite direction -- the guard that survives mutation testing here is
// genuinely load-bearing, and nothing downstream backstops it.
//
// `m7`: known base-2 strong pseudoprimes (composite values a single
// Miller-Rabin round with witness a=2 misreports as "probably prime") are
// exactly the class the hypothesis "the structural self-check in
// `fromPrimesImpl` would catch it anyway" (which held for m9/m10/m11's
// RANDOM composites) predicted would be caught too. Measured instead
// (dojezd): `fromPrimes` ACCEPTED 24 of 32 base-2 strong
// pseudoprime/`kat_q` pairs (both orders) as "valid" keys -- the structural
// check has a blind spot for exactly this class of composite, because
// pseudoprimes share deep number-theoretic structure with primes that
// coincidentally satisfies Theorem 2. One accepted case (p=2047=23*89,
// q=17) was checked for functional correctness too: 18 of 20 plaintexts
// round-tripped fine, but 2 (m=4, m=16) failed to decrypt at all -- the
// same "silently wrong for some plaintexts" shape as F10. `isProbablePrime`
// AT THE REAL `mr_rounds` (64) correctly rejected every one of these same
// pseudoprimes (0 of 80 draws across 5 independent seeds each) -- so
// production is safe today, but only because `mr_rounds` stays at 64. The
// test below pins that; reducing it (m7's exact mutation) removes the only
// thing standing between `generate()` and a broken key like the 2047/17
// one, and the audit's own m6 finding (`isProbablePrime` always true, fully
// disabled) already showed the other extreme genuinely gets caught -- by
// `generate()`'s retry loop simply never terminating on typical random
// draws, not by a structural check on the resulting key.
//
// `m8`: `fromPrimesImpl` has no closeness check anywhere (confirmed by
// reading it end to end: only `p == q` and `p, q >= 3` run before the
// structural self-check) -- so the ONLY thing standing between `generate()`
// and a Fermat-factorable key is the `topBitsMatch` call in its search
// loop. Measured: two genuinely prime, DISTINCT 128-bit values found 61
// linear-search steps apart (a magnitude that guarantees their top 100
// bits coincide) were accepted by `fromPrimes` with no complaint -- an
// attacker who obtained such an `n` could recover `p`/`q` in ~61 trial
// values via Fermat's method, instead of the ~2^127 an independent pair
// would need. `topBitsMatch` itself was already exhaustively unit-tested
// above (byte-exact at the 100-bit boundary); this is the missing half --
// confirming there is no OTHER guard anywhere in the module that would
// catch a collision if that one call site were ever bypassed.
test "isProbablePrime rejects known base-2 strong pseudoprimes at the real mr_rounds (F7 m7, confirmed not refuted)" {
    const pseudoprimes_base2 = [_]u32{ 2047, 3277, 4033, 4681, 8321, 15841, 29341, 42799, 49141, 52633, 65281, 74665, 80581, 85489, 88357, 90751 };
    var prng = std.Random.DefaultPrng.init(0xBEEF);
    const random = prng.random();
    for (pseudoprimes_base2) |pp| {
        const pb = std.mem.toBytes(std.mem.nativeToBig(u32, pp));
        const m = Modulus.fromBytes(&pb, .big) catch unreachable;
        var seed: usize = 0;
        while (seed < 5) : (seed += 1) { // several independent draws per value
            try testing.expect(!isProbablePrime(m, random)); // mr_rounds=64 sees through it every time
        }
    }
}

test "fromPrimes refuses a base-2 strong pseudoprime that the derivation's structural self-check alone accepts (F7 m7)" {
    var scratch_kp: KeyPair = undefined;
    const pb = std.mem.toBytes(std.mem.nativeToBig(u32, @as(u32, 2047))); // 23 * 89, composite
    try testing.expectError(error.InvalidPrimes, fromPrimes(&pb, &kat_q, &scratch_kp));
    // Control: without the primality check (generate's internal path) the
    // same factors still derive a key — so the refusal above is that check.
    const kp = try fromPrimesImpl(&pb, &kat_q, .generated);
    try testing.expectEqual(@as(usize, 16), kp.public.n.bits());

    // And the resulting "key" is silently wrong for some plaintexts, same
    // shape as F10's composite-factor finding.
    var prng = std.Random.DefaultPrng.init(0xC0FFEE);
    const random = prng.random();
    var mismatches: usize = 0;
    var m_val: u16 = 0;
    while (m_val < 20) : (m_val += 1) {
        const m_fe = try Fe.fromPrimitive(u16, kp.public.n_sq, m_val);
        const c = try encryptRandom(kp.public, &m_fe, random);
        var got: Fe = undefined;
        decrypt(&kp.secret, c, &got) catch {
            mismatches += 1;
            continue;
        };
        if ((got.toPrimitive(u16) catch 0xffff) != m_val) mismatches += 1;
    }
    try testing.expectEqual(@as(usize, 2), mismatches); // m=4 and m=16, pinned
}

test "fromPrimes refuses two Fermat-factorably-close primes, which the derivation alone accepts (F7 m8)" {
    var scratch_kp: KeyPair = undefined;
    // Two DISTINCT, genuinely prime, adjacent-ish 128-bit values found by
    // linear search from a fixed seed (deterministic: the search AND every
    // isProbablePrime witness draw both come from the same seeded prng).
    const half_bytes = 16; // 128 bits
    var seed_buf: [half_bytes]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0x8899);
    const random = prng.random();
    random.bytes(&seed_buf);
    seed_buf[0] |= 0xc0; // top two bits set, same convention as generatePrime
    seed_buf[half_bytes - 1] |= 1; // odd

    var candidate = seed_buf;
    var p_bytes: [half_bytes]u8 = undefined;
    var q_bytes: [half_bytes]u8 = undefined;
    var gap_steps: u64 = 0;
    var found: u2 = 0;
    var steps: u64 = 0;
    while (found < 2 and steps < 2_000_000) : (steps += 1) {
        const m = Modulus.fromBytes(&candidate, .big) catch unreachable;
        if (isProbablePrime(m, random)) {
            if (found == 0) {
                p_bytes = candidate;
                found = 1;
            } else {
                q_bytes = candidate;
                found = 2;
                break;
            }
        }
        var carry: u16 = 2; // candidate += 2, staying odd
        var i: usize = candidate.len;
        while (i > 0 and carry != 0) {
            i -= 1;
            const sum = @as(u16, candidate[i]) + carry;
            candidate[i] = @truncate(sum);
            carry = sum >> 8;
        }
        if (found == 1) gap_steps += 1;
    }
    try testing.expectEqual(@as(u2, 2), found);
    try testing.expect(gap_steps < 10_000); // a magnitude 2^28 below the 100-bit closeness threshold at this size
    try testing.expect(montint.prime.topBitsMatch(&p_bytes, &q_bytes)); // exactly what generate()'s call site checks before accepting q

    try testing.expectError(error.InvalidPrimes, fromPrimes(&p_bytes, &q_bytes, &scratch_kp));
    // Control: the unchecked derivation still accepts them, so the refusal is
    // the closeness check (both factors are prime — isProbablePrime said so).
    const kp = try fromPrimesImpl(&p_bytes, &q_bytes, .generated);
    try testing.expectEqual(@as(usize, half_bytes * 2 * 8), kp.public.n.bits());
}

/// A `std.Random` that serves the first `prefix_calls` fills from `a`, then
/// the single fill `inject` (which must match that call's length exactly),
/// then everything else from `b`. Serving the prefix call by call keeps the
/// chunking identical to a plain run of `a`, so a dry run that counted the
/// calls is replayed byte for byte.
const SpliceRandom = struct {
    a: std.Random.DefaultPrng,
    b: std.Random.DefaultPrng,
    prefix_calls: usize,
    inject: []const u8,
    calls: usize = 0,

    fn fill(self: *SpliceRandom, buf: []u8) void {
        defer self.calls += 1;
        if (self.calls < self.prefix_calls) return self.a.random().bytes(buf);
        if (self.calls == self.prefix_calls) {
            std.debug.assert(buf.len == self.inject.len);
            return @memcpy(buf, self.inject);
        }
        self.b.random().bytes(buf);
    }

    fn random(self: *SpliceRandom) std.Random {
        return std.Random.init(self, fill);
    }
};

const CountingRandom = struct {
    inner: std.Random.DefaultPrng,
    calls: usize = 0,

    fn fill(self: *CountingRandom, buf: []u8) void {
        self.calls += 1;
        self.inner.random().bytes(buf);
    }

    fn random(self: *CountingRandom) std.Random {
        return std.Random.init(self, fill);
    }
};

test "generate refuses a Fermat-close q offered as its very first candidate (F7 m8 at the call site, paillier F14)" {
    var scratch_kp: KeyPair = undefined;
    // The test above pins `fromPrimes`; this one pins the `topBitsMatch` call
    // inside `generate`, which goes through `fromPrimesImpl(.generated)` and
    // so has no other closeness guard behind it.
    const bits = 512;
    const half_len = comptime byteLen(bits / 2);
    const seed_a = 0xF14A;

    // Dry run: which fills produce `p`?
    var counter: CountingRandom = .{ .inner = .init(seed_a) };
    var p: [half_len]u8 = undefined;
    generatePrime(counter.random(), bits / 2, &p);

    // `q_close`: the next prime above `p`, so its top 100 bits match.
    var q_close = p;
    var search_prng = std.Random.DefaultPrng.init(0xF14C);
    var steps: usize = 0;
    while (true) : (steps += 1) {
        try testing.expect(steps < 100_000);
        var carry: u16 = 2;
        var i: usize = q_close.len;
        while (i > 0 and carry != 0) {
            i -= 1;
            const sum = @as(u16, q_close[i]) + carry;
            q_close[i] = @truncate(sum);
            carry = sum >> 8;
        }
        const m = Modulus.fromBytes(&q_close, .big) catch unreachable;
        if (isProbablePrime(m, search_prng.random())) break;
    }
    try testing.expect(montint.prime.topBitsMatch(&p, &q_close));
    // Control: the checked path refuses this pair on its own.
    try testing.expectError(error.InvalidPrimes, fromPrimes(&p, &q_close, &scratch_kp));

    // Real run: `p` comes out as in the dry run, and the first q candidate
    // `generatePrime` draws is exactly `q_close` (prime, so it is accepted
    // there: top bits set, odd, passes the sieve and Miller-Rabin).
    var splice: SpliceRandom = .{
        .a = .init(seed_a),
        .b = .init(0xF14B),
        .prefix_calls = counter.calls,
        .inject = &q_close,
    };
    var kp: KeyPair = undefined;
    try generate(splice.random(), bits, &kp);
    try testing.expect(splice.calls > counter.calls + 1); // the splice was reached and passed

    // Recover q = n / p. `p` divides n: `generate` kept the first prime.
    var n_bytes: [modulus_bytes]u8 = undefined;
    try kp.public.nToBytes(n_bytes[0..kp.public.nByteLen()]);
    var arena_buf: [scratch_bytes]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&arena_buf);
    const gpa = fba.allocator();
    const bn = try bigFromBytes(gpa, n_bytes[0..kp.public.nByteLen()]);
    const bp = try bigFromBytes(gpa, &p);
    var bq = try newBig(gpa);
    var rem = try newBig(gpa);
    try bq.divFloor(&rem, &bn, &bp);
    try testing.expect(rem.eqlZero());
    var q: [half_len]u8 = undefined;
    bq.toConst().writeTwosComplement(&q, .big);

    // Without the call-site guard, q == q_close and the pair is one the
    // checked path refuses; with it, q is a later draw and the pair passes.
    try testing.expect(!std.mem.eql(u8, &q, &q_close));
    try testing.expect(!montint.prime.topBitsMatch(&p, &q));
    try fromPrimes(&p, &q, &scratch_kp);
}

test "fromPrimes checks every factor: 32 pseudoprime pairings, composites, tiny primes, and a far-apart prime pair (F7)" {
    var scratch_kp: KeyPair = undefined;
    // All 16 base-2 strong pseudoprimes paired with kat_q, both orders — the
    // audit measured 24 of these 32 accepted before the check.
    const pseudoprimes_base2 = [_]u32{ 2047, 3277, 4033, 4681, 8321, 15841, 29341, 42799, 49141, 52633, 65281, 74665, 80581, 85489, 88357, 90751 };
    for (pseudoprimes_base2) |pp| {
        const pb = std.mem.toBytes(std.mem.nativeToBig(u32, pp));
        try testing.expectError(error.InvalidPrimes, fromPrimes(&pb, &kat_q, &scratch_kp));
        try testing.expectError(error.InvalidPrimes, fromPrimes(&kat_q, &pb, &scratch_kp));
    }
    // The audit's `p = 9` (composite), `q = 5`.
    try testing.expectError(error.InvalidPrimes, fromPrimes(&[_]u8{9}, &[_]u8{5}, &scratch_kp));
    // Every value above is <= 32 bits, i.e. the exact trial-division path.
    // Composites above 32 bits reach the keyed Miller-Rabin: the square of a
    // prime past the sieve, and 3825123056546413051 = 149491·747451·34233211,
    // a strong pseudoprime to every prime base 2..23 (fixed small bases pass it).
    const square = std.mem.toBytes(std.mem.nativeToBig(u64, @as(u64, 1000003) * 1000003));
    try testing.expectError(error.InvalidPrimes, fromPrimes(&square, &kat_q, &scratch_kp));
    const spsp_2_to_23 = std.mem.toBytes(std.mem.nativeToBig(u64, @as(u64, 3825123056546413051)));
    try testing.expectError(error.InvalidPrimes, fromPrimes(&spsp_2_to_23, &kat_q, &scratch_kp));
    // p = 3 used to be the one value `isProbablePrime` cannot take (empty
    // witness range); the small-factor path answers it.
    fromPrimes(&[_]u8{3}, &[_]u8{11}, &scratch_kp) catch {};

    // Controls: primes still pass — the toy KAT pair, and two 128-bit primes
    // from independent seeds (far apart, so closeness does not apply).
    try fromPrimes(&kat_p, &kat_q, &scratch_kp);
    var pair: [2][16]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0xFA2A_0001);
    const random = prng.random();
    for (&pair, 0..) |*out, i| {
        while (true) {
            random.bytes(out);
            out[0] = if (i == 0) 0xc0 | (out[0] & 0x1f) else 0xe0 | (out[0] & 0x1f); // different top bits
            out[15] |= 1;
            if (isProbablePrime(Modulus.fromBytes(out, .big) catch unreachable, random)) break;
        }
    }
    try fromPrimes(&pair[0], &pair[1], &scratch_kp);
}

// F7's fifth named mutation, `m14` (delete `n_bytes.len > modulus_bytes`
// from `PublicKey`/`SecretKey.fromBytesImpl`): REFUTED, same class as
// m9/m10/m11. `stripLeadingZeros` runs first, so a stripped `n_bytes.len`
// over `modulus_bytes` (256) always means an actual bit length >= 2049 (a
// 257th byte cannot be all-zero after stripping) -- whose square needs
// >= 4098 bits, over `max_bits` (4096). `squareModulus`'s own `Overflow`
// check (unconditional, computed before any explicit length bound could
// matter) therefore always fires first; measured directly by calling
// `squareModulus` on a 260-byte all-0xff value the same way
// `fromBytesImpl` would reach it with the explicit bound deleted.
test "squareModulus's Overflow independently catches what the explicit length bound catches (F7 m14, refuted)" {
    var oversized: [modulus_bytes + 4]u8 = undefined; // 260 bytes = 2080 bits
    @memset(&oversized, 0xff);
    try testing.expectError(error.Overflow, squareModulus(&oversized));
    try testing.expectError(error.InvalidPublicKey, PublicKey.fromBytes(&oversized, null));
}

test "fromPrimes rejects composite factors that pass every earlier structural check (F7/F10, m11 refuted)" {
    var scratch_kp: KeyPair = undefined;
    // p=15 (=3*5), q=91 (=7*13): both composite, p != q, both >= 3, n=1365
    // is odd and well within modulus_bits — every check *before* the
    // invertibility self-check (root.zig ~line 790, Paillier 1999 Theorem 2's
    // g^lambda ≡ 1 mod n) passes, yet the pair is still rejected.
    //
    // ⚠ Wave-3 audit's F7 named this line's check as "precisely the guard
    // composite rejection relies on" and reported its own mutant ("m11",
    // deleting the check) GREEN against the suite. Re-verified in-tree by
    // actually disabling the check (`if (false and !rem.eqlZero())`) and
    // exhaustively re-running `fromPrimes` over all 64x63 ordered pairs of
    // composites in [4, 99]: the ACCEPT/REJECT partition was byte-identical
    // with the check enabled and disabled. The audit's claim about THIS line
    // is therefore REFUTED, not confirmed — same shape as F7's own m1/m2/m16
    // census (isZero guards found to be harmless defense-in-depth, not real
    // gaps). Something else (most likely the µ inversion's implicit
    // `gcd(L, n) = 1` check a few lines below) is the guard actually doing
    // the rejecting; not traced further here — this test pins the observable
    // behavior (composite factors of this shape get rejected), not which
    // line does it. Not exhaustive: only composites <= 99 were swept.
    try testing.expectError(error.InvalidPrimes, fromPrimes(&[_]u8{15}, &[_]u8{91}, &scratch_kp));
}

test "round-trip: decrypt(encrypt(m, r)) == m, fixed small p,q,r (phe-cross-checked)" {
    // Vectors verified against phe (python-paillier) 1.5.0 for the p=11,
    // q=17 key above -- see NOTICE.
    var kp: KeyPair = undefined;
    try fromPrimes(&kat_p, &kat_q, &kp);
    const pk = kp.public;
    const sk = kp.secret;

    const Vector = struct { m: u32, r: u32, c: u32 };
    const vectors = [_]Vector{
        .{ .m = 0, .r = 3, .c = 28686 },
        .{ .m = 1, .r = 5, .c = 7219 },
        .{ .m = 42, .r = 7, .c = 25922 },
        .{ .m = 186, .r = 13, .c = 4781 }, // m = n-1
    };
    for (vectors) |v| {
        // m/r constructed mod pk.n_sq per the Fe construction contract.
        const m_fe = try Fe.fromPrimitive(u32, pk.n_sq, v.m);
        var r_fe = try Fe.fromPrimitive(u32, pk.n_sq, v.r);
        const c = try encrypt(pk, &m_fe, &r_fe);
        try testing.expectEqual(@as(u32, v.c), try c.c.toPrimitive(u32));
        var m2: Fe = undefined;
        try decrypt(&sk, c, &m2);
        try testing.expectEqual(@as(u32, v.m), try m2.toPrimitive(u32));
    }
}

test "homomorphic properties: add(E(m1),E(m2)), addPlaintext, mulPlaintext" {
    // m1=5,r1=3 -> c1=28873; m2=9,r2=7 -> c2=9466 (phe-cross-checked, see
    // NOTICE). n=187.
    var kp: KeyPair = undefined;
    try fromPrimes(&kat_p, &kat_q, &kp);
    const pk = kp.public;
    const sk = kp.secret;

    const m1 = try Fe.fromPrimitive(u32, pk.n_sq, 5);
    var r1 = try Fe.fromPrimitive(u32, pk.n_sq, 3);
    const c1 = try encrypt(pk, &m1, &r1);
    try testing.expectEqual(@as(u32, 28873), try c1.c.toPrimitive(u32));

    const m2 = try Fe.fromPrimitive(u32, pk.n_sq, 9);
    var r2 = try Fe.fromPrimitive(u32, pk.n_sq, 7);
    const c2 = try encrypt(pk, &m2, &r2);
    try testing.expectEqual(@as(u32, 9466), try c2.c.toPrimitive(u32));

    // decrypt(add(E(m1),E(m2))) == m1+m2 mod n
    const c_add = addCiphertexts(pk, c1, c2);
    try testing.expectEqual(@as(u32, 29083), try c_add.c.toPrimitive(u32));
    try testing.expectEqual(@as(u32, (5 + 9) % 187), try (try decryptTest(&sk, c_add)).toPrimitive(u32));

    // decrypt(mulPlaintext(E(m1),k)) == k*m1 mod n
    const k = try Fe.fromPrimitive(u32, pk.n_sq, 4);
    const c_mul = try mulPlaintext(pk, c1, &k);
    try testing.expectEqual(@as(u32, 24535), try c_mul.c.toPrimitive(u32));
    try testing.expectEqual(@as(u32, (5 * 4) % 187), try (try decryptTest(&sk, c_mul)).toPrimitive(u32));

    // decrypt(addPlaintext(E(m1),m2plain)) == m1+m2plain mod n
    const m2plain = try Fe.fromPrimitive(u32, pk.n_sq, 6);
    const c_addpt = try addPlaintext(pk, c1, &m2plain);
    try testing.expectEqual(@as(u32, 8116), try c_addpt.c.toPrimitive(u32));
    try testing.expectEqual(@as(u32, (5 + 6) % 187), try (try decryptTest(&sk, c_addpt)).toPrimitive(u32));
}

test "homomorphic edge cases: m=0 operands, k=0/k=1 scaling, wrap-around mod n" {
    var kp: KeyPair = undefined;
    try fromPrimes(&kat_p, &kat_q, &kp);
    const pk = kp.public;
    const sk = kp.secret;
    var prng = std.Random.DefaultPrng.init(42);
    const random = prng.random();

    // Wrap-around: m1 + m2 >= n (100 + 150 = 250 ≡ 63 mod 187).
    const m1 = try Fe.fromPrimitive(u32, pk.n_sq, 100);
    const m2 = try Fe.fromPrimitive(u32, pk.n_sq, 150);
    const c1 = try encryptRandom(pk, &m1, random);
    const c2 = try encryptRandom(pk, &m2, random);
    try testing.expectEqual(@as(u32, (100 + 150) % 187), try (try decryptTest(&sk, addCiphertexts(pk, c1, c2))).toPrimitive(u32));

    // E(n-1) + E(1) wraps to exactly 0.
    const m_max = try Fe.fromPrimitive(u32, pk.n_sq, 186);
    const m_one = try Fe.fromPrimitive(u32, pk.n_sq, 1);
    const c_max = try encryptRandom(pk, &m_max, random);
    const c_one = try encryptRandom(pk, &m_one, random);
    try testing.expectEqual(@as(u32, 0), try (try decryptTest(&sk, addCiphertexts(pk, c_max, c_one))).toPrimitive(u32));

    // addPlaintext: m = 0 is the identity; wrap-around matches mod-n sum.
    const zero = try Fe.fromPrimitive(u32, pk.n_sq, 0);
    try testing.expectEqual(@as(u32, 100), try (try decryptTest(&sk, try addPlaintext(pk, c1, &zero))).toPrimitive(u32));
    try testing.expectEqual(@as(u32, (100 + 150) % 187), try (try decryptTest(&sk, try addPlaintext(pk, c1, &m2))).toPrimitive(u32));

    // mulPlaintext: k = 0 is the deterministic unblinded E(0) (c^0 = 1,
    // matching phe's pow(c, 0, n²) = 1) and decrypts to 0.
    const c_k0 = try mulPlaintext(pk, c1, &zero);
    try testing.expectEqual(@as(u32, 1), try c_k0.c.toPrimitive(u32));
    try testing.expectEqual(@as(u32, 0), try (try decryptTest(&sk, c_k0)).toPrimitive(u32));
    // k = 1 is the identity; k = 5 wraps: 100*5 = 500 ≡ 126 mod 187.
    try testing.expectEqual(@as(u32, 100), try (try decryptTest(&sk, try mulPlaintext(pk, c1, &m_one))).toPrimitive(u32));
    const k5 = try Fe.fromPrimitive(u32, pk.n_sq, 5);
    try testing.expectEqual(@as(u32, (100 * 5) % 187), try (try decryptTest(&sk, try mulPlaintext(pk, c1, &k5))).toPrimitive(u32));

    // m = 0 as an *encrypted* value composes homomorphically too.
    const c_zero = try encryptRandom(pk, &zero, random);
    try testing.expectEqual(@as(u32, 0), try (try decryptTest(&sk, c_zero)).toPrimitive(u32));
    try testing.expectEqual(@as(u32, 100), try (try decryptTest(&sk, addCiphertexts(pk, c1, c_zero))).toPrimitive(u32));
}

test "rerandomize: c' = c * r^n mod n² — toy-key KATs, same plaintext, new ciphertext" {
    // n = 187. c = E(5; r = 3) = 28873; expected c' computed independently
    // (Python pow): r = 2 -> 28531, r = 186 -> 6096; r = 1 leaves c unchanged
    // (1^n = 1), which pins the formula rather than "something random".
    const pk = try PublicKey.fromBytesImpl(&kat_n, null, .unchecked);
    const sk = try SecretKey.fromBytesImpl(&kat_n, &kat_lambda, &kat_mu, .unchecked);
    var r_c = try Fe.fromPrimitive(u32, pk.n_sq, 3);
    const c = try encrypt(pk, &(try Fe.fromPrimitive(u32, pk.n_sq, 5)), &r_c);
    try testing.expectEqual(@as(u32, 28873), try c.c.toPrimitive(u32));
    const Case = struct { r: u8, want: u32 };
    for ([_]Case{ .{ .r = 2, .want = 28531 }, .{ .r = 186, .want = 6096 }, .{ .r = 1, .want = 28873 } }) |k| {
        var script: ScriptRandom = .{ .script = &[_]u8{k.r} };
        const c2 = rerandomize(pk, c, script.random());
        try testing.expectEqual(k.want, try c2.c.toPrimitive(u32));
        try testing.expectEqual(@as(u32, 5), try (try decryptTest(&sk, c2)).toPrimitive(u32));
    }
}

test "rerandomize equals addCiphertexts(c, encrypt(0, r)) for every unit r of the toy key" {
    const pk = try PublicKey.fromBytesImpl(&kat_n, null, .unchecked);
    const sk = try SecretKey.fromBytesImpl(&kat_n, &kat_lambda, &kat_mu, .unchecked);
    const zero = try Fe.fromPrimitive(u32, pk.n_sq, 0);
    var r_c = try Fe.fromPrimitive(u32, pk.n_sq, 5);
    const c = try encrypt(pk, &(try Fe.fromPrimitive(u32, pk.n_sq, 77)), &r_c);
    var changed: usize = 0;
    var r: u8 = 1;
    while (r < 187) : (r += 1) {
        if (r % 11 == 0 or r % 17 == 0) continue; // not a unit mod n; a real n has none this small
        var script: ScriptRandom = .{ .script = &[_]u8{r} };
        const got = rerandomize(pk, c, script.random());
        var rr = try Fe.fromPrimitive(u32, pk.n_sq, r);
        const want = addCiphertexts(pk, c, try encrypt(pk, &zero, &rr));
        try testing.expect(got.c.eql(want.c));
        try testing.expectEqual(@as(u32, 77), try (try decryptTest(&sk, got)).toPrimitive(u32));
        if (!got.c.eql(c.c)) changed += 1;
    }
    try testing.expect(changed > 100); // most r move the ciphertext (r^n = 1 only on a small subgroup)
}

test "rerandomize at 512 bits: decrypts unchanged, a fresh ciphertext every time, composes with addCiphertexts" {
    var keygen_prng = std.Random.DefaultPrng.init(0x7e7a);
    var kp: KeyPair = undefined;
    defer kp.secret.deinit();
    try generate(keygen_prng.random(), 512, &kp);
    const pk = kp.public;
    const m1 = try Fe.fromPrimitive(u64, pk.n_sq, 1_000_003);
    const m2 = try Fe.fromPrimitive(u64, pk.n_sq, 999_999);
    var prng = std.Random.DefaultPrng.init(0x0b5c);
    const random = prng.random();
    const c1 = try encryptRandom(pk, &m1, random);
    const c2 = try encryptRandom(pk, &m2, random);

    var seen = std.AutoHashMap([32]u8, void).init(testing.allocator);
    defer seen.deinit();
    var cur = c1;
    var c_buf: [modulus_sq_bytes]u8 = undefined;
    for (0..64) |_| {
        const next = rerandomize(pk, cur, random);
        try testing.expect(!next.c.eql(cur.c));
        try testing.expect(!next.c.eql(c1.c));
        try testing.expectEqual(@as(u64, 1_000_003), try (try decryptTest(&kp.secret, next)).toPrimitive(u64));
        next.c.toBytes(&c_buf, .big) catch unreachable; // canonical, exact-size buffer
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&c_buf, &digest, .{});
        try testing.expect(!(try seen.getOrPut(digest)).found_existing);
        cur = next;
    }
    // Two rerandomisations of the same ciphertext differ from each other.
    try testing.expect(!rerandomize(pk, c1, random).c.eql(rerandomize(pk, c1, random).c));
    // Homomorphic: the sum of re-randomised operands, re-randomised again.
    const sum = rerandomize(pk, addCiphertexts(pk, rerandomize(pk, c1, random), rerandomize(pk, c2, random)), random);
    try testing.expectEqual(@as(u64, 2_000_002), try (try decryptTest(&kp.secret, sum)).toPrimitive(u64));
}

test "encryptRandom is genuinely fresh: repeated calls on the same key/message never collide (F7 m5)" {
    // Wave-3 audit's own probe measured this out-of-tree (4000 encryptions,
    // 0 repeats) but never pinned it as a permanent test; its mutation
    // testing found a mutant that hardcodes `r` to a constant survives the
    // full suite GREEN — despite SPEC.md's own claim that "Paillier's
    // IND-CPA security lives entirely in the fresh uniform r". A hardcoded
    // (or otherwise non-fresh) `r` makes `encryptRandom(pk, m, _)` return the
    // SAME ciphertext on every call for a fixed `m`; this test pins that it
    // does not.
    //
    // ⚠ Deliberately NOT the toy 187-bit key: `r` there is drawn from only
    // ~186 possible values, so more than a couple dozen draws collide by the
    // birthday bound on genuine randomness alone — that would make this test
    // flaky-red for a reason that has nothing to do with F7's mutant. A
    // 512-bit key gives `r` a ~512-bit space, where 128 draws colliding by
    // chance is not a real possibility; a constant-r mutant still fails on
    // draw 2.
    var keygen_prng = std.Random.DefaultPrng.init(0xf7f5);
    var kp: KeyPair = undefined;
    try generate(keygen_prng.random(), 512, &kp);
    const pk = kp.public;
    const m = try Fe.fromPrimitive(u32, pk.n_sq, 42);
    var prng = std.Random.DefaultPrng.init(1234);
    const random = prng.random();

    var seen = std.AutoHashMap([32]u8, void).init(testing.allocator);
    defer seen.deinit();
    var c_buf: [modulus_sq_bytes]u8 = undefined;
    for (0..128) |_| {
        const c = try encryptRandom(pk, &m, random);
        c.c.toBytes(&c_buf, .big) catch unreachable; // canonical mod n_sq, exact-size buffer
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&c_buf, &digest, .{});
        try testing.expect(seen.get(digest) == null); // a repeat means r was not fresh
        try seen.put(digest, {});
    }
    try testing.expectEqual(@as(usize, 128), seen.count());
}

test "signed plaintexts: maxSigned and the toSigned decode range follow phe (toy key, n = 187, max = 187 / 3 - 1 = 61)" {
    var kp: KeyPair = undefined;
    try fromPrimes(&kat_p, &kat_q, &kp);
    const pk = kp.public;
    try testing.expectEqual(@as(u32, 61), try maxSigned(pk).toPrimitive(u32));

    const Case = struct { m: u32, negative: bool, magnitude: u32 };
    const ok = [_]Case{
        .{ .m = 0, .negative = false, .magnitude = 0 },
        .{ .m = 1, .negative = false, .magnitude = 1 },
        .{ .m = 61, .negative = false, .magnitude = 61 }, // max
        .{ .m = 126, .negative = true, .magnitude = 61 }, // n - max
        .{ .m = 186, .negative = true, .magnitude = 1 }, // n - 1
    };
    for (ok) |c| {
        const m = try Fe.fromPrimitive(u32, pk.n_sq, c.m);
        const s = try toSignedTest(pk, &m);
        try testing.expectEqual(c.negative, s.negative);
        try testing.expectEqual(c.magnitude, try s.magnitude.toPrimitive(u32));
    }
    // The gap (max, n - max) is phe's OverflowError; so is anything not below n.
    for ([_]u32{ 62, 100, 125, 187, 188, 5000 }) |v| {
        const m = try Fe.fromPrimitive(u32, pk.n_sq, v);
        try testing.expectError(error.Overflow, toSignedTest(pk, &m));
    }
}

test "signed plaintexts: fromSigned encodes -x as n - x, refuses |x| > max, and round-trips" {
    var kp: KeyPair = undefined;
    try fromPrimes(&kat_p, &kat_q, &kp);
    const pk = kp.public;

    const five = try Fe.fromPrimitive(u32, pk.n_sq, 5);
    try testing.expectEqual(@as(u32, 5), try (try fromSignedTest(pk, false, &five)).toPrimitive(u32));
    try testing.expectEqual(@as(u32, 182), try (try fromSignedTest(pk, true, &five)).toPrimitive(u32));
    const zero = try Fe.fromPrimitive(u32, pk.n_sq, 0);
    try testing.expectEqual(@as(u32, 0), try (try fromSignedTest(pk, true, &zero)).toPrimitive(u32)); // -0 is 0
    const max = try Fe.fromPrimitive(u32, pk.n_sq, 61);
    try testing.expectEqual(@as(u32, 61), try (try fromSignedTest(pk, false, &max)).toPrimitive(u32));
    try testing.expectEqual(@as(u32, 126), try (try fromSignedTest(pk, true, &max)).toPrimitive(u32));
    const over = try Fe.fromPrimitive(u32, pk.n_sq, 62);
    try testing.expectError(error.Overflow, fromSignedTest(pk, false, &over));
    try testing.expectError(error.Overflow, fromSignedTest(pk, true, &over));

    var x: u32 = 0;
    while (x <= 61) : (x += 1) {
        const mag = try Fe.fromPrimitive(u32, pk.n_sq, x);
        for ([_]bool{ false, true }) |neg| {
            const enc = try fromSignedTest(pk, neg, &mag);
            const back = try toSignedTest(pk, &enc);
            try testing.expectEqual(neg and x != 0, back.negative);
            try testing.expectEqual(x, try back.magnitude.toPrimitive(u32));
        }
    }
}

test "signed plaintexts: negate decrypts to n - m; subCiphertexts decrypts to a signed difference" {
    var kp: KeyPair = undefined;
    try fromPrimes(&kat_p, &kat_q, &kp);
    const pk = kp.public;
    const sk = kp.secret;
    var prng = std.Random.DefaultPrng.init(7);
    const random = prng.random();

    const m1 = try Fe.fromPrimitive(u32, pk.n_sq, 5);
    const m2 = try Fe.fromPrimitive(u32, pk.n_sq, 9);
    const c1 = try encryptRandom(pk, &m1, random);
    const c2 = try encryptRandom(pk, &m2, random);

    // Value pin: E(5, r = 3) = 28873 (phe-cross-checked above); negate is c^(n-1) mod n²
    // = 28873^186 mod 34969 = 10712, what phe's `-c` (raw_mul by n - 1) computes.
    var r3 = try Fe.fromPrimitive(u32, pk.n_sq, 3);
    const c_kat = try encrypt(pk, &m1, &r3);
    try testing.expectEqual(@as(u32, 10712), try (try negate(pk, c_kat)).c.toPrimitive(u32));
    // negate(E(5)) is E(n - 5); c + negate(c) decrypts to 0; negating twice decrypts to the original.
    const neg1 = try negate(pk, c1);
    try testing.expectEqual(@as(u32, 187 - 5), try (try decryptTest(&sk, neg1)).toPrimitive(u32));
    try testing.expectEqual(@as(u32, 0), try (try decryptTest(&sk, addCiphertexts(pk, c1, neg1))).toPrimitive(u32));
    try testing.expectEqual(@as(u32, 5), try (try decryptTest(&sk, try negate(pk, neg1))).toPrimitive(u32));
    const zero = try Fe.fromPrimitive(u32, pk.n_sq, 0);
    try testing.expectEqual(@as(u32, 0), try (try decryptTest(&sk, try negate(pk, try encryptRandom(pk, &zero, random)))).toPrimitive(u32));

    // 5 - 9 = -4; 9 - 5 = 4; x - x = 0.
    const d = try subCiphertexts(pk, c1, c2);
    const s = try toSignedTest(pk, &(try decryptTest(&sk, d)));
    try testing.expect(s.negative);
    try testing.expectEqual(@as(u32, 4), try s.magnitude.toPrimitive(u32));
    const u = try toSignedTest(pk, &(try decryptTest(&sk, try subCiphertexts(pk, c2, c1))));
    try testing.expect(!u.negative);
    try testing.expectEqual(@as(u32, 4), try u.magnitude.toPrimitive(u32));
    try testing.expectEqual(@as(u32, 0), try (try decryptTest(&sk, try subCiphertexts(pk, c1, c1))).toPrimitive(u32));

    // A negative plaintext added to a ciphertext: 9 + (-5) = 4.
    const five = try Fe.fromPrimitive(u32, pk.n_sq, 5);
    const minus_five = try fromSignedTest(pk, true, &five);
    try testing.expectEqual(@as(u32, 4), try (try decryptTest(&sk, try addPlaintext(pk, c2, &minus_five))).toPrimitive(u32));
}

test "signed plaintexts: a signed sum at a real 512-bit key" {
    var prng = std.Random.DefaultPrng.init(0x51_67_6e);
    const random = prng.random();
    var kp: KeyPair = undefined;
    try generate(random, 512, &kp);
    const pk = kp.public;
    const sk = kp.secret;

    // 1000 - 2500 + 7 - (-30) = -1463
    var acc = try encryptRandom(pk, &(try Fe.fromPrimitive(u32, pk.n_sq, 1000)), random);
    const two_five = try Fe.fromPrimitive(u32, pk.n_sq, 2500);
    acc = try subCiphertexts(pk, acc, try encryptRandom(pk, &two_five, random));
    acc = addCiphertexts(pk, acc, try encryptRandom(pk, &(try Fe.fromPrimitive(u32, pk.n_sq, 7)), random));
    const thirty = try Fe.fromPrimitive(u32, pk.n_sq, 30);
    const minus_thirty = try fromSignedTest(pk, true, &thirty);
    acc = try subCiphertexts(pk, acc, try encryptRandom(pk, &minus_thirty, random));
    const s = try toSignedTest(pk, &(try decryptTest(&sk, acc)));
    try testing.expect(s.negative);
    try testing.expectEqual(@as(u32, 1463), try s.magnitude.toPrimitive(u32));
    // One above the bound (n / 3) is already in the overflow gap.
    const max = maxSigned(pk);
    const at_max = try toSignedTest(pk, &max);
    try testing.expect(!at_max.negative);
    var plus_one = try Fe.fromPrimitive(u32, pk.n_sq, 1);
    plus_one = pk.n_sq.add(max, plus_one);
    try testing.expectError(error.Overflow, toSignedTest(pk, &plus_one));
}

test "encrypt/decrypt round-trips every residue of the toy key (exhaustive m in [0, n))" {
    // Cycles r through a fixed pool of units mod 187 rather than
    // encryptRandom: with a toy 8-bit n the chance a uniform r shares a
    // factor with n is ~1/p + 1/q ≈ 15% per draw (negligible only for real
    // key sizes — see SPEC.md), and decrypt correctly *rejects* such
    // non-unit ciphertexts as error.InvalidCiphertext.
    var kp: KeyPair = undefined;
    try fromPrimes(&kat_p, &kat_q, &kp);
    const r_pool = [_]u32{ 3, 5, 7, 13, 19, 23, 29, 31 }; // all coprime to 187 = 11*17
    var m: u32 = 0;
    while (m < 187) : (m += 1) {
        const m_fe = try Fe.fromPrimitive(u32, kp.public.n_sq, m);
        var r_fe = try Fe.fromPrimitive(u32, kp.public.n_sq, r_pool[m % r_pool.len]);
        const c = try encrypt(kp.public, &m_fe, &r_fe);
        try testing.expectEqual(m, try (try decryptTest(&kp.secret, c)).toPrimitive(u32));
    }
}

test "decrypt rejects invalid ciphertexts (zero and non-units mod n)" {
    var scratch_fe: Fe = undefined;
    var kp: KeyPair = undefined;
    try fromPrimes(&kat_p, &kat_q, &kp);
    const sk = kp.secret;
    const zero_c = Ciphertext{ .c = try Fe.fromPrimitive(u32, sk.n_sq, 0) };
    try testing.expectError(error.InvalidCiphertext, decrypt(&sk, zero_c, &scratch_fe));
    // c = n: c^lambda ≡ 0 (mod n²) — L is undefined.
    const n_c = Ciphertext{ .c = try Fe.fromPrimitive(u32, sk.n_sq, 187) };
    try testing.expectError(error.InvalidCiphertext, decrypt(&sk, n_c, &scratch_fe));
    // c = p (shares the factor 11 with n): x ≢ 1 (mod n), exactness check fires.
    const p_c = Ciphertext{ .c = try Fe.fromPrimitive(u32, sk.n_sq, 11) };
    try testing.expectError(error.InvalidCiphertext, decrypt(&sk, p_c, &scratch_fe));
}

test "encrypt rejects r = 0 (paillier F11)" {
    // r = 0 can only ever produce a ciphertext decrypt itself then rejects
    // (gcd(0, n) = n != 1) — encrypt now catches it up front instead of
    // silently manufacturing a dead ciphertext.
    var kp: KeyPair = undefined;
    try fromPrimes(&kat_p, &kat_q, &kp);
    const m_fe = try Fe.fromPrimitive(u32, kp.public.n_sq, 7);
    var zero_r = try Fe.fromPrimitive(u32, kp.public.n_sq, 0);
    try testing.expectError(error.InvalidRandomness, encrypt(kp.public, &m_fe, &zero_r));

    // Positive control: r = 1 is still ACCEPTED (a real, documented
    // weakness — F11's other half — not something this fix touches).
    var one_r = try Fe.fromPrimitive(u32, kp.public.n_sq, 1);
    const c = try encrypt(kp.public, &m_fe, &one_r);
    try testing.expectEqual(@as(u32, 7), try (try decryptTest(&kp.secret, c)).toPrimitive(u32));
}

test "decrypt via non-CRT fallback (fromBytes key, no factors) matches phe vectors" {
    // A key loaded from n/λ/µ alone carries no factors, so `decrypt` takes the
    // single-modulus `c^λ mod n²` montint path instead of CRT. The same phe-
    // cross-checked toy vectors as the CRT round-trip above must still decrypt,
    // anchoring the non-CRT montint modexp externally.
    const pk = try PublicKey.fromBytesImpl(&kat_n, null, .unchecked);
    const sk = try SecretKey.fromBytesImpl(&kat_n, &kat_lambda, &kat_mu, .unchecked);
    try testing.expect(sk.crt == null); // fallback path is what's under test
    const Vector = struct { m: u32, r: u32 };
    const vectors = [_]Vector{ .{ .m = 0, .r = 3 }, .{ .m = 1, .r = 5 }, .{ .m = 42, .r = 7 }, .{ .m = 186, .r = 13 } };
    for (vectors) |v| {
        const m_fe = try Fe.fromPrimitive(u32, pk.n_sq, v.m);
        var r_fe = try Fe.fromPrimitive(u32, pk.n_sq, v.r);
        const c = try encrypt(pk, &m_fe, &r_fe);
        try testing.expectEqual(v.m, try (try decryptTest(&sk, c)).toPrimitive(u32));
    }
}

test "CRT and non-CRT decrypt agree at a real 512-bit key size" {
    // The toy key is too small to exercise the multi-limb CRT recombination
    // meaningfully; at 512 bits `n²` spans several limbs and p²/q² take the
    // half-width path. Decrypt the same ciphertext both ways (CRT via the
    // generated key, non-CRT via a factor-less rebuild) and require identity —
    // a differential check that the Garner recombination equals the full
    // single-modulus modexp.
    var prng = std.Random.DefaultPrng.init(0x1d0c7e51);
    const random = prng.random();
    var kp: KeyPair = undefined;
    try generate(random, 512, &kp);
    try testing.expect(kp.secret.crt != null);

    // Rebuild the same secret key from n/λ/µ only → no CRT block.
    var n_b: [modulus_bytes]u8 = undefined;
    var lam_b: [modulus_sq_bytes]u8 = undefined;
    var mu_b: [modulus_bytes]u8 = undefined;
    try kp.secret.nToBytes(&n_b);
    try kp.secret.lambdaToBytes(&lam_b);
    try kp.secret.muToBytes(&mu_b);
    var sk_nocrt: SecretKey = undefined;
    try SecretKey.fromBytes(&n_b, &lam_b, &mu_b, &sk_nocrt);
    try testing.expect(sk_nocrt.crt == null);

    const m = try Fe.fromPrimitive(u64, kp.public.n_sq, 0x00C0FFEE_1234_5678);
    const c = try encryptRandom(kp.public, &m, random);
    var via_crt: Fe = undefined;
    try decrypt(&kp.secret, c, &via_crt);
    var via_full: Fe = undefined;
    try decrypt(&sk_nocrt, c, &via_full);
    try testing.expectEqual(@as(u64, 0x00C0FFEE_1234_5678), try via_crt.toPrimitive(u64));
    try testing.expect(via_crt.eql(via_full));
}

test "topBitsMatch: FIPS 186-5 closeness guard fires exactly at the 100-bit boundary" {
    // Gap found by mutation testing: `generate`'s random prime search almost
    // never actually exercises this guard's true-branch (matching the top
    // 100 bits of two independently-drawn primes has probability ~2^-100),
    // so nothing in the round-trip/keygen tests above can ever discriminate
    // a broken guard from a working one. Exercise it directly instead.
    var p: [16]u8 = @as([16]u8, @splat(0));
    var q: [16]u8 = @as([16]u8, @splat(0));
    for (0..12) |i| {
        p[i] = @intCast(i + 1);
        q[i] = @intCast(i + 1);
    }

    // Bytes 0..11 (96 bits) equal, high nibble of byte 12 (bits 96-99) equal
    // too (low nibble differs, irrelevant to the 100-bit window) -> matches.
    p[12] = 0xF3;
    q[12] = 0xF7;
    try testing.expect(montint.prime.topBitsMatch(&p, &q));

    // Same first 96 bits, but the high nibble of byte 12 now differs ->
    // exactly 96 bits match, not 100 -> must NOT match.
    p[12] = 0x0F;
    q[12] = 0xF0;
    try testing.expect(!montint.prime.topBitsMatch(&p, &q));

    // Differ well before the 96-bit mark -> never matches.
    p[12] = 0xF3;
    q[12] = 0xF3;
    q[0] = 0xFF;
    try testing.expect(!montint.prime.topBitsMatch(&p, &q));

    // p == q (every real bit matches) is of course caught too.
    q[0] = p[0];
    try testing.expect(montint.prime.topBitsMatch(&p, &q));
}

test "generate rejects invalid bit sizes" {
    var scratch_kp: KeyPair = undefined;
    var prng = std.Random.DefaultPrng.init(1);
    const random = prng.random();
    try testing.expectError(error.InvalidBits, generate(random, 0, &scratch_kp));
    try testing.expectError(error.InvalidBits, generate(random, min_generate_bits - 2, &scratch_kp));
    try testing.expectError(error.InvalidBits, generate(random, min_generate_bits + 1, &scratch_kp)); // odd
    try testing.expectError(error.InvalidBits, generate(random, modulus_bits + 2, &scratch_kp));
}

test "generate: 512-bit keygen round-trips encrypt/decrypt + homomorphic add" {
    // Small-but-real keygen kept fast enough for every-run testing; the
    // full modulus_bits path is exercised by the (slow) test below.
    var prng = std.Random.DefaultPrng.init(0x5041494c);
    const random = prng.random();
    var kp: KeyPair = undefined;
    try generate(random, 512, &kp);
    try testing.expectEqual(@as(usize, 512), kp.public.n.bits());

    const m = try Fe.fromPrimitive(u64, kp.public.n_sq, 0xdeadbeef12345678);
    const c = try encryptRandom(kp.public, &m, random);
    var m_back: Fe = undefined;
    try decrypt(&kp.secret, c, &m_back);
    try testing.expectEqual(@as(u64, 0xdeadbeef12345678), try m_back.toPrimitive(u64));

    // E(m) + E(m) decrypts to 2m (fits well below a 512-bit n).
    var two_m: Fe = undefined;
    try decrypt(&kp.secret, addCiphertexts(kp.public, c, c), &two_m);
    try testing.expectEqual(@as(u128, 2 * @as(u128, 0xdeadbeef12345678)), try two_m.toPrimitive(u128));
}

test "sampleNonzeroLtN draws land strictly below n, never n_sq (paillier F1)" {
    // Regression for the "encryptRandom doesn't sample r uniformly from
    // [1, n)" defect: the old rejection compared against n_sq (which an
    // n_len-byte draw can never reach), so roughly the top half of the
    // masked range silently folded onto its residue instead of being
    // redrawn (measured 28.90% of draws >= n over 50,000 samples, wave-3
    // audit). `sampleNonzeroLtN` is private; called directly since this
    // test lives in the same file.
    var prng = std.Random.DefaultPrng.init(0xF1F1F1F1);
    const random = prng.random();
    var kp: KeyPair = undefined;
    try generate(random, 512, &kp);
    const pk = kp.public;
    const n_len = pk.nByteLen();
    var n_be: [modulus_bytes]u8 = undefined;
    try pk.nToBytes(n_be[0..n_len]);

    var i: usize = 0;
    var zero_count: usize = 0;
    while (i < 4000) : (i += 1) {
        const r = sampleNonzeroLtN(pk, random);
        try testing.expect(!r.isZero());
        // `r` is canonical mod n_sq (per the Fe construction contract), so
        // it serializes at n_sq's full width — write into a full-width
        // buffer and compare only the low n_len bytes against n (a smaller
        // value is zero-padded on the left in big-endian encoding).
        var r_be: [modulus_sq_bytes]u8 = undefined;
        r.toBytes(&r_be, .big) catch unreachable; // r < n_sq by construction
        const r_tail = r_be[modulus_sq_bytes - n_len ..];
        // The fix's whole point: every draw must be strictly < n.
        try testing.expect(std.mem.order(u8, r_tail, n_be[0..n_len]) == .lt);
        if (r.isZero()) zero_count += 1;
    }
    try testing.expectEqual(@as(usize, 0), zero_count);
}

test "generate: full 2048-bit keygen round-trips (slow; the size this module is designed for)" {
    var prng = std.Random.DefaultPrng.init(0x70616c6c);
    const random = prng.random();
    var kp: KeyPair = undefined;
    try generate(random, modulus_bits, &kp);
    try testing.expectEqual(@as(usize, modulus_bits), kp.public.n.bits());

    const m = try Fe.fromPrimitive(u64, kp.public.n_sq, 0x123456789abcdef);
    const c = try encryptRandom(kp.public, &m, random);
    try testing.expectEqual(@as(u64, 0x123456789abcdef), try (try decryptTest(&kp.secret, c)).toPrimitive(u64));

    const k = try Fe.fromPrimitive(u32, kp.public.n_sq, 3);
    const c3 = try mulPlaintext(kp.public, c, &k);
    try testing.expectEqual(@as(u128, 3 * @as(u128, 0x123456789abcdef)), try (try decryptTest(&kp.secret, c3)).toPrimitive(u128));
}

test "smoke: module compiles and constants are sane" {
    try testing.expect(max_bits == modulus_bits * 2);
    try testing.expect(modulus_sq_bytes == 2 * modulus_bytes);
}

// ── fuzz: byte-loaders never panic on arbitrary attacker-supplied bytes ──
//
// `PublicKey.fromBytes`/`SecretKey.fromBytes`/`Ciphertext.fromBytes` are
// this module's only untrusted-input boundary: raw big-endian `n`/`g`/
// `lambda`/`mu`/ciphertext bytes loaded from storage or a wire message,
// turned into `std.crypto.ff` values via a hand-rolled `stripLeadingZeros`
// + length-bound check (`n_bytes.len == 0 or n_bytes.len > modulus_bytes`)
// BEFORE `Modulus.fromBytes`/`Fe.fromBytes` ever run -- unlike the
// sibling k256/p256/bls12_381 group modules' fixed-size-array `fromBytes`,
// these take variable-length `[]const u8` directly, so the length-bound
// check itself is in-scope here.
//
// ⚠ Every field draw used to go through `fuzzedFieldBytes`, which opened with
// `smith.bytes(buf)` and then took its length from a ranged draw. A ranged
// draw reads eight input octets as a little-endian u64 and returns the range
// MINIMUM when fewer remain, and `bytes` had already eaten the input — so the
// length was 0 for EVERY field on every input. With no corpus either, the
// three targets ran exactly one call each, for ever: `PublicKey.fromBytes("",
// null)`, `SecretKey.fromBytes("", "", "")`, `Ciphertext.fromBytes(pk, "")`.
// The first two are refused by the `n_bytes.len == 0` check on the first line,
// so neither `Modulus.fromBytes` nor `stripLeadingZeros`' interesting cases
// were ever reached.
//
// ⛔ Two of the biases the old helper existed for were dead for a second,
// independent reason: they hung on knobs drawn AFTER the byte draw, so the
// input was exhausted and `smith.value(bool)` was false every time. The
// leading-zero run never happened once, and — in `fuzzPublicKeyFromBytes` —
// `g_bytes` was `null` on every single run, so the explicit-generator branch
// of `PublicKey.fromBytes` had never executed. No corpus could have fixed
// that one; the harness had to change shape.
//
// Both biases are now carried by the SEED, which is reproducible where a knob
// is not: the boundary lengths are seeds of exactly those lengths (computed by
// the same `boundaryLen` the old knob used), a leading-zero run is a seed with
// leading zeros, and an empty `g` frame means "standard generator".

const testkit = @import("testkit");

/// Several length-prefixed frames back to back, which is what a multi-field
/// harness draws: `Smith.slice` reads a little-endian u32 length and then the
/// bytes, and consecutive draws walk one seed in order. A `SecretKey` seed is
/// therefore three frames — `n ‖ lambda ‖ mu`.
fn seedFields(out: []u8, frames: []const []const u8) []const u8 {
    var at: usize = 0;
    for (frames) |f| {
        _ = testkit.fuzz.seedInto(out[at..], f);
        at += 4 + f.len;
    }
    return out[0..at];
}

const PubMark = fz.Marker(enum { accepted, refused, explicit_g, standard_g });
const SecMark = fz.Marker(enum { accepted, refused });
const CtMark = fz.Marker(enum { accepted, refused });
const AgreeMark = fz.Marker(enum { decrypted_both, refused_both, not_a_ciphertext });

test "fuzz: PublicKey.fromBytes never panics on arbitrary bytes" {
    var corpus: Corpus = .{};
    try corpus.build();
    try testing.fuzz({}, fuzzPublicKeyFromBytesSmith, .{ .corpus = corpus.public_seeds() });
}

test "fuzz driver: PAILLIER_FUZZ (public key)" {
    try fz.fuzz_driver.run(fuzzPublicKeyFromBytes, .{ .prefix = "PAILLIER_FUZZ", .name = "paillier-pubkey" });
}
test "fuzz driver: PAILLIER_FUZZ (secret key)" {
    try fz.fuzz_driver.run(fuzzSecretKeyFromBytes, .{ .prefix = "PAILLIER_FUZZ", .name = "paillier-seckey" });
}
test "fuzz driver: PAILLIER_FUZZ (ciphertext)" {
    try fz.fuzz_driver.run(fuzzCiphertextFromBytes, .{ .prefix = "PAILLIER_FUZZ", .name = "paillier-ciphertext" });
}
test "fuzz driver: PAILLIER_FUZZ (decrypt agree)" {
    try fz.fuzz_driver.run(fuzzDecryptPathsAgree, .{ .prefix = "PAILLIER_FUZZ", .name = "paillier-decrypt-agree" });
}

test "fuzz harness: paillier loaders, 300 seeds each, reach every outcome" {
    try PubMark.reach(fuzzPublicKeyFromBytes, "paillier-pubkey", 300);
    try SecMark.reach(fuzzSecretKeyFromBytes, "paillier-seckey", 300);
    try CtMark.reach(fuzzCiphertextFromBytes, "paillier-ciphertext", 300);
    try AgreeMark.reach(fuzzDecryptPathsAgree, "paillier-decrypt-agree", 300);
}

fn fuzzPublicKeyFromBytesSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzPublicKeyFromBytes(std.testing.Smith, smith, testing.allocator);
}

// ⚠ This helper is the HARNESS, and it was the thing that crashed -- twice --
// the first time this module was ever really fuzzed. Both were u8 arithmetic
// on values that do not fit in a u8:
//
//   - `modulus_bytes - 4 + valueRangeAtMost(u8, 0, 8)` took its result type
//     from the u8, so `modulus_bytes - 4` (252 at 2048 bits) plus up to 8
//     overflowed. `@min` was applied AFTER the overflow, so it could not help.
//   - `@intCast(buf.len)` to the u8/u16 range bound aborted outright for the
//     `modulus_sq_bytes + 16` buffers, which are far larger than 255.
//
// A harness that aborts before calling the parser leaves the parser with ZERO
// fuzz coverage while the sweep records a FINDING -- worse than a red test,
// because it looks like the library was exercised and found wanting.
fn fuzzedFieldBytes(smith: *std.testing.Smith, buf: []u8) []const u8 {
    // ⚠ One `smith.slice`, never `smith.bytes` followed by a ranged length.
    // The two length biases this helper used to compute itself now live in the
    // corpus (see `Corpus` below), where they are reproducible from the seed
    // instead of coming out of a draw the replay lane cannot make.
    const len: usize = smith.slice(buf);
    return buf[0..len];
}

const fz = @import("fuzz_test.zig");

/// The real 512-bit key material the corpus is cut from, built once per
/// process (key generation is the expensive part) on the heap, because
/// `Corpus` is large.
var corpus_cache: ?*Corpus = null;
fn cachedCorpus() *const Corpus {
    if (corpus_cache == null) {
        const c = std.heap.page_allocator.create(Corpus) catch @panic("out of memory"); // global-alloc-ok: process-lifetime fuzz/test fixture cached across driver runs, outlives testing.allocator's per-test teardown
        c.* = .{};
        c.build() catch @panic("corpus build failed");
        corpus_cache = c;
    }
    return corpus_cache.?;
}

/// A field from the source: under `Smith` exactly `fuzzedFieldBytes`; under the
/// driver's `Rng` half the draws are the REAL field (`real`) with 0-3 octets
/// damaged and maybe truncated (random bytes alone are never a canonical value
/// for the key they sit beside).
fn drawField(comptime S: type, src: *S, buf: []u8, real: []const u8) []const u8 {
    if (S == fz.fuzz_driver.Rng and src.value(bool)) {
        const n = fz.damage(src, buf, real);
        return buf[0..n];
    }
    const len: usize = src.slice(buf);
    return buf[0..len];
}

/// A ciphertext for the toy KAT key (n = 187, n² = 34969): under the driver
/// half the draws are an integer around the interesting range (0, multiples
/// of 11 and 17 that share a factor with n, n² - 1, n², n² + 1) written
/// big-endian with 0-3 leading zero octets.
fn drawToyCiphertext(comptime S: type, src: *S, buf: []u8) []const u8 {
    if (S == fz.fuzz_driver.Rng and src.value(bool)) {
        const v: u32 = switch (src.index(4)) {
            0 => src.valueRangeAtMost(u32, 0, 34969 + 2),
            1 => 11 * src.valueRangeAtMost(u32, 0, 3179),
            2 => 17 * src.valueRangeAtMost(u32, 0, 2057),
            else => 34969 - 2 + src.valueRangeAtMost(u32, 0, 4),
        };
        const zeros = src.index(4);
        @memset(buf[0..zeros], 0);
        std.mem.writeInt(u32, buf[zeros..][0..4], v, .big);
        return buf[0 .. zeros + 4];
    }
    const len: usize = src.slice(buf);
    return buf[0..len];
}

/// The boundary-biased length, as a pure function of its inputs.
///
/// Split out because the bug lived here and a Smith-driven test could not
/// reliably reach it: restoring the overflow left the harness test green,
/// which made it a toothless test rather than a redundant fix. Exhaustive over
/// `r` below instead -- eight values, no randomness, no ambiguity.
///
/// Still live: the harness no longer computes a length, but `Corpus` uses this
/// to size the seeds that straddle the `modulus_bytes` bound, so the same
/// arithmetic is still exercised and still guarded.
fn boundaryLen(buf_len: usize, r: u8) usize {
    // `modulus_bytes - 4` is 252 at 2048 bits, so `+ r` overflowed when this
    // was u8 arithmetic. Widen BEFORE adding; `@min` afterwards cannot undo an
    // overflow that already trapped.
    return @min(buf_len, modulus_bytes - 4 + @as(usize, r));
}

test "boundaryLen does not overflow for any value the harness can draw" {
    // Every `r` in the drawn range, not a sample: the overflow starts at r=4
    // and a one-value test would pass against a fix covering only that value.
    for (0..9) |r| {
        const n = boundaryLen(modulus_sq_bytes + 16, @intCast(r));
        try testing.expectEqual(modulus_bytes - 4 + r, n);
        try testing.expect(n <= modulus_sq_bytes + 16);
    }
    // And the clamp still binds when the buffer is the smaller of the two.
    try testing.expectEqual(@as(usize, 8), boundaryLen(8, 8));
}

test "fuzzedFieldBytes stays in bounds for the largest buffer it is given" {
    // The harness's own regression test. `modulus_sq_bytes + 16` is the widest
    // buffer any caller passes, and it is precisely the size that broke both
    // range bounds -- so a harness helper needs a test like any other code.
    //
    // `Smith{ .in = null }` only works under `builtin.fuzz`; outside it the
    // byte source must be supplied, or `smith.slice` hits `unreachable`. That
    // cost a red test before this comment existed.
    var seed: [4096]u8 = undefined;
    for (&seed, 0..) |*b, k| b.* = @truncate(k *% 131 +% 7);

    var buf: [modulus_sq_bytes + 16]u8 = undefined;
    for (0..64) |k| {
        var smith: std.testing.Smith = .{ .in = seed[k * 8 ..] };
        const out = fuzzedFieldBytes(&smith, &buf);
        try testing.expect(out.len <= buf.len);
    }
}

/// The corpus for all three byte-loaders.
///
/// ⛔ Arbitrary bytes are not the problem here — every one of these parsers
/// takes raw big-endian integers, so a drawn buffer IS a plausible `n`. What
/// no draw produces is the STRUCTURE: a `lambda` canonical mod `n²` beside a
/// `mu` canonical mod `n` for the same `n`, or a ciphertext below `n²`. Those
/// come from a real key this module generates (512 bits, the size its own
/// every-run keygen test uses) rather than from literals.
///
/// ⭐ Each harness and its guard build the corpus from HERE, so the guard
/// measures the same seeds the harness gets.
const Corpus = struct {
    /// A run of leading zeros in front of the real `n`: the `stripLeadingZeros`
    /// path, which the old harness gated on a knob drawn after the byte draw
    /// and therefore never once executed.
    const zero_run = 8;

    n: [modulus_bytes]u8 = undefined,
    n_len: usize = 0,
    padded_n: [zero_run + modulus_bytes]u8 = undefined,
    lambda: [modulus_sq_bytes]u8 = undefined,
    mu: [modulus_bytes]u8 = undefined,
    g: [modulus_sq_bytes]u8 = undefined,
    ct: [modulus_sq_bytes]u8 = undefined,
    /// `0xff` repeated: an odd, full-width value `Modulus.fromBytes` accepts,
    /// used for the seeds that straddle the `modulus_bytes` length bound.
    ff: [modulus_bytes + 16]u8 = @splat(0xff),

    pub_store: [17][4 + modulus_bytes + 16 + 4 + modulus_sq_bytes + 16]u8 = undefined,
    pub_entries: [17][]const u8 = undefined,
    sec_store: [12][4 + modulus_bytes + 16 + 4 + modulus_sq_bytes + 16 + 4 + modulus_bytes + 16]u8 = undefined,
    sec_entries: [12][]const u8 = undefined,
    ct_store: [8][4 + modulus_sq_bytes + 16]u8 = undefined,
    ct_entries: [8][]const u8 = undefined,

    fn build(self: *Corpus) !void {
        // A real 512-bit key: `n`, its `g`, and the `lambda`/`mu` pair. These
        // are the only structurally valid triples in the corpus, and nothing
        // drawn from bytes would ever be one.
        var prng = std.Random.DefaultPrng.init(0x66757a7a); // "fuzz"
        const random = prng.random();
        var kp: KeyPair = undefined;
        try generate(random, 512, &kp);
        self.n_len = kp.public.nByteLen();
        try kp.public.nToBytes(self.n[0..self.n_len]);
        try kp.public.gToBytes(&self.g);
        try kp.secret.lambdaToBytes(&self.lambda);
        try kp.secret.muToBytes(&self.mu);
        @memset(self.padded_n[0..zero_run], 0);
        @memcpy(self.padded_n[zero_run..][0..self.n_len], self.n[0..self.n_len]);

        const m = try Fe.fromPrimitive(u64, kp.public.n_sq, 0xdeadbeef12345678);
        const c = try encryptRandom(kp.public, &m, random);
        try c.toBytes(&self.ct);

        const real_n = self.n[0..self.n_len];
        const padded = self.padded_n[0 .. zero_run + self.n_len];

        // ── PublicKey: `n ‖ g`, where an EMPTY g frame means "standard
        //    generator g = n+1". The old harness chose that with a bool drawn
        //    after the byte draw, so `g` was null on every run and the
        //    explicit-generator branch had never executed.
        var p: usize = 0;
        self.pub_entries[p] = seedFields(&self.pub_store[p], &.{ real_n, "" });
        p += 1; // real key, standard g
        self.pub_entries[p] = seedFields(&self.pub_store[p], &.{ real_n, &self.g });
        p += 1; // real key, its own explicit g
        self.pub_entries[p] = seedFields(&self.pub_store[p], &.{ padded, "" });
        p += 1; // stripLeadingZeros
        self.pub_entries[p] = seedFields(&self.pub_store[p], &.{ &kat_n, "" });
        p += 1; // the toy KAT modulus, refused by `min_modulus_bits`
        self.pub_entries[p] = seedFields(&self.pub_store[p], &.{ &kat_n, &kat_g });
        p += 1; // toy, explicit g, refused by the floor before g is read
        self.pub_entries[p] = seedFields(&self.pub_store[p], &.{ real_n, &self.ff });
        p += 1; // g far above n², refused
        self.pub_entries[p] = seedFields(&self.pub_store[p], &.{ &@as([8]u8, @splat(0)), "" });
        p += 1; // all-zero n strips to empty, refused
        // The length bound, straddled: `boundaryLen` gives 252..260, and
        // `modulus_bytes` is 256, so the first five are accepted and the last
        // four refused. This is the bias the dead knob was written for, now
        // reproducible from a seed.
        for (0..9) |r| {
            const len = boundaryLen(self.ff.len, @intCast(r));
            self.pub_entries[p] = seedFields(&self.pub_store[p], &.{ self.ff[0..len], "" });
            p += 1;
        }
        // The one input this target actually ran, for ever.
        self.pub_entries[p] = seedFields(&self.pub_store[p], &.{ "", "" });
        p += 1;
        std.debug.assert(p == self.pub_entries.len);

        // ── SecretKey: `n ‖ lambda ‖ mu`.
        var s: usize = 0;
        self.sec_entries[s] = seedFields(&self.sec_store[s], &.{ real_n, &self.lambda, &self.mu });
        s += 1; // the real triple
        self.sec_entries[s] = seedFields(&self.sec_store[s], &.{ padded, &self.lambda, &self.mu });
        s += 1; // stripLeadingZeros on n
        self.sec_entries[s] = seedFields(&self.sec_store[s], &.{ &kat_n, &kat_lambda, &kat_mu });
        s += 1; // the toy KAT triple, refused by `min_modulus_bits`
        self.sec_entries[s] = seedFields(&self.sec_store[s], &.{ real_n, &self.lambda, &self.ff });
        s += 1; // mu far above n, non-canonical
        self.sec_entries[s] = seedFields(&self.sec_store[s], &.{ real_n, &self.ff, &self.mu });
        s += 1; // lambda far above n²
        self.sec_entries[s] = seedFields(&self.sec_store[s], &.{ real_n, "", "" });
        s += 1; // both secrets empty: mu = 0 is refused
        self.sec_entries[s] = seedFields(&self.sec_store[s], &.{ "", &self.lambda, &self.mu });
        s += 1; // empty n, refused on the first line
        for (0..4) |k| {
            const len = boundaryLen(self.ff.len, @intCast(k * 3));
            self.sec_entries[s] = seedFields(&self.sec_store[s], &.{ self.ff[0..len], &self.lambda, &self.mu });
            s += 1;
        }
        self.sec_entries[s] = seedFields(&self.sec_store[s], &.{ "", "", "" });
        s += 1; // the one input this target actually ran
        std.debug.assert(s == self.sec_entries.len);

        // ── Ciphertext, against the toy KAT key (n² = 34969) the harness
        //    fixes, so the seeds are about the ciphertext and not the key.
        var c_i: usize = 0;
        self.ct_entries[c_i] = seedFields(&self.ct_store[c_i], &.{&[_]u8{ 0x88, 0x98 }});
        c_i += 1; // n²-1 = 34968, the largest canonical value
        self.ct_entries[c_i] = seedFields(&self.ct_store[c_i], &.{&[_]u8{ 0x88, 0x99 }});
        c_i += 1; // n² exactly: non-canonical, refused
        self.ct_entries[c_i] = seedFields(&self.ct_store[c_i], &.{&[_]u8{ 0x00, 0x00, 0x00, 0x2a }});
        c_i += 1; // 42 behind three leading zeros
        self.ct_entries[c_i] = seedFields(&self.ct_store[c_i], &.{&[_]u8{0x01}});
        c_i += 1; // 1
        self.ct_entries[c_i] = seedFields(&self.ct_store[c_i], &.{&self.ct});
        c_i += 1; // a REAL ciphertext, far above n²_toy — refused, but only
        //          after `stripLeadingZeros` and the full `Fe.fromBytes` walk
        self.ct_entries[c_i] = seedFields(&self.ct_store[c_i], &self.ff_frame());
        c_i += 1; // 272 octets of 0xff
        self.ct_entries[c_i] = seedFields(&self.ct_store[c_i], &.{&@as([16]u8, @splat(0))});
        c_i += 1; // all zeros: strips to empty
        self.ct_entries[c_i] = seedFields(&self.ct_store[c_i], &.{""});
        c_i += 1; // the one input this target actually ran
        std.debug.assert(c_i == self.ct_entries.len);
    }

    fn ff_frame(self: *const Corpus) [1][]const u8 {
        return .{&self.ff};
    }

    fn public_seeds(self: *const Corpus) []const []const u8 {
        return &self.pub_entries;
    }
    fn secret_seeds(self: *const Corpus) []const []const u8 {
        return &self.sec_entries;
    }
    fn ciphertext_seeds(self: *const Corpus) []const []const u8 {
        return &self.ct_entries;
    }
};

fn fuzzPublicKeyFromBytes(comptime S: type, smith: *S, _: std.mem.Allocator) anyerror!void {
    const real: *const Corpus = if (S == fz.fuzz_driver.Rng) cachedCorpus() else undefined;
    var n_buf: [modulus_bytes + 16]u8 = undefined;
    const n_bytes = drawField(S, smith, &n_buf, if (S == fz.fuzz_driver.Rng) real.n[0..real.n_len] else "");

    var g_buf: [modulus_sq_bytes + 16]u8 = undefined;
    // ⛔ This used to be `if (smith.value(bool)) … else null`, with the bool
    // drawn AFTER the byte draw — so on every replay the input was exhausted,
    // the bool was false, and `PublicKey.fromBytes`'s explicit-generator
    // branch had never run. The choice belongs to the SEED: an empty second
    // frame means the standard generator `g = n+1`.
    const g_frame = if (S == fz.fuzz_driver.Rng and smith.index(3) == 0)
        g_buf[0..0] // the standard generator g = n + 1
    else
        drawField(S, smith, &g_buf, if (S == fz.fuzz_driver.Rng) &real.g else "");
    const g_bytes: ?[]const u8 = if (g_frame.len == 0) null else g_frame;

    _ = PublicKey.fromBytes(n_bytes, g_bytes) catch {
        PubMark.mark(.refused);
        return;
    };
    PubMark.mark(.accepted);
    if (g_bytes != null) PubMark.mark(.explicit_g) else PubMark.mark(.standard_g);
}

test "corpus: the PublicKey seeds reach the parser, and the counts are pinned" {
    // The second number is `explicit_g`: keys accepted through the branch that
    // takes `g` from the input. It was structurally 0 — not "rarely reached",
    // but never once — because the branch hung on a knob the replay lane
    // cannot draw. An accepted count could not have said so.
    var corpus: Corpus = .{};
    try corpus.build();
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var explicit_g: usize = 0;
    for (corpus.public_seeds()) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var n_buf: [modulus_bytes + 16]u8 = undefined;
        const n_bytes = fuzzedFieldBytes(&smith, &n_buf);
        var g_buf: [modulus_sq_bytes + 16]u8 = undefined;
        const g_frame = fuzzedFieldBytes(&smith, &g_buf);
        if (n_bytes.len != 0) nonempty += 1;
        const g_bytes: ?[]const u8 = if (g_frame.len == 0) null else g_frame;
        _ = PublicKey.fromBytes(n_bytes, g_bytes) catch continue;
        accepted += 1;
        if (g_bytes != null) explicit_g += 1;
    }
    try testing.expectEqual(corpus.public_seeds().len - 1, nonempty);
    try testing.expectEqual(@as(usize, 8), accepted);
    try testing.expectEqual(@as(usize, 1), explicit_g);
}

test "fuzz: SecretKey.fromBytes never panics on arbitrary bytes" {
    var corpus: Corpus = .{};
    try corpus.build();
    try testing.fuzz({}, fuzzSecretKeyFromBytesSmith, .{ .corpus = corpus.secret_seeds() });
}

fn fuzzSecretKeyFromBytesSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzSecretKeyFromBytes(std.testing.Smith, smith, testing.allocator);
}

fn fuzzSecretKeyFromBytes(comptime S: type, smith: *S, _: std.mem.Allocator) anyerror!void {
    const real: *const Corpus = if (S == fz.fuzz_driver.Rng) cachedCorpus() else undefined;
    var n_buf: [modulus_bytes + 16]u8 = undefined;
    const n_bytes = drawField(S, smith, &n_buf, if (S == fz.fuzz_driver.Rng) real.n[0..real.n_len] else "");
    var lambda_buf: [modulus_sq_bytes + 16]u8 = undefined;
    const lambda_bytes = drawField(S, smith, &lambda_buf, if (S == fz.fuzz_driver.Rng) &real.lambda else "");
    var mu_buf: [modulus_bytes + 16]u8 = undefined;
    const mu_bytes = drawField(S, smith, &mu_buf, if (S == fz.fuzz_driver.Rng) &real.mu else "");

    var sk: SecretKey = undefined;
    SecretKey.fromBytes(n_bytes, lambda_bytes, mu_bytes, &sk) catch {
        SecMark.mark(.refused);
        return;
    };
    SecMark.mark(.accepted);
    sk.deinit();
}

test "corpus: the SecretKey seeds reach the parser, and the counts are pinned" {
    // The second number is the count of DISTINCT `n` bit-lengths that came
    // back out. It only moves when a seed's own octets reach `Modulus.fromBytes`
    // — the empty input, which is all this target ever ran, produces none.
    var corpus: Corpus = .{};
    try corpus.build();
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var widths: [8]usize = undefined;
    var n_widths: usize = 0;
    for (corpus.secret_seeds()) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var n_buf: [modulus_bytes + 16]u8 = undefined;
        const n_bytes = fuzzedFieldBytes(&smith, &n_buf);
        var lambda_buf: [modulus_sq_bytes + 16]u8 = undefined;
        const lambda_bytes = fuzzedFieldBytes(&smith, &lambda_buf);
        var mu_buf: [modulus_bytes + 16]u8 = undefined;
        const mu_bytes = fuzzedFieldBytes(&smith, &mu_buf);
        if (n_bytes.len != 0) nonempty += 1;
        var sk: SecretKey = undefined;
        SecretKey.fromBytes(n_bytes, lambda_bytes, mu_bytes, &sk) catch continue;
        defer sk.deinit();
        accepted += 1;
        const bits = sk.n.bits();
        for (widths[0..n_widths]) |w| {
            if (w == bits) break;
        } else {
            widths[n_widths] = bits;
            n_widths += 1;
        }
    }
    // Two seeds carry an empty `n`: the one that is empty only in `n`, and the
    // all-empty seed this target used to run for ever.
    try testing.expectEqual(corpus.secret_seeds().len - 2, nonempty);
    try testing.expectEqual(@as(usize, 4), accepted);
    try testing.expectEqual(@as(usize, 3), n_widths);
}

test "fuzz: Ciphertext.fromBytes never panics on arbitrary bytes" {
    var corpus: Corpus = .{};
    try corpus.build();
    try testing.fuzz({}, fuzzCiphertextFromBytesSmith, .{ .corpus = corpus.ciphertext_seeds() });
}

fn fuzzCiphertextFromBytesSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzCiphertextFromBytes(std.testing.Smith, smith, testing.allocator);
}

fn fuzzCiphertextFromBytes(comptime S: type, smith: *S, _: std.mem.Allocator) anyerror!void {
    // A real (small, toy) key so `pk.n_sq` is a valid modulus context --
    // the point here is fuzzing the ciphertext bytes, not the key parse
    // (already covered by `fuzzPublicKeyFromBytes` above).
    const pk = PublicKey.fromBytesImpl(&kat_n, null, .unchecked) catch unreachable;

    var buf: [modulus_sq_bytes + 16]u8 = undefined;
    const bytes = drawToyCiphertext(S, smith, &buf);
    _ = Ciphertext.fromBytes(pk, bytes) catch {
        CtMark.mark(.refused);
        return;
    };
    CtMark.mark(.accepted);
}

test "corpus: the Ciphertext seeds reach the parser, and the counts are pinned" {
    // ⛔ `accepted` is not the number to watch: `stripLeadingZeros("")` is
    // `""` and `Fe.fromBytes` reads that as zero, so the empty input this
    // target ran for ever is ACCEPTED. `nonzero` is what the empty input
    // cannot produce.
    var corpus: Corpus = .{};
    try corpus.build();
    const pk = try PublicKey.fromBytesImpl(&kat_n, null, .unchecked);
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var nonzero: usize = 0;
    for (corpus.ciphertext_seeds()) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [modulus_sq_bytes + 16]u8 = undefined;
        const bytes = fuzzedFieldBytes(&smith, &buf);
        if (bytes.len != 0) nonempty += 1;
        const ct = Ciphertext.fromBytes(pk, bytes) catch continue;
        accepted += 1;
        var out: [modulus_sq_bytes]u8 = undefined;
        try ct.toBytes(&out);
        if (!std.mem.allEqual(u8, &out, 0)) nonzero += 1;
    }
    try testing.expectEqual(corpus.ciphertext_seeds().len - 1, nonempty);
    try testing.expectEqual(@as(usize, 5), accepted);
    try testing.expectEqual(@as(usize, 3), nonzero);
}

// ── decrypt: a VALUE oracle, not just a crash check (paillier F6) ──────────
//
// The audit's own complaint about this module's three fuzz targets above:
// their oracle is "didn't crash", and `decrypt` -- the one entry point that
// processes a value from a possibly-hostile counterparty -- had no fuzz
// target at all. A crash check on `decrypt` alone would still be weak (a
// wrong-but-non-panicking answer passes silently); what makes this one a
// value oracle instead is comparing `decrypt`'s two independent internal
// implementations against EACH OTHER on the same input, the same
// differential technique "CRT and non-CRT decrypt agree at a real 512-bit
// key size" (above) already uses on one hand-picked ciphertext. Fuzzing
// turns that one-off spot check into an always-on regression: any future
// edit to either `decryptCrtX` or `decryptNonCrtX` that breaks the
// agreement on some input this file's hand-picked ciphertext tables never
// happened to try fails here, on malformed/hostile ciphertext bytes
// included -- not just well-formed ones.
test "fuzz: decrypt's CRT and non-CRT paths agree on arbitrary ciphertext bytes (paillier F6)" {
    var corpus: Corpus = .{};
    try corpus.build();
    try testing.fuzz({}, fuzzDecryptPathsAgreeSmith, .{ .corpus = corpus.ciphertext_seeds() });
}

fn fuzzDecryptPathsAgreeSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzDecryptPathsAgree(std.testing.Smith, smith, testing.allocator);
}

const AgreeSetup = struct { kp: KeyPair, noncrt: SecretKey };
var agree_cache: ?AgreeSetup = null;

fn agreeSetup() AgreeSetup {
    var kp: KeyPair = undefined;
    fromPrimes(&kat_p, &kat_q, &kp) catch unreachable;
    std.debug.assert(kp.secret.crt != null);

    // An independent decrypt path to the SAME n/λ/µ: round-tripped through
    // the byte parser (which never sets `crt`; `.unchecked`, because the toy
    // key is below `min_modulus_bits`), not a hand-copied struct. Full-
    // width buffers passed straight through, same shape as "CRT and non-CRT
    // decrypt agree at a real 512-bit key size" above (NOT a `[0..n_len]`
    // slice taken AFTER a full-width `toBytes` call -- that reads the
    // leading zero pad instead of the value; `toBytes` needs the exact
    // output width up front, not a wider buffer to trim after the fact).
    var n_b: [modulus_bytes]u8 = undefined;
    var lam_b: [modulus_sq_bytes]u8 = undefined;
    var mu_b: [modulus_bytes]u8 = undefined;
    kp.secret.nToBytes(&n_b) catch unreachable;
    kp.secret.lambdaToBytes(&lam_b) catch unreachable;
    kp.secret.muToBytes(&mu_b) catch unreachable;
    const sk_noncrt = SecretKey.fromBytesImpl(&n_b, &lam_b, &mu_b, .unchecked) catch unreachable;
    std.debug.assert(sk_noncrt.crt == null);
    return .{ .kp = kp, .noncrt = sk_noncrt };
}

fn fuzzDecryptPathsAgree(comptime S: type, smith: *S, _: std.mem.Allocator) anyerror!void {
    // Toy KAT key (n=187) so this stays cheap per fuzz iteration; the CRT
    // vs non-CRT split under test does not depend on key size (the 512-bit
    // test above already covers the multi-limb case once).
    // (Built once per process: the key is the same every run, and its setup
    // is a hundred times the cost of the decryptions it feeds.)
    if (agree_cache == null) agree_cache = agreeSetup();
    const kp = &agree_cache.?.kp;
    const sk_noncrt = &agree_cache.?.noncrt;
    var buf: [modulus_sq_bytes + 16]u8 = undefined;
    const bytes = drawToyCiphertext(S, smith, &buf);
    const ct = Ciphertext.fromBytes(kp.public, bytes) catch {
        AgreeMark.mark(.not_a_ciphertext);
        return; // not a well-formed ciphertext under this key; nothing to compare
    };

    var v_crt: Fe = undefined;
    const r_crt = decrypt(&kp.secret, ct, &v_crt);
    var v_noncrt: Fe = undefined;
    const r_noncrt = decrypt(sk_noncrt, ct, &v_noncrt);
    if (r_crt) |_| {
        r_noncrt catch return error.CrtNonCrtDisagree;
        if (!v_crt.eql(v_noncrt)) return error.CrtNonCrtDisagree;
        AgreeMark.mark(.decrypted_both);
    } else |_| {
        if (r_noncrt) |_| return error.CrtNonCrtDisagree else |_| {}
        AgreeMark.mark(.refused_both);
    }
}

// ── encrypt / decrypt round trip and the homomorphisms (driver only) ────────

const RoundTripMark = fz.Marker(enum { roundtrip_ok, add_ok, add_plain_ok, mul_plain_ok });
var rt_key: ?KeyPair = null;

/// `decrypt(encrypt(m)) == m`, `D(c1 + c2) == m1 + m2`, `D(c + m2) == m + m2`,
/// `D(k * c) == k * m` (mod n), at a real 512-bit key (generated once).
fn fuzzRoundTrip(comptime S: type, src: *S, _: std.mem.Allocator) anyerror!void {
    if (rt_key == null) {
        var prng = std.Random.DefaultPrng.init(0x72747269);
        rt_key = @as(KeyPair, undefined);
        try generate(prng.random(), 512, &rt_key.?);
    }
    const kp = &rt_key.?;
    var prng = std.Random.DefaultPrng.init(src.value(u64));
    const random = prng.random();
    const m1v = src.value(u64);
    const m2v = src.value(u64);
    const kv = src.value(u32);
    const m1 = try Fe.fromPrimitive(u64, kp.public.n, m1v);
    const m2 = try Fe.fromPrimitive(u64, kp.public.n, m2v);
    const c1 = try encryptRandom(kp.public, &m1, random);
    const c2 = try encryptRandom(kp.public, &m2, random);

    var out: Fe = undefined;
    try decrypt(&kp.secret, c1, &out);
    if (!out.eql(m1)) return error.RoundTripChanged;
    RoundTripMark.mark(.roundtrip_ok);

    const sum = addCiphertexts(kp.public, c1, c2);
    try decrypt(&kp.secret, sum, &out);
    const want = kp.public.n.add(m1, m2);
    if (!out.eql(want)) return error.AdditiveHomomorphismBroken;
    RoundTripMark.mark(.add_ok);

    const sum_plain = try addPlaintext(kp.public, c1, &m2);
    try decrypt(&kp.secret, sum_plain, &out);
    if (!out.eql(want)) return error.AddPlaintextBroken;
    RoundTripMark.mark(.add_plain_ok);

    const k = try Fe.fromPrimitive(u64, kp.public.n, kv);
    const scaled = try mulPlaintext(kp.public, c1, &k);
    try decrypt(&kp.secret, scaled, &out);
    if (!out.eql(kp.public.n.mul(m1, k))) return error.MulPlaintextBroken;
    RoundTripMark.mark(.mul_plain_ok);
}

test "fuzz driver: PAILLIER_FUZZ (round trip)" {
    // `.scale`: a run is two encryptions, five decryptions and three homomorphic ops at 512 bits.
    try fz.fuzz_driver.run(fuzzRoundTrip, .{ .prefix = "PAILLIER_FUZZ", .name = "paillier-roundtrip", .scale = 20 });
}

test "fuzz harness: paillier round trip, 20 seeds, reaches every outcome" {
    try RoundTripMark.reach(fuzzRoundTrip, "paillier-roundtrip", 20);
}

fn fuzzRoundTripSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzRoundTrip(std.testing.Smith, smith, testing.allocator);
}

test "fuzz: paillier round trip and homomorphisms (Smith replay)" {
    try testing.fuzz({}, fuzzRoundTripSmith, .{});
}

// ── dead-stack secret residue (paillier F2, wave-3 audit) ──────────────────
//
// `probe_stack.zig` in the audit's repro directory (poisoned-stack scan,
// ReleaseFast, 1024-bit key) measured 10 full-value copies of secret-key
// material still readable on the stack after one `decrypt` + `deinit()`
// pair: 1× λ limb image, 2× λ big-endian, 2× μ, 2× dp, 2× dq, 1× 128 B CRT
// block. Traced to `decryptNonCrtX`/`decryptCrtX` taking the whole
// `SecretKey`/`CrtParams` BY VALUE (each call left its own copy in a callee
// frame `deinit()` can never reach) and `montPowSecret` not clearing the
// secret exponent's limb form. Fixed by switching those two helpers to
// pointer parameters and zeroing every remaining secret copy this module's
// own code controls (see `decrypt`, `decryptNonCrtX`, `montPowSecret`).
//
// This regression test is that same probe, kept in-tree. It originally
// confirmed 0 for every pattern the fix targeted EXCEPT `mu`, where exactly
// 1 full copy remained: traced (by reverting the fix locally and
// re-measuring, not by inspection) to `decrypt`'s last line,
// `sk.n.mul(l_fe, sk.mu)` — passing a secret `Fe` (512 B, too large for
// register passing) by value into `std.crypto.ff.Modulus.mul`, whose own
// parameter-passing copy this module had no address to zero.
//
// ✅ CLOSED (paillier F2): `montMulSecret` routes the multiply
// through `montint` instead, and — the part that took a second round to
// find — takes its operands by POINTER, not by value. Passing `sk.mu`
// (still 512 B) by value into `montMulSecret` itself reproduced the exact
// same class of unreachable copy, just relocated to the CALL SITE (an
// ABI-level temporary in `decrypt`'s own frame that neither `decrypt`'s nor
// `montMulSecret`'s own zeroing could name) — measured directly: switching
// `montMulSecret`'s parameters from `Fe` to `*const Fe` took the probe's
// count from 1 to 0, nothing else changed. The general lesson (confirmed
// twice now, once by `bn254`'s `Fr.toBytes` for a branch and once here for
// a copy): a secret value that is ever passed BY VALUE anywhere on its path
// leaves a copy at that call's boundary that the caller cannot reach —
// pointers all the way down, or the copy has to be findable and zeroed at
// the exact frame it lands on.
const stack_probe_region = 1 << 20; // 1 MiB

noinline fn stackProbePaint(pat: u8) void {
    var buf: [stack_probe_region]u8 = undefined;
    @memset(&buf, pat);
    asm volatile (""
        :
        : [p] "r" (&buf),
        : .{ .memory = true });
}

noinline fn stackProbeSnapshot(out: *[stack_probe_region]u8) void {
    var buf: [stack_probe_region]u8 = undefined;
    asm volatile (""
        :
        : [p] "r" (&buf),
        : .{ .memory = true });
    @memcpy(out, &buf);
}

fn stackProbeCount(hay: []const u8, needle: []const u8) usize {
    if (needle.len == 0 or needle.len > hay.len) return 0;
    var n: usize = 0;
    var i: usize = 0;
    while (i + needle.len <= hay.len) : (i += 1) {
        if (std.mem.eql(u8, hay[i..][0..needle.len], needle)) n += 1;
    }
    return n;
}

test "decrypt: no secret full-value copy survives on the dead stack (paillier F2, ReleaseFast only)" {
    if (@import("builtin").mode != .fast) return error.SkipZigTest; // undefined poisoning (ReleaseSafe/Debug) defeats this probe
    var prng = std.Random.DefaultPrng.init(0x57ac4);
    const random = prng.random();
    var kp: KeyPair = undefined;
    try generate(random, 1024, &kp);
    const pk = kp.public;

    // Extract every search pattern BEFORE painting, so the extraction's own
    // callee frames cannot pollute the window (measured mistake, see below).
    var lam_be: [modulus_sq_bytes]u8 = undefined;
    var mu_be: [modulus_bytes]u8 = undefined;
    try kp.secret.lambdaToBytes(&lam_be);
    try kp.secret.muToBytes(&mu_be);
    var lam_raw: [@sizeOf(Fe)]u8 = undefined;
    var mu_raw: [@sizeOf(Fe)]u8 = undefined;
    @memcpy(&lam_raw, std.mem.asBytes(&kp.secret.lambda));
    @memcpy(&mu_raw, std.mem.asBytes(&kp.secret.mu));
    var dp: [modulus_bytes]u8 = undefined;
    var dq: [modulus_bytes]u8 = undefined;
    @memcpy(&dp, &kp.secret.crt.?.dp);
    @memcpy(&dq, &kp.secret.crt.?.dq);
    var crt_raw: [128]u8 = undefined;
    @memcpy(&crt_raw, std.mem.asBytes(&kp.secret.crt.?)[0..128]);

    var pt: [64]u8 = undefined;
    for (&pt, 0..) |*b, i| b.* = @truncate(0xA0 +% i *% 7);
    const m = try Fe.fromBytes(pk.n_sq, &pt, .big);
    const c = try encryptRandom(pk, &m, random);

    const Pattern = struct { name: []const u8, bytes: []const u8, allow: usize };
    // `Fe` holds little-endian u64 limbs, so both the limb image and the
    // big-endian serialization are searched (a big-endian-only search once
    // reported a clean 0 for everything — the probe was blind, not the leak
    // gone).
    const pats = [_]Pattern{
        .{ .name = "lambda (limb image)", .bytes = &lam_raw, .allow = 0 },
        .{ .name = "lambda (big-endian)", .bytes = std.mem.trimStart(u8, &lam_be, "\x00"), .allow = 0 },
        .{ .name = "mu (limb image)", .bytes = &mu_raw, .allow = 0 }, // F2 CLOSED 2026-09-11 -- see the comment block above
        .{ .name = "mu (big-endian)", .bytes = std.mem.trimStart(u8, &mu_be, "\x00"), .allow = 0 },
        .{ .name = "dp (CRT exponent)", .bytes = std.mem.trimStart(u8, &dp, "\x00"), .allow = 0 },
        .{ .name = "dq (CRT exponent)", .bytes = std.mem.trimStart(u8, &dq, "\x00"), .allow = 0 },
        .{ .name = "crt block (first 128 B)", .bytes = &crt_raw, .allow = 0 },
    };

    var image = try testing.allocator.alloc(u8, stack_probe_region);
    defer testing.allocator.free(image);

    stackProbePaint(0x5A);
    var back: Fe = undefined;
    try decrypt(&kp.secret, c, &back);
    std.mem.doNotOptimizeAway(&back);
    kp.secret.deinit();
    stackProbeSnapshot(image[0..stack_probe_region]);

    for (pats) |p| {
        const full_hits = stackProbeCount(image, p.bytes);
        errdefer std.debug.print("paillier F2 probe: {s} — expected <= {d} full-value copies, found {d}\n", .{ p.name, p.allow, full_hits });
        try testing.expect(full_hits <= p.allow);
    }
}

test {
    _ = @import("stackprobe_test.zig");
    _ = @import("mutation_test.zig");
}

// ── whole-module mutation round ─────────────────────────────────

fn leftPad(comptime N: usize, value: []const u8) [N]u8 {
    var out = @as([N]u8, @splat(0));
    @memcpy(out[N - value.len ..], value);
    return out;
}

/// A `std.Random` that replays a fixed byte script (a draw past its end is a test bug).
const ScriptRandom = struct {
    script: []const u8,
    pos: usize = 0,

    fn fill(self: *ScriptRandom, buf: []u8) void {
        for (buf) |*b| {
            b.* = self.script[self.pos];
            self.pos += 1;
        }
    }

    fn random(self: *ScriptRandom) std.Random {
        return std.Random.init(self, fill);
    }
};

test "fromPrimes: the smallest odd prime p = 3 is a valid factor (a factor below 3 is the refusal)" {
    var kp: KeyPair = undefined;
    try fromPrimes(&[_]u8{3}, &[_]u8{5}, &kp); // n = 15, phi = 8
    const m = try Fe.fromPrimitive(u32, kp.public.n_sq, 7);
    var r = try Fe.fromPrimitive(u32, kp.public.n_sq, 2);
    const c = try encrypt(kp.public, &m, &r);
    try testing.expectEqual(@as(u32, 7), try (try decryptTest(&kp.secret, c)).toPrimitive(u32));
}

test "fromPrimes: genuine primes with gcd(n, phi(n)) != 1 are refused (paillier F9)" {
    var kp: KeyPair = undefined;
    try testing.expectError(error.InvalidPrimes, fromPrimes(&[_]u8{5}, &[_]u8{11}, &kp)); // 5 | phi = 40
    try testing.expectError(error.InvalidPrimes, fromPrimes(&[_]u8{3}, &[_]u8{7}, &kp)); // 3 | phi = 12
    try testing.expectError(error.InvalidPrimes, fromPrimes(&[_]u8{7}, &[_]u8{3}, &kp));
}

test "fromPrimes: a multi-limb prime whose low limb is 1 is not mistaken for a tiny one" {
    // p = a * 2^64 + 1 (150 bits, low limb 1) and a 128-bit prime; found offline
    // (Python, 40-round Miller-Rabin), gcd(n, phi(n)) = 1 checked there.
    var p: [19]u8 = undefined;
    var q: [16]u8 = undefined;
    _ = try std.fmt.hexToBytes(&p, "36db56c405fc24dc3407310000000000000001");
    _ = try std.fmt.hexToBytes(&q, "d8e897c06937b7d9d5bdfd50a42c3441");
    var kp: KeyPair = undefined;
    try fromPrimes(&p, &q, &kp);
    const m = try Fe.fromPrimitive(u64, kp.public.n_sq, 0x1122334455667788);
    var r = try Fe.fromPrimitive(u64, kp.public.n_sq, 0x0123456789abcdef);
    const c = try encrypt(kp.public, &m, &r);
    try testing.expectEqual(@as(u64, 0x1122334455667788), try (try decryptTest(&kp.secret, c)).toPrimitive(u64));
}

test "fromPrimes: a product between 2^modulus_bits and 2^(modulus_bits + 64) is Overflow, not a truncated key" {
    // 1031-bit factors: the product (2062 bits) leaves the 32 limbs of n but
    // not the 33rd, which an off-by-one cap would let through (and `n` would
    // then be silently cut to its low 2048 bits).
    var p = @as([129]u8, @splat(0xff));
    p[0] = 0x7f;
    var q = p;
    q[128] = 0xfd;
    var kp: KeyPair = undefined;
    try testing.expectError(error.Overflow, fromPrimes(&p, &q, &kp));
}

test "fromPrimes closeness guard: |p − q| just above 2^(nlen/2 − 100) is accepted" {
    // 256-bit primes with q − p = 2^156 + 240 (n is 512 bits, the bound is
    // 2^156): the exact-boundary test above pins the refusal, this pins the
    // other side, so a guard that is one bit too wide fails. Found offline
    // (Python, 40-round Miller-Rabin), gcd(n, phi(n)) = 1 checked there.
    var p: [32]u8 = undefined;
    var q: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&p, "df283fb15c62f1b70d4ac14be106a7b61d408af499518b7a77e2d6b8b08457cb");
    _ = try std.fmt.hexToBytes(&q, "df283fb15c62f1b70d4ac14bf106a7b61d408af499518b7a77e2d6b8b08458bb");
    var kp: KeyPair = undefined;
    try fromPrimes(&p, &q, &kp);
    try testing.expectEqual(@as(usize, 512), kp.public.n.bits());
}

test "topBitsMatch: a difference in byte 11 (bits 88-95) already prevents a match" {
    var p = @as([16]u8, @splat(0x5a));
    var q = p;
    q[11] ^= 0x01;
    try testing.expect(!montint.prime.topBitsMatch(&p, &q));
    // Past bit 100 nothing matters: bytes 13.. and the low nibble of byte 12.
    q = p;
    q[12] ^= 0x0f;
    q[13] ^= 0xff;
    q[15] ^= 0xff;
    try testing.expect(montint.prime.topBitsMatch(&p, &q));
}

test "generate: n has exactly the requested bits, for every seed and also when bits/2 is not a multiple of 8" {
    inline for (.{ 512, 514, 522 }) |bits| {
        for (0..6) |seed| {
            var prng = std.Random.DefaultPrng.init(0x6269740000 + seed);
            var kp: KeyPair = undefined;
            try generate(prng.random(), bits, &kp);
            try testing.expectEqual(@as(usize, bits), kp.public.n.bits());
            const m = try Fe.fromPrimitive(u32, kp.public.n_sq, 424242);
            const c = try encryptRandom(kp.public, &m, prng.random());
            try testing.expectEqual(@as(u32, 424242), try (try decryptTest(&kp.secret, c)).toPrimitive(u32));
        }
    }
}

test "a key whose n is not a whole number of bytes: byte lengths, encrypt, decrypt and the r draw agree" {
    var kp: KeyPair = undefined;
    try fromPrimes(&[_]u8{41}, &[_]u8{43}, &kp); // n = 1763, 11 bits
    try testing.expectEqual(@as(usize, 11), kp.public.n.bits());
    try testing.expectEqual(@as(usize, 2), kp.public.nByteLen());
    try testing.expectEqual(@as(usize, 2), kp.secret.nByteLen());
    const m = try Fe.fromPrimitive(u32, kp.public.n_sq, 100);
    var r = try Fe.fromPrimitive(u32, kp.public.n_sq, 5);
    const c = try encrypt(kp.public, &m, &r);
    try testing.expectEqual(@as(u32, 100), try (try decryptTest(&kp.secret, c)).toPrimitive(u32));
    var prng = std.Random.DefaultPrng.init(0x0b17);
    // (A random r can share a factor with this tiny n and then has no decryption, so
    // the draw itself is checked: nonzero and below n, over every residue class.)
    for (0..400) |_| {
        const r2 = sampleNonzeroLtN(kp.public, prng.random());
        const v = try r2.toPrimitive(u32);
        try testing.expect(v >= 1 and v < 1763);
    }
}

test "byte loaders ignore leading zero bytes, however many (n, g, lambda, mu, ciphertext)" {
    var prng = std.Random.DefaultPrng.init(0x7a50);
    var kp: KeyPair = undefined;
    try generate(prng.random(), 512, &kp);
    var n_be: [64]u8 = undefined;
    try kp.public.nToBytes(&n_be);
    var g_be: [modulus_sq_bytes]u8 = undefined;
    try kp.public.gToBytes(&g_be);
    var lam_be: [modulus_sq_bytes]u8 = undefined;
    try kp.secret.lambdaToBytes(&lam_be);
    var mu_be: [64]u8 = undefined;
    try kp.secret.muToBytes(&mu_be);
    const m = try Fe.fromPrimitive(u32, kp.public.n_sq, 31337);
    const c = try encryptRandom(kp.public, &m, prng.random());
    var c_be: [modulus_sq_bytes]u8 = undefined;
    try c.toBytes(&c_be);

    const n_pad = leftPad(modulus_bytes + 40, &n_be); // longer than any n: only trimming makes it fit
    const g_pad = leftPad(modulus_sq_bytes + 40, &g_be);
    const lam_pad = leftPad(modulus_sq_bytes + 40, &lam_be);
    const mu_pad = leftPad(modulus_bytes + 40, &mu_be);
    const c_pad = leftPad(modulus_sq_bytes + 40, &c_be);

    const pk = try PublicKey.fromBytes(&n_pad, &g_pad);
    try testing.expect(pk.g.eql(kp.public.g));
    try testing.expectEqual(@as(usize, 512), pk.n.bits());
    const pk_std = try PublicKey.fromBytes(&n_pad, null);
    try testing.expect(pk_std.g.eql(kp.public.g));

    var sk: SecretKey = undefined;
    try SecretKey.fromBytes(&n_pad, &lam_pad, &mu_pad, &sk);
    const c2 = try Ciphertext.fromBytes(pk, &c_pad);
    try testing.expect(c2.c.eql(c.c));
    try testing.expectEqual(@as(u32, 31337), try (try decryptTest(&sk, c2)).toPrimitive(u32));
}

test "SecretKey.fromBytes: lambda is canonical mod n² (above n accepted, n² refused), mu mod n (n refused)" {
    // Toy key n = 187, n² = 34969 = 0x8899.
    _ = try SecretKey.fromBytesImpl(&kat_n, &[_]u8{188}, &kat_mu, .unchecked);
    try testing.expectError(error.InvalidPrivateKey, SecretKey.fromBytesImpl(&kat_n, &[_]u8{ 0x88, 0x99 }, &kat_mu, .unchecked));
    _ = try SecretKey.fromBytesImpl(&kat_n, &kat_lambda, &[_]u8{186}, .unchecked);
    try testing.expectError(error.InvalidPrivateKey, SecretKey.fromBytesImpl(&kat_n, &kat_lambda, &[_]u8{187}, .unchecked));
}

test "decrypt refuses everything under a key with lambda = 0, instead of answering 0" {
    var sk = try SecretKey.fromBytesImpl(&kat_n, &[_]u8{0}, &kat_mu, .unchecked);
    var out: Fe = undefined;
    for ([_]u32{ 1, 5, 100 }) |v| {
        const c = Ciphertext{ .c = try Fe.fromPrimitive(u32, sk.n_sq, v) };
        try testing.expectError(error.InvalidCiphertext, decrypt(&sk, c, &out));
    }
}

test "sampleNonzeroLtN redraws a draw equal to n and a draw equal to zero" {
    var kp: KeyPair = undefined;
    try fromPrimes(&kat_p, &kat_q, &kp); // n = 187: one byte, no masking
    var s: ScriptRandom = .{ .script = &[_]u8{ 187, 0, 5 } };
    const r = sampleNonzeroLtN(kp.public, s.random());
    try testing.expectEqual(@as(u32, 5), try r.toPrimitive(u32));
    try testing.expectEqual(@as(usize, 3), s.pos);
}

test "bytesModCt equals % for every sieve prime, at the step bounds and on random candidates" {
    var prng = std.Random.DefaultPrng.init(0x51e7e);
    const rnd = prng.random();
    var buf: [modulus_bytes / 2]u8 = undefined;
    for (0..64) |round| {
        switch (round) {
            0 => @memset(&buf, 0xff),
            1 => @memset(&buf, 0),
            else => rnd.bytes(&buf),
        }
        for (montint.prime.sieve_primes, montint.prime.sieve_reciprocals) |sp, m| {
            var want: u64 = 0;
            for (buf) |b| want = @intCast(((@as(u128, want) << 8) | b) % sp);
            try testing.expectEqual(want, montint.prime.bytesModCt(&buf, sp, m));
        }
    }
}

test "pack/unpack: round trip, component-wise homomorphic add and scalar multiply, and the refusals" {
    var prng = std.Random.DefaultPrng.init(0xbac);
    const rnd = prng.random();
    var kp: KeyPair = undefined;
    try generate(rnd, 512, &kp);
    defer kp.secret.deinit();
    const pk = kp.public;
    const cap = packCapacity(pk, 40);
    try testing.expectEqual(@as(usize, 511 / 40), cap);
    var a: [64]u64 = undefined;
    var b: [64]u64 = undefined;
    const k = @min(cap, a.len);
    for (a[0..k], b[0..k]) |*x, *y| {
        x.* = rnd.int(u32);
        y.* = rnd.int(u32);
    }
    const ma = try packTest(pk, a[0..k], 40);
    const mb = try packTest(pk, b[0..k], 40);
    var back: [64]u64 = undefined;
    try unpack(pk, &ma, 40, back[0..k]);
    try testing.expectEqualSlices(u64, a[0..k], back[0..k]);
    const ca = try encryptRandom(pk, &ma, rnd);
    const cb = try encryptRandom(pk, &mb, rnd);
    var m: Fe = undefined;
    try decrypt(&kp.secret, addCiphertexts(pk, ca, cb), &m);
    try unpack(pk, &m, 40, back[0..k]);
    for (a[0..k], b[0..k], back[0..k]) |x, y, z| try testing.expectEqual(x + y, z);
    const three = try Fe.fromPrimitive(u64, pk.n, 3);
    try decrypt(&kp.secret, try mulPlaintext(pk, ca, &three), &m);
    try unpack(pk, &m, 40, back[0..k]);
    for (a[0..k], back[0..k]) |x, z| try testing.expectEqual(3 * x, z);
    // Full-width components.
    const full = [_]u64{ std.math.maxInt(u64), 0, 0x8000_0000_0000_0001 };
    if (packCapacity(pk, 64) >= full.len) {
        const mf = try packTest(pk, &full, 64);
        var fb: [3]u64 = undefined;
        try unpack(pk, &mf, 64, &fb);
        try testing.expectEqualSlices(u64, &full, &fb);
    }
    try testing.expectError(error.InvalidComponentBits, packTest(pk, a[0..1], 0));
    try testing.expectError(error.InvalidComponentBits, packTest(pk, a[0..1], 65));
    try testing.expectError(error.ValueTooLarge, packTest(pk, &.{1 << 40}, 40));
    var many: [4096]u64 = @splat(0);
    try testing.expectError(error.TooManyComponents, packTest(pk, many[0 .. cap + 1], 40));
    try testing.expectError(error.TooManyComponents, unpack(pk, &ma, 40, many[0 .. cap + 1]));
    try testing.expectEqual(@as(usize, 0), packCapacity(pk, 0));
}

// ── golden primes (2026-12-04): `generatePrime` from a fixed seed is pinned bit for bit, so
// moving the prime-candidate toolkit into `montint.prime` cannot change what a seed produces.

fn goldenPrimeHex(seed: u64, prime_bits: usize, comptime len: usize) [2 * len]u8 {
    var prng = std.Random.DefaultPrng.init(seed);
    var out: [len]u8 = undefined;
    generatePrime(prng.random(), prime_bits, &out);
    return std.fmt.bytesToHex(out, .lower);
}

test "golden: generatePrime from a fixed seed is bit-identical" {
    try testing.expectEqualStrings("e55b609ae7f557b02db4a5735c02baf6a7305945acc87af290d12f68c394093b", &goldenPrimeHex(0x7001, 256, 32));
    try testing.expectEqualStrings("d3136a09337b102f801417a082fe53beb08b485086987659fc684cdf3b0909dbe74248f8f27ae885d8693c664aa244dc5d8850df8d99d766fe584062ae6dd34f", &goldenPrimeHex(0x7002, 512, 64));
    try testing.expectEqualStrings("035a38a302e078d61d6ab7606251e61ce97807dfc1d76731f151e499ddc8fb65", &goldenPrimeHex(0x7003, 250, 32));
}

test "golden: factorIsPrime verdicts on known primes and composites (sieve + Miller-Rabin path)" {
    var prng = std.Random.DefaultPrng.init(0x7004);
    var p: [32]u8 = undefined;
    generatePrime(prng.random(), 256, &p);
    try testing.expect(factorIsPrime(&p));
    var c = p;
    var composites: usize = 0;
    for (0..8) |i| {
        c[31] = p[31] +% @as(u8, @intCast(2 * (i + 1)));
        if (!factorIsPrime(&c)) composites += 1;
    }
    try testing.expect(composites >= 6);
}

test "generatePrime runs all mr_rounds Miller-Rabin rounds on the prime it keeps (one witness draw per round)" {
    // Delta mutation audit 2026-12-04: `mr_rounds` passed on to `montint.prime.generate` as 1 changed no verdict a
    // test could see. The first candidate offered is a known 256-bit prime (independently checked with Miller-Rabin
    // over 42 bases), so the search keeps it and draws once for it, then once per round (`witness`, no retry loop).
    const Counting = struct {
        prng: std.Random.DefaultPrng,
        first: [32]u8,
        fills: usize = 0,
        fn fill(ptr: *anyopaque, buf: []u8) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.fills += 1;
            if (self.fills == 1) {
                @memcpy(buf, &self.first);
            } else {
                self.prng.random().bytes(buf);
            }
        }
    };
    var c: Counting = .{ .prng = std.Random.DefaultPrng.init(0x7010), .first = undefined };
    _ = try std.fmt.hexToBytes(&c.first, "e55b609ae7f557b02db4a5735c02baf6a7305945acc87af290d12f68c394093b");
    var out: [32]u8 = undefined;
    generatePrime(.{ .ptr = &c, .fillFn = Counting.fill }, 256, &out);
    try testing.expectEqualSlices(u8, &c.first, &out);
    try testing.expectEqual(@as(usize, 1 + mr_rounds), c.fills);
}

// ── no-panic sweep (2026-12-22): caller mistakes are errors ───────────────

test "sweep: encrypt consumes r, so the same variable cannot blind two plaintexts" {
    var kp: KeyPair = undefined;
    try fromPrimes(&kat_p, &kat_q, &kp);
    const m1 = try Fe.fromPrimitive(u32, kp.public.n_sq, 5);
    const m2 = try Fe.fromPrimitive(u32, kp.public.n_sq, 9);
    var r = try Fe.fromPrimitive(u32, kp.public.n_sq, 3);
    const c = try encrypt(kp.public, &m1, &r);
    try testing.expectEqual(@as(u32, 28873), try c.c.toPrimitive(u32)); // the phe vector, unchanged
    try testing.expect(r.isZero());
    try testing.expectError(error.InvalidRandomness, encrypt(kp.public, &m2, &r));

    // A refused call consumes it too.
    var big = try Fe.fromPrimitive(u32, kp.public.n_sq, 190);
    try testing.expectError(error.InvalidRandomness, encrypt(kp.public, &m1, &big));
    try testing.expect(big.isZero());
}

test "sweep: encrypt refuses r >= n: r = n is a zero, r = n + 1 gives a ciphertext readable without the key" {
    var kp: KeyPair = undefined;
    try fromPrimes(&kat_p, &kat_q, &kp);
    const m = try Fe.fromPrimitive(u32, kp.public.n_sq, 7);
    for ([_]u32{ 187, 188, 189, 374, 34968 }) |v| {
        var r = try Fe.fromPrimitive(u32, kp.public.n_sq, v);
        try testing.expectError(error.InvalidRandomness, encrypt(kp.public, &m, &r));
    }
    var last = try Fe.fromPrimitive(u32, kp.public.n_sq, 186); // n - 1 is the largest r
    const c = try encrypt(kp.public, &m, &last);
    try testing.expectEqual(@as(u32, 7), try (try decryptTest(&kp.secret, c)).toPrimitive(u32));
}

test "sweep: unpack refuses a plaintext that is not below n, however wide" {
    var prng = std.Random.DefaultPrng.init(0x756e7061);
    var kp: KeyPair = undefined;
    try generate(prng.random(), 512, &kp);
    const pk = kp.public;
    var out: [4]u64 = undefined;
    // n² - 1 (1024 bits), n itself, and n - 1, the largest plaintext.
    const minus_one = pk.n_sq.sub(pk.n_sq.zero, pk.n_sq.one());
    try testing.expectError(error.PlaintextTooLarge, unpack(pk, &minus_one, 40, &out));
    const n_fe = nAsFeModNsq(pk.n, pk.n_sq);
    try testing.expectError(error.PlaintextTooLarge, unpack(pk, &n_fe, 40, &out));
    const largest = pk.n_sq.sub(n_fe, pk.n_sq.one());
    try unpack(pk, &largest, 40, &out);
    try testing.expectEqual(feToElem(&largest)[0] & ((1 << 40) - 1), out[0]);

    // Wider than the 2048 bits of any n: a value of a full-size n_sq.
    const wide_n: [modulus_bytes]u8 = @splat(0xff);
    const wide = try PublicKey.fromBytes(&wide_n, null);
    const huge = wide.n_sq.sub(wide.n_sq.zero, wide.n_sq.one());
    try testing.expectError(error.PlaintextTooLarge, unpack(wide, &huge, 40, &out));
    try testing.expectError(error.PlaintextTooLarge, unpack(pk, &huge, 40, &out));
}

test "sweep: the signed helpers refuse a value left in Montgomery form" {
    const pk = try PublicKey.fromBytesImpl(&kat_n, null, .unchecked);
    var x = try Fe.fromPrimitive(u32, pk.n_sq, 5);
    try pk.n_sq.toMontgomery(&x);
    try testing.expectError(error.Overflow, fromSignedTest(pk, false, &x));
    try testing.expectError(error.Overflow, toSignedTest(pk, &x));
}
