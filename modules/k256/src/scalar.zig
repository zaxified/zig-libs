// SPDX-License-Identifier: MIT

//! scalar — the secp256k1 scalar field (arithmetic mod the group order
//! `n = 2^256 − 432420386565659656852420866394968145599`), plus the **GLV
//! balanced-length decomposition** the gated variable-base scalarmul builds on.
//!
//! ## Scope / dedup: the scalar field is re-exported from std, on purpose
//!
//! k256's reason to exist is the *field* and *group* arithmetic hot path (the
//! ~hundreds of base-field multiplies per scalar multiply), which it accelerates
//! with the special-prime reduction + `MULX/ADX` core + GLV. Scalar-field
//! arithmetic mod `n` is a negligible slice of an ECDSA/Schnorr operation (a
//! handful of `mul`/`add`/`invert` mod `n` per signature vs. the point multiply's
//! field-op storm), and `n` has no exploitable special form — so accelerating it
//! would be effort with no measurable payoff. k256 therefore re-exports std's
//! constant-time scalar field verbatim and spends its complexity budget where the
//! cost is. This is a deliberate scope decision, documented in `SPEC.md`.
//!
//! What IS k256's own here: the GLV decomposition `splitScalar` (the endomorphism
//! `λ`, `β`, and the decomposition lattice basis), tested byte-exact against
//! std's `Endormorphism.splitScalar`. The gated GLV scalarmul (`group.mulPublicGlv`)
//! consumes it, and `invert`, the constant-time safegcd inverse (`modinv.zig`)
//! that replaces std's slower `Scalar.invert` on this module's own paths.

const std = @import("std");
const math = std.math;

/// The secp256k1 scalar field, re-exported from std (see the scope note above).
pub const scalar = std.crypto.ecc.Secp256k1.scalar;
pub const Scalar = scalar.Scalar;
pub const CompressedScalar = scalar.CompressedScalar;

/// The scalar field (group) order `n`.
pub const field_order: u256 = scalar.field_order;

const Safegcd = @import("modinv.zig").Safegcd(field_order);

/// `s⁻¹ mod n` (`0` for `0`), constant time in `s`: the safegcd inverse of
/// `modinv.zig`, ≈ 3 µs against ≈ 40 µs for std's `Scalar.invert`. The
/// scalar type stays std's, so this is a free function, not a method.
pub fn invert(s: Scalar) Scalar {
    // std's field elements are Montgomery limbs (value·R, R = 2^256). One
    // Montgomery product by {1,0,0,0} (the value 1/R) yields the plain limbs;
    // one by R mod n takes the plain inverse back. No byte round trip: std's
    // `fromBytes` branches on its canonical verdict, which ctgrind would
    // count against the secret input.
    const Fe = @TypeOf(s.fe);
    const to_plain = Fe{ .limbs = .{ 1, 0, 0, 0 } };
    const r_mod_n = comptime Fe.fromInt(0 -% field_order) catch unreachable;
    const plain: [4]u64 = s.fe.mul(to_plain).limbs;
    return .{ .fe = (Fe{ .limbs = Safegcd.invert(plain) }).mul(r_mod_n) };
}

/// `s⁻¹ mod n` (`0` for `0`) for a PUBLIC scalar — VARIABLE-TIME: the
/// safegcd of `field.Safegcd62` over `n` (libsecp256k1's
/// `secp256k1_scalar_inverse_var`). The ECDSA verifier's `s⁻¹` and the
/// recovery's `r⁻¹` are what it is for; never a nonce or a key (`invert`).
pub fn invertPublic(s: Scalar) Scalar {
    const Fe = @TypeOf(s.fe);
    const to_plain = Fe{ .limbs = .{ 1, 0, 0, 0 } };
    const r_mod_n = comptime Fe.fromInt(0 -% field_order) catch unreachable;
    const plain: [4]u64 = s.fe.mul(to_plain).limbs;
    var v: u256 = 0;
    for (plain, 0..) |l, i| v |= @as(u256, l) << @intCast(64 * i);
    const inv = SafegcdVarN.inverse(v);
    var limbs: [4]u64 = undefined;
    for (&limbs, 0..) |*l, i| l.* = @truncate(inv >> @intCast(64 * i));
    return .{ .fe = (Fe{ .limbs = limbs }).mul(r_mod_n) };
}

/// libsecp256k1's `secp256k1_const_modinfo_scalar` limbs for `n`.
const SafegcdVarN = @import("field.zig").Safegcd62(field_order, .{ 0x3FD25E8CD0364141, 0x2ABB739ABD2280EE, -0x15, 0, 256 });

test "invertPublic == invert (constant-time) on edges and random scalars; modulus_inv62 is libsecp256k1's" {
    try std.testing.expectEqual(@as(u64, 0x34F20099AA774EC1), SafegcdVarN.modulus_inv62);
    var prng = std.Random.DefaultPrng.init(0x1a7e_5ca1);
    const rand = prng.random();
    const edges = [_]u256{ 0, 1, 2, 3, field_order - 1, field_order - 2, field_order >> 1, 1 << 128, (1 << 255) - 1, lambda };
    const rounds: usize = if (@import("builtin").mode == .debug) 500 else 20_000;
    for (0..edges.len + rounds) |i| {
        var v: u256 = if (i < edges.len) edges[i] else rand.int(u256);
        if (i >= edges.len and i % 3 == 1) v = rand.int(u64);
        if (i >= edges.len and i % 3 == 2) v = field_order - 1 - rand.int(u128);
        if (v >= field_order) v -= field_order;
        var b: [32]u8 = undefined;
        std.mem.writeInt(u256, &b, v, .big);
        const sc = try Scalar.fromBytes(b, .big);
        const want = invert(sc).toBytes(.big);
        const got = invertPublic(sc).toBytes(.big);
        try std.testing.expectEqualSlices(u8, &want, &got);
        if (v != 0) try std.testing.expect(invertPublic(sc).mul(sc).equivalent(Scalar.one));
    }
}

// ── GLV endomorphism constants ──────────────────────────────────────────────
//
// secp256k1 admits the efficiently-computable endomorphism φ(x, y) = (β·x, y),
// which acts on the prime-order subgroup as multiplication by λ (a cube root of
// 1 mod n). `λ`, `β`, and the short lattice basis {(a1,b1),(a2,b2)} of the
// kernel of (k1, k2) ↦ k1 + k2·λ (mod n) are the standard secp256k1 GLV
// constants (Guide to ECC §3.5; the exact integers below match std's
// `Endormorphism`). The decomposition writes any k as k = k1 + k2·λ with both
// |k1|, |k2| ≈ √n (~128-bit), halving the scalar multiply's doublings.

/// `λ`: the eigenvalue of the endomorphism on the prime-order subgroup.
pub const lambda: u256 = 37718080363155996902926221483475020450927657555482586988616620542887997980018;

/// `β`: the field constant with φ(x, y) = (β·x, y). (A nontrivial cube root of
/// 1 in the base field.)
pub const beta: u256 = 55594575648329892869085402983802832744385952214688224221778511981742606582254;

// Rounded-division multipliers g1 = round(2^384·b2/n), g2 = round(2^384·b1/n),
// and the negated basis components -b1, -b2 (mod n) — the exact split constants.
pub const glv_g1: u256 = 21949224512762693861512883645436906316123769664773102907882521278123970637873;
pub const glv_g2: u256 = 103246583619904461035481197785446227098457807945486720222659797044629401272177;
const glv_b1_neg: u256 = 303414439467246543595250775667605759171;
const glv_b2_neg: u256 = field_order - 64502973549206556628585045361533709077;

/// A balanced GLV split: `k ≡ r1 + r2·λ (mod n)`, both `|r1|, |r2| ≈ √n`. Bytes
/// are in the requested endianness (as std returns them).
pub const SplitScalar = struct {
    r1: CompressedScalar,
    r2: CompressedScalar,
};

/// Compute the balanced GLV decomposition of a scalar `k`: returns `(r1, r2)`
/// with `k ≡ r1 + r2·λ (mod n)`. This is k256's own reference implementation of
/// the lattice split (constants documented above); the gated
/// `group.mulPublicGlv` uses it, and `oracle_test.zig` pins it byte-exact
/// against std's `Endormorphism.splitScalar`.
///
/// Mirrors the classic rounded-lattice method: `c_i = round(k·g_i / 2^384)`
/// (via a shift plus the rounding bit), then `r2 = c1·(−b1) + c2·(−b2)` and
/// `r1 = k − r2·λ`, all mod `n`.
pub fn splitScalar(s: CompressedScalar, endian: std.builtin.Endian) error{NonCanonical}!SplitScalar {
    const b1_neg_s = leBytes(glv_b1_neg);
    const b2_neg_s = leBytes(glv_b2_neg);
    const lambda_s = leBytes(lambda);

    const k = std.mem.readInt(u256, &s, endian);

    // c_i = round(k·g_i / 2^384): high 128 bits of the 512-bit product, plus the
    // bit just below the truncation point (round-to-nearest).
    const t1 = math.mulWide(u256, k, glv_g1);
    const t2 = math.mulWide(u256, k, glv_g2);
    const c1: u256 = @as(u256, @truncate(t1 >> 384)) + @as(u1, @truncate(t1 >> 383));
    const c2: u256 = @as(u256, @truncate(t2 >> 384)) + @as(u1, @truncate(t2 >> 383));

    // r2 = c1·(−b1) + c2·(−b2)  (mod n)
    const c1x = try scalar.mul(leBytes(c1), b1_neg_s, .little);
    const c2x = try scalar.mul(leBytes(c2), b2_neg_s, .little);
    const r2_le = try scalar.add(c1x, c2x, .little);

    // r1 = k − r2·λ  (mod n)
    var r1_le = try scalar.mul(r2_le, lambda_s, .little);
    r1_le = try scalar.sub(leBytes(k), r1_le, .little);

    return .{
        .r1 = if (endian == .little) r1_le else orderSwap(r1_le),
        .r2 = if (endian == .little) r2_le else orderSwap(r2_le),
    };
}

inline fn leBytes(x: u256) [32]u8 {
    var b: [32]u8 = undefined;
    std.mem.writeInt(u256, &b, x, .little);
    return b;
}

inline fn orderSwap(s: [32]u8) [32]u8 {
    var t = s;
    for (s, 0..) |x, i| t[t.len - 1 - i] = x;
    return t;
}

// ── tests: GLV decomposition vs std + reconstruction ────────────────────────

const StdEndo = std.crypto.ecc.Secp256k1.Endomorphism;

test "GLV eigenvalue λ is a nontrivial cube root of 1 mod n" {
    // λ ≠ 1 and λ³ ≡ 1 (mod n): the endomorphism has order 3 on the subgroup.
    // (std's λ/β are private; the splitScalar differential below transitively
    // pins λ to std's, and the β endomorphism is checked in group.zig.)
    const one = Scalar.one;
    const lam = Scalar.fromBytes(leBytes(lambda), .little) catch unreachable;
    try std.testing.expect(!lam.equivalent(one));
    try std.testing.expect(lam.mul(lam).mul(lam).equivalent(one));
}

test "splitScalar byte-exact vs std + reconstructs k = r1 + r2·λ (mod n)" {
    var prng = std.Random.DefaultPrng.init(0x6417_1A3B);
    const rand = prng.random();
    const lambda_s = leBytes(lambda);
    var i: usize = 0;
    while (i < 3000) : (i += 1) {
        var kb: [32]u8 = undefined;
        rand.bytes(&kb);
        const k = Scalar.fromBytes(kb, .little) catch continue;

        const got = try splitScalar(kb, .little);
        const want = try StdEndo.splitScalar(kb, .little);
        try std.testing.expectEqualSlices(u8, &want.r1, &got.r1);
        try std.testing.expectEqualSlices(u8, &want.r2, &got.r2);

        // Reconstruction: r1 + r2·λ ≡ k (mod n).
        const r1 = Scalar.fromBytes(got.r1, .little) catch unreachable;
        const r2 = Scalar.fromBytes(got.r2, .little) catch unreachable;
        const recon = r1.add(r2.mul(Scalar.fromBytes(lambda_s, .little) catch unreachable));
        try std.testing.expect(recon.equivalent(k));
    }
}

test "invert: safegcd == std's Scalar.invert on edges and random values" {
    var prng = std.Random.DefaultPrng.init(0x256_1);
    const r = prng.random();
    const n = field_order;
    const edges = [_]u256{ 0, 1, 2, n - 1, n - 2, n >> 1, (n >> 1) + 1, 1 << 64, 1 << 128, 1 << 192, 1 << 255, (1 << 255) - 1, (1 << 128) - 1, n - (1 << 128) };
    for (edges) |x| {
        var b: CompressedScalar = undefined;
        std.mem.writeInt(u256, &b, x, .big);
        const s = try Scalar.fromBytes(b, .big);
        try std.testing.expectEqualSlices(u8, &s.invert().toBytes(.big), &invert(s).toBytes(.big));
    }
    for (0..300) |_| {
        var b: [64]u8 = undefined;
        r.bytes(&b);
        const s = Scalar.fromBytes64(b, .little);
        try std.testing.expectEqualSlices(u8, &s.invert().toBytes(.big), &invert(s).toBytes(.big));
    }
}

test "bench scalar invert: safegcd vs std, interleaved (opt-in via K256_BENCH)" {
    if (@import("builtin").target.os.tag != .linux or std.testing.environ.getPosix("K256_BENCH") == null) return error.SkipZigTest;
    const n = 2000;
    var a = Scalar.fromBytes64(@as([64]u8, @splat(0x5a)), .little);
    var best_g: u64 = std.math.maxInt(u64);
    var best_f: u64 = std.math.maxInt(u64);
    for (0..7) |_| {
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
        var t0 = @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
        for (0..n) |_| a = invert(a);
        _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
        var t1 = @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
        best_g = @min(best_g, t1 - t0);
        t0 = t1;
        for (0..n) |_| a = a.invert();
        _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
        t1 = @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
        best_f = @min(best_f, t1 - t0);
    }
    std.mem.doNotOptimizeAway(&a);
    std.debug.print("\nscalar invert: safegcd {d:.2} us, std {d:.2} us (best of 7 x {d})\n", .{ @as(f64, @floatFromInt(best_g)) / n / 1000.0, @as(f64, @floatFromInt(best_f)) / n / 1000.0, n });
}
