// SPDX-License-Identifier: MIT

//! Pieces every cggmp24 proof shares: the verifier's ring-Pedersen parameters (`Aux`,
//! the crate's `paillier_zk::Aux`), secp256k1 points and scalars as the crate encodes
//! them, the signed-integer → scalar map, the range checks of the spec's "Upper bounds
//! on proof values", and the prover's own nonce sampling.

const std = @import("std");
const num = @import("num.zig");
const encode = @import("encode.zig");
const params = @import("params.zig");
const hashrng = @import("hashrng.zig");
const Int = num.Int;
const Dm = num.Dm;
const Elem = num.Elem;
const Encoder = encode.Encoder;
/// The sibling's point, not std's: std's constant-time table select becomes a branch on a
/// nibble of the secret scalar in builds for baseline x86_64. Its scalars are std's.
pub const Secp256k1 = @import("k256").Secp256k1;
pub const Fq = Secp256k1.scalar.Scalar;

/// Dead-stack burn of every proof's prove entry point (CONVENTIONS §2.1.1 D3) and of the
/// parties that run proofs. The deepest such call reaches 162 KiB (`refresh.Party.round3`,
/// ReleaseFast, x86_64, 2026-12-13, measured with the burns off). Checked by the dead-stack
/// probes (`stackprobe_test.zig`, `stackprobe_protocol_test.zig`).
pub const prove_stack_burn = 512 * 1024;

/// The same for the entry points with scalar and point work only (keygen, the share refresh,
/// the Feldman resharing, the dealer, the storage codecs): measured up to 31 KiB
/// (a `k256` point multiplication burns 16 KiB of its own).
pub const point_stack_burn = 64 * 1024;

pub const ProveError = error{
    /// A witness or input outside the range the proof is defined for.
    InvalidInput,
    /// The verifier's parameters are unusable (even, too small, not units).
    InvalidParams,
};

/// Marks `*x`, computed from secrets but public by the protocol (it is about to be sent, or
/// is `N = p·q`), as defined for ctgrind: a branch on it afterwards is not a leak. Call it
/// only on a finished value the party publishes. A no-op without `-fvalgrind`.
pub inline fn declassify(x: anytype) void {
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(x));
}

// ── ring-Pedersen parameters ───────────────────────────────────────────────────────

/// The verifier's ring-Pedersen parameters `(N̂, s, t)` (crate `paillier_zk::Aux`).
pub const Aux = struct {
    hat_n: Dm,
    hat_n_int: Int,
    s: Elem,
    t: Elem,
    s_int: Int,
    t_int: Int,

    /// From public values. Requires an odd `N̂` of 3071–3072 bits and `s, t ∈ Z*_N̂`
    /// (the crate's Πprm verifier checks the latter; every other proof exponentiates by
    /// negative values, which needs units).
    pub fn init(hat_n: *const Int, s: *const Int, t: *const Int) ProveError!Aux {
        if (!num.inModulusRange(hat_n)) return error.InvalidParams;
        const ne = hat_n.toElem() catch return error.InvalidParams;
        const m = Dm.fromLimbsPublic(&ne) catch return error.InvalidParams;
        if (!num.inMultGroup(&m, s) or !num.inMultGroup(&m, t)) return error.InvalidParams;
        return .{
            .hat_n = m,
            .hat_n_int = hat_n.*,
            .s = s.toElem() catch unreachable,
            .t = t.toElem() catch unreachable,
            .s_int = s.*,
            .t_int = t.*,
        };
    }

    /// `inline_struct!("paillier_zk.aux" { s, t, rsa_modulo })` with Integer fields.
    pub fn encode(self: *const Aux, e: Encoder) void {
        e.leaf("s");
        e.int(&self.s_int);
        e.leaf("t");
        e.int(&self.t_int);
        e.leaf("rsa_modulo");
        e.int(&self.hat_n_int);
        e.structEnd(3, "paillier_zk.aux");
    }

    /// `s^x · t^y mod N̂` for PUBLIC signed exponents (verifier).
    pub fn combinePublic(self: *const Aux, x: *const Int, y: *const Int) num.Error!Elem {
        const a = try num.powPublic(&self.hat_n, &self.s, x);
        const b = try num.powPublic(&self.hat_n, &self.t, y);
        return self.hat_n.mul(&a, &b);
    }

    /// `s^x · t^y mod N̂` for SECRET signed exponents, `|x| < 2^xbits`, `|y| < 2^ybits`
    /// (public bounds). Constant time.
    /// `error.InvalidParams` if `s` or `t` is not a unit (`init` guarantees they are).
    pub fn combineSecret(self: *const Aux, x: *const Int, xbits: usize, y: *const Int, ybits: usize) ProveError!Elem {
        var a = num.powSecret(&self.hat_n, &self.s, x, xbits) catch return error.InvalidParams;
        defer std.crypto.secureZero(u64, &a);
        var b = num.powSecret(&self.hat_n, &self.t, y, ybits) catch return error.InvalidParams;
        defer std.crypto.secureZero(u64, &b);
        return self.hat_n.mul(&a, &b);
    }

    /// Whether `x ∈ Z*_N̂` (public).
    pub fn inMultGroup(self: *const Aux, x: *const Int) bool {
        return num.inMultGroup(&self.hat_n, x);
    }
};

/// The modulus `n` (a peer's `N` or `N̂`) as a `Dm`, or null unless `num.inModulusRange(n)`
/// (odd, 3071..3072 bits; the crate's `validate_public_paillier_in_range`). The one gate of
/// Πmod and Πprm.
pub fn modulusDm(n: *const Int) ?Dm {
    if (!num.inModulusRange(n)) return null;
    const ne = n.toElem() catch return null;
    return Dm.fromLimbsPublic(&ne) catch null;
}

/// Largest `ℓ`, `ε`, `ℓ'` (and their sums with ε) the proofs accept: keeps every `2^k`
/// below `Int`'s width (`Int.pow2`) and every product of a range with a 3072-bit modulus
/// inside it. The `Security` structs are runtime values, so each proof checks its own at
/// its prove/verify entry. The defaults (ℓ 256, ε 512, ℓ' 1280) are far below.
pub const max_security_bits: usize = 2048;

/// Whether every part and their sum is at most `max_sum`.
pub fn securityOk(parts: []const usize, max_sum: usize) bool {
    var sum: usize = 0;
    for (parts) |p| {
        if (p > max_sum) return false;
        sum += p;
    }
    return sum <= max_sum;
}

// ── secp256k1 as generic-ec encodes it ─────────────────────────────────────────────

pub const identity_sec1: [33]u8 = @splat(0);

/// A point from its 33-byte compressed SEC1 form; 33 zero bytes is the identity (as
/// `generic_ec` encodes it).
pub fn pointFromSec1(b: *const [33]u8) error{InvalidPoint}!Secp256k1 {
    if (std.mem.allEqual(u8, b, 0)) return Secp256k1.identityElement;
    return Secp256k1.fromSec1(b) catch error.InvalidPoint;
}

pub fn isIdentity(p: Secp256k1) bool {
    p.rejectIdentity() catch return true;
    return false;
}

/// Compressed SEC1 with the identity as 33 zero bytes.
pub fn toSec1(p: Secp256k1) [33]u8 {
    if (isIdentity(p)) return identity_sec1;
    return p.toCompressedSec1();
}

/// `p · s` for a SECRET scalar (constant time); the identity when the product is.
pub fn mulSecret(p: Secp256k1, s: *const [32]u8) Secp256k1 {
    if (isIdentity(p)) return Secp256k1.identityElement;
    var out: Secp256k1 = undefined;
    p.mulInto(&out, s, .big) catch return Secp256k1.identityElement; // by pointer: no copy of `s` here
    return out;
}

/// `p · s` for a PUBLIC scalar (variable time).
pub fn mulPublic(p: Secp256k1, s: *const [32]u8) Secp256k1 {
    if (isIdentity(p) or std.mem.allEqual(u8, s, 0)) return Secp256k1.identityElement;
    return p.mulPublic(s.*, .big) catch Secp256k1.identityElement;
}

pub fn pointEql(a: Secp256k1, b: Secp256k1) bool {
    return std.mem.eql(u8, &toSec1(a), &toSec1(b));
}

fn qModulus() Dm {
    return Dm.fromBytesBEPublic(&params.q_be) catch unreachable;
}

/// The crate's `IntegerExt::to_scalar`: `|x| mod q`, negated for a negative `x`.
/// Constant time.
pub fn intToScalar(x: *const Int) [32]u8 {
    const q = qModulus();
    var r = num.reduce(&q, x);
    defer std.crypto.secureZero(u64, &r);
    var out: [32]u8 = undefined;
    q.toBytesBE(&r, &out);
    return out;
}

/// A canonical scalar from 32 big-endian bytes (`error.NonCanonical` if ≥ q).
pub fn scalarFromBytes(b: *const [32]u8) error{NonCanonical}!Fq {
    return Fq.fromBytes(b.*, .big) catch error.NonCanonical;
}

// ── range checks (spec "Upper bounds on proof values") ─────────────────────────────

/// The crate's `is_in_half_pm(range)`: `|x| ≤ ⌊range/2⌋`. Public values.
pub fn inHalfPm(x: *const Int, range: *const Int) bool {
    const bound = range.shr1();
    return x.cmpAbs(&bound) != .gt;
}

/// `|x| ≤ bound` for a SECRET `x` (constant time; `bound` public, non-negative).
pub fn absAtMost(x: *const Int, bound: *const Int) bool {
    var a = x.abs();
    defer a.wipe();
    return !bound.lessThan(&a);
}

/// `x` as an `Elem` when `0 ≤ x < m`, constant time up to the verdict.
pub fn elemBelow(m: *const Dm, x: *const Int) ProveError!Elem {
    const e = x.toElem() catch return error.InvalidInput;
    if (Dm.compare(&e, &m.m) != .lt) return error.InvalidInput;
    return e;
}

/// `2^k · m`.
pub fn pow2Times(k: usize, m: *const Int) Int {
    return Int.pow2(k).mul(m);
}

// ── the prover's own sampling (not a KAT path: the fixtures record the nonces) ─────
//
// `random`, here and in every `init` of the module, must be a cryptographically secure
// generator. The samplers redraw until a value fits and do not count the redraws, so a
// constant one can loop forever (`sampleScalar` panics after 100 zero draws); one that
// repeats its output gives away the key share, which nothing here can notice.

/// `from_rng_half_pm(range)` with the prover's randomness. Uniform; rejection sampling
/// whose iteration count depends only on discarded draws.
pub fn sampleHalfPm(random: std.Random, range: *const Int) Int {
    var src: hashrng.RandomSource = .{ .random = random };
    return hashrng.halfPm(&src, range);
}

/// A uniform unit of `Z*_N` with the prover's randomness.
pub fn sampleUnit(random: std.Random, n: *const Dm) Int {
    var src: hashrng.RandomSource = .{ .random = random };
    return hashrng.multGroup(&src, n);
}

/// A uniform non-zero scalar with the prover's randomness (`Scalar::random`).
pub fn sampleScalar(random: std.Random) [32]u8 {
    var src: hashrng.RandomSource = .{ .random = random };
    return hashrng.scalar(&src);
}

/// `HashRng` over a typed seed and the challenge `from_rng_half_pm(q)`.
pub fn challengeQ(comptime T: type, seed: *const T) Int {
    var g = hashrng.HashRng.init(.of(T, seed));
    return hashrng.challengeQ(&g);
}

test "intToScalar reduces signed values like to_scalar" {
    const minus_one = try Int.fromHex("-1");
    const s = intToScalar(&minus_one);
    var want = params.q_be;
    want[31] -= 1;
    try std.testing.expectEqualSlices(u8, &want, &s);
    const big = try Int.fromHex("1" ++ @as([128]u8, @splat('0')));
    const r = intToScalar(&big);
    try std.testing.expect(!std.mem.allEqual(u8, &r, 0));
}

test "Aux.init: N̂ must be odd and 3071..3072 bits (M2)" {
    const one = Int.fromU64(1);
    _ = try Aux.init(&Int.pow2(params.modulus_bits_min - 1).add(&one), &one, &one);
    _ = try Aux.init(&Int.pow2(params.modulus_bits_max - 1).add(&one), &one, &one);
    try std.testing.expectError(error.InvalidParams, Aux.init(&Int.pow2(params.modulus_bits_min - 2).add(&one), &one, &one));
    try std.testing.expectError(error.InvalidParams, Aux.init(&Int.pow2(params.modulus_bits_max).add(&one), &one, &one));
    try std.testing.expectError(error.InvalidParams, Aux.init(&Int.pow2(params.modulus_bits_max - 1), &one, &one));
    try std.testing.expect(!securityOk(&.{ 1500, 600 }, max_security_bits));
    try std.testing.expect(securityOk(&.{ params.ell, params.epsilon }, max_security_bits));
}
