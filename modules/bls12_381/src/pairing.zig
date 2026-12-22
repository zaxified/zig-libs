// SPDX-License-Identifier: MIT
//! The BLS12-381 optimal ate pairing: `e: G1 x G2 -> Gt`, `Gt` the
//! order-`r` cyclotomic subgroup of `Fp12*` (`fp12.zig`) — Part 2 of this
//! module's multi-part arc (`README.md`). Two stages, the textbook
//! pairing-construction split:
//!
//!   1. **Miller loop** (`multiMillerLoop`/`millerLoop`) — accumulates a
//!      Weil/Tate-style rational function evaluated along a scalar
//!      multiple of `Q` (`G2`), sampled at `P` (`G1`), via a
//!      double-and-add walk keyed to the curve's Frobenius/seed
//!      parameter. This is the "optimal ate" variant (Vercauteren 2010),
//!      the standard choice for the BLS12 curve family — its loop length
//!      is `O(log r) / phi(k)`-ish (`k=12` here), the shortest known for
//!      this embedding degree, which is WHY BLS12-381 is efficient enough
//!      to pair at all.
//!   2. **Final exponentiation** (`finalExponentiation`) — raises the
//!      Miller loop's raw output to the fixed public power `(p^12-1)/r`,
//!      which (a) makes the result independent of which representative
//!      pair of the equivalence classes ended up as inputs, and (b) lands
//!      it in the order-`r` cyclotomic subgroup `Gt` — see that
//!      function's doc comment for the standard easy/hard split.
//!
//! **Status: implemented** (Part-2 crypto-core pass).
//! `multiMillerLoop` is the real optimal-ate loop (inversion-free
//! Jacobian D-type-twist line evaluation — see
//! `TwistPoint`; shared accumulator, allocation-free batching);
//! `finalExpHardPart` is the real Hayashida-Hayasaka-Teruya exact-`d`
//! cyclotomic chain (see its doc comment for why the FCKRH `3d` chain
//! was NOT used); the easy part was already real from the scaffold.
//! Verified by the bilinearity property suite below PLUS a byte-exact
//! `e(G1,G2)` KAT sourced from `ethereum/py_ecc` (see the KAT test's
//! comment and `NOTICE`). The one remaining `// TODO` is an optimization
//! (`pairingCheck`'s skip-the-hard-part shortcut).
//!
//! Zig std GAP: yes — nothing in `std` supplies pairing-friendly curve
//! machinery; this file (and the field/group tower it sits on) is this
//! module's own. Design references: Miller, "Short Programs for
//! Functions on Curves" (1986, unpublished manuscript — the original
//! Miller-loop construction); Vercauteren, "Optimal Pairings" (IEEE
//! Trans. Info. Theory 56(1), 2010 — the "optimal ate" variant this file
//! names); Scott, Benger, Charlemagne, Perez, Kachisa, "On the Final
//! Exponentiation for Calculating Pairings on Ordinary Elliptic Curves"
//! (ePrint 2008/490 — the easy/hard split this file implements);
//! Hayashida, Hayasaka, Teruya, "Efficient Final Exponentiation via
//! Cyclotomic Structure" (ePrint 2020/875 — the exact hard-part
//! identity `finalExpHardPart` implements); Costello-Lange-Naehrig
//! (PKC 2010 — the D-type-twist line evaluation; the Jacobian,
//! inversion-free form of those lines is this file's own algebra over
//! them, derived in `doublingStep`/`additionStep` and checked against
//! the affine version it replaced, not transcribed from a source); `zkcrypto/bls12_381`
//! and `supranational/blst` remain UNREAD reference implementations
//! (per `NOTICE`); the output is pinned bit-for-bit against the IETF
//! pairing-friendly-curves draft's official optimal-ate test vector,
//! with `ethereum/py_ecc` as an independent cross-check — see the KAT
//! tests below.

const std = @import("std");
const fp12mod = @import("fp12.zig");
const g1 = @import("g1.zig");
const g2 = @import("g2.zig");

pub const Fp12 = fp12mod.Fp12;
const Fp = fp12mod.Fp;
const Fp2 = fp12mod.Fp2;
const Fp6 = fp12mod.Fp6;

/// The pairing's target group, `Gt` — the order-`r` CYCLOTOMIC SUBGROUP
/// of `Fp12*` (elements `a` with `a * conjugate(a) = 1`, equivalently
/// `a^(p^6-1) = 1`... intersected with the `p^2+1` condition — see
/// `fp12.zig`'s `Fp12.cyclotomicSquare` doc comment for the precise
/// subgroup this module's Miller-loop/final-exponentiation outputs live
/// in). CONVENTION (this module does not mint a distinct wrapper type):
/// a `Gt` element is a plain `Fp12` value that the CALLER knows came out
/// of `finalExponentiation` (and is therefore guaranteed, by
/// construction, to be in the subgroup) — same "trust the constructor,
/// not the type" shape `g1.zig`/`g2.zig` use for `G1`/`G2` membership
/// (an `Affine`/`Jacobian` value is not statically known to be in the
/// order-`r` subgroup either; `subgroupCheck` is a separate, explicit
/// call). `pairing`/`pairingCheck`'s return values are the only
/// `Gt`-typed values this module produces; `Fp12.eql` is the right
/// equality check for comparing two `Gt` elements (used throughout the
/// tests below).
pub const Gt = Fp12;

/// The BLS12-381 seed parameter's absolute value, `|x| =
/// 0xd201000000010000` (`x` itself is NEGATIVE — `x =
/// -0xd201000000010000`, the same parameter `fp.zig`/`g1.zig`'s own
/// provenance comments cite as `z`, in
/// `draft-irtf-cfrg-pairing-friendly-curves`' own notation). 64 bits,
/// LOW Hamming weight (mostly-zero bits) — this is WHY BLS12-381 has a
/// short optimal-ate Miller loop (the loop length is `O(log|x|)`, not
/// `O(log r)`); a seed with more set bits would need more
/// addition-steps. Provided as a plain `u64` for the Miller
/// loop/final-exponentiation hard part to iterate bit-by-bit; the SIGN
/// (`x < 0`) is handled separately at the end of `multiMillerLoop`
/// (conjugating the accumulator) rather than folded into this constant.
pub const bls_x_abs: u64 = 0xd201000000010000;

/// One `(P, Q) ∈ G1 x G2` input pair to a (multi-)pairing computation —
/// the shared type `multiMillerLoop`/`pairingCheck` take a slice of, so
/// a caller batching several pairings (BLS signature AGGREGATE
/// verification, KZG batch openings — this module's later parts) has one
/// clean, reusable shape rather than parallel slices or an anonymous
/// struct repeated at every call site.
pub const PairingPair = struct {
    p: g1.Affine,
    q: g2.Affine,
};

// ── Miller loop ─────────────────────────────────────────────────────────

/// The MULTI-PAIRING Miller loop: accumulates the product of the
/// (un-final-exponentiated) Miller loop values for every `(P_i, Q_i)`
/// pair in `pairs`, sharing a SINGLE seed-bit walk and a SINGLE running
/// `Fp12` accumulator `f` across all of them — this is the actual
/// algorithmic payoff of "multi"-pairing (batch/aggregate verification):
/// squaring `f` once per bit for `N` pairs costs the same as squaring it
/// once per bit for `1` pair, versus `N` independent single-pair loops
/// each paying their own `O(log|x|)` squarings. `millerLoop` (below) is
/// the trivial `N=1` specialization built on top of this function — this
/// is the ONE place the actual line-function/loop math lives.
///
/// Construction (optimal ate, BLS12 family — Vercauteren 2010 /
/// Miller 1986; every implementation of a BLS12-381 pairing follows this
/// same shape, e.g. `zkcrypto/bls12_381`'s `multi_miller_loop` and
/// `blst`'s `blst_miller_loop_n` — named as design references per
/// `NOTICE`, not read as source):
///
/// 1. For each pair `i`, initialize a running "accumulator point"
///    `T_i = Jacobian.fromAffine(pairs[i].q)` (in `E'(Fp2)`, `G2`'s
///    curve) — T-doubling drives the loop, mirroring how `x` bits are
///    walked in a scalar multiplication, except each "step" ALSO folds a
///    line-function evaluation into a shared `Fp12` accumulator `f`
///    (initialized to `Fp12.one`) instead of just producing a point.
/// 2. Walk the bits of `bls_x_abs` from the SECOND-HIGHEST bit down to
///    bit 0 (the highest bit is implicitly handled by `f`/`T_i`'s
///    initial values needing no "first squaring" — same convention as a
///    standard square-and-multiply ladder that starts its accumulator at
///    the base rather than at `one`). For each bit:
///    a. **Doubling step**, once per pair `i`: compute the TANGENT LINE
///       to `T_i` at `T_i` itself (in `E'(Fp2)`), evaluate that line at
///       `P_i` (`G1`, via the standard degree-6 twist's untwisting map —
///       BLS12-381's `G2` twist is D-TYPE, so the untwisting folds `P`'s
///       coordinates into the correct `Fp2` slots of a sparse `Fp12`
///       element; see e.g. Costello-Lange-Naehrig "Faster Pairing
///       Computations on Curves with High-Degree Twists", 2010, for the
///       D-type-twist line-evaluation formulas — a further named
///       reference alongside Vercauteren/Miller above), producing a
///       SPARSE `Fp12` value `l_i`; set `T_i <- 2*T_i` (the SAME
///       doubling this line computation already needs the intermediate
///       values for — `doublingStep` fuses the two).
///    b. `f <- f^2 * l_0 * l_1 * ... * l_{n-1}` — ONE shared squaring of
///       the accumulator per bit (the "multi" payoff described above),
///       times every pair's sparse line value from step (a), each folded in
///       by the sparse multiply `mulByLine` (13 `Fp2.mul` instead of a
///       dense `Fp12.mul`'s 18; the dense fold stays as its oracle).
///    c. **Addition step**, only on SET bits of `bls_x_abs`, once per
///       pair `i`: compute the line through `T_i` AND `Q_i` (NOT `2T_i`
///       and `Q_i` — `Q_i` itself, the FIXED original point for pair
///       `i`), evaluate at `P_i` (same untwisting as step (a)) to get
///       another sparse `l_i`; set `T_i <- T_i + Q_i`; fold `l_i` into
///       `f` the same way as step (b) (a second `f <- f * l_i` per set
///       bit, per pair — no extra squaring, squaring happens once per
///       BIT regardless of how many pairs have a set bit there).
/// 3. Because `x` (the actual BLS seed, not `bls_x_abs`) is NEGATIVE,
///    conjugate the final accumulator: `f <- f.conjugate()` (the
///    standard trick — see e.g. `blst`'s and `zkcrypto`'s BLS12-381
///    Miller loops, both of which special-case the negative seed this
///    exact way; conjugation, not full inversion, suffices because by
///    this point `f` is already in the cyclotomic-ish subgroup the
///    Miller loop's own structure guarantees — `fp12.zig`'s
///    `Fp12.conjugate` doc comment).
/// 4. Return `f` — this is the RAW, NOT-final-exponentiated product of
///    every pair's Miller loop value; `finalExponentiation` (a SEPARATE
///    call, deliberately not folded in here — see `pairingCheck`'s doc
///    comment for why sharing exactly one final exponentiation over the
///    whole product matters) turns it into an actual `Gt` element.
///
/// What the walk costs (ReleaseFast, `drand`'s 2-pair beacon check): ~137
/// line folds and 63 accumulator squarings per verification, after the
/// point steps went inversion-free (see `TwistPoint`); the sparse fold is
/// timed against the dense one by the opt-in bench test below.
///
/// Special case handled explicitly (not merely falling out of the
/// formulas above): a pair with `p.infinity` or `q.infinity` contributes
/// the trivial factor `Fp12.one` to the product (a pairing with either
/// input at infinity is defined to be `1`) — the line-evaluation
/// formulas above are not defined at infinity and are never run on such
/// a pair (`millerLoopBatch`'s `live` mask).
///
/// Never traps. A pair whose walk degenerates (`T` meets `±Q` or the
/// identity: on the curve only a `Q` with a component of order 13 outside
/// `G2`, or an off-curve `Q`) makes the whole product `Fp12.zero`, which
/// `finalExponentiation` keeps at zero. That is a refusal, not a subgroup
/// check: see `pairingCheck`.
pub fn multiMillerLoop(pairs: []const PairingPair) Fp12 {
    // Allocation-free multi-pairing: pairs are processed in fixed-size
    // BATCHES of up to `miller_batch_max`, each batch sharing one
    // seed-bit walk and one accumulator (the doc comment's construction
    // verbatim); batch results multiply together. This is exact — the
    // shared-walk value IS the product of the per-pair Miller values
    // (squaring distributes over the product), so splitting into
    // batches only forgoes the shared-squaring saving ACROSS batches,
    // never changes the result. Real call sites (BLS aggregate verify,
    // KZG openings) use 2-3 pairs — always a single batch.
    var f = Fp12.one;
    var i: usize = 0;
    while (i < pairs.len) : (i += miller_batch_max) {
        const end = @min(i + miller_batch_max, pairs.len);
        f = f.mul(millerLoopBatch(pairs[i..end]));
    }
    // The seed x is NEGATIVE (x = -bls_x_abs): conjugate the |x|-walk's
    // accumulator (= the inverse up to factors the final exponentiation
    // kills — the standard negative-seed trick, step 3 of the doc
    // comment's construction).
    return f.conjugate();
}

/// Batch width for `multiMillerLoop`'s allocation-free shared walk —
/// sized so a batch's per-pair `G2` accumulator points live in a small
/// fixed stack array (`Fp2` x/y pairs: 8 * 192B = 1.5 KiB) while still
/// covering every realistic multi-pairing call in one batch.
const miller_batch_max = 8;

/// The per-pair accumulator `T_i` the Miller loop's doubling/addition
/// steps advance: `g2.Jacobian` (`x = X/Z²`, `y = Y/Z³`) — this module's
/// own audited, complete group law (`g2.zig`), NOT a second copy of it.
///
/// It was AFFINE previously, which made the chord/tangent slope
/// `λ` explicit at the cost of one `Fp2.inv` per step per pair. Measured
/// (ReleaseFast, process CPU time, 7 interleaved reps, `drand`'s 2-pair
/// beacon check): `Fp2.inv` 42.8 µs x 136 inversions per verification
/// (126 doubling + 10 addition steps) = 5.82 ms of a 10.01 ms
/// verification — 78 % of the Miller loop, 58 % of the whole check.
/// `Fp.inv` is Fermat's `a^(p-2)`, a full 381-bit exponentiation, so an
/// inversion costs two orders of magnitude more than the handful of
/// `Fp2` multiplications the projective line evaluation spends instead.
/// The Jacobian form pays NO inversion at all; see `doublingStep` for
/// why its line values, which differ from the affine ones by a nonzero
/// `Fp2` factor, give the SAME pairing.
const TwistPoint = g2.Jacobian;

/// One shared-accumulator Miller walk over `|x|`'s bits for up to
/// `miller_batch_max` pairs — the doc-comment construction of
/// `multiMillerLoop` steps 1-2 (step 3, the negative-seed conjugation,
/// happens ONCE in `multiMillerLoop` after all batches multiply
/// together; conjugation distributes over products, so batch-local vs
/// final placement is equivalent). Pairs with an infinity component
/// are skipped entirely (contribute the factor `1` — the special case
/// the doc comment requires to be explicit).
fn millerLoopBatch(pairs: []const PairingPair) Fp12 {
    return millerLoopBatchImpl(true, pairs);
}

/// `sparse = false` folds every line in as a dense `Fp12` (`lineValue` +
/// `Fp12.mul`): the reference the sparse multiply is tested and benched
/// against.
fn millerLoopBatchImpl(comptime sparse: bool, pairs: []const PairingPair) Fp12 {
    std.debug.assert(pairs.len <= miller_batch_max);
    var ts: [miller_batch_max]TwistPoint = undefined;
    var live = @as([miller_batch_max]bool, @splat(false));
    for (pairs, 0..) |pair, j| {
        live[j] = !(pair.p.infinity or pair.q.infinity);
        if (live[j]) ts[j] = TwistPoint.fromAffine(pair.q);
    }

    var f = Fp12.one;
    var degenerate: u8 = 0; // sticky; see `additionStep`
    var bit: u6 = 62; // |x|'s top bit (63) is implicit: f = 1, T = Q.
    while (true) : (bit -= 1) {
        f = f.square();
        for (pairs, 0..) |pair, j| {
            if (!live[j]) continue;
            f = fold(sparse, f, doublingStep(&ts[j], pair.p));
        }
        if ((bls_x_abs >> bit) & 1 == 1) {
            for (pairs, 0..) |pair, j| {
                if (!live[j]) continue;
                f = fold(sparse, f, additionStep(&ts[j], pair.q, pair.p, &degenerate));
            }
        }
        if (bit == 0) break;
    }
    // A select, not a branch: `T` is secret where `Q` is (a key or a round
    // signature in G2).
    return Fp12.ctSelect(degenerate != 0, Fp12.zero, f);
}

/// A line value's three nonzero `Fp2` coefficients (tower slots `c0.c0`,
/// `c0.c1`, `c1.c1`; see `lineValue`).
const Line = struct { c00: Fp2, c01: Fp2, c11: Fp2 };

inline fn fold(comptime sparse: bool, f: Fp12, l: Line) Fp12 {
    return if (sparse) mulByLine(f, l) else f.mul(lineValue(l.c00, l.c01, l.c11));
}

/// `f · l` for a sparse line value `l = (c00 + c01 v) + (c11 v) w`: the
/// Karatsuba `Fp12.mul` with the zero coefficients dropped. `f.c0 · l.c0`
/// and `(f.c0 + f.c1) · (l.c0 + l.c1)` multiply by an `Fp6` with a zero `v²`
/// slot (`mulBy01`, 5 `Fp2.mul` instead of 6), `f.c1 · l.c1` by a lone `v`
/// slot (`mulBy1`, 3): 13 `Fp2.mul` instead of the dense 18. The standard
/// sparse step of every BLS12-381 Miller loop (blst's `mul_by_xy00z0`,
/// zkcrypto's `mul_by_014`; named, not read); the dense product is the
/// test oracle ("sparse line multiply == dense").
fn mulByLine(f: Fp12, l: Line) Fp12 {
    const v0 = mulBy01(f.c0, l.c00, l.c01);
    const v1 = mulBy1(f.c1, l.c11);
    return .{
        .c0 = v0.add(v1.mulByNonresidue()),
        .c1 = mulBy01(f.c0.add(f.c1), l.c00, l.c01.add(l.c11)).sub(v0).sub(v1),
    };
}

/// `a · (b0 + b1 v)` in `Fp6` (`Fp6.mul`'s formula with `b2 = 0`).
fn mulBy01(a: Fp6, b0: Fp2, b1: Fp2) Fp6 {
    const t0 = a.c0.mul(b0);
    const t1 = a.c1.mul(b1);
    return .{
        .c0 = a.c2.mul(b1).mulByNonresidue().add(t0),
        .c1 = a.c0.add(a.c1).mul(b0.add(b1)).sub(t0).sub(t1),
        .c2 = a.c2.mul(b0).add(t1),
    };
}

/// `a · (b1 v)` in `Fp6`: `(ξ a2 b1, a0 b1, a1 b1)`.
fn mulBy1(a: Fp6, b1: Fp2) Fp6 {
    return .{ .c0 = a.c2.mul(b1).mulByNonresidue(), .c1 = a.c0.mul(b1), .c2 = a.c1.mul(b1) };
}

/// Builds the (dense-`Fp12`-promoted) D-type-twist line value: the line
/// on `E'(Fp2)` with slope `lambda` through `(x_ref, y_ref)`, evaluated
/// at the TWISTED image of `p ∈ G1`.
///
/// Derivation (Costello-Lange-Naehrig 2010, specialized to this tower's
/// `w^2 = v`, `v^3 = ξ` — so `w^6 = ξ` and the D-type untwist is
/// `ψ(x', y') = (x'/w^2, y'/w^3)`): evaluating the line on the twist at
/// `P`'s twisted image `(x_P w^2, y_P w^3)` instead of untwisting `T`
/// differs from the untwisted line at `P` by the fixed factor `w^3` per
/// line — and `(w^3)^((p^12-1)/r) = 1` (`(w^3)^2 = ξ ∈ Fp2` and
/// `(w^3)^(p^6-1) = -1`, killed by the even `(p^2+1)` factor), so every
/// such factor vanishes under the final exponentiation (the RAW Miller
/// value is not a wire format — only the final-exponentiated pairing
/// is). The twisted-image evaluation gives
/// ```
/// l = (λ x_ref − y_ref) + (−λ x_P) w^2 + y_P w^3
/// ```
/// i.e. nonzero `Fp2` coefficients only at `1`, `v` (= `w^2`), and
/// `v·w` (= `w^3`) — tower slots `c0.c0`, `c0.c1`, `c1.c1` (the sparse
/// "014" shape `mulByLine` multiplies by; this dense promotion is its
/// test oracle).
/// `x_P, y_P ∈ Fp` embed as `Fp2` elements with zero `u` component, so
/// the two products with `λ` are componentwise `Fp.mul`s.
///
/// ⭐ The callers pass those three coefficients ALREADY MULTIPLIED
/// THROUGH by a nonzero `Fp2` factor — whatever their Jacobian `T`
/// makes convenient, so that no step needs `λ` itself and therefore no
/// step needs an inversion. That is harmless for exactly the reason the
/// `w^3` factor above is, in a stronger form: the easy part of the final
/// exponentiation raises to `p^6 − 1`, and `Frobenius^6` fixes `Fp6` —
/// hence `Fp2` — ELEMENTWISE, so `c^(p^6−1) = 1` for EVERY `c ∈ Fp6*`.
/// Squaring and multiplying the accumulator only ever raise such a
/// factor to a power, which stays in `Fp2*`. Pinned by the test "an Fp2
/// factor on a line value does not change the pairing"; the whole
/// construction is pinned by the byte-exact `e(G1, G2)` KAT below, which
/// did NOT move when the steps went projective.
fn lineValue(c00: Fp2, c01: Fp2, c11: Fp2) Fp12 {
    return .{
        .c0 = .{ .c0 = c00, .c1 = c01, .c2 = Fp2.zero },
        .c1 = .{ .c0 = Fp2.zero, .c1 = c11, .c2 = Fp2.zero },
    };
}

/// `a * s` for `s ∈ Fp` embedded in `Fp2` with a zero `u` component:
/// two `Fp.mul`s, not the five a general `Fp2.mul` would spend.
fn mulByFp(a: Fp2, s: Fp) Fp2 {
    return .{ .c0 = a.c0.mul(s), .c1 = a.c1.mul(s) };
}

/// Miller doubling step: the tangent line to `T` evaluated at `p`, then
/// `T <- 2T` — INVERSION-FREE, `T` in Jacobian coordinates.
///
/// Derivation (this file's own algebra over `lineValue`'s affine line,
/// not transcribed from a source — the check that it is right is the
/// KAT and the bilinearity suite, which an arithmetic slip anywhere
/// here fails): with `x = X/Z²`, `y = Y/Z³` the affine slope is
/// `λ = 3x²/(2y) = 3X²/(2YZ)`, so multiplying the affine line THROUGH
/// by the nonzero factor `2YZ³ ∈ Fp2` clears every denominator:
/// ```
/// l' = (3X³ − 2Y²) + (−3X²Z² x_P) w² + (2YZ³ y_P) w³
/// ```
/// Cost: 3 `Fp2` squarings + 4 `Fp2` multiplications + 2 componentwise
/// `Fp` scalings, against ONE `Fp2.inv` (42.8 µs — `Fp.inv` is Fermat's
/// `a^(p-2)`) for the affine form this replaced. See `TwistPoint`.
///
/// `T <- 2T` is `g2.Jacobian.double`: this module's audited, complete
/// group law, never a second copy of it.
///
/// The scale factor `2YZ³` is nonzero for every `q` on the twist until an
/// addition step degenerates: `#E'(Fp2) = r * h2` with both factors ODD, so
/// there is no 2-torsion. An OFF-CURVE `q` can reach `Y == 0`; `double` then
/// gives the identity (`Z == 0`), the formulas stay defined, and the next
/// addition step records it. No later step is needed for that: `T` can only
/// be the identity at the end of the walk if the order of `q` divides
/// `|x|`, and over the six curves `y² = x³ + b'` (the `a = 0` formulas
/// never use `b'`) `gcd(order, |x|)` is 1, 4 or 16 — such a `T` is the
/// identity before the last addition already.
fn doublingStep(t: *TwistPoint, p: g1.Affine) Line {
    const xx = t.x.square();
    const yy = t.y.square();
    const zz = t.z.square();
    const three_xx = xx.add(xx).add(xx);
    const y_z3 = t.y.mul(zz.mul(t.z));
    const two_y_z3 = y_z3.add(y_z3);

    const c00 = three_xx.mul(t.x).sub(yy.add(yy));
    const c01 = mulByFp(three_xx.mul(zz), p.x).neg();
    const c11 = mulByFp(two_y_z3, p.y);

    t.* = t.double();
    return .{ .c00 = c00, .c01 = c01, .c11 = c11 };
}

/// Miller addition step: the chord line through `T` and the FIXED
/// original `q` evaluated at `p`, then `T <- T + Q` — INVERSION-FREE,
/// `T` in Jacobian coordinates.
///
/// Derivation (same algebra as `doublingStep`): with
/// `h = x_Q Z² − X` and `r = y_Q Z³ − Y` — the two standard mixed-
/// addition intermediates — the affine slope is
/// `λ = (y_T − y_Q)/(x_T − x_Q) = r/(Z h)`, so multiplying the affine
/// line (whose reference point is `Q`) THROUGH by `Z h ∈ Fp2` gives
/// ```
/// l' = (r x_Q − y_Q Z h) + (−r x_P) w² + (Z h y_P) w³
/// ```
/// `T <- T + Q` is `g2.Jacobian.add`, whose `ctSelect` arms already
/// handle `T == ±Q` and either operand at infinity.
///
/// The scale factor `Z h` is zero only for `T == ±Q` or `T == O`, i.e.
/// `[m ∓ 1]Q == O` or `[m]Q == O` for the walk's intermediate scalar `m`
/// (`2 <= m < |x| < 2^64`). For subgroup points (`ord(Q) = r > 2^254`) that
/// is impossible; a `q` of order 13 does it (`m = 12`), as does an off-curve
/// one. The line is then no line of the pairing, so the step ORs the fact
/// into `degenerate` (no branch) and the walk returns zero.
fn additionStep(t: *TwistPoint, q: g2.Affine, p: g1.Affine, degenerate: *u8) Line {
    const zz = t.z.square();
    const h = q.x.mul(zz).sub(t.x);
    const r = q.y.mul(zz).mul(t.z).sub(t.y);
    const z_h = t.z.mul(h);
    degenerate.* |= @intFromBool(z_h.isZero());

    const c00 = r.mul(q.x).sub(q.y.mul(z_h));
    const c01 = mulByFp(r, p.x).neg();
    const c11 = mulByFp(z_h, p.y);

    t.* = t.add(TwistPoint.fromAffine(q));
    return .{ .c00 = c00, .c01 = c01, .c11 = c11 };
}

/// The single-pair Miller loop `e`'s FIRST stage computes for `(p, q)` —
/// a thin, REAL wrapper: the `N=1` specialization of `multiMillerLoop`
/// (see that function's doc comment for the actual construction; this
/// function exists purely for API convenience/naming symmetry with
/// `pairing`, not as a second implementation site).
pub fn millerLoop(p: g1.Affine, q: g2.Affine) Fp12 {
    return multiMillerLoop(&.{.{ .p = p, .q = q }});
}

// ── final exponentiation ────────────────────────────────────────────────

/// `f == 0` without a branch on `f`. `Fp12.isZero` joins its parts with `and`,
/// which stops at the first nonzero one: a branch on a secret `f` (measured by
/// ctgrind in `ibe`'s and `tlock`'s decryption). ORing the raw limbs is exact
/// because an `Fp` is always fully reduced (`< p`), so zero has one
/// representation, all limbs 0. The result goes into `Fp.ctSelect` only, whose
/// mask passes the `blackBox` barrier.
fn isZeroCt(f: Fp12) bool {
    var acc: u64 = 0;
    inline for (.{ f.c0, f.c1 }) |half| {
        inline for (.{ half.c0, half.c1, half.c2 }) |slot| {
            for (slot.c0.limbs) |w| acc |= w;
            for (slot.c1.limbs) |w| acc |= w;
        }
    }
    return acc == 0;
}

/// The "easy part" of the final exponentiation: raises `f` to
/// `(p^6-1)(p^2+1)`. REAL — this is a fixed composition of already-real,
/// already-tested `Fp12` primitives (`conjugate`/`inv`/`mul`/
/// `frobenius`), not new pairing-specific math: the identity
/// `f^(p^6-1) = conjugate(f) * f^-1` is `fp12.zig`'s OWN documented
/// identity (`Fp12.conjugate`'s doc comment: `a^(p^6) = conjugate(a)` for
/// `a ∈ Fp12*`), and the subsequent `^(p^2+1)` step —
/// `c^(p^2+1) = frobenius(frobenius(c)) * c` — is exactly the
/// pairing-free cyclotomic-subgroup-membership CONSTRUCTION
/// `Fp12.cyclotomicSquare`'s own doc comment already spells out
/// verbatim as its "day-one test oracle" (`d = c.frobenius()
/// .frobenius().mul(c)`). Both identities were therefore already
/// reviewed and committed as correct by the Part-1 crypto-core pass —
/// transcribing them here is wiring, not a new formula.
///
/// Zero maps to zero: `multiMillerLoop` returns it for a degenerate pair and
/// a caller may pass it. The inverse is taken of 1 instead (a select, not a
/// branch: `f` is secret in `ibe`'s and `tlock`'s decryption), and the
/// product with `conjugate(0) = 0` is zero. Any other `Fp12` element is a
/// unit, `Fp12` being a field, so that inverse exists.
fn finalExpEasyPart(f: Fp12) Fp12 {
    // f^(p^6-1) = conjugate(f) * f^-1 (Fp12.conjugate's own doc comment).
    const unit = Fp12.ctSelect(isZeroCt(f), Fp12.one, f);
    const c = f.conjugate().mul(unit.inv() catch unreachable);
    // c^(p^2+1) = frobenius^2(c) * c (Fp12.cyclotomicSquare's own doc
    // comment gives this exact construction as its pairing-free oracle).
    return c.frobenius().frobenius().mul(c);
}

/// The "hard part" of the final exponentiation: raises the easy part's
/// output (now guaranteed to be in the order-`(p^4-p^2+1)` cyclotomic
/// subgroup) to the further power `d = (p^4-p^2+1)/r`, landing the
/// FINAL result in the order-`r` subgroup `Gt`. REAL (Part-2
/// crypto-core pass).
///
/// Construction — the EXACT-`d` cyclotomic-structure identity of
/// Hayashida, Hayasaka, Teruya, "Efficient Final Exponentiation via
/// Cyclotomic Structure for Pairings over Families of Elliptic Curves"
/// (ePrint 2020/875), BLS12 case (within the Scott et al. ePrint
/// 2008/490 easy/hard framework; chosen over the Fuentes-Castañeda-
/// Knapp-Rodríguez-Henríquez ePrint 2011/465 chain the scaffold also
/// named because FCKRH computes `f^(3d)` — a fixed CUBE of the
/// canonical pairing, bilinearity-equivalent but NOT byte-equal to the
/// `e(G1,G2)` reference value the KAT test below pins):
/// ```
/// d = k * (x + p) * (x^2 + p^2 - 1) + 1,   k = (x - 1)^2 / 3
/// ```
/// with `x` the (negative) BLS seed. The identity was re-verified
/// NUMERICALLY for this exact seed with independent big-integer
/// arithmetic (exact integer equality against `(p^4-p^2+1)/r` — see
/// `NOTICE`), and `k` is derived at COMPTIME from `bls_x_abs`
/// (`hard_part_k_bytes` — no transcribed constant). Evaluated
/// inside-out on cyclotomic elements:
/// ```
/// m1 = f^k                                  (cyclotomicPow, 126-bit k)
/// m2 = m1^x * m1^p                          (seed exp + frobeniusMap(1))
/// m3 = m2^(x^2) * m2^(p^2) * m2^-1          (seed exp twice + frobeniusMap(2) + conjugate)
/// return m3 * f                             (the trailing +1)
/// ```
/// Conjugation-as-inversion is valid throughout: every intermediate is
/// a power of the cyclotomic input, and `p^6 ≡ -1 (mod p^4-p^2+1)`
/// makes `conjugate` (`= ^p^6`) the exact inverse on that subgroup.
/// All squarings inside the exponentiations use
/// `Fp12.cyclotomicSquare` (see `cyclotomicPow`).
fn finalExpHardPart(f: Fp12) Fp12 {
    const m1 = cyclotomicPow(f, &hard_part_k_bytes);
    const m2 = cyclotomicExpSeed(m1).mul(m1.frobeniusMap(1));
    const m3 = cyclotomicExpSeed(cyclotomicExpSeed(m2))
        .mul(m2.frobeniusMap(2))
        .mul(m2.conjugate());
    return m3.mul(f);
}

/// `k = (x-1)^2 / 3` (`x` the NEGATIVE seed, so `(x-1)^2 =
/// (bls_x_abs+1)^2`), big-endian — the hard part's leading factor,
/// derived at comptime from `bls_x_abs` (division-by-3 exactness
/// enforced at comptime; same no-transcribed-constants policy as
/// `fp.pExponentBytes`). 126 bits -> 16 bytes.
const hard_part_k_bytes: [16]u8 = blk: {
    const zm1: comptime_int = @as(comptime_int, bls_x_abs) + 1; // |x - 1|
    const sq = zm1 * zm1;
    if (sq % 3 != 0) @compileError("bls12_381: (x-1)^2 not divisible by 3");
    var q = sq / 3;
    var out: [16]u8 = undefined;
    var i: usize = 16;
    while (i > 0) {
        i -= 1;
        out[i] = q % 256;
        q = q / 256;
    }
    if (q != 0) @compileError("bls12_381: hard-part k does not fit in 16 bytes");
    break :blk out;
};

/// `f^e` for `f` in the CYCLOTOMIC subgroup, `e` a big-endian PUBLIC
/// byte string — square-and-multiply with `Fp12.cyclotomicSquare` for
/// every doubling (the whole point of the hard part being fast; the
/// subgroup precondition is exactly `cyclotomicSquare`'s own).
/// Variable-time in the exponent bits: every caller's exponent is a
/// fixed public curve constant (`k`, `|x|`), same policy as `Fp2.pow`.
fn cyclotomicPow(f: Fp12, e: []const u8) Fp12 {
    var acc = Fp12.one;
    for (e) |byte| {
        var bit: u3 = 7;
        while (true) : (bit -= 1) {
            acc = acc.cyclotomicSquare();
            if ((byte >> bit) & 1 == 1) acc = acc.mul(f);
            if (bit == 0) break;
        }
    }
    return acc;
}

/// `f^x` for `f` in the cyclotomic subgroup, `x` the NEGATIVE BLS seed:
/// `f^|x|` (`cyclotomicPow` over `bls_x_abs`) then conjugate (= invert,
/// on this subgroup — see `finalExpHardPart`'s doc comment).
fn cyclotomicExpSeed(f: Fp12) Fp12 {
    var e: [8]u8 = undefined;
    std.mem.writeInt(u64, &e, bls_x_abs, .big);
    return cyclotomicPow(f, &e).conjugate();
}

/// The full final exponentiation `f -> f^((p^12-1)/r)`: the easy part
/// composed with the hard part (both above, both real). Zero, which is not
/// in `Fp12*`, gives zero.
pub fn finalExponentiation(f: Fp12) Fp12 {
    return finalExpHardPart(finalExpEasyPart(f));
}

// ── the pairing, and its multi/batch form ───────────────────────────────

/// The BLS12-381 optimal ate pairing `e(p, q)`: `finalExponentiation`
/// composed with `millerLoop`. REAL wiring (both stages are separately
/// documented above; this function is the textbook composition, nothing
/// more) — the module's primary single-pair entry point.
///
/// `p` and `q` must be members of `G1` and `G2`: every decoder of `g1`/`g2`
/// except the `*Unchecked` ones, and `hashToCurve*`/`encodeToCurve*` (not
/// `mapToCurve*`), return only such points. For any other point the result has no meaning, though it is
/// defined and never traps (`Fp12.zero` when the walk degenerates); check it
/// with `subgroupCheck` first.
pub fn pairing(p: g1.Affine, q: g2.Affine) Fp12 {
    return finalExponentiation(millerLoop(p, q));
}

/// The batch/aggregate pairing-product check every BLS-signature
/// aggregate-verification and KZG batch-opening scheme (this module's
/// later parts, `README.md`) actually wants: `true` iff `∏ e(p_i, q_i) ==
/// 1` over every pair in `pairs` — WITHOUT ever materializing the
/// individual `e(p_i, q_i)` values or paying for more than ONE final
/// exponentiation. REAL wiring: `multiMillerLoop` already accumulates the
/// product of every pair's RAW (pre-final-exponentiation) Miller loop
/// value into a single `Fp12` (see that function's doc comment); because
/// `finalExponentiation` is itself just raising to a fixed public power —
/// a group homomorphism on `Fp12*` — `finalExponentiation(∏ miller_i) ==
/// ∏ finalExponentiation(miller_i) == ∏ e(p_i, q_i)`, so ONE
/// `finalExponentiation` call over the accumulated product is
/// mathematically equivalent to (but far cheaper than) `N` separate ones.
/// This is precisely why real-world BLS signature aggregation is
/// affordable: verifying `N` aggregated signatures costs one
/// multi-Miller-loop + one final exponentiation, not `N` of each.
///
/// `// TODO`: some production implementations (e.g. `blst`) skip
/// running the FULL final exponentiation for a pairing-product CHECK
/// specifically (only the easy part, plus a cheaper subgroup-membership
/// test on the un-hard-part-exponentiated value, can sometimes suffice
/// to detect "not equal to 1" without paying for the hard part) — a
/// possible follow-up optimization, not required for correctness; this
/// `pairingCheck` deliberately takes the simple, obviously-correct
/// "run the real `finalExponentiation`, then compare to `one`" path
/// (`SPEC.md` Backlog).
///
/// **Subgroup membership is the caller's.** A point that did not come from a
/// checking decoder (`fromBytesCompressed`, `fromBytesUncompressed`) or from
/// `hashToCurve*`/`encodeToCurve*` needs `subgroupCheck` first: the pairing is odd in `P` for
/// any curve point `Q`, so the cancelling pair `(P, Q), (−P, Q)` makes the
/// check TRUE for a `Q` outside `G2` as well. Only a `Q` whose walk
/// degenerates (see `multiMillerLoop`) is refused here: the product is then
/// zero and the check false. The empty product is true.
pub fn pairingCheck(pairs: []const PairingPair) bool {
    return finalExponentiation(multiMillerLoop(pairs)).eql(Fp12.one);
}

// ── tests ────────────────────────────────────────────────────────────────
//
// Two-layer verification net (the "property tests as the strong oracle,
// byte-exact KAT layered on top" pattern from `adaptor`/`spake2plus`):
//
// 1. The BILINEARITY property suite — needs no external constant at
//    all; an implementation satisfying non-degeneracy, bilinearity in
//    both arguments, the `pairingCheck` identities, AND the `f^r == 1`
//    subgroup-membership check simultaneously is overwhelmingly likely
//    to be THE pairing, not merely "a" self-consistent one.
// 2. A byte-exact `e(G1, G2)` KAT from TWO independent external
//    sources, per this module's established
//    fetch-and-independently-recompute policy: the IETF
//    draft-irtf-cfrg-pairing-friendly-curves-11 Appendix B optimal-ate
//    test vector (primary — matches this module's output byte-for-byte)
//    and `ethereum/py_ecc` 8.0.0 (cross-check — matches up to exactly
//    one conjugation, the two implementations' documented
//    negative-seed-convention difference). See the KAT constants'
//    comment below for the full sourcing/conversion story and
//    `NOTICE`'s "Verification performed (Part-2 crypto-core pass)".

fn g1Gen() g1.Jacobian {
    return g1.Jacobian.fromAffine(g1.Affine.generator);
}

fn g2Gen() g2.Jacobian {
    return g2.Jacobian.fromAffine(g2.Affine.generator);
}

/// Small-exponent `Fp12` power, `base^n` for a small COMPTIME `n` — a
/// plain repeated-multiplication test helper (no need for a general
/// square-and-multiply ladder at these sizes), mirroring `fp12.zig`'s own
/// test-local `pow12` helper's role but scoped to this file's tests.
fn powSmall(base: Fp12, comptime n: usize) Fp12 {
    var acc = Fp12.one;
    for (0..n) |_| acc = acc.mul(base);
    return acc;
}

/// General big-exponent `Fp12` power (square-and-multiply, VARIABLE-TIME
/// in the exponent — fine here, `e` is always a PUBLIC test constant like
/// `Fr`'s modulus `r`) — used only by the `f^r == 1` subgroup-membership
/// sanity test below. Same shape as `fp12.zig`'s test-local `pow12`.
fn powBig(a: Fp12, e: []const u8) Fp12 {
    var acc = Fp12.one;
    for (e) |byte| {
        var bit: u3 = 7;
        while (true) : (bit -= 1) {
            acc = acc.square();
            if ((byte >> bit) & 1 == 1) acc = acc.mul(a);
            if (bit == 0) break;
        }
    }
    return acc;
}

test "Gt is Fp12 (documented convention, not a distinct type)" {
    try std.testing.expectEqual(Fp12, Gt);
}

test "PairingPair is the (G1.Affine, G2.Affine) pair pairingCheck/multiMillerLoop share" {
    const pair: PairingPair = .{ .p = g1.Affine.generator, .q = g2.Affine.generator };
    try std.testing.expect(pair.p.x.eql(g1.Affine.generator.x));
    try std.testing.expect(pair.q.x.eql(g2.Affine.generator.x));
}

test "bls_x_abs matches the documented BLS12-381 seed's absolute value" {
    try std.testing.expectEqual(@as(u64, 0xd201000000010000), bls_x_abs);
}

test "millerLoop(p, q) is the N=1 specialization of multiMillerLoop (same value)" {
    const p = g1.Affine.generator;
    const q = g2.Affine.generator;
    try std.testing.expect(millerLoop(p, q).eql(multiMillerLoop(&.{.{ .p = p, .q = q }})));
}

test "pairing non-degeneracy: e(G1, G2) != 1" {
    const e = pairing(g1.Affine.generator, g2.Affine.generator);
    try std.testing.expect(!e.eql(Fp12.one));
}

test "pairing bilinearity: e([a]P, [b]Q) == e(P,Q)^(a*b) for small a=3, b=5" {
    const p3 = g1Gen().double().add(g1Gen()).toAffine(); // [3]G1
    const q5 = g2Gen().double().double().add(g2Gen()).toAffine(); // [5]G2
    const lhs = pairing(p3, q5);
    const base = pairing(g1.Affine.generator, g2.Affine.generator);
    const rhs = powSmall(base, 15); // a*b = 15
    try std.testing.expect(lhs.eql(rhs));
}

test "pairing additivity in G1: e(P1+P2, Q) == e(P1,Q) * e(P2,Q)" {
    const p1 = g1.Affine.generator;
    const p2 = g1Gen().double().toAffine(); // [2]G1
    const sum = g1Gen().add(g1Gen().double()).toAffine(); // P1 + P2
    const q = g2.Affine.generator;

    const lhs = pairing(sum, q);
    const rhs = pairing(p1, q).mul(pairing(p2, q));
    try std.testing.expect(lhs.eql(rhs));
}

test "pairing additivity in G2: e(P, Q1+Q2) == e(P,Q1) * e(P,Q2)" {
    const p = g1.Affine.generator;
    const q1 = g2.Affine.generator;
    const q2 = g2Gen().double().toAffine(); // [2]G2
    const sum = g2Gen().add(g2Gen().double()).toAffine(); // Q1 + Q2

    const lhs = pairing(p, sum);
    const rhs = pairing(p, q1).mul(pairing(p, q2));
    try std.testing.expect(lhs.eql(rhs));
}

test "pairingCheck identity: e(P,Q) * e(-P,Q) == 1" {
    const p = g1.Affine.generator;
    const neg_p = g1Gen().negate().toAffine();
    const q = g2.Affine.generator;

    try std.testing.expect(pairingCheck(&.{
        .{ .p = p, .q = q },
        .{ .p = neg_p, .q = q },
    }));
}

test "pairingCheck rejects a non-trivial product: e(P,Q) alone is not 1" {
    const p = g1.Affine.generator;
    const q = g2.Affine.generator;
    try std.testing.expect(!pairingCheck(&.{.{ .p = p, .q = q }}));
}

test "final exponentiation lands in the order-r subgroup: e(G1,G2)^r == 1" {
    const e = pairing(g1.Affine.generator, g2.Affine.generator);
    const scalar_mod = @import("scalar.zig");
    try std.testing.expect(powBig(e, &scalar_mod.r_bytes).eql(Fp12.one));
}

test "pairing symmetry: e([a]P, Q) == e(P, [a]Q) for a = 7" {
    // [7]G via double-and-add on each side's own group arithmetic.
    const p7 = g1Gen().double().double().double().add(g1Gen().negate()).toAffine(); // [8-1]G1
    const q7 = g2Gen().double().double().double().add(g2Gen().negate()).toAffine(); // [8-1]G2
    const lhs = pairing(p7, g2.Affine.generator);
    const rhs = pairing(g1.Affine.generator, q7);
    try std.testing.expect(lhs.eql(rhs));
    // ... and both equal e(G1,G2)^7.
    const base = pairing(g1.Affine.generator, g2.Affine.generator);
    try std.testing.expect(lhs.eql(powSmall(base, 7)));
}

test "pairingCheck accepts a 3-pair product that multiplies to 1" {
    // e(P,Q) * e(P,Q) * e([-2]P,Q) == e([2]P,Q) * e([2]P,Q)^-1 == 1.
    const p = g1.Affine.generator;
    const q = g2.Affine.generator;
    const neg_2p = g1Gen().double().negate().toAffine();
    try std.testing.expect(pairingCheck(&.{
        .{ .p = p, .q = q },
        .{ .p = p, .q = q },
        .{ .p = neg_2p, .q = q },
    }));
}

test "pairing with either input at infinity is 1 (and skips the line math)" {
    const e1 = pairing(g1.Affine.identity, g2.Affine.generator);
    const e2 = pairing(g1.Affine.generator, g2.Affine.identity);
    try std.testing.expect(e1.eql(Fp12.one));
    try std.testing.expect(e2.eql(Fp12.one));
    // An infinity pair contributes a trivial factor in a multi-pairing.
    try std.testing.expect(pairingCheck(&.{
        .{ .p = g1.Affine.generator, .q = g2.Affine.identity },
        .{ .p = g1.Affine.identity, .q = g2.Affine.generator },
    }));
}

// ── the AFFINE Miller loop, kept as a test-only reference ───────────────
//
// This is the implementation the module shipped previously, when
// `doublingStep`/`additionStep` went Jacobian to stop paying an `Fp2.inv`
// per step (see `TwistPoint`). It is retained here, and ONLY here, as the
// differential oracle for that change — the same role `g2.zig` gives
// `subgroupCheckByOrder`. It is not a re-derivation of the new formulas
// (a test that recomputes what it checks cannot fail): it is the OLD
// algorithm, computing `λ` explicitly with an inversion.

const AffineTwistPoint = struct { x: Fp2, y: Fp2 };

fn lineEvalAffineRef(lambda: Fp2, x_ref: Fp2, y_ref: Fp2, p: g1.Affine) Fp12 {
    const c00 = lambda.mul(x_ref).sub(y_ref);
    const c01 = Fp2{
        .c0 = lambda.c0.mul(p.x).neg(),
        .c1 = lambda.c1.mul(p.x).neg(),
    };
    const c11 = Fp2{ .c0 = p.y, .c1 = Fp.zero };
    return .{
        .c0 = .{ .c0 = c00, .c1 = c01, .c2 = Fp2.zero },
        .c1 = .{ .c0 = Fp2.zero, .c1 = c11, .c2 = Fp2.zero },
    };
}

fn doublingStepAffineRef(t: *AffineTwistPoint, p: g1.Affine) Fp12 {
    const xx = t.x.square();
    const three_xx = xx.add(xx).add(xx);
    const two_y = t.y.add(t.y);
    const lambda = three_xx.mul(two_y.inv() catch unreachable);
    const line = lineEvalAffineRef(lambda, t.x, t.y, p);
    const x3 = lambda.square().sub(t.x).sub(t.x);
    const y3 = lambda.mul(t.x.sub(x3)).sub(t.y);
    t.* = .{ .x = x3, .y = y3 };
    return line;
}

fn additionStepAffineRef(t: *AffineTwistPoint, q: g2.Affine, p: g1.Affine) Fp12 {
    const lambda = t.y.sub(q.y).mul(t.x.sub(q.x).inv() catch unreachable);
    const line = lineEvalAffineRef(lambda, q.x, q.y, p);
    const x3 = lambda.square().sub(t.x).sub(q.x);
    const y3 = lambda.mul(t.x.sub(x3)).sub(t.y);
    t.* = .{ .x = x3, .y = y3 };
    return line;
}

/// The single-pair `multiMillerLoop` as it was before the change.
fn millerLoopAffineRef(p: g1.Affine, q: g2.Affine) Fp12 {
    if (p.infinity or q.infinity) return Fp12.one;
    var t: AffineTwistPoint = .{ .x = q.x, .y = q.y };
    var f = Fp12.one;
    var bit: u6 = 62;
    while (true) : (bit -= 1) {
        f = f.square();
        f = f.mul(doublingStepAffineRef(&t, p));
        if ((bls_x_abs >> bit) & 1 == 1) f = f.mul(additionStepAffineRef(&t, q, p));
        if (bit == 0) break;
    }
    return f.conjugate();
}

test "differential: the projective Miller loop pairs identically to the affine one" {
    // Randomized, but with a FIXED seed so a failure is reproducible.
    var prng = std.Random.DefaultPrng.init(0x1eaf5eed);
    const rand = prng.random();

    for (0..12) |_| {
        // 31-byte scalars are always below r (~2^255), so both points are
        // genuine subgroup elements — the inputs the pairing is defined on.
        var a: [31]u8 = undefined;
        var b: [31]u8 = undefined;
        rand.bytes(&a);
        rand.bytes(&b);
        const p = g1Gen().scalarMulBytes(&a).toAffine();
        const q = g2Gen().scalarMulBytes(&b).toAffine();
        if (p.infinity or q.infinity) continue;

        // The RAW Miller values differ by the Fp2 scale factors the
        // projective steps introduce -- that is the whole point, and the
        // test above proves the final exponentiation kills them. What must
        // agree is the PAIRING.
        const want = finalExponentiation(millerLoopAffineRef(p, q));
        try std.testing.expect(pairing(p, q).eql(want));
    }
}

test "an Fp2 factor on a line value does not change the pairing" {
    // THE LEMMA the inversion-free Miller steps rest on: `doublingStep`
    // and `additionStep` hand `lineValue` coefficients multiplied through
    // by a nonzero `Fp2` scale (`2YZ³` and `Z·h` respectively), because
    // that is what clears the denominators `λ` would otherwise need an
    // inversion for. It is free because the final exponentiation's easy
    // part raises to `p^6 − 1` and `Frobenius^6` fixes `Fp6` — hence
    // `Fp2` — elementwise, so `c^(p^6−1) = 1` for every `c ∈ Fp6*`.
    const p = g1.Affine.generator;
    const q = g2.Affine.generator;
    const base = pairing(p, q);
    const raw = millerLoop(p, q);

    // A real, non-trivial Fp2 element (the G2 generator's x), embedded in
    // Fp12 the way `lineValue` embeds its own coefficients.
    const scale = Fp12{
        .c0 = .{ .c0 = q.x, .c1 = Fp2.zero, .c2 = Fp2.zero },
        .c1 = .{ .c0 = Fp2.zero, .c1 = Fp2.zero, .c2 = Fp2.zero },
    };
    try std.testing.expect(!scale.isZero());
    try std.testing.expect(finalExponentiation(raw.mul(scale)).eql(base));
    // The accumulator SQUARES what it has folded in, so powers of such a
    // factor have to be free too, not just one copy of it.
    try std.testing.expect(finalExponentiation(raw.mul(scale).mul(scale)).eql(base));

    // The argument is really about all of Fp6, not just the Fp2 slot.
    const wider = Fp12{
        .c0 = raw.c0,
        .c1 = .{ .c0 = Fp2.zero, .c1 = Fp2.zero, .c2 = Fp2.zero },
    };
    try std.testing.expect(!wider.isZero());
    try std.testing.expect(finalExponentiation(raw.mul(wider)).eql(base));

    // CONTROL, so this test cannot pass for the trivial reason that the
    // final exponentiation collapses everything: squaring the raw value
    // DOES change the pairing (to `base^2`, which differs from `base`
    // because `e(G1, G2) != 1` — the non-degeneracy test above).
    //
    // ⚠ A factor with a `w`-component is NOT a valid control here, which
    // is the mistake this line replaced: `(c·w)^(p^6−1) = −1` for
    // `c ∈ Fp2`, and `p^2 + 1` is EVEN, so the easy part kills that too —
    // exactly the argument `lineValue`'s doc comment already makes for
    // the twisted-image evaluation's own `w^3` factor.
    try std.testing.expect(!finalExponentiation(raw.mul(raw)).eql(base));
}

test "sparse line multiply == dense Fp12.mul by the promoted line" {
    var prng = std.Random.DefaultPrng.init(0x5ba75e);
    const rand = prng.random();
    for (0..16) |_| {
        var a: [31]u8 = undefined;
        var b: [31]u8 = undefined;
        rand.bytes(&a);
        rand.bytes(&b);
        const p = g1Gen().scalarMulBytes(&a).toAffine();
        const q = g2Gen().scalarMulBytes(&b).toAffine();
        // A dense accumulator (a raw Miller value) and real line values from
        // both step kinds, at a T that is not Q.
        const f = millerLoop(p, q);
        var t = TwistPoint.fromAffine(q);
        const ld = doublingStep(&t, p);
        var degenerate: u8 = 0;
        const la = additionStep(&t, q, p, &degenerate);
        try std.testing.expectEqual(@as(u8, 0), degenerate);
        try std.testing.expect(mulByLine(f, ld).eql(f.mul(lineValue(ld.c00, ld.c01, ld.c11))));
        try std.testing.expect(mulByLine(f, la).eql(f.mul(lineValue(la.c00, la.c01, la.c11))));
        // Every coefficient on its own, so a slot mix-up cannot cancel out.
        const z = Fp2.zero;
        for ([_]Line{ .{ .c00 = ld.c00, .c01 = z, .c11 = z }, .{ .c00 = z, .c01 = ld.c01, .c11 = z }, .{ .c00 = z, .c01 = z, .c11 = ld.c11 } }) |l| {
            try std.testing.expect(mulByLine(f, l).eql(f.mul(lineValue(l.c00, l.c01, l.c11))));
        }
    }
}

test "the sparse Miller walk returns the dense walk's raw value" {
    var prng = std.Random.DefaultPrng.init(0x5ba75f);
    const rand = prng.random();
    var pairs: [3]PairingPair = undefined;
    for (&pairs) |*pr| {
        var a: [31]u8 = undefined;
        var b: [31]u8 = undefined;
        rand.bytes(&a);
        rand.bytes(&b);
        pr.* = .{ .p = g1Gen().scalarMulBytes(&a).toAffine(), .q = g2Gen().scalarMulBytes(&b).toAffine() };
    }
    for (1..pairs.len + 1) |n| {
        try std.testing.expect(millerLoopBatchImpl(true, pairs[0..n]).eql(millerLoopBatchImpl(false, pairs[0..n])));
    }
}

test "bench: Miller loop, sparse vs dense line multiply (opt-in BLS12_381_BENCH)" {
    const bench = @import("bench.zig");
    if (!bench.enabled()) return error.SkipZigTest;
    // drand's beacon check: two pairs, one shared walk.
    var a: [31]u8 = @splat(0x11);
    const b: [31]u8 = @splat(0x22);
    var pairs: [2]PairingPair = undefined;
    pairs[0] = .{ .p = g1Gen().scalarMulBytes(&a).toAffine(), .q = g2.Affine.generator };
    a[0] = 0x33;
    pairs[1] = .{ .p = g1Gen().scalarMulBytes(&a).toAffine(), .q = g2Gen().scalarMulBytes(&b).toAffine() };
    const S = struct {
        fn dense(ps: *const [2]PairingPair) void {
            std.mem.doNotOptimizeAway(millerLoopBatchImpl(false, ps));
        }
        fn sparse(ps: *const [2]PairingPair) void {
            std.mem.doNotOptimizeAway(millerLoopBatchImpl(true, ps));
        }
        fn checkDense(ps: *const [2]PairingPair) void {
            std.mem.doNotOptimizeAway(finalExponentiation(millerLoopBatchImpl(false, ps).conjugate()));
        }
        fn checkSparse(ps: *const [2]PairingPair) void {
            std.mem.doNotOptimizeAway(finalExponentiation(millerLoopBatchImpl(true, ps).conjugate()));
        }
    };
    bench.ab("miller 2-pair (A dense, B sparse)", 50, &pairs, S.dense, S.sparse);
    bench.ab("pairing check 2-pair (A dense, B sparse)", 30, &pairs, S.checkDense, S.checkSparse);
}

const testkit = @import("testkit");
const hexBytes = testkit.hex.bytes;

// KAT: e(G1.generator, G2.generator), byte-exact in this module's own
// Fp12.toBytes wire order (c1||c0, high-to-low through the tower).
// PRIMARY SOURCE (fetched 2026-07-14):
// draft-irtf-cfrg-pairing-friendly-curves-11, Appendix B, the
// BLS12_381 optimal-ate test vector — its twelve flat-basis GF(p)
// coefficients `e_0..e_11` (coefficient of `w^j`'s Fp2 = `(e_2j,
// e_2j+1)`) reordered mechanically into this module's tower/wire
// layout: wire = e_11 e_10 e_9 e_8 e_7 e_6 (the c1 half, high slots
// first) || e_5 e_4 e_3 e_2 e_1 e_0 (the c0 half). The draft's input
// points were confirmed to be this module's own G1/G2 generators.
// CROSS-CHECK: `ethereum/py_ecc` 8.0.0's
// `py_ecc.bls12_381.pairing(G2, G1)` (independently computed, its flat
// `Fp[w]/(w^12-2w^6+2)` output converted into this tower via
// `u = w^6 - 1`, the conversion first validated as a ring isomorphism
// on random products) agrees with the draft value up to EXACTLY one
// conjugation — py_ecc's Miller loop walks `|x|` WITHOUT the
// negative-seed conjugation (verified by reading its
// `bls12_381_pairing.py`), so its output is the canonical value's
// conjugate (= Gt inverse); the c0 halves are byte-identical and the
// c1 halves exactly negate, which the second test below pins. See
// `NOTICE`'s "Verification performed (Part-2 crypto-core pass)".
const e_g1_g2_hex =
    "1454814f3085f0e6602247671bc408bbce2007201536818c901dbd4d2095dd86c1ec8b888e59611f60a301af7776be3d" ++ // e_11
    "10900338a92ed0b47af211636f7cfdec717b7ee43900eee9b5fc24f0000c5874d4801372db478987691c566a8c474978" ++ // e_10
    "0fe63f185f56dd29150fc498bbeea78969e7e783043620db33f75a05a0a2ce5c442beaff9da195ff15164c00ab66bdde" ++ // e_9
    "0e61c752414ca5dfd258e9606bac08daec29b3e2c57062669556954fb227d3f1260eedf25446a086b0844bcd43646c10" ++ // e_8
    "08890726743a1f94a8193a166800b7787744a8ad8e2f9365db76863e894b7a11d83f90d873567e9d645ccf725b32d26f" ++ // e_7
    "01ecfcf31c86257ab00b4709c33f1c9c4e007659dd5ffc4a735192167ce197058cfb4c94225e7f1b6c26ad9ba68f63bc" ++ // e_6
    "111061f398efc2a97ff825b04d21089e24fd8b93a47e41e60eae7e9b2a38d54fa4dedced0811c34ce528781ab9e929c7" ++ // e_5
    "09c92cf02f3cd3d2f9d34bc44eee0dd50314ed44ca5d30ce6a9ec0539be7a86b121edc61839ccc908c4bdde256cd6048" ++ // e_4
    "16deedaa683124fe7260085184d88f7d036b86f53bb5b7f1fc5e248814782065413e7d958d17960109ea006b2afdeb5f" ++ // e_3
    "095668fb4a02fe930ed44767834c915b283b1c6ca98c047bd4c272e9ac3f3ba6ff0b05a93e59c71fba77bce995f04692" ++ // e_2
    "153ce14a76a53e205ba8f275ef1137c56a566f638b52d34ba3bf3bf22f277d70f76316218c0dfd583a394b8448d2be7f" ++ // e_1
    "11619b45f61edfe3b47a15fac19442526ff489dcda25e59121d9931438907dfd448299a87dde3a649bdba96e84d54558"; //   e_0

// The py_ecc 8.0.0 cross-check value (see the KAT comment above): the
// canonical vector's CONJUGATE — c0 half identical, c1 half negated.
const e_g1_g2_pyecc_hex =
    "05ac909b08f9f5b3eaf9604f2787a41b96574464de4e9132d7131553d61b189d5cbf747622fa9ee0595bfe508888ec6e" ++
    "09710eb1905115e5d0299652d3ceaeeaf2fbcca0ba8423d5b134adb0f6a49daf4a2bec8bd60c767850e2a99573b86133" ++
    "0a1ad2d1da290971360be31d875d054dfa8f6401ef4ef1e43339789b560e27c7da8014ff13b26a00a4e8b3ff5498eccd" ++
    "0b9f4a97f83340ba78c2be55d79fa3fc784d97a22e14b058d1da3d5144892232f89d120c5d0d5f79097ab432bc9b3e9b" ++
    "11780ac3c545c705a3026d9fdb4af55eed32a2d765557f598bba4c626d657c12466c6f263dfd816255a2308da4ccd83c" ++
    "181414f71cf9c11f9b1060ac800c903b1676d52b16251674f3df408a79cf5f1e91b0b36a8ef580e44dd85264597046ef" ++
    "111061f398efc2a97ff825b04d21089e24fd8b93a47e41e60eae7e9b2a38d54fa4dedced0811c34ce528781ab9e929c7" ++
    "09c92cf02f3cd3d2f9d34bc44eee0dd50314ed44ca5d30ce6a9ec0539be7a86b121edc61839ccc908c4bdde256cd6048" ++
    "16deedaa683124fe7260085184d88f7d036b86f53bb5b7f1fc5e248814782065413e7d958d17960109ea006b2afdeb5f" ++
    "095668fb4a02fe930ed44767834c915b283b1c6ca98c047bd4c272e9ac3f3ba6ff0b05a93e59c71fba77bce995f04692" ++
    "153ce14a76a53e205ba8f275ef1137c56a566f638b52d34ba3bf3bf22f277d70f76316218c0dfd583a394b8448d2be7f" ++
    "11619b45f61edfe3b47a15fac19442526ff489dcda25e59121d9931438907dfd448299a87dde3a649bdba96e84d54558";

test "KAT: pairing(G1, G2) matches the IETF draft's optimal-ate test vector" {
    const expected = hexBytes(Fp12.encoded_bytes, e_g1_g2_hex);
    const e = pairing(g1.Affine.generator, g2.Affine.generator);
    try std.testing.expectEqualSlices(u8, &expected, &e.toBytes());
}

test "KAT cross-check: py_ecc's value is exactly the conjugate (negative-seed convention)" {
    const expected = hexBytes(Fp12.encoded_bytes, e_g1_g2_pyecc_hex);
    const e = pairing(g1.Affine.generator, g2.Affine.generator);
    try std.testing.expectEqualSlices(u8, &expected, &e.conjugate().toBytes());
}

fn expectGtMember(e: Fp12) !void {
    try std.testing.expect(!e.isZero());
    var acc = Fp12.one;
    for (@import("scalar.zig").r_bytes) |byte| {
        for (0..8) |i| {
            acc = acc.square();
            if ((byte << @intCast(i)) & 0x80 != 0) acc = acc.mul(e);
        }
    }
    try std.testing.expect(acc.eql(Fp12.one));
}

test "no-panic: isZeroCt sees every limb of every slot, and agrees with isZero" {
    try std.testing.expect(isZeroCt(Fp12.zero));
    inline for (.{ "c0", "c1" }) |h| inline for (.{ "c0", "c1", "c2" }) |s| inline for (.{ "c0", "c1" }) |c| {
        for (0..Fp.zero.limbs.len) |i| {
            var f = Fp12.zero;
            @field(@field(@field(f, h), s), c).limbs[i] = 1;
            try std.testing.expect(!isZeroCt(f));
            try std.testing.expect(!f.isZero());
        }
    };
    // Zero has one representation, however it comes about.
    const minus_one = Fp.zero.sub(Fp.one);
    const zeros = [_]Fp{
        Fp.zero.neg(),               Fp.one.sub(Fp.one),     Fp.one.add(minus_one),
        minus_one.neg().sub(Fp.one), Fp.zero.mul(minus_one), Fp.zero.square(),
        try Fp.fromBytes(@splat(0)),
    };
    for (zeros) |z| {
        var f = Fp12.zero;
        f.c1.c1.c0 = z;
        try std.testing.expect(isZeroCt(f));
    }
}

test "no-panic: finalExponentiation maps zero to zero and nothing else" {
    try std.testing.expect(finalExponentiation(Fp12.zero).isZero());
    try std.testing.expect(finalExponentiation(Fp12.one).eql(Fp12.one));
    // One nonzero slot is a unit, wherever it is.
    var lone = Fp12.zero;
    lone.c1.c2.c1 = Fp.one;
    try expectGtMember(finalExponentiation(lone));
}

test "no-panic: an honest identity in a pair still contributes 1" {
    const g = g1.Affine.generator;
    const h = g2.Affine.generator;
    const p0 = g1.Affine.identity;
    const q0 = g2.Affine.identity;
    const e = pairing(g, h);
    try std.testing.expect(!e.isZero());
    // A single pair, each side and both.
    for ([_]PairingPair{ .{ .p = p0, .q = h }, .{ .p = g, .q = q0 }, .{ .p = p0, .q = q0 } }) |pair| {
        try std.testing.expect(multiMillerLoop(&.{pair}).eql(Fp12.one));
        try std.testing.expect(pairing(pair.p, pair.q).eql(Fp12.one));
        try std.testing.expect(pairingCheck(&.{pair}));
    }
    // A mixed batch is the batch without them: once not 1, once 1.
    try std.testing.expect(finalExponentiation(multiMillerLoop(&.{
        .{ .p = p0, .q = h }, .{ .p = g, .q = h }, .{ .p = g, .q = q0 },
    })).eql(e));
    try std.testing.expect(pairingCheck(&.{
        .{ .p = g, .q = h },
        .{ .p = p0, .q = h },
        .{ .p = g1Gen().negate().toAffine(), .q = h },
        .{ .p = g, .q = q0 },
    }));
    // All identities, over more than one batch; and no pair at all.
    const all: [2 * miller_batch_max + 1]PairingPair = @splat(.{ .p = p0, .q = q0 });
    try std.testing.expect(multiMillerLoop(&all).eql(Fp12.one));
    try std.testing.expect(pairingCheck(&all));
    try std.testing.expect(pairingCheck(&.{}));
}

/// A pair whose walk degenerates is refused in every position: alone, beside
/// its mirror image, among good pairs whose product is 1, and in either of
/// two batches.
fn expectRefused(q: g2.Affine) !void {
    const g = g1.Affine.generator;
    const neg_g = g1Gen().negate().toAffine();
    const h = g2.Affine.generator;
    const bad: PairingPair = .{ .p = g, .q = q };
    const mirror: PairingPair = .{ .p = neg_g, .q = q };
    try std.testing.expect(multiMillerLoop(&.{bad}).isZero());
    try std.testing.expect(pairing(g, q).isZero());
    try std.testing.expect(!pairingCheck(&.{bad}));
    try std.testing.expect(!pairingCheck(&.{ bad, mirror }));
    const good = [2]PairingPair{ .{ .p = g, .q = h }, .{ .p = neg_g, .q = h } };
    try std.testing.expect(pairingCheck(&good));
    try std.testing.expect(!pairingCheck(&.{ bad, good[0], good[1], mirror }));
    try std.testing.expect(!pairingCheck(&.{ good[0], bad, good[1] }));
    var many: [2 * miller_batch_max]PairingPair = undefined;
    for (&many, 0..) |*m, i| m.* = good[i % 2];
    try std.testing.expect(pairingCheck(&many));
    many[1] = bad;
    many[3] = mirror;
    try std.testing.expect(!pairingCheck(&many));
    many[1] = good[1];
    many[3] = good[1];
    many[miller_batch_max + 1] = bad;
    many[miller_batch_max + 3] = mirror;
    try std.testing.expect(!pairingCheck(&many));
}

test "no-panic: an off-curve Q whose doubling reaches y = 0 is refused" {
    // (1, 0): on y^2 = x^3 - 1, of order 2 there. (0, 0): every line is zero.
    try expectRefused(.{ .x = Fp2.one, .y = Fp2.zero });
    try expectRefused(.{ .x = Fp2.zero, .y = Fp2.zero });
}

/// `r * h2 / 13^2`: takes a point of the twist to its 13-part.
const to_order_13_part = hexBytes(95, "04005449cda731a7136c440a0c65b728ba1c1fa6b6708356f3b9bdc84396cab33907d71557a7" ++
    "d33677f5d45f7cedb8cfdac10ff1fc5b48d6461e907737d78e96568f2d18c750b4b3ca5c33c3" ++
    "fd8ff8a70629888281914529f4e3380941cfdd");

/// `n` points of order 13 on the twist, outside `G2`.
fn order13Points(comptime n: usize) ![n]g2.Affine {
    const hash_to_curve = @import("hash_to_curve.zig");
    var out: [n]g2.Affine = undefined;
    var found: usize = 0;
    for (1..200) |k| {
        const u: Fp2 = .{ .c0 = try Fp.fromInt(usize, k), .c1 = Fp.one };
        var q = g2.Jacobian.fromAffine(hash_to_curve.mapToCurveG2(u)).scalarMulBytes(&to_order_13_part);
        if (q.isIdentity()) continue;
        const next = q.scalarMulBytes(&.{13});
        if (!next.isIdentity()) q = next; // order 13^2
        try std.testing.expect(q.scalarMulBytes(&.{13}).isIdentity());
        try std.testing.expect(q.isOnCurve() and !q.subgroupCheck());
        out[found] = q.toAffine();
        found += 1;
        if (found == n) return out;
    }
    return error.TestUnexpectedResult;
}

test "no-panic: a Q of order 13 on the twist (T = -Q at the third addition) is refused" {
    for (try order13Points(2)) |q| {
        // The unchecked decoder hands such a point out.
        const decoded = try g2.fromBytesCompressedUnchecked(g2.toBytesCompressed(q));
        try std.testing.expectError(error.NotInSubgroup, g2.fromBytesCompressed(g2.toBytesCompressed(q)));
        try expectRefused(decoded);
        // `T = +Q`-side: the sign of Q does not matter.
        try expectRefused(g2.Jacobian.fromAffine(q).negate().toAffine());
    }
}
