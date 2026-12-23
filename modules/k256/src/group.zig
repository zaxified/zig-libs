// SPDX-License-Identifier: MIT

//! group — the secp256k1 curve group over k256's base field `Fe`.
//!
//! Points are homogeneous projective `(X : Y : Z)` with affine `(X/Z, Y/Z)`, and
//! the add/double use the **Renes–Costello–Batina complete formulas**
//! (eprint 2015/1060, algorithms 7 & 9) — the same exception-free, branch-free
//! law `std.crypto.ecc.Secp256k1` uses. secp256k1 has prime order (cofactor 1),
//! so these formulas are complete for ALL inputs (identity, equal points,
//! inverses), which is exactly what makes the constant-time `mul` ladder below
//! safe with no special cases. Because the arithmetic is identical to std's and
//! runs over `Fe` (which is byte-exact vs std's field), the whole group is
//! byte-exact vs `std.crypto.ecc.Secp256k1` at the point level — the oracle
//! differential in `oracle_test.zig` pins it.
//!
//! Scalar multiplication:
//!   * `mul` — CONSTANT-TIME fixed-window (w = 4, signed digits) multiply over
//!     a per-call table of the point's first eight multiples, built from the
//!     comb's own constant-time digit recoding and masked gather (secret
//!     scalars on an arbitrary point: ECDH). `mulLadder` keeps the previous
//!     bit-by-bit `cMov` ladder as its differential oracle.
//!   * `mulPublic` — VARIABLE-TIME single-base multiply for public scalars, the
//!     dispatch point for the gated GLV core (`mulPublicGlv`, IMPLEMENTED);
//!     portable fallback is a plain vartime double-and-add.
//!   * `mulDoubleBasePublic` — VARIABLE-TIME `s1·P1 + s2·P2`, the verifier's
//!     `s·G − e·P` workhorse; under the same gate it runs the GLV 4-way
//!     interleaved combine.
//!
//! The simple double-and-add forms remain as the proven portable oracle the
//! GLV paths are differentially pinned to (and the non-gated fallback).

const std = @import("std");
const builtin = @import("builtin");
/// Test-only (`build.zig`'s `test_deps`, never `deps`): fuzz corpus framing.
const gate = @import("gate.zig");
const field = @import("field.zig");
const scalarmod = @import("scalar.zig");
const ecmult = @import("ecmult.zig");

const IdentityElementError = std.crypto.errors.IdentityElementError;
const EncodingError = std.crypto.errors.EncodingError;
const NonCanonicalError = std.crypto.errors.NonCanonicalError;
const NotSquareError = std.crypto.errors.NotSquareError;

/// A point on secp256k1 in projective coordinates.
pub const Secp256k1 = struct {
    x: Fe,
    y: Fe,
    z: Fe = Fe.one,

    /// The curve constant `b` in `y² = x³ + b`.
    pub const B = Fe.fromInt(7) catch unreachable;

    /// The base-field element type, exposed as `Secp256k1.Fe` to mirror
    /// `std.crypto.ecc.Secp256k1.Fe` so the Bitcoin/LN consumers that alias
    /// `const Fe = Secp256k1.Fe;` are drop-in on k256.
    pub const Fe = field.Fe;
    /// The scalar field (mod the group order `n`), exposed as
    /// `Secp256k1.scalar` to mirror `std.crypto.ecc.Secp256k1.scalar`. This is
    /// std's constant-time scalar field verbatim (see `scalar.zig`'s scope
    /// note), so consumers aliasing `const scalar = Secp256k1.scalar;` are
    /// drop-in.
    pub const scalar = scalarmod.scalar;

    /// The standard base point `G`.
    pub const basePoint = Secp256k1{
        .x = Fe.fromInt(55066263022277343669578718895168534326250603453777594175500187360389116729240) catch unreachable,
        .y = Fe.fromInt(32670510020758816978083085130507043184471273380659243275938904335757337482424) catch unreachable,
        .z = Fe.one,
    };

    /// The neutral element `(0 : 1 : 0)`.
    pub const identityElement = Secp256k1{ .x = Fe.zero, .y = Fe.one, .z = Fe.zero };

    /// Reject the neutral element (mirrors std's check: `z = 0`, or the affine
    /// identity `(0, 0/1)` a formula could produce).
    pub fn rejectIdentity(p: Secp256k1) IdentityElementError!void {
        const affine_0 = @intFromBool(p.x.equivalent(AffineCoordinates.identityElement.x)) &
            (@intFromBool(p.y.isZero()) | @intFromBool(p.y.equivalent(AffineCoordinates.identityElement.y)));
        const is_identity = @intFromBool(p.z.isZero()) | affine_0;
        if (is_identity != 0) return error.IdentityElement;
    }

    /// `rejectIdentity` with the verdict laundered through `blackBox`, so it
    /// compiles to ONE conditional jump. The comb's endpoint check (it reveals
    /// only "the result is O", i.e. `s ≡ 0 mod n`): with the plain form LLVM
    /// split it into two jumps after the w = 6 rewrite (ctgrind
    /// `comb` row: two contexts at the same line instead of one).
    fn rejectIdentityOneBranch(p: Secp256k1) IdentityElementError!void {
        const affine_0 = @intFromBool(p.x.equivalent(AffineCoordinates.identityElement.x)) &
            (@intFromBool(p.y.isZero()) | @intFromBool(p.y.equivalent(AffineCoordinates.identityElement.y)));
        const is_identity: u64 = @intFromBool(p.z.isZero()) | affine_0;
        if (blackBox(is_identity) != 0) return error.IdentityElement;
    }

    /// Build a point from affine coordinates, checking the curve equation.
    pub fn fromAffineCoordinates(p: AffineCoordinates) EncodingError!Secp256k1 {
        const x = p.x;
        const y = p.y;
        const x3B = x.sq().mul(x).add(B);
        const yy = y.sq();
        const on_curve = @intFromBool(x3B.equivalent(yy));
        const is_identity = @intFromBool(x.equivalent(AffineCoordinates.identityElement.x)) &
            @intFromBool(y.equivalent(AffineCoordinates.identityElement.y));
        if ((on_curve | is_identity) == 0) return error.InvalidEncoding;
        var ret = Secp256k1{ .x = x, .y = y, .z = Fe.one };
        ret.z.cMov(Secp256k1.identityElement.z, is_identity);
        return ret;
    }

    /// Build a point from serialized affine coordinates.
    pub fn fromSerializedAffineCoordinates(xs: [32]u8, ys: [32]u8, endian: std.builtin.Endian) (NonCanonicalError || EncodingError)!Secp256k1 {
        const x = try Fe.fromBytes(xs, endian);
        const y = try Fe.fromBytes(ys, endian);
        return fromAffineCoordinates(.{ .x = x, .y = y });
    }

    /// Recover the `y` coordinate for a given `x` and parity, i.e. BIP340's
    /// `lift_x` when `is_odd = false`. `error.NotSquare` if `x³ + 7` is not a QR.
    pub fn recoverY(x: Fe, is_odd: bool) NotSquareError!Fe {
        const x3B = x.sq().mul(x).add(B);
        var y = try x3B.sqrt();
        const yn = y.neg();
        y.cMov(yn, @intFromBool(is_odd) ^ @intFromBool(y.isOdd()));
        return y;
    }

    /// Deserialize a SEC1-encoded point (compressed 02/03, uncompressed 04, or
    /// the single-byte 00 identity).
    pub fn fromSec1(s: []const u8) (EncodingError || NotSquareError || NonCanonicalError)!Secp256k1 {
        if (s.len < 1) return error.InvalidEncoding;
        const encoded = s[1..];
        switch (s[0]) {
            0 => {
                if (encoded.len != 0) return error.InvalidEncoding;
                return Secp256k1.identityElement;
            },
            2, 3 => {
                if (encoded.len != 32) return error.InvalidEncoding;
                const x = try Fe.fromBytes(encoded[0..32].*, .big);
                const y = try recoverY(x, s[0] == 3);
                return Secp256k1{ .x = x, .y = y };
            },
            4 => {
                if (encoded.len != 64) return error.InvalidEncoding;
                const x = try Fe.fromBytes(encoded[0..32].*, .big);
                const y = try Fe.fromBytes(encoded[32..64].*, .big);
                return fromAffineCoordinates(.{ .x = x, .y = y });
            },
            else => return error.InvalidEncoding,
        }
    }

    /// Serialize using the compressed SEC1 format.
    pub fn toCompressedSec1(p: Secp256k1) [33]u8 {
        var out: [33]u8 = undefined;
        const xy = p.affineCoordinates();
        out[0] = if (xy.y.isOdd()) 3 else 2;
        out[1..].* = xy.x.toBytes(.big);
        return out;
    }

    /// Serialize using the uncompressed SEC1 format.
    pub fn toUncompressedSec1(p: Secp256k1) [65]u8 {
        var out: [65]u8 = undefined;
        out[0] = 4;
        const xy = p.affineCoordinates();
        out[1..33].* = xy.x.toBytes(.big);
        out[33..65].* = xy.y.toBytes(.big);
        return out;
    }

    /// Negate a point.
    pub fn neg(p: Secp256k1) Secp256k1 {
        return .{ .x = p.x, .y = p.y.neg(), .z = p.z };
    }

    /// Double a point (RCB algorithm 9, complete for `a = 0`).
    pub fn dbl(p: Secp256k1) Secp256k1 {
        var t0 = p.y.sq();
        var Z3 = t0.dbl();
        Z3 = Z3.dbl();
        Z3 = Z3.dbl();
        var t1 = p.y.mul(p.z);
        var t2 = p.z.sq();
        t2 = t2.mulSmall(21); // 3b, b = 7
        var X3 = t2.mul(Z3);
        var Y3 = t0.add(t2);
        Z3 = t1.mul(Z3);
        t1 = t2.dbl();
        t2 = t1.add(t2);
        t0 = t0.sub(t2);
        Y3 = t0.mul(Y3);
        Y3 = X3.add(Y3);
        t1 = p.x.mul(p.y);
        X3 = t0.mul(t1);
        X3 = X3.dbl();
        return .{ .x = X3, .y = Y3, .z = Z3 };
    }

    /// Add two points (RCB algorithm 7, complete for all inputs on this
    /// prime-order curve).
    pub fn add(p: Secp256k1, q: Secp256k1) Secp256k1 {
        var t0 = p.x.mul(q.x);
        var t1 = p.y.mul(q.y);
        var t2 = p.z.mul(q.z);
        var t3 = p.x.add(p.y);
        var t4 = q.x.add(q.y);
        t3 = t3.mul(t4);
        t4 = t0.add(t1);
        t3 = t3.sub(t4);
        t4 = p.y.add(p.z);
        var X3 = q.y.add(q.z);
        t4 = t4.mul(X3);
        X3 = t1.add(t2);
        t4 = t4.sub(X3);
        X3 = p.x.add(p.z);
        var Y3 = q.x.add(q.z);
        X3 = X3.mul(Y3);
        Y3 = t0.add(t2);
        Y3 = X3.sub(Y3);
        X3 = t0.dbl();
        t0 = X3.add(t0);
        t2 = t2.mulSmall(21); // 3b, b = 7
        var Z3 = t1.add(t2);
        t1 = t1.sub(t2);
        Y3 = Y3.mulSmall(21); // 3b
        X3 = t4.mul(Y3);
        t2 = t3.mul(t1);
        X3 = t2.sub(X3);
        Y3 = Y3.mul(t0);
        t1 = t1.mul(Z3);
        Y3 = t1.add(Y3);
        t0 = t0.mul(t3);
        Z3 = Z3.mul(t4);
        Z3 = Z3.add(t0);
        return .{ .x = X3, .y = Y3, .z = Z3 };
    }

    /// Subtract points.
    pub fn sub(p: Secp256k1, q: Secp256k1) Secp256k1 {
        return p.add(q.neg());
    }

    /// Return affine coordinates (one field inversion).
    pub fn affineCoordinates(p: Secp256k1) AffineCoordinates {
        const affine_0 = @intFromBool(p.x.equivalent(AffineCoordinates.identityElement.x)) &
            (@intFromBool(p.y.isZero()) | @intFromBool(p.y.equivalent(AffineCoordinates.identityElement.y)));
        const is_identity = @intFromBool(p.z.isZero()) | affine_0;
        const zinv = p.z.invert();
        var ret = AffineCoordinates{ .x = p.x.mul(zinv), .y = p.y.mul(zinv) };
        ret.cMov(AffineCoordinates.identityElement, is_identity);
        return ret;
    }

    /// `affineCoordinates` for a PUBLIC point — VARIABLE-TIME: the inversion
    /// is `Fe.invertPublic` (safegcd) and the identity test a branch. The
    /// verifiers' conversion of `s·G − e·P`. Same result as
    /// `affineCoordinates` for every input.
    pub fn affineCoordinatesPublic(p: Secp256k1) AffineCoordinates {
        const affine_0 = p.x.equivalent(AffineCoordinates.identityElement.x) and
            (p.y.isZero() or p.y.equivalent(AffineCoordinates.identityElement.y));
        if (p.z.isZero() or affine_0) return AffineCoordinates.identityElement;
        const zinv = p.z.invertPublic();
        return .{ .x = p.x.mul(zinv), .y = p.y.mul(zinv) };
    }

    /// True iff both represent the same point.
    pub fn equivalent(a: Secp256k1, b: Secp256k1) bool {
        if (a.sub(b).rejectIdentity()) {
            return false;
        } else |_| {
            return true;
        }
    }

    fn cMov(p: *Secp256k1, a: Secp256k1, c: u1) void {
        p.x.cMov(a.x, c);
        p.y.cMov(a.y, c);
        p.z.cMov(a.z, c);
    }

    // ── scalar multiplication ───────────────────────────────────────────────

    inline fn scalarValue(s_: [32]u8, endian: std.builtin.Endian) u256 {
        return std.mem.readInt(u256, &s_, endian);
    }

    /// CONSTANT-TIME scalar multiply `s·p` for a possibly-SECRET scalar and an
    /// arbitrary point — the ECDH path (`sphinx` per hop, `bolt8`'s Noise DH).
    ///
    /// Fixed-window signed-digit multiply (A1 audit F5): the scalar is
    /// recoded into `comb_t` base-2^4 digits in `[−8, 7]` by `signedDigit`, a
    /// table `(1..8)·p` is built once per call (`varBaseTable`), and the result
    /// is evaluated high window first — four doublings and ONE add per window,
    /// where the ladder paid one doubling and one add per BIT. Since
    /// 2026-12-10 that multiply is `mulGlvWithTable`: the same recoding and
    /// gather over the two ~128-bit GLV halves of the scalar (a constant-time
    /// split), 32 windows of four doublings and TWO adds — half the
    /// doublings; `mulWithTable`, the one-half form, is its oracle. Both
    /// secret-touching pieces, the recoding and the masked table select
    /// (`gatherSigned`), are the very code `combMulBaseWithTable` runs on the
    /// signing path; the table build and the loop are driven by public
    /// counters only. The complete formulas make every step exception-free,
    /// identity entries and identity `p` included.
    ///
    /// Bit-exact at the affine level to `mulLadder`, the ladder this replaced,
    /// and to std. `error.IdentityElement` if the result is the neutral element
    /// (`s ≡ 0 (mod n)`, or `p` itself is the identity).
    pub fn mul(p: Secp256k1, s_: [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        // By pointer to a zeroed local, as `combMulBase` (Zig 0.17: a by-value
        // `[32]u8` argument is a copy in the calling frame, above the burn).
        // The caller's own copy of `s_` stays the caller's (see `mulInto`).
        var s: [32]u8 = undefined;
        return mulZeroing(p, s_, endian, &s);
    }

    /// `mul`'s body with its scalar copy as an out-parameter, so a test can
    /// see the wipe (`inline`: the copy stays in `mul`'s frame, as before).
    inline fn mulZeroing(p: Secp256k1, s_: [32]u8, endian: std.builtin.Endian, s: *[32]u8) IdentityElementError!Secp256k1 {
        s.* = s_;
        defer std.crypto.secureZero(u8, s);
        const result = mulInner(p, s, endian);
        burnMulStack();
        return result;
    }

    /// `mul` with the scalar by pointer and the product into `out` (zeroed on
    /// error). `mul` keeps std's curve shape (std's `Ecdsa(Curve)` calls
    /// `Curve.basePoint.mul(k, .big)`), so the caller's frame keeps a copy of
    /// the scalar it passed;
    /// this form leaves none. Burned like `mul`.
    pub fn mulInto(p: Secp256k1, out: *Secp256k1, s_: *const [32]u8, endian: std.builtin.Endian) IdentityElementError!void {
        const result = mulIntoInner(p, out, s_, endian);
        burnMulStack();
        return result;
    }

    noinline fn mulIntoInner(p: Secp256k1, out: *Secp256k1, s_: *const [32]u8, endian: std.builtin.Endian) IdentityElementError!void {
        errdefer std.crypto.secureZero(u8, std.mem.asBytes(out));
        const tab = p.varBaseTable();
        out.* = try mulGlvWithTable(&tab, s_.*, endian);
    }

    /// `mul`'s body, one frame down so `burnMulStack` can reach what it left.
    noinline fn mulInner(p: Secp256k1, s_: *const [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        const tab = p.varBaseTable();
        return mulGlvWithTable(&tab, s_.*, endian);
    }

    /// A1 k256 R1 (re-audit). The windowed multiply left the u256
    /// image of the SECRET scalar on the dead stack twice per call at
    /// ReleaseFast (the ladder before it: once) — compiler-made copies of the
    /// wide shifts in the recoding, not a named local: zeroing `k` itself
    /// changed nothing. As in `ecdsa_recover.sign` (G2), the fix is
    /// on the region: zero `mul_stack_burn` bytes at `mulInner`'s depth.
    /// `noinline` on both is load-bearing. Pinned by `stackprobe_test.zig`.
    noinline fn burnMulStack() void {
        // Volatile 16-byte vector stores (`secureZero` is a volatile byte memset,
        // ~3 B/ns without libc; this is ~50 B/ns). 16, not 32: with a
        // 32-byte vector LLVM raised the buffer's alignment to 32 for small burns
        // (n <= 2 KiB) and realigned the frame (`and $-32, %rsp`), leaving 32..63 bytes
        // between the buffer top and the saved frame pointer unzeroed -- a callee's
        // 32-byte scalar survived there (voprf stack probe,; `align(16)` on
        // the buffer alone did not stop it). At 16 the frame needs no realignment and
        // the buffer ends at the saved frame pointer.
        const V = @Vector(2, u64);
        var buf: [mul_stack_burn / @sizeOf(V)]V align(16) = undefined;
        const p: [*]align(16) volatile V = &buf;
        for (0..buf.len) |i| p[i] = @splat(0);
    }

    /// The per-point table `mul` gathers from: `tab[j] = (j+1)·p`, projective.
    /// `pub` so the positive-control test can corrupt one entry.
    pub fn varBaseTable(p: Secp256k1) VarBaseTable {
        var tab: VarBaseTable = undefined;
        tab[0] = p;
        tab[1] = p.dbl();
        var j: usize = 2;
        while (j < comb_teeth) : (j += 1) tab[j] = tab[j - 1].add(p);
        return tab;
    }

    /// `mul` parameterised on the table, so `oracle_test.zig` can pass a
    /// deliberately-corrupted one and prove the differential has teeth. Table
    /// indices come only from the public window counter; the digit that picks
    /// an entry is consumed by the masked scan in `gatherSigned`.
    pub fn mulWithTable(tab: *const VarBaseTable, s_: [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        const k = scalarValue(s_, endian);
        // The carry runs low → high, the evaluation high → low, so the digits
        // are recoded first. They are the scalar in another form: zeroed on
        // the way out, like every other secret-derived buffer on these paths.
        var mags: [comb_t]u8 = undefined;
        var negs: [comb_t]u8 = undefined;
        defer std.crypto.secureZero(u8, &mags);
        defer std.crypto.secureZero(u8, &negs);
        var carry: u64 = 0;
        for (&mags, &negs, 0..) |*m, *ng, i| {
            const d = signedDigit(k, i, &carry);
            m.* = @truncate(d.mag);
            ng.* = @truncate(d.is_neg);
        }

        // The top window holds at most the final carry, so it starts the
        // accumulator directly instead of doubling the identity four times.
        var acc = gatherSigned(tab, mags[comb_t - 1], negs[comb_t - 1]);
        var i: usize = comb_t - 1;
        while (i > 0) {
            i -= 1;
            acc = acc.dbl().dbl().dbl().dbl();
            acc = acc.add(gatherSigned(tab, mags[i], negs[i]));
        }
        // One jump, as the comb's endpoint: with the plain form LLVM split the
        // verdict into two jumps on `-mcpu=x86_64` (ctgrind `mul` 2 in-file
        // instead of 1); the verdict itself is the public outcome.
        try acc.rejectIdentityOneBranch();
        return acc;
    }

    /// `mul`'s multiply since 2026-12-10 (O4): the GLV endomorphism under
    /// the same w = 4 signed-digit recoding and masked gather as
    /// `mulWithTable`. The scalar is split CONSTANT-TIME (`splitCt`) into
    /// `k ≡ k1 + k2·λ (mod n)` with `|k1|, |k2| < 2^128` (libsecp256k1's
    /// `secp256k1_scalar_split_lambda` bound, proven in its `scalar_impl.h`,
    /// lemmas 3 and 4: same lattice, same `g1`/`g2` rounding), so 32 windows
    /// of four doublings and TWO additions replace 64 windows of four
    /// doublings and one: half the doublings. `λ·P = (β·x, y, z)`, so the
    /// second table is the first with `x` scaled by `β` (8 field
    /// multiplies). A half's sign is XORed into each digit's negation bit.
    /// Bit-exact at the affine level to `mulWithTable` (its oracle) and std.
    /// `pub` for the positive-control test, as `mulWithTable`.
    pub fn mulGlvWithTable(tab: *const VarBaseTable, s_: [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        var tab_l: VarBaseTable = undefined;
        for (tab, &tab_l) |t, *o| o.* = .{ .x = t.x.mul(glv_beta_fe), .y = t.y, .z = t.z };
        var halves = splitCt(scalarValue(s_, endian));
        defer std.crypto.secureZero(u8, std.mem.asBytes(&halves));
        // Secret-derived like `mulWithTable`'s digits: zeroed on the way out.
        var mags: [2][glv_t]u8 = undefined;
        var negs: [2][glv_t]u8 = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&mags));
        defer std.crypto.secureZero(u8, std.mem.asBytes(&negs));
        for (&halves, &mags, &negs) |h, *hm, *hn| {
            var carry: u64 = 0;
            for (hm, hn, 0..) |*m, *ng, i| {
                const d = signedDigit(h.mag, i, &carry);
                m.* = @truncate(d.mag);
                ng.* = @truncate(d.is_neg ^ h.neg);
            }
        }
        // |k_i| < 2^128: the top window (bits 128..131) holds only the
        // final carry, a digit in {0, 1}, and never carries out itself.
        var acc = gatherSigned(tab, mags[0][glv_t - 1], negs[0][glv_t - 1])
            .add(gatherSigned(&tab_l, mags[1][glv_t - 1], negs[1][glv_t - 1]));
        var i: usize = glv_t - 1;
        while (i > 0) {
            i -= 1;
            acc = acc.dbl().dbl().dbl().dbl();
            acc = acc.add(gatherSigned(tab, mags[0][i], negs[0][i]));
            acc = acc.add(gatherSigned(&tab_l, mags[1][i], negs[1][i]));
        }
        try acc.rejectIdentityOneBranch();
        return acc;
    }

    /// The constant-time `mul` this module shipped previously: a fixed
    /// 256-iteration double-and-add with a branch-free `cMov` bit select. Kept
    /// as `mul`'s differential oracle (as `mulPublicDoubleAdd` is for the GLV
    /// core); no production path calls it.
    pub fn mulLadder(p: Secp256k1, s_: [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        const s = scalarValue(s_, endian);
        var q = Secp256k1.identityElement;
        var i: usize = 256;
        while (i > 0) {
            i -= 1;
            q = q.dbl();
            const added = q.add(p);
            const bit: u1 = @truncate(s >> @intCast(i));
            q.cMov(added, bit);
        }
        try q.rejectIdentity();
        return q;
    }

    /// CONSTANT-TIME fixed-base multiply `s·G` for a possibly-SECRET scalar,
    /// via the precomputed comb table (`comb_table`) — the fast signing path
    /// (BIP340/ECDSA nonce commitment + pubkey derivation). Bit-exact to
    /// `basePoint.mul(s)` (the naive CT ladder) but much faster: the online phase
    /// is `fb_t` point additions with NO doublings, because each window's
    /// table already carries the `2^(w·i)` factor. `error.IdentityElement` iff
    /// `s ≡ 0 (mod n)`. See the comb section below for the CT-gather contract.
    pub inline fn combMulBase(s_: [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        // Zig 0.17: a `[32]u8` argument to a non-inline Zig-CC
        // function is no longer passed in four GPRs (0.16) but by reference to
        // a copy the CALLER makes in its own frame. With `combMulBase` inlined
        // into its caller, that copy (for `combMulBaseInner`) sat in the
        // caller's frame, above the burned region, and survived every call
        // (`stackprobe_test.zig`, ReleaseFast, BE needle at 111 B; bip32
        // `neuter` the same). So the scalar goes down by pointer to a local
        // this function owns and zeroes; the burn still covers everything below.
        // `inline`: in ReleaseSmall nothing inlined this, so the
        // by-value `s_` was the CALLER's copy, above the burn (BE=5 at 127 B,
        // also on 0.16). Inlined, `s` below is that copy, and it is zeroed.
        var s = s_;
        defer std.crypto.secureZero(u8, &s);
        const result = combMulBaseInner(&s, endian);
        burnCombStack();
        return result;
    }

    /// `combMulBase`'s body, one frame down so `burnCombStack` can reach what
    /// it left. The scalar by pointer: see `combMulBase`.
    noinline fn combMulBaseInner(s_: *const [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        return combMulBaseWithTable(&comb_table, s_.*, endian);
    }

    /// Review. Same class as `mul`'s A1 R1: the comb multiply left
    /// the little-endian image of the SECRET scalar on the dead stack once per
    /// call (ReleaseFast, `stackprobe_test.zig`), under every key derivation
    /// built on it (bip32, taproot, frost/dkg shares). Same fix: zero
    /// `comb_stack_burn` bytes at `combMulBaseInner`'s depth. `noinline` on
    /// both is load-bearing.
    noinline fn burnCombStack() void {
        // Volatile 16-byte vector stores (`secureZero` is a volatile byte memset,
        // ~3 B/ns without libc; this is ~50 B/ns). 16, not 32: with a
        // 32-byte vector LLVM raised the buffer's alignment to 32 for small burns
        // (n <= 2 KiB) and realigned the frame (`and $-32, %rsp`), leaving 32..63 bytes
        // between the buffer top and the saved frame pointer unzeroed -- a callee's
        // 32-byte scalar survived there (voprf stack probe,; `align(16)` on
        // the buffer alone did not stop it). At 16 the frame needs no realignment and
        // the buffer ends at the saved frame pointer.
        const V = @Vector(2, u64);
        var buf: [comb_stack_burn / @sizeOf(V)]V align(16) = undefined;
        const p: [*]align(16) volatile V = &buf;
        for (0..buf.len) |i| p[i] = @splat(0);
    }

    /// `combMulBase` parameterised on the table, so the positive-control test in
    /// `oracle_test.zig` can pass a deliberately-corrupted table and prove the
    /// differential has teeth. The table index `[i][j]` is driven only by the
    /// PUBLIC loop counters — never by a secret — so this stays constant-time
    /// for any table. `pub` for that harness (cf. `mulPublicDoubleAdd`).
    ///
    /// Since the shape of `p256`'s `combMulBaseFastWithTable`
    /// (and of libsecp256k1's `ecmult_gen`): w = 6, an AFFINE table, a
    /// Jacobian accumulator with the incomplete constant-time mixed addition
    /// (`addMixedCtJac`, 8M + 3S, against the complete projective 12M + 2·m_b)
    /// on windows 0 .. fb_t−2 and the complete mixed formula (`addMixed`) on
    /// the top one — 43 additions instead of 65.
    ///
    /// Why the incomplete addition is safe below the top window: before
    /// window i the accumulator is `L·G`, `L = Σ_{j<i} d_j·2^(6j)`, and the
    /// entry is `d_i·2^(6i)·G`. `|L| ≤ 32·(2^(6i) − 1)/63 < 2^(6i) ≤
    /// |d_i|·2^(6i) ≤ 2^(6i+5) ≤ 2^251`, so `0 < |L ± d_i·2^(6i)| < 2^252 < n`
    /// and P ≠ ±Q. `L = 0` (P = O) happens exactly while every lower digit was
    /// 0 — the lowest nonzero digit `d_m` has `0 < |d_m| ≤ 32 < 64`, so it
    /// cannot cancel against multiples of 2^(6m+6), and `|L| < 2^252 < n` — and
    /// that is the `started` mask, under which the first nonzero digit LOADS
    /// its entry instead of adding. The top window's entry reaches 16·2^252 >
    /// n/2, where the argument fails, so it stays complete. Every branch here
    /// is on the PUBLIC window index.
    pub fn combMulBaseWithTable(tab: *const CombTable, s_: [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        const proj = combProjective(tab, scalarValue(s_, endian), false, undefined);
        try proj.rejectIdentityOneBranch();
        return proj;
    }

    /// The comb's loop, `k·G` in projective form with no identity check.
    /// `blinded`: the first loaded entry is rescaled to the Jacobian
    /// `(x·f², y·f³, f)` of `bl` (libsecp256k1's `proj_blind`), so the
    /// accumulator's coordinates do not follow from the scalar alone.
    inline fn combProjective(tab: *const CombTable, k: u256, comptime blinded: bool, bl: *const Blinding) Secp256k1 {
        var acc = CtJac.identity;
        var started: u64 = 0;
        var carry: u64 = 0;
        var i: usize = 0;
        while (i < fb_t) : (i += 1) {
            const shift: usize = i * fb_w; // PUBLIC (loop-derived) shift
            const wv: u64 = if (shift < 256) (@as(u64, @truncate(k >> @intCast(shift))) & fb_wmask) else 0;
            const x = wv + carry; // 0 .. 2^w
            // is_neg ⟺ x ≥ 2^(w−1): then d = x − 2^w (< 0) and carry
            // propagates. `>=` lowers to setcc; the mask is laundered so the
            // select below cannot become a branch on the secret digit.
            const is_neg: u64 = @intFromBool(x >= fb_half);
            carry = is_neg;
            const negmask: u64 = blackBox(0 -% is_neg);
            const m = ((fb_twow - x) & negmask) | (x & ~negmask); // 0 .. 2^(w−1)

            // Masked linear scan over EVERY entry of window i (laundered
            // per-entry mask: no secret-indexed load or jump table). `m == 0`
            // matches nothing and leaves the non-point (0, 0), which the
            // `nonzero` blend below discards.
            var g = AffineCoordinates{ .x = Fe.zero, .y = Fe.zero };
            var j: usize = 0;
            while (j < fb_teeth) : (j += 1) {
                const match: u64 = @intFromBool(@as(u64, j + 1) == m);
                const mask = blackBox(0 -% match);
                blendLimbs(&g.x, tab[i][j].x, mask);
                blendLimbs(&g.y, tab[i][j].y, mask);
            }
            // Signed digit: blend in the unconditionally computed −y.
            blendLimbs(&g.y, g.y.neg(), negmask);

            // Always add (fixed schedule), keep the result iff the digit is
            // nonzero.
            const nonzero: u64 = blackBox(0 -% @as(u64, @intFromBool(m != 0)));
            if (i + 1 < fb_t) { // PUBLIC loop index
                const sum = addMixedCtJac(acc, g);
                var cand = CtJac{ .x = g.x, .y = g.y, .z = Fe.one };
                if (comptime blinded) cand = .{ .x = g.x.mul(bl.f2), .y = g.y.mul(bl.f3), .z = bl.f };
                blendJac(&cand, sum, blackBox(started));
                blendJac(&acc, cand, nonzero);
                started |= nonzero;
            } else {
                // Top window: projective + the complete mixed formula, which
                // handles `acc = O` (the Jacobian `(1 : 1 : 0)` maps to
                // `(0 : 1 : 0)`) and `acc = ±g`.
                var proj = jacToProjectiveCt(acc);
                const sum = proj.addMixed(g);
                blendLimbs(&proj.x, sum.x, nonzero);
                blendLimbs(&proj.y, sum.y, nonzero);
                blendLimbs(&proj.z, sum.z, nonzero);
                return proj;
            }
        }
        unreachable;
    }

    /// `combMulBase` with libsecp256k1's `ecmult_gen` blinding
    /// (`secp256k1_context_randomize`): the comb runs on `s − b` for the
    /// `Blinding`'s secret `b`, its accumulator starts at a rescaled
    /// representative, and `b·G` is added at the end — so neither the table
    /// lookups nor the intermediate coordinates are functions of `s` alone.
    /// The same point as `combMulBase(s)` for every `s` (any 32 bytes, reduced
    /// mod n); `error.IdentityElement` iff `s ≡ 0 (mod n)`. Constant time and
    /// burned like `combMulBase`.
    pub inline fn combMulBaseBlinded(bl: *const Blinding, s_: [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        var s = s_;
        defer std.crypto.secureZero(u8, &s);
        const result = combMulBaseBlindedInner(bl, &s, endian);
        burnCombStack();
        return result;
    }

    noinline fn combMulBaseBlindedInner(bl: *const Blinding, s_: *const [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        // d = (s + (n − b)) mod n on plain integers: `s < 2^256 < 2n` and
        // `n − b < n`, so two masked subtractions of n reduce it. (std's
        // `Scalar.fromBytes64` would branch on the secret: its halves go
        // through `Field.fromBytes`' canonicity check.)
        var d: u320 = @as(u320, scalarValue(s_.*, endian)) + bl.neg_b;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&d));
        inline for (0..2) |_| {
            const dn = @subWithOverflow(d, @as(u320, scalarmod.field_order));
            // keep d iff the subtraction borrowed; the bit laundered.
            const keep: u320 = 0 -% @as(u320, blackBox(0 -% @as(u64, dn[1])) & 1);
            d = (d & keep) | (dn[0] & ~keep);
        }
        const proj = combProjective(&comb_table, @truncate(d), true, bl);
        const r = proj.addMixed(bl.b_g);
        try r.rejectIdentityOneBranch();
        return r;
    }

    /// Mixed addition `p + q` with `q` AFFINE: RCB algorithm 8 (complete for
    /// every projective `p`, the identity included, and every affine `q`; an
    /// affine `q` is never the identity) — algorithm 7 with `Z2 = 1` folded
    /// in, 11M + 2·m_b. Fixed schedule, no branch. Pinned to `add` by the
    /// test below.
    pub fn addMixed(p: Secp256k1, q: AffineCoordinates) Secp256k1 {
        var t0 = p.x.mul(q.x);
        var t1 = p.y.mul(q.y);
        var t3 = q.x.add(q.y);
        var t4 = p.x.add(p.y);
        t3 = t3.mul(t4);
        t4 = t0.add(t1);
        t3 = t3.sub(t4);
        t4 = q.y.mul(p.z);
        t4 = t4.add(p.y); // Y1 + Y2·Z1
        var Y3 = q.x.mul(p.z);
        Y3 = Y3.add(p.x); // X1 + X2·Z1
        var X3 = t0.dbl();
        t0 = X3.add(t0);
        var t2 = p.z.mulSmall(21); // 3b, b = 7
        var Z3 = t1.add(t2);
        t1 = t1.sub(t2);
        Y3 = Y3.mulSmall(21); // 3b
        X3 = t4.mul(Y3);
        t2 = t3.mul(t1);
        X3 = t2.sub(X3);
        Y3 = Y3.mul(t0);
        t1 = t1.mul(Z3);
        Y3 = t1.add(Y3);
        t0 = t0.mul(t3);
        Z3 = Z3.mul(t4);
        Z3 = Z3.add(t0);
        return .{ .x = X3, .y = Y3, .z = Z3 };
    }

    /// VARIABLE-TIME scalar multiply for a PUBLIC scalar. Dispatches to the
    /// gated GLV core (`mulPublicGlv`) when `gate.glv_scalarmul_implemented`,
    /// else the plain double-and-add fallback below.
    pub fn mulPublic(p: Secp256k1, s_: [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        if (comptime gate.glv_scalarmul_implemented) {
            return mulPublicGlv(p, s_, endian);
        }
        return mulPublicDoubleAdd(p, s_, endian);
    }

    /// Portable variable-time single-base double-and-add (the GLV fallback +
    /// differential oracle). `pub` so the harness/bench can pin the GLV core
    /// against it directly.
    pub fn mulPublicDoubleAdd(p: Secp256k1, s_: [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        try p.rejectIdentity();
        const s = scalarValue(s_, endian);
        var q = Secp256k1.identityElement;
        var i: usize = 256;
        while (i > 0) {
            i -= 1;
            q = q.dbl();
            if (@as(u1, @truncate(s >> @intCast(i))) == 1) q = q.add(p);
        }
        try q.rejectIdentity();
        return q;
    }

    /// GATED Fable core #2 — the GLV-decomposition variable-base scalarmul
    /// (IMPLEMENTED). VARIABLE-TIME; PUBLIC scalars only.
    ///
    /// `s` is first reduced mod the group order `n` (legal for any raw 256-bit
    /// scalar because the curve has prime order `n`, so `s·P = (s mod n)·P` —
    /// the portable double-and-add scans raw bits and agrees for the same
    /// reason). Then `(r1, r2) = scalar.splitScalar(s)` (proven byte-exact vs
    /// std), each half resolved to a signed magnitude `|r_i| ≈ √n`, and the
    /// result computed as an interleaved width-5 wNAF combine of
    /// `r1·p + r2·φ(p)` with `φ(p) = (β·x, y)` — ~half the doublings of a full
    /// scalarmul. `oracle_test.zig`'s gated differential pins it to the proven
    /// constant-time ladder.
    pub fn mulPublicGlv(p: Secp256k1, s_: [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        try p.rejectIdentity();
        const halves = splitToSignedHalves(scalarValue(s_, endian)) orelse return error.IdentityElement;
        const e1 = wnafDigits(halves[0]);
        const e2 = wnafDigits(halves[1]);
        var tabs: [2][glv_table_len]Secp256k1 = undefined;
        tabs[0] = oddMultiples(p);
        tabs[1] = phiTable(&tabs[0]);
        return glvCombine(2, &tabs, &.{ e1, e2 });
    }

    /// GLV+wNAF double-base multiply — `mulDoubleBasePublic`'s dispatch target
    /// under the same gate (SPEC: "extending GLV to the double-base
    /// `s·G − e·P` path"). Both scalars are split, giving a 4-way interleaved
    /// half-length combine `r11·p1 + r12·φ(p1) + r21·p2 + r22·φ(p2)`.
    fn mulDoubleBaseGlv(p1: Secp256k1, s1_: [32]u8, p2: Secp256k1, s2_: [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        try p1.rejectIdentity();
        try p2.rejectIdentity();
        // A zero scalar contributes nothing (all-zero digits), but s1 = s2 = 0
        // must still reject — the final rejectIdentity in the combine does.
        const zero_halves = [2]GlvHalf{ .{ .mag = 0, .negative = false }, .{ .mag = 0, .negative = false } };
        const h1 = splitToSignedHalves(scalarValue(s1_, endian)) orelse zero_halves;
        const h2 = splitToSignedHalves(scalarValue(s2_, endian)) orelse zero_halves;
        var tabs: [4][glv_table_len]Secp256k1 = undefined;
        tabs[0] = oddMultiples(p1);
        tabs[1] = phiTable(&tabs[0]);
        tabs[2] = oddMultiples(p2);
        tabs[3] = phiTable(&tabs[2]);
        return glvCombine(4, &tabs, &.{
            wnafDigits(h1[0]), wnafDigits(h1[1]),
            wnafDigits(h2[0]), wnafDigits(h2[1]),
        });
    }

    /// VARIABLE-TIME double-base multiply `s1·p1 + s2·p2` for PUBLIC scalars —
    /// the verifier's `s·G − e·P` workhorse. `error.IdentityElement` if the
    /// result is neutral (the BIP340 "sG − eP is infinite" reject). Dispatches
    /// to the GLV core when `gate.glv_scalarmul_implemented`, else the plain
    /// interleaved double-and-add below. When one base IS `basePoint` (the
    /// same limbs, as every verifier passes it) the GLV core is
    /// `ecmult.mulDoubleBaseG`: Jacobian, mixed additions, precomputed G.
    pub fn mulDoubleBasePublic(p1: Secp256k1, s1_: [32]u8, p2: Secp256k1, s2_: [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        if (comptime gate.glv_scalarmul_implemented) {
            if (p1.isBasePointLimbs()) return mulBaseDoubleGlv(s1_, p2, s2_, endian);
            if (p2.isBasePointLimbs()) return mulBaseDoubleGlv(s2_, p1, s1_, endian);
            return mulDoubleBaseGlv(p1, s1_, p2, s2_, endian);
        }
        return mulDoubleBasePublicDoubleAdd(p1, s1_, p2, s2_, endian);
    }

    /// True iff `p` holds `basePoint`'s exact representation (z = 1). A
    /// projectively equal G with another z simply takes the generic path.
    fn isBasePointLimbs(p: Secp256k1) bool {
        return std.mem.eql(u64, &p.x._limbs, &basePoint.x._limbs) and
            std.mem.eql(u64, &p.y._limbs, &basePoint.y._limbs) and
            std.mem.eql(u64, &p.z._limbs, &basePoint.z._limbs);
    }

    /// `g_s·G + s·p` via `ecmult`. The homogeneous `(X : Y : Z)` goes in as
    /// Jacobian `(X·Z, Y·Z², Z)` and the Jacobian result comes back as
    /// `(X·Z, Y, Z³)` — both represent the same affine point.
    fn mulBaseDoubleGlv(g_s: [32]u8, p: Secp256k1, s_: [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        try p.rejectIdentity();
        const r = ecmult.mulDoubleBaseG(scalarValue(g_s, endian), p.toJacobian(), scalarValue(s_, endian)) orelse
            return error.IdentityElement;
        return fromJacobian(r);
    }

    fn toJacobian(p: Secp256k1) ecmult.Gej {
        return .{ .x = p.x.mul(p.z), .y = p.y.mul(p.z.sq()), .z = p.z, .inf = false };
    }

    fn fromJacobian(r: ecmult.Gej) Secp256k1 {
        return .{ .x = r.x.mul(r.z), .y = r.y, .z = r.z.sq().mul(r.z) };
    }

    /// VARIABLE-TIME `g_s·G + Σ scalars[i]·points[i]` for PUBLIC scalars and
    /// points: one doubling chain shared by every base (`ecmult.mulMultiG`,
    /// libsecp256k1's Straus shape), in chunks of `ecmult.multi_max_points`
    /// whose partial sums are added with the complete law. The batch
    /// verifier's multiply. `error.IdentityElement` if any point is the
    /// identity, or the sum is. `points.len` must equal `scalars.len`
    /// (a mismatch panics: a caller bug, not input data).
    pub fn mulMultiBasePublic(g_s: [32]u8, points: []const Secp256k1, scalars: []const [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        if (points.len != scalars.len) @panic("k256: mulMultiBasePublic: points.len != scalars.len");
        for (points) |p| try p.rejectIdentity();
        var acc = identityElement;
        if (comptime !gate.glv_scalarmul_implemented) {
            if (basePoint.mulPublicDoubleAdd(g_s, endian)) |t| acc = acc.add(t) else |_| {}
            for (points, scalars) |p, sc| {
                if (p.mulPublicDoubleAdd(sc, endian)) |t| acc = acc.add(t) else |_| {}
            }
            try acc.rejectIdentity();
            return acc;
        }
        if (points.len == 0) return basePoint.mulPublic(g_s, endian);
        const max = ecmult.multi_max_points;
        var g = scalarValue(g_s, endian);
        var start: usize = 0;
        while (start < points.len) {
            const end = @min(points.len, start + max);
            var js: [max]ecmult.Gej = undefined;
            var ss: [max]u256 = undefined;
            for (points[start..end], scalars[start..end], 0..) |p, sc, j| {
                js[j] = p.toJacobian();
                ss[j] = scalarValue(sc, endian);
            }
            if (ecmult.mulMultiG(g, js[0 .. end - start], ss[0 .. end - start])) |r| acc = acc.add(fromJacobian(r));
            g = 0; // G belongs to the first chunk only
            start = end;
        }
        try acc.rejectIdentity();
        return acc;
    }

    /// Portable variable-time interleaved double-and-add for two bases (the
    /// GLV fallback + differential oracle). `pub` for the harness/bench.
    pub fn mulDoubleBasePublicDoubleAdd(p1: Secp256k1, s1_: [32]u8, p2: Secp256k1, s2_: [32]u8, endian: std.builtin.Endian) IdentityElementError!Secp256k1 {
        try p1.rejectIdentity();
        try p2.rejectIdentity();
        const s1 = scalarValue(s1_, endian);
        const s2 = scalarValue(s2_, endian);
        var q = Secp256k1.identityElement;
        var i: usize = 256;
        while (i > 0) {
            i -= 1;
            q = q.dbl();
            if (@as(u1, @truncate(s1 >> @intCast(i))) == 1) q = q.add(p1);
            if (@as(u1, @truncate(s2 >> @intCast(i))) == 1) q = q.add(p2);
        }
        try q.rejectIdentity();
        return q;
    }
};

// ── GLV helpers (VARIABLE-TIME — public scalars only) ───────────────────────

/// Odd-multiple table size for width-5 wNAF: {1,3,5,…,15}·P.
const glv_table_len = 8;
/// GLV split + wNAF recoding live in `ecmult.zig` (shared with the
/// generator fast path there).
const GlvHalf = ecmult.GlvHalf;
const splitToSignedHalves = ecmult.splitToSignedHalves;
const glv_wnaf_len = ecmult.wnaf_len;

fn wnafDigits(h: GlvHalf) [glv_wnaf_len]i16 {
    return ecmult.wnafDigits(5, h);
}

/// The odd multiples {1,3,…,15}·p (projective).
fn oddMultiples(p: Secp256k1) [glv_table_len]Secp256k1 {
    var tab: [glv_table_len]Secp256k1 = undefined;
    tab[0] = p;
    const p2 = p.dbl();
    var i: usize = 1;
    while (i < glv_table_len) : (i += 1) tab[i] = tab[i - 1].add(p2);
    return tab;
}

/// φ applied to a whole table: φ(X:Y:Z) = (β·X : Y : Z), and because φ is an
/// endomorphism, φ((2i+1)·p) = (2i+1)·φ(p) — one field mul per entry instead
/// of rebuilding the table from φ(p).
fn phiTable(tab: *const [glv_table_len]Secp256k1) [glv_table_len]Secp256k1 {
    const beta_fe = comptime (field.Fe.fromInt(scalarmod.beta) catch unreachable);
    var out: [glv_table_len]Secp256k1 = undefined;
    for (tab, &out) |t, *o| o.* = .{ .x = t.x.mul(beta_fe), .y = t.y, .z = t.z };
    return out;
}

/// Interleaved (Straus/Shamir) wNAF combine of `k` digit strings over `k`
/// odd-multiple tables: one shared doubling chain (its length = the highest
/// nonzero digit position, ~128 for the balanced halves), one point add or
/// sub per nonzero digit. `error.IdentityElement` if the result is neutral.
fn glvCombine(comptime k: usize, tabs: *const [k][glv_table_len]Secp256k1, es: *const [k][glv_wnaf_len]i16) IdentityElementError!Secp256k1 {
    // Number of digit positions up to the highest nonzero across all strings.
    var top: usize = 0;
    for (es) |e| {
        var i: usize = glv_wnaf_len;
        while (i > 0) {
            i -= 1;
            if (e[i] != 0) {
                if (i + 1 > top) top = i + 1;
                break;
            }
        }
    }
    var q = Secp256k1.identityElement;
    var i = top;
    while (i > 0) {
        i -= 1;
        q = q.dbl();
        inline for (0..k) |j| {
            const d: i32 = es[j][i];
            if (d > 0) {
                q = q.add(tabs[j][@intCast(@divExact(d - 1, 2))]);
            } else if (d < 0) {
                q = q.sub(tabs[j][@intCast(@divExact(-d - 1, 2))]);
            }
        }
    }
    try q.rejectIdentity();
    return q;
}

// ── fixed-base comb table (CONSTANT-TIME base-point multiply k·G) ────────────
//
// The signing path multiplies the FIXED base point G by a secret scalar twice
// per signature (the nonce commitment R = k·G and the pubkey P = d·G). A naive
// constant-time double-and-add pays 256 doublings + 256 conditional adds; the
// fixed-base **windowed comb** replaces that with a precomputed table so the
// online phase does NO doublings at all — just `fb_t` point additions, one
// per signed digit, gathered constant-time from the table (the technique behind
// libsecp256k1's `ecmult_gen`).
//
// Design (w = 6,; w = 4 projective before): the scalar is
// recoded into `fb_t = 43` signed digits of `w` bits, d_i ∈ [−2^(w−1),
// 2^(w−1)−1] (a running-carry Booth recoding, so Σ d_i·2^(w·i) = k exactly
// for every raw 256-bit scalar: the top window holds 4 scalar bits, so its
// digit is at most 16 and never carries out). Window `i` owns the magnitudes
// {1,…,2^(w−1)}·2^(w·i)·G; the sign of a digit is a masked point negation,
// which halves the table. Entries are AFFINE (batch-normalised at comptime
// with one inversion), so the online addition is a mixed one.
//
// The table is generated at COMPTIME (via the portable field path — the
// `@inComptime()` guard in `field.zig` keeps the runtime asm core out of the
// comptime interpreter).
//
// `mul` (variable base, secret scalar) keeps the w = 4 recoding below
// (`comb_*`, `signedDigit`, `gatherSigned`): its table is built per call.

/// `mul`'s window width in bits. `256 % comb_w == 0` keeps the window layout exact.
const comb_w: usize = 4;
/// Table entries per window: magnitudes 1..2^(w−1) (the signed digit folds the
/// sign out, halving the table).
const comb_teeth: usize = 1 << (comb_w - 1); // 8
/// Number of windows: 256/w low windows plus one to absorb the recoding carry.
const comb_t: usize = (256 / comb_w) + 1; // 65
/// `mulGlvWithTable`'s windows per GLV half: 128/w low windows plus one for
/// the recoding carry (`|k_i| < 2^128`, see `splitCt`).
const glv_t: usize = (128 / comb_w) + 1; // 33
const glv_beta_fe = field.Fe.fromInt(scalarmod.beta) catch unreachable;

/// One GLV half for the constant-time multiply: `|k_i|` and its sign as a
/// 0/1 word (XORed into the digits' negation bits, never branched on).
const CtHalf = struct { mag: u256, neg: u64 };

/// CONSTANT-TIME GLV split of a raw scalar: reduce mod `n` with a masked
/// subtract, then `ecmult.splitInteger`'s lattice arithmetic (fixed-width
/// multiplies by public constants) with the signs taken as bits and the
/// magnitudes as masked two's-complement negations. `splitToSignedHalves`
/// (the verifier's) branches on the reduction and on `v < 0`; its halves
/// are this function's oracle. `s ≡ 0 (mod n)` gives two zero halves, and
/// the multiply's final identity check rejects it.
fn splitCt(s_raw: u256) [2]CtHalf {
    const n = scalarmod.field_order;
    // 2^256 < 2n: one masked conditional subtract fully reduces.
    const d = @subWithOverflow(s_raw, n);
    const keep_raw: u256 = 0 -% @as(u256, d[1]); // all ones iff s_raw < n
    const k = (s_raw & keep_raw) | (d[0] & ~keep_raw);
    const t1 = std.math.mulWide(u256, k, scalarmod.glv_g1);
    const t2 = std.math.mulWide(u256, k, scalarmod.glv_g2);
    const c1: i320 = @as(u128, @truncate(t1 >> 384)) + @as(i320, @as(u1, @truncate(t1 >> 383)));
    const c2: i320 = @as(u128, @truncate(t2 >> 384)) + @as(i320, @as(u1, @truncate(t2 >> 383)));
    const k2 = -c1 * ecmult.lat_b1 - c2 * ecmult.lat_b2;
    const k1 = @as(i320, k) - c1 * ecmult.lat_a1 - c2 * ecmult.lat_a2;
    return .{ ctHalf(k1), ctHalf(k2) };
}

inline fn ctHalf(v: i320) CtHalf {
    const u: u320 = @bitCast(v);
    const neg: u1 = @truncate(u >> 319);
    const m: u320 = 0 -% @as(u320, neg);
    return .{ .mag = @truncate((u ^ m) -% m), .neg = neg };
}

test "splitCt: same halves as the verifier's split, |k_i| < 2^128, raw range above n" {
    const n = scalarmod.field_order;
    var prng = std.Random.DefaultPrng.init(0x0451_5911_7c7);
    const rand = prng.random();
    const edges = [_]u256{ 0, 1, 2, n - 1, n, n + 1, std.math.maxInt(u256), n >> 1, (n >> 1) + 1, scalarmod.lambda, n - scalarmod.lambda, 1 << 128, (1 << 128) - 1, 1 << 255 };
    const rounds: usize = if (builtin.mode == .debug) 2000 else 200_000;
    for (0..edges.len + rounds) |i| {
        const k = if (i < edges.len) edges[i] else rand.int(u256);
        const got = splitCt(k);
        for (got) |h| try std.testing.expect(h.mag < (1 << 128));
        if (ecmult.splitToSignedHalves(k)) |want| {
            for (got, want) |g, w| {
                try std.testing.expectEqual(w.mag, g.mag);
                // A zero half has no sign to compare.
                if (w.mag != 0) try std.testing.expectEqual(@intFromBool(w.negative), g.neg);
            }
        } else {
            try std.testing.expectEqual(@as(u256, 0), got[0].mag);
            try std.testing.expectEqual(@as(u256, 0), got[1].mag);
        }
    }
}

/// Fixed-base comb (`combMulBase`) window width in bits (it
/// shared `mul`'s w = 4 projective layout before). `p256`'s fixed-base
/// layout, and libsecp256k1's default table size (86 KiB).
const fb_w: usize = 6;
/// Fixed-base table entries per window: magnitudes 1..2^(w−1).
const fb_teeth: usize = 1 << (fb_w - 1); // 32
/// Fixed-base windows covering 256 bits (the last one partial).
const fb_t: usize = (256 + fb_w - 1) / fb_w; // 43
const fb_half: u64 = 1 << (fb_w - 1); // 32
const fb_twow: u64 = 1 << fb_w; // 64
const fb_wmask: u64 = fb_twow - 1;

comptime {
    // No carry can leave the top window: its raw value plus the incoming
    // carry must stay below 2^(w−1). Otherwise `fb_t` needs one more window.
    std.debug.assert((@as(u64, 1) << @intCast(256 - (fb_t - 1) * fb_w)) <= fb_half);
}

/// The precomputed fixed-base table type: `[window][magnitude−1]` AFFINE
/// points, `43 · 32 · 64 B = 88 064 B` of `.rodata` (was `65 · 8 · 96 B =
/// 49 920 B`, w = 4 projective, previously).
pub const CombTable = [fb_t][fb_teeth]AffineCoordinates;

/// The secret state of `Secp256k1.combMulBaseBlinded`, libsecp256k1's
/// `secp256k1_context_randomize` for the fixed-base multiply: a scalar `b`
/// (kept as `−b mod n`), the point `b·G`, and a nonzero field element `f`
/// that rescales the comb's first entry. Derive a fresh one per process (or
/// per signing session) with `random`, or from a 32-byte secret seed with
/// `fromSeedInto`; `fromSeedInto(out, null)` is the fixed, non-random state (`b = 1`,
/// `f = 1`), as libsecp256k1 resets on a NULL seed. Wipe with `wipe`.
pub const Blinding = struct {
    /// `n − b`, canonical (`0 < b < n`).
    neg_b: u256,
    b_g: AffineCoordinates,
    f: field.Fe,
    f2: field.Fe,
    f3: field.Fe,

    const tag = "zig-libs k256 blinding v1";

    /// The state derived from `seed` into `out` (under a module tag: `b` from
    /// 255 bits of SHA-512, `f` from SHA-256 with the top bit cleared), or the
    /// fixed state for `null`. The state goes out through `out` only, and the
    /// derivation (the hash states over the seed, `b`, `f`, `f²`) runs one
    /// frame down under a dead-stack burn (`blinding_stack_burn`).
    pub fn fromSeedInto(out: *Blinding, seed_opt: ?*const [32]u8) void {
        fromSeedIntoUnburned(out, seed_opt);
        burnBlindingStack();
    }

    noinline fn burnBlindingStack() void {
        // Same store pattern as `Secp256k1.burnCombStack` (16-byte volatile
        // vectors, no frame realignment).
        const V = @Vector(2, u64);
        var buf: [blinding_stack_burn / @sizeOf(V)]V align(16) = undefined;
        const p: [*]align(16) volatile V = &buf;
        for (0..buf.len) |i| p[i] = @splat(0);
    }

    noinline fn fromSeedIntoUnburned(out: *Blinding, seed_opt: ?*const [32]u8) void {
        const seed = seed_opt orelse {
            out.* = .{ .neg_b = scalarmod.field_order - 1, .b_g = Secp256k1.basePoint.affineCoordinates(), .f = field.Fe.one, .f2 = field.Fe.one, .f3 = field.Fe.one };
            return;
        };
        var h: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &h);
        var hs = std.crypto.hash.sha2.Sha512.init(.{});
        hs.update(tag ++ " b");
        hs.update(seed);
        hs.final(&h);
        // b: 255 hash bits, so `b < 2^255 < n` needs no reduction (std's
        // would branch on the secret); b = 0 (probability 2^-255) would make
        // b·G the identity, so it becomes 1.
        var b: u256 = std.mem.readInt(u256, h[0..32], .big) & (std.math.maxInt(u256) >> 1);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&b));
        b |= @intFromBool(b == 0);
        var fb: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &fb);
        var hf = std.crypto.hash.sha2.Sha256.init(.{});
        hf.update(tag ++ " f");
        hf.update(seed);
        hf.final(&fb);
        fb[0] &= 0x7f; // < 2^255 < p: canonical
        var f = field.Fe.fromBytes(fb, .big) catch unreachable;
        f.cMov(field.Fe.one, @intFromBool(f.isZero()));
        var b_be: [32]u8 = undefined;
        std.mem.writeInt(u256, &b_be, b, .big);
        defer std.crypto.secureZero(u8, &b_be);
        const bg = Secp256k1.combMulBase(b_be, .big) catch unreachable; // 0 < b < n
        const f2 = f.sq();
        out.* = .{ .neg_b = scalarmod.field_order - b, .b_g = bg.affineCoordinates(), .f = f, .f2 = f2, .f3 = f2.mul(f) };
    }

    /// A fresh state from 32 bytes of `io.random`. That call has no error, and
    /// without entropy it may return a guessable seed: then the results are
    /// still right and no key or nonce is touched, but the blinding hides
    /// nothing. A caller that must know fills the seed with `io.randomSecure`
    /// and calls `fromSeedInto`.
    pub fn random(out: *Blinding, io: std.Io) void {
        var seed: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        io.random(&seed);
        fromSeedInto(out, &seed);
    }

    /// Zero the state.
    pub fn wipe(self: *Blinding) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

/// Jacobian `(X : Y : Z)` ↔ affine `(X/Z², Y/Z³)` for the constant-time comb
/// accumulator ONLY. Unlike `ecmult.Gej`, nothing here branches: the comb's
/// schedule rules out the exceptional inputs (see `combMulBaseWithTable`).
const CtJac = struct {
    x: field.Fe,
    y: field.Fe,
    z: field.Fe,
    const identity = CtJac{ .x = field.Fe.one, .y = field.Fe.one, .z = field.Fe.zero };
};

/// Mixed addition, `q` affine (EFD madd-2004-hmv, 8M + 3S), WITHOUT the
/// exceptional cases (`p = O`, `p = ±q`): a fixed schedule, no branch — on
/// those inputs the result is meaningless, and `combMulBaseWithTable` never
/// feeds them. `p256`'s `Jac.addMixedCtFormula`; the formula does not
/// involve the curve's `a` or `b`.
inline fn addMixedCtJac(p: CtJac, q: AffineCoordinates) CtJac {
    const z1z1 = p.z.sq();
    const h = z1z1.mul(q.x).sub(p.x); // U2 − X
    const r = z1z1.mul(p.z).mul(q.y).sub(p.y); // S2 − Y
    const hh = h.sq();
    const hhh = hh.mul(h);
    const v = hh.mul(p.x); // X·H²
    const x3 = r.sq().sub(v.dbl()).sub(hhh);
    const y3 = v.sub(x3).mul(r).sub(hhh.mul(p.y));
    const z3 = p.z.mul(h);
    return .{ .x = x3, .y = y3, .z = z3 };
}

/// Jacobian → projective, branch-free: `(XZ : Y : Z³)`. The `(1 : 1 : 0)`
/// identity becomes `(0 : 1 : 0)` with no special case.
inline fn jacToProjectiveCt(p: CtJac) Secp256k1 {
    const z2 = p.z.sq();
    return .{ .x = p.x.mul(p.z), .y = p.y, .z = z2.mul(p.z) };
}

inline fn blendJac(dst: *CtJac, src: CtJac, mask: u64) void {
    blendLimbs(&dst.x, src.x, mask);
    blendLimbs(&dst.y, src.y, mask);
    blendLimbs(&dst.z, src.z, mask);
}

/// `mul`'s per-call table: `[magnitude−1]` projective multiples of one point.
pub const VarBaseTable = [comb_teeth]Secp256k1;

/// Bytes `Secp256k1.burnMulStack` zeroes below `mul`'s frame after every call
/// (A1 R1). Sized against the probe's measured call-tree depth, see
/// `stackprobe_test.zig` "A1 R1".
const mul_stack_burn = 16 * 1024;

/// Bytes `Secp256k1.burnCombStack` zeroes below `combMulBase`'s frame after
/// every call. Its call tree reached 1.3 KiB in ReleaseFast;
/// `stackprobe_test.zig` goes red when it outgrows this.
const comb_stack_burn = 8 * 1024;

/// Bytes `Blinding.fromSeedInto` zeroes below its frame: the SHA-512 and
/// SHA-256 states over the seed, `b`, `f`, `f²`, and `combMulBase` (which
/// burns its own `comb_stack_burn` under that). `stackprobe2_test.zig` goes red
/// when the derivation outgrows it.
const blinding_stack_burn = 8 * 1024;

const SignedDigit = struct { mag: u64, is_neg: u64 };

/// Window `i` of `k` as a signed digit, consuming and updating the running
/// `carry` — the Booth-style recoding both constant-time multiplies use.
/// Digits `d_i ∈ [−2^(w−1), 2^(w−1)−1]` with `Σ d_i·2^(w·i) = k` exactly over
/// `comb_t` windows (the extra window absorbs the final carry, so the whole raw
/// range up to 2^256−1 is covered), and `mag = |d_i| ∈ [0, 2^(w−1)]` indexes a
/// half-size table. Branch-free in `k`: the only condition is on the PUBLIC
/// shift, and `x >= half` lowers to `setcc`, not a jump.
inline fn signedDigit(k: u256, i: usize, carry: *u64) SignedDigit {
    const half: u64 = 1 << (comb_w - 1); // 2^(w−1)
    const twow: u64 = 1 << comb_w; // 2^w
    const wmask: u64 = twow - 1;
    const shift: usize = i * comb_w; // PUBLIC (loop-derived) shift
    const wv: u64 = if (shift < 256) (@as(u64, @truncate(k >> @intCast(shift))) & wmask) else 0;
    const x = wv + carry.*; // 0 .. 2^w
    // is_neg ⟺ x ≥ 2^(w−1): then d = x − 2^w (< 0) and carry propagates.
    const is_neg: u64 = @intFromBool(x >= half);
    carry.* = is_neg;
    const negmask: u64 = 0 -% is_neg;
    // |d| = is_neg ? (2^w − x) : x  — masked, no branch.
    const m = ((twow - x) & negmask) | (x & ~negmask); // 0 .. 2^(w−1)
    return .{ .mag = m, .is_neg = is_neg };
}

/// CONSTANT-TIME `±row[mag−1]` (the neutral element for `mag == 0`): a masked
/// linear scan touching EVERY entry of the row, then a masked negation. The
/// per-entry select mask is laundered through `blackBox` so LLVM cannot
/// recover "pick the entry where j+1 == mag" and lower it to a secret-indexed
/// jump table (`jmp *tbl(%reg,8)`) — the exact powMont-gather leak class
/// (montint b199192). The negation computes `−y` unconditionally and selects
/// with a branch-free `cMov`.
inline fn gatherSigned(row: *const [comb_teeth]Secp256k1, mag: u64, is_neg: u64) Secp256k1 {
    var g = Secp256k1.identityElement;
    var j: usize = 0;
    while (j < comb_teeth) : (j += 1) {
        const match: u64 = @intFromBool(@as(u64, j + 1) == mag);
        const mask = blackBox(0 -% match);
        blendLimbs(&g.x, row[j].x, mask);
        blendLimbs(&g.y, row[j].y, mask);
        blendLimbs(&g.z, row[j].z, mask);
    }
    var gneg = g;
    gneg.y = g.y.neg();
    g.cMov(gneg, @truncate(is_neg));
    return g;
}

/// Build the fixed-base table at comptime: `tab[i][j] = (j+1)·2^(w·i)·G` on
/// the complete projective formulas, then batch-normalised to affine with ONE
/// comptime inversion (Montgomery's trick) — `p256`'s `buildBaseTable`.
fn buildCombTable() CombTable {
    @setEvalBranchQuota(200_000_000);
    const n = fb_t * fb_teeth;
    var proj: [n]Secp256k1 = undefined;
    var base = Secp256k1.basePoint; // 2^(w·i)·G, starting at G
    var i: usize = 0;
    while (i < fb_t) : (i += 1) {
        proj[i * fb_teeth] = base;
        var j: usize = 1;
        while (j < fb_teeth) : (j += 1) {
            // Even multiples as a doubling of the half, odd ones as one more
            // addition of `base` — fewer comptime field multiplies.
            proj[i * fb_teeth + j] = if ((j + 1) % 2 == 0)
                proj[i * fb_teeth + (j + 1) / 2 - 1].dbl()
            else
                proj[i * fb_teeth + j - 1].add(base);
        }
        var d: usize = 0;
        while (d < fb_w) : (d += 1) base = base.dbl();
    }
    var prefix: [n]field.Fe = undefined;
    prefix[0] = proj[0].z;
    i = 1;
    while (i < n) : (i += 1) prefix[i] = prefix[i - 1].mul(proj[i].z);
    var inv = prefix[n - 1].invert();
    var tab: CombTable = undefined;
    i = n;
    while (i > 0) {
        i -= 1;
        const zinv = if (i == 0) inv else inv.mul(prefix[i - 1]);
        if (i > 0) inv = inv.mul(proj[i].z);
        tab[i / fb_teeth][i % fb_teeth] = .{ .x = proj[i].x.mul(zinv), .y = proj[i].y.mul(zinv) };
    }
    return tab;
}

/// The fixed-base comb table for G (public constant; see `combMulBase`).
pub const comb_table: CombTable = buildCombTable();

/// Optimization barrier (montint `b199192`): launder a value through an empty
/// inline-asm so LLVM loses all equality/range knowledge about it. Applied to
/// the per-entry gather mask so the branchless masked scan cannot be recovered
/// and lowered to a secret-indexed jump table. No-op at runtime.
inline fn blackBox(x: u64) u64 {
    return asm volatile (""
        : [ret] "=r" (-> u64),
        : [x] "0" (x),
    );
}

/// Masked limb blend: `dst = (dst & ~mask) | (src & mask)`. `mask` is 0 or all
/// ones (laundered by `blackBox`).
inline fn blendLimbs(dst: *field.Fe, src: field.Fe, mask: u64) void {
    for (&dst._limbs, src._limbs) |*d, s| d.* = (s & mask) | (d.* & ~mask);
}

/// A point in affine coordinates.
pub const AffineCoordinates = struct {
    x: field.Fe,
    y: field.Fe,

    pub const identityElement = AffineCoordinates{
        .x = Secp256k1.identityElement.x,
        .y = Secp256k1.identityElement.y,
    };

    pub fn neg(p: AffineCoordinates) AffineCoordinates {
        return .{ .x = p.x, .y = p.y.neg() };
    }

    fn cMov(p: *AffineCoordinates, a: AffineCoordinates, c: u1) void {
        p.x.cMov(a.x, c);
        p.y.cMov(a.y, c);
    }
};

// ── tests: the group-level oracle differential vs std ───────────────────────

const Std = std.crypto.ecc.Secp256k1;

fn eqAffine(k: Secp256k1, s: Std) !void {
    const ka = k.affineCoordinates();
    const sa = s.affineCoordinates();
    try std.testing.expectEqualSlices(u8, &sa.x.toBytes(.big), &ka.x.toBytes(.big));
    try std.testing.expectEqualSlices(u8, &sa.y.toBytes(.big), &ka.y.toBytes(.big));
}

test "base point + identity match std" {
    try eqAffine(Secp256k1.basePoint, Std.basePoint);
    try std.testing.expectError(error.IdentityElement, Secp256k1.identityElement.rejectIdentity());
}

// Debug is unoptimized `std.basePoint.mul` (no comb table there, plain
// double-and-add) times two point generations, dbl, add, mulPublic AND
// mulDoubleBasePublic PER iteration -- full count timed out the full gate
// (`k256` alone: 2m34s Debug, this one test ~65s of it). Random draws cut
// in Debug; ReleaseFast/ReleaseSafe/ReleaseSmall keep the full count.
const random_scalars_iters: usize = if (builtin.mode == .debug) 30 else 400;

test "differential vs std: dbl/add/scalarmul on random scalars" {
    var prng = std.Random.DefaultPrng.init(0x60D_C0DE_11);
    const rand = prng.random();
    var i: usize = 0;
    while (i < random_scalars_iters) : (i += 1) {
        var s1b: [32]u8 = undefined;
        var s2b: [32]u8 = undefined;
        rand.bytes(&s1b);
        rand.bytes(&s2b);
        // Two random curve points via base-point multiples (agree with std).
        const kp1 = Secp256k1.basePoint.mul(s1b, .big) catch continue;
        const sp1 = Std.basePoint.mul(s1b, .big) catch continue;
        const kp2 = Secp256k1.basePoint.mul(s2b, .big) catch continue;
        const sp2 = Std.basePoint.mul(s2b, .big) catch continue;
        try eqAffine(kp1, sp1);

        // dbl + add.
        try eqAffine(kp1.dbl(), sp1.dbl());
        try eqAffine(kp1.add(kp2), sp1.add(sp2));

        // variable-base public multiply + double-base (verify path).
        const kv = kp1.mulPublic(s2b, .big) catch continue;
        const sv = sp1.mulPublic(s2b, .big) catch continue;
        try eqAffine(kv, sv);

        const kd = Secp256k1.mulDoubleBasePublic(kp1, s2b, kp2, s1b, .big) catch continue;
        const sd = Std.mulDoubleBasePublic(sp1, s2b, sp2, s1b, .big) catch continue;
        try eqAffine(kd, sd);
    }
}

fn expectSamePoint(a: Secp256k1, b: Secp256k1) !void {
    const aa = a.affineCoordinates();
    const ba = b.affineCoordinates();
    try std.testing.expectEqualSlices(u8, &ba.x.toBytes(.big), &aa.x.toBytes(.big));
    try std.testing.expectEqualSlices(u8, &ba.y.toBytes(.big), &aa.y.toBytes(.big));
}

test "addMixed == add for affine q, incl. p = identity, p = q, p = -q and an un-normalised p" {
    var prng = std.Random.DefaultPrng.init(0xADD_313E);
    const rand = prng.random();
    for (0..64) |_| {
        var b1: [32]u8 = undefined;
        var b2: [32]u8 = undefined;
        rand.bytes(&b1);
        rand.bytes(&b2);
        const p = Secp256k1.basePoint.mulPublic(b1, .big) catch continue; // projective, z != 1
        const q = (Secp256k1.basePoint.mulPublic(b2, .big) catch continue).affineCoordinates();
        const qp = Secp256k1{ .x = q.x, .y = q.y, .z = field.Fe.one };
        try expectSamePoint(p.addMixed(q), p.add(qp));
        try expectSamePoint(Secp256k1.identityElement.addMixed(q), qp);
        const pa = p.affineCoordinates();
        try expectSamePoint(p.addMixed(pa), p.dbl());
        try std.testing.expectError(error.IdentityElement, p.addMixed(pa.neg()).rejectIdentity());
    }
}

test "GLV endomorphism: (β·x, y) == λ·P (validates β and λ against the curve)" {
    const beta = field.Fe.fromInt(scalarmod.beta) catch unreachable;
    var lambda_le: [32]u8 = undefined;
    std.mem.writeInt(u256, &lambda_le, scalarmod.lambda, .little);
    var prng = std.Random.DefaultPrng.init(0xBE7A_1A3D);
    const rand = prng.random();
    var i: usize = 0;
    while (i < 200) : (i += 1) {
        var kb: [32]u8 = undefined;
        rand.bytes(&kb);
        const p = Secp256k1.basePoint.mul(kb, .big) catch continue;
        const a = p.affineCoordinates();
        // φ(P) = (β·x, y)
        const phi = Secp256k1.fromAffineCoordinates(.{ .x = beta.mul(a.x), .y = a.y }) catch continue;
        // λ·P
        const lam_p = p.mul(lambda_le, .little) catch continue;
        try std.testing.expect(phi.equivalent(lam_p));
    }
}

const recover_y_iters: usize = if (builtin.mode == .debug) 400 else 1500;

test "recoverY / lift_x matches std" {
    var prng = std.Random.DefaultPrng.init(0x11F7_0011);
    const rand = prng.random();
    var i: usize = 0;
    while (i < recover_y_iters) : (i += 1) {
        var xb: [32]u8 = undefined;
        rand.bytes(&xb);
        const kx = field.Fe.fromBytes(xb, .big) catch continue;
        const sx = Std.Fe.fromBytes(xb, .big) catch unreachable;
        if (Std.recoverY(sx, false)) |sy| {
            const ky = try Secp256k1.recoverY(kx, false);
            try std.testing.expectEqualSlices(u8, &sy.toBytes(.big), &ky.toBytes(.big));
        } else |_| {
            try std.testing.expectError(error.NotSquare, Secp256k1.recoverY(kx, false));
        }
    }
}

// Mutation run: relaxing the `00` and `04` length checks to `<`,
// or adding an X9.62 hybrid arm (06/07, which libsecp256k1 accepts), left
// every test green. The grammar this decoder documents — and std's
// `fromSec1`, its oracle — is exactly 00 | 02/03 x | 04 x y, so each of these
// must be refused by both.
test "fromSec1 refuses what std refuses: trailing bytes after 00/02/04, hybrid 06/07" {
    const un = Secp256k1.basePoint.toUncompressedSec1();
    const co = Secp256k1.basePoint.toCompressedSec1();
    const un_long = un ++ [_]u8{0};
    const co_long = co ++ [_]u8{0};
    const hybrid_even = [_]u8{0x06} ++ un[1..65].*; // G has even y: the "matching" hybrid
    const hybrid_odd = [_]u8{0x07} ++ un[1..65].*;

    const cases = [_][]const u8{ &.{ 0x00, 0x00 }, &un_long, &co_long, &hybrid_even, &hybrid_odd };
    for (cases) |enc| {
        try std.testing.expectError(error.InvalidEncoding, Secp256k1.fromSec1(enc));
        try std.testing.expectError(error.InvalidEncoding, Std.fromSec1(enc));
    }
    // The exact-length forms still decode.
    _ = try Secp256k1.fromSec1(&un);
    _ = try Secp256k1.fromSec1(&co);
}

// Mutation run: dropping either `rejectIdentity` input check in the
// GLV double-base path left the suite green, although the double-add
// fallback it must agree with refuses an identity base. The check is what
// keeps `ecdsaVerify` from accepting the `00` public key (see sign.zig).
test "mulDoubleBasePublic refuses an identity base, like its double-add fallback" {
    const five = @as([31]u8, @splat(0)) ++ [_]u8{5};
    const P = Secp256k1.basePoint;
    const O = Secp256k1.identityElement;
    try std.testing.expectError(error.IdentityElement, Secp256k1.mulDoubleBasePublic(O, five, P, five, .big));
    try std.testing.expectError(error.IdentityElement, Secp256k1.mulDoubleBasePublic(P, five, O, five, .big));
    try std.testing.expectError(error.IdentityElement, Secp256k1.mulDoubleBasePublicDoubleAdd(O, five, P, five, .big));
    try std.testing.expectError(error.IdentityElement, Secp256k1.mulDoubleBasePublicDoubleAdd(P, five, O, five, .big));
    // Positive control: 5·G + 5·G = 10·G.
    const ten = try Secp256k1.mulDoubleBasePublic(P, five, P, five, .big);
    try std.testing.expect(ten.equivalent(try P.mulPublic(@as([31]u8, @splat(0)) ++ [_]u8{10}, .big)));
}

// ── fuzz: fromSec1 never panics on arbitrary attacker-supplied encodings ──
//
// The SEC1 point decoder underneath `ecdsaVerify`'s `pubkey_sec1` and every
// Bitcoin/secp256k1 public-key input this repo will ever parse. Same shape
// as `p256`'s equivalent harness: bias the tag byte toward each of the three
// valid encodings (identity/compressed/uncompressed) plus fully random
// bytes for the invalid-tag/short-input path.

/// ⛔ A secp256k1 point in the form `fromSec1` accepts is not reachable from
/// arbitrary bytes — the x-coordinate has to have a square `y` — so the
/// accepted frames come from the module's own `toCompressedSec1` /
/// `toUncompressedSec1`. Each seed is the encoding as a `testkit.fuzz` slice
/// seed followed by the `u64` word the tag knob after it reads; without that
/// word the knob is dead on a corpus replay and would rewrite `buf[0]` to 0 on
/// every seed, turning each of them into the identity encoding.
const Sec1Corpus = struct {
    store: [11 * (4 + 65 + 16)]u8 = undefined,
    used: usize = 0,
    entries: [11][]const u8 = undefined,
    n: usize = 0,

    /// `tag`: 0..3 rewrite `buf[0]` to `0`/`2`/`3`/`4`, 4 draws an arbitrary
    /// octet, 5 leaves the frame alone.
    fn push(self: *Sec1Corpus, frame: []const u8, tag: u64) void {
        self.pushWith(frame, tag, null);
    }

    /// ⛔ `tag == 4` opens a SECOND knob — `smith.value(u8)`, which decides
    /// the arbitrary octet `buf[0]` becomes — and a seed that stops after the
    /// tag word leaves it reading an exhausted input, i.e. the range minimum,
    /// i.e. `0x00`. Measured: the seed labelled "an arbitrary tag
    /// octet" produced `0x00` on every replay, indistinguishable from the
    /// `tag == 0` seed beside it, while the guard below still recorded the
    /// branch as taken. `octet` is the word that knob reads.
    fn pushWith(self: *Sec1Corpus, frame: []const u8, tag: u64, octet: ?u64) void {
        const start = self.used;
        var at = start + fuzzSeedIntoLocal(self.store[start..], frame).len;
        std.mem.writeInt(u64, self.store[at..][0..8], tag, .little);
        at += 8;
        if (octet) |o| {
            std.mem.writeInt(u64, self.store[at..][0..8], o, .little);
            at += 8;
        }
        self.entries[self.n] = self.store[start..at];
        self.used = at;
        self.n += 1;
    }

    fn build(self: *Sec1Corpus) []const []const u8 {
        const g = Secp256k1.basePoint;
        const g2 = g.dbl();
        const comp = g.toCompressedSec1();
        const uncomp = g.toUncompressedSec1();
        self.push(&comp, 5); // 02/03 ‖ x — the base point, untouched
        self.push(&uncomp, 5); // 04 ‖ x ‖ y
        self.push(&g2.toCompressedSec1(), 5); // 2·G, a DIFFERENT point
        self.push(&[_]u8{0}, 5); // the one-octet identity encoding
        // The tag rewritten to each of the four valid values over a body that
        // does not match it — the disagreement path.
        self.push(&uncomp, 1); // 04-length body relabelled compressed
        self.push(&comp, 3); // 33-octet body relabelled uncompressed
        var bad_x = comp;
        bad_x[1] ^= 0x01; // an x with no square y: `recoverY` must refuse
        self.push(&bad_x, 5);
        self.push(comp[0..16], 5); // truncated mid-x
        self.pushWith(&uncomp, 4, 0x99); // an arbitrary tag octet, really drawn
        self.pushWith(&comp, 4, 0x02); // ...and one that lands back on a VALID
        // tag over a body that matches it: the arbitrary-octet branch is not
        // only a refusal path
        self.push("", 5); // and the input this target used to run for ever
        return self.entries[0..self.n];
    }
};

test "fuzz: fromSec1 never panics on arbitrary bytes" {
    var corpus: Sec1Corpus = .{};
    try std.testing.fuzz({}, fuzzFromSec1, .{ .corpus = corpus.build() });
}

fn fuzzFromSec1(_: void, smith: *std.testing.Smith) !void {
    // ⚠ One `smith.slice` call, never `bytes` followed by a ranged length: the
    // latter drew `len == 0` on every input this target ever ran outside
    // `--fuzz` (a ranged draw needs eight octets and `bytes` had eaten them),
    // so `fromSec1` was handed a zero-length slice every round and returned
    // `InvalidEncoding` off its length check with the point unread in `buf`.
    var buf: [65]u8 = undefined;
    const len: usize = smith.slice(&buf);
    if (len != 0) buf[0] = switch (smith.valueRangeAtMost(u8, 0, 5)) {
        0 => 0,
        1 => 2,
        2 => 3,
        3 => 4,
        4 => smith.value(u8),
        // Leave the frame's own tag alone — what a seeded real encoding needs.
        else => buf[0],
    };
    _ = Secp256k1.fromSec1(buf[0..len]) catch {};
}

fn distinctOctets(flags: []const bool) usize {
    var n: usize = 0;
    for (flags) |f| {
        if (f) n += 1;
    }
    return n;
}

test "corpus: every SEC1 seed reaches the decoder, and the counts are pinned" {
    var corpus: Sec1Corpus = .{};
    var nonempty: usize = 0;
    var accepted: usize = 0;
    // ⛔ The number the collapsed draw could not produce, and that
    // `accepted > 0` could not have held up: DISTINCT points decoded. The
    // one-octet identity encoding is legal and decodes while carrying no
    // coordinate at all, so acceptance alone says nothing about reach.
    var seen: [4][33]u8 = undefined;
    var distinct: usize = 0;
    var tags_seen: [6]bool = @splat(false);
    var octets: [256]bool = @splat(false);
    for (corpus.build()) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [65]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        if (len != 0) {
            const which = smith.valueRangeAtMost(u8, 0, 5);
            tags_seen[which] = true;
            buf[0] = switch (which) {
                0 => 0,
                1 => 2,
                2 => 3,
                3 => 4,
                4 => smith.value(u8),
                else => buf[0],
            };
            if (which == 4) octets[buf[0]] = true;
        }
        const p = Secp256k1.fromSec1(buf[0..len]) catch continue;
        accepted += 1;
        const enc = p.toCompressedSec1();
        var already = false;
        for (seen[0..distinct]) |prev| {
            if (std.mem.eql(u8, &prev, &enc)) already = true;
        }
        if (!already) {
            seen[distinct] = enc;
            distinct += 1;
        }
    }
    try std.testing.expectEqual(corpus.n - 1, nonempty); // all but the empty seed
    try std.testing.expectEqual(@as(usize, 5), accepted);
    try std.testing.expectEqual(@as(usize, 3), distinct);
    // The tag knob is alive on a corpus replay, not pinned at 0.
    try std.testing.expectEqual(true, tags_seen[1]);
    try std.testing.expectEqual(true, tags_seen[3]);
    try std.testing.expectEqual(true, tags_seen[4]);
    try std.testing.expectEqual(true, tags_seen[5]);
    // ⛔ And the SECOND knob, behind `which == 4`. `tags_seen[4]` above says
    // the branch was TAKEN; it says nothing about what the branch drew, and
    // previously the answer was `0x00` on every seed because no seed
    // carried the word `smith.value(u8)` reads. Distinct octets actually
    // written into `buf[0]` is the number that notices.
    try std.testing.expectEqual(@as(usize, 2), distinctOctets(&octets)); // 0x99 and 0x02

    // The "before" state, executable rather than asserted in prose: a seed
    // that stops after the tag word leaves `smith.value(u8)` reading an
    // exhausted input, and a `Smith` scalar draw over one returns its range
    // minimum. So the "arbitrary tag octet" seed drew 0x00 — 1 distinct
    // octet, and the same rewrite the `tag == 0` seed beside it performs.
    var before: Sec1Corpus = .{};
    const g_uncomp = Secp256k1.basePoint.toUncompressedSec1();
    before.push(&g_uncomp, 4);
    var bsmith: std.testing.Smith = .{ .in = before.entries[0] };
    var bbuf: [65]u8 = undefined;
    try std.testing.expectEqual(@as(u32, 65), bsmith.slice(&bbuf));
    try std.testing.expectEqual(@as(u8, 4), bsmith.valueRangeAtMost(u8, 0, 5));
    try std.testing.expectEqual(@as(u8, 0), bsmith.value(u8));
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

// ── stale-audit mutation run: tests the run asked for ────────────

test "sK: every identity encoding is rejected / mapped to the affine identity; near-identities are not" {
    const zero = field.Fe.zero;
    const one = field.Fe.one;
    const two = try field.Fe.fromInt(2);
    const ids = [_]Secp256k1{
        .{ .x = zero, .y = zero, .z = one },
        .{ .x = zero, .y = zero, .z = two },
        .{ .x = zero, .y = one, .z = two },
        .{ .x = one, .y = one, .z = zero },
        .{ .x = two, .y = zero, .z = zero },
        Secp256k1.identityElement,
    };
    const idc = AffineCoordinates.identityElement;
    for (ids) |p| {
        try std.testing.expectError(error.IdentityElement, p.rejectIdentity());
        try std.testing.expectError(error.IdentityElement, p.rejectIdentityOneBranch());
        for ([_]AffineCoordinates{ p.affineCoordinates(), p.affineCoordinatesPublic() }) |a| {
            try std.testing.expectEqualSlices(u8, &idc.x.toBytes(.big), &a.x.toBytes(.big));
            try std.testing.expectEqualSlices(u8, &idc.y.toBytes(.big), &a.y.toBytes(.big));
        }
    }
    // Not the identity: x ≠ 0 with y = 0, and x = 0 with y ∉ {0, 1}.
    const near = [_]Secp256k1{
        .{ .x = one, .y = zero, .z = one },
        .{ .x = zero, .y = two, .z = one },
    };
    for (near) |p| {
        try p.rejectIdentity();
        try p.rejectIdentityOneBranch();
        for ([_]AffineCoordinates{ p.affineCoordinates(), p.affineCoordinatesPublic() }) |a| {
            try std.testing.expect(!(a.x.equivalent(idc.x) and a.y.equivalent(idc.y)));
        }
    }
}

test "sK: fromAffineCoordinates maps the affine identity to z = 0 and rejects (0, y) off the curve" {
    const idp = try Secp256k1.fromAffineCoordinates(AffineCoordinates.identityElement);
    try std.testing.expect(idp.z.isZero());
    try std.testing.expectError(error.IdentityElement, idp.rejectIdentity());
    const two = try field.Fe.fromInt(2);
    try std.testing.expectError(error.InvalidEncoding, Secp256k1.fromAffineCoordinates(.{ .x = field.Fe.zero, .y = two }));
    try std.testing.expectError(error.InvalidEncoding, Secp256k1.fromAffineCoordinates(.{ .x = field.Fe.one, .y = field.Fe.one }));
}

test "sK: mulInto zeroes `out` when the product is the identity" {
    var out: Secp256k1 = undefined;
    @memset(std.mem.asBytes(&out), 0xAA);
    const zero_scalar: [32]u8 = @splat(0);
    try std.testing.expectError(error.IdentityElement, Secp256k1.basePoint.mulInto(&out, &zero_scalar, .big));
    for (std.mem.asBytes(&out)) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

test "sK: the public multiplies return IdentityElement for a zero product and for identity inputs" {
    var nb: [32]u8 = undefined;
    std.mem.writeInt(u256, &nb, scalarmod.field_order, .big);
    const zero_scalar: [32]u8 = @splat(0);
    const G = Secp256k1.basePoint;
    try std.testing.expectError(error.IdentityElement, G.mulPublicDoubleAdd(zero_scalar, .big));
    try std.testing.expectError(error.IdentityElement, G.mulPublicDoubleAdd(nb, .big));
    // s·P + (n − s)·P = n·P = O
    var s5: [32]u8 = undefined;
    std.mem.writeInt(u256, &s5, 5, .big);
    var ns5: [32]u8 = undefined;
    std.mem.writeInt(u256, &ns5, scalarmod.field_order - 5, .big);
    const P = G.dbl().add(G);
    try std.testing.expectError(error.IdentityElement, Secp256k1.mulDoubleBasePublicDoubleAdd(P, s5, P, ns5, .big));
    try std.testing.expectError(error.IdentityElement, Secp256k1.mulDoubleBasePublic(P, s5, P, ns5, .big));
    // Generic (neither base is G) GLV path: an identity base is refused, on either side.
    const Q = G.dbl();
    try std.testing.expectError(error.IdentityElement, Secp256k1.mulDoubleBasePublic(Q, s5, Secp256k1.identityElement, ns5, .big));
    try std.testing.expectError(error.IdentityElement, Secp256k1.mulDoubleBasePublic(Secp256k1.identityElement, s5, Q, ns5, .big));
}

test "sK: mulDoubleBasePublic recognises G by its exact limbs only (−G, and G's x,y with z = 0, take the generic path)" {
    const G = Secp256k1.basePoint;
    var s1: [32]u8 = undefined;
    var s2: [32]u8 = undefined;
    std.mem.writeInt(u256, &s1, 0x1234_5678_9abc_def0_1111, .big);
    std.mem.writeInt(u256, &s2, 0xfedc_ba98_7654_3210_2222, .big);
    const P = G.dbl().add(G);
    // −G shares x and z with G: treating it as G would give s1·G instead of −s1·G.
    const got = try Secp256k1.mulDoubleBasePublic(G.neg(), s1, P, s2, .big);
    const want = try Secp256k1.mulDoubleBasePublicDoubleAdd(G.neg(), s1, P, s2, .big);
    try std.testing.expect(got.equivalent(want));
    // (Gx : Gy : 0) is an identity encoding; it must be refused, not read as G.
    const fake = Secp256k1{ .x = G.x, .y = G.y, .z = field.Fe.zero };
    try std.testing.expectError(error.IdentityElement, Secp256k1.mulDoubleBasePublic(fake, s1, P, s2, .big));
    try std.testing.expectError(error.IdentityElement, Secp256k1.mulDoubleBasePublic(P, s2, fake, s1, .big));
}

test "mul zeroes its copy of the scalar, on success and on the identity error" {
    var buf: [32]u8 = undefined;
    var k: [32]u8 = @splat(0x5c);
    _ = try Secp256k1.mulZeroing(Secp256k1.basePoint, k, .big, &buf);
    try std.testing.expect(std.mem.allEqual(u8, &buf, 0));
    k = @splat(0);
    try std.testing.expectError(error.IdentityElement, Secp256k1.mulZeroing(Secp256k1.basePoint, k, .big, &buf));
    try std.testing.expect(std.mem.allEqual(u8, &buf, 0));
}

test "combMulBaseBlinded == combMulBase on 0, 1, n − 1, n, a wrapping s + (−b), 2^256 − 1 and random scalars" {
    const n = scalarmod.field_order;
    var seed: [32]u8 = @splat(0x42);
    var bl: Blinding = undefined;
    Blinding.fromSeedInto(&bl, &seed);
    defer bl.wipe();
    var fixed: Blinding = undefined;
    Blinding.fromSeedInto(&fixed, null);
    // b itself: s − b ≡ 0, the comb's accumulator ends at O and b·G is all.
    var b_be: [32]u8 = undefined;
    std.mem.writeInt(u256, &b_be, n - bl.neg_b, .big);
    var cases: [9][32]u8 = undefined;
    std.mem.writeInt(u256, &cases[0], 0, .big);
    std.mem.writeInt(u256, &cases[1], 1, .big);
    std.mem.writeInt(u256, &cases[2], n - 1, .big);
    std.mem.writeInt(u256, &cases[3], n, .big);
    cases[4] = b_be;
    // s just below b: s − b wraps mod n.
    std.mem.writeInt(u256, &cases[5], std.mem.readInt(u256, &b_be, .big) - 1, .big);
    cases[6] = @splat(0xff);
    var prng = std.Random.DefaultPrng.init(0x6b25_6b1d);
    prng.random().bytes(&cases[7]);
    prng.random().bytes(&cases[8]);
    for (cases) |s| {
        for ([_]*const Blinding{ &bl, &fixed }) |b| {
            const want = Secp256k1.combMulBase(s, .big);
            const got = Secp256k1.combMulBaseBlinded(b, s, .big);
            if (want) |w| {
                try std.testing.expect(w.equivalent(try got));
            } else |e| try std.testing.expectError(e, got);
            var le = s;
            std.mem.reverse(u8, &le);
            const got_le = Secp256k1.combMulBaseBlinded(b, le, .little);
            if (want) |w| try std.testing.expect(w.equivalent(try got_le)) else |e| try std.testing.expectError(e, got_le);
        }
    }
}

test "Blinding: the fixed state is b = 1, f = 1; seeds give different states; wipe zeroes" {
    var fixed: Blinding = undefined;
    Blinding.fromSeedInto(&fixed, null);
    try std.testing.expect(fixed.b_g.x.equivalent(Secp256k1.basePoint.affineCoordinates().x));
    try std.testing.expect(fixed.f.equivalent(field.Fe.one));
    const s1: [32]u8 = @splat(1);
    const s2: [32]u8 = @splat(2);
    var a: Blinding = undefined;
    Blinding.fromSeedInto(&a, &s1);
    var b: Blinding = undefined;
    Blinding.fromSeedInto(&b, &s2);
    try std.testing.expect(!a.b_g.x.equivalent(b.b_g.x));
    try std.testing.expect(!a.f.equivalent(b.f));
    try std.testing.expect(a.f2.equivalent(a.f.sq()) and a.f3.equivalent(a.f2.mul(a.f)));
    var again: Blinding = undefined;
    Blinding.fromSeedInto(&again, &s1);
    try std.testing.expect(again.b_g.x.equivalent(a.b_g.x));
    a.wipe();
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&a), 0));
}

fn expectBlindingGolden(seed_byte: u8, want_neg_b: u256, want_f: u256, want_gx: u256, want_gy: u256) !void {
    var seed: [32]u8 = @splat(seed_byte);
    var bl: Blinding = undefined;
    Blinding.fromSeedInto(&bl, &seed);
    defer bl.wipe();
    try std.testing.expectEqual(want_neg_b, bl.neg_b);
    var buf: [32]u8 = undefined;
    std.mem.writeInt(u256, &buf, want_f, .big);
    try std.testing.expectEqualSlices(u8, &buf, &bl.f.toBytes(.big));
    std.mem.writeInt(u256, &buf, want_gx, .big);
    try std.testing.expectEqualSlices(u8, &buf, &bl.b_g.x.toBytes(.big));
    std.mem.writeInt(u256, &buf, want_gy, .big);
    try std.testing.expectEqualSlices(u8, &buf, &bl.b_g.y.toBytes(.big));
}

test "mutation 2026-11-25: Blinding.fromSeedInto is pinned for two seeds (own derivation, cross-checked with an independent Python implementation; seed 2 has the top bit of b set, seed 1 the top bit of f)" {
    try expectBlindingGolden(1, 0xae723b92c64709486f9ca87cda9264416d6feefbbe19af07fa0f0376c434b23d, 0x7c546beb8a515655a995c77d9972d453be9f6a0aa4c6b274cdfb33f992f22b2d, 0xc946ac8e841d3464b27ed00dcaf4dbc9c1b9b3cfab8294d73e45a87488b289ad, 0x132315c15820d75c785514021e049608c3a9c6c8500bc84aa425ce5796673f0a);
    try expectBlindingGolden(2, 0xa498378d5fc177bb46928ab1b162619e967a8844aa5a78c8f3d54d2cc28f8456, 0x6d949ef13b33a66401f12594f6244e6eae06c85435b3345f5f600f7801ea9f8b, 0x31a7051570a2cce0c040169254e1c4e73ab9117489445830ba56626bc973f0eb, 0xb1c82ddb10f3476442be00c587b68f289e55126e5da04a0981293028e0c8a59a);
}

test "mutation 2026-11-25: Blinding.random draws a fresh state every call" {
    var a: Blinding = undefined;
    var b: Blinding = undefined;
    Blinding.random(&a, std.testing.io);
    Blinding.random(&b, std.testing.io);
    defer a.wipe();
    defer b.wipe();
    try std.testing.expect(!a.b_g.x.equivalent(b.b_g.x));
    try std.testing.expect(!a.f.equivalent(b.f));
}

/// Runtime arguments only: the comb over comptime-known inputs would be evaluated at comptime.
noinline fn projForTest(k: u256, comptime blinded: bool, bl: *const Blinding) Secp256k1 {
    return Secp256k1.combProjective(&comb_table, k, blinded, bl);
}

test "mutation 2026-11-25: the blinded comb accumulator is another representative of the same point (the rescale is applied)" {
    var seed: [32]u8 = @splat(7);
    var bl: Blinding = undefined;
    Blinding.fromSeedInto(&bl, &seed);
    defer bl.wipe();
    const ks = [_]u256{ 0x1234_5678_9abc_def0_1357_9bdf_0246_8ace_fedc_ba98_7654_3210_0fed_cba9_8765_4321, 1, std.math.maxInt(u256) >> 1 };
    for (ks) |k| {
        const p0 = projForTest(k, false, &bl);
        const p1 = projForTest(k, true, &bl);
        try std.testing.expect(p0.equivalent(p1));
        // Same point, but not the same coordinates: the first loaded entry carried (f², f³, f).
        try std.testing.expect(!(p0.x.equivalent(p1.x) and p0.y.equivalent(p1.y) and p0.z.equivalent(p1.z)));
    }
}
