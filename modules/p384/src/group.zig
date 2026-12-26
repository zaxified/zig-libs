// SPDX-License-Identifier: MIT

//! The NIST P-384 group (secp384r1, FIPS 186-5 / SP 800-186 §3.2.1.4):
//! y² = x³ − 3x + b over GF(p), p = 2^384 − 2^128 − 2^96 + 2^32 − 1, prime
//! order n, cofactor 1.
//!
//! Points are projective (X : Y : Z); `add`, `dbl` and `addMixed` use the
//! complete formulas of Renes–Costello–Batina 2016 (eprint 2015/1060,
//! Algorithms 4, 5 and 6 for a = −3): no exceptional cases.
//!
//! Scalar multiplication runs in Jacobian coordinates (`Jac`), whose cheaper
//! formulas are not complete:
//!   * `mul` (secret scalar): reduced mod n and folded to min(s, n − s), then
//!     signed 5-bit windows from the top over a 16-entry affine table, every
//!     lookup a masked scan of the whole table. `mulCt` proves that the only
//!     exceptional cases left are the identity ones, and blends them.
//!   * `mulBaseCtUnburned` (secret scalar, P = G: key derivation and the ECDSA
//!     nonce commitment): the fixed-base comb `combMulBaseCt` over the
//!     generated `base_table.zig`, constant time the same way.
//!   * `mulPublic` / `mulDoubleBasePublic` (public scalars only, signature
//!     verification): width-5 NAF, and the comb table for G; VARIABLE TIME.
//! On x86-64 the last two, and `mul` where the CPU has BMI2 and ADX, run
//! s2n-bignum's verified routines instead (`s2n_p384.zig`, `Backend`); the
//! code named here is every other target's.
//!
//! The surface mirrors `std.crypto.ecc.P384` with 48-byte scalars and
//! coordinates, so code generic over std's curves reads the same.

const std = @import("std");
const field = @import("field.zig");
const ct = @import("ct.zig");
const blackBox = ct.blackBox;
const burn = @import("burn.zig");
const scalar_mod = @import("scalar.zig");
const builtin = @import("builtin");
const s2n = @import("s2n_p384.zig");

const errors = std.crypto.errors;
const EncodingError = errors.EncodingError;
const IdentityElementError = errors.IdentityElementError;
const NonCanonicalError = errors.NonCanonicalError;
const NotSquareError = errors.NotSquareError;

/// A P-384 point in projective coordinates.
pub const P384 = struct {
    x: Fe,
    y: Fe,
    z: Fe = Fe.one,

    /// The base field.
    pub const Fe = field.Fe;
    /// The scalar field (the group order n).
    pub const scalar = scalar_mod;

    /// The curve constant b.
    pub const B = Fe.fromInt(0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef) catch unreachable;

    /// The base point G.
    pub const basePoint: P384 = .{
        .x = Fe.fromInt(0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7) catch unreachable,
        .y = Fe.fromInt(0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f) catch unreachable,
        .z = Fe.one,
    };

    /// The neutral element.
    pub const identityElement: P384 = .{ .x = Fe.zero, .y = Fe.one, .z = Fe.zero };

    /// Reject the neutral element.
    pub fn rejectIdentity(p: P384) IdentityElementError!void {
        if (p.z.isZero()) return error.IdentityElement;
    }

    /// 1 iff `p` is the neutral element, without a branch.
    fn isIdentityCt(p: P384) u1 {
        return @intFromBool(p.z.isZero());
    }

    /// A point from affine coordinates, after checking the curve equation.
    /// (0, 0) is accepted as the affine encoding of the identity, as std does.
    pub fn fromAffineCoordinates(p: AffineCoordinates) EncodingError!P384 {
        const on_curve = @intFromBool(rhs(p.x).equivalent(p.y.sq()));
        const is_identity = @intFromBool(p.x.isZero()) & @intFromBool(p.y.isZero());
        if ((on_curve | is_identity) == 0) return error.InvalidEncoding;
        var ret: P384 = .{ .x = p.x, .y = p.y, .z = Fe.one };
        ret.cMov(identityElement, is_identity);
        return ret;
    }

    /// x³ − 3x + b.
    fn rhs(x: Fe) Fe {
        return x.sq().mul(x).sub(x.mulSmall(3)).add(B);
    }

    /// A point from serialized affine coordinates.
    pub fn fromSerializedAffineCoordinates(xs: [48]u8, ys: [48]u8, endian: std.builtin.Endian) (NonCanonicalError || EncodingError)!P384 {
        const x = try Fe.fromBytes(xs, endian);
        const y = try Fe.fromBytes(ys, endian);
        return fromAffineCoordinates(.{ .x = x, .y = y });
    }

    /// Recover y from x and the parity of y.
    pub fn recoverY(x: Fe, is_odd: bool) NotSquareError!Fe {
        var y = try rhs(x).sqrt();
        const yn = y.neg();
        y.cMov(yn, @intFromBool(is_odd) ^ @intFromBool(y.isOdd()));
        return y;
    }

    /// Decode a SEC1 point: `0x04 ‖ X ‖ Y` (97 bytes), `0x02/0x03 ‖ X`
    /// (49 bytes), or `0x00` (the identity, as std accepts it — key decoders
    /// on top of this refuse it). Coordinates must be canonical (< p) and the
    /// point on the curve; cofactor 1, so on the curve means in the group.
    pub fn fromSec1(s: []const u8) (EncodingError || NotSquareError || NonCanonicalError)!P384 {
        if (s.len < 1) return error.InvalidEncoding;
        const encoded = s[1..];
        switch (s[0]) {
            0 => {
                if (encoded.len != 0) return error.InvalidEncoding;
                return identityElement;
            },
            2, 3 => {
                if (encoded.len != 48) return error.InvalidEncoding;
                const x = try Fe.fromBytes(encoded[0..48].*, .big);
                const y = try recoverY(x, s[0] == 3);
                return .{ .x = x, .y = y };
            },
            4 => {
                if (encoded.len != 96) return error.InvalidEncoding;
                const x = try Fe.fromBytes(encoded[0..48].*, .big);
                const y = try Fe.fromBytes(encoded[48..96].*, .big);
                return fromAffineCoordinates(.{ .x = x, .y = y });
            },
            else => return error.InvalidEncoding,
        }
    }

    /// Compressed SEC1 encoding (49 bytes).
    pub fn toCompressedSec1(p: P384) [49]u8 {
        var out: [49]u8 = undefined;
        const xy = p.affineCoordinates();
        out[0] = if (xy.y.isOdd()) 3 else 2;
        out[1..].* = xy.x.toBytes(.big);
        return out;
    }

    /// Uncompressed SEC1 encoding (97 bytes).
    pub fn toUncompressedSec1(p: P384) [97]u8 {
        var out: [97]u8 = undefined;
        out[0] = 4;
        const xy = p.affineCoordinates();
        out[1..49].* = xy.x.toBytes(.big);
        out[49..97].* = xy.y.toBytes(.big);
        return out;
    }

    /// A random point (a random multiple of G).
    pub fn random(io: std.Io) error{EntropyUnavailable}!P384 {
        var s = (try scalar.Scalar.random(io)).toBytes(.big);
        defer std.crypto.secureZero(u8, &s);
        var out: P384 = undefined;
        mulInto(&out, basePoint, &s, .big) catch unreachable;
        return out;
    }

    /// −p.
    pub fn neg(p: P384) P384 {
        return .{ .x = p.x, .y = p.y.neg(), .z = p.z };
    }

    /// 2p (RCB Algorithm 6, a = −3).
    pub fn dbl(p: P384) P384 {
        var t0 = p.x.sq();
        const t1 = p.y.sq();
        var t2 = p.z.sq();
        var t3 = p.x.mul(p.y);
        t3 = t3.dbl();
        var z3 = p.x.mul(p.z);
        z3 = z3.dbl();
        var y3 = B.mul(t2);
        y3 = y3.sub(z3);
        var x3 = y3.dbl();
        y3 = x3.add(y3);
        x3 = t1.sub(y3);
        y3 = t1.add(y3);
        y3 = x3.mul(y3);
        x3 = x3.mul(t3);
        t3 = t2.dbl();
        t2 = t2.add(t3);
        z3 = B.mul(z3);
        z3 = z3.sub(t2);
        z3 = z3.sub(t0);
        t3 = z3.dbl();
        z3 = z3.add(t3);
        t3 = t0.dbl();
        t0 = t3.add(t0);
        t0 = t0.sub(t2);
        t0 = t0.mul(z3);
        y3 = y3.add(t0);
        t0 = p.y.mul(p.z);
        t0 = t0.dbl();
        z3 = t0.mul(z3);
        x3 = x3.sub(z3);
        z3 = t0.mul(t1);
        z3 = z3.mulSmall(4);
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// p + q (RCB Algorithm 4, a = −3; complete).
    pub fn add(p: P384, q: P384) P384 {
        var t0 = p.x.mul(q.x);
        var t1 = p.y.mul(q.y);
        var t2 = p.z.mul(q.z);
        var t3 = p.x.add(p.y);
        var t4 = q.x.add(q.y);
        t3 = t3.mul(t4);
        t4 = t0.add(t1);
        t3 = t3.sub(t4);
        t4 = p.y.add(p.z);
        var x3 = q.y.add(q.z);
        t4 = t4.mul(x3);
        x3 = t1.add(t2);
        t4 = t4.sub(x3);
        x3 = p.x.add(p.z);
        var y3 = q.x.add(q.z);
        x3 = x3.mul(y3);
        y3 = t0.add(t2);
        y3 = x3.sub(y3);
        var z3 = B.mul(t2);
        x3 = y3.sub(z3);
        z3 = x3.dbl();
        x3 = x3.add(z3);
        z3 = t1.sub(x3);
        x3 = t1.add(x3);
        y3 = B.mul(y3);
        t1 = t2.dbl();
        t2 = t1.add(t2);
        y3 = y3.sub(t2);
        y3 = y3.sub(t0);
        t1 = y3.dbl();
        y3 = t1.add(y3);
        t1 = t0.dbl();
        t0 = t1.add(t0);
        t0 = t0.sub(t2);
        t1 = t4.mul(y3);
        t2 = t0.mul(y3);
        y3 = x3.mul(z3);
        y3 = y3.add(t2);
        x3 = t3.mul(x3);
        x3 = x3.sub(t1);
        z3 = t4.mul(z3);
        t1 = t3.mul(t0);
        z3 = z3.add(t1);
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// p + q with q affine (RCB Algorithm 5). q must not be the identity
    /// unless given as (0, 0), which this handles by a masked move.
    pub fn addMixed(p: P384, q: AffineCoordinates) P384 {
        var ret = addMixedComplete(p, q);
        ret.cMov(p, @intFromBool(q.x.isZero()) & @intFromBool(q.y.isZero()));
        return ret;
    }

    /// RCB Algorithm 5 alone: complete for any projective p (the identity
    /// included) and any affine q ON THE CURVE, and branch-free. It has no
    /// identity select: that select is a comparison of q, which in
    /// `combMulBaseCt` is secret, and LLVM lowered it to a conditional jump
    /// (ctgrind keygen/sign, 2026-10-13 — the same finding as tlsclient's
    /// P-384 comb, 2026-10-11).
    fn addMixedComplete(p: P384, q: AffineCoordinates) P384 {
        var t0 = p.x.mul(q.x);
        var t1 = p.y.mul(q.y);
        var t3 = q.x.add(q.y);
        var t4 = p.x.add(p.y);
        t3 = t3.mul(t4);
        t4 = t0.add(t1);
        t3 = t3.sub(t4);
        t4 = q.y.mul(p.z);
        t4 = t4.add(p.y);
        var y3 = q.x.mul(p.z);
        y3 = y3.add(p.x);
        var z3 = B.mul(p.z);
        var x3 = y3.sub(z3);
        z3 = x3.dbl();
        x3 = x3.add(z3);
        z3 = t1.sub(x3);
        x3 = t1.add(x3);
        y3 = B.mul(y3);
        t1 = p.z.dbl();
        var t2 = t1.add(p.z);
        y3 = y3.sub(t2);
        y3 = y3.sub(t0);
        t1 = y3.dbl();
        y3 = t1.add(y3);
        t1 = t0.dbl();
        t0 = t1.add(t0);
        t0 = t0.sub(t2);
        t1 = t4.mul(y3);
        t2 = t0.mul(y3);
        y3 = x3.mul(z3);
        y3 = y3.add(t2);
        x3 = t3.mul(x3);
        x3 = x3.sub(t1);
        z3 = t4.mul(z3);
        t1 = t3.mul(t0);
        z3 = z3.add(t1);
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// p − q.
    pub fn sub(p: P384, q: P384) P384 {
        return p.add(q.neg());
    }

    /// p − q with q affine.
    pub fn subMixed(p: P384, q: AffineCoordinates) P384 {
        return p.addMixed(q.neg());
    }

    /// Affine coordinates; the identity maps to (0, 0). One field inversion,
    /// constant time.
    pub fn affineCoordinates(p: P384) AffineCoordinates {
        const zinv = p.z.invert();
        // z = 0 gives zinv = 0 and so (0, 0) on its own.
        return .{ .x = p.x.mul(zinv), .y = p.y.mul(zinv) };
    }

    /// Whether both represent the same point (projective cross-multiply).
    pub fn equivalent(a: P384, b: P384) bool {
        const x_eq = a.x.mul(b.z).equivalent(b.x.mul(a.z));
        const y_eq = a.y.mul(b.z).equivalent(b.y.mul(a.z));
        return x_eq and y_eq;
    }

    fn cMov(p: *P384, a: P384, c: u1) void {
        p.x.cMov(a.x, c);
        p.y.cMov(a.y, c);
        p.z.cMov(a.z, c);
    }

    fn precompute(p: P384, comptime count: usize) [1 + count]P384 {
        var pc: [1 + count]P384 = undefined;
        pc[0] = identityElement;
        pc[1] = p;
        var i: usize = 2;
        while (i <= count) : (i += 1) {
            pc[i] = if (i % 2 == 0) pc[i / 2].dbl() else pc[i - 1].add(p);
        }
        return pc;
    }

    /// The constant-time core: s (little-endian, any 48 bytes) · p.
    ///
    /// Jacobian coordinates (`Jac`: doubling 3M + 5S against RCB's 10M + 3S)
    /// with a 16-entry affine table (mixed addition 7M + 4S) and signed 5-bit
    /// digits, 77 windows. Those formulas are not complete, so the
    /// exceptional cases are ruled out instead of handled: s is reduced mod n
    /// and replaced by s' = min(s, n − s) ≤ (n − 1)/2 (the product negated
    /// back at the end). With the digits d_i of s', the accumulator before
    /// adding d_i·p is 32k·p with k ≥ 0 and 32k ≤ s' + 17 < n − 16, so
    /// 32k ≡ ±d_i (mod n) would need 32k ∓ d_i = 0, i.e. k = d_i = 0. What is
    /// left is the identity on either side: d_i = 0 (keep the accumulator)
    /// and an accumulator that is still the identity (leading zero windows:
    /// take the table entry). Both are masked blends on a secret flag, never
    /// a branch.
    fn mulCt(p: P384, s_raw: *const [48]u8) P384 {
        const b = backend();
        if (comptime !s2n_fast) return mulCtZig(p, s_raw);
        return if (b == .s2n) mulCtS2n(p, s_raw) else mulCtZig(p, s_raw);
    }

    /// `mulCt` on s2n-bignum's `p384_jscalarmul`: signed 5-bit windows over a
    /// 16-entry affine table; reduces the scalar mod n itself. Constant time:
    /// no jump but the loop counters and the calls, lookups and signs are
    /// `cmov`s.
    fn mulCtS2n(p: P384, s: *const [48]u8) P384 {
        const pt = p.toJacobianPlain();
        var sc = limbs(s);
        defer std.crypto.secureZero(u64, &sc);
        var res: [18]u64 = undefined;
        defer std.crypto.secureZero(u64, &res);
        s2nMul(&res, &sc, &pt);
        return fromS2nCt(&res);
    }

    /// A constant-time routine's result as `P384`, the identity normalized.
    fn fromS2nCt(res: *const [18]u64) P384 {
        var out = Jac.fromPlain(res).toProjective();
        out.blendFrom(identityElement, blackBox(0 -% @as(u64, out.isIdentityCt())));
        return out;
    }

    /// (X : Y : Z) as the Jacobian (XZ, YZ², Z) on plain words.
    fn toJacobianPlain(p: P384) [18]u64 {
        return p.x.mul(p.z).toPlain() ++ p.y.mul(p.z.sq()).toPlain() ++ p.z.toPlain();
    }

    fn mulCtZig(p: P384, s_raw: *const [48]u8) P384 {
        const sc = scalar_mod.Scalar.fromBytesReduce(s_raw.*, .little);
        var s = sc.toBytes(.little);
        defer std.crypto.secureZero(u8, &s);
        var ns = sc.neg().toBytes(.little);
        defer std.crypto.secureZero(u8, &ns);
        // flip = all ones iff n − s < s; then s' = n − s and the result is negated.
        const flip = blackBox(ltMask(&ns, &s));
        for (&s, ns) |*a, b| a.* = (b & @as(u8, @truncate(flip))) | (a.* & ~@as(u8, @truncate(flip)));

        // Signed digits, low to high (the comb's recoding): magnitude 0..16 and
        // a negate mask per window. Secret; zeroed on return.
        var mags: [ct_t]u64 = undefined;
        var negs: [ct_t]u64 = undefined;
        defer std.crypto.secureZero(u64, &mags);
        defer std.crypto.secureZero(u64, &negs);
        var carry: u64 = 0;
        for (0..ct_t) |i| {
            const x = window5(&s, i * fb_w) + carry; // 0 .. 2^w
            const is_neg: u64 = @intFromBool(x >= fb_half);
            carry = is_neg;
            const negmask = blackBox(0 -% is_neg);
            mags[i] = ((fb_twow - x) & negmask) | (x & ~negmask);
            negs[i] = negmask;
        }

        const pc = precompute(p, 16);
        // The table is public (built from the public point); one inversion.
        const tab = batchAffine(16, pc[1..17]);
        var q = Jac.identity;
        // All ones while q is still the identity; secret (leading zeros).
        var q_id: u64 = blackBox(~@as(u64, 0));
        var i: usize = ct_t;
        while (i > 0) {
            i -= 1;
            // `i` is public: the first window skips the doublings of the
            // identity, every scalar alike.
            if (i != ct_t - 1) q = q.dbl().dbl().dbl().dbl().dbl();
            const m = mags[i];
            var g: AffineCoordinates = .{ .x = Fe.zero, .y = Fe.zero };
            for (0..16) |j| {
                const mask = blackBox(0 -% @as(u64, @intFromBool(@as(u64, j + 1) == m)));
                blend(&g.x, tab[j].x, mask);
                blend(&g.y, tab[j].y, mask);
            }
            blend(&g.y, g.y.neg(), negs[i]);
            var r = q.addAffine(g);
            const g_jac: Jac = .{ .x = g.x, .y = g.y, .z = Fe.one };
            r.blendFrom(g_jac, q_id);
            const nz = blackBox(0 -% @as(u64, @intFromBool(m != 0)));
            q.blendFrom(r, nz);
            q_id &= ~nz;
        }
        blend(&q.y, q.y.neg(), flip);
        var out = q.toProjective();
        out.blendFrom(identityElement, q_id);
        return out;
    }

    /// All ones iff a < b (48-byte little-endian integers), branch-free.
    fn ltMask(a: *const [48]u8, b: *const [48]u8) u64 {
        var borrow: u64 = 0;
        for (0..6) |k| {
            const x = limb(a, k);
            const y = limb(b, k);
            const d = @as(u128, x) -% y -% borrow;
            borrow = @truncate((d >> 64) & 1);
        }
        return 0 -% borrow;
    }

    fn limb(a: *const [48]u8, k: usize) u64 {
        return std.mem.readInt(u64, a[8 * k ..][0..8], .little);
    }

    fn blendFrom(p: *P384, a: P384, mask: u64) void {
        blend(&p.x, a.x, mask);
        blend(&p.y, a.y, mask);
        blend(&p.z, a.z, mask);
    }

    /// Affine forms of `n` projective points, none the identity, with one
    /// field inversion (Montgomery's trick). Constant time.
    fn batchAffine(comptime n: usize, pts: *const [n]P384) [n]AffineCoordinates {
        var acc: [n]Fe = undefined;
        acc[0] = pts[0].z;
        for (1..n) |i| acc[i] = acc[i - 1].mul(pts[i].z);
        var inv = acc[n - 1].invert();
        var out: [n]AffineCoordinates = undefined;
        var i: usize = n;
        while (i > 1) {
            i -= 1;
            const zi = inv.mul(acc[i - 1]);
            inv = inv.mul(pts[i].z);
            out[i] = .{ .x = pts[i].x.mul(zi), .y = pts[i].y.mul(zi) };
        }
        out[0] = .{ .x = pts[0].x.mul(inv), .y = pts[0].y.mul(inv) };
        return out;
    }

    /// Multiply by a (secret) scalar, constant time. `error.IdentityElement`
    /// if `p` or the result is the identity. std's shape (scalar by value);
    /// `mulInto` is the dead-stack-clean form.
    pub fn mul(p: P384, s_: [48]u8, endian: std.builtin.Endian) IdentityElementError!P384 {
        var out: P384 = undefined;
        try mulInto(&out, p, &s_, endian);
        return out;
    }

    /// `mul` with the scalar by pointer and the product into `out` (zeroed
    /// on error). Burned (`burn.mul_burn`).
    pub fn mulInto(out: *P384, p: P384, s: *const [48]u8, endian: std.builtin.Endian) IdentityElementError!void {
        return burn.run(burn.mul_burn, IdentityElementError!void, mulIntoBody, .{ out, &p, s, endian });
    }

    fn mulIntoBody(out: *P384, p: *const P384, s: *const [48]u8, endian: std.builtin.Endian) IdentityElementError!void {
        errdefer out.* = identityElement;
        try p.rejectIdentity();
        var le = s.*;
        defer std.crypto.secureZero(u8, &le);
        if (endian == .big) std.mem.reverse(u8, &le);
        out.* = mulCt(p.*, &le);
        // The identity verdict on the product: revealed by the error.
        var id: u8 = out.isIdentityCt();
        ct.declassify(&id);
        if (id != 0) return error.IdentityElement;
    }

    /// The constant-time `s·G` for callers already running under a burn
    /// with a scalar already range-checked (ECDSA key derivation and the
    /// nonce commitment): no identity check, no burn of its own. `s` is
    /// little-endian. Not for direct use; `mulInto` is the API.
    /// The fixed-base comb (`combMulBaseCt`); `mulCt(basePoint, s)` is the
    /// same point by another road, pinned by the differential test below.
    pub fn mulBaseCtUnburned(s: *const [48]u8) P384 {
        const b = backend();
        if (comptime !s2n_baseline) return combMulBaseCt(&base_table, s);
        return if (b == .zig) combMulBaseCt(&base_table, s) else mulBaseS2n(b, s);
    }

    /// `s·G` on s2n-bignum's `p384_jscalarmulbase`: a signed multi-comb of
    /// 8 blocks of 7 teeth over a 46 KiB table, 6 doublings and 57 mixed
    /// additions. Takes any 48-byte scalar and returns a Jacobian point whose
    /// z is 0 exactly for the identity. Constant time: no jump but the loop
    /// counter and the calls, every lookup scans its whole row.
    fn mulBaseS2n(b: Backend, s: *const [48]u8) P384 {
        var sc = limbs(s);
        defer std.crypto.secureZero(u64, &sc);
        var res: [18]u64 = undefined;
        defer std.crypto.secureZero(u64, &res);
        s2nMulBase(b, &res, &sc);
        return fromS2nCt(&res);
    }

    /// s·p + sg·G for public inputs on s2n-bignum's
    /// `p384_jscalarmuldouble_VARIABLE_TIME` (one run of doublings for
    /// both, signed windows over affine tables); any 48-byte scalars.
    fn mulDoubleS2n(b: Backend, p: P384, s: *const [48]u8, sg: *const [48]u8) Jac {
        const pt = p.toJacobianPlain();
        var res: [18]u64 = undefined;
        s2nMulDouble(b, &res, &limbs(s), &pt, &limbs(sg));
        return Jac.fromPlain(&res);
    }

    fn limbs(s: *const [48]u8) [6]u64 {
        var out: [6]u64 = undefined;
        for (&out, 0..) |*l, k| l.* = limb(s, k);
        return out;
    }

    /// s·p for a public scalar, variable time.
    fn mulVt(p: P384, s: [48]u8) Jac {
        const b = publicBackend();
        if (comptime !s2n_baseline) return wnafMulVt(p, s);
        return if (b == .zig) wnafMulVt(p, s) else mulDoubleS2n(b, p, &s, &@splat(0));
    }

    /// Fixed-base `s·G` over a precomputed table (`base_table`): the scalar
    /// as `fb_t` signed 5-bit digits, one mixed addition per digit and no
    /// doublings — 78 additions against `mulCt`'s 380 doublings and 77
    /// additions. Constant time: the digit recoding is branch-free, every
    /// lookup scans all 16 entries of its window with a `blackBox`-laundered
    /// mask (so LLVM cannot lower the select to a secret-indexed jump or a
    /// CMOV on the digit — p256's `combMulBaseFast` measured both in
    /// ReleaseFast disasm before its barrier), the negation and the "digit was
    /// zero" keep are masked blends, and the table index `[i][j]` comes from
    /// the public loop counters only. Any 48 bytes: the first 77 windows
    /// cover bits 0..384, the 78th reads no bits and takes the last carry,
    /// so no digit escapes (comptime-checked below). `tab` is a parameter so a test can hand it a corrupted table
    /// and prove the differential has teeth.
    fn combMulBaseCt(tab: *const BaseTable, s: *const [48]u8) P384 {
        var acc = identityElement;
        var carry: u64 = 0;
        for (0..fb_t) |i| {
            const x = window5(s, i * fb_w) + carry; // 0 .. 2^w
            const is_neg: u64 = @intFromBool(x >= fb_half);
            carry = is_neg;
            const negmask = blackBox(0 -% is_neg);
            // |d| = is_neg ? 2^w − x : x, in 0 .. 2^(w−1).
            const m = ((fb_twow - x) & negmask) | (x & ~negmask);
            // Digit 0 keeps the window's first entry (a public index): a
            // curve point, so the complete formula holds; the `keep` mask
            // below discards its sum.
            var g: AffineCoordinates = tab[i][0];
            for (1..fb_teeth) |j| {
                const mask = blackBox(0 -% @as(u64, @intFromBool(@as(u64, j + 1) == m)));
                blend(&g.x, tab[i][j].x, mask);
                blend(&g.y, tab[i][j].y, mask);
            }
            blend(&g.y, g.y.neg(), negmask);
            // Always add (fixed schedule); keep the sum iff the digit was
            // non-zero.
            const sum = acc.addMixedComplete(g);
            const keep = blackBox(0 -% @as(u64, @intFromBool(m != 0)));
            blend(&acc.x, sum.x, keep);
            blend(&acc.y, sum.y, keep);
            blend(&acc.z, sum.z, keep);
        }
        return acc;
    }

    /// Bits [shift, shift + 5) of a little-endian 48-byte scalar. `shift` is
    /// public (a loop counter).
    fn window5(s: *const [48]u8, shift: usize) u64 {
        const byte = shift / 8;
        const lo: u64 = if (byte < 48) s[byte] else 0;
        const hi: u64 = if (byte + 1 < 48) s[byte + 1] else 0;
        return ((lo | hi << 8) >> @intCast(shift % 8)) & fb_wmask;
    }

    /// Width-5 NAF of a little-endian 48-byte scalar: digits odd in
    /// [−15, 15] or 0, any two non-zero digits at least 5 apart. Variable
    /// time (public scalars only).
    fn wnaf5(s: [48]u8) [wnaf_len]i8 {
        var k: u386 = std.mem.readInt(u384, &s, .little);
        var e: [wnaf_len]i8 = @splat(0);
        var i: usize = 0;
        // k < 2^384, so the digits end by position 384.
        while (k != 0) : (i += 1) {
            if (k & 1 != 0) {
                const m: i8 = @intCast(k & 31);
                const d: i8 = if (m >= 16) m - 32 else m;
                e[i] = d;
                if (d > 0) k -= @intCast(d) else k += @intCast(-d);
            }
            k >>= 1;
        }
        return e;
    }

    /// The odd multiples p, 3p, …, 15p in affine form (`p` not the identity).
    fn oddMultiples(p: P384) [8]AffineCoordinates {
        const pc = precompute(p, 15);
        var odd: [8]P384 = undefined;
        for (&odd, 0..) |*o, i| o.* = pc[2 * i + 1];
        return batchAffine(8, &odd);
    }

    /// s·p for a public point and scalar by width-5 NAF, as a Jacobian point.
    fn wnafMulVt(p: P384, s: [48]u8) Jac {
        const tab = oddMultiples(p);
        const e = wnaf5(s);
        var q = Jac.identity;
        var pos: usize = e.len;
        while (pos > 0) {
            pos -= 1;
            q = q.dblVt();
            const d = e[pos];
            if (d > 0) q = q.addAffineVt(tab[@intCast(@divExact(d - 1, 2))]) else if (d < 0) q = q.addAffineVt(tab[@intCast(@divExact(-d - 1, 2))].neg());
        }
        return q;
    }

    /// s·G over the fixed-base table, variable time: no doublings at all.
    fn combMulBaseVt(s: [48]u8) Jac {
        var acc = Jac.identity;
        var carry: u64 = 0;
        for (0..fb_t) |i| {
            const x = window5(&s, i * fb_w) + carry;
            if (x == 0) {
                carry = 0;
                continue;
            }
            if (x >= fb_half) {
                carry = 1;
                if (x == fb_twow) continue; // digit 0, carry out
                acc = acc.addAffineVt(base_table[i][@intCast(fb_twow - x - 1)].neg());
            } else {
                carry = 0;
                acc = acc.addAffineVt(base_table[i][@intCast(x - 1)]);
            }
        }
        return acc;
    }

    /// Multiply by a PUBLIC scalar, IN VARIABLE TIME (verification only).
    pub fn mulPublic(p: P384, s_: [48]u8, endian: std.builtin.Endian) IdentityElementError!P384 {
        var s = s_;
        if (endian == .big) std.mem.reverse(u8, &s);
        try p.rejectIdentity();
        const q = mulVt(p, s).toProjectiveVt();
        try q.rejectIdentity();
        return q;
    }

    /// p1·s1 + p2·s2 for PUBLIC scalars, IN VARIABLE TIME (verification).
    /// When p1 is G (ECDSA verification) its half runs over the fixed-base
    /// table.
    pub fn mulDoubleBasePublic(p1: P384, s1_: [48]u8, p2: P384, s2_: [48]u8, endian: std.builtin.Endian) IdentityElementError!P384 {
        const q = try doubleBaseVt(p1, s1_, p2, s2_, endian);
        const r = q.toProjectiveVt();
        try r.rejectIdentity();
        return r;
    }

    /// Whether the x-coordinate of p1·s1 + p2·s2, taken mod n, equals `r`
    /// (ECDSA's last check) — PUBLIC inputs, IN VARIABLE TIME, and without
    /// the field inversion that affine coordinates would cost (13 µs of a
    /// 240 µs verify): x = X/Z², so x ≡ r (mod p) iff X ≡ r·Z², and since
    /// p > n, x mod n = r also holds for x = r + n when r + n < p. `r` is a
    /// canonical scalar, big-endian. `error.IdentityElement` for an identity
    /// input or sum (the caller maps it to a failed verification).
    pub fn xEqualsDoubleBasePublic(p1: P384, s1: [48]u8, p2: P384, s2: [48]u8, endian: std.builtin.Endian, r: *const [48]u8) IdentityElementError!bool {
        const q = try doubleBaseVt(p1, s1, p2, s2, endian);
        if (q.isIdentityVt()) return error.IdentityElement;
        return q.xReducesTo(r);
    }

    fn doubleBaseVt(p1: P384, s1_: [48]u8, p2: P384, s2_: [48]u8, endian: std.builtin.Endian) IdentityElementError!Jac {
        var s1 = s1_;
        var s2 = s2_;
        if (endian == .big) {
            std.mem.reverse(u8, &s1);
            std.mem.reverse(u8, &s2);
        }
        try p1.rejectIdentity();
        try p2.rejectIdentity();
        const is_g = p1.z.equivalent(Fe.one) and p1.x.equivalent(basePoint.x) and p1.y.equivalent(basePoint.y);
        const b = publicBackend();
        if (comptime s2n_baseline) {
            if (is_g and b != .zig) return mulDoubleS2n(b, p2, &s2, &s1);
        }
        const a = if (is_g) combMulBaseVt(s1) else mulVt(p1, s1);
        return a.addVt(mulVt(p2, s2));
    }
};

/// Jacobian (X : Y : Z), x = X/Z², y = Y/Z³: the internal form of the
/// scalar-multiplication loops. The formulas (a = −3; EFD dbl-2001-b,
/// madd-2007-bl, add-2007-bl) are NOT complete: the constant-time callers
/// rule the exceptional cases out (see `mulCt`), the `Vt` variants branch on
/// them (public inputs only). The identity is (1 : 1 : 0), which `dbl` keeps.
const Jac = struct {
    x: Fe,
    y: Fe,
    z: Fe,

    const Fe = field.Fe;
    const identity: Jac = .{ .x = Fe.one, .y = Fe.one, .z = Fe.zero };

    /// s2n-bignum's result: canonical values outside the Montgomery domain.
    fn fromPlain(v: *const [18]u64) Jac {
        return .{ .x = Fe.fromPlain(v[0..6].*), .y = Fe.fromPlain(v[6..12].*), .z = Fe.fromPlain(v[12..18].*) };
    }

    /// 2p, 3M + 5S. The products are written in an order that puts
    /// independent ones next to each other: each `asm volatile` product is a
    /// long, latency-bound chain, and the core can overlap the tail of one
    /// with the head of the next only if the next does not wait for it.
    fn dbl(p: Jac) Jac {
        const delta = p.z.sqI();
        const gamma = p.y.sqI();
        const yz2 = p.y.add(p.z).sqI();
        const alpha = p.x.sub(delta).mulI(p.x.add(delta)).mulSmall(3);
        const beta4 = p.x.mulI(gamma).mulSmall(4);
        const gamma2 = gamma.sqI();
        const alpha2 = alpha.sqI();
        const x3 = alpha2.sub(beta4.dbl());
        const z3 = yz2.sub(gamma).sub(delta);
        const y3 = alpha.mulI(beta4.sub(x3)).sub(gamma2.mulSmall(4).dbl());
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// p + q, q affine; 7M + 4S. Wrong (not merely slow) when p is the
    /// identity, q = ±p, or q is (0, 0): the callers exclude those.
    fn addAffine(p: Jac, q: AffineCoordinates) Jac {
        const z1z1 = p.z.sqI();
        const qyz = q.y.mulI(p.z);
        const ux2 = q.x.mulI(z1z1);
        const s2 = qyz.mulI(z1z1);
        const h = ux2.sub(p.x);
        const r = s2.sub(p.y).dbl();
        return maddTail(p, z1z1, h, r);
    }

    inline fn maddTail(p: Jac, z1z1: Fe, h: Fe, r: Fe) Jac {
        const hh = h.sqI();
        const rr = r.sqI();
        const zh = p.z.add(h).sqI();
        const i = hh.mulSmall(4);
        const j = h.mulI(i);
        const v = p.x.mulI(i);
        const yj = p.y.mulI(j);
        const x3 = rr.sub(j).sub(v.dbl());
        const y3 = r.mulI(v.sub(x3)).sub(yj.dbl());
        const z3 = zh.sub(z1z1).sub(hh);
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// Whether x = X/Z² (Z ≠ 0), reduced mod n, is the canonical scalar `r`
    /// (big-endian), without an inversion: X ≡ r·Z² (mod p), or X ≡ (r + n)·Z²
    /// when r + n < p (p > n, so a field element x in [n, p) reduces to x − n).
    fn xReducesTo(q: Jac, r: *const [48]u8) bool {
        const zz = q.z.sq();
        const r_fe = Fe.fromBytes(r.*, .big) catch return false; // r < n < p
        if (q.x.equivalent(r_fe.mul(zz))) return true;
        const sum = @addWithOverflow(std.mem.readInt(u384, r, .big), scalar_mod.field_order);
        if (sum[1] == 1 or sum[0] >= Fe.field_order) return false;
        var b: [48]u8 = undefined;
        std.mem.writeInt(u384, &b, sum[0], .big);
        const rn_fe = Fe.fromBytes(b, .big) catch return false;
        return q.x.equivalent(rn_fe.mul(zz));
    }

    fn isIdentityVt(p: Jac) bool {
        return p.z.isZero();
    }

    fn dblVt(p: Jac) Jac {
        if (p.isIdentityVt()) return identity;
        return p.dbl();
    }

    /// `addAffine` with the exceptional cases branched on: public data only.
    fn addAffineVt(p: Jac, q: AffineCoordinates) Jac {
        if (p.isIdentityVt()) return .{ .x = q.x, .y = q.y, .z = Fe.one };
        const z1z1 = p.z.sqI();
        const qyz = q.y.mulI(p.z);
        const ux2 = q.x.mulI(z1z1);
        const s2 = qyz.mulI(z1z1);
        const h = ux2.sub(p.x);
        const r = s2.sub(p.y).dbl();
        if (h.isZero()) return if (r.isZero()) p.dbl() else identity;
        return maddTail(p, z1z1, h, r);
    }

    /// p + q, both Jacobian, variable time (11M + 5S).
    fn addVt(p: Jac, q: Jac) Jac {
        if (p.isIdentityVt()) return q;
        if (q.isIdentityVt()) return p;
        const z1z1 = p.z.sqI();
        const z2z2 = q.z.sqI();
        const y1z2 = p.y.mulI(q.z);
        const y2z1 = q.y.mulI(p.z);
        const zz = p.z.add(q.z).sqI();
        const u_1 = p.x.mulI(z2z2);
        const u_2 = q.x.mulI(z1z1);
        const s_1 = y1z2.mulI(z2z2);
        const s_2 = y2z1.mulI(z1z1);
        const h = u_2.sub(u_1);
        const r = s_2.sub(s_1).dbl();
        if (h.isZero()) return if (r.isZero()) p.dbl() else identity;
        const i = h.dbl().sqI();
        const rr = r.sqI();
        const j = h.mulI(i);
        const v = u_1.mulI(i);
        const sj = s_1.mulI(j);
        const x3 = rr.sub(j).sub(v.dbl());
        const y3 = r.mulI(v.sub(x3)).sub(sj.dbl());
        const z3 = zz.sub(z1z1).sub(z2z2).mulI(h);
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// (X·Z : Y : Z³) — the same point in `P384`'s projective form; Z = 0
    /// gives a Z = 0 point (the caller maps it to `identityElement`).
    fn toProjective(p: Jac) P384 {
        return .{ .x = p.x.mulI(p.z), .y = p.y, .z = p.z.sqI().mulI(p.z) };
    }

    fn toProjectiveVt(p: Jac) P384 {
        if (p.isIdentityVt()) return P384.identityElement;
        return p.toProjective();
    }

    fn blendFrom(p: *Jac, a: Jac, mask: u64) void {
        blend(&p.x, a.x, mask);
        blend(&p.y, a.y, mask);
        blend(&p.z, a.z, mask);
    }
};

/// Room for a width-5 NAF of any 48-byte scalar (at most 385 digits).
const wnaf_len = 386;

// ── fixed-base comb table ───────────────────────────────────────────────────

const fb_w = 5;
/// Windows of the variable-point multiply (`mulCt`): s' < 2^383.
const ct_t = 77;
const fb_t = 78; // 77 windows cover bits 0..384 of any 48-byte scalar, the 78th the top carry
const fb_teeth = 1 << (fb_w - 1); // magnitudes 1 .. 16
const fb_half: u64 = 1 << (fb_w - 1);
const fb_twow: u64 = 1 << fb_w;
const fb_wmask: u64 = fb_twow - 1;

comptime {
    // The comb: window 76 holds bits 380..383 (x ≤ 15 + 1, which may go
    // negative and carry), window 77 reads no bits, so its x is the carry
    // (≤ 1 < fb_half) and nothing escapes.
    std.debug.assert((fb_t - 1) * fb_w >= 384);
    // mulCt: s' ≤ (n − 1)/2 < 2^383, so window ct_t − 1 = 76 holds bits
    // 380..382 (x ≤ 7 + 1 < fb_half) and carries nothing out.
    std.debug.assert(ct_t * fb_w >= 383 and (1 << (383 - (ct_t - 1) * fb_w)) - 1 + 1 < fb_half);
}

/// `tab[i][j] = (j + 1)·2^(5i)·G`, affine. Public constant.
pub const BaseTable = [fb_t][fb_teeth]AffineCoordinates;

/// The fixed-base table for G (see `combMulBaseCt`).
/// Generated by `tools/gen_base_table.py` (independent Python affine
/// arithmetic) rather than built at comptime: the comptime build cost every
/// compile of the module ~1 minute and ~2 GB (2026-10-10).
pub const base_table: BaseTable = @import("base_table.zig").table;

/// s2n-bignum's routines are inline asm that only LLVM emits (the self-hosted
/// backend is for the edit loop); the plain forms run on any x86-64.
const s2n_baseline = builtin.cpu.arch == .x86_64 and builtin.zig_backend == .stage2_llvm;
/// The fast forms also need BMI2, ADX and, for the table scan, AVX2.
const s2n_fast = s2n_baseline and
    std.Target.x86.featureSetHas(builtin.cpu.features, .bmi2) and
    std.Target.x86.featureSetHas(builtin.cpu.features, .adx) and
    std.Target.x86.featureSetHas(builtin.cpu.features, .avx2);

/// Who runs the scalar multiplications.
const Backend = enum {
    /// This file: `mulCtZig`, `combMulBaseCt`, `combMulBaseVt`, `wnafMulVt`.
    zig,
    /// s2n-bignum's `_alt` forms (`s2n_p384.zig`); `mulCtZig` for `mulCt`.
    s2n_alt,
    /// s2n-bignum's forms for BMI2 + ADX + AVX2.
    s2n,

    const default: Backend = if (s2n_fast) .s2n else if (s2n_baseline) .s2n_alt else .zig;

    fn available(b: Backend) bool {
        return switch (b) {
            .zig => true,
            .s2n_alt => s2n_baseline,
            .s2n => s2n_fast,
        };
    }
};

/// Test-only: one test run holds every compiled backend to the same answers.
const test_hooks = if (builtin.is_test) struct {
    var forced: ?Backend = null;
} else struct {};

inline fn backend() Backend {
    return if (builtin.is_test) test_hooks.forced orelse Backend.default else Backend.default;
}

/// The backend for public scalars. A ctgrind build (optimized, with Valgrind
/// requests) takes this file's: memcheck reports every branch on data it holds
/// tainted, here by design, and it cannot walk the stack out of the asm to
/// say whose branch it is. The secret paths run what every other build runs.
inline fn publicBackend() Backend {
    if (comptime builtin.valgrind_support and builtin.mode != .debug) return .zig;
    return backend();
}

/// `res = sc·G`. `noinline`, so the ~2,600 instructions are emitted once. The
/// routine keeps ≈ 1.2 KiB below rsp (the red zone it steps over, the saved
/// inputs, its frame, the subroutines') unseen by LLVM; the callers' burn
/// (`burn.sign_burn`) covers it.
noinline fn s2nMulBase(b: Backend, res: *[18]u64, sc: *const [6]u64) void {
    if (comptime !s2n_baseline) unreachable;
    switch (b) {
        .zig => unreachable,
        inline else => |v| {
            if (comptime !v.available()) unreachable;
            asm volatile (if (v == .s2n) s2n.mulbase else s2n.mulbase_alt
                :
                : [res] "{rdi}" (res),
                  [sc] "{rsi}" (sc),
                  [tab] "{r8}" (&s2n.mulbase_table),
                : s2n_clobbers);
        },
    }
}

/// `res = sc·pt`, secret `sc`. ≈ 4.4 KiB below rsp, under the callers' burn
/// (`burn.mul_burn`).
noinline fn s2nMul(res: *[18]u64, sc: *const [6]u64, pt: *const [18]u64) void {
    if (comptime !s2n_fast) unreachable;
    asm volatile (s2n.mul
        :
        : [res] "{rdi}" (res),
          [sc] "{rsi}" (sc),
          [pt] "{rdx}" (pt),
        : s2n_clobbers);
}

/// `res = sc·pt + sg·G`, PUBLIC inputs. ≈ 4.5 KiB below rsp.
noinline fn s2nMulDouble(b: Backend, res: *[18]u64, sc: *const [6]u64, pt: *const [18]u64, sg: *const [6]u64) void {
    if (comptime !s2n_baseline) unreachable;
    switch (b) {
        .zig => unreachable,
        inline else => |v| {
            if (comptime !v.available()) unreachable;
            asm volatile (if (v == .s2n) s2n.muldouble_vartime else s2n.muldouble_vartime_alt
                :
                : [res] "{rdi}" (res),
                  [sc] "{rsi}" (sc),
                  [pt] "{rdx}" (pt),
                  [sg] "{rcx}" (sg),
                  [tab] "{r8}" (&s2n.muldouble_table),
                : s2n_clobbers);
        },
    }
}

/// What the wrapped routines change; the contract test at the end of the file
/// checks the rest.
const s2n_clobbers: std.lang.assembly.Clobbers = .{
    .rax = true,
    .r9 = true,
    .r10 = true,
    .r11 = true,
    .cc = true,
    .memory = true,
    .ymm0 = true,
    .ymm1 = true,
    .ymm2 = true,
    .ymm3 = true,
    .ymm4 = true,
    .ymm5 = true,
    .ymm6 = true,
    .ymm7 = true,
    .ymm8 = true,
    .ymm9 = true,
    .ymm10 = true,
    .ymm11 = true,
    .ymm12 = true,
    .ymm13 = true,
    .ymm14 = true,
    .ymm15 = true,
};

/// `dst = (dst & ~mask) | (src & mask)`, `mask` 0 or all ones.
inline fn blend(dst: *field.Fe, src: field.Fe, mask: u64) void {
    for (&dst.limbs, src.limbs) |*d, v| d.* = (v & mask) | (d.* & ~mask);
}

/// What `ecdh` can fail with.
pub const EcdhError = IdentityElementError || NonCanonicalError || EncodingError || NotSquareError;

/// ECDH (SP 800-56A §5.7.1.2 / SEC 1 §3.3.1): the x-coordinate of
/// `secret · peer`, 48 bytes big-endian. `secret` must be in [1, n − 1]
/// (`error.NonCanonical` above, `error.IdentityElement` for 0); `peer_sec1`
/// is a compressed or uncompressed SEC1 point, validated (canonical, on the
/// curve, not the identity). std's shape (secret by value, result returned);
/// `ecdhInto` is the dead-stack-clean form.
pub fn ecdh(secret: [48]u8, peer_sec1: []const u8) EcdhError![48]u8 {
    var out: [48]u8 = undefined;
    try ecdhInto(&out, &secret, peer_sec1);
    return out;
}

/// `ecdh` with the secret by pointer and the shared secret into `out`
/// (zeroed on error). Burned (`burn.mul_burn`); constant time in `secret`.
pub fn ecdhInto(out: *[48]u8, secret: *const [48]u8, peer_sec1: []const u8) EcdhError!void {
    return burn.run(burn.mul_burn, EcdhError!void, ecdhBody, .{ out, secret, peer_sec1 });
}

fn ecdhBody(out: *[48]u8, secret: *const [48]u8, peer_sec1: []const u8) EcdhError!void {
    errdefer out.* = @splat(0);
    const peer = try P384.fromSec1(peer_sec1);
    try peer.rejectIdentity();
    // Range verdicts on the secret: revealed by the error, declassified.
    var ok: u8 = 0;
    const s = scalar_mod.Scalar.fromBytesCt(secret, .big, &ok);
    var zero: u8 = s.isZeroCt();
    ct.declassify(&ok);
    ct.declassify(&zero);
    if (ok == 0) return error.NonCanonical;
    if (zero != 0) return error.IdentityElement;
    var le = secret.*;
    defer std.crypto.secureZero(u8, &le);
    std.mem.reverse(u8, &le);
    const q = P384.mulCt(peer, &le);
    // Never the identity for s in [1, n − 1] and a point of prime order;
    // checked anyway, on a verdict the error would reveal.
    var id: u8 = q.isIdentityCt();
    ct.declassify(&id);
    if (id != 0) return error.IdentityElement;
    out.* = q.affineCoordinates().x.toBytes(.big);
}

/// A point in affine coordinates.
pub const AffineCoordinates = struct {
    x: P384.Fe,
    y: P384.Fe,

    /// The identity in affine form, (0, 0) — what `affineCoordinates`
    /// returns for it.
    pub const identityElement: AffineCoordinates = .{ .x = P384.Fe.zero, .y = P384.Fe.zero };

    pub fn neg(p: AffineCoordinates) AffineCoordinates {
        return .{ .x = p.x, .y = p.y.neg() };
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn nBytes() [48]u8 {
    var b: [48]u8 = undefined;
    std.mem.writeInt(u384, &b, scalar_mod.field_order, .big);
    return b;
}

test "group: G is on the curve and has order n" {
    _ = try P384.fromAffineCoordinates(P384.basePoint.affineCoordinates());
    try testing.expectError(error.IdentityElement, P384.basePoint.mul(nBytes(), .big));
    var nm1 = nBytes();
    nm1[47] -= 1; // n − 1: −G
    const q = try P384.basePoint.mul(nm1, .big);
    try testing.expect(q.equivalent(P384.basePoint.neg()));
    try testing.expectError(error.IdentityElement, P384.basePoint.mulPublic(nBytes(), .big));
}

test "group: complete addition (doubling via add, identity both sides)" {
    const g = P384.basePoint;
    try testing.expect(g.add(g).equivalent(g.dbl()));
    try testing.expect(g.add(P384.identityElement).equivalent(g));
    try testing.expect(P384.identityElement.add(g).equivalent(g));
    try testing.expect(g.sub(g).equivalent(P384.identityElement));
    try testing.expect(P384.identityElement.dbl().z.isZero());
    const g2 = g.dbl();
    try testing.expect(g2.add(g).equivalent(g.add(g2)));
    try testing.expect(g2.addMixed(g.affineCoordinates()).equivalent(g2.add(g)));
    try testing.expect(g2.addMixed(AffineCoordinates.identityElement).equivalent(g2));
}

test "group: constant-time, vartime and double-base multiplies agree" {
    var prng = std.Random.DefaultPrng.init(0x3845);
    const r = prng.random();
    for (0..6) |_| {
        var a: [48]u8 = undefined;
        var b: [48]u8 = undefined;
        r.bytes(&a);
        r.bytes(&b);
        const pa = try P384.basePoint.mul(a, .big);
        try testing.expect(pa.equivalent(try P384.basePoint.mulPublic(a, .big)));
        const pb = try pa.mul(b, .big);
        const ab = scalar_mod.mul(a, b, .big) catch continue; // ≥ n: probability 2^-260
        const pab = try P384.basePoint.mul(ab, .big);
        try testing.expect(pb.equivalent(pab));
        const dbp = try P384.mulDoubleBasePublic(P384.basePoint, a, pa, b, .big);
        try testing.expect(dbp.equivalent(pa.add(pb)));
        // Little-endian input is the same scalar.
        var al = a;
        std.mem.reverse(u8, &al);
        try testing.expect(pa.equivalent(try P384.basePoint.mul(al, .little)));
    }
}

test "group: SEC1 round trips and refusals" {
    const g = P384.basePoint;
    const u = g.toUncompressedSec1();
    const c = g.toCompressedSec1();
    try testing.expect((try P384.fromSec1(&u)).equivalent(g));
    try testing.expect((try P384.fromSec1(&c)).equivalent(g));
    const g3 = g.dbl().add(g);
    try testing.expect((try P384.fromSec1(&g3.toCompressedSec1())).equivalent(g3));
    // Off the curve.
    var bad = u;
    bad[96] ^= 1;
    try testing.expectError(error.InvalidEncoding, P384.fromSec1(&bad));
    // Wrong lengths / prefixes.
    try testing.expectError(error.InvalidEncoding, P384.fromSec1(u[0..96]));
    try testing.expectError(error.InvalidEncoding, P384.fromSec1(&.{}));
    bad = u;
    bad[0] = 5;
    try testing.expectError(error.InvalidEncoding, P384.fromSec1(&bad));
    // x = p: non-canonical.
    var nc: [49]u8 = undefined;
    nc[0] = 2;
    std.mem.writeInt(u384, nc[1..49], P384.Fe.field_order, .big);
    try testing.expectError(error.NonCanonical, P384.fromSec1(&nc));
    // x = p + 3 (would be 3 mod p): refused as non-canonical, not reduced.
    std.mem.writeInt(u384, nc[1..49], P384.Fe.field_order + 3, .big);
    try testing.expectError(error.NonCanonical, P384.fromSec1(&nc));
    // The identity encoding decodes to the identity (std's behaviour).
    try testing.expect((try P384.fromSec1(&.{0})).z.isZero());
}

test "comb: combMulBaseCt(s) == mulCt(G, s) on edge and random 48-byte scalars, and a corrupted table fails it" {
    const G = P384.basePoint;
    var cases: [8][48]u8 = undefined;
    cases[0] = @splat(0); // 0·G = O
    cases[1] = @splat(0);
    cases[1][0] = 1;
    cases[2] = nBytes(); // n (big-endian) → reversed below to little-endian
    std.mem.reverse(u8, &cases[2]);
    cases[3] = cases[2];
    cases[3][0] -%= 1; // n − 1 (n is odd: no borrow)
    cases[4] = @splat(0xff); // 2^384 − 1, beyond n: still s·G
    cases[5] = @splat(0);
    cases[5][47] = 0x80; // 2^383
    cases[6] = @splat(0x10); // every window's digit hits the carry path
    cases[7] = @splat(0x0f);
    for (cases) |s| try testing.expect(P384.combMulBaseCt(&base_table, &s).equivalent(P384.mulCt(G, &s)));

    var prng = std.Random.DefaultPrng.init(0x9384_c0b);
    const iters: usize = if (@import("builtin").mode == .debug) 24 else 400;
    for (0..iters) |_| {
        var s: [48]u8 = undefined;
        prng.random().bytes(&s);
        try testing.expect(P384.combMulBaseCt(&base_table, &s).equivalent(P384.mulCt(G, &s)));
    }

    // Teeth: one entry of one window off by G, and a scalar that selects it.
    var bad = base_table;
    bad[7][3] = P384.basePoint.add(.{ .x = bad[7][3].x, .y = bad[7][3].y }).affineCoordinates();
    var s: [48]u8 = @splat(0);
    // digit 4 (magnitude 4 → entry j = 3) in window 7: bits 35..39.
    s[4] = 4 << 3;
    try testing.expect(!P384.combMulBaseCt(&bad, &s).equivalent(P384.mulCt(G, &s)));
    try testing.expect(P384.combMulBaseCt(&base_table, &s).equivalent(P384.mulCt(G, &s)));
}

test "comb: base_table entries are (j+1)·2^(5i)·G (spot checks against mulPublic)" {
    const G = P384.basePoint;
    for ([_][2]usize{ .{ 0, 0 }, .{ 0, 15 }, .{ 1, 0 }, .{ 50, 9 }, .{ 76, 7 } }) |ij| {
        var s: [48]u8 = @splat(0);
        // (j+1)·2^(5i), little-endian bytes.
        const bit = 5 * ij[0];
        const v: u16 = @as(u16, @intCast(ij[1] + 1)) << @intCast(bit % 8);
        s[bit / 8] = @truncate(v);
        if (bit / 8 + 1 < 48) s[bit / 8 + 1] = @truncate(v >> 8);
        const want = (try G.mulPublic(s, .little)).affineCoordinates();
        const got = base_table[ij[0]][ij[1]];
        try testing.expect(want.x.equivalent(got.x) and want.y.equivalent(got.y));
    }
    // Entries past 2^383 do not fit a 48-byte scalar: 16·2^380 = 2·(8·2^380)
    // and 2^385 = 32·2^380, from the entries already checked.
    const t76_7: P384 = .{ .x = base_table[76][7].x, .y = base_table[76][7].y };
    const t76_0: P384 = .{ .x = base_table[76][0].x, .y = base_table[76][0].y };
    try expectSamePoint(t76_7.dbl(), .{ .x = base_table[76][15].x, .y = base_table[76][15].y });
    try expectSamePoint(t76_0.dbl().dbl().dbl().dbl().dbl(), .{ .x = base_table[77][0].x, .y = base_table[77][0].y });
}

/// Test reference: the previous ladder — RCB complete formulas, unsigned
/// 4-bit windows, no reduction, no table conversion — for any 48-byte
/// little-endian scalar. Slow and simple; nothing here shares code with the
/// Jacobian paths it checks.
fn mulRcbReference(p: P384, s: [48]u8) P384 {
    const pc = P384.precompute(p, 15);
    var q = P384.identityElement;
    var pos: usize = 96;
    while (pos > 0) {
        pos -= 1;
        q = q.dbl().dbl().dbl().dbl();
        const nib = (s[pos >> 1] >> @as(u3, @intCast((pos & 1) * 4))) & 0xf;
        q = q.add(pc[nib]);
    }
    return q;
}

/// Same point: both the identity, or the same uncompressed SEC1 bytes
/// (`equivalent` would call a (0 : 0 : 0) garbage point equal to anything).
fn expectSamePoint(want: P384, got: P384) !void {
    const wid = want.z.isZero();
    try testing.expectEqual(wid, got.z.isZero());
    if (wid) return;
    try testing.expectEqualSlices(u8, &want.toUncompressedSec1(), &got.toUncompressedSec1());
}

/// Edge scalars (little-endian): 0, 1, 2, 15, 16, 17, n − 1, n, n + 1,
/// n + 2^32, 2^384 − 1, 2^383, nibble patterns, a lone top nibble.
fn edgeScalars() [14][48]u8 {
    var c: [14][48]u8 = @splat(@splat(0));
    c[1][0] = 1;
    c[2][0] = 2;
    c[3][0] = 15;
    c[4][0] = 16;
    c[5][0] = 17;
    var n = nBytes();
    std.mem.reverse(u8, &n);
    c[6] = n;
    c[6][0] -%= 1; // n is odd: no borrow
    c[7] = n;
    c[8] = n;
    c[8][0] +%= 1;
    std.mem.writeInt(u384, &c[9], std.mem.readInt(u384, &n, .little) + (1 << 32), .little);
    c[10] = @splat(0xff);
    c[11][47] = 0x80;
    c[12] = @splat(0x10);
    c[13] = @splat(0x0f);
    return c;
}

test "jacobian: mulCt == RCB reference on edge and random scalars, G and another point" {
    var prng = std.Random.DefaultPrng.init(0x384_7ac0);
    const r = prng.random();
    var t: [48]u8 = undefined;
    r.bytes(&t);

    const pts = [_]P384{ P384.basePoint, mulRcbReference(P384.basePoint, t) };
    for (pts) |p| {
        for (edgeScalars()) |s| try expectSamePoint(mulRcbReference(p, s), P384.mulCt(p, &s));
        const iters: usize = if (@import("builtin").mode == .debug) 8 else 100;
        for (0..iters) |_| {
            var s: [48]u8 = undefined;
            r.bytes(&s);
            // Mix full-width scalars with ones that have leading zero windows.
            if (r.boolean()) @memset(s[r.uintLessThan(usize, 48)..], 0);
            try expectSamePoint(mulRcbReference(p, s), P384.mulCt(p, &s));
        }
    }
}

test "jacobian: mulPublic and mulDoubleBasePublic == RCB reference, incl. doubling and cancelling sums" {
    var prng = std.Random.DefaultPrng.init(0x384_7ac1);
    const r = prng.random();
    const G = P384.basePoint;
    const G2 = G.dbl(); // a non-G first point: the wNAF path for p1 too
    for (edgeScalars()) |s| {
        const want = mulRcbReference(G2, s);
        if (want.z.isZero()) {
            try testing.expectError(error.IdentityElement, G2.mulPublic(s, .little));
        } else try expectSamePoint(want, try G2.mulPublic(s, .little));
    }
    const iters: usize = if (@import("builtin").mode == .debug) 6 else 60;
    for (0..iters) |_| {
        var a: [48]u8 = undefined;
        var b: [48]u8 = undefined;
        r.bytes(&a);
        r.bytes(&b);
        if (r.boolean()) @memset(a[r.uintLessThan(usize, 48)..], 0);
        const q = mulRcbReference(G, b);
        for ([_]P384{ G, G2 }) |p1| {
            const want = mulRcbReference(p1, a).add(mulRcbReference(q, b));
            try expectSamePoint(want, try P384.mulDoubleBasePublic(p1, a, q, b, .little));
        }
    }
    // a·G + a·G: the final sum doubles. a·G + (n − a)·G: it cancels.
    var a: [48]u8 = @splat(0);
    a[0] = 0x2b;
    a[40] = 0x77;
    try expectSamePoint(mulRcbReference(G, a).dbl(), try P384.mulDoubleBasePublic(G, a, G, a, .little));
    var n = nBytes();
    std.mem.reverse(u8, &n);
    var na: [48]u8 = undefined;
    std.mem.writeInt(u384, &na, std.mem.readInt(u384, &n, .little) - std.mem.readInt(u384, &a, .little), .little);
    try testing.expectError(error.IdentityElement, P384.mulDoubleBasePublic(G, a, G, na, .little));
    try testing.expectError(error.IdentityElement, P384.mulDoubleBasePublic(G2, a, G2, na, .little));
    // addAffineVt's exceptional branches, pinned directly: q = p doubles,
    // q = −p cancels.
    const g_aff = G.affineCoordinates();
    const gj: Jac = .{ .x = g_aff.x, .y = g_aff.y, .z = P384.Fe.one };
    try expectSamePoint(G.dbl(), gj.addAffineVt(g_aff).toProjectiveVt());
    try testing.expect(gj.addAffineVt(g_aff.neg()).isIdentityVt());
}

test "jacobian: wnaf5 digits rebuild the scalar and keep the NAF shape" {
    var prng = std.Random.DefaultPrng.init(0x384_7ac2);
    var cases: [40][48]u8 = undefined;
    for (edgeScalars(), 0..) |s, i| cases[i] = s;
    for (cases[14..]) |*s| prng.random().bytes(s);
    for (cases) |s| {
        const e = P384.wnaf5(s);
        var acc: i800 = 0;
        var last: ?usize = null;
        var pos: usize = e.len;
        while (pos > 0) {
            pos -= 1;
            acc *= 2;
            acc += e[pos];
            const d = e[pos];
            if (d != 0) {
                try testing.expect(@mod(d, 2) == 1 and d >= -15 and d <= 15);
                if (last) |l| try testing.expect(l - pos >= 5);
                last = pos;
            }
        }
        try testing.expectEqual(@as(i800, std.mem.readInt(u384, &s, .little)), acc);
    }
}

test "group: xReducesTo takes both candidates x = r and x = r + n, and nothing else" {
    var prng = std.Random.DefaultPrng.init(0x384a);
    const rnd = prng.random();
    const Fe_ = field.Fe;
    for (0..50) |_| {
        var zb: [48]u8 = undefined;
        rnd.bytes(&zb);
        zb[0] &= 0x7f;
        const z = Fe_.fromBytes(zb, .big) catch continue;
        if (z.isZero()) continue;
        const zz = z.sq();
        // r small enough that r + n < p: both candidates are field elements.
        var rb: [48]u8 = @splat(0);
        rnd.bytes(rb[40..]);
        rb[47] |= 1;
        const rn = std.mem.readInt(u384, &rb, .big);
        const n_int: u384 = scalar_mod.field_order;
        try testing.expect(rn + n_int < Fe_.field_order);
        var xb: [48]u8 = undefined;
        // x = r
        std.mem.writeInt(u384, &xb, rn, .big);
        const q_r: Jac = .{ .x = (try Fe_.fromBytes(xb, .big)).mul(zz), .y = Fe_.one, .z = z };
        try testing.expect(q_r.xReducesTo(&rb));
        // x = r + n
        std.mem.writeInt(u384, &xb, rn + n_int, .big);
        const q_rn: Jac = .{ .x = (try Fe_.fromBytes(xb, .big)).mul(zz), .y = Fe_.one, .z = z };
        try testing.expect(q_rn.xReducesTo(&rb));
        // x = r + 1, x = r + 2n (a field element only when < p: here it is not)
        std.mem.writeInt(u384, &xb, rn + 1, .big);
        const q_1: Jac = .{ .x = (try Fe_.fromBytes(xb, .big)).mul(zz), .y = Fe_.one, .z = z };
        try testing.expect(!q_1.xReducesTo(&rb));
        // r large (r + n >= p): only x = r matches.
        var big: [48]u8 = undefined;
        std.mem.writeInt(u384, &big, n_int - 1, .big);
        std.mem.writeInt(u384, &xb, n_int - 1, .big);
        const q_big: Jac = .{ .x = (try Fe_.fromBytes(xb, .big)).mul(zz), .y = Fe_.one, .z = z };
        try testing.expect(q_big.xReducesTo(&big));
        std.mem.writeInt(u384, &xb, n_int - 2, .big);
        const q_big2: Jac = .{ .x = (try Fe_.fromBytes(xb, .big)).mul(zz), .y = Fe_.one, .z = z };
        try testing.expect(!q_big2.xReducesTo(&big));
    }
}

test "s2n: every backend's constant-time s·P == RCB reference, on edge scalars, scalars around n, Z ≠ 1" {
    defer test_hooks.forced = null;
    var prng = std.Random.DefaultPrng.init(0x384_52e2);
    const r = prng.random();
    var t: [48]u8 = undefined;
    r.bytes(&t);
    const q = mulRcbReference(P384.basePoint, t); // Z ≠ 1
    const q_aff = q.affineCoordinates();
    const n: u384 = scalar_mod.field_order;
    for (std.enums.values(Backend)) |b| {
        if (!b.available()) continue;
        test_hooks.forced = b;
        for ([_]P384{ q, .{ .x = q_aff.x, .y = q_aff.y, .z = field.Fe.one }, P384.basePoint }) |p| {
            for (edgeScalars()) |s| try expectSamePoint(mulRcbReference(p, s), P384.mulCt(p, &s));
            for (0..40) |k| {
                var s: [48]u8 = undefined;
                std.mem.writeInt(u384, &s, n - 36 + k, .little);
                try expectSamePoint(mulRcbReference(p, s), P384.mulCt(p, &s));
            }
            const iters: usize = if (builtin.mode == .debug) 6 else 150;
            for (0..iters) |_| {
                var s: [48]u8 = undefined;
                r.bytes(&s);
                if (r.boolean()) @memset(s[r.uintLessThan(usize, 48)..], 0);
                try expectSamePoint(mulRcbReference(p, s), P384.mulCt(p, &s));
            }
        }
    }
}

test "s2n: every backend's s·G == RCB reference, on edge scalars, scalars around n and random ones" {
    defer test_hooks.forced = null;
    var prng = std.Random.DefaultPrng.init(0x384_52e0);
    const r = prng.random();
    const G = P384.basePoint;
    for (std.enums.values(Backend)) |b| {
        if (!b.available()) continue;
        test_hooks.forced = b;
        for (edgeScalars()) |s| try expectSamePoint(mulRcbReference(G, s), P384.mulBaseCtUnburned(&s));
        // The comb folds at (n − 1)/2 and corrects even scalars by −G.
        const n: u384 = scalar_mod.field_order;
        for ([_]u384{ n, (n - 1) / 2, 0, std.math.maxInt(u384) }) |mid| for (0..9) |k| {
            var s: [48]u8 = undefined;
            std.mem.writeInt(u384, &s, mid -% 4 +% k, .little);
            try expectSamePoint(mulRcbReference(G, s), P384.mulBaseCtUnburned(&s));
        };
        const iters: usize = if (builtin.mode == .debug) 16 else 400;
        for (0..iters) |_| {
            var s: [48]u8 = undefined;
            r.bytes(&s);
            if (r.boolean()) @memset(s[r.uintLessThan(usize, 48)..], 0);
            try expectSamePoint(mulRcbReference(G, s), P384.mulBaseCtUnburned(&s));
        }
    }
}

test "s2n: every backend's s·P + t·G and s·P == RCB reference, Z ≠ 1, small, equal and opposite points" {
    defer test_hooks.forced = null;
    var prng = std.Random.DefaultPrng.init(0x384_52e1);
    const r = prng.random();
    const G = P384.basePoint;
    var t: [48]u8 = undefined;
    r.bytes(&t);
    const q = mulRcbReference(G, t).affineCoordinates();
    const q1: P384 = .{ .x = q.x, .y = q.y, .z = field.Fe.one };
    const l3 = field.Fe.fromInt(3) catch unreachable;
    const q3: P384 = .{ .x = q.x.mul(l3), .y = q.y.mul(l3), .z = l3 };
    const points = [_]P384{ q1, q3, G, G.neg(), G.dbl(), G.dbl().add(G).neg() };
    for (std.enums.values(Backend)) |b| {
        if (!b.available()) continue;
        test_hooks.forced = b;
        const edge = edgeScalars();
        for (points, 0..) |p, i| {
            for (edge, 0..) |s, j| {
                try expectSumVt(p, s, G, edge[(i + 3 * j) % edge.len]);
                try expectSumVt(p, s, G, s);
            }
            const iters: usize = if (builtin.mode == .debug) 3 else 60;
            for (0..iters) |_| {
                var a: [48]u8 = undefined;
                var c: [48]u8 = undefined;
                r.bytes(&a);
                r.bytes(&c);
                if (r.boolean()) @memset(a[r.uintLessThan(usize, 48)..], 0);
                if (r.boolean()) @memset(c[r.uintLessThan(usize, 48)..], 0);
                try expectSumVt(p, a, G, c);
                try expectSumVt(p, a, q3, c);
            }
        }
    }
}

test "s2n: every backend gives the identity one representation and refuses it as a public input" {
    defer test_hooks.forced = null;
    const G = P384.basePoint;
    var n = nBytes();
    std.mem.reverse(u8, &n);
    var one: [48]u8 = @splat(0);
    one[0] = 1;
    for (std.enums.values(Backend)) |b| {
        if (!b.available()) continue;
        test_hooks.forced = b;
        for ([_][48]u8{ @splat(0), n }) |s| {
            // (0 : y : 0), y ≠ 0, which the complete formulas take; not merely z = 0.
            for ([_]P384{ P384.mulBaseCtUnburned(&s), P384.mulCt(G, &s) }) |got| {
                try testing.expect(got.x.isZero() and !got.y.isZero() and got.z.isZero());
                // The wrapped routines' identity is rewritten to (0 : 1 : 0).
                if (b != .zig) try testing.expect(got.y.equivalent(field.Fe.one));
            }
        }
        try testing.expectError(error.IdentityElement, P384.identityElement.mulPublic(one, .little));
    }
}

/// `mulPublic(p, s)` and `mulDoubleBasePublic(g, t, p, s)` against the reference.
fn expectSumVt(p: P384, s: [48]u8, g: P384, t: [48]u8) !void {
    const sp = mulRcbReference(p, s);
    if (sp.z.isZero()) {
        try testing.expectError(error.IdentityElement, p.mulPublic(s, .little));
    } else try expectSamePoint(sp, try p.mulPublic(s, .little));
    const want = sp.add(mulRcbReference(g, t));
    if (want.z.isZero()) {
        try testing.expectError(error.IdentityElement, P384.mulDoubleBasePublic(g, t, p, s, .little));
    } else try expectSamePoint(want, try P384.mulDoubleBasePublic(g, t, p, s, .little));
}

test "s2n: the wrapped blocks keep every register they do not name, the red zone and rsp, and return canonical words" {
    // The wrapper contract `s2nMulBase`/`s2nMulDouble` rely on
    // (`tools/port_s2n_p384.py`): LLVM may keep values in callee-saved
    // registers, in the input registers and below rsp across the block. A
    // result check cannot see a broken wrapper; this one runs the body inside
    // an asm block that plants canaries first and checks them after.
    if (comptime !s2n_baseline) return error.SkipZigTest;
    const g = P384.basePoint;
    const pt = g.x.toPlain() ++ g.y.toPlain() ++ field.Fe.one.toPlain();
    const sc: [6]u64 = .{ 0x1234_5678_9abc_def1, 0x0fed_cba9_8765_4321, 7, 0, 0, 1 << 63 };
    const sg: [6]u64 = .{ 5, 0, 0, 0, 0, 0 };
    var s48: [48]u8 = undefined;
    var t48: [48]u8 = undefined;
    for (0..6) |k| {
        std.mem.writeInt(u64, s48[8 * k ..][0..8], sc[k], .little);
        std.mem.writeInt(u64, t48[8 * k ..][0..8], sg[k], .little);
    }
    inline for (.{ Backend.s2n_alt, Backend.s2n }) |b| {
        if (comptime !b.available()) continue;
        inline for (.{ .mulbase, .mul, .muldouble_vartime }) |op| {
            if (comptime op == .mul and b != .s2n) continue;
            const double = op == .muldouble_vartime;
            const code = @field(s2n, @tagName(op) ++ if (b == .s2n) "" else "_alt");
            const tab: [*]const u64 = if (double) &s2n.muldouble_table else &s2n.mulbase_table;
            var out: [18]u64 = undefined;
            const bad = asm volatile (".intel_syntax noprefix\n" ++
                    \\lea rsp, [rsp-512]
                    \\mov [rsp], rbp
                    \\mov [rsp+8], rdi
                    \\mov [rsp+16], rsi
                    \\mov [rsp+24], rdx
                    \\mov [rsp+32], rcx
                    \\mov [rsp+40], r8
                    \\mov rbx, rsp
                    \\mov r12, 0x5a5ac3c35a5ac3c3
                    \\lea r13, [r12+1]
                    \\lea r14, [r12+2]
                    \\lea r15, [r12+3]
                    \\mov [rsp-8], r12
                    \\mov [rsp-128], r12
                    \\
                ++ "\n.att_syntax prefix\n" ++ code ++ "\n.intel_syntax noprefix\n" ++
                    \\xor eax, eax
                    \\mov r9, rsp
                    \\xor r9, rbx
                    \\or rax, r9
                    \\xor rbp, [rsp]
                    \\or rax, rbp
                    \\mov rbp, [rsp]
                    \\xor rdi, [rsp+8]
                    \\or rax, rdi
                    \\xor rsi, [rsp+16]
                    \\or rax, rsi
                    \\xor rdx, [rsp+24]
                    \\or rax, rdx
                    \\xor rcx, [rsp+32]
                    \\or rax, rcx
                    \\xor r8, [rsp+40]
                    \\or rax, r8
                    \\mov r9, 0x5a5ac3c35a5ac3c3
                    \\xor r12, r9
                    \\or rax, r12
                    \\sub r13, 1
                    \\xor r13, r9
                    \\or rax, r13
                    \\sub r14, 2
                    \\xor r14, r9
                    \\or rax, r14
                    \\sub r15, 3
                    \\xor r15, r9
                    \\or rax, r15
                    \\mov r10, [rsp-8]
                    \\xor r10, r9
                    \\or rax, r10
                    \\mov r10, [rsp-128]
                    \\xor r10, r9
                    \\or rax, r10
                    \\mov rdi, [rsp+8]
                    \\mov rsi, [rsp+16]
                    \\mov rdx, [rsp+24]
                    \\mov rcx, [rsp+32]
                    \\mov r8, [rsp+40]
                    \\lea rsp, [rsp+512]
                    \\
                ++ "\n.att_syntax prefix\n"
                : [bad] "={rax}" (-> u64),
                : [res] "{rdi}" (&out),
                  [sc] "{rsi}" (&sc),
                  [pt] "{rdx}" (&pt),
                  [sg] "{rcx}" (&sg),
                  [tab] "{r8}" (tab),
                : blk: {
                  var c = s2n_clobbers;
                  c.rax = false;
                  c.rbx = true;
                  c.r12 = true;
                  c.r13 = true;
                  c.r14 = true;
                  c.r15 = true;
                  break :blk c;
                });
            try testing.expectEqual(@as(u64, 0), bad);
            const q = Jac.fromPlain(&out);
            // Canonical: the round trip through the Montgomery domain keeps the words.
            try testing.expectEqualSlices(u64, &out, &(q.x.toPlain() ++ q.y.toPlain() ++ q.z.toPlain()));
            const want = mulRcbReference(g, s48);
            try expectSamePoint(if (double) want.add(mulRcbReference(g, t48)) else want, q.toProjective());
        }
    }
}
