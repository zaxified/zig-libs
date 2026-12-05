// SPDX-License-Identifier: MIT
//! The C library functions of the ported TA-Lib sources that Zig has no builtin
//! for (`atan`, `asin`, `acos`, `sinh`, `cosh`, `tanh`), written so that their
//! rounding matches what a good C library answers, to the last bit in all but the
//! rarest cases, on every platform and without linking one.
//!
//! The three inverse trigonometric functions are evaluated in double-double
//! arithmetic (about 106 bits: argument reduction by the half-angle identity
//! `atan x = 2 atan(x / (1 + sqrt(1 + x^2)))`, a Taylor series, results rounded
//! once), so they are correctly rounded except where the exact value lies within
//! ~1e-30 of a rounding boundary. A C library whose own error bound is below
//! one ULP (the usual 0.5x) then differs from them only where *it* misrounds.
//! The hyperbolic functions follow the classical fdlibm formulas (`expm1` below
//! 22, `exp` above), the ones C libraries derive theirs from.
//!
//! Why not `std.math`: its `atan` / `asin` / `acos` are fdlibm polynomials
//! (error up to 1 ULP, 0.3% of the results differ from the correctly rounded
//! one), and its `sinh` / `cosh` / `tanh` use a different `exp` scaling above
//! 22: both showed up against TA-Lib's oracle as last-bit differences that a
//! recursive indicator (the Hilbert-transform family) then carries along.

const std = @import("std");

// ── double-double ───────────────────────────────────────────────────────────

const DD = struct { hi: f64, lo: f64 };

fn quickTwoSum(a: f64, b: f64) DD {
    const s = a + b;
    return .{ .hi = s, .lo = b - (s - a) };
}
fn twoSum(a: f64, b: f64) DD {
    const s = a + b;
    const bb = s - a;
    return .{ .hi = s, .lo = (a - (s - bb)) + (b - bb) };
}
fn twoProd(a: f64, b: f64) DD {
    const p = a * b;
    return .{ .hi = p, .lo = @mulAdd(f64, a, b, -p) };
}
fn add(a: DD, b: DD) DD {
    const s = twoSum(a.hi, b.hi);
    const t = twoSum(a.lo, b.lo);
    var r = quickTwoSum(s.hi, s.lo + t.hi);
    r = quickTwoSum(r.hi, r.lo + t.lo);
    return r;
}
fn neg(a: DD) DD {
    return .{ .hi = -a.hi, .lo = -a.lo };
}
fn sub(a: DD, b: DD) DD {
    return add(a, neg(b));
}
fn mul(a: DD, b: DD) DD {
    var p = twoProd(a.hi, b.hi);
    p.lo += a.hi * b.lo + a.lo * b.hi;
    return quickTwoSum(p.hi, p.lo);
}
fn mulD(a: DD, b: f64) DD {
    var p = twoProd(a.hi, b);
    p.lo += a.lo * b;
    return quickTwoSum(p.hi, p.lo);
}
fn div(a: DD, b: DD) DD {
    const q1 = a.hi / b.hi;
    var r = sub(a, mulD(b, q1));
    const q2 = r.hi / b.hi;
    r = sub(r, mulD(b, q2));
    const q3 = r.hi / b.hi;
    return add(quickTwoSum(q1, q2), .{ .hi = q3, .lo = 0.0 });
}
/// Square root of a positive double-double.
fn sqrtDD(a: DD) DD {
    if (a.hi <= 0.0) return .{ .hi = 0.0, .lo = 0.0 };
    const s0 = @sqrt(a.hi);
    const r = sub(a, twoProd(s0, s0));
    return quickTwoSum(s0, r.hi / (2.0 * s0));
}

const one: DD = .{ .hi = 1.0, .lo = 0.0 };
/// pi / 2 to 106 bits.
const half_pi: DD = .{ .hi = 1.5707963267948966, .lo = 6.123233995736766e-17 };

/// 1/(2k+1) as a double-double, for the Taylor series.
fn recip(comptime d: comptime_int) DD {
    const q: f128 = 1.0 / @as(f128, d);
    const hi: f64 = @floatCast(q);
    const lo: f64 = @floatCast(q - @as(f128, hi));
    return .{ .hi = hi, .lo = lo };
}
const n_terms = 18;
const inv_odd = blk: {
    var t: [n_terms]DD = undefined;
    for (&t, 0..) |*e, k| e.* = recip(2 * k + 1);
    break :blk t;
};

/// atan of a double-double in [0, 1].
fn atanUnit(x: DD) DD {
    var t = x;
    // three half-angle reductions: t <= tan(pi/32) = 0.0985
    for (0..3) |_| {
        const s = sqrtDD(add(one, mul(t, t)));
        t = div(t, add(one, s));
    }
    const t2 = mul(t, t);
    var p = inv_odd[n_terms - 1];
    var k: usize = n_terms - 1;
    while (k > 0) {
        k -= 1;
        p = sub(inv_odd[k], mul(t2, p));
    }
    const r = mul(t, p);
    return .{ .hi = r.hi * 8.0, .lo = r.lo * 8.0 };
}

/// atan of a double-double >= 0 (any size).
fn atanPos(x: DD) DD {
    if (x.hi <= 1.0) return atanUnit(x);
    return sub(half_pi, atanUnit(div(one, x)));
}

fn finish(r: DD, x: f64) f64 {
    return std.math.copysign(r.hi + r.lo, x);
}

/// atan(x), correctly rounded except for a ~1e-30 sliver around the rounding boundaries.
///
/// Ziv's strategy: `atanFast` answers `atan |x|` as an unevaluated sum `h + l`
/// whose relative error is below 2^-64.9 (bound used: 2^-64); when every
/// value within that bound of `h + l` rounds to the same double, that double is
/// the correctly rounded atan and is returned. Otherwise (about 1 call in 1400) the
/// double-double evaluation `atanPos` decides, so the answer is the same double
/// the double-double path alone gives, wherever that one is correctly rounded.
/// Inline: the fast path is short, and a call would make the caller spill every
/// live floating-point register (the Hilbert recursion keeps its state in them).
pub inline fn atan(x: f64) f64 {
    const ax = @abs(x);
    // One test sends NaN, zero, |x| < 2^-27 (atan x rounds to x) and |x| > 2^54
    // (atan x rounds to pi/2) to the rare cases.
    if (!(ax >= 7.450580596923828e-9 and ax <= 0x1p54)) return atanRare(x);
    const f = atanFast(ax);
    if (fastRounds(f)) |r| return std.math.copysign(r, x);
    return atanSlow(x);
}

fn atanSlow(x: f64) f64 {
    @branchHint(.unlikely);
    return finish(atanPos(.{ .hi = @abs(x), .lo = 0.0 }), x);
}

fn atanRare(x: f64) f64 {
    @branchHint(.unlikely);
    const ax = @abs(x);
    if (std.math.isNan(x) or ax < 7.450580596923828e-9) return x;
    // |x| > 2^54: pi/2 - atan(1/|x|) lies within pi/2's low part (2^-53.9) minus
    // at most 2^-54 of pi/2's double, i.e. inside its half ULP (2^-53).
    return std.math.copysign(half_pi.hi, x);
}

// ── atan fast path ──────────────────────────────────────────────────────────
//
// For 0 <= y <= 1 pick the node c = i/128 (i = round(128 y)) and evaluate the
// Taylor polynomial of atan around c in h = y - c, |h| <= 1/256:
//     atan y = a0 + a1 h + h^2 (a2 + a3 h + ... + a8 h^6) + R,
// with a0 = atan c and a1 = 1/(1+c^2) as double-doubles and a2..a8 as doubles
// from a 129-entry table; a_k = (-1)^(k-1) Im((c+i)^k / (1+c^2)^k) / k, so
// |a_k| <= 1/k. No division: h is exact (Sterbenz, c/2 <= y <= 2c for i >= 1;
// h = y at i = 0, where the table holds atan's own series), and a1h * h is split
// exactly by an fma. Error, relative to atan y (worst at node 1, c = 1/128,
// y >= 1/256, atan y >= 0.0039):
//   - R <= |h|^9 / 9: (1/256)^9 / 9 / 0.0039 < 2^-67.1;
//   - the h^2 part, evaluated in double (Estrin: three fma levels, the product
//     by h^2, and the coefficients' own rounding: at most 5 roundings of 2^-53
//     each, relative to sum |a_k h^k| <= (1/128 + 1/768) 2^-16): < 2^-65.4;
//   - the final additions into `l` (|l| <= 2^-14.8 of the value): < 2^-67.8;
//   - the tables' double-double parts (~2^-104) and a1l * h: negligible.
// Total below 2^-64.9; the bound `fast_err` used for rounding is 2^-64 (the test
// "atan fast path" checks the measured distance to the double-double value
// against 2^-65 over a large sample; 2^-66.0 was the worst of 2e7 arguments).
// For y > 1, atan y = pi/2 - atan(1/y) with 1/y = yh + yl (yl from an fma), the
// table's second base pi/2 - atan c, and yl entering through atan's derivative
// a1 + 2 a2 h (the next term, 3 a3 h^2 yl, is below 2^-69 of pi/4); every error
// above is then relative to atan(1/y) <= pi/4 <= atan y, so the bound holds.

const fast_err: f64 = 0x1p-64;

/// One node of the fast path: atan c and pi/2 - atan c as double-doubles, the
/// derivative 1/(1+c^2) as a double-double, the Taylor coefficients a2..a8.
const Node = extern struct {
    a0h: f64,
    a0l: f64,
    bh: f64,
    bl: f64,
    a1h: f64,
    a1l: f64,
    c: [7]f64,
    _pad: [3]f64 = .{ 0.0, 0.0, 0.0 },
};

const n_nodes = 128;

fn splitF128(q: f128) DD {
    const hi: f64 = @floatCast(q);
    const lo: f64 = @floatCast(q - @as(f128, hi));
    return .{ .hi = hi, .lo = lo };
}

const atan_nodes: [n_nodes + 1]Node align(64) = blk: {
    @setEvalBranchQuota(40_000_000);
    var t: [n_nodes + 1]Node = undefined;
    for (0..n_nodes + 1) |i| {
        const c: f128 = @as(f128, @floatFromInt(i)) / n_nodes;
        const a0: DD = if (i == 0) .{ .hi = 0.0, .lo = 0.0 } else atanUnit(.{ .hi = @floatCast(c), .lo = 0.0 });
        const b = sub(half_pi, a0);
        const den: f128 = 1.0 + c * c;
        const a1 = splitF128(1.0 / den);
        // w = (c + i) / (1 + c^2); a_k = (-1)^(k-1) Im(w^k) / k
        const wr: f128 = c / den;
        const wi: f128 = 1.0 / den;
        var pr: f128 = wr;
        var pim: f128 = wi;
        var cs: [7]f64 = undefined;
        for (2..9) |k| {
            const nr = pr * wr - pim * wi;
            const ni = pr * wi + pim * wr;
            pr = nr;
            pim = ni;
            const sgn: f128 = if (k % 2 == 0) -1.0 else 1.0;
            cs[k - 2] = @floatCast(sgn * pim / @as(f128, @floatFromInt(k)));
        }
        t[i] = .{ .a0h = a0.hi, .a0l = a0.lo, .bh = b.hi, .bl = b.lo, .a1h = a1.hi, .a1l = a1.lo, .c = cs };
    }
    break :blk t;
};

const Fast = struct { h: f64, l: f64 };

/// atan of y = yh + yl in [0, 1] (|yl| <= ulp(yh)/2; 0 unless `inverted`), or with
/// `inverted` pi/2 - that, as an unevaluated sum.
inline fn atanFastUnit(comptime inverted: bool, yh: f64, yl: f64) Fast {
    const magic: f64 = 0x1.8p52;
    // round(128 yh) in the low bits of k, ties to even (either neighbour keeps |h| <= 1/256)
    const k = @mulAdd(f64, yh, n_nodes, magic);
    const i: usize = @intCast(@as(u64, @bitCast(k)) & 0xff);
    const h = @mulAdd(f64, k - magic, -1.0 / @as(f64, n_nodes), yh); // exact
    const e = &atan_nodes[i];
    const p = e.a1h * h;
    const pe = @mulAdd(f64, e.a1h, h, -p);
    // h^2 (a2 + a3 h + ... + a8 h^6), Estrin
    const h2 = h * h;
    const h4 = h2 * h2;
    const l0 = @mulAdd(f64, e.c[1], h, e.c[0]);
    const l1 = @mulAdd(f64, e.c[3], h, e.c[2]);
    const l2 = @mulAdd(f64, e.c[5], h, e.c[4]);
    const m0 = @mulAdd(f64, l1, h2, l0);
    const m1 = @mulAdd(f64, e.c[6], h2, l2);
    const tail = h2 * @mulAdd(f64, m1, h4, m0);
    var small = pe + e.a1l * h;
    if (inverted) small += yl * @mulAdd(f64, e.c[0] * 2.0, h, e.a1h);
    if (inverted) {
        const s = quickTwoSum(e.bh, -p); // |bh| >= pi/4 > |p|
        return .{ .h = s.hi, .l = ((e.bl + s.lo) - small) - tail };
    } else {
        const s = quickTwoSum(e.a0h, p); // |a0h| >= |p| (atan c >= 0.78 c >= 1.5 |h| for i >= 1; a0 = 0 at i = 0)
        return .{ .h = s.hi, .l = ((e.a0l + s.lo) + small) + tail };
    }
}

/// atan of a finite ax in [2^-27, 2^54] as an unevaluated sum within 2^-64.9 (relative).
inline fn atanFast(ax: f64) Fast {
    if (ax <= 1.0) return atanFastUnit(false, ax, 0.0);
    const yh = 1.0 / ax;
    const yl = @mulAdd(f64, -yh, ax, 1.0) * yh;
    return atanFastUnit(true, yh, yl);
}

/// The correctly rounded double of `f`, or null when the error bound straddles a
/// rounding boundary. Rounding is monotone, so when both ends of
/// [h + l - e, h + l + e] round to the same double, so does every value inside;
/// the two inner sums' own rounding (|l| <= 2^-13 |h|, so 2^-66 |h|) is far below
/// the margin e - 2^-64.9 |h|.
inline fn fastRounds(f: Fast) ?f64 {
    const e = @abs(f.h) * fast_err;
    const up = f.h + (f.l + e);
    const dn = f.h + (f.l - e);
    if (up == dn) return up;
    return null;
}

fn asinDD(ax: f64) DD {
    if (ax == 1.0) return half_pi;
    const u = sub(one, twoProd(ax, ax));
    return atanPos(div(.{ .hi = ax, .lo = 0.0 }, sqrtDD(u)));
}

/// asin(x), NaN outside [-1, 1].
pub fn asin(x: f64) f64 {
    if (std.math.isNan(x) or x == 0.0) return x;
    const ax = @abs(x);
    if (ax > 1.0) return std.math.nan(f64);
    if (ax < 7.450580596923828e-9) return x;
    return finish(asinDD(ax), x);
}

/// acos(x), NaN outside [-1, 1].
pub fn acos(x: f64) f64 {
    if (std.math.isNan(x)) return x;
    const ax = @abs(x);
    if (ax > 1.0) return std.math.nan(f64);
    const a: DD = if (ax < 7.450580596923828e-9) .{ .hi = ax, .lo = 0.0 } else asinDD(ax);
    const r = if (x >= 0.0) sub(half_pi, a) else add(half_pi, a);
    return r.hi + r.lo;
}

// ── exp in double-double, for the large-argument hyperbolics ────────────────

const ln2_dd: DD = .{ .hi = 0.6931471805599453, .lo = 2.3190468138462996e-17 };

/// exp(x) = p * 2^k for 22 <= x <= 710.48: `p` in [0.7, 1.42] as a double-double.
fn expParts(x: f64) struct { p: DD, k: i32 } {
    const kf = @round(x * 1.4426950408889634);
    const r0 = sub(.{ .hi = x, .lo = 0.0 }, mulD(ln2_dd, kf));
    const r: DD = .{ .hi = r0.hi / 256.0, .lo = r0.lo / 256.0 }; // |r| <= 0.00136
    var p = one;
    var j: f64 = 10.0;
    while (j >= 1.0) : (j -= 1.0) p = add(one, div(mul(r, p), .{ .hi = j, .lo = 0.0 }));
    for (0..8) |_| p = mul(p, p);
    return .{ .p = p, .k = @intFromFloat(kf) };
}

/// (exp(x) + sign * exp(-x)) / 2 for 22 <= x <= 710.48, correctly rounded.
fn halfExpPlus(x: f64, comptime sign: f64) f64 {
    const e = expParts(x);
    var v = e.p;
    if (x < 45.0) {
        const inv = div(one, e.p);
        const sc = std.math.ldexp(@as(f64, 1.0), -2 * e.k);
        v = add(v, .{ .hi = sign * inv.hi * sc, .lo = sign * inv.lo * sc });
    }
    return std.math.ldexp(v.hi + v.lo, e.k - 1);
}

// ── hyperbolic functions (fdlibm's formulas) ────────────────────────────────

const overflow_threshold: f64 = 710.4758600739439;

fn highWord(x: f64) u32 {
    return @intCast((@as(u64, @bitCast(x)) >> 32) & 0x7fffffff);
}

pub fn sinh(x: f64) f64 {
    const ix = highWord(x);
    if (ix >= 0x7ff00000) return x + x; // inf, NaN
    const h: f64 = if (std.math.signbit(x)) -0.5 else 0.5; // sign of the small-argument branch
    const ax = @abs(x);
    if (ix < 0x40360000) { // |x| < 22
        if (ix < 0x3e300000) return x; // |x| < 2^-28
        const t = std.math.expm1(ax);
        if (ix < 0x3ff00000) return h * (2.0 * t - t * t / (t + 1.0));
        return h * (t + t / (t + 1.0));
    }
    if (ax <= overflow_threshold) return std.math.copysign(halfExpPlus(ax, -1.0), x);
    return std.math.copysign(std.math.inf(f64), x);
}

pub fn cosh(x: f64) f64 {
    const ix = highWord(x);
    if (ix >= 0x7ff00000) return x * x;
    const ax = @abs(x);
    if (ix < 0x3fd62e43) { // |x| < 0.5 ln 2
        const t = std.math.expm1(ax);
        const w = 1.0 + t;
        if (ix < 0x3c800000) return w; // cosh = 1 to the last bit
        return 1.0 + (t * t) / (w + w);
    }
    if (ix < 0x40360000) { // |x| < 22
        const t = @exp(ax);
        return 0.5 * t + 0.5 / t;
    }
    if (ax <= overflow_threshold) return halfExpPlus(ax, 1.0);
    return std.math.inf(f64);
}

pub fn tanh(x: f64) f64 {
    const ix = highWord(x);
    if (ix >= 0x7ff00000) return if (std.math.isNan(x)) x else std.math.copysign(@as(f64, 1.0), x);
    var z: f64 = undefined;
    if (ix < 0x40360000) { // |x| < 22
        if (ix < 0x3c800000) return x * (1.0 + x); // |x| < 2^-55
        const ax = @abs(x);
        if (ix >= 0x3ff00000) {
            const t = std.math.expm1(2.0 * ax);
            z = 1.0 - 2.0 / (t + 2.0);
        } else {
            const t = std.math.expm1(-2.0 * ax);
            z = -t / (t + 2.0);
        }
    } else {
        z = 1.0; // 1 - tiny
    }
    return if (std.math.signbit(x)) -z else z;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn ulpsApart(a: f64, b: f64) u64 {
    const ia: i64 = @bitCast(a);
    const ib: i64 = @bitCast(b);
    return @abs(ia - ib);
}

test "atan, asin, acos: special values and exact points" {
    try testing.expectEqual(@as(f64, 0.7853981633974483), atan(1.0));
    try testing.expectEqual(@as(f64, -0.7853981633974483), atan(-1.0));
    try testing.expectEqual(@as(f64, 1.5707963267948966), atan(std.math.inf(f64)));
    try testing.expectEqual(@as(f64, -1.5707963267948966), atan(-std.math.inf(f64)));
    try testing.expect(std.math.signbit(atan(-0.0)));
    try testing.expect(std.math.isNan(atan(std.math.nan(f64))));
    try testing.expectEqual(@as(f64, 1.5707963267948966), asin(1.0));
    try testing.expectEqual(@as(f64, -1.5707963267948966), asin(-1.0));
    try testing.expectEqual(@as(f64, 0.5235987755982989), asin(0.5)); // pi/6
    try testing.expect(std.math.isNan(asin(1.0000000000000002)));
    try testing.expectEqual(@as(f64, 0.0), acos(1.0));
    try testing.expectEqual(@as(f64, 3.141592653589793), acos(-1.0));
    try testing.expectEqual(@as(f64, 1.5707963267948966), acos(0.0));
    try testing.expectEqual(@as(f64, 1.0471975511965979), acos(0.5)); // pi/3
    try testing.expect(std.math.isNan(acos(-1.5)));
    // 1e-20 is below 2^-27: atan and asin are the argument
    try testing.expectEqual(@as(f64, 1e-20), atan(1e-20));
    try testing.expectEqual(@as(f64, 1e-300), asin(1e-300));
}

test "atan, asin, acos agree with std.math within one ULP over a sweep, identities hold" {
    var prng = std.Random.DefaultPrng.init(99);
    const r = prng.random();
    var same: usize = 0;
    const n = 4000;
    for (0..n) |_| {
        const mag = std.math.pow(f64, 10.0, (r.float(f64) - 0.5) * 12.0);
        const x = if (r.boolean()) mag else -mag;
        const a = atan(x);
        try testing.expect(ulpsApart(a, std.math.atan(x)) <= 1);
        if (a == std.math.atan(x)) same += 1;
        const u = (r.float(f64) - 0.5) * 2.0;
        try testing.expect(ulpsApart(asin(u), std.math.asin(u)) <= 1);
        try testing.expect(ulpsApart(acos(u), std.math.acos(u)) <= 1);
        // odd symmetry is exact
        try testing.expectEqual(-a, atan(-x));
    }
    try testing.expect(same > n * 9 / 10); // the std version is within one ULP, and right most of the time
}

/// The double-double path alone (what `atan` was before the fast path).
fn atanDD(x: f64) f64 {
    if (std.math.isNan(x) or x == 0.0) return x;
    const ax = @abs(x);
    if (ax < 7.450580596923828e-9) return x;
    if (std.math.isInf(ax)) return std.math.copysign(half_pi.hi, x);
    return finish(atanPos(.{ .hi = ax, .lo = 0.0 }), x);
}

/// Checks one argument: the fast sum is within 2^-65 of the double-double value
/// (half the bound the rounding test assumes), and `atan` is bitwise the
/// double-double answer. Returns whether the fast path decided.
fn checkFast(x: f64) !bool {
    const want = atanDD(x);
    try testing.expectEqual(@as(u64, @bitCast(want)), @as(u64, @bitCast(atan(x))));
    const ax = @abs(x);
    if (!(ax >= 7.450580596923828e-9 and ax <= 0x1p54)) return true;
    const f = atanFast(ax);
    const dd = atanPos(.{ .hi = ax, .lo = 0.0 });
    const dist = @abs((f.h - dd.hi) + (f.l - dd.lo));
    if (!(dist <= 0x1p-65 * dd.hi)) {
        std.debug.print("atan fast path off: x={e} dist/val={e}\n", .{ x, dist / dd.hi });
        return error.TestUnexpectedResult;
    }
    return fastRounds(f) != null;
}

test "atan fast path: table, error bound and bitwise agreement with the double-double path" {
    // the comptime table is the runtime double-double value
    for (1..n_nodes + 1) |i| {
        const want = atanUnit(.{ .hi = @as(f64, @floatFromInt(i)) / n_nodes, .lo = 0.0 });
        try testing.expectEqual(want.hi, atan_nodes[i].a0h);
        try testing.expectEqual(want.lo, atan_nodes[i].a0l);
        const b = sub(half_pi, want);
        try testing.expectEqual(b.hi, atan_nodes[i].bh);
        try testing.expectEqual(b.lo, atan_nodes[i].bl);
    }
    var prng = std.Random.DefaultPrng.init(0x5eed_a7a);
    const r = prng.random();
    var decided: usize = 0;
    const n = 30_000;
    for (0..n) |_| {
        // log-uniform magnitude over 2^-30 .. 2^60, both signs
        const e = r.float(f64) * 90.0 - 30.0;
        const mag = std.math.exp2(e);
        const x = if (r.boolean()) mag else -mag;
        if (try checkFast(x)) decided += 1;
        // and a uniform draw in (-4, 4), where the indicators' ratios mostly land
        _ = try checkFast((r.float(f64) - 0.5) * 8.0);
    }
    // the fast path decides all but about one in a thousand
    try testing.expect(decided > n - n / 100);
    // hard cases: the table nodes, their reciprocals and neighbours, the branch
    // edges (1/256, 1, 2^-27, 2^54), the extremes
    for (0..n_nodes + 1) |i| {
        const c = @as(f64, @floatFromInt(i)) / n_nodes;
        for ([_]f64{ c, c + 0.5 / @as(f64, n_nodes), c - 0.5 / @as(f64, n_nodes) }) |b| {
            if (!(b > 0.0)) continue;
            var v = b;
            for (0..4) |_| v = std.math.nextAfter(f64, v, 0.0);
            for (0..9) |_| {
                _ = try checkFast(v);
                _ = try checkFast(-v);
                _ = try checkFast(1.0 / v);
                v = std.math.nextAfter(f64, v, std.math.inf(f64));
            }
        }
    }
    for ([_]f64{ 7.450580596923828e-9, 7.450580596923829e-9, 1e-8, 0.5, 1.0, 2.0, 1e15, 0x1p53, 0x1p54, 0x1.0000000000001p54, 0x1.fffffffffffffp53, 1e300, std.math.inf(f64), std.math.nan(f64), 0.0, std.math.floatMax(f64), std.math.floatMin(f64), 3.0, 0.1, 1.0 / 3.0 }) |v| {
        _ = try checkFast(v);
        _ = try checkFast(-v);
    }
}

test "atan fast path: Ziv's test declines every argument whose value lies near a rounding boundary" {
    // The fast sum is within 2^-65 of atan (relative, as measured by "atan fast path"); when the double-double
    // value lies within 2^-65 of the midpoint between two doubles, the sum lies within 2^-64 (`fast_err`) of it,
    // so `fastRounds` must decline. About 1 argument in 3000 is that close; the sample holds about 140 of them.
    var prng = std.Random.DefaultPrng.init(0x21_7a_11);
    const r = prng.random();
    var close: usize = 0;
    for (0..400_000) |_| {
        const ax = std.math.exp2(r.float(f64) * 40.0 - 20.0);
        const dd = atanPos(.{ .hi = ax, .lo = 0.0 });
        const v = dd.hi + dd.lo;
        const half_ulp = (std.math.nextAfter(f64, v, std.math.inf(f64)) - v) * 0.5;
        const off = @abs((dd.hi - v) + dd.lo); // distance of the exact value from the double it rounds to
        if (@abs(half_ulp - off) < 0x1p-65 * v) {
            close += 1;
            try testing.expect(fastRounds(atanFast(ax)) == null);
        }
    }
    try testing.expect(close >= 60);
}

test "sinh, cosh, tanh: values and special cases" {
    try testing.expect(std.math.isNan(sinh(std.math.nan(f64))));
    try testing.expect(std.math.isNan(cosh(std.math.nan(f64))));
    try testing.expectEqual(@as(f64, 0.0), sinh(0.0));
    try testing.expect(std.math.signbit(sinh(-0.0)));
    try testing.expectEqual(@as(f64, 1.0), cosh(0.0));
    try testing.expect(std.math.signbit(tanh(-0.0)));
    try testing.expect(std.math.isInf(sinh(std.math.inf(f64))));
    try testing.expectEqual(-std.math.inf(f64), sinh(-800.0));
    try testing.expectEqual(std.math.inf(f64), cosh(711.0));
    try testing.expect(std.math.isFinite(cosh(710.0)));
    try testing.expectEqual(@as(f64, 1.0), tanh(30.0));
    try testing.expectEqual(@as(f64, -1.0), tanh(-std.math.inf(f64)));
    try testing.expect(std.math.isNan(tanh(std.math.nan(f64))));
    try testing.expectApproxEqRel(@as(f64, 1.1752011936438014), sinh(1.0), 1e-15);
    try testing.expectApproxEqRel(@as(f64, 1.5430806348152437), cosh(1.0), 1e-15);
    try testing.expectApproxEqRel(@as(f64, 0.7615941559557649), tanh(1.0), 1e-15);
    var prng = std.Random.DefaultPrng.init(7);
    const rr = prng.random();
    for (0..2000) |_| {
        const x = (rr.float(f64) - 0.5) * 60.0;
        try testing.expect(ulpsApart(sinh(x), std.math.sinh(x)) <= 3);
        try testing.expect(ulpsApart(cosh(x), std.math.cosh(x)) <= 3);
        try testing.expect(ulpsApart(tanh(x), std.math.tanh(x)) <= 3);
    }
}

test "atan: the sign is kept above 2^54 and for infinity, below 2^-27 the argument itself" {
    const half_pi_hi: f64 = 1.5707963267948966;
    try testing.expectEqual(-half_pi_hi, atan(-0x1p55));
    try testing.expectEqual(-half_pi_hi, atan(-1e300));
    try testing.expectEqual(-half_pi_hi, atan(-std.math.inf(f64)));
    try testing.expectEqual(half_pi_hi, atan(0x1p55));
    try testing.expectEqual(@as(f64, -1e-10), atan(-1e-10));
    try testing.expectEqual(@as(f64, 1e-10), atan(1e-10));
    try testing.expect(std.math.isNan(atan(std.math.nan(f64))));
    // the slow (double-double) path is odd in its argument
    for ([_]f64{ 0.7, 1.0e-3, 3.25, 123.5, 0x1p40 }) |x| try testing.expectEqual(-atanSlow(x), atanSlow(-x));
}
