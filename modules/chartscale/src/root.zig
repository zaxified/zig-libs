// SPDX-License-Identifier: MIT

//! chartscale — the arithmetic of a chart's axes: round ticks and ends of a
//! value axis (linear or logarithmic), places of categories, steps of a date or
//! time axis, stacks and shares.
//! No drawing, no text, no allocation.
//!
//! Values are `decimal.Decimal` and every tick is exact; `f64` appears only in
//! positions on the page.
//!
//! Ported from D3 (ISC, Copyright 2010-2026 Mike Bostock; see NOTICE):
//! `ticks` from d3-array `src/ticks.js` (commit
//! 24c015e4d894ee44af6cf6a2cc9e300b1885b0d9), `nice` and `Band` from d3-scale
//! `src/linear.js`, `src/band.js`, `src/log.js`, `src/continuous.js`
//! (69056cda92e3d1d72ddd68a84f42246da5b1560d),
//! the date and time steps from d3-time `src/ticks.js`
//! (9831a9355322c09188a50b00665f0a3e984c77ac), `stack` from d3-shape
//! `src/offset/diverging.js` (48978638595cf677f6e6c0bdf195e132568fca58).

const std = @import("std");
const Decimal = @import("decimal").Decimal;
/// A `Decimal` is its raw value times 10^-places.
const places_of_raw: i16 = Decimal.scale;
const datefmt = @import("datefmt");

pub const meta = .{
    .doc = "The arithmetic of chart axes on exact decimals: round ticks and nice ends (D3's rule), band places of categories, a logarithmic axis, steps and periods of a date or time axis, stacking with negatives, percent shares that add up to 100.",
    .platform_note = "any",
    .targets = .{ .linux64, .windows },
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "d3-array ticks, d3-scale linear, log and band, d3-time ticks, d3-shape stackOffsetDiverging",
    .deps = .{ "decimal", "datefmt" },
};

// ── ticks of a value axis ───────────────────────────────────────────────────

/// A larger `want` counts as this one, so no answer has more than about 1.5
/// times as many ticks.
pub const max_want: u32 = 1000;

pub const Options = struct {
    /// The values count things: the step is never below 1.
    whole: bool = false,
};

/// The ticks of an axis: tick `i` is `(first + i) * factor * 10^power`. Made by
/// `ticks` and `nice`, whose ticks are always exact. Filled in by hand, a
/// `power` outside -12..26 is read as the nearer of the two, and a tick outside
/// a `Decimal` as its greatest or least value.
pub const Step = struct {
    first: i128,
    count: u32,
    /// 1, 2 or 5 (1 for the single tick of equal ends).
    factor: u8,
    /// -12 (the last place of a `Decimal`) and up.
    power: i8,
    /// The ends were given upside down: tick 0 is the greatest.
    reversed: bool = false,

    /// Tick `i`. An `i` past the last gives the last; zero when there are none.
    pub fn at(s: Step, i: u32) Decimal {
        if (s.count == 0) return .zero;
        const j = @min(i, s.count - 1);
        const k: u32 = if (s.reversed) s.count - 1 - j else j;
        const exp = std.math.clamp(@as(i16, s.power) + places_of_raw, 0, 38);
        // The step itself may not fit a `Decimal`, but then zero is the only
        // tick. A tick of `ticks` is inside its ends, so only a `Step` made by
        // hand is cut here (saturating: the sum can only pass the upper end,
        // and a product that does not fit is past the end of its sign).
        const n = s.first +| k;
        if (n == 0 or s.factor == 0) return .zero;
        const unit = @mulWithOverflow(@as(i128, s.factor), pow10(@intCast(exp)));
        if (unit[1] == 0) {
            const v = @mulWithOverflow(n, unit[0]);
            if (v[1] == 0) return .{ .raw = v[0] };
        }
        return .{ .raw = if (n < 0) std.math.minInt(i128) else std.math.maxInt(i128) };
    }

    /// Decimal places needed to write every tick.
    pub fn places(s: Step) u8 {
        return if (s.power < 0) @intCast(-@as(i16, s.power)) else 0;
    }
};

/// `10^e` for the exponents a raw `Decimal` can hold (0..38).
fn pow10(e: u8) i128 {
    return pows[e];
}

const pows: [39]i128 = blk: {
    var t: [39]i128 = undefined;
    var r: i128 = 1;
    for (&t, 0..) |*v, i| {
        v.* = r;
        if (i != 38) r *= 10;
    }
    break :blk t;
};

const Inc = struct {
    factor: u8,
    /// Power of ten in raw units (0 is 10^-12).
    exp: u8,

    /// The widest ranges have steps up to 5 * 10^38, beyond an `i128`.
    fn raw(inc: Inc) i256 {
        return @as(i256, inc.factor) * pow10(inc.exp);
    }
};

const Spec = struct { inc: Inc, first: i128, count: u32 };

/// Ends below this are counted in machine words (fast), others in wide ones.
/// 2^59 raw units is 576,460 as a value.
const small: u128 = 1 << 59;

fn isSmall(lo: i128, hi: i128) bool {
    return @abs(lo) < small and @abs(hi) < small;
}

/// `lo < hi`, `1 <= want <= max_want`.
fn spec(lo: i128, hi: i128, want: u32, whole: bool) Spec {
    // Small ends give a range below 2^60 and a step below 2^61, so the squares
    // below fit 128 bits and the quotients 64.
    return if (isSmall(lo, hi)) specIn(i64, u128, lo, hi, want, whole) else specIn(i256, u512, lo, hi, want, whole);
}

/// `S` holds the ends and the step, `W` the squares of the range.
fn specIn(comptime S: type, comptime W: type, lo: i128, hi: i128, want: u32, whole: bool) Spec {
    const range: W = @intCast(@as(i256, hi) - lo);
    // The largest power of ten not over range / want; never below the last place.
    var exp: u8 = 0;
    var unit: W = want;
    while (unit * 10 <= range) : (unit *= 10) exp += 1;
    // D3's thresholds are the geometric middles √50, √10, √2 of 1, 2, 5, 10.
    const e2 = range * range;
    const u2_ = unit * unit;
    var inc: Inc = if (e2 >= 50 * u2_)
        .{ .factor = 1, .exp = exp + 1 }
    else if (e2 >= 10 * u2_)
        .{ .factor = 5, .exp = exp }
    else if (e2 >= 2 * u2_)
        .{ .factor = 2, .exp = exp }
    else
        .{ .factor = 1, .exp = exp };
    if (whole and inc.exp < places_of_raw) inc = .{ .factor = 1, .exp = places_of_raw };

    const s: S = @intCast(inc.raw());
    const first = -@divFloor(-@as(S, @intCast(lo)), s);
    const last = @divFloor(@as(S, @intCast(hi)), s);
    // No tick between the ends although one was wanted: look closer.
    if (last < first and want == 1) return spec(lo, hi, 2, whole);
    return .{ .inc = inc, .first = @intCast(first), .count = @intCast(@max(0, last - first + 1)) };
}

/// Round values inside `lo`..`hi`, about `want` of them, 1, 2 or 5 times a
/// power of ten apart (d3 `ticks`). `want` 0 gives none; equal ends give that
/// one value; `lo > hi` gives the ticks from the top down.
pub fn ticks(lo: Decimal, hi: Decimal, want: u32, opts: Options) Step {
    const none: Step = .{ .first = 0, .count = 0, .factor = 1, .power = 0 };
    if (want == 0) return none;
    if (lo.raw == hi.raw) {
        var n = lo.raw;
        var power: i8 = -@as(i8, places_of_raw);
        while (n != 0 and @rem(n, 10) == 0) : (power += 1) n = @divExact(n, 10);
        if (n == 0) power = 0;
        return .{ .first = n, .count = 1, .factor = 1, .power = power };
    }
    const reversed = hi.raw < lo.raw;
    const s = spec(@min(lo.raw, hi.raw), @max(lo.raw, hi.raw), @min(want, max_want), opts.whole);
    return .{
        .first = s.first,
        .count = s.count,
        .factor = s.inc.factor,
        .power = @intCast(s.inc.exp - places_of_raw),
        .reversed = reversed,
    };
}

pub const Nice = struct { lo: Decimal, hi: Decimal, step: Step };

/// `a` down and `b` up to multiples of the step `s`.
fn outwards(a: i128, b: i128, s: i256) struct { i256, i256 } {
    if (isSmall(a, b) and s < small) {
        const x: i64 = @intCast(a);
        const y: i64 = @intCast(b);
        const d: i64 = @intCast(s);
        return .{ @divFloor(x, d) * @as(i256, d), -@divFloor(-y, d) * @as(i256, d) };
    }
    return .{ @divFloor(@as(i256, a), s) * s, -@divFloor(-@as(i256, b), s) * s };
}

/// The ends moved outwards to round values, with the ticks between them, so
/// that the first and last tick are the ends (d3 `linear.nice`). Equal ends and
/// `want` 0 leave the ends as they are. `error.Overflow` when a round end does
/// not fit a `Decimal`.
///
/// Where D3 finds no step that stays after widening (mostly `want` 1 around
/// zero, each widening asking for a longer step), it leaves the ends as they
/// were; here they are the ends of the first widening, on its step.
pub fn nice(lo: Decimal, hi: Decimal, want: u32, opts: Options) error{Overflow}!Nice {
    var a = @min(lo.raw, hi.raw);
    var b = @max(lo.raw, hi.raw);
    const reversed = hi.raw < lo.raw;
    if (a != b and want != 0) {
        var first: ?struct { a: i128, b: i128, inc: Inc } = null;
        var before: ?i256 = null;
        // Wider ends may ask for a longer step; it settles in two or three turns.
        for (0..10) |_| {
            const inc = spec(a, b, @min(want, max_want), opts.whole).inc;
            const s = inc.raw();
            if (before == s) break;
            const down, const up = outwards(a, b, s);
            if (down < std.math.minInt(i128) or up > std.math.maxInt(i128)) {
                if (first == null) return error.Overflow;
                break;
            }
            a = @intCast(down);
            b = @intCast(up);
            before = s;
            if (first == null) first = .{ .a = a, .b = b, .inc = inc };
        }
        const stood = before == spec(a, b, @min(want, max_want), opts.whole).inc.raw();
        if (!stood) if (first) |f| {
            const s = f.inc.raw();
            return .{
                .lo = .{ .raw = if (reversed) f.b else f.a },
                .hi = .{ .raw = if (reversed) f.a else f.b },
                .step = .{
                    .first = @intCast(@divExact(@as(i256, f.a), s)),
                    .count = @intCast(@divExact(@as(i256, f.b) - f.a, s) + 1),
                    .factor = f.inc.factor,
                    .power = @intCast(f.inc.exp - places_of_raw),
                    .reversed = reversed,
                },
            };
        };
    }
    const from: Decimal = .{ .raw = if (reversed) b else a };
    const to: Decimal = .{ .raw = if (reversed) a else b };
    return .{ .lo = from, .hi = to, .step = ticks(from, to, want, opts) };
}

// ── positions ───────────────────────────────────────────────────────────────

/// `a - b` as a float. The distance of two `i128` always fits a `u128`; a wider
/// integer must not be converted here, LLVM cannot do it on arm64 and riscv64.
fn difference(a: i128, b: i128) f64 {
    const down = a < b;
    const distance: u128 = @bitCast(if (down) b -% a else a -% b);
    const f: f64 = @floatFromInt(distance);
    return if (down) -f else f;
}

test "difference: signs, zero and the widest distance" {
    const lo = std.math.minInt(i128);
    const hi = std.math.maxInt(i128);
    try std.testing.expectEqual(@as(f64, 0), difference(5, 5));
    try std.testing.expectEqual(@as(f64, 7), difference(4, -3));
    try std.testing.expectEqual(@as(f64, -7), difference(-3, 4));
    try std.testing.expectEqual(@as(f64, 0x1p128), difference(hi, lo));
    try std.testing.expectEqual(@as(f64, -0x1p128), difference(lo, hi));
    try std.testing.expectEqual(@as(f64, 0x1p127), difference(0, lo));
}

/// Values `lo`..`hi` on the length `from`..`to`; either pair may run downwards.
pub const Linear = struct {
    lo: Decimal,
    hi: Decimal,
    from: f64,
    to: f64,

    /// Where `v` is, also outside the ends. Equal ends put everything in the middle.
    pub fn pos(l: Linear, v: Decimal) f64 {
        if (l.hi.raw == l.lo.raw) return l.from + 0.5 * (l.to - l.from);
        const t: f64 = difference(v.raw, l.lo.raw) / difference(l.hi.raw, l.lo.raw);
        return l.from + t * (l.to - l.from);
    }

    /// The value at position `x` (d3 `linear.invert`), rounded half away from
    /// zero to `opts.places` decimal places. A scale with equal ends is `lo`
    /// everywhere; one of no length (`from == to`) is the middle of the ends.
    ///
    /// The value is computed in integers from the float `(x - from) / (to - from)`,
    /// so the only rounding before the last one is that quotient's. An `x` that is
    /// not a number (or a scale with such a position) is `error.NotFinite`; a
    /// value outside a `Decimal` is `error.Overflow`.
    pub fn invert(l: Linear, x: f64, opts: Invert) error{ NotFinite, Overflow }!Decimal {
        if (std.math.isNan(x)) return error.NotFinite;
        var t: f64 = 0.5;
        if (l.from != l.to) t = (x - l.from) / (l.to - l.from);
        if (std.math.isNan(t)) return error.NotFinite;
        if (opts.clamp) t = @min(@max(t, 0), 1);
        if (!std.math.isFinite(t)) return error.NotFinite;
        const places: u8 = @min(opts.places orelse ticks(l.lo, l.hi, 10, .{}).places(), places_of_raw);
        return along(l.lo.raw, @as(i256, l.hi.raw) - l.lo.raw, t, pow10(@intCast(places_of_raw - places)));
    }
};

pub const Invert = struct {
    /// Decimal places of the answer (at most 12). Null: those of the ticks of
    /// this scale's ends, about ten of them; `axis.step.places()` are those of
    /// an axis that `nice` made.
    places: ?u8 = null,
    /// The position is held between `from` and `to` (d3 `clamp`; off as there).
    /// The answer of `Linear.invert` may still pass an end that has more places
    /// than asked for; that of `Log.invert` does not.
    clamp: bool = false,
};

/// `lo + t * range`, rounded half away from zero to a multiple of `unit`.
/// `t` is finite, `|range| < 2^129`.
fn along(lo: i128, range: i256, t: f64, unit: i128) error{Overflow}!Decimal {
    const bits: u64 = @bitCast(t);
    const biased: u11 = @truncate(bits >> 52);
    var mantissa: u64 = bits & ((1 << 52) - 1);
    var exp: i32 = -1074;
    if (biased != 0) {
        mantissa |= 1 << 52;
        exp = @as(i32, biased) - 1075;
    }
    // `t * range` is `part * 2^exp`.
    var part: i512 = @as(i512, range) * mantissa;
    if (bits >> 63 != 0) part = -part;
    var down: u32 = 0;
    if (exp < 0) {
        down = @intCast(-exp);
        // Far below the last place: only its sign can still decide a tie.
        if (down > 300) {
            down = 300;
            part = std.math.sign(part);
        }
    } else if (part != 0) {
        if (exp > 200) return error.Overflow;
        part <<= @intCast(exp);
    }
    const total: i512 = (@as(i512, lo) << @intCast(down)) + part;
    const divisor: i512 = @as(i512, unit) << @intCast(down);
    var q: i512 = @divTrunc(total, divisor);
    const rest = total - q * divisor;
    if (@abs(rest) * 2 >= @abs(divisor)) q += std.math.sign(total);
    const out = q * unit;
    if (out < std.math.minInt(i128) or out > std.math.maxInt(i128)) return error.Overflow;
    return .{ .raw = @intCast(out) };
}

/// `n` equal places on a length, one for each category (d3 `band`, centred).
pub const Band = struct {
    /// From the start of one band to the start of the next.
    step: f64,
    /// Of one band.
    width: f64,
    /// Of the band lowest on the length.
    start: f64,
    n: usize,
    /// `from > to`: category 0 is at the upper end.
    reversed: bool,

    /// `inner` (0..1) is the part of a step left empty between bands, `outer`
    /// the steps left empty at each end.
    pub fn init(n: usize, from: f64, to: f64, inner: f64, outer: f64) Band {
        const in: f64 = if (inner > 0) @min(inner, 1) else 0;
        const out: f64 = if (outer > 0) outer else 0;
        const lo = @min(from, to);
        const length = @max(from, to) - lo;
        const count: f64 = @floatFromInt(n);
        const step = length / @max(1, count - in + out * 2);
        return .{
            .step = step,
            .width = step * (1 - in),
            .start = lo + (length - step * (count - in)) * 0.5,
            .n = n,
            .reversed = to < from,
        };
    }

    /// `init` on whole pixels (d3 `scaleBand().rangeRound`): the step is rounded
    /// down, the width and the first edge to the nearest whole number, and what
    /// is left over goes outside, `alignment` of it (0..1) before the first band
    /// (0.5 centres, D3's default; not a number counts as 0.5).
    pub fn initRound(n: usize, from: f64, to: f64, inner: f64, outer: f64, alignment: f64) Band {
        const in: f64 = if (inner > 0) @min(inner, 1) else 0;
        const out: f64 = if (outer > 0) outer else 0;
        const a: f64 = if (std.math.isNan(alignment)) 0.5 else @min(@max(alignment, 0), 1);
        const lo = @min(from, to);
        const length = @max(from, to) - lo;
        const count: f64 = @floatFromInt(n);
        const step = @floor(length / @max(1, count - in + out * 2));
        return .{
            .step = step,
            .width = roundHalfUp(step * (1 - in)),
            .start = roundHalfUp(lo + (length - step * (count - in)) * a),
            .n = n,
            .reversed = to < from,
        };
    }

    /// The lower edge of the band of category `i`.
    pub fn pos(b: Band, i: usize) f64 {
        const k: f64 = if (b.reversed)
            @as(f64, @floatFromInt(b.n)) - 1 - @as(f64, @floatFromInt(i))
        else
            @floatFromInt(i);
        return b.start + b.step * k;
    }

    /// The category whose place `x` is in: its band and half of the gap on each
    /// side. Null beyond the first and the last place.
    pub fn hit(b: Band, x: f64) ?usize {
        if (b.n == 0 or !(b.step > 0)) return null;
        const k = @floor((x - b.start + (b.step - b.width) * 0.5) / b.step);
        if (!(k >= 0 and k < @as(f64, @floatFromInt(b.n)))) return null;
        const i: usize = @min(b.n - 1, @as(usize, @intFromFloat(k)));
        return if (b.reversed) b.n - 1 - i else i;
    }
};

/// JavaScript's `Math.round`, which D3 uses: halves go up.
fn roundHalfUp(x: f64) f64 {
    const down = @floor(x);
    return if (x - down >= 0.5) down + 1 else down;
}

// ── logarithmic axis ────────────────────────────────────────────────────────

/// Values `lo`..`hi`, both above zero, on the length `from`..`to` by their
/// base-10 logarithm (d3 `scaleLog`); either pair may run downwards.
pub const Log = struct {
    lo: Decimal,
    hi: Decimal,
    from: f64,
    to: f64,

    /// Where `v` is, also outside the ends; null when `v` or an end is zero or
    /// less. Equal ends put everything in the middle.
    pub fn pos(l: Log, v: Decimal) ?f64 {
        if (v.raw <= 0 or l.lo.raw <= 0 or l.hi.raw <= 0) return null;
        const low = std.math.log10(l.lo.toFloat());
        const range = std.math.log10(l.hi.toFloat()) - low;
        if (range == 0) return l.from + 0.5 * (l.to - l.from);
        const t = (std.math.log10(v.toFloat()) - low) / range;
        return l.from + t * (l.to - l.from);
    }

    /// The value at position `x` (d3 `log.invert`): `10` to the power as far
    /// along the two logarithms as `x` is along `from`..`to`, rounded half away
    /// from zero to `opts.places` decimal places; null there means 12
    /// significant digits (no more than 12 places), about what a float holds.
    /// The two ends come back exactly. Equal ends are `lo` everywhere; a scale
    /// of no length (`from == to`) is the geometric middle of the ends. With
    /// `opts.clamp` the answer never leaves the ends: one that rounding would
    /// put past an end is that end, with all its places. Without it a position
    /// far before the smaller end gives zero (below the last place of a
    /// `Decimal`), not `error.Overflow`, and `pos` of that is null.
    ///
    /// `error.NotPositive` for an end of zero or less, `error.NotFinite` for an
    /// `x` that is not a number (or a scale with such a position), and
    /// `error.Overflow` for a value outside a `Decimal`.
    pub fn invert(l: Log, x: f64, opts: Invert) error{ NotPositive, NotFinite, Overflow }!Decimal {
        const v = try l.unclamped(x, opts);
        if (!opts.clamp) return v;
        return .{ .raw = std.math.clamp(v.raw, @min(l.lo.raw, l.hi.raw), @max(l.lo.raw, l.hi.raw)) };
    }

    /// `invert` before the answer is held between the ends.
    fn unclamped(l: Log, x: f64, opts: Invert) error{ NotPositive, NotFinite, Overflow }!Decimal {
        if (l.lo.raw <= 0 or l.hi.raw <= 0) return error.NotPositive;
        if (std.math.isNan(x)) return error.NotFinite;
        var t: f64 = 0.5;
        if (l.from != l.to) t = (x - l.from) / (l.to - l.from);
        if (std.math.isNan(t)) return error.NotFinite;
        if (opts.clamp) t = @min(@max(t, 0), 1);
        if (!std.math.isFinite(t)) return error.NotFinite;
        if (l.lo.raw == l.hi.raw or t == 0) return rounded(l.lo, opts.places);
        if (t == 1) return rounded(l.hi, opts.places);
        const low = std.math.log10(l.lo.toFloat());
        const high = std.math.log10(l.hi.toFloat());
        const v = std.math.pow(f64, 10, low + t * (high - low));
        if (!std.math.isFinite(v)) return error.Overflow;
        const one = pow10(places_of_raw);
        if (opts.places) |p| return along(0, one, v, pow10(@intCast(places_of_raw - @min(p, places_of_raw))));
        const full = try along(0, one, v, 1);
        const e = if (full.raw > 0) exponentOf(full.raw) else 0;
        if (e < significant) return full;
        return along(0, one, v, pow10(e - (significant - 1)));
    }
};

/// Digits of a logarithmic `invert` with no places asked.
const significant = 12;

/// An end of a scale, to `places` places when some are asked.
fn rounded(v: Decimal, places: ?u8) error{Overflow}!Decimal {
    const p = places orelse return v;
    // `v` itself, taken `0` along no range.
    return along(v.raw, 0, 0, pow10(@intCast(places_of_raw - @min(p, places_of_raw))));
}

/// The ends of a logarithmic scale widened to whole powers of ten.
pub const LogNice = struct { lo: Decimal, hi: Decimal };

/// The nice ends of a logarithmic scale (d3 `scaleLog().nice()`, base 10): the
/// smaller end down to a power of ten, the greater one up; an end that is one
/// stays. Ends given upside down stay so. Exact: no end moves a decade by
/// rounding. `error.NotPositive` for an end of zero or less, `error.Overflow`
/// when the next power of ten is outside a `Decimal`.
pub fn logNice(lo: Decimal, hi: Decimal) error{ NotPositive, Overflow }!LogNice {
    if (lo.raw <= 0 or hi.raw <= 0) return error.NotPositive;
    const reversed = hi.raw < lo.raw;
    const least = if (reversed) hi.raw else lo.raw;
    const great = if (reversed) lo.raw else hi.raw;
    const down = pow10(exponentOf(least));
    var up = pow10(exponentOf(great));
    if (up < great) {
        const next = @mulWithOverflow(up, 10);
        if (next[1] != 0) return error.Overflow;
        up = next[0];
    }
    const a: Decimal = .{ .raw = down };
    const b: Decimal = .{ .raw = up };
    return if (reversed) .{ .lo = b, .hi = a } else .{ .lo = a, .hi = b };
}

/// The ticks of a logarithmic axis, every one exact. Made by `logTicks`.
pub const LogTicks = struct {
    shape: Shape,
    /// The ends were given upside down: tick 0 is the greatest.
    reversed: bool = false,

    pub const Shape = union(enum) {
        /// 1 to 9 times each power of ten: index `9 * e + k - 1` is `k * 10^e`
        /// in raw units (`e` 0 is 10^-12).
        within: struct { first: u32, count: u32 },
        /// Powers of ten alone, every `step`-th: exponents of the value.
        powers: struct { first: i16, step: u8, count: u32 },
        /// A range too narrow for either: the ticks of a plain axis.
        linear: Step,
    };

    pub fn count(t: LogTicks) u32 {
        return switch (t.shape) {
            .within => |w| w.count,
            .powers => |p| p.count,
            .linear => |s| s.count,
        };
    }

    /// Tick `i`. An `i` past the last gives the last; zero when there are none.
    /// A tick made by hand outside a `Decimal` is cut to its limit.
    pub fn at(t: LogTicks, i: u32) Decimal {
        const n = t.count();
        if (n == 0) return .zero;
        const j = @min(i, n - 1);
        const k: u32 = if (t.reversed) n - 1 - j else j;
        switch (t.shape) {
            .within => |w| {
                const index = @as(u64, w.first) + k;
                const e = index / 9;
                if (e > 38) return .{ .raw = std.math.maxInt(i128) };
                const v = @mulWithOverflow(@as(i128, @intCast(index % 9 + 1)), pow10(@intCast(e)));
                return .{ .raw = if (v[1] == 0) v[0] else std.math.maxInt(i128) };
            },
            .powers => |p| {
                const e = @as(i64, p.first) + @as(i64, k) * p.step + places_of_raw;
                return .{ .raw = pow10(@intCast(std.math.clamp(e, 0, 38))) };
            },
            // The linear ticks already run from the given first end.
            .linear => |s| return s.at(j),
        }
    }

    /// Decimal places needed to write tick `i` (ticks of different decades
    /// need different numbers).
    pub fn places(t: LogTicks, i: u32) u8 {
        if (t.shape == .linear) return t.shape.linear.places();
        var raw = t.at(i).raw;
        var spare: u8 = 0;
        while (spare < places_of_raw and raw != 0 and @rem(raw, 10) == 0) : (spare += 1) raw = @divExact(raw, 10);
        return @intCast(places_of_raw - spare);
    }
};

/// The `e` with `10^e <= v < 10^(e+1)`; `v > 0`.
fn exponentOf(v: i128) u8 {
    var e: u8 = 0;
    while (e < 38 and pows[e + 1] <= v) e += 1;
    return e;
}

/// The ticks of a logarithmic axis from `lo` to `hi` with about `want` of them
/// (d3 `scaleLog().ticks`, base 10): under `want` decades, each power of ten
/// with its 2 to 9 (a plain axis's ticks when that gives fewer than half of
/// `want`); over that, powers of ten alone, every one, second, fifth, … one.
/// `want` 0 gives none. `error.NotPositive` for an end of zero or less.
pub fn logTicks(lo: Decimal, hi: Decimal, want: u32) error{NotPositive}!LogTicks {
    if (lo.raw <= 0 or hi.raw <= 0) return error.NotPositive;
    const reversed = hi.raw < lo.raw;
    const u = @min(lo.raw, hi.raw);
    const v = @max(lo.raw, hi.raw);
    const n = @min(want, max_want);
    if (n == 0) return .{ .shape = .{ .within = .{ .first = 0, .count = 0 } } };
    const low = exponentOf(u);
    const high = exponentOf(v);
    // Fewer than `n` decades: v / u < 10^n (all of a Decimal is under 39).
    if (n > 38 or v < @as(i256, u) * pow10(@intCast(n))) {
        var e: u32 = low;
        var k: u32 = @intCast(@divFloor(u - 1, pows[low]) + 1);
        if (k == 10) {
            e += 1;
            k = 1;
        }
        const first = e * 9 + k - 1;
        const last = @as(u32, high) * 9 + @as(u32, @intCast(@divFloor(v, pows[high]))) - 1;
        const found: u32 = if (last + 1 > first) last + 1 - first else 0;
        if (2 * found < n) {
            return .{ .shape = .{ .linear = ticks(lo, hi, n, .{}) } };
        }
        return .{ .shape = .{ .within = .{ .first = first, .count = found } }, .reversed = reversed };
    }
    // d3 `ticks(log10 u, log10 v, n)`: the step is chosen by the span in
    // decades (a float; the ticks themselves are counted in whole exponents).
    const span = std.math.log10(@as(f64, @floatFromInt(v))) - std.math.log10(@as(f64, @floatFromInt(u)));
    const bottom: i16 = @as(i16, low) + @intFromBool(u != pows[low]) - places_of_raw;
    const top: i16 = @as(i16, high) - places_of_raw;
    var around = n;
    while (true) {
        // At least one decade per tick wanted on this branch; the float span
        // of exactly `n` decades can come out a hair under `n`.
        const raw_step = @max(1, span / @as(f64, @floatFromInt(around)));
        const power = @floor(std.math.log10(raw_step));
        const ratio = raw_step / std.math.pow(f64, 10, power);
        const factor: u8 = if (ratio >= std.math.sqrt(50.0)) 10 else if (ratio >= std.math.sqrt(10.0)) 5 else if (ratio >= std.math.sqrt(2.0)) 2 else 1;
        // So `power` is 0 or 1.
        const step: i16 = @as(i16, factor) * (if (power >= 1) @as(i16, 10) else 1);
        const first = -@divFloor(-bottom, step);
        const last = @divFloor(top, step);
        if (last < first and around == 1) {
            around = 2;
            continue;
        }
        return .{
            .shape = .{ .powers = .{
                .first = first * step,
                .step = @intCast(step),
                .count = @intCast(@max(0, last - first + 1)),
            } },
            .reversed = reversed,
        };
    }
}

// ── time axis, finer than a day ─────────────────────────────────────────────

pub const ClockUnit = enum { second, minute, hour };

/// Every `every`-th `unit`, counted from midnight: a tick each 15 minutes, each
/// 6 hours. 0 counts as 1.
pub const ClockStep = struct { unit: ClockUnit, every: u8 };

fn unitSeconds(unit: ClockUnit) u32 {
    return switch (unit) {
        .second => 1,
        .minute => 60,
        .hour => 3600,
    };
}

fn daySecond(d: Date) error{InvalidDate}!i64 {
    const day = try dayNumber(d);
    if (d.hour > 23 or d.minute > 59 or d.second > 59 or d.nanosecond > 999_999_999) return error.InvalidDate;
    return day * 86400 + d.hour * 3600 + d.minute * 60 + d.second;
}

/// The seconds of `d` since 1970-01-01 00:00 of the same clock, exactly, with
/// the nanoseconds: the value of a time on a `Linear` axis.
pub fn seconds(d: Date) error{InvalidDate}!Decimal {
    const s = try daySecond(d);
    return .{ .raw = @as(i128, s) * Decimal.scale_factor + @as(i128, d.nanosecond) * 1000 };
}

/// The step between the labels of a time axis from `from` to `to` with about
/// `want` labels (d3 `timeTicks` below a day): 1, 5, 15 or 30 seconds or
/// minutes, 1, 3, 6 or 12 hours, nothing finer than `finest`. Null when a day
/// or more fits better: then this is a date axis (`dateStep`). `want` 0 counts
/// as 1. The times are the caller's own clock, without a zone.
pub fn clockStep(from: Date, to: Date, want: u32, finest: ClockUnit) error{InvalidDate}!?ClockStep {
    const a = try daySecond(from);
    const b = try daySecond(to);
    const n: f64 = @floatFromInt(std.math.clamp(want, 1, max_want));
    const target = @as(f64, @floatFromInt(@abs(b - a))) / n;

    const table = [_]ClockStep{
        .{ .unit = .second, .every = 1 },  .{ .unit = .second, .every = 5 },  .{ .unit = .second, .every = 15 },
        .{ .unit = .second, .every = 30 }, .{ .unit = .minute, .every = 1 },  .{ .unit = .minute, .every = 5 },
        .{ .unit = .minute, .every = 15 }, .{ .unit = .minute, .every = 30 }, .{ .unit = .hour, .every = 1 },
        .{ .unit = .hour, .every = 3 },    .{ .unit = .hour, .every = 6 },    .{ .unit = .hour, .every = 12 },
    };
    var before: ?ClockStep = null;
    var before_length: f64 = 0;
    for (table) |e| {
        if (@backingInt(e.unit) < @backingInt(finest)) continue;
        const length: f64 = @floatFromInt(unitSeconds(e.unit) * e.every);
        if (length > target) {
            const p = before orelse return e;
            return if (target / before_length < length / target) p else e;
        }
        before = e;
        before_length = length;
    }
    // Between the longest step and a day.
    if (target < 86400 and target / before_length < 86400 / target) return before;
    return null;
}

pub const ClockTicks = struct {
    /// Index of the next tick: days since 1970 times the ticks of a day, and
    /// the tick within the day.
    index: i64,
    left: u32,
    /// Seconds of the step.
    step: u32,
    down: bool,

    fn perDay(step: u32) i64 {
        return @divFloor(86399, @as(i64, step)) + 1;
    }

    /// Ticks still to come.
    pub fn count(it: ClockTicks) u32 {
        return it.left;
    }

    pub fn next(it: *ClockTicks) ?Date {
        if (it.left == 0) return null;
        const step = @max(1, it.step);
        const per = perDay(step);
        var d = datefmt.epochDayToYmd(@divFloor(it.index, per));
        const second: i64 = @mod(it.index, per) * step;
        const s: u32 = @intCast(second);
        d.hour = s / 3600;
        d.minute = s / 60 % 60;
        d.second = s % 60;
        it.left -= 1;
        if (it.left != 0) it.index += if (it.down) -1 else 1;
        return d;
    }
};

/// The instants of `step` from `from` to `to`, both included (d3 `timeTicks`):
/// whole multiples of the step counted from midnight; downwards when `to` is
/// earlier. `error.TooMany` above `max_periods`.
pub fn clockTicks(from: Date, to: Date, step: ClockStep) error{ InvalidDate, TooMany }!ClockTicks {
    var a = try daySecond(from);
    var b = try daySecond(to);
    var an = from.nanosecond;
    var bn = to.nanosecond;
    const down = b < a or (b == a and bn < an);
    if (down) {
        std.mem.swap(i64, &a, &b);
        std.mem.swap(u32, &an, &bn);
    }
    const s: u32 = @as(u32, @max(1, step.every)) * unitSeconds(step.unit);
    const per = ClockTicks.perDay(s);
    // The last tick at or before `t`.
    const upTo = struct {
        fn f(t: i64, len: u32, ticks_of_day: i64) i64 {
            return @divFloor(t, 86400) * ticks_of_day + @divFloor(@mod(t, 86400), len);
        }
    }.f;
    // A fraction of a second past `a` is past a tick on `a`.
    const first = upTo(a - @intFromBool(an == 0), s, per) + 1;
    const last = upTo(b, s, per);
    const apart = last - first + 1;
    if (apart > max_periods) return error.TooMany;
    return .{
        .index = if (down) last else first,
        .left = @intCast(@max(0, apart)),
        .step = s,
        .down = down,
    };
}

// ── date axis ───────────────────────────────────────────────────────────────

/// A day of the proleptic Gregorian calendar; year, month and day are
/// read (and the time of day by the clock functions), and the year must be
/// 1..9999.
pub const Date = datefmt.DateParts;

pub const Span = enum { day, week, month, quarter, year };

/// Every `every`-th `span`: a tick each 2 months, each 5 years. 0 counts as 1.
/// Weeks have no number to count from: with `.week` it is every week.
pub const DateStep = struct { span: Span, every: u16 };

/// The most periods `dates` gives.
pub const max_periods: u32 = 10_000;

fn dayNumber(d: Date) error{InvalidDate}!i64 {
    if (d.year < 1 or d.year > 9999 or d.month < 1 or d.month > 12) return error.InvalidDate;
    if (d.day < 1 or d.day > datefmt.daysInMonth(d.year, d.month)) return error.InvalidDate;
    return datefmt.ymdToEpochDay(d.year, d.month, d.day);
}

/// First day of the period that holds `day`, of periods counted from the
/// month, year or (for years) year 0. Weeks start on Monday.
fn floorTo(day: i64, step: DateStep) i64 {
    const every: u32 = @max(1, step.every);
    // Saturating: a `Dates` filled in by hand may hold any day.
    if (step.span == .week) return day -| (datefmt.isoWeekday(day) - 1);
    const d = datefmt.epochDayToYmd(day);
    return switch (step.span) {
        .day => day -| (d.day - 1) % every,
        .week => unreachable,
        .month => datefmt.ymdToEpochDay(d.year, d.month - (d.month - 1) % every, 1),
        .quarter => datefmt.ymdToEpochDay(d.year, d.month - (d.month - 1) % (3 * every), 1),
        .year => datefmt.ymdToEpochDay(d.year - @mod(d.year, @as(i32, @intCast(every))), 1, 1),
    };
}

/// First day of the period after the one that starts on `start`.
fn following(start: i64, span: Span) i64 {
    const months: i32 = switch (span) {
        .day => return start +| 1,
        .week => return start +| 7,
        .month => 1,
        .quarter => 3,
        .year => 12,
    };
    const d = datefmt.addMonths(datefmt.epochDayToYmd(start), months);
    return datefmt.ymdToEpochDay(d.year, d.month, d.day);
}

/// The step between the labels of a date axis from `from` to `to` with about
/// `want` labels (d3 `timeTicks` from a day up; 2 and 6 months added for month
/// data). Nothing finer than `finest`, the period of the data, is chosen.
/// `want` 0 counts as 1.
pub fn dateStep(from: Date, to: Date, want: u32, finest: Span) error{InvalidDate}!DateStep {
    const a = try dayNumber(from);
    const b = try dayNumber(to);
    const n: f64 = @floatFromInt(std.math.clamp(want, 1, max_want));
    const target = @as(f64, @floatFromInt(@abs(b - a))) / n;

    const Entry = struct { span: Span, every: u16, days: f64 };
    const table = [_]Entry{
        .{ .span = .day, .every = 1, .days = 1 },
        .{ .span = .day, .every = 2, .days = 2 },
        .{ .span = .week, .every = 1, .days = 7 },
        .{ .span = .month, .every = 1, .days = 30 },
        .{ .span = .month, .every = 2, .days = 60 },
        .{ .span = .quarter, .every = 1, .days = 90 },
        .{ .span = .quarter, .every = 2, .days = 180 },
        .{ .span = .year, .every = 1, .days = 365 },
    };
    var before: ?Entry = null;
    for (table) |e| {
        if (@backingInt(e.span) < @backingInt(finest)) continue;
        if (e.span == .month and e.every == 2 and finest != .month) continue;
        if (e.span == .quarter and e.every == 2 and finest != .month and finest != .quarter) continue;
        if (e.days > target) {
            const p = before orelse return .{ .span = e.span, .every = e.every };
            const c = if (target / p.days < e.days / target) p else e;
            return .{ .span = c.span, .every = c.every };
        }
        before = e;
    }
    // Longer than a year: the number rule on years.
    const years: Decimal = .{ .raw = @divTrunc(@as(i128, @abs(b - a)) * Decimal.scale_factor, 365) };
    if (years.raw == 0) return .{ .span = .year, .every = 1 };
    const inc = spec(0, years.raw, @intFromFloat(n), true).inc.raw();
    return .{ .span = .year, .every = @intCast(@divTrunc(inc, Decimal.scale_factor)) };
}

pub const Dates = struct {
    day: i64,
    left: u32,
    span: Span,
    down: bool,

    /// Periods still to come.
    pub fn count(it: Dates) u32 {
        return it.left;
    }

    /// The first day of the next period.
    pub fn next(it: *Dates) ?Date {
        if (it.left == 0) return null;
        const d = datefmt.epochDayToYmd(it.day);
        it.left -= 1;
        if (it.left != 0)
            it.day = if (it.down) floorTo(it.day -| 1, .{ .span = it.span, .every = 1 }) else following(it.day, it.span);
        return d;
    }
};

/// Every period from the one that holds `from` to the one that holds `to`, none
/// left out; downwards when `to` is earlier. `error.TooMany` above
/// `max_periods`.
pub fn dates(from: Date, to: Date, span: Span) error{ InvalidDate, TooMany }!Dates {
    const one: DateStep = .{ .span = span, .every = 1 };
    const a = floorTo(try dayNumber(from), one);
    const b = floorTo(try dayNumber(to), one);
    const da = datefmt.epochDayToYmd(a);
    const db = datefmt.epochDayToYmd(b);
    const months = (@as(i64, db.year) - da.year) * 12 + @as(i64, db.month) - da.month;
    const apart: u64 = @abs(switch (span) {
        .day => b - a,
        .week => @divExact(b - a, 7),
        .month => months,
        .quarter => @divExact(months, 3),
        .year => @divExact(months, 12),
    });
    if (apart >= max_periods) return error.TooMany;
    return .{ .day = a, .left = @intCast(apart + 1), .span = span, .down = b < a };
}

/// Whether the period of the data that holds `date` gets a label: a tick day of
/// `step` falls into it. Ticks are the days d3 takes: every second day counted
/// from the 1st of the month, months and quarters from January, years divisible
/// by `every`.
pub fn labelled(date: Date, data: Span, step: DateStep) error{InvalidDate}!bool {
    const one: DateStep = .{ .span = data, .every = 1 };
    const start = floorTo(try dayNumber(date), one);
    const last = following(start, data) - 1;
    return floorTo(last, step) >= start;
}

// ── stacks and shares ───────────────────────────────────────────────────────

/// The parts of one stack, in series order (d3 `stackOffsetDiverging`):
/// positive values pile up from zero, negative ones down from zero; each
/// `out[i]` is its lower and upper end. Zero and a missing value are `0, 0`.
/// After `error.Overflow` the first parts of `out` may be written.
pub fn stack(values: []const ?Decimal, out: [][2]Decimal) error{ Overflow, LengthMismatch }!void {
    if (values.len != out.len) return error.LengthMismatch;
    var up: Decimal = .zero;
    var down: Decimal = .zero;
    for (values, out) |value, *part| {
        const v = value orelse Decimal.zero;
        if (v.raw > 0) {
            const end = try up.add(v);
            part.* = .{ up, end };
            up = end;
        } else if (v.raw < 0) {
            const end = try down.add(v);
            part.* = .{ end, down };
            down = end;
        } else part.* = .{ .zero, .zero };
    }
}

/// Each value as percent of their sum, rounded to `places` (at most 12) so that
/// the shares add up to exactly 100: what rounding down leaves goes to the
/// largest remainders, the earlier of equal ones first. A missing value has 0;
/// when the sum is 0 all are 0. `error.Negative` for any negative value.
pub fn shares(values: []const ?Decimal, out: []Decimal, places: u8) error{ Negative, LengthMismatch }!void {
    if (values.len != out.len) return error.LengthMismatch;
    var total: i256 = 0;
    for (values) |value| {
        const v = value orelse continue;
        if (v.raw < 0) return error.Negative;
        total += v.raw;
    }
    const p: u8 = @min(places, places_of_raw);
    const whole: i256 = 100 * pow10(p);
    const unit: i128 = pow10(@intCast(places_of_raw - p));
    if (total == 0) {
        @memset(out, .zero);
        return;
    }
    var left: i256 = whole;
    for (values) |value| {
        const v: i256 = if (value) |x| x.raw else 0;
        left -= @divFloor(v * whole, total);
    }
    // The smallest remainder `cut` with no more than `left` remainders above it.
    var low: i256 = 0;
    var high: i256 = total;
    while (low < high) {
        const mid = @divFloor(low + high, 2);
        if (above(values, whole, total, mid) <= left) high = mid else low = mid + 1;
    }
    var at_cut = left - above(values, whole, total, low);
    for (values, out) |value, *share| {
        const v: i256 = if (value) |x| x.raw else 0;
        var q = @divFloor(v * whole, total);
        const r = @mod(v * whole, total);
        if (r > low) {
            q += 1;
        } else if (r == low and at_cut > 0) {
            q += 1;
            at_cut -= 1;
        }
        share.* = .{ .raw = @as(i128, @intCast(q)) * unit };
    }
}

fn above(values: []const ?Decimal, whole: i256, total: i256, cut: i256) i256 {
    var n: i256 = 0;
    for (values) |value| {
        const v: i256 = if (value) |x| x.raw else 0;
        if (@mod(v * whole, total) > cut) n += 1;
    }
    return n;
}

// ── tests ───────────────────────────────────────────────────────────────────

test {
    _ = @import("tests.zig");
    _ = @import("fuzz_test.zig");
}
