// SPDX-License-Identifier: MIT

//! chartscale — the arithmetic of a chart's axes: round ticks and ends of a
//! value axis, places of categories, steps of a date axis, stacks and shares.
//! No drawing, no text, no allocation.
//!
//! Values are `decimal.Decimal` and every tick is exact; `f64` appears only in
//! positions on the page.
//!
//! Ported from D3 (ISC, Copyright 2010-2026 Mike Bostock; see NOTICE):
//! `ticks` from d3-array `src/ticks.js` (commit
//! 24c015e4d894ee44af6cf6a2cc9e300b1885b0d9), `nice` and `Band` from d3-scale
//! `src/linear.js`, `src/band.js` (69056cda92e3d1d72ddd68a84f42246da5b1560d),
//! the date steps from d3-time `src/ticks.js`
//! (9831a9355322c09188a50b00665f0a3e984c77ac), `stack` from d3-shape
//! `src/offset/diverging.js` (48978638595cf677f6e6c0bdf195e132568fca58).

const std = @import("std");
const Decimal = @import("decimal").Decimal;
/// A `Decimal` is its raw value times 10^-places.
const places_of_raw: i16 = Decimal.scale;
const datefmt = @import("datefmt");

pub const meta = .{
    .doc = "The arithmetic of chart axes on exact decimals: round ticks and nice ends (D3's rule), band places of categories, steps and periods of a date axis, stacking with negatives, percent shares that add up to 100.",
    .platform_note = "any",
    .targets = .{ .linux64, .windows },
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "d3-array ticks, d3-scale linear and band, d3-time ticks, d3-shape stackOffsetDiverging",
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
};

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

// ── date axis ───────────────────────────────────────────────────────────────

/// A day of the proleptic Gregorian calendar; only year, month and day are
/// read, and the year must be 1..9999.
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
