// SPDX-License-Identifier: MIT
//! Tests added by the whole-module mutation audit of 2026-12-08: each pins a
//! guard, a branch edge or an operator that no earlier test observed. Expected
//! values come from the closed form of the quantity (stated per test), from
//! Acklam's published rational approximation evaluated by an independent
//! script, or from the spec text, never from this library's own output.
const std = @import("std");
const testing = std.testing;
const fs = @import("root.zig");
const core = @import("core.zig");

const nan = std.math.nan(f64);
const inf = std.math.inf(f64);

fn near(want: f64, got: f64, tol: f64) !void {
    try testing.expect(@abs(want - got) <= tol);
}

// ── scalar formulas ─────────────────────────────────────────────────────────

test "annualize: exponent is 365.25 / days, not its inverse" {
    // 1.1^(365.25 / 730.5) - 1 = sqrt(1.1) - 1
    try near(0.04880884817015163, fs.annualize(0.1, 730.5), 1e-13);
}

test "invNormCdf: the 0 and 1 ends and the branch seams of Acklam's algorithm" {
    try testing.expectEqual(inf, fs.invNormCdf(1.0));
    try testing.expectEqual(-inf, fs.invNormCdf(0.0));
    // p = p_low belongs to the central rational (published: p_low <= p <= p_high);
    // the tail rational would give -1.972961053530962 there.
    try near(-1.9729610490848712, fs.invNormCdf(0.02425), 1e-13);
    try near(1.9729610490848712, fs.invNormCdf(1.0 - 0.02425), 1e-13);
}

test "cornishFisherCVaR: confidence 1 is undefined (NaN), through the VaR route" {
    // alpha = 0: z = -inf and the cubic is inf - inf; the direct formula would be 0 / 0.
    // Both routes give NaN, so mutant 41 (the alpha guard) is equivalent.
    try testing.expect(std.math.isNan(fs.cornishFisherCVaR(0, 1, 0.3, 1.0, 1.0)));
}

test "skewness and excessKurtosis of a constant series are 0, not 0/0" {
    const c = [_]f64{ 0.5, 0.5, 0.5 };
    try testing.expectEqual(@as(f64, 0), fs.skewness(&c));
    try testing.expectEqual(@as(f64, 0), fs.excessKurtosis(&c));
}

test "cagrPeriods: an infinite ppy is NaN" {
    try testing.expect(std.math.isNan(fs.cagrPeriods(&.{0.01}, inf)));
}

test "sharpeRatio: a bad rf is NaN even where the series alone would answer 0" {
    // one period and a constant series answer 0 for a good rf; rf = -1 is no rate
    try testing.expect(std.math.isNan(fs.sharpeRatio(&.{0.01}, -1, 252)));
    try testing.expect(std.math.isNan(fs.sharpeRatio(&.{ 0.01, 0.01 }, -1, 252)));
}

test "sharpeRatio: spread of one ulp counts as zero spread" {
    // sd ~ 1.3e-16 <= 8 eps * scale, so 0; with the bound 0 it would be ~1e15
    const x = 1.0 + std.math.floatEps(f64);
    try testing.expectEqual(@as(f64, 0), fs.sharpeRatio(&.{ 1.0, x, 1.0, x }, 0, 252));
}

test "calmarRatio: a bad ppy is NaN even with no drawdown" {
    try testing.expect(std.math.isNan(fs.calmarRatio(&.{ 0.01, 0.02 }, 0)));
}

test "avgWin / avgLoss / run lengths: a zero period is neither win nor loss" {
    try testing.expectEqual(@as(f64, 0.02), fs.avgWin(&.{ 0, 0.02 }));
    try testing.expectEqual(@as(f64, -0.02), fs.avgLoss(&.{ 0, -0.02 }));
    try testing.expectEqual(@as(usize, 1), fs.maxConsecutiveWins(&.{ 0, 0, 0.1 }));
    try testing.expectEqual(@as(usize, 1), fs.maxConsecutiveLosses(&.{ 0, 0, -0.1 }));
}

test "stability: a return below -1 is NaN for a single period too" {
    try testing.expect(std.math.isNan(fs.stability(&.{-1.5})));
}

test "totalReturn: a product that overflows midway but ends at 1 is renormalised" {
    // 1100 doublings (2^1100 > f64) then 1100 halvings: the exact total is 1
    var xs: [2200]f64 = undefined;
    for (xs[0..1100]) |*x| x.* = 1.0;
    for (xs[1100..]) |*x| x.* = -0.5;
    try near(0.0, fs.totalReturn(&xs), 1e-9);
}

test "totalReturn: a single factor that overflows the product answers +inf at once" {
    // 2^499 then 1.7e308 overflows to inf; the later -1 must not turn it into NaN
    try testing.expectEqual(inf, fs.totalReturn(&.{ 0x1p499, 1.7e308, -1 }));
}

test "downsideDeviation: every guard answers NaN, even for an empty series" {
    const e: []const f64 = &.{};
    try testing.expect(std.math.isNan(fs.downsideDeviation(e, 0, 0)));
    try testing.expect(std.math.isNan(fs.downsideDeviation(e, 0, inf)));
    try testing.expect(std.math.isNan(fs.downsideDeviation(e, inf, 1)));
    try testing.expect(std.math.isNan(fs.downsideDeviation(&.{ nan, 0.01 }, 0, 1)));
}

test "downsideDeviation: deviations are taken from mar" {
    // below mar = 0.02: -0.01 and -0.03 -> sqrt((1e-4 + 9e-4) / 2)
    try near(0.022360679774997897, fs.downsideDeviation(&.{ 0.01, -0.01 }, 0.02, 1), 1e-15);
}

test "volatility: an infinite ppy is NaN" {
    try testing.expect(std.math.isNan(fs.volatility(&.{ 0.01, 0.02 }, inf)));
}

// ── histogram ───────────────────────────────────────────────────────────────

test "histogram: a zero-width range gets span 1 and every value lands in bin 0" {
    const bins = try fs.histogram(testing.allocator, &.{ 2, 2, 2 }, 3);
    defer testing.allocator.free(bins);
    try testing.expectEqual(@as(usize, 3), bins.len);
    try testing.expectEqual(@as(u64, 3), bins[0].count);
    try testing.expectEqual(@as(u64, 0), bins[1].count);
    try near(2.0, bins[0].lo, 0);
    try near(2.0 + 1.0 / 3.0, bins[0].hi, 1e-15);
}

test "histogram: a value is binned by floor, not ceiling" {
    // t * nb = 0, 0.6, 1.2, 2 over [0, 1] with 2 bins: floor 0 0 1 (2 clamps to 1)
    const bins = try fs.histogram(testing.allocator, &.{ 0, 0.3, 0.6, 1.0 }, 2);
    defer testing.allocator.free(bins);
    try testing.expectEqual(@as(u64, 2), bins[0].count);
    try testing.expectEqual(@as(u64, 2), bins[1].count);
}

// ── xirr family ─────────────────────────────────────────────────────────────

// 2020-01-01 -> 2024-01-01 is 1461 days = exactly 4 years at ACT/365.25, so
// -100 now and 146.41 then have the root 1.1^4 = 1.4641, r = 0.1, in closed form.
const d4 = [_][]const u8{ "2020-01-01", "2024-01-01" };
const f4 = [_]f64{ 100, 0 };
const v4 = [_]f64{ 0, 146.41 };

test "xirr family: a length mismatch of flows or of values is an error" {
    const a = testing.allocator;
    const short = [_]f64{100};
    try testing.expectError(error.LengthMismatch, fs.xirr(a, &d4, &short, &v4, .none, null));
    try testing.expectError(error.LengthMismatch, fs.xirr(a, &d4, &f4, &short, .none, null));
}

test "xirrPrecise: the initial guess, the Newton step and its sign" {
    const a = testing.allocator;
    // wide rate_tol: the first Newton step is returned as it is.
    // From 0.1 (the root) the step is 0; from 0 it is 46.41 / 585.64 = 0.0792466...
    const at_root = try fs.xirrPrecise(a, &d4, &f4, &v4, .none, .{ .initial_guess = 0.1, .rate_tol = 0.5 });
    try near(0.1, at_root, 1e-9);
    const from_zero = try fs.xirrPrecise(a, &d4, &f4, &v4, .none, .{ .initial_guess = 0.0, .rate_tol = 0.5 });
    try near(46.41 / 585.64, from_zero, 1e-12);
}

test "xirrPrecise: a Newton step that leaves the bracket falls back to bisection" {
    const a = testing.allocator;
    // from 9.0 the step lands near -17000, below bracket_lo; a rate_tol of 1e6
    // would accept it if the exit were missing
    const down = try fs.xirrPrecise(a, &d4, &f4, &v4, .none, .{ .initial_guess = 9.0, .rate_tol = 1e6 });
    try near(0.1, down, 1e-8);
    // dates backwards: NPV = -100 + 146.41 (1 + r)^4, root 1 + r = (100 / 146.41)^(1/4);
    // from -0.99 the step lands near +170000, above bracket_hi
    const back = [_][]const u8{ "2024-01-01", "2020-01-01" };
    const up = try fs.xirrPrecise(a, &back, &f4, &v4, .none, .{ .initial_guess = -0.99, .rate_tol = 1e6 });
    try near(std.math.pow(f64, 100.0 / 146.41, 0.25) - 1.0, up, 1e-8);
}

test "xirrPrecise: |NPV| below tol alone stops Newton when rate_tol is null" {
    const a = testing.allocator;
    // Newton from 0 reaches |NPV| < 1 on the third iterate, 0.09903942602...
    const r = try fs.xirrPrecise(a, &d4, &f4, &v4, .none, .{ .initial_guess = 0.0, .tol = 1.0, .rate_tol = null });
    try near(0.09903942602032789, r, 1e-12);
}

test "xirrPrecise: the bisection fallback keeps the rate width" {
    const a = testing.allocator;
    // no Newton step at all: bisection with tol 1e-2 stops on |NPV| alone at
    // 0.10001..., only the rate_tol 1e-9 brings it to the root
    const r = try fs.xirrPrecise(a, &d4, &f4, &v4, .none, .{ .max_newton_iter = 0, .tol = 1e-2, .rate_tol = 1e-9 });
    try near(0.1, r, 1e-9);
}

test "twrDaily: lengths of values, flows and base must agree" {
    const a = testing.allocator;
    try testing.expectError(error.LengthMismatch, fs.twrDaily(a, &.{ 1, 2 }, &.{ 0, 0 }, &.{1}, 0));
}

test "twrDaily: min_value only skips LEADING rows, and base 1e-6 is no base" {
    const a = testing.allocator;
    // row 0 seeds prev = 100; row 1 (50 < min_value 80) is still a return
    const out = try fs.twrDaily(a, &.{ 100, 50, 60 }, &.{ 0, 0, 0 }, &.{ 1, 100, 1e-6 }, 80);
    defer a.free(out);
    try testing.expectEqual(@as(usize, 1), out.len);
    try testing.expectEqual(@as(usize, 1), out[0].row);
    try near(-0.5, out[0].r, 1e-15);
}

// ── core ────────────────────────────────────────────────────────────────────

test "core.mean of nothing is 0" {
    try testing.expectEqual(@as(f64, 0), core.mean(&.{}));
}

test "core.f64lt: NaN is not less than NaN" {
    try testing.expect(!core.f64lt({}, nan, nan));
    try testing.expect(core.f64lt({}, 1, nan));
    try testing.expect(!core.f64lt({}, nan, 1));
}

const cf4 = [_]core.Cashflow{ .{ .t = 0, .cf = -100 }, .{ .t = 1461, .cf = 146.41 } };

test "core.npv and core.dnpv at rate 0 over four years" {
    // sum cf; and -sum(cf * years), years = 1461 / 365.25 = 4 exactly
    try near(46.41, core.npv(&cf4, 0, 0), 1e-12);
    try near(-585.64, core.dnpv(&cf4, 0, 0), 1e-12);
}

test "core.bracketHasRoot: a root exactly on a bound counts, on either side" {
    // NPV(0) = 0 exactly; the other bound is positive
    const lo_zero = [_]core.Cashflow{ .{ .t = 0, .cf = 100 }, .{ .t = 1461, .cf = -100 } };
    try testing.expect(core.bracketHasRoot(&lo_zero, 0, 0.0, 1.0));
    const hi_zero = [_]core.Cashflow{ .{ .t = 0, .cf = -100 }, .{ .t = 1461, .cf = 100 } };
    try testing.expect(core.bracketHasRoot(&hi_zero, 0, -0.5, 0.0));
}

const Fixed = struct {
    vals: []const u64,
    i: usize = 0,
    fn fill(self: *Fixed, buf: []u8) void {
        var k: usize = 0;
        while (k < buf.len) : (k += 8) {
            var tmp: [8]u8 = undefined;
            std.mem.writeInt(u64, &tmp, self.vals[self.i % self.vals.len], .little);
            self.i += 1;
            const n = @min(8, buf.len - k);
            @memcpy(buf[k..][0..n], tmp[0..n]);
        }
    }
};

test "core.gauss is Box-Muller with the cosine" {
    // u = 2^62 * 2^-62... (x >> 11) * 2^-53: x = 2^62 -> 0.25, x = 2^60 -> 0.0625
    var src: Fixed = .{ .vals = &.{ 1 << 62, 1 << 60 } };
    const rnd = std.Random.init(&src, Fixed.fill);
    // sqrt(-2 ln 0.25) * cos(2 pi 0.0625)
    try near(1.5383603298929798, core.gauss(rnd), 1e-12);
}

test "core.levelPow: a zero level is 0 for a positive exponent and 1 otherwise" {
    try testing.expectEqual(@as(f64, 0), core.levelPow(&.{-1}, 2));
    try testing.expectEqual(@as(f64, 1), core.levelPow(&.{-1}, 0));
    try testing.expectEqual(@as(f64, 1), core.levelPow(&.{-1}, -1));
}

test "core.moments: the finite flag sees a NaN or infinity in the vector part and in the tail" {
    try testing.expect(!core.moments(&.{ 1, 2, nan, 4, 5, 6, 7, 8 }).finite);
    try testing.expect(!core.moments(&.{ 1, inf, 3 }).finite);
    try testing.expect(core.moments(&.{ 1, 2, 3 }).finite);
}

test "core.moments: scale is the largest magnitude, also for negative values" {
    try testing.expectEqual(@as(f64, 8), core.moments(&.{ -1, -2, -3, -4, -5, -6, -7, -8 }).scale);
    try testing.expectEqual(@as(f64, 5), core.moments(&.{ -5, -3, -1 }).scale);
}

test "core.moments: one value has mean x and sd 0, not 0/0" {
    const m = core.moments(&.{3.0});
    try testing.expectEqual(@as(f64, 3), m.mean);
    try testing.expectEqual(@as(f64, 0), m.sd);
}

test "core.quantileSelect clamps q into [0, 1]" {
    var a = [_]f64{ 3, 1, 2 };
    try testing.expectEqual(@as(f64, 3), core.quantileSelect(&a, 2.0));
    var b = [_]f64{ 3, 1, 2 };
    try testing.expectEqual(@as(f64, 1), core.quantileSelect(&b, -1.0));
}

test "dayNumber: separators and month range are checked" {
    try testing.expectError(error.BadDate, fs.dayNumber("2020/01-01"));
    try testing.expectError(error.BadDate, fs.dayNumber("2020-01/01"));
    try testing.expectError(error.BadDate, fs.dayNumber("2020-00-10"));
    try testing.expectError(error.BadDate, fs.dayNumber("2020-13-10"));
}

// ── risk, benchmark, series (slice.zig second half) ─────────────────────────

test "varHistoric: confidence below 0 and a non-finite series are NaN" {
    const a = testing.allocator;
    try testing.expect(std.math.isNan(try fs.varHistoric(a, &.{ 0.1, -0.2, 0.3 }, -0.5)));
    // an infinity is not a missing return: it would sort last and leave a finite middle value
    try testing.expect(std.math.isNan(try fs.varHistoric(a, &.{ inf, 0.1, 0.2 }, 0.5)));
    // NaN is one: the median of what is left, 0.15
    try testing.expectApproxEqAbs(@as(f64, -0.15), try fs.varHistoric(a, &.{ nan, 0.1, 0.2 }, 0.5), 1e-15);
}

test "ulcerIndex: -1.5 is not a return; a 2^1100 level is renormalised" {
    try testing.expect(std.math.isNan(fs.ulcerIndex(&.{-1.5})));
    var xs: [1100]f64 = undefined;
    for (&xs) |*x| x.* = 1.0;
    // only gains: the level is always the peak, no drawdown, ulcer 0 (not NaN from inf / inf)
    try testing.expectEqual(@as(f64, 0), fs.ulcerIndex(&xs));
}

test "riskMetrics: infinite ppy, NaN span, span below one day" {
    const a = testing.allocator;
    const r = [_]f64{ 0.01, 0.02 };
    try testing.expect(std.math.isNan((try fs.riskMetrics(a, &r, .{ .periods_per_year = inf })).ann_vol));
    try testing.expect(std.math.isNan((try fs.riskMetrics(a, &r, .{ .span_days = nan })).sharpe));
    // span 0.5 days counts as 1 day: ann = 1.0302^365.25 - 1; sharpe = ann / (std * sqrt(252))
    const row = try fs.riskMetrics(a, &r, .{ .span_days = 0.5 });
    try near(467090.41403079545, row.sharpe, 1e-3);
}

test "beta, rSquared, greeks, trackingRisk, informationRatio: non-finite input is NaN where the arithmetic would be finite" {
    const bc = [_]f64{ 0.01, 0.01 }; // constant benchmark: variance 0, the arithmetic gives 0
    const pn = [_]f64{ nan, 0.02 };
    try testing.expect(std.math.isNan(fs.beta(&pn, &bc)));
    try testing.expect(std.math.isNan(fs.rSquared(&pn, &bc)));
    try testing.expect(std.math.isNan(fs.greeks(&pn, &bc, 252).beta));
    const bn = [_]f64{ nan, 0.01 };
    const pf = [_]f64{ 0.01, 0.02 };
    try testing.expect(std.math.isNan(fs.greeks(&pf, &bn, 252).beta));
    // one period: sd is 0, so the row would be 0 / 0 instead of NaN
    try testing.expect(std.math.isNan(fs.trackingRisk(&.{nan}, &.{0.01}, 252).tracking_error));
    try testing.expect(std.math.isNan(fs.trackingRisk(&.{0.01}, &.{nan}, 252).tracking_error));
    try testing.expect(std.math.isNan(fs.trackingRisk(&.{ 0.01, 0.03 }, &.{ 0, 0 }, inf).tracking_error));
    try testing.expect(std.math.isNan(fs.informationRatio(&.{nan}, &.{0.01})));
    try testing.expect(std.math.isNan(fs.informationRatio(&.{0.01}, &.{nan})));
}

test "trackingRisk: annualised by sqrt(ppy), information ratio by ppy" {
    // active = 0.01, 0.03: m = 0.02, sd = 0.0141421356; te = sd sqrt(252); ir = m 252 / te
    const t = fs.trackingRisk(&.{ 0.01, 0.03 }, &.{ 0, 0 }, 252);
    try near(0.2244994432064365, t.tracking_error, 1e-13);
    try near(22.449944320643645, t.information_ratio, 1e-10);
}

test "benchmarkStats: an infinite ppy is a NaN row" {
    const row = try fs.benchmarkStats(testing.allocator, &.{ 0.01, 0.02 }, &.{ 0.01, -0.02 }, 0.1, 0, inf);
    try testing.expect(std.math.isNan(row.treynor));
}

test "informationRatio: negative one-ulp active spread counts as zero spread" {
    const e = std.math.floatEps(f64);
    const p = [_]f64{ -1.0, -(1.0 + e), -1.0, -(1.0 + e) };
    try testing.expectEqual(@as(f64, 0), fs.informationRatio(&p, &.{ 0, 0, 0, 0 }));
}

test "treynorRatio: non-finite b, rf and non-compoundable p are NaN even at zero beta" {
    try testing.expect(std.math.isNan(fs.treynorRatio(&.{ 0.01, 0.02 }, &.{ nan, 0.01 }, 0)));
    try testing.expect(std.math.isNan(fs.treynorRatio(&.{ 0.01, 0.02 }, &.{ 0.01, 0.02 }, inf)));
    try testing.expect(std.math.isNan(fs.treynorRatio(&.{ -1.5, 0.1 }, &.{ 0.01, 0.01 }, 0)));
}

test "brinsonAttribution: every column length is checked; a missing benchmark return of a held segment is NaN" {
    const a = testing.allocator;
    const two = [_]f64{ 0.5, 0.5 };
    const one = [_]f64{0.5};
    try testing.expectError(error.LengthMismatch, fs.brinsonAttribution(a, &two, &two, &one, &two));
    try testing.expectError(error.LengthMismatch, fs.brinsonAttribution(a, &two, &two, &two, &one));
    const r = try fs.brinsonAttribution(a, &two, &two, &.{ 0.1, 0.1 }, &.{ nan, 0.1 });
    defer a.free(r.rows);
    try testing.expect(std.math.isNan(r.rows[0].allocation));
}

test "cumulativeReturns / drawdownSeries: infinity is NaN, exactly -1 is a total loss" {
    const a = testing.allocator;
    const c = try fs.cumulativeReturns(a, &.{ 0.1, inf, 0.1 });
    defer a.free(c);
    try near(0.1, c[0], 1e-15);
    try testing.expect(std.math.isNan(c[1]));
    const w = try fs.cumulativeReturns(a, &.{-1});
    defer a.free(w);
    try testing.expectEqual(@as(f64, -1), w[0]);
    const d = try fs.drawdownSeries(a, &.{ 0.1, inf });
    defer a.free(d);
    try testing.expect(std.math.isNan(d[1]));
    const d1 = try fs.drawdownSeries(a, &.{-1});
    defer a.free(d1);
    try testing.expectEqual(@as(f64, -1), d1[0]);
}

test "drawdownEpisodes: a negative level is a missing price; top_n caps the result" {
    const a = testing.allocator;
    const dates = [_][]const u8{ "2020-01-01", "2020-01-02", "2020-01-03", "2020-01-04", "2020-01-05", "2020-01-06" };
    // 100, (-5 missing), 50, 100 recovers: one episode, depth -0.5, trough row 2
    const eps = try fs.drawdownEpisodes(a, dates[0..4], &.{ 100, -5, 50, 100 }, 5);
    defer a.free(eps);
    try testing.expectEqual(@as(usize, 1), eps.len);
    try testing.expectEqual(@as(usize, 2), eps[0].trough_i);
    try near(-0.5, eps[0].depth, 1e-15);
    // two episodes (-0.1 and -0.5); top_n = 1 keeps the deeper one only
    const two = try fs.drawdownEpisodes(a, &dates, &.{ 100, 90, 100, 50, 100, 100 }, 1);
    defer a.free(two);
    try testing.expectEqual(@as(usize, 1), two.len);
    try near(-0.5, two[0].depth, 1e-15);
}

test "periodStats: every field is its own function's value" {
    const xs = [_]f64{ 0.02, 0.03, -0.01, 0.05, -0.04, -0.02, -0.03, 0.01 };
    const r = fs.periodStats(&xs, 252, 0.02);
    try testing.expectEqual(fs.totalReturn(&xs), r.total_return);
    try testing.expectEqual(fs.cagrPeriods(&xs, 252), r.cagr);
    try testing.expectEqual(fs.geometricMean(&xs), r.geometric_mean);
    try testing.expectEqual(fs.sharpeRatio(&xs, 0.02, 252), r.sharpe);
    try testing.expectEqual(fs.sortinoRatio(&xs, 0.02, 252), r.sortino);
    try testing.expectEqual(fs.calmarRatio(&xs, 252), r.calmar);
    try testing.expectEqual(fs.gainToPain(&xs), r.gain_to_pain);
    try testing.expectEqual(fs.recoveryFactor(&xs), r.recovery_factor);
    try testing.expectEqual(fs.bestReturn(&xs), r.best);
    try testing.expectEqual(fs.worstReturn(&xs), r.worst);
    try testing.expectEqual(fs.avgWin(&xs), r.avg_win);
    try testing.expectEqual(fs.avgLoss(&xs), r.avg_loss);
    try testing.expectEqual(fs.maxConsecutiveWins(&xs), r.max_consec_wins);
    try testing.expectEqual(fs.maxConsecutiveLosses(&xs), r.max_consec_losses);
    try testing.expectEqual(fs.stability(&xs), r.stability);
    // the wiring would not be seen if two neighbours had the same value here
    try testing.expect(r.cagr != r.total_return and r.geometric_mean != r.total_return);
    try testing.expect(r.gain_to_pain != r.recovery_factor and r.best != r.worst);
    try testing.expect(r.avg_win != r.avg_loss and r.max_consec_wins != r.max_consec_losses);
    try testing.expect(r.stability != r.total_return);
}

test "monteCarlo: months round, 1/12 exponent, vol / sqrt 12, paths floor 1, undefined inputs" {
    const a = testing.allocator;
    // 0.1333.. years * 12 = 1.6 months: round = 2, floor would be 1
    const r2 = try fs.monteCarlo(a, .{ .start = 100, .mu_ann = 0, .vol_ann = 0, .monthly = 0, .years = 0.13333333, .paths = 1 });
    defer a.free(r2);
    try testing.expectEqual(@as(usize, 3), r2.len);
    // no noise: 100 * 1.1 after twelve months of (1.1)^(1/12)
    const det = try fs.monteCarlo(a, .{ .start = 100, .mu_ann = 0.1, .vol_ann = 0, .monthly = 0, .years = 1, .paths = 1 });
    defer a.free(det);
    try near(110.0, det[12].p50, 1e-9);
    // one month of pure noise, mu 0: v = 100 (1 + sig Z), sig = vol / sqrt 12; p90 - p10 = 2 * 1.2815515655 * sig * 100
    const noisy = try fs.monteCarlo(a, .{ .start = 100, .mu_ann = 0, .vol_ann = 0.2, .monthly = 0, .years = 1.0 / 12.0, .paths = 20001 });
    defer a.free(noisy);
    const sig = 0.2 / @sqrt(12.0);
    try near(2.0 * 1.2815515655446004 * sig * 100.0, noisy[1].p90 - noisy[1].p10, 0.03 * 2.0 * 1.2815515655446004 * sig * 100.0);
    try near(100.0, noisy[1].p50, 0.3); // the median, not the 60th percentile (+1.46)
    // paths = 0 still runs one path
    const zero = try fs.monteCarlo(a, .{ .start = 100, .mu_ann = 0, .vol_ann = 0, .monthly = 0, .years = 0, .paths = 0 });
    defer a.free(zero);
    try testing.expectEqual(@as(f64, 100), zero[0].p50);
    // undefined: each non-finite parameter, and mu_ann = -1
    const bad = [_]fs.MonteCarloSpec{
        .{ .start = 100, .mu_ann = inf, .vol_ann = 0, .monthly = 0, .years = 1, .paths = 2 },
        .{ .start = 100, .mu_ann = 0, .vol_ann = inf, .monthly = 0, .years = 1, .paths = 2 },
        .{ .start = 100, .mu_ann = 0, .vol_ann = 0, .monthly = inf, .years = 1, .paths = 2 },
        .{ .start = 100, .mu_ann = -1, .vol_ann = 0, .monthly = 0, .years = 1, .paths = 2 },
    };
    for (bad) |spec| {
        const rows = try fs.monteCarlo(a, spec);
        defer a.free(rows);
        try testing.expect(std.math.isNan(rows[rows.len - 1].p50));
    }
}

// ── calendar.zig ────────────────────────────────────────────────────────────

test "deannualize: an infinite period count is NaN" {
    try testing.expect(std.math.isNan(fs.deannualize(0.1, inf)));
}

test "calendar converters: bad prices are NaN, Into variants check the length" {
    const a = testing.allocator;
    const r = try fs.toReturns(a, &.{ inf, 1, 2 });
    defer a.free(r);
    try testing.expect(std.math.isNan(r[0]));
    const r2 = try fs.toReturns(a, &.{ 1, inf });
    defer a.free(r2);
    try testing.expect(std.math.isNan(r2[0]));
    var out2: [2]f64 = undefined;
    try testing.expectError(error.LengthMismatch, fs.toLogReturnsInto(&out2, &.{ 1, 2 }));
    var out1: [1]f64 = undefined;
    try testing.expectError(error.LengthMismatch, fs.toPriceIndexInto(&out1, &.{ 0.1, 0.1 }, 100));
    try testing.expectError(error.LengthMismatch, fs.rebaseInto(&out1, &.{ 1, 2 }, 100));
}

test "rebase: only a finite first price, value and price give numbers" {
    const a = testing.allocator;
    const r1 = try fs.rebase(a, &.{ inf, 2 }, 100);
    defer a.free(r1);
    try testing.expect(std.math.isNan(r1[1]));
    const r2 = try fs.rebase(a, &.{ 1, 2 }, inf);
    defer a.free(r2);
    try testing.expect(std.math.isNan(r2[0]) and std.math.isNan(r2[1]));
    const r3 = try fs.rebase(a, &.{ 1, inf }, 100);
    defer a.free(r3);
    try testing.expectEqual(@as(f64, 100), r3[0]);
    try testing.expect(std.math.isNan(r3[1]));
}

test "monthly statistics: no winning, no losing or only flat months answer 0, not 0/0" {
    const d = [_][]const u8{ "2020-01-15", "2020-02-15" };
    try testing.expectEqual(@as(f64, 0), fs.avgUpMonth(&d, &.{ -0.01, -0.02 }));
    try testing.expectEqual(@as(f64, 0), fs.avgDownMonth(&d, &.{ 0.01, 0.02 }));
    try testing.expectEqual(@as(f64, 0), fs.winQuarter(&d, &.{ 0, 0 }));
}

test "gainToPainMonthly: an infinite return is NaN, not a +inf win" {
    try testing.expect(std.math.isNan(fs.gainToPainMonthly(&.{"2020-01-15"}, &.{inf})));
}

// ── calendar.zig: converters, windows, resampling, extras ───────────────────

test "deannualize / toExcessReturns: bad nperiods and overflow are NaN; Into checks the length" {
    const a = testing.allocator;
    try testing.expect(std.math.isNan(fs.deannualize(0.1, -2)));
    try testing.expect(std.math.isNan(fs.deannualize(1e300, 0.001))); // pow overflows
    var short: [1]f64 = undefined;
    try testing.expectError(error.LengthMismatch, fs.toExcessReturnsInto(&short, &.{ 0.1, 0.2 }, 0, null));
    const e = try fs.toExcessReturns(a, &.{0.1}, inf, null);
    defer a.free(e);
    try testing.expect(std.math.isNan(e[0]));
}

test "winsorize: non-finite values, a negative limit, limits that cross are all NaN" {
    const a = testing.allocator;
    const all_nan = struct {
        fn check(v: []const f64) !void {
            for (v) |x| try testing.expect(std.math.isNan(x));
        }
    }.check;
    const w1 = try fs.winsorize(a, &.{ nan, 1, 2 }, 0, 0);
    defer a.free(w1);
    try all_nan(w1);
    const w2 = try fs.winsorize(a, &.{ 1, 2, 3 }, 0, -0.1);
    defer a.free(w2);
    try all_nan(w2);
    const w3 = try fs.winsorize(a, &.{ 1, 2, 3 }, 0, 1); // k_hi = n
    defer a.free(w3);
    try all_nan(w3);
    // n = 4: k_lo = 3, k_hi = 2: the lower clip lies above the upper one
    const w4 = try fs.winsorize(a, &.{ 1, 2, 3, 4 }, 0.75, 0.5);
    defer a.free(w4);
    try all_nan(w4);
}

test "rescale: onto [lo, hi], a constant series and non-finite bounds" {
    const a = testing.allocator;
    const r = try fs.rescale(a, &.{ 1, 2, 3 }, 10, 20);
    defer a.free(r);
    try testing.expectEqual(@as(f64, 10), r[0]);
    try testing.expectEqual(@as(f64, 15), r[1]);
    try testing.expectEqual(@as(f64, 20), r[2]);
    // span overflows f64: measured in halves, still onto [lo, hi]
    const w = try fs.rescale(a, &.{ -1.7e308, 1.7e308 }, 10, 20);
    defer a.free(w);
    try near(10.0, w[0], 1e-9);
    try near(20.0, w[1], 1e-9);
    // a constant series would give hi, a finite number, if the bounds were not checked first
    const c1 = try fs.rescale(a, &.{ 2, 2 }, inf, 5);
    defer a.free(c1);
    try testing.expect(std.math.isNan(c1[0]));
    const c2 = try fs.rescale(a, &.{ 2, 2 }, 0, inf);
    defer a.free(c2);
    try testing.expect(std.math.isNan(c2[0]));
}

test "rolling window of 0 or longer than the series is empty" {
    const a = testing.allocator;
    const ab = try fs.rollAlphaBeta(a, &.{ 0.01, 0.02 }, &.{ 0.01, 0.02 }, 0, 0, 252);
    defer a.free(ab);
    try testing.expectEqual(@as(usize, 0), ab.len);
    const r0 = try fs.rollingCagr(a, &.{ 0.01, 0.02, 0.03 }, 0, 252);
    defer a.free(r0);
    try testing.expectEqual(@as(usize, 0), r0.len);
}

test "resampling Monte Carlo: percentiles of two paths are numpy's linear interpolation" {
    const a = testing.allocator;
    const xs = [_]f64{ -0.05, 0.04, -0.03, 0.06, -0.02, 0.01 };
    var seed: u64 = 1;
    while (seed < 40) : (seed += 1) {
        const d = try fs.montecarloDrawdown(a, &xs, 2, seed);
        if (d.max == d.min) continue;
        const span = d.max - d.min;
        // two sorted values: position q of the interval
        try near(d.min + 0.05 * span, d.p5, 1e-15);
        try near(d.min + 0.25 * span, d.p25, 1e-15);
        try near(d.min + 0.5 * span, d.median, 1e-15);
        try near(d.min + 0.75 * span, d.p75, 1e-15);
        try near(d.min + 0.95 * span, d.p95, 1e-15);
        try near(d.min + 0.5 * span, d.mean, 1e-15);
        try near(span / @sqrt(2.0), d.std, 1e-15); // ddof 1 of two values
        return;
    }
    return error.NoSeedWithTwoDistinctPaths;
}

test "resampling Monte Carlo: limits are inclusive, empty and zero sims are 0, bad ppy and rf are NaN" {
    const a = testing.allocator;
    // sims = max_resample_sims and cells = max_resample_cells are allowed
    const big = try fs.montecarlo(a, &.{0.01}, fs.max_resample_sims, 1, null, null);
    try near(0.01, big.total.median, 1e-15);
    const zeros = try a.alloc(f64, fs.max_resample_cells / 1024);
    defer a.free(zeros);
    @memset(zeros, 0);
    const wide = try fs.montecarlo(a, zeros, 1024, 1, null, null);
    try testing.expectEqual(@as(f64, 0), wide.total.median);
    try testing.expectError(error.TooLarge, fs.montecarlo(a, &.{0.01}, fs.max_resample_sims + 1, 1, null, null));
    // no sims: the optional shares stay null (not 0 / 0)
    const none = try fs.montecarlo(a, &.{ 0.01, -0.02 }, 0, 1, -0.1, 0.1);
    try testing.expectEqual(@as(?f64, null), none.bust_probability);
    try testing.expectEqual(@as(?f64, null), none.goal_probability);
    // a non-finite series: only the asked-for shares are NaN
    const nf = try fs.montecarlo(a, &.{nan}, 3, 1, -0.1, null);
    try testing.expect(std.math.isNan(nf.bust_probability.?));
    try testing.expectEqual(@as(?f64, null), nf.goal_probability);
    // bad ppy / rf answer NaN even for an empty series (which would be 0)
    try testing.expect(std.math.isNan((try fs.montecarloCagr(a, &.{}, 5, 1, 0)).median));
    try testing.expect(std.math.isNan((try fs.montecarloSharpe(a, &.{}, 5, 1, 0, 0)).median));
    try testing.expect(std.math.isNan((try fs.montecarloSharpe(a, &.{}, 5, 1, inf, 252)).median));
    try testing.expect(std.math.isNan((try fs.montecarloSharpeBootstrap(a, &.{}, 5, 1, 0, 0)).median));
    try testing.expect(std.math.isNan((try fs.montecarloSharpeBootstrap(a, &.{}, 5, 1, inf, 252)).median));
    // zero sims: all 0, not NaN
    const s0 = try fs.montecarloSharpe(a, &.{ 0.1, 0.2, 0.3 }, 0, 1, 0, 252);
    try testing.expectEqual(@as(f64, 0), s0.median);
}

test "montecarloSharpe: only paths with a spread are counted" {
    const a = testing.allocator;
    // dropping the first return leaves {0.5, 0.5, 1} (Sharpe (2/3) / 0.288675 = 2.3094)
    // or {0.5, 0.5, 0.5} (exactly no spread: skipped); never anything else
    const d = try fs.montecarloSharpe(a, &.{ 0.5, 0.5, 0.5, 1.0 }, 30, 7, 0, 1);
    try near(2.3094010767585033, d.min, 1e-12);
    try near(2.3094010767585033, d.max, 1e-12);
}

test "alphaBeta / excessSharpe / battingAverage / betaFragility: non-finite input is NaN where the arithmetic would be finite" {
    const a = testing.allocator;
    const bc = [_]f64{ 0.01, 0.01, 0.01 };
    const pn = [_]f64{ nan, 0.02, 0.03 };
    try testing.expect(std.math.isNan(fs.alphaBeta(&pn, &bc, 0, 252).beta));
    const pf = [_]f64{ 0.01, 0.02, 0.03 };
    try testing.expect(std.math.isNan(fs.alphaBeta(&pf, &.{ nan, 0.01, 0.02 }, 0, 252).beta));
    try testing.expect(std.math.isNan(fs.alphaBeta(&pf, &.{ 0.01, 0.02, 0.03 }, -1, 252).beta));
    // alpha overflows: pow(1.5, 1e4)
    try testing.expect(std.math.isNan(fs.jensenAlpha(&.{ 0.5, 0.6 }, &.{ 0.01, 0.02 }, 0, 1e4)));
    try testing.expect(std.math.isNan(fs.excessSharpe(&.{nan}, &.{0.1})));
    try testing.expect(std.math.isNan(fs.excessSharpe(&.{0.1}, &.{nan})));
    const e = std.math.floatEps(f64);
    try testing.expectEqual(@as(f64, 0), fs.excessSharpe(&.{ -1.0, -(1.0 + e), -1.0, -(1.0 + e) }, &.{ 0, 0, 0, 0 }));
    try testing.expectEqual(@as(f64, 0), fs.excessSharpe(&.{ 0, 0 }, &.{ 0, 0 }));
    const bat = fs.battingAverage(&.{ 0.1, 0.2 }, &.{ nan, 0.1 });
    try testing.expect(std.math.isNan(bat.all) and std.math.isNan(bat.up) and std.math.isNan(bat.down));
    // index 1 is neither lowest, middle nor highest benchmark period
    try testing.expect(std.math.isNan(try fs.betaFragilityHeuristic(a, &.{ 0.1, nan, 0.3, 0.4, 0.5 }, &.{ 1, 2, 3, 4, 5 })));
}

test "gpdVarEs and gpdRiskEstimates: guards, loss counting and the threshold ladder" {
    const a = testing.allocator;
    try testing.expect(std.math.isNan(fs.gpdVarEs(0.2, 0.1, 0.3, 0, 5, 0.01).var_estimate));
    try testing.expect(std.math.isNan(fs.gpdVarEs(0.2, 0.1, 0.3, 5, 0, 0.01).var_estimate));
    // the excesses over 0.2 are 0.01 .. 0.05 (the tie at 0.2 is none): a thin tail, so the
    // exponential, shape 0, scale = their mean 0.03; VaR = u - scale ln(p n / n_exceed)
    // with n = 10 ALL returns and n_exceed = 5
    const xs = [_]f64{ -0.2, -0.21, -0.22, -0.23, -0.24, -0.25, 0, 0, 0, 0 };
    const g = try fs.gpdRiskEstimates(a, &xs, 0.05);
    try testing.expectEqual(@as(f64, 0.2), g.threshold);
    try testing.expectEqual(@as(f64, 0), g.shape);
    try near(0.03, g.scale, 1e-12);
    try near(0.2 - 0.03 * @log(0.1), g.var_estimate, 1e-12);
    // a probability above the share of losses (6 of 10) has no tail estimate: five zeros
    const none = try fs.gpdRiskEstimates(a, &xs, 0.61);
    try testing.expectEqual(@as(f64, 0), none.threshold);
    try testing.expectEqual(@as(f64, 0), none.var_estimate);
    // and neither have fewer than three returns
    const two = try fs.gpdRiskEstimates(a, &.{ -0.3, -0.4 }, 0.05);
    try testing.expectEqual(@as(f64, 0), two.threshold);
    // losses of 1e-5 .. 2e-5: the ladder 0.2 / 2^k must go down to 0.2 / 2^14, the first
    // rung two of them reach (below 1e-3, where a shorter ladder would stop)
    const tiny = try fs.gpdRiskEstimates(a, &.{ -1e-5, -2e-5, -1.5e-5 }, 0.05);
    try testing.expectEqual(@as(f64, 0.2 / 16384.0), tiny.threshold);
}

test "conditionalDrawdownAtRisk, lambdaFromSpan, ewmaVolatility" {
    const a = testing.allocator;
    var xs: [1100]f64 = undefined;
    for (&xs) |*x| x.* = 1.0;
    // only gains: no drawdown, 0 (not NaN from inf / inf)
    try near(0.0, try fs.conditionalDrawdownAtRisk(a, &xs, 0.95), 0);
    try testing.expect(std.math.isNan(fs.lambdaFromSpan(inf)));
    try testing.expectEqual(@as(f64, 0), fs.lambdaFromSpan(1));
    const v = try fs.ewmaVolatility(a, &.{ 0.01, 0.02 }, -0.5, 252);
    defer a.free(v);
    try testing.expect(std.math.isNan(v[0]) and std.math.isNan(v[1]));
}

// ── ratios.zig ──────────────────────────────────────────────────────────────

test "ulcerPerformanceIndex / serenityIndex: empty is 0 whatever rf is" {
    try testing.expectEqual(@as(f64, 0), fs.ulcerPerformanceIndex(&.{}, -0.1));
    try testing.expectEqual(@as(f64, 0), try fs.serenityIndex(testing.allocator, &.{}, -0.1));
}

test "serenityIndex: a 2^1100 level is renormalised; a one-ulp spread is no spread" {
    const a = testing.allocator;
    var xs: [1100]f64 = undefined;
    for (&xs, 0..) |*x, i| x.* = 1.0 + 0.001 * @as(f64, @floatFromInt(i % 2)); // some spread
    // only gains: ulcer 0, so the zero-denominator convention gives +inf for a positive numerator
    // (an unrenormalised level / peak is inf / inf = NaN, a half-renormalised one a fake drawdown)
    try testing.expectEqual(inf, try fs.serenityIndex(a, &xs, 0));
    // losses with a spread of one ulp: the spread counts as zero and the numerator is
    // negative, so 0; a live denominator (ulcer * cvar / 1e-16) would give a small negative number
    const e = std.math.floatEps(f64);
    try testing.expectEqual(@as(f64, 0), try fs.serenityIndex(a, &.{ -0.5, -0.5 - e, -0.5, -0.5 - e }, 0));
}

test "commonSenseRatio: a zero tail ratio times an infinite profit factor is 0, not NaN" {
    var xs: [61]f64 = undefined;
    @memset(&xs, 0);
    xs[60] = 0.1;
    try testing.expectEqual(@as(f64, 0), try fs.commonSenseRatio(testing.allocator, &xs));
}

test "rar: guards and the renormalised product" {
    // below -1 but above -1.5 with a negative rf: the excess factor is positive, only compoundable stops it
    try testing.expect(std.math.isNan(fs.rar(&.{-1.2}, -0.5, 1)));
    // bad ppy: NaN even for an empty series
    try testing.expect(std.math.isNan(fs.rar(&.{}, 0, 0)));
    // a negative excess factor 1 + x - rf_p = -0.5
    try testing.expect(std.math.isNan(fs.rar(&.{-0.5}, 1.0, 1)));
    // 2^1100 over 1100 periods, ppy 1: cagr = 2^(1100 / 1100) - 1 = 1, exposure 1
    var xs: [1100]f64 = undefined;
    for (&xs) |*x| x.* = 1.0;
    try near(1.0, fs.rar(&xs, 0, 1), 1e-12);
    // one factor that overflows the product ends the loop with +inf; the -1 after it must not matter
    try testing.expectEqual(inf, fs.rar(&.{ 0x1p499, 1.7e308, -1 }, 0, 1));
    // a total loss after a huge level is -1 (0 * 2^(e g) would be 0 * inf)
    var ys: [1101]f64 = undefined;
    for (ys[0..1100]) |*x| x.* = 1.0;
    ys[1100] = -1.0;
    try testing.expectEqual(@as(f64, -1), fs.rar(&ys, 0, 1e6));
}

test "outliers: a NaN quantile selects nothing" {
    const o = try fs.outliers(testing.allocator, &.{ 1, 2, 3 }, nan);
    defer testing.allocator.free(o);
    try testing.expectEqual(@as(usize, 0), o.len);
}

test "autocorrPenalty: a constant lead has no correlation, penalty 1" {
    // xs[0..3] is constant (saa = 0), xs[1..4] is not
    try testing.expectEqual(@as(f64, 1), fs.autocorrPenalty(&.{ 0.1, 0.1, 0.1, 0.2 }));
}

test "skewSample / kurtosisSample: one-ulp and zero spread are flat" {
    const e = std.math.floatEps(f64);
    try testing.expectEqual(@as(f64, 0), fs.skewSample(&.{ 1.0, 1.0, 1.0, 1.0 + e }));
    try testing.expectEqual(@as(f64, 0), fs.kurtosisSample(&.{ 1.0, 1.0, 1.0, 1.0, 1.0 + e }));
    // all zeros: sd 0 and scale 0, so `sd <= 0` must hold (a strict < would call it not flat: G2 = 6 (n-1) / ((n-2)(n-3)))
    try testing.expectEqual(@as(f64, 0), fs.kurtosisSample(&.{ 0, 0, 0, 0, 0 }));
}

test "expectedMaxSharpe and deflatedSharpeRatio: infinite spread and one period are NaN" {
    try testing.expect(std.math.isNan(fs.expectedMaxSharpe(10, inf)));
    try testing.expect(std.math.isNan(fs.deflatedSharpeRatio(&.{0.01}, &.{ 1, 2, 3 }, 0, 252)));
}

test "hurstExponent: a negative series with one-ulp noise has no spread, so no exponent" {
    const e = std.math.floatEps(f64);
    var xs: [64]f64 = undefined;
    var state: u32 = 12345;
    for (&xs) |*x| {
        state = state *% 1664525 +% 1013904223;
        x.* = if ((state >> 16) & 1 == 0) -1.0 else -1.0 - e;
    }
    try testing.expectEqual(@as(f64, 0), fs.hurstExponent(&xs));
}

test "probMom: overflowing spread is NaN; a negative one-ulp spread is a sure loss" {
    try testing.expect(std.math.isNan(fs.probMom(&.{ 1e200, -1e200 }, &.{ 0, 0 })));
    const e = std.math.floatEps(f64);
    // active return -1 or -1 - ulp: zero spread to rounding, mean < 0: exactly 0, not a t-CDF tail value
    try testing.expectEqual(@as(f64, 0), fs.probMom(&.{ -1.0, -1.0 - e, -1.0, -1.0 - e }, &.{ 0, 0, 0, 0 }));
}

test "pctRank accepts exactly max_rank_work comparisons; riskOfRuin guards" {
    const a = testing.allocator;
    const n: usize = 16384; // n * min(window, n) = 2^28
    const prices = try a.alloc(f64, n);
    defer a.free(prices);
    for (prices, 0..) |*p, i| p.* = @floatFromInt(i % 97);
    const r = try fs.pctRank(a, prices, n);
    a.free(r);
    try testing.expect(std.math.isNan(fs.riskOfRuin(nan, 0)));
    try testing.expect(std.math.isNan(fs.riskOfRuin(-0.5, nan)));
    try testing.expectEqual(@as(f64, 0), fs.riskOfRuin(2, 2));
}

test "factor: a shape with no cells is answered at once, whatever periods or factors say" {
    const a = testing.allocator;
    // no assets and no factors: nothing to compute for 2^60 periods (the early return in exposuresInto;
    // without it the empty loop is optimised away, so that guard is cost-only)
    const e1 = try fs.computeExposures(a, .{ .periods = 1 << 60, .assets = 0, .factors = 0 }, &.{}, &.{});
    a.free(e1);
    // factors = max_output_cells exactly is allowed when there are no periods (the cap is `>`)
    const e2 = try fs.computeExposures(a, .{ .periods = 0, .assets = 0, .factors = 1 << 28 }, &.{}, &.{});
    a.free(e2);
}

test "evarGaussian: a non-finite mean or std is NaN" {
    try testing.expect(std.math.isNan(fs.evarGaussian(inf, 1, 0.95)));
    try testing.expect(std.math.isNan(fs.evarGaussian(0, inf, 0.95)));
}

test "capture family: non-compoundable input is NaN, a flat benchmark or no up and down period is 0" {
    const a = testing.allocator;
    // b contains -2: its two-period level is -1.01, which is a number if the series is not checked
    try testing.expect(std.math.isNan(fs.capture(&.{ 0.01, 0.02 }, &.{ -2, 0.01 }, 2)));
    // flat benchmark: its CAGR is 0, so the capture is 0, not p / 0
    try testing.expectEqual(@as(f64, 0), fs.capture(&.{ 0.01, 0.02 }, &.{ 0, 0 }, 2));
    // p has a -200 % period inside the benchmark's up period: finite arithmetic, but no return
    const p = [_]f64{ -2, 0.1, 0.2 };
    const b = [_]f64{ 0.01, -0.01, 0.02 };
    try testing.expect(std.math.isNan(try fs.upCapture(a, &p, &b, 2)));
    try testing.expect(std.math.isNan(try fs.downCapture(a, &p, &b, 2)));
    try testing.expect(std.math.isNan(try fs.upDownCapture(a, &p, &b, 2)));
    const roll = try fs.rollUpDownCapture(a, &p, &b, 2, 2);
    defer a.free(roll);
    for (roll) |v| try testing.expect(std.math.isNan(v));
    // no down period and no up capture: 0 (not 0 / 0, not +inf)
    try testing.expectEqual(@as(f64, 0), try fs.upDownCapture(a, &.{ 0, 0 }, &.{ 0.01, 0.01 }, 2));
}

fn sumOf(w: []const f64) f64 {
    var s: f64 = 0;
    for (w) |x| s += x;
    return s;
}

test "resampleReturns: bootstrap draws with replacement, and a NaN in the series makes every trial NaN" {
    const a = testing.allocator;
    const nanr = try fs.resampleReturns(a, &.{ nan, 0.1 }, sumOf, 3, 50);
    defer a.free(nanr);
    for (nanr) |v| try testing.expect(std.math.isNan(v));
    // a permutation keeps the sum 6; a draw with replacement from {1, 2, 3} does not always
    const r = try fs.resampleReturns(a, &.{ 1, 2, 3 }, sumOf, 3, 50);
    defer a.free(r);
    var differs = false;
    for (r) |v| if (v != 6) {
        differs = true;
    };
    try testing.expect(differs);
}

test "period statistics compound the rows of a period (1.1 * 1.1 - 1), they do not add them" {
    const d = [_][]const u8{ "2020-01-10", "2020-01-20" };
    try near(0.21, fs.bestPeriod(&d, &.{ 0.1, 0.1 }, .monthly), 1e-15);
    try near(0.21, fs.avgUpMonth(&d, &.{ 0.1, 0.1 }), 1e-15);
}

test "cagrPeriods: an infinite ppy is NaN even for an empty series" {
    try testing.expect(std.math.isNan(fs.cagrPeriods(&.{}, inf)));
}

test "twrDaily: leading rows below min_value are skipped and do not seed" {
    const a = testing.allocator;
    const out = try fs.twrDaily(a, &.{ 10, 100, 110 }, &.{ 0, 0, 0 }, &.{ 1, 1, 100 }, 50);
    defer a.free(out);
    try testing.expectEqual(@as(usize, 1), out.len);
    try testing.expectEqual(@as(usize, 2), out[0].row);
    try near(0.1, out[0].r, 1e-15);
}
