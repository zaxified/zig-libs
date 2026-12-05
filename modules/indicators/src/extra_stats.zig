// SPDX-License-Identifier: MIT
//! Statistics beyond TA-Lib: ZSCORE, SKEW, ENTROPY, MAD (median absolute deviation),
//! STDERR, UI (Ulcer Index), VOLATILITY (annualised), LOG_RETURN, PERCENT_RETURN.
//!
//! Definitions (the formula each one follows, so a reader can check the code against it):
//!
//!   - ZSCORE(p, std, ddof): `(x - mean) / (std * sd)` over the last `p` bars, `sd` with divisor
//!     `p - ddof` (ddof 1, the sample deviation, is pandas-ta's `zscore`; ddof 0 the population one).
//!   - SKEW(p): the adjusted Fisher-Pearson coefficient `G1 = sqrt(n(n-1))/(n-2) * m3 / m2^1.5`
//!     (pandas `rolling().skew()`, Excel `SKEW`), moments about the window mean with divisor n.
//!   - ENTROPY(p, base, mode): pandas-ta's `entropy` (default `.per_bar`): every bar is normalised by the sum of
//!     its own trailing window, `q_j = x_j / sum(x[j-p+1..j])`, and `-q_j ln q_j / ln base` is summed over the
//!     last `p` bars (lookback `2 (p - 1)`; not a distribution, but the reference). `.window` is Shannon's
//!     entropy of ONE window normalised to a distribution (lookback `p - 1`, values must be >= 0). `0 ln 0` is
//!     0; pandas-ta's NaN there is an artifact of `0 * log(0)`, an all-zero window answers NaN.
//!   - MAD(p, kind): pandas-ta's `mad` (default `.mean`): the MEAN absolute deviation about the window mean
//!     (the same value as AVGDEV); `.median` is the median of `|x - median(window)|` (robust spread). A NaN in
//!     the window answers NaN.
//!   - STDERR(p): population deviation over `sqrt(p)` (tulipindicators' `stderr`).
//!   - UI(p): Martin's Ulcer Index as pandas-ta computes it: `100 (x - max(window)) / max(window)`
//!     squared per bar, `sqrt(mean of the last p such terms)`, lookback `2 (p - 1)`.
//!   - VOLATILITY(p, annual): population deviation of the last `p` simple returns `x[i]/x[i-1] - 1`
//!     times `sqrt(annual)` (tulipindicators' `volatility`, `annual` 252).
//!   - LOG_RETURN(length, cumulative): `ln(x[i] / x[i - length])`; cumulative: `ln(x[i] / x[0])`.
//!     PERCENT_RETURN: `x[i] / x[i - length] - 1` (cumulative: against bar 0).
//!
//! A flat window (maximum == minimum) answers NaN for ZSCORE and SKEW (no spread to divide by),
//! so rounding noise in a mean never makes a flat window look like a signal.
//! Every window is recomputed from the bars (two passes, no running sums); the cost per bar is
//! O(period) (MAD O(period log period), UI O(period)).

const std = @import("std");
const core = @import("core.zig");
const K = @import("vs_kit.zig");
const X = @import("xkit.zig");
const th = @import("testhelp.zig");
const Error = core.Error;
const pf = core.pf;
const nan = std.math.nan(f64);

const empty_state = struct {};

fn okPeriodMax(p: usize, lo: usize, hi: usize) Error!void {
    if (p < lo or p > hi) return error.BadParam;
}

/// Window sum, minimum and maximum of the `x` series over bars `first..first+len`.
fn windowStats(src: anytype, first: usize, len: usize) struct { sum: f64, lo: f64, hi: f64 } {
    var s: f64 = 0.0;
    var lo = std.math.inf(f64);
    var hi = -std.math.inf(f64);
    for (0..len) |k| {
        const v = src.at(first + k).x;
        s += v;
        if (v < lo) lo = v;
        if (v > hi) hi = v;
    }
    return .{ .sum = s, .lo = lo, .hi = hi };
}

// ── ZSCORE ──────────────────────────────────────────────────────────────────

pub const ZscoreParams = struct {
    period: usize = 30,
    /// Multiplier of the deviation (pandas-ta `std`).
    std: f64 = 1.0,
    /// Divisor offset of the variance: 1 sample, 0 population.
    ddof: usize = 1,
};

const ZscoreImpl = struct {
    pub const Params = ZscoreParams;
    pub const State = empty_state;
    pub const windowed = true;
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 2);
        if (p.ddof > 1) return error.BadParam;
        if (!(p.std > 0.0 and std.math.isFinite(p.std))) return error.BadParam;
    }
    pub fn ringLen(p: Params) usize {
        return p.period;
    }
    pub fn lookback(p: Params) usize {
        return p.period - 1;
    }
    pub fn init(_: Params) Error!State {
        return .{};
    }
    pub fn step(_: *State, p: Params, src: anytype, n: usize, b: K.X(f64)) ?f64 {
        if (n + 1 < p.period) return null;
        const first = n + 1 - p.period;
        const w = windowStats(src, first, p.period);
        if (w.hi == w.lo) return nan;
        const mean = w.sum / pf(p.period);
        var m2: f64 = 0.0;
        for (0..p.period) |k| {
            const d = src.at(first + k).x - mean;
            m2 += d * d;
        }
        const sd = @sqrt(m2 / pf(p.period - p.ddof));
        return (b.x - mean) / (p.std * sd);
    }
};
pub const ZscoreCore = X.Core(K.X, ZscoreImpl);

// ── SKEW ────────────────────────────────────────────────────────────────────

pub const SkewParams = struct { period: usize = 30 };

const SkewImpl = struct {
    pub const Params = SkewParams;
    pub const State = empty_state;
    pub const windowed = true;
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 3);
    }
    pub fn ringLen(p: Params) usize {
        return p.period;
    }
    pub fn lookback(p: Params) usize {
        return p.period - 1;
    }
    pub fn init(_: Params) Error!State {
        return .{};
    }
    pub fn step(_: *State, p: Params, src: anytype, n: usize, _: K.X(f64)) ?f64 {
        if (n + 1 < p.period) return null;
        const first = n + 1 - p.period;
        const w = windowStats(src, first, p.period);
        if (w.hi == w.lo) return nan;
        const cnt = pf(p.period);
        const mean = w.sum / cnt;
        var m2: f64 = 0.0;
        var m3: f64 = 0.0;
        for (0..p.period) |k| {
            const d = src.at(first + k).x - mean;
            m2 += d * d;
            m3 += d * d * d;
        }
        m2 /= cnt;
        m3 /= cnt;
        return @sqrt(cnt * (cnt - 1.0)) / (cnt - 2.0) * (m3 / (m2 * @sqrt(m2)));
    }
};
pub const SkewCore = X.Core(K.X, SkewImpl);

// ── ENTROPY ─────────────────────────────────────────────────────────────────

/// How the window is turned into a distribution.
pub const EntropyMode = enum {
    /// pandas-ta `entropy`: every bar `j` is normalised by the sum of ITS trailing window of `period` bars
    /// (`p_j = x_j / sum(x[j-period+1..j])`), the terms `-p_j ln p_j` are summed over the last `period` bars.
    /// Lookback `2 (period - 1)`.
    per_bar,
    /// One window normalised to a distribution, `p_k = x_k / sum(window)`: Shannon's entropy of the window.
    /// Lookback `period - 1`; a negative value or an all-zero window answers NaN.
    window,
};

pub const EntropyParams = struct {
    period: usize = 10,
    /// Logarithm base (pandas-ta `base`): 2 gives bits.
    base: f64 = 2.0,
    mode: EntropyMode = .per_bar,
};

const EntropyImpl = struct {
    pub const Params = EntropyParams;
    pub const State = empty_state;
    pub const windowed = true;
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 2);
        if (!(p.base > 0.0 and p.base != 1.0 and std.math.isFinite(p.base))) return error.BadParam;
    }
    pub fn ringLen(p: Params) usize {
        return switch (p.mode) {
            .per_bar => 2 * p.period - 1,
            .window => p.period,
        };
    }
    pub fn lookback(p: Params) usize {
        return switch (p.mode) {
            .per_bar => 2 * (p.period - 1),
            .window => p.period - 1,
        };
    }
    pub fn init(_: Params) Error!State {
        return .{};
    }
    /// `-q ln q / ln base` for a probability `q`; `0 ln 0` is taken as 0 (the limit), a negative or NaN `q` is NaN.
    fn term(q: f64, base: f64) f64 {
        if (q > 0.0) return -q * @log(q) / @log(base);
        if (q == 0.0) return 0.0;
        return nan;
    }
    pub fn step(_: *State, p: Params, src: anytype, n: usize, _: K.X(f64)) ?f64 {
        if (n < lookback(p)) return null;
        const per = p.period;
        switch (p.mode) {
            .window => {
                const first = n + 1 - per;
                var total: f64 = 0.0;
                for (0..per) |k| {
                    const v = src.at(first + k).x;
                    if (!(v >= 0.0)) return nan; // negative or NaN
                    total += v;
                }
                if (!(total > 0.0)) return nan;
                var h: f64 = 0.0;
                for (0..per) |k| h += term(src.at(first + k).x / total, p.base);
                return h;
            },
            .per_bar => {
                // window sums S_j for the bars j = n-per+1 .. n, each over x[j-per+1 .. j], by a sliding sum
                const base0 = n + 2 - 2 * per; // first bar of the earliest window
                var sum: f64 = 0.0;
                for (0..per) |k| sum += src.at(base0 + k).x;
                var h: f64 = 0.0;
                var j = n + 1 - per;
                while (true) {
                    if (sum == 0.0) return nan;
                    h += term(src.at(j).x / sum, p.base);
                    if (j == n) break;
                    sum += src.at(j + 1).x - src.at(j + 1 - per).x;
                    j += 1;
                }
                return h;
            },
        }
    }
};
pub const EntropyCore = X.Core(K.X, EntropyImpl);

// ── MAD (mean or median absolute deviation) ─────────────────────────────────────────

pub const MadKind = enum {
    /// Mean absolute deviation about the window mean (pandas-ta `mad`).
    mean,
    /// Median absolute deviation about the window median.
    median,
};

pub const MadParams = struct { period: usize = 30, kind: MadKind = .mean };

const MadImpl = struct {
    pub const Params = MadParams;
    pub const State = struct { sc: []f64 = &.{} };
    pub const windowed = true;
    pub fn validate(p: Params) Error!void {
        try okPeriodMax(p.period, 2, 10000);
    }
    pub fn ringLen(p: Params) usize {
        return p.period;
    }
    pub fn scratchLen(p: Params) usize {
        return p.period;
    }
    pub fn lookback(p: Params) usize {
        return p.period - 1;
    }
    pub fn init(_: Params, scratch: []f64) Error!State {
        return .{ .sc = scratch };
    }
    pub fn step(s: *State, p: Params, src: anytype, n: usize, _: K.X(f64)) ?f64 {
        if (n + 1 < p.period) return null;
        const first = n + 1 - p.period;
        if (p.kind == .mean) {
            var sum: f64 = 0.0;
            for (0..p.period) |k| sum += src.at(first + k).x;
            const mean = sum / pf(p.period);
            var dev: f64 = 0.0;
            for (0..p.period) |k| dev += @abs(src.at(first + k).x - mean);
            return dev / pf(p.period);
        }
        const buf = s.sc[0..p.period];
        for (buf, 0..) |*d, k| {
            const v = src.at(first + k).x;
            if (!std.math.isFinite(v)) return nan; // inf - inf would put a NaN into the sort
            d.* = v;
        }
        X.sortAsc(buf);
        const med = X.medianSorted(buf);
        for (buf) |*d| d.* = @abs(d.* - med);
        X.sortAsc(buf);
        return X.medianSorted(buf);
    }
};
pub const MadCore = X.CoreScratch(K.X, MadImpl);

// ── STDERR ──────────────────────────────────────────────────────────────────

pub const StderrParams = struct { period: usize = 14 };

const StderrImpl = struct {
    pub const Params = StderrParams;
    pub const State = empty_state;
    pub const windowed = true;
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 2);
    }
    pub fn ringLen(p: Params) usize {
        return p.period;
    }
    pub fn lookback(p: Params) usize {
        return p.period - 1;
    }
    pub fn init(_: Params) Error!State {
        return .{};
    }
    pub fn step(_: *State, p: Params, src: anytype, n: usize, _: K.X(f64)) ?f64 {
        if (n + 1 < p.period) return null;
        const first = n + 1 - p.period;
        const w = windowStats(src, first, p.period);
        const cnt = pf(p.period);
        const mean = w.sum / cnt;
        var m2: f64 = 0.0;
        for (0..p.period) |k| {
            const d = src.at(first + k).x - mean;
            m2 += d * d;
        }
        return @sqrt(m2 / cnt) / @sqrt(cnt);
    }
};
pub const StderrCore = X.Core(K.X, StderrImpl);

// ── UI (Ulcer Index) ────────────────────────────────────────────────────────

pub const UiParams = struct { period: usize = 14 };

/// At bar `n` the squared drawdowns of the `p` windows ending at `n - p + 1 .. n`. All of them
/// contain bar `m = n - p + 1`, so a window's maximum is `max(suffix max up to m, prefix max from m)`:
/// the suffix maxima go to the scratch (`sc[k]` = max of bars `m - k .. m`), the prefix maximum runs.
const UiImpl = struct {
    pub const Params = UiParams;
    pub const State = struct { sc: []f64 = &.{} };
    pub const windowed = true;
    pub fn validate(p: Params) Error!void {
        try okPeriodMax(p.period, 2, 10000);
    }
    pub fn ringLen(p: Params) usize {
        return 2 * p.period - 1;
    }
    pub fn scratchLen(p: Params) usize {
        return p.period;
    }
    pub fn lookback(p: Params) usize {
        return 2 * (p.period - 1);
    }
    pub fn init(_: Params, scratch: []f64) Error!State {
        return .{ .sc = scratch };
    }
    pub fn step(s: *State, p: Params, src: anytype, n: usize, _: K.X(f64)) ?f64 {
        if (n < 2 * (p.period - 1)) return null;
        const per = p.period;
        const m = n + 1 - per;
        var run = src.at(m).x;
        s.sc[0] = run;
        for (1..per) |k| {
            const v = src.at(m - k).x;
            if (v > run) run = v;
            s.sc[k] = run;
        }
        var pre = src.at(m).x;
        var acc: f64 = 0.0;
        for (m..n + 1) |j| {
            const v = src.at(j).x;
            if (v > pre) pre = v;
            const sufm = s.sc[n - j];
            const wmax = if (sufm > pre) sufm else pre;
            const d = 100.0 * (v - wmax) / wmax;
            acc += d * d;
        }
        return @sqrt(acc / pf(per));
    }
};
pub const UiCore = X.CoreScratch(K.X, UiImpl);

// ── VOLATILITY ──────────────────────────────────────────────────────────────

pub const VolatilityParams = struct {
    period: usize = 14,
    /// Bars per year, the annualisation factor is its square root.
    annual: f64 = 252.0,
};

const VolatilityImpl = struct {
    pub const Params = VolatilityParams;
    pub const State = empty_state;
    pub const windowed = true;
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 2);
        if (!(p.annual > 0.0 and std.math.isFinite(p.annual))) return error.BadParam;
    }
    pub fn ringLen(p: Params) usize {
        return p.period + 1;
    }
    pub fn lookback(p: Params) usize {
        return p.period;
    }
    pub fn init(_: Params) Error!State {
        return .{};
    }
    pub fn step(_: *State, p: Params, src: anytype, n: usize, _: K.X(f64)) ?f64 {
        if (n < p.period) return null;
        const first = n + 1 - p.period; // first return is x[first] / x[first - 1] - 1
        var sum: f64 = 0.0;
        for (0..p.period) |k| sum += src.at(first + k).x / src.at(first + k - 1).x - 1.0;
        const mean = sum / pf(p.period);
        var m2: f64 = 0.0;
        for (0..p.period) |k| {
            const d = src.at(first + k).x / src.at(first + k - 1).x - 1.0 - mean;
            m2 += d * d;
        }
        return @sqrt(m2 / pf(p.period)) * @sqrt(p.annual);
    }
};
pub const VolatilityCore = X.Core(K.X, VolatilityImpl);

// ── LOG_RETURN / PERCENT_RETURN ─────────────────────────────────────────────

pub const ReturnParams = struct {
    length: usize = 1,
    /// Against bar 0 instead of `length` bars back (lookback 0).
    cumulative: bool = false,
};

fn ReturnImpl(comptime log: bool) type {
    return struct {
        pub const Params = ReturnParams;
        pub const State = struct { first: f64 = 0.0 };
        pub const windowed = true;
        pub fn validate(p: Params) Error!void {
            try core.checkPeriod(p.length, 1);
        }
        pub fn ringLen(p: Params) usize {
            return if (p.cumulative) 0 else p.length + 1;
        }
        pub fn lookback(p: Params) usize {
            return if (p.cumulative) 0 else p.length;
        }
        pub fn init(_: Params) Error!State {
            return .{};
        }
        pub fn step(s: *State, p: Params, src: anytype, n: usize, b: K.X(f64)) ?f64 {
            var base: f64 = undefined;
            if (p.cumulative) {
                if (n == 0) s.first = b.x;
                base = s.first;
            } else {
                if (n < p.length) return null;
                base = src.at(n - p.length).x;
            }
            const r = b.x / base;
            return if (log) @log(r) else r - 1.0;
        }
    };
}
pub const LogReturnCore = X.Core(K.X, ReturnImpl(true));
pub const PercentReturnCore = X.Core(K.X, ReturnImpl(false));

// ── public API ──────────────────────────────────────────────────────────────

pub fn zscoreLookback(p: ZscoreParams) Error!usize {
    try ZscoreCore.validate(p);
    return ZscoreCore.lookback(p);
}
pub fn zscore(comptime T: type, in: []const T, out: []T, p: ZscoreParams) Error!usize {
    return K.batch(T, ZscoreCore, p, .{ .x = in }, .{out});
}
pub fn ZscoreStream(comptime T: type) type {
    return K.SingleStream(T, ZscoreCore);
}
pub fn skewLookback(p: SkewParams) Error!usize {
    try SkewCore.validate(p);
    return SkewCore.lookback(p);
}
pub fn skew(comptime T: type, in: []const T, out: []T, p: SkewParams) Error!usize {
    return K.batch(T, SkewCore, p, .{ .x = in }, .{out});
}
pub fn SkewStream(comptime T: type) type {
    return K.SingleStream(T, SkewCore);
}
pub fn entropyLookback(p: EntropyParams) Error!usize {
    try EntropyCore.validate(p);
    return EntropyCore.lookback(p);
}
pub fn entropy(comptime T: type, in: []const T, out: []T, p: EntropyParams) Error!usize {
    return K.batch(T, EntropyCore, p, .{ .x = in }, .{out});
}
pub fn EntropyStream(comptime T: type) type {
    return K.SingleStream(T, EntropyCore);
}
pub fn madLookback(p: MadParams) Error!usize {
    try MadCore.validate(p);
    return MadCore.lookback(p);
}
pub fn mad(comptime T: type, gpa: std.mem.Allocator, in: []const T, out: []T, p: MadParams) core.AllocError!usize {
    return K.batchScratch(T, MadCore, gpa, p, .{ .x = in }, .{out});
}
pub fn MadStream(comptime T: type) type {
    return K.SingleStream(T, MadCore);
}
pub fn stderrLookback(p: StderrParams) Error!usize {
    try StderrCore.validate(p);
    return StderrCore.lookback(p);
}
pub fn stderr(comptime T: type, in: []const T, out: []T, p: StderrParams) Error!usize {
    return K.batch(T, StderrCore, p, .{ .x = in }, .{out});
}
pub fn StderrStream(comptime T: type) type {
    return K.SingleStream(T, StderrCore);
}
pub fn uiLookback(p: UiParams) Error!usize {
    try UiCore.validate(p);
    return UiCore.lookback(p);
}
pub fn ui(comptime T: type, gpa: std.mem.Allocator, in: []const T, out: []T, p: UiParams) core.AllocError!usize {
    return K.batchScratch(T, UiCore, gpa, p, .{ .x = in }, .{out});
}
pub fn UiStream(comptime T: type) type {
    return K.SingleStream(T, UiCore);
}
pub fn volatilityLookback(p: VolatilityParams) Error!usize {
    try VolatilityCore.validate(p);
    return VolatilityCore.lookback(p);
}
pub fn volatility(comptime T: type, in: []const T, out: []T, p: VolatilityParams) Error!usize {
    return K.batch(T, VolatilityCore, p, .{ .x = in }, .{out});
}
pub fn VolatilityStream(comptime T: type) type {
    return K.SingleStream(T, VolatilityCore);
}
pub fn logReturnLookback(p: ReturnParams) Error!usize {
    try LogReturnCore.validate(p);
    return LogReturnCore.lookback(p);
}
pub fn logReturn(comptime T: type, in: []const T, out: []T, p: ReturnParams) Error!usize {
    return K.batch(T, LogReturnCore, p, .{ .x = in }, .{out});
}
pub fn LogReturnStream(comptime T: type) type {
    return K.SingleStream(T, LogReturnCore);
}
pub fn percentReturnLookback(p: ReturnParams) Error!usize {
    try PercentReturnCore.validate(p);
    return PercentReturnCore.lookback(p);
}
pub fn percentReturn(comptime T: type, in: []const T, out: []T, p: ReturnParams) Error!usize {
    return K.batch(T, PercentReturnCore, p, .{ .x = in }, .{out});
}
pub fn PercentReturnStream(comptime T: type) type {
    return K.SingleStream(T, PercentReturnCore);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

// The KATs below are computed by hand from the definitions in the header (no foreign run).

test "zscore: hand vector, flat window, population variant" {
    // window (1,2,3): mean 2, sample variance 1 -> z(3) = 1; population variance 2/3 -> 1/sqrt(2/3)
    const in = [_]f64{ 1, 2, 3, 3, 3, 3 };
    var out: [6]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try zscore(f64, &in, &out, .{ .period = 3 }));
    try testing.expectApproxEqAbs(@as(f64, 1.0), out[2], 1e-15);
    // window (2,3,3): mean 8/3, sum sq dev = 2/3, sample var 1/3 -> z = (3 - 8/3)/sqrt(1/3) = 1/sqrt(3)
    try testing.expectApproxEqAbs(1.0 / @sqrt(3.0), out[3], 1e-14);
    try testing.expect(std.math.isNan(out[5])); // (3,3,3) is flat
    _ = try zscore(f64, &in, &out, .{ .period = 3, .ddof = 0 });
    try testing.expectApproxEqAbs(1.0 / @sqrt(2.0 / 3.0), out[2], 1e-14);
    _ = try zscore(f64, &in, &out, .{ .period = 3, .std = 2.0 });
    try testing.expectApproxEqAbs(@as(f64, 0.5), out[2], 1e-15);
    try testing.expectError(error.BadParam, zscore(f64, &in, &out, .{ .period = 1 }));
    try testing.expectError(error.BadParam, zscore(f64, &in, &out, .{ .ddof = 2 }));
    try testing.expectError(error.BadParam, zscore(f64, &in, &out, .{ .std = 0.0 }));
}

test "skew: hand vector" {
    // (1,2,6): mean 3, d = -2,-1,3; m2 = 14/3, m3 = (-8-1+27)/3 = 6
    // G1 = sqrt(3*2)/1 * 6 / (14/3)^1.5
    const in = [_]f64{ 1, 2, 6, 2, 2, 2 };
    var out: [6]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try skew(f64, &in, &out, .{ .period = 3 }));
    const m2 = 14.0 / 3.0;
    const want = @sqrt(6.0) * 6.0 / (m2 * @sqrt(m2));
    try testing.expectApproxEqRel(want, out[2], 1e-14);
    try testing.expect(std.math.isNan(out[5])); // flat
    // a symmetric window has no skew
    _ = try skew(f64, &[_]f64{ 1, 2, 3 }, out[0..3], .{ .period = 3 });
    try testing.expectApproxEqAbs(@as(f64, 0.0), out[2], 1e-15);
    try testing.expectError(error.BadParam, skew(f64, &in, &out, .{ .period = 2 }));
}

test "entropy: hand vectors, both modes" {
    // window mode, (1,1,1,1): uniform over 4 -> 2 bits; (1,1,0,0)-> 1 bit; natural log base e -> ln 2
    var out: [4]f64 = undefined;
    _ = try entropy(f64, &[_]f64{ 1, 1, 1, 1 }, &out, .{ .period = 4, .mode = .window });
    try testing.expectApproxEqAbs(@as(f64, 2.0), out[3], 1e-15);
    _ = try entropy(f64, &[_]f64{ 1, 1, 0, 0 }, &out, .{ .period = 4, .mode = .window });
    try testing.expectApproxEqAbs(@as(f64, 1.0), out[3], 1e-15);
    _ = try entropy(f64, &[_]f64{ 1, 1, 0, 0 }, &out, .{ .period = 4, .base = std.math.e, .mode = .window });
    try testing.expectApproxEqAbs(@log(2.0), out[3], 1e-15);
    _ = try entropy(f64, &[_]f64{ 1, -1, 1, 1 }, &out, .{ .period = 4, .mode = .window });
    try testing.expect(std.math.isNan(out[3]));
    _ = try entropy(f64, &[_]f64{ 0, 0, 0, 0 }, &out, .{ .period = 4, .mode = .window });
    try testing.expect(std.math.isNan(out[3]));
    try testing.expectError(error.BadParam, entropy(f64, &[_]f64{ 1, 1, 1, 1 }, &out, .{ .period = 4, .base = 1.0 }));
    // per_bar (default, pandas-ta), period 2 on (1,3,2): bar 1 has window sum 4, q = 3/4; bar 2 has sum 5, q = 2/5
    var o3: [3]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try entropy(f64, &[_]f64{ 1, 3, 2 }, &o3, .{ .period = 2 }));
    try testing.expectEqual(@as(usize, 1), try entropyLookback(.{ .period = 2, .mode = .window }));
    const want = (-0.75 * @log(0.75) - 0.4 * @log(0.4)) / @log(2.0);
    try testing.expectApproxEqAbs(want, o3[2], 1e-15);
    // a zero keeps its term at 0 (0 ln 0 = 0): (0,2,2): q = 0/2 at bar 1, 2/4 at bar 2
    _ = try entropy(f64, &[_]f64{ 0, 2, 2 }, &o3, .{ .period = 2 });
    try testing.expectApproxEqAbs(@as(f64, 0.5), o3[2], 1e-15);
}

test "mad: hand vectors, mean and median" {
    var out: [5]f64 = undefined;
    // mean (default): (1,2,4,7,100) has mean 22.8, |dev| 21.8 20.8 18.8 15.8 77.2, sum 154.4
    try testing.expectEqual(@as(usize, 4), try mad(f64, testing.allocator, &[_]f64{ 1, 2, 4, 7, 100 }, &out, .{ .period = 5 }));
    try testing.expectApproxEqAbs(@as(f64, 30.88), out[4], 1e-12);
    // median: (1,2,4,7,100): median 4, |dev| = 3,2,0,3,96 -> sorted 0,2,3,3,96 -> median 3
    _ = try mad(f64, testing.allocator, &[_]f64{ 1, 2, 4, 7, 100 }, &out, .{ .period = 5, .kind = .median });
    try testing.expectEqual(@as(f64, 3.0), out[4]);
    // even window (1,3,5,9): median 4, |dev| = 3,1,1,5 -> sorted 1,1,3,5 -> (1+3)/2 = 2
    _ = try mad(f64, testing.allocator, &[_]f64{ 1, 3, 5, 9, 9 }, &out, .{ .period = 4, .kind = .median });
    try testing.expectEqual(@as(f64, 2.0), out[3]);
    for ([_]MadKind{ .mean, .median }) |k| {
        _ = try mad(f64, testing.allocator, &[_]f64{ 1, std.math.nan(f64), 5, 9, 9 }, &out, .{ .period = 4, .kind = k });
        try testing.expect(std.math.isNan(out[3]));
    }
    try testing.expectError(error.BadParam, mad(f64, testing.allocator, &[_]f64{ 1, 2 }, out[0..2], .{ .period = 1 }));
}

test "stderr: hand vector" {
    // (1,2,3): population variance 2/3 -> sqrt(2/3)/sqrt(3) = sqrt(2)/3
    var out: [3]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try stderr(f64, &[_]f64{ 1, 2, 3 }, &out, .{ .period = 3 }));
    try testing.expectApproxEqAbs(@sqrt(2.0) / 3.0, out[2], 1e-15);
}

test "ui: hand vector" {
    // period 2, closes 10, 8, 9, 6: drawdowns vs the max of the last 2 bars:
    //   bar1 max(10,8)=10: -20% -> 400; bar2 max(8,9)=9: 0 -> 0; bar3 max(9,6)=9: -33.33% -> 1111.11
    // UI(bar 2) = sqrt((400 + 0)/2) = sqrt(200); UI(bar 3) = sqrt((0 + 10000/9)/2)
    var out: [4]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try ui(f64, testing.allocator, &[_]f64{ 10, 8, 9, 6 }, &out, .{ .period = 2 }));
    try testing.expectApproxEqAbs(@sqrt(200.0), out[2], 1e-12);
    try testing.expectApproxEqAbs(@sqrt(10000.0 / 9.0 / 2.0), out[3], 1e-12);
}

test "volatility: hand vector" {
    // returns of 100, 110, 99: +0.1, -0.1 -> mean 0, population sd 0.1, annual 4 -> 0.1 * 2
    var out: [3]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try volatility(f64, &[_]f64{ 100, 110, 99 }, &out, .{ .period = 2, .annual = 4.0 }));
    try testing.expectApproxEqAbs(@as(f64, 0.2), out[2], 1e-15);
}

test "log_return and percent_return: hand vectors" {
    const in = [_]f64{ 100, 110, 99, 120 };
    var out: [4]f64 = undefined;
    try testing.expectEqual(@as(usize, 1), try logReturn(f64, &in, &out, .{}));
    try testing.expectApproxEqAbs(@log(1.1), out[1], 1e-15);
    try testing.expectApproxEqAbs(@log(0.9), out[2], 1e-15);
    try testing.expectEqual(@as(usize, 2), try percentReturn(f64, &in, &out, .{ .length = 2 }));
    try testing.expectApproxEqAbs(@as(f64, -0.01), out[2], 1e-15);
    try testing.expectApproxEqAbs(@as(f64, 120.0 / 110.0 - 1.0), out[3], 1e-15);
    try testing.expectEqual(@as(usize, 0), try percentReturn(f64, &in, &out, .{ .cumulative = true }));
    try testing.expectEqual(@as(f64, 0.0), out[0]);
    try testing.expectApproxEqAbs(@as(f64, 0.2), out[3], 1e-15);
    try testing.expectEqual(@as(usize, 0), try logReturn(f64, &in, &out, .{ .cumulative = true }));
    try testing.expectApproxEqAbs(@log(1.2), out[3], 1e-15);
    try testing.expectError(error.BadParam, logReturn(f64, &in, &out, .{ .length = 0 }));
}

test "stats cores: batch == stream, peek == update" {
    var xs: [90]f64 = undefined;
    th.walk(&xs, 11);
    try K.checkCore(ZscoreCore, .{ .period = 10 }, .{ .x = &xs });
    try K.checkCore(SkewCore, .{ .period = 10 }, .{ .x = &xs });
    try K.checkCore(EntropyCore, .{ .period = 10 }, .{ .x = &xs });
    try K.checkCore(EntropyCore, .{ .period = 10, .mode = .window }, .{ .x = &xs });
    try K.checkCore(MadCore, .{ .period = 10 }, .{ .x = &xs });
    try K.checkCore(MadCore, .{ .period = 10, .kind = .median }, .{ .x = &xs });
    try K.checkCore(StderrCore, .{ .period = 10 }, .{ .x = &xs });
    try K.checkCore(UiCore, .{ .period = 7 }, .{ .x = &xs });
    try K.checkCore(VolatilityCore, .{ .period = 10 }, .{ .x = &xs });
    try K.checkCore(LogReturnCore, .{ .length = 3 }, .{ .x = &xs });
    try K.checkCore(LogReturnCore, .{ .cumulative = true }, .{ .x = &xs });
    try K.checkCore(PercentReturnCore, .{ .length = 3 }, .{ .x = &xs });
}

test "stats: parameter edges, a flat window of an inexact value, window entropy of a non-trivial distribution, negative q" {
    var o4: [4]f64 = undefined;
    var o5: [5]f64 = undefined;
    // ZSCORE: an infinite multiplier is refused; a flat window of 0.1 (its mean 0.1 * 3 / 3 is off by an ulp) still answers NaN
    try testing.expectError(error.BadParam, zscoreLookback(.{ .std = std.math.inf(f64) }));
    var o3: [3]f64 = undefined;
    _ = try zscore(f64, &[_]f64{ 0.1, 0.1, 0.1 }, &o3, .{ .period = 3 });
    try testing.expect(std.math.isNan(o3[2]));
    // ENTROPY window mode on (1,2,3,4): p = (.1,.2,.3,.4), H = -sum p log2 p = 1.8464393446710154 (computed independently)
    _ = try entropy(f64, &[_]f64{ 1, 2, 3, 4 }, &o4, .{ .period = 4, .mode = .window });
    try testing.expectApproxEqAbs(@as(f64, 1.8464393446710154), o4[3], 1e-15);
    // an all-zero window answers NaN in both modes
    _ = try entropy(f64, &[_]f64{ 0, 0, 0, 0, 0 }, &o5, .{ .period = 2 });
    try testing.expect(std.math.isNan(o5[4]));
    // per_bar: bar 1 has window sum 2 + (-1) = 1 and q = -1, a negative probability is NaN (it is not the 0 ln 0 limit)
    var o3b: [3]f64 = undefined;
    _ = try entropy(f64, &[_]f64{ 2, -1, 3 }, &o3b, .{ .period = 2 });
    try testing.expect(std.math.isNan(o3b[2]));
    // ENTROPY / VOLATILITY: a period of 1 and a degenerate base or annual factor are refused
    try testing.expectError(error.BadParam, entropyLookback(.{ .period = 1 }));
    try testing.expectError(error.BadParam, entropyLookback(.{ .base = 0.0 }));
    try testing.expectError(error.BadParam, volatilityLookback(.{ .period = 1 }));
    try testing.expectError(error.BadParam, volatilityLookback(.{ .annual = 0.0 }));
    // MAD and UI: the period range is 2 .. 10000
    try testing.expectEqual(@as(usize, 9999), try madLookback(.{ .period = 10000 }));
    try testing.expectError(error.BadParam, madLookback(.{ .period = 10001 }));
    try testing.expectEqual(@as(usize, 2 * 9999), try uiLookback(.{ .period = 10000 }));
    try testing.expectError(error.BadParam, uiLookback(.{ .period = 10001 }));
    try testing.expectError(error.BadParam, uiLookback(.{ .period = 1 }));
    // MAD median: an infinity in the window answers NaN (the mean kind carries it as arithmetic)
    _ = try mad(f64, testing.allocator, &[_]f64{ 1, 2, std.math.inf(f64), 4, 5 }, &o5, .{ .period = 5, .kind = .median });
    try testing.expect(std.math.isNan(o5[4]));
}
