// SPDX-License-Identifier: MIT
//! Statistic functions ported from TA-Lib 0.8.3 (`ta_BETA.c`, `ta_CORREL.c`,
//! `ta_KURTOSIS.c`, `ta_LINEARREG*.c`, `ta_MEDIAN.c`, `ta_PERCENTILE.c`,
//! `ta_PERCENTRANK.c`, `ta_STDDEV.c`, `ta_TSF.c`, `ta_VAR.c`; BSD-3, see NOTICE).
//! The running-sum functions carry the C's shifted sums, re-anchor triggers and
//! floors operation for operation. MEDIAN and PERCENTILE keep a sorted copy of
//! the window (a caller scratch array: `batch*` allocates it from `gpa`, the
//! stream takes it in its buffer).

const std = @import("std");
const core = @import("core.zig");
const smooth = @import("smooth.zig");
const bands = @import("bands.zig");
const K = @import("vs_kit.zig");
const th = @import("testhelp.zig");
const Error = core.Error;
const pf = core.pf;
const VarCore = bands.VarCore;

const real_min = -3e37;
const real_max = 3e37;
/// TA_EPSILON
const eps: f64 = 0.00000000000001;

// ── VAR / STDDEV ────────────────────────────────────────────────────────────

pub const VarianceParams = struct {
    period: usize = 5,
    /// Validated (TA-Lib range) but without effect, as in TA_VAR.
    nbdev: f64 = 1.0,
};
pub const StddevParams = struct {
    period: usize = 5,
    nbdev: f64 = 1.0,
};

fn nbdevOk(d: f64) bool {
    return d >= real_min and d <= real_max;
}

/// Population variance of the window: the shifted running sums with re-anchor of `ta_VAR.c`.
pub const VarianceCore = struct {
    n: usize = 0,
    v: VarCore,
    pub fn validate(p: VarianceParams) Error!void {
        try core.checkPeriod(p.period, 1);
        if (!nbdevOk(p.nbdev)) return error.BadParam;
    }
    pub fn ringLen(p: VarianceParams) usize {
        return p.period;
    }
    pub fn lookback(p: VarianceParams) usize {
        return p.period - 1;
    }
    pub fn init(p: VarianceParams) Error!VarianceCore {
        try validate(p);
        return .{ .v = VarCore.init(p.period) };
    }
    pub fn step(self: *VarianceCore, src: anytype, x: f64) ?f64 {
        self.n += 1;
        return self.v.step(src, x);
    }
    pub fn steady(self: *const VarianceCore) bool {
        return self.v.steady();
    }
    /// `step` over bars `i..` once `steady()`: `VarCore.steadyStep` in a loop over the slice.
    pub fn steadyRun(self: *VarianceCore, comptime T: type, in: []const T, out: []T, i: usize) void {
        var v = self.v;
        const src = core.SliceSrc(T){ .xs = in };
        for (in[i..], out[i..]) |x, *o| o.* = core.to(T, v.steadyStep(src, x));
        self.v = v;
        self.n = in.len;
    }
};
pub fn varianceLookback(p: VarianceParams) Error!usize {
    try VarianceCore.validate(p);
    return VarianceCore.lookback(p);
}
pub fn variance(comptime T: type, in: []const T, out: []T, p: VarianceParams) Error!usize {
    return smooth.batch1(T, VarianceCore, in, out, p);
}
pub fn VarianceStream(comptime T: type) type {
    return smooth.Stream1(T, VarianceParams, VarianceCore);
}

/// `sqrt(variance) * nbdev` (`sqrt(variance)` when nbdev is exactly 1).
pub const StddevCore = struct {
    n: usize = 0,
    v: VarCore,
    nbdev: f64,
    pub fn validate(p: StddevParams) Error!void {
        try core.checkPeriod(p.period, 2);
        if (!nbdevOk(p.nbdev)) return error.BadParam;
    }
    pub fn ringLen(p: StddevParams) usize {
        return p.period;
    }
    pub fn lookback(p: StddevParams) usize {
        return p.period - 1;
    }
    pub fn init(p: StddevParams) Error!StddevCore {
        try validate(p);
        return .{ .v = VarCore.init(p.period), .nbdev = p.nbdev };
    }
    pub fn step(self: *StddevCore, src: anytype, x: f64) ?f64 {
        self.n += 1;
        const vr = self.v.step(src, x) orelse return null;
        if (self.nbdev != 1.0) return @sqrt(vr) * self.nbdev;
        return @sqrt(vr);
    }
    pub fn steady(self: *const StddevCore) bool {
        return self.v.steady();
    }
    /// `step` over bars `i..` once `steady()`, as `VarianceCore.steadyRun`.
    pub fn steadyRun(self: *StddevCore, comptime T: type, in: []const T, out: []T, i: usize) void {
        var v = self.v;
        const src = core.SliceSrc(T){ .xs = in };
        if (self.nbdev != 1.0) {
            const k = self.nbdev;
            for (in[i..], out[i..]) |x, *o| o.* = core.to(T, @sqrt(v.steadyStep(src, x)) * k);
        } else {
            for (in[i..], out[i..]) |x, *o| o.* = core.to(T, @sqrt(v.steadyStep(src, x)));
        }
        self.v = v;
        self.n = in.len;
    }
};
pub fn stddevLookback(p: StddevParams) Error!usize {
    try StddevCore.validate(p);
    return StddevCore.lookback(p);
}
pub fn stddev(comptime T: type, in: []const T, out: []T, p: StddevParams) Error!usize {
    return smooth.batch1(T, StddevCore, in, out, p);
}
pub fn StddevStream(comptime T: type) type {
    return smooth.Stream1(T, StddevParams, StddevCore);
}

// ── LINEARREG family ────────────────────────────────────────────────────────

pub const LinearregParams = struct { period: usize = 14 };

pub const LrMode = enum { value, slope, angle, intercept, forecast };

/// Least-squares line through the last `period` bars (x = 0 at the oldest):
/// `value` = b + m(p-1) (LINEARREG), `slope` = m, `angle` = atan(m) in degrees,
/// `intercept` = b, `forecast` = b + m*p (TSF). The two sums are slid in O(1)
/// and rebuilt from the window every 32 periods and whenever the departing
/// value outweighs the whole window's magnitude 100 times.
pub fn LrCore(comptime mode: LrMode) type {
    return struct {
        const Self = @This();
        n: usize = 0,
        p: usize,
        sum_x: f64,
        divisor: f64,
        sum_xy: f64 = 0.0,
        sum_y: f64 = 0.0,
        sum_abs: f64 = 0.0,
        trailing: f64 = 0.0,
        since: usize,

        pub fn validate(p: LinearregParams) Error!void {
            try core.checkPeriod(p.period, 2);
        }
        pub fn ringLen(p: LinearregParams) usize {
            return p.period;
        }
        pub fn lookback(p: LinearregParams) usize {
            return p.period - 1;
        }
        pub fn init(p: LinearregParams) Error!Self {
            try validate(p);
            const pp = pf(p.period);
            const sum_x = pp * pf(p.period - 1) * 0.5;
            const sum_xsqr = pp * pf(p.period - 1) * pf(2 * p.period - 1) / 6.0;
            return .{ .p = p.period, .sum_x = sum_x, .divisor = sum_x * sum_x - pp * sum_xsqr, .since = 32 * p.period };
        }
        fn result(self: *const Self) f64 {
            return self.resultOf(self.sum_xy, self.sum_y);
        }
        inline fn resultOf(self: *const Self, sum_xy: f64, sum_y: f64) f64 {
            const pp = pf(self.p);
            const m = (pp * sum_xy - self.sum_x * sum_y) / self.divisor;
            switch (mode) {
                .slope => return m,
                .angle => return std.math.atan(m) * (@as(f64, 180.0) / @as(f64, 3.141592653589793)),
                else => {},
            }
            const b = (sum_y - m * self.sum_x) / pp;
            return switch (mode) {
                .intercept => b,
                .value => @mulAdd(f64, m, pf(self.p - 1), b),
                .forecast => @mulAdd(f64, m, pp, b),
                else => unreachable,
            };
        }
        /// The sums rebuilt from the window ending at bar `n` (the periodic and the cancellation re-anchor).
        fn reanchor(self: *Self, src: anytype, n: usize) void {
            self.since = 32 * self.p;
            self.sum_y = 0.0;
            self.sum_xy = 0.0;
            self.sum_abs = 0.0;
            var w = pf(self.p - 1);
            var j = n + 1 - self.p;
            while (j <= n) : (j += 1) {
                const v = src.at(j);
                self.sum_y += v;
                self.sum_xy += w * v;
                self.sum_abs += @abs(v);
                w -= 1.0;
            }
        }
        /// True once every further `step` is the sliding recurrence (the first full window is past).
        pub fn steady(self: *const Self) bool {
            return self.n >= self.p;
        }
        /// The recurrence over the bars `i..` with the sums in locals, bitwise `step`; `in[j]` is bar `j`.
        pub fn steadyRun(self: *Self, comptime T: type, in: []const T, out: []T, i: usize) void {
            const src = core.SliceSrc(T){ .xs = in };
            const k = self.*; // the constants in a local copy: through `self` the output stores could alias them
            const pp = pf(self.p);
            var sum_xy = self.sum_xy;
            var sum_y = self.sum_y;
            var sum_abs = self.sum_abs;
            var since = self.since;
            var trailing = self.trailing;
            var j = i;
            while (j < in.len) : (j += 1) {
                const x: f64 = in[j];
                const weighted = pp * trailing;
                sum_xy = sum_xy + sum_y - weighted;
                sum_y = sum_y - trailing + x;
                sum_abs = sum_abs - @abs(trailing) + @abs(x);
                since -= 1;
                if (since == 0 or @abs(weighted) > 100.0 * sum_abs) {
                    @branchHint(.unlikely);
                    self.reanchor(src, j);
                    sum_xy = self.sum_xy;
                    sum_y = self.sum_y;
                    sum_abs = self.sum_abs;
                    since = self.since;
                }
                out[j] = core.to(T, k.resultOf(sum_xy, sum_y));
                trailing = src.at(j + 1 - self.p);
            }
            self.n = in.len;
            self.sum_xy = sum_xy;
            self.sum_y = sum_y;
            self.sum_abs = sum_abs;
            self.since = since;
            self.trailing = trailing;
        }
        pub fn step(self: *Self, src: anytype, x: f64) ?f64 {
            const n = self.n;
            self.n += 1;
            if (n + 1 < self.p) return null;
            if (n + 1 == self.p) {
                var i: usize = self.p;
                while (i > 0) {
                    i -= 1;
                    const v = src.at(n - i);
                    self.sum_y += v;
                    self.sum_xy += pf(i) * v;
                    self.sum_abs += @abs(v);
                }
                self.since = 32 * self.p;
            } else {
                const weighted = pf(self.p) * self.trailing;
                self.sum_xy = self.sum_xy + self.sum_y - weighted;
                self.sum_y = self.sum_y - self.trailing + x;
                self.sum_abs = self.sum_abs - @abs(self.trailing) + @abs(x);
                self.since -= 1;
                if (self.since == 0 or @abs(weighted) > 100.0 * self.sum_abs) self.reanchor(src, n);
            }
            const out = self.result();
            self.trailing = src.at(n + 1 - self.p);
            return out;
        }
    };
}
pub const LinearregCore = LrCore(.value);
pub const LinearregSlopeCore = LrCore(.slope);
pub const LinearregAngleCore = LrCore(.angle);
pub const LinearregInterceptCore = LrCore(.intercept);
pub const TsfCore = LrCore(.forecast);

pub fn linearregLookback(p: LinearregParams) Error!usize {
    try LinearregCore.validate(p);
    return LinearregCore.lookback(p);
}
pub fn linearreg(comptime T: type, in: []const T, out: []T, p: LinearregParams) Error!usize {
    return smooth.batch1(T, LinearregCore, in, out, p);
}
pub fn LinearregStream(comptime T: type) type {
    return smooth.Stream1(T, LinearregParams, LinearregCore);
}
pub fn linearregSlopeLookback(p: LinearregParams) Error!usize {
    try LinearregSlopeCore.validate(p);
    return LinearregSlopeCore.lookback(p);
}
pub fn linearregSlope(comptime T: type, in: []const T, out: []T, p: LinearregParams) Error!usize {
    return smooth.batch1(T, LinearregSlopeCore, in, out, p);
}
pub fn LinearregSlopeStream(comptime T: type) type {
    return smooth.Stream1(T, LinearregParams, LinearregSlopeCore);
}
pub fn linearregAngleLookback(p: LinearregParams) Error!usize {
    try LinearregAngleCore.validate(p);
    return LinearregAngleCore.lookback(p);
}
pub fn linearregAngle(comptime T: type, in: []const T, out: []T, p: LinearregParams) Error!usize {
    return smooth.batch1(T, LinearregAngleCore, in, out, p);
}
pub fn LinearregAngleStream(comptime T: type) type {
    return smooth.Stream1(T, LinearregParams, LinearregAngleCore);
}
pub fn linearregInterceptLookback(p: LinearregParams) Error!usize {
    try LinearregInterceptCore.validate(p);
    return LinearregInterceptCore.lookback(p);
}
pub fn linearregIntercept(comptime T: type, in: []const T, out: []T, p: LinearregParams) Error!usize {
    return smooth.batch1(T, LinearregInterceptCore, in, out, p);
}
pub fn LinearregInterceptStream(comptime T: type) type {
    return smooth.Stream1(T, LinearregParams, LinearregInterceptCore);
}
pub fn tsfLookback(p: LinearregParams) Error!usize {
    try TsfCore.validate(p);
    return TsfCore.lookback(p);
}
pub fn tsf(comptime T: type, in: []const T, out: []T, p: LinearregParams) Error!usize {
    return smooth.batch1(T, TsfCore, in, out, p);
}
pub fn TsfStream(comptime T: type) type {
    return smooth.Stream1(T, LinearregParams, TsfCore);
}

// ── PERCENTRANK ─────────────────────────────────────────────────────────────

pub const PercentrankParams = struct { period: usize = 100 };

/// Share (percent) of the previous `period` bars strictly below the current
/// bar: `count / period * 100`.
pub const PercentrankCore = struct {
    n: usize = 0,
    p: usize,
    pub fn validate(p: PercentrankParams) Error!void {
        if (p.period < 2 or p.period > 10000) return error.BadParam;
    }
    pub fn ringLen(p: PercentrankParams) usize {
        return p.period + 1;
    }
    pub fn lookback(p: PercentrankParams) usize {
        return p.period;
    }
    pub fn init(p: PercentrankParams) Error!PercentrankCore {
        try validate(p);
        return .{ .p = p.period };
    }
    pub fn step(self: *PercentrankCore, src: anytype, x: f64) ?f64 {
        const n = self.n;
        self.n += 1;
        if (n < self.p) return null;
        var count: usize = 0;
        var j = n - self.p;
        while (j < n) : (j += 1) {
            if (src.at(j) < x) count += 1;
        }
        return pf(count) / pf(self.p) * 100.0;
    }
};
pub fn percentrankLookback(p: PercentrankParams) Error!usize {
    try PercentrankCore.validate(p);
    return PercentrankCore.lookback(p);
}
pub fn percentrank(comptime T: type, in: []const T, out: []T, p: PercentrankParams) Error!usize {
    return smooth.batch1(T, PercentrankCore, in, out, p);
}
pub fn PercentrankStream(comptime T: type) type {
    return smooth.Stream1(T, PercentrankParams, PercentrankCore);
}

// ── KURTOSIS ────────────────────────────────────────────────────────────────

pub const KurtosisParams = struct { period: usize = 30 };

/// Sample-adjusted Fisher excess kurtosis (G2) of the window from shifted
/// power sums; a flat window answers NaN (0/0), as in the C.
pub const KurtosisCore = struct {
    n: usize = 0,
    p: usize,
    d_period: f64,
    coef_a: f64,
    coef_b: f64,
    inv: f64,
    shift: f64 = 0.0,
    t1: f64 = 0.0,
    t2: f64 = 0.0,
    t3: f64 = 0.0,
    t4: f64 = 0.0,
    peak2: f64 = 0.0,
    peak4: f64 = 0.0,
    since: usize,

    const Mom = struct { residue: f64, m2: f64, m4: f64 };

    pub fn validate(p: KurtosisParams) Error!void {
        if (p.period < 4 or p.period > 10000) return error.BadParam;
    }
    pub fn ringLen(p: KurtosisParams) usize {
        return p.period;
    }
    pub fn lookback(p: KurtosisParams) usize {
        return p.period - 1;
    }
    pub fn init(p: KurtosisParams) Error!KurtosisCore {
        try validate(p);
        const d = pf(p.period);
        return .{
            .p = p.period,
            .d_period = d,
            .coef_a = d * (d + 1.0) / ((d - 1.0) * (d - 2.0) * (d - 3.0)),
            .coef_b = 3.0 * (d - 1.0) * (d - 1.0) / ((d - 2.0) * (d - 3.0)),
            .inv = 1.0 / d,
            .since = 32 * p.period,
        };
    }
    fn add(self: *KurtosisCore, x: f64) void {
        const dev = x - self.shift;
        const dev2 = dev * dev;
        self.t1 += dev;
        self.t2 += dev2;
        self.t3 += dev2 * dev;
        self.t4 += dev2 * dev2;
    }
    fn moments(self: *const KurtosisCore) Mom {
        const residue = self.t1 * self.inv;
        const rs = residue * residue;
        const m2 = self.t2 - self.d_period * rs;
        const m4 = @mulAdd(f64, 6.0 * rs, self.t2, self.t4 - 4.0 * residue * self.t3) - 3.0 * self.d_period * rs * rs;
        return .{ .residue = residue, .m2 = m2, .m4 = m4 };
    }
    fn rebuild(self: *KurtosisCore, src: anytype, ws: usize, n: usize) void {
        self.t1 = 0.0;
        self.t2 = 0.0;
        self.t3 = 0.0;
        self.t4 = 0.0;
        var j = ws;
        while (j <= n) : (j += 1) self.add(src.at(j));
    }
    pub fn step(self: *KurtosisCore, src: anytype, x: f64) ?f64 {
        const n = self.n;
        self.n += 1;
        if (n == 0) self.shift = x;
        if (n + 1 < self.p) {
            self.add(x);
            return null;
        }
        if (n + 1 == self.p) {
            self.peak2 = self.t2;
            self.peak4 = self.t4;
        }
        self.add(x);
        if (self.t2 > self.peak2) self.peak2 = self.t2;
        if (self.t4 > self.peak4) self.peak4 = self.t4;
        var m = self.moments();
        self.since -= 1;
        if (m.m2 < 0.01 * self.peak2 or m.m4 < 0.01 * self.peak4 or self.since == 0) {
            self.since = 32 * self.p;
            const ws = n + 1 - self.p;
            var tmp: f64 = 0.0;
            var j = ws;
            while (j <= n) : (j += 1) tmp += src.at(j);
            self.shift = tmp * self.inv;
            self.rebuild(src, ws, n);
            m = self.moments();
            if (m.m2 < 0.01 * self.t2 or m.m4 < 0.01 * self.t4) {
                self.shift += m.residue;
                self.rebuild(src, ws, n);
                m = self.moments();
            }
            self.peak2 = self.t2;
            self.peak4 = self.t4;
        }
        const sample_var = m.m2 / (self.d_period - 1.0);
        const var_sq = sample_var * sample_var;
        const kurt = self.coef_a * (m.m4 / var_sq) - self.coef_b;
        const dev = src.at(n + 1 - self.p) - self.shift;
        const dev2 = dev * dev;
        self.t1 -= dev;
        self.t2 -= dev2;
        self.t3 -= dev2 * dev;
        self.t4 -= dev2 * dev2;
        return kurt;
    }
};
pub fn kurtosisLookback(p: KurtosisParams) Error!usize {
    try KurtosisCore.validate(p);
    return KurtosisCore.lookback(p);
}
pub fn kurtosis(comptime T: type, in: []const T, out: []T, p: KurtosisParams) Error!usize {
    return smooth.batch1(T, KurtosisCore, in, out, p);
}
pub fn KurtosisStream(comptime T: type) type {
    return smooth.Stream1(T, KurtosisParams, KurtosisCore);
}

// ── CORREL ──────────────────────────────────────────────────────────────────

pub const CorrelParams = struct { period: usize = 30 };

/// Pearson correlation of the last `period` bars of two series, from sums
/// shifted near the window (re-anchored when either sum of squares falls below
/// 1e-6 of its peak, and every 32 windows); clamped to [-1, 1], 0 when a side
/// has no spread.
pub const CorrelCore = struct {
    pub const In = K.Xy(f64);
    pub const Out = f64;
    pub const Params = CorrelParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return K.Xy(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    n: usize = 0,
    p: usize,
    inv: f64,
    shift_x: f64 = 0.0,
    shift_y: f64 = 0.0,
    sx: f64 = 0.0,
    sy: f64 = 0.0,
    sxx: f64 = 0.0,
    syy: f64 = 0.0,
    sxy: f64 = 0.0,
    peak_x: f64 = 0.0,
    peak_y: f64 = 0.0,
    since: usize,

    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 1);
    }
    pub fn ringLen(p: Params) usize {
        return p.period;
    }
    pub fn lookback(p: Params) usize {
        return p.period - 1;
    }
    pub fn init(p: Params) Error!CorrelCore {
        try validate(p);
        return .{ .p = p.period, .inv = 1.0 / pf(p.period), .since = 32 * p.period };
    }
    fn add(self: *CorrelCore, bx: f64, by: f64) void {
        const x = bx - self.shift_x;
        self.sx += x;
        self.sxx += x * x;
        const y = by - self.shift_y;
        self.sxy += x * y;
        self.sy += y;
        self.syy += y * y;
    }
    fn zero(self: *CorrelCore) void {
        self.sx = 0.0;
        self.sxx = 0.0;
        self.sy = 0.0;
        self.syy = 0.0;
        self.sxy = 0.0;
    }
    pub fn step(self: *CorrelCore, src: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        if (n == 0) {
            self.shift_x = b.x;
            self.shift_y = b.y;
        }
        if (n + 1 < self.p) {
            self.add(b.x, b.y);
            return null;
        }
        if (n + 1 == self.p) {
            self.peak_x = self.sxx;
            self.peak_y = self.syy;
        }
        self.add(b.x, b.y);
        if (self.sxx > self.peak_x) self.peak_x = self.sxx;
        if (self.syy > self.peak_y) self.peak_y = self.syy;
        var ss_x = self.sxx - self.sx * self.sx * self.inv;
        var ss_y = self.syy - self.sy * self.sy * self.inv;
        var sp = self.sxy - self.sx * self.sy * self.inv;
        self.since -= 1;
        if (ss_x < 0.000001 * self.peak_x or ss_y < 0.000001 * self.peak_y or self.since == 0) {
            self.since = 32 * self.p;
            const ws = n + 1 - self.p;
            var tx: f64 = 0.0;
            var ty: f64 = 0.0;
            var j = ws;
            while (j <= n) : (j += 1) {
                const o = src.at(j);
                tx += o.x;
                ty += o.y;
            }
            self.shift_x = tx * self.inv;
            self.shift_y = ty * self.inv;
            self.zero();
            j = ws;
            while (j <= n) : (j += 1) {
                const o = src.at(j);
                self.add(o.x, o.y);
            }
            ss_x = self.sxx - self.sx * self.sx * self.inv;
            ss_y = self.syy - self.sy * self.sy * self.inv;
            sp = self.sxy - self.sx * self.sy * self.inv;
            if (ss_x < 0.000001 * self.sxx or ss_y < 0.000001 * self.syy) {
                if (ss_x < 0.000001 * self.sxx) self.shift_x = b.x;
                if (ss_y < 0.000001 * self.syy) self.shift_y = b.y;
                self.zero();
                j = ws;
                while (j <= n) : (j += 1) {
                    const o = src.at(j);
                    self.add(o.x, o.y);
                }
                ss_x = self.sxx - self.sx * self.sx * self.inv;
                ss_y = self.syy - self.sy * self.sy * self.inv;
                sp = self.sxy - self.sx * self.sy * self.inv;
            }
            self.peak_x = self.sxx;
            self.peak_y = self.syy;
            if (ss_x < 0.0) ss_x = 0.0;
            if (ss_y < 0.0) ss_y = 0.0;
        }
        const o = src.at(n + 1 - self.p);
        const trail_x = o.x - self.shift_x;
        const trail_y = o.y - self.shift_y;
        var out: f64 = 0.0;
        if (ss_x > eps * self.sxx and ss_y > eps * self.syy and ss_x * ss_y > 0.0) {
            var t = sp / @sqrt(ss_x * ss_y);
            if (t > 1.0) {
                t = 1.0;
            } else if (t < -1.0) {
                t = -1.0;
            }
            out = t;
        }
        self.sx -= trail_x;
        self.sxx -= trail_x * trail_x;
        self.sxy -= trail_x * trail_y;
        self.sy -= trail_y;
        self.syy -= trail_y * trail_y;
        return out;
    }
};
pub fn correlLookback(p: CorrelParams) Error!usize {
    try CorrelCore.validate(p);
    return CorrelCore.lookback(p);
}
pub fn correl(comptime T: type, x: []const T, y: []const T, out: []T, p: CorrelParams) Error!usize {
    return K.batch(T, CorrelCore, p, .{ .x = x, .y = y }, .{out});
}
pub fn CorrelStream(comptime T: type) type {
    return K.Stream(T, CorrelCore);
}

// ── BETA ────────────────────────────────────────────────────────────────────

pub const BetaParams = struct { period: usize = 5 };

/// Beta of series `y` (the security) against `x` (the market): the slope of
/// the regression of the `period` one-bar returns of `y` on those of `x`,
/// from sums of returns shifted near the window (re-anchored on cancellation,
/// on an outlier leaving the window, and every 32 windows). A return from a
/// zero price is 0 (`-shift`).
pub const BetaCore = struct {
    pub const In = K.Xy(f64);
    pub const Out = f64;
    pub const Params = BetaParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return K.Xy(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    n: usize = 0,
    p: usize,
    nn: f64,
    sxx: f64 = 0.0,
    sxy: f64 = 0.0,
    sx: f64 = 0.0,
    sy: f64 = 0.0,
    syy: f64 = 0.0,
    last_x: f64 = 0.0,
    last_y: f64 = 0.0,
    tlast_x: f64 = 0.0,
    tlast_y: f64 = 0.0,
    shift_x: f64 = 0.0,
    shift_y: f64 = 0.0,
    leaving_xx: f64 = 0.0,
    leaving_yy: f64 = 0.0,
    since: usize,

    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 1);
    }
    pub fn ringLen(p: Params) usize {
        return p.period;
    }
    pub fn lookback(p: Params) usize {
        return p.period;
    }
    pub fn init(p: Params) Error!BetaCore {
        try validate(p);
        return .{ .p = p.period, .nn = pf(p.period), .since = 32 * p.period };
    }
    fn ret(price: f64, last: f64, shift: f64) f64 {
        if (last != 0.0) return (price - last) / last - shift;
        return -shift;
    }
    fn addRet(self: *BetaCore, x: f64, y: f64) void {
        self.sxx += x * x;
        self.syy += y * y;
        self.sxy += x * y;
        self.sx += x;
        self.sy += y;
    }
    pub fn step(self: *BetaCore, src: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        if (n == 0) {
            self.tlast_x = b.x;
            self.last_x = b.x;
            self.tlast_y = b.y;
            self.last_y = b.y;
            return null;
        }
        if (n == 1) {
            if (self.last_x != 0.0) self.shift_x = (b.x - self.last_x) / self.last_x;
            if (self.last_y != 0.0) self.shift_y = (b.y - self.last_y) / self.last_y;
        }
        const x = ret(b.x, self.last_x, self.shift_x);
        self.last_x = b.x;
        const y = ret(b.y, self.last_y, self.shift_y);
        self.last_y = b.y;
        self.addRet(x, y);
        if (n < self.p) return null;
        var denom_scale = self.nn * self.sxx;
        var denom = denom_scale - self.sx * self.sx;
        self.since -= 1;
        const ws = n + 1 - self.p;
        if (denom < 0.000001 * denom_scale or self.leaving_xx > 1000.0 * self.sxx or self.leaving_yy > 1000.0 * self.syy or self.since == 0) {
            self.since = 32 * self.p;
            var prev_x = self.tlast_x;
            var prev_y = self.tlast_y;
            var tmp: f64 = 0.0;
            var sy_shift: f64 = 0.0;
            var j = ws;
            while (j <= n) : (j += 1) {
                const o = src.at(j);
                if (prev_x != 0.0) tmp += (o.x - prev_x) / prev_x;
                prev_x = o.x;
                if (prev_y != 0.0) sy_shift += (o.y - prev_y) / prev_y;
                prev_y = o.y;
            }
            self.shift_x = tmp / self.nn;
            self.shift_y = sy_shift / self.nn;
            prev_x = self.tlast_x;
            prev_y = self.tlast_y;
            self.sxx = 0.0;
            self.syy = 0.0;
            self.sxy = 0.0;
            self.sx = 0.0;
            self.sy = 0.0;
            j = ws;
            while (j <= n) : (j += 1) {
                const o = src.at(j);
                const rx = ret(o.x, prev_x, self.shift_x);
                prev_x = o.x;
                const ry = ret(o.y, prev_y, self.shift_y);
                prev_y = o.y;
                self.addRet(rx, ry);
            }
            denom_scale = self.nn * self.sxx;
            denom = denom_scale - self.sx * self.sx;
            if (denom < 0.0) denom = 0.0;
        }
        const o = src.at(ws);
        const tx = ret(o.x, self.tlast_x, self.shift_x);
        self.tlast_x = o.x;
        const ty = ret(o.y, self.tlast_y, self.shift_y);
        self.tlast_y = o.y;
        var out: f64 = 0.0;
        if (denom > eps * denom_scale) out = (self.nn * self.sxy - self.sx * self.sy) / denom;
        self.leaving_xx = tx * tx;
        self.leaving_yy = ty * ty;
        self.sxx -= tx * tx;
        self.syy -= ty * ty;
        self.sxy -= tx * ty;
        self.sx -= tx;
        self.sy -= ty;
        return out;
    }
};
pub fn betaLookback(p: BetaParams) Error!usize {
    try BetaCore.validate(p);
    return BetaCore.lookback(p);
}
pub fn beta(comptime T: type, x: []const T, y: []const T, out: []T, p: BetaParams) Error!usize {
    return K.batch(T, BetaCore, p, .{ .x = x, .y = y }, .{out});
}
pub fn BetaStream(comptime T: type) type {
    return K.Stream(T, BetaCore);
}

// ── MEDIAN / PERCENTILE ─────────────────────────────────────────────────────

/// Number of elements of the sorted `s` that are `<= x` (`x` goes after its equals).
fn upperBound(s: []const f64, x: f64) usize {
    var lo: usize = 0;
    var hi: usize = s.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        if (s[mid] <= x) lo = mid + 1 else hi = mid;
    }
    return lo;
}
/// Index of the first element of the sorted `s` that is `>= x`.
fn lowerBound(s: []const f64, x: f64) usize {
    var lo: usize = 0;
    var hi: usize = s.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        if (s[mid] < x) lo = mid + 1 else hi = mid;
    }
    return lo;
}
/// How many values of `s` are `<= x` (`le`) or `< x`: on a sorted `s` without NaN that is `upperBound` /
/// `lowerBound`, found by one pass of four-lane compares instead of a search whose every probe is a branch a
/// random walk mispredicts half the time. Only for a NaN-free `s` (a NaN breaks the order, and then the search's
/// answer depends on its probe sequence: the callers keep the searches for that case).
fn countCmp(s: []const f64, x: f64, comptime le: bool) usize {
    const L = 4;
    const V = @Vector(L, f64);
    const U = @Vector(L, u64);
    const xv: V = @splat(x);
    const one: U = @splat(1);
    const zero: U = @splat(0);
    var acc: U = zero;
    var i: usize = 0;
    while (i + L <= s.len) : (i += L) {
        const v: V = s[i..][0..L].*;
        acc += @select(u64, if (le) v <= xv else v < xv, one, zero);
    }
    var c: usize = @reduce(.Add, acc);
    while (i < s.len) : (i += 1) c += @intFromBool(if (le) s[i] <= x else s[i] < x);
    return c;
}
/// `upperBound(s, x)` and `lowerBound(s, old)` of a sorted, NaN-free `s` in one pass of `countCmp`'s compares.
fn countBoth(s: []const f64, x: f64, old: f64) [2]usize {
    const L = 4;
    const V = @Vector(L, f64);
    const U = @Vector(L, u64);
    const xv: V = @splat(x);
    const ov: V = @splat(old);
    const one: U = @splat(1);
    const zero: U = @splat(0);
    var le: U = zero;
    var lt: U = zero;
    var le2: U = zero;
    var lt2: U = zero;
    var i: usize = 0;
    // Two vectors per round, two pairs of counters: half the loop overhead for the ~25 rounds of a 100-bar window.
    while (i + 2 * L <= s.len) : (i += 2 * L) {
        const v: V = s[i..][0..L].*;
        const w: V = s[i + L ..][0..L].*;
        le += @select(u64, v <= xv, one, zero);
        lt += @select(u64, v < ov, one, zero);
        le2 += @select(u64, w <= xv, one, zero);
        lt2 += @select(u64, w < ov, one, zero);
    }
    if (i + L <= s.len) {
        const v: V = s[i..][0..L].*;
        le += @select(u64, v <= xv, one, zero);
        lt += @select(u64, v < ov, one, zero);
        i += L;
    }
    var a: usize = @reduce(.Add, le + le2);
    var b: usize = @reduce(.Add, lt + lt2);
    while (i < s.len) : (i += 1) {
        a += @intFromBool(s[i] <= x);
        b += @intFromBool(s[i] < old);
    }
    return .{ a, b };
}
/// `upperBound`, by `countCmp` while `clean` (no NaN has entered `s`).
inline fn upperIdx(s: []const f64, x: f64, clean: bool) usize {
    return if (clean) countCmp(s, x, true) else upperBound(s, x);
}
/// Insert `x` into the sorted prefix `s[0..len]` (after its equals). `clean`: no NaN in `s[0..len]` nor `x`.
fn sortedInsert(s: []f64, len: usize, x: f64, clean: bool) void {
    const pos = upperIdx(s[0..len], x, clean);
    @memmove(s[pos + 1 .. len + 1], s[pos..len]);
    s[pos] = x;
}
/// Replace `old` (the first of its run of equals, i.e. the oldest) by `new`
/// (after the equals of `new`) in the sorted `s` with one shift.
fn sortedReplace(s: []f64, old: f64, new: f64) void {
    if (s.len == 0) return;
    // `old` is in `s` unless a NaN has been compared into the order (`<` and `<=` are false for it, so
    // the search can end at `s.len`): then the last slot goes, which keeps every index below in range.
    replaceAt(s, upperBound(s, new), lowerBound(s, old), new);
}
/// The shift of `sortedReplace` once its two positions are known: `pos` = `upperBound(s, new)`, `low` =
/// `lowerBound(s, old)` (clamped here to the last slot).
fn replaceAt(s: []f64, pos: usize, low: usize, new: f64) void {
    const j = @min(low, s.len - 1);
    if (j < pos) {
        shiftDown1(s[j..pos]);
        s[pos - 1] = new;
    } else {
        shiftUp1(s[pos .. j + 1]);
        s[pos] = new;
    }
}

/// `@memmove(s[0 .. s.len - 1], s[1..])` inline, four lanes at a time from the low end (every load is ahead of
/// the stores that could overwrite it). The shifts here are a few dozen values: compiler-rt's `memmove` call and
/// size dispatch cost more than the move (percentile 1.20x of TA-Lib, whose glibc `memmove` is cheaper).
inline fn shiftDown1(s: []f64) void {
    if (s.len < 2) return;
    const V = @Vector(4, f64);
    const m = s.len - 1;
    if (m < 4) {
        for (0..m) |i| s[i] = s[i + 1];
        return;
    }
    // The last four moves loaded first and stored last: they overlap the loop's last stores with the same values,
    // and no scalar tail loop (a second loop exit to mispredict) is needed.
    const tail: V = s[m - 3 ..][0..4].*;
    var i: usize = 0;
    while (i + 4 <= m) : (i += 4) s[i..][0..4].* = @as(V, s[i + 1 ..][0..4].*);
    s[m - 4 ..][0..4].* = tail;
}

/// `@memmove(s[1..], s[0 .. s.len - 1])` inline, four lanes at a time from the high end.
inline fn shiftUp1(s: []f64) void {
    if (s.len < 2) return;
    const V = @Vector(4, f64);
    var e = s.len - 1; // values s[0..e] move to s[1..e + 1]
    if (e < 4) {
        while (e > 0) : (e -= 1) s[e] = s[e - 1];
        return;
    }
    const head: V = s[0..4].*; // the first four moves (s[1..5] = s[0..4]), stored last as in `shiftDown1`
    while (e >= 4) : (e -= 4) s[e - 3 ..][0..4].* = @as(V, s[e - 4 ..][0..4].*);
    s[1..5].* = head;
}

pub const MedianParams = struct { period: usize = 30 };

/// Rolling median: the window is carried twice, by age (the input ring) and by
/// value (`sorted`, equal values in age order, so a zero keeps its sign). An
/// even window averages the two central values. NaN inputs are not ordered
/// consistently (TA-Lib's behaviour there is unspecified too).
pub const MedianCore = struct {
    pub const In = K.X(f64);
    pub const Out = f64;
    pub const Params = MedianParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return K.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    n: usize = 0,
    p: usize,
    sorted: []f64,
    /// No NaN has entered the window yet, so `sorted` is ordered and the searches can be counts.
    clean: bool = true,

    pub fn validate(p: Params) Error!void {
        if (p.period < 2 or p.period > 10000) return error.BadParam;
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
    pub fn init(p: Params, scratch: []f64) Error!MedianCore {
        try validate(p);
        if (scratch.len < p.period) return error.BadParam;
        return .{ .p = p.period, .sorted = scratch[0..p.period] };
    }
    fn compute(self: *const MedianCore, x: f64) f64 {
        const retained = self.sorted[0 .. self.p - 1];
        return self.computeAt(x, upperIdx(retained, x, self.clean and !std.math.isNan(x)));
    }
    /// `compute` with `pos = upperBound(retained, x)` given.
    fn computeAt(self: *const @This(), x: f64, pos: usize) f64 {
        const retained = self.sorted[0 .. self.p - 1];
        const lo_idx = (self.p - 1) / 2;
        const hi_idx = self.p / 2;
        const lower = if (lo_idx < pos) retained[lo_idx] else if (lo_idx == pos) x else retained[lo_idx - 1];
        const upper = if (hi_idx < pos) retained[hi_idx] else if (hi_idx == pos) x else retained[hi_idx - 1];
        if (lo_idx == hi_idx) return lower;
        return (lower + upper) / 2.0;
    }
    pub fn peekStep(self: *const MedianCore, _: anytype, b: In) ?f64 {
        if (self.n + 1 < self.p) return null;
        return self.compute(b.x);
    }
    pub fn step(self: *MedianCore, src: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        if (std.math.isNan(b.x)) self.clean = false; // for good: a NaN may stay in `sorted` (see sortedReplace)
        if (n + 1 < self.p) {
            sortedInsert(self.sorted, n, b.x, self.clean);
            return null;
        }
        const retained = self.sorted[0 .. self.p - 1];
        const old = src.at(n + 1 - self.p).x;
        if (retained.len == 0) return self.compute(b.x);
        if (self.clean) {
            // One pass gives both positions; `upperBound(retained, x)` serves the answer and the shift.
            const pos, const low = countBoth(retained, b.x, old);
            const out = self.computeAt(b.x, pos);
            replaceAt(retained, pos, low, b.x);
            return out;
        }
        const out = self.compute(b.x);
        sortedReplace(retained, old, b.x);
        return out;
    }
};
pub fn medianLookback(p: MedianParams) Error!usize {
    try MedianCore.validate(p);
    return MedianCore.lookback(p);
}
pub fn median(comptime T: type, gpa: std.mem.Allocator, in: []const T, out: []T, p: MedianParams) core.AllocError!usize {
    return K.batchScratch(T, MedianCore, gpa, p, .{ .x = in }, .{out});
}
pub fn MedianStream(comptime T: type) type {
    return K.SingleStream(T, MedianCore);
}

pub const PercentileParams = struct {
    period: usize = 100,
    /// 0 .. 100 (nearest rank: the `ceil(percentile * period / 100)`-th smallest of the window).
    percentile: f64 = 50.0,
};

pub const PercentileCore = struct {
    pub const In = K.X(f64);
    pub const Out = f64;
    pub const Params = PercentileParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return K.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    n: usize = 0,
    p: usize,
    rank: usize,
    sorted: []f64,
    /// As `MedianCore.clean`.
    clean: bool = true,

    pub fn validate(p: Params) Error!void {
        if (p.period < 2 or p.period > 10000) return error.BadParam;
        if (!(p.percentile >= 0.0 and p.percentile <= 100.0)) return error.BadParam;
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
    pub fn init(p: Params, scratch: []f64) Error!PercentileCore {
        try validate(p);
        if (scratch.len < p.period) return error.BadParam;
        // the multiply stays left of the divide: (P*n)/100
        const r: usize = @intFromFloat(@ceil(p.percentile * pf(p.period) / 100.0));
        return .{ .p = p.period, .rank = std.math.clamp(r, 1, p.period), .sorted = scratch[0..p.period] };
    }
    fn compute(self: *const PercentileCore, x: f64) f64 {
        const retained = self.sorted[0 .. self.p - 1];
        return self.computeAt(x, upperIdx(retained, x, self.clean and !std.math.isNan(x)));
    }
    /// `compute` with `pos = upperBound(retained, x)` given.
    fn computeAt(self: *const @This(), x: f64, pos: usize) f64 {
        const retained = self.sorted[0 .. self.p - 1];
        const k = self.rank - 1;
        // Selects, not branches: on a random walk `pos` falls on either side of the rank about half the time.
        // (`retained` holds `period - 1 >= 1` values, so index `k -| 1` is in range.)
        const v = retained[if (k < pos) k else k -| 1];
        return if (k == pos) x else v;
    }
    pub fn peekStep(self: *const PercentileCore, _: anytype, b: In) ?f64 {
        if (self.n + 1 < self.p) return null;
        return self.compute(b.x);
    }
    pub fn step(self: *PercentileCore, src: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        if (std.math.isNan(b.x)) self.clean = false; // for good: a NaN may stay in `sorted` (see sortedReplace)
        if (n + 1 < self.p) {
            sortedInsert(self.sorted, n, b.x, self.clean);
            return null;
        }
        const retained = self.sorted[0 .. self.p - 1];
        const old = src.at(n + 1 - self.p).x;
        if (retained.len == 0) return self.compute(b.x);
        if (self.clean) {
            // One pass gives both positions; `upperBound(retained, x)` serves the answer and the shift.
            const pos, const low = countBoth(retained, b.x, old);
            const out = self.computeAt(b.x, pos);
            replaceAt(retained, pos, low, b.x);
            return out;
        }
        const out = self.compute(b.x);
        sortedReplace(retained, old, b.x);
        return out;
    }
};
pub fn percentileLookback(p: PercentileParams) Error!usize {
    try PercentileCore.validate(p);
    return PercentileCore.lookback(p);
}
pub fn percentile(comptime T: type, gpa: std.mem.Allocator, in: []const T, out: []T, p: PercentileParams) core.AllocError!usize {
    return K.batchScratch(T, PercentileCore, gpa, p, .{ .x = in }, .{out});
}
pub fn PercentileStream(comptime T: type) type {
    return K.SingleStream(T, PercentileCore);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "var, stddev: hand-checked" {
    var out: [3]f64 = undefined;
    // window (1,3): population variance 1; (3,2): 0.25
    _ = try variance(f64, &.{ 1, 3, 2 }, &out, .{ .period = 2 });
    try testing.expectEqual(@as(f64, 1), out[1]);
    try testing.expectEqual(@as(f64, 0.25), out[2]);
    _ = try stddev(f64, &.{ 1, 3, 2 }, &out, .{ .period = 2, .nbdev = 2 });
    try testing.expectEqual(@as(f64, 2), out[1]);
    try testing.expectEqual(@as(f64, 1), out[2]);
    // VAR at period 1 is 0
    _ = try variance(f64, &.{ 4, 7, 9 }, &out, .{ .period = 1 });
    try testing.expectEqualSlices(f64, &.{ 0, 0, 0 }, &out);
}

test "linear regression family on an exact line" {
    // y = 2i + 1, period 5: at bar n the window starts at i0 = n-4: b = 2*i0+1, m = 2.
    var ys: [10]f64 = undefined;
    for (&ys, 0..) |*y, i| y.* = 2.0 * @as(f64, @floatFromInt(i)) + 1.0;
    var out: [10]f64 = undefined;
    try testing.expectEqual(@as(usize, 4), try linearreg(f64, &ys, &out, .{ .period = 5 }));
    try testing.expectApproxEqAbs(@as(f64, 2 * 7 + 1), out[7], 1e-9);
    _ = try linearregSlope(f64, &ys, &out, .{ .period = 5 });
    try testing.expectApproxEqAbs(@as(f64, 2), out[7], 1e-12);
    _ = try linearregIntercept(f64, &ys, &out, .{ .period = 5 });
    try testing.expectApproxEqAbs(@as(f64, 2 * 3 + 1), out[7], 1e-9);
    _ = try tsf(f64, &ys, &out, .{ .period = 5 });
    try testing.expectApproxEqAbs(@as(f64, 2 * 8 + 1), out[7], 1e-9);
    _ = try linearregAngle(f64, &ys, &out, .{ .period = 5 });
    try testing.expectApproxEqAbs(std.math.atan(@as(f64, 2)) * 180.0 / std.math.pi, out[7], 1e-9);
}

test "median, percentile, percentrank: hand-checked" {
    const gpa = testing.allocator;
    var out: [5]f64 = undefined;
    // period 3 over 5 1 4 2 8: (1,4,5) -> 4, (1,2,4) -> 2, (2,4,8) -> 4
    _ = try median(f64, gpa, &.{ 5, 1, 4, 2, 8 }, &out, .{ .period = 3 });
    try testing.expectEqualSlices(f64, &.{ 4, 2, 4 }, out[2..]);
    // period 4: sorted (1,2,4,5) -> (2+4)/2 = 3
    _ = try median(f64, gpa, &.{ 5, 1, 4, 2, 8 }, &out, .{ .period = 4 });
    try testing.expectEqual(@as(f64, 3), out[3]);
    // percentile period 4 over 5 1 4 2: sorted 1 2 4 5: 50 -> rank 2 -> 2, 100 -> 5, 0 -> 1, 75 -> rank 3 -> 4
    _ = try percentile(f64, gpa, &.{ 5, 1, 4, 2, 8 }, &out, .{ .period = 4, .percentile = 50 });
    try testing.expectEqual(@as(f64, 2), out[3]);
    _ = try percentile(f64, gpa, &.{ 5, 1, 4, 2, 8 }, &out, .{ .period = 4, .percentile = 100 });
    try testing.expectEqual(@as(f64, 5), out[3]);
    _ = try percentile(f64, gpa, &.{ 5, 1, 4, 2, 8 }, &out, .{ .period = 4, .percentile = 0 });
    try testing.expectEqual(@as(f64, 1), out[3]);
    _ = try percentile(f64, gpa, &.{ 5, 1, 4, 2, 8 }, &out, .{ .period = 4, .percentile = 75 });
    try testing.expectEqual(@as(f64, 4), out[3]);
    // percentrank period 3: bar 3 value 4 over (1,2,3): 3/3*100; bar 4 value 0 over (2,3,4): 0.
    _ = try percentrank(f64, &.{ 1, 2, 3, 4, 0 }, &out, .{ .period = 3 });
    try testing.expectEqual(@as(f64, 100), out[3]);
    try testing.expectEqual(@as(f64, 0), out[4]);
}

test "median keeps the sign of a zero (equal values stay in age order)" {
    const gpa = testing.allocator;
    var out: [5]f64 = undefined;
    const nz = -0.0;
    // period 3 over +0 -0 +0 -0 +0: all medians are the middle of three equal zeros: the age-ordered middle.
    _ = try median(f64, gpa, &.{ 0.0, nz, 0.0, nz, 0.0 }, &out, .{ .period = 3 });
    // window (+0,-0,+0): sorted in age order -> middle is -0; window (-0,+0,-0) -> +0; (+0,-0,+0) -> -0
    try testing.expect(std.math.signbit(out[2]));
    try testing.expect(!std.math.signbit(out[3]));
    try testing.expect(std.math.signbit(out[4]));
}

test "kurtosis and correl, beta: closed forms" {
    var out: [8]f64 = undefined;
    // uniform 1,2,3,4: G2 = -1.2
    try testing.expectEqual(@as(usize, 3), try kurtosis(f64, &.{ 1, 2, 3, 4, 3, 2, 1, 2 }, &out, .{ .period = 4 }));
    try testing.expectApproxEqAbs(@as(f64, -1.2), out[3], 1e-12);
    // y = 2x + 1 correlates perfectly, anti-correlated with -x
    const xs = [_]f64{ 1, 3, 2, 5, 4, 6, 8, 7 };
    var ys: [8]f64 = undefined;
    var ns: [8]f64 = undefined;
    for (xs, &ys, &ns) |x, *y, *m| {
        y.* = 2 * x + 1;
        m.* = -x;
    }
    try testing.expectEqual(@as(usize, 3), try correl(f64, &xs, &ys, &out, .{ .period = 4 }));
    try testing.expectApproxEqAbs(@as(f64, 1), out[5], 1e-12);
    _ = try correl(f64, &xs, &ns, &out, .{ .period = 4 });
    try testing.expectApproxEqAbs(@as(f64, -1), out[5], 1e-12);
    // beta of a series against itself is 1
    try testing.expectEqual(@as(usize, 4), try beta(f64, &xs, &xs, &out, .{ .period = 4 }));
    try testing.expectApproxEqAbs(@as(f64, 1), out[6], 1e-9);
}

test "median, percentile: a NaN in the data never takes an index out of the sorted copy (sweep IND-2)" {
    var prng = std.Random.DefaultPrng.init(0x1d2);
    const r = prng.random();
    var xs: [160]f64 = undefined;
    var out: [160]f64 = undefined;
    for (0..300) |round| {
        for (&xs) |*x| x.* = if (r.uintLessThan(u8, 6) == 0) std.math.nan(f64) else @floatFromInt(r.intRangeAtMost(i8, -4, 4));
        const period = 2 + round % 11;
        const lb = try median(f64, testing.allocator, &xs, &out, .{ .period = period });
        try testing.expectEqual(period - 1, lb);
        _ = try percentile(f64, testing.allocator, &xs, &out, .{ .period = period, .percentile = 40 });
        const need = try MedianStream(f64).bufLen(.{ .period = period });
        const buf = try testing.allocator.alloc(f64, need);
        defer testing.allocator.free(buf);
        var s = try MedianStream(f64).init(.{ .period = period }, buf);
        for (xs) |x| _ = s.update(x);
    }
}

/// MEDIAN (`rank == 0`) / PERCENTILE over `xs` as the cores ran before the counting fast path: every position by
/// `upperBound` / `lowerBound`, NaN or not. The counts must answer the same bits while the window is NaN-free, and the
/// searches must take over (for good) once a NaN has entered it.
fn searchRolling(xs: []const f64, out: []f64, sorted: []f64, p: usize, rank: usize) void {
    for (xs, out, 0..) |x, *o, n| {
        if (n + 1 < p) {
            const pos = upperBound(sorted[0..n], x);
            var j = n;
            while (j > pos) : (j -= 1) sorted[j] = sorted[j - 1];
            sorted[pos] = x;
            o.* = std.math.nan(f64);
            continue;
        }
        const s = sorted[0 .. p - 1];
        const pos = upperBound(s, x);
        const at = struct {
            fn f(r: []const f64, v: f64, ps: usize, k: usize) f64 {
                return if (k < ps) r[k] else if (k == ps) v else r[k - 1];
            }
        }.f;
        if (rank == 0) {
            const lo = at(s, x, pos, (p - 1) / 2);
            const hi = at(s, x, pos, p / 2);
            o.* = if ((p - 1) / 2 == p / 2) lo else (lo + hi) / 2.0;
        } else {
            o.* = at(s, x, pos, rank - 1);
        }
        var j = @min(lowerBound(s, xs[n + 1 - p]), s.len - 1);
        if (j < pos) {
            while (j + 1 < pos) : (j += 1) s[j] = s[j + 1];
            s[pos - 1] = x;
        } else {
            while (j > pos) : (j -= 1) s[j] = s[j - 1];
            s[pos] = x;
        }
    }
}

test "median, percentile: the counting fast path answers the searches' bits, and a NaN hands over to the searches" {
    var prng = std.Random.DefaultPrng.init(0x3ed1a);
    const r = prng.random();
    var xs: [240]f64 = undefined;
    var got: [240]f64 = undefined;
    var want: [240]f64 = undefined;
    var sorted: [40]f64 = undefined;
    for (0..400) |round| {
        // Small integers and signed zeros (ties everywhere, the sign of a zero shows the order of equals); every
        // other round a few NaN from a random bar on, so the window is clean first and NaN-tainted after.
        const nan_from: usize = if (round % 2 == 0) xs.len else r.uintLessThan(usize, xs.len);
        for (&xs, 0..) |*x, i| {
            const v = r.intRangeAtMost(i8, -3, 3);
            x.* = if (i >= nan_from and r.uintLessThan(u8, 5) == 0) std.math.nan(f64) else if (v == 0 and r.boolean()) -0.0 else @floatFromInt(v);
        }
        const period = 2 + round % 38;
        const pct: f64 = @floatFromInt(r.uintAtMost(u8, 100));
        _ = try median(f64, testing.allocator, &xs, &got, .{ .period = period });
        searchRolling(&xs, &want, &sorted, period, 0);
        for (got, want) |g, w| try testing.expectEqual(@as(u64, @bitCast(w)), @as(u64, @bitCast(g)));
        const pr = try PercentileCore.init(.{ .period = period, .percentile = pct }, &sorted);
        _ = try percentile(f64, testing.allocator, &xs, &got, .{ .period = period, .percentile = pct });
        searchRolling(&xs, &want, &sorted, period, pr.rank);
        for (got, want) |g, w| try testing.expectEqual(@as(u64, @bitCast(w)), @as(u64, @bitCast(g)));
    }
}

test "statistic: BadParam edges" {
    const gpa = testing.allocator;
    var out: [8]f64 = undefined;
    const z = [_]f64{ 1, 2, 3, 4, 5, 6, 7, 8 };
    try testing.expectError(error.BadParam, variance(f64, &z, &out, .{ .period = 0 }));
    try testing.expectError(error.BadParam, variance(f64, &z, &out, .{ .nbdev = 4e37 }));
    try testing.expectError(error.BadParam, stddev(f64, &z, &out, .{ .period = 1 }));
    try testing.expectError(error.BadParam, linearreg(f64, &z, &out, .{ .period = 1 }));
    try testing.expectError(error.BadParam, tsf(f64, &z, &out, .{ .period = 100001 }));
    try testing.expectError(error.BadParam, percentrank(f64, &z, &out, .{ .period = 1 }));
    try testing.expectError(error.BadParam, percentrank(f64, &z, &out, .{ .period = 10001 }));
    try testing.expectError(error.BadParam, kurtosis(f64, &z, &out, .{ .period = 3 }));
    try testing.expectError(error.BadParam, kurtosis(f64, &z, &out, .{ .period = 10001 }));
    try testing.expectError(error.BadParam, correl(f64, &z, &z, &out, .{ .period = 0 }));
    try testing.expectError(error.BadParam, beta(f64, &z, &z, &out, .{ .period = 0 }));
    try testing.expectError(error.BadParam, beta(f64, &z, z[0..7], &out, .{}));
    try testing.expectError(error.BadParam, median(f64, gpa, &z, &out, .{ .period = 1 }));
    try testing.expectError(error.BadParam, median(f64, gpa, &z, &out, .{ .period = 10001 }));
    try testing.expectError(error.BadParam, percentile(f64, gpa, &z, &out, .{ .percentile = 101 }));
    try testing.expectError(error.BadParam, percentile(f64, gpa, &z, &out, .{ .percentile = -1 }));
    try testing.expectEqual(@as(usize, 5), try betaLookback(.{}));
    try testing.expectEqual(@as(usize, 29), try correlLookback(.{}));
    try testing.expectEqual(@as(usize, 100), try percentrankLookback(.{}));
    try testing.expectEqual(@as(usize, 99), try percentileLookback(.{}));
    try testing.expectEqual(@as(usize, 13), try tsfLookback(.{}));
}

test "statistic: batch == streaming, lookback == leading NaN" {
    var xs: [400]f64 = undefined;
    var ys: [400]f64 = undefined;
    th.walk(&xs, 31);
    th.walk(&ys, 32);
    inline for (.{ 2, 5, 14, 60 }) |per| {
        try th.checkOne(VarianceParams, VarianceStream, variance, varianceLookback, &xs, .{ .period = per });
        try th.checkOne(StddevParams, StddevStream, stddev, stddevLookback, &xs, .{ .period = per, .nbdev = 2 });
        try th.checkOne(LinearregParams, LinearregStream, linearreg, linearregLookback, &xs, .{ .period = per });
        try th.checkOne(LinearregParams, LinearregSlopeStream, linearregSlope, linearregSlopeLookback, &xs, .{ .period = per });
        try th.checkOne(LinearregParams, LinearregAngleStream, linearregAngle, linearregAngleLookback, &xs, .{ .period = per });
        try th.checkOne(LinearregParams, LinearregInterceptStream, linearregIntercept, linearregInterceptLookback, &xs, .{ .period = per });
        try th.checkOne(LinearregParams, TsfStream, tsf, tsfLookback, &xs, .{ .period = per });
        try th.checkOne(PercentrankParams, PercentrankStream, percentrank, percentrankLookback, &xs, .{ .period = per });
        try th.checkOne(KurtosisParams, KurtosisStream, kurtosis, kurtosisLookback, &xs, .{ .period = per + 3 });
        try K.checkCore(CorrelCore, .{ .period = per }, .{ .x = &xs, .y = &ys });
        try K.checkCore(BetaCore, .{ .period = per }, .{ .x = &xs, .y = &ys });
        try K.checkCore(MedianCore, .{ .period = per }, .{ .x = &xs });
        try K.checkCore(PercentileCore, .{ .period = per, .percentile = 30 }, .{ .x = &xs });
    }
    // a series that jumps by 1e5 (re-anchor triggers) and a long flat run
    var jag: [400]f64 = undefined;
    for (&jag, 0..) |*v, i| v.* = if (i % 37 == 0) 1.0e5 else 100.0 + @as(f64, @floatFromInt(i % 5));
    try K.checkCore(CorrelCore, .{ .period = 6 }, .{ .x = &jag, .y = &xs });
    try K.checkCore(BetaCore, .{ .period = 6 }, .{ .x = &jag, .y = &xs });
    try th.checkOne(LinearregParams, LinearregStream, linearreg, linearregLookback, &jag, .{ .period = 7 });
    try th.checkOne(KurtosisParams, KurtosisStream, kurtosis, kurtosisLookback, &jag, .{ .period = 9 });
    const flat: [100]f64 = @splat(42.0);
    try K.checkCore(CorrelCore, .{ .period = 5 }, .{ .x = &flat, .y = &flat });
}

test "var period 1: the shift is the first bar, so a huge first value answers 0, not inf - inf" {
    var out: [2]f64 = undefined;
    _ = try variance(f64, &.{ 1e200, 1e200 }, &out, .{ .period = 1 });
    try testing.expectEqualSlices(f64, &.{ 0.0, 0.0 }, &out);
}

test "linearreg family: the sliding recurrence loop is bitwise the stream, through re-anchors" {
    var x: [500]f64 = undefined;
    var prng = std.Random.DefaultPrng.init(33);
    const rnd = prng.random();
    // a huge stretch then tiny values: the leaving weight outgrows the window's sum (the cancellation re-anchor)
    for (&x, 0..) |*e, i| e.* = if (i < 60 or (i >= 300 and i < 330)) 1.0e9 * (1.0 + rnd.float(f64)) else 1.0e-3 * rnd.float(f64);
    var out: [500]f64 = undefined;
    var buf: [500]f64 = undefined;
    inline for (.{
        .{ linearreg, LinearregStream },
        .{ tsf, TsfStream },
        .{ linearregSlope, LinearregSlopeStream },
        .{ linearregAngle, LinearregAngleStream },
        .{ linearregIntercept, LinearregInterceptStream },
    }) |pair| {
        for ([_]usize{ 2, 5, 14, 30 }) |per| {
            const p = LinearregParams{ .period = per };
            _ = try pair[0](f64, &x, &out, p);
            var s = try pair[1](f64).init(p, buf[0..try pair[1](f64).bufLen(p)]);
            for (x, out) |v, o| {
                if (s.update(v)) |g| try testing.expect(th.sameBits(g, o)) else try testing.expect(std.math.isNan(o));
            }
        }
    }
}

test "linearreg family: the sums survive many re-anchors, against a window-by-window least squares" {
    var xs: [1500]f64 = undefined;
    @import("testhelp.zig").walk(&xs, 21);
    var v: [1500]f64 = undefined;
    var sl: [1500]f64 = undefined;
    var ic: [1500]f64 = undefined;
    for ([_]usize{ 2, 3, 5, 14 }) |per| {
        const lb = try linearreg(f64, &xs, &v, .{ .period = per });
        _ = try linearregSlope(f64, &xs, &sl, .{ .period = per });
        _ = try linearregIntercept(f64, &xs, &ic, .{ .period = per });
        const pn: f64 = @floatFromInt(per);
        const sx = pn * (pn - 1.0) / 2.0;
        const sxx = (pn - 1.0) * pn * (2.0 * pn - 1.0) / 6.0;
        for (lb..xs.len) |i| {
            var sy: f64 = 0.0;
            var sxy: f64 = 0.0;
            for (0..per) |k| {
                const y = xs[i + 1 - per + k];
                sy += y;
                sxy += @as(f64, @floatFromInt(k)) * y;
            }
            const slope = (pn * sxy - sx * sy) / (pn * sxx - sx * sx);
            const icpt = (sy - slope * sx) / pn;
            const tol = 1e-9 * (1.0 + @abs(sy));
            try std.testing.expectApproxEqAbs(slope, sl[i], tol);
            try std.testing.expectApproxEqAbs(icpt, ic[i], tol);
            try std.testing.expectApproxEqAbs(icpt + slope * (pn - 1.0), v[i], tol);
        }
    }
}
