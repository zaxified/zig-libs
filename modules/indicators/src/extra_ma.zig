// SPDX-License-Identifier: MIT
//! Moving averages, filters and stops beyond TA-Lib (the pandas-ta / Ehlers / Le Beau set):
//! FWMA, PWMA, SINWMA (window weights), HWMA (Holt-Winter), SSF and SSF3 (Ehlers'
//! super-smoother filters), HILO (Gann HiLo activator), CHANDELIER (Chandelier Exit) and VOSC
//! (volume oscillator).
//!
//!   - FWMA(p): weights `1, 1, 2, 3, 5, ...` (Fibonacci), the newest bar heaviest, `sum(w x) / sum(w)`;
//!     period 2..1000 (the weights grow past 1e208 beyond that).
//!   - PWMA(p): Pascal's triangle row `C(p-1, k)`, symmetric; period 2..500.
//!   - SINWMA(p): weights `sin((k+1) pi / (p+1))`, `k = 0 .. p-1` (oldest first), symmetric.
//!   - SWMA (pandas-ta's symmetric weighted MA) is TRIMA (weights `1, 2, .., 2, 1`): use `trima`.
//!   - HWMA(na, nb, nc): level F, velocity V, acceleration A,
//!     `F = (1-na)(F' + V' + A'/2) + na x`, `V = (1-nb)(V' + A') + nb (F - F')`, `A = (1-nc) A' + nc (V - V')`,
//!     answer `F + V + A/2`; F starts at the first bar, V and A at 0 (pandas-ta `hwma`). Lookback 0.
//!   - HWC(scalar, na, nb, nc, nd): Holt-Winter Channel (pandas-ta `hwc`): the HWMA as `middle`,
//!     `upper` / `lower` = `middle +/- scalar * sqrt(var)`, `var = (1-nd) var' + nd (price' - middle')^2` updated after
//!     the bar, so a bar uses the variance of the bars before it (zero width on bars 0 and 1). Lookback 0. pandas-ta's
//!     width and %-position columns are `upper - lower` and `(close - lower) / (upper - lower + eps)`: not outputs here.
//!   - SSF(p) / SSF3(p): Ehlers' two- and three-pole super smoother (published recurrences:
//!     2 pole `a = exp(-sqrt2 pi/p)`, `c2 = 2 a cos(sqrt2 pi/p)`, `c3 = -a^2`, `c1 = 1 - c2 - c3`,
//!     `y = c1 (x + x1)/2 + c2 y1 + c3 y2`; 3 pole `a = exp(-pi/p)`, `b = 2 a cos(1.738 pi/p)`,
//!     `c = a^2`, `coef2 = b + c`, `coef3 = -(c + b c)`, `coef4 = c c`, `coef1 = 1 - coef2 - coef3 - coef4`,
//!     `y = coef1 x + coef2 y1 + coef3 y2 + coef4 y3`),
//!     the first 2 (3) outputs are the input itself, lookback 0. Not the SWAK_BUTTER row (TA-Lib's
//!     Swiss Army Knife filter with its own constant 2.415).
//!   - HILO(high_length, low_length): Gann HiLo Activator. The trend turns long when the close rises
//!     above the SMA of the previous `high_length` highs and short when it falls below the SMA of
//!     the previous `low_length` lows, else it stays; the line is the SMA of the lows while long and
//!     the SMA of the highs while short, both through the current bar (pandas-ta `hilo`: no trigger
//!     keeps the previous line, and the line and the trend are NaN until the first trigger). Output `hilo`,
//!     `trend` (+1 / -1). Lookback `min(max(h, l - 1), max(l, h - 1))`, the first bar a trigger can produce a value.
//!   - CHANDELIER(p, mult): `long_exit = highest high(p) - mult * ATR(p)`, `short_exit = lowest low(p) + mult * ATR(p)`
//!     (Le Beau; the same first stops CKSP builds on), ATR as `atr`. Lookback `p` (+ unstable).
//!   - VOSC(short, long): `100 (SMA(volume, short) - SMA(volume, long)) / SMA(volume, long)` (tulipindicators' `vosc`):
//!     PVO with simple averages, so a zero slow average answers 0 (PVO's rule), not tulip's division by zero.

const std = @import("std");
const core = @import("core.zig");
const K = @import("vs_kit.zig");
const X = @import("xkit.zig");
const range = @import("range.zig");
const window = @import("window.zig");
const volume = @import("volume.zig");
const th = @import("testhelp.zig");
const Error = core.Error;
const Unstable = core.Unstable;
const pf = core.pf;

const empty_state = struct {};
const nan = std.math.nan(f64);

// ── FWMA / PWMA / SINWMA ────────────────────────────────────────────────────

pub const FwmaParams = struct { period: usize = 10 };
pub const PwmaParams = struct { period: usize = 10 };
pub const SinwmaParams = struct { period: usize = 14 };

const WKind = enum { fib, pascal, sine };

fn WeightedImpl(comptime P: type, comptime kind: WKind, comptime max_period: usize) type {
    return struct {
        pub const Params = P;
        pub const State = empty_state;
        pub const windowed = true;
        pub fn validate(p: Params) Error!void {
            if (p.period < 2 or p.period > max_period) return error.BadParam;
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
            var num: f64 = 0.0;
            var den: f64 = 0.0;
            var fa: f64 = 1.0; // Fibonacci pair
            var fb: f64 = 1.0;
            var c: f64 = 1.0; // C(p-1, k)
            for (0..p.period) |k| {
                const w: f64 = switch (kind) {
                    .fib => fa,
                    .pascal => c,
                    .sine => @sin(pf(k + 1) * std.math.pi / pf(p.period + 1)),
                };
                if (kind == .fib) {
                    const t = fa + fb;
                    fa = fb;
                    fb = t;
                }
                if (kind == .pascal) c = c * pf(p.period - 1 - k) / pf(k + 1);
                num += w * src.at(first + k).x;
                den += w;
            }
            return num / den;
        }
    };
}
pub const FwmaCore = X.Core(K.X, WeightedImpl(FwmaParams, .fib, 1000));
pub const PwmaCore = X.Core(K.X, WeightedImpl(PwmaParams, .pascal, 500));
pub const SinwmaCore = X.Core(K.X, WeightedImpl(SinwmaParams, .sine, core.max_period));

// ── HWMA ────────────────────────────────────────────────────────────────────

pub const HwmaParams = struct {
    na: f64 = 0.2,
    nb: f64 = 0.1,
    nc: f64 = 0.1,
};

const HwmaImpl = struct {
    pub const Params = HwmaParams;
    pub const State = struct { f: f64 = 0.0, v: f64 = 0.0, a: f64 = 0.0 };
    pub const windowed = false;
    fn unit(x: f64) bool {
        return x >= 0.0 and x <= 1.0;
    }
    pub fn validate(p: Params) Error!void {
        if (!(unit(p.na) and unit(p.nb) and unit(p.nc))) return error.BadParam;
    }
    pub fn ringLen(_: Params) usize {
        return 0;
    }
    pub fn lookback(_: Params) usize {
        return 0;
    }
    pub fn init(_: Params) Error!State {
        return .{};
    }
    pub fn step(s: *State, p: Params, _: anytype, n: usize, b: K.X(f64)) ?f64 {
        if (n == 0) s.f = b.x;
        const f = (1.0 - p.na) * (s.f + s.v + 0.5 * s.a) + p.na * b.x;
        const v = (1.0 - p.nb) * (s.v + s.a) + p.nb * (f - s.f);
        const a = (1.0 - p.nc) * s.a + p.nc * (v - s.v);
        s.f = f;
        s.v = v;
        s.a = a;
        return f + v + 0.5 * a;
    }
};
pub const HwmaCore = X.Core(K.X, HwmaImpl);

// ── HWC ─────────────────────────────────────────────────────────────────────

pub const HwcParams = struct {
    /// Channel half-width in standard deviations (pandas-ta `scalar`).
    scalar: f64 = 1.0,
    na: f64 = 0.2,
    nb: f64 = 0.1,
    nc: f64 = 0.1,
    /// Smoothing of the variance of the one-bar-old residual `price - middle`.
    nd: f64 = 0.1,
};

pub fn HwcOut(comptime T: type) type {
    return struct { upper: T, middle: T, lower: T };
}

/// Holt-Winter Channel (pandas-ta `hwc`, from the MetaTrader 5 code): the HWMA recurrence as the middle band, and
/// `middle +/- scalar * sqrt(var')` where `var' = (1-nd) var'' + nd (price' - middle')^2` runs one bar behind (the band
/// at bar t uses the variance known before bar t, so the first two bars have zero width). Lookback 0.
const HwcImpl = struct {
    pub const Params = HwcParams;
    pub const State = struct { f: f64 = 0.0, v: f64 = 0.0, a: f64 = 0.0, @"var": f64 = 0.0, price: f64 = 0.0, mid: f64 = 0.0 };
    pub const windowed = false;
    pub fn Outs(comptime T: type) type {
        return HwcOut(T);
    }
    fn unit(x: f64) bool {
        return x >= 0.0 and x <= 1.0;
    }
    pub fn validate(p: Params) Error!void {
        if (!(unit(p.na) and unit(p.nb) and unit(p.nc) and unit(p.nd))) return error.BadParam;
        if (!(p.scalar >= 0.0 and p.scalar <= 3e37)) return error.BadParam;
    }
    pub fn ringLen(_: Params) usize {
        return 0;
    }
    pub fn lookback(_: Params) usize {
        return 0;
    }
    pub fn init(_: Params) Error!State {
        return .{};
    }
    pub fn step(s: *State, p: Params, _: anytype, n: usize, b: K.X(f64)) ?HwcOut(f64) {
        if (n == 0) {
            s.f = b.x;
            s.price = b.x;
            s.mid = b.x;
        }
        const f = (1.0 - p.na) * (s.f + s.v + 0.5 * s.a) + p.na * b.x;
        const v = (1.0 - p.nb) * (s.v + s.a) + p.nb * (f - s.f);
        const a = (1.0 - p.nc) * s.a + p.nc * (v - s.v);
        const mid = f + v + 0.5 * a;
        const dev = s.price - s.mid;
        const sd = @sqrt(s.@"var");
        s.@"var" = (1.0 - p.nd) * s.@"var" + p.nd * dev * dev;
        s.f = f;
        s.v = v;
        s.a = a;
        s.price = b.x;
        s.mid = mid;
        return .{ .upper = mid + p.scalar * sd, .middle = mid, .lower = mid - p.scalar * sd };
    }
};
pub const HwcCore = X.Core(K.X, HwcImpl);

// ── SSF / SSF3 ──────────────────────────────────────────────────────────────

pub const SsfParams = struct { period: usize = 20 };
pub const Ssf3Params = SsfParams;

const SsfState = struct { c1: f64 = 0, c2: f64 = 0, c3: f64 = 0, c4: f64 = 0, x1: f64 = 0, y1: f64 = 0, y2: f64 = 0, y3: f64 = 0 };

fn SsfImpl(comptime three: bool) type {
    return struct {
        pub const Params = SsfParams;
        pub const State = SsfState;
        pub const windowed = false;
        pub fn validate(p: Params) Error!void {
            try core.checkPeriod(p.period, 2);
        }
        pub fn ringLen(_: Params) usize {
            return 0;
        }
        pub fn lookback(_: Params) usize {
            return 0;
        }
        pub fn init(p: Params) Error!State {
            const per = pf(p.period);
            var s: State = .{};
            if (three) {
                const a = @exp(-std.math.pi / per);
                const b = 2.0 * a * @cos(1.738 * std.math.pi / per);
                const c = a * a;
                s.c2 = b + c;
                s.c3 = -(c + b * c);
                s.c4 = c * c;
                s.c1 = 1.0 - s.c2 - s.c3 - s.c4;
            } else {
                const w = @sqrt(2.0) * std.math.pi / per;
                const a = @exp(-w);
                s.c2 = 2.0 * a * @cos(w);
                s.c3 = -(a * a);
                s.c1 = 1.0 - s.c2 - s.c3;
            }
            return s;
        }
        pub fn step(s: *State, _: Params, _: anytype, n: usize, b: K.X(f64)) ?f64 {
            const x = b.x;
            const y = if (three)
                (if (n < 3) x else s.c1 * x + s.c2 * s.y1 + s.c3 * s.y2 + s.c4 * s.y3)
            else
                (if (n < 2) x else s.c1 * ((x + s.x1) * 0.5) + s.c2 * s.y1 + s.c3 * s.y2);
            s.x1 = x;
            s.y3 = s.y2;
            s.y2 = s.y1;
            s.y1 = y;
            return y;
        }
    };
}
pub const SsfCore = X.Core(K.X, SsfImpl(false));
pub const Ssf3Core = X.Core(K.X, SsfImpl(true));

// ── HILO ────────────────────────────────────────────────────────────────────

pub const HiloParams = struct {
    high_length: usize = 13,
    low_length: usize = 21,
};

pub fn HiloOut(comptime T: type) type {
    return struct { hilo: T, trend: T };
}

/// pandas-ta `hilo`: from bar 1 on, a close above the SMA of the previous `high_length` highs turns the activator
/// long (`hilo` = SMA of the lows through this bar), a close below the SMA of the previous `low_length` lows turns
/// it short (`hilo` = SMA of the highs through this bar), otherwise the previous `hilo` stays. It is NaN until the
/// first trigger (and while the average of the new side is not complete); `trend` is +1 / -1 for the side of the
/// last trigger, NaN before the first one.
const HiloImpl = struct {
    pub const Params = HiloParams;
    pub const State = struct { line: f64 = nan, trend: f64 = nan };
    pub const windowed = true;
    pub fn Outs(comptime T: type) type {
        return HiloOut(T);
    }
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.high_length, 1);
        try core.checkPeriod(p.low_length, 1);
    }
    pub fn ringLen(p: Params) usize {
        return @max(p.high_length, p.low_length) + 1;
    }
    /// The first bar at which a trigger can produce a value: both previous and current averages of the side
    /// it needs exist (long: previous highs, current lows; short: previous lows, current highs).
    pub fn lookback(p: Params) usize {
        const hl = p.high_length;
        const ll = p.low_length;
        return @min(@max(hl, ll - 1), @max(ll, hl - 1));
    }
    pub fn init(_: Params) Error!State {
        return .{};
    }
    /// SMA of `len` bars of the field ending at bar `end` (inclusive); NaN while the window is not complete.
    fn avg(src: anytype, comptime field: []const u8, end: usize, len: usize) f64 {
        if (end + 1 < len) return nan;
        var sum: f64 = 0.0;
        for (end + 1 - len..end + 1) |i| sum += @field(src.at(i), field);
        return sum / pf(len);
    }
    pub fn step(s: *State, p: Params, src: anytype, n: usize, b: K.Hlc(f64)) ?HiloOut(f64) {
        if (n == 0) return null;
        const hi_prev = avg(src, "high", n - 1, p.high_length);
        const lo_prev = avg(src, "low", n - 1, p.low_length);
        if (b.close > hi_prev) {
            s.trend = 1.0;
            s.line = avg(src, "low", n, p.low_length);
        } else if (b.close < lo_prev) {
            s.trend = -1.0;
            s.line = avg(src, "high", n, p.high_length);
        }
        if (n < lookback(p)) return null;
        return .{ .hilo = s.line, .trend = s.trend };
    }
};
pub const HiloCore = X.Core(K.Hlc, HiloImpl);

// ── CHANDELIER ──────────────────────────────────────────────────────────────

pub const ChandelierParams = struct {
    period: usize = 22,
    multiplier: f64 = 3.0,
    unstable: Unstable = core.no_unstable,
};

pub fn ChandelierOut(comptime T: type) type {
    return struct { long_exit: T, short_exit: T };
}

const ChandelierImpl = struct {
    pub const Params = ChandelierParams;
    pub const State = struct {
        atr: range.AtrCoreT = undefined,
        hi: window.MaxCore = undefined,
        lo: window.MinCore = undefined,
    };
    pub const windowed = true;
    pub fn Outs(comptime T: type) type {
        return ChandelierOut(T);
    }
    fn atrParams(p: Params) range.AtrParams {
        return .{ .period = p.period, .unstable = p.unstable };
    }
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 2);
        if (!(p.multiplier >= 0.0 and p.multiplier <= 3e37)) return error.BadParam;
        try p.unstable.check();
    }
    pub fn ringLen(p: Params) usize {
        return p.period;
    }
    pub fn lookback(p: Params) usize {
        return range.AtrCoreT.lookback(atrParams(p));
    }
    pub fn init(p: Params) Error!State {
        return .{
            .atr = try range.AtrCoreT.init(atrParams(p)),
            .hi = window.MaxCore.initAny(p.period),
            .lo = window.MinCore.initAny(p.period),
        };
    }
    pub fn step(s: *State, p: Params, src: anytype, _: usize, b: K.Hlc(f64)) ?ChandelierOut(f64) {
        const hh = s.hi.step(K.field(src, "high"), b.high);
        const ll = s.lo.step(K.field(src, "low"), b.low);
        const a = s.atr.step(.{ .high = b.high, .low = b.low, .close = b.close }) orelse return null;
        const band = p.multiplier * a;
        return .{ .long_exit = hh.? - band, .short_exit = ll.? + band };
    }
};
pub const ChandelierCore = X.Core(K.Hlc, ChandelierImpl);

// ── VOSC ────────────────────────────────────────────────────────────────────

pub const VoscParams = struct {
    short: usize = 5,
    long: usize = 10,
};

const VoscImpl = struct {
    pub const Params = VoscParams;
    pub const State = volume.PvoCore;
    pub const windowed = true;
    fn pvoParams(p: Params) volume.PvoParams {
        return .{ .fast = p.short, .slow = p.long, .ma = .sma };
    }
    pub fn validate(p: Params) Error!void {
        if (p.short >= p.long) return error.BadParam;
        try volume.PvoCore.validate(pvoParams(p));
    }
    pub fn ringLen(p: Params) usize {
        return volume.PvoCore.ringLen(pvoParams(p));
    }
    pub fn lookback(p: Params) usize {
        return volume.PvoCore.lookback(pvoParams(p));
    }
    pub fn init(p: Params) Error!State {
        return volume.PvoCore.init(pvoParams(p));
    }
    pub fn step(s: *State, _: Params, src: anytype, _: usize, b: K.V(f64)) ?f64 {
        return s.step(src, b);
    }
};
pub const VoscCore = X.Core(K.V, VoscImpl);

// ── public API ──────────────────────────────────────────────────────────────

pub fn fwmaLookback(p: FwmaParams) Error!usize {
    try FwmaCore.validate(p);
    return FwmaCore.lookback(p);
}
pub fn fwma(comptime T: type, in: []const T, out: []T, p: FwmaParams) Error!usize {
    return K.batch(T, FwmaCore, p, .{ .x = in }, .{out});
}
pub fn FwmaStream(comptime T: type) type {
    return K.SingleStream(T, FwmaCore);
}
pub fn pwmaLookback(p: PwmaParams) Error!usize {
    try PwmaCore.validate(p);
    return PwmaCore.lookback(p);
}
pub fn pwma(comptime T: type, in: []const T, out: []T, p: PwmaParams) Error!usize {
    return K.batch(T, PwmaCore, p, .{ .x = in }, .{out});
}
pub fn PwmaStream(comptime T: type) type {
    return K.SingleStream(T, PwmaCore);
}
pub fn sinwmaLookback(p: SinwmaParams) Error!usize {
    try SinwmaCore.validate(p);
    return SinwmaCore.lookback(p);
}
pub fn sinwma(comptime T: type, in: []const T, out: []T, p: SinwmaParams) Error!usize {
    return K.batch(T, SinwmaCore, p, .{ .x = in }, .{out});
}
pub fn SinwmaStream(comptime T: type) type {
    return K.SingleStream(T, SinwmaCore);
}
pub fn hwmaLookback(p: HwmaParams) Error!usize {
    try HwmaCore.validate(p);
    return HwmaCore.lookback(p);
}
pub fn hwma(comptime T: type, in: []const T, out: []T, p: HwmaParams) Error!usize {
    return K.batch(T, HwmaCore, p, .{ .x = in }, .{out});
}
pub fn HwmaStream(comptime T: type) type {
    return K.SingleStream(T, HwmaCore);
}
pub fn hwcLookback(p: HwcParams) Error!usize {
    try HwcCore.validate(p);
    return HwcCore.lookback(p);
}
pub fn hwc(comptime T: type, in: []const T, upper: []T, middle: []T, lower: []T, p: HwcParams) Error!usize {
    return K.batch(T, HwcCore, p, .{ .x = in }, .{ upper, middle, lower });
}
pub fn HwcStream(comptime T: type) type {
    return K.Stream(T, HwcCore);
}
pub fn ssfLookback(p: SsfParams) Error!usize {
    try SsfCore.validate(p);
    return SsfCore.lookback(p);
}
pub fn ssf(comptime T: type, in: []const T, out: []T, p: SsfParams) Error!usize {
    return K.batch(T, SsfCore, p, .{ .x = in }, .{out});
}
pub fn SsfStream(comptime T: type) type {
    return K.SingleStream(T, SsfCore);
}
pub fn ssf3Lookback(p: Ssf3Params) Error!usize {
    try Ssf3Core.validate(p);
    return Ssf3Core.lookback(p);
}
pub fn ssf3(comptime T: type, in: []const T, out: []T, p: Ssf3Params) Error!usize {
    return K.batch(T, Ssf3Core, p, .{ .x = in }, .{out});
}
pub fn Ssf3Stream(comptime T: type) type {
    return K.SingleStream(T, Ssf3Core);
}
pub fn hiloLookback(p: HiloParams) Error!usize {
    try HiloCore.validate(p);
    return HiloCore.lookback(p);
}
pub fn hilo(comptime T: type, high: []const T, low: []const T, close: []const T, out_hilo: []T, out_trend: []T, p: HiloParams) Error!usize {
    return K.batch(T, HiloCore, p, .{ .high = high, .low = low, .close = close }, .{ out_hilo, out_trend });
}
pub fn HiloStream(comptime T: type) type {
    return K.Stream(T, HiloCore);
}
pub fn chandelierLookback(p: ChandelierParams) Error!usize {
    try ChandelierCore.validate(p);
    return ChandelierCore.lookback(p);
}
pub fn chandelier(comptime T: type, high: []const T, low: []const T, close: []const T, out_long: []T, out_short: []T, p: ChandelierParams) Error!usize {
    return K.batch(T, ChandelierCore, p, .{ .high = high, .low = low, .close = close }, .{ out_long, out_short });
}
pub fn ChandelierStream(comptime T: type) type {
    return K.Stream(T, ChandelierCore);
}
pub fn voscLookback(p: VoscParams) Error!usize {
    try VoscCore.validate(p);
    return VoscCore.lookback(p);
}
pub fn vosc(comptime T: type, vol: []const T, out: []T, p: VoscParams) Error!usize {
    return K.batch(T, VoscCore, p, .{ .volume = vol }, .{out});
}
pub fn VoscStream(comptime T: type) type {
    return K.Stream(T, VoscCore);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

// KATs are hand-computed from the definitions in the header (no foreign run).

test "fwma, pwma, sinwma: hand vectors" {
    var out: [4]f64 = undefined;
    // Fibonacci weights 1,1,2 over (1,2,3): (1 + 2 + 6) / 4
    try testing.expectEqual(@as(usize, 2), try fwma(f64, &[_]f64{ 1, 2, 3, 4 }, &out, .{ .period = 3 }));
    try testing.expectEqual(@as(f64, 2.25), out[2]);
    try testing.expectEqual(@as(f64, (2.0 + 3.0 + 8.0) / 4.0), out[3]); // (2,3,4)
    // Pascal weights 1,2,1 over (1,2,3) and 1,3,3,1 over (1,2,3,4)
    _ = try pwma(f64, &[_]f64{ 1, 2, 3, 4 }, &out, .{ .period = 3 });
    try testing.expectEqual(@as(f64, 2.0), out[2]);
    try testing.expectEqual(@as(f64, 3.0), out[3]);
    _ = try pwma(f64, &[_]f64{ 1, 2, 3, 5 }, &out, .{ .period = 4 });
    try testing.expectEqual(@as(f64, (1.0 + 6.0 + 9.0 + 5.0) / 8.0), out[3]);
    // sine weights s, 1, s with s = sin(pi/4) over (1,2,6)
    const s = @sin(std.math.pi / 4.0);
    _ = try sinwma(f64, &[_]f64{ 1, 2, 6, 6 }, &out, .{ .period = 3 });
    try testing.expectApproxEqRel((s * 1.0 + 2.0 + s * 6.0) / (2.0 * s + 1.0), out[2], 1e-14);
    try testing.expectError(error.BadParam, fwma(f64, &[_]f64{ 1, 2 }, out[0..2], .{ .period = 1 }));
    try testing.expectError(error.BadParam, pwma(f64, &[_]f64{ 1, 2 }, out[0..2], .{ .period = 501 }));
}

test "hwc: hand vectors" {
    var u: [4]f64 = undefined;
    var m: [4]f64 = undefined;
    var l: [4]f64 = undefined;
    // Defaults, x = 10, 20, 20, 15. The middle is the HWMA (10, 12.21, 14.16054, 14.77221796); the variance of
    // (price' - middle') is 0 after bars 0 and 1, so those bars have zero width. After bar 2: 0.1 * (20 - 12.21)^2 =
    // 6.06841, so bar 3 is middle +/- sqrt(6.06841) = 14.77221796 +/- 2.463416...
    try testing.expectEqual(@as(usize, 0), try hwc(f64, &[_]f64{ 10, 20, 20, 15 }, &u, &m, &l, .{}));
    const mid = [_]f64{ 10.0, 12.21, 14.16054, 14.772217960000003 };
    for (mid[0..3], 0..) |e, i| {
        try testing.expectApproxEqAbs(e, m[i], 1e-12);
        try testing.expectEqual(m[i], u[i]);
        try testing.expectEqual(m[i], l[i]);
    }
    const sd = @sqrt(0.1 * 7.79 * 7.79);
    try testing.expectApproxEqAbs(mid[3], m[3], 1e-12);
    try testing.expectApproxEqAbs(mid[3] + sd, u[3], 1e-12);
    try testing.expectApproxEqAbs(mid[3] - sd, l[3], 1e-12);
    // pandas-ta `hwc` computed on the same input (its loop transcribed 1:1 in Python, no library run).
    try testing.expectApproxEqAbs(@as(f64, 17.23563225727117), u[3], 1e-11);
    try testing.expectApproxEqAbs(@as(f64, 12.308803662728835), l[3], 1e-11);
    // Binary fractions: exact. na = .5, nb = .25, nc = .5, nd = .5, scalar 2; bar 1: F = 15, V = 1.25, A = .625.
    _ = try hwc(f64, &[_]f64{ 10, 20, 20, 15 }, &u, &m, &l, .{ .scalar = 2.0, .na = 0.5, .nb = 0.25, .nc = 0.5, .nd = 0.5 });
    try testing.expectEqual(@as(f64, 16.5625), m[1]);
    try testing.expectEqual(@as(f64, 16.5625), u[1]);
    try testing.expectApproxEqAbs(@as(f64, 25.194916249563764), u[3], 1e-11);
    try testing.expectApproxEqAbs(@as(f64, 20.33355712890625), m[3], 1e-12);
    try testing.expectApproxEqAbs(@as(f64, 15.472198008248736), l[3], 1e-11);
    // bounds: factors in [0, 1], scalar >= 0
    try testing.expectError(error.BadParam, hwc(f64, &[_]f64{1}, u[0..1], m[0..1], l[0..1], .{ .nd = 1.5 }));
    try testing.expectError(error.BadParam, hwcLookback(.{ .scalar = -1.0 }));
    try testing.expectEqual(@as(usize, 0), try hwcLookback(.{ .scalar = 0.0, .nd = 0.0, .na = 1.0 }));
}

test "hwc: every parameter is range-checked (factors in [0, 1], scalar in [0, 3e37]); no history buffer" {
    // each factor on its own, below 0 / above 1 / NaN, and both ends accepted
    try testing.expectError(error.BadParam, hwcLookback(.{ .na = 1.5 }));
    try testing.expectError(error.BadParam, hwcLookback(.{ .nb = -0.1 }));
    try testing.expectError(error.BadParam, hwcLookback(.{ .nc = 1.5 }));
    try testing.expectError(error.BadParam, hwcLookback(.{ .nd = -0.1 }));
    try testing.expectError(error.BadParam, hwcLookback(.{ .na = nan }));
    try testing.expectError(error.BadParam, hwcLookback(.{ .nb = nan }));
    try testing.expectError(error.BadParam, hwcLookback(.{ .nc = nan }));
    try testing.expectError(error.BadParam, hwcLookback(.{ .nd = nan }));
    try testing.expectEqual(@as(usize, 0), try hwcLookback(.{ .na = 0.0, .nb = 0.0, .nc = 0.0, .nd = 1.0 }));
    try testing.expectEqual(@as(usize, 0), try hwcLookback(.{ .na = 1.0, .nb = 1.0, .nc = 1.0, .nd = 0.0 }));
    // scalar: 0 and 3e37 (the module's usual bound) accepted; above, NaN and infinity refused
    try testing.expectEqual(@as(usize, 0), try hwcLookback(.{ .scalar = 3e37 }));
    try testing.expectError(error.BadParam, hwcLookback(.{ .scalar = 3.1e37 }));
    try testing.expectError(error.BadParam, hwcLookback(.{ .scalar = nan }));
    try testing.expectError(error.BadParam, hwcLookback(.{ .scalar = std.math.inf(f64) }));
    // the same refusal through the batch entry point
    var u: [1]f64 = undefined;
    var m: [1]f64 = undefined;
    var l: [1]f64 = undefined;
    try testing.expectError(error.BadParam, hwc(f64, &[_]f64{1}, &u, &m, &l, .{ .scalar = 3.1e37 }));
    // a scalar-only walk needs no caller buffer: ringLen 0 (the pandas-ta recurrence keeps six numbers)
    try testing.expectEqual(@as(usize, 0), try HwcStream(f64).bufLen(.{}));
    try testing.expectError(error.BadParam, HwcStream(f64).bufLen(.{ .na = 2.0 }));
}

test "hwc: the middle is hwma's answer; a constant series has no width; a walk equals a direct transcription" {
    var xs: [120]f64 = undefined;
    th.walk(&xs, 33);
    var u: [120]f64 = undefined;
    var m: [120]f64 = undefined;
    var l: [120]f64 = undefined;
    var w: [120]f64 = undefined;
    _ = try hwc(f64, &xs, &u, &m, &l, .{ .scalar = 1.5, .nd = 0.2 });
    _ = try hwma(f64, &xs, &w, .{});
    for (xs, 0..) |_, i| try testing.expectEqual(w[i], m[i]);
    // pandas-ta's loop, as written (lists of last values), on the same series
    var la: f64 = 0;
    var lv: f64 = 0;
    var lvar: f64 = 0;
    var lf = xs[0];
    var lp = xs[0];
    var lr = xs[0];
    for (xs, 0..) |x, i| {
        const F = (1.0 - 0.2) * (lf + lv + 0.5 * la) + 0.2 * x;
        const V = (1.0 - 0.1) * (lv + la) + 0.1 * (F - lf);
        const A = (1.0 - 0.1) * la + 0.1 * (V - lv);
        const r = F + V + 0.5 * A;
        const vr = (1.0 - 0.2) * lvar + 0.2 * (lp - lr) * (lp - lr);
        const sd = @sqrt(lvar);
        try testing.expectApproxEqRel(r + 1.5 * sd, u[i], 1e-13);
        try testing.expectApproxEqRel(r - 1.5 * sd, l[i], 1e-13);
        lp = x;
        la = A;
        lf = F;
        lv = V;
        lvar = vr;
        lr = r;
    }
    var c: [6]f64 = @splat(7.0);
    _ = try hwc(f64, &c, u[0..6], m[0..6], l[0..6], .{});
    for (0..6) |i| {
        try testing.expectApproxEqAbs(@as(f64, 7.0), u[i], 1e-9);
        try testing.expectApproxEqAbs(@as(f64, 7.0), l[i], 1e-9);
    }
}

test "hwma: hand vector" {
    // na .2 nb .1 nc .1, x = 10, 20: bar 0 F = 10 -> 10; bar 1 F = .8 * 10 + .2 * 20 = 12, V = .1 * 2 = .2, A = .1 * .2 = .02
    var out: [3]f64 = undefined;
    try testing.expectEqual(@as(usize, 0), try hwma(f64, &[_]f64{ 10, 20, 20 }, &out, .{}));
    try testing.expectApproxEqAbs(@as(f64, 10.0), out[0], 1e-12);
    try testing.expectApproxEqAbs(@as(f64, 12.21), out[1], 1e-12);
    try testing.expectError(error.BadParam, hwma(f64, &[_]f64{1}, out[0..1], .{ .na = 1.5 }));
    // a constant series is a fixed point
    var c: [5]f64 = undefined;
    _ = try hwma(f64, &[_]f64{ 7, 7, 7, 7, 7 }, &c, .{});
    for (c) |v| try testing.expectApproxEqAbs(@as(f64, 7.0), v, 1e-12);
}

test "ssf and ssf3: DC gain 1, impulse response from the published recurrence" {
    var c: [40]f64 = @splat(5.0);
    var out: [40]f64 = undefined;
    _ = try ssf(f64, &c, &out, .{ .period = 10 });
    for (out) |v| try testing.expectApproxEqRel(@as(f64, 5.0), v, 1e-12);
    _ = try ssf3(f64, &c, &out, .{ .period = 10 });
    for (out) |v| try testing.expectApproxEqRel(@as(f64, 5.0), v, 1e-12);
    // a second implementation of the 2-pole recurrence for an impulse at bar 2
    const per: f64 = 8.0;
    const a = @exp(-@sqrt(2.0) * std.math.pi / per);
    const c2 = 2.0 * a * @cos(@sqrt(2.0) * std.math.pi / per);
    const c3 = -a * a;
    const c1 = 1.0 - c2 - c3;
    const imp = [6]f64{ 0, 0, 1, 0, 0, 0 };
    var o: [6]f64 = undefined;
    _ = try ssf(f64, &imp, &o, .{ .period = 8 });
    try testing.expectEqual(@as(f64, 0.0), o[1]);
    try testing.expectApproxEqAbs(c1 / 2.0, o[2], 1e-15);
    try testing.expectApproxEqAbs(c1 / 2.0 + c2 * (c1 / 2.0), o[3], 1e-15);
    try testing.expectApproxEqAbs(c2 * o[3] + c3 * o[2], o[4], 1e-15);
    try testing.expectError(error.BadParam, ssf(f64, &imp, &o, .{ .period = 1 }));
}

test "hilo: hand vector" {
    // SMA 2 on both sides; bars (h, l, c): (10,8,9) (11,9,10) (15,11,14) (13,12,12.5)
    // bar 2: previous high SMA 10.5 < close 14 -> long, line = SMA(low, bars 1..2) = 10
    // bar 3: no trigger (12.5 inside 10 .. 13): the line stays at its previous value 10 (pandas-ta), still long
    const h = [_]f64{ 10, 11, 15, 13 };
    const l = [_]f64{ 8, 9, 11, 12 };
    const cl = [_]f64{ 9, 10, 14, 12.5 };
    var line: [4]f64 = undefined;
    var tr: [4]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try hilo(f64, &h, &l, &cl, &line, &tr, .{ .high_length = 2, .low_length = 2 }));
    try testing.expect(std.math.isNan(line[1]));
    try testing.expectEqual(@as(f64, 10.0), line[2]);
    try testing.expectEqual(@as(f64, 1.0), tr[2]);
    try testing.expectEqual(@as(f64, 10.0), line[3]);
    try testing.expectEqual(@as(f64, 1.0), tr[3]);
    // a close below the previous low SMA turns it short: line = SMA(high) of the bars through now
    const cl2 = [_]f64{ 9, 10, 14, 5 };
    _ = try hilo(f64, &h, &l, &cl2, &line, &tr, .{ .high_length = 2, .low_length = 2 });
    try testing.expectEqual(@as(f64, -1.0), tr[3]);
    try testing.expectEqual(@as(f64, 14.0), line[3]);
    // no trigger: the line and the trend stay NaN (pandas-ta) while the close is inside the previous averages
    const cl3 = [_]f64{ 9, 10, 10, 10, 10 };
    const h3 = [_]f64{ 10, 11, 12, 12, 12 };
    const l3 = [_]f64{ 8, 9, 9, 9, 9 };
    var line3: [5]f64 = undefined;
    var tr3: [5]f64 = undefined;
    _ = try hilo(f64, &h3, &l3, &cl3, &line3, &tr3, .{ .high_length = 2, .low_length = 2 });
    for (line3, tr3) |a, b| try testing.expect(std.math.isNan(a) and std.math.isNan(b));
}

test "chandelier: hand vector" {
    // bars as in range.zig: ATR(2) at bar 2 = (2 + 5) / 2 = 3.5, bar 3 = fma(.5, 3.5, .5 * 2) = 2.75
    const h = [_]f64{ 10, 11, 15, 13 };
    const l = [_]f64{ 8, 9, 11, 12 };
    const cl = [_]f64{ 9, 10, 14, 12.5 };
    var lo: [4]f64 = undefined;
    var sh: [4]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try chandelier(f64, &h, &l, &cl, &lo, &sh, .{ .period = 2, .multiplier = 1.0 }));
    try testing.expect(std.math.isNan(lo[1]));
    try testing.expectEqual(@as(f64, 15.0 - 3.5), lo[2]);
    try testing.expectEqual(@as(f64, 9.0 + 3.5), sh[2]);
    try testing.expectEqual(@as(f64, 15.0 - 2.75), lo[3]);
    try testing.expectEqual(@as(f64, 11.0 + 2.75), sh[3]);
    try testing.expectError(error.BadParam, chandelier(f64, &h, &l, &cl, &lo, &sh, .{ .period = 1 }));
}

test "vosc: hand vector" {
    // volume 2 4 6 8 10: SMA(2) = 3 5 7 9 (from bar 1), SMA(3) = 4 6 8 (from bar 2)
    // bar 2: (5 - 4) / 4 * 100 = 25, bar 3: (7 - 6) / 6 * 100, bar 4: (9 - 8) / 8 * 100
    var out: [5]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try vosc(f64, &[_]f64{ 2, 4, 6, 8, 10 }, &out, .{ .short = 2, .long = 3 }));
    try testing.expectApproxEqAbs(@as(f64, 25.0), out[2], 1e-12);
    try testing.expectApproxEqAbs(@as(f64, 100.0 / 6.0), out[3], 1e-12);
    try testing.expectApproxEqAbs(@as(f64, 12.5), out[4], 1e-12);
    try testing.expectError(error.BadParam, vosc(f64, &[_]f64{ 1, 2 }, out[0..2], .{ .short = 3, .long = 3 }));
}

test "extra moving-average cores: batch == stream, peek == update" {
    var xs: [80]f64 = undefined;
    th.walk(&xs, 21);
    var h: [80]f64 = undefined;
    var l: [80]f64 = undefined;
    var c: [80]f64 = undefined;
    var o: [80]f64 = undefined;
    var v: [80]f64 = undefined;
    K.fillBars(&o, &h, &l, &c, &v, 4);
    try K.checkCore(FwmaCore, .{ .period = 6 }, .{ .x = &xs });
    try K.checkCore(PwmaCore, .{ .period = 6 }, .{ .x = &xs });
    try K.checkCore(SinwmaCore, .{ .period = 6 }, .{ .x = &xs });
    try K.checkCore(HwmaCore, .{}, .{ .x = &xs });
    try K.checkCore(HwcCore, .{ .scalar = 2.0 }, .{ .x = &xs });
    try K.checkCore(SsfCore, .{ .period = 9 }, .{ .x = &xs });
    try K.checkCore(Ssf3Core, .{ .period = 9 }, .{ .x = &xs });
    try K.checkCore(HiloCore, .{ .high_length = 5, .low_length = 8 }, .{ .high = &h, .low = &l, .close = &c });
    try K.checkCore(ChandelierCore, .{ .period = 7 }, .{ .high = &h, .low = &l, .close = &c });
    try K.checkCore(ChandelierCore, .{ .period = 7, .unstable = .auto4 }, .{ .high = &h, .low = &l, .close = &c });
    try K.checkCore(VoscCore, .{ .short = 3, .long = 9 }, .{ .volume = &v });
}

test "extra ma: the period and unit-interval bounds are inclusive, hilo needs a strict cross" {
    // the weighted averages' period ranges end at 1000 / 500 / core.max_period
    try testing.expectEqual(@as(usize, 999), try fwmaLookback(.{ .period = 1000 }));
    try testing.expectError(error.BadParam, fwmaLookback(.{ .period = 1001 }));
    try testing.expectEqual(@as(usize, 499), try pwmaLookback(.{ .period = 500 }));
    try testing.expectError(error.BadParam, pwmaLookback(.{ .period = 501 }));
    try testing.expectEqual(@as(usize, core.max_period - 1), try sinwmaLookback(.{ .period = core.max_period }));
    try testing.expectError(error.BadParam, sinwmaLookback(.{ .period = core.max_period + 1 }));
    // HWMA smoothing factors lie in [0, 1], both ends included
    try testing.expectEqual(@as(usize, 0), try hwmaLookback(.{ .na = 0.0, .nb = 0.0, .nc = 0.0 }));
    try testing.expectEqual(@as(usize, 0), try hwmaLookback(.{ .na = 1.0, .nb = 1.0, .nc = 1.0 }));
    try testing.expectError(error.BadParam, hwmaLookback(.{ .nb = -0.1 }));
    try testing.expectError(error.BadParam, hwmaLookback(.{ .nc = 1.1 }));
    // HILO: a period of 0 is refused on either side
    try testing.expectError(error.BadParam, hiloLookback(.{ .low_length = 0 }));
    try testing.expectError(error.BadParam, hiloLookback(.{ .high_length = 0 }));
    // a close EQUAL to the previous high average is no cross (bar 2: (10 + 11) / 2 = 10.5), nor equal to the previous low average
    const h = [_]f64{ 10, 11, 15, 13 };
    const l = [_]f64{ 8, 9, 11, 12 };
    var line: [4]f64 = undefined;
    var tr: [4]f64 = undefined;
    _ = try hilo(f64, &h, &l, &[_]f64{ 9, 10, 10.5, 10.5 }, &line, &tr, .{ .high_length = 2, .low_length = 2 });
    for (line[2..], tr[2..]) |a, b| try testing.expect(std.math.isNan(a) and std.math.isNan(b));
    // bar 2: previous low average (8 + 9) / 2 = 8.5, the close 8.5 is no cross below; bar 3 (previous low average 10) is one
    _ = try hilo(f64, &h, &l, &[_]f64{ 9, 10, 8.5, 8.5 }, &line, &tr, .{ .high_length = 2, .low_length = 2 });
    try testing.expect(std.math.isNan(line[2]) and std.math.isNan(tr[2]));
    try testing.expectEqual(@as(f64, -1.0), tr[3]);
    try testing.expectEqual(@as(f64, 14.0), line[3]); // SMA of the highs, bars 2 and 3: (15 + 13) / 2
}
