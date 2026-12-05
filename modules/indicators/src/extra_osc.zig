// SPDX-License-Identifier: MIT
//! Oscillators and bar transforms beyond TA-Lib (the pandas-ta set whose definition is a published
//! formula): BIAS, BRAR, PGO, PSL, RVGI, PVOL, PVR and PDIST.
//!
//!   - BIAS(p, kind): `close / MA(close, p) - 1` (any `MaType`, default SMA, as pandas-ta `bias`).
//!   - BRAR(p): `AR = 100 sum(high - open) / sum(open - low)` and
//!     `BR = 100 sum(max(0, high - prev close)) / sum(max(0, prev close - low))` over the last `p` bars,
//!     two outputs, lookback `p`; a zero denominator answers NaN.
//!   - PGO(p) (Mark Johnson's Pretty Good Oscillator), as pandas-ta: `(close - SMA(close, p)) / EMA(ATR(p), p)`, the
//!     ATR the Wilder average (alpha `1/p`) of the true range seeded with the mean of the first `p` true ranges (bar 0
//!     included, its true range `high - low`), the EMA (alpha `2/(p+1)`) seeded with the first ATR: the true range is
//!     smoothed twice. Lookback `p - 1`; a zero EMA answers NaN.
//!   - PSL(p): the psychological line, `100 * (number of closes above the previous close in the last p bars) / p`.
//!     Lookback `p - 1`: the first bar has no previous close and counts as a down bar (pandas-ta).
//!   - RVGI(length, swma_length): Relative Vigor Index (Ehlers). `swma` is the symmetric triangle average
//!     (weights `min(j+1, L-j)`, i.e. `1 2 2 1` for 4); `rvgi = sum(swma(close - open), length) / sum(swma(high - low), length)`,
//!     `signal = swma(rvgi, L)`; lookback `length + 2 L - 3`, both outputs start there. length 1..1000, L 1..16;
//!     a zero denominator answers NaN.
//!   - PVOL: `close * volume`. PVR: price-volume rank as pandas-ta: 1 close and volume both not down (change >= 0),
//!     2 close not down and volume down, 3 close down and volume not down, 4 both down; bar 0 has no change and
//!     ranks 1, lookback 0 (a NaN input answers NaN, where pandas-ta's `fillna(0)` would hide it).
//!   - PDIST: `2 (high - low) + |open - previous close| - |close - open|`, lookback 1.
//!
//! The definitions are pandas-ta's (0.4.71b0); the frozen answers are replayed by `extra_oracle_test.zig`.

const std = @import("std");
const core = @import("core.zig");
const K = @import("vs_kit.zig");
const X = @import("xkit.zig");
const smooth = @import("smooth.zig");
const th = @import("testhelp.zig");
const Error = core.Error;
const Unstable = core.Unstable;
const MaType = core.MaType;
const pf = core.pf;
const nan = std.math.nan(f64);

const empty_state = struct {};

// ── BIAS ────────────────────────────────────────────────────────────────────

pub const BiasParams = struct {
    period: usize = 26,
    kind: MaType = .sma,
    unstable: Unstable = core.no_unstable,
};

const BiasImpl = struct {
    pub const Params = BiasParams;
    pub const State = struct { ma: smooth.MaCore = undefined };
    pub const windowed = true;
    fn maParams(p: Params) smooth.MaParams {
        return .{ .period = p.period, .kind = p.kind, .unstable = p.unstable };
    }
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 1);
        try smooth.MaCore.validate(maParams(p));
    }
    pub fn ringLen(p: Params) usize {
        return smooth.MaCore.ringLen(maParams(p));
    }
    pub fn lookback(p: Params) usize {
        return smooth.MaCore.lookback(maParams(p));
    }
    pub fn init(p: Params) Error!State {
        return .{ .ma = try smooth.MaCore.init(maParams(p)) };
    }
    pub fn step(s: *State, _: Params, src: anytype, _: usize, b: K.X(f64)) ?f64 {
        const m = s.ma.step(K.field(src, "x"), b.x) orelse return null;
        return b.x / m - 1.0;
    }
};
pub const BiasCore = X.Core(K.X, BiasImpl);

// ── BRAR ────────────────────────────────────────────────────────────────────

pub const BrarParams = struct { period: usize = 26 };

pub fn BrarOut(comptime T: type) type {
    return struct { ar: T, br: T };
}

const BrarImpl = struct {
    pub const Params = BrarParams;
    pub const State = empty_state;
    pub const windowed = true;
    pub fn Outs(comptime T: type) type {
        return BrarOut(T);
    }
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 1);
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
    pub fn step(_: *State, p: Params, src: anytype, n: usize, _: K.Ohlc(f64)) ?BrarOut(f64) {
        if (n < p.period) return null;
        var ho: f64 = 0.0;
        var ol: f64 = 0.0;
        var hcy: f64 = 0.0;
        var cyl: f64 = 0.0;
        for (n + 1 - p.period..n + 1) |i| {
            const b = src.at(i);
            const prev = src.at(i - 1).close;
            ho += b.high - b.open;
            ol += b.open - b.low;
            const up = b.high - prev;
            if (up > 0.0) hcy += up;
            const dn = prev - b.low;
            if (dn > 0.0) cyl += dn;
        }
        return .{
            .ar = if (ol != 0.0) 100.0 * ho / ol else nan,
            .br = if (cyl != 0.0) 100.0 * hcy / cyl else nan,
        };
    }
};
pub const BrarCore = X.Core(K.Ohlc, BrarImpl);

// ── PGO ─────────────────────────────────────────────────────────────────────

pub const PgoParams = struct { period: usize = 14 };

const PgoImpl = struct {
    pub const Params = PgoParams;
    pub const State = struct { prev_close: f64 = 0.0, total: f64 = 0.0, atr: f64 = 0.0, ema: f64 = 0.0 };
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
    /// pandas-ta `pgo`: `(close - SMA(close, p)) / EMA(ATR(p), p)` where its ATR is the Wilder average (alpha 1/p) of
    /// the true range seeded with the mean of the first `p` true ranges, bar 0 included (its true range is
    /// `high - low`), and the EMA (alpha 2/(p+1)) is seeded with the first ATR: the true range is smoothed twice.
    pub fn step(s: *State, p: Params, src: anytype, n: usize, b: K.Hlc(f64)) ?f64 {
        var tr = b.high - b.low;
        if (n > 0) {
            const v2 = @abs(s.prev_close - b.high);
            if (v2 > tr) tr = v2;
            const v3 = @abs(s.prev_close - b.low);
            if (v3 > tr) tr = v3;
        }
        s.prev_close = b.close;
        const per = pf(p.period);
        if (n + 1 < p.period) {
            s.total += tr;
            return null;
        }
        if (n + 1 == p.period) {
            s.total += tr;
            s.atr = s.total / per;
            s.ema = s.atr;
        } else {
            const a = 1.0 / per;
            s.atr = (1.0 - a) * s.atr + a * tr;
            const e = 2.0 / (per + 1.0);
            s.ema = (1.0 - e) * s.ema + e * s.atr;
        }
        var sum: f64 = 0.0;
        for (n + 1 - p.period..n + 1) |i| sum += src.at(i).close;
        if (s.ema == 0.0) return nan;
        return (b.close - sum / per) / s.ema;
    }
};
pub const PgoCore = X.Core(K.Hlc, PgoImpl);

// ── PSL ─────────────────────────────────────────────────────────────────────

pub const PslParams = struct { period: usize = 12 };

const PslImpl = struct {
    pub const Params = PslParams;
    pub const State = empty_state;
    pub const windowed = true;
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 1);
    }
    pub fn ringLen(p: Params) usize {
        return p.period + 1;
    }
    pub fn lookback(p: Params) usize {
        return p.period - 1;
    }
    pub fn init(_: Params) Error!State {
        return .{};
    }
    pub fn step(_: *State, p: Params, src: anytype, n: usize, _: K.X(f64)) ?f64 {
        if (n + 1 < p.period) return null;
        var up: usize = 0;
        for (n + 1 - p.period..n + 1) |i| {
            if (i > 0 and src.at(i).x > src.at(i - 1).x) up += 1; // bar 0 has no previous close: not up (pandas-ta)
        }
        return 100.0 * pf(up) / pf(p.period);
    }
};
pub const PslCore = X.Core(K.X, PslImpl);

// ── RVGI ────────────────────────────────────────────────────────────────────

pub const RvgiParams = struct {
    length: usize = 14,
    swma_length: usize = 4,
};

pub fn RvgiOut(comptime T: type) type {
    return struct { rvgi: T, signal: T };
}

const rvgi_max_length = 1000;
const rvgi_max_swma = 16;

fn triW(j: usize, len: usize) f64 {
    return pf(@min(j + 1, len - j));
}

const RvgiImpl = struct {
    pub const Params = RvgiParams;
    pub const State = empty_state;
    pub const windowed = true;
    pub fn Outs(comptime T: type) type {
        return RvgiOut(T);
    }
    pub fn validate(p: Params) Error!void {
        if (p.length < 1 or p.length > rvgi_max_length) return error.BadParam;
        if (p.swma_length < 1 or p.swma_length > rvgi_max_swma) return error.BadParam;
    }
    pub fn ringLen(p: Params) usize {
        return p.length + 2 * p.swma_length - 2;
    }
    pub fn lookback(p: Params) usize {
        return p.length + 2 * p.swma_length - 3;
    }
    pub fn init(_: Params) Error!State {
        return .{};
    }
    pub fn step(_: *State, p: Params, src: anytype, n: usize, _: K.Ohlc(f64)) ?RvgiOut(f64) {
        if (n < lookback(p)) return null;
        const len = p.length;
        const sl = p.swma_length;
        const cnt = len + sl - 1; // swma values needed: bars n - cnt + 1 .. n
        var co: [rvgi_max_length + rvgi_max_swma - 1]f64 = undefined;
        var hl: [rvgi_max_length + rvgi_max_swma - 1]f64 = undefined;
        const m0 = n + 1 - cnt;
        for (0..cnt) |t| {
            const m = m0 + t;
            var nc: f64 = 0.0;
            var nh: f64 = 0.0;
            var den: f64 = 0.0;
            for (0..sl) |j| {
                const b = src.at(m + 1 - sl + j);
                const w = triW(j, sl);
                nc += w * (b.close - b.open);
                nh += w * (b.high - b.low);
                den += w;
            }
            co[t] = nc / den;
            hl[t] = nh / den;
        }
        var sig_num: f64 = 0.0;
        var sig_den: f64 = 0.0;
        var last: f64 = nan;
        for (0..sl) |j| {
            const t_end = cnt - sl + j; // the rvgi of this bar sums the swma values t_end - len + 1 .. t_end
            var nu: f64 = 0.0;
            var de: f64 = 0.0;
            for (t_end + 1 - len..t_end + 1) |t| {
                nu += co[t];
                de += hl[t];
            }
            const r = if (de != 0.0) nu / de else nan;
            const w = triW(j, sl);
            sig_num += w * r;
            sig_den += w;
            last = r;
        }
        return .{ .rvgi = last, .signal = sig_num / sig_den };
    }
};
pub const RvgiCore = X.Core(K.Ohlc, RvgiImpl);

// ── PVOL / PVR / PDIST ──────────────────────────────────────────────────────

fn pvolFn(b: K.Cv(f64)) f64 {
    return b.close * b.volume;
}
pub const PvolCore = K.PureCore(K.Cv, pvolFn);

const NoParams = struct {};

const PvrImpl = struct {
    pub const Params = NoParams;
    pub const State = empty_state;
    pub const windowed = true;
    pub fn validate(_: Params) Error!void {}
    pub fn ringLen(_: Params) usize {
        return 2;
    }
    pub fn lookback(_: Params) usize {
        return 0;
    }
    pub fn init(_: Params) Error!State {
        return .{};
    }
    pub fn step(_: *State, _: Params, src: anytype, n: usize, b: K.Cv(f64)) ?f64 {
        // bar 0 has no previous bar: both changes are 0 (pandas-ta fills the first difference with 0), rank 1
        const q = if (n > 0) src.at(n - 1) else b;
        const dc = b.close - q.close;
        const dv = b.volume - q.volume;
        if (std.math.isNan(dc) or std.math.isNan(dv)) return nan;
        if (dc >= 0.0) return if (dv >= 0.0) 1.0 else 2.0;
        return if (dv >= 0.0) 3.0 else 4.0;
    }
};
pub const PvrCore = X.Core(K.Cv, PvrImpl);

const PdistImpl = struct {
    pub const Params = NoParams;
    pub const State = empty_state;
    pub const windowed = true;
    pub fn validate(_: Params) Error!void {}
    pub fn ringLen(_: Params) usize {
        return 2;
    }
    pub fn lookback(_: Params) usize {
        return 1;
    }
    pub fn init(_: Params) Error!State {
        return .{};
    }
    pub fn step(_: *State, _: Params, src: anytype, n: usize, b: K.Ohlc(f64)) ?f64 {
        if (n < 1) return null;
        const prev_close = src.at(n - 1).close;
        return 2.0 * (b.high - b.low) + @abs(b.open - prev_close) - @abs(b.close - b.open);
    }
};
pub const PdistCore = X.Core(K.Ohlc, PdistImpl);

// ── public API ──────────────────────────────────────────────────────────────

pub fn biasLookback(p: BiasParams) Error!usize {
    try BiasCore.validate(p);
    return BiasCore.lookback(p);
}
pub fn bias(comptime T: type, in: []const T, out: []T, p: BiasParams) Error!usize {
    return K.batch(T, BiasCore, p, .{ .x = in }, .{out});
}
pub fn BiasStream(comptime T: type) type {
    return K.SingleStream(T, BiasCore);
}
pub fn brarLookback(p: BrarParams) Error!usize {
    try BrarCore.validate(p);
    return BrarCore.lookback(p);
}
pub fn brar(comptime T: type, open: []const T, high: []const T, low: []const T, close: []const T, out_ar: []T, out_br: []T, p: BrarParams) Error!usize {
    return K.batch(T, BrarCore, p, .{ .open = open, .high = high, .low = low, .close = close }, .{ out_ar, out_br });
}
pub fn BrarStream(comptime T: type) type {
    return K.Stream(T, BrarCore);
}
pub fn pgoLookback(p: PgoParams) Error!usize {
    try PgoCore.validate(p);
    return PgoCore.lookback(p);
}
pub fn pgo(comptime T: type, high: []const T, low: []const T, close: []const T, out: []T, p: PgoParams) Error!usize {
    return K.batch(T, PgoCore, p, .{ .high = high, .low = low, .close = close }, .{out});
}
pub fn PgoStream(comptime T: type) type {
    return K.Stream(T, PgoCore);
}
pub fn pslLookback(p: PslParams) Error!usize {
    try PslCore.validate(p);
    return PslCore.lookback(p);
}
pub fn psl(comptime T: type, in: []const T, out: []T, p: PslParams) Error!usize {
    return K.batch(T, PslCore, p, .{ .x = in }, .{out});
}
pub fn PslStream(comptime T: type) type {
    return K.SingleStream(T, PslCore);
}
pub fn rvgiLookback(p: RvgiParams) Error!usize {
    try RvgiCore.validate(p);
    return RvgiCore.lookback(p);
}
pub fn rvgi(comptime T: type, open: []const T, high: []const T, low: []const T, close: []const T, out_rvgi: []T, out_signal: []T, p: RvgiParams) Error!usize {
    return K.batch(T, RvgiCore, p, .{ .open = open, .high = high, .low = low, .close = close }, .{ out_rvgi, out_signal });
}
pub fn RvgiStream(comptime T: type) type {
    return K.Stream(T, RvgiCore);
}
pub fn pvolLookback() usize {
    return 0;
}
pub fn pvol(comptime T: type, close: []const T, volume: []const T, out: []T) Error!usize {
    return K.batch(T, PvolCore, .{}, .{ .close = close, .volume = volume }, .{out});
}
pub fn PvolStream(comptime T: type) type {
    return K.Stream(T, PvolCore);
}
pub fn pvrLookback() usize {
    return 0;
}
pub fn pvr(comptime T: type, close: []const T, volume: []const T, out: []T) Error!usize {
    return K.batch(T, PvrCore, .{}, .{ .close = close, .volume = volume }, .{out});
}
pub fn PvrStream(comptime T: type) type {
    return K.Stream(T, PvrCore);
}
pub fn pdistLookback() usize {
    return 1;
}
pub fn pdist(comptime T: type, open: []const T, high: []const T, low: []const T, close: []const T, out: []T) Error!usize {
    return K.batch(T, PdistCore, .{}, .{ .open = open, .high = high, .low = low, .close = close }, .{out});
}
pub fn PdistStream(comptime T: type) type {
    return K.Stream(T, PdistCore);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

// KATs are hand-computed from the definitions in the header (no foreign run).

test "bias: hand vector" {
    var out: [4]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try bias(f64, &[_]f64{ 1, 2, 3, 4 }, &out, .{ .period = 3 }));
    try testing.expectApproxEqAbs(@as(f64, 0.5), out[2], 1e-15); // 3 / 2 - 1
    try testing.expectApproxEqAbs(@as(f64, 1.0 / 3.0), out[3], 1e-15); // 4 / 3 - 1
    _ = try bias(f64, &[_]f64{ 1, 2, 3, 4 }, &out, .{ .period = 2, .kind = .ema });
    // EMA(2): seed (1 + 2) / 2 = 1.5 at bar 1, then 1.5 + (3 - 1.5) * 2/3 = 2.5 at bar 2
    try testing.expectApproxEqAbs(@as(f64, 3.0 / 2.5 - 1.0), out[2], 1e-12);
}

test "brar: hand vector" {
    // bars (o, h, l, c): (10,12,9,11) (11,13,10,11.5) (12,14,8,13)
    // window bars 1,2: AR = 100 * ((13-11) + (14-12)) / ((11-10) + (12-8)) = 80
    //                  BR = 100 * ((13-11) + (14-11.5)) / ((11-10) + (11.5-8)) = 100 * 4.5 / 4.5
    const o = [_]f64{ 10, 11, 12 };
    const h = [_]f64{ 12, 13, 14 };
    const l = [_]f64{ 9, 10, 8 };
    const c = [_]f64{ 11, 11.5, 13 };
    var ar: [3]f64 = undefined;
    var br: [3]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try brar(f64, &o, &h, &l, &c, &ar, &br, .{ .period = 2 }));
    try testing.expect(std.math.isNan(ar[1]));
    try testing.expectApproxEqAbs(@as(f64, 80.0), ar[2], 1e-12);
    try testing.expectApproxEqAbs(@as(f64, 100.0), br[2], 1e-12);
    // a window with no open - low range answers NaN
    const flat = [_]f64{ 5, 5, 5 };
    _ = try brar(f64, &flat, &flat, &flat, &flat, &ar, &br, .{ .period = 2 });
    try testing.expect(std.math.isNan(ar[2]) and std.math.isNan(br[2]));
}

test "pgo: hand vector" {
    // bars (h, l, c): (10,8,9) (11,9,10) (15,11,14) (13,12,12.5); true ranges 2 (bar 0: high - low), 2, 5, 2
    // ATR(2): seed (2 + 2) / 2 = 2 at bar 1, then 2 / 2 + 5 / 2 = 3.5, then 3.5 / 2 + 2 / 2 = 2.75
    // EMA(2) of the ATR (alpha 2/3): seed 2 at bar 1, then 2 / 3 + 2 * 3.5 / 3 = 3, then 3 / 3 + 2 * 2.75 / 3
    const h = [_]f64{ 10, 11, 15, 13 };
    const l = [_]f64{ 8, 9, 11, 12 };
    const c = [_]f64{ 9, 10, 14, 12.5 };
    var out: [4]f64 = undefined;
    try testing.expectEqual(@as(usize, 1), try pgo(f64, &h, &l, &c, &out, .{ .period = 2 }));
    try testing.expectApproxEqAbs((10.0 - 9.5) / 2.0, out[1], 1e-12); // SMA(close, 2) = 9.5
    try testing.expectApproxEqAbs((14.0 - 12.0) / 3.0, out[2], 1e-12);
    try testing.expectApproxEqAbs((12.5 - 13.25) / (1.0 + 2.0 * 2.75 / 3.0), out[3], 1e-12);
}

test "psl: hand vector" {
    // closes 1 2 1 2 3, window 2: bar 0 has no previous close (not up); ups at bars 1, 3, 4
    var out: [5]f64 = undefined;
    try testing.expectEqual(@as(usize, 1), try psl(f64, &[_]f64{ 1, 2, 1, 2, 3 }, &out, .{ .period = 2 }));
    try testing.expectEqualSlices(f64, &.{ 50, 50, 50, 100 }, out[1..]);
}

test "rvgi: hand vectors" {
    // swma_length 1 is the identity: rvgi = sum(c - o) / sum(h - l) over the length, signal = rvgi
    const o = [_]f64{ 10, 11, 12 };
    const h = [_]f64{ 12, 13, 14 };
    const l = [_]f64{ 9, 10, 8 };
    const c = [_]f64{ 11, 12, 13 };
    var r: [3]f64 = undefined;
    var s: [3]f64 = undefined;
    try testing.expectEqual(@as(usize, 1), try rvgi(f64, &o, &h, &l, &c, &r, &s, .{ .length = 2, .swma_length = 1 }));
    try testing.expectApproxEqAbs(@as(f64, 2.0 / 6.0), r[1], 1e-15);
    try testing.expectApproxEqAbs(@as(f64, 2.0 / 9.0), r[2], 1e-15);
    try testing.expectEqual(r[2], s[2]);
    // constant (close - open) = 1 and (high - low) = 2: every triangle average keeps them, rvgi = 1/2
    var oo: [30]f64 = undefined;
    var hh: [30]f64 = undefined;
    var ll: [30]f64 = undefined;
    var cc: [30]f64 = undefined;
    for (0..30) |i| {
        oo[i] = @floatFromInt(i);
        cc[i] = oo[i] + 1.0;
        ll[i] = oo[i] - 0.5;
        hh[i] = ll[i] + 2.0;
    }
    var r2: [30]f64 = undefined;
    var s2: [30]f64 = undefined;
    try testing.expectEqual(@as(usize, 19), try rvgi(f64, &oo, &hh, &ll, &cc, &r2, &s2, .{}));
    try testing.expect(std.math.isNan(r2[18]));
    try testing.expectApproxEqAbs(@as(f64, 0.5), r2[19], 1e-14);
    try testing.expectApproxEqAbs(@as(f64, 0.5), s2[29], 1e-14);
    try testing.expectError(error.BadParam, rvgi(f64, &oo, &hh, &ll, &cc, &r2, &s2, .{ .swma_length = 17 }));
}

test "pvol, pvr, pdist: hand vectors" {
    var out: [5]f64 = undefined;
    try testing.expectEqual(@as(usize, 0), try pvol(f64, &[_]f64{ 1, 2, 3 }, &[_]f64{ 10, 20, 30 }, out[0..3]));
    try testing.expectEqualSlices(f64, &.{ 10, 40, 90 }, out[0..3]);
    // close 1 2 2 1 1, volume 1 2 1 2 1: bar 0 ranks 1; both up 1; close flat (not down), volume down 2;
    // close down, volume up 3; close flat, volume down 2
    try testing.expectEqual(@as(usize, 0), try pvr(f64, &[_]f64{ 1, 2, 2, 1, 1 }, &[_]f64{ 1, 2, 1, 2, 1 }, &out));
    try testing.expectEqualSlices(f64, &.{ 1, 1, 2, 3, 2 }, &out);
    _ = try pvr(f64, &[_]f64{ 2, 1 }, &[_]f64{ 1, 0 }, out[0..2]);
    try testing.expectEqual(@as(f64, 4.0), out[1]); // both down
    _ = try pvr(f64, &[_]f64{ 1, 2 }, &[_]f64{ 2, 1 }, out[0..2]);
    try testing.expectEqual(@as(f64, 2.0), out[1]); // price up, volume down
    // bar 1: 2 (13 - 10) + |11 - 11| - |12 - 11| = 5
    try testing.expectEqual(@as(usize, 1), try pdist(f64, &[_]f64{ 10, 11 }, &[_]f64{ 12, 13 }, &[_]f64{ 9, 10 }, &[_]f64{ 11, 12 }, out[0..2]));
    try testing.expectEqual(@as(f64, 5.0), out[1]);
}

test "extra oscillator cores: batch == stream, peek == update" {
    var xs: [90]f64 = undefined;
    th.walk(&xs, 31);
    var h: [90]f64 = undefined;
    var l: [90]f64 = undefined;
    var c: [90]f64 = undefined;
    var o: [90]f64 = undefined;
    var v: [90]f64 = undefined;
    K.fillBars(&o, &h, &l, &c, &v, 8);
    try K.checkCore(BiasCore, .{ .period = 10 }, .{ .x = &xs });
    try K.checkCore(BiasCore, .{ .period = 10, .kind = .ema }, .{ .x = &xs });
    try K.checkCore(BrarCore, .{ .period = 9 }, .{ .open = &o, .high = &h, .low = &l, .close = &c });
    try K.checkCore(PgoCore, .{ .period = 9 }, .{ .high = &h, .low = &l, .close = &c });
    try K.checkCore(PslCore, .{ .period = 9 }, .{ .x = &xs });
    try K.checkCore(RvgiCore, .{ .length = 9 }, .{ .open = &o, .high = &h, .low = &l, .close = &c });
    try K.checkCore(PvolCore, .{}, .{ .close = &c, .volume = &v });
    try K.checkCore(PvrCore, .{}, .{ .close = &c, .volume = &v });
    try K.checkCore(PdistCore, .{}, .{ .open = &o, .high = &h, .low = &l, .close = &c });
}

test "extra oscillators: period bounds, a gap in PGO's second true range, zero denominators, a NaN close in PVR" {
    // a period of 0 is refused (PSL's lookback would underflow), and PGO needs 2
    try testing.expectError(error.BadParam, biasLookback(.{ .period = 0 }));
    try testing.expectError(error.BadParam, brarLookback(.{ .period = 0 }));
    try testing.expectError(error.BadParam, pslLookback(.{ .period = 0 }));
    try testing.expectError(error.BadParam, pgoLookback(.{ .period = 1 }));
    // RVGI: length 1 .. 1000 and swma_length 1 .. 16, both ends included
    try testing.expectEqual(@as(usize, 1000 + 2 - 3), try rvgiLookback(.{ .length = 1000, .swma_length = 1 }));
    try testing.expectEqual(@as(usize, 1 + 32 - 3), try rvgiLookback(.{ .length = 1, .swma_length = 16 }));
    try testing.expectError(error.BadParam, rvgiLookback(.{ .length = 0 }));
    try testing.expectError(error.BadParam, rvgiLookback(.{ .length = 1001 }));
    try testing.expectError(error.BadParam, rvgiLookback(.{ .swma_length = 0 }));
    try testing.expectError(error.BadParam, rvgiLookback(.{ .swma_length = 17 }));
    // PGO period 2, bars (h, l, c) = (10, 8, 9), (14, 13, 13.5): the second true range is the gap |9 - 14| = 5 (not 14 - 13 = 1),
    // ATR = (2 + 5) / 2 = 3.5, EMA seeded with it, SMA(close) = 11.25 -> (13.5 - 11.25) / 3.5
    var o2: [2]f64 = undefined;
    try testing.expectEqual(@as(usize, 1), try pgo(f64, &[_]f64{ 10, 14 }, &[_]f64{ 8, 13 }, &[_]f64{ 9, 13.5 }, &o2, .{ .period = 2 }));
    try testing.expectApproxEqAbs(@as(f64, 0.6428571428571429), o2[1], 1e-15);
    // BRAR: the open on the low every bar -> the AR denominator is 0 and the answer NaN (not +inf)
    var ar: [3]f64 = undefined;
    var br: [3]f64 = undefined;
    _ = try brar(f64, &[_]f64{ 10, 10, 10 }, &[_]f64{ 11, 12, 13 }, &[_]f64{ 10, 10, 10 }, &[_]f64{ 10.5, 11, 12 }, &ar, &br, .{ .period = 2 });
    try testing.expect(std.math.isNan(ar[2]));
    // RVGI length 1, swma 1: rvgi = (close - open) / (high - low); a zero range answers NaN even with a non-zero numerator
    var rv: [3]f64 = undefined;
    var sg: [3]f64 = undefined;
    _ = try rvgi(f64, &[_]f64{ 9, 9, 9 }, &[_]f64{ 10, 10, 12 }, &[_]f64{ 10, 10, 9 }, &[_]f64{ 10, 10, 10 }, &rv, &sg, .{ .length = 1, .swma_length = 1 });
    try testing.expect(std.math.isNan(rv[0]) and std.math.isNan(rv[1]));
    try testing.expectEqual(@as(f64, 1.0 / 3.0), rv[2]);
    // PVR: a NaN close change answers NaN (it is not ranked as a falling close)
    var pv: [3]f64 = undefined;
    _ = try pvr(f64, &[_]f64{ 1, std.math.nan(f64), 3 }, &[_]f64{ 1, 2, 3 }, &pv);
    try testing.expect(std.math.isNan(pv[1]) and std.math.isNan(pv[2]));
}
