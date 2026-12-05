// SPDX-License-Identifier: MIT
//! More composites of the momentum group, ported from TA-Lib 0.8.3
//! (`ta_KST.c`, `ta_KSTEXT.c`, `ta_KDJ.c`, `ta_STOCHRSI.c`, `ta_CRSI.c`,
//! `ta_STC.c`, `ta_SQZMOM.c`; BSD-3, see NOTICE).
//!
//! KST / KSTEXT, STOCHRSI and KDJ are built from the seed cores (`MaCore`,
//! `RsiCore`, the stochastic `KCore`, `stoch`); CRSI, STC and SQZMOM have
//! their own cores. CRSI counts its percent rank itself (`countBelow`); SQZMOM
//! composes `bands.VarCore` (the standard deviation), `overlap.MidpriceCore` and
//! `statistic.LinearregCore`.

const std = @import("std");
const core = @import("core.zig");
const smooth = @import("smooth.zig");
const rsi_ = @import("rsi.zig");
const stoch_ = @import("stoch.zig");
const bands = @import("bands.zig");
const stat = @import("statistic.zig");
const overlap = @import("overlap.zig");
const comp = @import("mom_comp.zig");
const vs = @import("vs_kit.zig");
const mu = @import("mom_util.zig");
const window = @import("window.zig");
const Error = core.Error;
const Unstable = core.Unstable;
const MaType = core.MaType;
const pf = core.pf;
const EmaCore = smooth.EmaCore;
const NoSrc = smooth.NoSrc;
const MaCore = smooth.MaCore;

// ── KST / KSTEXT ────────────────────────────────────────────────────────────

pub const KstParams = struct {
    roc1: usize = 10,
    roc2: usize = 15,
    roc3: usize = 20,
    roc4: usize = 30,
    sma1: usize = 10,
    sma2: usize = 10,
    sma3: usize = 10,
    sma4: usize = 15,
    signal: usize = 9,
};

pub const KstextParams = struct {
    roc1: usize = 10,
    roc2: usize = 15,
    roc3: usize = 20,
    roc4: usize = 30,
    ma1: usize = 10,
    ma2: usize = 10,
    ma3: usize = 10,
    ma4: usize = 15,
    signal: usize = 9,
    roc_ma: MaType = .sma,
    signal_ma: MaType = .sma,
};

const KstPlan = struct {
    roc: [4]usize,
    ma: [4]smooth.MaParams,
    sig: smooth.MaParams,
    lb_ma: [4]usize,
    leg_max: usize,

    fn make(roc: [4]usize, per: [4]usize, signal: usize, roc_ma: MaType, signal_ma: MaType) Error!KstPlan {
        var r: KstPlan = undefined;
        r.roc = roc;
        r.leg_max = 0;
        for (0..4) |i| {
            try core.checkPeriod(roc[i], 1);
            try core.checkPeriod(per[i], 1);
            r.ma[i] = .{ .period = per[i], .kind = roc_ma };
            try MaCore.validate(r.ma[i]);
            r.lb_ma[i] = MaCore.lookback(r.ma[i]);
            r.leg_max = @max(r.leg_max, roc[i] + r.lb_ma[i]);
        }
        try core.checkPeriod(signal, 1);
        r.sig = .{ .period = signal, .kind = signal_ma };
        try MaCore.validate(r.sig);
        return r;
    }
};

fn RocView(comptime S: type) type {
    return struct {
        s: S,
        off: usize,
        roc: usize,
        pub fn at(self: @This(), i: usize) f64 {
            return comp.rocPct(self.s, self.off + i, self.roc);
        }
    };
}

/// KST: four ROCs, each smoothed by a moving average, combined 1:2:3:4, plus a
/// signal MA. Every smoothing MA starts at the bar where its first output
/// coincides with the slowest leg's (TA-Lib feeds each from `legMax - its own
/// lookback`), so the running sums start fresh there.
pub fn KstCore(comptime ext: bool) type {
    return struct {
        const Self = @This();
        pub const In = vs.X(f64);
        pub const Out = struct { kst: f64, signal: f64 };
        pub const Params = if (ext) KstextParams else KstParams;
        pub const windowed = true;
        pub fn Inputs(comptime T: type) type {
            return vs.X(T);
        }
        pub fn Outputs(comptime T: type) type {
            return struct { kst: T, signal: T };
        }
        legs: [4]MaCore,
        sig: MaCore,
        ring: mu.Ring,
        roc: [4]usize,
        start: [4]usize,
        leg_max: usize,
        n: usize = 0,

        fn plan(p: Params) Error!KstPlan {
            if (ext) return KstPlan.make(.{ p.roc1, p.roc2, p.roc3, p.roc4 }, .{ p.ma1, p.ma2, p.ma3, p.ma4 }, p.signal, p.roc_ma, p.signal_ma);
            return KstPlan.make(.{ p.roc1, p.roc2, p.roc3, p.roc4 }, .{ p.sma1, p.sma2, p.sma3, p.sma4 }, p.signal, .sma, .sma);
        }
        pub fn validate(p: Params) Error!void {
            _ = try plan(p);
        }
        pub fn lookback(p: Params) usize {
            const pl = plan(p) catch return 0;
            return pl.leg_max + MaCore.lookback(pl.sig);
        }
        pub fn ringLen(p: Params) usize {
            const pl = plan(p) catch return 0;
            var m: usize = 0;
            for (0..4) |i| m = @max(m, MaCore.ringLen(pl.ma[i]) + pl.roc[i]);
            return m + 1;
        }
        pub fn scratchLen(p: Params) usize {
            const pl = plan(p) catch return 0;
            return MaCore.ringLen(pl.sig);
        }
        pub fn init(p: Params, scratch: []f64) Error!Self {
            const pl = try plan(p);
            const sl = MaCore.ringLen(pl.sig);
            if (scratch.len < sl) return error.BadParam;
            var r: Self = undefined;
            for (0..4) |i| {
                r.legs[i] = try MaCore.init(pl.ma[i]);
                r.roc[i] = pl.roc[i];
                r.start[i] = pl.leg_max - pl.lb_ma[i];
            }
            r.sig = try MaCore.init(pl.sig);
            r.ring = mu.Ring.init(scratch[0..sl]);
            r.leg_max = pl.leg_max;
            r.n = 0;
            return r;
        }
        pub fn step(self: *Self, src: anytype, _: In) ?Out {
            const n = self.n;
            self.n += 1;
            var v: [4]f64 = undefined;
            var ok = true;
            inline for (0..4) |i| {
                if (n >= self.start[i]) {
                    const view = RocView(@TypeOf(src)){ .s = src, .off = self.start[i], .roc = self.roc[i] };
                    const x = comp.rocPct(src, n, self.roc[i]);
                    if (self.legs[i].step(view, x)) |r| v[i] = r else ok = false;
                } else ok = false;
            }
            if (!ok) return null;
            const kv = @mulAdd(f64, 4.0, v[3], @mulAdd(f64, 3.0, v[2], @mulAdd(f64, 2.0, v[1], v[0])));
            self.ring.push(kv);
            const s = self.sig.step(self.ring.view(), kv) orelse return null;
            return .{ .kst = kv, .signal = s };
        }
        pub fn peekStep(self: *const Self, src: anytype, b: In) ?Out {
            return mu.peekRings(Self, self, src, b);
        }
    };
}
pub const KST = KstCore(false);
pub const KSTEXT = KstCore(true);

pub fn kstLookback(p: KstParams) Error!usize {
    try KST.validate(p);
    return KST.lookback(p);
}
/// Outputs `kst` and its `signal`.
pub fn kst(comptime T: type, gpa: std.mem.Allocator, in: []const T, out_kst: []T, out_signal: []T, p: KstParams) core.AllocError!usize {
    return vs.batchScratch(T, KST, gpa, p, .{ .x = in }, .{ out_kst, out_signal });
}
pub fn KstStream(comptime T: type) type {
    return vs.SingleStream(T, KST);
}
pub fn kstextLookback(p: KstextParams) Error!usize {
    try KSTEXT.validate(p);
    return KSTEXT.lookback(p);
}
pub fn kstext(comptime T: type, gpa: std.mem.Allocator, in: []const T, out_kst: []T, out_signal: []T, p: KstextParams) core.AllocError!usize {
    return vs.batchScratch(T, KSTEXT, gpa, p, .{ .x = in }, .{ out_kst, out_signal });
}
pub fn KstextStream(comptime T: type) type {
    return vs.SingleStream(T, KSTEXT);
}

// ── KDJ ─────────────────────────────────────────────────────────────────────

/// KDJ = STOCH with J = 3K - 2D. The default moving average is TA-Lib's RMA
/// (type 13).
pub const KdjParams = struct {
    fastk: usize = 9,
    slowk: usize = 3,
    slowk_ma: MaType = .rma,
    slowd: usize = 3,
    slowd_ma: MaType = .rma,
    unstable: Unstable = core.no_unstable,
};

fn stochParams(p: KdjParams) stoch_.StochParams {
    return .{ .fastk = p.fastk, .slowk = p.slowk, .slowk_ma = p.slowk_ma, .slowd = p.slowd, .slowd_ma = p.slowd_ma, .unstable = p.unstable };
}

pub fn kdjLookback(p: KdjParams) Error!usize {
    return stoch_.stochLookback(stochParams(p));
}

fn jOf(k: f64, d: f64) f64 {
    return 3.0 * k - 2.0 * d;
}

/// Outputs K, D (the slow stochastic) and J. The math is f64; for `f32` input
/// the series are widened into `gpa` memory so that J is the f64 value rounded
/// once.
pub fn kdj(comptime T: type, gpa: std.mem.Allocator, high: []const T, low: []const T, close: []const T, out_k: []T, out_d: []T, out_j: []T, p: KdjParams) core.AllocError!usize {
    core.checkFloat(T);
    try core.checkLen(high.len, &.{ low.len, close.len, out_k.len, out_d.len, out_j.len });
    const sp = stochParams(p);
    const n = high.len;
    if (T == f64) {
        const lb = try stoch_.stoch(f64, gpa, high, low, close, out_k, out_d, sp);
        for (out_j, out_k, out_d) |*j, k, d| j.* = jOf(k, d);
        return lb;
    }
    const buf = try gpa.alloc(f64, 6 * n);
    defer gpa.free(buf);
    for (buf[0..n], high) |*d, s| d.* = s;
    for (buf[n .. 2 * n], low) |*d, s| d.* = s;
    for (buf[2 * n .. 3 * n], close) |*d, s| d.* = s;
    const lb = try stoch_.stoch(f64, gpa, buf[0..n], buf[n .. 2 * n], buf[2 * n .. 3 * n], buf[3 * n .. 4 * n], buf[4 * n .. 5 * n], sp);
    for (0..n) |i| {
        out_k[i] = @floatCast(buf[3 * n + i]);
        out_d[i] = @floatCast(buf[4 * n + i]);
        out_j[i] = @floatCast(jOf(buf[3 * n + i], buf[4 * n + i]));
    }
    return lb;
}

pub fn KdjStream(comptime T: type) type {
    core.checkFloat(T);
    return struct {
        const Self = @This();
        pub const Output = struct { k: T, d: T, j: T };
        s: stoch_.StochStream(f64),
        last: ?Output = null,

        pub fn bufLen(p: KdjParams) Error!usize {
            return stoch_.StochStream(f64).bufLen(stochParams(p));
        }
        pub fn init(p: KdjParams, buf: []f64) Error!Self {
            return .{ .s = try stoch_.StochStream(f64).init(stochParams(p), buf) };
        }
        /// Back to the state `init` returned: no bar seen, `value()` null, the rings cleared.
        pub fn reset(self: *Self) void {
            self.s.reset();
            self.last = null;
        }
        fn conv(o: stoch_.StochOut(f64)) Output {
            return .{ .k = @floatCast(o.k), .d = @floatCast(o.d), .j = @floatCast(jOf(o.k, o.d)) };
        }
        pub fn update(self: *Self, bar: core.Bar(T)) ?Output {
            const r = self.s.update(core.to(core.Bar(f64), bar)) orelse return null;
            self.last = conv(r);
            return self.last;
        }
        pub fn peek(self: *const Self, bar: core.Bar(T)) ?Output {
            const r = self.s.peek(core.to(core.Bar(f64), bar)) orelse return null;
            return conv(r);
        }
        pub fn value(self: *const Self) ?Output {
            return self.last;
        }
    };
}

// ── STOCHRSI ────────────────────────────────────────────────────────────────

pub const StochrsiParams = struct {
    period: usize = 14,
    fastk: usize = 5,
    fastd: usize = 3,
    fastd_ma: MaType = .sma,
    unstable: Unstable = core.no_unstable,
};

pub const STOCHRSI = struct {
    const Self = @This();
    pub const In = vs.X(f64);
    pub const Out = struct { fastk: f64, fastd: f64 };
    pub const Params = StochrsiParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return struct { fastk: T, fastd: T };
    }
    rsi: rsi_.RsiCore,
    k: stoch_.KCore,
    d: MaCore,
    r_ring: mu.Ring,
    k_ring: mu.Ring,
    n: usize = 0,

    fn dParams(p: Params) smooth.MaParams {
        return .{ .period = p.fastd, .kind = p.fastd_ma, .unstable = p.unstable };
    }
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 2);
        try core.checkPeriod(p.fastk, 1);
        try core.checkPeriod(p.fastd, 1);
        try p.unstable.check();
        try MaCore.validate(dParams(p));
    }
    pub fn lookback(p: Params) usize {
        return rsi_.RsiCore.lookback(.{ .period = p.period, .unstable = p.unstable }) + p.fastk - 1 + MaCore.lookback(dParams(p));
    }
    pub fn ringLen(_: Params) usize {
        return 0;
    }
    pub fn scratchLen(p: Params) usize {
        return p.fastk + MaCore.ringLen(dParams(p));
    }
    pub fn init(p: Params, scratch: []f64) Error!Self {
        try validate(p);
        const need = scratchLen(p);
        if (scratch.len < need) return error.BadParam;
        var rest = scratch;
        const rr = mu.carve(&rest, p.fastk);
        const kr = mu.carve(&rest, MaCore.ringLen(dParams(p)));
        return .{
            .rsi = try rsi_.RsiCore.init(.{ .period = p.period, .unstable = p.unstable }),
            .k = stoch_.KCore.init(p.fastk),
            .d = try MaCore.init(dParams(p)),
            .r_ring = rr,
            .k_ring = kr,
        };
    }
    pub fn step(self: *Self, _: anytype, b: In) ?Out {
        self.n += 1;
        const r = self.rsi.step(NoSrc{}, b.x) orelse return null;
        self.r_ring.push(r);
        const v = self.r_ring.view();
        const kv = self.k.step(v, v, .{ .high = r, .low = r, .close = r }) orelse return null;
        self.k_ring.push(kv);
        const dv = self.d.step(self.k_ring.view(), kv) orelse return null;
        return .{ .fastk = kv, .fastd = dv };
    }
    pub fn peekStep(self: *const Self, src: anytype, b: In) ?Out {
        return mu.peekRings(Self, self, src, b);
    }
};
pub fn stochrsiLookback(p: StochrsiParams) Error!usize {
    try STOCHRSI.validate(p);
    return STOCHRSI.lookback(p);
}
/// Outputs fast %K and fast %D of the RSI.
pub fn stochrsi(comptime T: type, gpa: std.mem.Allocator, in: []const T, fastk: []T, fastd: []T, p: StochrsiParams) core.AllocError!usize {
    if (T == f64) {
        try STOCHRSI.validate(p);
        if (fastk.len != in.len or fastd.len != in.len) return error.BadParam;
        try stochrsiRun(in, fastk, fastd, p);
        return STOCHRSI.lookback(p);
    }
    return vs.batchScratch(T, STOCHRSI, gpa, p, .{ .x = in }, .{ fastk, fastd });
}

/// The f64 batch of `STOCHRSI.step`, bitwise, as three passes over series instead of three cores per bar: the RSI
/// into `fastk`, the stochastic of the RSI values (`stoch.kSeries`, the same automaton) into `fastd`, its average
/// (`stoch.maStage`, one dispatch) back into `fastk`, then the two swapped and blanked before the first %D.
fn stochrsiRun(in: []const f64, fastk: []f64, fastd: []f64, p: StochrsiParams) Error!void {
    const nan = std.math.nan(f64);
    const rp = rsi_.RsiParams{ .period = p.period, .unstable = p.unstable };
    var rc = try rsi_.RsiCore.init(rp);
    for (in, fastk) |x, *o| o.* = rc.step(NoSrc{}, x) orelse nan;
    // The RSI answers from its lookback on, every bar.
    const lbr = @min(rsi_.RsiCore.lookback(rp), in.len);
    @memset(fastd[0..lbr], nan);
    const r = fastk[lbr..];
    stoch_.kSeries(f64, r, r, r, fastd[lbr..], p.fastk);
    stoch_.maStage(try MaCore.init(STOCHRSI.dParams(p)), fastd[lbr..], fastk[lbr..], p.fastk - 1);
    const total = STOCHRSI.lookback(p);
    for (fastk, fastd, 0..) |*k, *d, i| {
        const dv = k.*;
        const kv = d.*;
        k.* = if (i < total) nan else kv;
        d.* = if (i < total) nan else dv;
    }
}
pub fn StochrsiStream(comptime T: type) type {
    return vs.SingleStream(T, STOCHRSI);
}

// ── CRSI (connors RSI) ──────────────────────────────────────────────────────

pub const CrsiParams = struct {
    period: usize = 3,
    streak: usize = 2,
    rank: usize = 100,
    unstable: Unstable = core.no_unstable,
};

/// (RSI(close) + RSI(up/down streak length) + percent rank of the 1-bar ROC) / 3.
pub const CRSI = struct {
    const Self = @This();
    pub const In = vs.X(f64);
    pub const Out = f64;
    pub const Params = CrsiParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    rsi: rsi_.RsiCore,
    srsi: rsi_.RsiCore,
    ring: mu.Ring,
    rank: usize,
    prev: f64 = 0.0,
    streak: f64 = 0.0,
    n: usize = 0,

    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 2);
        try core.checkPeriod(p.streak, 2);
        if (p.rank < 2 or p.rank > 10000) return error.BadParam;
        try p.unstable.check();
    }
    pub fn lookback(p: Params) usize {
        const a = rsi_.RsiCore.lookback(.{ .period = p.period, .unstable = p.unstable });
        const b = rsi_.RsiCore.lookback(.{ .period = p.streak, .unstable = p.unstable }) + 1;
        return @max(a, @max(b, p.rank + 1));
    }
    pub fn ringLen(_: Params) usize {
        return 0;
    }
    pub fn scratchLen(p: Params) usize {
        return p.rank + 1;
    }
    pub fn init(p: Params, scratch: []f64) Error!Self {
        try validate(p);
        if (scratch.len < p.rank + 1) return error.BadParam;
        return .{
            .rsi = try rsi_.RsiCore.init(.{ .period = p.period, .unstable = p.unstable }),
            .srsi = try rsi_.RsiCore.init(.{ .period = p.streak, .unstable = p.unstable }),
            .ring = mu.Ring.init(scratch[0 .. p.rank + 1]),
            .rank = p.rank,
        };
    }
    pub fn step(self: *Self, _: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        const x = b.x;
        const r = self.rsi.step(NoSrc{}, x);
        if (n == 0) {
            self.prev = x;
            return null;
        }
        const close = x;
        if (close > self.prev) {
            self.streak = if (self.streak > 0.0) self.streak + 1.0 else 1.0;
        } else if (close < self.prev) {
            self.streak = if (self.streak < 0.0) self.streak - 1.0 else -1.0;
        } else {
            self.streak = 0.0;
        }
        const rocp = if (self.prev != 0.0) (close - self.prev) / self.prev else 0.0;
        self.prev = close;
        const sr = self.srsi.step(NoSrc{}, self.streak);
        self.ring.push(rocp);
        // Percent rank of the ROCP value among the previous `rank` ones (`statistic.PercentrankCore`'s formula). The
        // ring holds exactly those plus the value itself, which is never below itself, so the count runs over the
        // whole buffer as one contiguous slice, in any order (an integer count). The first `rank` values have no rank.
        if (self.ring.n <= self.rank) return null;
        const prank = pf(countBelow(self.ring.buf, rocp)) / pf(self.rank) * 100.0;
        if (r == null or sr == null) return null;
        return (r.? + sr.? + prank) / 3.0;
    }
    pub fn peekStep(self: *const Self, src: anytype, b: In) ?f64 {
        return mu.peekRings(Self, self, src, b);
    }
};
/// How many values of `buf` are below `x` (a NaN on either side is not), eight lanes at a time.
fn countBelow(buf: []const f64, x: f64) usize {
    const L = 8;
    const V = @Vector(L, f64);
    const U = @Vector(L, u32);
    const xv: V = @splat(x);
    const one: U = @splat(1);
    const zero: U = @splat(0);
    var acc: U = zero;
    var i: usize = 0;
    while (i + L <= buf.len) : (i += L) {
        const v: V = buf[i..][0..L].*;
        acc += @select(u32, v < xv, one, zero);
    }
    var c: usize = @reduce(.Add, acc);
    while (i < buf.len) : (i += 1) c += @intFromBool(buf[i] < x);
    return c;
}
pub fn crsiLookback(p: CrsiParams) Error!usize {
    try CRSI.validate(p);
    return CRSI.lookback(p);
}
pub fn crsi(comptime T: type, gpa: std.mem.Allocator, in: []const T, out: []T, p: CrsiParams) core.AllocError!usize {
    return vs.batchScratch(T, CRSI, gpa, p, .{ .x = in }, .{out});
}
pub fn CrsiStream(comptime T: type) type {
    return vs.SingleStream(T, CRSI);
}

// ── STC (Schaff trend cycle) ────────────────────────────────────────────────

pub const StcParams = struct {
    fast: usize = 23,
    slow: usize = 50,
    cycle: usize = 10,
    unstable: Unstable = core.no_unstable,
};

/// The extremes of the last `len` values of a derived series, the online block scan of TA-Lib's `ta_STC.c` (its
/// `lineRing` / `pfRing` with their suffix arrays): the running extremes of the current block of `len` pushes
/// combined with the suffix extremes of the previous block from the same slot on, the suffixes rebuilt once per
/// block. Amortized two comparisons per value instead of a rescan of the window; the newer value wins a tie, as in
/// TA-Lib. `extremes` touches only the scalar state, `commit` writes the arrays (so `peek` can skip it).
const BlockWin = struct {
    const V = @Vector(2, f64);
    ring: []f64,
    // Suffix extremes of the last full block: `suf_hi[i]`, and the NEGATED lowest `suf_nlo[i]`, so that one
    // two-lane `x > p` select keeps both (negation is exact, so `-x > -lo` is `x < lo` bit for bit, NaN and zero
    // signs included). Slot `len` is a -inf sentinel, as are all slots until the first block is complete: a
    // combine with it changes nothing, so the "no suffix yet / last slot" test of TA-Lib needs no branch.
    suf_hi: []f64,
    suf_nlo: []f64,
    idx: usize = 0,
    count: usize = 0,
    pre: V = @splat(0.0), // running {highest, -lowest} of the current block

    fn carve(rest: *[]f64, len: usize) BlockWin {
        const all = rest.*[0 .. 3 * len + 2];
        rest.* = rest.*[3 * len + 2 ..];
        @memset(all[0..len], 0.0);
        @memset(all[len..], -std.math.inf(f64));
        return .{ .ring = all[0..len], .suf_hi = all[len .. 2 * len + 1], .suf_nlo = all[2 * len + 1 ..] };
    }
    fn slots(len: usize) usize {
        return 3 * len + 2;
    }
    /// The highest and lowest of the window that ends with `v` (`count` counts `v`).
    inline fn extremes(w: *BlockWin, v: f64) [2]f64 {
        w.count += 1;
        const x = V{ v, -v };
        const kept = @select(f64, x > w.pre, x, w.pre);
        w.pre = @select(f64, @as(@Vector(2, bool), @splat(w.idx == 0)), x, kept);
        const sfx = V{ w.suf_hi[w.idx + 1], w.suf_nlo[w.idx + 1] };
        const r = @select(f64, sfx > w.pre, sfx, w.pre);
        return .{ r[0], -r[1] };
    }
    /// The state after the pushes that ended with `hist[hist.len - 1]`, rebuilt from those values alone: `phase`
    /// is `idx` after that push, so the current block is the last `phase` values and the block before it the `len`
    /// values ahead of them (`hist.len >= len + phase`). Pushing those again from a block start gives the same
    /// suffix arrays and the same running `pre`; `count` is not touched.
    fn replay(w: *BlockWin, hist: []const f64, phase: usize) void {
        const count = w.count;
        w.idx = 0;
        for (hist[hist.len - phase - w.ring.len ..]) |v| {
            _ = w.extremes(v);
            w.commit(v);
        }
        w.count = count;
    }
    /// After `extremes(v)`: park `v`; at the end of a block, rebuild the suffix extremes from it.
    fn commit(w: *BlockWin, v: f64) void {
        w.ring[w.idx] = v;
        w.idx += 1;
        if (w.idx < w.ring.len) return;
        w.idx = 0;
        var i = w.ring.len - 1;
        var hi = w.ring[i];
        var lo = hi;
        w.suf_hi[i] = hi;
        w.suf_nlo[i] = -lo;
        while (i > 0) {
            i -= 1;
            const t = w.ring[i];
            if (t > hi) hi = t;
            if (t < lo) lo = t;
            w.suf_hi[i] = hi;
            w.suf_nlo[i] = -lo;
        }
    }
};

pub const STC = struct {
    const Self = @This();
    pub const In = vs.X(f64);
    pub const Out = f64;
    pub const Params = StcParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    fast: EmaCore,
    slow: EmaCore,
    skip_fast: usize,
    l_line: usize, // bar of the first line value (the slow EMA's lookback)
    l_total: usize,
    cycle: usize,
    lw: BlockWin,
    pw: BlockWin,
    frac1: f64 = 0.0,
    frac2: f64 = 0.0,
    pf_v: f64 = 0.0,
    pff: f64 = 0.0,
    n: usize = 0,

    fn swapped(p: Params) [2]usize {
        return .{ @min(p.fast, p.slow), @max(p.fast, p.slow) };
    }
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.fast, 2);
        try core.checkPeriod(p.slow, 2);
        try core.checkPeriod(p.cycle, 2);
        try p.unstable.check();
    }
    pub fn lookback(p: Params) usize {
        const sl = swapped(p)[1];
        const stc_u = p.unstable.get((5 * 10 + 1) / 2 + 3 * (sl + 1), (5 * 19 + 1) / 2 + 3 * (sl + 1));
        return EmaCore.lookbackOf(sl, p.unstable, .sma) + 2 * (p.cycle - 1) + stc_u;
    }
    pub fn ringLen(_: Params) usize {
        return 0;
    }
    pub fn scratchLen(p: Params) usize {
        return 2 * BlockWin.slots(p.cycle);
    }
    pub fn init(p: Params, scratch: []f64) Error!Self {
        try validate(p);
        if (scratch.len < 2 * BlockWin.slots(p.cycle)) return error.BadParam;
        const sw = swapped(p);
        const lf = EmaCore.lookbackOf(sw[0], p.unstable, .sma);
        const ls = EmaCore.lookbackOf(sw[1], p.unstable, .sma);
        var rest = scratch;
        return .{
            .fast = try EmaCore.init(.{ .period = sw[0], .unstable = p.unstable }),
            .slow = try EmaCore.init(.{ .period = sw[1], .unstable = p.unstable }),
            .skip_fast = ls - lf,
            .l_line = ls,
            .l_total = lookback(p),
            .cycle = p.cycle,
            .lw = BlockWin.carve(&rest, p.cycle),
            .pw = BlockWin.carve(&rest, p.cycle),
        };
    }
    /// frac = position of `v` inside the min..max of the ring's last `cycle` values
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        return self.stepImpl(true, src, b);
    }
    fn stepImpl(self: *Self, comptime commit: bool, _: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        const s = self.slow.step(NoSrc{}, b.x);
        const f = if (n >= self.skip_fast) self.fast.step(NoSrc{}, b.x) else null;
        if (s == null or f == null) return null;
        const line = f.? - s.?;
        const lx = self.lw.extremes(line);
        if (commit) self.lw.commit(line);
        if (self.lw.count < self.cycle) return null;
        const r1 = lx[0] - lx[1];
        if (r1 > 0.0) self.frac1 = (line - lx[1]) / r1 * 100.0;
        if (self.pw.count == 0) {
            self.pf_v = self.frac1;
        } else {
            self.pf_v = @mulAdd(f64, 0.5, self.frac1 - self.pf_v, self.pf_v);
        }
        const px = self.pw.extremes(self.pf_v);
        if (commit) self.pw.commit(self.pf_v);
        if (self.pw.count < self.cycle) return null;
        const r2 = px[0] - px[1];
        if (r2 > 0.0) self.frac2 = (self.pf_v - px[1]) / r2 * 100.0;
        if (self.pw.count == self.cycle) {
            self.pff = self.frac2;
        } else {
            self.pff = @mulAdd(f64, 0.5, self.frac2 - self.pff, self.pff);
        }
        return if (n >= self.l_total) self.pff else null;
    }
    /// True once every further `step` is `steadyStep`: past the first output, so both EMAs are bare recurrences
    /// and both windows are past their first full block (`pw.count > cycle`).
    pub fn steady(self: *const Self) bool {
        return self.n > self.l_total;
    }
    /// `step` once `steady()`, without the warm-up branches; bitwise what `step` answers.
    pub inline fn steadyStep(self: *Self, _: anytype, b: In) f64 {
        self.n += 1;
        const s = self.slow.stepSteady(b.x);
        const f = self.fast.stepSteady(b.x);
        const line = f - s;
        const lx = self.lw.extremes(line);
        self.lw.commit(line);
        const r1 = lx[0] - lx[1];
        if (r1 > 0.0) self.frac1 = (line - lx[1]) / r1 * 100.0;
        self.pf_v = @mulAdd(f64, 0.5, self.frac1 - self.pf_v, self.pf_v);
        const px = self.pw.extremes(self.pf_v);
        self.pw.commit(self.pf_v);
        const r2 = px[0] - px[1];
        if (r2 > 0.0) self.frac2 = (self.pf_v - px[1]) / r2 * 100.0;
        self.pff = @mulAdd(f64, 0.5, self.frac2 - self.pff, self.pff);
        return self.pff;
    }
    /// The steady loop chunk by chunk (`stc_chunk` bars), each stage as its own pass, bitwise `steadyStep`: the two
    /// EMAs and the line; the line's window extremes (`window.rollExt` when the window's values are finite and not
    /// zero, so that a tie is between equal bits; the block scan otherwise); `frac1` (the divisions as one vector
    /// pass, the hold on `r1 <= 0` and the `pf_v` recurrence as a scalar pass); the same for `pf_v`'s window,
    /// `frac2` and `pff`. In the fused per-bar step the two divisions and both recurrences sit in one ~80-cycle
    /// dependency path per bar, and the reorder buffer holds only ~3 bars of it.
    pub const has_fill = true;
    pub fn steadyFill(self: *Self, ins: anytype, outs: anytype, from: usize) void {
        const x = ins.x;
        const out = outs[0];
        const O = @typeInfo(@TypeOf(out)).pointer.child;
        const n = x.len;
        const cyc = self.cycle;
        const hl = 2 * cyc; // history kept ahead of a chunk: a window's `cyc - 1` and a replay's `2 * cyc - 1`
        var i = from;
        // Bar by bar until the history holds `hl` lines and `pf_v` values (and for a long cycle, to the end).
        const warm_end = if (cyc > stc_max_cycle) n else @min(n, from + hl);
        var lh: [stc_len]f64 = undefined;
        var ph: [stc_len]f64 = undefined;
        while (i < warm_end) : (i += 1) {
            out[i] = core.to(O, self.steadyStep({}, .{ .x = x[i] }));
            if (cyc <= stc_max_cycle) {
                lh[i - from] = self.fast.prev - self.slow.prev;
                ph[i - from] = self.pf_v;
            }
        }
        if (i == n) return;
        var fp = self.fast.prev;
        const fb = self.fast.beta;
        const fk = self.fast.k;
        var sp = self.slow.prev;
        const sb = self.slow.beta;
        const sk = self.slow.k;
        var frac1 = self.frac1;
        var pf_v = self.pf_v;
        var frac2 = self.frac2;
        var pff = self.pff;
        // `idx` of each window after the last push, and whether its block-scan state is current.
        var lphase = self.lw.idx;
        var pphase = self.pw.idx;
        var lw_ok = true;
        var pw_ok = true;
        var ua: [stc_len]f64 = undefined;
        var va: [stc_len]f64 = undefined;
        var hi: [stc_chunk]f64 = undefined;
        var lo: [stc_chunk]f64 = undefined;
        var fr1: [stc_chunk]f64 = undefined;
        var rr1: [stc_chunk]f64 = undefined;
        var fr2: [stc_chunk]f64 = undefined;
        var rr2: [stc_chunk]f64 = undefined;
        const hundred: @Vector(4, f64) = @splat(100.0);
        // Three recurrences per chunk (the EMAs, `pf_v`, `pff`), each latency-bound: they run software-pipelined,
        // the EMAs of chunk t in one loop with `pf_v` of chunk t - 1 and `pff` of chunk t - 2.
        const Chunk = struct { start: usize, m: usize };
        var ready1: ?Chunk = null; // fr1 / rr1 hold this chunk (`pf_v` is next)
        var ready2: ?Chunk = null; // fr2 / rr2 hold this chunk (`pff` is next)
        var next = i;
        while (true) {
            const c1: ?Chunk = if (next < n) .{ .start = next, .m = @min(stc_chunk, n - next) } else null;
            const c3 = ready1;
            const c5 = ready2;
            if (c1 == null and c3 == null and c5 == null) break;
            const m1 = if (c1) |c| c.m else 0;
            const m3 = if (c3) |c| c.m else 0;
            const m5 = if (c5) |c| c.m else 0;
            const a1 = if (c1) |c| c.start else 0;
            const a5 = if (c5) |c| c.start else 0;
            // The bars all three stages have, in one loop; the rest stage by stage.
            const common = if (c1 != null and c3 != null and c5 != null) @min(m1, @min(m3, m5)) else 0;
            for (0..common) |k| {
                const v: f64 = x[a1 + k];
                sp = @mulAdd(f64, sb, sp, sk * v);
                fp = @mulAdd(f64, fb, fp, fk * v);
                lh[hl + k] = fp - sp;
                if (rr1[k] > 0.0) frac1 = fr1[k];
                pf_v = @mulAdd(f64, 0.5, frac1 - pf_v, pf_v);
                ph[hl + k] = pf_v;
                if (rr2[k] > 0.0) frac2 = fr2[k];
                pff = @mulAdd(f64, 0.5, frac2 - pff, pff);
                out[a5 + k] = core.to(O, pff);
            }
            for (common..m1) |k| {
                const v: f64 = x[a1 + k];
                sp = @mulAdd(f64, sb, sp, sk * v);
                fp = @mulAdd(f64, fb, fp, fk * v);
                lh[hl + k] = fp - sp;
            }
            for (common..m3) |k| {
                if (rr1[k] > 0.0) frac1 = fr1[k];
                pf_v = @mulAdd(f64, 0.5, frac1 - pf_v, pf_v);
                ph[hl + k] = pf_v;
            }
            for (common..m5) |k| {
                if (rr2[k] > 0.0) frac2 = fr2[k];
                pff = @mulAdd(f64, 0.5, frac2 - pff, pff);
                out[a5 + k] = core.to(O, pff);
            }
            // pf_v's window extremes, frac2 (chunk c3); before fr1 is overwritten below nothing reads fr2.
            if (c3 != null) {
                stcStage(&self.pw, &ph, hl, m3, &pw_ok, &pphase, hi[0..m3], lo[0..m3], fr2[0..m3], rr2[0..m3], &ua, &va, hundred);
            }
            // The line's window extremes, frac1 (chunk c1).
            if (c1 != null) {
                stcStage(&self.lw, &lh, hl, m1, &lw_ok, &lphase, hi[0..m1], lo[0..m1], fr1[0..m1], rr1[0..m1], &ua, &va, hundred);
            }
            ready2 = c3;
            ready1 = c1;
            next += m1;
        }
        // Leave the core as `steadyStep` would have.
        self.n += n - warm_end;
        self.fast.n += n - warm_end;
        self.slow.n += n - warm_end;
        self.fast.prev = fp;
        self.slow.prev = sp;
        self.frac1 = frac1;
        self.pf_v = pf_v;
        self.frac2 = frac2;
        self.pff = pff;
        self.lw.count += n - warm_end;
        self.pw.count += n - warm_end;
        if (!lw_ok) self.lw.replay(lh[0..hl], lphase);
        if (!pw_ok) self.pw.replay(ph[0..hl], pphase);
    }
    /// A step that writes nothing outside the copy: the extremes read the suffix arrays, only `commit` writes them.
    pub fn peekStep(self: *const Self, src: anytype, b: In) ?f64 {
        var c = self.*;
        return c.stepImpl(false, src, b);
    }
};
/// `steadyFill`'s chunk (bars), and the longest cycle it runs chunked (a longer one steps bar by bar).
const stc_chunk = 256;
const stc_max_cycle = 64;
const stc_len = stc_chunk + 2 * stc_max_cycle;

/// One window stage of `STC.steadyFill` over the `m` values at `hist[hl..]` (history `hist[0..hl]`): their
/// window extremes (`window.rollExt` when every value of the windows is finite and not zero, the block scan `w`
/// otherwise, replayed from the history when it is stale), then `stcFracs`, then the history moved on by `m`.
fn stcStage(w: *BlockWin, hist: *[stc_len]f64, hl: usize, m: usize, ok: *bool, phase: *usize, hi: []f64, lo: []f64, f: []f64, r: []f64, u: *[stc_len]f64, v: *[stc_len]f64, hundred: @Vector(4, f64)) void {
    const cyc = w.ring.len;
    const vals = hist[hl..][0..m];
    const win = hist[hl + 1 - cyc .. hl + m];
    if (window.allFiniteNonzero(win)) {
        window.rollExt(true, win, cyc, hi, u, v);
        window.rollExt(false, win, cyc, lo, u, v);
        ok.* = false;
    } else {
        if (!ok.*) w.replay(hist[0..hl], phase.*);
        for (vals, hi, lo) |x, *h, *l| {
            const e = w.extremes(x);
            w.commit(x);
            h.* = e[0];
            l.* = e[1];
        }
        ok.* = true;
    }
    phase.* = (phase.* + m) % cyc;
    stcFracs(vals, hi, lo, f, r, hundred);
    std.mem.copyForwards(f64, hist[0..hl], hist[m..][0..hl]);
}

/// `r[k] = hi[k] - lo[k]` and `f[k] = (v[k] - lo[k]) / r[k] * 100` (`STC.steadyStep`'s `r1` / `frac1`, its
/// `r2` / `frac2`), four lanes at a time; the caller keeps `f[k]` only where `r[k] > 0`, as the step does.
fn stcFracs(v: []const f64, hi: []const f64, lo: []const f64, f: []f64, r: []f64, hundred: @Vector(4, f64)) void {
    const V = @Vector(4, f64);
    var k: usize = 0;
    while (k + 4 <= v.len) : (k += 4) {
        const l: V = lo[k..][0..4].*;
        const rv = @as(V, hi[k..][0..4].*) - l;
        r[k..][0..4].* = rv;
        f[k..][0..4].* = (@as(V, v[k..][0..4].*) - l) / rv * hundred;
    }
    while (k < v.len) : (k += 1) {
        r[k] = hi[k] - lo[k];
        f[k] = (v[k] - lo[k]) / r[k] * 100.0;
    }
}

pub fn stcLookback(p: StcParams) Error!usize {
    try STC.validate(p);
    return STC.lookback(p);
}
pub fn stc(comptime T: type, gpa: std.mem.Allocator, in: []const T, out: []T, p: StcParams) core.AllocError!usize {
    return vs.batchScratch(T, STC, gpa, p, .{ .x = in }, .{out});
}
pub fn StcStream(comptime T: type) type {
    return vs.SingleStream(T, STC);
}

// ── SQZMOM (squeeze momentum) ───────────────────────────────────────────────

fn closeFrom(s: anytype, off: usize) @TypeOf(vs.offset(vs.field(s, "close"), off)) {
    return vs.offset(vs.field(s, "close"), off);
}

fn sqzTr(src: anytype, g: usize) f64 {
    const t = src.at(g);
    const pc = src.at(g - 1).close;
    var tr = t.high - t.low;
    var d = @abs(pc - t.high);
    if (d > tr) tr = d;
    d = @abs(pc - t.low);
    if (d > tr) tr = d;
    return tr;
}

/// The true-range series from bar `off`, over the input ring.
fn TrView(comptime S: type) type {
    return struct {
        s: S,
        off: usize,
        pub fn at(self: @This(), i: usize) f64 {
            return sqzTr(self.s, self.off + i);
        }
    };
}

pub const SqzmomParams = struct {
    bb_period: usize = 20,
    nb_dev: f64 = 2.0,
    kc_period: usize = 20,
    factor_wide: f64 = 2.0,
    factor_normal: f64 = 1.5,
    factor_narrow: f64 = 1.0,
};

fn okFactor(x: f64) bool {
    return x >= 0.0 and x <= 3.0e37; // TA_REAL_MAX
}

/// Momentum (linear regression of close minus the average of the donchian
/// midline and the SMA) and squeeze state: 3 / 2 / 1 when the Bollinger bands
/// are inside the narrow / normal / wide Keltner channel, -1 when outside the
/// wide one, 0 otherwise.
pub const SQZMOM = struct {
    const Self = @This();
    pub const In = vs.Hlc(f64);
    pub const Out = struct { momentum: f64, squeeze: i8 };
    pub const Params = SqzmomParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.Hlc(T);
    }
    pub fn Outputs(comptime T: type) type {
        return struct { momentum: T, squeeze: i8 };
    }
    bb: usize,
    kc: usize,
    l: usize,
    nb_dev: f64,
    fw: f64,
    fnm: f64,
    fnr: f64,
    mid: smooth.SmaCore,
    sd: bands.VarCore,
    kcm: smooth.SmaCore,
    band: smooth.SmaCore,
    lr: stat.LinearregCore,
    mp: overlap.MidpriceCore,
    dev: mu.Ring,
    n: usize = 0,

    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.bb_period, 2);
        try core.checkPeriod(p.kc_period, 2);
        if (!okFactor(p.nb_dev) or !okFactor(p.factor_wide) or !okFactor(p.factor_normal) or !okFactor(p.factor_narrow)) return error.BadParam;
        if (p.factor_normal > p.factor_wide or p.factor_narrow > p.factor_normal) return error.BadParam;
    }
    pub fn lookback(p: Params) usize {
        return @max(p.bb_period - 1, @max(p.kc_period, 2 * p.kc_period - 2));
    }
    pub fn ringLen(p: Params) usize {
        return @max(p.bb_period, p.kc_period + 1) + 1;
    }
    pub fn scratchLen(p: Params) usize {
        return p.kc_period;
    }
    pub fn init(p: Params, scratch: []f64) Error!Self {
        try validate(p);
        if (scratch.len < p.kc_period) return error.BadParam;
        return .{
            .bb = p.bb_period,
            .kc = p.kc_period,
            .l = lookback(p),
            .nb_dev = p.nb_dev,
            .fw = p.factor_wide,
            .fnm = p.factor_normal,
            .fnr = p.factor_narrow,
            .mid = try smooth.SmaCore.init(.{ .period = p.bb_period }),
            .sd = bands.VarCore.init(p.bb_period),
            .kcm = try smooth.SmaCore.init(.{ .period = p.kc_period }),
            .band = try smooth.SmaCore.init(.{ .period = p.kc_period }),
            .lr = try stat.LinearregCore.init(.{ .period = p.kc_period }),
            .mp = try overlap.MidpriceCore.init(.{ .period = p.kc_period }),
            .dev = mu.Ring.init(scratch[0..p.kc_period]),
        };
    }
    pub fn step(self: *Self, src: anytype, b: In) ?Out {
        const n = self.n;
        self.n += 1;
        const l = self.l;
        const kc1 = self.kc - 1;
        const stage = l - kc1; // first bar of the keltner stage
        const close_at = closeFrom;
        var mid_v: ?f64 = null;
        var sd_v: ?f64 = null;
        if (n + self.bb > l) {
            const s = close_at(src, l + 1 - self.bb);
            mid_v = self.mid.step(s, b.close);
            sd_v = self.sd.step(s, b.close);
        }
        var kcm_v: ?f64 = null;
        if (n >= l - 2 * kc1) kcm_v = self.kcm.step(close_at(src, l - 2 * kc1), b.close);
        // midprice of the last kc bars (stepped on every bar: the extreme tracker keeps its own index)
        const mp_v = self.mp.step(src, .{ .high = b.high, .low = b.low });
        if (n < stage) return null;
        const mp = mp_v.?;
        const dev = b.close - (mp + kcm_v.?) / 2.0;
        self.dev.push(dev);
        const mom = self.lr.step(self.dev.view(), dev);
        const tr = sqzTr(src, n);
        const tv = TrView(@TypeOf(src)){ .s = src, .off = stage };
        const band = self.band.step(tv, tr);
        if (n < l) return null;
        const sdv = @sqrt(sd_v.?);
        const dv = sdv * self.nb_dev;
        const up = mid_v.? + dv;
        const lo = mid_v.? - dv;
        const centre = kcm_v.?;
        const bd = band.?;
        const sq: i8 = if (lo > centre - self.fnr * bd and up < centre + self.fnr * bd)
            3
        else if (lo > centre - self.fnm * bd and up < centre + self.fnm * bd)
            2
        else if (lo > centre - self.fw * bd and up < centre + self.fw * bd)
            1
        else if (lo < centre - self.fw * bd and up > centre + self.fw * bd)
            -1
        else
            0;
        return .{ .momentum = mom.?, .squeeze = sq };
    }
    pub fn peekStep(self: *const Self, src: anytype, b: In) ?Out {
        return mu.peekRings(Self, self, src, b);
    }
};
pub fn sqzmomLookback(p: SqzmomParams) Error!usize {
    try SQZMOM.validate(p);
    return SQZMOM.lookback(p);
}
/// Outputs the momentum and the squeeze state (`i8`, 0 in the lead).
pub fn sqzmom(comptime T: type, gpa: std.mem.Allocator, high: []const T, low: []const T, close: []const T, momentum: []T, squeeze: []i8, p: SqzmomParams) core.AllocError!usize {
    return mu.batchLead0(T, SQZMOM, gpa, p, .{ .high = high, .low = low, .close = close }, .{ momentum, squeeze });
}
pub fn SqzmomStream(comptime T: type) type {
    return vs.Stream(T, SQZMOM);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "comp2: batch == streaming, lookback == NaN lead" {
    try mu.checkCore(KST, .{}, 300, 1);
    try mu.checkCore(KST, .{ .roc1 = 1, .roc2 = 2, .roc3 = 3, .roc4 = 4, .sma1 = 1, .sma2 = 2, .sma3 = 3, .sma4 = 1, .signal = 1 }, 60, 2);
    try mu.checkCore(KSTEXT, .{}, 300, 3);
    try mu.checkCore(KSTEXT, .{ .roc_ma = .ema, .signal_ma = .wma, .ma1 = 3, .ma2 = 5, .ma3 = 4, .ma4 = 6, .signal = 4, .roc1 = 2, .roc2 = 3, .roc3 = 5, .roc4 = 8 }, 100, 4);
    try mu.checkCore(STOCHRSI, .{}, 200, 5);
    try mu.checkCore(STOCHRSI, .{ .period = 3, .fastk = 1, .fastd = 2, .fastd_ma = .ema, .unstable = .{ .bars = 3 } }, 100, 6);
    try mu.checkCore(CRSI, .{}, 300, 7);
    try mu.checkCore(CRSI, .{ .period = 2, .streak = 3, .rank = 5, .unstable = .{ .bars = 2 } }, 100, 8);
    try mu.checkCore(STC, .{}, 300, 9);
    try mu.checkCore(STC, .{ .fast = 5, .slow = 3, .cycle = 2, .unstable = .{ .bars = 4 } }, 100, 10);
    try mu.checkCore(STC, .{ .unstable = .auto4 }, 600, 11);
}

test "comp2: f32 path" {
    try mu.checkF32(KST, .{}, 120, 21);
    try mu.checkF32(STOCHRSI, .{}, 100, 22);
    try mu.checkF32(CRSI, .{}, 150, 23);
    try mu.checkF32(STC, .{}, 150, 24);
}

test "comp2: BadParam" {
    var o: [4]f64 = undefined;
    const x = [_]f64{ 1, 2, 3, 4 };
    const gpa = testing.allocator;
    try testing.expectError(error.BadParam, kst(f64, gpa, &x, &o, &o, .{ .roc2 = 0 }));
    try testing.expectError(error.BadParam, kstext(f64, gpa, &x, &o, &o, .{ .signal = 100001 }));
    try testing.expectError(error.BadParam, stochrsi(f64, gpa, &x, &o, &o, .{ .period = 1 }));
    try testing.expectError(error.BadParam, crsi(f64, gpa, &x, &o, .{ .rank = 10001 }));
    try testing.expectError(error.BadParam, stc(f64, gpa, &x, &o, .{ .cycle = 1 }));
    var sq: [4]i8 = undefined;
    try testing.expectError(error.BadParam, sqzmom(f64, gpa, &x, &x, &x, &o, &sq, .{ .factor_normal = 3.0 }));
    try testing.expectError(error.BadParam, sqzmom(f64, gpa, &x, &x, &x, &o, &sq, .{ .nb_dev = -1.0 }));
    // MAMA works in every MaType slot (cycle wave)
    try testing.expectEqual(try kstextLookback(.{ .roc_ma = .mama }), try kstext(f64, gpa, &x, &o, &o, .{ .roc_ma = .mama }));
}

test "kst: SMA legs equal kstext with SMA kinds, bitwise" {
    const gpa = testing.allocator;
    const b = try mu.Bars.make(gpa, 200, 77);
    defer b.free(gpa);
    var k1: [200]f64 = undefined;
    var s1: [200]f64 = undefined;
    var k2: [200]f64 = undefined;
    var s2: [200]f64 = undefined;
    const lb1 = try kst(f64, gpa, b.c, &k1, &s1, .{});
    const lb2 = try kstext(f64, gpa, b.c, &k2, &s2, .{});
    try testing.expectEqual(lb1, lb2);
    for (0..200) |i| {
        try testing.expect(@import("testhelp.zig").sameBits(k1[i], k2[i]));
        try testing.expect(@import("testhelp.zig").sameBits(s1[i], s2[i]));
    }
}

test "sqzmom: batch == streaming, shape, hand check of the lead" {
    const gpa = testing.allocator;
    const b = try mu.Bars.make(gpa, 150, 31);
    defer b.free(gpa);
    var mom: [150]f64 = undefined;
    var sq: [150]i8 = undefined;
    const p = SqzmomParams{};
    const lb = try sqzmom(f64, gpa, b.h, b.l, b.c, &mom, &sq, p);
    try testing.expectEqual(@as(usize, 38), lb);
    for (0..lb) |i| try testing.expect(std.math.isNan(mom[i]) and sq[i] == 0);
    const S = SqzmomStream(f64);
    const buf = try gpa.alloc(f64, try S.bufLen(p));
    defer gpa.free(buf);
    var s = try S.init(p, buf);
    for (0..150) |i| {
        const bar = S.Input{ .high = b.h[i], .low = b.l[i], .close = b.c[i] };
        const pk = s.peek(bar);
        const got = s.update(bar);
        if (i < lb) {
            try testing.expect(got == null and pk == null);
        } else {
            try testing.expect(@import("testhelp.zig").sameBits(mom[i], got.?.momentum));
            try testing.expectEqual(sq[i], got.?.squeeze);
            try testing.expectEqual(sq[i], pk.?.squeeze);
            try testing.expect(sq[i] >= -1 and sq[i] <= 3);
        }
    }
}

test "sqzmom: f32 equals the rounded f64 run" {
    const gpa = testing.allocator;
    const b = try mu.Bars.make(gpa, 90, 32);
    defer b.free(gpa);
    var h32: [90]f32 = undefined;
    var l32: [90]f32 = undefined;
    var c32: [90]f32 = undefined;
    var h64: [90]f64 = undefined;
    var l64: [90]f64 = undefined;
    var c64: [90]f64 = undefined;
    for (0..90) |i| {
        h32[i] = @floatCast(b.h[i]);
        l32[i] = @floatCast(b.l[i]);
        c32[i] = @floatCast(b.c[i]);
        h64[i] = h32[i];
        l64[i] = l32[i];
        c64[i] = c32[i];
    }
    var m32: [90]f32 = undefined;
    var m64: [90]f64 = undefined;
    var q32: [90]i8 = undefined;
    var q64: [90]i8 = undefined;
    _ = try sqzmom(f32, gpa, &h32, &l32, &c32, &m32, &q32, .{});
    _ = try sqzmom(f64, gpa, &h64, &l64, &c64, &m64, &q64, .{});
    for (0..90) |i| {
        try testing.expect((std.math.isNan(m32[i]) and std.math.isNan(m64[i])) or m32[i] == @as(f32, @floatCast(m64[i])));
        try testing.expectEqual(q64[i], q32[i]);
    }
}

test "kdj: J = 3K - 2D, batch == streaming" {
    const gpa = testing.allocator;
    const b = try mu.Bars.make(gpa, 100, 41);
    defer b.free(gpa);
    const p = KdjParams{ .slowk_ma = .sma, .slowd_ma = .ema };
    var k: [100]f64 = undefined;
    var d: [100]f64 = undefined;
    var j: [100]f64 = undefined;
    const lb = try kdj(f64, gpa, b.h, b.l, b.c, &k, &d, &j, p);
    try testing.expectEqual(try kdjLookback(p), lb);
    const S = KdjStream(f64);
    const buf = try gpa.alloc(f64, try S.bufLen(p));
    defer gpa.free(buf);
    var s = try S.init(p, buf);
    for (0..100) |i| {
        const bar = core.Bar(f64){ .high = b.h[i], .low = b.l[i], .close = b.c[i] };
        const pk = s.peek(bar);
        const got = s.update(bar);
        if (i < lb) {
            try testing.expect(std.math.isNan(j[i]) and got == null);
        } else {
            try testing.expectEqual(3.0 * k[i] - 2.0 * d[i], j[i]);
            try testing.expectEqual(j[i], got.?.j);
            try testing.expectEqual(k[i], pk.?.k);
        }
    }
    // f32: J is the f64 value rounded once
    var h32: [100]f32 = undefined;
    var l32: [100]f32 = undefined;
    var c32: [100]f32 = undefined;
    var k32: [100]f32 = undefined;
    var d32: [100]f32 = undefined;
    var j32: [100]f32 = undefined;
    for (0..100) |i| {
        h32[i] = @floatCast(b.h[i]);
        l32[i] = @floatCast(b.l[i]);
        c32[i] = @floatCast(b.c[i]);
    }
    _ = try kdj(f32, gpa, &h32, &l32, &c32, &k32, &d32, &j32, p);
    try testing.expect(!std.math.isNan(j32[99]));
}

test "kstext / stochrsi / kdj: every MaType in every slot, KDJ defaults to RMA" {
    inline for (comptime std.enums.values(core.MaType), 0..) |k, i| {
        try mu.checkCore(KSTEXT, .{ .roc_ma = k, .signal_ma = k, .ma1 = 3, .ma2 = 4, .ma3 = 3, .ma4 = 5, .signal = 3, .roc1 = 2, .roc2 = 3, .roc3 = 4, .roc4 = 6 }, 120, 300 + i);
        try mu.checkCore(STOCHRSI, .{ .period = 5, .fastk = 3, .fastd = 2, .fastd_ma = k }, 120, 400 + i);
        const p = KdjParams{ .slowk_ma = k, .slowd_ma = k };
        try testing.expectEqual(try stoch_.stochLookback(stochParams(p)), try kdjLookback(p));
    }
    const d = KdjParams{};
    try testing.expectEqual(core.MaType.rma, d.slowk_ma);
    try testing.expectEqual(core.MaType.rma, d.slowd_ma);
    const gpa = testing.allocator;
    const b = try mu.Bars.make(gpa, 80, 7);
    defer b.free(gpa);
    var k1: [80]f64 = undefined;
    var d1: [80]f64 = undefined;
    var j1: [80]f64 = undefined;
    var k2: [80]f64 = undefined;
    var d2: [80]f64 = undefined;
    const lb = try kdj(f64, gpa, b.h, b.l, b.c, &k1, &d1, &j1, .{});
    // the defaults are STOCH with RMA smoothing
    try testing.expectEqual(lb, try stoch_.stoch(f64, gpa, b.h, b.l, b.c, &k2, &d2, .{ .fastk = 9, .slowk = 3, .slowk_ma = .rma, .slowd = 3, .slowd_ma = .rma }));
    for (lb..80) |i| try testing.expectEqual(k2[i], k1[i]);
}

// ── delta mutation audit 2026-11-16: tests the first schemata run asked for ──

test "BlockWin: the extremes of the last len values equal a rescan, across block ends" {
    var prng = std.Random.DefaultPrng.init(0x57c);
    const rnd = prng.random();
    for ([_]usize{ 2, 3, 7 }) |len| {
        var buf: [3 * 7 + 2]f64 = undefined;
        var rest: []f64 = &buf;
        var w = BlockWin.carve(&rest, len);
        var hist: [200]f64 = undefined;
        for (0..200) |i| {
            const v: f64 = @floatFromInt(rnd.intRangeAtMost(i32, -9, 9));
            hist[i] = v;
            const e = w.extremes(v);
            w.commit(v);
            if (w.count < len) continue;
            var hi = v;
            var lo = v;
            for (hist[i + 1 - len .. i]) |t| {
                hi = @max(hi, t);
                lo = @min(lo, t);
            }
            try testing.expectEqual(hi, e[0]);
            try testing.expectEqual(lo, e[1]);
        }
    }
}

/// STC as the window rescan the block scan replaced: the line is fast EMA - slow EMA, two stochastic passes of
/// `cycle` values each, each smoothed by 0.5 (the first smoothing seeded with its first value).
fn stcRescan(x: []const f64, p: StcParams, out: []f64) !void {
    var fa: [512]f64 = undefined;
    var sa: [512]f64 = undefined;
    // The fast average starts `slow - fast` bars late, so both seed (SMA) on the same bar.
    const sk = @max(p.fast, p.slow) - @min(p.fast, p.slow);
    _ = try smooth.ema(f64, x[sk..], fa[0 .. x.len - sk], .{ .period = @min(p.fast, p.slow) });
    _ = try smooth.ema(f64, x, sa[0..x.len], .{ .period = @max(p.fast, p.slow) });
    const lb = try stcLookback(p);
    var lines: [512]f64 = undefined;
    var pfs: [512]f64 = undefined;
    var nl: usize = 0;
    var npf: usize = 0;
    var frac1: f64 = 0.0;
    var frac2: f64 = 0.0;
    var pf_v: f64 = 0.0;
    var pff: f64 = 0.0;
    @memset(out, std.math.nan(f64));
    for (@max(p.fast, p.slow) - 1..x.len) |i| {
        const line = fa[i - sk] - sa[i];
        lines[nl] = line;
        nl += 1;
        if (nl < p.cycle) continue;
        var hi = line;
        var lo = line;
        for (lines[nl - p.cycle .. nl - 1]) |t| {
            if (t > hi) hi = t;
            if (t < lo) lo = t;
        }
        if (hi - lo > 0.0) frac1 = (line - lo) / (hi - lo) * 100.0;
        pf_v = if (npf == 0) frac1 else @mulAdd(f64, 0.5, frac1 - pf_v, pf_v);
        pfs[npf] = pf_v;
        npf += 1;
        if (npf < p.cycle) continue;
        hi = pf_v;
        lo = pf_v;
        for (pfs[npf - p.cycle .. npf - 1]) |t| {
            if (t > hi) hi = t;
            if (t < lo) lo = t;
        }
        if (hi - lo > 0.0) frac2 = (pf_v - lo) / (hi - lo) * 100.0;
        pff = if (npf == p.cycle) frac2 else @mulAdd(f64, 0.5, frac2 - pff, pff);
        if (i >= lb) out[i] = pff;
    }
}

test "stc equals the window rescan it replaced, on a walk and on a flat series" {
    const gpa = testing.allocator;
    var x: [400]f64 = undefined;
    @import("testhelp.zig").walk(x[0..300], 0x57c1);
    @memset(x[300..], 7.0); // a constant tail: the line decays but a fully flat start is below
    var want: [400]f64 = undefined;
    var got: [400]f64 = undefined;
    for ([_]StcParams{ .{}, .{ .fast = 5, .slow = 12, .cycle = 3 }, .{ .fast = 12, .slow = 5, .cycle = 2 } }) |p| {
        try stcRescan(&x, p, &want);
        const lb = try stc(f64, gpa, &x, &got, p);
        for (0..x.len) |i| {
            if (i < lb) {
                try testing.expect(std.math.isNan(got[i]));
            } else try testing.expectEqual(want[i], got[i]);
        }
    }
    // An all-zero start: every line is exactly 0 (a nonzero constant would leave EMA rounding behind), no range
    // opens and the fractions keep their starting 0; when the walk begins they must pick up from there (a NaN
    // from 0 / 0 in the first fraction would stick in the smoothing for good).
    var flat: [220]f64 = undefined;
    @memset(flat[0..70], 0.0);
    @import("testhelp.zig").walk(flat[70..], 0x57c2);
    var fw: [220]f64 = undefined;
    var fo: [220]f64 = undefined;
    try stcRescan(&flat, .{}, &fw);
    const lb = try stc(f64, gpa, &flat, &fo, .{});
    for (lb..flat.len) |i| try testing.expectEqual(fw[i], fo[i]);
    try testing.expect(!std.math.isNan(fo[flat.len - 1]));
    try testing.expect(fo[flat.len - 1] != fo[lb]);
}

test "stc: the chunked, pipelined steady fill equals the bar-by-bar stream, bit for bit" {
    // Long enough for every pipeline stage to run together (several chunks past the warm-up); a zero start (lines
    // exactly 0: the block-scan fallback), a walk (the vector scan), a constant stretch, and a NaN tail.
    const gpa = testing.allocator;
    const n = 4000;
    const x = try gpa.alloc(f64, n);
    defer gpa.free(x);
    @memset(x[0..700], 0.0);
    @import("testhelp.zig").walk(x[700..2600], 0x57c3);
    @memset(x[2600..3000], 5.0);
    @import("testhelp.zig").walk(x[3000..], 0x57c4);
    const out = try gpa.alloc(f64, n);
    defer gpa.free(out);
    const S = StcStream(f64);
    for ([_]StcParams{ .{}, .{ .fast = 5, .slow = 12, .cycle = 3 }, .{ .fast = 12, .slow = 5, .cycle = 2 }, .{ .cycle = 64 }, .{ .cycle = 65 }, .{ .fast = 3, .slow = 4, .cycle = 7 } }) |p| {
        for ([_]bool{ false, true }) |with_nan| {
            if (with_nan) x[3900] = std.math.nan(f64);
            defer x[3900] = 0.5;
            _ = try stc(f64, gpa, x, out, p);
            const buf = try gpa.alloc(f64, try S.bufLen(p));
            defer gpa.free(buf);
            var st = try S.init(p, buf);
            for (x, out) |v, want| try testing.expect(@import("testhelp.zig").sameOpt(st.update(v), want));
        }
    }
}

test "stc: peekStep leaves the core as it was, and a short scratch is refused" {
    var s1: [2 * BlockWin.slots(10)]f64 = undefined;
    var s2: [2 * BlockWin.slots(10)]f64 = undefined;
    var a = try STC.init(.{}, &s1);
    var b = try STC.init(.{}, &s2);
    var prng = std.Random.DefaultPrng.init(99);
    const rnd = prng.random();
    var v: f64 = 50;
    for (0..300) |_| {
        v += rnd.float(f64) - 0.5;
        const peeked = a.peekStep(NoSrc{}, .{ .x = v });
        _ = a.peekStep(NoSrc{}, .{ .x = v + 1.0 }); // a second peek with other data: still nothing kept
        const ra = a.step(NoSrc{}, .{ .x = v });
        const rb = b.step(NoSrc{}, .{ .x = v });
        try testing.expectEqual(rb, ra);
        try testing.expectEqual(ra, peeked);
    }
    var short: [2 * BlockWin.slots(10)]f64 = undefined;
    try testing.expectError(error.BadParam, STC.init(.{}, short[0 .. short.len - 1]));
    try testing.expectEqual(short.len, STC.scratchLen(.{}));
}

test "stochrsi f64: the series batch validates its parameters and its slice lengths itself" {
    const gpa = testing.allocator;
    var x: [40]f64 = undefined;
    for (&x, 0..) |*v, i| v.* = @floatFromInt(i % 7);
    var k: [40]f64 = undefined;
    var d: [40]f64 = undefined;
    try testing.expectError(error.BadParam, stochrsi(f64, gpa, &x, &k, &d, .{ .fastk = 0 }));
    try testing.expectError(error.BadParam, stochrsi(f64, gpa, &x, &k, &d, .{ .fastd = 0 }));
    try testing.expectError(error.BadParam, stochrsi(f64, gpa, &x, k[0..39], &d, .{}));
    try testing.expectError(error.BadParam, stochrsi(f64, gpa, &x, &k, d[0..39], .{}));
    try testing.expectError(error.BadParam, stochrsi(f64, gpa, x[0..39], &k, &d, .{}));
}
