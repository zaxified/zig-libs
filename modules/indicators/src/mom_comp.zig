// SPDX-License-Identifier: MIT
//! Composite oscillators of the momentum group, ported from TA-Lib 0.8.3
//! (`ta_TRIX.c`, `ta_APO.c`, `ta_PPO.c`, `ta_COPPOCK.c`, `ta_ERI.c`,
//! `ta_DOSC.c`, `ta_FISHER.c`, `ta_PSO.c`, `ta_SMI.c`, `ta_TSI.c`,
//! `ta_WAVETREND.c`; BSD-3, see NOTICE).
//!
//! The C writes each of them as one fused loop; the arithmetic is that of a
//! cascade of the seed cores (an SMA-seeded EMA fed from the previous stage's
//! first output, ...), so these are cascades of `EmaCore` / `SmaCore` /
//! `WmaCore` / `MaCore` with the extra per-bar formulas in between. The
//! `unstable` option of each function drives every EMA / RSI stage of it, which
//! is what TA-Lib's process-wide unstable period does.

const std = @import("std");
const core = @import("core.zig");
const smooth = @import("smooth.zig");
const rsi_ = @import("rsi.zig");
const vs = @import("vs_kit.zig");
const mu = @import("mom_util.zig");
const xmath = @import("xmath.zig");
const vmath = @import("vmath.zig");
const Error = core.Error;
const Unstable = core.Unstable;
const MaType = core.MaType;
const pf = core.pf;
const EmaCore = smooth.EmaCore;
const NoSrc = smooth.NoSrc;

const isZero = core.isZero;
const zeroScaled = core.zeroScaled;

fn ema(period: usize, un: Unstable) Error!EmaCore {
    return EmaCore.init(.{ .period = period, .unstable = un });
}

// ── TRIX ────────────────────────────────────────────────────────────────────

pub const TrixParams = struct { period: usize = 30, unstable: Unstable = core.no_unstable };

/// 1-bar rate of change of a triple EMA, in percent.
pub const TRIX = struct {
    const Self = @This();
    pub const In = vs.X(f64);
    pub const Out = f64;
    pub const Params = TrixParams;
    pub const windowed = false;
    pub fn Inputs(comptime T: type) type {
        return vs.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    e1: EmaCore,
    e2: EmaCore,
    e3: EmaCore,
    prev: ?f64 = null,
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 1);
        try p.unstable.check();
    }
    pub fn lookback(p: Params) usize {
        return 3 * smooth.emaLb(p.period, p.unstable) + 1;
    }
    pub fn ringLen(_: Params) usize {
        return 0;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .e1 = try ema(p.period, p.unstable), .e2 = try ema(p.period, p.unstable), .e3 = try ema(p.period, p.unstable) };
    }
    pub fn step(self: *Self, _: anytype, b: In) ?f64 {
        self.n += 1;
        const a = self.e1.step(NoSrc{}, b.x) orelse return null;
        const c = self.e2.step(NoSrc{}, a) orelse return null;
        const d = self.e3.step(NoSrc{}, c) orelse return null;
        const prev = self.prev;
        self.prev = d;
        const p = prev orelse return null;
        return if (p != 0.0) (d / p - 1.0) * 100.0 else 0.0;
    }
    pub fn steady(self: *const Self) bool {
        return self.prev != null and self.e1.steady() and self.e2.steady() and self.e3.steady();
    }
    pub inline fn steadyStep(self: *Self, _: anytype, b: In) f64 {
        self.n += 1;
        const d = self.e3.stepSteady(self.e2.stepSteady(self.e1.stepSteady(b.x)));
        const p = self.prev.?;
        self.prev = d;
        return if (p != 0.0) (d / p - 1.0) * 100.0 else 0.0;
    }
};
pub fn trixLookback(p: TrixParams) Error!usize {
    try TRIX.validate(p);
    return TRIX.lookback(p);
}
pub fn trix(comptime T: type, in: []const T, out: []T, p: TrixParams) Error!usize {
    return vs.batch(T, TRIX, p, .{ .x = in }, .{out});
}
pub fn TrixStream(comptime T: type) type {
    return vs.SingleStream(T, TRIX);
}

// ── APO / PPO ───────────────────────────────────────────────────────────────

pub const ApoParams = struct {
    fast: usize = 12,
    slow: usize = 26,
    /// TA-Lib 0.8.3's default is EMA.
    kind: MaType = .ema,
    unstable: Unstable = core.no_unstable,
};
pub const PpoParams = ApoParams;

fn windowedKind(k: MaType) bool {
    return k == .sma or k == .wma or k == .trima or k == .hma;
}

/// APO (`pct = false`): fast MA - slow MA. PPO (`pct = true`): that difference
/// over the slow MA, in percent, answering 0 when the slow MA is ~0 or (for the
/// windowed MA types) when the whole slow window is exactly zero.
pub fn ApoCore(comptime pct: bool) type {
    return ApoGen(pct, smooth.MaCore);
}

/// `ApoCore` over a moving-average core type `M`: `smooth.MaCore` (the public
/// type, streams), or one variant's payload type for the batch path, which
/// switches on the MA type once per call instead of once per bar and stage.
fn ApoGen(comptime pct: bool, comptime M: type) type {
    return struct {
        const Self = @This();
        pub const In = vs.X(f64);
        pub const Out = f64;
        pub const Params = ApoParams;
        pub const windowed = true;
        pub fn Inputs(comptime T: type) type {
            return vs.X(T);
        }
        pub fn Outputs(comptime T: type) type {
            return T;
        }
        fast: M,
        slow: M,
        win: bool,
        slow_lb: usize,
        zero_run: usize = 0,
        n: usize = 0,

        fn plans(p: Params) [2]smooth.MaParams {
            // TA-Lib swaps the periods so that the fast one is the shorter
            const lo = @min(p.fast, p.slow);
            const hi = @max(p.fast, p.slow);
            return .{
                .{ .period = lo, .kind = p.kind, .unstable = p.unstable },
                .{ .period = hi, .kind = p.kind, .unstable = p.unstable },
            };
        }
        pub fn validate(p: Params) Error!void {
            try core.checkPeriod(p.fast, 2);
            try core.checkPeriod(p.slow, 2);
            try p.unstable.check();
            const pl = plans(p);
            try smooth.MaCore.validate(pl[0]);
            try smooth.MaCore.validate(pl[1]);
        }
        pub fn lookback(p: Params) usize {
            return smooth.MaCore.lookback(plans(p)[1]);
        }
        pub fn ringLen(p: Params) usize {
            const pl = plans(p);
            return @max(smooth.MaCore.ringLen(pl[0]), smooth.MaCore.ringLen(pl[1]));
        }
        pub fn init(p: Params) Error!Self {
            try validate(p);
            const pl = plans(p);
            return .{
                .fast = try smooth.MaCore.init(pl[0]),
                .slow = try smooth.MaCore.init(pl[1]),
                .win = windowedKind(p.kind),
                .slow_lb = smooth.MaCore.lookback(pl[1]),
            };
        }
        pub fn step(self: *Self, src: anytype, b: In) ?f64 {
            self.n += 1;
            const s = vs.field(src, "x");
            const f = self.fast.step(s, b.x);
            const sl = self.slow.step(s, b.x);
            self.zero_run = if (@abs(b.x) <= 0.0) @min(self.zero_run + 1, self.slow_lb + 1) else 0;
            if (f == null or sl == null) return null;
            if (!pct) return f.? - sl.?;
            if (self.win and self.zero_run > self.slow_lb) return 0.0;
            if (isZero(sl.?)) return 0.0;
            return (f.? - sl.?) / sl.? * 100.0;
        }
        /// The steady path of `vs.run`, for an MA core with a bare recurrence (EMA).
        pub const has_steady = @hasDecl(M, "stepSteady");
        pub fn steady(self: *const Self) bool {
            return self.fast.steady() and self.slow.steady();
        }
        /// Two EMAs: the batch's steady loop is two bare fused recurrences, branch-free (`win` is false for an EMA).
        pub const has_fill = has_steady and M == EmaCore;
        pub fn steadyFill(self: *Self, ins: anytype, outs: anytype, from: usize) void {
            const in = ins.x;
            const out = outs[0];
            self.n += in.len - from;
            const fb = self.fast.beta;
            const fk = self.fast.k;
            const sb = self.slow.beta;
            const sk = self.slow.k;
            var pfv = self.fast.prev;
            var ps = self.slow.prev;
            for (in[from..], out[from..]) |x, *o| {
                const xv: f64 = x;
                pfv = @mulAdd(f64, fb, pfv, fk * xv);
                ps = @mulAdd(f64, sb, ps, sk * xv);
                const v = if (!pct) pfv - ps else if (isZero(ps)) 0.0 else (pfv - ps) / ps * 100.0;
                o.* = core.to(@TypeOf(o.*), v);
            }
            self.fast.prev = pfv;
            self.slow.prev = ps;
        }
        pub inline fn steadyStep(self: *Self, _: anytype, b: In) f64 {
            self.n += 1;
            const f = self.fast.stepSteady(b.x);
            const sl = self.slow.stepSteady(b.x);
            self.zero_run = if (@abs(b.x) <= 0.0) @min(self.zero_run + 1, self.slow_lb + 1) else 0;
            if (!pct) return f - sl;
            if (self.win and self.zero_run > self.slow_lb) return 0.0;
            if (isZero(sl)) return 0.0;
            return (f - sl) / sl * 100.0;
        }
    };
}
pub const APO = ApoCore(false);
pub const PPO = ApoCore(true);

fn apoBatch(comptime T: type, comptime pct: bool, in: []const T, out: []T, p: ApoParams) Error!usize {
    core.checkFloat(T);
    var c = try ApoCore(pct).init(p);
    switch (c.fast) {
        inline else => |f, tag| if (std.meta.activeTag(c.slow) == tag) {
            var m: ApoGen(pct, @TypeOf(f)) = .{ .fast = f, .slow = @field(c.slow, @tagName(tag)), .win = c.win, .slow_lb = c.slow_lb };
            return vs.run(@TypeOf(m), &m, p, .{ .x = in }, .{out});
        },
    }
    return vs.run(ApoCore(pct), &c, p, .{ .x = in }, .{out});
}

pub fn apoLookback(p: ApoParams) Error!usize {
    try APO.validate(p);
    return APO.lookback(p);
}
pub fn apo(comptime T: type, in: []const T, out: []T, p: ApoParams) Error!usize {
    return apoBatch(T, false, in, out, p);
}
pub fn ApoStream(comptime T: type) type {
    return vs.SingleStream(T, APO);
}
pub fn ppoLookback(p: PpoParams) Error!usize {
    try PPO.validate(p);
    return PPO.lookback(p);
}
pub fn ppo(comptime T: type, in: []const T, out: []T, p: PpoParams) Error!usize {
    return apoBatch(T, true, in, out, p);
}
pub fn PpoStream(comptime T: type) type {
    return vs.SingleStream(T, PPO);
}

// ── COPPOCK ─────────────────────────────────────────────────────────────────

pub const CoppockParams = struct { wma: usize = 10, roc1: usize = 11, roc2: usize = 14 };

pub fn rocPct(src: anytype, g: usize, period: usize) f64 {
    const base = src.at(g - period).x;
    return if (base != 0.0) (src.at(g).x / base - 1.0) * 100.0 else 0.0;
}

fn RocSumView(comptime S: type) type {
    return struct {
        s: S,
        off: usize,
        r1: usize,
        r2: usize,
        pub fn at(self: @This(), i: usize) f64 {
            return rocPct(self.s, self.off + i, self.r1) + rocPct(self.s, self.off + i, self.r2);
        }
    };
}

/// WMA of (ROC1 + ROC2); the sum series is recomputed from the input ring.
pub const COPPOCK = struct {
    const Self = @This();
    pub const In = vs.X(f64);
    pub const Out = f64;
    pub const Params = CoppockParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    w: smooth.WmaCore,
    r1: usize,
    r2: usize,
    start: usize,
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.wma, 1);
        try core.checkPeriod(p.roc1, 1);
        try core.checkPeriod(p.roc2, 1);
    }
    pub fn lookback(p: Params) usize {
        return @max(p.roc1, p.roc2) + p.wma - 1;
    }
    pub fn ringLen(p: Params) usize {
        return @max(p.roc1, p.roc2) + p.wma + 1;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .w = try smooth.WmaCore.init(.{ .period = p.wma }), .r1 = p.roc1, .r2 = p.roc2, .start = @max(p.roc1, p.roc2) };
    }
    pub fn step(self: *Self, src: anytype, _: In) ?f64 {
        const n = self.n;
        self.n += 1;
        if (n < self.start) return null;
        const view = RocSumView(@TypeOf(src)){ .s = src, .off = self.start, .r1 = self.r1, .r2 = self.r2 };
        const v = rocPct(src, n, self.r1) + rocPct(src, n, self.r2);
        return self.w.step(view, v);
    }
};
pub fn coppockLookback(p: CoppockParams) Error!usize {
    try COPPOCK.validate(p);
    return COPPOCK.lookback(p);
}
pub fn coppock(comptime T: type, in: []const T, out: []T, p: CoppockParams) Error!usize {
    return vs.batch(T, COPPOCK, p, .{ .x = in }, .{out});
}
pub fn CoppockStream(comptime T: type) type {
    return vs.SingleStream(T, COPPOCK);
}

// ── ERI (Elder-ray) ─────────────────────────────────────────────────────────

pub const EriParams = struct { period: usize = 13, unstable: Unstable = core.no_unstable };

pub const ERI = struct {
    const Self = @This();
    pub const In = vs.Hlc(f64);
    pub const Out = struct { bull: f64, bear: f64 };
    pub const Params = EriParams;
    pub const windowed = false;
    pub fn Inputs(comptime T: type) type {
        return vs.Hlc(T);
    }
    pub fn Outputs(comptime T: type) type {
        return struct { bull: T, bear: T };
    }
    e: EmaCore,
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 1);
        try p.unstable.check();
    }
    pub fn lookback(p: Params) usize {
        return smooth.emaLb(p.period, p.unstable);
    }
    pub fn ringLen(_: Params) usize {
        return 0;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .e = try ema(p.period, p.unstable) };
    }
    pub fn step(self: *Self, _: anytype, b: In) ?Out {
        self.n += 1;
        const m = self.e.step(NoSrc{}, b.close) orelse return null;
        return .{ .bull = b.high - m, .bear = b.low - m };
    }
};
pub fn eriLookback(p: EriParams) Error!usize {
    try ERI.validate(p);
    return ERI.lookback(p);
}
/// Outputs `bull` (high - EMA of close) and `bear` (low - EMA of close).
pub fn eri(comptime T: type, high: []const T, low: []const T, close: []const T, bull: []T, bear: []T, p: EriParams) Error!usize {
    return vs.batch(T, ERI, p, .{ .high = high, .low = low, .close = close }, .{ bull, bear });
}
pub fn EriStream(comptime T: type) type {
    return vs.Stream(T, ERI);
}

// ── DOSC (derivative oscillator) ────────────────────────────────────────────

pub const DoscParams = struct {
    period: usize = 14,
    first: usize = 5,
    second: usize = 3,
    signal: usize = 9,
    unstable: Unstable = core.no_unstable,
};

/// RSI, double-smoothed by two EMAs, minus its SMA(signal).
pub const DOSC = struct {
    const Self = @This();
    pub const In = vs.X(f64);
    pub const Out = f64;
    pub const Params = DoscParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    rsi: rsi_.RsiCore,
    e1: EmaCore,
    e2: EmaCore,
    sig: smooth.SmaCore,
    ring: mu.Ring,
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 2);
        try core.checkPeriod(p.first, 2);
        try core.checkPeriod(p.second, 2);
        try core.checkPeriod(p.signal, 2);
        try p.unstable.check();
    }
    pub fn lookback(p: Params) usize {
        return rsi_.RsiCore.lookback(.{ .period = p.period, .unstable = p.unstable }) + smooth.emaLb(p.first, p.unstable) + smooth.emaLb(p.second, p.unstable) + p.signal - 1;
    }
    pub fn ringLen(_: Params) usize {
        return 0;
    }
    pub fn scratchLen(p: Params) usize {
        return p.signal;
    }
    pub fn init(p: Params, scratch: []f64) Error!Self {
        try validate(p);
        if (scratch.len < p.signal) return error.BadParam;
        return .{
            .rsi = try rsi_.RsiCore.init(.{ .period = p.period, .unstable = p.unstable }),
            .e1 = try ema(p.first, p.unstable),
            .e2 = try ema(p.second, p.unstable),
            .sig = try smooth.SmaCore.init(.{ .period = p.signal }),
            .ring = mu.Ring.init(scratch[0..p.signal]),
        };
    }
    pub fn step(self: *Self, _: anytype, b: In) ?f64 {
        self.n += 1;
        const r = self.rsi.step(NoSrc{}, b.x) orelse return null;
        const a = self.e1.step(NoSrc{}, r) orelse return null;
        const c = self.e2.step(NoSrc{}, a) orelse return null;
        self.ring.push(c);
        const avg = self.sig.step(self.ring.view(), c) orelse return null;
        return c - avg;
    }
    pub fn peekStep(self: *const Self, src: anytype, b: In) ?f64 {
        return mu.peekRings(Self, self, src, b);
    }
};
pub fn doscLookback(p: DoscParams) Error!usize {
    try DOSC.validate(p);
    return DOSC.lookback(p);
}
pub fn dosc(comptime T: type, gpa: std.mem.Allocator, in: []const T, out: []T, p: DoscParams) core.AllocError!usize {
    return vs.batchScratch(T, DOSC, gpa, p, .{ .x = in }, .{out});
}
pub fn DoscStream(comptime T: type) type {
    return vs.SingleStream(T, DOSC);
}

// ── FISHER ──────────────────────────────────────────────────────────────────

pub const FisherParams = struct { period: usize = 10, unstable: Unstable = core.no_unstable };

pub const FISHER = struct {
    const Self = @This();
    pub const In = vs.Hl(f64);
    pub const Out = struct { fisher: f64, trigger: f64 };
    pub const Params = FisherParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.Hl(T);
    }
    pub fn Outputs(comptime T: type) type {
        return struct { fisher: T, trigger: T };
    }
    p: usize,
    l: usize,
    n: usize = 0,
    smoothed: f64 = 0.0,
    prev_fish: f64 = 0.0,
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 2);
        try p.unstable.check();
    }
    pub fn lookback(p: Params) usize {
        // AUTO constants: (5 * (10 + 6) + 1) / 2 and (5 * (19 + 6) + 1) / 2
        return p.period - 1 + p.unstable.get(40, 63);
    }
    pub fn ringLen(p: Params) usize {
        return p.period;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .p = p.period, .l = lookback(p) };
    }
    fn mid(b: In) f64 {
        return (b.high + b.low) / 2.0;
    }
    pub fn step(self: *Self, src: anytype, b: In) ?Out {
        const n = self.n;
        self.n += 1;
        if (n + 1 < self.p) return null;
        const price = mid(b);
        var highest = price;
        var lowest = price;
        var i = n + 1 - self.p;
        while (i < n) : (i += 1) {
            const t = mid(src.at(i));
            if (t > highest) highest = t;
            if (t < lowest) lowest = t;
        }
        const range = highest - lowest;
        const ratio = if (!zeroScaled(range, @abs(highest) + @abs(lowest))) (price - lowest) / range else 0.5;
        self.smoothed = @mulAdd(f64, 0.67, self.smoothed, @as(f64, 0.33) * 2.0 * (ratio - 0.5));
        if (self.smoothed > 0.99) self.smoothed = 0.999;
        if (self.smoothed < -0.99) self.smoothed = -0.999;
        const fish = @mulAdd(f64, 0.5, @log((1.0 + self.smoothed) / (1.0 - self.smoothed)), 0.5 * self.prev_fish);
        const trigger = self.prev_fish;
        self.prev_fish = fish;
        if (n < self.l) return null;
        return .{ .fisher = fish, .trigger = trigger };
    }
};
pub fn fisherLookback(p: FisherParams) Error!usize {
    try FISHER.validate(p);
    return FISHER.lookback(p);
}
/// Outputs `fisher` and `trigger` (the previous Fisher value).
pub fn fisher(comptime T: type, high: []const T, low: []const T, fish: []T, trigger: []T, p: FisherParams) Error!usize {
    if (T == f64) {
        core.checkFloat(T);
        try FISHER.validate(p);
        const n = high.len;
        if (low.len != n or fish.len != n or trigger.len != n) return error.BadParam;
        fisherRun(high, low, fish, trigger, p);
        return FISHER.lookback(p);
    }
    return vs.batch(T, FISHER, p, .{ .high = high, .low = low }, .{ fish, trigger });
}

/// The f64 batch of `FISHER.step`, bitwise: the smoothed ratio of a block of bars first (it does not depend
/// on the log), then the block's logarithms four lanes at a time (`vmath.log4`, bit for bit `@log`), then the
/// recurrence of the Fisher value.
fn fisherRun(high: []const f64, low: []const f64, fish: []f64, trigger: []f64, p: FisherParams) void {
    const n = high.len;
    const per = p.period;
    const l = FISHER.lookback(p);
    const nan = std.math.nan(f64);
    const block = 64;
    var arg: [block]f64 = undefined;
    var lg: [block]f64 = undefined;
    var smoothed: f64 = 0.0;
    var prev_fish: f64 = 0.0;
    var start: usize = 0;
    while (start < n) : (start += block) {
        const len = @min(block, n - start);
        for (0..len) |j| {
            const i = start + j;
            if (i + 1 < per) {
                arg[j] = 1.5;
                continue;
            }
            const price = (high[i] + low[i]) / 2.0;
            var highest = price;
            var lowest = price;
            var w = i + 1 - per;
            while (w < i) : (w += 1) {
                const t = (high[w] + low[w]) / 2.0;
                if (t > highest) highest = t;
                if (t < lowest) lowest = t;
            }
            const range = highest - lowest;
            const ratio = if (!zeroScaled(range, @abs(highest) + @abs(lowest))) (price - lowest) / range else 0.5;
            smoothed = @mulAdd(f64, 0.67, smoothed, @as(f64, 0.33) * 2.0 * (ratio - 0.5));
            if (smoothed > 0.99) smoothed = 0.999;
            if (smoothed < -0.99) smoothed = -0.999;
            arg[j] = (1.0 + smoothed) / (1.0 - smoothed);
        }
        @memset(arg[len..], 1.5);
        var q: usize = 0;
        while (q < block) : (q += 4) {
            const v: vmath.V = arg[q..][0..4].*;
            lg[q..][0..4].* = vmath.log4(v);
        }
        for (0..len) |j| {
            const i = start + j;
            if (i + 1 < per) {
                fish[i] = nan;
                trigger[i] = nan;
                continue;
            }
            const f = @mulAdd(f64, 0.5, lg[j], 0.5 * prev_fish);
            const trig = prev_fish;
            prev_fish = f;
            if (i < l) {
                fish[i] = nan;
                trigger[i] = nan;
            } else {
                fish[i] = f;
                trigger[i] = trig;
            }
        }
    }
}
pub fn FisherStream(comptime T: type) type {
    return vs.Stream(T, FISHER);
}

// ── PSO (fast %K, smoothed twice by an EMA, squashed with tanh) ────────────

pub const PsoParams = struct { fastk: usize = 8, ema: usize = 5, unstable: Unstable = core.no_unstable };

pub const PSO = struct {
    const Self = @This();
    pub const In = vs.Hlc(f64);
    pub const Out = f64;
    pub const Params = PsoParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.Hlc(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    k: usize,
    e1: EmaCore,
    e2: EmaCore,
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.fastk, 1);
        try core.checkPeriod(p.ema, 1);
        try p.unstable.check();
    }
    pub fn lookback(p: Params) usize {
        return p.fastk - 1 + 2 * smooth.emaLb(p.ema, p.unstable);
    }
    pub fn ringLen(p: Params) usize {
        return p.fastk;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .k = p.fastk, .e1 = try ema(p.ema, p.unstable), .e2 = try ema(p.ema, p.unstable) };
    }
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        if (n + 1 < self.k) return null;
        var highest = b.high;
        var lowest = b.low;
        var i = n + 1 - self.k;
        while (i < n) : (i += 1) {
            const t = src.at(i);
            if (t.high > highest) highest = t.high;
            if (t.low < lowest) lowest = t.low;
        }
        const range = highest - lowest;
        const fast_k = if (!zeroScaled(range, @abs(highest) + @abs(lowest))) (b.close - lowest) / range * 100.0 else 50.0;
        const nsk = 0.1 * (fast_k - 50.0);
        const a = self.e1.step(NoSrc{}, nsk) orelse return null;
        const c = self.e2.step(NoSrc{}, a) orelse return null;
        return xmath.tanh(0.5 * c);
    }
};
pub fn psoLookback(p: PsoParams) Error!usize {
    try PSO.validate(p);
    return PSO.lookback(p);
}
pub fn pso(comptime T: type, high: []const T, low: []const T, close: []const T, out: []T, p: PsoParams) Error!usize {
    if (T == f64) {
        core.checkFloat(T);
        try PSO.validate(p);
        const n = high.len;
        if (low.len != n or close.len != n or out.len != n) return error.BadParam;
        psoRun(high, low, close, out, p);
        return PSO.lookback(p);
    }
    return vs.batch(T, PSO, p, .{ .high = high, .low = low, .close = close }, .{out});
}

/// The f64 batch of `PSO.step`, bitwise: the fast %K and the two EMAs of a block of bars first, then the
/// block's `tanh` four lanes at a time (`vmath.tanh4`, bit for bit `xmath.tanh`).
fn psoRun(high: []const f64, low: []const f64, close: []const f64, out: []f64, p: PsoParams) void {
    const n = high.len;
    const per = p.fastk;
    var e1 = ema(p.ema, p.unstable) catch unreachable;
    var e2 = ema(p.ema, p.unstable) catch unreachable;
    const nan = std.math.nan(f64);
    const block = 64;
    var cs: [block]f64 = undefined;
    var has: [block]bool = undefined;
    var ts: [block]f64 = undefined;
    var start: usize = 0;
    while (start < n) : (start += block) {
        const len = @min(block, n - start);
        for (0..len) |j| {
            const i = start + j;
            has[j] = false;
            cs[j] = 0.5;
            if (i + 1 < per) continue;
            var highest = high[i];
            var lowest = low[i];
            var w = i + 1 - per;
            while (w < i) : (w += 1) {
                if (high[w] > highest) highest = high[w];
                if (low[w] < lowest) lowest = low[w];
            }
            const range = highest - lowest;
            const fast_k = if (!zeroScaled(range, @abs(highest) + @abs(lowest))) (close[i] - lowest) / range * 100.0 else 50.0;
            const nsk = 0.1 * (fast_k - 50.0);
            const a = e1.step(NoSrc{}, nsk) orelse continue;
            const c = e2.step(NoSrc{}, a) orelse continue;
            has[j] = true;
            cs[j] = 0.5 * c;
        }
        @memset(cs[len..], 0.5);
        var q: usize = 0;
        while (q < block) : (q += 4) {
            const v: vmath.V = cs[q..][0..4].*;
            ts[q..][0..4].* = vmath.tanh4(v);
        }
        for (0..len) |j| out[start + j] = if (has[j]) ts[j] else nan;
    }
}
pub fn PsoStream(comptime T: type) type {
    return vs.Stream(T, PSO);
}

// ── SMI (stochastic momentum index) ─────────────────────────────────────────

pub const SmiParams = struct {
    period: usize = 13,
    fast: usize = 2,
    slow: usize = 25,
    signal: usize = 9,
    unstable: Unstable = core.no_unstable,
};

pub const SMI = struct {
    const Self = @This();
    pub const In = vs.Hlc(f64);
    pub const Out = struct { smi: f64, signal: f64 };
    pub const Params = SmiParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.Hlc(T);
    }
    pub fn Outputs(comptime T: type) type {
        return struct { smi: T, signal: T };
    }
    p: usize,
    sn: EmaCore,
    sd: EmaCore,
    fnum: EmaCore,
    fden: EmaCore,
    sig: EmaCore,
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.period, 2);
        try core.checkPeriod(p.fast, 2);
        try core.checkPeriod(p.slow, 2);
        try core.checkPeriod(p.signal, 2);
        try p.unstable.check();
    }
    pub fn lookback(p: Params) usize {
        return p.period - 1 + smooth.emaLb(p.slow, p.unstable) + smooth.emaLb(p.fast, p.unstable) + smooth.emaLb(p.signal, p.unstable);
    }
    pub fn ringLen(p: Params) usize {
        return p.period;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{
            .p = p.period,
            .sn = try ema(p.slow, p.unstable),
            .sd = try ema(p.slow, p.unstable),
            .fnum = try ema(p.fast, p.unstable),
            .fden = try ema(p.fast, p.unstable),
            .sig = try ema(p.signal, p.unstable),
        };
    }
    pub fn step(self: *Self, src: anytype, b: In) ?Out {
        const n = self.n;
        self.n += 1;
        if (n + 1 < self.p) return null;
        var highest = b.high;
        var lowest = b.low;
        var i = n + 1 - self.p;
        while (i < n) : (i += 1) {
            const t = src.at(i);
            if (t.high > highest) highest = t.high;
            if (t.low < lowest) lowest = t.low;
        }
        const den = highest - lowest;
        const num = b.close - (highest + lowest) * 0.5;
        // both members of a pair start together; step both before bailing out
        const a_n = self.sn.step(NoSrc{}, num);
        const a_d = self.sd.step(NoSrc{}, den);
        if (a_n == null or a_d == null) return null;
        const f_n = self.fnum.step(NoSrc{}, a_n.?);
        const f_d = self.fden.step(NoSrc{}, a_d.?);
        if (f_n == null or f_d == null) return null;
        const f = f_n.?;
        const half = 0.5 * f_d.?;
        const sv = if (half > 0.0) 100.0 * f / half else 0.0;
        const s = self.sig.step(NoSrc{}, sv) orelse return null;
        return .{ .smi = sv, .signal = s };
    }
};
pub fn smiLookback(p: SmiParams) Error!usize {
    try SMI.validate(p);
    return SMI.lookback(p);
}
/// Outputs `smi` and `signal`.
pub fn smi(comptime T: type, high: []const T, low: []const T, close: []const T, out_smi: []T, out_signal: []T, p: SmiParams) Error!usize {
    return vs.batch(T, SMI, p, .{ .high = high, .low = low, .close = close }, .{ out_smi, out_signal });
}
pub fn SmiStream(comptime T: type) type {
    return vs.Stream(T, SMI);
}

// ── TSI ─────────────────────────────────────────────────────────────────────

pub const TsiParams = struct { first: usize = 25, second: usize = 13, unstable: Unstable = core.no_unstable };

pub const TSI = struct {
    const Self = @This();
    pub const In = vs.X(f64);
    pub const Out = f64;
    pub const Params = TsiParams;
    pub const windowed = false;
    pub fn Inputs(comptime T: type) type {
        return vs.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    n1: EmaCore,
    d1: EmaCore,
    n2: EmaCore,
    d2: EmaCore,
    prev: f64 = 0.0,
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.first, 2);
        try core.checkPeriod(p.second, 2);
        try p.unstable.check();
    }
    pub fn lookback(p: Params) usize {
        return 1 + smooth.emaLb(p.first, p.unstable) + smooth.emaLb(p.second, p.unstable);
    }
    pub fn ringLen(_: Params) usize {
        return 0;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{
            .n1 = try ema(p.first, p.unstable),
            .d1 = try ema(p.first, p.unstable),
            .n2 = try ema(p.second, p.unstable),
            .d2 = try ema(p.second, p.unstable),
        };
    }
    pub fn step(self: *Self, _: anytype, b: In) ?f64 {
        const k = self.n;
        self.n += 1;
        if (k == 0) {
            self.prev = b.x;
            return null;
        }
        const mom = b.x - self.prev;
        self.prev = b.x;
        const a_n = self.n1.step(NoSrc{}, mom);
        const a_d = self.d1.step(NoSrc{}, @abs(mom));
        if (a_n == null or a_d == null) return null;
        const c_n = self.n2.step(NoSrc{}, a_n.?);
        const c_d = self.d2.step(NoSrc{}, a_d.?);
        if (c_n == null or c_d == null) return null;
        return if (c_d.? > 0.0) 100.0 * c_n.? / c_d.? else 0.0;
    }
    pub fn steady(self: *const Self) bool {
        return self.n >= 1 and self.n1.steady() and self.d1.steady() and self.n2.steady() and self.d2.steady();
    }
    pub inline fn steadyStep(self: *Self, _: anytype, b: In) f64 {
        self.n += 1;
        const mom = b.x - self.prev;
        self.prev = b.x;
        const c_n = self.n2.stepSteady(self.n1.stepSteady(mom));
        const c_d = self.d2.stepSteady(self.d1.stepSteady(@abs(mom)));
        return if (c_d > 0.0) 100.0 * c_n / c_d else 0.0;
    }
};
pub fn tsiLookback(p: TsiParams) Error!usize {
    try TSI.validate(p);
    return TSI.lookback(p);
}
pub fn tsi(comptime T: type, in: []const T, out: []T, p: TsiParams) Error!usize {
    return vs.batch(T, TSI, p, .{ .x = in }, .{out});
}
pub fn TsiStream(comptime T: type) type {
    return vs.SingleStream(T, TSI);
}

// ── WAVETREND ───────────────────────────────────────────────────────────────

pub const WavetrendParams = struct {
    channel: usize = 10,
    average: usize = 21,
    signal: usize = 4,
    unstable: Unstable = core.no_unstable,
};

pub const WAVETREND = struct {
    const Self = @This();
    pub const In = vs.Hlc(f64);
    pub const Out = struct { wt1: f64, wt2: f64 };
    pub const Params = WavetrendParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.Hlc(T);
    }
    pub fn Outputs(comptime T: type) type {
        return struct { wt1: T, wt2: T };
    }
    ch: usize,
    avg: usize,
    un: Unstable,
    esa: EmaCore,
    d: EmaCore,
    wt1: EmaCore,
    sig: smooth.SmaCore,
    ring: mu.Ring,
    prev_ap: f64 = 0.0,
    prev_esa: f64 = 0.0,
    slot: usize = 0, // where the ring's next push lands (`ring.n % signal`, kept without the division)
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try core.checkPeriod(p.channel, 2);
        try core.checkPeriod(p.average, 1);
        try core.checkPeriod(p.signal, 1);
        try p.unstable.check();
    }
    pub fn lookback(p: Params) usize {
        return 2 * smooth.emaLb(p.channel, p.unstable) + smooth.emaLb(p.average, p.unstable) + p.signal - 1;
    }
    pub fn ringLen(_: Params) usize {
        return 0;
    }
    pub fn scratchLen(p: Params) usize {
        return p.signal;
    }
    pub fn init(p: Params, scratch: []f64) Error!Self {
        try validate(p);
        if (scratch.len < p.signal) return error.BadParam;
        return .{
            .ch = p.channel,
            .avg = p.average,
            .un = p.unstable,
            .esa = try ema(p.channel, p.unstable),
            .d = try ema(p.channel, p.unstable),
            .wt1 = try ema(p.average, p.unstable),
            .sig = try smooth.SmaCore.init(.{ .period = p.signal }),
            .ring = mu.Ring.init(scratch[0..p.signal]),
        };
    }
    fn run(self: *Self, ap: f64, n_ap: usize) ?Out {
        const e = self.esa.step(NoSrc{}, ap) orelse return null;
        var num = ap - e;
        if (n_ap >= self.ch and ap == self.prev_ap and self.esa.prev == self.prev_esa) num = 0.0;
        const dv = self.d.step(NoSrc{}, @abs(num)) orelse return null;
        const scaled = 0.015 * dv;
        const ci = if (scaled > 0.0) num / scaled else 0.0;
        const w1 = self.wt1.step(NoSrc{}, ci) orelse return null;
        self.ring.push(w1);
        self.slot = if (self.slot + 1 == self.ring.buf.len) 0 else self.slot + 1;
        const w2 = self.sig.step(self.ring.view(), w1) orelse return null;
        return .{ .wt1 = w1, .wt2 = w2 };
    }
    /// True once every further `step` is `steadyStep` (past the first output: the three averages are bare recurrences
    /// and the signal window is full).
    pub fn steady(self: *const Self) bool {
        return self.n > lookback(.{ .channel = self.ch, .average = self.avg, .signal = self.ring.buf.len, .unstable = self.un });
    }
    /// `step` once `steady()`, bitwise: the same operations, the signal average's ring read at the slot after the one
    /// just written (the bar that leaves the window) instead of through a modulo.
    pub inline fn steadyStep(self: *Self, _: anytype, b: In) Out {
        const n_ap = self.n;
        self.n += 1;
        const ap = (b.high + b.low + b.close) / 3.0;
        const e = self.esa.stepSteady(ap);
        var num = ap - e;
        if (n_ap >= self.ch and ap == self.prev_ap and self.esa.prev == self.prev_esa) num = 0.0;
        const dv = self.d.stepSteady(@abs(num));
        const scaled = 0.015 * dv;
        const ci = if (scaled > 0.0) num / scaled else 0.0;
        const w1 = self.wt1.stepSteady(ci);
        const buf = self.ring.buf;
        const s = self.slot;
        buf[s] = w1;
        self.ring.n += 1;
        const next = if (s + 1 == buf.len) 0 else s + 1;
        self.slot = next;
        self.sig.n += 1;
        self.sig.sum += w1;
        const t = self.sig.sum;
        self.sig.sum -= buf[next];
        self.prev_ap = ap;
        self.prev_esa = self.esa.prev;
        return .{ .wt1 = w1, .wt2 = t / pf(self.sig.p) };
    }
    /// The steady loop chunk by chunk (`wt_chunk` bars), bitwise `steadyStep`: the typical prices and (later) the
    /// `ci` and `wt2` divisions four lanes at a time; the two channel EMAs as one scalar pass, the `wt1` EMA and the
    /// signal sum as another, the second software-pipelined one chunk behind the first (fused per bar, the division
    /// between them and the four recurrences fill the reorder buffer with a few bars).
    pub const has_fill = true;
    pub fn steadyFill(self: *Self, ins: anytype, outs: anytype, from: usize) void {
        const O = @typeInfo(@TypeOf(outs[0])).pointer.child;
        const T = @typeInfo(@TypeOf(ins.high)).pointer.child;
        const n = ins.high.len;
        const sl = self.ring.buf.len;
        if (sl > wt_max_signal) {
            for (from..n) |i| {
                const r = self.steadyStep({}, .{ .high = ins.high[i], .low = ins.low[i], .close = ins.close[i] });
                outs[0][i] = core.to(O, r.wt1);
                outs[1][i] = core.to(O, r.wt2);
            }
            return;
        }
        const V = @Vector(4, f64);
        const VT = @Vector(4, T);
        const hl = sl - 1; // the wt1 values ahead of a chunk that its signal windows still hold
        var wh: [wt_max_signal + wt_chunk]f64 = undefined;
        for (0..hl) |j| wh[j] = self.ring.buf[(self.slot + 1 + j) % sl];
        var esa = self.esa.prev;
        const eb = self.esa.beta;
        const ek = self.esa.k;
        var dp = self.d.prev;
        const db = self.d.beta;
        const dk = self.d.k;
        var wp = self.wt1.prev;
        const wb = self.wt1.beta;
        const wk = self.wt1.k;
        const w_copy = self.wt1.p == 1;
        var pap = self.prev_ap;
        var pes = self.prev_esa;
        var sum = self.sig.sum;
        const sp: V = @splat(pf(self.sig.p));
        std.debug.assert(self.esa.p > 1 and self.d.p > 1); // channel >= 2
        var ap: [wt_chunk]f64 = undefined;
        var num: [wt_chunk]f64 = undefined;
        var dv: [wt_chunk]f64 = undefined;
        var ci: [wt_chunk]f64 = undefined; // of the chunk one behind
        var tt: [wt_chunk]f64 = undefined;
        const Chunk = struct { start: usize, m: usize };
        var ready: ?Chunk = null; // `ci` holds this chunk
        var next = from;
        while (true) {
            const c1: ?Chunk = if (next < n) .{ .start = next, .m = @min(wt_chunk, n - next) } else null;
            const c2 = ready;
            if (c1 == null and c2 == null) break;
            const m1 = if (c1) |c| c.m else 0;
            const m2 = if (c2) |c| c.m else 0;
            const a1 = if (c1) |c| c.start else 0;
            const a2 = if (c2) |c| c.start else 0;
            // Typical prices of chunk c1.
            var q: usize = 0;
            while (q + 4 <= m1) : (q += 4) {
                const h: V = @floatCast(@as(VT, ins.high[a1 + q ..][0..4].*));
                const l: V = @floatCast(@as(VT, ins.low[a1 + q ..][0..4].*));
                const cl: V = @floatCast(@as(VT, ins.close[a1 + q ..][0..4].*));
                ap[q..][0..4].* = (h + l + cl) / @as(V, @splat(3.0));
            }
            while (q < m1) : (q += 1) ap[q] = (@as(f64, ins.high[a1 + q]) + @as(f64, ins.low[a1 + q]) + @as(f64, ins.close[a1 + q])) / 3.0;
            // The channel EMAs of chunk c1 with wt1 and the signal sum of chunk c2.
            const common = @min(m1, m2);
            for (0..common) |k| {
                const x = ap[k];
                esa = @mulAdd(f64, eb, esa, ek * x);
                var nu = x - esa;
                if (x == pap and esa == pes) nu = 0.0;
                dp = @mulAdd(f64, db, dp, dk * @abs(nu));
                pap = x;
                pes = esa;
                num[k] = nu;
                dv[k] = dp;
                const w1 = if (w_copy) ci[k] else @mulAdd(f64, wb, wp, wk * ci[k]);
                wp = w1;
                wh[hl + k] = w1;
                sum += w1;
                tt[k] = sum;
                sum -= wh[k];
            }
            for (common..m1) |k| {
                const x = ap[k];
                esa = @mulAdd(f64, eb, esa, ek * x);
                var nu = x - esa;
                if (x == pap and esa == pes) nu = 0.0;
                dp = @mulAdd(f64, db, dp, dk * @abs(nu));
                pap = x;
                pes = esa;
                num[k] = nu;
                dv[k] = dp;
            }
            for (common..m2) |k| {
                const w1 = if (w_copy) ci[k] else @mulAdd(f64, wb, wp, wk * ci[k]);
                wp = w1;
                wh[hl + k] = w1;
                sum += w1;
                tt[k] = sum;
                sum -= wh[k];
            }
            // Outputs of chunk c2: wt1 and the signal average.
            if (c2 != null) {
                q = 0;
                while (q + 4 <= m2) : (q += 4) {
                    const w2 = @as(V, tt[q..][0..4].*) / sp;
                    inline for (0..4) |e| {
                        outs[0][a2 + q + e] = core.to(O, wh[hl + q + e]);
                        outs[1][a2 + q + e] = core.to(O, w2[e]);
                    }
                }
                while (q < m2) : (q += 1) {
                    outs[0][a2 + q] = core.to(O, wh[hl + q]);
                    outs[1][a2 + q] = core.to(O, tt[q] / pf(self.sig.p));
                }
                std.mem.copyForwards(f64, wh[0..hl], wh[m2..][0..hl]);
            }
            // ci of chunk c1 (`scaled > 0 ? num / scaled : 0`), for the next round.
            if (c1 != null) {
                q = 0;
                const zero: V = @splat(0.0);
                while (q + 4 <= m1) : (q += 4) {
                    const scaled = @as(V, @splat(0.015)) * @as(V, dv[q..][0..4].*);
                    ci[q..][0..4].* = @select(f64, scaled > zero, @as(V, num[q..][0..4].*) / scaled, zero);
                }
                while (q < m1) : (q += 1) {
                    const scaled = 0.015 * dv[q];
                    ci[q] = if (scaled > 0.0) num[q] / scaled else 0.0;
                }
            }
            ready = c1;
            next += m1;
        }
        // The core is left where `from` found it apart from the bar count: the batch (`vs.run`) never steps it again.
        self.n += n - from;
    }
    pub fn step(self: *Self, _: anytype, b: In) ?Out {
        const n_ap = self.n;
        self.n += 1;
        const ap = (b.high + b.low + b.close) / 3.0;
        const r = self.run(ap, n_ap);
        self.prev_ap = ap;
        self.prev_esa = self.esa.prev;
        return r;
    }
    pub fn peekStep(self: *const Self, src: anytype, b: In) ?Out {
        return mu.peekRings(Self, self, src, b);
    }
};
/// `WAVETREND.steadyFill`'s chunk (bars), and the longest signal window it runs chunked.
const wt_chunk = 256;
const wt_max_signal = 256;

pub fn wavetrendLookback(p: WavetrendParams) Error!usize {
    try WAVETREND.validate(p);
    return WAVETREND.lookback(p);
}
/// Outputs `wt1` and `wt2` (its SMA).
pub fn wavetrend(comptime T: type, gpa: std.mem.Allocator, high: []const T, low: []const T, close: []const T, wt1: []T, wt2: []T, p: WavetrendParams) core.AllocError!usize {
    return vs.batchScratch(T, WAVETREND, gpa, p, .{ .high = high, .low = low, .close = close }, .{ wt1, wt2 });
}
pub fn WavetrendStream(comptime T: type) type {
    return vs.Stream(T, WAVETREND);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "comp group: batch == streaming, lookback == NaN lead" {
    try mu.checkCore(TRIX, .{}, 300, 1);
    try mu.checkCore(TRIX, .{ .period = 3, .unstable = .{ .bars = 2 } }, 100, 2);
    try mu.checkCore(APO, .{}, 100, 3);
    try mu.checkCore(APO, .{ .fast = 5, .slow = 3, .kind = .sma }, 100, 4);
    try mu.checkCore(APO, .{ .fast = 4, .slow = 9, .kind = .wma }, 100, 5);
    try mu.checkCore(PPO, .{}, 100, 6);
    try mu.checkCore(PPO, .{ .fast = 3, .slow = 6, .kind = .sma }, 100, 7);
    try mu.checkCore(COPPOCK, .{}, 100, 8);
    try mu.checkCore(COPPOCK, .{ .wma = 1, .roc1 = 2, .roc2 = 3 }, 60, 9);
    try mu.checkCore(ERI, .{}, 100, 10);
    try mu.checkCore(ERI, .{ .period = 1 }, 50, 11);
    try mu.checkCore(DOSC, .{}, 200, 12);
    try mu.checkCore(DOSC, .{ .period = 3, .first = 2, .second = 2, .signal = 2, .unstable = .{ .bars = 3 } }, 100, 13);
    try mu.checkCore(FISHER, .{}, 100, 14);
    try mu.checkCore(FISHER, .{ .period = 2, .unstable = .{ .bars = 5 } }, 100, 15);
    try mu.checkCore(PSO, .{}, 100, 16);
    try mu.checkCore(PSO, .{ .fastk = 1, .ema = 1 }, 50, 17);
    try mu.checkCore(SMI, .{}, 200, 18);
    try mu.checkCore(TSI, .{}, 200, 19);
    try mu.checkCore(TSI, .{ .first = 2, .second = 2, .unstable = .auto4 }, 200, 20);
    try mu.checkCore(WAVETREND, .{}, 200, 21);
    try mu.checkCore(WAVETREND, .{ .channel = 2, .average = 1, .signal = 1, .unstable = .{ .bars = 2 } }, 100, 22);
    // long enough for the chunked, pipelined steady fill (several chunks), and past its signal cap
    try mu.checkCore(WAVETREND, .{}, 3000, 23);
    try mu.checkCore(WAVETREND, .{ .channel = 2, .average = 1, .signal = 1 }, 2000, 24);
    try mu.checkCore(WAVETREND, .{ .average = 5, .signal = 7 }, 1500, 25);
    try mu.checkCore(WAVETREND, .{ .signal = 300 }, 2000, 26);
}

test "comp group: f32 path" {
    try mu.checkF32(TRIX, .{}, 200, 31);
    try mu.checkF32(PPO, .{}, 100, 32);
    try mu.checkF32(ERI, .{}, 100, 33);
    try mu.checkF32(SMI, .{}, 100, 34);
    try mu.checkF32(WAVETREND, .{}, 100, 35);
}

test "comp group: BadParam" {
    var o: [4]f64 = undefined;
    const x = [_]f64{ 1, 2, 3, 4 };
    try testing.expectError(error.BadParam, trix(f64, &x, &o, .{ .period = 0 }));
    try testing.expectError(error.BadParam, apo(f64, &x, &o, .{ .fast = 1 }));
    try testing.expectError(error.BadParam, ppo(f64, &x, &o, .{ .slow = 100001 }));
    try testing.expectError(error.BadParam, coppock(f64, &x, &o, .{ .roc1 = 0 }));
    try testing.expectError(error.BadParam, eri(f64, &x, &x, &x, &o, &o, .{ .period = 0 }));
    try testing.expectError(error.BadParam, fisher(f64, &x, &x, &o, &o, .{ .period = 1 }));
    try testing.expectError(error.BadParam, tsi(f64, &x, &o, .{ .first = 1 }));
    try testing.expectError(error.BadParam, smi(f64, &x, &x, &x, &o, o[0..3], .{}));
    // MAMA works in every MaType slot (cycle wave): TA_MA's lookback of 32
    try testing.expectEqual(@as(usize, 32), try apo(f64, &x, &o, .{ .kind = .mama }));
}

test "apo / ppo hand vector" {
    // SMA(2) - SMA(3) of 1 2 4 8: bar 2: (3+... ) 6/... fast (2+4)/2 = 3, slow (1+2+4)/3 = 7/3
    const x = [_]f64{ 1, 2, 4, 8 };
    var o: [4]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try apo(f64, &x, &o, .{ .fast = 2, .slow = 3, .kind = .sma }));
    try testing.expectApproxEqAbs(@as(f64, 3.0 - 7.0 / 3.0), o[2], 1e-15);
    _ = try ppo(f64, &x, &o, .{ .fast = 2, .slow = 3, .kind = .sma });
    try testing.expectApproxEqAbs(@as(f64, (3.0 - 7.0 / 3.0) / (7.0 / 3.0) * 100.0), o[2], 1e-12);
    // an all-zero window answers 0 for the windowed PPO
    const z = [_]f64{ 0, 0, 0, 0 };
    _ = try ppo(f64, &z, &o, .{ .fast = 2, .slow = 3, .kind = .sma });
    try testing.expectEqual(@as(f64, 0), o[3]);
}

test "trix on a ramp" {
    // EMA(2) triple of a ramp: all three EMAs lag by a constant, TRIX tends to the ramp's relative slope
    var x: [40]f64 = undefined;
    for (&x, 0..) |*v, i| v.* = 100.0 + @as(f64, @floatFromInt(i));
    var o: [40]f64 = undefined;
    const lb = try trix(f64, &x, &o, .{ .period = 2 });
    try testing.expectEqual(@as(usize, 4), lb);
    try testing.expect(o[39] > 0.5 and o[39] < 1.0);
}

test "apo / ppo: every MaType, batch == streaming, lookback == NaN lead" {
    inline for (comptime std.enums.values(MaType), 0..) |k, i| {
        try mu.checkCore(APO, .{ .fast = 3, .slow = 7, .kind = k }, 120, 100 + i);
        try mu.checkCore(PPO, .{ .fast = 3, .slow = 7, .kind = k }, 120, 200 + i);
    }
}

test "fisher: the blocked f64 batch equals the core's steps bit for bit (flat stretches, small and large periods, unstable bars)" {
    const th = @import("testhelp.zig");
    var prng = std.Random.DefaultPrng.init(0xf15e);
    const r = prng.random();
    const n = 700;
    var h: [n]f64 = undefined;
    var l: [n]f64 = undefined;
    var c: f64 = 100.0;
    for (0..n) |i| {
        if (i >= 300 and i < 380) {
            // a flat stretch: the zero-range branch
        } else {
            c *= 1.0 + (r.float(f64) - 0.5) * 0.04;
        }
        h[i] = c * 1.001;
        l[i] = c * 0.999;
        if (i >= 300 and i < 380) {
            h[i] = c;
            l[i] = c;
        }
    }
    const params = [_]FisherParams{ .{}, .{ .period = 2 }, .{ .period = 33, .unstable = .{ .bars = 7 } }, .{ .period = 10, .unstable = .auto4 } };
    for (params) |p| {
        var got = [2][n]f64{ undefined, undefined };
        var want = [2][n]f64{ undefined, undefined };
        const lb = try fisher(f64, &h, &l, &got[0], &got[1], p);
        const lb2 = try vs.batch(f64, FISHER, p, .{ .high = @as([]const f64, &h), .low = @as([]const f64, &l) }, .{ @as([]f64, &want[0]), @as([]f64, &want[1]) });
        try std.testing.expectEqual(lb2, lb);
        for (0..n) |i| {
            try std.testing.expect(th.sameBits(got[0][i], want[0][i]));
            try std.testing.expect(th.sameBits(got[1][i], want[1][i]));
        }
    }
}

test "pso: the blocked f64 batch equals the core's steps bit for bit (flat stretches, periods, unstable bars)" {
    const th = @import("testhelp.zig");
    var prng = std.Random.DefaultPrng.init(0x9507);
    const r = prng.random();
    const n = 700;
    var h: [n]f64 = undefined;
    var l: [n]f64 = undefined;
    var c: [n]f64 = undefined;
    var m: f64 = 100.0;
    for (0..n) |i| {
        if (i < 300 or i >= 380) m *= 1.0 + (r.float(f64) - 0.5) * 0.04;
        h[i] = m * 1.001;
        l[i] = m * 0.999;
        c[i] = l[i] + (h[i] - l[i]) * r.float(f64);
        if (i >= 300 and i < 380) {
            h[i] = m;
            l[i] = m;
            c[i] = m;
        }
    }
    const params = [_]PsoParams{ .{}, .{ .fastk = 1, .ema = 1 }, .{ .fastk = 20, .ema = 3, .unstable = .{ .bars = 7 } }, .{ .unstable = .auto4 } };
    for (params) |p| {
        var got: [n]f64 = undefined;
        var want: [n]f64 = undefined;
        const lb = try pso(f64, &h, &l, &c, &got, p);
        const lb2 = try vs.batch(f64, PSO, p, .{ .high = @as([]const f64, &h), .low = @as([]const f64, &l), .close = @as([]const f64, &c) }, .{@as([]f64, &want)});
        try std.testing.expectEqual(lb2, lb);
        for (0..n) |i| try std.testing.expect(th.sameBits(got[i], want[i]));
    }
}

test "ppo / apo: the fused EMA loop is bitwise the stream (zero stretches, near-zero slow line)" {
    var x: [400]f64 = undefined;
    var prng = std.Random.DefaultPrng.init(21);
    const rnd = prng.random();
    for (&x, 0..) |*e, i| e.* = if (i < 150 or i >= 300) rnd.float(f64) * 100.0 else 0.0;
    var out: [400]f64 = undefined;
    var buf: [400]f64 = undefined;
    for ([_]ApoParams{ .{}, .{ .fast = 3, .slow = 5 }, .{ .fast = 26, .slow = 12 }, .{ .unstable = .{ .bars = 5 } } }) |p| {
        for ([_]usize{ 20, 27, 28, 400 }) |len| {
            _ = try ppo(f64, x[0..len], out[0..len], p);
            var sp = try PpoStream(f64).init(p, buf[0..try PpoStream(f64).bufLen(p)]);
            for (0..len) |i| {
                if (sp.update(x[i])) |g| try testing.expect(@import("testhelp.zig").sameBits(g, out[i])) else try testing.expect(std.math.isNan(out[i]));
            }
            _ = try apo(f64, x[0..len], out[0..len], p);
            var sa = try ApoStream(f64).init(p, buf[0..try ApoStream(f64).bufLen(p)]);
            for (0..len) |i| {
                if (sa.update(x[i])) |g| try testing.expect(@import("testhelp.zig").sameBits(g, out[i])) else try testing.expect(std.math.isNan(out[i]));
            }
        }
    }
}
