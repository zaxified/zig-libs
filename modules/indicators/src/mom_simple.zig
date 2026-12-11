// SPDX-License-Identifier: MIT
//! Window oscillators and price-difference indicators of the momentum group,
//! ported from TA-Lib 0.8.3 (`ta_MOM.c`, `ta_ROC*.c`, `ta_BOP.c`, `ta_IBS.c`,
//! `ta_QSTICK.c`, `ta_WAD.c`, `ta_ASI.c`, `ta_SI.c`, `ta_IMI.c`, `ta_AO.c`,
//! `ta_AC.c`, `ta_DPO.c`, `ta_ER.c`, `ta_FOSC.c`, `ta_CTI.c`, `ta_VHF.c`,
//! `ta_WILLR.c`, `ta_FRACTAL.c`, `ta_CCI.c`, `ta_CHOP.c`, `ta_CHOPTR.c`,
//! `ta_VORTEX.c`, `ta_MFI.c`, `ta_ULTOSC.c`, `ta_CMO.c`, `ta_CMOU.c`; BSD-3,
//! see NOTICE).
//!
//! Every function is a core (`vs_kit.zig` contract) whose `step` mirrors the C
//! loop bar by bar, so batch and streaming run the same arithmetic. Running
//! sums that the C starts at the first window bar (not at bar 0) start there
//! here too (`skip` of the AO / DPO / VORTEX / ULTOSC family): the doubles
//! differ in the last bits otherwise.

const std = @import("std");
const core = @import("core.zig");
const smooth = @import("smooth.zig");
const vs = @import("vs_kit.zig");
const mu = @import("mom_util.zig");
const window = @import("window.zig");
const vmath = @import("vmath.zig");
const Error = core.Error;
const Unstable = core.Unstable;
const pf = core.pf;

const eps = core.ta_epsilon;
const zeroScaled = core.zeroScaled;

pub fn PeriodParams(comptime default: usize) type {
    return struct { period: usize = default };
}

/// Declarations every core of this file shares; `InF` is the input struct.
fn Common(comptime InF: fn (comptime type) type) type {
    return struct {
        pub const In = InF(f64);
        pub const windowed = true;
        pub fn Inputs(comptime T: type) type {
            return InF(T);
        }
    };
}

fn checkP(p: usize, min: usize) Error!void {
    try core.checkPeriod(p, min);
}

// ── MOM / ROC family ────────────────────────────────────────────────────────

pub const RocKind = enum { mom, roc, rocp, rocr, rocr100 };
pub const MomParams = PeriodParams(10);

pub fn RocCore(comptime kind: RocKind) type {
    return struct {
        const Self = @This();
        const C = Common(vs.X);
        pub const In = C.In;
        pub const Inputs = C.Inputs;
        pub const windowed = true;
        pub const Out = f64;
        pub const Params = MomParams;
        pub fn Outputs(comptime T: type) type {
            return T;
        }
        p: usize,
        n: usize = 0,
        pub fn validate(p: Params) Error!void {
            try checkP(p.period, 1);
        }
        pub fn lookback(p: Params) usize {
            return p.period;
        }
        pub fn ringLen(p: Params) usize {
            return p.period + 1;
        }
        pub fn init(p: Params) Error!Self {
            try validate(p);
            return .{ .p = p.period };
        }
        pub fn step(self: *Self, src: anytype, b: In) ?f64 {
            const n = self.n;
            self.n += 1;
            if (n < self.p) return null;
            const x = b.x;
            const prior = src.at(n - self.p).x;
            return formula(x, prior);
        }
        inline fn formula(x: f64, prior: f64) f64 {
            switch (kind) {
                .mom => return x - prior,
                .roc => return if (prior != 0.0) (x / prior - 1.0) * 100.0 else 0.0,
                .rocp => return if (prior != 0.0) (x - prior) / prior else 0.0,
                .rocr => return if (prior != 0.0) x / prior else 0.0,
                .rocr100 => return if (prior != 0.0) x / prior * 100.0 else 0.0,
            }
        }
        /// The steady path of `vs.run` (every bar from `period` on has an output).
        pub fn steady(self: *const Self) bool {
            return self.n >= self.p;
        }
        pub inline fn steadyStep(self: *Self, src: anytype, b: In) f64 {
            const n = self.n;
            self.n += 1;
            return formula(b.x, src.at(n - self.p).x);
        }
    };
}

/// The f64 batch of the MOM / ROC family: `RocCore.step`'s formula four bars at a time (each output reads only
/// the input, so the lanes are independent), the same operations lane by lane; a lane whose prior is 0 takes the
/// same 0.0 through a select.
fn rocBatch(comptime kind: RocKind, in: []const f64, out: []f64, p: MomParams) Error!usize {
    try RocCore(kind).validate(p);
    try core.checkLen(in.len, &.{out.len});
    const per = p.period;
    const n = in.len;
    const lead = @min(per, n);
    for (out[0..lead]) |*o| o.* = std.math.nan(f64);
    const V = @Vector(4, f64);
    const zero: V = @splat(0.0);
    var i = lead;
    while (i + 4 <= n) : (i += 4) {
        const x: V = in[i..][0..4].*;
        const prior: V = in[i - per ..][0..4].*;
        const nz = prior != zero;
        out[i..][0..4].* = switch (kind) {
            .mom => x - prior,
            .roc => @select(f64, nz, (x / prior - @as(V, @splat(1.0))) * @as(V, @splat(100.0)), zero),
            .rocp => @select(f64, nz, (x - prior) / prior, zero),
            .rocr => @select(f64, nz, x / prior, zero),
            .rocr100 => @select(f64, nz, x / prior * @as(V, @splat(100.0)), zero),
        };
    }
    while (i < n) : (i += 1) out[i] = RocCore(kind).formula(in[i], in[i - per]);
    return per;
}

pub const MOM = RocCore(.mom);
pub const ROC = RocCore(.roc);
pub const ROCP = RocCore(.rocp);
pub const ROCR = RocCore(.rocr);
pub const ROCR100 = RocCore(.rocr100);

pub fn momLookback(p: MomParams) Error!usize {
    try MOM.validate(p);
    return MOM.lookback(p);
}
pub fn mom(comptime T: type, in: []const T, out: []T, p: MomParams) Error!usize {
    if (T == f64) return rocBatch(.mom, in, out, p);
    return vs.batch(T, MOM, p, .{ .x = in }, .{out});
}
pub fn MomStream(comptime T: type) type {
    return vs.SingleStream(T, MOM);
}
pub fn rocLookback(p: MomParams) Error!usize {
    try ROC.validate(p);
    return ROC.lookback(p);
}
pub fn roc(comptime T: type, in: []const T, out: []T, p: MomParams) Error!usize {
    if (T == f64) return rocBatch(.roc, in, out, p);
    return vs.batch(T, ROC, p, .{ .x = in }, .{out});
}
pub fn RocStream(comptime T: type) type {
    return vs.SingleStream(T, ROC);
}
pub fn rocpLookback(p: MomParams) Error!usize {
    try ROCP.validate(p);
    return ROCP.lookback(p);
}
pub fn rocp(comptime T: type, in: []const T, out: []T, p: MomParams) Error!usize {
    if (T == f64) return rocBatch(.rocp, in, out, p);
    return vs.batch(T, ROCP, p, .{ .x = in }, .{out});
}
pub fn RocpStream(comptime T: type) type {
    return vs.SingleStream(T, ROCP);
}
pub fn rocrLookback(p: MomParams) Error!usize {
    try ROCR.validate(p);
    return ROCR.lookback(p);
}
pub fn rocr(comptime T: type, in: []const T, out: []T, p: MomParams) Error!usize {
    if (T == f64) return rocBatch(.rocr, in, out, p);
    return vs.batch(T, ROCR, p, .{ .x = in }, .{out});
}
pub fn RocrStream(comptime T: type) type {
    return vs.SingleStream(T, ROCR);
}
pub fn rocr100Lookback(p: MomParams) Error!usize {
    try ROCR100.validate(p);
    return ROCR100.lookback(p);
}
pub fn rocr100(comptime T: type, in: []const T, out: []T, p: MomParams) Error!usize {
    if (T == f64) return rocBatch(.rocr100, in, out, p);
    return vs.batch(T, ROCR100, p, .{ .x = in }, .{out});
}
pub fn Rocr100Stream(comptime T: type) type {
    return vs.SingleStream(T, ROCR100);
}

// ── parameterless per-bar functions: BOP, IBS, WAD ──────────────────────────

pub const BOP = vs.PureCore(vs.Ohlc, bopOf);
fn bopOf(b: vs.Ohlc(f64)) f64 {
    const r = b.high - b.low;
    return if (r <= 0.0) 0.0 else (b.close - b.open) / r;
}
pub fn bopLookback() usize {
    return 0;
}
pub fn bop(comptime T: type, open: []const T, high: []const T, low: []const T, close: []const T, out: []T) Error!usize {
    return vs.batch(T, BOP, .{}, .{ .open = open, .high = high, .low = low, .close = close }, .{out});
}
pub fn BopStream(comptime T: type) type {
    return vs.Stream(T, BOP);
}

pub const IBS = vs.PureCore(vs.Hlc, ibsOf);
fn ibsOf(b: vs.Hlc(f64)) f64 {
    const r = b.high - b.low;
    const v = (b.close - b.low) / r;
    return if (r <= 0.0) 0.5 else v;
}
pub fn ibsLookback() usize {
    return 0;
}
pub fn ibs(comptime T: type, high: []const T, low: []const T, close: []const T, out: []T) Error!usize {
    return vs.batch(T, IBS, .{}, .{ .high = high, .low = low, .close = close }, .{out});
}
pub fn IbsStream(comptime T: type) type {
    return vs.Stream(T, IBS);
}

/// Williams accumulation/distribution: a running sum of close minus the true
/// low (up bars) or true high (down bars).
pub const WAD = struct {
    const Self = @This();
    pub const In = vs.Hlc(f64);
    pub const Out = f64;
    pub const Params = struct {};
    pub const windowed = false;
    pub fn Inputs(comptime T: type) type {
        return vs.Hlc(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    n: usize = 0,
    sum: f64 = 0.0,
    prev: f64 = 0.0,
    pub fn validate(_: Params) Error!void {}
    pub fn lookback(_: Params) usize {
        return 0;
    }
    pub fn ringLen(_: Params) usize {
        return 0;
    }
    pub fn init(_: Params) Error!Self {
        return .{};
    }
    pub fn step(self: *Self, _: anytype, b: In) ?f64 {
        if (self.n == 0) self.prev = b.close;
        self.n += 1;
        const close = b.close;
        if (close > self.prev) {
            var te = b.low;
            if (self.prev < te) te = self.prev;
            self.sum += close - te;
        } else if (close < self.prev) {
            var te = b.high;
            if (self.prev > te) te = self.prev;
            self.sum += close - te;
        }
        self.prev = close;
        return self.sum;
    }
};
pub fn wadLookback() usize {
    return 0;
}
pub fn wad(comptime T: type, high: []const T, low: []const T, close: []const T, out: []T) Error!usize {
    return vs.batch(T, WAD, .{}, .{ .high = high, .low = low, .close = close }, .{out});
}
pub fn WadStream(comptime T: type) type {
    return vs.Stream(T, WAD);
}

// ── ASI / SI ────────────────────────────────────────────────────────────────

pub const SwingParams = struct { limit_move: f64 = 3.0 };

fn maxGt(a: f64, b: f64) f64 {
    return if (a > b) a else b;
}

/// Wilder's swing index of the bar given the previous close and body.
fn swingOf(b: vs.Ohlc(f64), prev_close: f64, prev_body: f64, limit: f64) struct { swing: f64, body: f64 } {
    const body = b.close - b.open;
    var nn = b.close - prev_close;
    nn += 0.5 * body;
    nn += 0.25 * prev_body;
    const up = @abs(b.high - prev_close);
    const dn = @abs(b.low - prev_close);
    const rg = @abs(b.high - b.low);
    const k = maxGt(up, dn);
    var r = maxGt(up - 0.5 * dn, dn - 0.5 * up);
    r = maxGt(r, rg);
    r += 0.25 * @abs(prev_body);
    const swing = if (r == 0.0) 0.0 else 50.0 * (nn / r) * (k / limit);
    return .{ .swing = swing, .body = body };
}

pub fn SwingCore(comptime accumulate: bool) type {
    return struct {
        const Self = @This();
        pub const In = vs.Ohlc(f64);
        pub const Out = f64;
        pub const Params = SwingParams;
        pub const windowed = false;
        pub fn Inputs(comptime T: type) type {
            return vs.Ohlc(T);
        }
        pub fn Outputs(comptime T: type) type {
            return T;
        }
        limit: f64,
        n: usize = 0,
        pc: f64 = 0.0,
        pb: f64 = 0.0,
        sum: f64 = 0.0,
        pub fn validate(p: Params) Error!void {
            // TA-Lib: !(x >= 1e-8 && x <= TA_REAL_MAX) is out of range (NaN included)
            if (!(p.limit_move >= 1e-8 and p.limit_move <= 3.0e37)) return error.BadParam;
        }
        pub fn lookback(_: Params) usize {
            return if (accumulate) 0 else 1;
        }
        pub fn ringLen(_: Params) usize {
            return 0;
        }
        pub fn init(p: Params) Error!Self {
            try validate(p);
            return .{ .limit = p.limit_move };
        }
        pub fn step(self: *Self, _: anytype, b: In) ?f64 {
            const k = self.n;
            self.n += 1;
            if (k == 0) {
                self.pc = b.close;
                self.pb = b.close - b.open;
                return if (accumulate) 0.0 else null;
            }
            const r = swingOf(b, self.pc, self.pb, self.limit);
            self.pc = b.close;
            self.pb = r.body;
            if (!accumulate) return r.swing;
            self.sum += r.swing;
            return self.sum;
        }
    };
}
pub const ASI = SwingCore(true);
pub const SI = SwingCore(false);

pub fn asiLookback(p: SwingParams) Error!usize {
    try ASI.validate(p);
    return ASI.lookback(p);
}
pub fn asi(comptime T: type, open: []const T, high: []const T, low: []const T, close: []const T, out: []T, p: SwingParams) Error!usize {
    return vs.batch(T, ASI, p, .{ .open = open, .high = high, .low = low, .close = close }, .{out});
}
pub fn AsiStream(comptime T: type) type {
    return vs.Stream(T, ASI);
}
pub fn siLookback(p: SwingParams) Error!usize {
    try SI.validate(p);
    return SI.lookback(p);
}
pub fn si(comptime T: type, open: []const T, high: []const T, low: []const T, close: []const T, out: []T, p: SwingParams) Error!usize {
    return vs.batch(T, SI, p, .{ .open = open, .high = high, .low = low, .close = close }, .{out});
}
pub fn SiStream(comptime T: type) type {
    return vs.Stream(T, SI);
}

// ── QSTICK / IMI ────────────────────────────────────────────────────────────

pub const QstickParams = PeriodParams(10);
pub const QSTICK = struct {
    const Self = @This();
    pub const In = mu.Oc(f64);
    pub const Out = f64;
    pub const Params = QstickParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return mu.Oc(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    p: usize,
    n: usize = 0,
    total: f64 = 0.0,
    pub fn validate(p: Params) Error!void {
        try checkP(p.period, 1);
    }
    pub fn lookback(p: Params) usize {
        return p.period - 1;
    }
    pub fn ringLen(p: Params) usize {
        return p.period;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .p = p.period };
    }
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        self.total += b.close - b.open;
        if (n + 1 < self.p) return null;
        const t = self.total;
        const old = src.at(n + 1 - self.p);
        self.total -= old.close - old.open;
        return t / pf(self.p);
    }
};
pub fn qstickLookback(p: QstickParams) Error!usize {
    try QSTICK.validate(p);
    return QSTICK.lookback(p);
}
pub fn qstick(comptime T: type, open: []const T, close: []const T, out: []T, p: QstickParams) Error!usize {
    return vs.batch(T, QSTICK, p, .{ .open = open, .close = close }, .{out});
}
pub fn QstickStream(comptime T: type) type {
    return vs.Stream(T, QSTICK);
}

pub const ImiParams = PeriodParams(14);
pub const IMI = struct {
    const Self = @This();
    pub const In = mu.Oc(f64);
    pub const Out = f64;
    pub const Params = ImiParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return mu.Oc(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    p: usize,
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try checkP(p.period, 2);
    }
    pub fn lookback(p: Params) usize {
        return p.period - 1;
    }
    pub fn ringLen(p: Params) usize {
        return p.period;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .p = p.period };
    }
    pub fn step(self: *Self, src: anytype, _: In) ?f64 {
        const n = self.n;
        self.n += 1;
        if (n + 1 < self.p) return null;
        var upsum: f64 = 0.0;
        var downsum: f64 = 0.0;
        var i = n + 1 - self.p;
        while (i <= n) : (i += 1) {
            const t = src.at(i);
            const diff = t.close - t.open;
            const up = (diff + @abs(diff)) * 0.5;
            upsum += up;
            downsum += up - diff;
        }
        return if (upsum + downsum == 0.0) 50.0 else 100.0 * (upsum / (upsum + downsum));
    }
};
pub fn imiLookback(p: ImiParams) Error!usize {
    try IMI.validate(p);
    return IMI.lookback(p);
}
pub fn imi(comptime T: type, open: []const T, close: []const T, out: []T, p: ImiParams) Error!usize {
    return vs.batch(T, IMI, p, .{ .open = open, .close = close }, .{out});
}
pub fn ImiStream(comptime T: type) type {
    return vs.Stream(T, IMI);
}

// ── AO / AC ─────────────────────────────────────────────────────────────────

pub const AoParams = struct { fast: usize = 5, slow: usize = 34 };

fn median(b: vs.Hl(f64)) f64 {
    return (b.high + b.low) / 2.0;
}

/// The oscillator part shared by AO and AC: SMA(fast) - SMA(slow) of the median
/// price, each running sum starting at its own first window bar of the first
/// output.
const AoState = struct {
    f: usize,
    s: usize,
    l: usize, // lookback: max(f, s) - 1
    sum_f: f64 = 0.0,
    sum_s: f64 = 0.0,

    fn init(p: AoParams) AoState {
        return .{ .f = p.fast, .s = p.slow, .l = @max(p.fast, p.slow) - 1 };
    }
    /// `n` is the index of the bar being fed; null before the lookback.
    fn feed(self: *AoState, src: anytype, n: usize, b: vs.Hl(f64)) ?f64 {
        const m = median(b);
        if (n + self.f > self.l) self.sum_f += m; // n >= l - (f - 1)
        if (n + self.s > self.l) self.sum_s += m;
        if (n < self.l) return null;
        const t = self.sum_f / pf(self.f) - self.sum_s / pf(self.s);
        self.sum_f -= median(src.at(n + 1 - self.f));
        self.sum_s -= median(src.at(n + 1 - self.s));
        return t;
    }
};

fn checkAo(p: AoParams) Error!void {
    try checkP(p.fast, 2);
    try checkP(p.slow, 2);
}

pub const AO = struct {
    const Self = @This();
    pub const In = vs.Hl(f64);
    pub const Out = f64;
    pub const Params = AoParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.Hl(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    st: AoState,
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try checkAo(p);
    }
    pub fn lookback(p: Params) usize {
        return @max(p.fast, p.slow) - 1;
    }
    pub fn ringLen(p: Params) usize {
        return @max(p.fast, p.slow);
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .st = AoState.init(p) };
    }
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        return self.st.feed(src, n, b);
    }
};
pub fn aoLookback(p: AoParams) Error!usize {
    try AO.validate(p);
    return AO.lookback(p);
}
pub fn ao(comptime T: type, high: []const T, low: []const T, out: []T, p: AoParams) Error!usize {
    return vs.batch(T, AO, p, .{ .high = high, .low = low }, .{out});
}
pub fn AoStream(comptime T: type) type {
    return vs.Stream(T, AO);
}

pub const AcParams = struct { fast: usize = 5, slow: usize = 34, signal: usize = 5 };

/// Accelerator oscillator: AO minus its SMA(signal); the AO values live in a
/// ring of `signal` slots in the scratch.
pub const AC = struct {
    const Self = @This();
    pub const In = vs.Hl(f64);
    pub const Out = f64;
    pub const Params = AcParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.Hl(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    st: AoState,
    sig: smooth.SmaCore,
    ring: mu.Ring,
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try checkAo(.{ .fast = p.fast, .slow = p.slow });
        try checkP(p.signal, 2);
    }
    pub fn lookback(p: Params) usize {
        return @max(p.fast, p.slow) - 1 + p.signal - 1;
    }
    pub fn ringLen(p: Params) usize {
        return @max(p.fast, p.slow);
    }
    pub fn scratchLen(p: Params) usize {
        return p.signal;
    }
    pub fn init(p: Params, scratch: []f64) Error!Self {
        try validate(p);
        if (scratch.len < p.signal) return error.BadParam;
        return .{
            .st = AoState.init(.{ .fast = p.fast, .slow = p.slow }),
            .sig = try smooth.SmaCore.init(.{ .period = p.signal }),
            .ring = mu.Ring.init(scratch[0..p.signal]),
        };
    }
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        const osc = self.st.feed(src, n, b) orelse return null;
        self.ring.push(osc);
        const avg = self.sig.step(self.ring.view(), osc) orelse return null;
        return osc - avg;
    }
    pub fn peekStep(self: *const Self, src: anytype, b: In) ?f64 {
        return mu.peekRings(Self, self, src, b);
    }
};
pub fn acLookback(p: AcParams) Error!usize {
    try AC.validate(p);
    return AC.lookback(p);
}
pub fn ac(comptime T: type, gpa: std.mem.Allocator, high: []const T, low: []const T, out: []T, p: AcParams) core.AllocError!usize {
    return vs.batchScratch(T, AC, gpa, p, .{ .high = high, .low = low }, .{out});
}
pub fn AcStream(comptime T: type) type {
    return vs.Stream(T, AC);
}

// ── DPO ─────────────────────────────────────────────────────────────────────

pub const DpoParams = PeriodParams(20);
pub const DPO = struct {
    const Self = @This();
    pub const In = vs.X(f64);
    pub const Out = f64;
    pub const Params = DpoParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    p: usize,
    l: usize,
    n: usize = 0,
    total: f64 = 0.0,
    pub fn validate(p: Params) Error!void {
        try checkP(p.period, 2);
    }
    pub fn lookback(p: Params) usize {
        return @max(p.period - 1, p.period / 2 + 1);
    }
    pub fn ringLen(p: Params) usize {
        return @max(p.period, p.period / 2 + 2);
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .p = p.period, .l = lookback(p) };
    }
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        if (n + self.p > self.l) self.total += b.x; // from bar l - (p - 1)
        if (n < self.l) return null;
        const t = self.total;
        self.total -= src.at(n + 1 - self.p).x;
        const disp = src.at(n - (self.p / 2 + 1)).x;
        return disp - t / pf(self.p);
    }
};
pub fn dpoLookback(p: DpoParams) Error!usize {
    try DPO.validate(p);
    return DPO.lookback(p);
}
pub fn dpo(comptime T: type, in: []const T, out: []T, p: DpoParams) Error!usize {
    return vs.batch(T, DPO, p, .{ .x = in }, .{out});
}
pub fn DpoStream(comptime T: type) type {
    return vs.SingleStream(T, DPO);
}

// ── ER (Kaufman efficiency ratio) ───────────────────────────────────────────

pub const ErParams = PeriodParams(10);
pub const ER = struct {
    const Self = @This();
    pub const In = vs.X(f64);
    pub const Out = f64;
    pub const Params = ErParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    p: usize,
    n: usize = 0,
    sum: f64 = 0.0,
    null_run: usize = 0,
    pub fn validate(p: Params) Error!void {
        try checkP(p.period, 2);
    }
    pub fn lookback(p: Params) usize {
        return p.period;
    }
    pub fn ringLen(p: Params) usize {
        return p.period + 2;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .p = p.period };
    }
    fn ratio(self: *const Self, period_roc: f64) f64 {
        if (self.sum <= 0.0 or self.sum <= period_roc) return 1.0;
        var t = @abs(period_roc / self.sum);
        if (t > 1.0) t = 1.0;
        return t;
    }
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        if (n == 0) return null;
        const prev = src.at(n - 1).x;
        const d = @abs(prev - b.x);
        if (n > self.p) {
            // retire the oldest one-bar change, take the new one
            self.sum -= @abs(src.at(n - self.p - 1).x - src.at(n - self.p).x);
        }
        self.sum += d;
        self.null_run = if (d <= 0.0) self.null_run + 1 else 0;
        if (n < self.p) return null;
        const period_roc = b.x - src.at(n - self.p).x;
        if (n > self.p and self.null_run >= self.p) {
            self.null_run = self.p;
            self.sum = 0.0;
            return 1.0;
        }
        return self.ratio(period_roc);
    }
};
pub fn erLookback(p: ErParams) Error!usize {
    try ER.validate(p);
    return ER.lookback(p);
}
pub fn er(comptime T: type, in: []const T, out: []T, p: ErParams) Error!usize {
    return vs.batch(T, ER, p, .{ .x = in }, .{out});
}
pub fn ErStream(comptime T: type) type {
    return vs.SingleStream(T, ER);
}

// ── FOSC (forecast oscillator) ──────────────────────────────────────────────

pub const FoscParams = PeriodParams(5);
pub const FOSC = struct {
    const Self = @This();
    pub const In = vs.X(f64);
    pub const Out = f64;
    pub const Params = FoscParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    p: usize,
    dp: f64,
    sum_x: f64,
    divisor: f64,
    n: usize = 0,
    sum_y: f64 = 0.0,
    sum_xy: f64 = 0.0,
    sum_abs: f64 = 0.0,
    since: usize,
    trailing: f64 = 0.0,
    m: f64 = 0.0,
    b: f64 = 0.0,
    pub fn validate(p: Params) Error!void {
        try checkP(p.period, 2);
    }
    pub fn lookback(p: Params) usize {
        return p.period;
    }
    pub fn ringLen(p: Params) usize {
        return p.period + 1;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        const dp = pf(p.period);
        const sum_x = dp * pf(p.period - 1) * 0.5;
        const sum_x_sqr = dp * pf(p.period - 1) * pf(2 * p.period - 1) / 6.0;
        return .{ .p = p.period, .dp = dp, .sum_x = sum_x, .divisor = sum_x * sum_x - dp * sum_x_sqr, .since = 32 * p.period };
    }
    fn fit(self: *Self) void {
        self.m = (self.dp * self.sum_xy - self.sum_x * self.sum_y) / self.divisor;
        self.b = (self.sum_y - self.m * self.sum_x) / self.dp;
    }
    fn out(self: *const Self, close: f64) f64 {
        if (close != 0.0) return 100.0 * (close - @mulAdd(f64, self.m, self.dp, self.b)) / close;
        return 0.0;
    }
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        const today = self.n;
        self.n += 1;
        const p = self.p;
        if (today < p) return null;
        if (today == p) {
            // the window is the p bars before the current one
            var i: usize = p;
            while (i > 0) {
                i -= 1;
                const v = src.at(p - 1 - i).x;
                self.sum_y += v;
                self.sum_xy += pf(i) * v;
                self.sum_abs += @abs(v);
            }
            self.fit();
            self.trailing = src.at(0).x;
            return self.out(b.x);
        }
        const weighted = self.dp * self.trailing;
        self.sum_xy = self.sum_xy + self.sum_y - weighted;
        self.sum_y = self.sum_y - self.trailing + src.at(today - 1).x;
        self.sum_abs = self.sum_abs - @abs(self.trailing) + @abs(src.at(today - 1).x);
        self.since -= 1;
        if (self.since == 0 or @abs(weighted) > 100.0 * self.sum_abs) {
            self.since = 32 * p;
            self.sum_y = 0.0;
            self.sum_xy = 0.0;
            self.sum_abs = 0.0;
            var w = pf(p - 1);
            var j = today - p;
            while (j < today) : (j += 1) {
                const v = src.at(j).x;
                self.sum_y += v;
                self.sum_xy += w * v;
                self.sum_abs += @abs(v);
                w -= 1.0;
            }
        }
        self.fit();
        self.trailing = src.at(today - p).x;
        return self.out(b.x);
    }
};
pub fn foscLookback(p: FoscParams) Error!usize {
    try FOSC.validate(p);
    return FOSC.lookback(p);
}
pub fn fosc(comptime T: type, in: []const T, out: []T, p: FoscParams) Error!usize {
    return vs.batch(T, FOSC, p, .{ .x = in }, .{out});
}
pub fn FoscStream(comptime T: type) type {
    return vs.SingleStream(T, FOSC);
}

// ── CTI (correlation trend indicator) ───────────────────────────────────────

pub const CtiParams = PeriodParams(20);
pub const CTI = struct {
    const Self = @This();
    pub const In = vs.X(f64);
    pub const Out = f64;
    pub const Params = CtiParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    p: usize,
    l: usize,
    dp: f64,
    inv: f64,
    sum_y: f64,
    ss_y: f64,
    n: usize = 0,
    shift: f64 = 0.0,
    sum_x: f64 = 0.0,
    sum_x2: f64 = 0.0,
    sum_xy: f64 = 0.0,
    peak_x2: f64 = 0.0,
    since: usize,
    pub fn validate(p: Params) Error!void {
        try checkP(p.period, 2);
    }
    pub fn lookback(p: Params) usize {
        return p.period - 1;
    }
    pub fn ringLen(p: Params) usize {
        return p.period;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        const dp = pf(p.period);
        return .{
            .p = p.period,
            .l = p.period - 1,
            .dp = dp,
            .inv = 1.0 / dp,
            .sum_y = dp * (dp - 1.0) * 0.5,
            .ss_y = dp * (dp * dp - 1.0) / 12.0,
            .since = 32 * p.period,
        };
    }
    fn rebuild(self: *Self, src: anytype, today: usize) void {
        self.sum_xy = 0.0;
        self.sum_x2 = 0.0;
        self.sum_x = 0.0;
        var j = today - self.l;
        while (j <= today) : (j += 1) {
            const x = src.at(j).x - self.shift;
            self.sum_x += x;
            self.sum_x2 += x * x;
            self.sum_xy += x * pf(today - j);
        }
    }
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        const today = self.n;
        self.n += 1;
        if (today == 0) {
            self.shift = b.x;
        }
        if (today < self.l) {
            const x = b.x - self.shift;
            self.sum_x += x;
            self.sum_x2 += x * x;
            self.sum_xy += x * pf(self.l - today);
            return null;
        }
        if (today == self.l) self.peak_x2 = self.sum_x2;
        const x = b.x - self.shift;
        self.sum_x += x;
        self.sum_x2 += x * x;
        self.peak_x2 = if (self.sum_x2 > self.peak_x2) self.sum_x2 else self.peak_x2;
        var ss_x = self.sum_x2 - self.sum_x * self.sum_x * self.inv;
        var sp_xy = self.sum_xy - self.sum_x * self.sum_y * self.inv;
        self.since -= 1;
        if (ss_x < 0.000001 * self.peak_x2 or self.since == 0) {
            self.since = 32 * self.p;
            var t: f64 = 0.0;
            var j = today - self.l;
            while (j <= today) : (j += 1) t += src.at(j).x;
            self.shift = t * self.inv;
            self.rebuild(src, today);
            if (self.sum_x2 - self.sum_x * self.sum_x * self.inv < 0.000001 * self.sum_x2) {
                self.shift = b.x;
                self.rebuild(src, today);
            }
            self.peak_x2 = self.sum_x2;
            ss_x = self.sum_x2 - self.sum_x * self.sum_x * self.inv;
            sp_xy = self.sum_xy - self.sum_x * self.sum_y * self.inv;
        }
        const trailing_x = src.at(today - self.l).x - self.shift;
        var out: f64 = 0.0;
        if (ss_x > 0.00000000000001 * self.sum_x2 and ss_x * self.ss_y > 0.0) {
            var t = -sp_xy / @sqrt(ss_x * self.ss_y);
            if (t > 1.0) {
                t = 1.0;
            } else if (t < -1.0) {
                t = -1.0;
            }
            out = t;
        }
        self.sum_xy = self.sum_xy + self.sum_x - self.dp * trailing_x;
        self.sum_x -= trailing_x;
        self.sum_x2 -= trailing_x * trailing_x;
        return out;
    }
};
pub fn ctiLookback(p: CtiParams) Error!usize {
    try CTI.validate(p);
    return CTI.lookback(p);
}
pub fn cti(comptime T: type, in: []const T, out: []T, p: CtiParams) Error!usize {
    return vs.batch(T, CTI, p, .{ .x = in }, .{out});
}
pub fn CtiStream(comptime T: type) type {
    return vs.SingleStream(T, CTI);
}

// ── VHF / WILLR ─────────────────────────────────────────────────────────────

pub const VhfParams = PeriodParams(28);
pub const VHF = struct {
    const Self = @This();
    pub const In = vs.X(f64);
    pub const Out = f64;
    pub const Params = VhfParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    p: usize,
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try checkP(p.period, 2);
    }
    pub fn lookback(p: Params) usize {
        return p.period;
    }
    pub fn ringLen(p: Params) usize {
        return p.period + 1;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .p = p.period };
    }
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        const today = self.n;
        self.n += 1;
        if (today < self.p) return null;
        var highest = b.x;
        var lowest = highest;
        var prev = highest;
        var sum_change: f64 = 0.0;
        var i: usize = self.p + 1;
        while (i > 0) {
            i -= 1;
            const t = src.at(today - i).x;
            if (i < self.p) {
                sum_change += @abs(t - prev);
                if (t > highest) highest = t;
                if (t < lowest) lowest = t;
            }
            prev = t;
        }
        return if (sum_change > 0.0) (highest - lowest) / sum_change else 0.0;
    }
};
pub fn vhfLookback(p: VhfParams) Error!usize {
    try VHF.validate(p);
    return VHF.lookback(p);
}
pub fn vhf(comptime T: type, in: []const T, out: []T, p: VhfParams) Error!usize {
    return vs.batch(T, VHF, p, .{ .x = in }, .{out});
}
pub fn VhfStream(comptime T: type) type {
    return vs.SingleStream(T, VHF);
}

pub const WillrParams = PeriodParams(14);
pub const WILLR = struct {
    const Self = @This();
    pub const In = vs.Hlc(f64);
    pub const Out = f64;
    pub const Params = WillrParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.Hlc(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    p: usize,
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try checkP(p.period, 2);
    }
    pub fn lookback(p: Params) usize {
        return p.period - 1;
    }
    pub fn ringLen(p: Params) usize {
        return p.period;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .p = p.period };
    }
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        const today = self.n;
        self.n += 1;
        if (today + 1 < self.p) return null;
        var highest = b.high;
        var lowest = b.low;
        var i = today + 1 - self.p;
        while (i < today) : (i += 1) {
            const t = src.at(i);
            if (t.high > highest) highest = t.high;
            if (t.low < lowest) lowest = t.low;
        }
        return value(highest, lowest, b.close);
    }
    inline fn value(highest: f64, lowest: f64, close: f64) f64 {
        if (zeroScaled(highest - lowest, @abs(highest) + @abs(lowest))) return 0.0;
        var t = (highest - close) / (highest - lowest) * -100.0;
        if (t > 0.0) {
            t = 0.0;
        } else if (t < -100.0) {
            t = -100.0;
        }
        return t;
    }
};
pub fn willrLookback(p: WillrParams) Error!usize {
    try WILLR.validate(p);
    return WILLR.lookback(p);
}
/// The batch runs TA-Lib's block scan (`window.hiLoBlocks`, as `ta_WILLR.c` does) up to `window.block_cap` bars of
/// period, the per-bar window scan of the stream above it; the two differ only where a NaN or a 0.0 / -0.0 tie shows.
pub fn willr(comptime T: type, high: []const T, low: []const T, close: []const T, out: []T, p: WillrParams) Error!usize {
    core.checkFloat(T);
    try WILLR.validate(p);
    try core.checkLen(high.len, &.{ low.len, close.len, out.len });
    const Sink = struct {
        close: []const T,
        out: []T,
        pub inline fn put(s: @This(), k: usize, h: f64, l: f64) void {
            s.out[k] = core.to(T, WILLR.value(h, l, s.close[k]));
        }
    };
    if (!window.hiLoBlocks(T, high, low, p.period, Sink{ .close = close, .out = out }))
        return vs.batch(T, WILLR, p, .{ .high = high, .low = low, .close = close }, .{out});
    const lb = WILLR.lookback(p);
    for (out[0..@min(lb, out.len)]) |*o| o.* = std.math.nan(T);
    return lb;
}
pub fn WillrStream(comptime T: type) type {
    return vs.Stream(T, WILLR);
}

// ── FRACTAL ─────────────────────────────────────────────────────────────────

pub const FractalParams = struct { left: usize = 2, right: usize = 2 };
pub const FRACTAL = struct {
    const Self = @This();
    pub const In = vs.Hl(f64);
    pub const Out = struct { swing_high: i8, swing_low: i8 };
    pub const Params = FractalParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.Hl(T);
    }
    pub fn Outputs(comptime _: type) type {
        return Out;
    }
    l: usize,
    r: usize,
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try checkP(p.left, 1);
        try checkP(p.right, 1);
    }
    pub fn lookback(p: Params) usize {
        return p.left + p.right;
    }
    pub fn ringLen(p: Params) usize {
        return p.left + p.right + 1;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .l = p.left, .r = p.right };
    }
    pub fn step(self: *Self, src: anytype, b: In) ?Out {
        const today = self.n;
        self.n += 1;
        const span = self.l + self.r;
        if (today < span) return null;
        var pivot = b;
        var other = b;
        var i = span + 1;
        while (i > 0) {
            i -= 1;
            const t = if (i == 0) b else src.at(today - i);
            if (i == self.r) {
                pivot = t;
            } else if (i == span) {
                other = t;
            } else {
                if (t.high > other.high) other.high = t.high;
                if (t.low < other.low) other.low = t.low;
            }
        }
        return .{
            .swing_high = if (pivot.high > other.high) 100 else 0,
            .swing_low = if (pivot.low < other.low) 100 else 0,
        };
    }
};
pub fn fractalLookback(p: FractalParams) Error!usize {
    try FRACTAL.validate(p);
    return FRACTAL.lookback(p);
}
/// Outputs are 100 where the middle bar is a swing high / low, 0 where not
/// (also in the lead).
pub fn fractal(comptime T: type, gpa: std.mem.Allocator, high: []const T, low: []const T, swing_high: []i8, swing_low: []i8, p: FractalParams) core.AllocError!usize {
    return mu.batchLead0(T, FRACTAL, gpa, p, .{ .high = high, .low = low }, .{ swing_high, swing_low });
}
pub fn FractalStream(comptime T: type) type {
    return vs.Stream(T, FRACTAL);
}

// ── CCI ─────────────────────────────────────────────────────────────────────

pub const CciParams = PeriodParams(14);
pub const CCI = struct {
    const Self = @This();
    pub const In = vs.Hlc(f64);
    pub const Out = f64;
    pub const Params = CciParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.Hlc(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    p: usize,
    n: usize = 0,
    pub fn validate(p: Params) Error!void {
        try checkP(p.period, 2);
    }
    pub fn lookback(p: Params) usize {
        return p.period - 1;
    }
    pub fn ringLen(p: Params) usize {
        return p.period;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .p = p.period };
    }
    fn tp(t: In) f64 {
        return (t.high + t.low + t.close) / 3;
    }
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        const p = self.p;
        if (n + 1 < p) return null;
        const last = tp(b);
        const cur = n % p;
        // TA-Lib sums over the slots of its circular buffer, in slot order
        var avg: f64 = 0;
        var j: usize = 0;
        while (j < p) : (j += 1) {
            const ago = (cur + p - j) % p;
            avg += if (ago == 0) last else tp(src.at(n - ago));
        }
        avg /= pf(p);
        var dev: f64 = 0;
        j = 0;
        while (j < p) : (j += 1) {
            const ago = (cur + p - j) % p;
            const v = if (ago == 0) last else tp(src.at(n - ago));
            dev += @abs(v - avg);
        }
        dev /= pf(p);
        const t = last - avg;
        const scale = @abs(avg);
        if (!zeroScaled(t, scale) and !zeroScaled(dev, scale) and 0.015 * dev != 0.0) return t / (0.015 * dev);
        return 0.0;
    }
};
pub fn cciLookback(p: CciParams) Error!usize {
    try CCI.validate(p);
    return CCI.lookback(p);
}
pub fn cci(comptime T: type, high: []const T, low: []const T, close: []const T, out: []T, p: CciParams) Error!usize {
    if (T != f64) return vs.batch(T, CCI, p, .{ .high = high, .low = low, .close = close }, .{out});
    core.checkFloat(T);
    _ = try CCI.init(p);
    const n = high.len;
    if (low.len != n or close.len != n or out.len != n) return error.BadParam;
    const per = p.period;
    // The typical prices are parked in `out` (forward), then every output is
    // computed from the ones below it (backward, so none is overwritten before
    // its last reader). Same arithmetic as `CCI.step`: each window is summed in
    // TA-Lib's circular-buffer slot order, which is bars `n-cur .. n`, then bars
    // `n-p+1 .. n-cur-1` (`cur = n % p`), as two contiguous runs.
    for (high, low, close, out) |h, l, c, *o| o.* = CCI.tp(.{ .high = h, .low = l, .close = c });
    // Each sum is one serial chain (TA-Lib's order), so a bar is latency-bound.
    // Two neighbours `i` and `i - 1` with `cur = i % per > 0` walk the same slot
    // order except one slot (slot `cur`: bar `i` vs bar `i - per`), so they run
    // as two independent chains in one pass over shared loads — each chain's
    // order unchanged, so bitwise the single-bar form below.
    var i = n;
    while (i >= per) {
        i -= 1;
        const cur = i % per;
        if (cur != 0 and i >= per) {
            const shared_a = out[i - cur .. i];
            const shared_b = out[i + 1 - per .. i - cur];
            const xi = out[i];
            const xj = out[i - per];
            const last_j = out[i - 1];
            var avg_i: f64 = 0;
            var avg_j: f64 = 0;
            for (shared_a) |v| {
                avg_i += v;
                avg_j += v;
            }
            avg_i += xi;
            avg_j += xj;
            for (shared_b) |v| {
                avg_i += v;
                avg_j += v;
            }
            avg_i /= pf(per);
            avg_j /= pf(per);
            var dev_i: f64 = 0;
            var dev_j: f64 = 0;
            for (shared_a) |v| {
                dev_i += @abs(v - avg_i);
                dev_j += @abs(v - avg_j);
            }
            dev_i += @abs(xi - avg_i);
            dev_j += @abs(xj - avg_j);
            for (shared_b) |v| {
                dev_i += @abs(v - avg_i);
                dev_j += @abs(v - avg_j);
            }
            dev_i /= pf(per);
            dev_j /= pf(per);
            out[i] = cciOut(xi, avg_i, dev_i);
            out[i - 1] = cciOut(last_j, avg_j, dev_j);
            i -= 1;
            continue;
        }
        const a = out[i - cur .. i + 1];
        const b = out[i + 1 - per .. i - cur];
        const last = out[i];
        var avg: f64 = 0;
        for (a) |v| avg += v;
        for (b) |v| avg += v;
        avg /= pf(per);
        var dev: f64 = 0;
        for (a) |v| dev += @abs(v - avg);
        for (b) |v| dev += @abs(v - avg);
        dev /= pf(per);
        out[i] = cciOut(last, avg, dev);
    }
    @memset(out[0..@min(per - 1, n)], std.math.nan(f64));
    return CCI.lookback(p);
}
inline fn cciOut(last: f64, avg: f64, dev: f64) f64 {
    const t = last - avg;
    const scale = @abs(avg);
    return if (!zeroScaled(t, scale) and !zeroScaled(dev, scale) and 0.015 * dev != 0.0) t / (0.015 * dev) else 0.0;
}
pub fn CciStream(comptime T: type) type {
    return vs.Stream(T, CCI);
}

// ── CHOP / CHOPTR ───────────────────────────────────────────────────────────

pub const ChopParams = PeriodParams(14);
pub fn ChopCore(comptime true_range: bool) type {
    return struct {
        const Self = @This();
        pub const In = vs.Hlc(f64);
        pub const Out = f64;
        pub const Params = ChopParams;
        pub const windowed = true;
        pub fn Inputs(comptime T: type) type {
            return vs.Hlc(T);
        }
        pub fn Outputs(comptime T: type) type {
            return T;
        }
        p: usize,
        log_p: f64,
        n: usize = 0,
        pub fn validate(p: Params) Error!void {
            try checkP(p.period, 2);
        }
        pub fn lookback(p: Params) usize {
            return p.period;
        }
        pub fn ringLen(p: Params) usize {
            return p.period + 1;
        }
        pub fn init(p: Params) Error!Self {
            try validate(p);
            return .{ .p = p.period, .log_p = std.math.log10(pf(p.period)) };
        }
        pub fn step(self: *Self, src: anytype, b: In) ?f64 {
            const today = self.n;
            self.n += 1;
            const p = self.p;
            if (today < p) return null;
            var highest = b.high;
            var lowest = b.low;
            var sum_tr: f64 = 0.0;
            var prev_close: f64 = 0.0;
            var i = p + 1;
            while (i > 0) {
                i -= 1;
                const t = if (i == 0) b else src.at(today - i);
                if (i < p) {
                    var th = t.high;
                    if (prev_close > th) th = prev_close;
                    var tl = t.low;
                    if (prev_close < tl) tl = prev_close;
                    sum_tr += th - tl;
                    if (true_range) {
                        if (th > highest) highest = th;
                        if (tl < lowest) lowest = tl;
                    } else {
                        if (t.high > highest) highest = t.high;
                        if (t.low < lowest) lowest = t.low;
                    }
                }
                prev_close = t.close;
            }
            if (true_range) {
                if (sum_tr <= 0.0) return 100.0;
            } else if (highest - lowest <= 0.0 or sum_tr <= 0.0) return 100.0;
            return 100.0 * (std.math.log10(sum_tr / (highest - lowest)) / self.log_p);
        }
    };
}
pub const CHOP = ChopCore(false);
pub const CHOPTR = ChopCore(true);
pub fn chopLookback(p: ChopParams) Error!usize {
    try CHOP.validate(p);
    return CHOP.lookback(p);
}
pub fn chop(comptime T: type, high: []const T, low: []const T, close: []const T, out: []T, p: ChopParams) Error!usize {
    if (T == f64) return chopBlocked(false, high, low, close, out, p);
    return vs.batch(T, CHOP, p, .{ .high = high, .low = low, .close = close }, .{out});
}
pub fn ChopStream(comptime T: type) type {
    return vs.Stream(T, CHOP);
}
pub fn choptrLookback(p: ChopParams) Error!usize {
    try CHOPTR.validate(p);
    return CHOPTR.lookback(p);
}
pub fn choptr(comptime T: type, high: []const T, low: []const T, close: []const T, out: []T, p: ChopParams) Error!usize {
    if (T == f64) return chopBlocked(true, high, low, close, out, p);
    return vs.batch(T, CHOPTR, p, .{ .high = high, .low = low, .close = close }, .{out});
}

/// The f64 batch of `ChopCore.step`, bitwise: the sums and extremes of a block of bars first, then the block's
/// `log10` four lanes at a time (`vmath.log10_4`, bit for bit `@log10`).
fn chopBlocked(comptime true_range: bool, high: []const f64, low: []const f64, close: []const f64, out: []f64, p: ChopParams) Error!usize {
    const C = ChopCore(true_range);
    try C.validate(p);
    const n = high.len;
    if (low.len != n or close.len != n or out.len != n) return error.BadParam;
    const per = p.period;
    const log_p = std.math.log10(pf(per));
    const nan = std.math.nan(f64);
    const block = 64;
    var arg: [block]f64 = undefined;
    var flat: [block]bool = undefined;
    var lg: [block]f64 = undefined;
    var start: usize = 0;
    while (start < n) : (start += block) {
        const len = @min(block, n - start);
        for (0..len) |j| {
            const today = start + j;
            flat[j] = false;
            arg[j] = 2.0;
            if (today < per) continue;
            var highest = high[today];
            var lowest = low[today];
            var sum_tr: f64 = 0.0;
            var prev_close = close[today - per];
            var i = per;
            while (i > 0) {
                i -= 1;
                const t = today - i;
                var th = high[t];
                if (prev_close > th) th = prev_close;
                var tl = low[t];
                if (prev_close < tl) tl = prev_close;
                sum_tr += th - tl;
                if (true_range) {
                    if (th > highest) highest = th;
                    if (tl < lowest) lowest = tl;
                } else {
                    if (high[t] > highest) highest = high[t];
                    if (low[t] < lowest) lowest = low[t];
                }
                prev_close = close[t];
            }
            if (true_range) {
                if (sum_tr <= 0.0) {
                    flat[j] = true;
                    continue;
                }
            } else if (highest - lowest <= 0.0 or sum_tr <= 0.0) {
                flat[j] = true;
                continue;
            }
            arg[j] = sum_tr / (highest - lowest);
        }
        @memset(arg[len..], 2.0);
        var q: usize = 0;
        while (q < block) : (q += 4) {
            const v: vmath.V = arg[q..][0..4].*;
            lg[q..][0..4].* = vmath.log10_4(v);
        }
        for (0..len) |j| {
            const today = start + j;
            out[today] = if (today < per) nan else if (flat[j]) 100.0 else 100.0 * (lg[j] / log_p);
        }
    }
    return C.lookback(p);
}
pub fn ChoptrStream(comptime T: type) type {
    return vs.Stream(T, CHOPTR);
}

// ── VORTEX ──────────────────────────────────────────────────────────────────

pub const VortexParams = PeriodParams(14);
pub const VORTEX = struct {
    const Self = @This();
    pub const In = vs.Hlc(f64);
    pub const Out = struct { plus: f64, minus: f64 };
    pub const Params = VortexParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.Hlc(T);
    }
    pub fn Outputs(comptime T: type) type {
        return struct { plus: T, minus: T };
    }
    p: usize,
    n: usize = 0,
    s_tr: f64 = 0.0,
    s_vmp: f64 = 0.0,
    s_vmm: f64 = 0.0,
    null_run: usize = 0,
    pub fn validate(p: Params) Error!void {
        try checkP(p.period, 1);
    }
    pub fn lookback(p: Params) usize {
        return p.period;
    }
    pub fn ringLen(p: Params) usize {
        return p.period + 2;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .p = p.period };
    }
    const Terms = struct { tr: f64, vmp: f64, vmm: f64 };
    fn terms(cur: In, prev: In) Terms {
        var tr = cur.high - cur.low;
        var d = @abs(prev.close - cur.high);
        if (d > tr) tr = d;
        d = @abs(prev.close - cur.low);
        if (d > tr) tr = d;
        return .{ .tr = tr, .vmp = @abs(cur.high - prev.low), .vmm = @abs(cur.low - prev.high) };
    }
    pub fn step(self: *Self, src: anytype, b: In) ?Out {
        const n = self.n;
        self.n += 1;
        if (n == 0) return null;
        const t = terms(b, src.at(n - 1));
        self.s_tr += t.tr;
        self.s_vmp += t.vmp;
        self.s_vmm += t.vmm;
        self.null_run = if (t.tr <= 0.0) self.null_run + 1 else 0;
        if (n < self.p) return null;
        if (self.null_run >= self.p) {
            self.null_run = self.p;
            self.s_tr = 0.0;
        }
        const cur_tr = self.s_tr;
        const cur_vmp = self.s_vmp;
        const cur_vmm = self.s_vmm;
        const k = n - self.p + 1; // the bar leaving the window
        const old = terms(src.at(k), src.at(k - 1));
        self.s_tr -= old.tr;
        self.s_vmp -= old.vmp;
        self.s_vmm -= old.vmm;
        if (cur_tr > 0.0) return .{ .plus = cur_vmp / cur_tr, .minus = cur_vmm / cur_tr };
        return .{ .plus = 0.0, .minus = 0.0 };
    }
};
pub fn vortexLookback(p: VortexParams) Error!usize {
    try VORTEX.validate(p);
    return VORTEX.lookback(p);
}
/// Outputs `plus` (+VI) and `minus` (-VI).
pub fn vortex(comptime T: type, high: []const T, low: []const T, close: []const T, plus: []T, minus: []T, p: VortexParams) Error!usize {
    return vs.batch(T, VORTEX, p, .{ .high = high, .low = low, .close = close }, .{ plus, minus });
}
pub fn VortexStream(comptime T: type) type {
    return vs.Stream(T, VORTEX);
}

// ── MFI ─────────────────────────────────────────────────────────────────────

pub const MfiParams = PeriodParams(14);
pub const MFI = struct {
    const Self = @This();
    pub const In = vs.Hlcv(f64);
    pub const Out = f64;
    pub const Params = MfiParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.Hlcv(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    p: usize,
    n: usize = 0,
    pos: f64 = 0.0,
    neg: f64 = 0.0,
    null_run: usize = 0,
    // Typical prices already computed: of bar `n - 1`, and of bar `n - p - 1` (the older side of the flow that
    // leaves the window at the next step). Each is the same expression on the same bar, so the same double.
    tp_prev: f64 = 0.0,
    tp_old: f64 = 0.0,
    pub fn validate(p: Params) Error!void {
        try checkP(p.period, 2);
    }
    pub fn lookback(p: Params) usize {
        return p.period;
    }
    pub fn ringLen(p: Params) usize {
        return p.period + 2;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .p = p.period };
    }
    fn tp(t: In) f64 {
        return (t.high + t.low + t.close) / 3.0;
    }
    /// `no_money`: the bar's money flow is 0.0 (TA-Lib's `moneyFlow == 0.0`).
    const Flow = struct { no_money: bool, pos: f64, neg: f64 };
    fn flowTp(a: f64, pv: f64, volume: f64) Flow {
        const diff = a - pv;
        const scale = @abs(a) + @abs(pv);
        const raw = a * volume;
        const keep = !zeroScaled(diff, scale);
        // money = keep ? raw : 0.0; pos = diff < 0 ? 0.0 : money; neg = diff < 0 ? money : 0.0 — as two-lane
        // selects on vector compares: LLVM turns the scalar ternaries into branches (sinking the `volume` load into
        // them), and the sign of a random walk's step mispredicts half of those.
        const V = @Vector(2, f64);
        const z: V = @splat(0.0);
        const down: @Vector(2, bool) = @as(V, @splat(diff)) < z;
        const flows = @select(f64, down, V{ 0.0, raw }, V{ raw, 0.0 });
        const small: @Vector(2, bool) = @abs(@as(V, @splat(diff))) <= @as(V, @splat(eps * scale));
        const sel = @select(f64, small, z, flows);
        return .{ .no_money = !keep or raw == 0.0, .pos = sel[0], .neg = sel[1] };
    }
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        const n = self.n;
        if (n > self.p) return self.steadyStep(src, b);
        self.n += 1;
        const a = tp(b);
        defer self.tp_prev = a;
        if (n == 0) return null;
        if (n == self.p) self.tp_old = tp(src.at(0));
        return self.tail(flowTp(a, self.tp_prev, b.volume), n);
    }
    /// The step once a flow leaves the window at every bar (`n > p`), bitwise `step`.
    pub fn steady(self: *const Self) bool {
        return self.n > self.p;
    }
    pub inline fn steadyStep(self: *Self, src: anytype, b: In) f64 {
        const n = self.n;
        self.n += 1;
        const leaving = src.at(n - self.p);
        const oc = tp(leaving);
        const old = flowTp(oc, self.tp_old, leaving.volume);
        self.tp_old = oc;
        self.pos -= old.pos;
        self.neg -= old.neg;
        const a = tp(b);
        const f = flowTp(a, self.tp_prev, b.volume);
        self.tp_prev = a;
        return self.tail(f, n).?;
    }
    inline fn tail(self: *Self, f: Flow, n: usize) ?f64 {
        self.pos += f.pos;
        self.neg += f.neg;
        self.null_run = if (f.no_money) self.null_run + 1 else 0;
        if (self.null_run >= self.p) {
            // An empty window is rare: a branch keeps the reset out of the sums' dependency chain (as a mask it is on it).
            @branchHint(.unlikely);
            self.null_run = self.p;
            self.pos = 0.0;
            self.neg = 0.0;
        }
        if (n < self.p) return null;
        const t = self.pos + self.neg;
        const clamped = if (self.pos < 0.0) 0.0 else if (self.pos > t) t else self.pos;
        if (t <= 0.0) return 0.0;
        return 100.0 * (clamped / t);
    }
};
pub fn mfiLookback(p: MfiParams) Error!usize {
    try MFI.validate(p);
    return MFI.lookback(p);
}
/// The longest period whose batch keeps its money flows in a stack ring (TA-Lib's `mflow` arrays) instead of
/// recomputing the flow that leaves the window from its two bars.
const mfi_ring_cap = 256;

/// The batch steps the core over the first `period + 1` bars, then runs TA-Lib's loop: one typical price and one
/// flow per bar, the leaving flow taken from a ring (the same double the core recomputes, so bitwise `MfiStream`).
pub fn mfi(comptime T: type, high: []const T, low: []const T, close: []const T, volume: []const T, out: []T, p: MfiParams) Error!usize {
    core.checkFloat(T);
    try MFI.validate(p);
    try core.checkLen(high.len, &.{ low.len, close.len, volume.len, out.len });
    const ins = .{ .high = high, .low = low, .close = close, .volume = volume };
    const per = p.period;
    const n = high.len;
    if (per > mfi_ring_cap or n <= per + 1) return vs.batch(T, MFI, p, ins, .{out});
    const k = per + 1; // from bar k on, every step drops a flow
    var c = try MFI.init(p);
    _ = try vs.run(MFI, &c, p, .{ .high = high[0..k], .low = low[0..k], .close = close[0..k], .volume = volume[0..k] }, .{out[0..k]});
    const src = vs.SliceSrc(MFI.In, @TypeOf(ins)){ .ins = ins };
    // Bar j's flow (against bar j - 1) sits in slot j % per; fill bars 1 .. per.
    var pos_r: [mfi_ring_cap]f64 = undefined;
    var neg_r: [mfi_ring_cap]f64 = undefined;
    var prev = MFI.tp(src.at(0));
    for (1..k) |j| {
        const b = src.at(j);
        const a = MFI.tp(b);
        const f = MFI.flowTp(a, prev, b.volume);
        pos_r[j % per] = f.pos;
        neg_r[j % per] = f.neg;
        prev = a;
    }
    // The rest chunk by chunk in three passes: the typical prices and flows four bars at a time (`MFI.tp`,
    // `MFI.flowTp`, lane by lane), the two running sums with the empty-window reset (`MFI.tail`'s, scalar: a
    // latency chain), then the ratio four bars at a time. Fused, the two divisions per bar and the sums' chain
    // fill the reorder buffer with ~3 bars. `fp` / `fn_` hold the flows of the `per` bars before the chunk, then
    // the chunk's.
    var fp: [mfi_ring_cap + mfi_chunk]f64 = undefined;
    var fn_: [mfi_ring_cap + mfi_chunk]f64 = undefined;
    for (0..per) |j| {
        fp[j] = pos_r[(j + 1) % per];
        fn_[j] = neg_r[(j + 1) % per];
    }
    var tpa: [mfi_chunk + 1]f64 = undefined;
    var nm: [mfi_chunk]bool = undefined;
    var sp: [mfi_chunk]f64 = undefined;
    var sn: [mfi_chunk]f64 = undefined;
    var pos = c.pos;
    var neg = c.neg;
    var null_run = c.null_run;
    var tp_prev = c.tp_prev;
    const V = @Vector(4, f64);
    const VT = @Vector(4, T);
    const zero: V = @splat(0.0);
    var i = k;
    while (i < n) {
        const m = @min(mfi_chunk, n - i);
        // Typical prices of bars i - 1 .. i + m.
        tpa[0] = tp_prev;
        var q: usize = 0;
        while (q + 4 <= m) : (q += 4) {
            const h: V = @floatCast(@as(VT, high[i + q ..][0..4].*));
            const l: V = @floatCast(@as(VT, low[i + q ..][0..4].*));
            const cl: V = @floatCast(@as(VT, close[i + q ..][0..4].*));
            tpa[1 + q ..][0..4].* = (h + l + cl) / @as(V, @splat(3.0));
        }
        while (q < m) : (q += 1) tpa[1 + q] = MFI.tp(src.at(i + q));
        tp_prev = tpa[m];
        // Flows (`flowTp`).
        q = 0;
        while (q + 4 <= m) : (q += 4) {
            const a: V = tpa[1 + q ..][0..4].*;
            const pv: V = tpa[q..][0..4].*;
            const vol: V = @floatCast(@as(VT, volume[i + q ..][0..4].*));
            const diff = a - pv;
            const scale = @abs(a) + @abs(pv);
            const raw = a * vol;
            const small = @abs(diff) <= @as(V, @splat(eps)) * scale;
            const down = diff < zero;
            fp[per + q ..][0..4].* = @select(f64, small, zero, @select(f64, down, zero, raw));
            fn_[per + q ..][0..4].* = @select(f64, small, zero, @select(f64, down, raw, zero));
            const no_money = @select(bool, small, @as(@Vector(4, bool), @splat(true)), raw == zero);
            nm[q..][0..4].* = no_money;
        }
        while (q < m) : (q += 1) {
            const f = MFI.flowTp(tpa[1 + q], tpa[q], @as(f64, volume[i + q]));
            fp[per + q] = f.pos;
            fn_[per + q] = f.neg;
            nm[q] = f.no_money;
        }
        // The sums (`tail`): the leaving flow out, the new one in.
        for (0..m) |j| {
            pos -= fp[j];
            neg -= fn_[j];
            pos += fp[per + j];
            neg += fn_[per + j];
            null_run = if (nm[j]) null_run + 1 else 0;
            if (null_run >= per) {
                @branchHint(.unlikely);
                null_run = per;
                pos = 0.0;
                neg = 0.0;
            }
            sp[j] = pos;
            sn[j] = neg;
        }
        // The ratio (`tail`'s end).
        q = 0;
        while (q + 4 <= m) : (q += 4) {
            const ps: V = sp[q..][0..4].*;
            const t = ps + @as(V, sn[q..][0..4].*);
            const clamped = @select(f64, ps < zero, zero, @select(f64, ps > t, t, ps));
            const r = @select(f64, t <= zero, zero, @as(V, @splat(100.0)) * (clamped / t));
            if (T == f64) {
                out[i + q ..][0..4].* = r;
            } else {
                inline for (0..4) |e| out[i + q + e] = core.to(T, r[e]);
            }
        }
        while (q < m) : (q += 1) {
            const ps = sp[q];
            const t = ps + sn[q];
            const clamped = if (ps < 0.0) 0.0 else if (ps > t) t else ps;
            out[i + q] = core.to(T, if (t <= 0.0) 0.0 else 100.0 * (clamped / t));
        }
        std.mem.copyForwards(f64, fp[0..per], fp[m..][0..per]);
        std.mem.copyForwards(f64, fn_[0..per], fn_[m..][0..per]);
        i += m;
    }
    return MFI.lookback(p);
}
const mfi_chunk = 256;
pub fn MfiStream(comptime T: type) type {
    return vs.Stream(T, MFI);
}

// ── ULTOSC ──────────────────────────────────────────────────────────────────

pub const UltoscParams = struct { period1: usize = 7, period2: usize = 14, period3: usize = 28 };
pub const ULTOSC = struct {
    const Self = @This();
    pub const In = vs.Hlc(f64);
    pub const Out = f64;
    pub const Params = UltoscParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.Hlc(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    p1: usize,
    p2: usize,
    p3: usize,
    n: usize = 0,
    a1: f64 = 0.0,
    b1: f64 = 0.0,
    a2: f64 = 0.0,
    b2: f64 = 0.0,
    a3: f64 = 0.0,
    b3: f64 = 0.0,
    null_run: usize = 0,
    pub fn validate(p: Params) Error!void {
        try checkP(p.period1, 1);
        try checkP(p.period2, 1);
        try checkP(p.period3, 1);
    }
    /// The three periods, shortest first (TA-Lib sorts them).
    fn sorted(p: Params) [3]usize {
        var a = [3]usize{ p.period1, p.period2, p.period3 };
        std.mem.sort(usize, &a, {}, std.sort.asc(usize));
        return a;
    }
    pub fn lookback(p: Params) usize {
        return sorted(p)[2];
    }
    pub fn ringLen(p: Params) usize {
        return sorted(p)[2] + 1;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        const s = sorted(p);
        return .{ .p1 = s[0], .p2 = s[1], .p3 = s[2] };
    }
    const Term = struct { cmtl: f64, tr: f64 };
    fn term(cur: In, prev: In) Term {
        const true_low = if (cur.low < prev.close) cur.low else prev.close;
        var tr = cur.high - cur.low;
        var d = @abs(prev.close - cur.high);
        if (d > tr) tr = d;
        d = @abs(prev.close - cur.low);
        if (d > tr) tr = d;
        return .{ .cmtl = cur.close - true_low, .tr = tr };
    }
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        if (n == 0) return null;
        const l = self.p3; // lookback
        const t = term(b, src.at(n - 1));
        const live = !(t.tr + @abs(t.cmtl) <= 0.0);
        self.null_run = if (live) 0 else self.null_run + 1;
        // sums start at the first bar of their own window of the first output
        if (n + self.p1 > l) {
            self.a1 += t.cmtl;
            self.b1 += t.tr;
        }
        if (n + self.p2 > l) {
            self.a2 += t.cmtl;
            self.b2 += t.tr;
        }
        self.a3 += t.cmtl;
        self.b3 += t.tr;
        if (n < l) return null;
        if (self.null_run >= self.p1) {
            self.a1 = 0.0;
            self.b1 = 0.0;
        }
        if (self.null_run >= self.p2) {
            self.a2 = 0.0;
            self.b2 = 0.0;
        }
        if (self.null_run >= self.p3) {
            self.null_run = self.p3;
            self.a3 = 0.0;
            self.b3 = 0.0;
        }
        var output: f64 = 0.0;
        if (self.b1 > 0.0) output += 4.0 * (self.a1 / self.b1);
        if (self.b2 > 0.0) output += 2.0 * (self.a2 / self.b2);
        if (self.b3 > 0.0) output += self.a3 / self.b3;
        const o1 = term(src.at(n + 1 - self.p1), src.at(n - self.p1));
        self.a1 -= o1.cmtl;
        self.b1 -= o1.tr;
        const o2 = term(src.at(n + 1 - self.p2), src.at(n - self.p2));
        self.a2 -= o2.cmtl;
        self.b2 -= o2.tr;
        const o3 = term(src.at(n + 1 - self.p3), src.at(n - self.p3));
        self.a3 -= o3.cmtl;
        self.b3 -= o3.tr;
        return 100.0 * (output / 7.0);
    }
};
pub fn ultoscLookback(p: UltoscParams) Error!usize {
    try ULTOSC.validate(p);
    return ULTOSC.lookback(p);
}
pub fn ultosc(comptime T: type, high: []const T, low: []const T, close: []const T, out: []T, p: UltoscParams) Error!usize {
    if (T == f64 and ULTOSC.sorted(p)[2] <= ultosc_ring) {
        try ULTOSC.validate(p);
        const n = high.len;
        if (low.len != n or close.len != n or out.len != n) return error.BadParam;
        ultoscRun(high, low, close, out, p);
        return ULTOSC.lookback(p);
    }
    return vs.batch(T, ULTOSC, p, .{ .high = high, .low = low, .close = close }, .{out});
}

/// The longest slowest period whose batch keeps the terms in a stack ring (TA-Lib's `term_*` arrays).
const ultosc_ring = 256;

/// The f64 batch of `ULTOSC.step`, bitwise: the same state machine over the slices with the state in locals,
/// the three terms that leave the windows read back from a ring (the same doubles the core recomputes).
fn ultoscRun(high: []const f64, low: []const f64, close: []const f64, out: []f64, p: UltoscParams) void {
    const T = ULTOSC;
    const n_bars = high.len;
    const s = T.sorted(p);
    const p1 = s[0];
    const p2 = s[1];
    const p3 = s[2];
    const l = p3;
    var ring_a: [ultosc_ring]f64 = undefined;
    var ring_b: [ultosc_ring]f64 = undefined;
    const mask = ultosc_ring - 1;
    var a1: f64 = 0.0;
    var b1: f64 = 0.0;
    var a2: f64 = 0.0;
    var b2: f64 = 0.0;
    var a3: f64 = 0.0;
    var b3: f64 = 0.0;
    var null_run: usize = 0;
    const nan = std.math.nan(f64);
    if (n_bars > 0) out[0] = nan;
    var n: usize = 1;
    // Warm-up: the sums fill, no output yet.
    while (n < n_bars and n < l) : (n += 1) {
        const t = T.term(.{ .high = high[n], .low = low[n], .close = close[n] }, .{ .high = high[n - 1], .low = low[n - 1], .close = close[n - 1] });
        ring_a[n & mask] = t.cmtl;
        ring_b[n & mask] = t.tr;
        const live = !(t.tr + @abs(t.cmtl) <= 0.0);
        null_run = if (live) 0 else null_run + 1;
        if (n + p1 > l) {
            a1 += t.cmtl;
            b1 += t.tr;
        }
        if (n + p2 > l) {
            a2 += t.cmtl;
            b2 += t.tr;
        }
        a3 += t.cmtl;
        b3 += t.tr;
        out[n] = nan;
    }
    // Steady bars chunk by chunk: the six running sums (latency-bound chains, scalar) into chunk buffers, then the
    // three ratios and the output four lanes at a time (the same operations lane by lane, the `> 0` tests as
    // selects). In one loop each bar's divisions queue behind the sums.
    const chunk = 128;
    var sums: [6][chunk]f64 = undefined;
    while (n < n_bars) {
        const m = @min(chunk, n_bars - n);
        for (0..m) |k| {
            const nn = n + k;
            const t = T.term(.{ .high = high[nn], .low = low[nn], .close = close[nn] }, .{ .high = high[nn - 1], .low = low[nn - 1], .close = close[nn - 1] });
            ring_a[nn & mask] = t.cmtl;
            ring_b[nn & mask] = t.tr;
            const live = !(t.tr + @abs(t.cmtl) <= 0.0);
            null_run = if (live) 0 else null_run + 1;
            a1 += t.cmtl;
            b1 += t.tr;
            a2 += t.cmtl;
            b2 += t.tr;
            a3 += t.cmtl;
            b3 += t.tr;
            if (null_run >= p1) {
                a1 = 0.0;
                b1 = 0.0;
            }
            if (null_run >= p2) {
                a2 = 0.0;
                b2 = 0.0;
            }
            if (null_run >= p3) {
                null_run = p3;
                a3 = 0.0;
                b3 = 0.0;
            }
            sums[0][k] = a1;
            sums[1][k] = b1;
            sums[2][k] = a2;
            sums[3][k] = b2;
            sums[4][k] = a3;
            sums[5][k] = b3;
            const q1 = (nn + 1 - p1) & mask;
            const q2 = (nn + 1 - p2) & mask;
            const q3 = (nn + 1 - p3) & mask;
            a1 -= ring_a[q1];
            b1 -= ring_b[q1];
            a2 -= ring_a[q2];
            b2 -= ring_b[q2];
            a3 -= ring_a[q3];
            b3 -= ring_b[q3];
        }
        const V = @Vector(4, f64);
        const zero: V = @splat(0.0);
        var k: usize = 0;
        while (k + 4 <= m) : (k += 4) {
            const va1: V = sums[0][k..][0..4].*;
            const vb1: V = sums[1][k..][0..4].*;
            const va2: V = sums[2][k..][0..4].*;
            const vb2: V = sums[3][k..][0..4].*;
            const va3: V = sums[4][k..][0..4].*;
            const vb3: V = sums[5][k..][0..4].*;
            var o: V = zero;
            o = @select(f64, vb1 > zero, o + @as(V, @splat(4.0)) * (va1 / vb1), o);
            o = @select(f64, vb2 > zero, o + @as(V, @splat(2.0)) * (va2 / vb2), o);
            o = @select(f64, vb3 > zero, o + va3 / vb3, o);
            out[n + k ..][0..4].* = @as(V, @splat(100.0)) * (o / @as(V, @splat(7.0)));
        }
        while (k < m) : (k += 1) {
            var output: f64 = 0.0;
            if (sums[1][k] > 0.0) output += 4.0 * (sums[0][k] / sums[1][k]);
            if (sums[3][k] > 0.0) output += 2.0 * (sums[2][k] / sums[3][k]);
            if (sums[5][k] > 0.0) output += sums[4][k] / sums[5][k];
            out[n + k] = 100.0 * (output / 7.0);
        }
        n += m;
    }
}
pub fn UltoscStream(comptime T: type) type {
    return vs.Stream(T, ULTOSC);
}

// ── CMO / CMOU ──────────────────────────────────────────────────────────────

pub const CmoParams = struct { period: usize = 14, unstable: Unstable = core.no_unstable };
pub const CMO = struct {
    const Self = @This();
    pub const In = vs.X(f64);
    pub const Out = f64;
    pub const Params = CmoParams;
    pub const windowed = false;
    pub fn Inputs(comptime T: type) type {
        return vs.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    p: usize,
    l: usize,
    inv: f64,
    n: usize = 0,
    prev: f64 = 0.0,
    gain: f64 = 0.0,
    loss: f64 = 0.0,
    pub fn validate(p: Params) Error!void {
        try checkP(p.period, 2);
        try p.unstable.check();
    }
    pub fn lookback(p: Params) usize {
        return p.period + p.unstable.get(10 * p.period, 19 * p.period);
    }
    pub fn ringLen(_: Params) usize {
        return 0;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .p = p.period, .l = lookback(p), .inv = 1.0 / pf(p.period) };
    }
    fn answer(self: *const Self) f64 {
        const t = self.gain + self.loss;
        return if (t > 0.0) 100.0 * ((self.gain - self.loss) / t) else 0.0;
    }
    pub fn step(self: *Self, _: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        if (n == 0) {
            self.prev = b.x;
            return null;
        }
        const d = b.x - self.prev;
        self.prev = b.x;
        const gd = if (d > 0.0) d else 0.0;
        if (n <= self.p) {
            self.gain += gd;
            self.loss += gd - d;
            if (n < self.p) return null;
            self.loss /= pf(self.p);
            self.gain /= pf(self.p);
            return if (self.l == self.p) self.answer() else null;
        }
        self.gain += gd * self.inv - self.gain * self.inv;
        self.loss += (gd - d) * self.inv - self.loss * self.inv;
        return if (n >= self.l) self.answer() else null;
    }
};
pub fn cmoLookback(p: CmoParams) Error!usize {
    try CMO.validate(p);
    return CMO.lookback(p);
}
pub fn cmo(comptime T: type, in: []const T, out: []T, p: CmoParams) Error!usize {
    return vs.batch(T, CMO, p, .{ .x = in }, .{out});
}
pub fn CmoStream(comptime T: type) type {
    return vs.SingleStream(T, CMO);
}

pub const CmouParams = PeriodParams(14);
pub const CMOU = struct {
    const Self = @This();
    pub const In = vs.X(f64);
    pub const Out = f64;
    pub const Params = CmouParams;
    pub const windowed = true;
    pub fn Inputs(comptime T: type) type {
        return vs.X(T);
    }
    pub fn Outputs(comptime T: type) type {
        return T;
    }
    p: usize,
    n: usize = 0,
    up_sum: f64 = 0.0,
    down_sum: f64 = 0.0,
    null_run: usize = 0,
    pub fn validate(p: Params) Error!void {
        try checkP(p.period, 2);
    }
    pub fn lookback(p: Params) usize {
        return p.period;
    }
    pub fn ringLen(p: Params) usize {
        return p.period + 1;
    }
    pub fn init(p: Params) Error!Self {
        try validate(p);
        return .{ .p = p.period };
    }
    fn upOf(d: f64) f64 {
        return (d + @abs(d)) * 0.5;
    }
    fn answer(self: *const Self) f64 {
        const s = self.up_sum + self.down_sum;
        return if (s > 0.0) 100.0 * (self.up_sum - self.down_sum) / s else 0.0;
    }
    pub fn step(self: *Self, src: anytype, b: In) ?f64 {
        const n = self.n;
        self.n += 1;
        if (n == 0) return null;
        const d = b.x - src.at(n - 1).x;
        const up = upOf(d);
        self.up_sum += up;
        self.down_sum += up - d;
        self.null_run = if (@abs(d) <= 0.0) self.null_run + 1 else 0;
        if (n < self.p) return null;
        var out: f64 = undefined;
        if (n > self.p and self.null_run >= self.p) {
            self.null_run = self.p;
            self.up_sum = 0.0;
            self.down_sum = 0.0;
            out = 0.0;
        } else {
            out = self.answer();
        }
        const k = n - self.p + 1; // the bar leaving the window
        const od = src.at(k).x - src.at(k - 1).x;
        const ou = upOf(od);
        self.up_sum -= ou;
        self.down_sum -= ou - od;
        return out;
    }
};
pub fn cmouLookback(p: CmouParams) Error!usize {
    try CMOU.validate(p);
    return CMOU.lookback(p);
}
pub fn cmou(comptime T: type, in: []const T, out: []T, p: CmouParams) Error!usize {
    return vs.batch(T, CMOU, p, .{ .x = in }, .{out});
}
pub fn CmouStream(comptime T: type) type {
    return vs.SingleStream(T, CMOU);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "simple group: batch == streaming, lookback == NaN lead" {
    try mu.checkCore(MOM, .{}, 100, 1);
    try mu.checkCore(MOM, .{ .period = 1 }, 50, 2);
    try mu.checkCore(ROC, .{ .period = 3 }, 100, 3);
    try mu.checkCore(ROCP, .{ .period = 3 }, 100, 4);
    try mu.checkCore(ROCR, .{ .period = 3 }, 100, 5);
    try mu.checkCore(ROCR100, .{ .period = 3 }, 100, 6);
    try mu.checkCore(BOP, .{}, 100, 7);
    try mu.checkCore(IBS, .{}, 100, 8);
    try mu.checkCore(WAD, .{}, 100, 9);
    try mu.checkCore(ASI, .{}, 100, 10);
    try mu.checkCore(SI, .{ .limit_move = 0.5 }, 100, 11);
    try mu.checkCore(QSTICK, .{}, 100, 12);
    try mu.checkCore(QSTICK, .{ .period = 1 }, 50, 13);
    try mu.checkCore(IMI, .{}, 100, 14);
    try mu.checkCore(AO, .{}, 100, 15);
    try mu.checkCore(AO, .{ .fast = 9, .slow = 3 }, 100, 16);
    try mu.checkCore(AC, .{}, 100, 17);
    try mu.checkCore(AC, .{ .fast = 3, .slow = 4, .signal = 2 }, 100, 18);
    try mu.checkCore(DPO, .{}, 100, 19);
    try mu.checkCore(DPO, .{ .period = 2 }, 50, 20);
    try mu.checkCore(ER, .{}, 100, 21);
    try mu.checkCore(FOSC, .{}, 300, 22);
    try mu.checkCore(FOSC, .{ .period = 40 }, 300, 23);
    try mu.checkCore(CTI, .{}, 300, 24);
    try mu.checkCore(CTI, .{ .period = 2 }, 100, 25);
    try mu.checkCore(VHF, .{}, 100, 26);
    try mu.checkCore(WILLR, .{}, 100, 27);
    try mu.checkCore(CCI, .{}, 100, 28);
    try mu.checkCore(CCI, .{ .period = 2 }, 50, 29);
    try mu.checkCore(CHOP, .{}, 100, 30);
    try mu.checkCore(CHOPTR, .{}, 100, 31);
    try mu.checkCore(VORTEX, .{}, 100, 32);
    try mu.checkCore(VORTEX, .{ .period = 1 }, 50, 33);
    try mu.checkCore(MFI, .{}, 200, 34);
    try mu.checkCore(ULTOSC, .{}, 200, 35);
    try mu.checkCore(ULTOSC, .{ .period1 = 20, .period2 = 3, .period3 = 5 }, 100, 36);
    try mu.checkCore(CMO, .{}, 100, 37);
    try mu.checkCore(CMO, .{ .period = 4, .unstable = .{ .bars = 6 } }, 100, 38);
    try mu.checkCore(CMOU, .{}, 100, 39);
}

test "simple group: f32 path" {
    try mu.checkF32(MOM, .{}, 60, 41);
    try mu.checkF32(BOP, .{}, 60, 42);
    try mu.checkF32(AC, .{}, 80, 43);
    try mu.checkF32(CCI, .{}, 60, 44);
    try mu.checkF32(MFI, .{}, 60, 45);
    try mu.checkF32(VORTEX, .{}, 60, 46);
}

test "simple group: BadParam" {
    var o: [4]f64 = undefined;
    const x = [_]f64{ 1, 2, 3, 4 };
    try testing.expectError(error.BadParam, mom(f64, &x, &o, .{ .period = 0 }));
    try testing.expectError(error.BadParam, roc(f64, &x, &o, .{ .period = 100001 }));
    try testing.expectError(error.BadParam, mom(f64, &x, o[0..3], .{}));
    try testing.expectError(error.BadParam, asi(f64, &x, &x, &x, &x, &o, .{ .limit_move = 0 }));
    try testing.expectError(error.BadParam, si(f64, &x, &x, &x, &x, &o, .{ .limit_move = std.math.nan(f64) }));
    try testing.expectError(error.BadParam, ao(f64, &x, &x, &o, .{ .fast = 1 }));
    try testing.expectError(error.BadParam, cci(f64, &x, &x, &x, &o, .{ .period = 1 }));
    try testing.expectError(error.BadParam, vortex(f64, &x, &x, &x, &o, &o, .{ .period = 0 }));
    var ia: [4]i8 = undefined;
    var ib: [4]i8 = undefined;
    try testing.expectError(error.BadParam, fractal(f64, testing.allocator, &x, &x, &ia, &ib, .{ .left = 0 }));
    try testing.expectError(error.BadParam, ultosc(f64, &x, &x, &x, &o, .{ .period2 = 0 }));
}

test "momentum hand vectors" {
    const x = [_]f64{ 2, 4, 5, 10 };
    var o: [4]f64 = undefined;
    _ = try mom(f64, &x, &o, .{ .period = 2 });
    try testing.expectEqual(@as(f64, 3), o[2]);
    try testing.expectEqual(@as(f64, 6), o[3]);
    _ = try roc(f64, &x, &o, .{ .period = 2 });
    try testing.expectEqual(@as(f64, 150), o[2]);
    try testing.expectEqual(@as(f64, 150), o[3]);
    _ = try rocp(f64, &x, &o, .{ .period = 2 });
    try testing.expectEqual(@as(f64, 1.5), o[2]);
    _ = try rocr(f64, &x, &o, .{ .period = 2 });
    try testing.expectEqual(@as(f64, 2.5), o[2]);
    _ = try rocr100(f64, &x, &o, .{ .period = 2 });
    try testing.expectEqual(@as(f64, 250), o[2]);
    // a zero prior value answers 0
    const z = [_]f64{ 0, 1, 2 };
    _ = try roc(f64, &z, o[0..3], .{ .period = 2 });
    try testing.expectEqual(@as(f64, 0), o[2]);
    // BOP: (close - open) / (high - low); IBS: (close - low) / (high - low)
    const op = [_]f64{ 10, 10 };
    const hi = [_]f64{ 12, 10 };
    const lo = [_]f64{ 8, 10 };
    const cl = [_]f64{ 11, 10 };
    _ = try bop(f64, &op, &hi, &lo, &cl, o[0..2]);
    try testing.expectEqual(@as(f64, 0.25), o[0]);
    try testing.expectEqual(@as(f64, 0), o[1]);
    _ = try ibs(f64, &hi, &lo, &cl, o[0..2]);
    try testing.expectEqual(@as(f64, 0.75), o[0]);
    try testing.expectEqual(@as(f64, 0.5), o[1]);
}

test "fractal hand vector" {
    // highs 1 2 5 2 1 -> bar 2 is a swing high; lows 5 4 1 4 5 -> a swing low
    const h = [_]f64{ 1, 2, 5, 2, 1 };
    const l = [_]f64{ 5, 4, 1, 4, 5 };
    var sh: [5]i8 = undefined;
    var sl: [5]i8 = undefined;
    try testing.expectEqual(@as(usize, 4), try fractal(f64, testing.allocator, &h, &l, &sh, &sl, .{}));
    try testing.expectEqual(@as(i8, 0), sh[0]);
    try testing.expectEqual(@as(i8, 100), sh[4]);
    try testing.expectEqual(@as(i8, 100), sl[4]);
}

test "fractal: batch == streaming" {
    const gpa = testing.allocator;
    const b = try mu.Bars.make(gpa, 120, 5);
    defer b.free(gpa);
    var sh: [120]i8 = undefined;
    var sl: [120]i8 = undefined;
    const p = FractalParams{ .left = 3, .right = 2 };
    const lb = try fractal(f64, gpa, b.h, b.l, &sh, &sl, p);
    try testing.expectEqual(@as(usize, 5), lb);
    var any = false;
    const S = FractalStream(f64);
    const buf = try gpa.alloc(f64, try S.bufLen(p));
    defer gpa.free(buf);
    var s = try S.init(p, buf);
    for (0..120) |i| {
        const bar = S.Input{ .high = b.h[i], .low = b.l[i] };
        const pk = s.peek(bar);
        const got = s.update(bar);
        if (i < lb) {
            try testing.expect(got == null and pk == null and sh[i] == 0 and sl[i] == 0);
        } else {
            try testing.expectEqual(sh[i], got.?.swing_high);
            try testing.expectEqual(sl[i], pk.?.swing_low);
            if (sh[i] == 100 or sl[i] == 100) any = true;
        }
    }
    try testing.expect(any);
}

test "willr / cci batch equal the stepped core (cci bit for bit; willr where no NaN is in the window; zero ties, NaN, inf)" {
    const th_ = @import("testhelp.zig");
    var prng = std.Random.DefaultPrng.init(0xc1a5);
    const r = prng.random();
    const n = 400;
    var h: [n]f64 = undefined;
    var l: [n]f64 = undefined;
    var c: [n]f64 = undefined;
    for (0..n) |i| {
        // a coarse grid around zero (many +0.0 / -0.0 ties), some NaN and inf
        const pick = r.uintLessThan(u32, 40);
        const base: f64 = (@as(f64, @floatFromInt(r.uintLessThan(u32, 5))) - 2.0) * 0.5;
        h[i] = switch (pick) {
            0 => std.math.nan(f64),
            1 => std.math.inf(f64),
            2 => -0.0,
            3 => 0.0,
            else => base + 0.5,
        };
        l[i] = switch (r.uintLessThan(u32, 40)) {
            0 => std.math.nan(f64),
            1 => -std.math.inf(f64),
            2 => 0.0,
            3 => -0.0,
            else => base - 0.5,
        };
        c[i] = if (r.boolean()) base else -0.0;
    }
    // stretches without NaN, so the cached path is taken too
    for (100..250) |i| {
        if (std.math.isNan(h[i])) h[i] = 1.0;
        if (std.math.isNan(l[i])) l[i] = -1.0;
    }
    for ([_]usize{ 2, 3, 5, 14 }) |per| {
        var out: [n]f64 = undefined;
        _ = try willr(f64, &h, &l, &c, &out, .{ .period = per });
        var s = WILLR.init(.{ .period = per }) catch unreachable;
        const src = vs.SliceSrc(WILLR.In, struct { high: []const f64, low: []const f64, close: []const f64 }){ .ins = .{ .high = &h, .low = &l, .close = &c } };
        // The batch is TA-Lib's block scan (`window.hiLoBlocks`), the stepped core a window scan: the same value
        // wherever the window holds no NaN, up to the sign of a zero (which of an equal 0.0 / -0.0 pair wins).
        for (0..n) |i| {
            const want = s.step(src, src.at(i));
            const w = want orelse {
                try testing.expect(std.math.isNan(out[i]));
                continue;
            };
            var has_nan = false;
            for (i + 1 - per..i + 1) |j| has_nan = has_nan or std.math.isNan(h[j]) or std.math.isNan(l[j]);
            if (has_nan) continue;
            try testing.expect(w == out[i] or (std.math.isNan(w) and std.math.isNan(out[i])));
        }
        var out2: [n]f64 = undefined;
        _ = try cci(f64, &h, &l, &c, &out2, .{ .period = per });
        var s2 = CCI.init(.{ .period = per }) catch unreachable;
        for (0..n) |i| {
            const want = s2.step(src, src.at(i));
            if (want) |w| try testing.expect(th_.sameBits(w, out2[i])) else try testing.expect(std.math.isNan(out2[i]));
        }
    }
}

test "chop, choptr: the blocked f64 batch equals the core's steps bit for bit (flat stretches, periods)" {
    const thp = @import("testhelp.zig");
    var prng = std.Random.DefaultPrng.init(0xc409);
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
    const ins = .{ .high = @as([]const f64, &h), .low = @as([]const f64, &l), .close = @as([]const f64, &c) };
    for ([_]usize{ 2, 14, 50 }) |per| {
        const p: ChopParams = .{ .period = per };
        var got: [n]f64 = undefined;
        var want: [n]f64 = undefined;
        const lb = try chop(f64, &h, &l, &c, &got, p);
        const lb2 = try vs.batch(f64, CHOP, p, ins, .{@as([]f64, &want)});
        try std.testing.expectEqual(lb2, lb);
        for (0..n) |i| try std.testing.expect(thp.sameBits(got[i], want[i]));
        const lt = try choptr(f64, &h, &l, &c, &got, p);
        const lt2 = try vs.batch(f64, CHOPTR, p, ins, .{@as([]f64, &want)});
        try std.testing.expectEqual(lt2, lt);
        for (0..n) |i| try std.testing.expect(thp.sameBits(got[i], want[i]));
    }
}

test "ultosc: the f64 batch over the slices equals the core's steps bit for bit (flat stretches, periods)" {
    const thp = @import("testhelp.zig");
    var prng = std.Random.DefaultPrng.init(0x0175);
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
    const ins = .{ .high = @as([]const f64, &h), .low = @as([]const f64, &l), .close = @as([]const f64, &c) };
    const params = [_]UltoscParams{ .{}, .{ .period1 = 1, .period2 = 1, .period3 = 1 }, .{ .period1 = 20, .period2 = 3, .period3 = 9 }, .{ .period1 = 5, .period2 = 50, .period3 = 120 }, .{ .period1 = 5, .period2 = 50, .period3 = 300 } };
    for (params) |p| {
        var got: [n]f64 = undefined;
        var want: [n]f64 = undefined;
        const lb = try ultosc(f64, &h, &l, &c, &got, p);
        const lb2 = try vs.batch(f64, ULTOSC, p, ins, .{@as([]f64, &want)});
        try std.testing.expectEqual(lb2, lb);
        for (0..n) |i| try std.testing.expect(thp.sameBits(got[i], want[i]));
    }
}

test "mfi: the f32 batch is the f64 batch of the f32-rounded input, rounded once (chunk edges, flat and zero-volume stretches)" {
    const thp = @import("testhelp.zig");
    var prng = std.Random.DefaultPrng.init(0x0f32);
    const r = prng.random();
    const n = 700;
    var h32: [n]f32 = undefined;
    var l32: [n]f32 = undefined;
    var c32: [n]f32 = undefined;
    var v32: [n]f32 = undefined;
    var h: [n]f64 = undefined;
    var l: [n]f64 = undefined;
    var c: [n]f64 = undefined;
    var v: [n]f64 = undefined;
    var m: f64 = 50.0;
    for (0..n) |i| {
        // a flat stretch (equal typical prices: no money flow) and a zero-volume stretch, apart
        if (i < 200 or i >= 260) m *= 1.0 + (r.float(f64) - 0.5) * 0.05;
        const hi = m * 1.01;
        const lo = m * 0.99;
        h32[i] = @floatCast(hi);
        l32[i] = @floatCast(lo);
        c32[i] = @floatCast(lo + (hi - lo) * r.float(f64));
        v32[i] = if (i >= 400 and i < 460) 0.0 else @floatCast(1.0 + r.float(f64) * 1000.0);
        if (i >= 200 and i < 260) {
            h32[i] = 50.0;
            l32[i] = 50.0;
            c32[i] = 50.0;
        }
        h[i] = h32[i];
        l[i] = l32[i];
        c[i] = c32[i];
        v[i] = v32[i];
    }
    var got: [n]f32 = undefined;
    var want: [n]f64 = undefined;
    for ([_]usize{ 2, 3, 5, 14, 30, 255 }) |per| {
        for ([_]usize{ n, 300, 3 * per + 2, per + 2 }) |len| {
            if (len > n) continue;
            const p = MfiParams{ .period = per };
            const lb = try mfi(f32, h32[0..len], l32[0..len], c32[0..len], v32[0..len], got[0..len], p);
            const lb2 = try mfi(f64, h[0..len], l[0..len], c[0..len], v[0..len], want[0..len], p);
            try std.testing.expectEqual(lb2, lb);
            // a flat stretch of `per` bars has no money flow: the index is 0, exactly, once its window holds only those bars
            if (@min(len, 260) > 200 + per + 1) for (200 + per + 1..@min(len, 260)) |i| try std.testing.expectEqual(@as(f64, 0.0), want[i]);
            for (0..len) |i| {
                const w: f64 = if (i < lb) std.math.nan(f64) else @as(f64, @as(f32, @floatCast(want[i])));
                try std.testing.expect(thp.sameBits(@as(f64, got[i]), w));
            }
        }
    }
}

test "mom / roc family: the f64 vector batch equals the core's steps bit for bit (zero and NaN priors, periods)" {
    const thp = @import("testhelp.zig");
    var prng = std.Random.DefaultPrng.init(0x0C0C);
    const r = prng.random();
    const n = 203;
    var x: [n]f64 = undefined;
    for (&x, 0..) |*v, i| v.* = switch (i % 23) {
        0 => 0.0,
        7 => -0.0,
        11 => std.math.nan(f64),
        else => (r.float(f64) - 0.3) * 50.0,
    };
    inline for (.{ RocKind.mom, RocKind.roc, RocKind.rocp, RocKind.rocr, RocKind.rocr100 }) |kind| {
        for ([_]usize{ 1, 3, 4, 10, 200, 203, 250 }) |per| {
            var got: [n]f64 = undefined;
            var want: [n]f64 = undefined;
            const p = MomParams{ .period = per };
            const lb = try rocBatch(kind, &x, &got, p);
            const lb2 = try vs.batch(f64, RocCore(kind), p, .{ .x = @as([]const f64, &x) }, .{@as([]f64, &want)});
            try std.testing.expectEqual(lb2, lb);
            for (0..n) |i| try std.testing.expect(thp.sameBits(got[i], want[i]));
        }
    }
}

test "ultosc: the f64 batch equals the core's steps when the series ends flat (scalar lanes of the chunk), and at the ring's edge" {
    const thp = @import("testhelp.zig");
    var prng = std.Random.DefaultPrng.init(0x0175_F1A7);
    const r = prng.random();
    const n_max = 760;
    var h: [n_max]f64 = undefined;
    var l: [n_max]f64 = undefined;
    var c: [n_max]f64 = undefined;
    var m: f64 = 100.0;
    for (0..n_max) |i| {
        m *= 1.0 + (r.float(f64) - 0.5) * 0.04;
        h[i] = m * 1.001;
        l[i] = m * 0.999;
        c[i] = l[i] + (h[i] - l[i]) * r.float(f64);
    }
    const params = [_]UltoscParams{ .{}, .{ .period1 = 1, .period2 = 1, .period3 = 1 }, .{ .period1 = 3, .period2 = 5, .period3 = 9 }, .{ .period1 = 5, .period2 = 50, .period3 = 256 }, .{ .period1 = 5, .period2 = 50, .period3 = 257 }, .{ .period1 = 2, .period2 = 255, .period3 = 258 } };
    // lengths with every remainder of the lane width of four, the last stretch exactly flat (all terms zero)
    for ([_]usize{ 400, 401, 402, 403, 700, 701, 702, 703, 760 }) |n| {
        var hh = h;
        var ll = l;
        var cc = c;
        for (n - 70..n) |i| {
            hh[i] = cc[n - 71];
            ll[i] = cc[n - 71];
            cc[i] = cc[n - 71];
        }
        const ins = .{ .high = @as([]const f64, hh[0..n]), .low = @as([]const f64, ll[0..n]), .close = @as([]const f64, cc[0..n]) };
        for (params) |p| {
            var got: [n_max]f64 = undefined;
            var want: [n_max]f64 = undefined;
            const lb = try ultosc(f64, hh[0..n], ll[0..n], cc[0..n], got[0..n], p);
            const lb2 = try vs.batch(f64, ULTOSC, p, ins, .{@as([]f64, want[0..n])});
            try std.testing.expectEqual(lb2, lb);
            for (0..n) |i| try std.testing.expect(thp.sameBits(got[i], want[i]));
        }
    }
}
