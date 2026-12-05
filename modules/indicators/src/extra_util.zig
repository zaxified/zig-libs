// SPDX-License-Identifier: MIT
//! Utility vectors beyond TA-Lib, the set tulipindicators ships next to its indicators:
//! ABS, ROUND, TRUNC, TODEG, TORAD (element-wise, like the math transforms), LAG, DECAY,
//! EDECAY (a series shifted / a decaying maximum) and CROSSOVER, CROSSANY (two series
//! crossing). The definitions are tulipindicators' (`abs.c`, `lag.c`, `decay.c`,
//! `edecay.c`, `crossover.c`, `crossany.c`, replayed against the frozen tulipindicators
//! 0.9.1 answers in `extra_oracle_test.zig`):
//!
//!   - ABS, TRUNC, TODEG (`x * 180 / pi`), TORAD (`x * pi / 180`): lookback 0. ROUND is tulip's
//!     `floor(x + 0.5)` (halves go up: -2.5 -> -2, 2.5 -> 3; the C library's `round`, halves away
//!     from zero, differs on negative halves; `0.49999999999999994 + 0.5` rounds to 1 as in tulip).
//!   - LAG(p): `out[i] = in[i - p]`, lookback `p`.
//!   - DECAY(p): `out[i] = max(in[i], out[i-1] - 1/p)`, EDECAY(p): `max(in[i], out[i-1] * (p-1)/p)`;
//!     the first output is the first input (lookback 0), a NaN input never wins the
//!     comparison and a NaN output stays (as in the C).
//!   - CROSSOVER: 1 where `a` crossed above `b` on this bar (`a[i] > b[i]` and `a[i-1] <= b[i-1]`),
//!     CROSSANY: 1 where either series crossed the other; 0 otherwise, lookback 1. The
//!     flag is a float (1.0 / 0.0) like tulip's, so the output slice is a `T` slice with a NaN lead.

const std = @import("std");
const core = @import("core.zig");
const K = @import("vs_kit.zig");
const X = @import("xkit.zig");
const th = @import("testhelp.zig");
const Error = core.Error;
const pf = core.pf;

// ── element-wise ────────────────────────────────────────────────────────────

fn absFn(b: K.X(f64)) f64 {
    return @abs(b.x);
}
fn roundFn(b: K.X(f64)) f64 {
    return @floor(b.x + 0.5);
}
fn truncFn(b: K.X(f64)) f64 {
    return @trunc(b.x);
}
fn todegFn(b: K.X(f64)) f64 {
    return b.x * (180.0 / std.math.pi);
}
fn toradFn(b: K.X(f64)) f64 {
    return b.x * (std.math.pi / 180.0);
}

pub const AbsCore = K.PureCore(K.X, absFn);
pub const RoundCore = K.PureCore(K.X, roundFn);
pub const TruncCore = K.PureCore(K.X, truncFn);
pub const TodegCore = K.PureCore(K.X, todegFn);
pub const ToradCore = K.PureCore(K.X, toradFn);

fn Pure(comptime C: type) type {
    return struct {
        pub fn lookback() usize {
            return 0;
        }
        pub fn run(comptime T: type, in: []const T, out: []T) Error!usize {
            return K.batch(T, C, .{}, .{ .x = in }, .{out});
        }
        pub fn Stream(comptime T: type) type {
            return K.SingleStream(T, C);
        }
    };
}

pub const absLookback = Pure(AbsCore).lookback;
pub const abs = Pure(AbsCore).run;
pub const AbsStream = Pure(AbsCore).Stream;
pub const roundLookback = Pure(RoundCore).lookback;
pub const round = Pure(RoundCore).run;
pub const RoundStream = Pure(RoundCore).Stream;
pub const truncLookback = Pure(TruncCore).lookback;
pub const trunc = Pure(TruncCore).run;
pub const TruncStream = Pure(TruncCore).Stream;
pub const todegLookback = Pure(TodegCore).lookback;
pub const todeg = Pure(TodegCore).run;
pub const TodegStream = Pure(TodegCore).Stream;
pub const toradLookback = Pure(ToradCore).lookback;
pub const torad = Pure(ToradCore).run;
pub const ToradStream = Pure(ToradCore).Stream;

// ── LAG / DECAY / EDECAY ────────────────────────────────────────────────────

pub const LagParams = struct { period: usize = 1 };
pub const DecayParams = struct { period: usize = 5 };
pub const EdecayParams = DecayParams;

const LagImpl = struct {
    pub const Params = LagParams;
    pub const State = struct {};
    pub const windowed = true;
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
    pub fn step(_: *State, p: Params, src: anytype, n: usize, _: K.X(f64)) ?f64 {
        if (n < p.period) return null;
        return src.at(n - p.period).x;
    }
};
pub const LagCore = X.Core(K.X, LagImpl);

const DecayState = struct { prev: f64 = 0.0 };

fn DecayImpl(comptime exponential: bool) type {
    return struct {
        pub const Params = DecayParams;
        pub const State = DecayState;
        pub const windowed = false;
        pub fn validate(p: Params) Error!void {
            try core.checkPeriod(p.period, 1);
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
            if (n == 0) {
                s.prev = b.x;
                return b.x;
            }
            const d = if (exponential) s.prev * ((pf(p.period) - 1.0) / pf(p.period)) else s.prev - 1.0 / pf(p.period);
            s.prev = if (b.x > d) b.x else d;
            return s.prev;
        }
    };
}
pub const DecayCore = X.Core(K.X, DecayImpl(false));
pub const EdecayCore = X.Core(K.X, DecayImpl(true));

pub fn lagLookback(p: LagParams) Error!usize {
    try LagCore.validate(p);
    return LagCore.lookback(p);
}
pub fn lag(comptime T: type, in: []const T, out: []T, p: LagParams) Error!usize {
    return K.batch(T, LagCore, p, .{ .x = in }, .{out});
}
pub fn LagStream(comptime T: type) type {
    return K.SingleStream(T, LagCore);
}
pub fn decayLookback(p: DecayParams) Error!usize {
    try DecayCore.validate(p);
    return DecayCore.lookback(p);
}
pub fn decay(comptime T: type, in: []const T, out: []T, p: DecayParams) Error!usize {
    return K.batch(T, DecayCore, p, .{ .x = in }, .{out});
}
pub fn DecayStream(comptime T: type) type {
    return K.SingleStream(T, DecayCore);
}
pub fn edecayLookback(p: EdecayParams) Error!usize {
    try EdecayCore.validate(p);
    return EdecayCore.lookback(p);
}
pub fn edecay(comptime T: type, in: []const T, out: []T, p: EdecayParams) Error!usize {
    return K.batch(T, EdecayCore, p, .{ .x = in }, .{out});
}
pub fn EdecayStream(comptime T: type) type {
    return K.SingleStream(T, EdecayCore);
}

// ── CROSSOVER / CROSSANY ────────────────────────────────────────────────────

const NoParams = struct {};

fn CrossImpl(comptime any: bool) type {
    return struct {
        pub const Params = NoParams;
        pub const State = struct {};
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
        pub fn step(_: *State, _: Params, src: anytype, n: usize, b: K.Xy(f64)) ?f64 {
            if (n < 1) return null;
            const q = src.at(n - 1);
            const up = b.x > b.y and q.x <= q.y;
            const down = b.x < b.y and q.x >= q.y;
            return if (up or (any and down)) 1.0 else 0.0;
        }
    };
}
pub const CrossoverCore = X.Core(K.Xy, CrossImpl(false));
pub const CrossanyCore = X.Core(K.Xy, CrossImpl(true));

pub fn crossoverLookback() usize {
    return 1;
}
pub fn crossover(comptime T: type, a: []const T, b: []const T, out: []T) Error!usize {
    return K.batch(T, CrossoverCore, .{}, .{ .x = a, .y = b }, .{out});
}
pub fn CrossoverStream(comptime T: type) type {
    return K.Stream(T, CrossoverCore);
}
pub fn crossanyLookback() usize {
    return 1;
}
pub fn crossany(comptime T: type, a: []const T, b: []const T, out: []T) Error!usize {
    return K.batch(T, CrossanyCore, .{}, .{ .x = a, .y = b }, .{out});
}
pub fn CrossanyStream(comptime T: type) type {
    return K.Stream(T, CrossanyCore);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

// KATs are hand-computed from the definitions above (labelled: no foreign run).

test "abs, round, trunc, todeg, torad: hand values" {
    const in = [_]f64{ -2.5, -0.4, 0.0, 0.5, 2.5, 180.0 };
    var out: [6]f64 = undefined;
    try testing.expectEqual(@as(usize, 0), try abs(f64, &in, &out));
    try testing.expectEqualSlices(f64, &.{ 2.5, 0.4, 0.0, 0.5, 2.5, 180.0 }, &out);
    _ = try round(f64, &in, &out);
    try testing.expectEqualSlices(f64, &.{ -2.0, 0.0, 0.0, 1.0, 3.0, 180.0 }, &out); // floor(x + 0.5): halves go up (tulip)
    try testing.expect(!std.math.signbit(out[1])); // floor(-0.4 + 0.5) = 0.0
    _ = try trunc(f64, &in, &out);
    try testing.expectEqualSlices(f64, &.{ -2.0, 0.0, 0.0, 0.0, 2.0, 180.0 }, &out);
    _ = try todeg(f64, &[_]f64{ std.math.pi, std.math.pi / 2.0 }, out[0..2]);
    try testing.expectApproxEqRel(@as(f64, 180.0), out[0], 1e-15);
    try testing.expectApproxEqRel(@as(f64, 90.0), out[1], 1e-15);
    _ = try torad(f64, &[_]f64{ 180.0, 90.0 }, out[0..2]);
    try testing.expectApproxEqRel(std.math.pi, out[0], 1e-15);
    try testing.expectApproxEqRel(std.math.pi / 2.0, out[1], 1e-15);
    try testing.expectError(error.BadParam, abs(f64, &in, out[0..3]));
}

test "lag: hand vector, lookback, BadParam" {
    const in = [_]f64{ 1, 2, 3, 4, 5 };
    var out: [5]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try lag(f64, &in, &out, .{ .period = 2 }));
    try testing.expect(std.math.isNan(out[0]) and std.math.isNan(out[1]));
    try testing.expectEqualSlices(f64, &.{ 1, 2, 3 }, out[2..]);
    try testing.expectError(error.BadParam, lag(f64, &in, &out, .{ .period = 0 }));
    try testing.expectEqual(@as(usize, 2), try lagLookback(.{ .period = 2 }));
}

test "decay and edecay: hand vectors" {
    // decay(5): out = max(in, prev - 0.2)
    const in = [_]f64{ 1.0, 0.0, 0.0, 0.0, 3.0, 0.0 };
    var out: [6]f64 = undefined;
    try testing.expectEqual(@as(usize, 0), try decay(f64, &in, &out, .{ .period = 5 }));
    const want = [_]f64{ 1.0, 0.8, 0.8 - 0.2, 0.8 - 0.2 - 0.2, 3.0, 2.8 };
    for (want, out) |w, o| try testing.expectApproxEqAbs(w, o, 1e-15);
    // edecay(4): out = max(in, prev * 0.75)
    _ = try edecay(f64, &[_]f64{ 8.0, 0.0, 0.0, 10.0, 0.0 }, out[0..5], .{ .period = 4 });
    for ([_]f64{ 8.0, 6.0, 4.5, 10.0, 7.5 }, out[0..5]) |w, o| try testing.expectApproxEqAbs(w, o, 1e-15);
}

test "crossover and crossany: hand vector" {
    const a = [_]f64{ 1, 2, 3, 3, 2, 1, 1 };
    const b = [_]f64{ 2, 2, 2, 3, 3, 3, 1 };
    var out: [7]f64 = undefined;
    try testing.expectEqual(@as(usize, 1), try crossover(f64, &a, &b, &out));
    try testing.expect(std.math.isNan(out[0]));
    // bar 1: 2 > 2 false; bar 2: 3 > 2 and 2 <= 2 -> up; bar 3: 3 > 3 false
    try testing.expectEqualSlices(f64, &.{ 0, 1, 0, 0, 0, 0 }, out[1..]);
    _ = try crossany(f64, &a, &b, &out);
    // bar 4: 2 < 3 and a[3] = 3 >= b[3] = 3 -> down; bar 6: equal, no cross
    try testing.expectEqualSlices(f64, &.{ 0, 1, 0, 1, 0, 0 }, out[1..]);
}

test "util cores: batch == stream, peek == update" {
    var xs: [60]f64 = undefined;
    th.walk(&xs, 5);
    var ys: [60]f64 = undefined;
    th.walk(&ys, 6);
    try K.checkCore(AbsCore, .{}, .{ .x = &xs });
    try K.checkCore(RoundCore, .{}, .{ .x = &xs });
    try K.checkCore(LagCore, .{ .period = 7 }, .{ .x = &xs });
    try K.checkCore(DecayCore, .{ .period = 9 }, .{ .x = &xs });
    try K.checkCore(EdecayCore, .{ .period = 9 }, .{ .x = &xs });
    try K.checkCore(CrossoverCore, .{}, .{ .x = &xs, .y = &ys });
    try K.checkCore(CrossanyCore, .{}, .{ .x = &xs, .y = &ys });
}

test "decay and edecay: a period of 0 is refused (the step would divide by it)" {
    try testing.expectError(error.BadParam, decayLookback(.{ .period = 0 }));
    try testing.expectError(error.BadParam, edecayLookback(.{ .period = 0 }));
    try testing.expectEqual(@as(usize, 0), try decayLookback(.{ .period = 1 }));
}
