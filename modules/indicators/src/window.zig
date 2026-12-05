// SPDX-License-Identifier: MIT
//! Rolling SUM, MAX and MIN over a window, ported from TA-Lib 0.8.3
//! (`ta_SUM.c`, `ta_MAX.c`, `ta_MIN.c`; BSD-3, see NOTICE). The window extreme
//! core is also what STOCH reads its highest high and lowest low from.

const std = @import("std");
const core = @import("core.zig");
const smooth = @import("smooth.zig");
const Error = core.Error;
const pf = core.pf;
const th = @import("testhelp.zig");

pub const WindowParams = struct { period: usize = 30 };
pub const SumParams = WindowParams;
pub const MaxParams = WindowParams;
pub const MinParams = WindowParams;

// ── SUM ─────────────────────────────────────────────────────────────────────

pub const SumCore = struct {
    p: usize,
    n: usize = 0,
    sum: f64 = 0.0,

    pub fn validate(p: WindowParams) Error!void {
        try core.checkPeriod(p.period, 2);
    }
    pub fn ringLen(p: WindowParams) usize {
        return p.period;
    }
    pub fn lookback(p: WindowParams) usize {
        return p.period - 1;
    }
    pub fn init(p: WindowParams) Error!SumCore {
        try validate(p);
        return .{ .p = p.period };
    }
    pub fn step(self: *SumCore, src: anytype, x: f64) ?f64 {
        const n = self.n;
        self.n += 1;
        self.sum += x;
        if (n + 1 < self.p) return null;
        const t = self.sum;
        self.sum -= src.at(n + 1 - self.p);
        return t;
    }
};

pub fn sumLookback(p: SumParams) Error!usize {
    try SumCore.validate(p);
    return SumCore.lookback(p);
}
pub fn sum(comptime T: type, in: []const T, out: []T, p: SumParams) Error!usize {
    return smooth.batch1(T, SumCore, in, out, p);
}
pub fn SumStream(comptime T: type) type {
    return smooth.Stream1(T, SumParams, SumCore);
}

// ── MAX / MIN ───────────────────────────────────────────────────────────────

/// The extreme of the last `period` bars. Tracks the index of the current
/// extreme and rescans the window only when it leaves it (TA_MAX / TA_MIN's
/// classic algorithm; ties keep the newest bar).
pub fn ExtCore(comptime is_max: bool) type {
    return struct {
        const Self = @This();
        p: usize,
        n: usize = 0,
        idx: ?usize = null,
        val: f64 = 0.0,

        pub fn validate(p: WindowParams) Error!void {
            try core.checkPeriod(p.period, 2);
        }
        pub fn ringLen(p: WindowParams) usize {
            return p.period;
        }
        pub fn lookback(p: WindowParams) usize {
            return p.period - 1;
        }
        pub fn init(p: WindowParams) Error!Self {
            try validate(p);
            return .{ .p = p.period };
        }
        /// The window-extreme update shared with STOCH; `period >= 1`.
        pub fn initAny(period: usize) Self {
            return .{ .p = period };
        }
        inline fn better(a: f64, b: f64) bool {
            return if (is_max) a > b else a < b;
        }
        inline fn betterEq(a: f64, b: f64) bool {
            return if (is_max) a >= b else a <= b;
        }
        pub fn step(self: *Self, src: anytype, x: f64) ?f64 {
            const n = self.n;
            self.n += 1;
            if (n + 1 < self.p) return null;
            const trailing = n + 1 - self.p;
            if (self.idx == null or self.idx.? < trailing) {
                var idx = trailing;
                var val = src.at(trailing);
                var i = trailing;
                while (i < n) {
                    i += 1;
                    const t = src.at(i);
                    if (better(t, val)) {
                        idx = i;
                        val = t;
                    }
                }
                self.idx = idx;
                self.val = val;
            } else if (betterEq(x, self.val)) {
                self.idx = n;
                self.val = x;
            }
            return self.val;
        }
        /// `step` over the bars `n..` of a slice once the output has started
        /// (`n + 1 >= p`), as one inlined update per bar: the same rescan and the
        /// same tie rule, the index kept as `idx + 1` (0 = none) in a register.
        pub const Run = struct {
            p: usize,
            idx1: usize,
            val: f64,
            pub fn of(c: *const Self) Run {
                return .{ .p = c.p, .idx1 = if (c.idx) |v| v + 1 else 0, .val = c.val };
            }
            pub fn store(r: Run, c: *Self, n: usize) void {
                c.n = n;
                c.idx = if (r.idx1 == 0) null else r.idx1 - 1;
                c.val = r.val;
            }
            pub inline fn bar(r: *Run, comptime T: type, xs: []const T, n: usize) f64 {
                const trailing = n + 1 - r.p;
                const x: f64 = xs[n];
                if (r.idx1 <= trailing) {
                    var idx = trailing;
                    var val: f64 = xs[trailing];
                    var i = trailing;
                    while (i < n) {
                        i += 1;
                        const t: f64 = xs[i];
                        // Selects, not a branch: whether the next bar beats the running extremum is a coin flip.
                        const gt = better(t, val);
                        idx = if (gt) i else idx;
                        val = if (gt) t else val;
                    }
                    r.idx1 = idx + 1;
                    r.val = val;
                } else {
                    const be = betterEq(x, r.val);
                    r.idx1 = if (be) n + 1 else r.idx1;
                    r.val = if (be) x else r.val;
                }
                return r.val;
            }
        };
    };
}

pub const MaxCore = ExtCore(true);
pub const MinCore = ExtCore(false);

/// TA-Lib 0.8.3's batch MAX / MIN: a Van Herk / Gil-Werman block scan (ta_MAX.c), reproduced
/// operation for operation, because it decides ties differently from the streaming automaton
/// of `ExtCore`: only the sign of an equal pair 0.0 / -0.0 (and where a NaN shows) can tell them apart.
/// Blocks are `period` bars; the output at a block's last bar is the block's suffix extremum
/// (scanned backward, a strict comparison, so the LATER of equal values stays); the other outputs
/// combine the suffix extremum of the older block's remainder with the running prefix extremum of the
/// newer block (scanned forward, strict, the EARLIEST stays), the suffix side winning a tie. TA-Lib keeps
/// two scratch arrays; here the suffix extrema of a block are parked in the output slots that block is
/// about to fill (`out[b + period - 1 + m]`), each read once before it is overwritten, so nothing is allocated.
/// `out` must not alias `in`. The streaming types still run `ExtCore` (TA-Lib's streaming tier does too).
pub fn extBatch(comptime T: type, comptime is_max: bool, in: []const T, out: []T, p: WindowParams) Error!usize {
    core.checkFloat(T);
    try core.checkPeriod(p.period, 2);
    try core.checkLen(in.len, &.{out.len});
    const per = p.period;
    const n = in.len;
    const lb = per - 1;
    const nan = std.math.nan(T);
    for (out[0..@min(lb, n)]) |*o| o.* = nan;
    var b: usize = 0; // block start; the block is [b, b + per - 1]
    if (per <= block_cap) {
        // The same scan with the suffix extrema in a small stack array (TA-Lib's own scratch) instead of parked in `out`:
        // every output slot is written once, and the series is not read and rewritten as a whole.
        var suf: [block_cap]f64 = undefined;
        while (b + per <= n) : (b += per) {
            const first = b + per - 1;
            var ext: f64 = in[first];
            suf[per - 1] = ext;
            var m = per - 1;
            while (m > 0) {
                m -= 1;
                const t: f64 = in[b + m];
                if (if (is_max) t > ext else t < ext) ext = t;
                suf[m] = ext;
            }
            out[first] = core.to(T, suf[0]);
            const next = b + per;
            if (next >= n) break;
            const avail = @min(per - 1, n - next);
            var pre: f64 = in[next];
            if (avail >= 1) {
                const sv = suf[1];
                out[first + 1] = core.to(T, if (if (is_max) pre > sv else pre < sv) pre else sv);
            }
            var j: usize = 2;
            while (j <= avail) : (j += 1) {
                const t: f64 = in[next + j - 1];
                if (if (is_max) t > pre else t < pre) pre = t;
                const sv = suf[j];
                out[first + j] = core.to(T, if (if (is_max) pre > sv else pre < sv) pre else sv);
            }
        }
        return lb;
    }
    while (b + per <= n) : (b += per) {
        const first = b + per - 1; // output slot of suf[0]
        var ext = in[first];
        if (first + per - 1 < n) out[first + per - 1] = ext;
        var m = per - 1;
        while (m > 0) {
            m -= 1;
            const t = in[b + m];
            if (if (is_max) t > ext else t < ext) ext = t;
            if (first + m < n) out[first + m] = ext;
        }
        // out[first] now holds suf[0]: the block's own output. The rest combine with the next block's prefix.
        const next = b + per;
        if (next >= n) break;
        const avail = @min(per - 1, n - next);
        var pre = in[next];
        var j: usize = 1;
        while (j <= avail) : (j += 1) {
            if (j > 1) {
                const t = in[next + j - 1];
                if (if (is_max) t > pre else t < pre) pre = t;
            }
            const slot = &out[first + j];
            if (if (is_max) pre > slot.* else pre < slot.*) slot.* = pre;
        }
    }
    return lb;
}

/// The longest period `hiLoBlocks` serves; its two suffix arrays live on the stack (4 KiB). TA-Lib keeps 30 on
/// its stack and allocates past that; the batch functions that use the kernel take no allocator, so a longer
/// period runs the caller's automaton instead (same values except where a NaN or a 0.0 / -0.0 tie shows).
pub const block_cap: usize = 256;

/// TA-Lib 0.8.3's batch window extrema over a highs and a lows series at once — the block scan of `ta_MIDPOINT.c`,
/// `ta_MIDPRICE.c` and `ta_WILLR.c`, the two-series form of `extBatch` with the same tie rule (the block suffix,
/// scanned backward with a strict comparison, wins a tie against the next block's prefix). Calls
/// `sink.put(k, highest, lowest)` for every bar `k >= per - 1` in increasing order, the highest of `hs[k + 1 - per
/// .. k]` and the lowest of `ls[...]` (pass one series twice for MIDPOINT). Returns false and calls nothing when
/// `per > block_cap`. Amortized two comparisons per bar and series, no rescans, no allocation.
pub fn hiLoBlocks(comptime T: type, hs: []const T, ls: []const T, per: usize, sink: anytype) bool {
    if (per == 0) return false;
    return hiLoBlocksFrom(T, hs, ls, per, per - 1, sink);
}

/// `hiLoBlocks` with the first output at bar `from >= per - 1` and the blocks aligned on `from + 1 - per`, as
/// TA-Lib aligns them when a caller asks for a later start (ICHIMOKU's three MIDPRICE calls start at the longest
/// lookback): bars before `from` are not reported.
pub fn hiLoBlocksFrom(comptime T: type, hs: []const T, ls: []const T, per: usize, from: usize, sink: anytype) bool {
    if (per > block_cap or per == 0 or from + 1 < per) return false;
    var suf_h: [block_cap]f64 = undefined;
    var suf_l: [block_cap]f64 = undefined;
    const n = @min(hs.len, ls.len);
    var b: usize = from + 1 - per; // block start; the block is [b, b + per - 1]
    while (b + per <= n) : (b += per) {
        const first = b + per - 1;
        var h: f64 = hs[first];
        var l: f64 = ls[first];
        suf_h[per - 1] = h;
        suf_l[per - 1] = l;
        var i = per - 1;
        while (i > 0) {
            i -= 1;
            const xh: f64 = hs[b + i];
            const xl: f64 = ls[b + i];
            if (xh > h) h = xh;
            if (xl < l) l = xl;
            suf_h[i] = h;
            suf_l[i] = l;
        }
        sink.put(first, h, l);
        // The windows ending in the next block: this block's suffix from `m` on, that block's prefix up to `m - 1`.
        const next = b + per;
        if (next >= n) break;
        const avail = @min(per - 1, n - next);
        var ph: f64 = hs[next];
        var pl: f64 = ls[next];
        var m: usize = 1;
        while (m <= avail) : (m += 1) {
            if (m > 1) {
                const xh: f64 = hs[next + m - 1];
                const xl: f64 = ls[next + m - 1];
                if (xh > ph) ph = xh;
                if (xl < pl) pl = xl;
            }
            var hh = suf_h[m];
            if (ph > hh) hh = ph;
            var ll = suf_l[m];
            if (pl < ll) ll = pl;
            sink.put(first + m, hh, ll);
        }
    }
    return true;
}

pub fn maxLookback(p: MaxParams) Error!usize {
    try MaxCore.validate(p);
    return MaxCore.lookback(p);
}
pub fn max(comptime T: type, in: []const T, out: []T, p: MaxParams) Error!usize {
    return extBatch(T, true, in, out, p);
}
pub fn MaxStream(comptime T: type) type {
    return smooth.Stream1(T, MaxParams, MaxCore);
}
pub fn minLookback(p: MinParams) Error!usize {
    try MinCore.validate(p);
    return MinCore.lookback(p);
}
pub fn min(comptime T: type, in: []const T, out: []T, p: MinParams) Error!usize {
    return extBatch(T, false, in, out, p);
}
pub fn MinStream(comptime T: type) type {
    return smooth.Stream1(T, MinParams, MinCore);
}

// ── vector rolling extrema (batch fast paths) ───────────────────────────────

/// `dst[i] = best(src[i], src[i + off])` for every `i < dst.len`: a compare-select, one
/// `maxpd` / `minpd` (no NaN fix-up; the callers' values are never NaN). A tie takes the
/// newer `src[i + off]`.
fn joinExt(comptime is_max: bool, dst: []f64, src: []const f64, off: usize) void {
    const V = @Vector(4, f64);
    var i: usize = 0;
    while (i + 4 <= dst.len) : (i += 4) {
        const a: V = src[i..][0..4].*;
        const b: V = src[i + off ..][0..4].*;
        dst[i..][0..4].* = if (is_max) @select(f64, a > b, a, b) else @select(f64, a < b, a, b);
    }
    while (i < dst.len) : (i += 1) {
        const a = src[i];
        const b = src[i + off];
        dst[i] = if (is_max) (if (a > b) a else b) else (if (a < b) a else b);
    }
}

/// `r[k]` = the extremum (max if `is_max`) of `x[k .. k + w]` for every `k < r.len`
/// (`x.len == r.len + w - 1`; `u`, `v` scratch of at least `x.len`), by doubling: level `s`
/// holds the extrema of `s` consecutive values, and a window of `w` joins two overlapping
/// level-`s` windows (`s` the largest power of two <= `w`), about `log2(w) + 1` vector
/// passes. FOR VALUES WHOSE TIES ARE EQUAL BITS ONLY (no NaN, no zero of either sign mixed
/// with the other): then an extremum is one exact value, and this is bit for bit what any
/// other window scan (van Herk blocks, a deque, a rescan) answers.
pub fn rollExt(comptime is_max: bool, x: []const f64, w: usize, r: []f64, u: []f64, v: []f64) void {
    std.debug.assert(w >= 1 and x.len + 1 == r.len + w);
    var src: []const f64 = x;
    var s: usize = 1;
    var flip = false;
    while (2 * s <= w) : (s *= 2) {
        // Level `s` has `x.len - s + 1` valid values, level `2s` one window of `s` fewer.
        const dst = (if (flip) v else u)[0 .. x.len + 1 - 2 * s];
        joinExt(is_max, dst, src, s);
        src = dst;
        flip = !flip;
    }
    joinExt(is_max, r, src, w - s);
}

/// Whether every value of `xs` is finite and not zero (so `rollExt` may scan it).
/// Branch-free: `x - x` is 0 for a finite `x`, NaN otherwise; the least `|x|` is above 0
/// exactly when no value is a zero.
pub fn allFiniteNonzero(xs: []const f64) bool {
    const V = @Vector(4, f64);
    var acc: V = @splat(0.0);
    var least: V = @splat(std.math.inf(f64));
    var i: usize = 0;
    while (i + 4 <= xs.len) : (i += 4) {
        const x: V = xs[i..][0..4].*;
        acc += x - x;
        const a = @abs(x);
        least = @select(f64, a < least, a, least);
    }
    var s = @reduce(.Add, acc);
    var m = @reduce(.Min, least);
    while (i < xs.len) : (i += 1) {
        s += xs[i] - xs[i];
        m = @min(m, @abs(xs[i]));
    }
    return s == 0.0 and m > 0.0;
}

test "rollExt equals a window rescan, every width, both kinds" {
    var prng = std.Random.DefaultPrng.init(7);
    const r = prng.random();
    var x: [300]f64 = undefined;
    for (&x) |*e| e.* = r.float(f64) * 2.0 - 1.0 + 0.001;
    var got: [300]f64 = undefined;
    var u: [300]f64 = undefined;
    var v: [300]f64 = undefined;
    for (1..70) |w| {
        const m = x.len + 1 - w;
        rollExt(true, &x, w, got[0..m], &u, &v);
        for (0..m) |k| try std.testing.expectEqual(std.mem.max(f64, x[k .. k + w]), got[k]);
        rollExt(false, &x, w, got[0..m], &u, &v);
        for (0..m) |k| try std.testing.expectEqual(std.mem.min(f64, x[k .. k + w]), got[k]);
    }
    try std.testing.expect(allFiniteNonzero(&x));
    x[123] = 0.0;
    try std.testing.expect(!allFiniteNonzero(&x));
    x[123] = std.math.nan(f64);
    try std.testing.expect(!allFiniteNonzero(&x));
    x[123] = -std.math.inf(f64);
    try std.testing.expect(!allFiniteNonzero(&x));
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "sum hand-checked vector" {
    // period 3 over 1 2 3 4 5: 6, 9, 12 (running sum 1,3,6 -> 6; 6-1+4 = 9; 9-2+5 = 12).
    const in = [_]f64{ 1, 2, 3, 4, 5 };
    var out: [5]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try sum(f64, &in, &out, .{ .period = 3 }));
    try testing.expect(std.math.isNan(out[1]));
    try testing.expectEqual(@as(f64, 6), out[2]);
    try testing.expectEqual(@as(f64, 9), out[3]);
    try testing.expectEqual(@as(f64, 12), out[4]);
}

test "max and min hand-checked vector" {
    // period 3 over 5 1 4 2 8 3: windows (5,1,4) (1,4,2) (4,2,8) (2,8,3).
    // The max of the first window is 5 at bar 0; at bar 3 it has left, so the
    // window is rescanned: (1,4,2) -> 4; bar 4: 8 >= 4 -> 8; bar 5: 8 is still inside -> 8.
    const in = [_]f64{ 5, 1, 4, 2, 8, 3 };
    var hi: [6]f64 = undefined;
    var lo: [6]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try max(f64, &in, &hi, .{ .period = 3 }));
    try testing.expectEqual(@as(usize, 2), try min(f64, &in, &lo, .{ .period = 3 }));
    try testing.expectEqualSlices(f64, &.{ 5, 4, 8, 8 }, hi[2..]);
    try testing.expectEqualSlices(f64, &.{ 1, 1, 2, 2 }, lo[2..]);
}

test "window: BadParam, period 2 minimum" {
    const in = [_]f64{ 1, 2, 3 };
    var out: [3]f64 = undefined;
    try testing.expectError(error.BadParam, sum(f64, &in, &out, .{ .period = 1 }));
    try testing.expectError(error.BadParam, max(f64, &in, &out, .{ .period = 1 }));
    try testing.expectError(error.BadParam, min(f64, &in, &out, .{ .period = 100001 }));
    try testing.expectError(error.BadParam, sumLookback(.{ .period = 0 }));
    try testing.expectError(error.BadParam, max(f64, &in, out[0..2], .{ .period = 2 }));
    try testing.expectEqual(@as(usize, 1), try maxLookback(.{ .period = 2 }));
}

test "window: batch == streaming, lookback == leading NaN, matches naive scan, f32" {
    var xs: [400]f64 = undefined;
    th.walk(&xs, 21);
    try th.checkOne(SumParams, SumStream, sum, sumLookback, &xs, .{ .period = 10 });
    try th.checkOne(MaxParams, MaxStream, max, maxLookback, &xs, .{ .period = 10 });
    try th.checkOne(MinParams, MinStream, min, minLookback, &xs, .{ .period = 10 });
    try th.checkOne(MaxParams, MaxStream, max, maxLookback, &xs, .{ .period = 2 });
    var hi: [400]f64 = undefined;
    var lo: [400]f64 = undefined;
    _ = try max(f64, &xs, &hi, .{ .period = 7 });
    _ = try min(f64, &xs, &lo, .{ .period = 7 });
    for (6..400) |i| {
        var h = xs[i];
        var l = xs[i];
        for (xs[i - 6 .. i + 1]) |v| {
            h = @max(h, v);
            l = @min(l, v);
        }
        try testing.expectEqual(h, hi[i]);
        try testing.expectEqual(l, lo[i]);
    }
    var f32s: [50]f32 = undefined;
    for (&f32s, xs[0..50]) |*d, s| d.* = @floatCast(s);
    var o32: [50]f32 = undefined;
    try testing.expectEqual(@as(usize, 4), try sum(f32, &f32s, &o32, .{ .period = 5 }));
    try testing.expectEqual(@as(usize, 4), try max(f32, &f32s, &o32, .{ .period = 5 }));
    try testing.expectEqual(@as(usize, 4), try min(f32, &f32s, &o32, .{ .period = 5 }));
}

test "sum: a NaN poisons the running sum" {
    const nan = std.math.nan(f64);
    const in = [_]f64{ 1, 2, nan, 4, 5, 6 };
    var out: [6]f64 = undefined;
    _ = try sum(f64, &in, &out, .{ .period = 2 });
    try testing.expectEqual(@as(f64, 3), out[1]);
    for (out[2..]) |v| try testing.expect(std.math.isNan(v));
}

test "max/min with NaN: a NaN never wins a comparison; the batch block scan and the streaming automaton show it at different bars" {
    const nan = std.math.nan(f64);
    // max, period 3 over 1 2 NaN 0 0 0, BATCH (TA-Lib's block scan, by reading of ta_MAX.c; the oracle has no NaN inputs):
    //  block [1 2 NaN] scanned backward starts at NaN and nothing beats it: out[2] NaN, and the
    //  suffix NaN stays in the combined outputs 3 and 4; block [0 0 0] gives out[5] = 0.
    const a = [_]f64{ 1, 2, nan, 0, 0, 0 };
    var out: [6]f64 = undefined;
    _ = try max(f64, &a, &out, .{ .period = 3 });
    try testing.expect(std.math.isNan(out[2]));
    try testing.expect(std.math.isNan(out[3]));
    try testing.expect(std.math.isNan(out[4]));
    try testing.expectEqual(@as(f64, 0), out[5]);
    // min, period 3 over 5 4 NaN 9 9 9: NaN, NaN, NaN, 9
    const b = [_]f64{ 5, 4, nan, 9, 9, 9 };
    _ = try min(f64, &b, &out, .{ .period = 3 });
    try testing.expect(std.math.isNan(out[2]));
    try testing.expect(std.math.isNan(out[3]));
    try testing.expect(std.math.isNan(out[4]));
    try testing.expectEqual(@as(f64, 9), out[5]);
    // STREAMING (the automaton): max over 1 2 NaN 0 0 0:
    //  bar 2 rescan (1,2,NaN): 1 -> 2, NaN > 2 false -> 2; bar 3: 0 >= 2 false -> 2;
    //  bar 4: the max (bar 1) left, rescan (NaN,0,0): starts at NaN, 0 > NaN false -> NaN;
    //  bar 5: NaN's index left, rescan (0,0,0) -> 0.
    var sbuf: [3]f64 = undefined;
    var s = try MaxStream(f64).init(.{ .period = 3 }, &sbuf);
    var got: [6]?f64 = undefined;
    for (a, &got) |x, *g| g.* = s.update(x);
    try testing.expectEqual(@as(f64, 2), got[2].?);
    try testing.expectEqual(@as(f64, 2), got[3].?);
    try testing.expect(std.math.isNan(got[4].?));
    try testing.expectEqual(@as(f64, 0), got[5].?);
}

test "max/min batch is TA-Lib's block scan; the streaming automaton decides ties differently (0.0 vs -0.0)" {
    const nz = -0.0;
    // Batch, max, period 3 over -2 -0 -1 +0 -0 (block [0..2], then the next block's prefix):
    //  out[2] = suffix max of the block, the later of equals stays: -0 (from -2, -0, -1)
    //  out[3] = combine(suf[1] = -0, pre = +0): the prefix must be strictly greater to win: -0
    //  out[4] = combine(suf[2] = -1, pre = max(+0, -0) with the earlier staying = +0): +0
    const a = [_]f64{ -2, nz, -1, 0.0, nz };
    var out: [5]f64 = undefined;
    _ = try max(f64, &a, &out, .{ .period = 3 });
    try testing.expect(std.math.signbit(out[2]) and out[2] == 0);
    try testing.expect(std.math.signbit(out[3]) and out[3] == 0);
    try testing.expect(!std.math.signbit(out[4]) and out[4] == 0);
    // Batch, min, period 3 over 2 +0 1 -0 +0: out[2] = suf[0] = min(2, +0, 1) = +0;
    //  out[3] = combine(suf[1] = +0 (min of +0, 1), pre = -0): -0 < +0 is false: +0; out[4] = combine(suf[2] = 1, pre = -0 (the earlier of -0, +0)): -0.
    const b = [_]f64{ 2, 0.0, 1, nz, 0.0 };
    _ = try min(f64, &b, &out, .{ .period = 3 });
    try testing.expect(!std.math.signbit(out[2]) and out[2] == 0);
    try testing.expect(!std.math.signbit(out[3]) and out[3] == 0);
    try testing.expect(std.math.signbit(out[4]) and out[4] == 0);
    // Streaming: a rescan keeps the OLDEST of equal values, an incremental update the NEWEST.
    //  max, period 3 over -2 -0 -1 +0 -0: bar 2 rescan -> -0; bar 3: +0 >= -0 -> +0; bar 4: -0 >= +0 -> -0.
    var sbuf: [3]f64 = undefined;
    var s = try MaxStream(f64).init(.{ .period = 3 }, &sbuf);
    var got: [5]?f64 = undefined;
    for (a, &got) |x, *g| g.* = s.update(x);
    try testing.expect(std.math.signbit(got[2].?));
    try testing.expect(!std.math.signbit(got[3].?));
    try testing.expect(std.math.signbit(got[4].?));
}

test "hiLoBlocks: every window's highest and lowest, across block edges and short tails, against a naive scan" {
    var prng = std.Random.DefaultPrng.init(0x9e3779b97f4a7c15);
    const rnd = prng.random();
    var hs: [300]f64 = undefined;
    var ls: [300]f64 = undefined;
    const Sink = struct {
        hi: []f64,
        lo: []f64,
        seen: []bool,
        last: *usize,
        pub fn put(s: @This(), k: usize, h: f64, l: f64) void {
            // Strictly increasing, each bar once.
            std.debug.assert(s.last.* == std.math.maxInt(usize) or k == s.last.* + 1);
            s.last.* = k;
            s.hi[k] = h;
            s.lo[k] = l;
            s.seen[k] = true;
        }
    };
    var hi: [300]f64 = undefined;
    var lo: [300]f64 = undefined;
    var seen: [300]bool = undefined;
    for (0..400) |_| {
        const n = rnd.intRangeAtMost(usize, 0, 300);
        const per = rnd.intRangeAtMost(usize, 1, 40);
        // Few distinct values, so ties are common.
        for (hs[0..n], ls[0..n]) |*h, *l| {
            h.* = @floatFromInt(rnd.intRangeAtMost(i32, -4, 4));
            l.* = @floatFromInt(rnd.intRangeAtMost(i32, -4, 4));
        }
        @memset(&seen, false);
        var last: usize = std.math.maxInt(usize);
        try testing.expect(hiLoBlocks(f64, hs[0..n], ls[0..n], per, Sink{ .hi = &hi, .lo = &lo, .seen = &seen, .last = &last }));
        for (0..n) |k| {
            try testing.expectEqual(k + 1 >= per, seen[k]);
            if (k + 1 < per) continue;
            var eh = hs[k + 1 - per];
            var el = ls[k + 1 - per];
            for (k + 1 - per..k + 1) |j| {
                eh = @max(eh, hs[j]);
                el = @min(el, ls[j]);
            }
            try testing.expectEqual(eh, hi[k]);
            try testing.expectEqual(el, lo[k]);
        }
    }
    // Past the stack scratch it declines and calls nothing.
    const Never = struct {
        pub fn put(_: @This(), _: usize, _: f64, _: f64) void {
            unreachable;
        }
    };
    try testing.expect(!hiLoBlocks(f64, hs[0..0], ls[0..0], block_cap + 1, Never{}));
}

test "midpoint / midprice / willr / ichimoku batch (block scan) equal the stream on both sides of block_cap" {
    var prng = std.Random.DefaultPrng.init(42);
    const rnd = prng.random();
    const n = 700;
    var h: [n]f64 = undefined;
    var l: [n]f64 = undefined;
    var c: [n]f64 = undefined;
    var x: f64 = 100;
    for (&h, &l, &c) |*hh, *ll, *cc| {
        x += (rnd.float(f64) - 0.5);
        hh.* = x + rnd.float(f64);
        ll.* = x - rnd.float(f64);
        cc.* = x;
    }
    const ind = @import("root.zig");
    var out: [n]f64 = undefined;
    var buf: [4 * 302]f64 = undefined;
    for ([_]usize{ 2, 3, 14, 30, 255, 256, 257, 300 }) |per| {
        _ = try ind.midpoint(f64, &c, &out, .{ .period = per });
        var s1 = try ind.MidpointStream(f64).init(.{ .period = per }, &buf);
        for (c, out) |v, o| try expectSameOpt(o, s1.update(v));
        _ = try ind.midprice(f64, &h, &l, &out, .{ .period = per });
        var s2 = try ind.MidpriceStream(f64).init(.{ .period = per }, &buf);
        for (h, l, out) |hh, ll, o| try expectSameOpt(o, s2.update(.{ .high = hh, .low = ll }));
        _ = try ind.willr(f64, &h, &l, &c, &out, .{ .period = per });
        var s3 = try ind.WillrStream(f64).init(.{ .period = per }, &buf);
        for (h, l, c, out) |hh, ll, cc, o| try expectSameOpt(o, s3.update(.{ .high = hh, .low = ll, .close = cc }));
        // MFI: the batch's stack ring of flows (period <= 256) against the stream's recomputed flows.
        var v: [n]f64 = undefined;
        for (&v, 0..) |*vv, j| vv.* = 1000.0 + @as(f64, @floatFromInt(j % 17));
        _ = try ind.mfi(f64, &h, &l, &c, &v, &out, .{ .period = per });
        var s5 = try ind.MfiStream(f64).init(.{ .period = per }, &buf);
        for (h, l, c, v, out) |hh, ll, cc, vv, o| try expectSameOpt(o, s5.update(.{ .high = hh, .low = ll, .close = cc, .volume = vv }));
        // ICHIMOKU: the shorter periods' blocks are aligned on the longest lookback, not on bar 0.
        const ip = ind.IchimokuParams{ .tenkan = @max(2, per / 3), .kijun = @max(2, per / 2), .senkou_b = per };
        var t: [n]f64 = undefined;
        var k: [n]f64 = undefined;
        var a: [n]f64 = undefined;
        var sb: [n]f64 = undefined;
        _ = try ind.ichimoku(f64, &h, &l, &t, &k, &a, &sb, ip);
        var s4 = try ind.IchimokuStream(f64).init(ip, &buf);
        for (h, l, 0..) |hh, ll, j| {
            if (s4.update(.{ .high = hh, .low = ll })) |r| {
                try testing.expectEqual(@as(u64, @bitCast(r.tenkan)), @as(u64, @bitCast(t[j])));
                try testing.expectEqual(@as(u64, @bitCast(r.kijun)), @as(u64, @bitCast(k[j])));
                try testing.expectEqual(@as(u64, @bitCast(r.senkou_a)), @as(u64, @bitCast(a[j])));
                try testing.expectEqual(@as(u64, @bitCast(r.senkou_b)), @as(u64, @bitCast(sb[j])));
            } else try testing.expect(std.math.isNan(t[j]) and std.math.isNan(k[j]) and std.math.isNan(a[j]) and std.math.isNan(sb[j]));
        }
    }
}

fn expectSameOpt(batch: f64, stream: ?f64) !void {
    if (stream) |v| {
        try testing.expectEqual(@as(u64, @bitCast(v)), @as(u64, @bitCast(batch)));
    } else try testing.expect(std.math.isNan(batch));
}

// ── delta mutation audit 2026-11-16: tests the first schemata run asked for ──

const Capture = struct {
    hi: []f64,
    lo: []f64,
    pub fn put(s: @This(), k: usize, h: f64, l: f64) void {
        s.hi[k] = h;
        s.lo[k] = l;
    }
};

fn expectZeros(got: []const f64, signs: []const bool) !void {
    for (got, signs) |g, neg| {
        try testing.expectEqual(@as(f64, 0.0), g);
        try testing.expectEqual(neg, std.math.signbit(g));
    }
}

test "hiLoBlocks: a 0.0 / -0.0 tie goes the way TA-Lib's block scan sends it" {
    const nz: f64 = -0.0;
    var hi: [8]f64 = undefined;
    var lo: [8]f64 = undefined;
    const sink = Capture{ .hi = &hi, .lo = &lo };
    // The suffix is scanned backward with a strict compare: the later bar of a block keeps a tie; at the join the
    // suffix keeps it against the next block's prefix.
    const h1 = [_]f64{ nz, 0.0, nz, 0.0 };
    const l1 = [_]f64{ 0.0, nz, 0.0, nz };
    try testing.expect(hiLoBlocks(f64, &h1, &l1, 2, sink));
    try expectZeros(hi[1..4], &.{ false, false, false });
    try expectZeros(lo[1..4], &.{ true, true, true });
    // The prefix of the next block is scanned forward with a strict compare: the first bar keeps a tie.
    const h2 = [_]f64{ -5, -5, -5, 0.0, nz };
    const l2 = [_]f64{ 5, 5, 5, nz, 0.0 };
    try testing.expect(hiLoBlocks(f64, &h2, &l2, 3, sink));
    try expectZeros(hi[3..5], &.{ false, false });
    try expectZeros(lo[3..5], &.{ true, true });
}

test "hiLoBlocksFrom and hiLoBlocks decline what they cannot serve, and serve the longest period" {
    const Never = struct {
        pub fn put(_: @This(), _: usize, _: f64, _: f64) void {
            unreachable;
        }
    };
    var h: [300]f64 = undefined;
    for (&h, 0..) |*x, i| x.* = @floatFromInt(i % 7);
    try testing.expect(!hiLoBlocks(f64, &h, &h, 0, Never{}));
    try testing.expect(!hiLoBlocksFrom(f64, &h, &h, 0, 5, Never{}));
    try testing.expect(!hiLoBlocksFrom(f64, &h, &h, 5, 3, Never{})); // starts before the first full window
    var hi: [300]f64 = undefined;
    var lo: [300]f64 = undefined;
    // Exactly block_cap bars of period: served, one window (bar 255) and its 44 successors.
    try testing.expect(hiLoBlocks(f64, &h, &h, block_cap, Capture{ .hi = &hi, .lo = &lo }));
    try testing.expectEqual(@as(f64, 6.0), hi[block_cap - 1]);
    try testing.expectEqual(@as(f64, 0.0), lo[299]);
    // Unequal series: the shorter one bounds the outputs.
    var hi2: [10]f64 = undefined;
    var lo2: [10]f64 = undefined;
    try testing.expect(hiLoBlocks(f64, h[0..10], h[0..7], 3, Capture{ .hi = &hi2, .lo = &lo2 }));
    try testing.expectEqual(@as(f64, 6.0), hi2[6]); // bars 4..6 hold 4, 5, 6; only seven bars exist
    try testing.expectEqual(@as(f64, 4.0), lo2[6]);
}

test "block-scan batches on inputs shorter than the lookback: all NaN, the lookback returned; period 1 is refused where it is" {
    const ind = @import("root.zig");
    var h: [12]f64 = undefined;
    var l: [12]f64 = undefined;
    var c: [12]f64 = undefined;
    for (&h, &l, &c, 0..) |*hh, *ll, *cc, i| {
        cc.* = 10.0 + @as(f64, @floatFromInt(i));
        hh.* = cc.* + 1.0;
        ll.* = cc.* - 1.0;
    }
    var o1: [12]f64 = undefined;
    var o2: [12]f64 = undefined;
    var o3: [12]f64 = undefined;
    var o4: [12]f64 = undefined;
    for (0..12) |n| {
        for ([_]usize{ 2, 3, 5, 9 }) |per| {
            @memset(&o1, 0.5);
            const lb = try ind.midpoint(f64, c[0..n], o1[0..n], .{ .period = per });
            try testing.expectEqual(per - 1, lb);
            for (o1[0..@min(lb, n)]) |v| try testing.expect(std.math.isNan(v));
            _ = try ind.midprice(f64, h[0..n], l[0..n], o1[0..n], .{ .period = per });
            for (o1[0..@min(lb, n)]) |v| try testing.expect(std.math.isNan(v));
            _ = try ind.willr(f64, h[0..n], l[0..n], c[0..n], o1[0..n], .{ .period = per });
            for (o1[0..@min(lb, n)]) |v| try testing.expect(std.math.isNan(v));
            const ip = ind.IchimokuParams{ .tenkan = 2, .kijun = per, .senkou_b = per + 1 };
            const ilb = try ind.ichimoku(f64, h[0..n], l[0..n], o1[0..n], o2[0..n], o3[0..n], o4[0..n], ip);
            try testing.expectEqual(per, ilb);
            for ([_][]f64{ o1[0..n], o2[0..n], o3[0..n], o4[0..n] }) |o| for (o[0..@min(ilb, n)]) |v| try testing.expect(std.math.isNan(v));
        }
    }
    try testing.expectError(error.BadParam, ind.willr(f64, &h, &l, &c, &o1, .{ .period = 1 }));
    try testing.expectError(error.BadParam, ind.mfi(f64, &h, &l, &c, &c, &o1, .{ .period = 1 }));
}

test "hma on every short length equals the stream; mfi around its ring threshold and on money-free windows" {
    const ind = @import("root.zig");
    var prng = std.Random.DefaultPrng.init(7);
    const rnd = prng.random();
    var x: [60]f64 = undefined;
    var hh: [60]f64 = undefined;
    var ll: [60]f64 = undefined;
    var v: [60]f64 = undefined;
    for (&x, &hh, &ll, &v) |*a, *b, *cc, *d| {
        a.* = 100.0 + rnd.float(f64) * 5.0;
        b.* = a.* + rnd.float(f64);
        cc.* = a.* - rnd.float(f64);
        d.* = 100.0 + rnd.float(f64) * 900.0;
    }
    var out: [60]f64 = undefined;
    var buf: [4 * 302]f64 = undefined;
    for (0..60) |n| {
        _ = try ind.hma(f64, x[0..n], out[0..n], .{ .period = 9 });
        var s = try ind.HmaStream(f64).init(.{ .period = 9 }, &buf);
        for (x[0..n], out[0..n]) |a, o| try expectSameOpt(o, s.update(a));
        for ([_]usize{ 2, 3, 5 }) |per| {
            _ = try ind.mfi(f64, hh[0..n], ll[0..n], x[0..n], v[0..n], out[0..n], .{ .period = per });
            var m = try ind.MfiStream(f64).init(.{ .period = per }, &buf);
            for (hh[0..n], ll[0..n], x[0..n], v[0..n], out[0..n]) |a, b, cc, d, o| try expectSameOpt(o, m.update(.{ .high = a, .low = b, .close = cc, .volume = d }));
        }
    }
    // A bar whose price moved by less than TA-Lib's epsilon carries no money flow (up or down), so the window
    // holds the one real flow only: all of it up.
    var p3 = [_]f64{ 100.0, 110.0, 110.0 - 1e-13 };
    var one = [_]f64{ 1000.0, 1000.0, 1000.0 };
    var o3: [3]f64 = undefined;
    _ = try ind.mfi(f64, &p3, &p3, &p3, &one, &o3, .{ .period = 2 });
    try testing.expectEqual(@as(f64, 100.0), o3[2]);
    // Money-free bars (an unmoved price) end a window's flows: p of them in a row zero the sums, whatever rounding
    // residue the sliding left in them. These flows leave 1.45e-11 behind.
    const px = [_]f64{ 100.0, 126.2, 126.7, 126.7, 126.7 };
    const vol = [_]f64{ 1.0, 500.4, 748.7, 1.0, 1.0 };
    var o5: [5]f64 = undefined;
    _ = try ind.mfi(f64, &px, &px, &px, &vol, &o5, .{ .period = 2 });
    try testing.expectEqual(@as(f64, 0.0), o5[4]);
    var m5 = try ind.MfiStream(f64).init(.{ .period = 2 }, &buf);
    var last: ?f64 = null;
    for (px, vol) |a, d| last = m5.update(.{ .high = a, .low = a, .close = a, .volume = d });
    try testing.expectEqual(@as(?f64, 0.0), last);
    // A NaN volume on a bar between two zero prices (a * volume is NaN, but no price moved) adds nothing.
    const pz = [_]f64{ 100.0, 110.0, 120.0, 0.0, 0.0 };
    const vz = [_]f64{ 1.0, 1.0, 1.0, 1.0, std.math.nan(f64) };
    var oz: [5]f64 = undefined;
    _ = try ind.mfi(f64, &pz, &pz, &pz, &vz, &oz, .{ .period = 3 });
    try testing.expectEqual(@as(f64, 100.0), oz[4]);
}

test "allFiniteNonzero: the scalar tail (length not a multiple of 4) is checked too" {
    try std.testing.expect(allFiniteNonzero(&[_]f64{ 1, 2, 3, 4, 5, 6, 7 }));
    try std.testing.expect(allFiniteNonzero(&[_]f64{ -1, 2, -3 }));
    try std.testing.expect(!allFiniteNonzero(&[_]f64{ 1, 2, 3, 4, 0 }));
    try std.testing.expect(!allFiniteNonzero(&[_]f64{ 1, 2, 3, 4, 5, -0.0 }));
    try std.testing.expect(!allFiniteNonzero(&[_]f64{ 1, 2, 3, 4, 5, std.math.inf(f64) }));
    try std.testing.expect(!allFiniteNonzero(&[_]f64{ 1, 2, 3, 4, std.math.nan(f64), 6, 7 }));
    try std.testing.expect(!allFiniteNonzero(&[_]f64{ 0, 1, 2 }));
}

test "extBatch: periods at and above the stack block cap (256) equal a window rescan" {
    var prng = std.Random.DefaultPrng.init(0x256);
    const r = prng.random();
    var x: [1700]f64 = undefined;
    for (&x) |*e| e.* = r.float(f64) * 10.0 - 5.0;
    var got: [1700]f64 = undefined;
    for ([_]usize{ 255, 256, 257, 300, 513 }) |per| {
        for ([_]usize{ x.len, 3 * per + 7, 2 * per }) |len| {
            const lb = try max(f64, x[0..len], got[0..len], .{ .period = per });
            try std.testing.expectEqual(per - 1, lb);
            for (lb..len) |i| try std.testing.expectEqual(std.mem.max(f64, x[i + 1 - per .. i + 1]), got[i]);
            _ = try min(f64, x[0..len], got[0..len], .{ .period = per });
            for (lb..len) |i| try std.testing.expectEqual(std.mem.min(f64, x[i + 1 - per .. i + 1]), got[i]);
        }
    }
}
