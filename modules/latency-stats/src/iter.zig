// SPDX-License-Identifier: MIT
//! Distribution iterators over a `Histogram`: the recorded slots, fixed-width
//! (linear) and geometric (logarithmic) intervals, and percentile ticks. Each
//! is a plain value with `next()`; none allocates, none can fail, and every
//! argument is total (a nonsense step or base falls back to a default, see
//! each `init`). They borrow the histogram: do not record while iterating.
//!
//! The four are what HdrHistogram's iterators give a user who prints or plots
//! a latency distribution. Interval iterators attribute a counts slot to the
//! interval that contains the slot's smallest value, and stop at the interval
//! holding the largest recorded value, so the counts of all bins add up to
//! `total_count` and the last bin's `cumulative` equals it.

const std = @import("std");
const testing = std.testing;
const Histogram = @import("root.zig").Histogram;

const maxU = std.math.maxInt(u64);

/// One bin of a value iterator. For `Recorded` it is one counts slot
/// (`lowest`..`highest` are the slot's equivalent range); for `Linear` and
/// `Logarithmic` it is the interval `lowest..highest` (inclusive).
pub const Bin = struct {
    lowest: u64,
    highest: u64,
    /// Samples in this bin.
    count: u64,
    /// Samples in this bin and every bin before it.
    cumulative: u64,
};

/// Every non-empty counts slot, smallest value first.
pub const Recorded = struct {
    h: *const Histogram,
    idx: usize = 0,
    cum: u64 = 0,

    pub fn init(h: *const Histogram) Recorded {
        return .{ .h = h };
    }

    pub fn next(self: *Recorded) ?Bin {
        while (self.idx < self.h.counts.len) {
            const i = self.idx;
            self.idx += 1;
            const c = self.h.counts[i];
            if (c == 0) continue;
            self.cum +|= c;
            return .{ .lowest = self.h.slotLowest(i), .highest = self.h.slotHighest(i), .count = c, .cumulative = self.cum };
        }
        return null;
    }
};

/// Shared walk of the interval iterators: consume the slots whose smallest
/// value is `<= hi`.
fn take(h: *const Histogram, idx: *usize, hi: u64) u64 {
    var count: u64 = 0;
    while (idx.* < h.counts.len and h.slotLowest(idx.*) <= hi) : (idx.* += 1) count +|= h.counts[idx.*];
    return count;
}

/// Intervals `[0, step-1]`, `[step, 2*step-1]`, ... up to the one holding the
/// largest recorded value. Empty intervals are yielded (count 0). `step == 0`
/// is treated as 1. `setStep` changes the width while walking.
pub const Linear = struct {
    h: *const Histogram,
    step: u64,
    /// Set by `setStep`, taken over after the next interval.
    later: ?u64 = null,
    lo: u64 = 0,
    idx: usize = 0,
    cum: u64 = 0,
    done: bool,

    pub fn init(h: *const Histogram, step: u64) Linear {
        return .{ .h = h, .step = @max(step, 1), .done = h.total_count == 0 };
    }

    /// Change the width of the intervals, for coarser buckets in the tail.
    /// As HdrHistogram_c 0.12.0 (`hdr_iter_linear_set_value_units_per_bucket`):
    /// the next interval was laid out when the last one was returned and keeps
    /// its width; the ones after it have the new one. 0 is treated as 1.
    pub fn setStep(self: *Linear, step: u64) void {
        self.later = @max(step, 1);
    }

    pub fn next(self: *Linear) ?Bin {
        if (self.done) return null;
        const hi = if (self.lo > maxU - (self.step - 1)) maxU else self.lo + (self.step - 1);
        const c = take(self.h, &self.idx, hi);
        self.cum +|= c;
        const bin: Bin = .{ .lowest = self.lo, .highest = hi, .count = c, .cumulative = self.cum };
        if (hi == maxU or hi >= self.h.max_value) self.done = true else self.lo = hi + 1;
        if (self.later) |s| {
            self.step = s;
            self.later = null;
        }
        return bin;
    }
};

/// Intervals `[0, first-1]`, then each one's upper bound `base` times the
/// previous one's, up to the one holding the largest recorded value.
/// `first == 0` is treated as 1; a `base` that is NaN or below 1.01 as 2.
pub const Logarithmic = struct {
    h: *const Histogram,
    base: f64,
    /// Exclusive upper bound of the next interval.
    upper: f64,
    lo: u64 = 0,
    idx: usize = 0,
    cum: u64 = 0,
    done: bool,

    pub fn init(h: *const Histogram, first: u64, base: f64) Logarithmic {
        return .{
            .h = h,
            .base = if (base >= 1.01) base else 2.0,
            .upper = @floatFromInt(@max(first, 1)),
            .done = h.total_count == 0,
        };
    }

    pub fn next(self: *Logarithmic) ?Bin {
        if (self.done) return null;
        var hi: u64 = if (self.upper >= 18446744073709551616.0) maxU else @as(u64, @intFromFloat(self.upper)) -| 1;
        if (hi < self.lo) hi = self.lo; // a base too close to 1 for the float to grow
        const c = take(self.h, &self.idx, hi);
        self.cum +|= c;
        const bin: Bin = .{ .lowest = self.lo, .highest = hi, .count = c, .cumulative = self.cum };
        if (hi == maxU or hi >= self.h.max_value) self.done = true else {
            self.lo = hi + 1;
            self.upper *= self.base;
        }
        return bin;
    }
};

/// One tick of `Percentiles`.
pub const Tick = struct {
    /// The percentile asked for (the last tick says exactly 100).
    percentile: f64,
    /// The highest equivalent value, at percentile 0 too (where
    /// `valueAtPercentile(0)` gives the lowest).
    value: u64,
    /// Samples at or below `value`'s slot.
    cumulative: u64,
};

/// Percentile ticks `0, s, 2s, ...` with the step halving at each halving of
/// the distance to 100 (`ticks_per_half_distance` ticks between 0 and 50,
/// between 50 and 75, ...), ending with a tick at 100. Walks the counts once.
/// `ticks_per_half_distance == 0` is treated as 1.
pub const Percentiles = struct {
    h: *const Histogram,
    ticks: f64,
    p: f64 = 0,
    idx: usize = 0,
    cum: u64 = 0,
    done: bool,

    pub fn init(h: *const Histogram, ticks_per_half_distance: u32) Percentiles {
        return .{ .h = h, .ticks = @floatFromInt(@max(ticks_per_half_distance, 1)), .done = h.total_count == 0 };
    }

    pub fn next(self: *Percentiles) ?Tick {
        if (self.done) return null;
        const target = self.h.rankAtPercentile(self.p);
        while (self.cum < target and self.idx < self.h.counts.len) {
            self.cum +|= self.h.counts[self.idx];
            self.idx += 1;
        }
        const last = self.cum >= self.h.total_count;
        const tick: Tick = .{
            .percentile = if (last) 100 else self.p,
            .value = self.h.slotHighest(self.idx -| 1),
            .cumulative = self.cum,
        };
        if (last) {
            self.done = true;
        } else {
            const to_go = 100.0 - self.p;
            const half_dist = std.math.pow(f64, 2, @floor(std.math.log2(100.0 / to_go)) + 1);
            const np = self.p + 100.0 / (self.ticks * half_dist);
            // A step below the float's resolution near 100 (huge totals) would
            // repeat this tick for ever: jump to the end instead.
            self.p = if (np > self.p and np < 100) np else 100;
        }
        return tick;
    }
};

// ── tests ────────────────────────────────────────────────────────────────────

fn ramp(gpa: std.mem.Allocator) !Histogram {
    var h = try Histogram.init(gpa, .{ .highest = 1_000_000, .sigfigs = 3 });
    for (1..1001) |v| h.record(v);
    return h;
}

test "recorded: every non-empty slot once, counts add up" {
    var h = try ramp(testing.allocator);
    defer h.deinit();
    var it = h.recorded();
    var n: u64 = 0;
    var prev_hi: u64 = 0;
    var last: Bin = undefined;
    while (it.next()) |b| {
        try testing.expect(b.lowest > prev_hi or n == 0);
        prev_hi = b.highest;
        n += b.count;
        try testing.expectEqual(n, b.cumulative);
        last = b;
    }
    try testing.expectEqual(@as(u64, 1000), n);
    try testing.expectEqual(@as(u64, 1000), last.cumulative);
    try testing.expectEqual(@as(u64, 1000), last.highest);
}

test "linear: exact ramp splits into equal tenths, last bin ends the walk" {
    var h = try ramp(testing.allocator);
    defer h.deinit();
    var it = h.linear(100);
    var bins: usize = 0;
    while (it.next()) |b| : (bins += 1) {
        // [0,99] holds 1..99, then 100 each, [1000,1099] holds the 1000.
        const want: u64 = if (bins == 0) 99 else if (bins == 10) 1 else 100;
        try testing.expectEqual(want, b.count);
        try testing.expectEqual(@as(u64, bins) * 100, b.lowest);
    }
    try testing.expectEqual(@as(usize, 11), bins);
    try testing.expect(it.next() == null);
}

test "linear setStep: the laid-out interval keeps its width, as in HdrHistogram_c" {
    // HdrHistogram_c 0.12.0, test_linear_iter_set_value_units_per_bucket: values
    // 1..100000, step 100, set to 1000 after the second interval; the
    // boundaries are 100, 200, 300, 1300, 2300.
    var h = try Histogram.init(testing.allocator, .{ .highest = 1000000 });
    defer h.deinit();
    var v: u64 = 1;
    while (v <= 100000) : (v += 1) h.record(v);
    var it = h.linear(100);
    const ends = [_]u64{ 100, 200, 300, 1300, 2300 };
    var steps: usize = 0;
    var total: u64 = 0;
    while (it.next()) |b| : (steps += 1) {
        total += b.count;
        if (steps < ends.len) try testing.expectEqual(ends[steps] - 1, b.highest);
        if (steps == 1) it.setStep(1000);
    }
    try testing.expectEqual(@as(u64, 100000), total);

    // Before the first interval, and twice between two: the last call wins, 0 is 1.
    var early = h.linear(10);
    early.setStep(50);
    early.setStep(0);
    try testing.expectEqual(@as(u64, 9), early.next().?.highest);
    try testing.expectEqual(@as(u64, 10), early.next().?.highest);
    try testing.expectEqual(@as(u64, 11), early.next().?.highest);
}

test "linear step 0 behaves as 1; empty histogram yields nothing" {
    var h = try Histogram.init(testing.allocator, .{ .highest = 1000 });
    defer h.deinit();
    var e = h.linear(5);
    try testing.expect(e.next() == null);
    h.record(3);
    var it = h.linear(0);
    var total: u64 = 0;
    var bins: usize = 0;
    while (it.next()) |b| : (bins += 1) total += b.count;
    try testing.expectEqual(@as(u64, 1), total);
    try testing.expectEqual(@as(usize, 4), bins); // [0],[1],[2],[3]
}

test "logarithmic: doubling intervals, all samples, total ends at the last bin" {
    var h = try ramp(testing.allocator);
    defer h.deinit();
    var it = h.logarithmic(10, 2.0);
    var total: u64 = 0;
    var want_hi: u64 = 9;
    var last_cum: u64 = 0;
    while (it.next()) |b| {
        total += b.count;
        last_cum = b.cumulative;
        if (b.highest < 1000) {
            try testing.expectEqual(want_hi, b.highest);
            want_hi = (want_hi + 1) * 2 - 1;
        }
    }
    try testing.expectEqual(@as(u64, 1000), total);
    try testing.expectEqual(@as(u64, 1000), last_cum);
    // Nonsense base / first fall back; huge ranges still terminate by max.
    var odd = h.logarithmic(0, std.math.nan(f64));
    var n: usize = 0;
    while (odd.next()) |_| n += 1;
    try testing.expect(n > 1 and n < 64);
}

test "percentiles: ticks are monotone, end at 100, value matches valueAtPercentile" {
    var h = try ramp(testing.allocator);
    defer h.deinit();
    var it = h.percentiles(5);
    var prev: f64 = -1;
    var prev_v: u64 = 0;
    var n: usize = 0;
    var last: Tick = undefined;
    while (it.next()) |t| : (n += 1) {
        try testing.expect(t.percentile > prev);
        try testing.expect(t.value >= prev_v);
        if (t.percentile < 100) try testing.expectEqual(h.valueAtPercentile(t.percentile), t.value);
        prev = t.percentile;
        prev_v = t.value;
        last = t;
    }
    try testing.expectEqual(@as(f64, 100), last.percentile);
    try testing.expectEqual(@as(u64, 1000), last.cumulative);
    try testing.expectEqual(h.valueAtPercentile(100), last.value);
    try testing.expect(n > 10 and n < 200);
}

test "percentiles: huge totals terminate (float step below resolution)" {
    var h = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer h.deinit();
    h.recordCount(5, maxU / 2);
    h.recordCount(900, maxU / 4);
    var it = h.percentiles(1000);
    var n: usize = 0;
    while (it.next()) |_| {
        n += 1;
        try testing.expect(n < 100_000);
    }
    try testing.expect(n > 10);
}

// ── tests added by the whole-module mutation run (2026-12) ───────────────────

test "recorded: a wide slot reports its own lowest and highest" {
    // lowest 1000 at 3 figures: 512-wide slots, 1500 is in [1024, 1535]
    var h = try Histogram.init(testing.allocator, .{ .lowest = 1000, .highest = 1_000_000 });
    defer h.deinit();
    h.record(1500);
    var it = h.recorded();
    const b = it.next().?;
    try testing.expectEqual(@as(u64, 1024), b.lowest);
    try testing.expectEqual(@as(u64, 1535), b.highest);
    try testing.expectEqual(@as(u64, 1), b.count);
    try testing.expectEqual(@as(u64, 1), b.cumulative);
    try testing.expect(it.next() == null);
}

test "linear: cumulative is the running total of the bins" {
    var h = try ramp(testing.allocator);
    defer h.deinit();
    var it = h.linear(100);
    var run: u64 = 0;
    while (it.next()) |b| {
        run += b.count;
        try testing.expectEqual(run, b.cumulative);
    }
    try testing.expectEqual(@as(u64, 1000), run);
}

test "logarithmic: exact bin bounds, fallbacks, and the bin that ends at the maximum" {
    var h = try ramp(testing.allocator);
    defer h.deinit();
    // [0,9] [10,19] [20,39] [40,79] [80,159] [160,319] [320,639] [640,1279]
    const highs = [_]u64{ 9, 19, 39, 79, 159, 319, 639, 1279 };
    var it = h.logarithmic(10, 2.0);
    var prev_hi: u64 = 0;
    for (highs, 0..) |hi, i| {
        const b = it.next().?;
        try testing.expectEqual(hi, b.highest);
        try testing.expectEqual(if (i == 0) @as(u64, 0) else prev_hi + 1, b.lowest);
        prev_hi = hi;
    }
    try testing.expect(it.next() == null);
    // a base that is not usable (NaN, below 1.01) behaves as 2
    var odd = h.logarithmic(10, 0.5);
    for (highs[0..3]) |hi| try testing.expectEqual(hi, odd.next().?.highest);
    // 1.01 itself is a usable base: [0,999] then [1000,1009] holds the maximum
    var fine = h.logarithmic(1000, 1.01);
    try testing.expectEqual(@as(u64, 999), fine.next().?.highest);
    try testing.expectEqual(@as(u64, 1009), fine.next().?.highest);
    try testing.expect(fine.next() == null);
    // the interval whose upper bound is exactly the maximum is the last one
    var exact = h.logarithmic(1001, 2.0);
    const only = exact.next().?;
    try testing.expectEqual(@as(u64, 1000), only.highest);
    try testing.expectEqual(@as(u64, 1000), only.count);
    try testing.expect(exact.next() == null);
}

test "percentiles: one tick per half distance is 0, 50, 75, 87.5, ...; zero means one" {
    var h = try ramp(testing.allocator);
    defer h.deinit();
    const want = [_]f64{ 0, 50, 75, 87.5, 93.75, 96.875 };
    var it = h.percentiles(1);
    for (want) |p| {
        const t = it.next().?;
        try testing.expectEqual(p, t.percentile);
        try testing.expectEqual(h.valueAtPercentile(p), t.value);
    }
    var one = h.percentiles(1);
    var zero = h.percentiles(0);
    while (one.next()) |a| {
        const b = zero.next().?;
        try testing.expectEqual(a.percentile, b.percentile);
        try testing.expectEqual(a.value, b.value);
        try testing.expectEqual(a.cumulative, b.cumulative);
    }
    try testing.expect(zero.next() == null);
}

test "percentiles: one tick per half distance over a huge total still ends" {
    var h = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer h.deinit();
    h.recordCount(5, maxU / 2);
    h.recordCount(900, maxU / 4);
    var it = h.percentiles(1);
    var n: usize = 0;
    var last: Tick = undefined;
    while (it.next()) |t| {
        n += 1;
        last = t;
        try testing.expect(n < 1000);
    }
    try testing.expectEqual(@as(f64, 100), last.percentile);
}

test "percentiles: every ticks-per-half-distance over a huge total ends" {
    var h = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer h.deinit();
    h.recordCount(5, maxU / 2);
    h.recordCount(900, maxU / 4);
    for (1..41) |ticks| {
        var it = h.percentiles(@intCast(ticks));
        var n: usize = 0;
        while (it.next()) |_| {
            n += 1;
            try testing.expect(n < 6000);
        }
    }
}

test "percentiles: a step below the float's resolution near 100 jumps to the end instead of repeating the tick" {
    // 10^18 samples, 10^6 of them in the upper slot. Resumed at p = 99.99999999 with a
    // huge ticks-per-half-distance, the next step (about 6e-18) is below half an ulp of p,
    // so `p + step == p`: the walk must go to 100 and end there.
    var h = try Histogram.init(testing.allocator, .{ .highest = 1_000_000, .sigfigs = 3 });
    defer h.deinit();
    const total: u64 = 1_000_000_000_000_000_000;
    h.recordCount(5, total - 1_000_000);
    h.recordCount(1000, 1_000_000);
    var it: Percentiles = .{ .h = &h, .ticks = 1e9, .p = 99.99999999, .done = false };
    const first = it.next().?;
    try testing.expectEqual(@as(f64, 99.99999999), first.percentile);
    try testing.expectEqual(total - 1_000_000, first.cumulative);
    const second = it.next().?;
    try testing.expectEqual(@as(f64, 100), second.percentile);
    try testing.expectEqual(total, second.cumulative);
    try testing.expect(it.next() == null);
}
