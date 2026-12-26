// SPDX-License-Identifier: MIT
//! `PackedHistogram`: the distribution of `Histogram` in memory that grows
//! with the number of populated slots instead of the configured range, for a
//! program that keeps thousands of histograms with a few distinct values each.
//!
//! Storage is one allocation: the indices of the populated slots, ascending,
//! then their counts, all of one width (1, 2, 4 or 8 bytes) that grows when a
//! count needs it. A record is a binary search; the first record of a slot
//! also moves everything behind it, so filling `n` slots in random order costs
//! O(n^2) moves. A histogram that ends up populated is better dense.
//!
//! Invariants: `idx` strictly ascending and below `slots`; no stored count is
//! 0; the counts add up to `total_count`, which never passes `maxInt(u64)`;
//! `cap` is even, so the counts (at `cap * 4`) are aligned for any width.

const std = @import("std");
const root = @import("root.zig");
const iter = @import("iter.zig");
const rank = @import("rank.zig");
const Histogram = root.Histogram;
const maxU = std.math.maxInt(u64);

const Width = enum(u8) {
    w1 = 1,
    w2 = 2,
    w4 = 4,
    w8 = 8,

    fn of(count: u64) Width {
        if (count <= std.math.maxInt(u8)) return .w1;
        if (count <= std.math.maxInt(u16)) return .w2;
        if (count <= std.math.maxInt(u32)) return .w4;
        return .w8;
    }
    fn widest(a: Width, b: Width) Width {
        return if (@backingInt(a) >= @backingInt(b)) a else b;
    }
    fn Int(comptime w: Width) type {
        return switch (w) {
            .w1 => u8,
            .w2 => u16,
            .w4 => u32,
            .w8 => u64,
        };
    }
};

fn storageLen(cap: usize, width: Width) usize {
    return cap * (@sizeOf(u32) + @backingInt(width));
}

/// Sparse twin of `Histogram`: same options, same slots, same clamping and
/// saturation, and every query it has gives the same answer. What differs is
/// that recording can need memory. A call that returns `error.OutOfMemory`
/// has changed nothing.
///
/// It has no coordinated-omission correction (it would populate every slot
/// below the value) and only the `recorded` iterator; `toHistogram` gives the
/// dense form for the rest. Single-owner, like `Histogram`.
pub const PackedHistogram = struct {
    gpa: std.mem.Allocator,
    /// `cap` indices, then `cap` counts of `width` bytes.
    storage: [*]align(8) u8,
    total_count: u64,
    /// Exact smallest / largest recorded (clamped) values; sentinel when empty.
    min_value: u64,
    max_value: u64,
    lowest: u64,
    highest: u64,
    /// Populated slots, and how many fit in `storage`.
    len: u32,
    cap: u32,
    /// Slots of the dense histogram of this configuration.
    slots: u32,
    /// Position of the last recorded slot: a guess, checked before its use.
    last: u32,
    sigfigs: u8,
    unit_magnitude: u6,
    sub_bucket_count_magnitude: u6,
    width: Width,

    pub const InitError = error{InvalidConfig};
    pub const MergeError = error{ IncompatibleConfig, OutOfMemory };

    /// An empty histogram for `[opts.lowest, opts.highest]`. Allocates
    /// nothing; same `error.InvalidConfig` as `Histogram.init`.
    pub fn init(gpa: std.mem.Allocator, opts: root.HistogramOptions) InitError!PackedHistogram {
        const slots = try Histogram.countsLen(opts);
        return .{
            .gpa = gpa,
            .storage = undefined, // nothing while `cap` is 0
            .total_count = 0,
            .min_value = maxU,
            .max_value = 0,
            .lowest = opts.lowest,
            .highest = opts.highest,
            .len = 0,
            .cap = 0,
            .slots = @intCast(slots), // at most ~6.3 million
            .last = 0,
            .sigfigs = opts.sigfigs,
            .unit_magnitude = @intCast(std.math.log2_int(u64, opts.lowest)),
            .sub_bucket_count_magnitude = Histogram.subBucketMagnitude(opts.sigfigs),
            .width = .w1,
        };
    }

    pub fn deinit(self: *PackedHistogram) void {
        self.free();
        self.* = undefined;
    }

    /// A dense histogram of this configuration to ask about slots: its
    /// `counts` has the right length and must not be read.
    fn shape(self: *const PackedHistogram) Histogram {
        const sub_count = @as(u64, 1) << self.sub_bucket_count_magnitude;
        const half: usize = @intCast(sub_count / 2);
        return .{
            .gpa = undefined,
            .counts = @as([*]u64, undefined)[0..self.slots],
            .total_count = self.total_count,
            .min_value = self.min_value,
            .max_value = self.max_value,
            .lowest = self.lowest,
            .highest = self.highest,
            .sigfigs = self.sigfigs,
            .unit_magnitude = self.unit_magnitude,
            .sub_bucket_count_magnitude = self.sub_bucket_count_magnitude,
            .sub_bucket_count = sub_count,
            .sub_bucket_half_count = half,
            .sub_bucket_mask = (sub_count - 1) << self.unit_magnitude,
            .bucket_count = self.slots / half - 1,
        };
    }

    // ── storage ──

    fn free(self: *PackedHistogram) void {
        if (self.cap != 0) self.gpa.free(self.storage[0..storageLen(self.cap, self.width)]);
    }

    fn indices(self: *const PackedHistogram) []u32 {
        const p: [*]u32 = @ptrCast(self.storage);
        return p[0..self.len];
    }

    fn countsAs(self: *const PackedHistogram, comptime w: Width) []w.Int() {
        const p: [*]w.Int() = @ptrCast(@alignCast(self.storage + @as(usize, self.cap) * @sizeOf(u32)));
        return p[0..self.len];
    }

    fn countAt(self: *const PackedHistogram, i: usize) u64 {
        switch (self.width) {
            inline else => |w| return self.countsAs(w)[i],
        }
    }

    fn setCount(self: *PackedHistogram, i: usize, count: u64) void {
        switch (self.width) {
            inline else => |w| self.countsAs(w)[i] = @intCast(count),
        }
    }

    /// First position whose index is `>= slot`; `len` when there is none.
    fn find(self: *const PackedHistogram, slot: u32) usize {
        const idx = self.indices();
        if (idx.len == 0) return 0;
        // No early exit and no branch on the data: the outcome of a compare
        // is a coin toss to the predictor.
        var base: usize = 0;
        var n = idx.len;
        while (n > 1) {
            const half = n / 2;
            base += @intFromBool(idx[base + half - 1] < slot) * half;
            n -= half;
        }
        return base + @intFromBool(idx[base] < slot);
    }

    /// Make room for `need` slots and counts of `width`, keeping the contents.
    fn reserve(self: *PackedHistogram, need: usize, width: Width) error{OutOfMemory}!void {
        const w = self.width.widest(width);
        if (need <= self.cap and w == self.width) return;
        const cap: u32 = if (need <= self.cap) self.cap else cap: {
            // By half, never past the slots there are; even (see the top).
            const grown = @min(@as(usize, self.cap) + self.cap / 2 + 4, self.slots);
            break :cap @intCast(std.mem.alignForward(usize, @max(grown, need), 2));
        };
        const new = try self.gpa.alignedAlloc(u8, .@"8", storageLen(cap, w));
        var next = self.*;
        next.storage = new.ptr;
        next.cap = cap;
        next.width = w;
        @memcpy(next.indices(), self.indices());
        switch (self.width) {
            inline else => |from| switch (w) {
                inline else => |to| if (comptime @backingInt(from) <= @backingInt(to)) {
                    for (next.countsAs(to), self.countsAs(from)) |*d, s| d.* = s;
                } else unreachable,
            },
        }
        self.free();
        self.* = next;
    }

    // ── recording ──

    /// Record one value, clamped to `[lowest, highest]`. Needs memory only
    /// for a slot that was empty or a count that outgrows its width.
    pub fn record(self: *PackedHistogram, value: u64) error{OutOfMemory}!void {
        return self.recordCount(value, 1);
    }

    /// Record `n` occurrences of `value` at once. As in `Histogram`, only what
    /// still fits a total of `maxInt(u64)` is counted.
    pub fn recordCount(self: *PackedHistogram, value: u64, n: u64) error{OutOfMemory}!void {
        const take = @min(n, maxU - self.total_count);
        if (take == 0) return;
        const v = std.math.clamp(value, self.lowest, self.highest);
        const slot: u32 = @intCast(self.shape().slotOf(v));
        const guess: usize = self.last;
        const at = if (guess < self.len and self.indices()[guess] == slot) guess else self.find(slot);
        if (at < self.len and self.indices()[at] == slot) {
            const sum = self.countAt(at) + take;
            try self.reserve(self.len, .of(sum));
            self.setCount(at, sum);
        } else {
            try self.reserve(@as(usize, self.len) + 1, .of(take));
            self.len += 1;
            const idx = self.indices();
            @memmove(idx[at + 1 ..], idx[at .. idx.len - 1]);
            idx[at] = slot;
            switch (self.width) {
                inline else => |w| {
                    const c = self.countsAs(w);
                    @memmove(c[at + 1 ..], c[at .. c.len - 1]);
                    c[at] = @intCast(take);
                },
            }
        }
        self.last = @intCast(at);
        self.total_count += take;
        if (v < self.min_value) self.min_value = v;
        if (v > self.max_value) self.max_value = v;
    }

    /// Merge `other` into `self`, as `Histogram.add` does (a total that would
    /// pass `maxInt(u64)` drops the high slots of `other`).
    pub fn add(self: *PackedHistogram, other: *const PackedHistogram) MergeError!void {
        if (self.lowest != other.lowest or self.highest != other.highest or self.sigfigs != other.sigfigs)
            return error.IncompatibleConfig;
        const room = maxU - self.total_count;
        const taken_total = @min(other.total_count, room);
        if (taken_total == 0) return;

        // What is merged is a prefix of `other`, its last count maybe cut.
        var n_other: usize = other.len;
        var cut: u64 = other.countAt(n_other - 1);
        if (other.total_count > room) {
            var left = room;
            n_other = 0;
            while (left != 0) : (n_other += 1) {
                cut = @min(other.countAt(n_other), left);
                left -= cut;
            }
        }

        // Everything that can fail comes first: the size and the width.
        var union_len: usize = self.len;
        var largest: u64 = 0;
        {
            const a = self.indices();
            var i: usize = 0;
            for (other.indices()[0..n_other], 0..) |slot, j| {
                while (i < a.len and a[i] < slot) i += 1;
                const c = if (j == n_other - 1) cut else other.countAt(j);
                if (i < a.len and a[i] == slot) {
                    largest = @max(largest, self.countAt(i) + c);
                } else {
                    union_len += 1;
                    largest = @max(largest, c);
                }
            }
        }
        const other_total = other.total_count;
        try self.reserve(union_len, .of(largest)); // `other` may be `self`: read it again below

        // Backwards, in place: position `k` is never below the `i` it reads.
        var i: usize = self.len;
        var j = n_other;
        var k = union_len;
        self.len = @intCast(union_len);
        const idx = self.indices();
        while (j != 0) {
            const slot = other.indices()[j - 1];
            if (i != 0 and idx[i - 1] > slot) {
                k -= 1;
                i -= 1;
                idx[k] = idx[i];
                self.setCount(k, self.countAt(i));
                continue;
            }
            var c = if (j == n_other) cut else other.countAt(j - 1);
            j -= 1;
            k -= 1;
            if (i != 0 and idx[i - 1] == slot) {
                i -= 1;
                c += self.countAt(i);
            }
            idx[k] = slot;
            self.setCount(k, c);
        }

        self.total_count += taken_total;
        const s = self.shape();
        // `other`'s exact extremes when their slots were taken whole or in
        // part, else the bounds of the last slot that was.
        const hi = if (taken_total == other_total) other.max_value else hi: {
            const last_slot = other.indices()[n_other - 1];
            break :hi if (s.slotOf(other.max_value) == last_slot) other.max_value else @min(s.slotHighest(last_slot), self.highest);
        };
        self.min_value = @min(self.min_value, other.min_value);
        self.max_value = @max(self.max_value, hi);
    }

    /// Empty the histogram; storage and count width are kept, so a loop of
    /// record, report, reset stops allocating.
    pub fn reset(self: *PackedHistogram) void {
        self.len = 0;
        self.total_count = 0;
        self.min_value = maxU;
        self.max_value = 0;
    }

    // ── conversion ──

    /// The packed form of `h`, exact extremes included.
    pub fn fromHistogram(gpa: std.mem.Allocator, h: *const Histogram) error{OutOfMemory}!PackedHistogram {
        var p = init(gpa, .{ .lowest = h.lowest, .highest = h.highest, .sigfigs = h.sigfigs }) catch unreachable; // `h` has it
        errdefer p.deinit();
        var used: usize = 0;
        var largest: u64 = 0;
        for (h.counts) |c| {
            used += @intFromBool(c != 0);
            largest = @max(largest, c);
        }
        if (used == 0) return p;
        try p.reserve(used, .of(largest));
        for (h.counts, 0..) |c, slot| if (c != 0) p.append(@intCast(slot), c);
        p.total_count = h.total_count;
        p.min_value = h.min_value;
        p.max_value = h.max_value;
        return p;
    }

    /// The dense form, exact extremes included.
    pub fn toHistogram(self: *const PackedHistogram, gpa: std.mem.Allocator) error{OutOfMemory}!Histogram {
        const h = Histogram.init(gpa, .{ .lowest = self.lowest, .highest = self.highest, .sigfigs = self.sigfigs }) catch |e| switch (e) {
            error.InvalidConfig => unreachable, // `init` took it
            error.OutOfMemory => return error.OutOfMemory,
        };
        var out = h;
        for (self.indices(), 0..) |slot, i| out.counts[slot] = self.countAt(i);
        out.total_count = self.total_count;
        out.min_value = self.min_value;
        out.max_value = self.max_value;
        return out;
    }

    /// Add a slot behind every other one, in storage already reserved.
    fn append(self: *PackedHistogram, slot: u32, count: u64) void {
        self.len += 1;
        self.indices()[self.len - 1] = slot;
        self.setCount(self.len - 1, count);
    }

    // ── queries ──

    /// Bytes this histogram holds: the struct and its storage.
    pub fn memorySize(self: *const PackedHistogram) usize {
        return @sizeOf(PackedHistogram) + storageLen(self.cap, self.width);
    }

    /// Number of slots with a count.
    pub fn populated(self: *const PackedHistogram) usize {
        return self.len;
    }

    pub fn totalCount(self: *const PackedHistogram) u64 {
        return self.total_count;
    }

    /// Exact smallest recorded (clamped) value; 0 when empty.
    pub fn min(self: *const PackedHistogram) u64 {
        return if (self.total_count == 0) 0 else self.min_value;
    }

    /// Exact largest recorded (clamped) value; 0 when empty.
    pub fn max(self: *const PackedHistogram) u64 {
        return self.max_value;
    }

    /// Mean, bit for bit that of the dense histogram. 0 when empty.
    pub fn mean(self: *const PackedHistogram) f64 {
        if (self.total_count == 0) return 0;
        const s = self.shape();
        var sum: f64 = 0;
        switch (self.width) {
            inline else => |w| for (self.indices(), self.countsAs(w)) |slot, c| {
                sum += @as(f64, @floatFromInt(s.slotMedian(slot))) * @as(f64, @floatFromInt(c));
            },
        }
        return sum / @as(f64, @floatFromInt(self.total_count));
    }

    /// Population standard deviation, bit for bit that of the dense histogram.
    pub fn stdDev(self: *const PackedHistogram) f64 {
        if (self.total_count == 0) return 0;
        const s = self.shape();
        const m = self.mean();
        var sum: f64 = 0;
        switch (self.width) {
            inline else => |w| for (self.indices(), self.countsAs(w)) |slot, c| {
                const dev = @as(f64, @floatFromInt(s.slotMedian(slot))) - m;
                sum += dev * dev * @as(f64, @floatFromInt(c));
            },
        }
        return @sqrt(sum / @as(f64, @floatFromInt(self.total_count)));
    }

    /// See `Histogram.valueAtPercentile`.
    pub fn valueAtPercentile(self: *const PackedHistogram, p: f64) u64 {
        if (self.total_count == 0) return 0;
        const s = self.shape();
        const at = switch (self.width) {
            inline else => |w| rank.positionAtRank(w.Int(), self.countsAs(w), s.rankAtPercentile(p), self.total_count),
        };
        const slot = self.indices()[at];
        return if (p > 0) s.slotHighest(slot) else s.slotLowest(slot);
    }

    /// See `Histogram.rankAtPercentile`.
    pub fn rankAtPercentile(self: *const PackedHistogram, p: f64) u64 {
        return self.shape().rankAtPercentile(p);
    }

    /// One-call snapshot of the common latency percentiles.
    pub fn percentileSnapshot(self: *const PackedHistogram) root.PercentileSnapshot {
        return .{
            .total_count = self.total_count,
            .min = self.min(),
            .p50 = self.valueAtPercentile(50),
            .p90 = self.valueAtPercentile(90),
            .p95 = self.valueAtPercentile(95),
            .p99 = self.valueAtPercentile(99),
            .p999 = self.valueAtPercentile(99.9),
            .max = self.max(),
        };
    }

    /// Count recorded at values equivalent to `v` (clamped like `record`).
    pub fn countAtValue(self: *const PackedHistogram, v: u64) u64 {
        return self.countBetween(v, v);
    }

    /// Count recorded in `[lo, hi]`, see `Histogram.countBetween`.
    pub fn countBetween(self: *const PackedHistogram, lo: u64, hi: u64) u64 {
        if (lo > hi) return 0;
        const s = self.shape();
        const last_slot = s.slotOf(std.math.clamp(hi, self.lowest, self.highest));
        var i = self.find(@intCast(s.slotOf(std.math.clamp(lo, self.lowest, self.highest))));
        var sum: u64 = 0;
        while (i < self.len and self.indices()[i] <= last_slot) : (i += 1) sum += self.countAt(i);
        return sum;
    }

    /// See `Histogram.maxRelativeError`.
    pub fn maxRelativeError(self: *const PackedHistogram) f64 {
        return self.shape().maxRelativeError();
    }

    /// Smallest value that shares `v`'s slot.
    pub fn lowestEquivalent(self: *const PackedHistogram, v: u64) u64 {
        return self.shape().lowestEquivalent(v);
    }

    /// Largest value that shares `v`'s slot.
    pub fn highestEquivalent(self: *const PackedHistogram, v: u64) u64 {
        return self.shape().highestEquivalent(v);
    }

    /// Walk the populated slots in value order.
    pub fn recorded(self: *const PackedHistogram) Recorded {
        return .{ .h = self };
    }

    /// Every populated slot, smallest value first; borrows the histogram.
    pub const Recorded = struct {
        h: *const PackedHistogram,
        pos: usize = 0,
        cum: u64 = 0,

        pub fn next(self: *Recorded) ?iter.Bin {
            const e = self.nextSlot() orelse return null;
            self.cum += e.count;
            const s = self.h.shape();
            return .{ .lowest = s.slotLowest(e.slot), .highest = s.slotHighest(e.slot), .count = e.count, .cumulative = self.cum };
        }

        /// The same step as (slot index of the dense histogram, count).
        pub fn nextSlot(self: *Recorded) ?struct { slot: usize, count: u64 } {
            if (self.pos >= self.h.len) return null;
            defer self.pos += 1;
            return .{ .slot = self.h.indices()[self.pos], .count = self.h.countAt(self.pos) };
        }
    };
};

/// For the decoder: `append` that finds its room, total and extremes
/// (slot bounds) included. `slot` is past every one there and exists, `count`
/// is not 0; so not a method, where a caller could break that. False: the total would pass `maxInt(u64)`.
pub fn appendDecoded(self: *PackedHistogram, slot: usize, count: u64) error{OutOfMemory}!bool {
    const total = std.math.add(u64, self.total_count, count) catch return false;
    try self.reserve(@as(usize, self.len) + 1, .of(count));
    self.append(@intCast(slot), count);
    self.total_count = total;
    const s = self.shape();
    if (self.len == 1) self.min_value = @max(s.slotLowest(slot), self.lowest);
    self.max_value = @min(s.slotHighest(slot), self.highest);
    return true;
}
