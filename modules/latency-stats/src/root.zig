// SPDX-License-Identifier: MIT
//! latency-stats — online round-trip-time statistics for probe/ping engines.
//!
//! Feed it one RTT sample per reply (and one "loss" per unanswered probe); it
//! keeps running min / max / mean / population stddev, RFC 3550 interarrival
//! jitter, and packet-loss %, all in O(1) per sample with **zero allocation**
//! and no syscalls. A one-shot `compute()` over a slice is provided too.
//!
//! For percentiles (p50/p90/p95/p99/p99.9/…) there is an opt-in `Histogram` —
//! an HdrHistogram-style high-dynamic-range histogram with bounded memory
//! (counts array fixed at init), O(1) record, and a guaranteed maximum
//! relative error. It is a separate type so the `Accumulator` path stays
//! allocation-free; feed both the same samples (see `Histogram` docs).
//!
//! Design notes:
//!   • mean + variance use Welford's online algorithm (numerically stable, no
//!     sum-of-squares overflow) — see Knuth TAOCP vol 2, §4.2.2.
//!   • `jitter_ns` is the smoothed mean deviation of consecutive transit-time
//!     differences from RFC 3550 §6.4.1: J += (|D| - J) / 16, where D is the
//!     difference of successive RTT samples (we use RTT as the transit proxy,
//!     as mtr/iputils ping do for a single-clock round trip).
//!   • stddev is the *population* stddev (divide by n), matching what fping and
//!     iputils `ping` print in their summary line.
//!
//! Provenance: original work of the zig-libs authors (MIT). Models
//! fping / iputils-ping summary stats + RFC 3550 §6.4.1 jitter + Welford's
//! online variance. `Histogram` implements HdrHistogram percentiles per Gil
//! Tene's HdrHistogram design (logarithmic bucketing with linear sub-buckets,
//! bounded relative error); clean-room from the published design for the
//! histogram itself. For `wire.zig` the V2 layout was checked against
//! HdrHistogram_c's `hdr_histogram_log.c` (CC0 / BSD-2-Clause, permissive);
//! no code copied. No third-party source copied — see ../../../NOTICE.

const std = @import("std");
pub const iter = @import("iter.zig");
pub const wire = @import("wire.zig");
pub const PackedHistogram = @import("packed.zig").PackedHistogram;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Online RTT stats — min/max/mean/stddev + RFC 3550 jitter + loss %, O(1)/sample, no alloc; plus an HdrHistogram for bounded-error percentiles (p50–p99.9)",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any, // pure arithmetic; no I/O, no clock
    .role = .util,
    .concurrency = .single_owner, // one Accumulator per probe stream; not shared
    .model_after = "fping/iputils-ping summary stats + RFC 3550 §6.4.1 jitter + Welford online variance + HdrHistogram (Gil Tene's design, clean-room) for percentiles",
    .deps = .{},
};

// ── public API ──────────────────────────────────────────────────────────────

/// An immutable snapshot of the statistics at a point in time.
/// All times are nanoseconds. When `received == 0`, the timing fields
/// (`min_ns`, `max_ns`, `mean_ns`, `stddev_ns`, `jitter_ns`) are 0.
pub const Stats = struct {
    /// Probes sent (samples + losses).
    sent: u64,
    /// Replies received (samples fed to `addSample`).
    received: u64,
    min_ns: u64,
    max_ns: u64,
    mean_ns: f64,
    /// Population standard deviation (divide-by-n), like iputils ping's `mdev`
    /// sibling — here a true stddev, not mean deviation.
    stddev_ns: f64,
    /// RFC 3550 §6.4.1 smoothed interarrival jitter.
    jitter_ns: f64,

    /// Packet loss as a percentage in [0, 100]. Returns 0 when nothing sent.
    pub fn lossPct(self: Stats) f64 {
        if (self.sent == 0) return 0;
        const sent: f64 = @floatFromInt(self.sent);
        const received: f64 = @floatFromInt(self.received);
        return (sent - received) / sent * 100.0;
    }
};

/// Streaming O(1) accumulator. Default-initialize with `.{}` (or `Accumulator.init`).
pub const Accumulator = struct {
    sent: u64 = 0,
    received: u64 = 0,
    min_ns: u64 = std.math.maxInt(u64),
    max_ns: u64 = 0,

    // Welford online mean/variance over received RTTs.
    mean: f64 = 0,
    m2: f64 = 0,

    // RFC 3550 jitter state.
    jitter: f64 = 0,
    prev_ns: u64 = 0,
    have_prev: bool = false,

    pub fn init() Accumulator {
        return .{};
    }

    /// Record one reply with round-trip time `rtt_ns`. Updates count, min/max,
    /// Welford mean/variance, and RFC 3550 jitter. O(1), no allocation.
    pub fn addSample(self: *Accumulator, rtt_ns: u64) void {
        self.sent += 1;
        self.received += 1;

        if (rtt_ns < self.min_ns) self.min_ns = rtt_ns;
        if (rtt_ns > self.max_ns) self.max_ns = rtt_ns;

        const x: f64 = @floatFromInt(rtt_ns);

        // Welford online mean/variance.
        const n: f64 = @floatFromInt(self.received);
        const delta = x - self.mean;
        self.mean += delta / n;
        self.m2 += delta * (x - self.mean);

        // RFC 3550 §6.4.1 smoothed jitter.
        if (self.have_prev) {
            const prev: f64 = @floatFromInt(self.prev_ns);
            const d = @abs(x - prev);
            self.jitter += (d - self.jitter) / 16.0;
        }
        self.prev_ns = rtt_ns;
        self.have_prev = true;
    }

    /// Record one probe that got no reply (counts toward loss only).
    pub fn addLoss(self: *Accumulator) void {
        self.sent += 1;
    }

    /// Immutable snapshot of the current statistics.
    pub fn snapshot(self: Accumulator) Stats {
        if (self.received == 0) {
            return .{
                .sent = self.sent,
                .received = 0,
                .min_ns = 0,
                .max_ns = 0,
                .mean_ns = 0,
                .stddev_ns = 0,
                .jitter_ns = 0,
            };
        }
        const n: f64 = @floatFromInt(self.received);
        return .{
            .sent = self.sent,
            .received = self.received,
            .min_ns = self.min_ns,
            .max_ns = self.max_ns,
            .mean_ns = self.mean,
            .stddev_ns = @sqrt(self.m2 / n),
            .jitter_ns = self.jitter,
        };
    }

    /// Fold `other` (a later or parallel stream: another thread's or target's
    /// accumulator) into `self`. Counts add (saturating), min/max combine and
    /// mean/variance combine exactly (Chan et al.'s parallel update, the
    /// pairwise form of Welford). `jitter` is a smoothed running estimate with
    /// no exact merge: the result is the average of the two weighted by
    /// received replies, and the one RTT step across the seam is not counted;
    /// the next `addSample` continues from `other`'s last sample.
    pub fn merge(self: *Accumulator, other: Accumulator) void {
        self.sent +|= other.sent;
        if (other.received == 0) return;
        if (self.received == 0) {
            const sent = self.sent;
            self.* = other;
            self.sent = sent;
            return;
        }
        const na: f64 = @floatFromInt(self.received);
        const nb: f64 = @floatFromInt(other.received);
        const n = na + nb;
        const delta = other.mean - self.mean;
        self.m2 += other.m2 + delta * delta * (na * nb / n);
        self.mean += delta * (nb / n);
        self.jitter = (self.jitter * na + other.jitter * nb) / n;
        self.received +|= other.received;
        self.min_ns = @min(self.min_ns, other.min_ns);
        self.max_ns = @max(self.max_ns, other.max_ns);
        self.prev_ns = other.prev_ns;
        self.have_prev = other.have_prev;
    }

    /// Reset to the initial empty state.
    pub fn reset(self: *Accumulator) void {
        self.* = .{};
    }
};

/// One-shot convenience: fold a slice of optional RTTs (`null` = a lost probe)
/// into a single `Stats`. Equivalent to feeding each entry to an `Accumulator`.
pub fn compute(samples: []const ?u64) Stats {
    var acc = Accumulator.init();
    for (samples) |sample| {
        if (sample) |rtt_ns| acc.addSample(rtt_ns) else acc.addLoss();
    }
    return acc.snapshot();
}

/// Exact median of `samples`, or null when empty. Reorders `samples` in place
/// (selection, not a sort: expected O(n), worst case O(n log n)); allocation-free.
/// With an even count the result is the LOWER middle, element `(n - 1) / 2` of
/// the sorted order, so it is always one of the samples (the average of the two
/// middles would need a float or a rounding rule; use `Accumulator` for means).
/// Median-of-3 pivot with a three-way partition, so sorted, reverse-sorted and
/// all-equal input stay linear; a depth budget of `2 * log2(n)` hands an
/// adversarial range to `std.mem.sortUnstable` (introselect), which bounds the
/// worst case. Samples that are not a probe's RTT (losses) are the caller's to
/// filter out first.
pub fn median(samples: []u64) ?u64 {
    return medianWith(samples, .lower);
}

/// `median` with the choice for an even count made explicit: `.lower` is the
/// lower middle, element `(n - 1) / 2` of the sorted order (what `median`
/// returns); `.upper` is the upper middle, element `n / 2`. For an odd count
/// both are the one middle element, and for a single sample both are that
/// sample. Same selection algorithm, in-place reordering, null when empty and
/// allocation-free as `median`.
pub fn medianWith(samples: []u64, pick: enum { lower, upper }) ?u64 {
    if (samples.len == 0) return null;
    const k = switch (pick) {
        .lower => (samples.len - 1) / 2,
        .upper => samples.len / 2,
    };
    return select(samples, k, 2 * (@as(usize, @bitSizeOf(usize)) - @clz(samples.len)));
}

/// The element that would sit at index `k` (< `a.len`) after sorting `a`.
fn select(a: []u64, k: usize, depth_budget: usize) u64 {
    var lo: usize = 0;
    var hi: usize = a.len - 1;
    var budget = depth_budget;
    while (lo < hi) {
        if (budget == 0) {
            std.mem.sortUnstable(u64, a[lo .. hi + 1], {}, std.sort.asc(u64));
            return a[k];
        }
        budget -= 1;
        const mid = lo + (hi - lo) / 2;
        const x = a[lo];
        const y = a[mid];
        const z = a[hi];
        const pivot = @max(@min(x, y), @min(@max(x, y), z));
        // Dutch national flag: a[lo..lt] < pivot, a[lt..i] == pivot, a[gt+1..hi] > pivot.
        var lt = lo;
        var i = lo;
        var gt = hi;
        while (i <= gt) {
            if (a[i] < pivot) {
                std.mem.swap(u64, &a[i], &a[lt]);
                lt += 1;
                i += 1;
            } else if (a[i] > pivot) {
                std.mem.swap(u64, &a[i], &a[gt]);
                if (gt == 0) break;
                gt -= 1;
            } else {
                i += 1;
            }
        }
        if (k < lt) {
            hi = lt - 1;
        } else if (k > gt) {
            lo = gt + 1;
        } else return pivot;
    }
    return a[k];
}

/// The first position of `counts` at which the running sum reaches `target`,
/// `1 <= target <= total`, where `total` is the sum of all of them. Starts at
/// the end the answer is closer to, by count, and skips whole blocks (a vector
/// sum and one compare per block). No sum here can pass `total`.
pub fn positionAtRank(comptime C: type, counts: []const C, target: u64, total: u64) usize {
    const W = 32;
    // Wide enough for the sum of a block.
    const Sum = switch (C) {
        u8 => u16,
        u16 => u32,
        else => u64,
    };
    const blockSum = struct {
        inline fn f(block: *const [W]C) u64 {
            const v: @Vector(W, C) = block.*;
            return @reduce(.Add, @as(@Vector(W, Sum), v));
        }
    }.f;
    if (target <= total / 2) {
        var below: u64 = 0;
        var i: usize = 0;
        while (counts.len - i >= W) : (i += W) {
            const block = blockSum(counts[i..][0..W]);
            if (below + block >= target) break;
            below += block;
        }
        while (true) : (i += 1) {
            below += counts[i];
            if (below >= target) return i;
        }
    }
    // From the top: the answer is the highest position with more than
    // `total - target` samples at or above it.
    const rest = total - target;
    var above: u64 = 0;
    var i: usize = counts.len;
    while (i >= W) : (i -= W) {
        const block = blockSum(counts[i - W ..][0..W]);
        if (above + block > rest) break;
        above += block;
    }
    while (true) {
        i -= 1;
        above += counts[i];
        if (above > rest) return i;
    }
}

// ── HdrHistogram-style percentile histogram ──────────────────────────────────

/// Configuration for `Histogram.init`.
pub const HistogramOptions = struct {
    /// Lowest discernible value, >= 1. Recorded values below it are clamped
    /// up to it (see `record`). Raise it (e.g. to 1000 for ns values where
    /// only µs matter) to shrink the counts array.
    lowest: u64 = 1,
    /// Highest trackable value; must be >= 2 * `lowest`. Recorded values
    /// above it are clamped down to it.
    highest: u64,
    /// Significant *decimal* figures of precision, 1–5. Determines the number
    /// of linear sub-buckets per logarithmic bucket and thereby the guaranteed
    /// maximum relative error (`maxRelativeError`) and the memory footprint.
    sigfigs: u8 = 3,
};

/// Snapshot of the common latency percentiles (`Histogram.percentileSnapshot`).
/// All values are highest-equivalent bucket values (never under-reported),
/// except `min`, which is the exact smallest recorded (clamped) value.
pub const PercentileSnapshot = struct {
    total_count: u64,
    min: u64,
    p50: u64,
    p90: u64,
    p95: u64,
    p99: u64,
    p999: u64,
    max: u64,
};

/// High-dynamic-range histogram of u64 values (nanoseconds), after Gil Tene's
/// HdrHistogram design: logarithmic buckets, each split into a power-of-two
/// number of linear sub-buckets, so any value in `[lowest, highest]` is
/// resolved with a bounded relative error of `1 / 2^significant_bits`
/// (≈ one part in 10^sigfigs; see `maxRelativeError`). Memory is fixed at
/// `init` — one u64 counter per sub-bucket slot — and `record` is O(1) with
/// no allocation.
///
/// Clamp policy: `record`/`recordCount` never fail — a value below `lowest`
/// is counted as `lowest`, a value above `highest` is counted as `highest`
/// (saturating). `min()`/`max()` report the clamped values. The only samples
/// ever dropped are those past a total of maxInt(u64): `recordCount` then
/// counts only what still fits (possibly nothing) and `add` merges slots in
/// index order until the total is full (low buckets first), so a saturated
/// merge is skewed toward low values.
///
/// Percentile semantics: `valueAtPercentile` returns the *highest equivalent
/// value* of the bucket containing the requested rank, so it never
/// under-reports the true percentile; percentile 0 alone returns that bucket's
/// lowest value.
///
/// Pattern — percentiles alongside the zero-alloc `Accumulator` (the
/// histogram is opt-in and does not change the existing path):
///
///     var acc = Accumulator.init();
///     var hist = try Histogram.init(gpa, .{ .highest = 10 * std.time.ns_per_s });
///     defer hist.deinit();
///     // per probe:
///     acc.addSample(rtt_ns); // min/max/mean/stddev/jitter/loss
///     hist.record(rtt_ns); //   p50/p90/p95/p99/p99.9
///     // report:
///     const stats = acc.snapshot();
///     const pct = hist.percentileSnapshot();
///
/// Single-owner, like `Accumulator` — not thread-safe.
pub const Histogram = struct {
    gpa: std.mem.Allocator,
    /// One counter per sub-bucket slot; length fixed at init.
    counts: []u64,
    total_count: u64,
    /// Exact smallest / largest recorded (clamped) values; sentinel when empty.
    min_value: u64,
    max_value: u64,

    // Configuration (kept for `add` compatibility checks).
    lowest: u64,
    highest: u64,
    sigfigs: u8,

    // Derived bucket geometry. Each logarithmic bucket b covers values whose
    // magnitude doubles with b; within a bucket, `sub_bucket_count` linear
    // sub-buckets give the precision. Bucket 0 holds sub-buckets
    // [0, sub_bucket_count); every later bucket only uses the upper half
    // [sub_bucket_half_count, sub_bucket_count) — the lower half would alias
    // the previous bucket — hence `(bucket_count + 1) * sub_bucket_half_count`
    // counter slots in total.
    unit_magnitude: u6, // log2(lowest): values below 2^unit share sub-bucket 0
    sub_bucket_count_magnitude: u6, // log2(sub_bucket_count)
    sub_bucket_count: u64,
    sub_bucket_half_count: usize,
    sub_bucket_mask: u64, // (sub_bucket_count - 1) << unit_magnitude
    bucket_count: usize,

    pub const InitError = error{ InvalidConfig, OutOfMemory };
    pub const MergeError = error{IncompatibleConfig};

    /// log2 of the linear sub-buckets of a bucket: enough that one step is a
    /// relative step of at most 10^-sigfigs anywhere in it, so the smallest
    /// power of two >= 2 * 10^sigfigs. `sigfigs` in 1-5.
    pub fn subBucketMagnitude(sigfigs: u8) u6 {
        const pow10 = [_]u64{ 10, 100, 1_000, 10_000, 100_000 };
        return @intCast(std.math.log2_int_ceil(u64, 2 * pow10[sigfigs - 1]));
    }

    /// Number of counter slots `init(opts)` would allocate (8 bytes each),
    /// without allocating: the memory a configuration costs. Same errors as
    /// `init` minus `OutOfMemory`. Use it to bound a `highest`/`sigfigs` that
    /// comes from outside (the widest legal config is ~6.3 million slots).
    pub fn countsLen(opts: HistogramOptions) error{InvalidConfig}!usize {
        if (opts.lowest < 1 or opts.sigfigs < 1 or opts.sigfigs > 5) return error.InvalidConfig;
        if (opts.highest < opts.lowest *| 2) return error.InvalidConfig;
        const scm = subBucketMagnitude(opts.sigfigs);
        const unit_mag: u6 = @intCast(std.math.log2_int(u64, opts.lowest));
        if (@as(u32, unit_mag) + @as(u32, scm) > 63) return error.InvalidConfig;
        const sub_count = @as(u64, 1) << scm;
        var bucket_count: usize = 1;
        var max_cov: u64 = (sub_count << unit_mag) - 1;
        while (max_cov < opts.highest) {
            bucket_count += 1;
            max_cov = if (max_cov > std.math.maxInt(u64) / 2) std.math.maxInt(u64) else max_cov * 2 + 1;
        }
        return (bucket_count + 1) * @as(usize, @intCast(sub_count / 2));
    }

    /// Allocate a histogram for `[opts.lowest, opts.highest]` at
    /// `opts.sigfigs` decimal digits of precision. The counts array size is
    /// decided here and never changes. `error.InvalidConfig` when
    /// `lowest < 1`, `sigfigs` outside 1–5, or `highest < 2 * lowest`.
    pub fn init(gpa: std.mem.Allocator, opts: HistogramOptions) InitError!Histogram {
        if (opts.lowest < 1 or opts.sigfigs < 1 or opts.sigfigs > 5)
            return error.InvalidConfig;
        if (opts.highest < opts.lowest *| 2) return error.InvalidConfig;

        const scm = subBucketMagnitude(opts.sigfigs);
        const unit_mag: u6 = @intCast(std.math.log2_int(u64, opts.lowest));
        if (@as(u32, unit_mag) + @as(u32, scm) > 63) return error.InvalidConfig;

        const sub_count = @as(u64, 1) << scm;
        const half: usize = @intCast(sub_count / 2);
        const mask = (sub_count - 1) << unit_mag;

        // Smallest number of doubling buckets whose top covers `highest`.
        var bucket_count: usize = 1;
        var max_cov: u64 = (sub_count << unit_mag) - 1;
        while (max_cov < opts.highest) {
            bucket_count += 1;
            max_cov = if (max_cov > std.math.maxInt(u64) / 2)
                std.math.maxInt(u64)
            else
                max_cov * 2 + 1;
        }

        const counts = try gpa.alloc(u64, (bucket_count + 1) * half);
        @memset(counts, 0);

        return .{
            .gpa = gpa,
            .counts = counts,
            .total_count = 0,
            .min_value = std.math.maxInt(u64),
            .max_value = 0,
            .lowest = opts.lowest,
            .highest = opts.highest,
            .sigfigs = opts.sigfigs,
            .unit_magnitude = unit_mag,
            .sub_bucket_count_magnitude = scm,
            .sub_bucket_count = sub_count,
            .sub_bucket_half_count = half,
            .sub_bucket_mask = mask,
            .bucket_count = bucket_count,
        };
    }

    pub fn deinit(self: *Histogram) void {
        self.gpa.free(self.counts);
        self.* = undefined;
    }

    /// Record one value. O(1), no allocation, never fails: out-of-range
    /// values are clamped to `[lowest, highest]` (see the clamp policy above).
    pub fn record(self: *Histogram, value: u64) void {
        self.recordCount(value, 1);
    }

    /// Record `n` occurrences of `value` at once (same clamp policy).
    pub fn recordCount(self: *Histogram, value: u64, n: u64) void {
        // Saturating total: `sum(counts) == total_count <= maxInt(u64)` is the
        // invariant `valueAtPercentile` relies on. A huge `n` (or repeated
        // huge `n`) would overflow; instead only what still fits is counted.
        const take = @min(n, std.math.maxInt(u64) - self.total_count);
        if (take == 0) return;
        const v = std.math.clamp(value, self.lowest, self.highest);
        self.counts[self.countsIndexOf(v)] += take;
        self.total_count += take;
        if (v < self.min_value) self.min_value = v;
        if (v > self.max_value) self.max_value = v;
    }

    /// Record `value` and correct for coordinated omission (HdrHistogram's
    /// `record_corrected_value`): a probe loop that should fire every
    /// `expected_interval` but was stalled by a slow reply never sent the
    /// probes it missed, so on top of `value` this records the samples that
    /// would have been taken: `value - expected_interval`,
    /// `value - 2 * expected_interval`, ... down to `expected_interval`. Same
    /// units as the values; `expected_interval == 0` records `value` only.
    pub fn recordCorrected(self: *Histogram, value: u64, expected_interval: u64) void {
        self.recordCorrectedCount(value, 1, expected_interval);
    }

    /// `recordCorrected` for `n` occurrences of `value` (each synthetic sample
    /// is recorded `n` times). Runs in at most one step per counts slot, not
    /// per synthetic sample, so `expected_interval = 1` with a huge `value`
    /// cannot stall the caller; the result equals the one-by-one loop.
    pub fn recordCorrectedCount(self: *Histogram, value: u64, n: u64, expected_interval: u64) void {
        self.recordCount(value, n);
        const v = std.math.clamp(value, self.lowest, self.highest);
        const iv = expected_interval;
        if (iv == 0 or v <= iv or n == 0) return;
        // The synthetic values `v - iv, v - 2 iv, ...` down to `iv`, recorded
        // with `recordCount`'s semantics (clamp, saturating total, min) but
        // with the slot, the total and the minimum worked out once per run.
        var room = std.math.maxInt(u64) - self.total_count;
        var smallest: u64 = std.math.maxInt(u64);
        var m = v - iv;
        while (m >= iv and room != 0) {
            var c = m;
            var k: u64 = undefined;
            var idx: usize = undefined;
            if (m < self.lowest) {
                // Everything left clamps into the lowest slot: one step.
                c = self.lowest;
                k = m / iv;
                idx = self.countsIndexOf(c);
            } else {
                const b = self.bucketIndexOf(m);
                const shift: u6 = @intCast(@as(u32, self.unit_magnitude) + b);
                // Synthetic values below `m` that stay in its slot: the slot
                // is `2^shift` wide, so `m`'s offset in it is a mask, and a
                // division is only needed when the interval fits in it.
                const offset = m & ((@as(u64, 1) << shift) - 1);
                idx = (@as(usize, b) << @intCast(self.sub_bucket_count_magnitude - 1)) + @as(usize, @intCast(m >> shift));
                if (offset < iv) {
                    // The common case (a slot narrower than the interval): one
                    // synthetic value, no multiply on the dependency chain.
                    const t = @min(n, room);
                    self.counts[idx] += t;
                    room -= t;
                    smallest = c;
                    m -= iv;
                    continue;
                }
                k = @min(offset / iv + 1, m / iv);
            }
            const take = @min(n *| k, room);
            self.counts[idx] += take;
            room -= take;
            // The last synthetic value this run actually took (all `k`, or up
            // to where `room` ran out), as `record` would clamp it.
            const taken = @min((take - 1) / n + 1, k);
            smallest = @max(m - (taken - 1) * iv, self.lowest);
            m -= k * iv;
        }
        self.total_count = std.math.maxInt(u64) - room;
        if (smallest < self.min_value) self.min_value = smallest;
    }

    /// Merge `other` into `self`. Equivalent to having recorded every sample
    /// of both into one histogram (the total saturates at maxInt(u64)).
    /// `error.IncompatibleConfig` unless both were created with the same
    /// (lowest, highest, sigfigs).
    pub fn add(self: *Histogram, other: *const Histogram) MergeError!void {
        if (self.lowest != other.lowest or
            self.highest != other.highest or
            self.sigfigs != other.sigfigs)
            return error.IncompatibleConfig;
        // Same saturating rule as `recordCount`: counts that would push the
        // total past maxInt(u64) are dropped.
        if (self.total_count == 0) {
            // Merging into an empty histogram is a copy.
            if (other.total_count != 0) {
                @memcpy(self.counts, other.counts);
                self.total_count = other.total_count;
                self.min_value = other.min_value;
                self.max_value = other.max_value;
            }
            return;
        }
        var room = std.math.maxInt(u64) - self.total_count;
        const room_before = room;
        if (other.total_count <= room) {
            // Nothing can saturate (each slot is bounded by its histogram's
            // total): a plain vectorizable add, no loop-carried `room`.
            for (self.counts, other.counts) |*dst, src| dst.* += src;
            room -= other.total_count;
        } else {
            // Saturating: only slots that were really taken move min/max.
            var first: ?usize = null;
            var last: usize = 0;
            for (self.counts, other.counts, 0..) |*dst, src, i| {
                const take = @min(src, room);
                dst.* += take;
                room -= take;
                if (take != 0) {
                    if (first == null) first = i;
                    last = i;
                }
            }
            if (first) |f| {
                // `other`'s exact extreme when its slot was taken, else the slot's bound.
                const lo = if (self.countsIndexOf(other.min_value) == f) other.min_value else @max(self.slotLowest(f), self.lowest);
                const hi = if (self.countsIndexOf(other.max_value) == last) other.max_value else @min(self.slotHighest(last), self.highest);
                if (lo < self.min_value) self.min_value = lo;
                if (hi > self.max_value) self.max_value = hi;
            }
        }
        self.total_count = std.math.maxInt(u64) - room;
        if (other.total_count <= room_before and other.total_count != 0) {
            if (other.min_value < self.min_value) self.min_value = other.min_value;
            if (other.max_value > self.max_value) self.max_value = other.max_value;
        }
    }

    /// Empty the histogram; the configuration and counts array are kept.
    pub fn reset(self: *Histogram) void {
        @memset(self.counts, 0);
        self.total_count = 0;
        self.min_value = std.math.maxInt(u64);
        self.max_value = 0;
    }

    // ── queries ──

    pub fn totalCount(self: *const Histogram) u64 {
        return self.total_count;
    }

    /// Exact smallest recorded (clamped) value; 0 when empty.
    pub fn min(self: *const Histogram) u64 {
        return if (self.total_count == 0) 0 else self.min_value;
    }

    /// Exact largest recorded (clamped) value; 0 when empty.
    pub fn max(self: *const Histogram) u64 {
        return self.max_value;
    }

    /// Mean of the recorded distribution, computed from the buckets using
    /// each slot's median-equivalent value (exact where the resolution is one
    /// unit). 0 when empty.
    pub fn mean(self: *const Histogram) f64 {
        if (self.total_count == 0) return 0;
        var sum: f64 = 0;
        for (self.counts, 0..) |c, i| {
            if (c == 0) continue;
            const mid: f64 = @floatFromInt(self.medianEquivalentAtIndex(i));
            sum += mid * @as(f64, @floatFromInt(c));
        }
        return sum / @as(f64, @floatFromInt(self.total_count));
    }

    /// Population standard deviation (divide-by-n, like `Stats.stddev_ns`),
    /// from the bucket median-equivalent values. 0 when empty.
    pub fn stdDev(self: *const Histogram) f64 {
        if (self.total_count == 0) return 0;
        const m = self.mean();
        var geometric_dev_total: f64 = 0;
        for (self.counts, 0..) |c, i| {
            if (c == 0) continue;
            const dev = @as(f64, @floatFromInt(self.medianEquivalentAtIndex(i))) - m;
            geometric_dev_total += dev * dev * @as(f64, @floatFromInt(c));
        }
        return @sqrt(geometric_dev_total / @as(f64, @floatFromInt(self.total_count)));
    }

    /// The value at percentile `p` (0–100, clamped): the highest-equivalent
    /// value of the bucket containing the `max(1, round(p/100 * total))`-th
    /// smallest recorded value (round-half-up rank, immune to float noise
    /// like 99.9/100*1000 -> 999.0000000000001) — never below the true
    /// percentile, and above it by at most `maxRelativeError`. Percentile 0
    /// (also NaN or negative) is instead the *lowest* value of the minimum's
    /// bucket, as in HdrHistogram_c. 0 when empty.
    pub fn valueAtPercentile(self: *const Histogram, p: f64) u64 {
        if (self.total_count == 0) return 0;
        const target = self.rankAtPercentile(p);
        const zeroth = !(p > 0);

        // Every count sits between the slots of the extremes, but for a
        // decoded histogram that has some outside `[lowest, highest]`: there
        // the extreme is that bound itself.
        const first = if (self.min_value <= self.lowest) 0 else self.countsIndexOf(self.min_value);
        const last = if (self.max_value >= self.highest) self.counts.len - 1 else self.countsIndexOf(self.max_value);
        const at = first + positionAtRank(u64, self.counts[first .. last + 1], target, self.total_count);
        const high = self.highestEquivalentAtIndex(at);
        return if (zeroth) self.lowestEquivalent(high) else high;
    }

    /// The 1-based rank `max(1, round(p/100 * total))` that `valueAtPercentile`
    /// looks up, clamped to `[1, total]` (0 when empty). NaN counts as 0.
    pub fn rankAtPercentile(self: *const Histogram, p: f64) u64 {
        if (self.total_count == 0) return 0;
        // NaN counts as 0 (the minimum rank), like any other value below the range.
        const pct = if (std.math.isNan(p)) 0.0 else std.math.clamp(p, 0.0, 100.0);
        // p100 is the last sample exactly: a total past 2^53 does not survive the f64 product.
        if (pct >= 100.0) return self.total_count;
        const rank_f = pct / 100.0 * @as(f64, @floatFromInt(self.total_count)) + 0.5;
        // total_count near 2^64 rounds up to 2^64 as f64, which `@intFromFloat`
        // to u64 cannot take.
        var target: u64 = if (rank_f >= 18446744073709551616.0)
            self.total_count
        else
            @intFromFloat(rank_f);
        if (target == 0) target = 1;
        if (target > self.total_count) target = self.total_count;
        return target;
    }

    /// One-call snapshot of the common latency percentiles.
    pub fn percentileSnapshot(self: *const Histogram) PercentileSnapshot {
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

    /// Count recorded at values equivalent to `v` (same bucket slot;
    /// `v` is clamped like `record`).
    pub fn countAtValue(self: *const Histogram, v: u64) u64 {
        const clamped = std.math.clamp(v, self.lowest, self.highest);
        return self.counts[self.countsIndexOf(clamped)];
    }

    /// Total count recorded in `[lo, hi]` (inclusive, by equivalent range;
    /// both bounds clamped). 0 when `lo > hi`.
    pub fn countBetween(self: *const Histogram, lo: u64, hi: u64) u64 {
        if (lo > hi) return 0;
        const first = self.countsIndexOf(std.math.clamp(lo, self.lowest, self.highest));
        const last = self.countsIndexOf(std.math.clamp(hi, self.lowest, self.highest));
        var sum: u64 = 0;
        for (self.counts[first .. last + 1]) |c| sum += c;
        return sum;
    }

    /// The guaranteed maximum relative error of any reported value:
    /// `1 / sub_bucket_half_count` = `1 / 2^significant_bits`
    /// (0.098 % for sigfigs=3).
    pub fn maxRelativeError(self: *const Histogram) f64 {
        return 1.0 / @as(f64, @floatFromInt(self.sub_bucket_half_count));
    }

    /// Smallest value that shares `v`'s bucket slot.
    pub fn lowestEquivalent(self: *const Histogram, v: u64) u64 {
        const b = self.bucketIndexOf(v);
        return self.subBucketIndexOf(v, b) << (self.unit_magnitude + b);
    }

    /// Largest value that shares `v`'s bucket slot (what percentiles report).
    pub fn highestEquivalent(self: *const Histogram, v: u64) u64 {
        const b = self.bucketIndexOf(v);
        const low = self.subBucketIndexOf(v, b) << (self.unit_magnitude + b);
        return low + (self.sizeOfRangeAtBucket(b) - 1);
    }

    /// The counts slot of `v`, which must not pass the slot of `highest`: the
    /// inverse of `slotLowest` / `slotHighest`.
    pub fn slotOf(self: *const Histogram, v: u64) usize {
        return self.countsIndexOf(v);
    }

    /// The value `mean` and `stdDev` take for counts slot `idx`, its middle;
    /// 0 past the end.
    pub fn slotMedian(self: *const Histogram, idx: usize) u64 {
        if (idx >= self.counts.len) return 0;
        return self.medianEquivalentAtIndex(idx);
    }

    /// Smallest value of counts slot `idx` (`counts[idx]`); 0 past the end.
    pub fn slotLowest(self: *const Histogram, idx: usize) u64 {
        if (idx >= self.counts.len) return 0;
        const bs = self.bucketSubAtIndex(idx);
        return bs.sub << (self.unit_magnitude + bs.b);
    }

    /// Largest value of counts slot `idx` (what percentiles report); 0 past
    /// the end.
    pub fn slotHighest(self: *const Histogram, idx: usize) u64 {
        if (idx >= self.counts.len) return 0;
        return self.highestEquivalentAtIndex(idx);
    }

    /// Walk the non-empty slots in value order (`iter.zig`).
    pub fn recorded(self: *const Histogram) iter.Recorded {
        return .init(self);
    }
    /// Fixed-width intervals of `step` values (`iter.zig`).
    pub fn linear(self: *const Histogram, step: u64) iter.Linear {
        return .init(self, step);
    }
    /// Intervals growing by `base` from `first` (`iter.zig`).
    pub fn logarithmic(self: *const Histogram, first: u64, base: f64) iter.Logarithmic {
        return .init(self, first, base);
    }
    /// Percentile ticks, denser towards 100 (`iter.zig`).
    pub fn percentiles(self: *const Histogram, ticks_per_half_distance: u32) iter.Percentiles {
        return .init(self, ticks_per_half_distance);
    }

    // ── bucket geometry (internal) ──

    /// Logarithmic bucket of `v`: 0 while v fits bucket 0's full sub-bucket
    /// span, then +1 per doubling. OR-ing the mask floors the @clz result so
    /// small values land in bucket 0 without a branch.
    fn bucketIndexOf(self: *const Histogram, v: u64) u6 {
        const msb: u32 = 63 - @as(u32, @clz(v | self.sub_bucket_mask));
        const base: u32 = @as(u32, self.unit_magnitude) + @as(u32, self.sub_bucket_count_magnitude) - 1;
        return @intCast(msb - base);
    }

    /// Linear sub-bucket of `v` within bucket `b`: in [0, sub_bucket_count)
    /// for b == 0, in [half, sub_bucket_count) for b > 0.
    fn subBucketIndexOf(self: *const Histogram, v: u64, b: u6) u64 {
        return v >> (self.unit_magnitude + b);
    }

    /// Flat counts index: bucket 0 owns [0, 2*half); each later bucket adds
    /// `half` slots (its lower half aliases the previous bucket).
    fn countsIndexOf(self: *const Histogram, v: u64) usize {
        const b = self.bucketIndexOf(v);
        const sub = self.subBucketIndexOf(v, b);
        // `sub_bucket_half_count` is 2^(sub_bucket_count_magnitude - 1): a shift, not a multiply.
        return (@as(usize, b) << @intCast(self.sub_bucket_count_magnitude - 1)) + @as(usize, @intCast(sub));
    }

    /// Width of one sub-bucket slot in bucket `b` (the equivalent range).
    fn sizeOfRangeAtBucket(self: *const Histogram, b: u6) u64 {
        return @as(u64, 1) << (self.unit_magnitude + b);
    }

    /// Inverse of `countsIndexOf`: (bucket, sub-bucket) for a flat index.
    fn bucketSubAtIndex(self: *const Histogram, idx: usize) struct { b: u6, sub: u64 } {
        const half = self.sub_bucket_half_count;
        const b_raw = idx / half;
        if (b_raw < 2) return .{ .b = 0, .sub = @intCast(idx) };
        return .{ .b = @intCast(b_raw - 1), .sub = @intCast(idx % half + half) };
    }

    fn highestEquivalentAtIndex(self: *const Histogram, idx: usize) u64 {
        const bs = self.bucketSubAtIndex(idx);
        const low = bs.sub << (self.unit_magnitude + bs.b);
        return low + (self.sizeOfRangeAtBucket(bs.b) - 1);
    }

    fn medianEquivalentAtIndex(self: *const Histogram, idx: usize) u64 {
        const bs = self.bucketSubAtIndex(idx);
        const low = bs.sub << (self.unit_magnitude + bs.b);
        return low + self.sizeOfRangeAtBucket(bs.b) / 2;
    }
};

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

test {
    _ = @import("sweep_test.zig");
    _ = @import("iter.zig");
    _ = @import("wire.zig");
    _ = @import("packed_test.zig");
    _ = @import("fuzz_test.zig");
}
const eps = 1e-6;

test "empty accumulator snapshot is all zero" {
    const a = Accumulator.init();
    const s = a.snapshot();
    try testing.expectEqual(@as(u64, 0), s.sent);
    try testing.expectEqual(@as(u64, 0), s.received);
    try testing.expectEqual(@as(u64, 0), s.min_ns);
    try testing.expectEqual(@as(u64, 0), s.max_ns);
    try testing.expectApproxEqAbs(@as(f64, 0), s.mean_ns, eps);
    try testing.expectApproxEqAbs(@as(f64, 0), s.stddev_ns, eps);
    try testing.expectApproxEqAbs(@as(f64, 0), s.jitter_ns, eps);
    try testing.expectApproxEqAbs(@as(f64, 0), s.lossPct(), eps);
}

test "single sample" {
    var a = Accumulator.init();
    a.addSample(10);
    const s = a.snapshot();
    try testing.expectEqual(@as(u64, 1), s.sent);
    try testing.expectEqual(@as(u64, 1), s.received);
    try testing.expectEqual(@as(u64, 10), s.min_ns);
    try testing.expectEqual(@as(u64, 10), s.max_ns);
    try testing.expectApproxEqAbs(@as(f64, 10), s.mean_ns, eps);
    try testing.expectApproxEqAbs(@as(f64, 0), s.stddev_ns, eps);
    try testing.expectApproxEqAbs(@as(f64, 0), s.jitter_ns, eps);
    try testing.expectApproxEqAbs(@as(f64, 0), s.lossPct(), eps);
}

test "known set {10,12,14,16}: mean and population stddev" {
    var a = Accumulator.init();
    a.addSample(10);
    a.addSample(12);
    a.addSample(14);
    a.addSample(16);
    const s = a.snapshot();
    try testing.expectEqual(@as(u64, 4), s.sent);
    try testing.expectEqual(@as(u64, 4), s.received);
    try testing.expectEqual(@as(u64, 10), s.min_ns);
    try testing.expectEqual(@as(u64, 16), s.max_ns);
    try testing.expectApproxEqAbs(@as(f64, 13), s.mean_ns, eps);
    // population variance = (9 + 1 + 1 + 9) / 4 = 5
    try testing.expectApproxEqAbs(@sqrt(5.0), s.stddev_ns, eps);
}

test "loss accounting and lossPct" {
    var a = Accumulator.init();
    a.addSample(10);
    a.addLoss();
    a.addSample(20);
    const s = a.snapshot();
    try testing.expectEqual(@as(u64, 3), s.sent);
    try testing.expectEqual(@as(u64, 2), s.received);
    try testing.expectApproxEqAbs(100.0 / 3.0, s.lossPct(), 1e-4);
    // loss must not disturb timing state
    try testing.expectEqual(@as(u64, 10), s.min_ns);
    try testing.expectEqual(@as(u64, 20), s.max_ns);
    try testing.expectApproxEqAbs(@as(f64, 15), s.mean_ns, eps);
}

test "RFC 3550 jitter recurrence" {
    var a = Accumulator.init();
    a.addSample(10);
    a.addSample(20);
    // J = 0 + (|20 - 10| - 0) / 16 = 0.625
    try testing.expectApproxEqAbs(@as(f64, 0.625), a.snapshot().jitter_ns, eps);
    a.addSample(12);
    // J = 0.625 + (|12 - 20| - 0.625) / 16 = 1.0859375
    try testing.expectApproxEqAbs(@as(f64, 1.0859375), a.snapshot().jitter_ns, eps);
}

test "compute equals the streaming path" {
    const samples = [_]?u64{ 10, null, 14, 16 };
    const c = compute(&samples);

    var a = Accumulator.init();
    a.addSample(10);
    a.addLoss();
    a.addSample(14);
    a.addSample(16);
    const s = a.snapshot();

    try testing.expectEqual(@as(u64, 4), c.sent);
    try testing.expectEqual(@as(u64, 3), c.received);
    try testing.expectApproxEqAbs(40.0 / 3.0, c.mean_ns, eps);

    try testing.expectEqual(s.sent, c.sent);
    try testing.expectEqual(s.received, c.received);
    try testing.expectEqual(s.min_ns, c.min_ns);
    try testing.expectEqual(s.max_ns, c.max_ns);
    try testing.expectApproxEqAbs(s.mean_ns, c.mean_ns, eps);
    try testing.expectApproxEqAbs(s.stddev_ns, c.stddev_ns, eps);
    try testing.expectApproxEqAbs(s.jitter_ns, c.jitter_ns, eps);
    try testing.expectApproxEqAbs(s.lossPct(), c.lossPct(), eps);
}

test "reset returns to the empty snapshot" {
    var a = Accumulator.init();
    a.addSample(10);
    a.addLoss();
    a.addSample(20);
    a.reset();
    const s = a.snapshot();
    try testing.expectEqual(@as(u64, 0), s.sent);
    try testing.expectEqual(@as(u64, 0), s.received);
    try testing.expectEqual(@as(u64, 0), s.min_ns);
    try testing.expectEqual(@as(u64, 0), s.max_ns);
    try testing.expectApproxEqAbs(@as(f64, 0), s.mean_ns, eps);
    try testing.expectApproxEqAbs(@as(f64, 0), s.stddev_ns, eps);
    try testing.expectApproxEqAbs(@as(f64, 0), s.jitter_ns, eps);
    try testing.expectApproxEqAbs(@as(f64, 0), s.lossPct(), eps);
}

// ── Histogram tests ──────────────────────────────────────────────────────────

/// Deterministic 64-bit LCG (Knuth MMIX constants) for reproducible test data.
fn testLcg(state: *u64) u64 {
    state.* = state.* *% 6364136223846793005 +% 1442695040888963407;
    return state.* >> 11;
}

/// Oracle: true percentile of a sorted slice under the same rank rule the
/// histogram uses (the max(1, round(p/100 * n))-th smallest value).
fn sortedPercentile(sorted: []const u64, p: f64) u64 {
    var rank: u64 = @intFromFloat(p / 100.0 * @as(f64, @floatFromInt(sorted.len)) + 0.5);
    if (rank == 0) rank = 1;
    if (rank > sorted.len) rank = sorted.len;
    return sorted[@intCast(rank - 1)];
}

test "Histogram: empty behavior" {
    var h = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer h.deinit();
    try testing.expectEqual(@as(u64, 0), h.totalCount());
    try testing.expectEqual(@as(u64, 0), h.min());
    try testing.expectEqual(@as(u64, 0), h.max());
    try testing.expectApproxEqAbs(@as(f64, 0), h.mean(), eps);
    try testing.expectApproxEqAbs(@as(f64, 0), h.stdDev(), eps);
    try testing.expectEqual(@as(u64, 0), h.valueAtPercentile(50));
    try testing.expectEqual(@as(u64, 0), h.countAtValue(42));
    const p = h.percentileSnapshot();
    try testing.expectEqual(@as(u64, 0), p.total_count);
    try testing.expectEqual(@as(u64, 0), p.p50);
    try testing.expectEqual(@as(u64, 0), p.p999);
    try testing.expectEqual(@as(u64, 0), p.max);
}

test "Histogram: invalid configs are rejected" {
    const gpa = testing.allocator;
    try testing.expectError(error.InvalidConfig, Histogram.init(gpa, .{ .lowest = 0, .highest = 100 }));
    try testing.expectError(error.InvalidConfig, Histogram.init(gpa, .{ .highest = 100, .sigfigs = 0 }));
    try testing.expectError(error.InvalidConfig, Histogram.init(gpa, .{ .highest = 100, .sigfigs = 6 }));
    try testing.expectError(error.InvalidConfig, Histogram.init(gpa, .{ .lowest = 100, .highest = 199 }));
}

test "Histogram: single value is exact" {
    var h = try Histogram.init(testing.allocator, .{ .highest = 1_000_000, .sigfigs = 3 });
    defer h.deinit();
    h.record(42); // 42 < 2048 sub-buckets => unit resolution, exact
    try testing.expectEqual(@as(u64, 1), h.totalCount());
    try testing.expectEqual(@as(u64, 42), h.min());
    try testing.expectEqual(@as(u64, 42), h.max());
    try testing.expectEqual(@as(u64, 42), h.valueAtPercentile(0));
    try testing.expectEqual(@as(u64, 42), h.valueAtPercentile(50));
    try testing.expectEqual(@as(u64, 42), h.valueAtPercentile(100));
    try testing.expectApproxEqAbs(@as(f64, 42), h.mean(), eps);
    try testing.expectApproxEqAbs(@as(f64, 0), h.stdDev(), eps);
    try testing.expectEqual(@as(u64, 1), h.countAtValue(42));
    try testing.expectEqual(@as(u64, 0), h.countAtValue(41));
}

test "Histogram: uniform values collapse to one bucket" {
    var h = try Histogram.init(testing.allocator, .{ .highest = 1_000_000, .sigfigs = 3 });
    defer h.deinit();
    var i: usize = 0;
    while (i < 100) : (i += 1) h.record(1234);
    try testing.expectEqual(@as(u64, 100), h.totalCount());
    try testing.expectEqual(@as(u64, 100), h.countAtValue(1234));
    try testing.expectEqual(@as(u64, 1234), h.valueAtPercentile(0));
    try testing.expectEqual(@as(u64, 1234), h.valueAtPercentile(50));
    try testing.expectEqual(@as(u64, 1234), h.valueAtPercentile(99.9));
    try testing.expectEqual(@as(u64, 1234), h.valueAtPercentile(100));
    try testing.expectApproxEqAbs(@as(f64, 1234), h.mean(), eps);
    try testing.expectApproxEqAbs(@as(f64, 0), h.stdDev(), eps);
}

test "Histogram: ramp 1..1000 has exact percentiles, p0=min, p100=max" {
    // With sigfigs=3 every value <= 2047 is resolved exactly (unit buckets),
    // so the histogram must reproduce the sorted-array percentiles verbatim.
    var h = try Histogram.init(testing.allocator, .{ .highest = 3_600_000_000_000, .sigfigs = 3 });
    defer h.deinit();
    var v: u64 = 1;
    while (v <= 1000) : (v += 1) h.record(v);

    try testing.expectEqual(@as(u64, 1000), h.totalCount());
    try testing.expectEqual(h.min(), h.valueAtPercentile(0)); // p0 = min
    try testing.expectEqual(@as(u64, 1), h.min());
    try testing.expectEqual(h.max(), h.valueAtPercentile(100)); // p100 = max
    try testing.expectEqual(@as(u64, 1000), h.max());
    try testing.expectEqual(@as(u64, 500), h.valueAtPercentile(50));
    try testing.expectEqual(@as(u64, 900), h.valueAtPercentile(90));
    try testing.expectEqual(@as(u64, 950), h.valueAtPercentile(95));
    try testing.expectEqual(@as(u64, 990), h.valueAtPercentile(99));
    try testing.expectEqual(@as(u64, 999), h.valueAtPercentile(99.9));

    const p = h.percentileSnapshot();
    try testing.expectEqual(@as(u64, 500), p.p50);
    try testing.expectEqual(@as(u64, 999), p.p999);
    try testing.expectEqual(@as(u64, 1000), p.max);

    // mean of 1..n = (n+1)/2; population variance = (n^2 - 1) / 12.
    try testing.expectApproxEqAbs(@as(f64, 500.5), h.mean(), eps);
    try testing.expectApproxEqRel(@sqrt(999_999.0 / 12.0), h.stdDev(), 1e-9);

    try testing.expectEqual(@as(u64, 11), h.countBetween(10, 20));
    try testing.expectEqual(@as(u64, 1), h.countBetween(50, 50));
    try testing.expectEqual(@as(u64, 0), h.countBetween(60, 10));
    try testing.expectEqual(@as(u64, 1000), h.countBetween(1, 1000));
}

test "Histogram: LCG distribution vs sorted oracle within guaranteed error" {
    const n = 8192;
    var values: [n]u64 = undefined;
    var state: u64 = 0x9e3779b97f4a7c15;
    for (&values) |*v| v.* = testLcg(&state) % 1_000_000_000 + 1; // [1, 1e9]

    var sorted = values;
    std.sort.pdq(u64, &sorted, {}, std.sort.asc(u64));

    const percentiles = [_]f64{ 0, 10, 25, 50, 75, 90, 95, 99, 99.9, 100 };
    for ([_]u8{ 1, 2, 3, 4 }) |sf| {
        var h = try Histogram.init(testing.allocator, .{ .highest = 1_000_000_000, .sigfigs = sf });
        defer h.deinit();
        for (values) |v| h.record(v);
        try testing.expectEqual(@as(u64, n), h.totalCount());
        try testing.expectEqual(sorted[0], h.min());
        try testing.expectEqual(sorted[n - 1], h.max());

        const bound = h.maxRelativeError();
        for (percentiles) |p| {
            const truth = sortedPercentile(&sorted, p);
            const got = h.valueAtPercentile(p);
            // never under-reports, except percentile 0, the bucket's lowest value
            const over = if (p == 0) truth else got;
            const under = if (p == 0) got else truth;
            try testing.expect(over >= under);
            const rel = @as(f64, @floatFromInt(over - under)) / @as(f64, @floatFromInt(truth));
            try testing.expect(rel <= bound);
        }
    }
}

test "Histogram: max relative representation error <= 1/2^significant_bits" {
    for ([_]u8{ 2, 3 }) |sf| {
        var h = try Histogram.init(testing.allocator, .{ .highest = 3_600_000_000_000, .sigfigs = sf });
        defer h.deinit();
        const bound = h.maxRelativeError();
        // sigfigs=2 -> half count 128 -> 1/128; sigfigs=3 -> 1024 -> 1/1024.
        const expected_bound: f64 = if (sf == 2) 1.0 / 128.0 else 1.0 / 1024.0;
        try testing.expectApproxEqAbs(expected_bound, bound, 1e-12);

        var worst: f64 = 0;
        var v: u64 = 1;
        while (v <= 3_600_000_000_000) : (v = v * 3 / 2 + 1) { // geometric sweep
            const hi = h.highestEquivalent(v);
            const lo = h.lowestEquivalent(v);
            try testing.expect(lo <= v and v <= hi); // v inside its own slot
            const rel = @as(f64, @floatFromInt(hi - v)) / @as(f64, @floatFromInt(v));
            if (rel > worst) worst = rel;
        }
        try testing.expect(worst <= bound);
    }
}

test "Histogram: mean() uses the bucket's median-equivalent value, not its floor" {
    // Bucket 0 (values < 2048 at sigfigs=3) has unit-width sub-buckets, so a
    // ramp over 1..1000 can't distinguish "median of the slot" from "floor of
    // the slot" — both are the same integer there. Pick a value large enough
    // to land in a bucket whose slot width is > 1, where the distinction is
    // observable.
    var h = try Histogram.init(testing.allocator, .{ .highest = 10_000_000, .sigfigs = 3 });
    defer h.deinit();
    const v: u64 = 500_000;
    h.record(v);
    const lo = h.lowestEquivalent(v);
    const hi = h.highestEquivalent(v);
    try testing.expect(hi > lo); // this slot's width is > 1 (a real test, not vacuous)
    const want_mid = lo + (hi - lo + 1) / 2;
    try testing.expectApproxEqAbs(@as(f64, @floatFromInt(want_mid)), h.mean(), eps);
}

test "Histogram: recordCount equals repeated record" {
    var a = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer a.deinit();
    var b = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer b.deinit();
    a.recordCount(777, 5);
    a.recordCount(777, 0); // no-op
    var i: usize = 0;
    while (i < 5) : (i += 1) b.record(777);
    try testing.expectEqualSlices(u64, b.counts, a.counts);
    try testing.expectEqual(b.totalCount(), a.totalCount());
    try testing.expectEqual(b.min(), a.min());
    try testing.expectEqual(b.max(), a.max());
}

test "Histogram: recordCount with n = 0 records nothing, not even the extremes" {
    // `recordCount(v, n)` records `n` occurrences of `v`; zero occurrences
    // must leave the histogram exactly as it was -- `max()` included, which
    // reports `max_value` directly. Mutation: dropping the `n == 0`
    // early return survived (min/max then moved with no count behind them).
    var h = try Histogram.init(std.testing.allocator, .{ .highest = 1_000_000 });
    defer h.deinit();
    h.recordCount(500, 0);
    try std.testing.expectEqual(@as(u64, 0), h.totalCount());
    try std.testing.expectEqual(@as(u64, 0), h.max());
    h.record(10);
    h.recordCount(900_000, 0);
    try std.testing.expectEqual(@as(u64, 10), h.max());
}

test "Histogram: out-of-range records clamp without corrupting counts" {
    var h = try Histogram.init(testing.allocator, .{ .lowest = 1, .highest = 1000 });
    defer h.deinit();
    h.record(0); // below lowest -> counted as 1
    h.record(std.math.maxInt(u64)); // above highest -> counted as 1000
    h.record(5_000); // above highest -> counted as 1000
    try testing.expectEqual(@as(u64, 3), h.totalCount());
    try testing.expectEqual(@as(u64, 1), h.min());
    try testing.expectEqual(@as(u64, 1000), h.max());
    try testing.expectEqual(@as(u64, 1), h.countAtValue(1));
    try testing.expectEqual(@as(u64, 2), h.countAtValue(1000));
    try testing.expectEqual(@as(u64, 3), h.countBetween(1, 1000));
    try testing.expectEqual(@as(u64, 1000), h.valueAtPercentile(100));
}

test "Histogram: add merge equals recording both sets into one" {
    const gpa = testing.allocator;
    var h1 = try Histogram.init(gpa, .{ .highest = 1_000_000_000 });
    defer h1.deinit();
    var h2 = try Histogram.init(gpa, .{ .highest = 1_000_000_000 });
    defer h2.deinit();
    var all = try Histogram.init(gpa, .{ .highest = 1_000_000_000 });
    defer all.deinit();

    var state: u64 = 12345;
    var i: usize = 0;
    while (i < 2000) : (i += 1) {
        const v = testLcg(&state) % 1_000_000_000 + 1;
        if (i % 2 == 0) h1.record(v) else h2.record(v);
        all.record(v);
    }

    try h1.add(&h2);
    try testing.expectEqualSlices(u64, all.counts, h1.counts);
    try testing.expectEqual(all.totalCount(), h1.totalCount());
    try testing.expectEqual(all.min(), h1.min());
    try testing.expectEqual(all.max(), h1.max());
    for ([_]f64{ 0, 50, 99, 99.9, 100 }) |p| {
        try testing.expectEqual(all.valueAtPercentile(p), h1.valueAtPercentile(p));
    }

    // Merging an empty histogram must not disturb min/max.
    var empty = try Histogram.init(gpa, .{ .highest = 1_000_000_000 });
    defer empty.deinit();
    const min_before = h1.min();
    try h1.add(&empty);
    try testing.expectEqual(min_before, h1.min());

    // Different config -> rejected.
    var other = try Histogram.init(gpa, .{ .highest = 1_000_000_000, .sigfigs = 2 });
    defer other.deinit();
    try testing.expectError(error.IncompatibleConfig, h1.add(&other));
}

test "Histogram: reset empties and the histogram stays usable" {
    var h = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer h.deinit();
    h.record(100);
    h.record(200_000);
    h.reset();
    try testing.expectEqual(@as(u64, 0), h.totalCount());
    try testing.expectEqual(@as(u64, 0), h.min());
    try testing.expectEqual(@as(u64, 0), h.max());
    try testing.expectEqual(@as(u64, 0), h.valueAtPercentile(50));
    h.record(500);
    try testing.expectEqual(@as(u64, 1), h.totalCount());
    try testing.expectEqual(@as(u64, 500), h.valueAtPercentile(50));
}

test "Histogram: wiring pattern alongside Accumulator" {
    // The documented pattern: one probe stream feeds both the zero-alloc
    // Accumulator (moments, jitter, loss) and the opt-in Histogram
    // (percentiles). Their overlapping views must agree.
    var acc = Accumulator.init();
    var hist = try Histogram.init(testing.allocator, .{ .highest = 10_000_000_000, .sigfigs = 3 });
    defer hist.deinit();

    const rtts = [_]u64{ 900, 1000, 1000, 1100, 1200, 1500, 2000 };
    for (rtts) |rtt| {
        acc.addSample(rtt);
        hist.record(rtt);
    }
    acc.addLoss(); // losses go only to the Accumulator

    const s = acc.snapshot();
    const p = hist.percentileSnapshot();
    try testing.expectEqual(s.received, p.total_count);
    try testing.expectEqual(s.min_ns, p.min);
    try testing.expectEqual(s.max_ns, p.max);
    try testing.expectEqual(@as(u64, 1100), p.p50); // 4th of 7, exact range
    try testing.expectEqual(@as(u64, 2000), p.p99);
    try testing.expectApproxEqAbs(s.mean_ns, hist.mean(), eps); // exact buckets here
}

fn medianOracle(gpa: std.mem.Allocator, a: []const u64) !?u64 {
    if (a.len == 0) return null;
    const c = try gpa.dupe(u64, a);
    defer gpa.free(c);
    std.mem.sort(u64, c, {}, std.sort.asc(u64));
    return c[(c.len - 1) / 2];
}

test "median: empty, one, two, odd, even (lower middle)" {
    var e: [0]u64 = .{};
    try std.testing.expectEqual(@as(?u64, null), median(&e));
    var one = [_]u64{7};
    try std.testing.expectEqual(@as(?u64, 7), median(&one));
    var two = [_]u64{ 9, 3 };
    try std.testing.expectEqual(@as(?u64, 3), median(&two));
    var odd = [_]u64{ 5, 1, 4, 2, 3 };
    try std.testing.expectEqual(@as(?u64, 3), median(&odd));
    var even = [_]u64{ 40, 10, 30, 20 };
    try std.testing.expectEqual(@as(?u64, 20), median(&even));
    var ext = [_]u64{ std.math.maxInt(u64), 0, std.math.maxInt(u64), 0, 1 };
    try std.testing.expectEqual(@as(?u64, 1), median(&ext));
}

test "medianWith: lower equals median; upper is element n/2; odd and single counts agree" {
    var e: [0]u64 = .{};
    try std.testing.expectEqual(@as(?u64, null), medianWith(&e, .lower));
    try std.testing.expectEqual(@as(?u64, null), medianWith(&e, .upper));
    var one = [_]u64{7};
    try std.testing.expectEqual(@as(?u64, 7), medianWith(&one, .lower));
    try std.testing.expectEqual(@as(?u64, 7), medianWith(&one, .upper));
    var two = [_]u64{ 9, 3 };
    try std.testing.expectEqual(@as(?u64, 3), medianWith(&two, .lower));
    two = .{ 9, 3 };
    try std.testing.expectEqual(@as(?u64, 9), medianWith(&two, .upper));
    var odd = [_]u64{ 5, 1, 4, 2, 3 };
    try std.testing.expectEqual(@as(?u64, 3), medianWith(&odd, .lower));
    odd = .{ 5, 1, 4, 2, 3 };
    try std.testing.expectEqual(@as(?u64, 3), medianWith(&odd, .upper));
    var even = [_]u64{ 40, 10, 30, 20 };
    try std.testing.expectEqual(@as(?u64, 20), medianWith(&even, .lower));
    even = .{ 40, 10, 30, 20 };
    try std.testing.expectEqual(@as(?u64, 30), medianWith(&even, .upper));
    var ext = [_]u64{ std.math.maxInt(u64), 0, std.math.maxInt(u64), 0 };
    try std.testing.expectEqual(@as(?u64, std.math.maxInt(u64)), medianWith(&ext, .upper));
    // Duplicates around the middle.
    var dup = [_]u64{ 5, 5, 5, 9, 5, 9 };
    try std.testing.expectEqual(@as(?u64, 5), medianWith(&dup, .lower));
    dup = .{ 5, 5, 5, 9, 5, 9 };
    try std.testing.expectEqual(@as(?u64, 5), medianWith(&dup, .upper));
    dup = .{ 5, 9, 9, 9, 5, 9 };
    try std.testing.expectEqual(@as(?u64, 9), medianWith(&dup, .upper));
}

test "medianWith: both picks match a full sort on random inputs" {
    const gpa = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x4d45_4457);
    const rnd = prng.random();
    var buf: [200]u64 = undefined;
    for (0..300) |_| {
        const n = rnd.uintAtMost(usize, buf.len);
        const spread = rnd.uintAtMost(u64, 20) + 1;
        for (buf[0..n]) |*x| x.* = rnd.uintLessThan(u64, spread);
        const sorted = try gpa.dupe(u64, buf[0..n]);
        defer gpa.free(sorted);
        std.mem.sortUnstable(u64, sorted, {}, std.sort.asc(u64));
        const lo: ?u64 = if (n == 0) null else sorted[(n - 1) / 2];
        const hi: ?u64 = if (n == 0) null else sorted[n / 2];
        var c1: [200]u64 = undefined;
        @memcpy(c1[0..n], buf[0..n]);
        try std.testing.expectEqual(lo, medianWith(c1[0..n], .lower));
        @memcpy(c1[0..n], buf[0..n]);
        try std.testing.expectEqual(hi, medianWith(c1[0..n], .upper));
    }
}

test "median: matches a full sort on random inputs (incl. many duplicates)" {
    const gpa = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x6d656469616e);
    const rnd = prng.random();
    var buf: [300]u64 = undefined;
    for (0..2000) |iter_no| {
        const n = rnd.uintLessThan(usize, buf.len + 1);
        const modulus: u64 = switch (iter_no % 3) {
            0 => 3,
            1 => 50,
            else => std.math.maxInt(u64),
        };
        for (buf[0..n]) |*v| v.* = rnd.uintLessThan(u64, modulus);
        const want = try medianOracle(gpa, buf[0..n]);
        try std.testing.expectEqual(want, median(buf[0..n]));
    }
}

test "median: 100k sorted, reverse-sorted, all-equal, organ-pipe input" {
    const gpa = std.testing.allocator;
    const n = 100_000;
    const a = try gpa.alloc(u64, n);
    defer gpa.free(a);
    for (a, 0..) |*v, i| v.* = i;
    try std.testing.expectEqual(@as(?u64, (n - 1) / 2), median(a));
    for (a, 0..) |*v, i| v.* = n - i;
    try std.testing.expectEqual(@as(?u64, (n - 1) / 2 + 1), median(a));
    @memset(a, 42);
    try std.testing.expectEqual(@as(?u64, 42), median(a));
    for (a, 0..) |*v, i| v.* = if (i < n / 2) i else n - i;
    const want = try medianOracle(gpa, a);
    try std.testing.expectEqual(want, median(a));
}

test "median: the introselect fallback (budget 0 and 1) agrees with a sort" {
    const gpa = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(1);
    const rnd = prng.random();
    const a = try gpa.alloc(u64, 5000);
    defer gpa.free(a);
    for ([_]usize{ 0, 1 }) |budget| {
        for (a) |*v| v.* = rnd.uintLessThan(u64, 1000);
        const k = rnd.uintLessThan(usize, a.len);
        const c = try gpa.dupe(u64, a);
        defer gpa.free(c);
        std.mem.sort(u64, c, {}, std.sort.asc(u64));
        try std.testing.expectEqual(c[k], select(a, k, budget));
    }
}

// ── tests added by the whole-module mutation run (2026-12) ───────────────────
// Expected values are worked out by hand from the documented definitions
// (RFC 3550 jitter J += (|D| - J) / 16, population stddev, slot geometry of
// the stated configuration), not read back from the module.

test "merge: an empty other changes nothing, the jitter continues from the last sample" {
    var a = Accumulator.init();
    a.addSample(100);
    a.addSample(200); // D = 100: J = 100 / 16 = 6.25
    var e = Accumulator.init();
    e.addLoss();
    e.addLoss();
    a.merge(e);
    try testing.expectEqual(@as(u64, 4), a.sent);
    try testing.expectEqual(@as(u64, 2), a.received);
    a.addSample(300); // D = 100: J = 6.25 + (100 - 6.25) / 16 = 12.109375
    try testing.expectEqual(@as(f64, 12.109375), a.snapshot().jitter_ns);
}

test "merge: two single-sample accumulators, and the seam for the next sample" {
    var x = Accumulator.init();
    x.addSample(100);
    var y = Accumulator.init();
    y.addSample(300);
    x.merge(y);
    var s = x.snapshot();
    try testing.expectEqual(@as(u64, 2), s.received);
    try testing.expectEqual(@as(u64, 100), s.min_ns);
    try testing.expectEqual(@as(u64, 300), s.max_ns);
    try testing.expectEqual(@as(f64, 200), s.mean_ns);
    try testing.expectEqual(@as(f64, 100), s.stddev_ns); // values 100, 300: variance 10000
    try testing.expectEqual(@as(f64, 0), s.jitter_ns);
    x.addSample(500); // continues from other's last sample 300: D = 200, J = 200 / 16
    s = x.snapshot();
    try testing.expectEqual(@as(f64, 12.5), s.jitter_ns);
}

test "merge: into an accumulator that only saw losses keeps the losses" {
    var l = Accumulator.init();
    l.addLoss();
    l.addLoss();
    l.addLoss();
    var o = Accumulator.init();
    o.addSample(10);
    o.addSample(30);
    l.merge(o);
    try testing.expectEqual(@as(u64, 5), l.sent);
    try testing.expectEqual(@as(u64, 2), l.received);
    try testing.expectApproxEqAbs(@as(f64, 60), l.snapshot().lossPct(), 1e-9);
}

test "merge: the jitter is weighted by received replies" {
    var a = Accumulator.init();
    a.addSample(100);
    a.addSample(200); // J = 6.25
    a.addSample(300); // J = 6.25 + (100 - 6.25) / 16 = 12.109375
    var b = Accumulator.init();
    b.addSample(1000);
    b.addSample(1160); // J = 160 / 16 = 10
    a.merge(b);
    // (12.109375 * 3 + 10 * 2) / 5
    try testing.expectEqual(@as(f64, 11.265625), a.snapshot().jitter_ns);
}

test "Histogram.init: the widest legal geometry (unit + sub-bucket magnitude 63) is accepted, one more is not" {
    const opts: HistogramOptions = .{ .lowest = @as(u64, 1) << 52, .highest = @as(u64, 1) << 62, .sigfigs = 3 };
    var h = try Histogram.init(testing.allocator, opts);
    defer h.deinit();
    try testing.expectEqual(try Histogram.countsLen(opts), h.counts.len);
    h.record(opts.highest);
    try testing.expectEqual(opts.highest, h.max());
    try testing.expectError(error.InvalidConfig, Histogram.init(testing.allocator, .{ .lowest = @as(u64, 1) << 53, .highest = @as(u64, 1) << 62, .sigfigs = 3 }));
    try testing.expectError(error.InvalidConfig, Histogram.countsLen(.{ .lowest = @as(u64, 1) << 53, .highest = @as(u64, 1) << 62, .sigfigs = 3 }));
}

test "slot queries with lowest > 1: clamped counts, slot bounds, the mean of slot midpoints" {
    // lowest 1000, sigfigs 3: unit magnitude 9 (2^9 = 512 <= 1000), 2048 sub-buckets,
    // so every slot of bucket 0 is 512 wide: [512, 1023], [1024, 1535], ...
    var h = try Histogram.init(testing.allocator, .{ .lowest = 1000, .highest = 1_000_000, .sigfigs = 3 });
    defer h.deinit();
    h.recordCount(1000, 3);
    h.record(1500);
    try testing.expectEqual(@as(u64, 3), h.countAtValue(50)); // clamped up to lowest, like record
    try testing.expectEqual(@as(u64, 3), h.countBetween(1, 50)); // both bounds clamp to lowest
    try testing.expectEqual(@as(u64, 4), h.countBetween(1, 1535));
    try testing.expectEqual(@as(u64, 1024), h.lowestEquivalent(1500));
    try testing.expectEqual(@as(u64, 1535), h.highestEquivalent(1500));
    const idx = h.countsIndexOf(1500);
    try testing.expectEqual(@as(u64, 1024), h.slotLowest(idx));
    try testing.expectEqual(@as(u64, 1535), h.slotHighest(idx));
    // past the end: 0, not a computed slot
    try testing.expectEqual(@as(u64, 0), h.slotLowest(h.counts.len));
    try testing.expectEqual(@as(u64, 0), h.slotHighest(h.counts.len));
    // slot midpoints: [512, 1023] -> 768, [1024, 1535] -> 1280: (3 * 768 + 1280) / 4
    try testing.expectEqual(@as(f64, 896), h.mean());
}

test "an empty histogram answers 0 to percentiles whatever lowest is" {
    var h = try Histogram.init(testing.allocator, .{ .lowest = 1000, .highest = 1_000_000 });
    defer h.deinit();
    try testing.expectEqual(@as(u64, 0), h.valueAtPercentile(50));
    try testing.expectEqual(@as(u64, 0), h.valueAtPercentile(100));
    try testing.expectEqual(@as(u64, 0), h.rankAtPercentile(50));
    try testing.expectEqual(@as(u64, 0), h.min());
}

test "reset forgets the old minimum and maximum" {
    var h = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer h.deinit();
    h.record(5);
    h.record(900);
    h.reset();
    try testing.expectEqual(@as(u64, 0), h.totalCount());
    h.record(10);
    try testing.expectEqual(@as(u64, 10), h.min());
    try testing.expectEqual(@as(u64, 10), h.max());
}

test "add: into a histogram holding one sample, and the incompatible configurations" {
    var a = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer a.deinit();
    var b = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer b.deinit();
    a.record(5);
    b.record(7);
    try a.add(&b);
    try testing.expectEqual(@as(u64, 2), a.totalCount());
    try testing.expectEqual(@as(u64, 5), a.min());
    try testing.expectEqual(@as(u64, 7), a.max());
    try testing.expectEqual(@as(u64, 1), a.countAtValue(5));
    try testing.expectEqual(@as(u64, 1), a.countAtValue(7));
    // each field alone makes the merge refuse
    var lo = try Histogram.init(testing.allocator, .{ .lowest = 2, .highest = 1_000_000 });
    defer lo.deinit();
    var hi = try Histogram.init(testing.allocator, .{ .highest = 2_000_000 });
    defer hi.deinit();
    var sf = try Histogram.init(testing.allocator, .{ .highest = 1_000_000, .sigfigs = 2 });
    defer sf.deinit();
    try testing.expectError(error.IncompatibleConfig, a.add(&lo));
    try testing.expectError(error.IncompatibleConfig, a.add(&hi));
    try testing.expectError(error.IncompatibleConfig, a.add(&sf));
}

test "add: other's total fits exactly into the room that is left" {
    const max = std.math.maxInt(u64);
    var a = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer a.deinit();
    var b = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer b.deinit();
    a.recordCount(5, max - 3);
    b.recordCount(7, 3);
    try a.add(&b);
    try testing.expectEqual(@as(u64, max), a.totalCount());
    try testing.expectEqual(@as(u64, 5), a.min());
    try testing.expectEqual(@as(u64, 7), a.max()); // all three of other's samples were taken
}

test "add: a saturated merge takes other's exact minimum when its slot was taken" {
    const max = std.math.maxInt(u64);
    var a = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer a.deinit();
    var b = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer b.deinit();
    a.recordCount(1_000_000, max - 5); // room for 5 more
    // 5001 sits in the 4-wide slot [5000, 5003] (4096..8191 is 4 wide at 3 figures)
    b.recordCount(5001, 4);
    b.recordCount(900_000, 4);
    try a.add(&b);
    try testing.expectEqual(@as(u64, max), a.totalCount()); // 4 + 1 of the 8 were taken
    try testing.expectEqual(@as(u64, 5001), a.min()); // all four 5001 were recorded
}

test "recordCorrectedCount with n = 0 records nothing, not even a new minimum" {
    var h = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer h.deinit();
    h.record(100_000);
    h.recordCorrectedCount(5000, 0, 1000);
    try testing.expectEqual(@as(u64, 1), h.totalCount());
    try testing.expectEqual(@as(u64, 100_000), h.min());
    try testing.expectEqual(@as(u64, 100_000), h.max());
}

test "percentileSnapshot: p50 p90 p95 p99 p99.9 of 1..1000" {
    var h = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer h.deinit();
    for (1..1001) |v| h.record(v);
    // slots are one wide up to 2047, so the value at rank r is r
    const s = h.percentileSnapshot();
    try testing.expectEqual(@as(u64, 1000), s.total_count);
    try testing.expectEqual(@as(u64, 1), s.min);
    try testing.expectEqual(@as(u64, 500), s.p50);
    try testing.expectEqual(@as(u64, 900), s.p90);
    try testing.expectEqual(@as(u64, 950), s.p95);
    try testing.expectEqual(@as(u64, 990), s.p99);
    try testing.expectEqual(@as(u64, 999), s.p999);
    try testing.expectEqual(@as(u64, 1000), s.max);
}

test "countBetween and countAtValue clamp the upper bound to highest as well" {
    var h = try Histogram.init(testing.allocator, .{ .highest = 1_000_000 });
    defer h.deinit();
    h.record(10);
    h.record(5_000_000); // clamped to highest
    try testing.expectEqual(@as(u64, 2), h.countBetween(0, std.math.maxInt(u64)));
    try testing.expectEqual(@as(u64, 1), h.countAtValue(std.math.maxInt(u64)));
}

test "percentile 0 is the lowest value of the minimum's bucket, as in HdrHistogram_c" {
    var h = try Histogram.init(testing.allocator, .{ .highest = 3_600_000_000_000, .sigfigs = 3 });
    defer h.deinit();
    // 3 significant figures: 1_000_000 lies in the bucket [999_936, 1_000_447] (width 512).
    h.record(1_000_000);
    h.record(2_000_000);
    try testing.expectEqual(@as(u64, 999_936), h.valueAtPercentile(0));
    try testing.expectEqual(@as(u64, 999_936), h.valueAtPercentile(-5));
    try testing.expectEqual(@as(u64, 999_936), h.valueAtPercentile(std.math.nan(f64)));
    // any p above 0 keeps the highest value of the bucket
    try testing.expectEqual(@as(u64, 1_000_447), h.valueAtPercentile(0.001));
}
