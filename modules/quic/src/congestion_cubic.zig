// SPDX-License-Identifier: MIT

//! CUBIC (RFC 9438) with HyStart++ (RFC 9406), in integers.
//!
//! Time in the cubic is counted in 1/1024 s and windows in octets, as ngtcp2 does it. With windows
//! up to `congestion.max_window` and |t - K| up to one hour every product fits 64 bits. `K` comes
//! from an integer cube root that is never above the true value and less than 1/1024 s below it.

const std = @import("std");
const types = @import("types.zig");
const congestion = @import("congestion.zig");
const Instant = types.Instant;
const max_window = congestion.max_window;

/// Beyond an hour from the inflection point the curve is not followed further.
const max_time: u64 = 3600 << 10;

/// The largest y with y^3 <= n.
pub fn cubeRoot(n: u64) u64 {
    var rest = n;
    var y: u64 = 0;
    var s: u6 = 63;
    while (true) : (s -= 3) {
        y *= 2;
        const step = 3 * y * (y + 1) + 1;
        if (rest >> s >= step) {
            rest -= step << s;
            y += 1;
        }
        if (s == 0) return y;
    }
}

pub const Cubic = struct {
    window: u64,
    threshold: u64 = congestion.no_threshold,
    /// The window before the last reduction (RFC 9438 §4.1.2), 0: there was none.
    prior: u64 = 0,
    /// W_max. 0: the next congestion avoidance starts on the plateau (§4.8, §4.10).
    max: u64 = 0,
    /// K in 1/1024 s.
    k: u64 = 0,
    /// The Reno-friendly estimate W_est.
    estimate: u64 = 0,
    /// When this stage of congestion avoidance began. Null: with the next acknowledged octets.
    epoch: ?Instant = null,
    /// Since when the window has not been in full use; that time does not count (§5.8).
    paused: ?Instant = null,
    carry: u64 = 0,
    estimate_carry: u64 = 0,
    start: HyStart = .{},

    pub fn onAcked(c: *Cubic, a: *const congestion.Acked) void {
        const octets = @min(a.octets, max_window);
        if (c.window < c.threshold) {
            c.slowStart(a, octets);
        } else if (octets == 0) {
            if (c.epoch != null and c.paused == null) c.paused = a.now;
        } else {
            c.avoidance(a, octets);
        }
        if (a.idle and c.paused == null and c.epoch != null) c.paused = a.now;
    }

    fn slowStart(c: *Cubic, a: *const congestion.Acked, octets: u64) void {
        // RFC 9406 §4.3: only the first slow start, which has no threshold yet.
        const first = c.threshold == congestion.no_threshold;
        c.window = @min(max_window, c.window + if (first and c.start.conservative()) octets / HyStart.growth_divisor else octets);
        if (first and c.start.onAck(a)) {
            // §4.2: the threshold is the window. RFC 9438 §4.10: begin on the plateau.
            c.threshold = c.window;
            c.max = 0;
            c.begin(a.now);
        }
    }

    fn begin(c: *Cubic, now: Instant) void {
        c.epoch = now;
        c.paused = null;
        if (c.max != 0) return;
        c.max = c.window;
        c.k = 0;
        c.estimate = c.window;
        if (c.prior == 0) c.prior = c.window;
    }

    fn avoidance(c: *Cubic, a: *const congestion.Acked, octets: u64) void {
        if (c.epoch == null) c.begin(a.now);
        if (c.paused) |since| {
            c.epoch = @min(a.now, c.epoch.? +| (a.sent -| since));
            c.paused = null;
        }
        const t = a.now -| c.epoch.?;
        const mss: u64 = a.max_datagram;
        const curve = c.at(t, mss);
        // §4.4: the window one RTT ahead, but not beyond 1.5 windows.
        const target = std.math.clamp(c.at(t +| a.smoothed_rtt, mss), c.window, c.window + c.window / 2);

        // §4.3: alpha = 3 (1 - 0.7) / (1 + 0.7) = 9/17 until the old window is reached, then 1.
        const weight: u64 = if (c.estimate < c.prior) 9 else 17;
        const sum = c.estimate_carry + weight * octets * mss;
        c.estimate = @min(max_window, c.estimate + sum / (17 * c.window));
        c.estimate_carry = sum % (17 * c.window);

        if (c.estimate > curve) {
            c.window = @max(c.window, c.estimate);
        } else {
            const grow = c.carry + (target - c.window) * octets;
            const before = c.window;
            c.window = @min(max_window, before + grow / before);
            c.carry = grow % before;
        }
    }

    /// W_cubic (§4.2) `t` ns into the stage.
    fn at(c: *const Cubic, t: u64, mss: u64) u64 {
        const x = (t / std.time.ns_per_s << 10) + (t % std.time.ns_per_s << 10) / std.time.ns_per_s;
        const d: u64 = @min(max_time, if (x < c.k) c.k - x else x - c.k);
        // 0.4 * mss * d^3, d in 1/1024 s: below 2^63 for the longest d and the largest datagram.
        const delta = ((d * d >> 10) * d >> 10) * mss * 2 / 5 >> 10;
        return if (x < c.k) c.max -| delta else @min(max_window * 2, c.max + delta);
    }

    /// §4.6, §4.7, with the window rather than the octets in flight as the base: only a window in
    /// full use grows, so the two do not drift apart.
    pub fn onCongestion(c: *Cubic, max_datagram: u16) void {
        const least = congestion.minimumWindow(max_datagram);
        c.max = @max(least, if (c.window < c.max) c.window * 17 / 20 else c.window);
        c.prior = c.window;
        c.threshold = @max(least, c.window * 7 / 10);
        c.window = c.threshold;
        c.estimate = c.window;
        // K = cbrt((W_max - cwnd) / C) with C = 0.4 segments per s^3, scaled by 2^30 under the root.
        // With 32 bits of window the product stays under 2^64.
        c.k = cubeRoot((c.max -| c.window) * (5 << 29) / max_datagram);
        c.epoch = null;
        c.paused = null;
        c.carry = 0;
        c.estimate_carry = 0;
    }

    /// §4.8.
    pub fn onPersistentCongestion(c: *Cubic, max_datagram: u16) void {
        c.window = congestion.minimumWindow(max_datagram);
        c.max = 0;
        c.k = 0;
        c.epoch = null;
        c.paused = null;
        c.carry = 0;
        c.estimate_carry = 0;
        c.start = .{};
    }
};

/// RFC 9406: leaves slow start when the round trip grows, before packets are lost.
///
/// A round ends with the acknowledgment of a packet sent after the round began. The RFC says so with
/// a packet number; the send time does the same across three number spaces.
pub const HyStart = struct {
    round_end: ?Instant = null,
    last_min: u64 = none,
    current_min: u64 = none,
    samples: u32 = 0,
    /// The round of conservative slow start, 0: standard slow start.
    css_round: u8 = 0,
    css_baseline: u64 = none,

    const none = std.math.maxInt(u64);
    pub const min_threshold = 4 * std.time.ns_per_ms;
    pub const max_threshold = 16 * std.time.ns_per_ms;
    pub const min_samples = 8;
    pub const growth_divisor = 4;
    pub const css_rounds = 5;

    fn conservative(h: *const HyStart) bool {
        return h.css_round != 0;
    }

    /// True: slow start is over.
    fn onAck(h: *HyStart, a: *const congestion.Acked) bool {
        if (h.round_end == null or a.newest_sent > h.round_end.?) {
            h.round_end = a.last_sent;
            h.last_min = h.current_min;
            h.current_min = none;
            h.samples = 0;
            if (h.css_round != 0) h.css_round += 1;
        }
        if (a.rtt) |r| {
            h.current_min = @min(h.current_min, r);
            h.samples +|= 1;
        }
        const enough = h.samples >= min_samples;
        if (h.css_round != 0) {
            if (enough and h.current_min < h.css_baseline) {
                // The growth was an accident: back to standard slow start.
                h.css_baseline = none;
                h.css_round = 0;
                return false;
            }
            return h.css_round > css_rounds;
        }
        if (enough and h.current_min != none and h.last_min != none) {
            const threshold = std.math.clamp(h.last_min / 8, min_threshold, max_threshold);
            if (h.current_min >= h.last_min +| threshold) {
                h.css_baseline = h.current_min;
                h.css_round = 1;
            }
        }
        return false;
    }
};
