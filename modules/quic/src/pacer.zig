// SPDX-License-Identifier: MIT

//! Spreads a congestion window over the round trip (RFC 9002 §7.7): a token bucket whose tokens are
//! octets. It fills at a multiple of window / smoothed RTT and holds what one batch may take.
//!
//! The bucket holds one millisecond's worth, at least 10 datagrams (the initial window of §7.2) and
//! at most 64 KiB (one GSO send). On a slow path the ten datagrams shrink, once slow start is over or
//! the controller has a rate of its own (`setRate`): at once they are a tenth of a second of a link of
//! 1 Mbit/s. A sender that
//! found the bucket empty is told to come back when a millisecond's worth is there, at least one
//! datagram: at speed it sends in batches, not packet by packet.

const std = @import("std");
const types = @import("types.zig");
const Instant = types.Instant;

pub const burst_datagrams = 10;
pub const max_burst = 64 * 1024;
/// The ten datagrams only as far as they are no more than so many milliseconds of the controller's own
/// rate, or after slow start of a window per round trip.
pub const burst_ms = 20;
/// How much is sent in one go when there is enough speed for it.
const batch_ns = std.time.ns_per_ms;

/// Rates are octets per 2^30 ns, tokens 1/2^16 octets.
const rate_bits = 30;
const token_bits = 16;

pub const Pacer = struct {
    rate: u64 = 1,
    tokens: u64,
    capacity: u64,
    /// Up to when the bucket is filled.
    filled_at: Instant = 0,

    /// A full bucket.
    pub fn init(max_datagram: u16) Pacer {
        const full = @as(u64, burst_datagrams) * max_datagram << token_bits;
        return .{ .tokens = full, .capacity = full };
    }

    /// The window or the round trip changed. The gain leaves room to use a growing window: 2 in
    /// slow start, 1.25 after it (§7.7 asks for a small factor; both as ngtcp2 and Linux).
    ///
    /// The bucket holds ten datagrams at least in slow start; after it as far as they are no more than
    /// `burst_ms` of a window per round trip, and two datagrams at least.
    pub fn update(p: *Pacer, now: Instant, window: u64, smoothed_rtt: u64, slow_start: bool, max_datagram: u16) void {
        p.fill(now);
        // window <= 4 GiB (congestion.max_window), so this stays under 2^63.
        const gained = if (slow_start) window * 2 else window + window / 4;
        p.rate = @max(1, (gained << rate_bits) / @max(1, smoothed_rtt));
        const ten = @as(u64, burst_datagrams) * max_datagram;
        // What the path carries, without the gain. In slow start the window is no measure of that yet.
        const spell = if (slow_start) ten else @min(ten, window * (burst_ms * std.time.ns_per_ms) / @max(1, smoothed_rtt));
        const least = @max(2 * @as(u64, max_datagram), spell);
        const octets: u64 = @max(least, @min(p.batch(), max_burst));
        p.capacity = octets << token_bits;
        p.tokens = @min(p.tokens, p.capacity);
    }

    /// The rate of a controller that has one of its own, in octets per second, and what that
    /// controller lets leave at once (`quantum`, octets). The bucket holds `update`'s ten datagrams
    /// as far as they are no more than `burst_ms` of the rate, the quantum where that is less, one
    /// datagram at least and 64 KiB at most. From 4.8 Mbit/s up (datagrams of 1200) that is what
    /// `update` gives; below it a burst stays a short piece of the link's time.
    ///
    /// Without a quantum the bucket is a millisecond of the rate and no more, one datagram at least:
    /// for a path whose queue marks whatever waits (`congestion.Marks.l4s`), where each datagram
    /// behind the first of a burst is one mark.
    pub fn setRate(p: *Pacer, now: Instant, octets_per_second: u64, quantum: ?u64, max_datagram: u16) void {
        p.fill(now);
        const scaled = std.math.mulWide(u64, octets_per_second, 1 << rate_bits) / std.time.ns_per_s;
        // No more than `update` can make: 8 GiB per nanosecond.
        p.rate = @intCast(@max(1, @min(scaled, 1 << 63)));
        const ten = @as(u64, burst_datagrams) * max_datagram;
        const spell = @min(ten, octets_per_second / (std.time.ms_per_s / burst_ms));
        const most = if (quantum) |q| @max(q, spell) else octets_per_second / std.time.ms_per_s;
        const octets: u64 = @max(max_datagram, @min(most, max_burst));
        p.capacity = octets << token_bits;
        p.tokens = @min(p.tokens, p.capacity);
    }

    /// Octets that a millisecond brings.
    fn batch(p: *const Pacer) u64 {
        return p.rate *| batch_ns >> rate_bits;
    }

    fn fill(p: *Pacer, now: Instant) void {
        const passed = now -| p.filled_at;
        p.filled_at = @max(now, p.filled_at);
        p.tokens = @min(p.capacity, p.tokens +| (p.rate *| passed >> (rate_bits - token_bits)));
    }

    pub const Verdict = union(enum) { octets: u64, wait_until: Instant };

    /// May a datagram leave now, and how much at once? Otherwise when to ask again.
    pub fn check(p: *Pacer, now: Instant, max_datagram: u16) Verdict {
        p.fill(now);
        const one = @as(u64, max_datagram) << token_bits;
        if (p.tokens >= one) return .{ .octets = p.tokens >> token_bits };
        const want = @min(p.capacity, @max(one, p.batch() *| (1 << token_bits)));
        const missing = want - p.tokens;
        // tokens stay below 2^36: the shift is safe.
        const wait = std.math.divCeil(u64, missing << (rate_bits - token_bits), p.rate) catch unreachable;
        return .{ .wait_until = now +| wait };
    }

    /// What may leave at once when the bucket is full.
    pub fn burst(p: *const Pacer) u64 {
        return p.capacity >> token_bits;
    }

    /// `octets` left. What may leave regardless of the pacer (a probe) empties the bucket at most.
    pub fn spend(p: *Pacer, now: Instant, octets: u64) void {
        p.fill(now);
        p.tokens -|= octets << token_bits;
    }
};
