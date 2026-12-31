// SPDX-License-Identifier: MIT

//! How fast a path delivers, measured from the acknowledgements (draft-ietf-ccwg-bbr, "Delivery Rate
//! Samples"; ported from ngtcp2's `ngtcp2_rst.c`, MIT, the notice is in the module's NOTICE). A
//! controller that models the path (`congestion_bbr`) lives on these samples; one that only counts
//! losses needs none.
//!
//! Every packet keeps a `Snapshot` of the counters at the moment it left. When it is acknowledged, the
//! octets delivered since then, over the longer of two intervals (how long the sender took to send
//! them, how long the acknowledgements took to come), are one sample. The longer one: a burst that
//! was sent faster than the path carries, or acknowledgements that arrive in a clump, would otherwise
//! look like a faster path.

const std = @import("std");
const Instant = @import("types.zig").Instant;

/// `a * b / c`, saturating; `c` is not 0.
pub fn mulDiv(a: u64, b: u64, c: u64) u64 {
    return std.math.cast(u64, std.math.mulWide(u64, a, b) / c) orelse std.math.maxInt(u64);
}

/// What a packet remembers of the moment it left, 40 octets.
pub const Snapshot = struct {
    /// `Sampler.delivered` then.
    delivered: u64,
    /// When that count last grew, or when the flight began.
    delivered_at: Instant,
    /// When the packet left that was the newest one acknowledged by then, or when the flight began:
    /// from here the sender has been sending what this packet's acknowledgement will count.
    first_sent: Instant,
    /// `Sampler.lost` then.
    lost: u64,
    /// Octets in flight with this packet, at most 4 GiB - 1.
    in_flight: u32,
    /// The sender had run out of data not long before: the sample says what the application
    /// offered, not what the path carries.
    app_limited: bool,
};

comptime {
    if (@sizeOf(Snapshot) != 40) @compileError("the snapshot is not 40 octets");
}

/// The packet sent last among those one ACK frame acknowledges.
pub const Newest = struct {
    snapshot: Snapshot,
    sent: Instant,

    /// Was `a` sent after `b`? Two packets of one instant are told apart by what had been delivered
    /// and what was in flight; where even that is the same, so are their samples.
    pub fn after(a: *const Newest, b: *const Newest) bool {
        if (a.sent != b.sent) return a.sent > b.sent;
        if (a.snapshot.delivered != b.snapshot.delivered) return a.snapshot.delivered > b.snapshot.delivered;
        return a.snapshot.in_flight > b.snapshot.in_flight;
    }
};

/// What one ACK frame measured.
pub const Sample = struct {
    /// Octets per second. 0: nothing to go by, the interval was shorter than the shortest round trip.
    rate: u64 = 0,
    /// Delivered between the newest packet's leaving and now.
    delivered: u64 = 0,
    /// `Sampler.delivered` when that packet left: a round trip ends when this passes the mark set at
    /// its beginning.
    prior_delivered: u64 = 0,
    /// In flight when that packet left, and lost since.
    in_flight: u64 = 0,
    lost: u64 = 0,
    app_limited: bool = false,
};

pub const Sampler = struct {
    /// Octets acknowledged so far.
    delivered: u64 = 0,
    delivered_at: Instant = 0,
    first_sent: Instant = 0,
    /// Octets given up as lost so far.
    lost: u64 = 0,
    /// Not 0: the sender ran out of data, and samples are marked until `delivered` passes this.
    app_limited: u64 = 0,

    /// A packet of `size` octets leaves; `in_flight` counts it.
    pub fn sent(s: *Sampler, now: Instant, in_flight: u64, size: u16) Snapshot {
        // Nothing else is under way: both intervals begin here, not at whatever was sent before the pause.
        if (in_flight <= size) {
            s.first_sent = now;
            s.delivered_at = now;
        }
        return .{
            .delivered = s.delivered,
            .delivered_at = s.delivered_at,
            .first_sent = s.first_sent,
            .lost = s.lost,
            .in_flight = std.math.cast(u32, in_flight) orelse std.math.maxInt(u32),
            .app_limited = s.app_limited != 0,
        };
    }

    pub fn onLost(s: *Sampler, size: u16) void {
        s.lost += size;
    }

    /// The sender has nothing more to send, with `in_flight` octets under way: what is acknowledged
    /// up to and including those says how much the application had.
    pub fn appLimited(s: *Sampler, in_flight: u64) void {
        s.app_limited = @max(s.delivered +| in_flight, 1);
    }

    /// One ACK frame acknowledged `octets`, `newest` being the packet among them that was sent last.
    /// Call it after the losses this frame showed are counted, so that the sample has them.
    /// `min_rtt`: the shortest round trip seen on the path, `maxInt(u64)` while there is none.
    pub fn acked(s: *Sampler, now: Instant, octets: u64, newest: *const Newest, min_rtt: u64) Sample {
        s.delivered += octets;
        s.delivered_at = now;
        if (s.app_limited != 0 and s.delivered > s.app_limited) s.app_limited = 0;

        const p = &newest.snapshot;
        const send_elapsed = newest.sent -| p.first_sent;
        const ack_elapsed = now -| p.delivered_at;
        s.first_sent = newest.sent;

        var out: Sample = .{
            .delivered = s.delivered - p.delivered,
            .prior_delivered = p.delivered,
            .in_flight = p.in_flight,
            .lost = s.lost - p.lost,
            .app_limited = p.app_limited,
        };
        const interval = @max(send_elapsed, ack_elapsed);
        // Shorter than a round trip: octets that arrived in less time than the path takes say nothing
        // about its rate.
        if (interval != 0 and interval >= min_rtt) out.rate = mulDiv(out.delivered, std.time.ns_per_s, interval);
        return out;
    }
};

const testing = std.testing;

test "a steady stream measures the rate of the link" {
    // 1200 octets every millisecond, each acknowledged 40 ms later: 1.2 MB/s.
    var s: Sampler = .{};
    var flight: [64]Newest = undefined;
    var head: usize = 0;
    var tail: usize = 0;
    var in_flight: u64 = 0;
    var last: Sample = .{};
    for (0..200) |ms| {
        const now: Instant = (1 + ms) * std.time.ns_per_ms;
        if (tail - head == 40) {
            const n = flight[head % flight.len];
            head += 1;
            in_flight -= 1200;
            last = s.acked(now, 1200, &n, 40 * std.time.ns_per_ms);
        }
        in_flight += 1200;
        flight[tail % flight.len] = .{ .snapshot = s.sent(now, in_flight, 1200), .sent = now };
        tail += 1;
    }
    try testing.expectEqual(@as(u64, 1_200_000), last.rate);
    try testing.expectEqual(@as(u64, 40 * 1200), last.delivered);
    try testing.expectEqual(@as(u64, 40 * 1200), last.in_flight);
    try testing.expectEqual(@as(u64, 0), last.lost);
    try testing.expect(!last.app_limited);
}

test "a burst acknowledged in a clump counts over the time it took to send or to come, the longer" {
    var s: Sampler = .{};
    const ms = std.time.ns_per_ms;
    // Ten packets at once, at 1 ms.
    var packets: [10]Newest = undefined;
    for (&packets, 1..) |*p, i| p.* = .{ .snapshot = s.sent(ms, 1200 * i, 1200), .sent = ms };
    // The first five come back at 41 ms: 6000 octets in 40 ms, the time the acknowledgements took.
    const first = s.acked(41 * ms, 5 * 1200, &packets[4], 40 * ms);
    try testing.expectEqual(@as(u64, 150_000), first.rate);
    try testing.expectEqual(@as(u64, 6000), first.delivered);
    // The rest one millisecond later. They left before anything was delivered, so they count all ten,
    // over the 41 ms since: not the 5 packets per millisecond that the two frames seem to show.
    const second = s.acked(42 * ms, 5 * 1200, &packets[9], 40 * ms);
    try testing.expectEqual(mulDiv(12_000, std.time.ns_per_s, 41 * ms), second.rate);
    try testing.expectEqual(@as(u64, 12_000), second.delivered);
    try testing.expectEqual(@as(u64, 12_000), s.delivered);

    // A packet that leaves with nothing else in flight begins both intervals anew.
    const late: Newest = .{ .snapshot = s.sent(100 * ms, 1200, 1200), .sent = 100 * ms };
    try testing.expectEqual(@as(Instant, 100 * ms), late.snapshot.first_sent);
    try testing.expectEqual(@as(Instant, 100 * ms), late.snapshot.delivered_at);
    // Acknowledged within a millisecond, less than the shortest round trip: no rate, the counts stand.
    const third = s.acked(101 * ms, 1200, &late, 40 * ms);
    try testing.expectEqual(@as(u64, 0), third.rate);
    try testing.expectEqual(@as(u64, 1200), third.delivered);
    try testing.expectEqual(@as(u64, 12_000), third.prior_delivered);
}

test "losses and a sender without data are in the sample" {
    var s: Sampler = .{};
    const ms = std.time.ns_per_ms;
    const a: Newest = .{ .snapshot = s.sent(ms, 1200, 1200), .sent = ms };
    const b: Newest = .{ .snapshot = s.sent(ms, 2400, 1200), .sent = ms };
    try testing.expect(b.after(&a));
    try testing.expect(!a.after(&b));
    try testing.expect(!a.after(&a));
    s.appLimited(2400);
    try testing.expectEqual(@as(u64, 2400), s.app_limited);
    const c: Newest = .{ .snapshot = s.sent(2 * ms, 3600, 1200), .sent = 2 * ms };
    try testing.expect(c.snapshot.app_limited and !b.snapshot.app_limited);
    try testing.expect(c.after(&b));

    s.onLost(1200);
    const first = s.acked(50 * ms, 1200, &b, std.math.maxInt(u64));
    // No round trip is known: no rate.
    try testing.expectEqual(@as(u64, 0), first.rate);
    try testing.expectEqual(@as(u64, 1200), first.lost);
    try testing.expectEqual(@as(u64, 2400), first.in_flight);
    try testing.expect(!first.app_limited);
    // Not past the mark yet.
    try testing.expectEqual(@as(u64, 2400), s.app_limited);

    const second = s.acked(60 * ms, 1200, &c, 10 * ms);
    try testing.expect(second.app_limited);
    try testing.expectEqual(@as(u64, 1200), second.lost);
    try testing.expectEqual(@as(u64, 2400), s.app_limited);
    // 2400 octets since `c` left with nothing delivered, over the 59 ms since the flight began.
    try testing.expectEqual(mulDiv(2400, std.time.ns_per_s, 59 * ms), second.rate);

    // One more octet delivered than the mark: the sender is taken to have data again.
    const d: Newest = .{ .snapshot = s.sent(61 * ms, 1200, 1200), .sent = 61 * ms };
    _ = s.acked(70 * ms, 1200, &d, 10 * ms);
    try testing.expectEqual(@as(u64, 0), s.app_limited);

    // With nothing delivered and nothing in flight the mark is still one.
    var fresh: Sampler = .{};
    fresh.appLimited(0);
    try testing.expectEqual(@as(u64, 1), fresh.app_limited);
}

test "which of two packets left later: by the time, then by what had been delivered, then by what was in flight" {
    const base: Snapshot = .{ .delivered = 5000, .delivered_at = 0, .first_sent = 0, .lost = 0, .in_flight = 6000, .app_limited = false };
    var a: Newest = .{ .snapshot = base, .sent = 20 };
    var b: Newest = .{ .snapshot = base, .sent = 10 };
    // The later one had less in flight and no more delivered: the time decides alone.
    a.snapshot.in_flight = 1200;
    try testing.expect(a.after(&b) and !b.after(&a));
    b.snapshot.delivered = 9000;
    try testing.expect(a.after(&b) and !b.after(&a));

    // The same instant: the one that saw more delivered, whatever was in flight.
    b = .{ .snapshot = base, .sent = 20 };
    a.snapshot.delivered = 6200;
    try testing.expect(a.after(&b) and !b.after(&a));
    // And that the same too: the one with more in flight.
    a.snapshot.delivered = 5000;
    try testing.expect(b.after(&a) and !a.after(&b));
    a.snapshot.in_flight = 6000;
    try testing.expect(!a.after(&b) and !b.after(&a));
}

test "mulDiv does not overflow" {
    try testing.expectEqual(@as(u64, 1 << 62), mulDiv(1 << 32, 1 << 60, 1 << 30));
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), mulDiv(1 << 40, 1 << 40, 3));
    try testing.expectEqual(@as(u64, 0), mulDiv(0, 5, 7));
}
