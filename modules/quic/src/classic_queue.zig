// SPDX-License-Identifier: MIT

//! Is the queue that marks our packets a classic one (RFC 3168)? RFC 9331 §4.3 asks the question of every
//! sender whose packets leave as ECT(1): such a queue marks where it would have dropped, the other flows in
//! it answer each mark as a loss, and a sender that answers by the share of marks takes their place.
//!
//! What tells the two apart is which packets come marked. A queue of the L4S kind marks every packet that waited
//! longer than about a millisecond; a classic one lets a queue of many milliseconds stand and marks a packet now
//! and then. So of each frame it is asked how long its newest packet waited, and two sorts are counted over a
//! round trip: packets that waited long and came without a mark, and marks. More of the first sort speak for a
//! classic queue, more of the second against it, by their share of the round trip's packets.
//!
//! The published way (Briscoe and Ahmed, "TCP Prague Fall-back on Detection of a Classic ECN AQM", arXiv
//! 1911.00710v3) goes by how much the round trip varies. It was tried and is not used: BBR makes that variation
//! itself, each time it probes for more, and 13 of 18 simulated L4S queues were taken for classic ones for more than
//! half the time. From there are the score with a stretch to either side, and that nothing is reckoned before the
//! first mark.

const std = @import("std");

/// A score is in 256ths.
const one = 256;
/// So far from nought on either side: round trips to come to a judgement, and as many to leave it.
const sticky = 8 * one;
/// Longer than an L4S queue lets a packet wait without a mark, and shorter than a classic one wants to be.
const long = 2 * std.time.ns_per_ms;
/// Long however slow the sender is: what CoDel lets a queue wait before it thinks of a mark (RFC 8289 §4.4).
const longest = 5 * std.time.ns_per_ms;

pub const ClassicQueue = struct {
    /// Of the frame under way.
    capable: u32 = 0,
    marked: u32 = 0,
    /// Of the round trip under way.
    packets: u32 = 0,
    marks: u32 = 0,
    long_unmarked: u32 = 0,
    score: i16 = -sticky,
    /// The judgement: reached at one, left at nought.
    classic: bool = false,

    /// A frame acknowledged so many packets that had left marked as capable, and reported so many more marks.
    pub fn counts(q: *ClassicQueue, capable: u32, ce: u32) void {
        q.capable +|= capable;
        q.marked +|= @min(ce, capable);
    }

    /// The frame is over. `waited`: by how much the round trip of its newest packet was longer than the shortest;
    /// null: that is not known. `packet_time`: what one packet takes at the sender's rate; a queue cannot mark
    /// before one or two are there. That rate may be a small part of the link's, where others share it, so the
    /// allowance has an end.
    pub fn frame(q: *ClassicQueue, waited: ?u64, packet_time: u64) void {
        q.packets +|= q.capable;
        q.marks +|= q.marked;
        if (waited) |t| if (t > @max(long, @min(longest, packet_time *| 5 / 2))) {
            q.long_unmarked +|= q.capable - q.marked;
        };
        q.capable = 0;
        q.marked = 0;
    }

    /// A round trip is over.
    pub fn round(q: *ClassicQueue) void {
        defer {
            q.packets = 0;
            q.marks = 0;
            q.long_unmarked = 0;
        }
        if (q.packets == 0 or q.score == -sticky and q.marks == 0) return;
        const step = @divTrunc((@as(i64, q.long_unmarked) - q.marks) * one, q.packets);
        q.score = @intCast(std.math.clamp(q.score + step, -sticky, sticky));
        if (q.score >= one) q.classic = true;
        if (q.score <= 0) q.classic = false;
    }

    /// No state but one that the functions above can leave.
    pub fn valid(q: *const ClassicQueue) bool {
        return q.marked <= q.capable and q.marks <= q.packets and q.long_unmarked <= q.packets - q.marks and
            q.score >= -sticky and q.score <= sticky and
            if (q.classic) q.score > 0 else q.score < one;
    }
};

const testing = std.testing;
const ms = std.time.ns_per_ms;

/// A round trip of ten frames of two packets that waited so long, `marks` of them with a mark each.
fn roundOf(q: *ClassicQueue, waited: ?u64, marks: u32) !void {
    for (0..10) |i| {
        q.counts(2, @intFromBool(i < marks));
        q.frame(waited, ms);
        try testing.expect(q.valid());
    }
    q.round();
    try testing.expect(q.valid());
}

test "a queue that stands and marks now and then is classic after ten round trips, one that marks what waits never" {
    var q: ClassicQueue = .{};
    // Before the first mark nothing is reckoned: a long queue that drops is no matter of marks.
    for (0..50) |_| try roundOf(&q, 20 * ms, 0);
    try testing.expectEqual(@as(i16, -sticky), q.score);
    // One mark among 20 packets that waited long: 18/20 of a point (19 without a mark, one with).
    try roundOf(&q, 20 * ms, 1);
    try testing.expectEqual(@as(i16, -sticky + 230), q.score);
    // From there on rounds without a mark count as well, a point each.
    for (0..7) |_| try roundOf(&q, 20 * ms, 0);
    try testing.expectEqual(@as(i16, -26), q.score);
    try testing.expect(!q.classic);
    try roundOf(&q, 20 * ms, 0);
    try testing.expectEqual(@as(i16, 230), q.score);
    try testing.expect(!q.classic);
    try roundOf(&q, 20 * ms, 0);
    try testing.expect(q.classic);
    // No surer than that.
    for (0..50) |_| try roundOf(&q, 20 * ms, 0);
    try testing.expectEqual(@as(i16, sticky), q.score);

    // The path changed: now half the packets come marked, and those that do not waited for nothing. Half a point each.
    for (0..15) |_| try roundOf(&q, ms, 10);
    try testing.expectEqual(@as(i16, 128), q.score);
    try testing.expect(q.classic);
    try roundOf(&q, ms, 10);
    try testing.expectEqual(@as(i16, 0), q.score);
    try testing.expect(!q.classic);
    for (0..50) |_| try roundOf(&q, ms, 10);
    try testing.expectEqual(@as(i16, -sticky), q.score);
    // As many unmarked as marked among those that waited: no word either way.
    q.score = 100;
    try roundOf(&q, 20 * ms, 10);
    try testing.expectEqual(@as(i16, 100), q.score);
}

test "waited long: more than two milliseconds and more than two and a half packets take, and five in any case" {
    const Case = struct { waited: ?u64, packet_time: u64, unmarked: u32 };
    for ([_]Case{
        .{ .waited = 2 * ms, .packet_time = 0, .unmarked = 0 },
        .{ .waited = 2 * ms + 1, .packet_time = 0, .unmarked = 5 },
        .{ .waited = 2 * ms + 1, .packet_time = 800_000, .unmarked = 5 },
        .{ .waited = 4 * ms, .packet_time = 1_600_000, .unmarked = 0 },
        .{ .waited = 4 * ms + 1, .packet_time = 1_600_000, .unmarked = 5 },
        // A sender of 1 Mbit/s among others: two and a half packets of its own would be 24 ms.
        .{ .waited = 5 * ms, .packet_time = 9_600_000, .unmarked = 0 },
        .{ .waited = 5 * ms + 1, .packet_time = 9_600_000, .unmarked = 5 },
        .{ .waited = null, .packet_time = 0, .unmarked = 0 },
        .{ .waited = std.math.maxInt(u64), .packet_time = std.math.maxInt(u64), .unmarked = 5 },
    }) |c| {
        var q: ClassicQueue = .{};
        q.counts(7, 2);
        q.frame(c.waited, c.packet_time);
        errdefer std.debug.print("{any}\n", .{c});
        try testing.expectEqual(c.unmarked, q.long_unmarked);
        try testing.expect(q.packets == 7 and q.marks == 2);
        // The frame is over: the next one counts its own.
        q.frame(c.waited, c.packet_time);
        try testing.expect(q.packets == 7 and q.marks == 2 and q.long_unmarked == c.unmarked);
    }
}

test "counts at will: more marks than packets, more packets than a count holds, a round trip of nothing" {
    var q: ClassicQueue = .{};
    q.counts(2, 9);
    q.frame(0, 0);
    try testing.expect(q.packets == 2 and q.marks == 2 and q.valid());
    q.round();
    // All of them marked, where the score begins: it goes no lower.
    try testing.expectEqual(@as(i16, -sticky), q.score);
    const most = std.math.maxInt(u32);
    q.score = 0;
    for (0..3) |_| q.counts(most, 0);
    q.frame(3 * ms, 0);
    q.counts(most, 0);
    q.frame(3 * ms, 0);
    try testing.expect(q.packets == most and q.long_unmarked == most);
    q.round();
    try testing.expect(q.score == one and q.classic);
    q.counts(most, most);
    q.frame(3 * ms, 0);
    q.round();
    try testing.expect(q.score == 0 and !q.classic);
    q.score = 77;
    q.round();
    try testing.expectEqual(@as(i16, 77), q.score);
}
