// SPDX-License-Identifier: MIT

//! One direction of flow control as the receiver keeps it (RFC 9000 §4): the limit advertised to the
//! peer and when to raise it. The sender's side is one number that only grows.
//!
//! The rule: an update is due when the peer has less left than what was consumed since the last one,
//! and that is an eighth of a window (a reader that keeps up: half a window), or when the peer says
//! it is blocked at this limit and anything was consumed. A rule that looks at the consumed octets
//! alone stops the connection once half a window is held by octets nobody reads (one stream waiting
//! for another). The new limit is what was consumed plus the window. The window doubles, up to its
//! maximum, when it was consumed faster than half a window in two round trips. Nothing grows
//! without consumption.
//!
//! Without the peer's word (DATA_BLOCKED is a SHOULD, RFC 9000 §4.1) an update needs an eighth of the
//! window consumed. A stream has one reader, who can always do that. The connection's window is shared:
//! there it holds only if whoever uses the connection keeps an eighth free of octets nobody reads, so
//! the first windows of all streams that may lie unread should sum up to at most 7/8 of `max_data`.
//! `Config`'s defaults do not. An eighth is kept rather than less, as an update for every small read costs packets.
//!
//! `most` is what may lie unread now, whatever the window has grown to: less than the window when memory is short
//! (`endpoint.Ceiling`), `unlimited` else. A limit that was given stays; it is raised again once enough was consumed.

const std = @import("std");

const never = std.math.maxInt(u64);
/// `most` without a bound of its own.
pub const unlimited = std.math.maxInt(u64);
/// With less than a window to give, an update is due for so much at the latest.
const small_step = 4096;

pub const Window = struct {
    /// Advertised: the peer may send below it.
    limit: u64,
    size: u64,
    /// When the limit was last raised.
    updated: u64 = never,

    pub fn init(size: u64) Window {
        return .{ .limit = size, .size = size };
    }

    /// How far the limit could go up now.
    fn gain(w: *const Window, consumed: u64, most: u64) u64 {
        return consumed +| @min(w.size, most) -| w.limit;
    }

    /// The least gain worth a frame.
    fn step(w: *const Window, most: u64) u64 {
        return if (most >= w.size) w.size / 8 else @min(most / 8, small_step);
    }

    /// `high`: what the peer has used up of the limit; `blocked`: it says it waits at this limit.
    pub fn due(w: *const Window, consumed: u64, high: u64, blocked: bool, most: u64) bool {
        const g = w.gain(consumed, most);
        if (g == 0) return false;
        return blocked or (g >= w.step(most) and w.limit -| high < g);
    }

    /// Raises the limit and returns it. `rtt` 0 means not measured: the window does not grow.
    pub fn advance(w: *Window, consumed: u64, now: u64, rtt: u64, max_size: u64, most: u64) u64 {
        const g = w.gain(consumed, most);
        if (w.updated != never and g >= w.size / 8 and (now -| w.updated) *| (w.size / 2) < rtt *| 2 *| g)
            w.size = @min(w.size *| 2, @max(max_size, w.size));
        w.updated = now;
        w.limit = @max(w.limit, @min(consumed +| @min(w.size, most), std.math.maxInt(u62)));
        return w.limit;
    }
};

const testing = std.testing;

test "window: half used raises the limit, quick use doubles the window up to its maximum" {
    var w = Window.init(1000);
    try testing.expect(!w.due(500, 500, false, unlimited));
    try testing.expect(w.due(501, 501, false, unlimited));
    // The first update never grows.
    try testing.expectEqual(@as(u64, 1600), w.advance(600, 10_000, 100, 4000, unlimited));
    // Within two round trips of it: doubled.
    try testing.expectEqual(@as(u64, 3200), w.advance(1200, 10_199, 100, 4000, unlimited));
    try testing.expectEqual(@as(u64, 2000), w.size);
    // Exactly two round trips later: kept.
    try testing.expectEqual(@as(u64, 4200), w.advance(2200, 10_399, 100, 4000, unlimited));
    _ = w.advance(3000, 10_400, 100, 3000, unlimited);
    try testing.expectEqual(@as(u64, 3000), w.size);
    // A maximum below the window does not shrink it.
    _ = w.advance(3000, 10_401, 100, 10, unlimited);
    try testing.expectEqual(@as(u64, 3000), w.size);
    // Without a round-trip time nothing grows, and a limit never goes down.
    try testing.expectEqual(@as(u64, 6000), w.advance(0, 10_402, 0, 1 << 30, unlimited));
    try testing.expectEqual(@as(u64, 3000), w.size);
}

test "window: octets nobody reads do not stop the updates" {
    // 600 of 1000 are held unread; the peer has used the whole limit.
    var w = Window.init(1000);
    try testing.expect(!w.due(0, 1000, false, unlimited));
    try testing.expect(!w.due(124, 1000, false, unlimited));
    try testing.expect(w.due(125, 1000, false, unlimited));
    // Not before the peer has less left than it would get.
    try testing.expect(!w.due(200, 800, false, unlimited));
    try testing.expect(w.due(200, 801, false, unlimited));
    // Blocked: the smallest gain counts.
    try testing.expect(!w.due(0, 1000, true, unlimited));
    try testing.expect(w.due(1, 1000, true, unlimited));
    try testing.expectEqual(@as(u64, 1001), w.advance(1, 10_000, 100, 4000, unlimited));
}

test "window: less than the window may lie unread: what was given stays, and it goes on from there" {
    var w = Window.init(100_000);
    // 60,000 were given too much: nothing until they were consumed.
    try testing.expect(!w.due(60_000, 100_000, true, 40_000));
    try testing.expectEqual(@as(u64, 100_000), w.advance(60_000, 10_000, 100, 1 << 20, 40_000));
    // From then on in steps of 4096, or an eighth if that is less.
    try testing.expect(!w.due(64_095, 100_000, false, 40_000));
    try testing.expect(w.due(64_096, 100_000, false, 40_000));
    try testing.expect(!w.due(92_999, 100_000, false, 8000));
    try testing.expect(w.due(93_000, 100_000, false, 8000));
    try testing.expectEqual(@as(u64, 104_096), w.advance(64_096, 20_000_000, 100, 1 << 20, 40_000));
    // The window itself is as it was, for when there is more again.
    try testing.expectEqual(@as(u64, 164_096), w.advance(64_096, 40_000_000, 100, 1 << 20, unlimited));
    // A bound that leaves the whole window is none: an eighth of it, as ever.
    w = Window.init(100_000);
    try testing.expect(!w.due(12_499, 100_000, false, 100_000));
    try testing.expect(w.due(12_500, 100_000, false, 100_000));
}

test "window: growth follows the rate of consumption, not the number of updates" {
    // A quarter of a window in a round trip is just the rate of half a window in two.
    var w = Window.init(1000);
    _ = w.advance(0, 10_000, 100, 4000, unlimited);
    _ = w.advance(250, 10_100, 100, 4000, unlimited);
    try testing.expectEqual(@as(u64, 1000), w.size);
    _ = w.advance(500, 10_199, 100, 4000, unlimited);
    try testing.expectEqual(@as(u64, 2000), w.size);
    // Three quarters in three round trips are the same rate.
    w = Window.init(1000);
    _ = w.advance(0, 10_000, 100, 4000, unlimited);
    _ = w.advance(750, 10_300, 100, 4000, unlimited);
    try testing.expectEqual(@as(u64, 1000), w.size);
    w = Window.init(1000);
    _ = w.advance(0, 10_000, 100, 4000, unlimited);
    _ = w.advance(750, 10_299, 100, 4000, unlimited);
    try testing.expectEqual(@as(u64, 2000), w.size);
    // A gain under an eighth says nothing about the rate.
    w = Window.init(1000);
    _ = w.advance(0, 10_000, 100, 4000, unlimited);
    _ = w.advance(124, 10_000, 100, 4000, unlimited);
    try testing.expectEqual(@as(u64, 1000), w.size);
    _ = w.advance(249, 10_000, 100, 4000, unlimited);
    try testing.expectEqual(@as(u64, 2000), w.size);
}
