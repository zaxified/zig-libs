// SPDX-License-Identifier: MIT

//! One direction of flow control as the receiver keeps it (RFC 9000 §4): the limit advertised to the
//! peer and when to raise it. The sender's side is one number that only grows.
//!
//! The rule: an update is due when less than half a window is left of the advertised limit; the new
//! limit is what was consumed plus the window. The window doubles, up to its maximum, when the
//! previous update was less than two round trips ago. Nothing grows without consumption.

const std = @import("std");

const never = std.math.maxInt(u64);

pub const Window = struct {
    /// Advertised: the peer may send below it.
    limit: u64,
    size: u64,
    /// When the limit was last raised.
    updated: u64 = never,

    pub fn init(size: u64) Window {
        return .{ .limit = size, .size = size };
    }

    pub fn due(w: *const Window, consumed: u64) bool {
        return w.limit -| consumed < w.size / 2;
    }

    /// Raises the limit and returns it. `rtt` 0 means not measured: the window does not grow.
    pub fn advance(w: *Window, consumed: u64, now: u64, rtt: u64, max_size: u64) u64 {
        if (w.updated != never and now -| w.updated < rtt *| 2) w.size = @min(w.size *| 2, @max(max_size, w.size));
        w.updated = now;
        w.limit = @max(w.limit, @min(consumed +| w.size, std.math.maxInt(u62)));
        return w.limit;
    }
};

const testing = std.testing;

test "window: half used raises the limit, quick use doubles the window up to its maximum" {
    var w = Window.init(1000);
    try testing.expect(!w.due(500));
    try testing.expect(w.due(501));
    // The first update never grows.
    try testing.expectEqual(@as(u64, 1600), w.advance(600, 10_000, 100, 4000));
    // Within two round trips of it: doubled.
    try testing.expectEqual(@as(u64, 3200), w.advance(1200, 10_199, 100, 4000));
    try testing.expectEqual(@as(u64, 2000), w.size);
    // Exactly two round trips later: kept.
    try testing.expectEqual(@as(u64, 4200), w.advance(2200, 10_399, 100, 4000));
    _ = w.advance(3000, 10_400, 100, 3000);
    try testing.expectEqual(@as(u64, 3000), w.size);
    // A maximum below the window does not shrink it.
    _ = w.advance(3000, 10_401, 100, 10);
    try testing.expectEqual(@as(u64, 3000), w.size);
    // Without a round-trip time nothing grows, and a limit never goes down.
    try testing.expectEqual(@as(u64, 6000), w.advance(0, 10_402, 0, 1 << 30));
    try testing.expectEqual(@as(u64, 3000), w.size);
}
