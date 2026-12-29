// SPDX-License-Identifier: MIT

//! How much may be in flight (RFC 9002 §7). `Controller` is the one interface; `recovery` decides
//! what a congestion event is, when a recovery period ends and which octets count, the controller
//! only turns that into a window.

const std = @import("std");
const types = @import("types.zig");
const Instant = types.Instant;
pub const Cubic = @import("congestion_cubic.zig").Cubic;

/// Every product of windows and datagram sizes fits 64 bits below this: 4 GiB, 340 ms at 100 Gbit/s.
pub const max_window: u64 = 1 << 32;
/// "Arbitrarily high": slow start has not ended yet.
pub const no_threshold: u64 = std.math.maxInt(u64);

/// RFC 9002 §7.2.
pub fn initialWindow(max_datagram: u16) u64 {
    const m: u64 = max_datagram;
    return @min(10 * m, @max(2 * m, 14720));
}

/// RFC 9002 §7.2.
pub fn minimumWindow(max_datagram: u16) u64 {
    return 2 * @as(u64, max_datagram);
}

/// What one ACK frame says about one path.
pub const Acked = struct {
    now: Instant,
    /// Acknowledged octets that may grow the window: sent outside the recovery period, and the
    /// window was in full use while they were under way.
    octets: u64,
    /// When the newest of these was sent.
    sent: Instant,
    /// When the newest packet acknowledged by this frame was sent.
    newest_sent: Instant,
    /// When the last packet was sent on this path.
    last_sent: Instant,
    /// The RTT sample of this frame.
    rtt: ?u64,
    smoothed_rtt: u64,
    /// Nothing is in flight any more.
    idle: bool,
    max_datagram: u16,
};

/// What a reduction changes, kept to take it back when the loss behind it proves spurious (RFC 9438 §4.9.2: cwnd,
/// ssthresh, cwnd_prior, W_max, K, W_est, t_epoch). NewReno has the first two.
pub const Saved = struct {
    window: u64,
    threshold: u64,
    prior: u64 = 0,
    max: u64 = 0,
    k: u64 = 0,
    estimate: u64 = 0,
    epoch: ?Instant = null,
    paused: ?Instant = null,
};

pub const Algorithm = enum { new_reno, cubic };

pub const Controller = union(Algorithm) {
    new_reno: NewReno,
    cubic: Cubic,

    pub fn init(algorithm: Algorithm, max_datagram: u16) Controller {
        return switch (algorithm) {
            .new_reno => .{ .new_reno = .{ .window = initialWindow(max_datagram) } },
            .cubic => .{ .cubic = .{ .window = initialWindow(max_datagram) } },
        };
    }

    pub fn window(c: *const Controller) u64 {
        return switch (c.*) {
            inline else => |*x| x.window,
        };
    }

    pub fn threshold(c: *const Controller) u64 {
        return switch (c.*) {
            inline else => |*x| x.threshold,
        };
    }

    pub fn inSlowStart(c: *const Controller) bool {
        return c.window() < c.threshold();
    }

    pub fn onAcked(c: *Controller, a: *const Acked) void {
        switch (c.*) {
            inline else => |*x| x.onAcked(a),
        }
    }

    /// The datagram size grew: window and threshold are at least the minimum window for the new
    /// size (RFC 9002 §7.2), or the window could be too small for one datagram with nothing left in
    /// flight that would ever open it.
    pub fn raiseToMinimum(c: *Controller, max_datagram: u16) void {
        switch (c.*) {
            inline else => |*x| {
                x.window = @max(x.window, minimumWindow(max_datagram));
                x.threshold = @max(x.threshold, minimumWindow(max_datagram));
            },
        }
    }

    /// Loss or an ECN mark on a packet sent outside the recovery period; a new period begins.
    pub fn onCongestion(c: *Controller, max_datagram: u16) void {
        switch (c.*) {
            inline else => |*x| x.onCongestion(max_datagram),
        }
    }

    /// Persistent congestion (RFC 9002 §7.6), after `onCongestion`.
    pub fn onPersistentCongestion(c: *Controller, max_datagram: u16) void {
        switch (c.*) {
            inline else => |*x| x.onPersistentCongestion(max_datagram),
        }
    }

    /// For `restore`; take it before `onCongestion`.
    pub fn save(c: *const Controller) Saved {
        return switch (c.*) {
            .new_reno => |*x| .{ .window = x.window, .threshold = x.threshold },
            .cubic => |*x| .{
                .window = x.window,
                .threshold = x.threshold,
                .prior = x.prior,
                .max = x.max,
                .k = x.k,
                .estimate = x.estimate,
                .epoch = x.epoch,
                .paused = x.paused,
            },
        };
    }

    /// The reduction after `save` was for nothing. False, and nothing changes: the window has grown past the
    /// saved one since, so what is now is kept (RFC 9438 §4.9.2). `idle`: the time since which nothing is in
    /// flight. The stage of congestion avoidance that comes back has not seen that begin (§5.8), because
    /// between the reduction and now there was no stage.
    pub fn restore(c: *Controller, s: *const Saved, idle: ?Instant) bool {
        if (c.window() > s.window) return false;
        switch (c.*) {
            .new_reno => |*x| {
                x.window = s.window;
                x.threshold = s.threshold;
            },
            .cubic => |*x| {
                x.window = s.window;
                x.threshold = s.threshold;
                x.prior = s.prior;
                x.max = s.max;
                x.k = s.k;
                x.estimate = s.estimate;
                x.epoch = s.epoch;
                x.paused = s.paused orelse if (s.epoch != null) idle else null;
            },
        }
        return true;
    }
};

/// RFC 9002 §7.3 and appendix B, nothing more.
pub const NewReno = struct {
    window: u64,
    threshold: u64 = no_threshold,
    /// What the divisions of congestion avoidance left over, in octets times window.
    carry: u64 = 0,

    pub fn onAcked(c: *NewReno, a: *const Acked) void {
        var octets = @min(a.octets, max_window);
        if (c.window < c.threshold) {
            const slow = @min(octets, c.threshold - c.window);
            c.window = @min(max_window, c.window + slow);
            octets -= slow;
        }
        if (octets == 0) return;
        c.carry += @as(u64, a.max_datagram) * octets;
        c.window = @min(max_window, c.window + c.carry / c.window);
        c.carry %= c.window;
    }

    pub fn onCongestion(c: *NewReno, max_datagram: u16) void {
        c.threshold = @max(c.window / 2, minimumWindow(max_datagram));
        c.window = c.threshold;
        c.carry = 0;
    }

    pub fn onPersistentCongestion(c: *NewReno, max_datagram: u16) void {
        c.window = minimumWindow(max_datagram);
        c.carry = 0;
    }
};
