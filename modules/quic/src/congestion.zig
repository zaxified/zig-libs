// SPDX-License-Identifier: MIT

//! How much may be in flight (RFC 9002 §7). `Controller` is the one interface; `recovery` decides
//! what a congestion event is, when a recovery period ends and which octets count, the controller
//! only turns that into a window.

const std = @import("std");
const types = @import("types.zig");
const Instant = types.Instant;
pub const Cubic = @import("congestion_cubic.zig").Cubic;
pub const bbr = @import("congestion_bbr.zig");
pub const Bbr = bbr.Bbr;
const delivery_rate = @import("delivery_rate.zig");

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

    // What a controller that measures the delivery rate goes by; the others leave it alone.

    /// All octets this frame acknowledges on the path, whatever the window was doing.
    delivered: u64 = 0,
    /// The packet among them that was sent last.
    newest: ?delivery_rate.Newest = null,
    /// What is in flight after this frame.
    in_flight: u64 = 0,
    /// The shortest round trip seen on the path; `maxInt(u64)` while there is no sample.
    min_rtt: u64 = std.math.maxInt(u64),
    /// `rtt` without the delay the peer reported: what the path took.
    path_rtt: ?u64 = null,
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

/// `bbr`: the controller keeps a model of the path and needs memory for it, which `recovery` gets
/// with the first packet; see `congestion_bbr`.
pub const Algorithm = enum { new_reno, cubic, bbr };

/// What packets say of ECN and how CE marks are answered.
pub const Marks = enum {
    /// Packets leave as ECT(0), and a mark is answered as RFC 9002 §7.1 has it: as a loss by NewReno and
    /// CUBIC, by BBR with a bound of 70 % once per round trip.
    classic,
    /// With BBR only (another controller goes on as `classic`): packets leave as ECT(1), the L4S
    /// identifier of RFC 9331, the reduction follows the share of packets that came marked, and the pacer
    /// lets no more than a millisecond of the rate leave at once. A queue that lets packets wait long and
    /// marks few of them is a classic one: its marks are answered as with `classic` while it is found to
    /// be that (`classic_queue`), as RFC 9331 §4.3 asks of a sender on the open Internet. Among many flows on
    /// a slow link it is not found (SPEC, *Which kind of queue it is*).
    l4s,
};

pub const Controller = union(Algorithm) {
    new_reno: NewReno,
    cubic: Cubic,
    bbr: Bbr,

    pub fn init(algorithm: Algorithm, max_datagram: u16) Controller {
        return switch (algorithm) {
            .new_reno => .{ .new_reno = .{ .window = initialWindow(max_datagram) } },
            .cubic => .{ .cubic = .{ .window = initialWindow(max_datagram) } },
            .bbr => .{ .bbr = .{ .window = initialWindow(max_datagram) } },
        };
    }

    pub fn window(c: *const Controller) u64 {
        return switch (c.*) {
            inline else => |*x| x.window,
        };
    }

    /// `no_threshold` with BBR, which has none.
    pub fn threshold(c: *const Controller) u64 {
        return switch (c.*) {
            .bbr => no_threshold,
            inline else => |*x| x.threshold,
        };
    }

    /// With BBR: in Startup.
    pub fn inSlowStart(c: *const Controller) bool {
        return switch (c.*) {
            .bbr => |*x| x.inStartup(),
            else => c.window() < c.threshold(),
        };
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
            .bbr => |*x| x.raiseToMinimum(max_datagram),
            inline else => |*x| {
                x.window = @max(x.window, minimumWindow(max_datagram));
                x.threshold = @max(x.threshold, minimumWindow(max_datagram));
            },
        }
    }

    /// Loss or an ECN mark on a packet sent outside the recovery period; a new period begins. BBR
    /// hears of marks through `Bbr.onMark` and of losses here.
    pub fn onCongestion(c: *Controller, now: Instant, max_datagram: u16) void {
        switch (c.*) {
            .bbr => |*x| x.onCongestion(now),
            inline else => |*x| x.onCongestion(max_datagram),
        }
    }

    /// Persistent congestion (RFC 9002 §7.6), after `onCongestion`. `in_flight`: what is left
    /// under way.
    pub fn onPersistentCongestion(c: *Controller, max_datagram: u16, in_flight: u64) void {
        switch (c.*) {
            .bbr => |*x| x.onPersistentCongestion(max_datagram, in_flight),
            inline else => |*x| x.onPersistentCongestion(max_datagram),
        }
    }

    /// Octets per second for the pacer, from a controller that has a rate of its own. Null: the
    /// pacer spreads the window over the round trip.
    pub fn pacingRate(c: *const Controller) ?u64 {
        return switch (c.*) {
            .bbr => |*x| x.pacingRate(),
            else => null,
        };
    }

    /// What a controller with a rate of its own lets leave at once, in octets (BBR's send quantum).
    /// Null where `pacingRate` is, and from a BBR that answers marks by their share (`Marks.l4s`).
    pub fn sendQuantum(c: *const Controller) ?u64 {
        return switch (c.*) {
            .bbr => |*x| x.sendQuantum(),
            else => null,
        };
    }

    /// Octets per second that the path was seen to deliver, from a controller that measures it; null
    /// from the others, and before anything was acknowledged.
    pub fn deliveryRate(c: *const Controller) ?u64 {
        return switch (c.*) {
            .bbr => |*x| x.deliveryRate(),
            else => null,
        };
    }

    /// For `restore`; take it before `onCongestion`. BBR keeps what a loss changes itself
    /// (`Bbr.lossBegins`).
    pub fn save(c: *const Controller) Saved {
        return switch (c.*) {
            .bbr => |*x| .{ .window = x.window, .threshold = no_threshold },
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
        if (c.* != .bbr and c.window() > s.window) return false;
        switch (c.*) {
            // Each bound goes back to the higher of then and now, so there is nothing to refuse.
            .bbr => |*x| x.spurious(),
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
