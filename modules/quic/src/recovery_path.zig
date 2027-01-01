// SPDX-License-Identifier: MIT

//! What belongs to one network path: round trip time (RFC 9002 §5), window, pacer, ECN validation
//! (RFC 9000 §13.4.2). A second path has all of it anew.

const std = @import("std");
const types = @import("types.zig");
const congestion = @import("congestion.zig");
const pacer_lib = @import("pacer.zig");
const Pacer = pacer_lib.Pacer;
const Instant = types.Instant;

/// RFC 9002 §6.1.2, kGranularity.
pub const granularity: u64 = std.time.ns_per_ms;

pub const Rtt = struct {
    latest: u64 = 0,
    min: u64 = 0,
    smoothed: u64,
    variance: u64,
    /// When the first sample came. Null: `smoothed` is a guess.
    first_sample: ?Instant = null,

    pub fn init(initial: u64) Rtt {
        return .{ .smoothed = initial, .variance = initial / 2 };
    }

    /// RFC 9002 §5.3. `ack_delay` is what the peer reported, capped by the caller once the
    /// handshake is confirmed.
    pub fn update(r: *Rtt, now: Instant, sample: u64, ack_delay: u64) void {
        r.latest = @max(1, sample);
        if (r.first_sample == null) {
            r.first_sample = now;
            r.min = r.latest;
            r.smoothed = r.latest;
            r.variance = r.latest / 2;
            return;
        }
        r.min = @min(r.min, r.latest);
        const adjusted = r.latestWithout(ack_delay);
        const off = if (adjusted > r.smoothed) adjusted - r.smoothed else r.smoothed - adjusted;
        r.variance = weigh(r.variance, off, 4);
        r.smoothed = weigh(r.smoothed, adjusted, 8);
    }

    /// The latest sample without the delay the peer reported with it, down to the minimum and not below.
    pub fn latestWithout(r: *const Rtt, ack_delay: u64) u64 {
        return if (r.latest >= r.min +| ack_delay) r.latest - ack_delay else r.latest;
    }

    /// (n - 1)/n of `old` plus 1/n of `new`, without overflow for any value.
    fn weigh(old: u64, new: u64, comptime n: u64) u64 {
        const rest = old % n * (n - 1) + new % n;
        return old / n * (n - 1) + new / n + rest / n;
    }

    /// The probe timeout without the peer's delay and without back-off (§6.2.1).
    pub fn probeTimeout(r: *const Rtt) u64 {
        return r.smoothed +| @max(r.variance *| 4, granularity);
    }
};

/// ECN validation (RFC 9000 §13.4.2 and appendix A.4).
pub const EcnState = struct {
    state: State = .testing,
    sent: u32 = 0,
    /// Those of them that have a table entry, so that their loss can be seen.
    judged: u32 = 0,
    lost: u32 = 0,
    first_sent: Instant = 0,

    pub const State = enum {
        /// The first packets are marked as capable.
        testing,
        /// They are on their way; nothing is marked until one of them is acknowledged properly.
        unknown,
        capable,
        /// The path or the peer spoils the marks. No more of them, and no word of the peer's counts.
        failed,
    };

    /// §A.4: ten packets, or three probe timeouts.
    pub const test_packets = 10;

    /// The next packet leaves marked as capable, with whichever of the two codepoints the recovery uses.
    pub fn marks(e: *const EcnState) bool {
        return switch (e.state) {
            .testing, .capable => true,
            .unknown, .failed => false,
        };
    }

    /// A packet left marked. `judged`: it is in the table and will be acknowledged or lost (not one
    /// with nothing but an ACK, nor an MTU probe, whose loss has another cause).
    pub fn onSent(e: *EcnState, now: Instant, probe_timeout: u64, judged: bool) void {
        if (e.state != .testing) return;
        if (e.sent == 0) e.first_sent = now;
        e.sent += 1;
        e.judged += @intFromBool(judged);
        if (e.sent >= test_packets or now -| e.first_sent > probe_timeout *| 3) {
            e.state = .unknown;
            e.judge();
        }
    }

    /// A marked packet was lost. If none of the test packets gets through, the marks are to blame.
    pub fn onLost(e: *EcnState) void {
        e.lost +|= 1;
        e.judge();
    }

    fn judge(e: *EcnState) void {
        if (e.state == .unknown and e.judged > 0 and e.lost >= e.judged) e.state = .failed;
    }
};

pub const Path = struct {
    rtt: Rtt,
    congestion: congestion.Controller,
    pacer: Pacer,
    ecn: EcnState = .{},
    in_flight: u64 = 0,
    /// Packets sent up to here belong to the recovery period (RFC 9002 §7.3.2).
    recovery_start: ?Instant = null,
    /// When the window, or the pacer with the window nearly used, last held a packet back.
    held_back: ?Instant = null,
    last_sent: Instant = 0,
    max_datagram: u16,
    /// The packet threshold of this path (RFC 9002 §6.1.1): so many packets sent later must be acknowledged
    /// before one counts as lost by its number. `Recovery` raises it when a loss proves spurious.
    reorder: u16 = packet_threshold,
    /// The time threshold of this path (§6.1.2), in eighths of the round trip: so long after its sending a
    /// packet that was overtaken counts as lost. `Recovery` raises it when a loss by the clock proves spurious.
    reorder_time: u8 = time_threshold,

    /// RFC 9002 §6.1.1, kPacketThreshold: where every path begins, and never less.
    pub const packet_threshold = 3;
    /// RFC 9002 §6.1.2, kTimeThreshold, in eighths: where every path begins, and never less.
    pub const time_threshold = 9;
    /// Where `reorder_time` stops growing: two round trips. A packet that is lost and has too few behind it for
    /// the packet threshold is found so much later, and the timer of a probe waits as long.
    pub const max_time_threshold = 16;
    /// Where `reorder` stops growing. The time threshold gives up a packet whatever this says, 1/8 of a round
    /// trip after its acknowledgement was due and up to a whole one where `reorder_time` has risen, so a high
    /// value delays a retransmission by that much at most; what it bounds is the work of an ACK, which walks
    /// over this many entries.
    pub const max_packet_threshold = 128;

    /// A reduction for loss, and what it would take to know that it was for nothing: every packet given up
    /// in its recovery period acknowledged after all (RFC 9438 §4.9.2, "all of them"). Whoever holds one for
    /// a path drops it when anything else reduces that path's window or ends the period. Persistent congestion
    /// declared over those packets does neither: it is the same loss, and when all of it proves spurious the
    /// window from before comes back as well (RFC 9438 §4.9.1).
    pub const Undo = struct {
        saved: congestion.Saved,
        /// `recovery_start` before it.
        recovery_start: ?Instant,
        /// The lowest number among the packets given up; lower ones belong to an earlier reduction.
        first: u64,
        lost: u32,
        spurious: u32 = 0,
        /// Persistent congestion followed: the path has no recovery period now, and the window is the minimum
        /// or what slow start has made of it since.
        collapsed: bool = false,
    };

    pub fn init(algorithm: congestion.Algorithm, max_datagram: u16, initial_rtt: u64) Path {
        var p: Path = .{
            .rtt = .init(initial_rtt),
            .congestion = .init(algorithm, max_datagram),
            .pacer = .init(max_datagram),
            .max_datagram = max_datagram,
        };
        p.repace(0);
        return p;
    }

    pub fn repace(p: *Path, now: Instant) void {
        if (p.congestion.pacingRate()) |rate| return p.pacer.setRate(now, rate, p.congestion.sendQuantum(), p.max_datagram);
        p.pacer.update(now, p.congestion.window(), p.rtt.smoothed, p.congestion.inSlowStart(), p.max_datagram);
    }

    /// No room for one more datagram. With nothing in flight there is always room: only an
    /// acknowledgment grows the window, and none would come.
    pub fn windowFull(p: *const Path) bool {
        return p.in_flight > 0 and p.in_flight +| p.max_datagram > p.congestion.window();
    }

    /// The window held a packet back, or the one that just left filled it.
    pub fn windowHeldBack(p: *Path, now: Instant) void {
        p.held_back = now;
        switch (p.congestion) {
            .bbr => |*b| if (b.model) |m| m.windowLimited(),
            else => {},
        }
    }

    /// The pacer held a packet back. A paced sender is not application limited if it would have
    /// filled the window (RFC 9002 §7.8), but what it still has is not known here. So the pause
    /// counts only with the window nearly in use: half of it in slow start, within one burst of the
    /// pacer or ten datagrams after it. Otherwise one refusal per burst lets the window of an
    /// application that sends in bursts grow without end. The ten are for a slow path, where the
    /// pacer's burst is less: by that alone a window would stand still that was there to be used.
    /// So an application that offers more than the bucket in one go is refused there and its window
    /// grows, up to ten datagrams above what it has in flight and no further.
    /// BBR does not go by this: it is paced below its window all the time, and hears of the window
    /// alone (`windowHeldBack`).
    pub fn pacerHeldBack(p: *Path, now: Instant) void {
        const window = p.congestion.window();
        const nearly = if (p.congestion.inSlowStart())
            p.in_flight *| 2 >= window
        else
            p.in_flight +| @max(p.pacer.burst(), @as(u64, pacer_lib.burst_datagrams) * p.max_datagram) >= window;
        if (nearly) p.held_back = now;
    }

    pub fn inRecovery(p: *const Path, sent: Instant) bool {
        // BBR's period lasts until the model heard of an acknowledged packet that was sent in it.
        // Losses are found before the model hears of the frame's acknowledgements, so a packet sent
        // in the period and given up by the frame that ends it is still of that period.
        switch (p.congestion) {
            .bbr => |*b| if (b.inLossRecovery()) return true,
            else => {},
        }
        const start = p.recovery_start orelse return false;
        return sent <= start;
    }

    /// Has the window been in full use since a packet was sent at `sent`? Only then does its
    /// acknowledgment say that the path carries a full window (RFC 9002 §7.8).
    pub fn inFullUse(p: *const Path, sent: Instant) bool {
        const held = p.held_back orelse return false;
        return held >= sent;
    }

    /// RFC 9002 §7.3.2: at most one reduction per round trip. Returns whether this was one.
    pub fn congestionEvent(p: *Path, now: Instant, sent: Instant) bool {
        if (p.inRecovery(sent)) return false;
        p.recovery_start = now;
        p.congestion.onCongestion(now, p.max_datagram);
        return true;
    }

    /// A CE mark on a packet sent at `sent`. With BBR it begins no recovery period: the mark lowers
    /// what may be in flight, once per round trip, and loss is counted apart from it. That happens
    /// when the controller hears what else the frame acknowledged.
    /// A frame with counts the path believes: `capable` packets of it acknowledged that had left marked as
    /// capable, `ce` more reported as marked CE than before. Only BBR goes by the share.
    pub fn marksCounted(p: *Path, capable: u64, ce: u64) void {
        switch (p.congestion) {
            .bbr => |*b| b.onCounts(std.math.lossyCast(u32, capable), std.math.lossyCast(u32, ce)),
            else => {},
        }
    }

    pub fn markEvent(p: *Path, now: Instant, sent: Instant) void {
        switch (p.congestion) {
            .bbr => |*b| b.onMark(sent),
            else => _ = p.congestionEvent(now, sent),
        }
    }

    /// As `congestionEvent`, for `count` packets given up as lost, the newest of them sent at `sent` and
    /// `first` the lowest number: a reduction made here is remembered in `undo`, for `lossTakenBack`.
    pub fn lossEvent(p: *Path, undo: *?Undo, now: Instant, sent: Instant, first: u64, count: u32) bool {
        if (p.inRecovery(sent)) {
            // One more loss of the period that is under way.
            if (undo.*) |*u| u.lost +|= count;
            return false;
        }
        undo.* = .{ .saved = p.congestion.save(), .recovery_start = p.recovery_start, .first = first, .lost = count };
        p.recovery_start = now;
        p.congestion.onCongestion(now, p.max_datagram);
        return true;
    }

    /// `count` packets from `first` on, given up before, were acknowledged after all. True: they were the last
    /// of their recovery period, so the reduction is taken back and the period has not been (RFC 9438 §4.9.2).
    pub fn lossTakenBack(p: *Path, undo: *?Undo, now: Instant, first: u64, count: u32) bool {
        const u = &(undo.* orelse return false);
        if (first +| count <= u.first) return false;
        u.spurious +|= @intCast(@min(count, first + count - u.first));
        if (u.spurious < u.lost) return false;
        defer undo.* = null;
        // With nothing in flight no acknowledgment will tell the controller that the path stands idle.
        if (!p.congestion.restore(&u.saved, if (p.in_flight == 0) now else null)) return false;
        p.recovery_start = u.recovery_start;
        return true;
    }

    /// A packet given up `distance` numbers below the largest acknowledged came through after all: one that far
    /// behind is waited for from now on.
    pub fn reordered(p: *Path, distance: u64) void {
        p.reorder = @intCast(@max(p.reorder, @min(distance +| 1, max_packet_threshold)));
    }

    /// How long a packet may be overtaken before it counts as lost (§6.1.2): `reorder_time` eighths of the
    /// round trip, 9/8 where no loss has proved spurious.
    pub fn lossDelay(p: *const Path) u64 {
        const base = @max(p.rtt.latest, p.rtt.smoothed);
        const eighths: u64 = p.reorder_time;
        return @max(base / 8 *| eighths +| base % 8 * eighths / 8, granularity);
    }

    /// A packet given up came through after all, acknowledged `after` its sending: one so late is waited for
    /// from now on. Later than `max_time_threshold` allows changes nothing: waiting longer would not have kept
    /// that packet, and every true loss would pay for it.
    pub fn late(p: *Path, after: u64) void {
        if (after < p.lossDelay()) return;
        const eighths = (after *| 8) / @max(1, @max(p.rtt.latest, p.rtt.smoothed)) +| 1;
        if (eighths <= max_time_threshold) p.reorder_time = @intCast(@max(p.reorder_time, eighths));
    }

    /// `undo`: the reduction for the loss that amounts to it, if one is remembered; it stays so.
    pub fn persistentCongestion(p: *Path, undo: ?*Undo) void {
        if (undo) |u| {
            u.collapsed = true;
            // Between the reduction and the moment the window comes back, if it does, lie the seconds of the
            // silence: no time on the curve of CUBIC (RFC 9438 §5.8). The stage that is kept stands still
            // from the reduction on.
            if (u.saved.epoch != null and u.saved.paused == null) u.saved.paused = p.recovery_start;
        }
        p.congestion.onPersistentCongestion(p.max_datagram, p.in_flight);
        p.recovery_start = null;
        // §5.2: the path is another one now.
        p.rtt.min = p.rtt.latest;
        p.reorder = packet_threshold;
        p.reorder_time = time_threshold;
    }
};
