// SPDX-License-Identifier: MIT

//! A sender with BBR over a scripted bottleneck, for tests. `tools/ngtcp2-bbr/bbr_curve.c` is the same
//! link with ngtcp2's controller on it, statement for statement: whoever changes one changes the other.
//!
//! Packets of 1200 octets. The sender is paced at the controller's rate and held by its window. The
//! link carries `rate` octets per second and queues what comes faster, up to `queue` packets (0: without
//! end); a packet that finds the queue full is dropped. An acknowledgement comes for every second packet
//! that arrives, `rtt` after the second one has left the link, or for one if that is all there is. A
//! dropped packet is known lost when a later one is acknowledged, or three round trips after the last
//! packet left when nothing later arrives. Every number is an integer.

const std = @import("std");
const congestion = @import("congestion.zig");
const bbr = @import("congestion_bbr.zig");
const delivery_rate = @import("delivery_rate.zig");

pub const mss = 1200;
const never = std.math.maxInt(u64);

pub const Kind = enum {
    /// The link carries `value` octets per second from now on.
    rate,
    /// The application has nothing to send for `value` nanoseconds.
    pause,
    /// The next `value` packets sent are dropped.
    drop,
    /// The next acknowledgement reports a CE mark.
    mark,
};

pub const Event = struct { at: u64, kind: Kind, value: u64 = 0 };

pub const Options = struct {
    rate: u64,
    rtt: u64,
    queue: u64 = 0,
    events: []const Event = &.{},
    seed: u64 = 0x9e3779b97f4a7c15,
};

const Packet = struct { sent: u64, arrives: u64, snapshot: delivery_rate.Snapshot };

pub const Link = struct {
    model: bbr.Model,
    rate: u64,
    rtt: u64,
    queue: u64,
    events: []const Event,
    now: u64 = std.time.ns_per_ms,
    link_free: u64 = 0,
    next_send: u64 = 0,
    resumes: u64 = 0,
    in_flight: u64 = 0,
    min_rtt: u64 = never,
    drop_next: u64 = 0,
    mark_next: bool = false,
    ring: [capacity]Packet = undefined,
    head: u32 = 0,
    tail: u32 = 0,
    /// Packets, for the tests.
    sent: u64 = 0,
    lost: u64 = 0,
    acked: u64 = 0,

    const capacity = 1 << 12;

    /// The round trip is known from the handshake, as it is when data begins to flow.
    pub fn init(o: Options) Link {
        var l: Link = .{
            .model = .init(std.time.ns_per_ms, 10 * mss, mss, o.seed),
            .rate = o.rate,
            .rtt = o.rtt,
            .queue = o.queue,
            .events = o.events,
        };
        l.model.min_rtt = o.rtt;
        l.model.initPacing(o.rtt);
        return l;
    }

    pub fn run(l: *Link, end: u64) error{RingFull}!void {
        while (try l.ack(end)) {}
    }

    /// Up to and including the next acknowledgement, or the next loss found by the clock. False: that
    /// would be after `end`.
    pub fn ack(l: *Link, end: u64) error{RingFull}!bool {
        while (true) {
            while (l.events.len != 0 and l.now >= l.events[0].at) {
                const e = l.events[0];
                l.events = l.events[1..];
                switch (e.kind) {
                    .rate => l.rate = e.value,
                    .pause => {
                        l.resumes = l.now + e.value;
                        l.model.appLimited(l.in_flight);
                    },
                    .drop => l.drop_next += e.value,
                    .mark => l.mark_next = true,
                }
            }
            try l.send();
            const t_ack = l.ackTime();
            const t_send: u64 = if (l.now < l.resumes) l.resumes else if (l.in_flight + mss <= l.model.window) l.next_send else never;
            const t = @max(l.now, @min(t_ack, t_send));
            if (t > end) return false;
            l.now = t;
            if (t_ack <= t_send) {
                l.acknowledge();
                return true;
            }
        }
    }

    fn send(l: *Link) error{RingFull}!void {
        if (l.now < l.resumes) return;
        while (l.in_flight + mss <= l.model.window and l.now >= l.next_send) {
            if (l.tail - l.head == capacity) return error.RingFull;
            l.in_flight += mss;
            const p = &l.ring[l.tail % capacity];
            l.tail += 1;
            l.sent += 1;
            p.sent = l.now;
            p.snapshot = l.model.sent(l.now, l.in_flight, mss);
            const per = mss * std.time.ns_per_s / l.rate;
            const waiting = if (l.link_free > l.now) (l.link_free - l.now + per - 1) / per else 0;
            if (l.drop_next != 0 or (l.queue != 0 and waiting >= l.queue)) {
                l.drop_next -|= 1;
                p.arrives = never;
            } else {
                l.link_free = @max(l.link_free, l.now) + per;
                p.arrives = l.link_free + l.rtt;
            }
            l.next_send = @max(l.next_send, l.now) + mss * std.time.ns_per_s / l.model.pacing_rate;
        }
        if (l.in_flight + mss > l.model.window) l.model.windowLimited();
    }

    /// The last of the packets that the next acknowledgement is for; null: none will arrive.
    fn lastAcked(l: *const Link) ?u32 {
        var found: ?u32 = null;
        var i = l.head;
        while (i != l.tail) : (i += 1) {
            if (l.ring[i % capacity].arrives == never) continue;
            if (found != null) return i;
            found = i;
        }
        return found;
    }

    fn ackTime(l: *const Link) u64 {
        if (l.head == l.tail) return never;
        if (l.lastAcked()) |i| return l.ring[i % capacity].arrives;
        return l.ring[(l.tail - 1) % capacity].sent + 3 * l.rtt;
    }

    fn inRecovery(l: *const Link, sent_at: u64) bool {
        if (l.model.in_loss_recovery) return true;
        const start = l.model.recovery_start orelse return false;
        return sent_at <= start;
    }

    fn acknowledge(l: *Link) void {
        const m = &l.model;
        const last = l.lastAcked();
        const end = if (last) |i| i + 1 else l.tail;

        // What was dropped below the newest packet acknowledged, the newest first.
        var newest_lost: ?u64 = null;
        var i = end;
        while (i != l.head) {
            i -= 1;
            const p = &l.ring[i % capacity];
            if (p.arrives != never) continue;
            if (newest_lost == null) {
                newest_lost = p.sent;
                if (!l.inRecovery(p.sent)) m.lossBegins();
            }
            l.in_flight -= mss;
            l.lost += 1;
            m.onPacketLost(l.now, &p.snapshot, mss);
        }

        var delivered: u64 = 0;
        i = l.head;
        while (i != end) : (i += 1) {
            if (l.ring[i % capacity].arrives == never) continue;
            delivered += mss;
            l.acked += 1;
        }
        l.in_flight -= delivered;
        l.head = end;

        if (newest_lost) |sent_at| if (!l.inRecovery(sent_at)) m.onCongestion(l.now);
        if (last) |n| {
            const p = &l.ring[n % capacity];
            const latest = l.now - p.sent;
            l.min_rtt = @min(l.min_rtt, latest);
            if (l.mark_next) {
                l.mark_next = false;
                m.onMark(p.sent);
            }
            m.onAcked(&.{
                .now = l.now,
                .octets = 0,
                .sent = p.sent,
                .newest_sent = p.sent,
                .last_sent = l.now,
                .rtt = latest,
                .smoothed_rtt = l.rtt,
                .idle = l.in_flight == 0,
                .max_datagram = mss,
                .delivered = delivered,
                .newest = .{ .snapshot = p.snapshot, .sent = p.sent },
                .in_flight = l.in_flight,
                .min_rtt = l.min_rtt,
            });
        }
        // A sender without data says so every time it looks.
        if (l.now < l.resumes) m.appLimited(l.in_flight);
    }
};
