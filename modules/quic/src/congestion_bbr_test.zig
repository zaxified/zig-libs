// SPDX-License-Identifier: MIT

//! BBR on a scripted link: one sender, a bottleneck with a queue, an acknowledgement for every
//! second packet. What the model learns and where the state machine goes; the same link, with the
//! same numbers, is what `tools/ngtcp2-bbr` drives ngtcp2 over (`congestion_bbr_vectors_test`).

const std = @import("std");
const testing = std.testing;
const congestion = @import("congestion.zig");
const bbr = @import("congestion_bbr.zig");
const link = @import("congestion_bbr_link.zig");

const ms = std.time.ns_per_ms;
const mss = link.mss;
const unbounded = std.math.maxInt(u64);

test "Startup finds the rate of the link, Drain empties the queue, and the window settles at two round trips of it" {
    var l: link.Link = .init(.{ .rate = 1_250_000, .rtt = 40 * ms });
    try l.run(4000 * ms);
    const m = &l.model;
    try testing.expect(m.full_bw_reached);
    try testing.expect(m.state != .startup and m.state != .drain);
    // Within 2 % of the link, never above it by more than rounding.
    try testing.expect(m.max_bw > 1_225_000 and m.max_bw <= 1_251_000);
    // The shortest round trip is the one of the link plus the time one packet takes on it.
    try testing.expect(m.min_rtt >= 40 * ms and m.min_rtt < 42 * ms);
    // Two round trips of the rate, and what the acknowledgements in pairs add.
    const bdp = 1_250_000 * 40 / 1000;
    try testing.expect(m.window >= 2 * bdp * 95 / 100 and m.window <= 2 * bdp * 115 / 100);
    try testing.expectEqual(@as(u64, 0), l.lost);
}

test "a buffer of twenty packets: Startup overflows it, and from then on the link is full and a thousandth is lost" {
    var l: link.Link = .init(.{ .rate = 6_250_007, .rtt = 20_000_003, .queue = 20 });
    const m = &l.model;
    try l.run(2000 * ms);
    try testing.expect(m.full_bw_reached);
    // Startup doubles the rate each round trip, and the buffer holds 4 ms of the link.
    try testing.expect(l.lost > 100);
    // The probe that lost more than 2 % said how much in flight is too much.
    try testing.expect(m.inflight_longterm != unbounded);

    const sent = l.sent;
    const lost = l.lost;
    while (try l.ack(20_000 * ms)) {
        // Cruising leaves 15 % under that for others.
        if (m.state == .probe_bw_cruise) try testing.expect(m.window <= @max(m.inflight_longterm - m.inflight_longterm * 15 / 100, 4 * mss));
    }
    // Measured: 91 of 92,379.
    try testing.expect((l.lost - lost) * 500 < l.sent - sent);
    // 18 s of the link are 93,750 packets.
    try testing.expect((l.sent - sent) * mss * 100 >= 6_250_007 * 18 * 97);
}

test "a link that slows to 40 % is followed within a second, and found again when it is back" {
    const events = [_]link.Event{ .{ .at = 8000 * ms, .kind = .rate, .value = 1_000_003 }, .{ .at = 20_000 * ms, .kind = .rate, .value = 2_500_009 } };
    var l: link.Link = .init(.{ .rate = 2_500_009, .rtt = 30_000_011, .queue = 60, .events = &events });
    const m = &l.model;
    try l.run(7900 * ms);
    try testing.expect(m.bw > 2_450_000);

    // The losses of the first round trips bound the rate before the high of the last two cycles
    // has aged out of the filter.
    try l.run(9000 * ms);
    try testing.expect(m.bw < 1_010_000);
    try testing.expect(m.max_bw > 2_450_000);
    try l.run(12_000 * ms);
    try testing.expect(m.max_bw < 1_010_000);
    const lost = l.lost;
    const sent = l.sent;
    try l.run(19_900 * ms);
    try testing.expect((l.lost - lost) * 100 < l.sent - sent);
    try testing.expect((l.sent - sent) * mss * 100 >= 1_000_003 * 79 * 97 / 10);

    try l.run(23_000 * ms);
    try testing.expect(m.max_bw > 2_450_000 and m.bw == m.max_bw);
}

test "a link that becomes four times faster is found by the next probe, which goes on while the rate grows" {
    const events = [_]link.Event{.{ .at = 8000 * ms, .kind = .rate, .value = 4_000_037 }};
    var l: link.Link = .init(.{ .rate = 1_000_003, .rtt = 50_000_017, .events = &events });
    const m = &l.model;
    try l.run(7900 * ms);
    try testing.expect(m.max_bw > 980_000 and m.max_bw < 1_010_000);
    // A probe is due every 2 to 3 seconds; one that sees a quarter more each round trip does not stop.
    try l.run(11_100 * ms);
    try testing.expect(m.max_bw > 3_920_000 and m.max_bw < 4_010_000);
    try l.run(12_000 * ms);
    const bdp = 4_000_037 * 50 / 1000;
    try testing.expect(m.window >= 2 * bdp * 95 / 100 and m.window <= 2 * bdp * 115 / 100);
    try testing.expectEqual(@as(u64, 0), l.lost);
}

test "an application that pauses keeps the rate it had, and is paced when it comes back" {
    const events = [_]link.Event{.{ .at = 6000 * ms, .kind = .pause, .value = 3000 * ms }};
    var l: link.Link = .init(.{ .rate = 2_500_009, .rtt = 30_000_011, .events = &events });
    const m = &l.model;
    try l.run(5900 * ms);
    const rate = m.max_bw;
    const window = m.window;
    try testing.expect(rate > 2_450_000);
    try testing.expectEqual(@as(u64, 0), m.sampler.app_limited);

    try l.run(8900 * ms);
    try testing.expect(m.sampler.app_limited != 0);
    try testing.expect(!m.idle_restart);
    try testing.expectEqual(rate, m.max_bw);
    try testing.expectEqual(window, m.window);

    // The first packets after the pause: at the rate, not the whole window at once.
    const sent = l.sent;
    try l.run(9010 * ms);
    try testing.expect(m.idle_restart);
    try testing.expect(l.sent - sent >= 15 and l.sent - sent <= 25);
    try testing.expectEqual(rate * 99 / 100, m.pacing_rate);

    try l.run(12_000 * ms);
    try testing.expect(!m.idle_restart);
    try testing.expectEqual(@as(u64, 0), m.sampler.app_limited);
    try testing.expectEqual(rate, m.max_bw);
    try testing.expectEqual(@as(u64, 0), l.lost);
}

test "a lost packet takes 30 % of the window until the next probe and nothing of the rate; two hundred lost at once take no more" {
    const events = [_]link.Event{ .{ .at = 3000 * ms, .kind = .drop, .value = 1 }, .{ .at = 6000 * ms, .kind = .drop, .value = 200 } };
    var l: link.Link = .init(.{ .rate = 2_500_009, .rtt = 30_000_011, .events = &events });
    const m = &l.model;
    try l.run(2990 * ms);
    const window = m.window;
    try testing.expect(m.state == .probe_bw_cruise);
    try testing.expectEqual(unbounded, m.inflight_shortterm);

    try l.run(3100 * ms);
    try testing.expectEqual(@as(u64, 1), l.lost);
    try testing.expect(!m.in_loss_recovery);
    try testing.expectEqual(window * 7 / 10, m.inflight_shortterm);
    try testing.expectEqual(window * 7 / 10, m.window);
    // What the round trip with the loss delivered is no less than 99 % of the rate.
    try testing.expect(m.bw >= m.max_bw * 99 / 100);
    const sent = l.sent;
    try l.run(3200 * ms);
    try testing.expect((l.sent - sent) * mss * 10 >= 2_500_009 * 97 / 100);

    // The probe lifts the bounds.
    try l.run(5990 * ms);
    try testing.expectEqual(unbounded, m.inflight_shortterm);
    try testing.expectEqual(unbounded, m.bw_shortterm);
    // What it was, to an octet or two of rounding.
    try testing.expect(m.window + mss > window);

    try l.run(6400 * ms);
    try testing.expectEqual(@as(u64, 201), l.lost);
    try testing.expect(m.window >= window * 7 / 10);
    try testing.expect(m.bw >= m.max_bw * 99 / 100);
    // Outside a probe a loss says nothing lasting about the path.
    try testing.expectEqual(unbounded, m.inflight_longterm);
    try l.run(9000 * ms);
    try testing.expect(m.window + mss > window);
}

test "a mark lowers what may be in flight to 70 % of the window, once per round trip" {
    const events = [_]link.Event{ .{ .at = 2000 * ms, .kind = .mark }, .{ .at = 2005 * ms, .kind = .mark }, .{ .at = 2045 * ms, .kind = .mark } };
    var l: link.Link = .init(.{ .rate = 2_500_009, .rtt = 30_000_011, .events = &events });
    const m = &l.model;
    try l.run(1990 * ms);
    try testing.expect(m.mark_at == null);
    const rate = m.bw;

    var before = m.window;
    while (m.mark_at == null) {
        before = m.window;
        try testing.expect(try l.ack(2030 * ms));
    }
    const first = before * 7 / 10;
    try testing.expectEqual(first, m.inflight_shortterm);
    try testing.expectEqual(first, m.window);
    // No recovery period, and the rate is what it was.
    try testing.expect(!m.in_loss_recovery);
    try testing.expectEqual(rate, m.bw);

    // The second mark came with a packet sent before the reaction to the first.
    try l.run(2040 * ms);
    try testing.expectEqual(first, m.inflight_shortterm);

    while (m.inflight_shortterm == first) {
        before = m.window;
        try testing.expect(try l.ack(2100 * ms));
    }
    try testing.expectEqual(before * 7 / 10, m.inflight_shortterm);
    try testing.expect(m.inflight_shortterm < first);
    try testing.expectEqual(@as(u64, 0), l.lost);
}

test "ten seconds without a shorter round trip: half a round trip's worth in flight for 200 ms, then the window it had" {
    var l: link.Link = .init(.{ .rate = 1_250_003, .rtt = 40_000_007 });
    const m = &l.model;
    try l.run(9900 * ms);
    try testing.expect(m.state != .probe_rtt);
    const window = m.window;
    const rate = m.max_bw;

    while (m.state != .probe_rtt) try testing.expect(try l.ack(10_100 * ms));
    const entered = l.now;
    try testing.expect(entered > 10_000 * ms);
    while (m.probe_rtt_done == null) try testing.expect(try l.ack(10_200 * ms));
    // The link holds 50,000 octets in a round trip.
    try testing.expect(m.window >= 4 * mss and m.window <= 26_000);
    try testing.expect(l.in_flight <= 26_000);
    const low = l.now;

    while (m.state == .probe_rtt) {
        try testing.expect(m.window <= 26_000);
        try testing.expect(try l.ack(10_400 * ms));
    }
    try testing.expect(l.now - low > 200 * ms and l.now - low < 240 * ms);
    try testing.expectEqual(bbr.State.probe_bw_cruise, m.state);
    try testing.expect(m.window >= window);
    // What was measured meanwhile did not count.
    try testing.expectEqual(rate, m.max_bw);
    // The next one is ten seconds from now.
    try l.run(20_000 * ms);
    try testing.expect(m.state != .probe_rtt);
}

test "losses that turn out to be none give back the window and the bounds" {
    const events = [_]link.Event{.{ .at = 3000 * ms, .kind = .drop, .value = 1 }};
    var l: link.Link = .init(.{ .rate = 2_500_009, .rtt = 30_000_011, .events = &events });
    const m = &l.model;
    try l.run(2990 * ms);
    var window = m.window;
    while (l.lost == 0) {
        window = m.window;
        try testing.expect(try l.ack(3100 * ms));
    }
    try testing.expect(m.in_loss_recovery);
    try l.run(3100 * ms);
    try testing.expect(!m.in_loss_recovery);
    try testing.expect(m.window < window);
    try testing.expect(m.bw_shortterm != unbounded);

    m.spurious();
    try testing.expectEqual(window, m.window);
    try testing.expectEqual(unbounded, m.inflight_shortterm);
    try testing.expectEqual(unbounded, m.bw_shortterm);
    try testing.expect(m.undo_state == null);
    try testing.expect(m.state == .probe_bw_cruise);
}

test "a Startup that loss ended goes on when the loss was none" {
    // Losses that have nothing to do with the rate, while it still doubles.
    var events: [14]link.Event = undefined;
    for (&events, 0..) |*e, i| e.* = .{ .at = (120 + 6 * i) * ms, .kind = .drop, .value = 8 };
    var l: link.Link = .init(.{ .rate = 25_000_009, .rtt = 30_000_011, .events = &events });
    const m = &l.model;
    while (!m.full_bw_reached) try testing.expect(try l.ack(1000 * ms));
    try testing.expectEqual(@as(?bbr.State, .startup), m.undo_state);
    try testing.expect(m.inflight_longterm != unbounded);
    // Far below the link: the rate was not found.
    try testing.expect(m.max_bw < 20_000_000);
    _ = try l.ack(1000 * ms);
    try testing.expect(m.state != .startup);

    m.spurious();
    try testing.expectEqual(bbr.State.startup, m.state);
    try testing.expect(!m.full_bw_reached);
    try testing.expect(m.undo_state == null);
    try testing.expect(!m.in_loss_recovery);
    try l.run(3000 * ms);
    try testing.expect(m.full_bw_reached);
    try testing.expect(m.max_bw > 24_500_000);
}

test "persistent congestion leaves what is in flight and one datagram, no less than four" {
    var l: link.Link = .init(.{ .rate = 2_500_009, .rtt = 30_000_011 });
    const m = &l.model;
    try l.run(1000 * ms);
    m.onCongestion(l.now);
    m.onPersistentCongestion(30 * mss);
    try testing.expectEqual(@as(u64, 31 * mss), m.window);
    try testing.expect(!m.in_loss_recovery);
    m.onPersistentCongestion(0);
    try testing.expectEqual(@as(u64, 4 * mss), m.window);
    // The model of the path stays: the rate is still known.
    try testing.expect(m.max_bw > 2_450_000);
}

test "the arm of the controller is a window until it has a model, and the model's window after" {
    var c: congestion.Controller = .init(.bbr, mss);
    try testing.expectEqual(congestion.initialWindow(mss), c.window());
    try testing.expect(c.inSlowStart());
    try testing.expectEqual(congestion.no_threshold, c.threshold());
    try testing.expect(c.pacingRate() == null);
    // Nothing to hear it: nothing changes.
    c.onAcked(&.{ .now = 5, .octets = 1200, .sent = 1, .newest_sent = 1, .last_sent = 1, .rtt = 4, .smoothed_rtt = 4, .idle = false, .max_datagram = mss });
    c.onCongestion(6, mss);
    c.onPersistentCongestion(mss, 0);
    try testing.expectEqual(congestion.initialWindow(mss), c.window());

    var l: link.Link = .init(.{ .rate = 2_500_009, .rtt = 30_000_011 });
    try l.run(1000 * ms);
    c.bbr.attach(&l.model);
    try testing.expectEqual(l.model.window, c.window());
    try testing.expect(!c.inSlowStart());
    try testing.expectEqual(@as(?u64, l.model.pacing_rate), c.pacingRate());

    // A recovery period taken back.
    const saved = c.save();
    try testing.expectEqual(l.model.window, saved.window);
    c.bbr.lossBegins();
    c.onCongestion(l.now, mss);
    try testing.expect(l.model.in_loss_recovery);
    try testing.expect(c.restore(&saved, null));
    try testing.expect(!l.model.in_loss_recovery);
    try testing.expectEqual(saved.window, c.window());

    c.onPersistentCongestion(mss, 0);
    try testing.expectEqual(@as(u64, 4 * mss), c.window());
    c.raiseToMinimum(1452);
    try testing.expectEqual(@as(u64, 4 * 1452), c.window());
    try testing.expectEqual(@as(u16, 1452), l.model.max_datagram);
}
