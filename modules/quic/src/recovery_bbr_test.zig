// SPDX-License-Identifier: MIT

//! BBR inside `recovery`: where its model lives, what reaches it, and what a change of path, a Retry, a loss
//! taken back and a CE mark do to it. The model itself is in `congestion_bbr_test.zig`, a connection on a
//! network in `recovery_net_test.zig`.

const std = @import("std");
const testing = std.testing;
const recovery = @import("recovery.zig");
const check = @import("recovery_check.zig");
const congestion = @import("congestion.zig");
const recovery_path = @import("recovery_path.zig");
const Pacer = @import("pacer.zig").Pacer;
const Subject = check.Subject;
const ms = check.ms;

const unbounded = std.math.maxInt(u64);

/// A server after the handshake, no number skipped, ECN off.
fn subject(undo: bool) Subject {
    var s: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1), .algorithm = .bbr, .undo_spurious = undo, .adapt_reordering = false });
    s.r.spaces[2].skips = null;
    s.r.current.ecn.state = .failed;
    s.r.handshakeConfirmed(s.now);
    return s;
}

fn modelOf(s: *Subject) *congestion.bbr.Model {
    return s.r.path().congestion.bbr.model.?;
}

test "bbr: the model comes with the first packet; without memory for it the packet does not leave" {
    var s = subject(false);
    defer s.deinit();
    try testing.expectEqual(@as(u64, 12000), s.r.path().congestion.window());
    try testing.expect(s.r.path().congestion.bbr.model == null);
    try testing.expect(s.r.models[0] == null and s.r.models[1] == null);
    try testing.expect(s.r.mayTransmit(s.now) == .octets);
    // Nothing to tell yet.
    s.r.outOfData(s.now);

    // The table gets its memory, the model does not.
    var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 1 });
    try testing.expectError(error.OutOfMemory, s.r.packetSent(failing.allocator(), s.now, .application, .{ .number = 0, .size = 1200, .ack_eliciting = true, .in_flight = true, .record = .{ .id = 0 } }));
    try testing.expect(s.r.models[0] == null);
    try testing.expectEqual(@as(u62, 0), try s.r.nextPacketNumber(.application));
    try testing.expectEqual(@as(u64, 0), s.r.path().in_flight);
    try testing.expectEqual(@as(usize, 0), s.r.spaces[2].sent.len);
    try check.invariants(&s.r, &s.l);

    _ = try s.send(.application, .{});
    const m = modelOf(&s);
    try testing.expectEqual(s.r.models[0].?, m);
    try testing.expect(s.r.models[1] == null);
    try testing.expectEqual(@as(u64, 12000), m.window);
    try testing.expectEqual(@as(u16, 1200), m.max_datagram);
    // Octets per second are not known before an acknowledgement: the pacer goes by window and round trip.
    try testing.expect(s.r.path().congestion.pacingRate() == null);
    // A packet with nothing but an ACK needs no model and gets no entry.
    _ = try s.send(.application, .{ .eliciting = false, .in_flight = false });
    try testing.expectEqual(@as(usize, 1), s.r.spaces[2].sent.len);
}

test "bbr: room reserved for a packet is room for the model too, so the packet does not fail" {
    var s = subject(false);
    defer s.deinit();
    // The table gets its memory, the model does not: the caller hears it before it builds the packet.
    var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 1 });
    try testing.expectError(error.OutOfMemory, s.r.reserve(failing.allocator(), .application, 1));
    try testing.expect(s.r.models[0] == null);

    try s.r.reserve(testing.allocator, .application, 1);
    try testing.expect(s.r.models[0] != null);
    try testing.expect(s.r.path().congestion.bbr.model == null);
    try check.invariants(&s.r, &s.l);
    // Asked twice, it is there once.
    const first = s.r.models[0].?;
    try s.r.reserve(testing.allocator, .application, 1);
    try testing.expectEqual(first, s.r.models[0].?);

    var none: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    try s.r.packetSent(none.allocator(), s.now, .application, .{ .number = 0, .size = 1200, .ack_eliciting = true, .in_flight = true, .record = try s.l.add() });
    try testing.expectEqual(first, modelOf(&s));
    try testing.expectEqual(@as(u64, 12000), modelOf(&s).window);
    try check.invariants(&s.r, &s.l);

    // CUBIC has no model to make room for.
    var c: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1), .algorithm = .cubic });
    defer c.deinit();
    try c.r.reserve(testing.allocator, .application, 1);
    try testing.expect(c.r.models[0] == null and c.r.models[1] == null);
}

test "bbr: an acknowledgement brings the model what was delivered, the round trip and a rate for the pacer" {
    var s = subject(false);
    defer s.deinit();
    try s.sendMany(.application, 9);
    const m = modelOf(&s);
    // One datagram of room is left.
    try testing.expect(!m.window_limited);
    _ = try s.send(.application, .{});
    try testing.expect(m.window_limited);
    try testing.expect(s.r.mayTransmit(s.now) == .congested);
    // Nothing acknowledged: no rate, and no quantum to go with one (nor without a model, nor for CUBIC).
    try testing.expectEqual(@as(?u64, null), s.r.path().congestion.pacingRate());
    try testing.expectEqual(@as(?u64, null), s.r.path().congestion.sendQuantum());
    var fresh = subject(false);
    defer fresh.deinit();
    try testing.expectEqual(@as(?u64, null), fresh.r.path().congestion.sendQuantum());
    var cubic: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1), .algorithm = .cubic });
    defer cubic.deinit();
    try cubic.sendMany(.application, 2);
    cubic.now += 50 * ms;
    _ = try cubic.ackOne(.application, 0, 1);
    try testing.expectEqual(@as(?u64, null), cubic.r.path().congestion.sendQuantum());

    s.now += 50 * ms;
    const out = try s.ackOne(.application, 0, 9);
    try testing.expectEqual(@as(usize, 10), out.acked);
    try testing.expectEqual(@as(u64, 12000), m.sampler.delivered);
    try testing.expectEqual(@as(u64, 50 * ms), m.min_rtt);
    // Ten packets in the 50 ms it took the acknowledgement to come.
    try testing.expectEqual(@as(u64, 240_000), m.max_bw);
    try testing.expectEqual(congestion.bbr.State.startup, m.state);
    try testing.expect(s.r.path().congestion.inSlowStart());
    // Startup: the window grows by what was delivered.
    try testing.expectEqual(@as(u64, 24000), m.window);
    try testing.expectEqual(m.window, s.r.path().congestion.window());
    // 2.77 initial windows in the round trip; the first sample would give less, and before the pipe was
    // found full the rate only rises.
    try testing.expectEqual(@as(?u64, 664_800), s.r.path().congestion.pacingRate());
    var want: Pacer = .init(1200);
    want.setRate(s.now, 664_800, 2400, 1200);
    try testing.expectEqual(want.rate, s.r.path().pacer.rate);
    // The model's send quantum goes to the pacer with the rate: a millisecond of that rate is less
    // than two datagrams, so two. 20 ms of it are more than ten datagrams: the bucket stays at ten.
    try testing.expectEqual(@as(u64, 2400), m.send_quantum);
    try testing.expectEqual(@as(?u64, 2400), s.r.path().congestion.sendQuantum());
    try testing.expectEqual(@as(u64, 12_000), s.r.path().pacer.burst());
}

test "bbr: a sender out of data is told to the model only when neither window nor pacer holds it" {
    var s = subject(false);
    defer s.deinit();
    try s.sendMany(.application, 5);
    const m = modelOf(&s);
    try testing.expectEqual(@as(u64, 0), m.sampler.app_limited);
    s.r.outOfData(s.now);
    try testing.expect(m.sampler.app_limited != 0);

    // The window is full: what is acknowledged from here says what the path carries.
    var full = subject(false);
    defer full.deinit();
    try full.sendMany(.application, 10);
    full.r.outOfData(full.now);
    try testing.expectEqual(@as(u64, 0), modelOf(&full).sampler.app_limited);
    // Also once the pacer would let something go.
    full.now += 100 * ms;
    try testing.expect(full.r.path().windowFull());
    try testing.expect(full.r.path().pacer.check(full.now, 1200) == .octets);
    full.r.outOfData(full.now);
    try testing.expectEqual(@as(u64, 0), modelOf(&full).sampler.app_limited);

    // Room in the window, but the pacer's bucket is empty.
    full.now += 50 * ms;
    _ = try full.ackOne(.application, 0, 9);
    try testing.expectEqual(@as(u64, 24000), full.r.path().congestion.window());
    try full.sendMany(.application, 10);
    try testing.expect(!full.r.path().windowFull());
    try testing.expect(full.r.mayTransmit(full.now) == .paced);
    full.r.outOfData(full.now);
    try testing.expectEqual(@as(u64, 0), modelOf(&full).sampler.app_limited);
    full.now += 100 * ms;
    full.r.outOfData(full.now);
    try testing.expect(modelOf(&full).sampler.app_limited != 0);
}

test "bbr: the first packet after a pause of a sender that had run out of data is paced at the rate of the path at once" {
    var s = subject(false);
    defer s.deinit();
    try s.sendMany(.application, 2);
    s.now += 50 * ms;
    _ = try s.ackOne(.application, 0, 1);
    try testing.expectEqual(@as(u64, 0), s.r.path().in_flight);
    // On its way down from a probe, at 90 % of the rate, when the data ended.
    const m = modelOf(&s);
    m.state = .probe_bw_down;
    m.full_bw_reached = true;
    m.bw = 100_000;
    m.pacing_rate = 89_100;
    s.r.outOfData(s.now);
    try testing.expect(m.sampler.app_limited != 0);

    s.now += 500 * ms;
    _ = try s.send(.application, .{});
    try testing.expect(m.idle_restart);
    try testing.expectEqual(@as(?u64, 99_000), s.r.path().congestion.pacingRate());
    var want: Pacer = .init(1200);
    want.setRate(s.now, 99_000, 2400, 1200);
    try testing.expectEqual(want.rate, s.r.path().pacer.rate);
    // 20 ms of 0.8 Mbit/s are less than the model's send quantum of two datagrams: the pause filled a
    // bucket of those two, not of ten.
    try testing.expectEqual(@as(?u64, 2400), s.r.path().congestion.sendQuantum());
    try testing.expectEqual(@as(u64, 2400), s.r.path().pacer.burst());
}

test "bbr: of the packets one frame acknowledges, the one sent last gives the round trip and the sample" {
    var s = subject(false);
    defer s.deinit();
    _ = try s.send(.application, .{});
    s.now += 10 * ms;
    try s.sendMany(.application, 4);
    s.now += 40 * ms;
    _ = try s.ackOne(.application, 0, 4);
    const m = modelOf(&s);
    try testing.expectEqual(@as(u64, 40 * ms), m.min_rtt);
    // The round trip that the next packet has to pass began with all of it delivered.
    try testing.expectEqual(@as(u64, 6000), m.next_round_delivered);
}

test "bbr: what a loss taken back restores is kept once per recovery period, before its first packet" {
    var s = subject(true);
    defer s.deinit();
    try s.sendMany(.application, 10);
    const m = modelOf(&s);
    // In a probe, with a bound that an earlier one found.
    m.state = .probe_bw_up;
    m.full_bw_reached = true;
    m.check_probe_loss = true;
    m.inflight_longterm = 100_000;
    s.now += 100 * ms;
    // Two packets given up by one frame. The first was all of its flight, which is too much lost: the
    // probe ends and the bound falls. The second finds the period begun.
    try testing.expectEqual(@as(usize, 2), (try s.ackOne(.application, 3, 4)).lost);
    try testing.expect(m.prev_probe_too_high);
    try testing.expectEqual(@as(u64, 100_000), m.undo_inflight_longterm);
    try testing.expectEqual(@as(?congestion.bbr.State, .probe_bw_up), m.undo_state);

    s.now += 5 * ms;
    const late = try s.ackOne(.application, 0, 9);
    try testing.expect(late.undone);
    try testing.expectEqual(@as(u64, 100_000), m.inflight_longterm);
    try testing.expect(m.undo_state == null);
}

test "bbr: each path has its own model; the one left keeps its; the memory of one given up is used again, begun anew" {
    var s = subject(false);
    defer s.deinit();
    var kept: recovery_path.Path = undefined;
    try s.sendMany(.application, 3);
    const first = modelOf(&s);

    s.r.leavePath(s.now, &kept);
    try testing.expect(s.r.path().congestion.bbr.model == null);
    try testing.expectEqual(first, kept.congestion.bbr.model.?);
    try s.sendMany(.application, 2);
    const second = modelOf(&s);
    try testing.expect(second != first);
    try testing.expectEqual(second, s.r.models[1].?);
    // When their probes come is not the same.
    try testing.expect(first.rng.state != second.rng.state);

    // What is acknowledged goes to the model of the path it was sent on.
    s.now += 40 * ms;
    _ = try s.ackOne(.application, 0, 2);
    try testing.expectEqual(@as(u64, 3600), first.sampler.delivered);
    try testing.expectEqual(@as(u64, 0), second.sampler.delivered);
    try testing.expectEqual(first.window, kept.congestion.window());
    _ = try s.ackOne(.application, 0, 4);
    try testing.expectEqual(@as(u64, 2400), second.sampler.delivered);
    try testing.expectEqual(@as(u64, 3600), first.sampler.delivered);

    // Back: the model is the one the path had, as it was.
    s.r.returnToPath(s.now);
    try testing.expectEqual(first, modelOf(&s));
    try testing.expectEqual(@as(u64, 3600), first.sampler.delivered);
    try testing.expectEqual(@as(u64, 40 * ms), first.min_rtt);
    try check.invariants(&s.r, &s.l);

    // Another new path: the memory that the second one had, and nothing of what it knew.
    s.r.leavePath(s.now, &kept);
    try testing.expect(s.r.path().congestion.bbr.model == null);
    _ = try s.send(.application, .{});
    try testing.expectEqual(second, modelOf(&s));
    try testing.expectEqual(@as(u64, 0), second.sampler.delivered);
    try testing.expectEqual(@as(u64, 12000), second.window);
    try testing.expectEqual(unbounded, second.min_rtt);

    // A path given up at once: the same again.
    s.now += 10 * ms;
    _ = try s.ackOne(.application, 0, 5);
    try testing.expectEqual(@as(u64, 1200), second.sampler.delivered);
    s.r.replacePath(s.now);
    try testing.expect(s.r.path().congestion.bbr.model == null);
    _ = try s.send(.application, .{});
    try testing.expectEqual(second, modelOf(&s));
    try testing.expectEqual(@as(u64, 0), second.sampler.delivered);
    s.r.forgetPath();
    try check.invariants(&s.r, &s.l);
}

test "bbr: after a Retry the model begins anew in the memory it had" {
    var s: Subject = .init(testing.allocator, .{ .side = .client, .seed = @splat(1), .algorithm = .bbr });
    defer s.deinit();
    _ = try s.send(.initial, .{});
    const m = modelOf(&s);
    m.onCongestion(s.now);
    s.now += 20 * ms;
    try s.r.retryReceived(s.now, &s.l);
    try check.invariants(&s.r, &s.l);
    try testing.expect(s.r.path().congestion.bbr.model == null);
    try testing.expectEqual(m, s.r.models[0].?);
    _ = try s.send(.initial, .{});
    try testing.expectEqual(m, modelOf(&s));
    try testing.expect(!m.in_loss_recovery);
    try testing.expectEqual(s.now, m.min_rtt_at);

    // Initial, Handshake and 1-RTT packets are one path: one model.
    s.now += 30 * ms;
    _ = try s.ackOne(.initial, 1, 1);
    s.r.handshakeKeysInstalled(s.now);
    _ = try s.send(.handshake, .{});
    s.now += 30 * ms;
    _ = try s.ackOne(.handshake, 0, 0);
    try testing.expectEqual(@as(u64, 2400), m.sampler.delivered);
    try testing.expect(s.r.models[1] == null);
}

test "bbr: lost packets reach the model with what was in flight when they left; taken back, the recovery period is over" {
    var s = subject(true);
    defer s.deinit();
    try s.sendMany(.application, 10);
    const m = modelOf(&s);
    s.now += 100 * ms;
    // 0 and 1 are given up, 2 with the next frame: one recovery period.
    try testing.expectEqual(@as(usize, 2), (try s.ackOne(.application, 3, 4)).lost);
    try testing.expect(m.in_loss_recovery);
    try testing.expectEqual(@as(?u64, s.now), m.recovery_start);
    try testing.expectEqual(s.r.path().recovery_start, m.recovery_start);
    try testing.expectEqual(@as(u64, 2400), m.sampler.lost);
    // What it had before the first of them, for the case that they come after all.
    try testing.expectEqual(@as(u64, 12000), m.prior_window);
    // No reduction: Startup goes on, by what the two acknowledged packets delivered.
    try testing.expectEqual(@as(u64, 14400), s.r.path().congestion.window());

    try testing.expectEqual(@as(usize, 1), (try s.ackOne(.application, 3, 9)).lost);
    try testing.expectEqual(@as(u64, 3600), m.sampler.lost);
    try testing.expectEqual(@as(u64, 12000), m.prior_window);
    // A round trip with a loss in it is under way.
    try testing.expect(m.loss_in_round);
    try testing.expectEqual(@as(u32, 1), m.loss_events_in_round);
    const window = s.r.path().congestion.window();

    s.now += 5 * ms;
    const late = try s.ackOne(.application, 0, 9);
    try testing.expectEqual(@as(usize, 3), late.spurious);
    try testing.expect(late.undone);
    try testing.expect(!m.in_loss_recovery);
    try testing.expect(m.recovery_start == null);
    try testing.expect(s.r.path().recovery_start == null);
    try testing.expect(!m.loss_in_round);
    try testing.expectEqual(@as(u32, 0), m.loss_events_in_round);
    try testing.expectEqual(window, s.r.path().congestion.window());
    try testing.expectEqual(m.window, s.r.path().congestion.window());
}

test "bbr: a recovery period lasts until the model heard of a packet sent in it; a loss found before that begins no second one" {
    var s = subject(true);
    defer s.deinit();
    try s.sendMany(.application, 10);
    const m = modelOf(&s);
    s.now += 100 * ms;
    try testing.expectEqual(@as(usize, 2), (try s.ackOne(.application, 3, 4)).lost);
    const began = s.now;
    try testing.expectEqual(@as(?u64, began), m.recovery_start);
    const kept = m.prior_window;

    // Five more, sent in the period. The frame that acknowledges two of them gives up two others, and
    // the losses are found before the model hears of the acknowledgement: they are of the period
    // under way, which that acknowledgement then ends.
    s.now += 1 * ms;
    try s.sendMany(.application, 5);
    s.now += 100 * ms;
    try testing.expectEqual(@as(usize, 8), (try s.ackOne(.application, 13, 14)).lost);
    try testing.expect(!m.in_loss_recovery);
    try testing.expectEqual(@as(?u64, began), m.recovery_start);
    try testing.expectEqual(@as(?u64, began), s.r.path().recovery_start);
    // What a loss taken back would restore is what there was before the first loss, and all ten have to come.
    try testing.expectEqual(kept, m.prior_window);
    try testing.expectEqual(@as(u32, 10), s.r.undo.?.lost);
    try check.invariants(&s.r, &s.l);

    // The period is over: the next loss of a packet sent after it began is a new one.
    s.now += 1 * ms;
    try s.sendMany(.application, 5);
    s.now += 100 * ms;
    try testing.expectEqual(@as(usize, 3), (try s.ackOne(.application, 18, 19)).lost);
    try testing.expect(m.in_loss_recovery);
    try testing.expectEqual(@as(?u64, s.now), m.recovery_start);
    try testing.expectEqual(@as(?u64, s.now), s.r.path().recovery_start);
    try testing.expectEqual(@as(u32, 3), s.r.undo.?.lost);
    try check.invariants(&s.r, &s.l);
}

test "bbr: a loss found by the timer is the model's too, and persistent congestion leaves it four datagrams" {
    var s = subject(false);
    defer s.deinit();
    s.r.path().rtt.update(s.now, 100 * ms, 0);
    try s.sendMany(.application, 2);
    const m = modelOf(&s);
    s.now += 100 * ms;
    _ = try s.ackOne(.application, 1, 1);
    // Packet 0 is 9/8 of a round trip old when the clock gives it up.
    const due = try s.fire();
    try testing.expectEqual(@as(usize, 1), due.lost);
    try testing.expectEqual(@as(u64, 1200), m.sampler.lost);
    try testing.expect(m.in_loss_recovery);

    // Nothing of five seconds comes back, which is longer than three probe timeouts.
    s.now += 100 * ms;
    try s.sendMany(.application, 2);
    s.now += 5000 * ms;
    try s.sendMany(.application, 2);
    s.now += 100 * ms;
    _ = try s.send(.application, .{});
    s.now += 100 * ms;
    const out = try s.ackOne(.application, 6, 6);
    try testing.expectEqual(@as(usize, 4), out.lost);
    try testing.expect(!m.in_loss_recovery);
    try testing.expect(s.r.path().recovery_start == null);
    // Four datagrams, and the one that this frame acknowledges: Startup goes on from there.
    try testing.expectEqual(@as(u64, 6000), m.window);
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.window());
}

test "bbr: a CE mark begins no recovery period; it bounds what may be in flight, once per round trip" {
    var s = subject(false);
    defer s.deinit();
    s.r.current.ecn = .{};
    for (0..10) |_| _ = try s.send(.application, .{});
    const m = modelOf(&s);
    s.now += 50 * ms;
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 4 }}, .{ .ecn = .{ .ect0 = 5, .ect1 = 0, .ce = 0 } });
    try testing.expectEqual(.capable, s.r.path().ecn.state);
    try testing.expect(m.mark_at == null);
    try testing.expectEqual(@as(u64, 18000), m.window);

    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 7 }}, .{ .ecn = .{ .ect0 = 7, .ect1 = 0, .ce = 1 } });
    try testing.expect(s.r.path().recovery_start == null);
    try testing.expect(!m.in_loss_recovery);
    try testing.expectEqual(@as(?u64, s.now), m.mark_at);
    // 70 % of the window before the frame.
    try testing.expectEqual(@as(u64, 12600), m.inflight_shortterm);
    try testing.expectEqual(@as(u64, 12600), s.r.path().congestion.window());

    // Another mark on packets sent before the first was answered: nothing more.
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 9 }}, .{ .ecn = .{ .ect0 = 8, .ect1 = 0, .ce = 2 } });
    try testing.expectEqual(@as(u64, 12600), m.inflight_shortterm);

    // On a packet sent after it: once more.
    s.now += 1 * ms;
    _ = try s.send(.application, .{});
    s.now += 50 * ms;
    const before = s.r.path().congestion.window();
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 10 }}, .{ .ecn = .{ .ect0 = 8, .ect1 = 0, .ce = 3 } });
    try testing.expectEqual(@max(before * 7 / 10, 4800), m.inflight_shortterm);
    try testing.expect(m.inflight_shortterm < 12600);
}

/// As `subject`, with marks the L4S way and a path that takes them.
fn l4s() Subject {
    var s: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1), .algorithm = .bbr, .marks = .l4s, .adapt_reordering = false });
    s.r.spaces[2].skips = null;
    s.r.handshakeConfirmed(s.now);
    return s;
}

fn counts(ect0: u62, ect1: u62, ce: u62) Subject.AckOptions {
    return .{ .ecn = .{ .ect0 = ect0, .ect1 = ect1, .ce = ce } };
}

test "bbr, marks the L4S way: packets leave as ECT(1), and the peer's ECT(1) count is the one held against them" {
    const State = @import("recovery_path.zig").EcnState.State;
    const Case = struct { o: Subject.AckOptions, then: ?Subject.AckOptions = null, want: State };
    for ([_]Case{
        .{ .o = counts(0, 4, 0), .want = .capable },
        .{ .o = counts(0, 1, 3), .want = .capable },
        // Counted under the other codepoint, or under both.
        .{ .o = counts(4, 0, 0), .want = .failed },
        .{ .o = counts(1, 4, 0), .want = .failed },
        // Fewer than were acknowledged, more than were sent.
        .{ .o = counts(0, 3, 0), .want = .failed },
        .{ .o = counts(0, 7, 0), .want = .failed },
        // A count that goes back, and one that goes on.
        .{ .o = counts(0, 4, 0), .then = counts(0, 3, 3), .want = .failed },
        .{ .o = counts(0, 4, 0), .then = counts(0, 5, 1), .want = .capable },
    }) |c| {
        var s = l4s();
        defer s.deinit();
        for (0..6) |_| {
            try testing.expectEqual(.ect1, s.r.ecnToSend());
            _ = try s.send(.application, .{});
        }
        try testing.expectEqual(@as(u64, 6), s.r.spaces[2].ect_sent);
        s.now += 10 * ms;
        _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 3 }}, c.o);
        if (c.then) |o| _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 5 }}, o);
        try testing.expectEqual(c.want, s.r.path().ecn.state);
        const Ecn = @import("types.zig").Ecn;
        try testing.expectEqual(if (c.want == .capable) Ecn.ect1 else Ecn.not_ect, s.r.ecnToSend());
    }

    // A packet that left as ECT(0) all the same is none of the marked ones.
    var s = l4s();
    defer s.deinit();
    _ = try s.send(.application, .{ .ecn = .ect0 });
    try testing.expectEqual(@as(u64, 0), s.r.spaces[2].ect_sent);
    _ = try s.send(.application, .{});
    try testing.expectEqual(@as(u64, 1), s.r.spaces[2].ect_sent);
    // Counts of a path that has given the marks up are passed on, ours under ECT(1).
    s.r.current.ecn.state = .failed;
    s.now += 10 * ms;
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 1 }}, counts(9, 2, 1));
    try testing.expect(s.r.spaces[2].ect_seen == 2 and s.r.spaces[2].ce_seen == 1);
    var classic = subject(false);
    defer classic.deinit();
    try classic.sendMany(.application, 2);
    classic.now += 10 * ms;
    _ = try classic.ack(.application, &.{.{ .smallest = 0, .largest = 1 }}, counts(2, 9, 1));
    try testing.expect(classic.r.spaces[2].ect_seen == 2 and classic.r.spaces[2].ce_seen == 1);

    // The option holds with BBR only: another controller would answer the marks of an L4S queue as losses.
    for ([_]congestion.Algorithm{ .new_reno, .cubic }) |algorithm| {
        var other: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1), .algorithm = algorithm, .marks = .l4s });
        defer other.deinit();
        try testing.expectEqual(.ect0, other.r.ecnToSend());
    }
    var plain: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1), .algorithm = .bbr });
    defer plain.deinit();
    try testing.expectEqual(.ect0, plain.r.ecnToSend());
    try testing.expect(!modelOf(&classic).by_share);
}

test "bbr, marks the L4S way: the counts of each frame reach the model, a mark bounds nothing by itself, and the pacer lets a millisecond of the rate leave" {
    var s = l4s();
    defer s.deinit();
    for (0..10) |_| _ = try s.send(.application, .{});
    const m = modelOf(&s);
    try testing.expect(m.by_share);
    s.now += 50 * ms;
    // The first frame begins a round trip: five packets, one mark. (15 * 1024 + 204) / 16.
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 4 }}, counts(0, 4, 1));
    try testing.expectEqual(.capable, s.r.path().ecn.state);
    try testing.expectEqual(@as(u16, 972), m.mark_share);
    try testing.expect(m.capable_in_round == 0 and m.ce_in_round == 0);
    // Startup goes on as if nothing were: no bound, no instant of a reduction, no recovery period.
    try testing.expect(m.mark_at == null and m.inflight_shortterm == std.math.maxInt(u64));
    try testing.expect(s.r.path().recovery_start == null and !m.in_loss_recovery);
    try testing.expectEqual(@as(u64, 18000), m.window);
    try testing.expectEqual(@as(u64, 18000), s.r.path().congestion.window());
    // No send quantum: at this rate a millisecond is less than a datagram, so one datagram.
    try testing.expectEqual(@as(?u64, 664_800), s.r.path().congestion.pacingRate());
    try testing.expectEqual(@as(?u64, null), s.r.path().congestion.sendQuantum());
    try testing.expectEqual(@as(u64, 1200), s.r.path().pacer.burst());

    // Within the round trip the counts are kept: three packets, one more mark.
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 7 }}, counts(0, 6, 2));
    try testing.expect(m.capable_in_round == 3 and m.ce_in_round == 1);
    try testing.expectEqual(@as(u16, 972), m.mark_share);
    // A frame without a new mark is counted too: its packets are part of the share.
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 8 }}, counts(0, 7, 2));
    try testing.expect(m.capable_in_round == 4 and m.ce_in_round == 1);

    // A packet sent after the first frame ends the round trip: six packets, two marks. (15 * 972 + 341) / 16.
    s.now += 1 * ms;
    _ = try s.send(.application, .{});
    s.now += 50 * ms;
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 10 }}, counts(0, 8, 3));
    try testing.expectEqual(@as(u16, 932), m.mark_share);
    try testing.expect(m.capable_in_round == 0 and m.ce_in_round == 0);
    try testing.expect(m.mark_at == null and s.r.path().recovery_start == null);
    try check.invariants(&s.r, &s.l);
}

test "bbr, marks the L4S way: what a packet waited in the queue is told without the delay of the peer" {
    for ([_]struct { delay_us: u62, score: i16 }{
        // Four packets without a mark that waited long, and one mark, of five: three fifths.
        .{ .delay_us = 0, .score = -2048 + 153 },
        // The same round trip, and most of what it was longer the peer had kept the ACK back.
        .{ .delay_us = 16_000, .score = -2048 },
    }) |c| {
        var s = l4s();
        defer s.deinit();
        for (0..5) |_| _ = try s.send(.application, .{});
        const m = modelOf(&s);
        s.now += 50 * ms;
        _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 4 }}, counts(0, 5, 0));
        try testing.expect(m.queue.packets == 0 and m.queue.score == -2048);
        for (0..5) |_| _ = try s.send(.application, .{});
        // At this rate five milliseconds are the bound; the delay leaves exactly those.
        try testing.expect(1200 * @as(u64, std.time.ns_per_s) / m.bw > 2 * ms);
        s.now += 50 * ms + 21 * ms;
        _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 9 }}, .{ .delay = c.delay_us / 8, .ecn = .{ .ect0 = 0, .ect1 = 9, .ce = 1 } });
        try testing.expectEqual(c.score, m.queue.score);
        try check.invariants(&s.r, &s.l);
    }
}

test "bbr: a larger datagram raises the least window of the model, and the size it counts in" {
    var s = subject(false);
    defer s.deinit();
    _ = try s.send(.application, .{});
    const m = modelOf(&s);
    m.onPersistentCongestion(0);
    s.r.path().congestion.bbr.window = m.window;
    try testing.expectEqual(@as(u64, 4800), s.r.path().congestion.window());
    s.r.setMaxDatagram(s.now, 1452);
    try testing.expectEqual(@as(u64, 4 * 1452), s.r.path().congestion.window());
    try testing.expectEqual(@as(u16, 1452), m.max_datagram);
    try check.invariants(&s.r, &s.l);
}

test "bbr: the first packet after a pause in ProbeRTT gives the window back, to the path as to the model" {
    var s = subject(false);
    defer s.deinit();
    try s.sendMany(.application, 4);
    const m = modelOf(&s);
    s.now += 50 * ms;
    _ = try s.ackOne(.application, 0, 3);
    // As if the ten seconds were over and the low window had been held its 200 ms.
    m.prior_window = 60_000;
    m.state = .probe_rtt;
    m.window = 4800;
    s.r.path().congestion.bbr.window = 4800;
    m.probe_rtt_done = s.now;
    m.sampler.app_limited = 1;
    s.now += 300 * ms;
    _ = try s.send(.application, .{});
    try testing.expect(m.state != .probe_rtt);
    try testing.expectEqual(@as(u64, 60_000), m.window);
    try testing.expectEqual(@as(u64, 60_000), s.r.path().congestion.window());
}
