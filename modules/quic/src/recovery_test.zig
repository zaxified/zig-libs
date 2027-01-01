// SPDX-License-Identifier: MIT

//! The rules of `recovery` one by one. Whole traces against the text of the RFC are in
//! `recovery_oracle_test.zig`, behaviour on a network in `recovery_net_test.zig`.

const std = @import("std");
const testing = std.testing;
const recovery = @import("recovery.zig");
const check = @import("recovery_check.zig");
const congestion = @import("congestion.zig");
const recovery_path = @import("recovery_path.zig");
const frame = @import("frame.zig");
const Subject = check.Subject;
const ms = check.ms;
const Range = frame.Range;

fn expectProbes(due: check.Recovery.Due, space: ?recovery.Space, count: u8) !void {
    var want: [3]u8 = @splat(0);
    if (space) |s| want[@backingInt(s)] = count;
    try testing.expectEqual(want, due.probes);
}

test "an acknowledged packet leaves once, a second ACK changes nothing" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    try s.sendMany(.application, 5);
    try testing.expectEqual(@as(u64, 6000), s.r.path().in_flight);
    s.now += 40 * ms;
    const first = try s.ackOne(.application, 1, 2);
    try testing.expectEqual(@as(usize, 2), first.acked);
    try testing.expectEqual(@as(usize, 0), first.lost);
    try testing.expectEqual(@as(u64, 3600), s.r.path().in_flight);
    const before = s.r;
    const again = try s.ackOne(.application, 1, 2);
    try testing.expectEqual(@as(usize, 0), again.acked);
    // An older ACK that arrives late.
    const old = try s.ackOne(.application, 1, 1);
    try testing.expectEqual(@as(usize, 0), old.acked);
    try testing.expectEqualDeep(before.current, s.r.current);
    try testing.expectEqual(before.timer, s.r.timer);
    try testing.expectEqual(@as(?u62, 2), s.r.largestAcked(.application));
}

test "RTT: first sample, smoothing, the peer's delay before and after confirmation" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    s.r.confirmed = false;
    s.r.setPeerParameters(25 * ms, 3);
    try testing.expectEqual(@as(u64, 333 * ms), s.r.path().rtt.smoothed);
    _ = try s.send(.application, .{});
    s.now += 100 * ms;
    _ = try s.ackOne(.application, 0, 0);
    try testing.expectEqual(@as(u64, 100 * ms), s.r.path().rtt.smoothed);
    try testing.expectEqual(@as(u64, 50 * ms), s.r.path().rtt.variance);
    try testing.expectEqual(@as(u64, 100 * ms), s.r.path().rtt.min);

    // 200 ms with 80 ms of delay (10000 units of 8 us): taken off in full before confirmation.
    _ = try s.send(.application, .{});
    s.now += 200 * ms;
    _ = try s.ack(.application, &.{.{ .smallest = 1, .largest = 1 }}, .{ .delay = 10_000 });
    try testing.expectEqual(@as(u64, (100 * 7 + 120) * ms / 8), s.r.path().rtt.smoothed);
    try testing.expectEqual(@as(u64, (50 * 3 + 20) * ms / 4), s.r.path().rtt.variance);
    try testing.expectEqual(@as(u64, 100 * ms), s.r.path().rtt.min);
    try testing.expectEqual(@as(u64, 200 * ms), s.r.path().rtt.latest);

    // Afterwards no more than the 25 ms the peer announced.
    s.r.handshakeConfirmed(s.now);
    s.r.path().rtt = .init(100 * ms);
    s.r.path().rtt.update(s.now, 100 * ms, 0);
    _ = try s.send(.application, .{});
    s.now += 200 * ms;
    _ = try s.ack(.application, &.{.{ .smallest = 2, .largest = 2 }}, .{ .delay = 10_000 });
    try testing.expectEqual(@as(u64, (100 * 7 + 175) * ms / 8), s.r.path().rtt.smoothed);

    // A delay that would push the sample under the minimum is not believed.
    s.r.path().rtt = .init(100 * ms);
    s.r.path().rtt.update(s.now, 100 * ms, 0);
    _ = try s.send(.application, .{});
    s.now += 110 * ms;
    _ = try s.ack(.application, &.{.{ .smallest = 3, .largest = 3 }}, .{ .delay = 10_000 });
    try testing.expectEqual(@as(u64, (100 * 7 + 110) * ms / 8), s.r.path().rtt.smoothed);
}

test "RTT: a delay in an Initial or Handshake ACK is not used" {
    for ([_]recovery.Space{ .initial, .handshake }) |space| {
        var s: Subject = .plain(testing.allocator);
        defer s.deinit();
        s.r.path().rtt.update(s.now, 10 * ms, 0);
        _ = try s.send(space, .{});
        s.now += 90 * ms;
        _ = try s.ack(space, &.{.{ .smallest = 0, .largest = 0 }}, .{ .delay = 1000 });
        try testing.expectEqual(@as(u64, (10 * 7 + 90) * ms / 8), s.r.path().rtt.smoothed);
    }
}

test "RTT: only from the largest number, and only with something ack-eliciting" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    _ = try s.send(.application, .{});
    _ = try s.send(.application, .{});
    s.now += 10 * ms;
    _ = try s.ackOne(.application, 1, 1);
    try testing.expectEqual(@as(u64, 10 * ms), s.r.path().rtt.latest);
    s.now += 1 * ms;
    // The largest is known already; packet 0 is new but old.
    _ = try s.ackOne(.application, 0, 1);
    try testing.expectEqual(@as(u64, 10 * ms), s.r.path().rtt.latest);
    // PADDING only: in flight, not ack-eliciting.
    _ = try s.send(.application, .{ .eliciting = false });
    s.now += 50 * ms;
    const out = try s.ackOne(.application, 0, 2);
    try testing.expectEqual(@as(usize, 1), out.acked);
    try testing.expectEqual(@as(u64, 10 * ms), s.r.path().rtt.latest);
}

test "loss: the packet threshold is 3, and a skipped number does not count into it" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    try s.sendMany(.application, 5);
    s.now += 1 * ms;
    const two = try s.ackOne(.application, 2, 2);
    try testing.expectEqual(@as(usize, 0), two.lost);
    const three = try s.ackOne(.application, 2, 3);
    try testing.expectEqual(@as(usize, 1), three.lost);
    try testing.expectEqual(check.Fate.lost, s.l.fates.items[0]);
    try testing.expectEqual(check.Fate.flying, s.l.fates.items[1]);

    var k: Subject = .plain(testing.allocator);
    defer k.deinit();
    k.r.spaces[2].skips = .{ .key = @splat(9), .next = 2 };
    try k.sendMany(.application, 4);
    try testing.expectEqual(@as(u62, 5), try k.r.nextPacketNumber(.application));
    k.now += 1 * ms;
    // 0 1 _ 3 4: packet 3 overtook two packets, not three.
    const near = try k.ackOne(.application, 3, 3);
    try testing.expectEqual(@as(usize, 0), near.lost);
    const far = try k.ackOne(.application, 3, 4);
    try testing.expectEqual(@as(usize, 1), far.lost);
}

test "loss: the time threshold is 9/8 of the RTT, at least 1 ms, and has its timer" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    const start = s.now;
    try s.sendMany(.application, 2);
    s.now += 80 * ms;
    _ = try s.ackOne(.application, 1, 1);
    try testing.expectEqual(@as(?u64, start + 90 * ms), s.r.nextTimeout());
    s.now = start + 90 * ms - 1;
    const early = try s.r.handleTimeout(s.now, &s.l);
    try testing.expectEqual(@as(usize, 0), early.lost);
    const due = try s.fire();
    try testing.expectEqual(@as(usize, 1), due.lost);
    try expectProbes(due, null, 0);
    try testing.expectEqual(@as(?u64, null), s.r.nextTimeout());

    var f: Subject = .plain(testing.allocator);
    defer f.deinit();
    try f.sendMany(.application, 2);
    const sent = f.now;
    f.now += 1000;
    _ = try f.ackOne(.application, 1, 1);
    try testing.expectEqual(@as(?u64, sent + ms), f.r.nextTimeout());
}

test "an ACK of a packet never sent, or of the number left out, is a violation" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    try testing.expectError(error.ProtocolViolation, s.ackOne(.application, 0, 0));
    try s.sendMany(.application, 3);
    try testing.expectError(error.ProtocolViolation, s.ackOne(.application, 0, 3));
    try testing.expectEqual(@as(usize, 0), s.l.count(.acked));
    // The numbers of one space are not those of another.
    try testing.expectError(error.ProtocolViolation, s.ackOne(.initial, 0, 0));

    s.r.spaces[2].skips = .{ .key = @splat(9), .next = 3 };
    try testing.expectEqual(@as(u62, 4), try s.r.nextPacketNumber(.application));
    try testing.expectError(error.ProtocolViolation, s.ackOne(.application, 3, 3));
    try testing.expectEqual(@as(u62, 4), try s.send(.application, .{}));
    _ = try s.ack(.application, &.{ .{ .smallest = 4, .largest = 4 }, .{ .smallest = 0, .largest = 2 } }, .{});
    // Everything has left the table; the number is remembered all the same.
    try testing.expectEqual(@as(usize, 0), s.r.spaces[2].sent.len);
    try testing.expectError(error.ProtocolViolation, s.ackOne(.application, 3, 3));
    try testing.expectError(error.ProtocolViolation, s.ackOne(.application, 0, 4));
}

test "skipped numbers: the first within 512, the distance growing to 256K, by the seed alone" {
    const T = check.Recovery;
    var distances: [14]u64 = undefined;
    for ([_]u8{ 1, 2, 3 }) |seed| {
        var r: T = .init(.{ .side = .server, .seed = @splat(seed) });
        defer r.deinit(testing.allocator);
        const s = &r.spaces[2];
        var at: u64 = 0;
        for (&distances, 0..) |*d, i| {
            const next = s.skips.?.next;
            try testing.expect(next > at);
            d.* = next - at;
            try testing.expect(d.* <= @min(@as(u64, 512) << @intCast(i), 256 * 1024) + 1);
            s.next = next;
            const pn = try r.nextPacketNumber(.application);
            try testing.expectEqual(next + 1, pn);
            // ACK-only: takes no place.
            try r.packetSent(testing.failing_allocator, 0, .application, .{ .number = try r.nextPacketNumber(.application), .size = 40, .ack_eliciting = false, .record = .{ .id = 0 } });
            try testing.expectEqual(@as(usize, 0), s.sent.len);
            at = pn;
        }
        try testing.expect(std.mem.max(u64, &distances) > 32 * 1024);
        var twin: T = .init(.{ .side = .client, .seed = @splat(seed) });
        defer twin.deinit(testing.allocator);
        try testing.expectEqual(distances[0], twin.spaces[2].skips.?.next);
    }
    // Initial and Handshake numbers are not skipped.
    var r: T = .init(.{ .side = .server, .seed = @splat(1) });
    defer r.deinit(testing.allocator);
    try testing.expect(r.spaces[0].skips == null and r.spaces[1].skips == null);
}

test "packet numbers end at 2^62 - 1" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    s.r.spaces[2].next = std.math.maxInt(u62);
    try testing.expectEqual(@as(u62, std.math.maxInt(u62)), try s.send(.application, .{}));
    try testing.expectError(error.PacketNumbersExhausted, s.r.nextPacketNumber(.application));
    try testing.expectError(error.PacketNumbersExhausted, s.r.packetSent(s.gpa, s.now, .application, .{ .number = 0, .size = 1, .ack_eliciting = true, .record = .{ .id = 0 } }));
    _ = try s.ackOne(.application, std.math.maxInt(u62), std.math.maxInt(u62));
    try testing.expectEqual(@as(usize, 1), s.l.count(.acked));
}

test "probe timeout: smoothed + 4 variances + the peer's delay, doubling, two probes" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    s.r.path().rtt.update(s.now, 100 * ms, 0);
    const start = s.now;
    _ = try s.send(.application, .{});
    var wait: u64 = (100 + 4 * 50 + 25) * ms;
    try testing.expectEqual(@as(?u64, start + wait), s.r.nextTimeout());
    for (0..5) |_| {
        const before = s.now;
        const due = try s.fire();
        try testing.expectEqual(before + wait, s.now);
        try expectProbes(due, .application, 2);
        try testing.expectEqual(@as(usize, 0), due.lost);
        wait *= 2;
        try testing.expectEqual(@as(?u64, s.now + wait), s.r.nextTimeout());
    }
    var it = s.r.outstanding(.application);
    try testing.expectEqual(@as(u62, 0), it.next().?.packet.pn);
    try testing.expectEqual(null, it.next());
    // An acknowledgment ends the back-off.
    _ = try s.send(.application, .{});
    _ = try s.ackOne(.application, 1, 1);
    try testing.expectEqual(@as(u6, 0), s.r.probe_count);
}

test "probe timeout: the back-off ends at 30 doublings, the end of time is never" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    s.r.path().rtt.update(s.now, 1, 0);
    _ = try s.send(.application, .{});
    for (0..40) |_| _ = try s.fire();
    try testing.expectEqual(@as(u6, 30), s.r.probe_count);
    s.now = std.math.maxInt(u64) - 1;
    _ = try s.r.handleTimeout(s.now, &s.l);
    try testing.expectEqual(null, s.r.nextTimeout());
}

test "application data waits for the handshake to be confirmed" {
    var s: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1) });
    defer s.deinit();
    _ = try s.send(.application, .{});
    try testing.expectEqual(null, s.r.nextTimeout());
    _ = try s.send(.handshake, .{});
    try testing.expectEqual(@as(?u64, s.now + 999 * ms), s.r.nextTimeout());
    try testing.expectEqual(recovery.Space.handshake, s.r.timer.?.space);
    s.r.handshakeConfirmed(s.now);
    try s.r.discardSpace(s.gpa, s.now, .handshake, &s.l);
    try testing.expectEqual(@as(usize, 1), s.l.count(.dropped));
    try testing.expectEqual(@as(?u64, s.now + 1024 * ms), s.r.nextTimeout());
    try check.invariants(&s.r, &s.l);
}

test "a client keeps a timer while the server may be short of octets" {
    var s: Subject = .init(testing.allocator, .{ .side = .client, .seed = @splat(1) });
    defer s.deinit();
    _ = try s.send(.initial, .{});
    s.now += 100 * ms;
    _ = try s.ackOne(.initial, 0, 0);
    // Nothing is in flight, yet the server has not seen a Handshake packet.
    try testing.expectEqual(@as(?u64, s.now + 300 * ms), s.r.nextTimeout());
    var due = try s.fire();
    try expectProbes(due, .initial, 1);
    s.r.handshakeKeysInstalled(s.now);
    due = try s.fire();
    try expectProbes(due, .handshake, 1);
    // An ACK in the Initial space does not end the back-off, the first one in Handshake does.
    _ = try s.send(.initial, .{});
    _ = try s.send(.handshake, .{});
    _ = try s.ackOne(.initial, 1, 1);
    try testing.expectEqual(@as(u6, 2), s.r.probe_count);
    _ = try s.ackOne(.handshake, 0, 0);
    try testing.expectEqual(@as(u6, 0), s.r.probe_count);
    try testing.expectEqual(null, s.r.nextTimeout());

    // Also with nothing but 0-RTT under way, where the pseudo-code of the RFC sets no timer.
    var z: Subject = .init(testing.allocator, .{ .side = .client, .seed = @splat(1) });
    defer z.deinit();
    _ = try z.send(.initial, .{});
    _ = try z.send(.application, .{ .zero_rtt = true });
    z.now += 100 * ms;
    _ = try z.ackOne(.initial, 0, 0);
    try testing.expectEqual(@as(?u64, z.now + 300 * ms), z.r.nextTimeout());
}

test "a patient client keeps it until the handshake is confirmed, a server has none" {
    for ([_]@FieldType(recovery.Options, "side"){ .client, .server }) |side| {
        var s: Subject = .init(testing.allocator, .{ .side = side, .seed = @splat(1), .patient = true });
        defer s.deinit();
        s.r.handshakeKeysInstalled(s.now);
        _ = try s.send(.handshake, .{});
        s.now += 100 * ms;
        _ = try s.ackOne(.handshake, 0, 0);
        if (side == .server) {
            try testing.expectEqual(null, s.r.nextTimeout());
            continue;
        }
        try testing.expectEqual(@as(?u64, s.now + 300 * ms), s.r.nextTimeout());
        const due = try s.fire();
        try expectProbes(due, .handshake, 1);
        try testing.expectEqual(@as(?u64, s.now + 600 * ms), s.r.nextTimeout());
        try check.invariants(&s.r, &s.l);
        s.r.handshakeConfirmed(s.now);
        try testing.expectEqual(null, s.r.nextTimeout());
    }
}

test "a server at the amplification limit has no probe timer" {
    var s: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1) });
    defer s.deinit();
    const start = s.now;
    _ = try s.send(.initial, .{});
    s.r.setAmplificationBlocked(s.now, true);
    try testing.expectEqual(null, s.r.nextTimeout());
    s.now += 5000 * ms;
    s.r.setAmplificationBlocked(s.now, false);
    // It would have fired long ago: due at once.
    try testing.expectEqual(@as(?u64, start + 999 * ms), s.r.nextTimeout());
    const due = try s.fire();
    try expectProbes(due, .initial, 2);
}

test "handshake data that waits for the window has a probe timer without anything in flight" {
    var s: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1) });
    defer s.deinit();
    _ = try s.send(.application, .{});
    try testing.expectEqual(null, s.r.nextTimeout());
    const start = s.now;
    s.r.heldBack(s.now, .initial);
    try testing.expectEqual(@as(?u64, start + 999 * ms), s.r.nextTimeout());
    // Asked again and again it counts from the first time.
    s.now += 100 * ms;
    s.r.heldBack(s.now, .initial);
    try testing.expectEqual(@as(?u64, start + 999 * ms), s.r.nextTimeout());
    const due = try s.fire();
    try expectProbes(due, .initial, 2);
    // Not sent: again, twice as far.
    try testing.expectEqual(@as(?u64, s.now + 2 * 999 * ms), s.r.nextTimeout());
    // Sent: from then on that packet counts, and once it is acknowledged nothing.
    s.now += 1 * ms;
    const n = try s.send(.initial, .{});
    try testing.expectEqual(@as(?u64, s.now + 2 * 999 * ms), s.r.nextTimeout());
    // What is in flight has its timer already.
    s.now += 50 * ms;
    s.r.heldBack(s.now, .initial);
    try testing.expectEqual(@as(?u64, s.now + (2 * 999 - 50) * ms), s.r.nextTimeout());
    _ = try s.ackOne(.initial, n, n);
    try testing.expectEqual(null, s.r.nextTimeout());

    // A space that is gone waits for nothing, whether it did before or not.
    s.r.heldBack(s.now, .initial);
    try testing.expect(s.r.nextTimeout() != null);
    try s.r.discardSpace(s.gpa, s.now, .initial, &s.l);
    try testing.expectEqual(null, s.r.nextTimeout());
    s.r.heldBack(s.now, .initial);
    try testing.expectEqual(null, s.r.nextTimeout());
    try check.invariants(&s.r, &s.l);
}

test "persistent congestion: two losses further apart than three timeouts, nothing between" {
    // The period is 3 * (smoothed + 4 variances + 25 ms) at the time of the verdict.
    const Case = struct { gap_ms: u64, ack_between: bool = false, eliciting: bool = true, want: bool };
    for ([_]Case{
        .{ .gap_ms = 1600, .want = true },
        .{ .gap_ms = 700, .want = false },
        .{ .gap_ms = 1600, .ack_between = true, .want = false },
        .{ .gap_ms = 1600, .eliciting = false, .want = false },
    }) |c| {
        var s: Subject = .plain(testing.allocator);
        defer s.deinit();
        _ = try s.send(.application, .{});
        s.now += 100 * ms;
        _ = try s.ackOne(.application, 0, 0);
        s.now += 1 * ms;
        _ = try s.send(.application, .{ .eliciting = c.eliciting });
        s.now += c.gap_ms / 2 * ms;
        _ = try s.send(.application, .{});
        s.now += c.gap_ms / 2 * ms;
        _ = try s.send(.application, .{});
        s.now += 200 * ms;
        _ = try s.send(.application, .{});
        s.now += 100 * ms;
        const window = s.r.path().congestion.window();
        const last: Range = .{ .smallest = 4, .largest = 4 };
        _ = try s.ack(.application, if (c.ack_between) &.{ last, .{ .smallest = 2, .largest = 2 } } else &.{last}, .{});
        if (c.want) {
            try testing.expectEqual(@as(u64, 2400), s.r.path().congestion.window());
            try testing.expectEqual(null, s.r.path().recovery_start);
        } else {
            try testing.expectEqual(window / 2, s.r.path().congestion.window());
            try testing.expectEqual(@as(?u64, s.now), s.r.path().recovery_start);
        }
    }
}

test "persistent congestion: not from packets sent before the first RTT sample, and the minimum RTT is new" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    _ = try s.send(.application, .{});
    s.now += 5000 * ms;
    _ = try s.send(.application, .{});
    s.now += 100 * ms;
    _ = try s.send(.application, .{});
    s.now += 10 * ms;
    _ = try s.ackOne(.application, 2, 2);
    try testing.expectEqual(@as(usize, 2), s.l.count(.lost));
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.window());

    s.now += 1 * ms;
    try s.sendMany(.application, 1);
    s.now += 2000 * ms;
    try s.sendMany(.application, 1);
    s.now += 100 * ms;
    try s.sendMany(.application, 1);
    s.now += 60 * ms;
    _ = try s.ackOne(.application, 5, 5);
    try testing.expectEqual(@as(u64, 2400), s.r.path().congestion.window());
    try testing.expectEqual(@as(u64, 60 * ms), s.r.path().rtt.min);
}

test "one reduction per round trip" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    s.r.path().rtt.update(s.now, 100 * ms, 0);
    try s.sendMany(.application, 9);
    s.now += 50 * ms;
    _ = try s.ackOne(.application, 3, 3);
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.window());
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.threshold());
    // More of the same flight is lost: still the same event.
    _ = try s.ackOne(.application, 7, 7);
    try testing.expectEqual(@as(usize, 4), s.l.count(.lost));
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.window());
    // Sent after the reduction: another one.
    s.now += 1 * ms;
    try s.sendMany(.application, 5);
    s.now += 50 * ms;
    _ = try s.ackOne(.application, 13, 13);
    try testing.expectEqual(@as(u64, 3000), s.r.path().congestion.window());
}

test "the window grows only when it was in full use" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    // Half a window, again and again.
    for (0..20) |_| {
        const first = s.r.spaces[2].next;
        try s.sendMany(.application, 5);
        s.now += 50 * ms;
        _ = try s.ackOne(.application, @intCast(first), @intCast(first + 4));
    }
    try testing.expectEqual(@as(u64, 12000), s.r.path().congestion.window());
    // A full one: every octet of it counts, also in the ACK that comes when nothing is left to send.
    const first = s.r.spaces[2].next;
    try s.sendMany(.application, 10);
    try testing.expectEqual(check.Recovery.Permit.congested, s.r.mayTransmit(s.now));
    s.now += 50 * ms;
    _ = try s.ackOne(.application, @intCast(first), @intCast(first + 4));
    _ = try s.ackOne(.application, @intCast(first), @intCast(first + 9));
    try testing.expectEqual(@as(u64, 24000), s.r.path().congestion.window());
    // Held back by the pacer is held back: the packet that waited counts.
    try s.sendMany(.application, 11);
    const held = s.r.mayTransmit(s.now);
    try testing.expect(held == .paced);
    try testing.expectEqual(@as(?u64, held.paced), s.r.nextTimeout());
    const due = try s.fire();
    try testing.expect(due.send);
    try testing.expect(s.r.mayTransmit(s.now) == .octets);
}

test "0-RTT rejected: out of flight, not lost, the numbers go on" {
    var s: Subject = .init(testing.allocator, .{ .side = .client, .seed = @splat(1) });
    defer s.deinit();
    for (0..4) |_| _ = try s.send(.application, .{ .zero_rtt = true });
    _ = try s.send(.application, .{});
    const window = s.r.path().congestion.window();
    try s.r.rejectEarlyData(s.now, &s.l);
    try check.invariants(&s.r, &s.l);
    try testing.expectEqual(@as(usize, 4), s.l.count(.dropped));
    try testing.expectEqual(@as(usize, 0), s.l.count(.lost));
    try testing.expectEqual(@as(u64, 1200), s.r.path().in_flight);
    try testing.expectEqual(window, s.r.path().congestion.window());
    try testing.expectEqual(@as(u62, 5), try s.r.nextPacketNumber(.application));
    s.r.handshakeConfirmed(s.now);
    s.now += 10 * ms;
    const out = try s.ackOne(.application, 4, 4);
    try testing.expectEqual(@as(usize, 1), out.acked);
    try testing.expectEqual(@as(usize, 0), out.lost);

    // Accepted: 0-RTT and 1-RTT are acknowledged alike.
    var a: Subject = .init(testing.allocator, .{ .side = .client, .seed = @splat(1) });
    defer a.deinit();
    for (0..4) |i| _ = try a.send(.application, .{ .zero_rtt = i < 2 });
    a.now += 10 * ms;
    try testing.expectEqual(@as(usize, 4), (try a.ackOne(.application, 0, 3)).acked);
}

test "a Retry voids what was sent and starts window and round trip afresh" {
    var s: Subject = .init(testing.allocator, .{ .side = .client, .seed = @splat(1) });
    defer s.deinit();
    _ = try s.send(.initial, .{});
    _ = try s.send(.application, .{ .zero_rtt = true });
    _ = try s.fire();
    s.r.path().congestion.onCongestion(0, 1200);
    try s.r.retryReceived(s.now, &s.l);
    try check.invariants(&s.r, &s.l);
    try testing.expectEqual(@as(usize, 2), s.l.count(.dropped));
    try testing.expectEqual(@as(u64, 12000), s.r.path().congestion.window());
    try testing.expectEqual(@as(u6, 0), s.r.probe_count);
    try testing.expectEqual(@as(u62, 1), try s.r.nextPacketNumber(.initial));
}

test "a handler that runs out of memory leaves the sums right" {
    inline for (.{ "ack", "lose", "discard", "retry" }) |what| {
        for (0..3) |n| {
            var s: Subject = .plain(testing.allocator);
            defer s.deinit();
            try s.sendMany(.application, 6);
            _ = try s.send(.initial, .{});
            s.l.fail_in = n;
            const got = if (comptime std.mem.eql(u8, what, "ack"))
                s.ackOne(.application, 0, 5)
            else if (comptime std.mem.eql(u8, what, "lose"))
                s.ackOne(.application, 5, 5)
            else if (comptime std.mem.eql(u8, what, "discard"))
                s.r.discardSpace(s.gpa, s.now, .application, &s.l)
            else
                s.r.retryReceived(s.now, &s.l);
            try testing.expectError(error.OutOfMemory, got);
            // Everything was done and told all the same.
            try check.invariants(&s.r, &s.l);
            const told = [_]usize{ s.l.count(.acked), s.l.count(.lost), s.l.count(.dropped) };
            try testing.expectEqual(if (comptime std.mem.eql(u8, what, "ack"))
                [_]usize{ 6, 0, 0 }
            else if (comptime std.mem.eql(u8, what, "lose"))
                [_]usize{ 1, 3, 0 }
            else if (comptime std.mem.eql(u8, what, "discard"))
                [_]usize{ 0, 0, 6 }
            else
                [_]usize{ 0, 0, 7 }, told);
        }
    }
}

fn marked(ect0: u62, ect1: u62, ce: u62) Subject.AckOptions {
    return .{ .ecn = .{ .ect0 = ect0, .ect1 = ect1, .ce = ce } };
}

fn ecnSubject() Subject {
    var s: Subject = .plain(testing.allocator);
    s.r.current.ecn = .{};
    return s;
}

test "ECN: ten packets marked, then none until one is acknowledged with its count" {
    var s = ecnSubject();
    defer s.deinit();
    for (0..10) |_| {
        try testing.expectEqual(.ect0, s.r.ecnToSend());
        _ = try s.send(.application, .{ .size = 100 });
    }
    try testing.expectEqual(.not_ect, s.r.ecnToSend());
    _ = try s.send(.application, .{ .size = 100 });
    s.now += 10 * ms;
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 3 }}, marked(4, 0, 0));
    try testing.expectEqual(.capable, s.r.path().ecn.state);
    try testing.expectEqual(.ect0, s.r.ecnToSend());

    // Three probe timeouts end the test too.
    var t = ecnSubject();
    defer t.deinit();
    t.r.path().rtt.update(t.now, 100 * ms, 0);
    _ = try t.send(.application, .{});
    t.now += 900 * ms;
    _ = try t.send(.application, .{});
    try testing.expectEqual(.ect0, t.r.ecnToSend());
    t.now += 1;
    _ = try t.send(.application, .{});
    try testing.expectEqual(.not_ect, t.r.ecnToSend());
}

test "ECN: what fails the validation" {
    const Case = struct { ranges: []const Range = &.{.{ .smallest = 0, .largest = 3 }}, o: Subject.AckOptions, then: ?Subject.AckOptions = null, want: @import("recovery_path.zig").EcnState.State };
    for ([_]Case{
        .{ .o = .{}, .want = .failed },
        .{ .o = marked(4, 0, 0), .want = .capable },
        .{ .o = marked(1, 0, 3), .want = .capable },
        .{ .o = marked(3, 0, 0), .want = .failed },
        .{ .o = marked(4, 1, 0), .want = .failed },
        // More than were sent with the mark.
        .{ .o = marked(6, 0, 0), .want = .capable },
        .{ .o = marked(7, 0, 0), .want = .failed },
        .{ .o = marked(4, 0, 3), .want = .failed },
        .{ .o = marked(std.math.maxInt(u62), 0, std.math.maxInt(u62)), .want = .failed },
        // Counts that go back.
        .{ .o = marked(3, 0, 1), .then = marked(6, 0, 0), .want = .failed },
        .{ .o = marked(4, 0, 0), .then = marked(3, 0, 3), .want = .failed },
        .{ .o = marked(4, 0, 0), .then = marked(5, 0, 0), .want = .failed },
        .{ .o = marked(4, 0, 0), .then = .{}, .want = .failed },
        .{ .o = marked(4, 0, 0), .then = marked(5, 0, 1), .want = .capable },
    }) |c| {
        var s = ecnSubject();
        defer s.deinit();
        try s.sendMany(.application, 6);
        s.now += 10 * ms;
        _ = try s.ack(.application, c.ranges, c.o);
        if (c.then) |o| _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 5 }}, o);
        try testing.expectEqual(c.want, s.r.path().ecn.state);
    }
}

test "ECN: an ACK that does not raise the largest number fails nothing" {
    var s = ecnSubject();
    defer s.deinit();
    try s.sendMany(.application, 6);
    s.now += 1 * ms;
    _ = try s.ack(.application, &.{.{ .smallest = 4, .largest = 4 }}, marked(2, 0, 0));
    _ = try s.ack(.application, &.{.{ .smallest = 2, .largest = 3 }}, marked(1, 0, 0));
    try testing.expectEqual(.capable, s.r.path().ecn.state);
}

test "ECN: nothing arrives while marked, so the marks are given up" {
    var s = ecnSubject();
    defer s.deinit();
    try s.sendMany(.application, 11);
    s.now += 10 * ms;
    _ = try s.ackOne(.application, 10, 10);
    s.now += 100 * ms;
    _ = try s.r.handleTimeout(s.now, &s.l);
    try testing.expectEqual(@as(usize, 10), s.l.count(.lost));
    try testing.expectEqual(.failed, s.r.path().ecn.state);
    try testing.expectEqual(.not_ect, s.r.ecnToSend());
}

test "ECN: a CE mark is a congestion event, once per round trip" {
    var s = ecnSubject();
    defer s.deinit();
    try s.sendMany(.application, 8);
    s.now += 10 * ms;
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 1 }}, marked(1, 0, 1));
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.window());
    try testing.expectEqual(@as(usize, 0), s.l.count(.lost));
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 3 }}, marked(1, 0, 3));
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.window());
    s.now += 1 * ms;
    _ = try s.send(.application, .{});
    s.now += 10 * ms;
    // The same count again is no news.
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 7 }}, marked(5, 0, 3));
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.window());
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 8 }}, marked(5, 0, 4));
    try testing.expectEqual(@as(u64, 3000), s.r.path().congestion.window());
}

test "ECN: packets with nothing but an ACK are counted, and a peer that acknowledges only those" {
    var s = ecnSubject();
    defer s.deinit();
    const ack_only: Subject.Kind = .{ .eliciting = false, .in_flight = false, .size = 40, .ecn = .ect0 };
    _ = try s.send(.application, .{});
    for (0..5) |_| _ = try s.send(.application, ack_only);
    try testing.expectEqual(@as(u64, 6), s.r.spaces[2].ect_sent);
    try testing.expectEqual(@as(usize, 1), s.r.spaces[2].sent.len);
    // The honest count of what arrived. Packet 0 stays open, so nothing is proven yet.
    s.now += 1 * ms;
    _ = try s.ack(.application, &.{.{ .smallest = 1, .largest = 2 }}, marked(2, 0, 0));
    try testing.expectEqual(.testing, s.r.path().ecn.state);
    // A CE mark on one of them waits for a packet with a send time.
    _ = try s.ack(.application, &.{.{ .smallest = 1, .largest = 5 }}, marked(4, 0, 1));
    try testing.expectEqual(.testing, s.r.path().ecn.state);
    try testing.expectEqual(@as(usize, 1), s.l.count(.lost));
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.window());
    s.now += 1 * ms;
    _ = try s.send(.application, .{});
    s.now += 1 * ms;
    _ = try s.ack(.application, &.{.{ .smallest = 1, .largest = 6 }}, marked(5, 0, 1));
    try testing.expectEqual(.capable, s.r.path().ecn.state);
    try testing.expectEqual(@as(u64, 3000), s.r.path().congestion.window());
    // More than all of them together is a lie.
    _ = try s.send(.application, ack_only);
    _ = try s.ack(.application, &.{.{ .smallest = 1, .largest = 7 }}, marked(8, 0, 1));
    try testing.expectEqual(.failed, s.r.path().ecn.state);
}

test "a path left keeps its round trip, window and packets; the new one has its own" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    var kept: recovery_path.Path = undefined;
    s.r.path().rtt.update(s.now, 100 * ms, 0);
    s.r.path().congestion.onCongestion(0, 1200);
    s.r.setMaxDatagram(s.now, 1400);
    try s.sendMany(.application, 3);
    s.r.leavePath(s.now, &kept);
    try testing.expect(s.r.path().max_datagram == 1200 and kept.max_datagram == 1400);
    _ = try s.send(.application, .{});
    try testing.expectEqual(@as(u64, 1200), s.r.path().in_flight);
    try testing.expectEqual(@as(u64, 3600), kept.in_flight);
    try testing.expectEqual(@as(u64, 12000), s.r.path().congestion.window());
    try testing.expectEqual(null, s.r.path().rtt.first_sample);
    s.now += 30 * ms;
    _ = try s.ackOne(.application, 0, 3);
    try testing.expectEqual(@as(u64, 30 * ms), s.r.path().rtt.smoothed);
    try testing.expectEqual(@as(u64, 100 * ms), kept.rtt.smoothed);
    try testing.expect(kept.congestion.window() == 6000 and kept.in_flight == 0);

    // Back: the packets of the path given up are found lost, and neither window nor round trip hears of it.
    try s.sendMany(.application, 4);
    s.r.returnToPath(s.now);
    try testing.expect(s.r.other == null and s.r.path().max_datagram == 1400);
    try testing.expectEqual(@as(u64, 100 * ms), s.r.path().rtt.smoothed);
    try testing.expect(s.r.path().in_flight == 0 and s.r.spaces[2].eliciting == 4);
    try s.sendMany(.application, 1);
    s.now += 500 * ms;
    const out = try s.ackOne(.application, 7, 7);
    try testing.expect(out.acked == 1 and out.lost == 3);
    try testing.expectEqual(@as(u64, 100 * ms), s.r.path().rtt.smoothed);
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.window());
}

test "ECN: marks counted over two paths, or over one that was given up, say nothing about either" {
    // The new path has lied about nothing and is not congested, whatever the old one did.
    for ([_]bool{ false, true }) |given_up| {
        var s = ecnSubject();
        defer s.deinit();
        var kept: recovery_path.Path = undefined;
        for (0..3) |_| _ = try s.send(.application, .{ .ecn = .ect0 });
        s.r.leavePath(s.now, &kept);
        if (given_up) s.r.forgetPath() else _ = try s.send(.application, .{ .ecn = .ect0 });
        s.now += 20 * ms;
        const window = s.r.path().congestion.window();
        const last: u62 = if (given_up) 2 else 3;
        // All of the old path are marked by a full queue, or one is missing in the count.
        _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = last }}, marked(last - 2, 0, 3));
        try testing.expect(s.r.path().ecn.state == .testing and s.r.path().recovery_start == null);
        try testing.expect(s.r.path().congestion.window() >= window);
        if (!given_up) try testing.expect(kept.ecn.state == .testing and kept.recovery_start == null);
        // The counts go on from there: the next ACK is about the new path alone.
        _ = try s.send(.application, .{ .ecn = .ect0 });
        s.now += 20 * ms;
        _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = last + 1 }}, marked(last - 1, 0, 3));
        try testing.expect(s.r.path().ecn.state == .capable and s.r.path().recovery_start == null);
        _ = try s.send(.application, .{ .ecn = .ect0 });
        s.now += 20 * ms;
        _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = last + 2 }}, marked(last - 1, 0, 4));
        try testing.expect(s.r.path().recovery_start != null);
    }
}

test "ECN: a path that spoils the marks does not spoil them for the next one" {
    var s = ecnSubject();
    defer s.deinit();
    var kept: recovery_path.Path = undefined;
    _ = try s.send(.application, .{ .ecn = .ect0 });
    s.now += 20 * ms;
    // Bleached.
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 0 }}, marked(0, 0, 0));
    try testing.expect(s.r.path().ecn.state == .failed and s.r.ecnToSend() == .not_ect);
    s.r.leavePath(s.now, &kept);
    try testing.expectEqual(.ect0, s.r.ecnToSend());
    _ = try s.send(.application, .{ .ecn = .ect0 });
    s.now += 20 * ms;
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 1 }}, marked(1, 0, 0));
    try testing.expect(s.r.path().ecn.state == .capable and kept.ecn.state == .failed);
    s.r.returnToPath(s.now);
    try testing.expectEqual(.not_ect, s.r.ecnToSend());
}

test "a path given up: replaced by the next, or forgotten, its packets count nowhere and none is missing" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    var kept: recovery_path.Path = undefined;
    try s.sendMany(.application, 2);
    s.r.leavePath(s.now, &kept);
    try s.sendMany(.application, 2);
    s.r.replacePath(s.now);
    try check.invariants(&s.r, &s.l);
    try testing.expect(s.r.path().in_flight == 0 and kept.in_flight == 2400 and s.r.spaces[2].eliciting == 4);
    // The one kept is not touched by that.
    try s.sendMany(.application, 1);
    s.r.forgetPath();
    try check.invariants(&s.r, &s.l);
    try testing.expect(s.r.other == null and s.r.path().in_flight == 1200);
    s.r.forgetPath();
    s.now += 50 * ms;
    // All of them are acknowledged, but only the last one tells a round trip.
    const out = try s.ackOne(.application, 0, 3);
    try testing.expect(out.acked == 4 and s.r.path().rtt.first_sample == null and s.r.path().in_flight == 1200);
    _ = try s.ackOne(.application, 0, 4);
    try testing.expectEqual(@as(u64, 50 * ms), s.r.path().rtt.smoothed);
    // The index comes round, and a path can be kept again.
    s.r.leavePath(s.now, &kept);
    s.r.returnToPath(s.now);
    try testing.expectEqual(@as(u64, 50 * ms), s.r.path().rtt.smoothed);
}

test "what was sent from some number on is dropped, in every space, and neither window nor round trip hears of it" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    s.r.handshakeKeysInstalled(s.now);
    _ = try s.send(.initial, .{});
    try s.sendMany(.handshake, 2);
    try s.sendMany(.application, 3);
    const from = s.r.numbers();
    try testing.expectEqualSlices(u62, &.{ 1, 2, 3 }, &from);
    try s.sendMany(.handshake, 1);
    try s.sendMany(.application, 4);
    const window = s.r.path().congestion.window();
    try s.r.dropFrom(s.now, from, &s.l);
    try check.invariants(&s.r, &s.l);
    try testing.expectEqual(@as(usize, 5), s.l.count(.dropped));
    try testing.expectEqual(@as(u64, 6 * 1200), s.r.path().in_flight);
    // They may have arrived all the same.
    s.now += 50 * ms;
    const out = try s.ackOne(.application, 0, 6);
    try testing.expect(out.acked == 3 and out.lost == 0);
    // Slow start, by the three that count.
    try testing.expectEqual(window + 3 * 1200, s.r.path().congestion.window());
    try testing.expectEqual(null, s.r.path().rtt.first_sample);
    try check.invariants(&s.r, &s.l);
}

test "an ACK of ours that arrived shortens the next ones" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    var buf: [600]u8 = undefined;
    for ([_]u62{ 0, 2, 4, 6 }) |pn| try testing.expectEqual(.new, s.r.packetReceived(s.now, .application, pn, true, .not_ect));
    try testing.expect(s.r.ackDue(.application) and s.r.ackPending(.application));
    const w = s.r.writeAck(s.now, .application, &buf).?;
    try testing.expectEqual(@as(u62, 6), w.largest);
    _ = try s.send(.application, .{ .acked = w.largest });
    try testing.expect(!s.r.ackDue(.application) and !s.r.ackPending(.application));
    s.now += 1 * ms;
    _ = try s.ackOne(.application, 0, 0);
    try testing.expectEqual(.new, s.r.packetReceived(s.now, .application, 7, true, .not_ect));
    const next = s.r.writeAck(s.now, .application, &buf).?;
    const parsed = try frame.parse(buf[0..next.len]);
    var it = parsed.frame.ack.ranges();
    try testing.expectEqualDeep(@as(?Range, .{ .smallest = 6, .largest = 7 }), it.next());
    try testing.expectEqual(null, it.next());
}

test "ACK_FREQUENCY: after a silence of ours longer than the round trip and the delay asked, a 1-RTT packet is acknowledged at once" {
    var buf: [64]u8 = undefined;
    const Case = struct { trip: u64, delay: u64, gap: u64, due: bool };
    for ([_]Case{
        // The round trip is the longer one: a silence of exactly that is none yet.
        .{ .trip = 40 * ms, .delay = 25 * ms, .gap = 40 * ms, .due = false },
        .{ .trip = 40 * ms, .delay = 25 * ms, .gap = 40 * ms + 1, .due = true },
        .{ .trip = 40 * ms, .delay = 25 * ms, .gap = 26 * ms, .due = false },
        // The delay the peer asked for is: on a short path its slow flow is not acknowledged packet by packet.
        .{ .trip = 2 * ms, .delay = 25 * ms, .gap = 3 * ms, .due = false },
        .{ .trip = 2 * ms, .delay = 25 * ms, .gap = 25 * ms, .due = false },
        .{ .trip = 2 * ms, .delay = 25 * ms, .gap = 25 * ms + 1, .due = true },
        .{ .trip = 0, .delay = 5 * ms, .gap = 5 * ms + 1, .due = true },
    }, 0..) |c, n| {
        errdefer std.debug.print("case {d}\n", .{n});
        var s: Subject = .plain(testing.allocator);
        defer s.deinit();
        s.r.ackFrequency(s.now, 10, c.delay, 3);
        s.r.current.rtt.smoothed = c.trip;
        // The silence counts from the peer's first frame at the earliest, though no ACK frame was ever written.
        try testing.expectEqual(.new, s.r.packetReceived(s.now, .application, 0, true, .not_ect));
        try testing.expect(!s.r.ackDue(.application));
        const first = s.r.writeAck(s.now, .application, &buf).?;
        _ = try s.send(.application, .{ .acked = first.largest });
        const left = s.now;
        // What asks for no acknowledgement gets none, however long the silence was.
        _ = s.r.packetReceived(left + c.gap + 1, .application, 1, false, .not_ect);
        try testing.expect(!s.r.ackDue(.application));
        s.now = left + c.gap;
        _ = s.r.packetReceived(s.now, .application, 2, true, .not_ect);
        try testing.expectEqual(c.due, s.r.ackDue(.application));
        try testing.expectEqual(@as(?u64, if (c.due) null else s.now + c.delay), s.r.received.timeout());
        // The frame that leaves ends the silence: the next packet waits again.
        const second = s.r.writeAck(s.now, .application, &buf).?;
        _ = try s.send(.application, .{ .acked = second.largest });
        _ = s.r.packetReceived(s.now + 1, .application, 3, true, .not_ect);
        try testing.expect(!s.r.ackDue(.application));
    }

    // A packet that came before and comes again is no packet, after any silence.
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    s.r.ackFrequency(s.now, 10, 25 * ms, 3);
    _ = s.r.packetReceived(s.now, .application, 0, true, .not_ect);
    const w = s.r.writeAck(s.now, .application, &buf).?;
    _ = try s.send(.application, .{ .acked = w.largest });
    s.now += 10_000 * ms;
    try testing.expectEqual(.duplicate, s.r.packetReceived(s.now, .application, 0, true, .not_ect));
    try testing.expect(!s.r.ackDue(.application));
    // An ACK frame of Handshake packets is none of 1-RTT packets: the silence goes on, and ends the wait.
    _ = s.r.packetReceived(s.now, .handshake, 0, true, .not_ect);
    _ = s.r.writeAck(s.now, .handshake, &buf).?;
    s.now += 1;
    _ = s.r.packetReceived(s.now, .application, 1, true, .not_ect);
    try testing.expect(s.r.ackDue(.application));

    // A frame of the peer's that comes later moves nothing: the silence counts from the last ACK frame, which a
    // packet that waits longer than it ends at once, and from the first frame for one that never had an ACK.
    var late: Subject = .plain(testing.allocator);
    defer late.deinit();
    late.r.ackFrequency(late.now, 10, 25 * ms, 3);
    late.r.ackFrequency(late.now + 10_000 * ms, 10, 25 * ms, 3);
    _ = late.r.packetReceived(late.now + 10_000 * ms, .application, 0, true, .not_ect);
    try testing.expect(late.r.ackDue(.application));

    // A clock that begins at 0 changes nothing: a frame that comes then has come.
    var zero: Subject = .plain(testing.allocator);
    defer zero.deinit();
    zero.r.ackFrequency(0, 10, 25 * ms, 3);
    _ = zero.r.packetReceived(10_000 * ms, .application, 0, true, .not_ect);
    try testing.expect(zero.r.ackDue(.application));

    // A peer that asked nothing is acknowledged as RFC 9000 says, after any silence.
    var plain: Subject = .plain(testing.allocator);
    defer plain.deinit();
    _ = plain.r.packetReceived(plain.now, .application, 0, true, .not_ect);
    const only = plain.r.writeAck(plain.now, .application, &buf).?;
    _ = try plain.send(.application, .{ .acked = only.largest });
    plain.now += 10_000 * ms;
    _ = plain.r.packetReceived(plain.now, .application, 1, true, .not_ect);
    try testing.expect(!plain.r.ackDue(.application));
    try testing.expectEqual(@as(?u64, plain.now + 25 * ms), plain.r.received.timeout());
}

test "what was acknowledged is acknowledged again when an ACK went where nobody was" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    var buf: [600]u8 = undefined;
    s.r.acknowledgeAgain();
    for (std.enums.values(recovery.Space)) |space| try testing.expect(!s.r.ackDue(space));
    for (std.enums.values(recovery.Space)) |space| {
        for ([_]u62{ 0, 1, 3 }) |pn| _ = s.r.packetReceived(s.now, space, pn, true, .not_ect);
        _ = try s.send(space, .{ .acked = s.r.writeAck(s.now, space, &buf).?.largest });
        try testing.expect(!s.r.ackDue(space) and !s.r.ackPending(space));
    }
    try s.r.discardSpace(s.gpa, s.now, .initial, &s.l);
    s.r.acknowledgeAgain();
    try testing.expect(!s.r.ackDue(.initial));
    for ([_]recovery.Space{ .handshake, .application }) |space| {
        try testing.expect(s.r.ackDue(space) and s.r.ackPending(space));
        const again = s.r.writeAck(s.now, space, &buf).?;
        const parsed = try frame.parse(buf[0..again.len]);
        var it = parsed.frame.ack.ranges();
        try testing.expectEqualDeep(@as(?Range, .{ .smallest = 3, .largest = 3 }), it.next());
        try testing.expectEqualDeep(@as(?Range, .{ .smallest = 0, .largest = 1 }), it.next());
        _ = try s.send(space, .{ .acked = again.largest });
        try testing.expect(!s.r.ackDue(space) and !s.r.ackPending(space));
    }
}

test "the low half of an acknowledged number is enough" {
    var t: @import("ack_tracker.zig").AckTrackerOf(256, 32) = .init(0);
    try testing.expectEqual(@as(u62, 0), t.wholeNumber(5));
    _ = t.received(0, 0x1_0000_0005, false, .not_ect);
    try testing.expectEqual(@as(u62, 0x1_0000_0005), t.wholeNumber(5));
    try testing.expectEqual(@as(u62, 0x1_0000_0002), t.wholeNumber(2));
    try testing.expectEqual(@as(u62, 0xffff_fff0), t.wholeNumber(0xffff_fff0));
}

test "a delayed ACK is part of the one timeout" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    _ = s.r.packetReceived(s.now, .application, 0, true, .not_ect);
    try testing.expect(!s.r.ackDue(.application));
    try testing.expectEqual(@as(?u64, s.now + 25 * ms), s.r.nextTimeout());
    const due = try s.fire();
    try testing.expect(due.ack);
    try expectProbes(due, null, 0);
    try testing.expect(s.r.ackDue(.application));
    try testing.expectEqual(null, s.r.nextTimeout());
}

test "memory for a packet comes before the packet" {
    var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    try testing.expectError(error.OutOfMemory, s.r.reserve(failing.allocator(), .application, 1));
    try testing.expectError(error.OutOfMemory, s.r.packetSent(failing.allocator(), s.now, .application, .{ .number = try s.r.nextPacketNumber(.application), .size = 1200, .ack_eliciting = true, .record = .{ .id = 0 } }));
    try testing.expectEqual(@as(u62, 0), try s.r.nextPacketNumber(.application));
    try testing.expectEqual(@as(u64, 0), s.r.path().in_flight);
    try s.r.reserve(s.gpa, .application, 1);
    try s.r.packetSent(testing.failing_allocator, s.now, .application, .{ .number = try s.r.nextPacketNumber(.application), .size = 1200, .ack_eliciting = true, .record = try s.l.add() });
}

test "datagrams under 1200 octets do not exist" {
    var r: check.Recovery = .init(.{ .side = .server, .seed = @splat(0), .max_datagram = 0, .initial_rtt = 0 });
    defer r.deinit(testing.allocator);
    try testing.expectEqual(@as(u16, 1200), r.path().max_datagram);
    r.setMaxDatagram(0, 1452);
    try testing.expectEqual(@as(u16, 1452), r.path().max_datagram);
    r.setMaxDatagram(0, 100);
    try testing.expectEqual(@as(u16, 1200), r.path().max_datagram);
}

test "sizes" {
    try testing.expectEqual(@as(usize, 32), @sizeOf(@import("sent_packets.zig").SentPackets(check.Record).Entry));
    // The state of a connection beside its tables.
    try testing.expect(@sizeOf(check.Recovery) <= 2900);
    if (@import("testkit").getEnv("QUIC_RECOVERY_STATS") != null) std.debug.print("sizes: Recovery {d}, the tracker of 1-RTT packets {d}\n", .{ @sizeOf(check.Recovery), @sizeOf(@TypeOf(@as(check.Recovery, undefined).received)) });
}

test "probe timeouts of two spaces that are both overdue come in one call, each with its own" {
    var s: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1) });
    defer s.deinit();
    _ = try s.send(.initial, .{});
    _ = try s.send(.handshake, .{});
    s.now += 60_000 * ms;
    const due = try s.fire();
    try testing.expectEqual([3]u8{ 2, 2, 0 }, due.probes);
    try testing.expectEqual(@as(u6, 2), s.r.probe_count);
}

// ── Attacks (rows 3 to 5 of the design's table), each with its bound and without ──

/// What a peer gets that acknowledges more than can have arrived: 50 ms and 10 Mbit/s, about 50
/// packets a round trip, against a sender with endless data. Once a round trip it claims all that has
/// left. Returns the window after a second.
fn optimistic(comptime bounds: recovery.Bounds, never_sent: bool, sent: *usize) !u64 {
    const R = recovery.RecoveryWith(check.Record, bounds);
    var r: R = .init(.{ .side = .server, .seed = @splat(5) });
    defer r.deinit(testing.allocator);
    var l: check.Ledger = .{ .gpa = testing.allocator };
    defer l.deinit();
    r.handshakeConfirmed(0);
    // The handshake has measured the path; a lie about numbers far ahead gives no sample.
    r.path().rtt.update(0, 50 * ms, 0);
    var now: u64 = 0;
    while (now < 1000 * ms) : (now += 1 * ms) {
        _ = try r.handleTimeout(now, &l);
        while (sent.* < 200_000 and r.mayTransmit(now) == .octets) : (sent.* += 1) {
            try r.packetSent(testing.allocator, now, .application, .{ .number = try r.nextPacketNumber(.application), .size = 1200, .ack_eliciting = true, .record = try l.add() });
        }
        if (now % (50 * ms) != 49 * ms) continue;
        const next: u62 = @intCast(r.spaces[2].next);
        // Row 4 names numbers far ahead; row 5 guesses what must have left by now.
        const largest = if (never_sent) next + 1_000_000 else next -| 5;
        const lie: frame.Ack = .{ .largest = largest, .delay = 0, .first_range = largest };
        _ = try r.ackReceived(testing.allocator, now + ms / 2, .application, &lie, &l);
    }
    return r.path().congestion.window();
}

test "row 4: an ACK of packets never sent closes; unchecked it opens the window" {
    var sent: usize = 0;
    try testing.expectError(error.ProtocolViolation, optimistic(.{}, true, &sent));
    try testing.expect(sent <= 10);
    sent = 0;
    try testing.expect(try optimistic(.{ .never_sent = false, .skipped = false }, true, &sent) > 1 << 20);
}

test "row 5: an ACK ahead of the packets runs into the number left out; without one it opens the window" {
    var sent: usize = 0;
    try testing.expectError(error.ProtocolViolation, optimistic(.{}, false, &sent));
    // The first number left out is among the first 512.
    try testing.expect(sent <= 700);
    sent = 0;
    // The path carries a window of 60 000 octets.
    try testing.expect(try optimistic(.{ .skipped = false }, false, &sent) > 1 << 20);
}

test "row 3: every other number received does not make the answers grow" {
    const flood = struct {
        fn run(comptime reported: usize) !usize {
            const tracker = @import("ack_tracker.zig");
            var t: tracker.AckTrackerOf(tracker.window, reported) = .init(25 * ms);
            var buf: [4096]u8 = undefined;
            var out: usize = 0;
            for (0..1000) |i| {
                try testing.expectEqual(.new, t.received(i, @intCast(2 * i), true, .not_ect));
                try testing.expect(t.isDue() or i == 0);
                if (t.write(i, 3, &buf)) |w| out += w.len;
            }
            return out / 1000;
        }
    }.run;
    const tracker = @import("ack_tracker.zig");
    // Octets of ACK per packet of 30 octets.
    try testing.expect(try flood(tracker.max_reported) <= 80);
    try testing.expect(try flood(4096) > 500);
}

test "a number far ahead costs nothing, in either direction" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    try s.sendMany(.application, 3);
    const ring = s.r.spaces[2].sent.ring.len;
    try testing.expectEqual(.new, s.r.packetReceived(s.now, .application, 1 << 61, true, .not_ect));
    try testing.expectError(error.ProtocolViolation, s.ackOne(.application, 1 << 60, 1 << 61));
    try testing.expectEqual(ring, s.r.spaces[2].sent.ring.len);
}

test "the most ranges against a full table: each entry is looked at once" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    // 5000 packets in flight, every second one acknowledged: 1200 octets hold about 590 ranges.
    for (0..5000) |_| {
        try s.r.packetSent(s.gpa, s.now, .application, .{ .number = try s.r.nextPacketNumber(.application), .size = 1200, .ack_eliciting = true, .record = try s.l.add() });
    }
    var ranges: [590]Range = undefined;
    for (&ranges, 0..) |*r, i| r.* = .{ .smallest = @intCast(4999 - 2 * i), .largest = @intCast(4999 - 2 * i) };
    s.now += 10 * ms;
    const out = try s.ack(.application, &ranges, .{});
    try testing.expectEqual(@as(usize, 590), out.acked);
    // All the rest is settled with it, except the one that was overtaken by two only.
    try testing.expectEqual(@as(usize, 5000 - 590 - 1), out.lost);
    try testing.expectEqual(@as(usize, 2), s.r.spaces[2].sent.len);
    const again = try s.ack(.application, &ranges, .{});
    try testing.expectEqual(@as(usize, 0), again.acked + again.lost);
}

test "packets with nothing but an ACK take no memory while one old packet stays open" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    _ = try s.send(.application, .{});
    for (0..100_000) |_| {
        try s.r.packetSent(s.gpa, s.now, .application, .{ .number = try s.r.nextPacketNumber(.application), .size = 40, .ack_eliciting = false, .record = .{ .id = 0 } });
    }
    try testing.expectEqual(@as(usize, 1), s.r.spaces[2].sent.len);
    try testing.expectEqual(@as(usize, 8), s.r.spaces[2].sent.ring.len);
}

test "skipped numbers: two never lie side by side, and the row never ends" {
    for (0..600) |seed| {
        var key: [16]u8 = @splat(0);
        std.mem.writeInt(u64, key[0..8], seed, .little);
        var r: check.Recovery = .init(.{ .side = .server, .seed = key });
        defer r.deinit(testing.allocator);
        for (0..1500) |_| {
            try r.packetSent(testing.allocator, 0, .application, .{ .number = try r.nextPacketNumber(.application), .size = 40, .ack_eliciting = false, .record = .{ .id = 0 } });
            try testing.expect(r.spaces[2].skips.?.next >= r.spaces[2].next);
        }
    }
}

test "a permit: the last datagram that fits, and no more than fits" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    try s.sendMany(.application, 5);
    s.now += 1000 * ms;
    // The bucket is full again, the window half.
    try testing.expectEqual(@as(u64, 6000), s.r.mayTransmit(s.now).octets);
    try s.sendMany(.application, 4);
    s.now += 1000 * ms;
    try testing.expectEqual(@as(u64, 1200), s.r.mayTransmit(s.now).octets);
    try s.sendMany(.application, 1);
    try testing.expectEqual(.congested, std.meta.activeTag(s.r.mayTransmit(s.now)));
}

/// 10 packets acknowledged after 100 ms, then one datagram too many for the bucket.
fn pacedSubject() !Subject {
    var s: Subject = .plain(testing.allocator);
    errdefer s.deinit();
    try s.sendMany(.application, 10);
    s.now += 100 * ms;
    _ = try s.ackOne(.application, 0, 9);
    while (s.r.mayTransmit(s.now) == .octets) _ = try s.send(.application, .{});
    try testing.expectEqual(.paced, std.meta.activeTag(s.r.mayTransmit(s.now)));
    try testing.expectEqual(s.r.mayTransmit(s.now).paced, s.r.nextTimeout().?);
    return s;
}

test "the pacer's time goes away with the question, a Retry and a change of path" {
    for (0..4) |how| {
        var s = try pacedSubject();
        defer s.deinit();
        const wake = s.r.nextTimeout().?;
        switch (how) {
            0 => _ = s.r.mayTransmit(wake),
            1 => try s.r.retryReceived(s.now, &s.l),
            2 => s.r.replacePath(s.now),
            else => {
                s.now = wake;
                try testing.expect((try s.r.handleTimeout(wake, &s.l)).send);
            },
        }
        if (s.r.nextTimeout()) |t| try testing.expect(t > wake + ms);
    }
}

test "a change of path moves the timer to its round trip" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    try s.sendMany(.application, 1);
    s.now += 20 * ms;
    _ = try s.ackOne(.application, 0, 0);
    try s.sendMany(.application, 1);
    const short = s.r.nextTimeout().?;
    s.r.replacePath(s.now);
    // 3 * 333 ms + 25 ms on a path without a sample.
    try testing.expectEqual(s.now + 3 * 333 * ms + 25 * ms, s.r.nextTimeout().?);
    try testing.expect(short < s.now + 200 * ms);
}

test "what the peer's parameters change: the probe timeout and the unit of its delays" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    s.r.setPeerParameters(60 * ms, 10);
    try s.sendMany(.application, 2);
    try testing.expectEqual(s.now + 3 * 333 * ms + 60 * ms, s.r.nextTimeout().?);
    s.now += 100 * ms;
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 0 }}, .{});
    s.now += 50 * ms;
    // 48 units of 1024 us.
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 1 }}, .{ .delay = 48 });
    try testing.expectEqual((7 * 100 * ms + 150 * ms - 48 * 1024 * 1000) / 8, s.r.path().rtt.smoothed);
}

test "the confirmation starts the timer of what is already under way" {
    var s: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1) });
    defer s.deinit();
    _ = try s.send(.application, .{});
    try testing.expectEqual(null, s.r.nextTimeout());
    s.r.handshakeConfirmed(s.now);
    try testing.expect(s.r.nextTimeout() != null);
}

test "a discarded space keeps neither memory nor an ACK to send" {
    for ([_]recovery.Space{ .initial, .handshake, .application }) |space| {
        var s: Subject = .plain(testing.allocator);
        defer s.deinit();
        _ = try s.send(space, .{});
        _ = s.r.packetReceived(s.now, space, 0, true, .not_ect);
        try testing.expect(s.r.ackPending(space));
        try s.r.discardSpace(s.gpa, s.now, space, &s.l);
        try testing.expect(!s.r.ackPending(space) and !s.r.ackDue(space));
        try testing.expectEqual(@as(usize, 0), s.r.spaces[@backingInt(space)].sent.ring.len);
        try testing.expectEqual(null, s.r.nextTimeout());
        // A delayed ACK of 1-RTT packets keeps its delay.
        if (space == .application) try testing.expectEqual(25 * ms, s.r.received.max_delay);
    }
}

test "a larger datagram is a larger bucket at once" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    s.r.setMaxDatagram(s.now, 1452);
    try testing.expectEqual(@as(u64, 14_520 << 16), s.r.path().pacer.capacity);
    s.r.setMaxDatagram(s.now, 100);
    try testing.expectEqual(@as(u16, 1200), s.r.path().max_datagram);
}

test "a loss found by the timer slows the pacer, and a failing handler shows there too" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    try s.sendMany(.application, 5);
    s.now += 100 * ms;
    _ = try s.ackOne(.application, 1, 2);
    const rate = s.r.path().pacer.rate;
    s.now = s.r.nextTimeout().?;
    s.l.fail_in = 0;
    try testing.expectError(error.OutOfMemory, s.r.handleTimeout(s.now, &s.l));
    try testing.expectEqual(@as(usize, 1), s.l.count(.lost));
    try check.invariants(&s.r, &s.l);
    try check.timeoutHandled(&s.r, s.now);
    // Half the window, and 1.25 of it in a round trip instead of 2.
    try testing.expect(s.r.path().pacer.rate < rate / 3);
}

test "outstanding: what has no verdict and elicits an ACK, oldest first" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    try s.sendMany(.application, 2);
    _ = try s.send(.application, .{ .eliciting = false });
    try s.sendMany(.application, 3);
    s.now += 100 * ms;
    // 0 stays in front with 1 settled behind it.
    _ = try s.ackOne(.application, 1, 1);
    var it = s.r.outstanding(.application);
    for ([_]u62{ 0, 3, 4, 5 }) |pn| {
        const item = it.next().?;
        try testing.expectEqual(pn, item.packet.pn);
        try testing.expectEqual(@as(u64, pn), item.record.id);
    }
    try testing.expectEqual(null, it.next());
}

test "CUBIC gets the times it needs: rounds, samples, rests" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    s.r.current = .init(.cubic, 1200, 333 * ms);
    s.r.current.ecn.state = .failed;
    const c = &s.r.current.congestion.cubic;
    try s.sendMany(.application, 5);
    const first = s.now;
    s.now += 10 * ms;
    try s.sendMany(.application, 5);
    s.now += 90 * ms;
    _ = try s.ackOne(.application, 0, 0);
    try testing.expectEqual(@as(?u64, first + 10 * ms), c.start.round_end);
    try testing.expectEqual(@as(u32, 1), c.start.samples);
    // Without the largest number no sample.
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 2 }}, .{});
    try testing.expectEqual(@as(u32, 2), c.start.samples);
    _ = try s.send(.application, .{ .eliciting = false, .in_flight = false });
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 10 }}, .{});
    try testing.expectEqual(@as(u32, 2), c.start.samples);

    // The next round starts with a packet sent after the first one ended.
    try s.sendMany(.application, 9);
    _ = s.r.mayTransmit(s.now);
    const second = s.now;
    s.now += 100 * ms;
    _ = try s.ackOne(.application, 11, 12);
    try testing.expectEqual(@as(?u64, second), c.start.round_end);
    try testing.expectEqual(@as(u32, 1), c.start.samples);

    // Congestion avoidance: an ACK that is about nothing in flight says nothing about the window.
    s.r.path().congestion.onCongestion(0, 1200);
    while (s.r.mayTransmit(s.now) == .octets) _ = try s.send(.application, .{});
    s.now += 100 * ms;
    const newest = s.r.spaces[2].next - 1;
    _ = try s.ackOne(.application, 13, @intCast(newest - 1));
    try testing.expect(c.epoch != null and c.paused == null);
    _ = try s.send(.application, .{ .eliciting = false, .in_flight = false });
    _ = try s.ack(.application, &.{ .{ .smallest = @intCast(newest + 1), .largest = @intCast(newest + 1) }, .{ .smallest = 13, .largest = @intCast(newest - 1) } }, .{});
    try testing.expectEqual(null, c.paused);
    // The last one under way: from here the curve waits, until something sent later comes back.
    _ = try s.ackOne(.application, 13, @intCast(newest + 1));
    const rest = s.now;
    try testing.expectEqual(@as(?u64, rest), c.paused);
    const epoch = c.epoch.?;
    s.now += 3000 * ms;
    // As the pacer lets them go, until the window is full.
    var times: [2]u64 = .{ 0, 0 };
    while (true) switch (s.r.mayTransmit(s.now)) {
        .octets => {
            times = .{ times[1], s.now };
            _ = try s.send(.application, .{});
        },
        .paced => |at| s.now = at,
        .congested => break,
    };
    try testing.expect(times[0] >= rest + 3000 * ms);
    s.now += 100 * ms;
    _ = try s.ackOne(.application, 13, @intCast(s.r.spaces[2].next - 2));
    try testing.expectEqual(@as(?u64, epoch + (times[0] - rest)), c.epoch);
}

test "ECN: once failed always failed, and capable only by packets that were marked" {
    var s = ecnSubject();
    defer s.deinit();
    for (0..3) |_| _ = try s.send(.application, .{});
    s.now += 100 * ms;
    // ECT(1) was never sent.
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 0 }}, marked(1, 1, 0));
    try testing.expectEqual(.failed, s.r.path().ecn.state);
    _ = try s.ack(.application, &.{.{ .smallest = 0, .largest = 1 }}, marked(2, 0, 0));
    try testing.expectEqual(.failed, s.r.path().ecn.state);

    var u = ecnSubject();
    defer u.deinit();
    for (0..10) |_| _ = try u.send(.application, .{});
    try testing.expectEqual(.unknown, u.r.path().ecn.state);
    _ = try u.send(.application, .{});
    u.now += 100 * ms;
    // Number 10 carried no mark; that the peer counts none is right and proves nothing.
    _ = try u.ack(.application, &.{.{ .smallest = 10, .largest = 10 }}, marked(0, 0, 0));
    try testing.expectEqual(.unknown, u.r.path().ecn.state);
}

test "a sender of bursts keeps a window near what it uses (RFC 9002 7.8)" {
    for ([_]congestion.Algorithm{ .new_reno, .cubic }) |algorithm| {
        var s: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1), .algorithm = algorithm });
        defer s.deinit();
        s.r.spaces[2].skips = null;
        s.r.current.ecn.state = .failed;
        s.r.handshakeConfirmed(s.now);
        // 150 datagrams every 100 ms and then nothing, 300 times.
        var peak: u64 = 0;
        for (0..300) |_| {
            const start = s.now;
            const first = s.r.spaces[2].next;
            var sent: usize = 0;
            while (sent < 150) switch (s.r.mayTransmit(s.now)) {
                .octets => {
                    _ = try s.send(.application, .{});
                    sent += 1;
                },
                .paced => |t| s.now = t,
                .congested => break,
            };
            peak = @max(peak, s.r.path().in_flight);
            s.now = @max(s.now, start + 100 * ms);
            _ = try s.ackOne(.application, @intCast(first), @intCast(s.r.spaces[2].next - 1));
        }
        try testing.expect(s.r.path().congestion.window() <= 4 * peak);
    }
}

test "a larger datagram than the window holds does not stop the sender" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    // Two datagrams of the old size: what persistent congestion leaves.
    s.r.path().congestion.new_reno.window = 2400;
    s.r.path().congestion.new_reno.threshold = 2400;
    s.r.setMaxDatagram(s.now, 4096);
    try testing.expectEqual(@as(u64, 8192), s.r.path().congestion.window());
    try testing.expectEqual(@as(u64, 8192), s.r.path().congestion.threshold());
    try testing.expect(s.r.mayTransmit(s.now) == .octets);
    // Without any loss: a raise past the initial window.
    s.r.path().congestion = .init(.new_reno, 1200);
    s.r.setMaxDatagram(s.now, 16_000);
    try testing.expect(s.r.mayTransmit(s.now) != .congested);
    try testing.expectEqual(@as(u64, 32_000), s.r.path().congestion.window());
    // A smaller size grows nothing.
    s.r.setMaxDatagram(s.now, 1200);
    try testing.expectEqual(@as(u64, 32_000), s.r.path().congestion.window());
}

test "nothing in flight is always a permit, whatever the window" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    s.r.path().congestion.new_reno.window = 1000;
    try testing.expect(s.r.mayTransmit(s.now) != .congested);
}

test "a lost MTU probe is reported and is no sign of congestion (RFC 9000 14.4)" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    s.r.path().rtt.update(s.now, 100 * ms, 0);
    const window = s.r.path().congestion.window();
    const probe = try s.send(.application, .{ .size = 9000, .mtu_probe = true });
    try s.sendMany(.application, 3);
    try testing.expectEqual(@as(u64, 9000 + 3 * 1200), s.r.path().in_flight);
    s.now += 50 * ms;
    const out = try s.ackOne(.application, probe + 1, probe + 3);
    try testing.expectEqual(@as(usize, 1), out.lost);
    try testing.expect(s.r.path().congestion.window() >= window);
    try testing.expectEqual(congestion.no_threshold, s.r.path().congestion.threshold());
    try testing.expectEqual(@as(?u64, null), s.r.path().recovery_start);
    try testing.expectEqual(@as(u64, 0), s.r.path().in_flight);

    // Two of them far apart, nothing acknowledged between: no persistent congestion.
    const a = try s.send(.application, .{ .size = 1400, .mtu_probe = true });
    s.now += 10_000 * ms;
    _ = try s.send(.application, .{ .size = 1400, .mtu_probe = true });
    try s.sendMany(.application, 3);
    s.now += 50 * ms;
    _ = try s.ackOne(.application, a + 2, a + 4);
    try testing.expectEqual(@as(usize, 3), s.l.count(.lost));
    try testing.expect(s.r.path().congestion.window() >= window);
    try testing.expectEqual(congestion.no_threshold, s.r.path().congestion.threshold());

    // Acknowledged, it is a packet like any other.
    const b = try s.send(.application, .{ .size = 1400, .mtu_probe = true });
    s.now += 70 * ms;
    _ = try s.ackOne(.application, b, b);
    try testing.expectEqual(@as(u64, 70 * ms), s.r.path().rtt.latest);
}

test "an acknowledgment whose largest number is ACK-only samples no RTT and harms nothing" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    _ = try s.send(.application, .{});
    s.now += 100 * ms;
    _ = try s.ackOne(.application, 0, 0);
    const before = s.r.path().rtt;
    _ = try s.send(.application, .{});
    _ = try s.send(.application, .{ .eliciting = false, .in_flight = false, .size = 40 });
    s.now += 500 * ms;
    const out = try s.ackOne(.application, 1, 2);
    try testing.expectEqual(@as(usize, 1), out.acked);
    try testing.expectEqual(@as(usize, 0), out.lost);
    try testing.expectEqualDeep(before, s.r.path().rtt);
    try testing.expectEqual(@as(u64, 0), s.r.path().in_flight);
}

test "the number of a packet is the one it was sealed with, or nothing happens" {
    var s: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1) });
    defer s.deinit();
    s.r.handshakeConfirmed(s.now);
    // The number after the next is the one left out.
    s.r.spaces[2].skips.?.next = 1;
    _ = try s.send(.application, .{});
    _ = try s.send(.initial, .{});
    _ = try s.send(.initial, .{});
    _ = try s.send(.initial, .{});
    try testing.expectEqual(@as(u62, 2), try s.r.nextPacketNumber(.application));
    const before = s.r;
    // Used already; the left-out one; ahead; the one of the Initial space.
    for ([_]u62{ 0, 1, 7, 3 }) |wrong| {
        try testing.expectError(error.WrongPacketNumber, s.r.packetSent(s.gpa, s.now, .application, .{ .number = wrong, .size = 1200, .ack_eliciting = true, .ecn = .ect0, .record = .{ .id = 0 } }));
        try testing.expectEqualDeep(before, s.r);
    }
    _ = try s.send(.application, .{});
    try check.invariants(&s.r, &s.l);
}

test "reserve makes room for a whole batch" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    _ = try s.send(.application, .{});
    try s.r.reserve(s.gpa, .application, 100);
    for (0..100) |_| {
        const pn = try s.r.nextPacketNumber(.application);
        try s.r.packetSent(testing.failing_allocator, s.now, .application, .{ .number = pn, .size = 1200, .ack_eliciting = true, .record = try s.l.add() });
    }
    try check.invariants(&s.r, &s.l);
    try testing.expectError(error.OutOfMemory, s.r.reserve(s.gpa, .application, std.math.maxInt(usize)));
}

test "a discarded space takes nothing any more" {
    var s: Subject = .init(testing.allocator, .{ .side = .client, .seed = @splat(1) });
    defer s.deinit();
    _ = try s.send(.initial, .{});
    _ = s.r.packetReceived(s.now, .initial, 0, true, .not_ect);
    s.r.handshakeKeysInstalled(s.now);
    try s.r.discardSpace(s.gpa, s.now, .initial, &s.l);
    const timer = s.r.nextTimeout();
    // Old numbers are not new again.
    try testing.expectEqual(.discarded, s.r.packetReceived(s.now, .initial, 0, true, .not_ect));
    try testing.expect(!s.r.ackPending(.initial) and !s.r.ackDue(.initial));
    try testing.expectError(error.SpaceDiscarded, s.send(.initial, .{}));
    _ = s.l.fates.pop();
    const out = try s.ackOne(.initial, 0, 0);
    try testing.expectEqual(@as(usize, 0), out.acked);
    try testing.expectEqual(timer, s.r.nextTimeout());
    try check.invariants(&s.r, &s.l);
}

test "an ACK is owed until a packet has carried it" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    _ = s.r.packetReceived(s.now, .application, 0, true, .not_ect);
    _ = s.r.packetReceived(s.now, .application, 1, true, .not_ect);
    var buf: [100]u8 = undefined;
    const w = s.r.writeAck(s.now, .application, &buf).?;
    // Never sent: the amplification limit, a failed build.
    try testing.expect(s.r.ackDue(.application) and s.r.ackPending(.application));
    _ = try s.send(.application, .{ .eliciting = false, .in_flight = false, .size = 40, .acked = w.largest });
    try testing.expect(!s.r.ackDue(.application) and !s.r.ackPending(.application));

    // What arrives between the frame and the packet is still owed.
    _ = s.r.packetReceived(s.now, .application, 2, true, .not_ect);
    _ = s.r.packetReceived(s.now, .application, 3, true, .not_ect);
    const v = s.r.writeAck(s.now, .application, &buf).?;
    _ = s.r.packetReceived(s.now, .application, 4, true, .not_ect);
    _ = try s.send(.application, .{ .eliciting = false, .in_flight = false, .size = 40, .acked = v.largest });
    try testing.expect(s.r.ackPending(.application));
}

test "stragglers are reported even after an older ACK of ours arrived" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    for (0..101) |i| {
        // 55 is lost for good: it keeps the two apart.
        if (i != 50 and i != 55 and i != 60) _ = s.r.packetReceived(s.now, .application, @intCast(i), true, .not_ect);
    }
    var buf: [200]u8 = undefined;
    const first = s.r.writeAck(s.now, .application, &buf).?;
    _ = try s.send(.application, .{ .eliciting = false, .in_flight = false, .size = 40, .acked = first.largest });
    _ = s.r.packetReceived(s.now, .application, 50, true, .not_ect);
    _ = s.r.packetReceived(s.now, .application, 60, true, .not_ect);
    s.r.received.onAckAcked(@intCast(first.largest));
    const w = s.r.writeAck(s.now, .application, &buf).?;
    const parsed = try frame.parse(buf[0..w.len]);
    var seen: [2]bool = @splat(false);
    var it = parsed.frame.ack.ranges();
    while (it.next()) |r| for ([_]u62{ 50, 60 }, &seen) |pn, *hit| {
        if (r.smallest <= pn and pn <= r.largest) hit.* = true;
    };
    try testing.expectEqual([2]bool{ true, true }, seen);
}

test "ECN: test packets with nothing but an ACK do not keep a dead path marked unknown" {
    var s: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1), .algorithm = .new_reno });
    defer s.deinit();
    s.r.spaces[2].skips = null;
    s.r.handshakeConfirmed(s.now);
    _ = try s.send(.application, .{});
    for (0..9) |_| _ = try s.send(.application, .{ .eliciting = false, .in_flight = false, .size = 40 });
    try testing.expectEqual(.unknown, s.r.path().ecn.state);
    try s.sendMany(.application, 4);
    s.now += 50 * ms;
    _ = try s.ackOne(.application, 10, 13);
    try testing.expectEqual(@as(usize, 1), s.l.count(.lost));
    try testing.expectEqual(.failed, s.r.path().ecn.state);
}

test "the probe timeout with the peer's delay, of the active path" {
    var s: Subject = .plain(testing.allocator);
    defer s.deinit();
    s.r.path().rtt.update(s.now, 100 * ms, 0);
    s.r.setPeerParameters(40 * ms, 3);
    try testing.expectEqual(@as(u64, (100 + 200 + 40) * ms), s.r.probeTimeout());
    var kept: recovery_path.Path = undefined;
    s.r.leavePath(s.now, &kept);
    try testing.expectEqual(@as(u64, (333 + 666 + 40) * ms), s.r.probeTimeout());
    s.r.setPeerParameters(std.math.maxInt(u64), 3);
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), s.r.probeTimeout());
}

test "ECN: an MTU probe is not one of the packets that judge the marks" {
    var s: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1), .algorithm = .new_reno });
    defer s.deinit();
    s.r.spaces[2].skips = null;
    s.r.handshakeConfirmed(s.now);
    _ = try s.send(.application, .{});
    _ = try s.send(.application, .{ .size = 1400, .mtu_probe = true });
    for (0..8) |_| _ = try s.send(.application, .{ .eliciting = false, .in_flight = false, .size = 40 });
    try s.sendMany(.application, 4);
    s.now += 50 * ms;
    _ = try s.ackOne(.application, 10, 13);
    try testing.expectEqual(.failed, s.r.path().ecn.state);
}

test "a discarded space: an ACK changes nothing, whatever it names, and no memory is taken" {
    var s: Subject = .init(testing.allocator, .{ .side = .client, .seed = @splat(1) });
    defer s.deinit();
    _ = try s.send(.initial, .{});
    s.r.handshakeKeysInstalled(s.now);
    try s.r.discardSpace(s.gpa, s.now, .initial, &s.l);
    const out = try s.ackOne(.initial, 0, 5000);
    try testing.expectEqual(@as(usize, 0), out.acked);
    try testing.expectEqual(null, s.r.largestAcked(.initial));
    var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    try s.r.reserve(failing.allocator(), .initial, 10);
}

test "discarding a space a second time does nothing" {
    var s: Subject = .init(testing.allocator, .{ .side = .client, .seed = @splat(1) });
    defer s.deinit();
    _ = try s.send(.initial, .{});
    s.r.handshakeKeysInstalled(s.now);
    try s.r.discardSpace(s.gpa, s.now, .initial, &s.l);
    // The back-off of another space's probes.
    s.r.probe_count = 3;
    try s.r.discardSpace(s.gpa, s.now, .initial, &s.l);
    try testing.expectEqual(@as(u6, 3), s.r.probe_count);
}

test "ECN: test packets lost while the test still runs fail it when it ends" {
    var s: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1), .algorithm = .new_reno });
    defer s.deinit();
    s.r.spaces[2].skips = null;
    s.r.handshakeConfirmed(s.now);
    const ack_only: Subject.Kind = .{ .eliciting = false, .in_flight = false, .size = 40 };
    _ = try s.send(.application, .{});
    for (0..3) |_| _ = try s.send(.application, ack_only);
    s.now += 50 * ms;
    // Three numbers overtake the only packet that can be judged.
    _ = try s.ackOne(.application, 3, 3);
    try testing.expectEqual(@as(usize, 1), s.l.count(.lost));
    try testing.expectEqual(.testing, s.r.path().ecn.state);
    for (0..6) |_| _ = try s.send(.application, ack_only);
    try testing.expectEqual(.failed, s.r.path().ecn.state);
}

test "ECN: with nothing that can be judged the test does not fail" {
    var s: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1), .algorithm = .new_reno });
    defer s.deinit();
    s.r.handshakeConfirmed(s.now);
    for (0..10) |_| _ = try s.send(.application, .{ .eliciting = false, .in_flight = false, .size = 40 });
    try testing.expectEqual(.unknown, s.r.path().ecn.state);
}

test "a refusal of the pacer: half the window in slow start, one burst short of it after" {
    var p: recovery_path.Path = .init(.new_reno, 1200, 100 * ms);
    const window = p.congestion.window();
    p.in_flight = window / 2 - 1;
    p.pacerHeldBack(1);
    try testing.expectEqual(null, p.held_back);
    p.in_flight = window / 2;
    p.pacerHeldBack(2);
    try testing.expectEqual(@as(?u64, 2), p.held_back);

    // Congestion avoidance.
    p.congestion.new_reno = .{ .window = 100_000, .threshold = 100_000 };
    p.repace(2);
    p.in_flight = 100_000 - p.pacer.burst() - 1;
    p.pacerHeldBack(3);
    try testing.expectEqual(@as(?u64, 2), p.held_back);
    p.in_flight += 1;
    p.pacerHeldBack(4);
    try testing.expectEqual(@as(?u64, 4), p.held_back);

    // On a slow path a burst is less, and ten datagrams short of the window is near enough.
    p.congestion.new_reno = .{ .window = 20_000, .threshold = 20_000 };
    p.repace(4);
    try testing.expectEqual(@as(u64, 4_000), p.pacer.burst());
    p.in_flight = 20_000 - 12_000 - 1;
    p.pacerHeldBack(5);
    try testing.expectEqual(@as(?u64, 4), p.held_back);
    p.in_flight += 1;
    p.pacerHeldBack(6);
    try testing.expectEqual(@as(?u64, 6), p.held_back);

    // On a fast one a burst is more than ten: a millisecond of the rate.
    p.congestion.new_reno = .{ .window = 2_000_000, .threshold = 2_000_000 };
    p.repace(6);
    try testing.expect(p.pacer.burst() > 20_000);
    p.in_flight = 2_000_000 - p.pacer.burst() - 1;
    p.pacerHeldBack(7);
    try testing.expectEqual(@as(?u64, 6), p.held_back);
    p.in_flight += 1;
    p.pacerHeldBack(8);
    try testing.expectEqual(@as(?u64, 8), p.held_back);
}

test "wouldReceive says what packetReceived then says, and changes nothing" {
    var prng = std.Random.DefaultPrng.init(0x7761);
    const random = prng.random();
    var seen: [4]u32 = @splat(0);
    for (0..40) |_| {
        var s: Subject = .plain(testing.allocator);
        defer s.deinit();
        const r = &s.r;
        var base: [3]u62 = @splat(0);
        for (0..600) |_| {
            const space = random.enumValue(recovery.Space);
            const b = &base[@backingInt(space)];
            // Near the highest one, far below it, and now and then a jump past the whole bitmap.
            const pn: u62 = switch (random.uintLessThan(u8, 16)) {
                0 => b.* + random.uintLessThan(u62, 20_000),
                1, 2 => b.* -| random.uintLessThan(u62, 20_000),
                else => (b.* + 4) -| random.uintLessThan(u62, 12),
            };
            if (random.uintLessThan(u16, 500) == 0) {
                try r.discardSpace(testing.allocator, 0, space, &s.l);
            }
            const before = std.hash.Wyhash.hash(0, std.mem.asBytes(&r.received)) ^
                std.hash.Wyhash.hash(1, std.mem.asBytes(&r.received_early));
            const said = r.wouldReceive(space, pn);
            const after = std.hash.Wyhash.hash(0, std.mem.asBytes(&r.received)) ^
                std.hash.Wyhash.hash(1, std.mem.asBytes(&r.received_early));
            try testing.expectEqual(before, after);
            const is = r.packetReceived(0, space, pn, random.boolean(), .not_ect);
            try testing.expectEqual(is, said);
            seen[@backingInt(is)] += 1;
            if (is == .new) b.* = @max(b.*, pn);
            if (is != .discarded and b.* != 0) try testing.expectEqual(@as(?u62, b.*), r.largestReceived(space));
        }
    }
    // Every answer came up.
    for (seen) |n| try testing.expect(n > 20);
}

/// As `Subject.plain`, with the algorithm and the two answers to a spurious loss chosen.
fn afterHandshake(algorithm: congestion.Algorithm, undo: bool, adapt: bool) Subject {
    var s: Subject = .init(testing.allocator, .{ .side = .server, .seed = @splat(1), .algorithm = algorithm, .undo_spurious = undo, .adapt_reordering = adapt });
    s.r.spaces[2].skips = null;
    s.r.current.ecn.state = .failed;
    s.r.handshakeConfirmed(s.now);
    return s;
}

test "spurious loss: when every packet given up is acknowledged after all, the window is what it was" {
    for ([_]congestion.Algorithm{ .new_reno, .cubic }) |algorithm| {
        var s = afterHandshake(algorithm, true, true);
        defer s.deinit();
        try s.sendMany(.application, 10);
        s.now += 100 * ms;
        const before = s.r.path().congestion;
        // 3 to 9 overtook 0 to 2.
        const first = try s.ackOne(.application, 3, 9);
        try testing.expectEqual(@as(usize, 3), first.lost);
        try testing.expectEqual(@as(usize, 0), first.spurious);
        try testing.expect(!first.undone);
        try testing.expect(s.r.path().congestion.window() < before.window());
        try testing.expectEqual(@as(?u64, s.now), s.r.path().recovery_start);

        s.now += 5 * ms;
        const late = try s.ackOne(.application, 0, 9);
        try testing.expectEqual(@as(usize, 0), late.acked);
        try testing.expectEqual(@as(usize, 0), late.lost);
        try testing.expectEqual(@as(usize, 3), late.spurious);
        try testing.expect(late.undone);
        try testing.expectEqualDeep(before, s.r.path().congestion);
        try testing.expectEqual(@as(?u64, null), s.r.path().recovery_start);
        // Nine numbers lay between packet 0 and the largest acknowledged: ten are waited for from now on.
        try testing.expectEqual(@as(u16, 10), s.r.path().reorder);
        // The handler heard of each packet once, as lost: what it sent again was not needed.
        for (0..3) |i| try testing.expectEqual(check.Fate.lost, s.l.fates.items[i]);

        // The same frame once more says nothing.
        const again = try s.ackOne(.application, 0, 9);
        try testing.expectEqual(@as(usize, 0), again.spurious);
        try testing.expect(!again.undone);
        try testing.expectEqualDeep(before, s.r.path().congestion);
    }
}

test "spurious loss: a packet of the period still missing keeps the reduction, and an earlier packet does not pay for a later one" {
    var s = afterHandshake(.new_reno, true, false);
    defer s.deinit();
    try s.sendMany(.application, 10);
    s.now += 100 * ms;
    // 0 and 1 are given up now, 2 with the next frame: one recovery period, three packets.
    try testing.expectEqual(@as(usize, 2), (try s.ackOne(.application, 3, 4)).lost);
    const first_start = s.r.path().recovery_start;
    const reduced = s.r.path().congestion.window();
    try testing.expectEqual(@as(u64, 6000), reduced);
    try testing.expectEqual(@as(usize, 1), (try s.ackOne(.application, 3, 9)).lost);
    try testing.expectEqual(reduced, s.r.path().congestion.window());
    try testing.expectEqual(@as(u32, 3), s.r.undo.?.lost);

    s.now += 5 * ms;
    const part = try s.ack(.application, &.{ .{ .smallest = 3, .largest = 9 }, .{ .smallest = 0, .largest = 1 } }, .{});
    try testing.expectEqual(@as(usize, 2), part.spurious);
    try testing.expect(!part.undone);
    try testing.expectEqual(reduced, s.r.path().congestion.window());
    try testing.expectEqual(@as(u32, 2), s.r.undo.?.spurious);

    // A round trip later seven more leave and the first three are overtaken: a second reduction.
    s.now += 100 * ms;
    try s.sendMany(.application, 7);
    s.now += 100 * ms;
    try testing.expectEqual(@as(usize, 3), (try s.ackOne(.application, 13, 16)).lost);
    try testing.expectEqual(@as(u64, 3000), s.r.path().congestion.window());
    try testing.expectEqual(@as(u64, 10), s.r.undo.?.first);
    try testing.expectEqual(@as(u32, 3), s.r.undo.?.lost);

    // Packet 2 comes through at last. It belonged to the first reduction, which can no longer be taken back.
    const old = try s.ack(.application, &.{ .{ .smallest = 13, .largest = 16 }, .{ .smallest = 2, .largest = 2 } }, .{});
    try testing.expectEqual(@as(usize, 1), old.spurious);
    try testing.expect(!old.undone);
    try testing.expectEqual(@as(u32, 0), s.r.undo.?.spurious);
    try testing.expectEqual(@as(u64, 3000), s.r.path().congestion.window());

    // The three of the second one take that one back: the window and the period of the first are in force.
    const all = try s.ackOne(.application, 10, 16);
    try testing.expectEqual(@as(usize, 3), all.spurious);
    try testing.expect(all.undone);
    try testing.expectEqual(reduced, s.r.path().congestion.window());
    try testing.expectEqual(first_start, s.r.path().recovery_start);
}

test "spurious loss: an ECN mark in the recovery period makes its reduction final" {
    var s = ecnSubject();
    defer s.deinit();
    try s.sendMany(.application, 10);
    s.now += 100 * ms;
    // 3 to 8 overtook 0 to 2; six marked packets arrived, none with CE.
    try testing.expectEqual(@as(usize, 3), (try s.ack(.application, &.{.{ .smallest = 3, .largest = 8 }}, marked(6, 0, 0))).lost);
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.window());
    try testing.expect(s.r.undo != null);
    // Packet 9, sent before the period began, came with CE: no second reduction, and no way back.
    _ = try s.ack(.application, &.{.{ .smallest = 3, .largest = 9 }}, marked(6, 0, 1));
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.window());
    try testing.expectEqual(@as(?recovery_path.Path.Undo, null), s.r.undo);
    const late = try s.ack(.application, &.{.{ .smallest = 0, .largest = 9 }}, marked(6, 0, 1));
    try testing.expectEqual(@as(usize, 3), late.spurious);
    try testing.expect(!late.undone);
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.window());
}

test "spurious loss: a Handshake acknowledgement says nothing of the 1-RTT packets given up" {
    var s = afterHandshake(.new_reno, true, true);
    defer s.deinit();
    try s.sendMany(.application, 10);
    try s.sendMany(.handshake, 4);
    s.now += 100 * ms;
    try testing.expectEqual(@as(usize, 3), (try s.ackOne(.application, 3, 9)).lost);
    const reduced = s.r.path().congestion.window();
    const threshold = s.r.path().reorder;
    s.now += 5 * ms;
    // The numbers 0 to 2 once more, in the other space: its own packets, which arrived.
    const other = try s.ackOne(.handshake, 0, 3);
    try testing.expectEqual(@as(usize, 4), other.acked);
    try testing.expectEqual(@as(usize, 0), other.spurious);
    try testing.expect(!other.undone);
    try testing.expectEqual(reduced, s.r.path().congestion.window());
    try testing.expectEqual(threshold, s.r.path().reorder);
    try testing.expect(s.r.undo != null);
    // The 1-RTT packets are still remembered, and take the reduction back when they come.
    const late = try s.ackOne(.application, 0, 9);
    try testing.expectEqual(@as(usize, 3), late.spurious);
    try testing.expect(late.undone);
}

test "spurious loss: the packet threshold grows by how far behind the late packet came, not by what its frame acknowledges besides" {
    var s = afterHandshake(.new_reno, true, true);
    defer s.deinit();
    try s.sendMany(.application, 10);
    s.now += 100 * ms;
    // 3 to 6 overtook 0 to 2, and 7 to 9 are on their way.
    try testing.expectEqual(@as(usize, 3), (try s.ackOne(.application, 3, 6)).lost);
    s.now += 5 * ms;
    // One frame brings the late three and the last three.
    const late = try s.ackOne(.application, 0, 9);
    try testing.expectEqual(@as(usize, 3), late.acked);
    try testing.expectEqual(@as(usize, 3), late.spurious);
    // Six numbers lay between packet 0 and the largest acknowledged when it came: seven are waited for.
    try testing.expectEqual(@as(u16, 7), s.r.path().reorder);
}

test "spurious loss: the pacer follows the window that comes back" {
    var s = afterHandshake(.new_reno, true, false);
    defer s.deinit();
    try s.sendMany(.application, 10);
    s.now += 100 * ms;
    try testing.expectEqual(@as(usize, 3), (try s.ackOne(.application, 3, 9)).lost);
    const slow = s.r.path().pacer.rate;
    s.now += 5 * ms;
    // Nothing new is acknowledged here, so nothing but the reduction taken back sets the pace.
    const late = try s.ackOne(.application, 0, 9);
    try testing.expectEqual(@as(usize, 0), late.acked);
    try testing.expect(late.undone);
    // Twice the window, and slow start again: 2 of it in a round trip instead of 1.25.
    try testing.expect(s.r.path().pacer.rate > 3 * slow);
}

test "spurious loss: a Retry forgets the packets given up before it" {
    var s: Subject = .init(testing.allocator, .{ .side = .client, .seed = @splat(1) });
    defer s.deinit();
    s.r.spaces[2].skips = null;
    s.r.current.ecn.state = .failed;
    for (0..10) |_| _ = try s.send(.application, .{ .zero_rtt = true });
    s.now += 100 * ms;
    try testing.expectEqual(@as(usize, 3), (try s.ackOne(.application, 3, 9)).lost);
    try s.r.retryReceived(s.now, &s.l);
    const threshold = s.r.path().reorder;
    // The numbers go on. What a frame says of 0 to 2 now is about packets that are void.
    for (0..4) |_| _ = try s.send(.application, .{ .zero_rtt = true });
    s.now += 100 * ms;
    const after = try s.ack(.application, &.{ .{ .smallest = 10, .largest = 13 }, .{ .smallest = 0, .largest = 2 } }, .{});
    try testing.expectEqual(@as(usize, 4), after.acked);
    try testing.expectEqual(@as(usize, 0), after.spurious);
    try testing.expect(!after.undone);
    try testing.expectEqual(threshold, s.r.path().reorder);
}

test "spurious loss: what a path has learned to wait for is its own, and the path after it waits for three" {
    var s = afterHandshake(.new_reno, true, true);
    defer s.deinit();
    // The first path learns to wait for ten: its late packets came nine behind.
    try s.sendMany(.application, 10);
    s.now += 100 * ms;
    _ = try s.ackOne(.application, 3, 9);
    s.now += 5 * ms;
    _ = try s.ackOne(.application, 0, 9);
    try testing.expectEqual(@as(u16, 10), s.r.path().reorder);
    var kept: recovery_path.Path = undefined;
    s.r.leavePath(s.now, &kept);
    try testing.expectEqual(@as(u16, 10), kept.reorder);
    try testing.expectEqual(@as(u16, 3), s.r.path().reorder);
    // Five on the new path, and the last two arrive: the first two are three and more behind.
    try s.sendMany(.application, 5);
    s.now += 1 * ms;
    try testing.expectEqual(@as(usize, 2), (try s.ackOne(.application, 13, 14)).lost);
}

/// One packet acknowledged, then three sent over more than three probe timeouts and a fourth, which alone is
/// acknowledged: 1 to 3 are given up and the window is the minimum.
fn collapsed(undo: bool) !Subject {
    var s = afterHandshake(.new_reno, undo, true);
    errdefer s.deinit();
    _ = try s.send(.application, .{});
    s.now += 100 * ms;
    _ = try s.ackOne(.application, 0, 0);
    s.now += 1 * ms;
    _ = try s.send(.application, .{});
    s.now += 800 * ms;
    _ = try s.send(.application, .{});
    s.now += 800 * ms;
    _ = try s.send(.application, .{});
    s.now += 200 * ms;
    _ = try s.send(.application, .{});
    s.now += 100 * ms;
    try testing.expectEqual(@as(u64, 12000), s.r.path().congestion.window());
    try testing.expectEqual(@as(usize, 3), (try s.ackOne(.application, 4, 4)).lost);
    try testing.expectEqual(@as(u64, 2400), s.r.path().congestion.window());
    try testing.expectEqual(@as(?u64, null), s.r.path().recovery_start);
    return s;
}

test "spurious loss: persistent congestion over packets that all arrived is taken back; with one missing, or a loss since, it stays" {
    var s = try collapsed(true);
    defer s.deinit();
    try testing.expect(s.r.undo.?.collapsed);
    try testing.expectEqual(@as(u32, 3), s.r.undo.?.lost);
    // Two of the three say nothing yet.
    const part = try s.ack(.application, &.{ .{ .smallest = 4, .largest = 4 }, .{ .smallest = 1, .largest = 2 } }, .{});
    try testing.expectEqual(@as(usize, 2), part.spurious);
    try testing.expect(!part.undone);
    try testing.expectEqual(@as(u64, 2400), s.r.path().congestion.window());
    // The third: the window from before the silence, and no recovery period, as before it.
    const late = try s.ackOne(.application, 1, 4);
    try testing.expectEqual(@as(usize, 1), late.spurious);
    try testing.expect(late.undone);
    try testing.expectEqual(@as(u64, 12000), s.r.path().congestion.window());
    try testing.expectEqual(@as(?u64, null), s.r.path().recovery_start);
    try testing.expectEqual(@as(?recovery_path.Path.Undo, null), s.r.undo);
    try check.invariants(&s.r, &s.l);

    // A packet lost after the collapse is a reduction of its own, and the one before is final.
    var f = try collapsed(true);
    defer f.deinit();
    try f.sendMany(.application, 5);
    f.now += 100 * ms;
    try testing.expectEqual(@as(usize, 2), (try f.ackOne(.application, 8, 9)).lost);
    try testing.expect(!f.r.undo.?.collapsed);
    try testing.expectEqual(@as(u64, 5), f.r.undo.?.first);
    const window = f.r.path().congestion.window();
    const old = try f.ack(.application, &.{ .{ .smallest = 8, .largest = 9 }, .{ .smallest = 1, .largest = 4 } }, .{});
    try testing.expectEqual(@as(usize, 3), old.spurious);
    try testing.expect(!old.undone);
    try testing.expectEqual(window, f.r.path().congestion.window());
    try check.invariants(&f.r, &f.l);

    // Turned off, nothing is remembered and nothing comes back.
    var off = try collapsed(false);
    defer off.deinit();
    try testing.expectEqual(@as(?recovery_path.Path.Undo, null), off.r.undo);
    const nothing = try off.ackOne(.application, 1, 4);
    try testing.expectEqual(@as(usize, 3), nothing.spurious);
    try testing.expect(!nothing.undone);
    try testing.expectEqual(@as(u64, 2400), off.r.path().congestion.window());
}

test "reordering: a packet the clock gave up that came after all makes the clock of its path wait that long" {
    for ([_]bool{ true, false }) |adapt| {
        var s = afterHandshake(.new_reno, true, adapt);
        defer s.deinit();
        // A round trip of 100 ms.
        _ = try s.send(.application, .{});
        s.now += 100 * ms;
        _ = try s.ackOne(.application, 0, 0);
        try testing.expectEqual(@as(u64, 112_500_000), s.r.path().lossDelay());

        // Three packets 10 ms apart; the last two are acknowledged 120 ms after the first left: two behind is
        // within the packet threshold, 120 ms is past 9/8 of the round trip.
        const first = s.now;
        _ = try s.send(.application, .{});
        s.now += 10 * ms;
        _ = try s.send(.application, .{});
        s.now += 10 * ms;
        _ = try s.send(.application, .{});
        s.now += 100 * ms;
        try testing.expectEqual(@as(usize, 1), (try s.ackOne(.application, 2, 3)).lost);
        // It comes 140 ms after it left: 11.2 eighths of the round trip, so 12 are waited from now on.
        s.now = first + 140 * ms;
        const late = try s.ackOne(.application, 1, 3);
        try testing.expectEqual(@as(usize, 1), late.spurious);
        try testing.expect(late.undone);
        try testing.expectEqual(@as(u16, 3), s.r.path().reorder);
        try testing.expectEqual(@as(u8, if (adapt) 12 else 9), s.r.path().reorder_time);
        try testing.expectEqual(@as(u64, if (adapt) 150 * ms else 112_500_000), s.r.path().lossDelay());

        // The same again: this time the packet is waited for, and acknowledged like any other.
        s.now += 1000 * ms;
        const second = s.now;
        _ = try s.send(.application, .{});
        s.now += 10 * ms;
        _ = try s.send(.application, .{});
        s.now += 10 * ms;
        _ = try s.send(.application, .{});
        s.now += 100 * ms;
        try testing.expectEqual(@as(usize, if (adapt) 0 else 1), (try s.ackOne(.application, 5, 6)).lost);
        if (!adapt) continue;
        s.now = second + 140 * ms;
        const kept = try s.ackOne(.application, 4, 6);
        try testing.expectEqual(@as(usize, 1), kept.acked);
        try testing.expectEqual(@as(usize, 0), kept.spurious);

        // One that is lost is found when the longer wait is over, by the timer.
        s.now += 1000 * ms;
        const third = s.now;
        _ = try s.send(.application, .{});
        s.now += 10 * ms;
        _ = try s.send(.application, .{});
        s.now += 100 * ms;
        try testing.expectEqual(@as(usize, 0), (try s.ackOne(.application, 8, 8)).lost);
        const due = try s.fire();
        try testing.expectEqual(@as(usize, 1), due.lost);
        try testing.expectEqual(third + 150 * ms, s.now);
        try check.invariants(&s.r, &s.l);
    }
}

test "reordering: a late packet further behind than the packet threshold ever waits teaches the clock nothing" {
    // 127 behind is the last the packet threshold can learn to wait for; 128 behind it gives up at its cap.
    for ([_]u62{ 127, 128 }) |behind| {
        var s = afterHandshake(.new_reno, true, true);
        defer s.deinit();
        _ = try s.send(.application, .{});
        s.now += 100 * ms;
        _ = try s.ackOne(.application, 0, 0);
        // Packet 1, then so many more within 20 ms, all of them acknowledged 120 ms after the first left.
        const first = s.now;
        _ = try s.send(.application, .{});
        s.now += 20 * ms;
        try s.sendMany(.application, @intCast(behind));
        s.now += 100 * ms;
        try testing.expectEqual(@as(usize, 1), (try s.ackOne(.application, 2, behind + 1)).lost);
        s.now = first + 140 * ms;
        const late = try s.ackOne(.application, 1, behind + 1);
        try testing.expectEqual(@as(usize, 1), late.spurious);
        // The count waits for as many as it may; beyond that the clock would be of no use beside it.
        try testing.expectEqual(@as(u16, 128), s.r.path().reorder);
        try testing.expectEqual(@as(u8, if (behind == 127) 12 else 9), s.r.path().reorder_time);
    }
}

test "spurious loss: persistent congestion on the path that was left does not mark the reduction of the one in use" {
    var s = afterHandshake(.new_reno, true, true);
    defer s.deinit();
    // The path begins in the second of the two places, so that after the move the one in use is looked at
    // first and has its reduction when the turn of the other comes.
    var scrap: recovery_path.Path = undefined;
    s.r.leavePath(s.now, &scrap);
    s.r.forgetPath();
    try testing.expectEqual(@as(u1, 1), s.r.active);
    _ = try s.send(.application, .{});
    s.now += 100 * ms;
    _ = try s.ackOne(.application, 0, 0);
    // Three packets over more than three probe timeouts, then the path is left with them under way.
    s.now += 1 * ms;
    _ = try s.send(.application, .{});
    s.now += 800 * ms;
    _ = try s.send(.application, .{});
    s.now += 800 * ms;
    _ = try s.send(.application, .{});
    var kept: recovery_path.Path = undefined;
    s.r.leavePath(s.now, &kept);
    // Five on the new path; the last arrives, and overtook two of them and the three of the old path.
    try s.sendMany(.application, 5);
    s.now += 100 * ms;
    try testing.expectEqual(@as(usize, 5), (try s.ackOne(.application, 8, 8)).lost);
    // The old path collapsed, and nothing remembers a reduction of it.
    try testing.expectEqual(congestion.minimumWindow(1200), kept.congestion.window());
    try testing.expectEqual(@as(?u64, null), kept.recovery_start);
    // The path in use has an ordinary reduction, with its period, that can be taken back as such.
    try testing.expect(!s.r.undo.?.collapsed);
    try testing.expectEqual(@as(u64, 4), s.r.undo.?.first);
    try testing.expectEqual(@as(?u64, s.now), s.r.path().recovery_start);
    try check.invariants(&s.r, &s.l);
}

test "spurious loss: a loss of Handshake packets in the period keeps its reduction" {
    // Handshake packets are not remembered, so a period that one of them is lost in stays.
    var h = afterHandshake(.new_reno, true, true);
    defer h.deinit();
    try h.sendMany(.application, 10);
    try h.sendMany(.handshake, 4);
    h.now += 100 * ms;
    try testing.expectEqual(@as(usize, 3), (try h.ackOne(.application, 3, 9)).lost);
    try testing.expect(h.r.undo != null);
    try testing.expectEqual(@as(usize, 1), (try h.ackOne(.handshake, 3, 3)).lost);
    try testing.expectEqual(@as(?recovery_path.Path.Undo, null), h.r.undo);
    try testing.expectEqual(@as(u64, 6000), h.r.path().congestion.window());
    h.now += 5 * ms;
    const both = try h.ackOne(.application, 0, 9);
    try testing.expectEqual(@as(usize, 3), both.spurious);
    try testing.expect(!both.undone);
    try testing.expectEqual(@as(usize, 0), (try h.ackOne(.handshake, 0, 3)).spurious);
    try testing.expectEqual(@as(u64, 6000), h.r.path().congestion.window());
}

test "spurious loss: each of the two answers can be turned off, the count stays" {
    for ([_][2]bool{ .{ true, false }, .{ false, true }, .{ false, false } }) |on| {
        var s = afterHandshake(.cubic, on[0], on[1]);
        defer s.deinit();
        try s.sendMany(.application, 10);
        s.now += 100 * ms;
        const before = s.r.path().congestion.window();
        _ = try s.ackOne(.application, 3, 9);
        const reduced = s.r.path().congestion.window();
        try testing.expect(reduced < before);
        s.now += 5 * ms;
        const late = try s.ackOne(.application, 0, 9);
        try testing.expectEqual(@as(usize, 3), late.spurious);
        try testing.expectEqual(on[0], late.undone);
        try testing.expectEqual(if (on[0]) before else reduced, s.r.path().congestion.window());
        try testing.expectEqual(@as(u16, if (on[1]) 10 else 3), s.r.path().reorder);
    }
}

test "reordering: a raised packet threshold waits for a packet that far behind, and the clock still gives it up" {
    var s = afterHandshake(.new_reno, true, true);
    defer s.deinit();
    try s.sendMany(.application, 10);
    s.now += 100 * ms;
    _ = try s.ackOne(.application, 3, 9);
    s.now += 5 * ms;
    _ = try s.ackOne(.application, 0, 9);
    try testing.expectEqual(@as(u16, 10), s.r.path().reorder);

    // Twelve more, 10 to 21, and eight of them overtake the first four. By its number only what is ten or
    // more behind is given up: 10 and 11. With a threshold of 3 all four would be.
    try s.sendMany(.application, 12);
    s.now += 100 * ms;
    const out = try s.ackOne(.application, 14, 21);
    try testing.expectEqual(@as(usize, 2), out.lost);
    try testing.expectEqual(check.Fate.lost, s.l.fates.items[11]);
    try testing.expectEqual(check.Fate.flying, s.l.fates.items[12]);
    try testing.expectEqual(check.Fate.flying, s.l.fates.items[13]);
    // The other two go by the clock, 9/8 of a round trip after they left.
    const sent = s.now - 100 * ms;
    const due = try s.fire();
    try testing.expectEqual(@as(usize, 2), due.lost);
    try testing.expectEqual(sent + s.r.path().lossDelay(), s.now);
}

test "reordering: a number left out does not count into how far behind a late packet came" {
    var s = afterHandshake(.new_reno, true, true);
    defer s.deinit();
    s.r.spaces[2].skips = .{ .key = @splat(9), .next = 2 };
    try s.sendMany(.application, 4);
    try testing.expectEqual(@as(u62, 5), try s.r.nextPacketNumber(.application));
    s.now += 1 * ms;
    // 0 1 _ 3 4: packet 4 overtook three packets, so packet 0 is given up.
    try testing.expectEqual(@as(usize, 1), (try s.ackOne(.application, 4, 4)).lost);
    const late = try s.ack(.application, &.{ .{ .smallest = 3, .largest = 4 }, .{ .smallest = 0, .largest = 1 } }, .{});
    try testing.expectEqual(@as(usize, 1), late.spurious);
    // Three packets were sent between, not four.
    try testing.expectEqual(@as(u16, 4), s.r.path().reorder);
}

test "spurious loss: a CE mark in the frame that brings the last late packet keeps the reduction" {
    var s = ecnSubject();
    defer s.deinit();
    try s.sendMany(.application, 10);
    s.now += 100 * ms;
    try testing.expectEqual(@as(usize, 3), (try s.ack(.application, &.{.{ .smallest = 3, .largest = 8 }}, marked(6, 0, 0))).lost);
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.window());
    const start = s.r.path().recovery_start;
    // 0 to 2 arrived after all, and packet 9 with CE, in one frame: taking the reduction back and making it
    // again would leave the window as it is and count an undo that nobody saw.
    const late = try s.ack(.application, &.{.{ .smallest = 0, .largest = 9 }}, marked(9, 0, 1));
    try testing.expectEqual(@as(usize, 3), late.spurious);
    try testing.expect(!late.undone);
    try testing.expectEqual(@as(u64, 6000), s.r.path().congestion.window());
    try testing.expectEqual(start, s.r.path().recovery_start);
    try testing.expectEqual(@as(?recovery_path.Path.Undo, null), s.r.undo);
}

test "spurious loss: a late packet of the path that was left is counted, and teaches neither path" {
    var s = afterHandshake(.new_reno, true, true);
    defer s.deinit();
    try s.sendMany(.application, 10);
    s.now += 100 * ms;
    try testing.expectEqual(@as(usize, 3), (try s.ackOne(.application, 3, 9)).lost);
    var kept: recovery_path.Path = undefined;
    s.r.leavePath(s.now, &kept);
    const reduced = kept.congestion.window();
    // 40 packets on the new path: their numbers lie between, and say nothing of the order on the old one.
    try s.sendMany(.application, 40);
    s.now += 100 * ms;
    try testing.expectEqual(@as(usize, 40), (try s.ackOne(.application, 3, 49)).acked);
    const late = try s.ackOne(.application, 0, 49);
    try testing.expectEqual(@as(usize, 3), late.spurious);
    try testing.expect(!late.undone);
    try testing.expectEqual(@as(u16, 3), kept.reorder);
    try testing.expectEqual(@as(u16, 3), s.r.path().reorder);
    try testing.expectEqual(reduced, kept.congestion.window());
    s.r.returnToPath(s.now);
    try testing.expectEqual(@as(u16, 3), s.r.path().reorder);
}

test "spurious loss: a path given up takes its lost packets along, and an MTU probe is not remembered" {
    var s = afterHandshake(.new_reno, true, true);
    defer s.deinit();
    try s.sendMany(.application, 10);
    s.now += 100 * ms;
    try testing.expectEqual(@as(usize, 3), (try s.ackOne(.application, 3, 9)).lost);
    s.r.replacePath(s.now);
    const late = try s.ackOne(.application, 0, 9);
    try testing.expectEqual(@as(usize, 0), late.spurious);
    try testing.expectEqual(@as(u16, 3), s.r.path().reorder);
    try testing.expectEqual(@as(?recovery_path.Path.Undo, null), s.r.undo);

    // The loss of a probe says that it was too large: no reduction, so nothing to take back or to learn from.
    var m = afterHandshake(.new_reno, true, true);
    defer m.deinit();
    _ = try m.send(.application, .{ .size = 1400, .mtu_probe = true });
    try m.sendMany(.application, 4);
    m.now += 100 * ms;
    const window = m.r.path().congestion.window();
    try testing.expectEqual(@as(usize, 1), (try m.ackOne(.application, 1, 4)).lost);
    try testing.expectEqual(window, m.r.path().congestion.window());
    const probe = try m.ackOne(.application, 0, 4);
    try testing.expectEqual(@as(usize, 0), probe.spurious);
    try testing.expectEqual(@as(u16, 3), m.r.path().reorder);
}
