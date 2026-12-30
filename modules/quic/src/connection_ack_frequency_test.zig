// SPDX-License-Identifier: MIT

//! ACK_FREQUENCY and IMMEDIATE_ACK between two connections (draft-ietf-quic-ack-frequency-14): what is
//! said at the handshake, what a peer's frame may ask and what it changes, what we ask and when, and how
//! many acknowledgements a transfer takes with and without it.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const quic = @import("root.zig");
const frame = @import("frame.zig");
const ack_frequency = @import("connection_ack_frequency.zig");
const unit = @import("connection_unit_test.zig");
const real = @import("sim/real.zig");
const Duo = @import("sim/duo.zig").Duo;
const Connection = quic.Connection;
const Setup = real.Setup;
const Bench = unit.Bench;
const Ask = ack_frequency.Ask;

const ms = std.time.ns_per_ms;

/// An end that asks its peer for fewer acknowledgements.
const asking: Setup = .{ .world = undefined, .config = .{ .max_datagram = 1200, .ack_frequency = .{ .ask_packets = 10 } } };
/// An end that takes no such request.
const deaf: Setup = .{ .world = undefined, .config = .{ .max_datagram = 1200, .ack_frequency = .{ .min_ack_delay_us = null } } };

fn request(seq: u62, packets: u62, delay_us: u62, reordering: u62) frame.Frame {
    return .{ .ack_frequency = .{ .sequence = seq, .eliciting_threshold = packets, .max_ack_delay_us = delay_us, .reordering_threshold = reordering } };
}

test "ack frequency: what is asked for a window, and when it is worth another frame" {
    // A sixteenth of the packets a window holds, from 1 to the most that was allowed.
    try testing.expectEqual(@as(comptime_int, 16), ack_frequency.acks_per_window);
    try testing.expectEqual(Ask{ .packets = 1, .reordering = 3 }, ack_frequency.wanted(10, 12_000, 1200, 3));
    try testing.expectEqual(Ask{ .packets = 1, .reordering = 3 }, ack_frequency.wanted(10, 38_399, 1200, 3));
    try testing.expectEqual(Ask{ .packets = 2, .reordering = 3 }, ack_frequency.wanted(10, 38_400, 1200, 3));
    try testing.expectEqual(Ask{ .packets = 9, .reordering = 3 }, ack_frequency.wanted(10, 191_999, 1200, 3));
    try testing.expectEqual(Ask{ .packets = 10, .reordering = 3 }, ack_frequency.wanted(10, 192_000, 1200, 3));
    try testing.expectEqual(Ask{ .packets = 10, .reordering = 128 }, ack_frequency.wanted(10, 1 << 40, 1200, 128));
    try testing.expectEqual(Ask{ .packets = 5, .reordering = 3 }, ack_frequency.wanted(10, 192_000, 2400, 3));
    try testing.expectEqual(Ask{ .packets = 1, .reordering = 7 }, ack_frequency.wanted(1, 1 << 40, 1200, 7));
    try testing.expectEqual(Ask{ .packets = 1, .reordering = 3 }, ack_frequency.wanted(10, 100, 1200, 3));
    try testing.expectEqual(Ask{ .packets = 65535, .reordering = 3 }, ack_frequency.wanted(65535, 1 << 40, 1200, 3));

    const Case = struct { now: Ask, last: Ask, differs: bool };
    for ([_]Case{
        // The first frame: the distance alone.
        .{ .now = .{ .packets = 1, .reordering = 3 }, .last = .{}, .differs = true },
        .{ .now = .{}, .last = .{}, .differs = false },
        // Every step while the count is small.
        .{ .now = .{ .packets = 2 }, .last = .{ .packets = 1 }, .differs = true },
        .{ .now = .{ .packets = 1 }, .last = .{ .packets = 2 }, .differs = true },
        .{ .now = .{ .packets = 7 }, .last = .{ .packets = 7 }, .differs = false },
        // From 8 on a quarter: 2 packets more or fewer.
        .{ .now = .{ .packets = 9 }, .last = .{ .packets = 8 }, .differs = false },
        .{ .now = .{ .packets = 10 }, .last = .{ .packets = 8 }, .differs = true },
        .{ .now = .{ .packets = 7 }, .last = .{ .packets = 8 }, .differs = false },
        .{ .now = .{ .packets = 6 }, .last = .{ .packets = 8 }, .differs = true },
        .{ .now = .{ .packets = 80 }, .last = .{ .packets = 65 }, .differs = false },
        .{ .now = .{ .packets = 81 }, .last = .{ .packets = 65 }, .differs = true },
        .{ .now = .{ .packets = 65535 }, .last = .{ .packets = 1 }, .differs = true },
        .{ .now = .{ .packets = 9, .reordering = 4 }, .last = .{ .packets = 8, .reordering = 3 }, .differs = true },
    }, 0..) |c, n| {
        errdefer std.debug.print("case {d}\n", .{n});
        try testing.expectEqual(c.differs, ack_frequency.differs(c.now, c.last));
    }
}

test "ack frequency: min_ack_delay is sent unless it is turned off, never above max_ack_delay, and asks nothing by itself" {
    // The default: both ends say 1 ms, neither asks, and nothing changes in how packets are acknowledged.
    {
        var b: Bench = try .connected(unit.plain, null);
        defer b.deinit();
        for ([_]*Connection{ b.d.client(), b.d.server() }) |c| {
            try testing.expect(c.ack_ask.peer_takes);
            try testing.expectEqual(@as(u32, 25_000), c.ack_ask.delay_us);
            try testing.expect(!c.ack_ask.asked() and !c.ack_ask.owed);
            try testing.expectEqual(@as(u16, 1), c.recovery.received.eliciting_most);
            try testing.expectEqual(@as(u16, 1), c.recovery.received.reordering);
            try testing.expectEqual(@as(u64, 25 * ms), c.recovery.received.max_delay);
        }
    }
    // Turned off at the client: the server knows, and a server that would ask asks nothing.
    {
        var b: Bench = try .connected(deaf, asking);
        defer b.deinit();
        try testing.expect(!b.d.server().ack_ask.peer_takes);
        try testing.expect(b.d.client().ack_ask.peer_takes);
        const id = try unit.request(b.d, 10);
        try b.d.settle();
        _ = try b.d.server().write(id, &@as([4096]u8, @splat('a')));
        try b.d.wait(100 * ms);
        try testing.expect(!b.d.server().ack_ask.asked());
    }
    // An end whose acknowledgements wait 2 ms at the most says 2 ms, not the 5 it was configured with: the peer
    // would refuse the parameter. What it then takes is held to what it said.
    {
        var short = unit.plain;
        short.config.max_ack_delay_ms = 2;
        short.config.ack_frequency.min_ack_delay_us = 5000;
        var b: Bench = try .connected(unit.plain, short);
        defer b.deinit();
        try testing.expectEqual(@as(?u32, 2000), ack_frequency.least(b.d.server()));
        try testing.expectEqual(@as(u32, 2000), b.d.client().ack_ask.delay_us);
        try b.d.attack(0, &.{request(0, 4, 2000, 1)}, .{});
        try testing.expectEqual(@as(?quic.TransportError, null), b.d.fault(1));
        try b.d.attack(0, &.{request(1, 4, 1999, 1)}, .{});
        try testing.expectEqual(@as(?quic.TransportError, .protocol_violation), b.d.fault(1));
    }
}

test "ack frequency: an end that did not say min_ack_delay knows neither frame" {
    for ([_]frame.Frame{ request(0, 2, 25_000, 1), .immediate_ack }) |f| {
        for ([_]u1{ 0, 1 }) |from| {
            var b: Bench = try .connected(if (from == 1) deaf else unit.plain, if (from == 0) deaf else unit.plain);
            defer b.deinit();
            try b.d.attack(from, &.{f}, .{});
            try testing.expectEqual(@as(?quic.TransportError, .frame_encoding_error), b.d.fault(from ^ 1));
            try b.d.wait(0);
            // The frame is named.
            try testing.expectEqual(@as(frame.Kind, f).wireType(), b.d.ends[from].c.closed.peer.frame_type);
        }
    }
}

test "ack frequency: a peer's frame changes how its packets are acknowledged, the newest one only" {
    var b: Bench = try .connected(unit.plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const t = &s.recovery.received;
    const glitches = s.stats.glitches;

    try d.attack(0, &.{request(3, 10, 5000, 3)}, .{});
    try testing.expectEqual(@as(u16, 10), t.eliciting_most);
    try testing.expectEqual(@as(u64, 5 * ms), t.max_delay);
    try testing.expectEqual(@as(u16, 3), t.reordering);
    try testing.expectEqual(@as(u62, 4), s.ack_asked_end);

    // One that was overtaken, and the same one again: nothing changes, and each is counted as useless.
    try d.attack(0, &.{request(2, 1, 25_000, 1)}, .{});
    try d.attack(0, &.{request(3, 1, 25_000, 1)}, .{});
    try testing.expectEqual(@as(u16, 10), t.eliciting_most);
    try testing.expectEqual(@as(u64, 5 * ms), t.max_delay);
    try testing.expectEqual(@as(u62, 4), s.ack_asked_end);
    try testing.expectEqual(glitches + 2, s.stats.glitches);

    // The next one, with the least and the most a delay may be, and numbers no counter here holds.
    try d.attack(0, &.{request(4, 0, 1000, 0)}, .{});
    try testing.expectEqual(@as(u16, 0), t.eliciting_most);
    try testing.expectEqual(@as(u64, 1 * ms), t.max_delay);
    try testing.expectEqual(@as(u16, 0), t.reordering);
    try d.attack(0, &.{request(1 << 40, 1 << 61, 16_383_999, 65_536)}, .{});
    try testing.expectEqual(@as(u16, 65535), t.eliciting_most);
    try testing.expectEqual(@as(u64, 16_383_999_000), t.max_delay);
    try testing.expectEqual(@as(u16, 65535), t.reordering);
    try testing.expectEqual(@as(u62, (1 << 40) + 1), s.ack_asked_end);
    try testing.expectEqual(@as(?quic.TransportError, null), d.fault(1));
    try testing.expectEqual(glitches + 2, s.stats.glitches);

    // The largest sequence number there is does not wrap.
    try d.attack(0, &.{request(std.math.maxInt(u62), 2, 25_000, 1)}, .{});
    try testing.expectEqual(@as(u16, 2), t.eliciting_most);
    try testing.expectEqual(@as(u62, std.math.maxInt(u62)), s.ack_asked_end);
}

test "ack frequency: a delay below what we said, or one no max_ack_delay may be, is a protocol violation" {
    for ([_]struct { us: u62, bad: bool }{
        .{ .us = 999, .bad = true },
        .{ .us = 0, .bad = true },
        .{ .us = 1000, .bad = false },
        .{ .us = 16_383_999, .bad = false },
        .{ .us = 16_384_000, .bad = true },
        .{ .us = std.math.maxInt(u62), .bad = true },
    }) |c| {
        errdefer std.debug.print("{d} us\n", .{c.us});
        var b: Bench = try .connected(unit.plain, null);
        defer b.deinit();
        // An old sequence number does not excuse it: the frame is checked before it is ignored.
        try b.d.attack(0, &.{request(5, 2, 25_000, 1)}, .{});
        try b.d.attack(0, &.{request(1, 2, c.us, 1)}, .{});
        try testing.expectEqual(@as(?quic.TransportError, if (c.bad) .protocol_violation else null), b.d.fault(1));
        if (!c.bad) continue;
        try b.d.wait(0);
        try testing.expectEqual(@as(u62, frame.ack_frequency_type), b.d.client().closed.peer.frame_type);
    }
}

test "ack frequency: IMMEDIATE_ACK is answered at once by an end that would wait" {
    var b: Bench = try .connected(unit.plain, null);
    defer b.deinit();
    const d = b.d;
    try d.attack(0, &.{request(0, 10, 25_000, 0)}, .{});
    try testing.expect(!d.server().recovery.ackDue(.application));
    try d.attack(0, &.{.ping}, .{});
    try testing.expect(!d.server().recovery.ackDue(.application));
    try d.attack(0, &.{.immediate_ack}, .{});
    try testing.expect(d.server().recovery.ackDue(.application));
    try testing.expectEqual(@as(usize, 1), try d.send(1));
    try testing.expect(!d.server().recovery.ackDue(.application));
}

test "acknowledgeNow: what waits for its delay leaves with the next transmit, and nothing is sent for nothing" {
    var b: Bench = try .connected(unit.plain, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    // Nothing waits: no datagram.
    s.acknowledgeNow();
    try testing.expectEqual(@as(usize, 0), try d.send(1));
    // One packet of the client that asks for an ACK: it would wait 25 ms.
    try d.attack(0, &.{.ping}, .{});
    try testing.expect(!s.recovery.ackDue(.application));
    try testing.expectEqual(@as(usize, 0), try d.send(1));
    try testing.expectEqual(@as(?u64, d.now + 25 * ms), s.nextTimeout());
    s.acknowledgeNow();
    try testing.expect(s.recovery.ackDue(.application));
    try testing.expectEqual(@as(usize, 1), try d.send(1));
    // Sent: the timer of the ACK is gone, and a second call finds nothing.
    try testing.expect(s.nextTimeout().? > d.now + 25 * ms);
    s.acknowledgeNow();
    try testing.expectEqual(@as(usize, 0), try d.send(1));
    try testing.expectEqual(@as(?quic.TransportError, null), d.fault(1));
}

/// What has left the server reaches the client one datagram at a time, and after each the client sends what it
/// has to. Returns the datagrams of the client, which the server gets at the end.
fn trickle(d: *Duo) !usize {
    const all = try d.queue[0].toOwnedSlice(d.gpa);
    defer d.gpa.free(all);
    var answers: usize = 0;
    for (all) |x| {
        defer d.gpa.free(x.bytes);
        d.hit(0, x.bytes);
        answers += try d.send(0);
    }
    try d.deliver(1);
    return answers;
}

const Download = struct { datagrams: usize, answers: usize };

/// The server sends `total` octets on a stream the client asked on; a millisecond passes between two windows.
fn download(d: *Duo, total: usize) !Download {
    const id = try unit.request(d, 10);
    try d.settle();
    const chunk: [4096]u8 = @splat('a');
    var written: usize = 0;
    var read: usize = 0;
    var out: Download = .{ .datagrams = 0, .answers = 0 };
    var rounds: usize = 0;
    while (read < total) : (rounds += 1) {
        if (rounds > 100_000) return error.DownloadDoesNotEnd;
        while (written < total) {
            const n = d.server().write(id, chunk[0..@min(chunk.len, total - written)]) catch break;
            if (n == 0) break;
            written += n;
        }
        out.datagrams += try d.send(1);
        out.answers += try trickle(d);
        while (d.client().peek(id)) |r| {
            if (r.bytes.len == 0) break;
            read += r.bytes.len;
            d.client().consume(id, r.bytes.len);
        } else |_| {}
        d.now += 1 * ms;
        for (&d.ends) |*e| if (e.c.nextTimeout()) |t| if (t <= d.now) e.c.handleTimeout(d.now);
    }
    return out;
}

test "ack frequency: a server that asks gets a fraction of the acknowledgements for the same download" {
    const total = 2 << 20;
    var plain: Bench = try .connected(unit.plain, null);
    defer plain.deinit();
    const before = try download(plain.d, total);
    try testing.expect(!plain.d.server().ack_ask.asked());

    var b: Bench = try .connected(unit.plain, asking);
    defer b.deinit();
    const after = try download(b.d, total);
    const s = b.d.server();
    const t = &b.d.client().recovery.received;
    if (testkit.getEnv("QUIC_RECOVERY_STATS") != null) std.debug.print(
        "ack frequency, 2 MiB down: {d} datagrams and {d} answers without, {d} and {d} with it; {d} frames, the last asked {d} packets\n",
        .{ before.datagrams, before.answers, after.datagrams, after.answers, s.ack_ask.next, s.ack_ask.last.packets },
    );
    // RFC 9000: every second packet.
    try testing.expect(before.answers * 2 >= before.datagrams - before.datagrams / 10);
    // The window grows without a loss, so what is asked reaches the most that was allowed, in more than one step,
    // and the client does what the newest frame said.
    try testing.expectEqual(@as(u16, 10), s.ack_ask.last.packets);
    try testing.expectEqual(@as(u16, 3), s.ack_ask.last.reordering);
    try testing.expect(s.ack_ask.next >= 3);
    try testing.expectEqual(@as(u62, s.ack_ask.next), b.d.client().ack_asked_end);
    try testing.expectEqual(@as(u16, 10), t.eliciting_most);
    try testing.expectEqual(@as(u16, 3), t.reordering);
    try testing.expectEqual(@as(u64, 25 * ms), t.max_delay);
    try testing.expect(!s.ack_ask.owed and !s.ack_ask.in_flight);
    // Under a quarter (205 of 905): one in eleven at the end, more while the window is small.
    try testing.expect(after.answers * 4 < before.answers);
    // The same data in no more datagrams, or little more.
    try testing.expect(after.datagrams <= before.datagrams + before.datagrams / 20);
    // The client asked for nothing, so the server acknowledges as before.
    try testing.expect(!b.d.client().ack_ask.asked());
    try testing.expectEqual(@as(u16, 1), s.recovery.received.eliciting_most);
}

test "ack frequency: one frame at a time and one a round trip; a lost one goes again with the next number" {
    var b: Bench = try .connected(unit.plain, asking);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const a = &s.ack_ask;
    // The handshake's last acknowledgements have asked for the distance already.
    try testing.expectEqual(@as(u32, 1), a.next);
    try testing.expectEqual(Ask{ .packets = 1, .reordering = 3 }, a.last);
    try testing.expect(!a.in_flight and !a.owed);
    try testing.expectEqual(@as(u62, 1), d.client().ack_asked_end);
    try testing.expectEqual(@as(u16, 3), d.client().recovery.received.reordering);

    // Loss detection waits longer: worth a frame, but not within a round trip of the last one.
    s.recovery.current.reorder = 9;
    s.recovery.current.rtt.smoothed = 40 * ms;
    a.sent_at = d.now;
    d.now += 39 * ms;
    s.now = d.now;
    ack_frequency.review(s);
    try testing.expect(!a.owed);
    d.now += 1 * ms;
    s.now = d.now;
    ack_frequency.review(s);
    try testing.expect(a.owed);
    // The frame leaves, and is lost: nothing else is asked while it is under way.
    try testing.expectEqual(@as(usize, 1), try d.send(1));
    try testing.expect(a.in_flight and !a.owed);
    try testing.expectEqual(@as(u32, 2), a.next);
    try testing.expectEqual(@as(u16, 9), a.last.reordering);
    d.lose(0);
    s.recovery.current.reorder = 20;
    d.now += 100 * ms;
    s.now = d.now;
    ack_frequency.review(s);
    try testing.expect(!a.owed);
    try testing.expectEqual(@as(u62, 1), d.client().ack_asked_end);
    // The probe timeout repeats it with the number after it and what is wanted by now. Its second probe repeats
    // what the first one held, as it does with every frame: one number more. The acknowledgement of the newest
    // ends the wait.
    try d.wait(2000 * ms);
    try testing.expectEqual(@as(u32, 4), a.next);
    try testing.expectEqual(@as(u16, 20), a.last.reordering);
    try testing.expect(!a.in_flight and !a.owed);
    try testing.expectEqual(@as(u62, 4), d.client().ack_asked_end);
    try testing.expectEqual(@as(u16, 20), d.client().recovery.received.reordering);
}

test "ack frequency: once we asked, a probe says IMMEDIATE_ACK and is answered without the delay" {
    for ([_]bool{ false, true }) |asks| {
        var b: Bench = try .connected(unit.plain, if (asks) asking else unit.plain);
        defer b.deinit();
        const d = b.d;
        try testing.expectEqual(asks, d.server().ack_ask.asked());
        // The client waits for ten packets or a gap of three: told by a frame made for the server, so that the
        // two cases differ in nothing but whether the server itself ever asked.
        try d.attack(1, &.{request(50, 10, 25_000, 3)}, .{});
        const id = try unit.request(d, 10);
        try d.settle();
        // One packet of the server is lost; its probe timeout sends what it held again.
        _ = try d.server().write(id, &@as([500]u8, @splat('a')));
        try testing.expectEqual(@as(usize, 1), try d.send(1));
        d.lose(0);
        var probes: usize = 0;
        while (probes == 0) {
            d.now = @max(d.now, d.server().nextTimeout() orelse return error.NoTimer);
            d.server().handleTimeout(d.now);
            probes = try d.send(1);
        }
        try testing.expect(probes <= 2);
        try d.deliver(0);
        // Two ack-eliciting packets at the most and a gap of one: the client would wait. IMMEDIATE_ACK in the
        // probe of a server that asked does not let it.
        const t = &d.client().recovery.received;
        try testing.expectEqual(@as(u16, 10), t.eliciting_most);
        try testing.expectEqual(asks, d.client().recovery.ackDue(.application));
        try d.wait(1000 * ms);
        try testing.expect(!d.server().isOver() and !d.client().isOver());
    }
}
