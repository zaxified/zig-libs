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
const rigmod = @import("sim/rig.zig");
const netmod = @import("sim/net.zig");
const Duo = @import("sim/duo.zig").Duo;
const Rig = rigmod.Rig(real.Subject, real.Subject);
const World = real.World;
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

/// The congestion window of `c` holds so many datagrams from now on, until the controller moves it.
fn window(c: *Connection, packets: u64) void {
    c.recovery.path().congestion.cubic.window = packets * c.max_datagram;
}

/// An ACK of `c` has just left, as far as it can tell: the packet that comes next does not come after a long
/// silence, which alone would have it acknowledged at once for a peer that asked (§6.1 of the draft, with a test
/// of its own).
fn spoke(d: *Duo, c: *Connection) void {
    if (c.recovery.ack_silent_from != 0) c.recovery.ack_silent_from = d.now;
}

/// The server's window holds 64 datagrams: it asks for 4 packets and the path's distance, the client has
/// the frame and the server its acknowledgement.
fn asked(d: *Duo) !void {
    const s = d.server();
    window(s, 64);
    s.now = d.now;
    ack_frequency.review(s);
    try testing.expect(s.ack_ask.owed);
    try d.wait(100 * ms);
    try testing.expectEqual(Ask{ .packets = 4, .reordering = 3, .delay_us = 25_000 }, s.ack_ask.last);
    try testing.expect(s.ack_ask.asked() and !s.ack_ask.in_flight and !s.ack_ask.owed);
    try testing.expectEqual(@as(u16, 4), d.client().recovery.received.eliciting_most);
    try testing.expectEqual(@as(u16, 3), d.client().recovery.received.reordering);
}

test "ack frequency: what is asked for a window, and when it is worth another frame" {
    // A sixteenth of the packets a window holds, up to the most that was allowed, with the path's distance. A
    // window under 32 packets: what RFC 9000 does, the distance too.
    try testing.expectEqual(@as(comptime_int, 16), ack_frequency.acks_per_window);
    try testing.expectEqual(Ask{}, ack_frequency.wanted(10, 12_000, 1200, 3));
    try testing.expectEqual(Ask{}, ack_frequency.wanted(10, 38_399, 1200, 3));
    try testing.expectEqual(Ask{ .packets = 2, .reordering = 3 }, ack_frequency.wanted(10, 38_400, 1200, 3));
    try testing.expectEqual(Ask{ .packets = 9, .reordering = 3 }, ack_frequency.wanted(10, 191_999, 1200, 3));
    try testing.expectEqual(Ask{ .packets = 10, .reordering = 3 }, ack_frequency.wanted(10, 192_000, 1200, 3));
    try testing.expectEqual(Ask{ .packets = 10, .reordering = 128 }, ack_frequency.wanted(10, 1 << 40, 1200, 128));
    try testing.expectEqual(Ask{ .packets = 5, .reordering = 3 }, ack_frequency.wanted(10, 192_000, 2400, 3));
    try testing.expectEqual(Ask{ .packets = 2, .reordering = 7 }, ack_frequency.wanted(2, 1 << 40, 1200, 7));
    // One packet is what RFC 9000 allows already, and no packets is nothing to ask: the distance stays 1.
    try testing.expectEqual(Ask{}, ack_frequency.wanted(1, 1 << 40, 1200, 7));
    try testing.expectEqual(Ask{}, ack_frequency.wanted(0, 1 << 40, 1200, 7));
    try testing.expectEqual(Ask{}, ack_frequency.wanted(10, 100, 1200, 3));
    try testing.expectEqual(Ask{ .packets = 65535, .reordering = 3 }, ack_frequency.wanted(65535, 1 << 40, 1200, 3));

    const Case = struct { now: Ask, last: Ask, differs: bool };
    for ([_]Case{
        // The first frame, and the way back to what RFC 9000 does.
        .{ .now = .{ .packets = 2, .reordering = 3 }, .last = .{}, .differs = true },
        .{ .now = .{}, .last = .{ .packets = 2, .reordering = 3 }, .differs = true },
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
        const s = b.d.server();
        window(s, 64);
        s.now = b.d.now;
        ack_frequency.review(s);
        try testing.expect(!s.ack_ask.owed);
        try b.d.wait(100 * ms);
        try testing.expect(!s.ack_ask.asked());
    }
    // An end that was not told to ask does not, whatever its window and its peer.
    {
        var b: Bench = try .connected(unit.plain, null);
        defer b.deinit();
        const s = b.d.server();
        window(s, 1000);
        s.now = b.d.now;
        ack_frequency.review(s);
        try testing.expect(!s.ack_ask.owed);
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
    try testing.expectEqual(@as(u64, 4), s.ack_asked_end);

    // One that was overtaken, and the same one again: nothing changes, and each is counted as useless.
    try d.attack(0, &.{request(2, 1, 25_000, 1)}, .{});
    try d.attack(0, &.{request(3, 1, 25_000, 1)}, .{});
    try testing.expectEqual(@as(u16, 10), t.eliciting_most);
    try testing.expectEqual(@as(u64, 5 * ms), t.max_delay);
    try testing.expectEqual(@as(u64, 4), s.ack_asked_end);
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
    try testing.expectEqual(@as(u64, (1 << 40) + 1), s.ack_asked_end);
    try testing.expectEqual(@as(?quic.TransportError, null), d.fault(1));
    try testing.expectEqual(glitches + 2, s.stats.glitches);

    // The largest sequence number there is counts as seen like any other: the same one again changes nothing.
    try d.attack(0, &.{request(std.math.maxInt(u62), 2, 25_000, 1)}, .{});
    try testing.expectEqual(@as(u16, 2), t.eliciting_most);
    try testing.expectEqual(@as(u64, 1 << 62), s.ack_asked_end);
    try d.attack(0, &.{request(std.math.maxInt(u62), 500, 25_000, 1)}, .{});
    try testing.expectEqual(@as(u16, 2), t.eliciting_most);
    try testing.expectEqual(glitches + 3, s.stats.glitches);
    try testing.expectEqual(@as(?quic.TransportError, null), d.fault(1));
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
    spoke(d, d.server());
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
    // The window grows without a loss, so what is asked grows with it, in more than one step and to within a
    // quarter of the most that was allowed (a step smaller than that is not worth a frame), and the client
    // does what the newest frame said.
    try testing.expect(s.ack_ask.last.packets >= 8 and s.ack_ask.last.packets <= 10);
    try testing.expectEqual(@as(u16, 3), s.ack_ask.last.reordering);
    try testing.expect(s.ack_ask.next >= 2);
    try testing.expectEqual(@as(u64, s.ack_ask.next), b.d.client().ack_asked_end);
    try testing.expectEqual(s.ack_ask.last.packets, t.eliciting_most);
    try testing.expectEqual(@as(u16, 3), t.reordering);
    try testing.expectEqual(@as(u64, 25 * ms), t.max_delay);
    try testing.expect(!s.ack_ask.owed and !s.ack_ask.in_flight);
    // Under a third (236 of 905): one in nine at the end, every second packet while the window is small.
    try testing.expect(after.answers * 3 < before.answers);
    // The same data in no more datagrams, or little more.
    try testing.expect(after.datagrams <= before.datagrams + before.datagrams / 20);
    // The client asked for nothing, so the server acknowledges as before.
    try testing.expect(!b.d.client().ack_ask.asked());
    try testing.expectEqual(@as(u16, 1), s.recovery.received.eliciting_most);
}

test "ack frequency: 8 MiB through a bottleneck take no longer, and the client sends a fraction of the datagrams" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const client: Setup = .{ .world = w };
    // 10 Mbit/s towards the client and 40 ms there and back: 42 packets in flight fill the link.
    for ([_]u32{ 42, 10 }) |queue| {
        var took: [2]u64 = undefined;
        var answers: [2]u64 = undefined;
        for ([_]u16{ 0, 10 }, 0..) |ask, i| {
            const profile: netmod.Profile = .{
                .name = "bottleneck",
                .up = .{ .delay_us = 20_000 },
                .down = .{ .delay_us = 20_000, .rate = 1_250_000, .queue_limit = queue },
            };
            const server: Setup = .{ .world = w, .config = .{ .max_datagram = 1200, .ack_frequency = .{ .ask_packets = ask } } };
            w.now_ms += 1000;
            var res = try Rig.expectClean(testing.allocator, .{
                .profile = &profile,
                .workload = .{ .up = 100, .down = 8 << 20 },
                .alloc_bound = 16 << 20,
                .events_max = 20_000_000,
                .client_ctx = &client,
                .server_ctx = &server,
            });
            defer res.deinit(testing.allocator);
            try testing.expectEqual(@as(u64, 8 << 20), res.read[0]);
            took[i] = res.time_us;
            answers[i] = res.net.sent[0];
        }
        const said = "ack frequency, 8 MiB through 10 Mbit/s, queue of {d}: {d} ms and {d} datagrams of the client without, {d} ms and {d} with it\n";
        if (testkit.getEnv("QUIC_RECOVERY_STATS") != null) std.debug.print(said, .{ queue, took[0] / 1000, answers[0], took[1] / 1000, answers[1] });
        errdefer std.debug.print(said, .{ queue, took[0] / 1000, answers[0], took[1] / 1000, answers[1] });
        // Within a twentieth of the time.
        try testing.expect(took[1] <= took[0] + took[0] / 20);
        try testing.expect(answers[1] * 3 <= answers[0] * 2);
    }
}

test "ack frequency: one frame at a time and one a round trip; a lost one goes again with the next number" {
    var b: Bench = try .connected(unit.plain, asking);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const a = &s.ack_ask;
    // A window of ten packets: nothing was asked, and nothing is.
    try testing.expectEqual(@as(u32, 0), a.next);
    try testing.expectEqual(Ask{ .delay_us = 25_000 }, a.last);
    s.now = d.now;
    ack_frequency.review(s);
    try testing.expect(!a.in_flight and !a.owed);
    try testing.expectEqual(@as(u64, 0), d.client().ack_asked_end);
    try testing.expectEqual(@as(u16, 1), d.client().recovery.received.reordering);
    // One of 64 packets is worth the first frame.
    const before = d.now;
    try asked(d);
    try testing.expectEqual(@as(u32, 1), a.next);
    try testing.expectEqual(@as(u64, 1), d.client().ack_asked_end);

    // Loss detection waits longer: worth a frame, but not within a round trip of the last one. That one left
    // at `before` or later, so a round trip of this length is not over yet, and is in as much time again.
    window(s, 64);
    s.recovery.current.reorder = 9;
    const trip = d.now - before + 1 * ms;
    s.recovery.current.rtt.smoothed = trip;
    s.now = d.now;
    ack_frequency.review(s);
    try testing.expect(!a.owed);
    d.now += trip;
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
    try testing.expectEqual(@as(u64, 1), d.client().ack_asked_end);
    // The probe timeout repeats it with the number after it and what is wanted by now. A second probe repeats
    // what the first one held, as it does with every frame: one number more.
    var probes: usize = 0;
    while (probes == 0) {
        d.now = @max(d.now, s.nextTimeout() orelse return error.NoTimer);
        s.handleTimeout(d.now);
        probes = try d.send(1);
    }
    try testing.expect(probes <= 2);
    try testing.expectEqual(@as(u32, 2) + @as(u32, @intCast(probes)), a.next);
    try testing.expectEqual(@as(u16, 20), a.last.reordering);
    try testing.expect(a.in_flight and !a.owed);
    // What becomes of a packet with an older frame changes nothing: the newest one is still under way.
    ack_frequency.acked(s, a.next - 1);
    try testing.expect(a.in_flight and !a.owed);
    ack_frequency.lost(s, a.next - 1);
    try testing.expect(a.in_flight and !a.owed);
    try d.deliver(0);
    try testing.expectEqual(@as(u64, a.next), d.client().ack_asked_end);
    try testing.expectEqual(@as(u16, 20), d.client().recovery.received.reordering);
    // The acknowledgement of the newest one ends the wait.
    try d.wait(100 * ms);
    try testing.expect(!a.in_flight);
}

test "ack frequency: once we asked, a probe says IMMEDIATE_ACK and is answered without the delay" {
    for ([_]bool{ false, true }) |asks| {
        var b: Bench = try .connected(unit.plain, if (asks) asking else unit.plain);
        defer b.deinit();
        const d = b.d;
        if (asks) try asked(d);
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
        spoke(d, d.client());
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

test "ack frequency: once we asked, the probe for a larger datagram says IMMEDIATE_ACK" {
    for ([_]bool{ false, true }) |asks| {
        errdefer std.debug.print("asks: {}\n", .{asks});
        var wide: Setup = if (asks) asking else unit.plain;
        wide.config.max_datagram = 1452;
        var b: Bench = try .connected(.{ .world = undefined, .config = .{ .max_datagram = 1452 } }, wide);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        const c = d.client();
        if (asks) try asked(d);
        try d.attack(1, &.{request(50, 10, 25_000, 3)}, .{});
        // Much to say, taken four datagrams at a time: data first, far from the ten the client waits for.
        d.segments = 4;
        const id = try unit.request(d, 10);
        try d.settle();
        try d.wait(100 * ms);
        const chunk: [4096]u8 = @splat('a');
        for (0..8) |_| _ = try s.write(id, &chunk);
        var t = s.transmit(d.now, &d.out, 4).?;
        try testing.expect(t.segment_size == 1200 and s.stats.mtu_probes == 0);
        try put(d, t);
        spoke(d, c);
        try d.deliver(0);
        try testing.expect(!c.recovery.ackDue(.application));
        // Then the probe, which nothing follows that would bring its acknowledgement.
        t = s.transmit(d.now, &d.out, 4).?;
        try testing.expect(t.len == 1452 and s.stats.mtu_probes == 1);
        try put(d, t);
        try d.deliver(0);
        try testing.expectEqual(asks, c.recovery.ackDue(.application));
        try testing.expectEqual(@as(?quic.TransportError, null), d.fault(0));
    }
}

/// What the server gave by hand goes on its way.
fn put(d: *Duo, t: quic.connection.Transmit) !void {
    var at: usize = 0;
    while (at < t.len) : (at += t.segment_size) {
        const bytes = try d.gpa.dupe(u8, d.out[at..@min(t.len, at + t.segment_size)]);
        errdefer d.gpa.free(bytes);
        try d.queue[0].append(d.gpa, .{ .bytes = bytes, .ecn = t.ecn, .outside = t.remote });
    }
}

test "ack frequency: once we asked, a PING that goes alone is an IMMEDIATE_ACK" {
    for ([_]bool{ false, true }) |asks| {
        var b: Bench = try .connected(unit.plain, if (asks) asking else unit.plain);
        defer b.deinit();
        const d = b.d;
        if (asks) try asked(d);
        try d.attack(1, &.{request(50, 10, 25_000, 3)}, .{});
        const s = d.server();
        const id = try unit.request(d, 10);
        try d.settle();
        try d.wait(100 * ms);
        // One packet of data, which waits for more: the first since an acknowledgement came.
        _ = try s.write(id, &@as([100]u8, @splat('a')));
        try testing.expectEqual(@as(usize, 1), try d.send(1));
        try testing.expectEqual(@as(u8, @intFromBool(asks)), s.ack_ask.unasked);
        // A sign of life is asked for: one packet with nothing else in it. What it asks for covers the packet
        // before it, so the count begins again.
        s.expectAnswer(d.now, 1000 * ms);
        try testing.expectEqual(@as(usize, 1), try d.send(1));
        try testing.expectEqual(@as(u8, 0), s.ack_ask.unasked);
        spoke(d, d.client());
        try d.deliver(0);
        try testing.expectEqual(asks, d.client().recovery.ackDue(.application));
        try testing.expectEqual(@as(?quic.TransportError, null), d.fault(0));
    }
}

test "ack frequency: the last packet of what there is to send says IMMEDIATE_ACK, where RFC 9000 would have had an ACK by then" {
    for ([_]bool{ false, true }) |asks| {
        errdefer std.debug.print("asks: {}\n", .{asks});
        var b: Bench = try .connected(unit.plain, if (asks) asking else unit.plain);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        const c = d.client();
        if (asks) try asked(d);
        try d.attack(1, &.{request(50, 10, 25_000, 3)}, .{});
        const id = try unit.request(d, 10);
        try d.settle();
        try d.wait(100 * ms);
        try testing.expect(!c.recovery.ackDue(.application));

        // Three packets, far from the ten the client waits for: the third says it.
        try testing.expectEqual(@as(u8, 0), s.ack_ask.unasked);
        _ = try s.write(id, &@as([3000]u8, @splat('a')));
        try testing.expectEqual(@as(usize, 3), try d.send(1));
        // Said once, by the last: one that said it earlier would leave a count behind.
        try testing.expectEqual(@as(u8, 0), s.ack_ask.unasked);
        spoke(d, c);
        try d.deliver(0);
        try testing.expectEqual(asks, c.recovery.ackDue(.application));
        try d.wait(100 * ms);
        try testing.expectEqual(@as(u8, 0), s.ack_ask.unasked);

        // One packet alone waits, as it does by RFC 9000; the next one alone is the second, and does not.
        _ = try s.write(id, &@as([100]u8, @splat('b')));
        try testing.expectEqual(@as(usize, 1), try d.send(1));
        spoke(d, c);
        try d.deliver(0);
        try testing.expect(!c.recovery.ackDue(.application));
        try testing.expectEqual(@as(u8, @intFromBool(asks)), s.ack_ask.unasked);
        _ = try s.write(id, &@as([100]u8, @splat('c')));
        try testing.expectEqual(@as(usize, 1), try d.send(1));
        try d.deliver(0);
        try testing.expectEqual(asks, c.recovery.ackDue(.application));
        try testing.expectEqual(@as(u8, 0), s.ack_ask.unasked);
        try d.wait(100 * ms);

        // An ACK that goes alone is no packet of a flight: it says nothing, and is not counted as one.
        _ = try s.write(id, &@as([100]u8, @splat('d')));
        try testing.expectEqual(@as(usize, 1), try d.send(1));
        spoke(d, c);
        try d.deliver(0);
        c.expectAnswer(d.now, 1000 * ms);
        try testing.expectEqual(@as(usize, 1), try d.send(0));
        try d.deliver(1);
        const count = s.ack_ask.unasked;
        s.acknowledgeNow();
        try testing.expectEqual(@as(usize, 1), try d.send(1));
        try testing.expectEqual(count, s.ack_ask.unasked);
        try d.deliver(0);
        try testing.expect(!c.recovery.ackDue(.application));
        try testing.expectEqual(@as(?quic.TransportError, null), d.fault(0));
    }
}

test "ack frequency: a packet with room left is no end while more waits that did not fit" {
    var mine = asking;
    mine.config.datagrams = .{ .max_frame_size = 1200 };
    var b: Bench = try .connected(.{ .world = undefined, .config = .{ .max_datagram = 1200, .datagrams = .{ .max_frame_size = 1200 } } }, mine);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try asked(d);
    try d.attack(1, &.{request(50, 10, 25_000, 3)}, .{});
    try testing.expectEqual(@as(u8, 0), s.ack_ask.unasked);
    // Three datagrams, each more than half a packet: a packet holds one, and the third is the end.
    const one: [700]u8 = @splat('d');
    for (0..3) |_| try s.sendDatagram(&one);
    try testing.expectEqual(@as(usize, 3), try d.send(1));
    try testing.expectEqual(@as(u8, 0), s.ack_ask.unasked);
    try d.deliver(0);
    try testing.expect(d.client().recovery.ackDue(.application));
    try testing.expectEqual(@as(?quic.TransportError, null), d.fault(0));
}

test "ack frequency: a window that became small asks back what RFC 9000 does, and the flight's end says nothing more" {
    var b: Bench = try .connected(unit.plain, asking);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try asked(d);
    window(s, 20);
    s.recovery.current.rtt.smoothed = 1 * ms;
    s.now = d.now;
    ack_frequency.review(s);
    try testing.expect(s.ack_ask.owed);
    try d.wait(100 * ms);
    try testing.expectEqual(Ask{ .delay_us = 25_000 }, s.ack_ask.last);
    try testing.expectEqual(@as(u16, 1), d.client().recovery.received.eliciting_most);
    try testing.expectEqual(@as(u16, 1), d.client().recovery.received.reordering);
    // Asked once is asked: a probe still says IMMEDIATE_ACK. The end of a flight does not count packets any more.
    try testing.expect(s.ack_ask.asked());
    try testing.expect(!ack_frequency.atFlightEnd(s, true));
    try testing.expect(!ack_frequency.atFlightEnd(s, true));
    try testing.expectEqual(@as(u8, 0), s.ack_ask.unasked);
}

test "ack frequency: the delay asked is a quarter of the round trip within what the peer said, and half of it more or less is worth a frame" {
    try testing.expectEqual(@as(comptime_int, 4), ack_frequency.delay_divisor);
    const Case = struct { trip: u64, low: u32, high: u32, want: u32 };
    for ([_]Case{
        .{ .trip = 40 * ms, .low = 1000, .high = 25_000, .want = 10_000 },
        .{ .trip = 8 * ms, .low = 1000, .high = 25_000, .want = 2000 },
        // Microseconds, rounded down.
        .{ .trip = 4 * ms + 7999, .low = 1000, .high = 25_000, .want = 1001 },
        // Never less than the peer can wait, never more than it said it does.
        .{ .trip = 4 * ms, .low = 1000, .high = 25_000, .want = 1000 },
        .{ .trip = 1 * ms, .low = 1000, .high = 25_000, .want = 1000 },
        .{ .trip = 0, .low = 1000, .high = 25_000, .want = 1000 },
        .{ .trip = 0, .low = 0, .high = 25_000, .want = 0 },
        .{ .trip = 100 * ms, .low = 1000, .high = 25_000, .want = 25_000 },
        .{ .trip = 100 * ms + 4000, .low = 1000, .high = 25_000, .want = 25_000 },
        .{ .trip = std.math.maxInt(u64), .low = 1000, .high = 16_383_000, .want = 16_383_000 },
        // A peer whose least is its most, and one that said more than its most (`parse` refuses that one).
        .{ .trip = 8 * ms, .low = 5000, .high = 5000, .want = 5000 },
        .{ .trip = 8 * ms, .low = 30_000, .high = 25_000, .want = 25_000 },
    }, 0..) |c, n| {
        errdefer std.debug.print("case {d}\n", .{n});
        try testing.expectEqual(c.want, ack_frequency.delayWanted(c.trip, c.low, c.high));
    }

    const Step = struct { now: u32, last: u32, differs: bool };
    for ([_]Step{
        .{ .now = 25_000, .last = 25_000, .differs = false },
        // Half of the last one, more or less.
        .{ .now = 12_500, .last = 25_000, .differs = true },
        .{ .now = 12_501, .last = 25_000, .differs = false },
        .{ .now = 37_499, .last = 25_000, .differs = false },
        .{ .now = 37_500, .last = 25_000, .differs = true },
        .{ .now = 1499, .last = 1000, .differs = false },
        .{ .now = 1500, .last = 1000, .differs = true },
        .{ .now = 500, .last = 1000, .differs = true },
        .{ .now = 501, .last = 1000, .differs = false },
        // Every step from next to nothing, and none where nothing moved.
        .{ .now = 2, .last = 1, .differs = true },
        .{ .now = 1, .last = 0, .differs = true },
        .{ .now = 0, .last = 0, .differs = false },
    }, 0..) |c, n| {
        errdefer std.debug.print("step {d}\n", .{n});
        const now: Ask = .{ .packets = 4, .reordering = 3, .delay_us = c.now };
        const last: Ask = .{ .packets = 4, .reordering = 3, .delay_us = c.last };
        try testing.expectEqual(c.differs, ack_frequency.differs(now, last));
    }
}

/// An end that asks its peer for a delay that fits the path, and for nothing else.
const hasty: Setup = .{ .world = undefined, .config = .{ .max_datagram = 1200, .ack_frequency = .{ .ask_delay = true } } };

/// The server's probe timeout fires until something has left; returns how many datagrams.
fn probed(d: *Duo) !usize {
    const s = d.server();
    while (true) {
        d.now = @max(d.now, s.nextTimeout() orelse return error.NoTimer);
        s.handleTimeout(d.now);
        const n = try d.send(1);
        if (n != 0) return n;
    }
}

test "ack frequency: an end told to asks for a delay that fits the path, and its probe timeout counts with the longest the peer may use" {
    var b: Bench = try .connected(unit.plain, hasty);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const c = d.client();
    const a = &s.ack_ask;
    const t = &c.recovery.received;
    try d.wait(100 * ms);
    // The bench's path takes no time: the least the client said it can wait, a millisecond, and the packets
    // and the gaps as RFC 9000 has them. The client has the frame and the server its acknowledgement.
    try testing.expectEqual(Ask{ .delay_us = 1000 }, a.last);
    try testing.expect(a.asked() and !a.in_flight and !a.owed);
    try testing.expectEqual(@as(u64, 1 * ms), t.max_delay);
    try testing.expectEqual(@as(u16, 1), t.eliciting_most);
    try testing.expectEqual(@as(u16, 1), t.reordering);
    // The probe timeout is shorter by what the client no longer waits.
    try testing.expectEqual(@as(u64, 1 * ms), s.recovery.peer_ack_delay);
    try testing.expectEqual(s.recovery.current.rtt.probeTimeout() + 1 * ms, s.recovery.probeTimeout());
    // The client was not told to ask: the server acknowledges as it said it would, and the client counts with that.
    try testing.expect(!c.ack_ask.asked());
    try testing.expectEqual(@as(u64, 25 * ms), s.recovery.received.max_delay);
    try testing.expectEqual(@as(u64, 25 * ms), c.recovery.peer_ack_delay);

    // The path becomes a long one: 80 ms there and back are worth 20. From the moment the frame leaves the
    // probe timeout counts with it (§7 of the draft).
    s.recovery.current.rtt.smoothed = 80 * ms;
    s.now = d.now;
    ack_frequency.review(s);
    try testing.expect(a.owed);
    try testing.expectEqual(@as(usize, 1), try d.send(1));
    try testing.expectEqual(Ask{ .delay_us = 20_000 }, a.last);
    try testing.expect(a.in_flight and !a.owed);
    try testing.expectEqual(@as(u64, 20 * ms), s.recovery.peer_ack_delay);
    try testing.expectEqual(s.recovery.current.rtt.probeTimeout() + 20 * ms, s.recovery.probeTimeout());
    // The frame is lost, and by the time it goes again the path is half as long: 10 ms are asked. The lost
    // frame may arrive yet, so the longer delay still counts.
    d.lose(0);
    try testing.expectEqual(@as(u64, 1 * ms), t.max_delay);
    s.recovery.current.rtt.smoothed = 40 * ms;
    try testing.expect(try probed(d) <= 2);
    try testing.expectEqual(Ask{ .delay_us = 10_000 }, a.last);
    try testing.expect(a.in_flight);
    try testing.expectEqual(@as(u64, 20 * ms), s.recovery.peer_ack_delay);
    // The client has the newest, which voids the older ones there; its acknowledgement settles the delay.
    spoke(d, c);
    try d.deliver(0);
    try testing.expectEqual(@as(u64, 10 * ms), t.max_delay);
    try testing.expectEqual(@as(u64, 20 * ms), s.recovery.peer_ack_delay);
    try d.wait(50 * ms);
    try testing.expect(!a.in_flight and !a.owed);
    try testing.expectEqual(@as(u64, 10 * ms), s.recovery.peer_ack_delay);

    // A shorter delay that is under way does not count before the peer has it: the timeout must not fire
    // while the peer still waits as long as before.
    s.recovery.current.rtt.smoothed = 8 * ms;
    d.now += 40 * ms;
    s.now = d.now;
    ack_frequency.review(s);
    try testing.expect(a.owed);
    try testing.expectEqual(@as(usize, 1), try d.send(1));
    try testing.expectEqual(Ask{ .delay_us = 2000 }, a.last);
    try testing.expectEqual(@as(u64, 10 * ms), s.recovery.peer_ack_delay);
    // The frame comes after a silence of the client's, which answers at once (§6.1).
    try d.deliver(0);
    try testing.expectEqual(@as(u64, 2 * ms), t.max_delay);
    try testing.expect(c.recovery.ackDue(.application));
    try testing.expectEqual(@as(u64, 10 * ms), s.recovery.peer_ack_delay);
    try d.settle();
    try testing.expect(!a.in_flight);
    try testing.expectEqual(@as(u64, 2 * ms), s.recovery.peer_ack_delay);

    // A path nobody has measured yet, as after a move: what the peer said at the handshake is asked back.
    s.recovery.current.rtt.first_sample = null;
    s.recovery.current.rtt.smoothed = 8 * ms;
    d.now += 40 * ms;
    s.now = d.now;
    ack_frequency.review(s);
    try testing.expect(a.owed);
    try testing.expectEqual(@as(usize, 1), try d.send(1));
    try testing.expectEqual(Ask{ .delay_us = 25_000 }, a.last);
    try testing.expectEqual(@as(u64, 25 * ms), s.recovery.peer_ack_delay);
    try testing.expectEqual(@as(?quic.TransportError, null), d.fault(0));
    try testing.expectEqual(@as(?quic.TransportError, null), d.fault(1));
}

test "ack frequency: the lost end of an answer comes again sooner from a server that asked for the delay of a short path, by what the client no longer waits" {
    var took: [2]u64 = undefined;
    for ([_]bool{ false, true }, 0..) |ask, i| {
        var b: Bench = try .connected(unit.plain, if (ask) hasty else unit.plain);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        const c = d.client();
        const id = try unit.request(d, 10);
        try d.wait(100 * ms);
        try testing.expectEqual(@as(u64, if (ask) 1 else 25) * ms, s.recovery.peer_ack_delay);
        // An answer of three packets, the last of which is lost. Nothing comes behind it that would show the
        // gap, so the probe timeout brings it again: the round trip, which the bench's path does not have, its
        // variance or a millisecond, and the delay the client may let an ACK wait.
        _ = try s.write(id, &@as([3000]u8, @splat('a')));
        try testing.expectEqual(@as(usize, 3), try d.send(1));
        const lost = d.queue[0].pop().?;
        d.gpa.free(lost.bytes);
        const from = d.now;
        try d.deliver(0);
        var read: usize = 0;
        while (true) {
            try d.settle();
            while (c.peek(id)) |r| {
                if (r.bytes.len == 0) break;
                read += r.bytes.len;
                c.consume(id, r.bytes.len);
            } else |_| {}
            if (read == 3000) break;
            var next: ?u64 = null;
            for (&d.ends) |*e| if (e.c.nextTimeout()) |t| {
                next = @min(next orelse t, t);
            };
            d.now = @max(d.now, next orelse return error.NoTimer);
            if (d.now - from > 1000 * ms) return error.NeverCame;
            for (&d.ends) |*e| if (e.c.nextTimeout()) |t| if (t <= d.now) e.c.handleTimeout(d.now);
        }
        took[i] = d.now - from;
        try testing.expectEqual(@as(?quic.TransportError, null), d.fault(0));
        try testing.expectEqual(@as(?quic.TransportError, null), d.fault(1));
    }
    const said = "ack frequency, the last of three packets lost on a path that takes no time: it comes again after {d} us without, after {d} us with a delay asked\n";
    if (testkit.getEnv("QUIC_RECOVERY_STATS") != null) std.debug.print(said, .{ took[0] / 1000, took[1] / 1000 });
    errdefer std.debug.print(said, .{ took[0] / 1000, took[1] / 1000 });
    // Sooner by the 24 ms the client no longer waits, and by what its waiting added to the variance of the
    // server's round trip (49.6 ms and 22.0 ms measured).
    try testing.expect(took[0] >= 25 * ms and took[1] >= 1 * ms);
    try testing.expect(took[1] + 24 * ms <= took[0]);
}

test "ack frequency: an end told to ask for fewer acknowledgements only leaves the peer's delay as it said it" {
    var b: Bench = try .connected(unit.plain, asking);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try asked(d);
    // A path as short as the bench's would be worth the least delay, to an end that asks for one.
    try testing.expect(s.recovery.current.rtt.first_sample != null);
    try testing.expect(ack_frequency.delayWanted(s.recovery.current.rtt.smoothed, s.ack_ask.least_us, s.ack_ask.delay_us) < 25_000);
    try testing.expectEqual(@as(u32, 1000), s.ack_ask.least_us);
    try testing.expectEqual(@as(u32, 25_000), s.ack_ask.last.delay_us);
    try testing.expectEqual(@as(u64, 25 * ms), d.client().recovery.received.max_delay);
    try testing.expectEqual(@as(u64, 25 * ms), s.recovery.peer_ack_delay);
}

test "ack frequency: a packet that comes after a silence longer than the round trip is acknowledged at once, for a peer that asked" {
    for ([_]bool{ false, true }) |asks| {
        errdefer std.debug.print("asks: {}\n", .{asks});
        var b: Bench = try .connected(unit.plain, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        const t = &s.recovery.received;
        try testing.expectEqual(@as(u64, 0), s.recovery.ack_silent_from);
        // The frame that asks is no packet after a silence, however long ago the last ACK left: the silence
        // counts from it.
        d.now += 1000 * ms;
        if (asks) try d.attack(0, &.{request(0, 10, 25_000, 3)}, .{});
        try testing.expectEqual(@as(u64, if (asks) d.now else 0), s.recovery.ack_silent_from);
        s.recovery.current.rtt.smoothed = 60 * ms;
        // One packet more, and the acknowledgement of what waits leaves when the delay is over.
        try d.attack(0, &.{.ping}, .{});
        try testing.expect(!s.recovery.ackDue(.application));
        var left = d.now + 25 * ms;
        try d.wait(30 * ms);
        try testing.expect(t.timeout() == null and !s.recovery.ackPending(.application));
        try testing.expectEqual(@as(u64, if (asks) left else 0), s.recovery.ack_silent_from);
        // A round trip later, to the nanosecond, is no long silence yet; the acknowledgement waits again.
        d.now = left + 60 * ms;
        try d.attack(0, &.{.ping}, .{});
        try testing.expect(!s.recovery.ackDue(.application));
        left = d.now + 25 * ms;
        try d.wait(30 * ms);
        try testing.expectEqual(@as(u64, if (asks) left else 0), s.recovery.ack_silent_from);
        // Longer than that is: the client begins anew, and what it sends first is acknowledged at once.
        d.now = left + 60 * ms + 1;
        try d.attack(0, &.{.ping}, .{});
        try testing.expectEqual(asks, s.recovery.ackDue(.application));
        try testing.expectEqual(@as(?quic.TransportError, null), d.fault(1));
    }
}
