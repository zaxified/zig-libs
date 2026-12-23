// SPDX-License-Identifier: MIT

//! The parts under `recovery` against simple models: the sent-packet table against a list, the
//! received ranges against a bit per number, the pacer against its rate, the cube root against
//! its definition.

const std = @import("std");
const testing = std.testing;
const ack_tracker = @import("ack_tracker.zig");
const congestion = @import("congestion.zig");
const cubic = @import("congestion_cubic.zig");
const frame = @import("frame.zig");
const recovery_path = @import("recovery_path.zig");
const Pacer = @import("pacer.zig").Pacer;
const SentPackets = @import("sent_packets.zig").SentPackets;
const AckTracker = ack_tracker.AckTrackerOf(ack_tracker.early_window, 32);
const Range = frame.Range;
const ms = std.time.ns_per_ms;

const Table = SentPackets(u64);

fn entry(pn: u62) Table.Entry {
    return .{ .pn = pn, .time_sent = pn, .record = pn, .size = 1, .flags = .{ .ack_eliciting = true, .in_flight = true } };
}

fn tableTrace(gpa: std.mem.Allocator, seed: u64, steps: usize) !void {
    var prng: std.Random.DefaultPrng = .init(seed);
    const rand = prng.random();
    var t: Table = .empty;
    defer t.deinit(gpa);
    var model: std.ArrayList(Table.Entry) = .empty;
    defer model.deinit(testing.allocator);
    var next: u62 = rand.int(u8);
    var most: usize = 0;
    for (0..steps) |step| {
        // Long phases of growth and of decline, so that the ring wraps, grows and shrinks.
        const growing = (step / 300) % 2 == 0;
        if (rand.uintLessThan(u8, 10) < @as(u8, if (growing) 8 else 2)) {
            try t.reserve(gpa);
            t.push(entry(next));
            try model.append(testing.allocator, entry(next));
            next += 1 + if (rand.uintLessThan(u8, 8) == 0) rand.uintLessThan(u62, 1 << 20) else 0;
        } else if (model.items.len > 0) {
            const i = if (rand.boolean()) 0 else rand.uintLessThan(usize, model.items.len);
            t.at(i).flags.settled = true;
            model.items[i].flags.settled = true;
            t.popSettled();
            while (model.items.len > 0 and model.items[0].flags.settled) _ = model.orderedRemove(0);
            t.trim(gpa);
        }
        most = @max(most, t.ring.len);
        try testing.expectEqual(model.items.len, t.len);
        try testing.expect(t.ring.len == 0 or std.math.isPowerOfTwo(t.ring.len));
        if (step % 16 == 0) {
            for (model.items, 0..) |e, i| try testing.expectEqualDeep(e, t.at(i).*);
        }
        const probe: u62 = if (model.items.len > 0 and rand.boolean())
            model.items[rand.uintLessThan(usize, model.items.len)].pn +| rand.uintLessThan(u62, 3) -| 1
        else
            rand.uintLessThan(u62, next + 10);
        var want: usize = 0;
        while (want < model.items.len and model.items[want].pn < probe) want += 1;
        try testing.expectEqual(want, t.lowerBound(probe));
    }
    try testing.expect(most >= 128);
    // Everything settled: back to the smallest ring.
    for (0..t.len) |i| t.at(i).flags.settled = true;
    t.popSettled();
    t.trim(gpa);
    try testing.expectEqual(@as(usize, 0), t.len);
    try testing.expectEqual(Table.min_capacity, t.ring.len);
}

test "sent-packet table against a list" {
    for (0..20) |seed| try tableTrace(testing.allocator, seed, 1500);
}

test "sent-packet table: every allocation failing in turn" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(gpa: std.mem.Allocator) !void {
            var t: Table = .empty;
            defer t.deinit(gpa);
            for (0..200) |i| {
                try t.reserve(gpa);
                t.push(entry(@intCast(i)));
            }
            for (0..190) |i| t.at(i).flags.settled = true;
            t.popSettled();
            // A failed shrink keeps the ring: not an error, so it is said here.
            const before = t.ring.len;
            t.trim(gpa);
            try testing.expectEqual(@as(usize, 10), t.len);
            for (0..10) |i| try testing.expectEqual(@as(u62, @intCast(190 + i)), t.at(i).pn);
            if (t.ring.len == before) return error.OutOfMemory;
        }
    }.run, .{});
}

test "sent-packet table: it shrinks at an eighth and not before" {
    const gpa = testing.allocator;
    var t: Table = .empty;
    defer t.deinit(gpa);
    for (0..256) |i| {
        try t.reserve(gpa);
        t.push(entry(@intCast(i)));
    }
    try testing.expectEqual(@as(usize, 256), t.ring.len);
    for (0..223) |i| t.at(i).flags.settled = true;
    t.popSettled();
    t.trim(gpa);
    try testing.expectEqual(@as(usize, 256), t.ring.len);
    t.at(0).flags.settled = true;
    t.popSettled();
    t.trim(gpa);
    try testing.expectEqual(@as(usize, 64), t.ring.len);
    try testing.expectEqual(@as(usize, 32), t.len);
}

// ── Received packets ────────────────────────────────────────────────────────

fn expectRanges(t: anytype, want: []const [2]u62) !void {
    var it = t.ranges();
    for (want) |w| try testing.expectEqual(Range{ .smallest = w[0], .largest = w[1] }, it.next().?);
    try testing.expectEqual(null, it.next());
}

test "received numbers against a bit per number" {
    for (0..60) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const rand = prng.random();
        var t: AckTracker = .init(25 * ms);
        var seen: [4000]bool = @splat(false);
        // Half of them never look back further than is remembered.
        const spread: usize = if (seed % 2 == 0) 40 else 600;
        var ordered: usize = 0;
        var newest: usize = 0;
        var old: usize = 0;
        for (0..1500) |step| {
            ordered += if (rand.uintLessThan(u8, 100) == 0) rand.uintLessThan(usize, 400) else @intFromBool(rand.uintLessThan(u8, 4) != 0);
            const pn = @min(seen.len - 1, ordered + rand.uintLessThan(usize, spread));
            const bottom = t.bottom();
            const verdict = t.received(step, @intCast(pn), rand.boolean(), .ect0);
            // The last 256, or up to 63 fewer.
            try testing.expect(bottom <= newest -| 192 and bottom + 256 > newest);
            const want: ack_tracker.Reception = if (pn < bottom) .too_old else if (seen[pn]) .duplicate else .new;
            try testing.expectEqual(want, verdict);
            old += @intFromBool(verdict == .too_old);
            if (verdict != .new) continue;
            seen[pn] = true;
            newest = @max(newest, pn);
            // The ranges say what was seen, whole and in order.
            var it = t.ranges();
            var n: usize = newest + 1;
            while (it.next()) |r| {
                while (n > r.largest + 1) : (n -= 1) try testing.expect(!seen[n - 1]);
                while (n > r.smallest) : (n -= 1) try testing.expect(seen[n - 1]);
            }
            while (n > t.bottom()) : (n -= 1) try testing.expect(!seen[n - 1]);
        }
        try testing.expect((old > 0) == (spread == 600) or spread == 40);
    }
}

test "received numbers: a step forward forgets what falls out, a jump everything" {
    var t: AckTracker = .init(0);
    for (0..256) |pn| try testing.expectEqual(.new, t.received(0, @intCast(pn), false, .not_ect));
    try expectRanges(&t, &.{.{ 0, 255 }});
    try testing.expectEqual(.duplicate, t.check(0));
    try testing.expectEqual(.new, t.received(0, 256, false, .not_ect));
    try expectRanges(&t, &.{.{ 64, 256 }});
    try testing.expectEqual(.too_old, t.received(0, 63, false, .not_ect));
    try testing.expectEqual(.duplicate, t.received(0, 64, false, .not_ect));
    try testing.expectEqual(.new, t.check(257));
    // Word 7 is the last that leaves one of the old ones, number 256 itself.
    try testing.expectEqual(.new, t.received(0, 7 * 64 + 63, false, .not_ect));
    try expectRanges(&t, &.{ .{ 511, 511 }, .{ 256, 256 } });
    try testing.expectEqual(.new, t.received(0, 1 << 50, false, .not_ect));
    try expectRanges(&t, &.{.{ 1 << 50, 1 << 50 }});
    try testing.expectEqual(.new, t.received(0, (1 << 50) - 192, false, .not_ect));
    try testing.expectEqual(.too_old, t.received(0, (1 << 50) - 193, false, .not_ect));
}

test "received numbers: both ends of the number space" {
    var t: AckTracker = .init(0);
    const top = std.math.maxInt(u62);
    for ([_]u62{ 1, 0, top, top - 1, top - 3 }) |pn| {
        try testing.expectEqual(.new, t.received(0, pn, true, .ce));
        try testing.expectEqual(.duplicate, t.received(0, pn, true, .ce));
    }
    try expectRanges(&t, &.{ .{ top - 1, top }, .{ top - 3, top - 3 } });
    try testing.expectEqual(.too_old, t.check(0));
    try testing.expectEqual(@as(u62, 5), t.ce);
    var buf: [100]u8 = undefined;
    _ = t.write(std.math.maxInt(u64), 0, &buf).?;
    const p = try frame.parse(&buf);
    try testing.expectEqual(@as(u62, std.math.maxInt(u64) / 1000), p.frame.ack.delay);
    try testing.expectEqual(@as(u62, 5), p.frame.ack.ecn.?.ce);
}

test "when an ACK is due" {
    const Step = struct { pn: u62, eliciting: bool = true, ecn: @import("types.zig").Ecn = .not_ect, due: bool };
    const Case = struct { delay: u64 = 25 * ms, steps: []const Step };
    for ([_]Case{
        // Every second one.
        .{ .steps = &.{ .{ .pn = 0, .due = false }, .{ .pn = 1, .due = true }, .{ .pn = 2, .due = false }, .{ .pn = 3, .due = true } } },
        // Nothing answers packets that elicit nothing.
        .{ .steps = &.{ .{ .pn = 0, .eliciting = false, .due = false }, .{ .pn = 5, .eliciting = false, .ecn = .ce, .due = false }, .{ .pn = 3, .eliciting = false, .due = false } } },
        // Packets without anything to elicit do not count, and do not make a gap.
        .{ .steps = &.{ .{ .pn = 0, .due = false }, .{ .pn = 1, .eliciting = false, .due = false }, .{ .pn = 2, .due = true } } },
        .{ .steps = &.{ .{ .pn = 0, .eliciting = false, .due = false }, .{ .pn = 1, .due = false } } },
        // A gap, the packet that fills it, and quiet after that.
        .{ .steps = &.{ .{ .pn = 0, .due = false }, .{ .pn = 2, .due = true }, .{ .pn = 1, .due = true }, .{ .pn = 3, .due = false } } },
        .{ .steps = &.{ .{ .pn = 0, .due = false }, .{ .pn = 2, .due = true }, .{ .pn = 3, .due = false } } },
        // The first packet is not number 0.
        .{ .steps = &.{.{ .pn = 1, .due = true }} },
        .{ .steps = &.{.{ .pn = 0, .ecn = .ce, .due = true }} },
        .{ .steps = &.{.{ .pn = 0, .ecn = .ect0, .due = false }} },
        // Initial and Handshake.
        .{ .delay = 0, .steps = &.{.{ .pn = 0, .due = true }} },
    }, 0..) |c, n| {
        var t: AckTracker = .init(c.delay);
        var buf: [64]u8 = undefined;
        errdefer std.debug.print("case {d}\n", .{n});
        for (c.steps) |s| {
            try testing.expectEqual(.new, t.received(7, s.pn, s.eliciting, s.ecn));
            try testing.expectEqual(s.due, t.isDue());
            if (s.due) {
                try testing.expectEqual(null, t.timeout());
                _ = t.write(7, 3, &buf).?;
            }
        }
    }
}

test "a delayed ACK keeps the time of the first packet, and is reported with its delay" {
    var t: AckTracker = .init(25 * ms);
    try testing.expectEqual(null, t.write(0, 3, &.{}));
    _ = t.received(100 * ms, 0, false, .not_ect);
    try testing.expect(t.pending);
    try testing.expectEqual(null, t.timeout());
    _ = t.received(101 * ms, 1, true, .not_ect);
    try testing.expectEqual(@as(?u64, 126 * ms), t.timeout());
    try testing.expect(!t.expire(126 * ms - 1));
    try testing.expect(t.expire(126 * ms));
    try testing.expect(t.isDue());
    try testing.expect(!t.expire(126 * ms));
    var buf: [64]u8 = undefined;
    // An older one does not change whose delay is reported.
    _ = t.received(130 * ms, 3, true, .not_ect);
    _ = t.received(131 * ms, 2, true, .not_ect);
    const w = t.write(138 * ms, 3, &buf).?;
    try testing.expectEqual(@as(u62, 3), w.largest);
    const p = try frame.parse(buf[0..w.len]);
    try testing.expectEqual(@as(u62, 1000), p.frame.ack.delay);
    try testing.expectEqual(null, p.frame.ack.ecn);
    try testing.expect(!t.isDue() and !t.pending);
}

test "an ACK frame drops the oldest ranges when room is short" {
    var t: AckTracker = .init(0);
    for (0..32) |i| _ = t.received(0, @intCast(10_000 + 5 * i), true, .ect0);
    var buf: [600]u8 = undefined;
    const whole = t.write(0, 3, &buf).?;
    var shorter: usize = 0;
    for (0..whole.len) |room| {
        t.pending = true;
        const w = t.write(0, 3, buf[0..room]) orelse {
            // Not a word was written, so it is still to be done.
            try testing.expect(t.pending);
            continue;
        };
        shorter += 1;
        const p = try frame.parse(buf[0..w.len]);
        try testing.expectEqual(@as(u62, 10_155), p.frame.ack.largest);
        try testing.expectEqual(@as(u62, 32), p.frame.ack.ecn.?.ect0);
        var it = p.frame.ack.ranges();
        var kept = t.ranges();
        var n: usize = 0;
        while (it.next()) |r| : (n += 1) try testing.expectEqual(kept.next().?, r);
        try testing.expect(n < 32);
        // No more was left out than had to be.
        try testing.expect(w.len + 2 > room or n == 31);
    }
    try testing.expect(shorter > 50);
}

test "what the peer knows is not reported again, unless something new turns up there" {
    var t: AckTracker = .init(0);
    var buf: [600]u8 = undefined;
    for ([_]u62{ 0, 2, 4, 6 }) |pn| _ = t.received(0, pn, true, .not_ect);
    const count = struct {
        fn ranges(tr: *AckTracker, b: []u8) !usize {
            const w = tr.write(0, 3, b).?;
            const p = try frame.parse(b[0..w.len]);
            var it = p.frame.ack.ranges();
            var n: usize = 0;
            while (it.next()) |_| n += 1;
            return n;
        }
    }.ranges;
    try testing.expectEqual(@as(usize, 4), try count(&t, &buf));
    t.onAckAcked(4);
    try testing.expectEqual(@as(usize, 1), try count(&t, &buf));
    t.onAckAcked(2);
    try testing.expectEqual(@as(?u62, 4), t.known);
    t.onAckAcked(6);
    // The highest is always in the frame.
    try testing.expectEqual(@as(usize, 1), try count(&t, &buf));
    // A straggler between them.
    _ = t.received(0, 3, true, .not_ect);
    try testing.expectEqual(@as(usize, 2), try count(&t, &buf));
    try testing.expectEqual(.duplicate, t.received(0, 0, true, .not_ect));
    _ = t.received(0, 1, true, .not_ect);
    try expectRanges(&t, &.{ .{ 6, 6 }, .{ 0, 4 } });
    t = .init(0);
    t.known = 0;
    _ = t.received(0, 0, true, .not_ect);
    try testing.expectEqual(null, t.known);
    // Nothing beyond what was received can have been acknowledged.
    t.onAckAcked(99);
    try testing.expectEqual(@as(?u62, 0), t.known);
    var none: AckTracker = .init(0);
    none.onAckAcked(99);
    try testing.expectEqual(null, none.known);
}

test "more ranges than are reported: the highest, and the one a straggler joined" {
    var t: ack_tracker.AckTrackerOf(ack_tracker.window, ack_tracker.max_reported) = .init(0);
    var buf: [600]u8 = undefined;
    for (0..100) |i| _ = t.received(0, @intCast(10 * i), true, .not_ect);
    const Report = struct {
        n: usize = 0,
        last: Range = undefined,
        fn of(b: []const u8) !@This() {
            const p = try frame.parse(b);
            var r: @This() = .{};
            var it = p.frame.ack.ranges();
            while (it.next()) |x| : (r.n += 1) r.last = x;
            return r;
        }
    };
    var w = t.write(0, 3, &buf).?;
    var got: Report = try .of(buf[0..w.len]);
    try testing.expectEqual(@as(usize, 32), got.n);
    try testing.expectEqual(Range{ .smallest = 680, .largest = 680 }, got.last);
    // 301 joins the range of 300, the 70th.
    try testing.expectEqual(.new, t.received(0, 301, true, .not_ect));
    try testing.expectEqual(.duplicate, t.received(0, 301, true, .not_ect));
    w = t.write(0, 3, &buf).?;
    got = try .of(buf[0..w.len]);
    try testing.expectEqual(@as(usize, 32), got.n);
    try testing.expectEqual(Range{ .smallest = 300, .largest = 301 }, got.last);
    // The rest of the range had its report: 299 stands for itself.
    _ = t.received(0, 299, true, .not_ect);
    w = t.write(0, 3, &buf).?;
    got = try .of(buf[0..w.len]);
    try testing.expectEqual(Range{ .smallest = 299, .largest = 299 }, got.last);
    // Once.
    w = t.write(0, 3, &buf).?;
    got = try .of(buf[0..w.len]);
    try testing.expectEqual(@as(u62, 680), got.last.largest);
    // Most of it known to the peer: the straggler brings back what lies above it.
    t.onAckAcked(990);
    _ = t.received(0, 955, true, .not_ect);
    w = t.write(0, 3, &buf).?;
    got = try .of(buf[0..w.len]);
    try testing.expectEqual(Range{ .smallest = 955, .largest = 955 }, got.last);
    try testing.expectEqual(@as(usize, 5), got.n);
}

// ── Round trip, pacer ───────────────────────────────────────────────────────

test "RTT arithmetic holds at the ends of the type" {
    const top = std.math.maxInt(u64);
    var r: recovery_path.Rtt = .init(top);
    try testing.expectEqual(@as(u64, top), r.probeTimeout());
    try testing.expectEqual(@as(u64, top), r.lossDelay());
    r.update(0, 0, 0);
    try testing.expectEqual(@as(u64, 1), r.smoothed);
    try testing.expectEqual(@as(u64, ms), r.lossDelay());
    for ([_]u64{ top, 0, top, top, 5, 0 }) |v| {
        r.update(0, v, top);
        r.update(0, v, 0);
        try testing.expect(r.smoothed >= 1 and r.min <= r.latest);
    }
    var a: recovery_path.Rtt = .init(1);
    a.update(0, top, 0);
    a.update(0, top, 0);
    try testing.expectEqual(@as(u64, top), a.smoothed);
    try testing.expectEqual(@as(u64, top / 2 / 4 * 3 + 3 * (top / 2 % 4) / 4), a.variance);
}

/// Octets a sender with endless data gets out in `span`, asking only when it is told to.
fn paced(p: *Pacer, from: u64, span: u64, size: u16, waits: *usize, longest: *u64) u64 {
    var now = from;
    var sent: u64 = 0;
    var burst: u64 = 0;
    while (now < from + span) switch (p.check(now, size)) {
        .octets => |n| {
            std.debug.assert(n >= size);
            p.spend(now, size);
            sent += size;
            burst += size;
            longest.* = @max(longest.*, burst);
        },
        .wait_until => |t| {
            std.debug.assert(t > now);
            waits.* += 1;
            now = t;
            burst = 0;
        },
    };
    return sent;
}

test "pacer: the rate is kept, in bursts of at most 10 datagrams or 64 KiB" {
    const Case = struct { window: u64, rtt: u64, slow: bool = false, want: u64, burst: u64 };
    for ([_]Case{
        // 1.25 windows per round trip.
        .{ .window = 120_000, .rtt = 100 * ms, .want = 1_500_000, .burst = 12_000 },
        .{ .window = 120_000, .rtt = 100 * ms, .slow = true, .want = 2_400_000, .burst = 12_000 },
        .{ .window = 2_400, .rtt = 1000 * ms, .want = 3_000, .burst = 12_000 },
        // 1 Gbit/s: a millisecond is 125 kB, a burst one GSO send.
        .{ .window = 1_250_000, .rtt = 10 * ms, .want = 156_250_000, .burst = 65_536 },
        .{ .window = 1 << 32, .rtt = 1, .want = 0, .burst = 65_536 },
    }) |c| {
        var p: Pacer = .init(1200);
        p.update(0, c.window, c.rtt, c.slow, 1200);
        var waits: usize = 0;
        var longest: u64 = 0;
        if (c.want == 0) {
            // Faster than anything: only the bucket limits.
            p.spend(0, 65_536);
            try testing.expect(p.check(1, 1200) == .octets);
            continue;
        }
        const sent = paced(&p, 0, 10 * std.time.ns_per_s, 1200, &waits, &longest);
        const want = c.want * 10 + c.burst;
        try testing.expect(sent + want / 200 + 2400 >= want and sent <= want + 1200);
        try testing.expect(longest <= c.burst + 1200);
        // In batches: a wake-up is worth a millisecond, as far as the bucket goes.
        const batch = std.math.clamp(c.want / 1000, 1200, c.burst);
        try testing.expect(waits <= sent / @max(1200, batch - 1200) + 2);
    }
}

test "pacer: time standing still or going back gives nothing, a long pause one bucket" {
    var p: Pacer = .init(1200);
    p.update(1000, 120_000, 100 * ms, false, 1200);
    p.spend(1000, 12_000);
    const t = p.check(1000, 1200).wait_until;
    try testing.expectEqual(t, p.check(1000, 1200).wait_until);
    try testing.expect(p.check(0, 1200) == .wait_until);
    // It says when a millisecond's worth is there; one datagram, 0.8 ms, is enough if asked before.
    try testing.expect(t > 1000 + ms - 1000 and t <= 1000 + ms);
    try testing.expect(p.check(1000 + 799_000, 1200) == .wait_until);
    try testing.expect(p.check(t, 1200) == .octets);
    try testing.expectEqual(@as(u64, 12_000), p.check(std.math.maxInt(u64) - 1, 1200).octets);
    // More than there is: empty, no debt.
    p.spend(std.math.maxInt(u64) - 1, 1 << 40);
    try testing.expectEqual(@as(u64, 0), p.tokens);
    p.update(0, 2400, std.math.maxInt(u64), false, 1200);
    try testing.expectEqual(@as(u64, 1), p.rate);
    try testing.expectEqual(Pacer.Verdict{ .wait_until = std.math.maxInt(u64) }, p.check(std.math.maxInt(u64) - 1, 1200));
}

// ── Windows ─────────────────────────────────────────────────────────────────

test "windows of RFC 9002 7.2" {
    try testing.expectEqual(@as(u64, 12_000), congestion.initialWindow(1200));
    try testing.expectEqual(@as(u64, 14_720), congestion.initialWindow(1472));
    try testing.expectEqual(@as(u64, 14_720), congestion.initialWindow(1500));
    try testing.expectEqual(@as(u64, 18_000), congestion.initialWindow(9000));
    try testing.expectEqual(@as(u64, 131_070), congestion.initialWindow(65535));
    try testing.expectEqual(@as(u64, 2400), congestion.minimumWindow(1200));
}

test "cube root: never above, never a whole unit below" {
    const top = std.math.maxInt(u64);
    for ([_]u64{ 0, 1, 7, 8, 9, 26, 27, 1 << 30, (1 << 30) - 1, 1 << 63, top }) |n| try expectRoot(n);
    var prng: std.Random.DefaultPrng = .init(1);
    for (0..20_000) |i| try expectRoot(prng.random().int(u64) >> @intCast(i % 64));
}

fn expectRoot(n: u64) !void {
    const y: u128 = cubic.cubeRoot(n);
    try testing.expect(y * y * y <= n);
    try testing.expect((y + 1) * (y + 1) * (y + 1) > n);
}

fn acked(now: u64, octets: u64) congestion.Acked {
    return .{ .now = now, .octets = octets, .sent = now, .newest_sent = now, .last_sent = now, .rtt = null, .smoothed_rtt = 50 * ms, .idle = false, .max_datagram = 1200 };
}

test "NewReno: slow start by octets, then one datagram per window, half at a loss" {
    var c: congestion.Controller = .init(.new_reno, 1200);
    c.onAcked(&acked(0, 5000));
    try testing.expectEqual(@as(u64, 17_000), c.window());
    c.onCongestion(1200);
    try testing.expectEqual(@as(u64, 8500), c.window());
    try testing.expect(!c.inSlowStart());
    // A window's worth in small pieces adds one datagram, nothing lost to rounding.
    for (0..85) |_| c.onAcked(&acked(0, 100));
    try testing.expect(c.window() >= 8500 + 1100 and c.window() <= 8500 + 1200);
    c.onPersistentCongestion(1200);
    try testing.expectEqual(@as(u64, 2400), c.window());
    // Slow start up to the threshold and the rest beyond it.
    c.onAcked(&acked(0, 6100 + 8500));
    try testing.expectEqual(@as(u64, 8500 + 1200), c.window());
    for (0..10) |_| c.onCongestion(1200);
    try testing.expectEqual(@as(u64, 2400), c.window());
}

test "windows stop at 4 GiB, with every argument at its end" {
    for ([_]congestion.Algorithm{ .new_reno, .cubic }) |algorithm| {
        for ([_]u16{ 1200, 65535 }) |size| {
            var c: congestion.Controller = .init(algorithm, size);
            var now: u64 = 0;
            var peak: u64 = 0;
            for (0..200) |i| {
                var a = acked(now, std.math.maxInt(u64));
                a.max_datagram = size;
                a.smoothed_rtt = std.math.maxInt(u64);
                a.rtt = if (i % 2 == 0) std.math.maxInt(u64) else 0;
                a.sent = if (i % 3 == 0) std.math.maxInt(u64) else 0;
                a.idle = i % 7 == 0;
                c.onAcked(&a);
                a.octets = 0;
                c.onAcked(&a);
                try testing.expect(c.window() <= congestion.max_window);
                peak = @max(peak, c.window());
                if (i % 50 == 20) c.onCongestion(size);
                if (i % 50 == 40) c.onPersistentCongestion(size);
                now +|= @as(u64, 1) << @intCast(i % 64);
            }
            try testing.expectEqual(congestion.max_window, peak);
        }
    }
}
