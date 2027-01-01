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

/// `sampled`: each entry has a snapshot behind it, which says here whose it is.
fn tableTrace(gpa: std.mem.Allocator, seed: u64, steps: usize, sampled: bool) !void {
    var prng: std.Random.DefaultPrng = .init(seed);
    const rand = prng.random();
    var t: Table = .empty;
    t.sampled = sampled;
    defer t.deinit(gpa);
    var model: std.ArrayList(Table.Entry) = .empty;
    defer model.deinit(testing.allocator);
    var next: u62 = rand.int(u8);
    var most: usize = 0;
    for (0..steps) |step| {
        // Long phases of growth and of decline, so that the ring wraps, grows and shrinks.
        const growing = (step / 300) % 2 == 0;
        if (rand.uintLessThan(u8, 10) < @as(u8, if (growing) 8 else 2)) {
            try t.reserve(gpa, 1);
            t.push(entry(next));
            if (sampled) t.snapshot(t.len - 1).* = .{ .delivered = next, .delivered_at = next + 1, .first_sent = next + 2, .lost = next + 3, .in_flight = @truncate(next), .app_limited = next % 2 == 0 };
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
            for (model.items, 0..) |e, i| {
                try testing.expectEqualDeep(e, t.at(i).*);
                if (!sampled) continue;
                const pn: u64 = e.pn;
                try testing.expectEqual(@import("delivery_rate.zig").Snapshot{ .delivered = pn, .delivered_at = pn + 1, .first_sent = pn + 2, .lost = pn + 3, .in_flight = @truncate(pn), .app_limited = pn % 2 == 0 }, t.snapshot(i).*);
            }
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
    for (0..20) |seed| try tableTrace(testing.allocator, seed, 1500, false);
}

test "sent-packet table with snapshots: each stays with its entry while the ring wraps, grows and shrinks" {
    for (0..20) |seed| try tableTrace(testing.allocator, seed, 1500, true);
}

test "sent-packet table: 32 octets a packet, 72 with a snapshot, in one piece of memory" {
    for ([_]bool{ false, true }) |sampled| {
        var counting: std.testing.FailingAllocator = .init(testing.allocator, .{});
        const gpa = counting.allocator();
        var t: Table = .empty;
        t.sampled = sampled;
        defer t.deinit(gpa);
        for (0..100) |i| {
            try t.reserve(gpa, 1);
            t.push(entry(@intCast(i)));
        }
        try testing.expectEqual(@as(usize, 128), t.ring.len);
        try testing.expectEqual(@as(usize, 128 * @as(usize, if (sampled) 72 else 32)), counting.allocated_bytes - counting.freed_bytes);
        try testing.expectEqual(counting.allocations, counting.deallocations + 1);
        // `deinit` keeps what kind of table it is.
        t.deinit(gpa);
        try testing.expectEqual(sampled, t.sampled);
        try testing.expectEqual(counting.allocated_bytes, counting.freed_bytes);
    }
}

test "sent-packet table: more places than its positions can count are refused before any memory is asked for" {
    // The allocator refuses its first request and remembers that it was asked: a count of the
    // allocations that succeeded would be 0 either way.
    var refusing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    var t: Table = .empty;
    defer t.deinit(refusing.allocator());
    try testing.expectError(error.OutOfMemory, t.reserve(refusing.allocator(), (1 << 31) + 1));
    try testing.expect(!refusing.has_induced_failure);
    try testing.expectEqual(@as(usize, 0), t.ring.len);
}

test "sent-packet table: every allocation failing in turn" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(gpa: std.mem.Allocator) !void {
            var t: Table = .empty;
            defer t.deinit(gpa);
            for (0..200) |i| {
                try t.reserve(gpa, 1);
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
        try t.reserve(gpa, 1);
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
            // A frame now and then: it moves `solid`, which must not change what the bits say.
            var buf: [400]u8 = undefined;
            if (rand.uintLessThan(u8, 4) == 0) _ = t.write(step, 0, &buf).?;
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

test "received numbers: 65,536 in a row and no frame, then a hole" {
    var t: AckTracker = .init(25 * ms);
    // As many as `solid` and `eliciting` cannot count.
    for (0..1 << 16) |pn| try testing.expectEqual(.new, t.received(0, @intCast(pn), true, .not_ect));
    try testing.expectEqual(@as(u16, std.math.maxInt(u16)), t.eliciting);
    try expectRanges(&t, &.{.{ t.bottom(), 65_535 }});
    try testing.expectEqual(.new, t.received(0, 65_537, true, .not_ect));
    var buf: [100]u8 = undefined;
    _ = t.write(0, 0, &buf).?;
    const p = try frame.parse(&buf);
    var it = p.frame.ack.ranges();
    try testing.expectEqual(Range{ .smallest = 65_537, .largest = 65_537 }, it.next().?);
    try testing.expectEqual(Range{ .smallest = t.bottom(), .largest = 65_535 }, it.next().?);
    try testing.expectEqual(null, it.next());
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
        // The older of two arrives second: what comes next is no gap.
        .{ .steps = &.{ .{ .pn = 0, .due = false }, .{ .pn = 5, .due = true }, .{ .pn = 3, .due = true }, .{ .pn = 6, .due = false } } },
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
                t.sent();
            }
        }
    }
}

test "ACK_FREQUENCY: one packet more than the peer asked for is acknowledged at once, and the delay runs from the first" {
    var buf: [64]u8 = undefined;
    for ([_]u16{ 0, 1, 2, 5, 10 }) |most| {
        var t: AckTracker = .init(25 * ms);
        t.ask(most, 25 * ms, 1);
        var pn: u62 = 0;
        for (0..3) |_| {
            for (0..most) |i| {
                try testing.expectEqual(.new, t.received(100 * ms + i * ms, pn, true, .not_ect));
                try testing.expect(!t.isDue());
                // Each packet more leaves the time of the first alone.
                try testing.expectEqual(@as(?u64, 125 * ms), t.timeout());
                pn += 1;
            }
            _ = t.received(100 * ms + @as(u64, most) * ms, pn, true, .not_ect);
            pn += 1;
            try testing.expect(t.isDue());
            try testing.expectEqual(null, t.timeout());
            _ = t.write(120 * ms, 3, &buf).?;
            t.sent();
        }
    }
    // What does not ask for an acknowledgement does not count, and the delay still ends the wait.
    var t: AckTracker = .init(25 * ms);
    t.ask(3, 10 * ms, 1);
    for (0..3) |i| _ = t.received(i * ms, @intCast(i), true, .not_ect);
    for (3..9) |i| _ = t.received(3 * ms, @intCast(i), false, .not_ect);
    try testing.expect(!t.isDue());
    try testing.expectEqual(@as(?u64, 10 * ms), t.timeout());
    try testing.expect(!t.expire(10 * ms - 1) and t.expire(10 * ms) and t.isDue());
}

test "ACK_FREQUENCY: a frame that comes while an acknowledgement waits moves its time, or ends the wait" {
    const Case = struct { most: u16, delay: u64, due: bool, at: ?u64 };
    for ([_]Case{
        // A shorter delay, a longer one, the same.
        .{ .most = 5, .delay = 5 * ms, .due = false, .at = 105 * ms },
        .{ .most = 5, .delay = 40 * ms, .due = false, .at = 140 * ms },
        .{ .most = 5, .delay = 25 * ms, .due = false, .at = 125 * ms },
        // Fewer packets than wait already, exactly as many, and no delay at all.
        .{ .most = 1, .delay = 25 * ms, .due = true, .at = null },
        .{ .most = 2, .delay = 25 * ms, .due = false, .at = 125 * ms },
        .{ .most = 5, .delay = 0, .due = true, .at = null },
    }, 0..) |c, n| {
        errdefer std.debug.print("case {d}\n", .{n});
        var t: AckTracker = .init(25 * ms);
        t.ask(5, 25 * ms, 1);
        _ = t.received(100 * ms, 0, true, .not_ect);
        _ = t.received(101 * ms, 1, true, .not_ect);
        t.ask(c.most, c.delay, 1);
        try testing.expectEqual(c.due, t.isDue());
        try testing.expectEqual(c.at, t.timeout());
        try testing.expectEqual(c.most, t.eliciting_most);
        try testing.expectEqual(c.delay, t.max_delay);
    }
    // With nothing waiting it changes only what the next packets meet, even with no delay at all: an ACK of
    // the peer that comes then is not acknowledged.
    var t: AckTracker = .init(25 * ms);
    t.ask(0, 0, 7);
    try testing.expect(!t.isDue() and t.timeout() == null);
    try testing.expectEqual(@as(u16, 7), t.reordering);
    _ = t.received(0, 0, false, .not_ect);
    try testing.expect(!t.isDue() and t.timeout() == null);
    _ = t.received(0, 1, true, .not_ect);
    try testing.expect(t.isDue());
}

test "ACK_FREQUENCY: a gap is acknowledged when a missing packet is as far behind as the peer said (tables 1 and 2 of the draft)" {
    const Step = struct { pn: u62, due: bool };
    const Case = struct { distance: u16, steps: []const Step };
    for ([_]Case{
        // Table 1, a distance of 3.
        .{ .distance = 3, .steps = &.{
            .{ .pn = 0, .due = false }, .{ .pn = 1, .due = false }, .{ .pn = 3, .due = false }, .{ .pn = 4, .due = false },
            .{ .pn = 5, .due = true },  .{ .pn = 8, .due = false }, .{ .pn = 9, .due = true },  .{ .pn = 10, .due = true },
        } },
        // Table 2, a distance of 5.
        .{ .distance = 5, .steps = &.{
            .{ .pn = 0, .due = false }, .{ .pn = 1, .due = false }, .{ .pn = 3, .due = false }, .{ .pn = 5, .due = false },
            .{ .pn = 6, .due = false }, .{ .pn = 7, .due = true },  .{ .pn = 8, .due = false }, .{ .pn = 9, .due = true },
        } },
        // Each packet that puts a missing one three behind, until none is missing above what the peer was told. Then a
        // late packet the peer still waits for brings nothing, and one it has given up by what it was told is
        // acknowledged at once.
        .{ .distance = 3, .steps = &.{
            .{ .pn = 0, .due = false }, .{ .pn = 4, .due = true },  .{ .pn = 5, .due = true },  .{ .pn = 6, .due = true },
            .{ .pn = 7, .due = false }, .{ .pn = 9, .due = false }, .{ .pn = 8, .due = false }, .{ .pn = 2, .due = true },
            .{ .pn = 1, .due = true },
        } },
        .{ .distance = 3, .steps = &.{
            .{ .pn = 0, .due = false }, .{ .pn = 4, .due = true }, .{ .pn = 9, .due = true }, .{ .pn = 6, .due = true },
        } },
        // 0: no gap is, however wide. 1 is RFC 9000: any gap.
        .{ .distance = 0, .steps = &.{ .{ .pn = 0, .due = false }, .{ .pn = 50, .due = false }, .{ .pn = 20, .due = false }, .{ .pn = 200, .due = false } } },
        .{ .distance = 1, .steps = &.{ .{ .pn = 0, .due = false }, .{ .pn = 2, .due = true }, .{ .pn = 1, .due = true }, .{ .pn = 3, .due = false } } },
        // The first packet is not number 0, and the numbers go on in other words of the window.
        .{ .distance = 2, .steps = &.{
            .{ .pn = 66, .due = true },  .{ .pn = 67, .due = true },   .{ .pn = 68, .due = false },  .{ .pn = 130, .due = true },
            .{ .pn = 131, .due = true }, .{ .pn = 132, .due = false }, .{ .pn = 133, .due = false }, .{ .pn = 200, .due = true },
        } },
    }, 0..) |c, n| {
        errdefer std.debug.print("case {d}\n", .{n});
        var t: AckTracker = .init(25 * ms);
        // So many packets that the count never asks for an acknowledgement.
        t.ask(1000, 25 * ms, c.distance);
        var buf: [64]u8 = undefined;
        for (c.steps) |s| {
            errdefer std.debug.print("packet {d}\n", .{s.pn});
            try testing.expectEqual(.new, t.received(7, s.pn, true, .not_ect));
            try testing.expectEqual(s.due, t.isDue());
            if (s.due) {
                _ = t.write(7, 3, &buf).?;
                t.sent();
            }
        }
    }
    // Stragglers fill a gap at the border of two words of the window: the search for a missing number goes from one
    // word to the next, finds the second straggler's place, and then nothing.
    var t: AckTracker = .init(25 * ms);
    t.ask(1000, 25 * ms, 4);
    for ([_]u62{ 65, 66, 63, 64, 67 }, 0..) |late, i| {
        if (i == 0) for (0..63) |pn| {
            _ = t.received(7, @intCast(pn), true, .not_ect);
        };
        _ = t.received(7, late, true, .not_ect);
        errdefer std.debug.print("packet {d}\n", .{late});
        try testing.expect(!t.isDue());
    }
    // One more gap, as wide as the peer said.
    _ = t.received(7, 72, true, .not_ect);
    try testing.expect(t.isDue());
}

test "ACK_FREQUENCY: where the search for a missing number begins and ends" {
    var buf: [64]u8 = undefined;
    {
        // It begins in the middle of a word, below what the peer was told, and finds the first number of the next.
        var t: AckTracker = .init(25 * ms);
        t.ask(1000, 25 * ms, 3);
        for (0..61) |pn| _ = t.received(7, @intCast(pn), true, .not_ect);
        _ = t.write(7, 3, &buf).?;
        t.sent();
        for ([_]u62{ 61, 62, 63, 65, 66 }) |pn| {
            _ = t.received(7, pn, true, .not_ect);
            try testing.expect(!t.isDue());
        }
        _ = t.received(7, 67, true, .not_ect);
        try testing.expect(t.isDue());
    }
    {
        // It ends at the largest packet that asks for an acknowledgement: what is missing below an ACK of the
        // peer counts when such a packet has come above it.
        var t: AckTracker = .init(25 * ms);
        t.ask(1000, 25 * ms, 3);
        _ = t.received(7, 0, true, .not_ect);
        _ = t.write(7, 3, &buf).?;
        t.sent();
        _ = t.received(7, 5, false, .not_ect);
        _ = t.received(7, 1, true, .not_ect);
        try testing.expect(!t.isDue());
        _ = t.received(7, 6, true, .not_ect);
        try testing.expect(t.isDue());
    }
    {
        // It begins no lower than the window does: the bits below stand for other numbers by now. 298 is missing,
        // one behind, and nothing else.
        var t: AckTracker = .init(25 * ms);
        t.ask(1000, 25 * ms, 3);
        _ = t.received(7, 0, true, .not_ect);
        _ = t.write(7, 3, &buf).?;
        t.sent();
        for (1..298) |pn| _ = t.received(7, @intCast(pn), false, .not_ect);
        _ = t.received(7, 299, true, .not_ect);
        try testing.expect(t.bottom() > 0);
        try testing.expect(!t.isDue());
    }
    {
        // A smaller distance is met by the next packet, and it counts from the largest one, not from itself.
        var t: AckTracker = .init(25 * ms);
        t.ask(1000, 25 * ms, 10);
        for ([_]u62{ 0, 3, 6 }) |pn| _ = t.received(7, pn, true, .not_ect);
        try testing.expect(!t.isDue());
        t.ask(1000, 25 * ms, 3);
        try testing.expect(!t.isDue());
        _ = t.received(7, 2, true, .not_ect);
        try testing.expect(t.isDue());
    }
}

test "ACK_FREQUENCY: of CE marks in a row only the first is acknowledged at once, where the peer asked for fewer acknowledgements" {
    const Ecn = @import("types.zig").Ecn;
    const Step = struct { ecn: Ecn, eliciting: bool = true, due: bool };
    const Case = struct { most: u16, steps: []const Step };
    for ([_]Case{
        // As RFC 9000 has it: every mark.
        .{ .most = 1, .steps = &.{ .{ .ecn = .ce, .due = true }, .{ .ecn = .ce, .due = true }, .{ .ecn = .ce, .due = true } } },
        .{
            .most = 5,
            .steps = &.{
                .{ .ecn = .ect0, .due = false },                        .{ .ecn = .ce, .due = true },  .{ .ecn = .ce, .due = false },                     .{ .ecn = .ce, .due = false },
                .{ .ecn = .ect0, .due = false },                        .{ .ecn = .ce, .due = true },
                // A packet without a mark ends the row whether it asked for an acknowledgement or not.
                 .{ .ecn = .ce, .eliciting = false, .due = false }, .{ .ecn = .ce, .due = false },
                .{ .ecn = .not_ect, .eliciting = false, .due = false }, .{ .ecn = .ce, .due = true },
                // A row that begins on a packet that asks for none: the first one that does has it at once.
                 .{ .ecn = .ect0, .due = false },                   .{ .ecn = .ce, .eliciting = false, .due = false },
                .{ .ecn = .ce, .due = true },                           .{ .ecn = .ce, .due = false },
            },
        },
    }, 0..) |c, n| {
        errdefer std.debug.print("case {d}\n", .{n});
        var t: AckTracker = .init(25 * ms);
        t.ask(c.most, 25 * ms, 1);
        var buf: [64]u8 = undefined;
        for (c.steps, 0..) |s, pn| {
            errdefer std.debug.print("packet {d}\n", .{pn});
            _ = t.received(7, @intCast(pn), s.eliciting, s.ecn);
            try testing.expectEqual(s.due, t.isDue());
            if (s.due) {
                _ = t.write(7, 3, &buf).?;
                t.sent();
            }
        }
    }
}

test "ACK_FREQUENCY: every packet is named in two frames, however many gaps wait and whatever the peer asked" {
    // What is asked, and which numbers come: every second, or two of three (so ranges of two). `frames`: how
    // many ACKs that makes of 600 numbers, where it is the gaps that count.
    const Case = struct { most: u16, reordering: u16, step: u62, frames: ?usize };
    for ([_]Case{
        // Gaps never hurry an ACK, and 200 packets may wait: one frame for 15 packets that did not follow on
        // the one before, not one for every gap.
        .{ .most = 200, .reordering = 0, .step = 2, .frames = 300 / 15 },
        .{ .most = 200, .reordering = 0, .step = 3, .frames = 200 / 15 },
        // A gap hurries one when a number is 128 behind: 64 ranges by then, and from then on each packet
        // puts another number so far behind.
        .{ .most = 200, .reordering = 128, .step = 2, .frames = null },
        // RFC 9000's rule: each gap has its ACK anyway.
        .{ .most = 200, .reordering = 1, .step = 2, .frames = 299 },
    }, 0..) |c, n| {
        errdefer std.debug.print("case {d}\n", .{n});
        var t: AckTracker = .init(25 * ms);
        t.ask(c.most, 25 * ms, c.reordering);
        // How many frames have named each number.
        var named: [600]u8 = @splat(0);
        var frames: usize = 0;
        var buf: [1200]u8 = undefined;
        var pn: u62 = 0;
        while (pn < 600) : (pn += 1) {
            if (pn % c.step == c.step - 1) continue;
            _ = t.received(pn, pn, true, .not_ect);
            if (!t.isDue()) continue;
            const w = t.write(pn, 3, &buf).?;
            t.sent();
            frames += 1;
            const parsed = try frame.parse(buf[0..w.len]);
            var it = parsed.frame.ack.ranges();
            while (it.next()) |r| for (@intCast(r.smallest)..@intCast(r.largest + 1)) |i| {
                named[i] +|= 1;
            };
        }
        // The last frames have named their newest numbers once so far; all before are in two at the least.
        for (named[0..500], 0..) |count, i| {
            errdefer std.debug.print("packet {d}: in {d} frames\n", .{ i, count });
            try testing.expectEqual(i % c.step != c.step - 1, count >= 2);
        }
        if (c.frames) |want| try testing.expectEqual(want, frames);
    }
    // RFC 9000's distance has an ACK for each gap, and no other rule: ACKs of the peer that come late, each a
    // range of its own, bring none with the next packet.
    var t: AckTracker = .init(25 * ms);
    var buf: [64]u8 = undefined;
    _ = t.received(0, 100, true, .not_ect);
    try testing.expect(t.isDue());
    _ = t.write(0, 3, &buf).?;
    t.sent();
    for (1..17) |i| _ = t.received(0, @intCast(2 * i), false, .not_ect);
    _ = t.received(0, 101, true, .not_ect);
    try testing.expect(!t.isDue());
}

test "IMMEDIATE_ACK: the packet is acknowledged at once, whatever waits and whatever the peer asked" {
    var t: AckTracker = .init(25 * ms);
    t.ask(10, 25 * ms, 0);
    _ = t.received(0, 0, true, .not_ect);
    try testing.expect(!t.isDue() and t.timeout() != null);
    // The frame is read before its packet is recorded.
    t.immediate();
    try testing.expect(t.isDue());
    try testing.expectEqual(null, t.timeout());
    _ = t.received(1 * ms, 1, true, .not_ect);
    try testing.expect(t.isDue());
    try testing.expectEqual(null, t.timeout());
    var buf: [64]u8 = undefined;
    _ = t.write(1 * ms, 3, &buf).?;
    t.sent();
    try testing.expect(!t.isDue());
    _ = t.received(2 * ms, 2, true, .not_ect);
    try testing.expect(!t.isDue());
}

test "an ACK that is hurried is due at once, and one that nothing waits for is not made" {
    var t: AckTracker = .init(25 * ms);
    // Nothing received, and nothing that asks for an ACK: nothing becomes due.
    t.hurry();
    try testing.expect(!t.isDue());
    _ = t.received(0, 0, false, .not_ect);
    t.hurry();
    try testing.expect(!t.isDue());
    // One that waits for its delay.
    _ = t.received(1 * ms, 1, true, .not_ect);
    try testing.expect(!t.isDue());
    try testing.expectEqual(@as(?u64, 26 * ms), t.timeout());
    t.hurry();
    try testing.expect(t.isDue());
    try testing.expectEqual(null, t.timeout());
    var buf: [64]u8 = undefined;
    _ = t.write(1 * ms, 3, &buf).?;
    t.sent();
    // It was sent: asked again, nothing is due, and the next packet waits its delay as ever.
    t.hurry();
    try testing.expect(!t.isDue());
    _ = t.received(2 * ms, 2, true, .not_ect);
    try testing.expect(!t.isDue());
    try testing.expectEqual(@as(?u64, 27 * ms), t.timeout());
}

test "an ACK that leaves early takes the delay with it" {
    var t: AckTracker = .init(25 * ms);
    _ = t.received(0, 0, true, .not_ect);
    try testing.expectEqual(@as(?u64, 25 * ms), t.timeout());
    var buf: [64]u8 = undefined;
    _ = t.write(1 * ms, 3, &buf).?;
    t.sent();
    try testing.expectEqual(null, t.timeout());
    try testing.expect(!t.isDue());
}

test "a straggler at the lower end is reported, one that has fallen out is not" {
    for ([_]bool{ false, true }) |gone| {
        var t: AckTracker = .init(0);
        // 64 is the lowest number remembered beside 319; 50 ranges lie above it.
        for (0..50) |i| _ = t.received(0, @intCast(221 + 2 * i), true, .not_ect);
        try testing.expectEqual(@as(u62, 64), t.bottom());
        try testing.expectEqual(.new, t.received(0, 64, true, .not_ect));
        if (gone) _ = t.received(0, 320, true, .not_ect);
        var buf: [200]u8 = undefined;
        const w = t.write(0, 3, &buf).?;
        const p = try frame.parse(buf[0..w.len]);
        var it = p.frame.ack.ranges();
        var last: Range = undefined;
        var n: usize = 0;
        while (it.next()) |x| : (n += 1) last = x;
        try testing.expectEqual(@as(usize, 32), n);
        try testing.expectEqual(!gone, last.smallest == 64);
    }
}

test "a full window high up is one range, found within the window" {
    var t: AckTracker = .init(0);
    const base: u62 = 1 << 60;
    for (0..320) |i| _ = t.received(0, base + @as(u62, @intCast(i)), true, .not_ect);
    try expectRanges(&t, &.{.{ base + 64, base + 319 }});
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
    t.sent();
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
            tr.sent();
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
    t.sent();
    var got: Report = try .of(buf[0..w.len]);
    try testing.expectEqual(@as(usize, 32), got.n);
    try testing.expectEqual(Range{ .smallest = 680, .largest = 680 }, got.last);
    // 301 joins the range of 300, the 70th.
    try testing.expectEqual(.new, t.received(0, 301, true, .not_ect));
    try testing.expectEqual(.duplicate, t.received(0, 301, true, .not_ect));
    w = t.write(0, 3, &buf).?;
    t.sent();
    got = try .of(buf[0..w.len]);
    try testing.expectEqual(@as(usize, 32), got.n);
    try testing.expectEqual(Range{ .smallest = 300, .largest = 301 }, got.last);
    // The rest of the range had its report: 299 stands for itself.
    _ = t.received(0, 299, true, .not_ect);
    w = t.write(0, 3, &buf).?;
    t.sent();
    got = try .of(buf[0..w.len]);
    try testing.expectEqual(Range{ .smallest = 299, .largest = 299 }, got.last);
    // Once.
    w = t.write(0, 3, &buf).?;
    t.sent();
    got = try .of(buf[0..w.len]);
    try testing.expectEqual(@as(u62, 680), got.last.largest);
    // Most of it known to the peer: the straggler brings back what lies above it.
    t.onAckAcked(990);
    _ = t.received(0, 955, true, .not_ect);
    w = t.write(0, 3, &buf).?;
    t.sent();
    got = try .of(buf[0..w.len]);
    try testing.expectEqual(Range{ .smallest = 955, .largest = 955 }, got.last);
    try testing.expectEqual(@as(usize, 5), got.n);
}

// ── Round trip, pacer ───────────────────────────────────────────────────────

test "RTT: the peer's delay is taken off down to the minimum and not below" {
    const Rtt = recovery_path.Rtt;
    for ([_][2]u64{ .{ 10, 50 }, .{ 11, 60 }, .{ 9, 51 } }) |c| {
        var r: Rtt = .init(333 * ms);
        r.update(0, 50 * ms, 20 * ms);
        try testing.expectEqual(50 * ms, r.latestWithout(20 * ms));
        r.update(0, 60 * ms, c[0] * ms);
        try testing.expectEqual((7 * 50 * ms + c[1] * ms) / 8, r.smoothed);
        try testing.expect(r.latest == 60 * ms and r.latestWithout(c[0] * ms) == c[1] * ms);
    }
}

test "ECN: while the test packets are leaving, losses do not decide" {
    var e: recovery_path.EcnState = .{};
    for (0..3) |_| e.onSent(0, 100 * ms, true);
    for (0..3) |_| e.onLost();
    try testing.expectEqual(.testing, e.state);
    for (0..7) |_| e.onSent(0, 100 * ms, true);
    try testing.expectEqual(.unknown, e.state);
    for (0..6) |_| e.onLost();
    try testing.expectEqual(.unknown, e.state);
    e.onLost();
    try testing.expectEqual(.failed, e.state);
}

test "RTT arithmetic holds at the ends of the type" {
    const top = std.math.maxInt(u64);
    var r: recovery_path.Rtt = .init(top);
    try testing.expectEqual(@as(u64, top), r.probeTimeout());
    r.update(0, 0, 0);
    try testing.expectEqual(@as(u64, 1), r.smoothed);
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

test "pacer: the rate is kept, in bursts of at most 10 datagrams, 20 ms of a slow path, or 64 KiB" {
    const Case = struct { window: u64, rtt: u64, slow: bool = false, want: u64, burst: u64 };
    for ([_]Case{
        // 1.25 windows per round trip.
        .{ .window = 120_000, .rtt = 100 * ms, .want = 1_500_000, .burst = 12_000 },
        .{ .window = 120_000, .rtt = 100 * ms, .slow = true, .want = 2_400_000, .burst = 12_000 },
        // After slow start the ten datagrams are 20 ms of a window per round trip at most, the quarter
        // that the rate has on top not counted: below 4.8 Mbit/s.
        .{ .window = 60_000, .rtt = 100 * ms, .want = 750_000, .burst = 12_000 },
        .{ .window = 59_990, .rtt = 100 * ms, .want = 749_875, .burst = 11_998 },
        .{ .window = 30_000, .rtt = 100 * ms, .want = 375_000, .burst = 6_000 },
        .{ .window = 30_000, .rtt = 100 * ms, .slow = true, .want = 600_000, .burst = 12_000 },
        // Two datagrams at least, which is the least window too.
        .{ .window = 12_000, .rtt = 100 * ms, .want = 150_000, .burst = 2_400 },
        .{ .window = 6_000, .rtt = 100 * ms, .want = 75_000, .burst = 2_400 },
        .{ .window = 2_400, .rtt = 1000 * ms, .want = 3_000, .burst = 2_400 },
        .{ .window = 2_400, .rtt = 1000 * ms, .slow = true, .want = 4_800, .burst = 12_000 },
        // 1 Gbit/s: a millisecond is 125 kB, a burst one GSO send.
        .{ .window = 1_250_000, .rtt = 10 * ms, .want = 156_250_000, .burst = 65_536 },
        .{ .window = 1 << 32, .rtt = 1, .want = 0, .burst = 65_536 },
    }) |c| {
        var p: Pacer = .init(1200);
        p.update(0, c.window, c.rtt, c.slow, 1200);
        try testing.expectEqual(c.burst, p.burst());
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

test "pacer: the rate of a controller that has one, in octets per second" {
    // The bucket: ten datagrams, as far as they are no more than 20 ms of the rate; what the controller
    // lets leave at once where that is more.
    const Case = struct { rate: u64, quantum: u64, burst: u64 };
    for ([_]Case{
        // From 4.8 Mbit/s on the ten datagrams of a sender that goes by its window.
        .{ .rate = 1_500_000, .quantum = 2_400, .burst = 12_000 },
        .{ .rate = 600_000, .quantum = 2_400, .burst = 12_000 },
        .{ .rate = 599_950, .quantum = 2_400, .burst = 11_999 },
        // 2.4 Mbit/s and 1 Mbit/s: 20 ms of them.
        .{ .rate = 300_000, .quantum = 2_400, .burst = 6_000 },
        .{ .rate = 125_000, .quantum = 2_400, .burst = 2_500 },
        // Slower still: the controller's two datagrams.
        .{ .rate = 120_000, .quantum = 2_400, .burst = 2_400 },
        .{ .rate = 100_000, .quantum = 2_400, .burst = 2_400 },
        .{ .rate = 3_000, .quantum = 2_400, .burst = 2_400 },
        // 1 Gbit/s: a millisecond is 125 kB, a burst one GSO send.
        .{ .rate = 125_000_000, .quantum = 125_000, .burst = 65_536 },
        .{ .rate = 30_000_000, .quantum = 30_000, .burst = 30_000 },
        .{ .rate = 30_000_000, .quantum = 1_199, .burst = 12_000 },
        // Less than a datagram would let nothing leave: one datagram.
        .{ .rate = 3_000, .quantum = 0, .burst = 1_200 },
        .{ .rate = 30_000, .quantum = 1_199, .burst = 1_200 },
    }) |c| {
        var p: Pacer = .init(1200);
        p.setRate(0, c.rate, c.quantum, 1200);
        // To an octet of rounding.
        try testing.expect(p.burst() <= c.burst and p.burst() + 1 >= c.burst);
        var waits: usize = 0;
        var longest: u64 = 0;
        const sent = paced(&p, 0, 10 * std.time.ns_per_s, 1200, &waits, &longest);
        const want = c.rate * 10 + c.burst;
        try testing.expect(sent + want / 200 + 2400 >= want and sent <= want + 1200);
        try testing.expect(longest <= c.burst + 1200);
    }

    // The same rate as window over round trip gives it: 120,000 octets in 100 ms, a quarter faster. At
    // 12 Mbit/s the bucket is the same too.
    var a: Pacer = .init(1200);
    var b: Pacer = .init(1200);
    a.update(0, 120_000, 100 * ms, false, 1200);
    b.setRate(0, 1_500_000, 2_400, 1200);
    try testing.expectEqual(a.rate, b.rate);
    try testing.expectEqual(@as(u64, 12_000), a.burst());
    try testing.expectEqual(@as(u64, 12_000), b.burst());
    try testing.expectEqual(b.capacity, b.tokens);
    // A tenth of that rate: 20 ms of it, and what the first bucket held beyond them is gone.
    b.setRate(0, 150_000, 2_400, 1200);
    try testing.expectEqual(@as(u64, 3_000), b.burst());
    try testing.expectEqual(b.capacity, b.tokens);

    // No rate is none, and none is past what the bucket can count.
    var p: Pacer = .init(1200);
    p.setRate(0, 0, 2_400, 1200);
    try testing.expectEqual(@as(u64, 1), p.rate);
    p.setRate(0, std.math.maxInt(u64), std.math.maxInt(u64), 1200);
    try testing.expectEqual(@as(u64, 1 << 63), p.rate);
    try testing.expectEqual(@as(u64, 65_536), p.burst());
    p.spend(0, 65_536);
    try testing.expect(p.check(1, 1200) == .octets);

    // What the bucket holds beyond the new size is gone, and a larger datagram makes the least larger.
    var q: Pacer = .init(1200);
    q.setRate(0, 125_000_000, 125_000, 1200);
    q.setRate(1000 * ms, 3_000, 2_400, 1200);
    try testing.expectEqual(@as(u64, 2_400), q.burst());
    try testing.expect(q.tokens <= q.capacity);
    q.setRate(1000 * ms, 3_000, 1_300, 1452);
    try testing.expectEqual(@as(u64, 1_452), q.burst());
    // The ten datagrams are ten of that size.
    q.setRate(1000 * ms, 30_000_000, 0, 1452);
    try testing.expectEqual(@as(u64, 14_520), q.burst());
}

test "pacer: without a quantum the bucket is a millisecond of the controller's rate, one datagram at least" {
    const Case = struct { rate: u64, burst: u64 };
    for ([_]Case{
        // 10 Mbit/s: a millisecond is 1250 octets, which is one datagram and not ten.
        .{ .rate = 1_250_000, .burst = 1_250 },
        .{ .rate = 1_200_000, .burst = 1_200 },
        .{ .rate = 1_199_000, .burst = 1_200 },
        .{ .rate = 125_000, .burst = 1_200 },
        .{ .rate = 0, .burst = 1_200 },
        // 100 Mbit/s: ten datagrams and more; 1 Gbit/s: one GSO send.
        .{ .rate = 12_500_000, .burst = 12_500 },
        .{ .rate = 125_000_000, .burst = 65_536 },
    }) |c| {
        var p: Pacer = .init(1200);
        p.setRate(0, c.rate, null, 1200);
        try testing.expectEqual(c.burst, p.burst());
        // What the first bucket held beyond it is gone; a larger one is not filled for nothing.
        try testing.expectEqual(@as(u64, @min(c.burst, 12_000)) << 16, p.tokens);
    }
    // At 10 Mbit/s the datagrams leave one by one, a millisecond apart, and the rate is kept.
    var p: Pacer = .init(1200);
    p.setRate(0, 1_200_000, null, 1200);
    var waits: usize = 0;
    var longest: u64 = 0;
    const sent = paced(&p, 0, 10 * std.time.ns_per_s, 1200, &waits, &longest);
    try testing.expect(sent >= 12_000_000 - 12_000 and sent <= 12_000_000 + 1200);
    try testing.expectEqual(@as(u64, 1200), longest);
    try testing.expect(waits >= 9_900);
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

test "pacer: time before a change counts at the old rate, time before a probe as well" {
    var p: Pacer = .init(1200);
    // 12.5 MB/s after the gain: 12 500 octets a millisecond.
    p.update(0, 1_000_000, 100 * ms, false, 1200);
    p.spend(0, 1 << 20);
    p.update(1 * ms, 100_000, 100 * ms, false, 1200);
    try testing.expectApproxEqAbs(12_000, @as(f64, @floatFromInt(p.tokens >> 16)), 1);
    p.update(1 * ms, 1_000_000, 100 * ms, false, 1200);
    p.spend(1 * ms, 1 << 20);
    // A second of rest fills the bucket of 12 500 before the probe takes 2400 out.
    p.spend(1001 * ms, 2400);
    try testing.expectApproxEqAbs(10_100, @as(f64, @floatFromInt(p.check(1001 * ms, 1200).octets)), 1);
}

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
    c.onCongestion(0, 1200);
    try testing.expectEqual(@as(u64, 8500), c.window());
    try testing.expect(!c.inSlowStart());
    // A window's worth in small pieces adds one datagram, nothing lost to rounding.
    for (0..85) |_| c.onAcked(&acked(0, 100));
    try testing.expect(c.window() >= 8500 + 1100 and c.window() <= 8500 + 1200);
    c.onPersistentCongestion(1200, 0);
    try testing.expectEqual(@as(u64, 2400), c.window());
    // Slow start up to the threshold and the rest beyond it.
    c.onAcked(&acked(0, 6100 + 8500));
    try testing.expectEqual(@as(u64, 8500 + 1200), c.window());
    for (0..10) |_| c.onCongestion(0, 1200);
    try testing.expectEqual(@as(u64, 2400), c.window());
}

test "a reduction leaves nothing behind but what the RFCs keep" {
    var n: congestion.NewReno = .{ .window = 100_000, .threshold = 1, .carry = 99_999 };
    n.onCongestion(1200);
    try testing.expectEqual(congestion.NewReno{ .window = 50_000, .threshold = 50_000 }, n);
    n.carry = 49_999;
    n.onPersistentCongestion(1200);
    try testing.expectEqual(congestion.NewReno{ .window = 2400, .threshold = 50_000 }, n);

    const used: congestion.Cubic = .{ .window = 1_000_000, .threshold = 1, .prior = 5, .max = 7, .k = 9, .estimate = 11, .epoch = 13, .paused = 15, .carry = 17, .estimate_carry = 19, .start = .{ .samples = 21 } };
    var c = used;
    c.onCongestion(1200);
    // K = cbrt(300 000 / 1200 / 0.4) = 8.5499 s.
    try testing.expectEqual(congestion.Cubic{ .window = 700_000, .threshold = 700_000, .prior = 1_000_000, .max = 1_000_000, .k = 8755, .estimate = 700_000, .start = used.start }, c);
    c = used;
    c.onPersistentCongestion(1200);
    try testing.expectEqual(congestion.Cubic{ .window = 2400, .threshold = 1, .prior = 5, .estimate = 11 }, c);
}

test "NewReno at 4 GiB stays there in congestion avoidance" {
    var c: congestion.NewReno = .{ .window = congestion.max_window, .threshold = 1 };
    c.onAcked(&acked(0, congestion.max_window));
    try testing.expectEqual(congestion.max_window, c.window);
}

test "CUBIC: a window not in full use stops the clock of the curve" {
    var c: congestion.Cubic = .{ .window = 1_000_000, .threshold = 1, .max = 1_000_000 };
    c.onAcked(&acked(100 * ms, 1200));
    try testing.expectEqual(@as(?u64, 100 * ms), c.epoch);
    try testing.expectEqual(c.window, c.max);
    // Two ACKs that say nothing about a full window: the first one counts.
    c.onAcked(&acked(200 * ms, 0));
    c.onAcked(&acked(300 * ms, 0));
    try testing.expectEqual(@as(?u64, 200 * ms), c.paused);
    var a = acked(5000 * ms, 1200);
    a.sent = 4950 * ms;
    c.onAcked(&a);
    try testing.expectEqual(@as(?u64, 4850 * ms), c.epoch);
    try testing.expectEqual(null, c.paused);
    // Nothing under way after this one.
    a = acked(6000 * ms, 1200);
    a.idle = true;
    c.onAcked(&a);
    try testing.expectEqual(@as(?u64, 6000 * ms), c.paused);
}

test "CUBIC: small pieces are not lost, and the estimate never pulls the window down" {
    // The target is 1.5 windows: half an octet for each one acknowledged.
    var c: congestion.Cubic = .{ .window = 1_000_000, .threshold = 1, .max = 100_000_000, .estimate = 1_000_000, .epoch = 0 };
    for (0..100) |_| c.onAcked(&acked(1, 1));
    try testing.expect(c.window >= 1_000_049 and c.window <= 1_000_050);

    c = .{ .window = 100_000, .threshold = 1, .max = 60_000, .estimate = 90_000, .epoch = 0 };
    c.onAcked(&acked(1, 1200));
    try testing.expectEqual(@as(u64, 100_000), c.window);
    try testing.expect(c.estimate < 100_000);
}

/// A round of slow start: `samples` ACKs of packets sent after the last round began.
fn round(c: *congestion.Cubic, now: *u64, rtt: u64, samples: usize) void {
    const began = now.*;
    for (0..samples) |i| {
        now.* += 1;
        var a = acked(now.*, 1200);
        a.newest_sent = began + 1;
        a.last_sent = began + samples;
        if (i > 0) a.newest_sent = began;
        a.rtt = rtt;
        c.onAcked(&a);
    }
    now.* = began + samples;
}

test "HyStart++: when the round trip grows by an eighth, within 4 and 16 ms, over eight samples" {
    const Case = struct { base: u64, next: u64, samples: usize = 8, slower: bool };
    for ([_]Case{
        .{ .base = 80 * ms, .next = 90 * ms, .slower = true },
        .{ .base = 80 * ms, .next = 90 * ms - 1, .slower = false },
        .{ .base = 80 * ms, .next = 95 * ms, .samples = 7, .slower = false },
        .{ .base = 8 * ms, .next = 12 * ms - 1, .slower = false },
        .{ .base = 8 * ms, .next = 12 * ms, .slower = true },
        .{ .base = 400 * ms, .next = 416 * ms - 1, .slower = false },
        .{ .base = 400 * ms, .next = 416 * ms, .slower = true },
    }) |k| {
        var c: congestion.Cubic = .{ .window = 1 << 20 };
        var now: u64 = 1000 * ms;
        round(&c, &now, k.base, 8);
        round(&c, &now, k.next, k.samples);
        try testing.expectEqual(k.slower, c.start.css_round != 0);
        // Not again after a loss, whatever the round trip does.
        c = .{ .window = 1 << 20, .threshold = 1 << 30 };
        round(&c, &now, k.base, 8);
        round(&c, &now, k.next, k.samples);
        try testing.expectEqual(cubic.HyStart{}, c.start);
        try testing.expectEqual(@as(u64, (1 << 20) + 1200 * @as(u64, 8 + k.samples)), c.window);
    }
}

test "HyStart++: five slower rounds end slow start, a shorter round trip in between ends them" {
    var c: congestion.Cubic = .{ .window = 1 << 20 };
    var now: u64 = 1000 * ms;
    round(&c, &now, 80 * ms, 8);
    round(&c, &now, 95 * ms, 8);
    try testing.expectEqual(@as(u8, 1), c.start.css_round);
    const before = c.window;
    round(&c, &now, 95 * ms, 8);
    // A quarter of the growth.
    try testing.expectEqual(before + 8 * 300, c.window);
    // Seven samples below the baseline say nothing yet, the eighth does.
    round(&c, &now, 94 * ms, 7);
    try testing.expect(c.start.css_round != 0);
    round(&c, &now, 94 * ms, 8);
    try testing.expectEqual(@as(u8, 0), c.start.css_round);

    round(&c, &now, 110 * ms, 8);
    for (1..5) |i| {
        try testing.expectEqual(@as(u8, @intCast(i)), c.start.css_round);
        round(&c, &now, 110 * ms, 8);
        try testing.expectEqual(congestion.no_threshold, c.threshold);
    }
    round(&c, &now, 110 * ms, 1);
    // On the plateau, the estimate beside the window.
    try testing.expectEqual(c.window, c.threshold);
    try testing.expectEqual(c.window, c.max);
    try testing.expectEqual(c.window, c.estimate);
    try testing.expectEqual(@as(?u64, now), c.epoch);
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
                if (i % 50 == 20) c.onCongestion(now, size);
                if (i % 50 == 40) c.onPersistentCongestion(size, 0);
                now +|= @as(u64, 1) << @intCast(i % 64);
            }
            try testing.expectEqual(congestion.max_window, peak);
        }
    }
}

/// The ranges of the frame `t` writes now, as pairs of smallest and largest.
fn expectFrame(t: *AckTracker, want: []const [2]u62) !void {
    var buf: [200]u8 = undefined;
    const w = t.write(0, 3, &buf).?;
    const p = try frame.parse(buf[0..w.len]);
    var it = p.frame.ack.ranges();
    for (want) |pair| try testing.expectEqualDeep(@as(?Range, .{ .smallest = pair[0], .largest = pair[1] }), it.next());
    try testing.expectEqual(null, it.next());
    t.sent();
}

fn receiveBut(t: *AckTracker, first: u62, last: u62, missing: []const u62) void {
    var pn = first;
    while (pn <= last) : (pn += 1) {
        if (std.mem.findScalar(u62, missing, pn) == null) _ = t.received(0, pn, true, .not_ect);
    }
}

test "stragglers: the lowest keeps the acknowledged number below it, whichever came first" {
    for ([_][2]u62{ .{ 50, 57 }, .{ 57, 50 } }) |order| {
        var t: AckTracker = .init(0);
        receiveBut(&t, 0, 100, &.{ 50, 55, 57, 58 });
        try expectFrame(&t, &.{ .{ 59, 100 }, .{ 56, 56 }, .{ 51, 54 }, .{ 0, 49 } });
        for (order) |pn| _ = t.received(0, pn, true, .not_ect);
        // An ACK of ours from before the two arrived.
        t.onAckAcked(100);
        try testing.expectEqual(@as(?u62, 49), t.known);
        try expectFrame(&t, &.{ .{ 59, 100 }, .{ 56, 57 }, .{ 0, 54 } });
    }
}

test "stragglers: an older ACK of ours raises what is known as far as it reaches, no further" {
    var t: AckTracker = .init(0);
    receiveBut(&t, 0, 100, &.{ 41, 70, 75 });
    try expectFrame(&t, &.{ .{ 76, 100 }, .{ 71, 74 }, .{ 42, 69 }, .{ 0, 40 } });
    _ = t.received(0, 70, true, .not_ect);
    t.onAckAcked(30);
    try testing.expectEqual(@as(?u62, 30), t.known);
}

test "stragglers: one that has fallen out of the bitmap makes way, and holds nothing down" {
    var t: AckTracker = .init(0);
    receiveBut(&t, 0, 100, &.{10});
    _ = t.received(0, 10, true, .not_ect);
    // It falls out before any frame has left.
    receiveBut(&t, 101, 400, &.{ 300, 350 });
    try testing.expect(t.bottom() > 10);
    t.onAckAcked(200);
    try testing.expectEqual(@as(?u62, 200), t.known);
    // A new one takes its place.
    _ = t.received(0, 300, true, .not_ect);
    t.onAckAcked(400);
    try testing.expectEqual(@as(?u62, 299), t.known);
}

test "sent-packet table: room that is there is not asked for again" {
    var t: Table = .empty;
    defer t.deinit(testing.allocator);
    try t.reserve(testing.allocator, 32);
    var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    try t.reserve(failing.allocator(), 32);
    try testing.expectError(error.OutOfMemory, t.reserve(failing.allocator(), 33));
}

/// A path after one reduction and forty acknowledgements, so that every field of its controller holds something.
fn seasoned(algorithm: congestion.Algorithm) recovery_path.Path {
    var p: recovery_path.Path = .init(algorithm, 1200, 50 * ms);
    _ = p.congestionEvent(1000 * ms, 990 * ms);
    for (0..40) |i| {
        const now = (1100 + 10 * i) * ms;
        p.congestion.onAcked(&.{ .now = now, .octets = 12_000, .sent = now - 50 * ms, .newest_sent = now - 50 * ms, .last_sent = now, .rtt = 50 * ms, .smoothed_rtt = 50 * ms, .idle = false, .max_datagram = 1200 });
    }
    return p;
}

/// Everything a reduction changes is as it was. What the divisions left over is not part of it.
fn expectWindowAs(want: congestion.Controller, got: congestion.Controller) !void {
    try testing.expectEqual(want.window(), got.window());
    try testing.expectEqual(want.threshold(), got.threshold());
    switch (want) {
        // BBR has its tests in `congestion_bbr_test`.
        .new_reno, .bbr => {},
        .cubic => |w| {
            const g = got.cubic;
            try testing.expectEqual(w.prior, g.prior);
            try testing.expectEqual(w.max, g.max);
            try testing.expectEqual(w.k, g.k);
            try testing.expectEqual(w.estimate, g.estimate);
            try testing.expectEqual(w.epoch, g.epoch);
            try testing.expectEqual(w.paused, g.paused);
        },
    }
}

test "undo: a reduction for loss is taken back when all packets of its period came through, not before" {
    for ([_]congestion.Algorithm{ .new_reno, .cubic }) |algorithm| {
        var p = seasoned(algorithm);
        // Packets are under way, so the path is not idle when the reduction is taken back.
        p.in_flight = 6000;
        var undo: ?recovery_path.Path.Undo = null;
        const before = p.congestion;
        const start = p.recovery_start;
        if (algorithm == .cubic) {
            // The test would say little with these at their defaults.
            try testing.expect(before.cubic.prior != 0 and before.cubic.k != 0 and before.cubic.epoch != null);
        }

        try testing.expect(p.lossEvent(&undo, 2000 * ms, 1990 * ms, 50, 3));
        const reduced = p.congestion.window();
        try testing.expect(reduced < before.window());
        try testing.expectEqual(@as(?u64, 2000 * ms), p.recovery_start);
        // One more of the same period: no second reduction, one more packet to wait for.
        try testing.expect(!p.lossEvent(&undo, 2010 * ms, 1995 * ms, 53, 1));
        try testing.expectEqual(reduced, p.congestion.window());
        try testing.expectEqual(@as(u32, 4), undo.?.lost);

        // Numbers below the first belong to an earlier reduction.
        try testing.expect(!p.lossTakenBack(&undo, 2020 * ms, 40, 5));
        try testing.expect(!p.lossTakenBack(&undo, 2020 * ms, 40, 10));
        try testing.expectEqual(@as(u32, 0), undo.?.spurious);
        // 48 to 51: two of them count.
        try testing.expect(!p.lossTakenBack(&undo, 2020 * ms, 48, 4));
        try testing.expectEqual(@as(u32, 2), undo.?.spurious);
        try testing.expectEqual(reduced, p.congestion.window());
        try testing.expectEqual(@as(?u64, 2000 * ms), p.recovery_start);
        // The last two.
        try testing.expect(p.lossTakenBack(&undo, 2020 * ms, 52, 2));
        try expectWindowAs(before, p.congestion);
        try testing.expectEqual(start, p.recovery_start);
        try testing.expectEqual(@as(?recovery_path.Path.Undo, null), undo);
        // Nothing is left to take back.
        try testing.expect(!p.lossTakenBack(&undo, 2020 * ms, 52, 2));
    }
}

test "undo: with nothing in flight, the stage of CUBIC that comes back knows the path stands idle" {
    // RFC 9438 §5.8. The reduction ended the stage, so the acknowledgment that emptied the path marked no
    // pause; without one, the silence that follows would count as time on the curve.
    var p = seasoned(.cubic);
    var undo: ?recovery_path.Path.Undo = null;
    const before = p.congestion.cubic;
    try testing.expect(before.epoch != null and before.paused == null);
    try testing.expect(p.lossEvent(&undo, 2000 * ms, 1990 * ms, 50, 1));
    try testing.expectEqual(@as(?u64, null), p.congestion.cubic.epoch);
    p.in_flight = 0;
    try testing.expect(p.lossTakenBack(&undo, 2030 * ms, 50, 1));
    try testing.expectEqual(before.epoch, p.congestion.cubic.epoch);
    try testing.expectEqual(@as(?u64, 2030 * ms), p.congestion.cubic.paused);

    // 30 s of silence, then one round trip of acknowledgments: the window is where the curve had it, give or
    // take that round trip, not half as large again.
    const window = p.congestion.window();
    const later = 32_030 * ms;
    p.congestion.onAcked(&.{ .now = later + 50 * ms, .octets = window, .sent = later, .newest_sent = later, .last_sent = later + 50 * ms, .rtt = 50 * ms, .smoothed_rtt = 50 * ms, .idle = false, .max_datagram = 1200 });
    try testing.expectEqual(@as(?u64, null), p.congestion.cubic.paused);
    try testing.expectEqual(before.epoch.? + (later - 2030 * ms), p.congestion.cubic.epoch.?);
    try testing.expect(p.congestion.window() < window + window / 8);

    // A pause that was under way when the window was reduced is the one that comes back.
    var q = seasoned(.cubic);
    q.congestion.cubic.paused = 1900 * ms;
    try testing.expect(q.lossEvent(&undo, 2000 * ms, 1990 * ms, 50, 1));
    try testing.expect(q.lossTakenBack(&undo, 2030 * ms, 50, 1));
    try testing.expectEqual(@as(?u64, 1900 * ms), q.congestion.cubic.paused);

    // A path of NewReno has no clock to stop.
    var n = seasoned(.new_reno);
    const reno = n.congestion;
    try testing.expect(n.lossEvent(&undo, 2000 * ms, 1990 * ms, 50, 1));
    try testing.expect(n.lossTakenBack(&undo, 2030 * ms, 50, 1));
    try expectWindowAs(reno, n.congestion);
}

test "undo: not when the window has grown past the old one meanwhile; persistent congestion makes the path a new one" {
    for ([_]congestion.Algorithm{ .new_reno, .cubic }) |algorithm| {
        // What is now is kept (RFC 9438 §4.9.2).
        var p = seasoned(algorithm);
        p.in_flight = 6000;
        var undo: ?recovery_path.Path.Undo = null;
        const before = p.congestion;
        try testing.expect(p.lossEvent(&undo, 2000 * ms, 1990 * ms, 50, 1));
        switch (p.congestion) {
            inline else => |*c| c.window = before.window() + 1,
        }
        const grown = p.congestion;
        try testing.expect(!p.lossTakenBack(&undo, 2020 * ms, 50, 1));
        try testing.expectEqualDeep(grown, p.congestion);
        try testing.expectEqual(@as(?u64, 2000 * ms), p.recovery_start);
        try testing.expectEqual(@as(?recovery_path.Path.Undo, null), undo);

        // A window the reduction could not lower (it was at its minimum) is the same as before; the threshold
        // and the rest still come back.
        var low = seasoned(algorithm);
        low.in_flight = 6000;
        const start = low.recovery_start;
        try testing.expect(low.lossEvent(&undo, 2000 * ms, 1990 * ms, 50, 1));
        switch (low.congestion) {
            inline else => |*c| c.window = before.window(),
        }
        try testing.expect(low.congestion.threshold() != before.threshold());
        try testing.expect(low.lossTakenBack(&undo, 2020 * ms, 50, 1));
        try expectWindowAs(before, low.congestion);
        try testing.expectEqual(start, low.recovery_start);

        p.reordered(9);
        p.late(60 * ms);
        try testing.expectEqual(@as(u16, 10), p.reorder);
        try testing.expectEqual(@as(u8, 10), p.reorder_time);
        p.persistentCongestion(null);
        try testing.expectEqual(@as(u16, 3), p.reorder);
        try testing.expectEqual(@as(u8, 9), p.reorder_time);
    }
}

test "undo: persistent congestion over packets that all came through is taken back with their reduction" {
    for ([_]congestion.Algorithm{ .new_reno, .cubic }) |algorithm| {
        var p = seasoned(algorithm);
        p.in_flight = 6000;
        var undo: ?recovery_path.Path.Undo = null;
        const before = p.congestion;
        const start = p.recovery_start;
        // Ten packets given up, and the silence over them was long enough.
        try testing.expect(p.lossEvent(&undo, 2000 * ms, 1990 * ms, 50, 10));
        p.persistentCongestion(&undo.?);
        try testing.expect(undo.?.collapsed);
        try testing.expectEqual(@as(?u64, null), p.recovery_start);
        try testing.expectEqual(congestion.minimumWindow(1200), p.congestion.window());
        // Nine of them say nothing yet.
        try testing.expect(!p.lossTakenBack(&undo, 2100 * ms, 50, 9));
        try testing.expectEqual(congestion.minimumWindow(1200), p.congestion.window());
        try testing.expectEqual(@as(?u64, null), p.recovery_start);
        // The tenth: the window and the period are those from before the loss.
        try testing.expect(p.lossTakenBack(&undo, 5100 * ms, 59, 1));
        try testing.expectEqual(start, p.recovery_start);
        try testing.expectEqual(@as(?recovery_path.Path.Undo, null), undo);
        switch (algorithm) {
            .bbr => unreachable,
            .new_reno => try expectWindowAs(before, p.congestion),
            .cubic => {
                // The seconds between were no time on the curve (RFC 9438 §5.8): the stage that comes back
                // stands still since the reduction, with packets in flight or without, and goes on from
                // where the next acknowledged packet was sent.
                var want = before;
                want.cubic.paused = 2000 * ms;
                try expectWindowAs(want, p.congestion);
                const window = p.congestion.window();
                const later = 5100 * ms;
                p.congestion.onAcked(&.{ .now = later + 50 * ms, .octets = window, .sent = later, .newest_sent = later, .last_sent = later + 50 * ms, .rtt = 50 * ms, .smoothed_rtt = 50 * ms, .idle = false, .max_datagram = 1200 });
                try testing.expectEqual(before.cubic.epoch.? + (later - 2000 * ms), p.congestion.cubic.epoch.?);
                try testing.expect(p.congestion.window() < window + window / 8);
            },
        }

        // A loss after it is a reduction of its own: what was before the collapse is gone for good.
        var q = seasoned(algorithm);
        q.in_flight = 6000;
        try testing.expect(q.lossEvent(&undo, 2000 * ms, 1990 * ms, 50, 10));
        q.persistentCongestion(&undo.?);
        try testing.expect(q.lossEvent(&undo, 2200 * ms, 2150 * ms, 70, 1));
        try testing.expect(!undo.?.collapsed);
        try testing.expectEqual(@as(u64, 70), undo.?.first);
        try testing.expectEqual(congestion.minimumWindow(1200), undo.?.saved.window);
        try testing.expect(!q.lossTakenBack(&undo, 2300 * ms, 50, 10));
        try testing.expectEqual(congestion.minimumWindow(1200), q.congestion.window());

        // Slow start that has passed the old window meanwhile keeps what it has.
        var g = seasoned(algorithm);
        g.in_flight = 6000;
        try testing.expect(g.lossEvent(&undo, 2000 * ms, 1990 * ms, 50, 1));
        g.persistentCongestion(&undo.?);
        switch (g.congestion) {
            inline else => |*c| c.window = before.window() + 1,
        }
        try testing.expect(!g.lossTakenBack(&undo, 2100 * ms, 50, 1));
        try testing.expectEqual(before.window() + 1, g.congestion.window());
        try testing.expectEqual(@as(?u64, null), g.recovery_start);
    }
}

test "reordering: the time threshold of a path only rises, from 9/8 of the round trip to twice" {
    var p: recovery_path.Path = .init(.cubic, 1200, 80 * ms);
    try testing.expectEqual(@as(u8, 9), p.reorder_time);
    try testing.expectEqual(@as(u64, 90 * ms), p.lossDelay());
    // Acknowledged sooner than the clock waits anyway: the count gave it up, the clock has nothing to learn.
    p.late(90 * ms - 1);
    try testing.expectEqual(@as(u8, 9), p.reorder_time);
    // At the moment the clock gave it up: one eighth more, and such a packet is kept.
    p.late(90 * ms);
    try testing.expectEqual(@as(u8, 10), p.reorder_time);
    try testing.expectEqual(@as(u64, 100 * ms), p.lossDelay());
    // 125 ms after it was sent: 12.5 eighths, so 13.
    p.late(125 * ms);
    try testing.expectEqual(@as(u8, 13), p.reorder_time);
    try testing.expectEqual(@as(u64, 130 * ms), p.lossDelay());
    // An earlier one does not lower it.
    p.late(131 * ms);
    p.late(100 * ms);
    try testing.expectEqual(@as(u8, 14), p.reorder_time);
    // Just short of two round trips is the last that helps.
    p.late(160 * ms - 1);
    try testing.expectEqual(@as(u8, 16), p.reorder_time);
    try testing.expectEqual(@as(u64, 160 * ms), p.lossDelay());
    // Two round trips and more: no threshold allowed here would have kept it, so none is raised for it.
    var q: recovery_path.Path = .init(.cubic, 1200, 80 * ms);
    q.late(160 * ms);
    q.late(std.math.maxInt(u64));
    try testing.expectEqual(@as(u8, 9), q.reorder_time);
    q.late(160 * ms - 1);
    try testing.expectEqual(@as(u8, 16), q.reorder_time);

    // The larger of the latest and the smoothed round trip is the measure, as for the delay itself, and what is
    // left of a division by eight is not lost.
    var r: recovery_path.Path = .init(.cubic, 1200, 80 * ms);
    r.rtt.latest = 100 * ms + 7;
    try testing.expectEqual(@as(u64, 112_500_007), r.lossDelay());
    r.late(150 * ms);
    try testing.expectEqual(@as(u8, 12), r.reorder_time);
    try testing.expectEqual(@as(u64, 150 * ms + 10), r.lossDelay());
    // At the ends of the type nothing overflows, and a path without a round trip waits the granularity.
    r.rtt.latest = std.math.maxInt(u64);
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), r.lossDelay());
    r.late(std.math.maxInt(u64));
    r.rtt.latest = 0;
    r.rtt.smoothed = 0;
    try testing.expectEqual(@as(u64, ms), r.lossDelay());
    r.late(ms);
    r.late(std.math.maxInt(u64));
    try testing.expectEqual(@as(u8, 12), r.reorder_time);

    // A round trip so short that the granularity is what the clock waits: a packet acknowledged within it was
    // not given up by the clock, however many eighths of the round trip that was.
    var fast: recovery_path.Path = .init(.cubic, 1200, ms / 10);
    try testing.expectEqual(@as(u64, ms), fast.lossDelay());
    fast.late(ms * 3 / 20);
    try testing.expectEqual(@as(u8, 9), fast.reorder_time);
}

test "reordering: the packet threshold of a path only rises, from 3 to 128" {
    var p: recovery_path.Path = .init(.cubic, 1200, 50 * ms);
    try testing.expectEqual(@as(u16, 3), p.reorder);
    // Two behind was within the threshold all along.
    p.reordered(2);
    try testing.expectEqual(@as(u16, 3), p.reorder);
    p.reordered(3);
    try testing.expectEqual(@as(u16, 4), p.reorder);
    p.reordered(1);
    try testing.expectEqual(@as(u16, 4), p.reorder);
    p.reordered(126);
    try testing.expectEqual(@as(u16, 127), p.reorder);
    p.reordered(127);
    try testing.expectEqual(@as(u16, 128), p.reorder);
    p.reordered(5000);
    try testing.expectEqual(@as(u16, 128), p.reorder);
    p.reordered(std.math.maxInt(u64));
    try testing.expectEqual(@as(u16, 128), p.reorder);
}
