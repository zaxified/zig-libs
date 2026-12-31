// SPDX-License-Identifier: MIT

//! Fuzz harness for `recovery` (`QUIC_FUZZ=<runs>[,<first seed>]`, see `fuzz_test.zig`):
//! - `quic-recovery`: every call in arbitrary order with a peer that acknowledges what it likes and a
//!   clock that jumps. After each step the sums agree with the tables, each packet has one verdict,
//!   nothing in flight is without a timer, with nothing in flight the window holds nothing back, and
//!   exactly the ACKs of packets never sent are refused.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;
const recovery = @import("recovery.zig");
const check = @import("recovery_check.zig");
const frame = @import("frame.zig");
const types = @import("types.zig");
const Range = frame.Range;
const Space = recovery.Space;
const ms = check.ms;

const Label = enum {
    acked,
    lost,
    lost_by_time,
    probe,
    unblock,
    congested,
    paced,
    persistent,
    spurious,
    undone,
    collapse_undone,
    clock_raised,
    never_sent,
    skipped,
    refused_frame,
    ecn_capable,
    ecn_failed,
    ecn_congestion,
    share_moved,
    ack_written,
    ack_no_room,
    duplicate,
    too_old,
    dropped,
    no_memory,
    handler_failed,
    path_given_up,
    end_of_time,
    end_of_numbers,
    discarded,
};
var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

/// Any width, small numbers as likely as large ones.
fn number(src: anytype, comptime T: type) T {
    return src.value(T) >> src.valueRangeAtMost(std.math.Log2Int(T), 0, @bitSizeOf(T) - 1);
}

const World = struct {
    r: check.Recovery,
    /// What a path that was left has.
    kept: @import("recovery_path.zig").Path = undefined,
    l: check.Ledger,
    failing: std.testing.FailingAllocator,
    now: u64 = 1000 * ms,
    /// The numbers left out so far, newest last.
    skipped: [64]u64 = undefined,
    skips: usize = 0,

    fn space(src: anytype) Space {
        return @fromBackingInt(@intCast(@min(2, src.index(5))));
    }

    /// Has the peer a right to name these? The last four numbers left out are remembered.
    fn honest(w: *const World, s: Space, ranges: []const Range) bool {
        if (ranges[0].largest >= w.r.spaces[@backingInt(s)].next) return false;
        if (s == .application) for (w.skipped[w.skips -| 4..w.skips]) |k| for (ranges) |r| {
            if (r.smallest <= k and k <= r.largest) return false;
        };
        return true;
    }

    fn send(w: *World, src: anytype) !void {
        const s = space(src);
        const kind = src.index(8);
        if (kind != 0) switch (w.r.mayTransmit(w.now)) {
            .octets => |n| if (n < 1200) return error.PermitBelowOneDatagram,
            .congested => {
                mark(.congested);
                // What leaves all the same are probes.
                if (src.index(16) != 0) return;
            },
            .paced => |t| {
                if (t <= w.now and w.now != std.math.maxInt(u64)) return error.PacedIntoThePast;
                mark(.paced);
            },
        };
        const before = w.r.spaces[@backingInt(s)].next;
        const pn = w.r.nextPacketNumber(s) catch {
            mark(.end_of_numbers);
            return;
        };
        const eliciting = kind != 0;
        const in_flight = eliciting or src.index(2) == 0;
        const starve = src.index(12) == 0;
        if (starve) w.failing.fail_index = w.failing.alloc_index;
        defer w.failing.fail_index = std.math.maxInt(usize);
        const record: check.Record = if (in_flight) try w.l.add() else .{ .id = std.math.maxInt(u64) };
        w.r.packetSent(w.failing.allocator(), w.now, s, .{
            .number = pn,
            .size = if (src.index(4) == 0) src.value(u16) else 1200,
            .ack_eliciting = eliciting,
            .in_flight = in_flight,
            .ecn = w.r.ecnToSend(),
            .acked = if (src.index(4) == 0) number(src, u62) else null,
            .zero_rtt = src.index(4) == 0,
            .mtu_probe = src.index(8) == 0,
            .record = record,
        }) catch |err| switch (err) {
            error.OutOfMemory, error.SpaceDiscarded => {
                if (err == error.OutOfMemory) mark(.no_memory) else mark(.discarded);
                if ((err == error.SpaceDiscarded) != w.r.spaces[@backingInt(s)].discarded) return error.WrongRefusal;
                if (in_flight) _ = w.l.fates.pop();
                if (w.r.spaces[@backingInt(s)].next != before) return error.FailureChangedSomething;
                return;
            },
            else => return err,
        };
        if (pn != before) {
            if (s != .application or pn != before + 1) return error.StrangeNumber;
            w.leftOut(before);
        }
    }

    fn leftOut(w: *World, number_left_out: u64) void {
        if (w.skips == w.skipped.len) {
            @memmove(w.skipped[0 .. w.skipped.len - 1], w.skipped[1..]);
            w.skips -= 1;
        }
        w.skipped[w.skips] = number_left_out;
        w.skips += 1;
    }

    fn acknowledge(w: *World, src: anytype) !void {
        const s = space(src);
        const sp = &w.r.spaces[@backingInt(s)];
        var list: [48]Range = undefined;
        var n: usize = 0;
        // Mostly among the packets that exist, sometimes anywhere.
        const wild = src.index(16) == 0;
        const careful = src.index(8) != 0;
        var above: u64 = if (wild) number(src, u62) else sp.next -| (if (src.index(16) == 0) 0 else 1 + src.index(4));
        if (!wild and sp.next == 0) return;
        above = @min(above, std.math.maxInt(u62));
        const most = 1 + src.index(if (src.index(4) == 0) list.len else 4);
        while (n < most) {
            const len = if (wild) number(src, u62) else number(src, u6);
            var r: Range = .{ .smallest = @intCast(above -| len), .largest = @intCast(above) };
            if (careful and s == .application) for (w.skipped[0..w.skips]) |k| {
                // What an honest peer cannot have.
                if (k == r.largest) {
                    if (k == 0) return;
                    r.largest -= 1;
                    r.smallest = @min(r.smallest, r.largest);
                } else if (k >= r.smallest and k < r.largest) r.smallest = @intCast(k + 1);
            };
            if (n > 0 and @as(u64, r.largest) + 1 >= list[n - 1].smallest) break;
            list[n] = r;
            n += 1;
            const gap = 2 + @as(u64, if (wild) number(src, u62) else number(src, u4));
            if (r.smallest < gap) break;
            above = r.smallest - gap;
        }
        if (n == 0) return;
        const ecn: ?frame.EcnCounts = switch (src.index(4)) {
            0 => null,
            1 => .{ .ect0 = number(src, u62), .ect1 = number(src, u2), .ce = number(src, u62) },
            else => blk: {
                const ce: u62 = @intCast(@min(sp.ce_seen + src.index(2), sp.ect_sent));
                const rest: u62 = @intCast(sp.ect_sent - ce);
                // Under the codepoint the packets left with.
                break :blk if (w.r.ect == .ect1) frame.EcnCounts{ .ect0 = 0, .ect1 = rest, .ce = ce } else frame.EcnCounts{ .ect0 = rest, .ect1 = 0, .ce = ce };
            },
        };
        var buf: [1024]u8 = undefined;
        var end = try frame.writeAck(&buf, number(src, u62), list[0..n], ecn);
        var expected: ?bool = w.honest(s, list[0..n]);
        if (src.index(16) == 0) {
            // Damaged on the way through the sender's encoder: whatever still parses is a frame.
            buf[src.index(end)] = src.value(u8);
            end -= src.index(2);
            expected = null;
        }
        const parsed = frame.parse(buf[0..end]) catch return mark(.refused_frame);
        if (parsed.frame != .ack) return;
        if (src.index(32) == 0) w.l.fail_in = src.index(6);
        defer w.l.fail_in = null;

        const p = w.r.path();
        const state = p.ecn.state;
        const recovering = p.recovery_start;
        const first_sample = p.rtt.first_sample;
        const collapsed = if (w.r.undo) |u| u.collapsed else false;
        const clock = p.reorder_time;
        const share = shareOf(p);
        const lost = w.l.count(.lost);
        const acked = w.l.count(.acked);
        const out = w.r.ackReceived(w.failing.allocator(), w.now, s, &parsed.frame.ack, &w.l) catch |err| switch (err) {
            error.OutOfMemory => return mark(.handler_failed),
            error.ProtocolViolation => {
                if (expected == true) return error.HonestPeerRefused;
                if (w.l.count(.acked) != acked or w.l.count(.lost) != lost) return error.RefusedButUsed;
                if (parsed.frame.ack.largest >= sp.next) mark(.never_sent) else mark(.skipped);
                return;
            },
        };
        // Of a discarded space nothing is looked at, true or not.
        if (sp.discarded) {
            if (out.acked != 0 or out.lost != 0) return error.DiscardedSpaceUsed;
        } else if (expected == false) return error.LiePassed;
        if (out.acked > 0) mark(.acked);
        if (out.lost > 0) mark(.lost);
        if (out.lost != w.l.count(.lost) - lost) return error.LossesMiscounted;
        if (out.lost > 0 and first_sample != null and p.recovery_start == null and recovering != null) mark(.persistent);
        if (out.spurious > 0) mark(.spurious);
        if (out.undone) {
            if (collapsed) mark(.collapse_undone) else mark(.undone);
        }
        if (out.undone and out.spurious == 0) return error.UndoneWithoutLatePacket;
        if (p.reorder_time > clock) {
            if (out.spurious == 0) return error.ClockRaisedWithoutLatePacket;
            mark(.clock_raised);
        }
        if (p.ecn.state != state) switch (p.ecn.state) {
            .capable => mark(.ecn_capable),
            .failed => mark(.ecn_failed),
            else => {},
        };
        if (out.lost == 0 and p.recovery_start != null and !std.meta.eql(p.recovery_start, recovering)) mark(.ecn_congestion);
        if (shareOf(p)) |now| {
            // Only a model that answers marks by their share has one that moves, and only an ACK moves it.
            if (w.r.ect != .ect1 and now != share) return error.ShareMovedWithoutTheOption;
            if (share != null and now != share) mark(.share_moved);
        }
    }

    /// The smoothed share of marks of a path under BBR that has its model.
    fn shareOf(p: *const @import("recovery_path.zig").Path) ?u16 {
        return switch (p.congestion) {
            .bbr => |*b| if (b.model) |m| m.mark_share else null,
            else => null,
        };
    }

    fn timePasses(w: *World, src: anytype) !void {
        switch (src.index(16)) {
            0 => w.now +|= number(src, u64),
            1 => w.now -|= number(src, u32),
            2, 3 => w.now +|= number(src, u32),
            4...8 => w.now +|= src.valueRangeAtMost(u64, 0, 40 * ms),
            else => if (w.r.nextTimeout()) |t| {
                w.now = @max(w.now, t);
            },
        }
        if (src.index(400) == 0) w.now = @as(u64, std.math.maxInt(u64)) - number(src, u16);
        if (w.now > std.math.maxInt(u64) - (1 << 40)) mark(.end_of_time);
        const lost = w.l.count(.lost);
        const due = try w.r.handleTimeout(w.now, &w.l);
        if (due.lost != w.l.count(.lost) - lost) return error.LossesMiscounted;
        if (due.lost > 0) mark(.lost_by_time);
        for (due.probes, 0..) |n, i| {
            if (n == 0) continue;
            if (w.r.amplification_blocked) return error.ProbeWhileBlocked;
            if (w.r.spaces[i].eliciting > 0) mark(.probe) else mark(.unblock);
        }
        try check.timeoutHandled(&w.r, w.now);
    }

    fn receive(w: *World, src: anytype) !void {
        const s = space(src);
        const base: u62 = switch (s) {
            .application => w.r.received.largest,
            else => w.r.received_early[@backingInt(s)].largest,
        } orelse 0;
        for (0..1 + src.index(4)) |_| {
            const pn = if (src.index(16) == 0) number(src, u62) else (base +| number(src, u4)) -| number(src, u12);
            switch (w.r.packetReceived(w.now, s, pn, src.index(3) != 0, @fromBackingInt(src.value(u2)))) {
                .new => if (!w.r.ackPending(s)) return error.NothingPending,
                .duplicate => mark(.duplicate),
                .too_old => mark(.too_old),
                .discarded => mark(.discarded),
            }
        }
        if (src.index(3) == 0 or w.r.spaces[@backingInt(s)].discarded) return;
        var buf: [300]u8 = undefined;
        const room = if (src.index(2) == 0) buf.len else src.index(80);
        const owed = w.r.ackPending(s);
        const w2 = w.r.writeAck(w.now, s, buf[0..room]) orelse {
            if (room > 40) return error.NothingFits;
            return mark(.ack_no_room);
        };
        mark(.ack_written);
        // Owed until a packet carries it.
        if (w.r.ackPending(s) != owed) return error.ForgottenBeforeSent;
        const before = w.r.spaces[@backingInt(s)].next;
        const pn = w.r.nextPacketNumber(s) catch return;
        try w.r.packetSent(w.failing.allocator(), w.now, s, .{ .number = pn, .size = 40, .ack_eliciting = false, .acked = w2.largest, .record = .{ .id = std.math.maxInt(u64) } });
        if (w.r.ackPending(s)) return error.StillPending;
        if (pn != before) w.leftOut(before);
        const p = try frame.parse(buf[0..w2.len]);
        if (p.len != w2.len or p.frame.ack.largest != w2.largest) return error.AckMiswritten;
    }

    fn event(w: *World, src: anytype) !void {
        const dropped = w.l.count(.dropped);
        switch (src.index(9)) {
            0 => try w.r.discardSpace(w.failing.allocator(), w.now, if (src.index(8) == 0) .application else space(src), &w.l),
            1 => try w.r.rejectEarlyData(w.now, &w.l),
            2 => if (src.index(4) == 0) try w.r.retryReceived(w.now, &w.l),
            3 => w.r.setAmplificationBlocked(w.now, src.index(3) == 0),
            4 => w.r.setMaxDatagram(w.now, src.value(u16)),
            5 => {
                if (w.r.other == null) w.r.leavePath(w.now, &w.kept) else w.r.replacePath(w.now);
                if (w.r.current.in_flight != 0) return error.NewPathInUse;
                mark(.path_given_up);
            },
            6 => if (src.index(2) == 0) w.r.forgetPath() else if (w.r.other != null) w.r.returnToPath(w.now),
            7 => if (src.index(2) == 0) w.r.handshakeKeysInstalled(w.now) else w.r.handshakeConfirmed(w.now),
            // They come with the handshake.
            else => if (!w.r.confirmed) w.r.setPeerParameters(number(src, u64), src.valueRangeAtMost(u5, 0, 20)),
        }
        if (w.l.count(.dropped) > dropped) mark(.dropped);
    }

    /// What is under way must come to an end without help.
    fn alive(w: *World) !void {
        const r = &w.r;
        if (r.amplification_blocked) return;
        const waiting = r.spaces[0].eliciting + r.spaces[1].eliciting + (if (r.confirmed) r.spaces[2].eliciting else 0);
        // A client speaks first; from then on it is never without a timer until it is confirmed.
        const client_waits = !r.peer_validated and w.l.fates.items.len > 0;
        if ((waiting > 0 or client_waits) and r.nextTimeout() == null) {
            // Unless the time lies beyond the end of the clock.
            if (w.now < 1 << 62 and r.peer_ack_delay < 1 << 30 and r.path().rtt.probeTimeout() < 1 << 30) return error.NothingWillHappen;
        }
    }
};

fn fuzzRecovery(comptime Source: type, src: *Source, gpa: std.mem.Allocator) !void {
    var seed: [16]u8 = undefined;
    std.mem.writeInt(u128, &seed, src.value(u128), .little);
    var w: World = .{
        .r = .init(.{
            .side = if (src.index(2) == 0) .client else .server,
            .seed = seed,
            .algorithm = ([_]@import("congestion.zig").Algorithm{ .new_reno, .cubic, .bbr })[src.index(3)],
            // From the seed, so that the choices of an input stay where they were.
            .marks = if (seed[15] & 1 == 0) .classic else .l4s,
            .max_datagram = if (src.index(4) == 0) src.value(u16) else 1200,
            .initial_rtt = if (src.index(8) == 0) number(src, u64) else 333 * ms,
            .max_ack_delay = if (src.index(8) == 0) number(src, u64) else 25 * ms,
            .ack_delay_exponent = src.valueRangeAtMost(u5, 0, 20),
        }),
        .l = .{ .gpa = gpa },
        .failing = .init(gpa, .{}),
    };
    defer w.l.deinit();
    defer w.r.deinit(gpa);
    if (src.index(4) == 0) w.r.setPeerParameters(number(src, u64), src.valueRangeAtMost(u5, 0, 20));
    if (src.index(3) != 0) w.r.handshakeConfirmed(w.now);
    if (src.index(32) == 0) {
        const s = &w.r.spaces[2];
        s.next = @as(u64, (1 << 62) - 1) - number(src, u8);
        s.skips.?.next = s.next + number(src, u6);
    }

    const busy = 1 + src.index(5);
    for (0..40 + src.index(260)) |_| {
        switch (src.index(16)) {
            0...6 => for (0..busy) |_| {
                try w.send(src);
                try check.invariants(&w.r, &w.l);
            },
            7...10 => try w.acknowledge(src),
            11...13 => try w.timePasses(src),
            14 => try w.receive(src),
            else => if (src.index(3) == 0) try w.event(src),
        }
        try check.invariants(&w.r, &w.l);
        try w.alive();
    }
    for ([_]Space{ .initial, .handshake, .application }) |s| try w.r.discardSpace(w.failing.allocator(), w.now, s, &w.l);
    try check.invariants(&w.r, &w.l);
    if (w.r.current.in_flight != 0 or (w.r.other != null and w.kept.in_flight != 0)) return error.SomethingLeft;
}

fn smithRecovery(_: void, smith: *std.testing.Smith) !void {
    try fuzzRecovery(std.testing.Smith, smith, testing.allocator);
}

test "fuzz: loss detection against an arbitrary peer" {
    try testing.fuzz({}, smithRecovery, .{});
}

test "fuzz driver: QUIC_FUZZ (recovery)" {
    try fuzz_driver.run(fuzzRecovery, .{ .prefix = "QUIC_FUZZ", .name = "quic-recovery" });
}

test "fuzz harness: recovery, 1000 seeds, reaches every outcome" {
    counts = @splat(0);
    for (0..1000) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzRecovery(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("quic-recovery seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: quic-recovery label {t} never hit\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
