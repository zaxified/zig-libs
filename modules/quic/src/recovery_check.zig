// SPDX-License-Identifier: MIT

//! Test only: a handler that knows every packet, and the invariants of `recovery` that hold after
//! every step whatever happened.

const std = @import("std");
const recovery = @import("recovery.zig");
const recovery_path = @import("recovery_path.zig");
const Instant = @import("types.zig").Instant;

/// The record is the ordinal of the packet in `Ledger.fates`.
pub const Record = struct { id: u64 };
pub const Recovery = recovery.Recovery(Record);

pub const Fate = enum { flying, acked, lost, dropped };

pub const Ledger = struct {
    gpa: std.mem.Allocator,
    fates: std.ArrayList(Fate) = .empty,
    counts: [4]usize = @splat(0),
    wrong: usize = 0,
    /// Fail the n-th call from now, to see what an allocation failure above leaves behind.
    fail_in: ?usize = null,

    pub fn deinit(l: *Ledger) void {
        l.fates.deinit(l.gpa);
    }

    pub fn add(l: *Ledger) !Record {
        try l.fates.append(l.gpa, .flying);
        return .{ .id = l.fates.items.len - 1 };
    }

    fn put(l: *Ledger, record: Record, fate: Fate) error{OutOfMemory}!void {
        const f = &l.fates.items[@intCast(record.id)];
        if (f.* != .flying) l.wrong += 1;
        f.* = fate;
        l.counts[@backingInt(fate)] += 1;
        if (l.fail_in) |*n| {
            if (n.* == 0) {
                l.fail_in = null;
                return error.OutOfMemory;
            }
            n.* -= 1;
        }
    }

    pub fn count(l: *const Ledger, fate: Fate) usize {
        return l.counts[@backingInt(fate)];
    }

    pub fn onAcked(l: *Ledger, _: recovery.Space, _: recovery.Packet, record: Record) error{OutOfMemory}!void {
        return l.put(record, .acked);
    }

    pub fn onLost(l: *Ledger, _: recovery.Space, _: recovery.Packet, record: Record) error{OutOfMemory}!void {
        return l.put(record, .lost);
    }

    pub fn onDropped(l: *Ledger, _: recovery.Space, _: recovery.Packet, record: Record) error{OutOfMemory}!void {
        return l.put(record, .dropped);
    }
};

/// `ledger` holds a record for every packet in the tables, and for no other a `flying`.
pub fn invariants(r: *Recovery, ledger: *const Ledger) !void {
    if (ledger.wrong != 0) return error.PacketSettledTwice;
    var flying: usize = 0;
    var in_flight: [2]u64 = .{ 0, 0 };
    var eliciting_total: usize = 0;
    // The packet threshold never falls below 3 and never passes its cap, on either path.
    var threshold: u16 = 0;
    for ([_]?*const recovery_path.Path{ &r.current, r.other }) |maybe| if (maybe) |p| {
        if (p.reorder < recovery.packet_threshold or p.reorder > recovery_path.Path.max_packet_threshold) return error.PacketThresholdOutOfRange;
        threshold = @max(threshold, p.reorder);
        // Nor does the time threshold leave 9/8 to 2 round trips.
        if (p.reorder_time < recovery_path.Path.time_threshold or p.reorder_time > recovery_path.Path.max_time_threshold) return error.TimeThresholdOutOfRange;
        if (!r.adapts and (p.reorder != recovery.packet_threshold or p.reorder_time != recovery_path.Path.time_threshold)) return error.ThresholdMoved;
    };
    // A threshold that adapts also falls back to 3 (persistent congestion, another path), and what was kept
    // under the higher one stays until losses are looked for again: only the cap bounds that.
    if (r.adapts) threshold = recovery_path.Path.max_packet_threshold;
    // A reduction can be taken back only while its recovery period lasts, or after persistent congestion ended
    // that period and before the next one, and only with packets still missing.
    if (r.undo) |u| if ((r.current.recovery_start == null) != u.collapsed or u.spurious >= u.lost) return error.UndoWithoutPeriod;
    // What is remembered as lost was sent, and on a path that somebody still has.
    for (r.gone.slice()) |run| {
        if (run.count == 0 or run.first + run.count > r.spaces[2].next) return error.LostRunOutOfRange;
        if (run.path != r.active and r.other == null) return error.PathOfNobody;
    }
    if (r.gone.near_count != 0) {
        if (r.gone.top() >= r.spaces[2].next) return error.LostRunOutOfRange;
        if (r.gone.near_path != r.active and r.other == null) return error.PathOfNobody;
    }
    for (&r.spaces) |*s| {
        var eliciting: usize = 0;
        var before: ?u62 = null;
        for (0..s.sent.len) |i| {
            const e = s.sent.at(i);
            if (before != null and before.? >= e.pn) return error.TableOutOfOrder;
            before = e.pn;
            if (e.pn >= s.next) return error.NumberFromTheFuture;
            if (s.largest_acked) |l| {
                // What bounds the work of an ACK: nothing old stays.
                if (!e.flags.settled and e.pn < l and l - e.pn > @as(u64, threshold) + 4) return error.OldEntryKept;
            }
            // Nobody has the path it names.
            if (e.flags.path != r.active and r.other == null) return error.PathOfNobody;
            if (e.flags.settled) continue;
            flying += 1;
            if (ledger.fates.items[@intCast(e.record.id)] != .flying) return error.SettledPacketInTable;
            if (e.flags.in_flight) in_flight[e.flags.path] += e.size;
            eliciting += @intFromBool(e.flags.ack_eliciting);
        }
        // A number to leave out that has been passed would be the last one ever left out.
        if (s.skips) |k| if (k.next < s.next) return error.SkipPassed;
        if (s.sent.len > 0 and s.sent.at(0).flags.settled) return error.SettledPacketInFront;
        if (eliciting != s.eliciting) return error.ElicitingCount;
        // Data that is held back has the timer too.
        eliciting_total += eliciting + @intFromBool(s.held);
    }
    if (flying != ledger.fates.items.len - ledger.count(.acked) - ledger.count(.lost) - ledger.count(.dropped)) return error.PacketMissing;
    const both: [2]?*const recovery_path.Path = if (r.active == 0) .{ &r.current, r.other } else .{ r.other, &r.current };
    for (both, in_flight) |maybe, n| {
        const p = maybe orelse {
            if (n != 0) return error.InFlightNowhere;
            continue;
        };
        if (p.in_flight != n) return error.BytesInFlight;
        const window = p.congestion.window();
        if (window < 2 * @as(u64, p.max_datagram) or window > @import("congestion.zig").max_window) return error.WindowOutOfRange;
        if (p.pacer.tokens > p.pacer.capacity) return error.PacerOverfull;
    }
    // A BBR path that has sent has the model of its place, and its window is the model's.
    for (both, r.models, in_flight) |maybe, model, n| {
        const p = maybe orelse continue;
        switch (p.congestion) {
            .bbr => |*b| if (b.model) |m| {
                if (m != model) return error.ModelOfAnotherPath;
                if (m.window != b.window) return error.WindowNotTheModels;
                // Marks are answered by their share exactly where the packets leave as ECT(1).
                if (m.by_share != (r.ect == .ect1)) return error.ModelAnswersMarksTheOtherWay;
                if (m.mark_share > 1024) return error.ShareAboveOne;
                // And only there is the queue judged.
                if (!m.queue.valid() or !m.by_share and (m.queue.classic or m.queue.packets != 0)) return error.QueueJudgedWrong;
            } else if (n != 0) return error.InFlightWithoutModel,
            else => {},
        }
    }
    // Nothing in flight: no acknowledgment will come, so the sender must not wait for one.
    for (both) |maybe| {
        const p = maybe orelse continue;
        if (p.in_flight != 0) continue;
        var copy = r.*;
        copy.current = p.*;
        if (copy.mayTransmit(p.last_sent) == .congested) return error.CongestedWithNothingInFlight;
    }
    if (r.timer) |t| {
        const nothing = switch (t.kind) {
            .loss => flying == 0,
            .probe => eliciting_total == 0,
            .unblock => r.peer_validated and !r.patient,
        };
        if (nothing) return error.TimerForNothing;
        if (t.kind != .loss and r.amplification_blocked) return error.TimerWhileBlocked;
    }
}

/// After `handleTimeout(now)`.
pub fn timeoutHandled(r: *const Recovery, now: Instant) !void {
    if (r.nextTimeout()) |t| if (t <= now) return error.TimeoutNotHandled;
}

const frame = @import("frame.zig");
pub const ms = std.time.ns_per_ms;

/// One end with a clock, and short words for what a test does to it.
pub const Subject = struct {
    gpa: std.mem.Allocator,
    r: Recovery,
    l: Ledger,
    now: Instant = 1000 * ms,

    pub fn init(gpa: std.mem.Allocator, o: recovery.Options) Subject {
        return .{ .gpa = gpa, .r = .init(o), .l = .{ .gpa = gpa } };
    }

    /// A server after the handshake, NewReno, no number skipped, ECN off.
    pub fn plain(gpa: std.mem.Allocator) Subject {
        var s: Subject = .init(gpa, .{ .side = .server, .seed = @splat(1), .algorithm = .new_reno });
        s.r.spaces[2].skips = null;
        s.r.current.ecn.state = .failed;
        s.r.handshakeConfirmed(s.now);
        return s;
    }

    pub fn deinit(s: *Subject) void {
        s.r.deinit(s.gpa);
        s.l.deinit();
    }

    pub const Kind = struct { size: u16 = 1200, eliciting: bool = true, in_flight: bool = true, acked: ?u62 = null, zero_rtt: bool = false, mtu_probe: bool = false, ecn: ?@import("types.zig").Ecn = null };

    pub fn send(s: *Subject, space: recovery.Space, k: Kind) !u62 {
        const pn = try s.r.nextPacketNumber(space);
        const tracked = k.eliciting or k.in_flight;
        try s.r.packetSent(s.gpa, s.now, space, .{
            .number = pn,
            .size = k.size,
            .ack_eliciting = k.eliciting,
            .in_flight = k.in_flight,
            .ecn = k.ecn orelse s.r.ecnToSend(),
            .acked = k.acked,
            .zero_rtt = k.zero_rtt,
            .mtu_probe = k.mtu_probe,
            .record = if (tracked) try s.l.add() else .{ .id = std.math.maxInt(u64) },
        });
        try invariants(&s.r, &s.l);
        return pn;
    }

    pub fn sendMany(s: *Subject, space: recovery.Space, n: usize) !void {
        for (0..n) |_| _ = try s.send(space, .{});
    }

    pub const AckOptions = struct { delay: u62 = 0, ecn: ?frame.EcnCounts = null };

    /// `ranges` highest first, as pairs (smallest, largest).
    pub fn ack(s: *Subject, space: recovery.Space, ranges: []const frame.Range, o: AckOptions) !Recovery.Outcome {
        var buf: [4096]u8 = undefined;
        const n = try frame.writeAck(&buf, o.delay, ranges, o.ecn);
        const parsed = try frame.parse(buf[0..n]);
        const out = try s.r.ackReceived(s.gpa, s.now, space, &parsed.frame.ack, &s.l);
        try invariants(&s.r, &s.l);
        return out;
    }

    pub fn ackOne(s: *Subject, space: recovery.Space, smallest: u62, largest: u62) !Recovery.Outcome {
        return s.ack(space, &.{.{ .smallest = smallest, .largest = largest }}, .{});
    }

    /// Goes to the next timeout and handles it.
    pub fn fire(s: *Subject) !Recovery.Due {
        s.now = @max(s.now, s.r.nextTimeout() orelse return error.NoTimeout);
        const due = try s.r.handleTimeout(s.now, &s.l);
        try invariants(&s.r, &s.l);
        try timeoutHandled(&s.r, s.now);
        return due;
    }
};
