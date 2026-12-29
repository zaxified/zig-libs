// SPDX-License-Identifier: MIT

//! `recovery` against the pseudo-code of RFC 9002, appendices A and B, on random traces.
//!
//! `Rfc` is the text of the appendices line by line, with its names, its zeroes for "none" and its
//! lists: slow and easy to compare with the RFC. Where this implementation differs on purpose the
//! line says DIFFERS and why. Both get the same events; after each one every number has to agree.
//! The code components of the RFC are under the Revised BSD License; this is a transcription.

const std = @import("std");
const testing = std.testing;
const recovery = @import("recovery.zig");
const check = @import("recovery_check.zig");
const frame = @import("frame.zig");
const Space = recovery.Space;
const Range = frame.Range;
const ms = check.ms;

const infinite = std.math.maxInt(u64);

const kPacketThreshold = 3;
const kGranularity = 1 * ms;
const kInitialRtt = 333 * ms;
const kPersistentCongestionThreshold = 3;
const max_datagram_size = 1200;
const kInitialWindow = 12000;
const kMinimumWindow = 2 * max_datagram_size;

const Rfc = struct {
    const SentPacket = struct { packet_number: u64, ack_eliciting: bool, in_flight: bool, sent_bytes: u64, time_sent: u64 };
    const List = std.ArrayList(SentPacket);

    gpa: std.mem.Allocator,
    now: u64 = 0,
    // Facts about the endpoint.
    is_server: bool,
    has_handshake_keys: bool = false,
    has_received_handshake_ack: bool = false,
    handshake_confirmed: bool = false,
    at_anti_amplification_limit: bool = false,
    max_ack_delay: u64 = 25 * ms,
    // A.3
    latest_rtt: u64 = 0,
    smoothed_rtt: u64 = kInitialRtt,
    rttvar: u64 = kInitialRtt / 2,
    min_rtt: u64 = 0,
    first_rtt_sample: u64 = 0,
    loss_detection_timer: u64 = 0,
    pto_count: u6 = 0,
    time_of_last_ack_eliciting_packet: [3]u64 = @splat(0),
    largest_acked_packet: [3]u64 = @splat(infinite),
    loss_time: [3]u64 = @splat(0),
    sent_packets: [3]List = @splat(.empty),
    // B.2
    ecn_ce_counters: [3]u64 = @splat(0),
    bytes_in_flight: u64 = 0,
    congestion_window: f64 = kInitialWindow,
    congestion_recovery_start_time: u64 = 0,
    ssthresh: f64 = std.math.inf(f64),
    /// The last time the window had to count as in full use, and the last time it was allowed to;
    /// see IsAppOrFlowControlLimited.
    must_full: u64 = 0,
    may_full: u64 = 0,
    /// Octets of the ACK in hand that may grow the window or not.
    grey: u64 = 0,
    /// What SendOne… asks for.
    probe: ?struct { space: usize, one: bool } = null,
    lost_log: std.ArrayList(u64) = .empty,

    fn deinit(o: *Rfc) void {
        for (&o.sent_packets) |*l| l.deinit(o.gpa);
        o.lost_log.deinit(o.gpa);
    }

    // A.5
    fn OnPacketSent(o: *Rfc, packet_number: u64, pn_space: usize, ack_eliciting: bool, in_flight: bool, sent_bytes: u64) !void {
        try o.sent_packets[pn_space].append(o.gpa, .{ .packet_number = packet_number, .time_sent = o.now, .ack_eliciting = ack_eliciting, .in_flight = in_flight, .sent_bytes = sent_bytes });
        if (in_flight) {
            if (ack_eliciting) o.time_of_last_ack_eliciting_packet[pn_space] = o.now;
            o.bytes_in_flight += sent_bytes;
            o.SetLossDetectionTimer();
        }
    }

    fn IncludesAckEliciting(packets: []const SentPacket) bool {
        for (packets) |p| if (p.ack_eliciting) return true;
        return false;
    }

    // A.7. `ranges` highest first.
    fn OnAckReceived(o: *Rfc, ranges: []const Range, ack_delay: u64, ce_counter: ?u64, pn_space: usize) !void {
        const largest_acked = ranges[0].largest;
        const before = o.largest_acked_packet[pn_space];
        if (o.largest_acked_packet[pn_space] == infinite) {
            o.largest_acked_packet[pn_space] = largest_acked;
        } else {
            o.largest_acked_packet[pn_space] = @max(o.largest_acked_packet[pn_space], largest_acked);
        }
        const advanced = before == infinite or largest_acked > before;

        var newly_acked_packets: List = .empty;
        defer newly_acked_packets.deinit(o.gpa);
        const sent = &o.sent_packets[pn_space];
        var i: usize = 0;
        while (i < sent.items.len) {
            const p = sent.items[i];
            const acked = for (ranges) |r| {
                if (p.packet_number >= r.smallest and p.packet_number <= r.largest) break true;
            } else false;
            if (acked) try newly_acked_packets.append(o.gpa, sent.orderedRemove(i)) else i += 1;
        }
        if (newly_acked_packets.items.len == 0) return;
        // DIFFERS: packets with nothing but an ACK are not kept, so an ACK that brings only such a
        // one is seen only if it raises the largest number.
        const flying = for (newly_acked_packets.items) |p| {
            if (p.in_flight) break true;
        } else false;
        if (!flying and !advanced) return;

        const last = newly_acked_packets.items[newly_acked_packets.items.len - 1];
        // DIFFERS: for the same reason such a packet gives no RTT sample.
        if (last.packet_number == largest_acked and last.in_flight and IncludesAckEliciting(newly_acked_packets.items)) {
            // DIFFERS: at least one nanosecond, because the pacer divides by it.
            o.latest_rtt = @max(1, o.now - last.time_sent);
            o.UpdateRtt(ack_delay);
        }

        if (ce_counter) |ce| {
            // B.7 ProcessECN. DIFFERS: `sent_packets[ack.largest_acked]` is gone by now, so it is the
            // newest one just acknowledged; and only an ACK that raises the largest number is asked.
            var newest: u64 = 0;
            for (newly_acked_packets.items) |p| if (p.in_flight) {
                newest = p.time_sent;
            };
            if (advanced and flying and ce > o.ecn_ce_counters[pn_space]) {
                o.ecn_ce_counters[pn_space] = ce;
                o.OnCongestionEvent(newest);
            }
        }

        var lost_packets = try o.DetectAndRemoveLostPackets(pn_space, newly_acked_packets.items);
        defer lost_packets.deinit(o.gpa);
        if (lost_packets.items.len != 0) o.OnPacketsLost(lost_packets.items, newly_acked_packets.items);
        o.OnPacketsAcked(newly_acked_packets.items);

        if (pn_space == 1) o.has_received_handshake_ack = true;
        if (o.PeerCompletedAddressValidation()) o.pto_count = 0;
        o.SetLossDetectionTimer();
    }

    fn UpdateRtt(o: *Rfc, reported: u64) void {
        if (o.first_rtt_sample == 0) {
            o.min_rtt = o.latest_rtt;
            o.smoothed_rtt = o.latest_rtt;
            o.rttvar = o.latest_rtt / 2;
            o.first_rtt_sample = o.now;
            return;
        }
        var ack_delay = reported;
        o.min_rtt = @min(o.min_rtt, o.latest_rtt);
        if (o.handshake_confirmed) ack_delay = @min(ack_delay, o.max_ack_delay);
        var adjusted_rtt = o.latest_rtt;
        if (o.latest_rtt >= o.min_rtt + ack_delay) adjusted_rtt = o.latest_rtt - ack_delay;
        const diff = if (o.smoothed_rtt > adjusted_rtt) o.smoothed_rtt - adjusted_rtt else adjusted_rtt - o.smoothed_rtt;
        o.rttvar = (3 * o.rttvar + diff) / 4;
        o.smoothed_rtt = @max(1, (7 * o.smoothed_rtt + adjusted_rtt) / 8);
    }

    // A.8
    fn GetLossTimeAndSpace(o: *Rfc) struct { u64, usize } {
        var time = o.loss_time[0];
        var space: usize = 0;
        for ([_]usize{ 1, 2 }) |pn_space| {
            // The text compares with a loss time of 0 as if it were a time; meant is "set".
            if (o.loss_time[pn_space] != 0 and (time == 0 or o.loss_time[pn_space] < time)) {
                time = o.loss_time[pn_space];
                space = pn_space;
            }
        }
        return .{ time, space };
    }

    fn inFlight(o: *const Rfc, space: usize) bool {
        return IncludesAckEliciting(o.sent_packets[space].items);
    }

    fn noAckElicitingInFlight(o: *const Rfc) bool {
        return !o.inFlight(0) and !o.inFlight(1) and !o.inFlight(2);
    }

    fn GetPtoTimeAndSpace(o: *Rfc) struct { u64, usize } {
        const backoff = @as(u64, 1) << o.pto_count;
        var duration = (o.smoothed_rtt + @max(4 * o.rttvar, kGranularity)) * backoff;
        // DIFFERS: §6.2.2.1 wants a timer from a client whenever the server may be stuck; the text
        // forgets a client with nothing but 0-RTT in flight, which is "in flight" and yet skipped below.
        if (o.noAckElicitingInFlight() or (!o.PeerCompletedAddressValidation() and !o.inFlight(0) and !o.inFlight(1))) {
            std.debug.assert(!o.PeerCompletedAddressValidation());
            return .{ o.now + duration, if (o.has_handshake_keys) 1 else 0 };
        }
        var pto_timeout: u64 = infinite;
        var pto_space: usize = 0;
        for ([_]usize{ 0, 1, 2 }) |space| {
            if (!o.inFlight(space)) continue;
            if (space == 2) {
                if (!o.handshake_confirmed) return .{ pto_timeout, pto_space };
                duration += o.max_ack_delay * backoff;
            }
            const t = o.time_of_last_ack_eliciting_packet[space] + duration;
            if (t < pto_timeout) {
                pto_timeout = t;
                pto_space = space;
            }
        }
        return .{ pto_timeout, pto_space };
    }

    fn PeerCompletedAddressValidation(o: *const Rfc) bool {
        if (o.is_server) return true;
        return o.has_received_handshake_ack or o.handshake_confirmed;
    }

    fn SetLossDetectionTimer(o: *Rfc) void {
        const earliest_loss_time, _ = o.GetLossTimeAndSpace();
        if (earliest_loss_time != 0) {
            o.loss_detection_timer = earliest_loss_time;
            return;
        }
        if (o.is_server and o.at_anti_amplification_limit) {
            o.loss_detection_timer = 0;
            return;
        }
        if (o.noAckElicitingInFlight() and o.PeerCompletedAddressValidation()) {
            o.loss_detection_timer = 0;
            return;
        }
        const timeout, _ = o.GetPtoTimeAndSpace();
        o.loss_detection_timer = if (timeout == infinite) 0 else timeout;
    }

    // A.9
    fn OnLossDetectionTimeout(o: *Rfc) !void {
        const earliest_loss_time, const pn_space = o.GetLossTimeAndSpace();
        if (earliest_loss_time != 0) {
            var lost_packets = try o.DetectAndRemoveLostPackets(pn_space, &.{});
            defer lost_packets.deinit(o.gpa);
            // The text asserts that this is not empty. It can be: a sample taken in another space has
            // lengthened the RTT since the time was set. Then the time is set anew.
            if (lost_packets.items.len != 0) o.OnPacketsLost(lost_packets.items, &.{});
            o.SetLossDetectionTimer();
            return;
        }
        if (!o.inFlight(0) and !o.inFlight(1) and !o.PeerCompletedAddressValidation()) {
            o.probe = .{ .space = if (o.has_handshake_keys) 1 else 0, .one = true };
        } else {
            _, const space = o.GetPtoTimeAndSpace();
            o.probe = .{ .space = space, .one = false };
        }
        o.pto_count += 1;
        // SetLossDetectionTimer() follows when the caller has sent the probes.
    }

    // A.10
    fn DetectAndRemoveLostPackets(o: *Rfc, pn_space: usize, _: []const SentPacket) !List {
        std.debug.assert(o.largest_acked_packet[pn_space] != infinite);
        o.loss_time[pn_space] = 0;
        var lost_packets: List = .empty;
        errdefer lost_packets.deinit(o.gpa);
        const longer = @max(o.latest_rtt, o.smoothed_rtt);
        const loss_delay = @max(longer + longer / 8, kGranularity);
        const sent = &o.sent_packets[pn_space];
        var i: usize = 0;
        while (i < sent.items.len) {
            const unacked = sent.items[i];
            if (unacked.packet_number > o.largest_acked_packet[pn_space]) {
                i += 1;
                continue;
            }
            // `time_sent <= now() - loss_delay`, written so that it cannot go below zero.
            if (unacked.time_sent + loss_delay <= o.now or
                o.largest_acked_packet[pn_space] >= unacked.packet_number + kPacketThreshold)
            {
                _ = sent.orderedRemove(i);
                // DIFFERS: one with nothing but an ACK is not told to anybody.
                if (unacked.in_flight) {
                    try lost_packets.append(o.gpa, unacked);
                    try o.lost_log.append(o.gpa, unacked.packet_number);
                }
            } else {
                // DIFFERS: nor does it hold a timer.
                if (unacked.in_flight) {
                    const t = unacked.time_sent + loss_delay;
                    o.loss_time[pn_space] = if (o.loss_time[pn_space] == 0) t else @min(o.loss_time[pn_space], t);
                }
                i += 1;
            }
        }
        return lost_packets;
    }

    // A.11
    fn OnPacketNumberSpaceDiscarded(o: *Rfc, pn_space: usize) void {
        // B.9 RemoveFromBytesInFlight
        for (o.sent_packets[pn_space].items) |p| {
            if (p.in_flight) o.bytes_in_flight -= p.sent_bytes;
        }
        o.sent_packets[pn_space].clearRetainingCapacity();
        o.time_of_last_ack_eliciting_packet[pn_space] = 0;
        o.loss_time[pn_space] = 0;
        o.pto_count = 0;
        o.SetLossDetectionTimer();
    }

    // B.5
    fn InCongestionRecovery(o: *const Rfc, sent_time: u64) bool {
        return sent_time <= o.congestion_recovery_start_time;
    }

    /// The RFC leaves the test open and says (§7.8): a sender is not limited by the application
    /// when the window is full, or when it "would have fully utilized the congestion window without
    /// pacing delay". The trace knows what it still wanted to send, `wanted`; pacing holds back
    /// no more than one burst, and a burst is at most the initial window (§7.7).
    ///
    /// The implementation cannot know `wanted`. It may also count a window that is nearly used: by
    /// half, or up to one burst. Between the two either answer is right.
    fn Refused(o: *Rfc, wanted: u64) void {
        const window: u64 = @intFromFloat(o.congestion_window);
        const would = o.bytes_in_flight + @min(wanted, kInitialWindow);
        const half = 2 * o.bytes_in_flight >= window;
        const full = o.bytes_in_flight + max_datagram_size > window;
        if (full or (half and would >= window)) o.must_full = o.now;
        if (full or half or would >= window or o.bytes_in_flight + kInitialWindow >= window) o.may_full = o.now;
    }

    fn IsAppOrFlowControlLimited(o: *const Rfc, sent_time: u64) bool {
        return o.must_full < sent_time;
    }

    fn OnPacketsAcked(o: *Rfc, acked_packets: []const SentPacket) void {
        for (acked_packets) |acked_packet| o.OnPacketAcked(acked_packet);
    }

    fn OnPacketAcked(o: *Rfc, acked_packet: SentPacket) void {
        if (!acked_packet.in_flight) return;
        o.bytes_in_flight -= acked_packet.sent_bytes;
        if (o.InCongestionRecovery(acked_packet.time_sent)) return;
        if (o.IsAppOrFlowControlLimited(acked_packet.time_sent)) {
            if (o.may_full >= acked_packet.time_sent) o.grey += acked_packet.sent_bytes;
            return;
        }
        const sent_bytes: f64 = @floatFromInt(acked_packet.sent_bytes);
        if (o.congestion_window < o.ssthresh) {
            o.congestion_window += sent_bytes;
        } else {
            o.congestion_window += max_datagram_size * sent_bytes / o.congestion_window;
        }
    }

    // B.6
    fn OnCongestionEvent(o: *Rfc, sent_time: u64) void {
        if (o.InCongestionRecovery(sent_time)) return;
        o.congestion_recovery_start_time = o.now;
        o.ssthresh = o.congestion_window * 0.5;
        o.congestion_window = @max(o.ssthresh, kMinimumWindow);
        // DIFFERS: MaybeSendOnePacket() is not done; §7.3.2 allows, does not ask for it.
    }

    // B.8
    fn OnPacketsLost(o: *Rfc, lost_packets: []const SentPacket, acked: []const SentPacket) void {
        var sent_time_of_last_loss: u64 = 0;
        for (lost_packets) |lost_packet| {
            o.bytes_in_flight -= lost_packet.sent_bytes;
            sent_time_of_last_loss = @max(sent_time_of_last_loss, lost_packet.time_sent);
        }
        if (sent_time_of_last_loss != 0) o.OnCongestionEvent(sent_time_of_last_loss);
        if (o.first_rtt_sample == 0) return;
        if (o.InPersistentCongestion(lost_packets, acked)) {
            o.congestion_window = kMinimumWindow;
            o.congestion_recovery_start_time = 0;
            // DIFFERS: the pseudo-code leaves this out; §5.2 says SHOULD.
            o.min_rtt = o.latest_rtt;
        }
    }

    /// §7.6.2 in words only: two ack-eliciting packets of `pc_lost`, all between them lost, further
    /// apart than the duration of §7.6.1.
    fn InPersistentCongestion(o: *const Rfc, lost: []const SentPacket, acked: []const SentPacket) bool {
        const duration = (o.smoothed_rtt + @max(4 * o.rttvar, kGranularity) + o.max_ack_delay) * kPersistentCongestionThreshold;
        for (lost, 0..) |a, i| {
            if (!a.ack_eliciting or a.time_sent <= o.first_rtt_sample) continue;
            for (lost[i..]) |b| {
                if (!b.ack_eliciting) continue;
                const between = for (acked) |p| {
                    if (p.in_flight and p.packet_number > a.packet_number and p.packet_number < b.packet_number) break true;
                } else false;
                if (!between and b.time_sent - a.time_sent > duration) return true;
            }
        }
        return false;
    }
};

// ── Traces ──────────────────────────────────────────────────────────────────

const Coverage = struct {
    steps: usize = 0,
    lost: usize = 0,
    acked: usize = 0,
    probes: [3]usize = @splat(0),
    unblocks: usize = 0,
    persistent: usize = 0,
    congestion: usize = 0,
    marks: usize = 0,
    late_acks: usize = 0,
    discarded: usize = 0,
    /// ACKs after which either window was right.
    grey: usize = 0,
    /// Refusals of the pacer.
    paced: usize = 0,
    loss_timers: usize = 0,
    avoidance: usize = 0,
};

const Trace = struct {
    s: check.Subject,
    o: Rfc,
    rand: std.Random,
    /// Per space: sent and not yet decided whether it arrives.
    wire: [3]std.ArrayList(u62) = @splat(.empty),
    arrived: [3]std.DynamicBitSetUnmanaged = @splat(.{}),
    ect0: [3]u62 = @splat(0),
    ce: [3]u62 = @splat(0),
    marked: [3]std.DynamicBitSetUnmanaged = @splat(.{}),
    acks: std.ArrayList(struct { space: usize, ranges: [32]Range, n: usize, ect0: u62, ce: u62, at: u64 }) = .empty,
    gone: [3]bool = @splat(false),
    cov: *Coverage,
    /// Phases of some dozen steps: nothing gets through, or nothing new is sent.
    phase: enum { normal, blackout, quiet } = .normal,
    phase_left: usize = 0,
    handshake_late: usize = 0,

    const limit = 40_000;

    fn init(gpa: std.mem.Allocator, rand: std.Random, side: @import("types.zig").Side, cov: *Coverage) !Trace {
        var t: Trace = .{
            // DIFFERS when left on: the appendices neither take a reduction back nor raise kPacketThreshold.
            .s = .init(gpa, .{ .side = side, .seed = @splat(3), .algorithm = .new_reno, .undo_spurious = false, .adapt_reordering = false }),
            .o = .{ .gpa = gpa, .is_server = side == .server },
            .rand = rand,
            .cov = cov,
        };
        // Skipped numbers have a test of their own; the pseudo-code assumes there are none.
        t.s.r.spaces[2].skips = null;
        for (&t.arrived) |*b| b.* = try .initEmpty(gpa, limit);
        for (&t.marked) |*b| b.* = try .initEmpty(gpa, limit);
        return t;
    }

    fn deinit(t: *Trace) void {
        const gpa = t.s.gpa;
        for (&t.wire) |*w| w.deinit(gpa);
        for (&t.arrived) |*b| b.deinit(gpa);
        for (&t.marked) |*b| b.deinit(gpa);
        t.acks.deinit(gpa);
        t.o.deinit();
        t.s.deinit();
    }

    fn chance(t: *Trace, percent: u8) bool {
        return t.rand.uintLessThan(u8, 100) < percent;
    }

    fn send(t: *Trace, space: usize, ack_eliciting: bool, in_flight: bool) !void {
        const size = if (in_flight) t.rand.intRangeAtMost(u16, 40, 1200) else 40;
        const ecn = t.s.r.ecnToSend();
        const pn = try t.s.send(@fromBackingInt(@intCast(space)), .{ .size = size, .eliciting = ack_eliciting, .in_flight = in_flight });
        try t.o.OnPacketSent(pn, space, ack_eliciting, in_flight, size);
        if (in_flight and t.s.r.path().windowFull()) t.o.Refused(0);
        try t.wire[space].append(t.s.gpa, pn);
        if (ecn == .ect0) t.marked[space].set(@intCast(pn));
    }

    fn sendWhatIsAllowed(t: *Trace, space: usize, n: usize) !void {
        for (0..n) |i| {
            const permit = t.s.r.mayTransmit(t.s.now);
            if (permit != .octets) {
                t.cov.paced += @intFromBool(permit == .paced);
                t.o.Refused((n - i) * max_datagram_size);
                return;
            }
            try t.send(space, !t.chance(4), true);
        }
    }

    fn deliver(t: *Trace, space: usize, loss: u8, ce: u8) void {
        const w = &t.wire[space];
        if (w.items.len == 0) return;
        const i = if (t.chance(85)) 0 else t.rand.uintLessThan(usize, w.items.len);
        const pn = w.orderedRemove(i);
        if (t.chance(loss)) return;
        t.arrived[space].set(@intCast(pn));
        if (t.marked[space].isSet(@intCast(pn))) {
            if (t.chance(ce)) {
                t.ce[space] += 1;
                t.cov.marks += 1;
            } else t.ect0[space] += 1;
        }
    }

    fn makeAck(t: *Trace, space: usize) !void {
        var a = try t.acks.addOne(t.s.gpa);
        a.space = space;
        a.n = 0;
        a.at = t.s.now;
        a.ect0 = t.ect0[space];
        a.ce = t.ce[space];
        var pn = t.s.r.spaces[space].next;
        while (pn > 0 and a.n < 32) {
            pn -= 1;
            if (!t.arrived[space].isSet(@intCast(pn))) continue;
            const largest = pn;
            while (pn > 0 and t.arrived[space].isSet(@intCast(pn - 1))) pn -= 1;
            a.ranges[a.n] = .{ .smallest = @intCast(pn), .largest = @intCast(largest) };
            a.n += 1;
        }
        if (a.n == 0) _ = t.acks.pop();
    }

    fn takeAck(t: *Trace) !void {
        if (t.acks.items.len == 0) return;
        const i = if (t.chance(85)) 0 else t.rand.uintLessThan(usize, t.acks.items.len);
        const a = t.acks.orderedRemove(i);
        if (t.gone[a.space]) return;
        const ranges = a.ranges[0..a.n];
        const known = t.o.largest_acked_packet[a.space];
        if (known != infinite and ranges[0].largest < known) t.cov.late_acks += 1;
        const delay = t.rand.uintLessThan(u62, 6000);
        const recovery_before = t.o.congestion_recovery_start_time;
        const ecn: ?frame.EcnCounts = if (a.ect0 | a.ce != 0) .{ .ect0 = a.ect0, .ect1 = 0, .ce = a.ce } else null;
        const out = try t.s.ack(@fromBackingInt(@intCast(a.space)), ranges, .{ .delay = delay, .ecn = ecn });
        try t.o.OnAckReceived(ranges, if (a.space == 2) @as(u64, delay) * 8 * 1000 else 0, if (ecn) |c| c.ce else null, a.space);
        t.cov.acked += out.acked;
        t.noteCongestion(recovery_before);
    }

    fn noteCongestion(t: *Trace, before: u64) void {
        const after = t.o.congestion_recovery_start_time;
        if (after == before) return;
        if (after == 0) t.cov.persistent += 1 else t.cov.congestion += 1;
    }

    fn timers(t: *Trace) !void {
        const now = t.s.now;
        const due_before = if (t.s.r.nextTimeout()) |at| at <= now else false;
        const due = try t.s.r.handleTimeout(now, &t.s.l);
        try check.invariants(&t.s.r, &t.s.l);
        try check.timeoutHandled(&t.s.r, now);
        const before = t.o.congestion_recovery_start_time;
        var asked: [3]u8 = @splat(0);
        while (t.o.loss_detection_timer != 0 and t.o.loss_detection_timer <= now) {
            try testing.expect(due_before);
            const loss, _ = t.o.GetLossTimeAndSpace();
            t.cov.loss_timers += @intFromBool(loss != 0);
            try t.o.OnLossDetectionTimeout();
            const p = t.o.probe orelse continue;
            t.o.probe = null;
            asked[p.space] = if (p.one) 1 else 2;
            if (p.one) t.cov.unblocks += 1 else t.cov.probes[p.space] += 1;
            // The probes themselves are sent below, at this same time; what they do to the timer now.
            if (t.o.inFlight(p.space)) t.o.time_of_last_ack_eliciting_packet[p.space] = now;
            t.o.SetLossDetectionTimer();
        }
        t.noteCongestion(before);
        try testing.expectEqual(asked, due.probes);
        for (asked, 0..) |n, space| {
            for (0..n) |_| try t.send(space, true, true);
        }
    }

    fn compare(t: *Trace) !void {
        const r = &t.s.r;
        const p = r.path();
        const o = &t.o;
        try testing.expectEqual(o.latest_rtt, p.rtt.latest);
        try testing.expectEqual(o.min_rtt, p.rtt.min);
        try testing.expectEqual(o.smoothed_rtt, p.rtt.smoothed);
        try testing.expectEqual(o.rttvar, p.rtt.variance);
        try testing.expectEqual(o.first_rtt_sample, p.rtt.first_sample orelse 0);
        try testing.expectEqual(o.bytes_in_flight, p.in_flight);
        try testing.expectEqual(o.pto_count, r.probe_count);
        try testing.expectEqual(o.congestion_recovery_start_time, p.recovery_start orelse 0);
        try testing.expectEqual(o.loss_detection_timer, if (r.timer) |x| x.at else 0);
        for (&r.spaces, 0..) |*s, i| {
            try testing.expectEqual(o.largest_acked_packet[i], if (s.largest_acked) |l| @as(u64, l) else infinite);
            try testing.expectEqual(o.loss_time[i], s.loss_time orelse 0);
            // The same packets are open.
            var n: usize = 0;
            for (o.sent_packets[i].items) |q| {
                if (!q.in_flight) continue;
                while (n < s.sent.len and s.sent.at(n).flags.settled) n += 1;
                try testing.expect(n < s.sent.len);
                try testing.expectEqual(q.packet_number, s.sent.at(n).pn);
                n += 1;
            }
            while (n < s.sent.len and s.sent.at(n).flags.settled) n += 1;
            try testing.expectEqual(s.sent.len, n);
        }
        try testing.expectEqual(o.lost_log.items.len, t.s.l.count(.lost));
        // Ours stops slow start at the threshold, the text up to a datagram beyond it, and it
        // divides without a remainder: one datagram and half a percent.
        const window: f64 = @floatFromInt(p.congestion.window());
        const slack = 1200 + o.congestion_window / 200;
        const grey: f64 = @floatFromInt(o.grey);
        const grew = window > o.congestion_window + grey + slack;
        const held = window < o.congestion_window - slack;
        if (grew or held) {
            std.debug.print("window {d}, the RFC {d}; threshold {d}, the RFC {d}\n", .{ window, o.congestion_window, p.congestion.threshold(), o.ssthresh });
            return if (grew) error.GrewThoughItMustNot else error.DidNotGrowThoughItMust;
        }
        if (o.grey != 0) {
            t.cov.grey += 1;
            o.congestion_window = window;
            o.grey = 0;
        }
        t.cov.avoidance += @intFromBool(!p.congestion.inSlowStart());
    }

    fn step(t: *Trace, loss: u8, ce: u8, pace: u64) !void {
        const now0 = t.s.now;
        switch (t.rand.uintLessThan(u8, 20)) {
            0...3 => t.s.now += t.rand.uintLessThan(u64, pace),
            // Sometimes the caller is late, or the path is silent for long.
            4 => if (t.chance(10)) {
                t.s.now += t.rand.uintLessThan(u64, 60 * pace);
            },
            5 => if (t.s.r.nextTimeout()) |at| {
                // Not into a back-off that no idle timeout would have allowed.
                if (at -| t.s.now < 30_000 * ms and (t.phase != .normal or t.chance(20))) t.s.now = @max(t.s.now, at);
            },
            else => {},
        }
        t.o.now = t.s.now;
        try t.timers();
        try t.compare();
        if (t.phase_left > 0) {
            t.phase_left -= 1;
        } else {
            t.phase = switch (t.rand.uintLessThan(u8, 100)) {
                0 => .blackout,
                1, 2, 3 => .quiet,
                else => .normal,
            };
            t.phase_left = if (t.phase == .normal) 10 else 80;
        }
        var usable: usize = if (t.o.handshake_confirmed) 2 else t.rand.uintLessThan(usize, 3);
        // Some clients have no Handshake packet to send for long: the server may be stuck.
        if (t.handshake_late > 0) {
            t.handshake_late -= 1;
            if (usable == 1) usable = 0;
        }
        const space = if (t.gone[usable]) 2 else usable;
        switch (t.rand.uintLessThan(u8, 16)) {
            0...3 => if (t.phase != .quiet) try t.sendWhatIsAllowed(space, 1 + t.rand.uintLessThan(usize, 12)),
            4 => if (space == 2) try t.send(2, false, false),
            5...9 => for (0..1 + t.rand.uintLessThan(usize, 6)) |_| t.deliver(space, if (t.phase == .blackout) 100 else loss, ce),
            10, 11 => try t.makeAck(space),
            12, 13, 14 => try t.takeAck(),
            else => switch (t.rand.uintLessThan(u8, 30)) {
                0 => if (!t.o.has_handshake_keys) {
                    t.o.has_handshake_keys = true;
                    t.s.r.handshakeKeysInstalled(t.s.now);
                    t.o.SetLossDetectionTimer();
                },
                1 => if (t.o.has_handshake_keys and !t.gone[0]) {
                    try t.discard(0);
                },
                2 => if (t.gone[0] and !t.gone[1]) {
                    t.o.handshake_confirmed = true;
                    t.s.r.handshakeConfirmed(t.s.now);
                    t.o.SetLossDetectionTimer();
                    try t.discard(1);
                },
                3, 4 => if (t.o.is_server and !t.o.handshake_confirmed) {
                    t.o.at_anti_amplification_limit = !t.o.at_anti_amplification_limit;
                    t.s.r.setAmplificationBlocked(t.s.now, t.o.at_anti_amplification_limit);
                    t.o.SetLossDetectionTimer();
                },
                else => {},
            },
        }
        if (t.o.handshake_confirmed and t.o.at_anti_amplification_limit) {
            t.o.at_anti_amplification_limit = false;
            t.s.r.setAmplificationBlocked(t.s.now, false);
            t.o.SetLossDetectionTimer();
        }
        try t.compare();
        try check.invariants(&t.s.r, &t.s.l);
        t.cov.steps += 1;
        std.debug.assert(t.s.now >= now0);
    }

    fn discard(t: *Trace, space: usize) !void {
        t.gone[space] = true;
        try t.s.r.discardSpace(t.s.gpa, t.s.now, @fromBackingInt(@intCast(space)), &t.s.l);
        t.o.OnPacketNumberSpaceDiscarded(space);
        t.wire[space].clearRetainingCapacity();
        t.cov.discarded += 1;
    }
};

fn run(gpa: std.mem.Allocator, seed: u64, steps: usize, cov: *Coverage) !void {
    var prng: std.Random.DefaultPrng = .init(seed);
    const rand = prng.random();
    var t: Trace = try .init(gpa, rand, if (seed % 2 == 0) .server else .client, cov);
    defer t.deinit();
    t.o.now = t.s.now;
    if (rand.boolean()) t.handshake_late = 700;
    const loss = ([_]u8{ 0, 2, 10, 40 })[rand.uintLessThan(usize, 4)];
    const ce = ([_]u8{ 0, 0, 3 })[rand.uintLessThan(usize, 3)];
    const pace = ([_]u64{ 200 * std.time.ns_per_us, 5 * ms, 60 * ms })[rand.uintLessThan(usize, 3)];
    for (0..steps) |i| {
        t.step(loss, ce, pace) catch |err| {
            std.debug.print("oracle trace: seed {d}, step {d}: {t}\n", .{ seed, i, err });
            return err;
        };
    }
    cov.lost += t.s.l.count(.lost);
}

test "RFC 9002 pseudo-code: the same losses, timers and windows on random traces" {
    var cov: Coverage = .{};
    const seeds = 300;
    for (0..seeds) |seed| try run(testing.allocator, seed, 1200, &cov);
    // The traces are worth something only if they get everywhere.
    if (@import("testkit").getEnv("QUIC_RECOVERY_STATS") != null) std.debug.print("{any}\n", .{cov});
    try testing.expectEqual(seeds * 1200, cov.steps);
    inline for (@typeInfo(Coverage).@"struct".field_names) |name| {
        const v = @field(cov, name);
        if (@TypeOf(v) == usize) {
            if (v < 30) {
                std.debug.print("coverage: {s} {d}\n", .{ name, v });
                return error.TraceDoesNotReach;
            }
        } else for (v) |x| try testing.expect(x >= 30);
    }
}
