// SPDX-License-Identifier: MIT

//! How often packets are acknowledged, asked and answered (draft-ietf-quic-ack-frequency-14; its
//! codepoints are provisional). A peer that sent `min_ack_delay` takes ACK_FREQUENCY frames: it is asked
//! to acknowledge after more packets than the two of RFC 9000 once the window holds many, and a gap only
//! when a packet is as far behind as loss detection here waits for. On a short path it is asked for a
//! shorter delay as well, if the caller wants that, and the probe timeout counts with the longest delay the
//! peer may still be using (§7).

const std = @import("std");
const types = @import("types.zig");
const frame = @import("frame.zig");
const transport_params = @import("transport_params.zig");
const Connection = @import("connection.zig").Connection;
const Instant = types.Instant;

/// The peer is asked for an acknowledgement at least so many times while a window of packets arrives
/// (§8.1 of the draft wants one a round trip at the least). Each acknowledgement lets as many packets leave
/// at once as it names, and a short queue on the path overflows the sooner: measured on a model of a link
/// whose queue holds a quarter of its window, 8 cost 5 % of the link, 16 cost 1 %, 32 nothing, and saved
/// 68, 39 and 1 % of the acknowledgements (`recovery_net_test.zig`: `Recovery` at both ends, no frames;
/// what two connections do is in SPEC, *How often packets are acknowledged*).
pub const acks_per_window = 16;

/// The count RFC 9000 works by: one packet may go without an acknowledgement, the second brings it.
const eliciting_as_rfc9000 = 1;

/// The delay asked on a short path is the smoothed round trip divided by this (§8.1 of the draft: no more than
/// the round trip, and by the smoothed one). A quarter: an acknowledgement that waits is then never the larger
/// part of what loss detection and the probe timeout wait for, and a path's round trips are still told apart by
/// their samples.
pub const delay_divisor = 4;

/// What one frame asks.
pub const Ask = struct {
    /// Ack-eliciting packets without an acknowledgement.
    packets: u16 = 1,
    /// How far behind a missing packet is before the gap is acknowledged at once.
    reordering: u16 = 1,
    /// Microseconds an acknowledgement may wait.
    delay_us: u32 = 0,
};

pub const State = struct {
    /// The peer sent `min_ack_delay`.
    peer_takes: bool = false,
    /// A frame is due; what it asks is decided when it is written.
    owed: bool = false,
    /// A frame has left and is neither acknowledged nor lost.
    in_flight: bool = false,
    /// Microseconds: the peer's own `max_ack_delay`, the most it is ever asked to wait.
    delay_us: u32 = 0,
    /// Microseconds: the peer's `min_ack_delay`, the least it may be asked.
    least_us: u32 = 0,
    /// The sequence number of the next frame, which is how many have left.
    next: u32 = 0,
    /// What the newest frame asked; before the first one, what RFC 9000 does.
    last: Ask = .{},
    /// Ack-eliciting 1-RTT packets written since an ACK came or a packet said IMMEDIATE_ACK.
    unasked: u8 = 0,
    sent_at: Instant = 0,

    /// We asked for something: a probe says IMMEDIATE_ACK, or its acknowledgement could wait.
    pub fn asked(s: *const State) bool {
        return s.next != 0;
    }
};

/// What to ask of the peer for a window of `window` octets in datagrams of `datagram`, with a loss threshold of
/// `reorder` packets, when no more than `most` packets may go unacknowledged. A window too small for more than
/// RFC 9000's count keeps RFC 9000's rule for gaps too: the last packets of a short flight have nothing behind
/// them that would bring the acknowledgement of a gap, and it would wait for the peer's delay.
pub fn wanted(most: u16, window: u64, datagram: u16, reorder: u16) Ask {
    const packets = @min(window / datagram / acks_per_window, most);
    return if (packets <= 1) .{} else .{ .packets = @intCast(packets), .reordering = reorder };
}

/// Is `now` worth a frame after `last`? Another distance is, a count of packets that differs by a quarter of
/// the last one or more (every step while the count is small, not every packet of the window later), and a delay
/// that differs by half of the last one or more: the smoothed round trip moves with every sample.
pub fn differs(now: Ask, last: Ask) bool {
    const apart = @max(now.packets, last.packets) - @min(now.packets, last.packets);
    const wait = @max(now.delay_us, last.delay_us) - @min(now.delay_us, last.delay_us);
    return now.reordering != last.reordering or (apart != 0 and apart >= last.packets / 4) or
        (wait != 0 and wait >= last.delay_us / 2);
}

/// The delay to ask of a peer that said it waits `high` microseconds and can wait as little as `low`, on a
/// path whose smoothed round trip is `smoothed` nanoseconds: a `delay_divisor`th of the round trip, within what
/// the peer said (less than `low` it would refuse, and more than `high` is never asked).
pub fn delayWanted(smoothed: u64, low: u32, high: u32) u32 {
    return @intCast(@max(@min(smoothed / std.time.ns_per_us / delay_divisor, high), @min(low, high)));
}

fn want(c: *const Connection) Ask {
    const p = &c.recovery.current;
    const a = &c.ack_ask;
    var w = wanted(c.config.ack_frequency.ask_packets, p.congestion.window(), c.max_datagram, p.reorder);
    // Before a round trip was measured there is nothing to go by.
    const measured = c.config.ack_frequency.ask_delay and p.rtt.first_sample != null;
    w.delay_us = if (measured) delayWanted(p.rtt.smoothed, a.least_us, a.delay_us) else a.delay_us;
    return w;
}

/// The peer's transport parameters are here.
pub fn onParameters(c: *Connection, p: *const transport_params.Parameters) void {
    const a = &c.ack_ask;
    a.peer_takes = p.min_ack_delay_us != null;
    // `parse` holds it below 2^14 ms, and `min_ack_delay` no higher.
    a.delay_us = @intCast(p.max_ack_delay_ms * 1000);
    a.least_us = @intCast(p.min_ack_delay_us orelse 0);
    a.last.delay_us = a.delay_us;
}

/// After an ACK: has the window, the loss threshold or the round trip moved far enough for another frame? One
/// at a time, and no more than one a round trip.
pub fn review(c: *Connection) void {
    const a = &c.ack_ask;
    a.unasked = 0;
    const f = &c.config.ack_frequency;
    if (!a.peer_takes or (f.ask_packets == 0 and !f.ask_delay) or a.owed or a.in_flight or c.state != .confirmed) return;
    if (a.next != 0 and c.now -| a.sent_at < c.recovery.current.rtt.smoothed) return;
    if (differs(want(c), a.last)) a.owed = true;
}

/// The frame that is due, for a 1-RTT packet that is being written.
pub fn next(c: *Connection) frame.AckFrequency {
    const w = want(c);
    return .{ .sequence = c.ack_ask.next, .eliciting_threshold = w.packets, .max_ack_delay_us = w.delay_us, .reordering_threshold = w.reordering };
}

/// `f`, which `next` gave, is in a packet. Returns what the packet's record keeps of it: how many frames have
/// left with this one, never 0. From now on the peer may wait as long as the frame says, or as long as it did:
/// the probe timeout counts with the longer delay (§7 of the draft), which is what recovery holds until the
/// newest frame is acknowledged, through every frame that is lost on the way and may arrive yet.
pub fn sent(c: *Connection, f: *const frame.AckFrequency) u32 {
    const a = &c.ack_ask;
    a.owed = false;
    a.in_flight = true;
    a.next += 1;
    a.last = .{ .packets = @intCast(f.eliciting_threshold), .reordering = @intCast(f.reordering_threshold), .delay_us = @intCast(f.max_ack_delay_us) };
    a.sent_at = c.now;
    c.recovery.setPeerAckDelay(@max(c.recovery.peer_ack_delay, @as(u64, a.last.delay_us) * std.time.ns_per_us));
    return a.next;
}

/// The packet whose record holds `mark` was acknowledged. If its frame is the newest one, the peer has it and
/// every older one is void there: its delay is the one in use.
pub fn acked(c: *Connection, mark: u32) void {
    const a = &c.ack_ask;
    if (mark != a.next) return;
    a.in_flight = false;
    c.recovery.setPeerAckDelay(@as(u64, a.last.delay_us) * std.time.ns_per_us);
}

/// The path in use is proved, after a move as a rule (§8.4 of the draft: its round trip and its window begin
/// anew): a peer that was asked something is asked again, with what holds there.
pub fn pathProved(c: *Connection) void {
    if (c.ack_ask.asked()) c.ack_ask.owed = true;
}

/// The packet whose record holds `mark` is lost, or a probe repeats what it held. If its frame is the newest
/// one, a frame goes again, with what is wanted by then (§4: no need for the old one); an older frame has
/// been replaced already.
pub fn lost(c: *Connection, mark: u32) void {
    if (mark != c.ack_ask.next) return;
    c.ack_ask.in_flight = false;
    c.ack_ask.owed = true;
}

/// An ack-eliciting 1-RTT packet is being written, with nothing left to send behind it if `last`. Should it say
/// IMMEDIATE_ACK? A peer that was asked to wait for more packets than RFC 9000's two would let the end of what
/// was sent wait for its delay: a short answer, the tail of a long one, a loss among the last packets (§8.1.1
/// of the draft). The last packet says it where RFC 9000 would have had an ACK by then, the second packet
/// since the last one: so what is sent a packet at a time is acknowledged no more often than before. The
/// caller that writes the frame says so with `told`.
pub fn atFlightEnd(c: *Connection, last: bool) bool {
    const a = &c.ack_ask;
    if (a.last.packets <= eliciting_as_rfc9000) return false;
    if (last and a.unasked != 0) return true;
    a.unasked +|= 1;
    return false;
}

/// A packet said IMMEDIATE_ACK for another reason.
pub fn told(c: *Connection) void {
    c.ack_ask.unasked = 0;
}

/// What our `min_ack_delay` says, in microseconds: never more than our `max_ack_delay`. Null: not sent.
pub fn least(c: *const Connection) ?u32 {
    const us = c.config.ack_frequency.min_ack_delay_us orelse return null;
    return @min(us, @as(u32, c.config.max_ack_delay_ms) * 1000);
}

/// ACK_FREQUENCY of the peer.
pub fn onFrame(c: *Connection, f: *const frame.AckFrequency, frame_type: u62) void {
    // RFC 9000 §12.4: we did not say that we take it, so it is a frame nobody knows.
    const min = least(c) orelse return c.fail(.frame_encoding_error, frame_type);
    // §4: less than we said we wait, or what no `max_ack_delay` may be.
    if (f.max_ack_delay_us < min or f.max_ack_delay_us / 1000 > transport_params.max_max_ack_delay_ms) return c.fail(.protocol_violation, frame_type);
    // An older one that was overtaken, or sent twice.
    if (f.sequence < c.ack_asked_end) return c.glitches(1);
    c.ack_asked_end = @as(u64, f.sequence) + 1;
    const most = std.math.maxInt(u16);
    c.recovery.ackFrequency(c.now, @intCast(@min(f.eliciting_threshold, most)), f.max_ack_delay_us * std.time.ns_per_us, @intCast(@min(f.reordering_threshold, most)));
}

/// IMMEDIATE_ACK of the peer.
pub fn onImmediate(c: *Connection, frame_type: u62) void {
    if (least(c) == null) return c.fail(.frame_encoding_error, frame_type);
    c.recovery.ackAtOnce();
}
