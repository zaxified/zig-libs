// SPDX-License-Identifier: MIT

//! The way out of `connection.zig`: which packets a datagram gets, what goes into them, and the
//! CONNECTION_CLOSE.
//!
//! Every packet is sealed and then reported to recovery before it leaves; memory for that is taken
//! before it is sealed, so that nothing that was sealed fails to be recorded.

const std = @import("std");
const quic_crypto = @import("quic-crypto");
const types = @import("types.zig");
const packet = @import("packet.zig");
const packet_number = @import("packet_number.zig");
const frame = @import("frame.zig");
const keys_mod = @import("keys.zig");
const recovery_mod = @import("recovery.zig");
const connection = @import("connection.zig");
const paths = @import("connection_paths.zig");
const mtu = @import("connection_mtu.zig");
const ack_frequency = @import("connection_ack_frequency.zig");

/// The one octet of an IMMEDIATE_ACK frame.
const immediate_ack: u8 = @intCast(frame.Kind.wireType(.immediate_ack));
const varint = @import("varint.zig");
const qlog = @import("qlog.zig");
const Connection = connection.Connection;
const Level = keys_mod.Level;

const tag_len = quic_crypto.Suite.tag_length;
/// Datagrams with an Initial, and with a PATH_RESPONSE (RFC 9000 §14.1, §8.2.2).
const min_padded = 1200;
/// With less room no further packet is begun in a datagram.
const min_room = 128;
/// The smallest datagram of a handshake for an address that is not proved and has not paid for a full one: three
/// times the smallest packet of a client pays for it. After the handshake it is one that a PATH_CHALLENGE fits
/// into, `paths.askSize`.
const min_handshake = 100;
/// So little missing from a full datagram is filled up when more is to come: the batch can go on.
const small_rest = 64;
/// So many packets with nothing but an ACK, then one with a PING: a pure receiver would never learn
/// which of its ACKs arrived, and repeat them all (RFC 9000 §13.2.4).
const silent_most = 16;

pub fn transmit(c: *Connection, out: []u8, max_datagrams: u16) ?connection.Transmit {
    if (c.isOver()) c.tlsOver();
    if (max_datagrams == 0) return null;
    switch (c.state) {
        .finished, .draining => return null,
        .closing => return closing(c, out),
        .handshaking, .connected, .confirmed => {},
    }
    if (c.side_paths) |s| for (&s.slots) |*slot| if (slot.*) |*p| {
        if (aside(c, p, out)) |t| return t;
        if (c.state == .closing) return closing(c, out);
    };
    // Beside the data, and before it: what the window has left is spent in a moment.
    if (mtu.due(c)) |n| if (n <= out.len and c.probes[0] | c.probes[1] | c.probes[2] == 0) {
        if (search(c, out[0..n])) |t| return t;
        if (c.isOver()) return closing(c, out);
    };
    // Less room makes smaller datagrams, never none while there is any for the smallest.
    const size: usize = @min(c.max_datagram, out.len);
    if (size < min_padded) return null;
    c.transmit_room = @intCast(@min(out.len, std.math.maxInt(u16)));
    const ecn = c.recovery.ecnToSend();
    var len: usize = 0;
    var n: u16 = 0;
    while (n < max_datagrams and out.len - len >= size and c.recovery.ecnToSend() == ecn) {
        const d = datagram(c, out[len..][0..size], ecn);
        // A fault: what is in this datagram never leaves, as if it were lost.
        if (d == 0) break;
        // At once: the next one of the batch has only the rest of what an unproved address may get.
        c.path.count(c, d);
        len += d;
        n += 1;
        if (d != size) break;
    }
    if (len == 0) return if (c.state == .closing) closing(c, out) else null;
    return give(c, &c.path, ecn, len, if (n == 1) len else size, n);
}

fn give(c: *Connection, p: *const paths.Path, ecn: types.Ecn, len: usize, segment: usize, datagrams: u16) connection.Transmit {
    c.stats.octets_sent += len;
    c.stats.datagrams_sent += datagrams;
    return .{ .local = p.local, .remote = p.remote, .ecn = ecn, .len = len, .segment_size = @intCast(segment) };
}

/// A packet whose payload is written but not protected yet: padding may still be added.
const Open = struct {
    level: Level,
    /// Where it starts in the datagram.
    start: usize,
    head: packet.Written,
    payload: usize,
    pn: u62,
    eliciting: bool = false,
    padded: bool = false,
    acked: ?u62 = null,
    own: Connection.OwnFrames = .{},
};

const Builder = struct {
    c: *Connection,
    buf: []u8,
    ecn: types.Ecn,
    pos: usize = 0,
    open: ?Open = null,
    pad: bool = false,
    /// What recovery said about data, once asked.
    permit: ?bool = null,

    fn end(b: *const Builder) usize {
        const o = b.open orelse return b.pos;
        return o.start + o.head.len + o.payload + tag_len;
    }

    /// May data go into this datagram? Asked once, and only when there is some.
    fn mayData(b: *Builder) bool {
        if (b.permit == null) b.permit = b.c.recovery.mayTransmit(b.c.now) == .octets;
        return b.permit.?;
    }

    /// Protects and records the open packet, padded so that the datagram has `least` octets. `open` is
    /// then the caller's to replace.
    fn seal(b: *Builder, least: usize) void {
        const c = b.c;
        const o = if (b.open) |*x| x else return;
        const buf = b.buf[o.start..];
        const more = least -| b.end();
        if (more != 0) {
            @memset(buf[o.head.len + o.payload ..][0..more], 0);
            o.payload += more;
            o.padded = true;
        }
        if (o.level != .application) packet.setLength(buf, o.head, o.payload + tag_len) catch return c.fail(.internal_error, null);
        const record = if (o.own.isEmpty()) o.own.stream else c.addOwn(o.own) catch return c.fail(.internal_error, null);
        if (c.config.qlog) |*sink| tellSent(c, sink, o.level, o.pn, buf, o.head, o.payload);
        const n = c.keys.seal(o.level, buf, o.head, o.payload, o.pn) catch return c.fail(.internal_error, null);
        const space = o.level.space();
        c.recovery.packetSent(c.gpa, c.now, space, .{
            .number = o.pn,
            .size = @intCast(n),
            .ack_eliciting = o.eliciting,
            .in_flight = o.padded,
            .ecn = b.ecn,
            .acked = o.acked,
            .zero_rtt = o.level == .early,
            .record = record,
        }) catch return c.fail(.internal_error, null);
        b.pos = o.start + n;
        c.stats.packets_sent += 1;
        if (o.eliciting) {
            c.probes[@backingInt(space)] -|= 1;
            c.silent = 0;
            // RFC 9000 §10.1: the idle timer starts again with the first question after an answer.
            if (!c.asked) {
                c.asked = true;
                c.idle_from = c.now;
            }
        } else c.silent +|= 1;
    }
};

/// Before the packet is protected, while its frames can be read.
fn tellSent(c: *const Connection, sink: *const qlog.Sink, level: Level, pn: u62, buf: []const u8, head: packet.Written, payload: usize) void {
    const kind: qlog.PacketType = switch (level) {
        .initial => .initial,
        .early => .zero_rtt,
        .handshake => .handshake,
        .application => .one_rtt,
    };
    qlog.tellPacket(sink, &c.qlogOrigin(), true, kind, pn, head.len + payload + tag_len, buf[head.len..][0..payload]);
}

/// Fills one datagram and returns its length, 0 when nothing goes out.
fn datagram(c: *Connection, whole: []u8, ecn: types.Ecn) usize {
    const all = c.path.budget();
    // Where the connection began, a server's Initial packets have to be padded; after the handshake it is an address like any.
    const ask_size: u64 = if (c.path.validated) paths.challenge_size else paths.askSizeHere(c);
    const least_budget: u64 = if (c.state != .handshaking) ask_size else if (c.path.began) min_padded else min_handshake;
    // Too much is under way for the challenge that is due (`paths.urge`): it goes with the next probe.
    const permit: ?bool = if (c.path.ask and c.probes[@backingInt(recovery_mod.Space.application)] == 0) c.recovery.mayTransmit(c.now) == .octets else null;
    const withheld = permit != null and !permit.?;
    // What the next challenges need stays, or one lost datagram is the end of an address whose peer waits in silence.
    // So would an ACK be, sent before the first one: three times the smallest packet pays for little more than that.
    const kept = paths.askReserve(c) * (@as(u64, paths.challengesLeft(c)) + @intFromBool(withheld));
    const budget = if (c.path.ask and !withheld) @max(@min(all, least_budget), all -| kept) else all -| kept;
    if (budget < least_budget) {
        // RFC 9000 §8.1. A smaller datagram could carry an ACK; the next one received pays for it. While there is enough for
        // a challenge the probe timeout has to come.
        const blocked = !withheld or all < least_budget;
        c.recovery.setAmplificationBlocked(c.now, blocked);
        if (!blocked) c.recovery.heldBack(c.now, .application);
        return 0;
    }
    // The proof may have come by another address, and not with a datagram from this one.
    c.recovery.setAmplificationBlocked(c.now, false);
    var b: Builder = .{ .c = c, .buf = whole[0..@intCast(@min(whole.len, budget))], .ecn = ecn, .permit = permit };
    var handshake_sent = false;
    const asked = c.path.asked;
    for ([_]Level{ .initial, .handshake, .application }) |l| {
        const level: Level = if (l == .application and !c.keys.has(.write, .application)) .early else l;
        if (!c.keys.has(.write, level)) continue;
        if (b.open != null and b.buf.len - b.end() < min_room) break;
        // §14.1: it would have to be padded, and may not be.
        if (level == .initial and b.buf.len < min_padded) continue;
        if (level == .application) updateKeys(c);
        build(&b, level) catch |err| c.fail(switch (err) {
            error.OutOfMemory => .internal_error,
            error.LimitReached => .aead_limit_reached,
        }, null);
        if (c.isOver()) return 0;
        const o = b.open orelse continue;
        if (o.level == .handshake) handshake_sent = true;
        // §14.1: a client's Initial always, a server's when it wants an ACK.
        if (o.level == .initial and (c.side == .client or o.eliciting)) b.pad = true;
        if (o.level == .initial and o.eliciting and !c.path.began) c.hello_moved = true;
    }
    const at = b.end();
    const least: usize = if (b.pad) @min(min_padded, b.buf.len) else if (whole.len - at <= small_rest and b.buf.len == whole.len and (c.streams.wantsWrite() or c.datagram_out.len() != 0)) whole.len else 0;
    b.seal(least);
    if (c.isOver()) return 0;
    if (c.path.asked != asked) paths.challenged(c, b.pos);
    // RFC 9001 §4.9.1.
    if (handshake_sent and c.side == .client) c.discard(.initial);
    // BBR measures how fast data is delivered, and has to know when that was all there was.
    if (c.config.algorithm == .bbr and !hasData(c, .initial) and !hasData(c, .handshake) and !hasData(c, .application)) c.recovery.outOfData(c.now);
    return b.pos;
}

/// Begins a packet of `level` behind what the datagram has, if there is something for it.
fn build(b: *Builder, level: Level) error{ OutOfMemory, LimitReached }!void {
    const c = b.c;
    const space = level.space();
    const i = @backingInt(space);
    const reads = level != .early;

    const ack_due = reads and c.recovery.ackDue(space);
    const probe = c.probes[i] != 0;
    var data = hasData(c, level);
    if (probe and !data) {
        // RFC 9002 §6.2.4: rather something useful again than a PING.
        try c.repeatOldest(space);
        data = hasData(c, level);
    }
    // Only if nothing else in the packet asks for an ACK.
    var ping = probe or (level == .application and (c.ping_owed or (ack_due and c.silent >= silent_most)));
    if ((data or ping) and !probe and !b.mayData()) {
        c.recovery.heldBack(c.now, space);
        data = false;
        ping = false;
    }
    if (!data and !ping and !ack_due) return;
    if (c.keys.writeUsedUp(level)) return error.LimitReached;

    // Before the packet is protected, or its number could be used twice.
    try c.recovery.reserve(c.gpa, space, 1);

    const start = b.end();
    const room = b.buf[start..];
    const pn = c.recovery.nextPacketNumber(space) catch return error.LimitReached;
    const head = writeHeader(c, room, level, pn, c.recovery.largestAcked(space)) orelse return;
    const payload = room[head.len .. room.len - tag_len];
    var o: Open = .{ .level = level, .start = start, .head = head, .payload = 0, .pn = pn };

    if (reads and c.recovery.ackPending(space)) {
        // Something is left for a PING, and for what a small datagram was begun for.
        var rest: usize = if (level == .application and (c.path.ask or c.path.answer != null)) 19 else 1;
        // An ACK that is not due yet leaves the room of the datagram that waits, or with a peer that keeps
        // sending one as large as the packet would never fit.
        if (level == .application and !ack_due) if (c.datagram_out.front()) |d| {
            rest = @max(rest, datagramFrameLen(d.bytes.len));
        };
        if (c.recovery.writeAck(c.now, space, payload[0..payload.len -| rest])) |w| {
            o.payload = w.len;
            o.acked = w.largest;
        }
    }
    if (data) {
        // First of all: the octets a small datagram has are those that were kept for this, and session tickets would take them.
        if (level == .application and c.path.ask and payload.len - o.payload >= 9 and put(&o, payload, .{ .path_challenge = paths.nextChallenge(c, &c.path) })) b.pad = true;
        if (level != .early) crypto(c, &o, payload, space);
        if (level == .application) ownFrames(b, &o, payload);
        if (level == .application or level == .early) {
            // When both wait they take turns, so that neither is left out for good.
            const datagrams_first = c.datagram_out.len() != 0 and (!c.datagram_turn or !c.streams.wantsWrite());
            if (datagrams_first) datagramFrames(c, &o, payload, level);
            // Inline (only tests call it elsewhere): the result comes back in registers, not through memory just written.
            const w = try @call(.always_inline, @TypeOf(c.streams).writeFrames, .{ &c.streams, payload[o.payload..], c.now, c.recovery.path().rtt.smoothed });
            o.payload += w.len;
            o.own.stream = w.record;
            if (w.len != 0) o.eliciting = true;
            if (!datagrams_first) datagramFrames(c, &o, payload, level);
            c.datagram_turn = datagrams_first;
        }
    }
    // A client's probe says always that it is where it comes from: what it repeats may be nothing but
    // NEW_CONNECTION_ID, which moves no server (RFC 9000 §9.1).
    const here = probe and level == .application and c.side == .client and o.payload < payload.len;
    // A peer that was asked to acknowledge less often would let a probe wait as well: it is told not to
    // (draft-ietf-quic-ack-frequency-14 §5). IMMEDIATE_ACK asks for an ACK and moves a server, as PING does.
    const at_once = level == .application and c.ack_ask.asked();
    // So is the first packet that asks for an ACK from where a client has moved to, whether or not anything was
    // asked before (§8.4): the round trip of the new path is measured by its acknowledgement.
    const moved = level == .application and c.immediate_owed;
    if (here or (ping and !o.eliciting)) {
        payload[o.payload] = if (at_once or moved) immediate_ack else @intCast(comptime frame.Kind.wireType(.ping));
        o.payload += 1;
        o.eliciting = true;
        if (at_once) ack_frequency.told(c);
        c.immediate_owed = false;
    } else if ((at_once or moved) and o.eliciting) {
        // So does the last packet of what there was to send (§8.1.1), if RFC 9000 would have had an ACK by now.
        const fits = o.payload < payload.len;
        const last = at_once and ack_frequency.atFlightEnd(c, fits and !hasData(c, level));
        if (last or ((probe or moved) and fits)) {
            payload[o.payload] = immediate_ack;
            o.payload += 1;
            ack_frequency.told(c);
            c.immediate_owed = false;
        }
    }
    if (o.eliciting) c.ping_owed = false;
    if (o.payload == 0) return;
    // RFC 9001 §5.4.2: enough octets for the header protection's sample. Here and not in `seal`: the
    // packet behind this one is written before this one is sealed, and has to know where it ends.
    const enough = packet.minPayload(@intCast(head.len - head.pn_offset)) - tag_len;
    if (o.payload < enough) {
        @memset(payload[o.payload..enough], 0);
        o.payload = enough;
    }
    // The number is used now, and the one of the packet before must be recorded first.
    if (b.open != null) {
        b.seal(0);
        std.debug.assert(c.isOver() or b.pos == start);
    }
    b.open = o;
}

/// Is there anything for a packet of this level but an ACK?
fn hasData(c: *Connection, level: Level) bool {
    if (hasOwn(c, level)) return true;
    return (level == .early or level == .application) and (c.streams.wantsWrite() or c.datagram_out.len() != 0);
}

/// The part of it that is not of the streams.
fn hasOwn(c: *Connection, level: Level) bool {
    return switch (level) {
        .initial, .handshake => if (c.cryptoOf(level.space())) |s| s.wants() else false,
        .early => false,
        .application => c.crypto.wants() or c.handshake_done_owed or c.new_token_owed or c.path.answer != null or c.path.ask or
            c.local_ids.owed() != null or c.remote_ids.owed() != null or c.ack_ask.owed,
    };
}

fn writeHeader(c: *Connection, buf: []u8, level: Level, pn: u62, acked: ?u62) ?packet.Written {
    return writeHeaderTo(c, c.remote_ids.cid().slice(), buf, level, pn, acked);
}

fn writeHeaderTo(c: *Connection, dcid: []const u8, buf: []u8, level: Level, pn: u62, acked: ?u62) ?packet.Written {
    const pn_len = packet_number.encodedLen(pn, acked) catch return null;
    const fixed_bit = !c.peer_grease_bit or c.random() & 1 != 0;
    if (level == .application) return packet.writeShort(buf, .{
        .dcid = dcid,
        .pn = pn,
        .pn_len = pn_len,
        .spin = spinOf(c, dcid),
        .key_phase = c.keys.write_phase != 0,
        .fixed_bit = fixed_bit,
    }) catch null;
    return packet.writeLong(buf, .{
        .version = c.version,
        .type = switch (level) {
            .initial => .initial,
            .early => .zero_rtt,
            .handshake => .handshake,
            .application => unreachable, // unreachable: a short header, above
        },
        .dcid = dcid,
        .scid = c.local_cid.slice(),
        .token = if (level == .initial and c.side == .client) c.token else "",
        .pn = pn,
        .pn_len = pn_len,
        .fixed_bit = fixed_bit,
    }) catch null;
}

/// The spin bit does not spin here. It is then a random value for each connection ID (RFC 9000 §17.4), or it
/// would tell an observer that two IDs are one connection.
pub fn spinOf(c: *const Connection, dcid: []const u8) bool {
    return c.spin != (std.hash.Wyhash.hash(c.spin_salt, dcid) & 1 != 0);
}

fn crypto(c: *Connection, o: *Open, payload: []u8, space: recovery_mod.Space) void {
    const s = &(c.cryptoOf(space) orelse return).out;
    const rest = payload[o.payload..];
    // 2^62 octets of handshake do not exist.
    const offset: u62 = @intCast(s.nextOffset());
    const most = frame.maxCryptoData(rest.len, offset) orelse return;
    const next = s.next(most, std.math.maxInt(u64)) orelse return;
    const n: usize = @intCast(next.len);
    // `most` allowed for this header and these octets.
    const head = frame.writeCryptoHeader(rest, offset, n) catch unreachable;
    s.copyOut(next.offset, rest[head..][0..n]);
    s.markSent(c.gpa, next);
    o.payload += head + n;
    o.eliciting = true;
    o.own.crypto_offset = next.offset;
    o.own.crypto_len = @intCast(n);
}

/// The frames of a 1-RTT packet that belong to the connection, as many as fit.
fn ownFrames(b: *Builder, o: *Open, payload: []u8) void {
    const c = b.c;
    if (c.handshake_done_owed and put(o, payload, .handshake_done)) {
        c.handshake_done_owed = false;
        o.own.handshake_done = true;
    }
    if (c.path.answer) |data| if (put(o, payload, .{ .path_response = data })) {
        c.path.answer = null;
        b.pad = true;
        // §9.3.3: something that is no probe, so that the peer sees where we are, whoever else sends it
        // copies of our packets.
        _ = put(o, payload, .ping);
    };
    while (c.remote_ids.owed()) |r| {
        if (!put(o, payload, .{ .retire_connection_id = r.seq })) break;
        r.state = .sent;
        o.own.retired[o.own.retire_count] = r.seq;
        o.own.retire_count += 1;
    }
    while (c.local_ids.owed()) |s| {
        if (!put(o, payload, .{ .new_connection_id = .{
            .sequence = s.seq,
            .retire_prior_to = 0,
            .cid = s.cid.slice(),
            .reset_token = s.token,
        } })) break;
        s.owed = false;
        o.own.cids[o.own.cid_count] = s.seq;
        o.own.cid_count += 1;
    }
    if (c.new_token_owed and put(o, payload, .{ .new_token = c.token })) {
        c.new_token_owed = false;
        o.own.new_token = true;
    }
    if (c.ack_ask.owed) {
        const f = ack_frequency.next(c);
        if (put(o, payload, .{ .ack_frequency = f })) o.own.ack_frequency = ack_frequency.sent(c, &f);
    }
}

/// The octets a DATAGRAM frame with a Length field takes.
fn datagramFrameLen(n: usize) usize {
    return 1 + varint.len(@intCast(n)) + n;
}

/// The largest payload for a packet of `level` that has nothing else, on the path in use, for a peer that
/// takes frames of `peer` octets.
fn datagramRoom(c: *const Connection, level: Level) usize {
    const dcid = c.remote_ids.slots[c.remote_ids.current].cid.len;
    // First octet and the longest packet number; a long header also has a version, two connection IDs with
    // their lengths, and two octets of Length.
    const head: usize = if (level == .application) 1 + dcid + 4 else 1 + 4 + 1 + dcid + 1 + c.local_cid.len + 2 + 4;
    const space = @as(usize, @min(c.max_datagram, c.transmit_room)) -| (head + tag_len);
    const limit: usize = @intCast(@min(c.peer_datagram, space));
    // The type, and the Length of what is left.
    var n = limit -| 2;
    while (n != 0 and datagramFrameLen(n) > limit) n -= 1;
    return n;
}

pub fn maxDatagramPayload(c: *const Connection) usize {
    return datagramRoom(c, if (c.keys.has(.write, .application)) .application else .early);
}

/// As many of the waiting datagrams as fit behind what the packet has. They are never sent again, so the
/// packet's record does not know them.
fn datagramFrames(c: *Connection, o: *Open, payload: []u8, level: Level) void {
    while (c.datagram_out.front()) |item| {
        const data = item.bytes;
        const dropped = data.len > datagramRoom(c, level);
        if (dropped) {
            // The path or the caller's buffer has become smaller, or the peer's connection ID longer: it
            // would wait for ever, and everything behind it.
            _ = c.datagram_out.dropOldest(c.gpa);
            c.stats.datagrams_dropped_send += 1;
        } else {
            if (datagramFrameLen(data.len) > payload.len - o.payload) return;
            if (!put(o, payload, .{ .datagram = .{ .data = data } })) return;
            _ = c.datagram_out.dropOldest(c.gpa);
            c.stats.datagram_frames_sent += 1;
        }
        if (c.datagram_blocked and c.datagram_out.fits(c.config.datagrams.send, 0)) {
            c.datagram_blocked = false;
            c.notices.datagram_room = true;
            if (dropped) c.datagram_room_unseen = true;
        }
    }
}

fn put(o: *Open, payload: []u8, f: frame.Frame) bool {
    const n = f.write(payload[o.payload..]) catch return false;
    o.payload += n;
    o.eliciting = true;
    return true;
}

/// The answer and the question owed to an address that is not in use, in a datagram of its own; null when
/// none is or may go. Nobody follows the packet: its loss says nothing about the path in use, and neither
/// frame is ever sent again (RFC 9000 §13.3).
fn aside(c: *Connection, p: *paths.Path, out: []u8) ?connection.Transmit {
    if ((p.answer == null and !p.ask) or c.state != .confirmed) return null;
    const size: usize = @intCast(@min(min_padded, out.len, p.budget()));
    const dcid = c.remote_ids.cidOf(p.theirs) orelse return null;
    const least = paths.askSize(c, p, dcid.len);
    if (size < least) return null;
    const space: recovery_mod.Space = .application;
    updateKeys(c);
    if (c.keys.writeUsedUp(.application)) {
        c.fail(.aead_limit_reached, null);
        return null;
    }
    const pn = c.recovery.nextPacketNumber(space) catch return null;
    const buf = out[0..size];
    const head = writeHeaderTo(c, dcid.slice(), buf, .application, pn, c.recovery.largestAcked(space)) orelse return null;
    const payload = buf[head.len .. size - tag_len];
    var n: usize = 0;
    // Room for one of them, the answer first; the other waits for more octets from there.
    if (p.answer) |data| n += (frame.Frame{ .path_response = data }).write(payload) catch return null;
    const asks = p.ask and payload.len - n >= 9;
    if (asks) n += (frame.Frame{ .path_challenge = paths.nextChallenge(c, p) }).write(payload[n..]) catch return null;
    @memset(payload[n..], 0);
    if (c.config.qlog) |*sink| tellSent(c, sink, .application, pn, buf, head, payload.len);
    const len = c.keys.seal(.application, buf, head, payload.len, pn) catch return null;
    c.recovery.packetSent(c.gpa, c.now, space, .{ .number = pn, .size = @intCast(len), .ack_eliciting = false, .record = .empty }) catch return null;
    p.answer = null;
    p.count(c, len);
    if (asks) paths.askedBeside(c, p, len);
    c.stats.packets_sent += 1;
    return give(c, p, .not_ect, len, len, 1);
}

/// A datagram as long as `buf` that says nothing but asks for an ACK (RFC 9000 §14.4). Null: not now.
fn search(c: *Connection, buf: []u8) ?connection.Transmit {
    const space: recovery_mod.Space = .application;
    if (c.recovery.mayTransmit(c.now) != .octets) return null;
    updateKeys(c);
    if (c.keys.writeUsedUp(.application)) return null;
    c.recovery.reserve(c.gpa, space, 1) catch return null;
    const pn = c.recovery.nextPacketNumber(space) catch return null;
    const head = writeHeader(c, buf, .application, pn, c.recovery.largestAcked(space)) orelse return null;
    const payload = buf[head.len .. buf.len - tag_len];
    @memset(payload, 0);
    // §8.3 of the ACK frequency draft: the answer to a probe should not wait where we asked for fewer ACKs.
    _ = (if (c.ack_ask.asked()) @as(frame.Frame, .immediate_ack) else @as(frame.Frame, .ping)).write(payload) catch return null;
    if (c.config.qlog) |*sink| tellSent(c, sink, .application, pn, buf, head, payload.len);
    const len = c.keys.seal(.application, buf, head, payload.len, pn) catch return null;
    c.recovery.packetSent(c.gpa, c.now, space, .{ .number = pn, .size = @intCast(len), .ack_eliciting = true, .mtu_probe = true, .record = .empty }) catch return null;
    mtu.sent(c, @intCast(len), pn);
    c.path.count(c, len);
    c.stats.packets_sent += 1;
    return give(c, &c.path, .not_ect, len, len, 1);
}

/// Starts a key update of ours when it is time (RFC 9001 §6.1, §6.6).
fn updateKeys(c: *Connection) void {
    if (c.state != .confirmed) return;
    const enough = c.keys.sealed[@backingInt(Level.application)] >= c.config.key_update_after or c.keys.writeUsedUp(.application);
    if (!enough and !c.update_wanted) return;
    if (!c.keys.mayUpdate(c.recovery.largestAcked(.application))) return;
    c.keys.updateWrite();
    c.update_wanted = false;
    c.stats.key_updates += 1;
}

/// The CONNECTION_CLOSE, in a packet of every level we can protect: which of them the peer can read
/// is not known (RFC 9000 §10.2.3).
fn closing(c: *Connection, out: []u8) ?connection.Transmit {
    c.closingClock();
    if (!c.close_owed) return null;
    const size: usize = @intCast(@min(out.len, c.max_datagram, c.path.budget()));
    const why = c.closed.local;
    var pos: usize = 0;
    const levels = [_]Level{ .initial, .handshake, .application };
    for (levels, 0..) |level, i| {
        if (!c.keys.has(.write, level)) continue;
        const more = for (levels[i + 1 ..]) |l| {
            if (c.keys.has(.write, l)) break true;
        } else false;
        const buf = out[pos..size];
        const pn = c.recovery.nextPacketNumber(level.space()) catch continue;
        const head = writeHeader(c, buf, level, pn, c.recovery.largestAcked(level.space())) orelse continue;
        if (buf.len < head.len + tag_len) continue;
        const payload = buf[head.len .. buf.len - tag_len];
        const f: frame.Frame = if (why.space == .transport)
            .{ .connection_close = .{ .code = @fromBackingInt(why.code), .frame_type = why.frame_type orelse 0, .reason = why.reason } }
        else if (level == .application)
            .{ .application_close = .{ .code = why.code, .reason = why.reason } }
        else
            // §10.2.3: nothing of the application before the handshake is over.
            .{ .connection_close = .{ .code = .application_error } };
        var n = f.write(payload) catch continue;
        const pn_len: u3 = @intCast(head.len - head.pn_offset);
        var least = head.len + packet.minPayload(pn_len);
        // §14.1, in the last packet of the datagram.
        if (!more and c.side == .client and c.keys.has(.write, .initial)) least = @max(least, min_padded -| pos);
        const fill = least -| (head.len + n + tag_len);
        if (fill > payload.len - n) continue;
        @memset(payload[n..][0..fill], 0);
        n += fill;
        if (level != .application) packet.setLength(buf, head, n + tag_len) catch continue;
        if (c.config.qlog) |*sink| tellSent(c, sink, level, pn, buf, head, n);
        const len = c.keys.seal(level, buf, head, n, pn) catch continue;
        // Not followed: nobody answers it, and it must not need memory.
        c.recovery.packetSent(c.gpa, c.now, level.space(), .{
            .number = pn,
            .size = @intCast(len),
            .ack_eliciting = false,
            .record = .empty,
        }) catch continue;
        pos += len;
        c.stats.packets_sent += 1;
    }
    if (pos == 0) return null;
    c.close_owed = false;
    c.path.count(c, pos);
    return give(c, &c.path, .not_ect, pos, pos, 1);
}
