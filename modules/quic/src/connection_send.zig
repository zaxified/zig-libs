// SPDX-License-Identifier: MIT

//! The way out of `connection.zig`: which packets a datagram gets, what goes into them, and the
//! CONNECTION_CLOSE.
//!
//! Every packet is sealed and then reported to recovery before it leaves; memory for that is taken
//! before the packet is begun, so that nothing that was sealed fails to be recorded.

const std = @import("std");
const quic_crypto = @import("quic-crypto");
const types = @import("types.zig");
const packet = @import("packet.zig");
const packet_number = @import("packet_number.zig");
const frame = @import("frame.zig");
const keys_mod = @import("keys.zig");
const recovery_mod = @import("recovery.zig");
const connection = @import("connection.zig");
const Connection = connection.Connection;
const Level = keys_mod.Level;

const tag_len = quic_crypto.Suite.tag_length;
/// Datagrams with an Initial, and with a PATH_RESPONSE (RFC 9000 §14.1, §8.2.2).
const min_padded = 1200;
/// With less room no further packet is begun in a datagram.
const min_room = 128;
/// So little missing from a full datagram is filled up when more is to come: the batch can go on.
const small_rest = 64;
/// So many packets with nothing but an ACK, then one with a PING: a pure receiver would never learn
/// which of its ACKs arrived, and repeat them all (RFC 9000 §13.2.4).
const silent_most = 16;

pub fn transmit(c: *Connection, out: []u8, max_datagrams: u16) ?connection.Transmit {
    switch (c.state) {
        .finished, .draining => return null,
        .closing => return closing(c, out),
        .handshaking, .connected, .confirmed => {},
    }
    const size = c.max_datagram;
    if (max_datagrams == 0 or out.len < size) return null;
    const ecn = c.recovery.ecnToSend();
    var len: usize = 0;
    var n: u16 = 0;
    while (n < max_datagrams and out.len - len >= size and c.recovery.ecnToSend() == ecn) {
        const d = datagram(c, out[len..][0..size], ecn);
        // A fault: what is in this datagram never leaves, as if it were lost.
        if (c.isOver() or d == 0) break;
        // At once: the next one of the batch has only the rest of what an unproved address may get.
        c.path.sent +|= d;
        len += d;
        n += 1;
        if (d != size) break;
    }
    if (len == 0) return if (c.state == .closing) closing(c, out) else null;
    return give(c, ecn, len, if (n == 1) len else size, n);
}

fn give(c: *Connection, ecn: types.Ecn, len: usize, segment: usize, datagrams: u16) connection.Transmit {
    c.stats.octets_sent += len;
    c.stats.datagrams_sent += datagrams;
    return .{ .local = c.path.local, .remote = c.path.remote, .ecn = ecn, .len = len, .segment_size = @intCast(segment) };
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

    /// Protects and records the open packet, padded so that the datagram has `least` octets.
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
        defer b.open = null;
        if (o.level != .application) packet.setLength(buf, o.head, o.payload + tag_len) catch return c.fail(.internal_error, null);
        const record = if (o.own.isEmpty()) o.own.stream else c.addOwn(o.own) catch return c.fail(.internal_error, null);
        const n = c.keys.seal(o.level, buf, o.head, o.payload, o.pn) catch return c.fail(.internal_error, null);
        const space = o.level.space();
        c.recovery.packetSent(c.gpa, c.now, space, .{
            .number = o.pn,
            .size = @intCast(n),
            .ack_eliciting = o.eliciting,
            .in_flight = o.eliciting or o.padded,
            .ecn = b.ecn,
            .acked = o.acked,
            .zero_rtt = o.level == .early,
            .record = record,
        }) catch return c.fail(.internal_error, null);
        b.pos = o.start + n;
        c.stats.packets_sent += 1;
        if (o.eliciting) {
            c.probes[@backingInt(space)] -|= 1;
            if (space == .application) c.silent = 0;
            // RFC 9000 §10.1: the idle timer starts again with the first question after an answer.
            if (!c.asked) {
                c.asked = true;
                c.idle_from = c.now;
            }
        } else if (space == .application) c.silent +|= 1;
    }
};

/// Fills one datagram and returns its length, 0 when nothing goes out.
fn datagram(c: *Connection, whole: []u8, ecn: types.Ecn) usize {
    const budget = c.path.budget();
    if (budget < min_padded) {
        // RFC 9000 §8.1. A smaller datagram could carry an ACK; the next one received pays for it.
        c.recovery.setAmplificationBlocked(c.now, true);
        return 0;
    }
    var b: Builder = .{ .c = c, .buf = whole[0..@intCast(@min(whole.len, budget))], .ecn = ecn };
    var handshake_sent = false;
    for ([_]Level{ .initial, .handshake, .application }) |l| {
        const level: Level = if (l == .application and !c.keys.has(.write, .application)) .early else l;
        if (!c.keys.has(.write, level)) continue;
        if (b.buf.len - b.end() < min_room) break;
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
    }
    if (b.open == null) return 0;
    const at = b.end();
    const least: usize = if (b.pad) min_padded else if (at < whole.len and whole.len - at <= small_rest and b.buf.len == whole.len and c.streams.wantsWrite()) whole.len else 0;
    b.seal(least);
    if (c.isOver()) return 0;
    // RFC 9001 §4.9.1.
    if (handshake_sent and c.side == .client) c.discard(.initial);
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
    var ping = probe and !data;
    if (level == .application) {
        if (c.ping_owed or (ack_due and !data and c.silent >= silent_most)) ping = true;
    }
    if ((data or ping) and !probe and !b.mayData()) {
        data = false;
        ping = false;
    }
    if (!data and !ping and !ack_due) return;
    if (c.keys.writeUsedUp(level)) return error.LimitReached;

    // Everything that can fail for lack of memory, before the packet has a number. The packet before may
    // still wait for its row.
    try c.recovery.reserve(c.gpa, space, 1);
    if (hasOwn(c, level)) try c.own_rows.ensureUnusedCapacity(c.gpa, 2);

    const start = b.end();
    const room = b.buf[start..];
    const pn = c.recovery.nextPacketNumber(space) catch return error.LimitReached;
    const head = writeHeader(c, room, level, pn, c.recovery.largestAcked(space)) orelse return;
    if (room.len < head.len + tag_len + min_room / 2) return;
    const payload = room[head.len .. room.len - tag_len];
    var o: Open = .{ .level = level, .start = start, .head = head, .payload = 0, .pn = pn };

    if (reads and c.recovery.ackPending(space)) {
        if (c.recovery.writeAck(c.now, space, payload)) |w| {
            o.payload = w.len;
            o.acked = w.largest;
        }
    }
    if (data) {
        if (level != .early) crypto(c, &o, payload, space);
        if (level == .application) ownFrames(b, &o, payload);
        if (level == .application or level == .early) {
            const w = try c.streams.writeFrames(payload[o.payload..], c.now, c.recovery.path().rtt.smoothed);
            o.payload += w.len;
            o.own.stream = w.record;
            if (w.len != 0) o.eliciting = true;
        }
    }
    if ((ping or (probe and !o.eliciting)) and o.payload < payload.len) {
        payload[o.payload] = @intCast(comptime frame.Kind.wireType(.ping));
        o.payload += 1;
        o.eliciting = true;
        c.ping_owed = false;
    }
    if (o.payload == 0) return;
    // RFC 9001 §5.4.2: enough octets for the header protection's sample. Here and not in `seal`: the
    // packet behind this one is written before this one is sealed, and has to know where it ends.
    const enough = packet.minPayload(@intCast(head.len - head.pn_offset)) - tag_len;
    if (o.payload < enough) {
        @memset(payload[o.payload..enough], 0);
        o.payload = enough;
        o.padded = true;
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
    return (level == .early or level == .application) and c.streams.wantsWrite();
}

/// The part of it that is not of the streams.
fn hasOwn(c: *Connection, level: Level) bool {
    return switch (level) {
        .initial, .handshake => if (c.cryptoOf(level.space())) |s| s.wants() else false,
        .early => false,
        .application => c.crypto.wants() or c.handshake_done_owed or c.new_token_owed or c.path_response != null or
            c.local_ids.owed() != null or c.remote_ids.owed() != null,
    };
}

fn writeHeader(c: *Connection, buf: []u8, level: Level, pn: u62, acked: ?u62) ?packet.Written {
    const pn_len = packet_number.encodedLen(pn, acked) catch return null;
    const fixed_bit = !c.peer_grease_bit or c.random() & 1 != 0;
    const dcid = c.remote_ids.cid().slice();
    if (level == .application) return packet.writeShort(buf, .{
        .dcid = dcid,
        .pn = pn,
        .pn_len = pn_len,
        .spin = c.spin,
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
    if (c.path_response) |data| if (put(o, payload, .{ .path_response = data })) {
        c.path_response = null;
        b.pad = true;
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
}

fn put(o: *Open, payload: []u8, f: frame.Frame) bool {
    const n = f.write(payload[o.payload..]) catch return false;
    o.payload += n;
    o.eliciting = true;
    return true;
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
    c.path.sent +|= pos;
    return give(c, .not_ect, pos, pos, 1);
}
