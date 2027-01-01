// SPDX-License-Identifier: MIT

//! The way in of `connection.zig`: a datagram, its packets, their frames, and what TLS makes of the
//! CRYPTO octets among them.
//!
//! A packet that does not authenticate changes counters and nothing else, with two exceptions that
//! RFC 9000 has: Version Negotiation and Retry, which a client takes only while it has heard nothing
//! else, and a stateless reset.

const std = @import("std");
const quic_crypto = @import("quic-crypto");
const types = @import("types.zig");
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const rules = @import("rules.zig");
const transport_params = @import("transport_params.zig");
const keys_mod = @import("keys.zig");
const handshake = @import("handshake.zig");
const connection = @import("connection.zig");
const paths = @import("connection_paths.zig");
const TransportError = @import("error_code.zig").TransportError;
const mtu = @import("connection_mtu.zig");
const ack_frequency = @import("connection_ack_frequency.zig");
const qlog = @import("qlog.zig");
const Connection = connection.Connection;
const Level = keys_mod.Level;
const Space = @import("recovery.zig").Space;
const Cid = types.Cid;
const Version = quic_crypto.Version;

const ms = std.time.ns_per_ms;
/// The frame type a fault of the handshake names.
const crypto_frame = 0x06;
/// A stateless reset is at least that long (RFC 9000 §10.3).
const min_reset_len = 21;

pub fn receive(c: *Connection, d: *const connection.Datagram) void {
    // Null: it comes from the address in use.
    var from: ?*const connection.Datagram = null;
    if (!c.path.remote.eql(&d.remote)) {
        @branchHint(.unlikely);
        if (!paths.admit(c, d)) {
            c.stats.dropped_address += 1;
            return;
        }
        from = d;
    }
    if (c.state == .finished) return;
    c.stats.datagrams_received += 1;
    c.stats.octets_received += d.bytes.len;
    if (from == null) c.path.heard(c, d.bytes.len);
    if (c.state == .draining) return;
    if (c.refuse_early and from == null) c.stats.dropped_early += dropEarly(c);

    // Taking protection off changes octets, so what may be a reset token is put aside first.
    const tail: ?[16]u8 = if (d.bytes.len >= min_reset_len and d.bytes[0] & 0x80 == 0 and (from == null or paths.isFallback(c, &d.remote))) d.bytes[d.bytes.len - 16 ..][0..16].* else null;

    var authentic = false;
    var w: packet.Walker = .init(d.bytes, .{ .short_dcid_len = c.local_ids.len, .grease_bit = c.config.grease });
    while (w.next()) |p| {
        switch (onPacketFrom(c, &p, d.ecn, d.bytes.len, from, &d.local)) {
            .authentic => {
                authentic = true;
                // The connection may have followed it.
                if (from != null and c.path.remote.eql(&d.remote)) from = null;
            },
            .refused => {},
            .drop_rest => break,
        }
        if (c.state == .draining) return;
    }
    if (!authentic) if (tail) |*token| if (c.remote_ids.isResetToken(token)) {
        return c.drain(if (c.state == .closing) null else .stateless_reset);
    };
    if (from != null and !authentic) c.stats.dropped_address += 1;
    // From elsewhere it had to be authentic first: anybody can send there.
    if (c.refuse_early and authentic) c.stats.dropped_early += dropEarly(c);
    replay(c);
    if (from == null and !c.isOver()) c.recovery.setAmplificationBlocked(c.now, false);
}

const Verdict = enum { authentic, refused, drop_rest };

/// One that was kept: where it came from is not known any more, and moves nothing.
fn onPacket(c: *Connection, p: *const packet.Packet, ecn: types.Ecn, datagram_len: usize) Verdict {
    return onPacketFrom(c, p, ecn, datagram_len, null, null);
}

/// `from`: the datagram, if it does not come from the address in use. `local`: where it came to; null for a
/// packet that was kept.
fn onPacketFrom(c: *Connection, p: *const packet.Packet, ecn: types.Ecn, datagram_len: usize, from: ?*const connection.Datagram, local: ?*const types.Address) Verdict {
    const level: Level, const space: Space, const kind: rules.PacketType = switch (p.*) {
        .initial => .{ .initial, .initial, .initial },
        .handshake => .{ .handshake, .handshake, .handshake },
        .zero_rtt => .{ .early, .application, .zero_rtt },
        .short => .{ .application, .application, .one_rtt },
        .retry => |*r| {
            onRetry(c, r);
            return .drop_rest;
        },
        .version_negotiation => |*v| {
            onVersionNegotiation(c, v);
            return .drop_rest;
        },
        .unknown_version => {
            c.stats.dropped_foreign += 1;
            return .drop_rest;
        },
    };
    if (level == .early and c.refuse_early) {
        c.stats.dropped_early += 1;
        return .refused;
    }
    // Which of our connection IDs it came to; null for the one the client made up at the start.
    var used: ?u62 = null;
    const bytes, const pn_offset = switch (p.*) {
        .initial, .handshake, .zero_rtt => |*l| blk: {
            // RFC 9000 §14.1: not even its number is remembered, or the ACK for it would tell the
            // client that the path carries full datagrams.
            if (level == .initial and c.side == .server and datagram_len < 1200) {
                c.stats.dropped_small += 1;
                return .drop_rest;
            }
            used = c.local_ids.find(l.dcid);
            // §17.2.2: a server's Initial has no token.
            if (l.version != c.version or (c.side == .client and l.token.len != 0) or !expectedSource(c, l.scid) or (used == null and !firstDestination(c, level, l.dcid))) {
                c.stats.dropped_foreign += 1;
                return .refused;
            }
            break :blk .{ l.bytes, l.pn_offset };
        },
        .short => |*s| blk: {
            used = c.local_ids.find(s.dcid) orelse {
                c.stats.dropped_foreign += 1;
                return .refused;
            };
            break :blk .{ s.bytes, s.pn_offset };
        },
        .retry, .version_negotiation, .unknown_version => unreachable, // unreachable: returned above
    };

    const largest = c.recovery.largestReceived(space);
    const o = c.keys.open(level, bytes, pn_offset, largest) catch |err| switch (err) {
        error.NoKeys => {
            // Anybody can send that from any address, and the places are few: only for the address in use.
            // Another one is counted in `receive`.
            if (from == null and !keep(c, level, bytes, ecn)) c.stats.dropped_no_keys += 1;
            return .refused;
        },
        error.Refused => {
            c.stats.dropped_refused += 1;
            if (c.keys.integrityUsedUp()) c.fail(.aead_limit_reached, null);
            return .refused;
        },
    };
    // From here on it is the peer that speaks.
    if (c.state == .closing) {
        whileClosing(c, &o);
        return .authentic;
    }
    rules.checkReservedBits(o.first) catch {
        c.fail(rules.violation, null);
        return .authentic;
    };
    switch (c.recovery.wouldReceive(space, o.pn)) {
        .new => {},
        .duplicate, .too_old, .discarded => {
            c.stats.dropped_duplicate += 1;
            return .authentic;
        },
    }
    c.stats.packets_received += 1;
    c.heard = true;
    if (c.config.qlog) |*sink| {
        const told: qlog.PacketType = switch (level) {
            .initial => .initial,
            .early => .zero_rtt,
            .handshake => .handshake,
            .application => .one_rtt,
        };
        qlog.tellPacket(sink, &c.qlogOrigin(), false, told, o.pn, bytes.len, o.payload);
    }
    c.idle_from = c.now;
    c.asked = false;
    c.alive_at = c.now;
    switch (level) {
        .application => {
            const phase = c.keys.write_phase;
            if (c.keys.follow(&o, c.now +| 3 * c.recovery.probeTimeout()) == .violation) {
                c.fail(.key_update_error, null);
                return .authentic;
            }
            if (o.epoch == .next) {
                // Ours has changed with the peer's, unless we had begun: the wish is fulfilled.
                if (c.keys.write_phase != phase) c.stats.key_updates += 1;
                c.update_wanted = false;
            }
            // RFC 9001 §4.9.3: 0-RTT packets that were overtaken are still taken for a while.
            if (c.early_until == null and c.keys.has(.read, .early)) c.early_until = c.now +| 3 * c.recovery.probeTimeout();
        },
        .handshake => if (c.side == .server) {
            paths.onHandshakePacket(c, from);
            // RFC 9001 §4.9.1.
            c.discard(.initial);
        },
        .initial => if (!c.remote_known) {
            // §7.2: the server's own choice, for the rest of the handshake. The parser holds it to 20
            // octets.
            c.remote_ids.slots[0].cid = Cid.init(p.initial.scid) catch unreachable;
            c.remote_known = true;
        },
        .early => {},
    }

    var eliciting = false;
    // Of a packet from another address: only frames that move nobody, and what it asks there.
    var probing = true;
    var question: ?[8]u8 = null;
    var acked = false;
    var it: frame.Iterator = .init(o.payload);
    while (it.next() catch |err| {
        c.fail(frame.code(err), it.frameType());
        return .authentic;
    }) |f| {
        if (!rules.allowed(f, kind, c.side.peer())) {
            c.fail(rules.violation, it.frameType());
            return .authentic;
        }
        eliciting = eliciting or rules.ackEliciting(f);
        // RFC 9221 §3: a DATAGRAM we did not offer to take, or one larger than we said.
        if (f == .datagram and it.pos - it.last > c.config.datagrams.max_frame_size) {
            @branchHint(.unlikely);
            c.fail(rules.violation, it.frameType());
            return .authentic;
        }
        if (from != null) {
            @branchHint(.unlikely);
            probing = probing and rules.probing(f);
            if (f == .path_challenge) {
                question = f.path_challenge;
                continue;
            }
        }
        acked = acked or f == .ack;
        // §8.2.2: the answer goes where the question came, which for a client on the move may be the path it left.
        // Looked up for this frame: one before it may have ended that path.
        if (f == .path_challenge) if (local) |l| if (paths.beside(c, l, used)) |old| {
            old.answer = f.path_challenge;
            continue;
        };
        // One answer is owed on a path at a time, to the newest question: not to one that was overtaken. A server asks
        // a client on the move at both its addresses, and the old one may be read last, the proof done.
        if (f == .path_challenge and c.path.answer != null and largest != null and o.pn < largest.?) continue;
        onFrame(c, &f, it.frameType(), level, used);
        if (c.isOver()) return .authentic;
    }
    // Once for the packet: a peer may put hundreds of ACK frames into one.
    if (acked) {
        c.tellMetrics();
        c.answered();
        ack_frequency.review(c);
    }
    // Recorded after its frames, so that nothing is acknowledged that was not processed. This cannot
    // fail; `.discarded` when a frame ended the space.
    _ = c.recovery.packetReceived(c.now, space, o.pn, eliciting, ecn);
    if (from) |d| {
        @branchHint(.unlikely);
        // RFC 9000 §9.3. Not a 0-RTT packet: another one follows, with something newer.
        const moves = !probing and level != .early and (largest == null or o.pn > largest.?);
        paths.elsewhere(c, d, moves, used, question);
    } else if (used) |seq| if (largest == null or o.pn > largest.?) {
        // What still comes on a path a client has left says nothing about the one it is on.
        if (local == null or paths.beside(c, local.?, used) == null) c.path.ours = seq;
    };
    c.glitches(c.streams.takeTinyFragments());
    // RFC 9001 §4.1.2: for a server the end of the handshake is the confirmation as well.
    if (c.side == .server) c.confirm();
    return .authentic;
}

/// RFC 9000 §7.2: long headers of the peer keep the Source Connection ID they began with.
fn expectedSource(c: *Connection, scid: []const u8) bool {
    if (!c.remote_known) return true;
    const first = c.remote_ids.first() orelse return true;
    return first.cid.eql(scid);
}

/// Server: the connection ID the client's Initial and 0-RTT packets carry until it knows ours.
fn firstDestination(c: *const Connection, level: Level, dcid: []const u8) bool {
    if (c.side != .server or (level != .initial and level != .early)) return false;
    return (if (c.retry_scid) |*r| r else &c.original_dcid).eql(dcid);
}

/// RFC 9000 §10.2.1: another close for a packet of the peer, but ever fewer; its own close ends it.
fn whileClosing(c: *Connection, o: *const keys_mod.Opened) void {
    c.close_heard +|= 1;
    if (std.math.isPowerOfTwo(c.close_heard)) c.close_owed = true;
    var it: frame.Iterator = .init(o.payload);
    while (it.next() catch return) |f| switch (f) {
        .connection_close, .application_close => return c.drain(null),
        else => {},
    };
}

// ── packets without a place yet ─────────────────────────────────────────────

/// Keeps a packet that came before its keys (RFC 9000 §5.7): a few, and only during the handshake.
fn keep(c: *Connection, level: Level, bytes: []const u8, ecn: types.Ecn) bool {
    if (c.state != .handshaking or c.kept_count == connection.max_kept or bytes.len > c.pool.chunk_size) return false;
    switch (level) {
        // Gone, not to come.
        .initial => return false,
        // Only a server reads 0-RTT. Once it has the ClientHello, `replay` drops it.
        .early => if (c.side != .server) return false,
        .handshake, .application => {},
    }
    const chunk = c.pool.get() catch return false;
    @memcpy(chunk[0..bytes.len], bytes);
    c.kept[c.kept_count] = .{ .chunk = chunk, .len = @intCast(bytes.len), .level = level, .ecn = ecn };
    c.kept_count += 1;
    return true;
}

fn replay(c: *Connection) void {
    var i: usize = 0;
    while (i < c.kept_count) {
        const k = c.kept[i];
        if (!c.keys.has(.read, k.level)) {
            i += 1;
            continue;
        }
        c.kept_count -= 1;
        std.mem.copyForwards(@TypeOf(k), c.kept[i..c.kept_count], c.kept[i + 1 .. c.kept_count + 1]);
        // It was read the same way when it came.
        if (packet.parse(k.chunk[0..k.len], .{ .short_dcid_len = c.local_ids.len, .grease_bit = c.config.grease })) |p| {
            _ = onPacket(c, &p, k.ecn, k.len);
        } else |_| {}
        c.pool.put(k.chunk, k.len);
        // It may have brought the keys of one passed over.
        i = 0;
    }
    // A server with the ClientHello has decided about 0-RTT: keys that are not there now do not come.
    if (c.peer_params != null) c.stats.dropped_no_keys += dropEarly(c);
}

/// Drops the 0-RTT packets that wait for their keys, and says how many.
fn dropEarly(c: *Connection) u8 {
    const before = c.kept_count;
    var left: u8 = 0;
    for (c.kept[0..c.kept_count]) |k| {
        if (k.level == .early) {
            c.pool.put(k.chunk, k.len);
        } else {
            c.kept[left] = k;
            left += 1;
        }
    }
    c.kept_count = left;
    return before - left;
}

// ── the two packets a client takes on trust ─────────────────────────────────

fn onRetry(c: *Connection, r: *const packet.Retry) void {
    // RFC 9000 §17.2.5.2: one, before anything else, and not without a change of connection ID.
    if (c.side != .client or c.heard or c.retry_scid != null or c.isOver() or r.version != c.version or
        c.local_ids.find(r.dcid) == null or c.original_dcid.eql(r.scid) or r.token.len > connection.max_retry_token)
    {
        c.stats.dropped_foreign += 1;
        return;
    }
    quic_crypto.verifyRetryTag(c.version, c.original_dcid.slice(), r.bytes) catch {
        c.stats.dropped_refused += 1;
        return;
    };
    takeRetry(c, r) catch c.fail(.internal_error, null);
}

fn takeRetry(c: *Connection, r: *const packet.Retry) error{OutOfMemory}!void {
    const token = try c.gpa.dupe(u8, r.token);
    c.gpa.free(c.token);
    c.token = token;
    // The parser holds it to 20 octets.
    const scid = Cid.init(r.scid) catch unreachable;
    c.retry_scid = scid;
    c.remote_ids.slots[0].cid = scid;
    try c.keys.installInitial(.client, scid.slice());
    try c.recovery.retryReceived(c.now, &Connection.Settled{ .c = c });
}

fn onVersionNegotiation(c: *Connection, v: *const packet.VersionNegotiation) void {
    // §6.2: only as the very first answer, and never when it lists what we speak.
    const ours = c.side == .client and !c.heard and c.retry_scid == null and !c.isOver() and
        c.local_ids.find(v.dcid) != null and c.original_dcid.eql(v.scid);
    var other: ?Version = null;
    var it = v.iterator();
    const valid = ours and while (it.next()) |wire| {
        if (wire == c.version.wire()) break false;
        const known = Version.fromWire(wire) orelse continue;
        if (known != c.given_up and other == null) other = known;
    } else true;
    if (!valid) {
        c.stats.dropped_foreign += 1;
        return;
    }
    c.over(.{ .version_mismatch = other });
}

// ── frames ──────────────────────────────────────────────────────────────────

fn onFrame(c: *Connection, f: *const frame.Frame, frame_type: u62, level: Level, used: ?u62) void {
    switch (f.*) {
        .padding, .ping => {},
        .ack => |*a| {
            const out = c.recovery.ackReceived(c.gpa, c.now, level.space(), a, &Connection.Settled{ .c = c }) catch |err| return c.fail(switch (err) {
                error.ProtocolViolation => .protocol_violation,
                error.OutOfMemory => .internal_error,
            }, frame_type);
            c.stats.packets_lost_spurious += out.spurious;
            c.stats.reductions_undone += @intFromBool(out.undone);
            mtu.settle(c, 0);
        },
        .crypto => |x| onCrypto(c, level, x.offset, x.data),
        .stream, .reset_stream, .stop_sending, .max_data, .max_stream_data, .max_streams, .data_blocked, .stream_data_blocked, .streams_blocked => {
            const fault = c.streams.onFrame(f.*, frame_type) catch return c.fail(.internal_error, frame_type);
            if (fault) |x| c.fail(x.code, x.frame_type);
        },
        .new_token => |token| {
            // A server may make it as long as it likes, but nobody has to keep it.
            if (token.len > connection.max_token) return;
            const copy = c.gpa.dupe(u8, token) catch return c.fail(.internal_error, frame_type);
            c.gpa.free(c.received_token);
            c.received_token = copy;
            c.notices.new_token = true;
        },
        .new_connection_id => |*x| {
            const before = c.remote_ids.slots[c.remote_ids.current].seq;
            if (c.remote_ids.onNew(x)) |code| return c.fail(code, frame_type);
            if (x.retire_prior_to != 0) paths.idsChanged(c, before);
            paths.renew(c);
        },
        .retire_connection_id => |seq| {
            if (c.local_ids.retire(seq, used) catch return c.fail(.protocol_violation, frame_type)) countRetirement(c);
        },
        // The newest one only: a peer that sends more than we answer gets fewer answers.
        .path_challenge => |data| c.path.answer = data,
        .path_response => |*data| if (!paths.onResponse(c, data)) c.glitches(1),
        .connection_close => |x| c.drain(.{ .peer = .{
            .space = .transport,
            .code = @backingInt(x.code),
            .frame_type = x.frame_type,
            .reason = c.keepReason(x.reason),
        } }),
        .application_close => |x| c.drain(.{ .peer = .{ .space = .application, .code = x.code, .reason = c.keepReason(x.reason) } }),
        .handshake_done => c.confirm(),
        .datagram => |d| onDatagram(c, d.data, level == .early),
        .ack_frequency => |*x| ack_frequency.onFrame(c, x, frame_type),
        .immediate_ack => ack_frequency.onImmediate(c, frame_type),
    }
}

/// Kept until the application takes it. No flow control exists, so when the queue is full the oldest
/// gives way, and without memory the new one is lost: it was never promised to arrive.
fn onDatagram(c: *Connection, data: []const u8, early: bool) void {
    const limits = c.config.datagrams.recv;
    c.stats.datagram_frames_received += 1;
    while (!c.datagram_in.fits(limits, data.len)) {
        if (!c.datagram_in.dropOldest(c.gpa)) break;
        c.stats.datagrams_dropped_receive += 1;
    }
    c.datagram_in.push(c.gpa, limits, data, early) catch {
        c.stats.datagrams_dropped_receive += 1;
    };
}

/// Each retired connection ID makes the endpoint issue another one.
fn countRetirement(c: *Connection) void {
    if (c.now -| c.retirements_from >= c.recovery.path().rtt.smoothed) {
        c.retirements_from = c.now;
        c.retirements = 0;
    }
    c.retirements += 1;
    if (c.retirements > connection.free_retirements) c.glitches(1);
}

fn onCrypto(c: *Connection, level: Level, offset: u64, data: []const u8) void {
    const s = c.cryptoOf(level.space()) orelse return;
    if (data.len == 0) return;
    const after = level == .application;
    if (after and c.side == .server and c.state != .handshaking) {
        // What a client sends again is only acknowledged. It has nothing more to say, least of all a
        // KeyUpdate (RFC 9001 §6).
        if (offset + data.len > s.in.read_off) c.fail(.fromAlert(unexpected_message), crypto_frame);
        return;
    }
    var window: u64 = if (after) connection.crypto_window_after else connection.crypto_window;
    if (!after) if (c.tls) |t| {
        window = @max(window, t.longest);
    };
    const mark = s.in.insertBounded(c.pool, offset, data, window) catch |err| return c.fail(switch (err) {
        error.BoundExceeded, error.TooManyGaps => .crypto_buffer_exceeded,
        // No CRYPTO stream has an end.
        error.OutOfMemory, error.FinalSize => .internal_error,
    }, crypto_frame);
    if (mark == .tiny_range) c.glitches(1);
    while (!c.isOver()) {
        // RFC 9001 §4.1.3: once there are keys of a higher level, this one has said all it had to.
        const higher: ?Level = switch (level) {
            .initial => .handshake,
            .handshake => .application,
            .early, .application => null,
        };
        if (higher) |l| if (c.keys.has(.read, l) and s.in.high() > s.in.read_off) return c.fail(.protocol_violation, crypto_frame);
        const r = s.in.readable(c.pool);
        if (r.bytes.len == 0) return;
        if (after) {
            const tickets = c.after_tls.walk(r.bytes) catch return c.fail(.fromAlert(unexpected_message), crypto_frame);
            const before = c.tickets;
            c.tickets +|= tickets;
            c.glitches(@max(c.tickets, connection.free_tickets) - @max(before, connection.free_tickets));
        }
        if (c.tls) |t| {
            if (level == .application) t.elapsed(c.now - c.created);
            const p = t.feed(level, r.bytes, &Sink{ .c = c }) catch return c.fail(.internal_error, crypto_frame);
            const n = r.bytes.len;
            progress(c, p);
            _ = s.in.consume(c.pool, n);
        } else {
            if (c.ticket_reader) |t| if (t.feed(c.now - c.created, r.bytes)) |code| return c.fail(code, crypto_frame);
            _ = s.in.consume(c.pool, r.bytes.len);
        }
    }
}

const unexpected_message = 10;

// ── TLS ─────────────────────────────────────────────────────────────────────

/// Where `handshake.zig` puts what TLS gives.
pub const Sink = struct {
    c: *Connection,

    pub fn cryptoOut(s: *const Sink, level: handshake.Level, bytes: []const u8) error{OutOfMemory}!void {
        const c = s.c;
        const to = c.cryptoOf(level.space()) orelse return error.OutOfMemory;
        const n = try to.out.write(c.pool, bytes, bytes.len);
        if (n != bytes.len) return error.OutOfMemory;
    }

    pub fn installSecret(s: *const Sink, dir: handshake.Direction, level: handshake.Level, suite: handshake.Suite, secret: []const u8) error{OutOfMemory}!void {
        const c = s.c;
        c.keys.install(dir, level, suite, secret) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // TLS and the suite disagree about the hash.
            error.BadSecret => return c.fail(.internal_error, null),
        };
        if (level == .handshake) c.recovery.handshakeKeysInstalled(c.now);
        // RFC 9001 §4.9.3.
        if (level == .application and c.side == .client) c.keys.discard(.early);
    }

    pub fn peerParameters(s: *const Sink, bytes: []const u8) void {
        const c = s.c;
        const p = transport_params.parse(bytes, c.side.peer()) catch |err| return c.fail(transport_params.code(err), crypto_frame);
        if (checkParameters(c, &p)) |code| return c.fail(code, crypto_frame);
        const own = c.gpa.create(transport_params.Parameters) catch return c.fail(.internal_error, null);
        // Its lists are borrowed from TLS, which lives longer.
        own.* = p;
        c.peer_params = own;
        if (c.config.qlog) |*sink| {
            var told = p;
            told.stateless_reset_token = null;
            told.preferred_address = null;
            c.tell(sink, .{ .parameters_set = .{ .local = false, .parameters = &told } });
        }

        c.peer_active_cids = p.active_connection_id_limit;
        c.peer_no_migration = p.disable_active_migration;
        c.peer_grease_bit = p.grease_quic_bit;
        if (p.max_idle_timeout_ms != 0) {
            const theirs = @as(u64, p.max_idle_timeout_ms) *| ms;
            c.idle_timeout = if (c.idle_timeout == 0) theirs else @min(c.idle_timeout, theirs);
        }
        // `parse` holds both to what recovery takes.
        c.recovery.setPeerParameters(@as(u64, p.max_ack_delay_ms) * ms, @intCast(p.ack_delay_exponent));
        ack_frequency.onParameters(c, &p);
        mtu.limit(c, p.max_udp_payload_size);
        if (p.stateless_reset_token) |t| if (c.remote_ids.first()) |slot| {
            slot.token = t;
        };
        if (p.preferred_address) |*a| {
            // §5.1.1: it brings connection ID number 1, whether we ever go there or not.
            const f: frame.NewConnectionId = .{ .sequence = 1, .retire_prior_to = 0, .cid = a.cid.slice(), .reset_token = a.reset_token };
            if (c.remote_ids.onNew(&f) != null) c.fail(.transport_parameter_error, crypto_frame);
        }
    }

    pub fn alert(s: *const Sink, code: TransportError) void {
        s.c.fail(code, crypto_frame);
    }
};

/// RFC 9000 §7.3, RFC 9368 §4: what nobody on the way may have changed. Null when all is well.
fn checkParameters(c: *Connection, p: *const transport_params.Parameters) ?TransportError {
    const source = c.remote_ids.first() orelse return .internal_error;
    if (!sameCid(p.initial_source_connection_id, source.cid)) return .transport_parameter_error;
    if (c.side == .client) {
        if (!sameCid(p.original_destination_connection_id, c.original_dcid) or
            !sameCid(p.retry_source_connection_id, c.retry_scid)) return .transport_parameter_error;
    }
    if (p.version_information) |*v| {
        if (v.chosen != c.version.wire()) return .version_negotiation_error;
        if (c.given_up) |g| {
            var it = v.iterator();
            while (it.next()) |wire| if (wire == g.wire()) return .version_negotiation_error;
        }
    } else if (c.given_up) |g| {
        // RFC 9368 §8: a server of version 1 that does not know the parameter has said "1, and only 1".
        if (c.version != .v1 or g == .v1) return .version_negotiation_error;
    }
    return null;
}

fn sameCid(said: ?Cid, seen: ?Cid) bool {
    const a = said orelse return seen == null;
    const b = seen orelse return false;
    return a.eql(b.slice());
}

/// What a step of TLS means for the connection.
pub fn progress(c: *Connection, p: handshake.Progress) void {
    if (c.isOver()) return;
    if (p.signature_needed) c.notices.signature = true;
    if (p.chain_needed) c.notices.chain = true;
    if (p.early) |accepted| earlyAnswer(c, accepted);
    if (p.done) completed(c);
}

fn earlyAnswer(c: *Connection, accepted: bool) void {
    if (accepted) {
        c.early = .accepted;
        // The ticket vouches for the client, whose limits came with its ClientHello.
        if (c.side == .server) if (c.peer_params) |p| c.applyLimits(p);
        return;
    }
    c.early = .rejected;
    c.keys.discard(.early);
    c.streams.rejectEarlyData(&.{});
    c.datagram_out.clear(c.gpa);
    c.peer_datagram = 0;
    // Who waits for room would wait for ever: there is nothing left that could leave.
    if (c.datagram_blocked) {
        c.datagram_blocked = false;
        c.notices.datagram_room = true;
    }
    c.recovery.rejectEarlyData(c.now, &Connection.Settled{ .c = c }) catch return c.fail(.internal_error, null);
    c.events = .{ .early_rejected = true };
}

fn completed(c: *Connection) void {
    // TLS refuses a peer without the extension (RFC 9001 §8.2), so this is a mistake of ours.
    const p = c.peer_params orelse return c.fail(.internal_error, null);
    const t = c.tls orelse return c.fail(.internal_error, null);
    if (c.side == .client and c.early == .accepted) {
        const old = transport_params.parse(t.rememberedParameters() orelse "", .server) catch return c.fail(.internal_error, null);
        c.streams.acceptEarlyData(&old, p) catch return c.fail(.protocol_violation, crypto_frame);
        // RFC 9221 §3: nor a smaller datagram.
        if (p.max_datagram_frame_size < old.max_datagram_frame_size) return c.fail(.protocol_violation, crypto_frame);
        c.peer_datagram = p.max_datagram_frame_size;
        if (p.active_connection_id_limit < old.active_connection_id_limit) return c.fail(.protocol_violation, crypto_frame);
    }
    if (c.early != .accepted) c.applyLimits(p);
    c.takeFacts(t) catch return c.fail(.internal_error, null);
    c.moveTo(.connected);
    c.notices.connected = true;
    c.gpa.destroy(p);
    c.peer_params = null;
    if (c.side == .server) {
        c.handshake_done_owed = true;
        c.releaseTls();
    }
}
