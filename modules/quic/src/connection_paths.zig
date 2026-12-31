// SPDX-License-Identifier: MIT

//! The paths of a connection (RFC 9000 §8.2, §9). It sends on one. A second one exists while a new
//! address is proved, and lies in memory taken for that time.
//!
//! A server goes to a new address with the first packet that is authentic, has the highest number so
//! far and says more than a probe does. It sends there at most three times what came from there (or less:
//! `Options.unproved_factor`), and asks with PATH_CHALLENGE. The answer ends that, and the path before is forgotten. Without an answer
//! it goes back to the path before, or to nobody. A packet from the path before brings it back at once:
//! so the peer wins against somebody who copies its packets and sends them from elsewhere (§9.3.3).
//!
//! What a peer can cause is a slot, never a queue: `max_paths` addresses, one answer for each, one
//! validation. A client never follows its server: that one has one address (§9). It moves by its own
//! will (`migrate`): it takes the new path at once, proves it, and goes back if that fails.

const std = @import("std");
const types = @import("types.zig");
const recovery_path = @import("recovery_path.zig");
const connection = @import("connection.zig");
const mtu = @import("connection_mtu.zig");
const ack_frequency = @import("connection_ack_frequency.zig");
const burn = @import("burn.zig");
const packet_number = @import("packet_number.zig");
const Connection = connection.Connection;
const Address = types.Address;
const Instant = types.Instant;

/// Addresses of a peer known at once, the one in use included.
pub const max_paths = 4;
const max_side = max_paths - 1;
/// Challenges of one validation at most, each after twice the pause of the one before (RFC 9000 §8.2.1).
pub const max_challenges = 3;
/// New addresses followed in one round trip. Each may cost a walk over the packets under way.
pub const free_moves = 8;
/// The probe timeout of a path nobody has measured: three times RFC 9002's kInitialRtt.
const initial_timeout = 999 * std.time.ns_per_ms;
/// Datagrams that prove that the path carries QUIC (RFC 9000 §8.2.1).
pub const full_size = 1200;
/// The smallest datagram that asks: three times the smallest packet of a client pays for it. With a smaller
/// factor `askSize` counts the octets.
pub const challenge_size = 72;
/// RFC 9000 §8.1: no address gets more than so many times what came from it before it is proved.
pub const max_factor = 3;
/// A path is given up after so many probe timeouts. With a smaller factor a client that has little to say pays
/// for the question with its second or third packet only, which come by its own probe timeout.
const patience = 3;
const patience_low = 6;
const max_pn_len = 4;

pub const Path = struct {
    /// Where its first datagram came to.
    local: Address,
    remote: Address,
    /// The peer has shown that it receives at `remote` (RFC 9000 §8.1). Until then a server sends at
    /// most `factor` times what it received.
    validated: bool,
    /// `Options.unproved_factor`.
    factor: u8 = max_factor,
    /// What each datagram counts beside its payload. The RFC's limit is one of payloads; below it this is one of
    /// octets on the wire, or many small datagrams would come back for a large one.
    overhead: u8 = 0,
    /// A client's: its server's address is the one it has had, so there is no limit before the proof either.
    trusted: bool = false,
    /// The connection began here, so its first Initial packets went here.
    began: bool = false,
    /// Until the proof, `overhead` included.
    received: u64 = 0,
    sent: u64 = 0,
    /// The newest PATH_CHALLENGE that came here, not answered yet.
    answer: ?[8]u8 = null,
    /// A PATH_CHALLENGE has to be sent here.
    ask: bool = false,
    /// So many were, with the numbers from `first_asked` on.
    asked: u8 = 0,
    first_asked: u32 = 0,
    /// The number of ours among connection IDs that the peer last sent to from here.
    ours: ?u62 = null,
    /// The number of the peer's connection ID that packets to here carry. Not kept for the path in use:
    /// there `Remote.current` says it.
    theirs: u62 = 0,

    /// The payload of a datagram that may leave now.
    pub fn budget(p: *const Path) u64 {
        if (p.validated or p.trusted) return std.math.maxInt(u64);
        return p.received *| p.factor -| p.sent -| p.overhead;
    }

    /// A datagram of so many octets came from here.
    pub fn heard(p: *Path, c: *Connection, n: usize) void {
        if (p.validated or p.trusted) return;
        p.received +|= n + p.overhead;
        c.stats.unproved_octets_received += n + p.overhead;
    }

    /// One left.
    pub fn count(p: *Path, c: *Connection, n: usize) void {
        if (p.validated or p.trusted) return;
        p.sent +|= n + p.overhead;
        c.stats.unproved_octets_sent += n + p.overhead;
    }

    /// Where the peer is said to be since `d`.
    fn fresh(c: *const Connection, d: *const connection.Datagram) Path {
        const overhead = overheadOf(c.path.factor, &d.remote);
        return .{ .local = d.local, .remote = d.remote, .validated = false, .factor = c.path.factor, .overhead = overhead, .received = d.bytes.len + overhead };
    }
};

pub fn overheadOf(factor: u8, remote: *const Address) u8 {
    return if (factor == max_factor) 0 else types.headerOctets(remote);
}

/// The smallest datagram with a PATH_CHALLENGE or an answer to one that may go to `p`, under a connection ID of `dcid_len`
/// octets.
pub fn askSize(c: *Connection, p: *const Path, dcid_len: usize) usize {
    if (p.factor == max_factor) return challenge_size;
    const space: @import("recovery.zig").Space = .application;
    const pn = c.recovery.nextPacketNumber(space) catch return challenge_size;
    const pn_len: usize = packet_number.encodedLen(pn, c.recovery.largestAcked(space)) catch max_pn_len;
    return askLen(dcid_len, pn_len);
}

/// The same for the path in use.
pub fn askSizeHere(c: *Connection) usize {
    return askSize(c, &c.path, c.remote_ids.slots[c.remote_ids.current].cid.len);
}

fn askLen(dcid_len: usize, pn_len: usize) usize {
    return 1 + dcid_len + pn_len + 9 + 16;
}

/// What is kept for a later question on the path in use, headers included. Its packet number may need more octets by then than
/// that of `askSize` now.
pub fn askReserve(c: *const Connection) u64 {
    const size = if (c.path.factor == max_factor or c.path.validated) challenge_size else askLen(c.remote_ids.slots[c.remote_ids.current].cid.len, max_pn_len);
    return size + c.path.overhead;
}

/// What a connection has beside the path in use, while there is anything.
pub const Side = struct {
    slots: [max_side]?Path = @splat(null),
    /// The slot of the path to return to.
    fallback: ?u8 = null,
    /// Client: the slot of the local address it looks at before it moves there (`probe`).
    probe: ?u8 = null,
    /// The slot to be taken next when none is free.
    next: u8 = 0,
    /// Round trip and window of the fallback, if the peer's IP address is another one now.
    recovery: recovery_path.Path = undefined,
    /// The packet numbers from which on nothing went to the fallback.
    sent_since: [3]u62 = @splat(0),

    fn find(s: *Side, remote: *const Address) ?u8 {
        for (&s.slots, 0..) |*slot, i| if (slot.*) |*p| {
            if (p.remote.eql(remote)) return @intCast(i);
        };
        return null;
    }

    fn isEmpty(s: *const Side) bool {
        for (&s.slots) |*slot| if (slot.* != null) return false;
        return true;
    }
};

/// The proof of the path in use.
pub const Validation = struct {
    /// Then the path is given up. Null: nothing is under way.
    ends_at: ?Instant = null,
    /// When the next challenge goes out.
    again_at: ?Instant = null,
    /// No later than this the path before is taken again, however often the peer goes on moving.
    until: Instant = 0,
    /// Which of the challenges were in a datagram of full size, by bit.
    full: u8 = 0,
};

/// A client's look at another local address before it moves there (`Connection.probe`).
pub const Probing = struct {
    /// Then it is given up. Null: none is under way.
    ends_at: ?Instant = null,
    /// When the next challenge goes out.
    again_at: ?Instant = null,
    /// Which of the challenges were in a datagram of full size, by bit.
    full: u8 = 0,
    /// What `Notice.probed` says: the label that was asked at, and whether the server answered there.
    local: Address = undefined,
    proved: bool = false,
    /// The challenges of the two looks that were over last, the newer first: `count` numbers from `first` on. Their
    /// answers may still be on their way, and are no noise then. Two, because one that is given up for another is
    /// followed by the proof of that other within a round trip.
    late: [2]Late = @splat(.{}),

    const Late = struct { first: u32 = 0, count: u8 = 0 };
};

// ── what comes in ───────────────────────────────────────────────────────────

/// May this datagram, which is not from the address in use, be the peer's? Counts it for an address
/// that is known.
pub fn admit(c: *Connection, d: *const connection.Datagram) bool {
    // RFC 9000 §9: a client drops what comes from an address its server does not have.
    if (c.side == .client or c.state == .closing) return false;
    // A server that wants no migration may drop what comes that way (§9). Another port is a NAT.
    if (!c.config.migration and !sameHost(&c.path.remote, &d.remote)) return false;
    if (known(c, &d.remote)) |p| p.heard(c, d.bytes.len) else c.stats.unproved_octets_received += d.bytes.len + overheadOf(c.path.factor, &d.remote);
    return true;
}

fn known(c: *Connection, remote: *const Address) ?*Path {
    const s = c.side_paths orelse return null;
    return &s.slots[s.find(remote) orelse return null].?;
}

/// Is it the address a stateless reset may come from, beside the one in use?
pub fn isFallback(c: *const Connection, remote: *const Address) bool {
    const s = c.side_paths orelse return false;
    return s.slots[s.fallback orelse return false].?.remote.eql(remote);
}

/// Where a stateless reset of the peer may come from, and what it ends with.
pub const Source = struct { token: *const [16]u8, remote: *const Address };

/// Of the address in use, or of the one before while the connection may go back there. Null: there is
/// none, or the peer gave no token for the connection ID that goes with it.
pub fn resetSource(c: *Connection, before: bool) ?Source {
    const seq, const remote: *const Address = if (before) blk: {
        const s = c.side_paths orelse return null;
        const p = &s.slots[s.fallback orelse return null].?;
        break :blk .{ p.theirs, &p.remote };
    } else .{ inUse(c), &c.path.remote };
    for (&c.remote_ids.slots) |*r| if (r.used and r.seq == seq) {
        return .{ .token = if (r.token) |*t| t else return null, .remote = remote };
    };
    return null;
}

/// Server: a Handshake packet came, from the path in use or from `from`. Only who read our Initial can
/// make it (RFC 9000 §8.1). While those went to one address, it proves that address, and no other: not that
/// of a packet that somebody on the way copied, and not another port of the same host, where somebody else
/// may be. Those have the limit of any address until the handshake is over, and are asked then.
pub fn onHandshakePacket(c: *Connection, from: ?*const connection.Datagram) void {
    // It may have been read at another address, and what comes from the first one now be a copy.
    if (c.hello_moved) return;
    const first = origin(c) orelse return;
    const remote = if (from) |d| d.remote else c.path.remote;
    if (first.remote.eql(&remote)) proved(c, first);
}

/// The peer receives at `p`.
fn proved(c: *Connection, p: *Path) void {
    p.validated = true;
    if (c.first_proof == null) c.first_proof = p.remote;
    c.prove_by = null;
}

/// The path the connection began on. During the handshake it is the one in use, or the one to go back to.
pub fn origin(c: *Connection) ?*Path {
    if (c.path.began) return &c.path;
    const s = c.side_paths orelse return null;
    const p = &s.slots[s.fallback orelse return null].?;
    return if (p.began) p else null;
}

/// The handshake is over, and a peer can answer. One that has proved no address at all has as long for the first proof as it had
/// for the handshake, wherever it goes meanwhile: each change of address begins the time for that address anew.
pub fn handshakeOver(c: *Connection) void {
    if (c.first_proof == null and c.config.handshake_timeout_ms != 0) c.prove_by = c.now +| @as(u64, c.config.handshake_timeout_ms) * std.time.ns_per_ms;
    if (!c.path.validated) begin(c);
}

/// A packet of the peer came from another address than the one in use, and all of it was processed.
/// `moves`: it has the highest number and is no probe (§9.3). `used` is our connection ID in it,
/// `question` its last PATH_CHALLENGE.
pub fn elsewhere(c: *Connection, d: *const connection.Datagram, moves: bool, used: ?u62, question: ?[8]u8) void {
    if (c.isOver()) return;
    if (moves and move(c, d, used)) {
        if (question) |data| c.path.answer = data;
        return;
    }
    const data = question orelse return;
    const p = known(c, &d.remote) orelse probed(c, d, used) orelse return;
    p.answer = data;
    p.ours = used orelse p.ours;
}

/// PATH_RESPONSE, whatever path it came by (§8.2.3). False: nobody asked for it.
pub fn onResponse(c: *Connection, data: *const [8]u8) bool {
    if (asked(c, &c.path, data)) |i| {
        // It was asked beside another one, and the connection came back to it. A late answer proves nothing that is not known.
        if (c.validation.ends_at == null) return true;
        proved(c, &c.path);
        if (c.validation.full >> @intCast(i) & 1 != 0) succeeded(c) else {
            // §8.2.1: the address is proved, but not that full datagrams arrive.
            begin(c);
        }
        return true;
    }
    const s = c.side_paths orelse return lateAnswer(c, data);
    for (&s.slots, 0..) |*slot, at| if (slot.*) |*p| {
        const i = asked(c, p, data) orelse continue;
        if (s.probe != null and s.probe.? == at) {
            // §8.2.1: only the answer to a datagram of full size says that the path carries them.
            if (c.probing.ends_at == null or c.probing.full >> @intCast(i) & 1 == 0) return true;
            // The answers to its other questions come after this one.
            lookOver(c, p);
            c.probing.proved = true;
            c.notices.probed = true;
            p.ask = false;
        }
        proved(c, p);
        p.asked = 0;
        return true;
    };
    return lateAnswer(c, data);
}

/// Is it the answer to a look that is over? It says nothing any more, and nobody made it up.
fn lateAnswer(c: *const Connection, data: *const [8]u8) bool {
    for (c.probing.late) |late| for (0..late.count) |i| {
        if (std.mem.eql(u8, &challenge(c, late.first +% @as(u32, @intCast(i))), data)) return true;
    };
    return false;
}

/// The look in `p` is over, or asked anew.
fn lookOver(c: *Connection, p: *const Path) void {
    // One that was answered has them noted already.
    if (p.asked != 0) {
        // Read first: the elements of the new value are written in place one by one, the first before the second is read.
        const before = c.probing.late[0];
        c.probing.late = .{ .{ .first = p.first_asked, .count = p.asked }, before };
    }
    c.probing.ends_at = null;
    c.probing.again_at = null;
}

fn asked(c: *const Connection, p: *const Path, data: *const [8]u8) ?u8 {
    for (0..p.asked) |i| {
        if (std.mem.eql(u8, &challenge(c, p.first_asked +% @as(u32, @intCast(i))), data)) return @intCast(i);
    }
    return null;
}

/// Eight octets that nobody can know who does not receive there (§8.2.1): SipHash-2-4 of a counter under a
/// key only this has. Told from random ones by nobody, so each is guessed with a chance of 2^-64.
pub fn challenge(c: *const Connection, number: u32) [8]u8 {
    var out: [8]u8 = undefined;
    burn.run(burn.challenge_burn, void, challengeBody, .{ &out, number, &c.challenge_key });
    return out;
}

fn challengeBody(out: *[8]u8, number: u32, key: *const [16]u8) void {
    var message: [4]u8 = undefined;
    std.mem.writeInt(u32, &message, number, .little);
    std.crypto.auth.siphash.SipHash64(2, 4).create(out, &message, key);
}

/// The key of `challenge`, from the seed of the connection.
pub fn makeKey(out: *[16]u8, seed: *const [32]u8) void {
    burn.run(burn.challenge_burn, void, keyBody, .{ out, seed });
}

fn keyBody(out: *[16]u8, seed: *const [32]u8) void {
    std.crypto.auth.siphash.SipHash128(2, 4).create(out, seed[16..], seed[0..16]);
}

/// The peer has retired connection IDs of its own, or given others. `before` was in use until then.
pub fn idsChanged(c: *Connection, before: u62) void {
    const s = c.side_paths orelse return;
    const current = inUse(c);
    // The way back first, when there is not an unused one for each: the connection falls on it, and whatever else is
    // here is only asked.
    for ([_]bool{ true, false }) |back_first| for (&s.slots, 0..) |*slot, i| if (slot.*) |*p| {
        if ((s.fallback != null and s.fallback.? == i) != back_first) continue;
        if (c.remote_ids.cidOf(p.theirs) != null) continue;
        if (p.theirs == before) {
            p.theirs = current;
        } else if (c.remote_ids.spare()) |seq| {
            take(c, seq);
            p.theirs = seq;
        } else if (c.side == .server) remove(c, s, @intCast(i));
        // A client keeps its way back and what it looks at, and `refill` gives them an ID when the server has sent one.
    };
    freeIfEmpty(c);
    c.paths_changed +%= 1;
}

/// Client: a packet that came to `local`, addressed to `used` of ours. The path to return to, if it came on that
/// one and not on the one in use. A client's two paths have the server's one address, so the local label
/// tells them apart. A socket on a wildcard has one label for both: then the server does, which sends to each
/// with another of our connection IDs (§9.5).
pub fn older(c: *Connection, local: *const Address, used: ?u62) ?*Path {
    if (c.side != .client) return null;
    const s = c.side_paths orelse return null;
    const p = &s.slots[s.fallback orelse return null].?;
    if (!local.eql(&p.local)) return null;
    if (!p.local.eql(&c.path.local)) return p;
    // Without connection IDs of ours nothing tells them apart, and one socket serves both.
    if (c.local_ids.len == 0) return null;
    const seq = used orelse return null;
    return if (p.ours == seq and c.path.ours != seq) p else null;
}

/// Client: the path beside the one in use that a packet came on which came to `local`, addressed to `used` of ours:
/// the one to return to (`older`), or the one it looks at before it moves. What the server asks there is answered
/// from there (§8.2.2), and says nothing about the path in use.
pub fn beside(c: *Connection, local: *const Address, used: ?u62) ?*Path {
    if (older(c, local, used)) |p| return p;
    if (c.side != .client) return null;
    const s = c.side_paths orelse return null;
    const p = &s.slots[s.probe orelse return null].?;
    // Never the label of the path in use: `probe` takes neither that one nor the one of the way back, which is the only
    // other label the connection can come to without a move, and a move to the label of a look takes the look with it.
    return if (local.eql(&p.local)) p else null;
}

/// Client: the path to return to has lost its connection ID to the server's `retire_prior_to`. The next unused
/// one is its, and the one after that goes to the label it looks at, if that has lost its own.
fn refill(c: *Connection) void {
    if (c.side != .client) return;
    const s = c.side_paths orelse return;
    for ([_]?u8{ s.fallback, s.probe }) |at| {
        const p = &s.slots[at orelse continue].?;
        if (c.remote_ids.cidOf(p.theirs) != null) continue;
        const seq = c.remote_ids.spare() orelse return;
        take(c, seq);
        p.theirs = seq;
        c.paths_changed +%= 1;
    }
}

/// No connection ID is left for a path that begins at `local`, and a look at another label has one. That one went
/// from there and goes from nowhere else (§9.5), but the look is given up for it, so that the server gives another: a
/// move or a look that is asked for now counts more than one that was asked for before.
fn yieldLook(c: *Connection, local: *const Address) void {
    const s = c.side_paths orelse return;
    const i = s.probe orelse return;
    if (s.slots[i].?.local.eql(local)) return;
    remove(c, s, i);
    freeIfEmpty(c);
}

/// Before there is no room to remember more connection IDs given up, a path that is proved goes on with one that no
/// packet went to yet (§9.5), and gives its own up (`Remote.renewal`). Twice at most: one that came late may have a number
/// below the one in use.
pub fn renew(c: *Connection) void {
    refill(c);
    if (c.state != .confirmed or !c.path.validated or c.validation.ends_at != null) return;
    for (0..2) |_| {
        const seq = c.remote_ids.renewal() orelse return;
        const before = inUse(c);
        // An address that only probed may have it too, and stays as long as it likes: it goes along, as in `idsChanged`.
        if (c.side_paths) |s| for (&s.slots) |*slot| if (slot.*) |*p| {
            if (p.theirs == before) p.theirs = seq;
        };
        _ = c.remote_ids.use(seq);
        giveUp(c, before);
        c.paths_changed +%= 1;
    }
}

// ── moving by our own will ──────────────────────────────────────────────────

pub const MigrateError = error{
    /// A server does not move.
    NotClient,
    /// The connection is closing or over.
    Closed,
    /// Before that a client may not move (RFC 9000 §9).
    HandshakeNotConfirmed,
    /// The server said `disable_active_migration`.
    Disabled,
    /// The server has given no connection ID that no packet went to yet, or takes none (§9.5). It
    /// gives more after one is retired, a round trip later. A look at another label (`probe`) that holds one is
    /// given up with this error, so that the server does: the one thing an error changes.
    NoConnectionId,
    OutOfMemory,
};

/// `Connection.migrate`.
pub fn migrate(c: *Connection, local: Address) MigrateError!void {
    if (c.side != .client) return error.NotClient;
    if (c.isOver()) return error.Closed;
    if (c.state != .confirmed) return error.HandshakeNotConfirmed;
    if (c.peer_no_migration) return error.Disabled;
    if (c.remote_ids.cid().len == 0) return error.NoConnectionId;
    // A look at `local` (`probe`) has the connection ID that went from there, and its answer is the proof. One that has no
    // answer yet ends without a word: the move asks there itself.
    const looked = lookAt(c, &local);
    const alive = if (looked) |x| x.alive else false;
    // The proof is of the way, whatever connection ID goes over it.
    const ready = if (looked) |x| c.side_paths.?.slots[x.slot].?.validated else false;
    const seq = if (alive) c.side_paths.?.slots[looked.?.slot].?.theirs else c.remote_ids.spare() orelse {
        yieldLook(c, &local);
        return error.NoConnectionId;
    };
    const s = sideOf(c) orelse return error.OutOfMemory;
    if (looked) |x| {
        // Not `remove`: its ID is in use from now on, or the server has retired it.
        lookOver(c, &s.slots[x.slot].?);
        s.slots[x.slot] = null;
        s.probe = null;
    }

    var before = c.path;
    before.theirs = inUse(c);
    before.ask = false;
    c.path = .{ .local = local, .remote = before.remote, .validated = false, .trusted = true, .factor = before.factor };
    _ = c.remote_ids.use(seq);
    // §9.4: whether our host is another one now cannot be seen from here, so everything begins anew.
    // While a move is open there is a fallback, so an unproved path never becomes one.
    if (s.fallback == null) {
        c.recovery.leavePath(c.now, &s.recovery);
        const i = freeSlot(c, s);
        s.slots[i] = before;
        s.fallback = i;
        s.sent_since = c.recovery.numbers();
    } else {
        // Moved again before the proof: the path between is given up, the proved one stays.
        c.recovery.replacePath(c.now);
        giveUp(c, before.theirs);
    }
    // An ACK that went the old way may be lost with it.
    c.recovery.acknowledgeAgain();
    // draft-ietf-quic-ack-frequency-14 §8.4: the first packet from here asks for its acknowledgement at once.
    c.immediate_owed = c.ack_ask.peer_takes;
    c.notices.migrated = false;
    c.stats.paths_followed += 1;
    changed(c, false);
    if (ready) {
        // Nothing to wait for, and nowhere to go back to.
        proved(c, &c.path);
        return succeeded(c);
    }
    begin(c);
}

pub const ProbeError = MigrateError || error{
    /// `local` is the label of the path in use: what leaves from there goes the way everything goes. Or, while a move
    /// is not proved yet, the label the connection moved from: that way is proved, and the connection returns to it
    /// by itself when the move fails.
    SamePath,
};

/// `Connection.probe`.
pub fn probe(c: *Connection, local: Address) ProbeError!void {
    if (c.side != .client) return error.NotClient;
    if (c.isOver()) return error.Closed;
    if (c.state != .confirmed) return error.HandshakeNotConfirmed;
    // §9: then nothing may leave from another local address, a probe neither.
    if (c.peer_no_migration) return error.Disabled;
    if (local.eql(&c.path.local)) return error.SamePath;
    // The way back was the path in use and is proved. The connection returns there by itself when the move fails, and
    // a look there would be at the label of the path in use then.
    if (c.side_paths) |s| if (s.fallback) |i| if (local.eql(&s.slots[i].?.local)) return error.SamePath;
    // §9.5: an ID that went from one local address goes from no other, so that of a look before is of no use here.
    // The same label again has the ID that went from there before.
    const looked = lookAt(c, &local);
    const again: ?u8 = if (looked) |x| (if (x.alive) x.slot else null) else null;
    // One that is being asked there goes on as it is.
    if (again != null and c.probing.ends_at != null) return;
    // A server that takes no connection IDs has none to spare either.
    const seq = if (again) |i| c.side_paths.?.slots[i].?.theirs else c.remote_ids.spare() orelse {
        yieldLook(c, &local);
        return error.NoConnectionId;
    };
    const s = sideOf(c) orelse return error.OutOfMemory;
    if (s.probe) |i| {
        if (again == null) remove(c, s, i) else lookOver(c, &s.slots[i].?);
    }
    const i = again orelse blk: {
        const free = freeSlot(c, s);
        take(c, seq);
        break :blk free;
    };
    s.slots[i] = .{ .local = local, .remote = c.path.remote, .validated = false, .trusted = true, .factor = c.path.factor, .theirs = seq, .ask = true };
    s.probe = i;
    // Read before the assignment: its fields are written one by one, in an order that is not this one's to choose.
    const late = c.probing.late;
    c.probing = .{ .ends_at = c.now +| patience * @max(c.recovery.probeTimeout(), initial_timeout), .local = local, .late = late };
    c.notices.probed = false;
    // Not `paths_changed`: a stateless reset is known by the tokens of the ID in use and of the way back, and a look
    // changes neither.
}

/// The look at another local address has no answer: its connection ID is given up, and the owner is told (`remove`).
fn probeFailed(c: *Connection) void {
    const s = c.side_paths.?;
    remove(c, s, s.probe.?);
    freeIfEmpty(c);
}

/// Client: the slot of the look at `local`, and whether the connection ID that went from there is still one of the
/// server's: it may have retired it since (`idsChanged`), and then nothing of the look is of use.
fn lookAt(c: *const Connection, local: *const Address) ?struct { slot: u8, alive: bool } {
    const s = c.side_paths orelse return null;
    const i = s.probe orelse return null;
    const p = &s.slots[i].?;
    if (!p.local.eql(local)) return null;
    return .{ .slot = i, .alive = c.remote_ids.cidOf(p.theirs) != null };
}

/// A path that is not in use was asked, in a datagram of `size` octets.
pub fn askedBeside(c: *Connection, p: *const Path, size: usize) void {
    const s = c.side_paths orelse return;
    if (p != &s.slots[s.probe orelse return].?) return;
    const i: u3 = @intCast(p.asked - 1);
    if (size >= full_size) c.probing.full |= @as(u8, 1) << i;
    c.probing.again_at = if (p.asked == max_challenges) null else c.now +| (c.recovery.probeTimeout() << i);
}

/// `Connection.abandonMigration`.
pub fn abandon(c: *Connection) bool {
    if (c.side != .client or c.isOver()) return false;
    const s = c.side_paths orelse return false;
    const i = s.fallback orelse return false;
    refill(c);
    // Nothing may go there with an ID that the server has retired, or with that of another path.
    if (c.remote_ids.cidOf(s.slots[i].?.theirs) == null) return false;
    back(c);
    c.notices.migrated = false;
    return true;
}

// ── from path to path ───────────────────────────────────────────────────────

fn inUse(c: *const Connection) u62 {
    return c.remote_ids.slots[c.remote_ids.current].seq;
}

/// `seq` is for another path from now on; the one in use stays.
fn take(c: *Connection, seq: u62) void {
    const current = inUse(c);
    _ = c.remote_ids.use(seq);
    _ = c.remote_ids.use(current);
}

/// The connection ID of the peer for packets to an address from where it sent to `used` (§9.5). One
/// that goes on using the same of ours did not move by its own will, if it moved at all: a NAT did, and
/// then so may we. Another one of ours asks for another one of its. Null: it has given none.
fn idFor(c: *const Connection, used: ?u62) ?u62 {
    const current = inUse(c);
    // Without any there is nothing to choose, and nothing that could link two addresses.
    if (c.remote_ids.cid().len == 0) return current;
    const now = used orelse return current;
    const before = c.path.ours orelse return current;
    return if (now == before) current else c.remote_ids.spare();
}

fn sideOf(c: *Connection) ?*Side {
    if (c.side_paths == null) {
        const s = c.gpa.create(Side) catch return null;
        s.* = .{};
        c.side_paths = s;
    }
    return c.side_paths;
}

fn freeIfEmpty(c: *Connection) void {
    const s = c.side_paths orelse return;
    if (!s.isEmpty()) return;
    c.gpa.destroy(s);
    c.side_paths = null;
}

pub fn release(c: *Connection) void {
    if (c.side_paths) |s| c.gpa.destroy(s);
    c.side_paths = null;
}

/// A free slot. When there is none, that of an address that only probed, each in its turn.
fn freeSlot(c: *Connection, s: *Side) u8 {
    for (&s.slots, 0..) |*slot, i| if (slot.* == null) return @intCast(i);
    // Two of the three at most: the way back, and what a client looks at.
    while (s.next == s.fallback or s.next == s.probe) s.next = (s.next + 1) % max_side;
    const i = s.next;
    s.next = (i + 1) % max_side;
    remove(c, s, i);
    return i;
}

/// The path in slot `i` is over.
fn remove(c: *Connection, s: *Side, i: u8) void {
    const p = s.slots[i].?;
    s.slots[i] = null;
    if (s.fallback == i) {
        s.fallback = null;
        c.recovery.forgetPath();
    }
    if (s.probe == i) {
        s.probe = null;
        // Who waits for the answer is told that none comes.
        if (c.probing.ends_at != null) {
            c.probing.proved = false;
            c.notices.probed = true;
            lookOver(c, &p);
        }
    }
    giveUp(c, p.theirs);
}

/// Nothing goes to this connection ID of the peer any more, unless another path has it too.
fn giveUp(c: *Connection, seq: u62) void {
    if (seq == inUse(c)) return;
    if (c.side_paths) |s| for (&s.slots) |*slot| if (slot.*) |*p| {
        if (p.theirs == seq) return;
    };
    // It was let to have more than fit only by not acknowledging one of them.
    if (!c.remote_ids.giveUp(seq)) c.fail(.connection_id_limit_error, null);
}

/// An address from where the peer only probes: a client that looks before it moves (§9.1).
fn probed(c: *Connection, d: *const connection.Datagram, used: ?u62) ?*Path {
    const seq = idFor(c, used) orelse {
        c.stats.paths_refused += 1;
        return null;
    };
    const s = sideOf(c) orelse return null;
    const i = freeSlot(c, s);
    take(c, seq);
    s.slots[i] = Path.fresh(c, d);
    s.slots[i].?.theirs = seq;
    c.paths_changed +%= 1;
    return &s.slots[i].?;
}

/// The peer is at `d.remote` now. False: it is not followed, and everything stays as it was.
fn move(c: *Connection, d: *const connection.Datagram, used: ?u62) bool {
    if (isFallback(c, &d.remote)) {
        back(c);
        return true;
    }
    const same = sameHost(&c.path.remote, &d.remote);
    if (c.now -| c.moves_from >= c.recovery.current.rtt.smoothed) {
        c.moves_from = c.now;
        c.moves = 0;
    }
    const found: ?u8 = if (c.side_paths) |s| s.find(&d.remote) else null;
    const seq = if (c.moves == free_moves) null else if (found) |i| c.side_paths.?.slots[i].?.theirs else idFor(c, used);
    const s = if (seq == null) null else sideOf(c);
    if (s == null) {
        c.stats.paths_refused += 1;
        return false;
    }
    c.moves += 1;

    var before = c.path;
    before.theirs = inUse(c);
    c.path = if (found) |i| s.?.slots[i].? else Path.fresh(c, d);
    if (found) |i| s.?.slots[i] = null;
    c.path.ours = used;
    _ = c.remote_ids.use(seq.?);

    // Where the connection began is worth a return before it is proved: a copy of a packet may have
    // been faster than the packet, before there was any proof.
    const keep = s.?.fallback == null and (before.validated or before.began);
    if (same) {
        // §9.4: the path is probably the same one, but for the NAT.
        c.recovery.current.ecn = .{};
    } else if (keep or (s.?.fallback != null and c.recovery.other == null)) {
        c.recovery.leavePath(c.now, &s.?.recovery);
    } else c.recovery.replacePath(c.now);
    if (keep) {
        // §9.3.3: the path before is asked too, once. If the peer is still there, its answer says so.
        before.ask = true;
        before.asked = 0;
        const i = freeSlot(c, s.?);
        s.?.slots[i] = before;
        s.?.fallback = i;
        s.?.sent_since = c.recovery.numbers();
    } else {
        giveUp(c, before.theirs);
        freeIfEmpty(c);
    }
    // Or somebody who copies packets from ever new addresses would keep us from the peer for ever. The bound is twice the
    // time of one proof: so a second address has all of its time, and those after it what is left.
    const until: ?Instant = if (!keep and c.side_paths != null and c.side_paths.?.fallback != null and c.validation.ends_at != null) c.validation.until else null;
    c.stats.paths_followed += 1;
    changed(c, same);
    begin(c);
    if (until) |t| if (c.validation.ends_at) |*x| {
        x.* = @min(x.*, t);
        c.validation.until = t;
    };
    return true;
}

/// To the path before, as it was; the one in use is given up.
fn back(c: *Connection) void {
    const s = c.side_paths.?;
    const i = s.fallback.?;
    const left = inUse(c);
    c.path = s.slots[i].?;
    s.slots[i] = null;
    s.fallback = null;
    _ = c.remote_ids.use(c.path.theirs);
    // What went to the other address is due again at once. By the usual way it would be found lost only after an
    // answer to something sent later, and somebody who copies that answer has us at the other address again.
    c.recovery.dropFrom(c.now, s.sent_since, &Connection.Settled{ .c = c }) catch c.fail(.internal_error, null);
    // And no ACK is ever sent again by itself. Without one the peer takes its packets for lost, and sends them
    // again after a longer and longer time.
    c.recovery.acknowledgeAgain();
    const same = c.recovery.other == null;
    if (!same) c.recovery.returnToPath(c.now);
    c.path.ask = false;
    giveUp(c, left);
    freeIfEmpty(c);
    changed(c, same);
    c.validation = .{};
    if (c.path.validated) renew(c) else begin(c);
}

/// `same`: only the port of the peer is another one.
fn changed(c: *Connection, same: bool) void {
    c.max_datagram = c.recovery.current.max_datagram;
    mtu.moved(c, same);
    c.recovery.setAmplificationBlocked(c.now, false);
    c.paths_changed +%= 1;
}

fn sameHost(a: *const Address, b: *const Address) bool {
    var x = a.*;
    x.setPort(b.getPort());
    return x.eql(b);
}

// ── the proof ───────────────────────────────────────────────────────────────

// While an address is unproved, and the limit leaves enough for a challenge, a timer runs that sends one:
// the pause after the challenge before, or, for one that window or pacer hold back, the probe timeout. Its peer may wait
// in silence, and then nothing else ever would. So the octets of the challenges to come are spent on nothing else, and
// only the limit itself may stop the probe timeout, never what is kept back or a full window. `sim/proof.zig` holds
// every step of the simulations to it.

/// Asks the peer at the path in use, once the handshake is over: before, it could not answer.
pub fn begin(c: *Connection) void {
    c.validation = .{};
    c.path.asked = 0;
    c.path.ask = c.state == .confirmed;
    if (!c.path.ask) return;
    const long = @as(u64, if (c.path.factor == max_factor) patience else patience_low) * @max(c.recovery.probeTimeout(), initial_timeout);
    c.validation.ends_at = c.now +| long;
    c.validation.until = c.now +| 2 * long;
    urge(c);
}

/// The challenge does not wait for a window full of what went to the address before. But whoever goes on moving
/// need not acknowledge one, and packets under way would grow with each. Far above the window it waits, for room or
/// for the probe timeout. Twice the window, because it may just have been cut; `free_moves` datagrams, because so
/// many challenges may be due in the round trip in which nothing can be acknowledged yet.
fn urge(c: *Connection) void {
    const p = &c.recovery.current;
    if (p.in_flight >= 2 * p.congestion.window() + free_moves * @as(u64, p.max_datagram)) return;
    const n = &c.probes[@backingInt(@import("recovery.zig").Space.application)];
    n.* = @max(n.*, 1);
}

/// The next PATH_CHALLENGE for `p`.
pub fn nextChallenge(c: *Connection, p: *Path) [8]u8 {
    // All the numbers it may need at once: another path may be asked in between.
    if (p.asked == 0) {
        p.first_asked = c.challenges;
        c.challenges +%= max_challenges;
    }
    const data = challenge(c, p.first_asked +% p.asked);
    p.asked += 1;
    p.ask = false;
    return data;
}

/// The path in use was asked, in a datagram of `size` octets.
pub fn challenged(c: *Connection, size: usize) void {
    const i: u3 = @intCast(c.path.asked - 1);
    if (size >= full_size) c.validation.full |= @as(u8, 1) << i;
    c.validation.again_at = if (c.path.asked == max_challenges) null else c.now +| (c.recovery.probeTimeout() << i);
}

pub fn deadline(c: *const Connection) ?Instant {
    const look: ?Instant = if (c.probing.ends_at) |end| @min(end, c.probing.again_at orelse end) else null;
    const end = c.validation.ends_at orelse return look;
    const own = @min(end, c.validation.again_at orelse end);
    return @min(own, look orelse own);
}

/// How many challenges may follow the next datagram to the path in use, if it stays without an answer.
pub fn challengesLeft(c: *const Connection) u8 {
    if (c.validation.ends_at == null) return 0;
    return max_challenges - c.path.asked - @intFromBool(c.path.ask);
}

/// Whatever of it is due.
pub fn tick(c: *Connection) void {
    if (c.probing.ends_at) |end| {
        if (end <= c.now) probeFailed(c) else if (c.probing.again_at) |t| if (t <= c.now) {
            c.probing.again_at = null;
            c.side_paths.?.slots[c.side_paths.?.probe.?].?.ask = true;
        };
    }
    const end = c.validation.ends_at orelse return;
    if (end <= c.now) return failed(c);
    if (c.validation.again_at) |t| if (t <= c.now) {
        c.validation.again_at = null;
        c.path.ask = true;
        urge(c);
    };
}

/// The peer is where it seemed to be. Everything about other addresses goes.
fn succeeded(c: *Connection) void {
    c.validation = .{};
    c.path.asked = 0;
    c.stats.paths_validated += 1;
    if (c.side == .client) {
        c.notices.migrated = true;
        c.migration_proved = true;
    } else if (!c.path.began) {
        // Where the connection began is no other address, though the proof may have come only now.
        c.notices.path_changed = true;
    }
    ack_frequency.pathProved(c);
    if (c.side_paths) |s| {
        if (s.fallback) |i| c.token_owed = c.token_owed or !sameHost(&s.slots[i].?.remote, &c.path.remote);
        for (&s.slots, 0..) |*slot, i| if (slot.* != null) remove(c, s, @intCast(i));
        freeIfEmpty(c);
    }
    c.paths_changed +%= 1;
    renew(c);
}

/// Nobody answers there (§9.3.2).
fn failed(c: *Connection) void {
    c.validation = .{};
    c.stats.paths_failed += 1;
    if (c.side_paths) |s| if (s.fallback) |i| {
        if (c.side == .client) {
            c.notices.migrated = true;
            c.migration_proved = false;
            refill(c);
            const p = &s.slots[i].?;
            // Nothing may go there with an ID that the server has retired, or with that of another path.
            if (c.remote_ids.cidOf(p.theirs) == null) {
                c.path.local = p.local;
                return c.over(.path_lost);
            }
        }
        return back(c);
    };
    c.over(.path_lost);
}
