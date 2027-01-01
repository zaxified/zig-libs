// SPDX-License-Identifier: MIT

//! Loss detection, congestion control and pacing of one connection (RFC 9002), with the
//! acknowledgments it owes the peer (RFC 9000 §13). Times and packet facts go in, decisions come
//! out: no packet, key, socket or clock is touched here.
//!
//! The sender asks `mayTransmit` while it has something to send and then, for every packet: `reserve`,
//! `nextPacketNumber`, seal it under that number, `packetSent`, and only then put it on the way out
//! (the socket, a batch). A packet number used twice is a nonce used twice with the same key, which
//! gives up the AEAD: `reserve` leaves `packetSent` no way to fail for lack of memory, and
//! `packetSent` takes the number the packet was sealed with and refuses any other than the next one.
//! A packet it refuses must not leave. Each received packet goes to `packetReceived`, each
//! ACK frame to `ackReceived`. `nextTimeout` is the one time to wait for, `handleTimeout` the one
//! call to make then.
//!
//! What became of a packet is told to a handler, a pointer to any type with
//!
//!     fn onAcked(h, space: Space, p: Packet) error{OutOfMemory}!void
//!     fn onLost(h, space: Space, p: Packet) error{OutOfMemory}!void
//!     fn onDropped(h, space: Space, p: Packet) error{OutOfMemory}!void
//!
//! Every packet that was reported as in flight or ack-eliciting goes to exactly one of the three,
//! once. `onDropped` is a packet nobody judges any more: its space was discarded, 0-RTT was
//! rejected or a Retry came. Its contents may be due again; it is no sign of congestion. The handler must
//! not call back. After `OutOfMemory` from a handler, and after `ProtocolViolation`, close the connection.

const std = @import("std");
const Allocator = std.mem.Allocator;
const types = @import("types.zig");
const frame = @import("frame.zig");
const congestion = @import("congestion.zig");
const delivery_rate = @import("delivery_rate.zig");
const sent_packets = @import("sent_packets.zig");
const ack_tracker = @import("ack_tracker.zig");
const recovery_path = @import("recovery_path.zig");
const Instant = types.Instant;
const Ecn = types.Ecn;
const Path = recovery_path.Path;
const LostRuns = @import("lost_runs.zig").LostRuns;

/// RFC 9002 §6.1.1, kPacketThreshold: where a path begins. `Path.reorder` is what holds.
pub const packet_threshold = Path.packet_threshold;
/// RFC 9002 §7.6.1, kPersistentCongestionThreshold.
pub const persistent_threshold = 3;
/// Back-off stops doubling here. The idle timeout ends a connection long before.
pub const max_probe_count = 30;
/// Datagrams of a probe timeout (RFC 9002 §6.2.4: one or two).
pub const probes = 2;

pub const Space = enum(u2) { initial, handshake, application };

pub const Options = struct {
    side: types.Side,
    /// Which packet numbers are skipped comes from it, so a peer that knew it could acknowledge
    /// packets it has not seen. 16 octets from a CSPRNG (`io.randomSecure`), fresh for every
    /// connection; never derived from connection IDs, time, addresses or anything on the wire, and
    /// not reused for tokens or reset keys. Held by value and not wiped. If it is derived from a
    /// long-term key, that derivation handles a secret (CONVENTIONS 2.1.1).
    seed: [16]u8,
    algorithm: congestion.Algorithm = .cubic,
    /// UDP payload; at least 1200, a smaller value counts as that.
    max_datagram: u16 = 1200,
    /// RFC 9002 §6.2.2, kInitialRtt.
    initial_rtt: u64 = 333 * std.time.ns_per_ms,
    /// What this endpoint announces in its transport parameters. Not checked here: less than
    /// 2^14 ms and at most 20 (RFC 9000 §18.2), which `transport_params` holds a peer to.
    max_ack_delay: u64 = 25 * std.time.ns_per_ms,
    ack_delay_exponent: u5 = 3,
    /// A client keeps the timer of RFC 9002 §6.2.2.1 until the handshake is confirmed, and not only until
    /// the first ACK of a Handshake packet. For a server that takes the path of its client for a new one
    /// in the middle of the handshake, and then may be short of octets once more.
    patient: bool = false,
    /// A reduction of the window is taken back when every packet whose loss made it is acknowledged after
    /// all (RFC 9438 §4.9.2), with either algorithm; persistent congestion declared over those packets
    /// goes with it (§4.9.1).
    undo_spurious: bool = true,
    /// A loss that proves spurious raises the packet threshold of its path to where that packet would have
    /// been waited for (RFC 9002 §6.1.1), up to `Path.max_packet_threshold`, and, where the clock gave the
    /// packet up, the time threshold likewise (§6.1.2), up to `Path.max_time_threshold` eighths of the
    /// round trip.
    adapt_reordering: bool = true,
    /// `l4s` holds with BBR only.
    marks: congestion.Marks = .classic,
};

/// Which packet numbers are left out, so that an ACK for something never received shows (RFC 9000
/// §21.4). As quic-go: one number at a random distance, at first up to 512, the bound doubling to
/// 256K. SipHash of a counter under the secret, so that no skip gives the next one away.
const Skips = struct {
    key: [16]u8,
    count: u64 = 0,
    period: u32 = first_period,
    next: u64,
    /// The last ones skipped.
    past: [4]u64 = @splat(never),

    const first_period = 256;
    const last_period = 128 * 1024;
    const never = std.math.maxInt(u64);

    fn init(key: [16]u8) Skips {
        var s: Skips = .{ .key = key, .next = 0 };
        s.advance(0);
        return s;
    }

    fn advance(s: *Skips, from: u64) void {
        const SipHash = std.crypto.auth.siphash.SipHash64(2, 4);
        var counter: [8]u8 = undefined;
        std.mem.writeInt(u64, &counter, s.count, .little);
        s.next = from + 1 + SipHash.toInt(&counter, &s.key) % (2 * s.period);
        s.count += 1;
        s.period = @min(s.period * 2, last_period);
    }

    /// `next` has been left out and the number after it sent.
    fn commit(s: *Skips) void {
        s.past[@intCast(s.count % s.past.len)] = s.next;
        s.advance(s.next + 1);
    }

    fn within(s: *const Skips, smallest: u64, largest: u64) u64 {
        var n: u64 = 0;
        for (s.past) |p| n += @intFromBool(p >= smallest and p <= largest);
        return n;
    }
};

pub const Packet = struct {
    pn: u62,
    size: u16,
    ack_eliciting: bool,
    zero_rtt: bool,
};

/// What is refused of an ACK. Everything; the tests that show an attack working turn one off.
pub const Bounds = struct { never_sent: bool = true, skipped: bool = true };

/// `Record` is given back with each packet: what the layer above needs to find the contents again,
/// at most 8 octets.
pub fn Recovery(comptime Record: type) type {
    return RecoveryWith(Record, .{});
}

pub fn RecoveryWith(comptime Record: type, comptime bounds: Bounds) type {
    return struct {
        spaces: [3]PacketSpace = @splat(.{}),
        /// Initial and Handshake packets received: acknowledged at once.
        received_early: [2]ack_tracker.AckTrackerOf(ack_tracker.early_window, ack_tracker.max_reported) = @splat(.init(0)),
        /// 0-RTT and 1-RTT packets received.
        received: ack_tracker.AckTrackerOf(ack_tracker.window, ack_tracker.max_reported),
        /// The path that data is sent on.
        current: Path,
        /// One that was left and may be needed again, in memory of the caller; null while there is none.
        other: ?*Path = null,
        /// Which of the two `current` is, as entries of the tables name it.
        active: u1 = 0,
        side: types.Side,
        algorithm: congestion.Algorithm,
        initial_rtt: u64,
        /// Ours, for the ACK frames we write.
        ack_delay_exponent: u5,
        /// The peer's transport parameters.
        peer_ack_delay: u64 = 25 * std.time.ns_per_ms,
        peer_ack_delay_exponent: u5 = 3,
        /// 0 until the peer says with ACK_FREQUENCY how its 1-RTT packets are acknowledged. From then on, since
        /// when no ACK frame for them has been written: the time of the last one, or of that first frame of the
        /// peer's while there is none.
        ack_silent_from: Instant = 0,
        confirmed: bool = false,
        /// The server has seen that this address is ours; always true for a server.
        peer_validated: bool,
        /// `Options.patient`, while the handshake is not confirmed.
        patient: bool,
        /// `Options.undo_spurious`, `Options.adapt_reordering`.
        undoes: bool,
        adapts: bool,
        /// What packets leave with while their path takes marks: ECT(0), or ECT(1) with `Options.marks`
        /// `l4s` and BBR, which then answers marks by their share.
        ect: Ecn,
        handshake_keys: bool = false,
        amplification_blocked: bool = false,
        probe_count: u6 = 0,
        timer: ?Timer = null,
        /// When the pacer lets the next batch go, if it was asked and refused.
        pacer_wake: ?Instant = null,
        /// The 0-RTT and 1-RTT packets last given up, those that counted for a window. Initial and Handshake
        /// packets are not remembered: a handful, and their spaces are soon gone.
        gone: LostRuns = .{},
        /// The last reduction of `current`, while it can be taken back: made by loss in the application space
        /// alone, with no mark and no other reduction since.
        undo: ?Path.Undo = null,
        /// With BBR: the model of each of the two paths, as entries of the tables number them. Got with a
        /// path's first packet, used again by whatever path takes its place, freed by `deinit`.
        models: [2]?*congestion.bbr.Model = @splat(null),

        const Self = @This();
        const Table = sent_packets.SentPackets(Record);

        const Timer = struct { at: Instant, kind: enum { loss, probe, unblock }, space: Space };

        const PacketSpace = struct {
            sent: Table = .empty,
            /// The keys are gone: nothing happens in this space any more.
            discarded: bool = false,
            next: u64 = 0,
            skips: ?Skips = null,
            largest_acked: ?u62 = null,
            loss_time: ?Instant = null,
            last_eliciting: Instant = 0,
            /// The last probe timeout of this space: the next one counts from here at the earliest,
            /// whether the probes left or not.
            probed_at: Instant = 0,
            /// Something waits for the window with nothing in flight, `last_eliciting` says since when:
            /// `heldBack`.
            held: bool = false,
            /// Ack-eliciting packets in the table.
            eliciting: usize = 0,
            /// Packets sent with the codepoint of the recovery (`ect`), those with nothing but an ACK included:
            /// the peer counts them too.
            ect_sent: u64 = 0,
            /// The peer's counts in the ACK with the largest number so far.
            ect_seen: u64 = 0,
            ce_seen: u64 = 0,

            /// The peer's counts go on, and nothing is concluded from them.
            fn passEcn(s: *PacketSpace, ack: *const frame.Ack, ect: Ecn) void {
                const c = ack.ecn orelse return;
                s.ect_seen = @max(s.ect_seen, if (ect == .ect1) c.ect1 else c.ect0);
                s.ce_seen = @max(s.ce_seen, c.ce);
            }
        };

        pub fn init(o: Options) Self {
            const max_datagram = @max(1200, o.max_datagram);
            var r: Self = .{
                .received = .init(o.max_ack_delay),
                .current = .init(o.algorithm, max_datagram, o.initial_rtt),
                .side = o.side,
                .algorithm = o.algorithm,
                .initial_rtt = o.initial_rtt,
                .ack_delay_exponent = o.ack_delay_exponent,
                .peer_validated = o.side == .server,
                .patient = o.patient and o.side == .client,
                .undoes = o.undo_spurious,
                .adapts = o.adapt_reordering,
                .ect = if (o.marks == .l4s and o.algorithm == .bbr) .ect1 else .ect0,
            };
            r.at(.application).skips = .init(o.seed);
            if (o.algorithm == .bbr) for (&r.spaces) |*s| {
                s.sent.sampled = true;
            };
            return r;
        }

        /// What is still in the tables goes unreported. `other` is the caller's to free.
        pub fn deinit(r: *Self, gpa: Allocator) void {
            for (&r.spaces) |*s| s.sent.deinit(gpa);
            for (r.models) |maybe| if (maybe) |m| gpa.destroy(m);
            r.* = undefined;
        }

        /// A BBR path gets its model before its first packet leaves. The memory of a path that was
        /// here before is used again, begun anew.
        fn model(r: *Self, gpa: Allocator, now: Instant) error{OutOfMemory}!void {
            const b = switch (r.current.congestion) {
                .bbr => |*x| x,
                else => return,
            };
            if (b.model != null) return;
            const m = r.models[r.active] orelse try gpa.create(congestion.bbr.Model);
            r.models[r.active] = m;
            // When its probes come is nobody's secret, but it is not to be read off the skipped numbers
            // either: another input than theirs, which are 8 octets.
            var input: [9]u8 = undefined;
            input[0] = r.active;
            std.mem.writeInt(u64, input[1..], now, .little);
            const key: [16]u8 = if (r.at(.application).skips) |k| k.key else @splat(0);
            m.* = .init(now, b.window, r.current.max_datagram, std.crypto.auth.siphash.SipHash64(2, 4).toInt(&input, &key));
            m.by_share = r.ect == .ect1;
            b.attach(m);
        }

        fn at(r: *Self, space: Space) *PacketSpace {
            return &r.spaces[@backingInt(space)];
        }

        /// The path that data is sent on.
        pub fn path(r: *Self) *Path {
            return &r.current;
        }

        /// The path an entry of a table names. While `other` is null they all name `current`.
        fn pathOf(r: *Self, index: u1) *Path {
            return if (index == r.active) &r.current else r.other.?;
        }

        /// The two paths as entries of the tables number them.
        fn pair(r: *Self) [2]?*Path {
            return if (r.active == 0) .{ &r.current, r.other } else .{ r.other, &r.current };
        }

        // ── Sending ─────────────────────────────────────────────────────────

        pub const Permit = union(enum) {
            /// So many octets now, at least one datagram.
            octets: u64,
            /// The window is full: wait for an ACK or a timeout.
            congested,
            /// The pacer says when; `nextTimeout` knows it too.
            paced: Instant,
        };

        /// May a datagram with something in flight leave? Ask only with something to send: a refusal
        /// is how the controller learns that the window is in full use (a refusal of the pacer
        /// counts only with the window nearly used). Packets with nothing but an ACK, and probes,
        /// need no permit.
        pub fn mayTransmit(r: *Self, now: Instant) Permit {
            const p = r.path();
            r.pacer_wake = null;
            if (p.windowFull()) {
                p.windowHeldBack(now);
                return .congested;
            }
            switch (p.pacer.check(now, p.max_datagram)) {
                .octets => |n| return .{ .octets = @min(n, p.congestion.window() - p.in_flight) },
                .wait_until => |t| {
                    p.pacerHeldBack(now);
                    r.pacer_wake = t;
                    return .{ .paced = t };
                },
            }
        }

        /// Something of this space that elicits an ACK waits because `mayTransmit` said no. With nothing
        /// of the space in flight its probe timeout runs from here, and a probe asks no permit (RFC 9002
        /// §7.5). Without that a handshake could stand still after a loss: what fills the window may be
        /// 1-RTT packets, which the peer can neither read nor acknowledge before it has what waits here.
        pub fn heldBack(r: *Self, now: Instant, space: Space) void {
            const s = r.at(space);
            if (s.discarded or s.eliciting != 0 or s.held) return;
            s.held = true;
            s.last_eliciting = now;
            r.setTimer(now);
        }

        /// Nothing waits to be sent. A controller that measures the delivery rate has to know: what is
        /// acknowledged from here on says how much there was to send, not how much the path carries,
        /// unless window or pacer are what holds the sender now.
        pub fn outOfData(r: *Self, now: Instant) void {
            const p = r.path();
            const m = switch (p.congestion) {
                .bbr => |*b| b.model orelse return,
                else => return,
            };
            if (p.windowFull()) return;
            if (p.pacer.check(now, p.max_datagram) != .octets) return;
            m.appLimited(p.in_flight);
        }

        /// The number of the next packet in this space. The same until `packetSent`.
        pub fn nextPacketNumber(r: *Self, space: Space) error{PacketNumbersExhausted}!u62 {
            const s = r.at(space);
            var n = s.next;
            if (s.skips) |k| n += @intFromBool(n == k.next);
            return std.math.cast(u62, n) orelse error.PacketNumbersExhausted;
        }

        /// The probe timeout with the peer's `max_ack_delay` and without back-off (RFC 9002
        /// §6.2.1), on the active path: the PTO that the closing and draining periods (three of
        /// it), the idle timeout and a key update count in (RFC 9000 §10, RFC 9001 §6.5).
        pub fn probeTimeout(r: *const Self) u64 {
            return r.current.rtt.probeTimeout() +| r.peer_ack_delay;
        }

        /// For `packet_number.encodedLen`.
        pub fn largestAcked(r: *Self, space: Space) ?u62 {
            return r.at(space).largest_acked;
        }

        /// How to mark the next packet, whatever is in it.
        pub fn ecnToSend(r: *Self) Ecn {
            return if (r.path().ecn.marks()) r.ect else .not_ect;
        }

        /// Room for `count` packets: that many `packetSent` of this space then do not fail for lack
        /// of memory. It holds until the next call that settles packets (`ackReceived`,
        /// `handleTimeout`, the events of the connection), which may give memory back.
        pub fn reserve(r: *Self, gpa: Allocator, space: Space, count: usize) error{OutOfMemory}!void {
            if (r.at(space).discarded) return;
            try r.at(space).sent.reserve(gpa, count);
            // The memory of the model that the first packet of a BBR path begins.
            if (r.current.congestion == .bbr and r.models[r.active] == null) r.models[r.active] = try gpa.create(congestion.bbr.Model);
        }

        pub const Sent = struct {
            /// The number the packet was sealed with: what `nextPacketNumber` said.
            number: u62,
            /// UDP payload octets of this packet, AEAD tag included.
            size: u16,
            ack_eliciting: bool,
            /// Ack-eliciting packets always are; a packet with PADDING is too (RFC 9002 §2).
            in_flight: bool = false,
            ecn: Ecn = .not_ect,
            /// The largest number of the ACK frame in the packet.
            acked: ?u62 = null,
            zero_rtt: bool = false,
            /// A path MTU probe (RFC 9000 §14.4), larger than the datagrams the path is known to
            /// take. It counts in flight and is reported lost like any packet, but its loss is no
            /// congestion event, has no part in persistent congestion and says nothing about ECN.
            mtu_probe: bool = false,
            record: Record,
        };

        /// Report every packet, those with nothing but an ACK too, before it leaves. On an error
        /// nothing has changed and the packet must not leave. `WrongPacketNumber`: `p.number` is not
        /// the next one of this space, a mistake of the caller: close the connection.
        pub fn packetSent(r: *Self, gpa: Allocator, now: Instant, space: Space, p: Sent) error{ OutOfMemory, PacketNumbersExhausted, WrongPacketNumber, SpaceDiscarded }!void {
            const s = r.at(space);
            if (s.discarded) return error.SpaceDiscarded;
            const pn = try r.nextPacketNumber(space);
            if (p.number != pn) return error.WrongPacketNumber;
            const tracked = p.ack_eliciting or p.in_flight;
            if (tracked) {
                try s.sent.reserve(gpa, 1);
                try r.model(gpa, now);
            }
            if (pn != s.next) s.skips.?.commit();
            s.next = @as(u64, pn) + 1;
            if (p.acked != null) switch (space) {
                .application => r.received.sent(),
                else => r.received_early[@backingInt(space)].sent(),
            };

            const where = &r.current;
            if (p.ecn == r.ect) {
                s.ect_sent += 1;
                where.ecn.onSent(now, where.rtt.probeTimeout(), tracked and !p.mtu_probe);
            }
            if (!tracked) return;
            where.last_sent = now;
            where.in_flight += p.size;
            where.pacer.spend(now, p.size);
            if (where.windowFull()) where.windowHeldBack(now);
            s.sent.push(.{
                .pn = pn,
                .time_sent = now,
                .record = p.record,
                .ack_low = if (p.acked) |a| @truncate(a) else 0,
                .size = p.size,
                .flags = .{
                    .ack_eliciting = p.ack_eliciting,
                    .in_flight = true,
                    .ect = p.ecn == r.ect,
                    .zero_rtt = p.zero_rtt,
                    .has_ack = p.acked != null,
                    .path = r.active,
                    .mtu_probe = p.mtu_probe,
                },
            });
            switch (where.congestion) {
                .bbr => |*b| {
                    s.sent.snapshot(s.sent.len - 1).* = b.sent(now, where.in_flight, p.size);
                    // The first packet after a pause of a sender without data may change the rate.
                    if (where.in_flight == p.size) where.repace(now);
                },
                else => {},
            }
            if (p.ack_eliciting) {
                s.eliciting += 1;
                s.last_eliciting = now;
                s.held = false;
            }
            r.setTimer(now);
        }

        // ── Receiving ───────────────────────────────────────────────────────

        /// A packet was authenticated. Process its frames only if this, or `wouldReceive` before
        /// them, says `.new`.
        pub fn packetReceived(r: *Self, now: Instant, space: Space, pn: u62, ack_eliciting: bool, ecn: Ecn) ack_tracker.Reception {
            if (r.at(space).discarded) return .discarded;
            if (space != .application) return r.received_early[@backingInt(space)].received(now, pn, ack_eliciting, ecn);
            const verdict = r.received.received(now, pn, ack_eliciting, ecn);
            if (verdict == .new and ack_eliciting and r.silentLong(now)) r.received.immediate();
            return verdict;
        }

        /// draft-ietf-quic-ack-frequency-14 §6.1: the peer asked how its 1-RTT packets are acknowledged, and no
        /// ACK frame of ours for them has been written for longer than a round trip. What it sends now begins
        /// anew after a pause, and an acknowledgement that waited for more packets or for the delay would hold
        /// it up. The draft counts the round trip alone; here the delay the peer asked for counts too where it is
        /// the longer one, or a peer on a path shorter than that delay would have every packet of a slow flow
        /// acknowledged at once, which is what it asked not to have.
        fn silentLong(r: *const Self, now: Instant) bool {
            const from = r.ack_silent_from;
            return from != 0 and now -| from > @max(r.current.rtt.smoothed, r.received.max_delay);
        }

        /// What `packetReceived` would say of this number now; changes nothing. For a caller that
        /// processes the frames of a packet before it records the packet, so that nothing is
        /// acknowledged that was not processed (RFC 9000 §13.1).
        pub fn wouldReceive(r: *const Self, space: Space, pn: u62) ack_tracker.Reception {
            if (r.spaces[@backingInt(space)].discarded) return .discarded;
            return switch (space) {
                .application => r.received.check(pn),
                else => r.received_early[@backingInt(space)].check(pn),
            };
        }

        /// The highest number `packetReceived` took in this space, for `packet_number.decodeBytes`.
        pub fn largestReceived(r: *const Self, space: Space) ?u62 {
            return switch (space) {
                .application => r.received.largest,
                else => r.received_early[@backingInt(space)].largest,
            };
        }

        /// Something arrived since the last ACK: worth an ACK frame in a packet that leaves anyway.
        pub fn ackPending(r: *Self, space: Space) bool {
            return switch (space) {
                .application => r.received.pending,
                else => r.received_early[@backingInt(space)].pending,
            };
        }

        /// An ACK has to leave now, alone if need be.
        pub fn ackDue(r: *Self, space: Space) bool {
            return switch (space) {
                .application => r.received.isDue(),
                else => r.received_early[@backingInt(space)].isDue(),
            };
        }

        /// ACK_FREQUENCY of the peer (draft-ietf-quic-ack-frequency-14 §4): its 1-RTT packets are acknowledged as it
        /// asks from now on, and one that comes after a long silence of ours at once (`silentLong`). The values are
        /// not checked here.
        pub fn ackFrequency(r: *Self, now: Instant, eliciting_most: u16, max_delay: u64, reordering: u16) void {
            if (r.ack_silent_from == 0) r.ack_silent_from = @max(now, 1);
            r.received.ask(eliciting_most, max_delay, reordering);
        }

        /// IMMEDIATE_ACK of the peer (§5 there): the 1-RTT packet that is being read is acknowledged at once.
        pub fn ackAtOnce(r: *Self) void {
            r.received.immediate();
        }

        /// The acknowledgement of 1-RTT packets that waits for its delay is due now. None waits: nothing changes.
        pub fn acknowledgeNow(r: *Self) void {
            r.received.hurry();
        }

        /// The ACKs that left of late did not arrive: each space owes one now.
        pub fn acknowledgeAgain(r: *Self) void {
            for (&r.received_early, r.spaces[0..2]) |*t, *s| if (!s.discarded) t.owe();
            r.received.owe();
        }

        /// Writes the ACK frame of this space; null if there is nothing to acknowledge or no room.
        /// Give `largest` to `packetSent` as `acked`: only that ends the ACK's being owed, so a frame
        /// that never left (amplification limit, a failed build) is asked for again.
        pub fn writeAck(r: *Self, now: Instant, space: Space, buf: []u8) ?ack_tracker.Written {
            if (space != .application) return r.received_early[@backingInt(space)].write(now, r.ack_delay_exponent, buf);
            const w = r.received.write(now, r.ack_delay_exponent, buf) orelse return null;
            if (r.ack_silent_from != 0) r.ack_silent_from = @max(now, 1);
            return w;
        }

        // ── Acknowledgments ─────────────────────────────────────────────────

        pub const Outcome = struct {
            /// Packets newly acknowledged, and newly lost.
            acked: usize = 0,
            lost: usize = 0,
            /// Packets reported lost before that this frame acknowledges: they had arrived. The handler is
            /// not told again; what it sent anew for them was not needed.
            spurious: usize = 0,
            /// With them the last reduction of a window proved needless and was taken back.
            undone: bool = false,
        };

        /// What one frame acknowledged on one path.
        const Tally = struct {
            /// While the window was in full use.
            used: u64 = 0,
            /// The part of it sent outside the recovery period.
            growing: u64 = 0,
            growing_sent: Instant = 0,
            newest_sent: Instant = 0,
            any: bool = false,
            /// With BBR: all of it, and the packet among it that was sent last.
            delivered: u64 = 0,
            newest: ?delivery_rate.Newest = null,
        };

        /// An ACK frame that `frame.parse` accepted. `ProtocolViolation`: it acknowledges a packet
        /// that was never sent, and changed nothing. `OutOfMemory` comes from the handler, after all the rest was done: it
        /// has been told of every packet.
        ///
        /// Work is constant per range, a range being two octets or more on the wire, plus what is
        /// newly settled: entries more than the packet threshold below the largest acknowledged are
        /// settled at once and gone, so no frame walks over them again.
        pub fn ackReceived(r: *Self, gpa: Allocator, now: Instant, space: Space, ack: *const frame.Ack, handler: anytype) error{ ProtocolViolation, OutOfMemory }!Outcome {
            const s = r.at(space);
            // Late, and about packets nobody follows any more.
            if (s.discarded) return .{};
            if (bounds.never_sent and ack.largest >= s.next) return error.ProtocolViolation;
            if (bounds.skipped) if (s.skips) |*k| {
                var it = ack.ranges();
                while (it.next()) |range| {
                    if (k.within(range.smallest, range.largest) != 0) return error.ProtocolViolation;
                }
            };
            defer s.sent.trim(gpa);
            defer s.sent.popSettled();

            var out: Outcome = .{};
            var tally: [2]Tally = @splat(.{});
            var newest: ?Table.Entry = null;
            var eliciting = false;
            var marked: u64 = 0;
            var failed = false;

            var above = s.sent.len;
            var it = ack.ranges();
            while (it.next()) |range| {
                // Older than all we still know.
                if (above == 0) break;
                const end = @min(above, s.sent.lowerBound(@as(u64, range.largest) + 1));
                const start = s.sent.lowerBound(range.smallest);
                above = @min(above, start);
                for (start..@max(start, end)) |i| {
                    const e = s.sent.at(i);
                    if (e.flags.settled) continue;
                    const p = r.pathOf(e.flags.path);
                    if (e.flags.in_flight) {
                        const t = &tally[e.flags.path];
                        t.any = true;
                        t.newest_sent = @max(t.newest_sent, e.time_sent);
                        if (p.inFullUse(e.time_sent)) {
                            t.used += e.size;
                            if (!p.inRecovery(e.time_sent)) {
                                t.growing += e.size;
                                t.growing_sent = @max(t.growing_sent, e.time_sent);
                            }
                        }
                        marked += @intFromBool(e.flags.ect);
                        if (s.sent.sampled) {
                            t.delivered += e.size;
                            const n: delivery_rate.Newest = .{ .snapshot = s.sent.snapshot(i).*, .sent = e.time_sent };
                            if (t.newest == null or n.after(&t.newest.?)) t.newest = n;
                        }
                    }
                    if (newest == null or e.pn > newest.?.pn) newest = e.*;
                    eliciting = eliciting or e.flags.ack_eliciting;
                    if (e.flags.has_ack) switch (space) {
                        .application => r.received.onAckAcked(e.ack_low),
                        else => r.received_early[@backingInt(space)].onAckAcked(e.ack_low),
                    };
                    e.flags.acked = true;
                    r.settle(s, e);
                    out.acked += 1;
                    handler.onAcked(space, packetOf(e), e.record) catch {
                        failed = true;
                    };
                }
            }

            // Packets given up that arrived after all. `largest_acked` is still what it was before this frame:
            // how far behind the late packet came.
            // A packet that was truly lost stays remembered for good, and its connection goes on: the usual frame,
            // one range above everything given up, must not walk the runs each time.
            if (space == .application and !r.gone.isEmpty() and (ack.tail.len != 0 or ack.largest -| ack.first_range <= r.gone.top())) {
                // A CE mark that this frame is the first to report came in the period too: its reduction stays,
                // whether `checkEcn` below gets to count the mark or not.
                if (ack.ecn) |c| if (c.ce > s.ce_seen) {
                    r.undo = null;
                };
                var late = ack.ranges();
                while (late.next()) |range| while (r.gone.take(range.smallest, range.largest)) |run| {
                    out.spurious += run.count;
                    // Only the path in use learns: the numbers between are its packets, so for a path that was
                    // left they say how much was sent since, not how far behind its packet came.
                    if (run.path != r.active) continue;
                    const p = r.path();
                    if (r.adapts) if (s.largest_acked) |l| if (l > run.first) {
                        const missing = if (s.skips) |*k| k.within(run.first, l) else 0;
                        const distance = l - run.first - missing;
                        p.reordered(distance);
                        // The clock learns only where the count can wait as long: a packet further behind than
                        // the packet threshold ever reaches is given up by it whatever the clock says.
                        if (run.sent) |sent| if (distance < Path.max_packet_threshold) p.late(now -| sent);
                    };
                    if (p.lossTakenBack(&r.undo, now, run.first, run.count)) {
                        out.undone = true;
                        p.repace(now);
                    }
                };
            }

            const advanced = s.largest_acked == null or ack.largest > s.largest_acked.?;
            if (out.acked == 0 and !advanced) return out;
            if (advanced) s.largest_acked = ack.largest;
            // §6.2.2.1: a Handshake packet of ours was accepted, so the server has seen our address.
            if (space == .handshake) r.peer_validated = true;

            // §5.1: only from the largest number, and only if something ack-eliciting is new.
            // For each path its sample without the peer's delay.
            var sampled: [2]?u64 = .{ null, null };
            // Marks of two paths in one count, or of one that was given up: nobody can tell whose they are.
            const foreign = (tally[0].any and tally[1].any) or if (newest) |n| n.flags.ack_eliciting and !n.flags.in_flight else false;
            // What was sent on a path given up since then says nothing about the one in its place.
            if (newest) |n| if (!n.flags.in_flight) {
                newest = null;
            };
            if (newest) |n| {
                if (n.pn == ack.largest and eliciting) {
                    var delay: u64 = 0;
                    if (space == .application) {
                        delay = @as(u64, ack.delay) *| (@as(u64, 1) << r.peer_ack_delay_exponent) *| std.time.ns_per_us;
                        if (r.confirmed) delay = @min(delay, r.peer_ack_delay);
                    }
                    const rtt = &r.pathOf(n.flags.path).rtt;
                    rtt.update(now, now -| n.time_sent, delay);
                    sampled[n.flags.path] = rtt.latestWithout(delay);
                }
            }

            const both = r.pair();
            var starts: [2]?Instant = undefined;
            for (both, &starts) |p, *t| t.* = if (p) |x| x.recovery_start else null;
            if (advanced) if (foreign) s.passEcn(ack, r.ect) else r.checkEcn(now, s, ack, newest, marked);
            const persistent = r.detectLost(now, space, handler, &out.lost, &failed);

            for (both, &tally, 0..) |maybe, *t, i| {
                if (!t.any) continue;
                const p = maybe.?;
                // A new recovery period takes in everything that was under way; after persistent
                // congestion there is none and slow start begins with this frame (appendix B.8).
                var growing = t.growing;
                if (persistent[i]) {
                    growing = t.used;
                } else if (!std.meta.eql(p.recovery_start, starts[i])) {
                    growing = 0;
                }
                p.congestion.onAcked(&.{
                    .now = now,
                    .octets = growing,
                    .sent = t.growing_sent,
                    .newest_sent = t.newest_sent,
                    .last_sent = p.last_sent,
                    .rtt = if (sampled[i] != null) p.rtt.latest else null,
                    .smoothed_rtt = p.rtt.smoothed,
                    .idle = p.in_flight == 0,
                    .max_datagram = p.max_datagram,
                    .delivered = t.delivered,
                    .newest = t.newest,
                    .in_flight = p.in_flight,
                    .min_rtt = if (p.rtt.first_sample == null) std.math.maxInt(u64) else p.rtt.min,
                    .path_rtt = sampled[i],
                });
                p.repace(now);
            }
            if (r.peer_validated) r.probe_count = 0;
            r.setTimer(now);
            if (failed) return error.OutOfMemory;
            return out;
        }

        fn packetOf(e: *const Table.Entry) Packet {
            return .{ .pn = e.pn, .size = e.size, .ack_eliciting = e.flags.ack_eliciting, .zero_rtt = e.flags.zero_rtt };
        }

        /// Takes an entry out of every sum. It leaves the ring with `popSettled`.
        fn settle(r: *Self, s: *PacketSpace, e: *Table.Entry) void {
            e.flags.settled = true;
            if (e.flags.ack_eliciting) s.eliciting -= 1;
            if (e.flags.in_flight) r.pathOf(e.flags.path).in_flight -= e.size;
        }

        /// RFC 9000 §13.4.2.1. Only for an ACK that raised the largest number: others may be old.
        fn checkEcn(r: *Self, now: Instant, s: *PacketSpace, ack: *const frame.Ack, newest: ?Table.Entry, marked: u64) void {
            const p = if (newest) |n| r.pathOf(n.flags.path) else r.path();
            // For the next path.
            if (p.ecn.state == .failed) return s.passEcn(ack, r.ect);
            const c = ack.ecn orelse {
                if (marked > 0) p.ecn.state = .failed;
                return;
            };
            // Nothing leaves with the other of the two, and each packet is counted once: under ours or as CE.
            const ours: u64, const other: u64 = if (r.ect == .ect1) .{ c.ect1, c.ect0 } else .{ c.ect0, c.ect1 };
            const total = ours + c.ce;
            if (other != 0 or ours < s.ect_seen or c.ce < s.ce_seen or
                total > s.ect_sent or total - s.ect_seen - s.ce_seen < marked)
            {
                p.ecn.state = .failed;
                return;
            }
            // Without a packet of the table the mark has no send time: the next frame reports it.
            const n = newest orelse return;
            if (marked > 0) p.ecn.state = .capable;
            const congested = c.ce > s.ce_seen;
            p.marksCounted(marked, c.ce - s.ce_seen);
            s.ect_seen = ours;
            s.ce_seen = c.ce;
            if (!congested) return;
            // A mark cannot prove wrong: whatever reduction is in force on this path stays.
            if (p == &r.current) r.undo = null;
            p.markEvent(now, n.time_sent);
        }

        /// RFC 9002 §6.1 and appendix A.10, B.8. Returns for each path whether the loss amounts to
        /// persistent congestion.
        fn detectLost(r: *Self, now: Instant, space: Space, handler: anytype, count: *usize, failed: *bool) [2]bool {
            const s = r.at(space);
            const largest = s.largest_acked orelse return .{ false, false };
            s.loss_time = null;

            const Run = struct { newest: ?Instant = null, first: ?Instant = null, longest: u64 = 0, lowest: u64 = 0, count: u32 = 0, begun: bool = false };
            var runs: [2]Run = @splat(.{});
            const both = r.pair();
            var delays: [2]u64 = undefined;
            var thresholds: [2]u16 = undefined;
            for (both, &delays, &thresholds) |p, *d, *t| {
                d.* = if (p) |x| x.lossDelay() else 0;
                t.* = if (p) |x| x.reorder else packet_threshold;
            }

            for (0..s.sent.len) |i| {
                const e = s.sent.at(i);
                if (e.pn > largest) break;
                const run = &runs[e.flags.path];
                if (e.flags.settled) {
                    // §7.6.2: an acknowledged packet in between ends the period.
                    if (e.flags.acked) run.first = null;
                    continue;
                }
                const lost_at = e.time_sent +| delays[e.flags.path];
                if (lost_at > now and !tooFar(s, e.pn, largest, thresholds[e.flags.path])) {
                    s.loss_time = @min(lost_at, s.loss_time orelse lost_at);
                    continue;
                }
                const p = both[e.flags.path].?;
                // A lost MTU probe was too large, or unlucky (RFC 9000 §14.4).
                if (e.flags.in_flight and !e.flags.mtu_probe) {
                    switch (p.congestion) {
                        .bbr => |*b| {
                            // A recovery period will begin: what it may have to give back is kept before
                            // its first loss changes it.
                            if (!run.begun and !p.inRecovery(e.time_sent)) {
                                run.begun = true;
                                b.lossBegins();
                            }
                            b.onPacketLost(now, s.sent.snapshot(i), e.size);
                        },
                        else => {},
                    }
                    run.newest = @max(e.time_sent, run.newest orelse 0);
                    if (run.count == 0) run.lowest = e.pn;
                    run.count += 1;
                    if (space == .application) r.gone.add(e.pn, e.flags.path, e.time_sent);
                    if (e.flags.ect) p.ecn.onLost();
                    const sampled = p.rtt.first_sample;
                    if (e.flags.ack_eliciting and sampled != null and e.time_sent > sampled.?) {
                        if (run.first == null) run.first = e.time_sent;
                        run.longest = @max(run.longest, e.time_sent -| run.first.?);
                    }
                }
                r.settle(s, e);
                count.* += 1;
                handler.onLost(space, packetOf(e), e.record) catch {
                    failed.* = true;
                };
            }

            var persistent: [2]bool = .{ false, false };
            for (both, &runs, &persistent, 0..) |maybe, *run, *is, i| {
                const sent = run.newest orelse continue;
                const p = maybe.?;
                const in_use = i == r.active;
                if (in_use and r.undoes and space == .application) {
                    _ = p.lossEvent(&r.undo, now, sent, run.lowest, run.count);
                } else {
                    // Packets that are not remembered: this reduction, or the period it falls into, is final.
                    if (in_use) r.undo = null;
                    _ = p.congestionEvent(now, sent);
                }
                const period = (p.rtt.probeTimeout() +| r.peer_ack_delay) *| persistent_threshold;
                if (run.longest > period) {
                    // The reduction just made or added to is for these packets: it stays remembered, and with
                    // it the window from before, for the case that all of them come through after all.
                    p.persistentCongestion(if (in_use) if (r.undo) |*u| u else null else null);
                    is.* = true;
                }
                p.repace(now);
            }
            return persistent;
        }

        /// The packet threshold. Numbers that were never sent do not count as overtaking.
        fn tooFar(s: *const PacketSpace, pn: u62, largest: u62, threshold: u16) bool {
            const distance = largest - pn;
            const missing = if (s.skips) |*k| k.within(pn, largest) else 0;
            return distance - missing >= threshold;
        }

        // ── Timers ──────────────────────────────────────────────────────────

        /// The earliest of: a packet becomes lost, a probe timeout, a delayed ACK is due, the pacer
        /// opens. Null: nothing to wait for.
        pub fn nextTimeout(r: *const Self) ?Instant {
            var t: ?Instant = if (r.timer) |x| x.at else null;
            if (r.pacer_wake) |x| t = @min(x, t orelse x);
            if (r.received.timeout()) |x| t = @min(x, t orelse x);
            return t;
        }

        pub const Due = struct {
            /// Per space, how many ack-eliciting datagrams to send whatever window and pacer say: new
            /// data, else the contents of what `outstanding` lists, else PING. Packets of other spaces
            /// may share the datagrams (RFC 9002 §6.2.4). A client's first one is the way out for a
            /// server short of octets.
            probes: [3]u8 = @splat(0),
            /// Packets given up, already told to the handler.
            lost: usize = 0,
            /// `ackDue` says for which spaces.
            ack: bool = false,
            /// The pacer lets more go.
            send: bool = false,
        };

        /// Everything that is due by `now`. Afterwards `nextTimeout` is later than `now`, also after
        /// `OutOfMemory`, which comes from the handler when all the rest was done.
        pub fn handleTimeout(r: *Self, now: Instant, handler: anytype) error{OutOfMemory}!Due {
            var due: Due = .{};
            var failed = false;
            if (r.pacer_wake) |t| if (t <= now) {
                r.pacer_wake = null;
                due.send = true;
            };
            due.ack = r.received.expire(now);
            while (r.timer) |t| {
                if (t.at > now) break;
                switch (t.kind) {
                    .loss => {
                        // Leaves `loss_time` of the space null or later than `now`.
                        _ = r.detectLost(now, t.space, handler, &due.lost, &failed);
                        r.at(t.space).sent.popSettled();
                    },
                    .probe, .unblock => {
                        due.probes[@backingInt(t.space)] = if (t.kind == .probe) probes else 1;
                        r.probe_count = @min(r.probe_count + 1, max_probe_count);
                        // The next one of this space is later than `now`.
                        r.at(t.space).probed_at = now;
                    },
                }
                r.setTimer(now);
            }
            if (failed) return error.OutOfMemory;
            return due;
        }

        /// RFC 9002 appendix A.8.
        fn setTimer(r: *Self, now: Instant) void {
            r.timer = null;
            for (&r.spaces, 0..) |*s, i| {
                const t = s.loss_time orelse continue;
                if (r.timer == null or t < r.timer.?.at) r.timer = .{ .at = t, .kind = .loss, .space = @fromBackingInt(@intCast(i)) };
            }
            if (r.timer != null) return;
            if (r.amplification_blocked) return;

            const factor = @as(u64, 1) << r.probe_count;
            const base = r.path().rtt.probeTimeout();
            for (&r.spaces, 0..) |*s, i| {
                if (s.eliciting == 0 and !s.held) continue;
                var wait = base;
                if (i == @backingInt(Space.application)) {
                    // §6.2.1: the handshake goes first.
                    if (!r.confirmed) continue;
                    wait +|= r.peer_ack_delay;
                }
                r.arm(@max(s.last_eliciting, s.probed_at) +| wait *| factor, .probe, @fromBackingInt(@intCast(i)));
            }
            // §6.2.2.1: the server may be waiting for more octets from us, so somebody has to speak,
            // also with nothing but 0-RTT under way.
            if (r.timer == null and (!r.peer_validated or r.patient)) {
                r.arm(now +| base *| factor, .unblock, if (r.handshake_keys) .handshake else .initial);
            }
        }

        fn arm(r: *Self, t: Instant, kind: @FieldType(Timer, "kind"), space: Space) void {
            // The end of time is never.
            if (t == std.math.maxInt(Instant)) return;
            if (r.timer == null or t < r.timer.?.at) r.timer = .{ .at = t, .kind = kind, .space = space };
        }

        pub const Iterator = struct {
            table: *const Table,
            i: usize = 0,

            pub const Item = struct { packet: Packet, record: Record };

            pub fn next(it: *Iterator) ?Item {
                while (it.i < it.table.len) {
                    const e = it.table.at(it.i);
                    it.i += 1;
                    if (!e.flags.settled and e.flags.ack_eliciting) return .{ .packet = packetOf(e), .record = e.record };
                }
                return null;
            }
        };

        /// The ack-eliciting packets of a space without a verdict, oldest first: contents for a
        /// probe. Valid until the next call that changes the state.
        pub fn outstanding(r: *Self, space: Space) Iterator {
            return .{ .table = &r.at(space).sent };
        }

        // ── Events of the connection ────────────────────────────────────────

        /// What the peer's transport parameters say (RFC 9000 §18.2). 0-RTT begins with remembered ones;
        /// the final ones come before `handshakeConfirmed`, which starts the timer they decide. The
        /// values are not checked here: pass what `transport_params` accepted (less than 2^14 ms, at
        /// most 20).
        pub fn setPeerParameters(r: *Self, max_ack_delay: u64, ack_delay_exponent: u5) void {
            r.peer_ack_delay = max_ack_delay;
            r.peer_ack_delay_exponent = ack_delay_exponent;
        }

        /// The longest the peer lets an acknowledgement of 1-RTT packets wait from now on, in nanoseconds: what
        /// it was asked with ACK_FREQUENCY, where that is not what its transport parameters said. While such a
        /// frame is under way, the longer of the delay before and the one it asks
        /// (draft-ietf-quic-ack-frequency-14 §7). Counts from the next time the timer is set, which a packet
        /// that leaves and an ACK that comes both do.
        pub fn setPeerAckDelay(r: *Self, max_ack_delay: u64) void {
            r.peer_ack_delay = max_ack_delay;
        }

        /// Handshake packets can be written.
        pub fn handshakeKeysInstalled(r: *Self, now: Instant) void {
            r.handshake_keys = true;
            r.setTimer(now);
        }

        pub fn handshakeConfirmed(r: *Self, now: Instant) void {
            r.confirmed = true;
            r.peer_validated = true;
            r.patient = false;
            r.setTimer(now);
        }

        /// The server has reached three times what it received, or is free again. While it cannot
        /// send, no probe timeout runs.
        pub fn setAmplificationBlocked(r: *Self, now: Instant, blocked: bool) void {
            if (r.amplification_blocked == blocked) return;
            r.amplification_blocked = blocked;
            r.setTimer(now);
        }

        /// The keys of Initial or Handshake are gone (RFC 9002 §6.4). The space is empty after it,
        /// also after `OutOfMemory`, and every later call on it does nothing: a packet for it is
        /// `.discarded`, an ACK is ignored, `packetSent` says `SpaceDiscarded`.
        pub fn discardSpace(r: *Self, gpa: Allocator, now: Instant, space: Space, handler: anytype) error{OutOfMemory}!void {
            const s = r.at(space);
            if (s.discarded) return;
            defer {
                s.discarded = true;
                s.held = false;
                s.sent.deinit(gpa);
                if (space == .application) r.gone = .{};
                switch (space) {
                    .application => r.received = .init(r.received.max_delay),
                    else => r.received_early[@backingInt(space)] = .init(0),
                }
                r.probe_count = 0;
                r.setTimer(now);
            }
            try r.drop(space, handler, 0, false);
        }

        /// The server refused 0-RTT (RFC 9001 §4.6.2). 1-RTT packets keep counting in the same space.
        pub fn rejectEarlyData(r: *Self, now: Instant, handler: anytype) error{OutOfMemory}!void {
            defer r.setTimer(now);
            try r.drop(.application, handler, 0, true);
        }

        /// A Retry arrived: everything sent so far is void, window and round trip start afresh, the
        /// packet numbers go on (RFC 9002 §6.3).
        pub fn retryReceived(r: *Self, now: Instant, handler: anytype) error{OutOfMemory}!void {
            defer {
                r.path().* = .init(r.algorithm, r.path().max_datagram, r.initial_rtt);
                r.gone = .{};
                r.undo = null;
                r.probe_count = 0;
                r.pacer_wake = null;
                r.setTimer(now);
            }
            var failed = false;
            for ([_]Space{ .initial, .handshake, .application }) |space| {
                r.drop(space, handler, 0, false) catch {
                    failed = true;
                };
            }
            if (failed) return error.OutOfMemory;
        }

        fn drop(r: *Self, space: Space, handler: anytype, from: u62, early_only: bool) error{OutOfMemory}!void {
            const s = r.at(space);
            var failed = false;
            for (0..s.sent.len) |i| {
                const e = s.sent.at(i);
                if (e.flags.settled or e.pn < from or (early_only and !e.flags.zero_rtt)) continue;
                r.settle(s, e);
                handler.onDropped(space, packetOf(e), e.record) catch {
                    failed = true;
                };
            }
            s.sent.popSettled();
            // A time that belonged to a packet dropped here fires once for nothing.
            if (s.sent.len == 0) s.loss_time = null;
            if (failed) return error.OutOfMemory;
        }

        /// The path takes datagrams of this size now (RFC 9000 §14.3).
        pub fn setMaxDatagram(r: *Self, now: Instant, max_datagram: u16) void {
            const p = r.path();
            const size = @max(1200, max_datagram);
            if (size > p.max_datagram) p.congestion.raiseToMinimum(size);
            p.max_datagram = size;
            p.repace(now);
        }

        /// The peer has another address (RFC 9000 §9.4): window, round trip, pacer, marks and the size
        /// of datagrams begin anew. What the path had is moved to `keep`, which stays the caller's memory
        /// and is used until `returnToPath` or `forgetPath`; its packets go on counting there. Not while
        /// another path is kept.
        pub fn leavePath(r: *Self, now: Instant, keep: *Path) void {
            std.debug.assert(r.other == null);
            keep.* = r.current;
            r.other = keep;
            r.active ^= 1;
            r.begin(now);
        }

        /// As `leavePath`, but the path left is given up at once. One kept before stays.
        pub fn replacePath(r: *Self, now: Instant) void {
            r.orphan(r.active);
            r.begin(now);
        }

        /// The next packet number of each space, for `dropFrom`.
        pub fn numbers(r: *const Self) [3]u62 {
            var out: [3]u62 = undefined;
            for (&out, &r.spaces) |*n, *s| n.* = @intCast(@min(s.next, std.math.maxInt(u62)));
            return out;
        }

        /// Everything sent from these numbers on went to an address where the peer is not. It may have
        /// arrived all the same: whoever sent it there may pass it on.
        pub fn dropFrom(r: *Self, now: Instant, from: [3]u62, handler: anytype) error{OutOfMemory}!void {
            defer r.setTimer(now);
            var failed = false;
            for (from, 0..) |n, i| r.drop(@fromBackingInt(@as(u2, @intCast(i))), handler, n, false) catch {
                failed = true;
            };
            if (failed) return error.OutOfMemory;
        }

        /// Back to the path that was kept, as it was; the one in use is given up. The memory is the
        /// caller's again.
        pub fn returnToPath(r: *Self, now: Instant) void {
            r.current = r.other.?.*;
            r.active ^= 1;
            r.forgetPath();
            r.moved(now);
        }

        /// The path that is not in use is given up, and its memory the caller's again.
        pub fn forgetPath(r: *Self) void {
            if (r.other == null) return;
            r.orphan(r.active ^ 1);
            r.other = null;
        }

        fn begin(r: *Self, now: Instant) void {
            r.current = .init(r.algorithm, 1200, r.initial_rtt);
            r.moved(now);
        }

        fn moved(r: *Self, now: Instant) void {
            // It was of the path that `current` held before.
            r.undo = null;
            r.probe_count = 0;
            r.pacer_wake = null;
            r.setTimer(now);
        }

        /// The packets under way on a path given up count for no window, round trip or mark any more
        /// (RFC 9000 §9.4). Their loss is still found, by the clock of the path in use.
        fn orphan(r: *Self, index: u1) void {
            r.gone.forgetPath(index);
            for (&r.spaces) |*s| for (0..s.sent.len) |i| {
                const e = s.sent.at(i);
                if (e.flags.path != index) continue;
                e.flags.in_flight = false;
                e.flags.path = r.active;
            };
        }
    };
}
