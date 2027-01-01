// SPDX-License-Identifier: MIT

//! One QUIC connection (RFC 9000, 9001, 9002), either side, without any I/O: datagrams, time and
//! calls go in; datagrams, one deadline and events come out. It reads no clock, draws no random
//! number and owns no socket.
//!
//! After any call: `transmit` until null, then `nextTimeout`, then `notice` until null, then `event`
//! until null. One owner; no call may come from inside a `Release`.
//!
//! A violation by the peer, or a lack of memory in `receive`, `transmit` or `handleTimeout`, is no
//! error of the call: it closes the connection, `transmit` gives the CONNECTION_CLOSE and `event`
//! reports it.
//!
//! What it does not do, because it needs more than one connection: routing by connection ID, Retry and
//! tokens at a server, sending stateless resets and Version Negotiation. An endpoint does that.

const std = @import("std");
const Allocator = std.mem.Allocator;
const quic_crypto = @import("quic-crypto");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const types = @import("types.zig");
const packet = @import("packet.zig");
const congestion = @import("congestion.zig");
const transport_params = @import("transport_params.zig");
const recovery_mod = @import("recovery.zig");
const streams_mod = @import("streams.zig");
const keys_mod = @import("keys.zig");
const handshake = @import("handshake.zig");
const ids = @import("connection_ids.zig");
const inbound = @import("connection_receive.zig");
const outbound = @import("connection_send.zig");
const burn = @import("burn.zig");
const paths = @import("connection_paths.zig");
const datagram = @import("datagram.zig");
const qlog = @import("qlog.zig");
const mtu = @import("connection_mtu.zig");
const ack_frequency = @import("connection_ack_frequency.zig");
const Pool = @import("pool.zig").Pool;
const SendBuffer = @import("send_buffer.zig").SendBuffer;
const RecvBuffer = @import("recv_buffer.zig").RecvBuffer;
const TransportError = @import("error_code.zig").TransportError;

pub const Instant = types.Instant;
pub const Address = types.Address;
pub const Side = types.Side;
pub const Dir = types.Dir;
pub const Ecn = types.Ecn;
pub const Cid = types.Cid;
pub const StreamId = types.StreamId;
pub const Version = quic_crypto.Version;
pub const Tls = handshake.Tls;
pub const Streams = streams_mod.Streams;
pub const Readable = streams_mod.Readable;
pub const Release = streams_mod.Release;
pub const Priority = streams_mod.Priority;
pub const SendProgress = streams_mod.SendProgress;
pub const Level = keys_mod.Level;
pub const Path = paths.Path;
pub const Recovery = recovery_mod.Recovery(streams_mod.Record);

const ms = std.time.ns_per_ms;

/// The longest reason phrase kept of a close, ours or the peer's.
pub const max_reason = 128;
/// The longest token of a NEW_TOKEN frame that is kept; a longer one is ignored.
pub const max_token = 512;
/// The longest token of a Retry that is followed: an Initial of 1200 octets with it still has 105 for
/// the ClientHello. After a longer one there would be no connection anyway.
pub const max_retry_token = 1024;
/// Versions a server offers at most: more than there are.
pub const max_versions = 4;
/// Packets kept because their keys are not there yet (during the handshake only).
pub const max_kept = 4;
/// CRYPTO octets a peer may send past what was read (RFC 9000 §7.5 wants 4096 at least): during the
/// handshake as many as TLS takes in one message, if that is more; then the second number.
pub const crypto_window = 16 * 1024;
pub const crypto_window_after = 4 * 1024;
/// The longest closing or draining period. RFC 9000 §10.2 says that three probe timeouts SHOULD pass, but the peer has a say in those:
/// by its `max_ack_delay`, up to 16.4 s, and by how late it acknowledges. All that time it has our state and a place among the
/// connections, for nothing. Who sends after it gets a stateless reset.
pub const closing_most: u64 = 10_000 * std.time.ns_per_ms;
/// Session tickets a client takes without a word; more cost a glitch each.
pub const free_tickets = 8;
/// Connection IDs the peer may retire in one round trip without a word.
pub const free_retirements = 16;

/// A DATAGRAM frame with a Length field and no data.
const min_datagram_frame = 2;

/// The same for many connections, borrowed by each until its `deinit`.
pub const Config = struct {
    streams: streams_mod.Config = .{},
    /// Milliseconds, 0 is none. The smaller of the two ends' counts (RFC 9000 §10.1).
    idle_timeout_ms: u32 = 30_000,
    /// From `init` until the peer is authenticated; 0 is no limit. A client whose handshake is over before any address of it is
    /// proved, because it changed on the way, has as long again for the first proof.
    handshake_timeout_ms: u32 = 10_000,
    /// A PING after so much silence of the peer, for a connection that has to stay; 0: none.
    keep_alive_ms: u32 = 0,
    /// The largest UDP payload to send, 1200 to 65527, or `init` refuses it. A path begins with 1200, and larger
    /// ones are tried while there is data to send; 1200 is no search. The socket must not fragment
    /// (`udpio`: `dont_fragment`), or every size seems to pass. The default is Ethernet with IPv6.
    max_datagram: u16 = 1452,
    algorithm: congestion.Algorithm = .cubic,
    /// `l4s`, with `algorithm` `bbr` only: packets leave as ECT(1) (RFC 9331) and marks are answered by their
    /// share, but for those of a queue that is found to mark the classic way.
    marks: congestion.Marks = .classic,
    max_ack_delay_ms: u14 = 25,
    /// How often packets are acknowledged, where the two ends agree on it.
    ack_frequency: AckFrequency = .{},
    /// Packets protected with one 1-RTT key before we change it; the limit of the AEAD holds anyway.
    key_update_after: u64 = 1 << 20,
    /// Useless but legal frames: how many at once, and how many per second (1 to 10^9). More close the
    /// connection. Without a limit: a burst of `maxInt(u32)`.
    glitch_burst: u32 = 10_000,
    glitch_rate: u32 = 330,
    /// A reserved transport parameter, the fixed bit at random where the peer allows it
    /// (RFC 9000 §18.1, RFC 9287), so that nothing on the way learns to rely on their absence.
    grease: bool = true,
    /// Server: a client may go on from another IP address (RFC 9000 §9), as a phone does that leaves the Wi-Fi. False:
    /// clients are told not to (`disable_active_migration`), and what comes from another host all the same is dropped
    /// without a word, so that such a connection ends by its idle timeout. For a server behind something that spreads
    /// datagrams by address. Another port of the same host is followed either way, and asked for a proof as ever: that
    /// is a NAT that forgot, and nothing the client did (§9). A client always tells its server not to move.
    migration: bool = true,
    handshake: handshake.Limits = .{},
    /// Unreliable datagrams (RFC 9221).
    datagrams: Datagrams = .{},
    /// Told what each connection does (`quic.qlog`); null, the default: nothing is told. One sink
    /// serves all connections: `qlog.Origin.odcid` says which.
    qlog: ?qlog.Sink = null,

    /// Hands the secrets of this end's connections, as a client, to the caller: whoever reads them
    /// reads the traffic (RFC 9850, SSLKEYLOGFILE; its §1.1 says not in production). Null, the
    /// default: nothing is handed out, and no environment variable turns it on. Called on the
    /// thread that drives the connection, each secret once, when its keys are installed; the slice
    /// is the TLS object's own and must not be kept. `tlsserver.KeyLog.formatLine` makes the
    /// file's line. The exporter secret is not among them. A server ignores this: it logs through
    /// `tlsserver.Config.key_log`.
    client_key_log: ?tlsserver.KeyLog = null,

    /// ACK_FREQUENCY and IMMEDIATE_ACK (draft-ietf-quic-ack-frequency-14). An Internet-Draft: the transport
    /// parameter and the frame types are its provisional ones, and a peer of another revision may not know them.
    pub const AckFrequency = struct {
        /// Microseconds, as the transport parameter `min_ack_delay` says it: the peer may send both frames, and
        /// its packets are acknowledged as its ACK_FREQUENCY asks, after a delay of no less than this (and never
        /// more than `max_ack_delay_ms`, which also bounds what is said). Until such a frame comes nothing
        /// changes. Null: the parameter is not sent, and either frame closes the connection as one nobody knows.
        min_ack_delay_us: ?u32 = 1000,
        /// The most ack-eliciting packets a peer that takes ACK_FREQUENCY is asked to receive before it
        /// acknowledges; RFC 9000 has it acknowledge every second one. 0, the default, and 1: it is asked
        /// nothing. Else it is asked for a sixteenth of what the congestion window holds, up to this number, as
        /// the window moves, and to acknowledge a gap only when a packet is as far behind as loss detection here
        /// waits for; its delay stays what it said at the handshake unless `ask_delay` is set. While the window
        /// holds under 32 packets nothing is asked, or what RFC 9000 does is asked back. Probes carry
        /// IMMEDIATE_ACK from the first frame on.
        ask_packets: u16 = 0,
        /// A peer that takes ACK_FREQUENCY is asked to let an acknowledgement wait no longer than a quarter of
        /// the smoothed round trip, never less than its `min_ack_delay` and never more than the `max_ack_delay`
        /// it said: on a path shorter than four of those it acknowledges the end of a flight sooner, and the
        /// probe timeout here, which counts with its delay, is shorter by as much. Asked once a round trip is
        /// measured, and again when the delay to ask has moved by half. Until the peer has acknowledged such a
        /// frame the probe timeout counts with the longest delay it may still use (§7 of the draft). False, the
        /// default: its delay stays what it said at the handshake.
        ask_delay: bool = false,
    };

    /// DATAGRAM frames. Sending needs only that the peer takes them; receiving needs
    /// `max_frame_size`.
    pub const Datagrams = struct {
        /// The largest DATAGRAM frame we take, type and length included, as the transport parameter
        /// says it. 0, the default: none, and one that comes closes the connection. Else it has to
        /// fit into `recv`.
        max_frame_size: u16 = 0,
        /// What waits to be taken by `peekDatagram`. When it is full the oldest is dropped: there
        /// is no flow control for datagrams.
        recv: datagram.Limits = .{ .octets = 64 * 1024, .count = 64 },
        /// What waits to be sent. When it is full `sendDatagram` refuses.
        send: datagram.Limits = .{ .octets = 64 * 1024, .count = 64 },
    };

    /// `Connection.init` refuses what no connection can work with, and what no transport parameter can
    /// say. An endpoint asks at its start, before the first client comes.
    pub fn check(c: *const Config) error{InvalidConfig}!void {
        const s = &c.streams;
        const most = std.math.maxInt(u62);
        if (c.max_datagram < 1200 or c.max_datagram > 65527 or
            c.glitch_rate == 0 or c.glitch_rate > std.time.ns_per_s or
            s.max_data > most or s.max_data_window > most or
            // Nothing could ever be written.
            s.send_stream_cap == 0 or (s.send_conn_cap == 0 and s.send_stream_share == 0) or
            !c.handshake.valid()) return error.InvalidConfig;
        const d = &c.datagrams;
        // A frame we say we take has to fit in the queue, or it would always be dropped.
        if (d.max_frame_size != 0 and (d.recv.count == 0 or d.recv.octets < d.max_frame_size)) return error.InvalidConfig;
    }

    /// For `tlsserver.server.Quic.accept_early`: a ticket's 0-RTT is taken only if none of the limits
    /// it was issued under has become smaller since (RFC 9000 §7.4.1). `c` has to live as long as the
    /// TLS configuration.
    pub fn acceptEarly(c: *const Config) tlsserver.server.Quic.EarlyCheck {
        return .{ .ctx = @constCast(c), .accept = earlyAllowed };
    }

    fn earlyAllowed(ctx: ?*anyopaque, data: []const u8) bool {
        const c: *const Config = @ptrCast(@alignCast(ctx.?));
        var now: [resumption_len]u8 = undefined;
        c.resumption(&now);
        if (data.len != resumption_len or data[0] != now[0]) return false;
        var i: usize = 1;
        while (i < resumption_len) : (i += 8) {
            if (std.mem.readInt(u64, now[i..][0..8], .big) < std.mem.readInt(u64, data[i..][0..8], .big)) return false;
        }
        return true;
    }

    /// The limits as a ticket carries them: a format octet and seven numbers.
    fn resumption(c: *const Config, out: *[resumption_len]u8) void {
        const s = &c.streams;
        out[0] = 2;
        const limits = [7]u64{ s.max_data, s.stream_data_bidi_local, s.stream_data_bidi_remote, s.stream_data_uni, s.max_streams_bidi, s.max_streams_uni, c.datagrams.max_frame_size };
        for (limits, 0..) |v, i| std.mem.writeInt(u64, out[1 + 8 * i ..][0..8], v, .big);
    }
};

const resumption_len = 1 + 7 * 8;

pub const Options = struct {
    now: Instant,
    config: *const Config,
    tls: Tls,
    /// What streams, CRYPTO data and everything else of the connection is allocated from.
    pool: *Pool,
    /// From a CSPRNG (`io.randomSecure`), fresh for every connection, not used for anything else.
    seed: *const [32]u8,
    version: Version = .v1,
    /// The version a Version Negotiation packet made a client give up before this attempt. Then the
    /// server has to prove that it did not offer it after all (RFC 9368 §4).
    given_up: ?Version = null,
    /// Server: what it offers, at most `max_versions`. A client that was told otherwise by a forged
    /// Version Negotiation finds out by this list (RFC 9368 §4), so it has to be the one such packets
    /// carry.
    versions: []const Version = &.{ .v1, .v2 },
    local: Address,
    remote: Address,
    /// Ours: the Source Connection ID of our long headers.
    local_cid: Cid,
    /// Server: the client's Source Connection ID. A client does not know the server's: ignored.
    remote_cid: Cid = .{},
    /// The Destination Connection ID of the client's very first Initial. A client chooses it: at
    /// least 8 octets, random (RFC 9000 §7.2).
    original_dcid: Cid,
    /// Server, after its Retry: the Source Connection ID of that.
    retry_scid: ?Cid = null,
    /// Client: from an earlier `Notice.new_token` of this server.
    token: []const u8 = "",
    /// Server: a token has proved the client's address (RFC 9000 §8.1).
    address_validated: bool = false,
    /// Server: how many times what came from an address may go there before the peer has proved that it is there, 1 to
    /// 3, at the start and after each change of its address. 3 is the limit of RFC 9000 §8.1. With 1, or 2, the headers
    /// of IP and UDP count too, so with 1 nobody gets more octets than were sent in his name. The price: a handshake
    /// with more than a datagram of certificates takes one more round trip (none after a Retry), and a client that
    /// moves waits longer for its data.
    unproved_factor: u8 = paths.max_factor,
    /// Server: the reset token of `local_cid` (RFC 9000 §10.3).
    reset_token: ?*const [16]u8 = null,
    /// Server: the client is told first windows for no more octets than that, all smaller by one factor if `Config.streams`
    /// has more. Then no 0-RTT is taken: the client would send it by the windows it remembers.
    unread_most: u64 = std.math.maxInt(u64),
};

/// One UDP payload. `bytes` is decrypted in place, and used during the call only.
pub const Datagram = struct { local: Address, remote: Address, ecn: Ecn = .not_ect, bytes: []u8 };

/// `len` octets of the caller's buffer, as datagrams of `segment_size` (the last may be shorter).
pub const Transmit = struct { local: Address, remote: Address, ecn: Ecn, len: usize, segment_size: u16 };

pub const Close = struct {
    space: enum { transport, application },
    code: u62,
    /// Transport: the type of the frame that caused it, if one did.
    frame_type: ?u62 = null,
    /// Valid until `deinit`.
    reason: []const u8 = "",
};

pub const Closed = union(enum) {
    /// Nothing heard for the idle timeout.
    idle_timeout,
    handshake_timeout,
    /// The peer's address changed, nobody answered at the new one, and there was none to go back to
    /// (RFC 9000 §9.3.2). Or, at a server, the peer has proved none of its addresses in `Config.handshake_timeout_ms`
    /// after its handshake.
    path_lost,
    /// The peer does not know this connection any more.
    stateless_reset,
    /// Client: the server does not speak our version. It listed this one, which we could try.
    version_mismatch: ?Version,
    /// Client: the network said that nothing reaches the server's address, before anything of the server had come
    /// (`peerUnreachable`).
    peer_unreachable,
    /// Our `close`, or a fault of the peer that we found (space `transport`).
    local: Close,
    peer: Close,
};

pub const Event = union(enum) {
    /// The server refused 0-RTT: every stream so far is gone, start again.
    early_data_rejected,
    stream_opened: Dir,
    streams_available: Dir,
    readable: StreamId,
    writable: StreamId,
    stream_done: StreamId,
    stream_reset: @FieldType(streams_mod.Event, "stream_reset"),
    stop_sending: @FieldType(streams_mod.Event, "stop_sending"),
    /// Once, and the last.
    closed: Closed,
};

/// What whoever drives the connection wants to know, beside what the streams' user does. One slot
/// each: a newer one replaces one not yet taken.
pub const Notice = union(enum) {
    /// The peer is authenticated. `resumed`: by the session of a ticket, so without a certificate.
    /// `early`: 0-RTT was accepted, which takes a session.
    connected: struct { alpn: []const u8, resumed: bool, early: bool },
    handshake_confirmed,
    /// Server: the certificate key is elsewhere; see `signatureRequest`.
    signature_needed,
    /// Client whose TLS options say `chain_elsewhere`: the server's whole flight is here and the path of its
    /// certificate chain waits for a verdict; see `chainRequest`. Nothing of the server is believed until then.
    chain_needed,
    /// Client: for `Options.token` of a later connection to this server. Valid until the next
    /// `receive`.
    new_token: []const u8,
    /// Server: the peer is at another address now, and has proved it. `peer` says it before that. An address that was the
    /// peer's before is told again only when another one was in between.
    path_changed: Address,
    /// `sendDatagram` said `QueueFull` and there is room again.
    datagram_room,
    /// Client: what became of the latest `migrate`. `proved`: the server answered at the new path. Else the
    /// connection is back on the path it had before, or, when the server has left it no connection ID
    /// for that one, over (`Closed.path_lost` follows). `local` is the label of that path.
    migrated: struct { local: Address, proved: bool },
    /// Client: what became of the latest `probe`. `proved`: the server answered at the path labelled `local`, and a
    /// `migrate` there is done at once. Else nobody answered in three probe timeouts, and nothing is kept of it.
    probed: struct { local: Address, proved: bool },
};

pub const Stats = struct {
    datagrams_received: u64 = 0,
    datagrams_sent: u64 = 0,
    octets_received: u64 = 0,
    octets_sent: u64 = 0,
    /// Among them, at a server: from and to addresses that were not proved at that moment, counted as the limit of
    /// `Options.unproved_factor` counts them: with a factor below 3 the headers of IP and UDP too. So the second is never
    /// more than so many times the first.
    unproved_octets_received: u64 = 0,
    unproved_octets_sent: u64 = 0,
    packets_received: u64 = 0,
    packets_sent: u64 = 0,
    /// Packets that were lost, by the verdict of recovery.
    packets_lost: u64 = 0,
    /// Among them: acknowledged after all, so they had arrived. As far as recovery saw it: 0-RTT and 1-RTT
    /// packets among the last four runs given up.
    packets_lost_spurious: u64 = 0,
    /// Reductions of the window that were taken back, because every packet given up for them had arrived
    /// (RFC 9438 §4.9.2).
    reductions_undone: u64 = 0,
    /// Datagrams from an address that is not the peer's: at a client all of them, at a server those with
    /// nothing in them that the peer had made.
    dropped_address: u64 = 0,
    /// Datagrams under 1200 octets with an Initial, at a server.
    dropped_small: u64 = 0,
    /// Packets of a connection ID or version that is not ours, or of a type that has no place.
    dropped_foreign: u64 = 0,
    dropped_no_keys: u64 = 0,
    /// 0-RTT packets dropped because of `Connection.refuse_early`.
    dropped_early: u64 = 0,
    /// Packets that did not authenticate.
    dropped_refused: u64 = 0,
    dropped_duplicate: u64 = 0,
    glitches: u64 = 0,
    /// Each update once, whoever began it.
    key_updates: u64 = 0,
    /// New paths the connection went to (server: the peer's new addresses; client: `migrate`), those
    /// that answered, those that did not.
    paths_followed: u64 = 0,
    paths_validated: u64 = 0,
    paths_failed: u64 = 0,
    /// Those it did not go to: too many at once, no memory, or no connection ID of the peer for them.
    paths_refused: u64 = 0,
    /// Datagrams sent to see whether their size passes, those of them that were lost, and how often a path
    /// turned out to carry less than before.
    mtu_probes: u64 = 0,
    mtu_probes_lost: u64 = 0,
    mtu_black_holes: u64 = 0,
    /// DATAGRAM frames: taken in, sent, dropped because the receive queue was full (or there was no
    /// memory), and dropped from the send queue because the path no longer carries them.
    datagram_frames_received: u64 = 0,
    datagram_frames_sent: u64 = 0,
    datagrams_dropped_receive: u64 = 0,
    datagrams_dropped_send: u64 = 0,
};

/// What an operator watches of one connection, as `Connection.info` gives it: a copy, of the path
/// in use. After the connection moved to another host, everything but `stats` begins anew; when only the
/// peer's port changed, round trip and window stay (RFC 9000 section 9.4), and after a move that failed
/// the figures of the path before are back.
pub const Info = struct {
    /// Null until the first sample of this path: nothing was measured yet.
    rtt: ?Rtt,
    /// Octets the congestion controller allows in flight.
    congestion_window: u64,
    /// Octets sent and neither acknowledged nor given up.
    bytes_in_flight: u64,
    /// In octets; null while there is none, which is before the first congestion, and with BBR always.
    slow_start_threshold: ?u64,
    /// Octets per second that the path was seen to deliver. Only BBR measures it: null with the other
    /// controllers, and until something was acknowledged.
    delivery_rate: ?u64 = null,
    /// The largest UDP payload sent on this path now (RFC 9000 §14).
    max_datagram: u16,
    /// The counters of the whole connection, all paths.
    stats: Stats,

    /// Nanoseconds (RFC 9002 §5).
    pub const Rtt = struct {
        latest: u64,
        min: u64,
        smoothed: u64,
        /// The mean deviation, RFC 9002's rttvar.
        variance: u64,
    };
};

pub const State = enum { handshaking, connected, confirmed, closing, draining, finished };

/// The CRYPTO data of one packet number space.
pub const CryptoStream = struct {
    out: SendBuffer = .empty,
    in: RecvBuffer = .empty,

    pub fn wants(s: *const CryptoStream) bool {
        return s.out.hasLost() or s.out.sent < s.out.end;
    }

    fn deinit(s: *CryptoStream, pool: *Pool) void {
        s.out.deinit(pool);
        // The offsets stay: a late retransmission is told from new octets by them.
        s.in.deinit(pool);
    }
};

/// Frames of our own in one packet, beside those of the streams. `streams.Record` has no room for
/// them, so its record of such a packet is an index into a table of these: `seq` 0, which `Streams`
/// never gives out.
const Own = struct {
    stream: streams_mod.Record = .empty,
    /// The next free row.
    next: u32 = 0,
    crypto_offset: u64 = 0,
    crypto_len: u32 = 0,
    handshake_done: bool = false,
    new_token: bool = false,
    /// 0: no ACK_FREQUENCY frame; else how many had left with this one.
    ack_frequency: u32 = 0,
    cid_count: u8 = 0,
    retire_count: u8 = 0,
    /// Sequence numbers of NEW_CONNECTION_ID, then of RETIRE_CONNECTION_ID.
    cids: [ids.max_local]u62 = undefined,
    retired: [ids.max_retiring]u62 = undefined,

    pub fn isEmpty(o: *const Own) bool {
        return o.crypto_len == 0 and !o.handshake_done and !o.new_token and o.ack_frequency == 0 and o.cid_count == 0 and o.retire_count == 0;
    }
};

const no_row = std.math.maxInt(u32);

/// A packet whose keys are not there yet, in a chunk of the pool.
const Kept = struct { chunk: [*]u8, len: u32, level: Level, ecn: Ecn };

/// What outlives the TLS object.
const Facts = struct {
    text: []u8 = &.{},
    alpn: []const u8 = "",
    server_name: []const u8 = "",
    certificate: []const u8 = "",
    resumed: bool = false,
};

const Bucket = struct {
    level: u32 = 0,
    at: Instant = 0,

    /// Spends `n`; false when there were not so many.
    fn take(b: *Bucket, c: *const Config, now: Instant, n: u32) bool {
        // 1 to 10^9, by `Config.check`. The rest of the time counts for the next one.
        const each = std.time.ns_per_s / c.glitch_rate;
        const back = (now -| b.at) / each;
        b.level -|= std.math.lossyCast(u32, back);
        b.at += back * each;
        b.level +|= n;
        return b.level <= c.glitch_burst;
    }
};

pub const Connection = struct {
    gpa: Allocator,
    pool: *Pool,
    config: *const Config,
    side: Side,
    version: Version,
    given_up: ?Version,
    state: State = .handshaking,
    /// The latest time any call gave.
    now: Instant,
    created: Instant,

    recovery: Recovery,
    streams: Streams,
    keys: keys_mod.KeyRing,
    tls: ?*handshake.Handshake = null,
    /// CRYPTO of 1-RTT packets.
    crypto: CryptoStream = .{},
    /// CRYPTO of Initial and Handshake packets, until the handshake is confirmed.
    first_crypto: ?*[2]CryptoStream = null,
    after_tls: handshake.AfterHandshake = .{},
    /// A client with a session cache, from `confirmed` on: reads the tickets in place of `tls`.
    ticket_reader: ?*handshake.Tickets = null,
    tickets: u32 = 0,

    path: Path,
    /// The others, while there are any.
    side_paths: ?*paths.Side = null,
    validation: paths.Validation = .{},
    /// Client: `probe`.
    probing: paths.Probing = .{},
    challenge_key: [16]u8,
    challenges: u32 = 0,
    /// New addresses followed since `moves_from`.
    moves: u8 = 0,
    moves_from: Instant,
    /// Server: Initial packets went to another address than the first, if only to another port of its host, so
    /// whoever makes a Handshake packet may have read them there.
    hello_moved: bool = false,
    /// The peer has proved that it is at another host now, or its handshake was over before it had proved where it is: the
    /// endpoint owes it a token for the address it proves. Only the endpoint takes it back.
    token_owed: bool = false,
    /// The first address the peer has shown to receive at.
    first_proof: ?Address,
    /// Server: then the connection is over, unless there is a `first_proof`.
    prove_by: ?Instant = null,
    /// Counts with every change of an address, or of the connection ID that goes with it.
    paths_changed: u32 = 0,
    /// Client: the server said `disable_active_migration`.
    peer_no_migration: bool = false,
    /// Client: what `Notice.migrated` says.
    migration_proved: bool = false,
    /// The size in use, what `Config` and the peer allow, and the search between the two.
    max_datagram: u16 = mtu.least,
    largest: u16,
    mtu: mtu.Search = .{},
    /// The Source Connection ID of our long headers.
    local_cid: Cid,
    local_ids: ids.Local,
    remote_ids: ids.Remote,
    original_dcid: Cid,
    retry_scid: ?Cid,
    /// Client: the server's Source Connection ID is known.
    remote_known: bool,
    /// A packet of the peer was processed: too late for Version Negotiation and Retry.
    heard: bool = false,

    /// The peer's transport parameters, from TLS until the handshake completes.
    peer_params: ?*transport_params.Parameters = null,
    peer_active_cids: u62 = 2,
    peer_grease_bit: bool = false,
    idle_timeout: u64,
    /// What we ask of the peer's acknowledgements (ACK_FREQUENCY).
    ack_ask: ack_frequency.State = .{},
    /// One above the largest sequence number of the peer's ACK_FREQUENCY frames; 0: none came. Wider than a
    /// sequence number, so that the largest one there is counts as seen too.
    ack_asked_end: u64 = 0,

    own_rows: std.ArrayList(Own) = .empty,
    own_free: u32 = no_row,
    own_live: u32 = 0,
    handshake_done_owed: bool = false,
    ping_owed: bool = false,
    /// Client: it has moved to another address by its own will, and the server takes IMMEDIATE_ACK. The next
    /// packet that asks for an acknowledgement says it, so that the first one from there does not wait
    /// (draft-ietf-quic-ack-frequency-14 §8.4).
    immediate_owed: bool = false,
    /// `keepAlive`.
    kept_alive: bool = false,
    /// Client: for our Initials. Server: for a NEW_TOKEN frame.
    token: []u8 = &.{},
    new_token_owed: bool = false,
    /// Ack-eliciting datagrams recovery wants whatever window and pacer say, by space.
    probes: [3]u8 = @splat(0),
    /// Packets with nothing but an ACK since the last one that asks for an answer.
    silent: u8 = 0,

    kept: [max_kept]Kept = undefined,
    kept_count: u8 = 0,
    /// Set by an owner that has no memory for 0-RTT now: `receive` drops such packets, and those that
    /// wait for their keys. Their client sends the data again.
    refuse_early: bool = false,
    /// Octets that whoever runs over the connection holds for it now. The owner's to set, at the end of each turn, if there is
    /// an `endpoint.Config.ceiling`.
    beside: Beside = .{},

    /// When the idle timer started: the last packet received, or the first one sent after it.
    idle_from: Instant,
    /// Something ack-eliciting was sent since the last packet received.
    asked: bool = false,
    /// When the peer was last heard or pinged.
    alive_at: Instant,
    /// `expectAnswer`: the peer has to be heard by then.
    answer_by: ?Instant = null,
    /// The first 1-RTT packet number sent after `expectAnswer`: an acknowledgement from there on is the answer.
    answer_from: u62 = 0,
    /// Server: when the 0-RTT read keys go.
    early_until: ?Instant = null,
    update_wanted: bool = false,

    early: enum { none, offered, accepted, rejected } = .none,
    facts: Facts = .{},
    received_token: []u8 = &.{},
    notices: packed struct(u16) { connected: bool = false, confirmed: bool = false, signature: bool = false, new_token: bool = false, path_changed: bool = false, datagram_room: bool = false, migrated: bool = false, probed: bool = false, chain: bool = false, _: u7 = 0 } = .{},
    /// DATAGRAM payloads that wait to be sent and to be taken.
    datagram_out: datagram.Queue = .{},
    datagram_in: datagram.Queue = .{},
    /// The peer's `max_datagram_frame_size`, or the remembered one while 0-RTT is offered; 0: it takes none.
    peer_datagram: u62 = 0,
    /// `sendDatagram` refused for lack of room.
    datagram_blocked: bool = false,
    /// `Notice.datagram_room` was raised without anything being sent: `nextTimeout` is now, so that
    /// an owner that takes notices before `transmit` comes back for it.
    datagram_room_unseen: bool = false,
    /// The size of the last buffer `transmit` could use: a datagram it cannot carry would block the rest.
    transmit_room: u16 = std.math.maxInt(u16),
    /// Streams and datagrams both wait: whose turn it is to go first.
    datagram_turn: bool = false,
    events: packed struct(u8) { early_rejected: bool = false, bidi_available: bool = false, uni_available: bool = false, closed: bool = false, closed_taken: bool = false, _: u3 = 0 } = .{},

    glitch: Bucket,
    retirements: u32 = 0,
    retirements_from: Instant = 0,

    closed: Closed = .idle_timeout,
    reason: [max_reason]u8 = undefined,
    /// A CONNECTION_CLOSE is to be sent.
    close_owed: bool = false,
    /// Packets that came while closing.
    close_heard: u32 = 0,
    /// When closing or draining ends; null while it has not begun to count.
    over_at: ?Instant = null,

    spin: bool,
    /// Makes the spin bit another one for each connection ID of the peer.
    spin_salt: u64,
    random_state: u64,
    stats: Stats = .{},

    pub const InitError = error{ OutOfMemory, InvalidConfig };

    pub const Beside = struct {
        /// All of it.
        octets: u64 = 0,
        /// In it: what the peer sent and nobody read, and what waits to be written.
        unread: u64 = 0,
        unsent: u64 = 0,
        /// In it, and in neither of the two: what waits to be worked on.
        waiting: u32 = 0,
        /// What the owner gives back by itself in a turn it is given above the ceiling (`Ceiling.Shared.over`). It is asked for
        /// that before any connection is closed.
        spare: u32 = 0,
    };

    /// About what goes with the connection: itself, what streams hold, `beside`. Unread octets count with their gaps.
    pub fn holds(c: *const Connection) u64 {
        return @sizeOf(Connection) + c.beside.octets + c.streams.holds();
    }

    /// Makes the connection in place: it holds keys and is never moved. A client's first `transmit`
    /// then gives its Initial; a server is given the client's by `receive`. After an error nothing is
    /// held.
    pub fn init(c: *Connection, o: Options) InitError!void {
        const side: Side = o.tls;
        const cfg = o.config;
        if (side == .client and (o.original_dcid.len < 8 or o.address_validated or o.retry_scid != null or o.reset_token != null)) return error.InvalidConfig;
        if (o.token.len > max_token or o.given_up == o.version or o.versions.len > max_versions or
            o.unproved_factor == 0 or o.unproved_factor > paths.max_factor) return error.InvalidConfig;
        try cfg.check();
        burn.run(burn.init_burn, void, begin, .{ c, &o });
        errdefer c.release();
        c.token = try c.gpa.dupe(u8, o.token);

        if (cfg.qlog) |*s| c.tell(s, .{ .connection_started = .{
            .version = c.version.wire(),
            .local_cid = c.local_cid,
            .remote_cid = c.remote_ids.slots[c.remote_ids.current].cid,
        } });
        var buf: [handshake.Handshake.max_parameters]u8 = undefined;
        const n = try c.encodeParameters(&buf, &o);
        var ticket: [resumption_len]u8 = undefined;
        cfg.resumption(&ticket);
        const first = try c.gpa.create([2]CryptoStream);
        first.* = @splat(.{});
        c.first_crypto = first;
        c.tls = try .create(c.gpa, o.tls, cfg.handshake, buf[0..n], if (side == .server) &ticket else "");
        c.tls.?.key_log = cfg.client_key_log;
        if (side == .server and cfg.streams.within(o.unread_most) != null) try c.tls.?.refuseEarly();
        try c.keys.installInitial(side, if (o.retry_scid) |*r| r.slice() else o.original_dcid.slice());
        const sink: inbound.Sink = .{ .c = c };
        try c.tls.?.start(&sink);
        if (c.tls.?.rememberedParameters()) |bytes| c.offerEarly(bytes);
    }

    /// All fields. In a frame of its own: parts of the seed pass through it by value.
    fn begin(c: *Connection, o: *const Options) void {
        const side: Side = o.tls;
        const cfg = o.config;
        const max_ack_delay = @as(u64, cfg.max_ack_delay_ms) * ms;
        c.* = .{
            .gpa = o.pool.gpa,
            .pool = o.pool,
            .config = cfg,
            .side = side,
            .version = o.version,
            .given_up = o.given_up,
            .now = o.now,
            .created = o.now,
            .recovery = .init(.{
                .side = side,
                .seed = o.seed[0..16].*,
                .algorithm = cfg.algorithm,
                .marks = cfg.marks,
                .max_datagram = mtu.least,
                .max_ack_delay = max_ack_delay,
                .patient = true,
            }),
            .streams = .init(o.pool, side, if (side == .server) cfg.streams.within(o.unread_most) orelse cfg.streams else cfg.streams),
            .keys = .init(o.pool.gpa, o.version),
            .path = .{ .local = o.local, .remote = o.remote, .validated = side == .client or o.address_validated, .factor = o.unproved_factor, .overhead = paths.overheadOf(o.unproved_factor, &o.remote), .began = true },
            .first_proof = if (side == .client or o.address_validated) o.remote else null,
            .challenge_key = undefined,
            .moves_from = o.now,
            .largest = cfg.max_datagram,
            .local_cid = o.local_cid,
            .local_ids = .init(&o.local_cid),
            .remote_ids = .init(if (side == .client) &o.original_dcid else &o.remote_cid),
            .original_dcid = o.original_dcid,
            .retry_scid = o.retry_scid,
            .remote_known = side == .server,
            .idle_timeout = @as(u64, cfg.idle_timeout_ms) * ms,
            .idle_from = o.now,
            .alive_at = o.now,
            .glitch = .{ .at = o.now },
            .retirements_from = o.now,
            .spin = o.seed[16] & 1 != 0,
            .spin_salt = std.mem.readInt(u64, o.seed[16..24], .little),
            .random_state = std.mem.readInt(u64, o.seed[24..32], .little),
        };
        paths.makeKey(&c.challenge_key, o.seed);
        c.streams.windowIs(c.recovery.path().congestion.window());
    }

    fn encodeParameters(c: *Connection, buf: []u8, o: *const Options) error{InvalidConfig}!usize {
        const cfg = c.config;
        var p: transport_params.Parameters = .{
            .max_idle_timeout_ms = cfg.idle_timeout_ms,
            .max_ack_delay_ms = cfg.max_ack_delay_ms,
            .min_ack_delay_us = if (ack_frequency.least(c)) |us| @as(u62, us) else null,
            .active_connection_id_limit = ids.max_remote,
            .initial_source_connection_id = o.local_cid,
            .grease_quic_bit = cfg.grease,
            // What fits into a chunk: a packet that comes before its keys has to be kept.
            .max_udp_payload_size = std.math.clamp(c.pool.chunk_size, mtu.least, 65527),
            // A server follows its client. A client has nobody to follow: its server has one address.
            .disable_active_migration = c.side == .client or !cfg.migration,
        };
        c.streams.transportParameters(&p);
        // A client that could not follow a change of version offers no other (RFC 9368 §2.3).
        var all: [1 + max_versions]u32 = undefined;
        all[0] = c.version.wire();
        var count: usize = 1;
        if (c.side == .server) for (o.versions) |v| if (v != c.version) {
            all[count] = v.wire();
            count += 1;
        };
        var list: [4 * all.len]u8 = undefined;
        p.version_information = .{
            .chosen = c.version.wire(),
            .available = transport_params.encodeVersions(&list, all[0..count]) catch unreachable, // unreachable: room for all of `all`
        };
        if (c.side == .server) {
            p.original_destination_connection_id = o.original_dcid;
            p.retry_source_connection_id = o.retry_scid;
            if (o.reset_token) |t| p.stateless_reset_token = t.*;
        }
        p.max_datagram_frame_size = cfg.datagrams.max_frame_size;
        if (cfg.qlog) |*sink| {
            var told = p;
            told.stateless_reset_token = null;
            told.preferred_address = null;
            c.tell(sink, .{ .parameters_set = .{ .local = true, .parameters = &told } });
        }
        const r = c.random();
        const grease: ?transport_params.Grease = if (cfg.grease) .{ .n = @truncate(r), .value = std.mem.asBytes(&r)[4..][0..@as(usize, @intCast(r >> 61 & 3))] } else null;
        return transport_params.write(buf, &p, c.side, grease) catch error.InvalidConfig;
    }

    /// Client: 0-RTT may go out under the limits remembered with the session.
    fn offerEarly(c: *Connection, bytes: []const u8) void {
        // From our own cache, which took what a server's `parse` had accepted.
        const p = transport_params.parse(bytes, .server) catch return;
        c.early = .offered;
        c.applyLimits(&p);
    }

    /// The peer's limits for streams are known: every wait for `streams_available` ends, whoever
    /// asked before or not.
    pub fn applyLimits(c: *Connection, p: *const transport_params.Parameters) void {
        c.streams.setPeerLimits(p);
        c.peer_datagram = p.max_datagram_frame_size;
        c.events.bidi_available = c.events.bidi_available or p.initial_max_streams_bidi != 0;
        c.events.uni_available = c.events.uni_available or p.initial_max_streams_uni != 0;
    }

    // ── qlog ────────────────────────────────────────────────────────────────

    /// Only where a sink is set.
    pub fn qlogOrigin(c: *const Connection) qlog.Origin {
        return .{ .odcid = c.original_dcid, .side = c.side, .now = c.now };
    }

    pub fn tell(c: *const Connection, sink: *const qlog.Sink, ev: qlog.Event) void {
        sink.event(sink.ctx, &c.qlogOrigin(), &ev);
    }

    /// The round trip and the window of the path in use.
    pub fn tellMetrics(c: *Connection) void {
        const sink = &(c.config.qlog orelse return);
        const p = c.recovery.path();
        c.tell(sink, .{ .metrics_updated = .{
            .min_rtt = p.rtt.min,
            .smoothed_rtt = p.rtt.smoothed,
            .latest_rtt = p.rtt.latest,
            .rtt_variance = p.rtt.variance,
            .congestion_window = p.congestion.window(),
            .bytes_in_flight = p.in_flight,
            .pto_count = c.recovery.probe_count,
        } });
    }

    /// The state, told when it changes.
    pub fn moveTo(c: *Connection, state: State) void {
        if (c.state == state) return;
        c.state = state;
        if (c.config.qlog) |*sink| c.tell(sink, .{ .state_updated = switch (state) {
            inline else => |s| @field(qlog.State, @tagName(s)),
        } });
    }

    /// `closed` as it was just set.
    fn tellClosed(c: *const Connection) void {
        const sink = &(c.config.qlog orelse return);
        const of = struct {
            fn close(who: @TypeOf(@as(qlog.Closing, undefined).initiator), x: Close) qlog.Closing {
                return .{ .initiator = who, .space = if (x.space == .transport) .transport else .application, .code = x.code, .reason = x.reason };
            }
        };
        c.tell(sink, .{ .connection_closed = switch (c.closed) {
            .local => |x| of.close(.local, x),
            .peer => |x| of.close(.remote, x),
            .idle_timeout => .{ .initiator = null, .trigger = .idle_timeout },
            .handshake_timeout => .{ .initiator = null, .trigger = .handshake_timeout },
            .path_lost => .{ .initiator = null, .trigger = .path_lost },
            .stateless_reset => .{ .initiator = .remote, .trigger = .stateless_reset },
            .version_mismatch => .{ .initiator = .remote, .trigger = .version_mismatch },
            .peer_unreachable => .{ .initiator = null, .trigger = .peer_unreachable },
        } });
    }

    /// Wipes every key and gives everything back; borrowed pieces are released.
    pub fn deinit(c: *Connection) void {
        c.release();
        c.* = undefined;
    }

    fn release(c: *Connection) void {
        std.crypto.secureZero(u8, &c.challenge_key);
        c.streams.deinit();
        c.datagram_out.deinit(c.gpa);
        c.datagram_in.deinit(c.gpa);
        c.releaseTls();
        c.dropTickets();
        if (c.peer_params) |p| c.gpa.destroy(p);
        c.crypto.deinit(c.pool);
        c.dropFirstCrypto();
        c.dropKept();
        c.keys.deinit();
        c.recovery.deinit(c.gpa);
        paths.release(c);
        c.own_rows.deinit(c.gpa);
        c.gpa.free(c.token);
        c.gpa.free(c.received_token);
        c.gpa.free(c.facts.text);
    }

    fn dropFirstCrypto(c: *Connection) void {
        const first = c.first_crypto orelse return;
        for (first) |*s| s.deinit(c.pool);
        c.gpa.destroy(first);
        c.first_crypto = null;
    }

    /// The CRYPTO stream of a space, null when the handshake is confirmed and it was one of its two.
    pub fn cryptoOf(c: *Connection, space: recovery_mod.Space) ?*CryptoStream {
        if (space == .application) return &c.crypto;
        return if (c.first_crypto) |first| &first[@backingInt(space)] else null;
    }

    pub fn releaseTls(c: *Connection) void {
        if (c.tls) |t| t.destroy();
        c.tls = null;
    }

    fn dropTickets(c: *Connection) void {
        if (c.ticket_reader) |t| c.gpa.destroy(t);
        c.ticket_reader = null;
    }

    /// The connection is over, and what its handshake would still need is not wanted for the three probe timeouts that it stays: of a
    /// server with a small certificate 17 KB. Not in the calls that end it, for TLS may be on the stack there. While somebody may
    /// still read what he is to sign (`signatureRequest`) or the chain he is to judge (`chainRequest`) it stays, until
    /// `deinit`.
    pub fn tlsOver(c: *Connection) void {
        c.dropTickets();
        const t = c.tls orelse return;
        if (t.signatureRequest() == null and !t.chainOwed()) c.releaseTls();
    }

    /// Copies what is asked for after the TLS object has gone.
    pub fn takeFacts(c: *Connection, t: *const handshake.Handshake) error{OutOfMemory}!void {
        const parts = [3][]const u8{ t.alpn() orelse "", t.serverName() orelse "", t.peerCertificate() orelse "" };
        const text = try std.mem.concat(c.gpa, u8, &parts);
        const name = parts[0].len + parts[1].len;
        c.facts = .{ .text = text, .alpn = text[0..parts[0].len], .server_name = text[parts[0].len..name], .certificate = text[name..], .resumed = t.resumed() };
    }

    pub fn dropKept(c: *Connection) void {
        for (c.kept[0..c.kept_count]) |k| c.pool.put(k.chunk, k.len);
        c.kept_count = 0;
    }

    /// Not for secrets: which way the wire looks (SplitMix64).
    pub fn random(c: *Connection) u64 {
        c.random_state +%= 0x9e3779b97f4a7c15;
        var z = c.random_state;
        z = (z ^ z >> 30) *% 0xbf58476d1ce4e5b9;
        z = (z ^ z >> 27) *% 0x94d049bb133111eb;
        return z ^ z >> 31;
    }

    // ── datagrams and time ──────────────────────────────────────────────────

    pub fn receive(c: *Connection, now: Instant, dgram: Datagram) void {
        c.advance(now);
        inbound.receive(c, &dgram);
        c.streams.windowIs(c.recovery.path().congestion.window());
    }

    /// The next datagrams for the peer, all of one size but the last, at most `max_datagrams`. Give
    /// `out` room for one datagram of `Config.max_datagram` at least, for many to send them at once.
    /// Null: nothing to send now.
    pub fn transmit(c: *Connection, now: Instant, out: []u8, max_datagrams: u16) ?Transmit {
        c.advance(now);
        return outbound.transmit(c, out, max_datagrams);
    }

    /// Whatever is due by `now`.
    pub fn handleTimeout(c: *Connection, now: Instant) void {
        c.advance(now);
        c.datagram_room_unseen = false;
        switch (c.state) {
            .finished => return,
            .closing, .draining => {
                c.closingClock();
                if (c.over_at.? <= c.now) c.moveTo(.finished);
                return;
            },
            .handshaking, .connected, .confirmed => {},
        }
        if (c.handshakeDeadline()) |t| if (t <= c.now) return c.over(.handshake_timeout);
        if (c.prove_by) |t| if (t <= c.now) {
            c.stats.paths_failed += 1;
            return c.over(.path_lost);
        };
        if (c.idleDeadline()) |t| if (t <= c.now) return c.over(.idle_timeout);
        c.keys.tick(c.now);
        if (c.early_until) |t| if (t <= c.now) {
            c.early_until = null;
            c.keys.discard(.early);
        };
        if (c.aliveDeadline()) |t| if (t <= c.now) {
            c.ping_owed = true;
            c.alive_at = c.now;
        };
        paths.tick(c);
        if (c.isOver()) return;
        // The idle timeout is never less than three probe timeouts of the path in use. When that path was
        // just given up for a faster one, the timeout may be over already, and no later call is owed for it.
        if (c.idleDeadline()) |t| if (t <= c.now) return c.over(.idle_timeout);
        const due = c.recovery.handleTimeout(c.now, &Settled{ .c = c }) catch return c.fail(.internal_error, null);
        for (&c.probes, due.probes) |*have, more| have.* = @max(have.*, more);
        mtu.settle(c, if (due.probes[2] != 0) c.recovery.probe_count else 0);
        c.tellMetrics();
        if (c.side == .client and due.probes[0] | due.probes[1] != 0 and c.keys.has(.write, .application)) {
            // RFC 9002 §6.2.4: another space is probed with it. The server may be done with the handshake
            // and have no keys for this probe. Then only a 1-RTT packet tells it that the client is at
            // another address now, where to repeat HANDSHAKE_DONE, and nothing else would end the wait. A
            // server has no such question, and few octets to spare.
            c.probes[2] = @max(c.probes[2], 1);
        }
    }

    /// The one time to wait for: call `handleTimeout` then. Null: nothing to wait for. At or before
    /// now directly after `close`: `transmit` or `handleTimeout` is due.
    pub fn nextTimeout(c: *const Connection) ?Instant {
        switch (c.state) {
            .finished => return null,
            .closing, .draining => return c.over_at orelse c.now,
            .handshaking, .connected, .confirmed => {},
        }
        if (c.datagram_room_unseen) return c.now;
        var t = c.recovery.nextTimeout();
        for ([_]?Instant{ c.handshakeDeadline(), c.idleDeadline(), c.aliveDeadline(), c.keys.deadline(), c.early_until, c.prove_by, paths.deadline(c) }) |x| {
            if (x) |at| t = @min(at, t orelse at);
        }
        return t;
    }

    fn advance(c: *Connection, now: Instant) void {
        c.now = @max(c.now, now);
    }

    fn handshakeDeadline(c: *const Connection) ?Instant {
        if (c.state != .handshaking or c.config.handshake_timeout_ms == 0) return null;
        return c.created +| @as(u64, c.config.handshake_timeout_ms) * ms;
    }

    fn idleDeadline(c: *const Connection) ?Instant {
        // §10.1: never less than three probe timeouts, or one lost packet could end it.
        const idle: ?Instant = if (c.idle_timeout == 0) null else c.idle_from +| @max(c.idle_timeout, 3 * c.recovery.probeTimeout());
        const asked = c.answer_by orelse return idle;
        return @min(asked, idle orelse asked);
    }

    /// Asks the peer for a sign of life now (a PING) and gives it `within` nanoseconds: if it has acknowledged nothing
    /// by then that was sent after this call, the connection is over as by its idle timeout (`Closed.idle_timeout`),
    /// however long that is, also if it has none. Never less than three probe timeouts from now, in which a packet that
    /// was lost is sent twice more. For a way that may be gone (the machine has left a network) while something is under
    /// way that should not wait for the idle timeout. The answer is an acknowledgement of the PING or of anything sent
    /// after it, by whichever path it comes: what the peer sent before, and what waited in a socket, says nothing of
    /// the way now. After it the idle timeout is all that holds again. Asked once more before the answer, the earlier
    /// end stays. During the handshake nothing is asked: its own timeout holds there.
    pub fn expectAnswer(c: *Connection, now: Instant, within: u64) void {
        if (c.isOver() or c.state == .handshaking) return;
        c.advance(now);
        c.ping_owed = true;
        const by = c.now +| @max(within, 3 * c.recovery.probeTimeout());
        if (c.answer_by == null) c.answer_from = c.recovery.numbers()[@backingInt(recovery_mod.Space.application)];
        c.answer_by = @min(by, c.answer_by orelse by);
    }

    /// The acknowledgement that waits for its delay leaves with the next `transmit`: for a caller that knows that
    /// nothing more comes soon and is about to put the connection away, so that its peer need not send a probe
    /// and no timer has to be served for an ACK alone. Nothing waits: nothing happens; 1-RTT packets only, the
    /// others are acknowledged at once anyway. Behind an `Endpoint`, `wake` the connection after it.
    pub fn acknowledgeNow(c: *Connection) void {
        c.recovery.acknowledgeNow();
    }

    /// An ACK frame was processed: is it the answer `expectAnswer` waits for?
    pub fn answered(c: *Connection) void {
        if (c.answer_by == null) return;
        const largest = c.recovery.largestAcked(.application) orelse return;
        if (largest >= c.answer_from) c.answer_by = null;
    }

    fn aliveDeadline(c: *const Connection) ?Instant {
        if (c.state != .confirmed or c.ping_owed) return null;
        var period = @as(u64, c.config.keep_alive_ms) * ms;
        // A third, so that one PING may be lost.
        const third = c.idle_timeout / 3;
        if (c.kept_alive and third != 0 and (period == 0 or period > third)) period = third;
        return if (period == 0) null else c.alive_at +| period;
    }

    /// True: until false is said, a silent peer is asked for a sign of life (a PING) often enough that the idle timeout
    /// does not end the connection while it is there, whatever `Config.keep_alive_ms` says. A peer that does not
    /// answer is found by that timeout as ever.
    pub fn keepAlive(c: *Connection, on: bool) void {
        c.kept_alive = on;
    }

    // ── closing ─────────────────────────────────────────────────────────────

    pub fn isOver(c: *const Connection) bool {
        return switch (c.state) {
            .handshaking, .connected, .confirmed => false,
            .closing, .draining, .finished => true,
        };
    }

    /// True once nothing more will be sent and nothing has to be waited for: the connection IDs may be
    /// forgotten and `deinit` called.
    pub fn finished(c: *const Connection) bool {
        return c.state == .finished;
    }

    /// Ends the connection with a code of the application. Every stream is gone at once, with what it
    /// had not yet delivered, and borrowed pieces are released (a `Release` runs inside this call and
    /// must not call back). The next event is `closed`, the last one: with the peer's reason if it was
    /// faster, though its `closed` had not been taken yet.
    ///
    /// After `closed` it sends nothing, raises no event and changes no state, but gives back what was
    /// received and not read, and what waited to be sent: call it when done with a connection the peer
    /// has closed, or that memory is held for until `deinit`. Calling it again finds nothing.
    pub fn close(c: *Connection, code: u62, reason: []const u8) void {
        c.streams.rejectEarlyData(&.{});
        c.datagram_out.clear(c.gpa);
        c.datagram_in.clear(c.gpa);
        if (c.events.closed_taken) return;
        c.events = .{ .closed = c.events.closed };
        if (!c.isOver()) c.beginClosing(.{ .space = .application, .code = code, .reason = c.keepReason(reason) });
    }

    /// Closes because of the peer, or for lack of memory.
    pub fn fail(c: *Connection, code: TransportError, frame_type: ?u62) void {
        if (c.isOver()) return;
        c.beginClosing(.{ .space = .transport, .code = @backingInt(code), .frame_type = frame_type });
    }

    pub fn keepReason(c: *Connection, reason: []const u8) []const u8 {
        const n = @min(reason.len, max_reason);
        @memcpy(c.reason[0..n], reason[0..n]);
        return c.reason[0..n];
    }

    fn beginClosing(c: *Connection, why: Close) void {
        c.moveTo(.closing);
        c.closed = .{ .local = why };
        c.tellClosed();
        c.events.closed = true;
        c.close_owed = true;
        c.dropKept();
        c.dropUnsent();
    }

    /// What waits to be sent never will be: wiped now, not at `deinit`. What was received stays to
    /// be read, as stream data does.
    fn dropUnsent(c: *Connection) void {
        c.datagram_out.clear(c.gpa);
        c.datagram_blocked = false;
    }

    /// The closing or draining period: three PTO (RFC 9000 §10.2), `closing_most` at most, from the first
    /// call that has a time, whether a close could be sent then or not.
    pub fn closingClock(c: *Connection) void {
        if (c.over_at == null) c.over_at = c.now +| @min(3 *| c.recovery.probeTimeout(), closing_most);
    }

    /// The peer has closed, or lost its state: nothing is sent any more. `why` is null when we had
    /// closed ourselves before.
    pub fn drain(c: *Connection, why: ?Closed) void {
        if (why) |w| {
            c.closed = w;
            c.events.closed = true;
            c.dropKept();
            c.dropUnsent();
            c.tellClosed();
        }
        c.moveTo(.draining);
        c.closingClock();
    }

    /// Nobody is there to be told anything.
    pub fn over(c: *Connection, why: Closed) void {
        c.closed = why;
        c.events.closed = true;
        c.tellClosed();
        c.moveTo(.finished);
        c.dropKept();
        c.dropUnsent();
    }

    /// The network says that what was sent does not reach the peer's address: the caller heard an ICMP message
    /// "destination unreachable" about a datagram of this connection (`IP_RECVERR` on Linux). The engine sees no
    /// ICMP itself.
    ///
    /// It counts only at a client that has heard nothing of its server yet, the time in which it takes Version
    /// Negotiation and Retry on trust: the connection is over at once, `closed` says `.peer_unreachable`, and
    /// nothing more is sent. So a caller with several addresses tries the next one without waiting. Later the
    /// message is ignored: a peer that has answered is there, and whoever knows the two addresses could end
    /// the connection with one forged message (Linux ends a TCP connection on such a message only before its
    /// SYN is answered, for the same reason). "Packet too big" is not for here.
    ///
    /// True: the connection is over because of this call.
    pub fn peerUnreachable(c: *Connection) bool {
        if (c.side != .client or c.heard or c.retry_scid != null or c.isOver()) return false;
        c.over(.peer_unreachable);
        return true;
    }

    /// `n` useless frames.
    pub fn glitches(c: *Connection, n: u32) void {
        if (n == 0) return;
        c.stats.glitches += n;
        if (!c.glitch.take(c.config, c.now, n)) c.fail(.protocol_violation, null);
    }

    // ── what the peer's transport must know ─────────────────────────────────

    /// The handshake is confirmed (RFC 9001 §4.1.2).
    pub fn confirm(c: *Connection) void {
        if (c.state != .connected) return;
        c.moveTo(.confirmed);
        c.notices.confirmed = true;
        c.recovery.handshakeConfirmed(c.now);
        c.discard(.initial);
        c.discard(.handshake);
        c.dropFirstCrypto();
        if (c.tls) |t| {
            // A client that keeps tickets reads them with 3.4 KB from here on. Without the memory for that it keeps none.
            c.ticket_reader = t.tickets(c.gpa) catch null;
            c.releaseTls();
        }
        if (c.side == .server) paths.handshakeOver(c);
    }

    /// Initial or Handshake keys are no longer needed (RFC 9001 §4.9).
    pub fn discard(c: *Connection, comptime level: Level) void {
        const space = comptime level.space();
        c.keys.discard(level);
        c.recovery.discardSpace(c.gpa, c.now, space, &Settled{ .c = c, .discarding = true }) catch c.fail(.internal_error, null);
        if (c.cryptoOf(space)) |s| s.deinit(c.pool);
        // Nothing is sent there any more that would pay it off, and `transmit` looks for no larger size while one is owed.
        c.probes[@backingInt(space)] = 0;
    }

    // ── notices and events ──────────────────────────────────────────────────

    /// What happened to the connection as a whole; null when nothing did. Take them before `event`.
    /// Then `connected` comes before `early_data_rejected` and before the first stream of the peer,
    /// but for a server that takes 0-RTT: there streams are opened and read while the handshake goes
    /// on, `earlyData` is true, `alpn` is known, and `connected` follows.
    pub fn notice(c: *Connection) ?Notice {
        if (c.notices.signature) {
            c.notices.signature = false;
            return .signature_needed;
        }
        if (c.notices.chain) {
            c.notices.chain = false;
            return .chain_needed;
        }
        if (c.notices.connected) {
            c.notices.connected = false;
            return .{ .connected = .{ .alpn = c.alpn(), .resumed = c.facts.resumed, .early = c.early == .accepted } };
        }
        if (c.notices.confirmed) {
            c.notices.confirmed = false;
            return .handshake_confirmed;
        }
        if (c.notices.new_token) {
            c.notices.new_token = false;
            return .{ .new_token = c.received_token };
        }
        if (c.notices.datagram_room) {
            c.notices.datagram_room = false;
            c.datagram_room_unseen = false;
            return .datagram_room;
        }
        if (c.notices.migrated) {
            c.notices.migrated = false;
            return .{ .migrated = .{ .local = c.path.local, .proved = c.migration_proved } };
        }
        if (c.notices.probed) {
            c.notices.probed = false;
            return .{ .probed = .{ .local = c.probing.local, .proved = c.probing.proved } };
        }
        // The next address may be there before the last one was told, and is not proved yet.
        if (c.notices.path_changed and c.path.validated) {
            c.notices.path_changed = false;
            return .{ .path_changed = c.path.remote };
        }
        return null;
    }

    /// What happened to the streams, then `closed`; null when nothing did. Take events until null,
    /// and every stream of a `stream_opened` until `acceptStream` gives null, or streams that ended
    /// are never given back.
    pub fn event(c: *Connection) ?Event {
        if (c.events.closed_taken) return null;
        if (c.events.early_rejected) {
            c.events.early_rejected = false;
            return .early_data_rejected;
        }
        if (c.events.bidi_available) {
            c.events.bidi_available = false;
            return .{ .streams_available = .bidi };
        }
        if (c.events.uni_available) {
            c.events.uni_available = false;
            return .{ .streams_available = .uni };
        }
        if (c.streams.event()) |e| return switch (e) {
            inline else => |v, tag| @unionInit(Event, @tagName(tag), v),
        };
        if (!c.events.closed) return null;
        c.events.closed_taken = true;
        return .{ .closed = c.closed };
    }

    // ── streams ─────────────────────────────────────────────────────────────

    pub const OpenError = error{ StreamLimit, OutOfMemory, Closed };
    pub const ReadError = streams_mod.ReadError;
    pub const WriteError = streams_mod.WriteError;
    pub const FinishError = streams_mod.FinishError;

    /// `StreamLimit` also until the peer's limits are known, which without 0-RTT is when the
    /// handshake completes. `Event.streams_available` follows.
    pub fn openStream(c: *Connection, dir: Dir) OpenError!StreamId {
        if (c.isOver()) return error.Closed;
        return c.streams.openStream(dir);
    }

    pub fn acceptStream(c: *Connection, dir: Dir) error{OutOfMemory}!?StreamId {
        if (c.events.closed_taken) return null;
        return c.streams.acceptStream(dir);
    }

    /// Contiguous octets without a copy, valid until the next call. After the peer's close too: what
    /// had arrived can still be read.
    pub fn peek(c: *Connection, id: StreamId) ReadError!Readable {
        return c.streams.peek(id);
    }

    /// Gives `n` octets of the last `peek` back; after `fin` also 0.
    pub fn consume(c: *Connection, id: StreamId, n: usize) void {
        c.streams.consume(id, n);
    }

    /// Copies what the send buffer takes and says how much; `writable` follows a short write.
    pub fn write(c: *Connection, id: StreamId, bytes: []const u8) WriteError!usize {
        if (c.isOver()) return error.UnknownStream;
        c.streams.windowIs(c.recovery.path().congestion.window());
        return c.streams.write(id, bytes);
    }

    /// Not copied: `bytes` have to stay unchanged until `release` is called, once, at the latest in
    /// `close` or `deinit`. Like every `Release` it must not call the connection, there neither.
    pub fn writeBorrowed(c: *Connection, id: StreamId, bytes: []const u8, on_release: Release) WriteError!usize {
        if (c.isOver()) return error.UnknownStream;
        return c.streams.writeBorrowed(id, bytes, on_release);
    }

    /// The stream ends behind what was written.
    pub fn finish(c: *Connection, id: StreamId) FinishError!void {
        if (c.isOver()) return error.UnknownStream;
        return c.streams.finish(id);
    }

    pub fn reset(c: *Connection, id: StreamId, code: u62) void {
        c.streams.reset(id, code);
    }

    pub fn stopSending(c: *Connection, id: StreamId, code: u62) void {
        c.streams.stopSending(id, code);
    }

    /// How much of what was written the peer has, and whether the rest waits for its turn or for the peer. Null for a
    /// stream that is gone or was reset.
    pub fn sendProgress(c: *const Connection, id: StreamId) ?SendProgress {
        return c.streams.sendProgress(id);
    }

    pub fn setPriority(c: *Connection, id: StreamId, p: Priority) void {
        c.streams.setPriority(id, p);
    }

    // ── datagrams (RFC 9221) ────────────────────────────────────────────────

    pub const DatagramError = error{
        /// The connection is closing or over.
        Closed,
        /// The peer takes no DATAGRAM frames, or has not said yet (before the handshake is done,
        /// without 0-RTT).
        Unsupported,
        /// More than `maxDatagramPayload` now, or more than the send queue could ever hold.
        TooLarge,
        /// The send queue is full (`Config.datagrams.send`); `Notice.datagram_room` follows.
        QueueFull,
        OutOfMemory,
    };

    /// The most octets `sendDatagram` takes now: what the peer's limit, one packet of the path in use (or
    /// of the last buffer given to `transmit`) and the send queue allow. Null: datagrams cannot be sent,
    /// also when the peer's limit is under 2 octets: only frames with a Length field are written. It changes with the path's
    /// size, so it is a hint, not a promise.
    pub fn maxDatagramPayload(c: *const Connection) ?usize {
        if (c.isOver() or c.peer_datagram < min_datagram_frame or c.config.datagrams.send.count == 0) return null;
        return @min(outbound.maxDatagramPayload(c), c.config.datagrams.send.octets);
    }

    /// One datagram, sent once, in one packet: not repeated when it is lost, and delivered in any order
    /// or not at all. Copied. It is held back like stream data by the congestion window, the pacer and,
    /// on an address that is not proved, the amplification limit. While 0-RTT is offered it may go early
    /// and be replayed, and is dropped if the server refuses 0-RTT.
    pub fn sendDatagram(c: *Connection, bytes: []const u8) DatagramError!void {
        if (c.isOver()) return error.Closed;
        if (c.peer_datagram < min_datagram_frame) return error.Unsupported;
        const limits = c.config.datagrams.send;
        // What could never leave is refused now: no `datagram_room` would come for it.
        if (bytes.len > outbound.maxDatagramPayload(c) or bytes.len > limits.octets or limits.count == 0) return error.TooLarge;
        c.datagram_out.push(c.gpa, limits, bytes, false) catch |err| switch (err) {
            error.Full => {
                c.datagram_blocked = true;
                return error.QueueFull;
            },
            error.OutOfMemory => return error.OutOfMemory,
        };
    }

    pub const ReceivedDatagram = struct {
        bytes: []const u8,
        /// It came in a 0-RTT packet and may be a replay (RFC 8470), however late it is read.
        early: bool,
    };

    /// The oldest datagram received and not yet consumed, without a copy; null when there is none. Valid
    /// until the next `receive`, `consumeDatagram` or `close`.
    pub fn peekDatagram(c: *const Connection) ?ReceivedDatagram {
        const item = c.datagram_in.front() orelse return null;
        return .{ .bytes = item.bytes, .early = item.early };
    }

    /// Takes what `peekDatagram` gave away.
    pub fn consumeDatagram(c: *Connection) void {
        _ = c.datagram_in.dropOldest(c.gpa);
    }

    // ── paths ───────────────────────────────────────────────────────────────

    pub const MigrateError = paths.MigrateError;

    /// Client: from now on it sends from another local address (RFC 9000 §9). `local` is a label of the
    /// caller, which `Transmit.local` gives back; it may be the one before, for a socket whose address
    /// the client does not know. The path is used at once, with a connection ID of the server's that no
    /// packet went to yet, and with congestion and round trip begun anew; PATH_CHALLENGE asks the server
    /// there. Call `transmit` after it. After an error nothing has changed, but for `NoConnectionId` while a `probe`
    /// of another label holds one: that look is given up, and the server gives an ID for the next call.
    ///
    /// Datagrams are 1200 octets again until a larger size is found (§9.4): DATAGRAMs waiting for the
    /// larger one are dropped. `Notice.migrated` says what came of it, once for the latest move: a
    /// move replaced by another before its proof says nothing, and an outcome not taken before the next
    /// `migrate` is gone. So do not count notices; `local` in one is the path in use then.
    pub fn migrate(c: *Connection, now: Instant, local: Address) MigrateError!void {
        // The proof is timed from now, not from the last datagram of a connection that was waiting.
        c.advance(now);
        return paths.migrate(c, local);
    }

    pub const ProbeError = paths.ProbeError;

    /// Client: asks the server from another local address while everything goes on by the path in use (RFC 9000
    /// §9.1), for an owner that has the choice between two ways and wants to know that the other one carries before
    /// it takes it. `local` is a label as for `migrate`, another one than that of the path in use and, while a move
    /// is not proved yet, than the one it moved from (`error.SamePath`). A PATH_CHALLENGE leaves from there in a datagram of its own, of 1200 octets, with a
    /// connection ID of the server's that no packet went to yet, three times at the most; what the server asks
    /// there is answered from there. Call `transmit` after it. `Notice.probed` says what came of it: an answer, or
    /// none within three probe timeouts (3 s at the least). After an error nothing has changed, but for
    /// `NoConnectionId` as in `migrate`.
    ///
    /// One look at a time. The same label while it is asked changes nothing; another label gives up the look before,
    /// of which nothing more is told; a `migrate` to another label ends it when that move is proved, and one that
    /// was still asked is told as not proved then. A `migrate` to a label that was proved so is proved at once
    /// (`Notice.migrated` in the same turn), keeps nothing to go back to, and begins with congestion and round trip
    /// anew as any move (§9.4); one to a label that is asked and not answered yet is a move like any other, with
    /// the connection ID of the look and no `Notice.probed`. What was proved is kept until then, with its connection
    /// ID: it says that the way carried when it was asked, not that it still does.
    pub fn probe(c: *Connection, now: Instant, local: Address) ProbeError!void {
        c.advance(now);
        return paths.probe(c, local);
    }

    /// Gives up a `migrate` that is not proved yet: the path before is in use again, at once and without a
    /// `Notice`, and the connection IDs of the attempt are retired, never to be used from another address
    /// (RFC 9000 section 9.5). False: there was nothing to give up, or the server has left no ID for the
    /// path before. For an owner whose new way is about to go.
    pub fn abandonMigration(c: *Connection, now: Instant) bool {
        c.advance(now);
        return paths.abandon(c);
    }

    // ── facts ───────────────────────────────────────────────────────────────

    /// The application protocol; empty until known, and when the connection was over before `connected`. At a client with 0-RTT that of the session it
    /// resumes, until `connected`; the server may have chosen another, and refused the 0-RTT. The slice
    /// is valid until the next call; from `connected` on, until `deinit`.
    pub fn alpn(c: *const Connection) []const u8 {
        if (c.facts.text.len != 0) return c.facts.alpn;
        const t = c.tls orelse return "";
        return t.alpn() orelse "";
    }

    /// Where datagrams go now. A server follows its peer, before the new address is proved.
    pub fn peer(c: *const Connection) ?Address {
        return c.path.remote;
    }

    /// 0-RTT data is in use and the peer's handshake is not finished yet: what arrives now may be
    /// a replay (RFC 8470).
    pub fn earlyData(c: *const Connection) bool {
        return c.state == .handshaking and (c.early == .accepted or c.early == .offered);
    }

    /// The first address the peer has shown to receive at, from the end of the handshake on: a server may count it as a client
    /// of that address. It stays the same when the peer goes elsewhere (`peer`). Null: it has shown that nowhere yet, because
    /// its address changed during the handshake; that ends with a proof or the connection (`Config.handshake_timeout_ms`).
    pub fn provedAddress(c: *const Connection) ?Address {
        return if (c.state == .handshaking) null else c.first_proof;
    }

    /// Server: the name the client asked for, from the end of the handshake on.
    pub fn serverName(c: *const Connection) []const u8 {
        return c.facts.server_name;
    }

    /// Server: the client's certificate (DER), if it gave one, from the end of the handshake on.
    pub fn peerCertificate(c: *const Connection) ?[]const u8 {
        return if (c.facts.certificate.len == 0) null else c.facts.certificate;
    }

    /// What to sign after `Notice.signature_needed`; valid until `provideSignature`.
    pub fn signatureRequest(c: *const Connection) ?tlsserver.SignatureRequest {
        return if (c.tls) |t| t.signatureRequest() else null;
    }

    pub fn provideSignature(c: *Connection, signature: []const u8) void {
        if (c.isOver()) return;
        const t = c.tls orelse return;
        const sink: inbound.Sink = .{ .c = c };
        t.provideSignature(signature, &sink) catch c.fail(.internal_error, null);
    }

    /// Whoever was to sign cannot: the handshake ends with the alert internal_error, as after a signature that
    /// is wrong. Nothing was asked for, or the connection is over: nothing happens.
    pub fn signatureFailed(c: *Connection) void {
        if (c.isOver() or c.signatureRequest() == null) return;
        c.fail(.fromAlert(80), null);
    }

    /// What to judge after `Notice.chain_needed`: give it to `tlsclient.quic.checkChain`, on whatever thread, and
    /// the verdict to `provideChain`, on the connection's. Null when nothing waits. The chain in it is this
    /// connection's memory and stays as it is until `provideChain` or `deinit`, whichever is first, also when the
    /// connection has ended meanwhile; a checker that may run after `deinit` takes a copy (`ChainRequest.copyInto`).
    /// The trust in it is what the TLS options lent.
    pub fn chainRequest(c: *const Connection) ?tlsclient.quic.ChainRequest {
        if (c.isOver()) return null;
        return if (c.tls) |t| t.chainRequest() else null;
    }

    /// The verdict on `chainRequest`: the handshake goes on (`Notice.connected` follows, and the client's last
    /// flight with the next `transmit`), or ends with the alert of a chain that is not trusted. One for another
    /// chain ends it too. Nothing was asked for, or the connection is over: nothing happens.
    ///
    /// Whoever cannot get a verdict gives `tlsclient.quic.refused(&request)`.
    pub fn provideChain(c: *Connection, verdict: *const tlsclient.quic.ChainVerdict) void {
        const t = c.tls orelse return;
        if (c.isOver()) {
            // Nobody reads the chain any more.
            if (t.chainOwed()) c.releaseTls();
            return;
        }
        const sink: inbound.Sink = .{ .c = c };
        const p = t.provideChain(verdict, &sink) catch return c.fail(.internal_error, null);
        inbound.progress(c, p);
    }

    /// Whoever was to judge the chain cannot: the handshake ends with the alert bad_certificate, as after a verdict
    /// that refuses. Nothing was asked for, or the connection is over: nothing happens.
    pub fn chainFailed(c: *Connection) void {
        const req = c.chainRequest() orelse return;
        c.provideChain(&tlsclient.quic.refused(&req));
    }

    // ── for the endpoint ────────────────────────────────────────────────────

    /// Connection IDs to make or to forget (RFC 9000 §5.1.1). Ask until null after every `receive`.
    pub fn cidRequest(c: *Connection) ?ids.Local.Request {
        return switch (c.state) {
            .connected, .confirmed => c.local_ids.request(c.peer_active_cids),
            .handshaking, .closing, .draining, .finished => null,
        };
    }

    /// The answer to `wanted`: a new connection ID of the same length as the first, and its stateless
    /// reset token.
    pub fn addLocalCid(c: *Connection, cid: *const Cid, reset_token: *const [16]u8) error{Full}!void {
        return c.local_ids.add(cid, reset_token, c.peer_active_cids);
    }

    /// Server: a token for the client's next connection, sent once in a NEW_TOKEN frame. Copied; a
    /// later one replaces it.
    pub fn sendNewToken(c: *Connection, token: []const u8) error{ OutOfMemory, InvalidToken }!void {
        if (c.side != .server or token.len == 0 or token.len > max_token) return error.InvalidToken;
        const copy = try c.gpa.dupe(u8, token);
        c.gpa.free(c.token);
        c.token = copy;
        c.new_token_owed = true;
    }

    /// Changes our 1-RTT key as soon as RFC 9001 §6.1 allows it.
    pub fn updateKeys(c: *Connection) void {
        c.update_wanted = true;
    }

    // ── what became of a packet ─────────────────────────────────────────────

    /// A row for the frames of ours in one packet; `record` names it.
    pub fn addOwn(c: *Connection, own: Own) error{OutOfMemory}!streams_mod.Record {
        if (c.own_free == no_row) {
            const i: u32 = @intCast(c.own_rows.items.len);
            try c.own_rows.append(c.gpa, .{ .next = no_row });
            c.own_free = i;
        }
        const i = c.own_free;
        c.own_free = c.own_rows.items[i].next;
        c.own_rows.items[i] = own;
        c.own_live += 1;
        return .{ .head = i, .seq = 0 };
    }

    pub const OwnFrames = Own;

    fn takeOwn(c: *Connection, i: u32) Own {
        const own = c.own_rows.items[i];
        c.own_live -= 1;
        if (c.own_live == 0) {
            c.own_rows.clearAndFree(c.gpa);
            c.own_free = no_row;
        } else {
            c.own_rows.items[i] = .{ .next = c.own_free };
            c.own_free = i;
        }
        return own;
    }

    /// The contents of a packet are due again.
    fn requeueOwn(c: *Connection, space: recovery_mod.Space, own: *const Own) error{OutOfMemory}!void {
        if (own.crypto_len != 0) if (c.cryptoOf(space)) |s| try s.out.onLost(c.gpa, own.crypto_offset, own.crypto_len, false);
        c.handshake_done_owed = c.handshake_done_owed or own.handshake_done;
        c.new_token_owed = c.new_token_owed or own.new_token;
        if (own.ack_frequency != 0) ack_frequency.lost(c, own.ack_frequency);
        for (own.cids[0..own.cid_count]) |seq| c.local_ids.lost(seq);
        for (own.retired[0..own.retire_count]) |seq| c.remote_ids.lost(seq);
    }

    /// For a probe: the contents of the oldest packets nobody has acknowledged are due again.
    pub fn repeatOldest(c: *Connection, space: recovery_mod.Space) error{OutOfMemory}!void {
        var it = c.recovery.outstanding(space);
        var left: usize = recovery_mod.probes;
        while (left != 0) {
            const item = it.next() orelse return;
            const r = item.record;
            // A PING says nothing worth repeating, and takes no place.
            if (r.isEmpty()) continue;
            left -= 1;
            if (r.seq != 0) {
                try c.streams.retransmit(r);
                continue;
            }
            const own = c.own_rows.items[r.head];
            try c.requeueOwn(space, &own);
            if (!own.stream.isEmpty()) try c.streams.retransmit(own.stream);
        }
    }

    /// What `recovery` tells about packets.
    pub const Settled = struct {
        c: *Connection,
        /// The space goes with its CRYPTO data.
        discarding: bool = false,

        pub fn onAcked(h: *const Settled, space: recovery_mod.Space, p: recovery_mod.Packet, record: streams_mod.Record) error{OutOfMemory}!void {
            const c = h.c;
            if (space == .application) mtu.onAcked(c, p);
            if (record.isEmpty()) return;
            if (record.seq != 0) return c.streams.onAcked(record);
            const own = c.takeOwn(record.head);
            if (own.crypto_len != 0) if (c.cryptoOf(space)) |s| {
                _ = try s.out.onAcked(c.pool, own.crypto_offset, own.crypto_len, false);
            };
            for (own.retired[0..own.retire_count]) |seq| c.remote_ids.acked(seq);
            if (own.ack_frequency != 0) ack_frequency.acked(c, own.ack_frequency);
            if (!own.stream.isEmpty()) try c.streams.onAcked(own.stream);
        }

        pub fn onLost(h: *const Settled, space: recovery_mod.Space, p: recovery_mod.Packet, record: streams_mod.Record) error{OutOfMemory}!void {
            const c = h.c;
            c.stats.packets_lost += 1;
            if (c.config.qlog) |*sink| c.tell(sink, .{ .packet_lost = .{ .number = p.pn, .type = switch (space) {
                .initial => .initial,
                .handshake => .handshake,
                .application => if (p.zero_rtt) .zero_rtt else .one_rtt,
            } } });
            if (space == .application) mtu.onLost(c, p);
            return h.again(space, record);
        }

        pub fn onDropped(h: *const Settled, space: recovery_mod.Space, _: recovery_mod.Packet, record: streams_mod.Record) error{OutOfMemory}!void {
            return h.again(space, record);
        }

        fn again(h: *const Settled, space: recovery_mod.Space, record: streams_mod.Record) error{OutOfMemory}!void {
            const c = h.c;
            if (record.isEmpty()) return;
            if (record.seq != 0) return c.streams.onLost(record);
            const own = c.takeOwn(record.head);
            if (h.discarding) return;
            try c.requeueOwn(space, &own);
            if (!own.stream.isEmpty()) try c.streams.onLost(own.stream);
        }
    };

    /// Round trip, window and counters as they are now. Reads the connection and nothing else: no
    /// allocation, and a connection nobody asks pays nothing for it.
    pub fn info(c: *const Connection) Info {
        const p = &c.recovery.current;
        const threshold = p.congestion.threshold();
        return .{
            .rtt = if (p.rtt.first_sample == null) null else .{
                .latest = p.rtt.latest,
                .min = p.rtt.min,
                .smoothed = p.rtt.smoothed,
                .variance = p.rtt.variance,
            },
            .congestion_window = p.congestion.window(),
            .bytes_in_flight = p.in_flight,
            .slow_start_threshold = if (threshold == congestion.no_threshold) null else threshold,
            .delivery_rate = p.congestion.deliveryRate(),
            .max_datagram = c.max_datagram,
            .stats = c.stats,
        };
    }

    /// Totals a test compares.
    pub fn inspect(c: *const Connection) struct { bytes_in_flight: u64, sent_sum: u64 } {
        var sum: u64 = 0;
        for (&c.recovery.spaces) |*s| {
            for (0..s.sent.len) |i| {
                const e = s.sent.at(i);
                // Not those of a path that was given up.
                if (!e.flags.settled and e.flags.in_flight) sum += e.size;
            }
        }
        return .{ .bytes_in_flight = c.recovery.current.in_flight + if (c.recovery.other) |p| p.in_flight else 0, .sent_sum = sum };
    }
};
