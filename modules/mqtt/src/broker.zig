// SPDX-License-Identifier: MIT

//! MQTT 3.1.1 and 5.0 broker (server) — QoS 0, 1 and 2, clean and persistent sessions, no TLS.
//!
//! The mirror image of `client.zig`. Where the client drives one connection
//! *to* a broker, the `Broker` here owns the shared server-side state — the
//! set of connections, the subscription index and the retained store — and
//! each `Connection` is a reversed per-connection state machine: the first
//! packet it must see is a CONNECT (spec 3.1), it answers CONNACK / SUBACK /
//! UNSUBACK / PUBACK / PINGRESP, and PUBLISH packets fan out to every matching
//! subscription.
//!
//! Caller-driven, socket-free core (exactly the `client.zig` seam, reversed):
//! outgoing bytes to a client go through that connection's `Transport` write
//! seam; incoming bytes are handed to `Broker.feed`; `Broker.process(conn,
//! now)` decodes buffered packets, advances the connection's state machine
//! and performs fan-out. `now` (caller's monotonic clock, ms) is passed in —
//! the broker reads no clock itself — so the whole broker is drivable from
//! in-memory buffers in tests, no socket required. `TcpServer` is an optional
//! real-socket accept loop over `std.Io.net` (thread-per-connection); tests
//! never listen or dial.
//!
//! Concurrency (production-hardened):
//!  - The shared registry (connection set, subscription index, retained store)
//!    is guarded by `Broker.mutex`, a tiny atomic spinlock (`std.Thread.Mutex`
//!    was removed in 0.16 and `std.Io.Mutex` needs an `Io` the offline core
//!    must not require). Critical sections are short and NEVER span socket
//!    I/O: `handlePublish` takes the lock only to update the retained store
//!    and snapshot the matching (conn, granted-QoS) set (via the subscription
//!    index — no O(total-subscriptions) scan), then releases it before the
//!    per-subscriber writes, so a large fan-out cannot stall `accept()` or any
//!    other client (FIX A).
//!  - Each `Connection` carries its own `tx_lock` guarding its `tx_buf`,
//!    packet-id pool and socket writes — so a subscriber can be written to
//!    concurrently by many fan-out threads plus its own owner thread without
//!    corrupting a shared buffer or interleaving bytes on the wire.
//!  - A fan-out reader takes a reference (`refs`) on each target under the
//!    global lock; `remove()` unlinks a connection under the same lock (so no
//!    new reference can be taken) then waits for outstanding references to
//!    drain before freeing — a subscriber that disconnects mid-fan-out is
//!    never written to freed memory (FIX A).
//!
//! Scope (spec 3.1.1): CONNECT/CONNACK (protocol validated by the codec,
//! client-id assigned/rejected, session take-over on a duplicate client-id —
//! which now also closes the superseded socket so its owner thread is promptly
//! reaped, FIX C), persistent sessions (clean session 0, spec 3.1.2.4: the
//! subscriptions, QoS 1 messages queued while away and unacknowledged ones
//! resent with DUP on resume — see `Session`),
//! optional authentication + per-operation ACL hooks (FIX D), SUBSCRIBE/SUBACK
//! and UNSUBSCRIBE/UNSUBACK over a topic-filter trie index, PUBLISH fan-out at
//! min(publisher QoS, granted QoS) with a per-subscriber delivery failure
//! contained to that subscriber (never the publisher, FIX B), a retained store,
//! and resource caps (max_connections / max_subscriptions_total /
//! max_subscriptions_per_conn / max_retained / connect_timeout_ms).
//!
//! QoS 2 (spec 4.3.3) both ways: an inbound one is PUBRECed
//! and routed once, its id remembered until the PUBREL (in the session for a
//! persistent client, so a resend after a reconnect is not routed twice); an
//! outbound one waits for PUBREC, then PUBCOMP, and a resumed session resends
//! the PUBREL rather than the message. `Config.maximum_qos` caps it.
//!
//! MQTT 5.0, per connection (the CONNECT's level decides): reason codes on
//! every ack and refusal, a DISCONNECT that says why the broker ends a
//! connection, Session Expiry with Clean Start, Message Expiry counted down
//! through the retained store and session queues, the forwardable properties
//! carried unaltered, inbound Topic Aliases, Receive Maximum and Maximum
//! Packet Size both ways, the subscription options (No Local, Retain As
//! Published, Retain Handling), Subscription Identifiers, Shared
//! Subscriptions (`$share/`, for 3.1.1 clients too), Will properties and
//! Will Delay. 3.1.1 and 5.0 clients share one broker; each gets every
//! message in its own version. Extended authentication (AUTH)
//! runs through `Config.extendedAuthFn`; without the hook a CONNECT naming a
//! method is refused with 0x8C.
//!
//! Deliberately deferred (documented, not built): a store written by the broker itself (sessions and
//! retained messages live in memory; the server keeps them through
//! `sessionStatesWith`/`retainedMessages`), and a TLS engine (`TcpServer.secure` is the seam for one;
//! or terminate it in front, or drive the socket-free core over a TLS stream yourself). ⭐ Will / LWT was on this list
//! and is now built (3.1.2.5, 3.14.4), as is `publish` — a message the server itself
//! originates — and, persistent sessions.
//!
//! Provenance: clean-room from the OASIS MQTT 3.1.1 specification;
//! mosquitto/Paho referenced for behavior only, no source consulted or copied.

const std = @import("std");
const keyedhash = @import("keyedhash");
const host_table = @import("hosts.zig");
const testkit = @import("testkit");
const packet = @import("packet.zig");
const topic = @import("topic.zig");

const QoS = packet.QoS;

/// Upper bound on outstanding outbound QoS 1 packet ids per subscriber
/// connection (matches the client's pool bound).
pub const max_in_flight = 64;

/// Largest client id the broker stores inline (spec permits 65 535; a longer
/// one is refused with CONNACK `identifier_rejected`).
pub const max_client_id = 256;
/// The longest client identifier of an MQTT 3.1 (`MQIsdp`) client.
pub const max_client_id_3_1 = 23;
/// The longest `Config.response_information` the CONNACK buffer takes.
pub const max_response_information = 256;

/// Largest username the broker stores inline for ACL identity (a longer one
/// is refused with CONNACK `bad_username_or_password`, mirroring
/// `max_client_id` above — silently dropping it instead would leave the
/// auth hook seeing a null username, indistinguishable from "no username
/// sent", for a client that in fact sent one).
pub const max_username = 256;

/// Largest SUBSCRIBE the broker answers in one SUBACK (filters per packet).
pub const max_filters_per_subscribe = 64;

/// Headroom (bytes) added to every connection's `tx_buf` beyond
/// `max_packet_size` so a QoS 0 → QoS 1 re-encode for a subscriber (packet id
/// + a possible remaining-length varint growth) can never overflow the buffer
/// — the delivery failure that FIX B contains cannot arise from sizing at all.
/// 5.0 adds what a delivery carries that the inbound PUBLISH did not: a
/// Message Expiry Interval (5 bytes) and Subscription Identifiers (up to 5
/// each). A delivery that still does not fit — a near-maximum message
/// matching many identified subscriptions — is dropped for that subscriber
/// and counted (`oversizeDrops`), as 3.1.2-25 has it for the client's own
/// Maximum Packet Size; it is never a delivery failure.
pub const tx_headroom = 64;

/// Cap on the number of `/`-levels in a subscription filter. Bounds the trie
/// height (hence the fan-out match recursion depth) against a pathological
/// deeply-nested filter; a longer filter is refused with SUBACK 0x80.
pub const max_filter_levels = 128;

/// Failures a `Transport` implementation may report.
pub const TransportError = error{
    TransportFailed,
    /// The blocking operation was canceled through the `std.Io` cancellation
    /// protocol (`Future.cancel`). Surfaced instead of `TransportFailed` so a
    /// caller can tell a canceled wait from a real transport failure.
    Canceled,
};

/// Outgoing byte seam to one connected client (reversed `client.Transport`).
/// Implementations must take all bytes or fail; the broker never retries
/// partial writes. The optional `closeFn` lets the broker signal a superseded
/// connection's read loop to exit on session take-over (FIX C).
pub const Transport = struct {
    ctx: *anyopaque,
    writeFn: *const fn (ctx: *anyopaque, bytes: []const u8) TransportError!void,
    /// Optional: shut the underlying socket down so a blocked read wakes and
    /// the owner thread reaps the connection. Null = no-op (offline core).
    closeFn: ?*const fn (ctx: *anyopaque) void = null,
    /// The `std.Io` that `writeFn` blocks in, if any (`TcpServer`'s socket
    /// transport sets it). The connection's `tx_lock`, held across writes,
    /// then waits through it: under an `Io` that runs several tasks on one
    /// thread a spinning waiter would starve a writer suspended in the
    /// socket forever. Null: the io-less spinlock.
    io: ?std.Io = null,

    pub fn write(t: Transport, bytes: []const u8) TransportError!void {
        return t.writeFn(t.ctx, bytes);
    }

    pub fn close(t: Transport) void {
        if (t.closeFn) |f| f(t.ctx);
    }
};

/// A subscriber inside the process: matching messages are handed to a callback
/// instead of being written to a socket (what `mosquitto_callback_register` is
/// to a Mosquitto plugin, or a broker's in-process client in other servers).
/// It is an ordinary client of the broker (a Connection with a Transport
/// that decodes what the broker writes), so retained messages, `$SYS`, shared
/// subscriptions, ACLs and the session rules behave exactly as for a socket
/// client; deliveries are QoS 0 (nothing to acknowledge).
///
/// `callback` runs on the publisher's thread, inside the delivery: it must be
/// short and must not call into the broker (the registry lock is held in places).
/// The value must stay at its address from `attach` to `detach`.
pub const InlineSubscriber = struct {
    pub const Callback = *const fn (ctx: ?*anyopaque, topic: []const u8, payload: []const u8, retain: bool) void;

    broker: *Broker,
    conn: *Connection,
    callback: Callback,
    ctx: ?*anyopaque,
    /// The last CONNACK / SUBACK / UNSUBACK the broker wrote to this subscriber.
    connected: bool = false,
    suback: ?u8 = null,
    next_packet_id: u16 = 1,

    pub const AttachError = Error || error{Refused};

    /// Connects `client_id` as a clean-session MQTT 3.1.1 client. `error.Refused`
    /// when the broker answered the CONNECT with anything but "accepted"
    /// (identifier in use is not refused: the older connection is taken over,
    /// as for any client).
    pub fn attach(self: *InlineSubscriber, b: *Broker, client_id: []const u8, callback: Callback, ctx: ?*anyopaque, now: i64) AttachError!void {
        self.* = .{ .broker = b, .conn = undefined, .callback = callback, .ctx = ctx };
        self.conn = try b.accept(.{ .ctx = self, .writeFn = writeFn });
        errdefer b.remove(self.conn);
        var buf: [max_client_id + 64]u8 = undefined;
        const connect = packet.encodeConnect(&buf, .{ .client_id = client_id, .clean_session = true }) catch return error.Refused;
        try b.feed(self.conn, connect);
        _ = try b.process(self.conn, now);
        if (!self.connected) return error.Refused;
    }

    /// Subscribes to `filter` at QoS 0; retained messages are delivered at once.
    /// `error.Refused` when the broker's SUBACK says no (an ACL, a bad filter).
    pub fn subscribe(self: *InlineSubscriber, filter: []const u8, now: i64) AttachError!void {
        var buf: [max_client_id + 512]u8 = undefined;
        const id = self.takeId();
        const bytes = packet.encodeSubscribe(&buf, id, &.{.{ .filter = filter }}) catch return error.Refused;
        self.suback = null;
        try self.broker.feed(self.conn, bytes);
        _ = try self.broker.process(self.conn, now);
        const code = self.suback orelse return error.Refused;
        if (code == 0x80) return error.Refused;
    }

    pub fn unsubscribe(self: *InlineSubscriber, filter: []const u8, now: i64) AttachError!void {
        var buf: [max_client_id + 512]u8 = undefined;
        const bytes = packet.encodeUnsubscribe(&buf, self.takeId(), &.{filter}) catch return error.Refused;
        try self.broker.feed(self.conn, bytes);
        _ = try self.broker.process(self.conn, now);
    }

    /// Disconnects. The subscriber must not be used afterwards.
    // secret-api-ok: removes the connection from the broker; no secret is read
    pub fn detach(self: *InlineSubscriber) void {
        self.broker.remove(self.conn);
    }

    fn takeId(self: *InlineSubscriber) u16 {
        const id = self.next_packet_id;
        self.next_packet_id = if (id == std.math.maxInt(u16)) 1 else id + 1;
        return id;
    }

    fn writeFn(ctx: *anyopaque, bytes: []const u8) TransportError!void {
        const self: *InlineSubscriber = @ptrCast(@alignCast(ctx));
        var rest = bytes;
        while (rest.len != 0) {
            const dec = (packet.decode(rest) catch return error.TransportFailed) orelse return error.TransportFailed;
            switch (dec.packet) {
                .connack => |c| self.connected = c.return_code == .accepted,
                .suback => |a| self.suback = if (a.codes.len != 0) a.codes[0] else 0x80,
                .publish => |p| self.callback(self.ctx, p.topic, p.payload, p.retain),
                else => {},
            }
            rest = rest[dec.consumed..];
        }
    }
};

/// Errors surfaced by `process`. A decode error or a protocol violation means
/// the offending connection must be torn down (`remove`).
pub const Error = error{
    /// First packet was not CONNECT, a second CONNECT arrived, an inbound
    /// QoS 2 PUBLISH was seen, or a stray ack was received.
    ProtocolViolation,
    /// `feed` would overflow the connection's receive buffer.
    RxBufferFull,
    /// The connection's `Transport` write failed.
    TransportFailed,
    /// The connection's `Transport` write was canceled through the `std.Io`
    /// cancellation protocol — distinct from `TransportFailed`: the peer did
    /// nothing wrong, the broker's own thread was told to stop.
    Canceled,
    /// SUBSCRIBE carried more filters than `max_filters_per_subscribe`.
    TooManySubscriptions,
    /// `accept` refused a new connection: `Config.max_connections` reached.
    ConnectionLimitReached,
    /// `Broker.publish` was handed a message whose PUBLISH would not fit
    /// `Config.max_packet_size` — the same limit an inbound packet is held to
    /// (A1 mqtt M1). Refused here rather than discovered per subscriber,
    /// where a re-encode failure disconnects that subscriber instead.
    PayloadTooLarge,
    OutOfMemory,
} || packet.DecodeError || packet.EncodeError;

/// What the caller should do with the connection after `process`.
pub const Disposition = enum {
    /// Keep serving this connection.
    keep,
    /// Tear it down (DISCONNECT received, take-over, refused CONNECT, or a
    /// PUBLISH the tap refused).
    close,
};

// ── mutex around the shared registry ────────────────────────────────────────
// A tiny atomic spinlock keeps the shared registry / retained store /
// connection set safe under the thread-per-connection `TcpServer` without
// libc or an `Io`. Also reused per-connection as `tx_lock`. Uncontended (the
// single-threaded offline tests) it is a bare acquire/release.

const Mutex = struct {
    state: std.atomic.Mutex = .unlocked,

    pub fn lock(m: *Mutex) void {
        while (!m.state.tryLock()) std.atomic.spinLoopHint();
    }

    pub fn unlock(m: *Mutex) void {
        m.state.unlock();
    }
};

/// `Connection.tx_lock`: held across transport writes, so it waits through
/// the transport's `Io` when there is one (see `Transport.io`).
const TxLock = struct {
    io: ?std.Io = null,
    spin: Mutex = .{},
    mutex: std.Io.Mutex = .init,

    pub fn lock(l: *TxLock) void {
        if (l.io) |io| return l.mutex.lockUncancelable(io);
        l.spin.lock();
    }

    pub fn unlock(l: *TxLock) void {
        if (l.io) |io| l.mutex.unlock(io) else l.spin.unlock();
    }

    pub fn tryLock(l: *TxLock) bool {
        if (l.io != null) return l.mutex.tryLock();
        return l.spin.state.tryLock();
    }
};

// ── per-connection state ────────────────────────────────────────────────────

/// One client connection on the broker side. Owns its receive buffer (stream
/// reassembly) and a transmit scratch buffer used to encode PUBLISH packets
/// routed to this client. Its subscription filter strings are owned here (the
/// index stores only `(conn, qos)` references keyed by these strings).
pub const Connection = struct {
    transport: Transport,
    rx_buf: []u8,
    rx_len: usize = 0,
    /// Consumed prefix of `rx_buf` (`feed` compacts it away).
    rx_consumed: usize = 0,
    /// Where the packet being handled starts in `rx_buf`.
    rx_pkt_start: usize = 0,
    /// Sized `max_packet_size + tx_headroom` (FIX B).
    tx_buf: []u8,
    /// Guards `tx_buf`, `pending`, and serializes socket writes to this
    /// connection (owner-thread responses + concurrent fan-out deliveries).
    tx_lock: TxLock = .{},

    state: State = .awaiting_connect,
    client_id_buf: [max_client_id]u8 = undefined,
    client_id_len: usize = 0,
    username_buf: [max_username]u8 = undefined,
    username_len: usize = 0,
    has_username: bool = false,
    keep_alive_s: u16 = 0,
    /// Timestamp (caller clock, ms) of the last packet decoded from this
    /// connection — the keep-alive reference point.
    last_packet_ms: i64 = 0,

    // Outbound QoS 1/2 delivery to this subscriber: ids allocated in *this*
    // connection's space, pending until the client's PUBACK (QoS 1) or
    // PUBREC then PUBCOMP (QoS 2). Guarded by `tx_lock`. A persistent
    // session keeps its own (`Session.inflight`) instead.
    next_packet_id: u16 = 1,
    pending: [max_in_flight]Outbound = undefined,
    pending_len: usize = 0,

    /// Inbound QoS 2 ids this client has published and the broker has
    /// PUBRECed, until its PUBREL (spec 4.3.3): a PUBLISH that repeats one
    /// is the same message again and is not routed twice. Owner thread only.
    /// A persistent session keeps them in `Session.inbound_qos2` instead,
    /// because a client that reconnects may resend either packet.
    inbound_qos2: [max_in_flight]u16 = undefined,
    inbound_len: usize = 0,

    /// This connection's own subscription filters (owned strings). Gives the
    /// per-connection subscription count and the list to drop on teardown;
    /// the trie index references these connections by pointer + granted QoS.
    subs: std.ArrayListUnmanaged([]u8) = .empty,

    /// The Will registered at CONNECT (spec 3.1.2.5), owned copies — the
    /// decoded slices point into `rx_buf`, which the next packet overwrites.
    /// Null means either none was registered or a clean DISCONNECT has already
    /// discarded it (spec 3.14.4), which is exactly the test for "did this
    /// connection end gracefully".
    will_topic: ?[]u8 = null,
    will_payload: ?[]u8 = null,
    will_qos: QoS = .at_most_once,
    will_retain: bool = false,
    /// 5.0: the Will's forwardable properties, as property entries (owned),
    /// its Message Expiry Interval and its Will Delay Interval (3.1.3.2).
    will_props: ?[]u8 = null,
    will_expiry_s: ?u32 = null,
    will_delay_s: u32 = 0,

    /// The protocol version of the CONNECT (3.1.1 until one arrives).
    version: packet.Version = .v3_1_1,
    /// 5.0 limits the client announced in its CONNECT: QoS 1/2 deliveries it
    /// takes unacknowledged (4.9), the largest packet it takes (3.1.2-24).
    client_receive_maximum: u16 = std.math.maxInt(u16),
    client_max_packet: u32 = std.math.maxInt(u32),
    /// 5.0 Session Expiry Interval in force (CONNECT, then DISCONNECT).
    session_expiry_s: u32 = 0,
    /// 5.0 inbound Topic Aliases (owned topics), `Config.topic_alias_maximum`
    /// long once the first is set; never carried to another connection.
    aliases: []?[]u8 = &.{},
    /// 5.0 outbound Topic Aliases this broker assigned on this connection
    /// (owned topics; alias = index + 1), at most `out_alias_max` long.
    /// Guarded by `tx_lock`.
    out_aliases: std.ArrayListUnmanaged([]u8) = .empty,
    out_alias_max: u16 = 0,
    /// 5.0: why the broker is ending the connection, for the DISCONNECT
    /// `process` sends when a handler fails with a violation.
    close_reason: ?packet.ReasonCode = null,
    /// 5.0 Request Problem Information of the CONNECT (3.1.2.11.7): false =
    /// no Reason String on anything but CONNACK and DISCONNECT.
    problem_info: bool = true,
    /// The broker's traffic counters (`$SYS`); set by `accept`.
    stats: ?*Stats = null,
    /// 5.0 extended authentication: where the exchange is, the method (owned),
    /// the CONNECT waiting for it to finish (owned raw bytes), the server's
    /// final Authentication Data for CONNACK (owned), whether it succeeded,
    /// and the hook's state slot (`ExtAuthRequest.state`).
    auth_state: AuthState = .none,
    auth_method: ?[]u8 = null,
    auth_connect: ?[]u8 = null,
    auth_final: ?[]u8 = null,
    ext_done: bool = false,
    /// The username came from the hook (`ExtAuthResult.success_as`).
    principal_set: bool = false,
    ext_state: [8]u64 = @splat(0),
    /// Clean-session connections only: QoS 1/2 messages that found the
    /// client's window (`client_receive_maximum`, `max_in_flight`) full, in
    /// arrival order, until acknowledgements free it (`pumpConnQueue`). An
    /// unregistered `Session` used purely as a bounded queue (its caps are
    /// `Config.max_queued_messages` / `max_queued_bytes`, overflow counts in
    /// `queueDrops`); made at the first overflow, freed with the connection.
    /// Guarded by `tx_lock`.
    eq: ?*Session = null,

    /// Fan-out liveness (FIX A). Incremented under `Broker.mutex` by a fan-out
    /// reader that is about to write to this connection, decremented lock-free
    /// when the write completes. `remove()` unlinks the connection under the
    /// global lock (so no new reference can be taken) then spins on this until
    /// it drains before freeing — no write ever lands on freed memory.
    refs: std.atomic.Value(u32) = .init(0),

    /// The persistent session this connection carries (CONNECT with clean
    /// session 0), or null for a clean session. Set once, in `handleConnect`,
    /// and held — with a reference — until the connection is freed, even
    /// after a take-over has moved the session on: `Session.conn` says which
    /// connection the session is currently delivering to, this does not.
    session: ?*Session = null,

    pub const State = enum { awaiting_connect, connected, disconnected };
    pub const AuthState = enum { none, connecting, reauth };

    pub fn clientId(c: *const Connection) []const u8 {
        return c.client_id_buf[0..c.client_id_len];
    }

    /// The authenticated username threaded onto the connection (FIX D), or
    /// null when the client sent none (or it was too long to retain).
    pub fn usernameOpt(c: *const Connection) ?[]const u8 {
        return if (c.has_username) c.username_buf[0..c.username_len] else null;
    }

    /// The keep-alive this client asked for, in seconds. 0 disables the
    /// mechanism (spec 3.1.2.10).
    ///
    /// For a bridge this is not a curiosity: a session that mirrors a client
    /// onward should ask its own upstream for the same interval, or the two
    /// halves of one logical connection time out on different schedules.
    pub fn keepAlive(c: *const Connection) u16 {
        return c.keep_alive_s;
    }

    /// The Will this connection registered, or null — either none was sent, or
    /// a clean DISCONNECT has already discarded it (spec 3.14.4), which is
    /// exactly the test for "did this connection end gracefully".
    ///
    /// ⛔ The slices are the broker's owned copies and live only as long as the
    /// connection does. A bridge that replays a Will onto its own upstream must
    /// copy them, because `remove` frees them — and a mirror that omits the
    /// Will leaves the far side believing the client is online for ever, which
    /// is the whole reason this is reachable at all.
    pub fn willOpt(c: *const Connection) ?packet.Will {
        const t = c.will_topic orelse return null;
        return .{
            .topic = t,
            .message = c.will_payload orelse &.{},
            .qos = c.will_qos,
            .retain = c.will_retain,
        };
    }

    fn setClientId(c: *Connection, id: []const u8) error{ClientIdTooLong}!void {
        if (id.len > c.client_id_buf.len) return error.ClientIdTooLong;
        @memcpy(c.client_id_buf[0..id.len], id);
        c.client_id_len = id.len;
    }

    /// Raw write — assumes `tx_lock` is held (fan-out / SUBACK-retained path).
    ///
    /// Widened explicitly (not `catch return error.TransportFailed`) so a
    /// variant added to `TransportError` cannot silently arrive here as
    /// something else — which is exactly how a canceled write used to come
    /// out indistinguishable from the peer having actually failed.
    fn write(c: *Connection, bytes: []const u8) Error!void {
        c.transport.write(bytes) catch |e| return switch (e) {
            error.TransportFailed => error.TransportFailed,
            error.Canceled => error.Canceled,
        };
        // Every write is one whole packet, so this is the one place the
        // `$SYS` "sent" counters are kept (publishes also count at their
        // sites, see `Stats.publish_sent`).
        if (c.stats) |st| {
            _ = st.bytes_sent.fetchAdd(bytes.len, .monotonic);
            _ = st.messages_sent.fetchAdd(1, .monotonic);
        }
    }

    /// Take `tx_lock` for a standalone control-packet write (CONNACK / PUBACK /
    /// UNSUBACK / PINGRESP), serializing it against concurrent fan-out writes.
    fn lockedWrite(c: *Connection, bytes: []const u8) Error!void {
        c.tx_lock.lock();
        defer c.tx_lock.unlock();
        return c.write(bytes);
    }

    fn compact(c: *Connection) void {
        if (c.rx_consumed == 0) return;
        if (c.rx_consumed >= c.rx_len) {
            c.rx_len = 0;
            c.rx_consumed = 0;
            return;
        }
        const remaining = c.rx_len - c.rx_consumed;
        std.mem.copyForwards(u8, c.rx_buf[0..remaining], c.rx_buf[c.rx_consumed..c.rx_len]);
        c.rx_len = remaining;
        c.rx_consumed = 0;
    }

    /// Allocate the next free nonzero outbound packet id (wraps 65535 → 1,
    /// skips ids still in flight), waiting in `phase`; null when the pool is
    /// exhausted. Caller holds `tx_lock`.
    fn allocPacketId(c: *Connection, phase: Outbound.Phase) ?u16 {
        if (c.pending_len >= c.pending.len) return null;
        var attempts: u32 = 0;
        while (attempts < std.math.maxInt(u16)) : (attempts += 1) {
            const id = c.next_packet_id;
            c.next_packet_id = if (c.next_packet_id == std.math.maxInt(u16)) 1 else c.next_packet_id + 1;
            if (c.pendingIndex(id) == null) {
                c.pending[c.pending_len] = .{ .id = id, .phase = phase };
                c.pending_len += 1;
                return id;
            }
        }
        return null;
    }

    fn pendingIndex(c: *const Connection, id: u16) ?usize {
        for (c.pending[0..c.pending_len], 0..) |o, i| if (o.id == id) return i;
        return null;
    }

    /// The phase outbound `id` waits in, or null when it is not pending.
    fn pendingPhase(c: *const Connection, id: u16) ?Outbound.Phase {
        const i = c.pendingIndex(id) orelse return null;
        return c.pending[i].phase;
    }

    fn removePending(c: *Connection, id: u16) void {
        if (c.pendingIndex(id)) |i| {
            c.pending_len -= 1;
            c.pending[i] = c.pending[c.pending_len];
        }
    }

    fn hasInbound(c: *const Connection, id: u16) bool {
        return std.mem.findScalar(u16, c.inbound_qos2[0..c.inbound_len], id) != null;
    }

    fn removeInbound(c: *Connection, id: u16) bool {
        const i = std.mem.findScalar(u16, c.inbound_qos2[0..c.inbound_len], id) orelse return false;
        c.inbound_len -= 1;
        c.inbound_qos2[i] = c.inbound_qos2[c.inbound_len];
        return true;
    }
};

/// The broker's traffic counters, for `$SYS`. `usize` for the reason given on
/// `Broker.fanout_truncations`: a 32-bit target has no 64-bit atomic
/// read-modify-write, so the byte counters wrap at 4 GiB there.
const Stats = struct {
    bytes_received: std.atomic.Value(usize) = .init(0),
    bytes_sent: std.atomic.Value(usize) = .init(0),
    /// Packets of any type.
    messages_received: std.atomic.Value(usize) = .init(0),
    messages_sent: std.atomic.Value(usize) = .init(0),
    publish_received: std.atomic.Value(usize) = .init(0),
    publish_sent: std.atomic.Value(usize) = .init(0),
    /// PUBLISHes dropped for a subscriber for want of room — the same count as
    /// `Broker.queueDrops` (every drop goes through `countQueueDrop`).
    publish_dropped: std.atomic.Value(usize) = .init(0),
    /// Transports `accept`ed (`$SYS/broker/load/sockets/...`).
    sockets_opened: std.atomic.Value(usize) = .init(0),
    /// CONNECT packets received (`$SYS/broker/load/connections/...`).
    connects_received: std.atomic.Value(usize) = .init(0),
};

/// The `$SYS/broker/load/...` moving averages (mosquitto(8)): per metric, the
/// count at the previous `publishSys` and the exponentially weighted rate per
/// minute over 1, 5 and 15 minutes.
const SysLoad = struct {
    pub const metrics = 9;
    prev: [metrics]u64 = @splat(0),
    avg: [metrics][3]f64 = @splat(.{ 0, 0, 0 }),
    prev_ms: ?i64 = null,
};

/// One outbound QoS 1/2 delivery waiting for the client.
const Outbound = struct {
    id: u16,
    phase: Phase,

    const Phase = enum {
        /// QoS 1: PUBLISH sent, PUBACK next.
        puback,
        /// QoS 2: PUBLISH sent, PUBREC next.
        pubrec,
        /// QoS 2: PUBREL sent, PUBCOMP next.
        pubcomp,
    };
};

// ── persistent sessions (spec 3.1.2.4) ──────────────────────────────────────

/// One QoS 1 or 2 message held for a persistent session: queued while it
/// waits for a delivery window, then in flight until its PUBACK (QoS 1) or
/// PUBCOMP (QoS 2). 5.0 Subscription Identifiers (u32, native order — first,
/// so they are aligned), topic, payload and 5.0 forwardable properties (as
/// property entries) share one owned allocation, in that order.
const Message = struct {
    bytes: []align(4) u8,
    topic_len: usize,
    payload_len: usize = 0,
    props_len: usize = 0,
    ids_len: usize = 0,
    /// Caller clock (ms) past which it is not sent (5.0 Message Expiry).
    expires_at: ?i64 = null,
    retain: bool,
    qos: QoS = .at_least_once,
    /// Packet id in the session's id space; 0 while queued.
    id: u16 = 0,
    /// QoS 2: the client's PUBREC arrived and PUBREL went out, so a resume
    /// resends the PUBREL, never the PUBLISH (spec 4.3.3-6, 4.4).
    released: bool = false,
    /// In flight but not yet sent on the session's current connection: a
    /// resume marks every in-flight message so, and `pumpLocked` resends them
    /// in order as the client's Receive Maximum allows.
    resend: bool = false,

    fn ids(m: Message) []const u32 {
        return std.mem.bytesAsSlice(u32, m.bytes[0 .. m.ids_len * 4]);
    }

    fn topicName(m: Message) []const u8 {
        return m.bytes[m.ids_len * 4 ..][0..m.topic_len];
    }

    fn payload(m: Message) []const u8 {
        return m.bytes[m.ids_len * 4 + m.topic_len ..][0..m.payload_len];
    }

    fn props(m: Message) []const u8 {
        return m.bytes[m.ids_len * 4 + m.topic_len + m.payload_len ..][0..m.props_len];
    }

    fn outgoing(m: Message) Outgoing {
        // Validated when it was stored; a block that does not decode cannot
        // occur, and would only lose the properties.
        const p = packet.decodePropertyEntries(m.props(), .publish) catch packet.Properties{};
        return .{ .topic = m.topicName(), .payload = m.payload(), .props = p, .expires_at = m.expires_at, .retain = m.retain };
    }
};

/// The state a CONNECT with clean session 0 asks the Server to keep across
/// connections (spec 3.1.2.4): the subscriptions, QoS 1 messages published
/// while the client was away, and QoS 1 messages sent but not acknowledged.
///
/// ⭐ The session, not the connection, owns the subscriptions — so they stay in
/// the index while no connection exists, and a message that matches them is
/// queued instead of lost. Every QoS 1 delivery to a persistent session goes
/// through the queue, online or not: whichever thread holds the connection's
/// `tx_lock` moves messages from the queue into flight (`pumpLocked`), so a
/// connection that goes away between a fan-out's snapshot and its write
/// leaves the message queued rather than dropped.
///
/// Locks, outermost first: `Connection.tx_lock` → `Broker.mutex` →
/// `Session.lock`. `lock` is innermost and is never held across a socket
/// write — a message is encoded under it, and written after it is released.
pub const Session = struct {
    client_id_buf: [max_client_id]u8 = undefined,
    client_id_len: usize = 0,
    /// The username of the connection that created the session (null =
    /// none given). Only a CONNECT with the same username may resume it,
    /// take over its live connection, or discard it — see `handleConnect`.
    owner_buf: [max_username]u8 = undefined,
    owner_len: usize = 0,
    has_owner: bool = false,

    // Guarded by `Broker.mutex`.
    /// Owned filter strings; the index references this session by pointer.
    subs: std.ArrayListUnmanaged([]u8) = .empty,
    /// Caller clock (ms) of the last packet of the connection that parked
    /// this session — what `Broker.expireSessions` measures from.
    offline_since_ms: i64 = 0,
    /// Still in `Broker.sessions`. Cleared when the session is discarded; it
    /// is freed when the last reference goes.
    registered: bool = true,

    /// One for the registry, one per connection that carries it, one per
    /// fan-out that is about to pump it. Freed by whoever drops the last.
    refs: std.atomic.Value(u32) = .init(1),

    lock: Mutex = .{},
    // Guarded by `lock` (and `conn` is written with `Broker.mutex` held too).
    /// The connection now delivering, or null while offline.
    conn: ?*Connection = null,
    /// Oldest first; `queue_head` is the next to send.
    queue: std.ArrayListUnmanaged(Message) = .empty,
    queue_head: usize = 0,
    queued_bytes: usize = 0,
    /// The broker-wide sum of every session's `queued_bytes`
    /// (`Config.max_queued_bytes_total`); set where the session is made.
    total_queued: ?*std.atomic.Value(usize) = null,
    /// At most `max_in_flight`; capacity reserved when the session is made,
    /// so moving a message into flight cannot fail.
    inflight: std.ArrayListUnmanaged(Message) = .empty,
    next_packet_id: u16 = 1,
    /// Inbound QoS 2 ids PUBRECed and not yet PUBRELed — session state
    /// (spec 4.1), so a client that reconnects and resends the PUBLISH does
    /// not have it routed twice. At most `max_in_flight`, capacity reserved.
    inbound_qos2: std.ArrayListUnmanaged(u16) = .empty,
    /// Messages this session lost to its queue limits (or to memory) — the
    /// per-session share of `Broker.queueDrops`.
    drops: u64 = 0,
    /// 5.0 Session Expiry Interval, seconds (0xFFFFFFFF = never); null for a
    /// 3.1.1 session, which `Config.session_expiry_ms` alone governs.
    /// Guarded by `Broker.mutex`.
    expiry_s: ?u32 = null,

    pub fn clientId(s: *const Session) []const u8 {
        return s.client_id_buf[0..s.client_id_len];
    }

    pub fn ownerOpt(x: *const Session) ?[]const u8 {
        return if (x.has_owner) x.owner_buf[0..x.owner_len] else null;
    }

    fn setOwner(x: *Session, username: ?[]const u8) void {
        const u = username orelse return;
        @memcpy(x.owner_buf[0..u.len], u);
        x.owner_len = u.len;
        x.has_owner = true;
    }

    /// Caller holds `lock`.
    fn subBytes(s: *Session, n: usize) void {
        s.queued_bytes -= n;
        if (s.total_queued) |t| _ = t.fetchSub(n, .monotonic);
    }

    /// Reserve `n` bytes against the broker-wide cap (`cap` 0 = none) and add
    /// them to this session. False: the cap would be crossed. Caller holds `lock`.
    fn addBytes(s: *Session, n: usize, cap: usize) bool {
        if (s.total_queued) |t| {
            if (cap != 0) {
                var cur = t.load(.monotonic);
                while (true) {
                    if (cur +| n > cap) return false;
                    cur = t.cmpxchgWeak(cur, cur + n, .monotonic, .monotonic) orelse break;
                }
            } else _ = t.fetchAdd(n, .monotonic);
        }
        s.queued_bytes += n;
        return true;
    }

    /// Undo an `addBytes` whose message was not kept. Caller holds `lock`.
    fn undoBytes(s: *Session, n: usize) void {
        s.subBytes(n);
    }

    fn queuedLen(s: *const Session) usize {
        return s.queue.items.len - s.queue_head;
    }

    /// Caller holds `lock`.
    fn popQueue(s: *Session) ?Message {
        if (s.queue_head >= s.queue.items.len) return null;
        const m = s.queue.items[s.queue_head];
        s.queue_head += 1;
        s.subBytes(m.bytes.len);
        if (s.queue_head == s.queue.items.len) {
            s.queue.clearRetainingCapacity();
            s.queue_head = 0;
        } else if (s.queue_head >= 64 and s.queue_head * 2 >= s.queue.items.len) {
            const rest = s.queue.items.len - s.queue_head;
            std.mem.copyForwards(Message, s.queue.items[0..rest], s.queue.items[s.queue_head..]);
            s.queue.items.len = rest;
            s.queue_head = 0;
        }
        return m;
    }

    /// Next id not in flight (wraps 65535 → 1). Caller holds `lock` and has
    /// checked that the window has room, so one is always free.
    fn allocId(s: *Session) u16 {
        while (true) {
            const id = s.next_packet_id;
            s.next_packet_id = if (id == std.math.maxInt(u16)) 1 else id + 1;
            for (s.inflight.items) |m| {
                if (m.id == id) break;
            } else return id;
        }
    }
};

// ── subscription index: a topic-filter trie (FIX A) ─────────────────────────
// Replaces the old flat O(total-subscriptions) scan per PUBLISH. Filters are
// split on '/'; a literal level is an exact child, '+' a dedicated single-level
// wildcard child, and '#' (only ever the last level, enforced by
// `topic.validateFilter`) attaches to the *current* node's `hash_subs` so it
// also matches that node's own level (spec 4.7.1-2). Matching a published topic
// visits only nodes along the topic's path (bounded by the trie height), never
// the whole subscription set. The `$`-topic exclusion (a leading-wildcard
// filter never matches a `$`-prefixed topic, spec 4.7.2-1) is honored at the
// root by skipping `plus` / `hash_subs` there — exactly `topic.matches`'s rule.

/// Who holds a subscription: a clean-session connection, or a persistent
/// session (which outlives its connections, so its filters must not point at
/// one).
const Owner = union(enum) {
    conn: *Connection,
    session: *Session,

    fn eql(a: Owner, b: Owner) bool {
        return switch (a) {
            .conn => |c| b == .conn and b.conn == c,
            .session => |x| b == .session and b.session == x,
        };
    }
};

/// `Owner` as a hash key: the owner's address and which kind it is.
const OwnerKey = struct {
    addr: usize,
    is_conn: bool,

    fn of(o: Owner) OwnerKey {
        return switch (o) {
            .conn => |c| .{ .addr = @intFromPtr(c), .is_conn = true },
            .session => |x| .{ .addr = @intFromPtr(x), .is_conn = false },
        };
    }
};

/// A subscriber reference stored in the trie (the filter string is implicit in
/// the path and owned by the connection or session).
const SubRef = struct {
    owner: Owner,
    qos: QoS,
    /// 5.0 subscription options (3.8.3.1); 3.1.1 subscriptions keep the
    /// defaults, which are what 3.1.1 means.
    no_local: bool = false,
    retain_as_published: bool = false,
    /// 5.0 Subscription Identifier, 0 = none.
    sub_id: u32 = 0,
};

/// One Shared Subscription (5.0 spec 4.8.2), `$share/{ShareName}/{filter}`:
/// each matching message goes to ONE member, round-robin, a member that can
/// take it now first. Kept beside the subscription trie: the groups sit in a
/// trie of their own (`GroupIndex`, by their `{filter}`), found by the topic
/// walk of a PUBLISH, and by name in a hash map for SUBSCRIBE/UNSUBSCRIBE.
const Shared = struct {
    /// The filter as subscribed, `$share/...` (owned) — what an owner's filter
    /// list holds and what UNSUBSCRIBE names.
    full: []u8,
    /// `{filter}`: the part matched against topics (a slice of `full`).
    filter: []const u8,
    members: std.ArrayListUnmanaged(SubRef) = .empty,
    /// Where the round-robin looks first next time.
    next: usize = 0,
    /// Its slot in `Broker.shared` (kept up to date by `dropShared`).
    pos: usize = 0,
};

/// The `{filter}` of a Shared Subscription filter, or null when `f` is an
/// ordinary one; `error.Invalid` when it starts `$share/` but is not one
/// (4.8.2-1/2: a ShareName of one or more characters without `/`, `+`, `#`,
/// then `/` and a valid filter).
fn splitShared(f: []const u8) error{Invalid}!?[]const u8 {
    const prefix = "$share/";
    if (!std.mem.startsWith(u8, f, prefix)) return null;
    const rest = f[prefix.len..];
    const slash = std.mem.findScalar(u8, rest, '/') orelse return error.Invalid;
    const name = rest[0..slash];
    if (name.len == 0 or std.mem.findAny(u8, name, "+#") != null) return error.Invalid;
    const inner = rest[slash + 1 ..];
    topic.validateFilter(inner) catch return error.Invalid;
    return inner;
}

/// A 5.0 Will waiting out its Will Delay Interval (3.1.3.2) after its
/// connection ended: published by `Broker.publishDueWills` once due, or when
/// its session ends first; dropped if the client connects again before.
const DelayedWill = struct {
    client_id: []u8,
    topic: []const u8,
    payload: []const u8,
    props: []const u8,
    qos: QoS,
    retain: bool,
    expiry_s: ?u32,
    due_ms: i64,
};

/// Every map keyed by a client's topic levels or filters here is an array hash
/// map: they are subscribed and unsubscribed for as long as the broker runs,
/// and `swapRemove` leaves no tombstone, where `std.HashMap`'s fill the table
/// until every miss walks all of it.
const Node = struct {
    children: std.ArrayHashMapUnmanaged([]const u8, *Node, keyedhash.StringArrayContext, true) = .empty,
    plus: ?*Node = null,
    /// Filters that terminate exactly here (no trailing '#').
    subs: std.ArrayListUnmanaged(SubRef) = .empty,
    /// Filters of the form `<path-to-here>/#` (or bare `#` at the root).
    hash_subs: std.ArrayListUnmanaged(SubRef) = .empty,

    fn isEmpty(n: *const Node) bool {
        return n.children.count() == 0 and n.plus == null and
            n.subs.items.len == 0 and n.hash_subs.items.len == 0;
    }
};

const Index = struct {
    root: Node = .{},
    /// Key of every node's `children`: clients choose the level names. The
    /// owner sets it before the first `add`.
    ctx: keyedhash.StringArrayContext = .{ .key = .{ .bytes = @splat(0) } },
    /// Live non-root trie nodes (`Config.max_subscription_nodes`).
    nodes: usize = 0,

    /// How many nodes `add(filter)` would create: the levels of `filter`
    /// (up to a trailing `#`, which lives in its parent) that are not in the
    /// trie yet. Read-only.
    fn missingNodes(idx: *const Index, filter: []const u8) usize {
        var node: ?*const Node = &idx.root;
        var missing: usize = 0;
        var it = std.mem.splitScalar(u8, filter, '/');
        while (it.next()) |level| {
            if (std.mem.eql(u8, level, "#")) break;
            if (node) |n| {
                node = if (std.mem.eql(u8, level, "+")) n.plus else n.children.getContext(level, idx.ctx);
                if (node == null) missing += 1;
            } else missing += 1;
        }
        return missing;
    }

    fn deinit(idx: *Index, alloc: std.mem.Allocator) void {
        freeNode(alloc, &idx.root, true);
    }

    fn freeNode(alloc: std.mem.Allocator, node: *Node, is_root: bool) void {
        for (node.children.keys(), node.children.values()) |key, child| {
            freeNode(alloc, child, false);
            alloc.free(key);
        }
        node.children.deinit(alloc);
        if (node.plus) |p| freeNode(alloc, p, false);
        node.subs.deinit(alloc);
        node.hash_subs.deinit(alloc);
        if (!is_root) alloc.destroy(node);
    }

    /// Register `ref` under `filter`. Creates trie nodes as needed.
    fn add(idx: *Index, alloc: std.mem.Allocator, filter: []const u8, ref: SubRef) Error!void {
        var node = &idx.root;
        var it = std.mem.splitScalar(u8, filter, '/');
        while (it.next()) |level| {
            if (std.mem.eql(u8, level, "#")) {
                try node.hash_subs.append(alloc, ref);
                return;
            }
            if (std.mem.eql(u8, level, "+")) {
                if (node.plus == null) {
                    const child = try alloc.create(Node);
                    child.* = .{};
                    node.plus = child;
                    idx.nodes += 1;
                }
                node = node.plus.?;
            } else if (node.children.getContext(level, idx.ctx)) |child| {
                node = child;
            } else {
                const key = try alloc.dupe(u8, level);
                errdefer alloc.free(key);
                const child = try alloc.create(Node);
                errdefer alloc.destroy(child);
                child.* = .{};
                try node.children.putContext(alloc, key, child, idx.ctx);
                idx.nodes += 1;
                node = child;
            }
        }
        try node.subs.append(alloc, ref);
    }

    /// Replace an existing `(ref.owner, filter)` subscription — its granted
    /// QoS and options (re-subscribe, 3.8.4-3).
    fn update(idx: *Index, filter: []const u8, ref: SubRef) void {
        var node = &idx.root;
        var it = std.mem.splitScalar(u8, filter, '/');
        while (it.next()) |level| {
            if (std.mem.eql(u8, level, "#")) return setRefIn(&node.hash_subs, ref);
            if (std.mem.eql(u8, level, "+")) {
                node = node.plus orelse return;
            } else {
                node = node.children.getContext(level, idx.ctx) orelse return;
            }
        }
        setRefIn(&node.subs, ref);
    }

    /// The subscription `(owner, filter)`, or null when it is not there.
    fn refOf(idx: *Index, filter: []const u8, owner: Owner) ?SubRef {
        var node = &idx.root;
        var it = std.mem.splitScalar(u8, filter, '/');
        const list = while (it.next()) |level| {
            if (std.mem.eql(u8, level, "#")) break &node.hash_subs;
            if (std.mem.eql(u8, level, "+")) {
                node = node.plus orelse return null;
            } else {
                node = node.children.getContext(level, idx.ctx) orelse return null;
            }
        } else &node.subs;
        for (list.items) |r| if (r.owner.eql(owner)) return r;
        return null;
    }

    fn setRefIn(list: *std.ArrayListUnmanaged(SubRef), ref: SubRef) void {
        for (list.items) |*r| {
            if (r.owner.eql(ref.owner)) {
                r.* = ref;
                return;
            }
        }
    }

    fn removeRefFrom(list: *std.ArrayListUnmanaged(SubRef), owner: Owner) void {
        for (list.items, 0..) |r, i| {
            if (r.owner.eql(owner)) {
                _ = list.swapRemove(i);
                return;
            }
        }
    }

    /// Remove `(owner, filter)` and prune any nodes left empty.
    fn removeFilter(idx: *Index, alloc: std.mem.Allocator, filter: []const u8, owner: Owner) void {
        var levels: [max_filter_levels][]const u8 = undefined;
        var n: usize = 0;
        var it = std.mem.splitScalar(u8, filter, '/');
        while (it.next()) |level| {
            if (n >= max_filter_levels) return; // never registered (rejected at add)
            levels[n] = level;
            n += 1;
        }
        _ = removeRec(alloc, idx.ctx, &idx.nodes, &idx.root, levels[0..n], owner);
    }

    /// Returns whether `node` became empty (and was pruned by the caller).
    fn removeRec(alloc: std.mem.Allocator, ctx: keyedhash.StringArrayContext, nodes: *usize, node: *Node, levels: [][]const u8, owner: Owner) bool {
        if (levels.len == 0) {
            removeRefFrom(&node.subs, owner);
            return node.isEmpty();
        }
        const head = levels[0];
        if (std.mem.eql(u8, head, "#")) {
            removeRefFrom(&node.hash_subs, owner);
            return node.isEmpty();
        }
        if (std.mem.eql(u8, head, "+")) {
            if (node.plus) |p| {
                if (removeRec(alloc, ctx, nodes, p, levels[1..], owner)) {
                    nodes.* -= 1; // pruned only when empty: exactly this node
                    freeNode(alloc, p, false);
                    node.plus = null;
                }
            }
            return node.isEmpty();
        }
        if (node.children.getEntryContext(head, ctx)) |e| {
            const child = e.value_ptr.*;
            const key = e.key_ptr.*;
            if (removeRec(alloc, ctx, nodes, child, levels[1..], owner)) {
                nodes.* -= 1; // pruned only when empty: exactly this node
                _ = node.children.swapRemoveContext(head, ctx);
                alloc.free(key);
                freeNode(alloc, child, false);
            }
        }
        return node.isEmpty();
    }

    /// Collect every `(owner, qos)` whose filter matches `topic_name` into
    /// `out`, up to `max` matches. Duplicates (an owner matching via several
    /// overlapping filters) are collapsed later by the caller. Returns `true`
    /// when the walk was cut short at `max` — the per-PUBLISH fan-out envelope
    /// (bounds the work one publish can trigger); once hit, no further trie work
    /// is done.
    fn collect(idx: *Index, alloc: std.mem.Allocator, topic_name: []const u8, out: *std.ArrayListUnmanaged(SubRef), max: usize) Error!bool {
        const dollar = topic_name.len > 0 and topic_name[0] == '$';
        var capped = false;
        try collectRec(alloc, idx.ctx, &idx.root, topic_name, true, dollar, out, max, &capped);
        return capped;
    }

    fn collectRec(
        alloc: std.mem.Allocator,
        ctx: keyedhash.StringArrayContext,
        node: *Node,
        rest: ?[]const u8,
        is_root: bool,
        dollar: bool,
        out: *std.ArrayListUnmanaged(SubRef),
        max: usize,
        capped: *bool,
    ) Error!void {
        // Envelope reached: stop all further match work (every recursive call
        // early-returns from here, so the remaining walk is O(1) per node).
        if (out.items.len >= max) {
            capped.* = true;
            return;
        }
        // '#' at this node matches zero-or-more remaining levels — except a
        // leading wildcard against a '$'-topic.
        if (!(is_root and dollar)) try appendAll(alloc, out, &node.hash_subs, max, capped);

        const cur = rest orelse {
            // Topic fully consumed → exact terminal subs at this node match.
            try appendAll(alloc, out, &node.subs, max, capped);
            return;
        };
        const slash = std.mem.findScalar(u8, cur, '/');
        const head = cur[0 .. slash orelse cur.len];
        const tail: ?[]const u8 = if (slash) |s| cur[s + 1 ..] else null;

        if (node.children.getContext(head, ctx)) |child|
            try collectRec(alloc, ctx, child, tail, false, dollar, out, max, capped);
        if (!(is_root and dollar)) {
            if (node.plus) |p| try collectRec(alloc, ctx, p, tail, false, dollar, out, max, capped);
        }
    }

    fn appendAll(alloc: std.mem.Allocator, out: *std.ArrayListUnmanaged(SubRef), list: *std.ArrayListUnmanaged(SubRef), max: usize, capped: *bool) Error!void {
        for (list.items) |r| {
            if (out.items.len >= max) {
                capped.* = true;
                return;
            }
            try out.append(alloc, r);
        }
    }
};

/// The Shared Subscription groups of a broker in a trie over their `{filter}`,
/// so a PUBLISH walks the levels of its topic instead of testing every group
/// (65536 distinct groups made each PUBLISH and SUBSCRIBE a linear scan under
/// the registry lock, review R-MQ-7). Same matching as `Index`: `+` and `#`,
/// and no leading wildcard against a `$` topic. Caller holds `mutex`.
const GroupIndex = struct {
    const GNode = struct {
        children: std.ArrayHashMapUnmanaged([]const u8, *GNode, keyedhash.StringArrayContext, true) = .empty,
        plus: ?*GNode = null,
        groups: std.ArrayListUnmanaged(*Shared) = .empty,
        hash_groups: std.ArrayListUnmanaged(*Shared) = .empty,

        fn isEmpty(n: *const GNode) bool {
            return n.children.count() == 0 and n.plus == null and n.groups.items.len == 0 and n.hash_groups.items.len == 0;
        }
    };

    root: GNode = .{},
    /// Key of every node's `children`: clients choose the level names. The
    /// owner sets it before the first `add`.
    ctx: keyedhash.StringArrayContext = .{ .key = .{ .bytes = @splat(0) } },

    fn deinit(idx: *GroupIndex, alloc: std.mem.Allocator) void {
        freeNode(alloc, &idx.root, true);
    }

    fn freeNode(alloc: std.mem.Allocator, node: *GNode, is_root: bool) void {
        for (node.children.keys(), node.children.values()) |key, child| {
            freeNode(alloc, child, false);
            alloc.free(key);
        }
        node.children.deinit(alloc);
        if (node.plus) |p| freeNode(alloc, p, false);
        node.groups.deinit(alloc);
        node.hash_groups.deinit(alloc);
        if (!is_root) alloc.destroy(node);
    }

    fn add(idx: *GroupIndex, alloc: std.mem.Allocator, filter: []const u8, g: *Shared) Error!void {
        var node = &idx.root;
        var it = std.mem.splitScalar(u8, filter, '/');
        while (it.next()) |level| {
            if (std.mem.eql(u8, level, "#")) return node.hash_groups.append(alloc, g);
            if (std.mem.eql(u8, level, "+")) {
                if (node.plus == null) {
                    const child = try alloc.create(GNode);
                    child.* = .{};
                    node.plus = child;
                }
                node = node.plus.?;
            } else if (node.children.getContext(level, idx.ctx)) |child| {
                node = child;
            } else {
                const key = try alloc.dupe(u8, level);
                errdefer alloc.free(key);
                const child = try alloc.create(GNode);
                errdefer alloc.destroy(child);
                child.* = .{};
                try node.children.putContext(alloc, key, child, idx.ctx);
                node = child;
            }
        }
        try node.groups.append(alloc, g);
    }

    fn remove(idx: *GroupIndex, alloc: std.mem.Allocator, filter: []const u8, g: *Shared) void {
        var levels: [max_filter_levels][]const u8 = undefined;
        var n: usize = 0;
        var it = std.mem.splitScalar(u8, filter, '/');
        while (it.next()) |level| {
            if (n >= max_filter_levels) return;
            levels[n] = level;
            n += 1;
        }
        _ = removeRec(alloc, idx.ctx, &idx.root, levels[0..n], g);
    }

    fn removeFrom(list: *std.ArrayListUnmanaged(*Shared), g: *Shared) void {
        if (std.mem.findScalar(*Shared, list.items, g)) |i| _ = list.swapRemove(i);
    }

    /// Whether `node` became empty (the caller prunes it).
    fn removeRec(alloc: std.mem.Allocator, ctx: keyedhash.StringArrayContext, node: *GNode, levels: [][]const u8, g: *Shared) bool {
        if (levels.len == 0) {
            removeFrom(&node.groups, g);
            return node.isEmpty();
        }
        const head = levels[0];
        if (std.mem.eql(u8, head, "#")) {
            removeFrom(&node.hash_groups, g);
            return node.isEmpty();
        }
        if (std.mem.eql(u8, head, "+")) {
            if (node.plus) |p| {
                if (removeRec(alloc, ctx, p, levels[1..], g)) {
                    freeNode(alloc, p, false);
                    node.plus = null;
                }
            }
            return node.isEmpty();
        }
        if (node.children.getEntryContext(head, ctx)) |e| {
            const child = e.value_ptr.*;
            const key = e.key_ptr.*;
            if (removeRec(alloc, ctx, child, levels[1..], g)) {
                _ = node.children.swapRemoveContext(head, ctx);
                alloc.free(key);
                freeNode(alloc, child, false);
            }
        }
        return node.isEmpty();
    }

    /// Every group whose filter matches `topic_name`, up to `max`; true when cut short.
    fn collect(idx: *GroupIndex, alloc: std.mem.Allocator, topic_name: []const u8, out: *std.ArrayListUnmanaged(*Shared), max: usize) Error!bool {
        const dollar = topic_name.len > 0 and topic_name[0] == '$';
        var capped = false;
        try collectRec(alloc, idx.ctx, &idx.root, topic_name, true, dollar, out, max, &capped);
        return capped;
    }

    fn appendAll(alloc: std.mem.Allocator, out: *std.ArrayListUnmanaged(*Shared), list: *std.ArrayListUnmanaged(*Shared), max: usize, capped: *bool) Error!void {
        for (list.items) |g| {
            if (out.items.len >= max) {
                capped.* = true;
                return;
            }
            try out.append(alloc, g);
        }
    }

    fn collectRec(alloc: std.mem.Allocator, ctx: keyedhash.StringArrayContext, node: *GNode, rest: ?[]const u8, is_root: bool, dollar: bool, out: *std.ArrayListUnmanaged(*Shared), max: usize, capped: *bool) Error!void {
        if (out.items.len >= max) {
            capped.* = true;
            return;
        }
        if (!(is_root and dollar)) try appendAll(alloc, out, &node.hash_groups, max, capped);
        const cur = rest orelse {
            try appendAll(alloc, out, &node.groups, max, capped);
            return;
        };
        const slash = std.mem.findScalar(u8, cur, '/');
        const head = cur[0 .. slash orelse cur.len];
        const tail: ?[]const u8 = if (slash) |sl| cur[sl + 1 ..] else null;
        if (node.children.getContext(head, ctx)) |child| try collectRec(alloc, ctx, child, tail, false, dollar, out, max, capped);
        if (!(is_root and dollar)) {
            if (node.plus) |p| try collectRec(alloc, ctx, p, tail, false, dollar, out, max, capped);
        }
    }
};

fn optEql(a: ?[]const u8, b: ?[]const u8) bool {
    if (a == null or b == null) return a == null and b == null;
    return std.mem.eql(u8, a.?, b.?);
}

// ── the broker ──────────────────────────────────────────────────────────────

/// One retained message: topic + payload copies the broker owns, plus the QoS
/// it was published at (delivery downgrades to the subscriber's grant).
const Retained = struct {
    topic: []u8,
    payload: []u8,
    qos: QoS,
    /// 5.0 forwardable properties as property entries (owned, maybe empty).
    props: []u8 = &.{},
    /// Caller clock (ms) past which it is gone (5.0 Message Expiry).
    expires_at: ?i64 = null,
    /// Caller clock (ms) it was stored at, for `Config.retain_expiry_interval_ms`.
    stored_ms: i64 = 0,

    fn bytes(r: Retained) usize {
        return r.topic.len + r.payload.len + r.props.len;
    }
};

// ── authentication / ACL hooks (FIX D) ──────────────────────────────────────
// Optional, default allow-all (backward compatible). Function pointers + an
// opaque context — a clean seam, no external deps. The authenticated identity
// (client id + username) is threaded onto the connection so the ACL hook sees
// it on every PUBLISH / SUBSCRIBE.

/// Result of the authentication hook. A deny maps to the CONNACK return code
/// the client is sent before the connection is closed.
pub const AuthDecision = enum { allow, deny_not_authorized, deny_bad_credentials };

/// What the authentication hook is given at CONNECT time.
pub const AuthRequest = struct {
    client_id: []const u8,
    username: ?[]const u8,
    password: ?[]const u8,
    /// The Will the CONNECT registers, if any — so an authentication policy
    /// can weigh it (refuse a retained Will, a large one, one from an
    /// account that should have none). `topic` is as sent, not yet
    /// validated, and points into the receive buffer: valid only for the
    /// call. Its topic is ACL-checked separately, after this hook allows
    /// the connection (see `Config.authorizeFn`). Defaulted so a request
    /// built by hand still compiles.
    will: ?WillInfo = null,
    /// The CONNECT's protocol version, and its 5.0 properties (User
    /// Properties among them; slices valid only for the call).
    version: packet.Version = .v3_1_1,
    properties: packet.Properties = .{},
};

/// What `AuthRequest.will` says about a CONNECT's Will.
pub const WillInfo = struct {
    topic: []const u8,
    qos: QoS,
    retain: bool,
    payload_len: usize,
};

/// Where an extended-authentication exchange is (5.0 4.12).
pub const ExtAuthPhase = enum {
    /// The CONNECT named an Authentication Method.
    connect,
    /// The client's AUTH (0x18) answering the server's challenge.
    continue_auth,
    /// A connected client's AUTH (0x19): authenticate again.
    reauth,
};

/// What `Config.extendedAuthFn` is given for each step of an extended
/// authentication exchange. Slices are valid only for the call.
pub const ExtAuthRequest = struct {
    phase: ExtAuthPhase,
    /// The Authentication Method (the same for every step of a connection).
    method: []const u8,
    /// The client's Authentication Data of this step, if it sent any.
    data: ?[]const u8,
    client_id: []const u8,
    username: ?[]const u8,
    /// 64 zeroed bytes (8-aligned) that belong to the connection, for the
    /// hook's state between steps: a nonce, a counter, a stage. They live in
    /// the connection and need no cleanup -- they vanish with it. A hook that
    /// needs more keeps its own table and cleans it up itself (the broker
    /// tells it nothing at connection end). ⚠ Do not key such a table by
    /// `client_id`: the peer chooses it, a second connection can reuse
    /// another's, and aborted exchanges leave entries behind. Key it by a
    /// random token kept in `state`, and expire entries.
    state: *[8]u64,
};

/// The hook's verdict on one step.
pub const ExtAuthResult = union(enum) {
    /// Authenticated. The optional data goes to the client (CONNACK
    /// Authentication Data at connect, AUTH 0x00 on re-authentication).
    success: ?[]const u8,
    /// Authenticated *as* `principal`: the broker adopts it as the
    /// connection's username (what `claimedByAnother`, session ownership,
    /// `authorizeFn` and `authenticateFn` see; at most `max_username` bytes,
    /// longer or empty is refused 0x87; a CONNECT username is then ignored).
    /// ⚠ A hook that authenticates by token (bearer, Kerberos, JWT -- the
    /// identity is in the Authentication Data, the CONNECT has no username)
    /// MUST return this: with plain `.success` such clients all have no
    /// username, and then any of them that knows another's client id resumes
    /// or takes over that client's session. On re-authentication the
    /// principal must equal the current one (else DISCONNECT 0x87).
    success_as: struct { principal: []const u8, data: ?[]const u8 = null },
    /// Send AUTH 0x18 with this data and wait for the client's AUTH.
    continue_auth: ?[]const u8,
    /// Refused: CONNACK 0x87 at connect, DISCONNECT 0x87 afterwards.
    deny,
    /// The hook does not support this Authentication Method: CONNACK /
    /// DISCONNECT 0x8C.
    unsupported_method,
};

/// The operation an ACL check authorizes.
pub const Operation = enum { publish, subscribe };

/// What the ACL hook is given per PUBLISH / SUBSCRIBE.
pub const AclRequest = struct {
    client_id: []const u8,
    username: ?[]const u8,
    topic: []const u8,
    operation: Operation,
    /// The PUBLISH's RETAIN flag; always false for a SUBSCRIBE. A retained
    /// message outlives its publisher and reaches every future subscriber, so
    /// "may publish here" and "may leave a value here" are different rights —
    /// e.g. a command topic that must never hold a stale command. mosquitto's
    /// ACL sees the same flag (`mosquitto_acl_msg.retain`). A denial is the
    /// ordinary ACL denial: dropped, still PUBACKed.
    retain: bool = false,
};

pub const Config = struct {
    /// Per-connection receive buffer size; bounds the largest packet the
    /// broker accepts from a client. The transmit buffer is this plus
    /// `tx_headroom` (FIX B).
    max_packet_size: usize = 8 * 1024,
    /// Hard cap on live connections; `accept` refuses (closes) past this.
    max_connections: usize = 1024,
    /// Hard cap on subscriptions across the whole broker; a new filter past
    /// this is refused with SUBACK 0x80 rather than growing unboundedly.
    /// Counts, not bytes: the filter strings they hold are bounded by this
    /// times `max_packet_size` (a filter is at most one packet), about three
    /// copies of each (connection/session list, trie key, group). The trie
    /// nodes are bounded separately by `max_subscription_nodes`.
    max_subscriptions_total: usize = 65536,
    /// Hard cap on the nodes of the subscription trie (one per distinct
    /// filter level; ~250 bytes each with its tables). `max_subscriptions_total`
    /// alone does not bound memory: a 128-level filter costs ~30 KB of nodes,
    /// not one packet's worth. A SUBSCRIBE whose filter would take the trie
    /// past this gets SUBACK 0x97 (5.0) / 0x80 (3.1.1); existing
    /// subscriptions are unaffected, and nodes freed by UNSUBSCRIBE or a
    /// session's end are uncounted. Default 1 << 20 (~250 MiB worst case).
    max_subscription_nodes: usize = 1 << 20,
    /// Hard cap on subscriptions held by one connection.
    max_subscriptions_per_conn: usize = 1024,
    /// Hard cap on distinct retained topics; a genuinely new topic past this
    /// is refused (existing retained topics may still be updated in place).
    max_retained: usize = 8192,
    /// Hard cap on the bytes (topic + payload) the retained store holds.
    /// `max_retained` counts topics only, so it bounded nothing once
    /// `max_packet_size` was raised: 8192 Wills of 60 KB took a hub from
    /// 2 MB to 494 MB RSS (ingest-consumer audit S1). Past the cap a new topic is
    /// refused, and an update that would cross it REMOVES the topic's old
    /// value rather than keep one its publisher has since replaced. Both
    /// count in `Broker.retainedRefusals()`, as does a topic refused by
    /// `max_retained`; the live fan-out happens either way. The default is
    /// `max_retained` × the default `max_packet_size`, so a broker at the
    /// default packet size is never bound by it.
    max_retained_store_bytes: usize = 64 << 20,
    /// Bounded idle window (ms) a connection is given to send its CONNECT
    /// before the accept loop drops it. Only consulted by `TcpServer`.
    connect_timeout_ms: u32 = 10_000,
    /// Per-PUBLISH fan-out envelope: the maximum number of subscription matches
    /// a single PUBLISH may gather from the index before the match walk is cut
    /// short. Bounds the work (and the delivery burst) one PUBLISH can trigger
    /// so a client with a pathological wildcard/overlap set can't amplify a
    /// single publish into unbounded fan-out. The default equals
    /// `max_subscriptions_total`, so ordinary pub/sub is never truncated; lower
    /// it to tighten the envelope. A truncated fan-out bumps
    /// `Broker.fanoutTruncations()`.
    ///
    /// ⚠ Read that default the other way too: the number of `SubRef`s
    /// `Index.collect` can gather is by construction at most the number of
    /// registered subscriptions, so **at the default this envelope can never
    /// bind** and provides no protection until an operator lowers it. And once
    /// lowered, the truncation is a deterministic first-match-wins trie walk,
    /// so a subscriber positioned early in the walk deterministically starves
    /// everyone after it.
    max_fanout_matches: usize = 65536,

    /// Envelope on the retained messages **one** SUBSCRIBE may pull, counted
    /// across every filter in the packet. MQTT 3.1.1 §3.8.4 requires re-sending
    /// retained messages on each subscribe, and nothing else bounded the walk:
    /// `registerSubscription` accepts an exact duplicate filter (correctly —
    /// §3.8.4-3 is a QoS update), so one 261-byte packet carrying `#` sixty-four
    /// times made the broker snapshot the whole retained store 64 times over,
    /// holding every copy at once and doing it inside the global lock. Measured
    /// on a quarter-full default store: 261 bytes in, **67 MB and 131 074
    /// PUBLISH packets out, 3 s of one core**, with the lock held throughout.
    /// The default admits one full pass over a `max_retained` store, so
    /// ordinary use is never truncated; a truncated walk bumps
    /// `Broker.retainedTruncations()`.
    max_retained_deliveries: usize = 8192,
    /// ⚠ The envelopes bound what a SUBSCRIBE *sends*, not what it *examines*:
    /// every filter in the packet (at most `max_filters_per_subscribe`, exact
    /// duplicates walked once) is matched against every retained topic, under
    /// the registry lock. Cost per SUBSCRIBE: filters x retained topics x
    /// match length, bounded by `max_retained` and `max_retained_store_bytes`.
    /// Byte envelope on the same walk — the count above does not bound
    /// payload size, and `max_retained` never did either. 16 MiB.
    max_retained_bytes: usize = 16 << 20,
    /// Bound on the retained octets that all SUBSCRIBEs together hold copied
    /// at one time. A SUBSCRIBE copies what it will send (up to
    /// `max_retained_bytes`) and keeps the copy until the last of it is
    /// written to its client, so a client that reads slowly keeps it for as
    /// long as each write still ends inside `write_timeout_ms`. Without this
    /// bound `max_connections` such clients held `max_connections` envelopes:
    /// about 16 GiB at the defaults, with no authentication. A walk that
    /// would pass the bound is truncated like one that passes its own
    /// envelope (`Broker.retainedTruncations()`); the client gets the rest by
    /// subscribing again. 64 MiB: four full envelopes at once. 0 = no bound.
    max_retained_in_flight_bytes: usize = 64 << 20,

    /// The highest QoS the broker takes and grants. A SUBSCRIBE asking for
    /// more is granted this; a PUBLISH above it is a protocol violation that
    /// closes the connection (3.1.1 has no way to say "not supported"
    /// otherwise; 5.0 announces the limit in CONNACK and answers a breach
    /// with DISCONNECT 0x9B). `Broker.publish` and `restoreSession` are held
    /// to it too. Default: everything MQTT has.
    maximum_qos: QoS = .exactly_once,

    /// Hard cap on persistent sessions (CONNECT with clean session 0), online
    /// or not. A new one past this is refused with CONNACK
    /// `server_unavailable`; resuming an existing one always succeeds.
    max_sessions: usize = 1024,
    /// Per session: QoS 1 and 2 messages kept waiting while the client is
    /// away or its delivery window (`max_in_flight`) is full. A message past either
    /// bound is dropped for that session and counted in `queueDrops`.
    /// mosquitto's default is the same 1000 messages.
    max_queued_messages: usize = 1000,
    /// Per session: the bytes (topic + payload) those messages may hold.
    max_queued_bytes: usize = 1 << 20,
    /// ⚠ Aggregate bound of the two queue limits: they are per session and per
    /// clean-session connection (its window queue), so the broker as a whole
    /// may hold up to `(max_sessions + max_connections) * max_queued_bytes`
    /// (about 2 GiB at the defaults) of messages for subscribers that do not
    /// acknowledge. Lower them (or `max_sessions` / `max_connections`) to fit
    /// the machine, or set `max_queued_bytes_total`.
    /// Broker-wide cap on the bytes (topic + payload) queued across every
    /// session and clean-session connection, 0 = none (the default and
    /// Mosquitto's behaviour: it has no such cap). The per-session limits above
    /// bound one subscriber; this bounds their sum, which at the defaults is
    /// `(max_sessions + max_connections) * max_queued_bytes`. A message past it
    /// is dropped for that subscriber and counted in `queueDrops`, as for the
    /// per-session limits.
    max_queued_bytes_total: usize = 0,
    /// Broker-wide cap on the bytes of subscription filters held, 0 = none
    /// (Mosquitto has none). `max_subscriptions_total` counts filters, and a
    /// filter is at most one packet: the bytes are bounded by that times
    /// `max_packet_size`, about three copies of each. A filter past this cap
    /// is refused like one past `max_subscriptions_total` (SUBACK 0x80).
    max_subscription_bytes_total: usize = 0,
    /// Cap on the retained topics one SUBSCRIBE may EXAMINE (match against its
    /// filters) under the registry lock, 0 = none (Mosquitto has none). The
    /// delivery envelopes above bound what a SUBSCRIBE sends, not what it
    /// walks; a walk cut by this counts in `Broker.retainedTruncations()`.
    max_retained_examined: usize = 0,
    /// How long an offline session is kept, measured from when its connection
    /// closed (the latest time the broker had been given then: a packet's
    /// `now`, an `expireSessions` or `publishDueWills` call), when the caller
    /// runs `expireSessions`. 0 = for ever,
    /// which is what MQTT 3.1.1 itself specifies; the broker never expires a
    /// session on its own, having no clock.
    session_expiry_ms: u64 = 0,

    /// Optional authentication hook (FIX D). Null = allow every CONNECT.
    /// Invoked in `handleConnect` with the client id + credentials; a deny
    /// sends the mapped CONNACK return code and closes the connection.
    authenticateFn: ?*const fn (ctx: ?*anyopaque, req: AuthRequest) AuthDecision = null,
    auth_ctx: ?*anyopaque = null,

    /// Optional per-operation ACL hook (FIX D). Null = allow every operation.
    /// A denied SUBSCRIBE yields per-filter SUBACK 0x80; a denied PUBLISH is
    /// silently dropped (not fanned out, not retained) while the publisher is
    /// still PUBACKed (QoS 1) so it stays well-behaved.
    ///
    /// A CONNECT's Will is checked here too, as a publish (`retain` = the
    /// Will's), once the connection is authenticated: a Will is a message
    /// the broker publishes on the client's behalf later, and without the
    /// check any account could publish anything, retained, anywhere by
    /// dropping its socket (ingest-consumer audit S1 R1). A denied Will refuses the
    /// CONNECT with `not_authorized`, as mosquitto does — refusing it at
    /// death instead would tell the client nothing. The decision is taken
    /// once, at CONNECT.
    authorizeFn: ?*const fn (ctx: ?*anyopaque, req: AclRequest) bool = null,
    acl_ctx: ?*anyopaque = null,

    /// Optional tap on every PUBLISH the ACL allowed. Null = every allowed
    /// publish is taken, exactly as if the tap returned `.accept`.
    ///
    /// It exists because `authorizeFn` cannot serve: `AclRequest` carries the
    /// topic but not the payload. A bridge, a recorder or a store needs the
    /// message itself, and without this the only way to obtain it is to register
    /// a loopback subscriber and re-decode the broker's own output — which sees
    /// the message only after the publisher has been acknowledged.
    ///
    /// Called after the ACL verdict and **before** fan-out, the retained store
    /// and the PUBACK. A denied publish is not seen — the hook is about what the
    /// broker would take, not what a client attempted. The return value decides:
    ///  - `.accept` — the broker takes the message: retained store, fan-out,
    ///    PUBACK, all as without a tap.
    ///  - `.refuse` — the broker does NOT take it, and says so the only way
    ///    MQTT 3.1.1 can: no fan-out, no retained update, **no PUBACK**, and the
    ///    connection is closed (`Disposition.close`, counted in
    ///    `tapRefusals`). A QoS 1 publisher still holds the message as
    ///    unacknowledged and sends it again; a QoS 0 message is gone, which is
    ///    what QoS 0 promised. Packets pipelined behind the refused one are not
    ///    processed. The close is not a DISCONNECT from the client, so its Will
    ///    is published (spec 3.1.2.5). This is how a store that could not write
    ///    the message keeps the publisher's copy alive instead of acknowledging
    ///    one it lost — an ACL denial cannot do that, it PUBACKs.
    ///  - `.consume` — the message was meant for the broker's host, not for
    ///    subscribers: a request the host answers on another topic, a control
    ///    command. PUBACK as usual, but no fan-out and no retained update (a
    ///    RETAIN flag is ignored). Without it the host could only `.accept` —
    ///    and route the command to every subscriber whose filter matches — or
    ///    `.refuse` and drop the connection.
    ///
    /// ⚠ `topic` and `payload` point into the publishing connection's receive
    /// buffer and are valid **only for the duration of the call**. A tap
    /// that keeps them must copy.
    ///
    /// It runs on the publisher's own thread with **no broker lock held**. This
    /// used to say flatly that it "must not call back into the broker" — which
    /// was stricter than anything here enforces, and ruled out the one call a
    /// bridge actually wants. Measured (A1 mqtt drift audit):
    /// `Broker.publish` from inside the tap works. It takes the registry lock
    /// itself and finds it free, and it cannot recurse, because `Broker.publish`
    /// deliberately does not fire this tap. What is still forbidden is
    /// re-entering the SAME connection's packet processing (`feed`/`process` on
    /// the publisher) — that path is single-owner by design, and it is the
    /// thread you are already on.
    onPublishFn: ?*const fn (
        ctx: ?*anyopaque,
        topic: []const u8,
        payload: []const u8,
        qos: QoS,
        retain: bool,
    ) PublishVerdict = null,
    publish_ctx: ?*anyopaque = null,

    /// Hand a Will to `onPublishFn` too, as a publish of the connection whose
    /// ungraceful end it announces. Off by default, so a tap that exists to see
    /// what clients sent keeps seeing only that.
    ///
    /// Without it a recorder or bridge built on the tap — the tap's documented
    /// purpose — loses every Will unless it also subscribes: the broker
    /// publishes a Will from `remove`, through fan-out only. The MQTT-proxy consumer's ring
    /// recorded a gateway's `status = connected` 17 times and its
    /// `disconnected` Will never.
    ///
    /// The Will reaches the tap after the dying connection is out of the index
    /// (the ordering `remove` keeps for fan-out, A1 M2), on the thread that
    /// calls `remove`, with no broker lock held — `Broker.publish` from inside
    /// works, as for any tap call. It has passed the ACL already: a Will is
    /// judged at CONNECT. The verdict means what it means for a client's
    /// publish, minus the connection, which is gone: `.accept` — retained store
    /// and fan-out; `.consume` — neither; `.refuse` — neither, counted in
    /// `tapRefusals`. There is no publisher left to resend a refused Will.
    tap_wills: bool = false,

    /// 5.0: Topic Aliases a client may use toward the broker (announced in
    /// CONNACK as Topic Alias Maximum). Each costs one owned topic copy per
    /// connection while set — up to this many topics of up to
    /// `max_packet_size` bytes each, per connection, in no other cap; the
    /// table itself is 16 bytes a slot, made at the first alias. 0 = none.
    topic_alias_maximum: u16 = 16,

    /// 5.0: Topic Aliases the broker assigns toward a subscriber that announced
    /// a Topic Alias Maximum in its CONNECT, as Mosquitto does: the first
    /// PUBLISH of a topic on a connection carries the topic and the next free
    /// alias (1, 2, ...), later ones of that topic an empty topic and the
    /// alias. No eviction -- once the client's slots (or this cap) are used,
    /// further topics go unaliased; a new connection starts empty. A
    /// delivery whose aliased form would exceed the client's Maximum Packet
    /// Size goes unaliased. Each alias costs one owned topic copy per
    /// connection: at most `min(client's maximum, this)` of them. Mosquitto
    /// takes the client's number as it is; this cap is the memory bound.
    /// 0 = never alias.
    outbound_topic_aliases: u16 = 16,

    /// Operator limit on the keep-alive a client may ask for, in seconds
    /// (mosquitto.conf `max_keepalive`); 0 = no limit. A client asking for
    /// more -- or for 0, "no keep-alive", which is the longest there is --
    /// is held to it:
    ///  - 5.0: CONNACK carries Server Keep Alive = this value, and
    ///    `keepAliveExpired` enforces it (3.2.2.3.14: the client must use it).
    ///  - 3.1.1: the client cannot be told. mosquitto.conf(5): such a client
    ///    "receives a CONNACK with the 'identifier rejected' reason code and
    ///    is disconnected" -- so CONNACK 0x02, then close.
    max_keepalive_s: u16 = 0,
    /// false: this broker does not keep retained messages (mosquitto.conf
    /// `retain_available`). A 5.0 CONNACK says Retain Available = 0; a
    /// PUBLISH with RETAIN from a 5.0 client is answered with DISCONNECT 0x9A
    /// (3.2.2.3.5), from a 3.1.1 client the connection is closed.
    /// mosquitto.conf(5): "Clients that send a message with the retain bit
    /// will be disconnected if this option is set to false." `publish` /
    /// `publishWith` with `retain` are refused too (`error.ProtocolViolation`).
    /// `publishSys` is exempt: `$SYS` is the broker's own state.
    retain_available: bool = true,
    /// The Response Information (5.0 3.2.2.3.15) a CONNACK carries to a client
    /// that asked for it with Request Response Information = 1 (3.1.2.11.7;
    /// default 0), normally the topic prefix the client may build its response
    /// topics under. Null (default) = never sent: like Mosquitto (the property
    /// is "supported but not used") and HiveMQ (no broker setting); the spec
    /// makes sending it a MAY. Borrowed: the bytes must outlive the
    /// broker. A value that is not valid MQTT UTF-8 (or has a NUL), is longer
    /// than `max_response_information`, or would push the CONNACK over the
    /// client's Maximum Packet Size is **not sent** (a server may always tell
    /// the client nothing).
    response_information: ?[]const u8 = null,
    /// A retained message without a Message Expiry of its own is dropped once
    /// it has been stored this long (ms; 0 = never). mosquitto's
    /// `retain_expiry_interval` is a scan period in its docs (the broker
    /// "will make a check at an interval of that number of minutes"); here
    /// it is the age limit itself, enforced lazily -- a SUBSCRIBE skips an
    /// aged message, and `expireSessions` (caller-driven, like every sweep
    /// here) deletes it, counting `messagesExpired`. Age counts from the
    /// latest caller time the broker had when the message was stored.
    retain_expiry_interval_ms: u64 = 0,
    /// Queue QoS 0 messages for an offline persistent session too
    /// (mosquitto.conf `queue_qos0_messages`; off by default, as the spec
    /// leaves QoS 0 unqueued). They count against `max_queued_messages` and
    /// `max_queued_bytes` like QoS 1/2 and are delivered, in order, when the
    /// session comes back -- as QoS 0, without an acknowledgement.
    queue_qos0_messages: bool = false,
    /// 5.0: a PUBLISH whose Payload Format Indicator says UTF-8 is checked
    /// (`std.unicode.utf8ValidateSlice`). Invalid: QoS 1/2 get PUBACK/PUBREC
    /// 0x99 and the message is dropped; QoS 0 gets DISCONNECT 0x99 (3.3.2.3.2
    /// allows either). 3.1.1 has no indicator. Off: forwarded unchecked.
    validate_payload_format: bool = true,
    /// 5.0 extended authentication (4.12; SCRAM, Kerberos, OAuth ...): called
    /// for each step of an exchange that a CONNECT with an Authentication
    /// Method starts, and for a connected client's re-authentication (AUTH
    /// 0x19). Null (the default) = no method is supported: such a CONNECT is
    /// refused with 0x8C, as before.
    ///
    /// Order at CONNECT: this hook first, until it says `.success`; then the
    /// rest as for any CONNECT -- `authenticateFn` (username/password, so a
    /// method may be combined with a password check, which then sees the
    /// method in `AuthRequest.properties`), the Will's ACL, sessions. While
    /// the exchange runs the connection is not yet connected: only AUTH (with
    /// the same method, reason 0x18) is accepted, anything else is a protocol
    /// error and closes it; the CONNECT is kept in an owned copy. A
    /// re-authentication leaves the connection otherwise working. An AUTH
    /// with another method than the connection's, or out of sequence, is a
    /// protocol error (DISCONNECT 0x82).
    ///
    /// The hook runs on the connection's own thread with no broker lock held.
    extendedAuthFn: ?*const fn (ctx: ?*anyopaque, req: ExtAuthRequest) ExtAuthResult = null,
    ext_auth_ctx: ?*anyopaque = null,
    /// Check read access per delivered message: before a message goes to a
    /// subscriber (live fan-out, a persistent session's queue, retained
    /// messages at SUBSCRIBE), `authorizeFn` is asked with
    /// `.operation = .subscribe` and `.topic` = the concrete topic name; a
    /// denial skips that delivery and counts in `aclDeliveryDenials()`. For a
    /// subscriber holding `#` against a deny rule on `private/#`. Off by
    /// default (the SUBSCRIBE-time check alone). ⚠ Cost: one hook call per
    /// delivery -- and one more when a persistent session's queue is pumped
    /// (permissions revoked while it was offline are honoured).
    /// ⚠⚠ Unlike `onPublishFn` and the PUBLISH-time `authorizeFn`, this hook
    /// runs while the broker's registry lock is held (the SUBSCRIBE-time
    /// check already did). It must be fast and MUST NOT call back into the
    /// broker: `Broker.publish` from inside deadlocks. A hook that doubles as
    /// the PUBLISH-time `authorizeFn` and calls the broker must not be used
    /// with this flag. A Shared Subscription passes over a denied member to
    /// the next in rotation; only when every member is denied is the message
    /// not delivered. Retained messages sent at SUBSCRIBE are checked, but
    /// are written straight to the connection and may overtake messages
    /// waiting in a clean-session connection's queue.
    acl_check_delivery: bool = false,
    /// Intended `$SYS` period (ms), mosquitto.conf `sys_interval` (which is
    /// in seconds there). `publishSys` publishes only when at least this much
    /// caller time has passed since its last publishing call; 0 = never.
    sys_interval_ms: u64 = 0,
};

/// What `Config.onPublishFn` decides about one PUBLISH.
pub const PublishVerdict = enum {
    /// Take the message: retained store, fan-out, PUBACK.
    accept,
    /// Do not take it: none of the above, and close the connection.
    refuse,
    /// The host took it for itself: PUBACK only — no retained store, no fan-out.
    consume,
};

/// One retained message snapshotted (owned dups) under the global lock for
/// delivery to a fresh subscriber after its SUBACK — so the delivery writes
/// happen off the lock like every other fan-out.
const RetSnap = struct {
    topic: []u8,
    payload: []u8,
    props: []u8,
    qos: QoS,
    expires_at: ?i64,
    /// The Subscription Identifier of the filter that pulled it, 0 = none.
    sub_id: u32,
};

/// One application message on its way through the broker: what a fan-out,
/// the retained store and a session queue hand to `deliverLocked`. `props`
/// are only its 5.0 forwardable properties (`forwardable`: Payload Format,
/// Content Type, Response Topic, Correlation Data, User Properties — never a
/// Topic Alias, never Subscription Identifiers, which are per subscriber);
/// `expires_at` is when its Message Expiry runs out.
const Outgoing = struct {
    topic: []const u8,
    payload: []const u8,
    props: packet.Properties = .{},
    expires_at: ?i64 = null,
    retain: bool = false,
    /// The publishing client's id, for No Local (3.8.3.1); null = the server.
    origin: ?[]const u8 = null,
};

/// One fan-out target: a connection to write to at `qos` (already the
/// minimum of the publisher's QoS and the highest grant among its filters), or
/// — with `session` set — a persistent session's connection to pump, the
/// message having been queued for it under the registry lock.
const Target = struct {
    conn: *Connection,
    qos: QoS,
    session: ?*Session = null,
    /// The RETAIN flag this subscriber gets (Retain As Published).
    retain: bool = false,
    /// Its matching Subscription Identifiers (5.0), into the fan-out's list.
    ids: []const u32 = &.{},
};

/// The shared server-side state. Offline-testable: `accept` registers a
/// `Transport`, `feed` + `process` drive a connection, `remove` tears it down —
/// no sockets involved.
pub const Broker = struct {
    allocator: std.mem.Allocator,
    config: Config,
    mutex: Mutex = .{},

    connections: std.ArrayList(*Connection) = .empty,
    index: Index = .{},
    subscriptions_total: usize = 0,
    retained: std.ArrayList(Retained) = .empty,
    next_auto_id: u64 = 0,
    // ⛔ These four are `usize`, not `u64`, and that is a portability
    // requirement rather than a preference. A 32-bit target has no 64-bit
    // atomic read-modify-write without libatomic, so `@atomicRmw` on a `u64`
    // is a *compile* error there: `expected 32-bit integer type or smaller`.
    // With `u64` this broker did not build for `arm-linux-musleabi` at all —
    // found by the first consumer that cross-compiled it (a store-and-forward
    // proxy built for an ARMv7 router), because every gate in this repo builds
    // native x86-64 and the whole file looked fine there. `usize` is exactly
    // "the widest this platform can increment atomically". Wrapping is not a
    // concern for any of them: they count failures and truncations, and 2^32 of
    // those is a broker that stopped being interesting long before.
    //
    /// Count of PUBLISH fan-outs truncated at `Config.max_fanout_matches` — the
    /// observable signal that the fan-out envelope was hit (an operator's cue to
    /// investigate an amplifying client or raise the cap).
    fanout_truncations: std.atomic.Value(usize) = .init(0),
    /// Count of SUBSCRIBEs whose retained walk was truncated at
    /// `Config.max_retained_deliveries` / `max_retained_bytes`.
    retained_truncations: std.atomic.Value(usize) = .init(0),
    /// Octets of retained messages copied for SUBSCRIBEs that have not
    /// finished writing them (`Config.max_retained_in_flight_bytes`).
    retained_in_flight: std.atomic.Value(usize) = .init(0),
    /// Count of retained values the store refused or dropped at
    /// `Config.max_retained` / `max_retained_store_bytes`.
    retained_refusals: std.atomic.Value(usize) = .init(0),
    /// Bytes (topic + payload) held by `retained`. Guarded by `mutex`.
    retained_bytes: usize = 0,
    /// Count of Wills that could not be delivered. The teardown path has no
    /// caller to return an error to, so the failure is counted instead of
    /// disappearing: a non-zero value means subscribers were not told about a
    /// client that vanished.
    will_failures: std.atomic.Value(usize) = .init(0),
    /// Count of PUBLISHes `Config.onPublishFn` refused — each one closed its
    /// connection unacknowledged.
    tap_refusals: std.atomic.Value(usize) = .init(0),
    /// Count of QoS 1/2 deliveries dropped because a queue was full — a
    /// persistent session's, or a clean-session connection's window queue
    /// (`Connection.eq`) — or could not be made (`max_queued_messages` /
    /// `max_queued_bytes`, or out of memory). Only `countQueueDrop` moves it.
    queue_drops: std.atomic.Value(usize) = .init(0),
    /// Bytes of subscription filters held (`Config.max_subscription_bytes_total`); under `mutex`.
    subscription_bytes: usize = 0,
    /// The sum of every session's and clean-session queue's `queued_bytes`.
    queued_total: std.atomic.Value(usize) = .init(0),

    /// Persistent sessions, online and offline. Guarded by `mutex`.
    sessions: std.ArrayList(*Session) = .empty,
    /// Shared Subscriptions (`$share/{group}/{filter}`, 5.0 4.8.2, honoured
    /// for 3.1.1 clients too). Guarded by `mutex`.
    shared: std.ArrayList(*Shared) = .empty,
    /// The groups by `Shared.full`, and by `{filter}` in a trie (R-MQ-7).
    shared_by_full: std.ArrayHashMapUnmanaged([]const u8, *Shared, keyedhash.StringArrayContext, true) = .empty,
    shared_index: GroupIndex = .{},
    /// 5.0 Wills waiting out their Will Delay Interval. Guarded by `mutex`.
    delayed_wills: std.ArrayList(DelayedWill) = .empty,
    /// The latest caller time (ms) the broker has been given, for paths that
    /// take none (`publish`) when a stored message's Message Expiry must be
    /// measured. Guarded by `mutex`.
    now_hint: i64 = 0,
    /// Count of stored messages (retained, queued) dropped because their 5.0
    /// Message Expiry Interval ran out before delivery (3.3.2-5).
    messages_expired: std.atomic.Value(usize) = .init(0),
    /// Count of deliveries dropped for one subscriber because the PUBLISH it
    /// would get exceeded its 5.0 Maximum Packet Size or `tx_buf`
    /// (3.1.2-25, `tx_headroom`).
    oversize_drops: std.atomic.Value(usize) = .init(0),
    /// Deliveries skipped by `Config.acl_check_delivery`.
    acl_delivery_denials: std.atomic.Value(usize) = .init(0),
    /// Traffic counters (`publishSys`).
    stats: Stats = .{},
    /// Highest number of simultaneously connected clients seen at a CONNECT
    /// or a `publishSys`. Guarded by `mutex`.
    clients_peak: usize = 0,
    /// Set only while `restoreRetained` stores an item: the stored-at time to
    /// stamp. Guarded by `mutex`.
    restore_stored_ms: ?i64 = null,
    /// `publishSys`: the first and the latest caller time it saw (ms).
    /// Guarded by `mutex`.
    sys_first_ms: ?i64 = null,
    sys_last_ms: ?i64 = null,
    sys_load: SysLoad = .{},
    heap_peak: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, config: Config) Broker {
        var b: Broker = .{ .allocator = allocator, .config = config };
        // No `Io` here; `TcpServer.init` replaces this with a random key.
        b.setHashKey(.local());
        return b;
    }

    /// The key of the tables whose keys clients choose. Only while they are empty.
    fn setHashKey(b: *Broker, key: keyedhash.Key) void {
        b.index.ctx = .{ .key = key };
        b.shared_index.ctx = .{ .key = key };
    }

    /// Free every connection, subscription and retained message.
    pub fn deinit(b: *Broker) void {
        // Sessions are freed below, whatever their reference count says, so a
        // connection must not release its reference on the way out.
        for (b.connections.items) |conn| {
            // A session already discarded (no longer in `sessions`) is freed
            // only by its last reference — possibly this one (review F7).
            if (conn.session) |x| if (!x.registered) b.releaseSession(x);
            conn.session = null;
            b.freeConnection(conn);
        }
        b.connections.deinit(b.allocator);
        for (b.sessions.items) |x| b.freeSession(x);
        b.sessions.deinit(b.allocator);
        b.index.deinit(b.allocator);
        // Members point at sessions and connections freed above; the groups
        // are only their own strings and lists.
        for (b.shared.items) |g| {
            g.members.deinit(b.allocator);
            b.allocator.free(g.full);
            b.allocator.destroy(g);
        }
        b.shared.deinit(b.allocator);
        b.shared_by_full.deinit(b.allocator);
        b.shared_index.deinit(b.allocator);
        for (b.delayed_wills.items) |w| b.freeDelayedWill(w);
        b.delayed_wills.deinit(b.allocator);
        for (b.retained.items) |r| {
            b.allocator.free(r.topic);
            b.allocator.free(r.payload);
            b.allocator.free(r.props);
        }
        b.retained.deinit(b.allocator);
        b.* = undefined;
    }

    /// Total live subscriptions across all connections (the flat count the
    /// old registry exposed as `subscriptions.items.len`).
    pub fn subscriptionCount(b: *const Broker) usize {
        return b.subscriptions_total;
    }

    /// How many PUBLISH fan-outs have been truncated at the
    /// `Config.max_fanout_matches` envelope so far.
    pub fn fanoutTruncations(b: *const Broker) u64 {
        return b.fanout_truncations.load(.monotonic);
    }

    /// How many SUBSCRIBE retained walks have been truncated at the
    /// `Config.max_retained_deliveries` / `max_retained_bytes` /
    /// `max_retained_in_flight_bytes` envelope so far.
    pub fn retainedTruncations(b: *const Broker) u64 {
        return b.retained_truncations.load(.monotonic);
    }

    /// Octets of retained messages that SUBSCRIBEs hold copied right now,
    /// each until its client has taken them
    /// (`Config.max_retained_in_flight_bytes`).
    pub fn retainedInFlightBytes(b: *const Broker) usize {
        return b.retained_in_flight.load(.monotonic);
    }

    /// How many retained values the store refused (a new topic past
    /// `Config.max_retained` or `max_retained_store_bytes`) or dropped (an
    /// update that would cross `max_retained_store_bytes`).
    pub fn retainedRefusals(b: *const Broker) u64 {
        return b.retained_refusals.load(.monotonic);
    }

    /// Bytes (topic + payload) the retained store holds now.
    pub fn retainedBytes(b: *Broker) usize {
        b.mutex.lock();
        defer b.mutex.unlock();
        return b.retained_bytes;
    }

    /// How many Wills failed to be delivered on an ungraceful disconnect.
    /// Non-zero means a client vanished and its subscribers were not told.
    pub fn willFailures(b: *const Broker) u64 {
        return b.will_failures.load(.monotonic);
    }

    /// How many PUBLISHes the tap refused. Each one closed the publisher's
    /// connection without a PUBACK, so a QoS 1 publisher still holds it.
    pub fn tapRefusals(b: *const Broker) u64 {
        return b.tap_refusals.load(.monotonic);
    }

    /// How many QoS 1/2 deliveries were dropped for want of queue room — a
    /// persistent session's queue (the client comes back to a session with a
    /// gap in it) or a clean-session subscriber's window queue (it stopped
    /// acknowledging, or acknowledges slower than `max_queued_messages` /
    /// `max_queued_bytes` absorb). Non-zero means a subscriber lost messages.
    /// Equal to `$SYS/broker/publish/messages/dropped`.
    pub fn queueDrops(b: *const Broker) u64 {
        return b.queue_drops.load(.monotonic);
    }

    /// Stored messages (retained, queued) dropped because their 5.0 Message
    /// Expiry ran out before delivery.
    pub fn messagesExpired(b: *const Broker) u64 {
        return b.messages_expired.load(.monotonic);
    }

    /// Deliveries skipped because `Config.authorizeFn` denied the subscriber
    /// read access to the message's topic (`Config.acl_check_delivery`).
    pub fn aclDeliveryDenials(b: *const Broker) u64 {
        return b.acl_delivery_denials.load(.monotonic);
    }

    /// May `client_id` be delivered `topic_name`? Always yes unless
    /// `Config.acl_check_delivery` and an `authorizeFn` are set.
    fn deliveryAllowed(b: *Broker, client_id: []const u8, username: ?[]const u8, topic_name: []const u8) bool {
        if (!b.config.acl_check_delivery) return true;
        const f = b.config.authorizeFn orelse return true;
        if (f(b.config.acl_ctx, .{ .client_id = client_id, .username = username, .topic = topic_name, .operation = .subscribe })) return true;
        _ = b.acl_delivery_denials.fetchAdd(1, .monotonic);
        return false;
    }

    fn ownerUsername(o: Owner) ?[]const u8 {
        return switch (o) {
            .conn => |c| c.usernameOpt(),
            .session => |x| x.ownerOpt(),
        };
    }

    /// Deliveries dropped for a subscriber they were too large for.
    pub fn oversizeDrops(b: *const Broker) u64 {
        return b.oversize_drops.load(.monotonic);
    }

    /// Persistent sessions held, online and offline.
    pub fn sessionCount(b: *Broker) usize {
        b.mutex.lock();
        defer b.mutex.unlock();
        return b.sessions.items.len;
    }

    /// QoS 1 messages queued for the session of `client_id` (not counting
    /// those in flight), or null when there is no such session.
    pub fn sessionQueued(b: *Broker, client_id: []const u8) ?usize {
        b.mutex.lock();
        defer b.mutex.unlock();
        const x = b.findSession(client_id) orelse return null;
        x.lock.lock();
        defer x.lock.unlock();
        return x.queuedLen();
    }

    /// One subscription of a persistent session, as `sessionStates` reports
    /// it and `restoreSession` takes it back. The 5.0 subscription options
    /// (3.8.3.1) are defaulted — what a 3.1.1 subscription means — so a
    /// stand-in that builds these by hand keeps compiling. Retain Handling is
    /// not here: it acts once, when the SUBSCRIBE arrives, and is not part of
    /// the session.
    pub const SessionSub = struct {
        filter: []const u8,
        qos: QoS,
        no_local: bool = false,
        retain_as_published: bool = false,
        /// Subscription Identifier, 0 = none.
        sub_id: u32 = 0,
    };

    /// What a persistent session holds, as of one instant.
    pub const SessionState = struct {
        client_id: []const u8,
        /// The account that owns the session (`Session.ownerOpt`); hand it
        /// back to `restoreSession`.
        username: ?[]const u8 = null,
        online: bool,
        /// Since when the session has been offline, on the caller's clock
        /// (the `now` given to `process`, or to `restoreSession`); null while
        /// it is online. What `expireSessions` measures from — hand it back
        /// to `restoreSession` and expiry carries over a restart exactly.
        /// Defaulted so a stand-in that builds these by hand keeps compiling.
        offline_since_ms: ?i64 = null,
        /// QoS 1 messages waiting for a delivery window.
        queued: usize,
        /// Sent and not yet acknowledged.
        inflight: usize,
        /// Messages the session has lost to its queue limits, ever.
        drops: u64,
        subs: []SessionSub,
        /// 5.0 Session Expiry Interval in force (seconds, 0xFFFFFFFF never);
        /// null for a 3.1.1 session, which `Config.session_expiry_ms` governs.
        /// Hand it back to `restoreSessionWith`.
        expiry_interval_s: ?u32 = null,
        /// Only filled by `sessionStatesWith(.{ .messages = true })`: the
        /// bodies of the messages counted in `queued`, oldest first.
        queued_messages: []const MessageState = &.{},
        /// Likewise for `inflight`: sent, not yet acknowledged, in the order
        /// they were first sent; `packet_id` and (QoS 2) `released` say how
        /// far each got.
        inflight_messages: []const MessageState = &.{},
        /// Likewise: inbound QoS 2 ids the client published that the broker
        /// has PUBRECed and not yet seen PUBREL for.
        inbound_qos2: []const u16 = &.{},
    };

    /// One application message a session holds, in a form a caller can store
    /// and hand back (`RestoreOptions.queued_messages` /
    /// `inflight_messages`). Slices belong to the arena they were exported
    /// into.
    pub const MessageState = struct {
        topic: []const u8,
        payload: []const u8,
        /// The QoS it is delivered at (already the minimum of the publish and
        /// the grant).
        qos: QoS,
        /// The RETAIN flag it goes out with.
        retain: bool = false,
        /// 5.0 forwardable properties as encoded property entries
        /// (`packet.encodePropertyEntries`, `.publish` context): opaque to
        /// the caller, which stores and returns the bytes.
        props: []const u8 = &.{},
        /// The Subscription Identifiers it goes out with.
        sub_ids: []const u32 = &.{},
        /// Message Expiry left, ms, as of the export time; null = none.
        expires_in_ms: ?u64 = null,
        /// In-flight only: the packet id it was sent with (non-zero).
        packet_id: u16 = 0,
        /// In-flight QoS 2 only: the PUBREC arrived, so a resume resends the
        /// PUBREL and never the PUBLISH (4.3.3-6).
        released: bool = false,
    };

    /// One retained message, as `retainedMessages` exports it.
    pub const RetainedState = struct {
        topic: []const u8,
        payload: []const u8,
        qos: QoS,
        /// As `MessageState.props`.
        props: []const u8 = &.{},
        /// Message Expiry left, ms, as of the export time; null = none.
        expires_in_ms: ?u64 = null,
        /// How long it had been stored, for `Config.retain_expiry_interval_ms`.
        age_ms: u64 = 0,
    };

    /// What `sessionStatesWith` adds to `sessionStates`.
    pub const ExportOptions = struct {
        /// Also export the message bodies and QoS 2 state.
        messages: bool = false,
        /// The caller clock (ms) Message Expiry is measured against; null =
        /// the latest time the broker has been given.
        now: ?i64 = null,
    };

    /// Every persistent session, copied into `arena` (the caller frees it
    /// whole). Taken under the registry lock, so the list is one instant.
    ///
    /// ⭐ What this is for: a server that keeps its sessions across its own
    /// restart (spec 3.1.2.4 allows the state to be lost, and says nothing of
    /// how it is kept). `queued + inflight == 0` at some instant means every
    /// message published to the session BEFORE that instant has been
    /// acknowledged — a message is queued by the `publish` that fans it out,
    /// before that call returns — which is what lets such a server know how
    /// far back it must go to refill the session after a restart.
    pub fn sessionStates(b: *Broker, arena: std.mem.Allocator) error{OutOfMemory}![]SessionState {
        return b.sessionStatesWith(arena, .{});
    }

    /// `sessionStates`, optionally with the message bodies: the persistence
    /// seam for a server that keeps sessions across its own restart *with*
    /// what was queued for them. The broker stores nothing itself; the caller
    /// writes these out (a log, a database) and hands them to
    /// `restoreSessionWith` (`RestoreOptions.queued_messages` etc.).
    pub fn sessionStatesWith(b: *Broker, arena: std.mem.Allocator, opts: ExportOptions) error{OutOfMemory}![]SessionState {
        b.mutex.lock();
        defer b.mutex.unlock();
        const out = try arena.alloc(SessionState, b.sessions.items.len);
        for (b.sessions.items, out) |x, *o| {
            const subs = try arena.alloc(SessionSub, x.subs.items.len);
            for (x.subs.items, subs) |f, *d| {
                const r: SubRef = b.indexRef(f, .{ .session = x }) orelse .{ .owner = .{ .session = x }, .qos = .at_most_once };
                d.* = .{
                    .filter = try arena.dupe(u8, f),
                    .qos = r.qos,
                    .no_local = r.no_local,
                    .retain_as_published = r.retain_as_published,
                    .sub_id = r.sub_id,
                };
            }
            x.lock.lock();
            defer x.lock.unlock();
            o.* = .{
                .client_id = try arena.dupe(u8, x.clientId()),
                .username = if (x.ownerOpt()) |u| try arena.dupe(u8, u) else null,
                .online = x.conn != null,
                .offline_since_ms = if (x.conn == null) x.offline_since_ms else null,
                .queued = x.queuedLen(),
                .inflight = x.inflight.items.len,
                .drops = x.drops,
                .subs = subs,
                .expiry_interval_s = x.expiry_s,
            };
            if (opts.messages) {
                const now = opts.now orelse b.now_hint;
                const live = x.queue.items[x.queue_head..];
                const q = try arena.alloc(MessageState, live.len);
                for (live, q) |m, *d| d.* = try exportMessage(arena, m, now);
                o.queued_messages = q;
                const f = try arena.alloc(MessageState, x.inflight.items.len);
                for (x.inflight.items, f) |m, *d| d.* = try exportMessage(arena, m, now);
                o.inflight_messages = f;
                o.inbound_qos2 = try arena.dupe(u16, x.inbound_qos2.items);
            }
        }
        return out;
    }

    fn exportMessage(arena: std.mem.Allocator, m: Message, now: i64) error{OutOfMemory}!MessageState {
        return .{
            .topic = try arena.dupe(u8, m.topicName()),
            .payload = try arena.dupe(u8, m.payload()),
            .qos = m.qos,
            .retain = m.retain,
            .props = try arena.dupe(u8, m.props()),
            .sub_ids = try arena.dupe(u32, m.ids()),
            .expires_in_ms = if (m.expires_at) |at| @intCast(@max(at -| now, 0)) else null,
            .packet_id = m.id,
            .released = m.released,
        };
    }

    /// Every retained message (except the broker's own `$SYS` topics, which
    /// `publishSys` makes again), copied into `arena`, with the Message Expiry
    /// each has left at `now` (the caller's clock, ms) -- those already over
    /// are left out. The persistence seam for the retained store: the caller
    /// stores the list and gives it to `restoreRetained` after a restart.
    pub fn retainedMessages(b: *Broker, arena: std.mem.Allocator, now: i64) error{OutOfMemory}![]RetainedState {
        b.mutex.lock();
        defer b.mutex.unlock();
        b.now_hint = @max(b.now_hint, now);
        var out: std.ArrayListUnmanaged(RetainedState) = .empty;
        for (b.retained.items) |r| {
            if (std.mem.startsWith(u8, r.topic, "$SYS/") or b.retainedGone(r, now)) continue;
            try out.append(arena, .{
                .topic = try arena.dupe(u8, r.topic),
                .payload = try arena.dupe(u8, r.payload),
                .qos = r.qos,
                .props = try arena.dupe(u8, r.props),
                .expires_in_ms = if (r.expires_at) |at| @intCast(@max(at -| now, 0)) else null,
                .age_ms = @intCast(@max(now -| r.stored_ms, 0)),
            });
        }
        return out.toOwnedSlice(arena);
    }

    /// Put exported retained messages back (`retainedMessages`), as a server
    /// does after its own restart. `now` is the caller's clock (ms), the one
    /// the expiries are counted from again. Held to the store's limits as a
    /// PUBLISH would be (a refusal is counted in `retainedRefusals`, not an
    /// error); an item that is not a valid retained message -- a topic with a
    /// wildcard, an empty payload, a QoS above `Config.maximum_qos`, property
    /// bytes that do not decode -- fails the whole call before anything is
    /// stored. No ACL and no tap, as for `publish`; nothing is delivered
    /// (there is no subscriber yet).
    // secret-api-ok: touches the retained store only; no credential or key reaches this frame
    pub fn restoreRetained(b: *Broker, items: []const RetainedState, now: i64) RestoreError!void {
        // A broker without a retained store (`retain_available = false`) has
        // nothing to restore them into.
        if (items.len > 0 and !b.config.retain_available) return error.InvalidMessage;
        for (items) |it| {
            topic.validateName(it.topic) catch return error.InvalidMessage;
            if (it.payload.len == 0) return error.InvalidMessage;
            if (@backingInt(it.qos) > @backingInt(b.config.maximum_qos)) return error.InvalidMessage;
            _ = packet.decodePropertyEntries(it.props, .publish) catch return error.InvalidMessage;
        }
        b.mutex.lock();
        defer b.mutex.unlock();
        b.now_hint = @max(b.now_hint, now);
        for (items) |it| {
            const props = packet.decodePropertyEntries(it.props, .publish) catch unreachable;
            // The age carries over through `restore_stored_ms`, which
            // `storeRetained` stamps instead of the clock (no second scan of
            // the store per item). The store itself is still a flat list: a
            // restore of n items costs O(n^2), under the registry lock.
            b.restore_stored_ms = now -| @as(i64, @intCast(@min(it.age_ms, std.math.maxInt(i62))));
            defer b.restore_stored_ms = null;
            b.storeRetained(.{
                .topic = it.topic,
                .payload = it.payload,
                .props = props,
                .expires_at = if (it.expires_in_ms) |e| now +| @as(i64, @intCast(@min(e, std.math.maxInt(i62)))) else null,
                .retain = true,
            }, it.qos) catch return error.OutOfMemory;
        }
    }

    pub const RestoreError = error{
        /// A session under this client id exists already.
        SessionExists,
        /// `Config.max_sessions` reached.
        SessionLimitReached,
        /// A client id longer than the broker keeps, or empty.
        InvalidClientId,
        /// A username longer than `max_username`.
        InvalidUsername,
        /// A filter that is not one (4.7), one nested past the broker's
        /// limit, a QoS above `Config.maximum_qos`, No Local on a Shared
        /// Subscription (3.8.3-4) or a Subscription Identifier above
        /// 268 435 455 — nothing a SUBSCRIBE could have granted.
        InvalidSubscription,
        /// A message given to `restoreSessionWith` / `restoreRetained` that
        /// no publish could have produced: a bad topic or property bytes, a
        /// QoS above `Config.maximum_qos`, an in-flight message without a
        /// distinct non-zero packet id or QoS 0, more in flight than
        /// `max_in_flight`.
        InvalidMessage,
        /// `max_subscriptions_per_conn` or `max_subscriptions_total`.
        TooManySubscriptions,
        OutOfMemory,
    };

    /// Recreate an offline persistent session, with its subscriptions, as a
    /// server does after its own restart from state it kept (`sessionStates`).
    /// Messages published from now on are queued for it, and the client that
    /// connects with clean session 0 under this id resumes it (CONNACK
    /// session present). All or nothing: on an error, no session exists.
    ///
    /// No ACL call — the subscriptions were granted to a client once, and the
    /// server's own restore is not a client asking again (the same reason
    /// `publish` skips it). A server whose rules may have changed since
    /// checks them before calling this.
    ///
    /// `offline_since_ms` is when the session went offline, on the caller
    /// clock `expireSessions` measures from: the kept
    /// `SessionState.offline_since_ms`, so the expiry clock carries over the
    /// restart, or the restart's own `now` for a session that was online
    /// (the server's death took it offline, at an instant it cannot know).
    ///
    /// `username` is the session's owner (`SessionState.username`): only a
    /// CONNECT with that username resumes it. null = one that gave none.
    /// ⚠ A kept value only means something if that clock survives a restart
    /// — wall time, not a monotonic counter that starts again at zero.
    pub fn restoreSession(b: *Broker, client_id: []const u8, username: ?[]const u8, subs: []const SessionSub, offline_since_ms: i64) RestoreError!void {
        return b.restoreSessionWith(client_id, username, subs, offline_since_ms, .{});
    }

    /// What `restoreSessionWith` takes beyond `restoreSession`'s arguments.
    pub const RestoreOptions = struct {
        /// The session's 5.0 Session Expiry Interval
        /// (`SessionState.expiry_interval_s`); null brings it back as a 3.1.1
        /// session, under `Config.session_expiry_ms`. Capped by that config
        /// value as a CONNECT's would be — the config may have changed across
        /// the restart.
        expiry_interval_s: ?u32 = null,
        /// What `sessionStatesWith(.{ .messages = true })` exported: put back
        /// in the session, in order, ahead of anything published from now on.
        /// A resuming client gets the in-flight ones again first (DUP set,
        /// original ids; a released QoS 2 as PUBREL), then the queued ones.
        /// The queue caps apply (`Config.max_queued_messages` / `_bytes`);
        /// one over them is dropped and counted in `queueDrops`.
        queued_messages: []const MessageState = &.{},
        inflight_messages: []const MessageState = &.{},
        inbound_qos2: []const u16 = &.{},
        /// The caller clock (ms) message expiries count from; null = the
        /// latest time the broker has been given. ⚠ A fresh broker has been
        /// given none (0): pass the restart's own `now` when any message
        /// carries an expiry.
        now_ms: ?i64 = null,
    };

    /// `restoreSession` for a 5.0 session: the same, plus its Session Expiry
    /// Interval. The subscriptions' 5.0 options travel in `SessionSub`.
    // secret-api-ok: `Broker.config` holds hooks and limits (the auth hook is a function pointer); the client's password is a borrowed slice that only `process` hands to that hook, and nothing here sees it.
    pub fn restoreSessionWith(b: *Broker, client_id: []const u8, username: ?[]const u8, subs: []const SessionSub, offline_since_ms: i64, opts: RestoreOptions) RestoreError!void {
        if (client_id.len == 0 or client_id.len > max_client_id) return error.InvalidClientId;
        if (username) |u| if (u.len > max_username) return error.InvalidUsername;
        if (subs.len > b.config.max_subscriptions_per_conn) return error.TooManySubscriptions;
        for (subs) |sub| {
            if (@backingInt(sub.qos) > @backingInt(b.config.maximum_qos)) return error.InvalidSubscription;
            topic.validateFilter(sub.filter) catch return error.InvalidSubscription;
            const inner = (splitShared(sub.filter) catch return error.InvalidSubscription) orelse sub.filter;
            if (std.mem.count(u8, inner, "/") + 1 > max_filter_levels) return error.InvalidSubscription;
            if (sub.no_local and inner.len != sub.filter.len) return error.InvalidSubscription;
            if (sub.sub_id > packet.max_remaining_length) return error.InvalidSubscription;
        }
        if (opts.inflight_messages.len > max_in_flight or opts.inbound_qos2.len > max_in_flight) return error.InvalidMessage;
        for (opts.inflight_messages, 0..) |m, i| {
            if (m.packet_id == 0 or m.qos == .at_most_once) return error.InvalidMessage;
            for (opts.inflight_messages[0..i]) |o| if (o.packet_id == m.packet_id) return error.InvalidMessage;
        }
        for (opts.inbound_qos2, 0..) |id, i| {
            if (id == 0) return error.InvalidMessage;
            for (opts.inbound_qos2[0..i]) |o| if (o == id) return error.InvalidMessage;
        }
        for ([_][]const MessageState{ opts.inflight_messages, opts.queued_messages }) |list| {
            for (list) |m| {
                for (m.sub_ids) |sid| if (sid == 0 or sid > packet.max_remaining_length) return error.InvalidMessage;
                topic.validateName(m.topic) catch return error.InvalidMessage;
                if (@backingInt(m.qos) > @backingInt(b.config.maximum_qos)) return error.InvalidMessage;
                _ = packet.decodePropertyEntries(m.props, .publish) catch return error.InvalidMessage;
            }
        }
        b.mutex.lock();
        defer b.mutex.unlock();
        if (b.findSession(client_id) != null) return error.SessionExists;
        if (b.sessions.items.len >= b.config.max_sessions) return error.SessionLimitReached;
        if (b.subscriptions_total + subs.len > b.config.max_subscriptions_total) return error.TooManySubscriptions;
        const x = b.createSession(client_id, username) catch return error.OutOfMemory;
        x.offline_since_ms = offline_since_ms;
        x.expiry_s = if (opts.expiry_interval_s) |e| b.cappedExpiry(e) else null;
        for (subs) |sub| {
            const ref: SubRef = .{
                .owner = .{ .session = x },
                .qos = sub.qos,
                .no_local = sub.no_local,
                .retain_as_published = sub.retain_as_published,
                .sub_id = sub.sub_id,
            };
            if (b.hasSessionSub(x, sub.filter)) {
                b.indexUpdate(sub.filter, ref);
                continue;
            }
            if (b.config.max_subscription_bytes_total != 0 and
                b.subscription_bytes +| sub.filter.len > b.config.max_subscription_bytes_total)
            {
                b.discardSession(x);
                return error.TooManySubscriptions;
            }
            b.addSessionSub(x, sub.filter, ref) catch {
                b.discardSession(x);
                return error.OutOfMemory;
            };
        }
        const now = opts.now_ms orelse b.now_hint;
        b.now_hint = @max(b.now_hint, now);
        b.restoreMessages(x, opts, now) catch {
            b.discardSession(x);
            return error.OutOfMemory;
        };
    }

    /// A `Message` rebuilt from its exported form (validated by the caller).
    fn buildMessage(b: *Broker, ms: MessageState, now: i64) error{OutOfMemory}!Message {
        const len = ms.sub_ids.len * 4 + ms.topic.len + ms.payload.len + ms.props.len;
        const bytes = try b.allocator.alignedAlloc(u8, .@"4", len);
        var at: usize = 0;
        for ([_][]const u8{ std.mem.sliceAsBytes(ms.sub_ids), ms.topic, ms.payload, ms.props }) |part| {
            @memcpy(bytes[at..][0..part.len], part);
            at += part.len;
        }
        return .{
            .bytes = bytes,
            .topic_len = ms.topic.len,
            .payload_len = ms.payload.len,
            .props_len = ms.props.len,
            .ids_len = ms.sub_ids.len,
            .expires_at = if (ms.expires_in_ms) |e| now +| @as(i64, @intCast(@min(e, std.math.maxInt(i62)))) else null,
            .retain = ms.retain,
            .qos = ms.qos,
            .id = ms.packet_id,
            .released = ms.released and ms.qos == .exactly_once,
        };
    }

    /// Fill a fresh session with exported messages. Caller holds `mutex`.
    fn restoreMessages(b: *Broker, x: *Session, opts: RestoreOptions, now: i64) error{OutOfMemory}!void {
        x.lock.lock();
        defer x.lock.unlock();
        for (opts.inflight_messages) |ms| {
            var m = try b.buildMessage(ms, now);
            m.resend = true;
            x.inflight.appendAssumeCapacity(m); // <= max_in_flight, checked
        }
        for (opts.inbound_qos2) |id| x.inbound_qos2.appendAssumeCapacity(id);
        for (opts.queued_messages) |ms| {
            var m = try b.buildMessage(ms, now);
            // Never sent: no id yet, nothing acknowledged (a stored
            // `released` would make the next resume send a PUBREL for it).
            m.released = false;
            m.id = 0;
            if (x.queuedLen() >= b.config.max_queued_messages or
                x.queued_bytes + m.bytes.len > b.config.max_queued_bytes or
                !x.addBytes(m.bytes.len, b.config.max_queued_bytes_total))
            {
                b.allocator.free(m.bytes);
                b.countDrop(x);
                continue;
            }
            x.queue.append(b.allocator, m) catch {
                x.undoBytes(m.bytes.len);
                b.allocator.free(m.bytes);
                return error.OutOfMemory;
            };
        }
    }

    /// Caller holds `mutex`.
    fn hasSessionSub(b: *Broker, x: *Session, filter: []const u8) bool {
        _ = b;
        for (x.subs.items) |f| if (std.mem.eql(u8, f, filter)) return true;
        return false;
    }

    /// Caller holds `mutex`.
    fn addSessionSub(b: *Broker, x: *Session, filter: []const u8, ref: SubRef) error{OutOfMemory}!void {
        const owned = try b.allocator.dupe(u8, filter);
        errdefer b.allocator.free(owned);
        try x.subs.append(b.allocator, owned);
        errdefer x.subs.items.len -= 1;
        b.indexAdd(filter, ref) catch return error.OutOfMemory;
        b.subscriptions_total += 1;
        b.subscription_bytes += filter.len;
    }

    // ── the subscription index, Shared Subscriptions included ───────────────
    // Every path that adds, replaces, removes or reads one subscription goes
    // through these four, so a `$share/...` filter reaches its group and an
    // ordinary one the trie, whoever the caller. Filters here are validated.
    // Caller holds `mutex`.

    fn findShared(b: *Broker, full: []const u8) ?usize {
        const g = b.shared_by_full.getContext(full, b.shared_index.ctx) orelse return null;
        return g.pos;
    }

    fn indexAdd(b: *Broker, filter: []const u8, ref: SubRef) Error!void {
        const inner = (splitShared(filter) catch unreachable) orelse return b.index.add(b.allocator, filter, ref);
        const g = if (b.findShared(filter)) |i| b.shared.items[i] else blk: {
            const g = try b.allocator.create(Shared);
            errdefer b.allocator.destroy(g);
            const full = try b.allocator.dupe(u8, filter);
            errdefer b.allocator.free(full);
            g.* = .{ .full = full, .filter = full[full.len - inner.len ..], .pos = b.shared.items.len };
            try b.shared.append(b.allocator, g);
            errdefer _ = b.shared.pop();
            try b.shared_by_full.putContext(b.allocator, g.full, g, b.shared_index.ctx);
            errdefer _ = b.shared_by_full.swapRemoveContext(g.full, b.shared_index.ctx);
            try b.shared_index.add(b.allocator, g.filter, g);
            break :blk g;
        };
        g.members.append(b.allocator, ref) catch |e| {
            if (g.members.items.len == 0) b.dropShared(g);
            return e;
        };
    }

    fn indexUpdate(b: *Broker, filter: []const u8, ref: SubRef) void {
        if ((splitShared(filter) catch unreachable) == null) return b.index.update(filter, ref);
        const i = b.findShared(filter) orelse return;
        for (b.shared.items[i].members.items) |*m| if (m.owner.eql(ref.owner)) {
            m.* = ref;
        };
    }

    fn indexRemove(b: *Broker, filter: []const u8, owner: Owner) void {
        if ((splitShared(filter) catch unreachable) == null) return b.index.removeFilter(b.allocator, filter, owner);
        const i = b.findShared(filter) orelse return;
        const g = b.shared.items[i];
        Index.removeRefFrom(&g.members, owner);
        if (g.next >= g.members.items.len) g.next = 0;
        // A Shared Subscription lasts while it has a member (4.8.2).
        if (g.members.items.len == 0) b.dropShared(g);
    }

    fn indexRef(b: *Broker, filter: []const u8, owner: Owner) ?SubRef {
        if ((splitShared(filter) catch unreachable) == null) return b.index.refOf(filter, owner);
        const i = b.findShared(filter) orelse return null;
        for (b.shared.items[i].members.items) |m| if (m.owner.eql(owner)) return m;
        return null;
    }

    fn dropShared(b: *Broker, g: *Shared) void {
        b.shared_index.remove(b.allocator, g.filter, g);
        _ = b.shared_by_full.swapRemoveContext(g.full, b.shared_index.ctx);
        _ = b.shared.swapRemove(g.pos);
        if (g.pos < b.shared.items.len) b.shared.items[g.pos].pos = g.pos;
        g.members.deinit(b.allocator);
        b.allocator.free(g.full);
        b.allocator.destroy(g);
    }

    /// Discard every offline session whose connection's last packet is at
    /// least `Config.session_expiry_ms` before `now` (the caller's clock, the
    /// one `process` is given). Returns how many went. A no-op while
    /// `session_expiry_ms` is 0.
    // secret-api-ok: `Broker.config` holds hooks and limits, no credential; this only ages offline sessions.
    pub fn expireSessions(b: *Broker, now: i64) usize {
        // A session that ends takes its delayed Will with it — published now
        // (3.1.2-8: "or the Session ends"), after the lock.
        var wills: std.ArrayListUnmanaged(DelayedWill) = .empty;
        defer wills.deinit(b.allocator);
        var gone: usize = 0;
        {
            b.mutex.lock();
            defer b.mutex.unlock();
            b.now_hint = @max(b.now_hint, now);
            b.sweepExpiredLocked(now);
            var i: usize = 0;
            while (i < b.sessions.items.len) {
                const x = b.sessions.items[i];
                x.lock.lock();
                const offline = x.conn == null;
                x.lock.unlock();
                const ttl_ms: ?u64 = if (x.expiry_s) |e|
                    (if (e == std.math.maxInt(u32)) null else @as(u64, e) * 1000)
                else if (b.config.session_expiry_ms == 0) null else b.config.session_expiry_ms;
                if (offline) if (ttl_ms) |ttl| if (now -| x.offline_since_ms >= @as(i64, @intCast(@min(ttl, std.math.maxInt(i64))))) {
                    if (b.takeDelayedWill(x.clientId())) |w| wills.append(b.allocator, w) catch b.freeDelayedWill(w);
                    b.discardSession(x); // swap-removes index i
                    gone += 1;
                    continue;
                };
                i += 1;
            }
        }
        for (wills.items) |w| {
            b.publishWillParts(.{ .topic = w.topic, .payload = w.payload, .props = w.props, .qos = w.qos, .retain = w.retain, .expiry_s = w.expiry_s }, now);
            b.freeDelayedWill(w);
        }
        return gone;
    }

    /// Register a new connection over `transport`; returns an owned pointer
    /// (freed by `remove`). Allocates the connection's rx/tx buffers.
    // secret-api-ok: `Broker.config` holds hooks and limits, no credential; this only allocates the connection's buffers.
    pub fn accept(b: *Broker, transport: Transport) Error!*Connection {
        b.mutex.lock();
        defer b.mutex.unlock();

        if (b.connections.items.len >= b.config.max_connections) return error.ConnectionLimitReached;

        const conn = try b.allocator.create(Connection);
        errdefer b.allocator.destroy(conn);
        const rx = try b.allocator.alloc(u8, b.config.max_packet_size);
        errdefer b.allocator.free(rx);
        // FIX B: extra headroom so a QoS 0 → QoS 1 re-encode can never overflow.
        const tx = try b.allocator.alloc(u8, b.config.max_packet_size + tx_headroom);
        errdefer b.allocator.free(tx);
        conn.* = .{ .transport = transport, .rx_buf = rx, .tx_buf = tx, .tx_lock = .{ .io = transport.io }, .stats = &b.stats };
        try b.connections.append(b.allocator, conn);
        _ = b.stats.sockets_opened.fetchAdd(1, .monotonic);
        return conn;
    }

    /// Tear a connection down: drop its subscriptions, unlink it, wait for any
    /// in-flight fan-out writers to release their references (FIX A), then free
    /// its memory. Idempotent w.r.t. subscriptions.
    pub fn remove(b: *Broker, conn: *Connection) void {
        {
            b.mutex.lock();
            defer b.mutex.unlock();
            // A persistent session keeps its subscriptions: it goes offline
            // and starts queueing (spec 3.1.2.4).
            b.dropSubscriptions(conn);
            b.park(conn);
            if (std.mem.findScalar(*Connection, b.connections.items, conn)) |i| {
                _ = b.connections.swapRemove(i);
            }
            conn.state = .disconnected;
        }
        // The Will, if this connection still has one (spec 3.1.2.5): every way
        // of arriving here except a DISCONNECT is an ungraceful end — a dead
        // socket, a protocol violation, a keep-alive expiry, a session
        // take-over. `handle` drops the will on a clean DISCONNECT, so whatever
        // survives to here is by definition unannounced.
        //
        // NOT inside the lock above: `publishWill` fans out, and `fanout` takes
        // `b.mutex` itself, which is a spinlock and not reentrant.
        //
        // And AFTER that block, not before it (A1 mqtt M2): until this
        // connection is out of the subscription index and off `.connected`,
        // `fanout` still counts it as a live subscriber and writes the Will
        // back to the very client whose death it announces. Measured: a client
        // subscribed to its own will topic was written its own Will, on a
        // socket about to be freed.
        b.publishWill(conn);
        // Unlinked under the lock above (and dropped from the index), so no new
        // fan-out reference can be taken. Drain the outstanding ones before we
        // free the connection's memory — a concurrent PUBLISH mid-write must
        // never land on freed `tx_buf` / socket ctx.
        // A writer holding a reference may be suspended in its socket write:
        // under an `Io` that runs several tasks on one thread, wait through it.
        while (conn.refs.load(.acquire) != 0) {
            if (conn.transport.io) |io| io.sleep(.fromMilliseconds(1), .awake) catch {} else std.atomic.spinLoopHint();
        }
        b.freeConnection(conn);
    }

    fn freeConnection(b: *Broker, conn: *Connection) void {
        if (conn.eq) |q| b.freeSession(q);
        conn.eq = null;
        if (conn.auth_method) |m| b.allocator.free(m);
        if (conn.auth_connect) |m| {
            std.crypto.secureZero(u8, m); // a copy of the CONNECT: it holds the password
            b.allocator.free(m);
        }
        if (conn.auth_final) |m| b.allocator.free(m);
        conn.auth_method = null;
        conn.auth_connect = null;
        conn.auth_final = null;
        b.dropWill(conn);
        b.freeAliases(conn);
        if (conn.session) |x| b.releaseSession(x);
        for (conn.subs.items) |f| b.allocator.free(f);
        conn.subs.deinit(b.allocator);
        b.allocator.free(conn.rx_buf);
        b.allocator.free(conn.tx_buf);
        b.allocator.destroy(conn);
    }

    /// Forget this connection's Will without publishing it: a clean DISCONNECT,
    /// or the final free after it has already been published. Idempotent.
    fn dropWill(b: *Broker, conn: *Connection) void {
        if (conn.will_topic) |t| b.allocator.free(t);
        if (conn.will_payload) |p| b.allocator.free(p);
        if (conn.will_props) |p| b.allocator.free(p);
        conn.will_topic = null;
        conn.will_payload = null;
        conn.will_props = null;
    }

    fn freeAliases(b: *Broker, conn: *Connection) void {
        for (conn.aliases) |a| if (a) |t| b.allocator.free(t);
        b.allocator.free(conn.aliases);
        conn.aliases = &.{};
        for (conn.out_aliases.items) |t| b.allocator.free(t);
        conn.out_aliases.deinit(b.allocator);
        conn.out_aliases = .empty;
    }

    /// Encode a delivery PUBLISH for `conn`, with an outbound Topic Alias
    /// where `Config.outbound_topic_aliases` allows (Mosquitto's policy: an
    /// alias already assigned for the topic is used with an empty topic; else,
    /// while the client's slots last, the next free one is assigned and sent
    /// with the topic). Falls back to the plain packet whenever the aliased
    /// form does not fit the client's Maximum Packet Size, `tx_buf`, or memory.
    /// Caller holds `conn.tx_lock`; `p` has passed `fits`.
    fn encodeDelivery(b: *Broker, conn: *Connection, p: packet.Publish) packet.EncodeError![]const u8 {
        if (conn.version != .v5 or conn.out_alias_max == 0 or p.topic.len == 0)
            return packet.encodePacket(conn.tx_buf, conn.version, .{ .publish = p });
        var q = p;
        var fresh = false;
        for (conn.out_aliases.items, 1..) |t, alias| if (std.mem.eql(u8, t, p.topic)) {
            q.topic = "";
            q.properties.topic_alias = @intCast(alias);
            break;
        };
        if (q.properties.topic_alias == null) {
            if (conn.out_aliases.items.len >= conn.out_alias_max)
                return packet.encodePacket(conn.tx_buf, conn.version, .{ .publish = p });
            q.properties.topic_alias = @intCast(conn.out_aliases.items.len + 1);
            fresh = true;
        }
        if (packet.encodePacket(conn.tx_buf, conn.version, .{ .publish = q })) |bytes| {
            if (bytes.len <= conn.client_max_packet) {
                if (!fresh) return bytes;
                if (b.allocator.dupe(u8, p.topic)) |owned| {
                    conn.out_aliases.append(b.allocator, owned) catch {
                        b.allocator.free(owned);
                        return packet.encodePacket(conn.tx_buf, conn.version, .{ .publish = p });
                    };
                    return bytes;
                } else |_| {}
            }
        } else |_| {}
        return packet.encodePacket(conn.tx_buf, conn.version, .{ .publish = p });
    }

    /// Publish the Will, once, and forget it — or, under 5.0 with a Will
    /// Delay Interval and a session that outlives the connection, park it in
    /// `delayed_wills` for `publishDueWills` (3.1.3.2): a client that connects
    /// again in time cancels it, and a session that ends first publishes it.
    /// A failure is contained and counted rather than propagated: this runs on
    /// a teardown path that has no one to report to, and a connection must be
    /// freed whether or not its last message reached anybody.
    fn publishWill(b: *Broker, conn: *Connection) void {
        const wt = conn.will_topic orelse return;
        // Topic and payload are set together in `handleConnect`, but the two
        // fields are separately optional, so the payload is unwrapped rather
        // than assumed — an empty will message is legal (spec 3.1.3.3).
        const wp = conn.will_payload orelse &.{};
        const wprops = conn.will_props orelse &.{};
        // Detach first: `fanout` must not be able to see a will that is already
        // being delivered, and the free below must not race the delivery.
        conn.will_topic = null;
        conn.will_payload = null;
        conn.will_props = null;
        var parked = false;
        defer if (!parked) {
            b.allocator.free(wt);
            b.allocator.free(wp);
            b.allocator.free(wprops);
        };
        var now: i64 = undefined;
        {
            b.mutex.lock();
            defer b.mutex.unlock();
            now = @max(b.now_hint, conn.last_packet_ms);
            if (conn.will_delay_s > 0) if (conn.session) |x| {
                // Taken over: the client is back already, so no Will at all.
                if (b.liveConnectionFor(conn.clientId(), conn)) return;
                // Delayed only while the session is still there to end later.
                if (x.registered) {
                    parked = b.parkWill(conn, wt, wp, wprops, now) catch false;
                    if (parked) return;
                }
            };
        }
        b.publishWillParts(.{ .topic = wt, .payload = wp, .props = wprops, .qos = conn.will_qos, .retain = conn.will_retain, .expiry_s = conn.will_expiry_s }, now);
    }

    const WillParts = struct {
        topic: []const u8,
        payload: []const u8,
        props: []const u8,
        qos: QoS,
        retain: bool,
        expiry_s: ?u32,
    };

    /// The publish half of a Will, immediate or delayed: tap, then fan-out.
    fn publishWillParts(b: *Broker, w: WillParts, now: i64) void {
        if (b.config.tap_wills) if (b.config.onPublishFn) |tap| {
            switch (tap(b.config.publish_ctx, w.topic, w.payload, w.qos, w.retain)) {
                .accept => {},
                .refuse => {
                    _ = b.tap_refusals.fetchAdd(1, .monotonic);
                    return;
                },
                .consume => return,
            }
        };
        _ = b.fanout(.{
            .topic = w.topic,
            .payload = w.payload,
            .props = packet.decodePropertyEntries(w.props, .publish) catch .{},
            .retain = w.retain,
            .expires_at = if (w.expiry_s) |e| now +| @as(i64, e) * 1000 else null,
        }, w.qos, now) catch {
            _ = b.will_failures.fetchAdd(1, .monotonic);
        };
    }

    /// Whether a connection other than `except` holds `client_id` and is
    /// connected. Caller holds `mutex`.
    fn liveConnectionFor(b: *Broker, client_id: []const u8, except: *Connection) bool {
        for (b.connections.items) |c| {
            if (c != except and c.state == .connected and std.mem.eql(u8, c.clientId(), client_id)) return true;
        }
        return false;
    }

    /// Move a Will into `delayed_wills`, taking ownership of its buffers.
    /// Caller holds `mutex`.
    fn parkWill(b: *Broker, conn: *Connection, wt: []const u8, wp: []const u8, wprops: []const u8, now: i64) error{OutOfMemory}!bool {
        const id = try b.allocator.dupe(u8, conn.clientId());
        errdefer b.allocator.free(id);
        try b.delayed_wills.append(b.allocator, .{
            .client_id = id,
            .topic = wt,
            .payload = wp,
            .props = wprops,
            .qos = conn.will_qos,
            .retain = conn.will_retain,
            .expiry_s = conn.will_expiry_s,
            .due_ms = now +| @as(i64, conn.will_delay_s) * 1000,
        });
        return true;
    }

    fn freeDelayedWill(b: *Broker, w: DelayedWill) void {
        b.allocator.free(w.client_id);
        b.allocator.free(w.topic);
        b.allocator.free(w.payload);
        b.allocator.free(w.props);
    }

    /// Take the delayed Will of `client_id` out of the list, if there is one.
    /// Caller holds `mutex`.
    fn takeDelayedWill(b: *Broker, client_id: []const u8) ?DelayedWill {
        for (b.delayed_wills.items, 0..) |w, i| {
            if (std.mem.eql(u8, w.client_id, client_id)) return b.delayed_wills.swapRemove(i);
        }
        return null;
    }

    /// Publish every 5.0 Will whose Will Delay Interval has run out by `now`
    /// (the caller's clock, as given to `process`). Returns how many went.
    /// `TcpServer` calls it once a second; a server driving the core itself
    /// calls it as often as it wants Wills on time — they are never early.
    pub fn publishDueWills(b: *Broker, now: i64) usize {
        var due: std.ArrayListUnmanaged(DelayedWill) = .empty;
        defer due.deinit(b.allocator);
        {
            b.mutex.lock();
            defer b.mutex.unlock();
            b.now_hint = @max(b.now_hint, now);
            var i: usize = 0;
            while (i < b.delayed_wills.items.len) {
                const w = b.delayed_wills.items[i];
                if (w.due_ms <= now) {
                    due.append(b.allocator, w) catch break; // the rest next time
                    _ = b.delayed_wills.swapRemove(i);
                    continue;
                }
                i += 1;
            }
        }
        for (due.items) |w| {
            b.publishWillParts(.{ .topic = w.topic, .payload = w.payload, .props = w.props, .qos = w.qos, .retain = w.retain, .expiry_s = w.expiry_s }, now);
            b.freeDelayedWill(w);
        }
        return due.items.len;
    }

    /// Connections in `.connected` state. Caller holds `mutex`.
    fn connectedLocked(b: *const Broker) usize {
        var n: usize = 0;
        for (b.connections.items) |c| {
            if (c.state == .connected) n += 1;
        }
        return n;
    }

    /// The `$SYS` topics `publishSys` fills, in the order of its values.
    /// Spelling as in mosquitto(8) -- including the space in
    /// "retained messages/count".
    const sys_topics = [_][]const u8{
        "$SYS/broker/uptime",
        "$SYS/broker/clients/connected",
        "$SYS/broker/clients/disconnected",
        "$SYS/broker/clients/total",
        "$SYS/broker/clients/maximum",
        "$SYS/broker/messages/received",
        "$SYS/broker/messages/sent",
        "$SYS/broker/publish/messages/received",
        "$SYS/broker/publish/messages/sent",
        "$SYS/broker/publish/messages/dropped",
        "$SYS/broker/bytes/received",
        "$SYS/broker/bytes/sent",
        "$SYS/broker/subscriptions/count",
        "$SYS/broker/retained messages/count",
        "$SYS/broker/store/messages/count",
        "$SYS/broker/heap/current",
        "$SYS/broker/heap/maximum",
    };
    /// The `$SYS/broker/load/<metric>/<window>` topics, metric-major, windows
    /// 1min, 5min, 15min; the metric order is `SysLoad`'s.
    const sys_load_names = blk: {
        const metric = [SysLoad.metrics][]const u8{
            "messages/received", "messages/sent", "publish/dropped",
            "publish/received",  "publish/sent",  "bytes/received",
            "bytes/sent",        "sockets",       "connections",
        };
        const window = [3][]const u8{ "1min", "5min", "15min" };
        var out: [SysLoad.metrics * 3][]const u8 = undefined;
        for (metric, 0..) |m, i| for (window, 0..) |w, j| {
            out[i * 3 + j] = "$SYS/broker/load/" ++ m ++ "/" ++ w;
        };
        break :blk out;
    };
    /// Minutes of the three windows.
    const sys_load_minutes = [3]f64{ 1, 5, 15 };
    const sys_version_topic = "$SYS/broker/version";
    const sys_version = "zig-libs mqtt 1.0.0 (MQTT 3.1.1, 5.0)";

    /// Publish the broker's statistics under `$SYS/broker/...` (mosquitto(8)),
    /// each as a RETAINED QoS 0 message of decimal ASCII (`version` is text),
    /// through the ordinary retained store and fan-out -- no ACL, no tap, as
    /// for `publish`, and exempt from `Config.retain_available`. Returns how
    /// many topics it published.
    ///
    /// Caller-driven, like `publishDueWills`: the broker reads no clock, so
    /// the caller passes `now` (ms, its own clock) as often as it likes. It
    /// publishes only when `Config.sys_interval_ms` is non-zero and at least
    /// that much time has passed since the last call that published; the first
    /// call publishes. `uptime` counts seconds from the first `now` this
    /// method saw (the broker has no start time of its own).
    ///
    /// Topics: `version`, `uptime`, `clients/{connected,disconnected,total,
    /// maximum}`, `messages/{received,sent}` (packets of any type),
    /// `publish/messages/{received,sent,dropped}`, `bytes/{received,sent}`,
    /// `subscriptions/count`, `retained messages/count` and
    /// `store/messages/count`. `disconnected` = persistent sessions without a
    /// connection, `total` = connected + disconnected, `maximum` = the most
    /// clients seen connected at a CONNECT or at a call of this method,
    /// `dropped` = QoS 1/2 deliveries lost for want of queue room
    /// (`queueDrops`), `store/messages/count` = retained
    /// messages plus those queued or in flight for sessions. The two retained
    /// counts leave out the `$SYS` topics themselves (mosquitto(8) is silent;
    /// they would otherwise count themselves).
    /// Not published (mosquitto has them): load averages, heap, per-packet
    /// `mqtt/...` counters, `bytes` of the store, bridges.
    ///
    /// An ordinary client's `#` or `+/...` never matches these (4.7.2); only
    /// a filter that names `$SYS` does, and a new subscriber gets the
    /// retained values at once.
    // secret-api-ok: touches counters and $SYS topics only; no credential or key reaches this frame
    pub fn publishSys(b: *Broker, now: i64) usize {
        var values: [sys_topics.len]u64 = undefined;
        var load: [SysLoad.metrics][3]f64 = undefined;
        {
            b.mutex.lock();
            defer b.mutex.unlock();
            b.now_hint = @max(b.now_hint, now);
            const first = b.sys_first_ms orelse blk: {
                b.sys_first_ms = now;
                break :blk now;
            };
            const interval = b.config.sys_interval_ms;
            if (interval == 0) return 0;
            if (b.sys_last_ms) |last| {
                // `now < last`: the caller's clock stepped back; publish
                // rather than wait for it to catch up.
                if (now >= last and now -| last < @as(i64, @intCast(@min(interval, std.math.maxInt(i64))))) return 0;
            }
            b.sys_last_ms = now;

            const connected = b.connectedLocked();
            b.clients_peak = @max(b.clients_peak, connected);
            var offline: usize = 0;
            var held: usize = 0;
            for (b.sessions.items) |x| {
                x.lock.lock();
                defer x.lock.unlock();
                if (x.conn == null) offline += 1;
                held += x.queuedLen() + x.inflight.items.len;
            }
            var user_retained: usize = 0;
            for (b.retained.items) |r| {
                if (!std.mem.startsWith(u8, r.topic, "$SYS/")) user_retained += 1;
            }
            const st = &b.stats;
            // Held by the broker for its clients: the topics and payloads of
            // the retained messages plus the bytes queued for sessions. Not
            // the process heap (the broker's allocator is the caller's and
            // keeps no counter); what this broker's state costs in message
            // data.
            var held_bytes: u64 = 0;
            for (b.retained.items) |r| {
                if (!std.mem.startsWith(u8, r.topic, "$SYS/")) held_bytes += r.topic.len + r.payload.len;
            }
            for (b.sessions.items) |x| held_bytes += x.queued_bytes;
            b.heap_peak = @max(b.heap_peak, held_bytes);
            // Moving averages of the per-minute rates, as mosquitto: the rate
            // since the previous publication, folded in with weight
            // `1 - e^(-dt / window)`.
            const counts = [SysLoad.metrics]u64{
                st.messages_received.load(.monotonic),
                st.messages_sent.load(.monotonic),
                st.publish_dropped.load(.monotonic),
                st.publish_received.load(.monotonic),
                st.publish_sent.load(.monotonic),
                st.bytes_received.load(.monotonic),
                st.bytes_sent.load(.monotonic),
                st.sockets_opened.load(.monotonic),
                st.connects_received.load(.monotonic),
            };
            if (b.sys_load.prev_ms) |prev_ms| {
                const dt_ms = now -| prev_ms;
                if (dt_ms > 0) {
                    const dt_min = @as(f64, @floatFromInt(dt_ms)) / 60_000.0;
                    for (counts, 0..) |c, i| {
                        const rate = @as(f64, @floatFromInt(c -| b.sys_load.prev[i])) / dt_min;
                        for (sys_load_minutes, 0..) |w, k| {
                            const e = @exp(-dt_min / w);
                            b.sys_load.avg[i][k] = rate * (1 - e) + b.sys_load.avg[i][k] * e;
                        }
                    }
                }
            }
            b.sys_load.prev = counts;
            b.sys_load.prev_ms = now;
            load = b.sys_load.avg;
            values = .{
                @as(u64, @intCast(@divTrunc(@max(now -| first, 0), 1000))),
                connected,
                offline,
                connected + offline,
                b.clients_peak,
                st.messages_received.load(.monotonic),
                st.messages_sent.load(.monotonic),
                st.publish_received.load(.monotonic),
                st.publish_sent.load(.monotonic),
                st.publish_dropped.load(.monotonic),
                st.bytes_received.load(.monotonic),
                st.bytes_sent.load(.monotonic),
                b.subscriptions_total,
                user_retained,
                user_retained + held,
                held_bytes,
                b.heap_peak,
            };
        }
        var n: usize = 0;
        if (b.fanout(.{ .topic = sys_version_topic, .payload = sys_version, .retain = true }, .at_most_once, now)) |_| n += 1 else |_| {}
        for (sys_topics, values) |name, v| {
            var buf: [24]u8 = undefined;
            const text = std.mem.print(&buf, "{d}", .{v}) catch continue;
            if (b.fanout(.{ .topic = name, .payload = text, .retain = true }, .at_most_once, now)) |_| n += 1 else |_| {}
        }
        for (sys_load_names, 0..) |name, i| {
            var buf: [32]u8 = undefined;
            const text = std.mem.print(&buf, "{d:.2}", .{load[i / 3][i % 3]}) catch continue;
            if (b.fanout(.{ .topic = name, .payload = text, .retain = true }, .at_most_once, now)) |_| n += 1 else |_| {}
        }
        return n;
    }

    /// A 5.0 DISCONNECT from the server, saying why (3.14, 4.13) — under
    /// 3.1.1, which has none, nothing. Takes `tx_lock`; a failed write is
    /// ignored, the connection is going anyway.
    fn sendDisconnect(b: *Broker, conn: *Connection, reason: packet.ReasonCode) void {
        _ = b;
        if (conn.state != .connected) return;
        writeDisconnect(conn, reason);
    }

    fn writeDisconnect(conn: *Connection, reason: packet.ReasonCode) void {
        if (conn.version != .v5) return;
        var buf: [128]u8 = undefined;
        const text = if (reason.isError()) reasonText(reason) else null;
        const bytes = encodeWithReason(&buf, conn, .{ .disconnect = .{ .reason_code = reason } }, text) catch return;
        conn.lockedWrite(bytes) catch {};
    }

    /// Publish from the server itself, with no client behind it.
    ///
    /// The broker could previously only *relay*: every byte it sent to a client
    /// originated in some other client's PUBLISH. That leaves out the whole
    /// class of servers that have something of their own to say — a bridge
    /// injecting the other side's traffic, a gateway answering a device's
    /// configuration request, a `$SYS` topic, a test fixture seeding a retained
    /// value. Those are ordinary MQTT: the spec describes the Server as a
    /// sender of Application Messages (3.3), and nowhere requires that one
    /// arrived from a Client first. Nothing else in this module could do it,
    /// because `Connection.lockedWrite` is private and deliberately stays so.
    ///
    /// The message takes exactly the path a client's publish takes: retained
    /// store first (3.3.1.3 — an empty payload clears), then fan-out to every
    /// matching subscription at `min(qos, granted)`, one copy per connection.
    /// A subscriber that fails is contained to itself, as always.
    ///
    /// Two deliberate differences from `handlePublish`, both because there is
    /// no client here to be one:
    ///
    ///  - **No ACL call.** `aclAllows` answers "may *this connection* publish
    ///    here", and the server is not a connection. A server that wants to
    ///    police its own messages does so before calling this.
    ///  - **The tap does not fire.** `Config.onPublishFn` sees what the broker
    ///    is about to take *from its clients*; a server-originated message is
    ///    the caller's own action, which the caller already knows about.
    ///    Feeding it back would make a bridge echo itself.
    ///
    /// `topic_name` is validated as a publish topic (4.7.1: no wildcards, no
    /// U+0000, non-empty) — the same rule an inbound PUBLISH is held to, so a
    /// server cannot put on the wire what it would reject off it. A QoS above
    /// `Config.maximum_qos` is refused for the same reason.
    ///
    /// ⚠ The parameter is `topic_name`, not `topic`, only because `topic` is
    /// this file's name for the topic module.
    pub fn publish(
        b: *Broker,
        topic_name: []const u8,
        payload: []const u8,
        qos: QoS,
        retain: bool,
    ) Error!void {
        return b.publishWith(topic_name, payload, .{ .qos = qos, .retain = retain });
    }

    pub const PublishOptions = struct {
        qos: QoS = .at_most_once,
        retain: bool = false,
        /// 5.0 properties to forward (only the forwardable ones are kept:
        /// Payload Format, Content Type, Response Topic, Correlation Data,
        /// User Properties) — 3.1.1 subscribers get none of them.
        properties: packet.Properties = .{},
        /// Message Expiry, seconds from `now`.
        message_expiry_s: ?u32 = null,
        /// The caller clock (ms) the expiry counts from; null = the latest
        /// time the broker has been given.
        now: ?i64 = null,
    };

    /// `publish` with 5.0 properties and a Message Expiry. Held to
    /// `max_packet_size` in its largest form, the 5.0 PUBLISH a subscriber
    /// would get.
    // secret-api-ok: `Broker.config` holds hooks and limits, no credential; this fans a topic and payload out.
    pub fn publishWith(b: *Broker, topic_name: []const u8, payload: []const u8, o: PublishOptions) Error!void {
        if (@backingInt(o.qos) > @backingInt(b.config.maximum_qos)) return error.ProtocolViolation;
        if (o.retain and !b.config.retain_available) return error.ProtocolViolation;
        topic.validateName(topic_name) catch return error.ProtocolViolation;
        const fwd = forwardable(o.properties);

        // A1 mqtt M1. Every subscriber's `tx_buf` is sized from
        // `max_packet_size`, and an INBOUND publish can never exceed it
        // because `rx_buf` is exactly that size — so the client path could not
        // overflow a delivery, and nothing here bounded one. The failure mode
        // was silent and wholesale: `deliverLocked` returns `BufferTooSmall`,
        // `fanout` contains it as a per-subscriber failure, and EVERY matching
        // subscriber is disconnected while this call still returns success.
        // With `retain` it outlived the call — the message sat in the retained
        // store and killed each later subscriber at SUBSCRIBE, where retained
        // delivery is a `try`, not per-subscriber containment.
        //
        // So the sender is held to the receiver's limit, which is exactly what
        // this function's doc comment already claims about topics: a server
        // cannot put on the wire what it would reject off it. The id VALUE
        // never affects the size, and delivery is at `min(qos, granted)`, never
        // above `qos`, so a subscriber's copy can never be larger than what this
        // measures (5.0 Subscription Identifiers aside, see `tx_headroom`).
        // Measured in the smallest form a client could have sent it in:
        // 3.1.1 when there is nothing only 5.0 can carry.
        var sized = fwd;
        sized.message_expiry_interval = o.message_expiry_s;
        const form: packet.Version = if (sized.isEmpty()) .v3_1_1 else .v5;
        const wire = packet.packetWireLen(form, .{ .publish = .{
            .topic = topic_name,
            .payload = payload,
            .qos = o.qos,
            .packet_id = 1,
            .properties = sized,
        } }) catch return error.PayloadTooLarge;
        if (wire > b.config.max_packet_size) return error.PayloadTooLarge;

        const now = o.now orelse blk: {
            b.mutex.lock();
            defer b.mutex.unlock();
            break :blk b.now_hint;
        };
        _ = try b.fanout(.{
            .topic = topic_name,
            .payload = payload,
            .props = fwd,
            .retain = o.retain,
            .expires_at = if (o.message_expiry_s) |e| now +| @as(i64, e) * 1000 else null,
        }, o.qos, now);
    }

    /// Buffer bytes received from this connection's client (any framing).
    /// Touches only the connection's own rx buffer — no lock (one thread owns
    /// a connection's read side).
    pub fn feed(b: *Broker, conn: *Connection, bytes: []const u8) error{RxBufferFull}!void {
        _ = b;
        conn.compact();
        if (conn.rx_len + bytes.len > conn.rx_buf.len) return error.RxBufferFull;
        @memcpy(conn.rx_buf[conn.rx_len..][0..bytes.len], bytes);
        conn.rx_len += bytes.len;
    }

    /// How many bytes `feed` takes from `conn` now: the receive buffer's room
    /// once what `process` consumed is compacted away. A server reading in
    /// fixed chunks feeds at most this much, runs `process`, and feeds the
    /// rest — a read that holds the tail of one packet and the head of the
    /// next then never overflows. 0 after `process` returned `.keep` means
    /// the buffered bytes are an incomplete packet as large as the buffer
    /// (`Config.max_packet_size`): it can never complete, so drop the
    /// connection. Lock-free, like `feed`.
    pub fn rxRoom(b: *const Broker, conn: *const Connection) usize {
        _ = b;
        return conn.rx_buf.len - (conn.rx_len -| conn.rx_consumed);
    }

    /// Decode every complete packet currently buffered for `conn`, advance its
    /// state machine and fan out PUBLISHes. `now` is the caller's clock (ms) —
    /// recorded as the connection's last-packet time for keep-alive. Returns
    /// `.close` once the connection should be torn down.
    ///
    /// The global registry lock is NOT held across this call: each handler
    /// takes it only for its short shared-state mutation (and never across a
    /// socket write), so a PUBLISH fan-out cannot stall `accept()` (FIX A). The
    /// rx buffer + state machine are single-owner (this thread) and need no
    /// lock.
    pub fn process(b: *Broker, conn: *Connection, now: i64) Error!Disposition {
        while (true) {
            // `rx_consumed` is the consumed prefix: decode past it instead of
            // compacting per packet (a memmove of the rest of the buffer for
            // every packet: quadratic in `max_packet_size`). `feed` compacts.
            // Until the CONNECT, the version is unknown: `.v5` decodes a
            // CONNECT of either level and says which. Any other first packet
            // is read as 3.1.1, to be refused as before (spec 3.1).
            const pending = conn.rx_buf[conn.rx_consumed..conn.rx_len];
            const first_is_connect = pending.len > 0 and pending[0] >> 4 == @backingInt(packet.PacketType.connect);
            const version: packet.Version = if (conn.state != .awaiting_connect or conn.auth_state == .connecting) conn.version else if (first_is_connect) .v5 else .v3_1_1;
            const dec = (packet.decodePacket(pending, version) catch |e| {
                if (e == error.UnsupportedProtocol and first_is_connect and conn.state == .awaiting_connect) {
                    refuseProtocolLevel(conn);
                }
                return b.fail(conn, e);
            }) orelse return .keep;
            conn.rx_pkt_start = conn.rx_consumed;
            conn.rx_consumed += dec.consumed;
            conn.last_packet_ms = now;
            _ = b.stats.bytes_received.fetchAdd(dec.consumed, .monotonic);
            _ = b.stats.messages_received.fetchAdd(1, .monotonic);
            const disp = b.handle(conn, dec.packet, now) catch |e| return b.fail(conn, e);
            if (disp == .close) return .close;
        }
    }

    /// A CONNECT at a protocol level this broker does not speak is answered,
    /// not dropped: 3.1.1 requires CONNACK 0x01, then close (3.1.2-2), and
    /// 5.0 permits 0x84 (3.1.2-2 there). The level picks the dialect the
    /// client most likely reads: above 5, a 5.0-format 0x84 -- Mosquitto's
    /// answer, pinned by `session_replay.zig` connect_refusals; below 4, and
    /// for `MQIsdp` at a level other than 3, a 3.1.1-format 0x01, which 3.1
    /// reads the same way. Any other protocol name may simply be
    /// disconnected (3.1.2-1), and is.
    fn refuseProtocolLevel(conn: *Connection) void {
        const raw = conn.rx_buf[conn.rx_consumed..conn.rx_len];
        var off: usize = 1;
        while (off < raw.len and off < 5 and raw[off] & 0x80 != 0) off += 1;
        off += 1; // the last remaining-length byte
        if (raw.len < off + 2) return;
        const name_len = std.mem.readInt(u16, raw[off..][0..2], .big);
        off += 2;
        if (raw.len < off + name_len + 1) return;
        const name = raw[off..][0..name_len];
        const level = raw[off + name_len];
        const v: packet.Version = if (std.mem.eql(u8, name, packet.protocol_name) and level > 5)
            .v5
        else if ((std.mem.eql(u8, name, packet.protocol_name) and level < 4) or std.mem.eql(u8, name, "MQIsdp"))
            .v3_1_1
        else
            return;
        var cbuf: [8]u8 = undefined;
        const bytes = connackRefusal(&cbuf, v, .unacceptable_protocol_version, .unsupported_protocol_version) catch return;
        conn.lockedWrite(bytes) catch {};
    }

    /// A failed `process`: a 5.0 client is first told why with a DISCONNECT
    /// (4.13) — the reason a handler recorded, else the class of the decode
    /// error; transport trouble and cancellation tell it nothing. The error
    /// goes to the caller exactly as before.
    fn fail(b: *Broker, conn: *Connection, err: Error) Error {
        const reason: ?packet.ReasonCode = conn.close_reason orelse switch (err) {
            error.ProtocolViolation, error.UnsupportedProtocol => .protocol_error,
            error.MalformedPacket, error.InvalidUtf8, error.InvalidFlags, error.InvalidQos, error.MalformedRemainingLength, error.UnknownPacketType => .malformed_packet,
            error.TooManySubscriptions => .quota_exceeded,
            else => null,
        };
        if (reason) |r| b.sendDisconnect(conn, r);
        return err;
    }

    /// True when the keep-alive deadline (1.5 × the client's keep-alive) has
    /// passed relative to the last packet (spec 3.1.2.10). Keep-alive 0
    /// disables the mechanism. Lock-free read of connection-local fields.
    pub fn keepAliveExpired(b: *const Broker, conn: *const Connection, now: i64) bool {
        _ = b;
        if (conn.keep_alive_s == 0) return false;
        const deadline = conn.last_packet_ms +| @as(i64, conn.keep_alive_s) * 1500;
        return now > deadline;
    }

    // ── packet handling ──────────────────────────────────────────────────────

    fn handle(b: *Broker, conn: *Connection, p: packet.Packet, now: i64) Error!Disposition {
        switch (conn.state) {
            .awaiting_connect => {
                // An extended-authentication exchange is under way: only AUTH
                // (and a client giving up) fits (4.12).
                if (conn.auth_state == .connecting) {
                    if (p == .auth) return b.handleAuth(conn, p.auth, now);
                    if (p == .disconnect) return .close;
                    return error.ProtocolViolation;
                }
                if (p != .connect) return error.ProtocolViolation; // spec 3.1: first packet
                return b.handleConnect(conn, p.connect, now);
            },
            .disconnected => return .close,
            .connected => switch (p) {
                .connect => return error.ProtocolViolation, // second CONNECT (spec 3.1-2)
                .auth => |a| return b.handleAuth(conn, a, now),
                .publish => |pub_pkt| return b.handlePublish(conn, pub_pkt, now),
                .subscribe => |s| {
                    try b.handleSubscribe(conn, s, now);
                    return .keep;
                },
                .unsubscribe => |u| {
                    try b.handleUnsubscribe(conn, u);
                    return .keep;
                },
                .puback => |ack| {
                    try b.handleOutboundDone(conn, ack.packet_id, .puback, now);
                    return .keep;
                },
                .pubrec => |ack| {
                    try b.handlePubrec(conn, ack, now);
                    return .keep;
                },
                .pubcomp => |ack| {
                    try b.handleOutboundDone(conn, ack.packet_id, .pubcomp, now);
                    return .keep;
                },
                .pubrel => |ack| {
                    try b.handlePubrel(conn, ack.packet_id);
                    return .keep;
                },
                .pingreq => {
                    var buf: [2]u8 = undefined;
                    try conn.lockedWrite(try packet.encodePingresp(&buf));
                    return .keep;
                },
                .disconnect => |d| {
                    if (d.properties.session_expiry_interval) |sei| {
                        // 3.14.2.2.2: a session the CONNECT let end with the
                        // connection cannot be kept alive by the DISCONNECT.
                        if (conn.session_expiry_s == 0 and sei != 0) {
                            conn.close_reason = .protocol_error;
                            return error.ProtocolViolation;
                        }
                        conn.session_expiry_s = b.cappedExpiry(sei);
                    }
                    // A normal DISCONNECT is the client saying this was
                    // deliberate, so the Will is discarded and never published
                    // (spec 3.14.4; 5.0 3.14.4-3: reason 0x00 only — 0x04 asks
                    // for the Will, and any failure code is not a normal end).
                    // Dropping it here is also what makes "a will is still set"
                    // the test `remove` uses for an ungraceful end.
                    if (d.reason_code == packet.ReasonCode.normal_disconnection) b.dropWill(conn);
                    // Clean session: routing state is dropped on disconnect.
                    // A persistent one keeps it and goes offline.
                    b.mutex.lock();
                    b.dropSubscriptions(conn);
                    b.park(conn);
                    conn.state = .disconnected;
                    b.mutex.unlock();
                    return .close;
                },
                // Anything a client must not send to a server is a violation.
                else => return error.ProtocolViolation,
            },
        }
    }

    fn handleConnect(b: *Broker, conn: *Connection, c: packet.Connect, now: i64) Error!Disposition {
        _ = b.stats.connects_received.fetchAdd(1, .monotonic);
        conn.version = c.version;
        const v5 = c.version == .v5;
        // Known before the first refusal, so even that CONNACK is held to the
        // client's Maximum Packet Size and Request Problem Information.
        if (v5) {
            conn.client_max_packet = c.properties.maximum_packet_size orelse std.math.maxInt(u32);
            conn.problem_info = c.properties.request_problem_information orelse true;
        }
        const want_response_info = v5 and (c.properties.request_response_information orelse false);
        // The codec already validated the protocol name/level. A 3.1.1 empty
        // client-id without clean session is answered, not dropped: CONNACK
        // 0x02, then close (3.1.3-8; Mosquitto and amqtt do the same,
        // `session_replay.zig` connect_refusals). Otherwise assign or
        // generate the id — 5.0 says which in CONNACK (3.1.3-7).
        if (!v5 and c.client_id.len == 0 and !c.clean_session) {
            return b.refuseConnect(conn, .identifier_rejected, .client_identifier_not_valid);
        }
        // MQTT 3.1 (`MQIsdp`): the identifier is 1 to 23 characters, never
        // empty and never generated (3.1 spec 3.1.3.1; Mosquitto refuses it
        // the same way, CONNACK 0x02).
        if (c.legacy_3_1 and (c.client_id.len == 0 or c.client_id.len > max_client_id_3_1)) {
            return b.refuseConnect(conn, .identifier_rejected, .client_identifier_not_valid);
        }
        var assigned = false;
        if (c.client_id.len == 0 and conn.ext_done) {
            // Second pass of an extended-authentication CONNECT: keep the id
            // the first pass assigned (the hook already saw it).
            assigned = true;
        } else if (c.client_id.len == 0) {
            var idbuf: [max_client_id]u8 = undefined;
            b.mutex.lock();
            const gen = std.mem.print(&idbuf, "auto-{d}", .{b.next_auto_id}) catch unreachable;
            b.next_auto_id += 1;
            b.mutex.unlock();
            conn.setClientId(gen) catch unreachable;
            assigned = true;
        } else conn.setClientId(c.client_id) catch {
            return b.refuseConnect(conn, .identifier_rejected, .client_identifier_not_valid);
        };

        // Operator keep-alive limit (`Config.max_keepalive_s`). 0 asks for no
        // keep-alive at all, which is longer than any limit.
        const limit = b.config.max_keepalive_s;
        var keep_alive_s = c.keep_alive_s;
        var server_keep_alive: ?u16 = null;
        if (limit != 0 and (c.keep_alive_s == 0 or c.keep_alive_s > limit)) {
            // 5.0 can be told to use another value (3.2.2.3.14); 3.1.1 can't:
            // mosquitto.conf(5) refuses it with "identifier rejected".
            if (!v5) return b.refuseConnect(conn, .identifier_rejected, .client_identifier_not_valid);
            keep_alive_s = limit;
            server_keep_alive = limit;
        }

        // 5.0 extended authentication (4.12): no method is implemented here,
        // so a CONNECT naming one is refused with 0x8C (4.12.0-1) rather than
        // admitted as if it had not asked.
        if (v5 and c.properties.authentication_method != null and b.config.extendedAuthFn == null) {
            return b.refuseConnect(conn, .not_authorized, .bad_authentication_method);
        }

        // Thread the identity onto the connection so the ACL hook can see it.
        // A username too long to retain must not silently become "no
        // username": an auth hook that treats a null username as anonymous
        // would then admit this client as anonymous instead of rejecting a
        // credential it can't record. Refuse explicitly, same as an
        // oversized client id above.
        if (c.username) |uname| if (!conn.principal_set) {
            if (uname.len > conn.username_buf.len) {
                return b.refuseConnect(conn, .bad_username_or_password, .bad_user_name_or_password);
            }
            @memcpy(conn.username_buf[0..uname.len], uname);
            conn.username_len = uname.len;
            conn.has_username = true;
        };

        // Extended authentication (4.12), before the username/password hook.
        // The exchange may take several packets, and this CONNECT's slices
        // point into the receive buffer the next packet overwrites: keep an
        // owned copy of its bytes and run the whole function again from them
        // once the hook says `.success` (`ext_done`).
        if (v5 and !conn.ext_done) if (c.properties.authentication_method) |method| {
            if (method.len == 0) return error.ProtocolViolation; // 3.15.2.2.2: a method name
            const raw = try b.allocator.dupe(u8, conn.rx_buf[conn.rx_pkt_start..conn.rx_consumed]);
            // ⛔ No errdefer on `raw`: once the connection owns it (below),
            // any error out of `extAuthStep` -- which may already have freed
            // it -- must not free it again (review H1).
            const m = b.allocator.dupe(u8, method) catch |e| {
                std.crypto.secureZero(u8, raw);
                b.allocator.free(raw);
                return e;
            };
            if (conn.auth_method) |old| b.allocator.free(old);
            if (conn.auth_connect) |old| {
                std.crypto.secureZero(u8, old);
                b.allocator.free(old);
            }
            conn.auth_method = m;
            conn.auth_connect = raw;
            conn.auth_state = .connecting;
            return b.extAuthStep(conn, .connect, c.properties.authentication_data, now);
        };

        // Authentication hook (FIX D). Checked BEFORE take-over so an
        // unauthorized new connection cannot disturb a live session.
        if (b.config.authenticateFn) |authFn| {
            const decision = authFn(b.config.auth_ctx, .{
                .client_id = conn.clientId(),
                .username = conn.usernameOpt(),
                .password = c.password,
                .will = if (c.will) |w| .{
                    .topic = w.topic,
                    .qos = w.qos,
                    .retain = w.retain,
                    .payload_len = w.message.len,
                } else null,
                .version = c.version,
                .properties = c.properties,
            });
            const rc: ?packet.ConnectReturnCode = switch (decision) {
                .allow => null,
                .deny_not_authorized => .not_authorized,
                .deny_bad_credentials => .bad_username_or_password,
            };
            if (rc) |code| return b.refuseConnect(conn, code, packet.reasonFromReturnCode(code));
        }

        // Will (spec 3.1.2.5–3.1.3.3), taken AFTER authentication so a refused
        // CONNECT registers nothing. Copied because `c.will`'s slices point into
        // this connection's receive buffer and the next packet overwrites them.
        // A will topic must be a valid topic NAME (no wildcards, spec 3.1.3.2);
        // the codec does not check that, and admitting one would let a client
        // register a message that can never be routed.
        if (c.will) |w| {
            // ⛔ A protocol violation, not a CONNACK: §3.2.2.3's return codes are
            // all about the client's identity or authorization, and answering
            // `identifier_rejected` here would send a client hunting through its
            // client id for a fault that is in its will topic. §3.1.4-1 wants
            // the connection closed for a CONNECT that fails validation.
            topic.validateName(w.topic) catch return error.ProtocolViolation;
            // 3.1.2.7: a Will with RETAIN where retained messages are not
            // available is refused (0x9A under 5.0; 3.1.1 has no better code
            // than 'not authorized'). A Will onto `$SYS/` is refused like
            // a client's PUBLISH there.
            if (w.retain and !b.config.retain_available) {
                return b.refuseConnect(conn, .not_authorized, .retain_not_supported);
            }
            if (isSysTopic(w.topic)) return b.refuseConnect(conn, .not_authorized, .not_authorized);
            // The Will is published for this client later, so it needs the
            // right to publish there now (see `Config.authorizeFn`).
            if (!b.aclAllows(conn, w.topic, .publish, w.retain)) {
                return b.refuseConnect(conn, .not_authorized, .not_authorized);
            }
            if (v5 and @backingInt(w.qos) > @backingInt(b.config.maximum_qos)) {
                return b.refuseConnect(conn, .not_authorized, .qos_not_supported); // 3.2.2-12
            }
            const wt = try b.allocator.dupe(u8, w.topic);
            errdefer b.allocator.free(wt);
            const wp = try b.allocator.dupe(u8, w.message);
            errdefer b.allocator.free(wp);
            const wprops = try b.ownedForward(w.properties);
            conn.will_topic = wt;
            conn.will_payload = wp;
            conn.will_props = wprops;
            conn.will_qos = w.qos;
            conn.will_retain = w.retain;
            conn.will_expiry_s = w.properties.message_expiry_interval;
            conn.will_delay_s = w.properties.will_delay_interval orelse 0;
        }

        // The session this CONNECT asks for. 3.1.1: Clean Session 0 keeps one
        // across connections. 5.0 (3.1.2.4, 3.1.2.11.2): Clean Start says
        // whether to resume one that exists, and a Session Expiry Interval
        // above 0 keeps one past the connection — held to
        // `Config.session_expiry_ms`, announced in CONNACK when lowered.
        const requested_sei: u32 = if (v5) c.properties.session_expiry_interval orelse 0 else 0;
        const sei = b.cappedExpiry(requested_sei);
        const keep = if (v5) sei > 0 else !c.clean_session;

        // ⛔ `tx_lock` is taken BEFORE a session is attached and held until the
        // CONNACK and every resent message are written: from the moment
        // `Session.conn` names this connection, a publisher's fan-out may pump
        // it, and nothing may reach a client ahead of its CONNACK (spec 3.2).
        conn.tx_lock.lock();
        defer conn.tx_lock.unlock();

        // Session take-over: a live connection with the same client-id is
        // disconnected (spec 3.1.4-2), its routing state dropped and — FIX C —
        // its socket shut down so its owner thread wakes and reaps it; a 5.0
        // one is told first (DISCONNECT 0x8E, `tellSuperseded`).
        //
        // Then the session (spec 3.1.2.4). Clean session/start 1 discards any
        // the client left behind (3.1.2-6, 5.0 3.1.2-4). Clean 0 resumes it —
        // its subscriptions, what was queued for it and what was never
        // acknowledged — or starts one when one is to be kept.
        var resumed: ?*Session = null;
        var owed: Superseded = .{};
        // A refusal found under the registry lock is encoded there and written
        // after it is released, so a Transport that blocks cannot stall every
        // other client behind the lock.
        var refusal_buf: [128]u8 = undefined;
        var refusal: ?[]const u8 = null;
        locked: {
            b.mutex.lock();
            defer b.mutex.unlock();
            b.now_hint = @max(b.now_hint, now);
            // Closed while it authenticated (a contained delivery failure, a
            // shutdown): nothing to establish.
            if (conn.state == .disconnected) {
                b.dropWill(conn);
                return .close;
            }
            const existing = b.findSession(conn.clientId());
            // ⛔ A client id is not an identity (ingest-consumer audit S1 R3): another
            // account that knows it would otherwise resume the session —
            // its subscriptions and queue, never ACL-checked for this
            // account — take over the live connection, or discard it all
            // with clean session 1. Refused before anything changes hands.
            if (b.claimedByAnother(conn, existing)) {
                b.dropWill(conn);
                refusal = try connackRefusalFor(&refusal_buf, conn, .not_authorized, .not_authorized);
                break :locked;
            }
            const resuming = !c.clean_session and existing != null;
            const create = !resuming and keep;
            if (create and existing == null and b.sessions.items.len >= b.config.max_sessions) {
                // Refused before anything changed hands, so a live session
                // under this id — there is none — is not disturbed either.
                b.dropWill(conn);
                refusal = try connackRefusalFor(&refusal_buf, conn, .server_unavailable, .quota_exceeded);
                break :locked;
            }
            // Allocated before the take-over, so running out of memory here
            // leaves the earlier connection alone.
            const fresh: ?*Session = if (create) b.createSession(conn.clientId(), conn.usernameOpt()) catch |e| {
                b.dropWill(conn); // never connected: no Will (review F9)
                return e;
            } else null;
            b.takeover(conn, &owed);
            if (existing) |x| {
                if (resuming) {
                    attach(x, conn);
                    resumed = x;
                } else b.discardSession(x);
            }
            if (fresh) |x| attach(x, conn);
            // Back before its Will Delay ran out: no Will (3.1.3-9).
            if (b.takeDelayedWill(conn.clientId())) |w| b.freeDelayedWill(w);
            conn.keep_alive_s = keep_alive_s;
            conn.last_packet_ms = now;
            conn.session_expiry_s = sei;
            if (v5) {
                conn.client_receive_maximum = c.properties.receive_maximum orelse std.math.maxInt(u16);
                conn.out_alias_max = @min(c.properties.topic_alias_maximum orelse 0, b.config.outbound_topic_aliases);
            }
            conn.state = .connected;
            // The peak of simultaneous clients (`$SYS/broker/clients/maximum`):
            // counted only when the list could beat it.
            if (b.connections.items.len > b.clients_peak) b.clients_peak = @max(b.clients_peak, b.connectedLocked());
        }
        if (refusal) |bytes| {
            try conn.write(bytes);
            return .close;
        }
        b.tellSuperseded(&owed);

        var cbuf: [64 + max_client_id + max_response_information]u8 = undefined;
        var connack: packet.Packet = .{ .connack = .{
            .session_present = resumed != null and !c.legacy_3_1,
            .properties = if (v5) b.connackProperties(conn, assigned, if (sei != requested_sei) sei else null, server_keep_alive) else .{},
        } };
        if (want_response_info) {
            if (b.config.response_information) |ri| {
                if (responseInformationFits(ri)) {
                    connack.connack.properties.response_information = ri;
                    // Over the client's Maximum Packet Size: tell it nothing.
                    const wire = (try packet.encodePacket(&cbuf, conn.version, connack)).len;
                    if (wire > conn.client_max_packet) connack.connack.properties.response_information = null;
                }
            }
        }
        try conn.write(try packet.encodePacket(&cbuf, conn.version, connack));
        if (resumed) |x| {
            // Spec 4.4: unacknowledged PUBLISHes go again, with their
            // original ids and DUP set, before anything new.
            try b.resendLocked(conn, x, now);
            try b.pumpLocked(conn, x, now);
        }
        return .keep;
    }

    /// What a 5.0 CONNACK tells the client about this broker (3.2.2.3).
    fn connackProperties(b: *const Broker, conn: *const Connection, assigned: bool, lowered_sei: ?u32, server_keep_alive: ?u16) packet.Properties {
        return .{
            .server_keep_alive = server_keep_alive,
            .authentication_method = if (conn.ext_done) conn.auth_method else null,
            .authentication_data = if (conn.ext_done) conn.auth_final else null,
            .retain_available = if (b.config.retain_available) null else false,
            .session_expiry_interval = lowered_sei,
            // The inbound QoS 2 window (QoS 1 is acknowledged at once).
            .receive_maximum = max_in_flight,
            .maximum_qos = if (b.config.maximum_qos == .exactly_once) null else b.config.maximum_qos,
            // The receive buffer: no larger packet can be taken.
            .maximum_packet_size = @intCast(@min(b.config.max_packet_size, std.math.maxInt(u32))),
            .assigned_client_identifier = if (assigned) conn.clientId() else null,
            .topic_alias_maximum = if (b.config.topic_alias_maximum > 0) b.config.topic_alias_maximum else null,
        };
    }

    /// One step of an extended-authentication exchange: ask the hook, then
    /// act on its verdict (see `Config.extendedAuthFn`).
    fn extAuthStep(b: *Broker, conn: *Connection, phase: ExtAuthPhase, data: ?[]const u8, now: i64) Error!Disposition {
        const hook = b.config.extendedAuthFn orelse return error.ProtocolViolation;
        const connecting = conn.auth_state == .connecting;
        const verdict = hook(b.config.ext_auth_ctx, .{
            .phase = phase,
            .method = conn.auth_method.?,
            .data = data,
            .client_id = conn.clientId(),
            .username = conn.usernameOpt(),
            .state = &conn.ext_state,
        });
        switch (verdict) {
            .unsupported_method, .deny => {
                const code: packet.ReasonCode = if (verdict == .deny) .not_authorized else .bad_authentication_method;
                conn.auth_state = .none;
                if (connecting) return b.refuseConnect(conn, .not_authorized, code);
                conn.close_reason = code; // DISCONNECT 0x87 / 0x8C
                return error.ProtocolViolation;
            },
            .continue_auth => |d| {
                try b.writeAuth(conn, .continue_authentication, d);
                return .keep;
            },
            .success, .success_as => {
                const d: ?[]const u8 = switch (verdict) {
                    .success => |x| x,
                    .success_as => |x| x.data,
                    else => unreachable,
                };
                conn.auth_state = .none;
                if (verdict == .success_as) {
                    const pr = verdict.success_as.principal;
                    if (connecting) {
                        if (pr.len == 0 or pr.len > conn.username_buf.len) return b.refuseConnect(conn, .not_authorized, .not_authorized);
                        @memcpy(conn.username_buf[0..pr.len], pr);
                        conn.username_len = pr.len;
                        conn.has_username = true;
                        conn.principal_set = true;
                    } else if (!optEql(conn.usernameOpt(), pr)) {
                        conn.close_reason = .not_authorized; // an identity cannot change
                        return error.ProtocolViolation;
                    }
                }
                if (!connecting) {
                    try b.writeAuth(conn, .success, d);
                    return .keep;
                }
                if (conn.auth_final) |old| b.allocator.free(old);
                conn.auth_final = if (d) |x| try b.allocator.dupe(u8, x) else null;
                conn.ext_done = true;
                // The CONNECT again, from its owned copy.
                const raw = conn.auth_connect.?;
                conn.auth_connect = null;
                defer {
                    std.crypto.secureZero(u8, raw); // it holds the password
                    b.allocator.free(raw);
                }
                const dec = (packet.decodePacket(raw, .v5) catch return error.ProtocolViolation) orelse return error.ProtocolViolation;
                if (dec.packet != .connect) return error.ProtocolViolation;
                return b.handleConnect(conn, dec.packet.connect, now);
            },
        }
    }

    fn writeAuth(b: *Broker, conn: *Connection, code: packet.ReasonCode, data: ?[]const u8) Error!void {
        _ = b;
        conn.tx_lock.lock();
        defer conn.tx_lock.unlock();
        const pk = packet.Packet{ .auth = .{
            .reason_code = code,
            .properties = .{ .authentication_method = conn.auth_method, .authentication_data = data },
        } };
        // 3.1.2-24: never a packet over the client's Maximum Packet Size; an
        // AUTH cannot lose its data, so the exchange fails instead.
        const wire = try packet.packetWireLen(.v5, pk);
        if (wire > conn.client_max_packet) return error.PayloadTooLarge;
        try conn.write(try packet.encodePacket(conn.tx_buf, .v5, pk));
    }

    /// A client AUTH packet (3.15): the next step of the CONNECT exchange, or
    /// of a re-authentication (4.12.1). Anything out of sequence, without the
    /// connection's method, or when no hook is configured is a protocol error.
    fn handleAuth(b: *Broker, conn: *Connection, a: packet.Auth, now: i64) Error!Disposition {
        const mine = conn.auth_method orelse {
            conn.close_reason = .protocol_error;
            return error.ProtocolViolation;
        };
        // 3.15.2.2.2: an AUTH names its method.
        const method = a.properties.authentication_method orelse {
            conn.close_reason = .protocol_error;
            return error.ProtocolViolation;
        };
        if (b.config.extendedAuthFn == null or !std.mem.eql(u8, method, mine)) {
            conn.close_reason = .protocol_error;
            return error.ProtocolViolation;
        }
        const data = a.properties.authentication_data;
        if (conn.state == .awaiting_connect) {
            if (conn.auth_state != .connecting or a.reason_code != .continue_authentication) return error.ProtocolViolation;
            return b.extAuthStep(conn, .continue_auth, data, now);
        }
        switch (a.reason_code) {
            .re_authenticate => {
                if (conn.auth_state != .none) {
                    conn.close_reason = .protocol_error;
                    return error.ProtocolViolation;
                }
                conn.auth_state = .reauth;
                return b.extAuthStep(conn, .reauth, data, now);
            },
            .continue_authentication => {
                if (conn.auth_state != .reauth) {
                    conn.close_reason = .protocol_error;
                    return error.ProtocolViolation;
                }
                return b.extAuthStep(conn, .continue_auth, data, now);
            },
            else => {
                conn.close_reason = .protocol_error;
                return error.ProtocolViolation;
            },
        }
    }

    /// Refuse a CONNECT: the CONNACK in the client's version, then close.
    fn refuseConnect(b: *Broker, conn: *Connection, rc3: packet.ConnectReturnCode, rc5: packet.ReasonCode) Error!Disposition {
        _ = b;
        var cbuf: [128]u8 = undefined;
        try conn.lockedWrite(try connackRefusalFor(&cbuf, conn, rc3, rc5));
        return .close;
    }

    /// The forwardable properties of a message (`forwardable`) as owned
    /// property entries — how a Will, a retained message and a queued one
    /// keep them.
    fn ownedForward(b: *Broker, p: packet.Properties) Error![]u8 {
        const fwd = forwardable(p);
        const buf = try b.allocator.alloc(u8, try packet.propertyEntriesLen(fwd, .publish));
        _ = packet.encodePropertyEntries(buf, fwd, .publish) catch unreachable;
        return buf;
    }

    // ── persistent sessions ──────────────────────────────────────────────────

    /// Caller holds `mutex`.
    fn findSession(b: *Broker, client_id: []const u8) ?*Session {
        for (b.sessions.items) |x| {
            if (std.mem.eql(u8, x.clientId(), client_id)) return x;
        }
        return null;
    }

    /// A new, registered, unattached session. Caller holds `mutex`.
    fn createSession(b: *Broker, client_id: []const u8, owner: ?[]const u8) Error!*Session {
        const x = try b.allocator.create(Session);
        errdefer b.allocator.destroy(x);
        x.* = .{ .total_queued = &b.queued_total };
        @memcpy(x.client_id_buf[0..client_id.len], client_id);
        x.client_id_len = client_id.len;
        x.setOwner(owner);
        try x.inflight.ensureTotalCapacity(b.allocator, max_in_flight);
        errdefer x.inflight.deinit(b.allocator);
        try x.inbound_qos2.ensureTotalCapacity(b.allocator, max_in_flight);
        errdefer x.inbound_qos2.deinit(b.allocator);
        try b.sessions.append(b.allocator, x);
        return x;
    }

    /// Make `conn` the connection `x` delivers to. Caller holds `mutex`.
    fn attach(x: *Session, conn: *Connection) void {
        x.lock.lock();
        x.conn = conn;
        x.lock.unlock();
        conn.session = x;
        _ = x.refs.fetchAdd(1, .monotonic);
    }

    /// Take `conn`'s session offline, if it is still the one delivering.
    /// Caller holds `mutex`.
    fn park(b: *Broker, conn: *Connection) void {
        const x = conn.session orelse return;
        {
            x.lock.lock();
            defer x.lock.unlock();
            if (x.conn != conn) return; // taken over: the session lives on elsewhere
            x.conn = null;
            // From the close, not the last packet (5.0 3.1.2-23: kept for the
            // interval AFTER the connection closes): an idle keep-alive-0
            // connection that drops would otherwise lose its session at the
            // next sweep (review F3). The broker reads no clock;
            // `now_hint` is the latest time it was given — `TcpServer`'s
            // upkeep moves it every second.
            x.offline_since_ms = @max(conn.last_packet_ms, b.now_hint);
        }
        if (conn.version == .v5) {
            // 5.0: the session lasts its Session Expiry Interval past the
            // connection — and not at all when that is 0 (3.1.2.11.2).
            x.expiry_s = conn.session_expiry_s;
            if (conn.session_expiry_s == 0) b.discardSession(x);
        } else x.expiry_s = null;
    }

    /// Delete retained and queued messages whose 5.0 Message Expiry ran out
    /// (3.3.2-5): left in place they would hold `max_retained` /
    /// `max_retained_store_bytes` and the session queue bounds against live
    /// messages until something read past them (review F8).
    /// Caller holds `mutex`.
    fn sweepExpiredLocked(b: *Broker, now: i64) void {
        var i: usize = 0;
        while (i < b.retained.items.len) {
            const r = b.retained.items[i];
            if (b.retainedGone(r, now)) {
                b.removeRetainedAt(i); // swap-removes index i: one pass, not a rescan per item
                _ = b.messages_expired.fetchAdd(1, .monotonic);
                continue;
            }
            i += 1;
        }
        for (b.sessions.items) |x| {
            x.lock.lock();
            defer x.lock.unlock();
            const live = x.queue.items[x.queue_head..];
            var kept: usize = 0;
            for (live) |m| {
                if (m.expires_at) |at| if (at <= now) {
                    x.subBytes(m.bytes.len);
                    b.allocator.free(m.bytes);
                    _ = b.messages_expired.fetchAdd(1, .monotonic);
                    continue;
                };
                x.queue.items[x.queue_head + kept] = m;
                kept += 1;
            }
            x.queue.items.len = x.queue_head + kept;
        }
    }

    /// Whether a retained message is over at `now`: its own Message Expiry
    /// ran out (3.3.2-5), or it has none and is older than
    /// `Config.retain_expiry_interval_ms`.
    fn retainedGone(b: *const Broker, r: Retained, now: i64) bool {
        if (r.expires_at) |at| return at <= now;
        const limit = b.config.retain_expiry_interval_ms;
        if (limit == 0 or isSysTopic(r.topic)) return false; // `$SYS` is refreshed by publishSys
        return now -| r.stored_ms >= @as(i64, @intCast(@min(limit, std.math.maxInt(i64))));
    }

    /// A 5.0 Session Expiry Interval held to `Config.session_expiry_ms` when
    /// that is set (the broker may keep a session for less than asked; it
    /// says so in CONNACK).
    fn cappedExpiry(b: *const Broker, requested_s: u32) u32 {
        const cap_ms = b.config.session_expiry_ms;
        if (cap_ms == 0) return requested_s;
        const cap_s: u32 = @intCast(@min(std.math.divCeil(u64, cap_ms, 1000) catch unreachable, std.math.maxInt(u32) - 1));
        return @min(requested_s, cap_s);
    }

    /// Drop a session from the registry and the index; it is freed when its
    /// last reference goes. Caller holds `mutex`.
    fn discardSession(b: *Broker, x: *Session) void {
        if (std.mem.findScalar(*Session, b.sessions.items, x)) |i| _ = b.sessions.swapRemove(i);
        for (x.subs.items) |f| {
            b.indexRemove(f, .{ .session = x });
            b.subscription_bytes -= f.len;
            b.allocator.free(f);
            b.subscriptions_total -= 1;
        }
        x.subs.clearRetainingCapacity();
        x.registered = false;
        x.lock.lock();
        x.conn = null;
        x.lock.unlock();
        b.releaseSession(x);
    }

    fn releaseSession(b: *Broker, x: *Session) void {
        if (x.refs.fetchSub(1, .acq_rel) == 1) b.freeSession(x);
    }

    fn freeSession(b: *Broker, x: *Session) void {
        x.subBytes(x.queued_bytes); // what it still holds leaves the broker-wide total
        for (x.subs.items) |f| b.allocator.free(f);
        x.subs.deinit(b.allocator);
        for (x.queue.items[x.queue_head..]) |m| b.allocator.free(m.bytes);
        x.queue.deinit(b.allocator);
        for (x.inflight.items) |m| b.allocator.free(m.bytes);
        x.inflight.deinit(b.allocator);
        x.inbound_qos2.deinit(b.allocator);
        b.allocator.destroy(x);
    }

    /// Queue one QoS 1/2 message for `x`, or count it dropped. `props` are
    /// `msg.props` already as stored entries (the caller makes them once per
    /// fan-out). Caller holds `x.lock`. Never fails: a session that cannot
    /// take a message must not fail the publish that produced it.
    fn enqueueLocked(b: *Broker, x: *Session, msg: Outgoing, qos: QoS, ids: []const u32, props: []const u8) void {
        const len = msg.topic.len + msg.payload.len + props.len + ids.len * 4;
        if (x.queuedLen() >= b.config.max_queued_messages or
            x.queued_bytes + len > b.config.max_queued_bytes or
            !x.addBytes(len, b.config.max_queued_bytes_total))
        {
            b.countDrop(x);
            return;
        }
        const bytes = b.allocator.alignedAlloc(u8, .@"4", len) catch {
            x.undoBytes(len);
            b.countDrop(x);
            return;
        };
        var at: usize = 0;
        for ([_][]const u8{ std.mem.sliceAsBytes(ids), msg.topic, msg.payload, props }) |part| {
            @memcpy(bytes[at..][0..part.len], part);
            at += part.len;
        }
        x.queue.append(b.allocator, .{
            .bytes = bytes,
            .topic_len = msg.topic.len,
            .payload_len = msg.payload.len,
            .props_len = props.len,
            .ids_len = ids.len,
            .expires_at = msg.expires_at,
            .retain = msg.retain,
            .qos = qos,
        }) catch {
            x.undoBytes(len);
            b.allocator.free(bytes);
            b.countDrop(x);
            return;
        };
    }

    /// Caller holds `x.lock`.
    fn countDrop(b: *Broker, x: *Session) void {
        x.drops += 1;
        b.countQueueDrop();
    }

    /// The one place a dropped delivery is counted: `queueDrops` and `$SYS`
    /// `publish/messages/dropped` move together.
    fn countQueueDrop(b: *Broker) void {
        _ = b.queue_drops.fetchAdd(1, .monotonic);
        _ = b.stats.publish_dropped.fetchAdd(1, .monotonic);
    }

    /// Send what the session owes this connection, while `conn` is the
    /// session's connection and the client's window has room: first in-flight
    /// messages a resume marked for resending (oldest first, 4.6.0-1; with DUP
    /// and their original ids, or as PUBREL once released), then queued ones,
    /// which move into flight. Caller holds `conn.tx_lock`. A failed write
    /// leaves its message in flight, so it goes again on the next resume.
    fn pumpLocked(b: *Broker, conn: *Connection, x: *Session, now: i64) Error!void {
        // 5.0: never more unacknowledged than the client takes (3.3.4-9) —
        // counting only what is on THIS connection's wire.
        const window = @min(max_in_flight, conn.client_receive_maximum);
        while (true) {
            var bytes: []const u8 = undefined;
            var is_publish = true;
            {
                x.lock.lock();
                defer x.lock.unlock();
                if (x.conn != conn or conn.state != .connected) return;
                var on_wire: usize = 0;
                var next_resend: ?usize = null;
                for (x.inflight.items, 0..) |m, i| {
                    if (!m.resend) on_wire += 1 else if (next_resend == null) next_resend = i;
                }
                if (on_wire >= window) return;
                if (next_resend) |i| {
                    const m = &x.inflight.items[i];
                    m.resend = false;
                    if (m.released) {
                        is_publish = false;
                        bytes = try packet.encodePacket(conn.tx_buf, conn.version, .{ .pubrel = .{ .packet_id = m.id } });
                    } else {
                        // Expiry is not applied once a PUBLISH has gone
                        // (4.3.3-7): a resend carries at least one second.
                        const expiry: ?u32 = if (m.expires_at) |at| secondsLeft(at, now, 1) else null;
                        const p = deliveryPacket(conn, m.outgoing(), m.qos, m.retain, true, m.id, m.ids(), expiry);
                        // Too large for the client that came back: discarded
                        // as if delivered (3.1.2-25, review F6).
                        if (!b.fits(conn, p)) {
                            b.allocator.free(x.inflight.orderedRemove(i).bytes);
                            continue;
                        }
                        bytes = b.encodeDelivery(conn, p) catch {
                            b.allocator.free(x.inflight.orderedRemove(i).bytes);
                            b.countDrop(x);
                            continue;
                        };
                    }
                } else {
                    if (x.inflight.items.len >= max_in_flight) return;
                    var m = x.popQueue() orelse return;
                    // Waited past its Message Expiry: deleted, not sent (3.3.2-5).
                    const expiry = remainingExpiry(m.expires_at, now) orelse {
                        b.allocator.free(m.bytes);
                        _ = b.messages_expired.fetchAdd(1, .monotonic);
                        continue;
                    };
                    // Read access may have been revoked while it waited
                    // (`Config.acl_check_delivery`; the hook runs under
                    // `x.lock` here, with the same rules as under `mutex`).
                    if (!b.deliveryAllowed(conn.clientId(), conn.usernameOpt(), m.topicName())) {
                        b.allocator.free(m.bytes);
                        continue;
                    }
                    if (m.qos == .at_most_once) {
                        // A QoS 0 message kept for the offline session
                        // (`Config.queue_qos0_messages`): sent once, with no
                        // id, no window slot and nothing to wait for.
                        const p0 = deliveryPacket(conn, m.outgoing(), .at_most_once, m.retain, false, 0, m.ids(), expiry);
                        defer b.allocator.free(m.bytes);
                        if (!b.fits(conn, p0)) continue;
                        bytes = b.encodeDelivery(conn, p0) catch {
                            b.countDrop(x);
                            continue;
                        };
                        // `bytes` is a copy in `tx_buf`, so `m` can go; the
                        // write happens below, off `x.lock`.
                    } else {
                        m.id = x.allocId();
                        // Cannot fail for size in 3.1.1: every message was held to
                        // `max_packet_size` when it arrived, and `tx_buf` has
                        // `tx_headroom` for the id. Under 5.0 the client's own limit
                        // can refuse it; it is dropped then, as if delivered.
                        const p = deliveryPacket(conn, m.outgoing(), m.qos, m.retain, false, m.id, m.ids(), expiry);
                        if (!b.fits(conn, p)) {
                            b.allocator.free(m.bytes);
                            continue;
                        }
                        bytes = b.encodeDelivery(conn, p) catch {
                            b.allocator.free(m.bytes);
                            b.countDrop(x);
                            continue;
                        };
                        x.inflight.appendAssumeCapacity(m);
                    }
                }
            }
            try conn.write(bytes);
            if (is_publish) _ = b.stats.publish_sent.fetchAdd(1, .monotonic);
        }
    }

    /// A resume (spec 4.4): every in-flight message of `x` is owed again —
    /// unacknowledged PUBLISHes with DUP, released QoS 2 ones as PUBREL — and
    /// `pumpLocked` sends them, oldest first, within the NEW connection's
    /// Receive Maximum and Maximum Packet Size (review F6: they
    /// used to go all at once, whatever the client announced). Caller holds
    /// `conn.tx_lock`.
    fn resendLocked(b: *Broker, conn: *Connection, x: *Session, now: i64) Error!void {
        {
            x.lock.lock();
            defer x.lock.unlock();
            if (x.conn != conn) return;
            for (x.inflight.items) |*m| m.resend = true;
        }
        try b.pumpLocked(conn, x, now);
    }

    /// Caller holds `mutex`. Supersede any live connection sharing the new
    /// connection's client-id.
    /// True when `conn`'s client id belongs to a different username: the
    /// persistent session `existing`, or a live connection `takeover` would
    /// end. Caller holds `mutex`.
    fn claimedByAnother(b: *Broker, conn: *Connection, existing: ?*Session) bool {
        const mine = conn.usernameOpt();
        if (existing) |x| if (!optEql(x.ownerOpt(), mine)) return true;
        for (b.connections.items) |other| {
            // Only an established connection holds the id: one still in (or
            // refused at) its own CONNECT has not claimed anything.
            if (other == conn or other.state != .connected) continue;
            if (!std.mem.eql(u8, other.clientId(), conn.clientId())) continue;
            if (!optEql(other.usernameOpt(), mine)) return true;
        }
        return false;
    }

    /// Connections a take-over superseded, each referenced; closed by
    /// `tellSuperseded` once `mutex` is released (5.0: after the DISCONNECT 0x8E
    /// it is owed, 3.1.4-3). Never a transport call under `mutex`: one may suspend
    /// its task, and under an `Io` that runs several tasks on a thread the next one
    /// to want this spinlock then spins where the holder would have to resume.
    const Superseded = struct {
        conn: ?*Connection = null,
    };

    fn takeover(b: *Broker, newconn: *Connection, owed: *Superseded) void {
        const id = newconn.clientId();
        for (b.connections.items) |other| {
            if (other == newconn) continue;
            // Only an established connection holds the id (as in
            // `claimedByAnother`): one still inside its own CONNECT has not
            // claimed it, and superseding it raced that CONNECT — its state
            // was set back to `.connected` afterwards and the two could each
            // supersede the other (review F1).
            if (other.state != .connected) continue;
            if (std.mem.eql(u8, other.clientId(), id)) {
                b.dropSubscriptions(other);
                other.state = .disconnected;
                // `tellSuperseded` wakes its (possibly keep_alive_0, forever-blocked)
                // read loop (FIX C). It is NOT freed here — its own owner thread
                // frees it via `remove`, which waits for this reference.
                _ = other.refs.fetchAdd(1, .acquire);
                owed.conn = other;
                // At most one: an id is claimed under `mutex`, and each claim ends
                // the one before it.
                return;
            }
        }
    }

    /// Best effort: the DISCONNECT goes only when the connection's `tx_lock`
    /// is free right now. A writer holding it may be blocked on the very dead
    /// peer this take-over is about; waiting for it would stall the new
    /// connection, and the close below is what wakes that writer (FIX C,
    /// review F2).
    fn tellSuperseded(b: *Broker, owed: *const Superseded) void {
        _ = b;
        const other = owed.conn orelse return;
        if (other.version == .v5 and other.tx_lock.tryLock()) {
            defer other.tx_lock.unlock();
            var buf: [4]u8 = undefined;
            if (packet.encodePacket(&buf, .v5, .{ .disconnect = .{ .reason_code = .session_taken_over } })) |bytes| {
                other.write(bytes) catch {};
            } else |_| {}
        }
        other.transport.close(); // FIX C
        _ = other.refs.fetchSub(1, .release);
    }

    fn handleSubscribe(b: *Broker, conn: *Connection, s: packet.Subscribe, now: i64) Error!void {
        // Validate the filter count BEFORE registering anything (a >max
        // SUBSCRIBE is rejected as a whole, never partial-registered).
        var count: usize = 0;
        var count_it = s.iterator();
        while (count_it.next()) |_| {
            count += 1;
            if (count > max_filters_per_subscribe) return error.TooManySubscriptions;
        }
        const v5 = conn.version == .v5;
        // 5.0: the packet's Subscription Identifier names every filter in it
        // (3.8.2.1.2); it comes back on each message they deliver.
        const sub_id: u32 = if (v5) s.properties.subscription_ids.first() orelse 0 else 0;

        var codes: [max_filters_per_subscribe]u8 = undefined;
        var n: usize = 0;

        // Retained messages matching a newly-granted filter, snapshotted (owned
        // dups) under the lock so their delivery writes happen off it.
        var retsnap: std.ArrayListUnmanaged(RetSnap) = .empty;
        // What this SUBSCRIBE added to `retained_in_flight`: given back when
        // the copies are freed, which is after the last of them was written.
        var held: usize = 0;
        defer {
            for (retsnap.items) |r| {
                b.allocator.free(r.topic);
                b.allocator.free(r.payload);
                b.allocator.free(r.props);
            }
            retsnap.deinit(b.allocator);
            _ = b.retained_in_flight.fetchSub(held, .monotonic);
        }

        {
            b.mutex.lock();
            defer b.mutex.unlock();
            b.now_hint = @max(b.now_hint, now);
            // Filters already walked in THIS packet. A duplicate filter is a
            // legal QoS update (§3.8.4-3) and still gets its SUBACK code, but
            // re-sending the retained set for it is pure amplification.
            var walked: [max_filters_per_subscribe][]const u8 = undefined;
            var walked_n: usize = 0;
            var snap_bytes: usize = 0;
            var truncated = false;
            var examined: usize = 0;
            // ⛔ A connection a take-over has superseded may still be working
            // through packets it had already received. It must not register
            // anything: its session — if it had one — now belongs to the new
            // connection, or was discarded, and a filter added to a discarded
            // session would stay in the index pointing at freed memory (found
            // by the stress pass). Read under `mutex`, which is what
            // `takeover` and `discardSession` write these under.
            const live = b.ownsRouting(conn);
            var it = s.iterator();
            while (it.next()) |req| {
                // 3.1.1 has one failure code; 5.0 says which failure.
                var code: packet.ReasonCode = .unspecified_error;
                var granted: QoS = .at_most_once;
                var reg: Registered = .refused;
                var shared = false;
                if (!live) {} else if (topic.validateFilter(req.filter)) |_| filter: {
                    // A Shared Subscription is matched — and so authorized —
                    // by its `{filter}` part, the topics it actually reads.
                    const inner = (splitShared(req.filter) catch {
                        code = .topic_filter_invalid;
                        break :filter;
                    }) orelse req.filter;
                    shared = inner.len != req.filter.len;
                    if (!b.aclAllows(conn, inner, .subscribe, false)) {
                        code = .not_authorized;
                        break :filter;
                    }
                    granted = minQos(req.qos, b.config.maximum_qos);
                    reg = try b.registerSubscription(conn, req.filter, req, granted, sub_id);
                    code = if (reg == .refused) .quota_exceeded else packet.ReasonCode.granted(granted);
                } else |_| {
                    code = .topic_filter_invalid;
                }
                codes[n] = if (v5) @backingInt(code) else if (reg == .refused) packet.suback_failure else @backingInt(granted);
                n += 1;
                // Retained messages at subscribe (3.3.1.3), as 5.0's Retain
                // Handling allows — and never for a Shared Subscription (4.8.2).
                const send_retained = reg != .refused and !shared and switch (req.retain_handling) {
                    .send_on_subscribe => true,
                    .send_if_new => reg == .added,
                    .never => false,
                };
                if (send_retained and !alreadyWalked(walked[0..walked_n], req.filter)) {
                    walked[walked_n] = req.filter;
                    walked_n += 1;
                    for (b.retained.items) |r| {
                        if (b.config.max_retained_examined != 0) {
                            if (examined >= b.config.max_retained_examined) {
                                truncated = true;
                                break;
                            }
                            examined += 1;
                        }
                        if (!topic.matches(req.filter, r.topic)) continue;
                        if (b.retainedGone(r, now)) continue; // gone (3.3.2-5, retain_expiry_interval_ms)
                        if (!b.deliveryAllowed(conn.clientId(), conn.usernameOpt(), r.topic)) continue;
                        // The envelope is checked BEFORE the dup, so a
                        // truncated walk costs nothing rather than one more
                        // copy of the largest payload in the store.
                        // And the copies of ALL subscribers together: each is
                        // held until its client has taken it, so without this
                        // a thousand slow subscribers held a thousand envelopes.
                        const in_flight_max = b.config.max_retained_in_flight_bytes;
                        if (retsnap.items.len >= b.config.max_retained_deliveries or
                            snap_bytes + r.bytes() > b.config.max_retained_bytes or
                            (in_flight_max != 0 and b.retained_in_flight.load(.monotonic) + r.bytes() > in_flight_max))
                        {
                            truncated = true;
                            break;
                        }
                        const t = try b.allocator.dupe(u8, r.topic);
                        const pl = b.allocator.dupe(u8, r.payload) catch |e| {
                            b.allocator.free(t);
                            return e;
                        };
                        const pr = b.allocator.dupe(u8, r.props) catch |e| {
                            b.allocator.free(t);
                            b.allocator.free(pl);
                            return e;
                        };
                        retsnap.append(b.allocator, .{
                            .topic = t,
                            .payload = pl,
                            .props = pr,
                            .qos = minQos(r.qos, granted),
                            .expires_at = r.expires_at,
                            .sub_id = sub_id,
                        }) catch |e| {
                            b.allocator.free(t);
                            b.allocator.free(pl);
                            b.allocator.free(pr);
                            return e;
                        };
                        snap_bytes += r.bytes();
                        held += r.bytes();
                        _ = b.retained_in_flight.fetchAdd(r.bytes(), .monotonic);
                    }
                }
            }
            if (truncated) _ = b.retained_truncations.fetchAdd(1, .monotonic);
            if (n == 0) return error.ProtocolViolation; // empty SUBSCRIBE (spec 3.8.3-3)
        }

        // SUBACK first (spec 3.9), then the matching retained messages
        // (spec 3.3.1.3) — both under this connection's tx_lock.
        conn.tx_lock.lock();
        defer conn.tx_lock.unlock();
        var sbuf: [8 + max_filters_per_subscribe]u8 = undefined;
        try conn.write(try packet.encodePacket(&sbuf, conn.version, .{ .suback = .{ .packet_id = s.packet_id, .codes = codes[0..n] } }));
        for (retsnap.items) |r| {
            const ids: []const u32 = if (r.sub_id != 0) &.{r.sub_id} else &.{};
            const msg = Outgoing{
                .topic = r.topic,
                .payload = r.payload,
                .props = packet.decodePropertyEntries(r.props, .publish) catch .{},
                .expires_at = r.expires_at,
                .retain = true,
            };
            if (conn.session) |x| if (r.qos != .at_most_once) {
                // A persistent session's QoS 1/2 goes through its queue, so
                // the id is the session's and survives a reconnect.
                x.lock.lock();
                b.enqueueLocked(x, msg, r.qos, ids, r.props);
                x.lock.unlock();
                continue;
            };
            try b.deliverLocked(conn, msg, r.qos, true, ids, now);
        }
        if (conn.session) |x| try b.pumpLocked(conn, x, now);
    }

    /// Whether `conn` may still change its subscriptions: it has not been
    /// superseded, and its session, if any, is still registered and still
    /// delivering to it. Caller holds `mutex`.
    fn ownsRouting(b: *Broker, conn: *Connection) bool {
        _ = b;
        if (conn.state != .connected) return false;
        const x = conn.session orelse return true;
        return x.registered and x.conn == conn;
    }

    /// Who holds `conn`'s subscriptions: its persistent session, or itself.
    fn ownerOf(conn: *Connection) Owner {
        return if (conn.session) |x| .{ .session = x } else .{ .conn = conn };
    }

    /// The filter list `ownerOf(conn)` keeps. Caller holds `mutex`.
    fn subsOf(conn: *Connection) *std.ArrayListUnmanaged([]u8) {
        return if (conn.session) |x| &x.subs else &conn.subs;
    }

    fn alreadyWalked(seen: []const []const u8, filter: []const u8) bool {
        for (seen) |f| {
            if (std.mem.eql(u8, f, filter)) return true;
        }
        return false;
    }

    const Registered = enum { added, replaced, refused };

    /// Add (or, for an exact re-subscribe, replace — QoS and options, spec
    /// 3.8.4-3) a subscription. `.refused` (no mutation) when a cap would be
    /// exceeded by a genuinely new filter, or the filter is too deeply nested —
    /// the caller reports that per filter in its SUBACK. `.added` tells Retain
    /// Handling 1 the subscription is new. Caller holds `mutex`; `filter` is
    /// validated, Shared ones included.
    fn registerSubscription(b: *Broker, conn: *Connection, filter: []const u8, sub: packet.Subscription, granted: QoS, sub_id: u32) Error!Registered {
        const ref = SubRef{
            .owner = ownerOf(conn),
            .qos = granted,
            .no_local = sub.no_local,
            .retain_as_published = sub.retain_as_published,
            .sub_id = sub_id,
        };
        const subs = subsOf(conn);
        for (subs.items) |f| {
            if (std.mem.eql(u8, f, filter)) {
                b.indexUpdate(filter, ref);
                return .replaced;
            }
        }
        if (b.subscriptions_total >= b.config.max_subscriptions_total) return .refused;
        if (b.config.max_subscription_bytes_total != 0 and
            b.subscription_bytes +| filter.len > b.config.max_subscription_bytes_total) return .refused;
        if (subs.items.len >= b.config.max_subscriptions_per_conn) return .refused;
        // Trie nodes are the real memory of a long filter (a Shared
        // Subscription lives in a flat group list, not in the trie).
        if ((splitShared(filter) catch unreachable) == null and
            b.index.nodes +| b.index.missingNodes(filter) > b.config.max_subscription_nodes) return .refused;
        const inner = (splitShared(filter) catch unreachable) orelse filter;
        var level_count: usize = 0;
        var lv = std.mem.splitScalar(u8, inner, '/');
        while (lv.next()) |_| {
            level_count += 1;
            if (level_count > max_filter_levels) return .refused;
        }

        const owned = try b.allocator.dupe(u8, filter);
        errdefer b.allocator.free(owned);
        try subs.append(b.allocator, owned);
        errdefer subs.items.len -= 1; // undo the append on a later failure
        try b.indexAdd(filter, ref);
        b.subscriptions_total += 1;
        b.subscription_bytes += filter.len;
        return .added;
    }

    fn handleUnsubscribe(b: *Broker, conn: *Connection, u: packet.Unsubscribe) Error!void {
        // 5.0: one reason code per filter — Success, or No subscription
        // existed (3.11.3). 3.1.1's UNSUBACK carries none.
        var codes: [max_filters_per_subscribe]u8 = undefined;
        var n: usize = 0;
        {
            b.mutex.lock();
            defer b.mutex.unlock();
            const owner = ownerOf(conn);
            const subs = subsOf(conn);
            // Same reason as in `handleSubscribe`: a superseded connection
            // must not edit a session that is no longer its own.
            const live = b.ownsRouting(conn);
            var it = u.iterator();
            while (it.next()) |filter| {
                var removed = false;
                var i: usize = 0;
                while (live and i < subs.items.len) {
                    if (std.mem.eql(u8, subs.items[i], filter)) {
                        b.indexRemove(filter, owner);
                        b.subscription_bytes -= subs.items[i].len;
                        b.allocator.free(subs.items[i]);
                        _ = subs.swapRemove(i);
                        b.subscriptions_total -= 1;
                        removed = true;
                        continue; // a filter appears once per conn; scan on defensively
                    }
                    i += 1;
                }
                if (n < codes.len) {
                    codes[n] = @backingInt(if (removed) packet.ReasonCode.success else .no_subscription_existed);
                    n += 1;
                } else if (conn.version == .v5) return error.TooManySubscriptions;
            }
        }
        var ubuf: [8 + max_filters_per_subscribe]u8 = undefined;
        try conn.lockedWrite(try packet.encodePacket(&ubuf, conn.version, .{ .unsuback = .{
            .packet_id = u.packet_id,
            .codes = if (conn.version == .v5) codes[0..n] else &.{},
        } }));
    }

    fn handlePublish(b: *Broker, conn: *Connection, pub_pkt: packet.Publish, now: i64) Error!Disposition {
        const v5 = conn.version == .v5;
        _ = b.stats.publish_received.fetchAdd(1, .monotonic);
        // No retained store: refused whole (3.2.2.3.5 for 5.0; 3.1.1 can only
        // close). mosquitto.conf(5) `retain_available`: "Clients that send a
        // message with the retain bit will be disconnected".
        if (pub_pkt.retain and !b.config.retain_available) {
            conn.close_reason = .retain_not_supported;
            return error.ProtocolViolation;
        }
        if (@backingInt(pub_pkt.qos) > @backingInt(b.config.maximum_qos)) {
            conn.close_reason = .qos_not_supported; // 3.2.2-12
            return error.ProtocolViolation;
        }
        var topic_name = pub_pkt.topic;
        if (v5) {
            // A client never sends a Subscription Identifier (3.3.4-6).
            if (!pub_pkt.properties.subscription_ids.isEmpty()) {
                conn.close_reason = .protocol_error;
                return error.ProtocolViolation;
            }
            if (pub_pkt.properties.topic_alias) |alias| topic_name = try b.resolveAlias(conn, alias, pub_pkt.topic);
        }

        if (pub_pkt.qos == .exactly_once) {
            // An id this client already has a PUBREC for is the same message
            // again — it never saw the PUBREC, or reconnected and resent
            // (spec 4.3.3): answer it again and route nothing, so exactly
            // once stays exactly once. Not even the tap sees it a second time.
            if (b.inboundKnown(conn, pub_pkt.packet_id)) {
                try b.writeAck(conn, .pubrec, pub_pkt.packet_id, .success);
                return .keep;
            }
            // More unreleased QoS 2 messages than the window: the client is
            // not sending PUBRELs, and an unbounded set is the alternative.
            if (!b.inboundRoom(conn)) {
                conn.close_reason = .receive_maximum_exceeded; // 3.3.4-7
                return error.ProtocolViolation;
            }
        }

        // 5.0 tells the publisher what became of it (3.4.2.1); 3.1.1 cannot.
        var reason: packet.ReasonCode = .success;
        // Payload Format Indicator = UTF-8 (3.3.2.3.2): checked before the ACL
        // and the tap see the message. QoS 0 has no ack to carry the verdict,
        // so it is a DISCONNECT 0x99 (5.0 3.3.2.3.2: the Server may use the
        // ack or a DISCONNECT with Reason Code 0x99).
        const bad_format = v5 and b.config.validate_payload_format and
            pub_pkt.properties.payload_format == .utf8 and
            !std.unicode.utf8ValidateSlice(pub_pkt.payload);
        if (bad_format and pub_pkt.qos == .at_most_once) {
            conn.close_reason = .payload_format_invalid;
            return error.ProtocolViolation;
        }
        // ACL (FIX D): a denied PUBLISH is silently dropped — not retained, not
        // fanned out — but still acknowledged so the publisher stays
        // well-behaved (under 5.0 with 0x87 Not authorized).
        if (bad_format) {
            reason = .payload_format_invalid;
        } else if (isSysTopic(topic_name)) {
            // `$SYS/` is the broker's own: a client cannot write there
            // (mosquitto drops it too) -- not retained, not delivered, and
            // under 5.0 the ack says 0x87. Only `publish`/`publishSys` may.
            reason = .not_authorized;
        } else if (b.aclAllows(conn, topic_name, .publish, pub_pkt.retain)) routed: {
            // Tap before delivery: what the broker took is a fact even if
            // fan-out then fails, and `fanout` can return an error. A refusal
            // must come before `fanout` (which also writes the retained store)
            // and before the PUBACK below — acknowledging a message the tap
            // could not take is exactly what the verdict exists to prevent.
            if (b.config.onPublishFn) |tap| {
                switch (tap(b.config.publish_ctx, topic_name, pub_pkt.payload, pub_pkt.qos, pub_pkt.retain)) {
                    .accept => {},
                    .refuse => {
                        _ = b.tap_refusals.fetchAdd(1, .monotonic);
                        return .close;
                    },
                    .consume => break :routed,
                }
            }
            const matched = try b.fanout(.{
                .topic = topic_name,
                .payload = pub_pkt.payload,
                .props = forwardable(pub_pkt.properties),
                .retain = pub_pkt.retain,
                .expires_at = if (pub_pkt.properties.message_expiry_interval) |e| now +| @as(i64, e) * 1000 else null,
                .origin = conn.clientId(),
            }, pub_pkt.qos, now);
            if (matched == 0) reason = .no_matching_subscribers;
        } else reason = .not_authorized;

        // Acknowledge: QoS 1 PUBACK; QoS 2 PUBREC, the id remembered until
        // the PUBREL — recorded only now, after routing, so a fan-out that
        // failed leaves a resend free to be routed; and not at all after a
        // refusing 5.0 PUBREC, whose id is free at once (4.3.3-9). QoS 0:
        // nothing.
        switch (pub_pkt.qos) {
            .at_most_once => {},
            .at_least_once => try b.writeAck(conn, .puback, pub_pkt.packet_id, reason),
            .exactly_once => {
                if (!(v5 and reason.isError())) b.recordInbound(conn, pub_pkt.packet_id);
                try b.writeAck(conn, .pubrec, pub_pkt.packet_id, reason);
            },
        }
        return .keep;
    }

    /// One PUBACK/PUBREC/PUBREL/PUBCOMP in the connection's version; the
    /// reason code only goes out under 5.0.
    fn writeAck(b: *Broker, conn: *Connection, comptime kind: packet.PacketType, id: u16, reason: packet.ReasonCode) Error!void {
        _ = b;
        var buf: [128]u8 = undefined;
        const ack = packet.Ack{ .packet_id = id, .reason_code = if (conn.version == .v5) reason else .success };
        try conn.lockedWrite(try encodeWithReason(&buf, conn, @unionInit(packet.Packet, @tagName(kind), ack), ackReasonText(conn, reason)));
    }

    /// The topic a 5.0 PUBLISH with a Topic Alias names (3.3.2.3.4): its own,
    /// recorded under the alias, or the one the alias was set to. An alias
    /// above `Config.topic_alias_maximum` is 0x94; an empty topic on an alias
    /// never set is a Protocol Error. Owner thread only.
    fn resolveAlias(b: *Broker, conn: *Connection, alias: u16, topic_name: []const u8) Error![]const u8 {
        if (alias > b.config.topic_alias_maximum) {
            conn.close_reason = .topic_alias_invalid; // 3.3.2-12
            return error.ProtocolViolation;
        }
        if (conn.aliases.len == 0) {
            conn.aliases = try b.allocator.alloc(?[]u8, b.config.topic_alias_maximum);
            @memset(conn.aliases, null);
        }
        const slot = &conn.aliases[alias - 1];
        if (topic_name.len == 0) {
            return slot.* orelse {
                conn.close_reason = .protocol_error;
                return error.ProtocolViolation;
            };
        }
        const owned = try b.allocator.dupe(u8, topic_name);
        if (slot.*) |old| b.allocator.free(old);
        slot.* = owned;
        return topic_name;
    }

    // ── QoS 2 (spec 4.3.3) ───────────────────────────────────────────────────

    /// Whether inbound QoS 2 `id` is between PUBREC and PUBREL.
    fn inboundKnown(b: *Broker, conn: *Connection, id: u16) bool {
        _ = b;
        const x = conn.session orelse return conn.hasInbound(id);
        x.lock.lock();
        defer x.lock.unlock();
        return std.mem.findScalar(u16, x.inbound_qos2.items, id) != null;
    }

    fn inboundRoom(b: *Broker, conn: *Connection) bool {
        _ = b;
        const x = conn.session orelse return conn.inbound_len < conn.inbound_qos2.len;
        x.lock.lock();
        defer x.lock.unlock();
        return x.inbound_qos2.items.len < max_in_flight;
    }

    /// Caller checked `inboundRoom` (capacity is reserved, so no failure).
    fn recordInbound(b: *Broker, conn: *Connection, id: u16) void {
        _ = b;
        const x = conn.session orelse {
            if (conn.inbound_len >= conn.inbound_qos2.len) return;
            conn.inbound_qos2[conn.inbound_len] = id;
            conn.inbound_len += 1;
            return;
        };
        x.lock.lock();
        defer x.lock.unlock();
        if (x.inbound_qos2.items.len < max_in_flight) x.inbound_qos2.appendAssumeCapacity(id);
    }

    /// PUBREL from the client: inbound `id` is released. The id is forgotten
    /// (a PUBLISH reusing it is a new message, 4.3.3-12) and PUBCOMP answers
    /// whether or not it was known (4.3.3-11) — a client resuming a session
    /// resends PUBRELs the broker may have answered already; 5.0 says so with
    /// 0x92 Packet Identifier not found.
    fn handlePubrel(b: *Broker, conn: *Connection, id: u16) Error!void {
        var known = false;
        if (conn.session) |x| {
            x.lock.lock();
            if (std.mem.findScalar(u16, x.inbound_qos2.items, id)) |i| {
                _ = x.inbound_qos2.swapRemove(i);
                known = true;
            }
            x.lock.unlock();
        } else known = conn.removeInbound(id);
        try b.writeAck(conn, .pubcomp, id, if (known) .success else .packet_identifier_not_found);
    }

    /// PUBREC from the client for an outbound QoS 2 delivery: PUBREL goes
    /// out and PUBCOMP is awaited (4.3.3). From here on a resume resends the
    /// PUBREL, never the message (4.3.3-6). One for an id not pending gets a
    /// PUBREL all the same — the client is waiting for it whatever the broker
    /// lost — under 5.0 with 0x92 Packet Identifier not found. A 5.0 PUBREC
    /// with a failure code ends the delivery instead — no PUBREL (4.4.0-2);
    /// 3.1.1 has no such code.
    fn handlePubrec(b: *Broker, conn: *Connection, ack: packet.Ack, now: i64) Error!void {
        const id = ack.packet_id;
        conn.tx_lock.lock();
        defer conn.tx_lock.unlock();
        if (ack.reason_code.isError()) {
            if (conn.session) |x| {
                ackInflight(b.allocator, x, conn, id, .pubrec);
                try b.pumpLocked(conn, x, now);
            } else if (conn.pendingPhase(id) == .pubrec) {
                conn.removePending(id);
                try b.pumpConnQueue(conn, now);
            }
            return;
        }
        var known = false;
        if (conn.session) |x| {
            x.lock.lock();
            if (x.conn == conn) for (x.inflight.items) |*m| {
                if (m.id == id and m.qos == .exactly_once) {
                    m.released = true;
                    known = true;
                }
            };
            x.lock.unlock();
        } else if (conn.pendingIndex(id)) |i| {
            // A QoS 1 id is not a QoS 2 delivery (review F11).
            if (conn.pending[i].phase != .puback) {
                conn.pending[i].phase = .pubcomp;
                known = true;
            }
        }
        var buf: [128]u8 = undefined;
        const reason: packet.ReasonCode = if (known or conn.version != .v5) .success else .packet_identifier_not_found;
        try conn.write(try encodeWithReason(&buf, conn, .{ .pubrel = .{ .packet_id = id, .reason_code = reason } }, ackReasonText(conn, reason)));
    }

    /// PUBACK (QoS 1) or PUBCOMP (QoS 2): outbound `id` is delivered. One for
    /// an id not waiting in that phase is ignored — a duplicate after a
    /// resume, or a stray. A 5.0 PUBACK with a failure code ends the delivery
    /// the same way (4.4.0-2: never resent).
    fn handleOutboundDone(b: *Broker, conn: *Connection, id: u16, phase: Outbound.Phase, now: i64) Error!void {
        conn.tx_lock.lock();
        defer conn.tx_lock.unlock();
        if (conn.session) |x| {
            // A freed window slot is the cue to send the next queued
            // message — nothing else would.
            ackInflight(b.allocator, x, conn, id, phase);
            try b.pumpLocked(conn, x, now);
        } else if (conn.pendingPhase(id) == phase) {
            conn.removePending(id);
            try b.pumpConnQueue(conn, now);
        }
    }

    fn fanout(b: *Broker, msg: Outgoing, qos: QoS, now: i64) Error!usize {
        var targets: std.ArrayListUnmanaged(Target) = .empty;
        defer targets.deinit(b.allocator);
        // The Subscription Identifiers of every target, each target's a run.
        var ids: std.ArrayListUnmanaged(u32) = .empty;
        defer ids.deinit(b.allocator);
        // The forwardable properties as stored entries, made once for every
        // session that queues the message.
        var stored_props: []u8 = &.{};
        defer b.allocator.free(stored_props);
        var matched: usize = 0;

        {
            b.mutex.lock();
            defer b.mutex.unlock();
            b.now_hint = @max(b.now_hint, now);

            // Retained store (spec 3.3.1.3): empty payload clears, else set.
            if (msg.retain) {
                if (msg.payload.len == 0) {
                    b.clearRetained(msg.topic);
                } else {
                    try b.storeRetained(msg, qos);
                }
            }

            var matches: std.ArrayListUnmanaged(SubRef) = .empty;
            defer matches.deinit(b.allocator);
            // Bounded per-PUBLISH match walk (fan-out envelope): a single
            // publish can gather at most `max_fanout_matches` matches, so a
            // pathological wildcard/overlap set can't amplify one publish into
            // unbounded work. A truncated walk is surfaced via the counter.
            var capped = try b.index.collect(b.allocator, msg.topic, &matches, b.config.max_fanout_matches);
            // One member of each matching Shared Subscription (4.8.2).
            var groups: std.ArrayListUnmanaged(*Shared) = .empty;
            defer groups.deinit(b.allocator);
            if (try b.shared_index.collect(b.allocator, msg.topic, &groups, b.config.max_fanout_matches)) capped = true;
            for (groups.items) |g| {
                if (matches.items.len >= b.config.max_fanout_matches) {
                    capped = true;
                    break;
                }
                if (b.pickShared(g, msg.topic)) |m| try matches.append(b.allocator, m);
            }
            if (capped) _ = b.fanout_truncations.fetchAdd(1, .monotonic);

            // Collapse to one entry per owner at its highest granted QoS
            // (overlapping filters → a single copy, spec behavior), its RETAIN
            // flag kept if any of its subscriptions keeps it (5.0 Retain As
            // Published). A No Local subscription never takes the publisher's
            // own message (3.8.3-3).
            //
            // One pass over `matches` with a pointer-keyed map from owner to
            // its slot: O(matches), not O(owners x matches) under `mutex`
            // (review R-MQ-2). Owners keep the order of their first match.
            var owners: std.ArrayListUnmanaged(SubRef) = .empty;
            defer owners.deinit(b.allocator);
            const no_owner = std.math.maxInt(usize);
            const owner_of = try b.allocator.alloc(usize, matches.items.len);
            defer b.allocator.free(owner_of);
            var slot_of: std.AutoHashMapUnmanaged(OwnerKey, usize) = .empty;
            defer slot_of.deinit(b.allocator);
            for (matches.items, owner_of) |ref, *slot| {
                slot.* = no_owner;
                if (ref.owner == .conn and ref.owner.conn.state != .connected) continue;
                if (ref.no_local) if (msg.origin) |o| if (std.mem.eql(u8, ownerClientId(ref.owner), o)) continue;
                const gop = try slot_of.getOrPut(b.allocator, OwnerKey.of(ref.owner));
                if (gop.found_existing) {
                    const o = &owners.items[gop.value_ptr.*];
                    o.qos = maxQos(o.qos, ref.qos);
                    o.retain_as_published = o.retain_as_published or ref.retain_as_published;
                } else {
                    gop.value_ptr.* = owners.items.len;
                    try owners.append(b.allocator, ref);
                }
                slot.* = gop.value_ptr.*;
            }
            matched = 0; // counted below: only subscribers that are delivered to

            // Each owner's Subscription Identifiers: one copy carries them all
            // (3.3.4-4). Gathered per owner into one list, a run per target:
            // the matches carrying one are chained per owner (in match order),
            // then each chain is walked once, a repeated id dropped by a set.
            const spans = try b.allocator.alloc([2]usize, owners.items.len);
            defer b.allocator.free(spans);
            const chain = try b.allocator.alloc(usize, 2 * owners.items.len + matches.items.len);
            defer b.allocator.free(chain);
            const head = chain[0..owners.items.len];
            const tail = chain[owners.items.len..][0..owners.items.len];
            const next = chain[2 * owners.items.len ..];
            @memset(head, no_owner);
            for (matches.items, owner_of, next, 0..) |ref, slot, *nx, k| {
                nx.* = no_owner;
                if (slot == no_owner or ref.sub_id == 0) continue;
                if (head[slot] == no_owner) head[slot] = k else next[tail[slot]] = k;
                tail[slot] = k;
            }
            // Subscription Identifiers are the client's choice: keyed.
            var seen: keyedhash.AutoHashMap([2]u64, void) = .empty;
            const seen_ctx: keyedhash.AutoContext([2]u64) = .{ .key = b.index.ctx.key };
            defer seen.deinit(b.allocator);
            for (spans, head, 0..) |*span, h, slot| {
                span[0] = ids.items.len;
                var k = h;
                while (k != no_owner) : (k = next[k]) {
                    const id = matches.items[k].sub_id;
                    if ((try seen.getOrPutContext(b.allocator, .{ slot, id }, seen_ctx)).found_existing) continue;
                    try ids.append(b.allocator, id);
                }
                span[1] = ids.items.len;
            }

            // A persistent session takes its QoS 1/2 copy into its queue here,
            // under the lock, whether or not a connection is there to send it:
            // what is queued cannot be lost to a disconnect that lands between
            // this snapshot and the write. QoS 0 reaches it only while online
            // (spec 3.1.2.4 keeps QoS 0 optional; this broker does not).
            try targets.ensureTotalCapacity(b.allocator, owners.items.len);
            for (owners.items, spans) |o, span| {
                if (!b.deliveryAllowed(ownerClientId(o.owner), ownerUsername(o.owner), msg.topic)) continue;
                matched += 1;
                const q = minQos(qos, o.qos);
                const retain = msg.retain and o.retain_as_published;
                const run = ids.items[span[0]..span[1]];
                switch (o.owner) {
                    .conn => |c| targets.appendAssumeCapacity(.{ .conn = c, .qos = q, .retain = retain, .ids = run }),
                    .session => |x| {
                        if (q != .at_most_once and stored_props.len == 0) {
                            const len = try packet.propertyEntriesLen(msg.props, .publish);
                            if (len > 0) {
                                stored_props = try b.allocator.alloc(u8, len);
                                _ = packet.encodePropertyEntries(stored_props, msg.props, .publish) catch unreachable;
                            }
                        }
                        x.lock.lock();
                        defer x.lock.unlock();
                        var queued = msg;
                        queued.retain = retain;
                        // QoS 0 is queued only for an offline session, and
                        // only when the operator asked (`queue_qos0_messages`).
                        const offline = if (x.conn) |oc| oc.state != .connected else true;
                        if (q != .at_most_once) {
                            b.enqueueLocked(x, queued, q, run, stored_props);
                        } else if (offline and b.config.queue_qos0_messages) {
                            const len0 = try packet.propertyEntriesLen(msg.props, .publish);
                            if (len0 > 0 and stored_props.len == 0) {
                                stored_props = try b.allocator.alloc(u8, len0);
                                _ = packet.encodePropertyEntries(stored_props, msg.props, .publish) catch unreachable;
                            }
                            b.enqueueLocked(x, queued, q, run, stored_props);
                        }
                        const c = x.conn orelse continue;
                        if (c.state != .connected) continue;
                        targets.appendAssumeCapacity(.{
                            .conn = c,
                            .qos = q,
                            .session = if (q != .at_most_once) x else null,
                            .retain = retain,
                            .ids = run,
                        });
                    },
                }
            }

            // Reference every target so `remove` cannot free it under the
            // upcoming (lock-free) writes — and every session, so a discard
            // cannot free it under a pump.
            for (targets.items) |t| {
                _ = t.conn.refs.fetchAdd(1, .acquire);
                if (t.session) |x| _ = x.refs.fetchAdd(1, .monotonic);
            }
        }

        // Off the global lock: deliver to each subscriber under its own
        // tx_lock. A failure is contained to that subscriber (FIX B) — but a
        // `Canceled` delivery is not a subscriber failure at all: it means
        // *this* fan-out thread was told to stop (broker shutdown mid-publish
        // through the `std.Io` cancellation protocol), not that the peer
        // misbehaved. Disconnecting every remaining subscriber because the
        // publisher's own thread was canceled would turn a clean shutdown
        // into a mass, unrelated teardown, so the loop aborts instead —
        // still releasing every reference it took first (FIX A's invariant:
        // `remove` must never spin on a fan-out that will not touch these
        // connections again).
        defer b.releaseTargets(targets.items);
        for (targets.items) |t| {
            var failed = false;
            {
                t.conn.tx_lock.lock();
                defer t.conn.tx_lock.unlock();
                const sent = if (t.session) |x|
                    b.pumpLocked(t.conn, x, now)
                else if (t.conn.state == .connected)
                    b.deliverLocked(t.conn, msg, t.qos, t.retain, t.ids, now)
                else {};
                sent catch |e| {
                    if (e == error.Canceled) return e;
                    failed = true;
                };
            }
            if (failed) disconnectPeer(t.conn);
        }
        return matched;
    }

    /// The member of a Shared Subscription the next message goes to:
    /// round-robin from `next`, first among members that can take it now
    /// (connected), else a persistent session that queues it. Caller holds
    /// `mutex`.
    /// A member the delivery ACL (`Config.acl_check_delivery`) denies `topic_name`
    /// is passed over for the next one in rotation, in both passes.
    fn pickShared(b: *Broker, g: *Shared, topic_name: []const u8) ?SubRef {
        const n = g.members.items.len;
        for (0..2) |pass| {
            for (0..n) |k| {
                const i = (g.next + k) % n;
                const m = g.members.items[i];
                const ok = (if (pass == 0) canTakeNow(m.owner) else m.owner == .session) and
                    b.deliveryAllowed(ownerClientId(m.owner), ownerUsername(m.owner), topic_name);
                if (ok) {
                    g.next = (i + 1) % n;
                    return m;
                }
            }
        }
        return null;
    }

    fn canTakeNow(o: Owner) bool {
        return switch (o) {
            .conn => |c| c.state == .connected,
            .session => |x| blk: {
                x.lock.lock();
                defer x.lock.unlock();
                break :blk if (x.conn) |c| c.state == .connected else false;
            },
        };
    }

    fn ownerClientId(o: Owner) []const u8 {
        return switch (o) {
            .conn => |c| c.clientId(),
            .session => |x| x.clientId(),
        };
    }

    fn releaseTargets(b: *Broker, targets: []const Target) void {
        for (targets) |t| {
            _ = t.conn.refs.fetchSub(1, .release);
            if (t.session) |x| b.releaseSession(x);
        }
    }

    /// Contain a subscriber's delivery failure (FIX B): flag it disconnected
    /// and shut its socket so its owner thread reaps it. Never frees it (a
    /// reference is still held); never touches the publisher.
    fn disconnectPeer(conn: *Connection) void {
        conn.state = .disconnected;
        conn.transport.close();
    }

    /// Send one PUBLISH to a subscriber at `qos`, in its version. Caller
    /// holds `sub_conn`'s `tx_lock` (guards `tx_buf` + the packet-id pool).
    /// For QoS 1/2 a packet id is allocated in the subscriber's id space and
    /// tracked pending until its PUBACK, or PUBREC then PUBCOMP; if that pool
    /// is exhausted — or, under 5.0, the client's Receive Maximum is reached
    /// (3.3.4-9) — the message is dropped for this subscriber. Dropped too,
    /// and counted, without being a delivery failure: one whose Message
    /// Expiry ran out (3.3.2-5), one too large for the client's Maximum
    /// Packet Size or for `tx_buf` (3.1.2-25, `tx_headroom`).
    fn deliverLocked(b: *Broker, sub_conn: *Connection, msg: Outgoing, qos: QoS, retain: bool, ids: []const u32, now: i64) Error!void {
        const expiry = remainingExpiry(msg.expires_at, now) orelse {
            _ = b.messages_expired.fetchAdd(1, .monotonic);
            return;
        };
        var p = deliveryPacket(sub_conn, msg, qos, retain, false, 1, ids, expiry);
        if (!b.fits(sub_conn, p)) return;
        if (qos != .at_most_once) {
            // Window full, or older messages already waiting (order): wait in
            // the connection's queue for the client's acknowledgements, as
            // mosquitto does, bounded by `max_queued_messages` / `_bytes`.
            const blocked = (if (sub_conn.eq) |q| q.queuedLen() > 0 else false) or
                sub_conn.pending_len >= sub_conn.client_receive_maximum or
                sub_conn.pending_len >= sub_conn.pending.len;
            if (blocked) {
                b.enqueueConn(sub_conn, msg, qos, retain, ids);
                return;
            }
            p.packet_id = sub_conn.allocPacketId(if (qos == .exactly_once) .pubrec else .puback) orelse {
                b.enqueueConn(sub_conn, msg, qos, retain, ids);
                return;
            };
        }
        const bytes = try b.encodeDelivery(sub_conn, p);
        try sub_conn.write(bytes);
        _ = b.stats.publish_sent.fetchAdd(1, .monotonic);
    }

    /// Queue one QoS 1/2 delivery on a clean-session connection (see
    /// `Connection.eq`). Never fails: what cannot be kept is counted in
    /// `queueDrops`. Caller holds `conn.tx_lock`.
    fn enqueueConn(b: *Broker, conn: *Connection, msg: Outgoing, qos: QoS, retain: bool, ids: []const u32) void {
        const q = conn.eq orelse blk: {
            const x = b.allocator.create(Session) catch {
                b.countQueueDrop();
                return;
            };
            x.* = .{ .registered = false, .total_queued = &b.queued_total };
            conn.eq = x;
            break :blk x;
        };
        const len = packet.propertyEntriesLen(msg.props, .publish) catch 0;
        const props = b.allocator.alloc(u8, len) catch {
            q.lock.lock();
            defer q.lock.unlock();
            b.countDrop(q);
            return;
        };
        defer b.allocator.free(props);
        if (len > 0) _ = packet.encodePropertyEntries(props, msg.props, .publish) catch unreachable;
        var m = msg;
        m.retain = retain;
        q.lock.lock();
        defer q.lock.unlock();
        b.enqueueLocked(q, m, qos, ids, props);
    }

    /// Send queued messages to a clean-session connection while its window
    /// has room, oldest first. Caller holds `conn.tx_lock`.
    fn pumpConnQueue(b: *Broker, conn: *Connection, now: i64) Error!void {
        const q = conn.eq orelse return;
        while (conn.pending_len < conn.client_receive_maximum and conn.pending_len < conn.pending.len) {
            const m = q.popQueue() orelse return;
            defer b.allocator.free(m.bytes);
            // Waited past its Message Expiry: deleted, not sent (3.3.2-5).
            const expiry = remainingExpiry(m.expires_at, now) orelse {
                _ = b.messages_expired.fetchAdd(1, .monotonic);
                continue;
            };
            var p = deliveryPacket(conn, m.outgoing(), m.qos, m.retain, false, 1, m.ids(), expiry);
            if (!b.fits(conn, p)) continue;
            p.packet_id = conn.allocPacketId(if (m.qos == .exactly_once) .pubrec else .puback) orelse {
                b.countDrop(q);
                continue;
            };
            const bytes = b.encodeDelivery(conn, p) catch {
                conn.removePending(p.packet_id);
                b.countDrop(q);
                continue;
            };
            try conn.write(bytes);
            _ = b.stats.publish_sent.fetchAdd(1, .monotonic);
        }
    }

    /// Whether `p` fits what `conn` takes and its `tx_buf`; counts a drop
    /// when it does not.
    fn fits(b: *Broker, conn: *const Connection, p: packet.Publish) bool {
        const wire = packet.packetWireLen(conn.version, .{ .publish = p }) catch 0;
        if (wire != 0 and wire <= conn.tx_buf.len and wire <= conn.client_max_packet) return true;
        _ = b.oversize_drops.fetchAdd(1, .monotonic);
        return false;
    }

    fn aclAllows(b: *Broker, conn: *Connection, topic_name: []const u8, op: Operation, retain: bool) bool {
        const f = b.config.authorizeFn orelse return true;
        return f(b.config.acl_ctx, .{
            .client_id = conn.clientId(),
            .username = conn.usernameOpt(),
            .topic = topic_name,
            .operation = op,
            .retain = retain,
        });
    }

    fn storeRetained(b: *Broker, msg: Outgoing, qos: QoS) Error!void {
        const cap = b.config.max_retained_store_bytes;
        const props_len = try packet.propertyEntriesLen(msg.props, .publish);
        for (b.retained.items) |*r| {
            if (std.mem.eql(u8, r.topic, msg.topic)) {
                const old = r.payload.len + r.props.len;
                if (b.retained_bytes - old + msg.payload.len + props_len > cap) {
                    _ = b.retained_refusals.fetchAdd(1, .monotonic);
                    b.clearRetained(msg.topic);
                    return;
                }
                const new_payload = try b.allocator.dupe(u8, msg.payload);
                errdefer b.allocator.free(new_payload);
                const new_props = try b.ownedForward(msg.props);
                b.retained_bytes = b.retained_bytes - old + new_payload.len + new_props.len;
                b.allocator.free(r.payload);
                b.allocator.free(r.props);
                r.payload = new_payload;
                r.props = new_props;
                r.qos = qos;
                r.expires_at = msg.expires_at;
                r.stored_ms = b.restore_stored_ms orelse b.now_hint;
                return;
            }
        }
        // cap: refuse new topic
        if (b.retained.items.len >= b.config.max_retained or
            b.retained_bytes + msg.topic.len + msg.payload.len + props_len > cap)
        {
            _ = b.retained_refusals.fetchAdd(1, .monotonic);
            return;
        }
        const owned_topic = try b.allocator.dupe(u8, msg.topic);
        errdefer b.allocator.free(owned_topic);
        const owned_payload = try b.allocator.dupe(u8, msg.payload);
        errdefer b.allocator.free(owned_payload);
        const owned_props = try b.ownedForward(msg.props);
        errdefer b.allocator.free(owned_props);
        const r = Retained{ .topic = owned_topic, .payload = owned_payload, .qos = qos, .props = owned_props, .expires_at = msg.expires_at, .stored_ms = b.restore_stored_ms orelse b.now_hint };
        try b.retained.append(b.allocator, r);
        b.retained_bytes += r.bytes();
    }

    fn clearRetained(b: *Broker, topic_name: []const u8) void {
        for (b.retained.items, 0..) |r, i| {
            if (std.mem.eql(u8, r.topic, topic_name)) {
                b.removeRetainedAt(i);
                return;
            }
        }
    }

    fn removeRetainedAt(b: *Broker, i: usize) void {
        const r = b.retained.items[i];
        b.retained_bytes -= r.bytes();
        b.allocator.free(r.topic);
        b.allocator.free(r.payload);
        b.allocator.free(r.props);
        _ = b.retained.swapRemove(i);
    }

    /// Caller holds `mutex`. Drop every subscription this connection holds
    /// itself — none, for a persistent session, whose filters are the
    /// session's.
    fn dropSubscriptions(b: *Broker, conn: *Connection) void {
        for (conn.subs.items) |f| {
            b.indexRemove(f, .{ .conn = conn });
            b.subscription_bytes -= f.len;
            b.allocator.free(f);
            b.subscriptions_total -= 1;
        }
        conn.subs.clearRetainingCapacity();
    }
};

/// Free the in-flight message `id` of `x` once the client has it: PUBACK for
/// QoS 1, PUBCOMP for a released QoS 2, or a failure-coded PUBREC for an
/// unreleased one (`phase` names which arrived). Only while `conn` is still
/// the session's connection. Takes `x.lock`.
fn ackInflight(alloc: std.mem.Allocator, x: *Session, conn: *Connection, id: u16, phase: Outbound.Phase) void {
    x.lock.lock();
    defer x.lock.unlock();
    if (x.conn != conn) return;
    for (x.inflight.items, 0..) |m, i| {
        const matches = switch (phase) {
            .puback => m.qos == .at_least_once,
            .pubrec => m.qos == .exactly_once and !m.released,
            .pubcomp => m.qos == .exactly_once and m.released,
        };
        if (m.id == id and matches) {
            alloc.free(m.bytes);
            // Ordered: a resume resends in the order they were first sent.
            _ = x.inflight.orderedRemove(i);
            return;
        }
    }
}

/// Seconds of a Message Expiry left at `now`, rounded up and at least `floor`.
fn secondsLeft(at: i64, now: i64, floor: i64) u32 {
    const left = @divFloor((at -| now) +| 999, 1000);
    return @intCast(std.math.clamp(left, floor, std.math.maxInt(u32)));
}

/// What a stored or live message's Message Expiry leaves at `now`: null when
/// it ran out (the message is deleted, not sent: 3.3.2-5); else the seconds
/// to send on (3.3.2-6), or no expiry at all.
fn remainingExpiry(expires_at: ?i64, now: i64) ??u32 {
    const at = expires_at orelse return @as(?u32, null);
    if (at <= now) return null;
    return secondsLeft(at, now, 1);
}

/// The PUBLISH `conn` gets for `msg`: in its version, and under 5.0 with the
/// forwardable properties, the Message Expiry left and its Subscription
/// Identifiers.
fn deliveryPacket(conn: *const Connection, msg: Outgoing, qos: QoS, retain: bool, dup: bool, id: u16, ids: []const u32, expiry: ?u32) packet.Publish {
    var props: packet.Properties = .{};
    if (conn.version == .v5) {
        props = msg.props;
        props.message_expiry_interval = expiry;
        props.subscription_ids = .{ .items = ids };
    }
    return .{
        .topic = msg.topic,
        .payload = msg.payload,
        .qos = qos,
        .retain = retain,
        .dup = dup and qos != .at_most_once,
        .packet_id = if (qos == .at_most_once) 0 else id,
        .properties = props,
    };
}

/// `connackRefusal` for an established `conn`: under 5.0 with a Reason String
/// (a CONNACK may carry one whatever Request Problem Information says).
fn connackRefusalFor(buf: []u8, conn: *const Connection, rc3: packet.ConnectReturnCode, rc5: packet.ReasonCode) packet.EncodeError![]const u8 {
    return encodeWithReason(buf, conn, .{ .connack = .{ .session_present = false, .return_code = rc3, .reason_code = rc5 } }, reasonText(rc5));
}

/// Whether a configured Response Information can go on the wire: valid MQTT
/// UTF-8 (no NUL) within `max_response_information`.
fn responseInformationFits(ri: []const u8) bool {
    if (ri.len > max_response_information) return false;
    if (std.mem.indexOfScalar(u8, ri, 0) != null) return false;
    return std.unicode.utf8ValidateSlice(ri);
}

/// A refusing CONNACK in the client's version: 3.1.1's return code, or the
/// 5.0 reason code (session present 0 either way, 3.2.2-6).
fn connackRefusal(buf: []u8, version: packet.Version, rc3: packet.ConnectReturnCode, rc5: packet.ReasonCode) packet.EncodeError![]const u8 {
    return packet.encodePacket(buf, version, .{ .connack = .{ .session_present = false, .return_code = rc3, .reason_code = rc5 } });
}

/// A short, human-readable text for a reason code the broker sends (the 5.0
/// Reason String, 3.2.2.3.9 / 3.14.2.2.2): for a person reading a log, never
/// for a program to parse (MQTT 5.0 says so). Null = no text worth adding.
fn reasonText(rc: packet.ReasonCode) ?[]const u8 {
    return switch (rc) {
        .unspecified_error => "unspecified error",
        .malformed_packet => "malformed packet",
        .protocol_error => "protocol error",
        .implementation_specific_error => "implementation specific error",
        .unsupported_protocol_version => "unsupported protocol version",
        .client_identifier_not_valid => "client identifier not valid",
        .bad_user_name_or_password => "bad user name or password",
        .not_authorized => "not authorized",
        .server_unavailable => "server unavailable",
        .server_busy => "server busy",
        .server_shutting_down => "server shutting down",
        .bad_authentication_method => "authentication method not supported",
        .keep_alive_timeout => "keep alive timeout",
        .session_taken_over => "session taken over",
        .topic_filter_invalid => "topic filter invalid",
        .topic_name_invalid => "topic name invalid",
        .packet_identifier_in_use => "packet identifier in use",
        .packet_identifier_not_found => "packet identifier not found",
        .receive_maximum_exceeded => "receive maximum exceeded",
        .topic_alias_invalid => "topic alias invalid",
        .packet_too_large => "packet too large",
        .quota_exceeded => "quota exceeded",
        .payload_format_invalid => "payload is not valid UTF-8",
        .retain_not_supported => "retain not supported",
        .qos_not_supported => "QoS not supported",
        else => null,
    };
}

/// Encode `pk` for `conn`; under 5.0, with `text` as its Reason String when
/// there is one and the packet then still fits the client's Maximum Packet
/// Size (3.1.2-24: a property that would push it over is left out).
fn encodeWithReason(buf: []u8, conn: *const Connection, pk: packet.Packet, text: ?[]const u8) packet.EncodeError![]const u8 {
    if (conn.version == .v5) if (text) |t| {
        var with = pk;
        switch (with) {
            .connack => |*c| c.properties.reason_string = t,
            .disconnect => |*d| d.properties.reason_string = t,
            .puback, .pubrec, .pubrel, .pubcomp => |*a| a.properties.reason_string = t,
            else => {},
        }
        const wire = packet.packetWireLen(.v5, with) catch 0;
        if (wire != 0 and wire <= conn.client_max_packet and wire <= buf.len) {
            if (packet.encodePacket(buf, .v5, with)) |bytes| return bytes else |_| {}
        }
    };
    return packet.encodePacket(buf, conn.version, pk);
}

/// The Reason String an ack with `rc` may carry to `conn`: only a failure
/// code, and not when the CONNECT asked for no Problem Information
/// (3.1.2.11.7 allows it on CONNACK and DISCONNECT only).
fn ackReasonText(conn: *const Connection, rc: packet.ReasonCode) ?[]const u8 {
    if (conn.version != .v5 or !conn.problem_info or !rc.isError()) return null;
    return reasonText(rc);
}

/// The properties a server forwards unaltered with an Application Message
/// (5.0 3.3.2-4/15/16/17/20): Payload Format, Content Type, Response Topic,
/// Correlation Data, User Properties. Never a Topic Alias (per connection) or
/// Subscription Identifiers (per subscriber); Message Expiry goes separately,
/// counted down.
fn forwardable(p: packet.Properties) packet.Properties {
    return .{
        .payload_format = p.payload_format,
        .content_type = p.content_type,
        .response_topic = p.response_topic,
        .correlation_data = p.correlation_data,
        .user_properties = p.user_properties,
    };
}

/// A topic in the broker's own `$SYS/` tree.
fn isSysTopic(t: []const u8) bool {
    return std.mem.startsWith(u8, t, "$SYS/");
}

fn minQos(a: QoS, b: QoS) QoS {
    return if (@backingInt(a) <= @backingInt(b)) a else b;
}

fn maxQos(a: QoS, b: QoS) QoS {
    return if (@backingInt(a) >= @backingInt(b)) a else b;
}

// ── optional real transport: an MQTT broker over TCP via std.Io.net ─────────
// Demo convenience only — nothing in the codec, broker core, or tests needs it.
// Thread-per-connection over `std.Io.Group`, modeled on http/Server.zig's
// accept loop; the shared registry is guarded by the broker's mutex, which the
// fan-out path never holds across a socket write (FIX A).

/// Blocking TCP accept loop that fronts a `Broker`. Bind, then `serve` (blocks
/// on the caller's thread until `shutdown`). Each accepted connection is served
/// on its own task/thread: read → `feed` → `process`, with a poll-bounded
/// keep-alive check between reads.
pub const TcpServer = struct {
    io: std.Io,
    broker: *Broker,
    listener: ?std.Io.net.Server = null,
    group: std.Io.Group = .init,
    /// Set while a canceled `serve` ends its connections.
    stopping: std.atomic.Value(bool) = .init(false),
    /// Connection tasks that have not finished. What `serve` waits on after
    /// `shutdown`, so that a cancel of that wait reaches `serve` itself
    /// before it reaches the connections.
    active: std.atomic.Value(u32) = .init(0),
    /// Set TCP_NODELAY on every accepted connection (Mosquitto's
    /// `set_tcp_nodelay`, default false there too). Without it the kernel's
    /// Nagle holds each small ack behind the previous one's ACK, and a peer
    /// with delayed ACKs waits up to 40 ms for it: measured on a QoS 1
    /// stream, ~0.5 ms a message on this broker and on Mosquitto alike.
    /// Set it for latency; leave it for fewer, fuller segments.
    tcp_nodelay: bool = false,
    /// Send deadline (ms): a write to one subscriber that has not completed
    /// after this long (its TCP window closed: a peer that never reads) has
    /// its connection shut down, which fails the write and takes the
    /// existing contained-delivery-failure path (that subscriber is
    /// disconnected; publishers carry on). Without it one such subscriber
    /// (`keep_alive` 0, subscribed to `#`) blocks every publisher whose
    /// message matches it inside the write, holding the connection's
    /// `tx_lock`. 0 = no deadline. Enforced by the connection's watchdog task
    /// on the monotonic clock, so it is accurate to about half this value
    /// (at most one second). `max_outbox_bytes` takes the wait out of the publisher.
    write_timeout_ms: u32 = 10_000,
    /// Per-connection outbox, in bytes; 0 (the default) = none: a delivery
    /// writes to the socket in the delivering thread, under `write_timeout_ms`.
    /// Set (at least `Config.max_packet_size`): a write only appends to the
    /// connection's outbox, which a task of its own drains to the socket, so a
    /// publisher never waits for a slow subscriber at all. A write that would
    /// leave more than this pending (the batch being written, at most as much
    /// again, aside) fails: that subscriber is disconnected, the publishers
    /// carry on (what EMQX does at `max_mqueue_len`-style overflow; Mosquitto
    /// queues per client in the broker instead, which `max_queued_bytes`
    /// already is here). An outbox is also what `close` waits for: the
    /// DISCONNECT of a take-over and the last packets of a closing connection
    /// are written before the socket goes (bounded by `write_timeout_ms`, and
    /// not at all by a stalled peer when that is 0).
    max_outbox_bytes: usize = 0,
    /// A TLS layer for this listener (see `Secure`); null = plaintext. One
    /// `TcpServer` is one listener: run one per port against the same broker,
    /// as Mosquitto's `listener 1883` and `listener 8883`.
    secure: ?Secure = null,
    /// The most connections one client address may have at this listener at
    /// once, counted from `accept` (one that is in its TLS handshake is one).
    /// An address is an IPv4 address or an IPv6 /64, at any port. null, the
    /// default: a quarter of `Config.max_connections`, at least 1. 0: no
    /// bound. A socket past it is closed at once, before anything is started
    /// for it (`refused().address`).
    /// ⚠ Behind a TCP proxy or a NAT all clients are one address: set it to
    /// what that address is to have, or to 0.
    max_connections_per_address: ?u32 = null,
    /// The caller's word about every accepted socket (see `Admission`);
    /// null = everybody is let in. Set before `serve`.
    admission: ?Admission = null,
    /// The connections of each address, for `max_connections_per_address`.
    hosts: host_table.Hosts = .{},
    // ⛔ `usize`, not `u64`: a 32-bit target (`check-portable`'s `.linux32`,
    // which this module declares) has no 64-bit atomic read-modify-write.
    // There they wrap at 2^32.
    refused_full: std.atomic.Value(usize) = .init(0),
    refused_address: std.atomic.Value(usize) = .init(0),
    refused_admission: std.atomic.Value(usize) = .init(0),

    /// Standard MQTT port (1883; 8883 is MQTT over TLS).
    pub const default_port = 1883;

    /// The caller's word about each accepted socket, before a task, a TLS
    /// handshake or a byte of memory is spent on it: the place for a ban
    /// list, or for a count of the caller's own (`abuseguard.Guard.admit`
    /// and `connClosed` fit it).
    pub const Admission = struct {
        ctx: ?*anyopaque = null,
        /// Called on the accept thread: it must not wait, the listener
        /// accepts nobody else meanwhile. Not called for a socket that the
        /// listener's own bounds refused.
        admit: *const fn (ctx: ?*anyopaque, address: *const std.Io.net.IpAddress) Verdict,
        /// Called once for every `.accept`, with its token: from the
        /// connection's task when it is over, or from the accept thread when
        /// it could not be started. null: there is nothing to give back.
        gone: ?*const fn (ctx: ?*anyopaque, address: *const std.Io.net.IpAddress, token: usize) void = null,

        pub const Verdict = union(enum) {
            /// Serve it. The token comes back in `gone`.
            accept: usize,
            /// Close the socket. Nothing is sent.
            refuse,
        };
    };

    /// Accepted sockets that were closed at once, since `init`. On a 32-bit
    /// target each count wraps at 2^32.
    pub const Refused = struct {
        /// The listener had `Config.max_connections` sockets, or there was no
        /// memory to count one more address.
        full: u64,
        /// Its address had `max_connections_per_address`.
        address: u64,
        /// `admission` said so.
        admission: u64,
    };

    pub fn refused(s: *const TcpServer) Refused {
        return .{
            .full = s.refused_full.load(.monotonic),
            .address = s.refused_address.load(.monotonic),
            .admission = s.refused_admission.load(.monotonic),
        };
    }

    /// What `max_connections_per_address` comes to; 0 = no bound.
    // secret-api-ok: reads two numbers of the configuration; `Broker.config` holds hooks and limits, no credential
    pub fn perAddress(s: *const TcpServer) u32 {
        return s.max_connections_per_address orelse
            @intCast(@max(1, @min(s.broker.config.max_connections / 4, std.math.maxInt(u32))));
    }

    /// What an accepted socket holds until its task is over.
    const Entry = struct {
        host: ?host_table.Host = null,
        token: ?usize = null,
    };

    /// Whether the socket of `address` is served, and what it holds then.
    fn admit(s: *TcpServer, address: *const std.Io.net.IpAddress) ?Entry {
        // Sockets whose task is not over: each is one of the broker's
        // connections or may yet be. Here and not only in `Broker.accept`,
        // which a connection reaches after its TLS handshake: without this
        // any number of handshakes ran at once, each to be refused there.
        if (s.active.load(.acquire) >= s.broker.config.max_connections) {
            _ = s.refused_full.fetchAdd(1, .monotonic);
            return null;
        }
        var entry: Entry = .{};
        const most = s.perAddress();
        if (most != 0) {
            const host = host_table.hostOf(address);
            switch (s.hosts.enter(s.broker.allocator, host, most)) {
                .in => entry.host = host,
                .full => {
                    _ = s.refused_address.fetchAdd(1, .monotonic);
                    return null;
                },
                .no_memory => {
                    _ = s.refused_full.fetchAdd(1, .monotonic);
                    return null;
                },
            }
        }
        if (s.admission) |a| switch (a.admit(a.ctx, address)) {
            .accept => |token| entry.token = token,
            .refuse => {
                _ = s.refused_admission.fetchAdd(1, .monotonic);
                if (entry.host) |host| s.hosts.leave(host);
                return null;
            },
        };
        return entry;
    }

    /// Gives back what `admit` gave.
    fn release(s: *TcpServer, address: *const std.Io.net.IpAddress, entry: Entry) void {
        if (entry.token) |token| if (s.admission) |a| if (a.gone) |gone| gone(a.ctx, address, token);
        if (entry.host) |host| s.hosts.leave(host);
    }

    pub fn init(io: std.Io, broker: *Broker) TcpServer {
        // A broker that holds no subscription yet gets a key from `io`. Under
        // `mutex`: another listener of the same broker may be serving already.
        {
            broker.mutex.lock();
            defer broker.mutex.unlock();
            if (broker.index.nodes == 0 and broker.shared_by_full.count() == 0) broker.setHashKey(.random(io));
        }
        return .{ .io = io, .broker = broker };
    }

    pub fn deinit(s: *TcpServer) void {
        if (s.listener) |*l| l.deinit(s.io);
        s.hosts.deinit(s.broker.allocator);
        s.* = undefined;
    }

    pub fn bind(s: *TcpServer, addr: []const u8, port: u16) !void {
        const ip = try std.Io.net.IpAddress.parse(addr, port);
        s.listener = try ip.listen(s.io, .{ .reuse_address = true });
    }

    /// The address `bind` listens on. Calling it before a successful `bind`
    /// is a caller error: `@panic("mqtt: TcpServer.boundAddress before bind")`.
    pub fn boundAddress(s: *const TcpServer) std.Io.net.IpAddress {
        const l = s.listener orelse @panic("mqtt: TcpServer.boundAddress before bind");
        return l.socket.address;
    }

    /// Stop accepting: wakes a blocked `serve`, which drains connection tasks.
    pub fn shutdown(s: *TcpServer) void {
        const l = s.listener orelse return;
        const stream: std.Io.net.Stream = .{ .socket = l.socket };
        stream.shutdown(s.io, .both) catch {};
    }

    /// Serve until `shutdown` or a cancel of the calling task. `shutdown`
    /// stops accepting and waits for the connections; a cancel ends the
    /// connections too and returns `error.Canceled`. Calling it before a
    /// successful `bind` is a caller error:
    /// `@panic("mqtt: TcpServer.serve before bind")`.
    pub fn serve(s: *TcpServer) !void {
        s.stopping.store(false, .release);
        // The broker reads no clock; this task is its upkeep against one:
        // offline sessions past their expiry go, 5.0 Wills whose delay ran out
        // are published. Without a task for it the server runs, without them.
        var upkeep = try s.io.concurrent(maintain, .{s});
        defer upkeep.cancel(s.io) catch {};
        const listener = &(s.listener orelse @panic("mqtt: TcpServer.serve before bind"));
        // The one place that ends the connections, for a cancel of the accept
        // loop and for one of the drain after `shutdown`.
        errdefer {
            // Set first: a connection task whose cancel request is used up by
            // a write still leaves before it reads again.
            s.stopping.store(true, .release);
            s.group.cancel(s.io);
        }
        try s.acceptUntilShutdown(listener);
        upkeep.cancel(s.io) catch {};
        // Not `group.await` alone: canceled, it cancels the connections itself
        // and waits for them, with `stopping` still unset.
        while (true) {
            const n = s.active.load(.acquire);
            if (n == 0) break;
            try s.io.futexWait(u32, &s.active.raw, n);
        }
        try s.group.await(s.io);
    }

    fn acceptUntilShutdown(s: *TcpServer, listener: *std.Io.net.Server) std.Io.Cancelable!void {
        // A persistent accept error (EMFILE/ENFILE: the open sockets are the
        // cause) must not spin this thread at 100% CPU: back off from 10 ms
        // to 1 s, reset by the next success (review R-MQ-4).
        var backoff_ms: i64 = 10;
        while (true) {
            const stream = listener.accept(s.io) catch |err| switch (err) {
                error.SocketNotListening => return, // shutdown()
                error.Canceled => return error.Canceled,
                else => {
                    try s.io.sleep(.fromMilliseconds(backoff_ms), .awake);
                    backoff_ms = @min(backoff_ms * 2, 1000);
                    continue;
                },
            };
            backoff_ms = 10;
            const entry = s.admit(&stream.socket.address) orelse {
                stream.close(s.io);
                continue;
            };
            _ = s.active.fetchAdd(1, .acq_rel);
            s.group.concurrent(s.io, connTask, .{ s, stream, entry }) catch {
                // A failed spawn must never run the handler inline on this
                // accept thread — a client that never completes CONNECT
                // (keep_alive_s == 0 ⇒ waitReadable blocks forever) would then
                // wedge accept() permanently. Reject the stream and keep going.
                _ = s.active.fetchSub(1, .acq_rel);
                s.release(&stream.socket.address, entry);
                stream.close(s.io);
                continue;
            };
        }
    }

    fn maintain(s: *TcpServer) std.Io.Cancelable!void {
        while (true) {
            try s.io.sleep(.fromSeconds(1), .awake);
            const now = nowMs(s.io);
            _ = s.broker.expireSessions(now);
            _ = s.broker.publishDueWills(now);
            _ = s.broker.publishSys(now); // a no-op while `Config.sys_interval_ms` is 0
        }
    }

    fn connTask(s: *TcpServer, stream: std.Io.net.Stream, entry: Entry) void {
        // After everything `connMain` defers, so a zero count means closed.
        defer if (s.active.fetchSub(1, .acq_rel) == 1) s.io.futexWake(u32, &s.active.raw, 1);
        // Before the count falls: a `serve` that saw zero may be followed by
        // `deinit`.
        defer s.release(&stream.socket.address, entry);
        s.connMain(stream);
    }

    fn connMain(s: *TcpServer, stream: std.Io.net.Stream) void {
        defer stream.close(s.io);
        if (s.tcp_nodelay) {
            const one: c_int = 1;
            std.posix.setsockopt(stream.socket.handle, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
        }
        // Declared before the connection so it outlives `remove`, which
        // drains the fan-out writes that report to it.
        var watch: Watchdog = .{ .io = s.io, .stream = stream, .config = s.broker.config, .write_timeout_ms = s.write_timeout_ms, .start_ms = monoMs(s.io) };
        // Timeouts (CONNECT never sent, keep-alive lapsed, a TLS handshake
        // that never finishes) are enforced by a watchdog task that shuts the
        // stream down, which wakes the read below. The read itself is a plain
        // `std.Io` read: a cancellation point under any `Io`, with no
        // `poll(2)` on the raw handle and no clock read outside `Io` — so the
        // server also runs under a simulated `Io` (simio's mqtt pilot).
        // No unit of concurrency for the watchdog: refuse the connection
        // rather than serve it without its timeouts (same rule as `serve`).
        var watch_task = s.io.concurrent(Watchdog.run, .{&watch}) catch return;
        defer watch_task.cancel(s.io) catch {};

        // The secure stream (if any) is closed after `remove` below has
        // drained every writer: close_notify is the last thing it sends.
        var secure: SecureStream = undefined;
        const is_secure = s.secure != null;
        if (s.secure) |sec| secure = sec.openFn(sec.ctx, s.io, stream) catch return;
        defer if (is_secure) secure.closeFn(secure.ctx);

        var sock = SocketTransport{ .io = s.io, .stream = stream, .watch = &watch, .secure = if (is_secure) &secure else null };
        // Declared before the connection: `remove` runs first (no writer left
        // to append), then the writer task drains what is pending and ends.
        var outbox: Outbox = .{ .io = s.io, .gpa = s.broker.allocator, .stream = stream, .watch = &watch, .secure = sock.secure, .cap = s.max_outbox_bytes };
        defer outbox.deinit();
        var outbox_task: ?std.Io.Future(@typeInfo(@TypeOf(Outbox.run)).@"fn".return_type.?) = null;
        if (s.max_outbox_bytes != 0) {
            outbox_task = s.io.concurrent(Outbox.run, .{&outbox}) catch return;
            sock.outbox = &outbox;
        }
        defer if (outbox_task) |*t| {
            outbox.finish();
            t.await(s.io) catch {};
        };
        const conn = s.broker.accept(sock.transport()) catch return;
        // `remove` drains in-flight fan-out references before returning, so
        // `sock` (this stack frame) outlives every concurrent writer to it.
        defer s.broker.remove(conn);

        var read_buf: [4096]u8 = undefined;
        while (!s.stopping.load(.acquire)) {
            // Take-over (FIX C), a contained delivery failure (FIX B) or the
            // watchdog shuts this socket down; the read then returns
            // EndOfStream/ReadFailed and we reap promptly. A cancel (server
            // shutdown) ends the read the same way.
            var n: usize = undefined;
            if (is_secure) {
                n = secure.readFn(secure.ctx, &read_buf) catch return;
                if (n == 0) return; // close_notify
            } else {
                var sr = stream.reader(s.io, &read_buf);
                sr.interface.fillMore() catch return;
                n = sr.interface.bufferedLen();
            }
            const now = nowMs(s.io);
            // In pieces the receive buffer takes: a partial packet plus a
            // whole read can exceed it, and a legitimate pipelining client
            // was dropped for that (`RxBufferFull`).
            var off: usize = 0;
            while (off < n) {
                const room = s.broker.rxRoom(conn);
                if (room == 0) return; // an incomplete packet as big as the buffer: it can never complete
                const take = @min(room, n - off);
                s.broker.feed(conn, read_buf[off..][0..take]) catch return;
                off += take;
                const disp = s.broker.process(conn, now) catch return;
                watch.observe(conn);
                if (disp == .close) return;
            }
            // Keep-alive is the watchdog's (monotonic clock): a wall-clock
            // check here would drop every connection on a forward clock step.
        }
    }
};

/// A TLS (or any other) layer between the accepted socket and the broker:
/// the listener side of Mosquitto's `listener 8883` with a certificate. The
/// module has no TLS engine of its own and keeps no dependency on one (it
/// builds for 32-bit targets, which the collection's `tlsserver` does not);
/// `openFn` is where the caller plugs one in. `README.md` shows the
/// `tlsserver` glue, tested in `src/tls_recipe_test.zig`.
pub const Secure = struct {
    ctx: *anyopaque,
    /// Called on the connection's own task for every accepted socket, after
    /// the watchdog started (so `connect_timeout_ms` bounds the handshake):
    /// run the handshake over `stream` and return the secure stream, or fail
    /// (the socket is then closed). It owns the buffers it needs.
    openFn: *const fn (ctx: *anyopaque, io: std.Io, stream: std.Io.net.Stream) TransportError!SecureStream,
};

/// One connection's secure stream (`Secure.openFn`'s result). `readFn` is
/// called by the connection's task only; `writeFn` by whichever thread
/// delivers to the client, never two at once (the broker holds the
/// connection's `tx_lock` across it) but concurrently with `readFn`: the
/// implementation guards what the two share (for `tlsserver`, its
/// `Connection.Guard`).
pub const SecureStream = struct {
    ctx: *anyopaque,
    /// Plaintext into `buf`; 0 = the peer closed cleanly (close_notify).
    readFn: *const fn (ctx: *anyopaque, buf: []u8) TransportError!usize,
    /// All of `bytes`, or an error.
    writeFn: *const fn (ctx: *anyopaque, bytes: []const u8) TransportError!void,
    /// Called once after the connection was removed from the broker (no
    /// writer left): send close_notify, best effort, and free the state.
    closeFn: *const fn (ctx: *anyopaque) void,
};

/// Wall-clock milliseconds through `io` — the clock `Broker.process` and
/// `keepAliveExpired` take as `now`.
fn nowMs(io: std.Io) i64 {
    return @intCast(@divFloor(std.Io.Timestamp.now(io, .real).nanoseconds, std.time.ns_per_ms));
}

/// Monotonic milliseconds through `io`: what the watchdog's deadlines are on,
/// so a wall-clock step cannot kill (or immortalise) a connection.
fn monoMs(io: std.Io) i64 {
    return @intCast(@divFloor(std.Io.Timestamp.now(io, .awake).nanoseconds, std.time.ns_per_ms));
}

/// Enforces one connection's timeouts from its own task: CONNECT must arrive
/// within `connect_timeout_ms`, then a packet within 1.5 × keep-alive (spec
/// 3.1.2.10). The connection's task publishes what it learns under `lock`,
/// so the two never share the `Connection` itself.
const Watchdog = struct {
    io: std.Io,
    stream: std.Io.net.Stream,
    config: Config,
    /// `TcpServer.write_timeout_ms`.
    write_timeout_ms: u32 = 0,
    /// Monotonic (`monoMs`): every instant in here is, the broker's own
    /// wall-clock `last_packet_ms` is only used to notice a new packet.
    start_ms: i64,
    // ⛔ A lock, not atomics: `last_packet_ms` is an `i64`, and a 32-bit
    // target (`check-portable`'s `.linux32`, which this module declares) has
    // no 64-bit atomic load/store -- `std.atomic.Value(i64)` does not compile
    // there. The section is a few plain stores, no I/O inside.
    lock: std.Io.Mutex = .init,
    connected: bool = false,
    keep_alive_s: u16 = 0,
    /// The broker's `last_packet_ms` as last seen (a change = a new packet).
    seen_packet_ms: i64 = std.math.minInt(i64),
    /// Monotonic instant of the last new packet.
    last_packet_mono: i64 = 0,
    /// Monotonic instant the write in progress started; null = none.
    write_since: ?i64 = null,

    fn observe(w: *Watchdog, conn: *const Connection) void {
        const mono = monoMs(w.io);
        w.lock.lockUncancelable(w.io);
        defer w.lock.unlock(w.io);
        w.keep_alive_s = conn.keep_alive_s;
        if (conn.last_packet_ms != w.seen_packet_ms) {
            w.seen_packet_ms = conn.last_packet_ms;
            w.last_packet_mono = mono;
        }
        if (conn.state != .awaiting_connect) w.connected = true;
    }

    fn beginWrite(w: *Watchdog) void {
        if (w.write_timeout_ms == 0) return;
        const mono = monoMs(w.io);
        w.lock.lockUncancelable(w.io);
        defer w.lock.unlock(w.io);
        w.write_since = mono;
    }

    fn endWrite(w: *Watchdog) void {
        if (w.write_timeout_ms == 0) return;
        w.lock.lockUncancelable(w.io);
        defer w.lock.unlock(w.io);
        w.write_since = null;
    }

    /// The instant after which the connection is dead; null = never.
    fn deadline(w: *Watchdog) ?i64 {
        w.lock.lockUncancelable(w.io);
        defer w.lock.unlock(w.io);
        if (!w.connected) return w.start_ms +| @as(i64, w.config.connect_timeout_ms);
        if (w.keep_alive_s == 0) return null;
        return w.last_packet_mono +| @as(i64, w.keep_alive_s) * 1500;
    }

    /// The instant after which the write in progress has taken too long.
    fn writeDeadline(w: *Watchdog) ?i64 {
        w.lock.lockUncancelable(w.io);
        defer w.lock.unlock(w.io);
        const since = w.write_since orelse return null;
        return since +| @as(i64, w.write_timeout_ms);
    }

    fn run(w: *Watchdog) std.Io.Cancelable!void {
        // How long to sleep at most: a write can start at any moment, so with
        // a send deadline the watchdog looks again at half of it (<= 1 s).
        const tick: i64 = if (w.write_timeout_ms == 0) 1000 else std.math.clamp(@as(i64, w.write_timeout_ms) >> 1, 1, 1000);
        while (true) {
            const now = monoMs(w.io);
            const d = w.deadline();
            const wd = w.writeDeadline();
            if ((d != null and now > d.?) or (wd != null and now > wd.?)) {
                w.stream.shutdown(w.io, .both) catch {};
                return;
            }
            // No keep-alive: nothing to enforce until something changes.
            var wait: i64 = if (d) |x| x - now + 1 else 1000;
            if (wd) |x| wait = @min(wait, x - now + 1);
            if (w.write_timeout_ms != 0) wait = @min(wait, tick);
            try w.io.sleep(.fromMilliseconds(wait), .awake);
        }
    }
};

/// Blocking socket write seam for `TcpServer` (mirrors client.TcpTransport).
const SocketTransport = struct {
    io: std.Io,
    stream: std.Io.net.Stream,
    /// Told when a write starts and ends (`TcpServer.write_timeout_ms`).
    watch: ?*Watchdog = null,
    /// Set: writes go through it, not straight to `stream` (`TcpServer.secure`).
    secure: ?*SecureStream = null,
    /// Set: a write appends here (`TcpServer.max_outbox_bytes`).
    outbox: ?*Outbox = null,

    fn transport(t: *SocketTransport) Transport {
        return .{ .ctx = t, .writeFn = writeFn, .closeFn = closeFn, .io = t.io };
    }

    fn writeFn(ctx: *anyopaque, bytes: []const u8) TransportError!void {
        const t: *SocketTransport = @ptrCast(@alignCast(ctx));
        if (t.outbox) |o| return o.put(bytes);
        if (t.watch) |w| w.beginWrite();
        defer if (t.watch) |w| w.endWrite();
        return writeRaw(t.io, t.stream, t.secure, bytes);
    }

    fn writeRaw(io: std.Io, stream: std.Io.net.Stream, secure: ?*SecureStream, bytes: []const u8) TransportError!void {
        if (secure) |sec| return sec.writeFn(sec.ctx, bytes);
        var wbuf: [512]u8 = undefined;
        var sw = stream.writer(io, &wbuf);
        sw.interface.writeAll(bytes) catch return writeFailure(&sw);
        sw.interface.flush() catch return writeFailure(&sw);
    }

    /// Distinguish a canceled wait from a genuine write failure. `Io.Writer`'s
    /// error set cannot carry `Canceled`; the concrete writer records it here.
    fn writeFailure(sw: *std.Io.net.Stream.Writer) TransportError {
        if (sw.err) |e| if (e == error.Canceled) return error.Canceled;
        return error.TransportFailed;
    }

    /// FIX C: shut the stream down so a blocked read in the owner thread wakes
    /// and the connection is reaped. shutdown (not close) is safe to race with
    /// the owner's own `stream.close` — no double close of the fd.
    fn closeFn(ctx: *anyopaque) void {
        const t: *SocketTransport = @ptrCast(@alignCast(ctx));
        // With an outbox what was written before this (a take-over's
        // DISCONNECT) goes out first; the outbox's task shuts the stream down.
        if (t.outbox) |o| return o.closeAfterDrain();
        t.stream.shutdown(t.io, .both) catch {};
    }
};

/// One connection's bounded outbox (`TcpServer.max_outbox_bytes`): a write
/// appends under a short lock, a task of the connection's own writes the
/// pending bytes to the socket in order.
const Outbox = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    stream: std.Io.net.Stream,
    watch: *Watchdog,
    secure: ?*SecureStream,
    cap: usize,
    lock: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    /// Bytes not yet taken by the writer task.
    pending: std.ArrayListUnmanaged(u8) = .empty,
    /// The connection is ending: drain, then stop.
    done: bool = false,
    /// `Transport.close`: drain, shut the stream down, stop.
    drain_close: bool = false,
    /// A write failed or the cap was crossed: nothing more is taken.
    broken: bool = false,

    fn deinit(o: *Outbox) void {
        o.pending.deinit(o.gpa);
    }

    /// `Transport.write`. Fails (and shuts the stream down, so the reader
    /// wakes and the connection is reaped) when the outbox would pass its cap.
    fn put(o: *Outbox, bytes: []const u8) TransportError!void {
        o.lock.lockUncancelable(o.io);
        defer o.lock.unlock(o.io);
        if (o.broken or o.done or o.drain_close) return error.TransportFailed;
        // One packet always fits an empty outbox, whatever the cap.
        if (o.pending.items.len != 0 and o.pending.items.len + bytes.len > o.cap) {
            o.broken = true;
            o.stream.shutdown(o.io, .both) catch {};
            o.cond.signal(o.io);
            return error.TransportFailed;
        }
        o.pending.appendSlice(o.gpa, bytes) catch return error.TransportFailed;
        o.cond.signal(o.io);
    }

    fn finish(o: *Outbox) void {
        o.lock.lockUncancelable(o.io);
        defer o.lock.unlock(o.io);
        o.done = true;
        o.cond.signal(o.io);
    }

    fn closeAfterDrain(o: *Outbox) void {
        o.lock.lockUncancelable(o.io);
        defer o.lock.unlock(o.io);
        o.drain_close = true;
        o.cond.signal(o.io);
    }

    /// The writer task.
    fn run(o: *Outbox) std.Io.Cancelable!void {
        var local: std.ArrayListUnmanaged(u8) = .empty;
        defer local.deinit(o.gpa);
        while (true) {
            o.lock.lockUncancelable(o.io);
            while (o.pending.items.len == 0 and !o.done and !o.drain_close and !o.broken) {
                o.cond.wait(o.io, &o.lock) catch |e| {
                    o.lock.unlock(o.io); // wait relocks, even when canceled
                    return e;
                };
            }
            std.mem.swap(std.ArrayListUnmanaged(u8), &o.pending, &local);
            const shut = o.drain_close;
            const broken = o.broken;
            o.lock.unlock(o.io);
            if (broken) return;
            if (local.items.len == 0) {
                if (shut) o.stream.shutdown(o.io, .both) catch {};
                return;
            }
            o.watch.beginWrite();
            const r = SocketTransport.writeRaw(o.io, o.stream, o.secure, local.items);
            o.watch.endWrite();
            local.clearRetainingCapacity();
            r catch |e| {
                o.lock.lockUncancelable(o.io);
                o.broken = true;
                o.lock.unlock(o.io);
                o.stream.shutdown(o.io, .both) catch {};
                if (e == error.Canceled) return error.Canceled;
                return;
            };
        }
    }
};

/// Wall-clock milliseconds for the loopback stress tests below, which pace
/// real threads (the server itself reads time through `Io`: `nowMs`).
fn milliTimestamp() i64 {
    var ts: std.posix.timespec = undefined;
    _ = std.posix.system.clock_gettime(.REALTIME, &ts);
    return @as(i64, @intCast(ts.sec)) * 1000 + @divTrunc(@as(i64, @intCast(ts.nsec)), 1_000_000);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

// ── TcpServer over real sockets ────────────────────────────────────────────

fn serveTask(srv: *TcpServer) void {
    srv.serve() catch {};
}

test "a canceled serve ends its connections and returns Canceled" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var srv = TcpServer.init(io, &b);
    srv.bind("127.0.0.1", 0) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer srv.deinit();

    const Server = struct {
        fn run(s: *TcpServer) anyerror!void {
            return s.serve();
        }
        /// So that a serve a cancel does not end fails the test instead of
        /// hanging it.
        fn guard(on: std.Io, done: *std.Io.Event, s: *TcpServer, client: std.Io.net.Stream) void {
            done.waitTimeout(on, .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } }) catch {
                s.shutdown();
                client.shutdown(on, .both) catch {};
            };
        }
    };
    var serving = try io.concurrent(Server.run, .{&srv});
    const stream = srv.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        srv.shutdown();
        serving.await(io) catch {};
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var buf: [64]u8 = undefined;
    var wbuf: [64]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(try packet.encodeConnect(&buf, .{ .client_id = "cancel", .keep_alive_s = 30 }));
    try w.interface.flush();
    var rbuf: [64]u8 = undefined;
    var r = stream.reader(io, &rbuf);
    _ = try r.interface.takeArray(4); // CONNACK

    var done: std.Io.Event = .unset;
    var guard = try io.concurrent(Server.guard, .{ io, &done, &srv, stream });
    const result = serving.cancel(io);
    done.set(io);
    guard.await(io);
    try testing.expectError(error.Canceled, result);
    // The connection is closed, with nothing more on it.
    try testing.expectError(error.EndOfStream, r.interface.takeByte());
}

/// `serve` after `shutdown` is waiting for a connection; a cancel then must
/// end it and be reported. With `blocked`, a connection task is stuck in a
/// write to a subscriber that does not read.
fn cancelDrain(blocked: bool) !void {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var srv = TcpServer.init(io, &b);
    srv.write_timeout_ms = 0; // nothing but the cancel ends a blocked write
    srv.bind("127.0.0.1", 0) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer srv.deinit();

    const Peer = struct {
        fn run(s: *TcpServer) anyerror!void {
            return s.serve();
        }
        fn connect(on: std.Io, s: *TcpServer, id: []const u8) !std.Io.net.Stream {
            const stream = try s.boundAddress().connect(on, .{ .mode = .stream });
            errdefer stream.close(on);
            var buf: [64]u8 = undefined;
            var w = stream.writer(on, &.{});
            try w.interface.writeAll(try packet.encodeConnect(&buf, .{ .client_id = id, .keep_alive_s = 0 }));
            var rbuf: [8]u8 = undefined;
            var r = stream.reader(on, &rbuf);
            _ = try r.interface.takeArray(4); // CONNACK
            return stream;
        }
        fn flood(on: std.Io, stream: std.Io.net.Stream, sent: *std.atomic.Value(u32)) void {
            var buf: [4096]u8 = undefined;
            const payload: [4000]u8 = @splat('x');
            const publish = packet.encodePublish(&buf, .{ .topic = "t", .payload = &payload }) catch return;
            var w = stream.writer(on, &.{});
            while (true) {
                w.interface.writeAll(publish) catch return;
                _ = sent.fetchAdd(1, .monotonic);
            }
        }
        /// So that a serve a cancel does not end fails the test instead of
        /// hanging it.
        fn guard(on: std.Io, done: *std.Io.Event, a: std.Io.net.Stream, c: ?std.Io.net.Stream) void {
            done.waitTimeout(on, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }) catch {
                a.shutdown(on, .both) catch {};
                if (c) |x| x.shutdown(on, .both) catch {};
            };
        }
    };
    var serving = try io.concurrent(Peer.run, .{&srv});
    const first = Peer.connect(io, &srv, "first") catch |err| {
        srv.shutdown();
        serving.cancel(io) catch {};
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer first.close(io);

    var publisher: ?std.Io.net.Stream = null;
    defer if (publisher) |p| p.close(io);
    var flooding: ?std.Io.Future(void) = null;
    defer if (flooding) |*f| f.cancel(io);
    var sent: std.atomic.Value(u32) = .init(0);
    if (blocked) {
        var buf: [64]u8 = undefined;
        var w = first.writer(io, &.{});
        try w.interface.writeAll(try packet.encodeSubscribe(&buf, 1, &.{.{ .filter = "t" }}));
        var rbuf: [8]u8 = undefined;
        var r = first.reader(io, &rbuf);
        _ = try r.interface.takeArray(5); // SUBACK, then this client reads no more
        publisher = try Peer.connect(io, &srv, "publisher");
        flooding = try io.concurrent(Peer.flood, .{ io, publisher.?, &sent });
        // Blocked once the count stands still: every buffer on the way is full.
        var last: u32 = 0;
        var still: u32 = 0;
        while (still < 4) {
            try io.sleep(.fromMilliseconds(50), .awake);
            const now = sent.load(.monotonic);
            still = if (now == last and now != 0) still + 1 else 0;
            last = now;
        }
    }

    srv.shutdown();
    try io.sleep(.fromMilliseconds(100), .awake); // `serve` is in its drain
    var done: std.Io.Event = .unset;
    var guard = try io.concurrent(Peer.guard, .{ io, &done, first, publisher });
    const start = std.Io.Clock.awake.now(io);
    const result = serving.cancel(io);
    const took = start.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
    done.set(io);
    guard.await(io);
    try testing.expectError(error.Canceled, result);
    try testing.expect(took < 1000);
}

test "a cancel after shutdown, with a connected client, is error.Canceled" {
    try cancelDrain(false);
}

test "a cancel after shutdown ends a connection that is blocked in a write" {
    try cancelDrain(true);
}

test "TcpServer serves a CONNECT over loopback and shuts down cleanly" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var srv = TcpServer.init(io, &b);
    srv.bind("127.0.0.1", 0) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer srv.deinit();
    var serving = try io.concurrent(serveTask, .{&srv});

    // A sandbox can bind 127.0.0.1 without a working loopback (`unshare -n`):
    // stop the server before skipping — `srv.deinit` under a running `serve`
    // is a use after free.
    const stream = srv.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        srv.shutdown();
        serving.await(io);
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    var buf: [64]u8 = undefined;
    var wbuf: [64]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(try packet.encodeConnect(&buf, .{ .client_id = "loop", .keep_alive_s = 30 }));
    try w.interface.flush();
    var rbuf: [64]u8 = undefined;
    var r = stream.reader(io, &rbuf);
    const ack = try r.interface.takeArray(4);
    try testing.expectEqual(@as(u8, 0x20), ack[0]); // CONNACK
    try testing.expectEqual(@as(u8, 0), ack[3]); // accepted

    // ⛔ The client goes BEFORE the server: `serve` awaits its connection
    // tasks, and this one sat in its read until the watchdog's 1.5 x 30 s
    // keep-alive deadline — 45 s of every run of this module's tests, unseen
    // because the stress test was blamed for the time.
    stream.close(io);
    srv.shutdown();
    serving.await(io);
}

test "max_outbox_bytes: a subscriber that never reads is cut off and the publisher never waits" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var srv = TcpServer.init(io, &b);
    // A send deadline far beyond the test: without an outbox the first
    // publisher to meet the stalled subscriber would sit in its write.
    srv.write_timeout_ms = 120_000;
    srv.max_outbox_bytes = 64 * 1024;
    srv.bind("127.0.0.1", 0) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer srv.deinit();
    var serving = try io.concurrent(serveTask, .{&srv});

    const stream = srv.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        srv.shutdown();
        serving.await(io);
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    var buf: [128]u8 = undefined;
    var wbuf: [256]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(try packet.encodeConnect(&buf, .{ .client_id = "stalled", .keep_alive_s = 0 }));
    try w.interface.writeAll(try packet.encodeSubscribe(&buf, 1, &.{.{ .filter = "#", .qos = .at_most_once }}));
    try w.interface.flush();
    var rbuf: [64]u8 = undefined;
    var r = stream.reader(io, &rbuf);
    _ = try r.interface.takeArray(4); // CONNACK
    _ = try r.interface.takeArray(5); // SUBACK
    // From here the client reads nothing.

    const payload: [4000]u8 = @splat('x');
    const start = milliTimestamp();
    for (0..8000) |_| try b.publish("flood", &payload, .at_most_once, false); // 32 MB
    try testing.expect(milliTimestamp() - start < 20_000);

    // The subscriber's connection was shut down by the overflow.
    var waited: usize = 0;
    while (waited < 200) : (waited += 1) {
        b.mutex.lock();
        const open = b.connections.items.len;
        b.mutex.unlock();
        if (open == 0) break;
        io.sleep(.fromMilliseconds(50), .awake) catch {};
    }
    try testing.expect(waited < 200);

    stream.close(io);
    srv.shutdown();
    serving.await(io);
}

test "the watchdog's deadlines: CONNECT timeout up to maxInt(u32) ms, then 1.5 x keep-alive (re-audit F3)" {
    // F3 was a `u32` timeout wrapping negative on its way into poll(2); the
    // watchdog adds it to an i64 instead, so every legal value is a deadline
    // in the future.
    var w: Watchdog = .{ .io = undefined, .stream = undefined, .config = .{ .connect_timeout_ms = std.math.maxInt(u32) }, .start_ms = 1000 };
    try testing.expectEqual(@as(?i64, 1000 + @as(i64, std.math.maxInt(u32))), w.deadline());
    w.connected = true;
    try testing.expectEqual(@as(?i64, null), w.deadline()); // keep-alive 0: no deadline
    w.keep_alive_s = 10;
    w.last_packet_mono = 5000;
    try testing.expectEqual(@as(?i64, 5000 + 15_000), w.deadline());
}

/// Scripted fake client side of the seam: captures everything the broker writes
/// to this connection so tests can decode it in wire order. `fail` (flipped on
/// after setup) forces the write seam to fail — to exercise per-subscriber
/// delivery-failure containment (FIX B). `closed` records a take-over / reap
/// shutdown (FIX C).
const TestTransport = struct {
    written: [16384]u8 = undefined,
    len: usize = 0,
    read_off: usize = 0,
    fail: bool = false,
    closed: bool = false,

    fn transport(m: *TestTransport) Transport {
        return .{ .ctx = m, .writeFn = writeFn, .closeFn = closeFn };
    }

    fn writeFn(ctx: *anyopaque, bytes: []const u8) TransportError!void {
        const m: *TestTransport = @ptrCast(@alignCast(ctx));
        if (m.fail) return error.TransportFailed;
        if (m.len + bytes.len > m.written.len) return error.TransportFailed;
        @memcpy(m.written[m.len..][0..bytes.len], bytes);
        m.len += bytes.len;
    }

    fn closeFn(ctx: *anyopaque) void {
        const m: *TestTransport = @ptrCast(@alignCast(ctx));
        m.closed = true;
    }

    /// Decode the next packet the broker wrote (in order), or null when
    /// nothing more is buffered.
    fn next(m: *TestTransport) !?packet.Packet {
        if (m.read_off >= m.len) return null;
        const dec = (try packet.decode(m.written[m.read_off..m.len])) orelse return null;
        m.read_off += dec.consumed;
        return dec.packet;
    }
};

/// Drive a CONNECT through the broker and assert an accepted CONNACK.
fn connectClient(b: *Broker, tt: *TestTransport, client_id: []const u8, keep_alive_s: u16, now: i64) !*Connection {
    const conn = try b.accept(tt.transport());
    var buf: [128]u8 = undefined;
    const bytes = try packet.encodeConnect(&buf, .{ .client_id = client_id, .keep_alive_s = keep_alive_s });
    try b.feed(conn, bytes);
    try testing.expectEqual(Disposition.keep, try b.process(conn, now));
    const p = (try tt.next()).?;
    try testing.expect(p == .connack);
    try testing.expectEqual(packet.ConnectReturnCode.accepted, p.connack.return_code);
    try testing.expect(!p.connack.session_present);
    try testing.expectEqual(Connection.State.connected, conn.state);
    return conn;
}

fn feedSubscribe(b: *Broker, conn: *Connection, packet_id: u16, filters: []const packet.Subscription) !void {
    var buf: [256]u8 = undefined;
    const bytes = try packet.encodeSubscribe(&buf, packet_id, filters);
    try b.feed(conn, bytes);
    try testing.expectEqual(Disposition.keep, try b.process(conn, 1));
}

fn feedPublish(b: *Broker, conn: *Connection, p: packet.Publish) !Disposition {
    var buf: [256]u8 = undefined;
    const bytes = try packet.encodePublish(&buf, p);
    try b.feed(conn, bytes);
    return b.process(conn, 1);
}

/// Counts bytes and packets instead of storing them, so a test can measure
/// amplification without a fixed-size buffer capping it first.
const CountingTransport = struct {
    bytes: usize = 0,
    packets: usize = 0,

    fn transport(m: *CountingTransport) Transport {
        return .{ .ctx = m, .writeFn = writeFn, .closeFn = closeFn };
    }
    fn writeFn(ctx: *anyopaque, bytes: []const u8) TransportError!void {
        const m: *CountingTransport = @ptrCast(@alignCast(ctx));
        m.bytes += bytes.len;
        m.packets += 1;
    }
    fn closeFn(_: *anyopaque) void {}
};

test "a connection's tx_lock waits through its transport's Io when it has one" {
    // Spinlock audit after the simio kv pilot: `tx_lock` is held across
    // transport writes, so under an `Io` that runs several tasks on one
    // thread a spinning waiter would starve a writer suspended in its socket.
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var plain = TestTransport{};
    const c1 = try b.accept(plain.transport());
    defer b.remove(c1);
    try testing.expect(c1.tx_lock.io == null);
    var with_io = TestTransport{};
    var t = with_io.transport();
    t.io = testing.io;
    const c2 = try b.accept(t);
    defer b.remove(c2);
    try testing.expect(c2.tx_lock.io != null);
    // Both paths serialize a write.
    try c1.lockedWrite("x");
    try c2.lockedWrite("y");
    try testing.expectEqualStrings("y", with_io.written[0..with_io.len]);
}

test "one SUBSCRIBE walks the retained store ONCE, not once per duplicate filter (re-audit F1)" {
    // §3.8.4 requires re-sending retained messages on a subscribe, and
    // §3.8.4-3 makes a repeated filter a legal QoS update — so
    // `registerSubscription` correctly returns true for it. Nothing then
    // stopped the retained walk running again for each copy, with every dup
    // held simultaneously and the whole thing inside the global spinlock.
    // Measured before the fix on a QUARTER-full default store: 261 bytes in,
    // 67 MB and 131 074 PUBLISH packets out, 3 s of one core, lock held
    // throughout. A pure spinlock with no yield, so every other handler
    // thread burns a core waiting.
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();

    var tp = CountingTransport{};
    const pub_conn = try b.accept(tp.transport());
    var cbuf: [128]u8 = undefined;
    try b.feed(pub_conn, try packet.encodeConnect(&cbuf, .{ .client_id = "pubr", .keep_alive_s = 0 }));
    _ = try b.process(pub_conn, 1);

    const retained_count = 256;
    var payload: [64]u8 = undefined;
    @memset(&payload, 'x');
    for (0..retained_count) |i| {
        var tbuf: [32]u8 = undefined;
        const t = try std.mem.print(&tbuf, "zl/{d}", .{i});
        var pbuf: [256]u8 = undefined;
        try b.feed(pub_conn, try packet.encodePublish(&pbuf, .{
            .topic = t,
            .payload = &payload,
            .qos = .at_most_once,
            .retain = true,
        }));
        _ = try b.process(pub_conn, 1);
    }

    var ts = CountingTransport{};
    const sub_conn = try b.accept(ts.transport());
    var cbuf2: [128]u8 = undefined;
    try b.feed(sub_conn, try packet.encodeConnect(&cbuf2, .{ .client_id = "subr", .keep_alive_s = 0 }));
    _ = try b.process(sub_conn, 1);

    // One packet carrying "#" the maximum number of times.
    var filters: [max_filters_per_subscribe]packet.Subscription = undefined;
    for (&filters) |*f| f.* = .{ .filter = "#", .qos = .at_most_once };
    var sbuf: [1024]u8 = undefined;
    const sub_bytes = try packet.encodeSubscribe(&sbuf, 1, &filters);
    const before_packets = ts.packets;
    try b.feed(sub_conn, sub_bytes);
    _ = try b.process(sub_conn, 1);

    // One SUBACK plus exactly one PUBLISH per retained topic — not 64 per.
    try testing.expectEqual(@as(usize, 1 + retained_count), ts.packets - before_packets);
    // The legitimate walk is not truncated: the envelope admits a full store.
    try testing.expectEqual(@as(u64, 0), b.retainedTruncations());
    // ...and all 64 filters were still answered in the SUBACK, so the dedup
    // is of the WALK, not of the subscription.
    try testing.expect(ts.bytes > 0);
}

test "the retained walk is bounded even for a single filter (re-audit F1)" {
    // Dedup alone is not a bound: 64 DISTINCT filters can each match
    // everything. The envelope is what actually binds, and it truncates
    // rather than failing, with an observable counter.
    var b = Broker.init(testing.allocator, .{ .max_retained_deliveries = 10 });
    defer b.deinit();

    var tp = CountingTransport{};
    const pub_conn = try b.accept(tp.transport());
    var cbuf: [128]u8 = undefined;
    try b.feed(pub_conn, try packet.encodeConnect(&cbuf, .{ .client_id = "pubr", .keep_alive_s = 0 }));
    _ = try b.process(pub_conn, 1);
    for (0..100) |i| {
        var tbuf: [32]u8 = undefined;
        const t = try std.mem.print(&tbuf, "zl/{d}", .{i});
        var pbuf: [128]u8 = undefined;
        try b.feed(pub_conn, try packet.encodePublish(&pbuf, .{
            .topic = t,
            .payload = "p",
            .qos = .at_most_once,
            .retain = true,
        }));
        _ = try b.process(pub_conn, 1);
    }

    var ts = CountingTransport{};
    const sub_conn = try b.accept(ts.transport());
    var cbuf2: [128]u8 = undefined;
    try b.feed(sub_conn, try packet.encodeConnect(&cbuf2, .{ .client_id = "subr", .keep_alive_s = 0 }));
    _ = try b.process(sub_conn, 1);
    const before = ts.packets;
    try feedSubscribe(&b, sub_conn, 1, &.{.{ .filter = "#", .qos = .at_most_once }});
    // SUBACK + 10, not SUBACK + 100.
    try testing.expectEqual(@as(usize, 11), ts.packets - before);
    try testing.expectEqual(@as(u64, 1), b.retainedTruncations());

    // The byte envelope binds independently of the count.
    var b2 = Broker.init(testing.allocator, .{ .max_retained_bytes = 40 });
    defer b2.deinit();
    var tp2 = CountingTransport{};
    const p2 = try b2.accept(tp2.transport());
    var c3: [128]u8 = undefined;
    try b2.feed(p2, try packet.encodeConnect(&c3, .{ .client_id = "p2", .keep_alive_s = 0 }));
    _ = try b2.process(p2, 1);
    for (0..20) |i| {
        var tbuf: [32]u8 = undefined;
        const t = try std.mem.print(&tbuf, "zl/{d}", .{i});
        var pbuf: [128]u8 = undefined;
        try b2.feed(p2, try packet.encodePublish(&pbuf, .{
            .topic = t,
            .payload = "0123456789",
            .qos = .at_most_once,
            .retain = true,
        }));
        _ = try b2.process(p2, 1);
    }
    var ts2 = CountingTransport{};
    const s2 = try b2.accept(ts2.transport());
    var c4: [128]u8 = undefined;
    try b2.feed(s2, try packet.encodeConnect(&c4, .{ .client_id = "s2", .keep_alive_s = 0 }));
    _ = try b2.process(s2, 1);
    const before2 = ts2.packets;
    try feedSubscribe(&b2, s2, 1, &.{.{ .filter = "#", .qos = .at_most_once }});
    // Each entry is ~6 topic + 10 payload bytes, so 40 bytes admits 2.
    try testing.expect(ts2.packets - before2 < 6);
    try testing.expectEqual(@as(u64, 1), b2.retainedTruncations());
}

test "the retained copies of all subscribers together are bounded (max_retained_in_flight_bytes)" {
    // One SUBSCRIBE's envelope bounds one copy; every subscriber whose client
    // reads slowly holds its own until its writes end. `max_connections`
    // (1024) of them held 1024 envelopes of 16 MiB.
    var b = Broker.init(testing.allocator, .{ .max_retained_in_flight_bytes = 100 });
    defer b.deinit();
    var tp = CountingTransport{};
    const p = try b.accept(tp.transport());
    var c1: [128]u8 = undefined;
    try b.feed(p, try packet.encodeConnect(&c1, .{ .client_id = "p", .keep_alive_s = 0 }));
    _ = try b.process(p, 1);
    for (0..20) |i| {
        var tbuf: [32]u8 = undefined;
        const t = try std.mem.print(&tbuf, "zl/{d}", .{i});
        var pbuf: [128]u8 = undefined;
        try b.feed(p, try packet.encodePublish(&pbuf, .{ .topic = t, .payload = "0123456789", .qos = .at_most_once, .retain = true }));
        _ = try b.process(p, 1);
    }
    var ts = CountingTransport{};
    const s = try b.accept(ts.transport());
    var c2: [128]u8 = undefined;
    try b.feed(s, try packet.encodeConnect(&c2, .{ .client_id = "s", .keep_alive_s = 0 }));
    _ = try b.process(s, 1);

    // Nobody else holds anything: 100 octets admit some of the twenty (about
    // 16 octets each), not all, and what was held is given back at the end.
    var before = ts.packets;
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "#", .qos = .at_most_once }});
    const alone = ts.packets - before - 1; // without the SUBACK
    try testing.expect(alone >= 4 and alone <= 7);
    try testing.expectEqual(@as(u64, 1), b.retainedTruncations());
    try testing.expectEqual(@as(usize, 0), b.retainedInFlightBytes());

    // Other subscribers hold 80 of the 100 (their writes have not ended):
    // this one gets what the rest admits, and gives back only its own.
    b.retained_in_flight.store(80, .monotonic);
    before = ts.packets;
    try feedSubscribe(&b, s, 2, &.{.{ .filter = "#", .qos = .at_most_once }});
    try testing.expectEqual(@as(usize, 1), ts.packets - before - 1);
    try testing.expectEqual(@as(u64, 2), b.retainedTruncations());
    try testing.expectEqual(@as(usize, 80), b.retainedInFlightBytes());

    // The budget is used up: the SUBACK alone.
    b.retained_in_flight.store(100, .monotonic);
    before = ts.packets;
    try feedSubscribe(&b, s, 3, &.{.{ .filter = "#", .qos = .at_most_once }});
    try testing.expectEqual(@as(usize, 1), ts.packets - before);
    try testing.expectEqual(@as(usize, 100), b.retainedInFlightBytes());

    // 0 switches the bound off.
    var b0 = Broker.init(testing.allocator, .{ .max_retained_in_flight_bytes = 0 });
    defer b0.deinit();
    var tp0 = CountingTransport{};
    const p0 = try b0.accept(tp0.transport());
    var c3: [128]u8 = undefined;
    try b0.feed(p0, try packet.encodeConnect(&c3, .{ .client_id = "p0", .keep_alive_s = 0 }));
    _ = try b0.process(p0, 1);
    var pbuf: [128]u8 = undefined;
    try b0.feed(p0, try packet.encodePublish(&pbuf, .{ .topic = "zl/0", .payload = "0123456789", .qos = .at_most_once, .retain = true }));
    _ = try b0.process(p0, 1);
    b0.retained_in_flight.store(std.math.maxInt(usize) / 2, .monotonic);
    before = tp0.packets;
    try feedSubscribe(&b0, p0, 1, &.{.{ .filter = "#", .qos = .at_most_once }});
    try testing.expectEqual(@as(usize, 2), tp0.packets - before);
    try testing.expectEqual(@as(u64, 0), b0.retainedTruncations());
}

/// A transport that looks at the broker's count of held retained octets
/// while it is being written to.
const PeekTransport = struct {
    b: *Broker,
    packets: usize = 0,
    held_max: usize = 0,

    fn transport(m: *PeekTransport) Transport {
        return .{ .ctx = m, .writeFn = writeFn, .closeFn = closeFn };
    }
    fn writeFn(ctx: *anyopaque, _: []const u8) TransportError!void {
        const m: *PeekTransport = @ptrCast(@alignCast(ctx));
        m.packets += 1;
        m.held_max = @max(m.held_max, m.b.retainedInFlightBytes());
    }
    fn closeFn(_: *anyopaque) void {}
};

test "max_retained_in_flight_bytes: a copy that fits exactly is sent, one octet less is not, and the octets are held while the client is written to" {
    // One retained message of 14 octets ("zl/0" and ten of payload).
    for ([_]struct { max: usize, publishes: usize, truncations: u64 }{
        .{ .max = 14, .publishes = 1, .truncations = 0 },
        .{ .max = 13, .publishes = 0, .truncations = 1 },
    }) |case| {
        var b = Broker.init(testing.allocator, .{ .max_retained_in_flight_bytes = case.max });
        defer b.deinit();
        var tp = PeekTransport{ .b = &b };
        const c = try b.accept(tp.transport());
        var cbuf: [128]u8 = undefined;
        try b.feed(c, try packet.encodeConnect(&cbuf, .{ .client_id = "c", .keep_alive_s = 0 }));
        _ = try b.process(c, 1);
        var pbuf: [128]u8 = undefined;
        try b.feed(c, try packet.encodePublish(&pbuf, .{ .topic = "zl/0", .payload = "0123456789", .qos = .at_most_once, .retain = true }));
        _ = try b.process(c, 1);

        const before = tp.packets;
        tp.held_max = 0;
        try feedSubscribe(&b, c, 1, &.{.{ .filter = "#", .qos = .at_most_once }});
        try testing.expectEqual(1 + case.publishes, tp.packets - before); // the SUBACK, then the copy
        try testing.expectEqual(case.truncations, b.retainedTruncations());
        // Counted from the copy until its write has ended, and not a moment less:
        // that is what makes the sum over slow subscribers a bound.
        try testing.expectEqual(14 * case.publishes, tp.held_max);
        try testing.expectEqual(@as(usize, 0), b.retainedInFlightBytes());
    }
}

test "connect A + B → both receive an accepted CONNACK" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ta = TestTransport{};
    var tb = TestTransport{};
    _ = try connectClient(&b, &ta, "A", 60, 0);
    _ = try connectClient(&b, &tb, "B", 60, 0);
    try testing.expectEqual(@as(usize, 2), b.connections.items.len);
    try testing.expectEqual(@as(?packet.Packet, null), try ta.next());
    try testing.expectEqual(@as(?packet.Packet, null), try tb.next());
}

test "first packet must be CONNECT; a second CONNECT is a violation" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tt = TestTransport{};
    const conn = try b.accept(tt.transport());

    var buf: [64]u8 = undefined;
    try b.feed(conn, try packet.encodePublish(&buf, .{ .topic = "t", .payload = "x" }));
    try testing.expectError(error.ProtocolViolation, b.process(conn, 0));

    var tt2 = TestTransport{};
    const c2 = try connectClient(&b, &tt2, "dup", 60, 0);
    try b.feed(c2, try packet.encodeConnect(&buf, .{ .client_id = "dup" }));
    try testing.expectError(error.ProtocolViolation, b.process(c2, 0));
}

test "subscribe sport/# → SUBACK, then A publishes sport/tennis QoS0 → B receives" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ta = TestTransport{};
    var tb = TestTransport{};
    const a = try connectClient(&b, &ta, "A", 60, 0);
    const bconn = try connectClient(&b, &tb, "B", 60, 0);

    try feedSubscribe(&b, bconn, 10, &.{.{ .filter = "sport/#", .qos = .at_least_once }});
    const suback = (try tb.next()).?;
    try testing.expectEqual(@as(u16, 10), suback.suback.packet_id);
    try testing.expectEqualSlices(u8, &.{0x01}, suback.suback.codes);

    try testing.expectEqual(Disposition.keep, try feedPublish(&b, a, .{ .topic = "sport/tennis", .payload = "3:1" }));
    const delivered = (try tb.next()).?;
    try testing.expectEqualStrings("sport/tennis", delivered.publish.topic);
    try testing.expectEqualStrings("3:1", delivered.publish.payload);
    try testing.expectEqual(packet.QoS.at_most_once, delivered.publish.qos);
    try testing.expectEqual(@as(?packet.Packet, null), try ta.next());
}

test "overlapping filters deliver exactly one copy at the highest granted QoS" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ta = TestTransport{};
    var tb = TestTransport{};
    const a = try connectClient(&b, &ta, "A", 60, 0);
    const bconn = try connectClient(&b, &tb, "B", 60, 0);

    try feedSubscribe(&b, bconn, 1, &.{
        .{ .filter = "sport/#", .qos = .at_most_once },
        .{ .filter = "sport/+", .qos = .at_least_once },
    });
    _ = (try tb.next()).?; // SUBACK

    _ = try feedPublish(&b, a, .{ .topic = "sport/tennis", .payload = "x", .qos = .at_least_once, .packet_id = 5 });
    const first = (try tb.next()).?;
    try testing.expect(first == .publish);
    try testing.expectEqual(packet.QoS.at_least_once, first.publish.qos);
    try testing.expectEqual(@as(?packet.Packet, null), try tb.next());
}

test "retain before subscribe: B gets the retained message after SUBACK" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ta = TestTransport{};
    var tb = TestTransport{};
    const a = try connectClient(&b, &ta, "A", 60, 0);

    _ = try feedPublish(&b, a, .{ .topic = "x/y", .payload = "keep", .retain = true });
    try testing.expectEqual(@as(usize, 1), b.retained.items.len);

    const bconn = try connectClient(&b, &tb, "B", 60, 0);
    try feedSubscribe(&b, bconn, 1, &.{.{ .filter = "x/+" }});
    const suback = (try tb.next()).?;
    try testing.expect(suback == .suback);
    const retained = (try tb.next()).?;
    try testing.expectEqualStrings("x/y", retained.publish.topic);
    try testing.expectEqualStrings("keep", retained.publish.payload);
    try testing.expect(retained.publish.retain);

    _ = try feedPublish(&b, a, .{ .topic = "x/y", .payload = "", .retain = true });
    try testing.expectEqual(@as(usize, 0), b.retained.items.len);
}

test "QoS1 publish from A → PUBACK to A + broker-assigned-id PUBLISH to QoS1 subscriber" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ta = TestTransport{};
    var tb = TestTransport{};
    const a = try connectClient(&b, &ta, "A", 60, 0);
    const bconn = try connectClient(&b, &tb, "B", 60, 0);

    try feedSubscribe(&b, bconn, 1, &.{.{ .filter = "a/b", .qos = .at_least_once }});
    _ = (try tb.next()).?; // SUBACK

    _ = try feedPublish(&b, a, .{ .topic = "a/b", .payload = "hi", .qos = .at_least_once, .packet_id = 42 });

    const ack = (try ta.next()).?;
    try testing.expectEqual(@as(u16, 42), ack.puback.packet_id);

    const delivered = (try tb.next()).?;
    try testing.expectEqual(packet.QoS.at_least_once, delivered.publish.qos);
    try testing.expectEqual(@as(u16, 1), delivered.publish.packet_id);
    try testing.expectEqual(@as(usize, 1), bconn.pending_len);

    var buf: [4]u8 = undefined;
    try b.feed(bconn, try packet.encodePuback(&buf, 1));
    try testing.expectEqual(Disposition.keep, try b.process(bconn, 2));
    try testing.expectEqual(@as(usize, 0), bconn.pending_len);
}

test "unsubscribe removes by exact filter string" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ta = TestTransport{};
    var tb = TestTransport{};
    const a = try connectClient(&b, &ta, "A", 60, 0);
    const bconn = try connectClient(&b, &tb, "B", 60, 0);

    try feedSubscribe(&b, bconn, 1, &.{.{ .filter = "sport/#" }});
    _ = (try tb.next()).?; // SUBACK
    try testing.expectEqual(@as(usize, 1), b.subscriptionCount());

    var buf: [64]u8 = undefined;
    try b.feed(bconn, try packet.encodeUnsubscribe(&buf, 2, &.{"sport/#"}));
    try testing.expectEqual(Disposition.keep, try b.process(bconn, 1));
    const unsuback = (try tb.next()).?;
    try testing.expectEqual(@as(u16, 2), unsuback.unsuback.packet_id);
    try testing.expectEqual(@as(usize, 0), b.subscriptionCount());

    _ = try feedPublish(&b, a, .{ .topic = "sport/tennis", .payload = "x" });
    try testing.expectEqual(@as(?packet.Packet, null), try tb.next());
}

test "PINGREQ is answered with PINGRESP; DISCONNECT closes and drops subs" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tt = TestTransport{};
    const conn = try connectClient(&b, &tt, "A", 60, 0);
    try feedSubscribe(&b, conn, 1, &.{.{ .filter = "t/#" }});
    _ = (try tt.next()).?; // SUBACK
    try testing.expectEqual(@as(usize, 1), b.subscriptionCount());

    var buf: [8]u8 = undefined;
    try b.feed(conn, try packet.encodePingreq(&buf));
    try testing.expectEqual(Disposition.keep, try b.process(conn, 1));
    try testing.expect((try tt.next()).? == .pingresp);

    try b.feed(conn, try packet.encodeDisconnect(&buf));
    try testing.expectEqual(Disposition.close, try b.process(conn, 1));
    try testing.expectEqual(Connection.State.disconnected, conn.state);
    try testing.expectEqual(@as(usize, 0), b.subscriptionCount());
}

test "keep-alive timeout: connection torn down and its subscriptions dropped" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ta = TestTransport{};
    var tb = TestTransport{};
    const a = try connectClient(&b, &ta, "A", 60, 0);
    const bconn = try connectClient(&b, &tb, "B", 10, 0);
    try feedSubscribe(&b, bconn, 1, &.{.{ .filter = "sport/#" }});
    _ = (try tb.next()).?; // SUBACK
    try testing.expect(!b.keepAliveExpired(bconn, 15_001));
    try testing.expect(b.keepAliveExpired(bconn, 15_002));

    b.remove(bconn);
    try testing.expectEqual(@as(usize, 0), b.subscriptionCount());
    try testing.expectEqual(@as(usize, 1), b.connections.items.len);

    _ = try feedPublish(&b, a, .{ .topic = "sport/tennis", .payload = "x" });
    try testing.expectEqual(@as(?packet.Packet, null), try ta.next());
}

test "session take-over: duplicate client-id disconnects the earlier connection" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    var t2 = TestTransport{};
    const first = try connectClient(&b, &t1, "same", 60, 0);
    try feedSubscribe(&b, first, 1, &.{.{ .filter = "x/#" }});
    _ = (try t1.next()).?; // SUBACK
    try testing.expectEqual(@as(usize, 1), b.subscriptionCount());

    _ = try connectClient(&b, &t2, "same", 60, 0);
    try testing.expectEqual(Connection.State.disconnected, first.state);
    try testing.expectEqual(@as(usize, 0), b.subscriptionCount()); // old subs dropped
    // FIX C: the superseded socket was shut down so its owner thread reaps it.
    try testing.expect(t1.closed);
}

test "empty client-id is accepted and assigned a generated id" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tt = TestTransport{};
    const conn = try b.accept(tt.transport());
    var buf: [64]u8 = undefined;
    const bytes = try packet.encodeConnect(&buf, .{ .client_id = "", .clean_session = true });
    try b.feed(conn, bytes);
    try testing.expectEqual(Disposition.keep, try b.process(conn, 0));
    try testing.expect((try tt.next()).? == .connack);
    try testing.expect(std.mem.startsWith(u8, conn.clientId(), "auto-"));
}

test "CONNECT refusals are answered before the close (3.1.2-2, 3.1.3-8)" {
    // The byte-level anchor is Mosquitto (`session_replay.zig`
    // connect_refusals); these pin the cases it does not cover: `MQIsdp` at
    // the wrong level, and a foreign protocol name, which may be dropped
    // silently (3.1.2-1).
    const cases = [_]struct { connect: []const u8, answer: []const u8 }{
        // 3.1.1, empty id without clean session: 0x02.
        .{ .connect = "\x10\x0c\x00\x04MQTT\x04\x00\x00\x00\x00\x00", .answer = "\x20\x02\x00\x02" },
        // MQTT 3.1 ("MQIsdp") at a level other than 3: 0x01 in the format 3.1 reads too.
        .{ .connect = "\x10\x0f\x00\x06MQIsdp\x04\x02\x00\x00\x00\x01x", .answer = "\x20\x02\x00\x01" },
        // "MQTT" below 4: 0x01; above 5: 5.0's 0x84.
        .{ .connect = "\x10\x0d\x00\x04MQTT\x02\x02\x00\x00\x00\x01x", .answer = "\x20\x02\x00\x01" },
        .{ .connect = "\x10\x0d\x00\x04MQTT\x07\x02\x00\x00\x00\x01x", .answer = "\x20\x03\x00\x84\x00" },
        // Not MQTT at all: closed without a word.
        .{ .connect = "\x10\x0d\x00\x04HTTP\x04\x02\x00\x00\x00\x01x", .answer = "" },
    };
    for (cases) |c| {
        var b = Broker.init(testing.allocator, .{});
        defer b.deinit();
        var tt = TestTransport{};
        const conn = try b.accept(tt.transport());
        try b.feed(conn, c.connect);
        if (b.process(conn, 0)) |d| {
            try testing.expectEqual(Disposition.close, d);
        } else |_| {}
        try testing.expectEqualSlices(u8, c.answer, tt.written[0..tt.len]);
        try testing.expectEqual(@as(usize, 0), b.sessionCount());
        b.remove(conn);
    }
}

fn feedAck(b: *Broker, conn: *Connection, comptime kind: packet.PacketType, id: u16) !void {
    var buf: [4]u8 = undefined;
    const bytes = switch (kind) {
        .puback => try packet.encodePuback(&buf, id),
        .pubrec => try packet.encodePubrec(&buf, id),
        .pubrel => try packet.encodePubrel(&buf, id),
        .pubcomp => try packet.encodePubcomp(&buf, id),
        else => unreachable,
    };
    try b.feed(conn, bytes);
    try testing.expectEqual(Disposition.keep, try b.process(conn, 7));
}

test "inbound QoS 2: PUBREC, a resent PUBLISH is not routed twice, PUBREL frees the id" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ta = TestTransport{};
    var tb = TestTransport{};
    const a = try connectClient(&b, &ta, "A", 60, 0);
    const bconn = try connectClient(&b, &tb, "B", 60, 0);
    try feedSubscribe(&b, bconn, 1, &.{.{ .filter = "a/b", .qos = .exactly_once }});
    try testing.expectEqualSlices(u8, &.{2}, (try tb.next()).?.suback.codes); // QoS 2 granted

    const q2 = packet.Publish{ .topic = "a/b", .payload = "once", .qos = .exactly_once, .packet_id = 3 };
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, a, q2));
    try testing.expectEqual(@as(u16, 3), (try ta.next()).?.pubrec.packet_id);
    const got = (try tb.next()).?.publish;
    try testing.expectEqual(packet.QoS.exactly_once, got.qos);
    try testing.expectEqualStrings("once", got.payload);

    // The publisher never saw the PUBREC and sends again, DUP set: answered,
    // not routed.
    var again = q2;
    again.dup = true;
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, a, again));
    try testing.expectEqual(@as(u16, 3), (try ta.next()).?.pubrec.packet_id);
    try testing.expectEqual(@as(?packet.Packet, null), try tb.next());

    // PUBREL → PUBCOMP, and the id is free: the same id now carries a NEW message.
    try feedAck(&b, a, .pubrel, 3);
    try testing.expectEqual(@as(u16, 3), (try ta.next()).?.pubcomp.packet_id);
    try testing.expectEqual(@as(usize, 0), a.inbound_len);
    _ = try feedPublish(&b, a, .{ .topic = "a/b", .payload = "twice", .qos = .exactly_once, .packet_id = 3 });
    try testing.expect((try ta.next()).? == .pubrec);
    try testing.expectEqualStrings("twice", (try tb.next()).?.publish.payload);

    // A PUBREL for an id never seen is still answered (4.3.3-11).
    try feedAck(&b, a, .pubrel, 99);
    try testing.expectEqual(@as(u16, 99), (try ta.next()).?.pubcomp.packet_id);
}

test "outbound QoS 2: PUBREC brings PUBREL, only PUBCOMP frees the id, a stray PUBREC still gets its PUBREL" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tb = TestTransport{};
    const bconn = try connectClient(&b, &tb, "B", 60, 0);
    try feedSubscribe(&b, bconn, 1, &.{.{ .filter = "t", .qos = .exactly_once }});
    _ = (try tb.next()).?; // SUBACK
    try b.publish("t", "x", .exactly_once, false);
    const id = (try tb.next()).?.publish.packet_id;
    try testing.expectEqual(Outbound.Phase.pubrec, bconn.pendingPhase(id).?);

    try feedAck(&b, bconn, .puback, id); // wrong ack for QoS 2: ignored
    try testing.expectEqual(Outbound.Phase.pubrec, bconn.pendingPhase(id).?);
    try feedAck(&b, bconn, .pubrec, id);
    try testing.expectEqual(id, (try tb.next()).?.pubrel.packet_id);
    try testing.expectEqual(Outbound.Phase.pubcomp, bconn.pendingPhase(id).?);
    try feedAck(&b, bconn, .pubcomp, id);
    try testing.expectEqual(@as(usize, 0), bconn.pending_len);

    try feedAck(&b, bconn, .pubrec, 99);
    try testing.expectEqual(@as(u16, 99), (try tb.next()).?.pubrel.packet_id);
}

test "QoS 2 meets the grant: delivery is min(published, granted) both ways (3.8.4-8)" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    var t2 = TestTransport{};
    const s1 = try connectClient(&b, &t1, "S1", 60, 0);
    const s2 = try connectClient(&b, &t2, "S2", 60, 0);
    try feedSubscribe(&b, s1, 1, &.{.{ .filter = "t", .qos = .at_least_once }});
    try feedSubscribe(&b, s2, 1, &.{.{ .filter = "t", .qos = .exactly_once }});
    _ = (try t1.next()).?;
    _ = (try t2.next()).?;
    try b.publish("t", "two", .exactly_once, false);
    try testing.expectEqual(packet.QoS.at_least_once, (try t1.next()).?.publish.qos);
    try testing.expectEqual(packet.QoS.exactly_once, (try t2.next()).?.publish.qos);
    try b.publish("t", "one", .at_least_once, false);
    try testing.expectEqual(packet.QoS.at_least_once, (try t1.next()).?.publish.qos);
    try testing.expectEqual(packet.QoS.at_least_once, (try t2.next()).?.publish.qos);
}

test "maximum_qos = 1: grants are capped, an inbound QoS 2 closes the connection, the server cannot publish one" {
    var b = Broker.init(testing.allocator, .{ .maximum_qos = .at_least_once });
    defer b.deinit();
    var tt = TestTransport{};
    const conn = try connectClient(&b, &tt, "A", 60, 0);
    try feedSubscribe(&b, conn, 1, &.{.{ .filter = "t", .qos = .exactly_once }});
    try testing.expectEqualSlices(u8, &.{1}, (try tt.next()).?.suback.codes);
    try testing.expectError(error.ProtocolViolation, b.publish("t", "x", .exactly_once, false));
    try testing.expectError(error.InvalidSubscription, b.restoreSession("r", null, &.{.{ .filter = "t", .qos = .exactly_once }}, 0));
    try testing.expectError(error.ProtocolViolation, feedPublish(&b, conn, .{ .topic = "t", .qos = .exactly_once, .packet_id = 1 }));
}

test "inbound QoS 2 window: more unreleased messages than max_in_flight is a violation" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tt = TestTransport{};
    const conn = try connectClient(&b, &tt, "A", 60, 0);
    for (1..max_in_flight + 1) |i| {
        try testing.expectEqual(Disposition.keep, try feedPublish(&b, conn, .{ .topic = "t", .qos = .exactly_once, .packet_id = @intCast(i) }));
    }
    try testing.expectError(error.ProtocolViolation, feedPublish(&b, conn, .{ .topic = "t", .qos = .exactly_once, .packet_id = max_in_flight + 1 }));
}

test "hostile bytes from a client: typed errors, never a panic" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tt = TestTransport{};
    const conn = try b.accept(tt.transport());

    var prng = std.Random.DefaultPrng.init(0x62726f6b); // "brok"
    const random = prng.random();
    var junk: [64]u8 = undefined;
    for (0..1000) |_| {
        conn.rx_len = 0;
        conn.rx_consumed = 0;
        const len = random.uintAtMost(usize, junk.len);
        random.bytes(junk[0..len]);
        b.feed(conn, junk[0..len]) catch continue;
        _ = b.process(conn, 0) catch {};
    }
}

// ── FIX A: subscription index (trie) correctness incl. wildcards ─────────────

test "FIX A: trie fan-out routes wildcards to exactly the matching subscribers" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tp = TestTransport{}; // publisher
    var t1 = TestTransport{}; // sport/+/score
    var t2 = TestTransport{}; // sport/#
    var t3 = TestTransport{}; // sport/tennis  (exact — must NOT match .../score)
    var t4 = TestTransport{}; // $SYS/#
    var t5 = TestTransport{}; // #  (must NOT match a $-topic)
    const pconn = try connectClient(&b, &tp, "P", 60, 0);
    const c1 = try connectClient(&b, &t1, "C1", 60, 0);
    const c2 = try connectClient(&b, &t2, "C2", 60, 0);
    const c3 = try connectClient(&b, &t3, "C3", 60, 0);
    const c4 = try connectClient(&b, &t4, "C4", 60, 0);
    const c5 = try connectClient(&b, &t5, "C5", 60, 0);

    try feedSubscribe(&b, c1, 1, &.{.{ .filter = "sport/+/score" }});
    try feedSubscribe(&b, c2, 1, &.{.{ .filter = "sport/#" }});
    try feedSubscribe(&b, c3, 1, &.{.{ .filter = "sport/tennis" }});
    try feedSubscribe(&b, c4, 1, &.{.{ .filter = "$SYS/#" }});
    try feedSubscribe(&b, c5, 1, &.{.{ .filter = "#" }});
    inline for (.{ &t1, &t2, &t3, &t4, &t5 }) |t| _ = (try t.next()).?; // SUBACKs

    // sport/tennis/score → sport/+/score (C1) and sport/# (C2) and # (C5).
    _ = try feedPublish(&b, pconn, .{ .topic = "sport/tennis/score", .payload = "6-4" });
    try expectDelivered(&t1, "sport/tennis/score");
    try expectDelivered(&t2, "sport/tennis/score");
    try testing.expectEqual(@as(?packet.Packet, null), try t3.next()); // exact sport/tennis: no
    try testing.expectEqual(@as(?packet.Packet, null), try t4.next()); // $SYS/#: no
    try expectDelivered(&t5, "sport/tennis/score"); // #: yes (non-$ topic)

    // $SYS/broker/uptime → only $SYS/# (C4). Leading-wildcard filters excluded.
    try b.publish("$SYS/broker/uptime", "1", .at_most_once, false); // (a client may not publish there)
    try expectDelivered(&t4, "$SYS/broker/uptime");
    try testing.expectEqual(@as(?packet.Packet, null), try t1.next());
    try testing.expectEqual(@as(?packet.Packet, null), try t2.next());
    try testing.expectEqual(@as(?packet.Packet, null), try t5.next()); // '#' must not match $-topic
}

// ── persistent sessions (spec 3.1.2.4, 4.4) ─────────────────────────────────

/// CONNECT with an explicit clean-session flag; asserts an accepted CONNACK
/// and returns it with the connection.
fn connectSession(b: *Broker, tt: *TestTransport, client_id: []const u8, clean: bool, now: i64) !struct { conn: *Connection, present: bool } {
    const conn = try b.accept(tt.transport());
    var buf: [128]u8 = undefined;
    try b.feed(conn, try packet.encodeConnect(&buf, .{ .client_id = client_id, .clean_session = clean, .keep_alive_s = 60 }));
    try testing.expectEqual(Disposition.keep, try b.process(conn, now));
    const p = (try tt.next()).?;
    try testing.expect(p == .connack);
    try testing.expectEqual(packet.ConnectReturnCode.accepted, p.connack.return_code);
    return .{ .conn = conn, .present = p.connack.session_present };
}

fn feedDisconnect(b: *Broker, conn: *Connection) !void {
    var buf: [2]u8 = undefined;
    try b.feed(conn, try packet.encodeDisconnect(&buf));
    try testing.expectEqual(Disposition.close, try b.process(conn, 5));
}

fn feedPuback(b: *Broker, conn: *Connection, id: u16) !void {
    var buf: [4]u8 = undefined;
    try b.feed(conn, try packet.encodePuback(&buf, id));
    try testing.expectEqual(Disposition.keep, try b.process(conn, 6));
}

test "a persistent session keeps its subscriptions and queues QoS 1 while away" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "web", false, 0);
    try testing.expect(!s1.present); // nothing to resume the first time
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "hub/#", .qos = .at_least_once }});
    try testing.expect((try t1.next()).? == .suback);
    try feedDisconnect(&b, s1.conn);
    b.remove(s1.conn);

    // Away: the subscription is still counted, and both messages wait.
    try testing.expectEqual(@as(usize, 1), b.subscriptionCount());
    try b.publish("hub/1/t", "20.5", .at_least_once, false);
    try b.publish("hub/1/t", "20.6", .at_least_once, false);
    try testing.expectEqual(@as(?usize, 2), b.sessionQueued("web"));

    var t2 = TestTransport{};
    const s2 = try connectSession(&b, &t2, "web", false, 10);
    try testing.expect(s2.present);
    const m1 = (try t2.next()).?.publish;
    const m2 = (try t2.next()).?.publish;
    try testing.expectEqualStrings("20.5", m1.payload);
    try testing.expectEqualStrings("20.6", m2.payload);
    try testing.expectEqual(QoS.at_least_once, m1.qos);
    try testing.expect(!m1.dup);
    try testing.expect(m1.packet_id != m2.packet_id);
    try testing.expectEqual(@as(?usize, 0), b.sessionQueued("web"));
    // No SUBSCRIBE was needed: a live publish reaches it directly.
    try b.publish("hub/1/t", "20.7", .at_least_once, false);
    try testing.expectEqualStrings("20.7", (try t2.next()).?.publish.payload);
}

test "a session also survives a connection that dies without DISCONNECT" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "web", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    b.remove(s1.conn); // a dead socket: the owner reaps it, no DISCONNECT
    try b.publish("a", "x", .at_least_once, false);
    try testing.expectEqual(@as(?usize, 1), b.sessionQueued("web"));
    var t2 = TestTransport{};
    const s2 = try connectSession(&b, &t2, "web", false, 1);
    try testing.expect(s2.present);
    try testing.expectEqualStrings("x", (try t2.next()).?.publish.payload);
}

test "clean session 1 discards the session the client left behind (3.1.2-6)" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "web", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    try feedDisconnect(&b, s1.conn);
    b.remove(s1.conn);
    try b.publish("a", "x", .at_least_once, false);

    var t2 = TestTransport{};
    const s2 = try connectSession(&b, &t2, "web", true, 1);
    try testing.expect(!s2.present);
    try testing.expect((try t2.next()) == null); // the queued message went with it
    try testing.expectEqual(@as(usize, 0), b.sessionCount());
    try testing.expectEqual(@as(usize, 0), b.subscriptionCount());
    // And a later clean-session-0 CONNECT starts from nothing.
    try feedDisconnect(&b, s2.conn);
    b.remove(s2.conn);
    var t3 = TestTransport{};
    try testing.expect(!(try connectSession(&b, &t3, "web", false, 2)).present);
}

test "an unacknowledged QoS 1 message goes again with DUP and its id (4.4)" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "web", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    _ = try t1.next();
    try b.publish("a", "one", .at_least_once, false);
    try b.publish("a", "two", .at_least_once, false);
    const first = (try t1.next()).?.publish;
    const second = (try t1.next()).?.publish;
    try feedPuback(&b, s1.conn, first.packet_id); // only the first is acknowledged
    b.remove(s1.conn);

    var t2 = TestTransport{};
    const s2 = try connectSession(&b, &t2, "web", false, 1);
    try testing.expect(s2.present);
    const again = (try t2.next()).?.publish;
    try testing.expectEqualStrings("two", again.payload);
    try testing.expect(again.dup);
    try testing.expectEqual(second.packet_id, again.packet_id);
    try testing.expect((try t2.next()) == null); // "one" was acknowledged: not resent
}

test "a failed write to a session leaves the message in flight, not lost" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "web", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    t1.fail = true;
    try b.publish("a", "kept", .at_least_once, false); // contained: the publisher is fine
    try testing.expectEqual(Connection.State.disconnected, s1.conn.state);
    b.remove(s1.conn);
    var t2 = TestTransport{};
    const s2 = try connectSession(&b, &t2, "web", false, 1);
    try testing.expect(s2.present);
    const m = (try t2.next()).?.publish;
    try testing.expectEqualStrings("kept", m.payload);
    try testing.expect(m.dup); // it had been handed to the transport once
}

test "QoS 0 is not queued for an offline session, and a QoS 0 grant queues nothing" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "web", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{
        .{ .filter = "q1", .qos = .at_least_once },
        .{ .filter = "q0", .qos = .at_most_once },
    });
    try feedDisconnect(&b, s1.conn);
    b.remove(s1.conn);
    try b.publish("q1", "a", .at_most_once, false); // publisher QoS 0
    try b.publish("q0", "b", .at_least_once, false); // grant QoS 0
    try testing.expectEqual(@as(?usize, 0), b.sessionQueued("web"));
    try testing.expectEqual(@as(u64, 0), b.queueDrops());
}

test "a full queue drops the newest and counts it, keeping the oldest" {
    var b = Broker.init(testing.allocator, .{ .max_queued_messages = 2 });
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "web", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    try feedDisconnect(&b, s1.conn);
    b.remove(s1.conn);
    try b.publish("a", "1", .at_least_once, false);
    try b.publish("a", "2", .at_least_once, false);
    try b.publish("a", "3", .at_least_once, false);
    try testing.expectEqual(@as(u64, 1), b.queueDrops());
    var t2 = TestTransport{};
    _ = try connectSession(&b, &t2, "web", false, 1);
    try testing.expectEqualStrings("1", (try t2.next()).?.publish.payload);
    try testing.expectEqualStrings("2", (try t2.next()).?.publish.payload);
    try testing.expect((try t2.next()) == null);
}

test "the byte bound on a queue holds too" {
    var b = Broker.init(testing.allocator, .{ .max_queued_bytes = 10 });
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "web", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    b.remove(s1.conn);
    try b.publish("a", "12345678", .at_least_once, false); // 1 + 8 = 9 bytes
    try b.publish("a", "12", .at_least_once, false); // 9 + 3 > 10
    try testing.expectEqual(@as(?usize, 1), b.sessionQueued("web"));
    try testing.expectEqual(@as(u64, 1), b.queueDrops());
}

test "max_queued_bytes_total bounds the sum over sessions, and frees what leaves" {
    var b = Broker.init(testing.allocator, .{ .max_queued_bytes_total = 12 });
    defer b.deinit();
    for ([_][]const u8{ "web", "app" }) |id| {
        var t = TestTransport{};
        const s = try connectSession(&b, &t, id, false, 0);
        try feedSubscribe(&b, s.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
        b.remove(s.conn);
    }
    try b.publish("a", "12345678", .at_least_once, false); // 1 + 8 = 9 bytes for each
    try testing.expectEqual(@as(usize, 9), b.queued_total.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), b.queueDrops()); // the second session's copy crosses 12
    // The one that kept it is delivered on reconnect: the total drops to 0.
    var t1 = TestTransport{};
    var t2 = TestTransport{};
    _ = try connectSession(&b, &t1, "web", false, 1);
    _ = try connectSession(&b, &t2, "app", false, 1);
    try testing.expectEqual(@as(usize, 0), b.queued_total.load(.monotonic));
    // Default: no cap, the total is only counted.
    var b2 = Broker.init(testing.allocator, .{});
    defer b2.deinit();
    var t3 = TestTransport{};
    const s3 = try connectSession(&b2, &t3, "web", false, 0);
    try feedSubscribe(&b2, s3.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    b2.remove(s3.conn);
    try b2.publish("a", "12345678", .at_least_once, false);
    try testing.expectEqual(@as(usize, 9), b2.queued_total.load(.monotonic));
    // A session discarded with its queue gives the bytes back.
    var t4 = TestTransport{};
    _ = try connectSession(&b2, &t4, "web", true, 1);
    try testing.expectEqual(@as(usize, 0), b2.queued_total.load(.monotonic));
}

test "max_subscription_bytes_total refuses a filter past the byte cap and gives bytes back" {
    var b = Broker.init(testing.allocator, .{ .max_subscription_bytes_total = 5 });
    defer b.deinit();
    var t = TestTransport{};
    const c = try connectClient(&b, &t, "c", 60, 0);
    try feedSubscribe(&b, c, 1, &.{ .{ .filter = "abc" }, .{ .filter = "de" }, .{ .filter = "f" } });
    const sa = (try t.next()).?.suback;
    try testing.expectEqualSlices(u8, &.{ 0, 0, packet.suback_failure }, sa.codes);
    try testing.expectEqual(@as(usize, 5), b.subscription_bytes);
    b.remove(c);
    try testing.expectEqual(@as(usize, 0), b.subscription_bytes);
}

test "max_retained_examined cuts the retained walk of one SUBSCRIBE" {
    var b = Broker.init(testing.allocator, .{ .max_retained_examined = 5 });
    defer b.deinit();
    for (0..20) |i| {
        var tbuf: [32]u8 = undefined;
        try b.publish(try std.mem.print(&tbuf, "zl/{d}", .{i}), "p", .at_most_once, true);
    }
    var ts = CountingTransport{};
    const sub_conn = try b.accept(ts.transport());
    var cbuf: [128]u8 = undefined;
    try b.feed(sub_conn, try packet.encodeConnect(&cbuf, .{ .client_id = "subr", .keep_alive_s = 0 }));
    _ = try b.process(sub_conn, 1);
    const before = ts.packets;
    try feedSubscribe(&b, sub_conn, 1, &.{.{ .filter = "#", .qos = .at_most_once }});
    try testing.expectEqual(@as(usize, 6), ts.packets - before); // SUBACK + the 5 examined
    try testing.expectEqual(@as(u64, 1), b.retainedTruncations());
}

test "past the in-flight window messages wait, and a PUBACK sends the next" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "web", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    _ = try t1.next();
    var i: usize = 0;
    while (i < max_in_flight + 2) : (i += 1) try b.publish("a", "m", .at_least_once, false);
    var first_id: u16 = 0;
    var sent: usize = 0;
    while (try t1.next()) |p| : (sent += 1) {
        if (sent == 0) first_id = p.publish.packet_id;
    }
    try testing.expectEqual(@as(usize, max_in_flight), sent);
    try testing.expectEqual(@as(?usize, 2), b.sessionQueued("web"));
    // Nothing is dropped, unlike a clean session's full pool.
    try feedPuback(&b, s1.conn, first_id);
    try testing.expect((try t1.next()).? == .publish);
    try testing.expect((try t1.next()) == null);
    try testing.expectEqual(@as(?usize, 1), b.sessionQueued("web"));
}

test "a persistent take-over moves the session to the new connection" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    var t2 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "web", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    _ = try t1.next();
    const s2 = try connectSession(&b, &t2, "web", false, 1);
    try testing.expect(s2.present);
    try testing.expect(t1.closed);
    try testing.expectEqual(Connection.State.disconnected, s1.conn.state);
    try testing.expectEqual(@as(usize, 1), b.subscriptionCount()); // kept, not dropped
    try b.publish("a", "x", .at_least_once, false);
    try testing.expect((try t1.next()) == null);
    try testing.expectEqualStrings("x", (try t2.next()).?.publish.payload);
    // The superseded connection's teardown must not park the session the
    // new one is using.
    b.remove(s1.conn);
    try b.publish("a", "y", .at_least_once, false);
    try testing.expectEqualStrings("y", (try t2.next()).?.publish.payload);
}

test "a clean take-over of a persistent client discards its session" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    var t2 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "web", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    const s2 = try connectSession(&b, &t2, "web", true, 1);
    try testing.expect(!s2.present);
    try testing.expectEqual(@as(usize, 0), b.sessionCount());
    try testing.expectEqual(@as(usize, 0), b.subscriptionCount());
    b.remove(s1.conn); // releases the last reference; testing.allocator checks the free
}

test "max_sessions refuses a new session but never a resume" {
    var b = Broker.init(testing.allocator, .{ .max_sessions = 1 });
    defer b.deinit();
    var tw = TestTransport{};
    const watcher = try connectClient(&b, &tw, "watcher", 60, 0);
    try feedSubscribe(&b, watcher, 1, &.{.{ .filter = "gone/#" }});
    _ = try tw.next();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "a", false, 0);
    try feedDisconnect(&b, s1.conn);
    b.remove(s1.conn);

    var t2 = TestTransport{};
    const c2 = try b.accept(t2.transport());
    var buf: [128]u8 = undefined;
    try b.feed(c2, try packet.encodeConnect(&buf, .{
        .client_id = "b",
        .clean_session = false,
        .will = .{ .topic = "gone/b", .message = "x" },
    }));
    try testing.expectEqual(Disposition.close, try b.process(c2, 1));
    try testing.expectEqual(packet.ConnectReturnCode.server_unavailable, (try t2.next()).?.connack.return_code);
    b.remove(c2);
    // A refused CONNECT registered nothing, so no Will announces it.
    try testing.expect((try tw.next()) == null);

    var t3 = TestTransport{};
    try testing.expect((try connectSession(&b, &t3, "a", false, 2)).present);
    var t4 = TestTransport{};
    _ = try connectSession(&b, &t4, "c", true, 2); // clean sessions are not counted
}

test "expireSessions drops only offline sessions past the TTL" {
    var b = Broker.init(testing.allocator, .{ .session_expiry_ms = 1000 });
    defer b.deinit();
    var t1 = TestTransport{};
    var t2 = TestTransport{};
    const old = try connectSession(&b, &t1, "old", false, 0);
    try feedSubscribe(&b, old.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    try feedDisconnect(&b, old.conn); // last packet at 5
    b.remove(old.conn);
    const live = try connectSession(&b, &t2, "live", false, 0);
    _ = live;
    try testing.expectEqual(@as(usize, 0), b.expireSessions(1004)); // 999 ms offline
    try testing.expectEqual(@as(usize, 1), b.expireSessions(1005));
    try testing.expectEqual(@as(usize, 1), b.sessionCount()); // the online one stays
    try testing.expectEqual(@as(usize, 0), b.subscriptionCount());
    try testing.expectEqual(@as(?usize, null), b.sessionQueued("old"));
}

test "expireSessions is a no-op without a TTL" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "web", false, 0);
    b.remove(s1.conn);
    try testing.expectEqual(@as(usize, 0), b.expireSessions(std.math.maxInt(i64)));
    try testing.expectEqual(@as(usize, 1), b.sessionCount());
}

test "sessionStates reports subscriptions, queue, flight and drops of every session" {
    var b = Broker.init(testing.allocator, .{ .max_queued_messages = 2 });
    defer b.deinit();
    var t1 = TestTransport{};
    var t2 = TestTransport{};
    const on = try connectSession(&b, &t1, "on", false, 0);
    const off = try connectSession(&b, &t2, "off", false, 0);
    try feedSubscribe(&b, on.conn, 1, &.{.{ .filter = "a/+", .qos = .at_least_once }});
    try feedSubscribe(&b, off.conn, 1, &.{ .{ .filter = "a/#", .qos = .at_least_once }, .{ .filter = "z", .qos = .at_most_once } });
    b.remove(off.conn);
    for ([_][]const u8{ "1", "2", "3" }) |v| try b.publish("a/x", v, .at_least_once, false);

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const states = try b.sessionStates(arena.allocator());
    try testing.expectEqual(@as(usize, 2), states.len);
    for (states) |st| {
        if (std.mem.eql(u8, st.client_id, "on")) {
            try testing.expect(st.online);
            try testing.expectEqual(@as(usize, 0), st.queued);
            try testing.expectEqual(@as(usize, 3), st.inflight); // written, not acked
            try testing.expectEqual(@as(u64, 0), st.drops);
            try testing.expectEqual(@as(usize, 1), st.subs.len);
            try testing.expectEqualStrings("a/+", st.subs[0].filter);
            try testing.expectEqual(QoS.at_least_once, st.subs[0].qos);
        } else {
            try testing.expectEqualStrings("off", st.client_id);
            try testing.expect(!st.online);
            try testing.expectEqual(@as(usize, 2), st.queued);
            try testing.expectEqual(@as(usize, 0), st.inflight);
            try testing.expectEqual(@as(u64, 1), st.drops); // the third did not fit
            try testing.expectEqual(@as(usize, 2), st.subs.len);
            for (st.subs) |sub| {
                const want: QoS = if (std.mem.eql(u8, sub.filter, "z")) .at_most_once else .at_least_once;
                try testing.expectEqual(want, sub.qos);
            }
        }
    }
    try testing.expectEqual(@as(u64, 1), b.queueDrops());
}

test "a restored session queues from the start, and its client resumes it" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    try b.restoreSession("web", null, &.{ .{ .filter = "hub/#", .qos = .at_least_once }, .{ .filter = "q0", .qos = .at_most_once } }, 100);
    try testing.expectEqual(@as(usize, 1), b.sessionCount());
    try testing.expectEqual(@as(usize, 2), b.subscriptionCount());
    try b.publish("hub/1/t", "20.5", .at_least_once, false);
    try b.publish("q0", "gone", .at_least_once, false); // QoS 0 grant: nothing kept offline
    try testing.expectEqual(@as(?usize, 1), b.sessionQueued("web"));

    var t = TestTransport{};
    const s = try connectSession(&b, &t, "web", false, 200);
    try testing.expect(s.present);
    const m = (try t.next()).?.publish;
    try testing.expectEqualStrings("20.5", m.payload);
    try feedPuback(&b, s.conn, m.packet_id);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const st = (try b.sessionStates(arena.allocator()))[0];
    try testing.expectEqual(@as(usize, 0), st.queued + st.inflight);
}

test "restoreSession refuses what a SUBSCRIBE could not have granted, and leaves nothing" {
    var b = Broker.init(testing.allocator, .{ .max_sessions = 1, .max_subscriptions_per_conn = 2, .maximum_qos = .at_least_once });
    defer b.deinit();
    const ok: []const Broker.SessionSub = &.{.{ .filter = "a", .qos = .at_least_once }};
    try testing.expectError(error.InvalidClientId, b.restoreSession("", null, ok, 0));
    try testing.expectError(error.InvalidSubscription, b.restoreSession("x", null, &.{.{ .filter = "a/#/b", .qos = .at_least_once }}, 0));
    try testing.expectError(error.InvalidSubscription, b.restoreSession("x", null, &.{.{ .filter = "a", .qos = .exactly_once }}, 0));
    try testing.expectError(error.TooManySubscriptions, b.restoreSession("x", null, &.{
        .{ .filter = "a", .qos = .at_least_once }, .{ .filter = "b", .qos = .at_least_once }, .{ .filter = "c", .qos = .at_least_once },
    }, 0));
    try testing.expectEqual(@as(usize, 0), b.sessionCount());
    try testing.expectEqual(@as(usize, 0), b.subscriptionCount());
    try b.restoreSession("x", null, ok, 0);
    try testing.expectError(error.SessionExists, b.restoreSession("x", null, ok, 0));
    try testing.expectError(error.SessionLimitReached, b.restoreSession("y", null, ok, 0));
}

test "offline_since_ms survives a restart: sessionStates to restoreSession keeps the expiry clock" {
    var b = Broker.init(testing.allocator, .{ .session_expiry_ms = 1000 });
    defer b.deinit();
    var t1 = TestTransport{};
    var t2 = TestTransport{};
    // Its last packet is the CONNECT at 700 (`feedSubscribe` runs at 1).
    const away = try connectSession(&b, &t1, "away", false, 700);
    b.remove(away.conn);
    _ = try connectSession(&b, &t2, "here", false, 900);

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const states = try b.sessionStates(arena.allocator());
    var kept: ?i64 = null;
    for (states) |st| {
        if (std.mem.eql(u8, st.client_id, "here")) {
            try testing.expectEqual(@as(?i64, null), st.offline_since_ms);
        } else kept = st.offline_since_ms;
    }
    try testing.expectEqual(@as(?i64, 700), kept);

    // The server restarts at 1500: the session is due at 1700, not 2500.
    var b2 = Broker.init(testing.allocator, .{ .session_expiry_ms = 1000 });
    defer b2.deinit();
    try b2.restoreSession("away", null, &.{.{ .filter = "a", .qos = .at_least_once }}, kept.?);
    const again = (try b2.sessionStates(arena.allocator()))[0];
    try testing.expectEqual(@as(?i64, 700), again.offline_since_ms);
    try testing.expectEqual(@as(usize, 0), b2.expireSessions(1699));
    try testing.expectEqual(@as(usize, 1), b2.expireSessions(1700));
}

test "a session belongs to its username: another account cannot resume, take over or discard it" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();

    // alice's persistent session, online, subscribed.
    var ta: TestTransport = .{};
    const alice = try connectRaw(&b, &ta, .{ .client_id = "dev", .username = "alice", .clean_session = false, .keep_alive_s = 60 });
    _ = (try ta.next()).?; // CONNACK
    try feedSubscribe(&b, alice, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    _ = (try ta.next()).?; // SUBACK

    // mallory with the same client id: resume, clean take-over, anonymous — all refused.
    const tries = [_]packet.Connect{
        .{ .client_id = "dev", .username = "mallory", .clean_session = false },
        .{ .client_id = "dev", .username = "mallory", .clean_session = true },
        .{ .client_id = "dev", .clean_session = false },
    };
    for (tries) |c| {
        var tm: TestTransport = .{};
        try testing.expectError(error.Refused, connectRaw(&b, &tm, c));
        try testing.expectEqual(packet.ConnectReturnCode.not_authorized, (try tm.next()).?.connack.return_code);
    }
    // alice is untouched: still connected, still subscribed.
    try testing.expectEqual(Connection.State.connected, alice.state);
    try testing.expectEqual(@as(usize, 1), b.subscriptionCount());

    // Offline, the session is still hers alone.
    b.remove(alice);
    var tm: TestTransport = .{};
    try testing.expectError(error.Refused, connectRaw(&b, &tm, .{ .client_id = "dev", .username = "mallory", .clean_session = false }));
    try testing.expectEqual(@as(?usize, 0), b.sessionQueued("dev"));
    var ta2: TestTransport = .{};
    const back = try connectSessionAs(&b, &ta2, "dev", "alice");
    try testing.expect(back.present);

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    try testing.expectEqualStrings("alice", (try b.sessionStates(arena.allocator()))[0].username.?);
}

fn connectSessionAs(b: *Broker, tt: *TestTransport, client_id: []const u8, username: ?[]const u8) !struct { conn: *Connection, present: bool } {
    const conn = try b.accept(tt.transport());
    var buf: [128]u8 = undefined;
    try b.feed(conn, try packet.encodeConnect(&buf, .{ .client_id = client_id, .username = username, .clean_session = false, .keep_alive_s = 60 }));
    try testing.expectEqual(Disposition.keep, try b.process(conn, 0));
    const p = (try tt.next()).?;
    try testing.expectEqual(packet.ConnectReturnCode.accepted, p.connack.return_code);
    return .{ .conn = conn, .present = p.connack.session_present };
}

test "a restored session keeps its owner" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    try b.restoreSession("web", "hub-reader", &.{.{ .filter = "hub/#", .qos = .at_least_once }}, 0);
    var t1: TestTransport = .{};
    try testing.expectError(error.Refused, connectRaw(&b, &t1, .{ .client_id = "web", .username = "other", .clean_session = false }));
    var t2: TestTransport = .{};
    const s = try connectSessionAs(&b, &t2, "web", "hub-reader");
    try testing.expect(s.present);
    var long: [max_username + 1]u8 = undefined;
    @memset(&long, 'u');
    try testing.expectError(error.InvalidUsername, b.restoreSession("x", &long, &.{}, 0));
}

test "a restored session expires like any offline one, from the restore" {
    var b = Broker.init(testing.allocator, .{ .session_expiry_ms = 1000 });
    defer b.deinit();
    try b.restoreSession("web", null, &.{.{ .filter = "a", .qos = .at_least_once }}, 5000);
    try testing.expectEqual(@as(usize, 0), b.expireSessions(5999));
    try testing.expectEqual(@as(usize, 1), b.expireSessions(6000));
    try testing.expectEqual(@as(usize, 0), b.subscriptionCount());
}

test "a retained QoS 1 message reaches a session through its queue" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    try b.publish("cfg", "v1", .at_least_once, true);
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "web", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "cfg", .qos = .at_least_once }});
    try testing.expect((try t1.next()).? == .suback);
    const r = (try t1.next()).?.publish;
    try testing.expect(r.retain);
    b.remove(s1.conn); // never acknowledged
    var t2 = TestTransport{};
    _ = try connectSession(&b, &t2, "web", false, 1);
    const again = (try t2.next()).?.publish;
    try testing.expect(again.dup and again.retain);
    try testing.expectEqual(r.packet_id, again.packet_id);
}

test "deinit frees online and offline sessions with messages queued and in flight" {
    var b = Broker.init(testing.allocator, .{});
    var t1 = TestTransport{};
    var t2 = TestTransport{};
    const on = try connectSession(&b, &t1, "on", false, 0);
    const off = try connectSession(&b, &t2, "off", false, 0);
    try feedSubscribe(&b, on.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    try feedSubscribe(&b, off.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    b.remove(off.conn);
    try b.publish("a", "x", .at_least_once, false); // in flight for one, queued for the other
    b.deinit(); // testing.allocator fails the test on any leak
}

test "a persistent session resumes QoS 2: the unacknowledged PUBLISH again with DUP, a PUBRECed one as PUBREL" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "q2", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "t", .qos = .exactly_once }});
    _ = (try t1.next()).?; // SUBACK
    try b.publish("t", "first", .exactly_once, false);
    try b.publish("t", "second", .exactly_once, false);
    const id1 = (try t1.next()).?.publish.packet_id;
    const id2 = (try t1.next()).?.publish.packet_id;
    try feedAck(&b, s1.conn, .pubrec, id1);
    try testing.expectEqual(id1, (try t1.next()).?.pubrel.packet_id);
    b.remove(s1.conn); // dies before PUBCOMP 1 and before PUBREC 2

    var t2 = TestTransport{};
    const s2 = try connectSession(&b, &t2, "q2", false, 10);
    try testing.expect(s2.present);
    // In the order first sent: the PUBREL for the first (never its PUBLISH
    // again, 4.3.3-6), the second PUBLISH with DUP and its original id.
    try testing.expectEqual(id1, (try t2.next()).?.pubrel.packet_id);
    const re = (try t2.next()).?.publish;
    try testing.expect(re.dup);
    try testing.expectEqual(id2, re.packet_id);
    try testing.expectEqual(packet.QoS.exactly_once, re.qos);
    try testing.expectEqualStrings("second", re.payload);

    try feedAck(&b, s2.conn, .pubcomp, id1);
    try feedAck(&b, s2.conn, .pubrec, id2);
    try testing.expectEqual(id2, (try t2.next()).?.pubrel.packet_id);
    try feedAck(&b, s2.conn, .pubcomp, id2);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const st = try b.sessionStates(arena.allocator());
    try testing.expectEqual(@as(usize, 0), st[0].inflight);
    try testing.expectEqual(@as(usize, 0), st[0].queued);
}

test "a session's in-flight message is freed only by its own ack: PUBCOMP never frees a QoS 1 or an unreleased QoS 2" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "acks", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "t", .qos = .exactly_once }});
    _ = (try t1.next()).?;
    try b.publish("t", "one", .at_least_once, false);
    try b.publish("t", "two", .exactly_once, false);
    const q1 = (try t1.next()).?.publish.packet_id;
    const q2 = (try t1.next()).?.publish.packet_id;
    try feedAck(&b, s1.conn, .pubcomp, q1); // wrong ack for QoS 1
    try feedAck(&b, s1.conn, .pubcomp, q2); // QoS 2 before its PUBREC
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    try testing.expectEqual(@as(usize, 2), (try b.sessionStates(arena.allocator()))[0].inflight);
    try feedAck(&b, s1.conn, .puback, q1);
    try feedAck(&b, s1.conn, .pubrec, q2);
    _ = (try t1.next()).?; // PUBREL
    try feedAck(&b, s1.conn, .pubcomp, q2);
    try testing.expectEqual(@as(usize, 0), (try b.sessionStates(arena.allocator()))[0].inflight);
}

test "a persistent session queues QoS 2 while away and delivers it at QoS 2" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "q2away", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "t", .qos = .exactly_once }});
    _ = (try t1.next()).?;
    try feedDisconnect(&b, s1.conn);
    b.remove(s1.conn);
    try b.publish("t", "while away", .exactly_once, false);
    try testing.expectEqual(@as(?usize, 1), b.sessionQueued("q2away"));

    var t2 = TestTransport{};
    const s2 = try connectSession(&b, &t2, "q2away", false, 10);
    try testing.expect(s2.present);
    const m = (try t2.next()).?.publish;
    try testing.expectEqual(packet.QoS.exactly_once, m.qos);
    try testing.expect(!m.dup);
    try testing.expectEqualStrings("while away", m.payload);
}

test "a persistent session keeps inbound QoS 2 ids across a reconnect: the resent PUBLISH is not routed twice" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ts = TestTransport{};
    const sub = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, sub, 1, &.{.{ .filter = "t" }});
    _ = (try ts.next()).?;

    var t1 = TestTransport{};
    const p1 = try connectSession(&b, &t1, "pub", false, 0);
    _ = try feedPublish(&b, p1.conn, .{ .topic = "t", .payload = "m", .qos = .exactly_once, .packet_id = 5 });
    try testing.expect((try t1.next()).? == .pubrec);
    try testing.expectEqualStrings("m", (try ts.next()).?.publish.payload);
    b.remove(p1.conn); // the PUBREC was lost with the connection

    var t2 = TestTransport{};
    const p2 = try connectSession(&b, &t2, "pub", false, 10);
    try testing.expect(p2.present);
    _ = try feedPublish(&b, p2.conn, .{ .topic = "t", .payload = "m", .qos = .exactly_once, .packet_id = 5, .dup = true });
    try testing.expectEqual(@as(u16, 5), (try t2.next()).?.pubrec.packet_id);
    try testing.expectEqual(@as(?packet.Packet, null), try ts.next()); // not routed again
    try feedAck(&b, p2.conn, .pubrel, 5);
    try testing.expectEqual(@as(u16, 5), (try t2.next()).?.pubcomp.packet_id);
}

fn expectDelivered(t: *TestTransport, expect_topic: []const u8) !void {
    const p = (try t.next()).?;
    try testing.expect(p == .publish);
    try testing.expectEqualStrings(expect_topic, p.publish.topic);
}

test "fan-out envelope: one PUBLISH is bounded at max_fanout_matches" {
    // A tight envelope makes the amplification visible: many subscribers all
    // match one topic, but a single PUBLISH may only gather `max_fanout_matches`
    // of them — the rest are not visited (bounded work), and the truncation is
    // recorded. With the default (65536) this never trips in normal pub/sub.
    const cap = 3;
    var b = Broker.init(testing.allocator, .{ .max_fanout_matches = cap });
    defer b.deinit();

    var tp = TestTransport{};
    const p = try connectClient(&b, &tp, "P", 60, 0);

    // Eight distinct subscribers, each subscribed to the same wildcard — a
    // single publish would otherwise fan out to all eight.
    const n_subs = 8;
    var tts: [n_subs]TestTransport = undefined;
    for (&tts, 0..) |*tt, i| {
        tt.* = TestTransport{};
        var idbuf: [8]u8 = undefined;
        const id = try std.mem.print(&idbuf, "S{d}", .{i});
        const c = try connectClient(&b, tt, id, 60, 0);
        try feedSubscribe(&b, c, 1, &.{.{ .filter = "hot/#", .qos = .at_most_once }});
        _ = (try tt.next()).?; // SUBACK
    }

    // One publish to the hot topic: the fan-out is truncated at the envelope.
    _ = try feedPublish(&b, p, .{ .topic = "hot/x", .payload = "boom" });

    var delivered: usize = 0;
    for (&tts) |*tt| {
        if (try tt.next()) |pk| {
            try testing.expect(pk == .publish);
            delivered += 1;
        }
    }
    try testing.expectEqual(@as(usize, cap), delivered); // bounded, not all 8
    try testing.expectEqual(@as(u64, 1), b.fanoutTruncations()); // envelope hit, recorded

    // A publish to a topic no one is (over-)subscribed on is not truncated.
    _ = try feedPublish(&b, p, .{ .topic = "cold/x", .payload = "ok" });
    try testing.expectEqual(@as(u64, 1), b.fanoutTruncations()); // unchanged
}

test "fan-out envelope: default cap never truncates ordinary pub/sub" {
    var b = Broker.init(testing.allocator, .{}); // default max_fanout_matches
    defer b.deinit();
    var tp = TestTransport{};
    var ts = TestTransport{};
    const p = try connectClient(&b, &tp, "P", 60, 0);
    const s = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "a/#", .qos = .at_most_once }});
    _ = (try ts.next()).?;
    _ = try feedPublish(&b, p, .{ .topic = "a/b", .payload = "x" });
    try expectDelivered(&ts, "a/b");
    try testing.expectEqual(@as(u64, 0), b.fanoutTruncations());
}

test "FIX A: PUBLISH does not hold the global registry lock across writes" {
    // A subscriber whose write seam re-acquires the (non-reentrant) global
    // spinlock would hang forever if the fan-out held that lock across the
    // write. Reaching the assertions at all proves it is released first — and
    // it also covers CONNACK/SUBACK writes, which go through the same seam.
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tp = TestTransport{};
    var probe = LockProbe{ .broker = &b };
    const pconn = try connectClient(&b, &tp, "P", 60, 0);

    const sconn = try b.accept(probe.transport());
    var buf: [128]u8 = undefined;
    try b.feed(sconn, try packet.encodeConnect(&buf, .{ .client_id = "S", .keep_alive_s = 60 }));
    _ = try b.process(sconn, 0); // CONNACK write probes the lock (must not hang)
    try b.feed(sconn, try packet.encodeSubscribe(&buf, 1, &.{.{ .filter = "t/#" }}));
    _ = try b.process(sconn, 1); // SUBACK write probes the lock
    probe.hits = 0;

    _ = try feedPublish(&b, pconn, .{ .topic = "t/x", .payload = "hi" });
    try testing.expect(probe.hits >= 1); // fan-out delivery probed the lock and returned
}

const LockProbe = struct {
    broker: *Broker,
    hits: usize = 0,

    fn transport(m: *LockProbe) Transport {
        return .{ .ctx = m, .writeFn = writeFn };
    }

    fn writeFn(ctx: *anyopaque, bytes: []const u8) TransportError!void {
        const m: *LockProbe = @ptrCast(@alignCast(ctx));
        _ = bytes;
        // If the caller held this lock, a same-thread re-acquire on a
        // non-reentrant spinlock would deadlock — reaching unlock proves the
        // fan-out released the global lock before writing.
        m.broker.mutex.lock();
        m.broker.mutex.unlock();
        m.hits += 1;
    }
};

// ── FIX B: per-subscriber delivery failure is contained ─────────────────────

test "FIX B: a subscriber whose write fails is dropped; publisher + peers survive" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tp = TestTransport{};
    var tgood = TestTransport{};
    var tbad = TestTransport{};
    const p = try connectClient(&b, &tp, "P", 60, 0);
    const good = try connectClient(&b, &tgood, "GOOD", 60, 0);
    const bad = try connectClient(&b, &tbad, "BAD", 60, 0);

    // BAD subscribes at QoS 1 so a QoS 0 publish is re-encoded (the FIX B path).
    try feedSubscribe(&b, good, 1, &.{.{ .filter = "t/#", .qos = .at_least_once }});
    try feedSubscribe(&b, bad, 1, &.{.{ .filter = "t/#", .qos = .at_least_once }});
    _ = (try tgood.next()).?;
    _ = (try tbad.next()).?;

    tbad.fail = true; // BAD's socket now fails every write.

    // QoS 1 publish → publisher must get its PUBACK and keep serving; GOOD must
    // receive; BAD's failure must be contained (dropped, marked disconnected).
    const disp = try feedPublish(&b, p, .{ .topic = "t/x", .payload = "hi", .qos = .at_least_once, .packet_id = 7 });
    try testing.expectEqual(Disposition.keep, disp);
    const ack = (try tp.next()).?;
    try testing.expectEqual(@as(u16, 7), ack.puback.packet_id); // publisher unaffected
    try expectDelivered(&tgood, "t/x"); // healthy peer still delivered
    try testing.expectEqual(Connection.State.disconnected, bad.state); // offender dropped
    try testing.expect(tbad.closed); // and signaled for reaping
}

test "FIX B: a max-size QoS1 publish re-encoded for a QoS1 subscriber does not overflow" {
    // The subscriber delivery re-encodes with a FRESH packet id (allocated in
    // the subscriber's id space). tx_buf is sized max_packet_size + tx_headroom
    // so a max-size inbound publish always re-encodes without BufferTooSmall —
    // the publisher never eats a subscriber's buffer failure.
    const cfg = Config{ .max_packet_size = 64 };
    var b = Broker.init(testing.allocator, cfg);
    defer b.deinit();
    var tp = TestTransport{};
    var ts = TestTransport{};
    const p = try connectClient(&b, &tp, "P", 60, 0);
    const s = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "t", .qos = .at_least_once }});
    _ = (try ts.next()).?;

    // A QoS 1 publish that exactly fills max_packet_size: header(1) + rl(1) +
    // topic(2+1) + id(2) + payload(57) = 64.
    var payload: [57]u8 = undefined;
    @memset(&payload, 'z');
    var buf: [80]u8 = undefined;
    const bytes = try packet.encodePublish(&buf, .{ .topic = "t", .payload = &payload, .qos = .at_least_once, .packet_id = 3 });
    try testing.expectEqual(@as(usize, 64), bytes.len);
    try b.feed(p, bytes);
    try testing.expectEqual(Disposition.keep, try b.process(p, 1)); // publisher survives

    const ack = (try tp.next()).?;
    try testing.expectEqual(@as(u16, 3), ack.puback.packet_id); // publisher PUBACKed, unaffected
    const delivered = (try ts.next()).?;
    try testing.expectEqual(packet.QoS.at_least_once, delivered.publish.qos); // re-encoded, no overflow
    try testing.expectEqual(@as(u16, 1), delivered.publish.packet_id); // fresh subscriber-space id
    try testing.expectEqualSlices(u8, &payload, delivered.publish.payload);
}

// ── FIX D: authentication + ACL hooks ───────────────────────────────────────

fn denyAllAuth(ctx: ?*anyopaque, req: AuthRequest) AuthDecision {
    _ = ctx;
    _ = req;
    return .deny_bad_credentials;
}

fn denyNotAuthorized(ctx: ?*anyopaque, req: AuthRequest) AuthDecision {
    _ = ctx;
    _ = req;
    return .deny_not_authorized;
}

fn credAuth(ctx: ?*anyopaque, req: AuthRequest) AuthDecision {
    _ = ctx;
    const u = req.username orelse return .deny_bad_credentials;
    const pw = req.password orelse return .deny_bad_credentials;
    if (std.mem.eql(u8, u, "user") and std.mem.eql(u8, pw, "pw")) return .allow;
    return .deny_bad_credentials;
}

fn secretDenyAcl(ctx: ?*anyopaque, req: AclRequest) bool {
    _ = ctx;
    // Deny anything under "secret/…"; allow the rest.
    return !std.mem.startsWith(u8, req.topic, "secret/");
}

fn connectRaw(b: *Broker, tt: *TestTransport, c: packet.Connect) !*Connection {
    const conn = try b.accept(tt.transport());
    var buf: [128]u8 = undefined;
    try b.feed(conn, try packet.encodeConnect(&buf, c));
    const disp = try b.process(conn, 0);
    return switch (disp) {
        .keep => conn,
        .close => error.Refused,
    };
}

test "FIX D: authentication deny → CONNACK bad_username_or_password + close" {
    var b = Broker.init(testing.allocator, .{ .authenticateFn = denyAllAuth });
    defer b.deinit();
    var tt = TestTransport{};
    const conn = try b.accept(tt.transport());
    var buf: [64]u8 = undefined;
    try b.feed(conn, try packet.encodeConnect(&buf, .{ .client_id = "x" }));
    try testing.expectEqual(Disposition.close, try b.process(conn, 0));
    const ack = (try tt.next()).?;
    try testing.expectEqual(packet.ConnectReturnCode.bad_username_or_password, ack.connack.return_code);
    try testing.expectEqual(Connection.State.awaiting_connect, conn.state); // never activated
    b.remove(conn);
}

test "FIX D: authentication deny → CONNACK not_authorized" {
    var b = Broker.init(testing.allocator, .{ .authenticateFn = denyNotAuthorized });
    defer b.deinit();
    var tt = TestTransport{};
    const conn = try b.accept(tt.transport());
    var buf: [64]u8 = undefined;
    try b.feed(conn, try packet.encodeConnect(&buf, .{ .client_id = "x" }));
    try testing.expectEqual(Disposition.close, try b.process(conn, 0));
    const ack = (try tt.next()).?;
    try testing.expectEqual(packet.ConnectReturnCode.not_authorized, ack.connack.return_code);
    b.remove(conn);
}

test "handleConnect: username longer than max_username is refused, not silently anonymous" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();

    // Positive control: exactly at the limit still connects and threads the
    // username through — this must not become collateral damage of the fix.
    {
        var tt = TestTransport{};
        const conn = try b.accept(tt.transport());
        var uname_buf: [max_username]u8 = undefined;
        @memset(&uname_buf, 'a');
        var buf: [max_username + 64]u8 = undefined;
        try b.feed(conn, try packet.encodeConnect(&buf, .{ .client_id = "ok", .username = &uname_buf }));
        try testing.expectEqual(Disposition.keep, try b.process(conn, 0));
        try testing.expectEqualStrings(&uname_buf, conn.usernameOpt().?);
        b.remove(conn);
    }

    // One byte over the limit: refused outright with CONNACK
    // bad_username_or_password. Before the fix this instead threaded a null
    // username onto the connection (has_username stayed false) — silently
    // indistinguishable from a client that sent no username at all, which
    // an ACL treating null as anonymous would then admit.
    {
        var tt = TestTransport{};
        const conn = try b.accept(tt.transport());
        var uname_buf: [max_username + 1]u8 = undefined;
        @memset(&uname_buf, 'a');
        var buf: [max_username + 64]u8 = undefined;
        try b.feed(conn, try packet.encodeConnect(&buf, .{ .client_id = "over", .username = &uname_buf }));
        try testing.expectEqual(Disposition.close, try b.process(conn, 0));
        const ack = (try tt.next()).?;
        try testing.expectEqual(packet.ConnectReturnCode.bad_username_or_password, ack.connack.return_code);
        b.remove(conn);
    }
}

test "FIX D: credential auth allow threads the username; ACL gates pub + sub" {
    var b = Broker.init(testing.allocator, .{ .authenticateFn = credAuth, .authorizeFn = secretDenyAcl });
    defer b.deinit();

    // Wrong credentials → refused (the refused connection is reaped on deinit).
    var tbad = TestTransport{};
    try testing.expectError(error.Refused, connectRaw(&b, &tbad, .{ .client_id = "bad", .username = "user", .password = "nope" }));

    // Correct credentials → accepted, username threaded onto the connection.
    var tp = TestTransport{};
    var ts = TestTransport{};
    const pconn = try connectRaw(&b, &tp, .{ .client_id = "P", .username = "user", .password = "pw", .keep_alive_s = 60 });
    _ = (try tp.next()).?; // CONNACK accepted
    try testing.expectEqualStrings("user", pconn.usernameOpt().?);
    const sconn = try connectRaw(&b, &ts, .{ .client_id = "S", .username = "user", .password = "pw", .keep_alive_s = 60 });
    _ = (try ts.next()).?;

    // Subscriber: "secret/#" denied → 0x80; "ok/#" granted.
    try feedSubscribe(&b, sconn, 1, &.{
        .{ .filter = "secret/#" },
        .{ .filter = "ok/#" },
    });
    const suback = (try ts.next()).?;
    try testing.expectEqualSlices(u8, &.{ packet.suback_failure, 0x00 }, suback.suback.codes);

    // Publish to a denied topic → dropped (subscriber gets nothing) but the
    // publisher is still PUBACKed and keeps serving.
    const d1 = try feedPublish(&b, pconn, .{ .topic = "secret/x", .payload = "no", .qos = .at_least_once, .packet_id = 9 });
    try testing.expectEqual(Disposition.keep, d1);
    const ack = (try tp.next()).?;
    try testing.expectEqual(@as(u16, 9), ack.puback.packet_id);
    // Publish to an allowed topic → delivered.
    _ = try feedPublish(&b, pconn, .{ .topic = "ok/y", .payload = "yes" });
    try expectDelivered(&ts, "ok/y");
    // The denied publish never reached the subscriber (only ok/y did).
    try testing.expectEqual(@as(?packet.Packet, null), try ts.next());
}

// ── multi-threaded stress / race pass (real loopback sockets) ────────────────
//
// The offline suite above validates the hardening single-threaded; this test is
// the genuine MULTI-THREADED pass the SPEC asked for. It stands up a real
// `TcpServer` on a loopback ephemeral port and drives it with many concurrent
// OS-thread clients over real sockets, so the broker's own accept loop
// (`std.Io.Group.concurrent`, one handler thread per connection — `concurrent`
// is `.unlimited`) races against the client threads on all 8 cores.
//
// It deliberately induces the three interleavings the hardening targets:
//   (a) FIX B — subscribers that read slowly, and subscribers that abruptly
//       close their socket mid-fan-out (a broker write to them fails): the
//       failure must be contained to that subscriber, never the publisher, and
//       never wedge the broker.
//   (b) FIX C — many workers CONNECT with the SAME client-id concurrently:
//       session take-over must shut the superseded socket and its owner handler
//       thread must reap promptly (a leaked/stuck handler would hang the
//       `group.await` in `serve`'s teardown → the watchdog would fire).
//   (c) FIX A — heavy subscribe/unsubscribe churn concurrent with wildcard
//       fan-out: the snapshot-under-lock + per-connection `refs` must keep a
//       disconnecting subscriber alive across the (lock-free) fan-out writes
//       (no use-after-free of its `tx_buf`/socket ctx).
//
// Invariants asserted after the storm settles:
//   - no crash / panic / UAF / double-free / leak — `std.testing.allocator` is
//     a thread-safe DebugAllocator checking exactly this across every broker
//     alloc/free from every handler thread;
//   - no deadlock / hang — a watchdog thread panics past a generous deadline,
//     turning a wedge into a failing test instead of a hung CI;
//   - the accept loop never stalls while a large PUBLISH fans out — a liveness
//     probe reconnects THROUGHOUT the storm and its CONNECT→CONNACK must always
//     complete within a bound;
//   - delivery still works end-to-end afterwards (a fresh sub+pub round-trips);
//   - no torn/corrupt packet is ever received on a live stream;
//   - counts stay consistent: once every client socket is closed and reaped,
//     `connections` drains to 0 and `subscriptionCount()` to 0 — no zombie left
//     by a take-over, no leaked or negative (wrapped) subscription count.
//
// Race-detection method: Zig 0.16.0's `-fsanitize-thread` is a NO-OP here (it
// links no `__tsan_*` instrumentation and fails to flag a blatant data race),
// so this is the ReleaseSafe/ReleaseFast real-thread fallback the SPEC allows —
// run under Debug and `-Doptimize=ReleaseFast`, and repeatedly (many runs) for
// the high-iteration sweep. `std.testing.allocator` + a valgrind `memcheck` run
// stand in as the UAF/leak detector.

const stress_workers: usize = 16;
const stress_iters: usize = 40;
const stress_deadline_ms: i64 = 90_000;

const StressCtl = struct {
    io: std.Io,
    addr: std.Io.net.IpAddress,
    iters: usize,
    stop: std.atomic.Value(bool) = .init(false),
    // Observability / invariants.
    delivered: std.atomic.Value(usize) = .init(0),
    torn_packets: std.atomic.Value(usize) = .init(0),
    connect_failures: std.atomic.Value(usize) = .init(0),
    connect_attempts: std.atomic.Value(usize) = .init(0),
    probe_ok: std.atomic.Value(usize) = .init(0),
    probe_stalls: std.atomic.Value(usize) = .init(0),
    // ⛔ `u32`, for the same reason as the broker's own counters: a 32-bit
    // target has no 64-bit atomic, and `check-portable` compiles this test
    // binary for one. A probe latency is milliseconds inside a 90-second stress
    // run; the ceiling here is 49 days.
    probe_max_ms: std.atomic.Value(u32) = .init(0),
};

fn stressNapMs(ms: u64) void {
    var ts: std.posix.timespec = .{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    _ = std.os.linux.nanosleep(&ts, null);
}

/// One raw-socket MQTT client the workers hand-drive with the `packet` codec —
/// the reversed image of `TestTransport`, but over a real loopback stream.
const StressClient = struct {
    io: std.Io,
    stream: std.Io.net.Stream,
    rx: [16 * 1024]u8 = undefined,
    rx_len: usize = 0,
    /// The version every packet goes out and is read in (5.0 for half the
    /// workers, so both kinds of connection race the same broker).
    version: packet.Version = .v3_1_1,
    /// 5.0: a Will with a one-second Will Delay, from `sendConnectClean`.
    will_id: ?usize = null,

    fn dial(io: std.Io, addr: std.Io.net.IpAddress) !StressClient {
        const stream = try addr.connect(io, .{ .mode = .stream });
        return .{ .io = io, .stream = stream };
    }

    fn close(c: *StressClient) void {
        c.stream.close(c.io);
    }

    fn writeAll(c: *StressClient, bytes: []const u8) !void {
        var wbuf: [1024]u8 = undefined;
        var sw = c.stream.writer(c.io, &wbuf);
        sw.interface.writeAll(bytes) catch return error.WriteFailed;
        sw.interface.flush() catch return error.WriteFailed;
    }

    fn sendConnect(c: *StressClient, client_id: []const u8) !void {
        return c.sendConnectClean(client_id, true);
    }
    /// 3.1.1 Clean Session; for 5.0 the same intent: Clean Start, and a
    /// Session Expiry Interval of 60 s when the session is to be kept.
    fn sendConnectClean(c: *StressClient, client_id: []const u8, clean: bool) !void {
        var buf: [320]u8 = undefined;
        var wbuf: [24]u8 = undefined;
        const v5 = c.version == .v5;
        const will: ?packet.Will = if (v5) if (c.will_id) |w| .{
            .topic = std.mem.print(&wbuf, "will/{d}", .{w}) catch unreachable,
            .message = "gone",
            .properties = .{ .will_delay_interval = 1 },
        } else null else null;
        try c.writeAll(try packet.encodeConnect(&buf, .{
            .client_id = client_id,
            .clean_session = clean,
            .keep_alive_s = 0,
            .version = c.version,
            .will = will,
            .properties = if (v5 and !clean) .{ .session_expiry_interval = 60 } else .{},
        }));
    }
    fn sendSubscribe(c: *StressClient, pid: u16, filters: []const packet.Subscription) !void {
        return c.sendSubscribeWith(pid, filters, .{});
    }
    fn sendSubscribeWith(c: *StressClient, pid: u16, filters: []const packet.Subscription, props: packet.Properties) !void {
        var buf: [512]u8 = undefined;
        try c.writeAll(try packet.encodePacket(&buf, c.version, .{ .subscribe = .{ .packet_id = pid, .filters = filters, .properties = props } }));
    }
    fn sendUnsubscribe(c: *StressClient, pid: u16, filters: []const []const u8) !void {
        var buf: [512]u8 = undefined;
        try c.writeAll(try packet.encodePacket(&buf, c.version, .{ .unsubscribe = .{ .packet_id = pid, .filters = filters } }));
    }
    fn sendPublish(c: *StressClient, p: packet.Publish) !void {
        var buf: [1024]u8 = undefined;
        try c.writeAll(try packet.encodePacket(&buf, c.version, .{ .publish = p }));
    }
    fn sendDisconnect(c: *StressClient) !void {
        var buf: [4]u8 = undefined;
        try c.writeAll(try packet.encodeDisconnect(&buf));
    }

    /// Answer what the broker's packet asks of a client: PUBACK a QoS 1
    /// delivery, PUBREC a QoS 2 one, PUBCOMP its PUBREL, PUBREL a PUBREC for
    /// one of our own QoS 2 publishes.
    fn answer(c: *StressClient, p: packet.Packet) !void {
        var ab: [8]u8 = undefined;
        const reply: ?packet.Packet = switch (p) {
            .publish => |pb| switch (pb.qos) {
                .at_most_once => null,
                .at_least_once => .{ .puback = .{ .packet_id = pb.packet_id } },
                .exactly_once => .{ .pubrec = .{ .packet_id = pb.packet_id } },
            },
            .pubrel => |a| .{ .pubcomp = .{ .packet_id = a.packet_id } },
            .pubrec => |a| .{ .pubrel = .{ .packet_id = a.packet_id } },
            else => null,
        };
        if (reply) |r| try c.writeAll(try packet.encodePacket(&ab, c.version, r));
    }

    fn pollReadable(c: *StressClient, timeout_ms: i32) bool {
        var fds = [_]std.posix.pollfd{.{ .fd = c.stream.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        const ready = std.posix.poll(&fds, timeout_ms) catch return false;
        return ready != 0;
    }

    /// Read whatever is available (waiting up to `block_ms`), decode every
    /// complete packet, PUBACK inbound QoS 1, and tally deliveries / torn
    /// packets. Returns false once the peer has closed.
    fn pump(c: *StressClient, ctl: *StressCtl, block_ms: i32) bool {
        if (!c.pollReadable(block_ms)) return true;
        if (c.rx_len >= c.rx.len) c.rx_len = 0; // shouldn't happen (8K max pkt < 16K)
        const n = std.posix.read(c.stream.socket.handle, c.rx[c.rx_len..]) catch return false;
        if (n == 0) return false; // peer closed / socket shut down
        c.rx_len += n;

        var consumed: usize = 0;
        while (true) {
            const dec = (packet.decodePacket(c.rx[consumed..c.rx_len], c.version) catch {
                _ = ctl.torn_packets.fetchAdd(1, .monotonic);
                c.rx_len = 0;
                return true;
            }) orelse break;
            consumed += dec.consumed;
            if (dec.packet == .publish) _ = ctl.delivered.fetchAdd(1, .monotonic);
            c.answer(dec.packet) catch return false;
        }
        const rem = c.rx_len - consumed;
        if (consumed > 0 and rem > 0) std.mem.copyForwards(u8, c.rx[0..rem], c.rx[consumed..c.rx_len]);
        c.rx_len = rem;
        return true;
    }

    /// Wait up to `timeout_ms` for a packet of tag `want`; returns whether one
    /// arrived (draining anything before it).
    fn waitFor(c: *StressClient, ctl: *StressCtl, want: std.meta.Tag(packet.Packet), timeout_ms: i64) bool {
        const deadline = milliTimestamp() + timeout_ms;
        while (milliTimestamp() < deadline) {
            const remaining: i32 = @intCast(@max(1, deadline - milliTimestamp()));
            if (!c.pollReadable(remaining)) continue;
            const n = std.posix.read(c.stream.socket.handle, c.rx[c.rx_len..]) catch return false;
            if (n == 0) return false;
            c.rx_len += n;
            var consumed: usize = 0;
            var hit = false;
            while (true) {
                const dec = (packet.decodePacket(c.rx[consumed..c.rx_len], c.version) catch {
                    _ = ctl.torn_packets.fetchAdd(1, .monotonic);
                    c.rx_len = 0;
                    return false;
                }) orelse break;
                consumed += dec.consumed;
                c.answer(dec.packet) catch {};
                if (std.meta.activeTag(dec.packet) == want) hit = true;
            }
            const rem = c.rx_len - consumed;
            if (consumed > 0 and rem > 0) std.mem.copyForwards(u8, c.rx[0..rem], c.rx[consumed..c.rx_len]);
            c.rx_len = rem;
            if (hit) return true;
        }
        return false;
    }
};

fn stressServeThread(server: *TcpServer) void {
    server.serve() catch {};
}

fn stressWatchdog(ctl: *StressCtl) void {
    const deadline = milliTimestamp() + stress_deadline_ms;
    while (milliTimestamp() < deadline) {
        if (ctl.stop.load(.acquire)) return;
        stressNapMs(50);
    }
    if (ctl.stop.load(.acquire)) return;
    std.debug.panic(
        "mqtt stress watchdog: exceeded {d} ms — likely deadlock/hang in the broker",
        .{stress_deadline_ms},
    );
}

/// The overlapping filter set every subscriber registers: an exact leaf, a
/// single-level wildcard and a multi-level wildcard all over the hot namespace
/// (so one publish collapses to a single copy per connection — FIX A), plus a
/// per-worker private branch that churns.
fn stressSubscribe(c: *StressClient, id: usize) !void {
    var pbuf: [24]u8 = undefined;
    const priv = try std.mem.print(&pbuf, "w/{d}/#", .{id});
    if (c.version == .v5) {
        // 5.0: QoS 2, a Subscription Identifier on every copy, and a Shared
        // Subscription racing its members' connects, take-overs and closes.
        return c.sendSubscribeWith(1, &.{
            .{ .filter = "hot/#", .qos = .exactly_once },
            .{ .filter = "hot/+", .qos = .at_most_once },
            .{ .filter = "$share/g/hot/+", .qos = .exactly_once },
            .{ .filter = priv, .qos = .at_least_once },
        }, .{ .subscription_ids = .{ .items = &.{@intCast(id + 1)} } });
    }
    try c.sendSubscribe(1, &.{
        .{ .filter = "hot/#", .qos = .at_least_once },
        .{ .filter = "hot/+", .qos = .at_most_once },
        .{ .filter = "hot/2", .qos = .at_least_once },
        .{ .filter = priv, .qos = .at_least_once },
    });
}

fn stressWorker(ctl: *StressCtl, id: usize) void {
    const role = id % 4;
    var pid: u16 = 1;
    for (0..ctl.iters) |iter| {
        _ = ctl.connect_attempts.fetchAdd(1, .monotonic);

        // Client-id policy: role 2 shares a tiny id pool so many workers CONNECT
        // the SAME id concurrently (take-over storm, FIX C); the rest reuse a
        // stable per-worker id, so each reconnect also re-takes-over its own
        // just-closed session.
        var idbuf: [32]u8 = undefined;
        const client_id = if (role == 2)
            std.mem.print(&idbuf, "shared-{d}", .{id % 4}) catch unreachable
        else
            std.mem.print(&idbuf, "w-{d}", .{id}) catch unreachable;

        var c = StressClient.dial(ctl.io, ctl.addr) catch {
            _ = ctl.connect_failures.fetchAdd(1, .monotonic);
            stressNapMs(1);
            continue;
        };
        // Odd workers speak 5.0; their abrupt closers leave a delayed Will.
        if (id % 2 == 1) {
            c.version = .v5;
            if (role == 1) c.will_id = id;
        }

        // Any failure past here is EXPECTED under the storm (the broker may have
        // shut our socket on take-over or on a contained delivery failure) — we
        // just reconnect. The test's verdict is the global invariants, not any
        // single client's fate.
        // Persistent sessions (spec 3.1.2.4) ride the same storm: the upper
        // half of the workers resume a session on most reconnects and discard
        // it with a clean CONNECT on every third — so take-overs, parks,
        // resumes, discards and queueing all race the fan-out.
        const clean = id < stress_workers / 2 or iter % 3 == 2;
        blk: {
            c.sendConnectClean(client_id, clean) catch break :blk;
            if (!c.waitFor(ctl, .connack, 2000)) break :blk;

            switch (role) {
                // Publisher: subscribe (to also receive fan-out), then hammer the
                // hot namespace QoS0+QoS1 with interleaved unsub/resub churn.
                0 => {
                    stressSubscribe(&c, id) catch break :blk;
                    for (0..24) |k| {
                        var tbuf: [24]u8 = undefined;
                        const hot = std.mem.print(&tbuf, "hot/{d}", .{k % 4}) catch unreachable;
                        pid +%= 1;
                        if (pid == 0) pid = 1;
                        const q: QoS = if (k % 2 == 0) .at_most_once else if (c.version == .v5 and k % 3 == 1) .exactly_once else .at_least_once;
                        c.sendPublish(.{ .topic = hot, .payload = "payload-xyz", .qos = q, .packet_id = pid }) catch break :blk;
                        var wbuf: [24]u8 = undefined;
                        const priv = std.mem.print(&wbuf, "w/{d}/x", .{id}) catch unreachable;
                        c.sendPublish(.{ .topic = priv, .payload = "p", .qos = .at_most_once }) catch break :blk;
                        if (k % 6 == 0) _ = c.pump(ctl, 0);
                        if (k % 8 == 7) {
                            c.sendUnsubscribe(2, &.{"hot/2"}) catch break :blk;
                            c.sendSubscribe(3, &.{.{ .filter = "hot/2", .qos = .at_least_once }}) catch break :blk;
                        }
                    }
                    _ = c.pump(ctl, 0);
                    c.sendDisconnect() catch {};
                },
                // Abrupt closer (FIX B): subscribe QoS1 (forces the re-encode
                // path), take a little fan-out, then CLOSE with no DISCONNECT —
                // a broker write mid-fan-out now fails and must be contained.
                1 => {
                    stressSubscribe(&c, id) catch break :blk;
                    _ = c.pump(ctl, 2);
                    _ = c.pump(ctl, 0);
                    // fall through to the abrupt close below (no DISCONNECT)
                },
                // Take-over racer (FIX C): grab the shared id, subscribe, a beat
                // of activity, then close — the next same-id CONNECT supersedes.
                2 => {
                    c.sendSubscribe(1, &.{.{ .filter = "hot/#", .qos = .at_least_once }}) catch break :blk;
                    if (iter % 2 == 0) {
                        c.sendPublish(.{ .topic = "hot/1", .payload = "t", .qos = .at_most_once }) catch break :blk;
                    }
                    _ = c.pump(ctl, 1);
                },
                // Slow reader + churn (FIX A): overlapping subs, heavy
                // subscribe/unsubscribe churn while others fan out, draining
                // only slowly.
                else => {
                    stressSubscribe(&c, id) catch break :blk;
                    for (0..16) |k| {
                        var fbuf: [24]u8 = undefined;
                        const f = std.mem.print(&fbuf, "churn/{d}/#", .{k % 3}) catch unreachable;
                        c.sendSubscribe(@intCast(10 + k), &.{.{ .filter = f, .qos = .at_least_once }}) catch break :blk;
                        if (k % 3 == 0) c.sendPublish(.{ .topic = "hot/0", .payload = "s", .qos = .at_most_once }) catch break :blk;
                        c.sendUnsubscribe(@intCast(200 + k), &.{f}) catch break :blk;
                        if (k % 5 == 0) _ = c.pump(ctl, 1); // slow, infrequent drain
                    }
                    c.sendDisconnect() catch {};
                },
            }
        }
        c.close();
    }
}

/// Reconnects throughout the storm and asserts CONNECT→CONNACK always completes
/// within the bound — i.e. the accept loop is never stalled behind a fan-out.
fn stressProbe(ctl: *StressCtl) void {
    while (!ctl.stop.load(.acquire)) {
        const t0 = milliTimestamp();
        var c = StressClient.dial(ctl.io, ctl.addr) catch {
            stressNapMs(2);
            continue;
        };
        var stalled = true;
        if (c.sendConnect("liveness-probe")) |_| {
            if (c.waitFor(ctl, .connack, 2000)) stalled = false;
        } else |_| {}
        const dt: u32 = @intCast(@min(@as(i64, std.math.maxInt(u32)), @max(0, milliTimestamp() - t0)));
        // Publish the running max latency (compare-and-swap loop).
        var cur = ctl.probe_max_ms.load(.monotonic);
        while (dt > cur) {
            cur = ctl.probe_max_ms.cmpxchgWeak(cur, dt, .monotonic, .monotonic) orelse break;
        }
        if (stalled) _ = ctl.probe_stalls.fetchAdd(1, .monotonic) else _ = ctl.probe_ok.fetchAdd(1, .monotonic);
        c.close();
        stressNapMs(2);
    }
}

test "STRESS: multi-threaded fan-out / take-over / churn race pass over loopback" {
    // Gate exactly like the other socket-dependent tests: this needs a real
    // loopback stack and OS threads. Where the environment can't provide them
    // (a single-threaded build, or a sandbox with no loopback), skip cleanly —
    // never fail — so `zig build test` stays green in a constrained CI.
    if (@import("builtin").single_threaded) return error.SkipZigTest;

    const alloc = testing.allocator; // thread-safe DebugAllocator: leak + double-free guard

    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var broker = Broker.init(alloc, .{});
    defer broker.deinit();

    var server = TcpServer.init(io, &broker);
    defer server.deinit();
    // A bind/listen failure = no loopback in this sandbox → skip, don't fail.
    server.bind("127.0.0.1", 0) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const addr = server.boundAddress();
    // Bound is not reachable: a network namespace without loopback binds and
    // then refuses every connect. Probe before the storm, skip if so.
    if (addr.connect(io, .{ .mode = .stream })) |probe_stream| probe_stream.close(io) else |err| return testkit.loopbackSkip("loopback connect failed ({t})", .{err});

    const server_thread = std.Thread.spawn(.{}, stressServeThread, .{&server}) catch
        return error.SkipZigTest;

    var ctl = StressCtl{ .io = io, .addr = addr, .iters = stress_iters };

    const watchdog = std.Thread.spawn(.{}, stressWatchdog, .{&ctl}) catch {
        // Can't arm the watchdog → don't run an unbounded stress test.
        server.shutdown();
        server_thread.join();
        return error.SkipZigTest;
    };
    const probe = std.Thread.spawn(.{}, stressProbe, .{&ctl}) catch {
        ctl.stop.store(true, .release);
        watchdog.join();
        server.shutdown();
        server_thread.join();
        return error.SkipZigTest;
    };

    // The storm: many concurrent client workers on real threads.
    const workers = alloc.alloc(std.Thread, stress_workers) catch {
        ctl.stop.store(true, .release);
        probe.join();
        watchdog.join();
        server.shutdown();
        server_thread.join();
        return error.SkipZigTest;
    };
    var spawned: usize = 0;
    for (workers) |*w| {
        w.* = std.Thread.spawn(.{}, stressWorker, .{ &ctl, spawned }) catch break;
        spawned += 1;
    }
    for (workers[0..spawned]) |w| w.join();

    // ── liveness + correctness: the broker must still deliver end-to-end while
    // it is still serving (proves it is not wedged and fan-out is intact). ──
    var live_ok = false;
    if (StressClient.dial(io, addr)) |*subp| {
        var sub = subp.*;
        sub.sendConnect("canary-sub") catch {};
        if (sub.waitFor(&ctl, .connack, 2000)) {
            sub.sendSubscribe(1, &.{.{ .filter = "canary/#", .qos = .at_least_once }}) catch {};
            _ = sub.waitFor(&ctl, .suback, 2000);
            if (StressClient.dial(io, addr)) |*pubp| {
                var pubc = pubp.*;
                pubc.sendConnect("canary-pub") catch {};
                if (pubc.waitFor(&ctl, .connack, 2000)) {
                    pubc.sendPublish(.{ .topic = "canary/ping", .payload = "PING", .qos = .at_least_once, .packet_id = 7 }) catch {};
                    _ = pubc.waitFor(&ctl, .puback, 2000);
                    live_ok = sub.waitFor(&ctl, .publish, 2000);
                }
                pubc.close();
            } else |_| {}
        }
        sub.close();
    } else |_| {}

    // Stop the probe, then quiesce the broker: with every client socket now
    // closed, each handler thread reads EOF and reaps its connection. Wait for
    // the connection set to drain (a leaked take-over zombie would never drain).
    ctl.stop.store(true, .release);
    probe.join();

    var drained = false;
    const drain_deadline = milliTimestamp() + 10_000;
    while (milliTimestamp() < drain_deadline) {
        broker.mutex.lock();
        const live = broker.connections.items.len;
        broker.mutex.unlock();
        if (live == 0) {
            drained = true;
            break;
        }
        stressNapMs(5);
    }

    // Tear the server down (this joins every handler task via serve()'s
    // `group.await` — a stuck handler would hang here and trip the watchdog),
    // then stand the watchdog down: from here nothing can hang.
    server.shutdown();
    server_thread.join();
    ctl.stop.store(true, .release);
    watchdog.join();
    alloc.free(workers);

    // ── verdict (all handler threads are joined now; broker state is stable) ──
    try testing.expect(spawned == stress_workers); // the whole storm ran
    try testing.expect(live_ok); // broker responsive + delivery correct after the storm
    try testing.expect(drained); // no zombie connection left (take-over reaped cleanly)
    try testing.expectEqual(@as(usize, 0), broker.connections.items.len);
    // Every subscription left is a persistent session's, every session is
    // offline, and each holds only the registry's reference — a leaked
    // fan-out or connection reference would show up here, not as a leak.
    var session_subs: usize = 0;
    for (broker.sessions.items) |x| {
        session_subs += x.subs.items.len;
        try testing.expect(x.conn == null);
        try testing.expectEqual(@as(u32, 1), x.refs.load(.acquire));
        try testing.expect(x.inflight.items.len <= max_in_flight);
    }
    try testing.expect(broker.sessions.items.len > 0); // the persistent half ran
    // Every Shared Subscription member left is a session's; a connection's
    // would point at freed memory.
    var shared_members: usize = 0;
    for (broker.shared.items) |g| {
        for (g.members.items) |m| try testing.expect(m.owner == .session);
        shared_members += g.members.items.len;
    }
    var shared_filters: usize = 0;
    for (broker.sessions.items) |x| {
        for (x.subs.items) |f| if (std.mem.startsWith(u8, f, "$share/")) {
            shared_filters += 1;
        };
    }
    try testing.expectEqual(shared_filters, shared_members);
    try testing.expectEqual(session_subs, broker.subscriptionCount()); // no leak / no wrap-to-huge
    try testing.expectEqual(@as(usize, 0), broker.retained.items.len);
    try testing.expectEqual(@as(usize, 0), ctl.torn_packets.load(.monotonic)); // never a corrupt packet
    try testing.expect(ctl.probe_stalls.load(.monotonic) == 0); // accept never stalled behind fan-out
    try testing.expect(ctl.probe_ok.load(.monotonic) > 0); // the probe actually ran
    try testing.expect(ctl.delivered.load(.monotonic) > 0); // fan-out actually happened
}

// ── the publish tap ─────────────────────────────────────────────────────────
// Each of these asserts BOTH directions: a check that only ever fires is
// indistinguishable from a check that always fires.

const TapRecorder = struct {
    calls: usize = 0,
    /// What every call answers.
    verdict: PublishVerdict = .accept,
    topic: [64]u8 = undefined,
    topic_len: usize = 0,
    payload: [64]u8 = undefined,
    payload_len: usize = 0,
    qos: QoS = .at_most_once,
    retain: bool = false,

    fn onPublish(ctx: ?*anyopaque, t: []const u8, pl: []const u8, q: QoS, r: bool) PublishVerdict {
        const self: *TapRecorder = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        @memcpy(self.topic[0..t.len], t);
        self.topic_len = t.len;
        @memcpy(self.payload[0..pl.len], pl);
        self.payload_len = pl.len;
        self.qos = q;
        self.retain = r;
        return self.verdict;
    }

    fn seenTopic(self: *const TapRecorder) []const u8 {
        return self.topic[0..self.topic_len];
    }

    fn seenPayload(self: *const TapRecorder) []const u8 {
        return self.payload[0..self.payload_len];
    }
};

test "publish tap observes what the broker accepted" {
    var rec: TapRecorder = .{};
    var b = Broker.init(testing.allocator, .{
        .onPublishFn = TapRecorder.onPublish,
        .publish_ctx = &rec,
    });
    defer b.deinit();

    var tt: TestTransport = .{};
    const conn = try connectClient(&b, &tt, "pub", 0, 0);
    // Nobody is subscribed: the tap must not depend on there being a subscriber,
    // which is the whole difference between it and a loopback subscription.
    _ = try feedPublish(&b, conn, .{
        .topic = "sn/1/data",
        .payload = "{\"t\":1}",
        .qos = .at_least_once,
        .packet_id = 7,
        .retain = true,
    });

    try testing.expectEqual(@as(usize, 1), rec.calls);
    try testing.expectEqualStrings("sn/1/data", rec.seenTopic());
    try testing.expectEqualStrings("{\"t\":1}", rec.seenPayload());
    try testing.expectEqual(QoS.at_least_once, rec.qos);
    try testing.expect(rec.retain);

    b.remove(conn);
}

test "publish tap does not observe what the ACL refused" {
    const Acl = struct {
        fn deny(_: ?*anyopaque, _: AclRequest) bool {
            return false;
        }
    };
    var rec: TapRecorder = .{};
    var b = Broker.init(testing.allocator, .{
        .authorizeFn = Acl.deny,
        .onPublishFn = TapRecorder.onPublish,
        .publish_ctx = &rec,
    });
    defer b.deinit();

    var tt: TestTransport = .{};
    const conn = try connectClient(&b, &tt, "pub", 0, 0);
    _ = try feedPublish(&b, conn, .{
        .topic = "sn/1/data",
        .payload = "x",
        .qos = .at_least_once,
        .packet_id = 9,
    });

    // Not observed — the hook reports what the broker took, not what a client
    // attempted — but the publisher is still acknowledged, as before.
    try testing.expectEqual(@as(usize, 0), rec.calls);
    const ack = (try tt.next()).?;
    try testing.expect(ack == .puback);
    try testing.expectEqual(@as(u16, 9), ack.puback.packet_id);

    b.remove(conn);
}

test "a refused publish is not taken: no PUBACK, no fan-out, no retained update, closed" {
    var rec: TapRecorder = .{ .verdict = .refuse };
    var b = Broker.init(testing.allocator, .{
        .onPublishFn = TapRecorder.onPublish,
        .publish_ctx = &rec,
    });
    defer b.deinit();

    // A retained value that exists before, so "not updated" is distinguishable
    // from "cleared" and from "never there".
    try b.publish("sn/1/data", "before", .at_most_once, true);

    var sub_tt: TestTransport = .{};
    const sub = try connectClient(&b, &sub_tt, "sub", 0, 0);
    try feedSubscribe(&b, sub, 1, &.{.{ .filter = "sn/1/data", .qos = .at_least_once }});
    _ = try sub_tt.next(); // SUBACK
    _ = try sub_tt.next(); // retained "before"
    const sub_len = sub_tt.len;

    var tt: TestTransport = .{};
    const conn = try connectClient(&b, &tt, "pub", 0, 0);
    const pub_len = tt.len;
    try testing.expectEqual(Disposition.close, try feedPublish(&b, conn, .{
        .topic = "sn/1/data",
        .payload = "refused",
        .qos = .at_least_once,
        .packet_id = 7,
        .retain = true,
    }));

    try testing.expectEqual(@as(usize, 1), rec.calls);
    try testing.expectEqual(@as(u64, 1), b.tapRefusals());
    // Not one byte to the publisher: a PUBACK here would acknowledge a message
    // nobody took, which is the whole reason the verdict exists.
    try testing.expectEqual(pub_len, tt.len);
    // The subscriber heard nothing.
    try testing.expectEqual(sub_len, sub_tt.len);
    b.remove(conn);

    // The retained store still holds the value from before.
    var late_tt: TestTransport = .{};
    const late = try connectClient(&b, &late_tt, "late", 0, 0);
    try feedSubscribe(&b, late, 1, &.{.{ .filter = "sn/1/data", .qos = .at_most_once }});
    _ = try late_tt.next(); // SUBACK
    const ret = (try late_tt.next()).?;
    try testing.expect(ret == .publish);
    try testing.expectEqualStrings("before", ret.publish.payload);

    b.remove(late);
    b.remove(sub);
}

test "an accepted publish is taken exactly as without a tap" {
    // The negative control for the test above: the same publish, `.accept`.
    var rec: TapRecorder = .{ .verdict = .accept };
    var b = Broker.init(testing.allocator, .{
        .onPublishFn = TapRecorder.onPublish,
        .publish_ctx = &rec,
    });
    defer b.deinit();

    var sub_tt: TestTransport = .{};
    const sub = try connectClient(&b, &sub_tt, "sub", 0, 0);
    try feedSubscribe(&b, sub, 1, &.{.{ .filter = "sn/1/data", .qos = .at_most_once }});
    _ = try sub_tt.next(); // SUBACK

    var tt: TestTransport = .{};
    const conn = try connectClient(&b, &tt, "pub", 0, 0);
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, conn, .{
        .topic = "sn/1/data",
        .payload = "taken",
        .qos = .at_least_once,
        .packet_id = 7,
        .retain = true,
    }));

    try testing.expectEqual(@as(u64, 0), b.tapRefusals());
    const ack = (try tt.next()).?;
    try testing.expect(ack == .puback);
    try testing.expectEqual(@as(u16, 7), ack.puback.packet_id);
    const got = (try sub_tt.next()).?;
    try testing.expectEqualStrings("taken", got.publish.payload);

    var late_tt: TestTransport = .{};
    const late = try connectClient(&b, &late_tt, "late", 0, 0);
    try feedSubscribe(&b, late, 1, &.{.{ .filter = "sn/1/data", .qos = .at_most_once }});
    _ = try late_tt.next(); // SUBACK
    try testing.expectEqualStrings("taken", (try late_tt.next()).?.publish.payload);

    b.remove(late);
    b.remove(conn);
    b.remove(sub);
}

test "packets pipelined behind a refused publish are not processed" {
    // A publisher that sends two in one segment must not get the second
    // acknowledged: its connection ended at the first, and after reconnecting
    // it resends both.
    var rec: TapRecorder = .{ .verdict = .refuse };
    var b = Broker.init(testing.allocator, .{
        .onPublishFn = TapRecorder.onPublish,
        .publish_ctx = &rec,
    });
    defer b.deinit();

    var tt: TestTransport = .{};
    const conn = try connectClient(&b, &tt, "pub", 0, 0);
    const pub_len = tt.len;
    var buf: [128]u8 = undefined;
    const first = try packet.encodePublish(&buf, .{ .topic = "a", .payload = "1", .qos = .at_least_once, .packet_id = 1 });
    var buf2: [64]u8 = undefined;
    const second = try packet.encodePublish(&buf2, .{ .topic = "a", .payload = "2", .qos = .at_least_once, .packet_id = 2 });
    try b.feed(conn, first);
    try b.feed(conn, second);
    try testing.expectEqual(Disposition.close, try b.process(conn, 1));

    try testing.expectEqual(@as(usize, 1), rec.calls);
    try testing.expectEqual(pub_len, tt.len);
    b.remove(conn);
}

test "a refusal is not a DISCONNECT: the publisher's Will is published" {
    var rec: TapRecorder = .{ .verdict = .refuse };
    var b = Broker.init(testing.allocator, .{
        .onPublishFn = TapRecorder.onPublish,
        .publish_ctx = &rec,
    });
    defer b.deinit();

    var watcher_tt: TestTransport = .{};
    const watcher = try connectClient(&b, &watcher_tt, "watcher", 0, 0);
    try feedSubscribe(&b, watcher, 1, &.{.{ .filter = "sn/1/status", .qos = .at_most_once }});
    _ = try watcher_tt.next(); // SUBACK

    var tt: TestTransport = .{};
    const conn = try connectWithWill(&b, &tt, "pub", .{ .topic = "sn/1/status", .message = "disconnected" });
    try testing.expectEqual(Disposition.close, try feedPublish(&b, conn, .{ .topic = "sn/1/data", .payload = "x" }));
    b.remove(conn);

    const will = (try watcher_tt.next()).?;
    try testing.expectEqualStrings("sn/1/status", will.publish.topic);
    try testing.expectEqualStrings("disconnected", will.publish.payload);
    b.remove(watcher);
}

test "a consumed publish is acknowledged but neither fanned out nor retained" {
    var rec: TapRecorder = .{ .verdict = .consume };
    var b = Broker.init(testing.allocator, .{
        .onPublishFn = TapRecorder.onPublish,
        .publish_ctx = &rec,
    });
    defer b.deinit();

    // A retained value that exists before, so "not updated" is distinguishable
    // from "cleared" and from "never there".
    try b.publish("host/cmd", "before", .at_most_once, true);

    var sub_tt: TestTransport = .{};
    const sub = try connectClient(&b, &sub_tt, "sub", 0, 0);
    try feedSubscribe(&b, sub, 1, &.{.{ .filter = "host/#", .qos = .at_least_once }});
    _ = try sub_tt.next(); // SUBACK
    _ = try sub_tt.next(); // retained "before"
    const sub_len = sub_tt.len;

    var tt: TestTransport = .{};
    const conn = try connectClient(&b, &tt, "pub", 0, 0);
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, conn, .{
        .topic = "host/cmd",
        .payload = "consumed",
        .qos = .at_least_once,
        .packet_id = 7,
        .retain = true,
    }));

    try testing.expectEqual(@as(usize, 1), rec.calls);
    try testing.expectEqualStrings("consumed", rec.seenPayload());
    try testing.expectEqual(@as(u64, 0), b.tapRefusals());
    const ack = (try tt.next()).?;
    try testing.expect(ack == .puback);
    try testing.expectEqual(@as(u16, 7), ack.puback.packet_id);
    // The subscriber whose filter matches heard nothing.
    try testing.expectEqual(sub_len, sub_tt.len);

    // The connection lives on: the next publish, accepted, is routed — the
    // other direction of the check above, on the same subscriber.
    rec.verdict = .accept;
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, conn, .{ .topic = "host/data", .payload = "routed" }));
    try testing.expectEqualStrings("routed", (try sub_tt.next()).?.publish.payload);

    // The retained store still holds the value from before.
    var late_tt: TestTransport = .{};
    const late = try connectClient(&b, &late_tt, "late", 0, 0);
    try feedSubscribe(&b, late, 1, &.{.{ .filter = "host/cmd", .qos = .at_most_once }});
    _ = try late_tt.next(); // SUBACK
    try testing.expectEqualStrings("before", (try late_tt.next()).?.publish.payload);

    b.remove(late);
    b.remove(conn);
    b.remove(sub);
}

// ── the ACL sees the RETAIN flag ────────────────────────────────────────────

const RetainAcl = struct {
    publishes: usize = 0,
    subscribes: usize = 0,
    subscribe_retain_seen: bool = false,

    /// Deny a retained publish under "cmd/"; allow everything else.
    fn check(ctx: ?*anyopaque, req: AclRequest) bool {
        const self: *RetainAcl = @ptrCast(@alignCast(ctx.?));
        switch (req.operation) {
            .subscribe => {
                self.subscribes += 1;
                if (req.retain) self.subscribe_retain_seen = true;
                return true;
            },
            .publish => {
                self.publishes += 1;
                return !(req.retain and std.mem.startsWith(u8, req.topic, "cmd/"));
            },
        }
    }
};

test "ACL: a retained publish can be denied where a plain one is allowed" {
    var acl: RetainAcl = .{};
    var b = Broker.init(testing.allocator, .{ .authorizeFn = RetainAcl.check, .acl_ctx = &acl });
    defer b.deinit();

    var sub_tt: TestTransport = .{};
    const sub = try connectClient(&b, &sub_tt, "sub", 0, 0);
    try feedSubscribe(&b, sub, 1, &.{.{ .filter = "cmd/#", .qos = .at_most_once }});
    _ = try sub_tt.next(); // SUBACK
    try testing.expectEqual(@as(usize, 1), acl.subscribes);
    try testing.expect(!acl.subscribe_retain_seen);
    const sub_len = sub_tt.len;

    var tt: TestTransport = .{};
    const conn = try connectClient(&b, &tt, "pub", 0, 0);

    // Retained: denied — dropped, not stored, but still PUBACKed.
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, conn, .{
        .topic = "cmd/reboot",
        .payload = "stale",
        .qos = .at_least_once,
        .packet_id = 3,
        .retain = true,
    }));
    try testing.expectEqual(@as(u16, 3), (try tt.next()).?.puback.packet_id);
    try testing.expectEqual(sub_len, sub_tt.len);

    // The same publish without RETAIN: allowed and delivered.
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, conn, .{
        .topic = "cmd/reboot",
        .payload = "now",
        .qos = .at_least_once,
        .packet_id = 4,
    }));
    try testing.expectEqual(@as(u16, 4), (try tt.next()).?.puback.packet_id);
    try testing.expectEqualStrings("now", (try sub_tt.next()).?.publish.payload);
    try testing.expectEqual(@as(usize, 2), acl.publishes);

    // Nothing was retained: a late subscriber gets only its SUBACK.
    var late_tt: TestTransport = .{};
    const late = try connectClient(&b, &late_tt, "late", 0, 0);
    try feedSubscribe(&b, late, 1, &.{.{ .filter = "cmd/#", .qos = .at_most_once }});
    _ = try late_tt.next(); // SUBACK
    try testing.expect((try late_tt.next()) == null);

    b.remove(late);
    b.remove(conn);
    b.remove(sub);
}

// ── Will / LWT (spec 3.1.2.5, 3.1.3.3, 3.14.4) ──────────────────────────────

/// CONNECT carrying a will, driven through the broker like `connectClient`.
fn connectWithWill(b: *Broker, tt: *TestTransport, client_id: []const u8, w: packet.Will) !*Connection {
    const conn = try b.accept(tt.transport());
    var buf: [256]u8 = undefined;
    const bytes = try packet.encodeConnect(&buf, .{ .client_id = client_id, .will = w });
    try b.feed(conn, bytes);
    try testing.expectEqual(Disposition.keep, try b.process(conn, 0));
    const p = (try tt.next()).?;
    try testing.expectEqual(packet.ConnectReturnCode.accepted, p.connack.return_code);
    return conn;
}

test "will is published to subscribers when the connection is lost" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();

    var watcher_tt: TestTransport = .{};
    const watcher = try connectClient(&b, &watcher_tt, "watcher", 0, 0);
    try feedSubscribe(&b, watcher, 1, &.{.{ .filter = "sn/1/status", .qos = .at_most_once }});
    _ = try watcher_tt.next(); // SUBACK

    var dying_tt: TestTransport = .{};
    const dying = try connectWithWill(&b, &dying_tt, "dying", .{
        .topic = "sn/1/status",
        .message = "disconnected",
    });

    // No DISCONNECT: the socket simply goes. This is the case the gateway
    // presents when it is unplugged, and the one the spec exists for.
    b.remove(dying);

    const got = (try watcher_tt.next()).?;
    try testing.expect(got == .publish);
    try testing.expectEqualStrings("sn/1/status", got.publish.topic);
    try testing.expectEqualStrings("disconnected", got.publish.payload);
    try testing.expectEqual(@as(u64, 0), b.willFailures());

    b.remove(watcher);
}

test "a clean DISCONNECT discards the will" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();

    var watcher_tt: TestTransport = .{};
    const watcher = try connectClient(&b, &watcher_tt, "watcher", 0, 0);
    try feedSubscribe(&b, watcher, 1, &.{.{ .filter = "sn/1/status", .qos = .at_most_once }});
    _ = try watcher_tt.next(); // SUBACK

    var leaving_tt: TestTransport = .{};
    const leaving = try connectWithWill(&b, &leaving_tt, "leaving", .{
        .topic = "sn/1/status",
        .message = "disconnected",
    });

    var dbuf: [2]u8 = undefined;
    try b.feed(leaving, try packet.encodeDisconnect(&dbuf));
    try testing.expectEqual(Disposition.close, try b.process(leaving, 1));
    b.remove(leaving);

    // Nothing arrived: saying goodbye is exactly what a will is not for.
    try testing.expectEqual(@as(?packet.Packet, null), try watcher_tt.next());

    b.remove(watcher);
}

test "a retained will outlives the connection that set it" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();

    var dying_tt: TestTransport = .{};
    const dying = try connectWithWill(&b, &dying_tt, "dying", .{
        .topic = "sn/1/status",
        .message = "disconnected",
        .retain = true,
    });
    b.remove(dying);

    // A subscriber arriving afterwards still learns the client is gone.
    var late_tt: TestTransport = .{};
    const late = try connectClient(&b, &late_tt, "late", 0, 0);
    try feedSubscribe(&b, late, 1, &.{.{ .filter = "sn/1/status", .qos = .at_most_once }});
    _ = try late_tt.next(); // SUBACK
    const got = (try late_tt.next()).?;
    try testing.expect(got == .publish);
    try testing.expectEqualStrings("disconnected", got.publish.payload);
    try testing.expect(got.publish.retain);

    b.remove(late);
}

test "a will topic containing a wildcard is a protocol violation" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();

    var tt: TestTransport = .{};
    const conn = try b.accept(tt.transport());
    var buf: [256]u8 = undefined;
    const bytes = try packet.encodeConnect(&buf, .{
        .client_id = "bad",
        .will = .{ .topic = "sn/+/status", .message = "x" },
    });
    try b.feed(conn, bytes);
    // A will nobody could ever be routed is refused outright, and NOT as a
    // CONNACK return code: none of them describes this, and the closest one
    // would send the client hunting through its client id.
    try testing.expectError(error.ProtocolViolation, b.process(conn, 0));
    b.remove(conn);
}

// ── server-originated publish ──────────────────────────────────────────────
//
// The shape that motivated this: a gateway device subscribes to
// `sn/{SN}/clock/conf`, publishes `sn/{SN}/clock/init`, and then waits for the
// server to answer. Until `Broker.publish` existed there was no way to answer
// at all — `Connection.lockedWrite` is private, and every other path into the
// wire starts from a client's PUBLISH.

test "the server can publish with no client behind it" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();

    var tt: TestTransport = .{};
    const device = try connectClient(&b, &tt, "gw-device", 15, 0);
    try feedSubscribe(&b, device, 1, &.{.{ .filter = "sn/1/clock/conf", .qos = .at_most_once }});
    _ = try tt.next(); // SUBACK

    try b.publish("sn/1/clock/conf", "{\"time\":1757563402}", .at_most_once, false);

    const got = (try tt.next()).?;
    try testing.expect(got == .publish);
    try testing.expectEqualStrings("sn/1/clock/conf", got.publish.topic);
    try testing.expectEqualStrings("{\"time\":1757563402}", got.publish.payload);
    try testing.expectEqual(QoS.at_most_once, got.publish.qos);

    b.remove(device);
}

test "a server publish reaches only subscribers, and honours their granted QoS" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();

    var sub_tt: TestTransport = .{};
    const sub = try connectClient(&b, &sub_tt, "sub", 0, 0);
    try feedSubscribe(&b, sub, 1, &.{.{ .filter = "sn/+/clock/conf", .qos = .at_least_once }});
    _ = try sub_tt.next(); // SUBACK

    // Connected, but subscribed to something else: it must hear nothing. A
    // server publish that went straight down every socket would be a different
    // (and wrong) feature.
    var other_tt: TestTransport = .{};
    const other = try connectClient(&b, &other_tt, "other", 0, 0);
    try feedSubscribe(&b, other, 1, &.{.{ .filter = "sn/1/data", .qos = .at_most_once }});
    _ = try other_tt.next(); // SUBACK

    try b.publish("sn/1/clock/conf", "now", .at_least_once, false);

    const got = (try sub_tt.next()).?;
    try testing.expect(got == .publish);
    try testing.expectEqual(QoS.at_least_once, got.publish.qos);
    try testing.expect(got.publish.packet_id != 0);
    try testing.expectEqual(@as(?packet.Packet, null), try other_tt.next());

    b.remove(sub);
    b.remove(other);
}

test "a server publish can retain, and a later subscriber gets it" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();

    // Nobody is connected at all when this is published.
    try b.publish("sn/1/collector/conf", "{}", .at_most_once, true);

    var tt: TestTransport = .{};
    const late = try connectClient(&b, &tt, "late", 0, 0);
    try feedSubscribe(&b, late, 7, &.{.{ .filter = "sn/1/collector/conf", .qos = .at_most_once }});
    _ = try tt.next(); // SUBACK
    const got = (try tt.next()).?;
    try testing.expect(got == .publish);
    try testing.expectEqualStrings("{}", got.publish.payload);

    // And an empty payload clears it again (3.3.1.3), from the server side too.
    try b.publish("sn/1/collector/conf", "", .at_most_once, true);
    var tt2: TestTransport = .{};
    const later = try connectClient(&b, &tt2, "later", 0, 0);
    try feedSubscribe(&b, later, 8, &.{.{ .filter = "sn/1/collector/conf", .qos = .at_most_once }});
    _ = try tt2.next(); // SUBACK
    try testing.expectEqual(@as(?packet.Packet, null), try tt2.next());

    b.remove(late);
    b.remove(later);
}

test "the server is held to the same topic rules as its clients" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();

    // A wildcard is a *filter*, never a publish topic (4.7.1). A server that
    // could publish to one would deliver to subscribers of topics that do not
    // exist, and the message could never be republished by a client.
    try testing.expectError(error.ProtocolViolation, b.publish("sn/+/clock/conf", "x", .at_most_once, false));
    try testing.expectError(error.ProtocolViolation, b.publish("sn/#", "x", .at_most_once, false));
    try testing.expectError(error.ProtocolViolation, b.publish("", "x", .at_most_once, false));
    try testing.expectError(error.ProtocolViolation, b.publish("a/\x00/b", "x", .at_most_once, false));

    // A QoS above `maximum_qos` is refused rather than quietly downgraded:
    // a silent downgrade would be a delivery guarantee the caller thinks it
    // has. (The default takes QoS 2, see the QoS 2 tests.)
    var capped = Broker.init(testing.allocator, .{ .maximum_qos = .at_least_once });
    defer capped.deinit();
    try testing.expectError(error.ProtocolViolation, capped.publish("sn/1/clock/conf", "x", .exactly_once, false));
}

test "the tap does not observe the server's own publishes" {
    // Otherwise a bridge built on this would echo itself: it taps to learn what
    // to forward, and forwarding is what it does with `publish`.
    var rec: TapRecorder = .{};
    var b = Broker.init(testing.allocator, .{
        .onPublishFn = TapRecorder.onPublish,
        .publish_ctx = &rec,
    });
    defer b.deinit();

    var tt: TestTransport = .{};
    const c = try connectClient(&b, &tt, "c", 0, 0);
    try feedSubscribe(&b, c, 1, &.{.{ .filter = "sn/1/#", .qos = .at_most_once }});
    _ = try tt.next(); // SUBACK

    // A client publish IS observed...
    _ = try feedPublish(&b, c, .{ .topic = "sn/1/data", .payload = "from the client" });
    try testing.expectEqual(@as(usize, 1), rec.calls);

    // ...the server's own is not.
    try b.publish("sn/1/clock/conf", "from the server", .at_most_once, false);
    try testing.expectEqual(@as(usize, 1), rec.calls);

    b.remove(c);
}

test "a bridge can read the keep-alive and the Will it has to replay" {
    // Both are things a mirroring consumer needs and could otherwise only get
    // by reaching into fields: the keep-alive so the two halves of one logical
    // connection time out on the same schedule, and the Will because a mirror
    // that omits it leaves the far side believing the client is online for ever.
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();

    var tt: TestTransport = .{};
    const conn = try b.accept(tt.transport());
    var buf: [256]u8 = undefined;
    const bytes = try packet.encodeConnect(&buf, .{
        .client_id = "gw-device",
        .keep_alive_s = 15,
        .will = .{ .topic = "sn/1/status", .message = "disconnected", .retain = true },
    });
    try b.feed(conn, bytes);
    try testing.expectEqual(Disposition.keep, try b.process(conn, 0));
    _ = try tt.next(); // CONNACK

    try testing.expectEqual(@as(u16, 15), conn.keepAlive());
    const w = conn.willOpt().?;
    try testing.expectEqualStrings("sn/1/status", w.topic);
    try testing.expectEqualStrings("disconnected", w.message);
    try testing.expect(w.retain);
    try testing.expectEqual(QoS.at_most_once, w.qos);

    b.remove(conn);
}

fn willAcl(ctx: ?*anyopaque, req: AclRequest) bool {
    _ = ctx;
    // Nothing under "secret/"; "cmd/" may be published, never retained.
    if (std.mem.startsWith(u8, req.topic, "secret/")) return false;
    if (std.mem.startsWith(u8, req.topic, "cmd/") and req.retain) return false;
    return true;
}

test "Will: a topic the ACL denies refuses the CONNECT and registers nothing" {
    var b = Broker.init(testing.allocator, .{ .authorizeFn = willAcl });
    defer b.deinit();
    var watcher_tt: TestTransport = .{};
    const watcher = try connectClient(&b, &watcher_tt, "watcher", 0, 0);
    try feedSubscribe(&b, watcher, 1, &.{.{ .filter = "#", .qos = .at_most_once }});
    _ = try watcher_tt.next(); // SUBACK

    const refused = [_]packet.Will{
        .{ .topic = "secret/x", .message = "boom", .retain = true },
        .{ .topic = "cmd/reboot", .message = "now", .retain = true }, // publishable, not retainable
    };
    for (refused) |w| {
        var tt: TestTransport = .{};
        try testing.expectError(error.Refused, connectRaw(&b, &tt, .{ .client_id = "evil", .will = w }));
        const ack = (try tt.next()).?;
        try testing.expectEqual(packet.ConnectReturnCode.not_authorized, ack.connack.return_code);
    }
    // Every refused connection is torn down the ungraceful way — the path
    // that publishes a Will — and none reaches the watcher or the store.
    var i: usize = b.connections.items.len;
    while (i > 0) {
        i -= 1;
        const c = b.connections.items[i];
        if (c != watcher) b.remove(c);
    }
    try testing.expect((try watcher_tt.next()) == null);
    try testing.expectEqual(@as(usize, 0), b.retained.items.len);

    // The same Will unretained is allowed, and is published at death.
    var ok_tt: TestTransport = .{};
    const ok = try connectWithWill(&b, &ok_tt, "ok", .{ .topic = "cmd/reboot", .message = "now" });
    b.remove(ok);
    const got = (try watcher_tt.next()).?.publish;
    try testing.expectEqualStrings("cmd/reboot", got.topic);
    b.remove(watcher);
}

fn willAuth(ctx: ?*anyopaque, req: AuthRequest) AuthDecision {
    const seen: *?WillInfo = @ptrCast(@alignCast(ctx.?));
    seen.* = req.will;
    if (req.will) |w| if (w.payload_len > 8) return .deny_not_authorized;
    return .allow;
}

test "Will: AuthRequest carries it, so authentication can weigh it" {
    var seen: ?WillInfo = null;
    var b = Broker.init(testing.allocator, .{ .authenticateFn = willAuth, .auth_ctx = &seen });
    defer b.deinit();

    var t1: TestTransport = .{};
    const plain = try connectClient(&b, &t1, "plain", 0, 0);
    try testing.expectEqual(@as(?WillInfo, null), seen);
    b.remove(plain);

    var t2: TestTransport = .{};
    try testing.expectError(error.Refused, connectRaw(&b, &t2, .{
        .client_id = "big",
        .will = .{ .topic = "st/big", .message = "0123456789", .qos = .at_least_once, .retain = true },
    }));
    const w = seen.?;
    try testing.expectEqual(@as(usize, 10), w.payload_len);
    try testing.expect(w.retain);
    try testing.expectEqual(QoS.at_least_once, w.qos);
    try testing.expectEqual(packet.ConnectReturnCode.not_authorized, (try t2.next()).?.connack.return_code);
}

test "retained store: max_retained_store_bytes refuses new topics and drops an oversized update" {
    var b = Broker.init(testing.allocator, .{ .max_retained_store_bytes = 20 });
    defer b.deinit();

    try b.publish("a", "0123456789", .at_most_once, true); // 11 bytes
    try testing.expectEqual(@as(usize, 11), b.retainedBytes());
    try b.publish("b", "0123456789", .at_most_once, true); // would be 22: refused
    try testing.expectEqual(@as(usize, 1), b.retained.items.len);
    try testing.expectEqual(@as(u64, 1), b.retainedRefusals());

    try b.publish("a", "0123456789012345678", .at_most_once, true); // 20: fits exactly
    try testing.expectEqual(@as(usize, 20), b.retainedBytes());
    try b.publish("a", "01234567890123456789", .at_most_once, true); // 21: the old value goes
    try testing.expectEqual(@as(usize, 0), b.retained.items.len);
    try testing.expectEqual(@as(usize, 0), b.retainedBytes());
    try testing.expectEqual(@as(u64, 2), b.retainedRefusals());

    try b.publish("b", "xy", .at_most_once, true);
    try testing.expectEqual(@as(usize, 3), b.retainedBytes());
    try b.publish("b", "", .at_most_once, true); // empty payload clears
    try testing.expectEqual(@as(usize, 0), b.retainedBytes());

    var c = Broker.init(testing.allocator, .{ .max_retained = 1 });
    defer c.deinit();
    try c.publish("a", "x", .at_most_once, true);
    try c.publish("b", "x", .at_most_once, true); // the topic cap counts too
    try testing.expectEqual(@as(u64, 1), c.retainedRefusals());
}

test "willOpt is null for a connection that registered none" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tt: TestTransport = .{};
    const conn = try connectClient(&b, &tt, "plain", 30, 0);
    try testing.expectEqual(@as(?packet.Will, null), conn.willOpt());
    try testing.expectEqual(@as(u16, 30), conn.keepAlive());
    b.remove(conn);
}

test "⛔ willOpt goes null after a clean DISCONNECT — it is the gracefulness test" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tt: TestTransport = .{};
    const conn = try connectWithWill(&b, &tt, "bye", .{
        .topic = "sn/1/status",
        .message = "disconnected",
    });
    try testing.expect(conn.willOpt() != null);

    var buf: [8]u8 = undefined;
    try b.feed(conn, try packet.encodeDisconnect(&buf));
    try testing.expectEqual(Disposition.close, try b.process(conn, 0));
    try testing.expectEqual(@as(?packet.Will, null), conn.willOpt());
    b.remove(conn);
}

test "A1 M1: an oversized server publish is refused, not paid for by every subscriber" {
    // Before the fix `publish` returned success and `fanout` then disconnected
    // EVERY matching subscriber, because `deliverLocked` could not encode into
    // a `tx_buf` sized from `max_packet_size`. The caller was told nothing.
    const cfg = Config{ .max_packet_size = 64 };
    var b = Broker.init(testing.allocator, cfg);
    defer b.deinit();
    var ts = TestTransport{};
    const s = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "t", .qos = .at_most_once }});
    _ = (try ts.next()).?; // SUBACK

    var payload: [200]u8 = undefined;
    @memset(&payload, 'z');

    try testing.expectError(error.PayloadTooLarge, b.publish("t", &payload, .at_most_once, false));
    // The subscriber is untouched: still connected, socket open, nothing written.
    try testing.expectEqual(Connection.State.connected, s.state);
    try testing.expect(!ts.closed);
    try testing.expectEqual(@as(?packet.Packet, null), try ts.next());

    // ⛔ The `retain` arm was the worse one: the message used to sit in the
    // retained store and kill each LATER subscriber at SUBSCRIBE, where
    // retained delivery is a `try` rather than per-subscriber containment.
    try testing.expectError(error.PayloadTooLarge, b.publish("t", &payload, .at_most_once, true));
    var ts2 = TestTransport{};
    const s2 = try connectClient(&b, &ts2, "S2", 60, 0);
    try feedSubscribe(&b, s2, 1, &.{.{ .filter = "t", .qos = .at_most_once }});
    const suback = (try ts2.next()).?; // survives its own SUBSCRIBE
    try testing.expect(suback == .suback);
    try testing.expectEqual(@as(?packet.Packet, null), try ts2.next()); // nothing retained

    b.remove(s);
    b.remove(s2);
}

test "A1 M1: a server publish that exactly fills max_packet_size is still delivered" {
    // The bound must not over-reject. QoS 0: header(1) + remaining-length(1) +
    // topic(2+1) + payload(59) = 64 = max_packet_size, and one byte more is
    // refused — so the limit is the receiver's limit, not a conservative guess.
    const cfg = Config{ .max_packet_size = 64 };
    var b = Broker.init(testing.allocator, cfg);
    defer b.deinit();
    var ts = TestTransport{};
    const s = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "t", .qos = .at_most_once }});
    _ = (try ts.next()).?; // SUBACK

    var payload: [59]u8 = undefined;
    @memset(&payload, 'z');
    try b.publish("t", &payload, .at_most_once, false);
    const got = (try ts.next()).?;
    try testing.expect(got == .publish);
    try testing.expectEqualSlices(u8, &payload, got.publish.payload);
    try testing.expectEqual(Connection.State.connected, s.state);

    var over: [60]u8 = undefined;
    @memset(&over, 'z');
    try testing.expectError(error.PayloadTooLarge, b.publish("t", &over, .at_most_once, false));

    b.remove(s);
}

test "rxRoom: a read holding one packet's tail and the next one's head is fed in two steps, not refused" {
    // Two 35-byte PUBLISHes in one 70-byte read, a 64-byte receive buffer:
    // `feed` refuses the read whole; fed `rxRoom` at a time with `process`
    // between, both arrive.
    const cfg = Config{ .max_packet_size = 64 };
    var b = Broker.init(testing.allocator, cfg);
    defer b.deinit();
    var ts = TestTransport{};
    const s = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "t", .qos = .at_most_once }});
    _ = (try ts.next()).?; // SUBACK
    var tp = TestTransport{};
    const p = try connectClient(&b, &tp, "P", 60, 0);

    var read: [128]u8 = undefined;
    var payloads: [2][30]u8 = .{ @splat('a'), @splat('b') };
    var len: usize = 0;
    for (&payloads) |*pl| len += (try packet.encodePublish(read[len..], .{ .topic = "t", .payload = pl, .qos = .at_most_once })).len;
    try testing.expectEqual(@as(usize, 70), len);
    try testing.expectEqual(@as(usize, 64), b.rxRoom(p));
    try testing.expectError(error.RxBufferFull, b.feed(p, read[0..len]));

    var rest: []const u8 = read[0..len];
    var steps: usize = 0;
    while (rest.len > 0) : (steps += 1) {
        const n = @min(rest.len, b.rxRoom(p));
        try testing.expect(n > 0);
        try b.feed(p, rest[0..n]);
        try testing.expectEqual(Disposition.keep, try b.process(p, 0));
        rest = rest[n..];
    }
    try testing.expectEqual(@as(usize, 2), steps);
    try testing.expectEqual(@as(usize, 64), b.rxRoom(p)); // all consumed
    for (&payloads) |*pl| {
        const got = (try ts.next()).?;
        try testing.expectEqualSlices(u8, pl, got.publish.payload);
    }

    // A packet longer than the buffer can never complete: the room runs
    // out with `process` still waiting — the caller's cue to drop it.
    const head = [_]u8{ 0x30, 100 }; // PUBLISH, remaining length 100
    try b.feed(p, &head);
    var filler: [62]u8 = @splat(0);
    try b.feed(p, &filler);
    try testing.expectEqual(Disposition.keep, try b.process(p, 0));
    try testing.expectEqual(@as(usize, 0), b.rxRoom(p));

    b.remove(p);
    b.remove(s);
}

test "tap_wills: the tap sees an ungraceful end's Will, with no subscriber; off, it does not" {
    const will: packet.Will = .{ .topic = "sn/1/status", .message = "disconnected", .qos = .at_least_once, .retain = true };
    for ([_]bool{ false, true }) |on| {
        var rec: TapRecorder = .{};
        var b = Broker.init(testing.allocator, .{
            .onPublishFn = TapRecorder.onPublish,
            .publish_ctx = &rec,
            .tap_wills = on,
        });
        defer b.deinit();
        var tt: TestTransport = .{};
        const dying = try connectWithWill(&b, &tt, "gw", will);
        try testing.expectEqual(@as(usize, 0), rec.calls); // CONNECT is not a publish
        b.remove(dying); // no DISCONNECT: an ungraceful end
        if (!on) {
            try testing.expectEqual(@as(usize, 0), rec.calls);
            try testing.expectEqual(@as(usize, 1), b.retained.items.len); // published all the same
            continue;
        }
        try testing.expectEqual(@as(usize, 1), rec.calls);
        try testing.expectEqualStrings("sn/1/status", rec.seenTopic());
        try testing.expectEqualStrings("disconnected", rec.seenPayload());
        try testing.expectEqual(QoS.at_least_once, rec.qos);
        try testing.expect(rec.retain);
        try testing.expectEqual(@as(usize, 1), b.retained.items.len); // .accept: taken
    }
}

test "tap_wills: a clean DISCONNECT has no Will to show; consume and refuse keep it from subscribers" {
    const will: packet.Will = .{ .topic = "sn/1/status", .message = "disconnected", .retain = true };
    // A clean end: nothing reaches the tap.
    {
        var rec: TapRecorder = .{};
        var b = Broker.init(testing.allocator, .{ .onPublishFn = TapRecorder.onPublish, .publish_ctx = &rec, .tap_wills = true });
        defer b.deinit();
        var tt: TestTransport = .{};
        const c = try connectWithWill(&b, &tt, "gw", will);
        try b.feed(c, &.{ 0xE0, 0x00 }); // DISCONNECT
        try testing.expectEqual(Disposition.close, try b.process(c, 0));
        b.remove(c);
        try testing.expectEqual(@as(usize, 0), rec.calls);
    }
    for ([_]PublishVerdict{ .consume, .refuse }) |verdict| {
        var rec: TapRecorder = .{ .verdict = verdict };
        var b = Broker.init(testing.allocator, .{ .onPublishFn = TapRecorder.onPublish, .publish_ctx = &rec, .tap_wills = true });
        defer b.deinit();
        var watcher_tt: TestTransport = .{};
        const watcher = try connectClient(&b, &watcher_tt, "watcher", 0, 0);
        try feedSubscribe(&b, watcher, 1, &.{.{ .filter = "sn/1/status", .qos = .at_most_once }});
        _ = (try watcher_tt.next()).?; // SUBACK
        var tt: TestTransport = .{};
        const dying = try connectWithWill(&b, &tt, "gw", will);
        b.remove(dying);
        try testing.expectEqual(@as(usize, 1), rec.calls);
        try testing.expect((try watcher_tt.next()) == null); // not fanned out
        try testing.expectEqual(@as(usize, 0), b.retained.items.len); // not retained
        try testing.expectEqual(@as(u64, if (verdict == .refuse) 1 else 0), b.tapRefusals());
        b.remove(watcher);
    }
}

test "A1 M2: the dying client is not written its own Will; other subscribers are" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();

    // The doomed client subscribes to its own will topic...
    var dying_tt: TestTransport = .{};
    const dying = try connectWithWill(&b, &dying_tt, "dying", .{ .topic = "sn/1/status", .message = "gone" });
    try feedSubscribe(&b, dying, 1, &.{.{ .filter = "sn/1/status", .qos = .at_most_once }});
    _ = (try dying_tt.next()).?; // SUBACK

    // ...and so does a bystander, who must still hear it.
    var other_tt: TestTransport = .{};
    const other = try connectClient(&b, &other_tt, "other", 0, 0);
    try feedSubscribe(&b, other, 1, &.{.{ .filter = "sn/1/status", .qos = .at_most_once }});
    _ = (try other_tt.next()).?; // SUBACK

    b.remove(dying); // ungraceful end: no DISCONNECT

    const heard = (try other_tt.next()).?;
    try testing.expect(heard == .publish);
    try testing.expectEqualStrings("sn/1/status", heard.publish.topic);
    try testing.expectEqualStrings("gone", heard.publish.payload);
    // The client whose death it announces was written nothing at all.
    try testing.expectEqual(@as(?packet.Packet, null), try dying_tt.next());

    b.remove(other);
}

test "A1 M1: the bound follows QoS — a QoS1 server publish is two bytes tighter" {
    // The wire size of a PUBLISH depends on `qos` (QoS > 0 carries a packet
    // id), so a bound measured at QoS 0 would let a QoS 1 message through two
    // bytes over the limit. QoS 1: header(1) + remaining-length(1) + topic(2+1)
    // + id(2) + payload(57) = 64 = max_packet_size — the same arithmetic the
    // "FIX B: a max-size QoS1 publish" test pins from the inbound side.
    const cfg = Config{ .max_packet_size = 64 };
    var b = Broker.init(testing.allocator, cfg);
    defer b.deinit();
    var ts = TestTransport{};
    const s = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "t", .qos = .at_least_once }});
    _ = (try ts.next()).?; // SUBACK

    var fits: [57]u8 = undefined;
    @memset(&fits, 'z');
    try b.publish("t", &fits, .at_least_once, false);
    const got = (try ts.next()).?;
    try testing.expect(got == .publish);
    try testing.expectEqual(packet.QoS.at_least_once, got.publish.qos);
    try testing.expectEqualSlices(u8, &fits, got.publish.payload);

    // 58 bytes is 65 on the wire at QoS 1 — refused, though it would have fit
    // at QoS 0.
    var over: [58]u8 = undefined;
    @memset(&over, 'z');
    try testing.expectError(error.PayloadTooLarge, b.publish("t", &over, .at_least_once, false));
    try testing.expectEqual(Connection.State.connected, s.state);

    b.remove(s);
}

// ── MQTT 5.0 ────────────────────────────────────────────────────────────────

fn next5(t: *TestTransport) !?packet.Packet {
    if (t.read_off >= t.len) return null;
    const dec = (try packet.decodePacket(t.written[t.read_off..t.len], .v5)) orelse return null;
    t.read_off += dec.consumed;
    return dec.packet;
}

const Connected5 = struct { conn: *Connection, connack: packet.Connack };

/// A 5.0 CONNECT through the broker; returns the connection and its CONNACK
/// (whatever it says).
fn connect5(b: *Broker, tt: *TestTransport, c: packet.Connect, now: i64) !Connected5 {
    const conn = try b.accept(tt.transport());
    var buf: [512]u8 = undefined;
    var cc = c;
    cc.version = .v5;
    try b.feed(conn, try packet.encodeConnect(&buf, cc));
    _ = try b.process(conn, now);
    const p = (try next5(tt)).?;
    return .{ .conn = conn, .connack = p.connack };
}

fn send5(b: *Broker, conn: *Connection, p: packet.Packet, now: i64) !Disposition {
    var buf: [512]u8 = undefined;
    try b.feed(conn, try packet.encodePacket(&buf, .v5, p));
    return b.process(conn, now);
}

test "v5 CONNACK: the broker's limits, an assigned id, a Session Expiry it lowered" {
    var b = Broker.init(testing.allocator, .{ .session_expiry_ms = 30_000, .maximum_qos = .at_least_once });
    defer b.deinit();
    var tt = TestTransport{};
    const c = try connect5(&b, &tt, .{ .client_id = "", .properties = .{ .session_expiry_interval = 3600 } }, 0);
    try testing.expectEqual(packet.ReasonCode.success, c.connack.reason_code);
    const p = c.connack.properties;
    try testing.expectEqual(@as(?u16, max_in_flight), p.receive_maximum);
    try testing.expectEqual(@as(?u32, 8192), p.maximum_packet_size);
    try testing.expectEqual(@as(?u16, 16), p.topic_alias_maximum);
    try testing.expectEqual(@as(?packet.QoS, .at_least_once), p.maximum_qos);
    try testing.expectEqualStrings(c.conn.clientId(), p.assigned_client_identifier.?);
    try testing.expect(std.mem.startsWith(u8, c.conn.clientId(), "auto-"));
    try testing.expectEqual(@as(?u32, 30), p.session_expiry_interval); // 3600 asked, 30 kept
}

test "v5 CONNACK: Response Information only when configured and requested" {
    const Case = struct { cfg: ?[]const u8, ask: ?bool, want: ?[]const u8 };
    const too_long: [max_response_information + 1]u8 = @splat('x');
    const at_limit: [max_response_information]u8 = @splat('x');
    const cases = [_]Case{
        .{ .cfg = null, .ask = true, .want = null }, // default: never sent
        .{ .cfg = "resp/", .ask = true, .want = "resp/" },
        .{ .cfg = "resp/", .ask = null, .want = null }, // absent request = 0
        .{ .cfg = "resp/", .ask = false, .want = null },
        .{ .cfg = "bad\x00nul", .ask = true, .want = null },
        .{ .cfg = "bad\xffutf8", .ask = true, .want = null },
        .{ .cfg = &too_long, .ask = true, .want = null },
        .{ .cfg = &at_limit, .ask = true, .want = &at_limit },
    };
    for (cases) |c| {
        var b = Broker.init(testing.allocator, .{ .response_information = c.cfg });
        defer b.deinit();
        var tt = TestTransport{};
        const got = try connect5(&b, &tt, .{ .client_id = "ri", .properties = .{ .request_response_information = c.ask } }, 0);
        try testing.expectEqual(packet.ReasonCode.success, got.connack.reason_code);
        if (c.want) |w| {
            try testing.expectEqualStrings(w, got.connack.properties.response_information.?);
        } else try testing.expect(got.connack.properties.response_information == null);
    }
}

test "v5 CONNACK: Response Information is dropped when it would exceed the client's Maximum Packet Size" {
    const big_buf: [200]u8 = @splat('y');
    const big: []const u8 = &big_buf;
    var b = Broker.init(testing.allocator, .{ .response_information = big });
    defer b.deinit();
    var tt = TestTransport{};
    const got = try connect5(&b, &tt, .{ .client_id = "ri", .properties = .{
        .request_response_information = true,
        .maximum_packet_size = 100,
    } }, 0);
    try testing.expectEqual(packet.ReasonCode.success, got.connack.reason_code);
    try testing.expect(got.connack.properties.response_information == null);
    // Room for it: sent.
    var b2 = Broker.init(testing.allocator, .{ .response_information = big });
    defer b2.deinit();
    var t2 = TestTransport{};
    const ok = try connect5(&b2, &t2, .{ .client_id = "ri", .properties = .{
        .request_response_information = true,
        .maximum_packet_size = 400,
    } }, 0);
    try testing.expectEqualStrings(big, ok.connack.properties.response_information.?);
}

test "v5 CONNACK: Response Information fits the client's Maximum Packet Size exactly, not one byte less" {
    const ri = "resp/exact";
    // The CONNACK's size with the property: the only thing the broker wrote.
    var b0 = Broker.init(testing.allocator, .{ .response_information = ri });
    defer b0.deinit();
    var t0 = TestTransport{};
    _ = try connect5(&b0, &t0, .{ .client_id = "ri", .properties = .{ .request_response_information = true } }, 0);
    const size: u32 = @intCast(t0.len);
    var b1 = Broker.init(testing.allocator, .{ .response_information = ri });
    defer b1.deinit();
    var t1 = TestTransport{};
    const fits = try connect5(&b1, &t1, .{ .client_id = "ri", .properties = .{ .request_response_information = true, .maximum_packet_size = size } }, 0);
    try testing.expectEqualStrings(ri, fits.connack.properties.response_information.?);
    var b2 = Broker.init(testing.allocator, .{ .response_information = ri });
    defer b2.deinit();
    var t2 = TestTransport{};
    const over = try connect5(&b2, &t2, .{ .client_id = "ri", .properties = .{ .request_response_information = true, .maximum_packet_size = size - 1 } }, 0);
    try testing.expect(over.connack.properties.response_information == null);
}

test "v3.1.1 CONNECT never gets Response Information" {
    var b = Broker.init(testing.allocator, .{ .response_information = "resp/" });
    defer b.deinit();
    var tt = TestTransport{};
    const conn = try b.accept(tt.transport());
    var buf: [128]u8 = undefined;
    try b.feed(conn, try packet.encodeConnect(&buf, .{ .version = .v3_1_1, .client_id = "old" }));
    _ = try b.process(conn, 0);
    // A 3.1.1 CONNACK is the four fixed bytes, no property block at all.
    try testing.expectEqual(@as(usize, 4), tt.len);
}

test "v5 refusals carry 5.0 reason codes" {
    var b = Broker.init(testing.allocator, .{ .authenticateFn = credAuth });
    defer b.deinit();
    var t1 = TestTransport{};
    const bad = try connect5(&b, &t1, .{ .client_id = "x", .username = "alice", .password = "wrong" }, 0);
    try testing.expectEqual(packet.ReasonCode.bad_user_name_or_password, bad.connack.reason_code);
    try testing.expect(!bad.connack.session_present);
    var t2 = TestTransport{};
    const m = try connect5(&b, &t2, .{ .client_id = "x", .username = "alice", .password = "secret", .properties = .{ .authentication_method = "SCRAM-SHA-1" } }, 0);
    try testing.expectEqual(packet.ReasonCode.bad_authentication_method, m.connack.reason_code); // no extended auth here (4.12.0-1)
    var t3 = TestTransport{};
    const long = try connect5(&b, &t3, .{ .client_id = strRepeat("c", max_client_id + 1) }, 0);
    try testing.expectEqual(packet.ReasonCode.client_identifier_not_valid, long.connack.reason_code);
}

test "v5 sessions: Session Expiry keeps one, Clean Start 0 resumes it, expiry 0 ends it with the connection" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connect5(&b, &t1, .{ .client_id = "s", .clean_session = false, .properties = .{ .session_expiry_interval = 60 } }, 0);
    try testing.expect(!s1.connack.session_present);
    _ = try send5(&b, s1.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "t", .qos = .at_least_once }} } }, 0);
    _ = (try next5(&t1)).?;
    b.remove(s1.conn); // no DISCONNECT: the session stays, 60 s
    try testing.expectEqual(@as(usize, 1), b.sessionCount());
    try b.publish("t", "kept", .at_least_once, false);
    try testing.expectEqual(@as(usize, 0), b.expireSessions(59_999));

    // Back with expiry 0: resumed — and over when this connection is.
    var t2 = TestTransport{};
    const s2 = try connect5(&b, &t2, .{ .client_id = "s", .clean_session = false }, 60_000);
    try testing.expect(s2.connack.session_present);
    try testing.expectEqualStrings("kept", (try next5(&t2)).?.publish.payload);
    _ = try send5(&b, s2.conn, .{ .disconnect = .{} }, 60_001);
    b.remove(s2.conn);
    try testing.expectEqual(@as(usize, 0), b.sessionCount());

    // A session expires on its own interval, not the config's.
    var t3 = TestTransport{};
    const s3 = try connect5(&b, &t3, .{ .client_id = "e", .properties = .{ .session_expiry_interval = 10 } }, 61_000);
    b.remove(s3.conn); // offline since 61 000: the close, the latest time given
    try testing.expectEqual(@as(usize, 0), b.expireSessions(70_999));
    try testing.expectEqual(@as(usize, 1), b.expireSessions(71_000));

    // Clean Start 1 discards what there was, even when it keeps a new one.
    var t4 = TestTransport{};
    const s4 = try connect5(&b, &t4, .{ .client_id = "c", .properties = .{ .session_expiry_interval = 60 } }, 0);
    _ = try send5(&b, s4.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "c" }} } }, 0);
    b.remove(s4.conn);
    var t5 = TestTransport{};
    const s5 = try connect5(&b, &t5, .{ .client_id = "c", .clean_session = true, .properties = .{ .session_expiry_interval = 60 } }, 1);
    try testing.expect(!s5.connack.session_present);
    try testing.expectEqual(@as(usize, 0), b.subscriptionCount());
    b.remove(s5.conn);
}

test "v5 restore: subscription options and Session Expiry survive sessionStates -> restoreSessionWith" {
    var b = Broker.init(testing.allocator, .{ .session_expiry_ms = 500_000 });
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connect5(&b, &t1, .{ .client_id = "n", .clean_session = false, .properties = .{ .session_expiry_interval = 100 } }, 0);
    _ = try send5(&b, s1.conn, .{ .subscribe = .{
        .packet_id = 1,
        .filters = &.{.{ .filter = "t", .qos = .at_least_once, .no_local = true, .retain_as_published = true }},
        .properties = .{ .subscription_ids = .{ .items = &.{7} } },
    } }, 0);
    _ = (try next5(&t1)).?;
    b.remove(s1.conn); // offline since 0

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const st = (try b.sessionStates(arena.allocator()))[0];
    try testing.expectEqual(@as(?u32, 100), st.expiry_interval_s);
    try testing.expectEqual(@as(usize, 1), st.subs.len);
    try testing.expect(st.subs[0].no_local and st.subs[0].retain_as_published);
    try testing.expectEqual(@as(u32, 7), st.subs[0].sub_id);

    // The server restarts.
    var b2 = Broker.init(testing.allocator, .{ .session_expiry_ms = 500_000 });
    defer b2.deinit();
    try b2.restoreSessionWith(st.client_id, st.username, st.subs, st.offline_since_ms.?, .{ .expiry_interval_s = st.expiry_interval_s });
    // A second copy that stays offline, to watch its expiry.
    try b2.restoreSessionWith("e", st.username, st.subs, st.offline_since_ms.?, .{ .expiry_interval_s = st.expiry_interval_s });
    const again = for (try b2.sessionStates(arena.allocator())) |x| {
        if (std.mem.eql(u8, x.client_id, "n")) break x;
    } else unreachable;
    try testing.expectEqual(@as(?u32, 100), again.expiry_interval_s);
    try testing.expect(again.subs[0].no_local and again.subs[0].retain_as_published);
    try testing.expectEqual(@as(u32, 7), again.subs[0].sub_id);

    // The options act: its own retained message does not come back (No
    // Local); another client's arrives with the retain flag kept (Retain As
    // Published) and the Subscription Identifier.
    var t2 = TestTransport{};
    // (A CONNECT sets the session's expiry anew — absent would mean 0 — so
    // the client states its 100 s again; the restored value is what governs
    // while the session waits offline, as "e" does below.)
    const s2 = try connect5(&b2, &t2, .{ .client_id = "n", .clean_session = false, .properties = .{ .session_expiry_interval = 100 } }, 1_000);
    try testing.expect(s2.connack.session_present);
    _ = try send5(&b2, s2.conn, .{ .publish = .{ .topic = "t", .payload = "mine", .retain = true } }, 1_001);
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&t2));
    var to = TestTransport{};
    const o = try connect5(&b2, &to, .{ .client_id = "other" }, 1_002);
    _ = try send5(&b2, o.conn, .{ .publish = .{ .topic = "t", .payload = "theirs", .retain = true } }, 1_003);
    const m = (try next5(&t2)).?.publish;
    try testing.expectEqualStrings("theirs", m.payload);
    try testing.expect(m.retain);
    try testing.expectEqual(@as(?u32, 7), m.properties.subscription_ids.first());

    // "e", offline since 0: its own 100 s, not the config's 500 s ("n" is online).
    try testing.expectEqual(@as(usize, 0), b2.expireSessions(99_999));
    try testing.expectEqual(@as(usize, 1), b2.expireSessions(100_000));
    try testing.expectEqual(@as(?usize, null), b2.sessionQueued("e"));
}

test "v5 restore: the config caps a restored Session Expiry; null restores a 3.1.1 session" {
    var b = Broker.init(testing.allocator, .{ .session_expiry_ms = 10_000 });
    defer b.deinit();
    const sub: []const Broker.SessionSub = &.{.{ .filter = "a", .qos = .at_least_once }};
    try b.restoreSessionWith("long", null, sub, 0, .{ .expiry_interval_s = std.math.maxInt(u32) });
    try b.restoreSession("old", null, sub, 0);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    for (try b.sessionStates(arena.allocator())) |st| {
        if (std.mem.eql(u8, st.client_id, "long")) {
            try testing.expectEqual(@as(?u32, 10), st.expiry_interval_s); // "never" capped at 10 s
        } else try testing.expectEqual(@as(?u32, null), st.expiry_interval_s);
    }
    try testing.expectEqual(@as(usize, 0), b.expireSessions(9_999));
    try testing.expectEqual(@as(usize, 2), b.expireSessions(10_000));
}

test "v5 restore refuses options no SUBSCRIBE could have granted" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    try testing.expectError(error.InvalidSubscription, b.restoreSession("x", null, &.{.{ .filter = "$share/g/t", .qos = .at_least_once, .no_local = true }}, 0));
    try testing.expectError(error.InvalidSubscription, b.restoreSession("x", null, &.{.{ .filter = "t", .qos = .at_least_once, .sub_id = packet.max_remaining_length + 1 }}, 0));
    try testing.expectEqual(@as(usize, 0), b.sessionCount());
    try b.restoreSession("x", null, &.{
        .{ .filter = "$share/g/t", .qos = .at_least_once, .retain_as_published = true },
        .{ .filter = "u", .qos = .at_least_once, .sub_id = packet.max_remaining_length },
    }, 0);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const st = (try b.sessionStates(arena.allocator()))[0];
    for (st.subs) |sb| {
        if (std.mem.eql(u8, sb.filter, "u")) try testing.expectEqual(packet.max_remaining_length, sb.sub_id) else try testing.expect(sb.retain_as_published);
    }
}

test "v5 DISCONNECT: a Session Expiry may shorten, never revive a session that was to end" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const a = try connect5(&b, &t1, .{ .client_id = "a" }, 0);
    try testing.expectError(error.ProtocolViolation, send5(&b, a.conn, .{ .disconnect = .{ .properties = .{ .session_expiry_interval = 30 } } }, 1));
    try testing.expectEqual(packet.ReasonCode.protocol_error, (try next5(&t1)).?.disconnect.reason_code);
    b.remove(a.conn);

    var t2 = TestTransport{};
    const k = try connect5(&b, &t2, .{ .client_id = "k", .properties = .{ .session_expiry_interval = 60 } }, 0);
    try testing.expectEqual(@as(usize, 1), b.sessionCount());
    try testing.expectEqual(Disposition.close, try send5(&b, k.conn, .{ .disconnect = .{ .properties = .{ .session_expiry_interval = 0 } } }, 1));
    b.remove(k.conn);
    try testing.expectEqual(@as(usize, 0), b.sessionCount());
}

test "v5 acks say what happened: 0x10 no subscribers, 0x87 not authorized; a refused QoS 2 id is free at once" {
    var b = Broker.init(testing.allocator, .{ .authorizeFn = secretDenyAcl });
    defer b.deinit();
    var tt = TestTransport{};
    const c = try connect5(&b, &tt, .{ .client_id = "p" }, 0);
    _ = try send5(&b, c.conn, .{ .publish = .{ .topic = "nobody", .qos = .at_least_once, .packet_id = 1 } }, 1);
    try testing.expectEqual(packet.ReasonCode.no_matching_subscribers, (try next5(&tt)).?.puback.reason_code);
    _ = try send5(&b, c.conn, .{ .publish = .{ .topic = "secret/x", .qos = .at_least_once, .packet_id = 2 } }, 1);
    try testing.expectEqual(packet.ReasonCode.not_authorized, (try next5(&tt)).?.puback.reason_code);
    _ = try send5(&b, c.conn, .{ .publish = .{ .topic = "secret/x", .qos = .exactly_once, .packet_id = 3 } }, 1);
    try testing.expectEqual(packet.ReasonCode.not_authorized, (try next5(&tt)).?.pubrec.reason_code);
    try testing.expectEqual(@as(usize, 0), c.conn.inbound_len); // 4.3.3-9
    // PUBREL / PUBREC for ids the broker does not have: 0x92.
    _ = try send5(&b, c.conn, .{ .pubrel = .{ .packet_id = 3 } }, 1);
    try testing.expectEqual(packet.ReasonCode.packet_identifier_not_found, (try next5(&tt)).?.pubcomp.reason_code);
    _ = try send5(&b, c.conn, .{ .pubrec = .{ .packet_id = 44 } }, 1);
    try testing.expectEqual(packet.ReasonCode.packet_identifier_not_found, (try next5(&tt)).?.pubrel.reason_code);
}

test "v5 Topic Alias inbound: set, used, and every misuse a DISCONNECT with its reason" {
    var b = Broker.init(testing.allocator, .{ .topic_alias_maximum = 2 });
    defer b.deinit();
    var ts = TestTransport{};
    const sub = try connectClient(&b, &ts, "S", 60, 0); // 3.1.1 subscriber
    try feedSubscribe(&b, sub, 1, &.{.{ .filter = "a/#" }});
    _ = (try ts.next()).?;
    var tp = TestTransport{};
    const p = try connect5(&b, &tp, .{ .client_id = "P" }, 0);
    _ = try send5(&b, p.conn, .{ .publish = .{ .topic = "a/b", .payload = "1", .properties = .{ .topic_alias = 1 } } }, 1);
    _ = try send5(&b, p.conn, .{ .publish = .{ .topic = "", .payload = "2", .properties = .{ .topic_alias = 1 } } }, 1);
    try testing.expectEqualStrings("a/b", (try ts.next()).?.publish.topic);
    const second = (try ts.next()).?.publish;
    try testing.expectEqualStrings("a/b", second.topic);
    try testing.expectEqualStrings("2", second.payload);

    try testing.expectError(error.ProtocolViolation, send5(&b, p.conn, .{ .publish = .{ .topic = "", .properties = .{ .topic_alias = 2 } } }, 1));
    try testing.expectEqual(packet.ReasonCode.protocol_error, (try next5(&tp)).?.disconnect.reason_code);
    b.remove(p.conn);

    var tq = TestTransport{};
    const q = try connect5(&b, &tq, .{ .client_id = "Q" }, 0);
    try testing.expectError(error.ProtocolViolation, send5(&b, q.conn, .{ .publish = .{ .topic = "a/c", .properties = .{ .topic_alias = 3 } } }, 1));
    try testing.expectEqual(packet.ReasonCode.topic_alias_invalid, (try next5(&tq)).?.disconnect.reason_code);
    b.remove(q.conn);
}

test "v5 forwarding: a 5.0 subscriber gets the properties unaltered, a 3.1.1 one none; no alias goes on" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t5 = TestTransport{};
    const s5 = try connect5(&b, &t5, .{ .client_id = "S5" }, 0);
    _ = try send5(&b, s5.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "r/#" }} } }, 0);
    _ = (try next5(&t5)).?;
    var t3 = TestTransport{};
    const s3 = try connectClient(&b, &t3, "S3", 60, 0);
    try feedSubscribe(&b, s3, 1, &.{.{ .filter = "r/#" }});
    _ = (try t3.next()).?;

    var tp = TestTransport{};
    const p = try connect5(&b, &tp, .{ .client_id = "P" }, 0);
    _ = try send5(&b, p.conn, .{ .publish = .{ .topic = "r/1", .payload = "{}", .properties = .{
        .payload_format = .utf8,
        .content_type = "application/json",
        .response_topic = "r/reply",
        .correlation_data = "42",
        .message_expiry_interval = 60,
        .topic_alias = 1,
        .user_properties = .{ .items = &.{ .{ .name = "a", .value = "1" }, .{ .name = "b", .value = "2" } } },
    } } }, 5);
    const got = (try next5(&t5)).?.publish.properties;
    try testing.expectEqual(@as(?packet.PayloadFormat, .utf8), got.payload_format);
    try testing.expectEqualStrings("application/json", got.content_type.?);
    try testing.expectEqualStrings("r/reply", got.response_topic.?);
    try testing.expectEqualStrings("42", got.correlation_data.?);
    try testing.expectEqual(@as(?u32, 60), got.message_expiry_interval);
    try testing.expectEqual(@as(?u16, null), got.topic_alias);
    var it = got.user_properties.iterator();
    try testing.expectEqualStrings("a", it.next().?.name);
    try testing.expectEqualStrings("b", it.next().?.name);
    const plain = (try t3.next()).?.publish;
    try testing.expectEqualStrings("r/1", plain.topic);
    try testing.expectEqualStrings("{}", plain.payload);
}

/// One 5.0 subscriber `id` on `filter`, announcing `props` in its CONNECT.
fn aliasSub(b: *Broker, tt: *TestTransport, id: []const u8, filter: []const u8, props: packet.Properties) !*Connection {
    const s = try connect5(b, tt, .{ .client_id = id, .properties = props }, 0);
    _ = try send5(b, s.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = filter }} } }, 0);
    _ = (try next5(tt)).?; // SUBACK
    return s.conn;
}

fn aliasPub(b: *Broker, p: *Connection, name: []const u8) !void {
    _ = try send5(b, p, .{ .publish = .{ .topic = name, .payload = "x" } }, 1);
}

test "v5 outbound Topic Aliases: Mosquitto's policy -- first use assigns, repeats send an empty topic, no eviction" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ts = TestTransport{};
    const s = try aliasSub(&b, &ts, "S", "t/#", .{ .topic_alias_maximum = 2 });
    var tn = TestTransport{};
    _ = try aliasSub(&b, &tn, "N", "t/#", .{}); // announced no maximum
    var t3 = TestTransport{};
    const s3 = try connectClient(&b, &t3, "S3", 60, 0);
    try feedSubscribe(&b, s3, 1, &.{.{ .filter = "t/#" }});
    _ = (try t3.next()).?;
    var tp = TestTransport{};
    const p = (try connect5(&b, &tp, .{ .client_id = "P" }, 0)).conn;

    for ([_][]const u8{ "t/a", "t/b", "t/c", "t/a", "t/b", "t/c" }) |name| try aliasPub(&b, p, name);
    const want = [_]struct { []const u8, ?u16 }{ .{ "t/a", 1 }, .{ "t/b", 2 }, .{ "t/c", null }, .{ "", 1 }, .{ "", 2 }, .{ "t/c", null } };
    for (want) |w| {
        const got = (try next5(&ts)).?.publish;
        try testing.expectEqualStrings(w[0], got.topic);
        try testing.expectEqual(w[1], got.properties.topic_alias);
        try testing.expectEqualStrings("x", got.payload);
    }
    try testing.expectEqual(@as(usize, 2), s.out_aliases.items.len);
    // No maximum announced, or 3.1.1: never an alias.
    for (0..6) |_| {
        const got = (try next5(&tn)).?.publish;
        try testing.expect(got.topic.len != 0);
        try testing.expectEqual(@as(?u16, null), got.properties.topic_alias);
    }
    try testing.expectEqualStrings("t/a", (try t3.next()).?.publish.topic);

    // A new connection of the same client starts with no alias.
    b.remove(s);
    var ts2 = TestTransport{};
    _ = try aliasSub(&b, &ts2, "S", "t/#", .{ .topic_alias_maximum = 2 });
    try aliasPub(&b, p, "t/b");
    const again = (try next5(&ts2)).?.publish;
    try testing.expectEqualStrings("t/b", again.topic);
    try testing.expectEqual(@as(?u16, 1), again.properties.topic_alias);
}

test "v5 outbound Topic Aliases: Config.outbound_topic_aliases caps (or switches off) what the client announced" {
    for ([_]u16{ 0, 1 }) |cap| {
        var b = Broker.init(testing.allocator, .{ .outbound_topic_aliases = cap });
        defer b.deinit();
        var ts = TestTransport{};
        _ = try aliasSub(&b, &ts, "S", "t/#", .{ .topic_alias_maximum = 5 });
        var tp = TestTransport{};
        const p = (try connect5(&b, &tp, .{ .client_id = "P" }, 0)).conn;
        try aliasPub(&b, p, "t/a");
        try aliasPub(&b, p, "t/b");
        try aliasPub(&b, p, "t/a");
        const a1 = (try next5(&ts)).?.publish;
        const a2 = (try next5(&ts)).?.publish;
        const a3 = (try next5(&ts)).?.publish;
        try testing.expectEqual(@as(?u16, if (cap == 1) 1 else null), a1.properties.topic_alias);
        try testing.expectEqualStrings("t/a", a1.topic);
        try testing.expectEqual(@as(?u16, null), a2.properties.topic_alias);
        try testing.expectEqualStrings("t/b", a2.topic);
        try testing.expectEqual(@as(?u16, if (cap == 1) 1 else null), a3.properties.topic_alias);
        try testing.expectEqualStrings(if (cap == 1) "" else "t/a", a3.topic);
    }
}

test "v5 outbound Topic Aliases: an aliased form over the client's Maximum Packet Size goes out plain and uses no slot" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    const big: [100]u8 = @splat('x');
    const plain = try packet.packetWireLen(.v5, .{ .publish = .{ .topic = "t/a", .payload = &big } });
    var ts = TestTransport{};
    const s = try aliasSub(&b, &ts, "S", "t/#", .{ .topic_alias_maximum = 2, .maximum_packet_size = @intCast(plain) });
    var tp = TestTransport{};
    const p = (try connect5(&b, &tp, .{ .client_id = "P" }, 0)).conn;
    for (0..2) |_| _ = try send5(&b, p, .{ .publish = .{ .topic = "t/a", .payload = &big } }, 1);
    for (0..2) |_| {
        const got = (try next5(&ts)).?.publish;
        try testing.expectEqualStrings("t/a", got.topic);
        try testing.expectEqual(@as(?u16, null), got.properties.topic_alias);
    }
    try testing.expectEqual(@as(usize, 0), s.out_aliases.items.len);
}

test "v5 outbound Topic Aliases: exact fit of the aliased form, and the queued, resent and offline-queued deliveries" {
    var b = Broker.init(testing.allocator, .{ .queue_qos0_messages = true });
    defer b.deinit();
    // The aliased first-use form is 3 bytes longer than the plain one.
    const big: [100]u8 = @splat('x');
    const plain = try packet.packetWireLen(.v5, .{ .publish = .{ .topic = "e/a", .payload = &big } });
    var te = TestTransport{};
    const exact = try aliasSub(&b, &te, "E", "e/#", .{ .topic_alias_maximum = 2, .maximum_packet_size = @intCast(plain + 3) });
    var tx = TestTransport{};
    _ = try aliasSub(&b, &tx, "X", "e/#", .{ .topic_alias_maximum = 2, .maximum_packet_size = @intCast(plain + 2) });
    try b.publish("e/a", &big, .at_most_once, false);
    try testing.expectEqual(@as(?u16, 1), (try next5(&te)).?.publish.properties.topic_alias);
    try testing.expectEqual(@as(?u16, null), (try next5(&tx)).?.publish.properties.topic_alias);
    try testing.expectEqual(@as(usize, 1), exact.out_aliases.items.len);

    var tq = TestTransport{};
    const q0 = try connect5(&b, &tq, .{ .client_id = "Q", .clean_session = false, .properties = .{ .session_expiry_interval = 60, .receive_maximum = 1, .topic_alias_maximum = 3 } }, 0);
    _ = try send5(&b, q0.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{ .{ .filter = "q/1", .qos = .at_least_once }, .{ .filter = "q/2", .qos = .at_least_once }, .{ .filter = "q/0", .qos = .at_most_once } } } }, 0);
    _ = (try next5(&tq)).?;
    try b.publish("q/1", "m1", .at_least_once, false); // in flight, never acknowledged
    const first = (try next5(&tq)).?.publish;
    try testing.expectEqual(@as(?u16, 1), first.properties.topic_alias);
    b.remove(q0.conn);
    try b.publish("q/2", "m2", .at_least_once, false); // offline: queued
    try b.publish("q/0", "m0", .at_most_once, false); // offline: queued (queue_qos0_messages)

    // Back: the resend (DUP) opens this connection's aliases afresh.
    var tr = TestTransport{};
    const q1 = try connect5(&b, &tr, .{ .client_id = "Q", .clean_session = false, .properties = .{ .session_expiry_interval = 60, .receive_maximum = 1, .topic_alias_maximum = 3 } }, 10);
    const again = (try next5(&tr)).?.publish;
    try testing.expectEqualStrings("q/1", again.topic);
    try testing.expectEqual(@as(?u16, 1), again.properties.topic_alias);
    try testing.expect(again.dup);
    _ = try send5(&b, q1.conn, .{ .puback = .{ .packet_id = again.packet_id } }, 11);
    const queued = (try next5(&tr)).?.publish; // the offline QoS 1 message, from the session queue
    try testing.expectEqualStrings("q/2", queued.topic);
    try testing.expectEqual(@as(?u16, 2), queued.properties.topic_alias);
    _ = try send5(&b, q1.conn, .{ .puback = .{ .packet_id = queued.packet_id } }, 12);
    const q0msg = (try next5(&tr)).?.publish; // the offline QoS 0 message
    try testing.expectEqualStrings("q/0", q0msg.topic);
    try testing.expectEqual(@as(?u16, 3), q0msg.properties.topic_alias);
}

test "v5 outbound Topic Aliases: a clean session's held message (Receive Maximum) goes out aliased" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tc = TestTransport{};
    const c = try aliasSub(&b, &tc, "C", "t", .{ .topic_alias_maximum = 2, .receive_maximum = 1 });
    _ = try send5(&b, c, .{ .subscribe = .{ .packet_id = 2, .filters = &.{.{ .filter = "t", .qos = .at_least_once }} } }, 0);
    _ = (try next5(&tc)).?;
    try b.publish("t", "1", .at_least_once, false);
    try b.publish("t", "2", .at_least_once, false); // held: window of 1
    const held = (try next5(&tc)).?.publish;
    try testing.expectEqual(@as(?u16, 1), held.properties.topic_alias);
    try testing.expectEqualStrings("t", held.topic);
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&tc));
    _ = try send5(&b, c, .{ .puback = .{ .packet_id = held.packet_id } }, 1);
    const second = (try next5(&tc)).?.publish;
    try testing.expectEqualStrings("2", second.payload);
    try testing.expectEqualStrings("", second.topic);
    try testing.expectEqual(@as(?u16, 1), second.properties.topic_alias);
}

test "v5 Message Expiry: retained and queued copies count down and are dropped once it runs out" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tp = TestTransport{};
    const p = try connect5(&b, &tp, .{ .client_id = "P" }, 0);
    _ = try send5(&b, p.conn, .{ .publish = .{ .topic = "ret", .payload = "r", .retain = true, .properties = .{ .message_expiry_interval = 10 } } }, 1000);

    var t1 = TestTransport{};
    const s1 = try connect5(&b, &t1, .{ .client_id = "S1" }, 6000);
    _ = try send5(&b, s1.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "ret" }} } }, 6000);
    _ = (try next5(&t1)).?; // SUBACK
    const r = (try next5(&t1)).?.publish;
    try testing.expect(r.retain);
    try testing.expectEqual(@as(?u32, 5), r.properties.message_expiry_interval); // 10 s less the 5 waited
    var t2 = TestTransport{};
    const s2 = try connect5(&b, &t2, .{ .client_id = "S2" }, 11_001);
    _ = try send5(&b, s2.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "ret" }} } }, 11_001);
    _ = (try next5(&t2)).?; // SUBACK
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&t2)); // gone

    // Queued for an offline session past its expiry: deleted, not sent.
    var tq = TestTransport{};
    const q = try connect5(&b, &tq, .{ .client_id = "Q", .properties = .{ .session_expiry_interval = 600 } }, 0);
    _ = try send5(&b, q.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "q", .qos = .at_least_once }} } }, 0);
    b.remove(q.conn);
    _ = try send5(&b, p.conn, .{ .publish = .{ .topic = "q", .payload = "late", .qos = .at_least_once, .packet_id = 9, .properties = .{ .message_expiry_interval = 5 } } }, 20_000);
    var tq2 = TestTransport{};
    const q2 = try connect5(&b, &tq2, .{ .client_id = "Q", .clean_session = false, .properties = .{ .session_expiry_interval = 600 } }, 26_000);
    try testing.expect(q2.connack.session_present);
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&tq2));
    try testing.expectEqual(@as(u64, 1), b.messagesExpired());
}

test "v5 subscription options: No Local, Retain As Published, Retain Handling" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ta = TestTransport{};
    const a = try connect5(&b, &ta, .{ .client_id = "A" }, 0);
    _ = try send5(&b, a.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "t", .no_local = true }} } }, 0);
    _ = (try next5(&ta)).?;
    var tb = TestTransport{};
    const bc = try connect5(&b, &tb, .{ .client_id = "B" }, 0);
    _ = try send5(&b, bc.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "t", .retain_as_published = true }} } }, 0);
    _ = (try next5(&tb)).?;
    _ = try send5(&b, a.conn, .{ .publish = .{ .topic = "t", .payload = "mine", .retain = true } }, 1);
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&ta)); // its own message, No Local
    const live = (try next5(&tb)).?.publish;
    try testing.expect(live.retain); // kept, Retain As Published

    // Retain Handling against the retained "mine" now in the store.
    var tc = TestTransport{};
    const c = try connect5(&b, &tc, .{ .client_id = "C" }, 0);
    _ = try send5(&b, c.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "t", .retain_handling = .never }} } }, 2);
    _ = (try next5(&tc)).?;
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&tc));
    _ = try send5(&b, c.conn, .{ .subscribe = .{ .packet_id = 2, .filters = &.{.{ .filter = "t/#", .retain_handling = .send_if_new }} } }, 2);
    _ = (try next5(&tc)).?;
    try testing.expect((try next5(&tc)).?.publish.retain); // new subscription: sent
    _ = try send5(&b, c.conn, .{ .subscribe = .{ .packet_id = 3, .filters = &.{.{ .filter = "t/#", .retain_handling = .send_if_new }} } }, 2);
    _ = (try next5(&tc)).?;
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&tc)); // existed: not again
    _ = try send5(&b, c.conn, .{ .subscribe = .{ .packet_id = 4, .filters = &.{.{ .filter = "t/#" }} } }, 2);
    _ = (try next5(&tc)).?;
    try testing.expect((try next5(&tc)).? == .publish); // Retain Handling 0: always
}

test "v5 Subscription Identifiers: the one copy carries every matching subscription's id" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tt = TestTransport{};
    const c = try connect5(&b, &tt, .{ .client_id = "C" }, 0);
    _ = try send5(&b, c.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "a/+" }}, .properties = .{ .subscription_ids = .{ .items = &.{1} } } } }, 0);
    _ = try send5(&b, c.conn, .{ .subscribe = .{ .packet_id = 2, .filters = &.{.{ .filter = "a/#" }}, .properties = .{ .subscription_ids = .{ .items = &.{2} } } } }, 0);
    _ = try send5(&b, c.conn, .{ .subscribe = .{ .packet_id = 3, .filters = &.{.{ .filter = "a/b" }} } }, 0);
    for (0..3) |_| _ = (try next5(&tt)).?;
    try b.publish("a/b", "x", .at_most_once, true);
    const got = (try next5(&tt)).?.publish;
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&tt)); // one copy
    var ids = got.properties.subscription_ids.iterator();
    var seen = [2]bool{ false, false };
    while (ids.next()) |id| seen[id - 1] = true;
    try testing.expect(seen[0] and seen[1]);
    try testing.expectEqual(@as(usize, 2), got.properties.subscription_ids.count());
    // A retained message delivered at subscribe carries that subscription's id.
    _ = try send5(&b, c.conn, .{ .subscribe = .{ .packet_id = 4, .filters = &.{.{ .filter = "a/b" }}, .properties = .{ .subscription_ids = .{ .items = &.{9} } } } }, 0);
    _ = (try next5(&tt)).?;
    try testing.expectEqual(@as(?u32, 9), (try next5(&tt)).?.publish.properties.subscription_ids.first());
}

test "shared subscriptions: one member per message, round-robin, connected members first, no retained" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    try b.publish("job/1", "old", .at_most_once, true); // retained: never sent to a shared subscriber
    var t1 = TestTransport{};
    var t2 = TestTransport{};
    var tn = TestTransport{};
    const s1 = try connect5(&b, &t1, .{ .client_id = "W1" }, 0);
    const s2 = try connectClient(&b, &t2, "W2", 60, 0); // 3.1.1 members work too
    const n = try connectClient(&b, &tn, "N", 60, 0); // an ordinary subscriber beside them
    _ = try send5(&b, s1.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "$share/g/job/+" }} } }, 0);
    try feedSubscribe(&b, s2, 1, &.{.{ .filter = "$share/g/job/+" }});
    try feedSubscribe(&b, n, 1, &.{.{ .filter = "job/+" }});
    try testing.expect((try next5(&t1)).? == .suback);
    try testing.expect((try t2.next()).? == .suback);
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&t1));
    try testing.expectEqual(@as(?packet.Packet, null), try t2.next());
    _ = (try tn.next()).?; // SUBACK
    _ = (try tn.next()).?; // its retained copy

    for (0..4) |_| try b.publish("job/1", "w", .at_most_once, false);
    var got1: usize = 0;
    var got2: usize = 0;
    while (try next5(&t1)) |_| got1 += 1;
    while (try t2.next()) |_| got2 += 1;
    try testing.expectEqual(@as(usize, 2), got1);
    try testing.expectEqual(@as(usize, 2), got2);
    var all: usize = 0;
    while (try tn.next()) |_| all += 1;
    try testing.expectEqual(@as(usize, 4), all); // the ordinary subscriber gets every one

    // One member leaves: the other takes everything; the group outlives it.
    var ubuf: [64]u8 = undefined;
    try b.feed(s2, try packet.encodeUnsubscribe(&ubuf, 2, &.{"$share/g/job/+"}));
    _ = try b.process(s2, 1);
    _ = (try t2.next()).?;
    for (0..3) |_| try b.publish("job/2", "w", .at_most_once, false);
    got1 = 0;
    while (try next5(&t1)) |_| got1 += 1;
    try testing.expectEqual(@as(usize, 3), got1);
    try testing.expectEqual(@as(?packet.Packet, null), try t2.next());

    // A malformed one is refused per filter: 0x8F in 5.0, 0x80 in 3.1.1.
    _ = try send5(&b, s1.conn, .{ .subscribe = .{ .packet_id = 3, .filters = &.{.{ .filter = "$share//job" }} } }, 0);
    try testing.expectEqualSlices(u8, &.{0x8F}, (try next5(&t1)).?.suback.codes);
    try feedSubscribe(&b, s2, 3, &.{.{ .filter = "$share/g+/job" }});
    try testing.expectEqualSlices(u8, &.{0x80}, (try t2.next()).?.suback.codes);
}

test "shared subscriptions: an offline session member queues only when no member is connected" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tq = TestTransport{};
    const q = try connect5(&b, &tq, .{ .client_id = "Q", .properties = .{ .session_expiry_interval = 600 } }, 0);
    _ = try send5(&b, q.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "$share/g/t", .qos = .at_least_once }} } }, 0);
    b.remove(q.conn);
    var to = TestTransport{};
    const o = try connect5(&b, &to, .{ .client_id = "O" }, 0);
    _ = try send5(&b, o.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "$share/g/t", .qos = .at_least_once }} } }, 0);
    _ = (try next5(&to)).?;
    try b.publish("t", "1", .at_least_once, false);
    try b.publish("t", "2", .at_least_once, false);
    try testing.expectEqual(@as(?usize, 0), b.sessionQueued("Q"));
    b.remove(o.conn);
    try b.publish("t", "3", .at_least_once, false);
    try testing.expectEqual(@as(?usize, 1), b.sessionQueued("Q"));
}

test "v5 take-over: the superseded 5.0 connection is told, DISCONNECT 0x8E" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const first = try connect5(&b, &t1, .{ .client_id = "same" }, 0);
    var t2 = TestTransport{};
    _ = try connect5(&b, &t2, .{ .client_id = "same" }, 1);
    try testing.expectEqual(packet.ReasonCode.session_taken_over, (try next5(&t1)).?.disconnect.reason_code);
    try testing.expect(t1.closed);
    try testing.expectEqual(Connection.State.disconnected, first.conn.state);
}

test "v5 Will: properties forwarded, Will Delay honoured, cancelled by a return, cut short by the session's end" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ts = TestTransport{};
    const s = try connect5(&b, &ts, .{ .client_id = "S" }, 0);
    _ = try send5(&b, s.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "will/#" }} } }, 0);
    _ = (try next5(&ts)).?;
    const will = packet.Will{ .topic = "will/w", .message = "gone", .properties = .{
        .will_delay_interval = 5,
        .content_type = "text/plain",
        .user_properties = .{ .items = &.{.{ .name = "why", .value = "lost" }} },
    } };

    // Delayed: nothing until the delay has run out.
    var t1 = TestTransport{};
    const w1 = try connect5(&b, &t1, .{ .client_id = "w", .will = will, .properties = .{ .session_expiry_interval = 600 } }, 0);
    b.remove(w1.conn);
    try testing.expectEqual(@as(usize, 0), b.publishDueWills(4_999));
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&ts));
    try testing.expectEqual(@as(usize, 1), b.publishDueWills(5_000));
    const got = (try next5(&ts)).?.publish;
    try testing.expectEqualStrings("gone", got.payload);
    try testing.expectEqualStrings("text/plain", got.properties.content_type.?);
    try testing.expectEqual(@as(usize, 1), got.properties.user_properties.count());

    // Back in time: no Will at all (3.1.3-9).
    var t2 = TestTransport{};
    const w2 = try connect5(&b, &t2, .{ .client_id = "w", .clean_session = false, .will = will, .properties = .{ .session_expiry_interval = 600 } }, 10_000);
    b.remove(w2.conn);
    var t3 = TestTransport{};
    const w3 = try connect5(&b, &t3, .{ .client_id = "w", .clean_session = false, .properties = .{ .session_expiry_interval = 600 } }, 12_000);
    try testing.expectEqual(@as(usize, 0), b.publishDueWills(20_000));
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&ts));
    _ = try send5(&b, w3.conn, .{ .disconnect = .{} }, 20_001);
    b.remove(w3.conn);

    // The session ends before the delay: the Will goes with it.
    var t4 = TestTransport{};
    var short = will;
    short.properties.will_delay_interval = 60;
    const w4 = try connect5(&b, &t4, .{ .client_id = "x", .will = short, .properties = .{ .session_expiry_interval = 2 } }, 30_000);
    b.remove(w4.conn);
    try testing.expectEqual(@as(usize, 1), b.expireSessions(32_000));
    try testing.expect((try next5(&ts)).? == .publish);

    // DISCONNECT 0x04: a deliberate end that still wants its Will.
    var t5 = TestTransport{};
    const w5 = try connect5(&b, &t5, .{ .client_id = "y", .will = .{ .topic = "will/y", .message = "bye" } }, 0);
    _ = try send5(&b, w5.conn, .{ .disconnect = .{ .reason_code = .disconnect_with_will_message } }, 1);
    b.remove(w5.conn);
    try testing.expectEqualStrings("bye", (try next5(&ts)).?.publish.payload);
}

test "v5 the client's limits: Receive Maximum holds back, Maximum Packet Size drops" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tc = TestTransport{};
    const c = try connect5(&b, &tc, .{ .client_id = "C", .properties = .{ .receive_maximum = 1, .maximum_packet_size = 40 } }, 0);
    _ = try send5(&b, c.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "t", .qos = .at_least_once }} } }, 0);
    _ = (try next5(&tc)).?;
    try b.publish("t", "1", .at_least_once, false);
    try b.publish("t", "2", .at_least_once, false); // a second unacknowledged: waits for the first's PUBACK
    const held = (try next5(&tc)).?.publish;
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&tc));
    _ = try send5(&b, c.conn, .{ .puback = .{ .packet_id = held.packet_id } }, 1);
    try testing.expectEqualStrings("2", (try next5(&tc)).?.publish.payload);
    try b.publish("t", strRepeat("x", 50), .at_most_once, false); // larger than the client takes
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&tc));
    try testing.expectEqual(@as(u64, 1), b.oversizeDrops());

    // A persistent session waits instead: the second goes on the first's PUBACK.
    var tq = TestTransport{};
    const q = try connect5(&b, &tq, .{ .client_id = "Q", .properties = .{ .receive_maximum = 1, .session_expiry_interval = 60 } }, 0);
    _ = try send5(&b, q.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "u", .qos = .at_least_once }} } }, 0);
    _ = (try next5(&tq)).?;
    try b.publish("u", "1", .at_least_once, false);
    try b.publish("u", "2", .at_least_once, false);
    const first = (try next5(&tq)).?.publish;
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&tq));
    _ = try send5(&b, q.conn, .{ .puback = .{ .packet_id = first.packet_id } }, 1);
    try testing.expectEqualStrings("2", (try next5(&tq)).?.publish.payload);
}

test "v5 violations end with a DISCONNECT naming them" {
    var b = Broker.init(testing.allocator, .{ .maximum_qos = .at_least_once });
    defer b.deinit();
    var t1 = TestTransport{};
    const a = try connect5(&b, &t1, .{ .client_id = "a" }, 0);
    try testing.expectError(error.ProtocolViolation, send5(&b, a.conn, .{ .publish = .{ .topic = "t", .qos = .exactly_once, .packet_id = 1 } }, 1));
    try testing.expectEqual(packet.ReasonCode.qos_not_supported, (try next5(&t1)).?.disconnect.reason_code);
    var t2 = TestTransport{};
    const c = try connect5(&b, &t2, .{ .client_id = "c" }, 0);
    try testing.expectError(error.ProtocolViolation, send5(&b, c.conn, .{ .publish = .{ .topic = "t", .properties = .{ .subscription_ids = .{ .items = &.{1} } } } }, 1));
    try testing.expectEqual(packet.ReasonCode.protocol_error, (try next5(&t2)).?.disconnect.reason_code);
    var t3 = TestTransport{};
    const d = try connect5(&b, &t3, .{ .client_id = "d" }, 0);
    try b.feed(d.conn, &.{ 0x30, 0x03, 0x00, 0x01, 0xFF }); // topic not UTF-8
    try testing.expectError(error.InvalidUtf8, b.process(d.conn, 1));
    try testing.expectEqual(packet.ReasonCode.malformed_packet, (try next5(&t3)).?.disconnect.reason_code);

    var b2 = Broker.init(testing.allocator, .{});
    defer b2.deinit();
    var t4 = TestTransport{};
    const e = try connect5(&b2, &t4, .{ .client_id = "e" }, 0);
    for (1..max_in_flight + 1) |i| _ = try send5(&b2, e.conn, .{ .publish = .{ .topic = "t", .qos = .exactly_once, .packet_id = @intCast(i) } }, 1);
    t4.read_off = t4.len;
    try testing.expectError(error.ProtocolViolation, send5(&b2, e.conn, .{ .publish = .{ .topic = "t", .qos = .exactly_once, .packet_id = max_in_flight + 1 } }, 1));
    try testing.expectEqual(packet.ReasonCode.receive_maximum_exceeded, (try next5(&t4)).?.disconnect.reason_code);
}

test "v5 UNSUBACK: Success, or No subscription existed, per filter" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tt = TestTransport{};
    const c = try connect5(&b, &tt, .{ .client_id = "C" }, 0);
    _ = try send5(&b, c.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "a" }} } }, 0);
    _ = (try next5(&tt)).?;
    _ = try send5(&b, c.conn, .{ .unsubscribe = .{ .packet_id = 2, .filters = &.{ "a", "b" } } }, 0);
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x11 }, (try next5(&tt)).?.unsuback.codes);
}

// ── review: one test per confirmed finding ───────────────────────

const ReentrantAuth = struct {
    b: *Broker,
    other: *Connection,
    other_connect: []const u8,
    fired: bool = false,

    /// While the first CONNECT authenticates, a second one with the same
    /// client id is processed to completion — the interleaving F1 needed.
    fn auth(ctx: ?*anyopaque, req: AuthRequest) AuthDecision {
        const self: *ReentrantAuth = @ptrCast(@alignCast(ctx.?));
        if (!self.fired and std.mem.eql(u8, req.client_id, "dup")) {
            self.fired = true;
            self.b.feed(self.other, self.other_connect) catch {};
            _ = self.b.process(self.other, 2) catch {};
        }
        return .allow;
    }
};

test "review F1: a CONNECT still authenticating is not superseded; the later-finishing one takes over cleanly" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tb = TestTransport{};
    var tc = TestTransport{};
    const first = try b.accept(tb.transport());
    const second = try b.accept(tc.transport());
    var cbuf: [64]u8 = undefined;
    const c_bytes = try packet.encodeConnect(&cbuf, .{ .client_id = "dup", .version = .v5 });
    var ra = ReentrantAuth{ .b = &b, .other = second, .other_connect = c_bytes };
    b.config.authenticateFn = ReentrantAuth.auth;
    b.config.auth_ctx = &ra;
    var bbuf: [64]u8 = undefined;
    try b.feed(first, try packet.encodeConnect(&bbuf, .{ .client_id = "dup", .version = .v5 }));
    try testing.expectEqual(Disposition.keep, try b.process(first, 1));
    // The first connection got its CONNACK, and nothing before it (3.14.0-1).
    try testing.expect((try next5(&tb)).? == .connack);
    try testing.expectEqual(Connection.State.connected, first.state);
    // The second finished first, and was superseded when the first did.
    try testing.expect((try next5(&tc)).? == .connack);
    try testing.expectEqual(packet.ReasonCode.session_taken_over, (try next5(&tc)).?.disconnect.reason_code);
    try testing.expectEqual(Connection.State.disconnected, second.state);
}

test "review F3: session expiry counts from the close, not from the last packet" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tt = TestTransport{};
    const c = try connect5(&b, &tt, .{ .client_id = "idle", .properties = .{ .session_expiry_interval = 60 } }, 0);
    // Keep-alive 0, idle ten minutes (the upkeep moves the broker's clock),
    // then the link drops.
    _ = b.publishDueWills(600_000);
    b.remove(c.conn);
    try testing.expectEqual(@as(usize, 0), b.expireSessions(659_999));
    try testing.expectEqual(@as(usize, 1), b.expireSessions(660_000));
}

test "review F5: only a normal DISCONNECT discards the Will; a failure code publishes it" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ts = TestTransport{};
    const s = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "will" }});
    _ = (try ts.next()).?;
    var tw = TestTransport{};
    const w = try connect5(&b, &tw, .{ .client_id = "w", .will = .{ .topic = "will", .message = "bye" } }, 0);
    _ = try send5(&b, w.conn, .{ .disconnect = .{ .reason_code = .unspecified_error } }, 1);
    b.remove(w.conn);
    try testing.expectEqualStrings("bye", (try ts.next()).?.publish.payload);
}

test "review F6: a resume resends within the new connection's Receive Maximum, the rest as acks free it" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connect5(&b, &t1, .{ .client_id = "r", .properties = .{ .session_expiry_interval = 60 } }, 0);
    _ = try send5(&b, s1.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "t", .qos = .at_least_once }} } }, 0);
    _ = (try next5(&t1)).?;
    for ([_][]const u8{ "1", "2", "3" }) |m| try b.publish("t", m, .at_least_once, false);
    var ids: [3]u16 = undefined;
    for (&ids) |*id| id.* = (try next5(&t1)).?.publish.packet_id;
    b.remove(s1.conn); // none acknowledged

    var t2 = TestTransport{};
    const s2 = try connect5(&b, &t2, .{ .client_id = "r", .clean_session = false, .properties = .{ .session_expiry_interval = 60, .receive_maximum = 1 } }, 1);
    try testing.expect(s2.connack.session_present);
    const first = (try next5(&t2)).?.publish;
    try testing.expect(first.dup);
    try testing.expectEqual(ids[0], first.packet_id);
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&t2)); // the window is 1
    _ = try send5(&b, s2.conn, .{ .puback = .{ .packet_id = ids[0] } }, 2);
    const second = (try next5(&t2)).?.publish;
    try testing.expect(second.dup);
    try testing.expectEqual(ids[1], second.packet_id);
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&t2));
}

test "review F7: deinit frees a discarded session a connection still holds" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit(); // testing.allocator reports the leak if not
    var t1 = TestTransport{};
    _ = try connectSession(&b, &t1, "k", false, 0);
    var t2 = TestTransport{};
    _ = try connectClient(&b, &t2, "k", 60, 1); // clean take-over: the session is discarded
    try testing.expectEqual(@as(usize, 0), b.sessionCount());
}

test "review F8: expired retained and queued messages are swept, not left holding the caps" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tq = TestTransport{};
    const q = try connect5(&b, &tq, .{ .client_id = "q", .properties = .{ .session_expiry_interval = 600 } }, 0);
    _ = try send5(&b, q.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "t", .qos = .at_least_once }} } }, 0);
    b.remove(q.conn);
    try b.publishWith("t", "short", .{ .qos = .at_least_once, .retain = true, .message_expiry_s = 5, .now = 0 });
    try testing.expectEqual(@as(usize, 1), b.retained.items.len);
    try testing.expectEqual(@as(?usize, 1), b.sessionQueued("q"));
    _ = b.expireSessions(5_000);
    try testing.expectEqual(@as(usize, 0), b.retained.items.len);
    try testing.expectEqual(@as(?usize, 0), b.sessionQueued("q"));
    try testing.expectEqual(@as(u64, 2), b.messagesExpired());
    try testing.expectEqual(@as(usize, 0), b.retainedBytes());
    try testing.expectEqual(@as(usize, 0), b.queued_total.load(.monotonic)); // the swept queue gave its bytes back
}

test "review F11: a PUBREC for a QoS 1 id is an unknown QoS 2 id (0x92), and changes nothing" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tt = TestTransport{};
    const c = try connect5(&b, &tt, .{ .client_id = "c" }, 0);
    _ = try send5(&b, c.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "t", .qos = .at_least_once }} } }, 0);
    _ = (try next5(&tt)).?;
    try b.publish("t", "x", .at_least_once, false);
    const id = (try next5(&tt)).?.publish.packet_id;
    _ = try send5(&b, c.conn, .{ .pubrec = .{ .packet_id = id } }, 1);
    try testing.expectEqual(packet.ReasonCode.packet_identifier_not_found, (try next5(&tt)).?.pubrel.reason_code);
    try testing.expectEqual(Outbound.Phase.puback, c.conn.pendingPhase(id).?);
}

// ── operator limits, payload format, Reason Strings, $SYS (R6, R8, R1) ──────

test "max_keepalive_s: 5.0 gets Server Keep Alive and is held to it; 3.1.1 is refused 'identifier rejected'" {
    var b = Broker.init(testing.allocator, .{ .max_keepalive_s = 30 });
    defer b.deinit();

    var t1 = TestTransport{};
    const long = try connect5(&b, &t1, .{ .client_id = "long", .keep_alive_s = 120 }, 0);
    try testing.expectEqual(@as(?u16, 30), long.connack.properties.server_keep_alive);
    try testing.expectEqual(@as(u16, 30), long.conn.keepAlive());
    try testing.expect(!b.keepAliveExpired(long.conn, 45_000)); // 1.5 x 30 s
    try testing.expect(b.keepAliveExpired(long.conn, 45_001));

    var t2 = TestTransport{};
    const infinite = try connect5(&b, &t2, .{ .client_id = "inf", .keep_alive_s = 0 }, 0);
    try testing.expectEqual(@as(?u16, 30), infinite.connack.properties.server_keep_alive);
    try testing.expect(b.keepAliveExpired(infinite.conn, 45_001));

    // Within the limit: kept, nothing announced.
    var t3 = TestTransport{};
    const ok = try connect5(&b, &t3, .{ .client_id = "ok", .keep_alive_s = 20 }, 0);
    try testing.expectEqual(@as(?u16, null), ok.connack.properties.server_keep_alive);
    try testing.expectEqual(@as(u16, 20), ok.conn.keepAlive());

    // 3.1.1 cannot be told: asking for more (or for 0) is refused.
    for ([_]u16{ 60, 0 }) |ka| {
        var t4 = TestTransport{};
        try testing.expectError(error.Refused, connectRaw(&b, &t4, .{ .client_id = "old", .keep_alive_s = ka }));
        const p = (try t4.next()).?;
        try testing.expectEqual(packet.ConnectReturnCode.identifier_rejected, p.connack.return_code);
    }
    var t5 = TestTransport{};
    _ = try connectClient(&b, &t5, "old-ok", 30, 0);

    // No limit by default: Server Keep Alive is never sent.
    var b0 = Broker.init(testing.allocator, .{});
    defer b0.deinit();
    var t6 = TestTransport{};
    const free = try connect5(&b0, &t6, .{ .client_id = "f", .keep_alive_s = 0 }, 0);
    try testing.expectEqual(@as(?u16, null), free.connack.properties.server_keep_alive);
}

test "retain_available = false: CONNACK says so, a retained PUBLISH is refused (0x9A / close), publish too" {
    var b = Broker.init(testing.allocator, .{ .retain_available = false });
    defer b.deinit();
    var t1 = TestTransport{};
    const c = try connect5(&b, &t1, .{ .client_id = "r5" }, 0);
    try testing.expectEqual(@as(?bool, false), c.connack.properties.retain_available);
    // Not retained: fine.
    try testing.expectEqual(Disposition.keep, try send5(&b, c.conn, .{ .publish = .{ .topic = "x", .payload = "1" } }, 1));
    try testing.expectError(error.ProtocolViolation, send5(&b, c.conn, .{ .publish = .{ .topic = "x", .payload = "1", .retain = true } }, 2));
    const d = (try next5(&t1)).?.disconnect;
    try testing.expectEqual(packet.ReasonCode.retain_not_supported, d.reason_code);
    try testing.expectEqualStrings("retain not supported", d.properties.reason_string.?);
    b.remove(c.conn);

    // 3.1.1: the connection is closed (an error out of `process`).
    var t2 = TestTransport{};
    const o = try connectClient(&b, &t2, "r3", 60, 0);
    try testing.expectError(error.ProtocolViolation, feedPublish(&b, o, .{ .topic = "x", .payload = "1", .retain = true }));
    try testing.expectEqual(@as(usize, 0), b.retained.items.len);

    // The server's own publish is held to it, a plain one is not.
    try testing.expectError(error.ProtocolViolation, b.publish("x", "1", .at_most_once, true));
    try b.publish("x", "1", .at_most_once, false);

    // Default: Retain Available is not mentioned, retained publishes work.
    var b0 = Broker.init(testing.allocator, .{});
    defer b0.deinit();
    var t3 = TestTransport{};
    const c0 = try connect5(&b0, &t3, .{ .client_id = "d" }, 0);
    try testing.expectEqual(@as(?bool, null), c0.connack.properties.retain_available);
    try testing.expectEqual(Disposition.keep, try send5(&b0, c0.conn, .{ .publish = .{ .topic = "x", .payload = "1", .retain = true } }, 1));
    try testing.expectEqual(@as(usize, 1), b0.retained.items.len);
}

test "retain_expiry_interval_ms: an aged retained message goes at SUBSCRIBE and at the sweep; its own Message Expiry rules" {
    var b = Broker.init(testing.allocator, .{ .retain_expiry_interval_ms = 1000 });
    defer b.deinit();
    try b.publishWith("r/a", "a", .{ .retain = true, .now = 0 });
    try b.publishWith("r/b", "b", .{ .retain = true, .now = 0 });
    try b.publishWith("r/c", "c", .{ .retain = true, .now = 0, .message_expiry_s = 100 });
    try testing.expectEqual(@as(usize, 3), b.retained.items.len);

    // Young: all three arrive.
    var t1 = TestTransport{};
    const s1 = try connect5(&b, &t1, .{ .client_id = "s1" }, 500);
    _ = try send5(&b, s1.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "r/#" }} } }, 500);
    _ = (try next5(&t1)).?; // SUBACK
    var seen: usize = 0;
    while (try next5(&t1)) |p| {
        try testing.expect(p == .publish);
        seen += 1;
    }
    try testing.expectEqual(@as(usize, 3), seen);

    // Lazy: at 1500 a SUBSCRIBE no longer sees r/a, r/b (aged), still r/c.
    var t2 = TestTransport{};
    const s2 = try connect5(&b, &t2, .{ .client_id = "s2" }, 1500);
    _ = try send5(&b, s2.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "r/#" }} } }, 1500);
    _ = (try next5(&t2)).?;
    const only = (try next5(&t2)).?.publish;
    try testing.expectEqualStrings("r/c", only.topic);
    // The Message Expiry it carries is its own, not the retain interval.
    try testing.expect(only.properties.message_expiry_interval.? > 90);
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&t2));
    try testing.expectEqual(@as(usize, 3), b.retained.items.len); // not yet deleted

    // The caller-driven sweep deletes them, and counts them.
    _ = b.expireSessions(1500);
    try testing.expectEqual(@as(usize, 1), b.retained.items.len);
    try testing.expectEqual(@as(u64, 2), b.messagesExpired());

    // Never, by default.
    var b0 = Broker.init(testing.allocator, .{});
    defer b0.deinit();
    try b0.publishWith("r/a", "a", .{ .retain = true, .now = 0 });
    _ = b0.expireSessions(100_000_000);
    try testing.expectEqual(@as(usize, 1), b0.retained.items.len);
}

test "queue_qos0_messages: QoS 0 is queued for an offline persistent session only when enabled" {
    for ([_]bool{ true, false }) |enabled| {
        var b = Broker.init(testing.allocator, .{ .queue_qos0_messages = enabled });
        defer b.deinit();
        var t1 = TestTransport{};
        const s = try connectSession(&b, &t1, "S", false, 0);
        try feedSubscribe(&b, s.conn, 1, &.{.{ .filter = "q", .qos = .at_least_once }});
        _ = (try t1.next()).?; // SUBACK
        try feedDisconnect(&b, s.conn);
        b.remove(s.conn);

        try b.publish("q", "zero", .at_most_once, false);
        try b.publish("q", "one", .at_least_once, false);
        try testing.expectEqual(@as(?usize, if (enabled) 2 else 1), b.sessionQueued("S"));

        var t2 = TestTransport{};
        const back = try connectSession(&b, &t2, "S", false, 10);
        try testing.expect(back.present);
        if (enabled) {
            const p0 = (try t2.next()).?.publish; // in order, as QoS 0
            try testing.expectEqualStrings("zero", p0.payload);
            try testing.expectEqual(packet.QoS.at_most_once, p0.qos);
        }
        const p1 = (try t2.next()).?.publish;
        try testing.expectEqualStrings("one", p1.payload);
        try testing.expectEqual(packet.QoS.at_least_once, p1.qos);
        try testing.expectEqual(@as(?packet.Packet, null), try t2.next());
        // The QoS 0 one took no window slot: only the QoS 1 is in flight.
        try testing.expectEqual(@as(?usize, 0), b.sessionQueued("S"));
        try testing.expectEqual(@as(usize, 1), back.conn.session.?.inflight.items.len);
    }
}

test "queue_qos0_messages: the queue caps still apply, and an online session is not queued" {
    var b = Broker.init(testing.allocator, .{ .queue_qos0_messages = true, .max_queued_messages = 1 });
    defer b.deinit();
    var t1 = TestTransport{};
    const s = try connectSession(&b, &t1, "S", false, 0);
    try feedSubscribe(&b, s.conn, 1, &.{.{ .filter = "q" }});
    _ = (try t1.next()).?;
    try b.publish("q", "live", .at_most_once, false); // online: straight out
    try testing.expectEqualStrings("live", (try t1.next()).?.publish.payload);
    try testing.expectEqual(@as(?usize, 0), b.sessionQueued("S"));
    try feedDisconnect(&b, s.conn);
    b.remove(s.conn);
    try b.publish("q", "1", .at_most_once, false);
    try b.publish("q", "2", .at_most_once, false);
    try testing.expectEqual(@as(?usize, 1), b.sessionQueued("S"));
    try testing.expectEqual(@as(u64, 1), b.queueDrops());
}

test "payload format: invalid UTF-8 under Payload Format Indicator 1 -> 0x99 (QoS 1/2 ack, QoS 0 DISCONNECT)" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ts = TestTransport{};
    const sub = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, sub, 1, &.{.{ .filter = "p" }});
    _ = (try ts.next()).?;

    var tp = TestTransport{};
    const p = try connect5(&b, &tp, .{ .client_id = "P" }, 0);
    const bad = "ab\xff\xfe";

    // QoS 1: PUBACK 0x99 with a Reason String, nothing delivered.
    _ = try send5(&b, p.conn, .{ .publish = .{ .topic = "p", .payload = bad, .qos = .at_least_once, .packet_id = 1, .properties = .{ .payload_format = .utf8 } } }, 1);
    const ack = (try next5(&tp)).?.puback;
    try testing.expectEqual(packet.ReasonCode.payload_format_invalid, ack.reason_code);
    try testing.expectEqualStrings("payload is not valid UTF-8", ack.properties.reason_string.?);
    try testing.expectEqual(@as(?packet.Packet, null), try ts.next());

    // QoS 2: PUBREC 0x99, the id is free at once.
    _ = try send5(&b, p.conn, .{ .publish = .{ .topic = "p", .payload = bad, .qos = .exactly_once, .packet_id = 2, .properties = .{ .payload_format = .utf8 } } }, 1);
    try testing.expectEqual(packet.ReasonCode.payload_format_invalid, (try next5(&tp)).?.pubrec.reason_code);
    try testing.expectEqual(@as(usize, 0), p.conn.inbound_len);

    // Valid UTF-8, and unspecified format with arbitrary bytes: forwarded.
    _ = try send5(&b, p.conn, .{ .publish = .{ .topic = "p", .payload = "h\xc3\xa9llo", .qos = .at_least_once, .packet_id = 3, .properties = .{ .payload_format = .utf8 } } }, 1);
    try testing.expectEqual(packet.ReasonCode.success, (try next5(&tp)).?.puback.reason_code);
    try testing.expectEqualStrings("h\xc3\xa9llo", (try ts.next()).?.publish.payload);
    _ = try send5(&b, p.conn, .{ .publish = .{ .topic = "p", .payload = bad, .qos = .at_least_once, .packet_id = 4 } }, 1);
    try testing.expectEqual(packet.ReasonCode.success, (try next5(&tp)).?.puback.reason_code);
    try testing.expectEqualSlices(u8, bad, (try ts.next()).?.publish.payload);

    // QoS 0 has no ack: DISCONNECT 0x99.
    try testing.expectError(error.ProtocolViolation, send5(&b, p.conn, .{ .publish = .{ .topic = "p", .payload = bad, .properties = .{ .payload_format = .utf8 } } }, 1));
    try testing.expectEqual(packet.ReasonCode.payload_format_invalid, (try next5(&tp)).?.disconnect.reason_code);
    try testing.expectEqual(@as(?packet.Packet, null), try ts.next());
    b.remove(p.conn);

    // Switched off: forwarded unchecked.
    var b0 = Broker.init(testing.allocator, .{ .validate_payload_format = false });
    defer b0.deinit();
    var t0 = TestTransport{};
    const c0 = try connect5(&b0, &t0, .{ .client_id = "x" }, 0);
    _ = try send5(&b0, c0.conn, .{ .publish = .{ .topic = "p", .payload = bad, .qos = .at_least_once, .packet_id = 1, .properties = .{ .payload_format = .utf8 } } }, 1);
    try testing.expectEqual(packet.ReasonCode.no_matching_subscribers, (try next5(&t0)).?.puback.reason_code);
}

test "Reason Strings: on CONNACK refusals, DISCONNECTs and failure acks; Request Problem Information 0 keeps only the first two" {
    var b = Broker.init(testing.allocator, .{ .authenticateFn = credAuth, .authorizeFn = secretDenyAcl });
    defer b.deinit();

    // CONNACK refusal.
    var t1 = TestTransport{};
    const bad = try connect5(&b, &t1, .{ .client_id = "x", .username = "user", .password = "wrong" }, 0);
    try testing.expectEqual(packet.ReasonCode.bad_user_name_or_password, bad.connack.reason_code);
    try testing.expectEqualStrings("bad user name or password", bad.connack.properties.reason_string.?);
    // ... still there with Request Problem Information 0 (3.1.2.11.7).
    var t2 = TestTransport{};
    const bad0 = try connect5(&b, &t2, .{ .client_id = "x", .username = "user", .password = "wrong", .properties = .{ .request_problem_information = false } }, 0);
    try testing.expect(bad0.connack.properties.reason_string != null);
    // ... but never past the client's Maximum Packet Size.
    var t3 = TestTransport{};
    const tiny = try connect5(&b, &t3, .{ .client_id = "x", .username = "user", .password = "wrong", .properties = .{ .maximum_packet_size = 10 } }, 0);
    try testing.expectEqual(packet.ReasonCode.bad_user_name_or_password, tiny.connack.reason_code);
    try testing.expectEqual(@as(?[]const u8, null), tiny.connack.properties.reason_string);

    // A failure ack: PUBACK 0x87 with a string; none under Problem Info 0.
    var t4 = TestTransport{};
    const c = try connect5(&b, &t4, .{ .client_id = "c", .username = "user", .password = "pw" }, 0);
    _ = try send5(&b, c.conn, .{ .publish = .{ .topic = "secret/x", .qos = .at_least_once, .packet_id = 1 } }, 1);
    const ack = (try next5(&t4)).?.puback;
    try testing.expectEqual(packet.ReasonCode.not_authorized, ack.reason_code);
    try testing.expectEqualStrings("not authorized", ack.properties.reason_string.?);
    // A non-failure ack has none.
    _ = try send5(&b, c.conn, .{ .publish = .{ .topic = "open", .qos = .at_least_once, .packet_id = 2 } }, 1);
    try testing.expectEqual(@as(?[]const u8, null), (try next5(&t4)).?.puback.properties.reason_string);

    var t5 = TestTransport{};
    const q = try connect5(&b, &t5, .{ .client_id = "q", .username = "user", .password = "pw", .properties = .{ .request_problem_information = false } }, 0);
    _ = try send5(&b, q.conn, .{ .publish = .{ .topic = "secret/x", .qos = .at_least_once, .packet_id = 1 } }, 1);
    const ack0 = (try next5(&t5)).?.puback;
    try testing.expectEqual(packet.ReasonCode.not_authorized, ack0.reason_code);
    try testing.expectEqual(@as(?[]const u8, null), ack0.properties.reason_string);
    // The DISCONNECT keeps its string even so.
    try testing.expectError(error.ProtocolViolation, send5(&b, q.conn, .{ .publish = .{ .topic = "t", .properties = .{ .topic_alias = 17 } } }, 1));
    const d = (try next5(&t5)).?.disconnect;
    try testing.expectEqual(packet.ReasonCode.topic_alias_invalid, d.reason_code);
    try testing.expectEqualStrings("topic alias invalid", d.properties.reason_string.?);

    // The ack's string is dropped when it would break the client's limit.
    var t6 = TestTransport{};
    const small = try connect5(&b, &t6, .{ .client_id = "s", .username = "user", .password = "pw", .properties = .{ .maximum_packet_size = 8 } }, 0);
    _ = try send5(&b, small.conn, .{ .publish = .{ .topic = "secret/x", .qos = .at_least_once, .packet_id = 1 } }, 1);
    const ack1 = (try next5(&t6)).?.puback;
    try testing.expectEqual(packet.ReasonCode.not_authorized, ack1.reason_code);
    try testing.expectEqual(@as(?[]const u8, null), ack1.properties.reason_string);
}

const SysSeen = struct {
    topics: [64][]const u8 = undefined,
    payloads: [64][]const u8 = undefined,
    n: usize = 0,

    fn drain(t: *TestTransport) !SysSeen {
        var s: SysSeen = .{};
        while (try t.next()) |p| {
            if (p != .publish) continue;
            s.topics[s.n] = p.publish.topic;
            s.payloads[s.n] = p.publish.payload;
            s.n += 1;
        }
        return s;
    }

    fn get(s: *const SysSeen, name: []const u8) ?[]const u8 {
        for (s.topics[0..s.n], s.payloads[0..s.n]) |t, p| if (std.mem.eql(u8, t, name)) return p;
        return null;
    }

    fn num(s: *const SysSeen, name: []const u8) !u64 {
        return std.fmt.parseInt(u64, s.get(name) orelse return error.TopicMissing, 10);
    }
};

test "$SYS: publishSys publishes the broker's counts as retained topics; a plain '#' never sees them" {
    var b = Broker.init(testing.allocator, .{ .sys_interval_ms = 1000 });
    defer b.deinit();

    var ta = TestTransport{};
    const a = try connectClient(&b, &ta, "A", 60, 0);
    try feedSubscribe(&b, a, 1, &.{.{ .filter = "#" }});
    _ = (try ta.next()).?;
    var tb = TestTransport{};
    const bc = try connectClient(&b, &tb, "B", 60, 0);
    try feedSubscribe(&b, bc, 1, &.{.{ .filter = "t" }});
    _ = (try tb.next()).?;
    var tc = TestTransport{};
    const c = try connectClient(&b, &tc, "C", 60, 0);
    var td = TestTransport{};
    const d = try connectSession(&b, &td, "D", false, 0);
    try feedSubscribe(&b, d.conn, 1, &.{.{ .filter = "d", .qos = .at_least_once }});
    _ = (try td.next()).?;
    var to = TestTransport{};
    const o = try connectClient(&b, &to, "O", 60, 0);
    try feedSubscribe(&b, o, 1, &.{.{ .filter = "$SYS/broker/#" }});
    _ = (try to.next()).?;

    // One retained publish from C reaching A and B; one message queued for
    // the offline session D.
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, c, .{ .topic = "t", .payload = "x", .retain = true }));
    try feedDisconnect(&b, d.conn);
    b.remove(d.conn);
    try b.publish("d", "m", .at_least_once, false);
    try testing.expectEqual(@as(?usize, 1), b.sessionQueued("D"));

    try testing.expectEqual(@as(usize, 45), b.publishSys(2000));
    const r1 = try SysSeen.drain(&to);
    try testing.expectEqual(@as(usize, 45), r1.n);
    try testing.expect(std.mem.startsWith(u8, r1.get("$SYS/broker/version").?, "zig-libs mqtt"));
    try testing.expectEqual(@as(u64, 0), try r1.num("$SYS/broker/uptime"));
    try testing.expectEqual(@as(u64, 4), try r1.num("$SYS/broker/clients/connected")); // A B C O
    try testing.expectEqual(@as(u64, 1), try r1.num("$SYS/broker/clients/disconnected")); // D
    try testing.expectEqual(@as(u64, 5), try r1.num("$SYS/broker/clients/total"));
    try testing.expectEqual(@as(u64, 5), try r1.num("$SYS/broker/clients/maximum")); // D was online with the others
    try testing.expectEqual(@as(u64, 1), try r1.num("$SYS/broker/publish/messages/received"));
    try testing.expectEqual(@as(u64, 3), try r1.num("$SYS/broker/publish/messages/sent")); // "t" to A and B, "d" to A
    try testing.expectEqual(@as(u64, 0), try r1.num("$SYS/broker/publish/messages/dropped"));
    try testing.expectEqual(@as(u64, 4), try r1.num("$SYS/broker/subscriptions/count")); // #, t, d, $SYS/broker/#
    try testing.expectEqual(@as(u64, 1), try r1.num("$SYS/broker/retained messages/count"));
    try testing.expectEqual(@as(u64, 2), try r1.num("$SYS/broker/store/messages/count")); // retained + D's queue
    try testing.expect((try r1.num("$SYS/broker/messages/received")) >= 9);
    try testing.expect((try r1.num("$SYS/broker/messages/sent")) >= 9);
    try testing.expect((try r1.num("$SYS/broker/bytes/received")) > 50);
    try testing.expect((try r1.num("$SYS/broker/bytes/sent")) > 50);
    // The retained "t" (1 + 1 octets) and D's queued message are held; $SYS itself is not counted.
    try testing.expect((try r1.num("$SYS/broker/heap/current")) >= 2);
    try testing.expect((try r1.num("$SYS/broker/heap/maximum")) >= try r1.num("$SYS/broker/heap/current"));
    // The first publication has no earlier one to take a rate against.
    try testing.expectEqualStrings("0.00", r1.get("$SYS/broker/load/messages/received/1min").?);

    // A's '#' got "t" and "d" and nothing from $SYS (4.7.2).
    const seen_a = try SysSeen.drain(&ta);
    try testing.expectEqual(@as(usize, 2), seen_a.n);
    try testing.expectEqualStrings("t", seen_a.topics[0]);
    try testing.expectEqualStrings("d", seen_a.topics[1]);

    // The interval is the caller's to keep; the method keeps it too.
    try testing.expectEqual(@as(usize, 0), b.publishSys(2500));
    try testing.expectEqual(@as(usize, 45), b.publishSys(5000));
    const r2 = try SysSeen.drain(&to);
    try testing.expectEqual(@as(u64, 3), try r2.num("$SYS/broker/uptime"));
    try testing.expect((try r2.num("$SYS/broker/publish/messages/sent")) >= 3 + 45);
    try testing.expectEqual(@as(u64, 1), try r2.num("$SYS/broker/retained messages/count")); // not counting itself

    // Retained: a later subscriber to one topic gets the value at once.
    var te = TestTransport{};
    const e = try connectClient(&b, &te, "E", 60, 6000);
    try feedSubscribe(&b, e, 1, &.{.{ .filter = "$SYS/broker/retained messages/count" }});
    _ = (try te.next()).?;
    const got = (try te.next()).?.publish;
    try testing.expect(got.retain);
    try testing.expectEqualStrings("1", got.payload);
}

test "$SYS: nothing is published with sys_interval_ms = 0 (the default)" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    try testing.expectEqual(@as(usize, 0), b.publishSys(0));
    try testing.expectEqual(@as(usize, 0), b.publishSys(1_000_000));
    try testing.expectEqual(@as(usize, 0), b.retained.items.len);
}

test "$SYS: dropped counts a persistent session's queue overflow; publishSys ignores retain_available" {
    var b = Broker.init(testing.allocator, .{ .sys_interval_ms = 1, .max_queued_messages = 1, .retain_available = false });
    defer b.deinit();
    var t1 = TestTransport{};
    const s = try connectSession(&b, &t1, "S", false, 0);
    try feedSubscribe(&b, s.conn, 1, &.{.{ .filter = "q", .qos = .at_least_once }});
    _ = (try t1.next()).?;
    try feedDisconnect(&b, s.conn);
    b.remove(s.conn);
    try b.publish("q", "1", .at_least_once, false);
    try b.publish("q", "2", .at_least_once, false); // over the cap
    try testing.expectEqual(@as(usize, 45), b.publishSys(10));
    var tw = TestTransport{};
    const w = try connectClient(&b, &tw, "W", 60, 11);
    try feedSubscribe(&b, w, 1, &.{.{ .filter = "$SYS/broker/publish/messages/dropped" }});
    _ = (try tw.next()).?;
    try testing.expectEqualStrings("1", (try tw.next()).?.publish.payload);
}

// ── wave 2: clean-session queue, persistence seam ───────────────────────────

fn fmtNum(buf: []u8, i: usize) []const u8 {
    return std.mem.print(buf, "{d}", .{i}) catch unreachable;
}

test "clean session: a QoS 1 subscriber slower than the publisher still gets every message, in order" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ts = TestTransport{};
    const s = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "t", .qos = .at_least_once }});
    _ = (try ts.next()).?;
    const n = 500;
    var nbuf: [8]u8 = undefined;
    for (0..n) |i| try b.publish("t", fmtNum(&nbuf, i), .at_least_once, false);
    try testing.expectEqual(@as(usize, max_in_flight), s.pending_len); // the window, full

    var got: usize = 0;
    var ids: [max_in_flight]u16 = undefined;
    while (got < n) {
        var k: usize = 0;
        while (try ts.next()) |p| {
            try testing.expectEqualStrings(fmtNum(&nbuf, got), p.publish.payload);
            ids[k] = p.publish.packet_id;
            k += 1;
            got += 1;
        }
        try testing.expect(k > 0);
        ts.len = 0;
        ts.read_off = 0;
        for (ids[0..k]) |id| try feedPuback(&b, s, id);
    }
    try testing.expectEqual(@as(usize, n), got);
    try testing.expectEqual(@as(?packet.Packet, null), try ts.next());
    try testing.expectEqual(@as(usize, 0), s.pending_len);
    try testing.expectEqual(@as(u64, 0), b.queueDrops());
}

test "clean session: a QoS 2 subscriber slower than the publisher still gets every message, in order" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ts = TestTransport{};
    const s = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "t", .qos = .exactly_once }});
    _ = (try ts.next()).?;
    const n = 300;
    var nbuf: [8]u8 = undefined;
    for (0..n) |i| try b.publish("t", fmtNum(&nbuf, i), .exactly_once, false);

    var got: usize = 0;
    while (true) {
        var recs: [max_in_flight]u16 = undefined;
        var comps: [max_in_flight]u16 = undefined;
        var nrec: usize = 0;
        var ncomp: usize = 0;
        while (try ts.next()) |p| switch (p) {
            .publish => |m| {
                try testing.expectEqualStrings(fmtNum(&nbuf, got), m.payload);
                recs[nrec] = m.packet_id;
                nrec += 1;
                got += 1;
            },
            .pubrel => |r| {
                comps[ncomp] = r.packet_id;
                ncomp += 1;
            },
            else => {},
        };
        ts.len = 0;
        ts.read_off = 0;
        if (nrec == 0 and ncomp == 0) break;
        for (recs[0..nrec]) |id| try feedAck(&b, s, .pubrec, id);
        for (comps[0..ncomp]) |id| try feedAck(&b, s, .pubcomp, id);
    }
    try testing.expectEqual(@as(usize, n), got);
    try testing.expectEqual(@as(usize, 0), s.pending_len);
    try testing.expectEqual(@as(u64, 0), b.queueDrops());
}

test "clean session: a delivery lost because its queue cannot be made counts in queueDrops and in $SYS dropped alike" {
    // The OOM path of `enqueueConn` once bumped `queue_drops` only, so
    // `$SYS/broker/publish/messages/dropped` missed it.
    // Fails exactly the allocation `enqueueConn` makes for the queue (a
    // `Session`), once armed: a FailingAllocator would fail the fan-out's
    // subscriber list first, and `publish` would return OutOfMemory instead.
    const FailSession = struct {
        child: std.mem.Allocator,
        armed: bool = false,
        failed: usize = 0,
        fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.armed and len == @sizeOf(Session) and a.toByteUnits() == @alignOf(Session)) {
                self.failed += 1;
                return null;
            }
            return self.child.rawAlloc(len, a, ra);
        }
        fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.child.rawResize(m, a, n, ra);
        }
        fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.child.rawRemap(m, a, n, ra);
        }
        fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.child.rawFree(m, a, ra);
        }
        fn allocator(self: *@This()) std.mem.Allocator {
            return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
        }
    };
    var fa: FailSession = .{ .child = testing.allocator };
    var b = Broker.init(fa.allocator(), .{});
    defer b.deinit();
    var ts = TestTransport{};
    const s = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "t", .qos = .at_least_once }});
    _ = (try ts.next()).?;
    var nbuf: [8]u8 = undefined;
    for (0..max_in_flight) |i| try b.publish("t", fmtNum(&nbuf, i), .at_least_once, false);
    try testing.expectEqual(@as(usize, max_in_flight), s.pending_len); // the window, full
    try testing.expect(s.eq == null); // no queue yet: the next delivery must make one
    fa.armed = true;
    try b.publish("t", "lost", .at_least_once, false);
    fa.armed = false;
    try testing.expectEqual(@as(usize, 1), fa.failed);
    try testing.expect(s.eq == null);
    try testing.expectEqual(@as(u64, 1), b.queueDrops());
    try testing.expectEqual(b.queueDrops(), @as(u64, b.stats.publish_dropped.load(.monotonic)));
}

test "clean session: the queue is capped by max_queued_messages, counted in queueDrops, and goes with the connection" {
    var b = Broker.init(testing.allocator, .{ .max_queued_messages = 10 });
    defer b.deinit();
    var ts = TestTransport{};
    const s = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "t", .qos = .at_least_once }});
    _ = (try ts.next()).?;
    var nbuf: [8]u8 = undefined;
    for (0..max_in_flight + 15) |i| try b.publish("t", fmtNum(&nbuf, i), .at_least_once, false);
    try testing.expectEqual(@as(u64, 5), b.queueDrops()); // 64 in flight + 10 queued + 5 over
    try testing.expectEqual(b.queueDrops(), @as(u64, b.stats.publish_dropped.load(.monotonic)));
    var first: u16 = 0;
    var sent: usize = 0;
    while (try ts.next()) |p| : (sent += 1) {
        if (sent == 0) first = p.publish.packet_id;
    }
    try testing.expectEqual(@as(usize, max_in_flight), sent);
    // One PUBACK, one more message (the 65th, not a later one).
    try feedPuback(&b, s, first);
    try testing.expectEqualStrings("64", (try ts.next()).?.publish.payload);
    // The rest of the queue is freed with the connection (the allocator checks).
    b.remove(s);
}

test "clean session: 5.0 Receive Maximum is still respected while messages wait" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tc = TestTransport{};
    const c = try connect5(&b, &tc, .{ .client_id = "C", .properties = .{ .receive_maximum = 3 } }, 0);
    _ = try send5(&b, c.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "t", .qos = .at_least_once }} } }, 0);
    _ = (try next5(&tc)).?;
    var nbuf: [8]u8 = undefined;
    for (0..10) |i| try b.publish("t", fmtNum(&nbuf, i), .at_least_once, false);
    var got: usize = 0;
    while (got < 10) {
        var id: u16 = 0;
        var k: usize = 0;
        while (try next5(&tc)) |p| {
            try testing.expectEqualStrings(fmtNum(&nbuf, got), p.publish.payload);
            if (k == 0) id = p.publish.packet_id;
            k += 1;
            got += 1;
        }
        try testing.expect(k <= 3);
        try testing.expect(c.conn.pending_len <= 3);
        tc.len = 0;
        tc.read_off = 0;
        if (got < 10) _ = try send5(&b, c.conn, .{ .puback = .{ .packet_id = id } }, 1);
        try testing.expect(c.conn.pending_len <= 3);
    }
    try testing.expectEqual(@as(u64, 0), b.queueDrops());
}

test "persistence seam: retained messages and a session's queued and in-flight bodies survive an export -> fresh Broker -> restore" {
    var b1 = Broker.init(testing.allocator, .{});
    defer b1.deinit();
    try b1.publishWith("r/1", "one", .{ .retain = true, .now = 0, .properties = .{ .content_type = "text/plain" }, .message_expiry_s = 100 });
    try b1.publishWith("r/2", "two", .{ .retain = true, .now = 0, .qos = .at_least_once });

    var t1 = TestTransport{};
    const s = try connect5(&b1, &t1, .{ .client_id = "S", .clean_session = false, .properties = .{ .session_expiry_interval = 600 } }, 0);
    _ = try send5(&b1, s.conn, .{ .subscribe = .{
        .packet_id = 1,
        .filters = &.{.{ .filter = "q/#", .qos = .exactly_once }},
        .properties = .{ .subscription_ids = .{ .items = &.{7} } },
    } }, 0);
    _ = (try next5(&t1)).?; // SUBACK
    // m1: QoS 2, PUBREC'd (a PUBREL is owed); m2: QoS 1, unacknowledged.
    try b1.publish("q/a", "m1", .exactly_once, false);
    const p1 = (try next5(&t1)).?.publish;
    _ = try send5(&b1, s.conn, .{ .pubrec = .{ .packet_id = p1.packet_id } }, 1);
    _ = (try next5(&t1)).?; // PUBREL
    try b1.publish("q/b", "m2", .at_least_once, false);
    const p2 = (try next5(&t1)).?.publish;
    b1.remove(s.conn);
    // m3, m4 wait in the queue.
    try b1.publishWith("q/c", "m3", .{ .qos = .at_least_once, .properties = .{ .content_type = "application/json" }, .message_expiry_s = 100, .now = 1000 });
    try b1.publish("q/d", "m4", .exactly_once, false);

    // Export (what the caller would write to disk) ...
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const rs = try b1.retainedMessages(arena, 1000);
    try testing.expectEqual(@as(usize, 2), rs.len);
    const st = (try b1.sessionStatesWith(arena, .{ .messages = true, .now = 1000 }))[0];
    try testing.expectEqual(@as(usize, 2), st.queued_messages.len);
    try testing.expectEqual(@as(usize, 2), st.inflight_messages.len);
    try testing.expect(st.inflight_messages[0].released);
    // ... and the cheap form leaves the bodies out, as before.
    try testing.expectEqual(@as(usize, 0), (try b1.sessionStates(arena))[0].queued_messages.len);

    // ... then a restart.
    var b2 = Broker.init(testing.allocator, .{});
    defer b2.deinit();
    try b2.restoreRetained(rs, 1000);
    try b2.restoreSessionWith(st.client_id, st.username, st.subs, st.offline_since_ms.?, .{
        .expiry_interval_s = st.expiry_interval_s,
        .queued_messages = st.queued_messages,
        .inflight_messages = st.inflight_messages,
        .inbound_qos2 = st.inbound_qos2,
        .now_ms = 1000,
    });
    try testing.expectEqual(@as(?usize, 2), b2.sessionQueued("S"));

    // The client comes back: the unfinished exchanges first (PUBREL for m1,
    // m2 again with DUP and its id), then the queue, as before.
    var t2 = TestTransport{};
    const back = try connect5(&b2, &t2, .{ .client_id = "S", .clean_session = false, .properties = .{ .session_expiry_interval = 600 } }, 2000);
    try testing.expect(back.connack.session_present);
    try testing.expectEqual(p1.packet_id, (try next5(&t2)).?.pubrel.packet_id);
    const r2 = (try next5(&t2)).?.publish;
    try testing.expectEqualStrings("m2", r2.payload);
    try testing.expect(r2.dup);
    try testing.expectEqual(p2.packet_id, r2.packet_id);
    try testing.expectEqual(@as(?u32, 7), r2.properties.subscription_ids.first());
    const r3 = (try next5(&t2)).?.publish;
    try testing.expectEqualStrings("m3", r3.payload);
    try testing.expectEqualStrings("application/json", r3.properties.content_type.?);
    try testing.expectEqual(@as(?u32, 99), r3.properties.message_expiry_interval);
    try testing.expectEqual(packet.QoS.at_least_once, r3.qos);
    const r4 = (try next5(&t2)).?.publish;
    try testing.expectEqualStrings("m4", r4.payload);
    try testing.expectEqual(packet.QoS.exactly_once, r4.qos);
    try testing.expectEqual(@as(?packet.Packet, null), try next5(&t2));

    // The retained ones, with their properties and what is left of their expiry.
    var t3 = TestTransport{};
    const o = try connect5(&b2, &t3, .{ .client_id = "O" }, 2000);
    _ = try send5(&b2, o.conn, .{ .subscribe = .{ .packet_id = 1, .filters = &.{.{ .filter = "r/#" }} } }, 2000);
    _ = (try next5(&t3)).?;
    const a = (try next5(&t3)).?.publish;
    try testing.expectEqualStrings("one", a.payload);
    try testing.expectEqualStrings("text/plain", a.properties.content_type.?);
    try testing.expectEqual(@as(?u32, 98), a.properties.message_expiry_interval);
    try testing.expect(a.retain);
    try testing.expectEqualStrings("two", (try next5(&t3)).?.publish.payload);
}

test "persistence seam: restore refuses what no publish could have produced, and stores nothing" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    try testing.expectError(error.InvalidMessage, b.restoreRetained(&.{.{ .topic = "a/#", .payload = "x", .qos = .at_most_once }}, 0));
    try testing.expectError(error.InvalidMessage, b.restoreRetained(&.{.{ .topic = "a", .payload = "", .qos = .at_most_once }}, 0));
    try testing.expectError(error.InvalidMessage, b.restoreRetained(&.{.{ .topic = "a", .payload = "x", .qos = .at_most_once, .props = "\xff" }}, 0));
    try testing.expectEqual(@as(usize, 0), b.retained.items.len);
    const no_id: []const Broker.MessageState = &.{.{ .topic = "a", .payload = "x", .qos = .at_least_once }};
    try testing.expectError(error.InvalidMessage, b.restoreSessionWith("S", null, &.{}, 0, .{ .inflight_messages = no_id }));
    try testing.expectEqual(@as(usize, 0), b.sessionCount());
    // The old API is untouched.
    try b.restoreSession("S", null, &.{}, 0);
    try testing.expectEqual(@as(usize, 1), b.sessionCount());
}

// ── wave 3: extended authentication, delivery-time read ACL ─────────────────

/// A two-step challenge/response, SCRAM-shaped: "DUMMY". CONNECT -> challenge;
/// the right answer -> success with server data. Re-authentication asks a
/// second challenge, answered by "answer2".
fn dummyExtAuth(ctx: ?*anyopaque, req: ExtAuthRequest) ExtAuthResult {
    _ = ctx;
    if (!std.mem.eql(u8, req.method, "DUMMY")) return .unsupported_method;
    switch (req.phase) {
        .connect => {
            req.state[0] = 1;
            return .{ .continue_auth = "challenge" };
        },
        .reauth => {
            req.state[0] = 2;
            return .{ .continue_auth = "c2" };
        },
        .continue_auth => {
            const d = req.data orelse return .deny;
            if (req.state[0] == 1 and std.mem.eql(u8, d, "answer")) return .{ .success = "server-final" };
            if (req.state[0] == 2 and std.mem.eql(u8, d, "answer2")) return .{ .success = null };
            return .deny;
        },
    }
}

fn startExt(b: *Broker, tt: *TestTransport, method: []const u8, username: ?[]const u8, password: ?[]const u8) !*Connection {
    const conn = try b.accept(tt.transport());
    var buf: [256]u8 = undefined;
    try b.feed(conn, try packet.encodePacket(&buf, .v5, .{ .connect = .{
        .client_id = "ext",
        .version = .v5,
        .username = username,
        .password = password,
        .properties = .{ .authentication_method = method },
    } }));
    try testing.expectEqual(Disposition.keep, try b.process(conn, 0));
    return conn;
}

fn authPacket(code: packet.ReasonCode, method: []const u8, data: ?[]const u8) packet.Packet {
    return .{ .auth = .{ .reason_code = code, .properties = .{ .authentication_method = method, .authentication_data = data } } };
}

test "extended auth: a two-step exchange at CONNECT succeeds; CONNACK carries the method and the server's data" {
    var b = Broker.init(testing.allocator, .{ .extendedAuthFn = dummyExtAuth });
    defer b.deinit();
    var tt = TestTransport{};
    const conn = try startExt(&b, &tt, "DUMMY", null, null);
    const ch = (try next5(&tt)).?.auth;
    try testing.expectEqual(packet.ReasonCode.continue_authentication, ch.reason_code);
    try testing.expectEqualStrings("DUMMY", ch.properties.authentication_method.?);
    try testing.expectEqualStrings("challenge", ch.properties.authentication_data.?);
    try testing.expectEqual(Connection.State.awaiting_connect, conn.state);

    try testing.expectEqual(Disposition.keep, try send5(&b, conn, authPacket(.continue_authentication, "DUMMY", "answer"), 1));
    const ack = (try next5(&tt)).?.connack;
    try testing.expectEqual(packet.ReasonCode.success, ack.reason_code);
    try testing.expectEqualStrings("DUMMY", ack.properties.authentication_method.?);
    try testing.expectEqualStrings("server-final", ack.properties.authentication_data.?);
    try testing.expectEqual(Connection.State.connected, conn.state);
    try testing.expectEqualStrings("ext", conn.clientId());

    // Ordinary traffic works.
    try testing.expectEqual(Disposition.keep, try send5(&b, conn, .{ .publish = .{ .topic = "x", .payload = "1", .qos = .at_least_once, .packet_id = 1 } }, 2));
    try testing.expect((try next5(&tt)).? == .puback);
}

test "extended auth: wrong response, unsupported method, method mismatch, out-of-sequence AUTH" {
    var b = Broker.init(testing.allocator, .{ .extendedAuthFn = dummyExtAuth });
    defer b.deinit();

    var t1 = TestTransport{};
    const c1 = try startExt(&b, &t1, "DUMMY", null, null);
    _ = (try next5(&t1)).?;
    try testing.expectEqual(Disposition.close, try send5(&b, c1, authPacket(.continue_authentication, "DUMMY", "wrong"), 1));
    try testing.expectEqual(packet.ReasonCode.not_authorized, (try next5(&t1)).?.connack.reason_code);

    // A method the hook does not know.
    var t2 = TestTransport{};
    const accepted = try b.accept(t2.transport());
    var buf: [128]u8 = undefined;
    try b.feed(accepted, try packet.encodePacket(&buf, .v5, .{ .connect = .{ .client_id = "u", .version = .v5, .properties = .{ .authentication_method = "NOPE" } } }));
    try testing.expectEqual(Disposition.close, try b.process(accepted, 0));
    try testing.expectEqual(packet.ReasonCode.bad_authentication_method, (try next5(&t2)).?.connack.reason_code);

    // Another method in the AUTH: a protocol error.
    var t3 = TestTransport{};
    const c3 = try startExt(&b, &t3, "DUMMY", null, null);
    _ = (try next5(&t3)).?;
    try testing.expectError(error.ProtocolViolation, send5(&b, c3, authPacket(.continue_authentication, "OTHER", "answer"), 1));

    // AUTH 0x19 before the CONNECT is through: out of sequence.
    var t4 = TestTransport{};
    const c4 = try startExt(&b, &t4, "DUMMY", null, null);
    _ = (try next5(&t4)).?;
    try testing.expectError(error.ProtocolViolation, send5(&b, c4, authPacket(.re_authenticate, "DUMMY", null), 1));
}

test "extended auth: while it runs only AUTH is accepted -- a PUBLISH is a protocol error; the plain hook follows" {
    var b = Broker.init(testing.allocator, .{ .extendedAuthFn = dummyExtAuth, .authenticateFn = credAuth });
    defer b.deinit();
    var t1 = TestTransport{};
    const c1 = try startExt(&b, &t1, "DUMMY", "user", "pw");
    _ = (try next5(&t1)).?;
    try testing.expectError(error.ProtocolViolation, send5(&b, c1, .{ .publish = .{ .topic = "x", .payload = "1" } }, 1));

    // Extended auth first, then username/password: both must pass.
    var t2 = TestTransport{};
    const c2 = try startExt(&b, &t2, "DUMMY", "user", "wrong");
    _ = (try next5(&t2)).?;
    try testing.expectEqual(Disposition.close, try send5(&b, c2, authPacket(.continue_authentication, "DUMMY", "answer"), 1));
    try testing.expectEqual(packet.ReasonCode.bad_user_name_or_password, (try next5(&t2)).?.connack.reason_code);

    var t3 = TestTransport{};
    const c3 = try startExt(&b, &t3, "DUMMY", "user", "pw");
    _ = (try next5(&t3)).?;
    try testing.expectEqual(Disposition.keep, try send5(&b, c3, authPacket(.continue_authentication, "DUMMY", "answer"), 1));
    try testing.expectEqual(packet.ReasonCode.success, (try next5(&t3)).?.connack.reason_code);
}

test "extended auth: re-authentication keeps the connection on success, DISCONNECT 0x87 on failure" {
    var b = Broker.init(testing.allocator, .{ .extendedAuthFn = dummyExtAuth });
    defer b.deinit();
    var tt = TestTransport{};
    const conn = try startExt(&b, &tt, "DUMMY", null, null);
    _ = (try next5(&tt)).?;
    _ = try send5(&b, conn, authPacket(.continue_authentication, "DUMMY", "answer"), 1);
    _ = (try next5(&tt)).?; // CONNACK

    // Success: AUTH 0x19 -> challenge -> answer -> AUTH 0x00, still connected.
    try testing.expectEqual(Disposition.keep, try send5(&b, conn, authPacket(.re_authenticate, "DUMMY", null), 2));
    try testing.expectEqualStrings("c2", (try next5(&tt)).?.auth.properties.authentication_data.?);
    try testing.expectEqual(Disposition.keep, try send5(&b, conn, authPacket(.continue_authentication, "DUMMY", "answer2"), 3));
    try testing.expectEqual(packet.ReasonCode.success, (try next5(&tt)).?.auth.reason_code);
    try testing.expectEqual(Connection.State.connected, conn.state);
    try testing.expectEqual(Disposition.keep, try send5(&b, conn, .{ .publish = .{ .topic = "x", .payload = "1" } }, 4));

    // Failure: DISCONNECT 0x87.
    _ = try send5(&b, conn, authPacket(.re_authenticate, "DUMMY", null), 5);
    _ = (try next5(&tt)).?;
    try testing.expectError(error.ProtocolViolation, send5(&b, conn, authPacket(.continue_authentication, "DUMMY", "bad"), 6));
    try testing.expectEqual(packet.ReasonCode.not_authorized, (try next5(&tt)).?.disconnect.reason_code);
    b.remove(conn);

    // A connection that never used a method cannot re-authenticate.
    var t2 = TestTransport{};
    const plain = try connect5(&b, &t2, .{ .client_id = "plain" }, 0);
    try testing.expectError(error.ProtocolViolation, send5(&b, plain.conn, authPacket(.re_authenticate, "DUMMY", null), 1));
    try testing.expectEqual(packet.ReasonCode.protocol_error, (try next5(&t2)).?.disconnect.reason_code);
}

fn privateDenyAcl(ctx: ?*anyopaque, req: AclRequest) bool {
    _ = ctx;
    return !(req.operation == .subscribe and std.mem.startsWith(u8, req.topic, "private/"));
}

test "acl_check_delivery: a '#' subscriber is not delivered a denied topic, live or retained" {
    var b = Broker.init(testing.allocator, .{ .authorizeFn = privateDenyAcl, .acl_check_delivery = true });
    defer b.deinit();
    try b.publish("private/r", "old", .at_most_once, true);
    try b.publish("public/r", "old", .at_most_once, true);

    var ts = TestTransport{};
    const s = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "#" }});
    _ = (try ts.next()).?; // SUBACK
    try testing.expectEqualStrings("public/r", (try ts.next()).?.publish.topic); // retained: only the allowed one
    try testing.expectEqual(@as(?packet.Packet, null), try ts.next());
    try testing.expectEqual(@as(u64, 1), b.aclDeliveryDenials());

    try b.publish("private/x", "1", .at_most_once, false);
    try b.publish("public/y", "2", .at_most_once, false);
    try testing.expectEqualStrings("public/y", (try ts.next()).?.publish.topic);
    try testing.expectEqual(@as(?packet.Packet, null), try ts.next());
    try testing.expectEqual(@as(u64, 2), b.aclDeliveryDenials());

    // A persistent session's queue is held to it too.
    var tq = TestTransport{};
    const q = try connectSession(&b, &tq, "Q", false, 0);
    try feedSubscribe(&b, q.conn, 1, &.{.{ .filter = "#", .qos = .at_least_once }});
    _ = (try tq.next()).?;
    _ = (try tq.next()).?; // the retained public/r
    b.remove(q.conn);
    try b.publish("private/z", "1", .at_least_once, false);
    try testing.expectEqual(@as(?usize, 0), b.sessionQueued("Q"));
}

test "acl_check_delivery: off by default -- the same subscriber gets everything" {
    var b = Broker.init(testing.allocator, .{ .authorizeFn = privateDenyAcl });
    defer b.deinit();
    var ts = TestTransport{};
    const s = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "#" }});
    _ = (try ts.next()).?;
    try b.publish("private/x", "1", .at_most_once, false);
    try testing.expectEqualStrings("private/x", (try ts.next()).?.publish.topic);
    try testing.expectEqual(@as(u64, 0), b.aclDeliveryDenials());
}

// ── wave 3b ─────────────────────────────────────────────────────────────────

fn groupAcl(ctx: ?*anyopaque, req: AclRequest) bool {
    _ = ctx;
    if (req.operation != .subscribe) return true;
    if (std.mem.eql(u8, req.topic, "g/none")) return false; // nobody
    return !(std.mem.eql(u8, req.client_id, "A") and std.mem.eql(u8, req.topic, "g/x"));
}

test "acl_check_delivery: a Shared Subscription passes over a denied member to the next; 0x10 counts real deliveries" {
    var b = Broker.init(testing.allocator, .{ .authorizeFn = groupAcl, .acl_check_delivery = true });
    defer b.deinit();
    var ta = TestTransport{};
    const a = try connectClient(&b, &ta, "A", 60, 0);
    try feedSubscribe(&b, a, 1, &.{.{ .filter = "$share/grp/g/#" }});
    _ = (try ta.next()).?;
    var tb = TestTransport{};
    const bb = try connectClient(&b, &tb, "B", 60, 0);
    try feedSubscribe(&b, bb, 1, &.{.{ .filter = "$share/grp/g/#" }});
    _ = (try tb.next()).?;

    var tp = TestTransport{};
    const p = try connect5(&b, &tp, .{ .client_id = "P" }, 0);
    // Rotation alone would give A every other message; A is denied "g/x", so
    // B gets all four.
    for (0..4) |i| {
        _ = try send5(&b, p.conn, .{ .publish = .{ .topic = "g/x", .payload = "m", .qos = .at_least_once, .packet_id = @intCast(i + 1) } }, 1);
        try testing.expectEqual(packet.ReasonCode.success, (try next5(&tp)).?.puback.reason_code);
        try testing.expectEqualStrings("g/x", (try tb.next()).?.publish.topic);
    }
    try testing.expectEqual(@as(?packet.Packet, null), try ta.next());
    try testing.expect(b.aclDeliveryDenials() >= 1);

    // Another topic: A is served again.
    var got_a = false;
    for (0..2) |_| {
        try b.publish("g/y", "m", .at_most_once, false);
        if (try ta.next()) |_| got_a = true;
        _ = try tb.next();
    }
    try testing.expect(got_a);

    // Denied to every member: nothing is delivered, and the publisher is told so.
    _ = try send5(&b, p.conn, .{ .publish = .{ .topic = "g/none", .payload = "m", .qos = .at_least_once, .packet_id = 9 } }, 1);
    try testing.expectEqual(packet.ReasonCode.no_matching_subscribers, (try next5(&tp)).?.puback.reason_code);
    try testing.expectEqual(@as(?packet.Packet, null), try ta.next());
    try testing.expectEqual(@as(?packet.Packet, null), try tb.next());
}

const IdSeen = struct {
    buf: [64]u8 = undefined,
    len: usize = 0,
};

fn idRecordingAuth(ctx: ?*anyopaque, req: ExtAuthRequest) ExtAuthResult {
    const seen: *IdSeen = @ptrCast(@alignCast(ctx.?));
    if (req.phase == .connect) {
        @memcpy(seen.buf[0..req.client_id.len], req.client_id);
        seen.len = req.client_id.len;
        return .{ .continue_auth = null };
    }
    return .{ .success = null };
}

test "extended auth with an empty client id: one id, seen by the hook and kept by the connection" {
    var seen: IdSeen = .{};
    var b = Broker.init(testing.allocator, .{ .extendedAuthFn = idRecordingAuth, .ext_auth_ctx = &seen });
    defer b.deinit();
    var tt = TestTransport{};
    const conn = try b.accept(tt.transport());
    var buf: [128]u8 = undefined;
    try b.feed(conn, try packet.encodePacket(&buf, .v5, .{ .connect = .{ .client_id = "", .version = .v5, .properties = .{ .authentication_method = "M" } } }));
    try testing.expectEqual(Disposition.keep, try b.process(conn, 0));
    _ = (try next5(&tt)).?; // AUTH 0x18
    try testing.expectEqual(Disposition.keep, try send5(&b, conn, authPacket(.continue_authentication, "M", null), 1));
    const ack = (try next5(&tt)).?.connack;
    try testing.expectEqual(packet.ReasonCode.success, ack.reason_code);
    try testing.expectEqualStrings(seen.buf[0..seen.len], conn.clientId());
    try testing.expectEqualStrings(conn.clientId(), ack.properties.assigned_client_identifier.?);
    try testing.expectEqual(@as(u64, 1), b.next_auto_id); // generated once
}

// ── review fixes (H1, M1-M3, L1, L6, L7, L9) ────────────────────────────────

fn instantAuth(ctx: ?*anyopaque, req: ExtAuthRequest) ExtAuthResult {
    _ = ctx;
    _ = req;
    return .{ .success = null };
}

test "review H1: a failed AUTH write after the CONNECT frees the saved copy once (double free on the old code)" {
    var b = Broker.init(testing.allocator, .{ .extendedAuthFn = dummyExtAuth });
    defer b.deinit();
    var tt = TestTransport{ .fail = true };
    const conn = try b.accept(tt.transport());
    var buf: [128]u8 = undefined;
    try b.feed(conn, try packet.encodePacket(&buf, .v5, .{ .connect = .{ .client_id = "e", .version = .v5, .properties = .{ .authentication_method = "DUMMY" } } }));
    try testing.expectError(error.TransportFailed, b.process(conn, 0));
    b.remove(conn);
}

test "review H1: hook success at CONNECT, then a failing second pass (wildcard Will) frees the saved copy once" {
    var b = Broker.init(testing.allocator, .{ .extendedAuthFn = instantAuth });
    defer b.deinit();
    var tt = TestTransport{};
    const conn = try b.accept(tt.transport());
    var buf: [128]u8 = undefined;
    try b.feed(conn, try packet.encodePacket(&buf, .v5, .{ .connect = .{
        .client_id = "e",
        .version = .v5,
        .will = .{ .topic = "a/#", .message = "x" },
        .properties = .{ .authentication_method = "M" },
    } }));
    try testing.expectError(error.ProtocolViolation, b.process(conn, 0));
    b.remove(conn);
}

fn tokenAuth(ctx: ?*anyopaque, req: ExtAuthRequest) ExtAuthResult {
    _ = ctx;
    const d = req.data orelse return .deny;
    if (std.mem.eql(u8, d, "alice-token")) return .{ .success_as = .{ .principal = "alice" } };
    if (std.mem.eql(u8, d, "bob-token")) return .{ .success_as = .{ .principal = "bob" } };
    return .deny;
}

fn connectToken(b: *Broker, tt: *TestTransport, token: []const u8) !*Connection {
    const conn = try b.accept(tt.transport());
    var buf: [128]u8 = undefined;
    try b.feed(conn, try packet.encodePacket(&buf, .v5, .{ .connect = .{
        .client_id = "X",
        .version = .v5,
        .clean_session = false,
        .properties = .{ .authentication_method = "T", .authentication_data = token, .session_expiry_interval = 60 },
    } }));
    _ = try b.process(conn, 0);
    return conn;
}

test "review M1: a principal from the hook owns the session; another token holder with the same client id is refused" {
    var b = Broker.init(testing.allocator, .{ .extendedAuthFn = tokenAuth });
    defer b.deinit();
    var ta = TestTransport{};
    const alice = try connectToken(&b, &ta, "alice-token");
    try testing.expectEqual(packet.ReasonCode.success, (try next5(&ta)).?.connack.reason_code);
    try testing.expectEqualStrings("alice", alice.usernameOpt().?);
    b.remove(alice);

    var tb = TestTransport{};
    _ = try connectToken(&b, &tb, "bob-token");
    try testing.expectEqual(packet.ReasonCode.not_authorized, (try next5(&tb)).?.connack.reason_code);

    var ta2 = TestTransport{};
    _ = try connectToken(&b, &ta2, "alice-token");
    const again = (try next5(&ta2)).?.connack;
    try testing.expect(again.session_present); // alice resumes her own
}

test "review M2: a Will with RETAIN is refused when retain_available = false; restoreRetained too" {
    var b = Broker.init(testing.allocator, .{ .retain_available = false });
    defer b.deinit();
    var t1 = TestTransport{};
    const c = try connect5(&b, &t1, .{ .client_id = "w", .will = .{ .topic = "w", .message = "x", .retain = true } }, 0);
    try testing.expectEqual(packet.ReasonCode.retain_not_supported, c.connack.reason_code);
    var t2 = TestTransport{};
    try testing.expectError(error.Refused, connectRaw(&b, &t2, .{ .client_id = "w3", .will = .{ .topic = "w", .message = "x", .retain = true } }));
    var t3 = TestTransport{};
    const ok = try connect5(&b, &t3, .{ .client_id = "w2", .will = .{ .topic = "w", .message = "x" } }, 0);
    try testing.expectEqual(packet.ReasonCode.success, ok.connack.reason_code);
    try testing.expectError(error.InvalidMessage, b.restoreRetained(&.{.{ .topic = "a", .payload = "x", .qos = .at_most_once }}, 0));
    try b.restoreRetained(&.{}, 0);
}

test "review M3: a client cannot publish (or leave a Will) under $SYS/; the server can" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ts = TestTransport{};
    const s = try connectClient(&b, &ts, "S", 60, 0);
    try feedSubscribe(&b, s, 1, &.{.{ .filter = "$SYS/#" }});
    _ = (try ts.next()).?;
    var tp = TestTransport{};
    const p = try connect5(&b, &tp, .{ .client_id = "P" }, 0);
    _ = try send5(&b, p.conn, .{ .publish = .{ .topic = "$SYS/broker/clients/connected", .payload = "99", .qos = .at_least_once, .packet_id = 1, .retain = true } }, 1);
    try testing.expectEqual(packet.ReasonCode.not_authorized, (try next5(&tp)).?.puback.reason_code);
    _ = try send5(&b, p.conn, .{ .publish = .{ .topic = "$SYS/broker/x", .payload = "1" } }, 1);
    try testing.expectEqual(@as(?packet.Packet, null), try ts.next());
    try testing.expectEqual(@as(usize, 0), b.retained.items.len);

    var t3 = TestTransport{};
    const w = try connect5(&b, &t3, .{ .client_id = "W", .will = .{ .topic = "$SYS/broker/will", .message = "x" } }, 0);
    try testing.expectEqual(packet.ReasonCode.not_authorized, w.connack.reason_code);

    try b.publish("$SYS/broker/x", "1", .at_most_once, false);
    try testing.expectEqualStrings("$SYS/broker/x", (try ts.next()).?.publish.topic);
}

test "review L1: restored queued messages lose released/packet_id; sub ids and inbound ids are validated" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    const bad_sid: []const Broker.MessageState = &.{.{ .topic = "t", .payload = "m", .qos = .at_most_once, .sub_ids = &.{0} }};
    try testing.expectError(error.InvalidMessage, b.restoreSessionWith("S", null, &.{}, 0, .{ .queued_messages = bad_sid }));
    try testing.expectError(error.InvalidMessage, b.restoreSessionWith("S", null, &.{}, 0, .{ .inbound_qos2 = &.{ 3, 3 } }));
    try testing.expectError(error.InvalidMessage, b.restoreSessionWith("S", null, &.{}, 0, .{ .inbound_qos2 = &.{0} }));

    const q: []const Broker.MessageState = &.{.{ .topic = "t", .payload = "m", .qos = .exactly_once, .packet_id = 5, .released = true }};
    try b.restoreSessionWith("S", null, &.{.{ .filter = "t", .qos = .exactly_once }}, 0, .{ .queued_messages = q });
    var t1 = TestTransport{};
    const back = try connect5(&b, &t1, .{ .client_id = "S", .clean_session = false, .properties = .{ .session_expiry_interval = 60 } }, 1);
    try testing.expect(back.connack.session_present);
    const m = (try next5(&t1)).?.publish; // a PUBLISH, not a PUBREL
    try testing.expectEqualStrings("m", m.payload);
    try testing.expect(!back.conn.session.?.inflight.items[0].released);
}

test "review L7: an empty Authentication Method is refused; an AUTH of ours never exceeds the client's Maximum Packet Size" {
    var b = Broker.init(testing.allocator, .{ .extendedAuthFn = dummyExtAuth });
    defer b.deinit();
    var t1 = TestTransport{};
    const c1 = try b.accept(t1.transport());
    var buf: [128]u8 = undefined;
    try b.feed(c1, try packet.encodePacket(&buf, .v5, .{ .connect = .{ .client_id = "e", .version = .v5, .properties = .{ .authentication_method = "" } } }));
    try testing.expectError(error.ProtocolViolation, b.process(c1, 0));

    var t2 = TestTransport{};
    const c2 = try b.accept(t2.transport());
    try b.feed(c2, try packet.encodePacket(&buf, .v5, .{ .connect = .{ .client_id = "e2", .version = .v5, .properties = .{ .authentication_method = "DUMMY", .maximum_packet_size = 10 } } }));
    try testing.expectError(error.PayloadTooLarge, b.process(c2, 0));
    try testing.expectEqual(@as(usize, 0), t2.len); // nothing was written
}

const AclToggle = struct { deny: bool = false };

fn toggleAcl(ctx: ?*anyopaque, req: AclRequest) bool {
    const t: *AclToggle = @ptrCast(@alignCast(ctx.?));
    return !(t.deny and req.operation == .subscribe and std.mem.eql(u8, req.topic, "t"));
}

test "review L9: the delivery ACL is checked again when a persistent session's queue is pumped after a resume" {
    var toggle = AclToggle{};
    var b = Broker.init(testing.allocator, .{ .authorizeFn = toggleAcl, .acl_ctx = &toggle, .acl_check_delivery = true });
    defer b.deinit();
    var t1 = TestTransport{};
    const s = try connectSession(&b, &t1, "S", false, 0);
    try feedSubscribe(&b, s.conn, 1, &.{.{ .filter = "t", .qos = .at_least_once }});
    _ = (try t1.next()).?;
    try feedDisconnect(&b, s.conn);
    b.remove(s.conn);
    try b.publish("t", "m", .at_least_once, false);
    try testing.expectEqual(@as(?usize, 1), b.sessionQueued("S"));
    toggle.deny = true; // revoked while offline
    var t2 = TestTransport{};
    _ = try connectSession(&b, &t2, "S", false, 10);
    try testing.expectEqual(@as(?packet.Packet, null), try t2.next());
    try testing.expectEqual(@as(u64, 1), b.aclDeliveryDenials());
    try testing.expectEqual(@as(?usize, 0), b.sessionQueued("S"));
}

test "review L6: publishSys survives a clock step back, and its retained topics do not age out" {
    var b = Broker.init(testing.allocator, .{ .sys_interval_ms = 1000, .retain_expiry_interval_ms = 100 });
    defer b.deinit();
    try testing.expectEqual(@as(usize, 45), b.publishSys(10_000));
    try testing.expectEqual(@as(usize, 45), b.publishSys(5_000)); // the clock went back
    _ = b.expireSessions(50_000);
    try testing.expectEqual(@as(usize, 45), b.retained.items.len);
    try testing.expectEqual(@as(u64, 0), b.messagesExpired());
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "MQTT 3.1 (MQIsdp) client: accepted as 3.1.1 wire, identifier 1..23, no Session Present" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var buf: [128]u8 = undefined;
    const Probe = struct {
        fn connect(br: *Broker, tt: *TestTransport, bb: []u8, c: packet.Connect) !packet.Connack {
            const conn = try br.accept(tt.transport());
            try br.feed(conn, try packet.encodeConnect(bb, c));
            _ = br.process(conn, 0) catch {};
            const p = (try tt.next()).?;
            return p.connack;
        }
    };
    // A plain 3.1 CONNECT, the bytes of an old client.
    var t1 = TestTransport{};
    const ok = try Probe.connect(&b, &t1, &buf, .{ .client_id = "old-client", .legacy_3_1 = true });
    try testing.expectEqual(packet.ConnectReturnCode.accepted, ok.return_code);
    // 23 characters: accepted; 24, or none: identifier rejected (also with clean session).
    var t2 = TestTransport{};
    const id23 = strRepeat("a", max_client_id_3_1);
    try testing.expectEqual(packet.ConnectReturnCode.accepted, (try Probe.connect(&b, &t2, &buf, .{ .client_id = id23, .legacy_3_1 = true })).return_code);
    var t3 = TestTransport{};
    const id24 = strRepeat("b", max_client_id_3_1 + 1);
    try testing.expectEqual(packet.ConnectReturnCode.identifier_rejected, (try Probe.connect(&b, &t3, &buf, .{ .client_id = id24, .legacy_3_1 = true })).return_code);
    var t4 = TestTransport{};
    try testing.expectEqual(packet.ConnectReturnCode.identifier_rejected, (try Probe.connect(&b, &t4, &buf, .{ .client_id = "", .clean_session = true, .legacy_3_1 = true })).return_code);
    // A 3.1.1 client may use 24 characters and an empty id, as before.
    var t5 = TestTransport{};
    try testing.expectEqual(packet.ConnectReturnCode.accepted, (try Probe.connect(&b, &t5, &buf, .{ .client_id = id24 })).return_code);
    var t6 = TestTransport{};
    try testing.expectEqual(packet.ConnectReturnCode.accepted, (try Probe.connect(&b, &t6, &buf, .{ .client_id = "", .clean_session = true })).return_code);

    // A resumed persistent session: 3.1.1 says Session Present, 3.1 (no such flag) says 0.
    var b2 = Broker.init(testing.allocator, .{});
    defer b2.deinit();
    var a1 = TestTransport{};
    const c1 = try b2.accept(a1.transport());
    try b2.feed(c1, try packet.encodeConnect(&buf, .{ .client_id = "persist", .clean_session = false, .legacy_3_1 = true }));
    _ = try b2.process(c1, 0);
    try testing.expect(!(try a1.next()).?.connack.session_present);
    b2.remove(c1);
    var a2 = TestTransport{};
    const c2 = try b2.accept(a2.transport());
    try b2.feed(c2, try packet.encodeConnect(&buf, .{ .client_id = "persist", .clean_session = false, .legacy_3_1 = true }));
    _ = try b2.process(c2, 0);
    try testing.expect(!(try a2.next()).?.connack.session_present);
    b2.remove(c2);
    var a3 = TestTransport{};
    const c3 = try b2.accept(a3.transport());
    try b2.feed(c3, try packet.encodeConnect(&buf, .{ .client_id = "persist", .clean_session = false }));
    _ = try b2.process(c3, 0);
    try testing.expect((try a3.next()).?.connack.session_present);
}

test "$SYS: load/<metric>/<window> are exponentially weighted per-minute rates, heap/* the held message data" {
    var b = Broker.init(testing.allocator, .{ .sys_interval_ms = 1000 });
    defer b.deinit();
    var to = TestTransport{};
    const o = try connectClient(&b, &to, "O", 60, 0);
    try feedSubscribe(&b, o, 1, &.{.{ .filter = "$SYS/broker/#" }});
    _ = (try to.next()).?;
    try testing.expectEqual(@as(usize, 45), b.publishSys(0));
    _ = try SysSeen.drain(&to);

    // One more socket and CONNECT in the first minute; a retained message of
    // 1 + 4 octets (topic + payload).
    var tx = TestTransport{};
    const x = try connectClient(&b, &tx, "X", 60, 100);
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, x, .{ .topic = "k", .payload = "data", .retain = true }));
    try testing.expectEqual(@as(usize, 45), b.publishSys(60_000));
    const r = try SysSeen.drain(&to);
    // Exactly one minute: rate 1/min, weights 1-e^-1, 1-e^-0.2, 1-e^-(1/15).
    try testing.expectEqualStrings("0.63", r.get("$SYS/broker/load/sockets/1min").?);
    try testing.expectEqualStrings("0.18", r.get("$SYS/broker/load/sockets/5min").?);
    try testing.expectEqualStrings("0.06", r.get("$SYS/broker/load/sockets/15min").?);
    try testing.expectEqualStrings("0.63", r.get("$SYS/broker/load/connections/1min").?);
    // PUBLISH received: one in the minute.
    try testing.expectEqualStrings("0.63", r.get("$SYS/broker/load/publish/received/1min").?);
    try testing.expectEqual(@as(u64, 5), try r.num("$SYS/broker/heap/current"));
    try testing.expectEqual(@as(u64, 5), try r.num("$SYS/broker/heap/maximum"));
    // No traffic in the next minute: the averages decay by e^-1, e^-0.2, e^-(1/15).
    try testing.expectEqual(@as(usize, 45), b.publishSys(120_000));
    const r2 = try SysSeen.drain(&to);
    try testing.expectEqualStrings("0.23", r2.get("$SYS/broker/load/sockets/1min").?); // 0.632 * 0.368
    try testing.expectEqualStrings("0.15", r2.get("$SYS/broker/load/sockets/5min").?); // 0.181 * 0.819
    try testing.expectEqualStrings("0.06", r2.get("$SYS/broker/load/sockets/15min").?);
    // A clock that stepped back does not divide by zero or go negative.
    try testing.expectEqual(@as(usize, 45), b.publishSys(100_000));
    const r3 = try SysSeen.drain(&to);
    try testing.expectEqualStrings("0.23", r3.get("$SYS/broker/load/sockets/1min").?);
    // The peak stays after the retained message is cleared.
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, x, .{ .topic = "k", .payload = "", .retain = true }));
    try testing.expectEqual(@as(usize, 45), b.publishSys(200_000));
    const r4 = try SysSeen.drain(&to);
    try testing.expectEqual(@as(u64, 0), try r4.num("$SYS/broker/heap/current"));
    try testing.expectEqual(@as(u64, 5), try r4.num("$SYS/broker/heap/maximum"));
}

const InlineLog = struct {
    topics: [16][32]u8 = undefined,
    topic_len: [16]usize = undefined,
    payload_first: [16]u8 = undefined,
    retained: [16]bool = undefined,
    n: usize = 0,

    fn record(ctx: ?*anyopaque, t: []const u8, payload: []const u8, retain: bool) void {
        const l: *InlineLog = @ptrCast(@alignCast(ctx.?));
        if (l.n == l.topics.len) return;
        @memcpy(l.topics[l.n][0..t.len], t);
        l.topic_len[l.n] = t.len;
        l.payload_first[l.n] = if (payload.len != 0) payload[0] else 0;
        l.retained[l.n] = retain;
        l.n += 1;
    }

    fn name(l: *const InlineLog, i: usize) []const u8 {
        return l.topics[i][0..l.topic_len[i]];
    }
};

test "InlineSubscriber: filters, retained, server publishes, $SYS, unsubscribe, refusals" {
    var b = Broker.init(testing.allocator, .{ .sys_interval_ms = 1000 });
    defer b.deinit();
    var tc = TestTransport{};
    const c = try connectClient(&b, &tc, "C", 60, 0);
    // A retained message before the subscriber exists.
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, c, .{ .topic = "a/old", .payload = "R", .retain = true }));

    var log: InlineLog = .{};
    var sub: InlineSubscriber = undefined;
    try sub.attach(&b, "inline-1", InlineLog.record, &log, 0);
    try sub.subscribe("a/#", 0);
    // The retained message arrives at subscription time, flagged retained.
    try testing.expectEqual(@as(usize, 1), log.n);
    try testing.expectEqualStrings("a/old", log.name(0));
    try testing.expect(log.retained[0]);
    try testing.expectEqual(@as(u8, 'R'), log.payload_first[0]);

    // A client's PUBLISH, one outside the filter, and the broker's own publish.
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, c, .{ .topic = "a/b", .payload = "1" }));
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, c, .{ .topic = "z", .payload = "2" }));
    try b.publish("a/c/d", "3", .at_most_once, false);
    try testing.expectEqual(@as(usize, 3), log.n);
    try testing.expectEqualStrings("a/b", log.name(1));
    try testing.expectEqualStrings("a/c/d", log.name(2));
    try testing.expect(!log.retained[1]);
    // A QoS 1 publish is delivered at the subscription's QoS 0.
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, c, .{ .topic = "a/q", .payload = "4", .qos = .at_least_once, .packet_id = 9 }));
    try testing.expectEqual(@as(usize, 4), log.n);

    // `$SYS` through the same path.
    try sub.subscribe("$SYS/broker/uptime", 0);
    try testing.expectEqual(@as(usize, 45), b.publishSys(5000));
    try testing.expectEqual(@as(usize, 5), log.n);
    try testing.expectEqualStrings("$SYS/broker/uptime", log.name(4));

    // Unsubscribe stops the deliveries; the filter that remains still works.
    try sub.unsubscribe("a/#", 0);
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, c, .{ .topic = "a/b", .payload = "5" }));
    try testing.expectEqual(@as(usize, 5), log.n);

    // A bad filter is refused by the SUBACK; the subscriber stays usable.
    try testing.expectError(error.Refused, sub.subscribe("a/#/b", 0));
    try sub.subscribe("w/+", 0);
    try b.publish("w/x", "6", .at_most_once, false);
    try testing.expectEqual(@as(usize, 6), log.n);

    // Detached: no more callbacks, and the broker holds no connection of it.
    const before = b.connections.items.len;
    sub.detach();
    try testing.expectEqual(before - 1, b.connections.items.len);
    try b.publish("w/y", "7", .at_most_once, false);
    try testing.expectEqual(@as(usize, 6), log.n);

    // The connection limit is the broker's: a full broker refuses the attach.
    var b2 = Broker.init(testing.allocator, .{ .max_connections = 0 });
    defer b2.deinit();
    var s2: InlineSubscriber = undefined;
    try testing.expectError(error.ConnectionLimitReached, s2.attach(&b2, "x", InlineLog.record, &log, 0));
}

/// A transport that notes whether the broker's registry lock was free while it
/// was being written to or closed (R-MQ-9: a refusal used to be written under it).
const LockProbeTransport = struct {
    broker: *Broker,
    writes: usize = 0,
    closes: usize = 0,
    lock_was_free: bool = true,
    /// the first bytes of the last write
    last: [8]u8 = undefined,
    last_len: usize = 0,

    fn transport(m: *LockProbeTransport) Transport {
        return .{ .ctx = m, .writeFn = writeFn, .closeFn = closeFn };
    }

    fn writeFn(ctx: *anyopaque, bytes: []const u8) TransportError!void {
        const m: *LockProbeTransport = @ptrCast(@alignCast(ctx));
        m.writes += 1;
        m.last_len = @min(bytes.len, m.last.len);
        @memcpy(m.last[0..m.last_len], bytes[0..m.last_len]);
        m.look();
    }

    fn closeFn(ctx: *anyopaque) void {
        const m: *LockProbeTransport = @ptrCast(@alignCast(ctx));
        m.closes += 1;
        m.look();
    }

    fn look(m: *LockProbeTransport) void {
        if (@atomicLoad(std.atomic.Mutex, &m.broker.mutex.state, .acquire) == .locked) m.lock_was_free = false;
    }
};

test "a CONNECT refused for the session limit is written outside the registry lock (R-MQ-9)" {
    var b = Broker.init(testing.allocator, .{ .max_sessions = 1 });
    defer b.deinit();
    var t1 = TestTransport{};
    const first = try b.accept(t1.transport());
    var buf: [128]u8 = undefined;
    try b.feed(first, try packet.encodeConnect(&buf, .{ .client_id = "one", .clean_session = false }));
    _ = try b.process(first, 0);
    try testing.expectEqual(@as(usize, 1), b.sessionCount());

    var probe = LockProbeTransport{ .broker = &b };
    const second = try b.accept(probe.transport());
    try b.feed(second, try packet.encodeConnect(&buf, .{ .client_id = "two", .clean_session = false }));
    try testing.expectEqual(Disposition.close, try b.process(second, 0));
    try testing.expectEqual(@as(usize, 1), probe.writes); // the CONNACK refusal
    try testing.expect(probe.lock_was_free);
    try testing.expectEqual(@as(usize, 1), b.sessionCount());
}

test "a connection superseded by a take-over is closed outside the registry lock, 3.1.1 and 5.0" {
    for ([_]packet.Version{ .v3_1_1, .v5 }) |version| {
        var b = Broker.init(testing.allocator, .{});
        defer b.deinit();
        var buf: [128]u8 = undefined;
        var old = LockProbeTransport{ .broker = &b };
        const first = try b.accept(old.transport());
        try b.feed(first, try packet.encodeConnect(&buf, .{ .client_id = "dup", .version = version }));
        try testing.expectEqual(Disposition.keep, try b.process(first, 0));
        const greeted = old.writes;

        var t2 = TestTransport{};
        const second = try b.accept(t2.transport());
        try b.feed(second, try packet.encodeConnect(&buf, .{ .client_id = "dup", .version = version }));
        try testing.expectEqual(Disposition.keep, try b.process(second, 0));
        try testing.expectEqual(@as(usize, 1), old.closes);
        try testing.expect(old.lock_was_free);
        // 5.0 is told first (DISCONNECT 0x8E), 3.1.1 has no such packet.
        try testing.expectEqual(greeted + @intFromBool(version == .v5), old.writes);
        if (version == .v5) {
            // MQTT 5.0 3.14: fixed header 0xE0, the remaining length, reason code 0x8E (Session taken over, 3.14.2.1).
            try testing.expect(old.last_len >= 3);
            try testing.expectEqual(@as(u8, 0xE0), old.last[0]);
            try testing.expectEqual(@as(usize, old.last_len - 2), old.last[1]);
            try testing.expectEqual(@as(u8, 0x8E), old.last[2]);
        }
        try testing.expectEqual(@as(u32, 0), first.refs.load(.acquire));
        // and the DISCONNECT's write lock is given back
        try testing.expect(first.tx_lock.tryLock());
        first.tx_lock.unlock();
        b.remove(first);
    }
}

test "a take-over leaves a write that is in progress alone: no DISCONNECT while its tx_lock is held, the lock stays its holder's, the close still happens" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var buf: [128]u8 = undefined;
    var old = LockProbeTransport{ .broker = &b };
    const first = try b.accept(old.transport());
    try b.feed(first, try packet.encodeConnect(&buf, .{ .client_id = "dup", .version = .v5 }));
    try testing.expectEqual(Disposition.keep, try b.process(first, 0));
    const greeted = old.writes;
    // A writer that is blocked on the dead peer holds it (the doc comment of `tellSuperseded`).
    try testing.expect(first.tx_lock.tryLock());

    var t2 = TestTransport{};
    const second = try b.accept(t2.transport());
    try b.feed(second, try packet.encodeConnect(&buf, .{ .client_id = "dup", .version = .v5 }));
    try testing.expectEqual(Disposition.keep, try b.process(second, 0));
    try testing.expectEqual(greeted, old.writes);
    try testing.expectEqual(@as(usize, 1), old.closes); // the close is what wakes that writer
    try testing.expect(old.lock_was_free);
    try testing.expect(!first.tx_lock.tryLock()); // still held by the writer, not released by the take-over
    first.tx_lock.unlock();
    try testing.expectEqual(@as(u32, 0), first.refs.load(.acquire));
    b.remove(first);
}

test "Shared Subscription groups live in a trie: wildcard shapes, $-topics, many groups, pruning (R-MQ-7)" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var tp = TestTransport{};
    const pubc = try connectClient(&b, &tp, "P", 60, 0);

    // Many distinct groups on distinct topics, plus the wildcard shapes.
    var ts: [40]TestTransport = undefined;
    var conns: [40]*Connection = undefined;
    for (0..40) |i| {
        ts[i] = .{};
        var idb: [8]u8 = undefined;
        const id = try std.fmt.bufPrint(&idb, "m{d}", .{i});
        conns[i] = try connectClient(&b, &ts[i], id, 60, 0);
        var fb: [32]u8 = undefined;
        const f = try std.fmt.bufPrint(&fb, "$share/g{d}/room/{d}", .{ i, i });
        try feedSubscribe(&b, conns[i], 1, &.{.{ .filter = f }});
        _ = (try ts[i].next()).?;
    }
    // One subscriber per wildcard group (a subscriber in several matching groups
    // gets one copy).
    const wild_filters = [4][]const u8{ "$share/plus/room/+", "$share/hash/room/#", "$share/all/#", "$share/all2/+/#" };
    var tw: [4]TestTransport = undefined;
    for (0..4) |i| {
        tw[i] = .{};
        var idb: [8]u8 = undefined;
        const c = try connectClient(&b, &tw[i], try std.fmt.bufPrint(&idb, "w{d}", .{i}), 60, 0);
        try feedSubscribe(&b, c, 1, &.{.{ .filter = wild_filters[i] }});
        _ = (try tw[i].next()).?;
    }
    try testing.expectEqual(@as(usize, 44), b.shared.items.len);
    for (b.shared.items, 0..) |g, i| try testing.expectEqual(i, g.pos);

    // room/7: its own group, plus, hash, all and all2: one delivery each.
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, pubc, .{ .topic = "room/7", .payload = "x" }));
    try testing.expect((try ts[7].next()) != null);
    for (0..40) |i| if (i != 7) try testing.expect((try ts[i].next()) == null);
    for (0..4) |i| try testing.expect((try tw[i].next()) != null);
    // room/7/deeper: hash, all and all2 match; `+` is one level.
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, pubc, .{ .topic = "room/7/deeper", .payload = "y" }));
    try testing.expect((try tw[0].next()) == null);
    for (1..4) |i| try testing.expect((try tw[i].next()) != null);
    // A $-topic matches no wildcard-first group.
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, pubc, .{ .topic = "$private/x", .payload = "z" }));
    for (0..4) |i| try testing.expect((try tw[i].next()) == null);

    // Unsubscribing prunes: the swap-removed groups keep their slots right.
    const f0 = "$share/g0/room/0";
    var ub: [64]u8 = undefined;
    try b.feed(conns[0], try packet.encodeUnsubscribe(&ub, 2, &.{f0}));
    try testing.expectEqual(Disposition.keep, try b.process(conns[0], 1));
    _ = (try ts[0].next()).?;
    try testing.expectEqual(@as(usize, 43), b.shared.items.len);
    for (b.shared.items, 0..) |g, i| try testing.expectEqual(i, g.pos);
    try testing.expect(b.findShared(f0) == null);
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, pubc, .{ .topic = "room/0", .payload = "w" }));
    try testing.expect((try ts[0].next()) == null);
    // The same group name can be created again.
    try feedSubscribe(&b, conns[0], 3, &.{.{ .filter = f0 }});
    _ = (try ts[0].next()).?;
    try testing.expectEqual(@as(usize, 44), b.shared.items.len);
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, pubc, .{ .topic = "room/0", .payload = "v" }));
    try testing.expect((try ts[0].next()) != null);
}

// ── delta audit 2026-12-04: byte caps, group index, $SYS load, inline subscriber, outbox ──

test "a session's queue bytes go down as messages leave, so the per-session cap frees up" {
    var b = Broker.init(testing.allocator, .{ .max_queued_bytes = 10 });
    defer b.deinit();
    var t1 = TestTransport{};
    const s1 = try connectSession(&b, &t1, "web", false, 0);
    try feedSubscribe(&b, s1.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    b.remove(s1.conn);
    try b.publish("a", "12345678", .at_least_once, false); // 1 + 8 = 9 of 10 bytes
    try testing.expectEqual(@as(?usize, 1), b.sessionQueued("web"));
    // The reconnect hands it out: the queue is empty and its bytes are free again.
    var t2 = TestTransport{};
    const s2 = try connectSession(&b, &t2, "web", false, 1);
    try testing.expectEqual(@as(?usize, 0), b.sessionQueued("web"));
    b.remove(s2.conn);
    try b.publish("a", "12345678", .at_least_once, false); // fits again: 9 <= 10
    try testing.expectEqual(@as(?usize, 1), b.sessionQueued("web"));
    try testing.expectEqual(@as(u64, 0), b.queueDrops());
}

test "max_queued_bytes_total accepts a sum that equals the cap exactly" {
    var b = Broker.init(testing.allocator, .{ .max_queued_bytes_total = 18 });
    defer b.deinit();
    for ([_][]const u8{ "web", "app" }) |id| {
        var t = TestTransport{};
        const s = try connectSession(&b, &t, id, false, 0);
        try feedSubscribe(&b, s.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
        b.remove(s.conn);
    }
    try b.publish("a", "12345678", .at_least_once, false); // 9 bytes for each: 18 = the cap
    try testing.expectEqual(@as(usize, 18), b.queued_total.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), b.queueDrops());
    try b.publish("a", "x", .at_least_once, false); // 2 more bytes each: past the cap
    try testing.expectEqual(@as(u64, 2), b.queueDrops());
}

test "subscription bytes: an exact fit is accepted on restore, a refused restore and an UNSUBSCRIBE give them back" {
    var b = Broker.init(testing.allocator, .{ .max_subscription_bytes_total = 5 });
    defer b.deinit();
    try b.restoreSession("r1", null, &.{ .{ .filter = "abc", .qos = .at_least_once }, .{ .filter = "de", .qos = .at_least_once } }, 0);
    try testing.expectEqual(@as(usize, 5), b.subscription_bytes); // 3 + 2 = the cap
    // Over the cap: refused, and the session it had half built is discarded with its bytes.
    var b2 = Broker.init(testing.allocator, .{ .max_subscription_bytes_total = 5 });
    defer b2.deinit();
    try testing.expectError(error.TooManySubscriptions, b2.restoreSession("r2", null, &.{
        .{ .filter = "abc", .qos = .at_least_once },
        .{ .filter = "de", .qos = .at_least_once },
        .{ .filter = "f", .qos = .at_least_once },
    }, 0));
    try testing.expectEqual(@as(usize, 0), b2.subscription_bytes);
    try testing.expectEqual(@as(usize, 0), b2.sessionCount());
    // UNSUBSCRIBE gives the bytes back.
    var t = TestTransport{};
    const c = try connectClient(&b2, &t, "c", 60, 0);
    try feedSubscribe(&b2, c, 1, &.{.{ .filter = "abc" }});
    try testing.expectEqual(@as(usize, 3), b2.subscription_bytes);
    var ub: [32]u8 = undefined;
    try b2.feed(c, try packet.encodeUnsubscribe(&ub, 2, &.{"abc"}));
    try testing.expectEqual(Disposition.keep, try b2.process(c, 1));
    try testing.expectEqual(@as(usize, 0), b2.subscription_bytes);
}

test "a PUBLISH whose shared groups hit max_fanout_matches is counted as truncated" {
    var b = Broker.init(testing.allocator, .{ .max_fanout_matches = 1 });
    defer b.deinit();
    var tp = TestTransport{};
    const pubc = try connectClient(&b, &tp, "P", 60, 0);
    var ta = TestTransport{};
    const ca = try connectClient(&b, &ta, "A", 60, 0);
    try feedSubscribe(&b, ca, 1, &.{.{ .filter = "$share/a/t" }});
    var tb = TestTransport{};
    const cb = try connectClient(&b, &tb, "B", 60, 0);
    try feedSubscribe(&b, cb, 1, &.{.{ .filter = "$share/b/t" }});
    try testing.expectEqual(@as(u64, 0), b.fanoutTruncations());
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, pubc, .{ .topic = "t", .payload = "x" }));
    try testing.expectEqual(@as(u64, 1), b.fanoutTruncations());
}

test "findShared returns each group's slot, also after a group in the middle is dropped" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var ts: [3]TestTransport = .{ .{}, .{}, .{} };
    var conns: [3]*Connection = undefined;
    const names = [3][]const u8{ "$share/g1/a", "$share/g2/b", "$share/g3/c" };
    for (0..3) |i| {
        var idb: [4]u8 = undefined;
        conns[i] = try connectClient(&b, &ts[i], try std.fmt.bufPrint(&idb, "m{d}", .{i}), 60, 0);
        try feedSubscribe(&b, conns[i], 1, &.{.{ .filter = names[i] }});
    }
    for (b.shared.items, 0..) |g, i| try testing.expectEqual(@as(?usize, i), b.findShared(g.full));
    var ub: [32]u8 = undefined;
    try b.feed(conns[0], try packet.encodeUnsubscribe(&ub, 2, &.{names[0]}));
    try testing.expectEqual(Disposition.keep, try b.process(conns[0], 1));
    try testing.expectEqual(@as(usize, 2), b.shared.items.len);
    for (b.shared.items, 0..) |g, i| {
        try testing.expectEqual(i, g.pos);
        try testing.expectEqual(@as(?usize, i), b.findShared(g.full));
    }
}

test "Index and GroupIndex, directly: a leading wildcard skips '$' topics, a cap is flagged where it cuts, pruning keeps live nodes" {
    const a = testing.allocator;
    const owner: Owner = .{ .session = @ptrFromInt(@alignOf(Session) * 4) };
    var idx: Index = .{};
    defer idx.deinit(a);
    try idx.add(a, "+/y", .{ .owner = owner, .qos = .at_most_once });
    var refs: std.ArrayListUnmanaged(SubRef) = .empty;
    defer refs.deinit(a);
    try testing.expect(!try idx.collect(a, "$s/y", &refs, 10)); // 4.7.2: '+' does not match a '$' first level
    try testing.expectEqual(@as(usize, 0), refs.items.len);
    try testing.expect(!try idx.collect(a, "q/y", &refs, 10));
    try testing.expectEqual(@as(usize, 1), refs.items.len);

    var g_h = Shared{ .full = @constCast("$share/g/#"), .filter = "#" };
    var g_h2 = Shared{ .full = @constCast("$share/h/#"), .filter = "#" };
    var g_qz = Shared{ .full = @constCast("$share/g/q/z"), .filter = "q/z" };
    var g_a = Shared{ .full = @constCast("$share/g/a"), .filter = "a" };
    var g_ap = Shared{ .full = @constCast("$share/g/a/+/x"), .filter = "a/+/x" };
    var gs: std.ArrayListUnmanaged(*Shared) = .empty;
    defer gs.deinit(a);

    // Cap reached on arriving at a node: flagged, even if that node has nothing more.
    var g1: GroupIndex = .{};
    defer g1.deinit(a);
    try g1.add(a, "#", &g_h);
    try g1.add(a, "q/z", &g_qz);
    try testing.expect(try g1.collect(a, "q/y", &gs, 1));
    try testing.expectEqual(@as(usize, 1), gs.items.len);
    gs.clearRetainingCapacity();
    try testing.expect(!try g1.collect(a, "q/y", &gs, 2)); // room to spare: not flagged
    try testing.expectEqual(@as(usize, 1), gs.items.len);

    // Two groups in one list, cap 1: the second is refused and the cut is flagged.
    var g2: GroupIndex = .{};
    defer g2.deinit(a);
    try g2.add(a, "#", &g_h);
    try g2.add(a, "#", &g_h2);
    gs.clearRetainingCapacity();
    try testing.expect(try g2.collect(a, "q", &gs, 1));
    try testing.expectEqual(@as(usize, 1), gs.items.len);

    // Removing "a" must keep the node that still has a '+' child; removing the
    // last group prunes the whole path.
    var g3: GroupIndex = .{};
    defer g3.deinit(a);
    try g3.add(a, "a", &g_a);
    try g3.add(a, "a/+/x", &g_ap);
    g3.remove(a, "a", &g_a);
    gs.clearRetainingCapacity();
    try testing.expect(!try g3.collect(a, "a/k/x", &gs, 10));
    try testing.expectEqual(@as(usize, 1), gs.items.len);
    try testing.expect(gs.items[0] == &g_ap);
    g3.remove(a, "a/+/x", &g_ap);
    try testing.expectEqual(@as(u32, 0), g3.root.children.count());
}

test "$SYS load: a window that is not one minute, and held bytes count what is queued for a session" {
    var b = Broker.init(testing.allocator, .{ .sys_interval_ms = 1000 });
    defer b.deinit();
    var to = TestTransport{};
    const o = try connectClient(&b, &to, "O", 60, 0);
    try feedSubscribe(&b, o, 1, &.{.{ .filter = "$SYS/broker/#" }});
    _ = (try to.next()).?;
    var ts = TestTransport{};
    const s = try connectSession(&b, &ts, "S", false, 0);
    try feedSubscribe(&b, s.conn, 1, &.{.{ .filter = "a", .qos = .at_least_once }});
    b.remove(s.conn);
    try testing.expectEqual(@as(usize, 45), b.publishSys(0));
    _ = try SysSeen.drain(&to);

    var tx = TestTransport{};
    const x = try connectClient(&b, &tx, "X", 60, 0);
    // Two PUBLISHes in half a minute: 4 per minute. The first is queued for S (1 + 8 bytes).
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, x, .{ .topic = "a", .payload = "12345678", .qos = .at_least_once, .packet_id = 1 }));
    try testing.expectEqual(Disposition.keep, try feedPublish(&b, x, .{ .topic = "z", .payload = "x" }));
    try testing.expectEqual(@as(usize, 45), b.publishSys(30_000));
    const r = try SysSeen.drain(&to);
    // rate * (1 - e^(-0.5/w)) with w = 1, 5, 15 minutes.
    try testing.expectEqualStrings("1.57", r.get("$SYS/broker/load/publish/received/1min").?);
    try testing.expectEqualStrings("0.38", r.get("$SYS/broker/load/publish/received/5min").?);
    try testing.expectEqualStrings("0.13", r.get("$SYS/broker/load/publish/received/15min").?);
    try testing.expectEqual(@as(u64, 9), try r.num("$SYS/broker/heap/current"));
}

test "InlineSubscriber: the packet id wraps past 65535 to 1, a clean session leaves nothing behind, a refused attach leaves no connection" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var log: InlineLog = .{};
    var sub: InlineSubscriber = undefined;
    try sub.attach(&b, "inl", InlineLog.record, &log, 0);
    sub.next_packet_id = std.math.maxInt(u16);
    try sub.subscribe("x", 0); // id 65535
    try testing.expectEqual(@as(u16, 1), sub.next_packet_id); // 0 is not a valid id
    try sub.subscribe("y", 0);
    sub.detach();
    try testing.expectEqual(@as(usize, 0), b.sessionCount());
    try testing.expectEqual(@as(usize, 0), b.connections.items.len);
    var s2: InlineSubscriber = undefined;
    const long: [max_client_id + 1]u8 = @splat('a');
    try testing.expectError(error.Refused, s2.attach(&b, &long, InlineLog.record, &log, 0));
    try testing.expectEqual(@as(usize, 0), b.connections.items.len);
}

/// A loopback pair of connected streams for the `Outbox` tests below.
const LoopPair = struct {
    listener: std.Io.net.Server,
    peer: std.Io.net.Stream,
    srv: std.Io.net.Stream,

    fn open(io: std.Io) !LoopPair {
        const ip = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        var listener = try ip.listen(io, .{ .reuse_address = true });
        errdefer listener.deinit(io);
        const peer = try listener.socket.address.connect(io, .{ .mode = .stream });
        errdefer peer.close(io);
        const srv = try listener.accept(io);
        return .{ .listener = listener, .peer = peer, .srv = srv };
    }

    fn close(p: *LoopPair, io: std.Io) void {
        p.srv.close(io);
        p.peer.close(io);
        p.listener.deinit(io);
    }
};

test "Outbox, directly: the cap is exact, the flags refuse writes, the writer drains in order and honours broken / drain_close" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const gpa = testing.allocator;

    // The cap: 10 bytes fit exactly, one more breaks the outbox.
    {
        var p = LoopPair.open(io) catch |err| return testkit.loopbackSkip("loopback failed ({t})", .{err});
        defer p.close(io);
        var w: Watchdog = .{ .io = io, .stream = p.srv, .config = .{}, .write_timeout_ms = 1000, .start_ms = 0 };
        var o: Outbox = .{ .io = io, .gpa = gpa, .stream = p.srv, .watch = &w, .secure = null, .cap = 10 };
        defer o.deinit();
        try o.put("123456");
        try o.put("7890");
        try testing.expect(!o.broken);
        try testing.expectError(error.TransportFailed, o.put("1"));
        try testing.expect(o.broken);
        try testing.expectEqual(@as(usize, 10), o.pending.items.len);
    }
    // finish / closeAfterDrain set their own flag and each refuses further writes.
    {
        var p = LoopPair.open(io) catch |err| return testkit.loopbackSkip("loopback failed ({t})", .{err});
        defer p.close(io);
        var w: Watchdog = .{ .io = io, .stream = p.srv, .config = .{}, .start_ms = 0 };
        var o1: Outbox = .{ .io = io, .gpa = gpa, .stream = p.srv, .watch = &w, .secure = null, .cap = 100 };
        defer o1.deinit();
        o1.finish();
        try testing.expect(o1.done and !o1.drain_close and !o1.broken);
        try testing.expectError(error.TransportFailed, o1.put("x"));
        var o2: Outbox = .{ .io = io, .gpa = gpa, .stream = p.srv, .watch = &w, .secure = null, .cap = 100 };
        defer o2.deinit();
        o2.closeAfterDrain();
        try testing.expect(o2.drain_close and !o2.done and !o2.broken);
        try testing.expectError(error.TransportFailed, o2.put("x"));
    }
    // The writer sends what is pending, in order, clears its buffer and ends the write window.
    {
        var p = LoopPair.open(io) catch |err| return testkit.loopbackSkip("loopback failed ({t})", .{err});
        defer p.close(io);
        var w: Watchdog = .{ .io = io, .stream = p.srv, .config = .{}, .write_timeout_ms = 1000, .start_ms = 0 };
        var o: Outbox = .{ .io = io, .gpa = gpa, .stream = p.srv, .watch = &w, .secure = null, .cap = 100 };
        defer o.deinit();
        try o.put("ab");
        try o.put("c");
        o.finish();
        try o.run();
        try testing.expectEqual(@as(usize, 0), o.pending.items.len);
        try testing.expect(w.write_since == null);
        var rb: [16]u8 = undefined;
        var rd = p.peer.reader(io, &rb);
        try testing.expectEqualStrings("abc", try rd.interface.takeArray(3));
    }
    // A broken outbox with nothing pending ends the writer at once.
    {
        var p = LoopPair.open(io) catch |err| return testkit.loopbackSkip("loopback failed ({t})", .{err});
        defer p.close(io);
        var w: Watchdog = .{ .io = io, .stream = p.srv, .config = .{}, .start_ms = 0 };
        var o: Outbox = .{ .io = io, .gpa = gpa, .stream = p.srv, .watch = &w, .secure = null, .cap = 100, .broken = true };
        defer o.deinit();
        try o.run();
    }
    // A broken outbox does not write what is still pending.
    {
        var p = LoopPair.open(io) catch |err| return testkit.loopbackSkip("loopback failed ({t})", .{err});
        defer p.close(io);
        var w: Watchdog = .{ .io = io, .stream = p.srv, .config = .{}, .start_ms = 0 };
        var o: Outbox = .{ .io = io, .gpa = gpa, .stream = p.srv, .watch = &w, .secure = null, .cap = 100 };
        defer o.deinit();
        try o.put("zz");
        o.broken = true;
        try o.run();
        p.srv.shutdown(io, .both) catch {};
        var rb: [16]u8 = undefined;
        var rd = p.peer.reader(io, &rb);
        try testing.expectError(error.EndOfStream, rd.interface.fillMore());
    }
    // drain_close with nothing pending shuts the stream down: the peer reads EOF.
    {
        var p = LoopPair.open(io) catch |err| return testkit.loopbackSkip("loopback failed ({t})", .{err});
        defer p.close(io);
        var w: Watchdog = .{ .io = io, .stream = p.srv, .config = .{}, .start_ms = 0 };
        var o: Outbox = .{ .io = io, .gpa = gpa, .stream = p.srv, .watch = &w, .secure = null, .cap = 100 };
        defer o.deinit();
        o.closeAfterDrain();
        try o.run();
        var rb: [16]u8 = undefined;
        var rd = p.peer.reader(io, &rb);
        try testing.expectError(error.EndOfStream, rd.interface.fillMore());
    }
    // A socket transport with an outbox closes through it: drain, then shut down.
    {
        var p = LoopPair.open(io) catch |err| return testkit.loopbackSkip("loopback failed ({t})", .{err});
        defer p.close(io);
        var w: Watchdog = .{ .io = io, .stream = p.srv, .config = .{}, .start_ms = 0 };
        var o: Outbox = .{ .io = io, .gpa = gpa, .stream = p.srv, .watch = &w, .secure = null, .cap = 100 };
        defer o.deinit();
        var st: SocketTransport = .{ .io = io, .stream = p.srv, .outbox = &o };
        SocketTransport.closeFn(&st);
        try testing.expect(o.drain_close);
    }
}

test "hash flooding: topic levels and group names chosen to collide stay cheap" {
    const gpa = testing.allocator;
    const n = 2000;
    // Levels that share the low 12 bits of the unseeded Wyhash the tries used.
    const names = try gpa.alloc([8]u8, n);
    defer gpa.free(names);
    var have: usize = 0;
    var i: u64 = 0;
    while (have < n) : (i += 1) {
        var name: [8]u8 = undefined;
        var x = i;
        for (&name) |*c| {
            c.* = 'a' + @as(u8, @intCast(x % 26));
            x /= 26;
        }
        if (std.hash.Wyhash.hash(0, &name) & 0xfff != 0) continue;
        names[have] = name;
        have += 1;
    }

    var b = Broker.init(gpa, .{});
    defer b.deinit();
    var idx: Index = .{ .ctx = b.index.ctx };
    defer idx.deinit(gpa);
    var groups: GroupIndex = .{ .ctx = b.shared_index.ctx };
    defer groups.deinit(gpa);
    var conn: Connection = undefined;
    var group: Shared = undefined;
    keyedhash.test_compares = 0;
    for (names) |*name| {
        try idx.add(gpa, name, .{ .owner = .{ .conn = &conn }, .qos = .at_most_once });
        try groups.add(gpa, name, &group);
    }
    for (names) |*name| {
        var out: std.ArrayListUnmanaged(SubRef) = .empty;
        defer out.deinit(gpa);
        _ = try idx.collect(gpa, name, &out, 8);
        try testing.expectEqual(@as(usize, 1), out.items.len);
        idx.removeFilter(gpa, name, .{ .conn = &conn });
        groups.remove(gpa, name, &group);
    }
    try testing.expectEqual(@as(usize, 0), idx.nodes);
    try testing.expect(keyedhash.test_compares >= 2 * n and keyedhash.test_compares < 8 * n);
}

test "TcpServer.init draws the tries' key only for a broker that holds no subscription" {
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    for ([_][]const u8{ "job/a", "$share/g/job/a" }) |filter| {
        var b = Broker.init(testing.allocator, .{});
        defer b.deinit();
        const before = b.index.ctx.key.bytes;
        _ = TcpServer.init(io, &b);
        const drawn = b.index.ctx.key.bytes;
        try testing.expect(!std.mem.eql(u8, &before, &drawn));
        try testing.expectEqualSlices(u8, &drawn, &b.shared_index.ctx.key.bytes);

        var tt = TestTransport{};
        const conn = try connectClient(&b, &tt, "c", 60, 0);
        try feedSubscribe(&b, conn, 1, &.{.{ .filter = filter }});
        _ = TcpServer.init(io, &b);
        try testing.expectEqualSlices(u8, &drawn, &b.index.ctx.key.bytes);
    }
}

test "a shared subscription that runs out of memory leaves no group name behind" {
    var saw_induced = false;
    for (0..16) |k| {
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{});
        var b = Broker.init(failing.allocator(), .{});
        defer b.deinit();
        var conn: Connection = undefined;
        const ref: SubRef = .{ .owner = .{ .conn = &conn }, .qos = .at_most_once };
        failing.fail_index = failing.alloc_index + k;
        b.indexAdd("$share/g/job/a", ref) catch {};
        if (!failing.has_induced_failure) continue;
        saw_induced = true;
        failing.fail_index = std.math.maxInt(usize);
        try testing.expectEqual(@as(?usize, null), b.findShared("$share/g/job/a"));
        // Not `findShared` alone: a key left behind points at freed memory.
        try testing.expectEqual(@as(usize, 0), b.shared_by_full.count());
        try b.indexAdd("$share/g/job/a", ref);
    }
    try testing.expect(saw_induced);
}

/// Slots of a std map's table that are not empty. A removed key must leave
/// none behind: `std.HashMap` keeps a tombstone there (its `metadata`), which
/// every later lookup walks over. An array hash map small enough for byte
/// slots is read through its index header: (entry, distance) pairs, entry
/// 0xff = empty; with no index yet it is searched linearly.
fn slotsInUse(map: anytype) !usize {
    var n: usize = 0;
    if (comptime @hasField(@TypeOf(map.*), "metadata")) {
        for (0..map.capacity()) |i| {
            if (!map.metadata.?[i].isFree()) n += 1;
        }
    } else {
        const header = map.index_header orelse return map.count();
        try testing.expect(header.bit_index <= 8);
        const pairs = @as([*]const u8, @ptrCast(header)) + @sizeOf(@TypeOf(header.*));
        for (0..@as(usize, 1) << @intCast(header.bit_index)) |i| {
            if (pairs[2 * i] != 0xff) n += 1;
        }
    }
    return n;
}

test "subscriptions that come and go leave no dead slot in the filter tries or the group table" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var session: Session = undefined;
    const ref: SubRef = .{ .owner = .{ .session = &session }, .qos = .at_most_once };
    var names: [2][48]u8 = undefined;
    var lens: [50][2]usize = undefined;
    var kept: [50][2][48]u8 = undefined;
    for (0..2000) |i| {
        const at = i % kept.len;
        if (i >= kept.len) {
            for (0..2) |k| b.indexRemove(kept[at][k][0..lens[at][k]], ref.owner);
        }
        const plain = try std.mem.print(&names[0], "t{d}", .{i});
        const shared = try std.mem.print(&names[1], "$share/g/s{d}", .{i});
        for ([_][]const u8{ plain, shared }, 0..) |f, k| {
            try b.indexAdd(f, ref);
            @memcpy(kept[at][k][0..f.len], f);
            lens[at][k] = f.len;
        }
    }
    try testing.expectEqual(@as(usize, 50), b.index.root.children.count());
    try testing.expectEqual(@as(usize, 50), try slotsInUse(&b.index.root.children));
    try testing.expectEqual(@as(usize, 50), try slotsInUse(&b.shared_index.root.children));
    try testing.expectEqual(@as(usize, 50), try slotsInUse(&b.shared_by_full));
    for (&kept, lens) |*f, n| try testing.expect(b.indexRef(f[0][0..n[0]], ref.owner) != null);
}

test "removing the last filter under '+', or a group's '#' filter, leaves no node behind" {
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var session: Session = undefined;
    const ref: SubRef = .{ .owner = .{ .session = &session }, .qos = .at_most_once };
    for ([_][]const u8{ "a/+", "$share/g/a/#" }) |f| {
        try b.indexAdd(f, ref);
        b.indexRemove(f, ref.owner);
    }
    try testing.expectEqual(@as(usize, 0), b.index.root.children.count());
    try testing.expectEqual(@as(usize, 0), b.shared_index.root.children.count());
}

/// Connects, sends CONNECT and reads the CONNACK.
fn connectAndAck(io: std.Io, srv: *TcpServer) !void {
    const stream = try srv.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var buf: [64]u8 = undefined;
    var w = stream.writer(io, &.{});
    try w.interface.writeAll(try packet.encodeConnect(&buf, .{ .client_id = "again", .keep_alive_s = 30 }));
    var rbuf: [8]u8 = undefined;
    var r = stream.reader(io, &rbuf);
    _ = try r.interface.takeArray(4);
}

fn serveResult(s: *TcpServer) anyerror!void {
    return s.serve();
}

/// So that a connection that is never answered fails the test, not hangs it.
fn shutdownAfter(io: std.Io, done: *std.Io.Event, srv: *TcpServer, serving: *std.Io.Future(anyerror!void)) void {
    done.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }) catch {
        serving.cancel(io) catch {};
        srv.shutdown();
    };
}

test "a TcpServer whose serve was canceled serves connections again" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var srv = TcpServer.init(io, &b);
    srv.bind("127.0.0.1", 0) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer srv.deinit();

    var first = try io.concurrent(serveResult, .{&srv});
    connectAndAck(io, &srv) catch |err| {
        first.cancel(io) catch {};
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    try testing.expectError(error.Canceled, first.cancel(io));

    var second = try io.concurrent(serveResult, .{&srv});
    var done: std.Io.Event = .unset;
    var guard = try io.concurrent(shutdownAfter, .{ io, &done, &srv, &second });
    const result = connectAndAck(io, &srv);
    done.set(io);
    guard.await(io);
    second.cancel(io) catch {};
    try result;
}

test "a connection for which no task starts is closed and not waited for" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const NoGroupTask = struct {
        fn refuse(_: ?*anyopaque, _: *std.Io.Group, _: []const u8, _: std.mem.Alignment, _: *const fn (*const anyopaque) void) std.Io.ConcurrentError!void {
            return error.ConcurrencyUnavailable;
        }
    };
    var vtable = io.vtable.*;
    vtable.groupConcurrent = NoGroupTask.refuse;
    var b = Broker.init(testing.allocator, .{});
    defer b.deinit();
    var srv = TcpServer.init(.{ .userdata = io.userdata, .vtable = &vtable }, &b);
    srv.bind("127.0.0.1", 0) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer srv.deinit();

    var serving = try io.concurrent(serveResult, .{&srv});
    const stream = srv.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        serving.cancel(io) catch {};
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [8]u8 = undefined;
    var r = stream.reader(io, &rbuf);
    var done: std.Io.Event = .unset;
    var guard = try io.concurrent(shutdownAfter, .{ io, &done, &srv, &serving });
    // Closed by the server, with nothing on it.
    const got = r.interface.takeByte();
    srv.shutdown();
    const served = serving.await(io);
    done.set(io);
    guard.await(io);
    try testing.expectError(error.EndOfStream, got);
    try served;
}

test "accept: the listener's sockets against `max_connections` first, then the address against its share, then `admission`; a refusal leaves nothing counted and what was given comes back once" {
    const parse = std.Io.net.IpAddress.parse;
    const Door = struct {
        asked: u32 = 0,
        refusing: bool = false,
        back: u32 = 0,
        tokens: usize = 0,
        last: std.Io.net.IpAddress = undefined,

        fn admit(ctx: ?*anyopaque, address: *const std.Io.net.IpAddress) TcpServer.Admission.Verdict {
            const d: *@This() = @ptrCast(@alignCast(ctx.?));
            d.asked += 1;
            d.last = address.*;
            return if (d.refusing) .refuse else .{ .accept = 100 + d.asked };
        }

        fn gone(ctx: ?*anyopaque, address: *const std.Io.net.IpAddress, token: usize) void {
            const d: *@This() = @ptrCast(@alignCast(ctx.?));
            std.debug.assert(address.eql(&d.last));
            d.back += 1;
            d.tokens += token;
        }
    };
    var door: Door = .{};
    var b = Broker.init(testing.allocator, .{ .max_connections = 8 });
    defer b.deinit();
    var s: TcpServer = .{ .io = testing.io, .broker = &b };
    defer s.hosts.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 2), s.perAddress());
    s.admission = .{ .ctx = &door, .admit = Door.admit, .gone = Door.gone };

    const a = try parse("2001:db8:0:1::1", 1000);
    const same = try parse("2001:db8:0:1:ffff::2", 2000);
    const other = try parse("2001:db8:0:2::1", 1000);
    const host = host_table.hostOf(&a);

    const first = s.admit(&a).?;
    try testing.expectEqual(@as(?host_table.Host, host), first.host);
    try testing.expectEqual(@as(?usize, 101), first.token);
    const second = s.admit(&same).?;
    try testing.expectEqual(@as(?usize, 102), second.token);
    try testing.expectEqual(@as(u32, 2), s.hosts.of(host));
    // The address has its share: closed, and nobody is asked.
    try testing.expect(s.admit(&a) == null);
    try testing.expectEqual(@as(u32, 2), door.asked);
    try testing.expectEqual(TcpServer.Refused{ .full = 0, .address = 1, .admission = 0 }, s.refused());
    try testing.expectEqual(@as(u32, 2), s.hosts.of(host));
    // Another address is not counted with it.
    const third = s.admit(&other).?;
    try testing.expectEqual(@as(?usize, 103), third.token);
    try testing.expect(door.last.eql(&other));

    // What `admission` refuses has no place.
    door.refusing = true;
    try testing.expect(s.admit(&other) == null);
    try testing.expectEqual(@as(u32, 4), door.asked);
    try testing.expectEqual(TcpServer.Refused{ .full = 0, .address = 1, .admission = 1 }, s.refused());
    try testing.expectEqual(@as(u32, 1), s.hosts.of(host_table.hostOf(&other)));
    try testing.expectEqual(@as(u32, 0), door.back);
    door.refusing = false;

    // As many sockets as the broker has connections: nothing else is looked at.
    s.active.store(8, .release);
    try testing.expect(s.admit(&other) == null);
    try testing.expectEqual(@as(u32, 4), door.asked);
    try testing.expectEqual(TcpServer.Refused{ .full = 1, .address = 1, .admission = 1 }, s.refused());
    try testing.expectEqual(@as(u32, 1), s.hosts.of(host_table.hostOf(&other)));
    s.active.store(7, .release);
    const fourth = s.admit(&other).?;
    try testing.expectEqual(@as(?usize, 105), fourth.token);
    s.active.store(0, .release);

    // Each gives back its place and its token, once.
    door.last = a;
    s.release(&a, first);
    try testing.expectEqual(@as(u32, 1), s.hosts.of(host));
    try testing.expectEqual(@as(u32, 1), door.back);
    s.release(&a, second);
    try testing.expectEqual(@as(usize, 1), s.hosts.count());
    door.last = other;
    s.release(&other, third);
    s.release(&other, fourth);
    try testing.expectEqual(@as(usize, 0), s.hosts.count());
    try testing.expectEqual(@as(u32, 4), door.back);
    try testing.expectEqual(@as(usize, 101 + 102 + 103 + 105), door.tokens);

    // No bound for an address: nothing is counted, and the rest is as before.
    s.max_connections_per_address = 0;
    try testing.expectEqual(@as(u32, 0), s.perAddress());
    for (0..5) |_| {
        const e = s.admit(&a).?;
        try testing.expectEqual(@as(?host_table.Host, null), e.host);
        s.release(&a, e);
    }
    try testing.expectEqual(@as(usize, 0), s.hosts.count());
    try testing.expectEqual(@as(u32, 9), door.back);

    // And without `admission` there is no token, and nobody to tell.
    s.admission = null;
    s.max_connections_per_address = 1;
    const alone = s.admit(&a).?;
    try testing.expectEqual(@as(?usize, null), alone.token);
    try testing.expect(s.admit(&same) == null);
    s.release(&a, alone);
    try testing.expectEqual(@as(u32, 9), door.back);
    try testing.expectEqual(TcpServer.Refused{ .full = 1, .address = 2, .admission = 1 }, s.refused());
}

test "accept: without memory to count an address its socket is refused, and that is not the address's doing" {
    var none = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var b = Broker.init(none.allocator(), .{});
    defer b.deinit();
    var s: TcpServer = .{ .io = testing.io, .broker = &b };
    const a = try std.Io.net.IpAddress.parse("192.0.2.1", 1000);
    try testing.expect(s.admit(&a) == null);
    try testing.expectEqual(TcpServer.Refused{ .full = 1, .address = 0, .admission = 0 }, s.refused());
    try testing.expectEqual(@as(usize, 0), s.hosts.count());
}

test "max_connections_per_address: null is a quarter of `Config.max_connections` and at least 1; a number is that number; 0 is no bound" {
    for ([_]struct { max: usize, given: ?u32, most: u32 }{
        .{ .max = 1024, .given = null, .most = 256 },
        .{ .max = 8, .given = null, .most = 2 },
        .{ .max = 7, .given = null, .most = 1 },
        .{ .max = 3, .given = null, .most = 1 },
        .{ .max = 0, .given = null, .most = 1 },
        .{ .max = std.math.maxInt(usize), .given = null, .most = @intCast(@min(std.math.maxInt(usize) / 4, std.math.maxInt(u32))) },
        .{ .max = 1024, .given = 5, .most = 5 },
        .{ .max = 4, .given = 4096, .most = 4096 },
        .{ .max = 1024, .given = 0, .most = 0 },
    }) |case| {
        var b = Broker.init(testing.allocator, .{ .max_connections = case.max });
        defer b.deinit();
        const s: TcpServer = .{ .io = testing.io, .broker = &b, .max_connections_per_address = case.given };
        try testing.expectEqual(case.most, s.perAddress());
    }
}
