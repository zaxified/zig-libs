// SPDX-License-Identifier: MIT

//! DNS over a dedicated QUIC connection (RFC 9250), the client's side, for a caller that blocks: one
//! `quic.Connection` over a UDP socket of its own, driven by whoever asks. No thread: between two queries nobody
//! reads the socket, and the next query first takes what came meanwhile (`catchUp`).
//!
//! What RFC 9250 asks of a client and where it is done here:
//! - ALPN `doq` (section 4.1), port 853 by default (the caller's);
//! - a query has a client-initiated bidirectional stream of its own, a 2-octet length before the message, and the
//!   stream's end behind it (4.2);
//! - the Message ID on the wire is 0 (4.2.1): `roundTrip` sends it so and gives the reply back under the ID the
//!   caller's message had;
//! - the server may open no stream, of either kind (4.2): our limits for it are zero, and `quic` closes a
//!   connection whose peer passes them;
//! - a query given up is cancelled with DOQ_REQUEST_CANCELLED, the connection is closed with DOQ_NO_ERROR (4.3);
//! - a STOP_SENDING of the server's and a reply with an edns-tcp-keepalive option are fatal (4.3.3, 5.5.2): the
//!   connection is closed with DOQ_PROTOCOL_ERROR;
//! - with `Sessions`, a connection is made with the ticket of an earlier one (4.5, 5.5.3): a ticket is offered
//!   once, and not from another local address than the one it came to; with `Options.early` the first query
//!   leaves with the handshake (0-RTT), which is the caller's word that it may be replayed.
//! Not here: zone transfers, which have several replies on a stream (4.2).

const std = @import("std");
const quic = @import("quic");
const tlsclient = @import("tlsclient");

const net = std.Io.net;
const Allocator = std.mem.Allocator;
const Clock = std.Io.Clock;

pub const alpn = "doq";

/// RFC 9250 section 4.3: the application error codes of a stream or a connection.
pub const code = struct {
    pub const no_error: u62 = 0x0;
    pub const internal_error: u62 = 0x1;
    pub const protocol_error: u62 = 0x2;
    pub const request_cancelled: u62 = 0x3;
    pub const excessive_load: u62 = 0x4;
    pub const unspecified_error: u62 = 0x5;
};

/// The largest DNS message: what the 2-octet length can say.
pub const max_message = 65535;

pub const Error = error{
    /// Nothing, or not all of it, before the caller's deadline; also a handshake nobody answered.
    Timeout,
    Canceled,
    /// The socket failed, the server closed the connection or refused the query's stream, or no longer knows the
    /// connection.
    NetworkFailed,
    /// The handshake failed: the certificate, the name, the ALPN, or key material that could not be drawn.
    TlsFailed,
    /// The reply's length and its octets do not agree, or its Message ID is not 0.
    MalformedResponse,
    OutOfMemory,
};

pub const Options = struct {
    /// Address and port of the server.
    remote: net.IpAddress,
    /// The name the certificate must carry, and the SNI. Null: nothing of the server is verified (and `ca` is not
    /// looked at).
    name: ?[]const u8,
    /// Whom to trust, with `name`. What it points to has to stay until the first `roundTrip` returns (without
    /// `early`: until `connect` does).
    ca: @FieldType(tlsclient.quic.Options, "ca") = .no_verification,
    /// Trust anchors beside the bundle of `ca` (DER certificates; `tlsclient.Client.Options.anchors`), lent as
    /// `ca` is.
    anchors: []const []const u8 = &.{},
    /// Where the tickets of servers are kept, by `name`: a connection is made with the session of an earlier one,
    /// so without a certificate to verify, and leaves its own tickets there. Not without `name`: a server nobody
    /// verified has no session. It has to outlive the connection.
    sessions: ?*Sessions = null,
    /// With a session that allows it, `connect` returns before the handshake and the first `roundTrip` sends its
    /// query in 0-RTT packets. Whoever recorded them can send them again (RFC 9001 section 9.2), so that message
    /// has to be one that may be answered twice: RFC 9250 section 4.5 allows a QUERY or a NOTIFY, nothing else. A
    /// server that refuses 0-RTT gets the query once more after the handshake, within the same `roundTrip`.
    /// The reply to an early query comes before the server's next ticket does: a connection closed right
    /// behind that reply leaves no session, one that is kept for another query reads the ticket with it.
    early: bool = false,
};

/// The sessions of DoQ servers (`Options.sessions`), for the connections of one or of several threads. It
/// holds pointers into itself: it stays where `init` found it, until `deinit`.
pub const Sessions = struct {
    lock: std.Io.Mutex,
    cache: tlsclient.Client.SessionCache,
    entries: [capacity]tlsclient.Client.ClientSession,
    /// Where each server was last reached from; the oldest goes first.
    ways: [capacity]?Way,
    ways_next: usize,

    /// Names of servers with a session at a time; one more takes the place of the oldest.
    pub const capacity = 4;

    const Way = struct { remote: net.IpAddress, local: ?net.IpAddress };

    pub fn init(s: *Sessions, io: std.Io) void {
        s.lock = .init;
        s.cache = .init(&s.entries, .{ .io = io, .mutex = &s.lock });
        // RFC 9250 section 5.5.3: a ticket is used once (RFC 8446 appendix C.4).
        s.cache.offer_once = true;
        s.ways = @splat(null);
        s.ways_next = 0;
    }

    /// Wipes every session.
    pub fn deinit(s: *Sessions) void {
        s.cache.deinit();
    }

    /// RFC 9250 section 5.5.3: no resumption once the client's connectivity has changed, or the server could tell
    /// that the client in the new network is the one it knew in the old. What can be seen of that from here is
    /// the local address a datagram to `remote` leaves from: the session of `name` is dropped unless that is
    /// the one the server was last reached from. A network that hands out the address of the one before is not
    /// told apart.
    fn sameWay(s: *Sessions, io: std.Io, remote: *const net.IpAddress, name: []const u8) void {
        const local = localFor(io, remote);
        s.cache.acquire();
        defer s.cache.release();
        const way = for (&s.ways) |*w| {
            if (w.*) |*x| if (x.remote.eql(remote)) break x;
        } else {
            // Not seen before, or pushed out since: whatever session the name has came over some other way.
            _ = s.cache.dropKind(.quic, name);
            s.ways[s.ways_next] = .{ .remote = remote.*, .local = local };
            s.ways_next = (s.ways_next + 1) % capacity;
            return;
        };
        if (!sameLocal(way.local, local)) _ = s.cache.dropKind(.quic, name);
        way.local = local;
    }

    /// Two looks at the local address saw the same one. An address that could not be told is like no other,
    /// itself included.
    fn sameLocal(was: ?net.IpAddress, now: ?net.IpAddress) bool {
        const a = was orelse return false;
        const b = now orelse return false;
        return a.eql(&b);
    }
};

/// The address this machine would send to `remote` from, without its port; null when it has no way there or
/// cannot tell. Connecting a socket for datagrams sends nothing.
fn localFor(io: std.Io, remote: *const net.IpAddress) ?net.IpAddress {
    const s = remote.connect(io, .{ .mode = .dgram, .protocol = .udp }) catch |err| {
        // The caller's, at the next place that can be cancelled.
        if (err == error.Canceled) io.recancel();
        return null;
    };
    defer s.close(io);
    var local = s.socket.address;
    local.setPort(0);
    return local;
}

/// The limits of one such connection. The server opens no streams; a reply is read as it comes, so the windows
/// need not hold a whole one; and datagrams stay at the size every path carries (1200), because the socket is an
/// ordinary one that may fragment, where a search for larger sizes would learn nothing.
const config: quic.connection.Config = .{
    .streams = .{ .max_streams_bidi = 0, .max_streams_uni = 0 },
    .max_datagram = 1200,
};

/// Datagrams of one `transmit`.
const batch = 8;
/// Datagrams taken at once from the socket before a query.
const backlog = 64;

pub const Conn = struct {
    io: std.Io,
    gpa: Allocator,
    socket: net.Socket,
    local: quic.Address,
    remote: quic.Address,
    /// The connection's clock is nanoseconds since then.
    began: Clock.Timestamp,
    pool: quic.pool.Pool,
    c: quic.Connection,
    /// What the handshake reads: kept with the connection, not on the stack of `connect`.
    tls: tlsclient.quic.Options,
    entropy: [tlsclient.Client.Options.entropy_len]u8,
    seed: [32]u8,
    /// `name` of the options, and the two buffers behind it: what arrives, what leaves.
    slab: []u8,
    name_len: usize,
    connected: bool = false,
    /// The connection is over, and why.
    closed: ?quic.connection.Closed = null,
    /// The server refused 0-RTT: the query's stream is gone with everything on it.
    refused_early: bool = false,
    /// The server sent a STOP_SENDING (RFC 9250 section 4.3.3: fatal).
    stopped: bool = false,

    /// A new connection whose server is authenticated (or, without a name, merely there), by `deadline` (null:
    /// by the handshake timeout of QUIC, ten seconds). With `Options.early` and a session that allows 0-RTT it
    /// returns before the handshake, which the first `roundTrip` then goes through. The caller's: `close`.
    pub fn connect(gpa: Allocator, io: std.Io, o: Options, deadline: ?Clock.Timestamp) Error!*Conn {
        const c = try gpa.create(Conn);
        errdefer gpa.destroy(c);
        const name = o.name orelse "";
        // The largest datagram the server may send: `quic` announces the pool's chunk size as that.
        const in_len: usize = 2048;
        const slab = try gpa.alloc(u8, name.len + in_len + batch * @as(usize, config.max_datagram));
        errdefer gpa.free(slab);
        @memcpy(slab[0..name.len], name);

        const bind_addr: net.IpAddress = switch (o.remote) {
            .ip4 => .{ .ip4 = .unspecified(0) },
            .ip6 => .{ .ip6 = .unspecified(0) },
        };
        const socket = bind_addr.bind(io, .{ .mode = .dgram }) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.NetworkFailed,
        };
        errdefer socket.close(io);

        c.* = .{
            .io = io,
            .gpa = gpa,
            .socket = socket,
            .local = socket.address,
            .remote = o.remote,
            .began = .now(io, .awake),
            .pool = .init(gpa, .{ .chunk_size = @intCast(in_len) }),
            .c = undefined,
            .tls = undefined,
            .entropy = undefined,
            .seed = undefined,
            .slab = slab,
            .name_len = name.len,
        };
        errdefer c.pool.deinit();
        defer std.crypto.secureZero(u8, &c.seed);
        errdefer std.crypto.secureZero(u8, &c.entropy);
        // Key material and connection IDs: fail closed, not with the fallback of `io.random`.
        var ids: [16]u8 = undefined;
        inline for (.{ &c.entropy, &c.seed, &ids }) |out| io.randomSecure(out) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return error.TlsFailed,
        };
        const sessions = if (o.name != null) o.sessions else null;
        if (sessions) |s| s.sameWay(io, &o.remote, name);
        c.tls = .{
            .host = if (o.name != null) .{ .explicit = slab[0..name.len] } else .no_verification,
            .ca = if (o.name != null) o.ca else .no_verification,
            .anchors = if (o.name != null) o.anchors else &.{},
            .session_cache = if (sessions) |s| &s.cache else null,
            .early_data = o.early,
            .alpn_protocols = &.{alpn},
            // `quic` puts them in.
            .transport_parameters = "",
            .realtime_now = Clock.real.now(io),
            .entropy = &c.entropy,
        };
        c.c.init(.{
            .now = 0,
            .config = &config,
            .tls = .{ .client = &c.tls },
            .pool = &c.pool,
            .seed = &c.seed,
            .local = c.local,
            .remote = c.remote,
            .local_cid = quic.Cid.init(ids[0..8]) catch unreachable,
            .original_dcid = quic.Cid.init(ids[8..16]) catch unreachable,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // The configuration is this file's own, but for the anchors: more of them than `tlsclient` takes.
            error.InvalidConfig => return error.TlsFailed,
        };
        errdefer c.c.deinit();

        // 0-RTT is on offer: the first query leaves with the ClientHello, and its rounds are the handshake's.
        if (c.c.earlyData()) return c;
        while (!c.connected) {
            try c.round(deadline);
            c.look();
            if (c.closed) |why| return failure(why);
        }
        return c;
    }

    /// Tells the server, once and without waiting for its answer, and frees everything.
    pub fn close(c: *Conn) void {
        if (!c.c.isOver()) {
            c.c.close(code.no_error, "");
            c.flushLast();
        }
        c.c.deinit();
        c.pool.deinit();
        c.socket.close(c.io);
        std.crypto.secureZero(u8, &c.entropy);
        const gpa = c.gpa;
        gpa.free(c.slab);
        gpa.destroy(c);
    }

    /// False: the connection is over (the idle time has passed, or the server closed it), as far as can be seen
    /// without waiting. A caller that kept it between two queries asks before it sends one. The idle time is
    /// counted from the last moment somebody drove the connection: what the server sent meanwhile and nobody read
    /// does not make a connection alive whose time has passed.
    pub fn alive(c: *Conn) error{Canceled}!bool {
        c.catchUp() catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return false,
        };
        return c.closed == null;
    }

    /// One query and its reply, which is the caller's (`gpa`). `message` is a whole DNS message of at most
    /// `max_message` octets; the reply has its Message ID. After an error the connection is of no more use.
    pub fn roundTrip(c: *Conn, gpa: Allocator, message: []const u8, deadline: ?Clock.Timestamp) Error![]u8 {
        std.debug.assert(message.len >= 2 and message.len <= max_message);
        return c.ask(gpa, message, deadline) catch |err| {
            // RFC 9250 section 4.3.3: fatal, and the connection is closed with this code.
            if (err == error.MalformedResponse and c.closed == null) {
                c.c.close(code.protocol_error, "");
                c.flushLast();
            }
            return err;
        };
    }

    fn ask(c: *Conn, gpa: Allocator, message: []const u8, deadline: ?Clock.Timestamp) Error![]u8 {
        // A connection that has not shaken hands yet was made a moment ago: nothing waits for it, and what it
        // sends first shall have the query with it.
        if (c.connected) try c.catchUp();
        while (true) {
            return c.askOnce(gpa, message, deadline) catch |err| switch (err) {
                // Once at most: 0-RTT is refused with the handshake, and then the query goes the ordinary way.
                error.EarlyRefused => continue,
                else => |e| return e,
            };
        }
    }

    /// What `look` found that ends the query: the connection is over, the server stopped a stream, or it
    /// refused 0-RTT and the query has to be sent again.
    fn sound(c: *Conn) (Error || error{EarlyRefused})!void {
        if (c.closed) |why| return failure(why);
        // RFC 9250 section 4.3.3: fatal, whatever stream it was.
        if (c.stopped) return error.MalformedResponse;
        if (c.refused_early) {
            c.refused_early = false;
            return error.EarlyRefused;
        }
    }

    fn askOnce(c: *Conn, gpa: Allocator, message: []const u8, deadline: ?Clock.Timestamp) (Error || error{EarlyRefused})![]u8 {
        try c.sound();
        const id = while (true) {
            break c.c.openStream(.bidi) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Closed => return error.NetworkFailed,
                // The server has not yet said that the stream before this one is over, or, before the
                // handshake is done, how many there may be.
                error.StreamLimit => {
                    try c.round(deadline);
                    c.look();
                    try c.sound();
                    continue;
                },
            };
        };
        // Whatever ends this without a reply: the server need not go on with the query.
        var done = false;
        defer if (!done and c.closed == null) {
            c.c.reset(id, code.request_cancelled);
            c.c.stopSending(id, code.request_cancelled);
            c.flushLast();
        };

        var head: [4]u8 = undefined;
        std.mem.writeInt(u16, head[0..2], @intCast(message.len), .big);
        // RFC 9250 section 4.2.1.
        head[2] = 0;
        head[3] = 0;
        const parts = [2][]const u8{ &head, message[2..] };
        var part: usize = 0;
        var sent: usize = 0;

        var reply: std.ArrayList(u8) = .empty;
        defer reply.deinit(gpa);
        var want: ?usize = null;
        while (true) {
            // The query, as far as the stream takes it; its end behind the last octet.
            while (part < parts.len) {
                const rest = parts[part][sent..];
                const n = c.c.write(id, rest) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.UnknownStream, error.Finished => return error.NetworkFailed,
                    // RFC 9250 section 4.3.3: a client that receives a STOP_SENDING.
                    error.Stopped => return error.MalformedResponse,
                };
                sent += n;
                if (n < rest.len) break;
                part += 1;
                sent = 0;
                if (part == parts.len) c.c.finish(id) catch return error.NetworkFailed;
            }
            // The reply, as far as it has come.
            while (true) {
                const r = c.c.peek(id) catch |err| switch (err) {
                    error.Reset, error.UnknownStream => return error.NetworkFailed,
                };
                if (r.bytes.len == 0 and !r.fin) break;
                try reply.appendSlice(gpa, r.bytes);
                c.c.consume(id, r.bytes.len);
                if (want == null and reply.items.len >= 2) want = std.mem.readInt(u16, reply.items[0..2], .big);
                // Past what the length says there is nothing: a second reply belongs to a zone transfer.
                if (want) |w| if (reply.items.len > 2 + w) return error.MalformedResponse;
                if (r.fin) {
                    // The stream ended before the message did.
                    if (want == null or reply.items.len < 2 + want.?) return error.MalformedResponse;
                    break;
                }
            }
            if (want) |w| if (reply.items.len == 2 + w) break;
            try c.round(deadline);
            c.look();
            try c.sound();
        }
        // A reply the server did not end is whole all the same; it is told that no more is read. RFC 9250 section
        // 4.3.3 lets a client close the connection for the missing end (SHOULD); to know that it is missing one
        // would have to wait for it, and all the wait could bring is a timeout in place of an answer in hand. For
        // the same reason octets behind the message are seen only when they came with it.
        done = true;
        c.c.stopSending(id, code.no_error);
        // Nobody drives the connection until its next query, if it is kept at all: an acknowledgement that waited
        // for its delay would never leave, and the server would repeat the reply until its timers gave up.
        c.c.acknowledgeNow();
        c.flushLast();
        c.look();

        const w = want.?;
        if (w < 2 or reply.items[2] != 0 or reply.items[3] != 0) return error.MalformedResponse;
        // RFC 9250 sections 4.3.3 and 5.5.2: the option of RFC 7828 has no place on a QUIC connection.
        if (hasKeepalive(reply.items[2..])) return error.MalformedResponse;
        const out = try gpa.alloc(u8, w);
        @memcpy(out, reply.items[2..]);
        @memcpy(out[0..2], message[0..2]);
        return out;
    }

    fn now(c: *const Conn) quic.Instant {
        const ns = c.began.durationTo(Clock.Timestamp.now(c.io, .awake)).raw.nanoseconds;
        return @intCast(@max(ns, 0));
    }

    /// Sends what there is to send.
    fn flush(c: *Conn) Error!void {
        const out = c.slab[c.slab.len - batch * @as(usize, config.max_datagram) ..];
        while (c.c.transmit(c.now(), out, batch)) |t| {
            const size: usize = @max(t.segment_size, 1);
            var at: usize = 0;
            while (at < t.len) : (at += size) {
                c.socket.send(c.io, &c.remote, out[at..@min(t.len, at + size)]) catch |err| switch (err) {
                    error.Canceled => return error.Canceled,
                    else => return error.NetworkFailed,
                };
            }
        }
    }

    /// `flush` for what is said last, where a failure changes nothing. A cancellation that came during it is the
    /// caller's all the same: it is put back for the next place that can be cancelled.
    fn flushLast(c: *Conn) void {
        c.flush() catch |err| if (err == error.Canceled) c.io.recancel();
    }

    /// The connection's timers that are due.
    fn timers(c: *Conn) void {
        const at = c.now();
        if (c.c.nextTimeout()) |t| if (t <= at) c.c.handleTimeout(at);
    }

    fn inbound(c: *Conn) []u8 {
        return c.slab[c.name_len..][0..c.pool.chunk_size];
    }

    /// One datagram into the connection. One from elsewhere, or cut short by the buffer, is nobody's.
    fn take(c: *Conn, incoming: *const net.IncomingMessage) void {
        if (incoming.flags.trunc or !incoming.from.eql(&c.remote)) return;
        c.c.receive(c.now(), .{ .local = c.local, .remote = c.remote, .bytes = incoming.data });
    }

    /// Sends, then waits for one datagram, for the connection's next timer or for `deadline`, whichever is first.
    /// The deadline and the timers are looked at before the socket is, on every turn: the socket hands out a
    /// datagram that is already there whatever the time, so a queue that never empties would hide both.
    fn round(c: *Conn, deadline: ?Clock.Timestamp) Error!void {
        if (deadline) |d| if (Clock.Timestamp.now(c.io, .awake).compare(.gte, d)) return error.Timeout;
        c.timers();
        try c.flush();
        // A timer may have ended the connection (the idle time, the handshake's): then nothing more comes, and
        // with no timer left the wait would last until the deadline, or without one for ever.
        c.look();
        if (c.closed != null) return;
        const timer: ?Clock.Timestamp = if (c.c.nextTimeout()) |t| c.began.addDuration(.{ .raw = .fromNanoseconds(t), .clock = .awake }) else null;
        const until: std.Io.Timeout = if (timer) |t|
            .{ .deadline = if (deadline) |d| (if (d.compare(.lt, t)) d else t) else t }
        else if (deadline) |d|
            .{ .deadline = d }
        else
            .none;
        const incoming = c.socket.receiveTimeout(c.io, c.inbound(), until) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            // Which of the two it was, the next turn finds.
            error.Timeout => return,
            else => return error.NetworkFailed,
        };
        c.take(&incoming);
        try c.flush();
    }

    /// What fell due and what arrived while nobody drove the connection, without waiting, in that order: a packet
    /// restarts the idle time whenever it is handed over, so one that waited in the socket past the connection's
    /// end would bring back a connection the server has given up. At most `backlog` datagrams are taken, the rest
    /// by the rounds of the query that follows.
    fn catchUp(c: *Conn) Error!void {
        c.timers();
        const at_once: std.Io.Timeout = .{ .duration = .{ .raw = .zero, .clock = .awake } };
        for (0..backlog) |_| {
            const incoming = c.socket.receiveTimeout(c.io, c.inbound(), at_once) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.Timeout => break,
                else => return error.NetworkFailed,
            };
            c.take(&incoming);
        }
        try c.flush();
        c.look();
    }

    /// Notices and events, all of them: a stream is freed only when its events were taken.
    fn look(c: *Conn) void {
        while (c.c.notice()) |n| switch (n) {
            .connected => c.connected = true,
            else => {},
        };
        while (c.c.event()) |e| switch (e) {
            .closed => |why| c.closed = why,
            // Our limits allow the server none, and `quic` holds it to them.
            .stream_opened => |dir| while (c.c.acceptStream(dir) catch null) |_| {},
            .early_data_rejected => c.refused_early = true,
            .stop_sending => c.stopped = true,
            else => {},
        };
    }
};

const opt_type = 41;
const keepalive_option = 11;

/// Whether a DNS message carries an edns-tcp-keepalive option (RFC 7828) in an OPT record (RFC 6891). A message
/// that cannot be walked has none here: what is wrong with it is the decoder's to say.
fn hasKeepalive(msg: []const u8) bool {
    if (msg.len < 12) return false;
    var at: usize = 12;
    for (0..std.mem.readInt(u16, msg[4..6], .big)) |_| {
        at = skipName(msg, at) orelse return false;
        at += 4;
    }
    var records: usize = 0;
    for ([_]usize{ 6, 8, 10 }) |count| records += std.mem.readInt(u16, msg[count..][0..2], .big);
    for (0..records) |_| {
        at = skipName(msg, at) orelse return false;
        if (msg.len < at + 10) return false;
        const rtype = std.mem.readInt(u16, msg[at..][0..2], .big);
        const rdlen: usize = std.mem.readInt(u16, msg[at + 8 ..][0..2], .big);
        at += 10;
        if (msg.len < at + rdlen) return false;
        if (rtype == opt_type) {
            var rest = msg[at..][0..rdlen];
            while (rest.len >= 4) {
                if (std.mem.readInt(u16, rest[0..2], .big) == keepalive_option) return true;
                const len: usize = std.mem.readInt(u16, rest[2..4], .big);
                if (rest.len < 4 + len) break;
                rest = rest[4 + len ..];
            }
        }
        at += rdlen;
    }
    return false;
}

/// Where the name at `from` ends: behind its root label or its compression pointer (RFC 1035 section 4.1.4). Behind
/// a pointer that may be one past the message's end, which the caller's next bound finds.
fn skipName(msg: []const u8, from: usize) ?usize {
    var at = from;
    while (at < msg.len) {
        const len = msg[at];
        if (len == 0) return at + 1;
        if (len >= 0xc0) return at + 2;
        if (len > 63) return null;
        at += 1 + @as(usize, len);
    }
    return null;
}

test "Sessions: a session stays while its server is reached from the address it was last reached from, and four servers are remembered" {
    const testing = std.testing;
    const io = testing.io;
    const s = try testing.allocator.create(Sessions);
    defer testing.allocator.destroy(s);
    s.init(io);
    defer s.deinit();
    try testing.expect(s.cache.offer_once);

    var remotes: [capacity_plus]net.IpAddress = undefined;
    for (&remotes, 1..) |*r, i| r.* = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, @intCast(i) }, .port = 853 } };
    // Where no local address can be told (no loopback in a sandbox), nothing here can be either.
    const here = localFor(io, &remotes[0]) orelse return error.SkipZigTest;
    try testing.expectEqual(@as(u16, 0), here.getPort());

    const there: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 7 }, .port = 0 } };
    try testing.expect(Sessions.sameLocal(here, here));
    try testing.expect(!Sessions.sameLocal(here, there));
    try testing.expect(!Sessions.sameLocal(here, null));
    try testing.expect(!Sessions.sameLocal(null, here));
    try testing.expect(!Sessions.sameLocal(null, null));

    const Held = struct {
        fn hold(x: *Sessions, name: []const u8) void {
            _ = x.cache.reserveKind(.quic, name).?;
        }
        fn held(x: *Sessions, name: []const u8) bool {
            return x.cache.findKind(.quic, name) != null;
        }
    };
    // A server seen for the first time: a session under its name came some other way.
    Held.hold(s, "a");
    s.sameWay(io, &remotes[0], "a");
    try testing.expect(!Held.held(s, "a"));
    // Seen before, from here: it stays, and so does one of another name.
    Held.hold(s, "a");
    Held.hold(s, "b");
    s.sameWay(io, &remotes[0], "a");
    try testing.expect(Held.held(s, "a"));
    try testing.expect(Held.held(s, "b"));
    // The same address under another port is another server.
    var other_port = remotes[0];
    other_port.setPort(8853);
    s.sameWay(io, &other_port, "a");
    try testing.expect(!Held.held(s, "a"));
    try testing.expect(Held.held(s, "b"));
    s.ways[1] = null;
    s.ways_next = 1;

    // Last reached from elsewhere, or from nowhere that could be told: dropped, and here is what is remembered.
    const elsewhere: [2]?net.IpAddress = .{ .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 7 }, .port = 0 } }, null };
    for (elsewhere) |local| {
        Held.hold(s, "a");
        s.ways[0].?.local = local;
        s.sameWay(io, &remotes[0], "a");
        try testing.expect(!Held.held(s, "a"));
        try testing.expect(s.ways[0].?.local.?.eql(&here));
        Held.hold(s, "a");
        s.sameWay(io, &remotes[0], "a");
        try testing.expect(Held.held(s, "a"));
    }

    // Three more servers fill the table; the fifth takes the place of the first, and only of the first.
    for (remotes[1..capacity_plus]) |*r| s.sameWay(io, r, "a");
    try testing.expect(!s.ways[0].?.remote.eql(&remotes[0]));
    try testing.expect(s.ways[0].?.remote.eql(&remotes[Sessions.capacity]));
    for (1..Sessions.capacity) |i| try testing.expect(s.ways[i].?.remote.eql(&remotes[i]));
    Held.hold(s, "a");
    s.sameWay(io, &remotes[1], "a");
    try testing.expect(Held.held(s, "a"));
    s.sameWay(io, &remotes[0], "a");
    try testing.expect(!Held.held(s, "a"));
    // Which took the place of the second.
    try testing.expect(s.ways[1].?.remote.eql(&remotes[0]));
}

const capacity_plus = Sessions.capacity + 1;

test "hasKeepalive: the option is found in an OPT record of any section, behind other records and other options, and only there" {
    const testing = std.testing;
    const question = "\x07example\x03com\x00\x00\x01\x00\x01";
    const a = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01";
    const opt_head = "\x00\x00\x29\x04\xd0\x00\x00\x00\x00";
    const padding = "\x00\x0c\x00\x03\x00\x00\x00";
    const keepalive = "\x00\x0b\x00\x02\x00\x64";
    const header = "\x00\x00\x81\x80";

    // A question, an answer, an OPT record with the option behind another one.
    const with = header ++ "\x00\x01\x00\x01\x00\x00\x00\x01" ++ question ++ a ++ opt_head ++ "\x00\x0d" ++ padding ++ keepalive;
    try testing.expect(hasKeepalive(with));
    // An empty option is one too, and the first of two as well.
    try testing.expect(hasKeepalive(header ++ "\x00\x01\x00\x00\x00\x00\x00\x01" ++ question ++ opt_head ++ "\x00\x04" ++ "\x00\x0b\x00\x00"));
    try testing.expect(hasKeepalive(header ++ "\x00\x01\x00\x00\x00\x00\x00\x01" ++ question ++ opt_head ++ "\x00\x0d" ++ keepalive ++ padding));
    // Counted in the answer or the authority section, it is the same record.
    try testing.expect(hasKeepalive(header ++ "\x00\x00\x00\x01\x00\x00\x00\x00" ++ opt_head ++ "\x00\x06" ++ keepalive));
    try testing.expect(hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x01\x00\x00" ++ opt_head ++ "\x00\x06" ++ keepalive));
    // Two questions before it.
    try testing.expect(hasKeepalive(header ++ "\x00\x02\x00\x00\x00\x00\x00\x01" ++ question ++ question ++ opt_head ++ "\x00\x06" ++ keepalive));

    // None: no OPT record, an OPT record without it, the option's octets in a record of another type.
    try testing.expect(!hasKeepalive(header ++ "\x00\x01\x00\x01\x00\x00\x00\x00" ++ question ++ a));
    try testing.expect(!hasKeepalive(header ++ "\x00\x01\x00\x00\x00\x00\x00\x01" ++ question ++ opt_head ++ "\x00\x07" ++ padding));
    try testing.expect(!hasKeepalive(header ++ "\x00\x01\x00\x00\x00\x00\x00\x01" ++ question ++ opt_head ++ "\x00\x00"));
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x01\x00\x00\x00\x00" ++ "\x00\x00\x10\x00\x01\x00\x00\x00\x00" ++ "\x00\x06" ++ keepalive));
    // A code that only begins or only ends like it.
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ opt_head ++ "\x00\x04" ++ "\x00\x0a\x00\x00"));
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ opt_head ++ "\x00\x04" ++ "\x0b\x0b\x00\x00"));
    // The record the header counts is not there, or not whole: nothing to find, and nothing read past the end.
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01"));
    for (0..with.len) |n| try testing.expect(!hasKeepalive(with[0..n]));
    try testing.expect(!hasKeepalive(with[0 .. with.len - keepalive.len - 1]));
    try testing.expect(!hasKeepalive(header ++ "\x00\x01\x00\x00\x00\x00\x00\x01" ++ "\x07exam"));
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ "\x40"));
    // A label of 64 octets is none (RFC 1035 section 2.3.4): what stands behind it is not looked at.
    const label: [64]u8 = @splat('a');
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ "\x40" ++ label ++ opt_head ++ "\x00\x06" ++ keepalive));
    try testing.expect(hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ "\x3f" ++ label[0..63].* ++ opt_head ++ "\x00\x06" ++ keepalive));
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ "\xc0"));
    try testing.expect(!hasKeepalive("\x00\x00\x81\x80\x00\x00\x00\x00\x00\x00\x00"));
    // An option whose length runs past the record ends the walk of that record, not the search before it.
    try testing.expect(hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ opt_head ++ "\x00\x0a" ++ keepalive ++ "\x00\x0c\x00\x09"));
    try testing.expect(!hasKeepalive(header ++ "\x00\x00\x00\x00\x00\x00\x00\x01" ++ opt_head ++ "\x00\x0a" ++ "\x00\x0c\x00\x09" ++ keepalive));
}

fn failure(why: quic.connection.Closed) Error {
    return switch (why) {
        .idle_timeout, .handshake_timeout => error.Timeout,
        .path_lost, .stateless_reset, .version_mismatch, .peer_unreachable => error.NetworkFailed,
        // An alert of TLS (RFC 9001 section 4.8), whoever sent it.
        inline .local, .peer => |x| if (x.space == .transport and x.code >= 0x100 and x.code <= 0x1ff) error.TlsFailed else error.NetworkFailed,
    };
}
