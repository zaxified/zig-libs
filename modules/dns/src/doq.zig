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
//! - a query given up is cancelled with DOQ_REQUEST_CANCELLED, the connection is closed with DOQ_NO_ERROR (4.3).
//! Not here: 0-RTT and session resumption (4.5, 5.5.3), which need a session cache that outlives the connection;
//! zone transfers, which have several replies on a stream (4.2).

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
    /// Whom to trust, with `name`. What it points to has to stay until `connect` returns.
    ca: @FieldType(tlsclient.quic.Options, "ca") = .no_verification,
};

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

    /// A new connection whose server is authenticated (or, without a name, merely there), by `deadline` (null:
    /// by the handshake timeout of QUIC, ten seconds). The caller's: `close`.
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
        c.tls = .{
            .host = if (o.name != null) .{ .explicit = slab[0..name.len] } else .no_verification,
            .ca = if (o.name != null) o.ca else .no_verification,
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
            // The configuration is this file's own.
            error.InvalidConfig => unreachable,
        };
        errdefer c.c.deinit();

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
        try c.catchUp();
        if (c.closed) |why| return failure(why);

        const id = while (true) {
            break c.c.openStream(.bidi) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Closed => return error.NetworkFailed,
                // The server has not yet said that the stream before this one is over.
                error.StreamLimit => {
                    try c.round(deadline);
                    c.look();
                    if (c.closed) |why| return failure(why);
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
                    error.UnknownStream, error.Finished, error.Stopped => return error.NetworkFailed,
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
            if (c.closed) |why| return failure(why);
        }
        // A reply the server did not end is whole all the same; it is told that no more is read. RFC 9250 section
        // 4.3.3 lets a client close the connection for the missing end (SHOULD); to know that it is missing one
        // would have to wait for it, and all the wait could bring is a timeout in place of an answer in hand. For
        // the same reason octets behind the message are seen only when they came with it.
        done = true;
        c.c.stopSending(id, code.no_error);
        c.flushLast();
        c.look();

        const w = want.?;
        if (w < 2 or reply.items[2] != 0 or reply.items[3] != 0) return error.MalformedResponse;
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
            else => {},
        };
    }
};

fn failure(why: quic.connection.Closed) Error {
    return switch (why) {
        .idle_timeout, .handshake_timeout => error.Timeout,
        .path_lost, .stateless_reset, .version_mismatch, .peer_unreachable => error.NetworkFailed,
        // An alert of TLS (RFC 9001 section 4.8), whoever sent it.
        inline .local, .peer => |x| if (x.space == .transport and x.code >= 0x100 and x.code <= 0x1ff) error.TlsFailed else error.NetworkFailed,
    };
}
