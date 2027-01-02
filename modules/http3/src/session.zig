// SPDX-License-Identifier: MIT

//! HTTP/3 (RFC 9114) over any transport that meets `transport.assertTransport`: the control and
//! QPACK streams, frames, field sections, SETTINGS, GOAWAY and priorities, for both sides. It moves
//! no octets of its own, reads no clock and starts nothing.
//!
//! **The owner's turn.** One owner, no second thread. `now` is nanoseconds of any monotonic clock.
//!
//! ```
//! while (q.event()) |e| session.handle(q, e, now);
//! while (session.next(q, now)) |ev| switch (ev) { ... };   // the application acts here
//! ```
//!
//! After any call of the session both loops run again before the owner waits, until `event` gives null
//! right after `next` did: `next` may consume octets and report nothing, and a transport that had
//! stopped receiving goes on only when asked. The owner waits no longer than `nextDeadline` says.
//!
//! **Messages.** A client opens one with `request`, a server learns of one by `.head`. Body octets are
//! announced by `.body` and copied out by `readBody`; call it until it returns 0. `.end` follows the
//! last of them. `.body` says that something arrived: it does not come again for octets left unread,
//! and unread octets stop the peer (flow control) until `stuck_reader` gives the reading side up.
//!
//! **Sending.** `sendHead`, `sendData`, `sendTrailers`. Heads and trailers are taken whole. `sendData`
//! says how much it took; offer the rest again after `.writable`, all of it: a frame already announced
//! is owed (`error.FrameOwed` for an end that would cut it).
//!
//! **After the connection closed.** What had arrived is still delivered: `.head`, `.body`,
//! `.trailers`, `.end` for a whole message, `.failed` for a cut one, then `.closed`. `readBody` works
//! before and after `.closed`; reading a body makes `next` report its end, so call `next` until null
//! again after it. A message in which an error of the peer is met then is cut there (`.failed` with
//! the code the connection would have been closed with). After a close of our own (`close`, or the session's answer to a broken peer)
//! nothing is delivered but `.closed`.
//!
//! **Sending a request again.** A request the server did not take ends with H3_REQUEST_REJECTED, as
//! `.failed` when its GOAWAY said so and as `.reset` when the stream's reset came first. Nothing of it
//! was processed (RFC 9114 section 4.1.1).
//!
//! **Errors of the peer** end a stream (`.failed`, the peer sees the reset) or the connection
//! (`.closed` with `code` set), as RFC 9114 says which.

const std = @import("std");
const http = @import("http");
const quic = @import("quic");
const qpack = @import("qpack");
const varint = quic.varint;
const transport = @import("transport.zig");
const frame = @import("frame.zig");
const settings = @import("settings.zig");
const priority = @import("priority.zig");
const message = @import("message.zig");
const code = @import("error_code.zig");
const wipe = @import("wipe.zig");

/// The longest field section that is decoded from the stack when it comes in one piece.
const near_section = 1024;

pub const StreamId = transport.StreamId;
pub const Side = transport.Side;
pub const Priority = transport.Priority;
pub const Field = qpack.Field;
pub const HeaderList = qpack.HeaderList;
pub const PeerSettings = settings.Settings;

const second = std.time.ns_per_s;

pub const Rate = struct { burst: u32, per_second: u32 };

/// What a peer may cost. The defaults are those of the SPEC.
pub const Limits = struct {
    /// Decoded, name + value + 32 per field: advertised and enforced. Also the longest encoded section
    /// that is read at all.
    max_field_section_size: u32 = 64 * 1024,
    max_fields: u16 = 128,
    /// The dynamic table the peer may use. 0: none, and no section can be blocked.
    qpack_max_table_capacity: u32 = 0,
    qpack_max_blocked_streams: u16 = 0,
    /// The dynamic table we use towards a peer that offers one. 0: the static table only.
    encoder_table_capacity: u32 = 0,
    max_control_frame: u32 = 4 * 1024,
    /// Acknowledgments and cancellations of QPACK the peer has not taken.
    max_decoder_backlog: u32 = 4 * 1024,
    /// PRIORITY_UPDATEs kept for request streams not there yet.
    max_priority_updates: u16 = 100,
    /// The request streams the transport lets the peer have open. A PRIORITY_UPDATE further ahead is
    /// H3_ID_ERROR.
    max_streams_bidi: u16 = 100,
    /// Octets taken out of the transport for one stream, and for all, while it waits for something
    /// else from there.
    max_held_stream: u32 = 256 * 1024,
    max_held: u32 = 1024 * 1024,
    /// How long body octets may lie unread with none taken. 0: for ever.
    stuck_reader: u64 = 60 * second,
    /// Server: say that a CONNECT with `:protocol` is welcome (RFC 9220), and take one. Without it one is
    /// a malformed request.
    connect_protocol: bool = false,
    /// HTTP datagrams (RFC 9297): say that we take them (SETTINGS_H3_DATAGRAM) and give and take those of requests
    /// that are an extended CONNECT, WebSocket excepted. Needs a transport with `caps.datagrams`, set up to take
    /// DATAGRAM frames; without it nothing of this happens.
    datagrams: bool = false,
    /// Server: datagrams that came before the head of their request was read.
    datagrams_ahead: Ahead = .{},
    /// Server: from the stream's appearance to its complete head, blocked sections included. 0: none.
    head_timeout: u64 = 10 * second,
    /// Server: how long an unfinished request may bring nothing, waiting trailers included. 0: none.
    body_timeout: u64 = 60 * second,
    /// `ServerConnection` alone keeps it; a `Session` by itself does not know whether somebody waits, and does not look at
    /// it. The least a body has to bring, in octets a second over a `body_timeout`: one octet now and then is not
    /// enough any more. 0: it is.
    ///
    /// With a rate `body_timeout` is a window that is judged at its end: a body that brought less than `body_rate`
    /// times its length is late, else the next one begins. It holds as well for a body that a handler reads, whose
    /// clock runs only while the handler waits for octets and none are here (looked at 16 times in a window), and
    /// for none while octets of any request are held back here, which can shut the window they share. Counted are
    /// octets of the body as they arrive, those of a DATA frame that is not whole included. Never for a tunnel. A
    /// long exchange in both directions whose client is quiet for a while (gRPC) is a late body by this rule: hence
    /// no rate unless one is set.
    body_rate: u32 = 0,
    /// Server: requests lost before they are answered by what the peer did: its reset or stop, or a
    /// message of its that the server has to give up.
    resets: Rate = .{ .burst = 100, .per_second = 10 },
    /// Frames and streams that are allowed and of no use: empty, unknown, spare.
    glitches: Rate = .{ .burst = 1000, .per_second = 33 },
};

/// A datagram may overtake the head of its request: another packet carried it, or the head's was lost and comes
/// again. RFC 9297 section 2.1 lets the receiver drop it or keep it for about a round trip; a session does not know
/// the round trip, so the wait is a time. All the requests of a connection share the bound, and the oldest go first.
pub const Ahead = struct {
    /// Datagrams kept at once. 0: none, they are dropped.
    count: u8 = 4,
    /// Their payload octets at once; one longer than this is dropped.
    octets: u32 = 16 * 1024,
    /// How long one is kept, in nanoseconds. It is looked at when the owner next asks for events.
    wait: u64 = second / 2,
};

/// Where a graceful shutdown stands (RFC 9114 section 5.2): first that no more is wanted, a round
/// trip later what was accepted.
pub const Phase = enum { announce, final };

pub const SendError = error{
    Closed,
    UnknownStream,
    /// The peer wants no more, or the stream was given up.
    Stopped,
    /// The message has ended.
    Finished,
    /// A DATA frame is announced and these octets would not fill it.
    FrameOwed,
    /// Not a message of HTTP/3, or out of order.
    InvalidMessage,
    /// Above the peer's SETTINGS_MAX_FIELD_SECTION_SIZE.
    FieldSectionTooLarge,
    OutOfMemory,
};

pub const RequestError = error{
    Closed,
    /// The peer sent GOAWAY.
    GoingAway,
    /// Try again after `.can_request`.
    StreamLimit,
    InvalidMessage,
    FieldSectionTooLarge,
    OutOfMemory,
};

pub const ReadError = error{ UnknownStream, Closed };

/// Of `Session.sendDatagram`. `InvalidMessage`: the request is no extended CONNECT that has datagrams, or, at a server,
/// no 2xx went out yet or one that was no 2xx did.
pub const DatagramError = error{ UnknownStream, Stopped, Finished, InvalidMessage } || transport.DatagramError;

/// What a request is to datagrams.
const Datagrams = enum {
    /// Server: the head is not read yet, or the stream is not there yet. One that comes waits a while
    /// (`Limits.datagrams_ahead`).
    undecided,
    /// Not an extended CONNECT, or a WebSocket: they have none, and one that comes ends the request.
    none,
    open,
    /// The CONNECT was refused: what comes is dropped.
    refused,
};

fn datagramsOf(protocol: ?[]const u8) Datagrams {
    const name = protocol orelse return .none;
    return if (std.ascii.eqlIgnoreCase(name, "websocket")) .none else .open;
}

/// The largest quarter stream id there is (RFC 9297 section 2.1).
const max_quarter = (1 << 60) - 1;

pub fn Session(comptime T: type) type {
    comptime transport.assertTransport(T);
    return struct {
        const Self = @This();

        /// Tags may be added: a `switch` over it in a program wants an `else`.
        pub const Event = union(enum) {
            /// The peer's SETTINGS.
            settings: PeerSettings,
            /// A request, or a response (interim ones too). The fields are the caller's to free with
            /// `HeaderList.deinit`. `early`: taken before the handshake completed. `end`: the stream
            /// ended behind the head; a `content-length` that promises more is still to be found out
            /// (`.failed`).
            head: struct { id: StreamId, fields: HeaderList, early: bool, end: bool },
            /// Server: a request head above the limit. Answer it (431); its body is not read.
            head_too_large: StreamId,
            /// Body octets arrived: `readBody`.
            body: StreamId,
            trailers: struct { id: StreamId, fields: HeaderList },
            /// The message was received whole.
            end: StreamId,
            /// A short `sendData` may be tried again.
            writable: StreamId,
            /// The peer's transport has all we sent.
            delivered: StreamId,
            /// The peer reset its side: nothing more is read. What we had finished (`end` given and
            /// written) still goes; an unfinished message of ours is given up.
            reset: transport.StreamCode,
            /// The peer wants no more of what we send.
            stopped: transport.StreamCode,
            /// We gave up reading (nobody read, or too much was held). Sending still works.
            read_abandoned: transport.StreamCode,
            /// The session ended the stream: the peer broke a rule, or time ran out.
            failed: transport.StreamCode,
            /// Server: the request broke a rule and its stream was reset, here is which. For a
            /// record, no more: where the request was told of, `.failed` comes for it too. It comes
            /// at most once for a stream, and `limits.resets` bounds how many a client can cause.
            request_fault: struct { id: StreamId, why: http.Server.RefusedError },
            /// An HTTP datagram of the request `id`, once. What arrived before the end of the peer's side is told before
            /// `.end`; after a `.reset` what was not told yet may be dropped. `payload` is valid until the next `next`. Comes behind the
            /// events of the streams, so at a server after the `.head`; at a client it may come before it.
            datagram: struct { id: StreamId, payload: []const u8 },
            /// Client: another request may be possible.
            can_request,
            /// Client: the server takes no request with this id or a higher one. Server: the client's.
            goaway: u62,
            /// 0-RTT was refused: every stream is gone, ids count from 0.
            early_data_rejected,
            /// `code` is set when this side closed.
            closed: struct { cause: transport.Closed, code: ?u62 },
        };

        const Stream = struct {
            id: StreamId,
            queued: bool = false,
            /// The application knows this stream.
            told: bool = false,
            charged: bool = false,
            created: u64,
            /// Since when `head_timeout` counts: `created`, or later (`holdHeads`).
            head_since: u64,
            last_in: u64,
            unread_since: ?u64 = null,
            priority: Priority = .{},
            /// A PRIORITY_UPDATE named this stream: the request's field does not count any more.
            updated: bool = false,
            turn: u64 = 0,

            // What is read.
            readable: bool = false,
            fin_seen: bool = false,
            read_over: bool = false,
            reader: frame.Reader = .{},
            state: enum { header, data, headers, skip } = .header,
            left: u64 = 0,
            payload: std.ArrayList(u8) = .empty,
            taken: std.ArrayList(u8) = .empty,
            taken_at: usize = 0,
            phase: enum { head, body, trailed } = .head,
            blocked: bool = false,
            unblocked: ?qpack.Decoder.Error!HeaderList = null,
            announced: bool = false,
            declared: u64 = 0,
            content_length: ?u64 = null,
            no_content: bool = false,
            datagrams: Datagrams = .undecided,
            /// The request was HEAD, or CONNECT.
            head_request: bool = false,
            connect: bool = false,

            // What is written.
            out: std.ArrayList(u8) = .empty,
            out_at: usize = 0,
            data_left: u64 = 0,
            head_sent: bool = false,
            fin_wanted: bool = false,
            fin_sent: bool = false,
            write_over: bool = false,
            /// A write was short or refused: an event of this connection has to come.
            waiting: bool = false,
            want_writable: bool = false,

            // What is owed to the application.
            /// It was told, or is about to be, how the peer's message ended: whole, or by a reset.
            ended: bool = false,
            reset_code: ?u62 = null,
            stop_code: ?u62 = null,
            abandon_code: ?u62 = null,
            fail_code: ?u62 = null,
            delivered: bool = false,

            fn heldLen(st: *const Stream) usize {
                return st.taken.items.len - st.taken_at;
            }
        };

        /// One of our own unidirectional streams.
        const Out = struct {
            id: ?StreamId = null,
            buf: std.ArrayList(u8) = .empty,
            at: usize = 0,
            waiting: bool = false,
        };
        const control = 0;
        const encoder_stream = 1;
        const decoder_stream = 2;

        /// One of the peer's.
        const In = struct { id: ?StreamId = null, readable: bool = false };

        const Unknown = struct { id: StreamId, int: frame.Varint = .{}, readable: bool = true };

        const Update = struct { index: u62, priority: Priority };

        /// A datagram of the request stream `index` that waits for its head, since `at`.
        const Early = struct { index: u62, at: u64, bytes: []u8 };

        const Bucket = struct {
            /// What is spent, in billionths of a token.
            spent: u64 = 0,
            last: u64 = 0,

            fn take(b: *Bucket, now: u64, rate: Rate) bool {
                b.spent -|= (now -| b.last) *| rate.per_second;
                b.last = @max(b.last, now);
                if (b.spent + second > @as(u64, rate.burst) * second) return false;
                b.spent += second;
                return true;
            }
        };

        const Source = struct { bytes: []const u8, fin: bool };

        gpa: std.mem.Allocator,
        side: Side,
        limits: Limits,
        now: u64 = 0,

        /// The request streams, by id.
        streams: std.ArrayList(*Stream) = .empty,
        turns: u64 = 0,
        held: usize = 0,
        /// The datagram of the event `next` gave last.
        datagram_in: std.ArrayList(u8) = .empty,
        /// Datagrams ahead of their heads, the oldest first, and their octets.
        ahead: std.ArrayList(Early) = .empty,
        ahead_octets: usize = 0,

        own: [3]Out = @splat(.{}),
        peer_control: In = .{},
        peer_encoder: In = .{},
        peer_decoder: In = .{},
        unknown: std.ArrayList(Unknown) = .empty,
        control_reader: frame.Reader = .{},
        control_state: enum { header, collect, skip } = .header,
        control_type: u62 = 0,
        control_left: u64 = 0,
        control_payload: std.ArrayList(u8) = .empty,

        /// Made when the peer first needs one that remembers: with a dynamic table, or instructions.
        /// A section of the static table alone is decoded by one on the stack, so an idle session
        /// keeps none.
        decoder: ?*qpack.Decoder = null,
        encoder: ?*qpack.Encoder = null,
        peer: ?PeerSettings = null,
        updates: std.ArrayList(Update) = .empty,
        accept_due: [2]bool = @splat(false),
        /// Request streams the peer opened.
        accepted: u62 = 0,
        goaway_sent: ?u62 = null,
        goaway_received: ?u62 = null,
        max_push_id: ?u62 = null,
        resets: Bucket = .{},
        glitches: Bucket = .{},

        closed: ?transport.Closed = null,
        sent_code: ?u62 = null,
        /// A connection error met after the connection had closed: whatever stream carried it is
        /// read no further.
        broke: ?u62 = null,
        close_told: bool = false,
        settings_due: bool = false,
        goaway_due: bool = false,
        can_request_due: bool = false,
        rejected_due: bool = false,

        pub fn init(gpa: std.mem.Allocator, side: Side, limits: Limits) Self {
            return .{ .gpa = gpa, .side = side, .limits = limits };
        }

        fn newDecoder(gpa: std.mem.Allocator, limits: Limits) qpack.Decoder {
            return .init(gpa, .{
                .max_table_capacity = limits.qpack_max_table_capacity,
                .max_blocked_streams = limits.qpack_max_blocked_streams,
                .max_field_section_size = limits.max_field_section_size,
                .max_decoder_stream_bytes = 4096,
            });
        }

        pub fn deinit(s: *Self) void {
            s.dropAll();
            s.streams.deinit(s.gpa);
            for (&s.own) |*o| o.buf.deinit(s.gpa);
            s.unknown.deinit(s.gpa);
            s.control_payload.deinit(s.gpa);
            s.datagram_in.deinit(s.gpa);
            while (s.ahead.items.len != 0) s.dropAhead(0);
            s.ahead.deinit(s.gpa);
            s.updates.deinit(s.gpa);
            s.dropDecoder();
            s.dropEncoder();
            s.* = undefined;
        }

        fn ensureDecoder(s: *Self) error{OutOfMemory}!*qpack.Decoder {
            if (s.decoder) |d| return d;
            const d = try s.gpa.create(qpack.Decoder);
            d.* = newDecoder(s.gpa, s.limits);
            s.decoder = d;
            return d;
        }

        fn dropDecoder(s: *Self) void {
            if (s.decoder) |d| {
                d.deinit();
                s.gpa.destroy(d);
                s.decoder = null;
            }
        }

        fn dropEncoder(s: *Self) void {
            if (s.encoder) |e| {
                e.deinit();
                s.gpa.destroy(e);
                s.encoder = null;
            }
        }

        fn dropAll(s: *Self) void {
            for (s.streams.items) |st| s.destroy(st);
            s.streams.clearRetainingCapacity();
        }

        fn destroy(s: *Self, st: *Stream) void {
            // A priority kept for a head that was never read.
            _ = s.takeUpdate(st.id);
            s.held -= st.heldLen();
            st.payload.deinit(s.gpa);
            st.taken.deinit(s.gpa);
            st.out.deinit(s.gpa);
            if (st.unblocked) |u| {
                if (u) |fields| {
                    var f = fields;
                    f.deinit(s.gpa);
                } else |_| {}
            }
            s.gpa.destroy(st);
        }

        /// Our own close is done: nothing of the connection is looked at any more.
        fn dead(s: *const Self) bool {
            return s.sent_code != null;
        }

        // ── the transport's events ──────────────────────────────────────────

        /// Takes one event of the transport.
        pub fn handle(s: *Self, q: *T, event: transport.Event, now: u64) void {
            s.now = now;
            if (s.dead() or s.closed != null) return;
            switch (event) {
                .stream_opened => |dir| {
                    s.accept_due[@backingInt(dir)] = true;
                    s.accept(q);
                },
                .streams_available => |dir| if (dir == .bidi and s.side == .client) {
                    s.can_request_due = true;
                },
                .readable => |id| if (s.find(id)) |st| {
                    st.readable = true;
                    st.announced = false;
                    st.last_in = now;
                    queue(st);
                } else {
                    for ([_]*In{ &s.peer_control, &s.peer_encoder, &s.peer_decoder }) |in| {
                        if (in.id == id) in.readable = true;
                    }
                    for (s.unknown.items) |*u| {
                        if (u.id == id) u.readable = true;
                    }
                },
                .writable => |id| if (s.find(id)) |st| {
                    st.waiting = false;
                    queue(st);
                } else for (&s.own) |*o| {
                    if (o.id == id) o.waiting = false;
                },
                .stream_done => |id| if (s.find(id)) |st| {
                    st.write_over = true;
                    if (st.told and st.fin_sent) st.delivered = true;
                    queue(st);
                },
                .stream_reset => |x| if (s.find(x.id)) |st| {
                    s.peerReset(q, st, x.code);
                } else s.uniEnded(q, x.id),
                .stop_sending => |x| if (s.find(x.id)) |st| {
                    s.peerStop(q, st, x.code);
                } else for (s.own) |o| {
                    if (o.id == x.id) s.fatal(q, code.closed_critical_stream);
                },
                .early_data_rejected => s.restart(),
                .closed => |cause| s.transportClosed(q, cause),
            }
        }

        /// A stream of the peer that is not a request's was reset.
        fn uniEnded(s: *Self, q: *T, id: StreamId) void {
            for ([_]In{ s.peer_control, s.peer_encoder, s.peer_decoder }) |in| {
                if (in.id == id) return s.fatal(q, code.closed_critical_stream);
            }
            // Before its type was known it may end as it likes (RFC 9114 section 6.2).
            for (s.unknown.items, 0..) |u, i| if (u.id == id) {
                _ = s.unknown.swapRemove(i);
                return;
            };
        }

        fn restart(s: *Self) void {
            s.dropAll();
            for (&s.own) |*o| {
                o.buf.clearRetainingCapacity();
                o.* = .{ .buf = o.buf };
            }
            s.peer_control = .{};
            s.peer_encoder = .{};
            s.peer_decoder = .{};
            s.unknown.clearRetainingCapacity();
            s.control_reader = .{};
            s.control_state = .header;
            s.control_payload.clearRetainingCapacity();
            s.dropDecoder();
            s.dropEncoder();
            s.peer = null;
            s.goaway_sent = null;
            s.goaway_received = null;
            s.settings_due = false;
            s.goaway_due = false;
            s.can_request_due = false;
            s.rejected_due = true;
        }

        fn transportClosed(s: *Self, q: *T, cause: transport.Closed) void {
            s.closed = cause;
            // A GOAWAY that came with the close still says what was not carried out.
            for ([_]*In{ &s.peer_control, &s.peer_encoder, &s.peer_decoder }) |in| in.readable = true;
            for (s.unknown.items) |*u| u.readable = true;
            s.readPeer(q);
            for (s.streams.items) |st| {
                st.announced = false;
                s.endWriting(st);
                queue(st);
            }
        }

        fn peerReset(s: *Self, q: *T, st: *Stream, c: u62) void {
            if (st.read_over) return;
            if (!s.charge(q, st)) return;
            s.endReading(q, st, false);
            // An answer already finished still goes (RFC 9114 section 4.1.1: a cancel ends what is
            // open); an unfinished one goes with the request.
            if (!st.write_over and !st.fin_sent) {
                q.reset(st.id, code.request_cancelled);
                s.endWriting(st);
            }
            if (st.told) {
                st.reset_code = c;
                st.ended = true;
            }
            queue(st);
        }

        fn peerStop(s: *Self, q: *T, st: *Stream, c: u62) void {
            if (st.write_over) return;
            if (!st.fin_sent and !s.charge(q, st)) return;
            s.endWriting(st);
            if (st.told) st.stop_code = c;
            queue(st);
        }

        /// The message is given up because of what the peer sent. A request lost so before it was
        /// answered is one the peer cancelled, only with our own reset (CVE-2025-8671, MadeYouReset).
        fn refuse(s: *Self, q: *T, st: *Stream, c: u62) void {
            if (s.charge(q, st)) s.fail(q, st, c);
        }

        /// `refuse`, and the event that says why. None after the connection closed.
        fn refuseFor(s: *Self, q: *T, st: *Stream, c: u62, why: http.Server.RefusedError) ?Event {
            s.refuse(q, st, c);
            return if (s.side == .server and s.closed == null) .{ .request_fault = .{ .id = st.id, .why = why } } else null;
        }

        /// A request cancelled before it was answered. False: the peer did that too often.
        fn charge(s: *Self, q: *T, st: *Stream) bool {
            if (s.side != .server or st.charged or st.fin_sent) return true;
            st.charged = true;
            if (s.resets.take(s.now, s.limits.resets)) return true;
            s.fatal(q, code.excessive_load);
            return false;
        }

        /// Something allowed and of no use. False: too much of it, the connection is closed.
        fn glitch(s: *Self, q: *T) bool {
            if (s.glitches.take(s.now, s.limits.glitches)) return true;
            s.fatal(q, code.excessive_load);
            return false;
        }

        fn fatal(s: *Self, q: *T, c: u62) void {
            // Closed already, by either side: nobody to tell, and what carried the error is still
            // not to be read on.
            if (s.closed != null) {
                s.broke = c;
                return;
            }
            s.sent_code = c;
            s.closed = .local;
            q.close(c, "");
        }

        fn qpackFatal(s: *Self, q: *T, c: qpack.ErrorCode) void {
            s.fatal(q, @backingInt(c));
        }

        fn outOfMemory(s: *Self, q: *T) void {
            s.fatal(q, code.internal_error);
        }

        // ── the streams ─────────────────────────────────────────────────────

        fn order(id: StreamId, st: *Stream) std.math.Order {
            return std.math.order(@backingInt(id), @backingInt(st.id));
        }

        fn find(s: *const Self, id: StreamId) ?*Stream {
            const at = std.sort.binarySearch(*Stream, s.streams.items, id, order) orelse return null;
            return s.streams.items[at];
        }

        /// Ids of one direction come in increasing order, so a new one goes to the end.
        fn add(s: *Self, id: StreamId) error{OutOfMemory}!*Stream {
            try s.streams.ensureUnusedCapacity(s.gpa, 1);
            const st = try s.gpa.create(Stream);
            st.* = .{ .id = id, .created = s.now, .head_since = s.now, .last_in = s.now };
            s.streams.appendAssumeCapacity(st);
            return st;
        }

        /// `next` looks at it in its turn.
        fn queue(st: *Stream) void {
            st.queued = true;
        }

        /// The queued stream to serve: by urgency, then those that are not incremental by id, then the
        /// incremental ones in turn (RFC 9218 section 10).
        fn pick(s: *const Self) ?usize {
            var best: ?usize = null;
            var first: priority.Rank = undefined;
            for (s.streams.items, 0..) |st, i| {
                if (!st.queued) continue;
                const rank: priority.Rank = .{ .priority = st.priority, .turn = if (st.priority.incremental) st.turn else @backingInt(st.id) };
                if (best == null or rank.before(first)) {
                    best = i;
                    first = rank;
                }
            }
            return best;
        }

        fn accept(s: *Self, q: *T) void {
            for ([_]transport.Dir{ .bidi, .uni }) |dir| {
                const due = &s.accept_due[@backingInt(dir)];
                while (due.* and !s.dead()) {
                    const id = (q.acceptStream(dir) catch break) orelse {
                        due.* = false;
                        break;
                    };
                    if (dir == .uni) {
                        s.unknown.append(s.gpa, .{ .id = id }) catch q.stopSending(id, code.internal_error);
                    } else if (s.side == .client) {
                        s.fatal(q, code.stream_creation_error);
                    } else s.acceptRequest(q, id);
                }
            }
        }

        fn acceptRequest(s: *Self, q: *T, id: StreamId) void {
            s.accepted += 1;
            const after_goaway = if (s.goaway_sent) |g| @backingInt(id) >= g else false;
            const st: ?*Stream = if (after_goaway) null else s.add(id) catch null;
            const new = st orelse {
                _ = s.takeUpdate(id);
                q.reset(id, code.request_rejected);
                q.stopSending(id, code.request_rejected);
                return;
            };
            new.readable = true;
            queue(new);
        }

        // ── next ────────────────────────────────────────────────────────────

        /// The next thing that happened, or null. Call until null.
        pub fn next(s: *Self, q: *T, now: u64) ?Event {
            s.now = now;
            if (s.closed == null) {
                s.accept(q);
                s.openOwn(q);
                s.readPeer(q);
                s.expire(q);
            }
            if (s.dead()) return s.closedEvent();
            if (s.rejected_due) {
                s.rejected_due = false;
                return .early_data_rejected;
            }
            if (s.settings_due) {
                s.settings_due = false;
                return .{ .settings = s.peer.? };
            }
            if (s.goaway_due) {
                s.goaway_due = false;
                return .{ .goaway = s.goaway_received.? };
            }
            if (s.can_request_due) {
                s.can_request_due = false;
                return .can_request;
            }
            while (true) {
                // In front of the streams what is for a request already known: it is told before what its stream
                // says next, which may be its end.
                switch (s.takeDatagram(q, .known)) {
                    .event => |event| return event,
                    .again, .none => {},
                }
                while (s.pick()) |i| {
                    const st = s.streams.items[i];
                    if (s.advance(q, st)) |event| return event;
                    st.queued = false;
                    if (st.read_over and st.write_over) {
                        _ = s.streams.orderedRemove(i);
                        s.destroy(st);
                    }
                }
                // Behind the streams, so that the head of a request is read before its datagrams.
                switch (s.takeDatagram(q, .all)) {
                    .event => |event| return event,
                    // A request was ended by it, and its `.failed` is to be told.
                    .again => {},
                    .none => break,
                }
            }
            // Sections that were unblocked and instructions written on the way.
            if (s.closed == null) s.flushOwn(q);
            if (s.closed != null) return s.closedEvent();
            return null;
        }

        fn closedEvent(s: *Self) ?Event {
            if (s.close_told) return null;
            s.close_told = true;
            // Of a connection we closed nothing is told or read any more, and it may be kept long after: for a handler that has not
            // returned. (Where the peer closed, the streams ended one by one.)
            if (s.dead()) for (s.streams.items) |st| {
                s.held -= st.heldLen();
                st.payload.clearAndFree(s.gpa);
                st.taken.clearAndFree(s.gpa);
                st.taken_at = 0;
            };
            return .{ .closed = .{ .cause = s.closed.?, .code = s.sent_code } };
        }

        const Taken = union(enum) { event: Event, again, none };

        /// Datagrams of the transport until one is for a request that takes it (RFC 9297 section 2.1).
        /// `.known` stops at a datagram of a request that does not take it (yet), and leaves it.
        fn takeDatagram(s: *Self, q: *T, which: enum { known, all }) Taken {
            if (comptime !T.caps.datagrams) return .none;
            if (!s.limits.datagrams or s.closed != null) return .none;
            // What waited for a head that is read now is older than anything the transport still has.
            switch (s.takeAhead(q)) {
                .none => {},
                else => |taken| return taken,
            }
            while (q.peekDatagram()) |bytes| {
                const r = varint.read(bytes) catch {
                    s.fatal(q, code.datagram_error);
                    return .none;
                };
                if (r.value > max_quarter) {
                    s.fatal(q, code.datagram_error);
                    return .none;
                }
                // A stream that could not have been opened.
                if (s.side == .server and r.value >= @as(u64, s.accepted) + s.limits.max_streams_bidi) {
                    s.fatal(q, code.id_error);
                    return .none;
                }
                const id: StreamId = @fromBackingInt(@as(u62, @intCast(r.value)) * 4);
                const st = s.find(id);
                const kind = s.datagramsFor(st, @intCast(r.value));
                if (which == .known and kind != .open) return .none;
                switch (kind) {
                    .open => {
                        s.datagram_in.clearRetainingCapacity();
                        // Without memory it is lost, as a datagram may be.
                        const kept = if (s.datagram_in.appendSlice(s.gpa, bytes[r.len..])) true else |_| false;
                        q.consumeDatagram();
                        if (kept) return .{ .event = .{ .datagram = .{ .id = id, .payload = s.datagram_in.items } } };
                    },
                    .none => {
                        q.consumeDatagram();
                        // A cancellation of the peer's making, and counted as every such one.
                        if (s.refuseFor(q, st.?, code.datagram_error, error.UnexpectedDatagram)) |event| return .{ .event = event };
                        return if (s.closed != null) .none else .again;
                    },
                    .undecided => {
                        s.keepAhead(@intCast(r.value), bytes[r.len..]);
                        q.consumeDatagram();
                    },
                    .refused => q.consumeDatagram(),
                }
            }
            return .none;
        }

        /// What the request stream `index` is to datagrams; `st` is the stream, if it is there.
        fn datagramsFor(s: *const Self, st: ?*Stream, index: u62) Datagrams {
            if (st) |x| return if (x.read_over) .refused else x.datagrams;
            // A stream the peer has yet to open may come; one of ours, or one that was, is over.
            return if (s.side == .server and index >= s.accepted) .undecided else .refused;
        }

        /// Keeps a datagram that is ahead of its head; the oldest make room. Without memory it is lost, as a
        /// datagram may be.
        fn keepAhead(s: *Self, index: u62, payload: []const u8) void {
            const bounds = s.limits.datagrams_ahead;
            if (bounds.count == 0 or payload.len > bounds.octets) return;
            while (s.ahead.items.len >= bounds.count or s.ahead_octets > bounds.octets - payload.len) s.dropAhead(0);
            const copy = s.gpa.dupe(u8, payload) catch return;
            s.ahead.append(s.gpa, .{ .index = index, .at = s.now, .bytes = copy }) catch return s.gpa.free(copy);
            s.ahead_octets += copy.len;
        }

        /// The octets are wiped, as those of a queue of datagrams are.
        fn dropAhead(s: *Self, i: usize) void {
            const item = s.ahead.orderedRemove(i);
            s.ahead_octets -= item.bytes.len;
            std.crypto.secureZero(u8, item.bytes);
            s.gpa.free(item.bytes);
        }

        /// The oldest datagram whose head has been read since it came. What waited too long goes, and so does
        /// what was for a request that is over or was refused; one for a request that takes none ends it, as it
        /// would have behind the head.
        fn takeAhead(s: *Self, q: *T) Taken {
            var i: usize = 0;
            while (i < s.ahead.items.len) {
                const item = s.ahead.items[i];
                const st = s.find(@fromBackingInt(item.index * 4));
                const late = s.now -| item.at > s.limits.datagrams_ahead.wait;
                const kind: Datagrams = if (late) .refused else s.datagramsFor(st, item.index);
                switch (kind) {
                    .undecided => {
                        i += 1;
                        continue;
                    },
                    .open => {
                        s.datagram_in.clearRetainingCapacity();
                        const kept = if (s.datagram_in.appendSlice(s.gpa, item.bytes)) true else |_| false;
                        s.dropAhead(i);
                        if (kept) return .{ .event = .{ .datagram = .{ .id = @fromBackingInt(item.index * 4), .payload = s.datagram_in.items } } };
                    },
                    .none => {
                        s.dropAhead(i);
                        if (s.refuseFor(q, st.?, code.datagram_error, error.UnexpectedDatagram)) |event| return .{ .event = event };
                        return if (s.closed != null) .none else .again;
                    },
                    .refused => s.dropAhead(i),
                }
            }
            return .none;
        }

        fn advance(s: *Self, q: *T, st: *Stream) ?Event {
            while (!s.dead()) {
                const id = st.id;
                if (st.fail_code) |c| {
                    st.fail_code = null;
                    return .{ .failed = .{ .id = id, .code = c } };
                }
                if (st.reset_code) |c| {
                    st.reset_code = null;
                    return .{ .reset = .{ .id = id, .code = c } };
                }
                if (st.stop_code) |c| {
                    st.stop_code = null;
                    return .{ .stopped = .{ .id = id, .code = c } };
                }
                s.flush(q, st);
                // A write may have found the peer's stop: it is told now, and no event comes for it.
                if (st.stop_code != null) continue;
                s.takeAside(q, st);
                if (st.abandon_code) |c| {
                    st.abandon_code = null;
                    return .{ .read_abandoned = .{ .id = id, .code = c } };
                }
                if (s.parse(q, st)) |event| return event;
                // Parsing may have failed the stream.
                if (st.fail_code != null or st.abandon_code != null) continue;
                if (st.want_writable and !st.waiting and st.out.items.len == 0 and !st.write_over) {
                    st.want_writable = false;
                    s.turns += 1;
                    st.turn = s.turns;
                    return .{ .writable = id };
                }
                if (st.delivered) {
                    st.delivered = false;
                    return .{ .delivered = id };
                }
                return null;
            }
            return null;
        }

        // ── reading a request stream ────────────────────────────────────────

        /// What is to be read next: the octets taken aside, else the transport's.
        fn source(s: *Self, q: *T, st: *Stream) Source {
            _ = s;
            if (st.heldLen() != 0) return .{ .bytes = st.taken.items[st.taken_at..], .fin = st.fin_seen };
            if (st.fin_seen) return .{ .bytes = "", .fin = true };
            const nothing: Source = .{ .bytes = "", .fin = false };
            if (!st.readable) return nothing;
            // Reset: the event says so. Unknown: a close did that.
            const got = q.peek(st.id) catch {
                st.readable = false;
                return nothing;
            };
            if (got.bytes.len == 0) {
                if (!got.fin) {
                    st.readable = false;
                    return nothing;
                }
                q.consume(st.id, 0);
                st.fin_seen = true;
            }
            return .{ .bytes = got.bytes, .fin = got.fin };
        }

        /// Gives back `n` octets of what `source` returned, with no call of the transport in between.
        fn used(s: *Self, q: *T, st: *Stream, from: Source, n: usize) void {
            if (st.heldLen() != 0) {
                st.taken_at += n;
                s.held -= n;
                if (st.heldLen() == 0) {
                    st.taken.clearAndFree(s.gpa);
                    st.taken_at = 0;
                }
                return;
            }
            if (from.fin and n == from.bytes.len) st.fin_seen = true;
            q.consume(st.id, n);
        }

        /// While a stream waits for something that comes through this connection (room to write, or a
        /// QPACK instruction), its octets may not stay in the transport. At a bound they do where the
        /// transport holds up only this stream by it, and the clock of a stuck reader decides;
        /// elsewhere the reading side is given up.
        fn takeAside(s: *Self, q: *T, st: *Stream) void {
            if (s.closed != null) return;
            if (!st.waiting and st.out.items.len == 0 and !st.blocked) return;
            while (st.readable and !st.fin_seen) {
                const got = q.peek(st.id) catch {
                    st.readable = false;
                    return;
                };
                if (got.bytes.len == 0 and !got.fin) {
                    st.readable = false;
                    return;
                }
                const room = @min(@as(usize, s.limits.max_held_stream) -| st.heldLen(), @as(usize, s.limits.max_held) -| s.held);
                if (got.bytes.len > room and !T.caps.per_stream_backpressure)
                    return s.abandonReading(q, st, code.excessive_load);
                const n = @min(got.bytes.len, room);
                if (n == 0 and got.bytes.len != 0) return;
                if (st.taken_at != 0) {
                    st.taken.replaceRangeAssumeCapacity(0, st.taken_at, "");
                    st.taken_at = 0;
                }
                st.taken.appendSlice(s.gpa, got.bytes[0..n]) catch return s.outOfMemory(q);
                s.held += n;
                if (got.fin and n == got.bytes.len) st.fin_seen = true;
                q.consume(st.id, n);
            }
        }

        fn parse(s: *Self, q: *T, st: *Stream) ?Event {
            s.broke = null;
            const event = s.frames(q, st);
            if (s.broke == null and !s.dead()) return event;
            // After a close of our own nothing is told; after the peer's, a broken message is cut.
            if (event) |e| switch (e) {
                inline .head, .trailers => |x| {
                    var fields = x.fields;
                    fields.deinit(s.gpa);
                },
                else => {},
            };
            if (s.broke) |c| {
                s.endReading(q, st, true);
                if (st.told) st.fail_code = c;
            }
            return null;
        }

        fn frames(s: *Self, q: *T, st: *Stream) ?Event {
            while (!st.read_over and !s.dead() and s.broke == null) {
                if (st.unblocked) |result| {
                    st.unblocked = null;
                    if (s.section(q, st, result)) |event| return event;
                    continue;
                }
                if (st.blocked) {
                    if (s.closed != null) return s.cut(q, st);
                    s.takeAside(q, st);
                    return null;
                }
                const from = s.source(q, st);
                if (from.bytes.len == 0) {
                    if (from.fin) {
                        if (st.state == .header) return s.messageEnd(q, st);
                        s.fatal(q, code.frame_error);
                        return null;
                    }
                    if (s.closed != null) return s.cut(q, st);
                    return null;
                }
                switch (st.state) {
                    .header => {
                        const fed = st.reader.feed(from.bytes);
                        s.used(q, st, from, fed.used);
                        const header = fed.header orelse continue;
                        if (s.frameHeader(q, st, header)) |event| return event;
                    },
                    .data => {
                        if (st.unread_since == null) {
                            st.unread_since = s.now;
                        }
                        if (st.announced) return null;
                        st.announced = true;
                        return .{ .body = st.id };
                    },
                    .headers, .skip => {
                        const n: usize = @intCast(@min(from.bytes.len, st.left));
                        // A small section that came in one piece is decoded from here: `from` is gone once it is
                        // counted as used, and a block for each request's head was one of its allocations.
                        var near: [near_section]u8 = undefined;
                        const whole = st.state == .headers and st.payload.items.len == 0 and n == st.left and n <= near.len;
                        defer if (whole) wipe.zero(near[0..n]);
                        if (whole) {
                            @memcpy(near[0..n], from.bytes[0..n]);
                        } else if (st.state == .headers) st.payload.appendSlice(s.gpa, from.bytes[0..n]) catch {
                            s.outOfMemory(q);
                            return null;
                        };
                        s.used(q, st, from, n);
                        st.left -= n;
                        if (st.left != 0) continue;
                        const was = st.state;
                        st.state = .header;
                        if (was == .headers) if (s.decode(q, st, if (whole) near[0..n] else st.payload.items)) |event| return event;
                    },
                }
            }
            return null;
        }

        fn frameHeader(s: *Self, q: *T, st: *Stream, h: frame.Header) ?Event {
            switch (frame.verdict(h.type, .request, s.side)) {
                .unexpected => s.fatal(q, code.frame_unexpected),
                .no_push => s.fatal(q, code.id_error),
                .ignore => if (s.glitch(q) and h.len != 0) {
                    st.left = h.len;
                    st.state = .skip;
                },
                .ok => if (h.type == frame.data) {
                    if (st.phase != .body) {
                        s.fatal(q, code.frame_unexpected);
                    } else if (h.len == 0) {
                        _ = s.glitch(q);
                    } else {
                        st.declared +|= h.len;
                        const too_much = if (st.content_length) |n| st.declared > n else false;
                        if (st.no_content or too_much) {
                            return s.refuseFor(q, st, code.message_error, error.BodyLengthMismatch);
                        } else {
                            st.left = h.len;
                            st.state = .data;
                            st.announced = false;
                        }
                    }
                } else if (st.phase == .trailed or (st.connect and st.phase == .body)) {
                    s.fatal(q, code.frame_unexpected);
                } else if (h.len > s.limits.max_field_section_size) {
                    return s.tooLarge(q, st);
                } else if (h.len == 0) {
                    return s.decode(q, st, "");
                } else {
                    st.left = h.len;
                    st.state = .headers;
                },
            }
            return null;
        }

        /// `encoded` is the whole payload of a HEADERS frame: `st.payload`, or a copy the caller keeps.
        fn decode(s: *Self, q: *T, st: *Stream, encoded: []const u8) ?Event {
            defer st.payload.clearAndFree(s.gpa);
            var local = newDecoder(s.gpa, s.limits);
            defer local.deinit();
            const decoder = if (s.decoder == null and s.limits.qpack_max_table_capacity == 0) &local else s.ensureDecoder() catch {
                s.outOfMemory(q);
                return null;
            };
            const result = decoder.decodeSection(@backingInt(st.id), encoded) catch |err| switch (err) {
                error.FieldSectionTooLarge => return s.tooLarge(q, st),
                error.DecompressionFailed, error.TooManyBlockedStreams => {
                    s.qpackFatal(q, .decompression_failed);
                    return null;
                },
                error.BlockedBytesExceeded => return s.refuseFor(q, st, code.excessive_load, if (st.phase == .head) error.HeadTooLarge else error.TrailersTooLarge),
                error.DecoderStreamBacklog => {
                    s.fatal(q, code.excessive_load);
                    return null;
                },
                // A blocked stream is not read.
                error.StreamBlocked => {
                    s.fatal(q, code.internal_error);
                    return null;
                },
                error.OutOfMemory => {
                    s.outOfMemory(q);
                    return null;
                },
            };
            s.collectInstructions(q);
            switch (result) {
                .blocked => {
                    st.blocked = true;
                    return null;
                },
                .fields => |fields| return s.section(q, st, fields),
            }
        }

        /// A decoded field section, at once or after it was blocked.
        fn section(s: *Self, q: *T, st: *Stream, result: qpack.Decoder.Error!HeaderList) ?Event {
            var fields = result catch |err| switch (err) {
                error.FieldSectionTooLarge => return s.tooLarge(q, st),
                error.OutOfMemory => {
                    s.outOfMemory(q);
                    return null;
                },
                else => {
                    s.qpackFatal(q, .decompression_failed);
                    return null;
                },
            };
            if (fields.fields.len > s.limits.max_fields) {
                fields.deinit(s.gpa);
                return s.tooLarge(q, st);
            }
            const kind: message.Kind = if (st.phase != .head) .trailers else if (s.side == .server) .request else .response;
            if (message.check(kind, fields.fields)) |m| {
                if (m.protocol == null or s.limits.connect_protocol) return s.checked(q, st, fields, kind, m);
            } else |_| {}
            const why = if (kind == .request) s.headFault(fields.fields) else error.MalformedTrailers;
            fields.deinit(s.gpa);
            return s.refuseFor(q, st, code.message_error, why);
        }

        fn headFault(s: *const Self, fields: []const Field) http.Server.RefusedError {
            comptime std.debug.assert(@sizeOf(Field) == @sizeOf(http.hpack.Field) and
                @offsetOf(Field, "name") == @offsetOf(http.hpack.Field, "name") and
                @offsetOf(Field, "value") == @offsetOf(http.hpack.Field, "value"));
            return http.mux.headFault(@ptrCast(fields), .{ .needs_authority = true, .extended_connect = s.limits.connect_protocol });
        }

        /// A field section that is right.
        fn checked(s: *Self, q: *T, st: *Stream, fields: HeaderList, kind: message.Kind, m: message.Message) ?Event {
            switch (kind) {
                .trailers => {
                    st.phase = .trailed;
                    return .{ .trailers = .{ .id = st.id, .fields = fields } };
                },
                .request => {
                    st.phase = .body;
                    st.connect = m.method == .connect;
                    st.datagrams = datagramsOf(m.protocol);
                    if (!st.connect) st.content_length = m.content_length;
                    // The frame wins over the field, whichever was read first (RFC 9218 section 7). A
                    // frame kept from before the stream is older than one that found it.
                    const kept = s.takeUpdate(st.id);
                    s.setPriority(q, st, if (st.updated) st.priority else kept orelse m.priority orelse .{});
                },
                .response => if (m.status >= 200) {
                    st.phase = .body;
                    // A CONNECT that was refused is an ordinary answer (RFC 9114 section 4.4).
                    st.connect = st.connect and m.status < 300;
                    if (m.status >= 300 and st.datagrams == .open) st.datagrams = .refused;
                    st.no_content = st.head_request or m.status == 204 or m.status == 304;
                    if (!st.no_content and !st.connect) st.content_length = m.content_length;
                },
            }
            st.told = true;
            const early = q.earlyData();
            const from = s.source(q, st);
            return .{ .head = .{ .id = st.id, .fields = fields, .early = early, .end = from.fin and from.bytes.len == 0 } };
        }

        fn tooLarge(s: *Self, q: *T, st: *Stream) ?Event {
            if (s.side == .server and st.phase == .head) {
                st.told = true;
                if (s.closed == null) q.stopSending(st.id, code.no_error);
                s.endReading(q, st, false);
                return .{ .head_too_large = st.id };
            }
            return s.refuseFor(q, st, code.excessive_load, error.TrailersTooLarge);
        }

        /// The FIN, at a frame's end.
        fn messageEnd(s: *Self, q: *T, st: *Stream) ?Event {
            if (st.reader.partial()) {
                s.fatal(q, code.frame_error);
                return null;
            }
            if (st.phase == .head)
                return s.refuseFor(q, st, if (s.side == .server) code.request_incomplete else code.message_error, error.IncompleteHead);
            if (!st.no_content) if (st.content_length) |n| if (n != st.declared)
                return s.refuseFor(q, st, code.message_error, error.BodyLengthMismatch);
            s.endReading(q, st, true);
            st.ended = true;
            return .{ .end = st.id };
        }

        /// The connection is gone and the rest of this message never comes.
        fn cut(s: *Self, q: *T, st: *Stream) ?Event {
            s.endReading(q, st, true);
            if (st.told) st.fail_code = code.request_cancelled;
            return null;
        }

        /// Reading is over. `clean`: nothing is left to tell the peer's encoder.
        fn endReading(s: *Self, q: *T, st: *Stream, clean: bool) void {
            st.read_over = true;
            st.payload.clearAndFree(s.gpa);
            s.held -= st.heldLen();
            st.taken.clearAndFree(s.gpa);
            st.taken_at = 0;
            if (!clean and s.closed == null and s.limits.qpack_max_table_capacity != 0) {
                const decoder = s.ensureDecoder() catch return s.outOfMemory(q);
                decoder.cancelStream(@backingInt(st.id)) catch |err| switch (err) {
                    error.DecoderStreamBacklog => s.fatal(q, code.excessive_load),
                    error.OutOfMemory => s.outOfMemory(q),
                };
                s.collectInstructions(q);
            }
        }

        fn endWriting(s: *Self, st: *Stream) void {
            st.write_over = true;
            st.waiting = false;
            st.out.clearAndFree(s.gpa);
        }

        /// A stream error: both directions are given up.
        fn fail(s: *Self, q: *T, st: *Stream, c: u62) void {
            if (!st.write_over) {
                if (s.closed == null) q.reset(st.id, c);
                s.endWriting(st);
            }
            if (!st.read_over) {
                if (s.closed == null) q.stopSending(st.id, c);
                s.endReading(q, st, false);
            }
            if (st.told) st.fail_code = c;
            queue(st);
        }

        fn abandonReading(s: *Self, q: *T, st: *Stream, c: u62) void {
            // Without a head there is nothing to answer.
            if (st.phase == .head) return s.fail(q, st, c);
            if (s.closed == null) q.stopSending(st.id, c);
            s.endReading(q, st, false);
            st.abandon_code = c;
            queue(st);
        }

        /// Takes the header of a further DATA frame off the front of `bytes` and says how long it
        /// was. Null for anything else: `next` reads that.
        fn nextData(s: *Self, st: *Stream, bytes: []const u8) ?usize {
            _ = s;
            // Behind a whole DATA frame the stream's reader holds nothing.
            var reader: frame.Reader = .{};
            const fed = reader.feed(bytes);
            const h = fed.header orelse return null;
            if (h.type != frame.data or h.len == 0 or st.no_content) return null;
            if (st.content_length) |n| if (st.declared +| h.len > n) return null;
            st.declared +|= h.len;
            st.left = h.len;
            return fed.used;
        }

        /// Copies body octets of `id` into `out` and says how many; 0 when there are none now.
        pub fn readBody(s: *Self, q: *T, id: StreamId, out: []u8, now: u64) ReadError!usize {
            s.now = now;
            if (s.dead()) return error.Closed;
            const st = s.find(id) orelse return error.UnknownStream;
            var filled: usize = 0;
            // Also over the header of a next DATA frame, when the frame before ended with a chunk.
            while (filled < out.len and !st.read_over and (st.state == .data or (filled != 0 and st.state == .header))) {
                const from = s.source(q, st);
                // All DATA frames that are whole in what is there, with one call of the transport:
                // frames of a few octets would else cost a turn of `next` each.
                var at: usize = 0;
                while (filled < out.len and at < from.bytes.len) {
                    if (st.left == 0) {
                        at += s.nextData(st, from.bytes[at..]) orelse break;
                        continue;
                    }
                    const n: usize = @intCast(@min(from.bytes.len - at, st.left, out.len - filled));
                    @memcpy(out[filled..][0..n], from.bytes[at..][0..n]);
                    at += n;
                    st.left -= n;
                    filled += n;
                }
                if (at == 0) break;
                s.used(q, st, from, at);
                st.state = if (st.left == 0) .header else .data;
            }
            if (filled != 0) {
                st.last_in = now;
                st.unread_since = null;
            }
            queue(st);
            return filled;
        }

        // ── time ────────────────────────────────────────────────────────────

        const Clock = struct { at: u64, what: enum { stuck, head, body } };

        fn deadline(s: *const Self, st: *const Stream) ?Clock {
            if (st.read_over) return null;
            const l = s.limits;
            var best: ?Clock = null;
            if (st.unread_since) |t| if (l.stuck_reader != 0) {
                best = .{ .at = t +| l.stuck_reader, .what = .stuck };
            };
            if (s.side != .server) return best;
            if (st.phase == .head) {
                if (l.head_timeout != 0) return .{ .at = st.head_since +| l.head_timeout, .what = .head };
            } else if (l.body_timeout != 0 and best == null and st.unread_since == null and (st.blocked or !st.fin_seen)) {
                // A section that waits for the table brings nothing, whether or not the FIN is here.
                return .{ .at = st.last_in +| l.body_timeout, .what = .body };
            }
            return best;
        }

        fn expire(s: *Self, q: *T) void {
            for (s.streams.items) |st| {
                const d = s.deadline(st) orelse continue;
                if (s.now < d.at) continue;
                switch (d.what) {
                    .stuck => s.abandonReading(q, st, code.request_cancelled),
                    // No application has seen it (RFC 9114 section 4.1.1).
                    .head => s.fail(q, st, code.request_rejected),
                    .body => s.fail(q, st, code.request_cancelled),
                }
            }
        }

        /// When `next` has something to do without any event, or null.
        pub fn nextDeadline(s: *const Self, now: u64) ?u64 {
            if (s.closed != null) return null;
            var best: ?u64 = null;
            for (s.streams.items) |st| {
                const d = s.deadline(st) orelse continue;
                best = @min(best orelse d.at, d.at);
            }
            return if (best) |b| @max(b, now) else null;
        }

        // ── the control and QPACK streams ───────────────────────────────────

        fn openOwn(s: *Self, q: *T) void {
            const wanted = [3]bool{
                true,
                s.own[encoder_stream].buf.items.len != 0,
                s.limits.qpack_max_table_capacity != 0,
            };
            for (&s.own, wanted, 0..) |*o, want, i| {
                if (!want or o.id != null) continue;
                var first: [2 + frame.max_header_len + settings.max_written_len]u8 = undefined;
                var len: usize = 1;
                first[0] = switch (i) {
                    control => 0x00,
                    encoder_stream => 0x02,
                    else => 0x03,
                };
                if (i == control) {
                    var payload: [settings.max_written_len]u8 = undefined;
                    var local = newDecoder(s.gpa, s.limits);
                    defer local.deinit();
                    const ours = local.settings();
                    const written = settings.write(&payload, .{
                        .max_field_section_size = s.limits.max_field_section_size,
                        .qpack_max_table_capacity = ours.max_table_capacity,
                        .qpack_blocked_streams = ours.max_blocked_streams,
                        .enable_connect_protocol = s.side == .server and s.limits.connect_protocol,
                        .h3_datagram = T.caps.datagrams and s.limits.datagrams,
                    });
                    var header: [frame.max_header_len]u8 = undefined;
                    for ([_][]const u8{ frame.writeHeader(&header, frame.settings, written.len), written }) |part| {
                        @memcpy(first[len..][0..part.len], part);
                        len += part.len;
                    }
                }
                // The preamble goes in front of what waited for the stream.
                o.buf.ensureUnusedCapacity(s.gpa, len) catch return;
                o.id = q.openStream(.uni) catch return;
                o.buf.insertSliceAssumeCapacity(0, first[0..len]);
            }
        }

        fn flushOwn(s: *Self, q: *T) void {
            for (&s.own) |*o| {
                const id = o.id orelse continue;
                if (o.waiting or o.buf.items.len == 0 or s.closed != null) continue;
                // Refused: an event says why.
                const n = q.write(id, o.buf.items[o.at..]) catch |err| switch (err) {
                    error.OutOfMemory => return s.outOfMemory(q),
                    else => {
                        o.waiting = true;
                        continue;
                    },
                };
                o.at += n;
                if (o.at < o.buf.items.len) {
                    // What went is dropped: the queue's bound is then a bound of the memory too.
                    o.buf.replaceRangeAssumeCapacity(0, o.at, "");
                    o.at = 0;
                    o.waiting = true;
                } else {
                    o.buf.clearAndFree(s.gpa);
                    o.at = 0;
                }
            }
        }

        /// Appends to one of our streams; the octets leave with the next `flushOwn`.
        fn say(s: *Self, q: *T, which: usize, parts: []const []const u8) void {
            for (parts) |part| s.own[which].buf.appendSlice(s.gpa, part) catch return s.outOfMemory(q);
        }

        /// The decoder's acknowledgments go to their stream.
        fn collectInstructions(s: *Self, q: *T) void {
            const o = &s.own[decoder_stream];
            const decoder = s.decoder orelse return;
            decoder.writeDecoderStream(&o.buf) catch return s.outOfMemory(q);
            // Nobody is left to tell, and nothing of it is sent: taking it is what keeps the decoder's
            // own queue from filling while the rest of what arrived is read.
            if (s.closed != null) return;
            // The peer reads them too slowly, or not at all.
            if (o.buf.items.len - o.at > s.limits.max_decoder_backlog) s.fatal(q, code.excessive_load);
        }

        fn readPeer(s: *Self, q: *T) void {
            var i: usize = 0;
            while (i < s.unknown.items.len and !s.dead()) {
                if (s.readType(q, &s.unknown.items[i])) {
                    _ = s.unknown.swapRemove(i);
                } else i += 1;
            }
            if (s.unknown.items.len == 0) s.unknown.clearAndFree(s.gpa);
            s.readControl(q);
            s.readInstructions(q, &s.peer_encoder, true);
            s.readInstructions(q, &s.peer_decoder, false);
        }

        /// True when the stream needs no more watching here.
        fn readType(s: *Self, q: *T, u: *Unknown) bool {
            while (u.readable) {
                const got = q.peek(u.id) catch {
                    u.readable = false;
                    return false;
                };
                if (got.bytes.len == 0) {
                    u.readable = false;
                    if (!got.fin) return false;
                    q.consume(u.id, 0);
                    return true;
                }
                const fed = u.int.feed(got.bytes);
                const stream_type = fed.value;
                // The FIN may come with the type, and is consumed with it.
                const ended = got.fin and fed.used == got.bytes.len;
                q.consume(u.id, fed.used);
                if (stream_type) |t| {
                    s.classify(q, u.id, t);
                    if (ended and !s.dead() and t <= 3 and t != 1) s.fatal(q, code.closed_critical_stream);
                    return true;
                }
                if (ended) return true;
            }
            return false;
        }

        fn classify(s: *Self, q: *T, id: StreamId, stream_type: u62) void {
            const slot: *In = switch (stream_type) {
                0x00 => &s.peer_control,
                0x02 => &s.peer_encoder,
                0x03 => &s.peer_decoder,
                // A push stream: a client may not open one, and we allowed a server none.
                0x01 => return s.fatal(q, if (s.side == .server) code.stream_creation_error else code.id_error),
                else => {
                    if (s.closed == null) q.stopSending(id, code.stream_creation_error);
                    _ = s.glitch(q);
                    return;
                },
            };
            if (slot.id != null) return s.fatal(q, code.stream_creation_error);
            slot.* = .{ .id = id, .readable = true };
        }

        fn readControl(s: *Self, q: *T) void {
            const id = s.peer_control.id orelse return;
            s.broke = null;
            while (s.peer_control.readable and !s.dead() and s.broke == null) {
                const got = q.peek(id) catch {
                    s.peer_control.readable = false;
                    return;
                };
                if (got.bytes.len == 0) {
                    s.peer_control.readable = false;
                    if (got.fin) s.fatal(q, code.closed_critical_stream);
                    return;
                }
                const len = got.bytes.len;
                const fin = got.fin;
                var n: usize = 0;
                if (s.control_state == .header) {
                    const fed = s.control_reader.feed(got.bytes);
                    n = fed.used;
                    q.consume(id, n);
                    if (fed.header) |h| s.controlHeader(q, h);
                } else {
                    n = @intCast(@min(len, s.control_left));
                    if (s.control_state == .collect) s.control_payload.appendSlice(s.gpa, got.bytes[0..n]) catch
                        return s.outOfMemory(q);
                    q.consume(id, n);
                    s.control_left -= n;
                    if (s.control_left == 0) {
                        if (s.control_state == .collect) s.controlFrame(q, s.control_type, s.control_payload.items);
                        s.control_payload.clearAndFree(s.gpa);
                        s.control_state = .header;
                    }
                }
                if (fin and n == len) s.fatal(q, code.closed_critical_stream);
            }
        }

        fn controlHeader(s: *Self, q: *T, h: frame.Header) void {
            if (s.peer == null and h.type != frame.settings) return s.fatal(q, code.missing_settings);
            switch (frame.verdict(h.type, .control, s.side)) {
                .unexpected, .no_push => return s.fatal(q, code.frame_unexpected),
                .ignore => {
                    if (!s.glitch(q) or h.len == 0) return;
                    s.control_state = .skip;
                },
                .ok => {
                    if (h.type == frame.settings and s.peer != null) return s.fatal(q, code.frame_unexpected);
                    if (h.len > s.limits.max_control_frame) return s.fatal(q, code.excessive_load);
                    if (h.len == 0) return s.controlFrame(q, h.type, "");
                    s.control_type = h.type;
                    s.control_state = .collect;
                },
            }
            s.control_left = h.len;
        }

        /// The one integer a payload consists of.
        fn only(payload: []const u8) ?u62 {
            const r = varint.read(payload) catch return null;
            return if (r.len == payload.len) r.value else null;
        }

        fn controlFrame(s: *Self, q: *T, frame_type: u62, payload: []const u8) void {
            switch (frame_type) {
                frame.settings => {
                    const theirs = settings.parse(payload) catch |err| return s.fatal(q, switch (err) {
                        error.Truncated => code.frame_error,
                        error.Invalid => code.settings_error,
                        error.TooMany => code.excessive_load,
                    });
                    s.peer = theirs;
                    s.settings_due = true;
                    s.useTheirTable(q, theirs);
                },
                frame.goaway => {
                    const value = only(payload) orelse return s.fatal(q, code.frame_error);
                    // A server names a stream of a client's, a client a push.
                    if (s.side == .client and value % 4 != 0) return s.fatal(q, code.id_error);
                    if (s.goaway_received) |before| if (value > before) return s.fatal(q, code.id_error);
                    s.goaway_received = value;
                    s.goaway_due = true;
                    if (s.side == .client) for (s.streams.items) |st| {
                        if (@backingInt(st.id) < value or (st.read_over and st.write_over)) continue;
                        s.fail(q, st, code.request_cancelled);
                        // The application learns that it was not carried out. A request that ended
                        // before keeps that end, and only what is still sent of it is over.
                        st.fail_code = if (st.ended) null else code.request_rejected;
                    };
                },
                frame.max_push_id => {
                    const value = only(payload) orelse return s.fatal(q, code.frame_error);
                    if (s.max_push_id) |before| if (value < before) return s.fatal(q, code.id_error);
                    s.max_push_id = value;
                },
                // We push nothing and allow no push, so no push id is one.
                frame.cancel_push => return s.fatal(q, if (only(payload) == null) code.frame_error else code.id_error),
                frame.priority_update_push => return s.fatal(q, code.id_error),
                frame.priority_update_request => s.priorityUpdate(q, payload),
                else => unreachable, // the table allows no other
            }
        }

        fn priorityUpdate(s: *Self, q: *T, payload: []const u8) void {
            const r = varint.read(payload) catch return s.fatal(q, code.frame_error);
            // A request stream, within what the peer may open.
            if (r.value % 4 != 0 or r.value / 4 >= @as(u64, s.accepted) + s.limits.max_streams_bidi)
                return s.fatal(q, code.id_error);
            const p = priority.parse(payload[r.len..]) orelse {
                _ = s.glitch(q);
                return;
            };
            const index: u62 = r.value / 4;
            if (s.find(@fromBackingInt(r.value))) |st| {
                st.updated = true;
                return s.setPriority(q, st, p);
            }
            if (index < s.accepted) {
                _ = s.glitch(q);
                return;
            }
            for (s.updates.items) |*u| if (u.index == index) {
                u.priority = p;
                return;
            };
            if (s.updates.items.len >= s.limits.max_priority_updates) {
                _ = s.glitch(q);
                return;
            }
            s.updates.append(s.gpa, .{ .index = index, .priority = p }) catch s.outOfMemory(q);
        }

        fn takeUpdate(s: *Self, id: StreamId) ?Priority {
            for (s.updates.items, 0..) |u, i| if (u.index == id.index()) {
                _ = s.updates.swapRemove(i);
                return u.priority;
            };
            return null;
        }

        fn setPriority(s: *Self, q: *T, st: *Stream, p: Priority) void {
            _ = s;
            st.priority = p;
            q.setPriority(st.id, p);
        }

        fn ensureEncoder(s: *Self) error{OutOfMemory}!*qpack.Encoder {
            if (s.encoder) |e| return e;
            const e = try s.gpa.create(qpack.Encoder);
            e.* = .init(s.gpa, .{
                .policy = if (s.limits.encoder_table_capacity != 0) .dynamic_blocking else .static_only,
                .max_table_capacity = s.limits.encoder_table_capacity,
            });
            s.encoder = e;
            return e;
        }

        fn useTheirTable(s: *Self, q: *T, theirs: PeerSettings) void {
            if (s.limits.encoder_table_capacity == 0 or theirs.qpack_max_table_capacity == 0) return;
            const e = s.ensureEncoder() catch return s.outOfMemory(q);
            e.setPeerSettings(.{
                .max_table_capacity = theirs.qpack_max_table_capacity,
                .max_blocked_streams = theirs.qpack_blocked_streams,
            }, &s.own[encoder_stream].buf) catch |err| switch (err) {
                error.DecoderStreamError, error.SettingsReduced => s.fatal(q, code.settings_error),
                error.OutOfMemory => s.outOfMemory(q),
            };
        }

        fn readInstructions(s: *Self, q: *T, in: *In, from_encoder: bool) void {
            const id = in.id orelse return;
            var fed = false;
            while (in.readable and !s.dead()) {
                const got = q.peek(id) catch {
                    in.readable = false;
                    break;
                };
                if (got.bytes.len == 0) {
                    in.readable = false;
                    if (got.fin) s.fatal(q, code.closed_critical_stream);
                    break;
                }
                const len = got.bytes.len;
                const fin = got.fin;
                if (from_encoder) {
                    const decoder = s.ensureDecoder() catch return s.outOfMemory(q);
                    decoder.feedEncoderStream(got.bytes) catch |err| switch (err) {
                        error.EncoderStreamError => return s.qpackFatal(q, .encoder_stream_error),
                        error.OutOfMemory => return s.outOfMemory(q),
                    };
                } else {
                    const e = s.ensureEncoder() catch return s.outOfMemory(q);
                    e.feedDecoderStream(got.bytes) catch return s.qpackFatal(q, .decoder_stream_error);
                }
                q.consume(id, len);
                fed = true;
                if (fin) s.fatal(q, code.closed_critical_stream);
            }
            if (!fed or !from_encoder or s.dead()) return;
            while (s.decoder.?.nextUnblocked() catch |err| return switch (err) {
                error.DecoderStreamBacklog => s.fatal(q, code.excessive_load),
                error.OutOfMemory => s.outOfMemory(q),
            }) |u| {
                if (s.find(@fromBackingInt(u.stream_id))) |st| {
                    st.blocked = false;
                    st.unblocked = u.result;
                    // The wait was for the table, not for the peer's next octet of this stream.
                    st.last_in = s.now;
                    queue(st);
                } else if (u.result) |fields| {
                    var f = fields;
                    f.deinit(s.gpa);
                } else |_| {}
            }
            s.collectInstructions(q);
        }

        // ── sending ─────────────────────────────────────────────────────────

        /// A HEADERS frame of `fields` appended to `st.out`.
        fn encode(s: *Self, st: *Stream, fields: []const Field) error{ OutOfMemory, FieldSectionTooLarge }!void {
            if (s.peer) |p| {
                var size: u64 = 0;
                for (fields) |f| size +|= f.name.len + f.value.len + 32;
                if (size > p.max_field_section_size) return error.FieldSectionTooLarge;
            }
            var fixed: qpack.Encoder = .init(s.gpa, .{ .policy = .static_only });
            defer fixed.deinit();
            const dynamic = s.encoder != null and s.limits.encoder_table_capacity != 0;
            const e = if (dynamic) s.encoder.? else &fixed;
            // Nothing may fail behind `encodeSection`: the encoder counts a section it made as sent,
            // and holds the table entries until the peer acknowledges it. So the section is written
            // behind a gap for the longest frame header, and moved up to the real one.
            const start = st.out.items.len;
            errdefer st.out.shrinkRetainingCapacity(start);
            try st.out.appendNTimes(s.gpa, 0, frame.max_header_len);
            // Room for the instructions' stream is made when it opens.
            try e.encodeSection(@backingInt(st.id), fields, &st.out, &s.own[encoder_stream].buf);
            const body = st.out.items[start + frame.max_header_len ..];
            var header: [frame.max_header_len]u8 = undefined;
            const head = frame.writeHeader(&header, frame.headers, body.len);
            @memcpy(st.out.items[start..][0..head.len], head);
            @memmove(st.out.items[start + head.len ..][0..body.len], body);
            st.out.shrinkRetainingCapacity(start + head.len + body.len);
        }

        /// The largest block of a head that stays for the header of the body's first frame.
        const kept_out = 256;

        /// Writes what is queued for `st`, and the FIN behind it.
        fn flush(s: *Self, q: *T, st: *Stream) void {
            s.flushKeeping(q, st, false);
        }

        /// `flush`. With `keep`, after a head that more follows: a small block that went out whole stays, so
        /// that an answer of one frame takes one block for its framing and not two. The next `sendPart` or
        /// `sendTrailers` frees it, or the end of the writing.
        fn flushKeeping(s: *Self, q: *T, st: *Stream, keep: bool) void {
            if (st.write_over or st.waiting or s.closed != null) return;
            if (st.out.items.len != 0) {
                if (!s.writeOut(q, st)) return;
                if (!keep or st.out.capacity > kept_out) st.out.clearAndFree(s.gpa);
            }
            if (st.fin_wanted and !st.fin_sent and st.data_left == 0) {
                q.finish(st.id) catch |err| switch (err) {
                    error.Stopped, error.UnknownStream => return s.stoppedByWrite(q, st),
                    else => return wait(st),
                };
                st.fin_sent = true;
            }
        }

        /// Writes `st.out`. True: all of it; the block stays, for another frame header.
        fn writeOut(s: *Self, q: *T, st: *Stream) bool {
            const n = q.write(st.id, st.out.items[st.out_at..]) catch |err| {
                switch (err) {
                    error.OutOfMemory => s.outOfMemory(q),
                    error.Stopped, error.UnknownStream => s.stoppedByWrite(q, st),
                    else => wait(st),
                }
                return false;
            };
            st.out_at += n;
            if (st.out_at < st.out.items.len) {
                wait(st);
                return false;
            }
            st.out.clearRetainingCapacity();
            st.out_at = 0;
            return true;
        }

        /// The transport refused our octets: the peer stopped them, or the stream is gone already.
        /// The event may have gone by (the stream was accepted late), so this is where it is told,
        /// with a code of our own; the event, if it still comes, finds the writing over.
        fn stoppedByWrite(s: *Self, q: *T, st: *Stream) void {
            s.peerStop(q, st, code.request_cancelled);
            // Also when that was one too many, and the connection is closed.
            s.endWriting(st);
        }

        fn wait(st: *Stream) void {
            st.waiting = true;
            queue(st);
        }

        fn writing(s: *Self, id: StreamId) SendError!*Stream {
            if (s.closed != null) return error.Closed;
            const st = s.find(id) orelse return error.UnknownStream;
            if (st.fin_wanted) return error.Finished;
            if (st.write_over) return error.Stopped;
            return st;
        }

        /// Client: whether the server takes a CONNECT with `:protocol` (RFC 9220). Null until its SETTINGS
        /// are here; `Event.settings` says when.
        pub fn offersConnect(s: *const Self) ?bool {
            return (s.peer orelse return null).enable_connect_protocol;
        }

        /// Client: a request on a new stream. One with `:protocol` is `error.InvalidMessage` unless
        /// `offersConnect` says true.
        pub fn request(s: *Self, q: *T, fields: []const Field, end: bool, now: u64) RequestError!StreamId {
            s.now = now;
            std.debug.assert(s.side == .client);
            if (s.closed != null) return error.Closed;
            if (s.goaway_received != null) return error.GoingAway;
            const m = message.check(.request, fields) catch return error.InvalidMessage;
            if (m.protocol != null and !(s.offersConnect() orelse false)) return error.InvalidMessage;
            s.openOwn(q);
            try s.streams.ensureUnusedCapacity(s.gpa, 1);
            const id = q.openStream(.bidi) catch |err| return switch (err) {
                error.StreamLimit => error.StreamLimit,
                error.OutOfMemory => error.OutOfMemory,
                error.Closed => error.Closed,
            };
            errdefer {
                q.reset(id, code.request_cancelled);
                q.stopSending(id, code.request_cancelled);
            }
            const st = try s.add(id);
            errdefer {
                _ = s.streams.pop();
                s.destroy(st);
            }
            try s.encode(st, fields);
            st.told = true;
            st.head_sent = true;
            st.fin_wanted = end;
            st.head_request = m.method == .head;
            st.connect = m.method == .connect;
            st.datagrams = datagramsOf(m.protocol);
            s.setPriority(q, st, m.priority orelse .{});
            s.flushOwn(q);
            s.flushKeeping(q, st, !end);
            return id;
        }

        /// Server: an interim or the final response head.
        pub fn sendHead(s: *Self, q: *T, id: StreamId, fields: []const Field, end: bool, now: u64) SendError!void {
            s.now = now;
            const st = try s.writing(id);
            if (s.side != .server or st.head_sent) return error.InvalidMessage;
            const m = message.check(.response, fields) catch return error.InvalidMessage;
            if (end and m.status < 200) return error.InvalidMessage;
            try s.encode(st, fields);
            st.head_sent = m.status >= 200;
            if (m.status >= 300 and st.datagrams == .open) st.datagrams = .refused;
            st.fin_wanted = end;
            s.flushOwn(q);
            s.flushKeeping(q, st, !end);
        }

        pub fn sendTrailers(s: *Self, q: *T, id: StreamId, fields: []const Field, now: u64) SendError!void {
            s.now = now;
            const st = try s.writing(id);
            if (!st.head_sent) return error.InvalidMessage;
            if (st.data_left != 0) return error.FrameOwed;
            _ = message.check(.trailers, fields) catch return error.InvalidMessage;
            try s.encode(st, fields);
            st.fin_wanted = true;
            s.flushOwn(q);
            s.flush(q, st);
        }

        /// The most one DATA frame of ours carries.
        const data_frame = 16 * 1024;

        /// Takes what the transport takes of `bytes` and says how much. `end`: these are the last of
        /// the message; it is finished when all of them were taken.
        ///
        /// An error means that nothing of `bytes` was taken. It does not mean that nothing changed: the
        /// header of a DATA frame may be out already, and then that frame is owed (`FrameOwed` for an
        /// end or trailers without it). Offer at least as much again, or `abort`. A failure after some were taken
        /// (memory, a stopped stream) is not an error: the call returns how many, and the rest is
        /// for later. `.writable` follows a lack of memory; a stopped stream is told by `.stopped`.
        pub fn sendData(s: *Self, q: *T, id: StreamId, bytes: []const u8, end: bool, now: u64) SendError!usize {
            return s.sendPart(q, id, bytes, 0, end, now);
        }

        /// `sendData` for a caller whose octets lie in pieces: `follow` more are behind `bytes`, and come with the next
        /// call whatever happens. DATA frames are cut as if it were one piece.
        pub fn sendPart(s: *Self, q: *T, id: StreamId, bytes: []const u8, follow: usize, end: bool, now: u64) SendError!usize {
            s.now = now;
            const st = try s.writing(id);
            if (!st.head_sent) return error.InvalidMessage;
            if (end and bytes.len < st.data_left) return error.FrameOwed;
            s.flush(q, st);
            // One block for all frame headers of the call.
            defer if (st.out.items.len == 0) st.out.clearAndFree(s.gpa);
            var done: usize = 0;
            while (done < bytes.len and st.out.items.len == 0 and !st.write_over) {
                if (st.data_left == 0) {
                    const n = @min(bytes.len - done + follow, data_frame);
                    var header: [frame.max_header_len]u8 = undefined;
                    st.out.appendSlice(s.gpa, frame.writeHeader(&header, frame.data, n)) catch |err| {
                        if (done == 0) return err;
                        queue(st);
                        break;
                    };
                    st.data_left = n;
                    if (!st.waiting and s.closed == null) _ = s.writeOut(q, st);
                    continue;
                }
                const want: usize = @intCast(@min(bytes.len - done, st.data_left));
                const n = q.write(id, bytes[done..][0..want]) catch |err| {
                    if (err == error.Stopped or err == error.UnknownStream) s.stoppedByWrite(q, st);
                    if (done != 0) {
                        queue(st);
                        break;
                    }
                    return switch (err) {
                        error.OutOfMemory => error.OutOfMemory,
                        else => error.Stopped,
                    };
                };
                done += n;
                st.data_left -= n;
                st.waiting = false;
                if (n < want) {
                    wait(st);
                    break;
                }
            }
            // Found stopped on the way, before anything of ours was taken.
            if (st.write_over and done == 0) return error.Stopped;
            if (done < bytes.len) {
                st.want_writable = true;
            } else if (end) {
                st.fin_wanted = true;
                s.flush(q, st);
                if (st.write_over and done == 0) return error.Stopped;
            }
            return done;
        }

        /// The most octets `sendDatagram` of `id` takes now; null when none can be sent: the transport or the peer
        /// takes none, the peer has not said yet, or the request has none (now).
        pub fn maxDatagramSize(s: *const Self, q: *const T, id: StreamId) ?usize {
            if (comptime !T.caps.datagrams) return null;
            const st = s.datagramStream(id) catch return null;
            const most = q.maxDatagramPayload() orelse return null;
            return most -| varint.len(@backingInt(st.id) / 4);
        }

        fn datagramStream(s: *const Self, id: StreamId) DatagramError!*Stream {
            if (s.closed != null) return error.Closed;
            // Not before the peer's SETTINGS say it (section 2.1.1).
            if (!s.limits.datagrams or !(s.peer orelse return error.Unsupported).h3_datagram) return error.Unsupported;
            const st = s.find(id) orelse return error.UnknownStream;
            if (st.fin_wanted) return error.Finished;
            if (st.write_over) return error.Stopped;
            if (st.datagrams != .open or !st.head_sent) return error.InvalidMessage;
            return st;
        }

        /// An HTTP datagram of the request `id` (RFC 9297), once, in one QUIC packet: it may not arrive, and not in
        /// order. The caller's octets are copied.
        pub fn sendDatagram(s: *Self, q: *T, id: StreamId, bytes: []const u8) DatagramError!void {
            if (comptime !T.caps.datagrams) return error.Unsupported;
            const st = try s.datagramStream(id);
            const quarter = @backingInt(st.id) / 4;
            const most = q.maxDatagramPayload() orelse return error.Unsupported;
            const prefix = varint.len(quarter);
            if (bytes.len > most -| prefix) return error.TooLarge;
            var fixed: [2048]u8 = undefined;
            const total = prefix + bytes.len;
            const out = if (total <= fixed.len) fixed[0..total] else try s.gpa.alloc(u8, total);
            defer if (total > fixed.len) s.gpa.free(out);
            const n = varint.write(out, quarter) catch unreachable; // `out` was measured for it
            @memcpy(out[n..], bytes);
            try q.sendDatagram(out);
        }

        /// Gives up both directions of a request. Nothing of it is reported after this.
        pub fn abort(s: *Self, q: *T, id: StreamId, c: u62) void {
            const st = s.find(id) orelse return;
            st.told = false;
            st.fail_code = null;
            st.reset_code = null;
            st.stop_code = null;
            st.abandon_code = null;
            st.delivered = false;
            s.fail(q, st, c);
        }

        /// Wants no more of the body; what is sent goes on. A server that answered before the request
        /// ended uses H3_NO_ERROR (RFC 9114 section 4.1).
        pub fn stopBody(s: *Self, q: *T, id: StreamId, c: u62) void {
            const st = s.find(id) orelse return;
            if (st.read_over or s.closed != null) return;
            q.stopSending(id, c);
            s.endReading(q, st, false);
            queue(st);
        }

        /// Changes the priority of a request. A client tells the server.
        pub fn reprioritize(s: *Self, q: *T, id: StreamId, p: Priority) void {
            if (s.closed != null) return;
            const st = s.find(id) orelse return;
            s.setPriority(q, st, p);
            if (s.side == .server) return;
            var value: [priority.max_formatted_len]u8 = undefined;
            const text = priority.format(&value, p);
            var stream: [8]u8 = undefined;
            const n = varint.write(&stream, @backingInt(id)) catch unreachable;
            var header: [frame.max_header_len]u8 = undefined;
            const head = frame.writeHeader(&header, frame.priority_update_request, n + text.len);
            s.say(q, control, &.{ head, stream[0..n], text });
            s.flushOwn(q);
        }

        /// Sends GOAWAY. After `.final` a server rejects what is new; nothing reports that the peer
        /// has it, so wait by a timer of your own before `close`.
        pub fn shutdown(s: *Self, q: *T, phase: Phase) void {
            if (s.closed != null) return;
            const value: u62 = switch (s.side) {
                .server => if (phase == .announce) std.math.maxInt(u62) - 3 else s.accepted * 4,
                .client => if (phase == .announce) std.math.maxInt(u62) else 0,
            };
            if (s.goaway_sent) |before| if (value >= before) return;
            s.goaway_sent = value;
            var payload: [8]u8 = undefined;
            const n = varint.write(&payload, value) catch unreachable;
            var header: [frame.max_header_len]u8 = undefined;
            s.say(q, control, &.{ frame.writeHeader(&header, frame.goaway, n), payload[0..n] });
            s.openOwn(q);
            s.flushOwn(q);
        }

        /// Closes the connection. What the peer's transport does not have yet may be lost.
        pub fn close(s: *Self, q: *T, c: u62) void {
            s.fatal(q, c);
        }

        /// What the peer asked for; the default when it said nothing. Null: no such stream.
        pub fn priorityOf(s: *const Self, id: StreamId) ?Priority {
            return if (s.find(id)) |st| st.priority else null;
        }

        /// Our side of the stream is not over: more may be sent, or `.delivered` is to come.
        pub fn sending(s: *const Self, id: StreamId) bool {
            return if (s.find(id)) |st| !st.write_over else false;
        }

        /// For a server that leaves octets of some requests in the transport, before the calls of a turn:
        /// they may keep the window shut that the rest of a head needs, so for heads that are not whole
        /// `head_timeout` counts from `now` again. At most `most` after the stream appeared: held for
        /// ever none is.
        pub fn holdHeads(s: *Self, now: u64, most: u64) void {
            for (s.streams.items) |st| {
                if (st.phase == .head) st.head_since = @max(st.head_since, @min(now, st.created +| most));
            }
        }

        /// What a stream costs without what it holds.
        pub const stream_size = @sizeOf(Stream) + @sizeOf(*Stream);

        /// The stream at `i` below `live()`, the oldest first. `head`: what is held of a head that is not whole.
        pub fn nth(s: *const Self, i: usize) struct { id: StreamId, head: ?usize } {
            const st = s.streams.items[i];
            const whole = st.phase != .head or st.read_over;
            return .{ .id = st.id, .head = if (whole) null else st.payload.capacity + st.taken.capacity };
        }

        /// Request streams the session holds state for.
        pub fn live(s: *const Self) usize {
            return s.streams.items.len;
        }

        /// Octets held outside the transport.
        pub fn heldOctets(s: *const Self) usize {
            return s.held;
        }
    };
}
