// SPDX-License-Identifier: MIT

//! The server side of one HTTP/3 connection: the handlers of HTTP/1.1 and HTTP/2
//! (`http.Server.Handler`) over any transport that meets `transport.assertTransport`. It joins
//! `Session(T)`, the protocol, with `http.mux`, the requests and their handlers. No sockets, no
//! timers: whoever owns the connection calls `drive`.
//!
//! **The owner's turn.** One task owns the connection and its transport.
//!
//! ```
//! while (true) switch (c.drive(q, now())) {
//!     .again => {},                          // more to do: others first, if there are any
//!     .wait => if (!c.wanted()) sleep();     // until input, `nextDeadline`, or `Options.wake`
//!     .done => break,
//! }
//! c.deinit();
//! ```
//!
//! `drive` never waits and never runs a handler: `Options.dispatcher` does that, on other tasks.
//!
//! **Who touches what.** The transport and the session belong to the owner alone. A handler works on
//! what the gate of `http.mux` guards: its request, and the record of its stream (`Out`), where its
//! response is staged. The owner takes staged octets out under the gate and sends them without it.
//! The gate is the only lock here, and nothing that locks may be called with it held. Only the owner
//! adds and frees records, so it may keep a pointer to one, and read the list of them, without it.
//!
//! **Waking the owner.** A handler that leaves something sets `want` under the gate, and calls
//! `Options.wake` if the owner is not at work. The owner looks under the gate too, and is at work
//! until a look found nothing: a mark is seen by a look or wakes.

const std = @import("std");
const http = @import("http");
const qpack = @import("qpack");
const transport = @import("transport.zig");
const datagram = @import("datagram.zig");
const session = @import("session.zig");
const varint = @import("quic").varint;
const code = @import("error_code.zig");
const wipe = @import("wipe.zig");
const Blocks = @import("blocks.zig").Blocks;

const mux = http.mux;
const ConnectionInfo = @import("quic").connection.Info;
const Ceiling = @import("quic").endpoint.Ceiling;
const hpack = http.hpack;
const Allocator = std.mem.Allocator;
const Priority = transport.Priority;
const second = std.time.ns_per_s;

/// What `drive` leaves its caller to do.
pub const Turn = enum {
    /// Nothing, until input, the deadline or a wake.
    wait,
    /// To call it again soon: this turn did its share.
    again,
    /// To call `deinit`, which will not block.
    done,
};

/// A response that stays open (`ResponseWriter.detach`), by the id of its stream.
/// Tags may be added: a `switch` over it in a program wants an `else`.
pub const DetachedEvent = union(enum) {
    /// `Detached.push` may be called for it, from any task.
    open: u62,
    /// It is over: ended by `Detached.close`, by the peer, by a clock, or with the connection. Comes
    /// once for each `open`. A push may have found out before (`error.StreamGone`).
    gone: u62,
    /// A push said `error.WouldBlock`, and there is room now for as many octets as it had: push again. Once for
    /// that push, and for the latest one if several said it; a push of as much that succeeds meanwhile takes the
    /// event away. Never after `gone`. Another push may take the room first. A push that was refused wakes
    /// nobody: what was pushed before it has to be flushed, or the event waits for something else to happen.
    /// Only a refused `push` asks for it, not a `writable` that said little.
    room: u62,
};

/// The connection of a request, as `Detached.ptr` names it. A handler that leaves its answer open notes this and
/// `Request.stream_id`, by which `Options.on_detached` knows the answer again: the id alone is one of many
/// connections. A name to compare, nothing to call. Null for a request that did not come over HTTP/3.
pub fn connectionOf(req: *const http.Server.Request) ?*anyopaque {
    if (req.protocol != .h3) return null;
    return (req.h2_live orelse return null).ctx;
}

/// Stands for "yes" in `Options.gzip_scratch`. There is nothing: whoever looks ends the process, and does not share it.
const no_scratch: *http.gzip.Scratch = @ptrFromInt(@alignOf(http.gzip.Scratch));

/// The first fields are those of every protocol; what they do is written at `http.h2_server.Options`.
pub const Options = struct {
    handler: http.Server.Handler,
    context: ?*anyopaque = null,
    server_name: ?[]const u8 = null,
    alt_svc: ?[]const u8 = null,
    error_headers: []const http.Header = &.{},
    now: ?http.Server.StreamOptions.Now = null,
    /// Null: the address the transport names when the connection is first driven. Requests show the
    /// same address as long as the connection lives, also when the peer moved.
    peer: ?std.Io.net.IpAddress = null,
    is_tls: bool = true,
    max_body_bytes: ?u64 = 1 << 20,
    response_buffer_size: usize = 4 * 1024,
    compression: ?http.gzip.Compression = null,
    /// Not needed: every response that is compressed brings its own, since several run at once. `http.mux` has the field.
    gzip_scratch: ?*http.gzip.Scratch = null,
    encoder_provider: ?http.Server.EncoderProvider = null,
    max_decompressed_request_bytes: u64 = 0,
    verify_inbound_trailer: bool = false,
    on_conn_state: ?http.Server.ConnStateFn = null,
    on_conn_state_ctx: ?*anyopaque = null,
    on_error: ?http.Server.ErrorFn = null,
    on_error_ctx: ?*anyopaque = null,
    stream_request: ?mux.StreamRequestFn = null,
    /// The limits of a request's body for one route (`http.h2_server.Options.body_limits`): `timeout` and `rate` in
    /// place of `limits.body_timeout` and `limits.body_rate`, `max_bytes` in place of `max_body_bytes`. Asked for
    /// every request but an extended CONNECT the server takes, since no head says here that nothing follows it. A `timeout` of 0
    /// leaves the body of that request without a clock; `unread_timeout` and the transport's idle timeout hold.
    body_limits: ?mux.BodyLimitsFn = null,
    allow_connect: bool = false,
    /// Take WebSockets (RFC 9220): the client is told so, and an extended CONNECT reaches the handler as the
    /// GET it is over HTTP/1.1, with `Request.connect_protocol` set. Each holds a handler while it is open.
    websocket: bool = false,
    /// Further protocols of an extended CONNECT (RFC 9220) to take, as `websocket` takes "websocket": the handler sees
    /// `Request.connect_protocol`, accepts with `ResponseWriter.upgrade` and has the stream both ways by
    /// `Request.upgraded`. A protocol not named here is answered 501. Compared without case (`http.mux`). Borrowed.
    connect_protocols: []const []const u8 = &.{},
    /// HTTP datagrams (RFC 9297) for the requests of an extended CONNECT: the client is told that we take them, and a
    /// handler has them by `ServerConnection.datagramsOf` (`Server.datagrams`). Null: none, nothing is said of them.
    /// The transport has to carry DATAGRAM frames (`caps.datagrams`, and at a QUIC connection the frame size we take).
    datagrams: ?datagram.Options = null,
    /// A request that came as early data (0-RTT), with a method that is not safe: anybody who recorded it can
    /// send it again. `.refuse`: 425 Too Early, no handler sees it, and the client sends it once more after the
    /// handshake (RFC 8470 section 5.2). `.serve`: like any other, and the handler asks
    /// `Request.requireNoEarlyData`. The safe ones, GET, HEAD, OPTIONS, TRACE and QUERY, are served as ever.
    early_unsafe: enum { refuse, serve } = .refuse,
    /// Runs the handlers. Not optional here.
    dispatcher: ?mux.Dispatcher = null,

    /// The session's. `stuck_reader` is not used (see `unread_timeout`); `body_timeout` holds for a
    /// body the server collects, a handler that reads one waits by the dispatcher's rules, unless there is a
    /// `body_rate`.
    limits: session.Limits = .{ .max_field_section_size = 16 * 1024 },
    /// Response octets a handler may leave for the owner, for one stream and for all of them. Every
    /// stream may have `min_share` whatever the others have.
    max_staged_stream: u32 = 64 * 1024,
    max_staged: u32 = 1024 * 1024,
    /// Body octets a handler that reads its body has not taken yet, for one stream and for all, with
    /// the same share. Behind them the peer is held back.
    max_unread_stream: u32 = 64 * 1024,
    max_unread: u32 = 1024 * 1024,
    /// What this connection may hold now, where all of an endpoint have a bound together. Requests begin while what it holds and what
    /// their handlers may leave is within it. Past it one begins at a time, when the client has taken the answer before it. Those that wait
    /// may hold a quarter of it, and four small ones or one long one in any case: the newest past that are rejected with
    /// H3_REQUEST_REJECTED. What a handler may leave counts in its first second; one that begins to write later
    /// can pass the bound by that much. It is a quarter of the allowance then, `min_share` at least, and `pressed_stage` at most
    /// while `Ceiling.Shared.pressed`, instead of `max_staged_stream`.
    ceiling: ?*const Ceiling.Shared = null,
    /// With `ceiling`: octets allocated from the allocator of the connection, if somebody counts them.
    own: ?*const Own = null,
    /// With `ceiling`: what handlers will take. Whoever counts for `own` says what is allocated (`Soon.take`).
    soon: ?*Soon = null,
    /// With `ceiling`: requests rejected for it are added here.
    rejected: ?*std.atomic.Value(u64) = null,
    /// How long a running handler may take none of them while they hold up other streams: `max_unread`
    /// is full, or the transport has no `per_stream_backpressure`. Also how long a request may wait for
    /// a handler with octets behind it, over such a transport or while a running handler waits for
    /// octets and the connection brings none: those behind may fill the window all streams share. It is
    /// rejected then, and may be sent again. Without any of this there is no limit. And how long
    /// `limits.head_timeout` stands still, at most, for a head that came in part while octets of other
    /// requests were left in the transport. 0: none ever. In nanoseconds, as all times here.
    unread_timeout: u64 = 60 * second,
    /// How long the client may take nothing of a response while octets of it wait for the transport. Taken is what the
    /// client acknowledged. 0: for ever.
    ///
    /// Only time in which the client holds this response up counts, here and for the two below. While it waits for its
    /// turn (behind another response, for the congestion window, for the credit of the connection) all responses of the
    /// connection are judged as if they were one. So a response behind a larger one is not late, and a client that
    /// takes nothing at all is, but one that reads a stream cannot hold another open beside it. This needs
    /// `Caps.send_progress`; without it taken is what the transport took, and every response is judged by itself.
    ///
    /// A client that acknowledges no octet of any response for so long, while some are out, has the connection closed with
    /// H3_EXCESSIVE_LOAD, also when the transport has the responses whole: with one of them reset the next would fill the memory
    /// again. This too needs `Caps.send_progress`.
    write_timeout: u64 = 60 * second,
    /// The least a client has to take of a response, in octets a second over a `write_timeout`: one octet now and then
    /// is not enough any more. 0: it is.
    ///
    /// With a rate `write_timeout` is a window that is judged at its end, for as long as the client has not
    /// acknowledged all there is, also when the transport has the whole response: it is late if the client took less
    /// than `write_rate` times the window and less than what there was when the window began. Else the next one begins.
    /// So a client that takes what it is sent is never late, however little that is (events, small messages), and one
    /// that takes nothing is after two windows if it is the credit it withholds; if it acknowledges nothing at all, the
    /// connection is closed after one. Credit that a client gives in large pieces comes late: a window has to be long
    /// enough for one of them at this rate.
    write_rate: u32 = 0,
    /// How long the client may take to have a whole response, once the transport has all of it. Not with a
    /// `write_rate`, which goes on until then, unless the transport has no `Caps.send_progress`. 0: for ever.
    delivery_timeout: u64 = 300 * second,
    /// Requests of the connection, after which it drains.
    max_requests: u32 = 10_000,
    /// How long the connection may be without a request before it drains, whatever else the client sends: PINGs, which
    /// hold off an idle timeout of the transport, change nothing here. A request is one from its first octet until
    /// nothing of it is left, so an open stream of events, a WebSocket or an answer that is not all delivered holds
    /// the connection. Also for a client that never asks. A request that comes while the connection says farewell (see
    /// `goaway_grace`) is still served. 0: for ever.
    request_idle_timeout: u64 = 0,
    /// Between the two GOAWAYs of a drain, and between its end and the close: the contract of the
    /// transport shows no round trip time.
    goaway_grace: u64 = 1 * second,
    /// Drains the connection once it reads true. It is read in `drive`.
    draining: ?*const std.atomic.Value(bool) = null,
    /// Called when a handler has something for an owner that is not at work. On any task, with the
    /// gate held: it has to be quick, call nothing of the connection, and leave something that ends
    /// a sleep that has not begun yet (an eventfd, a futex word).
    wake: ?*const fn (?*anyopaque) void = null,
    wake_ctx: ?*anyopaque = null,
    /// Without it a response cannot stay open: nobody could push to it. Called by the owner, inside
    /// `drive` or `deinit`, with no lock held.
    on_detached: ?*const fn (?*anyopaque, mux.Detached, DetachedEvent) void = null,
    on_detached_ctx: ?*anyopaque = null,
};

pub const InitError = error{
    /// `Options.dispatcher` is null, or lets no handler run.
    DispatcherRequired,
};

/// The most datagrams kept of a request that no handler has begun.
const waiting_datagrams = 4;

/// What every stream may stage or hold unread, however much the others do.
pub const min_share = 4 * 1024;
/// What a stream may stage while its endpoint uses more than half of its ceiling: that much is ready when the transport takes more.
pub const pressed_stage = 16 * 1024;
/// Requests of a connection that may wait for a handler whatever else is held, as long as they fit into half of what is laid aside for
/// it. The other half is for what it sends meanwhile.
const waiting_least = 4;
pub const waiting_aside = 16 * 1024;
/// What the reader of a body copies before it says that it took it (`http.mux`, `StreamBody.scratch`).
const reader_piece = 4096;
/// About what a queued datagram takes beside its octets.
const datagram_cost = 64;
/// The octets a connection's allocator has given out, counted in two parts so that the thread that drives the connection needs no
/// locked instruction: nearly all of them are its own.
pub const Own = struct {
    /// Of one thread, the owner's, which alone writes it: load, add, store.
    mine: std.atomic.Value(usize) = .init(0),
    /// Of every other thread. Either part wraps: one thread may free what the other took.
    others: std.atomic.Value(usize) = .init(0),

    pub fn init(octets: usize) Own {
        return .{ .mine = .init(octets) };
    }

    /// For whoever counts in one number by itself, on one thread.
    pub fn set(x: *Own, octets: usize) void {
        x.others.store(0, .monotonic);
        x.mine.store(octets, .monotonic);
    }

    /// Any thread. The two loads are not one moment. When between them another thread allocates and the owner frees those octets,
    /// the sum is short by them, and it could pass below zero, so it stops there. The other way round (the owner allocates, another
    /// thread frees) one such pair gives what was held in between; many of them, while the reader was kept off its processor
    /// between its loads, would give a sum above anything that was ever held. So `others` is read again, and the pair counts when
    /// it has not moved: then both numbers were as read at the moment `mine` was. After three looks the last pair is taken, which
    /// is off by what moved in the few instructions between its loads.
    pub fn load(x: *const Own) usize {
        var others = x.others.load(.monotonic);
        var mine: usize = undefined;
        for (0..3) |_| {
            mine = x.mine.load(.monotonic);
            const now = x.others.load(.monotonic);
            if (now == others) break;
            others = now;
        }
        const sum: isize = @bitCast(mine +% others);
        return @intCast(@max(sum, 0));
    }

    /// The owner's thread took `n` octets, or gave back `-% n`.
    pub fn addMine(x: *Own, n: usize) void {
        x.mine.store(x.mine.raw +% n, .monotonic);
    }

    /// Any thread did.
    pub fn addOthers(x: *Own, n: usize) void {
        _ = x.others.fetchAdd(n, .monotonic);
    }
};

/// What handlers will take that were handed over and hold nothing yet: laid aside in `Ceiling.Shared.soon`, for all connections to see.
/// They wait for a thread, so a thousand connections could begin theirs against the same free octets. It is no octet in use, and lowers
/// what others may take, nothing else.
pub const Soon = struct {
    all: *std.atomic.Value(usize),
    /// Handed over, and no thread has them yet. With the gate held.
    queued: usize = 0,
    queued_n: u32 = 0,
    /// Of those that run: what they have not taken yet. Handlers' threads take from it (`take`).
    running: std.atomic.Value(usize) = .init(0),
    running_n: u32 = 0,

    fn handOver(x: *Soon, n: usize) void {
        x.queued += n;
        x.queued_n += 1;
        _ = x.all.fetchAdd(n, .monotonic);
    }

    /// Nobody took it.
    fn takeBack(x: *Soon, n: usize) void {
        x.queued -= n;
        x.queued_n -= 1;
        _ = x.all.fetchSub(n, .monotonic);
    }

    /// One of them has a thread.
    fn runs(x: *Soon) void {
        if (x.queued_n == 0) return;
        const part = x.queued / x.queued_n;
        x.queued -= part;
        x.queued_n -= 1;
        x.running_n += 1;
        _ = x.running.fetchAdd(part, .monotonic);
    }

    /// One of them is over, whatever it took.
    fn ends(x: *Soon) void {
        if (x.running_n == 0) return;
        const is = x.running.load(.monotonic);
        x.take(if (x.running_n == 1) is else is / x.running_n);
        x.running_n -= 1;
    }

    /// So much is held now. Any thread, without the gate.
    pub fn take(x: *Soon, n: usize) void {
        var is = x.running.load(.monotonic);
        while (is != 0) {
            const part = @min(is, n);
            is = x.running.cmpxchgWeak(is, is - part, .monotonic, .monotonic) orelse {
                _ = x.all.fetchSub(part, .monotonic);
                return;
            };
        }
    }
};
/// What a handler takes beside what it leaves, with a `response_buffer_size` of `buffer` (`http.mux`): its writer, that buffer, the
/// one of the body with what its reader copies, that of the framer, and an arena takes half as much again. Not what it allocates.
pub fn handlerOwn(buffer: usize) usize {
    const all = @sizeOf(http.Server.ResponseWriter) +| buffer +| 2 * reader_piece +| 256;
    return all +| all / 2;
}
/// How long what a handler may leave counts although it left nothing yet.
const promise = second;
/// Octets handed to the transport, or taken from it, before `drive` lets go.
pub const turn_octets = 256 * 1024;
/// A piece of an incremental response before the next one has its turn (RFC 9218 section 10).
const piece = 16 * 1024;
/// How often in a window of `Limits.body_rate` it is looked whether somebody waits for the body.
const looks_a_window = 16;
/// The first block of a response, at least: a head and a short body.
const first_block = 2 * 1024;
/// Fields of a response head: 32 of a handler and the server's own, or those of its own answers.
const max_head_fields = 48;

pub fn ServerConnection(comptime T: type) type {
    return struct {
        const Self = @This();
        const Core = mux.Mux(Self);
        const Session = session.Session(T);

        // What `http.mux` asks for.
        pub const StreamId = u62;
        pub const protocol: http.Server.Request.Protocol = .h3;
        pub const inline_handlers = false;
        /// Every head that comes to `onHead` has passed `message.check` in the session (`Session.section`), which
        /// refuses whatever `http.mux.checkHead` leaves out for it. `message_mux_test.zig` holds the two together.
        pub const fields_checked = true;

        /// One request stream, from its head until nothing of it is left.
        const Out = struct {
            id: u62,

            // ── guarded by the gate ─────────────────────────────────────────
            /// Interim heads in the form of `pack`, one behind the other.
            interim: std.ArrayList(u8) = .empty,
            /// The head in the form of `pack`, `head_len` octets of it, then body octets.
            staged: Blocks = .{},
            head_len: usize = 0,
            has_head: bool = false,
            /// The trailers, in the same form.
            tail: std.ArrayList(u8) = .empty,
            /// The response is complete.
            fin: bool = false,
            /// The stream is to be given up with this code.
            why: ?u62 = null,
            /// The request is to be stopped.
            stop: bool = false,
            /// Takes nothing more: given up, or gone.
            ended: bool = false,
            dirty: bool = false,
            /// A handler waits for room.
            room_wanted: bool = false,
            /// Octets staged and not yet taken by the transport.
            held: usize = 0,
            /// Counts the times a handler took body octets.
            reads: u32 = 0,
            /// With `body_rate`: the handler waits for body octets; the next look at who waits for them, null while the
            /// clock stands, which is until the handler waits.
            awaits: bool = false,
            look_at: ?u64 = null,
            detached: bool = false,
            /// With `Options.ceiling`: when its handler began, and that it began past the allowance.
            began: ?u64 = null,
            past: bool = false,
            /// Made at the first datagram, either way.
            dg: ?*Dgrams = null,
            /// The peer ended its side of the request.
            request_over: bool = false,

            // ── the owner's ─────────────────────────────────────────────────
            /// What was staged and goes out now: what the transport took is dropped.
            sending: Blocks = .{},
            send_interim: std.ArrayList(u8) = .empty,
            send_head: usize = 0,
            send_tail: std.ArrayList(u8) = .empty,
            send_fin: bool = false,
            /// The end was given to the session.
            fin_given: bool = false,
            /// The final head was.
            head_given: bool = false,
            /// The transport takes nothing until `.writable`.
            blocked: bool = false,
            /// Octets taken by the transport and not yet off `held`.
            taken: usize = 0,
            turn: u64 = 0,
            /// `why` and `stop`, as last seen.
            abort_with: ?u62 = null,
            stop_reading: bool = false,
            /// The request has octets for `readBody`.
            more_body: bool = false,
            /// They stay there: the handler has enough.
            held_back: bool = false,
            /// Nothing more of the request comes.
            read_over: bool = false,
            last_in: u64,
            /// Whether the client takes the response; null while there is nothing it has to take.
            watch: ?Watch = null,
            /// Octets the transport took in all.
            went: u64 = 0,
            /// With `body_rate`: the looks of this window that found somebody waiting, those of them that do not count
            /// because octets were held back here, and octets that came in it.
            looks: u8 = 0,
            excused: u64 = 0,
            came: u64 = 0,
            /// How long its body may stand still and the least it has to bring: the connection's, or what
            /// `Options.body_limits` said. With a rate: between two looks at it, else 0.
            body_timeout: u64,
            body_rate: u32,
            look_every: u64,
            unread_since: ?u64 = null,
            reads_seen: u32 = 0,
            /// No handler had begun when `unread_since` was set.
            unstarted: bool = false,
            /// Nothing more of the response goes: all of it is there, or it was given up.
            over: bool = false,
            /// `DetachedEvent.open` was told, `gone` was.
            told_open: bool = false,
            told_gone: bool = false,
            /// The length of the last detached push that said `WouldBlock`, until it is told; 0: none. Guarded by
            /// the gate.
            wanted: u32 = 0,

            fn deinit(o: *Out, gpa: Allocator) void {
                if (o.dg) |d| {
                    d.in.deinit(gpa);
                    d.out.deinit(gpa);
                    gpa.destroy(d);
                }
                for ([_]*std.ArrayList(u8){ &o.interim, &o.tail, &o.send_interim, &o.send_tail }) |b| wipe.release(gpa, b);
                for ([_]*Blocks{ &o.staged, &o.sending }) |b| b.release(gpa);
            }

            fn waits(o: *const Out) bool {
                return o.sending.len != 0;
            }

            /// Something is left to give to the session.
            fn pending(o: *const Out) bool {
                return !o.over and !o.fin_given and (o.waits() or o.send_interim.items.len != 0 or o.send_tail.items.len != 0 or o.send_fin);
            }
        };

        /// The clocks of a response the client has to take, `Options.write_timeout` and the two behind it.
        const Watch = struct {
            rule: Rule,
            /// The last look, and what the transport said then.
            at: u64,
            seen: transport.SendProgress,
            /// Time in which the response waited for the client, and what the client took of it.
            own: Window,
            /// Time in which it waited for its turn, and what the client took of all.
            all: Window,

            const Rule = enum { rate, progress, delivery };

            const Window = struct {
                /// Octets to take in the window, never 0.
                need: u64,
                time: u64 = 0,
                got: u64 = 0,
            };
        };

        /// Guarded by the gate, both.
        const Dgrams = struct {
            in: datagram.Queue = .{},
            out: datagram.Queue = .{},
            /// A handler found `out` full and waits for room (`Datagrams.sendBy`): whoever takes one out says so.
            full: bool = false,
            /// The handler's, while it listens (`Datagrams.listen`): what comes is told, and `in` stays empty.
            listener: ?datagram.Listener = null,
        };

        const Phase = enum { serving, announced, final, lingering, closing };

        // What `http.mux` asks for.
        gpa: Allocator,
        gate: mux.Gate,
        jobs: mux.Jobs(StreamId) = .empty,
        req_index: u32 = 0,
        opts: Options,
        /// `Options.dispatcher` as it was given. With `Options.soon` the one in `opts` counts what goes there.
        beneath: mux.Dispatcher,

        // ── guarded by the gate ─────────────────────────────────────────────
        /// By id. The owner, who alone changes it, reads it without the gate.
        outs: std.ArrayList(*Out) = .empty,
        /// The sum of `Out.held`, and of `Job.owed`.
        staged_total: usize = 0,
        unread_total: usize = 0,
        /// A stream is held back until handlers have read more.
        reads_wait: bool = false,
        /// A job was removed.
        retired: bool = false,
        drain_asked: bool = false,
        /// The owner is in `drive`, or was woken for it.
        attended: bool = false,
        /// The owner waits for handlers to end.
        attentive: bool = false,
        /// With `Options.ceiling`: requests are ready and may not begin yet.
        requests_wait: bool = false,
        /// The most a datagram takes, its stream's prefix included; null when none can be sent.
        dg_max: ?usize = null,
        /// Octets received in datagrams and not yet read, of all streams; and the number of the last one. Guarded by
        /// the gate, both.
        dg_held: usize = 0,
        dg_seq: u64 = 0,
        /// Some record has datagrams to send.
        dg_waiting: bool = false,
        /// A handler has asked for the figures of the connection; the rounds answered; the last answer.
        info_asked: bool = false,
        info_round: u32 = 0,
        info: ConnectionInfo = undefined,

        want: std.atomic.Value(bool) = .init(false),
        is_idle: std.atomic.Value(bool) = .init(true),
        served: std.atomic.Value(u64) = .init(0),

        // ── the owner's ─────────────────────────────────────────────────────
        /// `Dispatcher.max_concurrent_handlers` as it was given: with `Options.ceiling` that field is what may begin now.
        most_handlers: u32,
        session: Session,
        now: u64 = 0,
        /// When a body octet last came in, on any stream. With `body_rate`: until when those that came are enough.
        fed_at: u64 = 0,
        turns: u64 = 0,
        admitted: u32 = 0,
        phase: Phase = .serving,
        phase_since: u64 = 0,
        /// With `request_idle_timeout`: since when there has been no request.
        idle_since: ?u64 = null,
        begun: bool = false,
        /// The transport was asked to keep the connection (`keepAlive`).
        kept_alive: bool = false,
        /// Nothing of the connection is left but handlers that have not returned.
        left: bool = false,
        /// Handlers have to be told that something moved.
        moved: bool = false,
        dispatch_due: bool = false,
        /// Records to look at although no handler marked them.
        look: bool = false,
        deadline: ?u64 = null,
        body_timeout: u64,
        /// What `write_rate` asks for in a whole `write_timeout`.
        window_least: u64 = 0,
        /// With `body_rate`: between two looks at a body, else 0; the next one of any; and that a handler began to
        /// wait whose body had no clock, guarded by the gate. A request may have its own (`Out.look_every`).
        look_every: u64 = 0,
        looks_due: ?u64 = null,
        /// A request may have a rate: the connection has one, or `Options.body_limits` may give it one.
        rated: bool = false,
        /// Since when octets of responses are out and none was acknowledged, and `acked_all` then.
        silence: ?struct { since: u64, acked: u64 } = null,
        /// When to look at that again.
        silence_at: ?u64 = null,
        /// What the client had acknowledged when the last handler began.
        taken: u64 = 0,
        roused: bool = false,
        /// The connection is over because we closed it.
        ours: bool = false,

        /// In place: handlers keep pointers to it, so it must not move. `gpa` is used by handlers on
        /// their tasks. Nothing is allocated yet.
        pub fn init(c: *Self, gpa: Allocator, options: Options) InitError!void {
            const d = options.dispatcher orelse return error.DispatcherRequired;
            if (d.max_concurrent_handlers == 0) return error.DispatcherRequired;
            var limits = options.limits;
            // Both clocks are kept here, where it is known what the handler does.
            limits.stuck_reader = 0;
            limits.body_timeout = 0;
            limits.connect_protocol = options.websocket or options.connect_protocols.len != 0;
            limits.datagrams = T.caps.datagrams and options.datagrams != null;
            if (options.datagrams) |dg| limits.datagrams_ahead = .{
                .count = dg.ahead,
                .octets = @min(dg.octets, limits.datagrams_ahead.octets),
                .wait = @as(u64, dg.ahead_wait_ms) * std.time.ns_per_ms,
            };
            c.* = .{
                .gpa = gpa,
                .gate = .init(options.dispatcher),
                .opts = options,
                .beneath = d,
                .most_handlers = d.max_concurrent_handlers,
                .session = .init(gpa, .server, limits),
                .body_timeout = options.limits.body_timeout,
            };
            if (options.ceiling == null) c.opts.soon = null;
            if (c.opts.soon != null) {
                const o = &c.opts.dispatcher.?;
                o.ctx = c;
                o.spawn = handOver;
                o.finished = handlerOver;
            }
            const least = std.math.divCeil(u128, @as(u128, options.write_rate) * options.write_timeout, second) catch unreachable;
            c.window_least = std.math.cast(u64, least) orelse std.math.maxInt(u64);
            c.look_every = lookEvery(c.body_timeout, options.limits.body_rate);
            c.rated = c.look_every != 0 or options.body_limits != null;
            // The core looks at them when it takes the first request. A 431 may go out before that.
            c.opts.server_name = mux.usableValue(options.server_name);
            c.opts.alt_svc = mux.usableValue(options.alt_svc);
            // The core compresses only when this is there, and with a dispatcher, which is always here, it never looks at what it
            // points to: that would be shared by all handlers.
            if (options.gzip_scratch == null) c.opts.gzip_scratch = no_scratch;
        }

        /// Returns when no handler runs any more; after `Turn.done` that is at once.
        pub fn deinit(c: *Self) void {
            c.leave();
            Core.drain(c);
            std.debug.assert(c.jobs.count() == 0);
            if (c.opts.soon) |x| std.debug.assert(x.queued_n == 0 and x.running_n == 0 and x.queued == 0 and x.running.load(.monotonic) == 0);
            // `leave` gave their blocks back, and nobody stages for a stream that ended.
            for (c.outs.items) |o| {
                o.deinit(c.gpa);
                c.gpa.destroy(o);
            }
            c.outs.deinit(c.gpa);
            c.jobs.deinit(c.gpa);
            c.session.deinit();
            if (c.begun) Core.fireConnState(c, .closed);
            c.* = undefined;
        }

        // ── for any task ────────────────────────────────────────────────────

        /// Something waits for `drive`. The owner asks it last before it sleeps.
        pub fn wanted(c: *const Self) bool {
            return c.want.load(.acquire);
        }

        /// No request is open, and no detached response.
        pub fn idle(c: *const Self) bool {
            return c.is_idle.load(.acquire);
        }

        /// Requests given to a handler.
        pub fn requests(c: *const Self) u64 {
            return c.served.load(.monotonic);
        }

        // ── for the owner ───────────────────────────────────────────────────

        /// When `drive` has to be called although nothing happened: as the last call left it.
        pub fn nextDeadline(c: *const Self) ?u64 {
            return c.deadline;
        }

        /// Ends the connection once what is open is done: GOAWAY, a while later the final one, the
        /// answers, the close. `drive` carries it out.
        pub fn drain(c: *Self) void {
            c.gate.lock();
            defer c.gate.unlock();
            c.drain_asked = true;
            c.mark();
        }

        /// Ends it now, answers or not; handlers that run fail at their next step. Then `drive`.
        pub fn close(c: *Self, q: *T, error_code: u62) void {
            if (c.left) return;
            c.session.close(q, error_code);
        }

        /// The transport is gone without a word. It is not touched again.
        pub fn abandon(c: *Self) void {
            c.leave();
        }

        /// Takes what the transport has, moves requests to handlers and answers to the transport.
        /// `now` is nanoseconds of any monotonic clock.
        pub fn drive(c: *Self, q: *T, now: u64) Turn {
            c.now = now;
            // What the client took since may let one of them begin.
            if (c.requests_wait) c.look = true;
            if (!c.begun) {
                c.begun = true;
                if (c.opts.peer == null) c.opts.peer = q.peer();
                Core.fireConnState(c, .new);
            }
            c.gate.lock();
            c.attended = true;
            // Before anything that came is handed out: then a handler is busy with that.
            if (c.rated and (c.roused or now >= c.looks_due orelse std.math.maxInt(u64))) c.lookAtBodies();
            c.gate.unlock();
            // The octets left lying in the last turn may be what a head behind them waits for.
            if (c.holdsBack()) c.session.holdHeads(now, if (c.opts.unread_timeout == 0) std.math.maxInt(u64) else c.opts.unread_timeout);
            var budget: usize = turn_octets;
            var rounds: u32 = 0;
            while (!c.left) {
                var progress = c.takeEvents(q);
                if (c.left) {
                    // Nothing more is read. While a handler stands the connection stays, and what its client left unread would
                    // count for all others.
                    q.close(code.no_error, "");
                    break;
                }
                c.trim(q);
                progress = c.exchange(q) or progress;
                // Half of it is kept for bodies while there are any: a response written faster than
                // this comes round would leave them nothing, turn after turn.
                const kept = if (c.bringsBody()) budget / 2 else 0;
                budget -= kept;
                progress = c.send(q, &budget) or progress;
                c.sendDatagrams(q);
                budget += kept;
                progress = c.receive(q, &budget) or progress;
                c.settle();
                c.tellDetached();
                // Also once in a turn that finds no end.
                if (!progress or rounds == 0) progress = c.clocks(q) or progress;
                if (!progress) break;
                rounds += 1;
                if (rounds == 8 or budget == 0) {
                    c.look = true;
                    break;
                }
            }
            c.keepAlive(q);
            return c.rest();
        }

        /// The most a datagram may be now, for the handlers. Also before a handler can begin: it may send at once.
        fn noteDatagrams(c: *Self, q: *T) void {
            if (comptime !T.caps.datagrams) return;
            if (c.opts.datagrams == null) return;
            const offered = if (c.session.peer) |p| p.h3_datagram else false;
            const most = if (offered) q.maxDatagramPayload() else null;
            c.gate.lock();
            defer c.gate.unlock();
            c.dg_max = most;
        }

        /// Gives the transport what handlers left, in the order of the streams; what it has no room for stays for a
        /// later turn.
        fn sendDatagrams(c: *Self, q: *T) void {
            if (comptime !T.caps.datagrams) return;
            if (c.opts.datagrams == null or c.left) return;
            c.noteDatagrams(q);
            c.gate.lock();
            defer c.gate.unlock();
            if (!c.dg_waiting) return;
            c.dg_waiting = false;
            var i: usize = 0;
            while (i < c.outs.items.len) : (i += 1) {
                const o = c.outs.items[i];
                const d = o.dg orelse continue;
                // Behind the head of the response.
                if (!o.head_given) {
                    c.dg_waiting = c.dg_waiting or d.out.len() != 0;
                    continue;
                }
                if (!c.sendQueued(q, o, d)) return;
            }
        }

        /// The datagrams that wait to be sent for `o`, whose head is out. With the gate held, which is let go around
        /// each. False: the transport has no room.
        fn sendQueued(c: *Self, q: *T, o: *Out, d: *Dgrams) bool {
            while (d.out.take()) |item| {
                c.gate.unlock();
                const result = c.session.sendDatagram(q, @fromBackingInt(o.id), item);
                c.gate.lock();
                result catch |err| switch (err) {
                    error.QueueFull => {
                        d.out.putBack(c.gpa, item);
                        c.dg_waiting = true;
                        return false;
                    },
                    // Lost, as a datagram may be.
                    else => {},
                };
                datagram.Queue.free(c.gpa, item);
                if (d.full) {
                    d.full = false;
                    c.gate.announce();
                }
            }
            return true;
        }

        /// In front of the end of the response: nothing may follow that. What the transport has no room for is lost.
        fn drainBeforeEnd(c: *Self, q: *T, o: *Out) void {
            if (comptime !T.caps.datagrams) return;
            if (c.opts.datagrams == null) return;
            c.gate.lock();
            defer c.gate.unlock();
            if (o.dg) |d| _ = c.sendQueued(q, o, d);
        }

        fn hasDatagrams(c: *Self, o: *Out) bool {
            if (comptime !T.caps.datagrams) return false;
            c.gate.lock();
            defer c.gate.unlock();
            return if (o.dg) |d| d.out.len() != 0 else false;
        }

        /// A datagram of the peer for the handler of `o`.
        fn takeDatagram(c: *Self, id: u62, bytes: []const u8) void {
            const o = c.find(id) orelse return;
            c.gate.lock();
            defer c.gate.unlock();
            // Nobody is left who would read it.
            const job = c.jobs.getPtr(id) orelse return;
            if (o.ended) return;
            const d = c.dgrams(o) orelse return;
            // The handler listens: it has it now, in its order, and nothing is kept.
            if (d.listener) |l| return l.call(l.ctx, bytes);
            var bounds = c.opts.datagrams.?;
            // Who knows when a handler comes for it: a few are kept until then.
            if (!job.dispatched) bounds.queue = @min(bounds.queue, waiting_datagrams);
            const before = d.in.octets;
            c.dg_seq += 1;
            d.in.pushDropping(c.gpa, bounds, bytes, c.dg_seq);
            c.dg_held = c.dg_held - before + d.in.octets;
            while (c.dg_held > bounds.connection_octets) c.dropOldestDatagram();
            c.moved = true;
        }

        /// With the gate held, and some octets held.
        fn dropOldestDatagram(c: *Self) void {
            var queue: ?*datagram.Queue = null;
            var seq: u64 = std.math.maxInt(u64);
            for (c.outs.items) |o| if (o.dg) |d| if (d.in.oldest()) |n| if (n < seq) {
                seq = n;
                queue = &d.in;
            };
            const in = queue.?;
            const before = in.octets;
            in.drop(c.gpa);
            c.dg_held -= before - in.octets;
        }

        /// With the gate held. Null without memory.
        fn dgrams(c: *Self, o: *Out) ?*Dgrams {
            if (o.dg) |d| return d;
            const d = c.gpa.create(Dgrams) catch return null;
            d.* = .{};
            o.dg = d;
            return d;
        }

        /// For a handler of the request `req`, which this connection serves, on its own task: round trip,
        /// window and counters of the connection, as the owner read them during this call. They are of the
        /// whole connection, so the other requests on it are in them. Waits for a turn of the owner.
        ///
        /// Null: not a request over HTTP/3, a transport without figures, the connection is gone, or
        /// `Dispatcher.stall_timeout_ms` went by without a turn. So a handler that runs on the thread that
        /// drives waits for itself, as a read of the body would, and gets null after that time (with
        /// `Dispatcher.io` or without the timeout: never).
        pub fn infoOf(req: *const http.Server.Request) error{Canceled}!?ConnectionInfo {
            if (comptime !@hasDecl(T, "info")) return null;
            if (req.protocol != .h3) return null;
            const live = req.h2_live orelse return null;
            const c: *Self = @ptrCast(@alignCast(live.ctx));
            return c.awaitInfo();
        }

        /// `infoOf` for a task that has no request: both halves, and the wait between them.
        pub fn awaitInfo(c: *Self) error{Canceled}!?ConnectionInfo {
            if (comptime !@hasDecl(T, "info")) return null;
            const asked = c.askInfo() orelse return null;
            var stall: mux.Gate.Stall = .{};
            while (true) switch (c.takeInfo(asked)) {
                .info => |info| return info,
                .gone => return null,
                .wait => |seen| c.gate.wait(seen, &stall) catch |err| return switch (err) {
                    error.Closed, error.Stalled => null,
                    error.Canceled => error.Canceled,
                },
            };
        }

        /// The first half of `awaitInfo`: notes the question and wakes the owner. What to hand to `takeInfo`;
        /// null when the connection is gone. Any task.
        pub fn askInfo(c: *Self) ?u32 {
            c.gate.lock();
            defer c.gate.unlock();
            if (c.gate.gone.load(.acquire)) return null;
            c.info_asked = true;
            c.mark();
            return c.info_round;
        }

        pub const InfoNow = union(enum) {
            /// Read by the owner after the question.
            info: ConnectionInfo,
            gone,
            /// Not yet: a ticket for `Gate.wait`.
            wait: u32,
        };

        /// The second half: the answer to the question `asked`, if it is there.
        pub fn takeInfo(c: *Self, asked: u32) InfoNow {
            c.gate.lock();
            defer c.gate.unlock();
            if (c.gate.gone.load(.acquire)) return .gone;
            if (c.info_round != asked) return .{ .info = c.info };
            return .{ .wait = c.gate.ticket() };
        }

        /// The datagrams of the request `req`, which this connection serves: an extended CONNECT other than a
        /// WebSocket, with `Options.datagrams`. Null otherwise. For the handler, on its own task; good until it
        /// returns. `maxSize` null and `send` saying `Unsupported`: the client takes none, or its SETTINGS are not
        /// here yet (a request may overtake them).
        pub fn datagramsOf(req: *const http.Server.Request) ?datagram.Datagrams {
            if (comptime !T.caps.datagrams) return null;
            if (req.protocol != .h3) return null;
            const name = req.connect_protocol orelse return null;
            if (std.ascii.eqlIgnoreCase(name, "websocket")) return null;
            const live = req.h2_live orelse return null;
            const c: *Self = @ptrCast(@alignCast(live.ctx));
            if (c.opts.datagrams == null) return null;
            return .{ .ctx = c, .id = live.id, .table = &datagram_table };
        }

        const datagram_table: datagram.Datagrams.Table = .{
            .maxSize = datagramSize,
            .send = datagramSend,
            .receive = datagramReceive,
            .listen = datagramListen,
        };

        /// With the gate held from the first call to the last line: what was queued is told first, and nothing
        /// that comes meanwhile gets in front of it. The owner calls a listener with the gate held too, so when
        /// this returns for null no call is under way.
        fn datagramListen(ptr: *anyopaque, id: u62, listener: ?datagram.Listener) void {
            const c = of(ptr);
            c.gate.lock();
            defer c.gate.unlock();
            const o = c.find(id) orelse return;
            const l = listener orelse {
                if (o.dg) |d| d.listener = null;
                return;
            };
            // Without memory for the record there is no queue either: what comes is lost, as it would be.
            const d = c.dgrams(o) orelse return;
            while (d.in.take()) |item| {
                c.dg_held -= item.len;
                l.call(l.ctx, item);
                datagram.Queue.free(c.gpa, item);
            }
            d.listener = l;
        }

        fn datagramSize(ptr: *anyopaque, id: u62) ?usize {
            const c = of(ptr);
            c.gate.lock();
            defer c.gate.unlock();
            const most = c.dg_max orelse return null;
            return @min(most -| varint.len(id / 4), c.opts.datagrams.?.octets);
        }

        fn datagramSend(ptr: *anyopaque, id: u62, bytes: []const u8, wait: datagram.Wait) (datagram.SendError || datagram.SendByError)!void {
            const c = of(ptr);
            const until = c.datagramUntil(wait);
            while (true) {
                const seen = try c.datagramPut(id, bytes, wait != .none) orelse return;
                if (wait == .none) return error.QueueFull;
                try c.datagramWait(seen, until);
            }
        }

        /// Null: it is in the queue. A ticket: the queue is full; for a caller that `waits`, whoever takes one out
        /// of it announces that.
        fn datagramPut(c: *Self, id: u62, bytes: []const u8, waits: bool) error{ Closed, Unsupported, TooLarge, OutOfMemory }!?u32 {
            c.gate.lock();
            defer c.gate.unlock();
            const o = c.find(id) orelse return error.Closed;
            if (c.gate.gone.load(.acquire) or o.ended or o.fin or o.detached) return error.Closed;
            const most = c.dg_max orelse return error.Unsupported;
            if (bytes.len > most -| varint.len(id / 4) or bytes.len > c.opts.datagrams.?.octets) return error.TooLarge;
            const d = c.dgrams(o) orelse return error.OutOfMemory;
            d.out.push(c.gpa, c.opts.datagrams.?, bytes) catch |err| switch (err) {
                error.Full => {
                    if (waits) d.full = true;
                    return c.gate.ticket();
                },
                error.OutOfMemory => return error.OutOfMemory,
            };
            c.dg_waiting = true;
            c.mark();
            return null;
        }

        fn datagramUntil(c: *const Self, wait: datagram.Wait) ?std.Io.Timestamp {
            return switch (wait) {
                .ms => |ms| c.gate.deadlineIn(ms),
                .none, .forever => null,
            };
        }

        /// Until the connection moved past `seen`, or `until`. Not with the gate held.
        fn datagramWait(c: *Self, seen: u32, until: ?std.Io.Timestamp) error{ Closed, Canceled, Timeout }!void {
            if (until) |deadline| return c.gate.waitUntil(seen, deadline);
            var stall: mux.Gate.Stall = .{ .bounded = false };
            c.gate.wait(seen, &stall) catch |err| return switch (err) {
                error.Closed => error.Closed,
                error.Canceled => error.Canceled,
                error.Stalled => unreachable, // the wait has no end of its own
            };
        }

        fn datagramReceive(ptr: *anyopaque, id: u62, buf: []u8, wait: datagram.Wait) datagram.ReceiveByError!?[]u8 {
            const c = of(ptr);
            const until = c.datagramUntil(wait);
            while (true) {
                const seen = switch (try c.datagramNow(id, buf)) {
                    .one => |bytes| return bytes,
                    .over => return null,
                    .none => |ticket| if (wait == .none) return null else ticket,
                };
                try c.datagramWait(seen, until);
            }
        }

        const Now = union(enum) { one: []u8, over, none: u32 };

        fn datagramNow(c: *Self, id: u62, buf: []u8) datagram.ReceiveError!Now {
            c.gate.lock();
            defer c.gate.unlock();
            const o = c.find(id) orelse return error.Closed;
            if (o.dg) |d| {
                const before = d.in.octets;
                // Also a datagram that does not fit `buf` leaves the queue.
                defer c.dg_held -= before - d.in.octets;
                if (try d.in.read(c.gpa, buf)) |bytes| return .{ .one = bytes };
            }
            if (c.gate.gone.load(.acquire) or o.ended) return error.Closed;
            if (o.request_over) return .over;
            return .{ .none = c.gate.ticket() };
        }

        /// A tunnel may be silent for as long as it likes, and is not to end for that.
        fn keepAlive(c: *Self, q: *T) void {
            c.gate.lock();
            const on = c.gate.tunnels != 0 and !c.left;
            c.gate.unlock();
            if (on == c.kept_alive) return;
            c.kept_alive = on;
            q.keepAlive(on);
        }

        /// The end of a turn: frees what is over and says what comes next.
        fn rest(c: *Self) Turn {
            c.gate.lock();
            defer c.gate.unlock();
            const retiring = c.sweep();
            c.is_idle.store(c.outs.items.len == 0 and c.gate.inflight == 0, .release);
            c.attentive = c.left or retiring or c.requests_wait or c.phase != .serving;
            if (c.opts.request_idle_timeout != 0) {
                if (c.outs.items.len != 0 or c.session.live() != 0) c.idle_since = null else if (c.idle_since == null) c.idle_since = c.now;
            }
            // `roused` too: a handler that began to wait after this turn's look may have had its `want` taken by the
            // turn, and its body would have no clock until something else woke the owner.
            const more = !c.left and (c.look or c.roused or c.want.load(.monotonic));
            // Woken already, in a sense: the caller comes back by itself.
            c.attended = more;
            if (more) {
                c.deadline = c.now;
                return .again;
            }
            c.deadline = c.nextClock();
            if (!c.left) return .wait;
            c.want.store(false, .release);
            return if (c.gate.inflight == 0) .done else .wait;
        }

        /// Frees the records of streams that are over. True: some wait for their handler. With the
        /// gate held.
        fn sweep(c: *Self) bool {
            var retiring = false;
            var i: usize = 0;
            while (i < c.outs.items.len) {
                const o = c.outs.items[i];
                const done = o.over and o.read_over;
                if (!done or c.jobs.contains(o.id) or (o.detached and !o.told_gone)) {
                    retiring = retiring or done;
                    i += 1;
                    continue;
                }
                _ = c.outs.orderedRemove(i);
                if (o.dg) |d| c.dg_held -= d.in.octets;
                o.deinit(c.gpa);
                c.gpa.destroy(o);
            }
            // A few pointers stay, a crowd does not.
            if (c.outs.items.len == 0 and c.outs.capacity > 16) c.outs.clearAndFree(c.gpa);
            return retiring;
        }

        // ── events ──────────────────────────────────────────────────────────

        fn takeEvents(c: *Self, q: *T) bool {
            var any = false;
            var first = true;
            while (true) : (first = false) {
                var more = false;
                while (q.event()) |e| {
                    more = true;
                    c.session.handle(q, e, c.now);
                }
                any = any or more;
                // The transport has the last word: `next` may take octets, the header of a frame, and
                // report nothing, and they were what kept a transport from receiving.
                if (!more and !first) return any;
                while (c.session.next(q, c.now)) |e| {
                    any = true;
                    c.noteDatagrams(q);
                    c.onEvent(q, e);
                    if (e == .head) c.trim(q);
                }
                if (c.left) return any;
            }
        }

        fn onEvent(c: *Self, q: *T, event: Session.Event) void {
            switch (event) {
                .head => |h| c.onHead(q, h.id, h.fields, h.early),
                .head_too_large => |id| c.answerHead(q, @backingInt(id), 431, error.HeadTooLarge),
                .request_fault => |x| {
                    {
                        c.gate.lock();
                        defer c.gate.unlock();
                        Core.refused(c, @backingInt(x.id));
                    }
                    Core.reportError(c, .request_refused, x.why, 0);
                },
                .body => |id| if (c.find(@backingInt(id))) |o| {
                    o.more_body = true;
                },
                .trailers => |x| {
                    var list = toHpack(x.fields);
                    const ok = ok: {
                        c.gate.lock();
                        defer c.gate.unlock();
                        if (c.jobs.getPtr(@backingInt(x.id))) |job| break :ok Core.takeTrailers(c, job, &list);
                        list.deinit(c.gpa);
                        break :ok true;
                    };
                    const o = c.find(@backingInt(x.id)) orelse return;
                    o.last_in = c.now;
                    if (o.look_every != 0) {
                        c.gate.lock();
                        defer c.gate.unlock();
                        c.beginBody(o);
                    }
                    // The session checks more than `takeTrailers` does, so this is only its contract.
                    if (!ok) c.giveUp(q, o, code.message_error);
                },
                .end => |id| if (c.find(@backingInt(id))) |o| {
                    o.read_over = true;
                    const ok = ok: {
                        c.gate.lock();
                        defer c.gate.unlock();
                        c.dispatch_due = true;
                        c.moved = true;
                        o.request_over = true;
                        break :ok if (c.jobs.getPtr(o.id)) |job| Core.takeEnd(job) else true;
                    };
                    // As above: the session counted the octets already.
                    if (!ok) c.giveUp(q, o, code.message_error);
                },
                .writable => |id| if (c.find(@backingInt(id))) |o| {
                    o.blocked = false;
                },
                .delivered => |id| if (c.find(@backingInt(id))) |o| {
                    o.over = true;
                },
                .reset => |x| if (c.find(@backingInt(x.id))) |o| {
                    o.read_over = true;
                    // An answer the transport has whole still goes.
                    if (!o.fin_given or !c.session.sending(x.id)) c.lose(o) else c.loseJob(o);
                },
                .stopped, .failed => |x| if (c.find(@backingInt(x.id))) |o| {
                    // Who stops the response may still be sending, but nobody will read it.
                    if (!o.read_over) c.session.abort(q, x.id, code.request_cancelled);
                    c.lose(o);
                },
                // What arrived is not all of it, and a handler must not take it for that.
                .read_abandoned => |x| if (c.find(@backingInt(x.id))) |o| c.giveUp(q, o, code.request_cancelled),
                .settings, .goaway, .can_request => {},
                // Every stream is gone, and their ids come again.
                .early_data_rejected => for (c.outs.items) |o| c.lose(o),
                .datagram => |x| c.takeDatagram(@backingInt(x.id), x.payload),
                .closed => |x| {
                    c.ours = x.cause == .local;
                    c.leave();
                },
            }
        }

        fn onHead(c: *Self, q: *T, sid: transport.StreamId, fields: qpack.HeaderList, early: bool) void {
            const id = @backingInt(sid);
            var list = toHpack(fields);
            if (!c.session.sending(sid)) {
                // Stopped before its head was read, and the session tells that nobody any more: the
                // answer has nowhere to go.
                list.deinit(c.gpa);
                return c.session.abort(q, sid, code.request_cancelled);
            }
            if (early and c.opts.early_unsafe == .refuse and !isSafe(list.fields)) {
                list.deinit(c.gpa);
                return c.answerHead(q, id, 425, error.UnsafeEarlyData);
            }
            const taken = blk: {
                const o = c.add(id) orelse break :blk false;
                c.gate.lock();
                defer c.gate.unlock();
                Core.admit(c, id, list, .{ .complete = false, .early_data = early }) catch break :blk false;
                if (c.jobs.getPtr(id)) |job| c.limitBody(o, job.limits);
                break :blk true;
            };
            if (!taken) {
                list.deinit(c.gpa);
                c.session.abort(q, sid, code.request_rejected);
                // Also one of refused early data whose handler still runs: that is lost already.
                if (c.find(id)) |o| c.lose(o);
                return;
            }
            c.dispatch_due = true;
            c.admitted += 1;
            if (c.admitted >= c.opts.max_requests) c.beginDrain(q);
        }

        /// The server's own answer to a request no handler hears of. Its body is not read.
        fn answerHead(c: *Self, q: *T, id: u62, status: u16, why: http.Server.RefusedError) void {
            const sid: transport.StreamId = @fromBackingInt(id);
            const o = c.add(id) orelse return c.session.abort(q, sid, code.request_rejected);
            // Of a head that was too large the session reads no more by itself.
            if (status == 431) o.read_over = true else o.stop_reading = true;
            Core.reportError(c, .request_refused, why, status);
            c.gate.lock();
            defer c.gate.unlock();
            // Not a HEAD request: that is safe, and of one too large the method went with the head.
            _ = Core.answer(c, id, status, false);
        }

        /// A record for a new stream, or null: too many, no memory, or the id is in use (a transport
        /// that counts from 0 again after refused early data, while a handler still runs).
        fn add(c: *Self, id: u62) ?*Out {
            if (c.outs.items.len >= @as(usize, c.opts.limits.max_streams_bidi) + c.most_handlers) return null;
            const at = c.place(id);
            if (at < c.outs.items.len and c.outs.items[at].id == id) return null;
            const o = c.gpa.create(Out) catch return null;
            o.* = .{
                .id = id,
                .last_in = c.now,
                .body_timeout = c.body_timeout,
                .body_rate = c.opts.limits.body_rate,
                .look_every = c.look_every,
            };
            c.beginBody(o);
            c.gate.lock();
            defer c.gate.unlock();
            c.outs.insert(c.gpa, at, o) catch {
                c.gpa.destroy(o);
                return null;
            };
            return o;
        }

        fn place(c: *const Self, id: u62) usize {
            return std.sort.lowerBound(*Out, c.outs.items, id, struct {
                fn order(want: u62, o: *Out) std.math.Order {
                    return std.math.order(want, o.id);
                }
            }.order);
        }

        /// For the owner, or with the gate held. Public for the tests.
        pub fn find(c: *const Self, id: u62) ?*Out {
            const at = c.place(id);
            if (at == c.outs.items.len or c.outs.items[at].id != id) return null;
            return c.outs.items[at];
        }

        // ── the end of a stream, seen by the owner ──────────────────────────

        /// The session was told, or told us.
        fn lose(c: *Self, o: *Out) void {
            o.over = true;
            o.read_over = true;
            o.taken = 0;
            o.unread_since = null;
            o.watch = null;
            wipe.release(c.gpa, &o.send_interim);
            o.sending.release(c.gpa);
            wipe.release(c.gpa, &o.send_tail);
            c.gate.lock();
            defer c.gate.unlock();
            c.end(o);
            c.unhold(o, o.held);
            Core.dropJob(c, o.id);
            c.giveBack(o.id);
            c.moved = true;
            // It may have held up the next one, and nothing else brings the owner back for that.
            if (c.requests_wait) c.look = true;
        }

        fn loseJob(c: *Self, o: *Out) void {
            c.gate.lock();
            defer c.gate.unlock();
            Core.dropJob(c, o.id);
            c.giveBack(o.id);
            c.moved = true;
        }

        /// Under a ceiling a lost request does not keep what its handler has not read until that returns: the reads fail from now
        /// on, as they would behind these octets. A body that came whole and that we did not cut off ourselves stays. Of datagrams the
        /// newest stay, as many as fit into what is left of a body. With the gate held.
        fn giveBack(c: *Self, id: u62) void {
            if (c.opts.ceiling == null) return;
            if (c.find(id)) |o| if (o.dg) |d| {
                const before = d.in.octets;
                while (d.in.octets + d.in.len() * datagram_cost > reader_piece) d.in.drop(c.gpa);
                c.dg_held -= before - d.in.octets;
            };
            const job = c.jobs.getPtr(id) orelse return;
            if (!job.streaming or (job.complete and !c.ours)) return;
            job.cut = true;
            // A reader may have copied the first of them, and says so when it has the gate again.
            const keep = @min(job.unread().len, reader_piece);
            @memmove(job.body.items[0..keep], job.body.items[job.read_pos..][0..keep]);
            job.read_pos = 0;
            wipe.zero(job.body.allocatedSlice()[keep..]);
            job.body.shrinkAndFree(c.gpa, keep);
            const gone = job.owed -| keep;
            job.owed -= gone;
            c.unread_total -= gone;
        }

        fn giveUp(c: *Self, q: *T, o: *Out, why: u62) void {
            c.session.abort(q, @fromBackingInt(o.id), why);
            c.lose(o);
        }

        /// The stream takes nothing more from a handler. With the gate held.
        fn end(c: *Self, o: *Out) void {
            o.ended = true;
            o.dirty = false;
            if (o.dg) |d| d.out.clear(c.gpa);
            const staged = o.interim.items.len + o.staged.len + o.tail.items.len;
            wipe.release(c.gpa, &o.interim);
            o.staged.release(c.gpa);
            wipe.release(c.gpa, &o.tail);
            c.unhold(o, staged);
        }

        /// With the gate held.
        fn unhold(c: *Self, o: *Out, n: usize) void {
            o.held -= n;
            c.staged_total -= n;
        }

        // ── requests that wait ──────────────────────────────────────────────

        /// What requests hold that no handler has begun, half a head included, and what of it stays within `budget`: the oldest. In any
        /// case `waiting_least` of them if they are small, the first with whatever body it has, and unless `budget` is null one
        /// whatever it holds.
        const Waiting = struct {
            all: u64 = 0,
            /// Without bodies.
            heads: u64 = 0,
            stays: u64 = 0,
            /// Of the session's streams, the first that does not stay.
            from: ?usize = null,
        };

        /// With the gate held.
        fn waitingOver(c: *Self, budget: ?u64) Waiting {
            var w: Waiting = .{};
            var n: usize = 0;
            for (0..c.session.live()) |i| {
                const x = c.session.nth(i);
                var body: usize = 0;
                const head = x.head orelse blk: {
                    const job = c.jobs.getPtr(@backingInt(x.id)) orelse continue;
                    if (job.dispatched) continue;
                    body = job.body.items.len;
                    var octets: usize = @sizeOf(Out) + @sizeOf(mux.Job);
                    for (job.headers.fields) |f| octets += @sizeOf(hpack.Field) + f.name.len + f.value.len;
                    break :blk octets;
                };
                w.heads += Session.stream_size + head;
                w.all += Session.stream_size + head + body;
                if (w.from == null) {
                    const first = n == 0 and (budget != null or w.heads <= waiting_aside / 2);
                    if (first or (n < waiting_least and w.all <= waiting_aside / 2) or w.all <= budget orelse 0) w.stays = w.all else w.from = i;
                }
                n += 1;
            }
            return w;
        }

        /// Under a ceiling: turns away the newest of the requests that wait, once they hold more than a quarter of the allowance, and
        /// drops datagrams nobody has read while the connection is past all of it. At each turn, since what is free falls also for
        /// those that wait already.
        fn trim(c: *Self, q: *T) void {
            const all = c.opts.ceiling orelse return;
            const allowance = all.allowance.load(.monotonic);
            var turned: u64 = 0;
            defer if (turned != 0) if (c.opts.rejected) |x| {
                _ = x.fetchAdd(turned, .monotonic);
            };
            // Everything that waits is in it.
            if (c.opts.datagrams == null) if (c.opts.own) |x| if (x.load() <= allowance / 4) return;
            const w = blk: {
                c.gate.lock();
                defer c.gate.unlock();
                while (c.dg_held != 0 and c.heldNow(q) > allowance) c.dropOldestDatagram();
                const w = c.waitingOver(if (all.over.load(.monotonic)) null else allowance / 4);
                var i = c.session.live();
                while (i > w.from orelse return) {
                    i -= 1;
                    const id = @backingInt(c.session.nth(i).id);
                    // Before the gate opens: a handler that returns starts the next one.
                    if (c.jobs.getPtr(id)) |job| if (!job.dispatched) {
                        c.refuse(id);
                        turned += 1;
                    };
                }
                // The table does not get smaller by itself.
                c.jobs.shrinkAndFree(c.gpa, c.jobs.count());
                break :blk w;
            };
            var i = c.session.live();
            while (i > w.from.?) {
                i -= 1;
                const x = c.session.nth(i);
                if (x.head == null) continue;
                c.session.abort(q, x.id, code.request_rejected);
                turned += 1;
            }
        }

        // ── between the handlers and the owner ──────────────────────────────

        /// Starts handlers, and takes what the running ones left.
        fn exchange(c: *Self, q: *const T) bool {
            if (!c.dispatch_due and !c.look and !c.want.load(.acquire)) return false;
            c.gate.lock();
            defer c.gate.unlock();
            if (c.dispatch_due or c.requests_wait) c.begin(q);
            c.dispatch_due = false;
            c.look = false;
            c.want.store(false, .release);
            if (comptime @hasDecl(T, "info")) if (c.info_asked) {
                c.info_asked = false;
                c.info = q.info();
                c.info_round +%= 1;
                c.gate.announce();
            };
            // A request that could not be served, for want of memory, leaves without a word.
            if (c.retired) for (c.outs.items) |o| {
                if (o.fin or o.ended or o.detached or o.over or c.jobs.contains(o.id)) continue;
                c.fail(o, code.internal_error);
            };
            c.retired = false;
            var any = false;
            for (c.outs.items) |o| {
                if (!o.dirty) continue;
                o.abort_with = o.why;
                o.stop_reading = o.stop_reading or o.stop;
                o.stop = false;
                // What goes out now goes first.
                if (o.waits() or o.send_interim.items.len != 0 or o.send_tail.items.len != 0) continue;
                any = true;
                o.dirty = false;
                std.mem.swap(std.ArrayList(u8), &o.interim, &o.send_interim);
                std.mem.swap(Blocks, &o.staged, &o.sending);
                std.mem.swap(std.ArrayList(u8), &o.tail, &o.send_tail);
                o.send_head = o.head_len;
                o.head_len = 0;
                o.send_fin = o.fin;
            }
            return any;
        }

        /// Hands requests to handlers, as many as may run now. With the gate held.
        fn begin(c: *Self, q: *const T) void {
            const all = c.opts.ceiling orelse return Core.dispatchReady(c);
            const most = &c.opts.dispatcher.?.max_concurrent_handlers;
            c.requests_wait = false;
            const allowance = all.allowance.load(.monotonic);
            const each = c.stageCap();
            const own = handlerOwn(c.opts.response_buffer_size);
            const held = c.heldNow(q);
            c.noteBegun(q);
            // Past `max_staged` each may still leave `min_share` (`roomUnder`).
            const leaves = @min(@as(usize, c.most_handlers) *| each, c.opts.max_staged +| @as(usize, c.most_handlers) *| min_share);
            if (held +| leaves +| c.most_handlers *| own <= allowance) {
                most.* = c.most_handlers;
                Core.dispatchReady(c);
                return c.noteBegun(q);
            }
            // One by one from here, and none by a handler that returns: that one does not know what is held.
            defer most.* = 0;
            while (c.gate.inflight < c.most_handlers) {
                var promised: usize = each +| own;
                var past = false;
                for (c.outs.items) |o| {
                    past = past or c.stillPast(q, o);
                    if (c.inPromise(o)) promised += each -| o.held;
                    if (o.began == c.now) promised +|= own;
                }
                // Within half of the allowance for handlers and their answers nobody asks what the client took: a download it
                // paused does not hold up its next page.
                const within = held +| promised <= allowance or c.handlersTake(q, each, own) +| each +| own +| out_record <= allowance / 2;
                if (!within and (past or c.idles(q))) break;
                most.* = c.gate.inflight + 1;
                Core.dispatchReady(c);
                const o = for (c.outs.items) |o| {
                    if (o.began == null) if (c.jobs.getPtr(o.id)) |job| if (job.dispatched) break o;
                } else return; // None was ready, or those that were could not begin and are refused.
                c.note(q, o);
                o.past = !within;
            }
            c.requests_wait = c.anyReady();
            // Also of one that ends before this turn does.
            if (c.requests_wait) c.attentive = true;
        }

        fn anyReady(c: *Self) bool {
            for (c.jobs.values()) |*job| if (!job.dispatched and (job.streaming or job.complete or job.over_cap)) return true;
            return false;
        }

        /// When handlers began. As long as some wait for a thread, all that have left nothing count as if they began now: which of
        /// them wait nobody says, and their first second has not begun.
        fn noteBegun(c: *Self, q: *const T) void {
            const wait = if (c.opts.soon) |x| x.queued_n != 0 else false;
            for (c.outs.items) |o| if (o.began == null or (wait and o.held == 0 and !o.fin)) if (c.jobs.getPtr(o.id)) |job| if (job.dispatched) {
                if (o.began == null) c.note(q, o) else o.began = c.now;
            };
        }

        /// The handler of `o` has begun.
        fn note(c: *Self, q: *const T, o: *Out) void {
            o.began = c.now;
            if (progressOf(q, o)) |p| c.taken = p.acked_all;
        }

        /// `Dispatcher.spawn` under a ceiling, for each request that is handed over: also those a handler begins that returns.
        fn handOver(ctx: ?*anyopaque, task: mux.Task) bool {
            const c: *Self = @ptrCast(@alignCast(ctx));
            const x = c.opts.soon.?;
            const n = c.stageCap() +| handlerOwn(c.opts.response_buffer_size);
            x.handOver(n);
            if (c.beneath.spawn(c.beneath.ctx, task)) return true;
            x.takeBack(n);
            return false;
        }

        /// `Dispatcher.finished`, with the gate held.
        fn handlerOver(ctx: ?*anyopaque) void {
            const c: *Self = @ptrCast(@alignCast(ctx));
            c.opts.soon.?.ends();
            if (c.beneath.finished) |f| f(c.beneath.ctx);
        }

        /// What the handlers have or may take now, and their answers that the client has not taken.
        fn handlersTake(c: *Self, q: *const T, each: usize, own: usize) u64 {
            var sum: u64 = 0;
            for (c.outs.items) |o| {
                // Also of a request that was given up: what its handler has is there until it returns.
                const job = c.jobs.getPtr(o.id);
                if (job) |j| if (!j.dispatched) continue;
                const lies = o.held + if (progressOf(q, o)) |p| p.given -| p.acked else 0;
                sum +|= out_record +| (if (job != null) own else 0) +| @max(lies, if (c.inPromise(o)) each else 0);
            }
            return sum;
        }

        const out_record = Session.stream_size + @sizeOf(Out) + @sizeOf(mux.Job);

        fn inPromise(c: *const Self, o: *const Out) bool {
            const began = o.began orelse return false;
            return !o.over and !o.fin and c.now -| began < promise;
        }

        /// The next one past the allowance has to wait for it: until the client has its answer, or, when the handler takes its time,
        /// has all there is of it. One that is over, given up or answered, is not over for that: its handler has the time of every other
        /// one to return, or a client that asks and gives up at once would have as many as there may be.
        fn stillPast(c: *Self, q: *const T, o: *const Out) bool {
            if (!o.past) return false;
            if (o.over) return c.jobs.contains(o.id) and c.now -| o.began.? < promise;
            if (c.inPromise(o) or o.held != 0) return true;
            const p = progressOf(q, o) orelse return false;
            return p.acked < p.given;
        }

        /// Answers lie here, and since the last handler began the client has not taken as much as one more costs. Past the allowance
        /// that one waits, or each connection had two whose answers nobody takes.
        fn idles(c: *const Self, q: *const T) bool {
            if (comptime !T.caps.send_progress) return false;
            for (c.outs.items) |o| {
                if (o.began == null or o.over) continue;
                const p = progressOf(q, o) orelse continue;
                if (p.acked_all -| c.taken >= handlerOwn(c.opts.response_buffer_size)) return false;
                if (o.held != 0 or p.acked < p.given) return true;
            }
            return false;
        }

        /// What the connection holds, for `Options.ceiling`.
        fn heldNow(c: *const Self, q: *const T) u64 {
            const below: u64 = if (comptime @hasDecl(T, "held")) q.held() else 0;
            return below + if (c.opts.own) |x| x.load() else c.staged_total + c.unread_total;
        }

        /// What is held for the peer's doing, for whoever counts it.
        pub const Queued = struct {
            /// Request octets nobody has read, and datagrams: what comes back when the connection is closed.
            unread: u64,
            /// Response octets that wait here for the transport.
            unsent: u64,
            /// Requests no handler has begun, without their bodies.
            waiting: u64,
            /// What a turn gives back above the ceiling (`Ceiling.Shared.over`): requests that wait, but for the oldest, and datagrams.
            spare: u64,
        };

        /// For the owner.
        pub fn queued(c: *Self) Queued {
            c.gate.lock();
            defer c.gate.unlock();
            var unread: u64 = c.unread_total + c.dg_held;
            // A handler that runs has a collected body in its hands, so that does not come back.
            for (c.jobs.values()) |*job| if (!job.streaming and !job.dispatched) {
                unread += job.body.items.len;
            };
            const w = c.waitingOver(null);
            return .{ .unread = unread, .unsent = c.staged_total, .waiting = w.heads, .spare = w.all - w.stays + c.dg_held };
        }

        /// What was sent is off the books; handlers that wait hear of it.
        fn settle(c: *Self) void {
            c.gate.lock();
            defer c.gate.unlock();
            var freed = false;
            for (c.outs.items) |o| {
                if (o.taken != 0) {
                    o.went += o.taken;
                    c.unhold(o, o.taken);
                    o.taken = 0;
                    freed = true;
                }
            }
            // The next one may have waited for just these to go.
            if (freed and c.requests_wait) c.look = true;
            // Who waits has octets staged, so whatever else makes room under a ceiling is found when some of them go.
            if (freed) for (c.outs.items) |o| {
                if (o.room_wanted and c.room(o) >= @min(min_share, @max(1, c.opts.max_staged_stream))) {
                    o.room_wanted = false;
                    c.moved = true;
                }
            };
            if (c.moved) c.gate.announce();
            c.moved = false;
        }

        /// Body octets `o` may still stage. With the gate held.
        fn room(c: *const Self, o: *const Out) usize {
            return c.roomUnder(o, c.stageCap());
        }

        /// The same for a push, which goes in one piece or not at all: one has place where nothing waits.
        fn pushRoom(c: *const Self, o: *const Out) usize {
            return c.roomUnder(o, if (o.held == 0) @max(1, c.opts.max_staged_stream) else c.stageCap());
        }

        /// `max_staged_stream`, or less by `Options.ceiling`.
        fn stageCap(c: *const Self) usize {
            const cap: usize = @max(1, c.opts.max_staged_stream);
            const all = c.opts.ceiling orelse return cap;
            const part: usize = @intCast(@min(cap, @max(min_share, all.allowance.load(.monotonic) / 4)));
            return if (all.pressed.load(.monotonic)) @min(part, pressed_stage) else part;
        }

        fn roomUnder(c: *const Self, o: *const Out, cap: usize) usize {
            const all = @as(usize, c.opts.max_staged) -| c.staged_total;
            return @min(cap -| o.held, @max(all, @min(cap, min_share) -| o.held));
        }

        /// The owner has something to do. With the gate held.
        fn mark(c: *Self) void {
            c.want.store(true, .release);
            if (c.attended) return;
            c.attended = true;
            if (c.opts.wake) |wake| wake(c.opts.wake_ctx);
        }

        // ── sending ─────────────────────────────────────────────────────────

        fn send(c: *Self, q: *T, budget: *usize) bool {
            var any = false;
            for (c.outs.items) |o| {
                if (o.abort_with) |why| if (!o.over) {
                    c.giveUp(q, o, why);
                    any = true;
                };
                if (!o.stop_reading) continue;
                o.stop_reading = false;
                c.session.stopBody(q, @fromBackingInt(o.id), code.no_error);
                o.read_over = true;
                any = true;
            }
            while (budget.* != 0) {
                const o = c.pick() orelse break;
                any = true;
                c.turns += 1;
                o.turn = c.turns;
                c.sendOne(q, o, budget);
            }
            return any;
        }

        /// Who writes next: by urgency, then whole responses in the order they were asked for, then
        /// the incremental ones in turn (RFC 9218 section 10).
        fn pick(c: *const Self) ?*Out {
            var best: ?*Out = null;
            var key: [3]u64 = undefined;
            for (c.outs.items) |o| {
                if (o.blocked or !o.pending()) continue;
                const p = c.session.priorityOf(@fromBackingInt(o.id)) orelse Priority{};
                const k = [3]u64{ p.urgency, @intFromBool(p.incremental), if (p.incremental) o.turn else o.id };
                if (best == null or std.mem.order(u64, &k, &key) == .lt) {
                    best = o;
                    key = k;
                }
            }
            return best;
        }

        fn sendOne(c: *Self, q: *T, o: *Out, budget: *usize) void {
            const sid: transport.StreamId = @fromBackingInt(o.id);
            var early: []const u8 = o.send_interim.items;
            if (early.len != 0) {
                while (early.len != 0) {
                    const one = early[0..firstHead(early)];
                    var fields: [max_head_fields]qpack.Field = undefined;
                    c.session.sendHead(q, sid, unpack(one, &fields), false, c.now) catch |err| switch (err) {
                        error.FieldSectionTooLarge => {}, // the peer does without it
                        else => return c.refused(q, o, err),
                    };
                    early = early[one.len..];
                }
                o.taken += o.send_interim.items.len;
                budget.* -|= o.send_interim.items.len;
                wipe.release(c.gpa, &o.send_interim);
            }
            if (o.send_head != 0) {
                const alone = o.sending.len == o.send_head;
                // Datagrams go behind the head and before the end, so the end waits for them.
                const last = alone and o.send_fin and o.send_tail.items.len == 0 and !c.hasDatagrams(o);
                var fields: [max_head_fields]qpack.Field = undefined;
                const list = unpack(o.sending.front()[0..o.send_head], &fields);
                c.session.sendHead(q, sid, list, last, c.now) catch |err| return c.refused(q, o, err);
                o.head_given = true;
                o.taken += o.send_head;
                budget.* -|= o.send_head;
                o.sending.drop(c.gpa, o.send_head);
                o.send_head = 0;
                if (last) return finished(o);
            }
            if (o.send_fin and o.head_given) c.drainBeforeEnd(q, o);
            const incremental = if (c.session.priorityOf(sid)) |p| p.incremental else false;
            const offer = @min(o.sending.len, @max(1, budget.*), if (incremental) piece else o.sending.len);
            const last = offer == o.sending.len and o.send_fin and o.send_tail.items.len == 0;
            var left = offer;
            while (left != 0 or last) {
                const front = o.sending.front();
                const part = front[0..@min(front.len, left)];
                left -= part.len;
                const n = c.session.sendPart(q, sid, part, left, last and left == 0, c.now) catch |err| return c.refused(q, o, err);
                o.taken += n;
                budget.* -|= n;
                o.sending.drop(c.gpa, n);
                if (n < part.len) {
                    o.blocked = true;
                    return;
                }
                if (left == 0) break;
            }
            if (last) return finished(o);
            if (o.waits()) return;
            // More may have been staged behind it.
            c.look = true;
            if (o.send_tail.items.len == 0) return;
            var fields: [max_head_fields]qpack.Field = undefined;
            const list = unpack(o.send_tail.items, &fields);
            c.session.sendTrailers(q, sid, list, c.now) catch |err| return c.refused(q, o, err);
            o.taken += o.send_tail.items.len;
            wipe.release(c.gpa, &o.send_tail);
            finished(o);
        }

        fn finished(o: *Out) void {
            o.fin_given = true;
            std.debug.assert(!o.waits());
        }

        /// The session does not take a part of a response.
        fn refused(c: *Self, q: *T, o: *Out, err: session.SendError) void {
            switch (err) {
                // The peer or the connection ended it. What is left of the request has no reader either.
                error.Closed, error.UnknownStream, error.Stopped, error.Finished => return c.giveUp(q, o, code.request_cancelled),
                // The handler's: no message of HTTP/3, or one the peer said it does not take.
                error.InvalidMessage, error.FieldSectionTooLarge => {
                    if (c.opts.on_error) |hook| hook(c.opts.on_error_ctx, .server_failed, err, 0, c.opts.peer);
                },
                error.OutOfMemory, error.FrameOwed => {},
            }
            c.giveUp(q, o, code.internal_error);
        }

        // ── receiving ───────────────────────────────────────────────────────

        fn bringsBody(c: *const Self) bool {
            for (c.outs.items) |o| if (o.more_body and !o.read_over) return true;
            return false;
        }

        /// Octets of a request stay in the transport because there is no place for them here.
        fn holdsBack(c: *const Self) bool {
            for (c.outs.items) |o| if (o.held_back and !o.read_over) return true;
            return false;
        }

        /// `n` body octets came. With `body_rate` they are good for the time they may take, so that one now and then
        /// does not pass for a connection that brings something.
        ///
        /// By the larger of the connection's rate and the one of the request they are of (`Options.body_limits`): a
        /// route without a rate, or with a small one, must not pass an octet now and then for more than it is on a
        /// connection that asks for more.
        fn feed(c: *Self, o: *const Out, n: usize) void {
            const own = if (o.look_every != 0) o.body_rate else 0;
            const rate = @max(own, if (c.look_every != 0) c.opts.limits.body_rate else 0);
            if (rate == 0) {
                c.fed_at = c.now;
                return;
            }
            const from = @max(c.fed_at, c.now -| c.opts.unread_timeout);
            c.fed_at = @min(c.now, from +| @as(u64, n) *| second / rate);
        }

        fn receive(c: *Self, q: *T, budget: *usize) bool {
            var any = false;
            var scratch: [piece]u8 = undefined;
            var used: usize = 0;
            defer wipe.zero(scratch[0..used]);
            for (c.outs.items) |o| {
                while (o.more_body and !o.read_over and budget.* != 0) {
                    const want_octets = c.appetite(o);
                    o.held_back = want_octets == 0;
                    if (o.held_back) break;
                    const n = c.session.readBody(q, @fromBackingInt(o.id), scratch[0..@min(want_octets, scratch.len)], c.now) catch 0;
                    // Also with 0: what follows the octets is told by `next`.
                    any = true;
                    if (n == 0) {
                        o.more_body = false;
                        break;
                    }
                    used = @max(used, n);
                    budget.* -|= n;
                    o.last_in = c.now;
                    o.came +|= n;
                    c.feed(o, n);
                    c.gate.lock();
                    defer c.gate.unlock();
                    const job = c.jobs.getPtr(o.id) orelse continue;
                    if (job.streaming) {
                        job.owed += n;
                        c.unread_total += n;
                    }
                    c.makePlace(job, n);
                    // False is for more octets than declared, which the session does not hand out.
                    if (!Core.takeBody(c, job, scratch[0..n])) c.fail(o, code.message_error);
                    if (job.over_cap) c.dispatch_due = true;
                    c.moved = true;
                }
            }
            return any;
        }

        /// Under a ceiling: for `n` more octets of a body. Left to itself its buffer doubles, at once and whatever is free, by up to half
        /// of `max_body_bytes`. Now by a quarter of the allowance, and by an eighth of itself at least, which keeps the copying short.
        fn makePlace(c: *Self, job: *mux.Job, n: usize) void {
            const all = c.opts.ceiling orelse return;
            const list = &job.body;
            // Nothing is added to one that is given up, or that its handler reads whole already.
            if (job.rst or job.over_cap or job.dispatched and !job.streaming) return;
            if (list.unusedCapacitySlice().len >= n) return;
            const free: usize = std.math.lossyCast(usize, all.allowance.load(.monotonic) / 4);
            const more = @max(n, list.capacity / 8, @min(list.capacity, free));
            // Without memory for it the body is given up where the octets are added.
            wipe.growTo(c.gpa, list, list.items.len +| more) catch {};
        }

        /// How many body octets of `o` have a place.
        fn appetite(c: *Self, o: *const Out) usize {
            c.gate.lock();
            defer c.gate.unlock();
            const none = std.math.maxInt(usize);
            const job = c.jobs.getPtr(o.id) orelse return none;
            // Collected bodies are held to `max_body_bytes`, and what nobody takes any more is dropped.
            if (!job.streaming) return none;
            const cap: usize = @max(1, c.opts.max_unread_stream);
            const all = @as(usize, c.opts.max_unread) -| c.unread_total;
            const n = @min(cap -| job.owed, @max(all, @min(cap, min_share) -| job.owed));
            if (n == 0) c.reads_wait = true;
            return n;
        }

        // ── time ────────────────────────────────────────────────────────────

        /// When the owner gives `o` up.
        fn clockOf(c: *const Self, o: *const Out) ?u64 {
            if (o.over) return null;
            return if (o.unread_since) |t| t +| c.opts.unread_timeout else null;
        }

        fn progressOf(q: *const T, o: *const Out) ?transport.SendProgress {
            if (comptime T.caps.send_progress) return q.sendProgress(@fromBackingInt(o.id));
            return .{ .given = o.went, .acked = o.went, .acked_all = o.went, .waits = false, .turns = 0 };
        }

        /// What the client has to do about `o`. With the gate held.
        fn ruleOf(c: *const Self, o: *const Out, p: transport.SendProgress) ?Watch.Rule {
            const rated = c.opts.write_rate != 0 and c.opts.write_timeout != 0;
            if (rated and T.caps.send_progress) return if (p.given != p.acked or o.blocked or o.fin_given) .rate else null;
            if (o.fin_given) return if (c.opts.delivery_timeout != 0) .delivery else null;
            if (!o.blocked or c.opts.write_timeout == 0) return null;
            return if (rated) .rate else .progress;
        }

        fn lengthOf(c: *const Self, rule: Watch.Rule) u64 {
            return if (rule == .delivery) c.opts.delivery_timeout else c.opts.write_timeout;
        }

        /// Octets the client has to take in a window by `write_rate`, of those there are now. With the gate held.
        fn needOf(c: *const Self, o: *const Out, p: transport.SendProgress) u64 {
            // The trailers are held in a form that is longer than the one they are sent in.
            const here = if (o.blocked) o.held -| (o.tail.items.len + o.send_tail.items.len) else 0;
            return @max(1, @min(p.given - p.acked + here, c.window_least));
        }

        /// Looks how the client takes `o`. True: too slowly. With the gate held.
        fn takenLate(c: *Self, q: *const T, o: *Out) bool {
            if (o.over) return false;
            const p = progressOf(q, o) orelse return false;
            const rule = c.ruleOf(o, p) orelse {
                o.watch = null;
                return false;
            };
            const need: u64 = if (rule == .rate) c.needOf(o, p) else 1;
            const begun: Watch = .{ .rule = rule, .at = c.now, .seen = p, .own = .{ .need = need }, .all = .{ .need = need } };
            var w = o.watch orelse begun;
            if (w.rule != rule) w = begun;
            defer o.watch = w;
            const in_line = w.seen.waits and p.waits and w.seen.turns == p.turns;
            const time = if (in_line) &w.all.time else &w.own.time;
            time.* +|= c.now -| w.at;
            w.own.got += p.acked - w.seen.acked;
            w.all.got += p.acked_all - w.seen.acked_all;
            w.at = c.now;
            w.seen = p;
            const length = c.lengthOf(rule);
            for ([_]*Watch.Window{ &w.own, &w.all }) |x| {
                const enough = x.got >= x.need;
                const whole = rule == .delivery and x == &w.own;
                // Without a rate any octet begins the time anew, but for a response the transport has: that one has to
                // be done.
                if (enough and !whole and (rule != .rate or x.time >= length)) x.* = .{ .need = need };
                if (x.time >= length) return true;
            }
            return false;
        }

        /// The client acknowledged nothing of any response for a `write_timeout`, and all that time octets were out.
        fn silent(c: *Self, q: *const T) bool {
            c.silence_at = null;
            if (comptime !T.caps.send_progress) return false;
            const length = c.opts.write_timeout;
            if (length == 0 or c.phase == .closing) return false;
            const p = for (c.outs.items) |o| {
                const p = progressOf(q, o) orelse continue;
                if (p.given != p.acked) break p;
            } else {
                c.silence = null;
                return false;
            };
            // What the client gives no credit for is not out: that is for the clock of the response.
            if (p.out_all == 0) {
                c.silence = null;
            } else if (c.silence == null or c.silence.?.acked != p.acked_all) c.silence = .{ .since = c.now, .acked = p.acked_all };
            const due = if (c.silence) |x| x.since +| length else std.math.maxInt(u64);
            // Nobody tells when octets go out or are acknowledged.
            c.silence_at = @min(due, c.now +| @max(1, length / looks_a_window));
            return c.now >= due;
        }

        /// When to look at `o` again.
        fn nextLook(c: *const Self, o: *const Out) ?u64 {
            if (o.over) return null;
            const w = o.watch orelse return null;
            const length = c.lengthOf(w.rule);
            const counting, const other = if (w.seen.waits) .{ w.all.time, w.own.time } else .{ w.own.time, w.all.time };
            // Whether it had its turn since, only that look says: soon enough for the other window too, but not over
            // and over when next to nothing is left of it.
            return w.at +| @min(length - counting, @max(length - other, length / looks_a_window));
        }

        /// The request of `o` while more of its body is to come that somebody will want. With the gate held.
        fn bodyDue(c: *Self, o: *const Out) ?*mux.Job {
            // Also behind a response that is over: a handler may answer first and read on.
            if (o.body_timeout == 0 or o.read_over) return null;
            const job = c.jobs.getPtr(o.id) orelse return null;
            if (job.over_cap or job.tunnel or (job.streaming and o.look_every == 0)) return null;
            return job;
        }

        /// When `o` has to be looked at for its body: without a rate it is late then. With the gate held.
        fn bodyClock(c: *Self, o: *const Out) ?u64 {
            _ = c.bodyDue(o) orelse return null;
            return if (o.look_every != 0) o.look_at else o.last_in +| o.body_timeout;
        }

        /// A window of `body_rate` begins. With the gate held, once others know of `o`.
        fn beginBody(c: *Self, o: *Out) void {
            if (o.look_every == 0) return;
            o.look_at = c.now +| o.look_every;
            o.looks = 0;
            o.excused = 0;
            o.came = 0;
        }

        /// What `Options.body_limits` said of the request of `o`, right after its head was taken in. With the gate
        /// held.
        fn limitBody(c: *Self, o: *Out, own: mux.BodyLimits) void {
            if (own.timeout == null and own.rate == null) return;
            o.body_timeout = own.timeout orelse c.body_timeout;
            o.body_rate = own.rate orelse c.opts.limits.body_rate;
            o.look_every = lookEvery(o.body_timeout, o.body_rate);
            // The window `add` began was the connection's.
            o.look_at = null;
            c.beginBody(o);
        }

        /// The looks of `body_rate` that are due. With the gate held.
        fn lookAtBodies(c: *Self) void {
            c.roused = false;
            const holds = c.holdsBack();
            for (c.outs.items) |o| {
                // One without a rate has no window, so nothing would ever begin its count anew.
                if (o.look_every == 0) continue;
                const job = c.bodyDue(o) orelse continue;
                const waits = !job.streaming or (o.awaits and job.owed == 0);
                if (o.look_at) |at| {
                    if (c.now < at) continue;
                    // The clock stands, and `awaitsBody` starts it again.
                    if (!waits) {
                        o.look_at = null;
                        continue;
                    }
                    // What is held back may be all the connection has room for. That is over after `unread_timeout`, so no
                    // window is excused for longer, whatever of the body came meanwhile: else one octet would buy the
                    // same again, and more requests that have to wait would keep a slow body for ever.
                    const excuse = holds and (c.opts.unread_timeout == 0 or o.excused *| o.look_every < c.opts.unread_timeout);
                    if (excuse) o.excused += 1 else o.looks += 1;
                } else if (!waits) continue;
                o.look_at = c.now +| o.look_every;
            }
        }

        /// The window of the body is over and too little came in it. If enough did, the next one begins.
        fn bodyLate(c: *Self, o: *Out) bool {
            if (o.looks < looks_a_window) return false;
            if (tooLittle(o.came, o.body_rate, o.body_timeout)) return true;
            c.beginBody(o);
            return false;
        }

        /// A running handler has no octets of its request left to read, and the transport has none. Octets that came
        /// in this very turn count as read: `feed` has paid for them, and the handler has had no time to take them,
        /// so one octet now and then for each handler would else begin the clock of who waits anew. With the gate held.
        fn hungry(c: *Self) bool {
            for (c.outs.items) |o| {
                if (o.read_over or o.more_body) continue;
                // One that has answered may be done with the request, so only if it says that it waits: it does with `body_rate`.
                if (o.over and !o.awaits) continue;
                const job = c.jobs.getPtr(o.id) orelse continue;
                if (job.dispatched and job.streaming and (job.owed == 0 or o.last_in == c.now)) return true;
            }
            return false;
        }

        /// Starts and stops the clock of octets that hold up others.
        ///
        /// With a handler: the connection's share is full, or one stream holds up all in this transport.
        /// Without one the server itself keeps the octets waiting, and the handler they wait for may
        /// wait for octets behind them. Over a transport that keeps the streams apart the window they
        /// share does the same, and the contract does not show it: what shows is that a handler is
        /// hungry and nothing at all comes in. With the gate held.
        fn watchUnread(c: *Self, o: *Out, starving: bool) void {
            var steps = o.reads;
            var fed: u64 = 0;
            const hurts = blk: {
                if (c.opts.unread_timeout == 0 or !o.held_back or o.over) break :blk false;
                const job = c.jobs.getPtr(o.id) orelse break :blk false;
                // A handler that begins has its time from there.
                steps +%= @intFromBool(job.dispatched);
                o.unstarted = !job.dispatched;
                if (!T.caps.per_stream_backpressure) break :blk true;
                if (job.dispatched) break :blk c.unread_total >= c.opts.max_unread;
                fed = c.fed_at;
                break :blk starving;
            };
            if (!hurts) {
                o.unread_since = null;
            } else if (o.unread_since == null or steps != o.reads_seen) {
                o.unread_since = c.now;
                o.reads_seen = steps;
            } else {
                o.unread_since = @max(o.unread_since.?, fed);
            }
        }

        /// What time brings about. True: something was done.
        fn clocks(c: *Self, q: *T) bool {
            if (c.silent(q)) {
                c.session.close(q, code.excessive_load);
                c.enter(.closing);
                return true;
            }
            var any = false;
            c.gate.lock();
            // Not by `reads_wait`: a handler that takes an octet clears that at any moment, and a clock would begin anew.
            // That is a race with the handler's thread, so no test holds it.
            const starving = T.caps.per_stream_backpressure and c.holdsBack() and c.hungry();
            c.gate.unlock();
            var i: usize = 0;
            while (i < c.outs.items.len) : (i += 1) {
                const o = c.outs.items[i];
                c.gate.lock();
                c.watchUnread(o, starving);
                const late = (o.look_every != 0 and c.bodyDue(o) != null and c.bodyLate(o)) or c.takenLate(q, o);
                const body = if (o.look_every == 0) c.bodyClock(o) else null;
                if (o.unstarted) if (o.unread_since) |t| if (c.now >= t +| c.opts.unread_timeout) {
                    // It has no handler, and here, before the gate opens, it gets out of reach of any:
                    // a handler that returns starts the next one. The client may send it again.
                    c.refuse(o.id);
                    o.unread_since = null;
                    any = true;
                };
                // Answered, no handler left, and the request goes on: nobody else ends that.
                if (o.over and !o.read_over and !c.jobs.contains(o.id)) {
                    o.stop_reading = true;
                    any = true;
                }
                c.gate.unlock();
                for ([_]?u64{ c.clockOf(o), body, if (late) c.now else null }) |k| if (k) |at| {
                    if (c.now < at or (o.over and o.read_over)) continue;
                    c.giveUp(q, o, code.request_cancelled);
                    any = true;
                };
            }
            return c.drainStep(q) or any;
        }

        /// With the gate held.
        fn nextClock(c: *Self) ?u64 {
            if (c.left) return null;
            var best: ?u64 = c.session.nextDeadline(c.now);
            if (c.silence_at) |at| best = @min(best orelse at, at);
            c.looks_due = null;
            for (c.outs.items) |o| {
                // From then on it may no longer keep others from beginning.
                if (c.requests_wait) if (o.began) |t| if (c.now -| t < promise) {
                    best = @min(best orelse t +| promise, t +| promise);
                };
                const body = c.bodyClock(o);
                if (o.look_every != 0) if (body) |at| {
                    c.looks_due = @min(c.looks_due orelse at, at);
                };
                for ([_]?u64{ c.clockOf(o), c.nextLook(o), body }) |k| if (k) |at| {
                    best = @min(best orelse at, at);
                };
            }
            switch (c.phase) {
                .announced, .lingering => {
                    const at = c.phase_since +| c.opts.goaway_grace;
                    best = @min(best orelse at, at);
                },
                .serving => if (c.idle_since) |t| {
                    const at = t +| c.opts.request_idle_timeout;
                    best = @min(best orelse at, at);
                },
                .final, .closing => {},
            }
            return if (best) |b| @max(b, c.now) else null;
        }

        // ── draining ────────────────────────────────────────────────────────

        fn enter(c: *Self, phase: Phase) void {
            c.phase = phase;
            c.phase_since = c.now;
        }

        fn beginDrain(c: *Self, q: *T) void {
            if (c.phase != .serving) return;
            c.session.shutdown(q, .announce);
            c.enter(.announced);
        }

        /// It has been without a request for too long. What came in this turn counts as one.
        fn overdue(c: *const Self) bool {
            const since = c.idle_since orelse return false;
            return c.now >= since +| c.opts.request_idle_timeout and c.outs.items.len == 0 and c.session.live() == 0;
        }

        fn drainStep(c: *Self, q: *T) bool {
            switch (c.phase) {
                .serving => {
                    c.gate.lock();
                    const asked_for = c.drain_asked or c.gate.closing;
                    c.gate.unlock();
                    if (!asked_for and !c.overdue()) if (!(c.opts.draining orelse return false).load(.monotonic)) return false;
                    c.beginDrain(q);
                },
                .announced => {
                    if (c.now < c.phase_since +| c.opts.goaway_grace) return false;
                    c.session.shutdown(q, .final);
                    c.enter(.final);
                },
                .final => {
                    c.gate.lock();
                    _ = c.sweep();
                    c.gate.unlock();
                    if (c.outs.items.len != 0 or c.session.live() != 0) return false;
                    c.enter(.lingering);
                },
                .lingering => {
                    if (c.now < c.phase_since +| c.opts.goaway_grace) return false;
                    c.session.close(q, code.no_error);
                    c.enter(.closing);
                },
                .closing => return false,
            }
            return true;
        }

        // ── the end ─────────────────────────────────────────────────────────

        /// Nobody drives the connection any more: every wait of a handler ends, every step fails.
        fn leave(c: *Self) void {
            c.left = true;
            c.gate.gone.store(true, .release);
            for (c.outs.items) |o| c.lose(o);
            c.gate.lock();
            c.gate.announce();
            c.gate.unlock();
            c.tellDetached();
        }

        // ── detached responses ──────────────────────────────────────────────

        fn tellDetached(c: *Self) void {
            const hook = c.opts.on_detached orelse return;
            // Most turns find no detached stream at all: one taking of the gate says so, where each stream took it.
            c.gate.lock();
            const any = for (c.outs.items) |o| {
                if (o.detached and !o.told_gone) break true;
            } else false;
            c.gate.unlock();
            if (!any) return;
            for (c.outs.items) |o| {
                if (o.told_gone) continue;
                c.gate.lock();
                const open = o.detached;
                const alive = !o.ended and !o.fin;
                const fits = open and alive and o.wanted != 0 and o.wanted <= c.pushRoom(o);
                if (fits) o.wanted = 0;
                c.gate.unlock();
                if (!open) continue;
                if (!o.told_open) {
                    o.told_open = true;
                    hook(c.opts.on_detached_ctx, c.handle(), .{ .open = o.id });
                }
                if (!alive) {
                    o.told_gone = true;
                    hook(c.opts.on_detached_ctx, c.handle(), .{ .gone = o.id });
                } else if (fits) hook(c.opts.on_detached_ctx, c.handle(), .{ .room = o.id });
            }
        }

        fn handle(c: *Self) mux.Detached {
            return .{ .ptr = c, .vtable = &detached_table };
        }

        const detached_table: mux.Detached.VTable = .{
            .count = detachedCount,
            .takeClosed = detachedClosed,
            .writable = detachedRoom,
            .push = detachedPush,
            .close = detachedClose,
            .flush = detachedFlush,
        };

        fn of(ptr: *anyopaque) *Self {
            return @ptrCast(@alignCast(ptr));
        }

        /// With the gate held.
        fn openDetached(c: *Self, id: u62) ?*Out {
            const o = c.find(id) orelse return null;
            return if (o.detached and !o.ended and !o.fin) o else null;
        }

        fn detachedCount(ptr: *anyopaque) usize {
            const c = of(ptr);
            c.gate.lock();
            defer c.gate.unlock();
            var n: usize = 0;
            for (c.outs.items) |o| n += @intFromBool(o.detached and !o.ended and !o.fin);
            return n;
        }

        /// `DetachedEvent.gone` says it.
        fn detachedClosed(_: *anyopaque) ?u62 {
            return null;
        }

        fn detachedRoom(ptr: *anyopaque, id: u62) usize {
            const c = of(ptr);
            c.gate.lock();
            defer c.gate.unlock();
            return c.pushRoom(c.openDetached(id) orelse return 0);
        }

        fn detachedPush(ptr: *anyopaque, id: u62, bytes: []const u8) mux.Detached.PushError!void {
            const c = of(ptr);
            c.gate.lock();
            defer c.gate.unlock();
            const o = c.openDetached(id) orelse return error.StreamGone;
            // What there can never be room for: waiting would not help.
            const cap: usize = @max(1, c.opts.max_staged_stream);
            if (bytes.len > c.opts.max_staged_stream or bytes.len > @min(cap, @max(@as(usize, c.opts.max_staged), @min(cap, min_share)))) return error.Overloaded;
            if (bytes.len > c.pushRoom(o)) {
                o.wanted = std.math.lossyCast(u32, bytes.len);
                return error.WouldBlock;
            }
            c.stage(o, bytes) catch return error.Overloaded;
            if (bytes.len >= o.wanted) o.wanted = 0;
        }

        fn detachedClose(ptr: *anyopaque, id: u62) void {
            const c = of(ptr);
            c.gate.lock();
            defer c.gate.unlock();
            const o = c.openDetached(id) orelse return;
            o.fin = true;
            o.dirty = true;
            c.mark();
        }

        fn detachedFlush(ptr: *anyopaque) error{Closed}!void {
            const c = of(ptr);
            c.gate.lock();
            defer c.gate.unlock();
            if (c.gate.gone.load(.acquire)) return error.Closed;
            for (c.outs.items) |o| if (o.dirty) return c.mark();
        }

        // ── what `http.mux` calls, on the tasks of handlers, with the gate held ─────

        /// Behind what is staged already. Marks the record, not the owner.
        fn stage(c: *Self, o: *Out, bytes: []const u8) error{OutOfMemory}!void {
            // What is pushed to a response left open is mostly small.
            try o.staged.append(c.gpa, bytes, if (o.detached) 256 else first_block);
            o.held += bytes.len;
            c.staged_total += bytes.len;
            o.dirty = true;
        }

        /// Null: the head, in one piece behind what is staged.
        fn stageFields(c: *Self, o: *Out, list: ?*std.ArrayList(u8), fields: []const hpack.Field) error{OutOfMemory}!void {
            var size: usize = 0;
            var count: usize = 0;
            for (fields) |f| {
                if (unwelcome(f)) continue;
                size += 8 + f.name.len + f.value.len;
                count += 1;
            }
            if (count > max_head_fields) return error.OutOfMemory;
            var head: std.ArrayList(u8) = .empty;
            if (list) |l| try wipe.ensureUnused(c.gpa, l, size) else head = .initBuffer(try o.staged.addOne(c.gpa, size, first_block));
            for (fields) |f| if (!unwelcome(f)) pack(list orelse &head, f.name, f.value, f.sensitive);
            o.held += size;
            c.staged_total += size;
            o.dirty = true;
        }

        pub fn sendFields(c: *Self, id: StreamId, fields: []const hpack.Field, last: bool) mux.Sent {
            if (c.gate.gone.load(.acquire)) return .closed;
            const o = c.find(id) orelse return .gone;
            if (o.ended or o.fin) return .gone;
            const head = !o.has_head;
            c.stageFields(o, if (head) null else &o.tail, fields) catch {
                c.fail(o, code.internal_error);
                return .gone;
            };
            if (head) {
                o.has_head = true;
                o.head_len = o.staged.len;
            }
            o.fin = last;
            c.mark();
            return .ok;
        }

        pub fn sendInterim(c: *Self, id: StreamId, fields: []const hpack.Field) mux.Sent {
            if (c.gate.gone.load(.acquire)) return .closed;
            const o = c.find(id) orelse return .gone;
            if (o.ended) return .gone;
            c.stageFields(o, &o.interim, fields) catch {
                c.fail(o, code.internal_error);
                return .gone;
            };
            c.mark();
            return .ok;
        }

        pub fn sendData(c: *Self, id: StreamId, bytes: []const u8, last: bool) mux.Taken {
            if (c.gate.gone.load(.acquire)) return .closed;
            const o = c.find(id) orelse return .gone;
            if (o.ended or o.fin) return .gone;
            const n = @min(bytes.len, c.room(o));
            if (n == 0) {
                o.room_wanted = true;
                return .none;
            }
            c.stage(o, bytes[0..n]) catch {
                c.fail(o, code.internal_error);
                return .gone;
            };
            if (last and n == bytes.len) o.fin = true;
            c.mark();
            return .{ .some = n };
        }

        pub fn sendEnd(c: *Self, id: StreamId) mux.Sent {
            if (c.gate.gone.load(.acquire)) return .closed;
            const o = c.find(id) orelse return .gone;
            if (o.ended or o.fin) return .gone;
            o.fin = true;
            o.dirty = true;
            c.mark();
            return .ok;
        }

        pub fn sendAnswer(c: *Self, id: StreamId, fields: []const hpack.Field, text: []const u8) mux.Disposition {
            const o = c.find(id) orelse return .keep;
            if (o.has_head) return c.abort(id, .internal);
            if (c.sendFields(id, fields, text.len == 0) != .ok or text.len == 0) return .keep;
            c.stage(o, text) catch {
                c.fail(o, code.internal_error);
                return .keep;
            };
            o.fin = true;
            return .keep;
        }

        /// The owner is to give the stream up.
        fn fail(c: *Self, o: *Out, why: u62) void {
            if (o.ended) return;
            c.end(o);
            o.why = why;
            o.dirty = true;
            c.mark();
        }

        pub fn abort(c: *Self, id: StreamId, why: mux.Abort) mux.Disposition {
            const o = c.find(id) orelse return .keep;
            // A whole response has nothing to give up; the request may still arrive.
            if (o.fin) {
                c.stopReading(id);
                return .keep;
            }
            c.fail(o, switch (why) {
                .malformed => code.message_error,
                .internal => code.internal_error,
                .canceled => code.request_cancelled,
            });
            return .keep;
        }

        pub fn stopReading(c: *Self, id: StreamId) void {
            const o = c.find(id) orelse return;
            if (o.ended) return;
            o.stop = true;
            o.dirty = true;
            c.mark();
        }

        /// Its octets lie within `Options.max_unread_stream`, as those of every body that is read.
        pub fn tunnelOpened(c: *Self, _: StreamId) void {
            c.mark();
        }

        pub fn overCap(c: *Self, id: StreamId) mux.Disposition {
            c.stopReading(id);
            return .keep;
        }

        pub fn credit(c: *Self, id: StreamId, n: usize) void {
            const job = c.jobs.getPtr(id) orelse return;
            const off = @min(n, job.owed);
            job.owed -= off;
            c.unread_total -= off;
            if (c.find(id)) |o| o.reads +%= 1;
            if (c.reads_wait and job.owed <= c.opts.max_unread_stream / 2) c.readOn();
        }

        pub fn released(c: *Self, n: usize) void {
            c.retired = true;
            c.unread_total -= n;
            if (c.reads_wait and n != 0) c.readOn();
        }

        /// `body_rate` needs to know when a handler waits.
        pub fn wantsWaits(c: *const Self) bool {
            return c.rated;
        }

        pub fn starves(_: *Self) void {}

        pub fn awaitsBody(c: *Self, id: StreamId, begins: bool) void {
            const o = c.find(id) orelse return;
            o.awaits = begins;
            const job = c.jobs.getPtr(id) orelse return;
            // A body without a rate has no looks, and its clock, if it has one, runs by what arrives.
            if (!begins or o.look_at != null or job.complete or o.look_every == 0) return;
            // `rest` comes back at once while `roused`, and only `lookAtBodies` clears it, which runs with a rate.
            std.debug.assert(c.rated);
            c.roused = true;
            c.mark();
        }

        fn readOn(c: *Self) void {
            c.reads_wait = false;
            c.mark();
        }

        pub fn refuse(c: *Self, id: StreamId) void {
            if (c.find(id)) |o| c.fail(o, code.request_rejected);
            Core.removeJob(c, id);
        }

        /// The handler's `.close`, which comes behind it, sets `gate.closing`: that begins the drain.
        pub fn goAway(_: *Self) void {}

        pub fn wakeOwner(c: *Self) void {
            c.mark();
        }

        pub fn countRequest(c: *Self) void {
            _ = c.served.fetchAdd(1, .monotonic);
            // On the handler's thread, with the gate held, before it allocates.
            if (c.opts.soon) |x| x.runs();
        }

        pub fn publishIdle(c: *Self) void {
            if (c.attentive) c.mark();
        }

        pub fn server(_: *Self) ?*http.Server {
            return null;
        }

        pub fn canDetach(c: *const Self) bool {
            return c.opts.on_detached != null;
        }

        pub fn detach(c: *Self, id: StreamId, _: mux.Rest) bool {
            const o = c.find(id) orelse return false;
            if (o.ended or o.fin) return false;
            o.detached = true;
            c.mark();
            return true;
        }
    };
}

// ── fields ──────────────────────────────────────────────────────────────────

const sensitive_bit = 1 << 31;

/// A field at the end of `list`, which has room for it: two lengths, the name, the value.
fn pack(list: *std.ArrayList(u8), name: []const u8, value: []const u8, sensitive: bool) void {
    const flag: u32 = if (sensitive) sensitive_bit else 0;
    std.mem.writeInt(u32, list.addManyAsArrayAssumeCapacity(4), @as(u32, @intCast(name.len)) | flag, .little);
    std.mem.writeInt(u32, list.addManyAsArrayAssumeCapacity(4), @intCast(value.len), .little);
    list.appendSliceAssumeCapacity(name);
    list.appendSliceAssumeCapacity(value);
}

/// The fields `pack` wrote into `bytes`, which they point into.
fn unpack(bytes: []const u8, out: *[max_head_fields]qpack.Field) []const qpack.Field {
    var at: usize = 0;
    var n: usize = 0;
    while (at < bytes.len) : (n += 1) {
        const first = std.mem.readInt(u32, bytes[at..][0..4], .little);
        const name_len = first & ~@as(u32, sensitive_bit);
        const value_len = std.mem.readInt(u32, bytes[at + 4 ..][0..4], .little);
        const name = bytes[at + 8 ..][0..name_len];
        const value = bytes[at + 8 + name_len ..][0..value_len];
        out[n] = .{ .name = name, .value = value, .sensitive = first & sensitive_bit != 0 };
        at += 8 + name.len + value.len;
    }
    return out[0..n];
}

/// Between two looks at a body that has `timeout` nanoseconds to bring `rate` octets a second; 0 without a rate or
/// without a clock, when nobody looks.
fn lookEvery(timeout: u64, rate: u32) u64 {
    if (rate == 0 or timeout == 0) return 0;
    return std.math.divCeil(u64, timeout, looks_a_window) catch unreachable;
}

/// `octets` in `time` nanoseconds are fewer than `rate` a second.
fn tooLittle(octets: u64, rate: u32, time: u64) bool {
    return @as(u128, octets) * second < @as(u128, rate) * time;
}

/// Octets of the first of the heads in `bytes`: up to the next `:status`.
fn firstHead(bytes: []const u8) usize {
    var at: usize = 0;
    while (at < bytes.len) {
        const name_len = std.mem.readInt(u32, bytes[at..][0..4], .little) & ~@as(u32, sensitive_bit);
        if (at != 0 and bytes[at + 8] == ':') break;
        at += 8 + name_len + std.mem.readInt(u32, bytes[at + 4 ..][0..4], .little);
    }
    return at;
}

/// Belongs to requests (RFC 9114 section 4.2).
fn unwelcome(f: hpack.Field) bool {
    return std.mem.eql(u8, f.name, "te");
}

/// RFC 9110 section 9.2.1, RFC 10008 section 2.
fn isSafe(fields: []const hpack.Field) bool {
    for (fields) |f| {
        if (std.mem.eql(u8, f.name, ":method")) return switch (http.Method.fromToken(f.value)) {
            .get, .head, .options, .trace, .query => true,
            .post, .put, .delete, .patch, .connect, .other => false,
        };
    }
    return false;
}

/// The two header codecs decode into the same thing under two names.
fn toHpack(list: qpack.HeaderList) hpack.HeaderList {
    comptime {
        sameLayout(qpack.Field, hpack.Field);
        sameLayout(qpack.HeaderList, hpack.HeaderList);
    }
    // Without storage every string is empty, and `hpack` would free them one by one.
    std.debug.assert(list.storage.len != 0 or list.fields.len == 0);
    return .{ .fields = @ptrCast(list.fields), .storage = list.storage };
}

fn sameLayout(comptime A: type, comptime B: type) void {
    const a = @typeInfo(A).@"struct".field_names;
    const b = @typeInfo(B).@"struct".field_names;
    var same = a.len == b.len and @sizeOf(A) == @sizeOf(B) and @alignOf(A) == @alignOf(B);
    for (a) |n| same = same and @hasField(B, n) and @offsetOf(A, n) == @offsetOf(B, n) and @sizeOf(@FieldType(A, n)) == @sizeOf(@FieldType(B, n));
    if (!same) @compileError(@typeName(A) ++ " and " ++ @typeName(B) ++ " differ in memory");
}

test "an id in use gets no second record" {
    const T = @import("server_harness.zig").both[0];
    const nothing = struct {
        fn handler(_: *http.Server.Request, _: *http.Server.ResponseWriter) anyerror!void {}
        fn spawn(_: ?*anyopaque, _: mux.Task) bool {
            return false;
        }
    };
    var c: ServerConnection(T) = undefined;
    try c.init(std.testing.allocator, .{ .handler = nothing.handler, .dispatcher = .{ .spawn = nothing.spawn } });
    defer c.deinit();
    for ([_]u62{ 4, 0, 8 }) |id| try std.testing.expect(c.add(id) != null);
    for ([_]u62{ 0, 4, 8 }) |id| try std.testing.expectEqual(null, c.add(id));
    for ([_]u62{ 0, 4, 8 }, c.outs.items) |id, o| try std.testing.expectEqual(id, o.id);
}

test "fields survive the staging form" {
    const gpa = std.testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    const given = [_]hpack.Field{
        .{ .name = ":status", .value = "200" },
        .{ .name = "set-cookie", .value = "a=b", .sensitive = true },
        .{ .name = "empty", .value = "" },
    };
    try list.ensureUnusedCapacity(gpa, 100);
    for (given) |f| pack(&list, f.name, f.value, f.sensitive);
    var out: [max_head_fields]qpack.Field = undefined;
    const got = unpack(list.items, &out);
    try std.testing.expectEqual(given.len, got.len);
    for (given, got) |a, b| {
        try std.testing.expectEqualStrings(a.name, b.name);
        try std.testing.expectEqualStrings(a.value, b.value);
        try std.testing.expectEqual(a.sensitive, b.sensitive);
    }
}

test "what is laid aside for handlers that hold nothing yet is given back, however each of them goes" {
    var all: std.atomic.Value(usize) = .init(7);
    var x: Soon = .{ .all = &all };
    // Nobody takes the second.
    x.handOver(100);
    x.handOver(300);
    x.takeBack(300);
    try std.testing.expectEqual(@as(usize, 107), all.load(.monotonic));
    x.handOver(300);
    // One of two has a thread: what it takes comes off its own half, not off the one that waits.
    x.runs();
    x.take(1000);
    try std.testing.expectEqual(@as(usize, 207), all.load(.monotonic));
    x.runs();
    x.ends();
    x.ends();
    try std.testing.expectEqual(@as(usize, 7), all.load(.monotonic));
    // Two run, and the first that ends leaves the other what was laid aside for it.
    x.handOver(100);
    x.handOver(300);
    x.runs();
    x.runs();
    x.ends();
    try std.testing.expectEqual(@as(usize, 207), all.load(.monotonic));
    x.ends();
    try std.testing.expectEqual(@as(usize, 7), all.load(.monotonic));
}
