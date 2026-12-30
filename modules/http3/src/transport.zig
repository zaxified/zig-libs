// SPDX-License-Identifier: MIT

//! The contract between HTTP/3 and "a QUIC connection". What runs HTTP/3 is generic over a type `T`
//! that `assertTransport` accepts; whose code moves the octets, where and when is none of its
//! business. A transport declares `pub const caps: Caps` and these functions, with exactly these types
//! (`self` is `*T` or `*const T`; functions, not constants that point to one):
//!
//! ```
//! event(*T) ?Event
//! acceptStream(*T, Dir) AcceptError!?StreamId
//! openStream(*T, Dir) OpenError!StreamId
//! peek(*T, StreamId) ReadError!Readable
//! consume(*T, StreamId, usize) void
//! write(*T, StreamId, []const u8) WriteError!usize
//! writeBorrowed(*T, StreamId, []const u8, Release) WriteError!usize   // only with caps.borrowed_write
//! finish(*T, StreamId) FinishError!void
//! reset(*T, StreamId, u62) void
//! stopSending(*T, StreamId, u62) void
//! setPriority(*T, StreamId, Priority) void
//! close(*T, u62, []const u8) void
//! alpn(*const T) []const u8
//! peer(*const T) ?Address
//! earlyData(*const T) bool
//! keepAlive(*T, bool) void
//! sendDatagram(*T, []const u8) DatagramError!void                     // only with caps.datagrams
//! maxDatagramPayload(*const T) ?usize                                 // only with caps.datagrams
//! peekDatagram(*const T) ?[]const u8                                  // only with caps.datagrams
//! consumeDatagram(*T) void                                            // only with caps.datagrams
//! sendProgress(*const T, StreamId) ?SendProgress                      // only with caps.send_progress
//! ```
//!
//! **Who calls.** One owner; no second thread, and not from inside a `Release`. Nothing blocks. After
//! any other call, and before it waits for anything, the owner calls `event` until it gives null:
//! that is also what makes a transport that had stopped reading go on. Where the transport is given
//! input from outside, `event` is the first thing called after it. So `event` has the last word: a
//! loop that takes octets between the events (`Session.next` does, and may report nothing) ends only
//! when `event` gives null right after the last of them, or it sleeps on input that is there.
//!
//! **Events.**
//! - `stream_opened` comes before any other event of the stream. Take the streams with `acceptStream`
//!   until null: ids of one direction come in increasing order without gaps. On `OutOfMemory` the
//!   stream stays, no `stream_opened` repeats it, and its own events come all the same: ignore those
//!   of a stream not yet accepted, call `acceptStream` again in every turn, and look at what the
//!   stream has when it is there.
//! - `readable` is an edge: octets or the FIN arrived since. One event may stand for many arrivals,
//!   and there may be nothing left to read. It does not come again for octets left unread.
//! - `writable` follows a short `write`, `streams_available` an `error.StreamLimit`. Both may be
//!   spurious. Another try before them is no mistake, only of little use.
//! - `stream_reset` ends reading; octets not yet consumed are gone.
//! - `stop_sending`: the peer wants no more. The transport has already reset the sending side.
//! - The sending side of a finished stream ends with exactly one of `stream_done`, `stop_sending` or
//!   our own `reset`. `stream_done` says the peer's transport has everything, not that the peer's
//!   application read it: a `close` after it takes nothing from the peer. Nothing says so of a stream
//!   that never ends or of a reset.
//! - Events of different streams come in any order. A call may notice a reset, a stop or a close
//!   before its event was taken.
//! - `early_data_rejected`: every stream so far is gone and stream ids count from the start again.
//! - `closed` comes once and is the last event. `readable` for octets the transport has comes before
//!   it; other events may be lost. Lack of memory inside `event` is `closed` too.
//!
//! **After `closed`** reading goes on, everything else answers as for a gone stream: `peek` and
//! `consume` give what had arrived, so that an answer that came whole together with the close is not
//! lost. An empty `peek` without `fin` then means that the rest never comes. After the session's own
//! `close` this does not hold: the streams are gone at once, and the next and last event is
//! `closed.local`. A `close` that comes only after `closed` says that nothing more will be read: no event
//! follows, the peer hears nothing of it, and what the streams still hold may be freed at once.
//!
//! **Each function**, and what it does on a stream that is gone or was never there:
//! - `openStream`: `Closed` after a close. `StreamLimit` also until the peer's limits are known, which
//!   without early data is when the handshake completes: a session opens its first streams when it
//!   can, not once at the start. The peer learns of the stream with the first octet, the FIN, a reset
//!   or a `stopSending`, not before.
//! - `peek`: `UnknownStream`. Contiguous octets, any number from 1 up when there are some; `fin` only
//!   with the last of them. They are valid until the next call, and may be an argument of that call
//!   if it is `write`; never of `writeBorrowed`, which would keep them.
//!   After a reset `Reset` or `UnknownStream`; after the FIN was consumed empty with `fin`, or
//!   `UnknownStream`.
//! - `consume`: ignored. At most what the last `peek` of this stream gave, and with no `event` or
//!   arrival in between: a FIN that came meanwhile could be consumed unseen. The FIN is consumed too,
//!   if need be with 0 octets: until then the stream lives and holds a place under the peer's limit.
//!   0 octets only after a `peek` that showed `fin`.
//! - `write`: `UnknownStream`. Copies and says how much, 0 to all of it; a short write is followed by
//!   `writable`. `OutOfMemory`: nothing was taken and no event follows.
//! - `writeBorrowed`: for octets that exist anyway (a cache, a mapped file). It takes all of them,
//!   whether the peer reads or not: no back-pressure, no `writable`. The caller bounds what it has
//!   lent. The octets stay with it, unchanged, until `Release` is called, once for each call that
//!   took any, at the latest when the transport is destroyed. Errors as `write`.
//! - `finish`: `UnknownStream`. Never short. A second one does nothing; after `reset` it is `Finished`.
//! - `reset`, `stopSending`: ignored. That direction is over for the caller at once. A `stream_done` or
//!   `stop_sending` that was on its way may still come after `reset`; no `readable` or `stream_reset`
//!   comes after `stopSending`.
//! - `setPriority`: ignored; does nothing at all without `caps.priorities`.
//! - `close`: a second one is ignored. What was written and is not `stream_done` may be lost.
//! - `alpn`: empty until known, then the same for good. `peer`: null until known; it may change.
//! - `earlyData`: "the peer's handshake is unfinished NOW and early data is in use". Ask it when a
//!   request head is taken (RFC 8470 section 3). It goes from true to false once and never back.
//! - `keepAlive`: true: streams are open on which both sides may be silent for long, so a peer that is
//!   still there must not count as `lost` for its silence; the transport asks it for a sign of life in
//!   time. One that is gone is `lost` as ever. False: back to what it did before. A hint; a transport that has
//!   no such limit does nothing.
//!
//! **Datagrams** (RFC 9221), with `caps.datagrams`: unreliable, not ordered with streams or each other, and
//! announced by no event: after input the owner asks, a session in `next`.
//! - `sendDatagram`: copies, sends once or not at all. `Unsupported`: the peer takes none, or has not said yet.
//!   `QueueFull`: try again after input, or drop it, which is as good.
//! - `maxDatagramPayload`: the most `sendDatagram` takes now, a hint; null when none can be sent.
//! - `peekDatagram`: the oldest not consumed, valid until the next call; null when there is none. What came before a
//!   close is given after it. `consumeDatagram` takes it.
//!
//! **Who holds an answer up**, with `caps.send_progress`. `sendProgress` says how much of what was written to a stream the
//! peer has, and which of two things the rest waits for. `waits`: for its turn (streams of a higher priority, the
//! congestion window, the credit of the connection). Then the stream says nothing about the peer, `acked_all` does.
//! Otherwise for the peer: it has not acknowledged what it was sent, or gives this stream no credit for more, and the
//! stream is judged by itself. Null for a stream that is gone or was reset. Nothing changes by asking.
//!
//! **A stream id is dead** once reading ended (FIN consumed, `stream_reset` taken, `stopSending`) and
//! writing ended (`stream_done` or `stop_sending` taken, `reset`). Calls on it are harmless.
//!
//! From `quic` this file takes plain values only (ids, side, direction, address), so an adapter to
//! another implementation compiles none of that module's engine.

const quic = @import("quic");

pub const StreamId = quic.StreamId;
pub const Side = quic.Side;
pub const Dir = quic.Dir;
pub const Address = quic.Address;

/// What a transport can do beyond the least, and what a session does where it cannot.
pub const Caps = struct {
    /// `writeBorrowed` exists. False: `write`, which copies.
    borrowed_write: bool,
    /// `setPriority` has an effect. False: the session orders its own writes; it can order nothing
    /// that the transport already took.
    priorities: bool,
    /// Unread octets of one stream do not hold up the others, up to the transport's window for the
    /// whole connection, which a session cannot see. False: a stream nobody reads stops reading for
    /// all of them, events included, a cancel of that very stream and a close too.
    ///
    /// The cap makes a standstill rarer, not impossible. Whatever it says:
    /// - While a session waits for something that comes through this connection (a control stream,
    ///   another stream, and also `writable`), it takes what is here into bounded memory of its own.
    ///   At the bound the cap decides. True: it stops taking and leaves the rest, the peer is slowed
    ///   down for that stream, and the clock below decides. False: the rest would stop everything, so
    ///   the session gives the stream up (`stopSending`).
    /// - A reader that is only slow may leave its octets here, everything waits for it. But slow and
    ///   stuck look the same, and nothing reports it: the session bounds, by a clock of its own, how
    ///   long octets stay unread without any being taken, and then calls `stopSending`.
    per_stream_backpressure: bool,
    /// Error codes of 62 bits pass both ways. False: 32 bits. The transport maps what the session
    /// gives it with `fitCode`; a received code that did not fit may read as any other, so a session
    /// uses codes for its choice of answer and never relies on them.
    wide_error_codes: bool,
    /// The four functions for datagrams exist. False, the default: a session neither offers nor sends HTTP
    /// datagrams over it.
    datagrams: bool = false,
    /// `sendProgress` exists. False, the default: what the transport took counts as taken by the peer, and no answer
    /// that is held up by another one of the same peer can be told from one the peer does not take.
    send_progress: bool = false,
};

/// RFC 9218. A hint.
pub const Priority = @import("http").priority.Priority;

pub const Readable = struct {
    bytes: []const u8,
    /// The stream ends behind them.
    fin: bool,
};

/// Called when the transport no longer needs the octets of one `writeBorrowed`. It must not call the
/// transport.
pub const Release = struct {
    ctx: ?*anyopaque = null,
    func: ?*const fn (ctx: ?*anyopaque, bytes: []const u8) void = null,
};

/// See "Who holds an answer up". Every number but `turns` only grows while the stream lives.
pub const SendProgress = struct {
    /// Octets written, the FIN counting as one, and how many of them the peer acknowledged, from the first one on
    /// without a gap.
    given: u64,
    acked: u64,
    /// Octets the peer acknowledged on all streams of the connection.
    acked_all: u64,
    /// Octets sent on all streams of the connection that are not acknowledged, without those of streams that were reset. A
    /// transport that leaves it 0 has no client closed for its silence (`server.Options.write_timeout`), only its answers reset.
    out_all: u64 = 0,
    /// Octets of the stream could go by the credit the peer gave this stream, and wait for their turn.
    waits: bool,
    /// Counts, and wraps: how often none was left that could go, and how often lost ones went again. The same number
    /// at two looks that both say `waits`: in between it was not for the peer to act on this stream.
    turns: u32,
};

pub const StreamCode = struct { id: StreamId, code: u62 };

pub const Event = union(enum) {
    stream_opened: Dir,
    streams_available: Dir,
    readable: StreamId,
    writable: StreamId,
    stream_done: StreamId,
    stream_reset: StreamCode,
    stop_sending: StreamCode,
    early_data_rejected,
    closed: Closed,
};

/// Only `local` and `application` are an orderly end. After any other one a session does not know
/// what became of the requests that had no answer.
pub const Closed = union(enum) {
    /// Our `close`.
    local,
    /// The peer's application closed with this code.
    application: u62,
    /// A transport error, found by either side (RFC 9000 section 20.1).
    transport: u62,
    /// Nothing was heard of the peer any more, or it no longer knows the connection.
    lost,
    /// Nothing was ever heard of the peer, and the network said that its address cannot be reached. Only of a
    /// connection we began.
    refused,
    /// The transport does not say.
    unknown,
};

pub const AcceptError = error{OutOfMemory};
pub const OpenError = error{ StreamLimit, OutOfMemory, Closed };
pub const ReadError = error{ UnknownStream, Reset };
/// `Finished`: after our `finish` or `reset`. `Stopped`: the peer asked for it.
pub const WriteError = error{ UnknownStream, Finished, Stopped, OutOfMemory };
pub const FinishError = error{ UnknownStream, Finished, Stopped };
pub const DatagramError = error{ Closed, Unsupported, TooLarge, QueueFull, OutOfMemory };

/// H3_NO_ERROR.
const no_error: u62 = 0x100;

/// The code a transport sends for `code`. HTTP/3's own codes fit in 32 bits; only a reserved one
/// ("greased") can be larger, and a receiver takes an unknown code for H3_NO_ERROR (RFC 9114
/// section 8.1), so that is what it becomes.
pub fn fitCode(caps: Caps, code: u62) u62 {
    return if (caps.wide_error_codes or code <= 0xffff_ffff) code else no_error;
}

const Need = struct { name: [:0]const u8, args: []const type = &.{}, result: type };

const required = [_]Need{
    .{ .name = "event", .result = ?Event },
    .{ .name = "acceptStream", .args = &.{Dir}, .result = AcceptError!?StreamId },
    .{ .name = "openStream", .args = &.{Dir}, .result = OpenError!StreamId },
    .{ .name = "peek", .args = &.{StreamId}, .result = ReadError!Readable },
    .{ .name = "consume", .args = &.{ StreamId, usize }, .result = void },
    .{ .name = "write", .args = &.{ StreamId, []const u8 }, .result = WriteError!usize },
    .{ .name = "finish", .args = &.{StreamId}, .result = FinishError!void },
    .{ .name = "reset", .args = &.{ StreamId, u62 }, .result = void },
    .{ .name = "stopSending", .args = &.{ StreamId, u62 }, .result = void },
    .{ .name = "setPriority", .args = &.{ StreamId, Priority }, .result = void },
    .{ .name = "close", .args = &.{ u62, []const u8 }, .result = void },
    .{ .name = "alpn", .result = []const u8 },
    .{ .name = "peer", .result = ?Address },
    .{ .name = "earlyData", .result = bool },
    .{ .name = "keepAlive", .args = &.{bool}, .result = void },
};
const borrowed: Need = .{ .name = "writeBorrowed", .args = &.{ StreamId, []const u8, Release }, .result = WriteError!usize };
const send_progress: Need = .{ .name = "sendProgress", .args = &.{StreamId}, .result = ?SendProgress };
const datagram_functions = [_]Need{
    .{ .name = "sendDatagram", .args = &.{[]const u8}, .result = DatagramError!void },
    .{ .name = "maxDatagramPayload", .result = ?usize },
    .{ .name = "peekDatagram", .result = ?[]const u8 },
    .{ .name = "consumeDatagram", .result = void },
};

/// A compile error that names what is missing or wrong, unless `T` meets the contract.
pub fn assertTransport(comptime T: type) void {
    comptime if (contractError(T)) |message| @compileError(message);
}

/// What `assertTransport` would say about `T`, or null.
pub fn contractError(comptime T: type) ?[]const u8 {
    comptime {
        const name = @typeName(T);
        if (@typeInfo(T) != .@"struct") return name ++ " is not a struct";
        if (!@hasDecl(T, "caps")) return name ++ " has no `pub const caps: Caps`";
        if (@TypeOf(T.caps) != Caps) return name ++ ".caps is not a `Caps`";
        for (required) |need| if (functionError(T, need)) |message| return message;
        if (T.caps.borrowed_write) if (functionError(T, borrowed)) |message| return message;
        if (T.caps.send_progress) if (functionError(T, send_progress)) |message| return message;
        if (T.caps.datagrams) for (datagram_functions) |need| if (functionError(T, need)) |message| return message;
        return null;
    }
}

fn functionError(comptime T: type, comptime need: Need) ?[]const u8 {
    comptime {
        const name = @typeName(T) ++ "." ++ need.name;
        if (!@hasDecl(T, need.name)) return "no `pub fn` " ++ name;
        const info = switch (@typeInfo(@TypeOf(@field(T, need.name)))) {
            .@"fn" => |f| f,
            else => return name ++ " is not a function",
        };
        if (info.param_types.len != need.args.len + 1)
            return name ++ " does not take self and " ++ digit(need.args.len) ++ " arguments";
        const self = info.param_types[0];
        if (self != *T and self != *const T) return name ++ " does not take a pointer to its own type first";
        for (need.args, info.param_types[1..], 1..) |want, have, i| {
            if (have != want) return name ++ ": argument " ++ digit(i) ++ " is not `" ++ @typeName(want) ++ "`";
        }
        if (info.return_type != need.result) return name ++ " does not return `" ++ @typeName(need.result) ++ "`";
        return null;
    }
}

fn digit(comptime n: usize) []const u8 {
    return &.{'0' + n};
}
