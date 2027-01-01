// SPDX-License-Identifier: MIT

//! h2 client engine (Phase 3.2): drives `h2.Connection` in **client** role
//! over a byte transport (`std.Io.Reader`/`std.Io.Writer` — socket-free, so
//! tests run from fixed buffers). `Client.connectH2c` binds it to a TCP
//! stream for cleartext HTTP/2 via **prior knowledge** (RFC 9113 §3.3 —
//! the client just opens with the connection preface). For h2-over-TLS the
//! seam is `Session.init` itself (Phase 3.3, bring-your-own-TLS): do the
//! TLS handshake with your own library offering `http.alpn_offer`, and
//! when the negotiated ALPN protocol is "h2" (`http.protocolFromAlpn`,
//! RFC 7301; over TLS h2 is selected only via ALPN, RFC 9113 §3.3) hand
//! the TLS connection's plaintext reader/writer to `Session.init` — or use
//! `Client.connectH2Over`, the convenience wrapper that also carries the
//! default `:authority`. The wire shape is identical to h2c from the
//! preface onward; remember `:scheme` should be "https" on requests over
//! TLS (`RequestOptions.scheme`, RFC 9113 §8.3.1).
//!
//! Model: one `Session` **multiplexes** any number of requests over one
//! connection. `request` opens a stream (§5.1.1: odd, monotonic ids) and
//! sends the §8.3 pseudo-header request form (`:method`/`:scheme`/`:path`/
//! `:authority` + lowercased regular headers, §8.2.1, with
//! connection-specific headers stripped, §8.2.2) plus an optional DATA body
//! under §5.2 flow control. Frames read back are demultiplexed by stream id
//! into per-stream response state, so many requests can be in flight before
//! `awaitResponse` collects each one — interleaved server frames land on
//! the right response regardless of order.
//!
//! ## Two surfaces, one engine
//!
//! `request` + `awaitResponse` is the **buffered** surface: an in-memory
//! request body goes out, a fully assembled `Response` comes back. It is
//! all most callers want and it is unchanged.
//!
//! Underneath it — and usable directly — is the **incremental** surface,
//! for the transfers a buffered call cannot express: a body you do not have
//! yet, a response you must process as it arrives, or both at once on one
//! stream (a long download, an upload of unknown length, an event stream
//! over h2, a bidirectional RPC):
//!
//!     const sid = try s.openStream(.post, "/rpc", .{ .authority = "h" });
//!     try s.sendData(sid, first_chunk, false);   // more may follow
//!     const head = try s.awaitHead(sid);         // status/headers, early
//!     try s.sendData(sid, last_chunk, true);     // END_STREAM: body done
//!     var buf: [4096]u8 = undefined;
//!     while (try s.readBody(sid, &buf)) |...| …  // 0 = body complete
//!     const tr = s.trailers(sid);                // distinct from the end
//!     s.release(sid);
//!
//! Both directions stay live throughout: every blocking call pumps the one
//! connection, so `sendData` waiting on a flow-control grant keeps folding
//! arriving response frames into the demux table, and `readBody` waiting on
//! DATA does not stop the upload from being resumable on the next call.
//! `awaitResponse` is written *on top of* this surface (open → await head →
//! drain → take trailers), so there is a single flow-control engine rather
//! than a buffered one and a streaming one that can drift apart.
//!
//! ## Flow control, in one line each
//!
//! Send: `sendData` blocks until every octet has been handed to the
//! transport, reading the connection for WINDOW_UPDATE grants when the
//! peer's window is shut; `sendDataPartial` is the one-shot variant that
//! never blocks and *returns the count it accepted*. Receive: window credit
//! is returned when the **caller consumes** bytes, never when they arrive —
//! see `readBody` for why that is the only defensible answer for a
//! streaming reader.
//!
//! Errors mirror §5.4 + §6.8, and peer bytes never panic (all typed via
//! `h2.Connection`): a connection-scoped violation answers GOAWAY with the
//! layer's §7 code and poisons the session (`error.ProtocolError`
//! thereafter); a server RST_STREAM fails only that request
//! (`error.StreamReset`, code in `Session.last_reset_code`) while other
//! streams continue; a server GOAWAY lets in-flight streams at or below
//! `last_stream_id` finish, fails those above it (`error.StreamRefused` —
//! safely retryable elsewhere, §6.8) and refuses new `request` calls
//! (`error.GoawayReceived`).
//!
//! Provenance: clean-room from RFC 9113 (client preface §3.4, streams
//! §5.1, flow control §5.2/§6.9, GOAWAY §6.8, HTTP semantics §8.1–§8.3)
//! and RFC 7301 (ALPN — consumed, not implemented); no HTTP/2 client
//! implementation source was consulted or copied.

const std = @import("std");
const builtin = @import("builtin");
const http = @import("root.zig");
const h1 = @import("h1.zig");
const h2 = @import("h2.zig");
const hpack = @import("hpack.zig");
const zeroize = @import("zeroize.zig").zeroize;
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// The `user-agent` field name, already lowercase for the wire (§8.2.1).
/// Written once so `Options.user_agent`'s emission and the "did the caller
/// already supply one?" test cannot name two different headers.
const ua_header = "user-agent";

/// Everything a `Session` call can fail with. Stream-scoped failures
/// (`StreamReset`, `StreamRefused`) leave the session usable; the rest of
/// the connection-scoped ones latch (`Session.broken`) and repeat.
pub const Error = error{
    /// Connection-scoped protocol violation (either side); a GOAWAY with
    /// the §7 code was sent and the session is dead.
    ProtocolError,
    /// The server reset this stream (RST_STREAM, §6.4); the code is in
    /// `Session.last_reset_code`. Other streams are unaffected.
    StreamReset,
    /// A server GOAWAY marked this stream unprocessed (§6.8) — it is safe
    /// to retry on a fresh connection. Other in-flight streams finish.
    StreamRefused,
    /// GOAWAY already received — no new streams may be started (§6.8).
    GoawayReceived,
    /// The stream id was never issued by `request`/`openStream` (or has
    /// already been collected/released).
    UnknownStream,
    /// The request body was already ended — END_STREAM has been sent on
    /// this stream, so no further `sendData` is possible. A caller bug,
    /// deliberately distinct from `StreamReset` (a peer action).
    SendClosed,
    /// Transport EOF/failure before the stream completed.
    ConnectionClosed,
    /// The response is missing a valid `:status` pseudo-header (§8.3.2), has a
    /// field HTTP cannot carry, or a body that is not as long as its
    /// `content-length` says (§8.1.1; the octets that came are read first).
    MalformedResponse,
    /// The request head cannot be sent as the fields it claims to be: a
    /// `:path` that is not a request-target (whitespace, a control byte, a
    /// byte >= 0x80), an `:authority` that is not a host, or a header whose
    /// name is not a token or whose value carries a CR/LF/NUL (§8.2.1). A
    /// peer MUST treat such a request as malformed, and a peer that instead
    /// re-serializes it into HTTP/1.1 would forward the injected line —
    /// so it is refused here, before anything is framed. Same rule as
    /// `Client.Error.InvalidHeader` on the h1 side.
    InvalidHeader,
    /// A buffered response body crossed `Options.max_response_body_bytes`;
    /// the stream was reset (CANCEL). Other streams are unaffected.
    BodyTooLarge,
    /// `Session.readBody` with an empty `buf` (0 means "body complete").
    EmptyBuffer,
    /// A shared session (`Session.share`): the calling task was canceled
    /// while it waited for the peer — on another task's read, or in its
    /// own when `Sync.read_canceled` says so. The session lives on.
    Canceled,
    /// A stream's own stall limit (`Session.setStallLimit`) ran out: nothing
    /// arrived on THAT stream for the limit. The stream is canceled (RST_STREAM
    /// CANCEL) and the session lives on for the others. A stream's deadline
    /// (`Session.setDeadline`) ends the same way.
    Timeout,
    WriteFailed,
    OutOfMemory,
};

pub const Options = struct {
    /// SETTINGS we advertise (§6.5). Push stays disabled by default; a
    /// promised stream is refused with RST_STREAM(REFUSED_STREAM) if it is
    /// enabled and the server pushes anyway.
    settings: h2.Settings = .{ .enable_push = false },
    /// DoS-hardening pass-throughs to `h2.Connection` (see its module doc).
    max_header_block: usize = 1 << 20,
    max_continuation_frames: u32 = 32,
    max_reset_streams: u32 = 100,
    max_unproductive_frames: u32 = 1024,
    /// Connection-wide default `user-agent` (§8.2.1 wants it lowercase on the
    /// wire, and that is what goes out). Applied to every request this session
    /// opens **unless** the request's own `headers` already carry a
    /// `user-agent` (matched case-insensitively, since a caller may well have
    /// typed `User-Agent`) — the same per-request-wins precedence the HTTP/1
    /// writer uses. `null` (the default) sends none at all, which is what this
    /// engine has always done; `Client.connectH2c` fills it in from
    /// `Client.Options.user_agent` so a client-wide setting reaches h2 exactly
    /// as it reaches h1. The slice is borrowed, not copied: it must outlive
    /// the session.
    user_agent: ?[]const u8 = null,
    /// Cap on a body `awaitResponse` buffers: a stream whose body crosses it
    /// is reset (CANCEL) and the call fails with `error.BodyTooLarge`. The
    /// server decides the size and §6.9 credit is returned as the body is
    /// consumed, so without a cap a hostile or broken server grows the
    /// buffer until OOM. null = unlimited. `readBody` streams and is not
    /// subject to it.
    max_response_body_bytes: ?u64 = 64 << 20,
    /// Octets of response bodies the server may have on the way to us, or that
    /// wait here to be read, on all streams together: the connection's receive
    /// window (§6.9.1), announced right behind SETTINGS. The protocol starts it
    /// at 65 535 and cannot make it smaller, so a lower value means that.
    ///
    /// One stream is held to `settings.initial_window_size` whatever this says,
    /// so what a session keeps unread is at most that for each open request.
    /// With 65 535 it is as much for all of them, and one response nobody reads
    /// can hold up every other one on the connection. Go's transport has 1 GiB.
    connection_window: u32 = 1 << 30,
};

/// The request *head* — everything `openStream` needs. `RequestOptions`
/// is this plus a complete in-memory body; they are kept as two types so
/// that "open a stream and feed it over time" cannot be confused with
/// "send this whole body now".
pub const StreamOptions = struct {
    /// `:scheme` pseudo-header (§8.3.1). h2c is cleartext, hence "http".
    scheme: []const u8 = "http",
    /// `:authority` pseudo-header; null = omit (callers going through
    /// `Client.connectH2c` get the connected host[:port] by default).
    authority: ?[]const u8 = null,
    /// Extra request headers. Names are lowercased on the wire (§8.2.1);
    /// connection-specific headers and `Host` are dropped (§8.2.2 — the
    /// authority pseudo-header carries the host).
    headers: []const http.Header = &.{},
    /// The `:method` token when the method is `.other` (an extension
    /// method such as "PURGE"); must be empty otherwise.
    method_token: []const u8 = "",
    /// `:protocol` (RFC 8441): the stream becomes a tunnel for this protocol
    /// once the server answers 2xx. Only with `.connect`, which is refused
    /// without it, and only after the server's SETTINGS offered it
    /// (`Session.offersConnect`): `error.InvalidHeader` otherwise.
    protocol: []const u8 = "",
    /// Keep the interim responses (1xx, RFC 9110 §15.2) for `nextInterim`;
    /// they are read past otherwise.
    interim: bool = false,
    /// `Session.setDeadline`, from the start: the head itself may have to wait
    /// while another task sends (`Session.Sync`).
    deadline: ?std.Io.Clock.Timestamp = null,
    /// Return only once the head is written, on a shared session where another
    /// task may be sending. What fails before that can then be made again on
    /// another connection by whoever opened it; else the frame is left to that
    /// task, and its loss is told by the next call on the stream
    /// (`Session.neverSent`).
    wait_sent: bool = false,
    /// Set when this fails: whether an octet of the request may have reached
    /// the transport, and the server has not said that it did not look at it
    /// (`error.StreamRefused`, or a reset with REFUSED_STREAM). False: it can be
    /// made again, whatever its method.
    written: ?*bool = null,
};

pub const RequestOptions = struct {
    /// `:scheme` pseudo-header (§8.3.1). h2c is cleartext, hence "http".
    scheme: []const u8 = "http",
    /// `:authority` pseudo-header; null = omit (callers going through
    /// `Client.connectH2c` get the connected host[:port] by default).
    authority: ?[]const u8 = null,
    /// Extra request headers. Names are lowercased on the wire (§8.2.1);
    /// connection-specific headers and `Host` are dropped (§8.2.2 — the
    /// authority pseudo-header carries the host).
    headers: []const http.Header = &.{},
    /// In-memory request body; empty/null sends END_STREAM on HEADERS.
    body: ?[]const u8 = null,
    /// The `:method` token when the method is `.other` (an extension
    /// method such as "PURGE"); must be empty otherwise.
    method_token: []const u8 = "",
    /// `StreamOptions.interim`.
    interim: bool = false,
    /// `StreamOptions.wait_sent`.
    wait_sent: bool = false,
    /// `StreamOptions.written`, for the body as well.
    written: ?*bool = null,

    fn head(o: RequestOptions) StreamOptions {
        return .{ .scheme = o.scheme, .authority = o.authority, .headers = o.headers, .method_token = o.method_token, .interim = o.interim, .wait_sent = o.wait_sent, .written = o.written };
    }
};

/// A complete, owned response: final status + header list + assembled body.
/// Release with `deinit`.
pub const Response = struct {
    status: u16,
    headers: hpack.HeaderList,
    body: []u8,
    /// The **trailer section** (RFC 9113 §8.1) — the fields of the HEADERS
    /// frame that followed the DATA frames, or null when the response had
    /// none. Field names are lowercase, as on the wire.
    trailers: ?hpack.HeaderList = null,

    /// First value of a response header (case-insensitive), or null.
    pub fn header(res: *const Response, name: []const u8) ?[]const u8 {
        for (res.headers.fields) |f| {
            if (std.ascii.eqlIgnoreCase(f.name, name)) return f.value;
        }
        return null;
    }

    /// First value of a response **trailer** field (case-insensitive), or
    /// null. Kept separate from `header` on purpose: a trailer arrives
    /// after the caller may already have acted on the head, so merging the
    /// two namespaces would let a late field masquerade as an early one.
    pub fn trailer(res: *const Response, name: []const u8) ?[]const u8 {
        const hl = res.trailers orelse return null;
        for (hl.fields) |f| {
            if (std.ascii.eqlIgnoreCase(f.name, name)) return f.value;
        }
        return null;
    }

    pub fn deinit(res: *Response, gpa: Allocator) void {
        res.headers.deinit(gpa);
        if (res.trailers) |*hl| hl.deinit(gpa);
        gpa.free(res.body);
        res.* = undefined;
    }
};

/// The response **head** as seen by a streaming caller: the status and the
/// final header section, available as soon as the HEADERS frame arrives —
/// typically long before the body is complete, sometimes long before any of
/// it exists.
///
/// The header list is **borrowed** from the session's per-stream state: it
/// stays valid until that stream is released (`release`, `cancel`,
/// `awaitResponse`) or the session is deinitialized. Do not `deinit` it.
/// (Borrowing is safe across other session calls even though the demux
/// table may rehash: `hpack.HeaderList` is a heap slice, so only the
/// `Pending` struct moves, never the field bytes.)
pub const Head = struct {
    status: u16,
    headers: hpack.HeaderList,

    /// First value of a response header (case-insensitive), or null.
    pub fn header(h: *const Head, name: []const u8) ?[]const u8 {
        for (h.headers.fields) |f| {
            if (std.ascii.eqlIgnoreCase(f.name, name)) return f.value;
        }
        return null;
    }
};

/// Most interim (1xx) response heads accepted before the final one; more are a
/// malformed response. The same number as over HTTP/1.1 (`Client`).
pub const max_interim_heads = 8;

/// One response stream being assembled from demultiplexed frames.
const Pending = struct {
    /// Final response header list.
    headers: ?hpack.HeaderList = null,
    /// `StreamOptions.interim`, and those nobody took yet.
    keep_interim: bool = false,
    interims: std.ArrayList(hpack.HeaderList) = .empty,
    /// All that came (`max_interim_heads`).
    interim_count: u8 = 0,
    /// Trailer section: a second HEADERS frame after the DATA frames.
    trailers: ?hpack.HeaderList = null,
    body: std.ArrayList(u8) = .empty,
    /// Read cursor into `body`: everything before it has been handed to the
    /// caller and its receive-window credit already returned (§6.9). The
    /// octets from here to `body.items.len` are the ones we are still
    /// holding — the exact quantity we must NOT re-advertise.
    read_pos: usize = 0,
    /// END_STREAM seen — the response is complete (body *and* trailers).
    end: bool = false,
    /// We sent END_STREAM: the request body is finished.
    send_end: bool = false,
    /// Server RST_STREAM (or a local stream-scoped recovery) code.
    rst: ?h2.ErrorCode = null,
    /// Marked unprocessed by a server GOAWAY (§6.8).
    refused: bool = false,
    /// The final response head carried a field name or value that is not
    /// valid (RFC 9113 §8.2.1): the stream was reset with PROTOCOL_ERROR and
    /// the head dropped; the waiting call fails with `MalformedResponse`.
    malformed: bool = false,
    /// What the request was says something of the response's length: one to
    /// HEAD has no body, one that opened a tunnel (extended CONNECT) no end
    /// that a `content-length` could tell.
    kind: enum { plain, head, tunnel } = .plain,
    /// Octets the final head's `content-length` still promises; null when it
    /// promises none.
    owed: ?u64 = null,
    /// The body was not as long as its head said (RFC 9113 §8.1.1), and the
    /// stream was reset for it: `body` has what is right of it, and
    /// `MalformedResponse` follows where the end would.
    cut: bool = false,
    /// `Session.setStallLimit`: ms a body wait may see nothing at all on this
    /// stream (0 = none).
    stall_ms: u32 = 0,
    /// Bumped by every frame that lands on this stream (head, trailers,
    /// DATA): the stall clock restarts when it moves.
    activity: u32 = 0,
    /// The session broke in a read or write of the calls that receive on this
    /// stream, and how. What is latched is for the others and does not tell of a
    /// cancelation. A task that sends on the stream meanwhile is another one.
    lost: ?Error = null,
    /// The turn of sending that has, or had, the request's head
    /// (`Sync.taken`); 0: none, it was written at once.
    turn: u64 = 0,
    /// Credit owed for this stream while another task sends (`Session.credit`).
    credit: usize = 0,
    /// `Session.setDeadline`.
    deadline: ?std.Io.Clock.Timestamp = null,

    /// Received but not yet consumed by the caller.
    fn unread(p: *const Pending) []const u8 {
        return p.body.items[p.read_pos..];
    }

    /// Forget the octets before `read_pos`, once they are at least half of the
    /// buffer: what moves is then never longer than what was read. Waiting for
    /// the reader to catch up is not enough, it may never do.
    fn reclaim(p: *Pending) void {
        const rest = p.body.items.len - p.read_pos;
        if (p.read_pos < rest) return;
        p.dropRead();
    }

    fn dropRead(p: *Pending) void {
        const rest = p.unread().len;
        @memmove(p.body.items[0..rest], p.unread()); // `copyForwards` goes octet by octet
        p.body.shrinkRetainingCapacity(rest);
        p.read_pos = 0;
    }

    /// The final head is here: how long a body it promises (§8.1.1, RFC 9110
    /// §8.6).
    fn promise(p: *Pending, status: u16, list: hpack.HeaderList) void {
        switch (p.kind) {
            .plain => {},
            .head => return,
            .tunnel => if (status >= 200 and status < 300) return,
        }
        if (status == 204 or status == 304) return;
        for (list.fields) |f| if (std.mem.eql(u8, f.name, "content-length")) {
            p.owed = h1.parseContentLengthStrict(f.value) catch unreachable; // `fieldsValid`
            return;
        };
    }

    fn deinit(p: *Pending, gpa: Allocator) void {
        if (p.headers) |*hl| hl.deinit(gpa);
        if (p.trailers) |*hl| hl.deinit(gpa);
        for (p.interims.items) |*hl| hl.deinit(gpa);
        p.interims.deinit(gpa);
        p.body.deinit(gpa);
    }
};

/// An HTTP/2 client connection: issue `request` any number of times (the
/// streams run concurrently on the wire), then `awaitResponse` each stream
/// id. Single-owner by default: one task drives a Session. With `share`,
/// several tasks drive it, each holding the `Sync`'s mutex around every
/// call (see `Sync`). `deinit` releases everything; call `shutdown` first
/// for a graceful GOAWAY.
pub const Session = struct {
    gpa: Allocator,
    /// Server → client bytes.
    in: *Reader,
    /// Client → server bytes; flushed after every staged batch.
    out: *Writer,
    conn: h2.Connection,
    /// Outgoing wire bytes staged by the h2 layer; flushed to `out`.
    wire: std.ArrayList(u8) = .empty,
    /// The transport took a write only in part, or not at all: whatever
    /// followed would be read as the rest of a frame. Nothing goes out any more.
    unsendable: bool = false,

    // ── sending beside other tasks (`Sync`; else unused) ──

    /// The batch being sent, the sender's while `Sync.sending`.
    spare: std.ArrayList(u8) = .empty,
    /// Zero `spare` when that is sent (`wipeUsed`).
    wipe_spare: bool = false,
    /// Octets in `wire` that a call of ours waits for: DATA and heads.
    own: usize = 0,
    /// Credit owed for the connection while another task sends, one frame
    /// for all of it when that is over; `Pending.credit` for the streams.
    credit: usize = 0,

    /// Octets of the batch being sent that `out` has taken (`writeOut`). Written
    /// by the task that writes, read beside it by the clock of `writeAway`.
    write_at: usize = 0,
    /// How long the last words of a call may take in all, in ms, however much
    /// moves (`away_ms`): a peer that takes an octet now and then would hold a
    /// canceled task for ever.
    away_max_ms: u32 = 10_000,
    /// How long `readRest` takes at the most, in ms, the wait for another
    /// task that reads included.
    rest_ms: u32 = 100,
    /// The write that failed last was one of `writeAway`: a cancelation in it is
    /// the one of its clock, not of a caller.
    clock_ended: bool = false,

    events: std.ArrayList(h2.Event) = .empty,
    /// Demux table: in-flight response state keyed by stream id.
    streams: std.AutoArrayHashMapUnmanaged(u31, Pending) = .empty,
    /// Set once the server sends GOAWAY (§6.8).
    goaway: ?Goaway = null,
    /// Connection-scoped failure, latched: every later call repeats it.
    broken: ?Error = null,
    /// `Sync.taken` at that moment: no later turn has a request (`latch`).
    broken_at: u64 = 0,
    /// §7 code of the most recent `error.StreamReset`.
    last_reset_code: ?h2.ErrorCode = null,
    /// `Options.user_agent`, borrowed: the default `user-agent` for every
    /// request this session opens.
    user_agent: ?[]const u8 = null,
    /// `Options.max_response_body_bytes`.
    max_response_body_bytes: ?u64 = null,
    /// Set by `share`: several tasks drive the session.
    sync: ?*Sync = null,
    /// The `Io` that `out` writes with, for a session that is not shared: a
    /// `cancel`, a `release`, a `ping` and a `shutdown` then return also when the
    /// peer takes nothing for a second, and the session has failed. A shared one
    /// has `Sync.io`. Null: they wait as long as the write does.
    io: ?std.Io = null,

    pub const Goaway = struct {
        last_stream_id: u31,
        code: h2.ErrorCode,
        debug_buf: [64]u8 = undefined,
        debug_len: u8 = 0,

        /// The frame's debug data (§6.8), its first 64 octets.
        pub fn debug(g: *const Goaway) []const u8 {
            return g.debug_buf[0..g.debug_len];
        }
    };

    /// What lets several tasks drive one `Session` at once — Go's
    /// `http2.ClientConn`, where every request's goroutine waits on its own
    /// stream while one read loop feeds them all. Here the read loop is
    /// whichever waiting task needs bytes first (leader/followers): a call
    /// that must wait for the peer (`awaitHead`, `readBody`, `awaitResponse`,
    /// `sendData` with a shut window) becomes the reader when no task is
    /// reading, and reads the socket with `mutex` RELEASED, so the others
    /// keep sending, collecting and releasing their own streams meanwhile;
    /// it then takes `mutex` back, folds what it read into every stream and
    /// wakes the waiters (`progress`). A call that finds another task
    /// reading waits on `progress` and looks at its own stream again.
    ///
    /// The contract: every call on a shared `Session` is made holding
    /// `mutex` (`lock`/`unlock`); a waiting call may give it up and take it
    /// back inside.
    ///
    /// Sending is done by turns, as in this module's server: frames are made
    /// under `mutex`, in the order HPACK and the stream states need, and written
    /// with it RELEASED, by one task at a time, which takes all that is there.
    /// So a peer that takes nothing holds up the task that writes and those
    /// that have DATA to send; the others go on, and their deadlines
    /// (`setDeadline`) hold. A task with DATA waits until its piece is sent, up
    /// to its own deadline; everybody else leaves the frames to whoever sends.
    /// A write that fails fails every call at once, and the owner has to end the
    /// transport then (`write_failed`): the task that reads it would else wait
    /// for the answer to a request that was dropped with the rest.
    ///
    /// Among many tasks that wait for their turn there is no order, and none is
    /// promised a turn after so many others: only a deadline bounds the wait of
    /// one. Limits that run out together are no matter: each ends in a `cancel`,
    /// which wakes all who wait.
    ///
    /// A reader whose read fails latches
    /// the session as `ConnectionClosed`, failing every stream on it, as a
    /// dead socket does — unless `read_canceled` says the failure was the
    /// reader's own cancelation; a canceled follower just stops waiting.
    /// Either way that call fails `error.Canceled`.
    pub const Sync = struct {
        io: std.Io,
        mutex: std.Io.Mutex = .init,
        progress: std.Io.Condition = .init,
        /// One task does nothing but read (`Session.poll`, over and over): no
        /// other call ever reads the transport, also not before that task's
        /// first `poll` or between two of them. For a transport that does not
        /// honour `read_deadline`, or whose readers are not to be canceled. Set
        /// it before other tasks get at the session. When that task's `poll`
        /// fails, the session has failed.
        own_reader: bool = false,
        /// Somebody watches `sending_since` and ends the transport when it was
        /// too long ago. A cancelation of the task that writes then waits until
        /// its turn is over, so that no frame is cut. Without such a watch the
        /// cancelation is what ends a write nobody takes, and the connection
        /// ends with it.
        timed_writes: bool = false,
        /// Called once when a write failed, in the task that wrote, with `mutex`
        /// held and its cancelation blocked: end the transport, so that a read of
        /// it returns (for a socket, shut it down both ways). An owner that
        /// leaves this null has to see to that itself, in its writer or on the
        /// error of the call that wrote; until then the task that reads hears
        /// nothing, unless the peer sends or closes.
        write_failed: ?Hook = null,
        /// Since when the running turn of sending lasts, in ms of the awake
        /// clock; 0: nobody sends. May be read without `mutex`. A turn sends at
        /// most some 200 KiB; it is the whole of what is measured here, not one
        /// write of it.
        sending_since: std.atomic.Value(i64) = .init(0),
        /// A task is writing to the transport (with `mutex` released).
        sending: bool = false,
        /// It has done enough for others: who has more takes the next turn.
        relief: bool = false,
        /// The turn (`taken`) that a reader waited for in vain: nobody waits for
        /// that one again.
        no_relief: u64 = 0,
        /// Turns begun, and turns that are over.
        taken: u64 = 0,
        sent: u64 = 0,
        turned: std.Io.Condition = .init,
        /// Tasks at `turned`: one of them takes the next turn.
        waiting: u32 = 0,
        /// Tasks at `progress`.
        following: u32 = 0,
        /// A task is reading the transport (with `mutex` released).
        reading: bool = false,
        /// Times a task read the transport as the leader (tests).
        reads: usize = 0,
        /// Asked when the leader's read fails: whether that was its own
        /// task's cancelation (the transport's error says so), not the
        /// transport's death. True: that call fails `error.Canceled` and the
        /// session lives on for the others. Null: every read failure is the
        /// transport's (`ConnectionClosed`, latched).
        read_canceled: ?struct { ctx: *anyopaque, func: *const fn (ctx: *anyopaque) bool } = null,
        /// Whether the write that failed last did so for its task's cancelation.
        /// Asked, with `mutex` held, by the call that wrote, also one that fails
        /// for another reason and sent on its way out what others had staged:
        /// true, and it fails with `error.Canceled`. Null: it tells
        /// `error.WriteFailed` or the other reason, and the cancelation is lost.
        write_canceled: ?struct { ctx: *anyopaque, func: *const fn (ctx: *anyopaque) bool } = null,
        /// Asked first, by the task that wrote, without `mutex`: whether the write
        /// that failed did so for its task's cancelation, took nothing, and the
        /// next one goes on where it stopped, the failure being cleared. True:
        /// that call fails with `error.Canceled`, but first what it was writing
        /// goes out, by the clock of the last words (`unsent`), and the session
        /// lives on for the others. A socket's writer can say so, also below one
        /// that encrypts, if that one keeps the records it has sealed. Null, or
        /// false: a frame may be cut, and the session ends with the write.
        resume_write: ?struct { ctx: *anyopaque, func: *const fn (ctx: *anyopaque) bool } = null,
        /// How many octets the transport has taken and the peer has not, null when
        /// that is not known (`unsentOctets` for a socket). Asked without `mutex`
        /// and beside a write that waits, about the last words of a call: they are
        /// given up when nothing has left for a second. Without this only what the
        /// transport takes counts, and a full socket may take nothing for long
        /// although it is being emptied.
        unsent: ?struct { ctx: *anyopaque, func: *const fn (ctx: *anyopaque) ?usize } = null,
        /// Set by the leader (under `mutex`, before it lets go of it) for the
        /// one transport read it is about to make: give up at this time. A
        /// transport that honours it (the `Client`'s timed socket reader)
        /// sets `read_timed_out` and fails the read; a transport that does
        /// not simply blocks. Null = no limit for this read.
        read_deadline: ?std.Io.Clock.Timestamp = null,
        /// Called by a leader that has a `read_deadline`, under `mutex` and
        /// before it lets go of it: make the transport ready to honour the
        /// deadline (the `Client` puts its timed socket reader in place, once).
        /// Under the mutex so that no read is running while it changes.
        read_arm: ?Hook = null,
        /// The transport gave up the read at `read_deadline`. Nothing was
        /// consumed (a record or frame cut in the middle stays buffered and
        /// the read can be repeated), so the session is NOT failed; the
        /// leader notes and clears it.
        read_timed_out: bool = false,

        pub const Hook = struct { ctx: *anyopaque, func: *const fn (ctx: *anyopaque) void };

        pub fn init(io: std.Io) Sync {
            return .{ .io = io };
        }

        pub fn lock(sy: *Sync) void {
            sy.mutex.lockUncancelable(sy.io);
        }

        pub fn unlock(sy: *Sync) void {
            sy.mutex.unlock(sy.io);
        }
    };

    /// Let several tasks drive this session through `sync` (see `Sync`);
    /// `sync` must outlive the session. Call before the session is shared.
    pub fn share(s: *Session, sync: *Sync) void {
        s.sync = sync;
    }

    /// Send the §3.4 client connection preface (magic + our SETTINGS) and
    /// hand back a ready session. `in`/`out` must outlive it.
    pub fn init(gpa: Allocator, in: *Reader, out: *Writer, options: Options) Error!Session {
        var s: Session = .{
            .gpa = gpa,
            .in = in,
            .out = out,
            .conn = .init(gpa, .client, .{
                .settings = options.settings,
                .max_header_block = options.max_header_block,
                .max_continuation_frames = options.max_continuation_frames,
                .max_reset_streams = options.max_reset_streams,
                .max_unproductive_frames = options.max_unproductive_frames,
            }),
            .user_agent = options.user_agent,
            .max_response_body_bytes = options.max_response_body_bytes,
        };
        errdefer s.deinit();
        try s.conn.sendPreface(&s.wire);
        const more = @min(options.connection_window, h2.max_window_size) -| h2.default_initial_window_size;
        if (more != 0) s.conn.sendWindowUpdate(&s.wire, 0, @intCast(more)) catch return error.OutOfMemory;
        try s.flushWire();
        return s;
    }

    pub fn deinit(s: *Session) void {
        for (s.streams.values()) |*p| p.deinit(s.gpa);
        s.streams.deinit(s.gpa);
        s.events.deinit(s.gpa); // always drained by processEvents
        s.wire.deinit(s.gpa);
        s.spare.deinit(s.gpa);
        s.conn.deinit();
        s.* = undefined;
    }

    /// Zero what finished exchanges left in the session's buffers (frames
    /// sent and received, header blocks with their credentials), for a session
    /// that stays open. Streams still running lose nothing. The transport's own
    /// buffers are the caller's. On a shared session hold the `Sync`'s mutex,
    /// as for every call; a read or a write running meanwhile is no obstacle here.
    pub fn wipeUsed(s: *Session) void {
        zeroize(s.wire.unusedCapacitySlice());
        const busy = if (s.sync) |sy| sy.sending else false;
        if (busy) s.wipe_spare = true else zeroize(s.spare.unusedCapacitySlice());
        s.conn.wipeUsed();
    }

    /// Graceful close: GOAWAY(NO_ERROR), best effort. Call before `deinit`
    /// when the peer deserves notice (§6.8).
    pub fn shutdown(s: *Session) void {
        if (s.broken != null) return;
        s.conn.sendGoaway(&s.wire, .no_error, "") catch return;
        s.flushAway();
    }

    /// Open a stream and send the request (HEADERS, then DATA under §5.2
    /// flow control when `options.body` is non-empty — blocking for
    /// WINDOW_UPDATE grants as needed). Returns the stream id to pass to
    /// `awaitResponse`; any number of requests may be in flight at once.
    ///
    /// This is the buffered surface, and it is exactly `openStream` +
    /// `sendData(…, true)` — see `openStream` when the body is not all in
    /// memory yet.
    pub fn request(
        s: *Session,
        method: http.Method,
        path: []const u8,
        options: RequestOptions,
    ) Error!u31 {
        const body = options.body orelse "";
        const sid = try s.open(method, path, options.head(), body.len == 0);
        if (body.len != 0) s.sendData(sid, body, true) catch |err| {
            // The answer came ahead of the body's end, and that is why no more
            // of it is taken: it counts, not the send.
            if (s.answeredAhead(sid, err)) return sid;
            if (options.written) |w| w.* = !s.unseen(sid, err);
            // It may let others go on, with a reset of their own.
            const code = s.last_reset_code;
            defer s.last_reset_code = code;
            return s.giveUp(sid, err); // nobody has its id
        };
        return sid;
    }

    /// Whether a response head is here, in good order: `awaitHead` returns it at
    /// once, also when the stream or the connection is gone by now.
    pub fn isAnswered(s: *const Session, sid: u31) bool {
        const p = s.streams.getPtr(sid) orelse return false;
        return p.headers != null and !p.malformed;
    }

    /// Whether a send for `sid` that failed with `err` is no loss: the server
    /// answered before it had all of the request, and stopped taking it (a
    /// reset, or the connection closed). `awaitHead` has that answer.
    fn answeredAhead(s: *const Session, sid: u31, err: Error) bool {
        return (err == error.StreamReset or err == error.ConnectionClosed or err == error.WriteFailed) and s.isAnswered(sid);
    }

    /// Whether the server did nothing with the request on `sid`, which failed
    /// with `err` just now: it said so (§6.8, §8.7), or nothing was sent.
    fn unseen(s: *const Session, sid: u31, err: Error) bool {
        return switch (err) {
            error.StreamRefused => true,
            error.StreamReset => s.last_reset_code == .refused_stream,
            else => s.neverSent(sid),
        };
    }

    /// A GOAWAY said that `sid` is not looked at. Told before the loss of the
    /// connection, which comes behind it and says less.
    fn isRefused(s: *const Session, sid: u31) bool {
        const p = s.streams.getPtr(sid) orelse return false;
        return p.refused;
    }

    /// Open a stream, send only the request **head** (HEADERS without
    /// END_STREAM) and return its id: the request body follows over time
    /// via `sendData`/`sendDataPartial` and ends with `closeSend` (or
    /// `sendData(…, true)`).
    ///
    /// The response side is live from this moment: `awaitHead`/`readBody`
    /// may be interleaved with the sending, on this stream or any other.
    /// For a request whose body is already in memory, use `request`.
    pub fn openStream(
        s: *Session,
        method: http.Method,
        path: []const u8,
        options: StreamOptions,
    ) Error!u31 {
        return s.open(method, path, options, false);
    }

    /// Whether the server takes an extended CONNECT (RFC 8441,
    /// `StreamOptions.protocol`): its SETTINGS said so. Waits for its first
    /// SETTINGS frame when that has not arrived, until `until` at the longest
    /// (`error.Timeout`; null = no limit). The limit works on a shared session
    /// only, as `setStallLimit` does.
    pub fn offersConnect(s: *Session, until: ?std.Io.Clock.Timestamp) Error!bool {
        while (s.conn.first_settings_pending) {
            if (s.broken) |e| return e;
            if (until) |d| if (s.sync) |sy| {
                if (d.durationFromNow(sy.io).raw.nanoseconds <= 0) return error.Timeout;
            };
            try s.pumpUntil(until);
        }
        return s.conn.remote_settings.enable_connect_protocol;
    }

    /// Shared by both.
    fn open(
        s: *Session,
        method: http.Method,
        path: []const u8,
        options: StreamOptions,
        end_stream: bool,
    ) Error!u31 {
        if (options.written) |w| w.* = false;
        if (s.broken) |e| return e;
        if (s.goaway != null) return error.GoawayReceived;
        // This call may wait, and be the one others leave their frames to.
        return s.openOr(method, path, options, end_stream) catch |err| if (s.sync == null) err else s.leave(err);
    }

    /// Build the §8.3 request form and start the stream.
    fn openOr(
        s: *Session,
        method: http.Method,
        path: []const u8,
        options: StreamOptions,
        end_stream: bool,
    ) Error!u31 {

        // §8.2.1 / §8.3.1 on the way OUT, to the same predicates the h1
        // request line and `h2_server` apply on the way in — see
        // `Error.InvalidHeader`. Checked before the arena exists, so a
        // refused request allocates nothing.
        if (!h1.isValidRequestTarget(path) or !h1.isToken(options.scheme)) return error.InvalidHeader;
        // `.other` names its token; a standard method has its own. CONNECT
        // is built only in its extended form (RFC 8441); the plain one (§8.5,
        // no :scheme, no :path) is not.
        const method_token = if (method == .other) options.method_token else method.token();
        const extended = options.protocol.len != 0;
        if (extended and (!h1.isToken(options.protocol) or !s.conn.remote_settings.enable_connect_protocol)) return error.InvalidHeader;
        if ((method == .connect) != extended or !h1.isToken(method_token) or
            (method != .other and options.method_token.len != 0)) return error.InvalidHeader;
        if (options.authority) |a| {
            if (a.len != 0 and !h1.isValidHost(a)) return error.InvalidHeader;
        }
        for (options.headers) |hd| {
            if (!h1.isToken(hd.name) or !h1.isValidFieldValue(hd.value)) return error.InvalidHeader;
        }

        var arena_state = std.heap.ArenaAllocator.init(s.gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        // §8.3.1 pseudo-headers first, then the regular headers, names
        // lowercased (§8.2.1) and connection-specific ones dropped (§8.2.2).
        var fields: std.ArrayList(hpack.Field) = .empty;
        try fields.append(arena, .{ .name = ":method", .value = method_token });
        try fields.append(arena, .{ .name = ":scheme", .value = options.scheme });
        try fields.append(arena, .{ .name = ":path", .value = path });
        if (extended) try fields.append(arena, .{ .name = ":protocol", .value = options.protocol });
        if (options.authority) |a| {
            if (a.len != 0) try fields.append(arena, .{ .name = ":authority", .value = a });
        }
        var custom_ua = false;
        for (options.headers) |hd| {
            if (isConnectionSpecific(hd.name) or std.ascii.eqlIgnoreCase(hd.name, "host"))
                continue;
            if (std.ascii.eqlIgnoreCase(hd.name, "te") and
                !std.mem.eql(u8, hd.value, "trailers")) continue;
            // Names are lowercase on the wire (§8.2.1), but the caller may have
            // typed any case — so the "did they supply one?" test is
            // case-insensitive, exactly as the h1 head writer's is.
            if (std.ascii.eqlIgnoreCase(hd.name, ua_header)) custom_ua = true;
            try fields.append(arena, .{
                .name = try std.ascii.allocLowerString(arena, hd.name),
                .value = hd.value,
            });
        }
        // The session-wide default, per request and last: a caller-supplied
        // `user-agent` wins, which is the precedence h1 has always had. Without
        // this the field reached h1 and was silently dropped on h2 — the same
        // `Client.Options.user_agent` producing `user-agent: null` on one of
        // the client's two protocols.
        if (!custom_ua) if (s.user_agent) |ua| {
            try fields.append(arena, .{ .name = ua_header, .value = ua });
        };

        if (s.sync) |sy| while (s.wire.items.len >= staged_max) {
            // Others wait to send; what is ahead of a head stays bounded.
            if (options.deadline) |d| if (d.durationFromNow(sy.io).raw.nanoseconds <= 0) return error.Timeout;
            if (sy.sending) try s.awaitTurn(options.deadline) else try s.takeTurns(awakeMs(sy.io));
            if (s.broken) |e| return e;
            if (s.goaway != null) return error.GoawayReceived;
        };
        // Once it is staged the server hears of it.
        try s.streams.ensureUnusedCapacity(s.gpa, 1);
        const staged = s.wire.items.len;
        const sid = s.conn.startStream(&s.wire, fields.items, end_stream) catch |err|
            switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                // The 31-bit id space is used up: like a GOAWAY, no new
                // streams here, while the in-flight ones finish (§5.1.1).
                error.StreamIdsExhausted => return error.GoawayReceived,
                // A freshly opened client stream is always writable.
                else => return s.fail(error.ProtocolError),
            };
        s.streams.putAssumeCapacity(sid, .{
            .send_end = end_stream,
            .keep_interim = options.interim,
            .deadline = options.deadline,
            .kind = if (extended) .tunnel else if (std.mem.eql(u8, method_token, "HEAD")) .head else .plain,
            .turn = if (s.sync) |sy| sy.taken + 1 else 0,
        });
        s.own += s.wire.items.len - staged;
        (if (options.wait_sent and s.sync != null) s.awaitSent(sid) else s.flushWire()) catch |err| {
            // The head left on an earlier turn, and the task went on to send
            // what others staged: that write failed because the server has
            // answered and closed. The answer counts, as after a body.
            if (s.answeredAhead(sid, err)) return sid;
            if (options.written) |w| w.* = !s.unseen(sid, err);
            return s.giveUp(sid, err); // nobody has its id
        };
        return sid;
    }

    // ── incremental send ────────────────────────────────────────────────────

    /// Send `bytes` as DATA on `sid`, **blocking until all of them are away**
    /// under §5.2 flow control: what the peer's connection/stream windows
    /// allow goes out at once, and when they are shut this reads the
    /// connection (advancing every other stream meanwhile) until a
    /// WINDOW_UPDATE opens room. `end_stream` closes the request body
    /// (END_STREAM rides the last DATA frame, so no extra frame is spent).
    ///
    /// Blocking, rather than a partial send, is the default on purpose: this
    /// engine is single-owner and blocking throughout, and a partial-send
    /// default would put the same retry loop in every caller — where a
    /// caller who ignored the count would silently truncate the body.
    /// `sendDataPartial` is there for callers that must not block; it hands
    /// back the count, and Zig's unused-result rule makes discarding it an
    /// explicit act.
    ///
    /// On a shared session a send that ends in `error.Canceled`,
    /// `error.Timeout` or `error.OutOfMemory` has reset the stream (CANCEL):
    /// some of `bytes` may be with the peer, and what came after them would be
    /// read as their rest.
    pub fn sendData(s: *Session, sid: u31, bytes: []const u8, end_stream: bool) Error!void {
        var rest = bytes;
        // An empty body still needs its END_STREAM (an empty DATA frame) —
        // and this is also the path that must REFUSE a second close rather
        // than quietly succeeding.
        while (rest.len != 0 or end_stream) {
            const n = try s.sendPiece(sid, rest, end_stream);
            rest = rest[n..];
            // `sendPiece` puts END_STREAM on the frame that carries the last
            // octet, so no extra frame is spent on it.
            if (rest.len == 0 and (!end_stream or s.sendEnded(sid))) return;
        }
    }

    /// One step of `sendData`, for a caller that looks at the stream between
    /// them: sends what the windows allow, on a shared session at most 64 KiB,
    /// and returns how many octets of `bytes` that was. 0: it waited, for the
    /// window or for another task's turn, and is to be asked again. `end_stream`
    /// goes out with the last octet (`sendEnded` tells).
    pub fn sendPiece(s: *Session, sid: u31, bytes: []const u8, end_stream: bool) Error!usize {
        if (s.sync == null) {
            const n = try s.stageData(sid, bytes, end_stream, std.math.maxInt(usize));
            if (n == 0 and bytes.len != 0) try s.pump() else try s.flushWire();
            return n;
        }
        return s.sendShared(sid, bytes, end_stream) catch |err| {
            return if (err == error.Canceled or err == error.OutOfMemory) s.giveUp(sid, err) else err;
        };
    }

    fn sendShared(s: *Session, sid: u31, bytes: []const u8, end_stream: bool) Error!usize {
        const sy = s.sync.?;
        // A long body may never wait for anything.
        try sy.io.checkCancel();
        // No credit has to come for that one, also when the connection lives on.
        if (s.isRefused(sid)) return error.StreamRefused;
        if (s.broken) |e| return e;
        const until = try s.untilDeadline(sid);
        if (s.wire.items.len >= staged_max) {
            if (sy.sending) {
                s.awaitTurn(until) catch |err| return s.leave(err);
                try s.flushWire();
            } else try s.takeTurns(awakeMs(sy.io));
            return 0;
        }
        const alone = !sy.sending and sy.waiting == 0;
        const n = try s.stageData(sid, bytes, end_stream, if (alone) piece_max else piece_beside);
        if (n == 0 and bytes.len != 0) {
            try s.pumpUntil(until); // window shut: wait for a §6.9 grant
            return 0;
        }
        try s.awaitSent(sid);
        return n;
    }

    /// One attempt: send as much of `bytes` as the §5.2 windows
    /// currently allow and return how many octets that was — possibly 0 when
    /// the peer's window is shut. Never ends the stream; call `closeSend`
    /// for that. The remainder is the caller's to retry (nothing is queued
    /// internally, so nothing can be silently dropped). On a shared session at
    /// most 64 KiB, and 0 also when as much of other calls waits to be sent;
    /// what it returned may go out behind the caller's back.
    pub fn sendDataPartial(s: *Session, sid: u31, bytes: []const u8) Error!usize {
        const max: usize = if (s.sync == null) std.math.maxInt(usize) else piece_max -| s.wire.items.len;
        const n = try s.stageData(sid, bytes, false, max);
        try s.flushWire();
        return n;
    }

    /// End the request body: END_STREAM with no further payload (§8.1).
    /// The response side stays fully open.
    pub fn closeSend(s: *Session, sid: u31) Error!void {
        return s.sendData(sid, "", true);
    }

    /// Whether END_STREAM has been sent on `sid` (false for unknown ids).
    pub fn sendEnded(s: *const Session, sid: u31) bool {
        const p = s.streams.getPtr(sid) orelse return false;
        return p.send_end;
    }

    /// What every form of sending is built from: stages one batch bounded by
    /// flow control and `max`, and returns the octets accepted.
    fn stageData(s: *Session, sid: u31, bytes: []const u8, end_stream: bool, max: usize) Error!usize {
        if (s.isRefused(sid)) return error.StreamRefused;
        if (s.broken) |e| return e;
        const p = s.streams.getPtr(sid) orelse return error.UnknownStream;
        if (p.rst) |code| {
            s.last_reset_code = code;
            return error.StreamReset;
        }
        if (p.send_end) return error.SendClosed;
        const st = s.conn.stream(sid) orelse return error.StreamReset;
        switch (st.state) {
            // half_closed_remote = the peer already finished its response
            // (END_STREAM received) while we are still uploading — legal,
            // and the case that makes this more than a refactor.
            .open, .half_closed_remote => {},
            else => return error.StreamReset, // peer reset mid-upload
        }
        // Without octets and without an end there is nothing to say; an end
        // alone needs no window, also not one that is negative.
        if (bytes.len == 0 and !end_stream) return 0;
        const win = @min(s.conn.conn_send_window, st.send_window);
        if (win <= 0 and bytes.len != 0) return 0;
        const n = @min(bytes.len, max, @as(usize, @intCast(@max(win, 0))));
        if (n == 0 and bytes.len != 0) return 0;
        const last = end_stream and n == bytes.len;
        const staged = s.wire.items.len;
        defer s.own += s.wire.items.len - staged;
        s.conn.sendData(&s.wire, sid, bytes[0..n], last) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // Raced a SETTINGS window shrink applied by a pump above.
            error.WindowExhausted => return 0,
            else => return error.StreamReset,
        };
        if (last) p.send_end = true;
        return n;
    }

    // ── sending by turns (a shared session) ─────────────────────────────────

    /// Who writes. `live`: a call at work; its task's cancelation ends the write,
    /// and is what does when the peer takes nothing. `away`: a call on its way
    /// out, whose cancelation is used up, or blocked, or nobody will ever send.
    /// Such a write has a clock (`writeAway`). So has the rest of one that its
    /// task's cancelation ended (`Sync.resume_write`).
    const How = enum { live, away };

    /// How long a write of a call on its way out may stand still. A peer that
    /// takes nothing for that long is one that does not read; the connection is
    /// ended then, which tells it the same as the last words would.
    const away_ms = 1000;
    /// How often the clock looks, and what is written at a time meanwhile, so
    /// that it sees something also where `Sync.unsent` knows nothing.
    const away_look_ms = 100;
    const away_piece = 16 * 1024;

    /// How much may be staged for a send before those who have DATA, or a new
    /// stream, wait for the sender.
    const staged_max = 64 * 1024;
    /// DATA of one call for one turn, and while another task sends.
    const piece_max = 64 * 1024;
    const piece_beside = 16 * 1024;
    /// Frames nobody waits for (answers to PING and SETTINGS, resets) that may
    /// be staged during one turn: a peer gets there that asks and asks and
    /// takes nothing. Credit is not among them, it is added up.
    const control_max = 64 * 1024;
    /// Turns a task takes for others after its own, if none of them waits: then
    /// the next one with credit to send has to, if a turn ends while it waits
    /// for that, this long (`flushMore`).
    const turns_beside = 2;
    const relief_ms = 5;

    /// Whether there is something to send.
    fn hasStaged(s: *const Session) bool {
        return s.wire.items.len != 0 or s.credit != 0;
    }

    /// Send what is staged. Shared: unless another task does already, or waits
    /// to; that one takes it along.
    fn flushWire(s: *Session) Error!void {
        return s.flushAs(.live);
    }

    /// `flushWire` for the last words of a call, or of the session: a reset, a
    /// GOAWAY. Returns when nothing has left for `away_ms`, and after
    /// `away_max_ms` in any case. A cancelation that comes meanwhile is still
    /// there afterwards.
    fn flushAway(s: *Session) void {
        s.flushAs(.away) catch {};
    }

    /// `flushAway` on a clock that runs since `began`.
    fn flushSince(s: *Session, began: i64) void {
        const sy = s.sync.?;
        if (sy.sending or sy.waiting != 0 or !s.hasStaged()) return;
        if (sy.following == 0) return s.takeTurnsAs(began, .away) catch {};
        sy.progress.broadcast(sy.io);
    }

    fn flushAs(s: *Session, how: How) Error!void {
        if (s.unsendable) {
            s.wire.clearRetainingCapacity();
            s.credit = 0;
            return s.broken.?;
        }
        const sy = s.sync orelse {
            if (s.wire.items.len == 0) return;
            defer s.wire.clearRetainingCapacity();
            s.write_at = 0;
            const away = if (how == .away) s.io else null;
            if (if (away) |io| s.writeAway(io, s.wire.items, awakeMs(io)) else s.writeOut(s.wire.items, s.wire.items.len)) return;
            s.unsendable = true;
            return s.fail(error.WriteFailed);
        };
        if (sy.sending) {
            if (s.wire.items.len -| s.own <= control_max or s.broken != null) return;
            return s.failSaying(.enhance_your_calm, error.ProtocolError);
        }
        if (sy.waiting == 0) try s.takeTurnsAs(awakeMs(sy.io), how);
    }

    /// `flushWire` for credit, of which a reader has more again and again. The
    /// task that sends does not go on for it for ever: once it has done enough
    /// (`Sync.relief`) this waits for the end of the turn, to take the next one.
    /// But `relief_ms` at most, and once for a turn, whoever reads: then the
    /// credit is left to the sender after all. The caller has octets that
    /// arrived, and nobody may read meanwhile, which a server that is held in a
    /// write of its own waits for before it takes anything of ours. (So a sender
    /// each of whose turns takes longer than that goes on for it.)
    fn flushMore(s: *Session) Error!void {
        const sy = s.sync orelse return s.flushWire();
        if (sy.sending and sy.relief and sy.no_relief != sy.taken and sy.waiting == 0 and s.hasStaged() and s.broken == null) {
            const turn = sy.taken;
            // Not a wait to be canceled in: that would use the cancelation up,
            // and nothing would end the write that may follow.
            const was = sy.io.swapCancelProtection(.blocked);
            defer _ = sy.io.swapCancelProtection(was);
            const until: std.Io.Clock.Timestamp = .fromNow(sy.io, .{ .raw = .fromMilliseconds(relief_ms), .clock = .awake });
            s.awaitTurn(until) catch {};
            // A wait whose time is over may take a wake-up along that was meant
            // for another one (`std.Io.Condition`, 0.17.1).
            if (until.durationFromNow(sy.io).raw.nanoseconds <= 0) sy.turned.broadcast(sy.io);
            if (sy.sent < turn) sy.no_relief = turn;
        }
        return s.flushWire();
    }

    /// Before a task goes that had its wait for others canceled: what is staged
    /// may have been left to it. Whoever else waits sends it. This task writes
    /// only when there is nobody.
    fn leaveStaged(s: *Session) void {
        s.flushSince(awakeMs(s.sync.?.io));
    }

    /// For a call that may have waited, and fails with `err`: see that what is
    /// staged goes out. The error for the caller: `err`, or `error.Canceled` when
    /// the task's cancelation ended that write (`Sync.write_canceled`). It is used
    /// up then, and would not end the second attempt that some errors allow.
    fn leave(s: *Session, err: Error) Error {
        if (err == error.Canceled) {
            if (s.sync != null) s.leaveStaged();
            return err;
        }
        s.flushWire() catch |own| if (own == error.Canceled) return own;
        return err;
    }

    /// The reset of a stream whose sending call failed with `err`; `leave`.
    fn giveUp(s: *Session, sid: u31, err: Error) Error {
        s.stageReset(sid, .cancel);
        s.forget(sid);
        defer s.wakeAll();
        return s.leave(err);
    }

    /// Send what is staged, and what others stage meanwhile and do not wait
    /// for, until there is none or somebody waits who can go on; whoever has
    /// more after `turns_beside` of that waits (`flushMore`). All of it on
    /// one clock: who sends for others is not held longer than for itself.
    ///
    /// Who waits (`waiting`, `following`) is relied on here and may have come
    /// for something it has by now. So each of them calls `flushWire` before it
    /// leaves, however it leaves.
    fn takeTurns(s: *Session, since: i64) Error!void {
        return s.takeTurnsAs(since, .live);
    }

    fn takeTurnsAs(s: *Session, since: i64, how: How) Error!void {
        const sy = s.sync.?;
        defer sy.relief = false;
        var turns: u32 = 0;
        while (s.hasStaged()) : (turns += 1) {
            sy.relief = turns >= turns_beside;
            // Not left where it is: a task may read by now that has credit here,
            // which the peer waits for.
            if (how == .away and awakeMs(sy.io) - since >= s.away_max_ms) return s.endSending();
            switch (s.sendBatch(since, how)) {
                .sent => {},
                .canceled => |began| {
                    s.flushSince(began); // what others left meanwhile
                    return error.Canceled;
                },
                // For this call the write failed; what is latched for the others
                // is that the connection is gone.
                .lost => return error.WriteFailed,
            }
            if (sy.waiting != 0) return;
            if (sy.following != 0) {
                if (s.hasStaged()) sy.progress.broadcast(sy.io);
                return;
            }
        }
    }

    /// Until all that is staged now is sent, by this task or another.
    fn awaitSent(s: *Session, sid: u31) Error!void {
        // Who gives up may have been the one to send for others.
        return s.awaitSentOr(sid) catch |err| s.leave(err);
    }

    fn awaitSentOr(s: *Session, sid: u31) Error!void {
        const sy = s.sync.?;
        const mine = sy.taken;
        while (sy.sent <= mine) {
            // The server will not look at them (§6.8).
            if (s.isRefused(sid)) return error.StreamRefused;
            if (s.broken) |e| return e;
            // Given up by another task: the frames go out, ahead of its reset.
            if (!s.streams.contains(sid)) return error.UnknownStream;
            const until = try s.untilDeadline(sid);
            if (!sy.sending) return s.takeTurns(awakeMs(sy.io));
            try s.awaitTurn(until);
        }
        if (s.isRefused(sid)) return error.StreamRefused;
        if (s.broken) |e| return e;
        return s.flushWire(); // what this call came for is sent
    }

    /// Wait for the end of another task's turn, until `until` at the longest.
    fn awaitTurn(s: *Session, until: ?std.Io.Clock.Timestamp) error{Canceled}!void {
        const sy = s.sync.?;
        sy.waiting += 1;
        defer sy.waiting -= 1;
        const limit: std.Io.Timeout = if (until) |d| .{ .deadline = d } else .none;
        sy.turned.waitTimeout(sy.io, &sy.mutex, limit) catch |err| switch (err) {
            error.Timeout => {}, // the caller looks at its clock
            error.Canceled => return error.Canceled,
        };
    }

    /// How a turn ended: `lost`, the write failed, and with it the session;
    /// `canceled`, the task was, at that time, and it may have cost the session
    /// or not.
    const Turn = union(enum) { sent, canceled: i64, lost };

    /// One turn: take what is staged and write it with the lock let go.
    fn sendBatch(s: *Session, since: i64, how: How) Turn {
        const sy = s.sync.?;
        if (s.credit != 0) s.stageCredit();
        sy.sending = true;
        sy.taken += 1;
        std.mem.swap(std.ArrayList(u8), &s.wire, &s.spare);
        s.own = 0;
        sy.sending_since.store(since, .release);
        s.write_at = 0;
        var canceled: ?i64 = null;
        const ok = ok: {
            const was = if (sy.timed_writes) sy.io.swapCancelProtection(.blocked) else undefined;
            defer if (sy.timed_writes) {
                _ = sy.io.swapCancelProtection(was);
            };
            sy.unlock();
            defer sy.lock();
            const bytes = s.spare.items;
            if (how == .away and !sy.timed_writes) break :ok s.writeAway(sy.io, bytes, since);
            // Either its task's cancelation ends it, or somebody has a clock.
            if (s.writeOut(bytes, bytes.len)) break :ok true;
            const h = sy.resume_write orelse break :ok false;
            if (!h.func(h.ctx)) break :ok false;
            canceled = awakeMs(sy.io);
            // Not to cut a frame: the others need the connection.
            break :ok s.writeAway(sy.io, bytes, canceled.?);
        };
        if (!ok and how == .live and canceled == null) {
            if (if (sy.write_canceled) |h| h.func(h.ctx) else false) canceled = awakeMs(sy.io) else s.readRest();
        }
        sy.sending_since.store(0, .release);
        sy.sending = false;
        sy.sent = sy.taken;
        s.spare.clearRetainingCapacity();
        if (s.wipe_spare) zeroize(s.spare.unusedCapacitySlice());
        s.wipe_spare = false;
        if (!ok) s.endSending() catch {};
        sy.turned.broadcast(sy.io);
        return if (canceled) |at| .{ .canceled = at } else if (ok) .sent else .lost;
    }

    /// After a write that failed, before the session does: a server that answers
    /// before it has the whole request and closes makes the write fail, and its
    /// answer is in the transport still, which nobody reads after this. When
    /// another task reads, that one has it and is waited for (`awaitReader`).
    /// Not without `read_canceled`: a read
    /// that no cancelation ends would hold this task. Not for long, since what is
    /// not here yet will not come, and no place to be canceled in, as `writeAway`.
    fn readRest(s: *Session) void {
        const sy = s.sync.?;
        if (s.broken != null) return;
        // One clock for the wait and for the read after it.
        const until: std.Io.Clock.Timestamp = .fromNow(sy.io, .{ .raw = .fromMilliseconds(s.rest_ms), .clock = .awake });
        if (sy.reading or sy.own_reader) {
            s.awaitReader(until);
            // A reader that left without the end of the transport: the rest
            // is read here, as with no reader.
            if (s.broken != null or sy.reading or sy.own_reader) return;
        }
        if (sy.read_canceled == null) return;
        const was = sy.io.swapCancelProtection(.blocked);
        defer _ = sy.io.swapCancelProtection(was);
        sy.reading = true;
        defer sy.reading = false;
        while (until.durationFromNow(sy.io).raw.nanoseconds > 0) {
            sy.unlock();
            const more = s.readBy(until);
            sy.lock();
            if (!more) break;
            s.feed() catch break;
        }
        // If it was canceled, then by the clock.
        const h = sy.read_canceled.?;
        _ = h.func(h.ctx);
    }

    /// `readRest` when another task reads: the answer that made the write fail
    /// is with that task, or on its way to it, and the call that wrote would
    /// be told of a loss before it is folded (a PUT went out again then, a
    /// POST was `error.RequestLost`). So the writer waits until the reader has
    /// come to the end of the transport, which breaks the session, and
    /// until `until` at the most (`rest_ms`): a reader that stands in a read
    /// with nothing to come is then ended by the caller (`endSending`).
    ///
    /// Who waits for whom: this task still has the turn (`Sync.sending`), so a
    /// reader that has answers or credit leaves them staged and reads on; one
    /// that waits for the turn's end first (`flushMore`) does so for
    /// `relief_ms`, less than this wait. Nobody waits for this task without a
    /// clock. It counts among those at `progress` (`Sync.following`), where
    /// nobody relies on it: only the task that has the turn asks who follows,
    /// and that is this one.
    fn awaitReader(s: *Session, until: std.Io.Clock.Timestamp) void {
        const sy = s.sync.?;
        const was = sy.io.swapCancelProtection(.blocked);
        defer _ = sy.io.swapCancelProtection(was);
        sy.following += 1;
        defer sy.following -= 1;
        while (s.broken == null and (sy.reading or sy.own_reader)) {
            sy.progress.waitTimeout(sy.io, &sy.mutex, .{ .deadline = until }) catch {};
            if (until.durationFromNow(sy.io).raw.nanoseconds <= 0) {
                // A wait whose time is over may have taken a wake-up along
                // that was meant for another one (`flushMore`).
                sy.progress.broadcast(sy.io);
                return;
            }
        }
    }

    fn readBy(s: *Session, until: std.Io.Clock.Timestamp) bool {
        const io = s.sync.?.io;
        var done: std.Io.Event = .unset;
        var task = io.concurrent(readAndTell, .{ s, io, &done }) catch return false;
        done.waitTimeout(io, .{ .deadline = until }) catch {};
        return task.cancel(io);
    }

    fn readAndTell(s: *Session, io: std.Io, done: *std.Io.Event) bool {
        defer done.set(io);
        return if (s.in.peekGreedy(1)) |_| true else |_| false;
    }

    /// Nothing more goes out of a shared session, and its transport ends. The
    /// error is the one for the call that wrote.
    fn endSending(s: *Session) error{WriteFailed}!void {
        const sy = s.sync.?;
        s.unsendable = true;
        s.latch(error.ConnectionClosed);
        s.wire.clearRetainingCapacity(); // if it was broken before
        s.credit = 0;
        if (sy.write_failed) |h| {
            const was = sy.io.swapCancelProtection(.blocked);
            defer _ = sy.io.swapCancelProtection(was);
            h.func(h.ctx);
        }
        return error.WriteFailed;
    }

    /// Give `out` what it has not yet of `bytes` (`write_at`), `piece` at a time.
    fn writeOut(s: *Session, bytes: []const u8, piece: usize) bool {
        var at = s.write_at;
        while (at < bytes.len) {
            const rest = bytes[at..];
            at += s.out.write(rest[0..@min(rest.len, piece)]) catch return false;
            @atomicStore(usize, &s.write_at, at, .monotonic);
        }
        s.out.flush() catch return false;
        return true;
    }

    /// `writeOut` that is over when nothing has left for `away_ms`, or
    /// `away_max_ms` after `began`, and no place to be canceled in: a task of its
    /// own writes, and is canceled when the time is up. False without a write if
    /// there is no room for one more task: nothing would end it, and a cancel that
    /// may not return is worse than a lost connection.
    fn writeAway(s: *Session, io: std.Io, bytes: []const u8, began: i64) bool {
        const was = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(was);
        var done: std.Io.Event = .unset;
        var task = io.concurrent(writeAndTell, .{ s, io, bytes, &done }) catch {
            // One thread for everything: nobody cancels, and it is as it was.
            return builtin.single_threaded and s.writeOut(bytes, away_piece);
        };
        var seen = s.octetsLeft();
        var since = awakeMs(io);
        while (true) {
            done.waitTimeout(io, .{ .deadline = .fromNow(io, .{ .raw = .fromMilliseconds(away_look_ms), .clock = .awake }) }) catch {};
            if (done.isSet()) break;
            const now = awakeMs(io);
            const next = s.octetsLeft();
            if (!std.meta.eql(next, seen)) {
                seen = next;
                since = now;
            }
            if (now - since >= away_ms or now - began >= s.away_max_ms) break;
        }
        const ok = task.cancel(io);
        s.clock_ended = !ok;
        return ok;
    }

    /// When this changes, octets have left: `out` took some, or the peer.
    const Left = struct { at: usize, unsent: ?usize };

    fn octetsLeft(s: *Session) Left {
        const h = if (s.sync) |sy| sy.unsent else null;
        return .{
            .at = @atomicLoad(usize, &s.write_at, .monotonic),
            .unsent = if (h) |u| u.func(u.ctx) else null,
        };
    }

    fn writeAndTell(s: *Session, io: std.Io, bytes: []const u8, done: *std.Io.Event) bool {
        defer done.set(io);
        return s.writeOut(bytes, away_piece);
    }

    fn stageCredit(s: *Session) void {
        const n = s.credit;
        s.credit = 0;
        s.stageGrant(0, n);
        for (s.streams.keys(), s.streams.values()) |id, *p| if (p.credit != 0) {
            const m = p.credit;
            p.credit = 0;
            if (!p.end and p.rst == null) s.stageGrant(id, m);
        };
    }

    // ── incremental receive ─────────────────────────────────────────────────

    /// Block until the response **head** for `sid` arrives (interim 1xx
    /// responses are skipped, §8.1) and return it — status and headers,
    /// without waiting for a single body octet. Idempotent: the head is
    /// borrowed from the session, not moved out of it (see `Head`).
    pub fn awaitHead(s: *Session, sid: u31) Error!Head {
        try s.waitHead(sid);
        const p = s.streams.getPtr(sid) orelse return error.UnknownStream;
        const headers = p.headers orelse return error.MalformedResponse;
        const status = statusOf(headers) orelse return error.MalformedResponse;
        return .{ .status = status, .headers = headers };
    }

    /// The next interim response of `sid`, waiting for it; null once the final head
    /// is here (`awaitHead`). For a stream opened with `StreamOptions.interim`,
    /// before anything else is asked of it. The caller frees the list
    /// (`deinit(gpa)`), whose first field is `:status`, wherever the server put it.
    pub fn nextInterim(s: *Session, sid: u31) Error!?hpack.HeaderList {
        try s.waitHeadOr(sid, true);
        const p = s.streams.getPtr(sid) orelse return error.UnknownStream;
        if (p.interims.items.len == 0) return null;
        return p.interims.orderedRemove(0);
    }

    /// Copy up to `buf.len` octets of the response body into `buf` and
    /// return how many; **0 means the body is complete** (END_STREAM seen —
    /// so any trailer section has already arrived and `trailers` is final).
    /// Blocks only when nothing has arrived yet, so a slow producer is
    /// observed chunk by chunk rather than at the end.
    ///
    /// ## Why the WINDOW_UPDATE is owed here, on consumption
    ///
    /// The receive window is the *only* backpressure this client has. An
    /// octet that has arrived but has not been read is still sitting in our
    /// memory, so re-advertising its credit the moment it lands (which is
    /// what a whole-body buffering client can get away with) would claim
    /// capacity we are still using: the peer would keep sending as fast as
    /// it likes and our buffer, not the window, would become the only
    /// limit — an unbounded one. Replenishing as the caller *consumes*
    /// makes "credit outstanding" mean "buffer space actually free", which
    /// is the property §5.2 exists to give.
    ///
    /// A caller who stops reading shuts the window of this stream and no other:
    /// the connection's window is larger (`Options.connection_window`), and the
    /// streams' own windows bound what is held, one window for each open
    /// request. Until 2026-12-25 the connection's window was no larger than one
    /// stream's, so that one response left unread stopped all of them; a larger
    /// one is no early credit, since it promises nothing a stream's window does
    /// not hold back.
    ///
    /// Two corollaries this implementation honours: octets we *discard*
    /// (data for a reset or already-released stream) are credited back
    /// immediately, because we are not holding those (§6.9.1 — a receiver
    /// must account for data it discards, or the connection window leaks);
    /// and the stream-level grant is skipped once the stream has ended,
    /// where more credit would be pointless.
    ///
    /// A body that is not as long as its `content-length` says is no whole one
    /// (§8.1.1): the octets that are right are handed over, then the read fails
    /// `error.MalformedResponse` in place of the end.
    ///
    /// `readBody` hands the bytes to the caller and drops them from the
    /// session, so it and `awaitResponse` are alternatives on one stream,
    /// not a pair: an `awaitResponse` after a partial `readBody` returns
    /// only what was left.
    pub fn readBody(s: *Session, sid: u31, buf: []u8) Error!usize {
        // 0 is reserved for "the body is complete", so an empty sink is
        // refused rather than read as a very short read (same convention as
        // `h2.Connection.sendWindowUpdate`'s non-zero increment).
        if (buf.len == 0) return error.EmptyBuffer;
        // A response is HEADERS-then-DATA (§8.1), so body octets are never
        // handed over before the head they belong to. That is free against a
        // conforming peer and load-bearing against one that is not: this
        // layer accepts a DATA frame that arrives before any HEADERS, and
        // without this a streaming caller would be processing a payload
        // whose status it has never seen. (The buffered surface was always
        // immune — it demands the head at collection time.) Nothing is lost:
        // the octets stay buffered until the head arrives, or the read fails
        // with the transport when it never does.
        try s.waitHead(sid);
        const head_seen = s.streams.getPtr(sid) orelse return error.UnknownStream;
        if (head_seen.headers == null) return error.MalformedResponse;
        if (!try s.waitBody(sid)) return 0;
        const p = s.streams.getPtr(sid).?;
        const src = p.unread();
        const n = @min(buf.len, src.len);
        @memcpy(buf[0..n], src[0..n]);
        p.read_pos += n;
        p.reclaim();
        try s.grantConsumed(sid, n);
        return n;
    }

    /// The response **trailer section** (§8.1) once the stream has ended,
    /// else null — borrowed from the session like `Head.headers`. Kept
    /// distinct from `readBody` returning 0: "the body is done" and "there
    /// were trailers" are two different observations, and only the first
    /// tells you the stream is over.
    pub fn trailers(s: *const Session, sid: u31) ?hpack.HeaderList {
        const p = s.streams.getPtr(sid) orelse return null;
        return p.trailers;
    }

    /// Whether END_STREAM has been received on `sid` (false for unknown ids).
    pub fn ended(s: *const Session, sid: u31) bool {
        const p = s.streams.getPtr(sid) orelse return false;
        return p.end;
    }

    /// Body octets of `sid` received and not yet read (`readBody`); 0 for
    /// unknown ids. With `ended`: "the response has no body left at all".
    pub fn unreadLen(s: *const Session, sid: u31) usize {
        const p = s.streams.getPtr(sid) orelse return 0;
        return p.unread().len;
    }

    /// Limit how long a body wait on `sid` (`readBody`) may see nothing at
    /// all arrive on this stream — a head, DATA or trailer frame of THIS
    /// stream restarts it; other streams' traffic and the socket's do not.
    /// At the limit the wait cancels the stream (RST_STREAM CANCEL) and fails
    /// `error.Timeout`; the session and its other streams carry on. 0 = no
    /// limit. Only for a shared session (`share`: it needs the `Sync`'s `Io`
    /// for the clock); on a single-owner session it has no effect.
    pub fn setStallLimit(s: *Session, sid: u31, ms: u32) void {
        if (s.streams.getPtr(sid)) |p| p.stall_ms = ms;
    }

    /// The time by which `sid` has to be over: a call that would wait past it
    /// (`awaitHead`, `readBody`, a `sendData` with a shut window) cancels the
    /// stream (RST_STREAM CANCEL) and fails `error.Timeout`; what has arrived
    /// is delivered first. The session and its other streams carry on. null
    /// takes the deadline away. For a shared session only, as
    /// `setStallLimit`; a call that reads the transport itself keeps it only
    /// over a transport that honours `Sync.read_deadline`.
    pub fn setDeadline(s: *Session, sid: u31, at: ?std.Io.Clock.Timestamp) void {
        if (s.streams.getPtr(sid)) |p| p.deadline = at;
        // A send that waits for another task's turn looks at its clock again.
        if (s.sync) |sy| sy.turned.broadcast(sy.io);
    }

    /// One turn of the connection's reading, for a task whose only work that
    /// is: wait until something arrives, fold it into the streams, answer
    /// PING and SETTINGS, wake whoever waits (`Sync`). A session with such a
    /// task sees a GOAWAY, a PING and the end of the connection when they
    /// come, not when the next request looks. The calls on the streams then
    /// never read themselves, as long as the task polls again before it lets
    /// go of the `Sync`'s mutex; with `Sync.own_reader` in any case. If another
    /// call is the reader already, waits for that one's turn to end.
    pub fn poll(s: *Session) Error!void {
        const own = if (s.sync) |sy| sy.own_reader else false;
        return s.pumpAs(null, own) catch |err| {
            // Nobody else reads: who waits would wait for ever.
            if (own and s.broken == null) s.latch(error.ConnectionClosed);
            return err;
        };
    }

    /// Whether a shared session carries nothing and nobody reads or writes it:
    /// its owner may look at the transport itself then (`lost`, `pollFor`),
    /// before the next request goes to it. **Caller holds the lock.**
    pub fn isQuiet(s: *const Session) bool {
        const sy = s.sync orelse return false;
        return s.broken == null and s.goaway == null and s.streams.count() == 0 and
            !sy.reading and !sy.own_reader and !sy.sending and sy.waiting == 0 and sy.following == 0;
    }

    /// The owner of the transport found it closed while the session was quiet
    /// (`isQuiet`): no request is sent to it any more. Without it the next
    /// request would be the one to find out, and one that may not be repeated
    /// would be lost. **Caller holds the lock.**
    pub fn lost(s: *Session) void {
        s.latch(error.ConnectionClosed);
    }

    /// `poll` that gives up after `ms` when nothing whole has arrived: for an
    /// owner that saw octets on the transport of a quiet session (`isQuiet`).
    /// A GOAWAY among them is known when this returns, and so is the end of
    /// the connection. A shared session whose reads have a clock
    /// (`Sync.read_arm`); another one waits as `poll` does. **Caller holds the
    /// lock.**
    pub fn pollFor(s: *Session, ms: u32) error{Canceled}!void {
        const sy = s.sync orelse return;
        // Whatever else it failed with is latched, for whoever asks next.
        s.pumpUntil(.fromNow(sy.io, .{ .raw = .fromMilliseconds(ms), .clock = .awake })) catch |err| {
            if (err == error.Canceled) return error.Canceled;
        };
    }

    /// Abort `sid` with RST_STREAM (§6.4) and release its state — for a
    /// download the caller no longer wants, or an upload it is giving up
    /// on. Other streams are untouched. Best effort: a dead session just
    /// drops the state. Another task that sends or waits on this stream returns
    /// with `error.UnknownStream`; nothing of the stream follows the reset.
    ///
    /// On a session that broke it only drops the state.
    pub fn cancel(s: *Session, sid: u31, code: h2.ErrorCode) void {
        if (!s.streams.contains(sid)) return;
        s.stageReset(sid, code);
        s.dropStream(sid); // also returns the unread octets' §6.9 credit
        s.wakeAll();
    }

    fn wakeAll(s: *Session) void {
        const sy = s.sync orelse return;
        sy.turned.broadcast(sy.io);
        sy.progress.broadcast(sy.io);
    }

    /// Whether nothing of the request on `sid` was given to the transport, and
    /// nothing will be: the session broke while its head waited for a turn
    /// (`Sync`). It can be made again on another connection, whatever its
    /// method. False also when that is not known.
    pub fn neverSent(s: *const Session, sid: u31) bool {
        const p = s.streams.getPtr(sid) orelse return false;
        return s.broken != null and p.turn > s.broken_at;
    }

    /// Ask the server for a sign of life (§6.7). The answer is not waited for:
    /// whoever reads the connection sees it.
    pub fn ping(s: *Session) void {
        if (s.broken != null) return;
        s.conn.sendPing(&s.wire, @splat(0)) catch return;
        s.flushAway();
    }

    /// Release a finished stream's state. Idempotent; unknown ids are a
    /// no-op. `awaitResponse` does this for you — a streaming caller must
    /// do it once `readBody` has returned 0 and the trailers were read.
    pub fn release(s: *Session, sid: u31) void {
        s.dropStream(sid);
    }

    /// `release` for a stream that the peer has ended and this side has not, a
    /// tunnel say: END_STREAM is the last word, no reset. Waits for no window, as
    /// `closeSend` may, and is no place to be canceled in.
    pub fn releaseEnding(s: *Session, sid: u31) void {
        _ = s.stageData(sid, "", true, 0) catch {};
        if (s.sendEnded(sid)) s.dropStream(sid) else s.cancel(sid, .cancel);
    }

    /// Block (pumping the connection — which advances *all* streams) until
    /// the response for `stream_id` is complete, then hand it over. Each
    /// stream id can be collected once; order is the caller's choice.
    ///
    /// The buffered surface, written on the incremental one: await the head,
    /// consume the body as it arrives (so the §6.9 replenishment is the very
    /// same consumption-driven path `readBody` uses — a whole-body caller
    /// simply consumes everything), then take ownership of the accumulated
    /// bytes and the trailers.
    pub fn awaitResponse(s: *Session, stream_id: u31) Error!Response {
        return s.awaitResponseCapped(stream_id, s.max_response_body_bytes);
    }

    /// `awaitResponse` with this call's own body cap in place of
    /// `Options.max_response_body_bytes` (null = unlimited).
    pub fn awaitResponseCapped(s: *Session, stream_id: u31, max_body: ?u64) Error!Response {
        const head = try s.awaitHead(stream_id);
        const status = head.status;
        s.streams.getPtr(stream_id).?.dropRead(); // `readBody` had that
        // Consume in place: the per-stream buffer *is* the accumulator, so
        // this costs no copy — only the read cursor advances, which is what
        // grants the window credit back.
        while (try s.waitBody(stream_id)) {
            const p = s.streams.getPtr(stream_id).?;
            if (max_body) |cap| if (p.body.items.len > cap) {
                s.cancel(stream_id, .cancel);
                return error.BodyTooLarge;
            };
            const n = p.unread().len;
            p.read_pos += n;
            try s.grantConsumed(stream_id, n);
        }
        // The last DATA (END_STREAM) lands without another loop turn.
        if (max_body) |cap| if (s.streams.getPtr(stream_id).?.body.items.len > cap) {
            s.release(stream_id);
            return error.BodyTooLarge;
        };
        var pending = s.streams.fetchOrderedRemove(stream_id).?.value;
        errdefer pending.deinit(s.gpa);
        const headers = pending.headers.?;
        const body = try pending.body.toOwnedSlice(s.gpa);
        return .{
            .status = status,
            .headers = headers,
            .body = body,
            .trailers = pending.trailers,
        };
    }

    // ── internals ───────────────────────────────────────────────────────────

    /// Block until `sid` has a response head, or fails. Shared by
    /// `awaitHead` and `awaitResponse`.
    fn waitHead(s: *Session, sid: u31) Error!void {
        return s.waitHeadOr(sid, false);
    }

    /// `interim`: or until an interim one is kept.
    fn waitHeadOr(s: *Session, sid: u31, interim: bool) Error!void {
        while (true) {
            const p = s.streams.getPtr(sid) orelse return error.UnknownStream;
            if (p.malformed) {
                s.dropStream(sid);
                return error.MalformedResponse;
            }
            // A head that arrived is told before the loss that came behind it
            // (`waitBody` does the same for the body).
            if (p.headers != null or (interim and p.interims.items.len != 0)) return;
            if (p.rst) |code| {
                s.forget(sid);
                const err = s.leave(error.StreamReset); // may let others go on in between
                s.last_reset_code = code;
                return err;
            }
            if (p.refused) {
                s.forget(sid);
                return s.leave(error.StreamRefused);
            }
            // `end` without headers is a headerless response: let the caller
            // surface it as MalformedResponse rather than block forever.
            if (p.end) return;
            if (s.broken) |e| return p.lost orelse e;
            const until = try s.untilDeadline(sid);
            // A connection that broke may have brought it with its last octets.
            s.pumpUntil(until) catch |e| {
                if (s.broken == null or e == error.Canceled) return e;
                if (s.streams.getPtr(sid)) |q| q.lost = e;
            };
        }
    }

    /// How long a wait on `sid` may last (null = no limit). At the deadline:
    /// the stream is canceled, `error.Timeout`. Asked only when nothing is
    /// there to deliver.
    fn untilDeadline(s: *Session, sid: u31) error{Timeout}!?std.Io.Clock.Timestamp {
        const sy = s.sync orelse return null;
        const p = s.streams.getPtr(sid) orelse return null;
        const at = p.deadline orelse return null;
        if (at.durationFromNow(sy.io).raw.nanoseconds > 0) return at;
        s.cancel(sid, .cancel);
        return error.Timeout;
    }

    /// Block until `sid` has unread body octets (→ true) or the response has
    /// ended (→ false). The single place where "more body" and "stream over"
    /// are decided, so both surfaces agree.
    fn waitBody(s: *Session, sid: u31) Error!bool {
        var limit_at: ?std.Io.Clock.Timestamp = null;
        var seen: u32 = 0;
        while (true) {
            const p = s.streams.getPtr(sid) orelse return error.UnknownStream;
            if (p.malformed) { // its trailer section
                s.dropStream(sid);
                return error.MalformedResponse;
            }
            // What arrived before a loss is delivered before the loss is told,
            // as on HTTP/1.1. The body still ends in an error, never in an end.
            if (p.read_pos < p.body.items.len) return true;
            if (p.rst) |code| {
                const cut = p.cut;
                s.dropStream(sid); // as in `waitHeadOr`
                if (!cut) s.last_reset_code = code;
                return if (cut) error.MalformedResponse else error.StreamReset;
            }
            if (p.refused) {
                s.dropStream(sid);
                return error.StreamRefused;
            }
            // Only END_STREAM ends the body — a lull in the DATA frames does
            // not, and neither does a trailer section that has not landed
            // yet. Reporting "done" any earlier would let a caller act on a
            // truncated body and miss the trailers entirely.
            if (p.end) return false;
            if (s.broken) |e| return p.lost orelse e;
            // The stream's own stall clock (`setStallLimit`): restarted by
            // anything that lands on THIS stream, not by the socket or by
            // other streams' traffic.
            if (p.stall_ms != 0) if (s.sync) |sy| {
                if (limit_at == null or p.activity != seen) {
                    seen = p.activity;
                    limit_at = .fromNow(sy.io, .{ .raw = .fromMilliseconds(p.stall_ms), .clock = .awake });
                }
                if (limit_at.?.durationFromNow(sy.io).raw.nanoseconds <= 0) {
                    s.cancel(sid, .cancel);
                    return error.Timeout;
                }
            };
            const deadline = try s.untilDeadline(sid);
            // Both only on a shared session; the clocks may differ.
            const deadline_first = limit_at == null or deadline != null and
                deadline.?.durationFromNow(s.sync.?.io).raw.nanoseconds < limit_at.?.durationFromNow(s.sync.?.io).raw.nanoseconds;
            s.pumpUntil(if (deadline_first) deadline else limit_at) catch |e| {
                if (s.broken == null or e == error.Canceled) return e;
                if (s.streams.getPtr(sid)) |q| q.lost = e;
            };
        }
    }

    /// Return `n` octets of receive-window credit for `sid` after the caller
    /// has taken them (§6.9). See `readBody` for why this is on consumption.
    /// Fails only with the cancelation that ended the write: it is used up, and
    /// nobody else would tell it.
    fn grantConsumed(s: *Session, sid: u31, n: usize) error{Canceled}!void {
        if (n == 0) return;
        const stream_open = if (s.streams.getPtr(sid)) |p| !p.end and p.rst == null else false;
        s.grant(0, n);
        // A stream that already ended, or was reset, will never be sent more DATA; credit
        // on it would be dead weight (and the peer may have closed it).
        if (stream_open) s.grant(sid, n);
        s.flushMore() catch |err| if (err == error.Canceled) return error.Canceled;
    }

    /// Stage WINDOW_UPDATE(s) worth `n` octets for `id` (0 = connection).
    /// Split so that a single consumption larger than 2^31-1 is impossible
    /// to mis-encode.
    /// While another task sends the credit is added up instead.
    fn grant(s: *Session, id: u31, n: usize) void {
        if (n == 0 or s.broken != null) return;
        if (s.sync) |sy| if (sy.sending) {
            if (id == 0) {
                s.credit += n;
            } else if (s.streams.getPtr(id)) |p| p.credit += n;
            return;
        };
        s.stageGrant(id, n);
    }

    fn stageGrant(s: *Session, id: u31, n: usize) void {
        var left = n;
        while (left != 0) {
            const inc: u31 = @intCast(@min(left, @as(usize, h2.max_window_size)));
            s.conn.sendWindowUpdate(&s.wire, id, inc) catch return;
            left -= inc;
        }
    }

    /// Block for at least one byte, feed everything buffered to the h2
    /// state machine, fold events into the demux table and flush replies
    /// (SETTINGS/PING ACKs, WINDOW_UPDATEs). Stream-scoped violations
    /// answer RST_STREAM and only fail that stream (§5.4.2);
    /// connection-scoped ones answer GOAWAY and latch `broken` (§5.4.1).
    fn pump(s: *Session) Error!void {
        return s.pumpUntil(null);
    }

    /// `pump` that gives up waiting at `until` (shared sessions only; null =
    /// no limit): returns normally when the time came with nothing new, and
    /// the caller looks at its stream and its clock again. A follower waits
    /// on `progress` with that time, so its deadline is kept whatever the
    /// leader is doing; a leader reads the transport with the time that
    /// REMAINS (`Sync.read_deadline`) and, if the read gave up on it, fails
    /// nothing: the bytes of a half-read record or frame stay buffered and
    /// the next leader repeats the read.
    fn pumpUntil(s: *Session, until: ?std.Io.Clock.Timestamp) Error!void {
        return s.pumpAs(until, false);
    }

    /// `own`: for the task of `Sync.own_reader`.
    fn pumpAs(s: *Session, until: ?std.Io.Clock.Timestamp, own: bool) Error!void {
        if (s.broken) |e| return e;
        if (s.sync) |sy| {
            // Left by a sender whose turn was over: first that, since what this
            // call waits for may be the answer to it.
            if (s.hasStaged() and !sy.sending and sy.waiting == 0) return s.flushWire();
            if (sy.reading or (sy.own_reader and !own)) {
                // Another task reads: its progress may be ours. The caller
                // looks at its stream again either way. A cancelation of
                // this task ends its wait, not the session.
                const limit: std.Io.Timeout = if (until) |d| .{ .deadline = d } else .none;
                sy.following += 1;
                const woken = sy.progress.waitTimeout(sy.io, &sy.mutex, limit);
                sy.following -= 1;
                woken catch |err| switch (err) {
                    error.Timeout => {},
                    error.Canceled => {
                        s.leaveStaged();
                        return error.Canceled;
                    },
                };
                return s.flushWire(); // this call may have what it waited for
            }
            sy.reading = true;
            sy.reads += 1;
            sy.read_deadline = until;
            sy.read_timed_out = false;
            if (until != null) if (sy.read_arm) |a| a.func(a.ctx);
            sy.unlock();
            const got = s.in.peekGreedy(1);
            sy.lock();
            sy.read_deadline = null;
            // `reading` stays until the frames are folded: another reader would
            // overtake them.
            const folded = if (got) |_| s.feed() else |_| s.readFailed(sy);
            sy.reading = false;
            // Every waiter looks again: at the folded frames, or at
            // the latched failure, or to become the next reader. Before
            // the answers go out, which may take its time.
            sy.progress.broadcast(sy.io);
            // Never a wait for the task that writes: nobody would read then.
            if (folded) |_| {} else |err| if (err == error.Canceled) {
                s.leaveStaged();
                return err;
            }
            s.flushWire() catch |err| {
                // Its cancelation is used up: more than what the read failed with.
                if (err == error.Canceled) return err;
                try folded;
                return err;
            };
            return folded;
        }
        _ = s.in.peekGreedy(1) catch return s.fail(error.ConnectionClosed);
        return s.feed();
    }

    /// What a failed read of a shared session's transport means.
    fn readFailed(s: *Session, sy: *Sync) Error!void {
        if (sy.read_canceled) |rc| if (rc.func(rc.ctx)) return error.Canceled;
        // The leader's own limit ran out with no byte taken: nothing
        // to latch; `waitBody` ends this stream and the next waiter
        // takes over the read.
        if (sy.read_timed_out) {
            sy.read_timed_out = false;
            return;
        }
        return s.fail(error.ConnectionClosed);
    }

    /// The answers to what was fed: a shared session sends them when all of it
    /// is folded, with the lock let go.
    fn sendAnswers(s: *Session) Error!void {
        if (s.sync == null) try s.flushWire();
    }

    /// `pump`'s second half: what `in` holds, through the h2 state machine.
    fn feed(s: *Session) Error!void {
        const bytes = s.in.buffered();
        var chunk: []const u8 = bytes;
        s.in.toss(bytes.len);
        while (true) {
            const res = s.conn.recv(chunk, &s.wire, &s.events);
            chunk = ""; // continuation rounds only drain the internal buffer
            s.processEvents() catch return s.fail(error.OutOfMemory);
            try s.sendAnswers();
            if (res) |_| {
                return;
            } else |err| {
                if (err == error.OutOfMemory) return s.fail(error.OutOfMemory);
                if (s.conn.recoverStreamError()) |v| {
                    h2.encodeRstStream(s.gpa, &s.wire, v.stream_id, v.code) catch
                        return s.fail(error.OutOfMemory);
                    if (s.streams.getPtr(v.stream_id)) |p| {
                        if (!p.end) p.rst = v.code;
                    }
                    try s.sendAnswers();
                    continue; // drain frames buffered behind the bad one
                }
                const v = s.conn.violation orelse return s.fail(error.ProtocolError);
                const failed = s.failSaying(v.code, error.ProtocolError);
                s.sendAnswers() catch {};
                return failed;
            }
        }
    }

    fn processEvents(s: *Session) Allocator.Error!void {
        defer s.events.clearRetainingCapacity();
        var i: usize = 0;
        errdefer for (s.events.items[i..]) |*ev| ev.deinit(s.gpa);
        while (i < s.events.items.len) : (i += 1) {
            switch (s.events.items[i]) {
                .headers => |*hd| {
                    const p = s.streams.getPtr(hd.stream_id) orelse {
                        hd.headers.deinit(s.gpa); // collected/dropped stream
                        continue;
                    };
                    p.activity +%= 1;
                    if (p.malformed or p.cut) {
                        hd.headers.deinit(s.gpa); // the stream is already reset
                        continue;
                    }
                    if (p.headers == null) {
                        const st = statusOf(hd.headers) orelse 0;
                        if (st == 101 or (st >= 100 and st < 200 and hd.end_stream)) {
                            // HTTP/2 has no 101 (§8.6), and an interim response does not end
                            // the stream (§8.1): malformed.
                            hd.headers.deinit(s.gpa);
                            s.refuseResponse(p, hd.stream_id);
                        } else if (st >= 100 and st < 200) {
                            // Interim (§8.1), with no end to them: as over HTTP/1.1.
                            p.interim_count += 1;
                            if (p.interim_count > max_interim_heads or !fieldsValid(hd.headers)) {
                                hd.headers.deinit(s.gpa);
                                s.refuseResponse(p, hd.stream_id);
                            } else if (p.keep_interim) {
                                statusFirst(hd.headers);
                                try p.interims.append(s.gpa, hd.headers); // ownership moves
                            } else hd.headers.deinit(s.gpa);
                        } else if (!fieldsValid(hd.headers)) {
                            // §8.2.1/§8.1.1: a field name with an uppercase
                            // letter or a byte outside a token, or a value
                            // with CR/LF/NUL, makes the response malformed
                            // -- a stream error. `Client` (`headFromFields`)
                            // and the proxy's `setHeader` refuse the same
                            // bytes; a direct user of this session must not
                            // see them raw either. Same recovery as a
                            // refused push: RST_STREAM, later DATA discarded.
                            hd.headers.deinit(s.gpa);
                            s.refuseResponse(p, hd.stream_id);
                        } else {
                            p.headers = hd.headers; // ownership moves
                            p.promise(st, hd.headers);
                            // DATA ahead of the head counts too.
                            if (p.owed) |*owed| {
                                const right: usize = @intCast(@min(p.body.items.len, owed.*));
                                const over = p.body.items.len - right;
                                owed.* -= right;
                                if (over != 0) {
                                    p.body.shrinkRetainingCapacity(right);
                                    s.grant(0, over);
                                    s.cutBody(p, hd.stream_id);
                                }
                            }
                        }
                    } else if (p.trailers == null and hd.end_stream and !containsPseudoHeader(hd.headers) and fieldsValid(hd.headers)) {
                        p.trailers = hd.headers; // the trailer section (§8.1); ownership moves
                    } else {
                        // Pseudo-header fields (a second `:status` would override
                        // the one the caller acts on), an invalid field, or a
                        // block that does not end the stream: malformed as the
                        // head would be (§8.1, §8.1.1). `h2` checks the last only
                        // for a server, because 1xx heads may come first here.
                        hd.headers.deinit(s.gpa);
                        s.refuseResponse(p, hd.stream_id);
                    }
                    if (hd.end_stream and !p.malformed and !p.cut) s.endBody(p, hd.stream_id);
                },
                .data => |d| {
                    // NO window replenishment here: arrival is not
                    // consumption. These octets are now in our buffer, and
                    // the credit for them is returned when the caller takes
                    // them (`grantConsumed`, called from `readBody` /
                    // `awaitResponse`) — see `readBody`'s doc comment.
                    const held = held: {
                        const p = s.streams.getPtr(d.stream_id) orelse break :held 0;
                        if (p.rst != null) break :held 0; // stream already dead
                        const right: usize = @intCast(@min(d.data.len, p.owed orelse d.data.len));
                        try p.body.appendSlice(s.gpa, d.data[0..right]);
                        p.activity +%= 1;
                        if (p.owed) |*owed| owed.* -= right;
                        if (right != d.data.len) {
                            s.cutBody(p, d.stream_id); // past its `content-length`
                        } else if (d.end_stream) s.endBody(p, d.stream_id);
                        break :held right;
                    };
                    // …with one exception: octets we do NOT hold (unknown,
                    // collected or reset stream, or more than the head
                    // promised) are discarded right here,
                    // so their connection-level credit is free immediately.
                    // §6.9.1 — a receiver must account for data it discards
                    // or the connection window leaks shut.
                    s.grant(0, d.data.len - held);
                },
                .stream_reset => |r| {
                    if (s.streams.getPtr(r.stream_id)) |p| {
                        if (!p.end) p.rst = r.code;
                    }
                },
                .goaway => |g| {
                    var said: Goaway = .{ .last_stream_id = g.last_stream_id, .code = g.code };
                    said.debug_len = @intCast(@min(g.debug.len, said.debug_buf.len));
                    @memcpy(said.debug_buf[0..said.debug_len], g.debug[0..said.debug_len]);
                    s.goaway = said;
                    // §6.8: streams above last_stream_id were not processed
                    // — fail them as retryable; the rest keep going.
                    for (s.streams.keys()) |id| {
                        if (id > g.last_stream_id) {
                            const p = s.streams.getPtr(id).?;
                            if (!p.end) p.refused = true;
                        }
                    }
                    // Of those that wait for a turn too (`awaitSent`).
                    if (s.sync) |sy| sy.turned.broadcast(sy.io);
                },
                .push_promise => |*pp| {
                    // We do not surface pushes; refuse the promised stream
                    // (only reachable when Options enabled push, §6.6).
                    pp.headers.deinit(s.gpa);
                    s.conn.sendRstStream(&s.wire, pp.promised_id, .refused_stream) catch {};
                },
                // SETTINGS/PING are acknowledged by the layer; WINDOW_UPDATE
                // already raised the send windows; PRIORITY is advisory.
                else => {},
            }
        }
    }

    /// The response on `sid` is malformed (§8.1.1): a stream error. Whoever
    /// waits for it gets `error.MalformedResponse`; what still comes for it is
    /// discarded.
    fn refuseResponse(s: *Session, p: *Pending, sid: u31) void {
        p.malformed = true;
        p.rst = .protocol_error;
        s.conn.sendRstStream(&s.wire, sid, .protocol_error) catch {};
    }

    /// END_STREAM on `sid`: the body is whole, unless its head promised more.
    fn endBody(s: *Session, p: *Pending, sid: u31) void {
        if (p.owed) |owed| if (owed != 0) return s.cutBody(p, sid);
        p.end = true;
    }

    /// The body of `sid` is not as long as its `content-length` says: a stream
    /// error, told where the body would end (`Pending.cut`).
    fn cutBody(s: *Session, p: *Pending, sid: u31) void {
        p.cut = true;
        p.rst = .protocol_error;
        // Of a response that has no end.
        if (p.trailers) |*hl| hl.deinit(s.gpa);
        p.trailers = null;
        s.conn.sendRstStream(&s.wire, sid, .protocol_error) catch {};
    }

    /// Latch a connection-scoped failure; every later call repeats it.
    fn fail(s: *Session, e: Error) Error {
        s.latch(e);
        return e;
    }

    /// `fail`, and GOAWAY with `code` for the peer.
    fn failSaying(s: *Session, code: h2.ErrorCode, e: Error) Error {
        const failed = s.fail(e);
        s.conn.sendGoaway(&s.wire, code, "") catch {};
        return failed;
    }

    /// Whoever waits on a shared session hears of it now. What waits to be sent
    /// is dropped, so that a request whose loss is told does not go out after
    /// all (`neverSent`).
    fn latch(s: *Session, e: Error) void {
        if (s.broken != null) return;
        s.broken = e;
        if (s.sync) |sy| {
            s.broken_at = sy.taken;
            s.wire.clearRetainingCapacity();
            s.own = 0;
            s.credit = 0;
            sy.progress.broadcast(sy.io);
            sy.turned.broadcast(sy.io);
        }
    }

    /// One that is reset already is not reset again (§5.4.2).
    fn stageReset(s: *Session, sid: u31, code: h2.ErrorCode) void {
        const p = s.streams.getPtr(sid) orelse return;
        if (s.broken == null and p.rst == null) s.conn.sendRstStream(&s.wire, sid, code) catch {};
    }

    fn dropStream(s: *Session, id: u31) void {
        s.forget(id);
        s.flushAway();
    }

    fn forget(s: *Session, id: u31) void {
        if (s.streams.fetchOrderedRemove(id)) |kv| {
            var p = kv.value;
            // Octets received but never consumed are being thrown away now;
            // their connection-window credit is owed back or the shared
            // window shrinks by that much for the rest of the connection
            // (§6.9.1). Stream-level credit is moot — the stream is gone.
            s.grant(0, p.unread().len);
            p.deinit(s.gpa);
        }
    }
};

/// How many octets given to a connected socket its peer has not taken yet
/// (`Session.Sync.unsent`). Null where the system does not say: Linux only.
pub fn unsentOctets(socket: std.Io.net.Socket) ?usize {
    if (builtin.os.tag != .linux) return null;
    const linux = std.os.linux;
    var n: c_int = 0;
    if (linux.errno(linux.ioctl(socket.handle, linux.SIOCOUTQ, @intFromPtr(&n))) != .SUCCESS) return null;
    return @intCast(@max(0, n));
}

/// Milliseconds of the awake clock; never 0, which `Sync.sending_since` has a
/// meaning for.
fn awakeMs(io: std.Io) i64 {
    return @max(1, std.Io.Clock.awake.now(io).toMilliseconds());
}

/// The `:status` pseudo-header value (§8.3.2), or null when absent/invalid.
fn statusOf(list: hpack.HeaderList) ?u16 {
    for (list.fields) |f| {
        if (std.mem.eql(u8, f.name, ":status"))
            return std.fmt.parseInt(u16, f.value, 10) catch null;
    }
    return null;
}

/// Move `:status` to the front.
fn statusFirst(list: hpack.HeaderList) void {
    for (list.fields, 0..) |f, i| if (std.mem.eql(u8, f.name, ":status")) {
        @memmove(list.fields[1 .. i + 1], list.fields[0..i]);
        list.fields[0] = f;
        return;
    };
}

/// Are the regular (non-pseudo) fields of a decoded response block ones HTTP
/// can carry? RFC 9113 §8.2.1: a lowercase token name and a value without
/// CR, LF or NUL; the same rule `Client`'s h2 glue applies to a head. And
/// `content-length` is digits, the same on every line (§8.1.1).
fn fieldsValid(list: hpack.HeaderList) bool {
    var content_length: ?u64 = null;
    for (list.fields) |f| {
        if (f.name.len != 0 and f.name[0] == ':') continue;
        if (!h1.isToken(f.name) or !h1.isValidFieldValue(f.value)) return false;
        for (f.name) |b| if (std.ascii.isUpper(b)) return false;
        if (std.mem.eql(u8, f.name, "content-length")) {
            const n = h1.parseContentLengthStrict(f.value) catch return false;
            if (content_length) |prev| if (prev != n) return false;
            content_length = n;
        }
    }
    return true;
}

/// Whether a decoded field block contains any pseudo-header field. RFC 9113
/// §8.1 forbids them in a trailer section — a `:status` (or `:path`) turning
/// up after the response head is exactly the kind of late override an
/// intermediary might act on, so such a block is refused wholesale rather
/// than filtered field by field.
fn containsPseudoHeader(list: hpack.HeaderList) bool {
    for (list.fields) |f| {
        if (f.name.len != 0 and f.name[0] == ':') return true;
    }
    return false;
}

/// Connection-specific headers that must not cross into h2 (RFC 9113 §8.2.2).
fn isConnectionSpecific(name: []const u8) bool {
    const names = [_][]const u8{
        "connection", "transfer-encoding", "keep-alive", "proxy-connection", "upgrade",
    };
    for (names) |n| {
        if (std.ascii.eqlIgnoreCase(name, n)) return true;
    }
    return false;
}

// ── tests ───────────────────────────────────────────────────────────────────
//
// Offline: the session runs over fixed buffers. The happy paths dogfood the
// real h2c server engine (`h2_server.serve`) as the peer; the negative
// paths fabricate server bytes with an `h2.Connection` in server role (or
// raw frames) so RST_STREAM/GOAWAY/garbage arrive exactly as scripted.
// Socket loopback integration (via `Client.connectH2c`) lives in
// `Client.zig`.

const testing = std.testing;
const h2_server = @import("h2_server.zig");
const Server = @import("Server.zig");

fn testHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/method")) {
        try rw.writer().print("{t}|{s}", .{ req.method, req.methodName() });
    } else if (std.mem.eql(u8, req.path, "/hello")) {
        try rw.setHeader("Content-Type", "text/plain");
        if (req.query.len != 0) try rw.setHeader("X-Query", req.query);
        try rw.writeAll("hello");
    } else if (std.mem.eql(u8, req.path, "/echo")) {
        var buf: [512]u8 = undefined;
        var w: Writer = .fixed(&buf);
        _ = try req.reader().streamRemaining(&w);
        try rw.writeAll(w.buffered());
    } else if (std.mem.eql(u8, req.path, "/hdr")) {
        try rw.writeAll(req.header("x-custom") orelse "-");
    } else {
        rw.setStatus(404);
        try rw.writeAll("not found\n");
    }
}

/// Run the h2c server engine over the client bytes staged in `out`, then
/// point the session's reader at the server's reply.
fn serveStaged(in: *Reader, out: *const Writer, srv_out: []u8, opts: h2_server.Options) void {
    var srv_in: Reader = .fixed(out.buffered());
    var srv_w: Writer = .fixed(srv_out);
    h2_server.serve(testing.allocator, opts, &srv_in, &srv_w);
    in.* = .fixed(srv_w.buffered());
}

test "h2 client: a :path, :authority or header that fails §8.2.1/§8.3.1 is InvalidHeader, and nothing is framed" {
    // The outbound rule mirrors `h2_server`'s inbound one, so this client
    // can never be the peer that sends what that server resets — and a
    // proxy forwarding over h2 (`h2_upstream`) cannot relay a request line
    // its h1 side would have refused.
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    const framed_before = out.buffered().len; // the preface + SETTINGS

    try testing.expectError(error.InvalidHeader, s.request(.get, "/a\r\nx-injected: yes", .{ .authority = "t" }));
    try testing.expectError(error.InvalidHeader, s.request(.get, "/a HTTP/1.1", .{ .authority = "t" }));
    try testing.expectError(error.InvalidHeader, s.request(.get, "/a\x00", .{ .authority = "t" }));
    try testing.expectError(error.InvalidHeader, s.request(.get, "", .{ .authority = "t" }));
    try testing.expectError(error.InvalidHeader, s.request(.get, "/hello", .{ .authority = "t\r\nx: y" }));
    try testing.expectError(error.InvalidHeader, s.request(.get, "/hello", .{ .authority = "t", .scheme = "ht tp" }));
    try testing.expectError(error.InvalidHeader, s.request(.get, "/hello", .{
        .authority = "t",
        .headers = &.{.{ .name = "X-Custom", .value = "v\r\nx-injected: yes" }},
    }));
    try testing.expectError(error.InvalidHeader, s.openStream(.post, "/hello", .{
        .authority = "t",
        .headers = &.{.{ .name = "X Custom", .value = "v" }},
    }));
    // The method: `.other` needs a token, only `.other` takes one, and
    // CONNECT's §8.5 form (no :scheme/:path) is not built.
    try testing.expectError(error.InvalidHeader, s.request(.other, "/hello", .{ .authority = "t" }));
    try testing.expectError(error.InvalidHeader, s.request(.other, "/hello", .{ .authority = "t", .method_token = "PU RGE" }));
    try testing.expectError(error.InvalidHeader, s.request(.get, "/hello", .{ .authority = "t", .method_token = "PURGE" }));
    try testing.expectError(error.InvalidHeader, s.request(.connect, "/hello", .{ .authority = "t" }));
    try testing.expectError(error.InvalidHeader, s.openStream(.other, "/hello", .{ .authority = "t" }));
    try testing.expectEqual(framed_before, out.buffered().len);
    // No stream id was spent on any of them: the next legal request is #1.
    try testing.expectEqual(@as(u31, 1), try s.request(.get, "/hello", .{ .authority = "t" }));
}

test "h2 client: GET and POST round-trip against the h2c server engine (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid_get = try s.request(.get, "/hello?x=1", .{ .authority = "t" });
    const sid_post = try s.request(.post, "/echo", .{
        .authority = "t",
        .body = "ping pong h2",
    });
    const sid_purge = try s.request(.other, "/method", .{ .authority = "t", .method_token = "PURGE" });
    // Header names are lowercased; connection-specific ones stripped —
    // the server 400s any request where they leak through (§8.2).
    const sid_hdr = try s.request(.get, "/hdr", .{
        .authority = "t",
        .headers = &.{
            .{ .name = "X-Custom", .value = "Val-1" },
            .{ .name = "Connection", .value = "keep-alive" },
        },
    });
    try testing.expectEqual(@as(u31, 1), sid_get); // §5.1.1: odd, monotonic
    try testing.expectEqual(@as(u31, 3), sid_post);
    try testing.expectEqual(@as(u31, 7), sid_hdr);

    var srv_out: [16384]u8 = undefined;
    serveStaged(&in, &out, &srv_out, .{ .handler = testHandler, .server_name = "h2test" });

    // Collect out of order — frames were already demuxed per stream.
    var post = try s.awaitResponse(sid_post);
    defer post.deinit(gpa);
    try testing.expectEqual(@as(u16, 200), post.status);
    try testing.expectEqualStrings("ping pong h2", post.body);

    var get = try s.awaitResponse(sid_get);
    defer get.deinit(gpa);
    try testing.expectEqual(@as(u16, 200), get.status);
    try testing.expectEqualStrings("hello", get.body);
    try testing.expectEqualStrings("text/plain", get.header("Content-Type").?);
    try testing.expectEqualStrings("x=1", get.header("x-query").?);
    try testing.expectEqualStrings("h2test", get.header("server").?);

    var hdr = try s.awaitResponse(sid_hdr);
    defer hdr.deinit(gpa);
    try testing.expectEqual(@as(u16, 200), hdr.status);
    try testing.expectEqualStrings("Val-1", hdr.body);

    var purge = try s.awaitResponse(sid_purge);
    defer purge.deinit(gpa);
    try testing.expectEqualStrings("other|PURGE", purge.body);

    // Collected streams are gone; unknown ids answer typed errors.
    try testing.expectError(error.UnknownStream, s.awaitResponse(sid_get));
    try testing.expectError(error.UnknownStream, s.awaitResponse(99));
}

/// Fabricated peer: an `h2.Connection` in server role whose handshake with
/// the session's staged bytes is already done, ready to script responses.
const ScriptedServer = struct {
    conn: h2.Connection,
    wire: std.ArrayList(u8) = .empty,
    events: std.ArrayList(h2.Event) = .empty,

    fn init(client_bytes: []const u8) !ScriptedServer {
        const gpa = testing.allocator;
        var srv: ScriptedServer = .{ .conn = .init(gpa, .server, .{}) };
        errdefer srv.deinit();
        try srv.conn.sendPreface(&srv.wire);
        try srv.conn.recv(client_bytes, &srv.wire, &srv.events);
        return srv;
    }

    fn deinit(srv: *ScriptedServer) void {
        const gpa = testing.allocator;
        for (srv.events.items) |*ev| ev.deinit(gpa);
        srv.events.deinit(gpa);
        srv.wire.deinit(gpa);
        srv.conn.deinit();
    }
};

const ok_fields = [_]hpack.Field{.{ .name = ":status", .value = "200" }};

test "h2 client: multiplexing — interleaved DATA frames demux by stream id (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid_a = try s.request(.get, "/a", .{ .authority = "t" });
    const sid_b = try s.request(.get, "/b", .{ .authority = "t" });

    // The scripted server interleaves the two response streams frame by
    // frame — HEADERS b/a, DATA b/a/b/a — so only per-stream-id demux can
    // reassemble them correctly.
    var srv: ScriptedServer = try .init(out.buffered());
    defer srv.deinit();
    try srv.conn.sendHeaders(&srv.wire, sid_b, &ok_fields, false);
    try srv.conn.sendHeaders(&srv.wire, sid_a, &ok_fields, false);
    try srv.conn.sendData(&srv.wire, sid_b, "BB-1 ", false);
    try srv.conn.sendData(&srv.wire, sid_a, "AA-1 ", false);
    try srv.conn.sendData(&srv.wire, sid_b, "BB-2", true);
    try srv.conn.sendData(&srv.wire, sid_a, "AA-2", true);
    in = .fixed(srv.wire.items);

    var res_a = try s.awaitResponse(sid_a);
    defer res_a.deinit(gpa);
    var res_b = try s.awaitResponse(sid_b);
    defer res_b.deinit(gpa);
    try testing.expectEqual(@as(u16, 200), res_a.status);
    try testing.expectEqualStrings("AA-1 AA-2", res_a.body);
    try testing.expectEqual(@as(u16, 200), res_b.status);
    try testing.expectEqualStrings("BB-1 BB-2", res_b.body);
}

/// A transport the test feeds by hand: a read blocks until `push` (or
/// `close`) — the socket a shared session's reader parks on.
const GatedIn = struct {
    io: std.Io,
    mutex: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    data: std.ArrayList(u8) = .empty,
    pos: usize = 0,
    closed: bool = false,
    /// A shared session's `Sync`: a read honours its `read_deadline` like the
    /// `Client`'s timed socket reader does.
    sync: ?*Session.Sync = null,
    buf: [4096]u8 = undefined,
    reader: Reader = undefined,

    fn init(g: *GatedIn, io: std.Io) void {
        g.* = .{ .io = io };
        g.reader = .{ .vtable = &.{ .stream = streamFn }, .buffer = &g.buf, .seek = 0, .end = 0 };
    }

    fn deinit(g: *GatedIn) void {
        g.data.deinit(testing.allocator);
    }

    fn push(g: *GatedIn, bytes: []const u8) !void {
        g.mutex.lockUncancelable(g.io);
        defer g.mutex.unlock(g.io);
        try g.data.appendSlice(testing.allocator, bytes);
        g.cond.broadcast(g.io);
    }

    fn close(g: *GatedIn) void {
        g.mutex.lockUncancelable(g.io);
        defer g.mutex.unlock(g.io);
        g.closed = true;
        g.cond.broadcast(g.io);
    }

    fn streamFn(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const g: *GatedIn = @alignCast(@fieldParentPtr("reader", r));
        g.mutex.lockUncancelable(g.io);
        defer g.mutex.unlock(g.io);
        while (g.pos == g.data.items.len and !g.closed) {
            if (g.sync) |sy| if (sy.read_deadline) |d| {
                g.cond.waitTimeout(g.io, &g.mutex, .{ .deadline = d }) catch |err| switch (err) {
                    error.Timeout => {
                        sy.read_timed_out = true;
                        return error.ReadFailed;
                    },
                    error.Canceled => return error.ReadFailed,
                };
                continue;
            };
            g.cond.waitUncancelable(g.io, &g.mutex);
        }
        if (g.pos == g.data.items.len) return error.EndOfStream;
        const dest = limit.slice(try w.writableSliceGreedy(1));
        const n = @min(dest.len, g.data.items.len - g.pos);
        @memcpy(dest[0..n], g.data.items[g.pos..][0..n]);
        g.pos += n;
        w.advance(n);
        return n;
    }
};

/// A task that collects one stream of a shared session.
const SharedWaiter = struct {
    s: *Session,
    sync: *Session.Sync,
    sid: u31,
    done: std.atomic.Value(bool) = .init(false),
    body: [64]u8 = undefined,
    len: usize = 0,
    err: ?Error = null,

    fn run(w: *SharedWaiter) void {
        w.sync.lock();
        defer w.sync.unlock();
        defer w.done.store(true, .release);
        var res = w.s.awaitResponse(w.sid) catch |e| {
            w.err = e;
            return;
        };
        defer res.deinit(w.s.gpa);
        w.len = @min(res.body.len, w.body.len);
        @memcpy(w.body[0..w.len], res.body[0..w.len]);
    }
};

fn awaitTrue(io: std.Io, flag: *const std.atomic.Value(bool)) !void {
    var waited: usize = 0;
    while (!flag.load(.acquire)) : (waited += 1) {
        if (waited == 2000) return error.TestTimedOut;
        io.sleep(.fromMilliseconds(5), .awake) catch {};
    }
}

test "h2 client: a shared session — one task reads for all, a second collects its stream while the first still waits" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var gate: GatedIn = undefined;
    gate.init(io);
    defer gate.deinit();
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &gate.reader, &out, .{});
    defer s.deinit();
    var sync: Session.Sync = .init(io);
    s.share(&sync);

    sync.lock();
    const sid_a = try s.request(.get, "/a", .{ .authority = "t" });
    const sid_b = try s.request(.get, "/b", .{ .authority = "t" });
    var srv: ScriptedServer = try .init(out.buffered());
    sync.unlock();
    defer srv.deinit();

    // A waits first and becomes the reader (parked in the transport, the
    // mutex released); B then waits behind it.
    var a: SharedWaiter = .{ .s = &s, .sync = &sync, .sid = sid_a };
    var b: SharedWaiter = .{ .s = &s, .sync = &sync, .sid = sid_b };
    const ta = try std.Thread.spawn(.{}, SharedWaiter.run, .{&a});
    defer ta.join();
    var reading: std.atomic.Value(bool) = .init(false);
    while (!reading.load(.acquire)) {
        sync.lock();
        reading.store(sync.reading, .release);
        sync.unlock();
        if (!reading.load(.acquire)) io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    const tb = try std.Thread.spawn(.{}, SharedWaiter.run, .{&b});
    defer tb.join();
    errdefer gate.close();

    // B's response only: A reads it, B is woken and returns while A waits on.
    try srv.conn.sendHeaders(&srv.wire, sid_b, &ok_fields, false);
    try srv.conn.sendData(&srv.wire, sid_b, "BB", true);
    try gate.push(srv.wire.items);
    srv.wire.clearRetainingCapacity();
    try awaitTrue(io, &b.done);
    try testing.expectEqual(@as(?Error, null), b.err);
    try testing.expectEqualStrings("BB", b.body[0..b.len]);
    try testing.expect(!a.done.load(.acquire));

    try srv.conn.sendHeaders(&srv.wire, sid_a, &ok_fields, false);
    try srv.conn.sendData(&srv.wire, sid_a, "AA", true);
    try gate.push(srv.wire.items);
    try awaitTrue(io, &a.done);
    try testing.expectEqual(@as(?Error, null), a.err);
    try testing.expectEqualStrings("AA", a.body[0..a.len]);
    sync.lock();
    defer sync.unlock();
    try testing.expect(!sync.reading);
}

test "h2 client: a shared session whose transport dies fails every waiting stream, the reader's and the others'" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var gate: GatedIn = undefined;
    gate.init(io);
    defer gate.deinit();
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &gate.reader, &out, .{});
    defer s.deinit();
    var sync: Session.Sync = .init(io);
    s.share(&sync);
    sync.lock();
    const sid_a = try s.request(.get, "/a", .{ .authority = "t" });
    const sid_b = try s.request(.get, "/b", .{ .authority = "t" });
    sync.unlock();
    var a: SharedWaiter = .{ .s = &s, .sync = &sync, .sid = sid_a };
    var b: SharedWaiter = .{ .s = &s, .sync = &sync, .sid = sid_b };
    const ta = try std.Thread.spawn(.{}, SharedWaiter.run, .{&a});
    const tb = try std.Thread.spawn(.{}, SharedWaiter.run, .{&b});
    io.sleep(.fromMilliseconds(20), .awake) catch {};
    gate.close();
    ta.join();
    tb.join();
    try testing.expectEqual(@as(?Error, error.ConnectionClosed), a.err);
    try testing.expectEqual(@as(?Error, error.ConnectionClosed), b.err);
}

test "h2 client: response trailers are surfaced separately from the headers (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid = try s.request(.get, "/t", .{ .authority = "t" });
    var srv: ScriptedServer = try .init(out.buffered());
    defer srv.deinit();
    try srv.conn.sendHeaders(&srv.wire, sid, &ok_fields, false);
    try srv.conn.sendData(&srv.wire, sid, "hello", false); // no END_STREAM: trailers follow
    try srv.conn.sendHeaders(&srv.wire, sid, &.{
        .{ .name = "x-checksum", .value = "deadbeef" },
        .{ .name = "x-rows", .value = "3" },
    }, true);
    in = .fixed(srv.wire.items);

    var res = try s.awaitResponse(sid);
    defer res.deinit(gpa);
    try testing.expectEqual(@as(u16, 200), res.status);
    try testing.expectEqualStrings("hello", res.body);
    try testing.expectEqualStrings("deadbeef", res.trailer("X-Checksum").?); // case-insensitive
    try testing.expectEqualStrings("3", res.trailer("x-rows").?);
    // Two namespaces, deliberately: a field that only arrived in the trailer
    // section must never answer a `header` lookup, or a late value could
    // masquerade as one the caller already validated.
    try testing.expectEqual(@as(?[]const u8, null), res.header("x-checksum"));
    try testing.expectEqual(@as(?[]const u8, null), res.trailer("nope"));
}

test "h2 client: a response without trailers reports none (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid = try s.request(.get, "/t", .{ .authority = "t" });
    var srv: ScriptedServer = try .init(out.buffered());
    defer srv.deinit();
    try srv.conn.sendHeaders(&srv.wire, sid, &ok_fields, false);
    try srv.conn.sendData(&srv.wire, sid, "hello", true);
    in = .fixed(srv.wire.items);

    var res = try s.awaitResponse(sid);
    defer res.deinit(gpa);
    try testing.expect(res.trailers == null);
    try testing.expectEqual(@as(?[]const u8, null), res.trailer("x-checksum"));
}

test "h2 client: a response head with an invalid field name or value is MalformedResponse and a stream error, the connection lives on (§8.2.1)" {
    const gpa = testing.allocator;
    const bad = [_]hpack.Field{
        .{ .name = "X-Upper", .value = "v" }, // an uppercase letter in a name
        .{ .name = "x bad", .value = "v" }, // not a token
        .{ .name = "x-ok", .value = "a\r\nInjected: 1" }, // CR/LF in a value
        .{ .name = "x-ok", .value = "a\x00b" }, // NUL in a value
    };
    for (bad) |field| {
        var in: Reader = .fixed("");
        var out_buf: [8192]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var s: Session = try .init(gpa, &in, &out, .{});
        defer s.deinit();
        const sid_bad = try s.request(.get, "/bad", .{ .authority = "t" });
        const sid_ok = try s.request(.get, "/ok", .{ .authority = "t" });
        var srv: ScriptedServer = try .init(out.buffered());
        defer srv.deinit();
        try srv.conn.sendHeaders(&srv.wire, sid_bad, &.{ .{ .name = ":status", .value = "200" }, field }, false);
        try srv.conn.sendData(&srv.wire, sid_bad, "late", true);
        try srv.conn.sendHeaders(&srv.wire, sid_ok, &ok_fields, false);
        try srv.conn.sendData(&srv.wire, sid_ok, "fine", true);
        in = .fixed(srv.wire.items);
        const before = out.buffered().len;

        // All the frames are in: the refused stream holds none of its DATA
        // (discarded, credited back) and did not "end" as a response.
        try s.pump();
        try testing.expectEqual(@as(usize, 0), s.unreadLen(sid_bad));
        try testing.expect(!s.ended(sid_bad));
        try testing.expectError(error.MalformedResponse, s.awaitHead(sid_bad));
        // The stream is reset with PROTOCOL_ERROR (§8.1.1) and released.
        const tail = out.buffered()[before..];
        var code: ?u32 = null;
        var pos: usize = 0;
        while (pos + 9 <= tail.len) {
            const len = std.mem.readInt(u24, tail[pos..][0..3], .big);
            const sid = std.mem.readInt(u32, tail[pos + 5 ..][0..4], .big) & 0x7fff_ffff;
            if (tail[pos + 3] == 3 and sid == sid_bad) code = std.mem.readInt(u32, tail[pos + 9 ..][0..4], .big);
            pos += 9 + len;
        }
        try testing.expectEqual(@as(?u32, 1), code); // RST_STREAM(PROTOCOL_ERROR)
        try testing.expectError(error.UnknownStream, s.awaitHead(sid_bad));
        // The other stream on the connection is untouched.
        var res = try s.awaitResponse(sid_ok);
        defer res.deinit(gpa);
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqualStrings("fine", res.body);
    }
}

test "h2 client: an invalid head that carries END_STREAM is refused too, and the stream does not count as ended" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    const sid = try s.request(.get, "/bad", .{ .authority = "t" });
    var srv: ScriptedServer = try .init(out.buffered());
    defer srv.deinit();
    try srv.conn.sendHeaders(&srv.wire, sid, &.{ .{ .name = ":status", .value = "204" }, .{ .name = "X-Upper", .value = "v" } }, true);
    in = .fixed(srv.wire.items);
    try s.pump();
    try testing.expect(!s.ended(sid));
    try testing.expectError(error.MalformedResponse, s.awaitHead(sid));
}

test "h2 client: readBody on a stream whose head was invalid is MalformedResponse, never body octets" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    const sid = try s.request(.get, "/bad", .{ .authority = "t" });
    var srv: ScriptedServer = try .init(out.buffered());
    defer srv.deinit();
    try srv.conn.sendHeaders(&srv.wire, sid, &.{ .{ .name = ":status", .value = "200" }, .{ .name = "X-Upper", .value = "v" } }, false);
    try srv.conn.sendData(&srv.wire, sid, "leak", true);
    in = .fixed(srv.wire.items);
    var rbuf: [16]u8 = undefined;
    try testing.expectError(error.MalformedResponse, s.readBody(sid, &rbuf));
}

test "h2 client: a trailer section that is malformed fails the response (§8.1.1)" {
    const gpa = testing.allocator;
    const cases = [_]struct { fields: []const hpack.Field, end: bool = true, ok: bool = false }{
        .{ .fields = &.{.{ .name = "x-checksum", .value = "deadbeef" }}, .ok = true },
        .{ .fields = &.{.{ .name = "X-Upper", .value = "v" }} },
        .{ .fields = &.{.{ .name = "x-checksum", .value = "a\nb" }} },
        // A second `:status`, the override this guard is for.
        .{ .fields = &.{ .{ .name = ":status", .value = "500" }, .{ .name = "x-checksum", .value = "deadbeef" } } },
        // An interim head behind the final one, and trailers that do not end the stream.
        .{ .fields = &.{.{ .name = ":status", .value = "103" }}, .end = false },
        .{ .fields = &.{.{ .name = "x-checksum", .value = "deadbeef" }}, .end = false },
    };
    for (cases, 0..) |c, i| for ([_]enum { collect, read, head_first }{ .collect, .read, .head_first }) |how| {
        errdefer std.debug.print("case {d}, {t}\n", .{ i, how });
        var in: Reader = .fixed("");
        var out_buf: [8192]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var s: Session = try .init(gpa, &in, &out, .{});
        defer s.deinit();
        // Its request is still being sent, so the stream is open and can be reset.
        const sid = try s.openStream(.post, "/t", .{ .authority = "t" });
        const other = try s.request(.get, "/o", .{ .authority = "t" });
        var peer: Peer = try .init(&out);
        defer peer.deinit();
        const srv = &peer.srv;
        try srv.conn.sendHeaders(&srv.wire, sid, &ok_fields, false);
        try srv.conn.sendData(&srv.wire, sid, "hello", false);
        var rbuf: [16]u8 = undefined;
        if (how != .collect) {
            try peer.toClient(&in);
            try testing.expectEqual(@as(u16, 200), (try s.awaitHead(sid)).status);
            if (how == .read) try testing.expectEqualStrings("hello", rbuf[0..try s.readBody(sid, &rbuf)]);
        }
        try srv.conn.sendHeaders(&srv.wire, sid, c.fields, c.end);
        if (!c.end) try srv.conn.sendData(&srv.wire, sid, "more", true);
        try srv.conn.sendHeaders(&srv.wire, other, &ok_fields, false);
        try srv.conn.sendData(&srv.wire, other, "fine", true);
        try peer.toClient(&in);
        if (c.ok) {
            if (how == .read) {
                try testing.expectEqual(@as(usize, 0), try s.readBody(sid, &rbuf));
                try testing.expect(s.trailers(sid) != null);
                s.release(sid);
            } else {
                var res = try s.awaitResponse(sid);
                defer res.deinit(gpa);
                try testing.expectEqualStrings("hello", res.body);
                try testing.expectEqualStrings("deadbeef", res.trailer("x-checksum").?);
            }
        } else {
            if (how == .read)
                try testing.expectError(error.MalformedResponse, s.readBody(sid, &rbuf))
            else
                try testing.expectError(error.MalformedResponse, s.awaitResponse(sid));
            try testing.expectError(error.UnknownStream, s.readBody(sid, &rbuf));
        }
        var res = try s.awaitResponse(other);
        defer res.deinit(gpa);
        try testing.expectEqualStrings("fine", res.body);
        try peer.fromClient(&out);
        if (!c.ok) try testing.expect(peer.sawReset(sid, .protocol_error));
        // Whatever was read, dropped or came late: the window is whole.
        try testing.expectEqual(@as(i64, (Options{}).connection_window), srv.conn.conn_send_window);
    };
}

test "h2 client: a download goes on beside a response nobody reads that holds the rest of the window" {
    const gpa = testing.allocator;
    const w: usize = h2.default_initial_window_size;
    const mine = 20_000; // the server's threshold for a WINDOW_UPDATE is above that
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{ .connection_window = 0 }); // 65 535, no more than a stream
    defer s.deinit();
    const idle = try s.request(.get, "/idle", .{ .authority = "t" });
    const sid = try s.request(.get, "/big", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    const conn = &peer.srv.conn;
    const filler: [w]u8 = @splat('x');
    try conn.sendHeaders(&peer.srv.wire, sid, &ok_fields, false);
    try conn.sendData(&peer.srv.wire, sid, filler[0..mine], false);
    try peer.toClient(&in);
    var rbuf: [mine]u8 = undefined;
    var got: usize = 0;
    while (got < mine) got += try s.readBody(sid, &rbuf);
    // Now the other one takes all but what was read, and stays unread.
    try conn.sendHeaders(&peer.srv.wire, idle, &ok_fields, false);
    try conn.sendData(&peer.srv.wire, idle, filler[0 .. w - mine], false);
    for (0..10) |round| {
        try peer.fromClient(&out);
        try testing.expectEqual(@as(i64, mine), conn.conn_send_window);
        try conn.sendData(&peer.srv.wire, sid, filler[0..mine], round == 9);
        try peer.toClient(&in);
        got = 0;
        while (got < mine) got += try s.readBody(sid, &rbuf);
    }
    try testing.expectEqual(@as(usize, 0), try s.readBody(sid, &rbuf));
    try testing.expectEqual(w - mine, s.unreadLen(idle));
}

test "h2 client: server RST_STREAM fails that request; other streams continue (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid_dead = try s.request(.get, "/dead", .{ .authority = "t" });
    const sid_live = try s.request(.get, "/live", .{ .authority = "t" });

    var srv: ScriptedServer = try .init(out.buffered());
    defer srv.deinit();
    try srv.conn.sendRstStream(&srv.wire, sid_dead, .cancel);
    try srv.conn.sendHeaders(&srv.wire, sid_live, &ok_fields, false);
    try srv.conn.sendData(&srv.wire, sid_live, "still here", true);
    in = .fixed(srv.wire.items);

    try testing.expectError(error.StreamReset, s.awaitResponse(sid_dead));
    try testing.expectEqual(@as(?h2.ErrorCode, .cancel), s.last_reset_code);
    // The reset touched exactly one stream — the session and its other
    // streams behave per §5.4.2.
    var live = try s.awaitResponse(sid_live);
    defer live.deinit(gpa);
    try testing.expectEqual(@as(u16, 200), live.status);
    try testing.expectEqualStrings("still here", live.body);
    try testing.expectEqual(@as(?Error, null), s.broken);
}

test "h2 client: GOAWAY — in-flight ≤ last finish, above are refused, new blocked (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid_done = try s.request(.get, "/done", .{ .authority = "t" });
    const sid_lost = try s.request(.get, "/lost", .{ .authority = "t" });

    var srv: ScriptedServer = try .init(out.buffered());
    defer srv.deinit();
    try srv.conn.sendHeaders(&srv.wire, sid_done, &ok_fields, false);
    try srv.conn.sendData(&srv.wire, sid_done, "made it", true);
    // GOAWAY(last_stream_id = sid_done): sid_lost was never processed.
    try h2.encodeGoaway(gpa, &srv.wire, sid_done, .no_error, "");
    in = .fixed(srv.wire.items);

    var done = try s.awaitResponse(sid_done);
    defer done.deinit(gpa);
    try testing.expectEqualStrings("made it", done.body);

    try testing.expectError(error.StreamRefused, s.awaitResponse(sid_lost));
    try testing.expectEqual(@as(u31, sid_done), s.goaway.?.last_stream_id);
    try testing.expectEqual(h2.ErrorCode.no_error, s.goaway.?.code);
    // §6.8: no new streams after GOAWAY.
    try testing.expectError(error.GoawayReceived, s.request(.get, "/new", .{}));
}

test "h2 client: malformed server bytes → typed error and a latched session, no panic (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid = try s.request(.get, "/x", .{ .authority = "t" });
    in = .fixed("this is definitely not an HTTP/2 frame stream");

    try testing.expectError(error.ProtocolError, s.awaitResponse(sid));
    // The violation latched: everything after repeats the typed error.
    try testing.expectEqual(@as(?Error, error.ProtocolError), s.broken);
    try testing.expectError(error.ProtocolError, s.request(.get, "/y", .{}));
    try testing.expectError(error.ProtocolError, s.awaitResponse(sid));
}

test "h2 client: response spanning many DATA frames replenishes flow control (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid = try s.request(.get, "/big", .{ .authority = "t" });

    // 48 KiB in 1 KiB DATA frames — most of the 64 KiB initial window; the
    // client must grant it back via WINDOW_UPDATE or a real server would
    // stall on the next response (asserted below via window reconciliation).
    const chunk = strRepeat("0123456789abcdef", 64); // 1024 B
    var srv: ScriptedServer = try .init(out.buffered());
    defer srv.deinit();
    try srv.conn.sendHeaders(&srv.wire, sid, &ok_fields, false);
    for (0..48) |i| try srv.conn.sendData(&srv.wire, sid, chunk, i == 47);
    in = .fixed(srv.wire.items);

    var res = try s.awaitResponse(sid);
    defer res.deinit(gpa);
    try testing.expectEqual(@as(usize, 48 * 1024), res.body.len);
    try testing.expectEqualStrings(chunk, res.body[47 * 1024 ..]);
    // Every received octet was granted back: the connection receive window
    // is back at its initial value (§6.9 reconciliation).
    try testing.expectEqual(
        @as(i64, (Options{}).connection_window),
        s.conn.conn_recv_window,
    );
    // …and the staged WINDOW_UPDATEs landed in the transport.
    try testing.expect(out.buffered().len > 0);
}

test "h2 client: a buffered body over max_response_body_bytes is BodyTooLarge, the stream reset" {
    // The server sizes the body and credit is returned on consumption, so the
    // cap is the only bound on what `awaitResponse` buffers.
    const gpa = testing.allocator;
    const chunk = strRepeat("0123456789abcdef", 64); // 1024 B
    for ([_]bool{ false, true }) |ends_in_one| {
        var in: Reader = .fixed("");
        var out_buf: [8192]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var s: Session = try .init(gpa, &in, &out, .{ .max_response_body_bytes = 4 * 1024 });
        defer s.deinit();
        const sid = try s.request(.get, "/big", .{ .authority = "t" });
        var srv: ScriptedServer = try .init(out.buffered());
        defer srv.deinit();
        try srv.conn.sendHeaders(&srv.wire, sid, &ok_fields, false);
        if (ends_in_one) {
            // One frame, END_STREAM: crosses the cap with no loop turn left.
            try srv.conn.sendData(&srv.wire, sid, chunk ++ chunk ++ chunk ++ chunk ++ chunk, true);
        } else {
            for (0..8) |i| try srv.conn.sendData(&srv.wire, sid, chunk, i == 7);
        }
        in = .fixed(srv.wire.items);
        try testing.expectError(error.BodyTooLarge, s.awaitResponse(sid));
        try testing.expectError(error.UnknownStream, s.awaitResponse(sid));
    }
    // A per-call cap overrides the session's.
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    const sid = try s.request(.get, "/big", .{ .authority = "t" });
    var srv: ScriptedServer = try .init(out.buffered());
    defer srv.deinit();
    try srv.conn.sendHeaders(&srv.wire, sid, &ok_fields, false);
    for (0..4) |i| try srv.conn.sendData(&srv.wire, sid, chunk, i == 3);
    in = .fixed(srv.wire.items);
    var res = try s.awaitResponseCapped(sid, 4 * 1024);
    defer res.deinit(gpa);
    try testing.expectEqual(@as(usize, 4 * 1024), res.body.len);
}

// ── the incremental surface ─────────────────────────────────────────────────
//
// A note on anchoring, because it decides how these tests are written. This
// module's external anchor (`curl_interop.zig`) drives our *server* with a
// real curl + nghttp2 — and curl, like every h2 tool present on this host,
// is a client only. Anchoring the h2 *client* the same way would need a live
// third-party h2 *server* (`nghttpd --no-tls` from the uninstalled
// `nghttp2-server` package); there is none, so none of the cases below can
// honestly claim an external oracle.
//
// What they do instead is the next-strongest thing: assert on the frames
// that actually LEFT the client, and let an INDEPENDENT `h2.Connection` in
// server role be the judge. Its §5.2 send-window accounting is driven purely
// by the WINDOW_UPDATE frames we really emitted, so "the peer may now send
// exactly N more octets" is a statement about our wire output, not about our
// intentions — which is precisely the class of mutation that survives a
// loopback where both sides share the same misunderstanding.

/// Steps a `ScriptedServer` and a `Session` against each other in both
/// directions, so a test can interleave "the peer sends", "the caller
/// consumes" and "what did the client actually put on the wire".
const Peer = struct {
    srv: ScriptedServer,
    /// How much of the client's output the server has already read.
    seen: usize,
    /// Stable staging buffer behind the client's reader: `srv.wire` moves as
    /// it grows and a `Reader.fixed` over it would dangle.
    stage: std.ArrayList(u8) = .empty,
    /// Every request-body octet the server has received.
    got: std.ArrayList(u8) = .empty,

    fn init(out: *const Writer) !Peer {
        return .{ .srv = try .init(out.buffered()), .seen = out.buffered().len };
    }

    fn deinit(p: *Peer) void {
        p.stage.deinit(testing.allocator);
        p.got.deinit(testing.allocator);
        p.srv.deinit();
    }

    /// Hand everything the server has staged to the client's reader,
    /// preserving anything the client has not read yet.
    fn toClient(p: *Peer, in: *Reader) !void {
        const gpa = testing.allocator;
        var fresh: std.ArrayList(u8) = .empty;
        errdefer fresh.deinit(gpa);
        try fresh.appendSlice(gpa, in.buffered()); // copy before the free below
        try fresh.appendSlice(gpa, p.srv.wire.items);
        p.srv.wire.clearRetainingCapacity();
        p.stage.deinit(gpa);
        p.stage = fresh;
        in.* = .fixed(p.stage.items);
    }

    /// Feed the client's new output to the server's own state machine —
    /// this is what makes its flow-control windows an independent judge.
    fn fromClient(p: *Peer, out: *const Writer) !void {
        const gpa = testing.allocator;
        const all = out.buffered();
        const chunk = all[p.seen..];
        p.seen = all.len;
        const first = p.srv.events.items.len;
        try p.srv.conn.recv(chunk, &p.srv.wire, &p.srv.events);
        // `data.data` borrows the receive buffer only until the next recv.
        for (p.srv.events.items[first..]) |ev| {
            if (ev == .data) try p.got.appendSlice(gpa, ev.data.data);
        }
    }

    /// Whether the server saw an RST_STREAM for `sid` with `code`.
    fn sawReset(p: *const Peer, sid: u31, code: h2.ErrorCode) bool {
        for (p.srv.events.items) |ev| {
            if (ev == .stream_reset and ev.stream_reset.stream_id == sid and
                ev.stream_reset.code == code) return true;
        }
        return false;
    }

    /// Total STREAM-level credit the client granted on `sid`. Summed from the
    /// frames rather than read off the peer's stream table, because a closed
    /// stream is retired from that table — see `h2.Connection.everExisted`.
    fn streamCreditGranted(p: *const Peer, sid: u31) i64 {
        var total: i64 = 0;
        for (p.srv.events.items) |ev| {
            if (ev == .window_update and ev.window_update.stream_id == sid)
                total += ev.window_update.increment;
        }
        return total;
    }
};

fn trailerValue(list: hpack.HeaderList, name: []const u8) ?[]const u8 {
    for (list.fields) |f| {
        if (std.ascii.eqlIgnoreCase(f.name, name)) return f.value;
    }
    return null;
}

test "h2 client: both directions live on one stream — send and receive interleaved (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    // HEADERS without END_STREAM: the request body does not exist yet.
    const sid = try s.openStream(.post, "/bidi", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();

    try s.sendData(sid, "req-1;", false);
    try peer.fromClient(&out);
    try testing.expectEqualStrings("req-1;", peer.got.items);

    // The peer answers while the request body is still open — the case a
    // request/response API cannot express at all.
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &ok_fields, false);
    try peer.srv.conn.sendData(&peer.srv.wire, sid, "res-1;", false);
    try peer.toClient(&in);

    const head = try s.awaitHead(sid);
    try testing.expectEqual(@as(u16, 200), head.status);
    var rbuf: [64]u8 = undefined;
    try testing.expectEqualStrings("res-1;", rbuf[0..try s.readBody(sid, &rbuf)]);
    try testing.expect(!s.ended(sid));

    // …and the caller keeps sending, having already acted on the head.
    try s.sendData(sid, "req-2", true);
    try testing.expect(s.sendEnded(sid));
    try peer.fromClient(&out);
    try testing.expectEqualStrings("req-1;req-2", peer.got.items);

    // The peer's half closes last, with a trailer section.
    try peer.srv.conn.sendData(&peer.srv.wire, sid, "res-2", false);
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &.{
        .{ .name = "x-rows", .value = "2" },
    }, true);
    try peer.toClient(&in);

    try testing.expectEqualStrings("res-2", rbuf[0..try s.readBody(sid, &rbuf)]);
    // 0 = the body is complete, and only then are the trailers final.
    try testing.expectEqual(@as(usize, 0), try s.readBody(sid, &rbuf));
    try testing.expect(s.ended(sid));
    try testing.expectEqualStrings("2", trailerValue(s.trailers(sid).?, "X-Rows").?);
    // The trailer field is not a header field (two namespaces, as in the
    // buffered surface).
    try testing.expectEqual(@as(?[]const u8, null), head.header("x-rows"));

    s.release(sid);
    try testing.expectError(error.UnknownStream, s.readBody(sid, &rbuf));
    try testing.expectEqual(@as(?hpack.HeaderList, null), s.trailers(sid));
}

test "h2 client: a download with more padding than a window holds ends (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [65536]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid = try s.request(.get, "/padded", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &ok_fields, false);
    // Padding is charged to the windows, and the caller never sees it.
    const frames = s.conn.local_settings.initial_window_size / 256 + 1000;
    for (0..frames) |i| try h2.encodeData(gpa, &peer.srv.wire, sid, "xyz", .{ .pad = 255, .end_stream = i + 1 == frames });
    try peer.toClient(&in);
    var got: usize = 0;
    var rbuf: [4096]u8 = undefined;
    while (true) {
        const n = try s.readBody(sid, &rbuf);
        if (n == 0) break;
        got += n;
    }
    try testing.expectEqual(@as(usize, 3 * frames), got);
    s.release(sid);
}

test "h2 client: the response head is delivered long before any DATA (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid = try s.request(.get, "/events", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();

    // Head only — the shape of an event stream or a slow generator.
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "text/event-stream" },
    }, false);
    try peer.toClient(&in);

    const head = try s.awaitHead(sid);
    try testing.expectEqual(@as(u16, 200), head.status);
    try testing.expectEqualStrings("text/event-stream", head.header("Content-Type").?);
    try testing.expect(!s.ended(sid));

    // The body then arrives in instalments, each observable on its own.
    var rbuf: [64]u8 = undefined;
    try peer.srv.conn.sendData(&peer.srv.wire, sid, "tick-1", false);
    try peer.toClient(&in);
    try testing.expectEqualStrings("tick-1", rbuf[0..try s.readBody(sid, &rbuf)]);

    try peer.srv.conn.sendData(&peer.srv.wire, sid, "tick-2", true);
    try peer.toClient(&in);
    try testing.expectEqualStrings("tick-2", rbuf[0..try s.readBody(sid, &rbuf)]);
    try testing.expectEqual(@as(usize, 0), try s.readBody(sid, &rbuf));
    try testing.expect(s.ended(sid));
    try testing.expectEqual(@as(?hpack.HeaderList, null), s.trailers(sid));
    s.release(sid);
}

test "h2 client: a lull in the DATA frames is not the end of the body (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid = try s.request(.get, "/lull", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &ok_fields, false);
    try peer.srv.conn.sendData(&peer.srv.wire, sid, "hello", false); // no END_STREAM
    try peer.toClient(&in);

    var rbuf: [64]u8 = undefined;
    _ = try s.awaitHead(sid);
    try testing.expectEqualStrings("hello", rbuf[0..try s.readBody(sid, &rbuf)]);
    try testing.expect(!s.ended(sid));
    try testing.expectEqual(@as(?hpack.HeaderList, null), s.trailers(sid));

    // Nothing more is staged. "0" would mean the body is complete AND any
    // trailer section is final — neither is true here, so `readBody` must
    // block for more instead, and blocking on a drained offline transport
    // surfaces as the transport EOF. A reader that reported end-of-body the
    // moment its buffer ran dry would return 0 here and lose every trailer
    // the peer had not sent yet.
    try testing.expectError(error.ConnectionClosed, s.readBody(sid, &rbuf));
}

test "h2 client: WINDOW_UPDATE is owed on consumption, not on arrival (§5.2/§6.9, offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{ .connection_window = 0 }); // 65 535, no more than a stream
    defer s.deinit();

    const sid = try s.request(.get, "/big", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();

    // The peer fills its whole 64 KiB send window and stops, as it must.
    const w: usize = h2.default_initial_window_size;
    const filler = try gpa.alloc(u8, w);
    defer gpa.free(filler);
    @memset(filler, 'x');
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &ok_fields, false);
    try peer.srv.conn.sendData(&peer.srv.wire, sid, filler, false);
    try peer.toClient(&in);

    // The head is available; not one body octet has been consumed.
    try testing.expectEqual(@as(u16, 200), (try s.awaitHead(sid)).status);

    // So not one octet of credit may have been returned. The judge is the
    // peer's own accounting, fed with the bytes we really emitted: both of
    // its send windows must still be shut. Granting on ARRIVAL — which a
    // whole-body buffering client can get away with — fails right here.
    try peer.fromClient(&out);
    try testing.expectEqual(@as(i64, 0), peer.srv.conn.conn_send_window);
    try testing.expectEqual(@as(i64, 0), peer.srv.conn.stream(sid).?.send_window);
    try testing.expectError(
        error.WindowExhausted,
        peer.srv.conn.sendData(&peer.srv.wire, sid, "x", false),
    );

    // Consume exactly 16 KiB…
    var rbuf: [16384]u8 = undefined;
    try testing.expectEqual(rbuf.len, try s.readBody(sid, &rbuf));
    try peer.fromClient(&out);

    // …and exactly 16 KiB of credit appears, on both windows (§6.9: the
    // connection window and the stream window are replenished separately).
    try testing.expectEqual(@as(i64, rbuf.len), peer.srv.conn.conn_send_window);
    try testing.expectEqual(@as(i64, rbuf.len), peer.srv.conn.stream(sid).?.send_window);
    // Not one octet more than we freed: over-granting would advertise
    // capacity we are still holding.
    try testing.expectError(
        error.WindowExhausted,
        peer.srv.conn.sendData(&peer.srv.wire, sid, filler[0 .. rbuf.len + 1], false),
    );
    try peer.srv.conn.sendData(&peer.srv.wire, sid, filler[0..rbuf.len], false);

    // The rest of the transfer drains normally through the same path.
    try peer.toClient(&in);
    var total: usize = rbuf.len;
    while (true) {
        const n = try s.readBody(sid, &rbuf);
        if (n == 0) break;
        total += n;
        if (total == w + rbuf.len) {
            try peer.srv.conn.sendData(&peer.srv.wire, sid, "", true);
            try peer.toClient(&in);
        }
    }
    try testing.expectEqual(w + rbuf.len, total);
    s.release(sid);
}

test "h2 client: the connection's window goes out in one write with SETTINGS" {
    const Sink = struct {
        writes: u32 = 0,
        got: [128]u8 = undefined,
        len: usize = 0,
        w: Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },

        fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
            const k: *@This() = @alignCast(@fieldParentPtr("w", w));
            std.debug.assert(data.len == 1 and splat == 1);
            k.writes += 1;
            @memcpy(k.got[k.len..][0..data[0].len], data[0]);
            k.len += data[0].len;
            return data[0].len;
        }
    };
    const gpa = testing.allocator;
    var plain: std.ArrayList(u8) = .empty;
    defer plain.deinit(gpa);
    try plain.appendSlice(gpa, h2.preface);
    try h2.encodeSettings(gpa, &plain, (Options{}).settings);
    for ([_]struct { u32, u32 }{
        .{ (Options{}).connection_window, (1 << 30) - 65_535 },
        .{ 0, 0 },
        .{ 65_535, 0 },
        .{ 65_536, 1 },
        .{ std.math.maxInt(u32), (1 << 31) - 1 - 65_535 },
    }) |c| {
        var in: Reader = .fixed("");
        var sink: Sink = .{};
        var s: Session = try .init(gpa, &in, &sink.w, .{ .connection_window = c[0] });
        defer s.deinit();
        try testing.expectEqual(@as(u32, 1), sink.writes);
        const got = sink.got[0..sink.len];
        try testing.expect(std.mem.startsWith(u8, got, plain.items));
        const rest = got[plain.items.len..];
        try testing.expectEqual(@as(usize, if (c[1] == 0) 0 else 13), rest.len);
        if (c[1] == 0) continue;
        try testing.expectEqualSlices(u8, &.{ 0, 0, 4, 8, 0, 0, 0, 0, 0 }, rest[0..9]);
        try testing.expectEqual(c[1], std.mem.readInt(u32, rest[9..13], .big));
    }
}

test "h2 client: what is kept unread is one window for each request, whatever the server sends" {
    const gpa = testing.allocator;
    const w = h2.default_initial_window_size;
    const n = 6;
    var in: Reader = .fixed("");
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    var ids: [n]u31 = undefined;
    for (&ids) |*id| id.* = try s.request(.get, "/", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    const conn = &peer.srv.conn;
    const wire = &peer.srv.wire;
    const filler: [w]u8 = @splat('x');
    // Each stream to the end of its window: 200 octets of padding a frame in the first two.
    for (ids, 0..) |id, i| {
        try conn.sendHeaders(wire, id, &ok_fields, false);
        if (i > 1) {
            try conn.sendData(wire, id, &filler, false);
            continue;
        }
        const st = conn.streams.getPtr(id).?;
        while (st.send_window != 0) {
            const len: usize = @intCast(@min(1000, st.send_window));
            const pad: u8 = if (len > 201) 200 else 0;
            try h2.encodeData(gpa, wire, id, filler[0 .. len - if (pad == 0) 0 else @as(usize, pad) + 1], .{ .pad = if (pad == 0) null else pad });
            st.send_window -= @intCast(len);
            conn.conn_send_window -= @intCast(len);
        }
    }
    try peer.toClient(&in);
    _ = try s.awaitHead(ids[n - 1]);
    var held: usize = 0;
    for (ids) |id| {
        try testing.expect(s.unreadLen(id) <= w);
        held += s.unreadLen(id);
    }
    try testing.expect(held <= n * @as(usize, w));
    try testing.expectEqual((n - 2) * @as(usize, w), held - s.unreadLen(ids[0]) - s.unreadLen(ids[1]));
    // Padding is consumed where it stands: what the two do not hold, they were given back.
    try peer.fromClient(&out);
    // Two are canceled. What comes for them, and for one released, is kept nowhere.
    s.cancel(ids[2], .cancel);
    s.cancel(ids[3], .cancel);
    s.release(ids[4]);
    for (0..40) |_| for (ids[2..5]) |id| {
        try h2.encodeData(gpa, wire, id, filler[0..16_384], .{});
        conn.conn_send_window -= 16_384;
    };
    try h2.encodePing(gpa, wire, @splat(0), false);
    try peer.toClient(&in);
    try s.pump();
    for (ids[2..5]) |id| try testing.expectEqual(@as(usize, 0), s.unreadLen(id));
    try testing.expectEqual(@as(usize, 3), s.streams.count());
    try peer.fromClient(&out);
    // Once the rest is dropped as well, the connection's window is whole.
    for ([_]usize{ 0, 1, 5 }) |i| s.cancel(ids[i], .cancel);
    try peer.fromClient(&out);
    try testing.expectEqual(s.conn.conn_recv_window + s.conn.conn_pad_owed, @as(i64, (Options{}).connection_window));
    try testing.expectEqual(s.conn.conn_recv_window, conn.conn_send_window);
}

test "h2 client: a reader that never catches up does not make the buffer grow with the body" {
    const gpa = testing.allocator;
    const w = h2.default_initial_window_size;
    var in: Reader = .fixed("");
    var out: Writer.Allocating = .init(gpa);
    defer out.deinit();
    var s: Session = try .init(gpa, &in, &out.writer, .{});
    defer s.deinit();
    const sid = try s.request(.get, "/big", .{ .authority = "t" });
    var peer: Peer = try .init(&out.writer);
    defer peer.deinit();
    var pattern: [w + 251]u8 = undefined;
    for (&pattern, 0..) |*b, i| b.* = @intCast(i % 251);
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &ok_fields, false);
    try peer.srv.conn.sendData(&peer.srv.wire, sid, pattern[0..w], false);
    try peer.toClient(&in);
    var sent: usize = w;
    var read: usize = 0;
    var most: usize = 0;
    var rbuf: [5000]u8 = undefined;
    for (0..200) |_| {
        const n = try s.readBody(sid, &rbuf);
        try testing.expectEqualSlices(u8, pattern[read % 251 ..][0..n], rbuf[0..n]);
        read += n;
        most = @max(most, s.streams.getPtr(sid).?.body.items.len);
        // The server fills the window up again before the next read.
        try peer.fromClient(&out.writer);
        try peer.srv.conn.sendData(&peer.srv.wire, sid, pattern[sent % 251 ..][0..n], false);
        sent += n;
        try peer.toClient(&in);
        try s.pump();
    }
    try testing.expect(most <= 3 * @as(usize, w));
    // Collecting what is left gives that, not what was read before.
    try peer.srv.conn.sendData(&peer.srv.wire, sid, "", true);
    try peer.toClient(&in);
    var res = try s.awaitResponse(sid);
    defer res.deinit(gpa);
    try testing.expectEqual(sent - read, res.body.len);
    try testing.expectEqualSlices(u8, pattern[read % 251 ..][0..1000], res.body[0..1000]);
}

test "h2 client: a peer that shuts the send window mid-body, then reopens it (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    const out_buf = try gpa.alloc(u8, 160 * 1024);
    defer gpa.free(out_buf);
    var out: Writer = .fixed(out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const w: usize = h2.default_initial_window_size; // what the peer allows
    const body = try gpa.alloc(u8, w + 4_465);
    defer gpa.free(body);
    for (body, 0..) |*b, i| b.* = @intCast('a' + i % 26);

    const sid = try s.openStream(.post, "/upload", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();

    // The one-shot form takes exactly what fits and SAYS SO — the count is
    // the whole contract, and Zig will not let a caller drop it by accident.
    try testing.expectEqual(w, try s.sendDataPartial(sid, body));
    // Window shut: a second attempt takes nothing rather than pretending.
    try testing.expectEqual(@as(usize, 0), try s.sendDataPartial(sid, body[w..]));
    try testing.expect(!s.sendEnded(sid));

    // Exactly the accepted prefix reached the peer — no more, no less.
    try peer.fromClient(&out);
    try testing.expectEqualSlices(u8, body[0..w], peer.got.items);
    try testing.expectEqual(@as(i64, 0), s.conn.conn_send_window);

    // The peer reopens both windows…
    try peer.srv.conn.sendWindowUpdate(&peer.srv.wire, 0, @intCast(w));
    try peer.srv.conn.sendWindowUpdate(&peer.srv.wire, sid, @intCast(w));
    try peer.toClient(&in);

    // …and the blocking form finishes the body on its own, reading the
    // connection for the grant instead of returning short.
    try s.sendData(sid, body[w..], true);
    try testing.expect(s.sendEnded(sid));
    try peer.fromClient(&out);
    try testing.expectEqualSlices(u8, body, peer.got.items);

    // END_STREAM sent: further sends are a caller bug, not a peer event.
    try testing.expectError(error.SendClosed, s.sendData(sid, "more", false));
    try testing.expectError(error.SendClosed, s.closeSend(sid));
}

test "h2 client: the peer finishes its response while the caller is still sending (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid = try s.openStream(.post, "/early", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    try s.sendData(sid, "part-1;", false);
    try peer.fromClient(&out);

    // A complete response, END_STREAM and all, long before the request body
    // is done (a 4xx on the first chunk of an upload looks exactly like it).
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &ok_fields, false);
    try peer.srv.conn.sendData(&peer.srv.wire, sid, "done", true);
    try peer.toClient(&in);

    var rbuf: [64]u8 = undefined;
    try testing.expectEqual(@as(u16, 200), (try s.awaitHead(sid)).status);
    try testing.expectEqualStrings("done", rbuf[0..try s.readBody(sid, &rbuf)]);
    try testing.expectEqual(@as(usize, 0), try s.readBody(sid, &rbuf));
    try testing.expect(s.ended(sid));

    // half-closed (remote) is not half-closed (local), §5.1: our half is
    // still open and the upload continues to completion.
    try testing.expect(!s.sendEnded(sid));
    try s.sendData(sid, "part-2", true);
    try peer.fromClient(&out);
    try testing.expectEqualStrings("part-1;part-2", peer.got.items);

    s.release(sid);
    try testing.expectError(error.UnknownStream, s.sendData(sid, "x", false));
}

test "h2 client: peer RST_STREAM mid-body — buffered octets first, then the error (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid = try s.request(.get, "/half", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    var chunk: [2048]u8 = undefined;
    @memset(&chunk, 'z');
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &ok_fields, false);
    try peer.srv.conn.sendData(&peer.srv.wire, sid, &chunk, false);
    try peer.toClient(&in);

    var rbuf: [1024]u8 = undefined;
    _ = try s.awaitHead(sid);
    try testing.expectEqual(rbuf.len, try s.readBody(sid, &rbuf));

    // The peer gives up mid-stream.
    try peer.srv.conn.sendRstStream(&peer.srv.wire, sid, .internal_error);
    try peer.toClient(&in);

    // What legitimately arrived before the reset is still delivered — the
    // reset surfaces once the reader would otherwise have to wait for more.
    try testing.expectEqual(rbuf.len, try s.readBody(sid, &rbuf));
    try testing.expectError(error.StreamReset, s.readBody(sid, &rbuf));
    try testing.expectEqual(@as(?h2.ErrorCode, .internal_error), s.last_reset_code);
    // The stream is gone, the session is not (§5.4.2).
    try testing.expectError(error.UnknownStream, s.readBody(sid, &rbuf));
    try testing.expectEqual(@as(?Error, null), s.broken);
}

test "h2 client: cancel resets the stream and returns the unread octets' credit (§6.9.1, offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid = try s.request(.get, "/abandon", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    var chunk: [4096]u8 = undefined;
    @memset(&chunk, 'q');
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &ok_fields, false);
    try peer.srv.conn.sendData(&peer.srv.wire, sid, &chunk, false);
    try peer.toClient(&in);

    var rbuf: [1024]u8 = undefined;
    _ = try s.awaitHead(sid);
    try testing.expectEqual(rbuf.len, try s.readBody(sid, &rbuf));

    // The caller walks away with 3 KiB still buffered.
    s.cancel(sid, .cancel);
    try testing.expectError(error.UnknownStream, s.readBody(sid, &rbuf));

    try peer.fromClient(&out);
    try testing.expect(peer.sawReset(sid, .cancel));
    // §6.9.1: octets we discard must still be credited back on the
    // CONNECTION window, or every abandoned download shrinks the shared
    // window permanently and the connection eventually stalls for good. All
    // 4 KiB are accounted for — 1 KiB by consumption, 3 KiB by the drop —
    // so the peer's connection window is whole again.
    const w: i64 = (Options{}).connection_window;
    try testing.expectEqual(w, peer.srv.conn.conn_send_window);
    // Not on the stream window: only what the caller actually READ was ever
    // granted there — the 3 KiB it walked away from were credited back on
    // the connection above and nowhere else. Summed from the frames rather
    // than read off the peer's stream table, because a closed stream is
    // retired from that table (`h2.Connection.everExisted`).
    try testing.expectEqual(@as(i64, rbuf.len), peer.streamCreditGranted(sid));
    try testing.expectEqual(h2.StreamState.closed, peer.srv.conn.stream(sid).?.state);
}

test "h2 client: DATA for a stream we no longer hold is credited immediately (offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid_a = try s.request(.get, "/a", .{ .authority = "t" });
    const sid_b = try s.request(.get, "/b", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();

    // Collect A, then let a late DATA frame for it arrive: we hold nothing,
    // so its connection credit is free at once rather than leaking.
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid_a, &ok_fields, false);
    try peer.srv.conn.sendData(&peer.srv.wire, sid_a, "done", true);
    try peer.toClient(&in);
    var res = try s.awaitResponse(sid_a);
    defer res.deinit(gpa);

    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid_b, &ok_fields, false);
    try peer.srv.conn.sendData(&peer.srv.wire, sid_b, "stray", true);
    try peer.toClient(&in);
    // Drop B without ever collecting it, then pump the frames in.
    s.release(sid_b);
    const sid_c = try s.request(.get, "/c", .{ .authority = "t" });
    try peer.fromClient(&out); // the peer must see C's HEADERS first
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid_c, &ok_fields, false);
    try peer.srv.conn.sendData(&peer.srv.wire, sid_c, "ok", true);
    try peer.toClient(&in);
    var res_c = try s.awaitResponse(sid_c);
    defer res_c.deinit(gpa);
    try testing.expectEqualStrings("ok", res_c.body);

    // Every octet the peer sent is back in its connection window.
    try peer.fromClient(&out);
    try testing.expectEqual(
        @as(i64, (Options{}).connection_window),
        peer.srv.conn.conn_send_window,
    );
}

test "h2 client: DATA arriving before any HEADERS is not handed to the reader (§8.1, offline)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();

    const sid = try s.request(.get, "/ooo", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    // A peer that puts DATA on the wire before the response head. This
    // layer accepts the frame (it is the stream state machine, not the
    // HTTP semantics), so the guard has to live in the reader.
    try peer.srv.conn.sendData(&peer.srv.wire, sid, "leak", false);
    try peer.toClient(&in);

    // Those four octets must NOT reach a caller that has no status to
    // interpret them with: the read waits for the head instead, which on a
    // drained offline transport surfaces as the transport EOF. Without the
    // guard this returns "leak".
    var rbuf: [64]u8 = undefined;
    try testing.expectError(error.ConnectionClosed, s.readBody(sid, &rbuf));
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "re-audit 2026-10-28: h2 client: an exhausted stream-id space is GoawayReceived, the session stays usable" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    s.conn.next_local_stream_id = std.math.maxInt(u31);
    try testing.expectError(error.GoawayReceived, s.request(.get, "/x", .{ .authority = "t" }));
    // Not a protocol failure: the session is not latched broken.
    try testing.expect(s.broken == null);
    try testing.expectError(error.GoawayReceived, s.request(.get, "/y", .{ .authority = "t" }));
    try testing.expect(s.broken == null);
}

test "re-audit 2026-10-28: h2 client: a body over the cap is cancelled with RST_STREAM at the cap, not drained" {
    // Only the in-loop cap check sends RST_STREAM(CANCEL) for the stream
    // (a later check would just release it): the peer must see the reset.
    const gpa = testing.allocator;
    const chunk = strRepeat("0123456789abcdef", 64); // 1024 B
    for ([_]bool{ false, true }) |ends_in_one| {
        var in: Reader = .fixed("");
        var out_buf: [8192]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var s: Session = try .init(gpa, &in, &out, .{ .max_response_body_bytes = 4 * 1024 });
        defer s.deinit();
        const sid = try s.request(.get, "/big", .{ .authority = "t" });
        const sent = out.buffered().len;
        var srv: ScriptedServer = try .init(out.buffered());
        defer srv.deinit();
        try srv.conn.sendHeaders(&srv.wire, sid, &ok_fields, false);
        if (ends_in_one) {
            try srv.conn.sendData(&srv.wire, sid, chunk ++ chunk ++ chunk ++ chunk ++ chunk, true);
        } else {
            for (0..8) |i| try srv.conn.sendData(&srv.wire, sid, chunk, i == 7);
        }
        in = .fixed(srv.wire.items);
        try testing.expectError(error.BodyTooLarge, s.awaitResponse(sid));

        var reply: std.ArrayList(u8) = .empty;
        defer reply.deinit(gpa);
        for (srv.events.items) |*ev| ev.deinit(gpa);
        srv.events.clearRetainingCapacity();
        try srv.conn.recv(out.buffered()[sent..], &reply, &srv.events);
        var saw_reset = false;
        for (srv.events.items) |ev| switch (ev) {
            .stream_reset => |r| if (r.stream_id == sid) {
                saw_reset = true;
                try testing.expectEqual(h2.ErrorCode.cancel, r.code);
            },
            else => {},
        };
        try testing.expect(saw_reset);
    }
}

// ── whole-module mutation run, wave 2 (2026-11-07): tests the schemata asked for ──

test "mutation run 2: h2 client shutdown sends GOAWAY(NO_ERROR) on a live session and nothing on a broken one" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    s.shutdown();
    try peer.fromClient(&out);
    var saw_goaway = false;
    for (peer.srv.events.items) |ev| {
        if (ev == .goaway and ev.goaway.code == .no_error) saw_goaway = true;
    }
    try testing.expect(saw_goaway);

    s.broken = error.ProtocolError;
    const before = out.buffered().len;
    s.shutdown();
    try testing.expectEqual(before, out.buffered().len);
    try testing.expectEqual(@as(usize, 0), s.wire.items.len);
}

test "mutation run 2: h2 client drops TE other than trailers and lets a caller's User-Agent replace the default" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{ .user_agent = "default-ua" });
    defer s.deinit();
    _ = try s.request(.get, "/a", .{ .authority = "t", .headers = &.{
        .{ .name = "TE", .value = "gzip" },
        .{ .name = "User-Agent", .value = "mine" },
    } });
    _ = try s.request(.get, "/b", .{ .authority = "t", .headers = &.{
        .{ .name = "TE", .value = "trailers" },
    } });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    var blocks: usize = 0;
    for (peer.srv.events.items) |ev| {
        if (ev != .headers) continue;
        blocks += 1;
        var te: ?[]const u8 = null;
        var uas: usize = 0;
        var ua: []const u8 = "";
        for (ev.headers.headers.fields) |f| {
            if (std.mem.eql(u8, f.name, "te")) te = f.value;
            if (std.mem.eql(u8, f.name, "user-agent")) {
                uas += 1;
                ua = f.value;
            }
        }
        try testing.expectEqual(@as(usize, 1), uas);
        if (ev.headers.stream_id == 1) {
            try testing.expect(te == null);
            try testing.expectEqualStrings("mine", ua);
        } else {
            try testing.expectEqualStrings("trailers", te.?);
            try testing.expectEqualStrings("default-ua", ua);
        }
    }
    try testing.expectEqual(@as(usize, 2), blocks);
}

test "mutation run 2: h2 client with a shut send window — a partial send frames nothing, closeSend still ends the stream" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    const sid = try s.openStream(.post, "/up", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    var settings: h2.Settings = .{};
    settings.initial_window_size = 0;
    try h2.encodeSettings(gpa, &peer.srv.wire, settings);
    try peer.toClient(&in);
    try s.pump(); // applies the server's SETTINGS (and its preface)
    const before = out.buffered().len;
    try testing.expectEqual(@as(usize, 0), try s.sendDataPartial(sid, "abc"));
    try testing.expectEqual(before, out.buffered().len);
    try s.closeSend(sid);
    try testing.expect(s.sendEnded(sid));
}

test "mutation run 2: h2 client — a response that ends without any HEADERS is MalformedResponse, its DATA never handed out" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    const sid = try s.request(.get, "/x", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    try peer.srv.conn.sendData(&peer.srv.wire, sid, "leak", true);
    try peer.toClient(&in);
    var rbuf: [64]u8 = undefined;
    try testing.expectError(error.MalformedResponse, s.readBody(sid, &rbuf));
}

test "mutation run 2: h2 client — readBody reclaims a fully drained buffer; cancel after release frames nothing" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    const sid = try s.request(.get, "/hello", .{ .authority = "t" });
    var srv_out: [8192]u8 = undefined;
    serveStaged(&in, &out, &srv_out, .{ .handler = testHandler });
    var rbuf: [5]u8 = undefined;
    try testing.expectEqual(@as(usize, 5), try s.readBody(sid, &rbuf));
    try testing.expectEqualStrings("hello", &rbuf);
    try testing.expectEqual(@as(usize, 0), s.streams.getPtr(sid).?.body.items.len);
    try testing.expectEqual(@as(usize, 0), try s.readBody(sid, &rbuf));
    s.release(sid);
    s.cancel(sid, .cancel);
    try testing.expectEqual(@as(usize, 0), s.wire.items.len);
}

test "mutation run 2: h2 client — a GOAWAY below a stream whose body is still arriving refuses it (retryable), not a hang" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    const sid = try s.request(.get, "/x", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &.{.{ .name = ":status", .value = "200" }}, false);
    try peer.toClient(&in);
    _ = try s.awaitHead(sid);
    // The GOAWAY lands while the reader waits for body octets.
    try h2.encodeGoaway(gpa, &peer.srv.wire, 0, .no_error, "");
    try peer.toClient(&in);
    var rbuf: [16]u8 = undefined;
    try testing.expectError(error.StreamRefused, s.readBody(sid, &rbuf));
}

test "mutation run 2: h2 client skips interim 1xx heads (100 included) and keeps a stream whose id equals GOAWAY's last" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    const sid = try s.request(.get, "/x", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    // GOAWAY naming this very stream as the last processed one: it is NOT
    // refused (§6.8 refuses only ids above it).
    try h2.encodeGoaway(gpa, &peer.srv.wire, sid, .no_error, "");
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &.{.{ .name = ":status", .value = "100" }}, false);
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &.{.{ .name = ":status", .value = "103" }}, false);
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &.{.{ .name = ":status", .value = "200" }}, false);
    try peer.srv.conn.sendData(&peer.srv.wire, sid, "ok", true);
    try peer.toClient(&in);
    var res = try s.awaitResponse(sid);
    defer res.deinit(gpa);
    try testing.expectEqual(@as(u16, 200), res.status);
    try testing.expectEqualStrings("ok", res.body);
    try testing.expect(res.trailers == null);
}

test "Session.nextInterim: :status is the first field, wherever the server put it" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    const sid = try s.openStream(.get, "/x", .{ .authority = "t", .interim = true });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &.{
        .{ .name = ":path", .value = "200" },
        .{ .name = "link", .value = "</a>" },
        .{ .name = ":status", .value = "103" },
        .{ .name = "x-last", .value = "1" },
    }, false);
    try peer.toClient(&in);
    var list = (try s.nextInterim(sid)).?;
    defer list.deinit(gpa);
    const names = [_][]const u8{ ":status", ":path", "link", "x-last" };
    try testing.expectEqual(names.len, list.fields.len);
    for (names, list.fields) |n, f| try testing.expectEqualStrings(n, f.name);
    try testing.expectEqualStrings("103", list.fields[0].value);
}

test "Session: after a write that failed in the middle nothing is sent any more" {
    // `ping` has nobody to tell, so the loss is found by who comes next.
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(testing.allocator, &in, &out, .{});
    defer s.deinit();
    out.end = out_buf.len - 10; // room for a part of a frame
    s.ping();
    out.end = 0;
    s.ping();
    try testing.expectError(error.WriteFailed, s.request(.get, "/x", .{ .authority = "t" }));
    try testing.expectEqual(0, out.end);
}

test "mutation run 2: h2 client — a stream-scoped protocol error (PRIORITY on itself) fails that stream with StreamReset" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    const sid = try s.request(.get, "/x", .{ .authority = "t" });
    var peer: Peer = try .init(&out);
    defer peer.deinit();
    try peer.srv.conn.sendHeaders(&peer.srv.wire, sid, &.{.{ .name = ":status", .value = "200" }}, false);
    try h2.encodePriority(gpa, &peer.srv.wire, sid, .{ .exclusive = false, .dependency = sid, .weight = 16 });
    try peer.toClient(&in);
    var rbuf: [16]u8 = undefined;
    try testing.expectError(error.StreamReset, s.readBody(sid, &rbuf));
}

test "Session.readBody with an empty buffer is EmptyBuffer, not a panic (2026-11-07)" {
    const gpa = testing.allocator;
    var in: Reader = .fixed("");
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &in, &out, .{});
    defer s.deinit();
    const sid = try s.request(.get, "/t", .{ .authority = "t" });
    try testing.expectError(error.EmptyBuffer, s.readBody(sid, &.{}));
}

// ── mutation 2026-11-28 (delta audit) ───────────────────────────────────────

/// Bounded wait for the shared session's reader flag.
fn awaitReading(io: std.Io, sync: *Session.Sync, want: bool, reads: usize) !void {
    var waited: usize = 0;
    while (true) : (waited += 1) {
        sync.lock();
        const ok = sync.reading == want and sync.reads >= reads;
        sync.unlock();
        if (ok) return;
        if (waited == 10_000) return error.TestTimedOut; // 20 s and more: a busy machine
        io.sleep(.fromMilliseconds(2), .awake) catch {};
    }
}

test "mutation 2026-11-28: a shared session has one reader at a time; the follower waits for the leader's fold" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var gate: GatedIn = undefined;
    gate.init(io);
    defer gate.deinit();
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &gate.reader, &out, .{});
    defer s.deinit();
    var sync: Session.Sync = .init(io);
    s.share(&sync);

    sync.lock();
    const sid_a = try s.request(.get, "/a", .{ .authority = "t" });
    const sid_b = try s.request(.get, "/b", .{ .authority = "t" });
    var srv: ScriptedServer = try .init(out.buffered());
    sync.unlock();
    defer srv.deinit();

    var a: SharedWaiter = .{ .s = &s, .sync = &sync, .sid = sid_a };
    var b: SharedWaiter = .{ .s = &s, .sync = &sync, .sid = sid_b };
    const ta = try std.Thread.spawn(.{}, SharedWaiter.run, .{&a});
    defer ta.join();
    errdefer gate.close();
    try awaitReading(io, &sync, true, 1);
    const tb = try std.Thread.spawn(.{}, SharedWaiter.run, .{&b});
    defer tb.join();
    errdefer gate.close();
    // B is behind A: it does not read, it waits for A's progress.
    io.sleep(.fromMilliseconds(60), .awake) catch {};
    sync.lock();
    try testing.expect(sync.reading);
    try testing.expectEqual(@as(usize, 1), sync.reads);
    sync.unlock();
    try testing.expect(!b.done.load(.acquire));

    // A's read brings B's whole response: A folds it and wakes B (broadcast),
    // B returns without a read of its own; A, whose stream is open, reads again.
    try srv.conn.sendHeaders(&srv.wire, sid_b, &ok_fields, false);
    try srv.conn.sendData(&srv.wire, sid_b, "BB", true);
    try gate.push(srv.wire.items);
    srv.wire.clearRetainingCapacity();
    try awaitTrue(io, &b.done);
    try testing.expectEqual(@as(?Error, null), b.err);
    try testing.expectEqualStrings("BB", b.body[0..b.len]);
    try awaitReading(io, &sync, true, 2);
    sync.lock();
    try testing.expectEqual(@as(usize, 2), sync.reads);
    sync.unlock();
    try testing.expect(!a.done.load(.acquire));

    try srv.conn.sendHeaders(&srv.wire, sid_a, &ok_fields, false);
    try srv.conn.sendData(&srv.wire, sid_a, "AA", true);
    try gate.push(srv.wire.items);
    try awaitTrue(io, &a.done);
    try testing.expectEqual(@as(?Error, null), a.err);
    try testing.expectEqualStrings("AA", a.body[0..a.len]);
}

test "mutation 2026-11-28: a shared session whose transport dies latches ConnectionClosed for later calls too" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var gate: GatedIn = undefined;
    gate.init(io);
    defer gate.deinit();
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &gate.reader, &out, .{});
    defer s.deinit();
    var sync: Session.Sync = .init(io);
    s.share(&sync);
    sync.lock();
    const sid_a = try s.request(.get, "/a", .{ .authority = "t" });
    sync.unlock();
    var a: SharedWaiter = .{ .s = &s, .sync = &sync, .sid = sid_a };
    const ta = try std.Thread.spawn(.{}, SharedWaiter.run, .{&a});
    try awaitReading(io, &sync, true, 1);
    gate.close();
    ta.join();
    try testing.expectEqual(@as(?Error, error.ConnectionClosed), a.err);
    // Latched: the session is broken for whoever asks next, with no read.
    try testing.expectEqual(@as(?Error, error.ConnectionClosed), s.broken);
    sync.lock();
    defer sync.unlock();
    const reads = sync.reads;
    try testing.expectError(error.ConnectionClosed, s.awaitResponse(sid_a));
    try testing.expectEqual(reads, sync.reads);
}

fn alwaysCanceled(_: *anyopaque) bool {
    return true;
}

test "mutation 2026-11-28: a reader whose own task was canceled fails Canceled and the session lives; a canceled follower stops waiting" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var gate: GatedIn = undefined;
    gate.init(io);
    defer gate.deinit();
    var out_buf: [16384]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var s: Session = try .init(gpa, &gate.reader, &out, .{});
    defer s.deinit();
    var sync: Session.Sync = .init(io);
    s.share(&sync);
    var flag: u8 = 0;
    sync.read_canceled = .{ .ctx = &flag, .func = alwaysCanceled };
    sync.lock();
    const sid_a = try s.request(.get, "/a", .{ .authority = "t" });
    const sid_b = try s.request(.get, "/b", .{ .authority = "t" });
    sync.unlock();

    var a: SharedWaiter = .{ .s = &s, .sync = &sync, .sid = sid_a };
    var b: SharedWaiter = .{ .s = &s, .sync = &sync, .sid = sid_b };
    const ta = try std.Thread.spawn(.{}, SharedWaiter.run, .{&a});
    try awaitReading(io, &sync, true, 1);
    // A follower behind the reader, canceled while it waits: it just stops.
    var fb = try io.concurrent(SharedWaiter.run, .{&b});
    io.sleep(.fromMilliseconds(60), .awake) catch {};
    fb.cancel(io);
    try testing.expectEqual(@as(?Error, error.Canceled), b.err);
    // The reader's read fails with its own cancelation: that call fails
    // Canceled, nothing is latched.
    gate.close();
    ta.join();
    try testing.expectEqual(@as(?Error, error.Canceled), a.err);
    try testing.expectEqual(@as(?Error, null), s.broken);
}

// ── stall limit per stream (2026-12-13) ─────────────────────────────────────

/// A task that streams one stream's body with `readBody` to its end.
const BodyWaiter = struct {
    s: *Session,
    sync: *Session.Sync,
    sid: u31,
    done: std.atomic.Value(bool) = .init(false),
    body: [256]u8 = undefined,
    len: usize = 0,
    err: ?Error = null,
    end_ms: i64 = 0,

    fn run(w: *BodyWaiter) void {
        w.sync.lock();
        defer w.sync.unlock();
        defer w.done.store(true, .release);
        defer w.end_ms = nowMs(w.sync.io);
        var buf: [32]u8 = undefined;
        while (true) {
            const n = w.s.readBody(w.sid, &buf) catch |e| {
                w.err = e;
                return;
            };
            if (n == 0) return;
            const take = @min(n, w.body.len - w.len);
            @memcpy(w.body[w.len..][0..take], buf[0..take]);
            w.len += take;
        }
    }
};

fn nowMs(io: std.Io) i64 {
    const ts = std.Io.Clock.Timestamp.now(io, .awake);
    return @intCast(@divTrunc(ts.raw.nanoseconds, std.time.ns_per_ms));
}

/// Two streams, A with a stall limit and B without, both with their head
/// received, on a shared session over a hand-fed transport.
const StallRig = struct {
    threaded: std.Io.Threaded,
    io: std.Io,
    gate: GatedIn,
    out_buf: [16384]u8,
    out: Writer,
    s: Session,
    sync: Session.Sync,
    srv: ScriptedServer,
    sid_a: u31,
    sid_b: u31,
    a: BodyWaiter,
    b: BodyWaiter,
    ta: ?std.Thread = null,
    tb: ?std.Thread = null,

    fn init(r: *StallRig, a_limit_ms: u32) !void {
        const gpa = testing.allocator;
        r.ta = null;
        r.tb = null;
        r.threaded = std.Io.Threaded.init(gpa, .{});
        r.io = r.threaded.io();
        r.gate.init(r.io);
        r.out = .fixed(&r.out_buf);
        r.s = try .init(gpa, &r.gate.reader, &r.out, .{});
        r.sync = .init(r.io);
        r.s.share(&r.sync);
        r.gate.sync = &r.sync;
        r.sync.lock();
        r.sid_a = try r.s.request(.get, "/a", .{ .authority = "t" });
        r.sid_b = try r.s.request(.get, "/b", .{ .authority = "t" });
        r.srv = try .init(r.out.buffered());
        r.s.setStallLimit(r.sid_a, a_limit_ms);
        r.sync.unlock();
        try r.srv.conn.sendHeaders(&r.srv.wire, r.sid_a, &ok_fields, false);
        try r.srv.conn.sendHeaders(&r.srv.wire, r.sid_b, &ok_fields, false);
        try r.push();
        r.a = .{ .s = &r.s, .sync = &r.sync, .sid = r.sid_a };
        r.b = .{ .s = &r.s, .sync = &r.sync, .sid = r.sid_b };
    }

    fn push(r: *StallRig) !void {
        try r.gate.push(r.srv.wire.items);
        r.srv.wire.clearRetainingCapacity();
    }

    fn data(r: *StallRig, sid: u31, bytes: []const u8, end: bool) !void {
        try r.srv.conn.sendData(&r.srv.wire, sid, bytes, end);
        try r.push();
    }

    /// Start the waiter of the stream that must read the transport first,
    /// wait until it does, then the other one (a follower behind it).
    fn start(r: *StallRig, a_leads: bool) !void {
        if (a_leads) {
            r.ta = try std.Thread.spawn(.{}, BodyWaiter.run, .{&r.a});
            try awaitReading(r.io, &r.sync, true, 1);
            r.tb = try std.Thread.spawn(.{}, BodyWaiter.run, .{&r.b});
        } else {
            r.tb = try std.Thread.spawn(.{}, BodyWaiter.run, .{&r.b});
            try awaitReading(r.io, &r.sync, true, 1);
            r.ta = try std.Thread.spawn(.{}, BodyWaiter.run, .{&r.a});
        }
        // The follower is parked behind the leader.
        r.io.sleep(.fromMilliseconds(50), .awake) catch {};
    }

    fn deinit(r: *StallRig) void {
        r.gate.close();
        if (r.ta) |t| t.join();
        if (r.tb) |t| t.join();
        r.srv.deinit();
        r.s.deinit();
        r.gate.deinit();
        r.threaded.deinit();
    }

    /// Whether the session's output carries RST_STREAM CANCEL for `sid`.
    fn sentCancel(r: *StallRig, sid: u31) !bool {
        var chk = try ScriptedServer.init(r.out.buffered());
        defer chk.deinit();
        for (chk.events.items) |ev| switch (ev) {
            .stream_reset => |x| if (x.stream_id == sid and x.code == .cancel) return true,
            else => {},
        };
        return false;
    }
};

const stall_slack_ms = 1500;

fn expectATimedOut(r: *StallRig, t0: i64, limit_ms: i64) !void {
    try awaitTrue(r.io, &r.a.done);
    try testing.expectEqual(@as(?Error, error.Timeout), r.a.err);
    const took = r.a.end_ms - t0;
    try testing.expect(took >= @divTrunc(limit_ms * 8, 10));
    // Late by a busy machine's scheduling (886 ms for a limit of 250 ms was
    // seen), not by another limit: callers pick one that this can tell apart.
    try testing.expect(took < limit_ms + stall_slack_ms);
    // Only A is gone: RST_STREAM CANCEL went out, the session is intact, B waits on.
    try testing.expect(try r.sentCancel(r.sid_a));
    try testing.expectEqual(@as(?Error, null), r.s.broken);
    try testing.expect(!r.b.done.load(.acquire));
}

fn stallSilentRig(a_leads: bool) !void {
    var r: StallRig = undefined;
    try r.init(1000); // twice and a half of it is past `stall_slack_ms`
    defer r.deinit();
    const t0 = nowMs(r.io);
    try r.start(a_leads);
    try expectATimedOut(&r, t0, 1000);
    // B, which has no limit, takes the read over (or carries on) and finishes.
    try r.data(r.sid_b, "BB", true);
    try awaitTrue(r.io, &r.b.done);
    try testing.expectEqual(@as(?Error, null), r.b.err);
    try testing.expectEqualStrings("BB", r.b.body[0..r.b.len]);
}

test "stall limit: a stream that gets nothing times out on time, whether it leads the read or follows; the other stream carries on" {
    try stallSilentRig(true);
    try stallSilentRig(false);
}

fn stallChattyRig(a_leads: bool) !void {
    var r: StallRig = undefined;
    try r.init(300);
    defer r.deinit();
    const t0 = nowMs(r.io);
    try r.start(a_leads);
    // Traffic on B every 100 ms keeps the socket (and B) busy: it must not
    // keep A alive. It goes on for longer than `expectATimedOut` allows, so that
    // a limit which the traffic restarts is late.
    var i: usize = 0;
    while (i < 30 and !r.a.done.load(.acquire)) : (i += 1) {
        try r.data(r.sid_b, "b", false);
        r.io.sleep(.fromMilliseconds(100), .awake) catch {};
    }
    try expectATimedOut(&r, t0, 300);
    try r.data(r.sid_b, "!", true);
    try awaitTrue(r.io, &r.b.done);
    try testing.expectEqual(@as(?Error, null), r.b.err);
    try testing.expect(std.mem.endsWith(u8, r.b.body[0..r.b.len], "b!"));
}

test "stall limit: other streams' traffic does not prolong a stalled stream, leader or follower" {
    try stallChattyRig(true);
    try stallChattyRig(false);
}

/// A limit, and a gap between frames far enough under it that a busy machine
/// does not stretch one past it; `trickle_frames` gaps are past it together.
const trickle_limit_ms = 1500;
const trickle_gap_ms = 300;
const trickle_frames = 6;

fn stallTrickleRig(a_leads: bool) !void {
    var r: StallRig = undefined;
    try r.init(trickle_limit_ms);
    defer r.deinit();
    try r.start(a_leads);
    // Longer than the limit in all, never longer than the limit apart.
    for (0..trickle_frames) |_| {
        r.io.sleep(.fromMilliseconds(trickle_gap_ms), .awake) catch {};
        try r.data(r.sid_a, "a", false);
    }
    try r.data(r.sid_a, "A", true);
    try awaitTrue(r.io, &r.a.done);
    try testing.expectEqual(@as(?Error, null), r.a.err);
    try testing.expectEqualStrings("aaaaaaA", r.a.body[0..r.a.len]);
    try r.data(r.sid_b, "B", true);
    try awaitTrue(r.io, &r.b.done);
    try testing.expectEqual(@as(?Error, null), r.b.err);
}

test "stall limit: a stream that keeps getting DATA never times out (the clock is the stream's own, restarted per frame)" {
    try stallTrickleRig(true);
    try stallTrickleRig(false);
}

test "stall limit: a canceled task is Canceled, not Timeout (follower, and leader through read_canceled)" {
    // Follower: canceled while it waits with a deadline.
    {
        var r: StallRig = undefined;
        try r.init(5000);
        defer r.deinit();
        r.tb = try std.Thread.spawn(.{}, BodyWaiter.run, .{&r.b});
        try awaitReading(r.io, &r.sync, true, 1);
        var fa = try r.io.concurrent(BodyWaiter.run, .{&r.a});
        r.io.sleep(.fromMilliseconds(80), .awake) catch {};
        fa.cancel(r.io);
        try testing.expectEqual(@as(?Error, error.Canceled), r.a.err);
        try testing.expectEqual(@as(?Error, null), r.s.broken);
    }
    // Leader: its read ends because its task was canceled (`read_canceled`), with a deadline armed.
    {
        var r: StallRig = undefined;
        try r.init(5000);
        defer r.deinit();
        var flag: u8 = 0;
        r.sync.read_canceled = .{ .ctx = &flag, .func = alwaysCanceled };
        r.ta = try std.Thread.spawn(.{}, BodyWaiter.run, .{&r.a});
        try awaitReading(r.io, &r.sync, true, 1);
        r.gate.close();
        try awaitTrue(r.io, &r.a.done);
        try testing.expectEqual(@as(?Error, error.Canceled), r.a.err);
        try testing.expectEqual(@as(?Error, null), r.s.broken);
    }
}

test "stall limit: a frame on the stream that carries no body octet (an empty DATA frame) restarts the clock too" {
    var r: StallRig = undefined;
    try r.init(trickle_limit_ms);
    defer r.deinit();
    try r.start(true);
    // Empty DATA frames: longer than the limit with no body octet, each gap
    // shorter than the limit. `readBody` stays inside one wait the whole
    // time, so only the stream's activity can keep it alive.
    for (0..trickle_frames) |_| {
        r.io.sleep(.fromMilliseconds(trickle_gap_ms), .awake) catch {};
        try r.data(r.sid_a, "", false);
    }
    try r.data(r.sid_a, "A", true);
    try awaitTrue(r.io, &r.a.done);
    try testing.expectEqual(@as(?Error, null), r.a.err);
    try testing.expectEqualStrings("A", r.a.body[0..r.a.len]);
    try r.data(r.sid_b, "B", true);
    try awaitTrue(r.io, &r.b.done);
}

test "h2 client: differing or unparsable content-length lines make the response malformed" {
    const gpa = testing.allocator;
    const cases = [_]struct { a: []const u8, b: ?[]const u8, ok: bool }{
        .{ .a = "4", .b = "5", .ok = false },
        .{ .a = "+4", .b = null, .ok = false },
        .{ .a = "4, 4", .b = null, .ok = false },
        .{ .a = "x", .b = "4", .ok = false },
        .{ .a = "4", .b = "4", .ok = true },
        .{ .a = "4", .b = null, .ok = true },
    };
    for (cases) |c| {
        errdefer std.debug.print("case {s} {?s}\n", .{ c.a, c.b });
        var in: Reader = .fixed("");
        var out_buf: [8192]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var s: Session = try .init(gpa, &in, &out, .{});
        defer s.deinit();
        const sid = try s.request(.get, "/", .{ .authority = "t" });
        var srv: ScriptedServer = try .init(out.buffered());
        defer srv.deinit();
        const fields = [_]hpack.Field{
            .{ .name = ":status", .value = "200" },
            .{ .name = "content-length", .value = c.a },
            .{ .name = "content-length", .value = c.b orelse "" },
        };
        try srv.conn.sendHeaders(&srv.wire, sid, fields[0..if (c.b == null) 2 else 3], false);
        try srv.conn.sendData(&srv.wire, sid, "body", true);
        in = .fixed(srv.wire.items);
        try s.pump();
        if (c.ok) {
            var res = try s.awaitResponse(sid);
            defer res.deinit(gpa);
            try testing.expectEqualStrings("body", res.body);
        } else {
            try testing.expectError(error.MalformedResponse, s.awaitHead(sid));
        }
    }
}

// ── deadline per stream, and a reader of the session's own (2026-12-25) ─────

/// A task that waits for one stream's head, or sends to it.
const DeadlineWaiter = struct {
    s: *Session,
    sync: *Session.Sync,
    sid: u31,
    send: []const u8 = "",
    done: std.atomic.Value(bool) = .init(false),
    err: ?Error = null,

    fn run(w: *DeadlineWaiter) void {
        w.sync.lock();
        defer w.sync.unlock();
        defer w.done.store(true, .release);
        if (w.send.len != 0) {
            w.s.sendData(w.sid, w.send, true) catch |e| {
                w.err = e;
            };
            return;
        }
        _ = w.s.awaitHead(w.sid) catch |e| {
            w.err = e;
        };
    }
};

fn sinceMs(io: std.Io, t0: i64) i64 {
    return nowMs(io) - t0;
}

test "deadline: a wait for the head ends at it, whether the call reads for the others or follows; they carry on" {
    for ([_]bool{ true, false }) |leads| {
        errdefer std.debug.print("leads: {}\n", .{leads});
        var r: StallRig = undefined;
        try r.init(0);
        defer r.deinit();
        r.sync.lock();
        const sid = try r.s.request(.get, "/late", .{ .authority = "t" });
        const t0 = nowMs(r.io);
        r.s.setDeadline(sid, .fromNow(r.io, .{ .raw = .fromMilliseconds(150), .clock = .awake }));
        r.sync.unlock();
        var w: DeadlineWaiter = .{ .s = &r.s, .sync = &r.sync, .sid = sid };
        if (!leads) {
            r.tb = try std.Thread.spawn(.{}, BodyWaiter.run, .{&r.b});
            try awaitReading(r.io, &r.sync, true, 1);
        }
        const t = try std.Thread.spawn(.{}, DeadlineWaiter.run, .{&w});
        defer t.join();
        if (leads) {
            try awaitReading(r.io, &r.sync, true, 1);
            r.tb = try std.Thread.spawn(.{}, BodyWaiter.run, .{&r.b});
        }
        try awaitTrue(r.io, &w.done);
        try testing.expectEqual(@as(?Error, error.Timeout), w.err);
        try testing.expect(sinceMs(r.io, t0) >= 150);
        try testing.expect(try r.sentCancel(sid));
        try testing.expectEqual(@as(?Error, null), r.s.broken);
        try testing.expect(!r.b.done.load(.acquire));
        // B, with no deadline, reads on from there.
        try r.data(r.sid_b, "BB", true);
        try awaitTrue(r.io, &r.b.done);
        try testing.expectEqual(@as(?Error, null), r.b.err);
        try testing.expectEqualStrings("BB", r.b.body[0..r.b.len]);
    }
}

test "deadline: a body that arrived is delivered past it, then the wait for more fails; the earlier of it and the stall limit counts" {
    var r: StallRig = undefined;
    try r.init(60_000);
    defer r.deinit();
    try r.data(r.sid_a, "kept", false);
    r.sync.lock();
    defer r.sync.unlock();
    r.s.setDeadline(r.sid_a, .fromNow(r.io, .{ .raw = .fromMilliseconds(-1), .clock = .awake }));
    // The octets are read from the transport by another stream's wait.
    _ = try r.s.awaitHead(r.sid_b);
    while (r.s.unreadLen(r.sid_a) == 0) try r.s.poll();
    var buf: [16]u8 = undefined;
    try testing.expectEqualStrings("kept", buf[0..try r.s.readBody(r.sid_a, &buf)]);
    try testing.expectError(error.Timeout, r.s.readBody(r.sid_a, &buf));
    try testing.expectError(error.UnknownStream, r.s.readBody(r.sid_a, &buf));
    try testing.expectEqual(@as(?Error, null), r.s.broken);
    // The other way round: the stall limit is the earlier one.
    r.s.setStallLimit(r.sid_b, 50);
    r.s.setDeadline(r.sid_b, .fromNow(r.io, .{ .raw = .fromMilliseconds(60_000), .clock = .awake }));
    try testing.expectError(error.Timeout, r.s.readBody(r.sid_b, &buf));
    // Taking one away on a stream that is gone is nothing.
    r.s.setDeadline(r.sid_b, null);
}

test "deadline: a send that waits for the window ends at it" {
    var r: StallRig = undefined;
    try r.init(0);
    defer r.deinit();
    const big = try testing.allocator.alloc(u8, h2.default_initial_window_size + 1);
    defer testing.allocator.free(big);
    @memset(big, 'x');
    // Room for what the window lets through.
    var sink: Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    r.sync.lock();
    r.s.out = &sink.writer;
    const sid = try r.s.openStream(.post, "/up", .{ .authority = "t" });
    r.s.setDeadline(sid, .fromNow(r.io, .{ .raw = .fromMilliseconds(120), .clock = .awake }));
    r.sync.unlock();
    var w: DeadlineWaiter = .{ .s = &r.s, .sync = &r.sync, .sid = sid, .send = big };
    const t = try std.Thread.spawn(.{}, DeadlineWaiter.run, .{&w});
    defer t.join();
    try awaitTrue(r.io, &w.done);
    try testing.expectEqual(@as(?Error, error.Timeout), w.err);
    r.sync.lock();
    defer r.sync.unlock();
    try testing.expectEqual(@as(?Error, null), r.s.broken);
    r.s.out = &r.out;
}

test "poll: a session with a reader of its own answers a PING and sees a GOAWAY with no request waiting" {
    const Poller = struct {
        s: *Session,
        sync: *Session.Sync,
        goaway: std.atomic.Value(bool) = .init(false),
        err: ?Error = null,

        fn run(w: *@This()) void {
            w.sync.lock();
            defer w.sync.unlock();
            while (true) {
                w.s.poll() catch |e| {
                    w.err = e;
                    return;
                };
                if (w.s.goaway != null) w.goaway.store(true, .release);
            }
        }
    };
    var r: StallRig = undefined;
    try r.init(0);
    defer r.deinit();
    var p: Poller = .{ .s = &r.s, .sync = &r.sync };
    const t = try std.Thread.spawn(.{}, Poller.run, .{&p});
    defer t.join();
    defer r.gate.close();
    try awaitReading(r.io, &r.sync, true, 1);
    // A follower gets its stream from what the reader folds.
    r.tb = try std.Thread.spawn(.{}, BodyWaiter.run, .{&r.b});
    try r.srv.conn.sendPing(&r.srv.wire, "are-you?".*);
    try r.data(r.sid_b, "BB", true);
    try awaitTrue(r.io, &r.b.done);
    try testing.expectEqualStrings("BB", r.b.body[0..r.b.len]);
    try r.srv.conn.sendGoaway(&r.srv.wire, .no_error, "");
    try r.push();
    try awaitTrue(r.io, &p.goaway);
    r.sync.lock();
    defer r.sync.unlock();
    var chk = try ScriptedServer.init(r.out.buffered());
    defer chk.deinit();
    var acked = false;
    for (chk.events.items) |ev| switch (ev) {
        .ping_ack => |a| acked = acked or std.mem.eql(u8, &a.data, "are-you?"),
        else => {},
    };
    try testing.expect(acked);
}

// ── tests of the session's inner steps ──────────────────────────────────────
//
// No socket: the writer below runs a test's action in the middle of a write
// (the session is unlocked then), and a test sets the state that in real use
// another task would have left.

/// A transport that notes what is written.
const Tap = struct {
    w: Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    bytes: std.ArrayList(u8) = .empty,
    writes: usize = 0,
    /// Every write fails.
    broken: bool = false,
    hook: ?*const fn (*Tap) void = null,
    s: *Session = undefined,
    sync: *Session.Sync = undefined,
    thread: std.Thread.Id = 0,
    seen: [8]i64 = @splat(0),

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const t: *Tap = @alignCast(@fieldParentPtr("w", w));
        t.thread = std.Thread.getCurrentId();
        if (t.hook) |h| h(t);
        t.writes += 1;
        if (t.broken) return error.WriteFailed;
        var n: usize = 0;
        for (data, 0..) |d, i| {
            for (0..if (i + 1 == data.len) splat else 1) |_| {
                t.bytes.appendSlice(testing.allocator, d) catch return error.WriteFailed;
                n += d.len;
            }
        }
        return n;
    }
};

/// A shared session over a `Tap`, its mutex held by the test.
const Desk = struct {
    in: Reader,
    tap: Tap,
    s: Session,
    sync: Session.Sync,
    srv: ?ScriptedServer,

    /// In place.
    fn start(d: *Desk) !void {
        d.in = .fixed("");
        d.tap = .{};
        d.srv = null;
        errdefer d.tap.bytes.deinit(testing.allocator);
        d.s = try .init(testing.allocator, &d.in, &d.tap.w, .{});
        d.sync = .init(testing.io);
        d.s.share(&d.sync);
        d.tap.s = &d.s;
        d.tap.sync = &d.sync;
        d.sync.lock();
    }

    fn stop(d: *Desk) void {
        d.sync.unlock();
        d.s.deinit();
        if (d.srv) |*srv| srv.deinit();
        d.tap.bytes.deinit(testing.allocator);
    }

    fn open(d: *Desk) !u31 {
        return d.s.openStream(.post, "/", .{ .authority = "t" });
    }

    /// The server, which has taken what was written when it was first asked for.
    fn server(d: *Desk) !*ScriptedServer {
        if (d.srv == null) d.srv = try .init(d.tap.bytes.items);
        return &d.srv.?;
    }

    /// The session reads what the server has staged.
    fn hear(d: *Desk) !void {
        d.in = .fixed(d.srv.?.wire.items);
        defer d.srv.?.wire.clearRetainingCapacity();
        try d.s.poll();
    }

    fn soon(ms: i64) std.Io.Clock.Timestamp {
        return .fromNow(testing.io, .{ .raw = .fromMilliseconds(ms), .clock = .awake });
    }
};

/// A task that waits on one of the two conditions of a shared session without
/// being counted among those who wait.
const Sleeper = struct {
    sync: *Session.Sync,
    on: enum { turned, progress },
    in: std.atomic.Value(bool) = .init(false),
    woke: std.atomic.Value(bool) = .init(false),
    task: std.Io.Future(void) = undefined,

    fn run(z: *Sleeper) void {
        z.sync.lock();
        defer z.sync.unlock();
        z.in.store(true, .release);
        switch (z.on) {
            .turned => z.sync.turned.waitUncancelable(testing.io, &z.sync.mutex),
            .progress => z.sync.progress.waitUncancelable(testing.io, &z.sync.mutex),
        }
        z.woke.store(true, .release);
    }

    /// The caller holds the mutex, and holds it again on return, with the
    /// sleeper in its wait.
    fn start(z: *Sleeper) !void {
        z.task = try testing.io.concurrent(run, .{z});
        z.sync.unlock();
        defer z.sync.lock();
        try awaitTrue(testing.io, &z.in);
    }

    /// Whether it wakes without help. The caller holds the mutex.
    fn wakes(z: *Sleeper) bool {
        z.sync.unlock();
        defer z.sync.lock();
        var waited: usize = 0;
        while (!z.woke.load(.acquire) and waited < 400) : (waited += 1) {
            testing.io.sleep(.fromMilliseconds(5), .awake) catch {};
        }
        return z.woke.load(.acquire);
    }

    fn stop(z: *Sleeper) void {
        z.sync.turned.broadcast(testing.io);
        z.sync.progress.broadcast(testing.io);
        z.sync.unlock();
        defer z.sync.lock();
        z.task.await(testing.io);
    }
};

/// A task in one blocking call of a shared session.
const Caller = struct {
    d: *Desk,
    sid: u31 = 0,
    what: enum { sent, open, poll },
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),
    task: std.Io.Future(void) = undefined,

    fn run(c: *Caller) void {
        c.d.sync.lock();
        defer c.d.sync.unlock();
        defer c.done.store(true, .release);
        c.work() catch |err| {
            c.err = err;
        };
    }

    fn work(c: *Caller) Error!void {
        const s = &c.d.s;
        switch (c.what) {
            .sent => try s.awaitSent(c.sid),
            .open => c.sid = try s.openStream(.post, "/", .{ .authority = "t" }),
            .poll => try s.poll(),
        }
    }

    /// Until the call is where `count` says it waits. The mutex is held.
    fn start(c: *Caller, count: *const u32) !void {
        c.task = try testing.io.concurrent(run, .{c});
        for (0..400) |_| {
            if (count.* != 0) return;
            c.d.sync.unlock();
            defer c.d.sync.lock();
            try testing.io.sleep(.fromMilliseconds(5), .awake);
        }
        return error.TestTimedOut;
    }

    /// Whether the call returns by itself.
    fn returns(c: *Caller) bool {
        c.d.sync.unlock();
        defer c.d.sync.lock();
        var waited: usize = 0;
        while (!c.done.load(.acquire) and waited < 400) : (waited += 1) {
            testing.io.sleep(.fromMilliseconds(5), .awake) catch {};
        }
        return c.done.load(.acquire);
    }

    /// Cancel the call, and wait for its end.
    fn cancel(c: *Caller) void {
        c.d.sync.unlock();
        defer c.d.sync.lock();
        c.task.cancel(testing.io);
    }

    fn stop(c: *Caller) void {
        if (!c.done.load(.acquire)) {
            // Let it out whatever it waits for.
            const sy = c.d.s.sync.?;
            sy.sending = false;
            sy.sent = std.math.maxInt(u32);
            c.d.s.latch(error.ConnectionClosed);
            sy.turned.broadcast(sy.io);
            sy.progress.broadcast(sy.io);
        }
        c.cancel();
    }
};

/// The hooks of an owner, counting.
const HookCount = struct {
    asked: usize = 0,
    reads_undone: usize = 0,
    resumes: bool = false,

    fn writeCanceled(ctx: *anyopaque) bool {
        const o: *HookCount = @ptrCast(@alignCast(ctx));
        o.asked += 1;
        return false;
    }

    fn resumeWrite(ctx: *anyopaque) bool {
        const o: *HookCount = @ptrCast(@alignCast(ctx));
        return o.resumes;
    }

    fn readCanceled(ctx: *anyopaque) bool {
        const o: *HookCount = @ptrCast(@alignCast(ctx));
        o.reads_undone += 1;
        return false;
    }
};

test "h2 client: the code of a reset is noted when a send hears of it, and a healthy session saw every stream sent" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const one = try d.open();
    const srv = try d.server();
    try testing.expect(!d.s.neverSent(one));
    try srv.conn.sendRstStream(&srv.wire, one, .internal_error);
    try d.hear();
    d.s.last_reset_code = .no_error;
    try testing.expectError(error.StreamReset, d.s.stageData(one, "x", false, 10));
    try testing.expectEqual(h2.ErrorCode.internal_error, d.s.last_reset_code);
}

test "h2 client: a stream above a GOAWAY takes no DATA, and the GOAWAY's debug data is kept" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    _ = try d.open();
    const srv = try d.server(); // has seen the first stream only
    const two = try d.open();
    try srv.conn.sendGoaway(&srv.wire, .no_error, "drain");
    try d.hear();
    try testing.expectEqualStrings("drain", d.s.goaway.?.debug());
    try testing.expectError(error.StreamRefused, d.s.stageData(two, "x", false, 10));
}

test "h2 client: a response that fails validation is not an answer, at its head or at its trailers" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const sid = try d.open();
    const srv = try d.server();
    try srv.conn.sendHeaders(&srv.wire, sid, &.{ .{ .name = ":status", .value = "200" }, .{ .name = "Upper", .value = "1" } }, false);
    try d.hear();
    try testing.expect(!d.s.isAnswered(sid));
    try testing.expectError(error.MalformedResponse, d.s.awaitHead(sid));

    const two = try d.open();
    var more: ScriptedServer = try .init(d.tap.bytes.items);
    defer more.deinit();
    try more.conn.sendHeaders(&more.wire, two, &ok_fields, false);
    try more.conn.sendHeaders(&more.wire, two, &.{.{ .name = "Upper", .value = "1" }}, true);
    d.in = .fixed(more.wire.items[0..]);
    try d.s.poll();
    try testing.expect(!d.s.isAnswered(two));
}

test "h2 client: an interim head that fails validation ends the response" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const sid = try d.open();
    const srv = try d.server();
    try srv.conn.sendHeaders(&srv.wire, sid, &.{ .{ .name = ":status", .value = "103" }, .{ .name = "Upper", .value = "1" } }, false);
    try d.hear();
    try testing.expectError(error.MalformedResponse, d.s.awaitHead(sid));
}

test "h2 client: waiting for the server's SETTINGS ends at the deadline, or with what broke the session" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const past = Desk.soon(-10);
    try testing.expectError(error.Timeout, d.s.offersConnect(past));
    d.s.latch(error.ProtocolError);
    try testing.expectError(error.ProtocolError, d.s.offersConnect(past));
    var written = true;
    try testing.expectError(error.ProtocolError, d.s.openStream(.get, "/", .{ .authority = "t", .written = &written }));
    try testing.expect(!written);
}

test "h2 client: extended CONNECT needs the server's leave and a token as protocol" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const ws: StreamOptions = .{ .authority = "t", .protocol = "websocket" };
    try testing.expectError(error.InvalidHeader, d.s.openStream(.connect, "/", ws));
    d.s.conn.remote_settings.enable_connect_protocol = true;
    try testing.expectError(error.InvalidHeader, d.s.openStream(.connect, "/", .{ .authority = "t", .protocol = "a b" }));
    const sid = try d.s.openStream(.connect, "/", ws);
    const srv = try d.server();
    var seen = false;
    for (srv.events.items) |ev| {
        if (ev != .headers or ev.headers.stream_id != sid) continue;
        for (ev.headers.headers.fields) |f| seen = seen or (std.mem.eql(u8, f.name, ":protocol") and std.mem.eql(u8, f.value, "websocket"));
    }
    try testing.expect(seen);
}

test "h2 client: an extended CONNECT refused with 300 still owes its content-length" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    d.s.conn.remote_settings.enable_connect_protocol = true;
    const sid = try d.s.openStream(.connect, "/", .{ .authority = "t", .protocol = "websocket" });
    const srv = try d.server();
    try srv.conn.sendHeaders(&srv.wire, sid, &.{ .{ .name = ":status", .value = "300" }, .{ .name = "content-length", .value = "5" } }, false);
    try srv.conn.sendData(&srv.wire, sid, "ab", true);
    try d.hear();
    var buf: [8]u8 = undefined;
    try testing.expectEqual(2, try d.s.readBody(sid, &buf));
    try testing.expectError(error.MalformedResponse, d.s.readBody(sid, &buf));
}

test "h2 client: a server may reset as many tunnels as it accepted, and only those" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    d.s.conn.remote_settings.enable_connect_protocol = true;
    const cases = [_]struct { []const u8, StreamOptions, u32 }{
        .{ "200", .{ .authority = "t", .protocol = "websocket" }, 0 },
        .{ "299", .{ .authority = "t", .protocol = "websocket" }, 0 },
        .{ "300", .{ .authority = "t", .protocol = "websocket" }, 1 },
        .{ "2000", .{ .authority = "t", .protocol = "websocket" }, 1 },
        .{ "200", .{ .authority = "t" }, 1 },
    };
    var sids: [cases.len]u31 = undefined;
    for (cases, &sids) |c, *sid| sid.* = try d.s.openStream(if (c[1].protocol.len != 0) .connect else .get, "/", c[1]);
    const srv = try d.server();
    var counted: u32 = 0;
    for (cases, sids) |c, sid| {
        // The reset right behind the head: both are here with one read.
        try srv.conn.sendHeaders(&srv.wire, sid, &.{.{ .name = ":status", .value = c[0] }}, false);
        try srv.conn.sendRstStream(&srv.wire, sid, .cancel);
        try d.hear();
        counted += c[2];
        try testing.expectEqual(counted, d.s.conn.reset_streams);
    }
}

test "h2 client: asking to hear of a sent head works on a session with one owner too" {
    var in: Reader = .fixed("");
    var tap: Tap = .{};
    defer tap.bytes.deinit(testing.allocator);
    var s: Session = try .init(testing.allocator, &in, &tap.w, .{});
    defer s.deinit();
    try testing.expectEqual(1, try s.openStream(.post, "/", .{ .authority = "t", .wait_sent = true }));
}

test "h2 client: a piece that finds no memory gives its stream up" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const sid = try d.open();
    var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    d.s.wire.clearAndFree(testing.allocator);
    d.s.conn.gpa = failing.allocator();
    defer d.s.conn.gpa = testing.allocator;
    try testing.expectError(error.OutOfMemory, d.s.sendPiece(sid, "abc", false));
    try testing.expect(!d.s.streams.contains(sid));
}

test "h2 client: while another call writes, a piece waits for its turn instead of staging more" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const sid = try d.open();
    const until = Desk.soon(30);
    d.s.setDeadline(sid, until);
    d.sync.sending = true;
    defer d.sync.sending = false;
    try d.s.wire.appendNTimes(testing.allocator, 0, Session.staged_max);
    d.s.own = d.s.wire.items.len;
    const written = d.tap.writes;
    try testing.expectEqual(0, try d.s.sendPiece(sid, "abc", false));
    try testing.expectEqual(Session.staged_max, d.s.wire.items.len);
    try testing.expectEqual(written, d.tap.writes);
    try testing.expect(until.durationFromNow(testing.io).raw.nanoseconds <= 0);
}

test "h2 client: a piece that finds a full buffer and nobody sending sends it" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const sid = try d.open();
    try d.s.wire.appendNTimes(testing.allocator, 0, Session.staged_max);
    d.s.own = d.s.wire.items.len;
    const before = d.tap.bytes.items.len;
    try testing.expectEqual(0, try d.s.sendPiece(sid, "abc", false));
    try testing.expectEqual(before + Session.staged_max, d.tap.bytes.items.len);
}

test "h2 client: a broken session says so to a piece before the stream's deadline does" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const sid = try d.open();
    d.s.setDeadline(sid, Desk.soon(-10));
    d.s.latch(error.ProtocolError);
    try testing.expectError(error.ProtocolError, d.s.sendPiece(sid, "abc", false));
}

test "h2 client: the heads and DATA of the calls are their own, not the control traffic that is bounded" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const sid = try d.open();
    const srv = try d.server();
    try srv.conn.sendWindowUpdate(&srv.wire, 0, 1 << 20);
    try srv.conn.sendWindowUpdate(&srv.wire, sid, 1 << 20);
    try d.hear();
    const big = try testing.allocator.alloc(u8, 2 * Session.control_max);
    defer testing.allocator.free(big);
    @memset(big, 'v');
    d.sync.sending = true;
    defer d.sync.sending = false;
    // A head larger than the bound, then more DATA than it.
    _ = try d.s.openStream(.get, "/", .{ .authority = "t", .headers = &.{.{ .name = "x-big", .value = big }} });
    try testing.expectEqual(null, d.s.broken);
    d.s.wire.clearRetainingCapacity();
    d.s.own = 0;
    try testing.expectEqual(big.len, try d.s.stageData(sid, big, false, big.len));
    try d.s.flushWire();
    try testing.expectEqual(null, d.s.broken);
}

test "h2 client: beside a call that waits a piece is small" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const sid = try d.open();
    d.sync.waiting = 1;
    defer d.sync.waiting = 0;
    const body: [40_000]u8 = @splat('x');
    try testing.expectEqual(Session.piece_beside, try d.s.sendPiece(sid, &body, false));
}

test "h2 client: the end of a body is waited for as a sent frame, not as an answer" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const sid = try d.open();
    d.sync.waiting = 1;
    defer d.sync.waiting = 0;
    try d.s.closeSend(sid);
    try testing.expect(d.s.sendEnded(sid));
}

test "h2 client: a session with one owner acknowledges at once and takes a long body in one partial send" {
    var in: Reader = .fixed("");
    var tap: Tap = .{};
    defer tap.bytes.deinit(testing.allocator);
    var s: Session = try .init(testing.allocator, &in, &tap.w, .{});
    defer s.deinit();
    const sid = try s.openStream(.post, "/", .{ .authority = "t" });
    var srv: ScriptedServer = try .init(tap.bytes.items);
    defer srv.deinit();
    try srv.conn.sendWindowUpdate(&srv.wire, 0, 1 << 20);
    try srv.conn.sendWindowUpdate(&srv.wire, sid, 1 << 20);
    in = .fixed(srv.wire.items);
    const before = tap.bytes.items.len;
    try s.poll();
    try testing.expect(tap.bytes.items.len > before); // the SETTINGS ack
    const body: [100_000]u8 = @splat('x');
    try testing.expectEqual(body.len, try s.sendDataPartial(sid, &body));
}

test "h2 client: a call that leaves does not send past one that waits" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    d.sync.waiting = 1;
    defer d.sync.waiting = 0;
    try d.s.wire.appendSlice(testing.allocator, "left");
    const written = d.tap.writes;
    d.s.flushSince(awakeMs(testing.io));
    try testing.expectEqual(written, d.tap.writes);
}

test "h2 client: a session whose transport is dead keeps nothing and writes nothing" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    d.s.latch(error.ConnectionClosed);
    d.s.unsendable = true;
    try d.s.wire.appendSlice(testing.allocator, "left");
    d.s.credit = 5;
    const written = d.tap.writes;
    try testing.expectError(error.ConnectionClosed, d.s.flushWire());
    try testing.expectEqual(0, d.s.wire.items.len);
    try testing.expectEqual(0, d.s.credit);
    try testing.expectEqual(written, d.tap.writes);
}

test "h2 client: with nothing to send the transport is not touched, and after a failed write never again" {
    var in: Reader = .fixed("");
    var out: Writer = .fixed("");
    var s: Session = .{ .gpa = testing.allocator, .in = &in, .out = &out, .conn = .init(testing.allocator, .client, .{}) };
    defer s.deinit();
    var vtable = out.vtable.*;
    vtable.flush = struct {
        fn flush(_: *Writer) Writer.Error!void {
            return error.WriteFailed;
        }
    }.flush;
    out.vtable = &vtable;
    try s.flushWire();
    try s.wire.appendSlice(testing.allocator, "x");
    try testing.expectError(error.WriteFailed, s.flushWire());
    try testing.expect(s.unsendable);
}

test "h2 client: relief is asked for only while another call sends and has done its turns" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    d.sync.taken = 1;
    try d.s.wire.appendSlice(testing.allocator, "x");
    d.sync.sending = true;
    defer d.sync.sending = false;

    // Not in relief: no wait.
    try d.s.flushMore();
    try testing.expectEqual(0, d.sync.no_relief);
    // In relief, but somebody waits already.
    d.sync.relief = true;
    d.sync.waiting = 1;
    try d.s.flushMore();
    try testing.expectEqual(0, d.sync.no_relief);
    d.sync.waiting = 0;
    // Nothing to leave to anyone.
    d.s.wire.clearRetainingCapacity();
    try d.s.flushMore();
    try testing.expectEqual(0, d.sync.no_relief);
    // Broken.
    try d.s.wire.appendSlice(testing.allocator, "x");
    d.s.broken = error.ProtocolError;
    try d.s.flushMore();
    try testing.expectEqual(0, d.sync.no_relief);
    d.s.broken = null;
    // All there: the wait is over its time, and that turn is not asked again.
    try d.s.flushMore();
    try testing.expectEqual(1, d.sync.no_relief);
}

test "h2 client: a relief wait that times out wakes the others that wait for a turn" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    var z: Sleeper = .{ .sync = &d.sync, .on = .turned };
    try z.start();
    defer z.stop();
    d.sync.taken = 1;
    try d.s.wire.appendSlice(testing.allocator, "x");
    d.sync.sending = true;
    defer d.sync.sending = false;
    d.sync.relief = true;
    try d.s.flushMore();
    try testing.expect(z.wakes());
}

test "h2 client: a sender asks for relief from its third turn, and not beyond its last" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    d.tap.writes = 0;
    d.tap.hook = struct {
        fn hook(t: *Tap) void {
            t.seen[t.writes % t.seen.len] = @intFromBool(t.sync.relief);
            if (t.writes < 2) t.s.credit += 1; // one more turn
        }
    }.hook;
    try d.s.wire.appendSlice(testing.allocator, "x");
    try d.s.flushWire();
    try testing.expectEqualSlices(i64, &.{ 0, 0, 1 }, d.tap.seen[0..3]);
    try testing.expect(!d.sync.relief);
}

test "h2 client: a call that sends is not bounded by the time of one that leaves" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    d.s.away_max_ms = 0;
    try d.s.wire.appendSlice(testing.allocator, "x");
    try d.s.flushWire();
    try testing.expectEqual(null, d.s.broken);
}

test "h2 client: a sender with a follower hands over after one turn, and wakes it if something is left" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    var z: Sleeper = .{ .sync = &d.sync, .on = .progress };
    try z.start();
    defer z.stop();
    d.sync.following = 1;
    defer d.sync.following = 0;
    d.tap.writes = 0;
    d.tap.hook = struct {
        fn hook(t: *Tap) void {
            if (t.writes < 2) t.s.credit += 1;
        }
    }.hook;
    try d.s.wire.appendSlice(testing.allocator, "x");
    try d.s.flushWire();
    try testing.expectEqual(1, d.tap.writes);
    try testing.expect(z.wakes());
}

test "h2 client: who waits for a turn hears at once that its stream is gone, refused or lost" {
    for (0..3) |how| {
        var d: Desk = undefined;
        try d.start();
        defer d.stop();
        const sid = try d.open();
        d.sync.sending = true; // another call's write, which stands still
        d.sync.sent = 0;
        d.sync.taken = 1;
        var c: Caller = .{ .d = &d, .sid = sid, .what = .sent };
        try c.start(&d.sync.waiting);
        defer c.stop();
        const want: anyerror = switch (how) {
            0 => gone: {
                d.s.cancel(sid, .cancel);
                break :gone error.UnknownStream;
            },
            1 => refused: {
                d.s.streams.getPtr(sid).?.refused = true;
                d.s.wakeAll();
                break :refused error.StreamRefused;
            },
            else => lost: {
                d.s.latch(error.ProtocolError);
                break :lost error.ProtocolError;
            },
        };
        try testing.expect(c.returns());
        try testing.expectEqual(@as(?anyerror, want), c.err);
        d.sync.sending = false;
    }
}

test "h2 client: a canceled stream, a lost session and a call that gave up wake those who follow and those who wait" {
    const What = enum { cancel_progress, cancel_turned, latch_progress, latch_turned, give_up };
    for (std.enums.values(What)) |what| {
        var d: Desk = undefined;
        try d.start();
        defer d.stop();
        const sid = try d.open();
        var z: Sleeper = .{ .sync = &d.sync, .on = switch (what) {
            .cancel_progress, .latch_progress, .give_up => .progress,
            .cancel_turned, .latch_turned => .turned,
        } };
        try z.start();
        defer z.stop();
        // `waiting` keeps the writes, and their broadcasts, out of this.
        d.sync.waiting = 1;
        defer d.sync.waiting = 0;
        switch (what) {
            .cancel_progress, .cancel_turned => d.s.cancel(sid, .cancel),
            .latch_progress, .latch_turned => d.s.latch(error.ProtocolError),
            .give_up => d.s.giveUp(sid, error.Canceled) catch {},
        }
        try testing.expect(z.wakes());
    }
}

test "h2 client: a new stream waits while others have more staged than a head may go behind" {
    for (0..4) |how| {
        var d: Desk = undefined;
        try d.start();
        defer d.stop();
        d.sync.sending = true;
        try d.s.wire.appendNTimes(testing.allocator, 0, Session.staged_max);
        d.s.own = d.s.wire.items.len;
        switch (how) {
            // Its own deadline ends the wait, ahead or already past.
            0, 1 => {
                const at = Desk.soon(if (how == 0) 30 else -10);
                try testing.expectError(error.Timeout, d.s.openStream(.post, "/", .{ .authority = "t", .deadline = at }));
            },
            else => {
                var c: Caller = .{ .d = &d, .what = .open };
                try c.start(&d.sync.waiting);
                defer c.stop();
                const want: anyerror = if (how == 2) gone: {
                    d.s.goaway = .{ .last_stream_id = 0, .code = .no_error };
                    d.sync.turned.broadcast(testing.io);
                    break :gone error.GoawayReceived;
                } else lost: {
                    d.s.latch(error.ProtocolError);
                    break :lost error.ProtocolError;
                };
                try testing.expect(c.returns());
                try testing.expectEqual(@as(?anyerror, want), c.err);
            },
        }
        d.sync.sending = false;
    }
}

test "h2 client: the buffer a write was made from is wiped when the session is wiped during it" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    d.tap.hook = struct {
        fn hook(t: *Tap) void {
            t.sync.lock();
            defer t.sync.unlock();
            t.s.wipeUsed();
            // Sent octets are not to be zeroed under the write: it is noted.
            t.seen[0] = @intFromBool(t.s.wipe_spare);
        }
    }.hook;
    try d.s.wire.appendSlice(testing.allocator, "secret-secret-secret");
    try d.s.flushWire();
    try testing.expectEqual(1, d.tap.seen[0]);
    try testing.expectEqual(null, std.mem.find(u8, d.s.spare.allocatedSlice(), "secret"));
}

test "h2 client: while a write is under way it says since when, and not after it" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    d.tap.hook = struct {
        fn hook(t: *Tap) void {
            t.seen[0] = t.sync.sending_since.load(.acquire);
        }
    }.hook;
    try d.s.wire.appendSlice(testing.allocator, "x");
    try d.s.flushWire();
    try testing.expect(d.tap.seen[0] != 0);
    try testing.expectEqual(0, d.sync.sending_since.load(.acquire));
}

test "h2 client: an owner that times its writes writes on its own task, also for a call that leaves" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    d.sync.timed_writes = true;
    try d.s.wire.appendSlice(testing.allocator, "x");
    d.s.flushAway();
    try testing.expectEqual(std.Thread.getCurrentId(), d.tap.thread);
}

test "h2 client: a write made for a call that leaves, or resumed after a cancelation, is not asked about again" {
    for ([_]bool{ false, true }) |resumed| {
        var d: Desk = undefined;
        try d.start();
        defer d.stop();
        var o: HookCount = .{ .resumes = resumed };
        d.sync.write_canceled = .{ .ctx = &o, .func = HookCount.writeCanceled };
        d.sync.resume_write = .{ .ctx = &o, .func = HookCount.resumeWrite };
        d.tap.broken = true;
        try d.s.wire.appendSlice(testing.allocator, "x");
        if (resumed) {
            try testing.expectError(error.Canceled, d.s.flushWire());
        } else d.s.flushAway();
        try testing.expectEqual(0, o.asked);
        try testing.expect(d.s.unsendable);
    }
}

test "h2 client: a write canceled while the head arrives still ends the call as canceled" {
    for ([_]bool{ false, true }) |body| {
        var d: Desk = undefined;
        try d.start();
        defer d.stop();
        const sid = try d.open();
        const srv = try d.server();
        if (body) {
            try srv.conn.sendHeaders(&srv.wire, sid, &ok_fields, false);
            try d.hear();
        }
        var o: HookCount = .{ .resumes = true };
        d.sync.resume_write = .{ .ctx = &o, .func = HookCount.resumeWrite };
        d.tap.broken = true;
        d.tap.hook = struct {
            fn hook(t: *Tap) void {
                t.s.streams.values()[0].end = true; // as the reading task would
            }
        }.hook;
        try d.s.wire.appendSlice(testing.allocator, "x");
        var buf: [4]u8 = undefined;
        if (body) {
            try testing.expectError(error.Canceled, d.s.readBody(sid, &buf));
        } else try testing.expectError(error.Canceled, d.s.awaitHead(sid));
    }
}

test "h2 client: a body wait keeps the error of the write that ended the session" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const sid = try d.open();
    const srv = try d.server();
    try srv.conn.sendHeaders(&srv.wire, sid, &ok_fields, false);
    try d.hear();
    d.tap.broken = true;
    try d.s.wire.appendSlice(testing.allocator, "x");
    var buf: [4]u8 = undefined;
    try testing.expectError(error.WriteFailed, d.s.readBody(sid, &buf));
}

test "h2 client: the rest of the input is not read beside a reader, nor on a broken session" {
    for (0..3) |how| {
        var d: Desk = undefined;
        try d.start();
        defer d.stop();
        var o: HookCount = .{};
        d.sync.read_canceled = .{ .ctx = &o, .func = HookCount.readCanceled };
        switch (how) {
            0 => d.s.broken = error.ProtocolError,
            1 => d.sync.reading = true,
            else => d.sync.own_reader = true,
        }
        d.s.readRest();
        try testing.expectEqual(0, o.reads_undone);
        d.sync.reading = false;
    }
}

test "h2 client: while the rest of the input is read the session has a reader, and the read is undone after" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const Probe = struct {
        reader: Reader,
        sync: *Session.Sync,
        read_as_reader: bool = false,

        fn stream(r: *Reader, _: *Writer, _: std.Io.Limit) Reader.StreamError!usize {
            const p: *@This() = @alignCast(@fieldParentPtr("reader", r));
            p.read_as_reader = p.sync.reading;
            return error.ReadFailed;
        }
    };
    var buf: [64]u8 = undefined;
    var p: Probe = .{ .sync = &d.sync, .reader = .{ .vtable = &.{ .stream = Probe.stream }, .buffer = &buf, .seek = 0, .end = 0 } };
    d.s.in = &p.reader;
    var o: HookCount = .{};
    d.sync.read_canceled = .{ .ctx = &o, .func = HookCount.readCanceled };
    d.s.readRest();
    try testing.expect(p.read_as_reader);
    try testing.expect(!d.sync.reading);
    try testing.expectEqual(1, o.reads_undone);
}

test "h2 client: ending the sending leaves nothing to send, also on a session broken before" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    d.s.latch(error.ProtocolError);
    d.s.credit = 5;
    try testing.expectError(error.WriteFailed, d.s.endSending());
    try testing.expect(d.s.unsendable);
    try testing.expectEqual(0, d.s.credit);
}

test "h2 client: a write on a task of its own gives the cancel protection back" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const Task = struct {
        fn run(s: *Session, was: *std.Io.CancelProtection) void {
            _ = s.writeAway(testing.io, "x", awakeMs(testing.io));
            was.* = testing.io.swapCancelProtection(.unblocked);
        }
    };
    var was: std.Io.CancelProtection = .blocked;
    var task = try testing.io.concurrent(Task.run, .{ &d.s, &was });
    task.await(testing.io);
    try testing.expectEqual(std.Io.CancelProtection.unblocked, was);
}

test "h2 client: credit is given once, and none to a stream that ended or was reset" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const one = try d.open();
    const two = try d.open();
    d.s.streams.getPtr(one).?.end = true;
    d.s.streams.getPtr(one).?.credit = 5;
    d.s.streams.getPtr(two).?.rst = .cancel;
    d.s.streams.getPtr(two).?.credit = 5;
    d.s.wire.clearRetainingCapacity();
    d.s.stageCredit();
    try testing.expectEqual(0, d.s.wire.items.len);
    try testing.expectEqual(0, d.s.streams.getPtr(one).?.credit);
    try testing.expectEqual(0, d.s.streams.getPtr(two).?.credit);
}

test "h2 client: a canceled poll of a follower leaves the session to the others, and sends what was left to it" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    d.sync.reading = true; // another call reads
    defer d.sync.reading = false;
    var c: Caller = .{ .d = &d, .what = .poll };
    try c.start(&d.sync.following);
    try d.s.wire.appendSlice(testing.allocator, "left");
    const before = d.tap.bytes.items.len;
    c.cancel();
    try testing.expectEqual(@as(?anyerror, error.Canceled), c.err);
    try testing.expectEqual(null, d.s.broken);
    try testing.expectEqualStrings("left", d.tap.bytes.items[before..]);
}

test "h2 client: after a canceled read what is left goes out on a task of its own, within its time" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const Cut = struct {
        reader: Reader,
        s: *Session,

        fn stream(r: *Reader, _: *Writer, _: std.Io.Limit) Reader.StreamError!usize {
            const p: *@This() = @alignCast(@fieldParentPtr("reader", r));
            p.s.wire.appendSlice(testing.allocator, "left") catch {};
            return error.ReadFailed;
        }
        fn canceled(_: *anyopaque) bool {
            return true;
        }
    };
    var buf: [64]u8 = undefined;
    var p: Cut = .{ .s = &d.s, .reader = .{ .vtable = &.{ .stream = Cut.stream }, .buffer = &buf, .seek = 0, .end = 0 } };
    d.s.in = &p.reader;
    d.sync.read_canceled = .{ .ctx = &p, .func = Cut.canceled };
    try testing.expectError(error.Canceled, d.s.poll());
    try testing.expect(d.tap.thread != std.Thread.getCurrentId());
}

test "h2 client: a head that fails is the last the stream hears, and is reset once" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const sid = try d.open();
    const srv = try d.server();
    const bad = [_]hpack.Field{ .{ .name = ":status", .value = "200" }, .{ .name = "Upper", .value = "1" } };
    try srv.conn.sendHeaders(&srv.wire, sid, &bad, false);
    try srv.conn.sendHeaders(&srv.wire, sid, &bad, true);
    const before = d.tap.bytes.items.len;
    try d.hear();
    // RST_STREAM is 13 octets, the SETTINGS acknowledgement 9.
    var at = before;
    var resets: usize = 0;
    const out = d.tap.bytes.items;
    while (at + 9 <= out.len) : (at += 9 + std.mem.readInt(u24, out[at..][0..3], .big)) {
        resets += @intFromBool(out[at + 3] == 3);
    }
    try testing.expectEqual(1, resets);
}

test "h2 client: a body past its content-length takes no trailers, also when DATA came ahead of the head" {
    for ([_]bool{ false, true }) |ahead| {
        var d: Desk = undefined;
        try d.start();
        defer d.stop();
        const sid = try d.open();
        const srv = try d.server();
        const head = [_]hpack.Field{ .{ .name = ":status", .value = "200" }, .{ .name = "content-length", .value = "1" } };
        const before = d.s.conn.conn_recv_window + d.s.conn.conn_pad_owed;
        if (ahead) {
            try srv.conn.sendData(&srv.wire, sid, "abc", false);
            try srv.conn.sendHeaders(&srv.wire, sid, &head, true);
        } else {
            try srv.conn.sendHeaders(&srv.wire, sid, &head, false);
            try srv.conn.sendData(&srv.wire, sid, "abc", false);
            try srv.conn.sendHeaders(&srv.wire, sid, &.{.{ .name = "x-t", .value = "1" }}, true);
        }
        try d.hear();
        try testing.expect(!d.s.ended(sid));
        try testing.expect(d.s.trailers(sid) == null);
        // The octets past the length are given back to the connection at once.
        try testing.expectEqual(before - 1, d.s.conn.conn_recv_window + d.s.conn.conn_pad_owed);
    }
}

test "h2 client: the first thing that broke a session stays, and nothing is staged on it any more" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const sid = try d.open();
    d.s.credit = 5;
    d.s.latch(error.ProtocolError);
    d.s.latch(error.ConnectionClosed);
    try testing.expectEqual(@as(?Error, error.ProtocolError), d.s.broken);
    try testing.expectEqual(0, d.s.credit);
    const written = d.tap.writes;
    d.s.grant(0, 5);
    d.s.stageReset(sid, .cancel);
    try testing.expectEqual(0, d.s.wire.items.len);
    d.s.ping();
    try testing.expectEqual(written, d.tap.writes);
}

test "h2 client: a stream the server reset is not reset again" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const sid = try d.open();
    d.s.streams.getPtr(sid).?.rst = .cancel;
    d.s.stageReset(sid, .cancel);
    try testing.expectEqual(0, d.s.wire.items.len);
}

test "h2 client: a stream whose head will not come is forgotten" {
    for ([_]bool{ false, true }) |refused| {
        var d: Desk = undefined;
        try d.start();
        defer d.stop();
        const sid = try d.open();
        if (refused) d.s.streams.getPtr(sid).?.refused = true else d.s.streams.getPtr(sid).?.rst = .internal_error;
        const want: Error = if (refused) error.StreamRefused else error.StreamReset;
        try testing.expectError(want, d.s.awaitHead(sid));
        try testing.expect(!d.s.streams.contains(sid));
    }
}

test "h2 client: a request without a body that was answered while its task sent for others is answered, not lost" {
    // Whether the call sees its head off itself, or waits for the turn that
    // carries it (`wait_sent`).
    for ([_]bool{ false, true }) |waits| {
        errdefer std.debug.print("wait_sent {}\n", .{waits});
        var d: Desk = undefined;
        try d.start();
        defer d.stop();
        d.tap.writes = 0;
        d.tap.hook = struct {
            fn hook(t: *Tap) void {
                switch (t.writes) {
                    // The head is on its way. Something of another call is
                    // staged meanwhile, and this task is the one to send it.
                    0 => t.s.credit += 1,
                    // The server took the head, answered and closed: this write
                    // fails, and another call has read the answer by then.
                    1 => {
                        answer(t) catch @panic("the scripted answer");
                        t.broken = true;
                    },
                    else => {},
                }
            }

            fn answer(t: *Tap) !void {
                var srv: ScriptedServer = try .init(t.bytes.items);
                defer srv.deinit();
                try srv.conn.sendHeaders(&srv.wire, 1, &ok_fields, true);
                t.sync.lock();
                defer t.sync.unlock();
                t.s.in.* = .fixed(srv.wire.items);
                defer t.s.in.* = .fixed("");
                try t.s.poll();
            }
        }.hook;
        const sid = try d.s.request(.post, "/", .{ .authority = "t", .wait_sent = waits });
        try testing.expectEqual(2, d.tap.writes);
        try testing.expect(d.s.broken != null);
        try testing.expectEqual(@as(u16, 200), (try d.s.awaitHead(sid)).status);
    }
}

test "h2 client: a write that fails while another task reads waits for that task, which has the answer" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    // The other task comes when the machine lets it: the writer's wait must
    // not be over before that on a loaded one.
    d.s.rest_ms = 10_000;
    d.tap.writes = 0;
    d.tap.hook = struct {
        fn hook(t: *Tap) void {
            // The body's write fails: the server answered the head and closed.
            // Another call is in its read at that time.
            if (t.writes != 1) return;
            t.sync.lock();
            t.sync.reading = true;
            t.sync.unlock();
            t.broken = true;
        }
    }.hook;
    // The other call: it folds the answer only once the writer has failed,
    // and comes to the end of the transport behind it.
    const Reads = struct {
        d: *Desk,
        err: ?anyerror = null,

        fn run(r: *@This()) void {
            r.go() catch |err| {
                r.err = err;
            };
        }

        fn go(r: *@This()) !void {
            const desk = r.d;
            var rounds: usize = 0;
            while (true) : (rounds += 1) {
                desk.sync.lock();
                if (desk.sync.following == 1) break;
                desk.sync.unlock();
                if (rounds == 2000) return error.WriterNeverWaited;
                try testing.io.sleep(.fromMilliseconds(1), .awake);
            }
            defer desk.sync.unlock();
            var srv: ScriptedServer = try .init(desk.tap.bytes.items);
            defer srv.deinit();
            try srv.conn.sendHeaders(&srv.wire, 1, &ok_fields, true);
            desk.in = .fixed(srv.wire.items);
            defer desk.in = .fixed("");
            try desk.s.feed();
            desk.s.latch(error.ConnectionClosed);
            desk.sync.reading = false;
            desk.sync.progress.broadcast(testing.io);
        }
    };
    var reads: Reads = .{ .d = &d };
    var task = try testing.io.concurrent(Reads.run, .{&reads});
    defer {
        // It may be waiting for the lock this test holds.
        d.sync.unlock();
        task.cancel(testing.io);
        d.sync.lock();
    }
    const sid = try d.s.request(.post, "/", .{ .authority = "t", .body = "x" });
    task.await(testing.io);
    try testing.expectEqual(@as(?anyerror, null), reads.err);
    try testing.expectEqual(@as(u16, 200), (try d.s.awaitHead(sid)).status);
}

test "h2 client: a writer whose write failed waits for the task that reads, and reads the rest itself only when that one left before the end" {
    const How = enum {
        /// The reader came to the end of the transport.
        ended,
        /// The same, by the task that is the session's reader for good.
        ended_own,
        /// The reader left with the transport still open.
        left,
    };
    for ([_]How{ .ended, .ended_own, .left }) |how| {
        errdefer std.debug.print("the reader: {t}\n", .{how});
        var d: Desk = undefined;
        try d.start();
        defer d.stop();
        // The other task comes when the machine lets it.
        d.s.rest_ms = 10_000;
        var o: HookCount = .{};
        d.sync.read_canceled = .{ .ctx = &o, .func = HookCount.readCanceled };
        const sid = try d.open();
        const srv = try d.server();
        try srv.conn.sendHeaders(&srv.wire, sid, &ok_fields, true);
        if (how == .ended_own) d.sync.own_reader = true else d.sync.reading = true;
        defer d.sync.own_reader = false;
        const Reads = struct {
            d: *Desk,
            how: How,
            err: ?anyerror = null,

            fn run(r: *@This()) void {
                r.go() catch |err| {
                    r.err = err;
                };
            }

            fn go(r: *@This()) !void {
                const desk = r.d;
                var rounds: usize = 0;
                while (true) : (rounds += 1) {
                    desk.sync.lock();
                    if (desk.sync.following == 1) break;
                    desk.sync.unlock();
                    if (rounds == 2000) return error.WriterNeverWaited;
                    try testing.io.sleep(.fromMilliseconds(1), .awake);
                }
                defer desk.sync.unlock();
                switch (r.how) {
                    .ended => {
                        desk.s.latch(error.ConnectionClosed);
                        desk.sync.reading = false;
                    },
                    // Its flag stays: it is the reader as long as it lives.
                    .ended_own => desk.s.latch(error.ConnectionClosed),
                    .left => {
                        desk.in = .fixed(desk.srv.?.wire.items);
                        desk.sync.reading = false;
                    },
                }
                desk.sync.progress.broadcast(testing.io);
            }
        };
        var reads: Reads = .{ .d = &d, .how = how };
        var task = try testing.io.concurrent(Reads.run, .{&reads});
        defer {
            // It may be waiting for the lock this test holds.
            d.sync.unlock();
            task.cancel(testing.io);
            d.sync.lock();
        }
        const before = awakeMs(testing.io);
        d.s.readRest();
        const took = awakeMs(testing.io) - before;
        {
            d.sync.unlock();
            defer d.sync.lock();
            task.await(testing.io);
        }
        try testing.expectEqual(@as(?anyerror, null), reads.err);
        // The reader's word ended the wait, not the clock.
        try testing.expect(took < 8_000);
        try testing.expectEqual(0, d.sync.following);
        if (how == .left) {
            try testing.expectEqual(1, o.reads_undone);
            try testing.expectEqual(@as(u16, 200), (try d.s.awaitHead(sid)).status);
        } else try testing.expectEqual(0, o.reads_undone);
    }
}

test "h2 client: a writer's wait for the reader that ends by its clock counts itself out and passes a wake-up on" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    var z: Sleeper = .{ .sync = &d.sync, .on = .progress };
    try z.start();
    defer z.stop();
    d.sync.reading = true;
    defer d.sync.reading = false;
    d.s.awaitReader(Desk.soon(30));
    try testing.expectEqual(0, d.sync.following);
    try testing.expect(z.wakes());
}

test "h2 client: a writer canceled while it waits for the reader waits on, and its cancelation is there after" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    d.s.rest_ms = 200;
    d.sync.reading = true;
    defer d.sync.reading = false;
    const Writes = struct {
        d: *Desk,
        took_ms: i64 = 0,
        kept: bool = false,

        fn run(w: *@This()) void {
            {
                w.d.sync.lock();
                defer w.d.sync.unlock();
                const before = awakeMs(testing.io);
                w.d.s.readRest();
                w.took_ms = awakeMs(testing.io) - before;
            }
            testing.io.sleep(.fromMilliseconds(1), .awake) catch {
                w.kept = true;
            };
        }
    };
    var writes: Writes = .{ .d = &d };
    var task = try testing.io.concurrent(Writes.run, .{&writes});
    defer {
        d.sync.unlock();
        task.cancel(testing.io);
        d.sync.lock();
    }
    var rounds: usize = 0;
    while (d.sync.following != 1) : (rounds += 1) {
        if (rounds == 2000) return error.WriterNeverWaited;
        d.sync.unlock();
        defer d.sync.lock();
        try testing.io.sleep(.fromMilliseconds(1), .awake);
    }
    {
        d.sync.unlock();
        defer d.sync.lock();
        task.cancel(testing.io);
    }
    try testing.expect(writes.took_ms >= 150);
    try testing.expect(writes.kept);
}

test "h2 client: a session is quiet only when it is shared and whole, carries nothing, and nobody reads, writes or waits" {
    const What = enum { broken, goaway, stream, reading, own_reader, sending, waiting, following, alone };
    inline for (@typeInfo(What).@"enum".field_names) |name| {
        const what = @field(What, name);
        errdefer std.debug.print("not quiet by: {t}\n", .{what});
        var d: Desk = undefined;
        try d.start();
        defer d.stop();
        try testing.expect(d.s.isQuiet());
        switch (what) {
            .broken => d.s.latch(error.ProtocolError),
            .goaway => d.s.goaway = .{ .last_stream_id = 0, .code = .no_error },
            .stream => _ = try d.open(),
            .reading => d.sync.reading = true,
            .own_reader => d.sync.own_reader = true,
            .sending => d.sync.sending = true,
            .waiting => d.sync.waiting = 1,
            .following => d.sync.following = 1,
            .alone => d.s.sync = null,
        }
        defer {
            d.sync.reading = false;
            d.sync.own_reader = false;
            d.sync.sending = false;
            d.sync.waiting = 0;
            d.sync.following = 0;
            d.s.sync = &d.sync;
        }
        try testing.expect(!d.s.isQuiet());
    }
}

test "h2 client: a look at a quiet session reads with the time it was given, and its cancelation is the caller's" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const Probe = struct {
        reader: Reader,
        sync: *Session.Sync,
        left_ms: i64 = 0,
        cancel: bool = false,

        fn stream(r: *Reader, _: *Writer, _: std.Io.Limit) Reader.StreamError!usize {
            const p: *@This() = @alignCast(@fieldParentPtr("reader", r));
            const left = p.sync.read_deadline.?.durationFromNow(testing.io).raw.nanoseconds;
            p.left_ms = @intCast(@divTrunc(left, std.time.ns_per_ms));
            // As the owner's clock does when the time is over.
            p.sync.read_timed_out = !p.cancel;
            return error.ReadFailed;
        }

        fn canceled(ctx: *anyopaque) bool {
            const p: *@This() = @ptrCast(@alignCast(ctx));
            return p.cancel;
        }
    };
    var buf: [64]u8 = undefined;
    var p: Probe = .{ .sync = &d.sync, .reader = .{ .vtable = &.{ .stream = Probe.stream }, .buffer = &buf, .seek = 0, .end = 0 } };
    d.s.in = &p.reader;
    d.sync.read_canceled = .{ .ctx = &p, .func = Probe.canceled };
    try d.s.pollFor(10_000);
    try testing.expect(p.left_ms > 5_000 and p.left_ms <= 10_000);
    try testing.expect(d.s.broken == null);
    try testing.expect(d.s.isQuiet());
    p.cancel = true;
    try testing.expectError(error.Canceled, d.s.pollFor(10_000));
}

test "h2 client: a sent frame does not count when the stream was refused or the session lost meanwhile" {
    for ([_]bool{ false, true }) |lost| {
        var d: Desk = undefined;
        try d.start();
        defer d.stop();
        const sid = try d.open();
        d.sync.sent = d.sync.taken + 1; // the turn that carried it is over
        const taken = d.sync.taken;
        d.sync.taken = taken -| 1;
        defer d.sync.taken = taken;
        if (lost) d.s.broken = error.ProtocolError else d.s.streams.getPtr(sid).?.refused = true;
        const want: Error = if (lost) error.ProtocolError else error.StreamRefused;
        try testing.expectError(want, d.s.awaitSent(sid));
        d.s.broken = null;
    }
}

test "h2 client: a canceled write is what a call hears of, also when its read failed with something else" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    var o: HookCount = .{ .resumes = true };
    d.sync.resume_write = .{ .ctx = &o, .func = HookCount.resumeWrite };
    d.tap.broken = true;
    d.in = .fixed("\x00\x00\x01\x00\x00\x00\x00\x00\x00x"); // DATA on stream 0
    try testing.expectError(error.Canceled, d.s.poll());
}

test "h2 client: a body read keeps the stream's deadline while nothing comes" {
    var d: Desk = undefined;
    try d.start();
    defer d.stop();
    const sid = try d.open();
    const srv = try d.server();
    try srv.conn.sendHeaders(&srv.wire, sid, &ok_fields, false);
    try d.hear();
    var g: GatedIn = undefined;
    g.init(testing.io);
    defer g.deinit();
    g.sync = &d.sync;
    d.s.in = &g.reader;
    // So that a read without a limit ends too, and not as a timeout.
    const Closer = struct {
        fn run(in: *GatedIn) void {
            testing.io.sleep(.fromSeconds(2), .awake) catch return;
            in.close();
        }
    };
    var closer = try testing.io.concurrent(Closer.run, .{&g});
    defer closer.cancel(testing.io);
    d.s.setDeadline(sid, Desk.soon(30));
    var buf: [4]u8 = undefined;
    try testing.expectError(error.Timeout, d.s.readBody(sid, &buf));
}
