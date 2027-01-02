// SPDX-License-Identifier: MIT

//! h2 server integration (Phase 3.1): serves HTTP/2 over cleartext TCP via
//! **prior knowledge** (RFC 9113 §3.3 — the client just opens with the
//! HTTP/2 connection preface; RFC 9113 removed the HTTP/1.1 `Upgrade: h2c`
//! mechanism, so this is *the* cleartext path). `Server.zig` peeks for the
//! preface after accept (`Options.enable_h2c`) and hands the connection
//! here; everything handler-facing is shared with the HTTP/1.1 path — the
//! same `Server.Request` / `Server.ResponseWriter` / `Options.handler`.
//!
//! **Bring-your-own-TLS (Phase 3.3):** over TLS, HTTP/2 is selected via the
//! ALPN id "h2" (RFC 7301; RFC 9113 §3.3 — no upgrade mechanism exists).
//! This module deliberately ships no TLS server; instead `serveStream` is
//! the seam: terminate TLS yourself (an external Zig TLS library, or a
//! future std TLS server — today a reverse proxy in front of the cleartext
//! `Server` fills the same role), offer `http.alpn_offer` in the handshake,
//! and when the negotiated protocol maps to `.h2`
//! (`http.protocolFromAlpn`), call `serveStream` with the TLS connection's
//! plaintext reader/writer. The engine is byte-identical from there — the
//! client connection preface (§3.4) still opens the stream, exactly as on
//! h2c, so the serve loop is shared, not duplicated. When ALPN selected
//! "http/1.1" (or nothing), hand the same reader/writer to
//! `Server.serveStream` — both protocols serve one already-established
//! connection through the same `Options.handler`.
//!
//! Model (correct over fancy): frames are demultiplexed as they arrive —
//! per-stream request state (decoded header list + the DATA bytes)
//! accumulates in a map, so interleaved streams are all collected — and
//! requests are handled either **sequentially** on the connection's task
//! (the default: no `Options.dispatcher`, byte-for-byte the behavior this
//! module has always had) or **concurrently** on a caller-supplied bounded
//! worker pool (`Options.dispatcher`, see `Dispatcher` and the
//! "Concurrent handlers" section below). The handler writes an ordinary
//! HTTP/1.1 response through the stock `ResponseWriter`, which is re-framed
//! as h2 HEADERS + DATA (+ a trailing HEADERS frame when the handler set
//! response trailers — §8.1, which also moves END_STREAM off the last DATA
//! frame): connection-specific headers are stripped (§8.2.2), names
//! lowercased (§8.2.1), the peer's SETTINGS_MAX_FRAME_SIZE honored
//! (`h2.Connection` splits DATA/CONTINUATION), and both flow-control
//! windows respected — when the response body outruns the peer's window the
//! loop keeps reading (WINDOW_UPDATE, and anything else the peer sends)
//! until room opens (§5.2).
//!
//! **Streaming, both directions.** Neither side has to fit in memory, and
//! both can be live on one stream at once.
//!
//! *Responses* stream always, with no opt-in and no second code path: the
//! re-framing above happens **as the response is written** rather than after
//! it (`Framer`, which is a `std.Io.Writer` `ResponseWriter` drains into).
//! An HTTP/1.1 response is self-describing, so re-framing it as a pipe needs
//! nothing that re-framing it from a finished buffer needed — which is why
//! there is one engine here and not two. Everything `ResponseWriter` gives
//! an h1 handler (gzip, ranges, conditional requests, content negotiation,
//! the response-trailer surface) therefore works on h2 unchanged, because
//! none of it knows the difference; and a response that fits the
//! `ResponseWriter` buffer is still framed byte-identically to the old
//! stage-then-re-frame path. `Framer`'s doc comment argues the choice
//! against the two alternatives.
//!
//! *Request bodies* are buffered until END_STREAM by default and stream
//! per-route on opt-in (`Options.stream_request`). The default is not
//! laziness: the two answers this server gives *before* a handler runs —
//! 413 over `max_body_bytes`, a reset for a `content-length` disagreeing with
//! the DATA total (§8.1.1) — both need the whole body, and h1 has the same
//! answers only because it knows the length up front. Opting in trades them
//! for h1's actual behavior (the handler starts at HEADERS and reads DATA as
//! it lands; the cap is then a failed read, the length still a reset) on the
//! routes that want it. `StreamBody` implements it; `Session.onData` documents why the
//! §6.9 window credit is returned on ARRIVAL for buffered bodies and on
//! CONSUMPTION for streaming ones, and why either policy on the other
//! surface is a bug. (The connection's window has every octet back on arrival.)
//!
//! Errors mirror §5.4: a connection-scoped violation answers GOAWAY with
//! the code the h2 layer reports and closes; a stream-scoped violation
//! answers RST_STREAM and the connection lives on
//! (`h2.Connection.recoverStreamError`). Peer bytes never panic.
//!
//! Denial-of-service hardening (`Options.limits`, safe defaults — an
//! `enable_h2c` server is hardened out of the box):
//! - **Rapid reset (CVE-2023-44487)** and **CONTINUATION flood
//!   (CVE-2024-27316)** guards plus a control-frame flood budget live in
//!   `h2.Connection` (see its module doc); breaches surface here as
//!   connection violations answered with GOAWAY(ENHANCE_YOUR_CALM). The
//!   rapid-reset defence is a **budget**, not a consequence of running one
//!   handler at a time — see "Concurrent handlers" for why that distinction
//!   had to be made explicit and what now carries it.
//! - **SETTINGS_MAX_CONCURRENT_STREAMS** (`max_concurrent_streams`) is
//!   advertised in the server preface and enforced: request streams above
//!   the limit are refused with RST_STREAM(REFUSED_STREAM) — safely
//!   retryable per §8.7 — and the connection keeps serving the rest.
//! - **`max_streams_per_connection`** bounds total streams on one
//!   connection; once reached, GOAWAY(NO_ERROR) is said at once, the
//!   streams taken finish, later ones are refused, and the connection
//!   closes so the client reconnects.
//!
//! ## Concurrent handlers (`Options.dispatcher`)
//!
//! Without a dispatcher every handler runs to completion on the connection's
//! own task. That is not merely slow, it is a *liveness* bug on a
//! multiplexed protocol: `pump` — the only thing that reads the socket — has
//! three call sites, all of them inside the response path, so a handler
//! blocked on anything that is **not** h2 read/write (a database, a lock, an
//! application queue a gRPC bidi handler is waiting on) stops the connection
//! from reading at all. PING, SETTINGS and WINDOW_UPDATE stop being
//! processed for every other stream on that connection.
//!
//! `Options.dispatcher` is the seam that fixes it: a two-function interface
//! whose implementation the **caller** supplies, so `http` keeps depending
//! on nothing but `netaddr` and no consumer of `http` pulls in threads it
//! did not ask for (`modules/workerpool` is the intended implementation; a
//! worked one is in this file's tests). With a dispatcher installed, a
//! stream is handed to a worker thread and the connection task goes straight
//! back to reading.
//!
//! **What is dispatched, and when.** Only after a *complete* HEADERS block
//! has been decoded and admitted into the jobs map — the same instant
//! `takeReady` already used. Rubbish (a truncated header sequence, a stream
//! over `max_concurrent_streams`, a CONTINUATION flood) is refused before it
//! can occupy a thread.
//!
//! **Two caps, both enforced, and they are not interchangeable.**
//!   * per connection: `Dispatcher.max_concurrent_handlers` (default 8).
//!     Over it, a ready stream simply waits in the jobs map — which
//!     `max_concurrent_streams` already bounds — exactly as *every* stream
//!     waits today; no new unbounded state exists, so there is nothing to
//!     refuse.
//!   * globally: the dispatcher's own admission control. `spawn` returning
//!     false means "the pool is full", and that IS refused —
//!     RST_STREAM(REFUSED_STREAM), retryable per §8.7 — never queued, so a
//!     fleet of connections cannot accumulate work behind a saturated pool.
//!
//! **Rapid reset, re-derived.** The old justification was structural: one
//! handler at a time meant a cancelled stream could never fan out concurrent
//! server work. A dispatch pool deletes that property by construction, so
//! the defence is now stated as three independent facts:
//!   1. cancellation is *charged*: a peer RST_STREAM on a stream that has
//!      not completed counts against `max_reset_streams` whether or not it
//!      was dispatched (`h2.Connection`, §rst_stream — a dispatched request
//!      stream is `half_closed_remote`, never `closed`, so "cancel after the
//!      thread is handed out" costs the attacker exactly as much as "cancel
//!      before"). Over budget ⇒ GOAWAY(ENHANCE_YOUR_CALM). Only a tunnel whose
//!      2xx is out is not charged: a reset is how a client leaves one;
//!   2. the fan-out is *bounded* by the two caps above, so the work a
//!      cancelled stream can have started is bounded by the pool, not by the
//!      number of streams the attacker opened;
//!   3. a cancelled stream stops paying: `Job.rst` is polled by the response
//!      framer and the request-body reader, so a handler on a reset stream
//!      is aborted at its next write or read rather than running to
//!      completion.
//!
//! **Five invariants that used to hold for free.** One thread made them
//! true; `Session.mu` makes them true now, and each is stated where it is
//! enforced: stateful HPACK (`Framer.sendHead`, `Session.respondError`) ·
//! one shared `wire` (one sender at a time, `Session.sendBatch`) · flow control's
//! check-then-act (`Framer.emit`) · job lifetime (`Session.dropJob`) · the
//! rehashing jobs map (`Session.jobs`). `Session.lock` documents the whole
//! scheme, including what deliberately runs *outside* the lock.
//!
//! **Caller obligations with a dispatcher installed:** the `gpa` and the
//! `on_conn_state` hook must be thread-safe, and `Dispatcher.spawn` must run
//! the task on a *different* thread (running it inline self-deadlocks) — or,
//! with `Dispatcher.io` set, on a different fiber of the same thread.
//!
//! **Fibers (`Dispatcher.io`).** Without it the session lock yield-spins and
//! a handler waiting for its peer (credit, request body) parks its OS thread
//! on a futex over the connection's progress counter, for at most
//! `Dispatcher.stall_timeout_ms` without progress; that is right for OS
//! threads and a deadlock for fibers that share one: a spinning or
//! thread-parking fiber never hands the thread back to the fiber it is
//! waiting for. With it they park through that `Io` (`std.Io.Mutex` +
//! `std.Io.Condition`), so an io_uring engine can dispatch each stream to a
//! fiber of the connection's own thread.
//!
//! **Responses that outlive their handler (`Options.on_detached`).** A stream of
//! events needs no task of its own: its handler begins the response, calls
//! `ResponseWriter.detach` and returns, and the embedder pushes from wherever its
//! events come from, beside running handlers and tunnels. A push never waits; one
//! task of the dispatcher for the connection carries what was pushed to the
//! socket, and only while there is something (`Session.callCarrier`).
//!
//! **Not here: per-user connection rate limiting.** The other half of the
//! DoS answer (max N new connections/s per user, identified by source IP +
//! a configured user-ip-list) cannot live in this file — by the time
//! `serve` is called the connection is already accepted and the preface is
//! being read. Its seam is `Server.Options.on_connect`
//! (`Server.ConnDecision.reject`), which runs on the accept loop with the
//! peer address and before a single byte is read; `modules/ratelimit`
//! already has the token bucket it needs.
//!
//! Provenance: clean-room from RFC 9113 (prior knowledge §3.3, malformed
//! requests §8.1.1, header validity §8.2.1/§8.2.2, request pseudo-headers
//! §8.3.1, flow control §5.2/§6.9, CONTINUATION/DoS considerations §10.5),
//! RFC 7301 (ALPN — consumed, not implemented, see `serveStream`) and the
//! public CVE-2023-44487 / CVE-2024-27316 advisories (behavior
//! descriptions only); no HTTP/2 server implementation was copied. The
//! WINDOW_UPDATE coalescing thresholds (`Session.shouldSendCredit`) follow
//! the documented behaviour of nghttp2, h2o and Go's x/net/http2 (all
//! permissively licensed); their code was read for the rule, not copied.

const std = @import("std");
const builtin = @import("builtin");
const testkit = @import("testkit");
const http = @import("root.zig");
const h1 = @import("h1.zig");
const h2 = @import("h2.zig");
const hpack = @import("hpack.zig");
const zeroize = @import("zeroize.zig");
const mux = @import("mux.zig");
const rfc9218 = @import("priority.zig");
const Gate = mux.Gate;
const Job = mux.Job;
const Disposition = mux.Disposition;
const Sent = mux.Sent;
const Taken = mux.Taken;
const Abort = mux.Abort;
const gzip = @import("gzip.zig");
const Server = @import("Server.zig");
const held = @import("held.zig");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// Everything the h2 serving loop needs besides the byte streams —
/// socket-free (mirrors `Server.StreamOptions`), so tests can drive it from
/// fixed buffers. `Server.connMain` fills it from `Server.Options`.
pub const Options = struct {
    handler: Server.Handler,
    context: ?*anyopaque = null,
    /// Auto `server` response header; null = omit.
    server_name: ?[]const u8 = null,
    /// See `Server.Options.alt_svc`. A value that could not be sent is
    /// dropped when the connection starts.
    alt_svc: ?[]const u8 = null,
    /// See `Server.Options.error_headers` (names sent lowercased).
    error_headers: []const http.Header = &.{},
    /// Wall-clock source for the auto `date` header; null = omit.
    now: ?Server.StreamOptions.Now = null,
    /// Socket peer address, surfaced on every `Request` (`peerAddress`).
    peer: ?std.Io.net.IpAddress = null,
    /// Surfaced as `Request.is_tls` on every request: set when `in`/`out`
    /// are the plaintext side of a TLS connection (h2 over TLS, ALPN `h2`).
    /// A TLS stack that takes early data (0-RTT) on such a connection sets
    /// `early`; without it no request is marked (`Request.early_data` stays
    /// false), so take none.
    is_tls: bool = false,
    /// Asked when a request's head (its HEADERS and CONTINUATION frames) is
    /// in: while it answers true the request is marked `Request.early_data`.
    /// See `Server.StreamOptions.early`. The connection preface and SETTINGS
    /// may come as early data too; they are not a request.
    early: ?Server.StreamOptions.Early = null,
    /// Bounds one decoded request header list — advertised as
    /// SETTINGS_MAX_HEADER_LIST_SIZE and enforced by the HPACK decoder
    /// (an over-limit block is a connection COMPRESSION_ERROR → GOAWAY;
    /// the h2 shape of the h1 431).
    max_header_bytes: usize = 16 * 1024,
    /// Request body cap (h1 `max_body_bytes` parity): a body crossing it
    /// answers 413 and its stream closes. **Enforced CONNECTION-WIDE, not
    /// per stream** (A1 http F2 — a body that is buffered at all, i.e. not
    /// `stream_request`, counts against `s.totalBufferedBodyBytes()` for
    /// the whole connection, not just its own stream): with h2
    /// multiplexing, `Limits.max_concurrent_streams` bodies can be buffered
    /// at once, and a per-stream-only cap let one connection hold that many
    /// times `max_body_bytes` at once (150 MB at the shipped defaults of
    /// 100 streams × 1 MiB) — the connection-wide total is what actually
    /// matches an h1 connection's single-body-at-a-time memory shape for
    /// the SAME configured number. Defaults to `Server.Options`'
    /// hardened `1 << 20`: unlike h1's `StreamOptions` (null default,
    /// where the handler streams the body), a buffered h2 body is held in
    /// memory, so an unlimited default let any peer of a BYO-TLS
    /// `serve`/`serveStream` grow it until OOM (no-panic sweep 2026-10-28).
    /// null = unlimited, an explicit choice. A `Server`-owned h2c connection
    /// gets `Server.Options.max_body_bytes` forwarded by `connMain`.
    max_body_bytes: ?u64 = 1 << 20,
    /// `ResponseWriter` body-buffer size (h1 parity; framing is re-derived
    /// here so it only affects gzip's buffered-vs-streaming decision).
    response_buffer_size: usize = 4 * 1024,
    /// Negotiated gzip response compression; requires `gzip_scratch`.
    compression: ?gzip.Compression = null,
    gzip_scratch: ?*gzip.Scratch = null,
    /// A second coding next to gzip; see `Server.EncoderProvider`. Active
    /// only while compression is. Acquired per stream, so with streams
    /// served concurrently (`dispatcher`, h2 fibers) the provider must be
    /// safe for that.
    encoder_provider: ?Server.EncoderProvider = null,
    /// Transparent inbound gzip request-body decoding, h1 parity
    /// (`Server.Options.max_decompressed_request_bytes`, which `connMain`
    /// forwards here): a `Content-Encoding: gzip` request body reaches the
    /// handler's `req.reader()` decompressed, capped at this many
    /// **decompressed** bytes (over it: 413 when nothing was sent yet). 0 =
    /// off: a gzip request is 415, like every other non-identity coding.
    /// The decoder's working memory (`Server.GunzipScratch`, ~68 KiB) is
    /// taken from the stream's arena only for a gzip request, so it is
    /// per concurrent gzip STREAM -- bounded by `Limits.max_concurrent_streams`
    /// -- where h1 holds one per connection.
    max_decompressed_request_bytes: u64 = 0,
    /// Check the inbound gzip trailer (CRC-32, ISIZE); see
    /// `Server.Options.verify_inbound_trailer`. Only alongside
    /// `max_decompressed_request_bytes`.
    verify_inbound_trailer: bool = false,
    /// Lifecycle observer (see `Server.ConnState`): .new/.closed per
    /// connection, .active/.idle around each request stream served.
    on_conn_state: ?Server.ConnStateFn = null,
    on_conn_state_ctx: ?*anyopaque = null,
    /// Failure observer (see `Server.Options.on_error`, `Server.ErrorKind`).
    /// What one client can have it called for: once for each request, of which
    /// a connection has `Limits.max_streams_per_connection`;
    /// `Limits.max_reset_streams` times and once more as `.stream_violated`;
    /// once as `.connection_violated`. Requests that broke the rules behind
    /// their head, and streams, are told of up to 15 for one read of the
    /// connection, and what one read has above that is not. Streams the client
    /// resets itself, and those refused with REFUSED_STREAM, are not reported.
    on_error: ?Server.ErrorFn = null,
    on_error_ctx: ?*anyopaque = null,
    /// The socket server's connection control (`Server.shutdownGraceful`):
    /// when the server drains, the connection sends GOAWAY (NO_ERROR),
    /// finishes the streams it has and closes; an idle one closes at once.
    /// Null when served by hand: there `draining` and `idle` do this.
    control: ?*Server.ConnControl = null,
    /// Graceful stop of a connection served over the caller's own transport.
    /// Set it, from any thread, and the connection says GOAWAY (NO_ERROR),
    /// refuses newer streams, finishes the ones it has and returns.
    ///
    /// The flag is read before each wait for the peer, so a connection whose
    /// peer is silent does not see it: end that wait with `idle`. Nothing here
    /// bounds the stop: an upload that stalls, or a detached stream nobody
    /// closes, holds it until the caller closes the transport.
    draining: ?*const std.atomic.Value(bool) = null,
    /// Published by the connection, for the caller's side of `draining`: true
    /// while no stream is open (a detached one counts as open), which is when
    /// the connection owes the peer nothing and only waits for it. The caller
    /// that set `draining` and reads true here shuts the RECEIVE side of its
    /// transport down; the read ends, GOAWAY goes out and the connection
    /// returns. Receive side only: the GOAWAY, and the answer to a request
    /// that arrived meanwhile, still have to be sent. A request of which only
    /// a part arrived is reset with REFUSED_STREAM, which the client may
    /// repeat.
    ///
    /// One flag per connection, false to begin with; its value means nothing
    /// once the connection has returned.
    ///
    /// Look again until the connection has returned, not once: the last
    /// stream may finish right after the first look, and then nothing but the
    /// next one ends the wait.
    idle: ?*std.atomic.Value(bool) = null,
    /// Ends a read of `in` that is under way, and those after it: shuts the RECEIVE
    /// side of the caller's transport down. Called, with a `dispatcher`, when the
    /// connection is over while its task waits for a client that owes nothing:
    /// its last stream ended after a GOAWAY of either side, a write failed, or a
    /// response asked for the end. Without it, such a connection returns at the client's next frame, or when
    /// the read times out. On any task, with the connection's lock held: be quick,
    /// wait for nothing, call nothing of the connection. It may come more than once.
    /// (A `Server` has its own way, `control`.)
    end_read: ?*const fn (?*anyopaque) void = null,
    /// Passed to `end_read`.
    end_read_ctx: ?*anyopaque = null,
    /// Published by the connection: what it waits for, and how much of the
    /// bodies has gone by. For a caller that bounds how long a client may take
    /// and owns the clock and the transport, as `idle` is for one that stops
    /// them. One per connection.
    waits: ?*Waits = null,
    /// DoS-hardening limits; the defaults are safe for exposure.
    limits: Limits = .{},
    /// Per-request opt-in to the **incremental request body** (see the
    /// "Streaming" section of the module doc). Called once per request
    /// stream the moment its HEADERS block is decoded — before a single
    /// DATA octet — with `Options.context` and a `RequestPreview` of the
    /// decoded fields; returning true dispatches the handler right away
    /// and lets it read the body as it lands, false (and null, the
    /// default) keeps the buffer-then-dispatch behavior.
    ///
    /// This is a route-level switch by design: it is the one decision that
    /// cannot be made from inside the handler, because by the time a
    /// handler runs the choice has already been acted on.
    stream_request: ?StreamRequestFn = null,
    /// The limits of a request's body for one route: how long it may stand
    /// still, how little it may bring, how large it may be (`BodyLimits`), where
    /// they are to differ from `Limits.body_timeout`, `Limits.body_rate` and
    /// `max_body_bytes`. Asked once for each request whose head does not end it,
    /// with `Options.context` and the decoded fields, before a body octet is
    /// looked at; a field the answer leaves null keeps the connection's value.
    /// Not asked for an extended CONNECT the server takes (`websocket`), whose
    /// octets are no body. As with `Limits`, a `timeout` is the clock of a body
    /// the server collects; a body its handler reads has one only with a rate.
    ///
    /// A route whose client may be quiet for longer than `Limits.body_timeout`
    /// (a conversation in both directions) answers `.{ .timeout = 0 }`, and the
    /// rest of the server keeps its clock. Such a request is left out of
    /// `Waits.State.body` too, while its octets still count in
    /// `Waits.received`; a `timeout` that is not 0 means nothing to who reads
    /// `Waits`, which has no times. `Dispatcher.stall_timeout_ms` is not one of
    /// these limits and holds as before.
    ///
    /// It runs with the session's lock held, as `stream_request` does: a quick
    /// decision on the fields, nothing that waits or calls back.
    body_limits: ?BodyLimitsFn = null,
    /// Hand `CONNECT` (RFC 9113 §8.5) to the handler instead of answering
    /// 501: the stream is the tunnel. The handler sees `method == .connect`,
    /// `target` = the `:authority` (Go's `RequestURI` for a CONNECT), an empty
    /// `path`, and the request body as the incremental surface (the handler
    /// runs at HEADERS, whatever `stream_request` says): `req.reader()` yields
    /// the client's DATA as it arrives and ends at the client's END_STREAM
    /// (its half-close). The handler answers by setting the status (a 2xx
    /// opens the tunnel; anything else refuses it) and `ResponseWriter.commitHead`
    /// (a `flush` with nothing written sends no head), then writes
    /// and flushes the tunnel's other direction; returning ends the stream
    /// (extended CONNECT is `websocket`, whatever this says). Full duplex is the
    /// handler's to run: with no `dispatcher` it owns the connection's task
    /// while the tunnel lives, so serve CONNECT from a dispatcher.
    ///
    /// Until the 2xx is out it is a request with a body, under every limit of one.
    /// From then on none holds, as for a WebSocket: not `max_body_bytes`, no clock
    /// of `Limits`, not `Dispatcher.stall_timeout_ms` for its reads. Nothing but the
    /// PING after a read timeout (`Server.Options.read_timeout_ms`) bounds a quiet
    /// one, so the handler has to, if it wants a bound.
    allow_connect: bool = false,
    /// Take WebSockets (RFC 8441): announce SETTINGS_ENABLE_CONNECT_PROTOCOL and
    /// hand a CONNECT with `:protocol: websocket` to the handler, at HEADERS, as
    /// the GET it is over HTTP/1.1 (`Server.Request.connect_protocol`).
    /// `ResponseWriter.upgrade` accepts it; any other 2xx is a 501 to the client,
    /// for which it would open the tunnel. Another protocol is answered 501. Off,
    /// `:protocol` is malformed.
    ///
    /// The handler runs for as long as the WebSocket lives (unless it leaves it
    /// to the connection, `Server.Upgraded.leave`), and holds one of
    /// `Limits.max_concurrent_streams` and one slot of the `dispatcher`:
    /// `Dispatcher.max_concurrent_handlers` has to allow for them beside the
    /// ordinary requests. Without a `dispatcher` handlers run one after another,
    /// and one WebSocket would hold up every other request of its client: then
    /// nothing is announced, whatever this says, and clients open theirs over
    /// HTTP/1.1.
    websocket: bool = false,
    /// The same for other protocols by name, as `connect-udp` (RFC 9298) and
    /// `connect-ip` (RFC 9484): an extended CONNECT with one of these in
    /// `:protocol`, in any case of its letters, goes to the handler as the GET it
    /// is over HTTP/1.1. Borrowed. Only with a `dispatcher`, as above. A handler
    /// that has a tunnel need not stay in it: `Server.Upgraded.leave`.
    connect_protocols: []const []const u8 = &.{},
    /// Follow what the client says of the order of its responses (RFC 9218): the
    /// `priority` field of a request and PRIORITY_UPDATE frames. The most urgent
    /// request is started first, and with a `dispatcher` DATA goes out by urgency;
    /// of equal ones, not incremental responses one after the other as they were
    /// asked for, incremental ones in turns. Responses of a connection on which the client says nothing are not
    /// touched. A request without a word of its own has urgency 3.
    ///
    /// A less urgent response waits for as long as a more urgent one has octets to
    /// send and room for them, and no timeout for a slow peer runs meanwhile: one that is fed without
    /// an end (an event stream, a long download at `u=0`) can hold the others up
    /// for as long as it lives. RFC 9218 §10 leaves that to the server. The
    /// handler's own deadline, a reset and the end of the connection end the wait.
    /// Tunnels take no part. Not for a server behind a proxy that puts requests of
    /// many clients on one connection: they would order each other's (§13.1 there).
    priorities: bool = false,
    /// Run handlers on a caller-supplied bounded worker pool instead of on
    /// the connection's own task. Null (the default) is the historical
    /// sequential behavior, byte-for-byte — the locking below is compiled
    /// in but never taken. See the module doc's "Concurrent handlers".
    dispatcher: ?Dispatcher = null,
    /// Detached-stream idle hook (single-task mode only, beside a `dispatcher` it
    /// is `on_detached`; see `ResponseWriter.detach` and `Detached`). Called by the serve loop
    /// right before it would block reading the connection, whenever at least
    /// one detached stream is live (or a detached stream's reset is waiting
    /// to be reported). The embedder owns the wait: push bytes through the
    /// `Detached` handle, `Detached.flush`, and return `.proceed` once the
    /// socket is (or may be) readable — the loop then does its blocking
    /// read exactly as always. Return `.close` to end the connection with a
    /// graceful GOAWAY. Without a hook nobody could go on with a response left
    /// open, so `ResponseWriter.detach` has no effect: the response ends.
    on_detached_idle: ?*const fn (?*anyopaque, Detached) IdleVerdict = null,
    /// Passed to `on_detached_idle`. Separate from `context`, which belongs
    /// to the handler.
    on_detached_idle_ctx: ?*anyopaque = null,
    /// The same with a `dispatcher`, and only then: told when a response stays
    /// open (`ResponseWriter.detach`), when there is room again after a push that
    /// found none, and when it is over (`DetachedEvent`). The `Detached` it
    /// comes with may be kept and used from any task (with `Dispatcher.io`, of
    /// that `Io`), and none of its calls waits for the client or calls this hook.
    /// HTTP/3 has the same option with the same type of event, so one function may be
    /// the hook of both. Without it a response does not stay open beside a dispatcher.
    ///
    /// Called without a lock held, one call at a time for a connection, on
    /// whatever task of the connection has it to tell: its own, a handler's after
    /// the handler returned, or the one of the dispatcher that sends what was
    /// pushed. Be quick: that task does nothing else meanwhile. It may push, close and flush
    /// from inside.
    ///
    /// **Who pushes from another task holds a lock of its own around each call,
    /// and takes the same lock in `gone`.** Once `gone` has returned for the last
    /// response left open the connection may be gone as well. Order of locks: the
    /// embedder's, then the connection's. Hold that lock over nothing that waits for
    /// the client, as the write of a handler does: the task that reads the client
    /// may be the one that waits for the lock.
    ///
    /// From `LeftTunnel.on_data`, which runs under the connection's lock, push only to
    /// responses of the same connection and without that lock of yours; for anything
    /// else note the octets and publish them from another task (`Detached`).
    ///
    /// Work that you start for a response when `open` is told, or that its handler
    /// left running, **has to be stopped in `gone`**. A client that opens such
    /// responses and resets them is not charged for it
    /// (`Limits.max_reset_streams`), since it has no other way to leave; only the
    /// number of streams at once and in all bounds it. What you do not stop, such a
    /// client piles up.
    ///
    /// A connection that stops (`draining`, `Server.shutdownGraceful`) waits for
    /// these responses as for any other: close them. So does one whose client said
    /// GOAWAY, and it ends with the last of them (`end_read`).
    on_detached: ?*const fn (?*anyopaque, Detached, DetachedEvent) void = null,
    /// Passed to `on_detached`.
    on_detached_ctx: ?*anyopaque = null,
};

/// What a connection waits for (`Options.waits`). Written by the connection
/// under its lock, with no order against anything else; to be read from any
/// thread, at any time, by whoever measures how long a state has lasted. It is
/// up to date whenever the connection waits for its client.
pub const Waits = struct {
    state: std.atomic.Value(State) = .init(.{}),
    /// How often octets of the client were taken in. Wraps. While this stands
    /// still nothing of what is above the transport came, not a frame's first
    /// octet, and `Limits.body_timeout` cannot be judged.
    heard: std.atomic.Value(u32) = .init(0),
    /// Octets of request bodies that arrived (as they do, not frame by frame),
    /// and of response bodies that went out within the client's credit, over all streams and without framing.
    /// Both wrap. A client that has a response one octet at a time costs the
    /// wire forty times as much, and shows here as what it is.
    received: std.atomic.Value(usize) = .init(0),
    sent: std.atomic.Value(usize) = .init(0),
    /// How often a handler began to wait for credit. Wraps. A client that
    /// grants a little at a time is met without `State.credit` as often as with
    /// it; that this has changed since the last look says what goes on.
    starved: std.atomic.Value(u32) = .init(0),

    /// Several may be true at once, for different streams. `open` alone: a
    /// handler works, or a request waits for one, and the client owes nothing.
    /// None: the connection is idle.
    pub const State = packed struct(u32) {
        /// A stream is open.
        open: bool = false,
        /// A request's head has begun and is not whole, which holds up every
        /// other stream as well (`h2.Connection.blockBegun`).
        head: bool = false,
        /// The body of a request has to go on arriving: a handler reads it, or it
        /// is collected before the handler starts. Not a body whose handler does
        /// something else, nor while our own window holds the client back.
        body: bool = false,
        /// A handler has octets to send and no credit for them.
        credit: bool = false,
        /// A response was left open (`ResponseWriter.detach`). What it waits
        /// for, only its owner knows: it is in none of the above.
        detached: bool = false,
        /// The connection's task reads, or waits to. False while it sends, runs a
        /// handler (without a dispatcher) or `Options.on_detached_idle`: what the
        /// states above miss may then have arrived already.
        reading: bool = false,
        _: u2 = 0,
        /// Changes when a head has become whole: a `head` seen twice with the
        /// same number is the same head. Wraps.
        heads: u24 = 0,
    };
};

pub const Detached = mux.Detached;
pub const DetachedEvent = mux.DetachedEvent;

/// The connection of a request, as `Detached.ptr` names it in `Options.on_detached`.
/// A handler that leaves its response open notes this and `Request.stream_id`, by
/// which the hook knows the response again: the id alone is one of many
/// connections. A name to compare, nothing to call. Null for a request that did not
/// come over HTTP/2, and without a dispatcher.
///
/// **The name is used again**: it is an address, and a later connection may have the
/// same one, with the same ids of streams. Drop a note in `gone`, and every note of
/// a connection when its `serveStream` has returned, before that task serves another:
/// a handler whose response ended before it could stay open gets neither `open` nor
/// `gone`. A new note replaces one of the same name and id.
pub fn connectionOf(req: *const Server.Request) ?*anyopaque {
    if (req.protocol != .h2) return null;
    return (req.h2_live orelse return null).ctx;
}

pub const IdleVerdict = mux.IdleVerdict;
pub const Task = mux.Task;
pub const Dispatcher = mux.Dispatcher;
pub const StreamRequestFn = mux.StreamRequestFn;
pub const BodyLimitsFn = mux.BodyLimitsFn;
pub const BodyLimits = mux.BodyLimits;
pub const RequestPreview = mux.RequestPreview;

/// Per-connection DoS-hardening limits for the h2 serve loop (see the
/// module doc). Every breach ends in a clean GOAWAY or RST_STREAM — never
/// a panic and never unbounded work.
pub const Limits = struct {
    /// SETTINGS_MAX_CONCURRENT_STREAMS advertised to the peer and enforced:
    /// request streams above it are refused with RST_STREAM(REFUSED_STREAM)
    /// (retryable, §8.7) while the connection keeps serving.
    ///
    /// **This is a cap on STATE, not a concurrency limit.** What it bounds is
    /// the size of the in-flight jobs map (`s.jobs.count()`); it says nothing
    /// about how many handlers run at once. Do not reach for it as a worker
    /// or thread count — at the default 100 that manufactures a 100-way
    /// fan-out per connection, i.e. it OPENS a DoS surface rather than
    /// closing one. The handler-parallelism knob is
    /// `Dispatcher.max_concurrent_handlers` (default 8); see its doc comment.
    ///
    /// It bounds memory too: each may hold a window, 65 535 octets, of a body
    /// that no handler has read yet (`max_unread`).
    max_concurrent_streams: u32 = 100,
    /// F11 (the 2026-09-01 A1 audit): when the jobs map
    /// is at `max_concurrent_streams` and a NEW stream arrives, evict the
    /// oldest job that has made no progress at all (no body bytes received,
    /// handler never dispatched) to make room instead of refusing the new
    /// stream outright. Default `false` reproduces today's exact behavior —
    /// a peer that opens `max_concurrent_streams` HEADERS and never sends
    /// another byte occupies every slot on the connection until it closes.
    /// `true` bounds that: a parked, contentless stream is the cheapest
    /// thing on the connection to give up, and RST_STREAM(REFUSED_STREAM)
    /// is exactly the retryable signal §8.7 reserves for streams nothing
    /// was processed on. Streams that have received ANY body byte, or are
    /// already dispatched to a handler, are never evicted by this — they
    /// made progress and freeing them would be strictly more disruptive
    /// than the exhaustion this closes.
    evict_idle_streams_on_capacity: bool = false,
    /// Total request streams allowed on one connection. Once reached the
    /// server says GOAWAY(NO_ERROR) at once, whatever still runs, finishes
    /// the streams it took (a handler at work and a tunnel included) and
    /// closes; a stream above the GOAWAY's last one is refused
    /// (REFUSED_STREAM, to be sent again on another connection). A batch of
    /// frames that brings streams past the number is served whole, so the
    /// count can be over by what one read holds. A peer that opens more than
    /// ten times `max_concurrent_streams` streams above a GOAWAY of ours, this
    /// one or a shutdown's, loses the connection (GOAWAY(ENHANCE_YOUR_CALM)):
    /// one that read the GOAWAY opens none.
    max_streams_per_connection: u32 = 10_000,
    /// CVE-2023-44487 (rapid reset): streams reset before completion
    /// (peer RST_STREAMs + server-side error resets) allowed before
    /// GOAWAY(ENHANCE_YOUR_CALM). A tunnel the peer resets once it is open is
    /// none of them.
    max_reset_streams: u32 = 100,
    /// CVE-2024-27316 (CONTINUATION flood): CONTINUATION frames allowed in
    /// one header sequence before GOAWAY(ENHANCE_YOUR_CALM).
    max_continuation_frames: u32 = 32,
    /// One reassembled HEADERS+CONTINUATION block, total octets; over →
    /// GOAWAY(ENHANCE_YOUR_CALM). (The HPACK decoder's decompression-bomb
    /// guard, `max_header_bytes`, bounds the *decoded* list separately.)
    /// Null: four times `max_header_bytes`, at least 64 KiB. No list that is
    /// taken needs more (HPACK's longest Huffman code has 30 bits for an
    /// octet), and a connection holds these octets before anything is checked.
    max_header_block: ?usize = null,
    /// Budget of consecutive no-progress frames (PING/SETTINGS/PRIORITY/
    /// empty DATA/unknown) before GOAWAY(ENHANCE_YOUR_CALM); any new
    /// request stream or productive DATA resets it.
    max_unproductive_frames: u32 = 1024,
    /// How long the connection may wait for the rest of a header block, from
    /// its first octet to END_HEADERS: a request's head, its trailers, and the
    /// client's preface before them. While one is open nothing else can come
    /// on the connection (§4.3), so a client that sends it an octet at a time
    /// holds every stream with it, and each octet renews the read timeout of
    /// the transport: before this only the connection's lifetime cap ended
    /// that. Then the connection ends with GOAWAY(ENHANCE_YOUR_CALM), and
    /// `on_error` hears `error.HeadTimeout`. The counterpart of
    /// `Server.Options.read_header_timeout_ms` and `request_timeout_ms`, which
    /// are HTTP/1.1's.
    ///
    /// As `body_timeout`'s, the clock runs only while the connection is being
    /// read, and is looked at when the connection brings something. 0: for
    /// ever. In nanoseconds.
    head_timeout: u64 = 60 * std.time.ns_per_s,
    /// How long a request whose body the server collects may bring no octet of
    /// it and not its end, waiting trailers included. Then its stream is reset
    /// (CANCEL), and the connection goes on. The clock of `http3`'s
    /// `Limits.body_timeout`: a body that a handler reads waits by the
    /// dispatcher's rules (`stall_timeout_ms`, or the embedder's cancelation)
    /// instead, unless there is a `body_rate`. 0: for ever, and no rate either.
    /// In nanoseconds.
    ///
    /// The clock runs only while the peer is to blame: while the connection is
    /// being read, and there is room for the body in the stream's window and in
    /// the connection's. Without a dispatcher a handler keeps the connection
    /// from being read, and the clocks of the others stand still meanwhile.
    ///
    /// This one and `unread_timeout` are looked at when the connection brings
    /// something. One that brings nothing at all is ended by the read timeout
    /// of its transport (`Server.Options.read_timeout_ms`), not by them.
    body_timeout: u64 = 60 * std.time.ns_per_s,
    /// The least a body has to bring, in octets a second over a `body_timeout`:
    /// one octet now and then is not enough any more. 0: it is.
    ///
    /// With a rate `body_timeout` is a window that is judged at its end: a body
    /// that brought less than `body_rate` times its length is late, else the next
    /// one begins. It holds as well for a body that a handler reads, whose clock
    /// runs only while the handler waits for octets and none are here. Counted
    /// are octets of the body as they arrive, those of a DATA frame that is not
    /// whole included, padding not. Never for a tunnel. A long exchange in both
    /// directions whose client is quiet for a while (gRPC) is a late body by this
    /// rule: hence no rate unless one is set.
    body_rate: u32 = 0,
    /// Octets of the bodies that handlers read, arrived and not taken yet, of
    /// all requests together, above which the client gets no more room on the
    /// connection. Null: no limit but the streams' own windows, so at most
    /// `max_concurrent_streams` times 65 535 octets are held for a connection
    /// (6.5 MB at the default), and requests never wait for each other.
    ///
    /// With a value it is that much and one window more at most, but requests
    /// that wait for a handler can then keep the octets of the running ones out,
    /// so that nothing moves until `unread_timeout`. Rather lower
    /// `max_concurrent_streams`; or leave room here for 65 535 octets of each
    /// request a client has open at once. Not counted, 65 535 octets each at
    /// most: a tunnel (WebSocket), and a request that is reset or malformed
    /// while its handler still runs.
    max_unread: ?usize = null,
    /// Only with `max_unread`: how long a handler that reads its body may take
    /// none of it, or a request may wait for a handler, while octets of it are
    /// unread and the connection's receive window is shut: nothing with a body
    /// comes in then, on any stream. The first is reset with CANCEL and its
    /// octets given back to the window, the second with REFUSED_STREAM and may
    /// be sent again. While the window is open, so always without `max_unread`,
    /// a handler may leave octets unread for as long as it likes. As `http3`'s
    /// `Options.unread_timeout`. 0: for ever. In nanoseconds.
    unread_timeout: u64 = 60 * std.time.ns_per_s,
};

/// Tests only: the clock of a connection without a dispatcher.
pub var test_clock: ?std.Io = null;

/// Serve HTTP/2 requests from `in`, responding on `out`, until the peer
/// hangs up, sends GOAWAY (and all its streams finish), or a connection
/// error occurs. The client preface has NOT been consumed — the whole
/// stream from byte 0 (preface + frames) is read here. `out` is flushed
/// after every batch of frames. Never fails: all errors end the connection.
///
/// `in`/`out` are the caller's and this function opens no socket, so a
/// `std.Io` cancelation of a blocking read is *not* recovered here: it
/// arrives as plain `error.ReadFailed` (`std.Io.Reader.Error` is only
/// `{ReadFailed, EndOfStream}` and cannot carry `Canceled`) and simply ends
/// the connection like any other read failure. The real cause survives in
/// the out-of-band `err` field of the concrete reader the caller supplied
/// (`std.Io.net.Stream.Reader.err` / `std.Io.File.Reader.err`), and that is
/// where a caller who must tell a cancelation from a dead peer looks.
/// Reached through `Server.connMain` (`enable_h2c`) the readers handed in
/// are that server's own `TimeoutReader`/`TimeoutWriter`, which do the
/// recovery on the fd they own — nothing extra is needed there.
/// The `Limits` -> `h2.Connection.Options` wiring, factored out of `serve`
/// so a test can assert what the SHIPPED defaults actually become on the
/// protocol core — a limit that never reaches `h2.Connection` bounds
/// nothing, however good its value looks in `Limits`.
fn connOptions(opts: Options) h2.Connection.Options {
    return .{
        .settings = .{
            .enable_push = false, // §8.4: we never push
            .max_concurrent_streams = opts.limits.max_concurrent_streams,
            .max_header_list_size = std.math.cast(u32, opts.max_header_bytes) orelse
                std.math.maxInt(u32),
            .enable_connect_protocol = (opts.websocket or opts.connect_protocols.len != 0) and opts.dispatcher != null,
            .no_rfc7540_priorities = opts.priorities,
        },
        .priority_updates = opts.priorities,
        .max_header_block = opts.limits.max_header_block orelse @max(64 * 1024, opts.max_header_bytes *| 4),
        .max_continuation_frames = opts.limits.max_continuation_frames,
        .max_reset_streams = opts.limits.max_reset_streams,
        .max_unproductive_frames = opts.limits.max_unproductive_frames,
    };
}

pub fn serve(gpa: Allocator, opts: Options, in: *Reader, out: *Writer) void {
    var s: Session = .{
        .gpa = gpa,
        .opts = opts,
        .in = in,
        .out = out,
        .gate = .init(opts.dispatcher),
        .conn = .init(gpa, .server, connOptions(opts)),
    };
    if (s.gate.threaded) s.gate.leave = Session.leaveHandler;
    s.opts.websocket = opts.websocket and opts.dispatcher != null;
    if (opts.dispatcher == null) s.opts.connect_protocols = &.{};
    defer s.deinit();
    s.run();
}

/// BYO-TLS entry point: serve HTTP/2 on one **already-established**
/// connection — the caller owns the transport (typically a TLS connection
/// whose handshake negotiated ALPN "h2", see `http.protocolFromAlpn`) and
/// hands in its plaintext reader/writer plus the socket peer address.
/// Identical to `serve` with `Options.peer` folded in: the client
/// connection preface (RFC 9113 §3.4) is read from byte 0 — the same wire
/// shape over TLS and h2c — and the function returns when the connection
/// is done (peer hang-up, GOAWAY completed, or a connection error). It
/// never fails; closing the underlying transport afterwards is the
/// caller's job.
///
/// Intended flow (no TLS library required or referenced here):
///
///     // caller's TLS layer: accept, handshake offering http.alpn_offer
///     // negotiated = the ALPN protocol the handshake selected
///     switch (http.protocolFromAlpn(negotiated)) {
///         .h2 => h2_server.serveStream(gpa, tls_reader, tls_writer, peer, .{
///             .handler = my_handler,
///         }),
///         .http11, .unknown => // Server.serveStream — the h1 equivalent
///     }
///
/// See `serve` on why a canceled read reaches here as `error.ReadFailed`
/// and where its real cause is recoverable: the transport is yours.
///
/// So is the close, and it should LINGER: shut the write side, read and drop
/// what the peer still sends (bounded), then close. A socket closed with
/// unread input is reset, and the reset can discard the frames the peer has
/// not read yet -- the GOAWAY that explains the close. `Server` does this for
/// its h2c connections (`lingerClose`); h2spec 3.8/1 and 7/1 fail without it.
pub fn serveStream(
    gpa: Allocator,
    in: *Reader,
    out: *Writer,
    peer: ?std.Io.net.IpAddress,
    options: Options,
) void {
    var opts = options;
    opts.peer = peer;
    serve(gpa, opts, in, out);
}

/// `Detached` over HTTP/2.
const h2_detached = struct {
    const vtable: Detached.VTable = .{
        .count = count,
        .takeClosed = takeClosed,
        .writable = writable,
        .push = push,
        .close = close,
        .flush = flush,
    };

    fn of(ptr: *anyopaque) *Session {
        return @ptrCast(@alignCast(ptr));
    }

    /// Live detached stream count.
    fn count(ptr: *anyopaque) usize {
        return of(ptr).detached.items.len;
    }

    /// One stream the peer reset since the last call, or null. Drain this
    /// each hook invocation: a reset detached stream is already gone from
    /// `count` and can take no more pushes.
    fn takeClosed(ptr: *anyopaque) ?u62 {
        return of(ptr).detached_closed.pop() orelse return null;
    }

    /// How many DATA octets `push` could send on `id` right now: the
    /// smaller of the connection and stream send windows, zero when the
    /// stream is gone.
    fn writable(ptr: *anyopaque, id: u62) usize {
        // HTTP/2 stream ids have 31 bits: a wider one names no stream here.
        const sid = std.math.cast(u31, id) orelse return 0;
        const s = of(ptr);
        const st = s.conn.stream(sid) orelse return 0;
        switch (st.state) {
            .open, .half_closed_remote => {},
            else => return 0,
        }
        const win = @min(s.conn.conn_send_window, st.send_window);
        return if (win > 0) @intCast(win) else 0;
    }

    /// Stage `bytes` as DATA on detached stream `id` — all of it or none of
    /// it (`error.WouldBlock`). Staged, not flushed: call `flush` once the
    /// round of pushes is done. `error.StreamGone` means the stream is dead;
    /// call `close(id)` to retire it.
    fn push(ptr: *anyopaque, id: u62, bytes: []const u8) Detached.PushError!void {
        const s = of(ptr);
        const sid = std.math.cast(u31, id) orelse return error.StreamGone;
        if (writable(ptr, sid) < bytes.len) {
            // A retired id (closed by `close(id)` or reset by the peer) comes
            // back from `stream` as a synthetic `.closed` entry, not null: it
            // can never take another octet, so waiting for credit is wrong.
            const st = s.conn.stream(sid) orelse return error.StreamGone;
            return switch (st.state) {
                .open, .half_closed_remote => error.WouldBlock,
                else => error.StreamGone,
            };
        }
        s.sendDataFrames(sid, bytes, false) catch |err| switch (err) {
            error.OutOfMemory, error.WriteFailed => return error.Overloaded,
            error.WindowExhausted => return error.WouldBlock,
            else => return error.StreamGone,
        };
        s.countSent(bytes.len);
        s.stageWire() catch return error.Overloaded;
    }

    /// End detached stream `id` gracefully (an empty DATA frame carrying
    /// END_STREAM) and forget it. Safe on a stream that is already dead —
    /// the frame is simply not sent — so this is also the cleanup call
    /// after `error.StreamGone`.
    fn close(ptr: *anyopaque, id: u62) void {
        const s = of(ptr);
        const sid = std.math.cast(u31, id) orelse return;
        blk: {
            const st = s.conn.stream(sid) orelse break :blk;
            switch (st.state) {
                .open, .half_closed_remote => {},
                else => break :blk,
            }
            s.conn.sendData(&s.wire, sid, "", true) catch break :blk;
            s.stageWire() catch {};
        }
        for (s.detached.items, 0..) |open, i| {
            if (open.id == sid) {
                _ = s.detached.swapRemove(i);
                // The response is complete, the request is not (§8.1).
                if (open.incomplete) s.stopReading(sid);
                break;
            }
        }
    }

    /// Put everything staged on the wire. Call before parking on the
    /// socket: the peer never learns of bytes sitting in the staging
    /// buffer.
    fn flush(ptr: *anyopaque) error{Closed}!void {
        of(ptr).flushWire() catch return error.Closed;
    }
};

/// For tests: the lock behind a `Detached` of a connection with a dispatcher.
pub const gateOf = if (builtin.is_test) struct {
    fn gateOf(d: Detached) *const mux.Gate {
        return &h2_detached.of(d.ptr).gate;
    }
}.gateOf else {};

/// `Detached` over HTTP/2 with a dispatcher: from any task, beside everything else.
const h2_detached_beside = struct {
    const vtable: Detached.VTable = .{
        .count = count,
        .takeClosed = takeClosed,
        .writable = writable,
        .push = push,
        .close = close,
        .flush = flush,
    };

    const of = h2_detached.of;

    /// The gate, for a call from anywhere. From inside `LeftTunnel.on_data` it is the
    /// caller's already, and stays his.
    const Turn = struct {
        s: *Session,
        inside: bool,
        staged: usize,

        fn begin(ptr: *anyopaque) Turn {
            const s = of(ptr);
            const inside = s.gate.inOnData();
            if (!inside) s.gate.lock();
            std.debug.assert(s.gate.held());
            return .{ .s = s, .inside = inside, .staged = s.wire.items.len };
        }

        /// Nothing was staged.
        fn end(t: Turn) void {
            if (!t.inside) t.s.gate.release();
        }

        fn endStaged(t: Turn) void {
            if (!t.inside) return t.s.unlockLeft();
            // As in `stageLeft`: none of what the connection's own task may owe. Whoever
            // is in `on_data` sends and tells on his way on, as after any batch.
            t.s.counted += t.s.wire.items.len - t.staged;
        }
    };

    fn count(ptr: *anyopaque) usize {
        const t: Turn = .begin(ptr);
        defer t.end();
        return t.s.openCount();
    }

    /// `DetachedEvent.gone` says it.
    fn takeClosed(_: *anyopaque) ?u62 {
        return null;
    }

    fn writable(ptr: *anyopaque, id: u62) usize {
        const t: Turn = .begin(ptr);
        defer t.end();
        return t.s.pushRoom(t.s.openResponseWide(id) orelse return 0);
    }

    fn push(ptr: *anyopaque, id: u62, bytes: []const u8) Detached.PushError!void {
        const t: Turn = .begin(ptr);
        defer t.endStaged();
        const s = t.s;
        const open = s.openResponseWide(id) orelse return error.StreamGone;
        if (bytes.len == 0) return;
        // (Each push looks, so what the client gave is seen before it is used up.)
        const most = s.mostEver(open);
        if (bytes.len > s.pushRoom(open)) {
            // A client that leaves its windows as they begin never has room for more, and one
            // that gave more once may again. Less any client may give, however little it gave
            // so far.
            if (bytes.len > most) return error.Overloaded;
            open.wanted = bytes.len;
            return error.WouldBlock;
        }
        // First, so that nothing is taken that nobody would send.
        if (!s.callCarrier()) return error.Overloaded;
        s.conn.sendData(&s.wire, open.id, bytes, false) catch |err| return switch (err) {
            error.OutOfMemory => error.Overloaded,
            else => error.StreamGone,
        };
        if (bytes.len >= open.wanted) open.wanted = 0;
        s.countSent(bytes.len);
    }

    fn close(ptr: *anyopaque, id: u62) void {
        const t: Turn = .begin(ptr);
        defer t.endStaged();
        const s = t.s;
        const open = s.openResponseWide(id) orelse return;
        s.conn.sendData(&s.wire, open.id, "", true) catch |err| if (err == error.OutOfMemory) {
            // The client has to hear that it is over, one way or another.
            s.conn.sendRstStream(&s.wire, open.id, .internal_error) catch {
                s.gate.closing = true;
                s.wakeOwner();
            };
        };
        // The response is complete, the request is not (§8.1).
        if (open.incomplete) s.stopReading(open.id);
        s.retireOpen(open);
        s.publishIdle();
    }

    /// (What was pushed has its carrier already.)
    fn flush(ptr: *anyopaque) error{Closed}!void {
        const t: Turn = .begin(ptr);
        defer t.endStaged();
        const s = t.s;
        if (s.broken or s.gate.gone.load(.acquire)) return error.Closed;
    }
};

const Session = struct {
    const core = mux.Mux(Session);
    pub const StreamId = u31;
    pub const protocol: Server.Request.Protocol = .h2;
    pub const inline_handlers = true;

    gpa: Allocator,
    opts: Options,
    in: *Reader,
    out: *Writer,
    conn: h2.Connection,
    /// Outgoing wire bytes staged by the h2 layer; flushed to `out`.
    wire: std.ArrayList(u8) = .empty,
    events: std.ArrayList(h2.Event) = .empty,
    /// Octets of DATA that arrived and are not given back to the connection's
    /// window yet (`offerConn`). With `h2.Connection`'s own books it makes a
    /// whole window at any time: `checkCredit`.
    conn_unsent: usize = 0,
    /// A WINDOW_UPDATE found no memory: what it was to give back is still in
    /// `conn_unsent`, `Job.unsent` or `OpenResponse.unsent`, and `grantAgain`
    /// offers it once more.
    credit_lost: bool = false,
    /// How often the connection's receive window was opened.
    opened: u32 = 0,
    /// Requests that are collected before their handler starts and are not whole,
    /// as `clocks` last counted them.
    collecting: u32 = 0,
    /// The connection's task is in a read, or about to be.
    reading: bool = false,
    /// `Limits.head_timeout`: since when the read in progress waits for the
    /// rest of a header block, how long reads have waited for the one that is
    /// open, and `h2.Connection.blocks` when that one began (another number:
    /// another block).
    head_runs: ?u64 = null,
    head_waited: u64 = 0,
    head_mark: u32 = 0,
    /// Request streams in flight, in arrival order (served in that order).
    ///
    /// A job STAYS here while its handler runs — the streaming surfaces need
    /// to keep folding DATA and trailer HEADERS into it, and `pump` runs
    /// re-entrantly from inside the handler. Nothing may therefore hold a
    /// `*Job` across a pump: the map rehashes when a new stream is admitted.
    /// Look up by id, every time.
    jobs: mux.Jobs(StreamId) = .empty,
    req_index: u32 = 0,
    peer_goaway: bool = false,
    /// We said GOAWAY of our own accord (`takeNoMore`), or as the last word of
    /// a connection that ends: no GOAWAY(NO_ERROR) follows.
    local_goaway: bool = false,
    /// Streams the peer opened above the last one our GOAWAY named, each
    /// refused (`pump` ends a connection that has too many of them).
    refused_after_goaway: u32 = 0,
    /// What the batch in hand has for `Options.on_error`, which is called once the
    /// lock is let go (`tellFaults`). The connection's task alone has it.
    faults: [max_faults]Fault = undefined,
    faults_len: u8 = 0,
    /// Streams a handler detached (`ResponseWriter.detach`): response open,
    /// request state already freed, DATA pushed through `Detached`, between
    /// pumps or, with a dispatcher, at any time. There one that is over stays
    /// until `DetachedEvent.gone` is told.
    detached: std.ArrayList(OpenResponse) = .empty,
    /// Of `detached`, those that are over.
    detached_over: usize = 0,
    /// A task is in `Options.on_detached`.
    telling: bool = false,
    /// Where in `detached` to look first, so that a response with much to say
    /// does not take the room from the others.
    tell_from: usize = 0,
    /// The response that is being told of `room`: until the hook returns no other one
    /// takes it.
    offered: ?u31 = null,
    /// The largest window the client gave the connection (`mostEver`).
    most_conn: i64 = h2.default_initial_window_size,
    /// The connection's task has said its last word to the client (`pump`): it
    /// reads no more, whoever asks it to. A handler on that task may ask again.
    ended: bool = false,
    /// The connection's task is at a batch of the peer's (`pump`). It asks by
    /// itself afterwards whether the connection is over.
    taking: bool = false,
    /// Detached streams the peer has reset, waiting for the embedder to
    /// collect them (`Detached.takeClosed`).
    detached_closed: std.ArrayList(u31) = .empty,
    gate: Gate,

    // ── sending beside other tasks (`Options.dispatcher`; else unused) ───
    //
    // Everything here is under the gate, but `spare`, which is the sender's
    // while `sending`, and `out`, which only the sender touches.

    /// A task is writing `out`, with the gate let go.
    sending: bool = false,
    /// The section staged a part of a response: its task waits until that is
    /// sent. What a handler may leave behind is bounded so.
    owes: bool = false,
    /// A write failed: nothing goes out any more.
    broken: bool = false,
    /// The batch being sent. Has memory of its own only while others stage
    /// during a send.
    spare: std.ArrayList(u8) = .empty,
    /// DATA of the task that leaves the gate next, behind `wire`: it sends
    /// that itself, so its slices outlive the send.
    lent: h2.LentData = .{},
    /// Octets of `wire` that are the owner's own, and how many it had, by
    /// anybody, when the gate was last let go.
    owner_staged: usize = 0,
    counted: usize = 0,
    /// Batches taken from `wire`, and those of them that are sent.
    taken: u64 = 0,
    sent: u64 = 0,
    /// Tasks waiting for the sender. Bumped after each batch: `turns`.
    waiting: u32 = 0,
    turns: std.atomic.Value(u32) = .init(0),
    turned: std.Io.Condition = .init,
    /// A task for what tunnels without a handler staged is on its way or at work
    /// (`carryLeft`).
    carrier: bool = false,

    /// A response left open, and what may still come of its request.
    const OpenResponse = struct {
        id: u31,
        incomplete: bool,
        /// Octets the stream window may still be given back for: beyond the
        /// body cap the peer waits. The connection's window it always gets.
        allowed: usize,
        /// Stream credit owed and not worth a frame yet.
        unsent: usize,
        /// Declared `content-length` still to come (§8.1.1); null: none was.
        remaining: ?u64,

        // With a dispatcher only.

        told_open: bool = false,
        /// It takes nothing more, and waits for its `DetachedEvent.gone`.
        over: bool = false,
        /// Octets of the last push there was no room for, until `room` is told.
        wanted: usize = 0,
        /// The largest window its stream was seen with (`mostEver`).
        most: i64 = h2.default_initial_window_size,
    };

    const Fault = struct { kind: Server.ErrorKind, err: anyerror };
    /// Of one batch of the peer's, which may have hundreds: what is above this is
    /// not told, and the last place is the connection's own.
    const max_faults = 16;

    /// **Caller holds the lock.**
    fn note(s: *Session, kind: Server.ErrorKind, err: anyerror) void {
        const last = kind != .stream_violated and kind != .request_refused;
        if (s.faults_len >= @as(usize, if (last) max_faults else max_faults - 1)) return;
        s.faults[s.faults_len] = .{ .kind = kind, .err = err };
        s.faults_len += 1;
    }

    /// **Without the lock.**
    fn tellFaults(s: *Session) void {
        for (s.faults[0..s.faults_len]) |f| core.reportError(s, f.kind, f.err, 0);
        s.faults_len = 0;
    }

    fn deinit(s: *Session) void {
        for (s.jobs.values()) |*job| job.deinit(s.gpa);
        s.jobs.deinit(s.gpa);
        s.events.deinit(s.gpa); // always drained by processEvents
        s.wire.deinit(s.gpa);
        s.spare.deinit(s.gpa);
        s.detached.deinit(s.gpa);
        s.detached_closed.deinit(s.gpa);
        s.conn.deinit();
    }

    /// Whether our side asked for the graceful stop: the socket server's
    /// (`Options.control`) or the caller's own (`Options.draining`).
    fn isDraining(s: *const Session) bool {
        if (s.opts.control) |c| if (c.server.isDraining()) return true;
        return if (s.opts.draining) |d| d.load(.monotonic) else false;
    }

    /// No more streams are to come and none is left. **Caller holds the lock.**
    fn isDone(s: *const Session) bool {
        return (s.peer_goaway or s.local_goaway) and s.jobs.count() == 0 and s.openCount() == 0;
    }

    /// Responses left open that are not over. **Caller holds the lock.**
    fn openCount(s: *const Session) usize {
        return s.detached.items.len -| s.detached_over;
    }

    /// Bring `Options.idle` and `Options.waits` up to date. **Caller holds the
    /// lock.** Called wherever the set of open streams, or what one of them waits
    /// for, may have changed and the connection task may be about to wait, or
    /// already waiting.
    pub fn publishIdle(s: *Session) void {
        const none = s.jobs.count() == 0 and s.openCount() == 0;
        // The last stream of a connection that takes no more has ended, maybe
        // in a worker: the connection ends with it, not with the next frame.
        if (none and s.gate.threaded and (s.local_goaway or (s.peer_goaway and !s.taking))) s.wakeOwner();
        if (s.opts.idle) |flag| flag.store(none, .monotonic);
        const w = s.opts.waits orelse return;
        w.state.store(.{
            .open = !none,
            .head = s.conn.blockBegun(),
            .body = s.gate.awaiting_body + s.collecting != 0 and s.conn.conn_recv_window > 0,
            .credit = s.gate.awaiting_credit != 0,
            .detached = s.openCount() != 0,
            .reading = s.reading,
            .heads = @truncate(s.conn.blocks),
        }, .monotonic);
    }

    /// `mux`: whether a handler's wait is to be published, or timed.
    pub fn wantsWaits(s: *const Session) bool {
        // With `body_limits` any request may have a rate of its own.
        return s.opts.waits != null or s.opts.limits.body_rate != 0 or s.opts.body_limits != null;
    }

    /// How long the body of `job` may stand still, in nanoseconds, and the
    /// least it has to bring, in octets a second: its own
    /// (`Options.body_limits`), else the connection's.
    fn bodyLimits(s: *const Session, job: *const Job) struct { timeout: u64, rate: u32 } {
        const l = &s.opts.limits;
        return .{ .timeout = job.limits.timeout orelse l.body_timeout, .rate = job.limits.rate orelse l.body_rate };
    }

    /// `mux`: the handler of `id` begins to wait for octets of its body, or
    /// stops. **Caller holds the lock.**
    pub fn awaitsBody(s: *Session, id: u31, begins: bool) void {
        const job = s.jobs.getPtr(id) orelse return;
        job.reads = begins;
        if (begins) {
            if (s.reading and job.runs == null and s.bodyIsDue(job)) job.runs = s.awake();
        } else if (job.runs) |from| {
            job.waited +|= s.awake() -| from;
            job.runs = null;
        }
    }

    /// `mux`: a handler begins to wait for credit. **Caller holds the lock.**
    pub fn starves(s: *Session) void {
        const w = s.opts.waits orelse return;
        w.starved.store(w.starved.raw +% 1, .monotonic);
    }

    /// Octets of a response's body went out. **Caller holds the lock.**
    fn countSent(s: *Session, n: usize) void {
        if (s.opts.waits) |w| w.sent.store(w.sent.raw +% n, .monotonic);
    }

    fn run(s: *Session) void {
        core.fireConnState(s, .new);
        defer core.fireConnState(s, .closed);
        // Declared before the worker-drain defer so it runs AFTER it (LIFO):
        // by then nothing can still be staging, and a response staged by the
        // last round must not die with the session.
        defer {
            s.gate.lock();
            s.flushWire() catch {};
            s.unlockOwner();
        }
        defer if (s.gate.threaded) {
            // First, and not behind the last slow handler.
            s.loseDetached();
            core.drain(s);
        };
        if (s.opts.control) |c| c.probe = .{ .ctx = s, .wanted = tunnelsOpen, .ask = askPeer };
        defer if (s.opts.control) |c| {
            c.probe = null;
        };
        // §3.4 server preface: our SETTINGS, before anything else.
        {
            s.gate.lock();
            defer s.unlockOwner();
            s.conn.sendPreface(&s.wire) catch return;
            s.flushWire() catch return;
        }
        while (true) {
            if (s.gate.threaded) {
                s.gate.lock();
                core.dispatchReady(s);
                const done = s.gate.closing and s.gate.inflight == 0;
                // Tunnels without a handler that the last batch ended.
                const over = core.takeLeft(s, false);
                // And what the batch means for responses left open.
                s.tellDetached();
                s.unlockOwner();
                core.endLeft(over);
                if (done) return;
            } else while (core.takeReady(s)) |id| {
                core.fireConnState(s, .active);
                const disp = core.serveJob(s, id, s.req_index);
                core.finishJob(s, id, disp);
                s.req_index += 1;
                core.fireConnState(s, .idle);
                if (disp == .close) return;
            }
            s.gate.lock();
            // (`pump` asks too. Here for a server that began to drain while
            // no read was under way.)
            if (s.takeNoMore()) s.flushWire() catch {};
            // Graceful shutdown: the peer said GOAWAY and nothing is left.
            // A GOAWAY forbids NEW streams; a live detached stream is an
            // existing one and keeps the connection open (§6.8).
            const drained = s.isDone();
            // Answer the peer's GOAWAY with ours before closing (§6.8: an
            // endpoint SHOULD send one before it closes), so a client that
            // races a request against the close learns none was processed.
            if (drained and !s.local_goaway) {
                s.conn.sendGoaway(&s.wire, .no_error, "") catch {};
                s.flushWire() catch {};
            }
            s.publishIdle();
            s.unlockOwner();
            if (drained) return;
            // The embedder's turn, before the loop blocks on the peer: with
            // detached streams live (or their resets unreported) the next
            // bytes may have to ORIGINATE here rather than answer anything.
            if (!s.gate.threaded and
                s.detached.items.len + s.detached_closed.items.len != 0)
            {
                if (s.opts.on_detached_idle) |hook| {
                    switch (hook(s.opts.on_detached_idle_ctx, .{ .ptr = s, .vtable = &h2_detached.vtable })) {
                        .proceed => {},
                        .close => {
                            s.conn.sendGoaway(&s.wire, .no_error, "") catch {};
                            s.flushWire() catch {};
                            return;
                        },
                    }
                    // The hook may have closed the last one. (No lock: this
                    // branch is the sequential engine's.)
                    s.publishIdle();
                    // And with it the connection, when it takes no more: the
                    // read below would wait for a peer that has nothing to say.
                    if (s.isDone()) continue;
                }
            }
            // Nothing open: the connection is idle while it waits, and a
            // server that drains may close it (it sees `draining` first and
            // says GOAWAY, or claims the socket and the read ends).
            const idle = s.opts.control != null and s.jobs.count() == 0 and s.gate.inflight == 0 and
                s.openCount() == 0;
            if (idle and !s.opts.control.?.enterIdle()) {
                if (!s.local_goaway) {
                    s.gate.lock();
                    s.conn.sendGoaway(&s.wire, .no_error, "") catch {};
                    s.flushWire() catch {};
                    s.unlockOwner();
                }
                return;
            }
            s.pump() catch {
                // A stop ended the wait: it claimed the idle connection
                // (`control`; it was draining before it did), or the caller
                // acted on `Options.idle`. The read side is gone, the write
                // side may still carry the GOAWAY. Or the last stream after the
                // peer's GOAWAY ended it (`publishIdle`), and ours is the answer.
                s.gate.lock();
                defer s.unlockOwner();
                if (s.isDraining() or (s.gate.threaded and s.isDone())) {
                    // A connection error has said its GOAWAY, with the code
                    // the peer has to see last.
                    if (s.conn.violation == null) {
                        if (!s.local_goaway) s.conn.sendGoaway(&s.wire, .no_error, "") catch {};
                        s.refuseUnfinished();
                        s.flushWire() catch {};
                    }
                }
                return;
            };
            if (idle and !s.opts.control.?.leaveIdle()) return;
        }
    }

    /// Says GOAWAY(NO_ERROR), once, when the connection is to take no more
    /// streams: it has had `Limits.max_streams_per_connection` of them, or the
    /// server drains (`Server.shutdownGraceful`, the caller's
    /// `Options.draining`). With the last stream we took (§6.8); what is open
    /// finishes, as after the peer's GOAWAY, and a legitimate client
    /// reconnects.
    ///
    /// Said the moment it is so, whatever still runs. With a dispatcher a
    /// handler or a tunnel nearly always does, and without one a handler that
    /// waits for its peer reads the connection itself: a peer whose next
    /// request is always there before the handler ends never lets `run` get
    /// past its requests. True when it said so now. **Caller holds the lock,
    /// and flushes.**
    fn takeNoMore(s: *Session) bool {
        if (s.local_goaway) return false;
        if (s.conn.remote_streams_total < s.opts.limits.max_streams_per_connection and !s.isDraining()) return false;
        s.local_goaway = true;
        s.conn.sendGoaway(&s.wire, .no_error, "") catch {};
        return true;
    }

    /// The read side ended while we drain: a request still arriving will never
    /// be whole, and no handler has seen it. The GOAWAY counts its stream as
    /// one we took, so say REFUSED_STREAM (§8.7): the client may repeat even a
    /// request that is not idempotent. A stream that is ready (or with its
    /// handler already) is left to the workers. **Caller holds the lock.**
    fn refuseUnfinished(s: *Session) void {
        for (s.jobs.keys(), s.jobs.values()) |id, *job| {
            if (job.complete or job.over_cap or job.streaming) continue;
            s.conn.sendRstStream(&s.wire, id, .refused_stream) catch {};
        }
    }

    /// A WebSocket may be quiet for hours, and browsers send no pings of their
    /// own: with one open, a read timeout is answered by a question first
    /// (`Server.ConnControl.Probe`).
    fn tunnelsOpen(ctx: *anyopaque) bool {
        const s: *Session = @ptrCast(@alignCast(ctx));
        s.gate.lock();
        defer s.gate.unlock();
        return s.gate.tunnels != 0;
    }

    fn askPeer(ctx: *anyopaque) bool {
        const s: *Session = @ptrCast(@alignCast(ctx));
        s.gate.lock();
        defer s.unlockOwner();
        s.conn.sendPing(&s.wire, "are-you?".*) catch return false;
        s.flushWire() catch return false;
        return true;
    }

    /// RST_STREAM(REFUSED_STREAM) + drop the state. **Caller holds `mu`.**
    pub fn refuse(s: *Session, id: u31) void {
        s.conn.sendRstStream(&s.wire, id, .refused_stream) catch {};
        core.removeJob(s, id);
        s.flushWire() catch {};
    }

    /// How much may sit staged in `wire` before `stageWire` spills it into
    /// the socket writer's buffer. A whole round of small responses fits,
    /// which is the point; the cap exists so a large one cannot grow the
    /// staging buffer without bound.
    const wire_flush_threshold = 8 * 1024;

    /// Hot-path counterpart to `flushWire`: stage the frames and let them
    /// leave together.
    ///
    /// A multiplexed protocol whose responses each take their own socket
    /// write throws away most of what multiplexing is for. Measured against
    /// `hyper` on the same box, one 112-byte answer per stream: it wrote 0.16
    /// times per request where this server wrote 2.04 -- a 13-byte HEADERS
    /// frame and a 26-byte DATA frame, each its own `sendmsg`, per response,
    /// with nothing coalesced across the eight streams in flight. Two
    /// microseconds of kernel transition to move thirteen bytes.
    ///
    /// **Who flushes, and why it differs by mode.** Without a dispatcher the
    /// task that stages a response is the task that will next reach `pump`,
    /// and `pump` flushes before it blocks, so staging is safe and the whole
    /// ready round leaves in one write. Only a handler that asks for it
    /// (`ResponseWriter.flush`) has it sent before (`sendStaged`). With one, a worker may finish a
    /// response while the connection task is *already* blocked in that read;
    /// nothing would then push the bytes out until the peer sent something
    /// unprompted, which for a peer waiting on this very response is never.
    /// So there what a section stages is sent when it leaves the gate
    /// (`leaveHandler`, `unlockOwner`).
    fn stageWire(s: *Session) Writer.Error!void {
        if (s.gate.threaded) return s.stillWrites();
        if (s.wire.items.len >= wire_flush_threshold) return s.spillWire();
    }

    /// Move staged wire bytes into the socket writer's own buffering without
    /// forcing them onto the wire. Bounding `wire` needs only the move --
    /// `out` is a buffered writer (over TLS, one that builds whole records in
    /// the connection's ciphertext buffer), and bytes that are waiting for
    /// more company belong in it, not on the network. Flushing the socket
    /// here as well is what `stageWire` used to do, and it put a response
    /// larger than the threshold on the wire one threshold-sized piece per
    /// send -- each send a full pass through the TCP stack -- while the
    /// single-task pump was going to flush before blocking anyway.
    fn spillWire(s: *Session) Writer.Error!void {
        if (s.wire.items.len == 0) return;
        try s.out.writeAll(s.wire.items);
        s.wire.clearRetainingCapacity();
    }

    /// The smallest DATA payload `sendDataFrames` writes straight to `out`
    /// instead of staging in `wire`. Below it the second copy (`wire` into
    /// `out`) costs less than the extra writer calls and the frame header
    /// travelling on its own, and a small response keeps leaving in the one
    /// staged block with its HEADERS; above it the copy is what dominates --
    /// a bulk response over TLS was spending a sixth of its time in
    /// `memcpy`, most of it here.
    const direct_data_min = 2 * 1024;

    /// DATA on stream `id`, flow control already checked by the caller:
    /// small payloads staged in `wire` like every other frame, large ones
    /// written to `out` without the copy (`h2.Connection.writeData`).
    /// Followed by `stageWire` as any other staged frame. Not with a
    /// dispatcher (`lendData`).
    ///
    /// **Invariant 2 across two buffers.** The bypass is only FIFO because
    /// `wire` is spilled into `out` first, in the same critical section:
    /// whatever was staged before this frame (its stream's HEADERS, a PING
    /// ACK, another stream's DATA) reaches `out` before it, and nothing can
    /// be staged between the spill and the write. `writeData` refuses
    /// (window, stream state) before writing anything, so a refusal after
    /// the spill has only moved bytes one buffer along, not reordered them.
    fn sendDataFrames(
        s: *Session,
        id: u31,
        bytes: []const u8,
        end_stream: bool,
    ) h2.Connection.WriteDataError!void {
        if (bytes.len < direct_data_min)
            return s.conn.sendData(&s.wire, id, bytes, end_stream);
        try s.spillWire();
        try s.conn.writeData(s.out, id, bytes, end_stream);
    }

    /// Flush staged wire bytes through the (timeout-guarded) socket writer.
    /// `out` is flushed even with nothing staged: `stageWire` spills without
    /// flushing, so bytes can sit in `out`'s buffer while `wire` is empty --
    /// and every caller of this function is about to block on (or hand the
    /// connection back to) a peer who may be waiting on exactly those bytes.
    /// On an empty buffer the flush is a no-op, not a syscall.
    /// With a dispatcher the caller's section is sent when it is over.
    fn flushWire(s: *Session) Writer.Error!void {
        if (s.gate.threaded) return s.stillWrites();
        try s.spillWire();
        try s.out.flush();
    }

    /// A handler asked for what it wrote to be sent now
    /// (`ResponseWriter.flush`), without a dispatcher.
    pub fn sendStaged(s: *Session) Writer.Error!void {
        return s.flushWire();
    }

    // ── with a dispatcher: staged under the gate, sent outside it ────────
    //
    // A send waits for as long as the peer takes nothing. If it did so with the
    // gate held, `pump` could not take what the peer sends meanwhile, and a peer
    // that writes before it reads would wait for a server that waits for it.
    // So whoever staged frames sends them on its way out of the gate, one task
    // at a time: it swaps `wire` for an empty list, and what the others stage
    // during the send is the next batch. `wire` is filled in the order of the
    // sections and emptied by one task, so the order on the wire is the one the
    // frames were made in, as HPACK and the stream states need it.

    /// How much of one response is staged when another task is sending, or
    /// lent when none is.
    const staged_data_max = 16 * 1024;
    const lent_data_max = 64 * 1024;

    /// Own frames of the connection's task that may wait for a sender (acks,
    /// credit, resets; `owner_staged`): beyond that it waits for it too. A peer
    /// gets there that asks and asks and reads nothing. What handlers staged does
    /// not count: each of them waits for its own.
    const owner_backlog_max = 64 * 1024;

    fn stillWrites(s: *Session) Writer.Error!void {
        if (s.broken) return error.WriteFailed;
    }

    /// `Gate.leave`: a task other than the connection's lets the gate go.
    fn leaveHandler(g: *Gate) void {
        const s: *Session = @alignCast(@fieldParentPtr("gate", g));
        // Credit that found no memory for its frame. Its client may wait for
        // just that, and the connection's task may be in its read by now, where
        // nothing but the client brings it back to `pump`. So every section of
        // a handler offers it again, and what that stages leaves with the rest.
        if (s.credit_lost and !s.broken) s.grantAgain();
        const owes = s.owes;
        s.owes = false;
        s.counted = s.wire.items.len;
        const busy = s.sending or s.waiting != 0;
        if (s.broken or (s.wire.items.len == 0 and s.lent.len == 0) or (busy and !owes)) {
            // Whoever sends or waits looks at `wire` again (`awaitStaged`).
            s.lent.len = 0;
            return g.release();
        }
        std.debug.assert(!busy or s.lent.len == 0);
        g.leaving += 1;
        s.awaitStaged();
        // That may have made room for a response left open. The hook is not called
        // on the stack of a handler, which may hold a lock.
        if (s.hasNews()) _ = s.callCarrier();
        g.leaving -= 1;
        // `waitIdle` waits for this, once the last handler has retired.
        if (g.leaving == 0 and g.inflight == 0 and g.gone.load(.acquire)) g.announce();
        g.release();
    }

    /// The connection's own task lets the gate go. It never waits for a sender:
    /// the peer is to be read. (Alone it sends its few octets itself.)
    fn unlockOwner(s: *Session) void {
        if (!s.gate.threaded) return;
        s.owes = false;
        s.owner_staged += s.wire.items.len -| s.counted;
        s.counted = s.wire.items.len;
        // (What tunnels staged is for their carrier, and may be much.)
        const busy = s.sending or s.waiting != 0 or s.carrier;
        if (!s.broken and (if (busy) s.owner_staged > owner_backlog_max else s.wire.items.len != 0)) s.awaitStaged();
        s.gate.release();
    }

    /// Until all that is staged now is sent, by this task or another. Lets the
    /// gate go meanwhile.
    ///
    /// The one way in to a send and to the wait for one, so the promise that
    /// `leaveHandler` and `unlockOwner` rely on when they leave frames behind is
    /// kept here: nobody goes while frames are staged and no other task is here to
    /// send them. A task that waits is one: it comes by this end as well.
    fn awaitStaged(s: *Session) void {
        const mine = s.taken;
        while (s.sent <= mine and !s.broken) {
            if (s.sending) s.awaitTurn() else s.sendBatch();
        }
        while (!s.sending and s.waiting == 0 and !s.broken and s.wire.items.len != 0) s.sendBatch();
    }

    fn awaitTurn(s: *Session) void {
        s.waiting += 1;
        defer s.waiting -= 1;
        if (s.gate.io) |io| return s.turned.waitUncancelable(io, &s.gate.io_mu);
        const seen = s.turns.load(.monotonic);
        s.gate.release();
        Gate.futexIo().futexWaitUncancelable(u32, &s.turns.raw, seen);
        s.gate.lock();
    }

    /// Take what is staged and send it, with the gate let go.
    fn sendBatch(s: *Session) void {
        const lent = s.lent;
        s.lent.len = 0;
        s.sending = true;
        s.taken += 1;
        s.owner_staged = 0;
        s.counted = 0;
        std.mem.swap(std.ArrayList(u8), &s.wire, &s.spare);
        s.gate.release();
        const sent = s.writeBatch(&lent);
        s.gate.lock();
        s.sending = false;
        s.sent = s.taken;
        s.spare.clearRetainingCapacity();
        if (s.wire.items.len == 0) {
            // Nobody staged meanwhile: one list is enough.
            if (s.wire.capacity == 0) std.mem.swap(std.ArrayList(u8), &s.wire, &s.spare) else s.spare.clearAndFree(s.gpa);
        }
        sent catch {
            // The rest of a frame may be missing on the wire: nothing can follow.
            s.broken = true;
            s.wire.clearRetainingCapacity();
            s.retireAll();
            s.gate.closing = true;
            s.wakeOwner();
        };
        if (s.waiting == 0) return;
        _ = s.turns.fetchAdd(1, .release);
        if (s.gate.io) |io| return s.turned.broadcast(io);
        Gate.futexIo().futexWake(u32, &s.turns.raw, std.math.maxInt(u32));
    }

    fn writeBatch(s: *Session, lent: *const h2.LentData) Writer.Error!void {
        try s.out.writeAll(s.spare.items);
        for (lent.frames[0..lent.len]) |*f| {
            try s.out.writeAll(&f.head);
            try s.out.writeAll(f.payload);
        }
        try s.out.flush();
    }

    // ── tunnels (`mux.LeftTunnel`) and responses (`Detached`) without a handler
    //
    // Their senders may not wait, so they do not write: a task of the
    // dispatcher does, one for the connection, for as long as there is
    // something to write, or to tell of a response left open.

    /// What may be staged for a connection when a tunnel or a response left open
    /// adds to it. Beyond it a send finds no room: the peer takes less than they
    /// bring. With nothing staged one send is taken whole, whatever its length.
    const left_backlog_max = 128 * 1024;

    /// `mux`: all of `bytes` as DATA of a tunnel, or nothing. **Caller holds the
    /// lock**, on any task.
    pub fn stageLeft(s: *Session, id: u31, bytes: []const u8) mux.LeftTunnel.SendError!void {
        if (s.broken) return error.Closed;
        const st = s.conn.stream(id) orelse return error.Closed;
        switch (st.state) {
            .open, .half_closed_remote => {},
            else => return error.Closed,
        }
        if (bytes.len == 0) return;
        const win = @min(s.conn.conn_send_window, st.send_window);
        if (win < bytes.len) return error.WouldBlock;
        if (s.wire.items.len != 0 and s.wire.items.len + bytes.len > left_backlog_max) return error.WouldBlock;
        // First, so that nothing is taken that nobody would send.
        if (!s.callCarrier()) return error.WouldBlock;
        const before = s.wire.items.len;
        s.conn.sendData(&s.wire, id, bytes, false) catch |err| return switch (err) {
            error.OutOfMemory, error.WindowExhausted => error.WouldBlock,
            else => error.Closed,
        };
        // Said in `on_data` it is none of what the connection's own task may owe
        // (`owner_staged`), or a client that does not read would not be read.
        s.counted += s.wire.items.len - before;
        s.countSent(bytes.len);
    }

    /// `mux`: a task that staged for a tunnel or a response left open lets the gate
    /// go. It never waits, and calls no hook.
    pub fn unlockLeft(s: *Session) void {
        s.owes = false;
        s.counted = s.wire.items.len;
        // The end of a tunnel is staged without asking. Without a carrier (the
        // dispatcher is full) it leaves with what the connection sends next.
        if ((s.wire.items.len != 0 and !s.broken) or s.hasNews()) _ = s.callCarrier();
        s.gate.release();
    }

    /// A task that sends what is staged, unless one is there. False: the
    /// dispatcher has none. **Caller holds the lock.**
    fn callCarrier(s: *Session) bool {
        if (s.carrier) return true;
        const d = s.opts.dispatcher orelse return false;
        s.carrier = true;
        s.gate.leaving += 1; // the session has to outlive it
        // `spawn` may run other tasks of this thread before it returns, and this one
        // may go on on another thread: none of them is in `on_data` meanwhile.
        const inside = s.gate.inOnData();
        if (inside) s.gate.hooked.store(0, .monotonic);
        defer if (inside) s.gate.hooked.store(std.Thread.getCurrentId(), .monotonic);
        if (d.spawn(d.ctx, .{ .func = carryLeft, .ctx = s })) return true;
        s.gate.leaving -= 1;
        s.carrier = false;
        return false;
    }

    fn carryLeft(ctx: *anyopaque) void {
        const s: *Session = @ptrCast(@alignCast(ctx));
        s.gate.lock();
        // In turns with handlers that send: one that waits lets the other go
        // (`awaitStaged`), so nobody is kept by what others stage.
        // And in turns with what is to be told: once around after each batch, so
        // neither pushes nor events that never end keep the other back.
        while (true) {
            const more = s.wire.items.len != 0 and !s.broken;
            if (more) if (s.sending) s.awaitTurn() else s.sendBatch();
            if (!more and !s.hasNews()) break;
            for (0..s.detached.items.len) |_| if (s.hasNews()) s.tellNext() else break;
        }
        s.carrier = false;
        s.gate.leaving -= 1;
        if (s.opts.dispatcher) |d| if (d.finished) |finished| finished(d.ctx);
        if (s.gate.leaving == 0 and s.gate.inflight == 0 and s.gate.gone.load(.acquire)) s.gate.announce();
        s.gate.release();
    }

    // ── responses left open beside other tasks (`Options.on_detached`) ───
    //
    // What is to be told is read from the records, under the gate, and never
    // noted anywhere else: whoever changes one looks with `hasNews` on his way out
    // and tells it, or calls the carrier. While another task is telling he need
    // not: that one looks again before it stops. (The connection's own task looks
    // after each batch of the peer's. Its sends make no room: there is a lack of it
    // only while another task sends, and that one looks.)

    fn openResponseWide(s: *Session, id: u62) ?*OpenResponse {
        return s.openResponse(std.math.cast(u31, id) orelse return null);
    }

    /// How many octets a push for `open` may have now. **Caller holds the lock.**
    fn pushRoom(s: *const Session, open: *const OpenResponse) usize {
        const kept = if (s.offered) |id| id != open.id else s.keptFor(open, s.sending);
        return if (kept) 0 else @min(s.windowFor(open), s.backlogRoom());
    }

    fn windowFor(s: *const Session, open: *const OpenResponse) usize {
        const st = s.conn.stream(open.id) orelse return 0;
        return @intCast(@max(0, @min(s.conn.conn_send_window, st.send_window)));
    }

    fn backlogRoom(s: *const Session) usize {
        const staged = s.wire.items.len;
        return if (staged == 0) std.math.maxInt(usize) else left_backlog_max -| staged;
    }

    /// A response other than `but` waits for nothing but that less is staged. Then
    /// nobody adds to it by a push, or many short ones would keep a long one out for
    /// ever. `sending`: also for one that would fit this moment, since what is staged
    /// while a batch is on its way would be there again when the sender looks.
    /// (One that is over has no stream any more, so no window.) **Caller holds the
    /// lock.**
    fn keptFor(s: *const Session, but: ?*const OpenResponse, sending: bool) bool {
        const room = s.backlogRoom();
        for (s.detached.items) |*open| {
            if (open.wanted == 0 or open == but) continue;
            if ((sending or open.wanted > room) and open.wanted <= s.windowFor(open)) return true;
        }
        return false;
    }

    /// The longest push for `open` that may yet find room: the window every stream
    /// and connection begins with (§6.9.2), or what the client gave beyond it at some
    /// time so far. **Caller holds the lock.**
    fn mostEver(s: *Session, open: *OpenResponse) usize {
        if (s.conn.stream(open.id)) |st| open.most = @max(open.most, st.send_window);
        return @intCast(@min(@max(open.most, s.conn.remote_settings.initial_window_size), s.most_conn));
    }

    /// It takes nothing more. `gone` is to be told. **Caller holds the lock.**
    fn retireOpen(s: *Session, open: *OpenResponse) void {
        open.over = true;
        open.incomplete = false;
        s.detached_over += 1;
    }

    fn retireAll(s: *Session) void {
        for (s.detached.items) |*open| if (!open.over) s.retireOpen(open);
    }

    /// The record with something to tell, by its place. **Caller holds the lock.**
    fn newsAt(s: *const Session) ?usize {
        const n = s.detached.items.len;
        if (n == 0) return null;
        // One that waits for less to be staged comes before those that fit beside it.
        const room = if (s.keptFor(null, false)) 0 else s.backlogRoom();
        for (0..n) |k| {
            const i = (s.tell_from + k) % n;
            const open = &s.detached.items[i];
            if (!open.told_open or open.over) return i;
            if (open.wanted != 0 and open.wanted <= room and open.wanted <= s.windowFor(open)) return i;
        }
        return null;
    }

    fn hasNews(s: *const Session) bool {
        return s.gate.threaded and !s.telling and s.newsAt() != null;
    }

    /// One call of the hook. **Caller holds the lock**, which is let go meanwhile,
    /// has asked `hasNews`, and is counted in `Gate.inflight` or `leaving`, or is
    /// the connection's own task: the session outlives the call.
    fn tellNext(s: *Session) void {
        const i = s.newsAt() orelse return;
        const open = &s.detached.items[i];
        const id = open.id;
        s.tell_from = i;
        const event: DetachedEvent = event: {
            if (!open.told_open) {
                open.told_open = true;
                break :event .{ .open = id };
            }
            if (open.over) {
                _ = s.detached.swapRemove(i);
                s.detached_over -= 1;
                break :event .{ .gone = id };
            }
            open.wanted = 0;
            s.tell_from = i + 1; // the others first, before it is its turn again
            s.offered = id;
            break :event .{ .room = id };
        };
        s.telling = true;
        s.gate.release();
        s.opts.on_detached.?(s.opts.on_detached_ctx, .{ .ptr = s, .vtable = &h2_detached_beside.vtable }, event);
        s.gate.lock();
        s.telling = false;
        s.offered = null;
    }

    /// `mux`, and the connection's own task: all there is to tell. **Caller holds
    /// the lock**, which is let go around each call.
    pub fn tellDetached(s: *Session) void {
        while (s.hasNews()) s.tellNext();
    }

    /// The connection ends. Nothing is pushed any more, no response stays open
    /// any more, and each is told `gone`: by this task, or by the one that is
    /// telling already, for which `drain` waits.
    fn loseDetached(s: *Session) void {
        s.gate.lock();
        defer s.gate.release();
        s.gate.gone.store(true, .release);
        s.retireAll();
        s.tellDetached();
    }

    /// `sendData` with a dispatcher: a part of `bytes`, `end` with its last
    /// octet. The caller lets the gate go next.
    fn lendData(s: *Session, id: u31, bytes: []const u8, end: bool) h2.Connection.WriteDataError!usize {
        try s.stillWrites();
        s.owes = true;
        const alone = !s.sending and s.waiting == 0;
        const max: usize = if (!alone) staged_data_max else @min(lent_data_max, s.lent.frames.len * @as(usize, @max(1, s.conn.remote_settings.max_frame_size)));
        const n = @min(bytes.len, max);
        if (alone and n >= direct_data_min) {
            try s.conn.lendData(&s.lent, id, bytes[0..n], end and n == bytes.len);
        } else try s.conn.sendData(&s.wire, id, bytes[0..n], end and n == bytes.len);
        return n;
    }

    /// Block for at least one byte, feed everything buffered to the h2
    /// state machine, dispatch events and flush auto-replies (SETTINGS/PING
    /// ACKs, WINDOW_UPDATEs). Stream-scoped violations answer RST_STREAM
    /// and processing continues (§5.4.2); connection-scoped ones answer
    /// GOAWAY with the layer's code and close (§5.4.1).
    /// Threaded: called **only** by the connection task (a worker waits in
    /// `waitForPeer` instead), and the blocking read deliberately happens
    /// with `mu` released — that is what keeps PING/SETTINGS/WINDOW_UPDATE
    /// flowing while handlers run.
    pub fn pump(s: *Session) error{Closed}!void {
        if (s.ended) return error.Closed;
        // Anything `stageWire` left staged goes out BEFORE the blocking read.
        // This is the half that makes staging safe: the peer never waits on
        // bytes that are sitting in `wire` while we wait on the peer.
        {
            s.gate.lock();
            defer s.unlockOwner();
            if (s.credit_lost) s.grantAgain();
            s.flushWire() catch return error.Closed;
            s.startClocks();
        }
        _ = s.in.peekGreedy(1) catch return error.Closed; // EOF/timeout/reset
        // The first of these, so the last to run: behind the unlock.
        defer if (s.faults_len != 0) s.tellFaults();
        s.gate.lock();
        defer s.unlockOwner();
        // Runs before the unlock: whatever this batch carried (credit, DATA,
        // a reset) is visible to a woken worker the moment it holds the lock.
        defer s.gate.announce();
        s.stopClocks();
        s.taking = true;
        defer {
            s.taking = false;
            s.most_conn = @max(s.most_conn, s.conn.conn_send_window);
        }
        if (s.opts.waits) |w| w.heard.store(w.heard.raw +% 1, .monotonic);
        const bytes = s.in.buffered();
        var chunk: []const u8 = bytes;
        s.in.toss(bytes.len);
        while (true) {
            const res = s.conn.recv(chunk, &s.wire, &s.events);
            chunk = ""; // continuation rounds only drain the internal buffer
            s.processEvents();
            s.countPartial();
            s.clocks();
            // Before the handler of a stream that just arrived runs: with no
            // dispatcher it runs on this task, and the loop's own publish is
            // behind it.
            s.publishIdle();
            // The octets of whatever was given up in this batch, by the peer or by
            // us, are room again (`aboveUnread`).
            _ = s.offerConn();
            // (An error says a GOAWAY of its own, and a damaged stream leaves
            // another round of this loop.)
            if (res) |_| {
                _ = s.takeNoMore();
            } else |_| {}
            s.flushWire() catch return error.Closed;
            if (res) |_| {
                // Every stream stands while a header block is open (§4.3),
                // so one that takes too long ends the connection, not a stream.
                if (s.headIsLate()) {
                    s.ended = true;
                    s.note(.timed_out, error.HeadTimeout);
                    if (s.opts.control) |c| c.head_late = true;
                    s.conn.sendGoaway(&s.wire, .enhance_your_calm, "") catch {};
                    // The last word: a server that began to drain while this
                    // read waited adds no GOAWAY of its own after it.
                    s.local_goaway = true;
                    s.flushWire() catch {};
                    return error.Closed;
                }
                // A peer that read our GOAWAY opens nothing more. What it had
                // on its way by then is about what it may have open at once,
                // some times that for one that cancels its requests and opens
                // others before it reads. Far more above the GOAWAY's last
                // stream is a peer that goes on, for as long as a handler or
                // a tunnel keeps the connection.
                if (s.refused_after_goaway > s.opts.limits.max_concurrent_streams *| 10) {
                    s.ended = true;
                    s.note(.connection_violated, error.EnhanceYourCalm);
                    s.conn.sendGoaway(&s.wire, .enhance_your_calm, "") catch {};
                    s.local_goaway = true; // the last word, as above
                    s.flushWire() catch {};
                    return error.Closed;
                }
                return;
            } else |err| {
                if (s.conn.recoverStreamError()) |v| {
                    if (core.refused(s, v.stream_id)) s.note(.stream_violated, err);
                    h2.encodeRstStream(s.gpa, &s.wire, v.stream_id, v.code) catch
                        return error.Closed;
                    core.dropJob(s, v.stream_id);
                    s.detachedReset(v.stream_id);
                    s.flushWire() catch return error.Closed;
                    continue; // drain frames buffered behind the bad one
                }
                s.ended = true;
                if (s.conn.violation) |v| {
                    s.note(.connection_violated, err);
                    s.conn.sendGoaway(&s.wire, v.code, "") catch {};
                    s.flushWire() catch {};
                }
                return error.Closed; // connection error (or OOM): done
            }
        }
    }

    fn processEvents(s: *Session) void {
        for (s.events.items) |*ev| switch (ev.*) {
            .headers => |*hd| s.onHeaders(hd),
            .data => |d| s.onData(d),
            .stream_reset => |r| {
                core.dropJob(s, r.stream_id);
                s.detachedReset(r.stream_id);
            },
            .goaway => s.peer_goaway = true,
            .priority_update => |p| if (s.jobs.getPtr(p.stream_id)) |job| s.setPriority(job, p.priority),
            // SETTINGS/PING are acknowledged by the layer; WINDOW_UPDATE
            // already raised the send windows; PRIORITY is advisory.
            else => {},
        };
        s.events.clearRetainingCapacity();
        s.checkCredit();
    }

    fn onHeaders(s: *Session, hd: *@FieldType(h2.Event, "headers")) void {
        if (s.jobs.getPtr(hd.stream_id)) |job| {
            // A second HEADERS on a live stream is the request trailer
            // section (§8.1); END_STREAM completes the request either way.
            if (!core.takeTrailers(s, job, &hd.headers)) return s.malformed(hd.stream_id, error.MalformedTrailers);
            if (hd.end_stream and !core.takeEnd(job)) s.malformed(hd.stream_id, error.BodyLengthMismatch);
            return;
        }
        if (s.openResponse(hd.stream_id)) |open| {
            // Trailers nobody waits for any more, but the request has to be
            // well-formed to its end.
            const ok = mux.trailerBlockIsValid(hd.headers);
            hd.headers.deinit(s.gpa);
            if (!ok) s.resetOpen(open, error.MalformedTrailers) else if (hd.end_stream) _ = s.restCounted(open, 0, true);
            return;
        }
        // After our GOAWAY, a stream above its last-stream-id is one we said
        // we would not process (§6.8): refused (retryable elsewhere), so a
        // peer cannot keep a draining connection open with new streams.
        if (s.conn.goaway_sent) |last| if (hd.stream_id > last) {
            hd.headers.deinit(s.gpa);
            s.conn.sendRstStream(&s.wire, hd.stream_id, .refused_stream) catch {};
            s.refused_after_goaway +|= 1;
            return;
        };
        // Enforce our advertised SETTINGS_MAX_CONCURRENT_STREAMS (§5.1.2):
        // excess streams are refused — REFUSED_STREAM is safely retryable
        // (§8.7) — and the connection keeps serving the admitted ones. This
        // also caps in-flight request state (the jobs map): a peer cannot
        // force unbounded buffered streams awaiting the handler.
        // (Beside a dispatcher a response left open is one of them. Without one it
        // never counted.) One that is over is no stream of the client's any more, and
        // counts only where more than the limit wait for their `gone`: the client is
        // faster than the hook then, and their records would pile up.
        const most = s.opts.limits.max_concurrent_streams;
        const left_open = if (s.gate.threaded) s.openCount() + (s.detached_over -| most) else 0;
        if (s.jobs.count() + left_open >= most) {
            // F11: try to evict an idle, no-progress job to make room before
            // refusing the new stream outright (opt-in, see the field doc).
            if (!s.opts.limits.evict_idle_streams_on_capacity or !s.evictIdleJob()) {
                hd.headers.deinit(s.gpa);
                s.conn.sendRstStream(&s.wire, hd.stream_id, .refused_stream) catch {};
                return;
            }
        }
        core.admit(s, hd.stream_id, hd.headers, .{
            .complete = hd.end_stream,
            .early_data = Server.StreamOptions.Early.now(s.opts.early),
        }) catch {
            // Overloaded: shed the stream, keep the connection (same
            // policy as the h1 loop's allocation failures).
            hd.headers.deinit(s.gpa);
            s.conn.sendRstStream(&s.wire, hd.stream_id, .refused_stream) catch {};
            return;
        };
        if (!s.opts.priorities) return;
        const job = s.jobs.getPtr(hd.stream_id).?;
        job.turn = hd.stream_id;
        // The frame wins over the field, whichever came first (RFC 9218 §7).
        if (s.conn.takePriority(hd.stream_id) orelse fieldPriority(job.headers.fields)) |p| s.setPriority(job, p);
    }

    fn fieldPriority(fields: []const hpack.Field) ?rfc9218.Priority {
        var found: ?rfc9218.Priority = null;
        for (fields) |f| if (std.mem.eql(u8, f.name, "priority")) {
            // Two lines are one list (RFC 9110 §5.3), in which the last word counts.
            if (rfc9218.parse(f.value)) |p| found = p;
        };
        return found;
    }

    fn setPriority(s: *Session, job: *Job, p: rfc9218.Priority) void {
        s.gate.ordered = true;
        job.priority = p;
        job.turn = job.id;
        if (!p.incremental) return;
        s.gate.turns += 1;
        job.turn = s.gate.turns;
    }

    /// `mux`: whether the peer has room for DATA of `id` alone.
    pub fn hasCredit(s: *const Session, id: u31) bool {
        const st = s.conn.streams.getPtr(id) orelse return false;
        return st.send_window > 0 and (st.state == .open or st.state == .half_closed_remote);
    }

    /// ## Where the receive windows are replenished
    ///
    /// **The connection's: on arrival**, whoever the octets are for and
    /// whatever becomes of them. It is shared, and the octets of a request that
    /// waits for a handler must not keep those of a running one out: the handler
    /// would wait for octets that cannot come, and the request for a handler that
    /// does not get free. (Before 2026-12-25 it was given back as handlers read,
    /// and 32 uploads over one connection without a dispatcher stood still until
    /// `Limits.unread_timeout`.) The stream's window holds the peer back
    /// already, so nothing is lost by it but the smaller sum: all streams of the
    /// connection may be full at once (`Limits.max_unread` for less). grpc-go,
    /// h2o and nginx do the same; Go's `x/net/http2` and hyper wait for the
    /// reader, and have a goroutine or a task for each request.
    ///
    /// **A stream's: two answers.**
    ///
    /// One principle: **credit goes back when the octet stops constraining
    /// us**. What that means depends on which surface the stream is on, and
    /// the two answers are not a drift — either one applied to the other
    /// surface is a bug.
    ///
    /// *Buffered* (the default): the handler cannot start until END_STREAM,
    /// so nobody can consume an octet before the last one arrives. Waiting
    /// for consumption would deadlock every upload larger than the 64 KiB
    /// initial window — we would be withholding the credit the peer needs
    /// to send the END_STREAM we are waiting for. The credit is therefore
    /// returned on ARRIVAL, which is honest here precisely because a
    /// separate, explicit bound already governs the memory: `max_body_bytes`
    /// (over it → 413), not the window.
    ///
    /// *Streaming* (`Options.stream_request`): the handler is already
    /// running and reading, so there is no such deadlock — and there is
    /// also no `max_body_bytes`-shaped memory bound, because the whole point
    /// is not to hold the body. The window becomes the bound, so credit is
    /// owed on CONSUMPTION (`credit`, called by `mux` as the handler reads). This is
    /// the identical conclusion `h2_client.readBody` argues at length and
    /// for the identical reason: an octet sitting unread in our buffer is
    /// still occupying us, and re-advertising it on arrival makes the buffer
    /// rather than the window the only limit. Unread octets therefore cannot
    /// exceed the advertised window — 64 KiB per stream by default — no
    /// matter how slowly the handler reads.
    ///
    /// The stream-level grant is skipped once the stream has ended, where more
    /// credit would be dead weight.
    fn onData(s: *Session, d: @FieldType(h2.Event, "data")) void {
        const job = s.jobs.getPtr(d.stream_id) orelse {
            // Not ours to hold — a stream we reset, refused or already
            // finished. §6.9.1: account for it now or the shared window
            // shrinks by that much for the rest of the connection. `pump`
            // flushes what this stages.
            s.dropRest(d);
            s.conn_unsent += d.data.len;
            _ = s.offerConn();
            return;
        };
        s.countBody(job, d.data.len - job.begun);
        job.begun = 0;
        s.conn_unsent += d.data.len;
        job.owed += d.data.len;
        const whole = core.takeBody(s, job, d.data) and (!d.end_stream or core.takeEnd(job));
        if (!whole) return s.malformed(d.stream_id, error.BodyLengthMismatch);
        // Streaming is consumption-driven: `StreamBody` returns the stream's
        // credit when the handler actually takes the octets. Buffered is
        // arrival-driven (see above). Padding octets are the layer's own business.
        if (!job.streaming) s.credit(d.stream_id, d.data.len) else _ = s.offerConn();
    }

    fn countBody(s: *Session, job: *Job, n: usize) void {
        job.arrived += n;
        if (s.opts.waits) |w| w.received.store(w.received.raw +% n, .monotonic);
    }

    /// What is here of a DATA frame that is not whole: a large one of a slow
    /// client takes longer than any clock. Its stream keeps the number: the codec
    /// shows nothing of the frame's end once we have reset that stream, and the
    /// next frame is another's.
    fn countPartial(s: *Session) void {
        const d = s.conn.dataBegun() orelse return;
        const job = s.jobs.getPtr(d.stream_id) orelse return;
        s.countBody(job, d.octets - job.begun);
        job.begun = d.octets;
    }

    /// The request breaks the rules after its head: a stream error (§8.1.1). A
    /// handler at the body sees its read fail, never an end the request did not
    /// have.
    fn malformed(s: *Session, id: u31, why: Server.RefusedError) void {
        if (core.refused(s, id)) s.note(.request_refused, why);
        _ = s.abort(id, .malformed);
        core.dropJob(s, id);
    }

    fn openResponse(s: *Session, id: u31) ?*OpenResponse {
        for (s.detached.items) |*open| if (open.id == id and !open.over) return open;
        return null;
    }

    /// Octets of a request whose response was left open: nobody reads them, and
    /// the stream's window is given back up to the body cap. (RST_STREAM, the
    /// only way to say that no more is wanted, ends the response as well.)
    fn dropRest(s: *Session, d: @FieldType(h2.Event, "data")) void {
        const open = s.openResponse(d.stream_id) orelse return;
        if (!s.restCounted(open, d.data.len, d.end_stream)) return;
        const n = @min(d.data.len, open.allowed);
        open.allowed -= n;
        open.unsent += n;
        if (open.incomplete) _ = s.grantRest(open);
    }

    /// Holds what still comes to the declared length, as `mux` does while a
    /// handler reads (§8.1.1). False: the stream was reset for it, `open` is gone.
    fn restCounted(s: *Session, open: *OpenResponse, n: usize, end: bool) bool {
        if (end) open.incomplete = false;
        const left = open.remaining orelse return true;
        if (n > left or (end and n != left)) {
            s.resetOpen(open, error.BodyLengthMismatch);
            return false;
        }
        open.remaining = left - n;
        return true;
    }

    /// The request of a response left open is malformed. `open` is gone.
    fn resetOpen(s: *Session, open: *OpenResponse, why: Server.RefusedError) void {
        const id = open.id;
        s.note(.request_refused, why);
        s.conn.sendRstStream(&s.wire, id, .protocol_error) catch {};
        s.detachedReset(id);
    }

    fn grantRest(s: *Session, open: *OpenResponse) bool {
        const avail: i64 = if (s.conn.stream(open.id)) |st| st.recv_window else 0;
        if (!shouldSendCredit(open.unsent, s.conn.local_settings.initial_window_size, avail)) return false;
        const given = s.grant(open.id, open.unsent);
        open.unsent -= given;
        return given != 0;
    }

    /// The handler took `n` octets of `id`: the stream's window gets them back,
    /// while the stream can still receive. The single place `Job.owed` shrinks.
    /// Coalesced (`shouldSendCredit`): returned credit is not sent until it is
    /// worth a frame.
    pub fn credit(s: *Session, id: u31, n: usize) void {
        const job = s.jobs.getPtr(id) orelse return;
        const take = @min(n, job.owed);
        if (take == 0) return;
        job.owed -= take;
        var staged = s.offerConn();
        if (!job.complete and !job.rst) {
            job.unsent += take;
            staged = s.offerStream(id, job) or staged;
        }
        // Unsent stream credit of a stream that ended is dropped with it:
        // the peer can never send on it again (§6.9 "dead weight").
        if (staged) s.stageWire() catch {};
    }

    /// Stage what the window of `id` is owed back, if it is worth a frame by
    /// now. Returns whether one was staged.
    fn offerStream(s: *Session, id: u31, job: *Job) bool {
        const avail: i64 = if (s.conn.stream(id)) |st| st.recv_window else 0;
        if (!shouldSendCredit(job.unsent, s.conn.local_settings.initial_window_size, avail)) return false;
        const given = s.grant(id, job.unsent);
        job.unsent -= given;
        return given != 0;
    }

    /// Stage what the connection's window is owed back, if it is worth a frame
    /// by now. Returns whether one was staged.
    fn offerConn(s: *Session) bool {
        const n = s.conn_unsent -| s.aboveUnread();
        if (!shouldSendCredit(n, h2.default_initial_window_size, s.conn.conn_recv_window)) return false;
        const given = s.grant(0, n);
        if (given == 0) return false;
        s.conn_unsent -= given;
        s.opened +%= 1;
        return true;
    }

    /// Credit that found no memory for its frame, once more: the connection's,
    /// that of every request that can still receive, and that of responses left
    /// open. Called where the connection would otherwise stand until a clock:
    /// before its task waits for the client (`pump`), and with a dispatcher at
    /// the end of every section of a handler (`leaveHandler`), which is also
    /// what sends it. **Caller holds the lock.**
    fn grantAgain(s: *Session) void {
        s.credit_lost = false;
        var staged = s.offerConn();
        for (s.jobs.keys(), s.jobs.values()) |id, *job| {
            if (job.unsent == 0 or job.complete or job.rst) continue;
            staged = s.offerStream(id, job) or staged;
        }
        for (s.detached.items) |*open| {
            if (open.unsent != 0 and open.incomplete) staged = s.grantRest(open) or staged;
        }
        if (staged) s.stageWire() catch {};
    }

    /// How many of the octets nobody has taken are more than `Limits.max_unread`.
    /// Summed anew, as `mux` sums the collected bodies: it cannot drift.
    ///
    /// Those of a request that was given up (`Job.rst`: its client reset it, it is
    /// malformed, or a clock ran out) do not count. Its handler may never take
    /// them, and nothing here could end that: no clock runs for it. There are no
    /// more of these than handlers.
    fn aboveUnread(s: *const Session) usize {
        const most = s.opts.limits.max_unread orelse return 0;
        var n: usize = 0;
        for (s.jobs.values()) |*job| if (!job.tunnel and !job.rst) {
            n += job.owed;
        };
        return n -| most;
    }

    /// Test builds only: every octet that came is given back, or will be, once.
    fn checkCredit(s: *const Session) void {
        if (!builtin.is_test) return;
        const owed: i64 = @intCast(s.conn_unsent + s.conn.conn_pad_owed);
        if (s.conn.conn_recv_window + owed != h2.default_initial_window_size)
            std.debug.panic("the connection's window is {d}, {d} octets are owed to it", .{ s.conn.conn_recv_window, owed });
    }

    const shouldSendCredit = h2.shouldSendCredit;

    /// Stage WINDOW_UPDATE(s) worth `n` octets for `id` (0 = connection), and
    /// say how many of them are given. Split so a single grant larger than
    /// 2^31-1 cannot be mis-encoded.
    ///
    /// Fewer than `n` only when a frame found no memory: nothing was counted
    /// for it (`h2.Connection.sendWindowUpdate`), the caller keeps the rest as
    /// owed, and `credit_lost` has it offered again. A window that cannot take
    /// the credit, or a stream that never was, is not owed anything: given.
    fn grant(s: *Session, id: u31, n: usize) usize {
        var left = n;
        while (left != 0) {
            const inc: u31 = @intCast(@min(left, @as(usize, h2.max_window_size)));
            s.conn.sendWindowUpdate(&s.wire, id, inc) catch |err| switch (err) {
                error.OutOfMemory => {
                    s.credit_lost = true;
                    return n - left;
                },
                else => return n,
            };
            left -= inc;
        }
        return n;
    }

    /// A detached stream was reset, by the peer or for an error of the peer's:
    /// retire it and queue the id
    /// for the embedder (`Detached.takeClosed`). No-op for everything else.
    fn detachedReset(s: *Session, id: u31) void {
        if (s.gate.threaded) return if (s.openResponse(id)) |open| s.retireOpen(open);
        for (s.detached.items, 0..) |open, i| {
            if (open.id != id) continue;
            _ = s.detached.swapRemove(i);
            // Report best-effort: if the append fails the embedder still
            // finds out at its next push (`error.StreamGone`).
            s.detached_closed.append(s.gpa, id) catch {};
            return;
        }
    }

    /// The record of a request is thrown away with octets nobody read. Its
    /// stream needs no window any more, and the connection has had them back,
    /// but for what `Limits.max_unread` kept.
    pub fn released(s: *Session, _: usize) void {
        // The guard is load-bearing, not tidiness. This flushed
        // unconditionally, and retiring a job is the last thing that
        // happens to every response — so a GET, which owes nothing and
        // stages nothing here, still had its response written out on its
        // own. It was 400 of the 416 socket writes on a 400-request run,
        // i.e. the entire reason responses never coalesced with each
        // other. With nothing owed there is nothing to say, and what IS
        // owed can travel with the rest: `pump` flushes before it blocks.
        if (s.offerConn()) s.stageWire() catch {};
    }

    /// F11 (the 2026-09-01 A1 audit, opt-in via
    /// `Limits.evict_idle_streams_on_capacity`): find the OLDEST job that
    /// has made no progress at all — no body bytes received, handler never
    /// dispatched, not yet complete — and evict it: RST_STREAM
    /// (REFUSED_STREAM), safe to retry because nothing was processed
    /// (§8.7), then `removeJob` to free the slot and return its receive
    /// window credit. `s.jobs` is an `AutoArrayHashMapUnmanaged`, so
    /// `.keys()` is admission order: the first match is the longest-parked
    /// one. Returns whether a slot was freed.
    fn evictIdleJob(s: *Session) bool {
        for (s.jobs.keys()) |id| {
            const job = s.jobs.getPtr(id).?;
            if (job.dispatched or job.complete or job.body.items.len != 0) continue;
            s.conn.sendRstStream(&s.wire, id, .refused_stream) catch {};
            core.removeJob(s, id);
            return true;
        }
        return false;
    }

    /// What time brings about (`Limits.body_timeout`, `unread_timeout`), after
    /// each batch of the peer's. **Caller holds the lock.**
    fn clocks(s: *Session) void {
        var now: ?u64 = null;
        var i: usize = 0;
        s.collecting = 0;
        defer for (s.jobs.values()) |*job| {
            if (s.opts.waits == null) break;
            s.collecting += @intFromBool(!job.streaming and !job.complete and !job.over_cap and !job.rst and !job.bodyUntimed());
        };
        while (i < s.jobs.count()) {
            const job = &s.jobs.values()[i];
            if (!s.bodyIsLate(job)) {
                const clock = s.clockOf(job) orelse {
                    job.since = null;
                    i += 1;
                    continue;
                };
                const t = now orelse s.awake();
                now = t;
                if (job.since == null or job.mark != clock.mark) {
                    job.since = t;
                    job.mark = clock.mark;
                }
                if (t - job.since.? < clock.limit) {
                    i += 1;
                    continue;
                }
            }
            // Either way this one has no clock any more, or is gone: `i` stays.
            const id: u31 = @intCast(job.id);
            if (job.streaming and !job.dispatched) {
                s.refuse(id); // no handler has seen it: it may be sent again
                continue;
            }
            _ = s.abort(id, .canceled);
            core.dropJob(s, id);
            // The handler may stay stuck elsewhere. The others get the window before
            // the next one is judged by it (`aboveUnread`).
            _ = s.offerConn();
        }
    }

    fn awake(s: *const Session) u64 {
        const own = if (builtin.is_test) test_clock orelse Gate.futexIo() else Gate.futexIo();
        return @intCast(std.Io.Clock.awake.now(s.gate.io orelse own).nanoseconds);
    }

    /// Somebody waits for octets of this body and the peer can send them.
    fn bodyIsDue(s: *Session, job: *const Job) bool {
        const l = s.bodyLimits(job);
        if (l.timeout == 0 or job.complete or job.over_cap or job.rst or job.tunnel) return false;
        if (job.streaming and (l.rate == 0 or !job.reads)) return false;
        const st = s.conn.stream(@intCast(job.id)) orelse return false;
        return st.recv_window > 0 and s.conn.conn_recv_window > 0;
    }

    /// The clocks of `Limits.body_timeout` run while the connection is read, and
    /// for no longer: `pump` around its wait. **Caller holds the lock.** The time
    /// is asked for only when a body is due.
    fn startClocks(s: *Session) void {
        s.reading = true;
        s.publishIdle();
        var now: ?u64 = null;
        for (s.jobs.values()) |*job| {
            // It runs already after a read that failed: nobody stopped it.
            if (job.runs != null or !s.bodyIsDue(job)) continue;
            if (now == null) now = s.awake();
            job.runs = now;
        }
        // (A read that failed is not counted: no other follows it on a real
        // transport.)
        if (s.opts.limits.head_timeout != 0 and s.conn.blockBegun()) {
            if (now == null) now = s.awake();
            s.head_runs = now;
        }
    }

    fn stopClocks(s: *Session) void {
        s.reading = false;
        var now: ?u64 = null;
        for (s.jobs.values()) |*job| {
            const from = job.runs orelse continue;
            if (now == null) now = s.awake();
            job.waited +|= now.? -| from;
            job.runs = null;
        }
        if (s.head_runs) |from| {
            if (now == null) now = s.awake();
            s.head_waited +|= now.? -| from;
            s.head_runs = null;
        }
    }

    /// Whether reads have waited `Limits.head_timeout` for the end of the header
    /// block that is open. One that ended, or none, starts the count again.
    /// **Caller holds the lock.**
    fn headIsLate(s: *Session) bool {
        if (s.head_mark != s.conn.blocks or !s.conn.blockBegun()) {
            s.head_mark = s.conn.blocks;
            s.head_waited = 0;
            return false;
        }
        const limit = s.opts.limits.head_timeout;
        return limit != 0 and s.head_waited >= limit;
    }

    /// Whether this body's window is over and too little of it came
    /// (`Limits.body_rate`). One that brought enough gets the next window.
    fn bodyIsLate(s: *const Session, job: *Job) bool {
        const l = s.bodyLimits(job);
        if (l.timeout == 0 or job.complete or job.over_cap or job.rst or job.tunnel) return false;
        const came = job.arrived - job.base;
        const over = job.waited >= l.timeout;
        if (over) {
            const least = @as(u128, l.rate) * l.timeout / std.time.ns_per_s;
            if (came < @max(1, least)) return true;
        }
        // Without a rate every octet begins the window again.
        if (over or (l.rate == 0 and came != 0)) {
            job.waited = 0;
            job.base = job.arrived;
        }
        return false;
    }

    const Clock = struct { limit: u64, mark: u32 };

    /// The clock of `unread_timeout` for `job`, if it is under it: how long it may
    /// run, and a number that is another one as soon as it starts again.
    fn clockOf(s: *const Session, job: *const Job) ?Clock {
        const l = &s.opts.limits;
        if (job.rst) return null;
        // Of a collected body nothing is owed (`onData`), and a tunnel holds up
        // nobody (`aboveUnread`).
        if (job.owed == 0 or job.tunnel or s.conn.conn_recv_window > 0 or l.unread_timeout == 0) return null;
        return .{ .limit = l.unread_timeout, .mark = s.opened +% @intFromBool(job.dispatched) };
    }

    // ── the response side: one engine, streaming ────────────────────────────────

    // ── the request side: the incremental body ──────────────────────────────────

    // ── the seam: what HTTP/2 does for the code above ────────────────────
    //
    // Everything the request and response code asks of the framing. Each is
    // called with the lock held; none waits for the peer.

    /// A head or a trailer section.
    pub fn sendFields(s: *Session, id: u31, fields: []const hpack.Field, end_stream: bool) Sent {
        s.owes = true;
        s.conn.sendHeaders(&s.wire, id, fields, end_stream) catch |err| switch (err) {
            error.OutOfMemory => return .closed,
            else => return .gone, // stream reset by the peer meanwhile
        };
        s.stageWire() catch return .closed;
        return .ok;
    }

    /// An interim head. The handler goes on working behind it, on this very task
    /// without a dispatcher, so it does not wait for company.
    pub fn sendInterim(s: *Session, id: u31, fields: []const hpack.Field) Sent {
        const sent = s.sendFields(id, fields, false);
        if (sent == .ok) s.flushWire() catch return .closed;
        return sent;
    }

    /// Body octets, as many as both windows allow (the layer splits frames per
    /// the peer's SETTINGS_MAX_FRAME_SIZE). `end_stream` counts once all of
    /// `bytes` went.
    ///
    /// ⚠ `conn_send_window` — the term two workers actually share, since a
    /// stream window belongs to one handler — must stay in the minimum below.
    /// Dropping it does not corrupt anything, because `h2.sendData` re-checks
    /// `len > conn_send_window` itself; it turns a correct chop into a
    /// **livelock**, where `emit` keeps asking for a chunk the connection
    /// window cannot fund and waits for credit that only arrives if it makes
    /// progress. That failure is invisible until one `emit` call carries more
    /// than the connection window, which needs `response_buffer_size` above
    /// the body size — see the test "the connection window bounds two
    /// concurrent senders", which is built specifically to reach it.
    pub fn sendData(s: *Session, id: u31, bytes: []const u8, end_stream: bool) Taken {
        const st = s.conn.stream(id) orelse return .gone;
        switch (st.state) {
            .open, .half_closed_remote => {},
            else => return .gone, // peer reset the stream: abandon
        }
        const win = @min(s.conn.conn_send_window, st.send_window);
        if (win <= 0) return .none;
        var n = @min(bytes.len, @as(usize, @intCast(win)));
        const end = end_stream and n == bytes.len;
        if (s.gate.threaded) n = s.lendData(id, bytes[0..n], end) catch |err| return refusedData(err) else s.sendDataFrames(id, bytes[0..n], end) catch |err| return refusedData(err);
        s.countSent(n);
        s.stageWire() catch return .closed;
        return .{ .some = n };
    }

    fn refusedData(err: h2.Connection.WriteDataError) Taken {
        return switch (err) {
            error.OutOfMemory, error.WriteFailed => .closed,
            // Raced a SETTINGS window shrink applied meanwhile.
            error.WindowExhausted => .none,
            else => .gone, // stream reset: abandon
        };
    }

    /// The end of a response whose last octets are gone already.
    pub fn sendEnd(s: *Session, id: u31) Sent {
        s.owes = true;
        s.conn.sendData(&s.wire, id, "", true) catch return .gone;
        s.stageWire() catch return .closed;
        return .ok;
    }

    /// A short answer of the server's own, whole.
    pub fn sendAnswer(s: *Session, id: u31, fields: []const hpack.Field, body: []const u8) Disposition {
        s.owes = true;
        // Stream gone (reset) or overloaded: nothing to do.
        s.conn.sendHeaders(&s.wire, id, fields, body.len == 0) catch return .keep;
        if (body.len != 0) s.conn.sendData(&s.wire, id, body, true) catch {
            // No window even for the reason text: abort the stream instead.
            s.conn.sendRstStream(&s.wire, id, .internal_error) catch {};
        };
        s.flushWire() catch return .close;
        return .keep;
    }

    /// What state a stream is in if it still takes a frame, or null: one that
    /// is closed, by its two ends or by either side's RST_STREAM, takes none
    /// (§5.1).
    fn openStream(s: *const Session, id: u31) ?h2.StreamState {
        const st = s.conn.stream(id) orelse return null;
        return if (st.state == .closed) null else st.state;
    }

    pub fn abort(s: *Session, id: u31, why: Abort) Disposition {
        const state = s.openStream(id);
        switch (why) {
            .malformed => {
                if (state != null) s.conn.sendRstStream(&s.wire, id, .protocol_error) catch return .keep;
                s.flushWire() catch return .close;
            },
            .internal => {
                // With our side ended the response is complete, and only the
                // request still arrives: nothing failed (§8.1).
                if (state) |st| s.conn.sendRstStream(&s.wire, id, if (st == .half_closed_local) .no_error else .internal_error) catch {};
                s.flushWire() catch return .close;
            },
            .canceled => {
                if (state != null) s.conn.sendRstStream(&s.wire, id, .cancel) catch {};
                s.stageWire() catch return .close;
            },
        }
        return .keep;
    }

    /// The connection ends after what it has: a response asked for it.
    pub fn goAway(s: *Session) void {
        s.conn.sendGoaway(&s.wire, .no_error, "") catch {};
        s.flushWire() catch {};
    }

    /// The 413 for a body over the cap is out. The rest of that body still
    /// holds the connection's window, so the connection goes, as on h1.
    pub fn overCap(s: *Session, _: u31) Disposition {
        s.goAway();
        return .close;
    }

    /// The handler is done with a request that is still arriving (§8.1).
    pub fn stopReading(s: *Session, id: u31) void {
        if (s.openStream(id) != null) s.conn.sendRstStream(&s.wire, id, .no_error) catch {};
        s.flushWire() catch {};
    }

    /// What a tunnel leaves unread lies in its stream's window and holds up
    /// nobody (`aboveUnread`), also what came of a CONNECT before its 2xx.
    pub fn tunnelOpened(s: *Session, _: u31) void {
        if (s.offerConn()) s.stageWire() catch {};
    }

    /// The connection task may sit in a blocking read the peer will not end
    /// (Go closes the connection after GOAWAY instead of waiting on the peer).
    /// A connection served over a BYO transport has no control: there it is
    /// `Options.end_read`, and without that the task leaves at the next frame, or
    /// when its read times out.
    pub fn wakeOwner(s: *Session) void {
        if (s.opts.control) |c| return c.wakeRead();
        if (s.opts.end_read) |end| end(s.opts.end_read_ctx);
    }

    pub fn countRequest(s: *Session) void {
        if (s.opts.control) |c| _ = c.requests.fetchAdd(1, .monotonic);
    }

    pub fn server(s: *Session) ?*Server {
        return if (s.opts.control) |c| c.server else null;
    }

    /// Only with somebody to push.
    pub fn canDetach(s: *const Session) bool {
        return if (s.gate.threaded) s.opts.on_detached != null else s.opts.on_detached_idle != null;
    }

    /// The response of `id` stays open for `Detached`.
    pub fn detach(s: *Session, id: u31, rest: mux.Rest) bool {
        // `loseDetached` has been here, or what goes out is lost: nobody would
        // hear of it any more.
        if (s.gate.threaded and (s.broken or s.gate.gone.load(.acquire))) return false;
        s.detached.append(s.gpa, .{
            .id = id,
            .incomplete = rest.incomplete,
            .allowed = std.math.cast(usize, rest.allowed orelse std.math.maxInt(usize)) orelse std.math.maxInt(usize),
            // What the handler left unread goes with its record.
            .unsent = if (s.jobs.getPtr(id)) |job| job.unsent + job.owed else 0,
            .remaining = rest.remaining,
        }) catch return false;
        const open = &s.detached.items[s.detached.items.len - 1];
        // A client leaves a stream of events by resetting it, and no work is
        // cancelled by that. (Without a dispatcher it is still charged.)
        if (s.gate.threaded) if (s.conn.streams.getPtr(id)) |st| {
            st.tunnel = .open;
        };
        if (open.incomplete and s.grantRest(open)) s.stageWire() catch {};
        return true;
    }
};

// ── tests ───────────────────────────────────────────────────────────────────
//
// Offline tests drive `serve` from fixed buffers, playing the client with
// `h2.Connection` in client role; loopback tests stand up the real
// `Server` with `enable_h2c` and prove the SAME handler answers over both
// HTTP/1.1 and HTTP/2.

const testing = std.testing;
const net = std.Io.net;

/// 256 bytes — larger than the small client windows the flow-control tests
/// advertise, so the response body must be window-throttled.
const big_body = strRepeat("abcdefgh", 32);

/// 8 KiB — larger than the default 4 KiB `response_buffer_size`, so a
/// handler writing it forces `ResponseWriter` into streaming (chunked)
/// framing and the response reaches the wire *before* the handler returns.
const long_body = strRepeat("0123456789abcdef", 512);

/// Scratch the `/stream-count` route drains into. File scope, not a stack
/// array: it is 16 KiB and the handler runs on the connection's task.
var stream_sink_buf: [16 * 1024]u8 = undefined;

/// `Options.stream_request` for the tests: the `/stream-*` routes take the
/// incremental request body, everything else keeps the buffered surface —
/// which is the point of the predicate being per-request.
fn streamRoutes(ctx: ?*anyopaque, preview: RequestPreview) bool {
    _ = ctx;
    return std.mem.startsWith(u8, preview.path(), "/stream-");
}

/// In-memory `BodySpool` for the `/rewind` handlers (one request at a time).
const RewindSpool = struct {
    data: std.ArrayList(u8) = .empty,
    opens: u32 = 0,

    fn source(rs: *RewindSpool) Server.SpoolSource {
        return .{ .ctx = rs, .open = open };
    }
    fn open(ctx: ?*anyopaque) error{ SpoolOpenFailed, OutOfMemory }!Server.BodySpool {
        const rs: *RewindSpool = @ptrCast(@alignCast(ctx.?));
        rs.opens += 1;
        rs.data.clearRetainingCapacity();
        return .{ .ctx = rs, .vtable = &vt };
    }
    const vt: Server.BodySpool.VTable = .{ .append = append, .readAt = readAt, .deinit = release };
    fn append(ctx: *anyopaque, bytes: []const u8) error{SpoolWriteFailed}!void {
        const rs: *RewindSpool = @ptrCast(@alignCast(ctx));
        rs.data.appendSlice(testing.allocator, bytes) catch return error.SpoolWriteFailed;
    }
    fn readAt(ctx: *anyopaque, offset: u64, buf: []u8) error{SpoolReadFailed}!usize {
        const rs: *RewindSpool = @ptrCast(@alignCast(ctx));
        if (offset >= rs.data.items.len) return 0;
        const o: usize = @intCast(offset);
        const n = @min(buf.len, rs.data.items.len - o);
        @memcpy(buf[0..n], rs.data.items[o..][0..n]);
        return n;
    }
    fn release(ctx: *anyopaque) void {
        const rs: *RewindSpool = @ptrCast(@alignCast(ctx));
        rs.data.clearRetainingCapacity();
    }
};
var rewind_spool: RewindSpool = .{};

/// The one handler every test (h1 and h2 alike) is served by.
fn testHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/method")) {
        try rw.writer().print("{t}|{s}|{s}", .{ req.method, req.methodName(), req.target });
    } else if (std.mem.eql(u8, req.path, "/hello")) {
        try rw.setHeader("Content-Type", "text/plain");
        if (req.query.len != 0) try rw.setHeader("X-Query", req.query);
        try rw.writeAll("hello");
    } else if (std.mem.eql(u8, req.path, "/echo")) {
        var buf: [512]u8 = undefined;
        var w: Writer = .fixed(&buf);
        _ = try req.reader().streamRemaining(&w);
        try rw.writeAll(w.buffered());
    } else if (std.mem.eql(u8, req.path, "/meta")) {
        var buf: [128]u8 = undefined;
        var w: Writer = .fixed(&buf);
        if (req.peerAddress()) |p| try w.print("{f}", .{p}) else try w.writeAll("none");
        try w.print(" #{d} host={s}", .{ req.connRequestIndex(), req.header("host") orelse "-" });
        try rw.writeAll(w.buffered());
    } else if (std.mem.eql(u8, req.path, "/static-name")) {
        // A comptime name: `setHeaderStatic` stores the literal itself, so
        // the h2 head cannot lower it where it lies.
        rw.setStatus(405);
        try rw.setHeaderStatic("Allow", "GET, HEAD");
    } else if (std.mem.eql(u8, req.path, "/big")) {
        try rw.writeAll(big_body);
    } else if (std.mem.eql(u8, req.path, "/drain")) {
        var total: u64 = 0;
        const r = req.reader();
        while (true) {
            const n = r.discard(.limited(4096)) catch |err| switch (err) {
                error.EndOfStream => break,
                error.ReadFailed => return error.BodyReadFailed,
            };
            total += n;
        }
        var buf: [32]u8 = undefined;
        try rw.writeAll(try std.mem.print(&buf, "drained {d}", .{total}));
    } else if (std.mem.eql(u8, req.path, "/outtrailers")) {
        try rw.setHeader("Content-Type", "text/plain");
        try rw.declareTrailers(&.{ "X-Checksum", "X-Rows" });
        try rw.writeAll("hello");
        try rw.setTrailer("X-Checksum", "deadbeef");
        try rw.setTrailer("X-Rows", "3");
    } else if (std.mem.eql(u8, req.path, "/outtrailers-empty")) {
        // Trailers with no body at all: the response HEADERS must not carry
        // END_STREAM either, and no DATA frame may be sent.
        try rw.declareTrailer("X-Checksum");
        try rw.setTrailer("X-Checksum", "deadbeef");
    } else if (std.mem.eql(u8, req.path, "/reqtrailers")) {
        // Drain the body first — a trailer section arrives after it on both
        // protocols — then echo what came through.
        const r = req.reader();
        while (true) {
            _ = r.discard(.limited(4096)) catch |err| switch (err) {
                error.EndOfStream => break,
                error.ReadFailed => return error.BodyReadFailed,
            };
        }
        var buf: [128]u8 = undefined;
        var w: Writer = .fixed(&buf);
        try w.print("trailer={s}", .{req.trailer("X-Checksum") orelse "none"});
        var it = req.iterateTrailers();
        var n: usize = 0;
        while (it.next()) |_| n += 1;
        try w.print(" count={d}", .{n});
        try rw.writeAll(w.buffered());
    } else if (std.mem.eql(u8, req.path, "/headers")) {
        // Every header the handler can see, in wire order, plus the routed
        // path and query — what the §8.2.1 tests read to prove that no
        // field reached the handler that the peer did not legally send.
        var buf: [1024]u8 = undefined;
        var w: Writer = .fixed(&buf);
        try w.print("path={s} query={s}", .{ req.path, req.query });
        var it = req.iterateHeaders();
        while (it.next()) |e| try w.print(" [{s}={s}]", .{ e.name, e.value });
        try rw.writeAll(w.buffered());
    } else if (std.mem.eql(u8, req.path, "/fail")) {
        try rw.writeAll("partial");
        return error.Boom;
    } else if (std.mem.eql(u8, req.path, "/bigfail")) {
        // Writes past `response_buffer_size` and *then* fails: with a
        // streaming response the head and part of the body are already gone
        // and cannot be retracted, so the stream is killed instead of being
        // rewritten into a 500.
        try rw.writeAll(long_body);
        return error.Boom;
    } else if (std.mem.eql(u8, req.path, "/stream-partial")) {
        // Reads exactly 10 octets of a body that has not ended and answers.
        // `stream(..., .limited(10))` rather than `take(10)` on purpose: a
        // buffer-filling read would pull far more than it consumes and make
        // "credit follows consumption" indistinguishable from "credit
        // follows arrival".
        var buf: [16]u8 = undefined;
        var w: Writer = .fixed(&buf);
        const n = req.reader().stream(&w, .limited(10)) catch |err| switch (err) {
            error.EndOfStream => 0,
            else => return error.BodyReadFailed,
        };
        var out: [48]u8 = undefined;
        try rw.writeAll(try std.mem.print(&out, "took {d}", .{n}));
    } else if (std.mem.eql(u8, req.path, "/stream-ignore")) {
        // Never touches the body at all.
        try rw.writeAll("ignored");
    } else if (std.mem.eql(u8, req.path, "/stream-count")) {
        // Drains incrementally to END_STREAM, reporting both the byte total
        // and how many separate reads it took — a body delivered in one
        // piece would report reads=1.
        const r = req.reader();
        var total: u64 = 0;
        var reads: u64 = 0;
        var sink: Writer = .fixed(&stream_sink_buf);
        while (true) {
            sink = .fixed(&stream_sink_buf);
            const n = r.stream(&sink, .limited(stream_sink_buf.len)) catch |err| switch (err) {
                error.EndOfStream => break,
                else => return error.BodyReadFailed,
            };
            if (n == 0) continue;
            total += n;
            reads += 1;
        }
        var out: [96]u8 = undefined;
        try rw.writeAll(try std.mem.print(
            &out,
            "streamed {d} in {d} reads trailer={s}",
            .{ total, reads, req.trailer("X-Checksum") orelse "none" },
        ));
    } else if (std.mem.eql(u8, req.path, "/stream-echo")) {
        // Both directions live on one stream: every chunk read is written
        // back and flushed before the next one is read.
        const r = req.reader();
        var buf: [256]u8 = undefined;
        while (true) {
            var w: Writer = .fixed(&buf);
            const n = r.stream(&w, .limited(buf.len)) catch |err| switch (err) {
                error.EndOfStream => break,
                else => return error.BodyReadFailed,
            };
            if (n == 0) continue;
            try rw.writeAll(w.buffered());
            try rw.flush();
        }
    } else if (std.mem.eql(u8, req.path, "/rewind") or std.mem.eql(u8, req.path, "/stream-rewind")) {
        // RewindableBody over the h2 request body (buffered on /rewind, incremental
        // on /stream-rewind): drain once, read twice from byte 0, answer the digest.
        var rb: Server.RewindableBody = undefined;
        rb.init(testing.allocator, .{ .memory_limit = 1024, .spool = rewind_spool.source() });
        defer rb.deinit();
        rb.fill(req.reader()) catch return error.BodyReadFailed;
        const prev = rb.install(req);
        defer req.decoded = prev;
        const first = try req.reader().allocRemaining(testing.allocator, .unlimited);
        defer testing.allocator.free(first);
        const second = try rb.reader().allocRemaining(testing.allocator, .unlimited);
        defer testing.allocator.free(second);
        var d: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(first, &d, .{});
        var out: [160]u8 = undefined;
        try rw.writeAll(try std.mem.print(&out, "n={d} eq={} spooled={} sha={x}", .{
            first.len, std.mem.eql(u8, first, second), rb.spooled(), d,
        }));
    } else {
        rw.setStatus(404);
        try rw.writeAll("not found\n");
    }
}

/// One response stream as seen by the test client.
const Collected = struct {
    status: u16 = 0,
    /// The response header list (moved out of the event).
    headers: ?hpack.HeaderList = null,
    /// A SECOND HEADERS frame on the stream = the trailer section (§8.1).
    trailers: ?hpack.HeaderList = null,
    body: std.ArrayList(u8) = .empty,
    data_frames: u32 = 0,
    /// Whether the response HEADERS carried END_STREAM.
    headers_end_stream: bool = false,
    /// Whether ANY DATA frame carried END_STREAM. Must be false when a
    /// trailer HEADERS frame follows — that is the h2 framing rule a
    /// self-consistent implementation would otherwise never notice.
    data_end_stream: bool = false,
    trailers_end_stream: bool = false,
    /// DATA frames seen before the trailer HEADERS arrived (ordering).
    data_frames_before_trailers: u32 = 0,
    end: bool = false,
    rst: ?h2.ErrorCode = null,

    fn header(c: *const Collected, name: []const u8) ?[]const u8 {
        const hl = c.headers orelse return null;
        for (hl.fields) |f| {
            if (std.mem.eql(u8, f.name, name)) return f.value;
        }
        return null;
    }

    fn trailer(c: *const Collected, name: []const u8) ?[]const u8 {
        const hl = c.trailers orelse return null;
        for (hl.fields) |f| {
            if (std.mem.eql(u8, f.name, name)) return f.value;
        }
        return null;
    }

    fn deinit(c: *Collected, gpa: Allocator) void {
        if (c.headers) |*hl| hl.deinit(gpa);
        if (c.trailers) |*hl| hl.deinit(gpa);
        c.body.deinit(gpa);
    }
};

/// Test client: an `h2.Connection` in client role plus event folding into
/// per-stream `Collected` responses.
const TestPeer = struct {
    gpa: Allocator,
    conn: h2.Connection,
    /// Outgoing bytes (requests, ACKs, window updates) awaiting a flush.
    wire: std.ArrayList(u8) = .empty,
    events: std.ArrayList(h2.Event) = .empty,
    resps: std.AutoArrayHashMapUnmanaged(u31, Collected) = .empty,
    goaway: ?h2.ErrorCode = null,
    /// §6.9 credit the server handed us back, split by window. These are
    /// observations about the frames actually on the wire — the only thing
    /// that can tell an arrival-driven WINDOW_UPDATE policy from a
    /// consumption-driven one, since both end up crediting the same total.
    wu_conn: u64 = 0,
    wu_stream: std.AutoArrayHashMapUnmanaged(u31, u64) = .empty,
    /// Frames seen since the last `mark`, in arrival order (kind only) —
    /// for asserting that a grant came *after* a response, not before it.
    log: std.ArrayList(Frame) = .empty,

    const Frame = union(enum) {
        headers: u31,
        data: u31,
        window_update: struct { stream_id: u31, increment: u31 },
        rst: u31,
    };

    /// Total stream-level credit the server returned on `sid`.
    fn streamCredit(p: *const TestPeer, sid: u31) u64 {
        return p.wu_stream.get(sid) orelse 0;
    }

    /// WINDOW_UPDATE frames the server sent on `sid` (0 = connection).
    fn windowUpdateFrames(p: *const TestPeer, sid: u31) usize {
        var n: usize = 0;
        for (p.log.items) |fr| switch (fr) {
            .window_update => |wu| n += @intFromBool(wu.stream_id == sid),
            else => {},
        };
        return n;
    }

    fn indexOfFirstHeaders(p: *const TestPeer, sid: u31) ?usize {
        for (p.log.items, 0..) |fr, i| switch (fr) {
            .headers => |id| if (id == sid) return i,
            else => {},
        };
        return null;
    }

    fn indexOfFirstConnWindowUpdate(p: *const TestPeer) ?usize {
        for (p.log.items, 0..) |fr, i| switch (fr) {
            .window_update => |wu| if (wu.stream_id == 0) return i,
            else => {},
        };
        return null;
    }

    fn init(gpa: Allocator, settings: h2.Settings) TestPeer {
        return .{ .gpa = gpa, .conn = .init(gpa, .client, .{ .settings = settings }) };
    }

    fn deinit(p: *TestPeer) void {
        for (p.resps.values()) |*c| c.deinit(p.gpa);
        p.resps.deinit(p.gpa);
        p.wu_stream.deinit(p.gpa);
        p.log.deinit(p.gpa);
        p.events.deinit(p.gpa);
        p.wire.deinit(p.gpa);
        p.conn.deinit();
    }

    /// Feed server→client bytes and fold the resulting events.
    fn feed(p: *TestPeer, bytes: []const u8) !void {
        try p.conn.recv(bytes, &p.wire, &p.events);
        try p.fold();
    }

    fn fold(p: *TestPeer) !void {
        for (p.events.items) |*ev| switch (ev.*) {
            .headers => |*hd| {
                const g = try p.resps.getOrPut(p.gpa, hd.stream_id);
                if (!g.found_existing) g.value_ptr.* = .{};
                if (g.value_ptr.headers == null) {
                    g.value_ptr.headers = hd.headers; // take ownership
                    g.value_ptr.headers_end_stream = hd.end_stream;
                    if (g.value_ptr.header(":status")) |v|
                        g.value_ptr.status = std.fmt.parseInt(u16, v, 10) catch 0;
                } else if (g.value_ptr.trailers == null) {
                    g.value_ptr.trailers = hd.headers; // the trailer section
                    g.value_ptr.trailers_end_stream = hd.end_stream;
                    g.value_ptr.data_frames_before_trailers = g.value_ptr.data_frames;
                } else hd.headers.deinit(p.gpa);
                if (hd.end_stream) g.value_ptr.end = true;
                try p.log.append(p.gpa, .{ .headers = hd.stream_id });
            },
            .data => |d| {
                const g = try p.resps.getOrPut(p.gpa, d.stream_id);
                if (!g.found_existing) g.value_ptr.* = .{};
                try g.value_ptr.body.appendSlice(p.gpa, d.data);
                g.value_ptr.data_frames += 1;
                if (d.end_stream) {
                    g.value_ptr.data_end_stream = true;
                    g.value_ptr.end = true;
                }
                try p.log.append(p.gpa, .{ .data = d.stream_id });
            },
            .stream_reset => |r| {
                const g = try p.resps.getOrPut(p.gpa, r.stream_id);
                if (!g.found_existing) g.value_ptr.* = .{};
                g.value_ptr.rst = r.code;
                g.value_ptr.end = true;
                try p.log.append(p.gpa, .{ .rst = r.stream_id });
            },
            .goaway => |g| p.goaway = g.code,
            .window_update => |wu| {
                if (wu.stream_id == 0) {
                    p.wu_conn += wu.increment;
                } else {
                    const g = try p.wu_stream.getOrPut(p.gpa, wu.stream_id);
                    if (!g.found_existing) g.value_ptr.* = 0;
                    g.value_ptr.* += wu.increment;
                }
                try p.log.append(p.gpa, .{ .window_update = .{
                    .stream_id = wu.stream_id,
                    .increment = wu.increment,
                } });
            },
            else => {},
        };
        p.events.clearRetainingCapacity();
    }

    fn resp(p: *TestPeer, sid: u31) *Collected {
        return p.resps.getPtr(sid).?;
    }

    /// Loopback plumbing: flush staged bytes / read+feed one batch.
    fn sendWire(p: *TestPeer, w: *Writer) !void {
        if (p.wire.items.len == 0) return;
        try w.writeAll(p.wire.items);
        try w.flush();
        p.wire.clearRetainingCapacity();
    }

    /// `pumpSocket` that counts the PINGs which ask something.
    fn pumpSocketLogged(p: *TestPeer, r: *Reader, asked: *usize) !void {
        _ = try r.peekGreedy(1);
        const bytes = r.buffered();
        try p.conn.recv(bytes, &p.wire, &p.events);
        r.toss(bytes.len);
        for (p.events.items) |ev| asked.* += @intFromBool(ev == .ping);
        try p.fold();
    }

    fn pumpSocket(p: *TestPeer, r: *Reader) !void {
        _ = try r.peekGreedy(1);
        const bytes = r.buffered();
        try p.conn.recv(bytes, &p.wire, &p.events);
        r.toss(bytes.len);
        try p.fold();
    }
};

const get_fields = [_]hpack.Field{
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":path", .value = "/hello?x=1" },
    .{ .name = ":authority", .value = "t" },
};

fn fieldsFor(method: []const u8, path: []const u8) [4]hpack.Field {
    return .{
        .{ .name = ":method", .value = method },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = path },
        .{ .name = ":authority", .value = "t" },
    };
}

/// Run `serve` offline over the client bytes staged in `peer.wire`, then
/// feed the server's output back to the peer. Returns nothing — assertions
/// read `peer.resps`/`peer.goaway`.
fn runOffline(peer: *TestPeer, opts: Options, out_buf: []u8) !void {
    var in: Reader = .fixed(peer.wire.items);
    var out: Writer = .fixed(out_buf);
    serve(testing.allocator, opts, &in, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());
}

test "h2 DoS limits: the SHIPPED default values, written out as literals" {
    // Every h2 DoS test overrides the limit it exercises with its own tiny
    // value (`max_reset_streams = 4`, `max_header_block = 256`, ...), so the
    // suite pins the MECHANISM and nothing pinned the VALUE: all six
    // defaults could be weakened by 4-20 orders of magnitude with
    // `zig build test-http` fully green. These are the exposed product
    // surface — `Server.Options.h2_limits` hands them to every `enable_h2c`
    // consumer, and SPEC.md sells them as "safe by default".
    //
    // Each literal below is the delivered value, with where it comes from.
    const d: Limits = .{};

    // 100 concurrent streams: the SETTINGS_MAX_CONCURRENT_STREAMS value RFC
    // 9113 §6.5.2 recommends as a floor ("no smaller than 100") for peers
    // that impose a limit at all. NOT a worker bound — that is
    // `Dispatcher.max_concurrent_handlers` (8).
    try testing.expectEqual(@as(u32, 100), d.max_concurrent_streams);

    // 10 000 request streams per connection, then GOAWAY(NO_ERROR): stream
    // ids are 31-bit and never reused, so a connection must eventually be
    // retired; this is a graceful-recycle bound, not an attack bound.
    try testing.expectEqual(@as(u32, 10_000), d.max_streams_per_connection);

    // 100 rapid resets (CVE-2023-44487): one per concurrent stream we would
    // have admitted anyway, so a well-behaved client that cancels every
    // in-flight request still fits, while the "cancel and immediately
    // re-open, forever" pattern the CVE describes does not.
    try testing.expectEqual(@as(u32, 100), d.max_reset_streams);

    // 32 CONTINUATION frames per header sequence (CVE-2024-27316): with the
    // default 16 KiB SETTINGS_MAX_FRAME_SIZE that is ~512 KiB of frames for
    // one header block, far above any real request and far below "unbounded".
    try testing.expectEqual(@as(u32, 32), d.max_continuation_frames);

    // The reassembled header block follows `max_header_bytes`; what comes of
    // it is in the next test.
    try testing.expectEqual(@as(?usize, null), d.max_header_block);

    // 1024 consecutive no-progress frames (PING/SETTINGS/PRIORITY/empty
    // DATA/unknown/unspent WINDOW_UPDATE) before GOAWAY(ENHANCE_YOUR_CALM);
    // any real progress resets it, so this is a burst allowance, not a rate.
    try testing.expectEqual(@as(u32, 1024), d.max_unproductive_frames);
}

test "h2 DoS limits: the shipped defaults are the values that actually reach the protocol core" {
    // A default is only a bound if it arrives at `h2.Connection`. This pins
    // the wiring `serve` uses, so a limit that quietly stops being passed
    // through fails here rather than in production.
    const co = connOptions(.{ .handler = testHandler });
    try testing.expectEqual(@as(u32, 100), co.settings.max_concurrent_streams.?);
    // 64 KiB with the default 16 KiB of `max_header_bytes`: what a peer can
    // make a connection hold before a head is checked. A larger head takes a
    // larger block with it, and a number of the caller's own stands.
    try testing.expectEqual(65_536, co.max_header_block);
    try testing.expectEqual(65_536, connOptions(.{ .handler = testHandler, .max_header_bytes = 1024 }).max_header_block);
    try testing.expectEqual(1 << 20, connOptions(.{ .handler = testHandler, .max_header_bytes = 256 * 1024 }).max_header_block);
    try testing.expectEqual(std.math.maxInt(usize), connOptions(.{ .handler = testHandler, .max_header_bytes = std.math.maxInt(usize) }).max_header_block);
    try testing.expectEqual(300, connOptions(.{ .handler = testHandler, .limits = .{ .max_header_block = 300 } }).max_header_block);
    try testing.expectEqual(@as(u32, 32), co.max_continuation_frames);
    try testing.expectEqual(@as(u32, 100), co.max_reset_streams);
    try testing.expectEqual(@as(u32, 1024), co.max_unproductive_frames);
    // ...and the h2 core's own defaults agree with what this layer ships,
    // so the two cannot drift apart unnoticed. (The block apart: the core
    // knows no `max_header_bytes`.)
    const core: h2.Connection.Options = .{};
    try testing.expectEqual(@as(usize, 1 << 20), core.max_header_block);
    try testing.expectEqual(@as(u32, 32), core.max_continuation_frames);
    try testing.expectEqual(@as(u32, 100), core.max_reset_streams);
    try testing.expectEqual(@as(u32, 1024), core.max_unproductive_frames);

    // The re-export consumers actually configure (`Server.Options.h2_limits`)
    // must be the same struct with the same defaults — that field is how
    // every `enable_h2c` caller inherits all of the above.
    const via_server: Server.Options = .{ .handler = testHandler };
    try testing.expectEqual(@as(u32, 100), via_server.h2_limits.max_concurrent_streams);
    try testing.expectEqual(@as(u32, 10_000), via_server.h2_limits.max_streams_per_connection);
    try testing.expectEqual(@as(u32, 100), via_server.h2_limits.max_reset_streams);
    try testing.expectEqual(@as(u32, 32), via_server.h2_limits.max_continuation_frames);
    try testing.expectEqual(@as(?usize, null), via_server.h2_limits.max_header_block);
    try testing.expectEqual(@as(u32, 1024), via_server.h2_limits.max_unproductive_frames);
}

/// A handshake that is open for the first `left` requests asked about.
const EarlyGate = struct {
    left: usize,
    asked: usize = 0,

    fn early(g: *EarlyGate) Server.StreamOptions.Early {
        return .{ .ctx = g, .pending = pending };
    }

    fn pending(ctx: ?*anyopaque) bool {
        const g: *EarlyGate = @ptrCast(@alignCast(ctx.?));
        g.asked += 1;
        if (g.left == 0) return false;
        g.left -= 1;
        return true;
    }
};

fn earlyHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.setHeader("X-Early", if (req.early_data) "1" else "0");
    if (std.mem.eql(u8, req.path, "/guard")) {
        if (!try req.requireNoEarlyData(rw)) return;
    }
    _ = try req.reader().discardRemaining();
    try rw.writeAll("ran");
}

test "h2 early data: the requests whose head came while the handshake was open are marked, one question a request, and none after (offline)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const early_get = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/hello"), true);
    // Its head is early, its body is not looked at for the mark.
    const early_post = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/guard"), false);
    try peer.conn.sendData(&peer.wire, early_post, "body", true);
    const late_post = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/guard"), false);
    try peer.conn.sendData(&peer.wire, late_post, "body", true);
    const late_get = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/hello"), true);

    var gate: EarlyGate = .{ .left = 2 };
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = earlyHandler, .early = gate.early() }, &out_buf);
    try testing.expectEqual(@as(usize, 4), gate.asked);

    try testing.expectEqual(@as(u16, 200), peer.resp(early_get).status);
    try testing.expectEqualStrings("1", peer.resp(early_get).header("x-early").?);
    try testing.expectEqual(@as(u16, 425), peer.resp(early_post).status);
    try testing.expectEqualStrings("Too Early\n", peer.resp(early_post).body.items);
    try testing.expectEqual(@as(u16, 200), peer.resp(late_post).status);
    try testing.expectEqualStrings("0", peer.resp(late_post).header("x-early").?);
    try testing.expectEqualStrings("ran", peer.resp(late_post).body.items);
    try testing.expectEqualStrings("0", peer.resp(late_get).header("x-early").?);
}

test "h2 early data: without a probe no request is marked (offline)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/guard"), true);
    var out_buf: [4096]u8 = undefined;
    try runOffline(&peer, .{ .handler = earlyHandler }, &out_buf);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expectEqualStrings("0", peer.resp(sid).header("x-early").?);
}

test "h2c serve: GET and POST round-trip through the shared handler (offline)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid_get = try peer.conn.startStream(&peer.wire, &get_fields, true);
    const sid_post = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    try peer.conn.sendData(&peer.wire, sid_post, "ping pong h2", true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler, .server_name = "h2test" }, &out_buf);

    const get = peer.resp(sid_get);
    try testing.expectEqual(@as(u16, 200), get.status);
    try testing.expect(get.end);
    try testing.expectEqualStrings("hello", get.body.items);
    try testing.expectEqualStrings("text/plain", get.header("content-type").?);
    try testing.expectEqualStrings("x=1", get.header("x-query").?);
    try testing.expectEqualStrings("h2test", get.header("server").?);
    try testing.expectEqualStrings("5", get.header("content-length").?);
    // §8.2.2: no connection-specific headers cross into h2.
    try testing.expectEqual(@as(?[]const u8, null), get.header("connection"));
    try testing.expectEqual(@as(?[]const u8, null), get.header("transfer-encoding"));

    const post = peer.resp(sid_post);
    try testing.expectEqual(@as(u16, 200), post.status);
    try testing.expect(post.end);
    try testing.expectEqualStrings("ping pong h2", post.body.items);

    // Streams closed on both ends; no GOAWAY; client windows reconciled
    // (nothing left owed: all DATA was consumed and both bodies were tiny).
    try testing.expectEqual(h2.StreamState.closed, peer.conn.stream(sid_get).?.state);
    try testing.expectEqual(h2.StreamState.closed, peer.conn.stream(sid_post).?.state);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2c serve: an EncoderProvider's coding is negotiated per stream and given back (offline)" {
    // A pass-through coding: what is under test is the negotiation and the
    // loan, not a codec -- `Server.zig`'s tests cover the pipeline itself.
    const Pass = struct {
        acquired: u32 = 0,
        released: u32 = 0,
        finished: u32 = 0,
        fn begin(_: *anyopaque, dst: *Writer, _: ?u64) Writer.Error!*Writer {
            return dst;
        }
        fn finish(ctx: *anyopaque) Writer.Error!void {
            const p: *@This() = @ptrCast(@alignCast(ctx));
            p.finished += 1;
        }
        fn acquire(ctx: *anyopaque) ?Server.Encoder {
            const p: *@This() = @ptrCast(@alignCast(ctx));
            p.acquired += 1;
            return .{ .name = "x-pass", .ctx = ctx, .begin = begin, .finish = finish };
        }
        fn release(ctx: *anyopaque, _: Server.Encoder) void {
            const p: *@This() = @ptrCast(@alignCast(ctx));
            p.released += 1;
        }
    };
    const gpa = testing.allocator;
    var pass: Pass = .{};
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const base = fieldsFor("GET", "/hello");
    const wants = base ++ [_]hpack.Field{.{ .name = "accept-encoding", .value = "gzip, x-pass" }};
    const prefers_gzip = base ++ [_]hpack.Field{.{ .name = "accept-encoding", .value = "gzip, x-pass;q=0.1" }};
    const sid_pass = try peer.conn.startStream(&peer.wire, &wants, true);
    const sid_gzip = try peer.conn.startStream(&peer.wire, &prefers_gzip, true);
    const sid_none = try peer.conn.startStream(&peer.wire, &base, true);

    const scratch = try gpa.create(gzip.Scratch);
    defer gpa.destroy(scratch);
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{
        .handler = testHandler,
        .compression = .{ .min_size = 1 },
        .gzip_scratch = scratch,
        .encoder_provider = .init("x-pass", &pass, Pass.acquire, Pass.release),
    }, &out_buf);

    const r = peer.resp(sid_pass);
    try testing.expectEqual(@as(u16, 200), r.status);
    try testing.expectEqualStrings("x-pass", r.header("content-encoding").?);
    try testing.expectEqualStrings("hello", r.body.items);
    try testing.expectEqualStrings("gzip", peer.resp(sid_gzip).header("content-encoding").?);
    try testing.expectEqual(@as(?[]const u8, null), peer.resp(sid_none).header("content-encoding"));
    try testing.expectEqual(@as(u32, 1), pass.acquired);
    try testing.expectEqual(@as(u32, 1), pass.released);
    try testing.expectEqual(@as(u32, 1), pass.finished);
}

/// Records `on_error` events (the h1 tests keep their own in `Server`).
const ErrorLog = struct {
    events: [8]struct { kind: Server.ErrorKind, err: ?anyerror, status: u16 } = undefined,
    n: usize = 0,

    fn record(ctx: ?*anyopaque, kind: Server.ErrorKind, err: ?anyerror, status: u16, _: ?std.Io.net.IpAddress) void {
        const log: *ErrorLog = @ptrCast(@alignCast(ctx.?));
        if (log.n == log.events.len) return;
        log.events[log.n] = .{ .kind = kind, .err = err, .status = status };
        log.n += 1;
    }
};

test "h2c serve: error_headers ride the server's own 500, lowercased" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_fail = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/fail"), true);
    const sid_ok = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/hello"), true);
    const extra = [_]http.Header{
        .{ .name = "X-Content-Type-Options", .value = "nosniff" },
        .{ .name = "Server", .value = "spoof" }, // managed: skipped
    };
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler, .error_headers = &extra }, &out_buf);
    const fail = peer.resp(sid_fail);
    try testing.expectEqual(@as(u16, 500), fail.status);
    try testing.expectEqualStrings("nosniff", fail.header("x-content-type-options").?);
    try testing.expect(fail.header("server") == null);
    try testing.expect(peer.resp(sid_ok).header("x-content-type-options") == null);
}

test "h2c serve: alt_svc rides a handled response and the server's own 500; an entry of error_headers wins there" {
    const gpa = testing.allocator;
    const value = "h3=\":443\"";
    const Case = struct { alt_svc: ?[]const u8, extra: []const http.Header = &.{}, handled: ?[]const u8, own: ?[]const u8 };
    for ([_]Case{
        .{ .alt_svc = value, .handled = value, .own = value },
        .{ .alt_svc = value, .extra = &.{.{ .name = "Alt-Svc", .value = "clear" }}, .handled = value, .own = "clear" },
        .{ .alt_svc = null, .handled = null, .own = null },
        .{ .alt_svc = "", .handled = null, .own = null },
        .{ .alt_svc = "a\r\nx: y", .handled = null, .own = null },
    }) |case| {
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const sid_fail = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/fail"), true);
        const sid_ok = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/hello"), true);
        var out_buf: [8192]u8 = undefined;
        try runOffline(&peer, .{ .handler = testHandler, .alt_svc = case.alt_svc, .error_headers = case.extra }, &out_buf);
        try testing.expectEqual(@as(u16, 500), peer.resp(sid_fail).status);
        for ([_]u31{ sid_fail, sid_ok }, [_]?[]const u8{ case.own, case.handled }) |sid, want| {
            if (want) |w| try testing.expectEqualStrings(w, peer.resp(sid).header("alt-svc").?) else try testing.expectEqual(null, peer.resp(sid).header("alt-svc"));
            var n: usize = 0;
            for (peer.resp(sid).headers.?.fields) |f| n += @intFromBool(std.mem.eql(u8, f.name, "alt-svc"));
            try testing.expectEqual(@as(usize, @intFromBool(want != null)), n);
        }
    }
}

test "h2c serve: what one more request of a connection takes from the allocator" {
    // The blocks `serve` asks for with one request and with two; the difference is what a request costs once
    // the connection has its tables. The request's arena is one of them: the rebuilt header block lies in
    // the slab of the ResponseWriter and the buffers, where it used to be a block of its own.
    var blocks: [2]usize = undefined;
    for (&blocks, [_]usize{ 1, 2 }) |*b, n| {
        var counted: testing.FailingAllocator = .init(testing.allocator, .{});
        var peer: TestPeer = .init(testing.allocator, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        var last: u31 = 0;
        for (0..n) |_| last = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/hello"), true);
        var in: Reader = .fixed(peer.wire.items);
        var out_buf: [8192]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        serve(counted.allocator(), .{ .handler = testHandler }, &in, &out);
        peer.wire.clearRetainingCapacity();
        try peer.feed(out.buffered());
        try testing.expectEqual(@as(u16, 200), peer.resp(last).status);
        try testing.expectEqual(counted.allocated_bytes, counted.freed_bytes);
        b.* = counted.allocations;
    }
    // Six before the header block moved into the slab.
    try testing.expectEqual(@as(usize, 5), blocks[1] - blocks[0]);
}

test "h2c serve: handler error → 500; 404 and HEAD framing (offline)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid_fail = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/fail"), true);
    const sid_404 = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/nope"), true);
    const sid_head = try peer.conn.startStream(&peer.wire, &fieldsFor("HEAD", "/hello"), true);

    var out_buf: [8192]u8 = undefined;
    var log: ErrorLog = .{};
    try runOffline(&peer, .{ .handler = testHandler, .on_error = ErrorLog.record, .on_error_ctx = &log }, &out_buf);
    // `on_error` hears the failed stream once; the 404 and the HEAD are answers, not failures.
    try testing.expectEqual(@as(usize, 1), log.n);
    try testing.expectEqual(Server.ErrorKind.handler_failed, log.events[0].kind);
    try testing.expectEqual(@as(?anyerror, error.Boom), log.events[0].err);
    try testing.expectEqual(@as(u16, 500), log.events[0].status);

    // Handler error: clean 500, the staged partial body is dropped.
    const fail = peer.resp(sid_fail);
    try testing.expectEqual(@as(u16, 500), fail.status);
    try testing.expect(fail.end);
    try testing.expectEqualStrings("Internal Server Error\n", fail.body.items);

    const missing = peer.resp(sid_404);
    try testing.expectEqual(@as(u16, 404), missing.status);
    try testing.expectEqualStrings("not found\n", missing.body.items);

    // HEAD: headers only (Content-Length included), END_STREAM, no DATA.
    const head = peer.resp(sid_head);
    try testing.expectEqual(@as(u16, 200), head.status);
    try testing.expect(head.end);
    try testing.expectEqualStrings("5", head.header("content-length").?);
    try testing.expectEqual(@as(usize, 0), head.body.items.len);
    try testing.expectEqual(@as(u32, 0), head.data_frames);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

fn connectEchoHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (req.method != .connect) {
        rw.setStatus(404);
        return;
    }
    // The tunnel opens with the 2xx head, then each chunk goes back upper-cased.
    rw.setStatus(200);
    try rw.flush();
    var buf: [4]u8 = undefined;
    while (true) {
        const n = req.reader().readSliceShort(&buf) catch return;
        if (n == 0) break;
        for (buf[0..n]) |*b| b.* = std.ascii.toUpper(b.*);
        try rw.writeAll(buf[0..n]);
        try rw.flush();
    }
    try rw.writeAll("!"); // after the client's half-close, our side is still ours
}

test "h2 CONNECT (allow_connect): the stream is a tunnel, the target is the authority" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "backend.example:443" },
    }, false);
    try peer.conn.sendData(&peer.wire, sid, "ping", false);
    try peer.conn.sendData(&peer.wire, sid, "pong", true); // half-close
    // §8.5: :scheme and :path on a CONNECT are malformed.
    const bad = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "x:1" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
    }, true);
    // A CONNECT with no authority is too.
    const bad2 = try peer.conn.startStream(&peer.wire, &.{.{ .name = ":method", .value = "CONNECT" }}, true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = connectEchoHandler, .allow_connect = true }, &out_buf);
    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqualStrings("PINGPONG!", c.body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(bad).rst);
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(bad2).rst);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

fn connectAnswerHandler(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.setHeader("Content-Length", "2");
    try rw.writeAll("ok");
}

test "h2 CONNECT: a 2xx answered without flushing carries no content-length" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "backend.example:443" },
    }, true);
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = connectAnswerHandler, .allow_connect = true }, &out_buf);
    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqual(@as(?[]const u8, null), c.header("content-length"));
    try testing.expectEqualStrings("ok", c.body.items);
}

test "h2c serve: malformed requests → RST_STREAM(PROTOCOL_ERROR), CONNECT → 501, connection survives (offline)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    // No :path (§8.3.1) → malformed → RST_STREAM(PROTOCOL_ERROR) (§8.1.1).
    const sid_nopath = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":authority", .value = "t" },
    }, true);
    // Connection-specific header (§8.2.2) → malformed → reset.
    const sid_connhdr = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/hello" },
        .{ .name = "connection", .value = "keep-alive" },
    }, true);
    // content-length disagreeing with the DATA total (§8.1.1) → reset.
    const sid_badlen = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/echo" },
        .{ .name = "content-length", .value = "99" },
    }, false);
    try peer.conn.sendData(&peer.wire, sid_badlen, "four", true);
    // A method outside the standard set reaches the handler (h1 parity, Go).
    const sid_brew = try peer.conn.startStream(&peer.wire, &fieldsFor("BREW", "/method"), true);
    const sid_trace = try peer.conn.startStream(&peer.wire, &fieldsFor("TRACE", "/method"), true);
    // CONNECT (§8.5: :method + :authority only) asks for a tunnel → 501.
    const sid_connect = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "x:443" },
    }, true);
    // …and a valid request after all of them still gets served.
    const sid_ok = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    // A malformed request gets no response head at all -- the peer would
    // have to guess whether the HEADERS or the RST_STREAM is the answer.
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid_nopath).rst);
    try testing.expectEqual(@as(u16, 0), peer.resp(sid_nopath).status);
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid_connhdr).rst);
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid_badlen).rst);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_brew).status);
    try testing.expectEqualStrings("other|BREW|/method", peer.resp(sid_brew).body.items);
    try testing.expectEqualStrings("trace|TRACE|/method", peer.resp(sid_trace).body.items);
    try testing.expectEqual(@as(u16, 501), peer.resp(sid_connect).status);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_ok).status);
    try testing.expectEqualStrings("hello", peer.resp(sid_ok).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

/// The four pseudo-headers of a GET plus one regular field — the shape every
/// §8.2.1 case below varies one byte of.
fn fieldsWith(path: []const u8, authority: []const u8, name: []const u8, value: []const u8) [5]hpack.Field {
    return .{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = path },
        .{ .name = ":authority", .value = authority },
        .{ .name = name, .value = value },
    };
}

test "h2c serve: RFC 9113 §8.2.1 — a CR/LF/NUL/control byte in a field, or a name that is not a lowercase token, is RST_STREAM(PROTOCOL_ERROR)" {
    // HPACK frames each field by length, so every one of these arrives
    // intact — and each used to be re-serialized into the handler's CRLF
    // header block byte for byte, where `"v\r\nx-injected: PWNED"` became a
    // real `x-injected` header and a CR in a NAME made the original field
    // vanish (measured 2026-09-04, A1 F1). The §8.2.1 rule is now enforced
    // before anything is rebuilt, and the request is malformed (§8.1.1).
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);

    const bad = [_][2][]const u8{
        .{ "x-benign", "v\r\nx-injected: PWNED" }, // CRLF in a value
        .{ "x-benign", "v\nx-injected: PWNED" }, // bare LF in a value
        .{ "x-benign", "v\rx" }, // bare CR in a value
        .{ "x-benign", "v\x00x" }, // NUL in a value
        .{ "x-benign", "v\x7fx" }, // DEL in a value
        .{ "x-benign", " v" }, // leading SP
        .{ "x-benign", "v\t" }, // trailing HTAB
        .{ "a\r\nx-injected2", "PWNED2" }, // CRLF in a name
        .{ "x benign", "v" }, // SP in a name
        .{ "x:benign", "v" }, // ':' in a name
        .{ "X-Benign", "v" }, // uppercase (was the only check, and unguarded)
        .{ "x-b\x80", "v" }, // non-ASCII in a name
    };
    var sids: [bad.len]u31 = undefined;
    for (bad, 0..) |case, i| {
        sids[i] = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", case[0], case[1]), true);
    }
    // The legal shapes right at the edge of the rule still serve: an
    // interior tab, obs-text, an empty value, and every tchar in a name.
    const sid_ok = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", "x-ok!#$%&'*+.^_`|~", "a\tb \xc3\xa9"), true);
    const sid_empty = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", "x-empty", ""), true);

    var out_buf: [16384]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    for (sids, 0..) |sid, i| {
        testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid).rst) catch |err| {
            std.debug.print("case {d} ({s}={s}) was not reset\n", .{ i, bad[i][0], bad[i][1] });
            return err;
        };
        try testing.expectEqual(@as(u16, 0), peer.resp(sid).status);
    }
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_ok).status);
    try testing.expectEqualStrings("path=/headers query= [host=t] [x-ok!#$%&'*+.^_`|~=a\tb \xc3\xa9]", peer.resp(sid_ok).body.items);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_empty).status);
    try testing.expectEqualStrings("path=/headers query= [host=t] [x-empty=]", peer.resp(sid_empty).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2c serve: pseudo-header values are held to the h1 request-line rules — :path/:authority/:method/:scheme with CR/LF/SP/NUL → RST_STREAM(PROTOCOL_ERROR)" {
    // `:path` used to be checked for `target[0] == '/'` and nothing else, so
    // `"/a\r\nX: y\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n"`
    // reached the handler as `req.path` byte for byte — and through
    // `proxy.ProxyHandler`'s request line, the backend as a SECOND request
    // (A1 G1, CRITICAL). The same target on the h1 request line has always
    // been `MalformedHead`; the two paths now share the predicate.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);

    const smuggle = "/a\r\nX-Path-Injected: yes\r\nContent-Length: 0\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal\r\n\r\n";
    const sid_path_crlf = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", smuggle), true);
    const sid_path_lf = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/a\nx"), true);
    const sid_path_sp = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/a HTTP/1.1"), true);
    const sid_path_nul = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/a\x00b"), true);
    const sid_path_hi = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/caf\xc3\xa9"), true);
    const sid_path_fragment = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/headers#/../admin"), true);
    const sid_query_fragment = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/headers?q=1#f"), true);
    const sid_auth_crlf = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/headers" },
        .{ .name = ":authority", .value = "front.example\r\nX-Authority-Injected: yes" },
    }, true);
    const sid_auth_sp = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/headers" },
        .{ .name = ":authority", .value = "a b" },
    }, true);
    const sid_auth_empty = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/headers" },
        .{ .name = ":authority", .value = "" },
    }, true);
    const sid_method = try peer.conn.startStream(&peer.wire, &fieldsFor("GE\r\nT", "/headers"), true);
    const sid_scheme = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "ht tp" },
        .{ .name = ":path", .value = "/headers" },
        .{ .name = ":authority", .value = "t" },
    }, true);
    // Control: the innocent neighbour of every case above still serves.
    const sid_ok = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/headers?q=1"), true);
    const sid_escaped = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/headers?q=%23"), true);

    var out_buf: [16384]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    try testing.expectEqualStrings("path=/headers query=q=%23 [host=t]", peer.resp(sid_escaped).body.items);
    for ([_]u31{ sid_path_crlf, sid_path_lf, sid_path_sp, sid_path_nul, sid_path_hi, sid_path_fragment, sid_query_fragment, sid_auth_crlf, sid_auth_sp, sid_auth_empty, sid_method, sid_scheme }) |sid| {
        try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid).rst);
        try testing.expectEqual(@as(u16, 0), peer.resp(sid).status);
    }
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_ok).status);
    try testing.expectEqualStrings("path=/headers query=q=1 [host=t]", peer.resp(sid_ok).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2c serve: :path gets the h1 path guard — dot segments collapsed, %00 → 400, over the cap → 414, '*' outside OPTIONS → 400" {
    // On h1 these four have been enforced in `serveOne` since the router
    // existed; the h2 `:path` skipped all of them (A1 F13), so
    // `/public/../admin` routed on `..` and `%00` reached the handler.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);

    const sid_dotdot = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/public/../headers?a=1"), true);
    const sid_dot = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/./headers"), true);
    const sid_root_escape = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/../../headers"), true);
    // Percent-encoding is NOT decoded: `%2e%2e` stays a literal segment and
    // must NOT be walked as `..`.
    const sid_pct = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/x/%2e%2e/headers"), true);
    const sid_nul_pct = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/headers%00.txt"), true);
    const sid_nul_pct_uc = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/headers%00"), true);
    var long_path: [2 * 1024 + 1]u8 = undefined;
    @memset(&long_path, 'a');
    long_path[0] = '/';
    const sid_long = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", &long_path), true);
    const sid_star_get = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "*"), true);
    const sid_star_options = try peer.conn.startStream(&peer.wire, &fieldsFor("OPTIONS", "*"), true);

    var out_buf: [16384]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    try testing.expectEqual(@as(u16, 200), peer.resp(sid_dotdot).status);
    try testing.expectEqualStrings("path=/headers query=a=1 [host=t]", peer.resp(sid_dotdot).body.items);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_dot).status);
    try testing.expectEqualStrings("path=/headers query= [host=t]", peer.resp(sid_dot).body.items);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_root_escape).status); // clamped at root
    try testing.expectEqual(@as(u16, 404), peer.resp(sid_pct).status); // `/x/%2e%2e/headers`, literally
    try testing.expectEqual(@as(u16, 400), peer.resp(sid_nul_pct).status);
    try testing.expectEqual(@as(u16, 400), peer.resp(sid_nul_pct_uc).status);
    try testing.expectEqual(@as(u16, 414), peer.resp(sid_long).status);
    try testing.expectEqual(@as(u16, 400), peer.resp(sid_star_get).status);
    try testing.expectEqual(@as(u16, 404), peer.resp(sid_star_options).status); // reached the handler
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2c serve: a request Content-Encoding other than identity is 415 before the handler, as on h1" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);

    const sid_gzip = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", "content-encoding", "gzip"), true);
    const sid_br = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", "content-encoding", "br"), true);
    const sid_list = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", "content-encoding", "gzip, br"), true);
    const sid_identity = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", "content-encoding", "identity"), true);
    const sid_twice = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/headers" },
        .{ .name = ":authority", .value = "t" },
        .{ .name = "content-encoding", .value = "identity" },
        .{ .name = "content-encoding", .value = "gzip" },
    }, true);

    var out_buf: [16384]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    try testing.expectEqual(@as(u16, 415), peer.resp(sid_gzip).status);
    try testing.expectEqual(@as(u16, 415), peer.resp(sid_br).status);
    try testing.expectEqual(@as(u16, 415), peer.resp(sid_list).status);
    try testing.expectEqual(@as(u16, 415), peer.resp(sid_twice).status);
    // The control: identity is a plaintext body and reaches the handler.
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_identity).status);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

/// gzip-compress `plain` into a freshly allocated buffer (caller frees); the
/// shape of `Server`'s own test helper for the h1 decode tests.
fn gzipOf(plain: []const u8) ![]u8 {
    const scratch = try testing.allocator.create(Server.GzipScratch);
    defer testing.allocator.destroy(scratch);
    var aw: Writer.Allocating = try .initCapacity(testing.allocator, 64);
    defer aw.deinit();
    try gzip.initCompress(&scratch.compress, &aw.writer, &scratch.window, .gzip, gzip.levelOptions(6));
    try scratch.compress.writer.writeAll(plain);
    try scratch.compress.finish();
    return testing.allocator.dupe(u8, aw.written());
}

/// A POST to `path` carrying `content-encoding: <coding>`, its body to follow.
fn postEncoded(path: []const u8, coding: []const u8) [5]hpack.Field {
    return .{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = path },
        .{ .name = ":authority", .value = "t" },
        .{ .name = "content-encoding", .value = coding },
    };
}

/// 52 plain bytes: repetitive, so the gzip member is shorter than the text.
const gz_plain = strRepeat("gzipped-body!", 4);

test "h2c serve: a gzip request body is decoded for the handler when max_decompressed_request_bytes is set, as on h1" {
    const gpa = testing.allocator;
    const compressed = try gzipOf(gz_plain);
    defer gpa.free(compressed);
    try testing.expect(compressed.len < gz_plain.len);

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_gzip = try peer.conn.startStream(&peer.wire, &postEncoded("/echo", "gzip"), false);
    try peer.conn.sendData(&peer.wire, sid_gzip, compressed, true);
    const sid_alias = try peer.conn.startStream(&peer.wire, &postEncoded("/echo", "x-gzip"), false);
    try peer.conn.sendData(&peer.wire, sid_alias, compressed, true);
    // Decoding gzip does not open the door to the codings it does not decode.
    const sid_br = try peer.conn.startStream(&peer.wire, &postEncoded("/echo", "br"), false);
    try peer.conn.sendData(&peer.wire, sid_br, compressed, true);
    const sid_plain = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    try peer.conn.sendData(&peer.wire, sid_plain, "as sent", true);

    var out_buf: [16384]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler, .max_decompressed_request_bytes = 1 << 20 }, &out_buf);

    try testing.expectEqual(@as(u16, 200), peer.resp(sid_gzip).status);
    try testing.expectEqualStrings(gz_plain, peer.resp(sid_gzip).body.items);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_alias).status);
    try testing.expectEqualStrings(gz_plain, peer.resp(sid_alias).body.items);
    try testing.expectEqual(@as(u16, 415), peer.resp(sid_br).status);
    try testing.expectEqualStrings("as sent", peer.resp(sid_plain).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2c serve: a gzip request body over the decompressed cap is 413 (zip-bomb guard), the connection lives on" {
    const gpa = testing.allocator;
    const compressed = try gzipOf(gz_plain);
    defer gpa.free(compressed);

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_over = try peer.conn.startStream(&peer.wire, &postEncoded("/echo", "gzip"), false);
    try peer.conn.sendData(&peer.wire, sid_over, compressed, true);
    const sid_after = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var out_buf: [16384]u8 = undefined;
    // 16 < 52 decoded octets: the handler's read fails before it answers.
    try runOffline(&peer, .{ .handler = testHandler, .max_decompressed_request_bytes = 16 }, &out_buf);

    try testing.expectEqual(@as(u16, 413), peer.resp(sid_over).status);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_after).status);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2c serve: verify_inbound_trailer refuses a gzip body whose CRC-32 does not match, and passes a sound one" {
    const gpa = testing.allocator;
    const sound = try gzipOf(gz_plain);
    defer gpa.free(sound);
    const corrupt = try gpa.dupe(u8, sound);
    defer gpa.free(corrupt);
    corrupt[corrupt.len - 8] ^= 0x01; // the trailer's CRC-32, first octet

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_sound = try peer.conn.startStream(&peer.wire, &postEncoded("/echo", "gzip"), false);
    try peer.conn.sendData(&peer.wire, sid_sound, sound, true);
    const sid_corrupt = try peer.conn.startStream(&peer.wire, &postEncoded("/echo", "gzip"), false);
    try peer.conn.sendData(&peer.wire, sid_corrupt, corrupt, true);

    var out_buf: [16384]u8 = undefined;
    try runOffline(&peer, .{
        .handler = testHandler,
        .max_decompressed_request_bytes = 1 << 20,
        .verify_inbound_trailer = true,
    }, &out_buf);

    try testing.expectEqual(@as(u16, 200), peer.resp(sid_sound).status);
    try testing.expectEqualStrings(gz_plain, peer.resp(sid_sound).body.items);
    // Any undecodable body: a generic 500, as on h1.
    try testing.expectEqual(@as(u16, 500), peer.resp(sid_corrupt).status);
}

test "h2c serve: a gzip request body cut short is a 500, not a std flate panic, as on h1" {
    // std 0.16 `flate.Decompress` reaches `unreachable` when its input ends
    // inside a block (see `gzip.PaddedSource`). Every proper prefix, both
    // container modes, plus the whole member as the negative control.
    const gpa = testing.allocator;
    const compressed = try gzipOf(gz_plain);
    defer gpa.free(compressed);
    for ([_]bool{ false, true }) |verify| {
        for (1..compressed.len + 1) |n| {
            var peer: TestPeer = .init(gpa, .{});
            defer peer.deinit();
            try peer.conn.sendPreface(&peer.wire);
            const sid = try peer.conn.startStream(&peer.wire, &postEncoded("/echo", "gzip"), false);
            try peer.conn.sendData(&peer.wire, sid, compressed[0..n], true);
            var out_buf: [16384]u8 = undefined;
            try runOffline(&peer, .{
                .handler = testHandler,
                .max_decompressed_request_bytes = 1 << 20,
                .verify_inbound_trailer = verify,
            }, &out_buf);
            if (n == compressed.len) {
                try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
                try testing.expectEqualStrings(gz_plain, peer.resp(sid).body.items);
            } else {
                testing.expectEqual(@as(u16, 500), peer.resp(sid).status) catch |err| {
                    std.debug.print("verify={} prefix {d}/{d}\n", .{ verify, n, compressed.len });
                    return err;
                };
            }
        }
    }
}

test "h2c serve: a streamed gzip request body is decoded as it lands" {
    const gpa = testing.allocator;
    const compressed = try gzipOf(gz_plain);
    defer gpa.free(compressed);

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &postEncoded("/stream-echo", "gzip"), false);
    // Two DATA frames, split inside the deflate stream.
    const half = compressed.len / 2;
    try peer.conn.sendData(&peer.wire, sid, compressed[0..half], false);
    try peer.conn.sendData(&peer.wire, sid, compressed[half..], true);

    var out_buf: [16384]u8 = undefined;
    var opts = streamOpts();
    opts.max_decompressed_request_bytes = 1 << 20;
    try runOffline(&peer, opts, &out_buf);

    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expectEqualStrings(gz_plain, peer.resp(sid).body.items);
}

test "h2c integration: Server forwards max_decompressed_request_bytes to h2c" {
    // `connMain` builds `h2_server.Options` field by field; a knob it does
    // not copy is silently off on h2 while h1 honours it.
    const gpa = testing.allocator;
    const compressed = try gzipOf(gz_plain);
    defer gpa.free(compressed);
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = Server.init(io, gpa, .{
        .handler = testHandler,
        .enable_h2c = true,
        .max_decompressed_request_bytes = 1 << 20,
    });
    defer server.deinit();
    try bindOrSkip(&server);
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [8192]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &postEncoded("/echo", "gzip"), false);
    try peer.conn.sendData(&peer.wire, sid, compressed, true);
    try peer.sendWire(&sw.interface);
    while (peer.resps.getPtr(sid) == null or !peer.resp(sid).end) {
        try peer.pumpSocket(&sr.interface);
        try peer.sendWire(&sw.interface);
    }
    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expectEqualStrings(gz_plain, peer.resp(sid).body.items);
}

test "h2c serve: a `host` field beside :authority must agree (§8.3.1), is written into the handler's block once, and stands in for a missing :authority" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);

    const sid_agree = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "T.example", "host", "t.example"), true);
    const sid_disagree = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t.example", "host", "other.example"), true);
    const sid_bad_host = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t.example", "host", "a b"), true);
    const sid_host_only = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/headers" },
        .{ .name = "host", .value = "alone.example" },
    }, true);

    var out_buf: [16384]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    try testing.expectEqual(@as(u16, 200), peer.resp(sid_agree).status);
    // One `host` line, spelled as `:authority` sent it — not two.
    try testing.expectEqualStrings("path=/headers query= [host=T.example]", peer.resp(sid_agree).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid_disagree).rst);
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid_bad_host).rst);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_host_only).status);
    try testing.expectEqualStrings("path=/headers query= [host=alone.example]", peer.resp(sid_host_only).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2c serve: h2 content-length is strict 1*DIGIT like h1's (F10) — leading `+`/`-`, embedded `_`, leading zero all rejected" {
    // `h1.parseContentLengthStrict` is called here (h2_server.zig) but had
    // no test on this path — only h1's own parser had one (A1 audit F10,
    // 2026-09-04). Regression M18 (swap it back for `std.fmt.parseInt`)
    // would let all four bad shapes through; this pins the strict parse.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);

    const sid_plus = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", "content-length", "+5"), true);
    const sid_underscore = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", "content-length", "1_0"), true);
    const sid_minus_zero = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", "content-length", "-0"), true);
    const sid_hex = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", "content-length", "0x5"), true);
    const sid_space = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", "content-length", " 5"), true);
    // Positive control: a plain digit string, on an actually-empty body.
    const sid_ok = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", "content-length", "0"), true);

    var out_buf: [16384]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    for ([_]u31{ sid_plus, sid_underscore, sid_minus_zero, sid_hex, sid_space }) |sid| {
        try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid).rst);
    }
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_ok).status);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2c serve: garbage after the preface → GOAWAY (offline)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    // A correct preface magic followed by junk that is not a SETTINGS
    // frame ("GAR…" decodes as an absurd 24-bit length → FRAME_SIZE_ERROR).
    try peer.wire.appendSlice(gpa, h2.preface);
    try peer.wire.appendSlice(gpa, "GARBAGE-GARBAGE-GARBAGE");

    var out_buf: [1024]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.frame_size_error), peer.goaway);
    try testing.expectEqual(@as(usize, 0), peer.resps.count()); // nothing served
}

fn epochForErrorTest(_: ?*anyopaque) i64 {
    return 784111777; // RFC 9110 §5.6.7's example instant
}

test "h2c serve: the codec's own error answers carry date and server, as h1's do (offline)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/drain"), false);
    try peer.conn.sendData(&peer.wire, sid, strRepeat("x", 32), true);

    var out_buf: [2048]u8 = undefined;
    try runOffline(&peer, .{
        .handler = testHandler,
        .max_body_bytes = 8,
        .now = .{ .epochSeconds = epochForErrorTest },
        .server_name = "t/1",
    }, &out_buf);
    const r = peer.resp(sid);
    try testing.expectEqual(@as(u16, 413), r.status);
    try testing.expectEqualStrings("Sun, 06 Nov 1994 08:49:37 GMT", r.header("date").?);
    try testing.expectEqualStrings("t/1", r.header("server").?);
    try testing.expectEqualStrings("text/plain", r.header("content-type").?);
}

test "h2c serve: request body over max_body_bytes → 413, connection closes (offline)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/drain"), false);
    try peer.conn.sendData(&peer.wire, sid, strRepeat("x", 32), true);

    var out_buf: [2048]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler, .max_body_bytes = 8 }, &out_buf);

    const r = peer.resp(sid);
    try testing.expectEqual(@as(u16, 413), r.status);
    try testing.expect(r.end);
    try testing.expectEqualStrings("Content Too Large\n", r.body.items);
    // h1 parity: over-limit body ends the connection (graceful GOAWAY).
    try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.no_error), peer.goaway);

    // Exactly at the cap passes (fresh connection).
    var peer2: TestPeer = .init(gpa, .{});
    defer peer2.deinit();
    try peer2.conn.sendPreface(&peer2.wire);
    const sid2 = try peer2.conn.startStream(&peer2.wire, &fieldsFor("POST", "/drain"), false);
    try peer2.conn.sendData(&peer2.wire, sid2, strRepeat("x", 8), true);
    try runOffline(&peer2, .{ .handler = testHandler, .max_body_bytes = 8 }, &out_buf);
    try testing.expectEqual(@as(u16, 200), peer2.resp(sid2).status);
    try testing.expectEqualStrings("drained 8", peer2.resp(sid2).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer2.goaway);
}

test "h2c serve: max_body_bytes is enforced CONNECTION-WIDE, not per stream (A1 http F2)" {
    // Before this fix, `onData` compared only the RECEIVING job's own bytes
    // to `max_body_bytes`, so with `Limits.max_concurrent_streams` streams
    // each individually under the cap, a connection could buffer that many
    // TIMES the cap at once. Two streams, 5 bytes each, cap 8: neither
    // stream's own total ever crosses 8, but the connection-wide total
    // (10) does the moment the second stream's chunk arrives.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid1 = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/drain"), false);
    try peer.conn.sendData(&peer.wire, sid1, strRepeat("x", 5), false); // 5 bytes, not yet complete
    const sid2 = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/drain"), false);
    try peer.conn.sendData(&peer.wire, sid2, strRepeat("y", 5), true); // 5 alone, but 5+5 > 8 connection-wide
    try peer.conn.sendData(&peer.wire, sid1, "", true); // complete stream 1 at exactly its own 5 bytes

    var out_buf: [2048]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler, .max_body_bytes = 8 }, &out_buf);

    try testing.expectEqual(@as(u16, 200), peer.resp(sid1).status);
    try testing.expectEqualStrings("drained 5", peer.resp(sid1).body.items);
    try testing.expectEqual(@as(u16, 413), peer.resp(sid2).status);
    try testing.expect(peer.resp(sid2).end);
}

test "h2c serve: stream error → RST_STREAM, connection keeps serving (offline)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid1 = try peer.conn.startStream(&peer.wire, &get_fields, true);
    // Crafted DATA on the half-closed stream (the client API refuses to
    // send this, so encode it raw): a stream-scoped STREAM_CLOSED.
    try h2.encodeData(gpa, &peer.wire, sid1, "late", .{});
    // A later request behind the bad frame must still be served.
    const sid3 = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/hello"), true);

    var out_buf: [4096]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    // The poisoned stream was reset with the layer's code…
    try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.stream_closed), peer.resp(sid1).rst);
    // …and the connection lived on to answer the next stream.
    try testing.expectEqual(@as(u16, 200), peer.resp(sid3).status);
    try testing.expectEqualStrings("hello", peer.resp(sid3).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

// ── DoS-hardening attack simulations (offline) ──────────────────────────────

/// Counts invocations through `Request.context` — proves handlers did (not)
/// run under attack, independent of what reached the wire.
fn countingHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    const runs: *usize = @ptrCast(@alignCast(req.context.?));
    runs.* += 1;
    try rw.writeAll("ok");
}

test "h2c serve: rapid reset (CVE-2023-44487) → GOAWAY(ENHANCE_YOUR_CALM), no handler ran" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    // Open-and-immediately-cancel, more times than the budget allows. None
    // of the streams ever completes, so no handler run is legitimate.
    try peer.conn.sendPreface(&peer.wire);
    for (0..6) |_| {
        const sid = try peer.conn.startStream(&peer.wire, &get_fields, false);
        try peer.conn.sendRstStream(&peer.wire, sid, .cancel);
    }

    var handler_runs: usize = 0;
    var out_buf: [4096]u8 = undefined;
    try runOffline(&peer, .{
        .handler = countingHandler,
        .context = &handler_runs,
        .limits = .{ .max_reset_streams = 4 },
    }, &out_buf);

    try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.enhance_your_calm), peer.goaway);
    try testing.expectEqual(@as(usize, 0), handler_runs); // no unbounded work
}

test "h2c serve: CONTINUATION flood (CVE-2024-27316) → GOAWAY(ENHANCE_YOUR_CALM)" {
    const gpa = testing.allocator;
    { // Frame-count flood: endless zero-length CONTINUATIONs, no END_HEADERS.
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        try h2.encodeHeaders(gpa, &peer.wire, 1, &.{}, .{ .end_headers = false });
        for (0..10) |_| try h2.encodeContinuation(gpa, &peer.wire, 1, &.{}, false);
        var out_buf: [1024]u8 = undefined;
        try runOffline(&peer, .{
            .handler = testHandler,
            .limits = .{ .max_continuation_frames = 8 },
        }, &out_buf);
        try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.enhance_your_calm), peer.goaway);
        try testing.expectEqual(@as(usize, 0), peer.resps.count());
    }
    { // Size flood: the reassembled block crosses max_header_block.
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        try h2.encodeHeaders(gpa, &peer.wire, 1, &@as([200]u8, @splat(0)), .{ .end_headers = false });
        try h2.encodeContinuation(gpa, &peer.wire, 1, &@as([200]u8, @splat(0)), false);
        var out_buf: [1024]u8 = undefined;
        try runOffline(&peer, .{
            .handler = testHandler,
            .limits = .{ .max_header_block = 256 },
        }, &out_buf);
        try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.enhance_your_calm), peer.goaway);
    }
}

test "h2c serve: streams over SETTINGS_MAX_CONCURRENT_STREAMS → RST_STREAM(REFUSED_STREAM)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    // Three streams concurrently open against an advertised limit of 2:
    // the third must be refused, the two admitted ones served.
    try peer.conn.sendPreface(&peer.wire);
    const sid1 = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    const sid2 = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    const sid3 = try peer.conn.startStream(&peer.wire, &get_fields, true);
    try peer.conn.sendData(&peer.wire, sid1, "one", true);
    try peer.conn.sendData(&peer.wire, sid2, "two", true);

    var out_buf: [4096]u8 = undefined;
    try runOffline(&peer, .{
        .handler = testHandler,
        .limits = .{ .max_concurrent_streams = 2 },
    }, &out_buf);

    // The server advertised the limit in its SETTINGS…
    try testing.expectEqual(@as(?u32, 2), peer.conn.remote_settings.max_concurrent_streams);
    // …the excess stream was refused (retryable), the connection survived…
    try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.refused_stream), peer.resp(sid3).rst);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
    // …and the admitted streams were served normally.
    try testing.expectEqual(@as(u16, 200), peer.resp(sid1).status);
    try testing.expectEqualStrings("one", peer.resp(sid1).body.items);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid2).status);
    try testing.expectEqualStrings("two", peer.resp(sid2).body.items);
}

test "h2c serve: evict_idle_streams_on_capacity=false (default) still refuses — no behavior change" {
    // Pins that the F11 opt-in defaults to today's exact behavior: two
    // streams parked with HEADERS only (no DATA, no END_STREAM) at a limit
    // of 2, then a third arrives — refused, same as the
    // SETTINGS_MAX_CONCURRENT_STREAMS test above, WITHOUT setting the new
    // field at all (its default is what is under test here).
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid1 = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    _ = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    const sid3 = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var out_buf: [4096]u8 = undefined;
    try runOffline(&peer, .{
        .handler = testHandler,
        .limits = .{ .max_concurrent_streams = 2 },
    }, &out_buf);

    // sid1 is untouched (still parked, no response at all)...
    try testing.expect(!peer.resps.contains(sid1));
    // ...and sid3, the new stream, was refused rather than admitted.
    try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.refused_stream), peer.resp(sid3).rst);
}

test "h2c serve: evict_idle_streams_on_capacity=true evicts the oldest idle, no-progress stream" {
    // F11 (the 2026-09-01 A1 audit): "100 parked HEADERS
    // with no END_STREAM occupy every slot on the connection forever." Two
    // streams open HEADERS only (no DATA, no END_STREAM) against a limit of
    // 2 -- exactly that shape. A third, COMPLETE stream must evict the
    // OLDEST parked one (sid1) rather than being refused.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid1 = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    const sid2 = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    const sid3 = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var out_buf: [4096]u8 = undefined;
    try runOffline(&peer, .{
        .handler = testHandler,
        .limits = .{ .max_concurrent_streams = 2, .evict_idle_streams_on_capacity = true },
    }, &out_buf);

    // sid1 (the oldest, still-parked stream) was evicted, retryable...
    try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.refused_stream), peer.resp(sid1).rst);
    // ...sid2 is untouched -- it never got DATA/END_STREAM either, so it is
    // STILL parked and got no response at all. This is what pins "oldest",
    // not just any idle job: if eviction picked sid2 instead, this would
    // fail.
    try testing.expect(!peer.resps.contains(sid2));
    // ...and sid3 was admitted into the freed slot and served normally.
    try testing.expectEqual(@as(u16, 200), peer.resp(sid3).status);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2c serve: evict_idle_streams_on_capacity=true never evicts a stream that received body bytes" {
    // The eviction candidate set is "no progress at all" -- a stream that
    // has received even one DATA byte is excluded, even though it is not
    // yet complete/dispatched. Two streams at the limit: sid1 got a DATA
    // frame (no END_STREAM yet), sid2 is fully parked (HEADERS only). A
    // third stream should evict sid2 (the genuinely idle one), not sid1.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid1 = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    try peer.conn.sendData(&peer.wire, sid1, "partial", false); // progress, not complete
    const sid2 = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    const sid3 = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var out_buf: [4096]u8 = undefined;
    try runOffline(&peer, .{
        .handler = testHandler,
        .limits = .{ .max_concurrent_streams = 2, .evict_idle_streams_on_capacity = true },
    }, &out_buf);

    // sid1 (has body bytes, not idle) is untouched -- no response at all...
    try testing.expect(!peer.resps.contains(sid1));
    // ...sid2 (genuinely idle) was evicted instead...
    try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.refused_stream), peer.resp(sid2).rst);
    // ...and sid3 was admitted.
    try testing.expectEqual(@as(u16, 200), peer.resp(sid3).status);
}

test "h2c serve: PING flood → GOAWAY(ENHANCE_YOUR_CALM)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    for (0..20) |_| try peer.conn.sendPing(&peer.wire, @splat(0xaa));

    var out_buf: [2048]u8 = undefined;
    try runOffline(&peer, .{
        .handler = testHandler,
        .limits = .{ .max_unproductive_frames = 8 },
    }, &out_buf);
    try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.enhance_your_calm), peer.goaway);
}

test "h2c serve: total-streams cap → graceful GOAWAY(NO_ERROR) after serving" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid1 = try peer.conn.startStream(&peer.wire, &get_fields, true);
    const sid2 = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var out_buf: [4096]u8 = undefined;
    try runOffline(&peer, .{
        .handler = testHandler,
        .limits = .{ .max_streams_per_connection = 2 },
    }, &out_buf);

    // Both requests were answered, then the connection retired NO_ERROR —
    // a well-behaved client simply reconnects.
    try testing.expectEqual(@as(u16, 200), peer.resp(sid1).status);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid2).status);
    try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.no_error), peer.goaway);
}

test "h2c serve: a client GOAWAY is answered with ours once its streams are served (§6.8)" {
    // Found by h2spec 3.8/1 and 7/1 (tools/interop.zig): after the peer's
    // GOAWAY the session returned without one of its own. §6.8: an endpoint
    // SHOULD send GOAWAY before closing, so a request racing the close is
    // known to be unprocessed. The client's own stream is still served.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &get_fields, true);
    try peer.conn.sendGoaway(&peer.wire, .no_error, "");

    var out_buf: [4096]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.no_error), peer.goaway);
}

test "h2c serve: legit request with CONTINUATIONs under the limit succeeds" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    // Force the client to fragment its header block into CONTINUATIONs
    // (test-only: a real peer could never advertise a max_frame_size < 16384).
    peer.conn.remote_settings.max_frame_size = 16;
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var out_buf: [4096]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf); // default limits

    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expectEqualStrings("hello", peer.resp(sid).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

// ── response trailers (RFC 9113 §8.1) ───────────────────────────────────────

test "h2: a server_name that cannot go on the wire is dropped once, not sent and not fatal" {
    // `setHeader` rejects CR/LF/NUL/control bytes at set time and is the only way into the
    // header table, so nothing a HANDLER sets can arrive malformed.
    // `server_name` comes straight from the caller and never goes through it --
    // and it used to be checked anyway, by accident, because the head was
    // serialised and parsed back. It is not serialised any more, so `serve`
    // checks it once per connection: the banner is dropped, the response is
    // served, and no second field appears out of the CRLF.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{
        .handler = testHandler,
        .server_name = "app\r\nx-injected: yes",
    }, &out_buf);

    const c = peer.resps.getPtr(sid) orelse return error.NoResponse;
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqualStrings("hello", c.body.items);
    // Neither the banner nor anything the CRLF could have framed out of it.
    try testing.expect(c.header("server") == null);
    try testing.expect(c.header("x-injected") == null);
}

fn reflectControlByteHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    _ = req;
    // What a handler reflecting a decoded `?q=a%01b` / `%7f` would pass.
    for ([_][]const u8{ "a\x01b", "a\x7fb", "\x1f" }) |v| {
        try testing.expectError(error.InvalidHeader, rw.setHeader("X-Query", v));
    }
    try rw.setHeader("X-Query", "a\tb");
    try rw.writeAll("ok");
}

test "h2: a control byte a handler reflects is refused by setHeader, not asserted on by the framer" {
    // setHeader used to refuse only CR/LF/NUL, while the h2 framer asserts the
    // full RFC 9110 §5.5 predicate: a reflected 0x01 panicked in ReleaseSafe.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = reflectControlByteHandler }, &out_buf);

    const c = peer.resps.getPtr(sid) orelse return error.NoResponse;
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqualStrings("a\tb", c.header("x-query").?);
    try testing.expectEqualStrings("ok", c.body.items);
}

test "h2: an uppercase field name from the handler reaches the wire lowercased (§8.2.1)" {
    // The handler sets `Content-Type`; h2 forbids uppercase in a field name.
    // The lowering happens in the response writer's own header storage, which
    // is the only memory it is allowed to write to -- hence a test that reads
    // the name off the wire rather than trusting the call.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    const c = peer.resps.getPtr(sid) orelse return error.NoResponse;
    const hl = c.headers orelse return error.NoHeaders;
    var saw = false;
    for (hl.fields) |f| {
        for (f.name) |ch| try testing.expect(!std.ascii.isUpper(ch));
        if (std.mem.eql(u8, f.name, "content-type")) saw = true;
    }
    try testing.expect(saw);
}

test "h2: a mixed-case name set with setHeaderStatic reaches the wire lowercased, and the literal is untouched" {
    // The head lowers names in the writer's own storage. A static name is NOT
    // in that storage -- it is a string literal, read-only memory -- and the
    // first version asserted it never would be: one POST to a GET-only server
    // (whose 405 sets `Allow` this way) took a web-server consumer process down, an assert in
    // Debug and a write into .rodata in ReleaseFast.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/static-name"), true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 405), c.status);
    try testing.expectEqualStrings("GET, HEAD", c.header("allow").?);
    const hl = c.headers orelse return error.NoHeaders;
    for (hl.fields) |f| for (f.name) |ch| try testing.expect(!std.ascii.isUpper(ch));
}

test "h2: response trailers are a HEADERS frame AFTER the DATA frames (§8.1)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/outtrailers"), true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqualStrings("hello", c.body.items);
    // The h1 chunked framing does NOT cross over: only the frame layer
    // delimits an h2 body.
    try testing.expectEqual(@as(?[]const u8, null), c.header("transfer-encoding"));
    // The advert does cross over (lowercased, §8.2.1).
    try testing.expectEqualStrings("X-Checksum, X-Rows", c.header("trailer").?);

    // The three END_STREAM placements, which is the whole framing rule:
    // not on the response HEADERS, not on the last DATA frame, only on the
    // trailer HEADERS. Leave it on DATA and a real peer (nghttp2) drops the
    // trailer frame without complaining — a failure mode that produces no
    // error anywhere, which is exactly why it is asserted explicitly.
    try testing.expect(!c.headers_end_stream);
    try testing.expect(!c.data_end_stream);
    try testing.expect(c.trailers_end_stream);

    try testing.expect(c.trailers != null);
    try testing.expect(c.data_frames_before_trailers > 0); // after the body, not before
    try testing.expectEqualStrings("deadbeef", c.trailer("x-checksum").?);
    try testing.expectEqualStrings("3", c.trailer("x-rows").?);
    // Lowercase on the wire, so the mixed-case handler spelling is gone.
    try testing.expectEqual(@as(?[]const u8, null), c.trailer("X-Checksum"));
    try testing.expect(c.end);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2: trailers on an empty body send no DATA frame at all" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/outtrailers-empty"), true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqual(@as(u32, 0), c.data_frames);
    // Without trailers this response would have been a single HEADERS with
    // END_STREAM; the trailer section moves the flag one frame later.
    try testing.expect(!c.headers_end_stream);
    try testing.expect(c.trailers_end_stream);
    try testing.expectEqualStrings("deadbeef", c.trailer("x-checksum").?);
    try testing.expect(c.end);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

/// A trailer line of 64 KiB and over, by a relay, or an ordinary answer.
fn longTrailerHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.writeAll("ok");
    if (std.mem.eql(u8, req.path, "/body")) try rw.flush();
    if (std.mem.eql(u8, req.path, "/")) return;
    const value: [64 * 1024]u8 = @splat('v');
    try rw.endWithTrailers(&.{.{ .name = "x-long", .value = &value }});
}

test "h2: a trailer too long for the framing ends its stream, not the connection" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    // With a part of the body on the wire before, and with nothing.
    const paths = [_][]const u8{ "/", "/body", "/", "/head", "/" };
    var ids: [paths.len]u31 = undefined;
    for (&ids, paths) |*id, path| id.* = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", path), true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = longTrailerHandler }, &out_buf);

    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
    for ([_]u31{ ids[1], ids[3] }) |id| {
        try testing.expectEqual(h2.ErrorCode.internal_error, peer.resp(id).rst.?);
        try testing.expect(peer.resp(id).trailers == null);
    }
    for ([_]u31{ ids[0], ids[2], ids[4] }) |id| {
        try testing.expectEqualStrings("ok", peer.resp(id).body.items);
        try testing.expect(peer.resp(id).end);
    }
}

test "h2: a response without trailers is byte-framed exactly as before" {
    // Regression guard for the END_STREAM plumbing: the no-trailer path must
    // still put END_STREAM on the last DATA frame.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expect(c.trailers == null);
    try testing.expect(c.data_end_stream);
    try testing.expect(c.end);
}

test "h2: incoming request trailers reach the handler (§8.1 read side)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/reqtrailers"), false);
    try peer.conn.sendData(&peer.wire, sid, "Wikipedia", false);
    // The trailer section: a second HEADERS frame carrying END_STREAM.
    try peer.conn.sendHeaders(&peer.wire, sid, &.{
        .{ .name = "x-checksum", .value = "deadbeef" },
        .{ .name = "x-rows", .value = "2" },
    }, true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    // Same `Request.trailer` surface the h1 chunked path uses, and the
    // case-insensitive lookup hides h2's lowercase wire names.
    try testing.expectEqualStrings("trailer=deadbeef count=2", c.body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2: a request trailer section that breaks the rules makes the request malformed (§8.1, §8.2)" {
    // Pseudo-header fields have no place in it, and a late `:path` would be a
    // routing override; the fields are re-serialized into `Request.trailer`'s
    // CRLF form, so a CR/LF in a value is an injection. The handler never sees
    // such a request, and the connection goes on.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const bad = [_]hpack.Field{
        .{ .name = ":path", .value = "/admin" },
        .{ .name = "", .value = "v" },
        .{ .name = "x-a", .value = "deadbeef\r\nx-injected: yes" },
        .{ .name = "X-Checksum", .value = "deadbeef" },
        .{ .name = "connection", .value = "close" },
        .{ .name = "te", .value = "gzip" },
    };
    var sids: [bad.len + 1]u31 = undefined;
    for (&sids, 0..) |*sid, i| {
        sid.* = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/reqtrailers"), false);
        try peer.conn.sendData(&peer.wire, sid.*, "Wikipedia", false);
        const good: hpack.Field = .{ .name = "x-checksum", .value = "deadbeef" };
        try peer.conn.sendHeaders(&peer.wire, sid.*, if (i < bad.len) &.{ good, bad[i] } else &.{good}, true);
    }
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);
    for (bad, sids[0..bad.len]) |f, sid| {
        errdefer std.debug.print("trailer '{s}'\n", .{f.name});
        const c = peer.resp(sid);
        try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), c.rst);
        try testing.expectEqual(@as(u16, 0), c.status);
    }
    try testing.expectEqualStrings("trailer=deadbeef count=1", peer.resp(sids[bad.len]).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

// ── incremental request body (Options.stream_request) ───────────────────────

/// The offline harness plus the streaming opt-in.
/// A request body past half the default window (32 767) and inside it: big
/// enough that the WINDOW_UPDATE coalescing (`Session.shouldSendCredit`) has
/// to send what a test observes, small enough to need no credit to arrive.
const coalesce_body_len = 40_000;

fn streamOpts() Options {
    return .{ .handler = testHandler, .stream_request = streamRoutes };
}

test "h2 streaming request: the handler runs at HEADERS, before END_STREAM" {
    // The decisive observation, and the one a "dispatch at END_STREAM after
    // all" mutation cannot survive: END_STREAM is NEVER sent on this stream,
    // so a request that has to be complete before the handler sees it can
    // never be answered at all.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-partial"), false);
    try peer.conn.sendData(&peer.wire, sid, "0123456789abcdef", false); // no END_STREAM

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, streamOpts(), &out_buf);

    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqualStrings("took 10", c.body.items);
    // …and the same request on the buffered surface is answered by nothing,
    // which is what makes the assertion above about *timing* rather than
    // about the route existing.
    var peer2: TestPeer = .init(gpa, .{});
    defer peer2.deinit();
    try peer2.conn.sendPreface(&peer2.wire);
    const sid2 = try peer2.conn.startStream(&peer2.wire, &fieldsFor("POST", "/echo"), false);
    try peer2.conn.sendData(&peer2.wire, sid2, "0123456789abcdef", false);
    try runOffline(&peer2, .{ .handler = testHandler }, &out_buf);
    try testing.expectEqual(@as(usize, 0), peer2.resps.count());
}

test "h2 streaming request: the WINDOW_UPDATE of the stream follows consumption, the connection's arrival" {
    // Crediting the STREAM on arrival is consistent with everything our own
    // loopback can see. Only the split between the two windows, computed from
    // the frames actually on the wire, tells it apart.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-partial"), false);
    // Past half the window, so the coalescing (`shouldSendCredit`) cannot
    // hide what an arrival-driven policy would send.
    const body = try gpa.alloc(u8, coalesce_body_len);
    defer gpa.free(body);
    @memset(body, 'x');
    try peer.conn.sendData(&peer.wire, sid, body, false);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, streamOpts(), &out_buf);

    try testing.expectEqualStrings("took 10", peer.resp(sid).body.items);
    // 40 000 octets arrived; the handler took 10. Stream-level credit is
    // what says "send me more on THIS stream", and only 10 were freed --
    // too little to be worth a frame: arrival-driven crediting would have
    // sent at least half the window here.
    try testing.expectEqual(@as(u64, 0), peer.streamCredit(sid));
    // The connection's window gets the first two frames of 16 384 back, half
    // of it, in ONE frame; the third is not worth another one.
    try testing.expectEqual(@as(u64, 2 * 16_384), peer.wu_conn);
    try testing.expectEqual(@as(usize, 1), peer.windowUpdateFrames(0));
    // §8.1: the response was complete while the request body was not, so the
    // peer is told to stop — with NO_ERROR, which is not a failure.
    try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.no_error), peer.resp(sid).rst);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2 streaming request: a handler that never reads does not wedge the connection" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-ignore"), false);
    const body = try gpa.alloc(u8, coalesce_body_len); // past half the window
    defer gpa.free(body);
    @memset(body, 'y');
    try peer.conn.sendData(&peer.wire, sid, body, false); // never ended
    // A second stream behind it must still be served.
    const sid2 = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, streamOpts(), &out_buf);

    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expectEqualStrings("ignored", peer.resp(sid).body.items);
    // Not one octet was consumed, so not one octet of STREAM credit was
    // returned — the peer is not invited to send more into a body nobody is
    // reading. The connection window, which every other stream shares, is
    // opened again instead, by all but what is not worth a frame.
    try testing.expectEqual(@as(u64, 0), peer.streamCredit(sid));
    try testing.expectEqual(@as(u64, 2 * 16_384), peer.wu_conn);
    // …and before the response HEADERS: it does not wait for the handler.
    const wu_at = peer.indexOfFirstConnWindowUpdate().?;
    const resp_at = peer.indexOfFirstHeaders(sid).?;
    try testing.expect(wu_at < resp_at);
    // The connection lived on and answered the next request.
    try testing.expectEqual(@as(u16, 200), peer.resp(sid2).status);
    try testing.expectEqualStrings("hello", peer.resp(sid2).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2 streaming request: trailers reach the same Request.trailer surface" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-count"), false);
    try peer.conn.sendData(&peer.wire, sid, "Wikipedia", false);
    // The trailer section arrives *after* the body, which on this surface
    // means after the handler has already started reading (§8.1).
    try peer.conn.sendHeaders(&peer.wire, sid, &.{
        .{ .name = "x-checksum", .value = "deadbeef" },
    }, true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, streamOpts(), &out_buf);

    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqualStrings("streamed 9 in 1 reads trailer=deadbeef", c.body.items);
    // All 9 octets were consumed, but 9 octets of credit are not worth a
    // frame (`shouldSendCredit`): the peer still has nearly the whole window.
    try testing.expectEqual(@as(u64, 0), peer.wu_conn);
    try testing.expectEqual(@as(u64, 0), peer.streamCredit(sid));
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2 streaming request: a stream that has ended gets no credit, the connection does" {
    // Every octet arrives (END_STREAM included) before the handler reads, on a
    // stream that can never receive again: credit there is dead weight (the
    // same corollary `h2_client.readBody` states). Past half the window, so the
    // coalesced credit of the connection does go out.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-count"), false);
    const body = try gpa.alloc(u8, coalesce_body_len);
    defer gpa.free(body);
    @memset(body, 'w');
    try peer.conn.sendData(&peer.wire, sid, body, true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, streamOpts(), &out_buf);

    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    if (!std.mem.startsWith(u8, c.body.items, "streamed 40000 in ")) {
        std.debug.print("unexpected body: '{s}'\n", .{c.body.items});
        return error.TestUnexpectedResult;
    }
    // The whole body is parsed in one batch here, so the update goes out
    // once the credit reaches the peer's remaining room (65 535 - 40 000);
    // never more than arrived.
    try testing.expect(peer.wu_conn >= h2.default_initial_window_size - coalesce_body_len);
    try testing.expect(peer.wu_conn <= coalesce_body_len);
    try testing.expectEqual(@as(u64, 0), peer.streamCredit(sid));
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2 streaming request: credit that finds no memory for its frame stays owed, and is offered again before anybody waits" {
    // Who offers it again: with a dispatcher the next section of a handler,
    // which sends it too, since the connection's task may be in its read; else
    // the connection's task before it waits for the client.
    for ([_]enum { handler, owner }{ .handler, .owner }) |who| {
        errdefer std.debug.print("offered again by the {t}\n", .{who});
        var counted: testing.FailingAllocator = .init(testing.allocator, .{});
        const gpa = counted.allocator();
        var peer: TestPeer = .init(testing.allocator, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-count"), false);
        const body = try testing.allocator.alloc(u8, coalesce_body_len);
        defer testing.allocator.free(body);
        @memset(body, 'w');
        try peer.conn.sendData(&peer.wire, sid, body, false);

        // A client that has ended: nothing more comes from it.
        var in: Reader = .fixed("x");
        in.toss(1);
        var sent: [64]u8 = undefined;
        var out: Writer = .fixed(&sent);
        // Nothing unread is given back before a handler took it: the
        // connection's credit waits for the same call as the stream's.
        var opts = streamOpts();
        opts.limits.max_unread = 0;
        var s: Session = .{ .gpa = gpa, .opts = opts, .in = &in, .out = &out, .gate = .init(null), .conn = .init(gpa, .server, connOptions(opts)) };
        defer s.deinit();
        try s.conn.recv(peer.wire.items, &s.wire, &s.events);
        s.processEvents();
        const full = h2.default_initial_window_size;
        try testing.expectEqual(@as(usize, coalesce_body_len), s.conn_unsent);
        try testing.expectEqual(@as(usize, coalesce_body_len), s.jobs.getPtr(sid).?.owed);
        // What the session said so far has left, and took its memory along.
        s.wire.clearAndFree(gpa);

        if (who == .handler) {
            s.gate.threaded = true;
            s.gate.leave = Session.leaveHandler;
        }

        // The handler takes all of it, and no frame finds memory: not in its
        // section, and not at the end of it.
        counted.fail_index = counted.alloc_index;
        s.gate.lock();
        s.credit(sid, coalesce_body_len);
        s.gate.unlock();
        try testing.expect(s.credit_lost);
        try testing.expectEqual(@as(usize, 0), out.buffered().len);
        try testing.expectEqual(@as(usize, 0), s.wire.items.len);
        // Neither window was raised for a frame that does not exist, and both
        // know what they are owed.
        try testing.expectEqual(@as(i64, full - coalesce_body_len), s.conn.conn_recv_window);
        try testing.expectEqual(@as(i64, full - coalesce_body_len), s.conn.stream(sid).?.recv_window);
        try testing.expectEqual(@as(usize, coalesce_body_len), s.conn_unsent);
        try testing.expectEqual(@as(usize, coalesce_body_len), s.jobs.getPtr(sid).?.unsent);
        s.checkCredit();

        counted.fail_index = std.math.maxInt(usize);
        switch (who) {
            // Its next section, whatever it is for: nobody else sends here.
            .handler => {
                s.gate.lock();
                s.gate.unlock();
            },
            // The client has ended, so its turn ends there, with all sent.
            .owner => try testing.expectError(error.Closed, s.pump()),
        }
        try testing.expect(!s.credit_lost);
        try testing.expectEqual(@as(i64, full), s.conn.conn_recv_window);
        try testing.expectEqual(@as(i64, full), s.conn.stream(sid).?.recv_window);
        try testing.expectEqual(@as(usize, 0), s.conn_unsent);
        try testing.expectEqual(@as(usize, 0), s.jobs.getPtr(sid).?.unsent);
        // Two WINDOW_UPDATE frames: the connection's, then the stream's.
        var want: [26]u8 = undefined;
        for ([_]u31{ 0, sid }, 0..) |id, i| {
            const frame = want[i * 13 ..][0..13];
            frame[0..4].* = .{ 0, 0, 4, 8 };
            frame[4] = 0;
            std.mem.writeInt(u32, frame[5..9], id, .big);
            std.mem.writeInt(u32, frame[9..13], coalesce_body_len, .big);
        }
        try testing.expectEqualSlices(u8, &want, out.buffered());
    }
}

test "h2 streaming request: lost credit is offered again to a response left open while its request goes on, and to no request that ended or was given up" {
    const Case = enum { complete, rst, open, open_ended };
    for ([_]Case{ .complete, .rst, .open, .open_ended }) |case| {
        errdefer std.debug.print("case: {t}\n", .{case});
        var counted: testing.FailingAllocator = .init(testing.allocator, .{});
        const gpa = counted.allocator();
        var peer: TestPeer = .init(testing.allocator, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-count"), false);
        const body = try testing.allocator.alloc(u8, coalesce_body_len);
        defer testing.allocator.free(body);
        @memset(body, 'w');
        try peer.conn.sendData(&peer.wire, sid, body, false);

        var in: Reader = .fixed("x");
        in.toss(1);
        var sent: [64]u8 = undefined;
        var out: Writer = .fixed(&sent);
        var opts = streamOpts();
        opts.limits.max_unread = 0;
        var s: Session = .{ .gpa = gpa, .opts = opts, .in = &in, .out = &out, .gate = .init(null), .conn = .init(gpa, .server, connOptions(opts)) };
        defer s.deinit();
        try s.conn.recv(peer.wire.items, &s.wire, &s.events);
        s.processEvents();
        s.wire.clearAndFree(gpa);
        const full = h2.default_initial_window_size;
        const job = s.jobs.getPtr(sid).?;
        // WINDOW_UPDATE for all of the body; its stream is filled in below.
        var frame: [13]u8 = undefined;
        frame[0..5].* = .{ 0, 0, 4, 8, 0 };
        std.mem.writeInt(u32, frame[9..13], coalesce_body_len, .big);

        s.gate.lock();
        defer s.gate.unlock();
        switch (case) {
            .complete, .rst => {
                // The handler took the body, and no frame found memory.
                counted.fail_index = counted.alloc_index;
                s.credit(sid, coalesce_body_len);
                counted.fail_index = std.math.maxInt(usize);
                try testing.expect(s.credit_lost);
                try testing.expectEqual(@as(usize, coalesce_body_len), job.unsent);
                // The client can send no more on the stream: what its window
                // is owed is dead weight (§6.9).
                if (case == .complete) job.complete = true else job.rst = true;
                s.grantAgain();
                // The connection's alone.
                std.mem.writeInt(u32, frame[5..9], 0, .big);
                try testing.expectEqualSlices(u8, &frame, s.wire.items);
                try testing.expectEqual(@as(i64, full - coalesce_body_len), s.conn.stream(sid).?.recv_window);
            },
            .open, .open_ended => {
                // The body is with a response left open, nothing of it taken:
                // the connection's window is owed nothing yet.
                try s.detached.append(gpa, .{ .id = sid, .incomplete = case == .open, .allowed = 0, .unsent = coalesce_body_len, .remaining = null });
                s.credit_lost = true;
                s.grantAgain();
                const open = &s.detached.items[0];
                if (case == .open) {
                    std.mem.writeInt(u32, frame[5..9], sid, .big);
                    try testing.expectEqualSlices(u8, &frame, s.wire.items);
                    try testing.expectEqual(@as(usize, 0), open.unsent);
                    try testing.expectEqual(@as(i64, full), s.conn.stream(sid).?.recv_window);
                } else {
                    try testing.expectEqual(@as(usize, 0), s.wire.items.len);
                    try testing.expectEqual(@as(usize, coalesce_body_len), open.unsent);
                }
            },
        }
        try testing.expect(!s.credit_lost);
    }
}

test "h2 streaming request: max_body_bytes → 413, the connection survives" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-count"), false);
    try peer.conn.sendData(&peer.wire, sid, strRepeat("z", 32), true);
    const sid2 = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var out_buf: [8192]u8 = undefined;
    var opts = streamOpts();
    opts.max_body_bytes = 8;
    try runOffline(&peer, opts, &out_buf);

    // Same status as the buffered surface, reached the other way round: the
    // read fails at the cap instead of the body being weighed before dispatch.
    try testing.expectEqual(@as(u16, 413), peer.resp(sid).status);
    try testing.expectEqualStrings("Content Too Large\n", peer.resp(sid).body.items);
    // Unlike the buffered surface this does NOT have to end the connection:
    // the rest of the body is bounded by the window we are no longer
    // replenishing, so the stream can simply be abandoned.
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid2).status);
}

test "h2 streaming request: content-length disagreeing with the DATA total fails the stream" {
    // §8.1.1. The streaming surface cannot know the total up front, so the rule
    // is enforced as the octets arrive.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/stream-count" },
        .{ .name = "content-length", .value = "99" },
    }, false);
    try peer.conn.sendData(&peer.wire, sid, "four", true);

    var out_buf: [4096]u8 = undefined;
    try runOffline(&peer, streamOpts(), &out_buf);

    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid).rst);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2 streaming request: opting one route in leaves every other route buffered" {
    // Requirement: the buffered surface must be preserved *exactly* for
    // anything that did not opt in, on a server where the opt-in is enabled.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    // `/echo` is not a `/stream-*` route: it must still get the
    // RST_STREAM(PROTOCOL_ERROR) that only a fully collected body can
    // produce (§8.1.1) -- the content-length check needs the whole body.
    const sid_bad = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/echo" },
        .{ .name = "content-length", .value = "99" },
    }, false);
    try peer.conn.sendData(&peer.wire, sid_bad, "four", true);
    const sid_ok = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/drain"), false);
    // Two parts, so the credit for the first is observable while the body
    // is still open; the first is past half the window, so the coalescing
    // (`shouldSendCredit`) sends it.
    const first = try gpa.alloc(u8, coalesce_body_len);
    defer gpa.free(first);
    @memset(first, 'b');
    try peer.conn.sendData(&peer.wire, sid_ok, first, false);
    try peer.conn.sendData(&peer.wire, sid_ok, " still", true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, streamOpts(), &out_buf);

    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid_bad).rst);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_ok).status);
    try testing.expectEqualStrings("drained 40006", peer.resp(sid_ok).body.items);
    // A buffered body is still credited on ARRIVAL: stream credit was handed
    // back while the request was still incomplete and no handler had run,
    // so nothing had consumed it. It has to work this way --
    // consumption-driven crediting here would withhold exactly the credit
    // the peer needs to send the END_STREAM the dispatch waits for, and
    // deadlock every upload above the initial window. (The frames are
    // 16 384 octets, the default SETTINGS_MAX_FRAME_SIZE: the second one
    // crosses half the window.)
    try testing.expectEqual(@as(u64, 2 * 16_384), peer.streamCredit(sid_ok));
    // The connection credit went out at the same crossing: the 4 octets the
    // malformed stream sent before its reset plus the same two frames. The
    // rest stays coalesced (below half the window).
    try testing.expectEqual(@as(u64, 4 + 2 * 16_384), peer.wu_conn);
}

// ── incremental response body ───────────────────────────────────────────────

test "h2 streaming response: body reaches the wire before the handler returns" {
    // `/bigfail` writes 8 KiB (past `response_buffer_size`) and only then
    // fails. If the response were staged whole, nothing would have been sent
    // and the failure would be rewritten into a clean 500 — which is exactly
    // what `/fail` (7 bytes, still inside the buffer) still gets. Here the
    // head and part of the body are already gone, so the only honest answer
    // left is to kill the stream.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/bigfail"), true);

    var out_buf: [32768]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status); // the head went out as 200
    try testing.expect(c.body.items.len != 0);
    try testing.expect(std.mem.startsWith(u8, long_body, c.body.items));
    try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.internal_error), c.rst);
    // Just this stream died; the connection is fine.
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2 streaming response: a body inside the buffer is framed exactly as before" {
    // The lookahead in `Framer` exists for this: a response that fits
    // `response_buffer_size` must still be HEADERS + ONE DATA frame carrying
    // END_STREAM, byte for byte what the stage-then-re-frame path produced.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    const c = peer.resp(sid);
    try testing.expectEqualStrings("hello", c.body.items);
    try testing.expectEqual(@as(u32, 1), c.data_frames);
    try testing.expect(!c.headers_end_stream);
    try testing.expect(c.data_end_stream);
    try testing.expectEqualStrings("5", c.header("content-length").?);
}

/// A handler with one route more than `testHandler`: `/bulk`, a body far
/// past `Session.direct_data_min`, in a byte no frame header starts with.
const Bulk = struct {
    const body: [60_000]u8 = @splat('Z');

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        if (std.mem.eql(u8, req.path, "/bulk")) return rw.writeAll(&body);
        // Twice over: past the connection window as well as a stream one.
        if (std.mem.eql(u8, req.path, "/bulk2")) {
            try rw.writeAll(&body);
            return rw.writeAll(&body);
        }
        return testHandler(req, rw);
    }
};

/// A socket stand-in that keeps everything the server wrote and counts the
/// octets that reached it as whole slices of `Bulk.body` octets: DATA
/// payload handed over directly. A spill of `wire` never counts -- every
/// staged block starts with a frame header, and no header is all 'Z'.
const DirectSpy = struct {
    interface: Writer,
    sink: std.ArrayList(u8) = .empty,
    direct: usize = 0,

    fn init(buffer: []u8) DirectSpy {
        return .{ .interface = .{ .vtable = &.{ .drain = drain }, .buffer = buffer } };
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const s: *DirectSpy = @alignCast(@fieldParentPtr("interface", w));
        s.sink.appendSlice(testing.allocator, w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        var n: usize = 0;
        for (data, 0..) |d, i| {
            const times = if (i == data.len - 1) splat else 1;
            for (0..times) |_| {
                s.sink.appendSlice(testing.allocator, d) catch return error.WriteFailed;
                n += d.len;
            }
            if (d.len >= Session.direct_data_min and std.mem.allEqual(u8, d, 'Z'))
                s.direct += d.len;
        }
        return n;
    }
};

test "h2 direct DATA: a large response bypasses the staging buffer, in order with the frames staged before and after it (offline)" {
    // Stream A is the large one; a PING rides between the two requests, so
    // its ACK is staged in `wire` when A's first direct write happens; B is
    // small and staged normally after A. The direct path must spill `wire`
    // first -- otherwise A's DATA would overtake its own HEADERS.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    try peer.conn.sendPreface(&peer.wire);
    const sid_a = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/bulk"), true);
    try peer.conn.sendPing(&peer.wire, .{ 1, 2, 3, 4, 5, 6, 7, 8 });
    const sid_b = try peer.conn.startStream(&peer.wire, &get_fields, true);

    var in: Reader = .fixed(peer.wire.items);
    var buf: [64]u8 = undefined;
    var spy: DirectSpy = .init(&buf);
    defer spy.sink.deinit(gpa);
    // `/bulk` fits the 65 535-octet initial windows: the offline peer can
    // send no WINDOW_UPDATE in answer to what it has not yet received.
    serve(gpa, .{ .handler = Bulk.handler }, &in, &spy.interface);
    peer.wire.clearRetainingCapacity();
    try spy.interface.flush();

    // Mechanism: the bulk of A's payload reached the writer uncopied.
    try testing.expect(spy.direct >= 50_000);

    // Order, frame by frame, as the peer would read them.
    var ping_ack: ?usize = null;
    var head_a: ?usize = null;
    var head_b: ?usize = null;
    var first_data_a: ?usize = null;
    var last_data_a: ?usize = null;
    var off: usize = 0;
    var idx: usize = 0;
    while (off + h2.frame_header_len <= spy.sink.items.len) : (idx += 1) {
        const h = h2.FrameHeader.decode(spy.sink.items[off..][0..h2.frame_header_len]);
        switch (h.frame_type) {
            .ping => if (h.flags & h2.Flags.ack != 0) {
                ping_ack = idx;
            },
            .headers => if (h.stream_id == sid_a) {
                head_a = idx;
            } else if (h.stream_id == sid_b) {
                head_b = idx;
            },
            .data => if (h.stream_id == sid_a) {
                if (first_data_a == null) first_data_a = idx;
                last_data_a = idx;
            },
            else => {},
        }
        off += h2.frame_header_len + h.length;
    }
    try testing.expectEqual(spy.sink.items.len, off); // whole frames only
    try testing.expect(ping_ack.? < head_a.?);
    try testing.expect(head_a.? < first_data_a.?);
    try testing.expect(last_data_a.? < head_b.?);

    // Content: both intact, A ended by its own last DATA frame.
    try peer.feed(spy.sink.items);
    const a = peer.resp(sid_a);
    try testing.expectEqual(@as(u16, 200), a.status);
    try testing.expectEqualSlices(u8, &Bulk.body, a.body.items);
    try testing.expect(a.data_end_stream);
    try testing.expectEqualStrings("hello", peer.resp(sid_b).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

// ── loopback integration (Server.enable_h2c end to end) ─────────────────────

fn serveWrap(s: *Server) void {
    s.serve() catch {};
}

fn bindOrSkip(server: *Server) !void {
    server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
}

test "detach: the handler returns, the hook pushes and ends the stream cleanly" {
    const gpa = testing.allocator;
    const T = struct {
        var sid_g: ?u64 = null;
        var hook_calls: u32 = 0;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            sid_g = req.stream_id;
            rw.setStatus(200);
            try rw.setHeader("Content-Type", "text/event-stream");
            try rw.writer().writeAll("retry: 1000\n\n");
            try rw.flush();
            rw.detach();
        }

        fn idle(_: ?*anyopaque, d: Detached) IdleVerdict {
            hook_calls += 1;
            const id: u31 = @intCast(sid_g.?);
            d.push(id, "data: 1\n\n") catch unreachable;
            d.push(id, "data: 2\n\n") catch unreachable;
            d.close(id);
            d.flush() catch {};
            return .proceed;
        }
    };
    T.sid_g = null;
    T.hook_calls = 0;

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/sse"), true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{
        .handler = T.handler,
        .on_detached_idle = T.idle,
    }, &out_buf);

    // The handler's flush reached the wire before it returned; the hook's
    // pushes followed on the SAME stream, and `close` ended it with a clean
    // END_STREAM rather than a reset.
    try testing.expectEqual(@as(?u64, sid), T.sid_g);
    try testing.expectEqual(@as(u32, 1), T.hook_calls);
    const r = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), r.status);
    try testing.expectEqualStrings("text/event-stream", r.header("content-type").?);
    try testing.expectEqualStrings("retry: 1000\n\ndata: 1\n\ndata: 2\n\n", r.body.items);
    try testing.expect(r.end);
    try testing.expect(r.data_end_stream);
    try testing.expectEqual(@as(?h2.ErrorCode, null), r.rst);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "detach: an exhausted stream window answers WouldBlock, never queues" {
    const gpa = testing.allocator;
    const T = struct {
        var sid_g: ?u64 = null;
        var would_block: bool = false;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            sid_g = req.stream_id;
            rw.setStatus(200);
            // Exactly the client's whole 13-octet stream window, so the
            // hook finds it at zero.
            try rw.writer().writeAll("retry: 1000\n\n");
            try rw.flush();
            rw.detach();
        }

        fn idle(_: ?*anyopaque, d: Detached) IdleVerdict {
            const id: u31 = @intCast(sid_g.?);
            // The hook cannot return an error, so the window observation is
            // folded into the flag the test asserts on.
            if (d.writable(id) != 0) return .close;
            d.push(id, "data: x\n\n") catch |err| {
                would_block = err == error.WouldBlock;
            };
            // END_STREAM on an empty DATA frame needs no window credit.
            d.close(id);
            d.flush() catch {};
            return .proceed;
        }
    };
    T.sid_g = null;
    T.would_block = false;

    var peer: TestPeer = .init(gpa, .{ .initial_window_size = 13 });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/sse"), true);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{
        .handler = T.handler,
        .on_detached_idle = T.idle,
    }, &out_buf);

    try testing.expect(T.would_block);
    const r = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), r.status);
    try testing.expectEqualStrings("retry: 1000\n\n", r.body.items);
    try testing.expect(r.end); // the close still landed
}

test "detach integration: a peer reset is reported through takeClosed" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const T = struct {
        var sid_g: ?u64 = null;
        var closed_seen: ?u62 = null;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            sid_g = req.stream_id;
            rw.setStatus(200);
            try rw.writer().writeAll("retry: 1000\n\n");
            try rw.flush();
            rw.detach();
        }

        fn idle(_: ?*anyopaque, d: Detached) IdleVerdict {
            if (d.takeClosed()) |id| {
                closed_seen = id;
                return .close; // nothing left to serve: end the connection
            }
            // Nothing to push: hand the loop back to the socket and wait
            // for the peer (this test: for its RST_STREAM).
            return .proceed;
        }

        fn serveConn(server: *std.Io.net.Server, sio: std.Io) void {
            const stream = server.accept(sio) catch return;
            defer stream.close(sio);
            var rbuf: [8192]u8 = undefined;
            var wbuf: [8192]u8 = undefined;
            var sr = stream.reader(sio, &rbuf);
            var sw = stream.writer(sio, &wbuf);
            serveStream(testing.allocator, &sr.interface, &sw.interface, null, .{
                .handler = handler,
                .on_detached_idle = idle,
            });
        }
    };
    T.sid_g = null;
    T.closed_seen = null;

    const addr = std.Io.net.IpAddress.parse("127.0.0.1", 0) catch unreachable;
    var listener = addr.listen(io, .{ .mode = .stream, .reuse_address = true }) catch |err| {
        return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const thread = try std.Thread.spawn(.{}, T.serveConn, .{ &listener, io });
    defer thread.join();

    const stream = listener.socket.address.connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [8192]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/sse"), true);
    try peer.sendWire(&sw.interface);

    // Wait for the detached response's first bytes, so the reset lands on a
    // stream the server has already detached.
    while (peer.resps.getPtr(sid) == null or peer.resp(sid).body.items.len == 0) {
        try peer.pumpSocket(&sr.interface);
    }
    try peer.conn.sendRstStream(&peer.wire, sid, .cancel);
    try peer.sendWire(&sw.interface);

    // The server notices the reset, reports it to the hook, and the hook's
    // `.close` verdict ends the connection with a graceful GOAWAY.
    while (peer.goaway == null) {
        peer.pumpSocket(&sr.interface) catch break; // EOF after GOAWAY is fine
    }
    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), peer.goaway);
    try testing.expectEqual(@as(?u62, sid), T.closed_seen);
}

test "h2c integration: the same handler serves HTTP/1.1 and HTTP/2 over loopback" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = Server.init(io, gpa, .{ .handler = testHandler, .enable_h2c = true });
    defer server.deinit();
    try bindOrSkip(&server);
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    const addr = server.boundAddress();

    var h1_body_buf: [64]u8 = undefined;
    var h1_body: []const u8 = undefined;
    { // HTTP/1.1 — detection must fall through untouched.
        const stream = addr.connect(io, .{ .mode = .stream }) catch |err| {
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        };
        defer stream.close(io);
        var rbuf: [4096]u8 = undefined;
        var wbuf: [1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        try sw.interface.writeAll("GET /hello?x=1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        try sw.interface.flush();
        var head_buf: [2048]u8 = undefined;
        const res = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqualStrings("text/plain", res.header("content-type").?);
        // `content_length` is `?u64` at the protocol layer; this test reads a
        // short literal body straight into `h1_body_buf` (`[64]u8`), so
        // narrowing to `usize` here -- both for the array slice bound and
        // for `Reader.take`'s argument -- is safe by construction.
        const n: usize = @intCast(res.content_length.?);
        @memcpy(h1_body_buf[0..n], try sr.interface.take(n));
        h1_body = h1_body_buf[0..n];
    }

    { // HTTP/2 via prior knowledge on a fresh connection — same handler.
        const stream = addr.connect(io, .{ .mode = .stream }) catch |err| {
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        };
        defer stream.close(io);
        var rbuf: [8192]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);

        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const sid_hello = try peer.conn.startStream(&peer.wire, &get_fields, true);
        const sid_meta = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/meta"), true);
        try peer.sendWire(&sw.interface);

        while (peer.resps.getPtr(sid_meta) == null or !peer.resp(sid_meta).end or
            !peer.resp(sid_hello).end)
        {
            try peer.pumpSocket(&sr.interface);
            try peer.sendWire(&sw.interface); // ACKs
        }

        const hello = peer.resp(sid_hello);
        try testing.expectEqual(@as(u16, 200), hello.status);
        try testing.expectEqualStrings("text/plain", hello.header("content-type").?);
        try testing.expectEqualStrings("x=1", hello.header("x-query").?);
        // The exact same handler produced the exact same body on both protocols.
        try testing.expectEqualStrings(h1_body, hello.body.items);

        // Hardening plumbing carried over: peer address, per-connection
        // request index (second stream on this connection → #1), and the
        // :authority → host mapping.
        const meta = peer.resp(sid_meta);
        try testing.expectEqual(@as(u16, 200), meta.status);
        try testing.expect(std.mem.startsWith(u8, meta.body.items, "127.0.0.1:"));
        try testing.expect(std.mem.endsWith(u8, meta.body.items, " #1 host=t"));
    }
}

const ConnSummaryRec = struct {
    n: std.atomic.Value(u32) = .init(0),
    sum: Server.ConnSummary = undefined,

    fn record(ctx: ?*anyopaque, summary: Server.ConnSummary) void {
        const r: *ConnSummaryRec = @ptrCast(@alignCast(ctx.?));
        r.sum = summary;
        _ = r.n.fetchAdd(1, .release);
    }
};

test "h2c integration: on_conn_closed fires once per connection, with the stream count and a normal end" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rec: ConnSummaryRec = .{};
    var server = Server.init(io, gpa, .{
        .handler = testHandler,
        .enable_h2c = true,
        .on_conn_closed = ConnSummaryRec.record,
        .on_conn_closed_ctx = &rec,
    });
    defer server.deinit();
    try bindOrSkip(&server);
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    {
        const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        };
        defer stream.close(io);
        var rbuf: [8192]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);

        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const sid_a = try peer.conn.startStream(&peer.wire, &get_fields, true);
        const sid_b = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/meta"), true);
        const sid_c = try peer.conn.startStream(&peer.wire, &get_fields, true);
        try peer.sendWire(&sw.interface);
        while (peer.resps.getPtr(sid_c) == null or !peer.resp(sid_a).end or
            !peer.resp(sid_b).end or !peer.resp(sid_c).end)
        {
            try peer.pumpSocket(&sr.interface);
            try peer.sendWire(&sw.interface);
        }
        // Not yet: the connection is still open.
        try testing.expectEqual(@as(u32, 0), rec.n.load(.acquire));
    }
    var waited: u32 = 0;
    while (rec.n.load(.acquire) == 0) : (waited += 10) {
        if (waited > 5000) return error.SummaryNeverFired;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try testing.expectEqual(@as(u32, 1), rec.n.load(.acquire));
    try testing.expectEqual(@as(u64, 3), rec.sum.requests);
    try testing.expectEqual(Server.ConnEnd.normal, rec.sum.end);
    try testing.expect(rec.sum.duration_ns > 0);
}

test "h2c integration: response body honors the client's flow-control window" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = Server.init(io, gpa, .{ .handler = testHandler, .enable_h2c = true });
    defer server.deinit();
    try bindOrSkip(&server);
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [8192]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    // Advertise a 64-octet stream window: the 256-byte body can only cross
    // after WINDOW_UPDATE grants — the server must wait, not overrun.
    var peer: TestPeer = .init(gpa, .{ .initial_window_size = 64 });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/big"), true);
    try peer.sendWire(&sw.interface);

    var granted: usize = 0;
    while (peer.resps.getPtr(sid) == null or !peer.resp(sid).end) {
        try peer.pumpSocket(&sr.interface);
        if (peer.resps.getPtr(sid)) |c| {
            const got = c.body.items.len;
            if (got > granted) {
                const inc: u31 = @intCast(got - granted);
                // Replenish the connection window always, the stream window
                // only while the stream is still open for receiving.
                try peer.conn.sendWindowUpdate(&peer.wire, 0, inc);
                if (!c.end) try peer.conn.sendWindowUpdate(&peer.wire, sid, inc);
                granted = got;
            }
        }
        try peer.sendWire(&sw.interface);
    }

    const r = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), r.status);
    try testing.expectEqualStrings(big_body, r.body.items);
    // The 64-octet window forced the body into several DATA frames.
    try testing.expect(r.data_frames >= 4);
    // Windows reconcile: everything received was granted back, so the
    // connection receive window is back at its initial value.
    try testing.expectEqual(
        @as(i64, h2.default_initial_window_size),
        peer.conn.conn_recv_window,
    );
}

test "h2c integration: a stingy window splits a directly written body, and every frame stays inside it" {
    // `/bulk2` is 120 000 octets: past the connection window, and with a
    // 5 000-octet stream window each grant funds one chunk at a time -- a
    // full one goes the direct way (`direct_data_min` is below it), a
    // partial grant may be small enough to be staged. The peer's own
    // `h2.Connection` enforces its receive windows, so one DATA octet over
    // the credit fails `pumpSocket` with FLOW_CONTROL_ERROR.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = Server.init(io, gpa, .{ .handler = Bulk.handler, .enable_h2c = true });
    defer server.deinit();
    try bindOrSkip(&server);
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [16384]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    const stream_window = 5000;
    var peer: TestPeer = .init(gpa, .{ .initial_window_size = stream_window });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/bulk2"), true);
    try peer.sendWire(&sw.interface);

    var granted: usize = 0;
    while (peer.resps.getPtr(sid) == null or !peer.resp(sid).end) {
        try peer.pumpSocket(&sr.interface);
        if (peer.resps.getPtr(sid)) |c| {
            const got = c.body.items.len;
            if (got > granted) {
                const inc: u31 = @intCast(got - granted);
                try peer.conn.sendWindowUpdate(&peer.wire, 0, inc);
                if (!c.end) try peer.conn.sendWindowUpdate(&peer.wire, sid, inc);
                granted = got;
            }
        }
        try peer.sendWire(&sw.interface);
    }

    const r = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), r.status);
    try testing.expectEqual(2 * Bulk.body.len, r.body.items.len);
    try testing.expect(std.mem.allEqual(u8, r.body.items, 'Z'));
    try testing.expect(r.data_frames >= 2 * Bulk.body.len / stream_window);
    try testing.expectEqual(@as(?h2.ErrorCode, null), r.rst);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

/// What a sequential session (no dispatcher) sends and when: a transport that
/// counts its writes, and fails them once told to.
const Sends = struct {
    out: std.ArrayList(u8) = .empty,
    writes: usize = 0,
    fail: bool = false,
    /// Octets out and writes made, noted by the handler.
    seen: std.ArrayList([2]usize) = .empty,
    handled: usize = 0,
    refused: bool = false,
    writer: Writer = undefined,

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const c: *Sends = @alignCast(@fieldParentPtr("writer", w));
        if (c.fail) return error.WriteFailed;
        c.writes += 1;
        c.out.appendSlice(testing.allocator, w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        for (data[0 .. data.len - 1]) |d| c.out.appendSlice(testing.allocator, d) catch return error.WriteFailed;
        for (0..splat) |_| c.out.appendSlice(testing.allocator, data[data.len - 1]) catch return error.WriteFailed;
        return Writer.countSplat(data, splat);
    }

    fn note(c: *Sends) !void {
        try c.seen.append(testing.allocator, .{ c.out.items.len, c.writes });
    }

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const c: *Sends = @ptrCast(@alignCast(req.context.?));
        c.handled += 1;
        try c.note();
        if (std.mem.eql(u8, req.path, "/pieces")) {
            try rw.flush(); // nothing written: nothing sent
            try c.note();
            try rw.writeAll("one");
            try rw.flush();
            try c.note();
            try rw.flush();
            try c.note();
            try rw.writeAll("two");
            try rw.flush();
            return c.note();
        }
        if (std.mem.eql(u8, req.path, "/fails")) {
            c.fail = true;
            try rw.writeAll("one");
            rw.flush() catch |err| {
                c.refused = err == error.WriteFailed;
                return err;
            };
            return;
        }
        try rw.writeAll("whole");
    }

    /// The requests of `paths` in one segment, answered one after another.
    fn run(c: *Sends, peer: *TestPeer, paths: []const []const u8) !void {
        try peer.conn.sendPreface(&peer.wire);
        for (paths) |path| _ = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", path), true);
        var in: Reader = .fixed(peer.wire.items);
        var buf: [4096]u8 = undefined;
        c.writer = .{ .vtable = &.{ .drain = drain }, .buffer = &buf };
        serve(testing.allocator, .{ .handler = handler, .context = c }, &in, &c.writer);
        peer.wire.clearRetainingCapacity();
        try peer.feed(c.out.items);
    }

    fn deinit(c: *Sends) void {
        c.out.deinit(testing.allocator);
        c.seen.deinit(testing.allocator);
    }
};

test "h2 without a dispatcher: flush sends what was written, once, and nothing when there is nothing" {
    var plain: Sends = .{};
    defer plain.deinit();
    var p1: TestPeer = .init(testing.allocator, .{});
    defer p1.deinit();
    try plain.run(&p1, &.{ "/", "/" });
    // Two whole responses leave in one write, as before.
    try testing.expectEqual(plain.seen.items[0], plain.seen.items[1]);
    try testing.expectEqual(plain.seen.items[0][1] + 1, plain.writes);

    var c: Sends = .{};
    defer c.deinit();
    var peer: TestPeer = .init(testing.allocator, .{});
    defer peer.deinit();
    try c.run(&peer, &.{"/pieces"});
    const seen = c.seen.items;
    try testing.expectEqual(5, seen.len);
    try testing.expectEqual(seen[0], seen[1]);
    try testing.expectEqual(seen[1][1] + 1, seen[2][1]);
    try testing.expect(std.mem.endsWith(u8, c.out.items[0..seen[2][0]], "one"));
    try testing.expectEqual(seen[2], seen[3]);
    try testing.expectEqual(seen[3][1] + 1, seen[4][1]);
    try testing.expect(std.mem.endsWith(u8, c.out.items[0..seen[4][0]], "two"));
    // The end, behind the last flush, takes a write of its own.
    try testing.expectEqual(seen[4][1] + 1, c.writes);
    try testing.expectEqualStrings("onetwo", peer.resp(1).body.items);
    try testing.expect(peer.resp(1).end);
}

test "h2 without a dispatcher: a flush that cannot send ends the connection" {
    var c: Sends = .{};
    defer c.deinit();
    var peer: TestPeer = .init(testing.allocator, .{});
    defer peer.deinit();
    try c.run(&peer, &.{ "/fails", "/" });
    try testing.expect(c.refused);
    // The request behind it has no connection to be answered on.
    try testing.expectEqual(1, c.handled);
}

/// The first piece must reach the client before the handler goes on; `/endless`
/// flushes small pieces until a write fails.
const Pieces = struct {
    var client_has_it: std.atomic.Value(bool) = .init(false);
    var in_time: std.atomic.Value(bool) = .init(false);
    var failed: std.atomic.Value(bool) = .init(false);

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const io = testing.io;
        if (std.mem.eql(u8, req.path, "/endless")) {
            const piece: [1000]u8 = @splat('p');
            while (true) {
                rw.writeAll(&piece) catch break;
                rw.flush() catch break;
            }
            failed.store(true, .release);
            return error.WriteFailed;
        }
        try rw.writeAll("first");
        try rw.flush();
        in_time.store(if (awaitFlag(io, &client_has_it)) |_| true else |_| false, .release);
        try rw.writeAll("last");
    }
};

test "h2c integration: without a dispatcher a flushed piece is with the client while the handler runs" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    Pieces.client_has_it.store(false, .release);
    Pieces.in_time.store(false, .release);
    var server = Server.init(io, gpa, .{ .handler = Pieces.handler, .enable_h2c = true });
    defer server.deinit();
    try bindOrSkip(&server);
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [16384]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/"), true);
    try peer.sendWire(&sw.interface);
    while (peer.resps.getPtr(sid) == null or !peer.resp(sid).end) {
        try peer.pumpSocket(&sr.interface);
        if (peer.resps.getPtr(sid)) |r| {
            if (r.body.items.len != 0) Pieces.client_has_it.store(true, .release);
        }
    }
    try testing.expect(Pieces.in_time.load(.acquire));
    try testing.expectEqualStrings("firstlast", peer.resp(sid).body.items);
}

test "h2c integration: without a dispatcher the write timeout ends a flush to a client that takes nothing" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    Pieces.failed.store(false, .release);
    var server = Server.init(io, gpa, .{
        .handler = Pieces.handler,
        .enable_h2c = true,
        .write_timeout_ms = 150,
        .read_timeout_ms = 0,
        .request_timeout_ms = 0,
        .idle_timeout_ms = 0,
    });
    defer server.deinit();
    try bindOrSkip(&server);
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var wbuf: [4096]u8 = undefined;
    var sw = stream.writer(io, &wbuf);

    // Windows that never shut, so only the socket can hold the handler up.
    var peer: TestPeer = .init(gpa, .{ .initial_window_size = std.math.maxInt(i31) });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    try peer.conn.sendWindowUpdate(&peer.wire, 0, std.math.maxInt(i31) - 65_535);
    _ = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/endless"), true);
    try peer.sendWire(&sw.interface);
    try awaitFlag(io, &Pieces.failed);
}

test "h2c integration: the connection's lifetime cap ends a response that its client takes a little at a time" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    Pieces.failed.store(false, .release);
    // No dispatcher: the handler's write is the connection's own task, so
    // nothing reads while it stands, and the cap of the reads is never looked
    // at. The stall timeout is far away, and renewed by every take below.
    var server = Server.init(io, gpa, .{
        .handler = Pieces.handler,
        .enable_h2c = true,
        .write_timeout_ms = 20_000,
        .read_timeout_ms = 20_000,
        .request_timeout_ms = 0,
        .idle_timeout_ms = 0,
        .max_h2c_connection_ms = 300,
    });
    defer server.deinit();
    try bindOrSkip(&server);
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [64 * 1024]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var peer: TestPeer = .init(gpa, .{ .initial_window_size = std.math.maxInt(i31) });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    try peer.conn.sendWindowUpdate(&peer.wire, 0, std.math.maxInt(i31) - 65_535);
    _ = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/endless"), true);
    // Taken before the connection says anything: the cap began later.
    const from = nowNs(io);
    try peer.sendWire(&sw.interface);
    // 64 KiB every 20 ms: the server's write goes on all the time, far slower
    // than it would like.
    var sink_buf: [64 * 1024]u8 = undefined;
    var rounds: usize = 0;
    while (!Pieces.failed.load(.acquire)) : (rounds += 1) {
        if (rounds > 500) return error.NeverEnded; // 10 s
        var sink: std.Io.Writer = .fixed(&sink_buf);
        _ = sr.interface.stream(&sink, .limited(sink_buf.len)) catch break;
        try io.sleep(.fromMilliseconds(20), .awake);
    }
    try awaitFlag(io, &Pieces.failed);
    const after_ms = @divTrunc(nowNs(io) - from, std.time.ns_per_ms);
    try testing.expect(after_ms >= 250);
}

/// A handler whose response a task writes while it does something else itself
/// (`Request.io`): here it waits until the client has all of that.
const ByTask = struct {
    const n = 20_000;
    var client_has_it: std.atomic.Value(bool) = .init(false);
    var in_time: std.atomic.Value(bool) = .init(false);

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        if (!std.mem.eql(u8, req.path, "/task")) return rw.writeAll("other");
        const io = req.io.?;
        var task = try io.concurrent(write, .{rw});
        const ok = if (awaitFlag(io, &client_has_it)) |_| true else |_| false;
        in_time.store(ok, .release);
        try task.await(io);
        try rw.writeAll("end");
    }

    fn write(rw: *Server.ResponseWriter) anyerror!void {
        try rw.writeAll(&@as([n]u8, @splat('t')));
        try rw.flush();
    }
};

test "h2c integration: a task on Request.io writes, and reads the connection, while the handler works" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    ByTask.client_has_it.store(false, .release);
    ByTask.in_time.store(false, .release);
    var server = Server.init(io, gpa, .{ .handler = ByTask.handler, .enable_h2c = true });
    defer server.deinit();
    try bindOrSkip(&server);
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [16384]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var peer: TestPeer = .init(gpa, .{ .initial_window_size = 5000 });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/task"), true);
    try peer.sendWire(&sw.interface);

    var granted: usize = 0;
    var second: ?u31 = null;
    while (second == null or peer.resps.getPtr(second.?) == null or !peer.resp(second.?).end) {
        try peer.pumpSocket(&sr.interface);
        if (peer.resps.getPtr(sid)) |c| {
            const got = c.body.items.len;
            if (got > granted) {
                // Only the task can take what comes now: another request, one
                // given up at once, and the room it waits for.
                if (second == null) {
                    second = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/after"), true);
                    const gone = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/gone"), true);
                    try peer.conn.sendRstStream(&peer.wire, gone, .cancel);
                }
                const inc: u31 = @intCast(got - granted);
                try peer.conn.sendWindowUpdate(&peer.wire, 0, inc);
                if (!c.end) try peer.conn.sendWindowUpdate(&peer.wire, sid, inc);
                granted = got;
                if (got == ByTask.n) ByTask.client_has_it.store(true, .release);
            }
        }
        try peer.sendWire(&sw.interface);
    }
    try testing.expect(ByTask.in_time.load(.acquire));
    try testing.expectEqual(ByTask.n + "end".len, peer.resp(sid).body.items.len);
    try testing.expect(std.mem.endsWith(u8, peer.resp(sid).body.items, "tend"));
    try testing.expectEqualStrings("other", peer.resp(second.?).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2c integration: large POST body streams past the 64 KiB initial window" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = Server.init(io, gpa, .{
        .handler = testHandler,
        .enable_h2c = true,
        .max_body_bytes = 1 << 20,
    });
    defer server.deinit();
    try bindOrSkip(&server);
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [16384]u8 = undefined;
    var wbuf: [16384]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/drain"), false);
    try peer.sendWire(&sw.interface);

    // 100 000 bytes — more than the 65 535-octet initial window, so the
    // upload stalls until the server replenishes via WINDOW_UPDATE.
    const req_body = try gpa.alloc(u8, 100_000);
    defer gpa.free(req_body);
    @memset(req_body, 'b');
    var off: usize = 0;
    while (off < req_body.len) {
        const st = peer.conn.stream(sid).?;
        const win = @min(peer.conn.conn_send_window, st.send_window);
        if (win <= 0) {
            try peer.pumpSocket(&sr.interface); // wait for the server's grants
            continue;
        }
        const n = @min(req_body.len - off, @as(usize, @intCast(win)));
        try peer.conn.sendData(&peer.wire, sid, req_body[off..][0..n], off + n == req_body.len);
        try peer.sendWire(&sw.interface);
        off += n;
    }

    while (peer.resps.getPtr(sid) == null or !peer.resp(sid).end) {
        try peer.pumpSocket(&sr.interface);
        try peer.sendWire(&sw.interface);
    }
    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expectEqualStrings("drained 100000", peer.resp(sid).body.items);
}

test "h2c integration: request and response stream on ONE stream at the same time" {
    // Requirement: both directions live at once. The client sends a chunk
    // and then WAITS for its echo before sending the next one — which can
    // only complete if the handler is reading request DATA and writing
    // response DATA on the same still-open stream, interleaved.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = Server.init(io, gpa, .{
        .handler = testHandler,
        .enable_h2c = true,
        .h2_stream_request = streamRoutes,
    });
    defer server.deinit();
    try bindOrSkip(&server);
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [8192]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-echo"), false);
    try peer.sendWire(&sw.interface);

    const chunks = [_][]const u8{ "alpha", "bravo", "charlie" };
    var expected: std.ArrayList(u8) = .empty;
    defer expected.deinit(gpa);
    for (chunks) |chunk| {
        try peer.conn.sendData(&peer.wire, sid, chunk, false);
        try peer.sendWire(&sw.interface);
        try expected.appendSlice(gpa, chunk);
        // Block until THIS chunk has come back, before the next goes out.
        while (peer.resps.getPtr(sid) == null or
            peer.resp(sid).body.items.len < expected.items.len)
        {
            try peer.pumpSocket(&sr.interface);
            try peer.sendWire(&sw.interface);
        }
        try testing.expectEqualStrings(expected.items, peer.resp(sid).body.items);
        // The request stream is still open in both directions: the response
        // has not ended, and we have not finished sending.
        try testing.expect(!peer.resp(sid).end);
    }

    // Now end the request body; the response ends behind it.
    try peer.conn.sendData(&peer.wire, sid, "", true);
    try peer.sendWire(&sw.interface);
    while (!peer.resp(sid).end) {
        try peer.pumpSocket(&sr.interface);
        try peer.sendWire(&sw.interface);
    }
    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expectEqualStrings("alphabravocharlie", peer.resp(sid).body.items);
    // Three flushes ⇒ at least three DATA frames: the response was NOT
    // coalesced into one frame at the end.
    try testing.expect(peer.resp(sid).data_frames >= 3);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2c integration: a streaming upload past the initial window, read as it lands" {
    // The consumption-driven WINDOW_UPDATE policy has to actually work: with
    // no replenishment at all this upload stalls at 65 535 octets forever.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = Server.init(io, gpa, .{
        .handler = testHandler,
        .enable_h2c = true,
        .max_body_bytes = 1 << 20,
        .h2_stream_request = streamRoutes,
    });
    defer server.deinit();
    try bindOrSkip(&server);
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    };
    defer stream.close(io);
    var rbuf: [16384]u8 = undefined;
    var wbuf: [16384]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-count"), false);
    try peer.sendWire(&sw.interface);

    const total = 200_000; // ≫ the 65 535-octet initial window
    const req_body = try gpa.alloc(u8, total);
    defer gpa.free(req_body);
    @memset(req_body, 'q');
    var off: usize = 0;
    while (off < req_body.len) {
        const st = peer.conn.stream(sid).?;
        const win = @min(peer.conn.conn_send_window, st.send_window);
        if (win <= 0) {
            try peer.pumpSocket(&sr.interface); // wait for the handler's grants
            continue;
        }
        const n = @min(req_body.len - off, @as(usize, @intCast(win)));
        try peer.conn.sendData(&peer.wire, sid, req_body[off..][0..n], off + n == req_body.len);
        try peer.sendWire(&sw.interface);
        off += n;
    }
    while (peer.resps.getPtr(sid) == null or !peer.resp(sid).end) {
        try peer.pumpSocket(&sr.interface);
        try peer.sendWire(&sw.interface);
    }
    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    // Byte-exact, and delivered in many reads — the handler saw it arrive
    // rather than receiving it in one piece at the end.
    const body = peer.resp(sid).body.items;
    try testing.expect(std.mem.startsWith(u8, body, "streamed 200000 in "));
    const reads_at = "streamed 200000 in ".len;
    const reads_end = std.mem.findScalarPos(u8, body, reads_at, ' ').?;
    const reads = try std.fmt.parseInt(u32, body[reads_at..reads_end], 10);
    try testing.expect(reads > 1);
}

test "h2c integration: detection — near-miss preface and disabled h2c take the h1 path" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // enable_h2c on: bytes that diverge from the preface mid-way go h1
    // (the h1 parser answers 505 to "PRI * HTTP/2.0").
    {
        var server = Server.init(io, gpa, .{ .handler = testHandler, .enable_h2c = true });
        defer server.deinit();
        try bindOrSkip(&server);
        const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
        defer thread.join();
        defer server.shutdown();
        const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        };
        defer stream.close(io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        try sw.interface.writeAll("PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n"); // not "SM"
        try sw.interface.flush();
        var head_buf: [1024]u8 = undefined;
        const res = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
        try testing.expectEqual(@as(u16, 505), res.status);
    }

    // enable_h2c off (the default): even a perfect preface is plain h1
    // bytes — current behavior byte-for-byte (505, no h2 anywhere).
    {
        var server = Server.init(io, gpa, .{ .handler = testHandler });
        defer server.deinit();
        try bindOrSkip(&server);
        const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
        defer thread.join();
        defer server.shutdown();
        const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        };
        defer stream.close(io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [256]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        try sw.interface.writeAll(h2.preface);
        try sw.interface.flush();
        var head_buf: [1024]u8 = undefined;
        const res = try h1.ResponseHead.parse(try h1.readHead(&sr.interface, &head_buf));
        try testing.expectEqual(@as(u16, 505), res.status);
    }
}

// ── concurrent handlers (`Options.dispatcher`) ──────────────────────────────
//
// Real threads throughout: the five invariants the module doc lists exist
// only because two handlers can be inside the session at once, so nothing
// short of a real pool exercises them. `workerpool` is a TEST-only dependency
// of `http` (see build.zig) — the published module implements no pool, only
// the seam.
//
// ⚠ Timing discipline. Every rendezvous here is a *gate*: a thread waits for
// a fact another thread publishes (an atomic flag), never for a duration. The
// only wall-clock numbers are (a) `gate_timeout_ms`, which exists so that a
// regression fails the suite instead of hanging it — it is never reached by a
// passing run — and (b) the 300 ms sleep in the overlap measurement, which
// reproduces the original F3 measurement and whose assertion has that whole
// 300 ms as its margin.

const workerpool = @import("workerpool");

/// How long a gate waits before declaring the run deadlocked. Only the
/// FAILURE path ever observes this, so it is deliberately enormous.
const gate_timeout_ms: u64 = 30_000;

fn nowNs(io: std.Io) i96 {
    return std.Io.Timestamp.now(io, .awake).nanoseconds;
}

/// Block until `flag` is set. Returns `error.GateTimeout` rather than
/// spinning forever, so a broken run fails loudly instead of wedging CI.
fn awaitFlag(io: std.Io, flag: *std.atomic.Value(bool)) error{GateTimeout}!void {
    const deadline = nowNs(io) + @as(i96, gate_timeout_ms) * std.time.ns_per_ms;
    while (!flag.load(.acquire)) {
        if (nowNs(io) >= deadline) return error.GateTimeout;
        std.Thread.yield() catch std.atomic.spinLoopHint();
    }
}

// `c`/`n` are `usize`, not `u64`: the only counter ever passed here is
// `FrameWatcher.data_bytes`, a private test-harness tally of bytes written
// into an in-memory `std.ArrayList(u8)` -- inherently `usize`-bounded, since
// you cannot buffer more than `usize` bytes in the first place. A `u64` here
// would also hit wasm32-baseline's lack of 64-bit atomic RMW/load support
// (`@atomicLoad`/`@atomicRmw` cap out at the target's register width); the
// widest real use is `2 * fc_body_len` (192 KiB), nowhere near overflowing
// even a 32-bit `usize`.
fn awaitAtLeast(io: std.Io, c: *std.atomic.Value(usize), n: usize) error{GateTimeout}!void {
    const deadline = nowNs(io) + @as(i96, gate_timeout_ms) * std.time.ns_per_ms;
    while (c.load(.acquire) < n) {
        if (nowNs(io) >= deadline) return error.GateTimeout;
        std.Thread.yield() catch std.atomic.spinLoopHint();
    }
}

fn awaitCount(io: std.Io, c: *std.atomic.Value(u32), n: u32) error{GateTimeout}!void {
    const deadline = nowNs(io) + @as(i96, gate_timeout_ms) * std.time.ns_per_ms;
    while (c.load(.acquire) < n) {
        if (nowNs(io) >= deadline) return error.GateTimeout;
        std.Thread.yield() catch std.atomic.spinLoopHint();
    }
}

/// The reference `Dispatcher` implementation — `modules/workerpool` plus the
/// **global** admission cap. The split is deliberate and is the owner ruling:
/// the per-connection cap is `Dispatcher.max_concurrent_handlers` and the
/// server enforces it (a stream over it waits in the already-bounded jobs
/// map); the global cap belongs to whoever owns the pool, because it is the
/// only place that can see every connection at once. Defaults from the
/// ruling: per-connection 8, global 4 × CPU count.
const PoolDispatcher = struct {
    gpa: Allocator,
    pool: *workerpool.WorkerPool,
    global_cap: u32,
    live: std.atomic.Value(u32) = .init(0),

    /// One dispatched handler: the caller's task plus the back-pointer that
    /// releases its global slot when it finishes.
    const Slot = struct { d: *PoolDispatcher, task: Task };

    fn defaultGlobalCap() u32 {
        const cpus = std.Thread.getCpuCount() catch 1;
        return @intCast(@max(1, cpus * 4));
    }

    fn init(gpa: Allocator, io: std.Io, workers: usize, cap: u32) !PoolDispatcher {
        return .{
            .gpa = gpa,
            .pool = try workerpool.WorkerPool.init(gpa, .{ .io = io, .n_workers = workers }),
            .global_cap = cap,
        };
    }

    fn deinit(d: *PoolDispatcher) void {
        d.pool.drain();
        d.pool.deinit();
    }

    fn iface(d: *PoolDispatcher, per_conn: u32) Dispatcher {
        return .{ .ctx = d, .spawn = spawn, .finished = finished, .max_concurrent_handlers = per_conn };
    }

    fn spawn(ctx: ?*anyopaque, task: Task) bool {
        const d: *PoolDispatcher = @ptrCast(@alignCast(ctx.?));
        // Reserve the global slot BEFORE enqueueing, so "the pool is full"
        // is answered by refusing (false → RST_STREAM(REFUSED_STREAM)) and
        // never by growing a queue behind a saturated pool.
        while (true) {
            const cur = d.live.load(.monotonic);
            if (cur >= d.global_cap) return false;
            if (d.live.cmpxchgWeak(cur, cur + 1, .acq_rel, .monotonic) == null) break;
        }
        const slot = d.gpa.create(Slot) catch {
            _ = d.live.fetchSub(1, .acq_rel);
            return false;
        };
        slot.* = .{ .d = d, .task = task };
        d.pool.submit(.{ .func = runSlot, .ctx = slot }) catch {
            d.gpa.destroy(slot);
            _ = d.live.fetchSub(1, .acq_rel);
            return false;
        };
        return true;
    }

    fn runSlot(ctx: *anyopaque) void {
        const slot: *Slot = @ptrCast(@alignCast(ctx));
        const task = slot.task;
        slot.d.gpa.destroy(slot);
        task.func(task.ctx);
    }

    fn finished(ctx: ?*anyopaque) void {
        const d: *PoolDispatcher = @ptrCast(@alignCast(ctx.?));
        _ = d.live.fetchSub(1, .acq_rel);
    }
};

/// A `Reader` that releases the client's bytes in *stages*, each gated on a
/// fact the server must publish first. This is what makes "the reading side
/// keeps working while a handler is blocked" testable without a socket and
/// without a sleep: stage N+1 simply does not exist on the wire until the
/// server has demonstrably reached the state stage N was supposed to cause.
const StagedReader = struct {
    io: std.Io,
    stages: []const Stage,
    idx: usize = 0,
    off: usize = 0,
    reader: Reader,

    const Stage = struct {
        /// Withhold these bytes until the flag is set (null = no flag gate).
        gate: ?*std.atomic.Value(bool) = null,
        /// Withhold them until `counter` reaches `at_least` — the shape a
        /// flow-control test needs, where the fact being waited for is "the
        /// server has spent N octets of window", not a boolean. A stage with
        /// empty `bytes` is then a pure barrier (useful as the last stage, to
        /// keep EOF from racing the workers).
        counter: ?*std.atomic.Value(usize) = null, // see awaitAtLeast's comment
        at_least: usize = 0,
        /// Withhold them until this event is set — the gate the fiber tests
        /// use: waiting on it parks the reading fiber, where the two gates
        /// above would spin the one thread every fiber shares.
        event: ?*std.Io.Event = null,
        /// Then hold them this much longer (a slow peer).
        delay_ms: u32 = 0,
        bytes: []const u8,
    };

    fn init(io: std.Io, stages: []const Stage, buffer: []u8) StagedReader {
        return .{
            .io = io,
            .stages = stages,
            .reader = .{ .vtable = &.{ .stream = streamFn }, .buffer = buffer, .seek = 0, .end = 0 },
        };
    }

    fn streamFn(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const sr: *StagedReader = @alignCast(@fieldParentPtr("reader", r));
        while (true) {
            if (sr.idx >= sr.stages.len) return error.EndOfStream;
            const st = sr.stages[sr.idx];
            if (sr.off == 0) {
                if (st.gate) |g| awaitFlag(sr.io, g) catch return error.ReadFailed;
                if (st.counter) |c|
                    awaitAtLeast(sr.io, c, st.at_least) catch return error.ReadFailed;
                if (st.event) |e| e.waitUncancelable(sr.io);
                if (st.delay_ms != 0)
                    sr.io.sleep(.fromMilliseconds(st.delay_ms), .awake) catch return error.ReadFailed;
            }
            const src = limit.sliceConst(st.bytes[sr.off..]);
            if (src.len == 0) {
                sr.idx += 1;
                sr.off = 0;
                continue;
            }
            try w.writeAll(src);
            sr.off += src.len;
            if (sr.off == st.bytes.len) {
                sr.idx += 1;
                sr.off = 0;
            }
            return src.len;
        }
    }
};

/// A `Writer` that collects the server's output AND classifies the frames as
/// they are written, publishing what it saw through atomics. Classification
/// has to happen here rather than in the test body: the server writes from
/// several threads under `Session.mu`, so the accumulated buffer is only safe
/// to read once `serve` has returned — but the gates need to fire *during*
/// the run.
const FrameWatcher = struct {
    gpa: Allocator,
    buf: std.ArrayList(u8) = .empty,
    scan: usize = 0,
    ping_ack: std.atomic.Value(bool) = .init(false),
    goaway: std.atomic.Value(bool) = .init(false),
    refused: std.atomic.Value(u32) = .init(0),
    /// RST_STREAM frames of any code (`usize` for `awaitAtLeast`).
    resets: std.atomic.Value(usize) = .init(0),
    /// Connection-level credit returned (WINDOW_UPDATE on stream 0).
    wu_conn: std.atomic.Value(usize) = .init(0),
    /// Total DATA payload octets written — i.e. exactly the send-window
    /// credit the server has spent. `usize`, not `u64`: this only ever counts
    /// bytes already sitting in `buf` (an in-memory `ArrayList`), so it can
    /// never need to represent more than `usize` can hold — see
    /// `awaitAtLeast`'s comment for the rest of the reasoning.
    data_bytes: std.atomic.Value(usize) = .init(0),
    /// Fiber tests only: the same facts as events a fiber can park on, and
    /// a write that parks. `park` is what a socket write on an io_uring
    /// engine does — the writing fiber, still holding the session lock,
    /// hands the thread to whoever is ready — and it is that hand-over a
    /// spinning lock turns into a deadlock.
    fiber: ?struct {
        io: std.Io,
        park: bool = true,
        ping_ack: ?*std.Io.Event = null,
        data: []const DataGate = &.{},
    } = null,
    writer: Writer,

    const DataGate = struct { at_least: usize, ev: *std.Io.Event };

    fn init(gpa: Allocator, buffer: []u8) FrameWatcher {
        return .{
            .gpa = gpa,
            .writer = .{ .vtable = &.{ .drain = drainFn }, .buffer = buffer },
        };
    }

    fn deinit(fw: *FrameWatcher) void {
        fw.buf.deinit(fw.gpa);
    }

    fn drainFn(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const fw: *FrameWatcher = @alignCast(@fieldParentPtr("writer", w));
        const buffered = w.buffer[0..w.end];
        w.end = 0;
        fw.buf.appendSlice(fw.gpa, buffered) catch return error.WriteFailed;
        var consumed: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            fw.buf.appendSlice(fw.gpa, d) catch return error.WriteFailed;
            consumed += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| fw.buf.appendSlice(fw.gpa, last) catch return error.WriteFailed;
        consumed += last.len * splat;
        fw.classify();
        if (fw.fiber) |f| {
            if (f.ping_ack) |e| if (fw.ping_ack.load(.acquire)) e.set(f.io);
            for (f.data) |g| if (fw.data_bytes.load(.acquire) >= g.at_least) g.ev.set(f.io);
            // The connection's socket, not the handler's `Io`: a real engine
            // writes it uncancelably, so a canceled handler that happens to
            // be the one flushing must not see its cancelation here -- that
            // would fail a write whose bytes are already out.
            if (f.park) {
                const was = f.io.swapCancelProtection(.blocked);
                defer _ = f.io.swapCancelProtection(was);
                f.io.sleep(.fromMilliseconds(1), .awake) catch unreachable;
            }
        }
        return consumed;
    }

    /// Walk whole frames off the accumulated output (§4.1: 3-octet length,
    /// type, flags, 4-octet stream id) and publish the three facts the gates
    /// wait on.
    fn classify(fw: *FrameWatcher) void {
        while (fw.buf.items.len - fw.scan >= 9) {
            const h = fw.buf.items[fw.scan..][0..9];
            const len = (@as(usize, h[0]) << 16) | (@as(usize, h[1]) << 8) | h[2];
            if (fw.buf.items.len - fw.scan < 9 + len) return;
            const payload = fw.buf.items[fw.scan + 9 ..][0..len];
            switch (h[3]) {
                0x0 => _ = fw.data_bytes.fetchAdd(len, .acq_rel), // DATA
                0x3 => if (len >= 4) { // RST_STREAM
                    _ = fw.resets.fetchAdd(1, .acq_rel);
                    const code = std.mem.readInt(u32, payload[0..4], .big);
                    if (code == 7) _ = fw.refused.fetchAdd(1, .acq_rel); // REFUSED_STREAM
                },
                0x6 => if (h[4] & 0x1 != 0) fw.ping_ack.store(true, .release), // PING ACK
                0x8 => if (len == 4 and std.mem.readInt(u32, h[5..9], .big) & 0x7fff_ffff == 0) {
                    const inc = std.mem.readInt(u32, payload[0..4], .big) & 0x7fff_ffff;
                    _ = fw.wu_conn.fetchAdd(inc, .acq_rel); // WINDOW_UPDATE(0)
                },
                0x7 => fw.goaway.store(true, .release), // GOAWAY
                else => {},
            }
            fw.scan += 9 + len;
        }
    }
};

/// Client bytes for one complete GET stream, staged into `peer.wire`.
fn stageGet(peer: *TestPeer, path: []const u8) !u31 {
    return peer.conn.startStream(&peer.wire, &fieldsFor("GET", path), true);
}

// ── the F3 measurement, before and after ────────────────────────────────────

const OverlapProbe = struct {
    io: std.Io,
    t0: i96 = 0,
    slow_enter: i96 = 0,
    slow_exit: i96 = 0,
    fast_enter: i96 = 0,
    fast_exit: i96 = 0,

    fn ms(p: *const OverlapProbe, t: i96) i64 {
        return @intCast(@divTrunc(t - p.t0, std.time.ns_per_ms));
    }

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *OverlapProbe = @ptrCast(@alignCast(req.context.?));
        if (std.mem.eql(u8, req.path, "/slow")) {
            p.slow_enter = nowNs(p.io);
            const d: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(300), .clock = .awake };
            d.sleep(p.io) catch {};
            p.slow_exit = nowNs(p.io);
        } else {
            p.fast_enter = nowNs(p.io);
            p.fast_exit = nowNs(p.io);
        }
        try rw.writeAll("ok");
    }
};

test "dispatcher: /fast completes while /slow is still sleeping (F3 measurement)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Both streams are complete on the wire before the server reads a byte —
    // the exact shape of the original measurement.
    var out_buf: [16 * 1024]u8 = undefined;

    // BEFORE: no dispatcher. Handlers run on the connection's own task.
    var seq: OverlapProbe = .{ .io = io };
    {
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const slow = try stageGet(&peer, "/slow");
        const fast = try stageGet(&peer, "/fast");
        seq.t0 = nowNs(io);
        try runOffline(&peer, .{
            .handler = OverlapProbe.handler,
            .context = &seq,
        }, &out_buf);
        try testing.expectEqual(@as(u16, 200), peer.resp(slow).status);
        try testing.expectEqual(@as(u16, 200), peer.resp(fast).status);
    }
    // Sequential by construction: /fast cannot even start until /slow is out.
    try testing.expect(seq.fast_enter >= seq.slow_exit);

    // AFTER: the same bytes, the same handler, a bounded pool underneath.
    var pd = try PoolDispatcher.init(gpa, io, 4, PoolDispatcher.defaultGlobalCap());
    defer pd.deinit();
    var par: OverlapProbe = .{ .io = io };
    {
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const slow = try stageGet(&peer, "/slow");
        const fast = try stageGet(&peer, "/fast");
        par.t0 = nowNs(io);
        try runOffline(&peer, .{
            .handler = OverlapProbe.handler,
            .context = &par,
            .dispatcher = pd.iface(8),
        }, &out_buf);
        try testing.expectEqual(@as(u16, 200), peer.resp(slow).status);
        try testing.expectEqual(@as(u16, 200), peer.resp(fast).status);
    }
    // Overlap: /fast entered AND returned while /slow was still inside its
    // 300 ms sleep. Timing-dependent only in that /fast must not itself take
    // 300 ms — the whole sleep is the margin.
    // Measured on this machine, both halves of this very test:
    //   sequential: slow enter +0 ms / exit +300 ms . fast enter +301 ms / exit +301 ms
    //   pooled:     slow enter +1 ms / exit +301 ms . fast enter   +0 ms / exit   +0 ms
    // The first line is, to the millisecond, the audit's original F3
    // measurement — which is the point: the same bytes, the same handler,
    // and only `Options.dispatcher` differs.
    try testing.expect(par.fast_enter < par.slow_exit);
    try testing.expect(par.fast_exit < par.slow_exit);
    // And the connection as a whole no longer costs 2 × the slow handler.
    try testing.expect(par.ms(par.fast_exit) < 300);
}

// ── the reading side keeps working ──────────────────────────────────────────

const PingProbe = struct {
    io: std.Io,
    /// Published by the handler once it is inside and blocked.
    entered: std.atomic.Value(bool) = .init(false),
    /// The server's PING ACK, observed by `FrameWatcher`.
    ack: *std.atomic.Value(bool),

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *PingProbe = @ptrCast(@alignCast(req.context.?));
        p.entered.store(true, .release);
        // Blocked on something that is NOT h2 I/O — a gRPC bidi handler
        // waiting on application state does exactly this. The old engine
        // stopped reading the socket right here.
        try awaitFlag(p.io, p.ack);
        try rw.writeAll("ok");
    }
};

test "dispatcher: a PING is answered while a handler is blocked on non-h2 work" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();

    // Stage 0: preface + one request. Stage 1: a PING, withheld until the
    // handler is demonstrably inside and blocked — so an ACK can only mean
    // the connection kept reading with a handler stuck in it.
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/block");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendPing(&peer.wire, .{ 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef });
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();

    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();

    var probe: PingProbe = .{ .io = io, .ack = &fw.ping_ack };

    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .gate = &probe.entered, .bytes = stage1 },
    }, &rbuf);

    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();

    serve(gpa, .{
        .handler = PingProbe.handler,
        .context = &probe,
        .dispatcher = pd.iface(8),
    }, &sr.reader, &fw.writer);

    // Reaching here at all is the result: the handler could only return
    // because the ACK it was waiting for was produced by the connection task
    // while it blocked. Sequentially this deadlocks (and `gate_timeout_ms`
    // would fail the run instead).
    try testing.expect(fw.ping_ack.load(.acquire));
    try peer.feed(fw.buf.items);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
}

// ── a full pool refuses, it does not queue ──────────────────────────────────

const RefuseProbe = struct {
    io: std.Io,
    refused: *std.atomic.Value(u32),

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *RefuseProbe = @ptrCast(@alignCast(req.context.?));
        // Hold the pool's single slot until the second stream has been
        // answered — by a refusal, if the pool really refuses rather than
        // queueing behind us.
        const deadline = nowNs(p.io) + @as(i96, gate_timeout_ms) * std.time.ns_per_ms;
        while (p.refused.load(.acquire) == 0) {
            if (nowNs(p.io) >= deadline) return error.GateTimeout;
            std.Thread.yield() catch std.atomic.spinLoopHint();
        }
        try rw.writeAll("ok");
    }
};

test "dispatcher: a full pool answers RST_STREAM(REFUSED_STREAM), never a queue" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const first = try stageGet(&peer, "/a");
    const second = try stageGet(&peer, "/b");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();

    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var probe: RefuseProbe = .{ .io = io, .refused = &fw.refused };

    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{.{ .bytes = stage0 }}, &rbuf);

    // Global capacity ONE. The per-connection cap is deliberately left at 8
    // so the refusal can only come from the global admission control.
    var pd = try PoolDispatcher.init(gpa, io, 2, 1);
    defer pd.deinit();

    serve(gpa, .{
        .handler = RefuseProbe.handler,
        .context = &probe,
        .dispatcher = pd.iface(8),
    }, &sr.reader, &fw.writer);

    try peer.feed(fw.buf.items);
    try testing.expectEqual(@as(u16, 200), peer.resp(first).status);
    // Refused, not queued and not hung: retryable per §8.7.
    try testing.expectEqual(@as(?h2.ErrorCode, .refused_stream), peer.resp(second).rst);
    try testing.expectEqual(@as(?[]const u8, null), peer.resp(second).header(":status"));
}

// ── rapid reset still costs the attacker after dispatch ─────────────────────

const CancelProbe = struct {
    io: std.Io,
    entered: std.atomic.Value(u32) = .init(0),
    goaway: *std.atomic.Value(bool),

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *CancelProbe = @ptrCast(@alignCast(req.context.?));
        _ = p.entered.fetchAdd(1, .acq_rel);
        // Still running when the cancellation arrives — the situation the
        // old structural argument ("handlers run sequentially, so cancelled
        // streams never fan out concurrent work") no longer covers.
        awaitFlag(p.io, p.goaway) catch {};
        rw.writeAll("ok") catch {};
    }
};

test "dispatcher: streams cancelled AFTER dispatch are charged to the rapid-reset budget" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    var sids: [3]u31 = undefined;
    for (&sids) |*sid| sid.* = try stageGet(&peer, "/hold");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    // The cancellations, withheld until all three handlers are running.
    for (sids) |sid| try peer.conn.sendRstStream(&peer.wire, sid, .cancel);
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();

    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var probe: CancelProbe = .{ .io = io, .goaway = &fw.goaway };

    // A gate on a counter needs a bool for `StagedReader`; publish one.
    var all_in: std.atomic.Value(bool) = .init(false);
    const Waiter = struct {
        fn run(p: *CancelProbe, flag: *std.atomic.Value(bool), i: std.Io) void {
            awaitCount(i, &p.entered, 3) catch {};
            flag.store(true, .release);
        }
    };
    const waiter = try std.Thread.spawn(.{}, Waiter.run, .{ &probe, &all_in, io });
    defer waiter.join();

    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .gate = &all_in, .bytes = stage1 },
    }, &rbuf);

    var pd = try PoolDispatcher.init(gpa, io, 4, 8);
    defer pd.deinit();

    serve(gpa, .{
        .handler = CancelProbe.handler,
        .context = &probe,
        // Budget 2: the third post-dispatch cancellation must break it.
        .limits = .{ .max_reset_streams = 2 },
        .dispatcher = pd.iface(8),
    }, &sr.reader, &fw.writer);

    try testing.expectEqual(@as(u32, 3), probe.entered.load(.acquire));
    try peer.feed(fw.buf.items);
    try testing.expectEqual(@as(?h2.ErrorCode, .enhance_your_calm), peer.goaway);
}

// ── invariant 1: the HPACK dynamic table under concurrent encoders ──────────

const table_streams = 8;

const HpackProbe = struct {
    io: std.Io,
    arrived: std.atomic.Value(u32) = .init(0),

    /// Each stream answers with a header whose NAME and VALUE are unique to
    /// it and long enough to be inserted into the connection's single HPACK
    /// dynamic table. Every response is therefore an edit to shared encoder
    /// state, and the peer's decoder replays those edits in wire order: if
    /// two encoders interleave, the table the peer builds is not the table
    /// the server thinks it built, and the values come back wrong (or the
    /// block fails to decode at all).
    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *HpackProbe = @ptrCast(@alignCast(req.context.?));
        const n = req.path[req.path.len - 1];
        _ = p.arrived.fetchAdd(1, .acq_rel);
        // All encoders enter `sendHead` at once: the collision is scheduled,
        // not hoped for.
        try awaitCount(p.io, &p.arrived, table_streams);
        var name_buf: [32]u8 = undefined;
        var val_buf: [64]u8 = undefined;
        const name = try std.mem.print(&name_buf, "x-table-{c}", .{n});
        @memset(&val_buf, n);
        const val: []const u8 = &val_buf;
        try rw.setHeader(name, val);
        try rw.writeAll(val[0..8]);
    }
};

test "dispatcher: concurrent responses keep the HPACK dynamic table coherent" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    var sids: [table_streams]u31 = undefined;
    var paths: [table_streams][8]u8 = undefined;
    for (&sids, &paths, 0..) |*sid, *path, i| {
        path.* = .{ '/', 't', 'a', 'b', '/', 'x', 'x', @intCast('a' + i) };
        sid.* = try stageGet(&peer, path);
    }

    var probe: HpackProbe = .{ .io = io };
    var pd = try PoolDispatcher.init(gpa, io, table_streams, table_streams);
    defer pd.deinit();

    var out_buf: [64 * 1024]u8 = undefined;
    try runOffline(&peer, .{
        .handler = HpackProbe.handler,
        .context = &probe,
        .dispatcher = pd.iface(table_streams),
    }, &out_buf);

    for (sids, 0..) |sid, i| {
        const c = peer.resp(sid);
        try testing.expectEqual(@as(u16, 200), c.status);
        var name_buf: [32]u8 = undefined;
        var val_buf: [64]u8 = undefined;
        const ch: u8 = @intCast('a' + i);
        const name = try std.mem.print(&name_buf, "x-table-{c}", .{ch});
        @memset(&val_buf, ch);
        const val: []const u8 = &val_buf;
        try testing.expectEqualStrings(val, c.header(name) orelse return error.HeaderLost);
        try testing.expectEqualStrings(val[0..8], c.body.items);
    }
}

const GzipProbe = struct {
    io: std.Io,
    arrived: std.atomic.Value(u32) = .init(0),
    const half = 4096;

    /// Every stream compresses at once: half its body, a rendezvous with all
    /// the others mid-body, then the rest. One deflate state shared between
    /// them would interleave and the peer could not inflate the bodies.
    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *GzipProbe = @ptrCast(@alignCast(req.context.?));
        var buf: [half]u8 = undefined;
        @memset(&buf, req.path[req.path.len - 1]);
        try rw.setHeader("Content-Type", "text/plain");
        try rw.writeAll(&buf);
        try rw.flush();
        _ = p.arrived.fetchAdd(1, .acq_rel);
        try awaitCount(p.io, &p.arrived, table_streams);
        try rw.writeAll(&buf);
    }
};

test "dispatcher: concurrent gzip responses each get their own deflate state" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    var sids: [table_streams]u31 = undefined;
    var paths: [table_streams][4]u8 = undefined;
    for (&sids, &paths, 0..) |*sid, *path, i| {
        path.* = .{ '/', 'g', 'z', @intCast('a' + i) };
        const fields = fieldsFor("GET", path) ++ [_]hpack.Field{.{ .name = "accept-encoding", .value = "gzip" }};
        sid.* = try peer.conn.startStream(&peer.wire, &fields, true);
    }

    const scratch = try gpa.create(gzip.Scratch);
    defer gpa.destroy(scratch);
    var probe: GzipProbe = .{ .io = io };
    var pd = try PoolDispatcher.init(gpa, io, table_streams, table_streams);
    defer pd.deinit();

    const out_buf = try gpa.alloc(u8, 256 * 1024);
    defer gpa.free(out_buf);
    try runOffline(&peer, .{
        .handler = GzipProbe.handler,
        .context = &probe,
        .dispatcher = pd.iface(table_streams),
        .compression = .{ .min_size = 1 },
        .gzip_scratch = scratch,
    }, out_buf);

    for (sids, 0..) |sid, i| {
        const c = peer.resp(sid);
        try testing.expectEqual(@as(u16, 200), c.status);
        try testing.expectEqualStrings("gzip", c.header("content-encoding") orelse return error.NotCompressed);
        var in: std.Io.Reader = .fixed(c.body.items);
        var window: [std.compress.flate.max_window_len]u8 = undefined;
        var d: std.compress.flate.Decompress = .init(&in, .gzip, &window);
        const plain = try d.reader.allocRemaining(gpa, .limited(4 * GzipProbe.half));
        defer gpa.free(plain);
        try testing.expectEqual(@as(usize, 2 * GzipProbe.half), plain.len);
        for (plain) |ch| try testing.expectEqual(@as(u8, @intCast('a' + i)), ch);
    }
}

// ── the per-connection cap holds work back without losing it ────────────────

test "dispatcher: streams over the per-connection cap wait, and are all served" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    var sids: [6]u31 = undefined;
    for (&sids) |*sid| sid.* = try stageGet(&peer, "/hello");

    // Cap of 2 with 6 ready streams: the other four are NOT refused — they
    // wait in the (already bounded) jobs map and are dispatched by the tail
    // of each finishing worker, which is the only thing that can do it on a
    // connection with no further wire events.
    var pd = try PoolDispatcher.init(gpa, io, 4, 64);
    defer pd.deinit();

    var out_buf: [32 * 1024]u8 = undefined;
    try runOffline(&peer, .{
        .handler = testHandler,
        .dispatcher = pd.iface(2),
    }, &out_buf);

    for (sids) |sid| {
        const c = peer.resp(sid);
        try testing.expectEqual(@as(u16, 200), c.status);
        try testing.expect(c.end);
        try testing.expectEqual(@as(?h2.ErrorCode, null), c.rst);
        try testing.expectEqualStrings("hello", c.body.items);
    }
}

// ── invariant 3: the CONNECTION window as the binding constraint ────────────
//
// The connection send window (§6.9.1) is the one piece of flow-control state
// two workers genuinely share — a stream window belongs to one handler, the
// connection window belongs to all of them — and it is the one whose breach
// gets us GOAWAYed by the *peer* rather than caught locally.
//
// Making it the binding constraint takes three deliberate settings, and
// without all three the test is a no-op that passes for the wrong reason:
//   * the peer advertises a LARGE SETTINGS_INITIAL_WINDOW_SIZE, so per-stream
//     windows are not what limits anything (the connection window is fixed at
//     65535 and no SETTINGS can raise it — only WINDOW_UPDATE can);
//   * `response_buffer_size` is larger than the response body, so the whole
//     body reaches `Framer.emit` as ONE slice. With the default 4 KiB buffer
//     every `emit` call is a 4 KiB chunk that fits the connection window
//     trivially, and `h2.sendData`'s own `len > conn_send_window` check masks
//     any mistake `emit` makes — which is exactly why an earlier version of
//     this file could drop `conn_send_window` from the minimum and stay green;
//   * the credit is replenished in instalments, each gated on octets actually
//     sent, so a server that waits for the *whole* remaining body to fit at
//     once never reaches the next instalment and deadlocks instead of
//     completing slowly.
//
// Two streams, so the pooled path is the one under test: both workers sit in
// `emit` spending the same connection window, and both park in the
// outside-the-lock wait while the connection task applies the WINDOW_UPDATE
// that frees them — the replenishment half of the liveness argument.

const fc_body_len = 96 * 1024;
const fc_stream_window = 1 << 20;
const fc_grant: u31 = 65535;

const FlowProbe = struct {
    body_a: [fc_body_len]u8 = @splat('a'),
    body_b: [fc_body_len]u8 = @splat('b'),

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *FlowProbe = @ptrCast(@alignCast(req.context.?));
        const body: []const u8 = if (std.mem.endsWith(u8, req.path, "a"))
            &p.body_a
        else
            &p.body_b;
        try rw.writeAll(body);
    }
};

test "dispatcher: the connection window bounds two concurrent senders (§6.9.1)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Stream windows wide open; the connection window is the only limit.
    var peer: TestPeer = .init(gpa, .{ .initial_window_size = fc_stream_window });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_a = try stageGet(&peer, "/big/a");
    const sid_b = try stageGet(&peer, "/big/b");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();

    // Three connection-level instalments. `sendWindowUpdate` also raises the
    // peer's own receive window, which is what lets it decode 192 KiB later.
    var grants: [3][]u8 = undefined;
    for (&grants) |*g| {
        try peer.conn.sendWindowUpdate(&peer.wire, 0, fc_grant);
        g.* = try gpa.dupe(u8, peer.wire.items);
        peer.wire.clearRetainingCapacity();
    }
    defer for (grants) |g| gpa.free(g);

    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();

    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        // Each gate is below the credit outstanding at that point, so a
        // correct server always reaches it; a server that demands the whole
        // remainder in one window never sends a byte and hangs at the first.
        .{ .counter = &fw.data_bytes, .at_least = 60_000, .bytes = grants[0] },
        .{ .counter = &fw.data_bytes, .at_least = 125_000, .bytes = grants[1] },
        .{ .counter = &fw.data_bytes, .at_least = 190_000, .bytes = grants[2] },
        // Pure barrier: hold EOF back until both bodies are out, so tearing
        // the connection down cannot race the workers.
        .{ .counter = &fw.data_bytes, .at_least = 2 * fc_body_len, .bytes = "" },
    }, &rbuf);

    var probe: FlowProbe = .{};
    var pd = try PoolDispatcher.init(gpa, io, 4, 8);
    defer pd.deinit();

    serve(gpa, .{
        .handler = FlowProbe.handler,
        .context = &probe,
        // > body length: the whole response reaches `emit` as one slice.
        .response_buffer_size = 128 * 1024,
        .dispatcher = pd.iface(8),
    }, &sr.reader, &fw.writer);

    try peer.feed(fw.buf.items);
    // Never GOAWAYed: had either sender overspent the shared window, §6.9.1
    // says the peer is the one that ends the connection.
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
    for ([_]u31{ sid_a, sid_b }, [_]u8{ 'a', 'b' }) |sid, ch| {
        const c = peer.resp(sid);
        try testing.expectEqual(@as(u16, 200), c.status);
        try testing.expect(c.end);
        try testing.expectEqual(@as(usize, fc_body_len), c.body.items.len);
        for (c.body.items) |b| try testing.expectEqual(ch, b);
    }
    // The connection window really was the binding constraint: more octets
    // were delivered than it ever held at once.
    try testing.expect(fw.data_bytes.load(.acquire) > fc_grant);
}

// ── concurrent handlers as fibers of ONE thread (`Dispatcher.io`) ───────────
//
// The same scenarios as above under the scheduling rule of fibers sharing a
// thread: exactly one task runs at a time, and a task gives the thread up
// only when it blocks through `Io`. Zig 0.16's own fiber engine cannot serve
// here — `std.Io.Evented` does not compile in 0.16.0 (`Io/Uring.zig` returns
// `error.ReadOnlyFileSystem` outside its declared error sets) — so `BatonIo`
// models the rule with OS threads and one baton: a task runs only while it
// holds the baton, and releases it only inside a blocking `Io` call (futex
// wait, sleep). A task that spins with `std.Thread.yield` keeps the baton,
// exactly as a spinning fiber keeps its thread.
//
// What makes these tests bite: the writer PARKS (`FrameWatcher.fiber.park`),
// so a stream task regularly holds the session lock across a hand-over, and
// every gate is an `std.Io.Event`, never a spin. Without `Dispatcher.io` (the
// yield-spin lock) they hang on the first contended lock — measured on the
// first of them before `Dispatcher.io` existed.

/// `std.Io.Threaded` with the one-runner-at-a-time rule of a fiber engine.
/// Every task must hold `baton` to run: the test thread from `init` to
/// `deinit`, a dispatched task from start to end (`BatonDispatcher.run`).
const BatonIo = struct {
    threaded: std.Io.Threaded,
    baton: std.Io.Mutex = .init,
    vtable: std.Io.VTable,

    /// The overrides are called with `Threaded`'s own userdata (every other
    /// vtable entry is Threaded's and needs it), so they find the baton here.
    /// Test-only and one at a time: the test runner runs tests sequentially.
    var active: ?*BatonIo = null;

    fn init(b: *BatonIo, gpa: Allocator) void {
        b.* = .{ .threaded = .init(gpa, .{}), .vtable = undefined };
        b.vtable = b.inner().vtable.*;
        b.vtable.futexWait = futexWait;
        b.vtable.futexWaitUncancelable = futexWaitUncancelable;
        b.vtable.sleep = sleep;
        std.debug.assert(active == null);
        active = b;
        b.enter();
    }

    fn deinit(b: *BatonIo) void {
        b.leave();
        active = null;
        b.threaded.deinit();
    }

    /// The `Io` the code under test gets: blocking hands the baton over.
    fn io(b: *BatonIo) std.Io {
        return .{ .userdata = b.inner().userdata, .vtable = &b.vtable };
    }

    /// The plain `Threaded` underneath, for the harness's own plumbing.
    fn inner(b: *BatonIo) std.Io {
        return b.threaded.io();
    }

    fn enter(b: *BatonIo) void {
        b.baton.lockUncancelable(b.inner());
    }

    fn leave(b: *BatonIo) void {
        b.baton.unlock(b.inner());
    }

    fn futexWait(ud: ?*anyopaque, ptr: *const u32, expected: u32, t: std.Io.Timeout) std.Io.Cancelable!void {
        const b = active.?;
        b.leave();
        defer b.enter();
        return b.inner().vtable.futexWait(ud, ptr, expected, t);
    }

    fn futexWaitUncancelable(ud: ?*anyopaque, ptr: *const u32, expected: u32) void {
        const b = active.?;
        b.leave();
        defer b.enter();
        b.inner().vtable.futexWaitUncancelable(ud, ptr, expected);
    }

    fn sleep(ud: ?*anyopaque, t: std.Io.Timeout) std.Io.Cancelable!void {
        const b = active.?;
        b.leave();
        defer b.enter();
        return b.inner().vtable.sleep(ud, t);
    }
};

/// A `Dispatcher` whose tasks obey `BatonIo`'s rule — the shape of a fiber
/// engine dispatching each stream to a fiber of the connection's thread.
const BatonDispatcher = struct {
    b: *BatonIo,
    group: std.Io.Group = .init,

    fn iface(d: *BatonDispatcher, per_conn: u32) Dispatcher {
        return .{ .ctx = d, .spawn = spawn, .max_concurrent_handlers = per_conn, .io = d.b.io() };
    }

    fn spawn(ctx: ?*anyopaque, task: Task) bool {
        const d: *BatonDispatcher = @ptrCast(@alignCast(ctx.?));
        d.group.concurrent(d.b.inner(), run, .{ d.b, task }) catch return false;
        return true;
    }

    fn run(b: *BatonIo, task: Task) void {
        b.enter();
        defer b.leave();
        task.func(task.ctx);
    }

    /// Wait for every task to have returned (the session only guarantees
    /// they are off it); blocking, so the baton goes.
    fn join(d: *BatonDispatcher) void {
        d.b.leave();
        defer d.b.enter();
        d.group.await(d.b.inner()) catch {};
    }
};

const FiberOverlapProbe = struct {
    io: std.Io,
    t0: i96 = 0,
    slow_exit: i96 = 0,
    fast_enter: i96 = 0,
    fast_exit: i96 = 0,

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *FiberOverlapProbe = @ptrCast(@alignCast(req.context.?));
        if (std.mem.eql(u8, req.path, "/slow")) {
            try p.io.sleep(.fromMilliseconds(300), .awake);
            // A body bigger than the writer's buffer: several parking
            // writes, each under the session lock.
            var chunk: [1024]u8 = @splat('s');
            for (0..16) |_| try rw.writeAll(&chunk);
            p.slow_exit = nowNs(p.io);
        } else {
            p.fast_enter = nowNs(p.io);
            try rw.writeAll("ok");
            p.fast_exit = nowNs(p.io);
        }
    }
};

test "dispatcher (fibers): /fast completes while /slow sleeps, one runner" {
    const gpa = testing.allocator;
    var bio: BatonIo = undefined;
    bio.init(gpa);
    defer bio.deinit();
    const io = bio.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const slow = try stageGet(&peer, "/slow");
    const fast = try stageGet(&peer, "/fast");

    var wbuf: [512]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    fw.fiber = .{ .io = io };
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{.{ .bytes = peer.wire.items }}, &rbuf);

    var fd: BatonDispatcher = .{ .b = &bio };
    var probe: FiberOverlapProbe = .{ .io = io };
    probe.t0 = nowNs(io);
    serve(gpa, .{
        .handler = FiberOverlapProbe.handler,
        .context = &probe,
        .dispatcher = fd.iface(8),
    }, &sr.reader, &fw.writer);
    fd.join();

    peer.wire.clearRetainingCapacity();
    try peer.feed(fw.buf.items);
    try testing.expectEqual(@as(u16, 200), peer.resp(slow).status);
    try testing.expectEqual(@as(usize, 16 * 1024), peer.resp(slow).body.items.len);
    try testing.expectEqual(@as(u16, 200), peer.resp(fast).status);
    // Overlap with one runner at a time: /fast ran to completion inside /slow's sleep.
    try testing.expect(probe.fast_exit < probe.slow_exit);
    try testing.expect(probe.fast_exit - probe.t0 < 300 * std.time.ns_per_ms);
}

const FiberPingProbe = struct {
    io: std.Io,
    entered: std.Io.Event = .unset,
    ack: std.Io.Event = .unset,

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *FiberPingProbe = @ptrCast(@alignCast(req.context.?));
        p.entered.set(p.io);
        // Parked on application state the connection itself must produce.
        p.ack.waitUncancelable(p.io);
        try rw.writeAll("ok");
    }
};

test "dispatcher (fibers): a PING is answered while a handler is parked" {
    const gpa = testing.allocator;
    var bio: BatonIo = undefined;
    bio.init(gpa);
    defer bio.deinit();
    const io = bio.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/block");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendPing(&peer.wire, .{ 1, 2, 3, 4, 5, 6, 7, 8 });
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();

    var probe: FiberPingProbe = .{ .io = io };
    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    fw.fiber = .{ .io = io, .ping_ack = &probe.ack };
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .event = &probe.entered, .bytes = stage1 },
    }, &rbuf);

    var fd: BatonDispatcher = .{ .b = &bio };
    serve(gpa, .{
        .handler = FiberPingProbe.handler,
        .context = &probe,
        .dispatcher = fd.iface(8),
    }, &sr.reader, &fw.writer);
    fd.join();

    try testing.expect(fw.ping_ack.load(.acquire));
    try peer.feed(fw.buf.items);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
}

test "dispatcher (fibers): flow-control waits park, and the connection window bounds two senders" {
    const gpa = testing.allocator;
    var bio: BatonIo = undefined;
    bio.init(gpa);
    defer bio.deinit();
    const io = bio.io();

    var peer: TestPeer = .init(gpa, .{ .initial_window_size = fc_stream_window });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_a = try stageGet(&peer, "/big/a");
    const sid_b = try stageGet(&peer, "/big/b");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    var grants: [3][]u8 = undefined;
    for (&grants) |*g| {
        try peer.conn.sendWindowUpdate(&peer.wire, 0, fc_grant);
        g.* = try gpa.dupe(u8, peer.wire.items);
        peer.wire.clearRetainingCapacity();
    }
    defer for (grants) |g| gpa.free(g);

    // Same thresholds as the threaded test, as events: each is below the
    // credit outstanding when it is due, so a correct server reaches it.
    var evs: [4]std.Io.Event = @splat(.unset);
    const gates = [_]FrameWatcher.DataGate{
        .{ .at_least = 60_000, .ev = &evs[0] },
        .{ .at_least = 125_000, .ev = &evs[1] },
        .{ .at_least = 190_000, .ev = &evs[2] },
        .{ .at_least = 2 * fc_body_len, .ev = &evs[3] },
    };
    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    fw.fiber = .{ .io = io, .data = &gates };
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .event = &evs[0], .bytes = grants[0] },
        .{ .event = &evs[1], .bytes = grants[1] },
        .{ .event = &evs[2], .bytes = grants[2] },
        .{ .event = &evs[3], .bytes = "" },
    }, &rbuf);

    var probe: FlowProbe = .{};
    var fd: BatonDispatcher = .{ .b = &bio };
    serve(gpa, .{
        .handler = FlowProbe.handler,
        .context = &probe,
        .response_buffer_size = 128 * 1024,
        .dispatcher = fd.iface(8),
    }, &sr.reader, &fw.writer);
    fd.join();

    try peer.feed(fw.buf.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
    for ([_]u31{ sid_a, sid_b }, [_]u8{ 'a', 'b' }) |sid, ch| {
        const c = peer.resp(sid);
        try testing.expectEqual(@as(u16, 200), c.status);
        try testing.expect(c.end);
        try testing.expectEqual(@as(usize, fc_body_len), c.body.items.len);
        for (c.body.items) |b| try testing.expectEqual(ch, b);
    }
    try testing.expect(fw.data_bytes.load(.acquire) > fc_grant);
}

test "dispatcher (fibers): a handler canceled while waiting for credit resets only its stream" {
    const gpa = testing.allocator;
    var bio: BatonIo = undefined;
    bio.init(gpa);
    defer bio.deinit();
    const io = bio.io();

    // One stream, a body past the connection window (65 535), and no
    // WINDOW_UPDATE ever: the handler parks in `waitForPeer` for good.
    var peer: TestPeer = .init(gpa, .{ .initial_window_size = fc_stream_window });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/big/a");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();

    // `window_spent` fires once the server has used the whole window; the
    // canceller then cancels the stream's task and only after that lets the
    // connection end (`done`), so the reset cannot be the connection's exit.
    var window_spent: std.Io.Event = .unset;
    var done: std.Io.Event = .unset;
    const gates = [_]FrameWatcher.DataGate{.{ .at_least = 65_535, .ev = &window_spent }};
    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    fw.fiber = .{ .io = io, .data = &gates };
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .event = &done, .bytes = "" },
    }, &rbuf);

    var probe: FlowProbe = .{};
    var fd: BatonDispatcher = .{ .b = &bio };
    const Canceller = struct {
        fn run(d: *BatonDispatcher, spent: *std.Io.Event, end: *std.Io.Event) void {
            const inner = d.b.inner();
            spent.waitUncancelable(inner);
            d.group.cancel(inner);
            end.set(inner);
        }
    };
    const canceller = try std.Thread.spawn(.{}, Canceller.run, .{ &fd, &window_spent, &done });
    serve(gpa, .{
        .handler = FlowProbe.handler,
        .context = &probe,
        .response_buffer_size = 128 * 1024,
        .dispatcher = fd.iface(8),
    }, &sr.reader, &fw.writer);
    canceller.join();
    fd.join();

    try peer.feed(fw.buf.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expect(!c.data_end_stream and !c.headers_end_stream); // ended by the reset, not END_STREAM
    try testing.expectEqual(@as(?h2.ErrorCode, .cancel), c.rst);
    try testing.expect(c.body.items.len < fc_body_len);
}

/// Counts frees whose block still holds `marker` -- request-body bytes the
/// codec handed back to the allocator without zeroing them first.
const ScrubWatch = struct {
    inner: Allocator,
    marker: []const u8,
    dirty_frees: usize = 0,

    fn allocator(w: *ScrubWatch) Allocator {
        return .{ .ptr = w, .vtable = &.{
            .alloc = alloc,
            .resize = resize,
            .remap = remap,
            .free = free,
        } };
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const w: *ScrubWatch = @ptrCast(@alignCast(ctx));
        return w.inner.rawAlloc(len, a, ra);
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const w: *ScrubWatch = @ptrCast(@alignCast(ctx));
        return w.inner.rawResize(m, a, n, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const w: *ScrubWatch = @ptrCast(@alignCast(ctx));
        // A remap that moves copies the block and drops the old one: that
        // old one is a free too, and nothing zeroed it. Refuse, so growth
        // goes through alloc + copy + free, where `free` sees it.
        _ = w;
        _ = m;
        _ = a;
        _ = n;
        _ = ra;
        return null;
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const w: *ScrubWatch = @ptrCast(@alignCast(ctx));
        if (std.mem.find(u8, m, w.marker) != null) w.dirty_frees += 1;
        w.inner.rawFree(m, a, ra);
    }
};

test "h2: a buffered request body is zeroed before the codec frees it" {
    // A request body is the caller's data -- credentials, payloads -- and the
    // heap block that held it goes back to an allocator the next connection
    // draws from. The body is read and discarded by the handler here, so any
    // freed block still holding it is the codec's own copy. Three were found:
    // the job's buffered body, the request arena's body scratch, and the
    // connection's raw frame buffer.
    //
    // ⚠ Meaningful in ReleaseFast. A safe build's `Allocator.free` clobbers
    // the block itself (`@memset(undefined)`), so in Debug two of the three
    // copies are invisible here -- measured: removing either fix passes in
    // Debug and fails in ReleaseFast.
    const marker = "BODY-SECRET-7f3a";
    var watch: ScrubWatch = .{ .inner = testing.allocator, .marker = marker };
    const gpa = watch.allocator();

    var peer: TestPeer = .init(testing.allocator, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/drain"), false);
    try peer.conn.sendData(&peer.wire, sid, marker, true);

    var out_buf: [8192]u8 = undefined;
    var in: Reader = .fixed(peer.wire.items);
    var out: Writer = .fixed(&out_buf);
    serve(gpa, .{ .handler = testHandler }, &in, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());

    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expectEqual(@as(usize, 0), watch.dirty_frees);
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

/// What `tapHandler` saw: the bytes its `BodyTap` was shown while the
/// handler ran, then what was still buffered when it returned.
var tap_seen: std.ArrayList(u8) = .empty;
var tap_failed = false;

fn tapObserve(_: *anyopaque, bytes: []const u8) void {
    tap_seen.appendSlice(testing.allocator, bytes) catch {
        tap_failed = true;
    };
}

fn tapHandler(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    var dummy: u8 = 0;
    const tap: Server.ResponseWriter.BodyTap = .{ .ctx = &dummy, .observe = tapObserve };
    rw.body_tap = &tap;
    defer rw.body_tap = null;
    try rw.setHeader("Content-Type", "text/plain");
    var i: usize = 0;
    while (i < 10_000) : (i += 1) try rw.writer().writeByte(@intCast('a' + i % 26));
    tap_seen.appendSlice(testing.allocator, rw.bufferedBody()) catch {
        tap_failed = true;
    };
}

test "h2c serve: ResponseWriter.body_tap sees an h2 response body that outgrew the buffer, whole and in order" {
    const gpa = testing.allocator;
    tap_seen = .empty;
    defer tap_seen.deinit(gpa);
    tap_failed = false;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/big"), true);

    const out_buf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(out_buf);
    try runOffline(&peer, .{ .handler = tapHandler }, out_buf);

    const resp = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), resp.status);
    try testing.expect(resp.end);
    try testing.expect(!tap_failed);
    try testing.expectEqual(@as(usize, 10_000), resp.body.items.len);
    // Tapped while streaming ++ the buffered tail = exactly the wire body.
    try testing.expectEqualSlices(u8, resp.body.items, tap_seen.items);
    try testing.expect(tap_seen.items.len > 0);
}

// ── whole-module mutation run 2026-11-06: tests the schemata asked for ──────

test "mutation run: h2 request-head rules — pseudo-header order, duplicates, Host, content-length, :method, :path form" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);

    const base = [_]hpack.Field{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/hello" },
    };
    const late_pseudo = base ++ [_]hpack.Field{ .{ .name = "x-a", .value = "1" }, .{ .name = ":authority", .value = "t" } };
    const dup_path = base ++ [_]hpack.Field{.{ .name = ":path", .value = "/hello" }};
    const bad_host = base ++ [_]hpack.Field{ .{ .name = ":authority", .value = "t" }, .{ .name = "host", .value = "a b" } };
    const other_host = base ++ [_]hpack.Field{ .{ .name = ":authority", .value = "t" }, .{ .name = "host", .value = "u" } };
    const bad_host_alone = base ++ [_]hpack.Field{.{ .name = "host", .value = "a/b" }};
    const no_method = [_]hpack.Field{ .{ .name = ":scheme", .value = "http" }, .{ .name = ":path", .value = "/hello" }, .{ .name = ":authority", .value = "t" } };
    const rel_path = [_]hpack.Field{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "http" }, .{ .name = ":path", .value = "hello" }, .{ .name = ":authority", .value = "t" } };
    const bad_cases = [_][]const hpack.Field{ &late_pseudo, &dup_path, &bad_host, &other_host, &bad_host_alone, &no_method, &rel_path };
    var bad_sids: [bad_cases.len]u31 = undefined;
    for (bad_cases, 0..) |fields, i| bad_sids[i] = try peer.conn.startStream(&peer.wire, fields, true);

    // Two different content-lengths are malformed; two equal ones are one.
    const cl_diff = [_]hpack.Field{
        .{ .name = ":method", .value = "POST" },     .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/echo" },      .{ .name = "content-length", .value = "4" },
        .{ .name = "content-length", .value = "5" },
    };
    const sid_diff = try peer.conn.startStream(&peer.wire, &cl_diff, false);
    try peer.conn.sendData(&peer.wire, sid_diff, "four", true);
    const cl_same = [_]hpack.Field{
        .{ .name = ":method", .value = "POST" },     .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/echo" },      .{ .name = "content-length", .value = "4" },
        .{ .name = "content-length", .value = "4" },
    };
    const sid_same = try peer.conn.startStream(&peer.wire, &cl_same, false);
    try peer.conn.sendData(&peer.wire, sid_same, "four", true);
    // Host naming the same thing as :authority is fine.
    const same_host = base ++ [_]hpack.Field{ .{ .name = ":authority", .value = "t" }, .{ .name = "host", .value = "T" } };
    const sid_host = try peer.conn.startStream(&peer.wire, &same_host, true);

    var out_buf: [16384]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    for (bad_sids, 0..) |sid, i| {
        testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid).rst) catch |err| {
            std.debug.print("bad case {d} was not reset\n", .{i});
            return err;
        };
        try testing.expectEqual(@as(u16, 0), peer.resp(sid).status);
    }
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid_diff).rst);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_same).status);
    try testing.expectEqualStrings("four", peer.resp(sid_same).body.items);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_host).status);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

// ── whole-module mutation run, wave 2 (2026-11-07): tests the schemata asked for ──

test "mutation run 2: §8.2.1 edges — 'A' and 'Z' in a name, SP/HTAB at either end of a value, each alone" {
    // The uppercase check is a byte range, so its two ends need their own
    // cases ('X-Benign' above has neither 'A' nor 'Z'); the edge-whitespace
    // rule is four separate alternatives, each of which must refuse alone.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const bad = [_][2][]const u8{
        .{ "x-A", "v" },
        .{ "x-Z", "v" },
        .{ "x-v", " v" },
        .{ "x-v", "\tv" },
        .{ "x-v", "v " },
        .{ "x-v", "v\t" },
    };
    var sids: [bad.len]u31 = undefined;
    for (bad, 0..) |case, i| {
        sids[i] = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", case[0], case[1]), true);
    }
    // A name with '`' (a tchar, 0x60) and the lowercase ends 'a'/'z' serves.
    const sid_ok = try peer.conn.startStream(&peer.wire, &fieldsWith("/headers", "t", "x-`az", "v"), true);

    var out_buf: [16384]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);
    for (sids, 0..) |sid, i| {
        testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid).rst) catch |err| {
            std.debug.print("case {d} ({s}={s}) was not reset\n", .{ i, bad[i][0], bad[i][1] });
            return err;
        };
    }
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_ok).status);
    try testing.expectEqualStrings("path=/headers query= [host=t] [x-`az=v]", peer.resp(sid_ok).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

fn connSpecificHandler(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.setHeader("Keep-Alive", "timeout=5");
    try rw.setHeader("Upgrade", "websocket");
    try rw.setHeader("Proxy-Connection", "keep-alive");
    try rw.setHeader("X-Kept", "1");
    try rw.writeAll("ok");
}

test "mutation run 2: connection-specific response fields a handler sets never reach the h2 wire (§8.2.2)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/x"), true);
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = connSpecificHandler }, &out_buf);
    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqualStrings("ok", c.body.items);
    try testing.expectEqualStrings("1", c.header("x-kept").?);
    for ([_][]const u8{ "keep-alive", "upgrade", "proxy-connection", "connection", "transfer-encoding" }) |n| {
        testing.expect(c.header(n) == null) catch |err| {
            std.debug.print("{s} crossed into h2\n", .{n});
            return err;
        };
    }
}

test "h2: hints are on the wire while the handler, on the connection's own task, still works" {
    const gpa = testing.allocator;
    const T = struct {
        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const out: *Writer = @ptrCast(@alignCast(req.context.?));
            const before = out.end;
            try rw.sendInterim(103, &.{.{ .name = "Link", .value = "</a.css>" }});
            try testing.expect(out.end > before + 9);
            try rw.writeAll("ok");
        }
    };
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/x"), true);
    var in: Reader = .fixed(peer.wire.items);
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    serve(gpa, .{ .handler = T.handler, .context = &out }, &in, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());
    try testing.expectEqualStrings("ok", peer.resp(sid).body.items);
}

test "mutation run 2: detach — a push of exactly the writable credit goes out, close forgets the stream, an unknown id is StreamGone" {
    const gpa = testing.allocator;
    const T = struct {
        var sid_g: ?u64 = null;
        var writable_before: usize = 0;
        var writable_after: usize = 99;
        var exact_ok = false;
        var unknown_gone = false;
        var unknown_writable: usize = 99;
        var wide_ok: bool = false;
        var count_after_wide_close: usize = 0;
        var count_after_close: usize = 99;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            sid_g = req.stream_id;
            rw.setStatus(200);
            try rw.writer().writeAll("retry: 1000\n\n"); // 13 of the 22-octet window
            try rw.flush();
            rw.detach();
        }

        fn idle(_: ?*anyopaque, d: Detached) IdleVerdict {
            const id: u31 = @intCast(sid_g.?);
            writable_before = d.writable(id);
            // An id no HTTP/2 stream can have, one whose low 31 bits are
            // the open stream's: it must not reach that stream.
            const wide: u62 = @as(u62, id) + (1 << 31);
            wide_ok = d.writable(wide) == 0 and
                if (d.push(wide, "z")) |_| false else |err| err == error.StreamGone;
            d.close(wide);
            count_after_wide_close = d.count();
            d.push(id, "data: x\n\n") catch return .close; // 9 octets: all of it
            exact_ok = true;
            writable_after = d.writable(id);
            unknown_writable = d.writable(99);
            d.push(99, "y") catch |err| {
                unknown_gone = err == error.StreamGone;
            };
            d.close(id);
            count_after_close = d.count();
            d.flush() catch {};
            return .proceed;
        }
    };
    T.sid_g = null;
    T.exact_ok = false;
    T.unknown_gone = false;
    T.wide_ok = false;
    T.count_after_wide_close = 0;

    var peer: TestPeer = .init(gpa, .{ .initial_window_size = 22 });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/sse"), true);
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = T.handler, .on_detached_idle = T.idle }, &out_buf);

    try testing.expectEqual(@as(usize, 9), T.writable_before);
    try testing.expect(T.exact_ok);
    try testing.expectEqual(@as(usize, 0), T.writable_after);
    try testing.expectEqual(@as(usize, 0), T.unknown_writable);
    try testing.expect(T.unknown_gone);
    try testing.expect(T.wide_ok);
    try testing.expectEqual(@as(usize, 1), T.count_after_wide_close);
    try testing.expectEqual(@as(usize, 0), T.count_after_close);
    const r = peer.resp(sid);
    try testing.expectEqualStrings("retry: 1000\n\ndata: x\n\n", r.body.items);
    try testing.expect(r.data_end_stream);
    try testing.expectEqual(@as(?h2.ErrorCode, null), r.rst);
}

test "mutation run 2: detach — writable is bounded by the CONNECTION window when the stream window is larger" {
    const gpa = testing.allocator;
    const T = struct {
        var sid_g: ?u64 = null;
        var writable: usize = 0;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            sid_g = req.stream_id;
            rw.setStatus(200);
            try rw.writer().writeAll("retry: 1000\n\n");
            try rw.flush();
            rw.detach();
        }

        fn idle(_: ?*anyopaque, d: Detached) IdleVerdict {
            const id: u31 = @intCast(sid_g.?);
            writable = d.writable(id);
            d.close(id);
            d.flush() catch {};
            return .proceed;
        }
    };
    T.sid_g = null;
    // A 1 MiB stream window against the fixed 65535 connection window.
    var peer: TestPeer = .init(gpa, .{ .initial_window_size = 1 << 20 });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    _ = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/sse"), true);
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = T.handler, .on_detached_idle = T.idle }, &out_buf);
    try testing.expectEqual(@as(usize, 65535 - 13), T.writable);
}

test "mutation run 2: dispatcher — a worker waiting for credit is released when the connection task leaves" {
    // Peer window 0: the response cannot leave, the worker parks in
    // `waitForPeer`. The client bytes then end (EOF), the connection task
    // leaves `run` and sets `gone`; the worker must stop waiting, or the
    // drain in `run` waits for it forever.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var peer: TestPeer = .init(gpa, .{ .initial_window_size = 0 });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/big");
    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler, .dispatcher = pd.iface(2) }, &out_buf);
    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqual(@as(usize, 0), c.body.items.len);
    try testing.expect(!c.end);
}

test "mutation run 2: evict_idle_streams_on_capacity never evicts a COMPLETE stream waiting to be served" {
    // sid1 is complete (END_STREAM on HEADERS) but not served yet — the
    // whole batch is admitted before the first handler runs — so it is not
    // idle; the oldest idle one is sid2.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid1 = try peer.conn.startStream(&peer.wire, &get_fields, true);
    const sid2 = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    const sid3 = try peer.conn.startStream(&peer.wire, &get_fields, true);
    var out_buf: [4096]u8 = undefined;
    try runOffline(&peer, .{
        .handler = testHandler,
        .limits = .{ .max_concurrent_streams = 2, .evict_idle_streams_on_capacity = true },
    }, &out_buf);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid1).status);
    try testing.expectEqual(@as(?h2.ErrorCode, h2.ErrorCode.refused_stream), peer.resp(sid2).rst);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid3).status);
}

test "an upload with more padding than a window holds ends (§6.9.1)" {
    // Padding is charged to the windows, and the handler never sees it.
    const gpa = testing.allocator;
    for ([_][]const u8{ "/drain", "/stream-drain" }) |path| {
        errdefer std.debug.print("{s}\n", .{path});
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const sid = try peer.conn.startStream(&peer.wire, &[_]hpack.Field{
            .{ .name = ":method", .value = "POST" },
            .{ .name = ":scheme", .value = "http" },
            .{ .name = ":authority", .value = "t" },
            .{ .name = ":path", .value = path },
        }, false);
        for (0..1000) |i| try h2.encodeData(gpa, &peer.wire, sid, "xyz", .{ .pad = 255, .end_stream = i == 999 });
        var out_buf: [8192]u8 = undefined;
        try runOffline(&peer, .{ .handler = paddedHandler, .stream_request = streamRoutes }, &out_buf);
        try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
        try testing.expectEqualStrings("3000", peer.resp(sid).body.items);
    }
}

fn paddedHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.writer().print("{d}", .{try req.reader().discardRemaining()});
}

test "mutation run 2: detach works for an unfinished request and is refused for a response that sent no head" {
    const gpa = testing.allocator;
    const T = struct {
        var hook_calls: u32 = 0;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            if (std.mem.eql(u8, req.path, "/stream-detach")) {
                // Request body still open: what is left of it is dropped.
                try rw.writer().writeAll("early");
                try rw.flush();
            } else {
                // No body byte: no HEADERS frame on the wire to keep open.
                rw.setStatus(204);
            }
            rw.detach();
        }

        fn idle(_: ?*anyopaque, d: Detached) IdleVerdict {
            hook_calls += 1;
            open_streams = d.count();
            return .close;
        }
        var open_streams: usize = 0;
    };
    T.hook_calls = 0;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_open = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-detach"), false);
    try peer.conn.sendData(&peer.wire, sid_open, "partial", false);
    const sid_nohead = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/nohead"), true);
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{
        .handler = T.handler,
        .on_detached_idle = T.idle,
        .stream_request = streamRoutes,
    }, &out_buf);
    try testing.expectEqual(@as(u32, 1), T.hook_calls);
    try testing.expectEqual(@as(usize, 1), T.open_streams);
    try testing.expectEqualStrings("early", peer.resp(sid_open).body.items);
    try testing.expect(!peer.resp(sid_open).end);
    try testing.expectEqual(@as(u16, 204), peer.resp(sid_nohead).status);
    try testing.expect(peer.resp(sid_nohead).end);
}

test "mutation run 2: a reset of ANOTHER stream leaves a detached stream alone" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const T = struct {
        var sid_g: ?u64 = null;
        var calls: u32 = 0;
        var count_after_reset: usize = 99;
        var closed_after_reset: ?u62 = null;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            if (!std.mem.eql(u8, req.path, "/sse")) return rw.writeAll("other");
            sid_g = req.stream_id;
            try rw.writer().writeAll("retry: 1000\n\n");
            try rw.flush();
            rw.detach();
        }

        fn idle(_: ?*anyopaque, d: Detached) IdleVerdict {
            calls += 1;
            if (calls == 1) return .proceed; // before the reset arrives
            count_after_reset = d.count();
            closed_after_reset = d.takeClosed();
            d.close(@intCast(sid_g.?));
            d.flush() catch {};
            return .close;
        }
    };
    T.sid_g = null;
    T.calls = 0;
    T.closed_after_reset = null;

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_sse = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/sse"), true);
    const sid_other = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/other"), false);
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendRstStream(&peer.wire, sid_other, .cancel);
    const stages = [_]StagedReader.Stage{ .{ .bytes = stage1 }, .{ .bytes = peer.wire.items } };
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &stages, &rbuf);
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    serve(gpa, .{ .handler = T.handler, .on_detached_idle = T.idle }, &sr.reader, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());

    try testing.expectEqual(@as(u32, 2), T.calls);
    try testing.expectEqual(@as(usize, 1), T.count_after_reset);
    try testing.expectEqual(@as(?u62, null), T.closed_after_reset);
    try testing.expect(peer.resp(sid_sse).data_end_stream);
}

test "mutation run 2: after the server's own GOAWAY (drain), a newer stream is REFUSED and an open one finishes" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const T = struct {
        var server: ?*Server = null;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            // The first request starts the server's graceful shutdown.
            if (std.mem.eql(u8, req.path, "/drainme")) server.?.draining.store(true, .seq_cst);
            try rw.writeAll("ok");
        }
    };
    var server = Server.init(io, gpa, .{ .handler = T.handler });
    defer server.deinit();
    T.server = &server;
    var control: Server.ConnControl = .{ .server = &server, .stream = undefined };

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_a = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/drainme"), true);
    const sid_c = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/c"), false);
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();
    // Second batch, after the GOAWAY went out: a new stream above its
    // last-stream-id, and the end of the open one.
    const sid_b = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/b"), true);
    try peer.conn.sendData(&peer.wire, sid_c, "x", true);
    // A third stage that never becomes readable: once drained, the server
    // must close on its own rather than wait for the peer.
    var never: std.Io.Event = .unset;
    const stages = [_]StagedReader.Stage{ .{ .bytes = stage1 }, .{ .bytes = peer.wire.items }, .{ .event = &never, .bytes = "x" } };
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &stages, &rbuf);
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    serve(gpa, .{ .handler = T.handler, .control = &control }, &sr.reader, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());

    try testing.expectEqual(@as(u16, 200), peer.resp(sid_a).status);
    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), peer.goaway);
    try testing.expectEqual(@as(?h2.ErrorCode, .refused_stream), peer.resp(sid_b).rst);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_c).status);
    try testing.expectEqualStrings("ok", peer.resp(sid_c).body.items);
    // One GOAWAY, naming the last stream taken: a second one after the
    // refused stream would carry a HIGHER last-stream-id (§6.8 forbids it).
    try testing.expectEqual(@as(?u31, sid_c), peer.conn.goaway_recv);
}

/// The caller's side of a graceful stop (`Options.draining`, `Options.idle`)
/// without a socket: hands out `bytes`, and at the first read past them
/// begins the stop, waits for `idle` and ends the stream -- what a caller's
/// receive-side shutdown looks like from in here.
const StopReader = struct {
    io: std.Io,
    bytes: []const u8,
    off: usize = 0,
    draining: std.atomic.Value(bool) = .init(false),
    idle: std.atomic.Value(bool) = .init(false),
    /// The connection is blocked in its read, the stop has begun.
    parked: std.atomic.Value(bool) = .init(false),
    idle_seen: bool = false,
    /// Still arrives after `idle` was seen, before the end of the stream.
    late: []const u8 = "",
    reader: Reader,

    fn init(io: std.Io, bytes: []const u8, buffer: []u8) StopReader {
        return .{
            .io = io,
            .bytes = bytes,
            .reader = .{ .vtable = &.{ .stream = streamFn }, .buffer = buffer, .seek = 0, .end = 0 },
        };
    }

    fn streamFn(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const sr: *StopReader = @alignCast(@fieldParentPtr("reader", r));
        const src = limit.sliceConst(sr.bytes[sr.off..]);
        if (src.len != 0) {
            try w.writeAll(src);
            sr.off += src.len;
            return src.len;
        }
        sr.draining.store(true, .release);
        sr.parked.store(true, .release);
        awaitFlag(sr.io, &sr.idle) catch return error.ReadFailed;
        sr.idle_seen = true;
        if (sr.late.len == 0) return error.EndOfStream;
        sr.bytes = sr.late;
        sr.off = 0;
        sr.late = "";
        return 0;
    }
};

test "draining: a connection with nothing open says GOAWAY when the caller ends its read; without the flag it ends silently" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    for ([_]bool{ true, false }) |stop| {
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/a"), true);
        var rbuf: [4096]u8 = undefined;
        var sr: StopReader = .init(threaded.io(), peer.wire.items, &rbuf);
        var out_buf: [8192]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var opts = streamOpts();
        opts.idle = &sr.idle;
        if (stop) opts.draining = &sr.draining;
        serve(gpa, opts, &sr.reader, &out);
        peer.wire.clearRetainingCapacity();
        try peer.feed(out.buffered());

        try testing.expect(sr.idle_seen);
        try testing.expect(peer.resp(sid).end);
        try testing.expectEqual(@as(?h2.ErrorCode, if (stop) .no_error else null), peer.goaway);
        try testing.expectEqual(@as(?u31, if (stop) sid else null), peer.conn.goaway_recv);
    }
}

test "draining: set before the session starts, the connection says GOAWAY and returns without reading" {
    const gpa = testing.allocator;
    var draining: std.atomic.Value(bool) = .init(true);
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    var in: Reader = .failing;
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var opts = streamOpts();
    opts.draining = &draining;
    serve(gpa, opts, &in, &out);
    try peer.feed(out.buffered());
    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), peer.goaway);
    try testing.expectEqual(@as(?u31, 0), peer.conn.goaway_recv);
}

test "draining: without a dispatcher, a newer stream is REFUSED, the open one finishes and the connection returns by itself" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const T = struct {
        var draining: std.atomic.Value(bool) = .init(false);
        var idle: std.atomic.Value(bool) = .init(false);
        var idle_in_handler: bool = false;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            if (idle.load(.monotonic)) idle_in_handler = true;
            if (std.mem.eql(u8, req.path, "/drainme")) draining.store(true, .monotonic);
            try rw.writeAll("ok");
        }
    };
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    const sid_a = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/drainme"), true);
    const sid_c = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/c"), false);
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();
    const sid_b = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/b"), true);
    try peer.conn.sendData(&peer.wire, sid_c, "x", true);
    // Stage 0 is read only once the connection, with nothing open yet, has
    // said so. The last stage never comes: the connection has to leave.
    var never: std.Io.Event = .unset;
    const stages = [_]StagedReader.Stage{
        .{ .gate = &T.idle, .bytes = stage0 },
        .{ .bytes = stage1 },
        .{ .bytes = peer.wire.items },
        .{ .event = &never, .bytes = "x" },
    };
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &stages, &rbuf);
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    serve(gpa, .{ .handler = T.handler, .draining = &T.draining, .idle = &T.idle }, &sr.reader, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());

    try testing.expect(!T.idle_in_handler);
    try testing.expect(T.idle.load(.monotonic));
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_a).status);
    try testing.expectEqual(@as(?h2.ErrorCode, .refused_stream), peer.resp(sid_b).rst);
    try testing.expectEqualStrings("ok", peer.resp(sid_c).body.items);
    try testing.expect(peer.resp(sid_c).end);
    // Said once, however many turns the open stream took.
    try testing.expectEqual(@as(usize, 1), countGoaways(out.buffered()));
    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), peer.goaway);
    try testing.expectEqual(@as(?u31, sid_c), peer.conn.goaway_recv);
}

test "draining: a client that leaves after the GOAWAY, its upload unfinished, is not sent another" {
    const gpa = testing.allocator;
    const T = struct {
        var draining: std.atomic.Value(bool) = .init(false);

        fn handler(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            draining.store(true, .monotonic);
            try rw.writeAll("ok");
        }
    };
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/a"), true);
    const sid_up = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/never-ends"), false);
    var out_buf: [8192]u8 = undefined;
    var in: Reader = .fixed(peer.wire.items);
    var out: Writer = .fixed(&out_buf);
    serve(gpa, .{ .handler = T.handler, .draining = &T.draining }, &in, &out);

    try testing.expectEqual(@as(usize, 1), countGoaways(out.buffered()));
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());
    try testing.expectEqualStrings("ok", peer.resp(sid).body.items);
    // No handler saw the upload, and the client can tell.
    try testing.expectEqual(@as(?h2.ErrorCode, .refused_stream), peer.resp(sid_up).rst);
}

fn countGoaways(bytes: []const u8) usize {
    var n: usize = 0;
    var rest = bytes;
    while (rest.len >= 9) {
        if (rest[3] == 0x7) n += 1;
        rest = rest[9 + std.mem.readInt(u24, rest[0..3], .big) ..];
    }
    return n;
}

test "draining: a connection error while the stop begins is the only GOAWAY, with its own code" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    var rbuf: [4096]u8 = undefined;
    var sr: StopReader = .init(threaded.io(), peer.wire.items, &rbuf);
    sr.late = &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0 }; // DATA on stream 0 (§6.1)
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var opts = streamOpts();
    opts.draining = &sr.draining;
    opts.idle = &sr.idle;
    serve(gpa, opts, &sr.reader, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());

    try testing.expect(sr.idle_seen);
    try testing.expectEqual(@as(usize, 1), countGoaways(out.buffered()));
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.goaway);
}

test "draining: the read ends, only a request nobody can finish is REFUSED; ready and running ones are left to the workers" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Ctx = struct {
        sr: *StopReader,
        out: *Writer,

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const c: *@This() = @ptrCast(@alignCast(req.context.?));
            if (std.mem.eql(u8, req.path, "/first")) {
                // Let the read end only now, and hold the one worker slot
                // until the connection task has said what it has to say.
                try awaitFlag(c.sr.io, &c.sr.parked);
                const before = @atomicLoad(usize, &c.out.end, .acquire);
                c.sr.idle.store(true, .release);
                const deadline = nowNs(c.sr.io) + @as(i96, gate_timeout_ms) * std.time.ns_per_ms;
                while (@atomicLoad(usize, &c.out.end, .acquire) == before) {
                    if (nowNs(c.sr.io) >= deadline) return error.GateTimeout;
                    std.Thread.yield() catch std.atomic.spinLoopHint();
                }
            }
            try rw.writeAll("ok");
        }
    };
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_first = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/first"), true);
    const sid_part = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/part"), false);
    const sid_ready = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/ready"), true);
    const sid_up = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-up"), false);
    const sid_big = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/big"), false);
    try peer.conn.sendData(&peer.wire, sid_big, "too large", false);

    var rbuf: [4096]u8 = undefined;
    var sr: StopReader = .init(io, peer.wire.items, &rbuf);
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var ctx: Ctx = .{ .sr = &sr, .out = &out };
    var pd = try PoolDispatcher.init(gpa, io, 1, 8);
    defer pd.deinit();
    serve(gpa, .{
        .handler = Ctx.handler,
        .context = &ctx,
        .stream_request = streamRoutes,
        .dispatcher = pd.iface(1),
        .max_body_bytes = 4,
        .draining = &sr.draining,
    }, &sr.reader, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());

    try testing.expect(sr.idle_seen);
    try testing.expectEqual(@as(?h2.ErrorCode, .refused_stream), peer.resp(sid_part).rst);
    for ([_]u31{ sid_first, sid_ready, sid_up }) |sid| {
        try testing.expectEqualStrings("ok", peer.resp(sid).body.items);
        try testing.expect(peer.resp(sid).rst != .refused_stream);
    }
    try testing.expectEqual(@as(u16, 413), peer.resp(sid_big).status);
    try testing.expect(peer.resp(sid_big).rst != .refused_stream);
    try testing.expectEqual(@as(?u31, sid_big), peer.conn.goaway_recv);
}

test "draining: a worker that finishes the last stream reports idle to a connection already blocked in its read" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Ctx = struct {
        sr: *StopReader,
        idle_in_handler: bool = false,

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const c: *@This() = @ptrCast(@alignCast(req.context.?));
            // Not before the connection task is in the read that only
            // `idle` ends.
            try awaitFlag(c.sr.io, &c.sr.parked);
            c.idle_in_handler = c.sr.idle.load(.monotonic);
            try rw.writeAll("late");
        }
    };
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/late"), true);
    var rbuf: [4096]u8 = undefined;
    var sr: StopReader = .init(io, peer.wire.items, &rbuf);
    var ctx: Ctx = .{ .sr = &sr };
    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    serve(gpa, .{
        .handler = Ctx.handler,
        .context = &ctx,
        .dispatcher = pd.iface(8),
        .draining = &sr.draining,
        .idle = &sr.idle,
    }, &sr.reader, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());

    try testing.expect(sr.idle_seen); // false: the wait timed out
    try testing.expect(!ctx.idle_in_handler);
    try testing.expectEqualStrings("late", peer.resp(sid).body.items);
    try testing.expect(peer.resp(sid).end);
    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), peer.goaway);
    try testing.expectEqual(@as(?u31, sid), peer.conn.goaway_recv);
}

/// `Options.waits` as its owner sees it: each step is what the connection has to
/// say while it waits for the client, and what the client sends then.
const WaitsReader = struct {
    io: std.Io,
    waits: Waits = .{},
    steps: []const Step,
    next: usize = 0,
    failed: ?usize = null,
    reader: Reader,

    const Step = struct {
        state: Waits.State = .{},
        /// Null: not looked at.
        received: ?usize = null,
        sent: ?usize = null,
        starved: ?u32 = null,
        heard: ?u32 = null,
        /// Set once all of that was seen.
        seen: ?*std.atomic.Value(bool) = null,
        bytes: []const u8 = "",
    };

    fn init(io: std.Io, steps: []const Step, buffer: []u8) WaitsReader {
        return .{
            .io = io,
            .steps = steps,
            .reader = .{ .vtable = &.{ .stream = streamFn }, .buffer = buffer, .seek = 0, .end = 0 },
        };
    }

    fn holds(wr: *const WaitsReader, st: Step) bool {
        const w = &wr.waits;
        // Asked from within the connection's read.
        var state = st.state;
        state.reading = true;
        if (w.state.load(.monotonic) != state) return false;
        if (st.received) |n| if (w.received.load(.monotonic) != n) return false;
        if (st.sent) |n| if (w.sent.load(.monotonic) != n) return false;
        if (st.starved) |n| if (w.starved.load(.monotonic) != n) return false;
        if (st.heard) |n| if (w.heard.load(.monotonic) != n) return false;
        return true;
    }

    fn streamFn(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const wr: *WaitsReader = @alignCast(@fieldParentPtr("reader", r));
        if (wr.next == wr.steps.len) return error.EndOfStream;
        const st = wr.steps[wr.next];
        const deadline = nowNs(wr.io) + 5 * std.time.ns_per_s;
        while (!wr.holds(st)) {
            if (nowNs(wr.io) < deadline) {
                std.Thread.yield() catch std.atomic.spinLoopHint();
                continue;
            }
            std.debug.print("step {d}: {any}, {any}\n", .{ wr.next, st, wr.waits });
            wr.failed = wr.next;
            return error.ReadFailed;
        }
        if (st.seen) |flag| flag.store(true, .release);
        wr.next += 1;
        if (st.bytes.len == 0) return error.EndOfStream;
        std.debug.assert(st.bytes.len <= limit.toInt() orelse st.bytes.len);
        try w.writeAll(st.bytes);
        return st.bytes.len;
    }

    fn expectAll(wr: *const WaitsReader) !void {
        try testing.expectEqual(null, wr.failed);
        try testing.expectEqual(wr.steps.len, wr.next);
    }
};

/// What a client sends, in pieces that live as long as the arena.
const Script = struct {
    peer: *TestPeer,
    arena: Allocator,

    fn take(sc: Script) ![]const u8 {
        defer sc.peer.wire.clearRetainingCapacity();
        return sc.arena.dupe(u8, sc.peer.wire.items);
    }
    fn open(sc: Script, method: []const u8, path: []const u8, end: bool) ![]const u8 {
        _ = try sc.peer.conn.startStream(&sc.peer.wire, &fieldsFor(method, path), end);
        return sc.take();
    }
    fn data(sc: Script, id: u31, bytes: []const u8, end: bool) ![]const u8 {
        try sc.peer.conn.sendData(&sc.peer.wire, id, bytes, end);
        return sc.take();
    }
    fn ping(sc: Script) ![]const u8 {
        try sc.peer.conn.sendPing(&sc.peer.wire, "01234567".*);
        return sc.take();
    }
    fn grant(sc: Script, id: u31, n: u31) ![]const u8 {
        try sc.peer.conn.sendWindowUpdate(&sc.peer.wire, id, n);
        return sc.take();
    }
};

test "waits: without a dispatcher, a head, a body, credit, and nothing" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var peer: TestPeer = .init(gpa, .{ .initial_window_size = 64 });
    defer peer.deinit();
    const c: Script = .{ .peer = &peer, .arena = arena_state.allocator() };

    try peer.conn.sendPreface(&peer.wire);
    const hello = try c.take();
    const big = try c.open("GET", "/big", true); // 1
    const one = try c.grant(1, 1);
    const rest = try c.grant(1, 1000);
    const echo = try c.open("POST", "/echo", false); // 3
    const echo_a = try c.data(3, "0123456789", false);
    const echo_b = try c.data(3, "ab", true);
    const count = try c.open("POST", "/stream-count", false); // 5
    const count_a = try c.data(5, "xyz", false);
    const count_b = try c.data(5, "", true);
    // A head in two frames.
    const whole = try c.open("GET", "/hello", true); // 7
    try h2.encodeHeaders(gpa, &peer.wire, 7, whole[9..][0..3], .{ .end_stream = true, .end_headers = false });
    const split_a = try c.take();
    try h2.encodeContinuation(gpa, &peer.wire, 7, whole[12..], true);
    const split_b = try c.take();

    const body: Waits.State = .{ .open = true, .body = true };
    const credit: Waits.State = .{ .open = true, .credit = true, .heads = 1 };
    const steps = [_]WaitsReader.Step{
        .{ .bytes = hello[0..10] },
        .{ .state = .{ .head = true }, .bytes = hello[10..] },
        // Too little to say what it is, then the head of a frame, then nearly all.
        .{ .heard = 2, .bytes = big[0..3] },
        .{ .heard = 3, .bytes = big[3..9] },
        .{ .state = .{ .head = true }, .bytes = big[9 .. big.len - 1] },
        .{ .state = .{ .head = true }, .sent = 0, .starved = 0, .bytes = big[big.len - 1 ..] },
        .{ .state = credit, .sent = 64, .starved = 1, .bytes = one },
        .{ .state = credit, .sent = 65, .starved = 2, .bytes = rest },
        .{ .state = .{ .heads = 1 }, .sent = big_body.len, .starved = 2, .bytes = echo },
        .{ .state = with(body, 2), .received = 0, .bytes = echo_a },
        .{ .state = with(body, 2), .received = 10, .bytes = echo_b },
        .{ .state = .{ .heads = 2 }, .received = 12, .bytes = count },
        // An octet counts when it is here, not when its frame is whole.
        .{ .state = with(body, 3), .bytes = count_a[0..10] },
        .{ .state = with(body, 3), .received = 13, .bytes = count_a[10..11] },
        .{ .state = with(body, 3), .received = 14, .bytes = count_a[11..] },
        .{ .state = with(body, 3), .received = 15, .bytes = count_b },
        .{ .state = .{ .heads = 3 }, .bytes = split_a },
        .{ .state = .{ .head = true, .heads = 3 }, .bytes = split_b },
        .{ .state = .{ .heads = 4 } },
    };
    var rbuf: [4096]u8 = undefined;
    var wr: WaitsReader = .init(threaded.io(), &steps, &rbuf);
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var opts = streamOpts();
    opts.waits = &wr.waits;
    serve(gpa, opts, &wr.reader, &out);
    try wr.expectAll();
    try peer.feed(out.buffered());
    try testing.expectEqualStrings(big_body, peer.resp(1).body.items);
    try testing.expectEqualStrings("0123456789ab", peer.resp(3).body.items);
    try testing.expectEqualStrings("hello", peer.resp(7).body.items);
}

fn with(state: Waits.State, heads: u24) Waits.State {
    var st = state;
    st.heads = heads;
    return st;
}

/// `Options.body_limits` for the tests: the body of a request for `…?quiet` has
/// no clock.
fn quietRoutes(_: ?*anyopaque, preview: RequestPreview) BodyLimits {
    const target = preview.get(":path") orelse return .{};
    return if (std.mem.endsWith(u8, target, "?quiet")) .{ .timeout = 0 } else .{};
}

test "waits: a body that body_limits left without a clock is not one the client owes, collected or read; its octets count" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    const c: Script = .{ .peer = &peer, .arena = arena_state.allocator() };

    try peer.conn.sendPreface(&peer.wire);
    const hello = try c.take();
    const echo = try c.open("POST", "/echo?quiet", false); // 1
    const echo_a = try c.data(1, "0123456789", false);
    const echo_b = try c.data(1, "ab", true);
    const count = try c.open("POST", "/stream-count?quiet", false); // 3
    const count_a = try c.data(3, "xyz", false);
    const count_b = try c.data(3, "", true);
    const plain = try c.open("POST", "/echo", false); // 5
    const plain_b = try c.data(5, "q", true);

    const open: Waits.State = .{ .open = true };
    const steps = [_]WaitsReader.Step{
        .{ .bytes = hello },
        .{ .bytes = echo },
        // Collected: open, and nothing is owed.
        .{ .state = with(open, 1), .received = 0, .bytes = echo_a },
        .{ .state = with(open, 1), .received = 10, .bytes = echo_b },
        .{ .state = .{ .heads = 1 }, .received = 12, .bytes = count },
        // Its handler waits for the body: each of these is read from within that wait.
        .{ .state = with(open, 2), .bytes = count_a },
        .{ .state = with(open, 2), .received = 15, .bytes = count_b },
        // The route beside them is counted as ever.
        .{ .state = .{ .heads = 2 }, .bytes = plain },
        .{ .state = with(.{ .open = true, .body = true }, 3), .bytes = plain_b },
        .{ .state = .{ .heads = 3 }, .received = 16 },
    };
    var rbuf: [4096]u8 = undefined;
    var wr: WaitsReader = .init(threaded.io(), &steps, &rbuf);
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var opts = streamOpts();
    opts.waits = &wr.waits;
    opts.body_limits = quietRoutes;
    serve(gpa, opts, &wr.reader, &out);
    try wr.expectAll();
    try peer.feed(out.buffered());
    try testing.expectEqualStrings("0123456789ab", peer.resp(1).body.items);
    try testing.expect(peer.resp(3).end);
    try testing.expectEqualStrings("q", peer.resp(5).body.items);
}

test "waits: with a dispatcher, a handler that works owes its client an answer and not the other way round" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Ctx = struct {
        io: std.Io,
        looked: [2]std.atomic.Value(bool) = @splat(.init(false)),

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const c: *@This() = @ptrCast(@alignCast(req.context.?));
            // Beside another stream's body, and alone.
            const i: usize = @intFromBool(std.mem.eql(u8, req.path, "/stream-alone"));
            try awaitFlag(c.io, &c.looked[i]);
            var buf: [64]u8 = undefined;
            const n = try req.reader().readSliceShort(&buf);
            try rw.writer().print("{d}", .{n});
            try rw.writeAll(big_body);
        }
    };
    var peer: TestPeer = .init(gpa, .{ .initial_window_size = 64 });
    defer peer.deinit();
    const c: Script = .{ .peer = &peer, .arena = arena_state.allocator() };
    try peer.conn.sendPreface(&peer.wire);
    const hello = try c.take();
    const alone = try c.open("POST", "/stream-alone", false); // 1
    const alone_body = try c.data(1, "abc", true);
    const alone_rest = try c.grant(1, 1000);
    const work = try c.open("GET", "/work", true); // 3
    const collected = try c.open("POST", "/collected", false); // 5
    const reset = blk: {
        try peer.conn.sendRstStream(&peer.wire, 5, .cancel);
        break :blk try c.take();
    };
    const work_rest = try c.grant(3, 1000);

    var ctx: Ctx = .{ .io = io };
    const total = big_body.len + 1;
    const all = [_]WaitsReader.Step{
        .{ .bytes = hello },
        .{ .bytes = alone },
        // The handler works and does not read: its client owes nothing yet.
        .{ .state = .{ .open = true, .heads = 1 }, .seen = &ctx.looked[1], .bytes = try c.ping() },
        .{ .state = .{ .open = true, .body = true, .heads = 1 }, .bytes = alone_body },
        .{ .state = .{ .open = true, .credit = true, .heads = 1 }, .received = 3, .sent = 64, .starved = 1, .bytes = alone_rest },
        .{ .state = .{ .heads = 1 }, .sent = total, .bytes = work },
        .{ .state = .{ .open = true, .heads = 2 }, .bytes = collected },
        .{ .state = .{ .open = true, .body = true, .heads = 3 }, .bytes = reset },
        .{ .state = .{ .open = true, .heads = 3 }, .seen = &ctx.looked[0], .bytes = try c.ping() },
        .{ .state = .{ .open = true, .credit = true, .heads = 3 }, .starved = 2, .bytes = work_rest },
        .{ .state = .{ .heads = 3 }, .sent = 2 * total },
    };
    var rbuf: [4096]u8 = undefined;
    var wr: WaitsReader = .init(io, &all, &rbuf);
    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    serve(gpa, .{
        .handler = Ctx.handler,
        .context = &ctx,
        .stream_request = streamRoutes,
        .dispatcher = pd.iface(8),
        .waits = &wr.waits,
    }, &wr.reader, &out);
    try wr.expectAll();
}

test "waits: a detached response says so, and asks nothing of its client" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const T = struct {
        fn handler(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            try rw.commitHead();
            rw.detach();
        }
        fn idle(_: ?*anyopaque, d: Detached) IdleVerdict {
            if (d.writable(1) == 3) d.push(1, "abc") catch return .close;
            d.flush() catch return .close;
            return .proceed;
        }
    };
    var peer: TestPeer = .init(gpa, .{ .initial_window_size = 3 });
    defer peer.deinit();
    const c: Script = .{ .peer = &peer, .arena = arena_state.allocator() };
    try peer.conn.sendPreface(&peer.wire);
    const hello = try c.take();
    const get = try c.open("GET", "/events", true);
    try peer.conn.sendRstStream(&peer.wire, 1, .cancel);
    const reset = try c.take();
    const steps = [_]WaitsReader.Step{
        .{ .bytes = hello },
        .{ .bytes = get },
        .{ .state = .{ .open = true, .detached = true, .heads = 1 }, .sent = 3, .starved = 0, .bytes = reset },
        .{ .state = .{ .heads = 1 } },
    };
    var rbuf: [4096]u8 = undefined;
    var wr: WaitsReader = .init(threaded.io(), &steps, &rbuf);
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    serve(gpa, .{ .handler = T.handler, .on_detached_idle = T.idle, .waits = &wr.waits }, &wr.reader, &out);
    try wr.expectAll();
}

test "draining: with a dispatcher, an upload in progress is read to its end and answered, a newer stream REFUSED" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Ctx = struct {
        draining: std.atomic.Value(bool) = .init(false),
        idle: std.atomic.Value(bool) = .init(false),
        entered: std.atomic.Value(bool) = .init(false),

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const c: *@This() = @ptrCast(@alignCast(req.context.?));
            c.draining.store(true, .monotonic);
            c.entered.store(true, .release);
            var buf: [64]u8 = undefined;
            const n = try req.reader().readSliceShort(&buf);
            try rw.writeAll(buf[0..n]);
        }
    };
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_up = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-up"), false);
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendData(&peer.wire, sid_up, "first ", false);
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();
    const sid_new = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/new"), true);
    try peer.conn.sendData(&peer.wire, sid_up, "second", true);

    var ctx: Ctx = .{};
    var rbuf: [4096]u8 = undefined;
    // The stop begins while the connection waits for stage 1, whose frame is
    // what lets it see the flag; stage 2 then comes after the GOAWAY.
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .gate = &ctx.entered, .bytes = stage1 },
        .{ .bytes = peer.wire.items },
        .{ .gate = &ctx.idle, .bytes = "" },
    }, &rbuf);
    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    serve(gpa, .{
        .handler = Ctx.handler,
        .context = &ctx,
        .stream_request = streamRoutes,
        .dispatcher = pd.iface(8),
        .draining = &ctx.draining,
        .idle = &ctx.idle,
    }, &sr.reader, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());

    try testing.expectEqualStrings("first second", peer.resp(sid_up).body.items);
    try testing.expect(peer.resp(sid_up).end);
    try testing.expectEqual(@as(?h2.ErrorCode, .refused_stream), peer.resp(sid_new).rst);
    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), peer.goaway);
    try testing.expectEqual(@as(?u31, sid_up), peer.conn.goaway_recv);
}

test "draining: a detached stream is an open one; closed by the hook, the connection is idle" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const T = struct {
        var sr: *StopReader = undefined;
        var sid_g: ?u64 = null;
        var calls: u32 = 0;
        var idle_in_hook: ?bool = null;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            sid_g = req.stream_id;
            try rw.writer().writeAll("retry: 1000\n\n");
            try rw.flush();
            rw.detach();
        }

        fn hook(_: ?*anyopaque, d: Detached) IdleVerdict {
            calls += 1;
            idle_in_hook = sr.idle.load(.monotonic);
            d.close(@intCast(sid_g.?));
            d.flush() catch {};
            return .proceed;
        }
    };
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/sse"), true);
    var rbuf: [4096]u8 = undefined;
    var sr: StopReader = .init(threaded.io(), peer.wire.items, &rbuf);
    T.sr = &sr;
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    serve(gpa, .{
        .handler = T.handler,
        .on_detached_idle = T.hook,
        .draining = &sr.draining,
        .idle = &sr.idle,
    }, &sr.reader, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());

    try testing.expectEqual(@as(u32, 1), T.calls);
    try testing.expectEqual(@as(?bool, false), T.idle_in_hook);
    try testing.expect(sr.idle_seen);
    try testing.expect(peer.resp(sid).data_end_stream);
    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), peer.goaway);
}

test "mutation run 2: on_error reports what h1 reports — 413 request_refused for an over-cap body, 500 handler_failed before the head, status 0 after it" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_over = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-count"), false);
    try peer.conn.sendData(&peer.wire, sid_over, strRepeat("z", 32), true);
    const sid_fail = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/fail"), true);
    const sid_bigfail = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/bigfail"), true);
    var log: ErrorLog = .{};
    var out_buf: [32 * 1024]u8 = undefined;
    var opts = streamOpts();
    opts.max_body_bytes = 8;
    opts.on_error = ErrorLog.record;
    opts.on_error_ctx = &log;
    try runOffline(&peer, opts, &out_buf);

    try testing.expectEqual(@as(u16, 413), peer.resp(sid_over).status);
    try testing.expectEqual(@as(u16, 500), peer.resp(sid_fail).status);
    try testing.expectEqual(@as(?h2.ErrorCode, .internal_error), peer.resp(sid_bigfail).rst);
    try testing.expectEqual(@as(usize, 3), log.n);
    try testing.expectEqual(Server.ErrorKind.request_refused, log.events[0].kind);
    try testing.expectEqual(@as(?anyerror, error.BodyTooLarge), log.events[0].err);
    try testing.expectEqual(@as(u16, 413), log.events[0].status);
    try testing.expectEqual(Server.ErrorKind.handler_failed, log.events[1].kind);
    try testing.expectEqual(@as(?anyerror, error.Boom), log.events[1].err);
    try testing.expectEqual(@as(u16, 500), log.events[1].status);
    try testing.expectEqual(Server.ErrorKind.handler_failed, log.events[2].kind);
    try testing.expectEqual(@as(?anyerror, error.Boom), log.events[2].err);
    try testing.expectEqual(@as(u16, 0), log.events[2].status);
}

fn bodyLimitHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    var limit: Server.BodyLimit = undefined;
    const r = limit.init(req, rw, 5);
    var buf: [16]u8 = undefined;
    var w: Writer = .fixed(&buf);
    _ = r.stream(&w, .limited(buf.len)) catch {};
    var out: [32]u8 = undefined;
    try rw.writeAll(try std.mem.print(&out, "read {d} exceeded {}", .{ w.buffered().len, limit.exceeded }));
}

test "mutation run 2: a buffered h2 body carries its length into the request head (BodyLimit refuses it before reading)" {
    // The h2 head synthesizes `content_length` from the buffered body, so
    // `BodyLimit` sees a declared length over its cap and refuses up front,
    // exactly as on h1 — not after handing out the first `max` octets.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/limit"), false);
    try peer.conn.sendData(&peer.wire, sid, "0123456789", true);
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = bodyLimitHandler }, &out_buf);
    try testing.expectEqualStrings("read 0 exceeded true", peer.resp(sid).body.items);
}

test "mutation run 2: a .close disposition ends the single-task connection — the next ready stream is not served" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_over = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    try peer.conn.sendData(&peer.wire, sid_over, strRepeat("z", 32), true);
    const sid_next = try peer.conn.startStream(&peer.wire, &get_fields, true);
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler, .max_body_bytes = 8 }, &out_buf);
    try testing.expectEqual(@as(u16, 413), peer.resp(sid_over).status);
    try testing.expect(!peer.resps.contains(sid_next));
}

const CapProbe = struct {
    var live: std.atomic.Value(u32) = .init(0);
    var max_live: std.atomic.Value(u32) = .init(0);

    fn handler(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const now = live.fetchAdd(1, .acq_rel) + 1;
        _ = max_live.fetchMax(now, .acq_rel);
        // Stay inside the handler a while, so that a third handler the
        // dispatcher should NOT have started overlaps with the first two.
        var spins: u32 = 0;
        while (spins < 200_000 and live.load(.acquire) < 3) : (spins += 1) {
            std.Thread.yield() catch std.atomic.spinLoopHint();
        }
        _ = live.fetchSub(1, .acq_rel);
        try rw.writeAll("ok");
    }
};

test "mutation run 2: dispatcher — never more handlers in flight than max_concurrent_handlers" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    CapProbe.live.store(0, .release);
    CapProbe.max_live.store(0, .release);
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    var sids: [6]u31 = undefined;
    for (&sids) |*sid| sid.* = try stageGet(&peer, "/x");
    var pd = try PoolDispatcher.init(gpa, io, 4, 64);
    defer pd.deinit();
    var out_buf: [32 * 1024]u8 = undefined;
    try runOffline(&peer, .{ .handler = CapProbe.handler, .dispatcher = pd.iface(2) }, &out_buf);
    for (sids) |sid| try testing.expectEqualStrings("ok", peer.resp(sid).body.items);
    try testing.expect(CapProbe.max_live.load(.acquire) <= 2);
}

test "dispatcher: a stream that waits for a handler's place gets it, also when the pool has no other" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    var sids: [6]u31 = undefined;
    for (&sids) |*sid| sid.* = try stageGet(&peer, "/hello");
    var pd = try PoolDispatcher.init(gpa, threaded.io(), 2, 1);
    defer pd.deinit();
    var out_buf: [32 * 1024]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler, .dispatcher = pd.iface(1) }, &out_buf);
    for (sids) |sid| try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expectEqual(@as(u32, 0), pd.live.load(.acquire));
}

test "mutation run 2: dispatcher — a worker's .close stops further dispatch on that connection" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_over = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    try peer.conn.sendData(&peer.wire, sid_over, strRepeat("z", 32), true);
    const sid_next = try stageGet(&peer, "/hello");
    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();
    var out_buf: [8192]u8 = undefined;
    // Cap 1: the second stream waits for the first worker's slot, and that
    // worker retires with `.close` (413 on a buffered over-cap body).
    try runOffline(&peer, .{ .handler = testHandler, .max_body_bytes = 8, .dispatcher = pd.iface(1) }, &out_buf);
    try testing.expectEqual(@as(u16, 413), peer.resp(sid_over).status);
    try testing.expect(!peer.resps.contains(sid_next));
}

test "mutation run 2: two Content-Encoding fields are a coding list — 415, as on h1" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const fields = [_]hpack.Field{
        .{ .name = ":method", .value = "POST" },              .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/echo" },               .{ .name = ":authority", .value = "t" },
        .{ .name = "content-encoding", .value = "identity" }, .{ .name = "content-encoding", .value = "identity" },
    };
    const sid = try peer.conn.startStream(&peer.wire, &fields, false);
    try peer.conn.sendData(&peer.wire, sid, "abc", true);
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);
    try testing.expectEqual(@as(u16, 415), peer.resp(sid).status);
}

test "mutation run 2: a streaming request's declared content-length reaches the head (BodyLimit refuses it up front)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const fields = [_]hpack.Field{
        .{ .name = ":method", .value = "POST" },        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/stream-limit" }, .{ .name = ":authority", .value = "t" },
        .{ .name = "content-length", .value = "10" },
    };
    const sid = try peer.conn.startStream(&peer.wire, &fields, false);
    try peer.conn.sendData(&peer.wire, sid, "0123456789", true);
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = bodyLimitHandler, .stream_request = streamRoutes }, &out_buf);
    try testing.expectEqualStrings("read 0 exceeded true", peer.resp(sid).body.items);
}

var over_cap_seen: ?bool = null;

fn overCapProbe(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    _ = req.reader().discardRemaining() catch |e| {
        over_cap_seen = req.bodyOverCap();
        return e;
    };
    over_cap_seen = req.bodyOverCap();
    try rw.writeAll("ok");
}

test "h2 Request.bodyOverCap: a streamed body over max_body_bytes and a gzip body over the decompressed cap both say so; a body within the caps does not" {
    const gpa = testing.allocator;
    var out_buf: [16384]u8 = undefined;
    // Streamed body over the cap.
    {
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-over"), false);
        try peer.conn.sendData(&peer.wire, sid, strRepeat("z", 32), true);
        over_cap_seen = null;
        try runOffline(&peer, .{ .handler = overCapProbe, .stream_request = streamRoutes, .max_body_bytes = 8 }, &out_buf);
        try testing.expectEqual(@as(u16, 413), peer.resp(sid).status);
        try testing.expectEqual(@as(?bool, true), over_cap_seen);
    }
    // Streamed body within the cap.
    {
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-fits"), false);
        try peer.conn.sendData(&peer.wire, sid, "abc", true);
        over_cap_seen = null;
        try runOffline(&peer, .{ .handler = overCapProbe, .stream_request = streamRoutes, .max_body_bytes = 8 }, &out_buf);
        try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
        try testing.expectEqual(@as(?bool, false), over_cap_seen);
    }
    // Gzip body over / within the decompressed cap.
    const compressed = try gzipOf(gz_plain);
    defer gpa.free(compressed);
    for ([_]struct { cap: u64, status: u16, seen: bool }{
        .{ .cap = 16, .status = 413, .seen = true },
        .{ .cap = 1 << 20, .status = 200, .seen = false },
    }) |c| {
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const sid = try peer.conn.startStream(&peer.wire, &postEncoded("/echo", "gzip"), false);
        try peer.conn.sendData(&peer.wire, sid, compressed, true);
        over_cap_seen = null;
        try runOffline(&peer, .{ .handler = overCapProbe, .max_decompressed_request_bytes = c.cap }, &out_buf);
        try testing.expectEqual(c.status, peer.resp(sid).status);
        try testing.expectEqual(@as(?bool, c.seen), over_cap_seen);
    }
}

fn shortReadHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    var buf: [512]u8 = undefined;
    const n = try req.reader().readSliceShort(&buf);
    var out: [16]u8 = undefined;
    try rw.writeAll(try std.mem.print(&out, "n={d}", .{n}));
}

test "h2c serve: a valid gzip body read with readSliceShort is served with verify_inbound_trailer on and off (GunzipBody is polled again after EndOfStream)" {
    const gpa = testing.allocator;
    const compressed = try gzipOf(gz_plain);
    defer gpa.free(compressed);
    for ([_]bool{ true, false }) |verify| {
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const sid = try peer.conn.startStream(&peer.wire, &postEncoded("/echo", "gzip"), false);
        try peer.conn.sendData(&peer.wire, sid, compressed, true);
        var out_buf: [16384]u8 = undefined;
        try runOffline(&peer, .{ .handler = shortReadHandler, .max_decompressed_request_bytes = 1 << 20, .verify_inbound_trailer = verify }, &out_buf);
        try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
        var want: [16]u8 = undefined;
        try testing.expectEqualStrings(try std.mem.print(&want, "n={d}", .{gz_plain.len}), peer.resp(sid).body.items);
    }
}

fn closeHandler(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.setHeader("Connection", "close");
    try rw.writeAll("bye");
}

test "mutation run 2: a handler's Connection: close is a graceful GOAWAY on h2, and nothing after it is served" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/bye");
    const sid_next = try stageGet(&peer, "/bye");
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = closeHandler }, &out_buf);
    try testing.expectEqualStrings("bye", peer.resp(sid).body.items);
    try testing.expect(peer.resp(sid).header("connection") == null);
    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), peer.goaway);
    try testing.expect(!peer.resps.contains(sid_next));
}

test "mutation run 2: error_headers — a 64-byte name rides the server's own answer, a 65-byte one is skipped" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/fail");
    const name64 = "X-" ++ strRepeat("a", 62);
    const name65 = "X-" ++ strRepeat("b", 63);
    const extra = [_]http.Header{
        .{ .name = name64, .value = "64" },
        .{ .name = name65, .value = "65" },
    };
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler, .error_headers = &extra }, &out_buf);
    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 500), c.status);
    try testing.expectEqualStrings("64", c.header("x-" ++ strRepeat("a", 62)).?);
    try testing.expect(c.header("x-" ++ strRepeat("b", 63)) == null);
}

fn orderedLongHandler(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.writeAll(strRepeat("A", 100));
    try rw.writeAll(long_body);
    try rw.writeAll(strRepeat("Z", 100));
}

test "mutation run 2: a response past the hold buffer keeps its octets in order" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/long");
    var out_buf: [32 * 1024]u8 = undefined;
    try runOffline(&peer, .{ .handler = orderedLongHandler }, &out_buf);
    const want = strRepeat("A", 100) ++ long_body ++ strRepeat("Z", 100);
    try testing.expectEqualStrings(want, peer.resp(sid).body.items);
    try testing.expect(peer.resp(sid).end);
}

test "mutation run 2: streaming body — exactly max_body_bytes is fine; more DATA than content-length fails the stream" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_exact = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-count"), false);
    try peer.conn.sendData(&peer.wire, sid_exact, "01234567", true);
    const over_cl = [_]hpack.Field{
        .{ .name = ":method", .value = "POST" },        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/stream-count" }, .{ .name = ":authority", .value = "t" },
        .{ .name = "content-length", .value = "4" },
    };
    const sid_over = try peer.conn.startStream(&peer.wire, &over_cl, false);
    try peer.conn.sendData(&peer.wire, sid_over, "0123456", true);
    var out_buf: [8192]u8 = undefined;
    var opts = streamOpts();
    opts.max_body_bytes = 8;
    try runOffline(&peer, opts, &out_buf);
    try testing.expectEqualStrings("streamed 8 in 1 reads trailer=none", peer.resp(sid_exact).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid_over).rst);
}

test "mutation run 2: a request `te` other than trailers is malformed (§8.2.2); `te: trailers` serves" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid_bad = try peer.conn.startStream(&peer.wire, &fieldsWith("/hello", "t", "te", "gzip"), true);
    const sid_ok = try peer.conn.startStream(&peer.wire, &fieldsWith("/hello", "t", "te", "trailers"), true);
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid_bad).rst);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid_ok).status);
}

test "mutation run 2: HEADERS flooding a stream we reset burn the unproductive budget (GOAWAY ENHANCE_YOUR_CALM)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    // A malformed request: the server resets the stream.
    const sid = try peer.conn.startStream(&peer.wire, &fieldsWith("/hello", "t", "te", "gzip"), true);
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    // Then trailer-shaped HEADERS on that dead stream, far over the budget.
    // Each block (one indexed field) is decoded and dropped for the HPACK
    // table's sake, so every one costs work and none is progress.
    var flood: std.ArrayList(u8) = .empty;
    defer flood.deinit(gpa);
    for (0..32) |_| try h2.encodeHeaders(gpa, &flood, sid, "\x82", .{ .end_stream = true, .end_headers = true });
    const stages = [_]StagedReader.Stage{ .{ .bytes = stage1 }, .{ .bytes = flood.items } };
    var rbuf: [8192]u8 = undefined;
    var sr: StagedReader = .init(io, &stages, &rbuf);
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    serve(gpa, .{ .handler = testHandler, .limits = .{ .max_unproductive_frames = 8 } }, &sr.reader, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid).rst);
    try testing.expectEqual(@as(?h2.ErrorCode, .enhance_your_calm), peer.goaway);
}

test "mutation run 2: a live detached stream keeps the connection open through the peer's GOAWAY and through our own drain" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const T = struct {
        var sid_g: ?u64 = null;
        var server: ?*Server = null;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            sid_g = req.stream_id;
            if (server) |srv| srv.draining.store(true, .seq_cst);
            try rw.writer().writeAll("retry: 1000\n\n");
            try rw.flush();
            rw.detach();
        }

        var calls: u32 = 0;

        fn idle(_: ?*anyopaque, d: Detached) IdleVerdict {
            const id: u31 = @intCast(sid_g.?);
            calls += 1;
            if (calls == 1) {
                // First round: push, keep the stream open, wait for the peer.
                d.push(id, "data: last\n\n") catch return .close;
                d.flush() catch {};
                return .proceed;
            }
            d.close(id);
            d.flush() catch {};
            return .proceed;
        }

        /// Request (+ GOAWAY) in stage 1, a PING in stage 2: the PING is
        /// what brings the loop round to the hook a second time.
        fn run(a: Allocator, sio: std.Io, peer: *TestPeer, with_goaway: bool, opts: Options) !u31 {
            try peer.conn.sendPreface(&peer.wire);
            const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/sse"), true);
            if (with_goaway) try peer.conn.sendGoaway(&peer.wire, .no_error, "");
            const stage1 = try a.dupe(u8, peer.wire.items);
            defer a.free(stage1);
            peer.wire.clearRetainingCapacity();
            try peer.conn.sendPing(&peer.wire, @splat(7));
            const stages = [_]StagedReader.Stage{ .{ .bytes = stage1 }, .{ .bytes = peer.wire.items } };
            var rbuf: [4096]u8 = undefined;
            var sr: StagedReader = .init(sio, &stages, &rbuf);
            var out_buf: [8192]u8 = undefined;
            var out: Writer = .fixed(&out_buf);
            serve(a, opts, &sr.reader, &out);
            peer.wire.clearRetainingCapacity();
            try peer.feed(out.buffered());
            return sid;
        }
    };
    // (1) The peer's GOAWAY arrives with the request.
    {
        T.sid_g = null;
        T.server = null;
        T.calls = 0;
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        const sid = try T.run(gpa, io, &peer, true, .{ .handler = T.handler, .on_detached_idle = T.idle });
        try testing.expectEqual(@as(u32, 2), T.calls);
        try testing.expectEqualStrings("retry: 1000\n\ndata: last\n\n", peer.resp(sid).body.items);
        try testing.expect(peer.resp(sid).data_end_stream);
    }
    // (2) Our own drain starts while the stream is detached.
    {
        var server = Server.init(io, gpa, .{ .handler = T.handler });
        defer server.deinit();
        T.sid_g = null;
        T.server = &server;
        T.calls = 0;
        var control: Server.ConnControl = .{ .server = &server, .stream = undefined };
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        const sid = try T.run(gpa, io, &peer, false, .{ .handler = T.handler, .on_detached_idle = T.idle, .control = &control });
        try testing.expectEqual(@as(u32, 2), T.calls);
        try testing.expectEqualStrings("retry: 1000\n\ndata: last\n\n", peer.resp(sid).body.items);
        try testing.expect(peer.resp(sid).data_end_stream);
        try testing.expectEqual(@as(?h2.ErrorCode, .no_error), peer.goaway);
    }
}

test "mutation run 2: dispatcher — connRequestIndex counts the requests of the connection" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid0 = try stageGet(&peer, "/meta");
    const sid1 = try stageGet(&peer, "/meta");
    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler, .dispatcher = pd.iface(1) }, &out_buf);
    try testing.expectEqualStrings("none #0 host=t", peer.resp(sid0).body.items);
    try testing.expectEqualStrings("none #1 host=t", peer.resp(sid1).body.items);
}

test "mutation run 2: a peer RST_STREAM forgets the pending request, so the peer's GOAWAY drains the connection" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    try peer.conn.sendRstStream(&peer.wire, sid, .cancel);
    try peer.conn.sendGoaway(&peer.wire, .no_error, "");
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);
    try testing.expect(!peer.resps.contains(sid));
    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), peer.goaway);
}

test "mutation run 2: a stream-scoped protocol error forgets the pending request, so the peer's GOAWAY drains the connection" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/echo"), false);
    // A second HEADERS without END_STREAM: malformed trailers (§8.1), a
    // stream error the server recovers from with RST_STREAM.
    try peer.conn.sendHeaders(&peer.wire, sid, &.{.{ .name = "x-t", .value = "1" }}, false);
    try peer.conn.sendGoaway(&peer.wire, .no_error, "");
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid).rst);
    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), peer.goaway);
}

test "mutation run 2: a peer reset while the handler reads a streaming body gets no RST_STREAM(NO_ERROR) back" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-count"), false);
    try peer.conn.sendData(&peer.wire, sid, "ab", false);
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendRstStream(&peer.wire, sid, .cancel);
    const stages = [_]StagedReader.Stage{ .{ .bytes = stage1 }, .{ .bytes = peer.wire.items } };
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &stages, &rbuf);
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    serve(gpa, streamOpts(), &sr.reader, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());
    // The stream is the peer's to have ended: no response and no reset of
    // ours follows its RST_STREAM.
    try testing.expect(!peer.resps.contains(sid));
}

test "mutation run 2: after answering the peer's GOAWAY the server closes on its own, without reading again" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/hello");
    try peer.conn.sendGoaway(&peer.wire, .no_error, "");
    // A second stage that never becomes readable: a server that went back
    // to the socket after draining would wait here forever.
    var never: std.Io.Event = .unset;
    const stages = [_]StagedReader.Stage{ .{ .bytes = peer.wire.items }, .{ .event = &never, .bytes = "x" } };
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &stages, &rbuf);
    var out_buf: [8192]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    serve(gpa, .{ .handler = testHandler }, &sr.reader, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());
    try testing.expectEqualStrings("hello", peer.resp(sid).body.items);
    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), peer.goaway);
}

test "Detached.push on a stream already closed is StreamGone, not WouldBlock (2026-11-07, wave-2 finding)" {
    // After `close(id)` (or a peer reset) the stream is retired and
    // `writable` is 0; `push` must say `StreamGone`, not `WouldBlock`
    // ("wait for credit" for a stream that can never take another octet).
    const gpa = testing.allocator;
    const T = struct {
        var sid_g: ?u64 = null;
        var after_close: ?anyerror = null;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            sid_g = req.stream_id;
            try rw.writer().writeAll("retry: 1000\n\n");
            try rw.flush();
            rw.detach();
        }

        fn idle(_: ?*anyopaque, d: Detached) IdleVerdict {
            const id: u31 = @intCast(sid_g.?);
            d.close(id);
            d.push(id, "late") catch |err| {
                after_close = err;
            };
            d.flush() catch {};
            return .proceed;
        }
    };
    T.sid_g = null;
    T.after_close = null;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    _ = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/sse"), true);
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = T.handler, .on_detached_idle = T.idle }, &out_buf);
    try testing.expectEqual(@as(?anyerror, error.StreamGone), T.after_close);
}

test "Job.consume: a streaming body never holds much more than its unread window (2026-11-07)" {
    // The peer keeps a 64 KiB window full while the handler reads 1000
    // octets at a time: the cursor never meets the end, so before the fix
    // the buffer grew by every octet received (here 8 MiB).
    const gpa = testing.allocator;
    var job: Job = .{ .id = 1, .headers = undefined, .streaming = true };
    defer job.body.deinit(gpa);
    const window = 64 * 1024;
    const chunk = try gpa.alloc(u8, window);
    defer gpa.free(chunk);
    var sent: usize = 0;
    var taken: usize = 0;
    var high: usize = 0;
    while (sent < 8 << 20) {
        // Refill the window: unread never exceeds it.
        const room = window - job.unread().len;
        for (chunk[0..room], sent..) |*b, k| b.* = @truncate(k); // octet k of the upload
        try job.body.appendSlice(gpa, chunk[0..room]);
        sent += room;
        high = @max(high, job.body.items.len);
        const got = job.unread();
        const n = @min(got.len, 1000);
        // The unread bytes survive compaction in order.
        try testing.expectEqual(@as(u8, @truncate(taken)), got[0]);
        job.consume(n);
        taken += n;
    }
    try testing.expect(high <= 2 * window + Job.reclaim_min_bytes);
    // A full drain still clears the buffer.
    job.consume(job.unread().len);
    try testing.expectEqual(@as(usize, 0), job.body.items.len);
    try testing.expectEqual(@as(usize, 0), job.read_pos);
}

// ── whole-module mutation run, wave 3 (SERVER): burns no test saw ─────────
//
// Each test hands the codec a ScrubWatch allocator and fails if a block
// that held the marker goes back to it un-zeroed. ⚠ Meaningful in
// ReleaseFast only: a safe build's `free` clobbers the block itself.

/// A header value the HPACK encoder sends raw: every byte has a Huffman
/// code longer than 8 bits, so the literal stays shorter un-encoded and the
/// marker appears verbatim in the block.
const w3_raw_marker = "~^{}~^{}~^{}~^{}~^{}";

test "wave3 burn: a client's outgoing header block (Authorization) is zeroed before it is freed" {
    var watch: ScrubWatch = .{ .inner = testing.allocator, .marker = w3_raw_marker };
    var conn: h2.Connection = .init(watch.allocator(), .client, .{});
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(testing.allocator);
    try conn.sendPreface(&wire);
    const fields = [_]hpack.Field{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "t" },
        .{ .name = "authorization", .value = w3_raw_marker },
    };
    _ = try conn.startStream(&wire, &fields, true);
    // The block really carried the marker raw: otherwise this proves nothing.
    try testing.expect(std.mem.find(u8, wire.items, w3_raw_marker) != null);
    conn.deinit();
    try testing.expectEqual(@as(usize, 0), watch.dirty_frees);
}

/// Client preface, an empty SETTINGS, and a HEADERS frame for stream 1
/// whose block (`:method GET`, `:scheme http`, `:path /`, `:authority t`,
/// `authorization: <marker>` as a raw literal, then four indexed
/// `accept-encoding` fields) is `cut` octets short of its
/// end, without END_HEADERS when `cut` > 0: the rest follows in a CONTINUATION.
fn w3HeadersWire(gpa: Allocator, list: *std.ArrayList(u8), cut: usize) !void {
    try list.appendSlice(gpa, h2.preface);
    try h2.encodeSettings(gpa, list, .{});
    var block: [64]u8 = undefined;
    var n: usize = 0;
    for ([_]u8{ 0x82, 0x86, 0x84, 0x41, 0x01, 't', 0x0f, 0x08, w3_raw_marker.len }) |b| {
        block[n] = b;
        n += 1;
    }
    @memcpy(block[n..][0..w3_raw_marker.len], w3_raw_marker);
    n += w3_raw_marker.len;
    // Four indexed `accept-encoding` fields after it: a `cut` up to 4 never
    // splits the marker, so the first fragment holds it whole.
    @memcpy(block[n..][0..4], &[_]u8{ 0x90, 0x90, 0x90, 0x90 });
    n += 4;
    const first = n - cut;
    const flags: u8 = 0x01 | @as(u8, if (cut == 0) 0x04 else 0); // END_STREAM (+ END_HEADERS)
    try list.appendSlice(gpa, &.{ 0, 0, @intCast(first), 0x01, flags, 0, 0, 0, 1 });
    try list.appendSlice(gpa, block[0..first]);
    if (cut != 0) {
        try list.appendSlice(gpa, &.{ 0, 0, @intCast(cut), 0x09, 0x04, 0, 0, 0, 1 });
        try list.appendSlice(gpa, block[first..n]);
    }
}

test "wave3 burn: a header block still being assembled when the connection dies is zeroed" {
    var watch: ScrubWatch = .{ .inner = testing.allocator, .marker = w3_raw_marker };
    var conn: h2.Connection = .init(watch.allocator(), .server, .{});
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(testing.allocator);
    try w3HeadersWire(testing.allocator, &wire, 4);
    // Only the HEADERS frame: drop the CONTINUATION (9 + 4 octets).
    wire.shrinkRetainingCapacity(wire.items.len - 13);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    var events: std.ArrayList(h2.Event) = .empty;
    defer events.deinit(testing.allocator);
    try conn.recv(wire.items, &out, &events);
    for (events.items) |e| try testing.expect(e != .headers); // block unfinished
    conn.deinit();
    try testing.expectEqual(@as(usize, 0), watch.dirty_frees);
}

test "wave3 burn: the streaming request body's scratch is zeroed before the arena frees it" {
    const marker = "STREAM-SECRET-91c2";
    var watch: ScrubWatch = .{ .inner = testing.allocator, .marker = marker };
    var peer: TestPeer = .init(testing.allocator, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-count"), false);
    try peer.conn.sendData(&peer.wire, sid, marker, true);
    var out_buf: [8192]u8 = undefined;
    var in: Reader = .fixed(peer.wire.items);
    var out: Writer = .fixed(&out_buf);
    serve(watch.allocator(), .{ .handler = testHandler, .stream_request = streamRoutes }, &in, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());
    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expect(std.mem.startsWith(u8, peer.resp(sid).body.items, "streamed 18 "));
    try testing.expectEqual(@as(usize, 0), watch.dirty_frees);
}

test "wave3 burn: the gzip request decoder's scratch (plaintext) is zeroed before the arena frees it" {
    const marker = "GUNZIP-SECRET-5e07";
    const plain = marker ++ " " ++ marker ++ " " ++ marker;
    const compressed = try gzipOf(plain);
    defer testing.allocator.free(compressed);
    try testing.expect(std.mem.find(u8, compressed, marker) == null);
    var watch: ScrubWatch = .{ .inner = testing.allocator, .marker = marker };
    var peer: TestPeer = .init(testing.allocator, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &postEncoded("/drain", "gzip"), false);
    try peer.conn.sendData(&peer.wire, sid, compressed, true);
    var out_buf: [8192]u8 = undefined;
    var in: Reader = .fixed(peer.wire.items);
    var out: Writer = .fixed(&out_buf);
    serve(watch.allocator(), .{ .handler = testHandler, .max_decompressed_request_bytes = 1 << 20 }, &in, &out);
    peer.wire.clearRetainingCapacity();
    try peer.feed(out.buffered());
    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expectEqual(@as(usize, 0), watch.dirty_frees);
}

test "wave3 burn: Job.consume zeroes what a full drain and a compaction give back" {
    const marker = "CONSUME-SECRET-3b8d";
    var watch: ScrubWatch = .{ .inner = testing.allocator, .marker = marker };
    const gpa = watch.allocator();
    const filler: [64 * 1024]u8 = @splat('.');

    // Full drain: the cleared buffer's bytes past `len` are zero, so the
    // block a later growth frees holds nothing.
    {
        var job: Job = .{ .id = 1, .headers = undefined, .streaming = true };
        try job.body.appendSlice(gpa, marker);
        job.consume(marker.len);
        try job.body.appendSlice(gpa, filler[0 .. job.body.capacity + 1]); // forces a move
        zeroize.zeroize(job.body.allocatedSlice());
        job.body.deinit(gpa);
    }
    // Compaction: 30 KiB read of 40 KiB, the marker inside the read prefix.
    {
        var job: Job = .{ .id = 1, .headers = undefined, .streaming = true };
        // Reserved up front: a growth while the marker is still unread
        // would free a copy of it, which is not what this test is about.
        try job.body.ensureTotalCapacityPrecise(gpa, 40 * 1024);
        try job.body.appendSlice(gpa, filler[0 .. 20 * 1024]);
        try job.body.appendSlice(gpa, marker);
        try job.body.appendSlice(gpa, filler[0 .. 20 * 1024 - marker.len]);
        job.consume(30 * 1024);
        try testing.expectEqual(@as(usize, 10 * 1024), job.body.items.len); // compacted
        try job.body.appendSlice(gpa, filler[0 .. job.body.capacity - job.body.items.len + 1]); // forces a move
        zeroize.zeroize(job.body.allocatedSlice());
        job.body.deinit(gpa);
    }
    try testing.expectEqual(@as(usize, 0), watch.dirty_frees);
}

// ── tests (wave 4: mid-response resets, dispatcher liveness) ────────────────

/// 70 000 octets: past the 65 535 initial stream window, so the response has
/// to wait for credit, and the peer's RST_STREAM is read inside that wait.
fn wave4BigHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    _ = req;
    var chunk: [1000]u8 = undefined;
    @memset(&chunk, 'w');
    for (0..70) |_| try rw.writeAll(&chunk);
}

// 19193: a peer that vanishes mid-response is not a handler failure. The
// stream is dead (`framer.dead`), `serveJob` returns without a word; without
// that early return it falls through to the `failed` branch and tells
// `on_error` about a `handler_failed` with status 0 for what the peer did.
test "wave4: h2 serve: a stream the peer resets mid-response is not reported to on_error (19193)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/any");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendRstStream(&peer.wire, sid, .cancel);
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();

    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var rbuf: [4096]u8 = undefined;
    // The reset is only read when the response waits for credit: the second
    // read of the connection is the wait's own pump.
    var sr: StagedReader = .init(io, &.{ .{ .bytes = stage0 }, .{ .bytes = stage1 } }, &rbuf);
    var log: ErrorLog = .{};
    serve(gpa, .{ .handler = wave4BigHandler, .on_error = ErrorLog.record, .on_error_ctx = &log }, &sr.reader, &fw.writer);

    // The response was under way and was not finished.
    const sent = fw.data_bytes.load(.acquire);
    try testing.expect(sent != 0);
    try testing.expect(sent < 70_000);
    try testing.expectEqual(@as(usize, 0), log.n);
}

const Wave4RstProbe = struct {
    entered: std.atomic.Value(bool) = .init(false),
    returned: std.atomic.Value(bool) = .init(false),

    /// Reads the request body to its end; the peer never ends it.
    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *Wave4RstProbe = @ptrCast(@alignCast(req.context.?));
        defer p.returned.store(true, .release);
        p.entered.store(true, .release);
        const r = req.reader();
        while (true) {
            _ = r.discard(.limited(4096)) catch |err| switch (err) {
                error.EndOfStream => break,
                error.ReadFailed => return error.BodyReadFailed,
            };
        }
        try rw.writeAll("done");
    }
};

// 19259: with a dispatcher, a handler blocked reading a streaming request body
// must fail at once when the peer resets the stream. `dropJob` only flags a
// running job (`job.rst`), so the read has to look at the flag; without that
// check it waits for the next wire event and the handler lingers. The last
// stage of the reader is a barrier on the handler having returned: with the
// check missing it times out after `gate_timeout_ms`, which the elapsed-time
// assertion turns into a failure.
test "wave4: dispatcher: a streaming body read fails at once when the peer resets the stream (19259)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    var probe: Wave4RstProbe = .{};
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-wave4"), false);
    try peer.conn.sendData(&peer.wire, sid, "abc", false);
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendRstStream(&peer.wire, sid, .cancel);
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();

    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .gate = &probe.entered, .bytes = stage1 },
        .{ .gate = &probe.returned, .bytes = "" },
    }, &rbuf);
    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();

    const t0 = nowNs(io);
    serve(gpa, .{
        .handler = Wave4RstProbe.handler,
        .context = &probe,
        .stream_request = streamRoutes,
        .dispatcher = pd.iface(8),
    }, &sr.reader, &fw.writer);
    const elapsed_ms = @divTrunc(nowNs(io) - t0, std.time.ns_per_ms);

    try testing.expect(probe.returned.load(.acquire));
    try testing.expect(elapsed_ms < @as(i96, gate_timeout_ms / 2));
}

fn wave4CloseHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    _ = req;
    try rw.setHeader("Connection", "close");
    try rw.writeAll("bye");
}

/// PING ACK frames in a server's output (`serve` has returned: the buffer is
/// no longer written).
fn wave4PingAcks(out: []const u8) usize {
    var n: usize = 0;
    var i: usize = 0;
    while (out.len - i >= 9) {
        const len = (@as(usize, out[i]) << 16) | (@as(usize, out[i + 1]) << 8) | out[i + 2];
        if (out.len - i < 9 + len) break;
        if (out[i + 3] == 0x6 and out[i + 4] & 0x1 != 0) n += 1;
        i += 9 + len;
    }
    return n;
}

/// The client bytes: `first`, then (once `gate` is set) `total` PINGs, one
/// per 5 ms. A wire event after the worker retired is what lets the
/// connection task look at its `closing` flag again, and the spacing makes
/// the worker's retirement certainly come before the later ones.
const Wave4Trickle = struct {
    io: std.Io,
    first: []const u8,
    ping: []const u8,
    gate: *std.atomic.Value(bool),
    total: usize,
    sent: usize = 0,
    started: bool = false,
    reader: Reader,

    fn init(io: std.Io, first: []const u8, ping: []const u8, gate: *std.atomic.Value(bool), total: usize, buffer: []u8) Wave4Trickle {
        return .{
            .io = io,
            .first = first,
            .ping = ping,
            .gate = gate,
            .total = total,
            .reader = .{ .vtable = &.{ .stream = streamFn }, .buffer = buffer, .seek = 0, .end = 0 },
        };
    }

    fn streamFn(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        _ = limit;
        const t: *Wave4Trickle = @alignCast(@fieldParentPtr("reader", r));
        if (!t.started) {
            t.started = true;
            try w.writeAll(t.first);
            return t.first.len;
        }
        if (t.sent == 0) awaitFlag(t.io, t.gate) catch return error.ReadFailed;
        if (t.sent >= t.total) return error.EndOfStream;
        t.io.sleep(.fromMilliseconds(5), .awake) catch return error.ReadFailed;
        t.sent += 1;
        try w.writeAll(t.ping);
        return t.ping.len;
    }
};

// S10-1: the same on a real socket. The peer sends one request answered with
// `Connection: close` and then says nothing; the connection task is parked in
// its blocking read. The worker's retirement wakes it, so the connection
// closes at once instead of at the read timeout.
test "dispatcher: a worker's .close ends a connection whose peer stays silent (S10-1)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    _ = try stageGet(&peer, "/close");

    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();
    var server = Server.init(io, gpa, .{
        .handler = wave4CloseHandler,
        .enable_h2c = true,
        .h2_dispatcher = pd.iface(8),
        .read_timeout_ms = 20_000,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, struct {
        fn run(s: *Server) void {
            s.serve() catch {};
        }
    }.run, .{&server});
    defer thread.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll(peer.wire.items);
    try sw.interface.flush();

    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    // Drain to EOF: the server closes after its GOAWAY.
    var sink: [1024]u8 = undefined;
    while (true) {
        const n = sr.interface.readSliceShort(&sink) catch break;
        if (n == 0) break;
    }
    const elapsed_ms = @divFloor(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
    try testing.expect(elapsed_ms < 5_000);
}

test "dispatcher: a connection at its cap of streams ends with the last of them, also when its peer says nothing more" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/one"), false);

    const T = struct {
        var end: std.atomic.Value(u8) = .init(0xff);
        var go: std.atomic.Value(bool) = .init(false);

        var clock: std.Io = undefined;

        /// Takes the body, which comes after the GOAWAY, and ends after the
        /// client has read that it did: the connection task has nothing to do
        /// but to read.
        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            var body: [8]u8 = undefined;
            const n = try req.reader().readSliceShort(&body);
            try rw.writer().writeAll(body[0..n]);
            try rw.flush();
            try awaitFlag(clock, &go);
            try rw.writer().writeAll(" one");
        }
        fn closed(_: ?*anyopaque, sum: Server.ConnSummary) void {
            end.store(@backingInt(sum.end), .release);
        }
    };
    T.end.store(0xff, .monotonic);
    T.go.store(false, .monotonic);
    T.clock = io;
    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();
    var server = Server.init(io, gpa, .{
        .handler = T.handler,
        .enable_h2c = true,
        .h2_dispatcher = pd.iface(8),
        .h2_limits = .{ .max_streams_per_connection = 1 },
        .read_timeout_ms = 20_000,
        .on_conn_closed = T.closed,
    });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, struct {
        fn run(s: *Server) void {
            s.serve() catch {};
        }
    }.run, .{&server});
    {
        defer thread.join();
        defer server.shutdown();
        defer T.go.store(true, .release);

        const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        defer stream.close(io);
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        try peer.sendWire(&sw.interface);
        while (peer.goaway == null) try peer.pumpSocket(&sr.interface);
        // What was open when the GOAWAY was said is still read to its end.
        try peer.conn.sendData(&peer.wire, sid, "body", true);
        try peer.sendWire(&sw.interface);
        while ((if (peer.resps.getPtr(sid)) |r| r.body.items.len else 0) < 4) try peer.pumpSocket(&sr.interface);
        T.go.store(true, .release);
        // To the end of the connection; not a word more from the client.
        while (peer.pumpSocket(&sr.interface)) |_| {} else |_| {}
        try testing.expectEqualStrings("body one", peer.resp(sid).body.items);
    }
    // Not the read's 20 s ended it.
    try testing.expectEqual(@backingInt(@as(@FieldType(Server.ConnSummary, "end"), .normal)), T.end.load(.acquire));
}

// 19023: with a dispatcher, a worker that retires with `.close` sets
// `closing`; the connection task, blocked in its read, only looks again when
// the next frame arrives, and then must leave (`done = closing and
// inflight == 0`). Without that return it goes back to reading and answers
// every further PING until the peer hangs up. The handler answers with
// `Connection: close` (a GOAWAY and `.close`); the peer then keeps pinging.
test "wave4: dispatcher: after a worker's .close the connection task leaves at the next frame (19023)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    _ = try stageGet(&peer, "/close");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendPing(&peer.wire, .{ 1, 2, 3, 4, 5, 6, 7, 8 });
    const ping = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(ping);
    peer.wire.clearRetainingCapacity();

    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    const total: usize = 100;
    var rbuf: [4096]u8 = undefined;
    var tr: Wave4Trickle = .init(io, stage0, ping, &fw.goaway, total, &rbuf);
    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();

    serve(gpa, .{ .handler = wave4CloseHandler, .dispatcher = pd.iface(8) }, &tr.reader, &fw.writer);

    try testing.expect(fw.goaway.load(.acquire));
    // The mutant answers all of them; the server that leaves answers the first
    // frame or two.
    try testing.expect(wave4PingAcks(fw.buf.items) < total / 2);
}

// ── mutation run 2026-11-12, round 2 (server half) ──────────────────────────

/// An allocator that notes every block handed back with a non-zero byte left in it.
const MaWipeAlloc = struct {
    backing: Allocator,
    dirty_frees: u32 = 0,
    frees: u32 = 0,

    fn allocator(s: *MaWipeAlloc) Allocator {
        return .{ .ptr = s, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const s: *MaWipeAlloc = @ptrCast(@alignCast(ctx));
        return s.backing.rawAlloc(len, a, ra);
    }

    fn resize(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const s: *MaWipeAlloc = @ptrCast(@alignCast(ctx));
        return s.backing.rawResize(memory, a, new_len, ra);
    }

    fn remap(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const s: *MaWipeAlloc = @ptrCast(@alignCast(ctx));
        return s.backing.rawRemap(memory, a, new_len, ra);
    }

    fn free(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, ra: usize) void {
        const s: *MaWipeAlloc = @ptrCast(@alignCast(ctx));
        for (memory) |b| {
            if (b != 0) {
                s.dirty_frees += 1;
                break;
            }
        }
        s.frees += 1;
        s.backing.rawFree(memory, a, ra);
    }
};

test "mutation-a: Job.consume gives back a prefix that is big enough and half the buffer, wipes what it frees, and Job.deinit wipes the body" {
    const min = Job.reclaim_min_bytes;
    const Case = struct { len: usize, take: usize, want_pos: usize, want_len: usize };
    const cases = [_]Case{
        .{ .len = 100, .take = 100, .want_pos = 0, .want_len = 0 }, // fully drained
        .{ .len = 20000, .take = 10000, .want_pos = 10000, .want_len = 20000 }, // under the floor, exactly half
        .{ .len = 40000, .take = min, .want_pos = min, .want_len = 40000 }, // at the floor, under half
        .{ .len = 2 * min, .take = min, .want_pos = 0, .want_len = min }, // at the floor, exactly half
        .{ .len = 40000, .take = 20000, .want_pos = 0, .want_len = 20000 },
        .{ .len = 2 * min - 2, .take = min - 1, .want_pos = min - 1, .want_len = 2 * min - 2 }, // a byte under the floor
    };
    for (cases) |c| {
        var wa: MaWipeAlloc = .{ .backing = testing.allocator };
        const gpa = wa.allocator();
        var job: Job = .{ .id = 1, .headers = .{ .fields = &.{} } };
        try job.body.ensureTotalCapacityPrecise(gpa, c.len);
        for (0..c.len) |i| job.body.appendAssumeCapacity(@intCast(i % 251 + 1));
        job.consume(c.take);
        try testing.expectEqual(c.want_pos, job.read_pos);
        try testing.expectEqual(c.want_len, job.body.items.len);
        const all = job.body.allocatedSlice();
        if (c.want_pos == 0) {
            // What is left moved to the front, in order; everything else is zero.
            for (job.body.items, 0..) |b, i| try testing.expectEqual(@as(u8, @intCast((c.take + i) % 251 + 1)), b);
            // The tail wipe is only visible where `shrinkRetainingCapacity` does not
            // overwrite what it releases with `undefined` (the unsafe modes).
            if (!std.debug.runtime_safety) {
                for (all[c.want_len..c.len]) |b| try testing.expectEqual(@as(u8, 0), b);
            }
        } else {
            for (job.body.items, 0..) |b, i| try testing.expectEqual(@as(u8, @intCast(i % 251 + 1)), b);
        }
        job.deinit(gpa);
        try testing.expect(wa.frees >= 1);
        // `Allocator.free` fills the block with `undefined` first in the safe modes.
        if (!std.debug.runtime_safety) try testing.expectEqual(@as(u32, 0), wa.dirty_frees);
    }
}

const MaStateRec = struct {
    n: usize = 0,
    states: [16]Server.ConnState = undefined,

    fn hook(ctx: ?*anyopaque, _: ?std.Io.net.IpAddress, state: Server.ConnState) void {
        const r: *MaStateRec = @ptrCast(@alignCast(ctx.?));
        if (r.n < r.states.len) r.states[r.n] = state;
        r.n += 1;
    }
};

fn maCountFrames(bytes: []const u8, kind: u8) usize {
    var i: usize = 0;
    var n: usize = 0;
    while (i + 9 <= bytes.len) {
        const len = (@as(usize, bytes[i]) << 16) | (@as(usize, bytes[i + 1]) << 8) | bytes[i + 2];
        if (bytes[i + 3] == kind) n += 1;
        i += 9 + len;
    }
    return n;
}

test "mutation-a: an h2c session reports new, active, idle, closed around each request it serves" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    _ = try peer.conn.startStream(&peer.wire, &get_fields, true);
    var rec: MaStateRec = .{};
    var in: Reader = .fixed(peer.wire.items);
    var out_buf: [4096]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    serve(gpa, .{ .handler = testHandler, .on_conn_state = MaStateRec.hook, .on_conn_state_ctx = &rec }, &in, &out);
    try testing.expectEqual(@as(usize, 4), rec.n);
    try testing.expectEqual(Server.ConnState.new, rec.states[0]);
    try testing.expectEqual(Server.ConnState.active, rec.states[1]);
    try testing.expectEqual(Server.ConnState.idle, rec.states[2]);
    try testing.expectEqual(Server.ConnState.closed, rec.states[3]);
}

test "mutation-a: a session that ends on the stream cap and a peer GOAWAY says GOAWAY once" {
    const gpa = testing.allocator;
    for ([_]?u32{ null, 1 }) |cap| {
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        _ = try peer.conn.startStream(&peer.wire, &get_fields, true);
        try peer.conn.sendGoaway(&peer.wire, .no_error, "");
        var in: Reader = .fixed(peer.wire.items);
        var out_buf: [4096]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var o: Options = .{ .handler = testHandler };
        if (cap) |c| o.limits.max_streams_per_connection = c;
        serve(gpa, o, &in, &out);
        try testing.expectEqual(@as(usize, 1), maCountFrames(out.buffered(), 0x7));
    }
}

test "mutation-a: a request with no :scheme, or an empty :path, is RST_STREAM(PROTOCOL_ERROR)" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const no_scheme = [_]hpack.Field{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/hello" },
        .{ .name = ":authority", .value = "t" },
    };
    const empty_path = [_]hpack.Field{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "" },
        .{ .name = ":authority", .value = "t" },
    };
    const sid1 = try peer.conn.startStream(&peer.wire, &no_scheme, true);
    const sid2 = try peer.conn.startStream(&peer.wire, &empty_path, true);
    var out_buf: [4096]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid1).rst);
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid2).rst);
}

test "integration: an h2c server sends its SETTINGS as soon as it has read the client preface" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = Server.init(io, testing.allocator, .{ .handler = testHandler, .enable_h2c = true, .read_timeout_ms = 1500 });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();
    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [256]u8 = undefined;
    var wbuf: [64]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    // The preface alone: the client then waits for the server's first frame.
    try sw.interface.writeAll(h2.preface);
    try sw.interface.flush();
    const hdr = try sr.interface.takeArray(9);
    try testing.expectEqual(@as(u8, 4), hdr[3]); // SETTINGS
}

// ── RewindableBody over an h2 request body ─────────────────────────────────

test "h2 RewindableBody: a buffered request body re-reads identically from byte 0 (memory + spool)" {
    const gpa = testing.allocator;
    defer rewind_spool.data.clearAndFree(gpa);
    rewind_spool.opens = 0;
    var body: [5000]u8 = undefined;
    for (&body, 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/rewind"), false);
    try peer.conn.sendData(&peer.wire, sid, body[0..1700], false);
    try peer.conn.sendData(&peer.wire, sid, body[1700..3333], false);
    try peer.conn.sendData(&peer.wire, sid, body[3333..], true);
    var out_buf: [16384]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&body, &d, .{});
    var want: [160]u8 = undefined;
    const w = try std.mem.print(&want, "n={d} eq={} spooled={} sha={x}", .{ body.len, true, true, d });
    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expectEqualStrings(w, peer.resp(sid).body.items);
    try testing.expectEqual(@as(u32, 1), rewind_spool.opens);
}

test "h2 RewindableBody: a streamed request body (handler runs at HEADERS) re-reads identically; a small one never spools" {
    const gpa = testing.allocator;
    defer rewind_spool.data.clearAndFree(gpa);
    rewind_spool.opens = 0;
    var body: [5000]u8 = undefined;
    for (&body, 0..) |*b, i| b.* = @truncate(i *% 13 +% 5);
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const big = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-rewind"), false);
    try peer.conn.sendData(&peer.wire, big, body[0..999], false);
    try peer.conn.sendData(&peer.wire, big, body[999..4000], false);
    try peer.conn.sendData(&peer.wire, big, body[4000..], true);
    const small = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-rewind"), false);
    try peer.conn.sendData(&peer.wire, small, body[0..300], true);
    var out_buf: [16384]u8 = undefined;
    try runOffline(&peer, streamOpts(), &out_buf);
    var d: [32]u8 = undefined;
    var want: [160]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&body, &d, .{});
    const w_big = try std.mem.print(&want, "n={d} eq={} spooled={} sha={x}", .{ body.len, true, true, d });
    try testing.expectEqual(@as(u16, 200), peer.resp(big).status);
    try testing.expectEqualStrings(w_big, peer.resp(big).body.items);
    std.crypto.hash.sha2.Sha256.hash(body[0..300], &d, .{});
    const w_small = try std.mem.print(&want, "n={d} eq={} spooled={} sha={x}", .{ @as(usize, 300), true, false, d });
    try testing.expectEqual(@as(u16, 200), peer.resp(small).status);
    try testing.expectEqualStrings(w_small, peer.resp(small).body.items);
    try testing.expectEqual(@as(u32, 1), rewind_spool.opens);
}

// ── 2026-11-18: OS-thread waits park; WINDOW_UPDATE coalescing ─────────────

/// Handler for the stall tests: times its one blocking call (a response
/// write the peer grants no credit for, or a body read the peer sends nothing
/// for) in wall and in this thread's CPU time, and records how it ended.
const StallProbe = struct {
    io: std.Io,
    wall_ns: std.atomic.Value(u64) = .init(0),
    cpu_ns: std.atomic.Value(u64) = .init(0),
    failed: std.atomic.Value(bool) = .init(false),
    body: [16 * 1024]u8 = @splat('s'),

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *StallProbe = @ptrCast(@alignCast(req.context.?));
        const w0 = std.Io.Timestamp.now(p.io, .awake).nanoseconds;
        const c0 = std.Io.Timestamp.now(p.io, .cpu_thread).nanoseconds;
        const res: anyerror!void = if (std.mem.eql(u8, req.path, "/stall-write"))
            rw.writeAll(&p.body)
        else if (req.reader().discardRemaining()) |_| {} else |err| err;
        const w1 = std.Io.Timestamp.now(p.io, .awake).nanoseconds;
        const c1 = std.Io.Timestamp.now(p.io, .cpu_thread).nanoseconds;
        p.wall_ns.store(@intCast(w1 - w0), .release);
        p.cpu_ns.store(@intCast(c1 - c0), .release);
        res catch |err| {
            p.failed.store(true, .release);
            return err;
        };
    }

    fn streamRead(_: ?*anyopaque, preview: RequestPreview) bool {
        return std.mem.eql(u8, preview.path(), "/stall-read");
    }
};

const stall_test_ms = 300;

/// Serve `stage0` under a `PoolDispatcher` with `stall_timeout_ms =
/// stall_test_ms`, holding EOF back until the server reset a stream (so the
/// reset cannot be the connection's exit), and fold the output into `peer`.
fn runStall(peer: *TestPeer, probe: *StallProbe, io: std.Io) !void {
    const gpa = testing.allocator;
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .counter = &fw.resets, .at_least = 1, .bytes = "" },
    }, &rbuf);
    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();
    var disp = pd.iface(2);
    disp.stall_timeout_ms = stall_test_ms;
    serve(gpa, .{
        .handler = StallProbe.handler,
        .context = probe,
        .stream_request = StallProbe.streamRead,
        .dispatcher = disp,
    }, &sr.reader, &fw.writer);
    try peer.feed(fw.buf.items);
}

fn expectParkedForStall(probe: *const StallProbe) !void {
    try testing.expect(probe.failed.load(.acquire));
    const wall = probe.wall_ns.load(.acquire);
    const cpu = probe.cpu_ns.load(.acquire);
    // The wait lasted the stall deadline...
    try testing.expect(wall >= stall_test_ms * std.time.ns_per_ms);
    // ...and the thread slept through it: the yield-spin this replaces
    // spent the whole wait on the CPU (cpu ~ wall).
    if (cpu * 4 >= wall) {
        std.debug.print("waiting handler burned CPU: cpu {d} ns over wall {d} ns\n", .{ cpu, wall });
        return error.TestUnexpectedResult;
    }
}

test "dispatcher (OS threads): a handler waiting for credit parks, and the stall deadline resets its stream" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // Window 0: the response head goes out, not one DATA octet ever can.
    var peer: TestPeer = .init(gpa, .{ .initial_window_size = 0 });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/stall-write");
    var probe: StallProbe = .{ .io = io };
    try runStall(&peer, &probe, io);

    try expectParkedForStall(&probe);
    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqual(@as(usize, 0), c.body.items.len);
    // Ended the way a canceled wait ends it: RST_STREAM(CANCEL), only this
    // stream, the connection stays.
    try testing.expectEqual(@as(?h2.ErrorCode, .cancel), c.rst);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "dispatcher (OS threads): a handler waiting for request body parks, and the stall deadline fails the read" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    // HEADERS without END_STREAM, and no DATA ever.
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stall-read"), false);
    var probe: StallProbe = .{ .io = io };
    try runStall(&peer, &probe, io);

    try expectParkedForStall(&probe);
    const c = peer.resp(sid);
    // The read failed before anything was sent: a status, then the unread
    // request is retired with RST_STREAM(NO_ERROR) (§8.1).
    try testing.expectEqual(@as(u16, 500), c.status);
    try testing.expectEqual(@as(?h2.ErrorCode, .no_error), c.rst);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2: a flood of 1-octet DATA frames is answered by O(bytes / half-window) WINDOW_UPDATEs" {
    // Before 2026-11-18 every DATA frame was credited back at once on both
    // windows: 40 000 one-octet frames drew 80 000 WINDOW_UPDATEs (~1 MB,
    // which would not even fit `out_buf`). Coalesced (nghttp2 / h2o / Go
    // x/net/http2 all hold credit back until it is worth a frame), the
    // first half window is one frame per window and the rest is held.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/drain"), false);
    for (0..coalesce_body_len) |i| try peer.conn.sendData(&peer.wire, sid, "f", i + 1 == coalesce_body_len);

    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);

    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expectEqualStrings("drained 40000", peer.resp(sid).body.items);
    try testing.expectEqual(@as(usize, 1), peer.windowUpdateFrames(0));
    try testing.expectEqual(@as(usize, 1), peer.windowUpdateFrames(sid));
    // The whole flood is parsed in one batch here (the windows are charged
    // as frames are parsed, the credit as their events are handled), so the
    // update goes out where the credit reached the peer's remaining room,
    // 65 535 - 40 000 -- on a socket, with smaller batches, up to half the
    // window.
    const room = h2.default_initial_window_size - coalesce_body_len;
    try testing.expectEqual(@as(u64, room), peer.wu_conn);
    try testing.expectEqual(@as(u64, room), peer.streamCredit(sid));
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "h2: shouldSendCredit -- half the window, or at least what the peer may still send" {
    const f = Session.shouldSendCredit;
    try testing.expect(!f(0, 65_535, 0)); // nothing to send
    try testing.expect(!f(100, 65_535, 65_000));
    try testing.expect(f(32_767, 65_535, 65_535)); // exactly half (floor)
    try testing.expect(!f(32_766, 65_535, 65_535));
    try testing.expect(f(10, 65_535, 10)); // doubles the peer's room
    try testing.expect(!f(10, 65_535, 11));
    try testing.expect(f(1, 65_535, 0)); // the peer has no room at all
    try testing.expect(f(1, 65_535, -5)); // a SETTINGS shrink left it negative
    try testing.expect(f(1, 1, 1_000)); // a 1-octet window: every octet
}

test "dispatcher (OS threads): the stall clock restarts whenever the stream moves" {
    // Two credit waits of ~0.6 x the stall deadline each, one `emit` call:
    // together longer than the deadline, each shorter. The response must
    // complete -- a clock that kept running from the first wait would reset
    // the stream during the second.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Stream windows wide open; the connection window (65 535) binds.
    var peer: TestPeer = .init(gpa, .{ .initial_window_size = fc_stream_window });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/big/a");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    const step: u31 = 20_000; // 65 535 + 2 x 20 000 > fc_body_len (98 304)
    var grants: [2][]u8 = undefined;
    for (&grants) |*g| {
        try peer.conn.sendWindowUpdate(&peer.wire, 0, step);
        g.* = try gpa.dupe(u8, peer.wire.items);
        peer.wire.clearRetainingCapacity();
    }
    defer for (grants) |g| gpa.free(g);

    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    const gap = stall_test_ms * 3 / 5;
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .counter = &fw.data_bytes, .at_least = 65_535, .delay_ms = gap, .bytes = grants[0] },
        .{ .counter = &fw.data_bytes, .at_least = 65_535 + step, .delay_ms = gap, .bytes = grants[1] },
        .{ .counter = &fw.data_bytes, .at_least = fc_body_len, .bytes = "" },
    }, &rbuf);

    var probe: FlowProbe = .{};
    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();
    var disp = pd.iface(2);
    disp.stall_timeout_ms = stall_test_ms;
    serve(gpa, .{
        .handler = FlowProbe.handler,
        .context = &probe,
        // > body length: the whole response reaches `emit` as one slice.
        .response_buffer_size = 128 * 1024,
        .dispatcher = disp,
    }, &sr.reader, &fw.writer);

    try peer.feed(fw.buf.items);
    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqual(@as(?h2.ErrorCode, null), c.rst);
    try testing.expect(c.end);
    try testing.expectEqual(@as(usize, fc_body_len), c.body.items.len);
}

test "dispatcher (OS threads): credit a handler frees while it reads reaches the peer at once" {
    // The peer sends END_STREAM only after the server returned the credit
    // for what the handler consumed -- a peer whose window is spent does
    // exactly that. The connection task is blocked reading meanwhile, so
    // the worker that staged the WINDOW_UPDATE has to put it on the wire
    // itself (`credit` -> `stageWire`).
    // (`max_unread` 0: else the connection has its credit back on arrival.)
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-count"), false);
    const body = try gpa.alloc(u8, coalesce_body_len);
    defer gpa.free(body);
    @memset(body, 'u');
    try peer.conn.sendData(&peer.wire, sid, body, false);
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendData(&peer.wire, sid, "", true);
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();

    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        // The whole body arrives in one batch, so the credit goes out once
        // it reaches the peer's remaining room (65 535 - 40 000).
        .{ .counter = &fw.wu_conn, .at_least = h2.default_initial_window_size - coalesce_body_len, .bytes = stage1 },
        .{ .counter = &fw.data_bytes, .at_least = 1, .bytes = "" },
    }, &rbuf);
    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();
    serve(gpa, .{
        .handler = testHandler,
        .stream_request = streamRoutes,
        .dispatcher = pd.iface(2),
        .limits = .{ .max_unread = 0 },
    }, &sr.reader, &fw.writer);

    try peer.feed(fw.buf.items);
    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    if (!std.mem.startsWith(u8, c.body.items, "streamed 40000 in ")) {
        std.debug.print("unexpected body: '{s}'\n", .{c.body.items});
        return error.TestUnexpectedResult;
    }
    try testing.expect(peer.wu_conn >= h2.default_initial_window_size - coalesce_body_len);
}

test "dispatcher (OS threads): credit for a body a handler never read reaches the peer when the stream retires" {
    // The handler answers without reading 40 000 octets; retiring the stream
    // returns their connection credit (§6.9.1). The peer waits for that
    // credit before it sends its next request -- so the worker retiring the
    // stream has to flush it (`removeJob` -> `stageWire`), the connection
    // task being blocked reading.
    // (`max_unread` 0: else the connection has its credit back on arrival.)
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-ignore"), false);
    const body = try gpa.alloc(u8, coalesce_body_len);
    defer gpa.free(body);
    @memset(body, 'i');
    try peer.conn.sendData(&peer.wire, sid, body, false); // never ended
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    const sid2 = try stageGet(&peer, "/hello");
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();

    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    // Room for all of stage 0 in one read: every DATA frame is handled
    // before the handler can retire the stream, so the whole 40 000 is
    // owed -- and credited -- at retirement, not partly by later discards.
    var rbuf: [64 * 1024]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .counter = &fw.wu_conn, .at_least = coalesce_body_len, .bytes = stage1 },
        // "ignored" + "hello": both responses are out before EOF.
        .{ .counter = &fw.data_bytes, .at_least = 12, .bytes = "" },
    }, &rbuf);
    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();
    serve(gpa, .{
        .handler = testHandler,
        .stream_request = streamRoutes,
        .dispatcher = pd.iface(2),
        .limits = .{ .max_unread = 0 },
    }, &sr.reader, &fw.writer);

    try peer.feed(fw.buf.items);
    try testing.expectEqualStrings("ignored", peer.resp(sid).body.items);
    try testing.expectEqual(@as(u64, coalesce_body_len), peer.wu_conn);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid2).status);
    try testing.expectEqualStrings("hello", peer.resp(sid2).body.items);
}

/// `/stream-hold` reads its whole body, then holds its response until
/// `/hello` has been served on the same connection.
const HoldProbe = struct {
    io: std.Io,
    release: std.atomic.Value(bool) = .init(false),

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *HoldProbe = @ptrCast(@alignCast(req.context.?));
        if (std.mem.eql(u8, req.path, "/stream-hold")) {
            _ = try req.reader().discardRemaining();
            try awaitFlag(p.io, &p.release);
            try rw.writeAll("held");
        } else {
            p.release.store(true, .release);
            try rw.writeAll("hello");
        }
    }
};

test "dispatcher (OS threads): connection credit a handler frees is flushed even while the handler keeps running" {
    // The body (END_STREAM included) is all in before the handler reads, so
    // what it consumes is credited on the connection window only (§6.9:
    // the stream can receive no more). The handler then keeps the stream
    // open; the peer sends its next request only once that credit arrived.
    // Nothing else is written meanwhile, so the worker must flush it.
    // (`max_unread` 0: else the connection has its credit back on arrival.)
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/stream-hold"), false);
    const body = try gpa.alloc(u8, coalesce_body_len);
    defer gpa.free(body);
    @memset(body, 'h');
    try peer.conn.sendData(&peer.wire, sid, body, true);
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    const sid2 = try stageGet(&peer, "/hello");
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();

    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var rbuf: [64 * 1024]u8 = undefined; // all of stage 0 in one read
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .counter = &fw.wu_conn, .at_least = h2.default_initial_window_size - coalesce_body_len, .bytes = stage1 },
        .{ .counter = &fw.data_bytes, .at_least = 9, .bytes = "" }, // "held" + "hello"
    }, &rbuf);
    var probe: HoldProbe = .{ .io = io };
    var pd = try PoolDispatcher.init(gpa, io, 2, 8);
    defer pd.deinit();
    serve(gpa, .{
        .handler = HoldProbe.handler,
        .context = &probe,
        .stream_request = streamRoutes,
        .dispatcher = pd.iface(2),
        .limits = .{ .max_unread = 0 },
    }, &sr.reader, &fw.writer);

    try peer.feed(fw.buf.items);
    try testing.expectEqualStrings("held", peer.resp(sid).body.items);
    try testing.expectEqualStrings("hello", peer.resp(sid2).body.items);
    try testing.expectEqual(@as(u64, 0), peer.streamCredit(sid));
    try testing.expect(peer.wu_conn >= h2.default_initial_window_size - coalesce_body_len);
}

test "dispatcher (fibers): a handler waiting for credit is released when the connection task leaves" {
    // The `Dispatcher.io` twin of the OS-thread test: window 0, the reader
    // ends; the handler parked in `waitForPeer` must get `Closed` once the
    // connection task has left, not loop on a wait that returns at once.
    const gpa = testing.allocator;
    var bio: BatonIo = undefined;
    bio.init(gpa);
    defer bio.deinit();
    var peer: TestPeer = .init(gpa, .{ .initial_window_size = 0 });
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/big");
    var fd: BatonDispatcher = .{ .b = &bio };
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler, .dispatcher = fd.iface(2) }, &out_buf);
    fd.join();
    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqual(@as(usize, 0), c.body.items.len);
    try testing.expect(!c.end);
}

// ── held responses and peer watching on HTTP/2 (dispatcher) ─────────────────

const LiveProbe = struct {
    io: std.Io,
    started: std.atomic.Value(bool) = .init(false),
    saw_gone: std.atomic.Value(bool) = .init(false),
    hook_ran: std.atomic.Value(bool) = .init(false),
    hold: std.atomic.Value(?*Server.Hold) = .init(null),
    held: std.atomic.Value(bool) = .init(false),
    end: std.atomic.Value(u8) = .init(0xff),
    done: std.atomic.Value(bool) = .init(false),
    attached: bool = false,
    wide_attached: bool = true,
    err: ?anyerror = null,

    fn onGone(ctx: ?*anyopaque) void {
        const p: *LiveProbe = @ptrCast(@alignCast(ctx.?));
        p.hook_ran.store(true, .release);
    }

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *LiveProbe = @ptrCast(@alignCast(req.context.?));
        defer p.done.store(true, .release);
        if (std.mem.eql(u8, req.path, "/watch")) {
            var pw: Server.PeerWatch = .{};
            pw.start(req, .{ .ctx = p, .f = onGone }) catch |e| {
                p.err = e;
                return;
            };
            defer pw.stop();
            p.started.store(true, .release);
            var waited: u32 = 0;
            while (!pw.gone() and waited < 5000) : (waited += 2) {
                const d: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(2), .clock = .awake };
                d.sleep(p.io) catch {};
            }
            p.saw_gone.store(pw.gone(), .release);
        } else if (std.mem.eql(u8, req.path, "/wide")) {
            const live = req.h2_live.?;
            // An id no HTTP/2 stream can have, one whose low 31 bits are
            // this stream's: it must neither attach to it nor detach it.
            const wide = live.id + (1 << 31);
            var w: held.Watcher = .{ .hook = .{ .ctx = p, .f = onGone } };
            p.wide_attached = live.attachFn(live.ctx, wide, &w);
            p.attached = live.attachFn(live.ctx, live.id, &w);
            defer live.detachFn(live.ctx, live.id);
            live.detachFn(live.ctx, wide);
            p.started.store(true, .release);
            var waited: u32 = 0;
            while (!w.gone.load(.acquire) and waited < 5000) : (waited += 2) {
                const d: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(2), .clock = .awake };
                d.sleep(p.io) catch {};
            }
            p.saw_gone.store(w.gone.load(.acquire), .release);
        } else if (std.mem.eql(u8, req.path, "/latewatch")) {
            const d: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(250), .clock = .awake };
            d.sleep(p.io) catch {};
            var pw: Server.PeerWatch = .{};
            pw.start(req, .{ .ctx = p, .f = onGone }) catch |e| {
                p.err = e;
                return;
            };
            defer pw.stop();
            p.saw_gone.store(pw.gone(), .release);
        } else if (std.mem.eql(u8, req.path, "/watchstop")) {
            var pw: Server.PeerWatch = .{};
            pw.start(req, .{ .ctx = p, .f = onGone }) catch |e| {
                p.err = e;
                return;
            };
            pw.stop();
            p.started.store(true, .release);
            const d: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(250), .clock = .awake };
            d.sleep(p.io) catch {};
        } else {
            try rw.setHeader("content-type", "text/event-stream");
            var q: [64]u8 = undefined;
            var h: Server.Hold = .{};
            h.begin(req, rw, &q, .{}) catch |e| {
                p.err = e;
                return;
            };
            defer h.end();
            p.hold.store(&h, .release);
            p.held.store(true, .release);
            const e = h.run();
            p.hold.store(null, .release);
            p.end.store(@backingInt(e), .release);
        }
    }
};

test "PeerWatch over h2 (dispatcher): RST_STREAM on the stream fires the hook" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/watch");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendRstStream(&peer.wire, sid, .cancel);
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();

    var probe: LiveProbe = .{ .io = io };
    var rbuf: [4096]u8 = undefined;
    // The connection stays open until the handler is done: the hook must
    // come from the reset, not from the connection ending.
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .gate = &probe.started, .bytes = stage1 },
        .{ .gate = &probe.done, .bytes = "" },
    }, &rbuf);
    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var pd = try PoolDispatcher.init(gpa, io, 2, 4);
    defer pd.deinit();
    serve(gpa, .{ .handler = LiveProbe.handler, .context = &probe, .dispatcher = pd.iface(4) }, &sr.reader, &fw.writer);

    try testing.expectEqual(@as(?anyerror, null), probe.err);
    try testing.expect(probe.saw_gone.load(.acquire));
    try testing.expect(probe.hook_ran.load(.acquire));
}

test "h2 stream liveness: an id wider than 31 bits neither attaches to nor detaches a stream" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/wide");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendRstStream(&peer.wire, sid, .cancel);
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);
    peer.wire.clearRetainingCapacity();

    var probe: LiveProbe = .{ .io = io };
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .gate = &probe.started, .bytes = stage1 },
        .{ .gate = &probe.done, .bytes = "" },
    }, &rbuf);
    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var pd = try PoolDispatcher.init(gpa, io, 2, 4);
    defer pd.deinit();
    serve(gpa, .{ .handler = LiveProbe.handler, .context = &probe, .dispatcher = pd.iface(4) }, &sr.reader, &fw.writer);

    try testing.expect(!probe.wide_attached);
    try testing.expect(probe.attached);
    try testing.expect(probe.saw_gone.load(.acquire));
}

test "PeerWatch / Hold over h2 without a dispatcher: Unsupported" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    _ = try stageGet(&peer, "/watch");
    _ = try stageGet(&peer, "/hold");
    var probe: LiveProbe = .{ .io = std.Io.Threaded.global_single_threaded.io() };
    var in: Reader = .fixed(peer.wire.items);
    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    serve(gpa, .{ .handler = LiveProbe.handler, .context = &probe }, &in, &fw.writer);
    try testing.expectEqual(@as(?anyerror, error.Unsupported), probe.err);
}

test "Hold over h2 (dispatcher): sends from another thread become DATA, finish ends the stream" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/hold");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();

    var probe: LiveProbe = .{ .io = io };
    const Feeder = struct {
        fn run(p: *LiveProbe) void {
            const h = while (true) {
                if (p.hold.load(.acquire)) |h| break h;
                std.atomic.spinLoopHint();
            };
            h.send("data: one\n\n") catch {};
            h.send("data: two\n\n") catch {};
            h.finish();
        }
    };
    const feeder = try std.Thread.spawn(.{}, Feeder.run, .{&probe});
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .gate = &probe.done, .bytes = "" },
    }, &rbuf);
    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var pd = try PoolDispatcher.init(gpa, io, 2, 4);
    defer pd.deinit();
    serve(gpa, .{ .handler = LiveProbe.handler, .context = &probe, .dispatcher = pd.iface(4) }, &sr.reader, &fw.writer);
    feeder.join();

    try testing.expectEqual(@as(?anyerror, null), probe.err);
    try testing.expectEqual(@backingInt(Server.Hold.End.finished), probe.end.load(.acquire));
    try peer.feed(fw.buf.items);
    const r = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), r.status);
    try testing.expectEqualStrings("data: one\n\ndata: two\n\n", r.body.items);
    try testing.expect(r.data_end_stream);
}

// ── mutation 2026-11-28 (delta audit) ───────────────────────────────────────

const ConnectRec = struct {
    var calls: u32 = 0;
    var method: http.Method = .get;
    var target_buf: [64]u8 = undefined;
    var target_len: usize = 0;
    var path_len: usize = 0;
    var query_len: usize = 0;

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        calls += 1;
        method = req.method;
        target_len = req.target.len;
        @memcpy(target_buf[0..req.target.len], req.target);
        path_len = req.path.len;
        query_len = req.query.len;
        rw.setStatus(200);
        try rw.flush();
    }
};

test "mutation 2026-11-28: h2 CONNECT (allow_connect): target is the authority, path and query empty; :scheme or :path alone are malformed" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    ConnectRec.calls = 0;
    // §8.5: the target is :authority.
    const ok = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "backend.example:443" },
    }, true);
    const only_scheme = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "x:1" },
        .{ .name = ":scheme", .value = "https" },
    }, true);
    const only_path = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "x:1" },
        .{ .name = ":path", .value = "/" },
    }, true);
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = ConnectRec.handler, .allow_connect = true }, &out_buf);
    try testing.expectEqual(@as(u32, 1), ConnectRec.calls);
    try testing.expectEqual(http.Method.connect, ConnectRec.method);
    try testing.expectEqualStrings("backend.example:443", ConnectRec.target_buf[0..ConnectRec.target_len]);
    try testing.expectEqual(@as(usize, 0), ConnectRec.path_len);
    try testing.expectEqual(@as(usize, 0), ConnectRec.query_len);
    try testing.expectEqual(@as(u16, 200), peer.resp(ok).status);
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(only_scheme).rst);
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(only_path).rst);
    try testing.expectEqual(@as(?h2.ErrorCode, null), peer.goaway);
}

test "mutation 2026-11-28: allow_connect streams CONNECT only: another request waits for its whole body" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    ConnectRec.calls = 0;
    const sid = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/up" },
        .{ .name = ":authority", .value = "t" },
    }, false);
    try peer.conn.sendData(&peer.wire, sid, "partial", false); // never ended
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = ConnectRec.handler, .allow_connect = true }, &out_buf);
    // The body is incomplete: the buffered path never ran the handler.
    try testing.expectEqual(@as(u32, 0), ConnectRec.calls);
}

test "mutation 2026-11-28: h2 CONNECT (allow_connect) runs the handler at HEADERS: the tunnel answers before the client half-closes" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try peer.conn.startStream(&peer.wire, &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "backend.example:443" },
    }, false);
    try peer.conn.sendData(&peer.wire, sid, "ping", false); // no END_STREAM: the tunnel stays open
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = connectEchoHandler, .allow_connect = true }, &out_buf);
    const c = peer.resp(sid);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqualStrings("PING", c.body.items);
    // Without allow_connect the same CONNECT is refused and nothing runs.
    var peer2: TestPeer = .init(gpa, .{});
    defer peer2.deinit();
    try peer2.conn.sendPreface(&peer2.wire);
    const sid2 = try peer2.conn.startStream(&peer2.wire, &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "backend.example:443" },
    }, true);
    try runOffline(&peer2, .{ .handler = connectEchoHandler }, &out_buf);
    try testing.expectEqual(@as(u16, 501), peer2.resp(sid2).status);
}

test "mutation 2026-11-28: PeerWatch over h2 (dispatcher): the connection ending fires the hook" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    _ = try stageGet(&peer, "/watch");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);

    var probe: LiveProbe = .{ .io = io };
    var rbuf: [4096]u8 = undefined;
    // EOF once the handler watches: no RST_STREAM, the hook must come from
    // the connection ending.
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .gate = &probe.started, .bytes = "" },
    }, &rbuf);
    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var pd = try PoolDispatcher.init(gpa, io, 2, 4);
    defer pd.deinit();
    serve(gpa, .{ .handler = LiveProbe.handler, .context = &probe, .dispatcher = pd.iface(4) }, &sr.reader, &fw.writer);

    try testing.expectEqual(@as(?anyerror, null), probe.err);
    try testing.expect(probe.saw_gone.load(.acquire));
    try testing.expect(probe.hook_ran.load(.acquire));
}

test "mutation 2026-11-28: PeerWatch over h2 (dispatcher): after stop the hook does not fire for a later reset" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/watchstop");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendRstStream(&peer.wire, sid, .cancel);
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);

    var probe: LiveProbe = .{ .io = io };
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .gate = &probe.started, .bytes = stage1 },
        .{ .gate = &probe.done, .bytes = "" },
    }, &rbuf);
    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var pd = try PoolDispatcher.init(gpa, io, 2, 4);
    defer pd.deinit();
    serve(gpa, .{ .handler = LiveProbe.handler, .context = &probe, .dispatcher = pd.iface(4) }, &sr.reader, &fw.writer);

    try testing.expectEqual(@as(?anyerror, null), probe.err);
    // The reset arrived while the handler was still running, after it had
    // stopped watching: the watcher was unhooked, the hook must not run.
    try testing.expect(!probe.hook_ran.load(.acquire));
}

test "mutation 2026-11-28: Hold over h2 (dispatcher): a reset on the stream wakes the owner out of its wait with peer_gone" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/hold");
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendRstStream(&peer.wire, sid, .cancel);
    const stage1 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage1);

    var probe: LiveProbe = .{ .io = io };
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .gate = &probe.held, .bytes = stage1 },
        .{ .gate = &probe.done, .bytes = "" },
    }, &rbuf);
    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var pd = try PoolDispatcher.init(gpa, io, 2, 4);
    defer pd.deinit();
    serve(gpa, .{ .handler = LiveProbe.handler, .context = &probe, .dispatcher = pd.iface(4) }, &sr.reader, &fw.writer);

    try testing.expectEqual(@as(?anyerror, null), probe.err);
    try testing.expectEqual(@backingInt(Server.Hold.End.peer_gone), probe.end.load(.acquire));
}

const HeadHookRec = struct {
    var calls: u32 = 0;
    var status: u16 = 0;

    fn hook(_: ?*anyopaque, rw: *Server.ResponseWriter) void {
        calls += 1;
        status = rw.status;
    }

    fn handler(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        rw.on_head = .{ .func = hook };
        rw.setStatus(202);
        try rw.writeAll("body");
    }
};

test "mutation 2026-11-28: ResponseWriter.on_head fires once on h2, as the head is written, with the final status" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const sid = try stageGet(&peer, "/x");
    HeadHookRec.calls = 0;
    var out_buf: [8192]u8 = undefined;
    try runOffline(&peer, .{ .handler = HeadHookRec.handler }, &out_buf);
    try testing.expectEqual(@as(u16, 202), peer.resp(sid).status);
    try testing.expectEqual(@as(u32, 1), HeadHookRec.calls);
    try testing.expectEqual(@as(u16, 202), HeadHookRec.status);
}

const FiberLiveProbe = struct {
    io: std.Io,
    started: std.Io.Event = .unset,
    hook_ran: bool = false,
    saw_gone: bool = false,
    hold_err: ?anyerror = null,
    err: ?anyerror = null,

    fn onGone(ctx: ?*anyopaque) void {
        const p: *FiberLiveProbe = @ptrCast(@alignCast(ctx.?));
        p.hook_ran = true;
    }

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *FiberLiveProbe = @ptrCast(@alignCast(req.context.?));
        if (std.mem.eql(u8, req.path, "/hold")) {
            var q: [8]u8 = undefined;
            var h: Server.Hold = .{};
            h.begin(req, rw, &q, .{}) catch |e| {
                p.hold_err = e;
                return;
            };
            h.end();
            return;
        }
        var pw: Server.PeerWatch = .{};
        pw.start(req, .{ .ctx = p, .f = onGone }) catch |e| {
            p.err = e;
            return;
        };
        defer pw.stop();
        p.started.set(p.io);
        var waited: u32 = 0;
        while (!pw.gone() and waited < 5000) : (waited += 2) p.io.sleep(.fromMilliseconds(2), .awake) catch {};
        p.saw_gone = pw.gone();
    }
};

test "mutation 2026-11-28: PeerWatch over h2 (fiber dispatcher): the connection ending fires the hook; a Hold, which would block the thread, is refused" {
    const gpa = testing.allocator;
    var bio: BatonIo = undefined;
    bio.init(gpa);
    defer bio.deinit();
    const io = bio.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    _ = try stageGet(&peer, "/hold");
    _ = try stageGet(&peer, "/watch");

    var wbuf: [512]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    fw.fiber = .{ .io = io };
    var probe: FiberLiveProbe = .{ .io = io };
    var rbuf: [4096]u8 = undefined;
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = peer.wire.items },
        .{ .event = &probe.started, .bytes = "" },
    }, &rbuf);
    var fd: BatonDispatcher = .{ .b = &bio };
    serve(gpa, .{ .handler = FiberLiveProbe.handler, .context = &probe, .dispatcher = fd.iface(8) }, &sr.reader, &fw.writer);
    fd.join();

    try testing.expectEqual(@as(?anyerror, null), probe.err);
    try testing.expectEqual(@as(?anyerror, error.Unsupported), probe.hold_err);
    try testing.expect(probe.saw_gone);
    try testing.expect(probe.hook_ran);
}

test "mutation 2026-11-28: PeerWatch over h2 (dispatcher): a stream reset or a connection that ended before start is gone at start" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]bool{ true, false }) |reset| {
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        const sid = try stageGet(&peer, "/latewatch");
        const stage0 = try gpa.dupe(u8, peer.wire.items);
        defer gpa.free(stage0);
        peer.wire.clearRetainingCapacity();
        try peer.conn.sendRstStream(&peer.wire, sid, .cancel);
        const stage1 = try gpa.dupe(u8, peer.wire.items);
        defer gpa.free(stage1);

        var probe: LiveProbe = .{ .io = io };
        var rbuf: [4096]u8 = undefined;
        // The handler sleeps before it starts watching: the reset (or the end
        // of the input) is long handled by then.
        const reset_stages = [_]StagedReader.Stage{
            .{ .bytes = stage0 },
            .{ .bytes = stage1 },
            .{ .gate = &probe.done, .bytes = "" },
        };
        const eof_stages = [_]StagedReader.Stage{.{ .bytes = stage0 }};
        var sr: StagedReader = .init(io, if (reset) &reset_stages else &eof_stages, &rbuf);
        var wbuf: [4096]u8 = undefined;
        var fw: FrameWatcher = .init(gpa, &wbuf);
        defer fw.deinit();
        var pd = try PoolDispatcher.init(gpa, io, 2, 4);
        defer pd.deinit();
        serve(gpa, .{ .handler = LiveProbe.handler, .context = &probe, .dispatcher = pd.iface(4) }, &sr.reader, &fw.writer);
        try testing.expectEqual(@as(?anyerror, null), probe.err);
        try testing.expect(probe.saw_gone.load(.acquire));
        try testing.expect(probe.hook_ran.load(.acquire));
    }
}

// ── the seam: what `mux.zig` is told when something fails ───────────────────

test "seam: a dead stream is gone, a lost connection is closed" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const a = try stageGet(&peer, "/a");
    const b = try stageGet(&peer, "/b");
    const c = try stageGet(&peer, "/c");

    var in: Reader = .failing;
    var out: Writer.Allocating = .init(gpa);
    defer out.deinit();
    const opts: Options = .{ .handler = undefined };
    var s: Session = .{ .gpa = gpa, .opts = opts, .in = &in, .out = &out.writer, .gate = .init(null), .conn = .init(gpa, .server, connOptions(opts)) };
    defer s.deinit();
    try s.conn.recv(peer.wire.items, &s.wire, &s.events);
    s.processEvents();
    try testing.expectEqual(@as(usize, 3), s.jobs.count());

    // A stream there never was.
    try testing.expectEqual(Taken.gone, s.sendData(99, "x", false));

    // A refusal does not wait for the next read.
    s.refuse(b);
    var rst: std.ArrayList(u8) = .empty;
    defer rst.deinit(gpa);
    try h2.encodeRstStream(gpa, &rst, b, .refused_stream);
    try testing.expect(std.mem.endsWith(u8, out.written(), rst.items));
    try testing.expectEqual(Sent.gone, s.sendEnd(b));
    try testing.expectEqual(Taken.gone, s.sendData(b, "x", false));

    // No memory for a frame: the connection cannot go on (its HPACK state).
    s.wire.clearAndFree(gpa);
    const fields = [_]hpack.Field{.{ .name = ":status", .value = "200" }};
    s.conn.gpa = testing.failing_allocator;
    try testing.expectEqual(Sent.closed, s.sendFields(a, &fields, false));
    try testing.expectEqual(Taken.closed, s.sendData(a, "x", false));
    s.conn.gpa = gpa;

    // The socket is gone.
    var broken: Writer = .failing;
    s.out = &broken;
    try testing.expectEqual(Disposition.close, s.sendAnswer(c, &fields, "x"));
    try testing.expectEqual(Disposition.close, s.abort(a, .malformed));
    try testing.expectEqual(Disposition.close, s.abort(a, .internal));
    // With handlers on threads the frame goes out when the task leaves the gate:
    // the failure shows then, and to every call after it.
    s.gate.threaded = true;
    s.gate.leave = Session.leaveHandler;
    s.gate.lock();
    try testing.expectEqual(Disposition.keep, s.abort(a, .canceled));
    try testing.expect(!s.gate.closing);
    s.gate.unlock();
    try testing.expect(s.gate.closing);
    try testing.expectEqual(Disposition.close, s.abort(c, .canceled));
}

test "seam: a closed stream gets no frame, and a complete response no error code" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const by_peer = try stageGet(&peer, "/");
    const by_us = try stageGet(&peer, "/");
    const done = try stageGet(&peer, "/");
    const open = try peer.conn.startStream(&peer.wire, &fieldsFor("POST", "/"), false);
    try peer.conn.sendRstStream(&peer.wire, by_peer, .cancel);

    var in: Reader = .failing;
    var out: Writer.Allocating = .init(gpa);
    defer out.deinit();
    const opts: Options = .{ .handler = undefined };
    var s: Session = .{ .gpa = gpa, .opts = opts, .in = &in, .out = &out.writer, .gate = .init(null), .conn = .init(gpa, .server, connOptions(opts)) };
    defer s.deinit();
    try s.conn.recv(peer.wire.items, &s.wire, &s.events);
    s.processEvents();
    const fields = [_]hpack.Field{.{ .name = ":status", .value = "200" }};
    try testing.expectEqual(Disposition.keep, s.sendAnswer(done, &fields, ""));
    try testing.expectEqual(Disposition.keep, s.abort(by_us, .internal));
    try s.flushWire();

    // Closed, each in its own way; and one never opened.
    var before = out.written().len;
    for ([_]u31{ by_peer, by_us, done, 99 }) |id| {
        for ([_]Abort{ .malformed, .internal, .canceled }) |why| try testing.expectEqual(Disposition.keep, s.abort(id, why));
        s.stopReading(id);
    }
    try s.flushWire();
    try testing.expectEqual(before, out.written().len);

    // The answer is out, the request is not: RST_STREAM(NO_ERROR).
    try testing.expectEqual(Disposition.keep, s.sendAnswer(open, &fields, "x"));
    before = out.written().len;
    try testing.expectEqual(Disposition.keep, s.abort(open, .internal));
    const rst = out.written()[before..];
    try testing.expectEqual(@as(usize, h2.frame_header_len + 4), rst.len);
    try testing.expectEqual(@as(u8, 3), rst[3]);
    try testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, rst[h2.frame_header_len..][0..4], .big));
}

test "seam: a streamed body without memory fails the read and says nothing to the peer" {
    // The only word there is for "stop sending", RST_STREAM, ends the response as
    // well, and the handler may still want to answer the failed read.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const id = try stageGet(&peer, "/");

    var in: Reader = .failing;
    var out: Writer.Allocating = .init(gpa);
    defer out.deinit();
    const opts: Options = .{ .handler = undefined };
    var s: Session = .{ .gpa = gpa, .opts = opts, .in = &in, .out = &out.writer, .gate = .init(null), .conn = .init(gpa, .server, connOptions(opts)) };
    defer s.deinit();
    try s.conn.recv(peer.wire.items, &s.wire, &s.events);
    s.processEvents();
    try s.flushWire();
    const before = out.written().len;

    const job = s.jobs.getPtr(id).?;
    job.streaming = true;
    s.gpa = testing.failing_allocator;
    _ = Session.core.takeBody(&s, job, "body");
    s.gpa = gpa;
    try testing.expect(job.rst);
    try testing.expectEqual(before, out.written().len);
    try testing.expectEqual(@as(usize, 0), s.wire.items.len);
}

test "detach: flush puts the pushed octets on the wire inside the hook" {
    const gpa = testing.allocator;
    const T = struct {
        var id: u62 = 0;
        var grown: usize = 0;

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            id = @intCast(req.stream_id.?);
            try rw.writeAll("a");
            rw.detach();
        }

        fn idle(ctx: ?*anyopaque, d: Detached) IdleVerdict {
            const out: *Writer.Allocating = @ptrCast(@alignCast(ctx.?));
            d.flush() catch return .close;
            const before = out.written().len;
            d.push(id, "event") catch return .close;
            d.flush() catch return .close;
            grown = out.written().len - before;
            return .close;
        }
    };
    T.grown = 0;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    _ = try stageGet(&peer, "/");
    var in: Reader = .fixed(peer.wire.items);
    var out: Writer.Allocating = .init(gpa);
    defer out.deinit();
    serve(gpa, .{ .handler = T.handler, .on_detached_idle = T.idle, .on_detached_idle_ctx = &out }, &in, &out.writer);
    try testing.expectEqual(@as(usize, 9 + "event".len), T.grown);
}

test "a request with an empty field name and value ends its stream, not the process" {
    // The peer's `40 00 00` puts an entry of no octets into our HPACK table;
    // wiping it at the end of the connection overflowed on its address.
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const get = [_]hpack.Field{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/hello" },
        .{ .name = ":authority", .value = "t" },
    };
    const sid = try peer.conn.startStream(&peer.wire, &get, true);
    const at = peer.wire.items.len;
    const sid_bad = try peer.conn.startStream(&peer.wire, &get, true);
    // By hand, behind the encoder's back: it spells an empty string differently.
    const field = "\x40\x00\x00";
    try peer.wire.appendSlice(gpa, field);
    try testing.expectEqual(@as(u8, 0x01), peer.wire.items[at + 3]); // HEADERS, one frame
    try testing.expectEqual(peer.wire.items.len - at, 9 + @as(usize, peer.wire.items[at + 2]) + field.len);
    peer.wire.items[at + 2] += field.len;
    var out_buf: [4096]u8 = undefined;
    try runOffline(&peer, .{ .handler = testHandler }, &out_buf);
    try testing.expectEqual(@as(u16, 200), peer.resp(sid).status);
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(sid_bad).rst);
}

// ── WebSockets (RFC 8441) ───────────────────────────────────────────────────

/// Handlers of an extended CONNECT: `/ws` takes it and answers every octet in
/// upper case, a `!` behind the client's end; any other path is an ordinary GET.
const TunnelHandler = struct {
    echoed: std.atomic.Value(usize) = .init(0),
    opened: std.atomic.Value(usize) = .init(0),
    /// What `ResponseWriter.upgrade` said for `/101`.
    refusal: ?anyerror = null,

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const t: *TunnelHandler = @ptrCast(@alignCast(req.context.?));
        if (!std.mem.eql(u8, req.path, "/ws")) {
            // As over HTTP/1.1 there is nothing to read, and nothing to wait for.
            if (try req.reader().discardRemaining() != 0) return error.TunnelReadAsBody;
            if (req.head.bodyLength() != .none) return error.TunnelWithLength;
            if (std.mem.eql(u8, req.path, "/no")) return rw.writeError(403, "no");
            try rw.setHeader("Content-Length", "5");
            return rw.writeAll("plain");
        }
        try testing.expectEqual(http.Method.get, req.method);
        try testing.expectEqualStrings("websocket", req.connect_protocol.?);
        try testing.expectEqualStrings("a=1", req.query);
        try testing.expectEqualStrings("t", req.header("host").?);
        try rw.setHeader("X-Extra", "1");
        try rw.upgrade("websocket");
        _ = t.opened.fetchAdd(1, .release);
        const up = req.upgraded(rw).?;
        while (true) {
            const b = up.reader.takeByte() catch |err| switch (err) {
                error.EndOfStream => break,
                else => return err,
            };
            try up.writer.writeByte(std.ascii.toUpper(b));
            try up.writer.flush();
            _ = t.echoed.fetchAdd(1, .release);
        }
        try up.writer.writeAll("!");
    }
};

fn extendedConnect(path: []const u8, protocol: []const u8) [5]hpack.Field {
    return .{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":protocol", .value = protocol },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = path },
        .{ .name = ":authority", .value = "t" },
    };
}

test "WebSocket over h2 (RFC 8441): a taken stream is a tunnel, a GET handler's 2xx does not open one, and neither touches the others" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const ws = try peer.conn.startStream(&peer.wire, &extendedConnect("/ws?a=1", "websocket"), false);
    try peer.conn.sendData(&peer.wire, ws, "ping", false);
    // None of these ends its side: an answer must not wait for that.
    const plain = try peer.conn.startStream(&peer.wire, &extendedConnect("/plain", "WebSocket"), false);
    const refused = try peer.conn.startStream(&peer.wire, &(extendedConnect("/no", "websocket") ++ .{hpack.Field{ .name = "content-length", .value = "3" }}), false);
    try peer.conn.sendData(&peer.wire, refused, "abc", false);
    const unknown = try peer.conn.startStream(&peer.wire, &extendedConnect("/ws", "connect-udp"), false);
    const bad = try peer.conn.startStream(&peer.wire, &(fieldsFor("GET", "/ws") ++ .{hpack.Field{ .name = ":protocol", .value = "websocket" }}), true);
    const get = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/get"), true);
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendData(&peer.wire, ws, "pong", true);

    var state: TunnelHandler = .{};
    const not_implemented = "Not Implemented\n";
    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .counter = &state.echoed, .at_least = 4, .bytes = peer.wire.items },
        .{ .counter = &fw.data_bytes, .at_least = "PINGPONG!".len + "no".len + 2 * not_implemented.len + "plain".len, .bytes = "" },
    }, &rbuf);
    var pd = try PoolDispatcher.init(gpa, io, 4, 8);
    defer pd.deinit();
    serve(gpa, .{ .handler = TunnelHandler.handler, .context = &state, .websocket = true, .dispatcher = pd.iface(4) }, &sr.reader, &fw.writer);

    try peer.feed(fw.buf.items);
    try testing.expect(peer.conn.remote_settings.enable_connect_protocol);
    const c = peer.resp(ws);
    try testing.expectEqual(@as(u16, 200), c.status);
    try testing.expectEqualStrings("1", c.header("x-extra").?);
    for ([_][]const u8{ "content-length", "connection", "upgrade", "transfer-encoding" }) |name| try testing.expectEqual(null, c.header(name));
    try testing.expectEqualStrings("PINGPONG!", c.body.items);
    try testing.expect(c.data_end_stream);
    try testing.expectEqual(null, c.rst);
    for ([_]u31{ plain, unknown }) |sid| {
        try testing.expectEqual(@as(u16, 501), peer.resp(sid).status);
        try testing.expectEqualStrings(not_implemented, peer.resp(sid).body.items);
    }
    try testing.expectEqual(@as(u16, 403), peer.resp(refused).status);
    try testing.expect(std.mem.startsWith(u8, peer.resp(refused).body.items, "no"));
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(bad).rst);
    try testing.expectEqual(@as(u16, 200), peer.resp(get).status);
    try testing.expectEqualStrings("plain", peer.resp(get).body.items);
    try testing.expectEqual(null, peer.goaway);
}

test "WebSocket over h2: off, or without a dispatcher, nothing is announced and `:protocol` is malformed" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    for ([_]bool{ false, true }) |on| {
        for ([_]bool{ false, true }) |allow_connect| {
            var peer: TestPeer = .init(gpa, .{});
            defer peer.deinit();
            try peer.conn.sendPreface(&peer.wire);
            const ws = try peer.conn.startStream(&peer.wire, &extendedConnect("/ws?a=1", "websocket"), false);
            const get = try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/get"), true);
            var state: TunnelHandler = .{};
            var wbuf: [4096]u8 = undefined;
            var fw: FrameWatcher = .init(gpa, &wbuf);
            defer fw.deinit();
            var rbuf: [4096]u8 = undefined;
            var sr: StagedReader = .init(threaded.io(), &.{
                .{ .bytes = peer.wire.items },
                .{ .counter = &fw.data_bytes, .at_least = "plain".len, .bytes = "" },
            }, &rbuf);
            var pd = try PoolDispatcher.init(gpa, threaded.io(), 2, 4);
            defer pd.deinit();
            serve(gpa, .{
                .handler = TunnelHandler.handler,
                .context = &state,
                .websocket = on,
                .connect_protocols = if (on) &.{"websocket"} else &.{},
                .allow_connect = allow_connect,
                // On and with a dispatcher is the test above.
                .dispatcher = if (on) null else pd.iface(2),
            }, &sr.reader, &fw.writer);
            try peer.feed(fw.buf.items);
            try testing.expect(!peer.conn.remote_settings.enable_connect_protocol);
            try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), peer.resp(ws).rst);
            try testing.expectEqual(@as(u16, 200), peer.resp(get).status);
            try testing.expectEqual(@as(usize, 0), state.opened.load(.acquire));
        }
    }
}

test "WebSocket over h2: a handler that fails cancels its stream, a client that resets it frees the handler" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const H = struct {
        opened: std.atomic.Value(usize) = .init(0),
        ended: std.atomic.Value(usize) = .init(0),
        got: ?anyerror = null,

        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            const t: *@This() = @ptrCast(@alignCast(req.context.?));
            try rw.upgrade("websocket");
            _ = t.opened.fetchAdd(1, .release);
            defer _ = t.ended.fetchAdd(1, .release);
            if (std.mem.eql(u8, req.path, "/fail")) return error.Boom;
            _ = req.upgraded(rw).?.reader.takeByte() catch |err| {
                t.got = err;
                return err;
            };
        }
    };
    var state: H = .{};
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const failing = try peer.conn.startStream(&peer.wire, &extendedConnect("/fail", "websocket"), false);
    const left = try peer.conn.startStream(&peer.wire, &extendedConnect("/wait", "websocket"), false);
    const stage0 = try gpa.dupe(u8, peer.wire.items);
    defer gpa.free(stage0);
    peer.wire.clearRetainingCapacity();
    try peer.conn.sendRstStream(&peer.wire, left, .cancel);

    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var sr: StagedReader = .init(io, &.{
        .{ .bytes = stage0 },
        .{ .counter = &state.opened, .at_least = 2, .bytes = "" },
        .{ .counter = &fw.resets, .at_least = 1, .bytes = peer.wire.items },
        .{ .counter = &state.ended, .at_least = 2, .bytes = "" },
    }, &rbuf);
    var pd = try PoolDispatcher.init(gpa, io, 4, 8);
    defer pd.deinit();
    serve(gpa, .{ .handler = H.handler, .context = &state, .websocket = true, .dispatcher = pd.iface(4) }, &sr.reader, &fw.writer);

    try testing.expectEqual(@as(?anyerror, error.ReadFailed), state.got);
    try peer.feed(fw.buf.items);
    try testing.expectEqual(@as(u16, 200), peer.resp(failing).status);
    try testing.expectEqual(@as(?h2.ErrorCode, .cancel), peer.resp(failing).rst);
    try testing.expectEqual(null, peer.goaway);
}

test "WebSocket over h2: an upgrade that fails leaves the response as it was" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const H = struct {
        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            try rw.setHeaderStatic("X-Upper", "1");
            // No room for that name in lower case.
            const v: [Server.header_copy_bytes]u8 = @splat('v');
            var n = v.len;
            while (true) : (n -= 1) if (rw.setHeader("x", v[0..n])) |_| break else |_| {};
            try testing.expectError(error.WriteFailed, rw.upgrade("websocket"));
            try testing.expect(!rw.headSent() and rw.status == 200);
            try rw.flush();
            try testing.expectError(error.WriteFailed, rw.upgrade("websocket"));
            if (std.mem.eql(u8, req.path, "/fails")) return error.Boom;
            if (std.mem.eql(u8, req.path, "/head")) return rw.commitHead() catch {};
            if (std.mem.eql(u8, req.path, "/other")) {
                try rw.reset();
                return rw.writeError(403, "no");
            }
        }
    };
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    var ids: [4]u31 = undefined;
    for (&ids, [_][]const u8{ "/fails", "/head", "/", "/other" }) |*id, path|
        id.* = try peer.conn.startStream(&peer.wire, &extendedConnect(path, "websocket"), false);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var fw: FrameWatcher = .init(gpa, &wbuf);
    defer fw.deinit();
    var sr: StagedReader = .init(threaded.io(), &.{
        .{ .bytes = peer.wire.items },
        .{ .counter = &fw.data_bytes, .at_least = 3 * "Internal Server Error\n".len + "no".len, .bytes = "" },
    }, &rbuf);
    var pd = try PoolDispatcher.init(gpa, threaded.io(), 4, 8);
    defer pd.deinit();
    serve(gpa, .{ .handler = H.handler, .websocket = true, .dispatcher = pd.iface(4) }, &sr.reader, &fw.writer);

    try peer.feed(fw.buf.items);
    for (ids[0..3]) |id| {
        try testing.expectEqual(@as(u16, 500), peer.resp(id).status);
        try testing.expectEqual(null, peer.resp(id).header("x"));
    }
    try testing.expectEqual(@as(u16, 403), peer.resp(ids[3]).status);
    try testing.expectEqual(null, peer.goaway);
}

test "WebSocket over h2: a peer that is quiet is asked, one that does not answer is closed; without a WebSocket nobody is asked" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var pd = try PoolDispatcher.init(gpa, io, 2, 4);
    defer pd.deinit();
    var state: TunnelHandler = .{};
    const read_timeout_ms = 150;
    var server = Server.init(io, gpa, .{
        .handler = TunnelHandler.handler,
        .context = &state,
        .enable_h2c = true,
        .h2_websocket = true,
        .h2_dispatcher = pd.iface(2),
        .read_timeout_ms = read_timeout_ms,
    });
    defer server.deinit();
    try bindOrSkip(&server);
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer thread.join();
    defer server.shutdown();

    for ([_]bool{ true, false }) |websocket| {
        const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| {
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        };
        defer stream.close(io);
        var rbuf: [8192]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        _ = if (websocket)
            try peer.conn.startStream(&peer.wire, &extendedConnect("/ws?a=1", "websocket"), false)
        else
            try peer.conn.startStream(&peer.wire, &fieldsFor("GET", "/get"), true);
        try peer.sendWire(&sw.interface);

        // Answer four questions, then none; read to the end of the connection.
        const t0 = nowNs(io);
        var asked: usize = 0;
        while (true) {
            peer.pumpSocketLogged(&sr.interface, &asked) catch break;
            if (asked <= 4) try peer.sendWire(&sw.interface) else peer.wire.clearRetainingCapacity();
        }
        const waited = nowNs(io) - t0;
        if (websocket) {
            try testing.expectEqual(@as(usize, 5), asked);
            // Five questions and the wait for the last answer.
            try testing.expect(waited >= 6 * (read_timeout_ms - 20) * std.time.ns_per_ms);
        } else try testing.expectEqual(@as(usize, 0), asked);
    }
}

// ── sending beside other tasks: nothing staged is left behind ───────────────

/// A session with a dispatcher whose transport is this: during a write the gate
/// is free, and `meanwhile` is what another task does then.
const SendBeside = struct {
    out: Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    s: *Session = undefined,
    got: std.ArrayList(u8) = .empty,
    /// Of the frames they stage.
    gpa: Allocator = testing.allocator,
    /// Handlers that give credit back while a write is under way, one each.
    credits: usize = 0,

    fn session(b: *SendBeside, in: *Reader) Session {
        const opts: Options = .{ .handler = undefined };
        var s: Session = .{ .gpa = testing.allocator, .opts = opts, .in = in, .out = &b.out, .gate = .init(null), .conn = .init(testing.allocator, .server, connOptions(opts)) };
        s.gate.threaded = true;
        s.gate.leave = Session.leaveHandler;
        return s;
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const b: *SendBeside = @alignCast(@fieldParentPtr("out", w));
        for (data[0 .. data.len - 1]) |d| b.got.appendSlice(testing.allocator, d) catch return error.WriteFailed;
        for (0..splat) |_| b.got.appendSlice(testing.allocator, data[data.len - 1]) catch return error.WriteFailed;
        if (b.credits != 0) {
            b.credits -= 1;
            b.s.gate.lock();
            defer b.s.gate.unlock();
            // It owes no answer, so it does not wait.
            h2.encodeWindowUpdate(b.gpa, &b.s.wire, 0, 7) catch return error.WriteFailed;
        }
        return Writer.countSplat(data, splat);
    }
};

test "beside a send: what a handler leaves behind during the last one goes out too, whoever sent" {
    for ([_]bool{ true, false }) |owner| for (0..4) |credits| {
        var b: SendBeside = .{ .credits = credits };
        defer b.got.deinit(testing.allocator);
        var in: Reader = .failing;
        var s = b.session(&in);
        defer s.deinit();
        b.s = &s;
        s.gate.lock();
        try h2.encodePing(testing.allocator, &s.wire, @splat('p'), true);
        s.owes = !owner;
        if (owner) s.unlockOwner() else s.gate.unlock();
        // Now the owner waits for the peer, and a handler is gone.
        try testing.expectEqual(@as(usize, 0), s.wire.items.len);
        try testing.expectEqual(17 + credits * 13, b.got.items.len);
    };
}

/// Four tasks, the first of them the owner, that stage small frames in a random
/// order and leave: some wait for the send, some do not.
const SendCrowd = struct {
    s: Session,
    out: Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    seed: u64,
    writes: u32 = 0,
    /// The next number each task's frames have to bear.
    next: [tasks]u32 = @splat(0),
    right: bool = true,
    /// Frames were staged while nobody sent and nobody waited to.
    left_behind: bool = false,

    const tasks = 4;
    const each = 12;

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const c: *SendCrowd = @alignCast(@fieldParentPtr("out", w));
        // One task at a time gets here.
        var rng: std.Random.DefaultPrng = .init(c.seed +% c.writes);
        c.writes += 1;
        // Until somebody staged beside it, or not at all.
        for (0..rng.random().uintLessThan(u32, 2) * 200) |_| {
            c.s.gate.lock();
            const staged = c.s.wire.items.len != 0;
            c.s.gate.release();
            if (staged) break;
            std.Thread.yield() catch {};
        }
        for (data[0 .. data.len - 1]) |d| c.take(d);
        for (0..splat) |_| c.take(data[data.len - 1]);
        return Writer.countSplat(data, splat);
    }

    fn take(c: *SendCrowd, bytes: []const u8) void {
        var rest = bytes;
        while (rest.len != 0) : (rest = rest[17..]) {
            const who = std.mem.readInt(u32, rest[9..13], .big);
            const n = std.mem.readInt(u32, rest[13..17], .big);
            c.right = c.right and n == c.next[who];
            c.next[who] += 1;
        }
    }

    fn run(c: *SendCrowd, who: u32) void {
        var rng: std.Random.DefaultPrng = .init(c.seed *% 31 +% who);
        for (0..each) |n| {
            var word: [8]u8 = undefined;
            std.mem.writeInt(u32, word[0..4], who, .big);
            std.mem.writeInt(u32, word[4..8], @intCast(n), .big);
            c.s.gate.lock();
            h2.encodePing(testing.allocator, &c.s.wire, word, true) catch unreachable;
            if (who == 0) {
                c.s.unlockOwner();
            } else {
                c.s.owes = rng.random().uintLessThan(u32, 4) == 0;
                c.s.gate.unlock();
            }
            c.s.gate.lock();
            if (!c.s.sending and c.s.waiting == 0 and c.s.wire.items.len != 0) c.left_behind = true;
            c.s.gate.release();
            for (0..rng.random().uintLessThan(u32, 3)) |_| std.Thread.yield() catch {};
        }
    }
};

test "beside a send: tasks that stage and leave in any order leave nothing behind" {
    for (0..300) |seed| {
        var in: Reader = .failing;
        const opts: Options = .{ .handler = undefined };
        var c: SendCrowd = .{ .seed = seed, .s = undefined };
        c.s = .{ .gpa = testing.allocator, .opts = opts, .in = &in, .out = &c.out, .gate = .init(null), .conn = .init(testing.allocator, .server, connOptions(opts)) };
        defer c.s.deinit();
        c.s.gate.threaded = true;
        c.s.gate.leave = Session.leaveHandler;
        var threads: [SendCrowd.tasks]std.Thread = undefined;
        var n: usize = 0;
        defer for (threads[0..n]) |t| t.join();
        while (n < threads.len) : (n += 1) threads[n] = try std.Thread.spawn(.{}, SendCrowd.run, .{ &c, @as(u32, @intCast(n)) });
        for (threads[0..n]) |t| t.join();
        n = 0;
        errdefer std.debug.print("seed {d}\n", .{seed});
        try testing.expect(!c.left_behind);
        try testing.expectEqual(@as(usize, 0), c.s.wire.items.len);
        try testing.expect(c.right);
        for (c.next) |got| try testing.expectEqual(@as(u32, SendCrowd.each), got);
    }
}

/// While a write is under way, handlers and then the owner stage frames and
/// leave, `rounds` times.
const SendDebt = struct {
    s: Session,
    out: Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    /// Octets each of their sections stages. 0: there are no handlers.
    handlers: usize,
    owner: usize,
    rounds: usize,
    thread: ?std.Thread = null,
    done: std.atomic.Value(bool) = .init(false),
    /// The owner stood still for the write.
    waited: bool = false,
    octets: usize = 0,

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const d: *SendDebt = @alignCast(@fieldParentPtr("out", w));
        const n = Writer.countSplat(data, splat);
        d.octets += n;
        if (d.thread != null) return n;
        d.thread = std.Thread.spawn(.{}, run, .{d}) catch return error.WriteFailed;
        // The write lasts until the owner is through or waits for it.
        while (!d.done.load(.acquire) and !d.waited) {
            d.s.gate.lock();
            d.waited = d.s.waiting != 0;
            d.s.gate.release();
            std.Thread.yield() catch {};
        }
        return n;
    }

    fn run(d: *SendDebt) void {
        for (0..d.rounds) |_| {
            if (d.handlers != 0) {
                d.s.gate.lock();
                d.s.wire.appendNTimes(testing.allocator, 'h', d.handlers) catch unreachable;
                d.s.gate.unlock();
            }
            d.s.gate.lock();
            d.s.wire.appendNTimes(testing.allocator, 'o', d.owner) catch unreachable;
            d.s.unlockOwner();
        }
        d.done.store(true, .release);
    }
};

test "beside a send: the owner waits for its own debt, not for what handlers staged" {
    const kib = 1024;
    for ([_]struct { first: usize = 1, handlers: usize, owner: usize, rounds: usize, waits: bool }{
        .{ .handlers = 0, .owner = 17, .rounds = 6, .waits = false },
        .{ .handlers = 16 * kib, .owner = 17, .rounds = 12, .waits = false },
        .{ .handlers = 80 * kib, .owner = 0, .rounds = 1, .waits = false },
        // Exactly what it may owe, and an octet more in the last section.
        .{ .handlers = 16 * kib, .owner = 16 * kib, .rounds = 4, .waits = false },
        .{ .handlers = 0, .owner = 16 * kib + 1, .rounds = 4, .waits = true },
        // Also behind a first batch of any size: those octets are on their way.
        .{ .first = 60 * kib, .handlers = 0, .owner = 16 * kib + 1, .rounds = 4, .waits = true },
        .{ .handlers = 16 * kib, .owner = 16 * kib + 1, .rounds = 4, .waits = true },
    }) |c| {
        errdefer std.debug.print("{any}\n", .{c});
        var in: Reader = .failing;
        const opts: Options = .{ .handler = undefined };
        var d: SendDebt = .{ .s = undefined, .handlers = c.handlers, .owner = c.owner, .rounds = c.rounds };
        d.s = .{ .gpa = testing.allocator, .opts = opts, .in = &in, .out = &d.out, .gate = .init(null), .conn = .init(testing.allocator, .server, connOptions(opts)) };
        defer d.s.deinit();
        d.s.gate.threaded = true;
        d.s.gate.leave = Session.leaveHandler;
        d.s.gate.lock();
        try d.s.wire.appendNTimes(testing.allocator, 'f', c.first);
        d.s.owes = true;
        d.s.gate.unlock();
        d.thread.?.join();
        try testing.expectEqual(c.waits, d.waited);
        try testing.expectEqual(@as(usize, 0), d.s.wire.items.len);
        try testing.expectEqual(c.first + c.rounds * (c.handlers + c.owner), d.octets);
    }
}

test "beside a send: a task on its way to send takes what others stage, and they do not send in its place" {
    for ([_]bool{ true, false }) |owner| {
        var b: SendBeside = .{};
        defer b.got.deinit(testing.allocator);
        var in: Reader = .failing;
        var s = b.session(&in);
        defer s.deinit();
        s.gate.lock();
        // It was woken and has not got the gate yet (`awaitTurn`).
        s.waiting = 1;
        try h2.encodePing(testing.allocator, &s.wire, @splat('p'), true);
        if (owner) s.unlockOwner() else s.gate.unlock();
        try testing.expectEqual(@as(usize, 0), b.got.items.len);
        try testing.expectEqual(@as(usize, 17), s.wire.items.len);
        s.waiting = 0;
    }
}

test "beside a send: two lists take turns, one is kept, and nobody is woken who does not wait" {
    var counted: testing.FailingAllocator = .init(testing.allocator, .{});
    const gpa = counted.allocator();
    var b: SendBeside = .{ .credits = 100, .gpa = gpa };
    defer b.got.deinit(testing.allocator);
    var in: Reader = .failing;
    var s = b.session(&in);
    defer s.deinit();
    b.s = &s;
    s.gate.lock();
    s.gpa = gpa;
    try h2.encodePing(gpa, &s.wire, @splat('p'), true);
    s.owes = true;
    s.gate.unlock();
    try testing.expectEqual(17 + 100 * 13, b.got.items.len);
    try testing.expectEqual(@as(usize, 2), counted.allocations);
    try testing.expectEqual(@as(usize, 0), s.spare.capacity);
    // The one that stays is good for all that follow.
    for (0..3) |_| {
        s.gate.lock();
        try h2.encodePing(gpa, &s.wire, @splat('p'), true);
        s.owes = true;
        s.gate.unlock();
    }
    try testing.expectEqual(@as(usize, 2), counted.allocations);
    try testing.expectEqual(@as(u32, 0), s.turns.raw);
}

/// During a write a handler makes one call of the seam and leaves: does it wait
/// for that write?
const SendOwed = struct {
    s: Session = undefined,
    out: Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    act: *const fn (s: *Session, id: u31) void,
    id: u31,
    thread: ?std.Thread = null,
    done: std.atomic.Value(bool) = .init(false),
    waited: bool = false,

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const o: *SendOwed = @alignCast(@fieldParentPtr("out", w));
        if (o.thread != null) return Writer.countSplat(data, splat);
        o.thread = std.Thread.spawn(.{}, run, .{o}) catch return error.WriteFailed;
        while (!o.done.load(.acquire) and !o.waited) {
            o.s.gate.lock();
            o.waited = o.s.waiting != 0;
            o.s.gate.release();
            std.Thread.yield() catch {};
        }
        return Writer.countSplat(data, splat);
    }

    fn run(o: *SendOwed) void {
        o.s.gate.lock();
        o.act(&o.s, o.id);
        o.s.gate.unlock();
        o.done.store(true, .release);
    }

    const ok = [_]hpack.Field{.{ .name = ":status", .value = "200" }};
    fn head(s: *Session, id: u31) void {
        _ = s.sendFields(id, &ok, false);
    }
    fn end(s: *Session, id: u31) void {
        _ = s.sendEnd(id);
    }
    fn answer(s: *Session, id: u31) void {
        _ = s.sendAnswer(id, &ok, "no");
    }
    fn body(s: *Session, id: u31) void {
        _ = s.sendData(id, "octets", false);
    }
    fn reset(s: *Session, id: u31) void {
        _ = s.abort(id, .canceled);
    }

    /// More than `staged_data_max`, and less than both windows allow.
    const much: [60_000]u8 = @splat('m');
    var took: Taken = .none;
    fn large(s: *Session, id: u31) void {
        took = s.sendData(id, &much, false);
    }
};

test "beside a send: a body offered while another task sends is taken 16 KiB at a time, whatever the windows allow" {
    const gpa = testing.allocator;
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    var o: SendOwed = .{ .act = SendOwed.large, .id = try stageGet(&peer, "/") };
    var in: Reader = .failing;
    const opts: Options = .{ .handler = undefined };
    o.s = .{ .gpa = gpa, .opts = opts, .in = &in, .out = &o.out, .gate = .init(null), .conn = .init(gpa, .server, connOptions(opts)) };
    defer o.s.deinit();
    try o.s.conn.recv(peer.wire.items, &o.s.wire, &o.s.events);
    o.s.processEvents();
    // The windows are not what holds it back, nor what could be lent to a task that is alone.
    try testing.expect(o.s.conn.conn_send_window >= SendOwed.much.len);
    try testing.expect(o.s.conn.stream(o.id).?.send_window >= SendOwed.much.len);
    try testing.expect(Session.lent_data_max >= SendOwed.much.len);
    o.s.gate.threaded = true;
    o.s.gate.leave = Session.leaveHandler;
    SendOwed.took = .none;
    o.s.gate.lock();
    o.s.owes = true;
    o.s.gate.unlock();
    o.thread.?.join();
    // One piece for each task that waits is what a send may find staged: a
    // handler with 60,000 octets leaves 16 KiB of them and waits with the rest.
    try testing.expect(o.waited);
    try testing.expectEqual(Taken{ .some = Session.staged_data_max }, SendOwed.took);
    try testing.expectEqual(@as(usize, 0), o.s.wire.items.len);
}

test "beside a send: whoever staged a part of a response waits until it is sent, so that no more than one for each is held" {
    const gpa = testing.allocator;
    for ([_]struct { act: *const fn (s: *Session, id: u31) void, waits: bool }{
        .{ .act = SendOwed.head, .waits = true },
        .{ .act = SendOwed.end, .waits = true },
        .{ .act = SendOwed.answer, .waits = true },
        .{ .act = SendOwed.body, .waits = true },
        .{ .act = SendOwed.reset, .waits = false },
    }, 0..) |c, i| {
        errdefer std.debug.print("call {d}\n", .{i});
        var peer: TestPeer = .init(gpa, .{});
        defer peer.deinit();
        try peer.conn.sendPreface(&peer.wire);
        var o: SendOwed = .{ .act = c.act, .id = try stageGet(&peer, "/") };
        var in: Reader = .failing;
        const opts: Options = .{ .handler = undefined };
        o.s = .{ .gpa = gpa, .opts = opts, .in = &in, .out = &o.out, .gate = .init(null), .conn = .init(gpa, .server, connOptions(opts)) };
        defer o.s.deinit();
        try o.s.conn.recv(peer.wire.items, &o.s.wire, &o.s.events);
        o.s.processEvents();
        o.s.gate.threaded = true;
        o.s.gate.leave = Session.leaveHandler;
        o.s.gate.lock();
        o.s.owes = true;
        o.s.gate.unlock();
        o.thread.?.join();
        try testing.expectEqual(c.waits, o.waited);
        try testing.expectEqual(@as(usize, 0), o.s.wire.items.len);
    }
}

test "beside a send: a write that fails wakes the owner, and nothing is counted as sent after it" {
    const gpa = testing.allocator;
    const Shut = struct {
        var times: usize = 0;
        fn shutdown(_: ?*anyopaque, _: std.Io.net.Socket.Handle, how: std.Io.net.ShutdownHow) std.Io.net.ShutdownError!void {
            times += @intFromBool(how == .recv);
        }
    };
    Shut.times = 0;
    var vtable = testing.io.vtable.*;
    vtable.netShutdown = Shut.shutdown;
    var srv: Server = .init(.{ .userdata = testing.io.userdata, .vtable = &vtable }, gpa, .{ .handler = undefined });
    defer srv.deinit();
    var control: Server.ConnControl = .{ .server = &srv, .stream = undefined };
    var peer: TestPeer = .init(gpa, .{});
    defer peer.deinit();
    try peer.conn.sendPreface(&peer.wire);
    const id = try stageGet(&peer, "/");
    var in: Reader = .failing;
    var out: Writer = .failing;
    var waits: Waits = .{};
    const opts: Options = .{ .handler = undefined, .control = &control, .waits = &waits };
    var s: Session = .{ .gpa = gpa, .opts = opts, .in = &in, .out = &out, .gate = .init(null), .conn = .init(gpa, .server, connOptions(opts)) };
    defer s.deinit();
    try s.conn.recv(peer.wire.items, &s.wire, &s.events);
    s.processEvents();
    s.gate.threaded = true;
    s.gate.leave = Session.leaveHandler;
    // The last frame of a response: its handler is done and says nothing more.
    s.gate.lock();
    try testing.expectEqual(Sent.ok, s.sendFields(id, &.{.{ .name = ":status", .value = "200" }}, false));
    try testing.expectEqual(@as(usize, 0), Shut.times);
    s.gate.unlock();
    try testing.expect(s.gate.closing);
    try testing.expectEqual(@as(usize, 1), Shut.times);

    const room = s.conn.conn_send_window;
    const octets: [4096]u8 = @splat('x');
    s.gate.lock();
    try testing.expectEqual(Taken.closed, s.sendData(id, &octets, false));
    try testing.expectEqual(@as(usize, 0), s.lent.len);
    s.gate.unlock();
    try testing.expectEqual(room, s.conn.conn_send_window);
    try testing.expectEqual(@as(usize, 0), waits.sent.load(.monotonic));
}
